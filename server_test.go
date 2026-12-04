package main

import (
	"bufio"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testCredKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	otherKey    = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	goodMaple   = "MAPLEgoodKEY-0001-unique-marker"
	agentToken  = "agent-token-123"
	ownerIP     = "10.21.0.1"
)

// fakeMaple stands in for Maple Proxy: /v1/models accepts only goodMaple
// (or anything when acceptAny), and every route echoes the Authorization it saw.
func fakeMaple(t *testing.T, seen *atomic.Value) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.Header.Get("Authorization"))
		switch r.URL.Path {
		case "/v1/models":
			if r.Header.Get("Authorization") != "Bearer "+goodMaple {
				w.WriteHeader(401)
				io.WriteString(w, `{"error":{"message":"Invalid API key"}}`)
				return
			}
			io.WriteString(w, `{"object":"list","data":[{"id":"gpt-oss-120b"},{"id":"llama-3.3-70b"}]}`)
		case "/v1/chat/completions":
			w.Header().Set("Content-Type", "text/event-stream")
			f := w.(http.Flusher)
			for i := 0; i < 3; i++ {
				fmt.Fprintf(w, "data: chunk-%d\n\n", i)
				f.Flush()
				time.Sleep(300 * time.Millisecond)
			}
		default:
			io.WriteString(w, "ok")
		}
	}))
}

type testEnv struct {
	dir   string
	mgr   *Manager
	srv   *Server
	h     http.Handler
	maple *httptest.Server
	seen  *atomic.Value
}

func newEnv(t *testing.T, credKey, onUmbrel string) *testEnv {
	t.Helper()
	seen := &atomic.Value{}
	maple := fakeMaple(t, seen)
	t.Cleanup(maple.Close)
	dir := t.TempDir()
	return startEnv(t, dir, credKey, maple, seen, onUmbrel)
}

func startEnv(t *testing.T, dir, credKey string, maple *httptest.Server, seen *atomic.Value, onUmbrel string) *testEnv {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	mgr := NewManager(NewStore(dir, credKey), maple.URL, onUmbrel)
	mgr.Start(ctx)
	srv, err := NewServer(mgr, maple.URL, agentToken, ownerIP)
	if err != nil {
		t.Fatal(err)
	}
	return &testEnv{dir: dir, mgr: mgr, srv: srv, h: srv.Handler(), maple: maple, seen: seen}
}

func (e *testEnv) do(method, path, remote string, hdr map[string]string, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://umbrel.local:8768"+path, strings.NewReader(body))
	r.RemoteAddr = remote + ":51000"
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

var ownerWriteHdr = map[string]string{
	"Content-Type": "application/json", "X-Forwarded-Proto": "https",
	"X-Forwarded-Host": "umbrel.local:8768", "Origin": "https://umbrel.local:8768",
}

func (e *testEnv) save(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	return e.do("POST", "/api/source", ownerIP, ownerWriteHdr, body)
}

func (e *testEnv) api(token string) *httptest.ResponseRecorder {
	h := map[string]string{}
	if token != "" {
		h["Authorization"] = "Bearer " + token
	}
	return e.do("GET", "/v1/models", "10.21.0.57", h, "")
}

func TestOwnerGateBlocksNeighbours(t *testing.T) {
	e := newEnv(t, testCredKey, "")
	for _, p := range []string{"/", "/api/state", "/api/models"} {
		if w := e.do("GET", p, "10.21.0.57", nil, ""); w.Code != 404 {
			t.Errorf("neighbour GET %s = %d, want 404", p, w.Code)
		}
	}
	if w := e.do("POST", "/api/source", "10.21.0.57", ownerWriteHdr, `{"mode":"local","mapleKey":"`+goodMaple+`"}`); w.Code != 404 {
		t.Errorf("neighbour POST = %d, want 404", w.Code)
	}
	if w := e.do("GET", "/", ownerIP, nil, ""); w.Code != 200 || strings.Contains(w.Body.String(), agentToken) {
		t.Errorf("owner page = %d, or it contains the agent token", w.Code)
	}
	if w := e.do("GET", "/healthz", "10.21.0.57", nil, ""); w.Code != 200 {
		t.Errorf("healthz = %d", w.Code)
	}
}

func TestOwnerWriteRequiresHTTPSAndSameOrigin(t *testing.T) {
	e := newEnv(t, testCredKey, "")
	body := `{"mode":"local","mapleKey":"` + goodMaple + `"}`
	cases := map[string]map[string]string{
		"plain http":   {"X-Forwarded-Proto": "http"},
		"cross origin": {"Origin": "https://evil.example"},
		"no origin":    {"Origin": ""},
		"cross site":   {"Sec-Fetch-Site": "cross-site"},
		"form post":    {"Content-Type": "application/x-www-form-urlencoded"},
	}
	for name, over := range cases {
		h := map[string]string{}
		for k, v := range ownerWriteHdr {
			h[k] = v
		}
		for k, v := range over {
			h[k] = v
		}
		if w := e.do("POST", "/api/source", ownerIP, h, body); w.Code < 400 {
			t.Errorf("%s: got %d, want refusal", name, w.Code)
		}
	}
	if _, err := os.Stat(filepath.Join(e.dir, recordFile)); err == nil {
		t.Fatal("a refused request saved credentials")
	}
}

func TestClientModePassesClientKey(t *testing.T) {
	e := newEnv(t, testCredKey, "")
	if w := e.api("client-own-key"); w.Code != 401 { // fake Maple rejects it
		t.Fatalf("got %d", w.Code)
	}
	if got := e.seen.Load(); got != "Bearer client-own-key" {
		t.Fatalf("upstream saw %q", got)
	}
	if w := e.do("GET", "/v1/other", "10.21.0.57", nil, ""); w.Code != 404 {
		t.Fatalf("unlisted /v1 route = %d", w.Code)
	}
}

func TestLocalSaveSwapRestartAndClientSwitch(t *testing.T) {
	e := newEnv(t, testCredKey, "")

	// A key Maple rejects is not saved and changes nothing.
	if w := e.save(t, `{"mode":"local","mapleKey":"MAPLEbadKEY-0002"}`); w.Code != 422 {
		t.Fatalf("bad key save = %d %s", w.Code, w.Body)
	}
	if st := e.mgr.State(); st.Mode != ModeClient {
		t.Fatalf("mode after failed save = %s", st.Mode)
	}

	if w := e.save(t, `{"mode":"local","mapleKey":"`+goodMaple+`"}`); w.Code != 200 {
		t.Fatalf("good key save = %d %s", w.Code, w.Body)
	}
	raw, _ := os.ReadFile(filepath.Join(e.dir, recordFile))
	if len(raw) == 0 || strings.Contains(string(raw), goodMaple) {
		t.Fatal("record missing or contains the plaintext key")
	}
	if st, _ := os.Stat(filepath.Join(e.dir, recordFile)); st.Mode().Perm() != 0o600 {
		t.Fatalf("record mode %v", st.Mode().Perm())
	}

	// State never returns the key.
	if w := e.do("GET", "/api/state", ownerIP, nil, ""); strings.Contains(w.Body.String(), goodMaple) {
		t.Fatal("state leaks the key")
	}

	// Token gate and swap.
	// Unauthenticated GET /v1/models returns Maple's public list (using the
	// saved key), while inference routes and wrong tokens still get 401.
	if w := e.api(""); w.Code != 200 || !strings.Contains(w.Body.String(), `"gpt-oss-120b"`) {
		t.Fatalf("unauthenticated GET /v1/models = %d %s", w.Code, w.Body)
	}
	if w := e.do("POST", "/v1/chat/completions", "10.21.0.57", nil, `{}`); w.Code != 401 {
		t.Fatalf("unauthenticated POST /v1/chat/completions = %d, want 401", w.Code)
	}
	if w := e.api("wrong"); w.Code != 401 {
		t.Fatalf("wrong token = %d", w.Code)
	}
	if w := e.api(agentToken); w.Code != 200 || e.seen.Load() != "Bearer "+goodMaple {
		t.Fatalf("right token = %d, upstream saw %q", w.Code, e.seen.Load())
	}

	// A fresh nonce per save: saving the same key again changes the record.
	e.save(t, `{"mode":"local","mapleKey":"`+goodMaple+`"}`)
	raw2, _ := os.ReadFile(filepath.Join(e.dir, recordFile))
	if string(raw) == string(raw2) {
		t.Fatal("re-save produced an identical record (nonce reused?)")
	}

	// Restart: the key is loaded from the record.
	e2 := startEnv(t, e.dir, testCredKey, e.maple, e.seen, "")
	if w := e2.api(agentToken); w.Code != 200 {
		t.Fatalf("after restart = %d", w.Code)
	}

	// Another device seed cannot open it.
	e3 := startEnv(t, e.dir, otherKey, e.maple, e.seen, "")
	if st := e3.mgr.State(); st.Status != StatusLocked {
		t.Fatalf("other seed status = %s", st.Status)
	}
	if w := e3.api(agentToken); w.Code != 503 {
		t.Fatalf("locked /v1 = %d", w.Code)
	}

	// Switching to client mode deletes the record.
	if w := e.do("POST", "/api/source/client", ownerIP, ownerWriteHdr, "{}"); w.Code != 200 {
		t.Fatalf("client switch = %d", w.Code)
	}
	if _, err := os.Stat(filepath.Join(e.dir, recordFile)); !os.IsNotExist(err) {
		t.Fatal("record still present after switching to client keys")
	}
}

func TestNoCredentialKeyDisablesSaving(t *testing.T) {
	e := newEnv(t, "", "")
	if w := e.save(t, `{"mode":"local","mapleKey":"`+goodMaple+`"}`); w.Code != 422 {
		t.Fatalf("save without credential key = %d", w.Code)
	}
}

// fakeInfisical serves the v0.167 login and v4 secret routes.
type infisicalFake struct {
	secret   atomic.Value
	down     atomic.Bool
	redirect atomic.Bool
	logins   atomic.Int32
}

func (f *infisicalFake) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.down.Load() {
			w.WriteHeader(503)
			return
		}
		if f.redirect.Load() {
			http.Redirect(w, r, "https://elsewhere.example/steal", http.StatusTemporaryRedirect)
			return
		}
		switch {
		case r.Method == "POST" && r.URL.Path == "/api/v1/auth/universal-auth/login":
			var b map[string]string
			json.NewDecoder(r.Body).Decode(&b)
			f.logins.Add(1)
			if b["clientId"] != "cid" || b["clientSecret"] != "csecret" {
				w.WriteHeader(401)
				io.WriteString(w, `{"message":"Invalid credentials"}`)
				return
			}
			io.WriteString(w, `{"accessToken":"at-1","expiresIn":7200,"accessTokenMaxTTL":7200,"tokenType":"Bearer"}`)
		case r.Method == "GET" && r.URL.Path == "/api/v4/secrets/MAPLE_API_KEY":
			q := r.URL.Query()
			if r.Header.Get("Authorization") != "Bearer at-1" || q.Get("projectId") != "proj" || q.Get("environment") != "prod" || q.Get("secretPath") != "/maple" {
				w.WriteHeader(404)
				io.WriteString(w, `{"message":"Secret not found"}`)
				return
			}
			fmt.Fprintf(w, `{"secret":{"secretKey":"MAPLE_API_KEY","secretValue":%q}}`, f.secret.Load())
		default:
			w.WriteHeader(404)
		}
	})
}

func infisicalBody(loc, url, ca, clientSecret string) string {
	b, _ := json.Marshal(map[string]any{"mode": "infisical", "infisical": map[string]string{
		"location": loc, "url": url, "caPem": ca, "projectId": "proj", "environment": "prod",
		"secretPath": "/maple", "secretName": "MAPLE_API_KEY", "clientId": "cid", "clientSecret": clientSecret,
	}})
	return string(b)
}

func TestInfisicalOnUmbrel(t *testing.T) {
	f := &infisicalFake{}
	f.secret.Store(goodMaple)
	is := httptest.NewServer(f.handler())
	defer is.Close()
	e := newEnv(t, testCredKey, is.URL)

	if w := e.save(t, infisicalBody("umbrel", "", "", "wrong")); w.Code != 422 {
		t.Fatalf("bad identity = %d", w.Code)
	}
	if w := e.save(t, infisicalBody("umbrel", "", "", "csecret")); w.Code != 200 {
		t.Fatalf("save = %d %s", w.Code, w.Body)
	}
	// The refresh triggered by the switch must still have the client
	// secret (regression: the request's wiped copy was once activated).
	before := f.logins.Load()
	time.Sleep(400 * time.Millisecond)
	if st := e.mgr.State(); st.Status != StatusReady || st.LastError != "" || f.logins.Load() <= before {
		t.Fatalf("after save: status %s, lastError %q, refreshed %v", st.Status, st.LastError, f.logins.Load() > before)
	}
	raw, _ := os.ReadFile(filepath.Join(e.dir, recordFile))
	if strings.Contains(string(raw), "csecret") || strings.Contains(string(raw), goodMaple) {
		t.Fatal("record contains plaintext secrets")
	}
	if w := e.api(agentToken); w.Code != 200 || e.seen.Load() != "Bearer "+goodMaple {
		t.Fatalf("swap = %d %q", w.Code, e.seen.Load())
	}

	// Redirects are refused, and a failed switch keeps the working source.
	f.redirect.Store(true)
	if w := e.save(t, infisicalBody("umbrel", "", "", "csecret")); w.Code != 422 || !strings.Contains(w.Body.String(), "redirect") {
		t.Fatalf("redirect = %d %s", w.Code, w.Body)
	}
	f.redirect.Store(false)
	if w := e.api(agentToken); w.Code != 200 {
		t.Fatalf("after failed switch = %d", w.Code)
	}
}

func TestInfisicalOfflineAtStartupRecovers(t *testing.T) {
	f := &infisicalFake{}
	f.secret.Store(goodMaple)
	is := httptest.NewServer(f.handler())
	defer is.Close()
	e := newEnv(t, testCredKey, is.URL)
	if w := e.save(t, infisicalBody("umbrel", "", "", "csecret")); w.Code != 200 {
		t.Fatalf("save = %d", w.Code)
	}

	f.down.Store(true)
	e2 := startEnv(t, e.dir, testCredKey, e.maple, e.seen, is.URL)
	time.Sleep(300 * time.Millisecond)
	if st := e2.mgr.State(); st.Status != StatusUnavailable {
		t.Fatalf("status while down = %s", st.Status)
	}
	if w := e2.api(agentToken); w.Code != 503 {
		t.Fatalf("/v1 while down = %d", w.Code)
	}
	f.down.Store(false)
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) && e2.mgr.State().Status != StatusReady {
		time.Sleep(200 * time.Millisecond)
	}
	if w := e2.api(agentToken); w.Code != 200 {
		t.Fatalf("/v1 after recovery = %d (status %s)", w.Code, e2.mgr.State().Status)
	}
}

func TestInfisicalRemoteTLS(t *testing.T) {
	f := &infisicalFake{}
	f.secret.Store(goodMaple)
	is := httptest.NewTLSServer(f.handler()) // private CA, cert for 127.0.0.1
	defer is.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: is.Certificate().Raw}))
	e := newEnv(t, testCredKey, "")

	if w := e.save(t, infisicalBody("remote", strings.Replace(is.URL, "https", "http", 1), "", "csecret")); w.Code != 422 {
		t.Fatalf("http remote accepted: %d", w.Code)
	}
	if w := e.save(t, infisicalBody("remote", is.URL, "", "csecret")); w.Code != 422 || !strings.Contains(w.Body.String(), "certificate") {
		t.Fatalf("untrusted CA = %d %s", w.Code, w.Body)
	}
	// Right CA, wrong hostname: still refused.
	wrongHost := strings.Replace(is.URL, "127.0.0.1", "localhost", 1)
	if w := e.save(t, infisicalBody("remote", wrongHost, ca, "csecret")); w.Code != 422 {
		t.Fatalf("hostname mismatch accepted: %d %s", w.Code, w.Body)
	}
	if w := e.save(t, infisicalBody("remote", is.URL, ca, "csecret")); w.Code != 200 {
		t.Fatalf("with CA = %d %s", w.Code, w.Body)
	}
	if w := e.api(agentToken); w.Code != 200 {
		t.Fatalf("swap = %d", w.Code)
	}
}

func TestStreamingIsNotBuffered(t *testing.T) {
	e := newEnv(t, testCredKey, "")
	e.save(t, `{"mode":"local","mapleKey":"`+goodMaple+`"}`)
	ts := httptest.NewServer(e.h)
	defer ts.Close()
	req, _ := http.NewRequest("POST", ts.URL+"/v1/chat/completions", strings.NewReader(`{"stream":true}`))
	req.Header.Set("Authorization", "Bearer "+agentToken)
	start := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	line, _ := bufio.NewReader(resp.Body).ReadString('\n')
	if !strings.HasPrefix(line, "data: chunk-0") {
		t.Fatalf("first line %q", line)
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("first chunk after %v: response was buffered", d)
	}
}

func TestOmakaseStylesheet(t *testing.T) {
	e := newEnv(t, testCredKey, "")
	if w := e.do("GET", "/omakase.css", "10.21.0.57", nil, ""); w.Code != 404 {
		t.Fatalf("neighbour GET /omakase.css = %d, want 404", w.Code)
	}
	w := e.do("GET", "/omakase.css", ownerIP, nil, "")
	css := w.Body.String()
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/css") {
		t.Fatalf("owner GET /omakase.css = %d %s", w.Code, w.Header().Get("Content-Type"))
	}
	if strings.Contains(css, "fonts.googleapis.com") {
		t.Fatal("stylesheet still imports Google Fonts")
	}
	for _, want := range []string{".om-app", ".om-canvas", `[data-theme="dark"]`, `[data-theme="auto"]`} {
		if !strings.Contains(css, want) {
			t.Fatalf("stylesheet lacks %s", want)
		}
	}
	page := e.do("GET", "/", ownerIP, nil, "")
	if csp := page.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "style-src 'self'") || strings.Contains(csp, "googleapis") {
		t.Fatalf("CSP = %q", csp)
	}
	body := page.Body.String()
	for _, want := range []string{`href="/omakase.css"`, `data-theme-opt="light"`, `data-theme-opt="dark"`, `data-theme-opt="auto"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("page lacks %s", want)
		}
	}
}

func TestUnauthenticatedModelsInClientModeAndUI(t *testing.T) {
	e := newEnv(t, testCredKey, "")
	var calls atomic.Int32
	e.mgr.SetAnonymousModelsFetcher(func(ctx context.Context) ([]byte, error) {
		calls.Add(1)
		return []byte(`{"object":"list","data":[{"id":"deepseek-v4-1-flash"},{"id":"gpt-oss-120b"}]}`), nil
	})

	// Unauthenticated GET /v1/models works in client mode (both absent and empty Bearer).
	w := e.api("")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"deepseek-v4-1-flash"`) {
		t.Fatalf("unauthenticated /v1/models = %d %s", w.Code, w.Body)
	}
	w2 := e.do("GET", "/v1/models", "10.21.0.57", map[string]string{"Authorization": "Bearer "}, "")
	if w2.Code != 200 || !strings.Contains(w2.Body.String(), `"gpt-oss-120b"`) {
		t.Fatalf("empty Bearer /v1/models = %d %s", w2.Code, w2.Body)
	}
	// Cache should have coalesced the second request without another fetch.
	if got := calls.Load(); got != 1 {
		t.Fatalf("anonymous fetcher called %d times, want 1", got)
	}

	// Owner UI /api/models also lists models in client mode (unverified).
	uiResp := e.do("GET", "/api/models", ownerIP, nil, "")
	if uiResp.Code != 200 {
		t.Fatalf("/api/models in client mode = %d %s", uiResp.Code, uiResp.Body)
	}
	var parsed struct {
		Models   []string `json:"models"`
		Verified bool     `json:"verified"`
	}
	if err := json.Unmarshal(uiResp.Body.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Verified || len(parsed.Models) != 2 || parsed.Models[0] != "deepseek-v4-1-flash" {
		t.Fatalf("unexpected /api/models payload: %+v", parsed)
	}

	// Explicit invalid credential on GET /v1/models is still rejected (forwarded to Maple).
	if w := e.api("bad-client-key"); w.Code != 401 {
		t.Fatalf("bad client key = %d, want 401", w.Code)
	}

	// Non-GET on /v1/models and other /v1 routes are NOT served anonymously.
	if w := e.do("POST", "/v1/models", "10.21.0.57", nil, ""); w.Code != 401 {
		t.Fatalf("POST /v1/models without auth = %d, want 401", w.Code)
	}
}

func TestPublicModelsCacheStaleFallbackAndSavedMode(t *testing.T) {
	e := newEnv(t, testCredKey, "")
	now := time.Now()
	e.mgr.modelsCache.now = func() time.Time { return now }

	var fail atomic.Bool
	e.mgr.SetAnonymousModelsFetcher(func(ctx context.Context) ([]byte, error) {
		if fail.Load() {
			return nil, fmt.Errorf("upstream down")
		}
		return []byte(`{"object":"list","data":[{"id":"m1"}]}`), nil
	})

	if w := e.api(""); w.Code != 200 || !strings.Contains(w.Body.String(), `"m1"`) {
		t.Fatalf("initial fetch = %d %s", w.Code, w.Body)
	}

	// Expire cache and simulate failure: stale cached response is served.
	now = now.Add(DefaultModelsCacheTTL + time.Second)
	fail.Store(true)
	if w := e.api(""); w.Code != 200 || !strings.Contains(w.Body.String(), `"m1"`) {
		t.Fatalf("stale fallback = %d %s", w.Code, w.Body)
	}

	// Saving a local key warms the cache with Maple Proxy's response and /api/models reports verified=true.
	if w := e.save(t, `{"mode":"local","mapleKey":"`+goodMaple+`"}`); w.Code != 200 {
		t.Fatalf("save = %d %s", w.Code, w.Body)
	}
	uiResp := e.do("GET", "/api/models", ownerIP, nil, "")
	if uiResp.Code != 200 || !strings.Contains(uiResp.Body.String(), `"verified":true`) {
		t.Fatalf("/api/models in saved mode = %d %s", uiResp.Code, uiResp.Body)
	}
}
