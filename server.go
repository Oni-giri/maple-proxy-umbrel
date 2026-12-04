package main

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"
)

//go:embed ui/index.html ui/omakase/css/omakase.css
var uiFS embed.FS

// omakaseCSS is the vendored Omakase stylesheet (ui/omakase, see VERSION)
// without its Google Fonts import: the owner's browser should not contact
// Google from a privacy tool's page. The fonts fall back to a local Inter or
// the system font.
var omakaseCSS = func() []byte {
	b, err := uiFS.ReadFile("ui/omakase/css/omakase.css")
	if err != nil {
		panic(err)
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "@import") && strings.Contains(line, "fonts.googleapis.com") {
			continue
		}
		out = append(out, line)
	}
	return []byte(strings.Join(out, "\n"))
}()

// The OpenAI-compatible routes Maple Proxy serves at 0.5.1. Everything else
// under /v1 is a 404 here, matching the gateway whitelist exactly.
var apiRoutes = map[string]bool{
	"/v1/models":           true,
	"/v1/chat/completions": true,
	"/v1/embeddings":       true,
	"/v1/systemone":        true,
}

type Server struct {
	mgr        *Manager
	agentToken string
	ownerIP    net.IP
	proxy      *httputil.ReverseProxy
}

func NewServer(mgr *Manager, upstream, agentToken, ownerIP string) (*Server, error) {
	u, err := url.Parse(upstream)
	if err != nil {
		return nil, err
	}
	s := &Server{mgr: mgr, agentToken: strings.TrimSpace(agentToken), ownerIP: net.ParseIP(strings.TrimSpace(ownerIP))}
	s.proxy = &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(u)
			r.Out.Host = u.Host
			// Header swap is done in serveAPI; never forward gateway or
			// cookie headers to the proxy.
			r.Out.Header.Del("Cookie")
		},
		FlushInterval: -1, // stream chunks as they arrive
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			writeAPIError(w, http.StatusBadGateway, "Maple Proxy did not answer.", "server_error", "")
		},
	}
	return s, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "ok")
	})
	mux.HandleFunc("/v1/", s.serveAPI)
	mux.Handle("GET /{$}", s.owner(http.HandlerFunc(s.servePage)))
	mux.Handle("GET /omakase.css", s.owner(http.HandlerFunc(serveCSS)))
	mux.Handle("GET /api/state", s.owner(http.HandlerFunc(s.serveState)))
	mux.Handle("GET /api/models", s.owner(http.HandlerFunc(s.serveModels)))
	mux.Handle("POST /api/source", s.owner(s.ownerWrite(http.HandlerFunc(s.serveSave))))
	mux.Handle("POST /api/source/client", s.owner(s.ownerWrite(http.HandlerFunc(s.serveClientMode))))
	mux.HandleFunc("/", http.NotFound)
	return securityHeaders(mux)
}

// owner admits only requests that came through Umbrel's app gateway, which
// enforced the Umbrel login (these paths are not whitelisted). On umbrelOS
// 2.x the gateway runs inside umbreld on the host, so its requests reach
// this container from the Docker bridge address; other apps on the shared
// network connect from their own addresses and get a 404.
func (s *Server) owner(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil || s.ownerIP == nil || !net.ParseIP(host).Equal(s.ownerIP) {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ownerWrite additionally requires HTTPS (as reported by the gateway, which
// is the only caller admitted by owner), a same-origin JSON request, so a
// page on another site cannot drive these endpoints with the owner's cookie.
func (s *Server) ownerWrite(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "Open this page over https:// to change the key source."})
			return
		}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "Expected JSON."})
			return
		}
		if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "Cross-site request refused."})
			return
		}
		origin := r.Header.Get("Origin")
		host := r.Header.Get("X-Forwarded-Host")
		if host == "" {
			host = r.Host
		}
		if origin == "" || !strings.EqualFold(origin, "https://"+host) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "Cross-site request refused."})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) serveAPI(w http.ResponseWriter, r *http.Request) {
	if !apiRoutes[r.URL.Path] {
		writeAPIError(w, http.StatusNotFound, "Not found.", "invalid_request_error", "")
		return
	}
	// Allow unauthenticated GET /v1/models so OpenAI clients and model pickers
	// can discover Maple's public model list without sending an API key. Any
	// request that includes credentials still goes through normal validation.
	if r.Method == http.MethodGet && r.URL.Path == "/v1/models" && !hasAuthCredential(r.Header.Get("Authorization")) {
		s.servePublicModels(w, r)
		return
	}
	key, clientMode, status := s.mgr.ActiveKey()
	if clientMode {
		// Upstream's per-request mode: the client's own Maple key passes
		// through; Maple Proxy holds no default key and rejects requests
		// without one.
		s.proxy.ServeHTTP(w, r)
		return
	}
	if s.agentToken == "" || !tokenMatches(r.Header.Get("Authorization"), s.agentToken) {
		writeAPIError(w, http.StatusUnauthorized,
			"Invalid access token. Use the app password umbrelOS shows for Maple Proxy as the API key.",
			"invalid_request_error", "invalid_api_key")
		return
	}
	if key == "" {
		msg := "The Maple key source is not ready yet. Check the Maple Proxy page on your Umbrel."
		if status == StatusLocked {
			msg = "The saved Maple key cannot be decrypted on this device. Choose a key source again on the Maple Proxy page."
		}
		writeAPIError(w, http.StatusServiceUnavailable, msg, "server_error", "")
		return
	}
	r.Header.Set("Authorization", "Bearer "+key)
	s.proxy.ServeHTTP(w, r)
}

func hasAuthCredential(header string) bool {
	h := strings.TrimSpace(header)
	if h == "" || strings.EqualFold(h, "Bearer") {
		return false
	}
	return true
}

func (s *Server) servePublicModels(w http.ResponseWriter, r *http.Request) {
	raw, err := s.mgr.PublicModelsRaw(r.Context())
	if err != nil {
		writeAPIError(w, http.StatusBadGateway, "Could not fetch models from Maple.", "server_error", "")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	w.Write(raw)
}

func tokenMatches(header, token string) bool {
	const p = "Bearer "
	if len(header) <= len(p) || !strings.EqualFold(header[:len(p)], p) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(header[len(p):]), []byte(token)) == 1
}

func (s *Server) servePage(w http.ResponseWriter, r *http.Request) {
	b, err := uiFS.ReadFile("ui/index.html")
	if err != nil {
		http.Error(w, "missing page", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(b)
}

func serveCSS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Write(omakaseCSS)
}

func (s *Server) serveState(w http.ResponseWriter, r *http.Request) {
	v := s.mgr.State()
	v.AgentTokenSet = s.agentToken != ""
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) serveModels(w http.ResponseWriter, r *http.Request) {
	key, clientMode, _ := s.mgr.ActiveKey()
	var (
		models   []Model
		err      error
		verified bool
	)
	if !clientMode && key != "" {
		models, err = s.mgr.Models(r.Context(), key)
		verified = err == nil
	} else {
		models, err = s.mgr.PublicModels(r.Context())
	}
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	ids := make([]string, 0, len(models))
	for _, m := range models {
		ids = append(ids, m.ID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"models": ids, "verified": verified})
}

func (s *Server) serveSave(w http.ResponseWriter, r *http.Request) {
	var cand SourceConfig
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cand); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request."})
		return
	}
	n, err := s.mgr.TestAndSave(r.Context(), &cand)
	wipeConfig(&cand)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "models": n})
}

func (s *Server) serveClientMode(w http.ResponseWriter, r *http.Request) {
	if err := s.mgr.UseClientMode(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// wipeConfig drops request-scoped copies of secrets (best effort; Go
// strings are immutable, so this only releases references).
func wipeConfig(c *SourceConfig) {
	c.MapleKey = ""
	if c.Infisical != nil {
		c.Infisical.ClientSecret = ""
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeAPIError(w http.ResponseWriter, code int, msg, typ, errCode string) {
	e := map[string]any{"message": msg, "type": typ}
	if errCode != "" {
		e["code"] = errCode
	}
	writeJSON(w, code, map[string]any{"error": e})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		if !strings.HasPrefix(r.URL.Path, "/v1/") {
			h.Set("X-Frame-Options", "DENY")
			h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		}
		next.ServeHTTP(w, r)
	})
}

// accessLog records method, path, status and duration only: never headers,
// query strings or bodies.
func accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &statusWriter{ResponseWriter: w, code: 200}
		next.ServeHTTP(rw, r)
		if r.URL.Path != "/healthz" {
			log.Printf("%s %s %d %s", r.Method, r.URL.Path, rw.code, time.Since(start).Round(time.Millisecond))
		}
	})
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (s *statusWriter) WriteHeader(c int) { s.code = c; s.ResponseWriter.WriteHeader(c) }
func (s *statusWriter) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }
