package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const (
	DefaultMapleBackendURL = "https://enclave.trymaple.ai"
	DefaultMaplePCR0Env    = "production"
	DefaultMapleModelsBin  = "/maple-models"
	DefaultModelsCacheTTL  = 5 * time.Minute
	maxModelsBodyBytes     = 4 << 20
)

// ModelsFetcher returns the raw OpenAI-compatible JSON body of Maple's
// /v1/models endpoint without requiring a client API key.
type ModelsFetcher func(ctx context.Context) ([]byte, error)

// ExecModelsFetcher runs the bundled maple-models helper binary, which
// performs an attested Transport V2 handshake with Maple's enclave and
// fetches GET /v1/models anonymously. No secrets are passed in its environment.
func ExecModelsFetcher(bin, backendURL, pcr0Env string) ModelsFetcher {
	bin = strings.TrimSpace(bin)
	backendURL = strings.TrimSpace(backendURL)
	if backendURL == "" {
		backendURL = DefaultMapleBackendURL
	}
	pcr0Env = strings.TrimSpace(pcr0Env)
	if pcr0Env == "" {
		pcr0Env = DefaultMaplePCR0Env
	}
	return func(ctx context.Context) ([]byte, error) {
		if bin == "" {
			return nil, errors.New("anonymous models helper is not configured")
		}
		cmd := exec.CommandContext(ctx, bin)
		cmd.Env = cleanModelsEnv(backendURL, pcr0Env)
		var stdout, stderr cappedBuffer
		stdout.limit = maxModelsBodyBytes
		stderr.limit = 8 << 10
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			msg := strings.TrimSpace(stderr.String())
			if msg == "" {
				return nil, fmt.Errorf("anonymous models fetch failed: %w", err)
			}
			return nil, fmt.Errorf("anonymous models fetch failed: %s", truncate(msg, 200))
		}
		raw := stdout.Bytes()
		if _, err := parseModelsJSON(raw); err != nil {
			return nil, err
		}
		return raw, nil
	}
}

func cleanModelsEnv(backendURL, pcr0Env string) []string {
	out := []string{
		"MAPLE_BACKEND_URL=" + backendURL,
		"MAPLE_PCR0_ENVIRONMENT=" + pcr0Env,
	}
	for _, k := range []string{"PATH", "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"} {
		if v, ok := os.LookupEnv(k); ok && v != "" {
			out = append(out, k+"="+v)
		}
	}
	return out
}

type cappedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	rem := c.limit - c.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			c.buf.Write(p)
		} else {
			c.buf.Write(p[:rem])
		}
	}
	return len(p), nil
}

func (c *cappedBuffer) Bytes() []byte  { return append([]byte(nil), c.buf.Bytes()...) }
func (c *cappedBuffer) String() string { return c.buf.String() }

func parseModelsJSON(raw []byte) ([]Model, error) {
	var out struct {
		Data []Model `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.Data == nil {
		return nil, errors.New("unexpected model list")
	}
	return out.Data, nil
}

// modelsCache keeps a short-lived copy of Maple's public /v1/models JSON and
// coalesces concurrent refreshes so unauthenticated callers cannot trigger a
// burst of upstream handshakes.
type modelsCache struct {
	ttl      time.Duration
	now      func() time.Time
	mu       sync.Mutex
	raw      []byte
	at       time.Time
	inflight *modelsCall
}

type modelsCall struct {
	done chan struct{}
	raw  []byte
	err  error
}

func newModelsCache(ttl time.Duration) *modelsCache {
	if ttl <= 0 {
		ttl = DefaultModelsCacheTTL
	}
	return &modelsCache{ttl: ttl, now: time.Now}
}

func (c *modelsCache) Set(raw []byte) {
	if len(raw) == 0 {
		return
	}
	cp := append([]byte(nil), raw...)
	c.mu.Lock()
	c.raw = cp
	c.at = c.now()
	c.mu.Unlock()
}

func (c *modelsCache) Get(ctx context.Context, fetch func(context.Context) ([]byte, error)) ([]byte, error) {
	c.mu.Lock()
	if len(c.raw) > 0 && c.now().Sub(c.at) < c.ttl {
		cp := append([]byte(nil), c.raw...)
		c.mu.Unlock()
		return cp, nil
	}
	if c.inflight != nil {
		call := c.inflight
		c.mu.Unlock()
		select {
		case <-call.done:
			if call.err != nil {
				return nil, call.err
			}
			return append([]byte(nil), call.raw...), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	call := &modelsCall{done: make(chan struct{})}
	c.inflight = call
	stale := append([]byte(nil), c.raw...)
	c.mu.Unlock()

	go func() {
		fctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		raw, err := fetch(fctx)
		cancel()

		c.mu.Lock()
		if err == nil && len(raw) > 0 {
			cp := append([]byte(nil), raw...)
			c.raw = cp
			c.at = c.now()
			call.raw = cp
		} else if len(stale) > 0 {
			log.Printf("public models refresh failed, serving cached list: %v", err)
			call.raw = stale
		} else {
			if err == nil {
				err = io.ErrUnexpectedEOF
			}
			call.err = err
		}
		c.inflight = nil
		close(call.done)
		c.mu.Unlock()
	}()

	select {
	case <-call.done:
		if call.err != nil {
			return nil, call.err
		}
		return append([]byte(nil), call.raw...), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
