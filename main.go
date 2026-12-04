// Command maple-proxy-umbrel fronts Maple Proxy on umbrelOS. It serves the
// owner's setup page, keeps the chosen Maple key in memory, and forwards the
// OpenAI-compatible /v1 routes with that key.
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

var version = "dev"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck())
	}
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(version)
		return
	}
	log.SetFlags(log.LstdFlags | log.LUTC)

	listen := env("LISTEN_ADDR", ":8080")
	upstream := env("MAPLE_UPSTREAM", "http://yakitori-maple-proxy_proxy_1:8080")
	dataDir := env("DATA_DIR", "/data")
	ownerIP := env("OWNER_SOURCE_IP", "10.21.0.1")
	onUmbrel := env("INFISICAL_ON_UMBREL_URL", DefaultInfisicalOnUmbrelURL)
	modelsBin := env("MAPLE_MODELS_BIN", DefaultMapleModelsBin)
	backendURL := env("MAPLE_BACKEND_URL", DefaultMapleBackendURL)
	pcr0Env := env("MAPLE_PCR0_ENVIRONMENT", DefaultMaplePCR0Env)

	// Both secrets arrive as files (Compose secrets), so neither shows up in
	// the container's environment or `docker inspect`.
	credKey := readSecret(env("CREDENTIAL_KEY_FILE", "/run/secrets/credential_key"))
	agentToken := readSecret(env("AGENT_TOKEN_FILE", "/run/secrets/agent_token"))

	store := NewStore(dataDir, credKey)
	if !store.HasKey() {
		log.Printf("warning: credential key unavailable; saving a key is disabled, client keys still work")
	}
	if agentToken == "" {
		log.Printf("warning: agent token unavailable; saved keys cannot be used until it is")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	mgr := NewManager(store, upstream, onUmbrel)
	mgr.SetAnonymousModelsFetcher(ExecModelsFetcher(modelsBin, backendURL, pcr0Env))
	mgr.Start(ctx)

	srv, err := NewServer(mgr, upstream, agentToken, ownerIP)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	hs := &http.Server{
		Addr:              listen,
		Handler:           accessLog(srv.Handler()),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
		// No write timeout: streamed completions can run for a long time.
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		hs.Shutdown(sctx)
	}()
	log.Printf("maple-proxy-umbrel %s listening on %s, upstream %s", version, listen, upstream)
	if err := hs.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("listen: %v", err)
	}
}

func env(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
}

func readSecret(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func healthcheck() int {
	addr := env("LISTEN_ADDR", ":8080")
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://" + addr + "/healthz")
	if err != nil {
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
