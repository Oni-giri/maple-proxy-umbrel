package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Status of the active key source.
const (
	StatusReady       = "ready"       // a Maple key is held in memory
	StatusClient      = "client"      // client mode: nothing to hold
	StatusUnavailable = "unavailable" // Infisical could not be read yet; retrying
	StatusLocked      = "locked"      // saved record cannot be decrypted here
)

var mapleKeyPattern = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]{8,512}$`)

// Manager owns the active key source and the decrypted key, which is held
// only in this process's memory.
type Manager struct {
	store       *Store
	upstream    string // Maple Proxy base URL
	onUmbrelURL string
	httpc       *http.Client
	anonFetch   ModelsFetcher
	modelsCache *modelsCache

	mu        sync.RWMutex
	cfg       *SourceConfig // active config (nil = client mode)
	key       string        // active Maple key, "" when not ready
	status    string
	lastError string
	checkedAt time.Time
	gen       uint64 // bumps on every switch; stale refreshes are dropped

	saveMu sync.Mutex    // one test-and-save at a time
	wake   chan struct{} // nudges the refresh loop after a switch
}

func NewManager(store *Store, upstream, onUmbrelURL string) *Manager {
	return &Manager{
		store:       store,
		upstream:    strings.TrimRight(upstream, "/"),
		onUmbrelURL: onUmbrelURL,
		httpc:       &http.Client{Timeout: 30 * time.Second},
		modelsCache: newModelsCache(DefaultModelsCacheTTL),
		status:      StatusClient,
		wake:        make(chan struct{}, 1),
	}
}

// SetAnonymousModelsFetcher installs the fallback fetcher used to list Maple
// models without an API key (e.g. in client mode).
func (m *Manager) SetAnonymousModelsFetcher(fn ModelsFetcher) {
	m.mu.Lock()
	m.anonFetch = fn
	m.mu.Unlock()
}

// Start loads the saved source and, for Infisical, keeps the key fresh.
func (m *Manager) Start(ctx context.Context) {
	cfg, err := m.store.Load()
	switch {
	case errors.Is(err, ErrLocked):
		m.set(nil, "", StatusLocked, "Saved credentials cannot be decrypted on this device. Choose a key source again.")
		log.Printf("key source: locked (saved record cannot be decrypted)")
	case err != nil:
		m.set(nil, "", StatusLocked, "Saved credentials could not be read.")
		log.Printf("key source: %v", err)
	case cfg == nil || cfg.Mode == ModeClient:
		m.set(nil, "", StatusClient, "")
		log.Printf("key source: clients send their own Maple key")
	case cfg.Mode == ModeLocal:
		m.set(cfg, cfg.MapleKey, StatusReady, "")
		log.Printf("key source: saved on this Umbrel")
	case cfg.Mode == ModeInfisical:
		m.set(cfg, "", StatusUnavailable, "Reading the key from Infisical…")
		log.Printf("key source: Infisical (%s)", cfg.Infisical.Location)
	default:
		m.set(nil, "", StatusLocked, "Saved credentials have an unknown format.")
	}
	go m.refreshLoop(ctx)
}

func (m *Manager) set(cfg *SourceConfig, key, status, lastErr string) {
	m.mu.Lock()
	m.cfg, m.key, m.status, m.lastError = cfg, key, status, lastErr
	m.checkedAt = time.Now()
	m.gen++
	m.mu.Unlock()
}

// refreshLoop reads the key from Infisical at startup (retrying with
// backoff while it is unavailable) and every 10 minutes after that, so a
// rotated key is picked up. A failed refresh keeps the last good key.
func (m *Manager) refreshLoop(ctx context.Context) {
	delay := 2 * time.Second
	for {
		m.mu.RLock()
		cfg, gen, hasKey := m.cfg, m.gen, m.key != ""
		m.mu.RUnlock()
		wait := 10 * time.Minute
		if cfg != nil && cfg.Mode == ModeInfisical {
			cctx, cancel := context.WithTimeout(ctx, 45*time.Second)
			key, err := m.fetchInfisical(cctx, cfg.Infisical)
			cancel()
			m.mu.Lock()
			if m.gen == gen { // no switch happened meanwhile
				m.checkedAt = time.Now()
				if err != nil {
					m.lastError = err.Error()
					if !hasKey {
						m.status = StatusUnavailable
						wait = delay
						delay = min(delay*2, 5*time.Minute)
					}
					log.Printf("key source: Infisical refresh failed: %v", err)
				} else {
					m.key, m.status, m.lastError = key, StatusReady, ""
					delay = 2 * time.Second
				}
			} else {
				wait = 0
			}
			m.mu.Unlock()
		}
		if wait > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			case <-m.wakeup():
			}
		}
	}
}

func (m *Manager) wakeup() <-chan struct{} { return m.wake }

func (m *Manager) poke() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (m *Manager) fetchInfisical(ctx context.Context, ic *InfisicalConfig) (string, error) {
	c, err := NewInfisicalClient(ic, m.onUmbrelURL)
	if err != nil {
		return "", err
	}
	key, err := c.FetchSecret(ctx, ic)
	if err != nil {
		return "", err
	}
	if !mapleKeyPattern.MatchString(key) {
		return "", errors.New("the Infisical secret does not look like a Maple API key")
	}
	return key, nil
}

// ActiveKey returns the key to inject, and whether the app is in client mode.
func (m *Manager) ActiveKey() (key string, clientMode bool, status string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.key, m.cfg == nil && m.status == StatusClient, m.status
}

// StateView is what the owner page sees. It never contains secret values.
type StateView struct {
	Mode          string         `json:"mode"`
	Status        string         `json:"status"`
	LastError     string         `json:"lastError,omitempty"`
	CheckedAt     time.Time      `json:"checkedAt"`
	CanSave       bool           `json:"canSave"`
	Infisical     *InfisicalView `json:"infisical,omitempty"`
	OnUmbrelURL   string         `json:"infisicalOnUmbrelUrl"`
	AgentTokenSet bool           `json:"agentTokenSet"`
}

type InfisicalView struct {
	Location    string `json:"location"`
	URL         string `json:"url,omitempty"`
	CustomCA    bool   `json:"customCa"`
	ProjectID   string `json:"projectId"`
	Environment string `json:"environment"`
	SecretPath  string `json:"secretPath"`
	SecretName  string `json:"secretName"`
}

func (m *Manager) State() StateView {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v := StateView{
		Mode: ModeClient, Status: m.status, LastError: m.lastError,
		CheckedAt: m.checkedAt, CanSave: m.store.HasKey(), OnUmbrelURL: m.onUmbrelURL,
	}
	if m.cfg != nil {
		v.Mode = m.cfg.Mode
		if ic := m.cfg.Infisical; ic != nil {
			v.Infisical = &InfisicalView{
				Location: ic.Location, URL: ic.URL, CustomCA: strings.TrimSpace(ic.CAPEM) != "",
				ProjectID: ic.ProjectID, Environment: ic.Environment, SecretPath: ic.SecretPath, SecretName: ic.SecretName,
			}
		}
	}
	return v
}

// TestAndSave resolves the candidate's key, proves it by listing Maple
// models, and only then persists and activates it. Any failure leaves the
// current configuration active and untouched.
func (m *Manager) TestAndSave(ctx context.Context, cand *SourceConfig) (int, error) {
	m.saveMu.Lock()
	defer m.saveMu.Unlock()
	if !m.store.HasKey() {
		return 0, errors.New("this device's credential key is unavailable, so nothing can be saved; clients can still send their own Maple key")
	}
	var key string
	switch cand.Mode {
	case ModeLocal:
		cand.Infisical = nil
		key = strings.TrimSpace(cand.MapleKey)
		if !mapleKeyPattern.MatchString(key) {
			return 0, errors.New("that does not look like a Maple API key")
		}
		cand.MapleKey = key
	case ModeInfisical:
		cand.MapleKey = ""
		ic := cand.Infisical
		if ic == nil {
			return 0, errors.New("missing Infisical settings")
		}
		trimInfisical(ic)
		if ic.Location == InfisicalOnUmbrel {
			ic.URL, ic.CAPEM = "", ""
		}
		k, err := m.fetchInfisical(ctx, ic)
		if err != nil {
			return 0, err
		}
		key = k
	default:
		return 0, errors.New("unknown key source")
	}
	n, err := m.ListModels(ctx, key)
	if err != nil {
		return 0, fmt.Errorf("Maple did not accept the key: %w", err)
	}
	// Activate a private copy: the caller wipes its request-scoped secrets.
	saved := cloneConfig(cand)
	if err := m.store.Save(saved); err != nil {
		return 0, fmt.Errorf("saving failed, nothing changed: %w", err)
	}
	m.set(saved, key, StatusReady, "")
	m.poke()
	log.Printf("key source: switched to %s after a successful model check", cand.Mode)
	return n, nil
}

// UseClientMode deletes any saved credentials.
func (m *Manager) UseClientMode() error {
	m.saveMu.Lock()
	defer m.saveMu.Unlock()
	if err := m.store.Delete(); err != nil {
		return fmt.Errorf("could not remove saved credentials: %w", err)
	}
	m.set(nil, "", StatusClient, "")
	m.poke()
	log.Printf("key source: switched to client keys; saved credentials removed")
	return nil
}

func cloneConfig(c *SourceConfig) *SourceConfig {
	out := *c
	if c.Infisical != nil {
		ic := *c.Infisical
		out.Infisical = &ic
	}
	return &out
}

func trimInfisical(ic *InfisicalConfig) {
	for _, p := range []*string{&ic.Location, &ic.URL, &ic.ProjectID, &ic.Environment, &ic.SecretPath, &ic.SecretName, &ic.ClientID, &ic.ClientSecret} {
		*p = strings.TrimSpace(*p)
	}
}

// Model is one entry of Maple's model list.
type Model struct {
	ID string `json:"id"`
}

// ListModels calls Maple Proxy's /v1/models with key and returns the count.
func (m *Manager) ListModels(ctx context.Context, key string) (int, error) {
	ms, err := m.Models(ctx, key)
	return len(ms), err
}

func (m *Manager) Models(ctx context.Context, key string) ([]Model, error) {
	_, ms, err := m.ModelsRaw(ctx, key)
	return ms, err
}

// ModelsRaw calls Maple Proxy's /v1/models with key and returns both the raw
// JSON payload and the parsed model IDs. Successful responses also warm the
// public models cache.
func (m *Manager) ModelsRaw(ctx context.Context, key string) ([]byte, []Model, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.upstream+"/v1/models", nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := m.httpc.Do(req)
	if err != nil {
		return nil, nil, errors.New("Maple Proxy did not answer")
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxModelsBodyBytes))
	var out struct {
		Data  []Model `json:"data"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(data, &out)
	if resp.StatusCode != http.StatusOK {
		msg := ""
		if out.Error != nil {
			msg = out.Error.Message
		}
		return nil, nil, fmt.Errorf("HTTP %d%s", resp.StatusCode, suffix(truncate(redact(msg, key), 200)))
	}
	if out.Data == nil {
		return nil, nil, errors.New("unexpected model list")
	}
	m.modelsCache.Set(data)
	return data, out.Data, nil
}

// PublicModelsRaw returns Maple's OpenAI-compatible /v1/models JSON without
// requiring a caller credential. When a saved Maple key is active it queries
// Maple Proxy directly; otherwise it falls back to the anonymous attested
// fetcher. Results are cached briefly in memory.
func (m *Manager) PublicModelsRaw(ctx context.Context) ([]byte, error) {
	return m.modelsCache.Get(ctx, func(fctx context.Context) ([]byte, error) {
		key, clientMode, _ := m.ActiveKey()
		m.mu.RLock()
		anon := m.anonFetch
		m.mu.RUnlock()
		if !clientMode && key != "" {
			raw, _, err := m.ModelsRaw(fctx, key)
			if err == nil {
				return raw, nil
			}
			if anon == nil {
				return nil, err
			}
			log.Printf("public models fetch via saved key failed, falling back to anonymous fetch: %v", err)
		}
		if anon == nil {
			return nil, errors.New("Maple model listing without a key is unavailable")
		}
		raw, err := anon(fctx)
		if err != nil {
			return nil, err
		}
		if _, err := parseModelsJSON(raw); err != nil {
			return nil, err
		}
		return raw, nil
	})
}

// PublicModels returns the parsed model IDs from PublicModelsRaw.
func (m *Manager) PublicModels(ctx context.Context) ([]Model, error) {
	raw, err := m.PublicModelsRaw(ctx)
	if err != nil {
		return nil, err
	}
	return parseModelsJSON(raw)
}

func redact(s, secret string) string {
	if secret == "" {
		return s
	}
	return strings.ReplaceAll(s, secret, "[redacted]")
}
