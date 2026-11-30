package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultInfisicalOnUmbrelURL is the yakitori-infisical backend on the
// shared Docker network (APP_HOST/APP_PORT in that package's compose).
const DefaultInfisicalOnUmbrelURL = "http://yakitori-infisical_backend_1:8080"

// InfisicalClient reads one secret with a Universal Auth machine identity.
// API contract checked against Infisical v0.167.15:
//
//	POST /api/v1/auth/universal-auth/login {clientId, clientSecret}
//	  -> {accessToken, expiresIn, accessTokenMaxTTL, tokenType:"Bearer"}
//	GET  /api/v4/secrets/{secretName}?projectId&environment&secretPath
//	  -> {secret: {secretValue, ...}}
type InfisicalClient struct {
	base string
	http *http.Client
}

// NewInfisicalClient validates cfg and builds a client.
//   - On this Umbrel: the fixed internal HTTP address, no proxy.
//   - Remote: https only, system roots plus an optional CA, hostname always
//     verified.
//
// Redirects are never followed, so credentials only go to the chosen backend.
func NewInfisicalClient(cfg *InfisicalConfig, onUmbrelURL string) (*InfisicalClient, error) {
	if cfg == nil {
		return nil, errors.New("missing Infisical settings")
	}
	for name, v := range map[string]string{
		"project ID": cfg.ProjectID, "environment": cfg.Environment,
		"secret name": cfg.SecretName, "client ID": cfg.ClientID, "client secret": cfg.ClientSecret,
	} {
		if strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("Infisical %s is required", name)
		}
	}
	tr := &http.Transport{
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		MaxIdleConns:          4,
		IdleConnTimeout:       60 * time.Second,
	}
	var base string
	switch cfg.Location {
	case InfisicalOnUmbrel:
		base = onUmbrelURL
		tr.Proxy = nil // straight over the Docker network
	case InfisicalRemote:
		u, err := url.Parse(strings.TrimSpace(cfg.URL))
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return nil, errors.New("the Infisical URL must be a plain https:// address, for example https://infisical.example.com")
		}
		base = strings.TrimRight(u.Scheme+"://"+u.Host+u.EscapedPath(), "/")
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if pem := strings.TrimSpace(cfg.CAPEM); pem != "" {
			if !roots.AppendCertsFromPEM([]byte(pem)) {
				return nil, errors.New("the CA certificate is not a valid PEM certificate")
			}
		}
		tr.Proxy = http.ProxyFromEnvironment
		tr.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	default:
		return nil, errors.New("choose where Infisical runs")
	}
	return &InfisicalClient{
		base: base,
		http: &http.Client{
			Transport: tr,
			Timeout:   30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// FetchSecret logs in and returns the secret's value.
func (c *InfisicalClient) FetchSecret(ctx context.Context, cfg *InfisicalConfig) (string, error) {
	body, _ := json.Marshal(map[string]string{"clientId": cfg.ClientID, "clientSecret": cfg.ClientSecret})
	var login struct {
		AccessToken string `json:"accessToken"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/auth/universal-auth/login", "", bytes.NewReader(body), &login); err != nil {
		return "", fmt.Errorf("Infisical login failed: %w", err)
	}
	if login.AccessToken == "" {
		return "", errors.New("Infisical login failed: no access token in the response")
	}
	path := cfg.SecretPath
	if strings.TrimSpace(path) == "" {
		path = "/"
	}
	q := url.Values{}
	q.Set("projectId", cfg.ProjectID)
	q.Set("environment", cfg.Environment)
	q.Set("secretPath", path)
	q.Set("viewSecretValue", "true")
	q.Set("expandSecretReferences", "true")
	q.Set("includeImports", "true")
	var res struct {
		Secret struct {
			SecretValue string `json:"secretValue"`
		} `json:"secret"`
	}
	p := "/api/v4/secrets/" + url.PathEscape(cfg.SecretName) + "?" + q.Encode()
	if err := c.do(ctx, http.MethodGet, p, login.AccessToken, nil, &res); err != nil {
		return "", fmt.Errorf("reading the secret from Infisical failed: %w", err)
	}
	v := strings.TrimSpace(res.Secret.SecretValue)
	if v == "" {
		return "", errors.New("the Infisical secret is empty")
	}
	return v, nil
}

func (c *InfisicalClient) do(ctx context.Context, method, path, bearer string, body io.Reader, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return describeNetErr(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fmt.Errorf("Infisical answered with a redirect (HTTP %d); redirects are not followed", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Message any `json:"message"`
		}
		msg := ""
		if json.Unmarshal(data, &e) == nil {
			if s, ok := e.Message.(string); ok {
				msg = s
			}
		}
		return fmt.Errorf("HTTP %d%s", resp.StatusCode, suffix(truncate(msg, 200)))
	}
	if err := json.Unmarshal(data, out); err != nil {
		return errors.New("unexpected response from Infisical")
	}
	return nil
}

func describeNetErr(err error) error {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		err = uerr.Err
	}
	var cerr *tls.CertificateVerificationError
	if errors.As(err, &cerr) {
		return fmt.Errorf("TLS certificate not trusted (%v); add the CA certificate if Infisical uses a private CA", cerr.Err)
	}
	return fmt.Errorf("cannot reach Infisical: %v", err)
}

func suffix(s string) string {
	if s == "" {
		return ""
	}
	return ": " + s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
