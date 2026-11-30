package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Source modes.
const (
	ModeClient    = "client"    // clients send their own Maple key; nothing stored
	ModeLocal     = "local"     // Maple key stored encrypted in the data directory
	ModeInfisical = "infisical" // Maple key read from Infisical; identity stored encrypted
)

// Infisical locations.
const (
	InfisicalOnUmbrel = "umbrel" // fixed internal address, plain HTTP on the shared network
	InfisicalRemote   = "remote" // HTTPS URL on another device, hostname always verified
)

// InfisicalConfig is everything needed to read the Maple key from Infisical.
type InfisicalConfig struct {
	Location     string `json:"location"`
	URL          string `json:"url,omitempty"`   // remote only
	CAPEM        string `json:"caPem,omitempty"` // remote only, optional
	ProjectID    string `json:"projectId"`
	Environment  string `json:"environment"`
	SecretPath   string `json:"secretPath"`
	SecretName   string `json:"secretName"`
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"`
}

// SourceConfig is the saved key source. It is only ever written to disk
// encrypted, as one record, so switching modes replaces the previous mode's
// credentials.
type SourceConfig struct {
	Mode      string           `json:"mode"`
	MapleKey  string           `json:"mapleKey,omitempty"`
	Infisical *InfisicalConfig `json:"infisical,omitempty"`
}

const (
	recordFile    = "credentials.enc"
	recordVersion = 1
	// Bound into the AES-GCM tag, so a record cannot be replayed under
	// another format version or by another app using the same key.
	recordAAD = "yakitori-maple-proxy/credentials/v1"
)

type envelope struct {
	Version    int    `json:"v"`
	Alg        string `json:"alg"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ct"`
}

// ErrLocked means a record exists but this device's credential key is
// missing or cannot open it (for example after restoring app data onto a
// device with a different seed).
var ErrLocked = errors.New("saved credentials cannot be decrypted on this device")

// Store reads and writes the encrypted source record.
type Store struct {
	dir string
	key []byte // 32 bytes, or nil when the credential key is unavailable
}

// NewStore takes the data directory and the hex credential key (64 hex
// chars from the device seed). An empty or malformed key leaves the store
// locked: client mode still works, saving does not.
func NewStore(dir, hexKey string) *Store {
	s := &Store{dir: dir}
	hexKey = strings.TrimSpace(hexKey)
	if k, err := hex.DecodeString(hexKey); err == nil && len(k) == 32 {
		s.key = k
	}
	return s
}

func (s *Store) HasKey() bool { return s.key != nil }

func (s *Store) path() string { return filepath.Join(s.dir, recordFile) }

// Load returns (nil, nil) when nothing is saved.
func (s *Store) Load() (*SourceConfig, error) {
	raw, err := os.ReadFile(s.path())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read credentials: %w", err)
	}
	if s.key == nil {
		return nil, ErrLocked
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil || env.Version != recordVersion || env.Alg != "AES-256-GCM" {
		return nil, ErrLocked
	}
	nonce, err1 := hex.DecodeString(env.Nonce)
	ct, err2 := hex.DecodeString(env.Ciphertext)
	if err1 != nil || err2 != nil {
		return nil, ErrLocked
	}
	gcm, err := s.gcm()
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, ErrLocked
	}
	pt, err := gcm.Open(nil, nonce, ct, []byte(recordAAD))
	if err != nil {
		return nil, ErrLocked
	}
	defer wipe(pt)
	var cfg SourceConfig
	if err := json.Unmarshal(pt, &cfg); err != nil {
		return nil, ErrLocked
	}
	return &cfg, nil
}

// Save encrypts cfg with a fresh random nonce and replaces the record
// atomically (temp file, fsync, rename).
func (s *Store) Save(cfg *SourceConfig) error {
	if s.key == nil {
		return ErrLocked
	}
	pt, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	defer wipe(pt)
	gcm, err := s.gcm()
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	ct := gcm.Seal(nil, nonce, pt, []byte(recordAAD))
	out, err := json.Marshal(envelope{
		Version:    recordVersion,
		Alg:        "AES-256-GCM",
		Nonce:      hex.EncodeToString(nonce),
		Ciphertext: hex.EncodeToString(ct),
	})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, ".credentials-*.tmp")
	if err != nil {
		return fmt.Errorf("write credentials: %w", err)
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(out); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), s.path()); err != nil {
		return fmt.Errorf("write credentials: %w", err)
	}
	return syncDir(s.dir)
}

// Delete removes the record (switching to client mode).
func (s *Store) Delete() error {
	err := os.Remove(s.path())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDir(s.dir)
}

func (s *Store) gcm() (cipher.AEAD, error) {
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
