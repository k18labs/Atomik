// Package auth provides local bearer-token identities and namespace RBAC.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

type Role string

const (
	RoleAdmin    Role = "admin"
	RoleOperator Role = "operator"
	RoleViewer   Role = "viewer"
)

type Identity struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Role      Role      `json:"role"`
	Namespace string    `json:"namespace"`
	CreatedAt time.Time `json:"created_at"`
}

type storedCredential struct {
	Identity  Identity `json:"identity"`
	TokenHash string   `json:"token_hash"`
	Revoked   bool     `json:"revoked,omitempty"`
}

type credentialFile struct {
	Version     int                `json:"version"`
	Credentials []storedCredential `json:"credentials"`
}

// Manager keeps only token hashes on disk. Tokens are returned once by Create.
type Manager struct {
	mu          sync.RWMutex
	path        string
	credentials map[string]storedCredential
}

func Open(path string) (*Manager, error) {
	m := &Manager{path: path, credentials: make(map[string]storedCredential)}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read credentials: %w", err)
	}
	if runtime.GOOS != "windows" {
		info, statErr := os.Stat(path)
		if statErr != nil {
			return nil, fmt.Errorf("stat credentials: %w", statErr)
		}
		if info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("credential file permissions are too broad; require mode 0600")
		}
	}
	var file credentialFile
	if err := json.Unmarshal(b, &file); err != nil {
		return nil, fmt.Errorf("decode credentials: %w", err)
	}
	if file.Version != 1 {
		return nil, fmt.Errorf("unsupported credential file version %d", file.Version)
	}
	for _, c := range file.Credentials {
		if c.Identity.ID == "" || len(c.TokenHash) != sha256.Size*2 {
			return nil, errors.New("invalid credential record")
		}
		if _, exists := m.credentials[c.Identity.ID]; exists {
			return nil, errors.New("duplicate credential identity")
		}
		m.credentials[c.Identity.ID] = c
	}
	return m, nil
}

func (m *Manager) Create(name string, role Role, namespace string) (Identity, string, error) {
	if strings.TrimSpace(name) == "" {
		return Identity{}, "", errors.New("identity name is required")
	}
	if role != RoleAdmin && role != RoleOperator && role != RoleViewer {
		return Identity{}, "", fmt.Errorf("unsupported role %q", role)
	}
	if role == RoleAdmin {
		namespace = "*"
	}
	if namespace == "" {
		return Identity{}, "", errors.New("namespace is required for non-admin identities")
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return Identity{}, "", fmt.Errorf("generate token: %w", err)
	}
	token := "atk_" + base64.RawURLEncoding.EncodeToString(raw[:])
	hash := sha256.Sum256([]byte(token))
	identity := Identity{ID: "id_" + hex.EncodeToString(raw[:8]), Name: name, Role: role, Namespace: namespace, CreatedAt: time.Now().UTC()}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.credentials[identity.ID]; exists {
		return Identity{}, "", errors.New("identity ID collision")
	}
	m.credentials[identity.ID] = storedCredential{Identity: identity, TokenHash: hex.EncodeToString(hash[:])}
	if err := m.persistLocked(); err != nil {
		delete(m.credentials, identity.ID)
		return Identity{}, "", err
	}
	return identity, token, nil
}

func (m *Manager) Authenticate(token string) (Identity, error) {
	if !strings.HasPrefix(token, "atk_") {
		return Identity{}, errors.New("invalid credentials")
	}
	hash := sha256.Sum256([]byte(token))
	got := hex.EncodeToString(hash[:])
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, c := range m.credentials {
		if c.Revoked {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(got), []byte(c.TokenHash)) == 1 {
			return c.Identity, nil
		}
	}
	return Identity{}, errors.New("invalid credentials")
}

func (m *Manager) Revoke(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.credentials[id]
	if !ok {
		return errors.New("identity not found")
	}
	if c.Revoked {
		return nil
	}
	c.Revoked = true
	m.credentials[id] = c
	if err := m.persistLocked(); err != nil {
		c.Revoked = false
		m.credentials[id] = c
		return err
	}
	return nil
}

func (m *Manager) List() []Identity {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Identity, 0, len(m.credentials))
	for _, c := range m.credentials {
		if !c.Revoked {
			out = append(out, c.Identity)
		}
	}
	return out
}

func (i Identity) Allows(action, namespace string) bool {
	if i.Role == RoleAdmin {
		return true
	}
	if i.Namespace != namespace {
		return false
	}
	switch action {
	case "read":
		return i.Role == RoleViewer || i.Role == RoleOperator
	case "write":
		return i.Role == RoleOperator
	default:
		return false
	}
}

func (m *Manager) persistLocked() error {
	if err := os.MkdirAll(filepath.Dir(m.path), 0700); err != nil {
		return fmt.Errorf("create credential directory: %w", err)
	}
	file := credentialFile{Version: 1, Credentials: make([]storedCredential, 0, len(m.credentials))}
	for _, c := range m.credentials {
		file.Credentials = append(file.Credentials, c)
	}
	b, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return fmt.Errorf("encode credentials: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(m.path), ".credentials-*.tmp")
	if err != nil {
		return fmt.Errorf("create credential temp file: %w", err)
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		_ = tmp.Close()
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		return fmt.Errorf("set credential file permissions: %w", err)
	}
	if _, err := tmp.Write(b); err != nil {
		return fmt.Errorf("write credentials: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync credentials: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close credentials: %w", err)
	}
	if err := os.Rename(tmpName, m.path); err != nil {
		return fmt.Errorf("replace credentials: %w", err)
	}
	ok = true
	return nil
}
