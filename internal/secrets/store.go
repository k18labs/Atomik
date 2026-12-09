// Package secrets stores protected workload values separately from manifests,
// SQLite state, revisions, audit events, and backups.
package secrets

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
)

const MaxSecretBytes = 64 << 10

var namePattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

type Resolver interface {
	Resolve(context.Context, string) (string, error)
}

type Store struct {
	mu  sync.Mutex
	dir string
}

func Open(dir string) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("secret directory is required")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve secret directory: %w", err)
	}
	if err := os.MkdirAll(abs, 0700); err != nil {
		return nil, fmt.Errorf("create secret directory: %w", err)
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return nil, fmt.Errorf("inspect secret directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("secret storage must be a real directory")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(abs, 0700); err != nil {
			return nil, fmt.Errorf("secure secret directory: %w", err)
		}
		info, err = os.Stat(abs)
		if err != nil || info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("secret directory permissions must be private to its owner")
		}
	}
	return &Store{dir: abs}, nil
}

func Reference(name string) (string, error) {
	if !namePattern.MatchString(name) {
		return "", errors.New("secret name must be a lowercase DNS-style identifier")
	}
	return "secret://" + name, nil
}

func ParseReference(reference string) (string, error) {
	if !strings.HasPrefix(reference, "secret://") {
		return "", errors.New("secret reference must use secret://<name>")
	}
	name := strings.TrimPrefix(reference, "secret://")
	if !namePattern.MatchString(name) {
		return "", errors.New("secret reference has an invalid name")
	}
	return name, nil
}

// SetFromFile imports a secret once. Use a new name to rotate a value so a
// desired revision always refers to a stable secret payload.
func (s *Store) SetFromFile(name, source string) (string, error) {
	if s == nil {
		return "", errors.New("secret store is unavailable")
	}
	reference, err := Reference(name)
	if err != nil {
		return "", err
	}
	info, err := os.Lstat(source)
	if err != nil {
		return "", fmt.Errorf("open secret source: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > MaxSecretBytes {
		return "", errors.New("secret source must be a regular file no larger than 64 KiB")
	}
	file, err := os.Open(source)
	if err != nil {
		return "", fmt.Errorf("open secret source: %w", err)
	}
	opened, statErr := file.Stat()
	if statErr != nil || !os.SameFile(info, opened) {
		_ = file.Close()
		return "", errors.New("secret source changed while it was opened")
	}
	value, readErr := io.ReadAll(io.LimitReader(file, MaxSecretBytes+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil {
		return "", errors.Join(errors.New("read secret source failed"), readErr, closeErr)
	}
	if len(value) > MaxSecretBytes || strings.IndexByte(string(value), 0) >= 0 {
		return "", errors.New("secret value is too large or contains a NUL byte")
	}
	return reference, s.set(name, value)
}

func (s *Store) set(name string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	target := filepath.Join(s.dir, name)
	if _, err := os.Lstat(target); err == nil {
		return errors.New("secret name already exists; choose a new name to rotate it")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect secret entry: %w", err)
	}
	tmp, err := os.CreateTemp(s.dir, ".secret-pending-")
	if err != nil {
		return fmt.Errorf("create private secret entry: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("secure secret entry: %w", err)
	}
	if _, err := tmp.Write(value); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write secret entry: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync secret entry: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close secret entry: %w", err)
	}
	// Linking the completed temporary file publishes it atomically without
	// replacing a previously assigned secret name.
	if err := os.Link(tmpName, target); err != nil {
		if errors.Is(err, os.ErrExist) {
			return errors.New("secret name already exists; choose a new name to rotate it")
		}
		return fmt.Errorf("publish secret entry: %w", err)
	}
	return nil
}

func (s *Store) Resolve(ctx context.Context, reference string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if s == nil {
		return "", errors.New("secret store is unavailable")
	}
	name, err := ParseReference(reference)
	if err != nil {
		return "", err
	}
	path := filepath.Join(s.dir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return "", errors.New("referenced secret is unavailable")
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > MaxSecretBytes {
		return "", errors.New("referenced secret is not a protected regular file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return "", errors.New("referenced secret permissions are too broad")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", errors.New("referenced secret is unavailable")
	}
	opened, statErr := file.Stat()
	if statErr != nil || !os.SameFile(info, opened) {
		_ = file.Close()
		return "", errors.New("referenced secret changed while it was opened")
	}
	value, readErr := io.ReadAll(io.LimitReader(file, MaxSecretBytes+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || len(value) > MaxSecretBytes || strings.IndexByte(string(value), 0) >= 0 {
		return "", errors.New("referenced secret could not be read safely")
	}
	return string(value), nil
}
