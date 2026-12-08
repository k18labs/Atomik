//go:build !windows

package state

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenCreatesAndTightensDatabasePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "atomik.db")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open(): %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}
	assertPrivateMode(t, path)

	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("Chmod(0644): %v", err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatalf("Open() existing database: %v", err)
	}
	defer s.Close()
	assertPrivateMode(t, path)
}

func assertPrivateMode(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat(%q): %v", path, err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("database mode = %04o, want 0600", got)
	}
}
