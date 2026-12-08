package paths

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultDataDirPrefersXDGStateHome(t *testing.T) {
	stateHome := filepath.Join(t.TempDir(), "state")
	t.Setenv("XDG_STATE_HOME", stateHome)
	got, err := DefaultDataDir()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(stateHome, "atomik"); got != want {
		t.Fatalf("DefaultDataDir() = %q, want %q", got, want)
	}
}

func TestDefaultDataDirUsesLocalStateUnderHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("HOME", home)
	if os.PathSeparator == '\\' {
		t.Setenv("USERPROFILE", home)
	}
	got, err := DefaultDataDir()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(home, ".local", "state", "atomik"); got != want {
		t.Fatalf("DefaultDataDir() = %q, want %q", got, want)
	}
}
