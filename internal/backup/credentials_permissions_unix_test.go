//go:build !windows

package backup

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/k18labs/atomik/internal/state"
)

func TestCreateRejectsCredentialsWithBroadPermissions(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source")
	makeDataDir(t, source)
	credentials := filepath.Join(source, "credentials.json")
	if err := os.Chmod(credentials, 0644); err != nil {
		t.Fatal(err)
	}
	store, err := state.Open(filepath.Join(source, "atomik.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	err = Create(context.Background(), store, credentials, filepath.Join(t.TempDir(), "backup.zip"))
	if err == nil {
		t.Fatal("Create() accepted credentials readable by other users")
	}
}
