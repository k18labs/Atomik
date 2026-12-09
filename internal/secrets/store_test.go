package secrets

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestStoreResolvesProtectedImmutableSecretReference(t *testing.T) {
	root := filepath.Join(t.TempDir(), "secrets")
	store, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(t.TempDir(), "value")
	value := "token-value\n"
	if err := os.WriteFile(source, []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
	reference, err := store.SetFromFile("database-password-v1", source)
	if err != nil || reference != "secret://database-password-v1" {
		t.Fatalf("SetFromFile() = %q, %v", reference, err)
	}
	resolved, err := store.Resolve(context.Background(), reference)
	if err != nil || resolved != value {
		t.Fatalf("Resolve() = %q, %v", resolved, err)
	}
	if _, err := store.SetFromFile("database-password-v1", source); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("secret replacement was not rejected: %v", err)
	}
	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(root)
		if err != nil {
			t.Fatal(err)
		}
		if dirInfo.Mode().Perm() != 0700 {
			t.Fatalf("secret directory mode = %v", dirInfo.Mode().Perm())
		}
		secretInfo, err := os.Stat(filepath.Join(root, "database-password-v1"))
		if err != nil {
			t.Fatal(err)
		}
		if secretInfo.Mode().Perm() != 0600 {
			t.Fatalf("secret file mode = %v", secretInfo.Mode().Perm())
		}
	}
}

func TestSecretStoreRejectsUnsafeReferencesAndFiles(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "secrets"))
	if err != nil {
		t.Fatal(err)
	}
	for _, reference := range []string{"", "secret://", "secret://../x", "secret://Upper", "secret://one/two", "file:///etc/passwd"} {
		if _, err := store.Resolve(context.Background(), reference); err == nil {
			t.Errorf("Resolve(%q) unexpectedly succeeded", reference)
		}
	}
	source := filepath.Join(t.TempDir(), "nul")
	if err := os.WriteFile(source, []byte{'a', 0, 'b'}, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetFromFile("nul-secret", source); err == nil {
		t.Fatal("secret with NUL byte was accepted")
	}
	tooLarge := filepath.Join(t.TempDir(), "large")
	if err := os.WriteFile(tooLarge, make([]byte, MaxSecretBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetFromFile("large-secret", tooLarge); err == nil {
		t.Fatal("oversized secret was accepted")
	}
}

func TestSecretStoreRejectsSymlinkedSecret(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks may require elevated privileges on Windows")
	}
	store, err := Open(filepath.Join(t.TempDir(), "secrets"))
	if err != nil {
		t.Fatal(err)
	}
	value := filepath.Join(t.TempDir(), "value")
	if err := os.WriteFile(value, []byte("hidden"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(value, filepath.Join(store.dir, "linked")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Resolve(context.Background(), "secret://linked"); err == nil {
		t.Fatal("symlinked secret was resolved")
	}
	if _, err := store.SetFromFile("linked-source", filepath.Join(store.dir, "linked")); err == nil {
		t.Fatal("symlinked source secret was imported")
	}
}
