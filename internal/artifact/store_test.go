package artifact

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestImportStoresContentByDigestAndOpenVerifiesIt(t *testing.T) {
	root := filepath.Join(t.TempDir(), "artifacts")
	source := filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(source, []byte("trusted fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := Open(root)
	if err != nil {
		t.Fatalf("Open(): %v", err)
	}
	digest, err := store.Import(source)
	if err != nil {
		t.Fatalf("Import(): %v", err)
	}
	if !strings.HasPrefix(digest, "sha256:") {
		t.Fatalf("digest=%q", digest)
	}
	file, err := store.OpenDigest(digest)
	if err != nil {
		t.Fatalf("OpenDigest(): %v", err)
	}
	contents, err := io.ReadAll(file)
	_ = file.Close()
	if err != nil || string(contents) != "trusted fixture" {
		t.Fatalf("contents=%q err=%v", contents, err)
	}
	if got := filepath.Base(file.Name()); got != strings.TrimPrefix(digest, "sha256:") {
		t.Fatalf("stored filename=%q", got)
	}
	objectPath := filepath.Join(root, strings.TrimPrefix(digest, "sha256:"))
	if err := os.Chmod(objectPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(objectPath, []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.OpenDigest(digest); err == nil {
		t.Fatal("OpenDigest() accepted content that no longer matches its digest")
	}
}

func TestImportRejectsSymlinkSource(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks may require elevated privileges on Windows")
	}
	root := filepath.Join(t.TempDir(), "artifacts")
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(target, source); err != nil {
		t.Fatal(err)
	}
	store, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Import(source); err == nil {
		t.Fatal("Import() accepted a symlink source")
	}
}

func TestOpenRejectsBroadExistingStoreWithoutChangingItsPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows permissions are controlled by ACLs")
	}
	root := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(root); err == nil {
		t.Fatal("Open() accepted a broadly accessible existing store")
	}
	info, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("Open() changed existing directory permissions to %04o", info.Mode().Perm())
	}
}
