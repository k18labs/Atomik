//go:build linux

package linux

import (
	"os"
	"path/filepath"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestPrivateKeyFilesRequireExactPrivateRegularFileMode(t *testing.T) {
	dir := t.TempDir()
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "wireguard.key")
	if err := os.WriteFile(path, []byte(key.String()+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0400); err != nil {
		t.Fatal(err)
	}
	if err := ensurePrivateKey(path); err == nil {
		t.Fatal("accepted existing key with mode 0400; provider contract requires 0600")
	}
	if _, err := LoadPrivateKey(path); err == nil {
		t.Fatal("loaded key file without enforcing its private mode")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKey(path); err == nil {
		t.Fatal("loaded group/world-readable private key")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "target"), path); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKey(path); err == nil {
		t.Fatal("followed a symbolic link while loading private key")
	}
}
