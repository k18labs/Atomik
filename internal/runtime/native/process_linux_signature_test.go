//go:build linux

package native

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPinnedExecutableUsesOpenedFileAfterPathReplacement(t *testing.T) {
	if os.Getenv("ATOMIK_PINNED_EXECUTABLE_HELPER") == "1" {
		_, _ = os.Stdout.Write([]byte("opened-version"))
		return
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "program")
	if err := os.WriteFile(path, contents, 0700); err != nil {
		t.Fatal(err)
	}
	opened, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	cmd := exec.Command(path, "-test.run=^TestPinnedExecutableUsesOpenedFileAfterPathReplacement$")
	cmd.Env = append(os.Environ(), "ATOMIK_PINNED_EXECUTABLE_HELPER=1")
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	configureCommand(cmd)
	if err := configurePinnedExecutable(cmd, opened, path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, filepath.Join(dir, "opened-program")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("replacement"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Run(); err != nil {
		t.Fatalf("run pinned executable: %v", err)
	}
	if !strings.Contains(stdout.String(), "opened-version") {
		t.Fatalf("launched replacement path contents: %q", stdout.String())
	}
}
