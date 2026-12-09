package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestStopConfirmationJournalRejectsInvalidFiles(t *testing.T) {
	dir := privateStopJournalTestDir(t)
	path := filepath.Join(dir, "stop-confirmations.json")
	contents := `{"version":1,"node_id":"node-a","entries":[]}`
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := openStopConfirmationJournal(path, "node-a"); err == nil {
			t.Fatal("journal with group/world permissions was accepted")
		}
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := openStopConfirmationJournal(path, "different-node"); err == nil {
		t.Fatal("journal for another node identity was accepted")
	}
	if runtime.GOOS != "windows" {
		link := filepath.Join(dir, "journal-link.json")
		if err := os.Symlink(path, link); err != nil {
			t.Skipf("symlink creation unavailable: %v", err)
		}
		if _, err := openStopConfirmationJournal(link, "node-a"); err == nil {
			t.Fatal("symlinked journal was accepted")
		}
	}
}
