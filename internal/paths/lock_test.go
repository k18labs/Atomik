package paths

import "testing"

func TestDataDirectoryLockIsExclusiveAndReleased(t *testing.T) {
	dir := t.TempDir()
	first, err := AcquireDataDirLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	second, err := AcquireDataDirLock(dir)
	if err == nil {
		_ = second.Close()
		t.Fatal("second data-directory lock unexpectedly succeeded")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	third, err := AcquireDataDirLock(dir)
	if err != nil {
		t.Fatalf("lock after release: %v", err)
	}
	if err := third.Close(); err != nil {
		t.Fatal(err)
	}
}
