package logstore

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestReadTailAcrossRotation(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "logs"), Options{MaxFileBytes: 4, Rotations: 1, TotalBytes: 32, MaxActiveHandles: 1})
	if err := s.Protect(nil); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err := s.OpenHandle(id('a'))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stderr.Write([]byte("error")); err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{"abcd", "efgh", "ij"} {
		if _, err := stdout.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.ReadTail(id('a'), "stdout", 6)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "efghij" {
		t.Fatalf("tail = %q; want efghij", got)
	}
	if err := s.CloseHandle(id('a')); err != nil {
		t.Fatal(err)
	}
}

func TestInactiveGroupsEvictedToAggregateQuota(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "logs"), Options{MaxFileBytes: 4, Rotations: 0, TotalBytes: 16, MaxActiveHandles: 1})
	if err := s.Protect(nil); err != nil {
		t.Fatal(err)
	}
	for i, handle := range []string{id('a'), id('b'), id('c')} {
		stdout, stderr, err := s.OpenHandle(handle)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(stdout, strings.Repeat(string(rune('a'+i)), 4)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(stderr, strings.Repeat(string(rune('A'+i)), 4)); err != nil {
			t.Fatal(err)
		}
		if err := s.CloseHandle(handle); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.ReadTail(id('a'), "stdout", 4); err == nil {
		t.Fatal("oldest inactive group was retained")
	}
	for _, handle := range []string{id('b'), id('c')} {
		if _, err := s.ReadTail(handle, "stdout", 4); err != nil {
			t.Fatalf("newer group %s missing: %v", handle, err)
		}
	}
	if got := managedBytes(t, s.root); got > s.opts.TotalBytes {
		t.Fatalf("managed bytes=%d exceed quota %d", got, s.opts.TotalBytes)
	}
}

func TestProtectedAndActiveHandlesSurviveInactiveEviction(t *testing.T) {
	root := filepath.Join(t.TempDir(), "logs")
	opts := Options{MaxFileBytes: 4, Rotations: 0, TotalBytes: 16, MaxActiveHandles: 2}
	s := openStore(t, root, opts)
	if err := s.Protect(nil); err != nil {
		t.Fatal(err)
	}
	for _, handle := range []string{id('a'), id('b')} {
		stdout, _, err := s.OpenHandle(handle)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := stdout.Write([]byte("keep")); err != nil {
			t.Fatal(err)
		}
		if err := s.CloseHandle(handle); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s = openStore(t, root, opts)
	if err := s.Protect([]string{id('a')}); err != nil {
		t.Fatal(err)
	}
	stdout, _, err := s.OpenHandle(id('c'))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stdout.Write([]byte("live")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadTail(id('a'), "stdout", 4); err != nil {
		t.Fatalf("protected recovered handle removed: %v", err)
	}
	if _, err := s.ReadTail(id('b'), "stdout", 4); err == nil {
		t.Fatal("oldest inactive group was not evicted")
	}
	if _, err := s.ReadTail(id('c'), "stdout", 4); err != nil {
		t.Fatalf("active handle removed: %v", err)
	}
	if err := s.CloseHandle(id('a')); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadTail(id('a'), "stdout", 4); err != nil {
		t.Fatalf("closing a recovered handle should not immediately delete its log: %v", err)
	}
	if err := s.CloseHandle(id('c')); err != nil {
		t.Fatal(err)
	}
}

func TestActiveHandleLimit(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "logs"), Options{MaxFileBytes: 8, Rotations: 0, TotalBytes: 16, MaxActiveHandles: 1})
	if err := s.Protect(nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.OpenHandle(id('a')); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.OpenHandle(id('b')); err == nil {
		t.Fatal("opened more active handles than configured")
	}
	if err := s.CloseHandle(id('a')); err != nil {
		t.Fatal(err)
	}
}

func TestProtectedRecoveredHandleCanAttachWritersOnce(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "logs"), Options{MaxFileBytes: 8, Rotations: 0, TotalBytes: 32, MaxActiveHandles: 2})
	if err := s.Protect([]string{id('a')}); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err := s.OpenHandle(id('a'))
	if err != nil {
		t.Fatalf("attach writers to protected recovery handle: %v", err)
	}
	if _, _, err := s.OpenHandle(id('a')); err == nil {
		t.Fatal("duplicate writer attachment unexpectedly succeeded")
	}
	if _, err := stdout.Write([]byte("out")); err != nil {
		t.Fatal(err)
	}
	if _, err := stderr.Write([]byte("err")); err != nil {
		t.Fatal(err)
	}
	if err := s.CloseHandle(id('a')); err != nil {
		t.Fatal(err)
	}
}

func TestRejectsInvalidIDsStreamsAndConfiguration(t *testing.T) {
	for _, opts := range []Options{
		{MaxFileBytes: 0, Rotations: 0, TotalBytes: 16, MaxActiveHandles: 1},
		{MaxFileBytes: 8, Rotations: 0, TotalBytes: 15, MaxActiveHandles: 1}, // must cover one 16-byte group
		{MaxFileBytes: 8, Rotations: 0, TotalBytes: 16, MaxActiveHandles: 2},
	} {
		if _, err := Open(filepath.Join(t.TempDir(), "logs"), opts); err == nil {
			t.Errorf("Open accepted invalid options: %+v", opts)
		}
	}
	s := openStore(t, filepath.Join(t.TempDir(), "logs"), Options{MaxFileBytes: 8, Rotations: 0, TotalBytes: 16, MaxActiveHandles: 1})
	if err := s.Protect(nil); err != nil {
		t.Fatal(err)
	}
	for _, handle := range []string{"", "../escape", strings.Repeat("a", 33), strings.Repeat("A", 32), "0123"} {
		if _, _, err := s.OpenHandle(handle); err == nil {
			t.Errorf("OpenHandle accepted invalid ID %q", handle)
		}
		if _, err := s.ReadTail(handle, "stdout", 8); err == nil {
			t.Errorf("ReadTail accepted invalid ID %q", handle)
		}
	}
	if _, _, err := s.OpenHandle(id('d')); err != nil {
		t.Fatal(err)
	}
	for _, stream := range []string{"", "stdin", "../../escape"} {
		if _, err := s.ReadTail(id('d'), stream, 8); err == nil {
			t.Errorf("ReadTail accepted stream %q", stream)
		}
	}
	if err := s.CloseHandle(id('d')); err != nil {
		t.Fatal(err)
	}
}

func TestRejectsNonCanonicalRotationSuffix(t *testing.T) {
	for _, suffix := range []string{"01", "001", "+1"} {
		if _, _, _, ok := parseFileName(id('a') + ".stdout." + suffix); ok {
			t.Errorf("accepted non-canonical rotation suffix %q", suffix)
		}
	}
}

func TestRetentionPrunesGroupsWithPreEpochTimestamps(t *testing.T) {
	root := filepath.Join(t.TempDir(), "logs")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	older, newer := id('c'), id('d')
	for _, handle := range []string{older, newer} {
		if err := os.WriteFile(filepath.Join(root, handle+".stdout"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chtimes(filepath.Join(root, older+".stdout"), time.Unix(-2, 0), time.Unix(-2, 0)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(root, newer+".stdout"), time.Unix(-1, 0), time.Unix(-1, 0)); err != nil {
		t.Fatal(err)
	}
	store := openStoreAt(t, root, Options{MaxFileBytes: 8, Rotations: 0, TotalBytes: 16, MaxActiveHandles: 1})
	if err := store.Protect(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReadTail(older, "stdout", 1); err == nil {
		t.Fatal("oldest pre-epoch log group was not pruned")
	}
	if _, err := store.ReadTail(newer, "stdout", 1); err != nil {
		t.Fatalf("newer pre-epoch log group should be retained: %v", err)
	}
}

func TestAggregateRetentionCapsFileCountForTinyFiles(t *testing.T) {
	root := filepath.Join(t.TempDir(), "logs")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= maxTotalLogFiles/2; i++ {
		handle := fmt.Sprintf("%032x", i+1)
		for _, stream := range []string{"stdout", "stderr"} {
			if err := os.WriteFile(filepath.Join(root, handle+"."+stream), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	store := openStoreAt(t, root, Options{MaxFileBytes: 1, Rotations: 0, TotalBytes: 1 << 20, MaxActiveHandles: 1})
	if err := store.Protect(nil); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) > maxTotalLogFiles {
		t.Fatalf("retained %d log files, exceeded file-count quota %d", len(entries), maxTotalLogFiles)
	}
}

func TestReopenPreservesLogsAndEnforcesQuota(t *testing.T) {
	root := filepath.Join(t.TempDir(), "logs")
	opts := Options{MaxFileBytes: 5, Rotations: 1, TotalBytes: 40, MaxActiveHandles: 2}
	s := openStore(t, root, opts)
	if err := s.Protect(nil); err != nil {
		t.Fatal(err)
	}
	stdout, _, err := s.OpenHandle(id('e'))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stdout.Write([]byte("abcdefghijk")); err != nil {
		t.Fatal(err)
	}
	if err := s.CloseHandle(id('e')); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openStore(t, root, opts)
	defer s.Close()
	if err := s.Protect(nil); err != nil {
		t.Fatal(err)
	}
	got, err := s.ReadTail(id('e'), "stdout", 10)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "bcdefghijk" {
		t.Fatalf("reopened tail = %q", got)
	}
	if got := managedBytes(t, root); got > opts.TotalBytes {
		t.Fatalf("bytes=%d exceed total quota %d", got, opts.TotalBytes)
	}
}

func TestPrivateFilesAndDirectories(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not expose POSIX permission bits through FileMode")
	}
	root := filepath.Join(t.TempDir(), "logs")
	s := openStore(t, root, Options{MaxFileBytes: 8, Rotations: 0, TotalBytes: 16, MaxActiveHandles: 1})
	if err := s.Protect(nil); err != nil {
		t.Fatal(err)
	}
	stdout, _, err := s.OpenHandle(id('f'))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stdout.Write([]byte("private")); err != nil {
		t.Fatal(err)
	}
	if err := s.CloseHandle(id('f')); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{root, filepath.Join(root, id('f')+".stdout")} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("%s has permissive mode %o", path, info.Mode().Perm())
		}
	}
}

func TestProtectDoesNotTrimThroughReplacedSymlink(t *testing.T) {
	root := filepath.Join(t.TempDir(), "logs")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	id := id('a')
	logPath := filepath.Join(root, id+".stdout")
	if err := os.WriteFile(logPath, []byte("original long log"), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := Open(root, Options{MaxFileBytes: 4, Rotations: 0, TotalBytes: 8, MaxActiveHandles: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	outside := filepath.Join(t.TempDir(), "outside.log")
	original := []byte("do not modify this outside file")
	if err := os.WriteFile(outside, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, logPath); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	if err := store.Protect(nil); err == nil {
		t.Fatal("Protect followed a workload-log symlink")
	}
	got, err := os.ReadFile(outside)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Fatalf("outside file was modified through symlink: %q", got)
	}
}

func TestReadTailDoesNotFollowReplacedSymlink(t *testing.T) {
	root := filepath.Join(t.TempDir(), "logs")
	store := openStoreAt(t, root, Options{MaxFileBytes: 16, Rotations: 0, TotalBytes: 32, MaxActiveHandles: 1})
	if err := store.Protect(nil); err != nil {
		t.Fatal(err)
	}
	workloadID := id('b')
	stdout, _, err := store.OpenHandle(workloadID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stdout.Write([]byte("private workload log")); err != nil {
		t.Fatal(err)
	}
	if err := store.CloseHandle(workloadID); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.log")
	if err := os.WriteFile(outside, []byte("outside secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(root, workloadID+".stdout")
	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, logPath); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	if _, err := store.ReadTail(workloadID, "stdout", 8); err == nil {
		t.Fatal("ReadTail followed a workload-log symlink")
	}
}

func openStoreAt(t *testing.T, root string, opts Options) *Store {
	t.Helper()
	store, err := Open(root, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func openStore(t *testing.T, root string, opts Options) *Store {
	t.Helper()
	s, err := Open(root, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func id(last byte) string { return strings.Repeat("0", 31) + string(last) }

func managedBytes(t *testing.T, root string) int64 {
	t.Helper()
	var total int64
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		total += info.Size()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return total
}
