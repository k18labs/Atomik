package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/state"
)

func TestExportRequiresStoppedConfirmation(t *testing.T) {
	err := runExport([]string{"--database", "source.db", "--snapshot", "snapshot.json"}, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "confirm-stopped") {
		t.Fatalf("export without stop confirmation error=%v", err)
	}
}

func TestRunExportWritesPrivateDigestBoundSnapshotWithoutOverwriting(t *testing.T) {
	dir := t.TempDir()
	database := filepath.Join(dir, "atomik.db")
	store, err := state.Open(database)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(dir, "migration.json")
	args := []string{"--confirm-stopped", "--database", database, "--snapshot", output, "--timeout", time.Minute.String()}
	var stdout bytes.Buffer
	if err := runExport(args, &stdout, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "digest=sha256:") || !strings.Contains(stdout.String(), `"atoms":0`) {
		t.Fatalf("export output omitted digest/counts: %q", stdout.String())
	}
	snapshot, err := readMigrationSnapshot(output)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	if err := runExport(args, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("second export should refuse overwrite, error=%v", err)
	}
	after, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("refused overwrite changed the existing snapshot")
	}
	if snapshot.Digest == "" {
		t.Fatal("exported snapshot has no digest")
	}
	info, err := os.Stat(output)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("snapshot file is not private: mode %o", info.Mode().Perm())
	}
}

func TestReadMigrationSnapshotRejectsUnknownFieldsTrailingValuesAndBadDigest(t *testing.T) {
	valid := exportedSnapshotJSON(t)
	valid = bytes.TrimSpace(valid)

	unknown := append([]byte(nil), valid[:len(valid)-1]...)
	unknown = append(unknown, []byte(`,"unknown_field":true}`)...)
	assertSnapshotRejected(t, unknown, "unknown field")
	assertSnapshotRejected(t, append(append([]byte(nil), valid...), []byte("\n{}")...), "more than one JSON value")

	var snapshot state.MigrationSnapshot
	if err := json.Unmarshal(valid, &snapshot); err != nil {
		t.Fatal(err)
	}
	snapshot.Digest = "sha256:" + strings.Repeat("0", 64)
	corrupt, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	assertSnapshotRejected(t, corrupt, "digest")
}

func TestReadMigrationSnapshotRejectsSymlinksAndOversizeFiles(t *testing.T) {
	dir := t.TempDir()
	valid := exportedSnapshotJSON(t)
	target := filepath.Join(dir, "target.json")
	if err := os.WriteFile(target, valid, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if _, err := readMigrationSnapshot(link); err == nil {
		t.Fatal("symlink snapshot was accepted")
	}
	oversize := filepath.Join(dir, "oversize.json")
	file, err := os.Create(oversize)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(maxMigrationSnapshotBytes + 1); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := readMigrationSnapshot(oversize); err == nil {
		t.Fatal("oversized snapshot was accepted")
	}
}

func TestParseEndpointsRequiresHTTPSWithoutCredentialsOrPaths(t *testing.T) {
	for _, raw := range []string{
		"http://etcd.example:2379",
		"https://user:pass@etcd.example:2379",
		"https://etcd.example:2379/prefix",
		"https://etcd.example:2379,",
		"https://etcd.example:2379,https://etcd.example:2379",
	} {
		if _, err := parseEndpoints(raw); err == nil {
			t.Errorf("parseEndpoints(%q) unexpectedly succeeded", raw)
		}
	}
	got, err := parseEndpoints("https://etcd-1:2379, https://etcd-2:2379/")
	if err != nil || len(got) != 2 {
		t.Fatalf("valid endpoint list=%v error=%v", got, err)
	}
}

func TestRunImportRequiresStoppedConfirmationAndTLSFlags(t *testing.T) {
	err := runImport([]string{"--snapshot", "snapshot.json", "--endpoints", "https://etcd:2379"}, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "confirm-stopped") {
		t.Fatalf("import without stop confirmation error=%v", err)
	}
	err = runImport([]string{"--confirm-stopped", "--snapshot", "snapshot.json", "--endpoints", "https://etcd:2379"}, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "tls-ca") {
		t.Fatalf("import without TLS flags error=%v", err)
	}
}

func exportedSnapshotJSON(t *testing.T) []byte {
	t.Helper()
	database := filepath.Join(t.TempDir(), "atomik.db")
	store, err := state.Open(database)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.ExportMigrationSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func assertSnapshotRejected(t *testing.T, data []byte, want string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "snapshot.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readMigrationSnapshot(path); err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(want)) {
		t.Fatalf("snapshot error=%v, want text %q", err, want)
	}
}
