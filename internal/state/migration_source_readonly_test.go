package state

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestOpenMigrationSourceReadOnlyExportsCurrentState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "atomik.db")
	writable, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := writable.Close(); err != nil {
		t.Fatal(err)
	}

	source, err := OpenMigrationSourceReadOnly(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = source.Close() }()
	snapshot, err := source.ExportMigrationSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.SourceSchemaVersion != schemaVersion || !strings.HasPrefix(snapshot.Digest, "sha256:") {
		t.Fatalf("unexpected exported snapshot metadata: schema=%d digest=%q", snapshot.SourceSchemaVersion, snapshot.Digest)
	}
	copyDir := source.cleanupPath
	if samePath(copyDir, filepath.Dir(path)) {
		t.Fatal("migration copy was created in the source directory")
	}
	if _, err := source.db.Exec(`UPDATE schema_migrations SET applied_at='changed'`); err == nil {
		t.Fatal("read-only migration source allowed a write")
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(copyDir); !os.IsNotExist(err) {
		t.Fatalf("temporary migration copy was not removed on Close: %v", err)
	}
}

func TestOpenMigrationSourceReadOnlyWALWithoutSidecarsLeavesSourceDirectoryUnchanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "atomik.db")
	writable, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var mode string
	if err := writable.db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if strings.ToLower(mode) != "wal" {
		t.Fatalf("source database journal mode=%q, want WAL", mode)
	}
	if _, err := writable.db.Exec(`CREATE TABLE migration_wal_probe (value TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := writable.db.Exec(`INSERT INTO migration_wal_probe VALUES ('probe')`); err != nil {
		t.Fatal(err)
	}
	if _, err := writable.db.Exec(`DROP TABLE migration_wal_probe`); err != nil {
		t.Fatal(err)
	}
	if err := writable.Close(); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Remove(path + suffix); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	databaseBefore, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(databaseBefore) < 20 || databaseBefore[18] != 2 || databaseBefore[19] != 2 {
		var header []byte
		if len(databaseBefore) >= 20 {
			header = databaseBefore[18:20]
		}
		t.Fatalf("database header does not record WAL mode: bytes 18/19=%v", header)
	}
	entriesBefore, err := directoryEntryNames(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Lstat(path + suffix); !os.IsNotExist(err) {
			t.Fatalf("expected missing source sidecar %q before export, got %v", suffix, err)
		}
	}

	source, err := OpenMigrationSourceReadOnly(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	copyDir := source.cleanupPath
	if samePath(copyDir, dir) {
		t.Fatal("WAL recovery copy was created in the source directory")
	}
	defer func() { _ = source.Close() }()
	if _, err := source.ExportMigrationSnapshot(context.Background()); err != nil {
		_ = source.Close()
		t.Fatal(err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	entriesAfter, err := directoryEntryNames(dir)
	if err != nil {
		t.Fatal(err)
	}
	databaseAfter, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(entriesBefore, entriesAfter) {
		t.Fatalf("source directory entries changed during export: before=%v after=%v", entriesBefore, entriesAfter)
	}
	if !bytes.Equal(databaseBefore, databaseAfter) {
		t.Fatal("source database bytes changed during export")
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Lstat(path + suffix); !os.IsNotExist(err) {
			t.Fatalf("export created source sidecar %q: %v", suffix, err)
		}
	}
}

func TestOpenMigrationSourceReadOnlyRejectsOldSchemaWithoutMigrating(t *testing.T) {
	path := filepath.Join(t.TempDir(), "atomik.db")
	writable, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writable.db.Exec(`UPDATE schema_migrations SET version = version - 1`); err != nil {
		t.Fatal(err)
	}
	if err := writable.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	entriesBefore, err := directoryEntryNames(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := OpenMigrationSourceReadOnly(context.Background(), path); !errors.Is(err, ErrMigrationSnapshotCorrupt) {
		t.Fatalf("old source schema error=%v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	entriesAfter, err := directoryEntryNames(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) || !reflect.DeepEqual(entriesBefore, entriesAfter) {
		t.Fatal("schema mismatch check changed the source database or directory")
	}
}

func directoryEntryNames(path string) ([]string, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names, nil
}

func TestOpenMigrationSourceReadOnlyRejectsMissingAndSymlinkPaths(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.db")
	if _, err := OpenMigrationSourceReadOnly(context.Background(), missing); err == nil {
		t.Fatal("missing source database was accepted")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("read-only open created missing source database: %v", err)
	}

	path := filepath.Join(dir, "actual.db")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = store.Close()
	link := filepath.Join(dir, "link.db")
	if err := os.Symlink(path, link); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if _, err := OpenMigrationSourceReadOnly(context.Background(), link); err == nil {
		t.Fatal("symlink source database was accepted")
	}
}
