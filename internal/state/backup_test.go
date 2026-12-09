package state

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
)

func TestBackupCapturesConsistentDatabaseAndRevisionHistory(t *testing.T) {
	ctx := context.Background()
	store, _ := openTestStore(t)
	atom, err := store.CreateAtom(ctx, testAtom("backup"))
	if err != nil {
		t.Fatal(err)
	}
	changed := atom.Spec
	changed.Replicas = 2
	changed.Digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	atom, err = store.UpdateSpec(ctx, atom.Metadata.ID, atom.Metadata.Generation, atom.Metadata.ResourceVersion, changed)
	if err != nil {
		t.Fatal(err)
	}
	assignmentNode(t, store, "node-a", 1000, 1<<30, 100)
	assignments, err := store.CreateAssignmentSet(ctx, "scheduler-1", atom.Metadata.ID, atom.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: "node-a"}, {Replica: 1, NodeID: "node-a"}}, time.Minute, time.Minute)
	if err != nil {
		t.Fatalf("CreateAssignmentSet(): %v", err)
	}
	if _, err := store.AcknowledgeAssignment(ctx, assignments[0].ID, "node-a", testFingerprint, assignments[0].FencingEpoch); err != nil {
		t.Fatalf("AcknowledgeAssignment(): %v", err)
	}
	if _, err := store.RequestAssignmentStop(ctx, "operator-1", assignments[0].ID, assignments[0].FencingEpoch); err != nil {
		t.Fatalf("RequestAssignmentStop(): %v", err)
	}
	if _, err := store.RecordAgentRecoveryDecision(ctx, "node-a", testFingerprint, assignments[0].ID, assignments[0].FencingEpoch, AgentRecoveryDecisionBlocked, AgentRecoveryReasonRuntimeIdentityAmbiguous); err != nil {
		t.Fatalf("RecordAgentRecoveryDecision(): %v", err)
	}

	path := filepath.Join(t.TempDir(), "snapshot.db")
	if err := store.Backup(ctx, path); err != nil {
		t.Fatalf("Backup(): %v", err)
	}
	info, err := ValidateBackup(ctx, path)
	if err != nil {
		t.Fatalf("ValidateBackup(): %v", err)
	}
	if info.SchemaVersion != schemaVersion || info.AtomCount != 1 || info.RevisionCount != 2 || info.NodeCount != 1 || info.AssignmentCount != 2 || info.AssignmentEventCount != 4 || info.AgentRecoveryDecisionCount != 1 {
		t.Fatalf("backup info = %#v", info)
	}
	backup, err := Open(path)
	if err != nil {
		t.Fatalf("Open() backup: %v", err)
	}
	defer backup.Close()
	revisions, err := backup.ListRevisions(ctx, atom.Metadata.ID)
	if err != nil || len(revisions) != 2 {
		t.Fatalf("backup revisions = %d, err=%v", len(revisions), err)
	}
	if item, err := backup.GetAssignment(ctx, assignments[0].ID); err != nil || item.StopRequestedAt == nil {
		t.Fatalf("assignment missing from backup: %v", err)
	}
	decisions, err := backup.ListAgentRecoveryDecisions(ctx, 10, 0)
	if err != nil || len(decisions) != 1 || decisions[0].AssignmentID != assignments[0].ID {
		t.Fatalf("agent recovery decisions missing from backup: %#v, %v", decisions, err)
	}
	if got, err := os.Stat(path); err != nil {
		t.Fatalf("stat backup: %v", err)
	} else if runtime.GOOS != "windows" && got.Mode().Perm() != 0600 {
		t.Fatalf("backup mode = %04o, want 0600", got.Mode().Perm())
	}
}

func TestBackupRefusesExistingDestination(t *testing.T) {
	store, _ := openTestStore(t)
	dest := filepath.Join(t.TempDir(), "existing.db")
	if err := os.WriteFile(dest, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.Backup(context.Background(), dest); err == nil {
		t.Fatal("Backup() replaced an existing destination")
	}
	if got, err := os.ReadFile(dest); err != nil || string(got) != "keep" {
		t.Fatalf("existing destination changed: %q, err=%v", got, err)
	}
}

func TestValidateBackupRequiresAssignmentSchema(t *testing.T) {
	ctx := context.Background()
	store, _ := openTestStore(t)
	path := filepath.Join(t.TempDir(), "snapshot.db")
	if err := store.Backup(ctx, path); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DROP INDEX assignments_node_state`); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateBackup(ctx, path); err == nil {
		t.Fatal("ValidateBackup accepted backup missing required assignment index")
	}
}

func TestValidateBackupRejectsCorruptAndNewerSchema(t *testing.T) {
	ctx := context.Background()
	corrupt := filepath.Join(t.TempDir(), "corrupt.db")
	if err := os.WriteFile(corrupt, []byte("not sqlite"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateBackup(ctx, corrupt); err == nil {
		t.Fatal("ValidateBackup() accepted corrupt SQLite data")
	}

	store, _ := openTestStore(t)
	newer := filepath.Join(t.TempDir(), "newer.db")
	if err := store.Backup(ctx, newer); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", newer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO schema_migrations(version, applied_at) VALUES(?, 'future')`, schemaVersion+1); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateBackup(ctx, newer); err == nil {
		t.Fatal("ValidateBackup() accepted a newer schema")
	}
}

func TestValidateBackupRequiresPolicyDecisionAppendOnlySchema(t *testing.T) {
	ctx := context.Background()
	store, _ := openTestStore(t)
	path := filepath.Join(t.TempDir(), "missing-policy-trigger.db")
	if err := store.Backup(ctx, path); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DROP TRIGGER policy_decisions_no_delete`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateBackup(ctx, path); err == nil {
		t.Fatal("ValidateBackup accepted a backup missing a policy audit immutability trigger")
	}
}

func TestValidateBackupRejectsSymlinks(t *testing.T) {
	ctx := context.Background()
	store, source := openTestStore(t)
	_ = store
	link := filepath.Join(t.TempDir(), "linked.db")
	if err := os.Symlink(source, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := ValidateBackup(ctx, link); err == nil {
		t.Fatal("ValidateBackup() followed a symlink")
	}
	if err := store.Backup(ctx, link); err == nil {
		t.Fatal("Backup() replaced a symlink destination")
	}
}

func TestValidateBackupRejectsForeignKeyViolations(t *testing.T) {
	ctx := context.Background()
	store, _ := openTestStore(t)
	path := filepath.Join(t.TempDir(), "foreign-key.db")
	if err := store.Backup(ctx, path); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`PRAGMA foreign_keys=OFF; INSERT INTO revisions(id, atom_id, number, digest, spec_json, created_at) VALUES('bad','missing',1,'d','{}','now')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateBackup(ctx, path); err == nil {
		t.Fatal("ValidateBackup() accepted foreign-key violations")
	}
}

func TestBackupIncludesRecentWritesWithoutClosingStore(t *testing.T) {
	ctx := context.Background()
	store, _ := openTestStore(t)
	atom := domain.Atom{Spec: testAtom("live-backup").Spec}
	created, err := store.CreateAtom(ctx, atom)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "live.db")
	if err := store.Backup(ctx, path); err != nil {
		t.Fatal(err)
	}
	backup, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer backup.Close()
	if _, err := backup.GetAtom(ctx, created.Metadata.ID); err != nil {
		t.Fatalf("backup omitted committed write: %v", err)
	}
}
