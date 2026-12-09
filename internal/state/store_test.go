package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
)

func openTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := t.TempDir() + "/atomik.db"
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open(): %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, path
}

func TestPingChecksStateStoreAvailability(t *testing.T) {
	s, err := Open(t.TempDir() + "/atomik.db")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Ping(context.Background()); err != nil {
		t.Fatalf("Ping() on open store: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Ping(context.Background()); err == nil {
		t.Fatal("Ping() succeeded after store close")
	}
}

func testAtom(name string) domain.Atom {
	return domain.Atom{Spec: domain.AtomSpec{
		SchemaVersion: domain.CurrentSchemaVersion,
		Name:          name,
		Runtime:       domain.RuntimeNative,
		Artifact:      "/bin/true",
		Replicas:      1,
		Resources:     domain.ResourceRequest{CPUMilli: 100, MemoryBytes: 1024},
		Security:      domain.SecurityContract{Isolation: domain.IsolationTrusted},
	}}
}

func TestCreatePersistsAcrossReopenAndRevisionsAreImmutable(t *testing.T) {
	ctx := context.Background()
	s, path := openTestStore(t)
	created, err := s.CreateAtom(ctx, testAtom("backend"))
	if err != nil {
		t.Fatalf("CreateAtom(): %v", err)
	}
	if created.Metadata.Namespace != "default" || created.Metadata.Generation != 1 || created.Metadata.ResourceVersion != 1 {
		t.Fatalf("unexpected initial metadata: %#v", created.Metadata)
	}
	r1, err := s.GetRevision(ctx, created.Metadata.ID, 1)
	if err != nil {
		t.Fatalf("GetRevision(1): %v", err)
	}

	updatedSpec := created.Spec
	updatedSpec.Replicas = 3
	updated, err := s.UpdateSpec(ctx, created.Metadata.ID, 1, 1, updatedSpec)
	if err != nil {
		t.Fatalf("UpdateSpec(): %v", err)
	}
	if updated.Metadata.Generation != 2 || updated.Metadata.ResourceVersion != 2 {
		t.Fatalf("unexpected updated versions: %#v", updated.Metadata)
	}
	r2, err := s.GetRevision(ctx, created.Metadata.ID, 2)
	if err != nil {
		t.Fatalf("GetRevision(2): %v", err)
	}
	if r1.Digest == r2.Digest {
		t.Fatal("changed spec reused the previous revision digest")
	}
	if string(r1.Spec) == string(r2.Spec) {
		t.Fatal("revision specs should be immutable snapshots")
	}
	var old domain.AtomSpec
	if err := json.Unmarshal(r1.Spec, &old); err != nil {
		t.Fatalf("decode revision 1: %v", err)
	}
	if old.Replicas != 1 {
		t.Fatalf("revision 1 was changed: replicas=%d", old.Replicas)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE revisions SET digest='changed' WHERE atom_id=? AND number=1`, created.Metadata.ID); err == nil {
		t.Fatal("SQLite allowed an immutable revision to be updated")
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM revisions WHERE atom_id=? AND number=1`, created.Metadata.ID); err == nil {
		t.Fatal("SQLite allowed an immutable revision to be deleted")
	}

	if err := s.Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("Open() after close: %v", err)
	}
	defer reopened.Close()
	got, err := reopened.GetAtom(ctx, created.Metadata.ID)
	if err != nil {
		t.Fatalf("GetAtom() after reopen: %v", err)
	}
	if got.Spec.Replicas != 3 || got.Metadata.Generation != 2 {
		t.Fatalf("reopened state mismatch: %#v", got)
	}
	revisions, err := reopened.ListRevisions(ctx, created.Metadata.ID)
	if err != nil {
		t.Fatalf("ListRevisions(): %v", err)
	}
	if len(revisions) != 2 {
		t.Fatalf("got %d revisions, want 2", len(revisions))
	}
}

func TestRolloutStatusPersistsAcrossStoreRestart(t *testing.T) {
	ctx := context.Background()
	store, path := openTestStore(t)
	atom, err := store.CreateAtom(ctx, testAtom("rolling-backend"))
	if err != nil {
		t.Fatal(err)
	}
	updatedAt := time.Now().UTC().Truncate(time.Microsecond)
	status := atom.Status
	status.Rollout = &domain.RolloutStatus{
		PreviousGeneration: 1,
		TargetGeneration:   2,
		DesiredReplicas:    3,
		UpdatedReplicas:    1,
		ReadyReplicas:      1,
		OldReplicas:        2,
		Phase:              "Progressing",
		Reason:             "WaitingForReadiness",
		UpdatedAt:          updatedAt,
	}
	if _, err := store.UpdateStatus(ctx, atom.Metadata.ID, atom.Metadata.ResourceVersion, status); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	loaded, err := reopened.GetAtom(ctx, atom.Metadata.ID)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Status.Rollout == nil {
		t.Fatal("rollout status was lost after reopening the store")
	}
	if got := *loaded.Status.Rollout; got.PreviousGeneration != 1 || got.TargetGeneration != 2 || got.DesiredReplicas != 3 || got.UpdatedReplicas != 1 || got.ReadyReplicas != 1 || got.OldReplicas != 2 || got.Phase != "Progressing" || got.Reason != "WaitingForReadiness" || !got.UpdatedAt.Equal(updatedAt) {
		t.Fatalf("persisted rollout status mismatch: %#v", got)
	}
}

func TestRollbackTargetPersistsAndSchemaV1Migrates(t *testing.T) {
	path := t.TempDir() + "/legacy.db"
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	legacyDDL := []string{
		`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`,
		`INSERT INTO schema_migrations(version, applied_at) VALUES(1, '2026-01-01T00:00:00Z')`,
		`CREATE TABLE revisions (id TEXT PRIMARY KEY, atom_id TEXT NOT NULL, number INTEGER NOT NULL, digest TEXT NOT NULL, spec_json BLOB NOT NULL, created_at TEXT NOT NULL, created_by TEXT NOT NULL DEFAULT '', UNIQUE(atom_id, number))`,
	}
	for _, statement := range legacyDDL {
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := Open(path)
	if err != nil {
		t.Fatalf("Open() legacy schema: %v", err)
	}
	defer store.Close()
	var version int
	if err := store.db.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != 12 {
		t.Fatalf("schema version=%d err=%v, want 12", version, err)
	}
	rows, err := store.db.Query(`PRAGMA table_info(revisions)`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			t.Fatal(err)
		}
		found = found || name == "rollback_target"
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("schema upgrade did not add revisions.rollback_target")
	}

	atom, err := store.CreateAtom(context.Background(), testAtom("rollback-target"))
	if err != nil {
		t.Fatal(err)
	}
	updatedSpec := atom.Spec
	updatedSpec.Replicas = 2
	updated, err := store.UpdateSpecRollback(context.Background(), atom.Metadata.ID, atom.Metadata.Generation, atom.Metadata.ResourceVersion, updatedSpec, 1)
	if err != nil {
		t.Fatal(err)
	}
	revision, err := store.GetRevision(context.Background(), atom.Metadata.ID, 2)
	if err != nil || revision.RollbackTarget != 1 || updated.Spec.Replicas != 2 {
		t.Fatalf("rollback revision=%#v updated=%#v err=%v", revision, updated, err)
	}
}

func TestSystemRollbackClearsGenerationScopedRetryAndRolloutState(t *testing.T) {
	ctx := context.Background()
	store, _ := openTestStore(t)
	atom, err := store.CreateAtom(ctx, testAtom("system-rollback"))
	if err != nil {
		t.Fatal(err)
	}
	status := atom.Status
	status.ObservedGeneration = atom.Metadata.Generation
	status.Rollout = &domain.RolloutStatus{PreviousGeneration: 1, TargetGeneration: 2, Phase: "Failed"}
	status.Conditions = append(status.Conditions,
		domain.Condition{Type: "ReplicaRetry", Reason: "replica-0", Message: "retries=3"},
		domain.Condition{Type: "ReplicaRetryExhausted", Reason: "replica-0", Message: "retry limit reached"},
	)
	failed, err := store.UpdateStatus(ctx, atom.Metadata.ID, atom.Metadata.ResourceVersion, status)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := store.UpdateSpecRollbackSystem(ctx, failed.Metadata.ID, failed.Metadata.Generation, failed.Metadata.ResourceVersion, atom.Spec, 1)
	if err != nil {
		t.Fatal(err)
	}
	if restored.Metadata.Generation != 2 || restored.Status.ObservedGeneration != 0 || restored.Status.Rollout != nil {
		t.Fatalf("rollback did not reset generation-scoped status: %#v", restored)
	}
	for _, condition := range restored.Status.Conditions {
		if condition.Type == "ReplicaRetry" || condition.Type == "ReplicaRetryExhausted" {
			t.Fatalf("retry state from failed generation was retained: %#v", condition)
		}
	}
	events, err := store.ListAuditEvents(ctx, atom.Metadata.ID, 10, 0)
	if err != nil || len(events) != 1 || events[0].Action != AuditActionRollback || events[0].ActorID != "system:atomik-auto-rollback" || events[0].RollbackTarget != 1 {
		t.Fatalf("system rollback audit event=%#v err=%v", events, err)
	}
}

func TestMigrationAddsPolicyDecisionAuditFromSchemaV3(t *testing.T) {
	store, path := openTestStore(t)
	for _, statement := range []string{`DROP TRIGGER bond_network_atoms_invalidate`, `DROP TRIGGER bond_network_assignments_insert_invalidate`, `DROP TRIGGER bond_network_assignments_update_invalidate`, `DROP TRIGGER bond_network_nodes_insert_invalidate`, `DROP TRIGGER bond_network_nodes_update_invalidate`, `DROP TRIGGER bond_node_overlays_no_delete`, `DROP INDEX bond_assignment_endpoints_atom_ready`, `DROP TABLE bond_assignment_endpoints`, `DROP TABLE bond_node_overlays`, `DROP TABLE bond_network_meta`, `DROP TRIGGER agent_recovery_decisions_no_update`, `DROP TRIGGER agent_recovery_decisions_no_delete`, `DROP INDEX agent_recovery_decisions_node_sequence`, `DROP INDEX agent_recovery_decisions_sequence`, `DROP TABLE agent_recovery_decisions`, `DROP TABLE assignment_events`, `DROP TABLE assignments`, `DROP TRIGGER policy_decisions_no_update`, `DROP TRIGGER policy_decisions_no_delete`, `DROP INDEX policy_decisions_sequence`, `DROP TABLE policy_decisions`, `DROP TRIGGER node_admin_events_no_update`, `DROP TRIGGER node_admin_events_no_delete`, `DROP INDEX node_admin_events_sequence`, `DROP TABLE node_admin_events`, `DROP INDEX enrolled_nodes_status_id`, `DROP TABLE enrolled_nodes`, `DELETE FROM schema_migrations WHERE version>=4`} {
		if _, err := store.db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.db.Exec(`INSERT INTO schema_migrations(version,applied_at) VALUES(3,'legacy-v3')`); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	upgraded, err := Open(path)
	if err != nil {
		t.Fatalf("Open() schema v3 database: %v", err)
	}
	defer upgraded.Close()
	var version int
	if err := upgraded.db.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != 12 {
		t.Fatalf("schema version after v3 upgrade=%d err=%v, want 12", version, err)
	}
	for _, object := range []string{"policy_decisions", "policy_decisions_no_update", "policy_decisions_no_delete"} {
		kind := "table"
		if object != "policy_decisions" {
			kind = "trigger"
		}
		var count int
		if err := upgraded.db.QueryRow(`SELECT COUNT(*) FROM sqlite_schema WHERE type=? AND name=?`, kind, object).Scan(&count); err != nil || count != 1 {
			t.Fatalf("missing migrated %s %q: count=%d err=%v", kind, object, count, err)
		}
	}
}

func TestMigrationCreatesAssignmentsFromSchemaV6(t *testing.T) {
	store, path := openTestStore(t)
	for _, statement := range []string{`DROP TRIGGER bond_network_atoms_invalidate`, `DROP TRIGGER bond_network_assignments_insert_invalidate`, `DROP TRIGGER bond_network_assignments_update_invalidate`, `DROP TRIGGER bond_network_nodes_insert_invalidate`, `DROP TRIGGER bond_network_nodes_update_invalidate`, `DROP TRIGGER bond_node_overlays_no_delete`, `DROP INDEX bond_assignment_endpoints_atom_ready`, `DROP TABLE bond_assignment_endpoints`, `DROP TABLE bond_node_overlays`, `DROP TABLE bond_network_meta`, `DROP TRIGGER agent_recovery_decisions_no_update`, `DROP TRIGGER agent_recovery_decisions_no_delete`, `DROP INDEX agent_recovery_decisions_node_sequence`, `DROP INDEX agent_recovery_decisions_sequence`, `DROP TABLE agent_recovery_decisions`, `DROP TABLE assignment_events`, `DROP TABLE assignments`, `DELETE FROM schema_migrations WHERE version>=7`} {
		if _, err := store.db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.db.Exec(`INSERT INTO schema_migrations(version,applied_at) VALUES(6,'legacy-v6')`); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	upgraded, err := Open(path)
	if err != nil {
		t.Fatalf("Open() schema v6 database: %v", err)
	}
	defer upgraded.Close()
	var version int
	if err := upgraded.db.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != 12 {
		t.Fatalf("schema version=%d err=%v, want 12", version, err)
	}
	for _, object := range []struct{ name, kind string }{
		{"assignments", "table"}, {"assignments_one_unresolved_replica", "index"}, {"assignments_node_state", "index"}, {"assignments_atom_replica_epoch", "index"},
		{"assignment_events", "table"}, {"assignment_events_sequence", "index"}, {"assignment_events_no_update", "trigger"}, {"assignment_events_no_delete", "trigger"},
	} {
		var count int
		if err := upgraded.db.QueryRow(`SELECT COUNT(*) FROM sqlite_schema WHERE type=? AND name=?`, object.kind, object.name).Scan(&count); err != nil || count != 1 {
			t.Fatalf("missing migrated %s %q: count=%d err=%v", object.kind, object.name, count, err)
		}
	}
	rows, err := upgraded.db.Query(`PRAGMA table_info(assignment_events)`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	hasActor := false
	for rows.Next() {
		var cid, notNull, pk int
		var name, typ string
		var def any
		if err := rows.Scan(&cid, &name, &typ, &notNull, &def, &pk); err != nil {
			t.Fatal(err)
		}
		hasActor = hasActor || name == "actor_id"
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !hasActor {
		t.Fatal("assignment event actor attribution missing from schema")
	}
}

func TestUpdateSpecRollbackRejectsMissingOrForeignTarget(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	atom, err := s.CreateAtom(ctx, testAtom("rollback-owner"))
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.CreateAtom(ctx, testAtom("other-owner"))
	if err != nil {
		t.Fatal(err)
	}
	otherSpec := other.Spec
	otherSpec.Replicas = 2
	other, err = s.UpdateSpec(ctx, other.Metadata.ID, other.Metadata.Generation, other.Metadata.ResourceVersion, otherSpec)
	if err != nil {
		t.Fatal(err)
	}
	if otherRev, err := s.GetRevision(ctx, other.Metadata.ID, 2); err != nil || otherRev.Number != 2 {
		t.Fatalf("other atom revision 2 = %#v err=%v", otherRev, err)
	}
	for _, target := range []int64{2, 99} {
		updatedSpec := atom.Spec
		updatedSpec.Replicas = 3
		if _, err := s.UpdateSpecRollback(ctx, atom.Metadata.ID, atom.Metadata.Generation, atom.Metadata.ResourceVersion, updatedSpec, target); !errors.Is(err, ErrInvalid) {
			t.Fatalf("UpdateSpecRollback(target=%d) error=%v, want ErrInvalid", target, err)
		}
		current, err := s.GetAtom(ctx, atom.Metadata.ID)
		if err != nil || current.Metadata.Generation != atom.Metadata.Generation || current.Spec.Replicas != atom.Spec.Replicas {
			t.Fatalf("invalid rollback target mutated atom: atom=%#v err=%v", current, err)
		}
		revisions, err := s.ListRevisions(ctx, atom.Metadata.ID)
		if err != nil || len(revisions) != 1 {
			t.Fatalf("invalid rollback target appended revision: revisions=%#v err=%v", revisions, err)
		}
	}
}

func TestUpdatesRequireExpectedVersions(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	a, err := s.CreateAtom(ctx, testAtom("worker"))
	if err != nil {
		t.Fatalf("CreateAtom(): %v", err)
	}
	if _, err := s.UpdateSpec(ctx, a.Metadata.ID, 99, 1, a.Spec); !errors.Is(err, ErrConflict) {
		t.Fatalf("UpdateSpec stale generation error = %v, want ErrConflict", err)
	}
	if _, err := s.UpdateStatus(ctx, a.Metadata.ID, 99, domain.AtomStatus{Phase: domain.PhaseRunning}); !errors.Is(err, ErrConflict) {
		t.Fatalf("UpdateStatus stale resource version error = %v, want ErrConflict", err)
	}
	got, err := s.GetAtom(ctx, a.Metadata.ID)
	if err != nil {
		t.Fatalf("GetAtom(): %v", err)
	}
	if got.Metadata.Generation != 1 || got.Metadata.ResourceVersion != 1 {
		t.Fatalf("stale update changed versions: %#v", got.Metadata)
	}
}

func TestNamespaceNameUniquenessAndLookup(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	a := testAtom("api")
	a.Metadata.Namespace = "team-a"
	a.Spec.Namespace = "team-a"
	created, err := s.CreateAtom(ctx, a)
	if err != nil {
		t.Fatalf("CreateAtom(): %v", err)
	}
	if _, err := s.GetAtomByName(ctx, "team-a", "api"); err != nil {
		t.Fatalf("GetAtomByName(): %v", err)
	}
	if _, err := s.CreateAtom(ctx, a); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("duplicate create error = %v, want ErrAlreadyExists", err)
	}
	all, err := s.ListAtoms(ctx, "")
	if err != nil {
		t.Fatalf("ListAtoms(): %v", err)
	}
	if len(all) != 1 || all[0].Metadata.ID != created.Metadata.ID {
		t.Fatalf("unexpected list result: %#v", all)
	}
}

func TestListAtomsPageCountsAndFetchesOnlyRequestedSlice(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	for i := 0; i < 5; i++ {
		atom := testAtom(fmt.Sprintf("app-%d", i))
		if i == 4 {
			atom.Spec.Namespace = "other"
		}
		if _, err := s.CreateAtom(ctx, atom); err != nil {
			t.Fatalf("CreateAtom(%d): %v", i, err)
		}
	}
	items, total, err := s.ListAtomsPage(ctx, "default", 2, 2)
	if err != nil {
		t.Fatalf("ListAtomsPage(): %v", err)
	}
	if total != 4 || len(items) != 2 {
		t.Fatalf("default page has total=%d items=%d, want 4 and 2", total, len(items))
	}
	if items[0].Metadata.Name != "app-2" || items[1].Metadata.Name != "app-3" {
		t.Fatalf("unexpected ordered page: %#v", items)
	}
	items, total, err = s.ListAtomsPage(ctx, "other", 2, 0)
	if err != nil {
		t.Fatalf("ListAtomsPage(other): %v", err)
	}
	if total != 1 || len(items) != 1 || items[0].Metadata.Namespace != "other" {
		t.Fatalf("namespace page mismatch: total=%d items=%#v", total, items)
	}
	items, total, err = s.ListAtomsPage(ctx, "default", 2, 10)
	if err != nil {
		t.Fatalf("ListAtomsPage(past end): %v", err)
	}
	if total != 4 || len(items) != 0 {
		t.Fatalf("past-end page mismatch: total=%d items=%#v", total, items)
	}
	for _, invalid := range [][2]int{{0, 0}, {MaxPageLimit + 1, 0}, {1, -1}} {
		if _, _, err := s.ListAtomsPage(ctx, "", invalid[0], invalid[1]); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid page %v error=%v, want ErrInvalid", invalid, err)
		}
	}
}

func TestListRevisionsPageCountsAndFetchesOnlyRequestedSlice(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	atom, err := s.CreateAtom(ctx, testAtom("worker"))
	if err != nil {
		t.Fatal(err)
	}
	for replicas := 2; replicas <= 4; replicas++ {
		spec := atom.Spec
		spec.Replicas = replicas
		atom, err = s.UpdateSpec(ctx, atom.Metadata.ID, atom.Metadata.Generation, atom.Metadata.ResourceVersion, spec)
		if err != nil {
			t.Fatalf("UpdateSpec(%d): %v", replicas, err)
		}
	}
	items, total, err := s.ListRevisionsPage(ctx, atom.Metadata.ID, 2, 1)
	if err != nil {
		t.Fatalf("ListRevisionsPage(): %v", err)
	}
	if total != 4 || len(items) != 2 || items[0].Number != 2 || items[1].Number != 3 {
		t.Fatalf("unexpected revision page: total=%d items=%#v", total, items)
	}
	items, total, err = s.ListRevisionsPage(ctx, atom.Metadata.ID, 2, 3)
	if err != nil {
		t.Fatalf("ListRevisionsPage(last): %v", err)
	}
	if total != 4 || len(items) != 1 || items[0].Number != 4 {
		t.Fatalf("unexpected last revision page: total=%d items=%#v", total, items)
	}
	if _, _, err := s.ListRevisionsPage(ctx, "missing", 2, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing atom page error=%v, want ErrNotFound", err)
	}
	if _, _, err := s.ListRevisionsPage(ctx, atom.Metadata.ID, MaxPageLimit+1, 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid page error=%v, want ErrInvalid", err)
	}
}
