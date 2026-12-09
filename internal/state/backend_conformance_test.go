package state

import (
	"context"
	"errors"
	"testing"
)

// TestSQLiteManagementBackendConformance exercises atom, revision, and audit
// guarantees through ManagementBackend rather than SQLite-specific helpers.
// Future implementations can call the same contract with their own fixture.
func TestSQLiteManagementBackendConformance(t *testing.T) {
	store, _ := openTestStore(t)
	runAtomRevisionAuditConformance(t, store)
}

func runAtomRevisionAuditConformance(t *testing.T, backend ManagementBackend) {
	t.Helper()
	ctx := context.Background()
	if err := backend.Ping(ctx); err != nil {
		t.Fatalf("Ping(): %v", err)
	}

	created, err := backend.CreateAtomAudited(ctx, "contract-creator", testAtom("backend-contract"))
	if err != nil {
		t.Fatalf("CreateAtomAudited(): %v", err)
	}
	if created.Metadata.Generation != 1 || created.Metadata.ResourceVersion != 1 {
		t.Fatalf("initial versions=%#v, want generation and resource version 1", created.Metadata)
	}
	loaded, err := backend.GetAtom(ctx, created.Metadata.ID)
	if err != nil || loaded.Metadata.ID != created.Metadata.ID || loaded.Spec.Name != created.Spec.Name {
		t.Fatalf("GetAtom()=%#v err=%v", loaded, err)
	}
	byName, err := backend.GetAtomByName(ctx, created.Metadata.Namespace, created.Metadata.Name)
	if err != nil || byName.Metadata.ID != created.Metadata.ID {
		t.Fatalf("GetAtomByName()=%#v err=%v", byName, err)
	}
	revision, err := backend.GetRevision(ctx, created.Metadata.ID, 1)
	if err != nil || revision.CreatedBy != "contract-creator" {
		t.Fatalf("revision 1=%#v err=%v", revision, err)
	}
	events, err := backend.ListAuditEvents(ctx, created.Metadata.ID, 10, 0)
	if err != nil || len(events) != 1 || events[0].ActorID != "contract-creator" || events[0].Revision != 1 || events[0].Generation != 1 {
		t.Fatalf("creation audit events=%#v err=%v", events, err)
	}

	updatedSpec := created.Spec
	updatedSpec.Replicas = 2
	updated, err := backend.UpdateSpecAudited(ctx, "contract-scaler", AuditActionScale, created.Metadata.ID, created.Metadata.Generation, created.Metadata.ResourceVersion, updatedSpec)
	if err != nil {
		t.Fatalf("UpdateSpecAudited(): %v", err)
	}
	if updated.Metadata.Generation != 2 || updated.Metadata.ResourceVersion != 2 || updated.Spec.Replicas != 2 {
		t.Fatalf("updated atom=%#v", updated)
	}
	revision, err = backend.GetRevision(ctx, created.Metadata.ID, 2)
	if err != nil || revision.CreatedBy != "contract-scaler" {
		t.Fatalf("revision 2=%#v err=%v", revision, err)
	}

	// A rejected stale write must not append either a revision or an audit event.
	staleSpec := updated.Spec
	staleSpec.Replicas = 3
	if _, err := backend.UpdateSpecAudited(ctx, "contract-stale-writer", AuditActionScale, created.Metadata.ID, 1, 1, staleSpec); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale update err=%v, want conflict", err)
	}
	current, err := backend.GetAtom(ctx, created.Metadata.ID)
	if err != nil || current.Metadata.Generation != 2 || current.Spec.Replicas != 2 {
		t.Fatalf("stale update changed current atom=%#v err=%v", current, err)
	}
	revisions, totalRevisions, err := backend.ListRevisionsPage(ctx, created.Metadata.ID, 10, 0)
	if err != nil || totalRevisions != 2 || len(revisions) != 2 {
		t.Fatalf("after stale update revisions=%d total=%d err=%v", len(revisions), totalRevisions, err)
	}
	events, err = backend.ListAuditEvents(ctx, created.Metadata.ID, 10, 0)
	if err != nil || len(events) != 2 {
		t.Fatalf("stale update appended audit event: events=%#v err=%v", events, err)
	}

	rolledBack, err := backend.UpdateSpecRollbackAudited(ctx, "contract-operator", created.Metadata.ID, current.Metadata.Generation, current.Metadata.ResourceVersion, created.Spec, 1)
	if err != nil {
		t.Fatalf("UpdateSpecRollbackAudited(): %v", err)
	}
	if rolledBack.Metadata.Generation != 3 || rolledBack.Spec.Replicas != 1 {
		t.Fatalf("rollback result=%#v", rolledBack)
	}
	events, err = backend.ListAuditEvents(ctx, created.Metadata.ID, 10, 0)
	if err != nil || len(events) != 3 || events[0].Action != AuditActionRollback || events[0].ActorID != "contract-operator" || events[0].Revision != 3 || events[0].RollbackTarget != 1 {
		t.Fatalf("rollback audit events=%#v err=%v", events, err)
	}
	rollbackRevision, err := backend.GetRevision(ctx, created.Metadata.ID, 3)
	if err != nil || rollbackRevision.CreatedBy != "contract-operator" {
		t.Fatalf("rollback revision=%#v err=%v", rollbackRevision, err)
	}
	page, totalAtoms, err := backend.ListAtomsPage(ctx, created.Metadata.Namespace, 10, 0)
	if err != nil || totalAtoms != 1 || len(page) != 1 || page[0].Metadata.ID != created.Metadata.ID {
		t.Fatalf("atom page=%#v total=%d err=%v", page, totalAtoms, err)
	}
}
