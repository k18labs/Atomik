package state

import (
	"context"
	"errors"
	"testing"
)

func TestAuditedMutationsAppendActorAndImmutableEvents(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	created, err := s.CreateAtomAudited(ctx, "operator-1", testAtom("audited"))
	if err != nil {
		t.Fatalf("CreateAtomAudited(): %v", err)
	}
	revision, err := s.GetRevision(ctx, created.Metadata.ID, 1)
	if err != nil || revision.CreatedBy != "operator-1" {
		t.Fatalf("initial revision actor=%q err=%v", revision.CreatedBy, err)
	}
	events, err := s.ListAuditEvents(ctx, created.Metadata.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].ActorID != "operator-1" || events[0].Action != AuditActionDeploy || events[0].Generation != 1 || events[0].ResourceVersion != 1 || events[0].Revision != 1 {
		t.Fatalf("initial audit events=%#v", events)
	}

	updatedSpec := created.Spec
	updatedSpec.Replicas = 2
	updated, err := s.UpdateSpecAudited(ctx, "operator-2", AuditActionScale, created.Metadata.ID, created.Metadata.Generation, created.Metadata.ResourceVersion, updatedSpec)
	if err != nil {
		t.Fatalf("UpdateSpecAudited(): %v", err)
	}
	revision, err = s.GetRevision(ctx, updated.Metadata.ID, 2)
	if err != nil || revision.CreatedBy != "operator-2" {
		t.Fatalf("updated revision actor=%q err=%v", revision.CreatedBy, err)
	}
	events, err = s.ListAuditEvents(ctx, created.Metadata.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].Action != AuditActionScale || events[0].ActorID != "operator-2" || events[0].Generation != 2 || events[0].ResourceVersion != 2 || events[0].Revision != 2 {
		t.Fatalf("after scale audit events=%#v", events)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE audit_events SET action='stop' WHERE id=?`, events[0].ID); err == nil {
		t.Fatal("SQLite allowed audit event update")
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM audit_events WHERE id=?`, events[0].ID); err == nil {
		t.Fatal("SQLite allowed audit event deletion")
	}
}

func TestAuditedMutationFailureDoesNotAppendEvent(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	created, err := s.CreateAtomAudited(ctx, "operator-1", testAtom("conflict"))
	if err != nil {
		t.Fatal(err)
	}
	changed := created.Spec
	changed.Replicas = 3
	if _, err := s.UpdateSpecAudited(ctx, "operator-2", AuditActionScale, created.Metadata.ID, 99, created.Metadata.ResourceVersion, changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale update err=%v, want conflict", err)
	}
	if _, err := s.UpdateSpecAudited(ctx, "operator-2", "request-body", created.Metadata.ID, 1, 1, changed); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid action err=%v, want invalid", err)
	}
	if _, err := s.UpdateSpecAudited(ctx, "", AuditActionScale, created.Metadata.ID, 1, 1, changed); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty actor err=%v, want invalid", err)
	}
	events, err := s.ListAuditEvents(ctx, created.Metadata.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Action != AuditActionDeploy {
		t.Fatalf("failed operations appended audit events: %#v", events)
	}
}

func TestAuditInsertFailureRollsBackStateAndRevision(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	created, err := s.CreateAtomAudited(ctx, "operator-1", testAtom("audit-atomic"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `CREATE TRIGGER reject_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'forced audit failure'); END`); err != nil {
		t.Fatal(err)
	}
	updatedSpec := created.Spec
	updatedSpec.Replicas = 4
	if _, err := s.UpdateSpecAudited(ctx, "operator-2", AuditActionScale, created.Metadata.ID, 1, 1, updatedSpec); err == nil {
		t.Fatal("UpdateSpecAudited succeeded despite audit insert failure")
	}
	current, err := s.GetAtom(ctx, created.Metadata.ID)
	if err != nil {
		t.Fatal(err)
	}
	if current.Metadata.Generation != 1 || current.Spec.Replicas != 1 {
		t.Fatalf("mutation committed without its audit row: %#v", current)
	}
	revisions, err := s.ListRevisions(ctx, created.Metadata.ID)
	if err != nil || len(revisions) != 1 {
		t.Fatalf("revision history after audit failure has %d revisions, err=%v", len(revisions), err)
	}
	events, err := s.ListAuditEvents(ctx, created.Metadata.ID, 10, 0)
	if err != nil || len(events) != 1 {
		t.Fatalf("audit history after rejected mutation has %d events, err=%v", len(events), err)
	}
}

func TestAuditedRollbackRecordsTargetAndActor(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	created, err := s.CreateAtomAudited(ctx, "operator-1", testAtom("rollback-audit"))
	if err != nil {
		t.Fatal(err)
	}
	updatedSpec := created.Spec
	updatedSpec.Replicas = 2
	updated, err := s.UpdateSpecAudited(ctx, "operator-2", AuditActionScale, created.Metadata.ID, 1, 1, updatedSpec)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.UpdateSpecRollbackAudited(ctx, "operator-3", created.Metadata.ID, updated.Metadata.Generation, updated.Metadata.ResourceVersion, created.Spec, 1)
	if err != nil {
		t.Fatalf("UpdateSpecRollbackAudited(): %v", err)
	}
	events, err := s.ListAuditEvents(ctx, created.Metadata.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 || events[0].Action != AuditActionRollback || events[0].ActorID != "operator-3" || events[0].Revision != 3 || events[0].RollbackTarget != 1 {
		t.Fatalf("rollback audit events=%#v", events)
	}
}

func TestListAuditEventsRequiresBoundedPagination(t *testing.T) {
	s, _ := openTestStore(t)
	for _, tc := range []struct{ limit, offset int }{{0, 0}, {MaxPageLimit + 1, 0}, {10, -1}} {
		if _, err := s.ListAuditEvents(context.Background(), "", tc.limit, tc.offset); !errors.Is(err, ErrInvalid) {
			t.Errorf("ListAuditEvents(%d,%d) err=%v, want invalid", tc.limit, tc.offset, err)
		}
	}
}
