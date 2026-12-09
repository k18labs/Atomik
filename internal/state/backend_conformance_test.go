package state

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/k18labs/atomik/internal/domain"
)

// TestSQLiteAtomRevisionBackendConformance exercises atom, revision, and audit
// guarantees through AtomRevisionBackend rather than SQLite-specific helpers.
// Future implementations can call the same contract with their own fixture.
func TestSQLiteAtomRevisionBackendConformance(t *testing.T) {
	store, _ := openTestStore(t)
	runAtomRevisionAuditConformance(t, store, "backend-contract")
	runConcurrentSpecUpdateConformance(t, store, "backend-concurrent")
}

func runConcurrentSpecUpdateConformance(t *testing.T, backend AtomRevisionBackend, atomName string) domain.Atom {
	t.Helper()
	ctx := context.Background()
	created, err := backend.CreateAtomAudited(ctx, "concurrent-seed", testAtom(atomName))
	if err != nil {
		t.Fatalf("create concurrent-update fixture: %v", err)
	}

	const writers = 64
	const rounds = 5
	type result struct{ err error }
	current := created
	for round := 0; round < rounds; round++ {
		start := make(chan struct{})
		results := make(chan result, writers)
		var ready sync.WaitGroup
		var done sync.WaitGroup
		for i := 0; i < writers; i++ {
			ready.Add(1)
			done.Add(1)
			go func(replicaCount int) {
				defer done.Done()
				spec := current.Spec
				spec.Replicas = replicaCount
				ready.Done()
				<-start
				_, err := backend.UpdateSpecAudited(ctx, fmt.Sprintf("concurrent-writer-%02d", replicaCount), AuditActionScale, current.Metadata.ID, current.Metadata.Generation, current.Metadata.ResourceVersion, spec)
				results <- result{err: err}
			}(i + 2)
		}
		ready.Wait()
		close(start)
		done.Wait()
		close(results)

		wins, conflicts := 0, 0
		for result := range results {
			switch {
			case result.err == nil:
				wins++
			case errors.Is(result.err, ErrConflict):
				conflicts++
			default:
				t.Errorf("round %d stale update returned %v, want ErrConflict", round, result.err)
			}
		}
		if wins != 1 || conflicts != writers-1 {
			t.Fatalf("round %d concurrent update results: wins=%d conflicts=%d, want 1 and %d", round, wins, conflicts, writers-1)
		}
		var err error
		current, err = backend.GetAtom(ctx, created.Metadata.ID)
		if err != nil || current.Metadata.Generation != int64(round+2) {
			t.Fatalf("round %d current atom=%#v err=%v", round, current, err)
		}
	}
	revisions, total, err := backend.ListRevisionsPage(ctx, created.Metadata.ID, rounds+1, 0)
	if err != nil || total != rounds+1 || len(revisions) != rounds+1 {
		t.Fatalf("concurrent update revisions=%d total=%d err=%v", len(revisions), total, err)
	}
	events, err := backend.ListAuditEvents(ctx, created.Metadata.ID, rounds+1, 0)
	if err != nil || len(events) != rounds+1 {
		t.Fatalf("concurrent update audit events=%d err=%v", len(events), err)
	}
	return current
}

func runAtomRevisionAuditConformance(t *testing.T, backend AtomRevisionBackend, atomName string) []domain.Atom {
	t.Helper()
	ctx := context.Background()
	if err := backend.Ping(ctx); err != nil {
		t.Fatalf("Ping(): %v", err)
	}

	created, err := backend.CreateAtomAudited(ctx, "contract-creator", testAtom(atomName))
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
	atomPage, atomTotal, err := backend.ListAtomsPage(ctx, created.Metadata.Namespace, 1, 0)
	if err != nil || len(atomPage) > 1 || atomTotal < 1 {
		t.Fatalf("atom page=%#v total=%d err=%v", atomPage, atomTotal, err)
	}
	if pastEnd, total, err := backend.ListAtomsPage(ctx, created.Metadata.Namespace, 1, int(atomTotal)); err != nil || len(pastEnd) != 0 || total != atomTotal {
		t.Fatalf("atom page past end=%#v total=%d err=%v, expected total %d", pastEnd, total, err, atomTotal)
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
	revisionPage, total, err := backend.ListRevisionsPage(ctx, created.Metadata.ID, 1, 1)
	if err != nil || total != 2 || len(revisionPage) != 1 || revisionPage[0].Number != 2 {
		t.Fatalf("revision page=%#v total=%d err=%v", revisionPage, total, err)
	}
	auditPage, err := backend.ListAuditEvents(ctx, created.Metadata.ID, 1, 1)
	if err != nil || len(auditPage) != 1 || auditPage[0].Action != AuditActionDeploy {
		t.Fatalf("audit page=%#v err=%v", auditPage, err)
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

	occupied, err := backend.CreateAtomAudited(ctx, "contract-creator", testAtom(atomName+"-occupied"))
	if err != nil {
		t.Fatalf("create name-collision fixture: %v", err)
	}
	conflictingSpec := current.Spec
	conflictingSpec.Name = occupied.Spec.Name
	if _, err := backend.UpdateSpecAudited(ctx, "contract-renamer", AuditActionDeploy, created.Metadata.ID, current.Metadata.Generation, current.Metadata.ResourceVersion, conflictingSpec); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("rename to occupied name err=%v, want already exists", err)
	}
	stillCurrent, err := backend.GetAtom(ctx, created.Metadata.ID)
	if err != nil || stillCurrent.Metadata.Name != created.Metadata.Name || stillCurrent.Metadata.Generation != current.Metadata.Generation {
		t.Fatalf("conflicting rename changed atom=%#v err=%v", stillCurrent, err)
	}
	revisions, totalRevisions, err = backend.ListRevisionsPage(ctx, created.Metadata.ID, 10, 0)
	if err != nil || totalRevisions != 2 || len(revisions) != 2 {
		t.Fatalf("conflicting rename appended revision: revisions=%#v total=%d err=%v", revisions, totalRevisions, err)
	}
	events, err = backend.ListAuditEvents(ctx, created.Metadata.ID, 10, 0)
	if err != nil || len(events) != 2 {
		t.Fatalf("conflicting rename appended audit: events=%#v err=%v", events, err)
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

	renamedSpec := rolledBack.Spec
	renamedSpec.Name = atomName + "-renamed"
	renamed, err := backend.UpdateSpecAudited(ctx, "contract-renamer", AuditActionDeploy, created.Metadata.ID, rolledBack.Metadata.Generation, rolledBack.Metadata.ResourceVersion, renamedSpec)
	if err != nil {
		t.Fatalf("rename atom: %v", err)
	}
	loadedByNewName, err := backend.GetAtomByName(ctx, renamed.Metadata.Namespace, renamed.Metadata.Name)
	if err != nil || loadedByNewName.Metadata.ID != created.Metadata.ID || loadedByNewName.Metadata.Name != renamed.Metadata.Name {
		t.Fatalf("GetAtomByName() after rename=%#v err=%v", loadedByNewName, err)
	}
	if _, err := backend.GetAtomByName(ctx, created.Metadata.Namespace, created.Metadata.Name); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetAtomByName() at old name err=%v, want not found", err)
	}
	return []domain.Atom{renamed, occupied}
}

func etcdAtomConformanceCleanupKeys(atoms []domain.Atom) []string {
	keys := make([]string, 0, len(atoms)*11)
	for _, atom := range atoms {
		for _, key := range []struct {
			collection string
			parts      []string
		}{{"atoms", []string{atom.Metadata.ID}}, {"atom-names", []string{atom.Metadata.Namespace, atom.Metadata.Name}}, {"revision-counters", []string{atom.Metadata.ID}}} {
			if name, err := etcdKey(key.collection, key.parts...); err == nil {
				keys = append(keys, name)
			}
		}
		for n := int64(1); n <= 4; n++ {
			if key, err := etcdRevisionKey(atom.Metadata.ID, n); err == nil {
				keys = append(keys, key)
			}
			if key, err := etcdAuditKey(atom.Metadata.ID, n); err == nil {
				keys = append(keys, key)
			}
		}
	}
	return keys
}
