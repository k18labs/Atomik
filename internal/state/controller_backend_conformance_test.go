package state

import (
	"context"
	"errors"
	"testing"

	"github.com/k18labs/atomik/internal/domain"
)

func TestSQLiteControllerBackendConformance(t *testing.T) {
	store, _ := openTestStore(t)
	runControllerBackendConformance(t, store)
}

type controllerConformanceBackend interface {
	ControllerBackend
	CreateAtomAudited(context.Context, string, domain.Atom) (domain.Atom, error)
	ListAtomsPage(context.Context, string, int, int) ([]domain.Atom, int64, error)
}

func runControllerBackendConformance(t *testing.T, backend controllerConformanceBackend) []domain.Atom {
	t.Helper()
	ctx := context.Background()
	a := testAtom("controller-b")
	a.Metadata.Namespace, a.Spec.Namespace = "controller-space", "controller-space"
	b := testAtom("controller-a")
	b.Metadata.Namespace, b.Spec.Namespace = "controller-space", "controller-space"
	c := testAtom("controller-other")
	createdA, err := backend.CreateAtomAudited(ctx, "controller-test", a)
	if err != nil {
		t.Fatalf("create first controller atom: %v", err)
	}
	createdB, err := backend.CreateAtomAudited(ctx, "controller-test", b)
	if err != nil {
		t.Fatalf("create second controller atom: %v", err)
	}
	createdC, err := backend.CreateAtomAudited(ctx, "controller-test", c)
	if err != nil {
		t.Fatalf("create other-namespace controller atom: %v", err)
	}
	all, err := backend.ListAtoms(ctx, "")
	if err != nil || len(all) != 3 || all[0].Metadata.Name != "controller-a" || all[1].Metadata.Name != "controller-b" {
		t.Fatalf("ListAtoms all=%#v err=%v", all, err)
	}
	filtered, err := backend.ListAtoms(ctx, "controller-space")
	if err != nil || len(filtered) != 2 || filtered[0].Metadata.ID != createdB.Metadata.ID || filtered[1].Metadata.ID != createdA.Metadata.ID {
		t.Fatalf("ListAtoms namespace=%#v err=%v", filtered, err)
	}
	page, total, err := backend.ListAtomsPage(ctx, "controller-space", 1, 1)
	if err != nil || total != 2 || len(page) != 1 || page[0].Metadata.ID != createdA.Metadata.ID {
		t.Fatalf("ListAtomsPage=%#v total=%d err=%v", page, total, err)
	}
	if _, _, err := backend.ListAtomsPage(ctx, "", 0, 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid ListAtomsPage err=%v, want ErrInvalid", err)
	}
	status := createdA.Status
	status.Phase = domain.PhaseRunning
	status.ReadyReplicas = 1
	updated, err := backend.UpdateStatus(ctx, createdA.Metadata.ID, createdA.Metadata.ResourceVersion, status)
	if err != nil || updated.Metadata.Generation != createdA.Metadata.Generation || updated.Metadata.ResourceVersion != createdA.Metadata.ResourceVersion+1 || updated.Status.Phase != domain.PhaseRunning || updated.Status.LastTransitionTime.IsZero() {
		t.Fatalf("UpdateStatus=%#v err=%v", updated, err)
	}
	if _, err := backend.UpdateStatus(ctx, createdA.Metadata.ID, createdA.Metadata.ResourceVersion, status); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale UpdateStatus err=%v, want ErrConflict", err)
	}
	if _, err := backend.UpdateStatus(ctx, "missing-controller-atom", 1, status); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing UpdateStatus err=%v, want ErrNotFound", err)
	}
	if _, err := backend.UpdateStatus(ctx, createdC.Metadata.ID, 0, status); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid UpdateStatus version err=%v, want ErrInvalid", err)
	}
	return []domain.Atom{createdA, createdB, createdC}
}
