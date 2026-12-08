package state

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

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
