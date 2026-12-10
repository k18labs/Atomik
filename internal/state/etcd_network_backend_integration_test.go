//go:build etcdintegration

package state

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	clientv3 "go.etcd.io/etcd/client/v3"
)

func TestEtcdBondNetworkBackendConformance(t *testing.T) {
	if os.Getenv("ATOMIK_ETCD_BOND_QUORUM_LOSS") != "1" {
		t.Skip("set ATOMIK_ETCD_BOND_QUORUM_LOSS=1 to stop two Etcd members during Bond conformance")
	}
	options := etcdIntegrationOptions(t)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	store, err := OpenEtcd(ctx, options)
	if err != nil {
		t.Fatalf("open Etcd integration store: %v", err)
	}
	defer store.Close()
	backend, err := NewEtcdAtomBackend(store)
	if err != nil {
		t.Fatal(err)
	}
	var random [12]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	prefix := "bond-etcd-" + hex.EncodeToString(random[:])
	runBondOverlayBackendConformance(t, backend, prefix)
	runBondEndpointBackendConformance(t, backend, prefix, func(ctx context.Context, atomID string, bonds []domain.Bond) error {
		key, err := etcdKey("atoms", atomID)
		if err != nil {
			return err
		}
		raw, revision, exists, err := store.Get(ctx, key)
		if err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		var atom domain.Atom
		if err := decodeEtcdValue(raw, "atom", &atom); err != nil {
			return err
		}
		atom.Spec.Network.Bonds = bonds
		encoded, err := encodeEtcdValue("atom", atom)
		if err != nil {
			return err
		}
		revisionKey, err := etcdRevisionKey(atomID, atom.Metadata.Generation)
		if err != nil {
			return err
		}
		revisionRaw, revisionMod, revisionExists, err := store.Get(ctx, revisionKey)
		if err != nil {
			return err
		}
		if !revisionExists {
			return ErrNotFound
		}
		var pinned domain.Revision
		if err := decodeEtcdValue(revisionRaw, "revision", &pinned); err != nil {
			return err
		}
		pinned.Spec, err = json.Marshal(atom.Spec)
		if err != nil {
			return err
		}
		pinnedData, err := encodeEtcdValue("revision", pinned)
		if err != nil {
			return err
		}
		ok, err := store.Transact(ctx, EtcdTransaction{If: []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(key), "=", revision), clientv3.Compare(clientv3.ModRevision(revisionKey), "=", revisionMod)}, Then: []EtcdMutation{{Key: key, Value: encoded}, {Key: revisionKey, Value: pinnedData}}})
		if err != nil {
			return err
		}
		if !ok {
			return ErrConflict
		}
		return nil
	}, nil, func(ctx context.Context, bondBackend bondNetworkBackend, source, destination AssignmentRecord) error {
		before, err := bondBackend.ListBondNetworkView(ctx, prefix+"-src", source.AtomID, source.Generation)
		if err != nil || len(before.Endpoints) != 1 {
			return fmt.Errorf("pre-quorum source Bond view endpoints=%d err=%v; want one ready endpoint", len(before.Endpoints), err)
		}
		stopCtx, stopCancel := context.WithTimeout(ctx, 10*time.Second)
		defer stopCancel()
		if err := etcdIntegrationCompose(stopCtx, "stop", "-t", "1", "etcd2", "etcd3"); err != nil {
			return fmt.Errorf("stop Etcd quorum members: %w", err)
		}
		quorumStopped := true
		startMembers := func() error {
			restoreCtx, restoreCancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer restoreCancel()
			if err := etcdIntegrationCompose(restoreCtx, "up", "-d", "--wait", "--wait-timeout", "75", "etcd2", "etcd3"); err != nil {
				return err
			}
			return store.Ping(restoreCtx)
		}
		t.Cleanup(func() {
			if quorumStopped {
				if err := startMembers(); err != nil {
					t.Errorf("restore Etcd quorum after Bond view test: %v", err)
				}
			}
		})
		lossCtx, lossCancel := context.WithTimeout(ctx, 8*time.Second)
		_, lossErr := bondBackend.ListBondNetworkView(lossCtx, prefix+"-src", source.AtomID, source.Generation)
		lossCancel()
		if lossErr == nil {
			return errors.New("Etcd-backed Bond network view succeeded without quorum")
		}
		if err := startMembers(); err != nil {
			return fmt.Errorf("restore Etcd quorum: %w", err)
		}
		quorumStopped = false
		after, err := bondBackend.ListBondNetworkView(ctx, prefix+"-src", source.AtomID, source.Generation)
		if err != nil || len(after.Endpoints) != 1 || after.Endpoints[0].Endpoint.Identity.AssignmentID != destination.ID {
			return fmt.Errorf("post-quorum source Bond view=%+v err=%v; want recovered destination %q", after.Endpoints, err, destination.ID)
		}
		return nil
	})
	// Simulate an imported/pre-marker Etcd state. Unauthenticated requests must
	// not initialize the marker; an authorized view request bootstraps it, then
	// returns a snapshot pinned to the committed marker revision.
	markerKey := etcdBondViewVersionKey()
	_, markerMod, markerExists, err := store.Get(ctx, markerKey)
	if err != nil || !markerExists {
		t.Fatalf("Bond view marker after fixture setup exists=%v err=%v", markerExists, err)
	}
	if ok, err := store.migrationTransact(ctx, EtcdTransaction{If: []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(markerKey), "=", markerMod)}, Then: []EtcdMutation{{Key: markerKey, Delete: true}}}); err != nil || !ok {
		t.Fatalf("remove view marker to simulate imported legacy data: ok=%v err=%v", ok, err)
	}
	sourceAssignments, err := backend.ListAssignmentsForNode(ctx, prefix+"-src", 100, 0)
	if err != nil || len(sourceAssignments) == 0 {
		t.Fatalf("read source assignment for marker bootstrap: assignments=%d err=%v", len(sourceAssignments), err)
	}
	source := sourceAssignments[0]
	if _, err := backend.ListBondNetworkView(ctx, prefix+"-unauthorized", source.AtomID, source.Generation); !errors.Is(err, ErrNodeUnauthorized) {
		t.Fatalf("unauthorized pre-marker view error=%v, want ErrNodeUnauthorized", err)
	}
	if _, _, exists, err := store.Get(ctx, markerKey); err != nil || exists {
		t.Fatalf("unauthorized read created view marker: exists=%v err=%v", exists, err)
	}
	view, err := backend.ListBondNetworkView(ctx, prefix+"-src", source.AtomID, source.Generation)
	if err != nil || view.Version < 1 {
		t.Fatalf("authorized legacy-state view=%#v err=%v", view, err)
	}
	if markerRaw, markerMod, exists, err := store.Get(ctx, markerKey); err != nil || !exists || markerMod != view.Version || string(markerRaw) != "bond-view-v1" {
		t.Fatalf("bootstrapped marker value=%q revision=%d exists=%v view=%d err=%v", markerRaw, markerMod, exists, view.Version, err)
	}
	allRevisions, _, err := listEtcdBondRecordsAtRevision[domain.Revision](ctx, store, "revisions", "revision", 0)
	if err != nil {
		t.Fatalf("list nested revision keys across pages: %v", err)
	}
	if len(allRevisions) <= maxEtcdPageEntries {
		t.Fatalf("revision fixture has %d records; want more than page limit %d", len(allRevisions), maxEtcdPageEntries)
	}
}
