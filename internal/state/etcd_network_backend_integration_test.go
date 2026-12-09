//go:build etcdintegration

package state

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	clientv3 "go.etcd.io/etcd/client/v3"
)

func TestEtcdBondNetworkBackendConformance(t *testing.T) {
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
	})
	allRevisions, _, err := listEtcdBondRecordsAtRevision[domain.Revision](ctx, store, "revisions", "revision", 0)
	if err != nil {
		t.Fatalf("list nested revision keys across pages: %v", err)
	}
	if len(allRevisions) <= maxEtcdPageEntries {
		t.Fatalf("revision fixture has %d records; want more than page limit %d", len(allRevisions), maxEtcdPageEntries)
	}
}
