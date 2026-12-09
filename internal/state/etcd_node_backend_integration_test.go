//go:build etcdintegration

package state

import (
	"context"
	"testing"
)

func runEtcdNodeAdminBackendConformance(t *testing.T, store *EtcdStore, ctx context.Context) {
	t.Helper()
	backend, err := NewEtcdAtomBackend(store)
	if err != nil {
		t.Fatal(err)
	}
	uniqueID, err := newID()
	if err != nil {
		t.Fatal(err)
	}
	prefix := "backend-node-" + uniqueID
	nodeIDs := runNodeAdminBackendConformance(t, backend, prefix)
	fingerprints := []string{nodeFingerprint(prefix, "a"), nodeFingerprint(prefix, "b")}
	storeKeys := etcdNodeAdminCleanupKeys(t, nodeIDs, fingerprints)
	etcdIntegrationCleanup(t, ctx, store, storeKeys)
}
