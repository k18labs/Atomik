//go:build etcdintegration

package state

import "testing"

func runEtcdControllerBackendConformance(t *testing.T, store *EtcdStore) {
	t.Helper()
	backend, err := NewEtcdAtomBackend(store)
	if err != nil {
		t.Fatal(err)
	}
	atoms := runControllerBackendConformance(t, backend)
	etcdIntegrationCleanup(t, t.Context(), store, etcdAtomConformanceCleanupKeys(atoms))
}
