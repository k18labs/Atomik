//go:build etcdintegration

package state

import "testing"

// runEtcdPolicyDecisionBackendConformance runs the shared policy-decision
// contract against a real EtcdStore. The records are intentionally append-only
// and therefore remain in the dedicated integration test keyspace after the
// test; the shared atom fixture must not delete or rewind this sequence.
func runEtcdPolicyDecisionBackendConformance(t *testing.T, store *EtcdStore) {
	t.Helper()
	backend, err := NewEtcdAtomBackend(store)
	if err != nil {
		t.Fatalf("create etcd policy decision backend: %v", err)
	}
	runPolicyDecisionBackendConformance(t, backend)
}
