//go:build etcdintegration

package state

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

// runEtcdAgentRecoveryDecisionBackendConformance exercises authenticated,
// idempotent recovery decisions against a real EtcdStore. The enrolled node
// and append-only recovery records remain in the dedicated integration
// keyspace; deleting them would corrupt the global sequence history.
func runEtcdAgentRecoveryDecisionBackendConformance(t *testing.T, store *EtcdStore) {
	t.Helper()
	backend, err := NewEtcdAtomBackend(store)
	if err != nil {
		t.Fatalf("create etcd recovery decision backend: %v", err)
	}
	uniqueID, err := newID()
	if err != nil {
		t.Fatal(err)
	}
	nodeID := "recovery-integration-" + uniqueID
	fingerprintSum := sha256.Sum256([]byte("atomik-recovery-integration:" + uniqueID))
	registration := NodeRegistration{ID: nodeID, CertificateFingerprint: hex.EncodeToString(fingerprintSum[:])}
	if _, err := backend.RegisterNodeAudited(context.Background(), "recovery-integration-test", registration); err != nil {
		t.Fatalf("register integration recovery node: %v", err)
	}
	runAgentRecoveryDecisionBackendConformance(t, backend, registration.ID, registration.CertificateFingerprint)
	if err := backend.RevokeNodeAudited(context.Background(), "recovery-integration-test", nodeID); err != nil {
		t.Fatalf("revoke integration recovery node: %v", err)
	}
	if _, err := backend.RecordAgentRecoveryDecision(context.Background(), nodeID, registration.CertificateFingerprint, "assignment-after-revoke", 1, AgentRecoveryDecisionStopped, AgentRecoveryReasonAssignmentNotAdoptable); !errors.Is(err, ErrNodeUnauthorized) {
		t.Fatalf("revoked integration node recovery err=%v, want %v", err, ErrNodeUnauthorized)
	}
}
