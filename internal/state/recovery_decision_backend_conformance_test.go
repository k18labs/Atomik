package state

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
)

func TestSQLiteAgentRecoveryDecisionBackendConformance(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	registration := NodeRegistration{ID: "recovery-conformance", CertificateFingerprint: nodeFingerprint("recovery", "conformance")}
	if _, err := store.RegisterNode(ctx, registration); err != nil {
		t.Fatal(err)
	}
	runAgentRecoveryDecisionBackendConformance(t, store, registration.ID, registration.CertificateFingerprint)
	if err := store.RevokeNode(ctx, registration.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecordAgentRecoveryDecision(ctx, registration.ID, registration.CertificateFingerprint, "assignment-after-revoke", 1, AgentRecoveryDecisionStopped, AgentRecoveryReasonAssignmentNotAdoptable); !errors.Is(err, ErrNodeUnauthorized) {
		t.Fatalf("revoked node recovery decision err=%v, want ErrNodeUnauthorized", err)
	}
}

func runAgentRecoveryDecisionBackendConformance(t *testing.T, backend AgentRecoveryDecisionBackend, nodeID, fingerprint string) []AgentRecoveryDecision {
	t.Helper()
	ctx := context.Background()
	first, err := backend.RecordAgentRecoveryDecision(ctx, nodeID, fingerprint, "assignment-contract-1", 3, AgentRecoveryDecisionAdopted, AgentRecoveryReasonRuntimeIdentityVerified)
	if err != nil || !validStoredEtcdRecoveryDecision(first) {
		t.Fatalf("RecordAgentRecoveryDecision first=%#v err=%v", first, err)
	}
	retry, err := backend.RecordAgentRecoveryDecision(ctx, nodeID, fingerprint, "assignment-contract-1", 3, AgentRecoveryDecisionAdopted, AgentRecoveryReasonRuntimeIdentityVerified)
	if err != nil || retry.ID != first.ID || !retry.OccurredAt.Equal(first.OccurredAt) {
		t.Fatalf("idempotent recovery retry=%#v err=%v; want original %#v", retry, err, first)
	}
	second, err := backend.RecordAgentRecoveryDecision(ctx, nodeID, fingerprint, "assignment-contract-2", 4, AgentRecoveryDecisionBlocked, AgentRecoveryReasonRuntimeIdentityAmbiguous)
	if err != nil || second.ID == first.ID {
		t.Fatalf("distinct recovery decision=%#v err=%v", second, err)
	}
	newest, err := backend.ListAgentRecoveryDecisions(ctx, 2, 0)
	if err != nil || len(newest) != 2 || newest[0].ID != second.ID || newest[1].ID != first.ID {
		t.Fatalf("newest recovery decisions=%#v err=%v", newest, err)
	}
	older, err := backend.ListAgentRecoveryDecisions(ctx, 1, 1)
	if err != nil || len(older) != 1 || older[0].ID != first.ID {
		t.Fatalf("older recovery page=%#v err=%v", older, err)
	}
	empty, err := backend.ListAgentRecoveryDecisions(ctx, 1, 1<<30)
	if err != nil || len(empty) != 0 {
		t.Fatalf("out-of-range recovery page=%#v err=%v", empty, err)
	}
	if _, err := backend.ListAgentRecoveryDecisions(ctx, MaxPageLimit+1, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("unbounded recovery page err=%v, want ErrInvalid", err)
	}
	if _, err := backend.ListAgentRecoveryDecisions(ctx, 1, -1); !errors.Is(err, ErrInvalid) {
		t.Errorf("negative recovery offset err=%v, want ErrInvalid", err)
	}
	if _, err := backend.RecordAgentRecoveryDecision(ctx, nodeID, "bad-fingerprint", "assignment-contract-3", 5, AgentRecoveryDecisionBlocked, AgentRecoveryReasonRuntimeIdentityAmbiguous); !errors.Is(err, ErrInvalid) {
		t.Errorf("invalid certificate fingerprint err=%v, want ErrInvalid", err)
	}
	if _, err := backend.RecordAgentRecoveryDecision(ctx, nodeID, fingerprint, "assignment-contract-4", 5, AgentRecoveryDecisionAdopted, AgentRecoveryReasonRuntimeIdentityAmbiguous); !errors.Is(err, ErrInvalid) {
		t.Errorf("inconsistent decision/reason err=%v, want ErrInvalid", err)
	}
	if _, err := backend.RecordAgentRecoveryDecision(ctx, nodeID, nodeFingerprint("wrong", "certificate"), "assignment-contract-1", 3, AgentRecoveryDecisionAdopted, AgentRecoveryReasonRuntimeIdentityVerified); !errors.Is(err, ErrNodeUnauthorized) {
		t.Errorf("wrong enrolled fingerprint err=%v, want ErrNodeUnauthorized", err)
	}
	return []AgentRecoveryDecision{first, second}
}

func TestEtcdAgentRecoveryDecisionReconcilesUncertainCommit(t *testing.T) {
	store := newMemoryEtcdRecoveryDecisionStore(100)
	nodeID := "node-recovery-test"
	fingerprint := nodeFingerprint("recovery", "uncertain")
	if err := store.registerApprovedNode(nodeID, fingerprint); err != nil {
		t.Fatal(err)
	}
	store.commitThenLoseResponse = true
	first, err := recordEtcdAgentRecoveryDecision(context.Background(), store, nodeID, fingerprint, "assignment-uncertain", 7, AgentRecoveryDecisionBlocked, AgentRecoveryReasonRuntimeIdentityAmbiguous)
	if err != nil {
		t.Fatalf("record after uncertain commit: %v", err)
	}
	if store.transactionCalls != 1 {
		t.Fatalf("uncertain committed append made %d transaction calls, want exactly one", store.transactionCalls)
	}
	retry, err := recordEtcdAgentRecoveryDecision(context.Background(), store, nodeID, fingerprint, "assignment-uncertain", 7, AgentRecoveryDecisionBlocked, AgentRecoveryReasonRuntimeIdentityAmbiguous)
	if err != nil || retry.ID != first.ID || !retry.OccurredAt.Equal(first.OccurredAt) {
		t.Fatalf("idempotent recovery retry=%#v err=%v; want %#v", retry, err, first)
	}
	if store.transactionCalls != 1 {
		t.Fatalf("idempotent retry issued another transaction; calls=%d", store.transactionCalls)
	}
}

func TestEtcdAgentRecoveryDecisionSerializesWithNodeRevocation(t *testing.T) {
	store := newMemoryEtcdRecoveryDecisionStore(100)
	nodeID := "node-revoke-race"
	fingerprint := nodeFingerprint("recovery", "revocation")
	if err := store.registerApprovedNode(nodeID, fingerprint); err != nil {
		t.Fatal(err)
	}
	store.revokeNodeBeforeTransaction = true
	if _, err := recordEtcdAgentRecoveryDecision(context.Background(), store, nodeID, fingerprint, "assignment-race", 8, AgentRecoveryDecisionStopped, AgentRecoveryReasonAssignmentNotAdoptable); !errors.Is(err, ErrNodeUnauthorized) {
		t.Fatalf("recovery racing revocation err=%v, want ErrNodeUnauthorized", err)
	}
	page, err := listEtcdAgentRecoveryDecisions(context.Background(), store, 1, 0)
	if err != nil || len(page) != 0 {
		t.Fatalf("revoked node wrote a recovery decision: page=%#v err=%v", page, err)
	}
}

func TestEtcdAgentRecoveryDecisionRechecksAuthorizationBeforeReturningCompetingRetry(t *testing.T) {
	store := newMemoryEtcdRecoveryDecisionStore(100)
	nodeID := "node-recovery-revoked-retry"
	fingerprint := nodeFingerprint("recovery", "revoked-retry")
	if err := store.registerApprovedNode(nodeID, fingerprint); err != nil {
		t.Fatal(err)
	}
	store.revokeNodeAfterSuccessfulTransactionKey, _ = etcdKey("nodes", nodeID)
	store.revokeNodeAfterSuccessfulTransaction = true
	if _, err := recordEtcdAgentRecoveryDecision(context.Background(), store, nodeID, fingerprint, "assignment-revoked-retry", 10, AgentRecoveryDecisionBlocked, AgentRecoveryReasonRunningProcessNotFound); !errors.Is(err, ErrNodeUnauthorized) {
		t.Fatalf("post-compare readback returned a record after revocation: err=%v, want ErrNodeUnauthorized", err)
	}
	page, err := listEtcdAgentRecoveryDecisions(context.Background(), store, 1, 0)
	if err != nil || len(page) != 1 {
		t.Fatalf("simulated competing append state page=%#v err=%v", page, err)
	}
}

func TestEtcdAgentRecoveryDecisionConcurrentRetriesAppendOnce(t *testing.T) {
	store := newMemoryEtcdRecoveryDecisionStore(100)
	nodeID := "node-concurrent-recovery"
	fingerprint := nodeFingerprint("recovery", "concurrent")
	if err := store.registerApprovedNode(nodeID, fingerprint); err != nil {
		t.Fatal(err)
	}
	const callers = 8
	var ready, done sync.WaitGroup
	start := make(chan struct{})
	results := make(chan AgentRecoveryDecision, callers)
	errs := make(chan error, callers)
	for i := 0; i < callers; i++ {
		ready.Add(1)
		done.Add(1)
		go func() {
			defer done.Done()
			ready.Done()
			<-start
			item, err := recordEtcdAgentRecoveryDecision(context.Background(), store, nodeID, fingerprint, "assignment-same", 9, AgentRecoveryDecisionAdopted, AgentRecoveryReasonRuntimeIdentityVerified)
			results <- item
			errs <- err
		}()
	}
	ready.Wait()
	close(start)
	done.Wait()
	close(results)
	close(errs)
	var wantedID string
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent recovery decision: %v", err)
		}
	}
	for item := range results {
		if wantedID == "" {
			wantedID = item.ID
		}
		if item.ID != wantedID {
			t.Fatalf("concurrent idempotent results differ: got %s want %s", item.ID, wantedID)
		}
	}
	if store.transactionCalls < 1 || store.transactionCalls > callers {
		t.Fatalf("concurrent transaction call count=%d", store.transactionCalls)
	}
	page, err := listEtcdAgentRecoveryDecisions(context.Background(), store, 2, 0)
	if err != nil || len(page) != 1 || page[0].ID != wantedID {
		t.Fatalf("concurrent recovery list=%#v err=%v", page, err)
	}
}

func TestEtcdAgentRecoveryDecisionRejectsInsufficientTransactionBound(t *testing.T) {
	store := newMemoryEtcdRecoveryDecisionStore(7)
	nodeID := "node-small-bound"
	fingerprint := nodeFingerprint("recovery", "bound")
	if err := store.registerApprovedNode(nodeID, fingerprint); err != nil {
		t.Fatal(err)
	}
	if _, err := recordEtcdAgentRecoveryDecision(context.Background(), store, nodeID, fingerprint, "assignment-bound", 1, AgentRecoveryDecisionAdopted, AgentRecoveryReasonRuntimeIdentityVerified); !errors.Is(err, ErrEtcdTxnTooLarge) {
		t.Fatalf("append with six-operation bound err=%v, want ErrEtcdTxnTooLarge", err)
	}
	if store.transactionCalls != 0 {
		t.Fatalf("insufficient operation bound reached transaction %d times", store.transactionCalls)
	}
	if store.getCalls != 0 {
		t.Fatalf("insufficient operation bound made %d reads before rejection", store.getCalls)
	}
}

func TestEtcdAgentRecoveryDecisionAppendAtExactGuardedOperationBound(t *testing.T) {
	store := newMemoryEtcdRecoveryDecisionStore(8) // seven append operations plus readiness compare
	nodeID := "node-exact-bound"
	fingerprint := nodeFingerprint("recovery", "exact-bound")
	if err := store.registerApprovedNode(nodeID, fingerprint); err != nil {
		t.Fatal(err)
	}
	decision, err := recordEtcdAgentRecoveryDecision(context.Background(), store, nodeID, fingerprint, "assignment-exact", 1, AgentRecoveryDecisionAdopted, AgentRecoveryReasonRuntimeIdentityVerified)
	if err != nil {
		t.Fatalf("append at exact guarded bound: %v", err)
	}
	if decision.ID == "" || store.transactionCalls != 1 {
		t.Fatalf("exact-bound decision=%#v transaction calls=%d", decision, store.transactionCalls)
	}
}

type memoryEtcdRecoveryKV struct {
	value   []byte
	mod     int64
	version int64
}

type memoryEtcdRecoveryDecisionStore struct {
	mu                                      sync.Mutex
	values                                  map[string]memoryEtcdRecoveryKV
	revision                                int64
	maxOps                                  int
	getCalls                                int
	transactionCalls                        int
	commitThenLoseResponse                  bool
	revokeNodeBeforeTransaction             bool
	revokeNodeAfterSuccessfulTransactionKey string
	revokeNodeAfterSuccessfulTransaction    bool
}

func newMemoryEtcdRecoveryDecisionStore(maxOps int) *memoryEtcdRecoveryDecisionStore {
	return &memoryEtcdRecoveryDecisionStore{values: make(map[string]memoryEtcdRecoveryKV), maxOps: maxOps}
}

func (s *memoryEtcdRecoveryDecisionStore) operationLimit() int {
	if s.maxOps <= 1 {
		return 0
	}
	return s.maxOps - 1
}

func (s *memoryEtcdRecoveryDecisionStore) registerApprovedNode(nodeID, fingerprint string) error {
	key, err := etcdKey("nodes", nodeID)
	if err != nil {
		return err
	}
	data, err := encodeEtcdValue("node", NodeRecord{ID: nodeID, Status: NodeStatusApproved, CertificateFingerprint: fingerprint, RegisteredAt: time.Now().UTC()})
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revision++
	s.values[key] = memoryEtcdRecoveryKV{value: data, mod: s.revision, version: 1}
	return nil
}

func (s *memoryEtcdRecoveryDecisionStore) Get(_ context.Context, key string) ([]byte, int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.getCalls++
	item, ok := s.values[key]
	return append([]byte(nil), item.value...), item.mod, ok, nil
}

func (s *memoryEtcdRecoveryDecisionStore) GetMany(_ context.Context, keys ...string) (map[string]EtcdKV, int64, error) {
	if len(keys) == 0 || len(keys) > maxEtcdReadDataKeys || len(keys)+1 > s.maxOps {
		return nil, 0, ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.getCalls++
	result := make(map[string]EtcdKV, len(keys))
	for _, key := range keys {
		if item, ok := s.values[key]; ok {
			result[key] = EtcdKV{Key: key, Value: append([]byte(nil), item.value...), ModRevision: item.mod}
		}
	}
	return result, s.revision, nil
}

func (s *memoryEtcdRecoveryDecisionStore) Transact(_ context.Context, transaction EtcdTransaction) (bool, error) {
	if len(transaction.If)+len(transaction.Then)+1 > s.maxOps {
		return false, ErrEtcdTxnTooLarge
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.transactionCalls++
	if s.revokeNodeBeforeTransaction {
		s.revokeNodeBeforeTransaction = false
		for _, comparison := range transaction.If {
			compare := comparison.GetCompare()
			if compare.GetTarget() == etcdserverpb.Compare_MOD {
				key := string(compare.Key)
				if item, ok := s.values[key]; ok {
					var node NodeRecord
					if err := decodeEtcdValue(item.value, "node", &node); err != nil {
						return false, err
					}
					node.Status = NodeStatusRevoked
					node.RevokedAt = time.Now().UTC()
					data, err := encodeEtcdValue("node", node)
					if err != nil {
						return false, err
					}
					s.revision++
					s.values[key] = memoryEtcdRecoveryKV{value: data, mod: s.revision, version: item.version + 1}
				}
			}
		}
	}
	for _, comparison := range transaction.If {
		compare := comparison.GetCompare()
		item, exists := s.values[string(compare.Key)]
		var actual, expected int64
		switch compare.GetTarget() {
		case etcdserverpb.Compare_VERSION:
			if exists {
				actual = item.version
			}
			expected = compare.GetVersion()
		case etcdserverpb.Compare_MOD:
			if exists {
				actual = item.mod
			}
			expected = compare.GetModRevision()
		default:
			return false, fmt.Errorf("unsupported fake comparison target %s", compare.GetTarget())
		}
		if actual != expected {
			return false, ErrEtcdCompareFailed
		}
	}
	s.revision++
	for _, mutation := range transaction.Then {
		if mutation.Delete {
			delete(s.values, mutation.Key)
			continue
		}
		version := int64(1)
		if previous, exists := s.values[mutation.Key]; exists {
			version = previous.version + 1
		}
		s.values[mutation.Key] = memoryEtcdRecoveryKV{value: append([]byte(nil), mutation.Value...), mod: s.revision, version: version}
	}
	if s.revokeNodeAfterSuccessfulTransaction {
		s.revokeNodeAfterSuccessfulTransaction = false
		item := s.values[s.revokeNodeAfterSuccessfulTransactionKey]
		var node NodeRecord
		if err := decodeEtcdValue(item.value, "node", &node); err != nil {
			return false, err
		}
		node.Status = NodeStatusRevoked
		node.RevokedAt = time.Now().UTC()
		data, err := encodeEtcdValue("node", node)
		if err != nil {
			return false, err
		}
		s.revision++
		s.values[s.revokeNodeAfterSuccessfulTransactionKey] = memoryEtcdRecoveryKV{value: data, mod: s.revision, version: item.version + 1}
		return false, ErrEtcdCompareFailed
	}
	if s.commitThenLoseResponse {
		s.commitThenLoseResponse = false
		return false, errors.New("simulated lost recovery transaction response")
	}
	return true, nil
}

var _ etcdRecoveryDecisionStore = (*memoryEtcdRecoveryDecisionStore)(nil)
