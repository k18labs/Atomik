package state

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
)

func TestSQLitePolicyDecisionBackendConformance(t *testing.T) {
	store, _ := openTestStore(t)
	runPolicyDecisionBackendConformance(t, store)
}

func runPolicyDecisionBackendConformance(t *testing.T, backend PolicyDecisionBackend) []PolicyDecision {
	t.Helper()
	ctx := context.Background()
	created := make([]PolicyDecision, 0, 4)
	for i := 0; i < 4; i++ {
		outcome := PolicyAccepted
		if i%2 == 1 {
			outcome = PolicyRejected
		}
		decision, err := backend.AppendPolicyDecision(ctx, fmt.Sprintf("policy-conformance-%d", i), outcome, fmt.Sprintf("reason_%d", i), fmt.Sprintf("subject-%d", i))
		if err != nil {
			t.Fatalf("AppendPolicyDecision(%d): %v", i, err)
		}
		if !validStoredPolicyDecision(decision) {
			t.Fatalf("AppendPolicyDecision(%d) returned invalid record: %#v", i, decision)
		}
		created = append(created, decision)
	}
	newest, err := backend.ListPolicyDecisions(ctx, 4, 0)
	if err != nil || len(newest) != len(created) {
		t.Fatalf("ListPolicyDecisions newest page = %d items, err %v", len(newest), err)
	}
	for i := range created {
		want := created[len(created)-1-i]
		if !samePolicyDecision(newest[i], want) {
			t.Fatalf("newest[%d]=%#v, want %#v", i, newest[i], want)
		}
	}
	olderPage, err := backend.ListPolicyDecisions(ctx, 2, 2)
	if err != nil || len(olderPage) != 2 || !samePolicyDecision(olderPage[0], created[1]) || !samePolicyDecision(olderPage[1], created[0]) {
		t.Fatalf("older policy page=%#v err=%v", olderPage, err)
	}
	emptyPage, err := backend.ListPolicyDecisions(ctx, 1, 1<<30)
	if err != nil || len(emptyPage) != 0 {
		t.Fatalf("out-of-range policy page=%#v err=%v", emptyPage, err)
	}
	if _, err := backend.ListPolicyDecisions(ctx, MaxPageLimit+1, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("unbounded policy page err=%v, want ErrInvalid", err)
	}
	if _, err := backend.ListPolicyDecisions(ctx, 1, -1); !errors.Is(err, ErrInvalid) {
		t.Errorf("negative policy offset err=%v, want ErrInvalid", err)
	}
	if _, err := backend.AppendPolicyDecision(ctx, "", PolicyAccepted, "valid_code", "subject"); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty actor err=%v, want ErrInvalid", err)
	}
	if _, err := backend.AppendPolicyDecision(ctx, "operator", PolicyAccepted, "secret=not-a-reason-code", "subject"); !errors.Is(err, ErrInvalid) {
		t.Errorf("unbounded reason code err=%v, want ErrInvalid", err)
	}
	serialized, err := json.Marshal(newest)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"manifest", "request_body", "secret_value"} {
		if json.Valid(serialized) && len(serialized) > 0 && bytes.Contains(serialized, []byte(forbidden)) {
			t.Errorf("policy listing contains forbidden field %q: %s", forbidden, serialized)
		}
	}
	return created
}

func TestEtcdPolicyDecisionAppendReconcilesUncertainCommit(t *testing.T) {
	store := newMemoryEtcdPolicyDecisionStore(100)
	store.commitThenLoseResponse = true
	want := PolicyDecision{ID: "stable-test-id", OccurredAt: time.Now().UTC(), ActorID: "test-operator", Outcome: PolicyAccepted, Code: "valid_spec", SubjectID: "subject-test"}
	got, err := appendEtcdPolicyDecision(context.Background(), store, want)
	if err != nil || !samePolicyDecision(got, want) {
		t.Fatalf("append after lost response = %#v, err %v", got, err)
	}
	if store.transactionCalls != 1 {
		t.Fatalf("uncertain committed append made %d transaction calls, want exactly 1", store.transactionCalls)
	}
	page, err := listEtcdPolicyDecisions(context.Background(), store, 1, 0)
	if err != nil || len(page) != 1 || !samePolicyDecision(page[0], want) {
		t.Fatalf("policy page after reconciled append=%#v err=%v", page, err)
	}
}

func TestEtcdPolicyDecisionAppendRejectsInsufficientTransactionBound(t *testing.T) {
	store := newMemoryEtcdPolicyDecisionStore(6)
	want := PolicyDecision{ID: "bounded-test-id", OccurredAt: time.Now().UTC(), ActorID: "test-operator", Outcome: PolicyAccepted, Code: "valid_spec", SubjectID: "subject-test"}
	if _, err := appendEtcdPolicyDecision(context.Background(), store, want); !errors.Is(err, ErrEtcdTxnTooLarge) {
		t.Fatalf("append with five operation bound err=%v, want ErrEtcdTxnTooLarge", err)
	}
	if store.transactionCalls != 0 {
		t.Fatalf("insufficient operation bound reached transaction RPC %d times", store.transactionCalls)
	}
	if store.getCalls != 0 {
		t.Fatalf("insufficient operation bound made %d reads before rejection", store.getCalls)
	}
}

func TestEtcdPolicyDecisionAppendAtExactGuardedOperationBound(t *testing.T) {
	store := newMemoryEtcdPolicyDecisionStore(7) // six append operations plus readiness compare
	want := PolicyDecision{ID: "exact-bound-test-id", OccurredAt: time.Now().UTC(), ActorID: "test-operator", Outcome: PolicyAccepted, Code: "valid_spec", SubjectID: "subject-test"}
	got, err := appendEtcdPolicyDecision(context.Background(), store, want)
	if err != nil || !samePolicyDecision(got, want) {
		t.Fatalf("append at exact guarded bound = %#v, err %v", got, err)
	}
	if store.transactionCalls != 1 {
		t.Fatalf("exact-bound append transaction calls=%d, want 1", store.transactionCalls)
	}
}

func TestEtcdPolicyDecisionConcurrentAppendsRemainOrdered(t *testing.T) {
	store := newMemoryEtcdPolicyDecisionStore(100)
	const writers = 8
	created := make([]PolicyDecision, writers)
	results := make(chan error, writers)
	var ready, done sync.WaitGroup
	start := make(chan struct{})
	for i := range created {
		id, err := newID()
		if err != nil {
			t.Fatal(err)
		}
		created[i] = PolicyDecision{ID: id, OccurredAt: time.Now().UTC(), ActorID: fmt.Sprintf("writer-%d", i), Outcome: PolicyAccepted, Code: "valid_spec", SubjectID: fmt.Sprintf("subject-%d", i)}
	}
	for i := range created {
		ready.Add(1)
		done.Add(1)
		go func(index int) {
			defer done.Done()
			ready.Done()
			<-start
			var err error
			created[index], err = appendEtcdPolicyDecision(context.Background(), store, created[index])
			results <- err
		}(i)
	}
	ready.Wait()
	close(start)
	done.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatalf("concurrent policy append: %v", err)
		}
	}
	page, err := listEtcdPolicyDecisions(context.Background(), store, writers, 0)
	if err != nil || len(page) != writers {
		t.Fatalf("concurrent policy list count=%d err=%v", len(page), err)
	}
	seen := make(map[string]bool, writers)
	for _, decision := range page {
		seen[decision.ID] = true
	}
	for _, decision := range created {
		if !seen[decision.ID] {
			t.Fatalf("concurrent decision %s missing from page", decision.ID)
		}
	}
}

type memoryEtcdPolicyKV struct {
	value   []byte
	mod     int64
	version int64
}

type memoryEtcdPolicyDecisionStore struct {
	mu                     sync.Mutex
	values                 map[string]memoryEtcdPolicyKV
	revision               int64
	maxOps                 int
	getCalls               int
	transactionCalls       int
	commitThenLoseResponse bool
}

func newMemoryEtcdPolicyDecisionStore(maxOps int) *memoryEtcdPolicyDecisionStore {
	return &memoryEtcdPolicyDecisionStore{values: make(map[string]memoryEtcdPolicyKV), maxOps: maxOps}
}

func (s *memoryEtcdPolicyDecisionStore) operationLimit() int {
	if s.maxOps <= 1 {
		return 0
	}
	return s.maxOps - 1
}

func (s *memoryEtcdPolicyDecisionStore) Get(_ context.Context, key string) ([]byte, int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.getCalls++
	item, ok := s.values[key]
	return append([]byte(nil), item.value...), item.mod, ok, nil
}

func (s *memoryEtcdPolicyDecisionStore) GetMany(_ context.Context, keys ...string) (map[string]EtcdKV, int64, error) {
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

func (s *memoryEtcdPolicyDecisionStore) Transact(_ context.Context, transaction EtcdTransaction) (bool, error) {
	if len(transaction.If)+len(transaction.Then)+1 > s.maxOps {
		return false, ErrEtcdTxnTooLarge
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.transactionCalls++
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
		s.values[mutation.Key] = memoryEtcdPolicyKV{value: append([]byte(nil), mutation.Value...), mod: s.revision, version: version}
	}
	if s.commitThenLoseResponse {
		s.commitThenLoseResponse = false
		return false, errors.New("simulated lost transaction response")
	}
	return true, nil
}

var _ etcdPolicyDecisionStore = (*memoryEtcdPolicyDecisionStore)(nil)
var _ PolicyDecisionBackend = (*Store)(nil)
var _ PolicyDecisionBackend = (*EtcdAtomBackend)(nil)
