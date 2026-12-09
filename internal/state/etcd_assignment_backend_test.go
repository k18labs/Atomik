package state

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"go.etcd.io/etcd/api/v3/etcdserverpb"
	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/proto"
)

func TestEtcdAssignmentPreflightIncludesViewMarkerBytes(t *testing.T) {
	key, err := etcdKey("assignments", "byte-budget-assignment")
	if err != nil {
		t.Fatal(err)
	}
	transaction := EtcdTransaction{If: []clientv3.Cmp{clientv3.Compare(clientv3.Version(key), "=", 0)}, Then: []EtcdMutation{{Key: key, Value: []byte("assignment")}}}
	request := &etcdserverpb.TxnRequest{Compare: []*etcdserverpb.Compare{transaction.If[0].GetCompare()}, Success: []*etcdserverpb.RequestOp{mutationRequest(transaction.Then[0])}}
	withoutMarker := proto.Size(request)
	markerKey := etcdBondViewVersionKey()
	markerCompare := clientv3.Compare(clientv3.ModRevision(markerKey), "=", int64(^uint64(0)>>1))
	request.Compare = append(request.Compare, markerCompare.GetCompare())
	request.Success = append(request.Success, mutationRequest(EtcdMutation{Key: markerKey, Value: []byte("bond-view-v1")}))
	withMarker := proto.Size(request)
	if withMarker <= withoutMarker {
		t.Fatalf("marker bytes=%d base bytes=%d; want marker overhead", withMarker, withoutMarker)
	}
	store := newMemoryEtcdAssignmentStore(20, etcdStoreGuardByteOverhead()+withoutMarker)
	if err := validateEtcdAssignmentTxn(store, transaction); !errors.Is(err, ErrEtcdTxnTooLarge) {
		t.Fatalf("assignment preflight without marker bytes err=%v, want ErrEtcdTxnTooLarge", err)
	}
	store.maxBytes = etcdStoreGuardByteOverhead() + withMarker
	if err := validateEtcdAssignmentTxn(store, transaction); err != nil {
		t.Fatalf("assignment preflight at marker byte bound: %v", err)
	}
}

func TestSQLiteAssignmentReadBackendConformance(t *testing.T) {
	store, _ := openTestStore(t)
	atom, node, heartbeat := createAssignmentTestFixture(t, store, "sqlite-assignment-contract")
	runAssignmentReadBackendConformance(t, store, atom, node, heartbeat)
}

func TestEtcdAssignmentReadBackendConformanceWithFakeStore(t *testing.T) {
	store, _ := openTestStore(t)
	atom, node, heartbeat := createAssignmentTestFixture(t, store, "fake-assignment-contract")
	fake := newMemoryEtcdAssignmentStore(100, 1<<20)
	seedMemoryEtcdAssignmentState(t, fake, store, atom, node)
	backend := memoryEtcdAssignmentBackend{store: fake}
	runAssignmentReadBackendConformance(t, backend, atom, node, heartbeat)
	if fake.transactionCalls != 2 {
		t.Fatalf("fake transactions=%d, want heartbeat update plus successful complete set", fake.transactionCalls)
	}
}

func TestEtcdAssignmentSetReconcilesLostResponseWithoutRetry(t *testing.T) {
	store, _ := openTestStore(t)
	atom, node, heartbeat := createAssignmentTestFixture(t, store, "fake-assignment-uncertain")
	fake := newMemoryEtcdAssignmentStore(100, 1<<20)
	seedMemoryEtcdAssignmentState(t, fake, store, atom, node)
	backend := memoryEtcdAssignmentBackend{store: fake}
	heartbeat.Capacity.CPUMilli = 1000
	updatedNode, err := backend.RecordNodeHeartbeat(context.Background(), node.ID, testFingerprint, heartbeat)
	if err != nil {
		t.Fatal(err)
	}
	transactionsBeforeCreate := fake.transactionCalls
	fake.commitThenLoseResponse = true
	placements := []AssignmentPlacement{
		{Replica: 0, NodeID: node.ID, ExpectedHeartbeat: updatedNode.Heartbeat, ExpectedHeartbeatAt: updatedNode.LastHeartbeat},
		{Replica: 1, NodeID: node.ID, ExpectedHeartbeat: updatedNode.Heartbeat, ExpectedHeartbeatAt: updatedNode.LastHeartbeat},
	}
	created, err := createEtcdAssignmentSet(context.Background(), fake, "scheduler", atom.Metadata.ID, atom.Metadata.Generation, placements, time.Minute, time.Minute)
	if err != nil || len(created) != 2 {
		t.Fatalf("assignment set after lost response=%#v err=%v", created, err)
	}
	if fake.transactionCalls != transactionsBeforeCreate+1 {
		t.Fatalf("uncertain assignment create made %d transactions, want exactly one", fake.transactionCalls-transactionsBeforeCreate)
	}
	decisions, err := listEtcdPolicyDecisions(context.Background(), fake, 10, 0)
	if err != nil || len(decisions) != 1 || decisions[0].Code != "placement_accepted" {
		t.Fatalf("atomic policy decision list=%#v err=%v", decisions, err)
	}
}

func TestEtcdAssignmentReservationHeadSerializesCapacity(t *testing.T) {
	ctx := context.Background()
	sqlite, _ := openTestStore(t)
	first, node, heartbeat := createAssignmentTestFixture(t, sqlite, "fake-assignment-race-a")
	heartbeat.Capacity.CPUMilli = 300
	if _, err := sqlite.RecordNodeHeartbeat(ctx, node.ID, testFingerprint, heartbeat); err != nil {
		t.Fatal(err)
	}
	node, err := sqlite.GetNode(ctx, node.ID)
	if err != nil {
		t.Fatal(err)
	}
	secondInput := testAtom("fake-assignment-race-b")
	secondInput.Spec.Digest = "sha256:" + strings.Repeat("b", 64)
	secondInput.Spec.Replicas = 2
	second, err := sqlite.CreateAtomAudited(ctx, "fixture-admin", secondInput)
	if err != nil {
		t.Fatal(err)
	}
	fake := newMemoryEtcdAssignmentStore(100, 1<<20)
	seedMemoryEtcdAssignmentState(t, fake, sqlite, first, node)
	seedMemoryEtcdAssignmentState(t, fake, sqlite, second, node)

	start := make(chan struct{})
	type result struct {
		atomID string
		err    error
	}
	results := make(chan result, 2)
	var ready, done sync.WaitGroup
	for _, atom := range []domain.Atom{first, second} {
		ready.Add(1)
		done.Add(1)
		go func(atom domain.Atom) {
			defer done.Done()
			ready.Done()
			<-start
			placements := []AssignmentPlacement{
				{Replica: 0, NodeID: node.ID, ExpectedHeartbeat: &heartbeat, ExpectedHeartbeatAt: node.LastHeartbeat},
				{Replica: 1, NodeID: node.ID, ExpectedHeartbeat: &heartbeat, ExpectedHeartbeatAt: node.LastHeartbeat},
			}
			_, err := createEtcdAssignmentSet(ctx, fake, "scheduler", atom.Metadata.ID, atom.Metadata.Generation, placements, time.Minute, time.Minute)
			results <- result{atomID: atom.Metadata.ID, err: err}
		}(atom)
	}
	ready.Wait()
	close(start)
	done.Wait()
	close(results)
	wins, conflicts := 0, 0
	for result := range results {
		switch {
		case result.err == nil:
			wins++
		case errors.Is(result.err, ErrConflict):
			conflicts++
		default:
			t.Errorf("competing assignment set for atom %s: %v", result.atomID, result.err)
		}
	}
	if wins != 1 || conflicts != 1 {
		t.Fatalf("reservation race wins=%d conflicts=%d, want exactly 1 each", wins, conflicts)
	}
	reservationKey, _ := etcdNodeAssignmentReservationKey(node.ID)
	reservationData, _, exists, err := fake.Get(ctx, reservationKey)
	if err != nil || !exists {
		t.Fatalf("node reservation head exists=%v err=%v", exists, err)
	}
	var head etcdNodeReservationHead
	if err := decodeEtcdValue(reservationData, "node_reservation_head", &head); err != nil {
		t.Fatal(err)
	}
	if head.CPUMilli != 200 || head.MemoryBytes != 2048 || head.PIDs != 0 {
		t.Fatalf("reservation head=%#v; expected only one replica reservation", head)
	}
	assignments, err := listEtcdAssignmentCollection(ctx, fake, "assignments")
	if err != nil || len(assignments) != 2 {
		t.Fatalf("records after competing commits=%d err=%v, want the winning complete two-replica set", len(assignments), err)
	}
}

func TestEtcdAssignmentSetRejectsInsufficientOperationBoundBeforeRPC(t *testing.T) {
	store := newMemoryEtcdAssignmentStore(16, 1<<20)
	atomID := "not-read-before-bound"
	plans := []AssignmentPlacement{{Replica: 0, NodeID: "node-bound"}}
	if _, err := createEtcdAssignmentSet(context.Background(), store, "scheduler", atomID, 1, plans, time.Minute, time.Minute); !errors.Is(err, ErrEtcdTxnTooLarge) {
		t.Fatalf("assignment operation bound error=%v, want ErrEtcdTxnTooLarge", err)
	}
	if store.getCalls != 0 || store.transactionCalls != 0 {
		t.Fatalf("insufficient operation bound made reads=%d writes=%d; want no RPC", store.getCalls, store.transactionCalls)
	}
}

func TestEtcdAssignmentSetAtExactGuardedOperationBound(t *testing.T) {
	ctx := context.Background()
	sqlite, _ := openTestStore(t)
	atom, node, heartbeat := createAssignmentTestFixture(t, sqlite, "fake-assignment-exact-bound")
	fake := newMemoryEtcdAssignmentStore(30, 1<<20) // 26 assignment operations plus four Etcd and Bond-view guards
	seedMemoryEtcdAssignmentState(t, fake, sqlite, atom, node)
	backend := memoryEtcdAssignmentBackend{store: fake}
	heartbeat.Capacity.CPUMilli = 1000
	heartbeat.Capacity.MemoryBytes = 1 << 30
	updatedNode, err := backend.RecordNodeHeartbeat(ctx, node.ID, testFingerprint, heartbeat)
	if err != nil {
		t.Fatal(err)
	}
	placements := []AssignmentPlacement{
		{Replica: 0, NodeID: node.ID, ExpectedHeartbeat: updatedNode.Heartbeat, ExpectedHeartbeatAt: updatedNode.LastHeartbeat},
		{Replica: 1, NodeID: node.ID, ExpectedHeartbeat: updatedNode.Heartbeat, ExpectedHeartbeatAt: updatedNode.LastHeartbeat},
	}
	if _, err := createEtcdAssignmentSet(ctx, fake, "scheduler", atom.Metadata.ID, atom.Metadata.Generation, placements, time.Minute, time.Minute); err != nil {
		t.Fatalf("assignment set at exact guarded operation bound: %v", err)
	}
}

func TestEtcdAssignmentSetRejectsByteBoundBeforeTransactionRPC(t *testing.T) {
	ctx := context.Background()
	sqlite, _ := openTestStore(t)
	atom, node, heartbeat := createAssignmentTestFixture(t, sqlite, "fake-assignment-byte-bound")
	fake := newMemoryEtcdAssignmentStore(100, 512)
	seedMemoryEtcdAssignmentState(t, fake, sqlite, atom, node)
	backend := memoryEtcdAssignmentBackend{store: fake}
	heartbeat.Capacity.CPUMilli = 1000
	if _, err := backend.RecordNodeHeartbeat(ctx, node.ID, testFingerprint, heartbeat); err != nil {
		t.Fatal(err)
	}
	transactionsBefore := fake.transactionCalls
	updatedNode, err := backend.RecordNodeHeartbeat(ctx, node.ID, testFingerprint, heartbeat)
	if err != nil {
		t.Fatal(err)
	}
	placements := []AssignmentPlacement{
		{Replica: 0, NodeID: node.ID, ExpectedHeartbeat: updatedNode.Heartbeat, ExpectedHeartbeatAt: updatedNode.LastHeartbeat},
		{Replica: 1, NodeID: node.ID, ExpectedHeartbeat: updatedNode.Heartbeat, ExpectedHeartbeatAt: updatedNode.LastHeartbeat},
	}
	transactionsBefore = fake.transactionCalls
	if _, err := createEtcdAssignmentSet(ctx, fake, "scheduler", atom.Metadata.ID, atom.Metadata.Generation, placements, time.Minute, time.Minute); !errors.Is(err, ErrEtcdTxnTooLarge) {
		t.Fatalf("assignment byte bound error=%v, want ErrEtcdTxnTooLarge", err)
	}
	if fake.transactionCalls != transactionsBefore {
		t.Fatalf("oversized assignment transaction RPC count changed from %d to %d", transactionsBefore, fake.transactionCalls)
	}
}

func runAssignmentReadBackendConformance(t *testing.T, backend AssignmentReadBackend, atom domain.Atom, node NodeRecord, initialHeartbeat NodeHeartbeat) {
	t.Helper()
	ctx := context.Background()
	nodeID := node.ID
	placements := []AssignmentPlacement{
		{Replica: 0, NodeID: nodeID, ExpectedHeartbeat: &initialHeartbeat, ExpectedHeartbeatAt: node.LastHeartbeat},
		{Replica: 1, NodeID: nodeID, ExpectedHeartbeat: &initialHeartbeat, ExpectedHeartbeatAt: node.LastHeartbeat},
	}
	// An undersized capacity snapshot must reject the complete set with no
	// partial reservations or accepted policy decision.
	if _, err := backend.CreateAssignmentSet(ctx, "scheduler", atom.Metadata.ID, atom.Metadata.Generation, placements, time.Minute, time.Minute); !errors.Is(err, ErrConflict) {
		t.Fatalf("over-capacity complete set error=%v, want ErrConflict", err)
	}
	if got, err := backend.ListAssignments(ctx, atom.Metadata.ID, 10, 0); err != nil || len(got) != 0 {
		t.Fatalf("partial assignments after capacity rejection=%#v err=%v", got, err)
	}
	wrongHeartbeat := initialHeartbeat
	wrongHeartbeat.Capacity.CPUMilli++
	stale := append([]AssignmentPlacement(nil), placements...)
	stale[0].ExpectedHeartbeat = &wrongHeartbeat
	if _, err := backend.CreateAssignmentSet(ctx, "scheduler", atom.Metadata.ID, atom.Metadata.Generation, stale, time.Minute, time.Minute); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale expected heartbeat error=%v, want ErrConflict", err)
	}
	policyBackend, ok := backend.(interface {
		ListPolicyDecisions(context.Context, int, int) ([]PolicyDecision, error)
	})
	if !ok {
		t.Fatalf("backend %T cannot list the redacted policy audit", backend)
	}
	decisionsBefore, err := policyBackend.ListPolicyDecisions(ctx, 10, 0)
	if err != nil {
		t.Fatalf("read policy decisions before successful placement: %v", err)
	}

	// The fixture updater is supplied through an optional test-only capability.
	updater, ok := backend.(interface {
		RecordNodeHeartbeat(context.Context, string, string, NodeHeartbeat) (NodeRecord, error)
	})
	if !ok {
		t.Fatalf("backend %T cannot raise capacity for conformance fixture", backend)
	}
	updatedHeartbeat := initialHeartbeat
	updatedHeartbeat.Capacity.CPUMilli = 1000
	updatedHeartbeat.Capacity.MemoryBytes = 1 << 30
	node, err = updater.RecordNodeHeartbeat(ctx, nodeID, node.CertificateFingerprint, updatedHeartbeat)
	if err != nil {
		t.Fatalf("raise test node capacity: %v", err)
	}
	placements = []AssignmentPlacement{
		{Replica: 0, NodeID: nodeID, ExpectedHeartbeat: node.Heartbeat, ExpectedHeartbeatAt: node.LastHeartbeat},
		{Replica: 1, NodeID: nodeID, ExpectedHeartbeat: node.Heartbeat, ExpectedHeartbeatAt: node.LastHeartbeat},
	}
	created, err := backend.CreateAssignmentSet(ctx, "scheduler", atom.Metadata.ID, atom.Metadata.Generation, placements, time.Minute, time.Minute)
	if err != nil || len(created) != 2 {
		t.Fatalf("create complete assignment set=%#v err=%v", created, err)
	}
	for i, item := range created {
		if item.AtomID != atom.Metadata.ID || item.Replica != i || item.NodeID != nodeID || item.State != AssignmentProposed || item.FencingEpoch != 1 || item.Reserved.CPUMilli != atom.Spec.Resources.SchedulingReservation().CPUMilli || item.Generation != atom.Metadata.Generation {
			t.Errorf("created assignment[%d]=%#v", i, item)
		}
		got, err := backend.GetAssignment(ctx, item.ID)
		if err != nil || !sameAssignmentRecord(got, item) {
			t.Errorf("GetAssignment(%s)=%#v err=%v", item.ID, got, err)
		}
		events, err := backend.ListAssignmentEvents(ctx, item.ID, 10, 0)
		if err != nil || len(events) != 1 || events[0].Event != "proposed" || events[0].ActorID != "scheduler" || events[0].AssignmentID != item.ID {
			t.Errorf("initial assignment events=%#v err=%v", events, err)
		}
	}
	byAtom, err := backend.ListAssignments(ctx, atom.Metadata.ID, 1, 1)
	if err != nil || len(byAtom) != 1 || byAtom[0].Replica != 1 {
		t.Fatalf("atom assignment page=%#v err=%v", byAtom, err)
	}
	byNode, err := backend.ListAssignmentsForNode(ctx, nodeID, 10, 0)
	if err != nil || len(byNode) != 2 || byNode[0].State == AssignmentStopped || byNode[1].State == AssignmentStopped {
		t.Fatalf("unresolved node assignments=%#v err=%v", byNode, err)
	}
	if _, err := backend.ListAssignments(ctx, atom.Metadata.ID, 0, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("invalid assignment page=%v, want ErrInvalid", err)
	}
	if _, err := backend.ListAssignmentsForNode(ctx, nodeID, 1, -1); !errors.Is(err, ErrInvalid) {
		t.Errorf("negative assignment offset=%v, want ErrInvalid", err)
	}
	if _, err := backend.CreateAssignmentSet(ctx, "scheduler", atom.Metadata.ID, atom.Metadata.Generation, placements, time.Minute, time.Minute); !errors.Is(err, ErrConflict) {
		t.Errorf("unresolved replica reassignment=%v, want ErrConflict", err)
	}
	if after, err := backend.ListAssignments(ctx, atom.Metadata.ID, 10, 0); err != nil || len(after) != 2 {
		t.Errorf("assignments after unresolved-set rejection=%#v err=%v", after, err)
	}
	decisionsAfter, err := policyBackend.ListPolicyDecisions(ctx, 10, 0)
	if err != nil || len(decisionsAfter) == 0 || decisionsAfter[0].Outcome != PolicyAccepted || decisionsAfter[0].Code != "placement_accepted" || decisionsAfter[0].SubjectID != atom.Metadata.ID {
		t.Errorf("atomic accepted placement decision=%#v err=%v", decisionsAfter, err)
	} else if len(decisionsBefore) > 0 && (len(decisionsAfter) < 2 || decisionsAfter[1].ID != decisionsBefore[0].ID) {
		t.Errorf("successful placement did not append exactly one newest policy decision: before=%#v after=%#v", decisionsBefore, decisionsAfter)
	} else if len(decisionsBefore) == 0 && len(decisionsAfter) != 1 {
		t.Errorf("successful placement left unexpected policy decisions: %#v", decisionsAfter)
	}
}

func createAssignmentTestFixture(t *testing.T, store *Store, name string) (domain.Atom, NodeRecord, NodeHeartbeat) {
	t.Helper()
	ctx := context.Background()
	atomInput := testAtom(name)
	atomInput.Spec.Replicas = 2
	atomInput.Spec.Digest = "sha256:" + strings.Repeat("a", 64)
	atom, err := store.CreateAtomAudited(ctx, "fixture-admin", atomInput)
	if err != nil {
		t.Fatal(err)
	}
	registration := NodeRegistration{ID: "node-" + strings.ReplaceAll(name, "_", "-"), CertificateFingerprint: testFingerprint}
	if _, err := store.RegisterNode(ctx, registration); err != nil {
		t.Fatal(err)
	}
	heartbeat := NodeHeartbeat{OS: "linux", Architecture: "amd64", Capacity: NodeCapacity{CPUMilli: 150, MemoryBytes: 1 << 30, PIDs: 100}, Runtimes: []string{"native"}}
	if _, err := store.RecordNodeHeartbeat(ctx, registration.ID, registration.CertificateFingerprint, heartbeat); err != nil {
		t.Fatal(err)
	}
	node, err := store.GetNode(ctx, registration.ID)
	if err != nil {
		t.Fatal(err)
	}
	return atom, node, heartbeat
}

func seedMemoryEtcdAssignmentState(t *testing.T, fake *memoryEtcdAssignmentStore, store *Store, atom domain.Atom, node NodeRecord) {
	t.Helper()
	ctx := context.Background()
	revision, err := store.GetRevision(ctx, atom.Metadata.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	events, err := store.ListAuditEvents(ctx, atom.Metadata.ID, 10, 0)
	if err != nil || len(events) == 0 {
		t.Fatalf("seed atom audit events=%#v err=%v", events, err)
	}
	atomKey, _ := etcdKey("atoms", atom.Metadata.ID)
	nameKey, _ := etcdKey("atom-names", atom.Metadata.Namespace, atom.Metadata.Name)
	revisionKey, _ := etcdRevisionKey(atom.Metadata.ID, 1)
	auditKey, _ := etcdAuditKey(atom.Metadata.ID, 1)
	counterKey, _ := etcdKey("revision-counters", atom.Metadata.ID)
	nodeKey, _ := etcdKey("nodes", node.ID)
	values := []struct {
		key   string
		kind  string
		value any
	}{
		{atomKey, "atom", atom},
		{nameKey, "atom_name_index", etcdAtomNameIndex{AtomID: atom.Metadata.ID}},
		{revisionKey, "revision", revision},
		{auditKey, "audit_event", events[0]},
		{counterKey, "revision_counter", etcdRevisionCounter{Count: 1, InitialGeneration: atom.Metadata.Generation}},
		{nodeKey, "node", node},
	}
	for _, item := range values {
		data, err := encodeEtcdValue(item.kind, item.value)
		if err != nil {
			t.Fatal(err)
		}
		fake.seed(item.key, data)
	}
}

func sameAssignmentRecord(left, right AssignmentRecord) bool {
	return left.ID == right.ID && left.AtomID == right.AtomID && left.Replica == right.Replica && left.FencingEpoch == right.FencingEpoch && left.Generation == right.Generation && left.NodeID == right.NodeID && left.Reserved.CPUMilli == right.Reserved.CPUMilli && left.Reserved.MemoryBytes == right.Reserved.MemoryBytes && left.Reserved.PIDs == right.Reserved.PIDs && left.State == right.State && left.LeaseExpiresAt.Equal(right.LeaseExpiresAt)
}

type memoryEtcdAssignmentBackend struct{ store *memoryEtcdAssignmentStore }

func (b memoryEtcdAssignmentBackend) CreateAssignmentSet(ctx context.Context, actorID, atomID string, generation int64, placements []AssignmentPlacement, heartbeatAge, lease time.Duration) ([]AssignmentRecord, error) {
	return createEtcdAssignmentSet(ctx, b.store, actorID, atomID, generation, placements, heartbeatAge, lease)
}
func (b memoryEtcdAssignmentBackend) GetAssignment(ctx context.Context, id string) (AssignmentRecord, error) {
	return getEtcdAssignment(ctx, b.store, id)
}
func (b memoryEtcdAssignmentBackend) ListAssignments(ctx context.Context, atomID string, limit, offset int) ([]AssignmentRecord, error) {
	return listEtcdAssignments(ctx, b.store, atomID, limit, offset)
}
func (b memoryEtcdAssignmentBackend) ListAssignmentsForNode(ctx context.Context, nodeID string, limit, offset int) ([]AssignmentRecord, error) {
	return listEtcdAssignmentsForNode(ctx, b.store, nodeID, limit, offset)
}
func (b memoryEtcdAssignmentBackend) ListAssignmentEvents(ctx context.Context, id string, limit, offset int) ([]AssignmentEvent, error) {
	return listEtcdAssignmentEvents(ctx, b.store, id, limit, offset)
}
func (b memoryEtcdAssignmentBackend) ListPolicyDecisions(ctx context.Context, limit, offset int) ([]PolicyDecision, error) {
	return listEtcdPolicyDecisions(ctx, b.store, limit, offset)
}
func (b memoryEtcdAssignmentBackend) RecordNodeHeartbeat(ctx context.Context, nodeID, fingerprint string, heartbeat NodeHeartbeat) (NodeRecord, error) {
	key, _ := etcdKey("nodes", nodeID)
	value, revision, exists, err := b.store.Get(ctx, key)
	if err != nil || !exists {
		return NodeRecord{}, fmt.Errorf("fixture node missing: %w", err)
	}
	var node NodeRecord
	if err := decodeEtcdValue(value, "node", &node); err != nil {
		return NodeRecord{}, err
	}
	if node.CertificateFingerprint != fingerprint || node.Status != NodeStatusApproved {
		return NodeRecord{}, ErrNodeUnauthorized
	}
	now := time.Now().UTC()
	node.Heartbeat, node.LastHeartbeat = &heartbeat, now
	node.OS, node.Architecture, node.Capacity = heartbeat.OS, heartbeat.Architecture, heartbeat.Capacity
	node.Runtimes, node.Labels, node.FailureDomain, node.Capabilities = heartbeat.Runtimes, heartbeat.Labels, heartbeat.FailureDomain, heartbeat.Capabilities
	encoded, err := encodeEtcdValue("node", node)
	if err != nil {
		return NodeRecord{}, err
	}
	if ok, err := b.store.Transact(ctx, EtcdTransaction{If: []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(key), "=", revision)}, Then: []EtcdMutation{{Key: key, Value: encoded}}}); err != nil || !ok {
		return NodeRecord{}, err
	}
	return node, nil
}

type memoryEtcdAssignmentValue struct {
	value   []byte
	mod     int64
	version int64
}

type memoryEtcdAssignmentStore struct {
	mu                     sync.Mutex
	values                 map[string]memoryEtcdAssignmentValue
	revision               int64
	maxOps                 int
	maxBytes               int
	getCalls               int
	transactionCalls       int
	commitThenLoseResponse bool
}

func newMemoryEtcdAssignmentStore(maxOps, maxBytes int) *memoryEtcdAssignmentStore {
	return &memoryEtcdAssignmentStore{values: make(map[string]memoryEtcdAssignmentValue), maxOps: maxOps, maxBytes: maxBytes}
}
func (s *memoryEtcdAssignmentStore) operationLimit() int {
	if s.maxOps <= 2 {
		return 0
	}
	return s.maxOps - 2
}
func (s *memoryEtcdAssignmentStore) bondOperationLimit() int {
	if s.maxOps <= 4 {
		return 0
	}
	return s.maxOps - 4
}
func (s *memoryEtcdAssignmentStore) transactionByteLimit() int {
	limit := s.maxBytes - etcdStoreGuardByteOverhead()
	if limit < 0 {
		return 0
	}
	return limit
}
func (s *memoryEtcdAssignmentStore) seed(key string, value []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revision++
	s.values[key] = memoryEtcdAssignmentValue{value: append([]byte(nil), value...), mod: s.revision, version: 1}
}
func (s *memoryEtcdAssignmentStore) Get(_ context.Context, key string) ([]byte, int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.getCalls++
	item, exists := s.values[key]
	return append([]byte(nil), item.value...), item.mod, exists, nil
}
func (s *memoryEtcdAssignmentStore) GetMany(_ context.Context, keys ...string) (map[string]EtcdKV, int64, error) {
	if len(keys) == 0 || len(keys) > maxEtcdReadDataKeys || len(keys)+1 > s.maxOps {
		return nil, 0, ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.getCalls++
	result := make(map[string]EtcdKV, len(keys))
	for _, key := range keys {
		if item, exists := s.values[key]; exists {
			result[key] = EtcdKV{Key: key, Value: append([]byte(nil), item.value...), ModRevision: item.mod}
		}
	}
	return result, s.revision, nil
}
func (s *memoryEtcdAssignmentStore) List(_ context.Context, prefix, startAfter string, revision, limit int64) ([]EtcdKV, int64, bool, error) {
	if limit <= 0 || limit > maxEtcdPageEntries {
		return nil, 0, false, ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.getCalls++
	keys := make([]string, 0)
	start := prefix
	if startAfter != "" {
		start = startAfter + "\x00"
	}
	for key := range s.values {
		if strings.HasPrefix(key, prefix) && key >= start {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	more := len(keys) > int(limit)
	if more {
		keys = keys[:limit]
	}
	values := make([]EtcdKV, 0, len(keys))
	for _, key := range keys {
		item := s.values[key]
		values = append(values, EtcdKV{Key: key, Value: append([]byte(nil), item.value...), ModRevision: item.mod})
	}
	if revision == 0 {
		revision = s.revision
	}
	return values, revision, more, nil
}
func (s *memoryEtcdAssignmentStore) Transact(_ context.Context, transaction EtcdTransaction) (bool, error) {
	if len(transaction.If)+len(transaction.Then)+1 > s.maxOps {
		return false, ErrEtcdTxnTooLarge
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.transactionCalls++
	for _, comparison := range transaction.If {
		cmp := comparison.GetCompare()
		item, exists := s.values[string(cmp.Key)]
		var actual, expected int64
		switch cmp.GetTarget() {
		case etcdserverpb.Compare_VERSION:
			if exists {
				actual = item.version
			}
			expected = cmp.GetVersion()
		case etcdserverpb.Compare_MOD:
			if exists {
				actual = item.mod
			}
			expected = cmp.GetModRevision()
		default:
			return false, fmt.Errorf("unsupported fake compare target %s", cmp.GetTarget())
		}
		if actual != expected {
			return false, ErrEtcdCompareFailed
		}
	}
	s.revision++
	for _, mutation := range transaction.Then {
		version := int64(1)
		if prior, exists := s.values[mutation.Key]; exists {
			version = prior.version + 1
		}
		s.values[mutation.Key] = memoryEtcdAssignmentValue{value: append([]byte(nil), mutation.Value...), mod: s.revision, version: version}
	}
	if s.commitThenLoseResponse {
		s.commitThenLoseResponse = false
		return false, errors.New("simulated assignment commit response loss")
	}
	return true, nil
}

var _ etcdAssignmentStore = (*EtcdStore)(nil)
var _ etcdAssignmentStore = (*memoryEtcdAssignmentStore)(nil)
var _ AssignmentReadBackend = (*memoryEtcdAssignmentBackend)(nil)
