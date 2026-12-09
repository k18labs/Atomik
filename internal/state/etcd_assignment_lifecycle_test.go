package state

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"
)

func TestEtcdAssignmentCancelAtExactGuardedOperationBound(t *testing.T) {
	ctx := context.Background()
	sqlite, _ := openTestStore(t)
	atom, node, heartbeat := createAssignmentTestFixture(t, sqlite, "exact-cancel-bound")
	fake := newMemoryEtcdAssignmentStore(100, 1<<20)
	seedMemoryEtcdAssignmentState(t, fake, sqlite, atom, node)
	fingerprintKey, _ := etcdKey("node-fingerprints", testFingerprint)
	fingerprintValue, _ := encodeEtcdValue("node_fingerprint_index", etcdNodeFingerprintIndex{NodeID: node.ID})
	fake.seed(fingerprintKey, fingerprintValue)
	backend := memoryEtcdAssignmentBackend{store: fake}
	heartbeat.Capacity.CPUMilli = 1000
	heartbeat.Capacity.MemoryBytes = 1 << 30
	updatedNode, err := backend.RecordNodeHeartbeat(ctx, node.ID, testFingerprint, heartbeat)
	if err != nil {
		t.Fatal(err)
	}
	items := createAgentProtocolAssignments(t, backend, atom, updatedNode)
	fake.maxOps = 12 // eight cancellation operations plus four Etcd and Bond-view guards
	cancelled, err := backend.CancelProposedAssignment(ctx, "operator", items[0].ID, items[0].FencingEpoch)
	if err != nil || cancelled.State != AssignmentStopped {
		t.Fatalf("cancel at exact guarded bound=%#v err=%v", cancelled, err)
	}
}

func TestEtcdAssignmentLifecycleRejectsInsufficientBoundBeforeRead(t *testing.T) {
	fake := newMemoryEtcdAssignmentStore(9, 1<<20) // cancel needs 8 application ops plus two guards
	_, err := transitionEtcdAssignment(context.Background(), fake, etcdAssignmentTransition{kind: etcdTransitionCancel, actorID: "operator", assignmentID: "assignment-bound", fencingEpoch: 1})
	if !errors.Is(err, ErrEtcdTxnTooLarge) {
		t.Fatalf("cancel with insufficient guarded bound err=%v", err)
	}
	if fake.getCalls != 0 || fake.transactionCalls != 0 {
		t.Fatalf("under-bound cancel made reads=%d writes=%d", fake.getCalls, fake.transactionCalls)
	}
}

func (b memoryEtcdAssignmentBackend) CancelProposedAssignment(ctx context.Context, actorID, id string, epoch int64) (AssignmentRecord, error) {
	return transitionEtcdAssignment(ctx, b.store, etcdAssignmentTransition{kind: etcdTransitionCancel, actorID: actorID, assignmentID: id, fencingEpoch: epoch})
}
func (b memoryEtcdAssignmentBackend) RequestAssignmentStop(ctx context.Context, actorID, id string, epoch int64) (AssignmentRecord, error) {
	return transitionEtcdAssignment(ctx, b.store, etcdAssignmentTransition{kind: etcdTransitionStopRequest, actorID: actorID, assignmentID: id, fencingEpoch: epoch})
}
func (b memoryEtcdAssignmentBackend) MarkAssignmentUnknown(ctx context.Context, actorID, id string, epoch int64) (AssignmentRecord, error) {
	return transitionEtcdAssignment(ctx, b.store, etcdAssignmentTransition{kind: etcdTransitionUnknown, actorID: actorID, assignmentID: id, fencingEpoch: epoch})
}
func (b memoryEtcdAssignmentBackend) MarkAssignmentStopped(ctx context.Context, id, nodeID, fingerprint string, epoch int64) (AssignmentRecord, error) {
	return transitionEtcdAssignment(ctx, b.store, etcdAssignmentTransition{kind: etcdTransitionStopped, assignmentID: id, nodeID: nodeID, fingerprint: fingerprint, fencingEpoch: epoch})
}

func TestEtcdAssignmentLifecycleKeepsReservationsUntilConfirmedStop(t *testing.T) {
	ctx := context.Background()
	sqlite, _ := openTestStore(t)
	atom, node, heartbeat := createAssignmentTestFixture(t, sqlite, "fake-assignment-lifecycle")
	fake := newMemoryEtcdAssignmentStore(100, 1<<20)
	seedMemoryEtcdAssignmentState(t, fake, sqlite, atom, node)
	fingerprintKey, _ := etcdKey("node-fingerprints", testFingerprint)
	fingerprintValue, err := encodeEtcdValue("node_fingerprint_index", etcdNodeFingerprintIndex{NodeID: node.ID})
	if err != nil {
		t.Fatal(err)
	}
	fake.seed(fingerprintKey, fingerprintValue)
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
	items, err := backend.CreateAssignmentSet(ctx, "scheduler", atom.Metadata.ID, atom.Metadata.Generation, placements, time.Minute, time.Minute)
	if err != nil || len(items) != 2 {
		t.Fatalf("create assignments=%#v err=%v", items, err)
	}

	// A lost response after commit is reconciled from exact record/head/event
	// keys without issuing a second transaction.
	transactionsBefore := fake.transactionCalls
	fake.commitThenLoseResponse = true
	cancelled, err := backend.CancelProposedAssignment(ctx, "operator", items[0].ID, items[0].FencingEpoch)
	if err != nil || cancelled.State != AssignmentStopped {
		t.Fatalf("cancel proposed=%#v err=%v", cancelled, err)
	}
	if fake.transactionCalls != transactionsBefore+1 {
		t.Fatalf("ambiguous cancellation sent %d transactions, want one", fake.transactionCalls-transactionsBefore)
	}
	events, err := backend.ListAssignmentEvents(ctx, items[0].ID, 10, 0)
	if err != nil || len(events) != 2 || events[1].Event != "cancelled" {
		t.Fatalf("cancel events=%#v err=%v", events, err)
	}
	if _, err := backend.CancelProposedAssignment(ctx, "operator", items[0].ID, items[0].FencingEpoch); err != nil {
		t.Fatalf("idempotent cancel=%v", err)
	}
	events, err = backend.ListAssignmentEvents(ctx, items[0].ID, 10, 0)
	if err != nil || len(events) != 2 {
		t.Fatalf("idempotent cancel appended events=%#v err=%v", events, err)
	}

	unknown, err := backend.MarkAssignmentUnknown(ctx, "reconciler", items[1].ID, items[1].FencingEpoch)
	if err != nil || unknown.State != AssignmentUnknown {
		t.Fatalf("mark unknown=%#v err=%v", unknown, err)
	}
	active, err := backend.ListAssignmentsForNode(ctx, node.ID, 10, 0)
	if err != nil || len(active) != 1 || active[0].ID != items[1].ID || active[0].State != AssignmentUnknown {
		t.Fatalf("unknown assignment reservation list=%#v err=%v", active, err)
	}
	if _, err := backend.MarkAssignmentStopped(ctx, items[1].ID, node.ID, "wrong-fingerprint", items[1].FencingEpoch); !errors.Is(err, ErrInvalid) {
		t.Fatalf("wrong fingerprint error=%v, want validation error", err)
	}
	transactionsBefore = fake.transactionCalls
	fake.commitThenLoseResponse = true
	stopped, err := backend.MarkAssignmentStopped(ctx, items[1].ID, node.ID, testFingerprint, items[1].FencingEpoch)
	if err != nil || stopped.State != AssignmentStopped {
		t.Fatalf("confirmed stop=%#v err=%v", stopped, err)
	}
	if fake.transactionCalls != transactionsBefore+1 {
		t.Fatalf("ambiguous stop sent %d transactions, want one", fake.transactionCalls-transactionsBefore)
	}
	active, err = backend.ListAssignmentsForNode(ctx, node.ID, 10, 0)
	if err != nil || len(active) != 0 {
		t.Fatalf("node reservations after confirmed stop=%#v err=%v", active, err)
	}
	reservationKey, _ := etcdNodeAssignmentReservationKey(node.ID)
	reservationData, _, exists, err := fake.Get(ctx, reservationKey)
	if err != nil || !exists {
		t.Fatalf("reservation head exists=%v err=%v", exists, err)
	}
	var reservation etcdNodeReservationHead
	if err := decodeEtcdValue(reservationData, "node_reservation_head", &reservation); err != nil {
		t.Fatal(err)
	}
	if reservation != (etcdNodeReservationHead{}) {
		t.Fatalf("reservation head after confirmed cleanup=%#v, want zero", reservation)
	}
}

func TestEtcdAssignmentStopRequestRetainsReservation(t *testing.T) {
	ctx := context.Background()
	sqlite, _ := openTestStore(t)
	atom, node, heartbeat := createAssignmentTestFixture(t, sqlite, "fake-assignment-stop-request")
	fake := newMemoryEtcdAssignmentStore(100, 1<<20)
	seedMemoryEtcdAssignmentState(t, fake, sqlite, atom, node)
	fingerprintKey, _ := etcdKey("node-fingerprints", testFingerprint)
	fingerprintValue, _ := encodeEtcdValue("node_fingerprint_index", etcdNodeFingerprintIndex{NodeID: node.ID})
	fake.seed(fingerprintKey, fingerprintValue)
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
	items, err := backend.CreateAssignmentSet(ctx, "scheduler", atom.Metadata.ID, atom.Metadata.Generation, placements, time.Minute, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	forceEtcdAssignmentState(t, fake, items[0], AssignmentAcknowledged)
	requested, err := backend.RequestAssignmentStop(ctx, "operator", items[0].ID, items[0].FencingEpoch)
	if err != nil || requested.State != AssignmentAcknowledged || requested.StopRequestedAt == nil {
		t.Fatalf("request stop=%#v err=%v", requested, err)
	}
	transactions := fake.transactionCalls
	retry, err := backend.RequestAssignmentStop(ctx, "operator", items[0].ID, items[0].FencingEpoch)
	if err != nil || retry.StopRequestedAt == nil || !retry.StopRequestedAt.Equal(*requested.StopRequestedAt) {
		t.Fatalf("idempotent stop request=%#v err=%v", retry, err)
	}
	if fake.transactionCalls != transactions {
		t.Fatalf("idempotent stop request wrote again: transactions=%d want %d", fake.transactionCalls, transactions)
	}
	active, err := backend.ListAssignmentsForNode(ctx, node.ID, 10, 0)
	if err != nil || len(active) != 2 {
		t.Fatalf("stop request released reservation: active=%#v err=%v", active, err)
	}
	var reservation etcdNodeReservationHead
	reservationKey, _ := etcdNodeAssignmentReservationKey(node.ID)
	reservationData, _, _, _ := fake.Get(ctx, reservationKey)
	if err := decodeEtcdValue(reservationData, "node_reservation_head", &reservation); err != nil {
		t.Fatal(err)
	}
	if reservation.CPUMilli != items[0].Reserved.CPUMilli+items[1].Reserved.CPUMilli {
		t.Fatalf("stop-request reservation=%#v, expected both replicas retained", reservation)
	}
}

func TestEtcdConcurrentCancellationReleasesReservationOnce(t *testing.T) {
	ctx := context.Background()
	sqlite, _ := openTestStore(t)
	atom, node, heartbeat := createAssignmentTestFixture(t, sqlite, "fake-assignment-cancel-race")
	fake := newMemoryEtcdAssignmentStore(100, 1<<20)
	seedMemoryEtcdAssignmentState(t, fake, sqlite, atom, node)
	fingerprintKey, _ := etcdKey("node-fingerprints", testFingerprint)
	fingerprintValue, _ := encodeEtcdValue("node_fingerprint_index", etcdNodeFingerprintIndex{NodeID: node.ID})
	fake.seed(fingerprintKey, fingerprintValue)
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
	items, err := backend.CreateAssignmentSet(ctx, "scheduler", atom.Metadata.ID, atom.Metadata.Generation, placements, time.Minute, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	for range 2 {
		go func() {
			<-start
			_, err := backend.CancelProposedAssignment(ctx, "operator", items[0].ID, items[0].FencingEpoch)
			results <- err
		}()
	}
	close(start)
	for range 2 {
		if err := <-results; err != nil {
			t.Fatalf("concurrent cancellation: %v", err)
		}
	}
	events, err := backend.ListAssignmentEvents(ctx, items[0].ID, 10, 0)
	if err != nil || len(events) != 2 || events[1].Event != "cancelled" {
		t.Fatalf("concurrent cancellation events=%#v err=%v", events, err)
	}
	var reservation etcdNodeReservationHead
	reservationKey, _ := etcdNodeAssignmentReservationKey(node.ID)
	reservationData, _, _, err := fake.Get(ctx, reservationKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := decodeEtcdValue(reservationData, "node_reservation_head", &reservation); err != nil {
		t.Fatal(err)
	}
	if reservation.CPUMilli != items[1].Reserved.CPUMilli || reservation.MemoryBytes != items[1].Reserved.MemoryBytes || reservation.PIDs != items[1].Reserved.PIDs {
		t.Fatalf("concurrent cancel released wrong capacity: %#v, remaining replica reservation=%#v", reservation, items[1].Reserved)
	}
}

func forceEtcdAssignmentState(t *testing.T, fake *memoryEtcdAssignmentStore, item AssignmentRecord, state AssignmentState) {
	t.Helper()
	assignmentKey, _ := etcdKey("assignments", item.ID)
	headKey, _ := etcdKey("assignment-heads", item.AtomID, strconv.Itoa(item.Replica))
	assignmentData, _, exists, err := fake.Get(context.Background(), assignmentKey)
	if err != nil || !exists {
		t.Fatalf("read assignment for fixture state: exists=%v err=%v", exists, err)
	}
	var record AssignmentRecord
	if err := decodeEtcdValue(assignmentData, "assignment", &record); err != nil {
		t.Fatal(err)
	}
	record.State = state
	assignmentData, err = encodeEtcdValue("assignment", record)
	if err != nil {
		t.Fatal(err)
	}
	headData, _, exists, err := fake.Get(context.Background(), headKey)
	if err != nil || !exists {
		t.Fatalf("read assignment head for fixture state: exists=%v err=%v", exists, err)
	}
	var head etcdAssignmentHead
	if err := decodeEtcdValue(headData, "assignment_head", &head); err != nil {
		t.Fatal(err)
	}
	head.State = state
	headData, err = encodeEtcdValue("assignment_head", head)
	if err != nil {
		t.Fatal(err)
	}
	fake.seed(assignmentKey, assignmentData)
	fake.seed(headKey, headData)
}
