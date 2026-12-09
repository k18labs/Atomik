package state

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
)

type assignmentAgentConformanceBackend interface {
	AssignmentReadBackend
	AssignmentAgentProtocolBackend
	AssignmentLifecycleBackend
}

func TestEtcdAssignmentLeaseRenewalAtExactGuardedOperationBound(t *testing.T) {
	ctx := context.Background()
	sqlite, _ := openTestStore(t)
	atom, node, heartbeat := createAssignmentTestFixture(t, sqlite, "exact-lease-bound")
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
	forceEtcdAssignmentState(t, fake, items[0], AssignmentRunning)
	fake.maxOps = 12 // eight lease-renewal operations plus four Etcd and Bond-view guards
	renewed, err := backend.RenewAssignmentLease(ctx, items[0].ID, node.ID, testFingerprint, items[0].FencingEpoch, 2*time.Minute)
	if err != nil || !renewed.LeaseExpiresAt.After(items[0].LeaseExpiresAt) {
		t.Fatalf("renew at exact guarded bound=%#v err=%v", renewed, err)
	}
}

func TestEtcdAssignmentLeaseRenewalRejectsInsufficientBoundBeforeRead(t *testing.T) {
	fake := newMemoryEtcdAssignmentStore(9, 1<<20) // renewal needs 8 application ops plus two guards
	_, err := renewEtcdAssignmentLease(context.Background(), fake, "assignment-bound", "node-bound", testFingerprint, 1, time.Minute)
	if !errors.Is(err, ErrEtcdTxnTooLarge) {
		t.Fatalf("renewal with insufficient guarded bound err=%v", err)
	}
	if fake.getCalls != 0 || fake.transactionCalls != 0 {
		t.Fatalf("under-bound renewal made reads=%d writes=%d", fake.getCalls, fake.transactionCalls)
	}
}

func (b memoryEtcdAssignmentBackend) AcknowledgeAssignment(ctx context.Context, id, nodeID, fingerprint string, epoch int64) (AssignmentRecord, error) {
	return transitionEtcdAssignment(ctx, b.store, etcdAssignmentTransition{kind: etcdTransitionAcknowledged, assignmentID: id, nodeID: nodeID, fingerprint: fingerprint, fencingEpoch: epoch})
}
func (b memoryEtcdAssignmentBackend) MarkAssignmentStarting(ctx context.Context, id, nodeID, fingerprint string, epoch int64) (AssignmentRecord, error) {
	return transitionEtcdAssignment(ctx, b.store, etcdAssignmentTransition{kind: etcdTransitionStarting, assignmentID: id, nodeID: nodeID, fingerprint: fingerprint, fencingEpoch: epoch})
}
func (b memoryEtcdAssignmentBackend) MarkAssignmentStarted(ctx context.Context, id, nodeID, fingerprint string, epoch int64) (AssignmentRecord, error) {
	return transitionEtcdAssignment(ctx, b.store, etcdAssignmentTransition{kind: etcdTransitionRunning, assignmentID: id, nodeID: nodeID, fingerprint: fingerprint, fencingEpoch: epoch})
}
func (b memoryEtcdAssignmentBackend) RenewAssignmentLease(ctx context.Context, id, nodeID, fingerprint string, epoch int64, lease time.Duration) (AssignmentRecord, error) {
	return renewEtcdAssignmentLease(ctx, b.store, id, nodeID, fingerprint, epoch, lease)
}

func TestSQLiteAssignmentAgentProtocolConformance(t *testing.T) {
	store, _ := openTestStore(t)
	atom, node, heartbeat := createAssignmentTestFixture(t, store, "sqlite-agent-protocol")
	heartbeat.Capacity.CPUMilli = 1000
	heartbeat.Capacity.MemoryBytes = 1 << 30
	node, err := store.RecordNodeHeartbeat(context.Background(), node.ID, testFingerprint, heartbeat)
	if err != nil {
		t.Fatal(err)
	}
	items := createAgentProtocolAssignments(t, store, atom, node)
	runAssignmentAgentProtocolConformance(t, store, atom, node, items[0])
}

func TestEtcdAssignmentAgentProtocolConformanceWithFakeStore(t *testing.T) {
	sqlite, _ := openTestStore(t)
	atom, node, heartbeat := createAssignmentTestFixture(t, sqlite, "fake-agent-protocol")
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
	updatedNode, err := backend.RecordNodeHeartbeat(context.Background(), node.ID, testFingerprint, heartbeat)
	if err != nil {
		t.Fatal(err)
	}
	items := createAgentProtocolAssignments(t, backend, atom, updatedNode)
	runAssignmentAgentProtocolConformance(t, backend, atom, updatedNode, items[0])
}

func createAgentProtocolAssignments(t *testing.T, backend AssignmentReadBackend, atom domain.Atom, node NodeRecord) []AssignmentRecord {
	t.Helper()
	placements := []AssignmentPlacement{
		{Replica: 0, NodeID: node.ID, ExpectedHeartbeat: node.Heartbeat, ExpectedHeartbeatAt: node.LastHeartbeat},
		{Replica: 1, NodeID: node.ID, ExpectedHeartbeat: node.Heartbeat, ExpectedHeartbeatAt: node.LastHeartbeat},
	}
	items, err := backend.CreateAssignmentSet(context.Background(), "scheduler", atom.Metadata.ID, atom.Metadata.Generation, placements, time.Minute, time.Minute)
	if err != nil || len(items) != 2 {
		t.Fatalf("create agent protocol assignments=%#v err=%v", items, err)
	}
	return items
}

func runAssignmentAgentProtocolConformance(t *testing.T, backend assignmentAgentConformanceBackend, atom domain.Atom, node NodeRecord, item AssignmentRecord) {
	t.Helper()
	ctx := context.Background()
	if _, err := backend.AcknowledgeAssignment(ctx, item.ID, node.ID, nodeFingerprint("wrong-node", "agent"), item.FencingEpoch); !errors.Is(err, ErrNodeUnauthorized) {
		t.Fatalf("wrong certificate fingerprint ack=%v, want ErrNodeUnauthorized", err)
	}
	if _, err := backend.AcknowledgeAssignment(ctx, item.ID, node.ID, testFingerprint, item.FencingEpoch+1); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale fencing epoch ack=%v, want ErrConflict", err)
	}
	if fake, ok := backend.(memoryEtcdAssignmentBackend); ok {
		fake.store.commitThenLoseResponse = true
	}
	acknowledged, err := backend.AcknowledgeAssignment(ctx, item.ID, node.ID, testFingerprint, item.FencingEpoch)
	if err != nil || acknowledged.State != AssignmentAcknowledged {
		t.Fatalf("acknowledge=%#v err=%v", acknowledged, err)
	}
	if _, err := backend.AcknowledgeAssignment(ctx, item.ID, node.ID, testFingerprint, item.FencingEpoch); err != nil {
		t.Fatalf("idempotent acknowledge=%v", err)
	}
	starting, err := backend.MarkAssignmentStarting(ctx, item.ID, node.ID, testFingerprint, item.FencingEpoch)
	if err != nil || starting.State != AssignmentStarting {
		t.Fatalf("mark starting=%#v err=%v", starting, err)
	}
	running, err := backend.MarkAssignmentStarted(ctx, item.ID, node.ID, testFingerprint, item.FencingEpoch)
	if err != nil || running.State != AssignmentRunning {
		t.Fatalf("mark started=%#v err=%v", running, err)
	}
	if _, err := backend.RenewAssignmentLease(ctx, item.ID, node.ID, testFingerprint, item.FencingEpoch, 30*time.Second); !errors.Is(err, ErrInvalid) {
		t.Fatalf("non-extending lease renewal=%v, want ErrInvalid", err)
	}
	if fake, ok := backend.(memoryEtcdAssignmentBackend); ok {
		fake.store.commitThenLoseResponse = true
	}
	renewed, err := backend.RenewAssignmentLease(ctx, item.ID, node.ID, testFingerprint, item.FencingEpoch, 2*time.Minute)
	if err != nil || renewed.State != AssignmentRunning || !renewed.LeaseExpiresAt.After(item.LeaseExpiresAt) {
		t.Fatalf("renew lease=%#v err=%v", renewed, err)
	}
	if _, err := backend.RequestAssignmentStop(ctx, "operator", item.ID, item.FencingEpoch); err != nil {
		t.Fatalf("request stop after running=%v", err)
	}
	if _, err := backend.RenewAssignmentLease(ctx, item.ID, node.ID, testFingerprint, item.FencingEpoch, 3*time.Minute); !errors.Is(err, ErrConflict) {
		t.Fatalf("renew after stop request=%v, want ErrConflict", err)
	}
	assignments, err := backend.ListAssignmentsForNode(ctx, node.ID, 10, 0)
	if err != nil || len(assignments) != 2 {
		t.Fatalf("protocol transitions released unresolved reservations: %#v err=%v", assignments, err)
	}
	events, err := backend.ListAssignmentEvents(ctx, item.ID, 10, 0)
	want := []string{"proposed", string(AssignmentAcknowledged), string(AssignmentStarting), string(AssignmentRunning), "lease_renewed", "stop_requested"}
	if err != nil || len(events) != len(want) {
		t.Fatalf("agent protocol events=%#v err=%v, want %v", events, err, want)
	}
	for index, event := range events {
		if event.Event != want[index] {
			t.Fatalf("event[%d]=%q want %q", index, event.Event, want[index])
		}
		if index > 0 && event.ActorID != "node:"+node.ID && event.Event != "stop_requested" {
			t.Fatalf("agent event actor[%d]=%q", index, event.ActorID)
		}
	}
}

func TestEtcdAssignmentStopRequestRacesStartingAtAtomicBoundary(t *testing.T) {
	ctx := context.Background()
	sqlite, _ := openTestStore(t)
	atom, node, heartbeat := createAssignmentTestFixture(t, sqlite, "fake-agent-stop-start-race")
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
	if _, err := backend.AcknowledgeAssignment(ctx, items[0].ID, node.ID, testFingerprint, items[0].FencingEpoch); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		_, err := backend.MarkAssignmentStarting(ctx, items[0].ID, node.ID, testFingerprint, items[0].FencingEpoch)
		results <- err
	}()
	go func() {
		defer wg.Done()
		<-start
		_, err := backend.RequestAssignmentStop(ctx, "operator", items[0].ID, items[0].FencingEpoch)
		results <- err
	}()
	close(start)
	wg.Wait()
	close(results)
	successes, conflicts := 0, 0
	for err := range results {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, ErrConflict):
			conflicts++
		default:
			t.Fatalf("stop/start race error=%v", err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("stop/start race successes=%d conflicts=%d, want one of each", successes, conflicts)
	}
	item, err := backend.GetAssignment(ctx, items[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if item.State == AssignmentStarting && item.StopRequestedAt != nil || item.State == AssignmentAcknowledged && item.StopRequestedAt == nil {
		t.Fatalf("stop/start race violated atomic boundary: %#v", item)
	}
	if item.State != AssignmentStarting && item.State != AssignmentAcknowledged {
		t.Fatalf("unexpected state after stop/start race: %#v", item)
	}
}
