//go:build etcdintegration

package state

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
)

// runEtcdAssignmentBackendConformance is intended to run from the existing
// real-quorum fixture after its transaction limit is raised to at least 26
// operations for the two-replica, one-node complete-set test.
func runEtcdAssignmentBackendConformance(t *testing.T, store *EtcdStore, ctx context.Context) {
	t.Helper()
	backend, err := NewEtcdAtomBackend(store)
	if err != nil {
		t.Fatal(err)
	}
	uniqueID, err := newID()
	if err != nil {
		t.Fatal(err)
	}
	name := "backend-assignment-" + uniqueID
	atomInput := testAtom(name)
	atomInput.Spec.Replicas = 2
	atomInput.Spec.Digest = "sha256:" + strings.Repeat("c", 64)
	atom, err := backend.CreateAtomAudited(ctx, "assignment-fixture", atomInput)
	if err != nil {
		t.Fatal(err)
	}
	nodeID := "backend-assignment-node-" + uniqueID
	fingerprint := nodeFingerprint(uniqueID, "assignment-node")
	registration := NodeRegistration{ID: nodeID, CertificateFingerprint: fingerprint}
	if _, err := backend.RegisterNodeAudited(ctx, "assignment-fixture", registration); err != nil {
		t.Fatal(err)
	}
	heartbeat := NodeHeartbeat{OS: "linux", Architecture: "amd64", Capacity: NodeCapacity{CPUMilli: 150, MemoryBytes: 1 << 30, PIDs: 100}, Runtimes: []string{"native"}}
	if _, err := backend.RecordNodeHeartbeat(ctx, nodeID, fingerprint, heartbeat); err != nil {
		t.Fatal(err)
	}
	node, err := backend.GetNode(ctx, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	runAssignmentReadBackendConformance(t, backend, atom, node, heartbeat)
}

// runEtcdAssignmentLifecycleConformance exercises reservation retention and
// release through the same real quorum as assignment creation. Its append-only
// events and indexes are intentionally left in the isolated integration store.
func runEtcdAssignmentLifecycleConformance(t *testing.T, store *EtcdStore, ctx context.Context) {
	t.Helper()
	backend, err := NewEtcdAtomBackend(store)
	if err != nil {
		t.Fatal(err)
	}
	uniqueID, err := newID()
	if err != nil {
		t.Fatal(err)
	}
	atomInput := testAtom("backend-assignment-lifecycle-" + uniqueID)
	atomInput.Spec.Replicas = 2
	atomInput.Spec.Digest = "sha256:" + strings.Repeat("d", 64)
	atom, err := backend.CreateAtomAudited(ctx, "assignment-lifecycle-fixture", atomInput)
	if err != nil {
		t.Fatal(err)
	}
	nodeID := "backend-assignment-lifecycle-node-" + uniqueID
	fingerprint := nodeFingerprint(uniqueID, "assignment-lifecycle-node")
	if _, err := backend.RegisterNodeAudited(ctx, "assignment-lifecycle-fixture", NodeRegistration{ID: nodeID, CertificateFingerprint: fingerprint}); err != nil {
		t.Fatal(err)
	}
	heartbeat := NodeHeartbeat{OS: "linux", Architecture: "amd64", Capacity: NodeCapacity{CPUMilli: 1000, MemoryBytes: 1 << 30, PIDs: 100}, Runtimes: []string{"native"}}
	if _, err := backend.RecordNodeHeartbeat(ctx, nodeID, fingerprint, heartbeat); err != nil {
		t.Fatal(err)
	}
	node, err := backend.GetNode(ctx, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	placements := []AssignmentPlacement{
		{Replica: 0, NodeID: nodeID, ExpectedHeartbeat: node.Heartbeat, ExpectedHeartbeatAt: node.LastHeartbeat},
		{Replica: 1, NodeID: nodeID, ExpectedHeartbeat: node.Heartbeat, ExpectedHeartbeatAt: node.LastHeartbeat},
	}
	items, err := backend.CreateAssignmentSet(ctx, "scheduler", atom.Metadata.ID, atom.Metadata.Generation, placements, time.Minute, time.Minute)
	if err != nil || len(items) != 2 {
		t.Fatalf("create complete assignment set=%#v err=%v", items, err)
	}
	if _, err := backend.MarkAssignmentUnknown(ctx, "reconciler", items[0].ID, items[0].FencingEpoch); err != nil {
		t.Fatal(err)
	}
	active, err := backend.ListAssignmentsForNode(ctx, nodeID, 10, 0)
	if err != nil || len(active) != 2 || active[0].State == AssignmentStopped || active[1].State == AssignmentStopped {
		t.Fatalf("unknown assignment did not retain reservation: %#v err=%v", active, err)
	}
	if _, err := backend.MarkAssignmentStopped(ctx, items[0].ID, nodeID, fingerprint, items[0].FencingEpoch); err != nil {
		t.Fatal(err)
	}
	active, err = backend.ListAssignmentsForNode(ctx, nodeID, 10, 0)
	if err != nil || len(active) != 1 || active[0].ID != items[1].ID {
		t.Fatalf("confirmed stop did not release just its own reservation: %#v err=%v", active, err)
	}
	if _, err := backend.CancelProposedAssignment(ctx, "operator", items[1].ID, items[1].FencingEpoch); err != nil {
		t.Fatal(err)
	}
	active, err = backend.ListAssignmentsForNode(ctx, nodeID, 10, 0)
	if err != nil || len(active) != 0 {
		t.Fatalf("cancelled proposal reservation remains: %#v err=%v", active, err)
	}
	events, err := backend.ListAssignmentEvents(ctx, items[0].ID, 10, 0)
	if err != nil || len(events) != 3 || events[1].Event != string(AssignmentUnknown) || events[2].Event != string(AssignmentStopped) {
		t.Fatalf("unknown then stopped event order=%#v err=%v", events, err)
	}

	// Request-stop is accepted only after the agent ACK boundary. Model the
	// already-supported ACK transition directly in this focused test fixture;
	// this Etcd slice intentionally does not expose ACK itself yet.
	items, err = backend.CreateAssignmentSet(ctx, "scheduler", atom.Metadata.ID, atom.Metadata.Generation, placements, time.Minute, time.Minute)
	if err != nil || len(items) != 2 {
		t.Fatalf("create next assignment epoch=%#v err=%v", items, err)
	}
	forceRealEtcdAssignmentState(t, store, ctx, items[0], AssignmentAcknowledged)
	requested, err := backend.RequestAssignmentStop(ctx, "operator", items[0].ID, items[0].FencingEpoch)
	if err != nil || requested.State != AssignmentAcknowledged || requested.StopRequestedAt == nil {
		t.Fatalf("stop request=%#v err=%v", requested, err)
	}
	active, err = backend.ListAssignmentsForNode(ctx, nodeID, 10, 0)
	if err != nil || len(active) != 2 {
		t.Fatalf("stop request released unresolved reservation: %#v err=%v", active, err)
	}
	if _, err := backend.AcknowledgeAssignment(ctx, items[1].ID, nodeID, fingerprint, items[1].FencingEpoch); err != nil {
		t.Fatalf("acknowledge second replica: %v", err)
	}
	if _, err := backend.MarkAssignmentStarting(ctx, items[1].ID, nodeID, fingerprint, items[1].FencingEpoch); err != nil {
		t.Fatalf("mark second replica starting: %v", err)
	}
	if _, err := backend.MarkAssignmentStarted(ctx, items[1].ID, nodeID, fingerprint, items[1].FencingEpoch); err != nil {
		t.Fatalf("mark second replica started: %v", err)
	}
	if _, err := backend.RenewAssignmentLease(ctx, items[1].ID, nodeID, fingerprint, items[1].FencingEpoch, 2*time.Minute); err != nil {
		t.Fatalf("renew second replica lease: %v", err)
	}
	if _, err := backend.RequestAssignmentStop(ctx, "operator", items[1].ID, items[1].FencingEpoch); err != nil {
		t.Fatalf("request stop for running second replica: %v", err)
	}
	if _, err := backend.RenewAssignmentLease(ctx, items[1].ID, nodeID, fingerprint, items[1].FencingEpoch, 3*time.Minute); err == nil {
		t.Fatal("lease renewal succeeded after a stop request")
	}
	active, err = backend.ListAssignmentsForNode(ctx, nodeID, 10, 0)
	if err != nil || len(active) != 2 {
		t.Fatalf("agent protocol released reservation before confirmed stop: %#v err=%v", active, err)
	}
}

func forceRealEtcdAssignmentState(t *testing.T, store *EtcdStore, ctx context.Context, item AssignmentRecord, state AssignmentState) {
	t.Helper()
	assignmentKey, _ := etcdKey("assignments", item.ID)
	headKey, _ := etcdKey("assignment-heads", item.AtomID, strconv.Itoa(item.Replica))
	values, _, err := store.GetMany(ctx, assignmentKey, headKey)
	if err != nil {
		t.Fatal(err)
	}
	assignmentKV, ok := values[assignmentKey]
	if !ok {
		t.Fatal("assignment record missing while preparing ACK fixture")
	}
	headKV, ok := values[headKey]
	if !ok {
		t.Fatal("assignment head missing while preparing ACK fixture")
	}
	var record AssignmentRecord
	if err := decodeEtcdValue(assignmentKV.Value, "assignment", &record); err != nil {
		t.Fatal(err)
	}
	record.State = state
	recordValue, err := encodeEtcdValue("assignment", record)
	if err != nil {
		t.Fatal(err)
	}
	var head etcdAssignmentHead
	if err := decodeEtcdValue(headKV.Value, "assignment_head", &head); err != nil {
		t.Fatal(err)
	}
	head.State = state
	headValue, err := encodeEtcdValue("assignment_head", head)
	if err != nil {
		t.Fatal(err)
	}
	transaction := EtcdTransaction{
		If: []clientv3.Cmp{
			clientv3.Compare(clientv3.ModRevision(assignmentKey), "=", assignmentKV.ModRevision),
			clientv3.Compare(clientv3.ModRevision(headKey), "=", headKV.ModRevision),
		},
		Then: []EtcdMutation{{Key: assignmentKey, Value: recordValue}, {Key: headKey, Value: headValue}},
	}
	ok, err = store.Transact(ctx, transaction)
	if err != nil || !ok {
		t.Fatalf("prepare acknowledged assignment fixture: committed=%v err=%v", ok, err)
	}
}
