//go:build etcdintegration

package state

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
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
	heartbeat := NodeHeartbeat{OS: "linux", Architecture: "amd64", Capacity: NodeCapacity{CPUMilli: 150, MemoryBytes: 1 << 30, PIDs: 100}, Runtimes: []string{"native"}, Capabilities: NodeCapabilities{BondEnforcement: true, BondProtocols: []string{"tcp", "udp"}, NetworkProviders: []string{"atomik/linux-v1"}}}
	if _, err := backend.RecordNodeHeartbeat(ctx, nodeID, fingerprint, heartbeat); err != nil {
		t.Fatal(err)
	}
	if _, err := backend.PublishNodeOverlay(ctx, nodeID, fingerprint, 0, NodeOverlay{UnderlayAddress: netip.MustParseAddr("198.51.100.29"), ListenPort: 51820, OverlayCIDR: testPrivatePrefix(uniqueID, 5), PublicKey: testWireGuardPublicKey(4)}); err != nil {
		t.Fatal(err)
	}
	node, err := backend.GetNode(ctx, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	runAssignmentReadBackendConformance(t, backend, atom, node, heartbeat)
	runEtcdConcurrentReservationConformance(t, backend)
	runEtcdStopStartRaceConformance(t, backend)
	// Bonds are accepted by the durable state path only when a live,
	// provider-evidenced destination endpoint exists in the pinned view.
	bondSourceInput := testAtom("bond-source-" + uniqueID)
	bondSourceInput.Spec.Digest = "sha256:" + strings.Repeat("d", 64)
	bondSourceInput.Spec.Network.Provider = "atomik/linux-v1"
	bondSourceIdentity := bondSourceInput.Spec.ServiceIdentity().String()
	bondSourceInput.Spec.Network.Bonds = []domain.Bond{{Source: bondSourceIdentity, Destination: bondSourceInput.Spec.ServiceIdentity().Namespace + "/missing-bond-target", Protocol: "tcp", Ports: []uint16{5432}}}
	bondSource, err := backend.CreateAtomAudited(ctx, "assignment-fixture", bondSourceInput)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backend.CreateAssignmentSet(ctx, "assignment-fixture", bondSource.Metadata.ID, bondSource.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: nodeID}}, time.Minute, time.Minute); !errors.Is(err, ErrConflict) {
		t.Fatalf("Etcd Bond reservation without live endpoint error=%v, want ErrConflict", err)
	}
}

// runEtcdConcurrentReservationConformance makes independent workload requests
// race for a single-slot node. The reservation-head CAS must admit one complete
// assignment and reject the other without overbooking capacity.
func runEtcdConcurrentReservationConformance(t *testing.T, backend *EtcdAtomBackend) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	uniqueID, err := newID()
	if err != nil {
		t.Fatal(err)
	}
	nodeID := "reservation-race-node-" + uniqueID
	fingerprint := nodeFingerprint(uniqueID, "reservation-race")
	if _, err := backend.RegisterNodeAudited(ctx, "reservation-race-fixture", NodeRegistration{ID: nodeID, CertificateFingerprint: fingerprint}); err != nil {
		t.Fatal(err)
	}
	heartbeat := NodeHeartbeat{OS: "linux", Architecture: "amd64", Capacity: NodeCapacity{CPUMilli: 100, MemoryBytes: 1 << 20, PIDs: 1}, Runtimes: []string{"native"}}
	if _, err := backend.RecordNodeHeartbeat(ctx, nodeID, fingerprint, heartbeat); err != nil {
		t.Fatal(err)
	}
	node, err := backend.GetNode(ctx, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	atoms := make([]domain.Atom, 2)
	for i := range atoms {
		atom := testAtom("reservation-race-" + uniqueID + "-" + strconv.Itoa(i))
		atom.Spec.Replicas = 1
		atom.Spec.Digest = "sha256:" + strings.Repeat(strconv.Itoa(i+1), 64)
		atom.Spec.Resources = domain.ResourceRequest{CPUMilli: 100, MemoryBytes: 1 << 20, PIDs: 1}
		atoms[i], err = backend.CreateAtomAudited(ctx, "reservation-race-fixture", atom)
		if err != nil {
			t.Fatal(err)
		}
	}
	type result struct {
		items []AssignmentRecord
		err   error
	}
	start := make(chan struct{})
	results := make(chan result, len(atoms))
	var wg sync.WaitGroup
	for _, atom := range atoms {
		wg.Add(1)
		go func(atom domain.Atom) {
			defer wg.Done()
			<-start
			items, err := backend.CreateAssignmentSet(ctx, "scheduler-race", atom.Metadata.ID, atom.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: nodeID, ExpectedHeartbeat: node.Heartbeat, ExpectedHeartbeatAt: node.LastHeartbeat}}, time.Minute, time.Minute)
			results <- result{items: items, err: err}
		}(atom)
	}
	close(start)
	wg.Wait()
	close(results)
	wins, conflicts := 0, 0
	for result := range results {
		if result.err == nil {
			if len(result.items) != 1 {
				t.Fatalf("successful assignment count=%d, want 1", len(result.items))
			}
			wins++
		} else if errors.Is(result.err, ErrConflict) {
			conflicts++
		} else {
			t.Fatalf("unexpected concurrent assignment error: %v", result.err)
		}
	}
	if wins != 1 || conflicts != 1 {
		t.Fatalf("concurrent reservation outcomes: wins=%d conflicts=%d, want 1 each", wins, conflicts)
	}
	active, err := backend.ListAssignmentsForNode(ctx, nodeID, 10, 0)
	if err != nil || len(active) != 1 || active[0].Reserved.CPUMilli != 100 || active[0].Reserved.MemoryBytes != 1<<20 || active[0].Reserved.PIDs != 1 {
		t.Fatalf("racing assignments overbooked node: active=%#v err=%v", active, err)
	}
}

// runEtcdStopStartRaceConformance checks that an authenticated stop request
// and the agent's transition into Starting serialize at Etcd's CAS boundary.
func runEtcdStopStartRaceConformance(t *testing.T, backend *EtcdAtomBackend) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	uniqueID, err := newID()
	if err != nil {
		t.Fatal(err)
	}
	nodeID := "stop-start-race-node-" + uniqueID
	fingerprint := nodeFingerprint(uniqueID, "stop-start-race")
	if _, err := backend.RegisterNodeAudited(ctx, "stop-start-race-fixture", NodeRegistration{ID: nodeID, CertificateFingerprint: fingerprint}); err != nil {
		t.Fatal(err)
	}
	heartbeat := NodeHeartbeat{OS: "linux", Architecture: "amd64", Capacity: NodeCapacity{CPUMilli: 100, MemoryBytes: 1 << 20, PIDs: 1}, Runtimes: []string{"native"}}
	if _, err := backend.RecordNodeHeartbeat(ctx, nodeID, fingerprint, heartbeat); err != nil {
		t.Fatal(err)
	}
	node, err := backend.GetNode(ctx, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	atom := testAtom("stop-start-race-" + uniqueID)
	atom.Spec.Replicas = 1
	atom.Spec.Digest = "sha256:" + strings.Repeat("e", 64)
	atom.Spec.Resources = domain.ResourceRequest{CPUMilli: 100, MemoryBytes: 1 << 20, PIDs: 1}
	atom, err = backend.CreateAtomAudited(ctx, "stop-start-race-fixture", atom)
	if err != nil {
		t.Fatal(err)
	}
	assignments, err := backend.CreateAssignmentSet(ctx, "scheduler-race", atom.Metadata.ID, atom.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: nodeID, ExpectedHeartbeat: node.Heartbeat, ExpectedHeartbeatAt: node.LastHeartbeat}}, time.Minute, time.Minute)
	if err != nil || len(assignments) != 1 {
		t.Fatalf("create race assignment=%#v err=%v", assignments, err)
	}
	assignment := assignments[0]
	if _, err := backend.AcknowledgeAssignment(ctx, assignment.ID, nodeID, fingerprint, assignment.FencingEpoch); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		_, err := backend.MarkAssignmentStarting(ctx, assignment.ID, nodeID, fingerprint, assignment.FencingEpoch)
		results <- err
	}()
	go func() {
		defer wg.Done()
		<-start
		_, err := backend.RequestAssignmentStop(ctx, "operator-race", assignment.ID, assignment.FencingEpoch)
		results <- err
	}()
	close(start)
	wg.Wait()
	close(results)
	successes, conflicts := 0, 0
	for err := range results {
		if err == nil {
			successes++
		} else if errors.Is(err, ErrConflict) {
			conflicts++
		} else {
			t.Fatalf("Etcd stop/start race error: %v", err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("Etcd stop/start race outcomes: successes=%d conflicts=%d, want one each", successes, conflicts)
	}
	current, err := backend.GetAssignment(ctx, assignment.ID)
	if err != nil {
		t.Fatal(err)
	}
	if current.State == AssignmentStarting && current.StopRequestedAt != nil || current.State == AssignmentAcknowledged && current.StopRequestedAt == nil {
		t.Fatalf("Etcd stop/start race violated atomic boundary: %#v", current)
	}
	if current.State != AssignmentStarting && current.State != AssignmentAcknowledged {
		t.Fatalf("unexpected assignment state after Etcd race: %#v", current)
	}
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
