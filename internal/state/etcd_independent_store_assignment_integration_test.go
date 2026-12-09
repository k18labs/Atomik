//go:build etcdintegration

package state

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestEtcdIndependentStoreAssignmentFencing verifies that distinct control-plane
// clients share reservation and fencing state through the real Etcd quorum.
// It runs after TestEtcdStoreRealQuorum, which creates the migration ready marker.
func TestEtcdIndependentStoreAssignmentFencing(t *testing.T) {
	options := etcdIntegrationOptions(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	storeA, err := OpenEtcd(ctx, options)
	if err != nil {
		t.Fatalf("open first Etcd client: %v", err)
	}
	defer storeA.Close()
	storeB, err := OpenEtcd(ctx, options)
	if err != nil {
		t.Fatalf("open second Etcd client: %v", err)
	}
	defer storeB.Close()
	if storeA == storeB || storeA.client == storeB.client {
		t.Fatal("expected independent EtcdStore and client instances")
	}
	for label, store := range map[string]*EtcdStore{"first": storeA, "second": storeB} {
		if err := store.VerifyOperationalReadiness(ctx); err != nil {
			t.Fatalf("%s Etcd client is not ready: %v", label, err)
		}
	}
	backendA, err := NewEtcdAtomBackend(storeA)
	if err != nil {
		t.Fatal(err)
	}
	backendB, err := NewEtcdAtomBackend(storeB)
	if err != nil {
		t.Fatal(err)
	}
	uniqueID, err := newID()
	if err != nil {
		t.Fatal(err)
	}
	atomInput := testAtom("independent-store-assignment-" + uniqueID)
	atomInput.Spec.Replicas = 1
	atomInput.Spec.Digest = "sha256:" + strings.Repeat("a", 64)
	atom, err := backendA.CreateAtomAudited(ctx, "independent-store-test", atomInput)
	if err != nil {
		t.Fatalf("create atom: %v", err)
	}

	heartbeat := NodeHeartbeat{OS: "linux", Architecture: "amd64", Capacity: NodeCapacity{CPUMilli: 1000, MemoryBytes: 1 << 30, PIDs: 100}, Runtimes: []string{"native"}}
	type candidate struct {
		id          string
		fingerprint string
		node        NodeRecord
	}
	candidates := make([]candidate, 2)
	for i := range candidates {
		id := uniqueID + "-candidate-" + strconv.Itoa(i)
		candidates[i].id = "independent-store-node-" + id
		candidates[i].fingerprint = nodeFingerprint(id, "independent-store")
		if _, err := backendA.RegisterNodeAudited(ctx, "independent-store-test", NodeRegistration{ID: candidates[i].id, CertificateFingerprint: candidates[i].fingerprint}); err != nil {
			t.Fatalf("register candidate %d: %v", i, err)
		}
		if _, err := backendA.RecordNodeHeartbeat(ctx, candidates[i].id, candidates[i].fingerprint, heartbeat); err != nil {
			t.Fatalf("heartbeat candidate %d: %v", i, err)
		}
		candidates[i].node, err = backendB.GetNode(ctx, candidates[i].id)
		if err != nil {
			t.Fatalf("read candidate %d from second Etcd client: %v", i, err)
		}
	}

	type result struct {
		assignments []AssignmentRecord
		err         error
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	var wg sync.WaitGroup
	backends := []*EtcdAtomBackend{backendA, backendB}
	for i, backend := range backends {
		wg.Add(1)
		go func(i int, backend *EtcdAtomBackend) {
			defer wg.Done()
			<-start
			candidate := candidates[i]
			assignments, err := backend.CreateAssignmentSet(ctx, "independent-scheduler", atom.Metadata.ID, atom.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: candidate.id, ExpectedHeartbeat: candidate.node.Heartbeat, ExpectedHeartbeatAt: candidate.node.LastHeartbeat}}, time.Minute, time.Minute)
			results <- result{assignments: assignments, err: err}
		}(i, backend)
	}
	close(start)
	wg.Wait()
	close(results)
	wins, conflicts := 0, 0
	var initial AssignmentRecord
	for result := range results {
		if result.err == nil {
			if len(result.assignments) != 1 {
				t.Fatalf("successful reservation returned %d assignments, want 1", len(result.assignments))
			}
			initial = result.assignments[0]
			wins++
		} else if errors.Is(result.err, ErrConflict) {
			conflicts++
		} else {
			t.Fatalf("reservation through independent client failed unexpectedly: %v", result.err)
		}
	}
	if wins != 1 || conflicts != 1 {
		t.Fatalf("cross-client reservation outcomes: wins=%d conflicts=%d, want one each", wins, conflicts)
	}
	for label, backend := range map[string]*EtcdAtomBackend{"first": backendA, "second": backendB} {
		current, err := backend.GetAssignment(ctx, initial.ID)
		if err != nil || current.ID != initial.ID || current.NodeID != initial.NodeID {
			t.Fatalf("%s client observed assignment=%#v err=%v", label, current, err)
		}
	}

	// Release the winning proposal, then let the other control-plane client
	// claim the same atom replica on the other node and advance its fencing epoch.
	if _, err := backendA.CancelProposedAssignment(ctx, "independent-scheduler", initial.ID, initial.FencingEpoch); err != nil {
		t.Fatalf("cancel initial proposal: %v", err)
	}
	otherNode := candidates[0]
	if initial.NodeID == otherNode.id {
		otherNode = candidates[1]
	}
	otherNode, err = func() (candidate, error) {
		fresh, getErr := backendB.GetNode(ctx, otherNode.id)
		if getErr != nil {
			return candidate{}, getErr
		}
		otherNode.node = fresh
		return otherNode, nil
	}()
	if err != nil {
		t.Fatalf("refresh reassignment node heartbeat: %v", err)
	}
	reassigned, err := backendB.CreateAssignmentSet(ctx, "independent-scheduler", atom.Metadata.ID, atom.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: otherNode.id, ExpectedHeartbeat: otherNode.node.Heartbeat, ExpectedHeartbeatAt: otherNode.node.LastHeartbeat}}, time.Minute, time.Minute)
	if err != nil || len(reassigned) != 1 {
		t.Fatalf("reassign through second client: assignments=%#v err=%v", reassigned, err)
	}
	current := reassigned[0]
	if current.FencingEpoch <= initial.FencingEpoch {
		t.Fatalf("reassignment fencing epoch=%d, must exceed stale epoch %d", current.FencingEpoch, initial.FencingEpoch)
	}
	if _, err := backendA.MarkAssignmentStarting(ctx, current.ID, current.NodeID, otherNode.fingerprint, initial.FencingEpoch); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale client fencing epoch error=%v, want ErrConflict", err)
	}
	for label, backend := range map[string]*EtcdAtomBackend{"first": backendA, "second": backendB} {
		observed, err := backend.GetAssignment(ctx, current.ID)
		if err != nil || observed.FencingEpoch != current.FencingEpoch || observed.State != AssignmentProposed {
			t.Fatalf("%s client observed reassignment=%#v err=%v", label, observed, err)
		}
	}
}
