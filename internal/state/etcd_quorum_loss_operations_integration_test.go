//go:build etcdintegration

package state

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
)

// TestEtcdCriticalOperationsFailClosedWithoutQuorum is a release-gate test.
// It uses the three-member Docker Compose fixture and deliberately stops two
// members, then checks that state-changing control-plane operations cannot
// commit on a minority.
func TestEtcdCriticalOperationsFailClosedWithoutQuorum(t *testing.T) {
	if os.Getenv(etcdIntegrationQuorumLossEnv) != "1" {
		t.Skipf("set %s=1 to stop and restart two local fixture members", etcdIntegrationQuorumLossEnv)
	}
	options := etcdIntegrationOptions(t)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	store, err := OpenEtcd(ctx, options)
	if err != nil {
		t.Fatalf("open etcd fixture: %v", err)
	}
	if err := store.Ping(ctx); err != nil {
		t.Fatalf("ping etcd fixture: %v", err)
	}
	ready := etcdMigrationMarker{Version: 1, State: "ready", ClusterID: store.clusterID}
	if ok, err := store.migrationSetMarker(ctx, 0, false, ready); err != nil || !ok {
		t.Fatalf("prepare test backend readiness marker: ok=%v err=%v", ok, err)
	}
	quorumStopped := false
	restore := func() error {
		restoreCtx, restoreCancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer restoreCancel()
		if err := etcdIntegrationCompose(restoreCtx, "up", "-d", "--wait", "--wait-timeout", "75", "etcd2", "etcd3"); err != nil {
			return err
		}
		if err := store.Ping(restoreCtx); err != nil {
			return err
		}
		quorumStopped = false
		return nil
	}
	t.Cleanup(func() {
		if quorumStopped {
			if err := restore(); err != nil {
				t.Errorf("restore quorum after test: %v", err)
			}
		}
		markerKey := etcdMigrationMarkerKey()
		if _, revision, exists, markerErr := store.migrationGet(context.Background(), markerKey); markerErr == nil && exists {
			_, _ = store.migrationTransact(context.Background(), EtcdTransaction{If: []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(markerKey), "=", revision)}, Then: []EtcdMutation{{Key: markerKey, Delete: true}}})
		}
		_ = store.Close()
	})
	backend, err := NewEtcdAtomBackend(store)
	if err != nil {
		t.Fatal(err)
	}
	uid, err := newID()
	if err != nil {
		t.Fatal(err)
	}
	atomInput := testAtom("quorum-loss-" + uid)
	atomInput.Spec.Digest = "sha256:" + strings.Repeat("a", 64)
	atom, err := backend.CreateAtomAudited(ctx, "quorum-fixture", atomInput)
	if err != nil {
		t.Fatalf("create assignment fixture atom: %v", err)
	}
	nodeID := "quorum-node-" + uid
	fingerprint := nodeFingerprint(uid, "quorum-node")
	if _, err := backend.RegisterNodeAudited(ctx, "quorum-fixture", NodeRegistration{ID: nodeID, CertificateFingerprint: fingerprint}); err != nil {
		t.Fatalf("register assignment fixture node: %v", err)
	}
	heartbeat := NodeHeartbeat{OS: "linux", Architecture: "amd64", Capacity: NodeCapacity{CPUMilli: 2000, MemoryBytes: 2 << 30, PIDs: 200}, Runtimes: []string{"native"}}
	if _, err := backend.RecordNodeHeartbeat(ctx, nodeID, fingerprint, heartbeat); err != nil {
		t.Fatalf("record fixture heartbeat: %v", err)
	}
	node, err := backend.GetNode(ctx, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	placement := []AssignmentPlacement{{Replica: 0, NodeID: nodeID, ExpectedHeartbeat: node.Heartbeat, ExpectedHeartbeatAt: node.LastHeartbeat}}
	assignment, err := backend.CreateAssignmentSet(ctx, "quorum-fixture", atom.Metadata.ID, atom.Metadata.Generation, placement, time.Minute, time.Minute)
	if err != nil || len(assignment) != 1 {
		t.Fatalf("create existing assignment: items=%d err=%v", len(assignment), err)
	}
	if _, err := backend.MarkAssignmentUnknown(ctx, "quorum-fixture", assignment[0].ID, assignment[0].FencingEpoch); err != nil {
		t.Fatalf("mark assignment unknown before quorum loss: %v", err)
	}
	initialAssignments, err := backend.ListAssignmentsForNode(ctx, nodeID, 10, 0)
	if err != nil || len(initialAssignments) != 1 || initialAssignments[0].State != AssignmentUnknown {
		t.Fatalf("capture pre-loss assignment and held reservation: items=%#v err=%v", initialAssignments, err)
	}
	// Use an independent, eligible placement for the operation attempted during
	// quorum loss. Reusing the unresolved assignment above could fail with a
	// conflict even if quorum checks were broken.
	pendingAtomInput := testAtom("quorum-pending-" + uid)
	pendingAtomInput.Spec.Digest = "sha256:" + strings.Repeat("b", 64)
	pendingAtom, err := backend.CreateAtomAudited(ctx, "quorum-fixture", pendingAtomInput)
	if err != nil {
		t.Fatalf("create pending assignment atom: %v", err)
	}
	pendingNodeID := "quorum-pending-node-" + uid
	pendingFingerprint := nodeFingerprint(uid, "quorum-pending-node")
	if _, err := backend.RegisterNodeAudited(ctx, "quorum-fixture", NodeRegistration{ID: pendingNodeID, CertificateFingerprint: pendingFingerprint}); err != nil {
		t.Fatalf("register pending assignment node: %v", err)
	}
	if _, err := backend.RecordNodeHeartbeat(ctx, pendingNodeID, pendingFingerprint, heartbeat); err != nil {
		t.Fatalf("record pending assignment node heartbeat: %v", err)
	}
	pendingNode, err := backend.GetNode(ctx, pendingNodeID)
	if err != nil {
		t.Fatalf("read pending assignment node: %v", err)
	}
	pendingPlacement := []AssignmentPlacement{{Replica: 0, NodeID: pendingNodeID, ExpectedHeartbeat: pendingNode.Heartbeat, ExpectedHeartbeatAt: pendingNode.LastHeartbeat}}
	initialAudit, err := backend.ListNodeAdminEvents(ctx, 10, 0)
	if err != nil {
		t.Fatalf("capture pre-loss node audit events: %v", err)
	}

	stopCtx, stopCancel := context.WithTimeout(context.Background(), 20*time.Second)
	err = etcdIntegrationCompose(stopCtx, "stop", "-t", "1", "etcd2", "etcd3")
	stopCancel()
	if err != nil {
		t.Fatalf("stop two etcd members: %v", err)
	}
	quorumStopped = true

	shortCtx := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), 1800*time.Millisecond)
	}
	createAssignmentCtx, createAssignmentCancel := shortCtx()
	got, createAssignmentErr := backend.CreateAssignmentSet(createAssignmentCtx, "quorum-fixture", pendingAtom.Metadata.ID, pendingAtom.Metadata.Generation, pendingPlacement, time.Minute, time.Minute)
	createAssignmentCancel()
	if createAssignmentErr == nil || len(got) != 0 {
		t.Fatalf("assignment creation without quorum returned %d assignments, err=%v", len(got), createAssignmentErr)
	}
	stopCallCtx, stopCallCancel := shortCtx()
	_, stopCallErr := backend.MarkAssignmentStopped(stopCallCtx, assignment[0].ID, nodeID, fingerprint, assignment[0].FencingEpoch)
	stopCallCancel()
	if stopCallErr == nil {
		t.Fatal("stop confirmation succeeded without quorum")
	}
	revokeCtx, revokeCancel := shortCtx()
	revokeErr := backend.RevokeNodeAudited(revokeCtx, "quorum-fixture-admin", nodeID)
	revokeCancel()
	if revokeErr == nil {
		t.Fatal("node revocation succeeded without quorum")
	}
	createCtx, createCancel := shortCtx()
	failedAuditAtom := testAtom("quorum-audit-" + uid)
	_, auditErr := backend.CreateAtomAudited(createCtx, "quorum-fixture-admin", failedAuditAtom)
	createCancel()
	if auditErr == nil {
		t.Fatal("audited atom creation succeeded without quorum")
	}

	if err := restore(); err != nil {
		t.Fatalf("restore etcd quorum: %v", err)
	}
	verifyCtx, verifyCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer verifyCancel()
	active, err := backend.ListAssignmentsForNode(verifyCtx, nodeID, 10, 0)
	if err != nil || len(active) != 1 || active[0].ID != assignment[0].ID || active[0].State != AssignmentUnknown {
		t.Fatalf("failed stop confirmation changed assignment or released reservation: %#v err=%v", active, err)
	}
	pendingAssignments, err := backend.ListAssignmentsForNode(verifyCtx, pendingNodeID, 10, 0)
	if err != nil || len(pendingAssignments) != 0 {
		t.Fatalf("failed assignment creation left a reservation: %#v err=%v", pendingAssignments, err)
	}
	pendingByAtom, err := backend.ListAssignments(verifyCtx, pendingAtom.Metadata.ID, 10, 0)
	if err != nil || len(pendingByAtom) != 0 {
		t.Fatalf("failed assignment creation left atom assignments: %#v err=%v", pendingByAtom, err)
	}
	currentNode, err := backend.GetNode(verifyCtx, nodeID)
	if err != nil || currentNode.Status == NodeStatusRevoked {
		t.Fatalf("failed revocation changed node status=%q err=%v", currentNode.Status, err)
	}
	currentAudit, err := backend.ListNodeAdminEvents(verifyCtx, 10, 0)
	if err != nil {
		t.Fatalf("list audit events after quorum recovery: %v", err)
	}
	if len(currentAudit) != len(initialAudit) {
		t.Fatalf("failed node revocation left a partial audit event: before=%d after=%d", len(initialAudit), len(currentAudit))
	}
	// The failed atom ID is unique; ensure it was not partially indexed as an
	// atom despite the CreateAtomAudited error.
	atoms, err := backend.ListAtoms(verifyCtx, "")
	if err != nil {
		t.Fatalf("list atoms after quorum recovery: %v", err)
	}
	for _, item := range atoms {
		if item.Metadata.Name == failedAuditAtom.Spec.Name {
			t.Fatalf("failed audited write left atom %#v", item.Metadata)
		}
	}
}
