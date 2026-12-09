package state

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/network"
)

func TestExportMigrationSnapshotPreservesDurableRowsAndDigest(t *testing.T) {
	ctx := context.Background()
	store, _ := openTestStore(t)
	atom, node, heartbeat := createAssignmentTestFixture(t, store, "snapshot-complete")

	firstSpec := atom.Spec
	firstSpec.Name += "-next"
	updated, err := store.UpdateSpecAudited(ctx, "snapshot-operator", AuditActionDeploy, atom.Metadata.ID, atom.Metadata.Generation, atom.Metadata.ResourceVersion, firstSpec)
	if err != nil {
		t.Fatal(err)
	}
	rolledBack, err := store.UpdateSpecRollbackAudited(ctx, "snapshot-operator", atom.Metadata.ID, updated.Metadata.Generation, updated.Metadata.ResourceVersion, atom.Spec, 1)
	if err != nil {
		t.Fatal(err)
	}

	heartbeat.Capacity.CPUMilli = 1000
	heartbeat.Capacity.MemoryBytes = 1 << 30
	node, err = store.RecordNodeHeartbeat(ctx, node.ID, node.CertificateFingerprint, heartbeat)
	if err != nil {
		t.Fatal(err)
	}
	plans := []AssignmentPlacement{
		{Replica: 0, NodeID: node.ID, ExpectedHeartbeat: node.Heartbeat, ExpectedHeartbeatAt: node.LastHeartbeat},
		{Replica: 1, NodeID: node.ID, ExpectedHeartbeat: node.Heartbeat, ExpectedHeartbeatAt: node.LastHeartbeat},
	}
	assignments, err := store.CreateAssignmentSet(ctx, "snapshot-scheduler", atom.Metadata.ID, rolledBack.Metadata.Generation, plans, time.Minute, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	assignment := assignments[0]
	if _, err := store.AcknowledgeAssignment(ctx, assignment.ID, node.ID, node.CertificateFingerprint, assignment.FencingEpoch); err != nil {
		t.Fatal(err)
	}
	if _, err := store.MarkAssignmentStarting(ctx, assignment.ID, node.ID, node.CertificateFingerprint, assignment.FencingEpoch); err != nil {
		t.Fatal(err)
	}
	if _, err := store.MarkAssignmentStarted(ctx, assignment.ID, node.ID, node.CertificateFingerprint, assignment.FencingEpoch); err != nil {
		t.Fatal(err)
	}
	identity := network.AssignmentIdentity{AtomID: assignment.AtomID, Generation: assignment.Generation, Replica: assignment.Replica, AssignmentID: assignment.ID, FencingEpoch: assignment.FencingEpoch}
	if _, err := store.PublishNodeOverlay(ctx, node.ID, node.CertificateFingerprint, 0, NodeOverlay{UnderlayAddress: netip.MustParseAddr("198.51.100.30"), ListenPort: 51820, OverlayCIDR: netip.MustParsePrefix("10.240.0.0/24"), PublicKey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}); err != nil {
		t.Fatalf("publish snapshot node overlay: %v", err)
	}
	publishedEndpoint, err := store.PublishAssignmentEndpoint(ctx, node.ID, node.CertificateFingerprint, identity, 0, EndpointRecord{Ready: true, Endpoint: network.Endpoint{Identity: identity, Service: atom.Spec.ServiceIdentity(), NodeID: node.ID, OverlayAddress: netip.MustParseAddr("10.240.0.1")}})
	if err != nil {
		t.Fatalf("publish snapshot endpoint: %v", err)
	}
	claimView, err := store.ListBondNetworkViewForAssignment(ctx, node.ID, identity)
	if err != nil {
		t.Fatalf("list exact assignment view for claim: %v", err)
	}
	claimRequest := network.InstallRequest{Spec: atom.Spec, Identity: identity, NodeID: node.ID, LocalEndpoint: publishedEndpoint.Endpoint, ViewVersion: claimView.Version, ViewValidUntil: claimView.ValidUntil}
	digest, err := network.PolicyDigest(claimRequest)
	if err != nil {
		t.Fatal(err)
	}
	claimEvidence := network.Evidence{ProviderVersion: network.SupportedBondProviderVersion, Identity: identity, NamespaceInode: 44, WorkloadAddress: publishedEndpoint.Endpoint.OverlayAddress, OverlayAddress: publishedEndpoint.Endpoint.OverlayAddress, PolicyDigest: digest, ViewVersion: claimView.Version, VerifiedAt: time.Now().UTC()}
	claimed, err := store.ClaimAssignmentEndpoint(ctx, node.ID, node.CertificateFingerprint, identity, publishedEndpoint.Version, claimView.Version, claimView.ValidUntil, EndpointRecord{Endpoint: publishedEndpoint.Endpoint}, claimEvidence)
	if err != nil || claimed.State != EndpointClaimed || claimed.Ready {
		t.Fatalf("claim snapshot endpoint=%+v err=%v", claimed, err)
	}
	claimSnapshot, err := store.ExportMigrationSnapshot(ctx)
	if err != nil || VerifyMigrationSnapshot(claimSnapshot) != nil {
		t.Fatalf("export claimed endpoint snapshot err=%v verify=%v", err, VerifyMigrationSnapshot(claimSnapshot))
	}
	var claimedRecord EndpointRecord
	if len(claimSnapshot.BondEndpoints) != 1 || json.Unmarshal(claimSnapshot.BondEndpoints[0].EndpointJSON, &claimedRecord) != nil || claimedRecord.State != EndpointClaimed || claimedRecord.Ready || claimedRecord.Evidence == nil {
		t.Fatalf("migration snapshot lost claimed state: %+v", claimedRecord)
	}
	if err := store.WithdrawAssignmentEndpoint(ctx, node.ID, node.CertificateFingerprint, identity); err != nil {
		t.Fatalf("withdraw snapshot endpoint: %v", err)
	}
	if _, err := store.RenewAssignmentLease(ctx, assignment.ID, node.ID, node.CertificateFingerprint, assignment.FencingEpoch, 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RequestAssignmentStop(ctx, "snapshot-operator", assignment.ID, assignment.FencingEpoch); err != nil {
		t.Fatal(err)
	}
	if _, err := store.MarkAssignmentUnknown(ctx, "snapshot-reconciler", assignment.ID, assignment.FencingEpoch); err != nil {
		t.Fatal(err)
	}
	if _, err := store.MarkAssignmentStopped(ctx, assignment.ID, node.ID, node.CertificateFingerprint, assignment.FencingEpoch); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CancelProposedAssignment(ctx, "snapshot-operator", assignments[1].ID, assignments[1].FencingEpoch); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendPolicyDecision(ctx, "snapshot-policy", PolicyAccepted, "migration_ready", atom.Metadata.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecordAgentRecoveryDecision(ctx, node.ID, node.CertificateFingerprint, assignment.ID, assignment.FencingEpoch, AgentRecoveryDecisionBlocked, AgentRecoveryReasonRuntimeIdentityAmbiguous); err != nil {
		t.Fatal(err)
	}
	if err := store.RevokeNodeAudited(ctx, "snapshot-admin", node.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE sqlite_sequence SET seq=29 WHERE name='audit_events'`); err != nil {
		t.Fatal(err)
	}

	snapshot, err := store.ExportMigrationSnapshot(ctx)
	if err != nil {
		t.Fatalf("ExportMigrationSnapshot(): %v", err)
	}
	if err := VerifyMigrationSnapshot(snapshot); err != nil {
		t.Fatalf("VerifyMigrationSnapshot() with endpoint tombstone: %v", err)
	}
	if snapshot.ExportVersion != MigrationSnapshotExportVersion || snapshot.SourceSchemaVersion != schemaVersion {
		t.Fatalf("snapshot versions export=%d source=%d", snapshot.ExportVersion, snapshot.SourceSchemaVersion)
	}
	wantCounts := MigrationSnapshotCounts{Atoms: 1, Revisions: 3, AuditEvents: 3, PolicyDecisions: 2, Nodes: 1, NodeAdminEvents: 1, Assignments: 2, AssignmentEvents: 10, RecoveryDecisions: 1, NodeOverlays: 1, BondEndpoints: 1}
	if snapshot.Counts != wantCounts {
		t.Fatalf("snapshot row counts=%#v want %#v", snapshot.Counts, wantCounts)
	}
	if len(snapshot.Atoms) != 1 || snapshot.Atoms[0].ID != atom.Metadata.ID || len(snapshot.Revisions) != 3 || snapshot.Revisions[2].RollbackTarget != 1 {
		t.Fatalf("snapshot atom/revision identity or rollback history=%#v %#v", snapshot.Atoms, snapshot.Revisions)
	}
	if snapshot.Revisions[0].ID == "" || snapshot.Revisions[0].CreatedAt == "" || snapshot.Nodes[0].RegisteredAt == "" || snapshot.Assignments[0].CreatedAt == "" {
		t.Fatal("snapshot omitted durable IDs or timestamps")
	}
	if snapshot.SequenceHighWater.AuditEvents != 29 || snapshot.SequenceHighWater.PolicyDecisions < 2 || snapshot.SequenceHighWater.NodeAdminEvents < 1 || snapshot.SequenceHighWater.AssignmentEvents < 10 || snapshot.SequenceHighWater.RecoveryDecisions < 1 {
		t.Fatalf("snapshot sequence high-water marks=%#v", snapshot.SequenceHighWater)
	}
	for i := 1; i < len(snapshot.AssignmentEvents); i++ {
		if snapshot.AssignmentEvents[i].Sequence <= snapshot.AssignmentEvents[i-1].Sequence {
			t.Fatalf("assignment event sequences are not preserved in order: %#v", snapshot.AssignmentEvents)
		}
	}
	if snapshot.Digest == "" {
		t.Fatal("snapshot digest is empty")
	}
	if snapshot.BondNetworkVersion < 2 || len(snapshot.NodeOverlays) != 1 || len(snapshot.BondEndpoints) != 1 {
		t.Fatalf("snapshot Bond network state version=%d overlays=%#v endpoints=%#v", snapshot.BondNetworkVersion, snapshot.NodeOverlays, snapshot.BondEndpoints)
	}
	if snapshot.BondEndpoints[0].Ready != 0 {
		t.Fatalf("withdrawn endpoint snapshot ready=%d; want tombstone", snapshot.BondEndpoints[0].Ready)
	}
	plan, err := buildEtcdMigrationPlan(snapshot, snapshot.Digest)
	if err != nil {
		t.Fatalf("build Etcd migration plan with Bond state: %v", err)
	}
	wanted := map[string]string{
		etcdBondNetworkVersionKey():        "bond_network_version",
		etcdBondNodeOverlayKey(node.ID):    "bond_node_overlay",
		etcdBondEndpointKey(assignment.ID): "bond_assignment_endpoint",
	}
	for _, entry := range plan.Entries {
		if kind, ok := wanted[entry.Key]; ok {
			if err := decodeEtcdValue(entry.Value, kind, new(json.RawMessage)); err != nil {
				t.Fatalf("migration entry %s decode: %v", entry.Key, err)
			}
			if entry.Key == etcdBondEndpointKey(assignment.ID) {
				var endpoint EndpointRecord
				if err := decodeEtcdValue(entry.Value, kind, &endpoint); err != nil || endpoint.Ready || endpoint.State != EndpointWithdrawn || endpoint.Version != 3 {
					t.Fatalf("Etcd migration endpoint tombstone=%#v err=%v", endpoint, err)
				}
			}
			delete(wanted, entry.Key)
		}
	}
	if len(wanted) != 0 {
		t.Fatalf("Etcd migration plan omitted Bond keys: %#v", wanted)
	}
	second, err := store.ExportMigrationSnapshot(ctx)
	if err != nil || second.Digest != snapshot.Digest {
		t.Fatalf("repeated export digest=%q err=%v; first=%q", second.Digest, err, snapshot.Digest)
	}
	second.PolicyDecisions[0].Code = "changed"
	changedDigest, err := migrationSnapshotDigest(second)
	if err != nil || changedDigest == snapshot.Digest {
		t.Fatalf("canonical digest did not change with row content: %q err=%v", changedDigest, err)
	}
	t.Run("rejects invalid intermediate assignment transitions", func(t *testing.T) {
		for _, replacement := range []string{"stop_requested", "unknown"} {
			bad := cloneMigrationSnapshot(t, snapshot)
			changed := false
			for index := range bad.AssignmentEvents {
				if bad.AssignmentEvents[index].AssignmentID == assignment.ID && bad.AssignmentEvents[index].Event == "starting" {
					bad.AssignmentEvents[index].Event = replacement
					changed = true
					break
				}
			}
			if !changed {
				t.Fatalf("did not find starting event to replace with %q", replacement)
			}
			if err := validateMigrationSnapshot(bad); !errors.Is(err, ErrMigrationSnapshotCorrupt) {
				t.Errorf("history with %q in place of starting was accepted: %v", replacement, err)
			}
		}
	})
	t.Run("rejects non-extending lease renewal", func(t *testing.T) {
		bad := cloneMigrationSnapshot(t, snapshot)
		found := false
		for index := range bad.AssignmentEvents {
			if bad.AssignmentEvents[index].AssignmentID == assignment.ID && bad.AssignmentEvents[index].Event == "lease_renewed" {
				for _, proposed := range bad.AssignmentEvents {
					if proposed.AssignmentID == assignment.ID && proposed.Event == "proposed" {
						bad.AssignmentEvents[index].LeaseExpiresAt = proposed.LeaseExpiresAt
						found = true
						break
					}
				}
				break
			}
		}
		if !found {
			t.Fatal("did not find lease renewal and proposal events")
		}
		if err := validateMigrationSnapshot(bad); !errors.Is(err, ErrMigrationSnapshotCorrupt) {
			t.Fatalf("non-extending lease renewal was accepted: %v", err)
		}
	})
	t.Run("rejects cancellation after acknowledgement", func(t *testing.T) {
		bad := cloneMigrationSnapshot(t, snapshot)
		cancelled := assignments[1]
		var cancelIndex = -1
		for index := range bad.AssignmentEvents {
			if bad.AssignmentEvents[index].AssignmentID == cancelled.ID && bad.AssignmentEvents[index].Event == "cancelled" {
				cancelIndex = index
				break
			}
		}
		if cancelIndex < 0 {
			t.Fatal("did not find cancelled proposal event")
		}
		bad.AssignmentEvents[cancelIndex].Event = "acknowledged"
		newEvent := bad.AssignmentEvents[cancelIndex]
		newEvent.Sequence = bad.AssignmentEvents[len(bad.AssignmentEvents)-1].Sequence + 1
		newEvent.ID = "synthetic-cancel-after-ack"
		newEvent.Event = "cancelled"
		bad.AssignmentEvents = append(bad.AssignmentEvents, newEvent)
		bad.Counts = migrationSnapshotCountsFor(bad)
		bad.SequenceHighWater.AssignmentEvents = newEvent.Sequence
		if err := validateMigrationSnapshot(bad); !errors.Is(err, ErrMigrationSnapshotCorrupt) {
			t.Fatalf("cancellation after acknowledgement was accepted: %v", err)
		}
	})
	t.Run("rejects duplicate replica epoch", func(t *testing.T) {
		bad := cloneMigrationSnapshot(t, snapshot)
		bad.Assignments[1].AtomID = bad.Assignments[0].AtomID
		bad.Assignments[1].ReplicaIndex = bad.Assignments[0].ReplicaIndex
		bad.Assignments[1].FencingEpoch = bad.Assignments[0].FencingEpoch
		if err := validateMigrationSnapshot(bad); !errors.Is(err, ErrMigrationSnapshotCorrupt) {
			t.Fatalf("duplicate atom/replica/epoch was accepted: %v", err)
		}
	})
	t.Run("rejects invalid heartbeat contents", func(t *testing.T) {
		bad := cloneMigrationSnapshot(t, snapshot)
		invalid := NodeHeartbeat{OS: "linux", Architecture: "amd64", Capacity: NodeCapacity{CPUMilli: 0, MemoryBytes: 1}, Runtimes: []string{"native"}}
		encoded, err := json.Marshal(invalid)
		if err != nil {
			t.Fatal(err)
		}
		bad.Nodes[0].InfoJSON = encoded
		bad.Nodes[0].HeartbeatJSON = append([]byte(nil), encoded...)
		if err := validateMigrationSnapshot(bad); !errors.Is(err, ErrMigrationSnapshotCorrupt) {
			t.Fatalf("invalid but matching heartbeat copies were accepted: %v", err)
		}
	})
}

func cloneMigrationSnapshot(t *testing.T, snapshot *MigrationSnapshot) *MigrationSnapshot {
	t.Helper()
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	var cloned MigrationSnapshot
	if err := json.Unmarshal(encoded, &cloned); err != nil {
		t.Fatal(err)
	}
	return &cloned
}

func TestExportMigrationSnapshotRejectsCorruptRelationalState(t *testing.T) {
	ctx := context.Background()
	store, _ := openTestStore(t)
	atom, err := store.CreateAtomAudited(ctx, "snapshot-corruption", testAtom("snapshot-corrupt"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE atoms SET namespace='wrong-namespace' WHERE id=?`, atom.Metadata.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ExportMigrationSnapshot(ctx); !errors.Is(err, ErrMigrationSnapshotCorrupt) {
		t.Fatalf("corrupt atom index snapshot error=%v, want ErrMigrationSnapshotCorrupt", err)
	}
}
