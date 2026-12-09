package state

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestSQLiteNodeAdminBackendConformance(t *testing.T) {
	store, _ := openTestStore(t)
	runNodeAdminBackendConformance(t, store, "sqlite-node-contract")
}

func runNodeAdminBackendConformance(t *testing.T, backend NodeAdminBackend, idPrefix string) []string {
	t.Helper()
	ctx := context.Background()
	registrations := []NodeRegistration{
		{ID: idPrefix + "-b", CertificateFingerprint: nodeFingerprint(idPrefix, "b")},
		{ID: idPrefix + "-a", CertificateFingerprint: nodeFingerprint(idPrefix, "a")},
	}
	for _, registration := range registrations {
		created, err := backend.RegisterNodeAudited(ctx, "node-admin", registration)
		if err != nil {
			t.Fatalf("RegisterNodeAudited(%s): %v", registration.ID, err)
		}
		if created.ID != registration.ID || created.CertificateFingerprint != registration.CertificateFingerprint || created.Status != NodeStatusApproved || created.RegisteredAt.IsZero() {
			t.Fatalf("unexpected registered node: %#v", created)
		}
		// Repeating the same registration is idempotent and does not append a
		// second administrator event.
		if _, err := backend.RegisterNodeAudited(ctx, "node-admin", registration); err != nil {
			t.Fatalf("idempotent registration: %v", err)
		}
	}
	conflict := NodeRegistration{ID: registrations[0].ID, CertificateFingerprint: strings.Repeat("3", 64)}
	if _, err := backend.RegisterNodeAudited(ctx, "node-admin", conflict); !errors.Is(err, ErrConflict) {
		t.Fatalf("registration conflict=%v, want ErrConflict", err)
	}
	conflict = NodeRegistration{ID: idPrefix + "-other", CertificateFingerprint: registrations[0].CertificateFingerprint}
	if _, err := backend.RegisterNodeAudited(ctx, "node-admin", conflict); !errors.Is(err, ErrConflict) {
		t.Fatalf("fingerprint conflict=%v, want ErrConflict", err)
	}

	heartbeat := NodeHeartbeat{OS: "linux", Architecture: "amd64", Capacity: NodeCapacity{CPUMilli: 2500, MemoryBytes: 4 << 30, PIDs: 128}, Runtimes: []string{"native"}, Labels: map[string]string{"pool": "integration"}, FailureDomain: "zone-a", Capabilities: NodeCapabilities{Isolation: []string{"trusted"}, NetworkModes: []string{"bridge"}}}
	updated, err := backend.RecordNodeHeartbeat(ctx, registrations[0].ID, registrations[0].CertificateFingerprint, heartbeat)
	if err != nil {
		t.Fatalf("RecordNodeHeartbeat: %v", err)
	}
	if updated.Heartbeat == nil || updated.LastHeartbeat.IsZero() || updated.Heartbeat.Capacity != heartbeat.Capacity || updated.Labels["pool"] != "integration" {
		t.Fatalf("heartbeat was not persisted: %#v", updated)
	}
	if _, err := backend.RecordNodeHeartbeat(ctx, registrations[0].ID, strings.Repeat("4", 64), heartbeat); !errors.Is(err, ErrNodeUnauthorized) {
		t.Fatalf("wrong-certificate heartbeat=%v, want ErrNodeUnauthorized", err)
	}

	if err := backend.RevokeNodeAudited(ctx, "node-admin", registrations[0].ID); err != nil {
		t.Fatalf("RevokeNodeAudited: %v", err)
	}
	if err := backend.RevokeNodeAudited(ctx, "node-admin", registrations[0].ID); err != nil {
		t.Fatalf("idempotent revoke: %v", err)
	}
	if _, err := backend.RecordNodeHeartbeat(ctx, registrations[0].ID, registrations[0].CertificateFingerprint, heartbeat); !errors.Is(err, ErrNodeUnauthorized) {
		t.Fatalf("revoked-node heartbeat=%v, want ErrNodeUnauthorized", err)
	}

	node, err := backend.GetNode(ctx, registrations[0].ID)
	if err != nil || node.Status != NodeStatusRevoked || node.RevokedAt.IsZero() || node.Heartbeat == nil {
		t.Fatalf("GetNode after revoke=%#v err=%v", node, err)
	}
	nodes, err := backend.ListNodes(ctx)
	if err != nil || len(nodes) != 2 || nodes[0].ID >= nodes[1].ID {
		t.Fatalf("ListNodes=%#v err=%v; want both nodes in ID order", nodes, err)
	}
	events, err := backend.ListNodeAdminEvents(ctx, 3, 0)
	if err != nil || len(events) != 3 {
		t.Fatalf("ListNodeAdminEvents count=%d err=%v, want 3 (two enrollments and one revoke)", len(events), err)
	}
	if events[0].Action != "revoke" || events[0].NodeID != registrations[0].ID || events[0].ActorID != "node-admin" || events[1].Action != "enroll" || events[2].Action != "enroll" {
		t.Fatalf("node admin event order or attribution is wrong: %#v", events)
	}
	page, err := backend.ListNodeAdminEvents(ctx, 1, 1)
	if err != nil || len(page) != 1 || page[0].ID != events[1].ID {
		t.Fatalf("node admin page=%#v err=%v, want second newest event", page, err)
	}
	if _, err := backend.ListNodeAdminEvents(ctx, 0, 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid audit page error=%v, want ErrInvalid", err)
	}
	return []string{registrations[0].ID, registrations[1].ID}
}

func nodeFingerprint(prefix, suffix string) string {
	digest := sha256.Sum256([]byte(prefix + "/" + suffix))
	return hex.EncodeToString(digest[:])
}

func etcdNodeAdminCleanupKeys(t *testing.T, nodeIDs []string, fingerprints []string) []string {
	t.Helper()
	keys := make([]string, 0, 2*len(nodeIDs)+len(fingerprints)+3)
	for _, id := range nodeIDs {
		key, err := etcdKey("nodes", id)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	for _, fingerprint := range fingerprints {
		key, err := etcdKey("node-fingerprints", fingerprint)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	return keys
}
