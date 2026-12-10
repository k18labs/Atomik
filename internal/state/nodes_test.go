package state

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const testFingerprint = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func testNodeRegistration() NodeRegistration {
	return NodeRegistration{
		ID: "node-west-1", CertificateFingerprint: testFingerprint,
	}
}

func TestNodeEnrollmentAndHeartbeatPersistAcrossReopen(t *testing.T) {
	ctx := context.Background()
	s, path := openTestStore(t)
	reg := testNodeRegistration()
	created, err := s.RegisterNode(ctx, reg)
	if err != nil {
		t.Fatalf("RegisterNode(): %v", err)
	}
	if created.Status != NodeStatusApproved || created.ID != reg.ID {
		t.Fatalf("unexpected enrolled node: %#v", created)
	}
	if _, err := s.RegisterNode(ctx, reg); err != nil {
		t.Fatalf("same enrollment retry: %v", err)
	}
	conflict := reg
	conflict.CertificateFingerprint = strings.Repeat("a", 64)
	if _, err := s.RegisterNode(ctx, conflict); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed fingerprint error=%v, want ErrConflict", err)
	}
	heartbeat := NodeHeartbeat{OS: "linux", Architecture: "amd64", Capacity: NodeCapacity{CPUMilli: 4000, MemoryBytes: 8 << 30, PIDs: 1000}, Runtimes: []string{"native"}, Labels: map[string]string{"pool": "general"}, FailureDomain: "zone-a", Capabilities: NodeCapabilities{Isolation: []string{"trusted"}, NetworkModes: []string{"bridge"}, MemoryModes: []string{"cgroup"}, StorageProviders: []string{"local"}, NetworkProviders: []string{"bridge", "atomik/linux-v1"}, MemoryProviders: []string{"cgroup"}, ArtifactSignatureVerification: true}}
	updated, err := s.RecordNodeHeartbeat(ctx, reg.ID, reg.CertificateFingerprint, heartbeat)
	if err != nil {
		t.Fatalf("RecordNodeHeartbeat(): %v", err)
	}
	if updated.LastHeartbeat.IsZero() || updated.Heartbeat == nil || updated.Heartbeat.Capacity.CPUMilli != 4000 || updated.Capacity.PIDs != 1000 || updated.Capabilities.StorageProviders[0] != "local" || !updated.Capabilities.ArtifactSignatureVerification {
		t.Fatalf("heartbeat not reflected: %#v", updated)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	got, err := reopened.GetNode(ctx, reg.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Heartbeat == nil || got.Heartbeat.Capacity.MemoryBytes != 8<<30 || got.LastHeartbeat.IsZero() || got.Capacity.PIDs != 1000 || !got.Capabilities.ArtifactSignatureVerification || !got.Heartbeat.Capabilities.ArtifactSignatureVerification {
		t.Fatalf("heartbeat did not persist: %#v", got)
	}
}

func TestNodeHeartbeatRequiresApprovedMatchingCertificate(t *testing.T) {
	s, _ := openTestStore(t)
	ctx := context.Background()
	heartbeat := NodeHeartbeat{OS: "linux", Architecture: "amd64", Capacity: NodeCapacity{CPUMilli: 1, MemoryBytes: 1}}
	if _, err := s.RecordNodeHeartbeat(ctx, "unknown", testFingerprint, heartbeat); !errors.Is(err, ErrNodeUnauthorized) {
		t.Fatalf("unknown node error=%v", err)
	}
	reg := testNodeRegistration()
	if _, err := s.RegisterNode(ctx, reg); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordNodeHeartbeat(ctx, reg.ID, strings.Repeat("f", 64), heartbeat); !errors.Is(err, ErrNodeUnauthorized) {
		t.Fatalf("wrong fingerprint error=%v", err)
	}
	if err := s.RevokeNode(ctx, reg.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordNodeHeartbeat(ctx, reg.ID, reg.CertificateFingerprint, heartbeat); !errors.Is(err, ErrNodeUnauthorized) {
		t.Fatalf("revoked node error=%v", err)
	}
}

func TestNodeRegistrationAndHeartbeatRejectInvalidBounds(t *testing.T) {
	s, _ := openTestStore(t)
	ctx := context.Background()
	reg := testNodeRegistration()
	for _, fingerprint := range []string{strings.ToUpper(testFingerprint), "short", strings.Repeat("g", 64)} {
		bad := reg
		bad.CertificateFingerprint = fingerprint
		if _, err := s.RegisterNode(ctx, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("fingerprint %q error=%v, want ErrInvalid", fingerprint, err)
		}
	}
	badID := reg
	badID.ID = "../node"
	if _, err := s.RegisterNode(ctx, badID); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad ID error=%v", err)
	}
	if _, err := s.RegisterNode(ctx, reg); err != nil {
		t.Fatal(err)
	}
	tooMany := NodeHeartbeat{OS: "linux", Architecture: "amd64", Capacity: NodeCapacity{CPUMilli: 1, MemoryBytes: 8}, Runtimes: make([]string, MaxNodeCapabilities+1)}
	if _, err := s.RecordNodeHeartbeat(ctx, reg.ID, reg.CertificateFingerprint, tooMany); !errors.Is(err, ErrInvalid) {
		t.Errorf("too many runtimes error=%v", err)
	}
	badHeartbeat := NodeHeartbeat{OS: "linux", Architecture: "amd64", Capacity: NodeCapacity{CPUMilli: -1, MemoryBytes: 8}}
	if _, err := s.RecordNodeHeartbeat(ctx, reg.ID, reg.CertificateFingerprint, badHeartbeat); !errors.Is(err, ErrInvalid) {
		t.Errorf("invalid capacity error=%v", err)
	}
}

func TestListNodesIncludesRevokedEnrollment(t *testing.T) {
	s, _ := openTestStore(t)
	ctx := context.Background()
	reg := testNodeRegistration()
	if _, err := s.RegisterNode(ctx, reg); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeNode(ctx, reg.ID); err != nil {
		t.Fatal(err)
	}
	nodes, err := s.ListNodes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 1 || nodes[0].Status != NodeStatusRevoked || nodes[0].RevokedAt.IsZero() {
		t.Fatalf("unexpected revoked node listing: %#v", nodes)
	}
}

func TestNodeAdminEventsAreAttributedAndAppendOnly(t *testing.T) {
	s, _ := openTestStore(t)
	ctx := context.Background()
	registration := testNodeRegistration()
	if _, err := s.RegisterNodeAudited(ctx, "admin-1", registration); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeNodeAudited(ctx, "admin-2", registration.ID); err != nil {
		t.Fatal(err)
	}
	events, err := s.ListNodeAdminEvents(ctx, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].ActorID != "admin-2" || events[0].Action != "revoke" || events[1].ActorID != "admin-1" || events[1].Action != "enroll" {
		t.Fatalf("unexpected node admin events: %#v", events)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE node_admin_events SET action='enroll' WHERE id=?`, events[0].ID); err == nil {
		t.Fatal("SQLite allowed node admin event update")
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM node_admin_events WHERE id=?`, events[0].ID); err == nil {
		t.Fatal("SQLite allowed node admin event deletion")
	}
}
