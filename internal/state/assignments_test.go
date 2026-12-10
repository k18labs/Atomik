package state

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
)

func assignmentNode(t *testing.T, s *Store, id string, cpu, memory, pids int64) {
	t.Helper()
	fingerprint := testFingerprint
	if id != "node-a" {
		fingerprint = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	}
	if _, err := s.RegisterNode(context.Background(), NodeRegistration{ID: id, CertificateFingerprint: fingerprint}); err != nil {
		t.Fatal(err)
	}
	hb := NodeHeartbeat{OS: "linux", Architecture: "amd64", Capacity: NodeCapacity{CPUMilli: cpu, MemoryBytes: memory, PIDs: pids}, Runtimes: []string{"native"}}
	if _, err := s.RecordNodeHeartbeat(context.Background(), id, fingerprint, hb); err != nil {
		t.Fatal(err)
	}
}

func assignmentSpec(replicas int, cpu, memory, pids int64) domain.Atom {
	a := testAtom("assignment")
	a.Spec.Digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	a.Spec.Replicas = replicas
	a.Spec.Resources = domain.ResourceRequest{CPUMilli: cpu, MemoryBytes: memory, PIDs: pids}
	return a
}

func TestDistributedExecutionSpecRejectsLocalVolumes(t *testing.T) {
	spec := assignmentSpec(1, 100, 1024, 1).Spec
	spec.Volumes = []domain.VolumeClaim{{Name: "data", MountPath: "/var/lib/app"}}
	if err := validateDistributedExecutionSpec(spec); !errors.Is(err, ErrInvalid) {
		t.Fatalf("distributed execution with a local volume error=%v, want ErrInvalid", err)
	}
}

func TestSQLiteBondAssignmentRequiresLiveProviderEndpoint(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	assignmentNode(t, s, "node-a", 1000, 1<<30, 100)
	fingerprint := testFingerprint
	heartbeat := NodeHeartbeat{OS: "linux", Architecture: "amd64", Capacity: NodeCapacity{CPUMilli: 1000, MemoryBytes: 1 << 30, PIDs: 100}, Runtimes: []string{"native"}, Capabilities: NodeCapabilities{BondEnforcement: true, BondProtocols: []string{"tcp", "udp"}, NetworkProviders: []string{"atomik/linux-v1"}}}
	if _, err := s.RecordNodeHeartbeat(ctx, "node-a", fingerprint, heartbeat); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PublishNodeOverlay(ctx, "node-a", fingerprint, 0, NodeOverlay{UnderlayAddress: netip.MustParseAddr("198.51.100.51"), ListenPort: 51820, OverlayCIDR: testPrivatePrefix("assignment-bond-overlay", 0), PublicKey: testWireGuardPublicKey(1)}); err != nil {
		t.Fatal(err)
	}
	source := assignmentSpec(1, 100, 1024, 1)
	source.Spec.Network.Provider = "atomik/linux-v1"
	source.Spec.Network.Bonds = []domain.Bond{{Source: "default/assignment", Destination: "default/database", Protocol: "tcp", Ports: []uint16{5432}}}
	createdSource, err := s.CreateAtom(ctx, source)
	if err != nil {
		t.Fatalf("create Bond source: %v", err)
	}
	destination := assignmentSpec(1, 100, 1024, 1)
	destination.Spec.Name = "database"
	if _, err := s.CreateAtom(ctx, destination); err != nil {
		t.Fatalf("create destination: %v", err)
	}
	if _, err := s.CreateAssignmentSet(ctx, "scheduler-1", createdSource.Metadata.ID, createdSource.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: "node-a"}}, time.Minute, time.Minute); !errors.Is(err, ErrConflict) {
		t.Fatalf("Bond reservation without a live provider-evidenced endpoint error=%v, want ErrConflict", err)
	}
	if assignments, err := s.ListAssignments(ctx, createdSource.Metadata.ID, 10, 0); err != nil || len(assignments) != 0 {
		t.Fatalf("rejected Bond reservation persisted assignments=%#v err=%v", assignments, err)
	}
}

func TestSQLiteRequiredProviderCannotReserveOnUnenforcedNode(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	assignmentNode(t, s, "node-a", 1000, 1<<30, 100)
	spec := assignmentSpec(1, 100, 1024, 1)
	spec.Spec.Network.Provider = "atomik/linux-v1"
	spec.Spec.Network.Required = true
	created, err := s.CreateAtom(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateAssignmentSet(ctx, "scheduler-1", created.Metadata.ID, created.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: "node-a"}}, time.Minute, time.Minute); !errors.Is(err, ErrConflict) {
		t.Fatalf("required provider placement without node enforcement error=%v, want ErrConflict", err)
	}
}

func TestRequestAssignmentStopIsAuditedAndRetainsReservation(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	assignmentNode(t, s, "node-a", 1000, 1<<30, 100)
	a, err := s.CreateAtom(ctx, assignmentSpec(1, 100, 1024, 1))
	if err != nil {
		t.Fatal(err)
	}
	items, err := s.CreateAssignmentSet(ctx, "scheduler-1", a.Metadata.ID, a.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: "node-a"}}, time.Minute, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	item := items[0]
	if _, err := s.RequestAssignmentStop(ctx, "operator-1", item.ID, item.FencingEpoch); !errors.Is(err, ErrConflict) {
		t.Fatalf("request stop before ACK error=%v", err)
	}
	if _, err := s.AcknowledgeAssignment(ctx, item.ID, "node-a", testFingerprint, item.FencingEpoch); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RequestAssignmentStop(ctx, "operator-1", item.ID, item.FencingEpoch+1); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale stop request error=%v", err)
	}
	requested, err := s.RequestAssignmentStop(ctx, "operator-1", item.ID, item.FencingEpoch)
	if err != nil || requested.State != AssignmentAcknowledged || requested.StopRequestedAt == nil {
		t.Fatalf("request stop assignment=%#v err=%v", requested, err)
	}
	retry, err := s.RequestAssignmentStop(ctx, "operator-1", item.ID, item.FencingEpoch)
	if err != nil || retry.StopRequestedAt == nil || !retry.StopRequestedAt.Equal(*requested.StopRequestedAt) {
		t.Fatalf("idempotent request=%#v err=%v", retry, err)
	}
	if _, err := s.RenewAssignmentLease(ctx, item.ID, "node-a", testFingerprint, item.FencingEpoch, time.Minute); !errors.Is(err, ErrConflict) {
		t.Fatalf("renewal after stop request error=%v", err)
	}
	unresolved, err := s.ListAssignmentsForNode(ctx, "node-a", 10, 0)
	if err != nil || len(unresolved) != 1 || unresolved[0].StopRequestedAt == nil {
		t.Fatalf("unresolved=%#v err=%v", unresolved, err)
	}
	if _, err := s.CreateAssignmentSet(ctx, "scheduler-1", a.Metadata.ID, a.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: "node-a"}}, time.Minute, time.Minute); !errors.Is(err, ErrConflict) {
		t.Fatalf("stop request released reservation: %v", err)
	}
	events, err := s.ListAssignmentEvents(ctx, item.ID, 10, 0)
	if err != nil || len(events) != 3 || events[2].Event != "stop_requested" || events[2].ActorID != "operator-1" {
		t.Fatalf("stop request audit events=%#v err=%v", events, err)
	}
	if _, err := s.MarkAssignmentStopped(ctx, item.ID, "node-a", testFingerprint, item.FencingEpoch); err != nil {
		t.Fatal(err)
	}
	remaining, err := s.ListAssignmentsForNode(ctx, "node-a", 10, 0)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("confirmed stop retained assignment %#v err=%v", remaining, err)
	}
}

func TestAssignmentSetRejectsUnsupportedDistributedSpec(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*domain.AtomSpec)
	}{
		{"missing digest", func(s *domain.AtomSpec) { s.Digest = "" }},
		{"bad digest", func(s *domain.AtomSpec) { s.Digest = "sha256:bad" }},
		{"unsupported runtime", func(s *domain.AtomSpec) { s.Runtime = domain.RuntimeOCI }},
		{"unsupported isolation", func(s *domain.AtomSpec) { s.Security.Isolation = domain.IsolationRestricted }},
		{"signature policy", func(s *domain.AtomSpec) { s.Security.VerifySignature = true }},
		{"privileged policy", func(s *domain.AtomSpec) { s.Security.Privileged = true }},
		{"hard limits", func(s *domain.AtomSpec) { s.Resources.Limits = &domain.ResourceLimits{MemoryBytes: 4096} }},
		{"network policy", func(s *domain.AtomSpec) { s.Network.Required = true }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			store, _ := openTestStore(t)
			assignmentNode(t, store, "node-a", 1000, 1<<30, 100)
			a, err := store.CreateAtom(ctx, assignmentSpec(1, 100, 1024, 1))
			if err != nil {
				t.Fatal(err)
			}
			spec := a.Spec
			tc.mutate(&spec)
			encoded, err := json.Marshal(spec)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.db.ExecContext(ctx, `UPDATE atoms SET spec_json=? WHERE id=?`, encoded, a.Metadata.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := store.CreateAssignmentSet(ctx, "scheduler-1", a.Metadata.ID, a.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: "node-a"}}, time.Minute, time.Minute); !errors.Is(err, ErrInvalid) {
				t.Fatalf("CreateAssignmentSet error=%v, want ErrInvalid", err)
			}
		})
	}
}

func TestAssignmentSetRejectsChangedNodeHeartbeatSnapshot(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	assignmentNode(t, s, "node-a", 1000, 1<<30, 100)
	atom, err := s.CreateAtom(ctx, assignmentSpec(1, 100, 1024, 1))
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := s.GetNode(ctx, "node-a")
	if err != nil || snapshot.Heartbeat == nil || snapshot.LastHeartbeat.IsZero() {
		t.Fatalf("read node scheduling snapshot=%#v err=%v", snapshot, err)
	}
	changed := *snapshot.Heartbeat
	changed.Runtimes = nil
	if _, err := s.RecordNodeHeartbeat(ctx, "node-a", testFingerprint, changed); err != nil {
		t.Fatal(err)
	}
	_, err = s.CreateAssignmentSet(ctx, "scheduler-1", atom.Metadata.ID, atom.Metadata.Generation, []AssignmentPlacement{{
		Replica: 0, NodeID: "node-a", ExpectedHeartbeat: snapshot.Heartbeat, ExpectedHeartbeatAt: snapshot.LastHeartbeat,
	}}, time.Minute, time.Minute)
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("changed scheduler eligibility accepted assignment: %v", err)
	}
}

func TestCreateAssignmentSetIsAtomicAndChecksDesiredGeneration(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	assignmentNode(t, s, "node-a", 1000, 1<<30, 100)
	a, err := s.CreateAtom(ctx, assignmentSpec(2, 250, 256<<20, 10))
	if err != nil {
		t.Fatal(err)
	}
	placements := []AssignmentPlacement{{Replica: 0, NodeID: "node-a"}, {Replica: 1, NodeID: "node-a"}}
	created, err := s.CreateAssignmentSet(ctx, "scheduler-1", a.Metadata.ID, a.Metadata.Generation, placements, time.Minute, time.Minute)
	if err != nil {
		t.Fatalf("CreateAssignmentSet(): %v", err)
	}
	decisions, err := s.ListPolicyDecisions(ctx, 10, 0)
	if err != nil || len(decisions) != 1 || decisions[0].ActorID != "scheduler-1" || decisions[0].Outcome != PolicyAccepted || decisions[0].Code != "placement_accepted" || decisions[0].SubjectID != a.Metadata.ID {
		t.Fatalf("accepted placement decision=%#v err=%v", decisions, err)
	}
	if len(created) != 2 || created[0].FencingEpoch != 1 || created[1].FencingEpoch != 1 || created[0].Reserved.CPUMilli != 250 {
		t.Fatalf("unexpected assignment set: %#v", created)
	}
	if _, err := s.CreateAssignmentSet(ctx, "scheduler-1", a.Metadata.ID, a.Metadata.Generation+1, placements, time.Minute, time.Minute); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale generation error=%v", err)
	}
	if _, err := s.CreateAssignmentSet(ctx, "scheduler-1", a.Metadata.ID, a.Metadata.Generation, placements[:1], time.Minute, time.Minute); !errors.Is(err, ErrInvalid) {
		t.Fatalf("incomplete placement error=%v", err)
	}
	decisions, err = s.ListPolicyDecisions(ctx, 10, 0)
	if err != nil || len(decisions) != 1 {
		t.Fatalf("failed assignment transaction recorded a placement success: decisions=%#v err=%v", decisions, err)
	}
	all, err := s.ListAssignments(ctx, a.Metadata.ID, 20, 0)
	if err != nil || len(all) != 2 {
		t.Fatalf("failed placement partially mutated assignments: count=%d err=%v", len(all), err)
	}
}

func TestAssignmentStartClaimSerializesStopAndLaunch(t *testing.T) {
	ctx := context.Background()
	store, _ := openTestStore(t)
	assignmentNode(t, store, "node-a", 1000, 1<<30, 100)

	beforeStartSpec := assignmentSpec(1, 100, 1024, 1)
	beforeStartSpec.Spec.Name, beforeStartSpec.Metadata.Name = "before-start", "before-start"
	beforeStart, err := store.CreateAtom(ctx, beforeStartSpec)
	if err != nil {
		t.Fatal(err)
	}
	first, err := store.CreateAssignmentSet(ctx, "scheduler-1", beforeStart.Metadata.ID, beforeStart.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: "node-a"}}, time.Minute, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	assignment := first[0]
	if _, err := store.AcknowledgeAssignment(ctx, assignment.ID, "node-a", testFingerprint, assignment.FencingEpoch); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RequestAssignmentStop(ctx, "operator-1", assignment.ID, assignment.FencingEpoch); err != nil {
		t.Fatalf("stop before start claim: %v", err)
	}
	if _, err := store.MarkAssignmentStarting(ctx, assignment.ID, "node-a", testFingerprint, assignment.FencingEpoch); !errors.Is(err, ErrConflict) {
		t.Fatalf("start claim after accepted stop = %v, want conflict", err)
	}

	whileStartingSpec := assignmentSpec(1, 100, 1024, 1)
	whileStartingSpec.Spec.Name, whileStartingSpec.Metadata.Name = "while-starting", "while-starting"
	whileStarting, err := store.CreateAtom(ctx, whileStartingSpec)
	if err != nil {
		t.Fatal(err)
	}
	second, err := store.CreateAssignmentSet(ctx, "scheduler-1", whileStarting.Metadata.ID, whileStarting.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: "node-a"}}, time.Minute, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	assignment = second[0]
	if _, err := store.AcknowledgeAssignment(ctx, assignment.ID, "node-a", testFingerprint, assignment.FencingEpoch); err != nil {
		t.Fatal(err)
	}
	starting, err := store.MarkAssignmentStarting(ctx, assignment.ID, "node-a", testFingerprint, assignment.FencingEpoch)
	if err != nil || starting.State != AssignmentStarting {
		t.Fatalf("claim start = %#v, err=%v", starting, err)
	}
	if _, err := store.MarkAssignmentStarting(ctx, assignment.ID, "node-a", testFingerprint, assignment.FencingEpoch); err != nil {
		t.Fatalf("idempotent start claim: %v", err)
	}
	if _, err := store.RequestAssignmentStop(ctx, "operator-1", assignment.ID, assignment.FencingEpoch); !errors.Is(err, ErrConflict) {
		t.Fatalf("stop during launch claim = %v, want retryable conflict", err)
	}
	running, err := store.MarkAssignmentStarted(ctx, assignment.ID, "node-a", testFingerprint, assignment.FencingEpoch)
	if err != nil || running.State != AssignmentRunning {
		t.Fatalf("mark started = %#v, err=%v", running, err)
	}
	if _, err := store.MarkAssignmentStarted(ctx, assignment.ID, "node-a", testFingerprint, assignment.FencingEpoch); err != nil {
		t.Fatalf("idempotent running transition: %v", err)
	}
	if _, err := store.RenewAssignmentLease(ctx, assignment.ID, "node-a", testFingerprint, assignment.FencingEpoch, 2*time.Minute); err != nil {
		t.Fatalf("renew running assignment lease: %v", err)
	}
	stopRequest, err := store.RequestAssignmentStop(ctx, "operator-1", assignment.ID, assignment.FencingEpoch)
	if err != nil || stopRequest.State != AssignmentRunning || stopRequest.StopRequestedAt == nil {
		t.Fatalf("stop after running: %v", err)
	}
	if _, err := store.MarkAssignmentStopped(ctx, assignment.ID, "node-a", testFingerprint, assignment.FencingEpoch); err != nil {
		t.Fatalf("confirmed stop: %v", err)
	}
	events, err := store.ListAssignmentEvents(ctx, assignment.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"proposed", "acknowledged", "starting", "running", "lease_renewed", "stop_requested", "stopped"}
	if len(events) != len(want) {
		t.Fatalf("events = %#v, want %v", events, want)
	}
	for i := range want {
		if events[i].Event != want[i] {
			t.Fatalf("event[%d] = %q, want %q", i, events[i].Event, want[i])
		}
	}
}

func TestSchemaV9MigrationPreservesAssignmentsAndHistory(t *testing.T) {
	ctx := context.Background()
	store, path := openTestStore(t)
	assignmentNode(t, store, "node-a", 1000, 1<<30, 100)
	atom, err := store.CreateAtom(ctx, assignmentSpec(1, 100, 1024, 1))
	if err != nil {
		t.Fatal(err)
	}
	created, err := store.CreateAssignmentSet(ctx, "scheduler-1", atom.Metadata.ID, atom.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: "node-a"}}, time.Minute, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE schema_migrations SET version=8 WHERE version=9`); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	migrated, err := Open(path)
	if err != nil {
		t.Fatalf("open schema v8 database: %v", err)
	}
	defer migrated.Close()
	item, err := migrated.GetAssignment(ctx, created[0].ID)
	if err != nil || item.State != AssignmentProposed || item.NodeID != "node-a" {
		t.Fatalf("assignment after migration=%#v err=%v", item, err)
	}
	events, err := migrated.ListAssignmentEvents(ctx, item.ID, 10, 0)
	if err != nil || len(events) != 1 || events[0].Event != "proposed" {
		t.Fatalf("assignment history after migration=%#v err=%v", events, err)
	}
	if _, err := migrated.AcknowledgeAssignment(ctx, item.ID, "node-a", testFingerprint, item.FencingEpoch); err != nil {
		t.Fatal(err)
	}
	if _, err := migrated.MarkAssignmentStarting(ctx, item.ID, "node-a", testFingerprint, item.FencingEpoch); err != nil {
		t.Fatalf("new assignment state after migration: %v", err)
	}
}

func TestAssignmentCapacityReservationsAreSerialized(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	assignmentNode(t, s, "node-a", 150, 1<<20, 100)
	a1, err := s.CreateAtom(ctx, assignmentSpec(1, 100, 512<<10, 1))
	if err != nil {
		t.Fatal(err)
	}
	a2Spec := assignmentSpec(1, 100, 512<<10, 1)
	a2Spec.Spec.Name = "assignment-two"
	a2Spec.Metadata.Name = "assignment-two"
	a2, err := s.CreateAtom(ctx, a2Spec)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, atom := range []domain.Atom{a1, a2} {
		wg.Add(1)
		go func(a domain.Atom) {
			defer wg.Done()
			_, err := s.CreateAssignmentSet(ctx, "scheduler-1", a.Metadata.ID, a.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: "node-a"}}, time.Minute, time.Minute)
			errs <- err
		}(atom)
	}
	wg.Wait()
	close(errs)
	succeeded, conflicted := 0, 0
	for err := range errs {
		if err == nil {
			succeeded++
		} else if errors.Is(err, ErrConflict) {
			conflicted++
		} else {
			t.Fatalf("CreateAssignmentSet() error=%v", err)
		}
	}
	if succeeded != 1 || conflicted != 1 {
		t.Fatalf("concurrent allocations: succeeded=%d conflicts=%d", succeeded, conflicted)
	}
}

func TestAssignmentAckUnknownLeaseExpiryAndFencing(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	assignmentNode(t, s, "node-a", 1000, 1<<30, 100)
	a, err := s.CreateAtom(ctx, assignmentSpec(1, 100, 1024, 1))
	if err != nil {
		t.Fatal(err)
	}
	items, err := s.CreateAssignmentSet(ctx, "scheduler-1", a.Metadata.ID, a.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: "node-a"}}, time.Minute, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	item := items[0]
	events, err := s.ListAssignmentEvents(ctx, item.ID, 10, 0)
	if err != nil || len(events) != 1 || events[0].ActorID != "scheduler-1" || events[0].Event != "proposed" {
		t.Fatalf("proposal audit event=%#v err=%v", events, err)
	}
	ack, err := s.AcknowledgeAssignment(ctx, item.ID, "node-a", testFingerprint, item.FencingEpoch)
	if err != nil {
		t.Fatal(err)
	}
	retry, err := s.AcknowledgeAssignment(ctx, item.ID, "node-a", testFingerprint, item.FencingEpoch)
	if err != nil || retry.State != ack.State {
		t.Fatalf("idempotent ack=%#v err=%v", retry, err)
	}
	if _, err := s.AcknowledgeAssignment(ctx, item.ID, "node-a", testFingerprint, item.FencingEpoch+1); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale epoch ack error=%v", err)
	}
	if _, err := s.RenewAssignmentLease(ctx, item.ID, "node-a", testFingerprint, item.FencingEpoch, 2*time.Minute); err != nil {
		t.Fatalf("RenewAssignmentLease(): %v", err)
	}
	if _, err := s.MarkAssignmentUnknown(ctx, "controller:reconciler", item.ID, item.FencingEpoch); err != nil {
		t.Fatalf("MarkAssignmentUnknown(): %v", err)
	}
	if _, err := s.AcknowledgeAssignment(ctx, item.ID, "node-a", testFingerprint, item.FencingEpoch); !errors.Is(err, ErrConflict) {
		t.Fatalf("unknown assignment ACK error=%v, want conflict", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE assignments SET lease_expires_at=? WHERE id=?`, timestamp(time.Now().Add(-time.Second)), item.ID); err != nil {
		t.Fatal(err)
	}
	unresolved, err := s.ListAssignmentsForNode(ctx, "node-a", 10, 0)
	if err != nil || len(unresolved) != 1 || unresolved[0].State != AssignmentUnknown || unresolved[0].LeaseExpiresAt.After(time.Now()) {
		t.Fatalf("expired unknown reservation disappeared: %#v err=%v", unresolved, err)
	}
	if _, err := s.RenewAssignmentLease(ctx, item.ID, "node-a", testFingerprint, item.FencingEpoch, time.Minute); !errors.Is(err, ErrConflict) {
		t.Fatalf("renew unknown assignment error=%v", err)
	}
	if _, err := s.AcknowledgeAssignment(ctx, item.ID, "node-a", testFingerprint, item.FencingEpoch); !errors.Is(err, ErrConflict) {
		t.Fatalf("expired assignment ACK retry error=%v, want conflict", err)
	}
	if _, err := s.CreateAssignmentSet(ctx, "scheduler-1", a.Metadata.ID, a.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: "node-a"}}, time.Minute, time.Minute); !errors.Is(err, ErrConflict) {
		t.Fatalf("expiry allowed takeover of unknown assignment: %v", err)
	}
	if _, err := s.MarkAssignmentStopped(ctx, item.ID, "node-a", testFingerprint, item.FencingEpoch); err != nil {
		t.Fatalf("confirmed stop: %v", err)
	}
	updated, err := s.UpdateSpec(ctx, a.Metadata.ID, a.Metadata.Generation, a.Metadata.ResourceVersion, a.Spec)
	if err != nil {
		t.Fatal(err)
	}
	next, err := s.CreateAssignmentSet(ctx, "scheduler-1", updated.Metadata.ID, updated.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: "node-a"}}, time.Minute, time.Minute)
	if err != nil {
		t.Fatalf("create after confirmed stop: %v", err)
	}
	if next[0].FencingEpoch != item.FencingEpoch+1 {
		t.Fatalf("fencing epoch=%d want %d", next[0].FencingEpoch, item.FencingEpoch+1)
	}
	events, err = s.ListAssignmentEvents(ctx, item.ID, 10, 0)
	if err != nil || len(events) != 5 || events[0].Event != "proposed" || events[0].ActorID != "scheduler-1" || events[1].ActorID != "node:node-a" || events[3].ActorID != "controller:reconciler" || events[4].Event != "stopped" {
		t.Fatalf("unexpected assignment transition history: %#v err=%v", events, err)
	}
}

func TestCancelProposedAssignmentRequiresUnacknowledgedExactEpoch(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	assignmentNode(t, s, "node-a", 1000, 1<<30, 100)
	a, err := s.CreateAtom(ctx, assignmentSpec(1, 100, 1024, 1))
	if err != nil {
		t.Fatal(err)
	}
	items, err := s.CreateAssignmentSet(ctx, "scheduler-1", a.Metadata.ID, a.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: "node-a"}}, time.Minute, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	item := items[0]
	if _, err := s.CancelProposedAssignment(ctx, "admin-1", item.ID, item.FencingEpoch+1); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale epoch cancellation error=%v", err)
	}
	if _, err := s.AcknowledgeAssignment(ctx, item.ID, "node-a", testFingerprint, item.FencingEpoch); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CancelProposedAssignment(ctx, "admin-1", item.ID, item.FencingEpoch); !errors.Is(err, ErrConflict) {
		t.Fatalf("acknowledged cancellation error=%v", err)
	}
	if _, err := s.MarkAssignmentStopped(ctx, item.ID, "node-a", testFingerprint, item.FencingEpoch); err != nil {
		t.Fatal(err)
	}
	next, err := s.CreateAssignmentSet(ctx, "scheduler-1", a.Metadata.ID, a.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: "node-a"}}, time.Minute, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CancelProposedAssignment(ctx, "admin-1", next[0].ID, next[0].FencingEpoch); err != nil {
		t.Fatalf("cancel proposed: %v", err)
	}
	events, err := s.ListAssignmentEvents(ctx, next[0].ID, 10, 0)
	if err != nil || len(events) != 2 || events[1].ActorID != "admin-1" || events[1].Event != "cancelled" {
		t.Fatalf("cancellation event history=%#v err=%v", events, err)
	}
}

func TestAssignmentRejectsStaleOrUnapprovedTarget(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	reg := NodeRegistration{ID: "node-a", CertificateFingerprint: testFingerprint}
	if _, err := s.RegisterNode(ctx, reg); err != nil {
		t.Fatal(err)
	}
	a, err := s.CreateAtom(ctx, assignmentSpec(1, 1, 1, 0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateAssignmentSet(ctx, "scheduler-1", a.Metadata.ID, a.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: "node-a"}}, time.Minute, time.Minute); !errors.Is(err, ErrConflict) {
		t.Fatalf("no-heartbeat node error=%v", err)
	}
	if _, err := s.RecordNodeHeartbeat(ctx, "node-a", testFingerprint, NodeHeartbeat{OS: "linux", Architecture: "amd64", Capacity: NodeCapacity{CPUMilli: 1, MemoryBytes: 1}}); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeNode(ctx, "node-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateAssignmentSet(ctx, "scheduler-1", a.Metadata.ID, a.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: "node-a"}}, time.Minute, time.Minute); !errors.Is(err, ErrConflict) {
		t.Fatalf("revoked node error=%v", err)
	}
}

func TestAssignmentRejectsStaleHeartbeat(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	assignmentNode(t, s, "node-a", 1000, 1<<30, 100)
	if _, err := s.db.ExecContext(ctx, `UPDATE enrolled_nodes SET heartbeat_at=? WHERE id=?`, timestamp(time.Now().Add(-2*time.Hour)), "node-a"); err != nil {
		t.Fatal(err)
	}
	a, err := s.CreateAtom(ctx, assignmentSpec(1, 1, 1, 0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateAssignmentSet(ctx, "scheduler-1", a.Metadata.ID, a.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: "node-a"}}, time.Minute, time.Minute); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale heartbeat placement error=%v", err)
	}
}
