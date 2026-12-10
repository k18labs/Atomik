package state

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/network"
)

func TestSQLiteBondOverlayBackendConformance(t *testing.T) {
	store, _ := openTestStore(t)
	runBondOverlayBackendConformance(t, store, "sqlite-bond")
}

type bondOverlayBackend interface {
	RegisterNodeAudited(context.Context, string, NodeRegistration) (NodeRecord, error)
	PublishNodeOverlay(context.Context, string, string, int64, NodeOverlay) (NodeOverlay, error)
}

func runBondOverlayBackendConformance(t *testing.T, backend bondOverlayBackend, prefix string) {
	t.Helper()
	ctx := context.Background()
	nodeA, nodeB := prefix+"-a", prefix+"-b"
	fpA, fpB := nodeFingerprint(prefix, "a"), nodeFingerprint(prefix, "b")
	for _, node := range []NodeRegistration{{ID: nodeA, CertificateFingerprint: fpA}, {ID: nodeB, CertificateFingerprint: fpB}} {
		if _, err := backend.RegisterNodeAudited(ctx, "bond-admin", node); err != nil {
			t.Fatalf("RegisterNode(%s): %v", node.ID, err)
		}
	}
	publicKey := testWireGuardPublicKey(1)
	base := testPrivatePrefix(prefix, 0)
	first := NodeOverlay{UnderlayAddress: netip.MustParseAddr("198.51.100.10"), ListenPort: 51820, OverlayCIDR: base, PublicKey: publicKey}
	got, err := backend.PublishNodeOverlay(ctx, nodeA, fpA, 0, first)
	if err != nil || got.Version != 1 {
		t.Fatalf("first overlay publish = %#v, %v; want version 1", got, err)
	}
	if _, err := backend.PublishNodeOverlay(ctx, nodeA, fpB, got.Version, first); !errors.Is(err, ErrNodeUnauthorized) {
		t.Fatalf("wrong certificate publish error = %v, want ErrNodeUnauthorized", err)
	}
	if _, err := backend.PublishNodeOverlay(ctx, nodeA, fpA, 0, first); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale overlay version error = %v, want ErrConflict", err)
	}
	if duplicate, err := backend.PublishNodeOverlay(ctx, nodeA, fpA, got.Version, first); err != nil || duplicate.Version != got.Version {
		t.Fatalf("idempotent duplicate overlay = %#v, %v", duplicate, err)
	}

	// Two independent nodes race to claim overlapping private allocations. The
	// backend must serialize the check and write so exactly one can win.
	nodeC, nodeD := prefix+"-c", prefix+"-d"
	fpC, fpD := nodeFingerprint(prefix, "c"), nodeFingerprint(prefix, "d")
	for _, node := range []NodeRegistration{{ID: nodeC, CertificateFingerprint: fpC}, {ID: nodeD, CertificateFingerprint: fpD}} {
		if _, err := backend.RegisterNodeAudited(ctx, "bond-admin", node); err != nil {
			t.Fatalf("RegisterNode(%s): %v", node.ID, err)
		}
	}
	secondPrefix := testPrivatePrefix(prefix, 1)
	second := NodeOverlay{UnderlayAddress: netip.MustParseAddr("198.51.100.11"), ListenPort: 51820, OverlayCIDR: secondPrefix, PublicKey: testWireGuardPublicKey(2)}
	third := NodeOverlay{UnderlayAddress: netip.MustParseAddr("198.51.100.12"), ListenPort: 51820, OverlayCIDR: netip.PrefixFrom(secondPrefix.Addr().Next(), secondPrefix.Bits()+1).Masked(), PublicKey: testWireGuardPublicKey(3)}
	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, item := range []struct {
		id, fingerprint string
		overlay         NodeOverlay
	}{
		{nodeC, fpC, second},
		{nodeD, fpD, third},
	} {
		wg.Add(1)
		go func(id, fingerprint string, overlay NodeOverlay) {
			defer wg.Done()
			<-start
			_, publishErr := backend.PublishNodeOverlay(ctx, id, fingerprint, 0, overlay)
			results <- publishErr
		}(item.id, item.fingerprint, item.overlay)
	}
	close(start)
	wg.Wait()
	close(results)
	var succeeded, conflicted int
	for publishErr := range results {
		if publishErr == nil {
			succeeded++
		} else if errors.Is(publishErr, ErrConflict) {
			conflicted++
		} else {
			t.Fatalf("overlapping concurrent publish error = %v", publishErr)
		}
	}
	if succeeded != 1 || conflicted != 1 {
		t.Fatalf("overlapping concurrent publishes: success=%d rejected=%d; want 1 each", succeeded, conflicted)
	}
	if _, err := backend.PublishNodeOverlay(ctx, nodeB, fpB, 0, NodeOverlay{UnderlayAddress: netip.MustParseAddr("198.51.100.13"), ListenPort: 51820, OverlayCIDR: testPrivatePrefix(prefix+"-duplicate-key", 1), PublicKey: publicKey}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate WireGuard public key error = %v, want ErrConflict", err)
	}

	if _, err := backend.PublishNodeOverlay(ctx, nodeB, fpB, 0, NodeOverlay{UnderlayAddress: netip.MustParseAddr("198.51.100.13"), ListenPort: 51820, OverlayCIDR: netip.MustParsePrefix("128.0.0.0/1"), PublicKey: publicKey}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("broad non-private overlay error = %v, want ErrInvalid", err)
	}
	if _, err := backend.PublishNodeOverlay(ctx, nodeB, fpB, 0, NodeOverlay{UnderlayAddress: netip.MustParseAddr("198.51.100.13"), ListenPort: 51820, OverlayCIDR: testPrivatePrefix(prefix+"-zero", 1), PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("zero WireGuard public key error = %v, want ErrInvalid", err)
	}
	if err := network.ValidateOverlayNonOverlap(base, netip.PrefixFrom(base.Addr().Next(), base.Bits()+1).Masked()); !errors.Is(err, network.ErrOverlayOverlap) {
		t.Fatalf("overlap primitive error = %v, want ErrOverlayOverlap", err)
	}
}

func testPrivatePrefix(seed string, index int) netip.Prefix {
	digest := sha256.Sum256([]byte(seed))
	second := int(digest[0]%240) + 10
	third := int(digest[1]%240) + index
	return netip.MustParsePrefix(fmt.Sprintf("10.%d.%d.0/24", second, third%250))
}

func testWireGuardPublicKey(id byte) string {
	key := make([]byte, 32)
	key[0] = id
	return base64.StdEncoding.EncodeToString(key)
}

func TestLegacyWireGuardKeyNormalizationAndDecodedEquality(t *testing.T) {
	key := testWireGuardPublicKey(7)
	legacy := key[:12] + "\n" + key[12:]
	if !sameWireGuardPublicKey(key, legacy) {
		t.Fatal("legacy line-wrapped key was not recognized as the same WireGuard key")
	}
	if got := canonicalWireGuardPublicKey(legacy); got != key {
		t.Fatalf("canonical legacy key=%q, want %q", got, key)
	}
	if err := validateNodeOverlay(NodeOverlay{UnderlayAddress: netip.MustParseAddr("198.51.100.20"), ListenPort: 51820, OverlayCIDR: netip.MustParsePrefix("10.88.0.0/24"), PublicKey: legacy}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("noncanonical key validation error=%v, want ErrInvalid", err)
	}
}

type bondNetworkBackend interface {
	bondOverlayBackend
	RegisterNodeAudited(context.Context, string, NodeRegistration) (NodeRecord, error)
	RecordNodeHeartbeat(context.Context, string, string, NodeHeartbeat) (NodeRecord, error)
	CreateAtomAudited(context.Context, string, domain.Atom) (domain.Atom, error)
	GetAtom(context.Context, string) (domain.Atom, error)
	UpdateSpecAudited(context.Context, string, string, string, int64, int64, domain.AtomSpec) (domain.Atom, error)
	CreateAssignmentSet(context.Context, string, string, int64, []AssignmentPlacement, time.Duration, time.Duration) ([]AssignmentRecord, error)
	AcknowledgeAssignment(context.Context, string, string, string, int64) (AssignmentRecord, error)
	MarkAssignmentStarting(context.Context, string, string, string, int64) (AssignmentRecord, error)
	MarkAssignmentStarted(context.Context, string, string, string, int64) (AssignmentRecord, error)
	PublishAssignmentEndpoint(context.Context, string, string, network.AssignmentIdentity, int64, EndpointRecord) (EndpointRecord, error)
	PublishVerifiedAssignmentEndpoint(context.Context, string, string, network.AssignmentIdentity, int64, int64, time.Time, EndpointRecord, network.Evidence) (EndpointRecord, error)
	ClaimAssignmentEndpoint(context.Context, string, string, network.AssignmentIdentity, int64, int64, time.Time, EndpointRecord, network.Evidence) (EndpointRecord, error)
	WithdrawAssignmentEndpoint(context.Context, string, string, network.AssignmentIdentity) error
	WithdrawAssignmentEndpointVersion(context.Context, string, string, network.AssignmentIdentity, int64) error
	ListBondNetworkView(context.Context, string, string, int64) (BondNetworkView, error)
	ListBondNetworkViewForAssignment(context.Context, string, network.AssignmentIdentity) (BondNetworkView, error)
	RequestAssignmentStop(context.Context, string, string, int64) (AssignmentRecord, error)
	MarkAssignmentStopped(context.Context, string, string, string, int64) (AssignmentRecord, error)
	RevokeNodeAudited(context.Context, string, string) error
}

func TestSQLiteBondEndpointBackendConformance(t *testing.T) {
	store, _ := openTestStore(t)
	runBondEndpointBackendConformance(t, store, "sqlite-endpoint", func(ctx context.Context, atomID string, bonds []domain.Bond) error {
		atom, err := store.GetAtom(ctx, atomID)
		if err != nil {
			return err
		}
		atom.Spec.Network.Bonds = bonds
		data, err := json.Marshal(atom.Spec)
		if err != nil {
			return err
		}
		if _, err := store.db.ExecContext(ctx, `UPDATE atoms SET spec_json=? WHERE id=?`, data, atomID); err != nil {
			return err
		}
		if _, err := store.db.ExecContext(ctx, `DROP TRIGGER revisions_no_update`); err != nil {
			return err
		}
		if _, err := store.db.ExecContext(ctx, `UPDATE revisions SET spec_json=? WHERE atom_id=? AND number=1`, data, atomID); err != nil {
			return err
		}
		_, err = store.db.ExecContext(ctx, `CREATE TRIGGER revisions_no_update BEFORE UPDATE ON revisions BEGIN SELECT RAISE(ABORT, 'revision history is immutable'); END`)
		return err
	}, func(ctx context.Context, endpointAssignment, sourceAssignment AssignmentRecord) error {
		var raw []byte
		if err := store.db.QueryRowContext(ctx, `SELECT endpoint_json FROM bond_assignment_endpoints WHERE assignment_id=?`, endpointAssignment.ID).Scan(&raw); err != nil {
			return err
		}
		var legacy EndpointRecord
		if err := json.Unmarshal(raw, &legacy); err != nil {
			return err
		}
		legacy.State = ""
		raw, err := json.Marshal(legacy)
		if err != nil {
			return err
		}
		if _, err := store.db.ExecContext(ctx, `UPDATE bond_assignment_endpoints SET endpoint_json=? WHERE assignment_id=?`, raw, endpointAssignment.ID); err != nil {
			return err
		}
		view, err := store.ListBondNetworkView(ctx, sourceAssignment.NodeID, sourceAssignment.AtomID, sourceAssignment.Generation)
		if err != nil {
			return err
		}
		found := false
		for _, record := range view.Endpoints {
			if record.Endpoint.Identity.AssignmentID == endpointAssignment.ID {
				found = true
				if record.State != EndpointReady {
					return fmt.Errorf("legacy ready endpoint state = %q, want normalized ready", record.State)
				}
			}
		}
		if !found {
			return errors.New("legacy ready endpoint was not present in the authorized outbound view")
		}
		return nil
	})
}

func TestAssignmentLeaseTimestampComparisonUsesInstants(t *testing.T) {
	wholeSecond := time.Date(2026, 12, 9, 17, 0, 0, 0, time.UTC)
	evaluation := wholeSecond.Add(50 * time.Millisecond)
	whole, err := parseAssignmentLease(timestamp(wholeSecond))
	if err != nil {
		t.Fatal(err)
	}
	fractional, err := parseAssignmentLease(timestamp(wholeSecond.Add(100 * time.Millisecond)))
	if err != nil {
		t.Fatal(err)
	}
	if !whole.Before(evaluation) || !fractional.After(evaluation) {
		t.Fatalf("parsed leases whole=%s fractional=%s around evaluation=%s", whole, fractional, evaluation)
	}
}

func TestBondEvidenceEqualitySurvivesJSONTimeRoundTrip(t *testing.T) {
	evidence := network.Evidence{ProviderVersion: network.SupportedBondProviderVersion, VerifiedAt: time.Now()}
	encoded, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	var decoded network.Evidence
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if !evidence.VerifiedAt.Equal(decoded.VerifiedAt) || !evidenceEqual(&evidence, &decoded) {
		t.Fatalf("evidence equality failed across JSON time round trip: before=%#v after=%#v", evidence.VerifiedAt, decoded.VerifiedAt)
	}
}

func TestBondIngressRuleDeadlinesAreCappedIndependentOfSourceOrder(t *testing.T) {
	now := time.Now().UTC()
	boundary := now.Add(time.Minute)
	rules := []BondIngressRule{{ValidUntil: now.Add(3 * time.Minute)}, {ValidUntil: now.Add(2 * time.Minute)}}
	for _, order := range [][]int{{0, 1}, {1, 0}} {
		ordered := []BondIngressRule{rules[order[0]], rules[order[1]]}
		capBondIngressRules(ordered, boundary)
		for _, rule := range ordered {
			if rule.ValidUntil.After(boundary) {
				t.Fatalf("ingress deadline %s exceeds final view boundary %s", rule.ValidUntil, boundary)
			}
		}
	}
}

func runBondEndpointBackendConformance(t *testing.T, backend bondNetworkBackend, prefix string, seedBonds func(context.Context, string, []domain.Bond) error, normalizeLegacy func(context.Context, AssignmentRecord, AssignmentRecord) error, afterReady ...func(context.Context, bondNetworkBackend, AssignmentRecord, AssignmentRecord) error) {
	t.Helper()
	ctx := context.Background()
	ids := []string{prefix + "-src", prefix + "-dst", prefix + "-hidden"}
	fingerprints := []string{nodeFingerprint(prefix, "src"), nodeFingerprint(prefix, "dst"), nodeFingerprint(prefix, "hidden")}
	for i, nodeID := range ids {
		if _, err := backend.RegisterNodeAudited(ctx, "bond-admin", NodeRegistration{ID: nodeID, CertificateFingerprint: fingerprints[i]}); err != nil {
			t.Fatalf("register node %s: %v", nodeID, err)
		}
		heartbeat := NodeHeartbeat{OS: "linux", Architecture: "amd64", Capacity: NodeCapacity{CPUMilli: 1000, MemoryBytes: 1 << 30, PIDs: 100}, Runtimes: []string{"native"}}
		if _, err := backend.RecordNodeHeartbeat(ctx, nodeID, fingerprints[i], heartbeat); err != nil {
			t.Fatalf("heartbeat %s: %v", nodeID, err)
		}
		allocation := testPrivatePrefix(prefix+"-endpoints", i)
		if _, err := backend.PublishNodeOverlay(ctx, nodeID, fingerprints[i], 0, NodeOverlay{UnderlayAddress: netip.MustParseAddr([]string{"198.51.100.21", "198.51.100.22", "198.51.100.23"}[i]), ListenPort: 51820, OverlayCIDR: allocation, PublicKey: testWireGuardPublicKey(byte(i + 17))}); err != nil {
			t.Fatalf("publish overlay %s: %v", nodeID, err)
		}
	}
	makeAtom := func(name string) domain.Atom {
		atom := assignmentSpec(1, 100, 1024, 1)
		atom.Spec.Namespace, atom.Metadata.Namespace = prefix, prefix
		atom.Spec.Name, atom.Metadata.Name = name, name
		atom.Spec.Resources = domain.ResourceRequest{CPUMilli: 100, MemoryBytes: 1024, PIDs: 1}
		return atom
	}
	sourceSpec := makeAtom("client")
	bonds := []domain.Bond{
		{Source: prefix + "/client", Destination: prefix + "/web", Protocol: "tcp", Ports: []uint16{8080}},
		{Source: prefix + "/client", Destination: prefix + "/stop-probe", Protocol: "tcp", Ports: []uint16{8081}},
	}
	workloads := []domain.Atom{sourceSpec, makeAtom("web"), makeAtom("secret")}
	assignments := make([]AssignmentRecord, len(workloads))
	for i, workload := range workloads {
		created, err := backend.CreateAtomAudited(ctx, "bond-admin", workload)
		if err != nil {
			t.Fatalf("create Atom %s: %v", workload.Spec.Name, err)
		}
		lease := time.Minute
		if i == 1 {
			lease = time.Minute
		}
		createdAssignments, err := backend.CreateAssignmentSet(ctx, "bond-scheduler", created.Metadata.ID, created.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: ids[i]}}, time.Minute, lease)
		if err != nil {
			t.Fatalf("assign Atom %s: %v", workload.Spec.Name, err)
		}
		assignment := createdAssignments[0]
		if _, err := backend.AcknowledgeAssignment(ctx, assignment.ID, ids[i], fingerprints[i], assignment.FencingEpoch); err != nil {
			t.Fatalf("ack assignment %s: %v", assignment.ID, err)
		}
		if _, err := backend.MarkAssignmentStarting(ctx, assignment.ID, ids[i], fingerprints[i], assignment.FencingEpoch); err != nil {
			t.Fatalf("start assignment %s: %v", assignment.ID, err)
		}
		assignment, err = backend.MarkAssignmentStarted(ctx, assignment.ID, ids[i], fingerprints[i], assignment.FencingEpoch)
		if err != nil {
			t.Fatalf("mark assignment %s running: %v", assignment.ID, err)
		}
		assignments[i] = assignment
	}
	if err := seedBonds(ctx, assignments[0].AtomID, bonds); err != nil {
		t.Fatalf("seed persisted source Bond policy: %v", err)
	}
	toIdentity := func(item AssignmentRecord) network.AssignmentIdentity {
		return network.AssignmentIdentity{AtomID: item.AtomID, Generation: item.Generation, Replica: item.Replica, AssignmentID: item.ID, FencingEpoch: item.FencingEpoch}
	}
	makeEndpoint := func(item AssignmentRecord, nodeID, service string, addr string) EndpointRecord {
		identity := toIdentity(item)
		parsed, err := domain.ParseServiceIdentity(service)
		if err != nil {
			t.Fatal(err)
		}
		return EndpointRecord{Ready: true, Endpoint: network.Endpoint{Identity: identity, Service: parsed, NodeID: nodeID, OverlayAddress: netip.MustParseAddr(addr)}}
	}
	webEndpoint := makeEndpoint(assignments[1], ids[1], prefix+"/web", testPrivatePrefix(prefix+"-endpoints", 1).Addr().Next().String())
	if _, err := backend.PublishAssignmentEndpoint(ctx, ids[1], fingerprints[0], toIdentity(assignments[1]), 0, webEndpoint); !errors.Is(err, ErrNodeUnauthorized) {
		t.Fatalf("wrong endpoint certificate error=%v, want ErrNodeUnauthorized", err)
	}
	published, err := backend.PublishAssignmentEndpoint(ctx, ids[1], fingerprints[1], toIdentity(assignments[1]), 0, webEndpoint)
	if err != nil || published.Version != 1 {
		t.Fatalf("publish web endpoint=%#v err=%v", published, err)
	}
	if normalizeLegacy != nil {
		if err := normalizeLegacy(ctx, assignments[1], assignments[0]); err != nil {
			t.Fatalf("normalize imported legacy endpoint: %v", err)
		}
	}
	// A claimed source address is reserved and visible only as an exact
	// destination ingress rule; it is not advertised as a ready destination.
	sourceIdentity := toIdentity(assignments[0])
	sourceEndpoint := makeEndpoint(assignments[0], ids[0], prefix+"/client", testPrivatePrefix(prefix+"-endpoints", 0).Addr().Next().String())
	sourceView, err := backend.ListBondNetworkViewForAssignment(ctx, ids[0], sourceIdentity)
	if err != nil {
		t.Fatalf("get exact source view before claim: %v", err)
	}
	claimProof := network.Evidence{ProviderVersion: network.SupportedBondProviderVersion, Identity: sourceIdentity, NamespaceInode: 99, WorkloadAddress: sourceEndpoint.Endpoint.OverlayAddress, OverlayAddress: sourceEndpoint.Endpoint.OverlayAddress, PolicyDigest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ViewVersion: sourceView.Version, VerifiedAt: time.Now().UTC()}
	claim, err := backend.ClaimAssignmentEndpoint(ctx, ids[0], fingerprints[0], sourceIdentity, 0, sourceView.Version, sourceView.ValidUntil, sourceEndpoint, claimProof)
	if err != nil || claim.State != EndpointClaimed || claim.Ready {
		t.Fatalf("claim=%+v err=%v", claim, err)
	}
	if replay, err := backend.ClaimAssignmentEndpoint(ctx, ids[0], fingerprints[0], sourceIdentity, 0, sourceView.Version, sourceView.ValidUntil, sourceEndpoint, claimProof); err != nil || replay.Version != claim.Version || replay.State != EndpointClaimed {
		t.Fatalf("lost-response claim replay=%+v err=%v", replay, err)
	}
	if _, err := backend.ClaimAssignmentEndpoint(ctx, ids[0], fingerprints[1], sourceIdentity, claim.Version, sourceView.Version, sourceView.ValidUntil, sourceEndpoint, claimProof); !errors.Is(err, ErrNodeUnauthorized) {
		t.Fatalf("wrong claim certificate error=%v", err)
	}
	wrongOwner := sourceIdentity
	wrongOwner.AssignmentID = "assignment-not-owned-by-node"
	if _, err := backend.ListBondNetworkViewForAssignment(ctx, ids[0], wrongOwner); !errors.Is(err, ErrNodeUnauthorized) && !errors.Is(err, ErrNotFound) {
		t.Fatalf("assignment owned by another node error=%v", err)
	}
	staleClaim := sourceIdentity
	staleClaim.FencingEpoch++
	if _, err := backend.ClaimAssignmentEndpoint(ctx, ids[0], fingerprints[0], staleClaim, claim.Version, sourceView.Version, sourceView.ValidUntil, sourceEndpoint, claimProof); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale claim epoch error=%v", err)
	}
	targetView, err := backend.ListBondNetworkViewForAssignment(ctx, ids[1], toIdentity(assignments[1]))
	if err != nil || len(targetView.Endpoints) != 0 || len(targetView.IngressRules) != 1 {
		t.Fatalf("destination scoped ingress view=%+v err=%v", targetView, err)
	}
	ingress := targetView.IngressRules[0]
	if ingress.Source != sourceEndpoint.Endpoint || ingress.Protocol != domain.BondTCP || len(ingress.Ports) != 1 || ingress.Ports[0] != 8080 || !targetView.ValidUntil.Before(sourceView.ValidUntil) && !targetView.ValidUntil.Equal(sourceView.ValidUntil) {
		t.Fatalf("incorrect ingress authorization/deadline: %+v view=%+v", ingress, targetView)
	}
	sourceOutbound, err := backend.ListBondNetworkView(ctx, ids[0], assignments[0].AtomID, assignments[0].Generation)
	if err != nil || len(sourceOutbound.Endpoints) != 1 || sourceOutbound.Endpoints[0].Endpoint.Identity != toIdentity(assignments[1]) {
		t.Fatalf("claim leaked into ready outbound endpoint view: %+v err=%v", sourceOutbound.Endpoints, err)
	}
	if err := backend.WithdrawAssignmentEndpointVersion(ctx, ids[0], fingerprints[0], sourceIdentity, claim.Version); err != nil {
		t.Fatalf("withdraw source claim: %v", err)
	}
	if _, err := backend.ListBondNetworkViewForAssignment(ctx, ids[1], toIdentity(assignments[1])); err != nil {
		t.Fatalf("read destination view before lease revoke: %v", err)
	}
	withdrawnView, err := backend.ListBondNetworkViewForAssignment(ctx, ids[1], toIdentity(assignments[1]))
	if err != nil || len(withdrawnView.IngressRules) != 0 {
		t.Fatalf("withdrawn claim remained in destination ingress view: %+v err=%v", withdrawnView.IngressRules, err)
	}
	if err := backend.WithdrawAssignmentEndpointVersion(ctx, ids[1], fingerprints[1], toIdentity(assignments[1]), 0); !errors.Is(err, ErrConflict) {
		t.Fatalf("delayed unhealthy report with stale endpoint version error=%v, want ErrConflict", err)
	}
	if replay, err := backend.PublishAssignmentEndpoint(ctx, ids[1], fingerprints[1], toIdentity(assignments[1]), 0, webEndpoint); err != nil || replay.Version != published.Version {
		t.Fatalf("lost-response replay=%#v err=%v", replay, err)
	}
	changedEndpoint := webEndpoint
	changedEndpoint.Endpoint.OverlayAddress = changedEndpoint.Endpoint.OverlayAddress.Next()
	if _, err := backend.PublishAssignmentEndpoint(ctx, ids[1], fingerprints[1], toIdentity(assignments[1]), 0, changedEndpoint); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale endpoint version error=%v, want ErrConflict", err)
	}
	if duplicate, err := backend.PublishAssignmentEndpoint(ctx, ids[1], fingerprints[1], toIdentity(assignments[1]), 1, webEndpoint); err != nil || duplicate.Version != 1 {
		t.Fatalf("idempotent endpoint publish=%#v err=%v", duplicate, err)
	}
	rebound := webEndpoint
	rebound.Endpoint.OverlayAddress = rebound.Endpoint.OverlayAddress.Next()
	if _, err := backend.PublishAssignmentEndpoint(ctx, ids[1], fingerprints[1], toIdentity(assignments[1]), 1, rebound); !errors.Is(err, ErrConflict) {
		t.Fatalf("same-epoch address replacement error=%v; want immutable-address conflict", err)
	}
	hiddenEndpoint := makeEndpoint(assignments[2], ids[2], prefix+"/secret", testPrivatePrefix(prefix+"-endpoints", 2).Addr().Next().String())
	hiddenView, err := backend.ListBondNetworkViewForAssignment(ctx, ids[2], toIdentity(assignments[2]))
	if err != nil {
		t.Fatalf("read unrelated source assignment view: %v", err)
	}
	hiddenAtom, err := backend.GetAtom(ctx, assignments[2].AtomID)
	if err != nil {
		t.Fatal(err)
	}
	hiddenInstall := network.InstallRequest{Spec: hiddenAtom.Spec, Identity: toIdentity(assignments[2]), NodeID: ids[2], LocalEndpoint: hiddenEndpoint.Endpoint, ViewVersion: hiddenView.Version, ViewValidUntil: hiddenView.ValidUntil}
	hiddenDigest, err := network.PolicyDigest(hiddenInstall)
	if err != nil {
		t.Fatal(err)
	}
	hiddenEvidence := network.Evidence{ProviderVersion: network.SupportedBondProviderVersion, Identity: toIdentity(assignments[2]), NamespaceInode: 100, WorkloadAddress: netip.MustParseAddr("10.20.0.100"), OverlayAddress: hiddenEndpoint.Endpoint.OverlayAddress, PolicyDigest: hiddenDigest, ViewVersion: hiddenView.Version, VerifiedAt: time.Now().UTC()}
	if _, err := backend.ClaimAssignmentEndpoint(ctx, ids[2], fingerprints[2], toIdentity(assignments[2]), 0, hiddenView.Version, hiddenView.ValidUntil, hiddenEndpoint, hiddenEvidence); err != nil {
		t.Fatalf("claim unrelated endpoint: %v", err)
	}
	webIngressView, err := backend.ListBondNetworkViewForAssignment(ctx, ids[1], toIdentity(assignments[1]))
	if err != nil || len(webIngressView.IngressRules) != 0 {
		t.Fatalf("unbonded claimed source leaked into destination ingress: %+v err=%v", webIngressView.IngressRules, err)
	}
	if outbound, err := backend.ListBondNetworkView(ctx, ids[0], assignments[0].AtomID, assignments[0].Generation); err != nil || len(outbound.Endpoints) != 1 || outbound.Endpoints[0].Endpoint.Identity != toIdentity(assignments[1]) {
		t.Fatalf("unbonded claim leaked into outbound endpoints: %+v err=%v", outbound.Endpoints, err)
	}
	view, err := backend.ListBondNetworkView(ctx, ids[0], assignments[0].AtomID, assignments[0].Generation)
	if err != nil {
		t.Fatalf("list Bond view: %v", err)
	}
	if len(view.Endpoints) != 1 || view.Endpoints[0].Endpoint.Service != (domain.ServiceIdentity{Namespace: prefix, Name: "web"}) {
		t.Fatalf("authorized endpoints = %#v, want only %s/web", view.Endpoints, prefix)
	}
	if len(view.Peers) != 2 || view.Peers[0].NodeID == ids[2] || view.Peers[1].NodeID == ids[2] {
		t.Fatalf("authorized peers = %#v, should exclude unrelated destination node", view.Peers)
	}
	// A view can be current when read and stale by the time the provider
	// publishes. Mutating a peer overlay between those steps must fence the
	// ready write even though the endpoint CAS version still matches.
	changedOverlay := NodeOverlay{NodeID: ids[2], Version: 2, UnderlayAddress: netip.MustParseAddr("198.51.100.23"), ListenPort: 51821, OverlayCIDR: testPrivatePrefix(prefix+"-endpoints", 2), PublicKey: testWireGuardPublicKey(19)}
	if _, err := backend.PublishNodeOverlay(ctx, ids[2], fingerprints[2], 1, changedOverlay); err != nil {
		t.Fatalf("mutate peer overlay after view read: %v", err)
	}
	staleEvidence := network.Evidence{ProviderVersion: network.SupportedBondProviderVersion, Identity: toIdentity(assignments[1]), NamespaceInode: 1, WorkloadAddress: netip.MustParseAddr("10.10.0.2"), OverlayAddress: webEndpoint.Endpoint.OverlayAddress, PolicyDigest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ViewVersion: view.Version, VerifiedAt: time.Now().UTC()}
	if _, err := backend.PublishVerifiedAssignmentEndpoint(ctx, ids[1], fingerprints[1], toIdentity(assignments[1]), published.Version, view.Version, time.Now().UTC().Add(time.Minute), webEndpoint, staleEvidence); !errors.Is(err, ErrConflict) {
		t.Fatalf("conditional endpoint publication after view mutation error=%v, want ErrConflict", err)
	}
	webAtom, err := backend.GetAtom(ctx, assignments[1].AtomID)
	if err != nil {
		t.Fatal(err)
	}
	webAtom.Spec.Artifact += "-rollout"
	webAtom, err = backend.UpdateSpecAudited(ctx, "bond-admin", AuditActionDeploy, webAtom.Metadata.ID, webAtom.Metadata.Generation, webAtom.Metadata.ResourceVersion, webAtom.Spec)
	if err != nil {
		t.Fatalf("update desired web generation: %v", err)
	}
	rolloutView, err := backend.ListBondNetworkView(ctx, ids[0], assignments[0].AtomID, assignments[0].Generation)
	if err != nil || len(rolloutView.Endpoints) != 1 || rolloutView.Endpoints[0].Endpoint.Identity.Generation != assignments[1].Generation {
		t.Fatalf("healthy prior-generation endpoint view=%#v err=%v; want prior generation retained", rolloutView.Endpoints, err)
	}
	if _, err := backend.ListBondNetworkView(ctx, ids[1], assignments[0].AtomID, assignments[0].Generation); !errors.Is(err, ErrNodeUnauthorized) {
		t.Fatalf("other approved node requesting source view error=%v, want ErrNodeUnauthorized", err)
	}
	stale := toIdentity(assignments[1])
	stale.FencingEpoch++
	if err := backend.WithdrawAssignmentEndpoint(ctx, ids[1], fingerprints[1], stale); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale endpoint withdrawal error=%v, want ErrConflict", err)
	}
	if err := backend.WithdrawAssignmentEndpoint(ctx, ids[1], fingerprints[1], toIdentity(assignments[1])); err != nil {
		t.Fatalf("withdraw exact endpoint: %v", err)
	}
	if err := backend.WithdrawAssignmentEndpointVersion(ctx, ids[1], fingerprints[1], toIdentity(assignments[1]), published.Version); err != nil {
		t.Fatalf("retry exact unhealthy report after withdrawal: %v", err)
	}
	if _, err := backend.PublishAssignmentEndpoint(ctx, ids[1], fingerprints[1], toIdentity(assignments[1]), 0, webEndpoint); !errors.Is(err, ErrConflict) {
		t.Fatalf("delayed stale endpoint replay after withdrawal error=%v, want ErrConflict", err)
	}
	createRunning := func(name string) AssignmentRecord {
		atom := makeAtom(name)
		created, err := backend.CreateAtomAudited(ctx, "bond-admin", atom)
		if err != nil {
			t.Fatalf("create competing Atom %s: %v", name, err)
		}
		set, err := backend.CreateAssignmentSet(ctx, "bond-scheduler", created.Metadata.ID, created.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: ids[1]}}, time.Minute, time.Minute)
		if err != nil {
			t.Fatalf("assign competing Atom %s: %v", name, err)
		}
		item := set[0]
		if _, err := backend.AcknowledgeAssignment(ctx, item.ID, ids[1], fingerprints[1], item.FencingEpoch); err != nil {
			t.Fatal(err)
		}
		if _, err := backend.MarkAssignmentStarting(ctx, item.ID, ids[1], fingerprints[1], item.FencingEpoch); err != nil {
			t.Fatal(err)
		}
		item, err = backend.MarkAssignmentStarted(ctx, item.ID, ids[1], fingerprints[1], item.FencingEpoch)
		if err != nil {
			t.Fatal(err)
		}
		return item
	}
	stopProbe := createRunning("stop-probe")
	stopProbeAtom, err := backend.GetAtom(ctx, stopProbe.AtomID)
	if err != nil {
		t.Fatal(err)
	}
	stopProbeEndpoint := makeEndpoint(stopProbe, ids[1], stopProbeAtom.Spec.Namespace+"/"+stopProbeAtom.Spec.Name, testPrivatePrefix(prefix+"-endpoints", 1).Addr().Next().Next().Next().Next().String())
	if _, err := backend.PublishAssignmentEndpoint(ctx, ids[1], fingerprints[1], toIdentity(stopProbe), 0, stopProbeEndpoint); err != nil {
		t.Fatalf("publish isolated stop-probe endpoint: %v", err)
	}
	beforeStopView, err := backend.ListBondNetworkView(ctx, ids[0], assignments[0].AtomID, assignments[0].Generation)
	if err != nil || len(beforeStopView.Endpoints) != 1 || beforeStopView.Endpoints[0].Endpoint.Identity.AssignmentID != stopProbe.ID {
		t.Fatalf("view before isolated stop request=%#v err=%v; want authorized stop-probe endpoint", beforeStopView.Endpoints, err)
	}
	if _, err := backend.RequestAssignmentStop(ctx, "bond-admin", stopProbe.ID, stopProbe.FencingEpoch); err != nil {
		t.Fatalf("request isolated stop-probe stop: %v", err)
	}
	afterStopView, err := backend.ListBondNetworkView(ctx, ids[0], assignments[0].AtomID, assignments[0].Generation)
	if err != nil || afterStopView.Version <= beforeStopView.Version || len(afterStopView.Endpoints) != 0 || !time.Now().UTC().Before(stopProbe.LeaseExpiresAt) {
		t.Fatalf("view after isolated stop request=%#v version=%d err=%v; want endpoint removed with lease still valid and version advanced from %d", afterStopView.Endpoints, afterStopView.Version, err, beforeStopView.Version)
	}
	if _, err := backend.PublishAssignmentEndpoint(ctx, ids[1], fingerprints[1], toIdentity(stopProbe), 1, stopProbeEndpoint); !errors.Is(err, ErrConflict) {
		t.Fatalf("publish after isolated stop request error=%v; want ErrConflict", err)
	}
	reservationProbe := createRunning("reservation-probe")
	probeAtom, err := backend.GetAtom(ctx, reservationProbe.AtomID)
	if err != nil {
		t.Fatal(err)
	}
	probeEndpoint := makeEndpoint(reservationProbe, ids[1], probeAtom.Spec.Namespace+"/"+probeAtom.Spec.Name, webEndpoint.Endpoint.OverlayAddress.String())
	if _, err := backend.PublishAssignmentEndpoint(ctx, ids[1], fingerprints[1], toIdentity(reservationProbe), 0, probeEndpoint); !errors.Is(err, ErrConflict) {
		t.Fatalf("withdrawn endpoint IP remains reserved while assignment is running: %v", err)
	}
	if _, err := backend.RequestAssignmentStop(ctx, "bond-admin", assignments[1].ID, assignments[1].FencingEpoch); err != nil {
		t.Fatalf("request endpoint assignment stop: %v", err)
	}
	view, err = backend.ListBondNetworkView(ctx, ids[0], assignments[0].AtomID, assignments[0].Generation)
	if err != nil || len(view.Endpoints) != 0 {
		t.Fatalf("view after withdrawal=%#v err=%v, want no endpoints", view, err)
	}
	if _, err := backend.MarkAssignmentStopped(ctx, assignments[1].ID, ids[1], fingerprints[1], assignments[1].FencingEpoch); err != nil {
		t.Fatalf("confirm endpoint assignment stopped: %v", err)
	}
	if _, err := backend.PublishAssignmentEndpoint(ctx, ids[1], fingerprints[1], toIdentity(reservationProbe), 0, probeEndpoint); err != nil {
		t.Fatalf("publish endpoint after exact old assignment stop released IP: %v", err)
	}
	raceA, raceB := createRunning("race-a"), createRunning("race-b")
	raceAddress := testPrivatePrefix(prefix+"-endpoints", 1).Addr().Next().Next().Next()
	raceStart := make(chan struct{})
	raceResults := make(chan error, 2)
	for _, item := range []AssignmentRecord{raceA, raceB} {
		item := item
		go func() {
			<-raceStart
			atom, readErr := backend.GetAtom(ctx, item.AtomID)
			if readErr != nil {
				raceResults <- readErr
				return
			}
			candidate := makeEndpoint(item, ids[1], atom.Spec.Namespace+"/"+atom.Spec.Name, raceAddress.String())
			_, err := backend.PublishAssignmentEndpoint(ctx, ids[1], fingerprints[1], toIdentity(item), 0, candidate)
			raceResults <- err
		}()
	}
	close(raceStart)
	var raceSuccess, raceConflict int
	for range 2 {
		err := <-raceResults
		if err == nil {
			raceSuccess++
		} else if errors.Is(err, ErrConflict) {
			raceConflict++
			t.Logf("same-node race rejection: %v", err)
		} else {
			t.Fatalf("concurrent duplicate IP publish error=%v", err)
		}
	}
	if raceSuccess != 1 || raceConflict != 1 {
		t.Fatalf("concurrent same-node IP publishes: success=%d conflict=%d; want 1 each", raceSuccess, raceConflict)
	}
	if _, err := backend.ListBondNetworkView(ctx, ids[0], assignments[0].AtomID, assignments[0].Generation+1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown source generation view error=%v, want ErrNotFound", err)
	}
	plain := makeAtom("plain")
	plainCreated, err := backend.CreateAtomAudited(ctx, "bond-admin", plain)
	if err != nil {
		t.Fatalf("create no-Bond Atom: %v", err)
	}
	plainSet, err := backend.CreateAssignmentSet(ctx, "bond-scheduler", plainCreated.Metadata.ID, plainCreated.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: ids[0]}}, time.Minute, time.Minute)
	if err != nil {
		t.Fatalf("assign no-Bond Atom: %v", err)
	}
	plainAssignment := plainSet[0]
	if _, err := backend.AcknowledgeAssignment(ctx, plainAssignment.ID, ids[0], fingerprints[0], plainAssignment.FencingEpoch); err != nil {
		t.Fatal(err)
	}
	if _, err := backend.MarkAssignmentStarting(ctx, plainAssignment.ID, ids[0], fingerprints[0], plainAssignment.FencingEpoch); err != nil {
		t.Fatal(err)
	}
	if _, err := backend.MarkAssignmentStarted(ctx, plainAssignment.ID, ids[0], fingerprints[0], plainAssignment.FencingEpoch); err != nil {
		t.Fatal(err)
	}
	emptyView, err := backend.ListBondNetworkView(ctx, ids[0], plainCreated.Metadata.ID, plainCreated.Metadata.Generation)
	if err != nil || len(emptyView.Peers) != 0 || len(emptyView.Endpoints) != 0 {
		t.Fatalf("no-Bond view=%#v err=%v; want empty sets", emptyView, err)
	}
	leaseBonds := []domain.Bond{{Source: prefix + "/reservation-probe", Destination: prefix + "/lease-target", Protocol: "tcp", Ports: []uint16{9090}}}
	if err := seedBonds(ctx, reservationProbe.AtomID, leaseBonds); err != nil {
		t.Fatalf("seed view-version source Bond policy: %v", err)
	}
	leaseTarget, err := backend.CreateAtomAudited(ctx, "bond-admin", makeAtom("lease-target"))
	if err != nil {
		t.Fatalf("create lease-boundary destination: %v", err)
	}
	leaseSet, err := backend.CreateAssignmentSet(ctx, "bond-scheduler", leaseTarget.Metadata.ID, leaseTarget.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: ids[1]}}, time.Minute, 5*time.Second)
	if err != nil {
		t.Fatalf("assign lease-boundary destination: %v", err)
	}
	leaseAssignment := leaseSet[0]
	if _, err := backend.AcknowledgeAssignment(ctx, leaseAssignment.ID, ids[1], fingerprints[1], leaseAssignment.FencingEpoch); err != nil {
		t.Fatal(err)
	}
	if _, err := backend.MarkAssignmentStarting(ctx, leaseAssignment.ID, ids[1], fingerprints[1], leaseAssignment.FencingEpoch); err != nil {
		t.Fatal(err)
	}
	leaseAssignment, err = backend.MarkAssignmentStarted(ctx, leaseAssignment.ID, ids[1], fingerprints[1], leaseAssignment.FencingEpoch)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backend.ListBondNetworkViewForAssignment(ctx, ids[1], toIdentity(leaseAssignment)); err != nil {
		t.Fatalf("assignment-scoped view before lease expiry: %v", err)
	}
	leaseEndpoint := makeEndpoint(leaseAssignment, ids[1], prefix+"/lease-target", testPrivatePrefix(prefix+"-endpoints", 1).Addr().Next().Next().Next().Next().Next().String())
	if _, err := backend.PublishAssignmentEndpoint(ctx, ids[1], fingerprints[1], toIdentity(leaseAssignment), 0, leaseEndpoint); err != nil {
		t.Fatalf("publish lease-boundary endpoint: %v", err)
	}
	leaseView, err := backend.ListBondNetworkView(ctx, ids[1], reservationProbe.AtomID, reservationProbe.Generation)
	if err != nil || len(leaseView.Endpoints) != 1 || leaseView.Endpoints[0].Endpoint.Identity.AssignmentID != leaseAssignment.ID || !leaseView.EvaluatedAt.Before(leaseView.ValidUntil) || !leaseView.ValidUntil.Equal(leaseAssignment.LeaseExpiresAt) {
		t.Fatalf("lease-boundary view=%#v err=%v", leaseView, err)
	}
	remainingLease := time.Until(leaseView.ValidUntil)
	if remainingLease < 30*time.Millisecond {
		t.Fatalf("lease-boundary fixture has only %s left", remainingLease)
	}
	proofValidUntil := time.Now().UTC().Add(min(2*time.Second, remainingLease/2))
	proofEvidence := network.Evidence{ProviderVersion: network.SupportedBondProviderVersion, Identity: toIdentity(leaseAssignment), NamespaceInode: 22, WorkloadAddress: netip.MustParseAddr("10.20.0.22"), OverlayAddress: leaseEndpoint.Endpoint.OverlayAddress, PolicyDigest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ViewVersion: leaseView.Version, VerifiedAt: time.Now().UTC()}
	claimed, err := backend.ClaimAssignmentEndpoint(ctx, ids[1], fingerprints[1], toIdentity(leaseAssignment), 1, leaseView.Version, proofValidUntil, leaseEndpoint, proofEvidence)
	if err != nil || claimed.State != EndpointClaimed {
		t.Fatalf("claim lease-boundary endpoint: %+v err=%v", claimed, err)
	}
	promotionView, err := backend.ListBondNetworkViewForAssignment(ctx, ids[1], toIdentity(leaseAssignment))
	if err != nil {
		t.Fatalf("read promotion view: %v", err)
	}
	proofEvidence.ViewVersion = promotionView.Version
	proofEvidence.VerifiedAt = time.Now().UTC()
	verified, err := backend.PublishVerifiedAssignmentEndpoint(ctx, ids[1], fingerprints[1], toIdentity(leaseAssignment), claimed.Version, promotionView.Version, proofValidUntil, leaseEndpoint, proofEvidence)
	if err != nil {
		t.Fatalf("publish verified endpoint with bounded proof: %v", err)
	}
	proofView, err := backend.ListBondNetworkView(ctx, ids[1], reservationProbe.AtomID, reservationProbe.Generation)
	if err != nil || len(proofView.Endpoints) != 1 || !proofView.Endpoints[0].ValidUntil.Equal(proofValidUntil) {
		t.Fatalf("verified endpoint view=%#v err=%v", proofView.Endpoints, err)
	}
	if until := time.Until(proofValidUntil); until > 0 {
		time.Sleep(until + time.Millisecond)
	}
	expiredProofView, err := backend.ListBondNetworkView(ctx, ids[1], reservationProbe.AtomID, reservationProbe.Generation)
	if err != nil || len(expiredProofView.Endpoints) != 0 || !expiredProofView.EvaluatedAt.After(proofValidUntil) || !time.Now().UTC().Before(leaseAssignment.LeaseExpiresAt) {
		t.Fatalf("endpoint with expired proof remained visible: view=%#v err=%v", expiredProofView.Endpoints, err)
	}
	expiredProofProbe := createRunning("expired-proof-probe")
	expiredProbeAtom, err := backend.GetAtom(ctx, expiredProofProbe.AtomID)
	if err != nil {
		t.Fatal(err)
	}
	expiredAddressEndpoint := makeEndpoint(expiredProofProbe, ids[1], expiredProbeAtom.Spec.Namespace+"/"+expiredProbeAtom.Spec.Name, leaseEndpoint.Endpoint.OverlayAddress.String())
	if _, err := backend.PublishAssignmentEndpoint(ctx, ids[1], fingerprints[1], toIdentity(expiredProofProbe), 0, expiredAddressEndpoint); !errors.Is(err, ErrConflict) {
		t.Fatalf("expired ready proof released endpoint address before stop: %v", err)
	}
	if _, err := backend.RequestAssignmentStop(ctx, "bond-admin", leaseAssignment.ID, leaseAssignment.FencingEpoch); err != nil {
		t.Fatalf("request stop after proof expiry: %v", err)
	}
	if _, err := backend.MarkAssignmentStopped(ctx, leaseAssignment.ID, ids[1], fingerprints[1], leaseAssignment.FencingEpoch); err != nil {
		t.Fatalf("confirm stop after proof expiry: %v", err)
	}
	if _, err := backend.PublishAssignmentEndpoint(ctx, ids[1], fingerprints[1], toIdentity(expiredProofProbe), 0, expiredAddressEndpoint); err != nil {
		t.Fatalf("stopped assignment did not release expired endpoint address: %v", err)
	}
	if until := time.Until(leaseView.ValidUntil); until > 0 {
		time.Sleep(until)
	}
	if _, err := backend.PublishAssignmentEndpoint(ctx, ids[1], fingerprints[1], toIdentity(leaseAssignment), verified.Version, leaseEndpoint); !errors.Is(err, ErrConflict) {
		t.Fatalf("publish after lease expiry error=%v, want ErrConflict", err)
	}
	if !time.Now().UTC().After(leaseView.ValidUntil) {
		t.Fatalf("view validity boundary %s has not elapsed", leaseView.ValidUntil)
	}
	if _, err := backend.ListBondNetworkViewForAssignment(ctx, ids[1], toIdentity(leaseAssignment)); !errors.Is(err, ErrNodeUnauthorized) {
		t.Fatalf("assignment-scoped view after lease expiry error=%v", err)
	}
	refreshedLeaseView, err := backend.ListBondNetworkView(ctx, ids[1], reservationProbe.AtomID, reservationProbe.Generation)
	if err != nil || len(refreshedLeaseView.Endpoints) != 0 || refreshedLeaseView.EvaluatedAt.Before(leaseView.ValidUntil) {
		t.Fatalf("refreshed view after explicit validity boundary=%#v err=%v; prior version %d is expired", refreshedLeaseView, err, leaseView.Version)
	}
	beforeRevoke, err := backend.ListBondNetworkView(ctx, ids[1], reservationProbe.AtomID, reservationProbe.Generation)
	if err != nil {
		t.Fatalf("view before target node revocation: %v", err)
	}
	if err := backend.RevokeNodeAudited(ctx, "bond-admin", ids[2]); err != nil {
		t.Fatalf("revoke approved endpoint node: %v", err)
	}
	afterRevoke, err := backend.ListBondNetworkView(ctx, ids[1], reservationProbe.AtomID, reservationProbe.Generation)
	if err != nil || afterRevoke.Version <= beforeRevoke.Version {
		t.Fatalf("view version after node revocation=%d err=%v; want advance from %d", afterRevoke.Version, err, beforeRevoke.Version)
	}
	quorumRecoveryTarget := createRunning("quorum-recovery-target")
	quorumRecoveryBond := []domain.Bond{{Source: prefix + "/client", Destination: prefix + "/quorum-recovery-target", Protocol: "tcp", Ports: []uint16{8181}}}
	if err := seedBonds(ctx, assignments[0].AtomID, quorumRecoveryBond); err != nil {
		t.Fatalf("seed live Bond target for quorum recovery: %v", err)
	}
	quorumRecoveryEndpoint := makeEndpoint(quorumRecoveryTarget, ids[1], prefix+"/quorum-recovery-target", testPrivatePrefix(prefix+"-endpoints", 1).Addr().Next().Next().Next().Next().Next().Next().Next().Next().Next().Next().String())
	if _, err := backend.PublishAssignmentEndpoint(ctx, ids[1], fingerprints[1], toIdentity(quorumRecoveryTarget), 0, quorumRecoveryEndpoint); err != nil {
		t.Fatalf("publish live Bond target for quorum recovery: %v", err)
	}
	for _, hook := range afterReady {
		if hook != nil {
			if err := hook(ctx, backend, assignments[0], quorumRecoveryTarget); err != nil {
				t.Fatalf("after-ready Bond backend hook: %v", err)
			}
		}
	}
	if err := backend.RevokeNodeAudited(ctx, "bond-admin", ids[1]); err != nil {
		t.Fatalf("revoke destination node: %v", err)
	}
	if _, err := backend.ListBondNetworkViewForAssignment(ctx, ids[1], toIdentity(leaseAssignment)); !errors.Is(err, ErrNodeUnauthorized) {
		t.Fatalf("revoked destination assignment view error=%v", err)
	}
}
