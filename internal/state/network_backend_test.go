package state

import (
	"context"
	"crypto/sha256"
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
	publicKey := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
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
	second := NodeOverlay{UnderlayAddress: netip.MustParseAddr("198.51.100.11"), ListenPort: 51820, OverlayCIDR: secondPrefix, PublicKey: publicKey}
	third := NodeOverlay{UnderlayAddress: netip.MustParseAddr("198.51.100.12"), ListenPort: 51820, OverlayCIDR: netip.PrefixFrom(secondPrefix.Addr().Next(), secondPrefix.Bits()+1).Masked(), PublicKey: publicKey}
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

	if _, err := backend.PublishNodeOverlay(ctx, nodeB, fpB, 0, NodeOverlay{UnderlayAddress: netip.MustParseAddr("198.51.100.13"), ListenPort: 51820, OverlayCIDR: netip.MustParsePrefix("128.0.0.0/1"), PublicKey: publicKey}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("broad non-private overlay error = %v, want ErrInvalid", err)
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

type bondNetworkBackend interface {
	bondOverlayBackend
	RegisterNodeAudited(context.Context, string, NodeRegistration) (NodeRecord, error)
	RecordNodeHeartbeat(context.Context, string, string, NodeHeartbeat) (NodeRecord, error)
	CreateAtomAudited(context.Context, string, domain.Atom) (domain.Atom, error)
	CreateAssignmentSet(context.Context, string, string, int64, []AssignmentPlacement, time.Duration, time.Duration) ([]AssignmentRecord, error)
	AcknowledgeAssignment(context.Context, string, string, string, int64) (AssignmentRecord, error)
	MarkAssignmentStarting(context.Context, string, string, string, int64) (AssignmentRecord, error)
	MarkAssignmentStarted(context.Context, string, string, string, int64) (AssignmentRecord, error)
	PublishAssignmentEndpoint(context.Context, string, string, network.AssignmentIdentity, int64, EndpointRecord) (EndpointRecord, error)
	WithdrawAssignmentEndpoint(context.Context, string, string, network.AssignmentIdentity) error
	ListBondNetworkView(context.Context, string, string, int64) (BondNetworkView, error)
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
		_, err = store.db.ExecContext(ctx, `UPDATE atoms SET spec_json=? WHERE id=?`, data, atomID)
		return err
	})
}

func runBondEndpointBackendConformance(t *testing.T, backend bondNetworkBackend, prefix string, seedBonds func(context.Context, string, []domain.Bond) error) {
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
		if _, err := backend.PublishNodeOverlay(ctx, nodeID, fingerprints[i], 0, NodeOverlay{UnderlayAddress: netip.MustParseAddr([]string{"198.51.100.21", "198.51.100.22", "198.51.100.23"}[i]), ListenPort: 51820, OverlayCIDR: allocation, PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}); err != nil {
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
	bonds := []domain.Bond{{Source: prefix + "/client", Destination: prefix + "/web", Protocol: "tcp", Ports: []uint16{8080}}}
	workloads := []domain.Atom{sourceSpec, makeAtom("web"), makeAtom("secret")}
	assignments := make([]AssignmentRecord, len(workloads))
	for i, workload := range workloads {
		created, err := backend.CreateAtomAudited(ctx, "bond-admin", workload)
		if err != nil {
			t.Fatalf("create Atom %s: %v", workload.Spec.Name, err)
		}
		createdAssignments, err := backend.CreateAssignmentSet(ctx, "bond-scheduler", created.Metadata.ID, created.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: ids[i]}}, time.Minute, time.Minute)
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
	if _, err := backend.PublishAssignmentEndpoint(ctx, ids[1], fingerprints[1], toIdentity(assignments[1]), 0, webEndpoint); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale endpoint version error=%v, want ErrConflict", err)
	}
	if duplicate, err := backend.PublishAssignmentEndpoint(ctx, ids[1], fingerprints[1], toIdentity(assignments[1]), 1, webEndpoint); err != nil || duplicate.Version != 1 {
		t.Fatalf("idempotent endpoint publish=%#v err=%v", duplicate, err)
	}
	hiddenEndpoint := makeEndpoint(assignments[2], ids[2], prefix+"/secret", testPrivatePrefix(prefix+"-endpoints", 2).Addr().Next().String())
	if _, err := backend.PublishAssignmentEndpoint(ctx, ids[2], fingerprints[2], toIdentity(assignments[2]), 0, hiddenEndpoint); err != nil {
		t.Fatalf("publish unrelated endpoint: %v", err)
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
	stale := toIdentity(assignments[1])
	stale.FencingEpoch++
	if err := backend.WithdrawAssignmentEndpoint(ctx, ids[1], fingerprints[1], stale); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale endpoint withdrawal error=%v, want ErrConflict", err)
	}
	if err := backend.WithdrawAssignmentEndpoint(ctx, ids[1], fingerprints[1], toIdentity(assignments[1])); err != nil {
		t.Fatalf("withdraw exact endpoint: %v", err)
	}
	view, err = backend.ListBondNetworkView(ctx, ids[0], assignments[0].AtomID, assignments[0].Generation)
	if err != nil || len(view.Endpoints) != 0 {
		t.Fatalf("view after withdrawal=%#v err=%v, want no endpoints", view, err)
	}
	if _, err := backend.ListBondNetworkView(ctx, ids[0], assignments[0].AtomID, assignments[0].Generation+1); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale source generation view error=%v, want ErrConflict", err)
	}
}
