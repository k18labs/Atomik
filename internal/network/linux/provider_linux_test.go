//go:build linux

package linux

import (
	"context"
	"encoding/base64"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	network "github.com/k18labs/atomik/internal/network"
	"github.com/miekg/dns"
)

func testRequest() network.InstallRequest {
	identity := network.AssignmentIdentity{AtomID: "api", Generation: 1, Replica: 0, AssignmentID: "assign-a", FencingEpoch: 7}
	service := domain.ServiceIdentity{Namespace: "shop", Name: "api"}
	destination := network.Endpoint{Identity: network.AssignmentIdentity{AtomID: "db", Generation: 2, Replica: 0, AssignmentID: "assign-db", FencingEpoch: 4}, Service: domain.ServiceIdentity{Namespace: "shop", Name: "db"}, NodeID: "node-b", OverlayAddress: netip.MustParseAddr("10.50.0.3")}
	local := network.Endpoint{Identity: identity, Service: service, NodeID: "node-a", OverlayAddress: netip.MustParseAddr("10.40.0.2")}
	key := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	peer := network.NodePeer{NodeID: "node-b", UnderlayAddress: netip.MustParseAddr("203.0.113.3"), ListenPort: 51820, OverlayCIDR: netip.MustParsePrefix("10.50.0.0/24"), PublicKey: key}
	return network.InstallRequest{Spec: domain.AtomSpec{Runtime: domain.RuntimeNative, Replicas: 1, Name: "api", Namespace: "shop", Network: domain.NetworkRequirement{Bonds: []domain.Bond{{Source: "shop/api", Destination: "shop/db", Protocol: "tcp", Ports: []uint16{443, 8443}}}}}, Identity: identity, NodeID: "node-a", LocalEndpoint: local, DestinationEndpoints: []network.Endpoint{destination}, Peers: []network.NodePeer{peer}, ViewVersion: 11}
}

func reserveTestRequest(t *testing.T, p *Provider) network.InstallRequest {
	t.Helper()
	r := testRequest()
	address, err := p.ReserveEndpoint(context.Background(), r.Identity)
	if err != nil {
		t.Fatal(err)
	}
	r.LocalEndpoint.OverlayAddress = address
	return r
}

func TestInstallRollsBackOnlyOwnedObjectsOnFailure(t *testing.T) {
	for _, phase := range []string{"wireguard", "namespace", "firewall", "dns", "verify"} {
		t.Run(phase, func(t *testing.T) {
			ops := newFakeKernelOps()
			ops.failAt = phase
			store := NewMemoryStateStore()
			provider := newTestProvider(t, ops, store)
			request := reserveTestRequest(t, provider)
			prepared, err := provider.Prepare(context.Background(), request)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := provider.Install(context.Background(), prepared); err == nil {
				t.Fatal("Install succeeded despite injected failure")
			}
			for _, object := range ops.removed {
				if object.Identity.FencingEpoch != 7 {
					t.Fatalf("rollback removed foreign epoch: %+v", object)
				}
			}
			_, getErr := store.Get(request.Identity)
			if !errors.Is(getErr, ErrNotFound) {
				t.Fatal("failed install retained reservation")
			}
		})
	}
}

func TestPreparedLaunchIsUnavailableUntilInstallVerification(t *testing.T) {
	provider := newTestProvider(t, newFakeKernelOps(), NewMemoryStateStore())
	request := reserveTestRequest(t, provider)
	prepared, err := provider.Prepare(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prepared.Launch.OpenNamespace(); err == nil {
		t.Fatal("namespace opened before policy verification")
	}
	evidence, err := provider.Install(context.Background(), prepared)
	if err != nil {
		t.Fatal(err)
	}
	reservation, err := provider.store.Get(request.Identity)
	if err != nil {
		t.Fatal(err)
	}
	if reservation.Address != request.LocalEndpoint.OverlayAddress || evidence.OverlayAddress != request.LocalEndpoint.OverlayAddress || evidence.WorkloadAddress != request.LocalEndpoint.OverlayAddress {
		t.Fatalf("reserved/veth/evidence address mismatch: reservation=%s evidence=%+v", reservation.Address, evidence)
	}
	file, err := prepared.Launch.OpenNamespace()
	if err != nil {
		t.Fatal(err)
	}
	_ = file.Close()
	resolver, err := prepared.Launch.OpenResolverConfig()
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	raw, err := os.ReadFile(resolver.Name())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(raw), "nameserver 127.0.0.1\n") {
		t.Fatalf("unexpected namespace resolver config %q", raw)
	}
}

func TestPolicyConversionUsesExactEndpointsAndDefaultDeny(t *testing.T) {
	request := testRequest()
	plan, err := BuildPlan(request)
	if err != nil {
		t.Fatal(err)
	}
	if plan.DefaultAction != ActionDrop {
		t.Fatalf("default action = %v", plan.DefaultAction)
	}
	if len(plan.Rules) != 1 || plan.Rules[0].Protocol != "tcp" || len(plan.Rules[0].Ports) != 2 {
		t.Fatalf("unexpected rules: %+v", plan.Rules)
	}
	if len(plan.Rules[0].Destinations) != 1 || plan.Rules[0].Destinations[0] != netip.MustParseAddr("10.50.0.3") {
		t.Fatalf("unexpected destination set: %+v", plan.Rules[0].Destinations)
	}
	request.Spec.Network.Bonds[0].Protocol = "udp"
	plan, err = BuildPlan(request)
	if err != nil || plan.Rules[0].Protocol != "udp" {
		t.Fatalf("UDP conversion = %+v, %v", plan, err)
	}
}

func TestPolicyConversionNormalizesProtocolBeforeEndpointMapping(t *testing.T) {
	request := testRequest()
	request.Spec.Network.Bonds[0].Protocol = "TCP"
	plan, err := BuildPlan(request)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Rules) != 1 || len(plan.Rules[0].Destinations) != 1 || plan.Rules[0].Protocol != "tcp" {
		t.Fatalf("normalized protocol lost its destination: %+v", plan.Rules)
	}
}

func TestRoutePlanSeparatesSameNodeAndCrossNodeDestinations(t *testing.T) {
	request := testRequest()
	cross, err := BuildPlan(request)
	if err != nil {
		t.Fatal(err)
	}
	if len(cross.CrossNodeRoutes) != 1 || len(cross.SameNodeRoutes) != 0 {
		t.Fatalf("cross-node route plan=%+v", cross)
	}
	request.DestinationEndpoints[0].NodeID = request.NodeID
	same, err := BuildPlan(request)
	if err != nil {
		t.Fatal(err)
	}
	if len(same.SameNodeRoutes) != 1 || len(same.CrossNodeRoutes) != 0 {
		t.Fatalf("same-node route plan=%+v", same)
	}
}

func TestOpaqueNamesAreDeterministicAndDoNotContainManifestText(t *testing.T) {
	id := testRequest().Identity
	a, b := OpaqueName("v", id), OpaqueName("v", id)
	if a != b || len(a) > 15 || a == id.AssignmentID || a == "api" {
		t.Fatalf("unsafe/non-deterministic name %q %q", a, b)
	}
}

func TestSharedPeerRemainsUntilLastAssignmentReferenceIsRemoved(t *testing.T) {
	ctx := context.Background()
	ops := newFakeKernelOps()
	store := NewMemoryStateStore()
	provider := newTestProvider(t, ops, store)
	first := reserveTestRequest(t, provider)
	prepared1, err := provider.Prepare(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	evidence1, err := provider.Install(ctx, prepared1)
	if err != nil {
		t.Fatal(err)
	}
	second := testRequest()
	second.Identity = network.AssignmentIdentity{AtomID: "worker", Generation: 1, Replica: 0, AssignmentID: "assign-b", FencingEpoch: 9}
	second.LocalEndpoint.Identity = second.Identity
	second.LocalEndpoint.Service = second.Spec.ServiceIdentity()
	second.LocalEndpoint.NodeID = "node-a"
	addr, err := provider.ReserveEndpoint(ctx, second.Identity)
	if err != nil {
		t.Fatal(err)
	}
	second.LocalEndpoint.OverlayAddress = addr
	prepared2, err := provider.Prepare(ctx, second)
	if err != nil {
		t.Fatal(err)
	}
	evidence2, err := provider.Install(ctx, prepared2)
	if err != nil {
		t.Fatal(err)
	}
	if err := provider.Remove(ctx, first.Identity, evidence1); err != nil {
		t.Fatal(err)
	}
	wg, ok := ops.objects["wireguardakwg0"]
	if !ok {
		t.Fatal("shared WireGuard device disappeared")
	}
	peers := wg.Payload.(peerConfig).Peers
	if len(peers) != 1 || peers[0].NodeID != "node-b" {
		t.Fatalf("remaining peer refs = %+v", peers)
	}
	for _, removed := range ops.removed {
		if removed.Kind == "wireguard" {
			t.Fatal("assignment cleanup removed node-scoped WireGuard device")
		}
	}
	if err := provider.Remove(ctx, second.Identity, evidence2); err != nil {
		t.Fatal(err)
	}
	wg = ops.objects["wireguardakwg0"]
	if got := len(wg.Payload.(peerConfig).Peers); got != 0 {
		t.Fatalf("last reference removed, peer count=%d", got)
	}
}

func TestReserveEndpointIsDeterministicAndCollisionSafe(t *testing.T) {
	store := NewMemoryStateStore()
	dir, err := os.MkdirTemp("/dev/shm", "atomik-overlay-test-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	provider, err := NewLinuxProvider(Config{NodeID: "node-a", UnderlayAddress: netip.MustParseAddr("203.0.113.2"), ListenPort: 51820, OverlayCIDR: netip.MustParsePrefix("10.40.0.0/30"), StateDir: dir}, store, newFakeKernelOps())
	if err != nil {
		t.Fatal(err)
	}
	first := network.AssignmentIdentity{AtomID: "a", Generation: 1, AssignmentID: "assignment-a", FencingEpoch: 1}
	second := network.AssignmentIdentity{AtomID: "b", Generation: 1, AssignmentID: "assignment-b", FencingEpoch: 1}
	a, err := provider.ReserveEndpoint(context.Background(), first)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := provider.ReserveEndpoint(context.Background(), first); err != nil || again != a {
		t.Fatalf("repeated address=%s err=%v", again, err)
	}
	b, err := provider.ReserveEndpoint(context.Background(), second)
	if err != nil {
		t.Fatal(err)
	}
	if a == b || !netip.MustParsePrefix("10.40.0.0/30").Contains(a) || !netip.MustParsePrefix("10.40.0.0/30").Contains(b) {
		t.Fatalf("addresses are not unique in overlay: %s %s", a, b)
	}
}

func TestDNSListenerAnswersOnlyAuthorizedNamesAndWritesResolverConfig(t *testing.T) {
	r := testRequest()
	plan, err := BuildPlan(r)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("/dev/shm", "atomik-dns-test-")
	if err != nil {
		t.Fatal(err)
	}
	id := r.Identity
	cfg := DNSConfig{Identity: id, Owner: ownerToken(id), Plan: plan, Gateway: netip.MustParseAddr("127.0.0.1"), ResolverPath: filepath.Join(dir, "resolvers", "assignment.conf"), ListenAddress: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 0)}
	object := KernelObject{Kind: "dns", Name: OpaqueName("dns", id), Identity: id, Owner: cfg.Owner, Payload: cfg}
	if err := installDNSAuthorization(object); err != nil {
		t.Fatal(err)
	}
	defer removeDNSAuthorization(object)
	address, ok := DNSAddressForAssignment(id)
	if !ok {
		t.Fatal("DNS listener not registered")
	}
	for _, transport := range []string{"udp", "tcp"} {
		client := &dns.Client{Net: transport, Timeout: time.Second}
		query := new(dns.Msg)
		query.SetQuestion("db.shop.svc.atomik.", dns.TypeA)
		reply, _, err := client.Exchange(query, address.String())
		if err != nil {
			t.Fatalf("%s authorized DNS query: %v", transport, err)
		}
		if len(reply.Answer) != 1 {
			t.Fatalf("%s authorized answers=%v", transport, reply.Answer)
		}
		query.SetQuestion("secret.other.svc.atomik.", dns.TypeA)
		reply, _, err = client.Exchange(query, address.String())
		if err != nil {
			t.Fatal(err)
		}
		if reply.Rcode != dns.RcodeNameError || len(reply.Answer) != 0 {
			t.Fatalf("unauthorized DNS response=%+v", reply)
		}
	}
	contents, err := os.ReadFile(cfg.ResolverPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "nameserver 127.0.0.1\noptions timeout:1 attempts:1\n" {
		t.Fatalf("resolver config=%q", contents)
	}
}

func TestReconcileRequiresMonotonicLiveViewAndRetainsExactAssignment(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStateStore()
	provider := newTestProvider(t, newFakeKernelOps(), store)
	request := reserveTestRequest(t, provider)
	prepared, err := provider.Prepare(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	previous, err := provider.Install(ctx, prepared)
	if err != nil {
		t.Fatal(err)
	}
	next := request
	next.ViewVersion++
	next.ViewValidUntil = time.Now().UTC().Add(time.Minute)
	next.Spec.Network.Bonds = append([]domain.Bond(nil), request.Spec.Network.Bonds...)
	next.Spec.Network.Bonds[0].Ports = []uint16{444, 8443}
	current, err := provider.Reconcile(ctx, next, previous)
	if err != nil {
		t.Fatal(err)
	}
	if current.Identity != previous.Identity || current.NamespaceInode != previous.NamespaceInode || current.OverlayAddress != previous.OverlayAddress || current.ViewVersion != next.ViewVersion {
		t.Fatalf("reconcile changed assignment identity/address: previous=%+v current=%+v", previous, current)
	}
	if _, err := provider.Verify(ctx, next, current); err != nil {
		t.Fatalf("verify reconciled policy: %v", err)
	}
	stale := next
	stale.ViewVersion--
	if _, err := provider.Reconcile(ctx, stale, current); err == nil {
		t.Fatal("stale view was accepted")
	}
	expired := next
	expired.ViewVersion++
	expired.ViewValidUntil = time.Now().UTC().Add(-time.Second)
	if _, err := provider.Reconcile(ctx, expired, current); err == nil {
		t.Fatal("expired view was accepted")
	}
}

func TestFileStateStorePersistsAddressClaimAcrossInstances(t *testing.T) {
	dir, err := os.MkdirTemp("/dev/shm", "atomik-journal-test-")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "network-state.json")
	first, err := NewFileStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	id := network.AssignmentIdentity{AtomID: "api", Generation: 1, Replica: 0, AssignmentID: "journal-a", FencingEpoch: 1}
	address := netip.MustParseAddr("10.40.0.22")
	if err := first.ReserveAddress(context.Background(), id, address, netip.MustParseAddr("169.254.10.11")); err != nil {
		t.Fatal(err)
	}
	second, err := NewFileStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := second.Address(id)
	if err != nil || got != address {
		t.Fatalf("recovered address=%s err=%v", got, err)
	}
	other := id
	other.AssignmentID = "journal-b"
	if err := second.ReserveAddress(context.Background(), other, address, netip.MustParseAddr("169.254.10.12")); !errors.Is(err, ErrAddressInUse) {
		t.Fatalf("duplicate address claim error=%v", err)
	}
}
