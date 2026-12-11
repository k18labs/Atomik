//go:build linux

package linux

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/k18labs/atomik/internal/domain"
	network "github.com/k18labs/atomik/internal/network"
	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
)

func testRequest() network.InstallRequest {
	identity := network.AssignmentIdentity{AtomID: "api", Generation: 1, Replica: 0, AssignmentID: "assign-a", FencingEpoch: 7}
	service := domain.ServiceIdentity{Namespace: "shop", Name: "api"}
	destination := network.Endpoint{Identity: network.AssignmentIdentity{AtomID: "db", Generation: 2, Replica: 0, AssignmentID: "assign-db", FencingEpoch: 4}, Service: domain.ServiceIdentity{Namespace: "shop", Name: "db"}, NodeID: "node-b", OverlayAddress: netip.MustParseAddr("10.50.0.3")}
	local := network.Endpoint{Identity: identity, Service: service, NodeID: "node-a", OverlayAddress: netip.MustParseAddr("10.40.0.2")}
	key := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	peer := network.NodePeer{NodeID: "node-b", UnderlayAddress: netip.MustParseAddr("203.0.113.3"), ListenPort: 51820, OverlayCIDR: netip.MustParsePrefix("10.50.0.0/24"), PublicKey: key}
	return network.InstallRequest{Spec: domain.AtomSpec{Runtime: domain.RuntimeNative, Replicas: 1, Name: "api", Namespace: "shop", Network: domain.NetworkRequirement{Bonds: []domain.Bond{{Source: "shop/api", Destination: "shop/db", Protocol: "tcp", Ports: []uint16{443, 8443}}}}}, Identity: identity, NodeID: "node-a", LocalEndpoint: local, DestinationEndpoints: []network.Endpoint{destination}, Peers: []network.NodePeer{peer}, ViewVersion: 11, ViewValidUntil: time.Now().UTC().Add(2 * time.Minute)}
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
			store := NewMemoryStateStore()
			provider := newTestProvider(t, ops, store)
			if err := provider.UpdatePeers(context.Background(), testRequest().Peers, 1); err != nil {
				t.Fatal(err)
			}
			ops.failAt = phase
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

func TestInstallRollbackFailureRetainsReservationForExactCleanupRetry(t *testing.T) {
	ops := newFakeKernelOps()
	store := NewMemoryStateStore()
	provider := newTestProvider(t, ops, store)
	if err := provider.UpdatePeers(context.Background(), testRequest().Peers, 1); err != nil {
		t.Fatal(err)
	}
	request := reserveTestRequest(t, provider)
	prepared, err := provider.Prepare(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	ops.failAt = "dns"
	ops.failDeleteAt = "firewall"
	if _, err := provider.Install(context.Background(), prepared); err == nil || !strings.Contains(err.Error(), "injected delete failure") {
		t.Fatalf("Install error=%v, want rollback cleanup failure", err)
	}
	if _, err := store.Get(request.Identity); err != nil {
		t.Fatalf("rollback failure released assignment reservation: %v", err)
	}
	ops.failAt, ops.failDeleteAt = "", ""
	if err := provider.CleanupPrepared(context.Background(), request.Identity); err != nil {
		t.Fatalf("retry exact prepared cleanup: %v", err)
	}
	if _, err := store.Get(request.Identity); !errors.Is(err, ErrNotFound) {
		t.Fatalf("reservation remains after successful cleanup retry: %v", err)
	}
}

func TestRemoveDNSAuthorizationPropagatesResolverFileErrors(t *testing.T) {
	previous := removeResolverFile
	removeResolverFile = func(string) error { return os.ErrPermission }
	t.Cleanup(func() { removeResolverFile = previous })
	object := KernelObject{Kind: "dns", Name: "dns-error", Payload: DNSConfig{ResolverPath: filepath.Join(t.TempDir(), "resolver")}}
	if err := removeDNSAuthorization(object); err == nil {
		t.Fatal("DNS authorization cleanup ignored resolver path removal error")
	}
}

func TestCleanupPreparedReleasesAddressOnlyReservation(t *testing.T) {
	store := NewMemoryStateStore()
	provider := newTestProvider(t, newFakeKernelOps(), store)
	identity := testRequest().Identity
	if _, err := provider.ReserveEndpoint(context.Background(), identity); err != nil {
		t.Fatal(err)
	}
	if err := provider.CleanupPrepared(context.Background(), identity); err != nil {
		t.Fatalf("cleanup address-only reservation: %v", err)
	}
	if _, err := store.Get(identity); !errors.Is(err, ErrNotFound) {
		t.Fatalf("address-only reservation remains: %v", err)
	}
}

func TestPreparedLaunchIsUnavailableUntilInstallVerification(t *testing.T) {
	provider := newTestProvider(t, newFakeKernelOps(), NewMemoryStateStore())
	if err := provider.UpdatePeers(context.Background(), testRequest().Peers, 1); err != nil {
		t.Fatal(err)
	}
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

func TestPolicyConversionCarriesExactDestinationScopedIngress(t *testing.T) {
	request := testRequest()
	request.ViewValidUntil = time.Now().UTC().Add(2 * time.Minute)
	sourceID := network.AssignmentIdentity{AtomID: "client", Generation: 3, Replica: 2, AssignmentID: "assign-client", FencingEpoch: 9}
	source := network.Endpoint{Identity: sourceID, Service: domain.ServiceIdentity{Namespace: "shop", Name: "client"}, NodeID: "node-b", OverlayAddress: netip.MustParseAddr("10.50.0.7")}
	request.IngressRules = []network.IngressRule{{Source: source, Protocol: domain.BondUDP, Ports: []uint16{9000, 9001}, ValidUntil: time.Now().UTC().Add(time.Minute)}}
	plan, err := BuildPlan(request)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.IngressRules) != 1 {
		t.Fatalf("ingress plan=%+v", plan.IngressRules)
	}
	rule := plan.IngressRules[0]
	if rule.Source != source || rule.Protocol != domain.BondUDP || len(rule.Ports) != 2 || rule.Ports[0] != 9000 || rule.Ports[1] != 9001 || !rule.ValidUntil.Equal(request.IngressRules[0].ValidUntil) {
		t.Fatalf("lost exact ingress selectors: %+v", rule)
	}
}

func TestFirewallInputRulesConstrainFamilySourceDestinationProtocolAndPort(t *testing.T) {
	request := testRequest()
	request.ViewValidUntil = time.Now().UTC().Add(2 * time.Minute)
	source := network.Endpoint{Identity: network.AssignmentIdentity{AtomID: "client", Generation: 1, Replica: 0, AssignmentID: "client-a", FencingEpoch: 2}, Service: domain.ServiceIdentity{Namespace: "shop", Name: "client"}, NodeID: "node-b", OverlayAddress: netip.MustParseAddr("10.50.0.7")}
	request.IngressRules = []network.IngressRule{{Source: source, Protocol: domain.BondUDP, Ports: []uint16{9000}, ValidUntil: time.Now().UTC().Add(time.Minute)}}
	plan, err := BuildPlan(request)
	if err != nil {
		t.Fatal(err)
	}
	plan.DNSGateway = netip.MustParseAddr("10.40.0.1")
	table := &nftables.Table{Name: "test", Family: nftables.TableFamilyINet}
	chain := &nftables.Chain{Name: "input", Table: table}
	sets, err := firewallPermitSets(table, plan, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	rules := inputFirewallRules(table, chain, plan, sets)
	if len(rules) != 2 {
		t.Fatalf("input rules=%d, want return rule + one exact ingress rule", len(rules))
	}
	stateCmp, ok := rules[0].Exprs[7].(*expr.Cmp)
	if !ok || stateCmp.Op != expr.CmpOpNeq || string(stateCmp.Data) != "\x00\x00\x00\x00" {
		t.Fatalf("return rule does not accept ESTABLISHED OR RELATED: %#v", rules[0].Exprs)
	}
	exprs := rules[1].Exprs
	if len(exprs) != 12 {
		t.Fatalf("ingress expression count=%d: %#v", len(exprs), exprs)
	}
	familyCmp, ok := exprs[4].(*expr.Cmp)
	if !ok || len(familyCmp.Data) != 1 || familyCmp.Data[0] != unix.NFPROTO_IPV4 {
		t.Fatalf("missing explicit IPv4 family guard: %#v", exprs[:2])
	}
	sourcePayload, ok := exprs[5].(*expr.Payload)
	if !ok || sourcePayload.Offset != 12 || sourcePayload.Len != 4 || sourcePayload.DestRegister != uint32(unix.NFT_REG_1) {
		t.Fatalf("wrong IPv4 source selector: %#v", exprs[5])
	}
	destPayload, ok := exprs[6].(*expr.Payload)
	if !ok || destPayload.Offset != 16 || destPayload.Len != 4 || destPayload.DestRegister != uint32(unix.NFT_REG32_01) {
		t.Fatalf("wrong IPv4 destination selector: %#v", exprs[6])
	}
	protocolMeta, ok := exprs[7].(*expr.Meta)
	if !ok || protocolMeta.Key != expr.MetaKeyL4PROTO || protocolMeta.Register != uint32(unix.NFT_REG32_02) {
		t.Fatalf("missing protocol tuple selector: %#v", exprs[7])
	}
	portPayload, ok := exprs[8].(*expr.Payload)
	if !ok || portPayload.Base != expr.PayloadBaseTransportHeader || portPayload.Offset != 2 || portPayload.Len != 2 || portPayload.DestRegister != uint32(unix.NFT_REG32_03) {
		t.Fatalf("missing destination port tuple selector: %#v", exprs[8])
	}
	lookup, ok := exprs[9].(*expr.Lookup)
	if !ok || lookup.SetID != 2 || lookup.SetName != "in" || lookup.SourceRegister != uint32(unix.NFT_REG_1) {
		t.Fatalf("ingress rule does not use the deadline set: %#v", exprs[9])
	}
	if _, ok := exprs[10].(*expr.Counter); !ok {
		t.Fatalf("ingress rule has no post-lookup counter: %#v", exprs[10])
	}
	if _, ok := exprs[11].(*expr.Verdict); !ok {
		t.Fatalf("ingress rule has no accept verdict: %#v", exprs[11])
	}
	if !hasAbsoluteDeadlineGuard(exprs, plan.IngressRules[0].ValidUntil) {
		t.Fatalf("ingress rule lacks absolute deadline guard: %#v", exprs[:4])
	}
	element := sets[1].Elements[0]
	expectedKey := append([]byte(nil), source.OverlayAddress.AsSlice()...)
	expectedKey = append(expectedKey, plan.Source.AsSlice()...)
	expectedKey = append(expectedKey, unix.IPPROTO_UDP, 0, 0, 0, byte(9000>>8), byte(9000&0xff), 0, 0)
	if string(element.Key) != string(expectedKey) || element.Timeout <= 0 || element.Timeout > time.Until(request.IngressRules[0].ValidUntil) {
		t.Fatalf("deadline set element mismatch: %+v", element)
	}
	if !canonicalRuleSet(rules, inputFirewallRules(table, chain, plan, sets)) {
		t.Fatal("canonical readback accepted matching rules as different")
	}
	changed := inputFirewallRules(table, chain, plan, sets)
	lookup = changed[1].Exprs[9].(*expr.Lookup)
	lookup.SetName = "foreign"
	if canonicalRuleSet(changed, inputFirewallRules(table, chain, plan, sets)) {
		t.Fatal("canonical readback accepted a wrong set selector")
	}
}

func TestOutputConntrackReplyUsesIngressAuthorizationDeadline(t *testing.T) {
	request := testRequest()
	request.ViewValidUntil = time.Now().UTC().Add(3 * time.Minute)
	request.Spec.Network.Bonds = nil
	request.DestinationEndpoints = nil
	ingressDeadline := time.Now().UTC().Add(time.Minute)
	source := network.Endpoint{Identity: network.AssignmentIdentity{AtomID: "client", Generation: 1, AssignmentID: "client-a", FencingEpoch: 2}, Service: domain.ServiceIdentity{Namespace: "shop", Name: "client"}, NodeID: "node-b", OverlayAddress: netip.MustParseAddr("10.50.0.7")}
	request.IngressRules = []network.IngressRule{{Source: source, Protocol: domain.BondTCP, Ports: []uint16{443}, ValidUntil: ingressDeadline}}
	plan, err := BuildPlan(request)
	if err != nil {
		t.Fatal(err)
	}
	table := &nftables.Table{Name: "test", Family: nftables.TableFamilyINet}
	chain := &nftables.Chain{Name: "output", Table: table}
	sets := []firewallSet{{Set: &nftables.Set{ID: 1, Name: "out"}}, {Set: &nftables.Set{ID: 2, Name: "in"}}}
	rules := outputFirewallRules(table, chain, plan, sets)
	if len(rules) != 2 || !hasAbsoluteDeadlineGuard(rules[0].Exprs, ingressDeadline) || !hasAbsoluteDeadlineGuard(rules[1].Exprs, plan.ViewValidUntil) {
		t.Fatalf("output rules lack their absolute deadlines: %#v", rules)
	}
}

func TestIngressDeadlineUsesShortestOfViewAndIngressRules(t *testing.T) {
	plan := Plan{ViewValidUntil: time.Now().Add(3 * time.Minute), IngressRules: []network.IngressRule{{ValidUntil: time.Now().Add(2 * time.Minute)}, {ValidUntil: time.Now().Add(time.Minute)}}}
	if got := ingressDeadline(plan); !got.Equal(plan.IngressRules[1].ValidUntil) {
		t.Fatalf("ingress deadline=%s, want earliest rule %s", got, plan.IngressRules[1].ValidUntil)
	}
}

func TestTupleLookupUsesPackedConcatenationRegisters(t *testing.T) {
	set := &nftables.Set{ID: 7, Name: "out"}
	table := &nftables.Table{Name: "test", Family: nftables.TableFamilyINet}
	chain := &nftables.Chain{Name: "output", Table: table}
	deadline := time.Now().UTC().Add(time.Minute)
	rule := tupleLookupRule(table, chain, set, deadline)
	if !hasAbsoluteDeadlineGuard(rule.Exprs, deadline) {
		t.Fatalf("tuple lookup lacks absolute deadline guard: %#v", rule.Exprs[:3])
	}
	if got := rule.Exprs[5].(*expr.Payload).DestRegister; got != uint32(unix.NFT_REG_1) {
		t.Fatalf("source register=%d", got)
	}
	if got := rule.Exprs[6].(*expr.Payload).DestRegister; got != uint32(unix.NFT_REG32_01) {
		t.Fatalf("destination register=%d", got)
	}
	if got := rule.Exprs[7].(*expr.Meta).Register; got != uint32(unix.NFT_REG32_02) {
		t.Fatalf("protocol register=%d", got)
	}
	if got := rule.Exprs[8].(*expr.Payload).DestRegister; got != uint32(unix.NFT_REG32_03) {
		t.Fatalf("port register=%d", got)
	}
}

func hasAbsoluteDeadlineGuard(expressions []expr.Any, deadline time.Time) bool {
	for i := 0; i+2 < len(expressions); i++ {
		meta, ok := expressions[i].(*expr.Meta)
		if !ok || meta.Key != nftMetaTimeNS || meta.Register != uint32(unix.NFT_REG_1) {
			continue
		}
		byteorder, ok := expressions[i+1].(*expr.Byteorder)
		cmp, cmpOK := expressions[i+2].(*expr.Cmp)
		return ok && cmpOK && byteorder.Op == expr.ByteorderHton && byteorder.SourceRegister == uint32(unix.NFT_REG_1) && byteorder.DestRegister == uint32(unix.NFT_REG_1) && byteorder.Len == 8 && byteorder.Size == 8 && cmp.Op == expr.CmpOpLt && len(cmp.Data) == 8 && binary.BigEndian.Uint64(cmp.Data) == uint64(deadline.UnixNano())
	}
	return false
}

func TestFirewallTimeoutTupleUsesNftConcatenationPadding(t *testing.T) {
	request := testRequest()
	request.ViewValidUntil = time.Now().UTC().Add(time.Minute)
	plan, err := BuildPlan(request)
	if err != nil {
		t.Fatal(err)
	}
	plan.DNSGateway = netip.MustParseAddr("10.40.0.1")
	sets, err := firewallPermitSets(&nftables.Table{Name: "test", Family: nftables.TableFamilyINet}, plan, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if len(sets) != 2 || len(sets[0].Elements) == 0 {
		t.Fatalf("firewall sets = %+v", sets)
	}
	key := sets[0].Elements[0].Key
	if len(key) != 16 {
		t.Fatalf("nft concatenation key length = %d, want 16: %x", len(key), key)
	}
	if !bytes.Equal(key[:4], plan.Source.AsSlice()) || !bytes.Equal(key[4:8], plan.Rules[0].Destinations[0].AsSlice()) {
		t.Fatalf("tuple addresses mismatch: %x", key)
	}
	if key[8] != unix.IPPROTO_TCP || !bytes.Equal(key[9:12], []byte{0, 0, 0}) || !bytes.Equal(key[12:14], []byte{1, 187}) || !bytes.Equal(key[14:], []byte{0, 0}) {
		t.Fatalf("tuple protocol/port padding mismatch: %x", key)
	}
}

func TestFirewallTimeoutShortensPolicyBoundaryAndExpiresCleanly(t *testing.T) {
	request := testRequest()
	deadline := time.Now().UTC().Add(firewallExpiryMargin + time.Second)
	request.ViewValidUntil = deadline
	plan, err := BuildPlan(request)
	if err != nil {
		t.Fatal(err)
	}
	plan.DNSGateway = netip.MustParseAddr("10.40.0.1")
	sets, err := firewallPermitSets(&nftables.Table{Name: "test", Family: nftables.TableFamilyINet}, plan, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if len(sets[0].Elements) == 0 || sets[0].Elements[0].Timeout > time.Second {
		t.Fatalf("permit timeout was not conservatively shortened: %+v", sets[0].Elements)
	}
	sets, err = firewallPermitSets(&nftables.Table{Name: "test", Family: nftables.TableFamilyINet}, plan, deadline)
	if err != nil {
		t.Fatal(err)
	}
	if len(sets[0].Elements) != 0 || len(sets[1].Elements) != 0 {
		t.Fatalf("expired view retained firewall permits: outbound=%d inbound=%d", len(sets[0].Elements), len(sets[1].Elements))
	}
}

func TestBuildPlanRejectsIPv6UntilNDPPolicyExists(t *testing.T) {
	request := testRequest()
	request.LocalEndpoint.OverlayAddress = netip.MustParseAddr("fd00::2")
	if _, err := BuildPlan(request); !errors.Is(err, network.ErrInvalid) {
		t.Fatalf("IPv6 workload plan error=%v", err)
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
	if err := provider.UpdatePeers(ctx, first.Peers, 11); err != nil {
		t.Fatal(err)
	}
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
	if err := provider.UpdatePeers(ctx, second.Peers, 11); err != nil {
		t.Fatal(err)
	}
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
	if got := len(wg.Payload.(peerConfig).Peers); got != 1 {
		t.Fatalf("workload removal changed authoritative node peer roster, peer count=%d", got)
	}
}

func TestPeerSnapshotReplacesRotatedAndRemovedNodeKeys(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStateStore()
	provider := newTestProvider(t, newFakeKernelOps(), store)
	first := testRequest().Peers[0]
	if err := provider.UpdatePeers(ctx, []network.NodePeer{first}, 3); err != nil {
		t.Fatal(err)
	}
	rotated := first
	rotated.PublicKey = base64.StdEncoding.EncodeToString([]byte("11234567890123456789012345678901"))
	if err := provider.UpdatePeers(ctx, []network.NodePeer{rotated}, 4); err != nil {
		t.Fatal(err)
	}
	obj, ok := provider.ops.(*fakeKernelOps).objects["wireguardakwg0"]
	if !ok || len(obj.Payload.(peerConfig).Peers) != 1 || obj.Payload.(peerConfig).Peers[0] != rotated {
		t.Fatalf("rotated snapshot not installed: %+v", obj.Payload)
	}
	if err := provider.UpdatePeers(ctx, nil, 5); err != nil {
		t.Fatal(err)
	}
	obj = provider.ops.(*fakeKernelOps).objects["wireguardakwg0"]
	if len(obj.Payload.(peerConfig).Peers) != 0 {
		t.Fatalf("removed peer remains installed: %+v", obj.Payload.(peerConfig).Peers)
	}
	peers, version, err := store.PeerSnapshot(ctx)
	if err != nil || version != 5 || len(peers) != 0 {
		t.Fatalf("persisted peer snapshot=(%+v,%d), err=%v", peers, version, err)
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
	plan.Source = netip.MustParseAddr("127.0.0.1")
	dir, err := os.MkdirTemp("/dev/shm", "atomik-dns-test-")
	if err != nil {
		t.Fatal(err)
	}
	id := r.Identity
	cfg := DNSConfig{Identity: id, Owner: ownerToken(id), Plan: plan, Gateway: netip.MustParseAddr("127.0.0.1"), ResolverPath: filepath.Join(dir, "resolvers", "assignment.conf"), ListenAddress: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 0), InterfaceName: "lo"}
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
		var localAddr net.Addr = &net.UDPAddr{IP: net.ParseIP("127.0.0.1")}
		if transport == "tcp" {
			localAddr = &net.TCPAddr{IP: net.ParseIP("127.0.0.1")}
		}
		client := &dns.Client{Net: transport, Timeout: time.Second, Dialer: &net.Dialer{LocalAddr: localAddr}}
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
		var unauthorizedLocal net.Addr = &net.UDPAddr{IP: net.ParseIP("127.0.0.2")}
		if transport == "tcp" {
			unauthorizedLocal = &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}
		}
		unauthorized := &dns.Client{Net: transport, Timeout: time.Second, Dialer: &net.Dialer{LocalAddr: unauthorizedLocal}}
		reply, _, err = unauthorized.Exchange(query, address.String())
		if err != nil {
			t.Fatalf("%s unauthorized source query: %v", transport, err)
		}
		if reply.Rcode != dns.RcodeRefused || len(reply.Answer) != 0 {
			t.Fatalf("%s unauthorized source response=%+v", transport, reply)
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

func TestDNSResolverReturnsNoRecordsAfterViewExpiry(t *testing.T) {
	resolver := NewDNSResolver()
	resolver.ReplaceUntil(map[string][]netip.Addr{"db.shop.svc.atomik.": {netip.MustParseAddr("10.50.0.3")}}, time.Now().Add(-time.Second))
	request := new(dns.Msg)
	request.SetQuestion("db.shop.svc.atomik.", dns.TypeA)
	writer := &dnsTestResponseWriter{}
	resolver.ServeDNS(writer, request)
	if writer.msg == nil || writer.msg.Rcode != dns.RcodeNameError || len(writer.msg.Answer) != 0 {
		t.Fatalf("expired DNS answer leaked records: %#v", writer.msg)
	}
}

type dnsTestResponseWriter struct{ msg *dns.Msg }

func (w *dnsTestResponseWriter) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53}
}
func (w *dnsTestResponseWriter) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53000}
}
func (w *dnsTestResponseWriter) WriteMsg(msg *dns.Msg) error { w.msg = msg.Copy(); return nil }
func (w *dnsTestResponseWriter) Write([]byte) (int, error) {
	return 0, errors.New("unexpected raw DNS write")
}
func (w *dnsTestResponseWriter) Close() error        { return nil }
func (w *dnsTestResponseWriter) TsigStatus() error   { return nil }
func (w *dnsTestResponseWriter) TsigTimersOnly(bool) {}
func (w *dnsTestResponseWriter) Hijack()             {}

func TestReconcileRequiresMonotonicLiveViewAndRetainsExactAssignment(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStateStore()
	provider := newTestProvider(t, newFakeKernelOps(), store)
	if err := provider.UpdatePeers(ctx, testRequest().Peers, 1); err != nil {
		t.Fatal(err)
	}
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
	withdrawn := next
	withdrawn.ViewVersion++
	withdrawn.ViewValidUntil = time.Now().UTC().Add(time.Minute)
	withdrawn.DestinationEndpoints = nil
	if err := withdrawn.Validate(); err == nil {
		t.Fatal("initial-install validation accepted a missing required destination")
	}
	withdrawnEvidence, err := provider.Reconcile(ctx, withdrawn, current)
	if err != nil {
		t.Fatalf("reconcile missing destination to fail-closed policy: %v", err)
	}
	plan, err := BuildPlanForReconcile(withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	if plan.DefaultAction != ActionDrop || len(plan.CrossNodeRoutes) != 0 || len(plan.SameNodeRoutes) != 0 {
		t.Fatalf("unresolved destination policy is not default-drop: %+v", plan)
	}
	for _, rule := range plan.Rules {
		if len(rule.Destinations) != 0 {
			t.Fatalf("unresolved destination retained a traffic grant: %+v", rule)
		}
	}
	if _, err := provider.Verify(ctx, withdrawn, withdrawnEvidence); err != nil {
		t.Fatalf("verify reconciled fail-closed policy: %v", err)
	}
	current = withdrawnEvidence
	next = withdrawn
	renewed := next
	renewed.ViewValidUntil = time.Now().UTC().Add(2 * time.Minute)
	refreshed, err := provider.Reconcile(ctx, renewed, current)
	if err != nil || refreshed.PolicyDigest != current.PolicyDigest || !refreshed.VerifiedAt.After(current.VerifiedAt) {
		t.Fatalf("same-version deadline refresh failed: evidence=%+v err=%v", refreshed, err)
	}
	current = refreshed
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

func TestProviderRecoversInstalledAssignmentAfterRestartAndWireGuardLoss(t *testing.T) {
	ctx := context.Background()
	stateDir := t.TempDir()
	if err := os.Chmod(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(stateDir, "state.json")
	firstStore, err := NewFileStateStore(statePath)
	if err != nil {
		t.Fatal(err)
	}
	ops := newFakeKernelOps()
	config := Config{NodeID: "node-a", UnderlayAddress: netip.MustParseAddr("203.0.113.2"), ListenPort: 51820, OverlayCIDR: netip.MustParsePrefix("10.40.0.0/24"), StateDir: stateDir}
	first, err := NewLinuxProvider(config, firstStore, ops)
	if err != nil {
		t.Fatal(err)
	}
	request := reserveTestRequest(t, first)
	if err := first.UpdatePeers(ctx, request.Peers, request.ViewVersion); err != nil {
		t.Fatal(err)
	}
	prepared, err := first.Prepare(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := first.Install(ctx, prepared)
	if err != nil {
		t.Fatal(err)
	}

	restartedStore, err := NewFileStateStore(statePath)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := NewLinuxProvider(config, restartedStore, ops)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restarted.Remove(ctx, request.Identity, evidence) })
	recovered, recoveredEvidence, err := restarted.Recover(ctx, request, evidence)
	if err != nil {
		t.Fatalf("recover installed assignment after provider restart: %v", err)
	}
	if !recoveredEvidence.Equal(evidence) {
		t.Fatalf("recovered evidence changed: got=%+v want=%+v", recoveredEvidence, evidence)
	}
	file, err := recovered.Launch.OpenNamespace()
	if err != nil {
		t.Fatalf("open recovered namespace: %v", err)
	}
	_ = file.Close()

	delete(ops.objects, "wireguardakwg0")
	if _, _, err := restarted.Recover(ctx, request, evidence); !errors.Is(err, network.ErrUnavailable) {
		t.Fatalf("recover after WireGuard device loss=%v, want unavailable", err)
	}
	if err := restarted.UpdatePeers(ctx, request.Peers, request.ViewVersion); err != nil {
		t.Fatalf("reconcile durable peer roster after WireGuard loss: %v", err)
	}
	if _, _, err := restarted.Recover(ctx, request, evidence); err != nil {
		t.Fatalf("recover after peer-roster reconciliation: %v", err)
	}
}

func TestCheckHealthRunsInVerifiedWorkloadNamespace(t *testing.T) {
	if reason := integrationPrerequisite(); reason != "" {
		t.Skip(reason)
	}
	stateDir := t.TempDir()
	if err := os.Chmod(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := NewFileStateStore(filepath.Join(stateDir, "network-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	provider, err := NewLinuxProvider(Config{
		NodeID: "node-a", UnderlayAddress: netip.MustParseAddr("192.0.2.10"), ListenPort: 51820,
		OverlayCIDR: netip.MustParsePrefix("10.80.0.0/24"), StateDir: stateDir,
	}, store, NewKernelOps())
	if err != nil {
		t.Fatal(err)
	}
	request := reserveTestRequest(t, provider)
	if err := provider.UpdatePeers(context.Background(), testRequest().Peers, request.ViewVersion); err != nil {
		t.Fatal(err)
	}
	prepared, err := provider.Prepare(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Install(context.Background(), prepared); err != nil {
		t.Fatal(err)
	}
	check := domain.HealthCheck{Kind: "process", Interval: time.Second, Timeout: 100 * time.Millisecond}
	if err := provider.CheckHealth(context.Background(), request.Identity, check, true, nil); err != nil {
		t.Fatalf("process probe: %v", err)
	}
	if err := provider.CheckHealth(context.Background(), request.Identity, check, false, nil); err == nil {
		t.Fatal("non-running workload passed process health probe")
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
