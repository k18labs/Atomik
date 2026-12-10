//go:build linux

package linux

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/k18labs/atomik/internal/domain"
	network "github.com/k18labs/atomik/internal/network"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

type Action uint8

const (
	ActionDrop Action = iota
	ActionAllow
)

type Rule struct {
	Service      domain.ServiceIdentity
	Protocol     string
	Ports        []uint16
	Destinations []netip.Addr
}
type Plan struct {
	Identity               network.AssignmentIdentity
	Source                 netip.Addr
	DefaultAction          Action
	Rules                  []Rule
	IngressRules           []network.IngressRule
	DNS                    []string
	Peers                  []network.NodePeer
	ViewVersion            int64
	ViewValidUntil         time.Time
	DNSGateway             netip.Addr
	RequiresForwarding     bool
	RequiresIPv6Forwarding bool
	SameNodeRoutes         []netip.Addr
	CrossNodeRoutes        []netip.Addr
}

// BuildPlan converts only validated typed request data into kernel inputs.
func BuildPlan(request network.InstallRequest) (Plan, error) {
	if err := request.Validate(); err != nil {
		return Plan{}, err
	}
	return buildPlan(request)
}

// BuildPlanForReconcile can represent an unresolved destination set. Its
// result contains no grants for absent endpoints and retains the default drop
// action. Callers must use it only to replace an already installed policy.
func BuildPlanForReconcile(request network.InstallRequest) (Plan, error) {
	if err := request.ValidateForReconcile(); err != nil {
		return Plan{}, err
	}
	return buildPlan(request)
}

func buildPlan(request network.InstallRequest) (Plan, error) {
	if request.LocalEndpoint.OverlayAddress.Is6() {
		return Plan{}, fmt.Errorf("%w: IPv6 workload overlays are unsupported until neighbor discovery policy is implemented", network.ErrInvalid)
	}
	for _, endpoint := range request.DestinationEndpoints {
		if endpoint.OverlayAddress.Is6() {
			return Plan{}, fmt.Errorf("%w: IPv6 workload overlays are unsupported until neighbor discovery policy is implemented", network.ErrInvalid)
		}
	}
	for _, ingress := range request.IngressRules {
		if ingress.Source.OverlayAddress.Is6() {
			return Plan{}, fmt.Errorf("%w: IPv6 workload overlays are unsupported until neighbor discovery policy is implemented", network.ErrInvalid)
		}
	}
	for _, peer := range request.Peers {
		if peer.OverlayCIDR.Addr().Is6() {
			return Plan{}, fmt.Errorf("%w: IPv6 peer overlays are unsupported until neighbor discovery policy is implemented", network.ErrInvalid)
		}
	}
	plan := Plan{Identity: request.Identity, Source: request.LocalEndpoint.OverlayAddress, DefaultAction: ActionDrop, ViewVersion: request.ViewVersion, ViewValidUntil: request.ViewValidUntil, Peers: slices.Clone(request.Peers), IngressRules: slices.Clone(request.IngressRules)}
	for i := range plan.IngressRules {
		plan.IngressRules[i].Ports = slices.Compact(slices.Sorted(slices.Values(plan.IngressRules[i].Ports)))
	}
	slices.SortFunc(plan.IngressRules, func(a, b network.IngressRule) int {
		return slices.Compare([]string{a.Source.NodeID, a.Source.Identity.AssignmentID, string(a.Protocol), a.Source.OverlayAddress.String()}, []string{b.Source.NodeID, b.Source.Identity.AssignmentID, string(b.Protocol), b.Source.OverlayAddress.String()})
	})
	plan.RequiresForwarding = len(request.DestinationEndpoints) > 0 || len(request.IngressRules) > 0
	for _, endpoint := range request.DestinationEndpoints {
		if endpoint.NodeID == request.NodeID {
			plan.SameNodeRoutes = append(plan.SameNodeRoutes, endpoint.OverlayAddress)
		} else {
			plan.CrossNodeRoutes = append(plan.CrossNodeRoutes, endpoint.OverlayAddress)
		}
		if endpoint.OverlayAddress.Is6() {
			plan.RequiresIPv6Forwarding = true
		}
	}
	byRule := map[string]*Rule{}
	for _, bond := range request.Spec.Network.Bonds {
		service, protocol, err := bond.ValidateFor(request.Spec.ServiceIdentity())
		if err != nil {
			return Plan{}, fmt.Errorf("invalid Bond rule: %w", err)
		}
		key := service.String() + "/" + string(protocol)
		rule := byRule[key]
		if rule == nil {
			rule = &Rule{Service: service, Protocol: string(protocol), Destinations: []netip.Addr{}}
			byRule[key] = rule
		}
		rule.Ports = append(rule.Ports, bond.Ports...)
		plan.DNS = append(plan.DNS, service.Name+"."+service.Namespace+".svc.atomik")
	}
	for _, endpoint := range request.DestinationEndpoints {
		for _, bond := range request.Spec.Network.Bonds {
			service, _, _ := bond.ValidateFor(request.Spec.ServiceIdentity())
			if endpoint.Service == service {
				_, protocol, _ := bond.ValidateFor(request.Spec.ServiceIdentity())
				key := service.String() + "/" + string(protocol)
				byRule[key].Destinations = append(byRule[key].Destinations, endpoint.OverlayAddress)
			}
		}
	}
	for _, rule := range byRule {
		rule.Ports = slices.Compact(slices.Sorted(slices.Values(rule.Ports)))
		slices.SortFunc(rule.Destinations, func(a, b netip.Addr) int { return a.Compare(b) })
		rule.Destinations = slices.Compact(rule.Destinations)
		plan.Rules = append(plan.Rules, *rule)
	}
	slices.SortFunc(plan.Rules, func(a, b Rule) int {
		if a.Protocol < b.Protocol {
			return -1
		}
		if a.Protocol > b.Protocol {
			return 1
		}
		return 0
	})
	slices.Sort(plan.DNS)
	plan.DNS = slices.Compact(plan.DNS)
	return plan, nil
}

func installationObjects(config Config, reservation Reservation, plan Plan) []KernelObject {
	id := reservation.Identity
	owner := ownerToken(id)
	plan.DNSGateway = reservation.Gateway
	return []KernelObject{
		{Kind: "namespace", Name: reservation.Name, Identity: id, Owner: owner, Payload: reservation.Address},
		{Kind: "veth", Name: OpaqueName("v", id), Identity: id, Owner: owner, Payload: reservation},
		{Kind: "route", Name: OpaqueName("rt", id), Identity: id, Owner: owner, Payload: plan},
		{Kind: "firewall", Name: OpaqueName("fw", id), Identity: id, Owner: owner, Payload: plan},
		{Kind: "dns", Name: OpaqueName("dns", id), Identity: id, Owner: owner, Payload: DNSConfig{Identity: id, Owner: owner, Plan: plan, Gateway: reservation.Gateway.WithZone(OpaqueName("p", id)), ResolverPath: filepath.Join(config.StateDir, "resolvers", OpaqueName("dns", id)+".conf"), ListenAddress: netip.AddrPortFrom(reservation.Gateway.WithZone(OpaqueName("v", id)), 53), InterfaceName: OpaqueName("v", id), NetworkNamespacePath: config.NetworkNamespacePath}},
		{Kind: "wireguard", Name: "akwg0", Identity: id, Owner: owner, Payload: peerConfig{Underlay: config.UnderlayAddress, Port: config.ListenPort, Overlay: config.OverlayCIDR, PrivateKeyPath: config.NodePrivateKeyPath, Peers: plan.Peers}},
	}
}

type peerConfig struct {
	Underlay             netip.Addr
	Port                 uint16
	Overlay              netip.Prefix
	PrivateKeyPath       string
	NetworkNamespacePath string
	Peers                []network.NodePeer
}

type DNSConfig struct {
	Identity             network.AssignmentIdentity
	Owner                string
	Plan                 Plan
	Gateway              netip.Addr
	ResolverPath         string
	ListenAddress        netip.AddrPort
	InterfaceName        string
	NetworkNamespacePath string
}

func installWorkloadFirewall(object KernelObject) error {
	plan, ok := object.Payload.(Plan)
	if !ok {
		return fmt.Errorf("invalid firewall policy")
	}
	ns, err := netns.GetFromPath("/var/run/netns/" + OpaqueName("ns", object.Identity))
	if err != nil {
		return err
	}
	defer ns.Close()
	conn, err := nftables.New(nftables.WithNetNSFd(int(ns)))
	if err != nil {
		return err
	}
	table := &nftables.Table{Name: "ak_" + OpaqueName("fw", object.Identity), Family: nftables.TableFamilyINet}
	if old, err := conn.ListTableOfFamily(table.Name, table.Family); err == nil && old != nil {
		conn.DelTable(old)
	}
	conn.AddTable(table)
	started := time.Now().UTC()
	sets, err := firewallPermitSets(table, plan, started)
	if err != nil {
		return err
	}
	for _, set := range sets {
		if err := conn.AddSet(set.Set, nil); err != nil {
			return fmt.Errorf("create deadline-bound firewall set: %w", err)
		}
		if len(set.Elements) > 0 {
			if err := conn.SetAddElements(set.Set, set.Elements); err != nil {
				return fmt.Errorf("populate deadline-bound firewall set: %w", err)
			}
		}
	}
	policy := nftables.ChainPolicyDrop
	chain := conn.AddChain(&nftables.Chain{Name: "output", Table: table, Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityFilter, Type: nftables.ChainTypeFilter, Policy: &policy})
	input := conn.AddChain(&nftables.Chain{Name: "input", Table: table, Hooknum: nftables.ChainHookInput, Priority: nftables.ChainPriorityFilter, Type: nftables.ChainTypeFilter, Policy: &policy})
	for _, rule := range outputFirewallRules(table, chain, plan, sets) {
		conn.AddRule(rule)
	}
	for _, rule := range inputFirewallRules(table, input, plan, sets) {
		conn.AddRule(rule)
	}
	if !plan.ViewValidUntil.IsZero() && time.Until(plan.ViewValidUntil) <= firewallExpiryMargin {
		return fmt.Errorf("firewall policy view has insufficient remaining lifetime")
	}
	if err := conn.Flush(); err != nil {
		return err
	}
	if !plan.ViewValidUntil.IsZero() && !time.Now().Before(plan.ViewValidUntil) {
		// Permit elements were installed with bounded relative timeouts and
		// the table's base chains remain default-drop after those permits expire.
		return fmt.Errorf("firewall policy expired during installation")
	}
	return nil
}

type timedTuple struct {
	key     []byte
	expires time.Time
}

// Leave margin for time spent constructing and submitting the nftables batch.
// This makes kernel expiry earlier than the signed control-plane boundary.
const firewallExpiryMargin = 2 * time.Second

type firewallSet struct {
	Set      *nftables.Set
	Elements []nftables.SetElement
	Tuples   []timedTuple
}

func firewallPermitSets(table *nftables.Table, plan Plan, now time.Time) ([]firewallSet, error) {
	var outbound, inbound []timedTuple
	add := func(dst *[]timedTuple, src, dest netip.Addr, proto byte, port uint16, deadline time.Time) error {
		deadline = deadline.Add(-firewallExpiryMargin)
		if !deadline.After(now) {
			return nil
		}
		if !src.Is4() || !dest.Is4() {
			return fmt.Errorf("IPv6 workload firewall selectors are unsupported")
		}
		key := append([]byte(nil), src.AsSlice()...)
		key = append(key, dest.AsSlice()...)
		key = append(key, proto)
		// nftables concatenation fields are padded to 32-bit register
		// boundaries. The kernel lookup expression places each field in its
		// own register, so the element key needs matching padding too.
		key = append(key, 0, 0, 0)
		var p [2]byte
		binary.BigEndian.PutUint16(p[:], port)
		key = append(key, p[:]...)
		key = append(key, 0, 0)
		*dst = append(*dst, timedTuple{key: key, expires: deadline})
		return nil
	}
	for _, rule := range plan.Rules {
		for _, dest := range rule.Destinations {
			for _, port := range rule.Ports {
				if err := add(&outbound, plan.Source, dest, protocolNumber(rule.Protocol), port, plan.ViewValidUntil); err != nil {
					return nil, err
				}
			}
		}
	}
	for _, proto := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
		if err := add(&outbound, plan.Source, plan.DNSGateway, proto, 53, plan.ViewValidUntil); err != nil {
			return nil, err
		}
	}
	for _, rule := range plan.IngressRules {
		deadline := rule.ValidUntil
		if plan.ViewValidUntil.Before(deadline) {
			deadline = plan.ViewValidUntil
		}
		for _, port := range rule.Ports {
			if err := add(&inbound, rule.Source.OverlayAddress, plan.Source, protocolNumber(string(rule.Protocol)), port, deadline); err != nil {
				return nil, err
			}
		}
	}
	return []firewallSet{makeFirewallSet(table, "out", 1, outbound, now), makeFirewallSet(table, "in", 2, inbound, now)}, nil
}

func makeFirewallSet(table *nftables.Table, name string, id uint32, tuples []timedTuple, now time.Time) firewallSet {
	keyType := nftables.MustConcatSetType(nftables.TypeIPAddr, nftables.TypeIPAddr, nftables.TypeInetProto, nftables.TypeInetService)
	set := &nftables.Set{Table: table, ID: id, Name: name, KeyType: keyType, Concatenation: true, HasTimeout: true, Timeout: time.Millisecond}
	result := firewallSet{Set: set, Tuples: tuples}
	for _, tuple := range tuples {
		remaining := tuple.expires.Sub(now)
		if remaining <= 0 {
			continue
		}
		if remaining > set.Timeout {
			set.Timeout = remaining
		}
		result.Elements = append(result.Elements, nftables.SetElement{Key: tuple.key, Timeout: remaining})
	}
	return result
}

func outputFirewallRules(table *nftables.Table, chain *nftables.Chain, plan Plan, sets []firewallSet) []*nftables.Rule {
	if len(sets) != 2 {
		return nil
	}
	return []*nftables.Rule{conntrackReturnRule(table, chain, sets[1].Set, ingressDeadline(plan)), tupleLookupRule(table, chain, sets[0].Set, plan.ViewValidUntil)}
}
func inputFirewallRules(table *nftables.Table, chain *nftables.Chain, plan Plan, sets []firewallSet) []*nftables.Rule {
	if len(sets) != 2 {
		return nil
	}
	deadline := ingressDeadline(plan)
	return []*nftables.Rule{conntrackReturnRule(table, chain, sets[0].Set, deadline), tupleLookupRule(table, chain, sets[1].Set, deadline)}
}

func ingressDeadline(plan Plan) time.Time {
	deadline := plan.ViewValidUntil
	for _, ingress := range plan.IngressRules {
		if ingress.ValidUntil.Before(deadline) {
			deadline = ingress.ValidUntil
		}
	}
	return deadline
}

func tupleLookupRule(table *nftables.Table, chain *nftables.Chain, set *nftables.Set, deadline time.Time) *nftables.Rule {
	regs := []uint32{unix.NFT_REG_1, unix.NFT_REG32_01, unix.NFT_REG32_02, unix.NFT_REG32_03}
	exprs := append(absoluteDeadlineExpr(deadline), &expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}}, &expr.Payload{DestRegister: regs[0], Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4}, &expr.Payload{DestRegister: regs[1], Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4}, &expr.Meta{Key: expr.MetaKeyL4PROTO, Register: regs[2]}, &expr.Payload{DestRegister: regs[3], Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2}, &expr.Lookup{SourceRegister: regs[0], SetID: set.ID, SetName: set.Name}, &expr.Counter{}, &expr.Verdict{Kind: expr.VerdictAccept})
	return &nftables.Rule{Table: table, Chain: chain, Exprs: exprs}
}

func conntrackReturnRule(table *nftables.Table, chain *nftables.Chain, set *nftables.Set, deadline time.Time) *nftables.Rule {
	regs := []uint32{unix.NFT_REG_1, unix.NFT_REG32_01, unix.NFT_REG32_02, unix.NFT_REG32_03}
	exprs := append(absoluteDeadlineExpr(deadline), &expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}}, &expr.Ct{Register: 1, Key: expr.CtKeySTATE}, &expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: []byte{6, 0, 0, 0}, Xor: []byte{0, 0, 0, 0}}, &expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{0, 0, 0, 0}}, &expr.Ct{Register: regs[0], Key: expr.CtKeySRC, Direction: 0}, &expr.Ct{Register: regs[1], Key: expr.CtKeyDST, Direction: 0}, &expr.Ct{Register: regs[2], Key: expr.CtKeyPROTOCOL}, &expr.Ct{Register: regs[3], Key: expr.CtKeyPROTODST, Direction: 0}, &expr.Lookup{SourceRegister: regs[0], SetID: set.ID, SetName: set.Name}, &expr.Counter{}, &expr.Verdict{Kind: expr.VerdictAccept})
	return &nftables.Rule{Table: table, Chain: chain, Exprs: exprs}
}

func absoluteDeadlineExpr(deadline time.Time) []expr.Any {
	if deadline.IsZero() {
		return nil
	}
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], uint64(deadline.UnixNano()))
	return []expr.Any{&expr.Meta{Key: nftMetaTimeNS, Register: uint32(unix.NFT_REG_1)}, &expr.Byteorder{SourceRegister: uint32(unix.NFT_REG_1), DestRegister: uint32(unix.NFT_REG_1), Op: expr.ByteorderHton, Len: 8, Size: 8}, &expr.Cmp{Op: expr.CmpOpLt, Register: uint32(unix.NFT_REG_1), Data: encoded[:]}}
}

const nftMetaTimeNS expr.MetaKey = 30 // NFT_META_TIME_NS in Linux nf_tables UAPI.

func protocolNumber(protocol string) byte {
	if protocol == "udp" {
		return unix.IPPROTO_UDP
	}
	return unix.IPPROTO_TCP
}

func inspectWorkloadFirewall(object KernelObject) (bool, error) {
	ns, err := netns.GetFromPath("/var/run/netns/" + OpaqueName("ns", object.Identity))
	if err != nil {
		return false, err
	}
	defer ns.Close()
	conn, err := nftables.New(nftables.WithNetNSFd(int(ns)))
	if err != nil {
		return false, err
	}
	table, err := conn.ListTableOfFamily("ak_"+OpaqueName("fw", object.Identity), nftables.TableFamilyINet)
	if err != nil || table == nil {
		return false, err
	}
	if table.Name != "ak_"+OpaqueName("fw", object.Identity) || table.Family != nftables.TableFamilyINet {
		return false, nil
	}
	out, err := conn.ListChain(table, "output")
	if err != nil || out == nil {
		return false, err
	}
	in, err := conn.ListChain(table, "input")
	if err != nil || in == nil {
		return false, err
	}
	if !canonicalBaseChain(out, "output", nftables.ChainHookOutput, table) || !canonicalBaseChain(in, "input", nftables.ChainHookInput, table) || out.Policy == nil || *out.Policy != nftables.ChainPolicyDrop || in.Policy == nil || *in.Policy != nftables.ChainPolicyDrop {
		return false, nil
	}
	chains, err := conn.ListChainsOfTableFamily(table.Family)
	if err != nil {
		return false, err
	}
	scoped := 0
	for _, item := range chains {
		if item.Table != nil && item.Table.Name == table.Name {
			scoped++
		}
	}
	if scoped != 2 {
		return false, nil
	}
	outRules, err := conn.GetRules(table, out)
	if err != nil {
		return false, err
	}
	inRules, err := conn.GetRules(table, in)
	if err != nil {
		return false, err
	}
	plan, ok := object.Payload.(Plan)
	if !ok {
		return false, fmt.Errorf("invalid firewall read-back policy")
	}
	sets, err := firewallPermitSets(table, plan, time.Now().UTC())
	if err != nil {
		return false, err
	}
	wantOut := outputFirewallRules(table, out, plan, sets)
	wantIn := inputFirewallRules(table, in, plan, sets)
	if !canonicalRuleSet(outRules, wantOut) || !canonicalRuleSet(inRules, wantIn) {
		return false, fmt.Errorf("firewall rule readback mismatch: output actual=%#v expected=%#v input actual=%#v expected=%#v", firewallRuleExprs(outRules), firewallRuleExprs(wantOut), firewallRuleExprs(inRules), firewallRuleExprs(wantIn))
	}
	if err := canonicalFirewallSetReadback(conn, table, sets, time.Now().UTC()); err != nil {
		return false, fmt.Errorf("firewall timed set readback mismatch: %w", err)
	}
	return true, nil
}

func firewallRuleExprs(rules []*nftables.Rule) [][]string {
	result := make([][]string, 0, len(rules))
	for _, rule := range rules {
		if rule == nil {
			result = append(result, nil)
			continue
		}
		expressions := make([]string, 0, len(rule.Exprs))
		for _, expression := range rule.Exprs {
			value := reflect.ValueOf(expression)
			var printable any = expression
			if value.IsValid() && value.Kind() == reflect.Pointer {
				printable = value.Elem().Interface()
			}
			expressions = append(expressions, fmt.Sprintf("%#v", printable))
		}
		result = append(result, expressions)
	}
	return result
}

func canonicalFirewallSetReadback(conn *nftables.Conn, table *nftables.Table, want []firewallSet, now time.Time) error {
	actual, err := conn.GetSets(table)
	if err != nil {
		return err
	}
	if len(actual) != len(want) {
		return fmt.Errorf("set count actual=%d expected=%d", len(actual), len(want))
	}
	byName := map[string]*nftables.Set{}
	for _, s := range actual {
		if s != nil {
			byName[s.Name] = s
		}
	}
	tolerance := 100 * time.Millisecond
	for _, expected := range want {
		got, ok := byName[expected.Set.Name]
		if !ok || got.Table == nil || got.Table.Name != table.Name || got.Table.Family != table.Family || got.KeyType != expected.Set.KeyType || !got.Concatenation || !got.HasTimeout || got.Timeout <= 0 {
			return fmt.Errorf("set %q metadata actual=%#v expected=%#v", expected.Set.Name, got, expected.Set)
		}
		values, err := conn.GetSetElements(got)
		if err != nil {
			return fmt.Errorf("read set %q elements: %w", got.Name, err)
		}
		actualByKey := map[string]nftables.SetElement{}
		for _, v := range values {
			if _, dup := actualByKey[string(v.Key)]; dup {
				return fmt.Errorf("set %q contains duplicate key %x", got.Name, v.Key)
			}
			actualByKey[string(v.Key)] = v
		}
		wantActive := map[string]timedTuple{}
		for _, tuple := range expected.Tuples {
			if tuple.expires.After(now) {
				wantActive[string(tuple.key)] = tuple
			}
		}
		if len(actualByKey) != len(wantActive) {
			return fmt.Errorf("set %q element count actual=%d expected=%d", got.Name, len(actualByKey), len(wantActive))
		}
		for key, tuple := range wantActive {
			gotElement, ok := actualByKey[key]
			if !ok || gotElement.Expires <= 0 || gotElement.Expires > got.Timeout {
				return fmt.Errorf("set %q key %x element actual=%#v present=%t", got.Name, []byte(key), gotElement, ok)
			}
			remaining := time.Until(tuple.expires)
			if remaining < 0 {
				remaining = 0
			}
			delta := gotElement.Expires - remaining
			if delta < 0 {
				delta = -delta
			}
			if delta > tolerance {
				return fmt.Errorf("set %q key %x expiry delta=%s actual=%#v expected remaining=%s", got.Name, []byte(key), delta, gotElement, remaining)
			}
		}
	}
	return nil
}

func canonicalBaseChain(actual *nftables.Chain, name string, hook *nftables.ChainHook, table *nftables.Table) bool {
	return actual != nil && actual.Name == name && actual.Table != nil && actual.Table.Name == table.Name && actual.Table.Family == table.Family && actual.Type == nftables.ChainTypeFilter && actual.Hooknum != nil && hook != nil && *actual.Hooknum == *hook && actual.Priority != nil && *actual.Priority == *nftables.ChainPriorityFilter && actual.Device == ""
}

func canonicalRuleSet(actual, want []*nftables.Rule) bool {
	if len(actual) != len(want) {
		return false
	}
	for i := range actual {
		if actual[i] == nil || !canonicalExprSet(actual[i].Exprs, want[i].Exprs) {
			return false
		}
	}
	return true
}

func canonicalExprSet(actual, want []expr.Any) bool {
	actual = canonicalizeKernelExpressions(actual)
	want = canonicalizeKernelExpressions(want)
	if len(actual) != len(want) {
		return false
	}
	for i := range actual {
		if got, ok := actual[i].(*expr.Counter); ok {
			if _, expectedOK := want[i].(*expr.Counter); !expectedOK {
				return false
			}
			_ = got // Packet and byte counts change while the installed policy is active.
			continue
		}
		if got, ok := actual[i].(*expr.Lookup); ok {
			expected, expectedOK := want[i].(*expr.Lookup)
			if !expectedOK || got.SourceRegister != expected.SourceRegister || got.DestRegister != expected.DestRegister || got.IsDestRegSet != expected.IsDestRegSet || got.SetName != expected.SetName || got.Invert != expected.Invert {
				return false
			}
			continue // SetID is a batch-local reference and is absent from kernel dumps.
		}
		if !reflect.DeepEqual(actual[i], want[i]) {
			return false
		}
	}
	return true
}

func canonicalizeKernelExpressions(expressions []expr.Any) []expr.Any {
	canonical := make([]expr.Any, 0, len(expressions))
	for i, expression := range expressions {
		byteorder, ok := expression.(*expr.Byteorder)
		if ok && byteorder.SourceRegister == uint32(unix.NFT_REG_1) && byteorder.DestRegister == uint32(unix.NFT_REG_1) && byteorder.Op == expr.ByteorderHton && byteorder.Len == 8 && byteorder.Size == 8 && i > 0 {
			meta, precedingMeta := expressions[i-1].(*expr.Meta)
			if precedingMeta && meta.Key == nftMetaTimeNS {
				// Linux removes the native-endian no-op conversion when dumping this rule.
				continue
			}
		}
		canonical = append(canonical, expression)
	}
	return canonical
}
func removeWorkloadFirewall(object KernelObject) error {
	ns, err := netns.GetFromPath("/var/run/netns/" + OpaqueName("ns", object.Identity))
	if err != nil {
		return nil
	}
	defer ns.Close()
	conn, err := nftables.New(nftables.WithNetNSFd(int(ns)))
	if err != nil {
		return err
	}
	table := &nftables.Table{Name: "ak_" + OpaqueName("fw", object.Identity), Family: nftables.TableFamilyINet}
	conn.DelTable(table)
	return conn.Flush()
}

func endpointIPNet(address netip.Addr) *net.IPNet {
	if address.Is4() {
		a := address.As4()
		return &net.IPNet{IP: net.IP(a[:]), Mask: net.CIDRMask(32, 32)}
	}
	a := address.As16()
	return &net.IPNet{IP: net.IP(a[:]), Mask: net.CIDRMask(128, 128)}
}
