//go:build linux

package linux

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"slices"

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
	DNS                    []string
	Peers                  []network.NodePeer
	ViewVersion            int64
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
	plan := Plan{Identity: request.Identity, Source: request.LocalEndpoint.OverlayAddress, DefaultAction: ActionDrop, ViewVersion: request.ViewVersion, Peers: slices.Clone(request.Peers)}
	plan.RequiresForwarding = len(request.DestinationEndpoints) > 0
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
		{Kind: "dns", Name: OpaqueName("dns", id), Identity: id, Owner: owner, Payload: DNSConfig{Identity: id, Owner: owner, Plan: plan, Gateway: reservation.Gateway.WithZone(OpaqueName("p", id)), ResolverPath: filepath.Join(config.StateDir, "resolvers", OpaqueName("dns", id)+".conf"), ListenAddress: netip.AddrPortFrom(reservation.Gateway.WithZone(OpaqueName("v", id)), 53)}},
		{Kind: "wireguard", Name: "akwg0", Identity: id, Owner: owner, Payload: peerConfig{Underlay: config.UnderlayAddress, Port: config.ListenPort, Overlay: config.OverlayCIDR, PrivateKeyPath: config.NodePrivateKeyPath, Peers: plan.Peers}},
	}
}

type peerConfig struct {
	Underlay       netip.Addr
	Port           uint16
	Overlay        netip.Prefix
	PrivateKeyPath string
	Peers          []network.NodePeer
}

type DNSConfig struct {
	Identity      network.AssignmentIdentity
	Owner         string
	Plan          Plan
	Gateway       netip.Addr
	ResolverPath  string
	ListenAddress netip.AddrPort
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
	defer conn.CloseLasting()
	table := &nftables.Table{Name: "ak_" + OpaqueName("fw", object.Identity), Family: nftables.TableFamilyINet}
	if old, err := conn.ListTableOfFamily(table.Name, table.Family); err == nil && old != nil {
		conn.DelTable(old)
	}
	conn.AddTable(table)
	policy := nftables.ChainPolicyDrop
	chain := conn.AddChain(&nftables.Chain{Name: "output", Table: table, Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityFilter, Type: nftables.ChainTypeFilter, Policy: &policy})
	input := conn.AddChain(&nftables.Chain{Name: "input", Table: table, Hooknum: nftables.ChainHookInput, Priority: nftables.ChainPriorityFilter, Type: nftables.ChainTypeFilter, Policy: &policy})
	conn.AddRule(&nftables.Rule{Table: table, Chain: input, Exprs: []expr.Any{&expr.Ct{Register: 1, Key: expr.CtKeySTATE}, &expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: []byte{6, 0, 0, 0}, Xor: []byte{0, 0, 0, 0}}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{6, 0, 0, 0}}, &expr.Verdict{Kind: expr.VerdictAccept}}})
	for _, rule := range plan.Rules {
		proto := byte(unix.IPPROTO_TCP)
		if rule.Protocol == "udp" {
			proto = unix.IPPROTO_UDP
		}
		for _, destination := range rule.Destinations {
			for _, port := range rule.Ports {
				expressions := []expr.Any{&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}}}
				if destination.Is4() {
					addr := destination.As4()
					expressions = append(expressions, &expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: addr[:]})
				} else {
					addr := destination.As16()
					expressions = append(expressions, &expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 24, Len: 16}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: addr[:]})
				}
				portBytes := make([]byte, 2)
				binary.BigEndian.PutUint16(portBytes, port)
				expressions = append(expressions, &expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: portBytes}, &expr.Verdict{Kind: expr.VerdictAccept})
				conn.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: expressions})
			}
		}
	}
	for _, proto := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
		addPermit(conn, table, chain, plan.DNSGateway, proto, []uint16{53})
	}
	return conn.Flush()
}

func addPermit(conn *nftables.Conn, table *nftables.Table, chain *nftables.Chain, destination netip.Addr, proto byte, ports []uint16) {
	for _, port := range ports {
		expressions := []expr.Any{&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}}}
		if destination.Is4() {
			addr := destination.As4()
			expressions = append(expressions, &expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: addr[:]})
		} else {
			addr := destination.As16()
			expressions = append(expressions, &expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 24, Len: 16}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: addr[:]})
		}
		portBytes := make([]byte, 2)
		binary.BigEndian.PutUint16(portBytes, port)
		expressions = append(expressions, &expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: portBytes}, &expr.Verdict{Kind: expr.VerdictAccept})
		conn.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: expressions})
	}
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
	defer conn.CloseLasting()
	table, err := conn.ListTableOfFamily("ak_"+OpaqueName("fw", object.Identity), nftables.TableFamilyINet)
	if err != nil || table == nil {
		return false, err
	}
	out, err := conn.ListChain(table, "output")
	if err != nil || out == nil {
		return false, err
	}
	in, err := conn.ListChain(table, "input")
	if err != nil || in == nil {
		return false, err
	}
	if out.Policy == nil || *out.Policy != nftables.ChainPolicyDrop || in.Policy == nil || *in.Policy != nftables.ChainPolicyDrop {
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
	want := 2
	for _, rule := range plan.Rules {
		want += len(rule.Destinations) * len(rule.Ports)
	}
	return len(outRules) == want && len(inRules) == 1, nil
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
	defer conn.CloseLasting()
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
