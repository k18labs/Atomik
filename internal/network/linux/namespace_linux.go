//go:build linux

package linux

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	network "github.com/k18labs/atomik/internal/network"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type kernelOps struct{}

type namespaceKernelOps struct {
	path  string
	inner KernelOps
}

func (k *namespaceKernelOps) Apply(ctx context.Context, object KernelObject) error {
	return withNetworkNamespace(k.path, func() error { return k.inner.Apply(ctx, object) })
}

func (k *namespaceKernelOps) Inspect(ctx context.Context, object KernelObject) (KernelObject, bool, error) {
	var actual KernelObject
	var exists bool
	err := withNetworkNamespace(k.path, func() error {
		var err error
		actual, exists, err = k.inner.Inspect(ctx, object)
		return err
	})
	return actual, exists, err
}

func (k *namespaceKernelOps) Delete(ctx context.Context, object KernelObject) error {
	return withNetworkNamespace(k.path, func() error { return k.inner.Delete(ctx, object) })
}

func (k *namespaceKernelOps) OpenNamespace(ctx context.Context, identity network.AssignmentIdentity) (*os.File, error) {
	return k.inner.OpenNamespace(ctx, identity)
}

func withNetworkNamespace(path string, operation func() error) error {
	if path == "" {
		return operation()
	}
	type result struct{ err error }
	done := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		original, err := netns.Get()
		if err != nil {
			runtime.UnlockOSThread()
			done <- result{err: err}
			return
		}
		target, targetErr := netns.GetFromPath(path)
		if targetErr == nil {
			targetErr = netns.Set(target)
			_ = target.Close()
		}
		var operationErr error
		if targetErr == nil {
			operationErr = operation()
		}
		restoreErr := netns.Set(original)
		_ = original.Close()
		if restoreErr != nil {
			// Exiting this locked goroutine discards its OS thread, avoiding a
			// return to the scheduler with the wrong network namespace.
			done <- result{err: errors.Join(targetErr, operationErr, fmt.Errorf("restore network namespace: %w", restoreErr))}
			return
		}
		runtime.UnlockOSThread()
		done <- result{err: errors.Join(targetErr, operationErr)}
	}()
	return (<-done).err
}

func NewKernelOps() KernelOps { return &kernelOps{} }

func (k *kernelOps) Apply(ctx context.Context, o KernelObject) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	switch o.Kind {
	case "wireguard":
		return k.applyWireGuard(o)
	case "namespace":
		return k.applyNamespace(o)
	case "veth":
		return k.applyVeth(o)
	case "route":
		return ensureForwarding(o)
	case "firewall":
		return installWorkloadFirewall(o)
	case "dns":
		return installDNSAuthorization(o)
	default:
		return fmt.Errorf("unsupported kernel object %q", o.Kind)
	}
}

func (k *kernelOps) applyWireGuard(o KernelObject) error {
	cfg, ok := o.Payload.(peerConfig)
	if !ok {
		return errors.New("invalid WireGuard config")
	}
	link, err := netlink.LinkByName(o.Name)
	if err != nil {
		attrs := netlink.NewLinkAttrs()
		attrs.Name = o.Name
		attrs.Alias = o.Owner
		if err := netlink.LinkAdd(&netlink.GenericLink{LinkAttrs: attrs, LinkType: "wireguard"}); err != nil {
			return err
		}
		link, err = netlink.LinkByName(o.Name)
		if err != nil {
			return err
		}
		if err := netlink.LinkSetAlias(link, o.Owner); err != nil {
			return err
		}
	} else if link.Attrs().Alias != o.Owner {
		return errors.New("refusing to adopt unowned WireGuard interface")
	}
	for _, peer := range cfg.Peers {
		route := netlink.Route{Dst: prefixIPNet(peer.OverlayCIDR)}
		existing, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &route, netlink.RT_FILTER_DST)
		if err != nil {
			return err
		}
		for _, current := range existing {
			if current.LinkIndex != link.Attrs().Index {
				return fmt.Errorf("refusing to replace peer route owned by link %d", current.LinkIndex)
			}
		}
	}
	key, err := LoadPrivateKey(cfg.PrivateKeyPath)
	if err != nil {
		return err
	}
	peers := make([]wgtypes.PeerConfig, 0, len(cfg.Peers))
	for _, peer := range cfg.Peers {
		publicKey, err := wgtypes.ParseKey(peer.PublicKey)
		if err != nil {
			return err
		}
		endpoint := net.UDPAddrFromAddrPort(netip.AddrPortFrom(peer.UnderlayAddress, peer.ListenPort))
		peers = append(peers, wgtypes.PeerConfig{PublicKey: publicKey, Endpoint: endpoint, AllowedIPs: []net.IPNet{*prefixIPNet(peer.OverlayCIDR)}})
	}
	client, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer client.Close()
	port := int(cfg.Port)
	if err := withNetworkNamespace(cfg.NetworkNamespacePath, func() error {
		return client.ConfigureDevice(o.Name, wgtypes.Config{PrivateKey: &key, ListenPort: &port, ReplacePeers: true, Peers: peers})
	}); err != nil {
		return err
	}
	link, err = netlink.LinkByName(o.Name)
	if err != nil {
		return err
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return err
	}
	allowed := map[string]struct{}{}
	for _, peer := range cfg.Peers {
		prefix := prefixIPNet(peer.OverlayCIDR)
		allowed[prefix.String()] = struct{}{}
		route := netlink.Route{LinkIndex: link.Attrs().Index, Dst: prefix}
		if err := netlink.RouteReplace(&route); err != nil {
			return err
		}
	}
	routes, err := netlink.RouteList(link, netlink.FAMILY_ALL)
	if err != nil {
		return err
	}
	for i := range routes {
		if routes[i].Dst == nil {
			continue
		}
		if _, ok := allowed[routes[i].Dst.String()]; !ok {
			if routes[i].LinkIndex != link.Attrs().Index {
				return fmt.Errorf("refusing to remove route owned by link %d", routes[i].LinkIndex)
			}
			if err := netlink.RouteDel(&routes[i]); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

func (k *kernelOps) applyNamespace(o KernelObject) error {
	if err := os.MkdirAll("/var/run/netns", 0755); err != nil {
		return err
	}
	marker := namespaceMarker(o.Name)
	if _, err := os.Stat(filepath.Join("/var/run/netns", o.Name)); err == nil {
		raw, readErr := os.ReadFile(marker)
		if readErr != nil || string(raw) != o.Owner {
			return errors.New("refusing to adopt unowned network namespace")
		}
		return nil
	}
	ns, err := newNamedNamespace(o.Name)
	if err != nil {
		return err
	}
	defer ns.Close()
	f, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		_ = netns.DeleteNamed(o.Name)
		return err
	}
	_, writeErr := f.WriteString(o.Owner)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

// netns.NewNamed unshares the calling OS thread and leaves it in the new
// namespace. Keep the operation pinned to one thread and restore its original
// namespace even when NewNamed fails after unshare.
func newNamedNamespace(name string) (netns.NsHandle, error) {
	return createNamedNamespaceWith(name, netns.NewNamed, netns.Get, netns.Set, func(h netns.NsHandle) error { return h.Close() }, runtime.LockOSThread, runtime.UnlockOSThread)
}

func createNamedNamespaceWith(name string, create func(string) (netns.NsHandle, error), get func() (netns.NsHandle, error), set func(netns.NsHandle) error, closeHandle func(netns.NsHandle) error, lock, unlock func()) (netns.NsHandle, error) {
	type result struct {
		handle netns.NsHandle
		err    error
	}
	done := make(chan result, 1)
	go func() {
		lock()
		original, err := get()
		if err != nil {
			unlock()
			done <- result{handle: netns.None(), err: err}
			return
		}
		created, createErr := create(name)
		restoreErr := set(original)
		_ = closeHandle(original)
		if restoreErr != nil {
			if created != netns.None() {
				_ = closeHandle(created)
			}
			// A locked goroutine that exits causes the runtime to discard its OS
			// thread. Never unlock a thread whose namespace could not be restored.
			done <- result{handle: netns.None(), err: errors.Join(createErr, fmt.Errorf("restore calling thread network namespace: %w", restoreErr))}
			return
		}
		unlock()
		if createErr != nil {
			done <- result{handle: netns.None(), err: createErr}
			return
		}
		done <- result{handle: created}
	}()
	r := <-done
	return r.handle, r.err
}
func namespaceMarker(name string) string {
	return filepath.Join("/var/run/netns", name+".atomik-owner")
}

func (k *kernelOps) applyVeth(o KernelObject) error {
	reservation, ok := o.Payload.(Reservation)
	if !ok {
		return errors.New("invalid veth reservation")
	}
	peer := OpaqueName("p", o.Identity)
	host, err := netlink.LinkByName(o.Name)
	if err != nil {
		attrs := netlink.NewLinkAttrs()
		attrs.Name = o.Name
		attrs.Alias = o.Owner
		if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: attrs, PeerName: peer}); err != nil {
			return err
		}
		host, err = netlink.LinkByName(o.Name)
		if err != nil {
			return err
		}
		if err := netlink.LinkSetAlias(host, o.Owner); err != nil {
			return err
		}
	} else if host.Attrs().Alias != o.Owner {
		return errors.New("refusing to adopt unowned veth")
	}
	ns, err := netns.GetFromPath(filepath.Join("/var/run/netns", OpaqueName("ns", o.Identity)))
	if err != nil {
		return err
	}
	defer ns.Close()
	peerInHost, peerErr := netlink.LinkByName(peer)
	if peerErr == nil {
		if err := netlink.LinkSetNsFd(peerInHost, int(ns)); err != nil {
			return err
		}
	} else if !isLinkNotFound(peerErr) {
		return peerErr
	}
	if err := netlink.AddrReplace(host, &netlink.Addr{IPNet: hostIPNet(reservation.Gateway)}); err != nil {
		return err
	}
	if err := netlink.LinkSetUp(host); err != nil {
		return err
	}
	handle, err := netlink.NewHandleAt(ns)
	if err != nil {
		return err
	}
	defer handle.Close()
	inside, err := handle.LinkByName(peer)
	if err != nil {
		return err
	}
	if inside.Attrs().Alias != "" && inside.Attrs().Alias != o.Owner {
		return errors.New("refusing to adopt unowned namespace veth")
	}
	if err := handle.LinkSetAlias(inside, o.Owner); err != nil {
		return err
	}
	if err := handle.AddrReplace(inside, &netlink.Addr{IPNet: endpointIPNet(reservation.Address)}); err != nil {
		return err
	}
	if err := handle.LinkSetUp(inside); err != nil {
		return err
	}
	if loopback, err := handle.LinkByName("lo"); err == nil {
		if err := handle.LinkSetUp(loopback); err != nil {
			return err
		}
	}
	route := &netlink.Route{LinkIndex: inside.Attrs().Index, Dst: prefixIPNet(workloadDefaultRoutePrefix(reservation.Address)), Gw: reservation.Gateway.AsSlice(), Flags: unix.RTNH_F_ONLINK}
	if err := handle.RouteReplace(route); err != nil {
		return err
	}
	hostRoute := &netlink.Route{LinkIndex: host.Attrs().Index, Dst: prefixIPNet(netip.PrefixFrom(reservation.Address, reservation.Address.BitLen()))}
	existing, err := netlink.RouteListFiltered(netlink.FAMILY_V4, hostRoute, netlink.RT_FILTER_DST)
	if err != nil {
		return err
	}
	for _, current := range existing {
		if current.LinkIndex != host.Attrs().Index {
			return fmt.Errorf("refusing to replace workload route owned by link %d", current.LinkIndex)
		}
	}
	return netlink.RouteReplace(hostRoute)
}

func isLinkNotFound(err error) bool {
	var missing netlink.LinkNotFoundError
	return errors.As(err, &missing)
}

func workloadDefaultRoutePrefix(address netip.Addr) netip.Prefix {
	if address.Is6() {
		return netip.PrefixFrom(netip.IPv6Unspecified(), 0)
	}
	return netip.PrefixFrom(netip.IPv4Unspecified(), 0)
}

func (k *kernelOps) Inspect(ctx context.Context, o KernelObject) (KernelObject, bool, error) {
	if err := ctx.Err(); err != nil {
		return KernelObject{}, false, err
	}
	switch o.Kind {
	case "wireguard":
		link, err := netlink.LinkByName(o.Name)
		if err != nil {
			return KernelObject{}, false, nil
		}
		if link.Attrs().Alias != o.Owner {
			return KernelObject{}, false, nil
		}
		if err := inspectWireGuard(link, o); err != nil {
			return KernelObject{}, false, err
		}
	case "veth":
		if err := inspectVeth(o); isLinkNotFound(err) {
			return o, false, nil
		} else if err != nil {
			return KernelObject{}, false, err
		}
	case "namespace":
		info, err := os.Stat(filepath.Join("/var/run/netns", o.Name))
		if err != nil {
			return KernelObject{}, false, nil
		}
		raw, err := os.ReadFile(namespaceMarker(o.Name))
		if err != nil || string(raw) != o.Owner {
			return KernelObject{}, false, nil
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return KernelObject{}, false, errors.New("namespace inode unavailable")
		}
		o.Payload = uint64(stat.Ino)
	case "route":
		if err := checkForwarding(o.Payload); err != nil {
			return KernelObject{}, false, err
		}
	case "firewall":
		namespacePath := filepath.Join("/var/run/netns", OpaqueName("ns", o.Identity))
		if _, err := os.Stat(namespacePath); os.IsNotExist(err) {
			return o, false, nil
		} else if err != nil {
			return KernelObject{}, false, err
		}
		ok, err := inspectWorkloadFirewall(o)
		if os.IsNotExist(err) {
			return o, false, nil
		}
		if err != nil || !ok {
			return KernelObject{}, false, err
		}
	case "dns":
		if _, ok := dnsResolvers.Load(o.Name); !ok {
			return KernelObject{}, false, nil
		}
		cfg := o.Payload.(DNSConfig)
		raw, err := os.ReadFile(cfg.ResolverPath)
		if err != nil || !strings.Contains(string(raw), cfg.Gateway.String()) {
			return KernelObject{}, false, nil
		}
	}
	return o, true, nil
}

func (k *kernelOps) Delete(ctx context.Context, o KernelObject) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	switch o.Kind {
	case "wireguard":
		return errors.New("node WireGuard device is shared and cannot be removed per assignment")
	case "firewall":
		return removeWorkloadFirewall(o)
	case "veth":
		link, err := netlink.LinkByName(o.Name)
		if isLinkNotFound(err) || os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if link.Attrs().Alias != o.Owner {
			return network.ErrIdentityMismatch
		}
		err = netlink.LinkDel(link)
		if isLinkNotFound(err) {
			return nil
		}
		return err
	case "namespace":
		raw, err := os.ReadFile(namespaceMarker(o.Name))
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if string(raw) != o.Owner {
			return network.ErrIdentityMismatch
		}
		if err := netns.DeleteNamed(o.Name); err != nil {
			return err
		}
		return os.Remove(namespaceMarker(o.Name))
	case "route":
		return nil
	case "dns":
		return removeDNSAuthorization(o)
	}
	return nil
}

func (k *kernelOps) OpenNamespace(ctx context.Context, id network.AssignmentIdentity) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return os.Open(filepath.Join("/var/run/netns", OpaqueName("ns", id)))
}

func inspectWireGuard(link netlink.Link, object KernelObject) error {
	cfg, ok := object.Payload.(peerConfig)
	if !ok {
		return errors.New("invalid WireGuard expected state")
	}
	client, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer client.Close()
	device, err := client.Device(object.Name)
	if err != nil {
		return err
	}
	key, err := LoadPrivateKey(cfg.PrivateKeyPath)
	if err != nil {
		return err
	}
	if device.PublicKey != key.PublicKey() || device.ListenPort != int(cfg.Port) || len(device.Peers) != len(cfg.Peers) {
		return errors.New("WireGuard device differs from the installed peer set")
	}
	expected := map[string]network.NodePeer{}
	for _, peer := range cfg.Peers {
		public, err := wgtypes.ParseKey(peer.PublicKey)
		if err != nil {
			return err
		}
		expected[public.String()] = peer
	}
	for _, peer := range device.Peers {
		want, ok := expected[peer.PublicKey.String()]
		if !ok || peer.Endpoint == nil || peer.Endpoint.IP.String() != want.UnderlayAddress.String() || peer.Endpoint.Port != int(want.ListenPort) || len(peer.AllowedIPs) != 1 || peer.AllowedIPs[0].String() != prefixIPNet(want.OverlayCIDR).String() {
			return errors.New("WireGuard peer read-back mismatch")
		}
	}
	routes, err := netlink.RouteList(link, netlink.FAMILY_ALL)
	if err != nil {
		return err
	}
	for _, peer := range cfg.Peers {
		found := false
		for _, route := range routes {
			if route.LinkIndex == link.Attrs().Index && route.Dst != nil && route.Dst.String() == prefixIPNet(peer.OverlayCIDR).String() {
				found = true
				break
			}
		}
		if !found {
			return errors.New("WireGuard peer route is missing")
		}
	}
	return nil
}

func inspectVeth(object KernelObject) error {
	r, ok := object.Payload.(Reservation)
	if !ok {
		return errors.New("invalid veth expected state")
	}
	host, err := netlink.LinkByName(object.Name)
	if err != nil {
		return err
	}
	if host.Attrs().Alias != object.Owner {
		return errors.New("host veth owner mismatch")
	}
	hostAddrs, err := netlink.AddrList(host, netlink.FAMILY_ALL)
	if err != nil {
		return err
	}
	if !containsIP(hostAddrs, r.Gateway) {
		return errors.New("host veth gateway address missing")
	}
	ns, err := netns.GetFromPath(filepath.Join("/var/run/netns", OpaqueName("ns", object.Identity)))
	if err != nil {
		return err
	}
	defer ns.Close()
	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		return err
	}
	defer h.Close()
	peer, err := h.LinkByName(OpaqueName("p", object.Identity))
	if err != nil {
		return err
	}
	if peer.Attrs().Alias != object.Owner {
		return errors.New("namespace veth owner mismatch")
	}
	addrs, err := h.AddrList(peer, netlink.FAMILY_ALL)
	if err != nil {
		return err
	}
	if !containsIP(addrs, r.Address) {
		return errors.New("namespace veth overlay address missing")
	}
	routes, err := h.RouteList(peer, netlink.FAMILY_ALL)
	if err != nil {
		return err
	}
	for _, route := range routes {
		if route.Dst != nil && route.LinkIndex == peer.Attrs().Index && route.Dst.String() == prefixIPNet(workloadDefaultRoutePrefix(r.Address)).String() && net.IP(route.Gw).Equal(net.IP(r.Gateway.AsSlice())) && route.Flags&unix.RTNH_F_ONLINK != 0 {
			return nil
		}
	}
	return errors.New("namespace default route differs from assigned family, gateway or veth")
}
func containsIP(addresses []netlink.Addr, want netip.Addr) bool {
	for _, address := range addresses {
		if address.IP.Equal(net.IP(want.AsSlice())) {
			return true
		}
	}
	return false
}
func prefixIPNet(prefix netip.Prefix) *net.IPNet {
	if prefix.Addr().Is4() {
		a := prefix.Addr().As4()
		return &net.IPNet{IP: net.IP(a[:]), Mask: net.CIDRMask(prefix.Bits(), 32)}
	}
	a := prefix.Addr().As16()
	return &net.IPNet{IP: net.IP(a[:]), Mask: net.CIDRMask(prefix.Bits(), 128)}
}
func hostIPNet(address netip.Addr) *net.IPNet {
	if address.Is4() {
		return &net.IPNet{IP: net.IP(address.AsSlice()), Mask: net.CIDRMask(32, 32)}
	}
	return &net.IPNet{IP: net.IP(address.AsSlice()), Mask: net.CIDRMask(64, 128)}
}
func checkForwarding(payload any) error {
	plan, ok := payload.(Plan)
	if !ok || !plan.RequiresForwarding {
		return nil
	}
	for _, path := range []string{"/proc/sys/net/ipv4/ip_forward"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(raw)) != "1" {
			return fmt.Errorf("cross-node Bonds require operator-enabled IP forwarding (%s)", path)
		}
	}
	if plan.RequiresIPv6Forwarding {
		raw, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/forwarding")
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(raw)) != "1" {
			return errors.New("IPv6 Bonds require operator-enabled IPv6 forwarding")
		}
	}
	return nil
}
func ensureForwarding(o KernelObject) error { return checkForwarding(o.Payload) }
