//go:build linux

package linux

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/k18labs/atomik/internal/domain"
	network "github.com/k18labs/atomik/internal/network"
	"github.com/miekg/dns"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// TestLinuxPrivilegedIntegration exercises a real A-to-B WireGuard path and
// workload namespace policy. It never enables host forwarding or changes
// host firewall policy; runners must prepare those prerequisites explicitly.
func TestLinuxPrivilegedIntegration(t *testing.T) {
	if os.Getenv("ATOMIK_NETWORK_INTEGRATION") != "1" {
		t.Skip("set ATOMIK_NETWORK_INTEGRATION=1 on a privileged Linux runner")
	}
	if runtime.GOOS != "linux" {
		t.Skip("Linux kernel networking required")
	}
	if reason := integrationPrerequisite(); reason != "" {
		if os.Getenv("ATOMIK_NETWORK_INTEGRATION") == "1" {
			t.Fatalf("privileged integration was required but prerequisites are unavailable: %s", reason)
		}
		t.Skip(reason)
	}

	ctx := context.Background()
	suffix := strconv.FormatInt(time.Now().UnixNano()%0xffffff, 16)
	nodeAUnderlay, nodeBUnderlay := "192.0.2.21", "192.0.2.22"
	nodeAOverlay, nodeBOverlay, remoteWorkload := "10.240.1.0/24", "10.240.2.0/24", "10.240.2.2"
	nodeBNS, underlayVeth, underlayPeer := "akb"+suffix, "aku"+suffix, "akv"+suffix
	remoteOwner := "atomik-test:" + suffix

	t.Cleanup(func() { deleteTestLink(underlayVeth, remoteOwner); _ = netns.DeleteNamed(nodeBNS) })
	if err := createNodeBUnderlay(nodeBNS, underlayVeth, underlayPeer, remoteOwner, nodeAUnderlay, nodeBUnderlay); err != nil {
		t.Fatal(err)
	}
	if err := withNamedNamespace(nodeBNS, func() error { return os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0) }); err != nil {
		t.Fatalf("enable forwarding only inside disposable node-B namespace: %v", err)
	}

	portA, portB := 40000+os.Getpid()%10000*2, 40001+os.Getpid()%10000*2

	stateDir, err := os.MkdirTemp("/dev/shm", "atomik-network-integration-")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(stateDir, 0700)
	t.Cleanup(func() { _ = os.RemoveAll(stateDir) })
	store, err := NewFileStateStore(filepath.Join(stateDir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	nodeAID, nodeBID := "integration-a-"+suffix, "integration-b-"+suffix
	provider, err := NewLinuxProvider(Config{NodeID: nodeAID, UnderlayAddress: netip.MustParseAddr(nodeAUnderlay), ListenPort: uint16(portA), OverlayCIDR: netip.MustParsePrefix(nodeAOverlay), StateDir: stateDir}, store, NewKernelOps())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if link, err := netlink.LinkByName("akwg0"); err == nil && link.Attrs().Alias == "atomik-node:"+nodeAID {
			_ = netlink.LinkDel(link)
		}
	})
	publicA, err := provider.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	nodeBStateDir := filepath.Join(stateDir, "node-b")
	if err := os.Mkdir(nodeBStateDir, 0700); err != nil {
		t.Fatal(err)
	}
	nodeBStore, err := NewFileStateStore(filepath.Join(nodeBStateDir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	nodeBNSPath := filepath.Join("/var/run/netns", nodeBNS)
	providerB, err := NewLinuxProvider(Config{NodeID: nodeBID, UnderlayAddress: netip.MustParseAddr(nodeBUnderlay), ListenPort: uint16(portB), OverlayCIDR: netip.MustParsePrefix(nodeBOverlay), StateDir: nodeBStateDir, NetworkNamespacePath: nodeBNSPath}, nodeBStore, NewKernelOps())
	if err != nil {
		t.Fatal(err)
	}
	publicB, err := providerB.PublicKey()
	if err != nil {
		t.Fatal(err)
	}

	request := integrationRequest()
	request.Identity.AssignmentID += "-" + suffix
	request.LocalEndpoint.Identity = request.Identity
	request.NodeID = nodeAID
	request.LocalEndpoint.NodeID = request.NodeID
	address, err := provider.ReserveEndpoint(ctx, request.Identity)
	if err != nil {
		t.Fatal(err)
	}
	request.LocalEndpoint.OverlayAddress = address
	viewValidUntil := time.Now().UTC().Add(5 * time.Minute)
	request.ViewValidUntil = viewValidUntil
	request.Peers = []network.NodePeer{{NodeID: nodeBID, UnderlayAddress: netip.MustParseAddr(nodeBUnderlay), ListenPort: uint16(portB), OverlayCIDR: netip.MustParsePrefix(nodeBOverlay), PublicKey: publicB}}
	if err := provider.UpdatePeers(ctx, request.Peers, request.ViewVersion); err != nil {
		t.Fatalf("seed source node peer snapshot: %v", err)
	}

	destinationIdentity := network.AssignmentIdentity{AtomID: "db", Generation: 1, Replica: 0, AssignmentID: "integration-db-" + suffix, FencingEpoch: 1}
	destination := network.Endpoint{Identity: destinationIdentity, Service: domain.ServiceIdentity{Namespace: "shop", Name: "db"}, NodeID: nodeBID}
	destination.OverlayAddress, err = providerB.ReserveEndpoint(ctx, destinationIdentity)
	if err != nil {
		t.Fatal(err)
	}
	request.DestinationEndpoints = []network.Endpoint{destination}
	request.ViewVersion = 1
	request.DestinationEndpoints[0].Identity.AssignmentID = destinationIdentity.AssignmentID
	remoteWorkload = destination.OverlayAddress.String()

	nodeBEndpoint := network.Endpoint{Identity: destinationIdentity, Service: destination.Service, NodeID: nodeBID, OverlayAddress: destination.OverlayAddress}
	nodeBRequest := network.InstallRequest{Spec: domain.AtomSpec{Runtime: domain.RuntimeNative, Replicas: 1, Name: "db", Namespace: "shop"}, Identity: destinationIdentity, NodeID: nodeBID, LocalEndpoint: nodeBEndpoint, ViewVersion: 1, ViewValidUntil: viewValidUntil, Peers: []network.NodePeer{{NodeID: nodeAID, UnderlayAddress: netip.MustParseAddr(nodeAUnderlay), ListenPort: uint16(portA), OverlayCIDR: netip.MustParsePrefix(nodeAOverlay), PublicKey: publicA}}}
	if err := providerB.UpdatePeers(ctx, nodeBRequest.Peers, nodeBRequest.ViewVersion); err != nil {
		t.Fatalf("seed destination node peer snapshot: %v", err)
	}
	for _, protocol := range []domain.BondProtocol{domain.BondTCP, domain.BondUDP} {
		nodeBRequest.IngressRules = append(nodeBRequest.IngressRules, network.IngressRule{Source: request.LocalEndpoint, Protocol: protocol, Ports: []uint16{443}, ValidUntil: viewValidUntil})
	}
	preparedB, err := providerB.Prepare(ctx, nodeBRequest)
	if err != nil {
		t.Fatalf("prepare provider-managed destination: %v", err)
	}
	evidenceB, err := providerB.Install(ctx, preparedB)
	if err != nil {
		t.Fatalf("install provider-managed destination: %v", err)
	}
	removedB := false
	t.Cleanup(func() {
		if !removedB {
			_ = providerB.Remove(ctx, destinationIdentity, evidenceB)
		}
		_ = withNetworkNamespace(nodeBNSPath, func() error {
			if link, err := netlink.LinkByName("akwg0"); err == nil && link.Attrs().Alias == "atomik-node:"+nodeBID {
				return netlink.LinkDel(link)
			}
			return nil
		})
	})
	prepared, err := provider.Prepare(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := provider.Install(ctx, prepared)
	if err != nil {
		t.Fatalf("install real provider dataplane: %v", err)
	}
	// Reopen the durable provider state and recover the installed assignment as
	// a restarted daemon would before allowing the workload to use its namespace.
	restartedStore, err := NewFileStateStore(filepath.Join(stateDir, "state.json"))
	if err != nil {
		t.Fatalf("reopen provider state after install: %v", err)
	}
	restarted, err := NewLinuxProvider(provider.config, restartedStore, NewKernelOps())
	if err != nil {
		t.Fatalf("recreate provider after install: %v", err)
	}
	prepared, evidence, err = restarted.Recover(ctx, request, evidence)
	if err != nil {
		t.Fatalf("recover real installed dataplane after provider restart: %v", err)
	}
	staleIdentity := request.Identity
	staleIdentity.FencingEpoch++
	staleEvidence := evidence
	staleEvidence.Identity = staleIdentity
	if err := restarted.Remove(ctx, staleIdentity, staleEvidence); err != nil {
		t.Fatalf("stale cleanup should be an idempotent no-op: %v", err)
	}
	if _, err := restarted.Verify(ctx, request, evidence); err != nil {
		t.Fatalf("stale cleanup affected the current assignment: %v", err)
	}
	provider = restarted
	removed := false
	t.Cleanup(func() {
		if !removed {
			_ = provider.Remove(ctx, request.Identity, evidence)
		}
	})

	stopServers, err := serveIntegrationPorts(OpaqueName("ns", destinationIdentity), remoteWorkload)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stopServers)
	launchFD, err := prepared.Launch.OpenNamespace()
	if err != nil {
		t.Fatal(err)
	}
	defer launchFD.Close()

	for _, networkName := range []string{"tcp", "udp"} {
		t.Run(networkName+"_allowed", func(t *testing.T) {
			if err := fromNamespace(launchFD, func() error {
				conn, err := net.DialTimeout(networkName, net.JoinHostPort(remoteWorkload, "443"), 3*time.Second)
				if err != nil {
					return err
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				_, err = conn.Write([]byte("bond-ok"))
				if err != nil {
					return err
				}
				buf := make([]byte, 7)
				_, err = io.ReadFull(conn, buf)
				if err == nil && string(buf) != "bond-ok" {
					return fmt.Errorf("unexpected reply %q", buf)
				}
				return err
			}); err != nil {
				t.Errorf("allowed %s traffic failed: %v; source routes=%s; node-a routes=%s; node-b routes=%s; source firewall=%s; destination firewall=%s; host forwarding firewall=%s; node-a wireguard=%s; node-b wireguard=%s", networkName, err, integrationRouteDiagnostic(launchFD.Name()), integrationRouteDiagnostic(""), integrationRouteDiagnostic(nodeBNSPath), integrationFirewallDiagnostic(request.Identity), integrationFirewallDiagnostic(destinationIdentity), integrationHostForwardingFirewallDiagnostic(), integrationWireGuardDiagnostic(""), integrationWireGuardDiagnostic(nodeBNSPath))
			}
		})
	}
	for _, networkName := range []string{"tcp", "udp"} {
		t.Run(networkName+"_denied_port", func(t *testing.T) {
			err := fromNamespace(launchFD, func() error {
				conn, err := net.DialTimeout(networkName, net.JoinHostPort(remoteWorkload, "444"), 700*time.Millisecond)
				if err == nil {
					defer conn.Close()
					if networkName == "tcp" {
						return fmt.Errorf("unauthorized port 444 connected")
					}
					_ = conn.SetDeadline(time.Now().Add(350 * time.Millisecond))
					_, _ = conn.Write([]byte("denied"))
					buf := make([]byte, 16)
					if _, readErr := conn.Read(buf); readErr == nil {
						return fmt.Errorf("unauthorized UDP port 444 received a reply")
					}
					return nil
				}
				return nil
			})
			if err != nil {
				t.Error(err)
			}
		})
	}
	if err := fromNamespace(launchFD, func() error {
		client := &dns.Client{Net: "udp", Timeout: 3 * time.Second}
		query := new(dns.Msg)
		query.SetQuestion("db.shop.svc.atomik.", dns.TypeA)
		gateway, err := store.Gateway(request.Identity)
		if err != nil {
			return err
		}
		reply, _, err := client.Exchange(query, net.JoinHostPort(gateway.String(), "53"))
		if err != nil {
			return err
		}
		if len(reply.Answer) != 1 || reply.Answer[0].String() == "" || !strings.Contains(reply.Answer[0].String(), remoteWorkload) {
			return fmt.Errorf("unexpected authorized DNS answer: %v", reply.Answer)
		}
		return nil
	}); err != nil {
		t.Fatalf("real endpoint DNS query failed: %v", err)
	}

	// Removing the authenticated peer roster must immediately interrupt the
	// cross-node path. Rotate node B's private key, publish its new public key,
	// and verify that the established assignment recovers over the new tunnel.
	if err := provider.UpdatePeers(ctx, nil, request.ViewVersion+1); err != nil {
		t.Fatalf("withdraw node-B peer to simulate tunnel loss: %v", err)
	}
	if err := fromNamespace(launchFD, func() error {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(remoteWorkload, "443"), 700*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return fmt.Errorf("cross-node TCP unexpectedly connected without a WireGuard peer")
		}
		return nil
	}); err != nil {
		t.Fatalf("traffic was not blocked after tunnel loss: %v", err)
	}
	rotatedKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	rotatedKeyPath := filepath.Join(nodeBStateDir, "wireguard-rotated.key")
	if err := os.WriteFile(rotatedKeyPath, []byte(rotatedKey.String()), 0600); err != nil {
		t.Fatal(err)
	}
	rotatedConfig := providerB.config
	rotatedConfig.NodePrivateKeyPath = rotatedKeyPath
	rotatedProviderB, err := NewLinuxProvider(rotatedConfig, nodeBStore, NewKernelOps())
	if err != nil {
		t.Fatalf("recreate node-B provider with rotated key: %v", err)
	}
	rotatedPublicKey, err := rotatedProviderB.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := rotatedProviderB.UpdatePeers(ctx, nodeBRequest.Peers, nodeBRequest.ViewVersion+1); err != nil {
		t.Fatalf("apply node-B peer roster after key rotation: %v", err)
	}
	providerB = rotatedProviderB
	rotatedPeer := request.Peers[0]
	rotatedPeer.PublicKey = rotatedPublicKey
	if err := provider.UpdatePeers(ctx, []network.NodePeer{rotatedPeer}, request.ViewVersion+2); err != nil {
		t.Fatalf("publish rotated node-B public key: %v", err)
	}
	if err := fromNamespace(launchFD, func() error {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(remoteWorkload, "443"), 3*time.Second)
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.Write([]byte("rotated")); err != nil {
			return err
		}
		buf := make([]byte, 7)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return err
		}
		if string(buf) != "rotated" {
			return fmt.Errorf("unexpected response after key rotation: %q", buf)
		}
		return nil
	}); err != nil {
		t.Fatalf("cross-node traffic did not recover after key rotation: %v", err)
	}

	// Policy drift narrows the allowed ports while retaining the exact
	// assignment. The old port must stop working and the new port must work.
	ingressDrift := nodeBRequest
	ingressDrift.ViewVersion = nodeBRequest.ViewVersion + 1
	ingressDrift.ViewValidUntil = time.Now().UTC().Add(5 * time.Minute)
	for i := range ingressDrift.IngressRules {
		ingressDrift.IngressRules[i].Ports = []uint16{444}
		ingressDrift.IngressRules[i].ValidUntil = ingressDrift.ViewValidUntil
	}
	evidenceB, err = providerB.Reconcile(ctx, ingressDrift, evidenceB)
	if err != nil {
		t.Fatalf("reconcile destination ingress policy drift: %v", err)
	}
	driftRequest := request
	driftRequest.ViewVersion = request.ViewVersion + 3
	driftRequest.ViewValidUntil = time.Now().UTC().Add(5 * time.Minute)
	driftRequest.Peers = []network.NodePeer{rotatedPeer}
	driftRequest.Spec.Network.Bonds = append([]domain.Bond(nil), request.Spec.Network.Bonds...)
	for i := range driftRequest.Spec.Network.Bonds {
		driftRequest.Spec.Network.Bonds[i].Ports = []uint16{444}
	}
	updatedEvidence, err := provider.Reconcile(ctx, driftRequest, evidence)
	if err != nil {
		t.Fatalf("reconcile live Bond policy drift: %v", err)
	}
	evidence = updatedEvidence
	if err := fromNamespace(launchFD, func() error {
		if conn, err := net.DialTimeout("tcp", net.JoinHostPort(remoteWorkload, "443"), 700*time.Millisecond); err == nil {
			_ = conn.Close()
			return fmt.Errorf("removed TCP port 443 remained allowed after policy drift")
		}
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(remoteWorkload, "444"), 3*time.Second)
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.Write([]byte("drifted")); err != nil {
			return err
		}
		buf := make([]byte, 7)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return err
		}
		if string(buf) != "drifted" {
			return fmt.Errorf("unexpected response after policy drift: %q", buf)
		}
		return nil
	}); err != nil {
		t.Fatalf("live Bond policy drift was not enforced: %v", err)
	}

	// If the authenticated control plane cannot renew a view during a
	// partition, the kernel deadline must stop traffic until a newer view is
	// installed. Keep the destination present to exercise lease expiry itself.
	partitionRequest := driftRequest
	partitionRequest.ViewVersion = driftRequest.ViewVersion + 1
	partitionRequest.ViewValidUntil = time.Now().UTC().Add(4 * time.Second)
	updatedEvidence, err = provider.Reconcile(ctx, partitionRequest, evidence)
	if err != nil {
		t.Fatalf("install short-lived view before simulated control-plane outage: %v", err)
	}
	evidence = updatedEvidence
	time.Sleep(time.Until(partitionRequest.ViewValidUntil) + 100*time.Millisecond)
	if err := fromNamespace(launchFD, func() error {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(remoteWorkload, "444"), 700*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return fmt.Errorf("cross-node traffic remained available after its view expired")
		}
		return nil
	}); err != nil {
		t.Fatalf("expired network view did not fail closed: %v", err)
	}
	if err := fromNamespace(launchFD, func() error {
		client := &dns.Client{Net: "udp", Timeout: 3 * time.Second}
		query := new(dns.Msg)
		query.SetQuestion("db.shop.svc.atomik.", dns.TypeA)
		gateway, err := store.Gateway(request.Identity)
		if err != nil {
			return err
		}
		reply, _, err := client.Exchange(query, net.JoinHostPort(gateway.String(), "53"))
		if err != nil {
			// DNS queries are also blocked after the authenticated view expires.
			return nil
		}
		if len(reply.Answer) != 0 {
			return fmt.Errorf("expired network view still advertises endpoint: %v", reply.Answer)
		}
		return nil
	}); err != nil {
		t.Fatalf("endpoint discovery did not expire with its network view: %v", err)
	}
	recoveredView := partitionRequest
	recoveredView.ViewVersion++
	recoveredView.ViewValidUntil = time.Now().UTC().Add(5 * time.Minute)
	updatedEvidence, err = provider.Reconcile(ctx, recoveredView, evidence)
	if err != nil {
		t.Fatalf("reconcile a fresh view after simulated control-plane recovery: %v", err)
	}
	evidence = updatedEvidence
	if err := fromNamespace(launchFD, func() error {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(remoteWorkload, "444"), 3*time.Second)
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.Write([]byte("recovered")); err != nil {
			return err
		}
		buf := make([]byte, 9)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return err
		}
		if string(buf) != "recovered" {
			return fmt.Errorf("unexpected response after view recovery: %q", buf)
		}
		return nil
	}); err != nil {
		t.Fatalf("cross-node traffic did not recover with a fresh view: %v", err)
	}

	// Withdraw the source's stale grant before releasing the destination
	// assignment, so its address cannot be reused while any source rule remains.
	withdrawnRequest := request
	withdrawnRequest.ViewVersion = request.ViewVersion + 6
	withdrawnRequest.ViewValidUntil = time.Now().UTC().Add(5 * time.Minute)
	withdrawnRequest.Peers = []network.NodePeer{rotatedPeer}
	withdrawnRequest.DestinationEndpoints = nil
	withdrawnRequest.Spec.Network.Bonds = append([]domain.Bond(nil), driftRequest.Spec.Network.Bonds...)
	updatedEvidence, err = provider.Reconcile(ctx, withdrawnRequest, evidence)
	if err != nil {
		t.Fatalf("reconcile destination endpoint withdrawal: %v", err)
	}
	evidence = updatedEvidence
	if err := fromNamespace(launchFD, func() error {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(remoteWorkload, "444"), 700*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return fmt.Errorf("withdrawn destination remained reachable after source policy update")
		}
		return nil
	}); err != nil {
		t.Fatalf("source traffic survived endpoint withdrawal: %v", err)
	}
	if err := fromNamespace(launchFD, func() error {
		client := &dns.Client{Net: "udp", Timeout: 3 * time.Second}
		query := new(dns.Msg)
		query.SetQuestion("db.shop.svc.atomik.", dns.TypeA)
		gateway, err := store.Gateway(request.Identity)
		if err != nil {
			return err
		}
		reply, _, err := client.Exchange(query, net.JoinHostPort(gateway.String(), "53"))
		if err != nil {
			return err
		}
		if len(reply.Answer) != 0 {
			return fmt.Errorf("withdrawn endpoint remains discoverable: %v", reply.Answer)
		}
		return nil
	}); err != nil {
		t.Fatalf("endpoint DNS did not withdraw after source policy update: %v", err)
	}
	if err := providerB.Remove(ctx, destinationIdentity, evidenceB); err != nil {
		t.Fatalf("remove exact destination assignment after source revocation: %v", err)
	}
	removedB = true
	gateway, err := store.Gateway(request.Identity)
	if err != nil {
		t.Fatal(err)
	}
	if err := provider.Remove(ctx, request.Identity, evidence); err != nil {
		t.Fatalf("remove exact assignment: %v", err)
	}
	removed = true
	for _, object := range installationObjects(provider.config, Reservation{Identity: request.Identity, Name: OpaqueName("ns", request.Identity), Address: address, Gateway: gateway, Request: request}, mustPlan(request)) {
		if object.Kind == "wireguard" || object.Kind == "route" {
			continue
		}
		_, exists, err := provider.ops.Inspect(ctx, object)
		if err != nil {
			t.Fatalf("inspect cleanup %s: %v", object.Kind, err)
		}
		if exists {
			t.Errorf("assignment-owned %s object survived Remove", object.Kind)
		}
	}
	if _, ok := DNSAddressForAssignment(request.Identity); ok {
		t.Error("assignment DNS listener survived Remove")
	}
}

func integrationWireGuardDiagnostic(namespacePath string) string {
	diagnostic := ""
	err := withNetworkNamespace(namespacePath, func() error {
		client, err := wgctrl.New()
		if err != nil {
			return err
		}
		defer client.Close()
		device, err := client.Device("akwg0")
		if err != nil {
			return err
		}
		peers := make([]string, 0, len(device.Peers))
		for _, peer := range device.Peers {
			peers = append(peers, fmt.Sprintf("endpoint=%v handshake=%s sent=%d received=%d allowed=%v", peer.Endpoint, peer.LastHandshakeTime.UTC().Format(time.RFC3339Nano), peer.TransmitBytes, peer.ReceiveBytes, peer.AllowedIPs))
		}
		diagnostic = fmt.Sprintf("listen=%d peers=%v", device.ListenPort, peers)
		return nil
	})
	if err != nil {
		return fmt.Sprintf("unavailable: %v", err)
	}
	return diagnostic
}

func integrationRouteDiagnostic(namespacePath string) string {
	diagnostic := ""
	err := withNetworkNamespace(namespacePath, func() error {
		links, err := netlink.LinkList()
		if err != nil {
			return err
		}
		linkInfo := make([]string, 0, len(links))
		for _, link := range links {
			addresses, _ := netlink.AddrList(link, netlink.FAMILY_ALL)
			linkInfo = append(linkInfo, fmt.Sprintf("%s(index=%d,alias=%q,addresses=%v)", link.Attrs().Name, link.Attrs().Index, link.Attrs().Alias, addresses))
		}
		routes, err := netlink.RouteList(nil, netlink.FAMILY_ALL)
		if err != nil {
			return err
		}
		diagnostic = fmt.Sprintf("links=%v routes=%v", linkInfo, routes)
		return nil
	})
	if err != nil {
		return fmt.Sprintf("unavailable: %v", err)
	}
	return diagnostic
}

func integrationFirewallDiagnostic(identity network.AssignmentIdentity) string {
	ns, err := netns.GetFromPath(filepath.Join("/var/run/netns", OpaqueName("ns", identity)))
	if err != nil {
		return fmt.Sprintf("unavailable: %v", err)
	}
	defer ns.Close()
	conn, err := nftables.New(nftables.WithNetNSFd(int(ns)))
	if err != nil {
		return fmt.Sprintf("unavailable: %v", err)
	}
	table, err := conn.ListTableOfFamily("ak_"+OpaqueName("fw", identity), nftables.TableFamilyINet)
	if err != nil || table == nil {
		return fmt.Sprintf("unavailable: table: %v", err)
	}
	var result []string
	for _, chainName := range []string{"output", "input"} {
		chain, err := conn.ListChain(table, chainName)
		if err != nil || chain == nil {
			result = append(result, fmt.Sprintf("%s unavailable: %v", chainName, err))
			continue
		}
		rules, err := conn.GetRules(table, chain)
		if err != nil {
			result = append(result, fmt.Sprintf("%s unavailable: %v", chainName, err))
			continue
		}
		for _, rule := range rules {
			for _, expression := range rule.Exprs {
				if counter, ok := expression.(*expr.Counter); ok {
					result = append(result, fmt.Sprintf("%s packets=%d bytes=%d", chainName, counter.Packets, counter.Bytes))
				}
			}
		}
	}
	return fmt.Sprint(result)
}

func integrationHostForwardingFirewallDiagnostic() string {
	var outputs []string
	for _, command := range [][]string{{"iptables", "-S", "FORWARD"}, {"iptables", "-L", "FORWARD", "-vn"}} {
		output, err := exec.Command(command[0], command[1:]...).CombinedOutput()
		if err != nil {
			continue
		}
		if len(output) > 3000 {
			output = output[:3000]
		}
		outputs = append(outputs, strings.TrimSpace(string(output)))
	}
	if len(outputs) == 0 {
		return "unavailable"
	}
	return strings.Join(outputs, " | ")
}

func integrationPrerequisite() string {
	status, err := os.Open("/proc/self/status")
	if err != nil {
		return fmt.Sprintf("cannot inspect effective capabilities: %v", err)
	}
	defer status.Close()
	var value string
	scanner := bufio.NewScanner(status)
	for scanner.Scan() {
		if strings.HasPrefix(scanner.Text(), "CapEff:") {
			fields := strings.Fields(scanner.Text())
			if len(fields) == 2 {
				value = fields[1]
			}
			break
		}
	}
	if value == "" {
		return "CapEff was unavailable"
	}
	caps, err := strconv.ParseUint(value, 16, 64)
	if err != nil {
		return fmt.Sprintf("invalid CapEff %q", value)
	}
	for _, capability := range []struct {
		bit  uint
		name string
	}{{12, "CAP_NET_ADMIN"}, {21, "CAP_SYS_ADMIN"}} {
		bit, name := capability.bit, capability.name
		if caps&(uint64(1)<<bit) == 0 {
			return fmt.Sprintf("privileged Bond dataplane integration skipped: effective %s missing (CapEff=%s)", name, value)
		}
	}
	for _, path := range []string{"/proc/sys/net/ipv4/ip_forward"} {
		raw, err := os.ReadFile(path)
		if err != nil || strings.TrimSpace(string(raw)) != "1" {
			return fmt.Sprintf("privileged Bond dataplane integration skipped: operator-enabled IPv4 forwarding required at %s", path)
		}
	}
	return ""
}

func integrationRequest() network.InstallRequest {
	id := network.AssignmentIdentity{AtomID: "api", Generation: 1, Replica: 0, AssignmentID: "integration-assignment", FencingEpoch: 1}
	service := domain.ServiceIdentity{Namespace: "shop", Name: "api"}
	dest := network.Endpoint{Identity: network.AssignmentIdentity{AtomID: "db", Generation: 1, Replica: 0, AssignmentID: "integration-db", FencingEpoch: 1}, Service: domain.ServiceIdentity{Namespace: "shop", Name: "db"}, NodeID: "integration-b", OverlayAddress: netip.MustParseAddr("10.240.2.2")}
	local := network.Endpoint{Identity: id, Service: service, NodeID: "integration-a", OverlayAddress: netip.MustParseAddr("10.240.1.2")}
	return network.InstallRequest{Spec: domain.AtomSpec{Runtime: domain.RuntimeNative, Replicas: 1, Name: "api", Namespace: "shop", Network: domain.NetworkRequirement{Bonds: []domain.Bond{{Source: "shop/api", Destination: "shop/db", Protocol: "tcp", Ports: []uint16{443}}, {Source: "shop/api", Destination: "shop/db", Protocol: "udp", Ports: []uint16{443}}}}}, Identity: id, NodeID: "integration-a", LocalEndpoint: local, DestinationEndpoints: []network.Endpoint{dest}, ViewVersion: 1, ViewValidUntil: time.Now().UTC().Add(5 * time.Minute)}
}

func createNodeBUnderlay(namespace, hostName, peerName, owner, addressA, addressB string) error {
	ns, err := newNamedNamespace(namespace)
	if err != nil {
		return err
	}
	defer ns.Close()
	attrs := netlink.NewLinkAttrs()
	attrs.Name = hostName
	attrs.Alias = owner
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: attrs, PeerName: peerName}); err != nil {
		return err
	}
	host, err := netlink.LinkByName(hostName)
	if err != nil {
		return err
	}
	if err := netlink.LinkSetAlias(host, owner); err != nil {
		return err
	}
	hostAddr, _ := netlink.ParseAddr(addressA + "/30")
	if err := netlink.AddrReplace(host, hostAddr); err != nil {
		return err
	}
	if err := netlink.LinkSetUp(host); err != nil {
		return err
	}
	peer, err := netlink.LinkByName(peerName)
	if err != nil {
		return err
	}
	if err := netlink.LinkSetNsFd(peer, int(ns)); err != nil {
		return err
	}
	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		return err
	}
	defer h.Close()
	inside, err := h.LinkByName(peerName)
	if err != nil {
		return err
	}
	if err := h.LinkSetAlias(inside, owner); err != nil {
		return err
	}
	peerAddr, _ := netlink.ParseAddr(addressB + "/30")
	if err := h.AddrReplace(inside, peerAddr); err != nil {
		return err
	}
	if err := h.LinkSetUp(inside); err != nil {
		return err
	}
	loop, err := h.LinkByName("lo")
	if err != nil {
		return err
	}
	return h.LinkSetUp(loop)
}

func createTestWireGuard(namespace, name, owner string, key wgtypes.Key, port int, peerAddress string, peerPort int, peerPublic, localPrefix string) error {
	return withNamedNamespace(namespace, func() error {
		attrs := netlink.NewLinkAttrs()
		attrs.Name = name
		attrs.Alias = owner
		if err := netlink.LinkAdd(&netlink.GenericLink{LinkAttrs: attrs, LinkType: "wireguard"}); err != nil {
			return err
		}
		link, err := netlink.LinkByName(name)
		if err != nil {
			return err
		}
		if err := netlink.LinkSetAlias(link, owner); err != nil {
			return err
		}
		public, err := wgtypes.ParseKey(peerPublic)
		if err != nil {
			return err
		}
		allowed, _ := netip.ParsePrefix(localPrefix)
		peerEP := &net.UDPAddr{IP: net.ParseIP(peerAddress), Port: peerPort}
		client, err := wgctrl.New()
		if err != nil {
			return err
		}
		defer client.Close()
		if err := client.ConfigureDevice(name, wgtypes.Config{PrivateKey: &key, ListenPort: &port, ReplacePeers: true, Peers: []wgtypes.PeerConfig{{PublicKey: public, Endpoint: peerEP, AllowedIPs: []net.IPNet{*prefixIPNet(allowed)}}}}); err != nil {
			return err
		}
		link, err = netlink.LinkByName(name)
		if err != nil {
			return err
		}
		if err := netlink.LinkSetUp(link); err != nil {
			return err
		}
		return netlink.RouteReplace(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: prefixIPNet(allowed)})
	})
}

func createRemoteWorkload(nodeNamespace, namespace, hostName, peerName, owner, address string) error {
	ns, err := newNamedNamespace(namespace)
	if err != nil {
		return err
	}
	defer ns.Close()
	if err := withNamedNamespace(nodeNamespace, func() error {
		attrs := netlink.NewLinkAttrs()
		attrs.Name = hostName
		attrs.Alias = owner
		if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: attrs, PeerName: peerName}); err != nil {
			return err
		}
		host, err := netlink.LinkByName(hostName)
		if err != nil {
			return err
		}
		if err := netlink.LinkSetAlias(host, owner); err != nil {
			return err
		}
		hostAddr, _ := netlink.ParseAddr("172.31.255.1/24")
		if err := netlink.AddrReplace(host, hostAddr); err != nil {
			return err
		}
		if err := netlink.LinkSetUp(host); err != nil {
			return err
		}
		peer, err := netlink.LinkByName(peerName)
		if err != nil {
			return err
		}
		if err := netlink.LinkSetNsFd(peer, int(ns)); err != nil {
			return err
		}
		if err := netlink.RouteReplace(&netlink.Route{LinkIndex: host.Attrs().Index, Dst: prefixIPNet(netip.MustParsePrefix(address + "/32"))}); err != nil {
			return err
		}
		if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0644); err != nil {
			return fmt.Errorf("enable forwarding only in disposable node namespace: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}
	return withNamedNamespace(namespace, func() error {
		h, err := netlink.LinkByName(peerName)
		if err != nil {
			return err
		}
		if err := netlink.LinkSetAlias(h, owner); err != nil {
			return err
		}
		addr, _ := netlink.ParseAddr(address + "/32")
		if err := netlink.AddrReplace(h, addr); err != nil {
			return err
		}
		if err := netlink.LinkSetUp(h); err != nil {
			return err
		}
		lo, err := netlink.LinkByName("lo")
		if err != nil {
			return err
		}
		if err := netlink.LinkSetUp(lo); err != nil {
			return err
		}
		gateway := netip.MustParseAddr("172.31.255.1")
		if err := netlink.RouteReplace(&netlink.Route{LinkIndex: h.Attrs().Index, Dst: prefixIPNet(netip.PrefixFrom(gateway, 32)), Scope: netlink.SCOPE_LINK}); err != nil {
			return err
		}
		return netlink.RouteReplace(&netlink.Route{LinkIndex: h.Attrs().Index, Dst: prefixIPNet(netip.MustParsePrefix("0.0.0.0/0")), Gw: net.IP(gateway.AsSlice())})
	})
}
func deleteTestLink(name, owner string) {
	if link, err := netlink.LinkByName(name); err == nil && link.Attrs().Alias == owner {
		_ = netlink.LinkDel(link)
	}
}
func serveIntegrationPorts(namespace, address string) (func(), error) {
	var listeners []net.Listener
	var packets []net.PacketConn
	err := withNamedNamespace(namespace, func() error {
		for _, port := range []string{"443", "444"} {
			tcp, err := net.Listen("tcp", net.JoinHostPort(address, port))
			if err != nil {
				return err
			}
			udp, err := net.ListenPacket("udp", net.JoinHostPort(address, port))
			if err != nil {
				tcp.Close()
				return err
			}
			listeners = append(listeners, tcp)
			packets = append(packets, udp)
		}
		return nil
	})
	if err != nil {
		for _, l := range listeners {
			_ = l.Close()
		}
		for _, p := range packets {
			_ = p.Close()
		}
		return nil, err
	}
	for _, tcp := range listeners {
		go func(tcp net.Listener) {
			for {
				c, err := tcp.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) { defer c.Close(); _, _ = io.Copy(c, c) }(c)
			}
		}(tcp)
	}
	for _, udp := range packets {
		go func(udp net.PacketConn) {
			buf := make([]byte, 2048)
			for {
				n, addr, err := udp.ReadFrom(buf)
				if err != nil {
					return
				}
				_, _ = udp.WriteTo(buf[:n], addr)
			}
		}(udp)
	}
	return func() {
		for _, l := range listeners {
			_ = l.Close()
		}
		for _, p := range packets {
			_ = p.Close()
		}
	}, nil
}
func withNamedNamespace(name string, fn func() error) error {
	ns, err := netns.GetFromName(name)
	if err != nil {
		return err
	}
	defer ns.Close()
	return withNamespaceHandle(ns, fn)
}
func withNamespaceHandle(target netns.NsHandle, fn func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	original, err := netns.Get()
	if err != nil {
		return err
	}
	defer original.Close()
	if err := netns.Set(target); err != nil {
		return err
	}
	defer func() { _ = netns.Set(original) }()
	return fn()
}
func fromNamespace(file *os.File, fn func() error) error {
	ns, err := netns.GetFromPath(file.Name())
	if err != nil {
		return err
	}
	defer ns.Close()
	return withNamespaceHandle(ns, fn)
}
func mustGateway(t *testing.T, store StateStore, id network.AssignmentIdentity) netip.Addr {
	t.Helper()
	address, err := store.Gateway(id)
	if err != nil {
		t.Fatal(err)
	}
	return address
}
