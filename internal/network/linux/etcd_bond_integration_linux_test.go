//go:build linux

package linux

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	network "github.com/k18labs/atomik/internal/network"
	"github.com/k18labs/atomik/internal/state"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

type linuxEtcdBondControl struct {
	store                          *state.EtcdStore
	backend                        *state.EtcdAtomBackend
	fingerA, fingerB, nodeA, nodeB string
	atomA, atomB                   domain.Atom
	assignA, assignB               state.AssignmentRecord
}

func openLinuxEtcdBondControl(t *testing.T, ctx context.Context) *linuxEtcdBondControl {
	t.Helper()
	endpoints := strings.Split(strings.TrimSpace(os.Getenv("ATOMIK_ETCD_INTEGRATION_ENDPOINTS")), ",")
	caPath, certPath, keyPath := os.Getenv("ATOMIK_ETCD_INTEGRATION_CA"), os.Getenv("ATOMIK_ETCD_INTEGRATION_CERT"), os.Getenv("ATOMIK_ETCD_INTEGRATION_KEY")
	if len(endpoints) < 3 || endpoints[0] == "" || caPath == "" || certPath == "" || keyPath == "" {
		t.Fatal("Etcd Bond integration requires three TLS endpoints and client credentials")
	}
	for i := range endpoints {
		endpoints[i] = strings.TrimSpace(endpoints[i])
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("Etcd CA has no certificates")
	}
	store, err := state.OpenEtcd(ctx, state.EtcdOptions{Endpoints: endpoints, TLS: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{cert}}, DialTimeout: 5 * time.Second, MaxTxnOps: 32, MaxTxnBytes: 64 << 10})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	source, err := state.Open(filepath.Join(t.TempDir(), "migration-source.db"))
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := source.ExportMigrationSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ImportMigrationSnapshot(ctx, snapshot); err != nil {
		t.Fatal(err)
	}
	_ = source.Close()
	backend, err := state.NewEtcdAtomBackend(store)
	if err != nil {
		t.Fatal(err)
	}
	return &linuxEtcdBondControl{store: store, backend: backend}
}

func (c *linuxEtcdBondControl) enroll(t *testing.T, ctx context.Context, ids []string, underlays []string, ports []uint16, overlays []string, keys []string) {
	t.Helper()
	c.nodeA, c.nodeB = ids[0], ids[1]
	c.fingerA, c.fingerB = linuxNodeFingerprint(ids[0]), linuxNodeFingerprint(ids[1])
	for i, id := range ids {
		fp := linuxNodeFingerprint(id)
		if _, err := c.backend.RegisterNodeAudited(ctx, "bond-integration", state.NodeRegistration{ID: id, CertificateFingerprint: fp}); err != nil {
			t.Fatal(err)
		}
		hb := state.NodeHeartbeat{OS: "linux", Architecture: "amd64", Capacity: state.NodeCapacity{CPUMilli: 4000, MemoryBytes: 8 << 30, PIDs: 1024}, Runtimes: []string{string(domain.RuntimeNative)}, Capabilities: state.NodeCapabilities{BondEnforcement: true, BondProtocols: []string{string(domain.BondTCP), string(domain.BondUDP)}, NetworkProviders: []string{network.SupportedBondProviderVersion}}}
		if _, err := c.backend.RecordNodeHeartbeat(ctx, id, fp, hb); err != nil {
			t.Fatal(err)
		}
		overlay := state.NodeOverlay{UnderlayAddress: netip.MustParseAddr(underlays[i]), ListenPort: ports[i], OverlayCIDR: netip.MustParsePrefix(overlays[i]), PublicKey: keys[i]}
		if _, err := c.backend.PublishNodeOverlay(ctx, id, fp, 0, overlay); err != nil {
			t.Fatal(err)
		}
	}
}

func (c *linuxEtcdBondControl) atom(t *testing.T, ctx context.Context, id, name string, bonds []domain.Bond) domain.Atom {
	t.Helper()
	provider := ""
	if len(bonds) > 0 {
		provider = network.SupportedBondProviderVersion
	}
	spec := domain.AtomSpec{SchemaVersion: domain.CurrentSchemaVersion, Name: name, Namespace: "shop", Runtime: domain.RuntimeNative, Artifact: "/bin/true", Digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Replicas: 1, Resources: domain.ResourceRequest{CPUMilli: 100, MemoryBytes: 1 << 20, PIDs: 16}, Security: domain.SecurityContract{Isolation: domain.IsolationTrusted}, Network: domain.NetworkRequirement{Bonds: bonds, Provider: provider}}
	atom, err := c.backend.CreateAtomAudited(ctx, "bond-integration", domain.Atom{Metadata: domain.ObjectMeta{ID: id, Namespace: "shop", Name: name}, Spec: spec})
	if err != nil {
		t.Fatal(err)
	}
	return atom
}

func (c *linuxEtcdBondControl) running(t *testing.T, ctx context.Context, atom domain.Atom, nodeID, fp string, lease time.Duration) state.AssignmentRecord {
	t.Helper()
	rows, err := c.backend.CreateAssignmentSet(ctx, "bond-integration", atom.Metadata.ID, atom.Metadata.Generation, []state.AssignmentPlacement{{Replica: 0, NodeID: nodeID}}, time.Minute, lease)
	if err != nil || len(rows) != 1 {
		t.Fatalf("create %s assignment: %v (%d records)", atom.Metadata.Name, err, len(rows))
	}
	a := rows[0]
	if _, err = c.backend.AcknowledgeAssignment(ctx, a.ID, nodeID, fp, a.FencingEpoch); err != nil {
		t.Fatal(err)
	}
	if _, err = c.backend.MarkAssignmentStarting(ctx, a.ID, nodeID, fp, a.FencingEpoch); err != nil {
		t.Fatal(err)
	}
	a, err = c.backend.MarkAssignmentStarted(ctx, a.ID, nodeID, fp, a.FencingEpoch)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func waitForEtcdQuorumLoss(ctx context.Context, store *state.EtcdStore) error {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, _, _, err := store.List(ctx, "nodes", "", 0, 1); err != nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("Etcd remained healthy until quorum-loss wait expired: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func linuxNodeFingerprint(id string) string {
	sum := sha256.Sum256([]byte("atomik etcd dataplane test node: " + id))
	return hex.EncodeToString(sum[:])
}
func linuxIdentity(a state.AssignmentRecord) network.AssignmentIdentity {
	return network.AssignmentIdentity{AtomID: a.AtomID, Generation: a.Generation, Replica: a.Replica, AssignmentID: a.ID, FencingEpoch: a.FencingEpoch}
}
func linuxPeers(view state.BondNetworkView, localNode string) []network.NodePeer {
	out := make([]network.NodePeer, 0, len(view.Peers))
	for _, p := range view.Peers {
		if p.NodeID == localNode {
			continue
		}
		out = append(out, network.NodePeer{NodeID: p.NodeID, UnderlayAddress: p.UnderlayAddress, ListenPort: p.ListenPort, OverlayCIDR: p.OverlayCIDR, PublicKey: p.PublicKey})
	}
	return out
}
func linuxEndpoints(view state.BondNetworkView) []network.Endpoint {
	out := make([]network.Endpoint, 0, len(view.Endpoints))
	for _, e := range view.Endpoints {
		out = append(out, e.Endpoint)
	}
	return out
}
func linuxIngress(view state.BondNetworkView) []network.IngressRule {
	out := make([]network.IngressRule, 0, len(view.IngressRules))
	for _, r := range view.IngressRules {
		out = append(out, network.IngressRule{Source: r.Source, Protocol: r.Protocol, Ports: append([]uint16(nil), r.Ports...), ValidUntil: r.ValidUntil})
	}
	return out
}

func capLinuxBondView(view state.BondNetworkView, deadline time.Time) state.BondNetworkView {
	if deadline.Before(view.ValidUntil) {
		view.ValidUntil = deadline
	}
	for i := range view.IngressRules {
		if deadline.Before(view.IngressRules[i].ValidUntil) {
			view.IngressRules[i].ValidUntil = deadline
		}
	}
	return view
}

func linuxEtcdCompose(ctx context.Context, args ...string) error {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return os.ErrInvalid
	}
	compose := filepath.Join(filepath.Dir(file), "..", "..", "..", "testdata", "etcd", "docker-compose.yml")
	all := []string{"compose", "--project-name", "atomik-etcd-integration"}
	if dataDir := os.Getenv("ATOMIK_ETCD_TEST_DATA_DIR"); dataDir != "" {
		all = append(all, "--env-file", filepath.Join(dataDir, "compose.env"))
	}
	all = append(all, "-f", compose)
	all = append(all, args...)
	cmd := exec.CommandContext(ctx, "docker", all...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("docker %s: %w: %s", strings.Join(all, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func TestLinuxPrivilegedEtcdBondQuorumRecovery(t *testing.T) {
	if os.Getenv("ATOMIK_ETCD_BOND_DATAPLANE") != "1" {
		t.Skip("set ATOMIK_ETCD_BOND_DATAPLANE=1 with the disposable TLS Etcd fixture")
	}
	if os.Getenv("ATOMIK_NETWORK_INTEGRATION") != "1" {
		t.Skip("set ATOMIK_NETWORK_INTEGRATION=1 on a privileged Linux host")
	}
	if reason := integrationPrerequisite(); reason != "" {
		t.Fatal(reason)
	}
	ctx := context.Background()
	suffix := fmt.Sprintf("%x", time.Now().UnixNano()%0xffffff)
	aID, bID := "etcd-a-"+suffix, "etcd-b-"+suffix
	underA, underB := "172.20.45.36", "172.20.45.37"
	overlayA, overlayB := "10.241.1.0/24", "10.241.2.0/24"
	nsName, veth, peer := "ake"+suffix, "aku"+suffix, "akv"+suffix
	owner := "atomik-etcd-test:" + suffix
	defer func() { deleteTestLink(veth, owner); _ = netns.DeleteNamed(nsName) }()
	if err := createNodeBUnderlay(nsName, veth, peer, owner, underA, underB); err != nil {
		t.Fatal(err)
	}
	if err := withNamedNamespace(nsName, func() error { return os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0644) }); err != nil {
		t.Fatal(err)
	}
	portA, portB := uint16(44000+os.Getpid()%500*2), uint16(44001+os.Getpid()%500*2)
	base := t.TempDir()
	dirA, dirB := filepath.Join(base, "a"), filepath.Join(base, "b")
	if err := os.MkdirAll(dirB, 0700); err != nil {
		t.Fatal(err)
	}
	storeA, err := NewFileStateStore(filepath.Join(dirA, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	storeB, err := NewFileStateStore(filepath.Join(dirB, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	providerA, err := NewLinuxProvider(Config{NodeID: aID, UnderlayAddress: netip.MustParseAddr(underA), ListenPort: portA, OverlayCIDR: netip.MustParsePrefix(overlayA), StateDir: dirA}, storeA, NewKernelOps())
	if err != nil {
		t.Fatal(err)
	}
	providerB, err := NewLinuxProvider(Config{NodeID: bID, UnderlayAddress: netip.MustParseAddr(underB), ListenPort: portB, OverlayCIDR: netip.MustParsePrefix(overlayB), StateDir: dirB, NetworkNamespacePath: filepath.Join("/var/run/netns", nsName)}, storeB, NewKernelOps())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if link, e := netlink.LinkByName("akwg0"); e == nil && link.Attrs().Alias == "atomik-node:"+aID {
			_ = netlink.LinkDel(link)
		}
		_ = withNetworkNamespace(filepath.Join("/var/run/netns", nsName), func() error {
			if link, e := netlink.LinkByName("akwg0"); e == nil && link.Attrs().Alias == "atomik-node:"+bID {
				return netlink.LinkDel(link)
			}
			return nil
		})
	})
	pubA, err := providerA.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	pubB, err := providerB.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	control := openLinuxEtcdBondControl(t, ctx)
	control.enroll(t, ctx, []string{aID, bID}, []string{underA, underB}, []uint16{portA, portB}, []string{overlayA, overlayB}, []string{pubA, pubB})
	apiSpecBond := []domain.Bond{{Source: "shop/api", Destination: "shop/db", Protocol: "tcp", Ports: []uint16{443}}}
	control.atomB = control.atom(t, ctx, "db", "db", nil)
	control.assignB = control.running(t, ctx, control.atomB, bID, control.fingerB, 5*time.Minute)
	idB := linuxIdentity(control.assignB)
	addrB, err := providerB.ReserveEndpoint(ctx, idB)
	if err != nil {
		t.Fatal(err)
	}
	endpointB := network.Endpoint{Identity: idB, Service: control.atomB.Spec.ServiceIdentity(), NodeID: bID, OverlayAddress: addrB}
	viewB, err := control.backend.ListBondNetworkViewForAssignment(ctx, bID, idB)
	if err != nil {
		t.Fatal(err)
	}
	proofUntil := time.Now().UTC().Add(90 * time.Second)
	viewB = capLinuxBondView(viewB, proofUntil)
	reqB := network.InstallRequest{Spec: control.atomB.Spec, Identity: idB, NodeID: bID, LocalEndpoint: endpointB, ViewVersion: viewB.Version, ViewValidUntil: viewB.ValidUntil, Peers: linuxPeers(viewB, bID), IngressRules: linuxIngress(viewB)}
	preparedB, err := providerB.Prepare(ctx, reqB)
	if err != nil {
		t.Fatal(err)
	}
	evidenceB, err := providerB.Install(ctx, preparedB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := control.backend.ClaimAssignmentEndpoint(ctx, bID, control.fingerB, idB, 0, viewB.Version, viewB.ValidUntil, state.EndpointRecord{Endpoint: endpointB}, evidenceB); err != nil {
		t.Fatal(err)
	}
	viewB, err = control.backend.ListBondNetworkViewForAssignment(recoveryCtx, bID, idB)
	if err != nil {
		t.Fatal(err)
	}
	reqB.ViewVersion, reqB.ViewValidUntil = viewB.Version, viewB.ValidUntil
	evidenceB, err = providerB.Reconcile(ctx, reqB, evidenceB)
	if err != nil {
		t.Fatal(err)
	}
	readyB, err := control.backend.PublishVerifiedAssignmentEndpoint(ctx, bID, control.fingerB, idB, 1, viewB.Version, proofUntil, state.EndpointRecord{Endpoint: endpointB}, evidenceB)
	if err != nil {
		t.Fatal(err)
	}
	control.atomA = control.atom(t, ctx, "api", "api", apiSpecBond)
	control.assignA = control.running(t, ctx, control.atomA, aID, control.fingerA, 5*time.Minute)
	idA := linuxIdentity(control.assignA)
	addrA, err := providerA.ReserveEndpoint(ctx, idA)
	if err != nil {
		t.Fatal(err)
	}
	endpointA := network.Endpoint{Identity: idA, Service: control.atomA.Spec.ServiceIdentity(), NodeID: aID, OverlayAddress: addrA}
	viewA, err := control.backend.ListBondNetworkView(ctx, aID, "api", control.atomA.Metadata.Generation)
	if err != nil {
		t.Fatal(err)
	}
	proofUntil = time.Now().UTC().Add(90 * time.Second)
	viewA = capLinuxBondView(viewA, proofUntil)
	reqA := network.InstallRequest{Spec: control.atomA.Spec, Identity: idA, NodeID: aID, LocalEndpoint: endpointA, ViewVersion: viewA.Version, ViewValidUntil: viewA.ValidUntil, Peers: linuxPeers(viewA, aID), DestinationEndpoints: linuxEndpoints(viewA)}
	if len(reqA.DestinationEndpoints) != 1 {
		t.Fatalf("source view destinations=%d", len(reqA.DestinationEndpoints))
	}
	if err := providerA.UpdatePeers(ctx, reqA.Peers, reqA.ViewVersion); err != nil {
		t.Fatal(err)
	}
	preparedA, err := providerA.Prepare(ctx, reqA)
	if err != nil {
		t.Fatal(err)
	}
	evidenceA, err := providerA.Install(ctx, preparedA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := control.backend.ClaimAssignmentEndpoint(ctx, aID, control.fingerA, idA, 0, viewA.Version, proofUntil, state.EndpointRecord{Endpoint: endpointA}, evidenceA); err != nil {
		t.Fatal(err)
	}
	viewA, err = control.backend.ListBondNetworkView(ctx, aID, "api", control.atomA.Metadata.Generation)
	if err != nil {
		t.Fatal(err)
	}
	viewA = capLinuxBondView(viewA, proofUntil)
	reqA.ViewVersion, reqA.ViewValidUntil = viewA.Version, viewA.ValidUntil
	reqA.Peers, reqA.DestinationEndpoints = linuxPeers(viewA, aID), linuxEndpoints(viewA)
	evidenceA, err = providerA.Reconcile(ctx, reqA, evidenceA)
	if err != nil {
		t.Fatal(err)
	}
	viewB, err = control.backend.ListBondNetworkViewForAssignment(ctx, bID, idB)
	if err != nil {
		t.Fatal(err)
	}
	viewB = capLinuxBondView(viewB, proofUntil)
	reqB.ViewVersion, reqB.ViewValidUntil = viewB.Version, viewB.ValidUntil
	reqB.Peers, reqB.IngressRules = linuxPeers(viewB, bID), linuxIngress(viewB)
	if len(reqB.IngressRules) != 1 {
		t.Fatalf("destination view ingress rules=%d", len(reqB.IngressRules))
	}
	if err := providerB.UpdatePeers(recoveryCtx, reqB.Peers, reqB.ViewVersion); err != nil {
		t.Fatal(err)
	}
	evidenceB, err = providerB.Reconcile(recoveryCtx, reqB, evidenceB)
	if err != nil {
		t.Fatal(err)
	}
	readyB, err = control.backend.PublishVerifiedAssignmentEndpoint(ctx, bID, control.fingerB, idB, readyB.Version, viewB.Version, proofUntil, state.EndpointRecord{Endpoint: endpointB}, evidenceB)
	if err != nil {
		t.Fatal(err)
	}
	viewA, err = control.backend.ListBondNetworkView(ctx, aID, "api", control.atomA.Metadata.Generation)
	if err != nil {
		t.Fatal(err)
	}
	viewA = capLinuxBondView(viewA, proofUntil)
	reqA.ViewVersion, reqA.ViewValidUntil = viewA.Version, viewA.ValidUntil
	reqA.Peers, reqA.DestinationEndpoints = linuxPeers(viewA, aID), linuxEndpoints(viewA)
	evidenceA, err = providerA.Reconcile(ctx, reqA, evidenceA)
	if err != nil {
		t.Fatal(err)
	}
	stopServers, err := serveIntegrationPorts(OpaqueName("ns", idB), addrB.String())
	if err != nil {
		t.Fatal(err)
	}
	defer stopServers()
	launchFD, err := preparedA.Launch.OpenNamespace()
	if err != nil {
		t.Fatal(err)
	}
	defer launchFD.Close()
	assertEcho := func(msg string, allowed bool) {
		t.Helper()
		err := fromNamespace(launchFD, func() error {
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(addrB.String(), "443"), 2*time.Second)
			if err != nil {
				return err
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err = conn.Write([]byte(msg)); err != nil {
				return err
			}
			buf := make([]byte, len(msg))
			_, err = io.ReadFull(conn, buf)
			if err == nil && string(buf) != msg {
				return fmt.Errorf("bad echo %q", buf)
			}
			return err
		})
		if allowed && err != nil {
			t.Fatalf("expected allowed traffic: %v", err)
		}
		if !allowed && err == nil {
			t.Fatal("traffic unexpectedly allowed")
		}
	}
	assertEcho("before-quorum-loss", true)
	t.Log("live Bond traffic verified before quorum loss")
	deadline := viewA.ValidUntil
	if viewB.ValidUntil.Before(deadline) {
		deadline = viewB.ValidUntil
	}
	t.Logf("outage deadlines: source request=%s destination request=%s destination ingress=%+v", reqA.ViewValidUntil.Format(time.RFC3339Nano), reqB.ViewValidUntil.Format(time.RFC3339Nano), reqB.IngressRules)
	if remain := time.Until(deadline); remain < 5*time.Second {
		t.Fatalf("Bond views have too little validity left for quorum-loss exercise: %s", remain)
	}
	outageCtx, cancelOutage := context.WithTimeout(ctx, 3*time.Minute)
	defer cancelOutage()
	restoreEtcd := true
	t.Cleanup(func() {
		if restoreEtcd {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			_ = linuxEtcdCompose(cleanupCtx, "up", "-d", "--wait", "--wait-timeout", "75", "etcd2", "etcd3")
		}
	})
	externalOutage := os.Getenv("ATOMIK_ETCD_BOND_OUTAGE_EXTERNAL") == "1"
	if !externalOutage {
		if err := linuxEtcdCompose(outageCtx, "stop", "-t", "1", "etcd2", "etcd3"); err != nil {
			t.Fatal(err)
		}
	}
	if err := waitForEtcdQuorumLoss(outageCtx, control.store); err != nil {
		t.Fatal(err)
	}
	t.Log("Etcd quorum loss observed")
	t.Logf("quorum lost with %s remaining on Bond view; source request=%s destination request=%s", time.Until(deadline), reqA.ViewValidUntil.Format(time.RFC3339Nano), reqB.ViewValidUntil.Format(time.RFC3339Nano))
	if remain := time.Until(deadline); remain < 10*time.Second {
		t.Fatalf("Bond view expired before the outage probe could run: %s remaining", remain)
	}
	if _, err := control.backend.ListBondNetworkView(outageCtx, aID, "api", control.atomA.Metadata.Generation); err == nil {
		t.Fatal("source Bond view unexpectedly succeeded without Etcd quorum")
	}
	t.Log("authenticated Bond view failed closed without quorum")
	if _, err := control.backend.RenewAssignmentLease(outageCtx, control.assignA.ID, aID, control.fingerA, control.assignA.FencingEpoch, 5*time.Minute); err == nil {
		t.Fatal("source assignment lease unexpectedly renewed without Etcd quorum")
	}
	t.Logf("traffic probe before view expiry: until=%s source request=%s destination request=%s", time.Until(deadline), reqA.ViewValidUntil.Format(time.RFC3339Nano), reqB.ViewValidUntil.Format(time.RFC3339Nano))
	assertEcho("during-quorum-loss", true)
	t.Log("installed Bond traffic remained available during the control-plane outage")
	if wait := time.Until(deadline.Add(250 * time.Millisecond)); wait > 0 {
		time.Sleep(wait)
	}
	assertEcho("after-view-expiry", false)
	t.Log("expired Bond view stopped dataplane traffic")
	if externalOutage {
		if os.Getenv("ATOMIK_ETCD_BOND_QUORUM_RESTORED") != "1" {
			t.Fatal("restore Etcd quorum and set ATOMIK_ETCD_BOND_QUORUM_RESTORED=1")
		}
		if err := waitUntilEtcdHealthy(outageCtx, control.store); err != nil {
			t.Fatal(err)
		}
	} else if err := linuxEtcdCompose(outageCtx, "up", "-d", "--wait", "--wait-timeout", "75", "etcd2", "etcd3"); err != nil {
		t.Fatal(err)
	}
	t.Log("Etcd quorum restored")
	restoreEtcd = false
	recoveryCtx, cancelRecovery := context.WithTimeout(ctx, 2*time.Minute)
	defer cancelRecovery()
	control.assignA, err = control.backend.RenewAssignmentLease(recoveryCtx, control.assignA.ID, aID, control.fingerA, control.assignA.FencingEpoch, 5*time.Minute)
	if err != nil {
		t.Fatalf("renew source assignment after quorum recovery: %v", err)
	}
	control.assignB, err = control.backend.RenewAssignmentLease(recoveryCtx, control.assignB.ID, bID, control.fingerB, control.assignB.FencingEpoch, 5*time.Minute)
	if err != nil {
		t.Fatalf("renew destination assignment after quorum recovery: %v", err)
	}
	t.Log("running assignment leases renewed after quorum recovery")
	// Re-establish destination readiness from a fresh authenticated view. The old
	// endpoint proof expired during the outage, while both workload leases remain live.
	viewB, err = control.backend.ListBondNetworkViewForAssignment(ctx, bID, idB)
	if err != nil {
		t.Fatal(err)
	}
	reqB.ViewVersion, reqB.ViewValidUntil = viewB.Version, viewB.ValidUntil
	reqB.Peers, reqB.IngressRules = linuxPeers(viewB, bID), linuxIngress(viewB)
	if err := providerB.UpdatePeers(ctx, reqB.Peers, reqB.ViewVersion); err != nil {
		t.Fatal(err)
	}
	evidenceB, err = providerB.Reconcile(ctx, reqB, evidenceB)
	if err != nil {
		t.Fatal(err)
	}
	readyB, err = control.backend.PublishVerifiedAssignmentEndpoint(recoveryCtx, bID, control.fingerB, idB, readyB.Version, viewB.Version, viewB.ValidUntil, state.EndpointRecord{Endpoint: endpointB}, evidenceB)
	if err != nil {
		t.Fatalf("republish destination readiness: %v", err)
	}
	t.Log("destination endpoint readiness restored")
	viewA, err = control.backend.ListBondNetworkView(recoveryCtx, aID, "api", control.atomA.Metadata.Generation)
	if err != nil {
		t.Fatal(err)
	}
	reqA.ViewVersion, reqA.ViewValidUntil = viewA.Version, viewA.ValidUntil
	reqA.Peers, reqA.DestinationEndpoints = linuxPeers(viewA, aID), linuxEndpoints(viewA)
	if err := providerA.UpdatePeers(recoveryCtx, reqA.Peers, reqA.ViewVersion); err != nil {
		t.Fatal(err)
	}
	evidenceA, err = providerA.Reconcile(recoveryCtx, reqA, evidenceA)
	if err != nil {
		t.Fatal(err)
	}
	_, err = control.backend.PublishVerifiedAssignmentEndpoint(recoveryCtx, aID, control.fingerA, idA, 1, viewA.Version, viewA.ValidUntil, state.EndpointRecord{Endpoint: endpointA}, evidenceA)
	if err != nil {
		t.Fatalf("publish source readiness after recovery: %v", err)
	}
	t.Log("source endpoint readiness restored")
	viewB, err = control.backend.ListBondNetworkViewForAssignment(recoveryCtx, bID, idB)
	if err != nil {
		t.Fatal(err)
	}
	reqB.ViewVersion, reqB.ViewValidUntil = viewB.Version, viewB.ValidUntil
	reqB.Peers, reqB.IngressRules = linuxPeers(viewB, bID), linuxIngress(viewB)
	if err := providerB.UpdatePeers(recoveryCtx, reqB.Peers, reqB.ViewVersion); err != nil {
		t.Fatal(err)
	}
	evidenceB, err = providerB.Reconcile(recoveryCtx, reqB, evidenceB)
	if err != nil {
		t.Fatal(err)
	}
	readyB, err = control.backend.PublishVerifiedAssignmentEndpoint(recoveryCtx, bID, control.fingerB, idB, readyB.Version, viewB.Version, viewB.ValidUntil, state.EndpointRecord{Endpoint: endpointB}, evidenceB)
	if err != nil {
		t.Fatalf("refresh destination readiness after source recovery: %v", err)
	}
	t.Log("destination ingress reconciled after source readiness")
	viewA, err = control.backend.ListBondNetworkView(recoveryCtx, aID, "api", control.atomA.Metadata.Generation)
	if err != nil {
		t.Fatal(err)
	}
	reqA.ViewVersion, reqA.ViewValidUntil = viewA.Version, viewA.ValidUntil
	reqA.Peers, reqA.DestinationEndpoints = linuxPeers(viewA, aID), linuxEndpoints(viewA)
	if err := providerA.UpdatePeers(recoveryCtx, reqA.Peers, reqA.ViewVersion); err != nil {
		t.Fatal(err)
	}
	evidenceA, err = providerA.Reconcile(recoveryCtx, reqA, evidenceA)
	if err != nil {
		t.Fatal(err)
	}
	assertEcho("after-quorum-recovery", true)
}

func waitUntilEtcdHealthy(ctx context.Context, store *state.EtcdStore) error {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, _, _, err := store.List(ctx, "nodes", "", 0, 1); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("Etcd quorum did not recover: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}
