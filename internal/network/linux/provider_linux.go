//go:build linux

// Package linux implements the native Linux Bond networking provider.
package linux

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	network "github.com/k18labs/atomik/internal/network"
)

var ErrNotFound = errors.New("network reservation not found")

type Config struct {
	NodeID             string
	UnderlayAddress    netip.Addr
	ListenPort         uint16
	OverlayCIDR        netip.Prefix
	StateDir           string
	NodePrivateKeyPath string
}

// StateStore must durably fence reservations before Prepare returns.
type StateStore interface {
	ReserveAddress(context.Context, network.AssignmentIdentity, netip.Addr, netip.Addr) error
	Address(network.AssignmentIdentity) (netip.Addr, error)
	Gateway(network.AssignmentIdentity) (netip.Addr, error)
	Reserve(context.Context, Reservation) error
	Get(network.AssignmentIdentity) (Reservation, error)
	MarkInstalled(context.Context, network.AssignmentIdentity, string, uint64) error
	Release(context.Context, network.AssignmentIdentity, int64) error
	Update(context.Context, Reservation, int64) error
	List(context.Context) ([]Reservation, error)
	Lock(context.Context) (func(), error)
}

type Reservation struct {
	Identity       network.AssignmentIdentity `json:"identity"`
	Request        network.InstallRequest     `json:"request"`
	Address        netip.Addr                 `json:"address"`
	Gateway        netip.Addr                 `json:"gateway"`
	Name           string                     `json:"name"`
	PolicyDigest   string                     `json:"policy_digest"`
	Installed      bool                       `json:"installed"`
	NamespaceInode uint64                     `json:"namespace_inode,omitempty"`
}

type KernelObject struct {
	Kind     string
	Name     string
	Identity network.AssignmentIdentity
	Owner    string
	Payload  any
}

type KernelOps interface {
	Apply(context.Context, KernelObject) error
	Inspect(context.Context, KernelObject) (KernelObject, bool, error)
	Delete(context.Context, KernelObject) error
	OpenNamespace(context.Context, network.AssignmentIdentity) (*os.File, error)
}

type Provider struct {
	config Config
	store  StateStore
	ops    KernelOps
	now    func() time.Time
}

func NewLinuxProvider(config Config, store StateStore, ops KernelOps) (*Provider, error) {
	if config.NodeID == "" || !config.UnderlayAddress.IsValid() || !config.UnderlayAddress.IsGlobalUnicast() || config.ListenPort == 0 || network.ValidateOverlayPrefix(config.OverlayCIDR) != nil || !filepath.IsAbs(config.StateDir) || store == nil {
		return nil, fmt.Errorf("%w: invalid Linux provider configuration", network.ErrInvalid)
	}
	if ops == nil {
		ops = NewKernelOps()
	}
	if config.NodePrivateKeyPath == "" {
		config.NodePrivateKeyPath = filepath.Join(config.StateDir, "wireguard.key")
	}
	if err := os.MkdirAll(config.StateDir, 0700); err != nil {
		return nil, fmt.Errorf("create private network state directory: %w", err)
	}
	stateInfo, err := os.Stat(config.StateDir)
	if err != nil {
		return nil, err
	}
	if !stateInfo.IsDir() || stateInfo.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("network state directory must be private (mode 0700)")
	}
	if err := ensurePrivateKey(config.NodePrivateKeyPath); err != nil {
		return nil, err
	}
	return &Provider{config: config, store: store, ops: ops, now: time.Now}, nil
}

func (p *Provider) Capabilities(context.Context) (network.ProviderCapabilities, error) {
	return network.ProviderCapabilities{ProviderVersion: network.SupportedBondProviderVersion, LinuxArchitectures: []string{"amd64", "arm64"}, Protocols: []domain.BondProtocol{domain.BondTCP, domain.BondUDP}, RequiredHostPrivileges: []string{"CAP_NET_ADMIN", "CAP_SYS_ADMIN", "WireGuard kernel support"}}, nil
}

func (p *Provider) PublicKey() (string, error) {
	key, err := LoadPrivateKey(p.config.NodePrivateKeyPath)
	if err != nil {
		return "", err
	}
	return key.PublicKey().String(), nil
}

// ReserveEndpoint selects a deterministic, durable node-local address before
// Task6 builds the immutable endpoint and InstallRequest.
func (p *Provider) ReserveEndpoint(ctx context.Context, id network.AssignmentIdentity) (netip.Addr, error) {
	if err := id.Validate(); err != nil {
		return netip.Addr{}, err
	}
	unlock, err := p.store.Lock(ctx)
	if err != nil {
		return netip.Addr{}, err
	}
	defer unlock()
	if address, err := p.store.Address(id); err == nil {
		return address, nil
	}
	hash := sha256.Sum256([]byte(identityKey(id)))
	hostBits := p.config.OverlayCIDR.Addr().BitLen() - p.config.OverlayCIDR.Bits()
	if hostBits < 2 {
		return netip.Addr{}, network.ErrInvalid
	}
	var start uint64
	for i := 0; i < 8; i++ {
		start = start<<8 | uint64(hash[i])
	}
	for attempt := uint64(0); attempt < 1<<20; attempt++ {
		offset := start + attempt + 1
		if hostBits < 64 {
			usable := (uint64(1) << uint(hostBits)) - 2
			offset = 1 + offset%usable
		}
		candidate := addAddress(p.config.OverlayCIDR.Addr(), offset)
		if !p.config.OverlayCIDR.Contains(candidate) {
			continue
		}
		gateway := gatewayAddress(id, p.config.OverlayCIDR.Addr().Is6(), attempt)
		if err := p.store.ReserveAddress(ctx, id, candidate, gateway); err == nil {
			return candidate, nil
		} else if !errors.Is(err, ErrAddressInUse) {
			return netip.Addr{}, err
		}
	}
	return netip.Addr{}, network.ErrUnavailable
}

func (p *Provider) Prepare(ctx context.Context, request network.InstallRequest) (network.PreparedNetwork, error) {
	if err := request.Validate(); err != nil {
		return network.PreparedNetwork{}, err
	}
	if request.NodeID != p.config.NodeID {
		return network.PreparedNetwork{}, network.ErrIdentityMismatch
	}
	if err := ctx.Err(); err != nil {
		return network.PreparedNetwork{}, err
	}
	unlock, lockErr := p.store.Lock(ctx)
	if lockErr != nil {
		return network.PreparedNetwork{}, lockErr
	}
	defer unlock()
	digest, err := network.PolicyDigest(request)
	if err != nil {
		return network.PreparedNetwork{}, err
	}
	if !p.config.OverlayCIDR.Contains(request.LocalEndpoint.OverlayAddress) {
		return network.PreparedNetwork{}, fmt.Errorf("%w: local overlay endpoint is outside this node allocation", network.ErrInvalid)
	}
	for _, peer := range request.Peers {
		if p.config.OverlayCIDR.Overlaps(peer.OverlayCIDR) {
			return network.PreparedNetwork{}, fmt.Errorf("%w: local and peer overlay allocations overlap", network.ErrInvalid)
		}
	}
	gateway, err := p.store.Gateway(request.Identity)
	if err != nil {
		return network.PreparedNetwork{}, fmt.Errorf("reserve gateway through ReserveEndpoint first: %w", err)
	}
	reservation := Reservation{Identity: request.Identity, Request: request, Address: request.LocalEndpoint.OverlayAddress, Gateway: gateway, Name: OpaqueName("ns", request.Identity), PolicyDigest: digest}
	if err := p.store.Reserve(ctx, reservation); err != nil {
		return network.PreparedNetwork{}, err
	}
	return network.PreparedNetwork{Launch: &launchTarget{provider: p, identity: request.Identity, namespacePath: filepath.Join("/var/run/netns", reservation.Name), resolverPath: filepath.Join(p.config.StateDir, "resolvers", OpaqueName("dns", request.Identity)+".conf")}}, nil
}

func (p *Provider) Install(ctx context.Context, prepared network.PreparedNetwork) (network.Evidence, error) {
	target, ok := prepared.Launch.(*launchTarget)
	if !ok || target.provider != p {
		return network.Evidence{}, fmt.Errorf("%w: launch target is not provider-owned", network.ErrInvalid)
	}
	unlock, err := p.store.Lock(ctx)
	if err != nil {
		return network.Evidence{}, err
	}
	defer unlock()
	reservation, err := p.store.Get(target.identity)
	if err != nil {
		return network.Evidence{}, err
	}
	plan, err := BuildPlan(reservation.Request)
	if err != nil {
		return network.Evidence{}, err
	}
	reservations, err := p.store.List(ctx)
	if err != nil {
		return network.Evidence{}, err
	}
	peers, err := peerUnion(reservations, nil)
	if err != nil {
		return network.Evidence{}, err
	}
	objects := installationObjects(p.config, reservation, plan)
	for i := range objects {
		if objects[i].Kind == "wireguard" {
			objects[i] = p.nodeWireGuardObject(reservation.Identity, peers)
		}
	}
	for _, object := range objects {
		if err := p.ops.Apply(ctx, object); err != nil {
			return network.Evidence{}, p.rollback(ctx, reservation, objects, err)
		}
	}
	var namespaceInode uint64
	for _, object := range objects {
		actual, exists, err := p.ops.Inspect(ctx, object)
		if err != nil || !exists || actual.Owner != object.Owner || actual.Identity != object.Identity {
			if err == nil {
				err = fmt.Errorf("kernel read-back mismatch for %s", object.Kind)
			}
			return network.Evidence{}, p.rollback(ctx, reservation, objects, err)
		}
		if object.Kind == "namespace" {
			namespaceInode = nsInode(actual)
		}
	}
	if namespaceInode == 0 {
		return network.Evidence{}, p.rollback(ctx, reservation, objects, fmt.Errorf("namespace inode read-back missing"))
	}
	if err := p.store.MarkInstalled(ctx, reservation.Identity, reservation.PolicyDigest, namespaceInode); err != nil {
		return network.Evidence{}, p.rollback(ctx, reservation, objects, err)
	}
	target.mu.Lock()
	target.installed = true
	target.namespaceInode = namespaceInode
	target.mu.Unlock()
	evidence := network.Evidence{ProviderVersion: network.SupportedBondProviderVersion, Identity: reservation.Identity, NamespaceInode: target.namespaceInode, WorkloadAddress: reservation.Address, OverlayAddress: reservation.Request.LocalEndpoint.OverlayAddress, PolicyDigest: reservation.PolicyDigest, ViewVersion: reservation.Request.ViewVersion, VerifiedAt: p.now().UTC()}
	return evidence, nil
}

// Reconcile atomically replaces a complete assignment view while retaining its
// exact fenced namespace and address. The previous view remains installed if
// any replacement step fails and restoration also fails closed.
func (p *Provider) Reconcile(ctx context.Context, request network.InstallRequest, previous network.Evidence) (network.Evidence, error) {
	unlock, lockErr := p.store.Lock(ctx)
	if lockErr != nil {
		return network.Evidence{}, lockErr
	}
	defer unlock()
	if err := previous.ValidateFor(request.Identity); err != nil {
		return network.Evidence{}, err
	}
	if previous.ProviderVersion != network.SupportedBondProviderVersion {
		return network.Evidence{}, network.ErrInvalid
	}
	old, err := p.store.Get(request.Identity)
	if err != nil {
		return network.Evidence{}, err
	}
	if old.PolicyDigest != previous.PolicyDigest || old.NamespaceInode != previous.NamespaceInode || !old.Installed {
		return network.Evidence{}, network.ErrIdentityMismatch
	}
	if err := request.Validate(); err != nil {
		return network.Evidence{}, err
	}
	if request.NodeID != p.config.NodeID || request.LocalEndpoint.OverlayAddress != old.Request.LocalEndpoint.OverlayAddress || request.ViewValidUntil.IsZero() || !p.now().Before(request.ViewValidUntil) {
		return network.Evidence{}, network.ErrInvalid
	}
	digest, err := network.PolicyDigest(request)
	if err != nil {
		return network.Evidence{}, err
	}
	if request.ViewVersion == old.Request.ViewVersion {
		if digest == old.PolicyDigest {
			return previous, nil
		}
		return network.Evidence{}, network.ErrIdentityMismatch
	}
	if request.ViewVersion < old.Request.ViewVersion {
		return network.Evidence{}, network.ErrIdentityMismatch
	}
	next := old
	next.Request = request
	next.PolicyDigest = digest
	if err := p.store.Update(ctx, next, old.Request.ViewVersion); err != nil {
		return network.Evidence{}, err
	}
	if err := p.applyObjects(ctx, next); err != nil {
		restoreErr := p.store.Update(ctx, old, request.ViewVersion)
		if restoreErr == nil {
			restoreErr = p.applyObjects(ctx, old)
		}
		if restoreErr != nil {
			return network.Evidence{}, fmt.Errorf("reconcile failed (%v), restoring prior fenced policy failed: %w", err, restoreErr)
		}
		return network.Evidence{}, err
	}
	return network.Evidence{ProviderVersion: network.SupportedBondProviderVersion, Identity: request.Identity, NamespaceInode: old.NamespaceInode, WorkloadAddress: old.Address, OverlayAddress: request.LocalEndpoint.OverlayAddress, PolicyDigest: digest, ViewVersion: request.ViewVersion, VerifiedAt: p.now().UTC()}, nil
}

func (p *Provider) applyObjects(ctx context.Context, r Reservation) error {
	reservations, err := p.store.List(ctx)
	if err != nil {
		return err
	}
	peers, err := peerUnion(reservations, nil)
	if err != nil {
		return err
	}
	objects := installationObjects(p.config, r, mustPlan(r.Request))
	for i := range objects {
		if objects[i].Kind == "wireguard" {
			objects[i] = p.nodeWireGuardObject(r.Identity, peers)
		}
	}
	for _, object := range objects {
		if err := p.ops.Apply(ctx, object); err != nil {
			return err
		}
		actual, ok, err := p.ops.Inspect(ctx, object)
		if err != nil {
			return err
		}
		if !ok || actual.Owner != object.Owner || actual.Identity != object.Identity {
			return fmt.Errorf("kernel read-back mismatch for %s", object.Kind)
		}
	}
	return nil
}

func (p *Provider) Verify(ctx context.Context, request network.InstallRequest, evidence network.Evidence) (network.Evidence, error) {
	unlock, lockErr := p.store.Lock(ctx)
	if lockErr != nil {
		return network.Evidence{}, lockErr
	}
	defer unlock()
	if err := evidence.ValidateFor(request.Identity); err != nil {
		return network.Evidence{}, err
	}
	reservation, err := p.store.Get(request.Identity)
	if err != nil {
		return network.Evidence{}, err
	}
	if !reservationEvidenceMatches(reservation, evidence) {
		return network.Evidence{}, network.ErrIdentityMismatch
	}
	requestDigest, err := network.PolicyDigest(request)
	if err != nil {
		return network.Evidence{}, err
	}
	if requestDigest != reservation.PolicyDigest {
		return network.Evidence{}, network.ErrIdentityMismatch
	}
	objects := installationObjects(p.config, reservation, mustPlan(reservation.Request))
	reservations, err := p.store.List(ctx)
	if err != nil {
		return network.Evidence{}, err
	}
	peers, err := peerUnion(reservations, nil)
	if err != nil {
		return network.Evidence{}, err
	}
	for i := range objects {
		if objects[i].Kind == "wireguard" {
			objects[i] = p.nodeWireGuardObject(reservation.Identity, peers)
		}
	}
	for _, obj := range objects {
		actual, ok, err := p.ops.Inspect(ctx, obj)
		if err != nil {
			return network.Evidence{}, err
		}
		if !ok || actual.Owner != obj.Owner || actual.Identity != obj.Identity {
			return network.Evidence{}, network.ErrUnavailable
		}
	}
	return evidence, nil
}
func (p *Provider) Recover(ctx context.Context, request network.InstallRequest, evidence network.Evidence) (network.PreparedNetwork, network.Evidence, error) {
	if _, err := p.Verify(ctx, request, evidence); err != nil {
		return network.PreparedNetwork{}, network.Evidence{}, err
	}
	target := &launchTarget{provider: p, identity: request.Identity, installed: true, namespaceInode: evidence.NamespaceInode, namespacePath: filepath.Join("/var/run/netns", OpaqueName("ns", request.Identity)), resolverPath: filepath.Join(p.config.StateDir, "resolvers", OpaqueName("dns", request.Identity)+".conf")}
	return network.PreparedNetwork{Launch: target}, evidence, nil
}
func (p *Provider) Withdraw(ctx context.Context, id network.AssignmentIdentity, evidence network.Evidence) error {
	unlock, lockErr := p.store.Lock(ctx)
	if lockErr != nil {
		return lockErr
	}
	defer unlock()
	if err := evidence.ValidateFor(id); err != nil {
		return err
	}
	reservation, err := p.store.Get(id)
	if err != nil {
		return err
	}
	if !reservationEvidenceMatches(reservation, evidence) {
		return network.ErrIdentityMismatch
	}
	for _, object := range installationObjects(p.config, reservation, mustPlan(reservation.Request)) {
		if object.Kind == "dns" {
			return p.ops.Delete(ctx, object)
		}
	}
	return nil
}
func (p *Provider) Remove(ctx context.Context, id network.AssignmentIdentity, evidence network.Evidence) error {
	unlock, lockErr := p.store.Lock(ctx)
	if lockErr != nil {
		return lockErr
	}
	defer unlock()
	if err := evidence.ValidateFor(id); err != nil {
		return err
	}
	reservation, err := p.store.Get(id)
	if err != nil {
		return err
	}
	if !reservationEvidenceMatches(reservation, evidence) {
		return network.ErrIdentityMismatch
	}
	objects := installationObjects(p.config, reservation, mustPlan(reservation.Request))
	for i := len(objects) - 1; i >= 0; i-- {
		if objects[i].Kind == "wireguard" {
			continue
		}
		actual, ok, err := p.ops.Inspect(ctx, objects[i])
		if err != nil {
			return err
		}
		if ok && (actual.Owner != objects[i].Owner || actual.Identity != id) {
			return network.ErrIdentityMismatch
		}
		if ok {
			if err := p.ops.Delete(ctx, objects[i]); err != nil {
				return err
			}
		}
	}
	if err := p.syncPeers(ctx, &id); err != nil {
		return err
	}
	return p.store.Release(ctx, id, id.FencingEpoch)
}

func reservationEvidenceMatches(r Reservation, e network.Evidence) bool {
	return r.Installed && e.ProviderVersion == network.SupportedBondProviderVersion && e.Identity == r.Identity && e.PolicyDigest == r.PolicyDigest && e.NamespaceInode == r.NamespaceInode && e.WorkloadAddress == r.Address && e.OverlayAddress == r.Request.LocalEndpoint.OverlayAddress && e.ViewVersion == r.Request.ViewVersion
}

func (p *Provider) nodeWireGuardObject(id network.AssignmentIdentity, peers []network.NodePeer) KernelObject {
	return KernelObject{Kind: "wireguard", Name: "akwg0", Identity: network.AssignmentIdentity{}, Owner: "atomik-node:" + p.config.NodeID, Payload: peerConfig{Underlay: p.config.UnderlayAddress, Port: p.config.ListenPort, Overlay: p.config.OverlayCIDR, PrivateKeyPath: p.config.NodePrivateKeyPath, Peers: peers}}
}
func (p *Provider) syncPeers(ctx context.Context, exclude *network.AssignmentIdentity) error {
	reservations, err := p.store.List(ctx)
	if err != nil {
		return err
	}
	peers, err := peerUnion(reservations, exclude)
	if err != nil {
		return err
	}
	id := network.AssignmentIdentity{}
	for _, r := range reservations {
		if exclude == nil || r.Identity != *exclude {
			id = r.Identity
			break
		}
	}
	return p.ops.Apply(ctx, p.nodeWireGuardObject(id, peers))
}
func peerUnion(reservations []Reservation, exclude *network.AssignmentIdentity) ([]network.NodePeer, error) {
	byNode := map[string]network.NodePeer{}
	for _, r := range reservations {
		if exclude != nil && r.Identity == *exclude {
			continue
		}
		for _, peer := range r.Request.Peers {
			if old, ok := byNode[peer.NodeID]; ok && old != peer {
				return nil, fmt.Errorf("conflicting peer configuration for node %s", peer.NodeID)
			}
			byNode[peer.NodeID] = peer
		}
	}
	out := make([]network.NodePeer, 0, len(byNode))
	for _, peer := range byNode {
		out = append(out, peer)
	}
	slices.SortFunc(out, func(a, b network.NodePeer) int { return strings.Compare(a.NodeID, b.NodeID) })
	return out, nil
}

func (p *Provider) rollback(ctx context.Context, r Reservation, objects []KernelObject, cause error) error {
	clean := true
	for i := len(objects) - 1; i >= 0; i-- {
		if objects[i].Kind == "wireguard" {
			continue
		}
		actual, ok, err := p.ops.Inspect(ctx, objects[i])
		if err == nil && !ok {
			continue
		}
		if err == nil && ok && (actual.Owner != objects[i].Owner || actual.Identity != r.Identity) {
			clean = false
			continue
		}
		if err == nil && ok {
			if err := p.ops.Delete(ctx, objects[i]); err != nil {
				clean = false
			}
		} else if err != nil {
			clean = false
		}
	}
	if clean {
		if err := p.syncPeers(ctx, &r.Identity); err != nil {
			clean = false
			cause = errors.Join(cause, err)
		}
	}
	if clean {
		if err := p.store.Release(ctx, r.Identity, r.Identity.FencingEpoch); err != nil {
			cause = errors.Join(cause, err)
		}
	}
	return fmt.Errorf("install Bond network: %w", cause)
}
func gatewayAddress(id network.AssignmentIdentity, ipv6 bool, attempt uint64) netip.Addr {
	sum := sha256.Sum256([]byte(identityKey(id)))
	if ipv6 {
		var address [16]byte
		address[0] = 0xfe
		address[1] = 0x80
		copy(address[8:], sum[:8])
		for i := 15; i >= 8 && attempt > 0; i-- {
			value := uint64(address[i]) + attempt
			address[i] = byte(value)
			attempt = value >> 8
		}
		address[15] |= 1
		return netip.AddrFrom16(address)
	}
	value := uint64(sum[0])<<8 | uint64(sum[1])
	value = (value+attempt)%65535 + 1
	return netip.AddrFrom4([4]byte{169, 254, byte(value >> 8), byte(value) | 1})
}
func identityKey(i network.AssignmentIdentity) string {
	return fmt.Sprintf("%s/%d/%d/%s/%d", i.AtomID, i.Generation, i.Replica, i.AssignmentID, i.FencingEpoch)
}
func ownerToken(i network.AssignmentIdentity) string {
	s := sha256.Sum256([]byte(identityKey(i)))
	return "atomik:" + hex.EncodeToString(s[:16])
}
func OpaqueName(prefix string, i network.AssignmentIdentity) string {
	s := sha256.Sum256([]byte(identityKey(i)))
	return "ak" + prefix + hex.EncodeToString(s[:5])
}
func addAddress(base netip.Addr, offset uint64) netip.Addr {
	if base.Is4() {
		b := base.As4()
		n := uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3])
		n += offset
		return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
	}
	b := base.As16()
	for i := 15; i >= 0 && offset > 0; i-- {
		sum := uint64(b[i]) + offset
		b[i] = byte(sum)
		offset = sum >> 8
	}
	return netip.AddrFrom16(b)
}
func objectByKind(objects []KernelObject, kind string) KernelObject {
	for _, o := range objects {
		if o.Kind == kind {
			return o
		}
	}
	return KernelObject{}
}
func nsInode(o KernelObject) uint64 {
	if v, ok := o.Payload.(uint64); ok {
		return v
	}
	return 0
}
func mustPlan(r network.InstallRequest) Plan { p, _ := BuildPlan(r); return p }
func (p *Provider) String() string           { return "atomik-linux-provider:" + p.config.NodeID }

type launchTarget struct {
	provider       *Provider
	identity       network.AssignmentIdentity
	namespacePath  string
	resolverPath   string
	mu             sync.Mutex
	installed      bool
	namespaceInode uint64
}

func (t *launchTarget) OpenNamespace() (*os.File, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.installed {
		return nil, fmt.Errorf("%w: namespace is not installed and verified", network.ErrUnavailable)
	}
	reservation, err := t.provider.store.Get(t.identity)
	if err != nil {
		return nil, err
	}
	object := KernelObject{Kind: "namespace", Name: reservation.Name, Identity: t.identity, Owner: ownerToken(t.identity)}
	actual, ok, err := t.provider.ops.Inspect(context.Background(), object)
	if err != nil {
		return nil, err
	}
	if !ok || nsInode(actual) != t.namespaceInode {
		return nil, network.ErrIdentityMismatch
	}
	return t.provider.ops.OpenNamespace(context.Background(), t.identity)
}

func (t *launchTarget) OpenResolverConfig() (*os.File, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.installed {
		return nil, fmt.Errorf("%w: resolver is not installed and verified", network.ErrUnavailable)
	}
	reservation, err := t.provider.store.Get(t.identity)
	if err != nil {
		return nil, err
	}
	var object KernelObject
	for _, candidate := range installationObjects(t.provider.config, reservation, mustPlan(reservation.Request)) {
		if candidate.Kind == "dns" {
			object = candidate
			break
		}
	}
	actual, ok, err := t.provider.ops.Inspect(context.Background(), object)
	if err != nil {
		return nil, err
	}
	if !ok || actual.Owner != object.Owner || actual.Identity != object.Identity {
		return nil, network.ErrUnavailable
	}
	return os.Open(t.resolverPath)
}
