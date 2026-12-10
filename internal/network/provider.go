package network

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"time"

	"github.com/k18labs/atomik/internal/domain"
)

const (
	SupportedBondProviderVersion = "atomik/linux-v1"
	ProviderClockSkewTolerance   = 2 * time.Minute
)

var (
	ErrInvalid          = errors.New("invalid network input")
	ErrIdentityMismatch = errors.New("network identity mismatch")
	ErrUnavailable      = errors.New("network provider unavailable")
)

type Config struct {
	NodeID          string
	UnderlayAddress netip.Addr
	ListenPort      uint16
	OverlayCIDR     netip.Prefix
	StateDir        string
}

// ProviderCapabilities describes host requirements and supported features.
type ProviderCapabilities struct {
	ProviderVersion        string
	LinuxArchitectures     []string
	Protocols              []domain.BondProtocol
	RequiredHostPrivileges []string
}

// AssignmentIdentity identifies one fenced replica, including its exact epoch.
type AssignmentIdentity struct {
	AtomID       string `json:"atom_id"`
	Generation   int64  `json:"generation"`
	Replica      int    `json:"replica"`
	AssignmentID string `json:"assignment_id"`
	FencingEpoch int64  `json:"fencing_epoch"`
}

var (
	idPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	digestPattern  = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	versionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9./_+-]{0,127}$`)
)

func (id AssignmentIdentity) Validate() error {
	if !idPattern.MatchString(id.AtomID) || !idPattern.MatchString(id.AssignmentID) {
		return fmt.Errorf("%w: invalid atom or assignment ID", ErrInvalid)
	}
	if id.Generation < 1 || id.Replica < 0 || id.FencingEpoch < 1 {
		return fmt.Errorf("%w: invalid assignment generation, replica or fencing epoch", ErrInvalid)
	}
	return nil
}

// Endpoint identifies the overlay address of one assignment on its enrolled node.
type Endpoint struct {
	Identity       AssignmentIdentity     `json:"identity"`
	Service        domain.ServiceIdentity `json:"service"`
	NodeID         string                 `json:"node_id"`
	OverlayAddress netip.Addr             `json:"overlay_address"`
}

func (e Endpoint) Validate() error {
	if err := e.Identity.Validate(); err != nil {
		return err
	}
	if !domain.ValidServiceName(e.Service.Namespace) || !domain.ValidServiceName(e.Service.Name) ||
		!idPattern.MatchString(e.NodeID) || !validAddress(e.OverlayAddress) {
		return fmt.Errorf("%w: invalid endpoint service, node or address", ErrInvalid)
	}
	return nil
}

func validAddress(address netip.Addr) bool {
	return address.IsGlobalUnicast() && !address.Is4In6() && address.Zone() == ""
}

// InstallRequest carries the immutable desired spec and one authorized network
// view. The caller and provider must reject versions older than their last view.
type InstallRequest struct {
	Spec                 domain.AtomSpec
	Identity             AssignmentIdentity
	NodeID               string
	LocalEndpoint        Endpoint
	DestinationEndpoints []Endpoint
	IngressRules         []IngressRule
	Peers                []NodePeer
	ViewVersion          int64
	ViewValidUntil       time.Time
}

// IngressRule authorizes one exact live source assignment to connect to this
// workload. Rules are derived from authenticated destination-scoped state.
type IngressRule struct {
	Source     Endpoint            `json:"source"`
	Protocol   domain.BondProtocol `json:"protocol"`
	Ports      []uint16            `json:"ports"`
	ValidUntil time.Time           `json:"valid_until"`
}

// NodePeer is the authenticated, public-only WireGuard configuration from a
// versioned Bond network view. Private keys must never be represented here.
type NodePeer struct {
	NodeID          string       `json:"node_id"`
	UnderlayAddress netip.Addr   `json:"underlay_address"`
	ListenPort      uint16       `json:"listen_port"`
	OverlayCIDR     netip.Prefix `json:"overlay_cidr"`
	PublicKey       string       `json:"public_key"`
}

func (p NodePeer) Validate(localNodeID string, localAddress netip.Addr) error {
	decoded, err := base64.StdEncoding.DecodeString(p.PublicKey)
	if err != nil || len(decoded) != 32 || allZero(decoded) || base64.StdEncoding.EncodeToString(decoded) != p.PublicKey {
		return fmt.Errorf("%w: invalid WireGuard peer public key", ErrInvalid)
	}
	if !idPattern.MatchString(p.NodeID) || p.NodeID == localNodeID || !validAddress(p.UnderlayAddress) || p.ListenPort == 0 {
		return fmt.Errorf("%w: invalid WireGuard peer node, address or port", ErrInvalid)
	}
	if err := ValidateOverlayPrefix(p.OverlayCIDR); err != nil {
		return err
	}
	if p.OverlayCIDR.Contains(localAddress) {
		return fmt.Errorf("%w: peer overlay overlaps the local endpoint", ErrInvalid)
	}
	return nil
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func (r InstallRequest) Validate() error {
	_, _, err := r.policy(false)
	return err
}

// ValidateForReconcile permits unresolved required destinations so a running
// assignment can replace stale grants with an empty, default-drop policy.
// Initial preparation and launch must continue to use Validate.
func (r InstallRequest) ValidateForReconcile() error {
	_, _, err := r.policy(true)
	return err
}

type policyKey struct {
	Service  domain.ServiceIdentity
	Protocol domain.BondProtocol
}

type policyRule struct {
	Service  domain.ServiceIdentity `json:"service"`
	Protocol domain.BondProtocol    `json:"protocol"`
	Ports    []uint16               `json:"ports"`
}

func (r InstallRequest) policy(allowUnresolved bool) (map[policyKey]map[uint16]struct{}, map[string]Endpoint, error) {
	if r.Spec.Runtime != domain.RuntimeNative {
		return nil, nil, fmt.Errorf("%w: Bonds require the native runtime", ErrInvalid)
	}
	if r.Spec.Network.Public {
		return nil, nil, fmt.Errorf("%w: Bonds do not support public exposure", ErrInvalid)
	}
	if err := r.Identity.Validate(); err != nil {
		return nil, nil, err
	}
	if err := r.LocalEndpoint.Validate(); err != nil {
		return nil, nil, fmt.Errorf("local endpoint: %w", err)
	}
	source := r.Spec.ServiceIdentity()
	if r.LocalEndpoint.Identity != r.Identity || r.LocalEndpoint.NodeID != r.NodeID || r.LocalEndpoint.Service != source {
		return nil, nil, fmt.Errorf("%w: local endpoint does not identify the requesting assignment, service and node", ErrIdentityMismatch)
	}
	if r.Identity.Replica >= r.Spec.Replicas || r.ViewVersion < 1 {
		return nil, nil, fmt.Errorf("%w: invalid replica or network-view version", ErrInvalid)
	}

	portsByRule := make(map[policyKey]map[uint16]struct{})
	destinations := make(map[domain.ServiceIdentity]bool)
	for index, bond := range r.Spec.Network.Bonds {
		service, protocol, err := bond.ValidateFor(source)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: bond %d: %w", ErrInvalid, index, err)
		}
		destinations[service] = false
		key := policyKey{Service: service, Protocol: protocol}
		ports := portsByRule[key]
		if ports == nil {
			ports = make(map[uint16]struct{})
			portsByRule[key] = ports
		}
		for _, port := range bond.Ports {
			ports[port] = struct{}{}
		}
	}

	endpoints := make(map[string]Endpoint, len(r.DestinationEndpoints))
	byAddress := map[netip.Addr]Endpoint{r.LocalEndpoint.OverlayAddress: r.LocalEndpoint}
	for _, endpoint := range r.DestinationEndpoints {
		if err := endpoint.Validate(); err != nil {
			return nil, nil, fmt.Errorf("destination endpoint: %w", err)
		}
		if _, authorized := destinations[endpoint.Service]; !authorized {
			return nil, nil, fmt.Errorf("%w: unauthorized destination service %s", ErrInvalid, endpoint.Service)
		}
		id := endpoint.Identity.AssignmentID
		if id == r.Identity.AssignmentID && endpoint != r.LocalEndpoint {
			return nil, nil, fmt.Errorf("%w: destination conflicts with the local assignment", ErrIdentityMismatch)
		}
		if existing, exists := endpoints[id]; exists && existing != endpoint {
			return nil, nil, fmt.Errorf("%w: conflicting destination assignment ID", ErrIdentityMismatch)
		}
		address := endpoint.OverlayAddress
		if existing, exists := byAddress[address]; exists && existing != endpoint {
			return nil, nil, fmt.Errorf("%w: conflicting destination address", ErrIdentityMismatch)
		}
		endpoints[id] = endpoint
		byAddress[address] = endpoint
		destinations[endpoint.Service] = true
	}
	for service, found := range destinations {
		if !found && !allowUnresolved {
			return nil, nil, fmt.Errorf("%w: missing endpoint for %s", ErrInvalid, service)
		}
	}
	for _, ingress := range r.IngressRules {
		if err := ingress.Source.Validate(); err != nil || ingress.Source.Identity == r.Identity ||
			(ingress.Protocol != domain.BondTCP && ingress.Protocol != domain.BondUDP) || len(ingress.Ports) == 0 || ingress.ValidUntil.IsZero() ||
			!r.ViewValidUntil.IsZero() && ingress.ValidUntil.After(r.ViewValidUntil) {
			return nil, nil, fmt.Errorf("%w: invalid or unbounded ingress authorization", ErrInvalid)
		}
		for _, port := range ingress.Ports {
			if port == 0 {
				return nil, nil, fmt.Errorf("%w: ingress port 0 is invalid", ErrInvalid)
			}
		}
	}
	peerByNode := make(map[string]NodePeer, len(r.Peers))
	peerByKey := make(map[string]string, len(r.Peers))
	for _, peer := range r.Peers {
		if err := peer.Validate(r.NodeID, r.LocalEndpoint.OverlayAddress); err != nil {
			return nil, nil, err
		}
		if old, exists := peerByNode[peer.NodeID]; exists {
			if old != peer {
				return nil, nil, fmt.Errorf("%w: conflicting peer node", ErrIdentityMismatch)
			}
			return nil, nil, fmt.Errorf("%w: duplicate peer node", ErrInvalid)
		}
		if oldNode, exists := peerByKey[peer.PublicKey]; exists && oldNode != peer.NodeID {
			return nil, nil, fmt.Errorf("%w: one WireGuard public key identifies multiple nodes", ErrIdentityMismatch)
		}
		for _, old := range peerByNode {
			if old.OverlayCIDR.Overlaps(peer.OverlayCIDR) {
				return nil, nil, fmt.Errorf("%w: peer overlay prefixes overlap", ErrInvalid)
			}
		}
		peerByNode[peer.NodeID] = peer
		peerByKey[peer.PublicKey] = peer.NodeID
	}
	for _, endpoint := range endpoints {
		if endpoint.NodeID != r.NodeID {
			peer, ok := peerByNode[endpoint.NodeID]
			if !ok || !peer.OverlayCIDR.Contains(endpoint.OverlayAddress) {
				return nil, nil, fmt.Errorf("%w: destination endpoint has no matching authorized peer", ErrInvalid)
			}
		}
	}
	for _, ingress := range r.IngressRules {
		if ingress.Source.NodeID != r.NodeID {
			peer, ok := peerByNode[ingress.Source.NodeID]
			if !ok || !peer.OverlayCIDR.Contains(ingress.Source.OverlayAddress) {
				return nil, nil, fmt.Errorf("%w: ingress source has no matching authorized peer", ErrInvalid)
			}
		}
	}
	return portsByRule, endpoints, nil
}

// PolicyDigest hashes the normalized rules and exact resolved endpoints. The
// view version is recorded separately so an unchanged policy retains its digest.
func PolicyDigest(request InstallRequest) (string, error) {
	portsByRule, endpoints, err := request.policy(true)
	if err != nil {
		return "", err
	}
	rules := make([]policyRule, 0, len(portsByRule))
	for key, ports := range portsByRule {
		rule := policyRule{Service: key.Service, Protocol: key.Protocol, Ports: make([]uint16, 0, len(ports))}
		for port := range ports {
			rule.Ports = append(rule.Ports, port)
		}
		slices.Sort(rule.Ports)
		rules = append(rules, rule)
	}
	slices.SortFunc(rules, func(a, b policyRule) int {
		return cmp.Or(
			cmp.Compare(a.Service.Namespace, b.Service.Namespace),
			cmp.Compare(a.Service.Name, b.Service.Name),
			cmp.Compare(a.Protocol, b.Protocol),
		)
	})
	ids := make([]string, 0, len(endpoints))
	for id := range endpoints {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	destinations := make([]Endpoint, 0, len(endpoints))
	for _, id := range ids {
		destinations = append(destinations, endpoints[id])
	}
	peers := slices.Clone(request.Peers)
	slices.SortFunc(peers, func(a, b NodePeer) int { return cmp.Compare(a.NodeID, b.NodeID) })
	ingress := slices.Clone(request.IngressRules)
	slices.SortFunc(ingress, func(a, b IngressRule) int {
		return cmp.Or(cmp.Compare(a.Source.Identity.AssignmentID, b.Source.Identity.AssignmentID), cmp.Compare(a.Protocol, b.Protocol))
	})
	payload, err := json.Marshal(struct {
		Version      int
		Local        Endpoint
		Rules        []policyRule
		Destinations []Endpoint
		Peers        []NodePeer
		IngressRules []IngressRule
	}{Version: 3, Local: request.LocalEndpoint, Rules: rules, Destinations: destinations, Peers: peers, IngressRules: ingress})
	if err != nil {
		return "", fmt.Errorf("encode network policy: %w", err)
	}
	sum := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// Evidence records the provider's verification of one installed assignment.
type Evidence struct {
	ProviderVersion string             `json:"provider_version"`
	Identity        AssignmentIdentity `json:"identity"`
	NamespaceInode  uint64             `json:"namespace_inode"`
	WorkloadAddress netip.Addr         `json:"workload_address"`
	OverlayAddress  netip.Addr         `json:"overlay_address"`
	PolicyDigest    string             `json:"policy_digest"`
	ViewVersion     int64              `json:"view_version"`
	VerifiedAt      time.Time          `json:"verified_at"`
}

// Equal compares provider evidence across serialization boundaries. JSON
// round trips preserve the timestamp instant but discard time.Time monotonic
// metadata, so VerifiedAt must use Equal instead of struct comparison.
func (e Evidence) Equal(other Evidence) bool {
	if !e.VerifiedAt.Equal(other.VerifiedAt) {
		return false
	}
	e.VerifiedAt, other.VerifiedAt = time.Time{}, time.Time{}
	return e == other
}

// ValidateFor checks the evidence structure and its exact assignment binding.
func (e Evidence) ValidateFor(identity AssignmentIdentity) error {
	if err := identity.Validate(); err != nil {
		return err
	}
	if e.Identity != identity {
		return fmt.Errorf("%w: evidence identifies another assignment or epoch", ErrIdentityMismatch)
	}
	if !versionPattern.MatchString(e.ProviderVersion) || e.NamespaceInode == 0 || !validAddress(e.WorkloadAddress) ||
		!validAddress(e.OverlayAddress) || !digestPattern.MatchString(e.PolicyDigest) ||
		e.ViewVersion < 1 || e.VerifiedAt.IsZero() {
		return fmt.Errorf("%w: incomplete or malformed assignment network evidence", ErrInvalid)
	}
	return nil
}

// NetworkLaunch gives the runtime access to a provider-owned namespace after
// installation and verification. The caller owns and closes the returned handle.
type NetworkLaunch interface {
	OpenNamespace() (*os.File, error)
	OpenResolverConfig() (*os.File, error)
}

// PreparedNetwork carries an opaque launch target owned by the provider.
type PreparedNetwork struct {
	Launch NetworkLaunch
}

// Provider manages network state without owning workload process lifecycle.
type Provider interface {
	Capabilities(context.Context) (ProviderCapabilities, error)
	PublicKey() (string, error)
	CheckHealth(context.Context, AssignmentIdentity, domain.HealthCheck, bool, []string) error
	ReserveEndpoint(context.Context, AssignmentIdentity) (netip.Addr, error)
	Prepare(context.Context, InstallRequest) (PreparedNetwork, error)
	Install(context.Context, PreparedNetwork) (Evidence, error)
	Reconcile(context.Context, InstallRequest, Evidence) (Evidence, error)
	Verify(context.Context, InstallRequest, Evidence) (Evidence, error)
	Recover(context.Context, InstallRequest, Evidence) (PreparedNetwork, Evidence, error)
	Withdraw(context.Context, AssignmentIdentity, Evidence) error
	Remove(context.Context, AssignmentIdentity, Evidence) error
}
