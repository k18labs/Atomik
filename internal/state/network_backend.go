package state

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/network"
	clientv3 "go.etcd.io/etcd/client/v3"
)

var ErrBondOverlayOverlap = errors.New("node overlay allocation overlaps another enrolled node")

// NodeOverlay is the public, enrolled-node peer configuration. Private keys
// are never represented in state records.
type NodeOverlay struct {
	NodeID          string       `json:"node_id"`
	Version         int64        `json:"version"`
	UnderlayAddress netip.Addr   `json:"underlay_address"`
	ListenPort      uint16       `json:"listen_port"`
	OverlayCIDR     netip.Prefix `json:"overlay_cidr"`
	PublicKey       string       `json:"public_key"`
	UpdatedAt       time.Time    `json:"updated_at"`
}

// EndpointRecord is a health-gated, fenced workload endpoint publication.
type EndpointRecord struct {
	Endpoint    network.Endpoint `json:"endpoint"`
	Ready       bool             `json:"ready"`
	Version     int64            `json:"version"`
	PublishedAt time.Time        `json:"published_at"`
}

// BondNetworkView contains only peer records needed to route authorized,
// ready Bond destinations for one source workload.
type BondNetworkView struct {
	Version   int64            `json:"version"`
	Peers     []NodeOverlay    `json:"peers"`
	Endpoints []EndpointRecord `json:"endpoints"`
}

// BondNetworkBackend stores the authenticated peer and endpoint state used by
// the distributed Bond control plane.
type BondNetworkBackend interface {
	PublishNodeOverlay(context.Context, string, string, int64, NodeOverlay) (NodeOverlay, error)
	PublishAssignmentEndpoint(context.Context, string, string, network.AssignmentIdentity, int64, EndpointRecord) (EndpointRecord, error)
	WithdrawAssignmentEndpoint(context.Context, string, string, network.AssignmentIdentity) error
	ListBondNetworkView(context.Context, string, string, int64) (BondNetworkView, error)
}

var _ BondNetworkBackend = (*Store)(nil)
var _ BondNetworkBackend = (*EtcdAtomBackend)(nil)

type etcdBondNetworkVersion struct {
	Version int64 `json:"version"`
}

func etcdBondNetworkVersionKey() string { key, _ := etcdKey("bond-network-meta", "global"); return key }

func etcdBondNodeOverlayKey(nodeID string) string {
	key, _ := etcdKey("bond-node-overlays", nodeID)
	return key
}
func etcdBondEndpointKey(assignmentID string) string {
	key, _ := etcdKey("bond-assignment-endpoints", assignmentID)
	return key
}

func readEtcdBondVersion(ctx context.Context, store *EtcdStore) (etcdBondNetworkVersion, int64, bool, error) {
	data, revision, exists, err := store.Get(ctx, etcdBondNetworkVersionKey())
	if err != nil || !exists {
		return etcdBondNetworkVersion{}, revision, exists, err
	}
	var version etcdBondNetworkVersion
	if err := decodeEtcdValue(data, "bond_network_version", &version); err != nil {
		return version, 0, false, err
	}
	if version.Version < 0 {
		return version, 0, false, fmt.Errorf("%w: invalid Bond network version", errInvalidEtcdEncoding)
	}
	return version, revision, true, nil
}

func listEtcdBondRecords[T any](ctx context.Context, store *EtcdStore, collection, kind string) ([]T, error) {
	prefix, err := etcdCollectionPrefix(collection)
	if err != nil {
		return nil, err
	}
	var result []T
	var revision int64
	startAfter := ""
	for {
		page, pageRevision, more, err := store.List(ctx, prefix, startAfter, revision, maxEtcdPageEntries)
		if err != nil {
			return nil, err
		}
		if revision == 0 {
			revision = pageRevision
		} else if revision != pageRevision {
			return nil, ErrEtcdReadUnstable
		}
		for _, item := range page {
			var value T
			if err := decodeEtcdValue(item.Value, kind, &value); err != nil {
				return nil, err
			}
			result = append(result, value)
			startAfter = item.Key
		}
		if !more {
			return result, nil
		}
	}
}

func authorizeEtcdNetworkNode(ctx context.Context, store *EtcdStore, nodeID, fingerprint string) (NodeRecord, EtcdKV, EtcdKV, error) {
	nodeKey, err := etcdKey("nodes", nodeID)
	if err != nil {
		return NodeRecord{}, EtcdKV{}, EtcdKV{}, err
	}
	fingerprintKey, err := etcdKey("node-fingerprints", fingerprint)
	if err != nil {
		return NodeRecord{}, EtcdKV{}, EtcdKV{}, err
	}
	values, _, err := store.GetMany(ctx, nodeKey, fingerprintKey)
	if err != nil {
		return NodeRecord{}, EtcdKV{}, EtcdKV{}, err
	}
	nodeKV, nodeExists := values[nodeKey]
	fingerprintKV, fingerprintExists := values[fingerprintKey]
	if !nodeExists || !fingerprintExists {
		return NodeRecord{}, nodeKV, fingerprintKV, ErrNodeUnauthorized
	}
	var node NodeRecord
	if err := decodeEtcdValue(nodeKV.Value, "node", &node); err != nil {
		return NodeRecord{}, nodeKV, fingerprintKV, err
	}
	var index etcdNodeFingerprintIndex
	if err := decodeEtcdValue(fingerprintKV.Value, "node_fingerprint_index", &index); err != nil {
		return NodeRecord{}, nodeKV, fingerprintKV, err
	}
	if node.ID != nodeID || node.Status != NodeStatusApproved || node.CertificateFingerprint != fingerprint || index.NodeID != nodeID {
		return NodeRecord{}, nodeKV, fingerprintKV, ErrNodeUnauthorized
	}
	return node, nodeKV, fingerprintKV, nil
}

func (b *EtcdAtomBackend) PublishNodeOverlay(ctx context.Context, nodeID, certificateFingerprint string, expectedVersion int64, overlay NodeOverlay) (NodeOverlay, error) {
	if ctx == nil || expectedVersion < 0 {
		return NodeOverlay{}, fmt.Errorf("%w: context and nonnegative expected overlay version are required", ErrInvalid)
	}
	if err := validateNodeID(nodeID); err != nil {
		return NodeOverlay{}, err
	}
	if err := validateFingerprint(certificateFingerprint); err != nil {
		return NodeOverlay{}, err
	}
	if err := validateNodeOverlay(overlay); err != nil {
		return NodeOverlay{}, err
	}
	store := b.store
	nodeKey, _ := etcdKey("nodes", nodeID)
	fingerprintKey, _ := etcdKey("node-fingerprints", certificateFingerprint)
	overlayKey := etcdBondNodeOverlayKey(nodeID)
	for attempt := 0; attempt < 8; attempt++ {
		_, nodeKV, fingerprintKV, err := authorizeEtcdNetworkNode(ctx, store, nodeID, certificateFingerprint)
		if err != nil {
			return NodeOverlay{}, err
		}
		versionData, versionMod, versionExists, err := store.Get(ctx, etcdBondNetworkVersionKey())
		if err != nil {
			return NodeOverlay{}, err
		}
		currentGlobal := etcdBondNetworkVersion{}
		if versionExists {
			if err := decodeEtcdValue(versionData, "bond_network_version", &currentGlobal); err != nil {
				return NodeOverlay{}, err
			}
		}
		currentBytes, overlayMod, overlayExists, err := store.Get(ctx, overlayKey)
		if err != nil {
			return NodeOverlay{}, err
		}
		var current NodeOverlay
		if overlayExists {
			if err := decodeEtcdValue(currentBytes, "bond_node_overlay", &current); err != nil {
				return NodeOverlay{}, err
			}
		}
		currentVersion := int64(0)
		if overlayExists {
			currentVersion = current.Version
		}
		if currentVersion != expectedVersion {
			return NodeOverlay{}, fmt.Errorf("%w: node overlay version is %d, expected %d", ErrConflict, currentVersion, expectedVersion)
		}
		if overlayExists && overlayContentEqual(current, overlay) {
			return current, nil
		}
		existing, err := listEtcdBondRecords[NodeOverlay](ctx, store, "bond-node-overlays", "bond_node_overlay")
		if err != nil {
			if errors.Is(err, ErrEtcdReadUnstable) {
				continue
			}
			return NodeOverlay{}, err
		}
		for _, other := range existing {
			if other.NodeID == nodeID {
				continue
			}
			if err := network.ValidateOverlayNonOverlap(overlay.OverlayCIDR, other.OverlayCIDR); err != nil {
				return NodeOverlay{}, fmt.Errorf("%w: %w: %s and %s: %v", ErrConflict, ErrBondOverlayOverlap, nodeID, other.NodeID, err)
			}
		}
		now := time.Now().UTC()
		result := overlay
		result.NodeID, result.Version, result.UpdatedAt = nodeID, currentVersion+1, now
		nodeData, err := encodeEtcdValue("bond_node_overlay", result)
		if err != nil {
			return NodeOverlay{}, err
		}
		versionDataNext, err := encodeEtcdValue("bond_network_version", etcdBondNetworkVersion{Version: currentGlobal.Version + 1})
		if err != nil {
			return NodeOverlay{}, err
		}
		comparisons := []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(nodeKey), "=", nodeKV.ModRevision), clientv3.Compare(clientv3.ModRevision(fingerprintKey), "=", fingerprintKV.ModRevision)}
		if versionExists {
			comparisons = append(comparisons, clientv3.Compare(clientv3.ModRevision(etcdBondNetworkVersionKey()), "=", versionMod))
		} else {
			comparisons = append(comparisons, clientv3.Compare(clientv3.Version(etcdBondNetworkVersionKey()), "=", 0))
		}
		if overlayExists {
			comparisons = append(comparisons, clientv3.Compare(clientv3.ModRevision(overlayKey), "=", overlayMod))
		} else {
			comparisons = append(comparisons, clientv3.Compare(clientv3.Version(overlayKey), "=", 0))
		}
		ok, err := store.Transact(ctx, EtcdTransaction{If: comparisons, Then: []EtcdMutation{{Key: overlayKey, Value: nodeData}, {Key: etcdBondNetworkVersionKey(), Value: versionDataNext}}})
		if err != nil {
			return NodeOverlay{}, err
		}
		if ok {
			return result, nil
		}
	}
	return NodeOverlay{}, ErrEtcdReadUnstable
}

func (b *EtcdAtomBackend) PublishAssignmentEndpoint(ctx context.Context, nodeID, certificateFingerprint string, identity network.AssignmentIdentity, expectedVersion int64, endpoint EndpointRecord) (EndpointRecord, error) {
	if ctx == nil || expectedVersion < 0 {
		return EndpointRecord{}, fmt.Errorf("%w: context and nonnegative expected endpoint version are required", ErrInvalid)
	}
	if err := validateNodeID(nodeID); err != nil {
		return EndpointRecord{}, err
	}
	if err := validateFingerprint(certificateFingerprint); err != nil {
		return EndpointRecord{}, err
	}
	if err := identity.Validate(); err != nil {
		return EndpointRecord{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if !endpoint.Ready || endpoint.Version != 0 || !endpoint.PublishedAt.IsZero() || endpoint.Endpoint.Identity != identity || endpoint.Endpoint.NodeID != nodeID {
		return EndpointRecord{}, fmt.Errorf("%w: endpoint must be ready and match the authenticated assignment and node", ErrInvalid)
	}
	if err := endpoint.Endpoint.Validate(); err != nil {
		return EndpointRecord{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	nodeKey, _ := etcdKey("nodes", nodeID)
	fingerprintKey, _ := etcdKey("node-fingerprints", certificateFingerprint)
	assignmentKey, _ := etcdKey("assignments", identity.AssignmentID)
	atomKey, _ := etcdKey("atoms", identity.AtomID)
	endpointKey := etcdBondEndpointKey(identity.AssignmentID)
	overlayKey := etcdBondNodeOverlayKey(nodeID)
	metaKey := etcdBondNetworkVersionKey()
	for attempt := 0; attempt < 8; attempt++ {
		_, nodeKV, fingerprintKV, err := authorizeEtcdNetworkNode(ctx, b.store, nodeID, certificateFingerprint)
		if err != nil {
			return EndpointRecord{}, err
		}
		values, _, err := b.store.GetMany(ctx, assignmentKey, atomKey, endpointKey, overlayKey, metaKey)
		if err != nil {
			return EndpointRecord{}, err
		}
		assignmentKV, assignmentExists := values[assignmentKey]
		atomKV, atomExists := values[atomKey]
		if !assignmentExists || !atomExists {
			return EndpointRecord{}, fmt.Errorf("%w: endpoint assignment or Atom", ErrNotFound)
		}
		var assignment AssignmentRecord
		if err := decodeEtcdValue(assignmentKV.Value, "assignment", &assignment); err != nil {
			return EndpointRecord{}, err
		}
		var atom domain.Atom
		if err := decodeEtcdValue(atomKV.Value, "atom", &atom); err != nil {
			return EndpointRecord{}, err
		}
		if assignment.ID != identity.AssignmentID || assignment.AtomID != identity.AtomID || assignment.Replica != identity.Replica || assignment.FencingEpoch != identity.FencingEpoch || assignment.Generation != identity.Generation || assignment.NodeID != nodeID || assignment.State != AssignmentRunning || atom.Metadata.Generation != identity.Generation || atom.Spec.ServiceIdentity() != endpoint.Endpoint.Service {
			return EndpointRecord{}, fmt.Errorf("%w: endpoint assignment identity is stale or not running", ErrConflict)
		}
		overlayKV, hasOverlay := values[overlayKey]
		if !hasOverlay {
			return EndpointRecord{}, fmt.Errorf("%w: node overlay is not published", ErrConflict)
		}
		var ownerOverlay NodeOverlay
		if err := decodeEtcdValue(overlayKV.Value, "bond_node_overlay", &ownerOverlay); err != nil {
			return EndpointRecord{}, err
		}
		if !addressInOverlay(ownerOverlay.OverlayCIDR, endpoint.Endpoint.OverlayAddress) {
			return EndpointRecord{}, fmt.Errorf("%w: endpoint address is outside the node overlay allocation", ErrConflict)
		}
		oldKV, oldExists := values[endpointKey]
		oldVersion := int64(0)
		if oldExists {
			var old EndpointRecord
			if err := decodeEtcdValue(oldKV.Value, "bond_assignment_endpoint", &old); err != nil {
				return EndpointRecord{}, err
			}
			oldVersion = old.Version
			if oldVersion == expectedVersion && endpointContentEqual(old, endpoint) {
				return old, nil
			}
		}
		if oldVersion != expectedVersion {
			return EndpointRecord{}, fmt.Errorf("%w: endpoint version is %d, expected %d", ErrConflict, oldVersion, expectedVersion)
		}
		global := etcdBondNetworkVersion{}
		metaKV, metaExists := values[metaKey]
		if metaExists {
			if err := decodeEtcdValue(metaKV.Value, "bond_network_version", &global); err != nil {
				return EndpointRecord{}, err
			}
		}
		result := endpoint
		result.Version, result.PublishedAt = oldVersion+1, time.Now().UTC()
		endpointData, err := encodeEtcdValue("bond_assignment_endpoint", result)
		if err != nil {
			return EndpointRecord{}, err
		}
		metaData, err := encodeEtcdValue("bond_network_version", etcdBondNetworkVersion{Version: global.Version + 1})
		if err != nil {
			return EndpointRecord{}, err
		}
		comparisons := []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(nodeKey), "=", nodeKV.ModRevision), clientv3.Compare(clientv3.ModRevision(fingerprintKey), "=", fingerprintKV.ModRevision), clientv3.Compare(clientv3.ModRevision(assignmentKey), "=", assignmentKV.ModRevision), clientv3.Compare(clientv3.ModRevision(atomKey), "=", atomKV.ModRevision)}
		comparisons = append(comparisons, clientv3.Compare(clientv3.ModRevision(overlayKey), "=", overlayKV.ModRevision))
		if metaExists {
			comparisons = append(comparisons, clientv3.Compare(clientv3.ModRevision(metaKey), "=", metaKV.ModRevision))
		} else {
			comparisons = append(comparisons, clientv3.Compare(clientv3.Version(metaKey), "=", 0))
		}
		if oldExists {
			comparisons = append(comparisons, clientv3.Compare(clientv3.ModRevision(endpointKey), "=", oldKV.ModRevision))
		} else {
			comparisons = append(comparisons, clientv3.Compare(clientv3.Version(endpointKey), "=", 0))
		}
		ok, err := b.store.Transact(ctx, EtcdTransaction{If: comparisons, Then: []EtcdMutation{{Key: endpointKey, Value: endpointData}, {Key: metaKey, Value: metaData}}})
		if err != nil {
			return EndpointRecord{}, err
		}
		if ok {
			return result, nil
		}
	}
	return EndpointRecord{}, ErrEtcdReadUnstable
}

func (b *EtcdAtomBackend) WithdrawAssignmentEndpoint(ctx context.Context, nodeID, certificateFingerprint string, identity network.AssignmentIdentity) error {
	if ctx == nil {
		return fmt.Errorf("%w: context is required", ErrInvalid)
	}
	if err := validateNodeID(nodeID); err != nil {
		return err
	}
	if err := validateFingerprint(certificateFingerprint); err != nil {
		return err
	}
	if err := identity.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	nodeKey, _ := etcdKey("nodes", nodeID)
	fingerprintKey, _ := etcdKey("node-fingerprints", certificateFingerprint)
	endpointKey, assignmentKey, metaKey := etcdBondEndpointKey(identity.AssignmentID), "", etcdBondNetworkVersionKey()
	assignmentKey, _ = etcdKey("assignments", identity.AssignmentID)
	for attempt := 0; attempt < 8; attempt++ {
		_, nodeKV, fingerprintKV, err := authorizeEtcdNetworkNode(ctx, b.store, nodeID, certificateFingerprint)
		if err != nil {
			return err
		}
		values, _, err := b.store.GetMany(ctx, endpointKey, assignmentKey, metaKey)
		if err != nil {
			return err
		}
		endpointKV, exists := values[endpointKey]
		if !exists {
			return nil
		}
		var current EndpointRecord
		if err := decodeEtcdValue(endpointKV.Value, "bond_assignment_endpoint", &current); err != nil {
			return err
		}
		if current.Endpoint.Identity != identity || current.Endpoint.NodeID != nodeID {
			return fmt.Errorf("%w: endpoint withdrawal identity is stale", ErrConflict)
		}
		assignmentKV, assignmentExists := values[assignmentKey]
		if !assignmentExists {
			return fmt.Errorf("%w: endpoint assignment", ErrNotFound)
		}
		var assignment AssignmentRecord
		if err := decodeEtcdValue(assignmentKV.Value, "assignment", &assignment); err != nil {
			return err
		}
		if assignment.AtomID != identity.AtomID || assignment.Generation != identity.Generation || assignment.Replica != identity.Replica || assignment.FencingEpoch != identity.FencingEpoch || assignment.NodeID != nodeID {
			return fmt.Errorf("%w: endpoint assignment identity is stale", ErrConflict)
		}
		metaKV, metaExists := values[metaKey]
		global := etcdBondNetworkVersion{}
		if metaExists {
			if err := decodeEtcdValue(metaKV.Value, "bond_network_version", &global); err != nil {
				return err
			}
		}
		metaData, err := encodeEtcdValue("bond_network_version", etcdBondNetworkVersion{Version: global.Version + 1})
		if err != nil {
			return err
		}
		comparisons := []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(nodeKey), "=", nodeKV.ModRevision), clientv3.Compare(clientv3.ModRevision(fingerprintKey), "=", fingerprintKV.ModRevision), clientv3.Compare(clientv3.ModRevision(endpointKey), "=", endpointKV.ModRevision), clientv3.Compare(clientv3.ModRevision(assignmentKey), "=", assignmentKV.ModRevision)}
		if metaExists {
			comparisons = append(comparisons, clientv3.Compare(clientv3.ModRevision(metaKey), "=", metaKV.ModRevision))
		} else {
			comparisons = append(comparisons, clientv3.Compare(clientv3.Version(metaKey), "=", 0))
		}
		ok, err := b.store.Transact(ctx, EtcdTransaction{If: comparisons, Then: []EtcdMutation{{Key: endpointKey, Delete: true}, {Key: metaKey, Value: metaData}}})
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
	}
	return ErrEtcdReadUnstable
}

func (b *EtcdAtomBackend) ListBondNetworkView(ctx context.Context, nodeID, atomID string, generation int64) (BondNetworkView, error) {
	if ctx == nil || generation <= 0 {
		return BondNetworkView{}, fmt.Errorf("%w: context and positive generation are required", ErrInvalid)
	}
	if err := validateNodeID(nodeID); err != nil {
		return BondNetworkView{}, err
	}
	if err := validateNodeID(atomID); err != nil {
		return BondNetworkView{}, err
	}
	for attempt := 0; attempt < 4; attempt++ {
		requestingNode, err := b.GetNode(ctx, nodeID)
		if err != nil {
			return BondNetworkView{}, err
		}
		if requestingNode.Status != NodeStatusApproved {
			return BondNetworkView{}, ErrNodeUnauthorized
		}
		source, err := b.GetAtom(ctx, atomID)
		if err != nil {
			return BondNetworkView{}, err
		}
		if source.Metadata.Generation != generation {
			return BondNetworkView{}, fmt.Errorf("%w: source Atom generation changed", ErrConflict)
		}
		before, _, _, err := readEtcdBondVersion(ctx, b.store)
		if err != nil {
			return BondNetworkView{}, err
		}
		view := BondNetworkView{Version: before.Version, Peers: []NodeOverlay{}, Endpoints: []EndpointRecord{}}
		destinations := make(map[domain.ServiceIdentity]struct{})
		for _, bond := range source.Spec.Network.Bonds {
			destination, _, validationErr := bond.ValidateFor(source.Spec.ServiceIdentity())
			if validationErr != nil {
				return BondNetworkView{}, fmt.Errorf("%w: invalid stored Bond policy: %s", ErrInvalid, validationErr)
			}
			destinations[destination] = struct{}{}
		}
		endpoints, err := listEtcdBondRecords[EndpointRecord](ctx, b.store, "bond-assignment-endpoints", "bond_assignment_endpoint")
		if err != nil {
			if errors.Is(err, ErrEtcdReadUnstable) {
				continue
			}
			return BondNetworkView{}, err
		}
		peerIDs := map[string]struct{}{nodeID: {}}
		peerOverlays := make(map[string]NodeOverlay)
		for _, endpoint := range endpoints {
			identity := endpoint.Endpoint.Identity
			if !endpoint.Ready {
				continue
			}
			assignment, err := b.GetAssignment(ctx, identity.AssignmentID)
			if err != nil {
				continue
			}
			if assignment.State != AssignmentRunning || assignment.AtomID != identity.AtomID || assignment.Generation != identity.Generation || assignment.Replica != identity.Replica || assignment.FencingEpoch != identity.FencingEpoch {
				continue
			}
			destination, err := b.GetAtom(ctx, assignment.AtomID)
			if err != nil || destination.Metadata.Generation != assignment.Generation {
				continue
			}
			if _, allowed := destinations[destination.Spec.ServiceIdentity()]; !allowed {
				continue
			}
			targetNode, err := b.GetNode(ctx, endpoint.Endpoint.NodeID)
			if err != nil || targetNode.Status != NodeStatusApproved {
				continue
			}
			peerKey := etcdBondNodeOverlayKey(endpoint.Endpoint.NodeID)
			peerRaw, _, peerExists, err := b.store.Get(ctx, peerKey)
			if err != nil {
				return BondNetworkView{}, err
			}
			if !peerExists {
				continue
			}
			var targetOverlay NodeOverlay
			if err := decodeEtcdValue(peerRaw, "bond_node_overlay", &targetOverlay); err != nil {
				return BondNetworkView{}, err
			}
			if !addressInOverlay(targetOverlay.OverlayCIDR, endpoint.Endpoint.OverlayAddress) {
				continue
			}
			peerOverlays[endpoint.Endpoint.NodeID] = targetOverlay
			view.Endpoints = append(view.Endpoints, endpoint)
			peerIDs[endpoint.Endpoint.NodeID] = struct{}{}
		}
		for peerID := range peerIDs {
			if peerOverlay, exists := peerOverlays[peerID]; exists {
				view.Peers = append(view.Peers, peerOverlay)
				continue
			}
			key := etcdBondNodeOverlayKey(peerID)
			raw, _, exists, err := b.store.Get(ctx, key)
			if err != nil {
				return BondNetworkView{}, err
			}
			if !exists {
				continue
			}
			var peer NodeOverlay
			if err := decodeEtcdValue(raw, "bond_node_overlay", &peer); err != nil {
				return BondNetworkView{}, err
			}
			if peer.NodeID == peerID {
				view.Peers = append(view.Peers, peer)
			}
		}
		after, _, _, err := readEtcdBondVersion(ctx, b.store)
		if err != nil {
			return BondNetworkView{}, err
		}
		if before.Version != after.Version {
			continue
		}
		sort.Slice(view.Peers, func(i, j int) bool { return view.Peers[i].NodeID < view.Peers[j].NodeID })
		sort.Slice(view.Endpoints, func(i, j int) bool {
			a, c := view.Endpoints[i].Endpoint, view.Endpoints[j].Endpoint
			if a.Service != c.Service {
				return a.Service.String() < c.Service.String()
			}
			if a.Identity.Replica != c.Identity.Replica {
				return a.Identity.Replica < c.Identity.Replica
			}
			return a.Identity.AssignmentID < c.Identity.AssignmentID
		})
		return view, nil
	}
	return BondNetworkView{}, ErrEtcdReadUnstable
}

func validateNodeOverlay(overlay NodeOverlay) error {
	if !overlay.UnderlayAddress.IsValid() || !overlay.UnderlayAddress.IsGlobalUnicast() || overlay.UnderlayAddress.Is4In6() || overlay.UnderlayAddress.Zone() != "" || overlay.ListenPort == 0 {
		return fmt.Errorf("%w: invalid underlay address or WireGuard listen port", ErrInvalid)
	}
	if !overlay.OverlayCIDR.IsValid() || overlay.OverlayCIDR != overlay.OverlayCIDR.Masked() {
		return fmt.Errorf("%w: overlay CIDR must be valid and canonical", ErrInvalid)
	}
	if err := network.ValidateOverlayPrefix(overlay.OverlayCIDR); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	key, err := base64.StdEncoding.DecodeString(overlay.PublicKey)
	if err != nil || len(key) != 32 {
		return fmt.Errorf("%w: WireGuard public key must be 32 bytes in standard base64", ErrInvalid)
	}
	return nil
}

func overlayContentEqual(a, b NodeOverlay) bool {
	return a.UnderlayAddress == b.UnderlayAddress && a.ListenPort == b.ListenPort && a.OverlayCIDR == b.OverlayCIDR && a.PublicKey == b.PublicKey
}

func addressInOverlay(prefix netip.Prefix, address netip.Addr) bool {
	if !prefix.IsValid() || !prefix.Contains(address) || address == prefix.Masked().Addr() {
		return false
	}
	if prefix.Addr().Is4() && prefix.Bits() < 31 {
		last := prefix.Masked().Addr().As4()
		for bit := prefix.Bits(); bit < 32; bit++ {
			last[bit/8] |= byte(1 << (7 - bit%8))
		}
		if address == netip.AddrFrom4(last) {
			return false
		}
	}
	return true
}

func endpointContentEqual(a, b EndpointRecord) bool {
	return a.Endpoint == b.Endpoint && a.Ready == b.Ready
}

func (s *Store) PublishNodeOverlay(ctx context.Context, nodeID, certificateFingerprint string, expectedVersion int64, overlay NodeOverlay) (NodeOverlay, error) {
	if ctx == nil || expectedVersion < 0 {
		return NodeOverlay{}, fmt.Errorf("%w: context and nonnegative expected overlay version are required", ErrInvalid)
	}
	if err := validateNodeID(nodeID); err != nil {
		return NodeOverlay{}, err
	}
	if err := validateFingerprint(certificateFingerprint); err != nil {
		return NodeOverlay{}, err
	}
	if err := validateNodeOverlay(overlay); err != nil {
		return NodeOverlay{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return NodeOverlay{}, fmt.Errorf("begin node overlay publication: %w", err)
	}
	defer tx.Rollback()
	if err := authorizeNodeTx(ctx, tx, nodeID, certificateFingerprint); err != nil {
		return NodeOverlay{}, err
	}
	current, exists, err := getNodeOverlayTx(ctx, tx, nodeID)
	if err != nil {
		return NodeOverlay{}, err
	}
	version := int64(0)
	if exists {
		version = current.Version
	}
	if version != expectedVersion {
		return NodeOverlay{}, fmt.Errorf("%w: node overlay version is %d, expected %d", ErrConflict, version, expectedVersion)
	}
	if exists && overlayContentEqual(current, overlay) {
		return current, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT node_id,overlay_json FROM bond_node_overlays ORDER BY node_id`)
	if err != nil {
		return NodeOverlay{}, fmt.Errorf("list overlay allocations: %w", err)
	}
	for rows.Next() {
		var otherID string
		var raw []byte
		if err := rows.Scan(&otherID, &raw); err != nil {
			_ = rows.Close()
			return NodeOverlay{}, err
		}
		if otherID == nodeID {
			continue
		}
		var other NodeOverlay
		if err := json.Unmarshal(raw, &other); err != nil {
			_ = rows.Close()
			return NodeOverlay{}, fmt.Errorf("decode overlay allocation for %s: %w", otherID, err)
		}
		if err := network.ValidateOverlayNonOverlap(overlay.OverlayCIDR, other.OverlayCIDR); err != nil {
			_ = rows.Close()
			return NodeOverlay{}, fmt.Errorf("%w: %w: %s and %s: %v", ErrConflict, ErrBondOverlayOverlap, nodeID, otherID, err)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return NodeOverlay{}, err
	}
	if err := rows.Close(); err != nil {
		return NodeOverlay{}, err
	}
	now := time.Now().UTC()
	result := overlay
	result.NodeID, result.Version, result.UpdatedAt = nodeID, version+1, now
	data, err := json.Marshal(result)
	if err != nil {
		return NodeOverlay{}, fmt.Errorf("encode node overlay: %w", err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO bond_node_overlays(node_id,version,overlay_json,updated_at) VALUES(?,?,?,?) ON CONFLICT(node_id) DO UPDATE SET version=excluded.version,overlay_json=excluded.overlay_json,updated_at=excluded.updated_at`, nodeID, result.Version, data, timestamp(now))
	if err != nil {
		return NodeOverlay{}, fmt.Errorf("write node overlay: %w", err)
	}
	if err := bumpBondNetworkVersion(ctx, tx); err != nil {
		return NodeOverlay{}, err
	}
	if err := tx.Commit(); err != nil {
		return NodeOverlay{}, fmt.Errorf("commit node overlay: %w", err)
	}
	return result, nil
}

func authorizeNodeTx(ctx context.Context, tx *sql.Tx, nodeID, fingerprint string) error {
	var status, enrolledFingerprint string
	err := tx.QueryRowContext(ctx, `SELECT status,certificate_fingerprint FROM enrolled_nodes WHERE id=?`, nodeID).Scan(&status, &enrolledFingerprint)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (status != NodeStatusApproved || enrolledFingerprint != fingerprint) {
		return ErrNodeUnauthorized
	}
	if err != nil {
		return fmt.Errorf("authorize node network operation: %w", err)
	}
	return nil
}

func getNodeOverlayTx(ctx context.Context, tx *sql.Tx, nodeID string) (NodeOverlay, bool, error) {
	var raw []byte
	err := tx.QueryRowContext(ctx, `SELECT overlay_json FROM bond_node_overlays WHERE node_id=?`, nodeID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return NodeOverlay{}, false, nil
	}
	if err != nil {
		return NodeOverlay{}, false, fmt.Errorf("read node overlay: %w", err)
	}
	var result NodeOverlay
	if err := json.Unmarshal(raw, &result); err != nil {
		return NodeOverlay{}, false, fmt.Errorf("decode node overlay: %w", err)
	}
	return result, true, nil
}

func bumpBondNetworkVersion(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `UPDATE bond_network_meta SET version=version+1 WHERE id=1`); err != nil {
		return fmt.Errorf("advance Bond network view version: %w", err)
	}
	return nil
}

func (s *Store) PublishAssignmentEndpoint(ctx context.Context, nodeID, certificateFingerprint string, identity network.AssignmentIdentity, expectedVersion int64, endpoint EndpointRecord) (EndpointRecord, error) {
	if ctx == nil || expectedVersion < 0 {
		return EndpointRecord{}, fmt.Errorf("%w: context and nonnegative expected endpoint version are required", ErrInvalid)
	}
	if err := validateNodeID(nodeID); err != nil {
		return EndpointRecord{}, err
	}
	if err := validateFingerprint(certificateFingerprint); err != nil {
		return EndpointRecord{}, err
	}
	if err := identity.Validate(); err != nil {
		return EndpointRecord{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if !endpoint.Ready || endpoint.Version != 0 || !endpoint.PublishedAt.IsZero() || endpoint.Endpoint.Identity != identity || endpoint.Endpoint.NodeID != nodeID {
		return EndpointRecord{}, fmt.Errorf("%w: endpoint must be ready and match the authenticated assignment and node", ErrInvalid)
	}
	if err := endpoint.Endpoint.Validate(); err != nil {
		return EndpointRecord{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return EndpointRecord{}, err
	}
	defer tx.Rollback()
	if err := authorizeNodeTx(ctx, tx, nodeID, certificateFingerprint); err != nil {
		return EndpointRecord{}, err
	}
	ownerOverlay, hasOverlay, err := getNodeOverlayTx(ctx, tx, nodeID)
	if err != nil {
		return EndpointRecord{}, err
	}
	if !hasOverlay || !addressInOverlay(ownerOverlay.OverlayCIDR, endpoint.Endpoint.OverlayAddress) {
		return EndpointRecord{}, fmt.Errorf("%w: endpoint address is outside the node overlay allocation", ErrConflict)
	}
	var atomID string
	var replica int
	var fencingEpoch, generation int64
	var assignmentNode, assignmentState string
	err = tx.QueryRowContext(ctx, `SELECT atom_id,replica_index,fencing_epoch,generation,target_node_id,state FROM assignments WHERE id=?`, identity.AssignmentID).Scan(&atomID, &replica, &fencingEpoch, &generation, &assignmentNode, &assignmentState)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (atomID != identity.AtomID || replica != identity.Replica || fencingEpoch != identity.FencingEpoch || generation != identity.Generation || assignmentNode != nodeID || assignmentState != string(AssignmentRunning)) {
		return EndpointRecord{}, fmt.Errorf("%w: endpoint assignment identity is stale or not running", ErrConflict)
	}
	if err != nil {
		return EndpointRecord{}, fmt.Errorf("read endpoint assignment: %w", err)
	}
	atom, err := scanAtom(tx.QueryRowContext(ctx, atomSelect+` WHERE id=?`, atomID))
	if err != nil {
		return EndpointRecord{}, err
	}
	if atom.Metadata.Generation != generation || atom.Spec.ServiceIdentity() != endpoint.Endpoint.Service {
		return EndpointRecord{}, fmt.Errorf("%w: endpoint service or generation does not match its Atom", ErrConflict)
	}
	var oldRaw []byte
	var oldVersion int64
	err = tx.QueryRowContext(ctx, `SELECT version,endpoint_json FROM bond_assignment_endpoints WHERE assignment_id=?`, identity.AssignmentID).Scan(&oldVersion, &oldRaw)
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return EndpointRecord{}, err
	}
	if !exists {
		oldVersion = 0
	}
	if oldVersion != expectedVersion {
		return EndpointRecord{}, fmt.Errorf("%w: endpoint version is %d, expected %d", ErrConflict, oldVersion, expectedVersion)
	}
	if exists {
		var old EndpointRecord
		if err := json.Unmarshal(oldRaw, &old); err != nil {
			return EndpointRecord{}, fmt.Errorf("decode existing endpoint: %w", err)
		}
		if endpointContentEqual(old, endpoint) {
			return old, nil
		}
	}
	now := time.Now().UTC()
	result := endpoint
	result.Version, result.PublishedAt = oldVersion+1, now
	data, err := json.Marshal(result)
	if err != nil {
		return EndpointRecord{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO bond_assignment_endpoints(assignment_id,atom_id,generation,replica_index,fencing_epoch,node_id,version,ready,endpoint_json,published_at) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(assignment_id) DO UPDATE SET generation=excluded.generation,replica_index=excluded.replica_index,fencing_epoch=excluded.fencing_epoch,node_id=excluded.node_id,version=excluded.version,ready=excluded.ready,endpoint_json=excluded.endpoint_json,published_at=excluded.published_at`, identity.AssignmentID, atomID, generation, replica, fencingEpoch, nodeID, result.Version, 1, data, timestamp(now))
	if err != nil {
		return EndpointRecord{}, fmt.Errorf("write assignment endpoint: %w", err)
	}
	if err := bumpBondNetworkVersion(ctx, tx); err != nil {
		return EndpointRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return EndpointRecord{}, err
	}
	return result, nil
}

func (s *Store) WithdrawAssignmentEndpoint(ctx context.Context, nodeID, certificateFingerprint string, identity network.AssignmentIdentity) error {
	if ctx == nil {
		return fmt.Errorf("%w: context is required", ErrInvalid)
	}
	if err := validateNodeID(nodeID); err != nil {
		return err
	}
	if err := validateFingerprint(certificateFingerprint); err != nil {
		return err
	}
	if err := identity.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := authorizeNodeTx(ctx, tx, nodeID, certificateFingerprint); err != nil {
		return err
	}
	var atomID, endpointNode string
	var generation int64
	var replica int
	var fencingEpoch int64
	err = tx.QueryRowContext(ctx, `SELECT atom_id,generation,replica_index,fencing_epoch,node_id FROM bond_assignment_endpoints WHERE assignment_id=?`, identity.AssignmentID).Scan(&atomID, &generation, &replica, &fencingEpoch, &endpointNode)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if atomID != identity.AtomID || generation != identity.Generation || replica != identity.Replica || fencingEpoch != identity.FencingEpoch || endpointNode != nodeID {
		return fmt.Errorf("%w: endpoint withdrawal identity is stale", ErrConflict)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM bond_assignment_endpoints WHERE assignment_id=? AND node_id=? AND atom_id=? AND generation=? AND replica_index=? AND fencing_epoch=?`, identity.AssignmentID, nodeID, identity.AtomID, identity.Generation, identity.Replica, identity.FencingEpoch); err != nil {
		return err
	}
	if err := bumpBondNetworkVersion(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ListBondNetworkView(ctx context.Context, nodeID, atomID string, generation int64) (BondNetworkView, error) {
	if ctx == nil || generation <= 0 {
		return BondNetworkView{}, fmt.Errorf("%w: context and positive generation are required", ErrInvalid)
	}
	if err := validateNodeID(nodeID); err != nil {
		return BondNetworkView{}, err
	}
	if err := validateNodeID(atomID); err != nil {
		return BondNetworkView{}, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return BondNetworkView{}, err
	}
	defer tx.Rollback()
	var status string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM enrolled_nodes WHERE id=?`, nodeID).Scan(&status); errors.Is(err, sql.ErrNoRows) || err == nil && status != NodeStatusApproved {
		return BondNetworkView{}, ErrNodeUnauthorized
	} else if err != nil {
		return BondNetworkView{}, err
	}
	atom, err := scanAtom(tx.QueryRowContext(ctx, atomSelect+` WHERE id=?`, atomID))
	if err != nil {
		return BondNetworkView{}, err
	}
	if atom.Metadata.Generation != generation {
		return BondNetworkView{}, fmt.Errorf("%w: source Atom generation changed", ErrConflict)
	}
	var version int64
	if err := tx.QueryRowContext(ctx, `SELECT version FROM bond_network_meta WHERE id=1`).Scan(&version); err != nil {
		return BondNetworkView{}, err
	}
	view := BondNetworkView{Version: version, Peers: []NodeOverlay{}, Endpoints: []EndpointRecord{}}
	destinations := make(map[domain.ServiceIdentity]struct{})
	source := atom.Spec.ServiceIdentity()
	for _, bond := range atom.Spec.Network.Bonds {
		destination, _, validationErr := bond.ValidateFor(source)
		if validationErr != nil {
			return BondNetworkView{}, fmt.Errorf("%w: invalid stored Bond policy: %s", ErrInvalid, validationErr)
		}
		destinations[destination] = struct{}{}
	}
	if len(destinations) == 0 {
		return view, tx.Commit()
	}
	rows, err := tx.QueryContext(ctx, `SELECT e.endpoint_json,e.node_id,e.atom_id,e.generation,e.replica_index,e.fencing_epoch,a.atom_id,a.generation,a.replica_index,a.fencing_epoch,a.target_node_id FROM bond_assignment_endpoints e JOIN assignments a ON a.id=e.assignment_id JOIN enrolled_nodes n ON n.id=e.node_id WHERE e.ready=1 AND a.state='running' AND n.status='approved' ORDER BY e.atom_id,e.replica_index`)
	if err != nil {
		return BondNetworkView{}, err
	}
	peerIDs := map[string]struct{}{nodeID: {}}
	for rows.Next() {
		var raw []byte
		var publishedNode, publishedAtom string
		var publishedGeneration int64
		var replica int
		var fencingEpoch int64
		var assignmentAtom, assignmentNode string
		var assignmentGeneration, assignmentEpoch int64
		var assignmentReplica int
		if err := rows.Scan(&raw, &publishedNode, &publishedAtom, &publishedGeneration, &replica, &fencingEpoch, &assignmentAtom, &assignmentGeneration, &assignmentReplica, &assignmentEpoch, &assignmentNode); err != nil {
			_ = rows.Close()
			return BondNetworkView{}, err
		}
		var record EndpointRecord
		if err := json.Unmarshal(raw, &record); err != nil {
			_ = rows.Close()
			return BondNetworkView{}, err
		}
		if assignmentAtom != publishedAtom || assignmentGeneration != publishedGeneration || assignmentReplica != replica || assignmentEpoch != fencingEpoch || assignmentNode != publishedNode || record.Endpoint.Identity.AtomID != publishedAtom || record.Endpoint.Identity.Generation != publishedGeneration || record.Endpoint.Identity.Replica != replica || record.Endpoint.Identity.FencingEpoch != fencingEpoch {
			_ = rows.Close()
			return BondNetworkView{}, fmt.Errorf("%w: stored endpoint identity does not match assignment", ErrInvalid)
		}
		destinationAtom, lookupErr := scanAtom(tx.QueryRowContext(ctx, atomSelect+` WHERE id=?`, publishedAtom))
		if errors.Is(lookupErr, sql.ErrNoRows) {
			continue
		}
		if lookupErr != nil {
			_ = rows.Close()
			return BondNetworkView{}, lookupErr
		}
		if destinationAtom.Metadata.Generation != publishedGeneration {
			continue
		}
		if _, authorized := destinations[destinationAtom.Spec.ServiceIdentity()]; !authorized {
			continue
		}
		destinationOverlay, overlayExists, overlayErr := getNodeOverlayTx(ctx, tx, publishedNode)
		if overlayErr != nil {
			_ = rows.Close()
			return BondNetworkView{}, overlayErr
		}
		if !overlayExists || !addressInOverlay(destinationOverlay.OverlayCIDR, record.Endpoint.OverlayAddress) {
			continue
		}
		view.Endpoints = append(view.Endpoints, record)
		peerIDs[publishedNode] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return BondNetworkView{}, err
	}
	if err := rows.Close(); err != nil {
		return BondNetworkView{}, err
	}
	for peerID := range peerIDs {
		if overlay, exists, err := getNodeOverlayTx(ctx, tx, peerID); err != nil {
			return BondNetworkView{}, err
		} else if exists {
			view.Peers = append(view.Peers, overlay)
		}
	}
	sort.Slice(view.Peers, func(i, j int) bool { return view.Peers[i].NodeID < view.Peers[j].NodeID })
	sort.Slice(view.Endpoints, func(i, j int) bool {
		left, right := view.Endpoints[i].Endpoint, view.Endpoints[j].Endpoint
		if left.Service != right.Service {
			return left.Service.String() < right.Service.String()
		}
		if left.Identity.Replica != right.Identity.Replica {
			return left.Identity.Replica < right.Identity.Replica
		}
		return left.Identity.AssignmentID < right.Identity.AssignmentID
	})
	return view, tx.Commit()
}
