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
	Endpoint    network.Endpoint  `json:"endpoint"`
	State       EndpointState     `json:"state"`
	Ready       bool              `json:"ready"`
	Version     int64             `json:"version"`
	PublishedAt time.Time         `json:"published_at"`
	ValidUntil  time.Time         `json:"valid_until,omitempty"`
	Evidence    *network.Evidence `json:"evidence,omitempty"`
}

type EndpointState string

const (
	EndpointClaimed   EndpointState = "claimed"
	EndpointReady     EndpointState = "ready"
	EndpointWithdrawn EndpointState = "withdrawn"
)

// BondIngressRule is one source endpoint authorized by its pinned Bond policy.
type BondIngressRule struct {
	Source     network.Endpoint    `json:"source"`
	Protocol   domain.BondProtocol `json:"protocol"`
	Ports      []uint16            `json:"ports"`
	ValidUntil time.Time           `json:"valid_until"`
}

// BondNetworkView contains only peer records needed to route authorized,
// ready Bond destinations for one source workload.
type BondNetworkView struct {
	// Version identifies the durable state snapshot. The contents must be
	// discarded at or after ValidUntil, even if a later refresh has the same
	// Version, because assignment leases can expire without a storage write.
	Version      int64             `json:"version"`
	EvaluatedAt  time.Time         `json:"evaluated_at"`
	ValidUntil   time.Time         `json:"valid_until"`
	Peers        []NodeOverlay     `json:"peers"`
	Endpoints    []EndpointRecord  `json:"endpoints"`
	IngressRules []BondIngressRule `json:"ingress_rules"`
}

// BondNetworkBackend stores the authenticated peer and endpoint state used by
// the distributed Bond control plane.
type BondNetworkBackend interface {
	PublishNodeOverlay(context.Context, string, string, int64, NodeOverlay) (NodeOverlay, error)
	GetBondNodeOverlay(context.Context, string) (NodeOverlay, error)
	PublishAssignmentEndpoint(context.Context, string, string, network.AssignmentIdentity, int64, EndpointRecord) (EndpointRecord, error)
	PublishVerifiedAssignmentEndpoint(context.Context, string, string, network.AssignmentIdentity, int64, int64, time.Time, EndpointRecord, network.Evidence) (EndpointRecord, error)
	ClaimAssignmentEndpoint(context.Context, string, string, network.AssignmentIdentity, int64, int64, time.Time, EndpointRecord, network.Evidence) (EndpointRecord, error)
	WithdrawAssignmentEndpoint(context.Context, string, string, network.AssignmentIdentity) error
	WithdrawAssignmentEndpointVersion(context.Context, string, string, network.AssignmentIdentity, int64) error
	ListBondNetworkView(context.Context, string, string, int64) (BondNetworkView, error)
	ListBondNetworkViewForAssignment(context.Context, string, network.AssignmentIdentity) (BondNetworkView, error)
}

func (b *EtcdAtomBackend) GetBondNodeOverlay(ctx context.Context, nodeID string) (NodeOverlay, error) {
	if err := validateNodeID(nodeID); err != nil {
		return NodeOverlay{}, err
	}
	items, err := listEtcdBondRecords[NodeOverlay](ctx, b.store, "bond-node-overlays", "bond_node_overlay")
	if err != nil {
		return NodeOverlay{}, err
	}
	for _, overlay := range items {
		if overlay.NodeID == nodeID {
			overlay = canonicalizeNodeOverlayKey(overlay)
			return overlay, nil
		}
	}
	return NodeOverlay{}, ErrNotFound
}

func (b *EtcdAtomBackend) ListBondNodeOverlays(ctx context.Context, nodeID string) ([]NodeOverlay, error) {
	if err := validateNodeID(nodeID); err != nil {
		return nil, err
	}
	if _, err := b.GetBondNodeOverlay(ctx, nodeID); err != nil {
		return nil, err
	}
	overlays, err := listEtcdBondRecords[NodeOverlay](ctx, b.store, "bond-node-overlays", "bond_node_overlay")
	if err != nil {
		return nil, err
	}
	return filterApprovedBondOverlays(ctx, b.store, overlays)
}

func (b *EtcdAtomBackend) ListBondNodeOverlaysVersioned(ctx context.Context, nodeID string) ([]NodeOverlay, int64, error) {
	if err := validateNodeID(nodeID); err != nil {
		return nil, 0, err
	}
	overlays, revision, err := listEtcdBondRecordsAtRevision[NodeOverlay](ctx, b.store, "bond-node-overlays", "bond_node_overlay", 0)
	if err != nil {
		return nil, 0, err
	}
	nodes, _, err := listEtcdBondRecordsAtRevision[NodeRecord](ctx, b.store, "nodes", "node", revision)
	if err != nil {
		return nil, 0, err
	}
	eligible := false
	approved := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		approved[n.ID] = n.Status == NodeStatusApproved
		if n.ID == nodeID && n.Status == NodeStatusApproved {
			eligible = true
		}
	}
	if !eligible {
		return nil, 0, ErrNodeUnauthorized
	}
	result := make([]NodeOverlay, 0, len(overlays))
	for _, overlay := range overlays {
		if approved[overlay.NodeID] {
			overlay = canonicalizeNodeOverlayKey(overlay)
			result = append(result, overlay)
		}
	}
	return result, revision, nil
}

var _ BondNetworkBackend = (*Store)(nil)
var _ BondNetworkBackend = (*EtcdAtomBackend)(nil)

type etcdBondNetworkVersion struct {
	Version int64 `json:"version"`
}

func etcdBondNetworkVersionKey() string { key, _ := etcdKey("bond-network-meta", "global"); return key }
func etcdBondViewVersionKey() string    { key, _ := etcdKey("bond-view-version", "global"); return key }

func ensureEtcdBondViewMarker(ctx context.Context, store *EtcdStore) error {
	key := etcdBondViewVersionKey()
	_, err := store.Transact(ctx, EtcdTransaction{If: []clientv3.Cmp{clientv3.Compare(clientv3.Version(key), "=", 0)}, Then: []EtcdMutation{{Key: key, Value: []byte("bond-view-v1")}}})
	if errors.Is(err, ErrEtcdCompareFailed) {
		return nil // another writer initialized the marker
	}
	return err
}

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
	values, _, err := listEtcdBondRecordsAtRevision[T](ctx, store, collection, kind, 0)
	return values, err
}

type etcdBondRecordLister interface {
	List(context.Context, string, string, int64, int64) ([]EtcdKV, int64, bool, error)
}

func listEtcdBondRecordsAtRevision[T any](ctx context.Context, store etcdBondRecordLister, collection, kind string, requestedRevision int64) ([]T, int64, error) {
	prefix, err := etcdCollectionPrefix(collection)
	if err != nil {
		return nil, 0, err
	}
	var result []T
	revision := requestedRevision
	startAfter := ""
	for {
		page, pageRevision, more, err := store.List(ctx, prefix, startAfter, revision, maxEtcdPageEntries)
		if err != nil {
			return nil, 0, err
		}
		if revision == 0 {
			revision = pageRevision
		} else if revision != pageRevision {
			return nil, 0, ErrEtcdReadUnstable
		}
		for _, item := range page {
			var value T
			if err := decodeEtcdValue(item.Value, kind, &value); err != nil {
				return nil, 0, err
			}
			result = append(result, value)
			startAfter = item.Key
		}
		if !more {
			return result, revision, nil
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
			if sameWireGuardPublicKey(overlay.PublicKey, other.PublicKey) {
				return NodeOverlay{}, fmt.Errorf("%w: WireGuard public key is already registered to node %s", ErrConflict, other.NodeID)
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
			if errors.Is(err, ErrEtcdCompareFailed) {
				continue
			}
			return NodeOverlay{}, err
		}
		if ok {
			return result, nil
		}
	}
	return NodeOverlay{}, ErrEtcdReadUnstable
}

func (b *EtcdAtomBackend) PublishAssignmentEndpoint(ctx context.Context, nodeID, certificateFingerprint string, identity network.AssignmentIdentity, expectedVersion int64, endpoint EndpointRecord) (EndpointRecord, error) {
	return b.publishAssignmentEndpoint(ctx, nodeID, certificateFingerprint, identity, expectedVersion, 0, time.Time{}, endpoint, nil)
}

func (b *EtcdAtomBackend) PublishVerifiedAssignmentEndpoint(ctx context.Context, nodeID, certificateFingerprint string, identity network.AssignmentIdentity, expectedVersion, viewVersion int64, validUntil time.Time, endpoint EndpointRecord, evidence network.Evidence) (EndpointRecord, error) {
	endpoint.Ready, endpoint.State = true, EndpointReady
	return b.publishAssignmentEndpoint(ctx, nodeID, certificateFingerprint, identity, expectedVersion, viewVersion, validUntil, endpoint, &evidence)
}

func (b *EtcdAtomBackend) ClaimAssignmentEndpoint(ctx context.Context, nodeID, certificateFingerprint string, identity network.AssignmentIdentity, expectedVersion, viewVersion int64, validUntil time.Time, endpoint EndpointRecord, evidence network.Evidence) (EndpointRecord, error) {
	endpoint.Ready, endpoint.State = false, EndpointClaimed
	return b.publishAssignmentEndpoint(ctx, nodeID, certificateFingerprint, identity, expectedVersion, viewVersion, validUntil, endpoint, &evidence)
}

func (b *EtcdAtomBackend) publishAssignmentEndpoint(ctx context.Context, nodeID, certificateFingerprint string, identity network.AssignmentIdentity, expectedVersion, viewVersion int64, validUntil time.Time, endpoint EndpointRecord, evidence *network.Evidence) (EndpointRecord, error) {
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
	endpoint.State = normalizedEndpointState(endpoint)
	claim := endpoint.State == EndpointClaimed
	if endpoint.Endpoint.Identity != identity {
		return EndpointRecord{}, fmt.Errorf("%w: endpoint assignment epoch is stale", ErrConflict)
	}
	if endpoint.State != EndpointReady && !claim || endpoint.Ready != (endpoint.State == EndpointReady) || endpoint.Version != 0 || !endpoint.PublishedAt.IsZero() || endpoint.Endpoint.Identity != identity || endpoint.Endpoint.NodeID != nodeID || evidence != nil && (viewVersion < 0 || validUntil.IsZero() || evidence.ViewVersion != viewVersion || evidence.Identity != identity) || claim && evidence == nil {
		return EndpointRecord{}, fmt.Errorf("%w: endpoint claim/readiness state or identity is invalid", ErrInvalid)
	}
	if evidence != nil {
		if evidence.Identity != identity {
			return EndpointRecord{}, fmt.Errorf("%w: endpoint evidence epoch is stale", ErrConflict)
		}
		if err := evidence.ValidateFor(identity); err != nil || evidence.ProviderVersion != network.SupportedBondProviderVersion || evidence.OverlayAddress != endpoint.Endpoint.OverlayAddress || evidence.VerifiedAt.After(time.Now().UTC().Add(network.ProviderClockSkewTolerance)) {
			return EndpointRecord{}, fmt.Errorf("%w: invalid endpoint provider evidence", ErrInvalid)
		}
	}
	endpoint.Evidence = evidence
	if err := endpoint.Endpoint.Validate(); err != nil {
		return EndpointRecord{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	nodeKey, _ := etcdKey("nodes", nodeID)
	fingerprintKey, _ := etcdKey("node-fingerprints", certificateFingerprint)
	assignmentKey, _ := etcdKey("assignments", identity.AssignmentID)
	revisionKey, _ := etcdRevisionKey(identity.AtomID, identity.Generation)
	endpointKey := etcdBondEndpointKey(identity.AssignmentID)
	overlayKey := etcdBondNodeOverlayKey(nodeID)
	metaKey := etcdBondNetworkVersionKey()
	for attempt := 0; attempt < 8; attempt++ {
		_, nodeKV, fingerprintKV, err := authorizeEtcdNetworkNode(ctx, b.store, nodeID, certificateFingerprint)
		if err != nil {
			return EndpointRecord{}, err
		}
		viewMarkerKey := etcdBondViewVersionKey()
		values, _, err := b.store.GetMany(ctx, assignmentKey, revisionKey, endpointKey, overlayKey, metaKey, viewMarkerKey)
		if err != nil {
			return EndpointRecord{}, err
		}
		assignmentKV, assignmentExists := values[assignmentKey]
		revisionKV, revisionExists := values[revisionKey]
		if !assignmentExists || !revisionExists {
			return EndpointRecord{}, fmt.Errorf("%w: endpoint assignment or generation", ErrNotFound)
		}
		var assignment AssignmentRecord
		if err := decodeEtcdValue(assignmentKV.Value, "assignment", &assignment); err != nil {
			return EndpointRecord{}, err
		}
		var pinned domain.Revision
		if err := decodeEtcdValue(revisionKV.Value, "revision", &pinned); err != nil {
			return EndpointRecord{}, err
		}
		var pinnedSpec domain.AtomSpec
		if err := json.Unmarshal(pinned.Spec, &pinnedSpec); err != nil {
			return EndpointRecord{}, err
		}
		eligibleState := assignment.State == AssignmentRunning && endpoint.Ready || claim && (assignment.State == AssignmentStarting || assignment.State == AssignmentRunning)
		if assignment.ID != identity.AssignmentID || assignment.AtomID != identity.AtomID || assignment.Replica != identity.Replica || assignment.FencingEpoch != identity.FencingEpoch || assignment.Generation != identity.Generation || assignment.NodeID != nodeID || !eligibleState || assignment.StopRequestedAt != nil || !time.Now().UTC().Before(assignment.LeaseExpiresAt) || evidence != nil && validUntil.After(assignment.LeaseExpiresAt) || pinnedSpec.ServiceIdentity() != endpoint.Endpoint.Service {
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
		var old EndpointRecord
		if oldExists {
			if err := decodeEtcdValue(oldKV.Value, "bond_assignment_endpoint", &old); err != nil {
				return EndpointRecord{}, err
			}
			oldVersion = old.Version
			if old.Endpoint.OverlayAddress != endpoint.Endpoint.OverlayAddress {
				return EndpointRecord{}, fmt.Errorf("%w: endpoint overlay address is immutable within an assignment epoch", ErrConflict)
			}
			oldState := normalizedEndpointState(old)
			if endpointPublicationProofLive(old, time.Now().UTC()) && endpointContentEqual(old, endpoint) && evidenceEqual(old.Evidence, evidence) && (oldState == EndpointReady || oldState == EndpointClaimed) && (expectedVersion == old.Version-1 || expectedVersion == old.Version) && (claim || oldState == EndpointReady) {
				return old, nil
			}
			if evidence != nil && !claim && oldState != EndpointClaimed && oldState != EndpointReady {
				return EndpointRecord{}, fmt.Errorf("%w: endpoint must be claimed before readiness publication", ErrConflict)
			}
		}
		if evidence != nil && !oldExists && !claim {
			return EndpointRecord{}, fmt.Errorf("%w: endpoint must be claimed before readiness publication", ErrConflict)
		}
		if evidence != nil {
			markerKV, markerExists := values[viewMarkerKey]
			if !time.Now().UTC().Before(validUntil) || !markerExists || markerKV.ModRevision != viewVersion {
				return EndpointRecord{}, fmt.Errorf("%w: validated Bond view is stale or expired", ErrConflict)
			}
		}
		if oldVersion != expectedVersion {
			return EndpointRecord{}, fmt.Errorf("%w: endpoint version is %d, expected %d", ErrConflict, oldVersion, expectedVersion)
		}
		otherEndpoints, err := listEtcdBondRecords[EndpointRecord](ctx, b.store, "bond-assignment-endpoints", "bond_assignment_endpoint")
		if err != nil {
			return EndpointRecord{}, err
		}
		for _, other := range otherEndpoints {
			if other.Endpoint.NodeID != nodeID || other.Endpoint.Identity.AssignmentID == identity.AssignmentID || other.Endpoint.OverlayAddress != endpoint.Endpoint.OverlayAddress {
				continue
			}
			otherAssignmentKey, _ := etcdKey("assignments", other.Endpoint.Identity.AssignmentID)
			otherData, _, otherExists, err := b.store.Get(ctx, otherAssignmentKey)
			if err != nil {
				return EndpointRecord{}, err
			}
			if !otherExists {
				continue
			}
			var otherAssignment AssignmentRecord
			if err := decodeEtcdValue(otherData, "assignment", &otherAssignment); err != nil {
				return EndpointRecord{}, err
			}
			if otherAssignment.State != AssignmentStopped {
				return EndpointRecord{}, fmt.Errorf("%w: overlay address %s is already assigned on node %s", ErrConflict, endpoint.Endpoint.OverlayAddress, nodeID)
			}
		}
		global := etcdBondNetworkVersion{}
		metaKV, metaExists := values[metaKey]
		if metaExists {
			if err := decodeEtcdValue(metaKV.Value, "bond_network_version", &global); err != nil {
				return EndpointRecord{}, err
			}
		}
		result := endpoint
		if evidence != nil {
			result.ValidUntil = validUntil
		}
		result.Version, result.PublishedAt = oldVersion+1, time.Now().UTC()
		endpointData, err := encodeEtcdValue("bond_assignment_endpoint", result)
		if err != nil {
			return EndpointRecord{}, err
		}
		metaData, err := encodeEtcdValue("bond_network_version", etcdBondNetworkVersion{Version: global.Version + 1})
		if err != nil {
			return EndpointRecord{}, err
		}
		comparisons := []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(nodeKey), "=", nodeKV.ModRevision), clientv3.Compare(clientv3.ModRevision(fingerprintKey), "=", fingerprintKV.ModRevision), clientv3.Compare(clientv3.ModRevision(assignmentKey), "=", assignmentKV.ModRevision), clientv3.Compare(clientv3.ModRevision(revisionKey), "=", revisionKV.ModRevision)}
		comparisons = append(comparisons, clientv3.Compare(clientv3.ModRevision(overlayKey), "=", overlayKV.ModRevision))
		if metaExists {
			comparisons = append(comparisons, clientv3.Compare(clientv3.ModRevision(metaKey), "=", metaKV.ModRevision))
		} else {
			comparisons = append(comparisons, clientv3.Compare(clientv3.Version(metaKey), "=", 0))
		}
		if evidence != nil {
			markerKV := values[viewMarkerKey]
			comparisons = append(comparisons, clientv3.Compare(clientv3.ModRevision(viewMarkerKey), "=", markerKV.ModRevision))
			if !time.Now().UTC().Before(validUntil) {
				return EndpointRecord{}, fmt.Errorf("%w: validated Bond view expired before endpoint write", ErrConflict)
			}
		}
		if oldExists {
			comparisons = append(comparisons, clientv3.Compare(clientv3.ModRevision(endpointKey), "=", oldKV.ModRevision))
		} else {
			comparisons = append(comparisons, clientv3.Compare(clientv3.Version(endpointKey), "=", 0))
		}
		transaction := EtcdTransaction{If: comparisons, Then: []EtcdMutation{{Key: endpointKey, Value: endpointData}, {Key: metaKey, Value: metaData}}}
		if evidence != nil {
			transaction.NotAfter = validUntil
		}
		ok, err := b.store.Transact(ctx, transaction)
		if err != nil {
			if errors.Is(err, ErrEtcdCompareFailed) {
				continue
			}
			return EndpointRecord{}, err
		}
		if ok {
			return result, nil
		}
	}
	return EndpointRecord{}, ErrEtcdReadUnstable
}

func evidenceEqual(a, b *network.Evidence) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
}

func endpointPublicationProofLive(endpoint EndpointRecord, now time.Time) bool {
	return endpoint.Evidence == nil || !endpoint.ValidUntil.IsZero() && now.Before(endpoint.ValidUntil)
}

func normalizedEndpointState(endpoint EndpointRecord) EndpointState {
	if endpoint.State != "" {
		return endpoint.State
	}
	if endpoint.Ready {
		return EndpointReady
	}
	return EndpointWithdrawn
}

func (b *EtcdAtomBackend) WithdrawAssignmentEndpoint(ctx context.Context, nodeID, certificateFingerprint string, identity network.AssignmentIdentity) error {
	return b.withdrawAssignmentEndpoint(ctx, nodeID, certificateFingerprint, identity, nil)
}

func (b *EtcdAtomBackend) WithdrawAssignmentEndpointVersion(ctx context.Context, nodeID, certificateFingerprint string, identity network.AssignmentIdentity, expectedVersion int64) error {
	if expectedVersion < 0 {
		return fmt.Errorf("%w: nonnegative expected endpoint version is required", ErrInvalid)
	}
	return b.withdrawAssignmentEndpoint(ctx, nodeID, certificateFingerprint, identity, &expectedVersion)
}

func (b *EtcdAtomBackend) withdrawAssignmentEndpoint(ctx context.Context, nodeID, certificateFingerprint string, identity network.AssignmentIdentity, expectedVersion *int64) error {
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
			if expectedVersion != nil && *expectedVersion != 0 {
				return fmt.Errorf("%w: endpoint version is 0, expected %d", ErrConflict, *expectedVersion)
			}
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
		if expectedVersion != nil && normalizedEndpointState(current) == EndpointWithdrawn && *expectedVersion == current.Version-1 {
			return nil // exact retry after the original withdrawal committed
		}
		if expectedVersion != nil && current.Version != *expectedVersion {
			return fmt.Errorf("%w: endpoint version is %d, expected %d", ErrConflict, current.Version, *expectedVersion)
		}
		if normalizedEndpointState(current) == EndpointWithdrawn {
			return nil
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
		current.Ready = false
		current.State = EndpointWithdrawn
		current.Version++
		current.PublishedAt = time.Now().UTC()
		endpointData, err := encodeEtcdValue("bond_assignment_endpoint", current)
		if err != nil {
			return err
		}
		comparisons := []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(nodeKey), "=", nodeKV.ModRevision), clientv3.Compare(clientv3.ModRevision(fingerprintKey), "=", fingerprintKV.ModRevision), clientv3.Compare(clientv3.ModRevision(endpointKey), "=", endpointKV.ModRevision), clientv3.Compare(clientv3.ModRevision(assignmentKey), "=", assignmentKV.ModRevision)}
		if metaExists {
			comparisons = append(comparisons, clientv3.Compare(clientv3.ModRevision(metaKey), "=", metaKV.ModRevision))
		} else {
			comparisons = append(comparisons, clientv3.Compare(clientv3.Version(metaKey), "=", 0))
		}
		ok, err := b.store.Transact(ctx, EtcdTransaction{If: comparisons, Then: []EtcdMutation{{Key: endpointKey, Value: endpointData}, {Key: metaKey, Value: metaData}}})
		if err != nil {
			if errors.Is(err, ErrEtcdCompareFailed) {
				continue
			}
			return err
		}
		if ok {
			return nil
		}
	}
	return ErrEtcdReadUnstable
}

func (b *EtcdAtomBackend) ListBondNetworkView(ctx context.Context, nodeID, atomID string, generation int64) (BondNetworkView, error) {
	return b.listBondNetworkViewAtRevision(ctx, nodeID, atomID, generation, 0, time.Now().UTC())
}

func (b *EtcdAtomBackend) listBondNetworkViewAtRevision(ctx context.Context, nodeID, atomID string, generation, pinnedRevision int64, evaluatedAt time.Time) (BondNetworkView, error) {
	if ctx == nil || generation <= 0 {
		return BondNetworkView{}, fmt.Errorf("%w: context and positive generation are required", ErrInvalid)
	}
	if err := validateNodeID(nodeID); err != nil {
		return BondNetworkView{}, err
	}
	if err := validateNodeID(atomID); err != nil {
		return BondNetworkView{}, err
	}
	endpoints, revision, err := listEtcdBondRecordsAtRevision[EndpointRecord](ctx, b.store, "bond-assignment-endpoints", "bond_assignment_endpoint", pinnedRevision)
	if err != nil {
		return BondNetworkView{}, err
	}
	nodes, _, err := listEtcdBondRecordsAtRevision[NodeRecord](ctx, b.store, "nodes", "node", revision)
	if err != nil {
		return BondNetworkView{}, err
	}
	assignments, _, err := listEtcdBondRecordsAtRevision[AssignmentRecord](ctx, b.store, "assignments", "assignment", revision)
	if err != nil {
		return BondNetworkView{}, err
	}
	revisions, _, err := listEtcdBondRecordsAtRevision[domain.Revision](ctx, b.store, "revisions", "revision", revision)
	if err != nil {
		return BondNetworkView{}, err
	}
	overlays, _, err := listEtcdBondRecordsAtRevision[NodeOverlay](ctx, b.store, "bond-node-overlays", "bond_node_overlay", revision)
	if err != nil {
		return BondNetworkView{}, err
	}
	viewPrefix, _ := etcdCollectionPrefix("bond-view-version")
	viewMarker, markerRevision, _, err := b.store.List(ctx, viewPrefix, "", revision, 2)
	if err != nil {
		return BondNetworkView{}, err
	}
	if markerRevision != revision || len(viewMarker) > 1 {
		return BondNetworkView{}, ErrEtcdReadUnstable
	}
	viewVersion := int64(0)
	if len(viewMarker) == 1 {
		viewVersion = viewMarker[0].ModRevision
	}
	nodeByID, overlayByID, assignmentByID := map[string]NodeRecord{}, map[string]NodeOverlay{}, map[string]AssignmentRecord{}
	for _, node := range nodes {
		nodeByID[node.ID] = node
	}
	for _, overlay := range overlays {
		overlayByID[overlay.NodeID] = canonicalizeNodeOverlayKey(overlay)
	}
	for _, assignment := range assignments {
		assignmentByID[assignment.ID] = assignment
	}
	requester, exists := nodeByID[nodeID]
	if !exists || requester.Status != NodeStatusApproved {
		return BondNetworkView{}, ErrNodeUnauthorized
	}
	var sourceRevision *domain.Revision
	for i := range revisions {
		if revisions[i].AtomID == atomID && revisions[i].Number == generation {
			sourceRevision = &revisions[i]
			break
		}
	}
	if sourceRevision == nil {
		return BondNetworkView{}, fmt.Errorf("%w: revision %s/%d", ErrNotFound, atomID, generation)
	}
	var sourceSpec domain.AtomSpec
	if err := json.Unmarshal(sourceRevision.Spec, &sourceSpec); err != nil {
		return BondNetworkView{}, fmt.Errorf("decode pinned Atom generation: %w", err)
	}
	var sourceBoundary time.Time
	for _, assignment := range assignments {
		if assignment.NodeID == nodeID && assignment.AtomID == atomID && assignment.Generation == generation && assignmentEligibleForBondNetwork(assignment, evaluatedAt) {
			sourceBoundary = earlierBoundary(sourceBoundary, assignment.LeaseExpiresAt)
		}
	}
	if sourceBoundary.IsZero() {
		return BondNetworkView{}, ErrNodeUnauthorized
	}
	if len(viewMarker) == 0 {
		// Older Etcd state may predate the invalidation marker. Bootstrap it only
		// after source authorization, then rebuild the view at the new snapshot.
		if err := ensureEtcdBondViewMarker(ctx, b.store); err != nil {
			return BondNetworkView{}, err
		}
		return b.ListBondNetworkView(ctx, nodeID, atomID, generation)
	}
	view := BondNetworkView{Version: viewVersion, EvaluatedAt: evaluatedAt, ValidUntil: sourceBoundary, Peers: []NodeOverlay{}, Endpoints: []EndpointRecord{}}
	destinations := make(map[domain.ServiceIdentity]struct{})
	for _, bond := range sourceSpec.Network.Bonds {
		destination, _, validationErr := bond.ValidateFor(sourceSpec.ServiceIdentity())
		if validationErr != nil {
			return BondNetworkView{}, fmt.Errorf("%w: invalid stored Bond policy: %s", ErrInvalid, validationErr)
		}
		destinations[destination] = struct{}{}
	}
	if len(destinations) == 0 {
		return view, nil
	}
	peerIDs := map[string]struct{}{nodeID: {}}
	for _, endpoint := range endpoints {
		if !endpoint.Ready || !endpointPublicationProofLive(endpoint, evaluatedAt) {
			continue
		}
		identity := endpoint.Endpoint.Identity
		assignment, ok := assignmentByID[identity.AssignmentID]
		if !ok || assignment.State != AssignmentRunning || assignment.StopRequestedAt != nil || !evaluatedAt.Before(assignment.LeaseExpiresAt) || assignment.NodeID != endpoint.Endpoint.NodeID || assignment.AtomID != identity.AtomID || assignment.Generation != identity.Generation || assignment.Replica != identity.Replica || assignment.FencingEpoch != identity.FencingEpoch {
			continue
		}
		destinationService := domain.ServiceIdentity{}
		for i := range revisions {
			if revisions[i].AtomID == assignment.AtomID && revisions[i].Number == assignment.Generation {
				var spec domain.AtomSpec
				if err := json.Unmarshal(revisions[i].Spec, &spec); err != nil {
					return BondNetworkView{}, err
				}
				destinationService = spec.ServiceIdentity()
				break
			}
		}
		if _, ok := destinations[destinationService]; !ok {
			continue
		}
		targetNode, ok := nodeByID[endpoint.Endpoint.NodeID]
		if !ok || targetNode.Status != NodeStatusApproved {
			continue
		}
		overlay, ok := overlayByID[endpoint.Endpoint.NodeID]
		if !ok || !addressInOverlay(overlay.OverlayCIDR, endpoint.Endpoint.OverlayAddress) {
			continue
		}
		endpoint.State = EndpointReady
		view.Endpoints = append(view.Endpoints, endpoint)
		view.ValidUntil = earlierBoundary(view.ValidUntil, assignment.LeaseExpiresAt)
		if !endpoint.ValidUntil.IsZero() {
			view.ValidUntil = earlierBoundary(view.ValidUntil, endpoint.ValidUntil)
		}
		peerIDs[endpoint.Endpoint.NodeID] = struct{}{}
	}
	for peerID := range peerIDs {
		if overlay, ok := overlayByID[peerID]; ok {
			view.Peers = append(view.Peers, overlay)
		}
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

func (b *EtcdAtomBackend) ListBondNetworkViewForAssignment(ctx context.Context, nodeID string, identity network.AssignmentIdentity) (BondNetworkView, error) {
	if err := identity.Validate(); err != nil {
		return BondNetworkView{}, err
	}
	_, preflightRevision, err := listEtcdBondRecordsAtRevision[EndpointRecord](ctx, b.store, "bond-assignment-endpoints", "bond_assignment_endpoint", 0)
	if err != nil {
		return BondNetworkView{}, err
	}
	assignments, _, err := listEtcdBondRecordsAtRevision[AssignmentRecord](ctx, b.store, "assignments", "assignment", preflightRevision)
	if err != nil {
		return BondNetworkView{}, err
	}
	nodes, _, err := listEtcdBondRecordsAtRevision[NodeRecord](ctx, b.store, "nodes", "node", preflightRevision)
	if err != nil {
		return BondNetworkView{}, err
	}
	var preflightTarget *AssignmentRecord
	for i := range assignments {
		if assignments[i].ID == identity.AssignmentID {
			preflightTarget = &assignments[i]
			break
		}
	}
	approvedNode := false
	for _, node := range nodes {
		if node.ID == nodeID && node.Status == NodeStatusApproved {
			approvedNode = true
			break
		}
	}
	now := time.Now().UTC()
	if preflightTarget == nil || !approvedNode || preflightTarget.AtomID != identity.AtomID || preflightTarget.Generation != identity.Generation || preflightTarget.Replica != identity.Replica || preflightTarget.FencingEpoch != identity.FencingEpoch || preflightTarget.NodeID != nodeID || (preflightTarget.State != AssignmentStarting && preflightTarget.State != AssignmentRunning) || preflightTarget.StopRequestedAt != nil || !now.Before(preflightTarget.LeaseExpiresAt) {
		return BondNetworkView{}, ErrNodeUnauthorized
	}
	if err := ensureEtcdBondViewMarker(ctx, b.store); err != nil {
		return BondNetworkView{}, err
	}
	endpoints, revision, err := listEtcdBondRecordsAtRevision[EndpointRecord](ctx, b.store, "bond-assignment-endpoints", "bond_assignment_endpoint", 0)
	if err != nil {
		return BondNetworkView{}, err
	}
	now = time.Now().UTC()
	view, err := b.listBondNetworkViewAtRevision(ctx, nodeID, identity.AtomID, identity.Generation, revision, now)
	if err != nil {
		return BondNetworkView{}, err
	}
	assignments, _, err = listEtcdBondRecordsAtRevision[AssignmentRecord](ctx, b.store, "assignments", "assignment", revision)
	if err != nil {
		return BondNetworkView{}, err
	}
	nodes, _, err = listEtcdBondRecordsAtRevision[NodeRecord](ctx, b.store, "nodes", "node", revision)
	if err != nil {
		return BondNetworkView{}, err
	}
	overlays, _, err := listEtcdBondRecordsAtRevision[NodeOverlay](ctx, b.store, "bond-node-overlays", "bond_node_overlay", revision)
	if err != nil {
		return BondNetworkView{}, err
	}
	revisions, _, err := listEtcdBondRecordsAtRevision[domain.Revision](ctx, b.store, "revisions", "revision", revision)
	if err != nil {
		return BondNetworkView{}, err
	}
	assignmentByID := map[string]AssignmentRecord{}
	nodeByID := map[string]NodeRecord{}
	overlayByID := map[string]NodeOverlay{}
	revisionByID := map[string]domain.Revision{}
	for _, value := range assignments {
		assignmentByID[value.ID] = value
	}
	for _, value := range nodes {
		nodeByID[value.ID] = value
	}
	for _, value := range overlays {
		overlayByID[value.NodeID] = canonicalizeNodeOverlayKey(value)
	}
	for _, value := range revisions {
		revisionByID[bondRevisionKey(value.AtomID, value.Number)] = value
	}
	target, ok := assignmentByID[identity.AssignmentID]
	if !ok || target.AtomID != identity.AtomID || target.Generation != identity.Generation || target.Replica != identity.Replica || target.FencingEpoch != identity.FencingEpoch || target.NodeID != nodeID || (target.State != AssignmentStarting && target.State != AssignmentRunning) || target.StopRequestedAt != nil || !now.Before(target.LeaseExpiresAt) {
		return BondNetworkView{}, ErrNodeUnauthorized
	}
	view.ValidUntil = earlierBoundary(view.ValidUntil, target.LeaseExpiresAt)
	targetRevision, ok := revisionByID[bondRevisionKey(identity.AtomID, identity.Generation)]
	if !ok {
		return BondNetworkView{}, ErrNotFound
	}
	var targetSpec domain.AtomSpec
	if err := json.Unmarshal(targetRevision.Spec, &targetSpec); err != nil {
		return BondNetworkView{}, err
	}
	view.IngressRules = []BondIngressRule{}
	peerByID := map[string]NodeOverlay{}
	for _, peer := range view.Peers {
		peerByID[peer.NodeID] = peer
	}
	ingressByKey := map[string]BondIngressRule{}
	for _, endpoint := range endpoints {
		endpointState := normalizedEndpointState(endpoint)
		if endpointState != EndpointReady && endpointState != EndpointClaimed || endpoint.Evidence == nil || !endpointPublicationProofLive(endpoint, now) {
			continue
		}
		assignment, exists := assignmentByID[endpoint.Endpoint.Identity.AssignmentID]
		if !exists || (assignment.State != AssignmentStarting && assignment.State != AssignmentRunning) || assignment.StopRequestedAt != nil || !now.Before(assignment.LeaseExpiresAt) || assignment.NodeID != endpoint.Endpoint.NodeID || assignment.AtomID != endpoint.Endpoint.Identity.AtomID || assignment.Generation != endpoint.Endpoint.Identity.Generation || assignment.Replica != endpoint.Endpoint.Identity.Replica || assignment.FencingEpoch != endpoint.Endpoint.Identity.FencingEpoch {
			continue
		}
		node, exists := nodeByID[endpoint.Endpoint.NodeID]
		overlay, overlayExists := overlayByID[endpoint.Endpoint.NodeID]
		if !exists || node.Status != NodeStatusApproved || !overlayExists || !addressInOverlay(overlay.OverlayCIDR, endpoint.Endpoint.OverlayAddress) {
			continue
		}
		sourceRevision, exists := revisionByID[bondRevisionKey(assignment.AtomID, assignment.Generation)]
		if !exists {
			continue
		}
		var sourceSpec domain.AtomSpec
		if err := json.Unmarshal(sourceRevision.Spec, &sourceSpec); err != nil {
			return BondNetworkView{}, err
		}
		if sourceSpec.ServiceIdentity() != endpoint.Endpoint.Service {
			continue
		}
		for _, bond := range sourceSpec.Network.Bonds {
			destination, protocol, validationErr := bond.ValidateFor(sourceSpec.ServiceIdentity())
			if validationErr != nil {
				return BondNetworkView{}, fmt.Errorf("%w: invalid stored ingress Bond: %s", ErrInvalid, validationErr)
			}
			if destination != targetSpec.ServiceIdentity() {
				continue
			}
			validUntil := earlierBoundary(earlierBoundary(endpoint.ValidUntil, assignment.LeaseExpiresAt), view.ValidUntil)
			if validUntil.IsZero() || !now.Before(validUntil) {
				continue
			}
			key := endpoint.Endpoint.Identity.AssignmentID + "/" + string(protocol)
			rule := ingressByKey[key]
			if rule.Source.Identity.AssignmentID == "" {
				rule = BondIngressRule{Source: endpoint.Endpoint, Protocol: protocol, ValidUntil: validUntil, Ports: []uint16{}}
			} else {
				rule.ValidUntil = earlierBoundary(rule.ValidUntil, validUntil)
			}
			rule.Ports = append(rule.Ports, bond.Ports...)
			ingressByKey[key] = rule
			view.ValidUntil = earlierBoundary(view.ValidUntil, validUntil)
			if endpoint.Endpoint.NodeID != nodeID {
				peerByID[overlay.NodeID] = overlay
			}
		}
	}
	for _, rule := range ingressByKey {
		sort.Slice(rule.Ports, func(i, j int) bool { return rule.Ports[i] < rule.Ports[j] })
		rule.Ports = compactBondPorts(rule.Ports)
		view.IngressRules = append(view.IngressRules, rule)
	}
	capBondIngressRules(view.IngressRules, view.ValidUntil)
	view.Peers = view.Peers[:0]
	for _, peer := range peerByID {
		view.Peers = append(view.Peers, peer)
	}
	sort.Slice(view.Peers, func(i, j int) bool { return view.Peers[i].NodeID < view.Peers[j].NodeID })
	sort.Slice(view.IngressRules, func(i, j int) bool {
		a, b := view.IngressRules[i], view.IngressRules[j]
		if a.Source.Identity.AssignmentID != b.Source.Identity.AssignmentID {
			return a.Source.Identity.AssignmentID < b.Source.Identity.AssignmentID
		}
		return a.Protocol < b.Protocol
	})
	return view, nil
}

func bondRevisionKey(atomID string, generation int64) string {
	return fmt.Sprintf("%s/%d", atomID, generation)
}
func compactBondPorts(values []uint16) []uint16 {
	if len(values) < 2 {
		return values
	}
	out := values[:1]
	for _, value := range values[1:] {
		if value != out[len(out)-1] {
			out = append(out, value)
		}
	}
	return out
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
	if err != nil || len(key) != 32 || allZeroBytes(key) || base64.StdEncoding.EncodeToString(key) != overlay.PublicKey {
		return fmt.Errorf("%w: WireGuard public key must be 32 bytes in standard base64", ErrInvalid)
	}
	return nil
}

func validateLegacyNodeOverlay(overlay NodeOverlay) error {
	decoded, err := base64.StdEncoding.DecodeString(overlay.PublicKey)
	if err != nil || len(decoded) != 32 || allZeroBytes(decoded) {
		return fmt.Errorf("%w: invalid legacy WireGuard public key", ErrInvalid)
	}
	overlay.PublicKey = base64.StdEncoding.EncodeToString(decoded)
	return validateNodeOverlay(overlay)
}

func allZeroBytes(value []byte) bool {
	for _, b := range value {
		if b != 0 {
			return false
		}
	}
	return true
}

func sameWireGuardPublicKey(a, b string) bool {
	decodedA, errA := base64.StdEncoding.DecodeString(a)
	decodedB, errB := base64.StdEncoding.DecodeString(b)
	return errA == nil && errB == nil && len(decodedA) == 32 && len(decodedB) == 32 && string(decodedA) == string(decodedB)
}

func canonicalWireGuardPublicKey(value string) string {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(decoded) != 32 {
		return value
	}
	return base64.StdEncoding.EncodeToString(decoded)
}

func canonicalizeNodeOverlayKey(overlay NodeOverlay) NodeOverlay {
	overlay.PublicKey = canonicalWireGuardPublicKey(overlay.PublicKey)
	return overlay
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
	return a.Endpoint == b.Endpoint && normalizedEndpointState(a) == normalizedEndpointState(b)
}

func assignmentEligibleForBondNetwork(item AssignmentRecord, now time.Time) bool {
	return (item.State == AssignmentProposed || item.State == AssignmentAcknowledged || item.State == AssignmentStarting || item.State == AssignmentRunning) && item.StopRequestedAt == nil && now.Before(item.LeaseExpiresAt)
}

func parseAssignmentLease(value string) (time.Time, error) {
	lease, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse assignment lease: %w", err)
	}
	return lease, nil
}

func earlierBoundary(current, candidate time.Time) time.Time {
	if current.IsZero() || candidate.Before(current) {
		return candidate
	}
	return current
}

func capBondIngressRules(rules []BondIngressRule, boundary time.Time) {
	for index := range rules {
		rules[index].ValidUntil = earlierBoundary(rules[index].ValidUntil, boundary)
	}
}

func atomSpecAtRevision(ctx context.Context, tx *sql.Tx, atomID string, generation int64) (domain.AtomSpec, error) {
	revision, err := scanRevision(tx.QueryRowContext(ctx, revisionSelect+` WHERE atom_id=? AND number=?`, atomID, generation))
	if err != nil {
		return domain.AtomSpec{}, err
	}
	var spec domain.AtomSpec
	if err := json.Unmarshal(revision.Spec, &spec); err != nil {
		return domain.AtomSpec{}, fmt.Errorf("decode pinned Atom generation: %w", err)
	}
	return spec, nil
}

func atomServiceAtRevision(ctx context.Context, tx *sql.Tx, atomID string, generation int64) (domain.ServiceIdentity, error) {
	spec, err := atomSpecAtRevision(ctx, tx, atomID, generation)
	if err != nil {
		return domain.ServiceIdentity{}, err
	}
	return spec.ServiceIdentity(), nil
}

func sourceAssignmentBoundaryTx(ctx context.Context, tx *sql.Tx, nodeID, atomID string, generation int64, evaluatedAt time.Time) (time.Time, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id FROM assignments WHERE target_node_id=? AND atom_id=? AND generation=? AND state IN ('proposed','acknowledged','starting','running') ORDER BY id`, nodeID, atomID, generation)
	if err != nil {
		return time.Time{}, err
	}
	defer rows.Close()
	var boundary time.Time
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return time.Time{}, err
		}
		item, err := scanAssignment(tx.QueryRowContext(ctx, assignmentSelect+` WHERE id=?`, id))
		if err != nil {
			return time.Time{}, err
		}
		if assignmentEligibleForBondNetwork(item, evaluatedAt) {
			boundary = earlierBoundary(boundary, item.LeaseExpiresAt)
		}
	}
	if err := rows.Err(); err != nil {
		return time.Time{}, err
	}
	return boundary, nil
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
		if sameWireGuardPublicKey(overlay.PublicKey, other.PublicKey) {
			_ = rows.Close()
			return NodeOverlay{}, fmt.Errorf("%w: WireGuard public key is already registered to node %s", ErrConflict, otherID)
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

func (s *Store) GetBondNodeOverlay(ctx context.Context, nodeID string) (NodeOverlay, error) {
	if err := validateNodeID(nodeID); err != nil {
		return NodeOverlay{}, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return NodeOverlay{}, err
	}
	defer tx.Rollback()
	overlay, exists, err := getNodeOverlayTx(ctx, tx, nodeID)
	if err != nil {
		return NodeOverlay{}, err
	}
	if !exists {
		return NodeOverlay{}, ErrNotFound
	}
	overlay.PublicKey = canonicalWireGuardPublicKey(overlay.PublicKey)
	return overlay, tx.Commit()
}

func (s *Store) ListBondNodeOverlays(ctx context.Context, nodeID string) ([]NodeOverlay, error) {
	if err := validateNodeID(nodeID); err != nil {
		return nil, err
	}
	if _, err := s.GetBondNodeOverlay(ctx, nodeID); err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT overlay_json FROM bond_node_overlays ORDER BY node_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var overlays []NodeOverlay
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var overlay NodeOverlay
		if err := json.Unmarshal(raw, &overlay); err != nil {
			return nil, err
		}
		overlays = append(overlays, overlay)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return filterApprovedSQLiteBondOverlays(ctx, s.db, overlays)
}

func (s *Store) ListBondNodeOverlaysVersioned(ctx context.Context, nodeID string) ([]NodeOverlay, int64, error) {
	if err := validateNodeID(nodeID); err != nil {
		return nil, 0, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback()
	var version int64
	if err := tx.QueryRowContext(ctx, `SELECT version FROM bond_network_meta WHERE id=1`).Scan(&version); err != nil {
		return nil, 0, err
	}
	var requesterStatus string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM enrolled_nodes WHERE id=?`, nodeID).Scan(&requesterStatus); err != nil {
		return nil, 0, err
	}
	if requesterStatus != NodeStatusApproved {
		return nil, 0, ErrNodeUnauthorized
	}
	rows, err := tx.QueryContext(ctx, `SELECT o.overlay_json FROM bond_node_overlays o JOIN enrolled_nodes n ON n.id=o.node_id WHERE n.status=? ORDER BY o.node_id`, NodeStatusApproved)
	if err != nil {
		return nil, 0, err
	}
	var overlays []NodeOverlay
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			rows.Close()
			return nil, 0, err
		}
		var overlay NodeOverlay
		if err := json.Unmarshal(raw, &overlay); err != nil {
			rows.Close()
			return nil, 0, err
		}
		overlays = append(overlays, overlay)
	}
	if err := rows.Close(); err != nil {
		return nil, 0, err
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if err := tx.Commit(); err != nil {
		return nil, 0, err
	}
	return overlays, version, nil
}

func filterApprovedBondOverlays(ctx context.Context, store *EtcdStore, overlays []NodeOverlay) ([]NodeOverlay, error) {
	nodes, err := listEtcdBondRecords[NodeRecord](ctx, store, "nodes", "node")
	if err != nil {
		return nil, err
	}
	approved := make(map[string]bool, len(nodes))
	for _, node := range nodes {
		approved[node.ID] = node.Status == NodeStatusApproved
	}
	result := make([]NodeOverlay, 0, len(overlays))
	for _, overlay := range overlays {
		if approved[overlay.NodeID] {
			overlay = canonicalizeNodeOverlayKey(overlay)
			result = append(result, overlay)
		}
	}
	return result, nil
}

func filterApprovedSQLiteBondOverlays(ctx context.Context, db *sql.DB, overlays []NodeOverlay) ([]NodeOverlay, error) {
	rows, err := db.QueryContext(ctx, `SELECT id FROM enrolled_nodes WHERE status=? ORDER BY id`, NodeStatusApproved)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	approved := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		approved[id] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	result := make([]NodeOverlay, 0, len(overlays))
	for _, overlay := range overlays {
		if approved[overlay.NodeID] {
			overlay = canonicalizeNodeOverlayKey(overlay)
			result = append(result, overlay)
		}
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
	return canonicalizeNodeOverlayKey(result), true, nil
}

func bumpBondNetworkVersion(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `UPDATE bond_network_meta SET version=version+1 WHERE id=1`); err != nil {
		return fmt.Errorf("advance Bond network view version: %w", err)
	}
	return nil
}

func (s *Store) PublishAssignmentEndpoint(ctx context.Context, nodeID, certificateFingerprint string, identity network.AssignmentIdentity, expectedVersion int64, endpoint EndpointRecord) (EndpointRecord, error) {
	return s.publishAssignmentEndpoint(ctx, nodeID, certificateFingerprint, identity, expectedVersion, 0, time.Time{}, endpoint, nil)
}

func (s *Store) PublishVerifiedAssignmentEndpoint(ctx context.Context, nodeID, certificateFingerprint string, identity network.AssignmentIdentity, expectedVersion, viewVersion int64, validUntil time.Time, endpoint EndpointRecord, evidence network.Evidence) (EndpointRecord, error) {
	endpoint.Ready, endpoint.State = true, EndpointReady
	return s.publishAssignmentEndpoint(ctx, nodeID, certificateFingerprint, identity, expectedVersion, viewVersion, validUntil, endpoint, &evidence)
}

func (s *Store) ClaimAssignmentEndpoint(ctx context.Context, nodeID, certificateFingerprint string, identity network.AssignmentIdentity, expectedVersion, viewVersion int64, validUntil time.Time, endpoint EndpointRecord, evidence network.Evidence) (EndpointRecord, error) {
	endpoint.Ready, endpoint.State = false, EndpointClaimed
	return s.publishAssignmentEndpoint(ctx, nodeID, certificateFingerprint, identity, expectedVersion, viewVersion, validUntil, endpoint, &evidence)
}

func (s *Store) publishAssignmentEndpoint(ctx context.Context, nodeID, certificateFingerprint string, identity network.AssignmentIdentity, expectedVersion, viewVersion int64, validUntil time.Time, endpoint EndpointRecord, evidence *network.Evidence) (EndpointRecord, error) {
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
	endpoint.State = normalizedEndpointState(endpoint)
	claim := endpoint.State == EndpointClaimed
	if endpoint.Endpoint.Identity != identity {
		return EndpointRecord{}, fmt.Errorf("%w: endpoint assignment epoch is stale", ErrConflict)
	}
	if endpoint.State != EndpointReady && !claim || endpoint.Ready != (endpoint.State == EndpointReady) || endpoint.Version != 0 || !endpoint.PublishedAt.IsZero() || endpoint.Endpoint.Identity != identity || endpoint.Endpoint.NodeID != nodeID || evidence != nil && (viewVersion < 0 || validUntil.IsZero() || evidence.ViewVersion != viewVersion || evidence.Identity != identity) || claim && evidence == nil {
		return EndpointRecord{}, fmt.Errorf("%w: endpoint claim/readiness state or identity is invalid", ErrInvalid)
	}
	if evidence != nil {
		if evidence.Identity != identity {
			return EndpointRecord{}, fmt.Errorf("%w: endpoint evidence epoch is stale", ErrConflict)
		}
		if err := evidence.ValidateFor(identity); err != nil || evidence.ProviderVersion != network.SupportedBondProviderVersion || evidence.OverlayAddress != endpoint.Endpoint.OverlayAddress || evidence.VerifiedAt.After(time.Now().UTC().Add(network.ProviderClockSkewTolerance)) {
			return EndpointRecord{}, fmt.Errorf("%w: invalid endpoint provider evidence", ErrInvalid)
		}
	}
	endpoint.Evidence = evidence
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
	var assignmentNode, assignmentState, stopRequestedAt string
	var leaseExpiresAt string
	err = tx.QueryRowContext(ctx, `SELECT atom_id,replica_index,fencing_epoch,generation,target_node_id,state,stop_requested_at,lease_expires_at FROM assignments WHERE id=?`, identity.AssignmentID).Scan(&atomID, &replica, &fencingEpoch, &generation, &assignmentNode, &assignmentState, &stopRequestedAt, &leaseExpiresAt)
	leaseExpiry, leaseParseErr := parseAssignmentLease(leaseExpiresAt)
	stateEligible := assignmentState == string(AssignmentRunning) && endpoint.Ready || claim && (assignmentState == string(AssignmentStarting) || assignmentState == string(AssignmentRunning))
	if errors.Is(err, sql.ErrNoRows) || err == nil && (atomID != identity.AtomID || replica != identity.Replica || fencingEpoch != identity.FencingEpoch || generation != identity.Generation || assignmentNode != nodeID || !stateEligible || stopRequestedAt != "" || leaseParseErr != nil || !time.Now().UTC().Before(leaseExpiry) || evidence != nil && validUntil.After(leaseExpiry)) {
		return EndpointRecord{}, fmt.Errorf("%w: endpoint assignment identity is stale or not eligible", ErrConflict)
	}
	if err != nil {
		return EndpointRecord{}, fmt.Errorf("read endpoint assignment: %w", err)
	}
	service, err := atomServiceAtRevision(ctx, tx, atomID, generation)
	if err != nil {
		return EndpointRecord{}, err
	}
	if service != endpoint.Endpoint.Service {
		return EndpointRecord{}, fmt.Errorf("%w: endpoint service does not match its pinned Atom generation", ErrConflict)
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
	var old EndpointRecord
	if exists {
		if err := json.Unmarshal(oldRaw, &old); err != nil {
			return EndpointRecord{}, fmt.Errorf("decode existing endpoint: %w", err)
		}
		if old.Endpoint.OverlayAddress != endpoint.Endpoint.OverlayAddress {
			return EndpointRecord{}, fmt.Errorf("%w: endpoint overlay address is immutable within an assignment epoch", ErrConflict)
		}
		oldState := normalizedEndpointState(old)
		if endpointPublicationProofLive(old, time.Now().UTC()) && endpointContentEqual(old, endpoint) && evidenceEqual(old.Evidence, evidence) && (oldState == EndpointReady || oldState == EndpointClaimed) && (expectedVersion == old.Version-1 || expectedVersion == old.Version) && (claim || oldState == EndpointReady) {
			return old, nil
		}
		if evidence != nil && !claim && oldState != EndpointClaimed && oldState != EndpointReady {
			return EndpointRecord{}, fmt.Errorf("%w: endpoint must be claimed before readiness publication", ErrConflict)
		}
	}
	if evidence != nil && !exists && !claim {
		return EndpointRecord{}, fmt.Errorf("%w: endpoint must be claimed before readiness publication", ErrConflict)
	}
	if evidence != nil {
		var currentViewVersion int64
		if err := tx.QueryRowContext(ctx, `SELECT version FROM bond_network_meta WHERE id=1`).Scan(&currentViewVersion); err != nil {
			return EndpointRecord{}, err
		}
		if !time.Now().UTC().Before(validUntil) || currentViewVersion != viewVersion {
			return EndpointRecord{}, fmt.Errorf("%w: validated Bond view is stale or expired", ErrConflict)
		}
	}
	if oldVersion != expectedVersion {
		return EndpointRecord{}, fmt.Errorf("%w: endpoint version is %d, expected %d", ErrConflict, oldVersion, expectedVersion)
	}
	if err := ensureEndpointAddressAvailableTx(ctx, tx, nodeID, endpoint.Endpoint.OverlayAddress, identity.AssignmentID); err != nil {
		return EndpointRecord{}, err
	}
	if evidence != nil && !time.Now().UTC().Before(validUntil) {
		return EndpointRecord{}, fmt.Errorf("%w: validated Bond view expired before endpoint write", ErrConflict)
	}
	now := time.Now().UTC()
	result := endpoint
	if evidence != nil {
		result.ValidUntil = validUntil
	}
	result.Version, result.PublishedAt = oldVersion+1, now
	readyValue := 0
	if result.Ready {
		readyValue = 1
	}
	data, err := json.Marshal(result)
	if err != nil {
		return EndpointRecord{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO bond_assignment_endpoints(assignment_id,atom_id,generation,replica_index,fencing_epoch,node_id,version,ready,endpoint_json,published_at) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(assignment_id) DO UPDATE SET generation=excluded.generation,replica_index=excluded.replica_index,fencing_epoch=excluded.fencing_epoch,node_id=excluded.node_id,version=excluded.version,ready=excluded.ready,endpoint_json=excluded.endpoint_json,published_at=excluded.published_at`, identity.AssignmentID, atomID, generation, replica, fencingEpoch, nodeID, result.Version, readyValue, data, timestamp(now))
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

func ensureEndpointAddressAvailableTx(ctx context.Context, tx *sql.Tx, nodeID string, address netip.Addr, exceptAssignmentID string) error {
	rows, err := tx.QueryContext(ctx, `SELECT e.assignment_id,e.endpoint_json FROM bond_assignment_endpoints e JOIN assignments a ON a.id=e.assignment_id WHERE e.node_id=? AND e.assignment_id<>? AND a.state!='stopped'`, nodeID, exceptAssignmentID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var assignmentID string
		var raw []byte
		if err := rows.Scan(&assignmentID, &raw); err != nil {
			return err
		}
		var current EndpointRecord
		if err := json.Unmarshal(raw, &current); err != nil {
			return fmt.Errorf("decode endpoint address owner %s: %w", assignmentID, err)
		}
		if current.Endpoint.OverlayAddress == address {
			return fmt.Errorf("%w: overlay address %s is already assigned on node %s", ErrConflict, address, nodeID)
		}
	}
	return rows.Err()
}

func (s *Store) WithdrawAssignmentEndpoint(ctx context.Context, nodeID, certificateFingerprint string, identity network.AssignmentIdentity) error {
	return s.withdrawAssignmentEndpoint(ctx, nodeID, certificateFingerprint, identity, nil)
}

func (s *Store) WithdrawAssignmentEndpointVersion(ctx context.Context, nodeID, certificateFingerprint string, identity network.AssignmentIdentity, expectedVersion int64) error {
	if expectedVersion < 0 {
		return fmt.Errorf("%w: nonnegative expected endpoint version is required", ErrInvalid)
	}
	return s.withdrawAssignmentEndpoint(ctx, nodeID, certificateFingerprint, identity, &expectedVersion)
}

func (s *Store) withdrawAssignmentEndpoint(ctx context.Context, nodeID, certificateFingerprint string, identity network.AssignmentIdentity, expectedVersion *int64) error {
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
		if expectedVersion != nil && *expectedVersion != 0 {
			return fmt.Errorf("%w: endpoint version is 0, expected %d", ErrConflict, *expectedVersion)
		}
		return nil
	}
	if err != nil {
		return err
	}
	if atomID != identity.AtomID || generation != identity.Generation || replica != identity.Replica || fencingEpoch != identity.FencingEpoch || endpointNode != nodeID {
		return fmt.Errorf("%w: endpoint withdrawal identity is stale", ErrConflict)
	}
	var raw []byte
	var currentVersion int64
	if err := tx.QueryRowContext(ctx, `SELECT endpoint_json,version FROM bond_assignment_endpoints WHERE assignment_id=?`, identity.AssignmentID).Scan(&raw, &currentVersion); err != nil {
		return err
	}
	var tombstone EndpointRecord
	if err := json.Unmarshal(raw, &tombstone); err != nil {
		return err
	}
	if expectedVersion != nil && normalizedEndpointState(tombstone) == EndpointWithdrawn && *expectedVersion == currentVersion-1 {
		return nil // exact retry after the original withdrawal committed
	}
	if expectedVersion != nil && currentVersion != *expectedVersion {
		return fmt.Errorf("%w: endpoint version is %d, expected %d", ErrConflict, currentVersion, *expectedVersion)
	}
	if normalizedEndpointState(tombstone) == EndpointWithdrawn {
		return nil
	}
	tombstone.Ready = false
	tombstone.State = EndpointWithdrawn
	tombstone.Version, tombstone.PublishedAt = currentVersion+1, time.Now().UTC()
	data, err := json.Marshal(tombstone)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE bond_assignment_endpoints SET version=?,ready=0,endpoint_json=?,published_at=? WHERE assignment_id=? AND node_id=? AND atom_id=? AND generation=? AND replica_index=? AND fencing_epoch=?`, tombstone.Version, data, timestamp(tombstone.PublishedAt), identity.AssignmentID, nodeID, identity.AtomID, identity.Generation, identity.Replica, identity.FencingEpoch); err != nil {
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
	view, err := s.listBondNetworkViewTx(ctx, tx, nodeID, atomID, generation, time.Now().UTC())
	if err != nil {
		return BondNetworkView{}, err
	}
	return view, tx.Commit()
}

func (s *Store) listBondNetworkViewTx(ctx context.Context, tx *sql.Tx, nodeID, atomID string, generation int64, evaluatedAt time.Time) (BondNetworkView, error) {
	var status string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM enrolled_nodes WHERE id=?`, nodeID).Scan(&status); errors.Is(err, sql.ErrNoRows) || err == nil && status != NodeStatusApproved {
		return BondNetworkView{}, ErrNodeUnauthorized
	} else if err != nil {
		return BondNetworkView{}, err
	}
	sourceSpec, err := atomSpecAtRevision(ctx, tx, atomID, generation)
	if err != nil {
		return BondNetworkView{}, err
	}
	sourceBoundary, err := sourceAssignmentBoundaryTx(ctx, tx, nodeID, atomID, generation, evaluatedAt)
	if err != nil {
		return BondNetworkView{}, err
	}
	if sourceBoundary.IsZero() {
		return BondNetworkView{}, ErrNodeUnauthorized
	}
	var version int64
	if err := tx.QueryRowContext(ctx, `SELECT version FROM bond_network_meta WHERE id=1`).Scan(&version); err != nil {
		return BondNetworkView{}, err
	}
	view := BondNetworkView{Version: version, EvaluatedAt: evaluatedAt, ValidUntil: sourceBoundary, Peers: []NodeOverlay{}, Endpoints: []EndpointRecord{}}
	destinations := make(map[domain.ServiceIdentity]struct{})
	source := sourceSpec.ServiceIdentity()
	for _, bond := range sourceSpec.Network.Bonds {
		destination, _, validationErr := bond.ValidateFor(source)
		if validationErr != nil {
			return BondNetworkView{}, fmt.Errorf("%w: invalid stored Bond policy: %s", ErrInvalid, validationErr)
		}
		destinations[destination] = struct{}{}
	}
	if len(destinations) == 0 {
		return view, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT e.assignment_id,e.endpoint_json,e.node_id,e.atom_id,e.generation,e.replica_index,e.fencing_epoch,a.id,a.atom_id,a.generation,a.replica_index,a.fencing_epoch,a.target_node_id,a.lease_expires_at FROM bond_assignment_endpoints e JOIN assignments a ON a.id=e.assignment_id JOIN enrolled_nodes n ON n.id=e.node_id WHERE e.ready=1 AND a.state='running' AND a.stop_requested_at='' AND n.status='approved' ORDER BY e.atom_id,e.replica_index`)
	if err != nil {
		return BondNetworkView{}, err
	}
	peerIDs := map[string]struct{}{nodeID: {}}
	for rows.Next() {
		var raw []byte
		var publishedAssignment, publishedNode, publishedAtom string
		var publishedGeneration int64
		var replica int
		var fencingEpoch int64
		var assignmentID, assignmentAtom, assignmentNode string
		var assignmentLeaseRaw string
		var assignmentGeneration, assignmentEpoch int64
		var assignmentReplica int
		if err := rows.Scan(&publishedAssignment, &raw, &publishedNode, &publishedAtom, &publishedGeneration, &replica, &fencingEpoch, &assignmentID, &assignmentAtom, &assignmentGeneration, &assignmentReplica, &assignmentEpoch, &assignmentNode, &assignmentLeaseRaw); err != nil {
			_ = rows.Close()
			return BondNetworkView{}, err
		}
		var record EndpointRecord
		if err := json.Unmarshal(raw, &record); err != nil {
			_ = rows.Close()
			return BondNetworkView{}, err
		}
		assignmentLease, err := parseAssignmentLease(assignmentLeaseRaw)
		if err != nil {
			_ = rows.Close()
			return BondNetworkView{}, err
		}
		if !evaluatedAt.Before(assignmentLease) {
			continue
		}
		if assignmentID != publishedAssignment || assignmentAtom != publishedAtom || assignmentGeneration != publishedGeneration || assignmentReplica != replica || assignmentEpoch != fencingEpoch || assignmentNode != publishedNode || record.Endpoint.Identity.AssignmentID != publishedAssignment || record.Endpoint.Identity.AtomID != publishedAtom || record.Endpoint.Identity.Generation != publishedGeneration || record.Endpoint.Identity.Replica != replica || record.Endpoint.Identity.FencingEpoch != fencingEpoch || record.Endpoint.NodeID != publishedNode {
			_ = rows.Close()
			return BondNetworkView{}, fmt.Errorf("%w: stored endpoint identity does not match assignment", ErrInvalid)
		}
		destinationService, lookupErr := atomServiceAtRevision(ctx, tx, publishedAtom, publishedGeneration)
		if errors.Is(lookupErr, sql.ErrNoRows) {
			continue
		}
		if lookupErr != nil {
			_ = rows.Close()
			return BondNetworkView{}, lookupErr
		}
		if record.Endpoint.Service != destinationService {
			continue
		}
		if _, authorized := destinations[destinationService]; !authorized {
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
		if !endpointPublicationProofLive(record, evaluatedAt) {
			continue
		}
		record.State = EndpointReady
		view.Endpoints = append(view.Endpoints, record)
		view.ValidUntil = earlierBoundary(view.ValidUntil, assignmentLease)
		if !record.ValidUntil.IsZero() {
			view.ValidUntil = earlierBoundary(view.ValidUntil, record.ValidUntil)
		}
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
	return view, nil
}

func (s *Store) ListBondNetworkViewForAssignment(ctx context.Context, nodeID string, identity network.AssignmentIdentity) (BondNetworkView, error) {
	if err := identity.Validate(); err != nil {
		return BondNetworkView{}, err
	}
	now := time.Now().UTC()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return BondNetworkView{}, err
	}
	defer tx.Rollback()
	var atomID, targetNode, state, stop, leaseRaw string
	var generation, epoch int64
	var replica int
	err = tx.QueryRowContext(ctx, `SELECT atom_id,target_node_id,generation,replica_index,fencing_epoch,state,stop_requested_at,lease_expires_at FROM assignments WHERE id=?`, identity.AssignmentID).Scan(&atomID, &targetNode, &generation, &replica, &epoch, &state, &stop, &leaseRaw)
	lease, leaseErr := parseAssignmentLease(leaseRaw)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (atomID != identity.AtomID || targetNode != nodeID || generation != identity.Generation || replica != identity.Replica || epoch != identity.FencingEpoch || (state != string(AssignmentStarting) && state != string(AssignmentRunning)) || stop != "" || leaseErr != nil || !now.Before(lease)) {
		return BondNetworkView{}, ErrNodeUnauthorized
	}
	if err != nil {
		return BondNetworkView{}, err
	}
	view, err := s.listBondNetworkViewTx(ctx, tx, nodeID, identity.AtomID, identity.Generation, now)
	if err != nil {
		return BondNetworkView{}, err
	}
	view.ValidUntil = earlierBoundary(view.ValidUntil, lease)
	targetSpec, err := atomSpecAtRevision(ctx, tx, identity.AtomID, identity.Generation)
	if err != nil {
		return BondNetworkView{}, err
	}
	targetService := targetSpec.ServiceIdentity()
	rows, err := tx.QueryContext(ctx, `SELECT e.endpoint_json,a.id,a.atom_id,a.generation,a.replica_index,a.fencing_epoch,a.target_node_id,a.state,a.stop_requested_at,a.lease_expires_at,n.status FROM bond_assignment_endpoints e JOIN assignments a ON a.id=e.assignment_id JOIN enrolled_nodes n ON n.id=e.node_id`)
	if err != nil {
		return BondNetworkView{}, err
	}
	peerByID := map[string]NodeOverlay{}
	for _, peer := range view.Peers {
		peerByID[peer.NodeID] = peer
	}
	ingressByKey := map[string]BondIngressRule{}
	for rows.Next() {
		var raw []byte
		var assignmentID, atomID, targetNode, state, stop, leaseRaw, nodeStatus string
		var generation, epoch int64
		var replica int
		if err := rows.Scan(&raw, &assignmentID, &atomID, &generation, &replica, &epoch, &targetNode, &state, &stop, &leaseRaw, &nodeStatus); err != nil {
			rows.Close()
			return BondNetworkView{}, err
		}
		var endpoint EndpointRecord
		if err := json.Unmarshal(raw, &endpoint); err != nil {
			rows.Close()
			return BondNetworkView{}, err
		}
		endpointState := normalizedEndpointState(endpoint)
		if (endpointState != EndpointClaimed && endpointState != EndpointReady) || endpoint.Evidence == nil || !endpointPublicationProofLive(endpoint, now) || nodeStatus != NodeStatusApproved || stop != "" || (state != string(AssignmentStarting) && state != string(AssignmentRunning)) {
			continue
		}
		if endpoint.Endpoint.Identity.AssignmentID != assignmentID || endpoint.Endpoint.Identity.AtomID != atomID || endpoint.Endpoint.Identity.Generation != generation || endpoint.Endpoint.Identity.Replica != replica || endpoint.Endpoint.Identity.FencingEpoch != epoch || endpoint.Endpoint.NodeID != targetNode {
			rows.Close()
			return BondNetworkView{}, fmt.Errorf("%w: ingress source endpoint identity mismatch", ErrInvalid)
		}
		sourceLease, err := parseAssignmentLease(leaseRaw)
		if err != nil {
			rows.Close()
			return BondNetworkView{}, err
		}
		if !now.Before(sourceLease) {
			continue
		}
		sourceSpec, err := atomSpecAtRevision(ctx, tx, atomID, generation)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			rows.Close()
			return BondNetworkView{}, err
		}
		if sourceSpec.ServiceIdentity() != endpoint.Endpoint.Service {
			continue
		}
		overlay, exists, err := getNodeOverlayTx(ctx, tx, targetNode)
		if err != nil {
			rows.Close()
			return BondNetworkView{}, err
		}
		if !exists || !addressInOverlay(overlay.OverlayCIDR, endpoint.Endpoint.OverlayAddress) {
			continue
		}
		for _, bond := range sourceSpec.Network.Bonds {
			destination, protocol, validationErr := bond.ValidateFor(sourceSpec.ServiceIdentity())
			if validationErr != nil {
				rows.Close()
				return BondNetworkView{}, fmt.Errorf("%w: invalid stored ingress Bond: %s", ErrInvalid, validationErr)
			}
			if destination != targetService {
				continue
			}
			validUntil := earlierBoundary(earlierBoundary(endpoint.ValidUntil, sourceLease), view.ValidUntil)
			if validUntil.IsZero() || !now.Before(validUntil) {
				continue
			}
			key := assignmentID + "/" + string(protocol)
			rule := ingressByKey[key]
			if rule.Source.Identity.AssignmentID == "" {
				rule = BondIngressRule{Source: endpoint.Endpoint, Protocol: protocol, ValidUntil: validUntil, Ports: []uint16{}}
			} else {
				rule.ValidUntil = earlierBoundary(rule.ValidUntil, validUntil)
			}
			rule.Ports = append(rule.Ports, bond.Ports...)
			ingressByKey[key] = rule
			view.ValidUntil = earlierBoundary(view.ValidUntil, validUntil)
			if targetNode != nodeID {
				peerByID[targetNode] = overlay
			}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return BondNetworkView{}, err
	}
	if err := rows.Close(); err != nil {
		return BondNetworkView{}, err
	}
	view.IngressRules = []BondIngressRule{}
	for _, rule := range ingressByKey {
		sort.Slice(rule.Ports, func(i, j int) bool { return rule.Ports[i] < rule.Ports[j] })
		rule.Ports = compactBondPorts(rule.Ports)
		view.IngressRules = append(view.IngressRules, rule)
	}
	capBondIngressRules(view.IngressRules, view.ValidUntil)
	view.Peers = view.Peers[:0]
	for _, peer := range peerByID {
		view.Peers = append(view.Peers, peer)
	}
	sort.Slice(view.Peers, func(i, j int) bool { return view.Peers[i].NodeID < view.Peers[j].NodeID })
	sort.Slice(view.IngressRules, func(i, j int) bool {
		a, b := view.IngressRules[i], view.IngressRules[j]
		if a.Source.Identity.AssignmentID != b.Source.Identity.AssignmentID {
			return a.Source.Identity.AssignmentID < b.Source.Identity.AssignmentID
		}
		return a.Protocol < b.Protocol
	})
	return view, tx.Commit()
}
