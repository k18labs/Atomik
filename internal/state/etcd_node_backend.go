package state

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
)

// NodeAdminBackend is a narrow node-management slice. It does not imply that
// EtcdAtomBackend implements ManagementBackend or is safe to wire into HA mode.
type NodeAdminBackend interface {
	RegisterNodeAudited(context.Context, string, NodeRegistration) (NodeRecord, error)
	RecordNodeHeartbeat(context.Context, string, string, NodeHeartbeat) (NodeRecord, error)
	RevokeNodeAudited(context.Context, string, string) error
	GetNode(context.Context, string) (NodeRecord, error)
	ListNodes(context.Context) ([]NodeRecord, error)
	ListNodeAdminEvents(context.Context, int, int) ([]NodeAdminEvent, error)
}

var (
	_ NodeAdminBackend = (*Store)(nil)
	_ NodeAdminBackend = (*EtcdAtomBackend)(nil)
)

type etcdNodeFingerprintIndex struct {
	NodeID string `json:"node_id"`
}

type etcdNodeAdminEventCounter struct {
	Count int64 `json:"count"`
}

const (
	maxEtcdNodeListEntries = 100_000
	maxEtcdNodeListBytes   = 64 << 20
)

var ErrEtcdListTooLarge = errors.New("etcd state list exceeds its configured safety bound")

func (b *EtcdAtomBackend) RegisterNodeAudited(ctx context.Context, actorID string, registration NodeRegistration) (NodeRecord, error) {
	if ctx == nil {
		return NodeRecord{}, fmt.Errorf("%w: context is required", ErrInvalid)
	}
	if err := validateAuditActor(actorID); err != nil {
		return NodeRecord{}, err
	}
	if err := validateNodeID(registration.ID); err != nil {
		return NodeRecord{}, err
	}
	if err := validateFingerprint(registration.CertificateFingerprint); err != nil {
		return NodeRecord{}, err
	}
	now := time.Now().UTC()
	node := NodeRecord{ID: registration.ID, CertificateFingerprint: registration.CertificateFingerprint, Status: NodeStatusApproved, RegisteredAt: now}
	nodeBytes, err := encodeEtcdValue("node", node)
	if err != nil {
		return NodeRecord{}, err
	}
	fingerprintBytes, err := encodeEtcdValue("node_fingerprint_index", etcdNodeFingerprintIndex{NodeID: registration.ID})
	if err != nil {
		return NodeRecord{}, err
	}
	nodeKey, err := etcdKey("nodes", registration.ID)
	if err != nil {
		return NodeRecord{}, err
	}
	fingerprintKey, err := etcdKey("node-fingerprints", registration.CertificateFingerprint)
	if err != nil {
		return NodeRecord{}, err
	}
	counterKey, err := etcdKey("node-admin-event-counters", "global")
	if err != nil {
		return NodeRecord{}, err
	}
	eventID, err := newID()
	if err != nil {
		return NodeRecord{}, err
	}
	event := NodeAdminEvent{ID: eventID, OccurredAt: now, ActorID: actorID, Action: "enroll", NodeID: registration.ID}
	eventBytes, err := encodeEtcdValue("node_admin_event", event)
	if err != nil {
		return NodeRecord{}, err
	}
	for attempt := 0; attempt < 4; attempt++ {
		counterData, counterMod, counterExists, err := b.store.Get(ctx, counterKey)
		if err != nil {
			return NodeRecord{}, err
		}
		counter := etcdNodeAdminEventCounter{}
		if counterExists {
			if err := decodeEtcdValue(counterData, "node_admin_event_counter", &counter); err != nil {
				return NodeRecord{}, err
			}
		}
		if counter.Count < 0 || counter.Count == int64(^uint64(0)>>1) {
			return NodeRecord{}, fmt.Errorf("%w: node audit counter is invalid or exhausted", ErrInvalid)
		}
		next := counter.Count + 1
		eventKey, err := etcdNodeAdminEventKey(next)
		if err != nil {
			return NodeRecord{}, err
		}
		nextCounter, err := encodeEtcdValue("node_admin_event_counter", etcdNodeAdminEventCounter{Count: next})
		if err != nil {
			return NodeRecord{}, err
		}
		comparisons := []clientv3.Cmp{clientv3.Compare(clientv3.Version(nodeKey), "=", 0), clientv3.Compare(clientv3.Version(fingerprintKey), "=", 0)}
		if counterExists {
			comparisons = append(comparisons, clientv3.Compare(clientv3.ModRevision(counterKey), "=", counterMod))
		} else {
			comparisons = append(comparisons, clientv3.Compare(clientv3.Version(counterKey), "=", 0))
		}
		comparisons = append(comparisons, clientv3.Compare(clientv3.Version(eventKey), "=", 0))
		mutations := []EtcdMutation{{Key: nodeKey, Value: nodeBytes}, {Key: fingerprintKey, Value: fingerprintBytes}, {Key: eventKey, Value: eventBytes}, {Key: counterKey, Value: nextCounter}}
		succeeded, txnErr := b.store.Transact(ctx, EtcdTransaction{If: comparisons, Then: mutations})
		if txnErr == nil && succeeded {
			return node, nil
		}
		if errors.Is(txnErr, ErrEtcdTxnTooLarge) || errors.Is(txnErr, ErrInvalid) {
			return NodeRecord{}, txnErr
		}
		committed, reconcileErr := b.reconcileNodeRegistration(ctx, nodeKey, fingerprintKey, eventKey, counterKey, nodeBytes, fingerprintBytes, eventBytes, nextCounter)
		if reconcileErr != nil {
			return NodeRecord{}, fmt.Errorf("%w: reconcile node enrollment: %v (transaction: %v)", ErrEtcdOperationAmbiguous, reconcileErr, txnErr)
		}
		if committed {
			return node, nil
		}
		if txnErr != nil && !errors.Is(txnErr, ErrEtcdCompareFailed) {
			return NodeRecord{}, fmt.Errorf("%w: enroll node %s: %v", ErrEtcdOperationAmbiguous, registration.ID, txnErr)
		}
		if txnErr == nil {
			return NodeRecord{}, ErrEtcdCompareFailed
		}
		conflict, retry, classifyErr := b.classifyNodeRegistrationCompareFailure(ctx, registration, nodeKey, fingerprintKey, counterKey)
		if classifyErr != nil {
			return NodeRecord{}, classifyErr
		}
		if conflict != nil {
			return NodeRecord{}, conflict
		}
		if retry {
			continue
		}
		if existing, getErr := b.GetNode(ctx, registration.ID); getErr == nil && existing.FingerprintMatchesRegistration(registration) {
			return existing, nil
		}
		return NodeRecord{}, ErrEtcdCompareFailed
	}
	return NodeRecord{}, ErrEtcdReadUnstable
}

func (b *EtcdAtomBackend) reconcileNodeRegistration(ctx context.Context, nodeKey, fingerprintKey, eventKey, counterKey string, nodeBytes, fingerprintBytes, eventBytes, counterBytes []byte) (bool, error) {
	snapshot, _, err := b.store.GetMany(ctx, nodeKey, fingerprintKey, eventKey, counterKey)
	if err != nil {
		return false, err
	}
	if !exactEtcdValue(snapshot, fingerprintKey, fingerprintBytes) || !exactEtcdValue(snapshot, eventKey, eventBytes) {
		return false, nil
	}
	var expectedCounter, actualCounter etcdNodeAdminEventCounter
	if err := decodeEtcdValue(counterBytes, "node_admin_event_counter", &expectedCounter); err != nil {
		return false, err
	}
	data, exists := snapshot[counterKey]
	if !exists {
		return false, nil
	}
	if err := decodeEtcdValue(data.Value, "node_admin_event_counter", &actualCounter); err != nil {
		return false, err
	}
	var expectedNode, actualNode NodeRecord
	if err := decodeEtcdValue(nodeBytes, "node", &expectedNode); err != nil {
		return false, err
	}
	data, exists = snapshot[nodeKey]
	if !exists {
		return false, nil
	}
	if err := decodeEtcdValue(data.Value, "node", &actualNode); err != nil {
		return false, err
	}
	if err := validateStoredEtcdNode(actualNode, expectedNode.ID); err != nil {
		return false, err
	}
	if actualNode.CertificateFingerprint != expectedNode.CertificateFingerprint || !actualNode.RegisteredAt.Equal(expectedNode.RegisteredAt) || actualCounter.Count < expectedCounter.Count {
		return false, nil
	}
	return true, nil
}

func (b *EtcdAtomBackend) classifyNodeRegistrationCompareFailure(ctx context.Context, registration NodeRegistration, nodeKey, fingerprintKey, counterKey string) (error, bool, error) {
	snapshot, _, err := b.store.GetMany(ctx, nodeKey, fingerprintKey, counterKey)
	if err != nil {
		return nil, false, err
	}
	if nodeKV, ok := snapshot[nodeKey]; ok {
		var node NodeRecord
		if err := decodeEtcdValue(nodeKV.Value, "node", &node); err != nil {
			return nil, false, err
		}
		if node.ID != registration.ID || node.ID == "" || validateStoredEtcdNode(node, registration.ID) != nil {
			return nil, false, fmt.Errorf("%w: node record identity does not match key", errInvalidEtcdEncoding)
		}
		if node.FingerprintMatchesRegistration(registration) {
			fingerprintKV, exists := snapshot[fingerprintKey]
			if !exists {
				return nil, false, fmt.Errorf("%w: enrolled node is missing its fingerprint index", errInvalidEtcdEncoding)
			}
			var index etcdNodeFingerprintIndex
			if err := decodeEtcdValue(fingerprintKV.Value, "node_fingerprint_index", &index); err != nil {
				return nil, false, err
			}
			if index.NodeID != node.ID {
				return nil, false, fmt.Errorf("%w: node and fingerprint index disagree", errInvalidEtcdEncoding)
			}
			return nil, false, nil
		}
		return fmt.Errorf("%w: node ID or certificate fingerprint is already enrolled", ErrConflict), false, nil
	}
	if fpKV, ok := snapshot[fingerprintKey]; ok {
		var index etcdNodeFingerprintIndex
		if err := decodeEtcdValue(fpKV.Value, "node_fingerprint_index", &index); err != nil {
			return nil, false, err
		}
		if index.NodeID == "" {
			return nil, false, fmt.Errorf("%w: empty node fingerprint index", errInvalidEtcdEncoding)
		}
		indexedNode, err := b.GetNode(ctx, index.NodeID)
		if err != nil {
			return nil, false, fmt.Errorf("%w: fingerprint index points to invalid node: %v", errInvalidEtcdEncoding, err)
		}
		if indexedNode.CertificateFingerprint != registration.CertificateFingerprint {
			return nil, false, fmt.Errorf("%w: fingerprint index and node disagree", errInvalidEtcdEncoding)
		}
		return fmt.Errorf("%w: node ID or certificate fingerprint is already enrolled", ErrConflict), false, nil
	}
	if counterKV, ok := snapshot[counterKey]; ok {
		var counter etcdNodeAdminEventCounter
		if err := decodeEtcdValue(counterKV.Value, "node_admin_event_counter", &counter); err != nil {
			return nil, false, err
		}
		return nil, counter.Count > 0, nil
	}
	return nil, false, nil
}

// FingerprintMatchesRegistration makes same-identity registration idempotent.
func (n NodeRecord) FingerprintMatchesRegistration(registration NodeRegistration) bool {
	return n.ID == registration.ID && n.CertificateFingerprint == registration.CertificateFingerprint
}

func (b *EtcdAtomBackend) GetNode(ctx context.Context, id string) (NodeRecord, error) {
	if err := validateNodeID(id); err != nil {
		return NodeRecord{}, err
	}
	key, err := etcdKey("nodes", id)
	if err != nil {
		return NodeRecord{}, err
	}
	data, _, exists, err := b.store.Get(ctx, key)
	if err != nil {
		return NodeRecord{}, err
	}
	if !exists {
		return NodeRecord{}, fmt.Errorf("%w: node %s", ErrNotFound, id)
	}
	var node NodeRecord
	if err := decodeEtcdValue(data, "node", &node); err != nil {
		return NodeRecord{}, err
	}
	if err := validateStoredEtcdNode(node, id); err != nil {
		return NodeRecord{}, err
	}
	return node, nil
}

func validateStoredEtcdNode(node NodeRecord, expectedID string) error {
	if node.ID != expectedID || node.Status != NodeStatusApproved && node.Status != NodeStatusRevoked || node.RegisteredAt.IsZero() || validateFingerprint(node.CertificateFingerprint) != nil {
		return fmt.Errorf("%w: node identity or status does not match key", errInvalidEtcdEncoding)
	}
	if node.Status == NodeStatusRevoked && node.RevokedAt.IsZero() || node.Status == NodeStatusApproved && !node.RevokedAt.IsZero() {
		return fmt.Errorf("%w: node revocation timestamp does not match status", errInvalidEtcdEncoding)
	}
	if node.Heartbeat != nil {
		heartbeat := node.Heartbeat
		if err := validateNodeInfo(*heartbeat); err != nil || node.LastHeartbeat.IsZero() || node.OS != heartbeat.OS || node.Architecture != heartbeat.Architecture || node.Capacity != heartbeat.Capacity || !reflect.DeepEqual(node.Runtimes, heartbeat.Runtimes) || !reflect.DeepEqual(node.Labels, heartbeat.Labels) || node.FailureDomain != heartbeat.FailureDomain || !reflect.DeepEqual(node.Capabilities, heartbeat.Capabilities) {
			return fmt.Errorf("%w: invalid stored node heartbeat", errInvalidEtcdEncoding)
		}
	} else if !node.LastHeartbeat.IsZero() {
		return fmt.Errorf("%w: node heartbeat timestamp has no heartbeat", errInvalidEtcdEncoding)
	}
	return nil
}

func (b *EtcdAtomBackend) ListNodes(ctx context.Context) ([]NodeRecord, error) {
	prefix, err := etcdCollectionPrefix("nodes")
	if err != nil {
		return nil, err
	}
	values, err := b.listEtcdCollection(ctx, prefix)
	if err != nil {
		return nil, err
	}
	nodes := make([]NodeRecord, 0, len(values))
	for _, value := range values {
		var node NodeRecord
		if err := decodeEtcdValue(value.Value, "node", &node); err != nil {
			return nil, err
		}
		if err := validateStoredEtcdNode(node, node.ID); err != nil {
			return nil, err
		}
		nodes = append(nodes, node)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	return nodes, nil
}

func (b *EtcdAtomBackend) listEtcdCollection(ctx context.Context, prefix string) ([]EtcdKV, error) {
	var values []EtcdKV
	var revision int64
	totalBytes := 0
	startAfter := ""
	for {
		page, pageRevision, more, err := b.store.List(ctx, prefix, startAfter, revision, maxEtcdPageEntries)
		if err != nil {
			return nil, err
		}
		if revision == 0 {
			revision = pageRevision
		}
		values = append(values, page...)
		if len(values) > maxEtcdNodeListEntries {
			return nil, fmt.Errorf("%w: node count exceeds %d entries", ErrEtcdListTooLarge, maxEtcdNodeListEntries)
		}
		for _, value := range page {
			totalBytes += len(value.Key) + len(value.Value)
			if totalBytes > maxEtcdNodeListBytes {
				return nil, fmt.Errorf("%w: node records exceed %d bytes", ErrEtcdListTooLarge, maxEtcdNodeListBytes)
			}
		}
		if !more {
			return values, nil
		}
		if len(page) == 0 {
			return nil, fmt.Errorf("%w: etcd list returned empty page with more results", errInvalidEtcdEncoding)
		}
		startAfter = page[len(page)-1].Key
	}
}

func (b *EtcdAtomBackend) RecordNodeHeartbeat(ctx context.Context, id, certificateFingerprint string, heartbeat NodeHeartbeat) (NodeRecord, error) {
	if ctx == nil {
		return NodeRecord{}, fmt.Errorf("%w: context is required", ErrInvalid)
	}
	if err := validateNodeID(id); err != nil {
		return NodeRecord{}, err
	}
	if err := validateFingerprint(certificateFingerprint); err != nil {
		return NodeRecord{}, err
	}
	if err := validateNodeInfo(heartbeat); err != nil {
		return NodeRecord{}, err
	}
	nodeKey, err := etcdKey("nodes", id)
	if err != nil {
		return NodeRecord{}, err
	}
	fingerprintKey, err := etcdKey("node-fingerprints", certificateFingerprint)
	if err != nil {
		return NodeRecord{}, err
	}
	for attempt := 0; attempt < 4; attempt++ {
		snapshot, _, err := b.store.GetMany(ctx, nodeKey, fingerprintKey)
		if err != nil {
			return NodeRecord{}, err
		}
		nodeKV, nodeExists := snapshot[nodeKey]
		fpKV, fpExists := snapshot[fingerprintKey]
		if !nodeExists {
			if fpExists {
				var index etcdNodeFingerprintIndex
				if err := decodeEtcdValue(fpKV.Value, "node_fingerprint_index", &index); err != nil {
					return NodeRecord{}, err
				}
				if index.NodeID == "" {
					return NodeRecord{}, fmt.Errorf("%w: empty node fingerprint index", errInvalidEtcdEncoding)
				}
				return NodeRecord{}, fmt.Errorf("%w: fingerprint index points to missing node", errInvalidEtcdEncoding)
			}
			return NodeRecord{}, ErrNodeUnauthorized
		}
		var current NodeRecord
		if err := decodeEtcdValue(nodeKV.Value, "node", &current); err != nil {
			return NodeRecord{}, err
		}
		if err := validateStoredEtcdNode(current, id); err != nil {
			return NodeRecord{}, err
		}
		if current.CertificateFingerprint != certificateFingerprint {
			return NodeRecord{}, ErrNodeUnauthorized
		}
		if !fpExists {
			return NodeRecord{}, fmt.Errorf("%w: enrolled node is missing its fingerprint index", errInvalidEtcdEncoding)
		}
		var index etcdNodeFingerprintIndex
		if err := decodeEtcdValue(fpKV.Value, "node_fingerprint_index", &index); err != nil {
			return NodeRecord{}, err
		}
		if index.NodeID == "" {
			return NodeRecord{}, fmt.Errorf("%w: empty node fingerprint index", errInvalidEtcdEncoding)
		}
		if index.NodeID != id || current.CertificateFingerprint != certificateFingerprint || current.Status != NodeStatusApproved {
			return NodeRecord{}, ErrNodeUnauthorized
		}
		now := time.Now().UTC()
		updated := current
		updated.OS, updated.Architecture, updated.Capacity = heartbeat.OS, heartbeat.Architecture, heartbeat.Capacity
		updated.Runtimes, updated.Labels, updated.FailureDomain, updated.Capabilities = heartbeat.Runtimes, heartbeat.Labels, heartbeat.FailureDomain, heartbeat.Capabilities
		updated.LastHeartbeat, updated.Heartbeat = now, &heartbeat
		value, err := encodeEtcdValue("node", updated)
		if err != nil {
			return NodeRecord{}, err
		}
		succeeded, txnErr := b.store.Transact(ctx, EtcdTransaction{If: []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(nodeKey), "=", nodeKV.ModRevision), clientv3.Compare(clientv3.ModRevision(fingerprintKey), "=", fpKV.ModRevision)}, Then: []EtcdMutation{{Key: nodeKey, Value: value}}})
		if txnErr == nil && succeeded {
			return updated, nil
		}
		if txnErr != nil && !errors.Is(txnErr, ErrEtcdCompareFailed) && !errors.Is(txnErr, ErrEtcdTxnTooLarge) && !errors.Is(txnErr, ErrInvalid) {
			readback, readErr := b.GetNode(ctx, id)
			if readErr == nil && stringMustEqualEncoded(readback, value) {
				return readback, nil
			}
			return NodeRecord{}, fmt.Errorf("%w: reconcile node heartbeat: %v (transaction: %v)", ErrEtcdOperationAmbiguous, readErr, txnErr)
		}
		if txnErr != nil && !errors.Is(txnErr, ErrEtcdCompareFailed) {
			return NodeRecord{}, txnErr
		}
	}
	return NodeRecord{}, ErrEtcdReadUnstable
}

func stringMustEqualEncoded(node NodeRecord, expected []byte) bool {
	actual, err := encodeEtcdValue("node", node)
	return err == nil && string(actual) == string(expected)
}

func (b *EtcdAtomBackend) RevokeNodeAudited(ctx context.Context, actorID, id string) error {
	if ctx == nil {
		return fmt.Errorf("%w: context is required", ErrInvalid)
	}
	if err := validateAuditActor(actorID); err != nil {
		return err
	}
	if err := validateNodeID(id); err != nil {
		return err
	}
	nodeKey, err := etcdKey("nodes", id)
	if err != nil {
		return err
	}
	counterKey, err := etcdKey("node-admin-event-counters", "global")
	if err != nil {
		return err
	}
	eventID, err := newID()
	if err != nil {
		return err
	}
	for attempt := 0; attempt < 4; attempt++ {
		nodeData, nodeMod, nodeExists, err := b.store.Get(ctx, nodeKey)
		if err != nil {
			return err
		}
		if !nodeExists {
			return fmt.Errorf("%w: node %s", ErrNotFound, id)
		}
		var node NodeRecord
		if err := decodeEtcdValue(nodeData, "node", &node); err != nil {
			return err
		}
		if err := validateStoredEtcdNode(node, id); err != nil {
			return err
		}
		if node.Status == NodeStatusRevoked {
			return nil
		}
		counterData, counterMod, counterExists, err := b.store.Get(ctx, counterKey)
		if err != nil {
			return err
		}
		counter := etcdNodeAdminEventCounter{}
		if counterExists {
			if err := decodeEtcdValue(counterData, "node_admin_event_counter", &counter); err != nil {
				return err
			}
		}
		if counter.Count < 0 || counter.Count == int64(^uint64(0)>>1) {
			return fmt.Errorf("%w: node audit counter is invalid or exhausted", ErrInvalid)
		}
		next := counter.Count + 1
		eventKey, err := etcdNodeAdminEventKey(next)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		node.Status, node.RevokedAt = NodeStatusRevoked, now
		nodeBytes, err := encodeEtcdValue("node", node)
		if err != nil {
			return err
		}
		event := NodeAdminEvent{ID: eventID, OccurredAt: now, ActorID: actorID, Action: "revoke", NodeID: id}
		eventBytes, err := encodeEtcdValue("node_admin_event", event)
		if err != nil {
			return err
		}
		nextCounter, err := encodeEtcdValue("node_admin_event_counter", etcdNodeAdminEventCounter{Count: next})
		if err != nil {
			return err
		}
		comparisons := []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(nodeKey), "=", nodeMod)}
		if counterExists {
			comparisons = append(comparisons, clientv3.Compare(clientv3.ModRevision(counterKey), "=", counterMod))
		} else {
			comparisons = append(comparisons, clientv3.Compare(clientv3.Version(counterKey), "=", 0))
		}
		comparisons = append(comparisons, clientv3.Compare(clientv3.Version(eventKey), "=", 0))
		succeeded, txnErr := b.store.Transact(ctx, EtcdTransaction{If: comparisons, Then: []EtcdMutation{{Key: nodeKey, Value: nodeBytes}, {Key: eventKey, Value: eventBytes}, {Key: counterKey, Value: nextCounter}}})
		if txnErr == nil && succeeded {
			return nil
		}
		if errors.Is(txnErr, ErrEtcdTxnTooLarge) || errors.Is(txnErr, ErrInvalid) {
			return txnErr
		}
		committed, reconcileErr := b.reconcileNodeRevocation(ctx, nodeKey, eventKey, counterKey, nodeBytes, eventBytes, nextCounter)
		if reconcileErr != nil {
			return fmt.Errorf("%w: reconcile node revocation: %v (transaction: %v)", ErrEtcdOperationAmbiguous, reconcileErr, txnErr)
		}
		if committed {
			return nil
		}
		if txnErr != nil && !errors.Is(txnErr, ErrEtcdCompareFailed) {
			return fmt.Errorf("%w: revoke node %s: %v", ErrEtcdOperationAmbiguous, id, txnErr)
		}
		if txnErr != nil && errors.Is(txnErr, ErrEtcdCompareFailed) {
			continue
		}
		return ErrEtcdCompareFailed
	}
	return ErrEtcdReadUnstable
}

func (b *EtcdAtomBackend) reconcileNodeRevocation(ctx context.Context, nodeKey, eventKey, counterKey string, nodeBytes, eventBytes, counterBytes []byte) (bool, error) {
	snapshot, _, err := b.store.GetMany(ctx, nodeKey, eventKey, counterKey)
	if err != nil {
		return false, err
	}
	if !exactEtcdValue(snapshot, eventKey, eventBytes) {
		return false, nil
	}
	var expectedNode, actualNode NodeRecord
	if err := decodeEtcdValue(nodeBytes, "node", &expectedNode); err != nil {
		return false, err
	}
	data, exists := snapshot[nodeKey]
	if !exists {
		return false, nil
	}
	if err := decodeEtcdValue(data.Value, "node", &actualNode); err != nil {
		return false, err
	}
	if err := validateStoredEtcdNode(actualNode, expectedNode.ID); err != nil {
		return false, err
	}
	if actualNode.Status != NodeStatusRevoked || !actualNode.RevokedAt.Equal(expectedNode.RevokedAt) {
		return false, nil
	}
	var expectedCounter, actualCounter etcdNodeAdminEventCounter
	if err := decodeEtcdValue(counterBytes, "node_admin_event_counter", &expectedCounter); err != nil {
		return false, err
	}
	data, exists = snapshot[counterKey]
	if !exists {
		return false, nil
	}
	if err := decodeEtcdValue(data.Value, "node_admin_event_counter", &actualCounter); err != nil {
		return false, err
	}
	return actualCounter.Count >= expectedCounter.Count, nil
}

func (b *EtcdAtomBackend) ListNodeAdminEvents(ctx context.Context, limit, offset int) ([]NodeAdminEvent, error) {
	if limit < 1 || limit > MaxPageLimit || offset < 0 {
		return nil, fmt.Errorf("%w: node audit page limit must be 1..%d and offset nonnegative", ErrInvalid, MaxPageLimit)
	}
	counterKey, err := etcdKey("node-admin-event-counters", "global")
	if err != nil {
		return nil, err
	}
	counterData, _, exists, err := b.store.Get(ctx, counterKey)
	if err != nil {
		return nil, err
	}
	counter := etcdNodeAdminEventCounter{}
	if exists {
		if err := decodeEtcdValue(counterData, "node_admin_event_counter", &counter); err != nil {
			return nil, err
		}
	}
	if counter.Count < 0 {
		return nil, fmt.Errorf("%w: negative node audit counter", errInvalidEtcdEncoding)
	}
	if int64(offset) >= counter.Count {
		return []NodeAdminEvent{}, nil
	}
	first := counter.Count - int64(offset)
	remaining := limit
	events := make([]NodeAdminEvent, 0, limit)
	for remaining > 0 && first > 0 {
		chunk := remaining
		if chunk > 4 {
			chunk = 4
		}
		keys := make([]string, 0, chunk)
		for i := 0; i < chunk && first > 0; i++ {
			key, err := etcdNodeAdminEventKey(first)
			if err != nil {
				return nil, err
			}
			keys = append(keys, key)
			first--
		}
		snapshot, _, err := b.store.GetMany(ctx, keys...)
		if err != nil {
			return nil, err
		}
		for _, key := range keys {
			value, found := snapshot[key]
			if !found {
				return nil, fmt.Errorf("%w: node admin event sequence is missing", errInvalidEtcdEncoding)
			}
			var event NodeAdminEvent
			if err := decodeEtcdValue(value.Value, "node_admin_event", &event); err != nil {
				return nil, err
			}
			if event.ID == "" || event.ActorID == "" || event.OccurredAt.IsZero() || event.Action != "enroll" && event.Action != "revoke" || validateNodeID(event.NodeID) != nil {
				return nil, fmt.Errorf("%w: invalid node admin event", errInvalidEtcdEncoding)
			}
			events = append(events, event)
			remaining--
		}
	}
	return events, nil
}

func etcdNodeAdminEventKey(sequence int64) (string, error) {
	if sequence <= 0 {
		return "", fmt.Errorf("%w: node audit sequence must be positive", ErrInvalid)
	}
	return etcdKey("node-admin-events", fmt.Sprintf("%020d", sequence))
}

func exactEtcdValue(snapshot map[string]EtcdKV, key string, expected []byte) bool {
	value, exists := snapshot[key]
	return exists && string(value.Value) == string(expected)
}
