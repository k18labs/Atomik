package state

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strconv"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/network"
	"go.etcd.io/etcd/api/v3/etcdserverpb"
	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/proto"
)

func validateBondDestinationsEtcd(ctx context.Context, store etcdAssignmentStore, spec domain.AtomSpec, placements []AssignmentPlacement, candidateNodes map[string]etcdAssignmentNodeSnapshot, now time.Time) (int64, bool, time.Time, error) {
	markerKey := etcdBondViewVersionKey()
	markerValues, snapshotRevision, err := store.GetMany(ctx, markerKey)
	if err != nil {
		return 0, false, time.Time{}, err
	}
	marker, markerExists := markerValues[markerKey]
	if markerExists && marker.ModRevision > snapshotRevision {
		return 0, false, time.Time{}, ErrEtcdReadUnstable
	}
	required := make(map[domain.ServiceIdentity]struct{}, len(spec.Network.Bonds))
	for _, bond := range spec.Network.Bonds {
		destination, _, err := bond.ValidateFor(spec.ServiceIdentity())
		if err != nil {
			return 0, markerExists, time.Time{}, fmt.Errorf("%w: invalid Bond destination", ErrInvalid)
		}
		required[destination] = struct{}{}
	}
	endpoints, _, err := listEtcdBondRecordsAtRevision[EndpointRecord](ctx, store, "bond-assignment-endpoints", "bond_assignment_endpoint", snapshotRevision)
	if err != nil {
		return 0, markerExists, time.Time{}, err
	}
	assignments, _, err := listEtcdBondRecordsAtRevision[AssignmentRecord](ctx, store, "assignments", "assignment", snapshotRevision)
	if err != nil {
		return 0, markerExists, time.Time{}, err
	}
	nodes, _, err := listEtcdBondRecordsAtRevision[NodeRecord](ctx, store, "nodes", "node", snapshotRevision)
	if err != nil {
		return 0, markerExists, time.Time{}, err
	}
	revisions, _, err := listEtcdBondRecordsAtRevision[domain.Revision](ctx, store, "revisions", "revision", snapshotRevision)
	if err != nil {
		return 0, markerExists, time.Time{}, err
	}
	overlays, _, err := listEtcdBondRecordsAtRevision[NodeOverlay](ctx, store, "bond-node-overlays", "bond_node_overlay", snapshotRevision)
	if err != nil {
		return 0, markerExists, time.Time{}, err
	}
	overlayByID := make(map[string]NodeOverlay, len(overlays))
	for _, item := range overlays {
		overlayByID[item.NodeID] = item
	}
	for _, placement := range placements {
		candidate, exists := candidateNodes[placement.NodeID]
		if !exists || candidate.node.Status != NodeStatusApproved || candidate.node.Heartbeat == nil || !candidate.node.Heartbeat.Capabilities.BondEnforcement || candidate.node.OS != "linux" || candidate.node.Architecture != "amd64" && candidate.node.Architecture != "arm64" || !containsString(candidate.node.Runtimes, string(domain.RuntimeNative)) {
			return 0, markerExists, time.Time{}, fmt.Errorf("%w: target node %s does not advertise Bond enforcement", ErrConflict, placement.NodeID)
		}
		providerAvailable := false
		for _, provider := range candidate.node.Heartbeat.Capabilities.NetworkProviders {
			providerAvailable = providerAvailable || provider == network.SupportedBondProviderVersion
		}
		if !providerAvailable {
			return 0, markerExists, time.Time{}, fmt.Errorf("%w: target node %s does not advertise provider %s", ErrConflict, placement.NodeID, network.SupportedBondProviderVersion)
		}
		for _, bond := range spec.Network.Bonds {
			_, protocol, validationErr := bond.ValidateFor(spec.ServiceIdentity())
			if validationErr != nil {
				return 0, markerExists, time.Time{}, fmt.Errorf("%w: invalid Bond protocol", ErrInvalid)
			}
			protocolAvailable := false
			for _, supported := range candidate.node.Heartbeat.Capabilities.BondProtocols {
				protocolAvailable = protocolAvailable || supported == string(protocol)
			}
			if !protocolAvailable {
				return 0, markerExists, time.Time{}, fmt.Errorf("%w: target node %s cannot enforce %s Bonds", ErrConflict, placement.NodeID, protocol)
			}
		}
		if _, exists := overlayByID[placement.NodeID]; !exists {
			return 0, markerExists, time.Time{}, fmt.Errorf("%w: target node %s has no registered Bond overlay", ErrConflict, placement.NodeID)
		}
	}
	assignmentByID := make(map[string]AssignmentRecord, len(assignments))
	for _, item := range assignments {
		assignmentByID[item.ID] = item
	}
	nodeByID := make(map[string]NodeRecord, len(nodes))
	for _, item := range nodes {
		nodeByID[item.ID] = item
	}
	services := make(map[string]domain.ServiceIdentity, len(revisions))
	for _, revision := range revisions {
		var revisionSpec domain.AtomSpec
		if err := json.Unmarshal(revision.Spec, &revisionSpec); err != nil {
			return 0, markerExists, time.Time{}, fmt.Errorf("decode pinned Bond destination revision: %w", err)
		}
		services[revision.AtomID+"/"+fmt.Sprint(revision.Number)] = revisionSpec.ServiceIdentity()
	}
	found := make(map[domain.ServiceIdentity]bool, len(required))
	validUntil := time.Time{}
	for _, endpoint := range endpoints {
		assignment, exists := assignmentByID[endpoint.Endpoint.Identity.AssignmentID]
		if !exists || assignment.State != AssignmentRunning || assignment.StopRequestedAt != nil || !now.Before(assignment.LeaseExpiresAt) {
			continue
		}
		node, exists := nodeByID[assignment.NodeID]
		if !exists || node.Status != NodeStatusApproved || endpoint.State != EndpointReady || !endpoint.Ready || endpoint.Evidence == nil || endpoint.ValidUntil.IsZero() || !now.Before(endpoint.ValidUntil) {
			continue
		}
		identity := endpoint.Endpoint.Identity
		if identity.AtomID != assignment.AtomID || identity.Generation != assignment.Generation || identity.Replica != assignment.Replica || identity.FencingEpoch != assignment.FencingEpoch || endpoint.Endpoint.NodeID != assignment.NodeID {
			continue
		}
		if err := endpoint.Evidence.ValidateFor(identity); err != nil || endpoint.Evidence.ProviderVersion != network.SupportedBondProviderVersion || endpoint.Evidence.OverlayAddress != endpoint.Endpoint.OverlayAddress || endpoint.Evidence.VerifiedAt.After(now.Add(network.ProviderClockSkewTolerance)) {
			continue
		}
		service, exists := services[assignment.AtomID+"/"+fmt.Sprint(assignment.Generation)]
		if !exists || service != endpoint.Endpoint.Service {
			continue
		}
		overlay, exists := overlayByID[assignment.NodeID]
		if !exists || !addressInOverlay(overlay.OverlayCIDR, endpoint.Endpoint.OverlayAddress) {
			continue
		}
		if _, ok := required[service]; ok {
			found[service] = true
			validUntil = earlierBoundary(validUntil, endpoint.ValidUntil)
			validUntil = earlierBoundary(validUntil, assignment.LeaseExpiresAt)
		}
	}
	for service := range required {
		if !found[service] {
			return 0, markerExists, time.Time{}, fmt.Errorf("%w: required Bond destination %s has no live provider-evidenced ready endpoint: %w", ErrConflict, service, ErrBondDestinationNotReady)
		}
	}
	return marker.ModRevision, markerExists, validUntil, nil
}

const (
	maxEtcdAssignmentEntries = 100_000
	maxEtcdAssignmentBytes   = 64 << 20
	maxEtcdAssignmentCAS     = 16
)

// AssignmentReadBackend covers reservation creation and durable reads only.
// It does not implement lifecycle transitions or release reservations, and it
// is intentionally not part of ManagementBackend.
type AssignmentReadBackend interface {
	CreateAssignmentSet(context.Context, string, string, int64, []AssignmentPlacement, time.Duration, time.Duration) ([]AssignmentRecord, error)
	GetAssignment(context.Context, string) (AssignmentRecord, error)
	ListAssignments(context.Context, string, int, int) ([]AssignmentRecord, error)
	ListAssignmentsForNode(context.Context, string, int, int) ([]AssignmentRecord, error)
	ListAssignmentEvents(context.Context, string, int, int) ([]AssignmentEvent, error)
}

type etcdAssignmentStore interface {
	Get(context.Context, string) ([]byte, int64, bool, error)
	GetMany(context.Context, ...string) (map[string]EtcdKV, int64, error)
	List(context.Context, string, string, int64, int64) ([]EtcdKV, int64, bool, error)
	Transact(context.Context, EtcdTransaction) (bool, error)
	// operationLimit is the application budget after reserving the migration
	// readiness comparison and recovery execution-fence comparison.
	operationLimit() int
	// bondOperationLimit also reserves the Bond view-marker compare and write.
	bondOperationLimit() int
	transactionByteLimit() int
}

func (s *EtcdStore) transactionByteLimit() int {
	if s == nil || s.maxTxnBytes <= etcdStoreGuardByteOverhead() {
		return 0
	}
	return s.maxTxnBytes - etcdStoreGuardByteOverhead()
}

func (s *EtcdStore) bondOperationLimit() int {
	if s == nil || s.maxTxnOps <= 4 {
		return 0
	}
	return s.maxTxnOps - 4
}

var (
	_ AssignmentReadBackend = (*Store)(nil)
	_ AssignmentReadBackend = (*EtcdAtomBackend)(nil)
)

type etcdNodeReservationHead struct {
	CPUMilli    int64 `json:"cpu_milli"`
	MemoryBytes int64 `json:"memory_bytes"`
	PIDs        int64 `json:"pids"`
}

type etcdAssignmentHead struct {
	Epoch         int64           `json:"epoch"`
	AssignmentID  string          `json:"assignment_id"`
	State         AssignmentState `json:"state"`
	EventSequence int64           `json:"event_sequence"`
}

type etcdAssignmentNodeIndex struct {
	AssignmentID string `json:"assignment_id"`
}

type etcdAssignmentEventRecord struct {
	Sequence int64           `json:"sequence"`
	Event    AssignmentEvent `json:"event"`
}

type etcdAssignmentWrite struct {
	record      AssignmentRecord
	recordKey   string
	recordValue []byte
	headKey     string
	headValue   []byte
	indexKey    string
	indexValue  []byte
	eventKey    string
	eventValue  []byte
}

type etcdAssignmentNodeSnapshot struct {
	node       NodeRecord
	nodeKey    string
	nodeMod    int64
	head       etcdNodeReservationHead
	headKey    string
	headMod    int64
	headExists bool
}

// CreateAssignmentSet writes every replica record, per-replica fencing head,
// node index, initial immutable event, node reservation head, and accepted
// redacted policy decision in one compare-and-swap transaction. Lifecycle
// transitions and reservation release are deliberately left for a later slice.
func (b *EtcdAtomBackend) CreateAssignmentSet(ctx context.Context, actorID, atomID string, expectedGeneration int64, placements []AssignmentPlacement, maxHeartbeatAge, leaseDuration time.Duration) ([]AssignmentRecord, error) {
	if b == nil || b.store == nil {
		return nil, fmt.Errorf("%w: etcd assignment backend is required", ErrInvalid)
	}
	return createEtcdAssignmentSet(ctx, b.store, actorID, atomID, expectedGeneration, placements, maxHeartbeatAge, leaseDuration)
}

func (b *EtcdAtomBackend) GetAssignment(ctx context.Context, assignmentID string) (AssignmentRecord, error) {
	if b == nil || b.store == nil {
		return AssignmentRecord{}, fmt.Errorf("%w: etcd assignment backend is required", ErrInvalid)
	}
	return getEtcdAssignment(ctx, b.store, assignmentID)
}

func (b *EtcdAtomBackend) ListAssignments(ctx context.Context, atomID string, limit, offset int) ([]AssignmentRecord, error) {
	if b == nil || b.store == nil {
		return nil, fmt.Errorf("%w: etcd assignment backend is required", ErrInvalid)
	}
	return listEtcdAssignments(ctx, b.store, atomID, limit, offset)
}

func (b *EtcdAtomBackend) ListAssignmentsForNode(ctx context.Context, nodeID string, limit, offset int) ([]AssignmentRecord, error) {
	if b == nil || b.store == nil {
		return nil, fmt.Errorf("%w: etcd assignment backend is required", ErrInvalid)
	}
	return listEtcdAssignmentsForNode(ctx, b.store, nodeID, limit, offset)
}

func (b *EtcdAtomBackend) ListAssignmentEvents(ctx context.Context, assignmentID string, limit, offset int) ([]AssignmentEvent, error) {
	if b == nil || b.store == nil {
		return nil, fmt.Errorf("%w: etcd assignment backend is required", ErrInvalid)
	}
	return listEtcdAssignmentEvents(ctx, b.store, assignmentID, limit, offset)
}

func createEtcdAssignmentSet(ctx context.Context, store etcdAssignmentStore, actorID, atomID string, expectedGeneration int64, placements []AssignmentPlacement, maxHeartbeatAge, leaseDuration time.Duration) ([]AssignmentRecord, error) {
	if ctx == nil || store == nil {
		return nil, fmt.Errorf("%w: etcd assignment store and context are required", ErrInvalid)
	}
	if err := validateAuditActor(actorID); err != nil {
		return nil, err
	}
	if atomID == "" || len(atomID) > maxAuditAtomID || expectedGeneration <= 0 || len(placements) == 0 || len(placements) > maxAssignmentReplicas || maxHeartbeatAge <= 0 || maxHeartbeatAge > maxHeartbeatFreshness || leaseDuration <= 0 || leaseDuration > maxAssignmentLease {
		return nil, fmt.Errorf("%w: invalid assignment set parameters", ErrInvalid)
	}
	seenReplica := make(map[int]struct{}, len(placements))
	seenNodes := make(map[string]struct{}, len(placements))
	for _, placement := range placements {
		if placement.Replica < 0 || placement.Replica >= len(placements) {
			return nil, fmt.Errorf("%w: replica index outside desired range", ErrInvalid)
		}
		if _, exists := seenReplica[placement.Replica]; exists {
			return nil, fmt.Errorf("%w: duplicate replica index", ErrInvalid)
		}
		seenReplica[placement.Replica] = struct{}{}
		if err := validateNodeID(placement.NodeID); err != nil {
			return nil, err
		}
		seenNodes[placement.NodeID] = struct{}{}
	}
	// Reject known-impossible operation bounds before any state read RPC.
	minimumClientOps := 7 + 3*len(seenNodes) + 8*len(placements)
	if store.bondOperationLimit() < minimumClientOps {
		return nil, fmt.Errorf("%w: complete assignment set needs %d application operations plus the migration guard and Bond view marker; available application-operation limit is %d", ErrEtcdTxnTooLarge, minimumClientOps, store.bondOperationLimit())
	}

	now := time.Now().UTC()
	leaseExpiry := now.Add(leaseDuration)
	assignments := make([]AssignmentRecord, len(placements))
	assignmentIDs := make(map[int]string, len(placements))
	eventIDs := make(map[int]string, len(placements))
	for i, placement := range placements {
		id, err := newID()
		if err != nil {
			return nil, err
		}
		eventID, err := newID()
		if err != nil {
			return nil, err
		}
		assignments[i] = AssignmentRecord{ID: id, AtomID: atomID, Replica: placement.Replica, Generation: expectedGeneration, NodeID: placement.NodeID, State: AssignmentProposed, LeaseExpiresAt: leaseExpiry, CreatedAt: now, UpdatedAt: now}
		assignmentIDs[placement.Replica], eventIDs[placement.Replica] = id, eventID
	}
	decisionID, err := newID()
	if err != nil {
		return nil, err
	}
	decision := PolicyDecision{ID: decisionID, OccurredAt: now, ActorID: actorID, Outcome: PolicyAccepted, Code: "placement_accepted", SubjectID: atomID}
	if err := validatePolicyDecision(decision.ActorID, decision.Outcome, decision.Code, decision.SubjectID); err != nil {
		return nil, err
	}

	for attempt := 0; attempt < maxEtcdAssignmentCAS; attempt++ {
		atom, atomMod, err := readEtcdAssignmentAtom(ctx, store, atomID)
		if err != nil {
			return nil, err
		}
		if atom.Metadata.Generation != expectedGeneration {
			return nil, fmt.Errorf("%w: desired generation changed", ErrConflict)
		}
		if err := validateDistributedExecutionSpec(atom.Spec); err != nil {
			return nil, err
		}
		if atom.Spec.Suspended {
			return nil, fmt.Errorf("%w: suspended workload cannot receive assignments", ErrConflict)
		}
		if atom.Spec.Replicas != len(placements) || atom.Spec.Replicas > maxAssignmentReplicas {
			return nil, fmt.Errorf("%w: placement set must contain every desired replica", ErrInvalid)
		}
		reservation := atom.Spec.Resources.SchedulingReservation()
		if reservation.CPUMilli < 0 || reservation.MemoryBytes < 0 || reservation.PIDs < 0 {
			return nil, fmt.Errorf("%w: negative resource reservation", ErrInvalid)
		}

		nodes, err := readEtcdAssignmentNodes(ctx, store, seenNodes)
		if err != nil {
			return nil, err
		}
		var bondViewMarkerMod int64
		var bondViewMarkerExists bool
		var bondReadinessDeadline time.Time
		if bondNetworkRequired(atom.Spec) {
			bondViewMarkerMod, bondViewMarkerExists, bondReadinessDeadline, err = validateBondDestinationsEtcd(ctx, store, atom.Spec, placements, nodes, now)
			if err != nil {
				return nil, err
			}
		}
		for _, placement := range placements {
			node := nodes[placement.NodeID]
			if node.node.Status != NodeStatusApproved {
				return nil, fmt.Errorf("%w: target node %s is not approved", ErrConflict, placement.NodeID)
			}
			if node.node.Heartbeat == nil || node.node.LastHeartbeat.IsZero() {
				return nil, fmt.Errorf("%w: target node %s has no heartbeat", ErrConflict, placement.NodeID)
			}
			age := time.Now().UTC().Sub(node.node.LastHeartbeat)
			if age < 0 || age > maxHeartbeatAge {
				return nil, fmt.Errorf("%w: target node %s heartbeat is stale", ErrConflict, placement.NodeID)
			}
			for _, candidate := range placements {
				if candidate.NodeID != placement.NodeID || candidate.ExpectedHeartbeat == nil && candidate.ExpectedHeartbeatAt.IsZero() {
					continue
				}
				if candidate.ExpectedHeartbeat == nil || candidate.ExpectedHeartbeatAt.IsZero() || !candidate.ExpectedHeartbeatAt.Equal(node.node.LastHeartbeat) || !reflect.DeepEqual(*candidate.ExpectedHeartbeat, *node.node.Heartbeat) {
					return nil, fmt.Errorf("%w: target node %s heartbeat changed after scheduling", ErrConflict, placement.NodeID)
				}
			}
		}
		for _, placement := range placements {
			node := nodes[placement.NodeID]
			usedCPU, ok := addCapacity(node.head.CPUMilli, reservation.CPUMilli)
			if !ok {
				return nil, fmt.Errorf("%w: node CPU reservation overflow", ErrConflict)
			}
			usedMemory, ok := addCapacity(node.head.MemoryBytes, reservation.MemoryBytes)
			if !ok {
				return nil, fmt.Errorf("%w: node memory reservation overflow", ErrConflict)
			}
			usedPIDs, ok := addCapacity(node.head.PIDs, reservation.PIDs)
			if !ok {
				return nil, fmt.Errorf("%w: node PID reservation overflow", ErrConflict)
			}
			node.head = etcdNodeReservationHead{CPUMilli: usedCPU, MemoryBytes: usedMemory, PIDs: usedPIDs}
			nodes[placement.NodeID] = node
			if !fitsResource(usedCPU-reservation.CPUMilli, reservation.CPUMilli, node.node.Heartbeat.Capacity.CPUMilli) || !fitsResource(usedMemory-reservation.MemoryBytes, reservation.MemoryBytes, node.node.Heartbeat.Capacity.MemoryBytes) || !fitsResource(usedPIDs-reservation.PIDs, reservation.PIDs, node.node.Heartbeat.Capacity.PIDs) {
				return nil, fmt.Errorf("%w: insufficient capacity on node %s", ErrConflict, placement.NodeID)
			}
		}

		headKeys := make([]string, len(placements))
		headSnapshots := make(map[int]EtcdKV, len(placements))
		headMissing := make(map[int]bool, len(placements))
		for i, placement := range placements {
			headKey, err := etcdKey("assignment-heads", atomID, strconv.Itoa(placement.Replica))
			if err != nil {
				return nil, err
			}
			headKeys[i] = headKey
		}
		for start := 0; start < len(headKeys); start += maxEtcdReadDataKeys {
			end := min(start+maxEtcdReadDataKeys, len(headKeys))
			values, _, err := store.GetMany(ctx, headKeys[start:end]...)
			if err != nil {
				return nil, err
			}
			for i, key := range headKeys[start:end] {
				placement := placements[start+i]
				value, exists := values[key]
				if !exists {
					headMissing[placement.Replica] = true
					continue
				}
				var head etcdAssignmentHead
				if err := decodeEtcdValue(value.Value, "assignment_head", &head); err != nil {
					return nil, err
				}
				if head.Epoch < 1 || head.AssignmentID == "" || head.EventSequence < 1 || !validAssignmentState(head.State) {
					return nil, fmt.Errorf("%w: invalid assignment head", errInvalidEtcdEncoding)
				}
				if head.State != AssignmentStopped {
					return nil, fmt.Errorf("%w: replica %d still has unresolved assignment state %s", ErrConflict, placement.Replica, head.State)
				}
				headSnapshots[placement.Replica] = value
			}
		}

		writes := make([]etcdAssignmentWrite, len(placements))
		for i, placement := range placements {
			epoch := int64(1)
			if snapshot, exists := headSnapshots[placement.Replica]; exists {
				var old etcdAssignmentHead
				if err := decodeEtcdValue(snapshot.Value, "assignment_head", &old); err != nil {
					return nil, err
				}
				if old.Epoch == math.MaxInt64 {
					return nil, fmt.Errorf("%w: fencing epoch exhausted", ErrConflict)
				}
				epoch = old.Epoch + 1
			}
			record := assignments[i]
			record.FencingEpoch, record.Reserved = epoch, reservation
			recordKey, err := etcdKey("assignments", record.ID)
			if err != nil {
				return nil, err
			}
			head := etcdAssignmentHead{Epoch: epoch, AssignmentID: record.ID, State: AssignmentProposed, EventSequence: 1}
			headValue, err := encodeEtcdValue("assignment_head", head)
			if err != nil {
				return nil, err
			}
			recordValue, err := encodeEtcdValue("assignment", record)
			if err != nil {
				return nil, err
			}
			indexKey, err := etcdKey("assignment-node-index", record.NodeID, record.ID)
			if err != nil {
				return nil, err
			}
			indexValue, err := encodeEtcdValue("assignment_node_index", etcdAssignmentNodeIndex{AssignmentID: record.ID})
			if err != nil {
				return nil, err
			}
			eventKey, err := etcdAssignmentEventKey(record.ID, 1)
			if err != nil {
				return nil, err
			}
			event := AssignmentEvent{ID: eventIDs[placement.Replica], AssignmentID: record.ID, OccurredAt: now, ActorID: actorID, Event: "proposed", LeaseExpiresAt: leaseExpiry}
			eventValue, err := encodeEtcdValue("assignment_event", etcdAssignmentEventRecord{Sequence: 1, Event: event})
			if err != nil {
				return nil, err
			}
			record.ID = assignmentIDs[placement.Replica]
			assignments[i] = record
			writes[i] = etcdAssignmentWrite{record: record, recordKey: recordKey, recordValue: recordValue, headKey: headKeys[i], headValue: headValue, indexKey: indexKey, indexValue: indexValue, eventKey: eventKey, eventValue: eventValue}
		}

		policyCounterKey, err := etcdKey("policy-decision-counters", "global")
		if err != nil {
			return nil, err
		}
		policyIDKey, err := etcdKey("policy-decision-ids", decision.ID)
		if err != nil {
			return nil, err
		}
		policyState, _, err := store.GetMany(ctx, policyCounterKey, policyIDKey)
		if err != nil {
			return nil, err
		}
		var policyCounter etcdPolicyDecisionCounter
		policyCounterKV, policyCounterExists := policyState[policyCounterKey]
		if policyCounterExists {
			if err := decodeEtcdValue(policyCounterKV.Value, "policy_decision_counter", &policyCounter); err != nil {
				return nil, err
			}
			if policyCounter.Sequence < 0 {
				return nil, fmt.Errorf("%w: policy decision sequence is negative", errInvalidEtcdEncoding)
			}
		}
		if _, exists := policyState[policyIDKey]; exists {
			return nil, fmt.Errorf("%w: generated placement decision ID already exists", errInvalidEtcdEncoding)
		}
		if policyCounter.Sequence == math.MaxInt64 {
			return nil, fmt.Errorf("%w: policy decision sequence is exhausted", ErrInvalid)
		}
		decisionSequence := policyCounter.Sequence + 1
		policySequenceKey, err := etcdPolicyDecisionSequenceKey(decisionSequence)
		if err != nil {
			return nil, err
		}
		policyRecordValue, err := encodeEtcdValue("policy_decision", etcdPolicyDecisionRecord{Sequence: decisionSequence, Decision: decision})
		if err != nil {
			return nil, err
		}
		policyIndexValue, err := encodeEtcdValue("policy_decision_id_index", etcdPolicyDecisionIndex{Sequence: decisionSequence})
		if err != nil {
			return nil, err
		}
		policyCounterValue, err := encodeEtcdValue("policy_decision_counter", etcdPolicyDecisionCounter{Sequence: decisionSequence})
		if err != nil {
			return nil, err
		}

		comparisons := []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(etcdMustAtomKey(atomID)), "=", atomMod)}
		if bondNetworkRequired(atom.Spec) {
			markerKey := etcdBondViewVersionKey()
			if bondViewMarkerExists {
				comparisons = append(comparisons, clientv3.Compare(clientv3.ModRevision(markerKey), "=", bondViewMarkerMod))
			} else {
				comparisons = append(comparisons, clientv3.Compare(clientv3.Version(markerKey), "=", 0))
			}
		}
		mutations := make([]EtcdMutation, 0, len(seenNodes)+4*len(writes)+3)
		for _, nodeID := range sortedSet(seenNodes) {
			node := nodes[nodeID]
			comparisons = append(comparisons, clientv3.Compare(clientv3.ModRevision(node.nodeKey), "=", node.nodeMod))
			if node.headExists {
				comparisons = append(comparisons, clientv3.Compare(clientv3.ModRevision(node.headKey), "=", node.headMod))
			} else {
				comparisons = append(comparisons, clientv3.Compare(clientv3.Version(node.headKey), "=", 0))
			}
			headValue, err := encodeEtcdValue("node_reservation_head", node.head)
			if err != nil {
				return nil, err
			}
			mutations = append(mutations, EtcdMutation{Key: node.headKey, Value: headValue})
		}
		for _, write := range writes {
			headSnapshot, hasHead := headSnapshots[write.record.Replica]
			if hasHead {
				comparisons = append(comparisons, clientv3.Compare(clientv3.ModRevision(write.headKey), "=", headSnapshot.ModRevision))
			} else {
				comparisons = append(comparisons, clientv3.Compare(clientv3.Version(write.headKey), "=", 0))
			}
			comparisons = append(comparisons,
				clientv3.Compare(clientv3.Version(write.recordKey), "=", 0),
				clientv3.Compare(clientv3.Version(write.indexKey), "=", 0),
				clientv3.Compare(clientv3.Version(write.eventKey), "=", 0),
			)
			mutations = append(mutations,
				EtcdMutation{Key: write.headKey, Value: write.headValue},
				EtcdMutation{Key: write.recordKey, Value: write.recordValue},
				EtcdMutation{Key: write.indexKey, Value: write.indexValue},
				EtcdMutation{Key: write.eventKey, Value: write.eventValue},
			)
		}
		if policyCounterExists {
			comparisons = append(comparisons, clientv3.Compare(clientv3.ModRevision(policyCounterKey), "=", policyCounterKV.ModRevision))
		} else {
			comparisons = append(comparisons, clientv3.Compare(clientv3.Version(policyCounterKey), "=", 0))
		}
		comparisons = append(comparisons, clientv3.Compare(clientv3.Version(policySequenceKey), "=", 0), clientv3.Compare(clientv3.Version(policyIDKey), "=", 0))
		mutations = append(mutations,
			EtcdMutation{Key: policyCounterKey, Value: policyCounterValue},
			EtcdMutation{Key: policySequenceKey, Value: policyRecordValue},
			EtcdMutation{Key: policyIDKey, Value: policyIndexValue},
		)
		transaction := EtcdTransaction{If: comparisons, Then: mutations}
		if bondNetworkRequired(atom.Spec) {
			freshMarkerMod, freshMarkerExists, freshDeadline, freshErr := validateBondDestinationsEtcd(ctx, store, atom.Spec, placements, nodes, time.Now().UTC())
			if freshErr != nil {
				return nil, freshErr
			}
			if !freshDeadline.IsZero() {
				transaction.NotAfter = freshDeadline
			} else if !bondReadinessDeadline.IsZero() {
				transaction.NotAfter = bondReadinessDeadline
			}
			markerKey := etcdBondViewVersionKey()
			for i, comparison := range transaction.If {
				if string(comparison.KeyBytes()) != markerKey {
					continue
				}
				if freshMarkerExists {
					transaction.If[i] = clientv3.Compare(clientv3.ModRevision(markerKey), "=", freshMarkerMod)
				} else {
					transaction.If[i] = clientv3.Compare(clientv3.Version(markerKey), "=", 0)
				}
			}
		}
		if err := validateEtcdAssignmentTxn(store, transaction); err != nil {
			return nil, err
		}
		succeeded, txnErr := store.Transact(ctx, transaction)
		if txnErr == nil && succeeded {
			return assignments, nil
		}
		if errors.Is(txnErr, ErrEtcdTxnTooLarge) || errors.Is(txnErr, ErrInvalid) {
			return nil, txnErr
		}
		committed, reconcileErr := reconcileEtcdAssignmentSet(ctx, store, writes, nodes, policyCounterKey, policySequenceKey, policyIDKey, decision, decisionSequence)
		if reconcileErr != nil {
			return nil, fmt.Errorf("%w: reconcile assignment set: %v (transaction: %v)", ErrEtcdOperationAmbiguous, reconcileErr, txnErr)
		}
		if committed {
			return assignments, nil
		}
		if txnErr != nil && !errors.Is(txnErr, ErrEtcdCompareFailed) {
			return nil, fmt.Errorf("%w: create assignment set: %v", ErrEtcdOperationAmbiguous, txnErr)
		}
		if txnErr == nil {
			return nil, ErrEtcdCompareFailed
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%w: %v", ErrEtcdOperationAmbiguous, ctx.Err())
		}
	}
	return nil, ErrEtcdOperationAmbiguous
}

func readEtcdAssignmentAtom(ctx context.Context, store etcdAssignmentStore, atomID string) (domain.Atom, int64, error) {
	atomKey, err := etcdKey("atoms", atomID)
	if err != nil {
		return domain.Atom{}, 0, err
	}
	counterKey, err := etcdKey("revision-counters", atomID)
	if err != nil {
		return domain.Atom{}, 0, err
	}
	first, _, err := store.GetMany(ctx, atomKey, counterKey)
	if err != nil {
		return domain.Atom{}, 0, err
	}
	atomKV, atomExists := first[atomKey]
	counterKV, counterExists := first[counterKey]
	if !atomExists || !counterExists {
		return domain.Atom{}, 0, fmt.Errorf("%w: atom %s", ErrNotFound, atomID)
	}
	var atom domain.Atom
	if err := decodeEtcdValue(atomKV.Value, "atom", &atom); err != nil {
		return domain.Atom{}, 0, err
	}
	var counter etcdRevisionCounter
	if err := decodeEtcdValue(counterKV.Value, "revision_counter", &counter); err != nil {
		return domain.Atom{}, 0, err
	}
	nameKey, err := etcdKey("atom-names", atom.Metadata.Namespace, atom.Metadata.Name)
	if err != nil {
		return domain.Atom{}, 0, err
	}
	revisionKey, err := etcdRevisionKey(atomID, counter.Count)
	if err != nil {
		return domain.Atom{}, 0, err
	}
	auditKey, err := etcdAuditKey(atomID, counter.Count)
	if err != nil {
		return domain.Atom{}, 0, err
	}
	second, _, err := store.GetMany(ctx, atomKey, counterKey, nameKey, revisionKey, auditKey)
	if err != nil {
		return domain.Atom{}, 0, err
	}
	latestAtom, atomExists := second[atomKey]
	latestCounter, counterExists := second[counterKey]
	if !atomExists || !counterExists || latestAtom.ModRevision != atomKV.ModRevision || latestCounter.ModRevision != counterKV.ModRevision {
		return domain.Atom{}, 0, ErrEtcdReadUnstable
	}
	if err := validateAtomSnapshot(atomID, latestAtom, latestCounter, second, nameKey, revisionKey, auditKey); err != nil {
		return domain.Atom{}, 0, err
	}
	return atom, atomKV.ModRevision, nil
}

func readEtcdAssignmentNodes(ctx context.Context, store etcdAssignmentStore, nodeIDs map[string]struct{}) (map[string]etcdAssignmentNodeSnapshot, error) {
	ids := sortedSet(nodeIDs)
	nodes := make(map[string]etcdAssignmentNodeSnapshot, len(ids))
	for start := 0; start < len(ids); start += maxEtcdReadDataKeys / 2 {
		end := min(start+maxEtcdReadDataKeys/2, len(ids))
		keys := make([]string, 0, 2*(end-start))
		for _, id := range ids[start:end] {
			nodeKey, err := etcdKey("nodes", id)
			if err != nil {
				return nil, err
			}
			headKey, err := etcdKey("node-reservations", id)
			if err != nil {
				return nil, err
			}
			keys = append(keys, nodeKey, headKey)
		}
		values, _, err := store.GetMany(ctx, keys...)
		if err != nil {
			return nil, err
		}
		for _, id := range ids[start:end] {
			nodeKey, _ := etcdKey("nodes", id)
			headKey, _ := etcdKey("node-reservations", id)
			nodeKV, exists := values[nodeKey]
			if !exists {
				return nil, fmt.Errorf("%w: target node %s is not approved", ErrConflict, id)
			}
			var node NodeRecord
			if err := decodeEtcdValue(nodeKV.Value, "node", &node); err != nil {
				return nil, err
			}
			if err := validateStoredEtcdNode(node, id); err != nil {
				return nil, err
			}
			snapshot := etcdAssignmentNodeSnapshot{node: node, nodeKey: nodeKey, nodeMod: nodeKV.ModRevision, headKey: headKey}
			if headKV, exists := values[headKey]; exists {
				if err := decodeEtcdValue(headKV.Value, "node_reservation_head", &snapshot.head); err != nil {
					return nil, err
				}
				if snapshot.head.CPUMilli < 0 || snapshot.head.MemoryBytes < 0 || snapshot.head.PIDs < 0 {
					return nil, fmt.Errorf("%w: negative node reservation head", errInvalidEtcdEncoding)
				}
				snapshot.headExists, snapshot.headMod = true, headKV.ModRevision
			}
			nodes[id] = snapshot
		}
	}
	return nodes, nil
}

func validateEtcdAssignmentTxn(store etcdAssignmentStore, transaction EtcdTransaction) error {
	clientOperationCount := len(transaction.If) + len(transaction.Then)
	if clientOperationCount > store.bondOperationLimit() {
		return fmt.Errorf("%w: complete assignment set uses %d application operations plus the migration guard and Bond view marker; available application-operation limit is %d", ErrEtcdTxnTooLarge, clientOperationCount, store.bondOperationLimit())
	}
	request := &etcdserverpb.TxnRequest{}
	compared := make(map[string]struct{}, len(transaction.If))
	for _, comparison := range transaction.If {
		key := string(comparison.KeyBytes())
		if err := validateEtcdKey(key); err != nil {
			return err
		}
		request.Compare = append(request.Compare, comparison.GetCompare())
		compared[key] = struct{}{}
	}
	mutated := make(map[string]struct{}, len(transaction.Then))
	for _, mutation := range transaction.Then {
		if err := validateEtcdKey(mutation.Key); err != nil {
			return err
		}
		if _, exists := compared[mutation.Key]; !exists {
			return fmt.Errorf("%w: assignment mutation lacks a key comparison", ErrInvalid)
		}
		if _, exists := mutated[mutation.Key]; exists {
			return fmt.Errorf("%w: duplicate assignment mutation key", ErrInvalid)
		}
		mutated[mutation.Key] = struct{}{}
		if mutation.Delete || len(mutation.Value) == 0 || len(mutation.Value) > maxEtcdValueBytes {
			return fmt.Errorf("%w: invalid assignment mutation value", ErrInvalid)
		}
		request.Success = append(request.Success, mutationRequest(mutation))
	}
	if bondViewMutation(transaction.Then) {
		viewMarkerKey := etcdBondViewVersionKey()
		markerCompare := clientv3.Compare(clientv3.ModRevision(viewMarkerKey), "=", math.MaxInt64)
		request.Compare = append(request.Compare, markerCompare.GetCompare())
		request.Success = append(request.Success, mutationRequest(EtcdMutation{Key: viewMarkerKey, Value: []byte("bond-view-v1")}))
	}
	if requestBytes := proto.Size(request); requestBytes > store.transactionByteLimit() {
		return fmt.Errorf("%w: complete assignment request is %d bytes, configured limit is %d", ErrEtcdTxnTooLarge, requestBytes, store.transactionByteLimit())
	}
	return nil
}

func reconcileEtcdAssignmentSet(ctx context.Context, store etcdAssignmentStore, writes []etcdAssignmentWrite, nodes map[string]etcdAssignmentNodeSnapshot, policyCounterKey, policySequenceKey, policyIDKey string, decision PolicyDecision, expectedPolicySequence int64) (bool, error) {
	immutable := make(map[string][]byte, 3*len(writes)+1)
	for _, write := range writes {
		immutable[write.indexKey] = write.indexValue
		immutable[write.eventKey] = write.eventValue
	}
	policyRecordValue, err := encodeEtcdValue("policy_decision", etcdPolicyDecisionRecord{Sequence: expectedPolicySequence, Decision: decision})
	if err != nil {
		return false, err
	}
	policyIndexValue, err := encodeEtcdValue("policy_decision_id_index", etcdPolicyDecisionIndex{Sequence: expectedPolicySequence})
	if err != nil {
		return false, err
	}
	immutable[policySequenceKey] = policyRecordValue
	immutable[policyIDKey] = policyIndexValue
	readKeys := make(map[string][]byte, len(immutable)+len(writes)+len(nodes)+1)
	for key, expected := range immutable {
		readKeys[key] = expected
	}
	readKeys[policyCounterKey] = nil
	for _, write := range writes {
		readKeys[write.recordKey] = nil
		readKeys[write.headKey] = nil
	}
	for _, node := range nodes {
		readKeys[node.headKey] = nil
	}
	values, err := readEtcdAssignmentKeys(ctx, store, readKeys)
	if err != nil {
		return false, err
	}
	for key, expected := range immutable {
		if !exactEtcdValue(values, key, expected) {
			return false, nil
		}
	}
	counterData, exists := values[policyCounterKey]
	if !exists {
		return false, nil
	}
	var counter etcdPolicyDecisionCounter
	if err := decodeEtcdValue(counterData.Value, "policy_decision_counter", &counter); err != nil {
		return false, err
	}
	if counter.Sequence < expectedPolicySequence {
		return false, nil
	}
	for _, write := range writes {
		recordKV, exists := values[write.recordKey]
		if !exists {
			return false, nil
		}
		var actualRecord AssignmentRecord
		if err := decodeEtcdValue(recordKV.Value, "assignment", &actualRecord); err != nil {
			return false, err
		}
		if err := validateEtcdAssignmentRecord(actualRecord, write.record.ID); err != nil {
			return false, err
		}
		if !sameEtcdAssignmentIdentity(actualRecord, write.record) {
			return false, nil
		}
		value, exists := values[write.headKey]
		if !exists {
			return false, nil
		}
		var actual, expected etcdAssignmentHead
		if err := decodeEtcdValue(value.Value, "assignment_head", &actual); err != nil {
			return false, err
		}
		if err := decodeEtcdValue(write.headValue, "assignment_head", &expected); err != nil {
			return false, err
		}
		if actual.Epoch < expected.Epoch || actual.Epoch == expected.Epoch && actual.AssignmentID != expected.AssignmentID {
			return false, nil
		}
	}
	for _, expected := range nodes {
		key := expected.headKey
		value, exists := values[key]
		if !exists {
			return false, nil
		}
		var actual etcdNodeReservationHead
		if err := decodeEtcdValue(value.Value, "node_reservation_head", &actual); err != nil {
			return false, err
		}
		if actual.CPUMilli < expected.head.CPUMilli || actual.MemoryBytes < expected.head.MemoryBytes || actual.PIDs < expected.head.PIDs {
			return false, nil
		}
	}
	return true, nil
}

func sameEtcdAssignmentIdentity(actual, expected AssignmentRecord) bool {
	return actual.ID == expected.ID && actual.AtomID == expected.AtomID && actual.Replica == expected.Replica && actual.FencingEpoch == expected.FencingEpoch && actual.Generation == expected.Generation && actual.NodeID == expected.NodeID && reflect.DeepEqual(actual.Reserved, expected.Reserved) && actual.CreatedAt.Equal(expected.CreatedAt)
}

func readEtcdAssignmentKeys(ctx context.Context, store etcdAssignmentStore, keys map[string][]byte) (map[string]EtcdKV, error) {
	all := make([]string, 0, len(keys))
	for key := range keys {
		all = append(all, key)
	}
	sort.Strings(all)
	values := make(map[string]EtcdKV, len(all))
	for start := 0; start < len(all); start += maxEtcdReadDataKeys {
		end := min(start+maxEtcdReadDataKeys, len(all))
		batch, _, err := store.GetMany(ctx, all[start:end]...)
		if err != nil {
			return nil, err
		}
		for key, value := range batch {
			values[key] = value
		}
	}
	// The policy counter is mutable and intentionally read alongside the other
	// deterministic keys only after the immutable operation writes are checked.
	return values, nil
}

func getEtcdAssignment(ctx context.Context, store etcdAssignmentStore, assignmentID string) (AssignmentRecord, error) {
	if ctx == nil || store == nil || assignmentID == "" || len(assignmentID) > maxAuditAtomID {
		return AssignmentRecord{}, fmt.Errorf("%w: assignment ID and context are required", ErrInvalid)
	}
	key, err := etcdKey("assignments", assignmentID)
	if err != nil {
		return AssignmentRecord{}, err
	}
	data, _, exists, err := store.Get(ctx, key)
	if err != nil {
		return AssignmentRecord{}, err
	}
	if !exists {
		return AssignmentRecord{}, fmt.Errorf("%w: assignment", ErrNotFound)
	}
	var record AssignmentRecord
	if err := decodeEtcdValue(data, "assignment", &record); err != nil {
		return AssignmentRecord{}, err
	}
	if err := validateEtcdAssignmentRecord(record, assignmentID); err != nil {
		return AssignmentRecord{}, err
	}
	return record, nil
}

func listEtcdAssignments(ctx context.Context, store etcdAssignmentStore, atomID string, limit, offset int) ([]AssignmentRecord, error) {
	if ctx == nil || store == nil || atomID == "" || limit < 1 || limit > MaxPageLimit || offset < 0 {
		return nil, fmt.Errorf("%w: assignment page requires an atom ID, limit 1..%d, and nonnegative offset", ErrInvalid, MaxPageLimit)
	}
	values, err := listEtcdAssignmentCollection(ctx, store, "assignments")
	if err != nil {
		return nil, err
	}
	items := make([]AssignmentRecord, 0)
	for _, value := range values {
		var record AssignmentRecord
		if err := decodeEtcdValue(value.Value, "assignment", &record); err != nil {
			return nil, err
		}
		if err := validateEtcdAssignmentRecord(record, record.ID); err != nil {
			return nil, err
		}
		wantKey, err := etcdKey("assignments", record.ID)
		if err != nil || wantKey != value.Key {
			return nil, fmt.Errorf("%w: assignment record key does not match payload", errInvalidEtcdEncoding)
		}
		if record.AtomID == atomID {
			items = append(items, record)
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Replica != items[j].Replica {
			return items[i].Replica < items[j].Replica
		}
		return items[i].FencingEpoch < items[j].FencingEpoch
	})
	return assignmentPage(items, limit, offset), nil
}

func listEtcdAssignmentsForNode(ctx context.Context, store etcdAssignmentStore, nodeID string, limit, offset int) ([]AssignmentRecord, error) {
	if ctx == nil || store == nil {
		return nil, fmt.Errorf("%w: etcd assignment store and context are required", ErrInvalid)
	}
	if err := validateNodeID(nodeID); err != nil {
		return nil, err
	}
	if limit < 1 || limit > MaxPageLimit || offset < 0 {
		return nil, fmt.Errorf("%w: assignment page limit must be 1..%d and offset nonnegative", ErrInvalid, MaxPageLimit)
	}
	prefix, err := etcdKey("assignment-node-index", nodeID)
	if err != nil {
		return nil, err
	}
	values, err := listEtcdAssignmentPrefix(ctx, store, prefix+"/")
	if err != nil {
		return nil, err
	}
	items := make([]AssignmentRecord, 0, len(values))
	keys := make([]string, 0, len(values))
	indices := make(map[string]string, len(values))
	for _, value := range values {
		var index etcdAssignmentNodeIndex
		if err := decodeEtcdValue(value.Value, "assignment_node_index", &index); err != nil {
			return nil, err
		}
		if index.AssignmentID == "" {
			return nil, fmt.Errorf("%w: empty node assignment index", errInvalidEtcdEncoding)
		}
		assignmentKey, err := etcdKey("assignments", index.AssignmentID)
		if err != nil {
			return nil, err
		}
		keys = append(keys, assignmentKey)
		indices[assignmentKey] = index.AssignmentID
		wantIndexKey, err := etcdKey("assignment-node-index", nodeID, index.AssignmentID)
		if err != nil || wantIndexKey != value.Key {
			return nil, fmt.Errorf("%w: node assignment index key does not match payload", errInvalidEtcdEncoding)
		}
	}
	for start := 0; start < len(keys); start += maxEtcdReadDataKeys {
		end := min(start+maxEtcdReadDataKeys, len(keys))
		snapshot, _, err := store.GetMany(ctx, keys[start:end]...)
		if err != nil {
			return nil, err
		}
		for _, key := range keys[start:end] {
			value, exists := snapshot[key]
			if !exists {
				return nil, fmt.Errorf("%w: node assignment index points to missing record", errInvalidEtcdEncoding)
			}
			var record AssignmentRecord
			if err := decodeEtcdValue(value.Value, "assignment", &record); err != nil {
				return nil, err
			}
			if err := validateEtcdAssignmentRecord(record, indices[key]); err != nil {
				return nil, err
			}
			if record.NodeID != nodeID {
				return nil, fmt.Errorf("%w: node assignment index points to another node", errInvalidEtcdEncoding)
			}
			if record.State != AssignmentStopped {
				items = append(items, record)
			}
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].LeaseExpiresAt.Equal(items[j].LeaseExpiresAt) {
			return items[i].LeaseExpiresAt.Before(items[j].LeaseExpiresAt)
		}
		if items[i].AtomID != items[j].AtomID {
			return items[i].AtomID < items[j].AtomID
		}
		return items[i].Replica < items[j].Replica
	})
	return assignmentPage(items, limit, offset), nil
}

func listEtcdAssignmentEvents(ctx context.Context, store etcdAssignmentStore, assignmentID string, limit, offset int) ([]AssignmentEvent, error) {
	if ctx == nil || store == nil || assignmentID == "" || len(assignmentID) > maxAuditAtomID || limit < 1 || limit > MaxPageLimit || offset < 0 {
		return nil, fmt.Errorf("%w: assignment event page requires an assignment ID, limit 1..%d, and nonnegative offset", ErrInvalid, MaxPageLimit)
	}
	baseKey, err := etcdKey("assignment-events", assignmentID)
	if err != nil {
		return nil, err
	}
	values, err := listEtcdAssignmentPrefix(ctx, store, baseKey+"/")
	if err != nil {
		return nil, err
	}
	events := make([]etcdAssignmentEventRecord, 0, len(values))
	for _, value := range values {
		var record etcdAssignmentEventRecord
		if err := decodeEtcdValue(value.Value, "assignment_event", &record); err != nil {
			return nil, err
		}
		if record.Sequence <= 0 || record.Event.AssignmentID != assignmentID || record.Event.ID == "" || record.Event.ActorID == "" || record.Event.Event == "" || record.Event.OccurredAt.IsZero() {
			return nil, fmt.Errorf("%w: invalid assignment event record", errInvalidEtcdEncoding)
		}
		events = append(events, record)
		wantKey, err := etcdAssignmentEventKey(assignmentID, record.Sequence)
		if err != nil || wantKey != value.Key {
			return nil, fmt.Errorf("%w: assignment event sequence does not match key", errInvalidEtcdEncoding)
		}
	}
	sort.Slice(events, func(i, j int) bool { return events[i].Sequence < events[j].Sequence })
	for i, event := range events {
		if event.Sequence != int64(i+1) {
			return nil, fmt.Errorf("%w: assignment event sequence has a gap", errInvalidEtcdEncoding)
		}
	}
	page := make([]AssignmentEvent, 0, limit)
	for i := offset; i < len(events) && len(page) < limit; i++ {
		page = append(page, events[i].Event)
	}
	return page, nil
}

func listEtcdAssignmentCollection(ctx context.Context, store etcdAssignmentStore, collection string) ([]EtcdKV, error) {
	prefix, err := etcdCollectionPrefix(collection)
	if err != nil {
		return nil, err
	}
	return listEtcdAssignmentPrefix(ctx, store, prefix)
}

func listEtcdAssignmentPrefix(ctx context.Context, store etcdAssignmentStore, prefix string) ([]EtcdKV, error) {
	var values []EtcdKV
	var revision int64
	var totalBytes int
	startAfter := ""
	for {
		page, snapshot, more, err := store.List(ctx, prefix, startAfter, revision, maxEtcdPageEntries)
		if err != nil {
			return nil, err
		}
		if revision == 0 {
			revision = snapshot
		}
		for _, value := range page {
			totalBytes += len(value.Key) + len(value.Value)
		}
		if len(values)+len(page) > maxEtcdAssignmentEntries || totalBytes > maxEtcdAssignmentBytes {
			return nil, fmt.Errorf("%w: assignment index exceeds configured list bound", ErrEtcdListTooLarge)
		}
		values = append(values, page...)
		if !more {
			return values, nil
		}
		if len(page) == 0 {
			return nil, fmt.Errorf("%w: assignment list returned an empty page with more results", errInvalidEtcdEncoding)
		}
		startAfter = page[len(page)-1].Key
	}
}

func validateEtcdAssignmentRecord(record AssignmentRecord, expectedID string) error {
	if record.ID != expectedID || record.ID == "" || record.AtomID == "" || record.Replica < 0 || record.FencingEpoch <= 0 || record.Generation <= 0 || validateNodeID(record.NodeID) != nil || !validAssignmentState(record.State) || record.Reserved.CPUMilli < 0 || record.Reserved.MemoryBytes < 0 || record.Reserved.PIDs < 0 || record.LeaseExpiresAt.IsZero() || record.CreatedAt.IsZero() || record.UpdatedAt.IsZero() {
		return fmt.Errorf("%w: invalid assignment record", errInvalidEtcdEncoding)
	}
	if record.StopRequestedAt != nil && record.StopRequestedAt.IsZero() {
		return fmt.Errorf("%w: invalid assignment stop request time", errInvalidEtcdEncoding)
	}
	return nil
}

func validAssignmentState(state AssignmentState) bool {
	switch state {
	case AssignmentProposed, AssignmentAcknowledged, AssignmentStarting, AssignmentRunning, AssignmentUnknown, AssignmentStopped:
		return true
	default:
		return false
	}
}

func assignmentPage(items []AssignmentRecord, limit, offset int) []AssignmentRecord {
	if offset >= len(items) {
		return []AssignmentRecord{}
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	return append([]AssignmentRecord(nil), items[offset:end]...)
}

func etcdAssignmentEventKey(assignmentID string, sequence int64) (string, error) {
	if sequence <= 0 {
		return "", fmt.Errorf("%w: assignment event sequence must be positive", ErrInvalid)
	}
	return etcdKey("assignment-events", assignmentID, strconv.FormatInt(sequence, 10))
}

func etcdNodeAssignmentReservationKey(nodeID string) (string, error) {
	return etcdKey("node-reservations", nodeID)
}

func sortedSet(values map[string]struct{}) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func etcdMustAtomKey(atomID string) string {
	key, _ := etcdKey("atoms", atomID)
	return key
}
