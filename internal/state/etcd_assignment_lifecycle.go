package state

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
)

// AssignmentLifecycleBackend exposes administrative and node-confirmed
// transitions as a focused conformance surface. The Etcd backend also
// implements agent ACK/start transitions and lease renewal separately.
type AssignmentLifecycleBackend interface {
	CancelProposedAssignment(context.Context, string, string, int64) (AssignmentRecord, error)
	RequestAssignmentStop(context.Context, string, string, int64) (AssignmentRecord, error)
	MarkAssignmentUnknown(context.Context, string, string, int64) (AssignmentRecord, error)
	MarkAssignmentStopped(context.Context, string, string, string, int64) (AssignmentRecord, error)
}

var (
	_ AssignmentLifecycleBackend = (*Store)(nil)
	_ AssignmentLifecycleBackend = (*EtcdAtomBackend)(nil)
)

type etcdAssignmentTransitionKind string

const (
	etcdTransitionCancel       etcdAssignmentTransitionKind = "cancel"
	etcdTransitionStopRequest  etcdAssignmentTransitionKind = "stop_request"
	etcdTransitionUnknown      etcdAssignmentTransitionKind = "unknown"
	etcdTransitionStopped      etcdAssignmentTransitionKind = "stopped"
	etcdTransitionAcknowledged etcdAssignmentTransitionKind = "acknowledged"
	etcdTransitionStarting     etcdAssignmentTransitionKind = "starting"
	etcdTransitionRunning      etcdAssignmentTransitionKind = "running"
)

type etcdAssignmentTransition struct {
	kind         etcdAssignmentTransitionKind
	actorID      string
	assignmentID string
	nodeID       string
	fingerprint  string
	fencingEpoch int64
}

func (b *EtcdAtomBackend) CancelProposedAssignment(ctx context.Context, actorID, assignmentID string, fencingEpoch int64) (AssignmentRecord, error) {
	return transitionEtcdAssignment(ctx, b.assignmentTransitionStore(), etcdAssignmentTransition{kind: etcdTransitionCancel, actorID: actorID, assignmentID: assignmentID, fencingEpoch: fencingEpoch})
}

func (b *EtcdAtomBackend) RequestAssignmentStop(ctx context.Context, actorID, assignmentID string, fencingEpoch int64) (AssignmentRecord, error) {
	return transitionEtcdAssignment(ctx, b.assignmentTransitionStore(), etcdAssignmentTransition{kind: etcdTransitionStopRequest, actorID: actorID, assignmentID: assignmentID, fencingEpoch: fencingEpoch})
}

func (b *EtcdAtomBackend) MarkAssignmentUnknown(ctx context.Context, actorID, assignmentID string, fencingEpoch int64) (AssignmentRecord, error) {
	return transitionEtcdAssignment(ctx, b.assignmentTransitionStore(), etcdAssignmentTransition{kind: etcdTransitionUnknown, actorID: actorID, assignmentID: assignmentID, fencingEpoch: fencingEpoch})
}

func (b *EtcdAtomBackend) MarkAssignmentStopped(ctx context.Context, assignmentID, nodeID, fingerprint string, fencingEpoch int64) (AssignmentRecord, error) {
	return transitionEtcdAssignment(ctx, b.assignmentTransitionStore(), etcdAssignmentTransition{kind: etcdTransitionStopped, assignmentID: assignmentID, nodeID: nodeID, fingerprint: fingerprint, fencingEpoch: fencingEpoch})
}

func (b *EtcdAtomBackend) assignmentTransitionStore() etcdAssignmentStore {
	if b == nil {
		return nil
	}
	return b.store
}

func transitionEtcdAssignment(ctx context.Context, store etcdAssignmentStore, transition etcdAssignmentTransition) (AssignmentRecord, error) {
	if ctx == nil || store == nil {
		return AssignmentRecord{}, fmt.Errorf("%w: etcd assignment store and context are required", ErrInvalid)
	}
	if transition.assignmentID == "" || len(transition.assignmentID) > maxAuditAtomID || transition.fencingEpoch <= 0 {
		return AssignmentRecord{}, fmt.Errorf("%w: invalid assignment identity or epoch", ErrInvalid)
	}
	if transition.kind == etcdTransitionCancel || transition.kind == etcdTransitionStopRequest || transition.kind == etcdTransitionUnknown {
		if err := validateAuditActor(transition.actorID); err != nil {
			return AssignmentRecord{}, err
		}
	}
	if requiresEtcdAssignmentAgentAuth(transition.kind) {
		if err := validateNodeID(transition.nodeID); err != nil {
			return AssignmentRecord{}, err
		}
		if err := validateFingerprint(transition.fingerprint); err != nil {
			return AssignmentRecord{}, err
		}
	}
	minimumClientOps := 6
	if transition.kind == etcdTransitionCancel {
		minimumClientOps = 8
	} else if requiresEtcdAssignmentAgentAuth(transition.kind) {
		minimumClientOps = 8
		if transition.kind == etcdTransitionStopped {
			minimumClientOps = 10
		}
	}
	if store.bondOperationLimit() < minimumClientOps {
		return AssignmentRecord{}, fmt.Errorf("%w: assignment transition needs %d application operations plus the migration guard and Bond view marker; available application-operation limit is %d", ErrEtcdTxnTooLarge, minimumClientOps, store.bondOperationLimit())
	}

	for attempt := 0; attempt < maxEtcdAssignmentCAS; attempt++ {
		item, assignmentKV, head, headKV, node, nodeKV, fingerprintKV, reservation, reservationKV, err := readEtcdAssignmentTransitionState(ctx, store, transition)
		if err != nil {
			if errors.Is(err, ErrEtcdReadUnstable) && ctx.Err() == nil {
				continue
			}
			return AssignmentRecord{}, err
		}
		if item.FencingEpoch != transition.fencingEpoch {
			return AssignmentRecord{}, fmt.Errorf("%w: assignment fencing epoch mismatch", ErrConflict)
		}
		if requiresEtcdAssignmentAgentAuth(transition.kind) {
			if item.NodeID != transition.nodeID {
				return AssignmentRecord{}, fmt.Errorf("%w: assignment fencing identity mismatch", ErrConflict)
			}
			if node.CertificateFingerprint != transition.fingerprint || node.Status != NodeStatusApproved {
				return AssignmentRecord{}, ErrNodeUnauthorized
			}
			var fingerprintIndex etcdNodeFingerprintIndex
			if err := decodeEtcdValue(fingerprintKV.Value, "node_fingerprint_index", &fingerprintIndex); err != nil {
				return AssignmentRecord{}, err
			}
			if fingerprintIndex.NodeID != transition.nodeID {
				return AssignmentRecord{}, fmt.Errorf("%w: node fingerprint index does not match enrollment", errInvalidEtcdEncoding)
			}
		}

		if transition.kind == etcdTransitionAcknowledged || transition.kind == etcdTransitionStarting || transition.kind == etcdTransitionRunning {
			if !time.Now().UTC().Before(item.LeaseExpiresAt) {
				return AssignmentRecord{}, fmt.Errorf("%w: assignment lease expired", ErrConflict)
			}
		}
		// Existing SQLite operations are idempotent for their terminal or already
		// requested state. Return before appending another event or releasing twice.
		if transition.kind == etcdTransitionCancel && item.State == AssignmentStopped ||
			transition.kind == etcdTransitionStopRequest && (item.State == AssignmentAcknowledged || item.State == AssignmentRunning) && item.StopRequestedAt != nil ||
			transition.kind == etcdTransitionUnknown && item.State == AssignmentUnknown ||
			transition.kind == etcdTransitionStopped && item.State == AssignmentStopped ||
			transition.kind == etcdTransitionAcknowledged && item.State == AssignmentAcknowledged ||
			transition.kind == etcdTransitionStarting && item.State == AssignmentStarting ||
			transition.kind == etcdTransitionRunning && item.State == AssignmentRunning {
			return item, nil
		}
		if err := validateEtcdAssignmentHeadForTransition(item, head); err != nil {
			return AssignmentRecord{}, err
		}
		if err := validateEtcdAssignmentTransitionSource(transition.kind, item); err != nil {
			return AssignmentRecord{}, err
		}

		now := time.Now().UTC()
		updated := item
		eventName := ""
		actorID := transition.actorID
		releasesReservation := false
		switch transition.kind {
		case etcdTransitionCancel:
			updated.State, eventName, releasesReservation = AssignmentStopped, "cancelled", true
		case etcdTransitionStopRequest:
			updated.StopRequestedAt = &now
			eventName = "stop_requested"
		case etcdTransitionUnknown:
			updated.State, eventName = AssignmentUnknown, string(AssignmentUnknown)
		case etcdTransitionStopped:
			updated.State, eventName, actorID, releasesReservation = AssignmentStopped, string(AssignmentStopped), "node:"+transition.nodeID, true
		case etcdTransitionAcknowledged:
			updated.State, eventName, actorID = AssignmentAcknowledged, string(AssignmentAcknowledged), "node:"+transition.nodeID
		case etcdTransitionStarting:
			updated.State, eventName, actorID = AssignmentStarting, string(AssignmentStarting), "node:"+transition.nodeID
		case etcdTransitionRunning:
			updated.State, eventName, actorID = AssignmentRunning, string(AssignmentRunning), "node:"+transition.nodeID
		default:
			return AssignmentRecord{}, fmt.Errorf("%w: unsupported assignment transition", ErrInvalid)
		}
		updated.UpdatedAt = now
		if head.EventSequence == math.MaxInt64 {
			return AssignmentRecord{}, fmt.Errorf("%w: assignment event sequence exhausted", ErrConflict)
		}
		nextSequence := head.EventSequence + 1
		head.State, head.EventSequence = updated.State, nextSequence
		recordValue, err := encodeEtcdValue("assignment", updated)
		if err != nil {
			return AssignmentRecord{}, err
		}
		headValue, err := encodeEtcdValue("assignment_head", head)
		if err != nil {
			return AssignmentRecord{}, err
		}
		eventID, err := newID()
		if err != nil {
			return AssignmentRecord{}, err
		}
		event := AssignmentEvent{ID: eventID, AssignmentID: item.ID, OccurredAt: now, ActorID: actorID, Event: eventName}
		eventValue, err := encodeEtcdValue("assignment_event", etcdAssignmentEventRecord{Sequence: nextSequence, Event: event})
		if err != nil {
			return AssignmentRecord{}, err
		}
		eventKey, err := etcdAssignmentEventKey(item.ID, nextSequence)
		if err != nil {
			return AssignmentRecord{}, err
		}

		assignmentKey, _ := etcdKey("assignments", item.ID)
		headKey, _ := etcdKey("assignment-heads", item.AtomID, strconv.Itoa(item.Replica))
		comparisons := []clientv3.Cmp{
			clientv3.Compare(clientv3.ModRevision(assignmentKey), "=", assignmentKV.ModRevision),
			clientv3.Compare(clientv3.ModRevision(headKey), "=", headKV.ModRevision),
			clientv3.Compare(clientv3.Version(eventKey), "=", 0),
		}
		mutations := []EtcdMutation{{Key: assignmentKey, Value: recordValue}, {Key: headKey, Value: headValue}, {Key: eventKey, Value: eventValue}}
		if requiresEtcdAssignmentAgentAuth(transition.kind) {
			comparisons = append(comparisons,
				clientv3.Compare(clientv3.ModRevision(nodeKV.Key), "=", nodeKV.ModRevision),
				clientv3.Compare(clientv3.ModRevision(fingerprintKV.Key), "=", fingerprintKV.ModRevision),
			)
		}
		if releasesReservation {
			if !reservationKV.KeyExists {
				return AssignmentRecord{}, fmt.Errorf("%w: assignment has no node reservation head", errInvalidEtcdEncoding)
			}
			if reservation.CPUMilli < item.Reserved.CPUMilli || reservation.MemoryBytes < item.Reserved.MemoryBytes || reservation.PIDs < item.Reserved.PIDs {
				return AssignmentRecord{}, fmt.Errorf("%w: node reservation head is smaller than assignment reservation", errInvalidEtcdEncoding)
			}
			reservation.CPUMilli -= item.Reserved.CPUMilli
			reservation.MemoryBytes -= item.Reserved.MemoryBytes
			reservation.PIDs -= item.Reserved.PIDs
			reservationValue, err := encodeEtcdValue("node_reservation_head", reservation)
			if err != nil {
				return AssignmentRecord{}, err
			}
			comparisons = append(comparisons, clientv3.Compare(clientv3.ModRevision(reservationKV.Key), "=", reservationKV.ModRevision))
			mutations = append(mutations, EtcdMutation{Key: reservationKV.Key, Value: reservationValue})
		}
		transaction := EtcdTransaction{If: comparisons, Then: mutations}
		if err := validateEtcdAssignmentTxn(store, transaction); err != nil {
			return AssignmentRecord{}, err
		}
		succeeded, txnErr := store.Transact(ctx, transaction)
		if txnErr == nil && succeeded {
			return updated, nil
		}
		if errors.Is(txnErr, ErrEtcdTxnTooLarge) || errors.Is(txnErr, ErrInvalid) {
			return AssignmentRecord{}, txnErr
		}
		readback, committed, reconcileErr := reconcileEtcdAssignmentTransition(ctx, store, item, head.Epoch, nextSequence, eventKey, eventValue)
		if reconcileErr != nil {
			return AssignmentRecord{}, fmt.Errorf("%w: reconcile assignment transition: %v (transaction: %v)", ErrEtcdOperationAmbiguous, reconcileErr, txnErr)
		}
		if committed {
			return readback, nil
		}
		if txnErr != nil && !errors.Is(txnErr, ErrEtcdCompareFailed) {
			return AssignmentRecord{}, fmt.Errorf("%w: assignment transition: %v", ErrEtcdOperationAmbiguous, txnErr)
		}
		if txnErr == nil {
			return AssignmentRecord{}, ErrEtcdCompareFailed
		}
		if ctx.Err() != nil {
			return AssignmentRecord{}, fmt.Errorf("%w: %v", ErrEtcdOperationAmbiguous, ctx.Err())
		}
	}
	return AssignmentRecord{}, ErrEtcdReadUnstable
}

type etcdAssignmentReservationKV struct {
	KeyExists   bool
	Key         string
	ModRevision int64
}

func readEtcdAssignmentTransitionState(ctx context.Context, store etcdAssignmentStore, transition etcdAssignmentTransition) (AssignmentRecord, EtcdKV, etcdAssignmentHead, EtcdKV, NodeRecord, EtcdKV, EtcdKV, etcdNodeReservationHead, etcdAssignmentReservationKV, error) {
	assignmentKey, err := etcdKey("assignments", transition.assignmentID)
	if err != nil {
		return AssignmentRecord{}, EtcdKV{}, etcdAssignmentHead{}, EtcdKV{}, NodeRecord{}, EtcdKV{}, EtcdKV{}, etcdNodeReservationHead{}, etcdAssignmentReservationKV{}, err
	}
	assignmentData, assignmentMod, exists, err := store.Get(ctx, assignmentKey)
	if err != nil {
		return AssignmentRecord{}, EtcdKV{}, etcdAssignmentHead{}, EtcdKV{}, NodeRecord{}, EtcdKV{}, EtcdKV{}, etcdNodeReservationHead{}, etcdAssignmentReservationKV{}, err
	}
	if !exists {
		return AssignmentRecord{}, EtcdKV{}, etcdAssignmentHead{}, EtcdKV{}, NodeRecord{}, EtcdKV{}, EtcdKV{}, etcdNodeReservationHead{}, etcdAssignmentReservationKV{}, fmt.Errorf("%w: assignment", ErrNotFound)
	}
	var item AssignmentRecord
	if err := decodeEtcdValue(assignmentData, "assignment", &item); err != nil {
		return AssignmentRecord{}, EtcdKV{}, etcdAssignmentHead{}, EtcdKV{}, NodeRecord{}, EtcdKV{}, EtcdKV{}, etcdNodeReservationHead{}, etcdAssignmentReservationKV{}, err
	}
	if err := validateEtcdAssignmentRecord(item, transition.assignmentID); err != nil {
		return AssignmentRecord{}, EtcdKV{}, etcdAssignmentHead{}, EtcdKV{}, NodeRecord{}, EtcdKV{}, EtcdKV{}, etcdNodeReservationHead{}, etcdAssignmentReservationKV{}, err
	}
	assignmentKV := EtcdKV{Key: assignmentKey, Value: assignmentData, ModRevision: assignmentMod}
	headKey, err := etcdKey("assignment-heads", item.AtomID, strconv.Itoa(item.Replica))
	if err != nil {
		return AssignmentRecord{}, EtcdKV{}, etcdAssignmentHead{}, EtcdKV{}, NodeRecord{}, EtcdKV{}, EtcdKV{}, etcdNodeReservationHead{}, etcdAssignmentReservationKV{}, err
	}
	keys := []string{assignmentKey, headKey}
	var nodeKey, fingerprintKey, reservationKey string
	if requiresEtcdAssignmentAgentAuth(transition.kind) {
		nodeKey, err = etcdKey("nodes", transition.nodeID)
		if err != nil {
			return AssignmentRecord{}, EtcdKV{}, etcdAssignmentHead{}, EtcdKV{}, NodeRecord{}, EtcdKV{}, EtcdKV{}, etcdNodeReservationHead{}, etcdAssignmentReservationKV{}, err
		}
		fingerprintKey, err = etcdKey("node-fingerprints", transition.fingerprint)
		if err != nil {
			return AssignmentRecord{}, EtcdKV{}, etcdAssignmentHead{}, EtcdKV{}, NodeRecord{}, EtcdKV{}, EtcdKV{}, etcdNodeReservationHead{}, etcdAssignmentReservationKV{}, err
		}
		keys = append(keys, nodeKey, fingerprintKey)
	}
	releases := transition.kind == etcdTransitionCancel || transition.kind == etcdTransitionStopped
	if releases {
		reservationKey, err = etcdNodeAssignmentReservationKey(item.NodeID)
		if err != nil {
			return AssignmentRecord{}, EtcdKV{}, etcdAssignmentHead{}, EtcdKV{}, NodeRecord{}, EtcdKV{}, EtcdKV{}, etcdNodeReservationHead{}, etcdAssignmentReservationKV{}, err
		}
		keys = append(keys, reservationKey)
	}
	snapshot, _, err := store.GetMany(ctx, keys...)
	if err != nil {
		return AssignmentRecord{}, EtcdKV{}, etcdAssignmentHead{}, EtcdKV{}, NodeRecord{}, EtcdKV{}, EtcdKV{}, etcdNodeReservationHead{}, etcdAssignmentReservationKV{}, err
	}
	assignmentKV, assignmentExists := snapshot[assignmentKey]
	headKV, headExists := snapshot[headKey]
	if !assignmentExists {
		return AssignmentRecord{}, EtcdKV{}, etcdAssignmentHead{}, EtcdKV{}, NodeRecord{}, EtcdKV{}, EtcdKV{}, etcdNodeReservationHead{}, etcdAssignmentReservationKV{}, ErrEtcdReadUnstable
	}
	if assignmentKV.ModRevision != assignmentMod || !headExists {
		return AssignmentRecord{}, EtcdKV{}, etcdAssignmentHead{}, EtcdKV{}, NodeRecord{}, EtcdKV{}, EtcdKV{}, etcdNodeReservationHead{}, etcdAssignmentReservationKV{}, ErrEtcdReadUnstable
	}
	if err := decodeEtcdValue(assignmentKV.Value, "assignment", &item); err != nil {
		return AssignmentRecord{}, EtcdKV{}, etcdAssignmentHead{}, EtcdKV{}, NodeRecord{}, EtcdKV{}, EtcdKV{}, etcdNodeReservationHead{}, etcdAssignmentReservationKV{}, err
	}
	var head etcdAssignmentHead
	if err := decodeEtcdValue(headKV.Value, "assignment_head", &head); err != nil {
		return AssignmentRecord{}, EtcdKV{}, etcdAssignmentHead{}, EtcdKV{}, NodeRecord{}, EtcdKV{}, EtcdKV{}, etcdNodeReservationHead{}, etcdAssignmentReservationKV{}, err
	}
	var node NodeRecord
	var nodeKV, fingerprintKV EtcdKV
	if requiresEtcdAssignmentAgentAuth(transition.kind) {
		var exists bool
		nodeKV, exists = snapshot[nodeKey]
		if !exists {
			return AssignmentRecord{}, EtcdKV{}, etcdAssignmentHead{}, EtcdKV{}, NodeRecord{}, EtcdKV{}, EtcdKV{}, etcdNodeReservationHead{}, etcdAssignmentReservationKV{}, ErrNodeUnauthorized
		}
		if err := decodeEtcdValue(nodeKV.Value, "node", &node); err != nil {
			return AssignmentRecord{}, EtcdKV{}, etcdAssignmentHead{}, EtcdKV{}, NodeRecord{}, EtcdKV{}, EtcdKV{}, etcdNodeReservationHead{}, etcdAssignmentReservationKV{}, err
		}
		if err := validateStoredEtcdNode(node, transition.nodeID); err != nil {
			return AssignmentRecord{}, EtcdKV{}, etcdAssignmentHead{}, EtcdKV{}, NodeRecord{}, EtcdKV{}, EtcdKV{}, etcdNodeReservationHead{}, etcdAssignmentReservationKV{}, err
		}
		fingerprintKV, _ = snapshot[fingerprintKey]
	}
	var reservation etcdNodeReservationHead
	reservationKV := etcdAssignmentReservationKV{}
	if releases {
		reservationValue, exists := snapshot[reservationKey]
		if exists {
			if err := decodeEtcdValue(reservationValue.Value, "node_reservation_head", &reservation); err != nil {
				return AssignmentRecord{}, EtcdKV{}, etcdAssignmentHead{}, EtcdKV{}, NodeRecord{}, EtcdKV{}, EtcdKV{}, etcdNodeReservationHead{}, etcdAssignmentReservationKV{}, err
			}
			reservationKV = etcdAssignmentReservationKV{KeyExists: true, Key: reservationKey, ModRevision: reservationValue.ModRevision}
		} else {
			reservationKV = etcdAssignmentReservationKV{Key: reservationKey}
		}
	}
	return item, assignmentKV, head, headKV, node, nodeKV, fingerprintKV, reservation, reservationKV, nil
}

func validateEtcdAssignmentHeadForTransition(item AssignmentRecord, head etcdAssignmentHead) error {
	if head.Epoch < 1 || head.AssignmentID == "" || head.EventSequence < 1 || !validAssignmentState(head.State) {
		return fmt.Errorf("%w: invalid assignment head", errInvalidEtcdEncoding)
	}
	if head.AssignmentID != item.ID || head.Epoch != item.FencingEpoch || head.State != item.State {
		return fmt.Errorf("%w: current assignment record and fencing head disagree", errInvalidEtcdEncoding)
	}
	return nil
}

func validateEtcdAssignmentTransitionSource(kind etcdAssignmentTransitionKind, item AssignmentRecord) error {
	switch kind {
	case etcdTransitionCancel:
		if item.State != AssignmentProposed {
			return fmt.Errorf("%w: only unacknowledged proposals can be cancelled", ErrConflict)
		}
	case etcdTransitionStopRequest:
		if item.State != AssignmentAcknowledged && item.State != AssignmentRunning {
			return fmt.Errorf("%w: assignments can be stopped only before start or after running is confirmed", ErrConflict)
		}
	case etcdTransitionUnknown:
		if item.State != AssignmentProposed && item.State != AssignmentAcknowledged && item.State != AssignmentStarting && item.State != AssignmentRunning {
			return fmt.Errorf("%w: cannot mark assignment unknown from state %s", ErrConflict, item.State)
		}
	case etcdTransitionStopped:
		if item.State != AssignmentProposed && item.State != AssignmentAcknowledged && item.State != AssignmentStarting && item.State != AssignmentRunning && item.State != AssignmentUnknown {
			return fmt.Errorf("%w: cannot confirm stopped from state %s", ErrConflict, item.State)
		}
	case etcdTransitionAcknowledged:
		if item.State != AssignmentProposed {
			return fmt.Errorf("%w: cannot acknowledge assignment in state %s", ErrConflict, item.State)
		}
	case etcdTransitionStarting:
		if item.State != AssignmentAcknowledged || item.StopRequestedAt != nil {
			return fmt.Errorf("%w: assignment is not eligible to start", ErrConflict)
		}
	case etcdTransitionRunning:
		if item.State != AssignmentStarting {
			return fmt.Errorf("%w: assignment is not in the starting state", ErrConflict)
		}
	default:
		return fmt.Errorf("%w: unsupported assignment transition", ErrInvalid)
	}
	return nil
}

func requiresEtcdAssignmentAgentAuth(kind etcdAssignmentTransitionKind) bool {
	return kind == etcdTransitionStopped || kind == etcdTransitionAcknowledged || kind == etcdTransitionStarting || kind == etcdTransitionRunning
}

func reconcileEtcdAssignmentTransition(ctx context.Context, store etcdAssignmentStore, expected AssignmentRecord, expectedEpoch, expectedSequence int64, eventKey string, eventValue []byte) (AssignmentRecord, bool, error) {
	assignmentKey, err := etcdKey("assignments", expected.ID)
	if err != nil {
		return AssignmentRecord{}, false, err
	}
	headKey, err := etcdKey("assignment-heads", expected.AtomID, strconv.Itoa(expected.Replica))
	if err != nil {
		return AssignmentRecord{}, false, err
	}
	values, _, err := store.GetMany(ctx, assignmentKey, headKey, eventKey)
	if err != nil {
		return AssignmentRecord{}, false, err
	}
	if !exactEtcdValue(values, eventKey, eventValue) {
		return AssignmentRecord{}, false, nil
	}
	assignmentKV, exists := values[assignmentKey]
	if !exists {
		return AssignmentRecord{}, false, fmt.Errorf("%w: assignment record missing during event reconciliation", errInvalidEtcdEncoding)
	}
	var actual AssignmentRecord
	if err := decodeEtcdValue(assignmentKV.Value, "assignment", &actual); err != nil {
		return AssignmentRecord{}, false, err
	}
	if err := validateEtcdAssignmentRecord(actual, expected.ID); err != nil {
		return AssignmentRecord{}, false, err
	}
	if actual.AtomID != expected.AtomID || actual.Replica != expected.Replica || actual.FencingEpoch != expectedEpoch || actual.NodeID != expected.NodeID {
		return AssignmentRecord{}, false, fmt.Errorf("%w: assignment transition event points to a different fenced record", errInvalidEtcdEncoding)
	}
	headKV, exists := values[headKey]
	if !exists {
		return AssignmentRecord{}, false, fmt.Errorf("%w: assignment fencing head missing during event reconciliation", errInvalidEtcdEncoding)
	}
	var head etcdAssignmentHead
	if err := decodeEtcdValue(headKV.Value, "assignment_head", &head); err != nil {
		return AssignmentRecord{}, false, err
	}
	if head.Epoch < expectedEpoch || head.Epoch == expectedEpoch && (head.AssignmentID != expected.ID || head.EventSequence < expectedSequence) {
		return AssignmentRecord{}, false, fmt.Errorf("%w: assignment head trails committed transition event", errInvalidEtcdEncoding)
	}
	return actual, true, nil
}
