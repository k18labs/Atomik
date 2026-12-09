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

// AssignmentAgentProtocolBackend contains the authenticated node-side
// assignment transitions implemented by this Etcd slice. It is deliberately
// narrower than AgentAssignmentBackend and ManagementBackend.
type AssignmentAgentProtocolBackend interface {
	AcknowledgeAssignment(context.Context, string, string, string, int64) (AssignmentRecord, error)
	MarkAssignmentStarting(context.Context, string, string, string, int64) (AssignmentRecord, error)
	MarkAssignmentStarted(context.Context, string, string, string, int64) (AssignmentRecord, error)
	RenewAssignmentLease(context.Context, string, string, string, int64, time.Duration) (AssignmentRecord, error)
}

var (
	_ AssignmentAgentProtocolBackend = (*Store)(nil)
	_ AssignmentAgentProtocolBackend = (*EtcdAtomBackend)(nil)
	_ AgentAssignmentBackend         = (*EtcdAtomBackend)(nil)
)

func (b *EtcdAtomBackend) AcknowledgeAssignment(ctx context.Context, assignmentID, nodeID, fingerprint string, fencingEpoch int64) (AssignmentRecord, error) {
	return transitionEtcdAssignment(ctx, b.assignmentTransitionStore(), etcdAssignmentTransition{kind: etcdTransitionAcknowledged, assignmentID: assignmentID, nodeID: nodeID, fingerprint: fingerprint, fencingEpoch: fencingEpoch})
}

func (b *EtcdAtomBackend) MarkAssignmentStarting(ctx context.Context, assignmentID, nodeID, fingerprint string, fencingEpoch int64) (AssignmentRecord, error) {
	return transitionEtcdAssignment(ctx, b.assignmentTransitionStore(), etcdAssignmentTransition{kind: etcdTransitionStarting, assignmentID: assignmentID, nodeID: nodeID, fingerprint: fingerprint, fencingEpoch: fencingEpoch})
}

func (b *EtcdAtomBackend) MarkAssignmentStarted(ctx context.Context, assignmentID, nodeID, fingerprint string, fencingEpoch int64) (AssignmentRecord, error) {
	return transitionEtcdAssignment(ctx, b.assignmentTransitionStore(), etcdAssignmentTransition{kind: etcdTransitionRunning, assignmentID: assignmentID, nodeID: nodeID, fingerprint: fingerprint, fencingEpoch: fencingEpoch})
}

func (b *EtcdAtomBackend) RenewAssignmentLease(ctx context.Context, assignmentID, nodeID, fingerprint string, fencingEpoch int64, leaseDuration time.Duration) (AssignmentRecord, error) {
	return renewEtcdAssignmentLease(ctx, b.assignmentTransitionStore(), assignmentID, nodeID, fingerprint, fencingEpoch, leaseDuration)
}

func renewEtcdAssignmentLease(ctx context.Context, store etcdAssignmentStore, assignmentID, nodeID, fingerprint string, fencingEpoch int64, leaseDuration time.Duration) (AssignmentRecord, error) {
	if ctx == nil || store == nil {
		return AssignmentRecord{}, fmt.Errorf("%w: etcd assignment store and context are required", ErrInvalid)
	}
	if assignmentID == "" || len(assignmentID) > maxAuditAtomID || fencingEpoch <= 0 {
		return AssignmentRecord{}, fmt.Errorf("%w: invalid assignment identity or epoch", ErrInvalid)
	}
	if err := validateNodeID(nodeID); err != nil {
		return AssignmentRecord{}, err
	}
	if err := validateFingerprint(fingerprint); err != nil {
		return AssignmentRecord{}, err
	}
	if leaseDuration <= 0 || leaseDuration > maxAssignmentLease {
		return AssignmentRecord{}, fmt.Errorf("%w: lease duration must be within 24 hours", ErrInvalid)
	}
	const minimumClientOps = 8
	if store.bondOperationLimit() < minimumClientOps {
		return AssignmentRecord{}, fmt.Errorf("%w: lease renewal needs %d application operations plus the migration guard and Bond view marker; available application-operation limit is %d", ErrEtcdTxnTooLarge, minimumClientOps, store.bondOperationLimit())
	}
	transition := etcdAssignmentTransition{kind: etcdTransitionRunning, assignmentID: assignmentID, nodeID: nodeID, fingerprint: fingerprint, fencingEpoch: fencingEpoch}
	for attempt := 0; attempt < maxEtcdAssignmentCAS; attempt++ {
		item, assignmentKV, head, headKV, node, nodeKV, fingerprintKV, _, _, err := readEtcdAssignmentTransitionState(ctx, store, transition)
		if err != nil {
			if errors.Is(err, ErrEtcdReadUnstable) && ctx.Err() == nil {
				continue
			}
			return AssignmentRecord{}, err
		}
		if item.FencingEpoch != fencingEpoch || item.NodeID != nodeID {
			return AssignmentRecord{}, fmt.Errorf("%w: assignment fencing identity mismatch", ErrConflict)
		}
		if node.CertificateFingerprint != fingerprint || node.Status != NodeStatusApproved {
			return AssignmentRecord{}, ErrNodeUnauthorized
		}
		var fingerprintIndex etcdNodeFingerprintIndex
		if err := decodeEtcdValue(fingerprintKV.Value, "node_fingerprint_index", &fingerprintIndex); err != nil {
			return AssignmentRecord{}, err
		}
		if fingerprintIndex.NodeID != nodeID {
			return AssignmentRecord{}, fmt.Errorf("%w: node fingerprint index does not match enrollment", errInvalidEtcdEncoding)
		}
		if (item.State != AssignmentProposed && item.State != AssignmentAcknowledged && item.State != AssignmentStarting && item.State != AssignmentRunning) || item.StopRequestedAt != nil || !time.Now().UTC().Before(item.LeaseExpiresAt) {
			return AssignmentRecord{}, fmt.Errorf("%w: assignment is not eligible for lease renewal", ErrConflict)
		}
		if err := validateEtcdAssignmentHeadForTransition(item, head); err != nil {
			return AssignmentRecord{}, err
		}
		now := time.Now().UTC()
		expires := now.Add(leaseDuration)
		if !expires.After(item.LeaseExpiresAt) {
			return AssignmentRecord{}, fmt.Errorf("%w: lease renewal must extend the current expiry", ErrInvalid)
		}
		if head.EventSequence == math.MaxInt64 {
			return AssignmentRecord{}, fmt.Errorf("%w: assignment event sequence exhausted", ErrConflict)
		}
		updated := item
		updated.LeaseExpiresAt, updated.UpdatedAt = expires, now
		nextSequence := head.EventSequence + 1
		head.EventSequence = nextSequence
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
		event := AssignmentEvent{ID: eventID, AssignmentID: item.ID, OccurredAt: now, ActorID: "node:" + nodeID, Event: "lease_renewed", LeaseExpiresAt: expires}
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
		transaction := EtcdTransaction{
			If: []clientv3.Cmp{
				clientv3.Compare(clientv3.ModRevision(assignmentKey), "=", assignmentKV.ModRevision),
				clientv3.Compare(clientv3.ModRevision(headKey), "=", headKV.ModRevision),
				clientv3.Compare(clientv3.Version(eventKey), "=", 0),
				clientv3.Compare(clientv3.ModRevision(nodeKV.Key), "=", nodeKV.ModRevision),
				clientv3.Compare(clientv3.ModRevision(fingerprintKV.Key), "=", fingerprintKV.ModRevision),
			},
			Then: []EtcdMutation{{Key: assignmentKey, Value: recordValue}, {Key: headKey, Value: headValue}, {Key: eventKey, Value: eventValue}},
		}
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
			return AssignmentRecord{}, fmt.Errorf("%w: reconcile lease renewal: %v (transaction: %v)", ErrEtcdOperationAmbiguous, reconcileErr, txnErr)
		}
		if committed {
			return readback, nil
		}
		if txnErr != nil && !errors.Is(txnErr, ErrEtcdCompareFailed) {
			return AssignmentRecord{}, fmt.Errorf("%w: renew assignment lease: %v", ErrEtcdOperationAmbiguous, txnErr)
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
