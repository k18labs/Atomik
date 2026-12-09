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

const maxEtcdRecoveryCASAttempts = 16

type etcdRecoveryDecisionCounter struct {
	Sequence int64 `json:"sequence"`
}

type etcdRecoveryDecisionRecord struct {
	Sequence int64                 `json:"sequence"`
	Decision AgentRecoveryDecision `json:"decision"`
}

type etcdRecoveryDecisionIndex struct {
	Sequence int64  `json:"sequence"`
	ID       string `json:"id"`
}

// AgentRecoveryDecisionBackend is the authenticated agent recovery-audit
// surface. It is a partial Etcd slice and does not enable HA mode.
type AgentRecoveryDecisionBackend interface {
	RecordAgentRecoveryDecision(context.Context, string, string, string, int64, string, string) (AgentRecoveryDecision, error)
	ListAgentRecoveryDecisions(context.Context, int, int) ([]AgentRecoveryDecision, error)
}

type etcdRecoveryDecisionStore interface {
	Get(context.Context, string) ([]byte, int64, bool, error)
	GetMany(context.Context, ...string) (map[string]EtcdKV, int64, error)
	Transact(context.Context, EtcdTransaction) (bool, error)
	operationLimit() int
}

// RecordAgentRecoveryDecision writes one idempotent decision only while the
// reporting node's enrolled certificate is approved. The node mod-revision is
// compared in the append transaction, so revocation and the recovery record
// have a well-defined order.
func (b *EtcdAtomBackend) RecordAgentRecoveryDecision(ctx context.Context, nodeID, certificateFingerprint, assignmentID string, epoch int64, decision, reasonCode string) (AgentRecoveryDecision, error) {
	if b == nil || b.store == nil || ctx == nil {
		return AgentRecoveryDecision{}, fmt.Errorf("%w: etcd recovery backend and context are required", ErrInvalid)
	}
	return recordEtcdAgentRecoveryDecision(ctx, b.store, nodeID, certificateFingerprint, assignmentID, epoch, decision, reasonCode)
}

func recordEtcdAgentRecoveryDecision(ctx context.Context, store etcdRecoveryDecisionStore, nodeID, certificateFingerprint, assignmentID string, epoch int64, decision, reasonCode string) (AgentRecoveryDecision, error) {
	if ctx == nil || store == nil {
		return AgentRecoveryDecision{}, fmt.Errorf("%w: etcd recovery store and context are required", ErrInvalid)
	}
	if err := validateNodeID(nodeID); err != nil {
		return AgentRecoveryDecision{}, err
	}
	if err := validateFingerprint(certificateFingerprint); err != nil {
		return AgentRecoveryDecision{}, err
	}
	if len(assignmentID) == 0 || len(assignmentID) > 128 || epoch <= 0 {
		return AgentRecoveryDecision{}, fmt.Errorf("%w: invalid assignment identity or fencing epoch", ErrInvalid)
	}
	if !validAgentRecoveryOutcome(decision, reasonCode) {
		return AgentRecoveryDecision{}, fmt.Errorf("%w: invalid agent recovery decision and reason code", ErrInvalid)
	}
	const minimumClientOps = 7
	if store.operationLimit() < minimumClientOps {
		return AgentRecoveryDecision{}, fmt.Errorf("%w: recovery decision append needs %d application operations plus the migration guard; available application-operation limit is %d", ErrEtcdTxnTooLarge, minimumClientOps, store.operationLimit())
	}
	id, err := newID()
	if err != nil {
		return AgentRecoveryDecision{}, err
	}
	requested := AgentRecoveryDecision{
		ID: id, NodeID: nodeID, AssignmentID: assignmentID,
		FencingEpoch: epoch, Decision: decision, ReasonCode: reasonCode,
		OccurredAt: time.Now().UTC(),
	}
	nodeKey, err := etcdKey("nodes", nodeID)
	if err != nil {
		return AgentRecoveryDecision{}, err
	}
	idempotencyKey, err := etcdRecoveryDecisionIdempotencyKey(nodeID, assignmentID, epoch, decision, reasonCode)
	if err != nil {
		return AgentRecoveryDecision{}, err
	}
	counterKey, err := etcdKey("agent-recovery-decision-counters", "global")
	if err != nil {
		return AgentRecoveryDecision{}, err
	}

	for attempt := 0; attempt < maxEtcdRecoveryCASAttempts; attempt++ {
		state, _, err := store.GetMany(ctx, nodeKey, idempotencyKey, counterKey)
		if err != nil {
			return AgentRecoveryDecision{}, fmt.Errorf("read approved node and recovery sequence: %w", err)
		}
		nodeKV, nodeExists := state[nodeKey]
		if !nodeExists {
			return AgentRecoveryDecision{}, ErrNodeUnauthorized
		}
		if err := validateEtcdRecoveryAuthorization(nodeKV, nodeID, certificateFingerprint); err != nil {
			return AgentRecoveryDecision{}, err
		}

		if _, exists := state[idempotencyKey]; exists {
			existing, found, reconcileErr := reconcileEtcdAgentRecoveryDecision(ctx, store, state, idempotencyKey, counterKey, requested)
			if reconcileErr != nil {
				return AgentRecoveryDecision{}, reconcileErr
			}
			if !found {
				return AgentRecoveryDecision{}, fmt.Errorf("%w: recovery idempotency index is inconsistent", errInvalidEtcdEncoding)
			}
			return existing, nil
		}

		var counter etcdRecoveryDecisionCounter
		counterKV, counterExists := state[counterKey]
		if counterExists {
			if err := decodeEtcdValue(counterKV.Value, "agent_recovery_decision_counter", &counter); err != nil {
				return AgentRecoveryDecision{}, err
			}
			if counter.Sequence < 0 {
				return AgentRecoveryDecision{}, fmt.Errorf("%w: recovery decision sequence is negative", errInvalidEtcdEncoding)
			}
		}
		if counter.Sequence == math.MaxInt64 {
			return AgentRecoveryDecision{}, fmt.Errorf("%w: recovery decision sequence is exhausted", ErrInvalid)
		}
		next := counter.Sequence + 1
		sequenceKey, err := etcdRecoveryDecisionSequenceKey(next)
		if err != nil {
			return AgentRecoveryDecision{}, err
		}
		counterValue, err := encodeEtcdValue("agent_recovery_decision_counter", etcdRecoveryDecisionCounter{Sequence: next})
		if err != nil {
			return AgentRecoveryDecision{}, err
		}
		recordValue, err := encodeEtcdValue("agent_recovery_decision", etcdRecoveryDecisionRecord{Sequence: next, Decision: requested})
		if err != nil {
			return AgentRecoveryDecision{}, err
		}
		indexValue, err := encodeEtcdValue("agent_recovery_decision_idempotency", etcdRecoveryDecisionIndex{Sequence: next, ID: requested.ID})
		if err != nil {
			return AgentRecoveryDecision{}, err
		}

		comparisons := make([]clientv3.Cmp, 0, 4)
		comparisons = append(comparisons, clientv3.Compare(clientv3.ModRevision(nodeKey), "=", nodeKV.ModRevision))
		if counterExists {
			comparisons = append(comparisons, clientv3.Compare(clientv3.ModRevision(counterKey), "=", counterKV.ModRevision))
		} else {
			comparisons = append(comparisons, clientv3.Compare(clientv3.Version(counterKey), "=", 0))
		}
		comparisons = append(comparisons,
			clientv3.Compare(clientv3.Version(idempotencyKey), "=", 0),
			clientv3.Compare(clientv3.Version(sequenceKey), "=", 0),
		)
		mutations := []EtcdMutation{
			{Key: counterKey, Value: counterValue},
			{Key: sequenceKey, Value: recordValue},
			{Key: idempotencyKey, Value: indexValue},
		}
		succeeded, txnErr := store.Transact(ctx, EtcdTransaction{If: comparisons, Then: mutations})
		if txnErr == nil && succeeded {
			return requested, nil
		}
		if errors.Is(txnErr, ErrEtcdTxnTooLarge) || errors.Is(txnErr, ErrInvalid) {
			return AgentRecoveryDecision{}, txnErr
		}

		state, _, readErr := store.GetMany(ctx, nodeKey, idempotencyKey, counterKey)
		if readErr != nil {
			if txnErr == nil {
				txnErr = ErrEtcdCompareFailed
			}
			return AgentRecoveryDecision{}, fmt.Errorf("%w: append recovery decision: %v; reconcile result: %v", ErrEtcdOperationAmbiguous, txnErr, readErr)
		}
		if _, exists := state[idempotencyKey]; exists {
			// A competing same-tuple append may have committed while this request
			// was comparing, followed by a node revocation. Never return the
			// idempotent result based only on that index: recheck current auth.
			freshNode, nodeExists := state[nodeKey]
			if !nodeExists {
				return AgentRecoveryDecision{}, ErrNodeUnauthorized
			}
			if err := validateEtcdRecoveryAuthorization(freshNode, nodeID, certificateFingerprint); err != nil {
				return AgentRecoveryDecision{}, err
			}
			existing, found, reconcileErr := reconcileEtcdAgentRecoveryDecision(ctx, store, state, idempotencyKey, counterKey, requested)
			if reconcileErr != nil {
				return AgentRecoveryDecision{}, fmt.Errorf("%w: %v", ErrEtcdOperationAmbiguous, reconcileErr)
			}
			if found {
				return existing, nil
			}
			return AgentRecoveryDecision{}, fmt.Errorf("%w: recovery idempotency index is inconsistent", errInvalidEtcdEncoding)
		}
		if ctx.Err() != nil {
			return AgentRecoveryDecision{}, fmt.Errorf("%w: %v", ErrEtcdOperationAmbiguous, ctx.Err())
		}
	}
	return AgentRecoveryDecision{}, ErrEtcdOperationAmbiguous
}

func validateEtcdRecoveryAuthorization(nodeKV EtcdKV, nodeID, certificateFingerprint string) error {
	var node NodeRecord
	if err := decodeEtcdValue(nodeKV.Value, "node", &node); err != nil {
		return err
	}
	if err := validateStoredEtcdNode(node, nodeID); err != nil {
		return err
	}
	if node.Status != NodeStatusApproved || node.CertificateFingerprint != certificateFingerprint {
		return ErrNodeUnauthorized
	}
	return nil
}

func reconcileEtcdAgentRecoveryDecision(ctx context.Context, store etcdRecoveryDecisionStore, snapshot map[string]EtcdKV, idempotencyKey, counterKey string, requested AgentRecoveryDecision) (AgentRecoveryDecision, bool, error) {
	indexKV, exists := snapshot[idempotencyKey]
	if !exists {
		return AgentRecoveryDecision{}, false, nil
	}
	var index etcdRecoveryDecisionIndex
	if err := decodeEtcdValue(indexKV.Value, "agent_recovery_decision_idempotency", &index); err != nil {
		return AgentRecoveryDecision{}, false, err
	}
	if index.Sequence <= 0 || index.ID == "" {
		return AgentRecoveryDecision{}, false, fmt.Errorf("%w: invalid recovery idempotency index", errInvalidEtcdEncoding)
	}
	counterKV, exists := snapshot[counterKey]
	if !exists {
		return AgentRecoveryDecision{}, false, fmt.Errorf("%w: recovery idempotency index exists without its counter", errInvalidEtcdEncoding)
	}
	var counter etcdRecoveryDecisionCounter
	if err := decodeEtcdValue(counterKV.Value, "agent_recovery_decision_counter", &counter); err != nil {
		return AgentRecoveryDecision{}, false, err
	}
	if counter.Sequence < index.Sequence {
		return AgentRecoveryDecision{}, false, fmt.Errorf("%w: recovery sequence counter trails its index", errInvalidEtcdEncoding)
	}
	sequenceKey, err := etcdRecoveryDecisionSequenceKey(index.Sequence)
	if err != nil {
		return AgentRecoveryDecision{}, false, err
	}
	data, _, exists, err := store.Get(ctx, sequenceKey)
	if err != nil {
		return AgentRecoveryDecision{}, false, err
	}
	if !exists {
		return AgentRecoveryDecision{}, false, fmt.Errorf("%w: indexed recovery decision is missing", errInvalidEtcdEncoding)
	}
	var record etcdRecoveryDecisionRecord
	if err := decodeEtcdValue(data, "agent_recovery_decision", &record); err != nil {
		return AgentRecoveryDecision{}, false, err
	}
	if record.Sequence != index.Sequence || record.Decision.ID != index.ID || !validStoredEtcdRecoveryDecision(record.Decision) {
		return AgentRecoveryDecision{}, false, fmt.Errorf("%w: recovery idempotency index does not match its record", errInvalidEtcdEncoding)
	}
	if !sameEtcdRecoveryDecisionTuple(record.Decision, requested) {
		return AgentRecoveryDecision{}, false, fmt.Errorf("%w: recovery idempotency key maps to another decision", errInvalidEtcdEncoding)
	}
	return record.Decision, true, nil
}

// ListAgentRecoveryDecisions returns immutable decisions newest-first with
// bounded offset paging. The initial counter read fixes the upper sequence;
// concurrent appends cannot change the immutable records selected by it.
func (b *EtcdAtomBackend) ListAgentRecoveryDecisions(ctx context.Context, limit, offset int) ([]AgentRecoveryDecision, error) {
	if b == nil || b.store == nil || ctx == nil {
		return nil, fmt.Errorf("%w: etcd recovery backend and context are required", ErrInvalid)
	}
	return listEtcdAgentRecoveryDecisions(ctx, b.store, limit, offset)
}

func listEtcdAgentRecoveryDecisions(ctx context.Context, store etcdRecoveryDecisionStore, limit, offset int) ([]AgentRecoveryDecision, error) {
	if ctx == nil || store == nil {
		return nil, fmt.Errorf("%w: etcd recovery store and context are required", ErrInvalid)
	}
	if limit < 1 || limit > MaxPageLimit || offset < 0 {
		return nil, fmt.Errorf("%w: agent recovery decision page limit must be 1..%d and offset nonnegative", ErrInvalid, MaxPageLimit)
	}
	counterKey, err := etcdKey("agent-recovery-decision-counters", "global")
	if err != nil {
		return nil, err
	}
	data, _, exists, err := store.Get(ctx, counterKey)
	if err != nil {
		return nil, fmt.Errorf("read agent recovery decision sequence: %w", err)
	}
	if !exists {
		return []AgentRecoveryDecision{}, nil
	}
	var counter etcdRecoveryDecisionCounter
	if err := decodeEtcdValue(data, "agent_recovery_decision_counter", &counter); err != nil {
		return nil, err
	}
	if counter.Sequence < 0 {
		return nil, fmt.Errorf("%w: recovery decision sequence is negative", errInvalidEtcdEncoding)
	}
	if int64(offset) >= counter.Sequence {
		return []AgentRecoveryDecision{}, nil
	}
	start := counter.Sequence - int64(offset)
	end := max(int64(1), start-int64(limit)+1)
	count := int(start - end + 1)
	decisions := make([]AgentRecoveryDecision, 0, count)
	readLimit := min(maxEtcdPageEntries, store.operationLimit())
	if readLimit < 1 {
		return nil, fmt.Errorf("%w: etcd recovery reads require a positive operation limit", ErrInvalid)
	}
	keys := make([]string, 0, readLimit)
	sequences := make([]int64, 0, readLimit)
	var responseBytes int64
	for sequence := start; sequence >= end; sequence-- {
		key, err := etcdRecoveryDecisionSequenceKey(sequence)
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
		sequences = append(sequences, sequence)
		if len(keys) == readLimit || sequence == end {
			values, _, err := store.GetMany(ctx, keys...)
			if err != nil {
				return nil, fmt.Errorf("read agent recovery decision page: %w", err)
			}
			for index, key := range keys {
				kv, found := values[key]
				if !found {
					return nil, fmt.Errorf("%w: missing agent recovery decision sequence %d", errInvalidEtcdEncoding, sequences[index])
				}
				responseBytes += int64(len(kv.Value))
				if responseBytes > maxEtcdPageResponseBytes {
					return nil, fmt.Errorf("%w: recovery decision page exceeds %d bytes", ErrEtcdTxnTooLarge, maxEtcdPageResponseBytes)
				}
				var record etcdRecoveryDecisionRecord
				if err := decodeEtcdValue(kv.Value, "agent_recovery_decision", &record); err != nil {
					return nil, err
				}
				if record.Sequence != sequences[index] || !validStoredEtcdRecoveryDecision(record.Decision) {
					return nil, fmt.Errorf("%w: recovery decision record does not match sequence key", errInvalidEtcdEncoding)
				}
				decisions = append(decisions, record.Decision)
			}
			keys = keys[:0]
			sequences = sequences[:0]
		}
	}
	return decisions, nil
}

func etcdRecoveryDecisionIdempotencyKey(nodeID, assignmentID string, epoch int64, decision, reason string) (string, error) {
	if epoch <= 0 {
		return "", fmt.Errorf("%w: recovery decision epoch must be positive", ErrInvalid)
	}
	return etcdKey("agent-recovery-decision-idempotency", nodeID, assignmentID, strconv.FormatInt(epoch, 10), decision, reason)
}

func etcdRecoveryDecisionSequenceKey(sequence int64) (string, error) {
	if sequence <= 0 {
		return "", fmt.Errorf("%w: recovery decision sequence must be positive", ErrInvalid)
	}
	return etcdKey("agent-recovery-decisions", strconv.FormatInt(sequence, 10))
}

func validStoredEtcdRecoveryDecision(decision AgentRecoveryDecision) bool {
	return decision.ID != "" && len(decision.ID) <= maxAuditAtomID && validateNodeID(decision.NodeID) == nil && len(decision.AssignmentID) > 0 && len(decision.AssignmentID) <= 128 && decision.FencingEpoch > 0 && validAgentRecoveryOutcome(decision.Decision, decision.ReasonCode) && !decision.OccurredAt.IsZero()
}

func sameEtcdRecoveryDecisionTuple(left, right AgentRecoveryDecision) bool {
	return left.NodeID == right.NodeID && left.AssignmentID == right.AssignmentID && left.FencingEpoch == right.FencingEpoch && left.Decision == right.Decision && left.ReasonCode == right.ReasonCode
}

var (
	_ AgentRecoveryDecisionBackend = (*Store)(nil)
	_ AgentRecoveryDecisionBackend = (*EtcdAtomBackend)(nil)
)
