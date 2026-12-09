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

const maxPolicyDecisionCASAttempts = 16

type etcdPolicyDecisionCounter struct {
	Sequence int64 `json:"sequence"`
}

type etcdPolicyDecisionRecord struct {
	Sequence int64          `json:"sequence"`
	Decision PolicyDecision `json:"decision"`
}

type etcdPolicyDecisionIndex struct {
	Sequence int64 `json:"sequence"`
}

// PolicyDecisionBackend is the bounded append-only policy audit surface. It is
// smaller than ManagementBackend and does not enable or imply HA mode.
type PolicyDecisionBackend interface {
	AppendPolicyDecision(context.Context, string, string, string, string) (PolicyDecision, error)
	ListPolicyDecisions(context.Context, int, int) ([]PolicyDecision, error)
}

type etcdPolicyDecisionStore interface {
	Get(context.Context, string) ([]byte, int64, bool, error)
	GetMany(context.Context, ...string) (map[string]EtcdKV, int64, error)
	Transact(context.Context, EtcdTransaction) (bool, error)
	operationLimit() int
}

func (s *EtcdStore) operationLimit() int {
	// Return the caller-visible operation budget after reserving one compare
	// slot for the migration readiness fence added by EtcdStore.Transact.
	if s == nil || s.maxTxnOps <= 1 {
		return 0
	}
	return s.maxTxnOps - 1
}

// AppendPolicyDecision records a redacted policy result as an append-only
// sequence entry. A deterministic ID index lets the method recognize a
// transaction that committed even when its response was lost.
func (b *EtcdAtomBackend) AppendPolicyDecision(ctx context.Context, actorID, outcome, code, subjectID string) (PolicyDecision, error) {
	if b == nil || b.store == nil || ctx == nil {
		return PolicyDecision{}, fmt.Errorf("%w: etcd policy backend and context are required", ErrInvalid)
	}
	if err := validatePolicyDecision(actorID, outcome, code, subjectID); err != nil {
		return PolicyDecision{}, err
	}
	id, err := newID()
	if err != nil {
		return PolicyDecision{}, fmt.Errorf("generate policy decision ID: %w", err)
	}
	decision := PolicyDecision{
		ID: id, OccurredAt: time.Now().UTC(), ActorID: actorID,
		Outcome: outcome, Code: code, SubjectID: subjectID,
	}
	return appendEtcdPolicyDecision(ctx, b.store, decision)
}

func appendEtcdPolicyDecision(ctx context.Context, store etcdPolicyDecisionStore, decision PolicyDecision) (PolicyDecision, error) {
	if ctx == nil || store == nil {
		return PolicyDecision{}, fmt.Errorf("%w: etcd policy store and context are required", ErrInvalid)
	}
	if err := validatePolicyDecision(decision.ActorID, decision.Outcome, decision.Code, decision.SubjectID); err != nil {
		return PolicyDecision{}, err
	}
	if decision.ID == "" || len(decision.ID) > maxAuditAtomID || decision.OccurredAt.IsZero() {
		return PolicyDecision{}, fmt.Errorf("%w: policy decision identity and time are required", ErrInvalid)
	}
	counterKey, err := etcdKey("policy-decision-counters", "global")
	if err != nil {
		return PolicyDecision{}, err
	}
	idKey, err := etcdKey("policy-decision-ids", decision.ID)
	if err != nil {
		return PolicyDecision{}, err
	}
	const minimumClientOps = 6
	if store.operationLimit() < minimumClientOps {
		return PolicyDecision{}, fmt.Errorf("%w: policy append needs %d application operations plus the migration guard; available application-operation limit is %d", ErrEtcdTxnTooLarge, minimumClientOps, store.operationLimit())
	}

	for attempt := 0; attempt < maxPolicyDecisionCASAttempts; attempt++ {
		state, _, err := store.GetMany(ctx, counterKey, idKey)
		if err != nil {
			return PolicyDecision{}, fmt.Errorf("read policy decision sequence: %w", err)
		}
		if _, idExists := state[idKey]; idExists {
			confirmed, found, reconcileErr := reconcileEtcdPolicyDecision(ctx, store, state, counterKey, idKey, decision)
			if reconcileErr != nil {
				return PolicyDecision{}, reconcileErr
			}
			if found {
				return confirmed, nil
			}
			return PolicyDecision{}, fmt.Errorf("%w: policy decision ID index is inconsistent", errInvalidEtcdEncoding)
		}

		var counter etcdPolicyDecisionCounter
		counterKV, counterExists := state[counterKey]
		if counterExists {
			if err := decodeEtcdValue(counterKV.Value, "policy_decision_counter", &counter); err != nil {
				return PolicyDecision{}, err
			}
			if counter.Sequence < 0 {
				return PolicyDecision{}, fmt.Errorf("%w: policy decision sequence is negative", errInvalidEtcdEncoding)
			}
		}
		if counter.Sequence == math.MaxInt64 {
			return PolicyDecision{}, fmt.Errorf("%w: policy decision sequence is exhausted", ErrInvalid)
		}
		next := counter.Sequence + 1
		sequenceKey, err := etcdPolicyDecisionSequenceKey(next)
		if err != nil {
			return PolicyDecision{}, err
		}
		counterValue, err := encodeEtcdValue("policy_decision_counter", etcdPolicyDecisionCounter{Sequence: next})
		if err != nil {
			return PolicyDecision{}, err
		}
		recordValue, err := encodeEtcdValue("policy_decision", etcdPolicyDecisionRecord{Sequence: next, Decision: decision})
		if err != nil {
			return PolicyDecision{}, err
		}
		indexValue, err := encodeEtcdValue("policy_decision_id_index", etcdPolicyDecisionIndex{Sequence: next})
		if err != nil {
			return PolicyDecision{}, err
		}
		comparisons := make([]clientv3.Cmp, 0, 3)
		if counterExists {
			comparisons = append(comparisons, clientv3.Compare(clientv3.ModRevision(counterKey), "=", counterKV.ModRevision))
		} else {
			comparisons = append(comparisons, clientv3.Compare(clientv3.Version(counterKey), "=", 0))
		}
		comparisons = append(comparisons,
			clientv3.Compare(clientv3.Version(sequenceKey), "=", 0),
			clientv3.Compare(clientv3.Version(idKey), "=", 0),
		)
		mutations := []EtcdMutation{
			{Key: counterKey, Value: counterValue},
			{Key: sequenceKey, Value: recordValue},
			{Key: idKey, Value: indexValue},
		}
		succeeded, txnErr := store.Transact(ctx, EtcdTransaction{If: comparisons, Then: mutations})
		if txnErr == nil && succeeded {
			return decision, nil
		}
		if errors.Is(txnErr, ErrEtcdTxnTooLarge) || errors.Is(txnErr, ErrInvalid) {
			return PolicyDecision{}, txnErr
		}

		state, _, readErr := store.GetMany(ctx, counterKey, idKey)
		if readErr != nil {
			if txnErr == nil {
				txnErr = ErrEtcdCompareFailed
			}
			return PolicyDecision{}, fmt.Errorf("%w: append policy decision: %v; reconcile result: %v", ErrEtcdOperationAmbiguous, txnErr, readErr)
		}
		if _, exists := state[idKey]; exists {
			confirmed, found, reconcileErr := reconcileEtcdPolicyDecision(ctx, store, state, counterKey, idKey, decision)
			if reconcileErr != nil {
				return PolicyDecision{}, fmt.Errorf("%w: %v", ErrEtcdOperationAmbiguous, reconcileErr)
			}
			if found {
				return confirmed, nil
			}
			return PolicyDecision{}, fmt.Errorf("%w: policy decision ID index is inconsistent", errInvalidEtcdEncoding)
		}
		if ctx.Err() != nil {
			return PolicyDecision{}, fmt.Errorf("%w: %v", ErrEtcdOperationAmbiguous, ctx.Err())
		}
	}
	return PolicyDecision{}, ErrEtcdOperationAmbiguous
}

func reconcileEtcdPolicyDecision(ctx context.Context, store etcdPolicyDecisionStore, state map[string]EtcdKV, counterKey, idKey string, expected PolicyDecision) (PolicyDecision, bool, error) {
	indexKV, exists := state[idKey]
	if !exists {
		return PolicyDecision{}, false, nil
	}
	var index etcdPolicyDecisionIndex
	if err := decodeEtcdValue(indexKV.Value, "policy_decision_id_index", &index); err != nil {
		return PolicyDecision{}, false, err
	}
	if index.Sequence <= 0 {
		return PolicyDecision{}, false, fmt.Errorf("%w: invalid policy decision ID index sequence", errInvalidEtcdEncoding)
	}
	if counterKV, counterExists := state[counterKey]; !counterExists {
		return PolicyDecision{}, false, fmt.Errorf("%w: policy decision index exists without its counter", errInvalidEtcdEncoding)
	} else {
		var counter etcdPolicyDecisionCounter
		if err := decodeEtcdValue(counterKV.Value, "policy_decision_counter", &counter); err != nil {
			return PolicyDecision{}, false, err
		}
		if counter.Sequence < index.Sequence {
			return PolicyDecision{}, false, fmt.Errorf("%w: policy decision counter trails its index", errInvalidEtcdEncoding)
		}
	}
	sequenceKey, err := etcdPolicyDecisionSequenceKey(index.Sequence)
	if err != nil {
		return PolicyDecision{}, false, err
	}
	data, _, exists, err := store.Get(ctx, sequenceKey)
	if err != nil {
		return PolicyDecision{}, false, err
	}
	if !exists {
		return PolicyDecision{}, false, fmt.Errorf("%w: indexed policy decision record is missing", errInvalidEtcdEncoding)
	}
	var record etcdPolicyDecisionRecord
	if err := decodeEtcdValue(data, "policy_decision", &record); err != nil {
		return PolicyDecision{}, false, err
	}
	if record.Sequence != index.Sequence || record.Decision.ID != expected.ID || !validStoredPolicyDecision(record.Decision) {
		return PolicyDecision{}, false, fmt.Errorf("%w: policy decision ID index does not match record", errInvalidEtcdEncoding)
	}
	if !samePolicyDecision(record.Decision, expected) {
		return PolicyDecision{}, false, ErrConflict
	}
	return record.Decision, true, nil
}

// ListPolicyDecisions returns newest policy records first. Sequence keys are
// immutable, so the initial linearizable counter read fixes the page boundary
// while later appends cannot change the contents selected by this call.
func (b *EtcdAtomBackend) ListPolicyDecisions(ctx context.Context, limit, offset int) ([]PolicyDecision, error) {
	if b == nil || b.store == nil || ctx == nil {
		return nil, fmt.Errorf("%w: etcd policy backend and context are required", ErrInvalid)
	}
	return listEtcdPolicyDecisions(ctx, b.store, limit, offset)
}

func listEtcdPolicyDecisions(ctx context.Context, store etcdPolicyDecisionStore, limit, offset int) ([]PolicyDecision, error) {
	if ctx == nil || store == nil {
		return nil, fmt.Errorf("%w: etcd policy store and context are required", ErrInvalid)
	}
	if limit < 1 || limit > MaxPageLimit || offset < 0 {
		return nil, fmt.Errorf("%w: policy decision page limit must be 1..%d and offset nonnegative", ErrInvalid, MaxPageLimit)
	}
	counterKey, err := etcdKey("policy-decision-counters", "global")
	if err != nil {
		return nil, err
	}
	data, _, exists, err := store.Get(ctx, counterKey)
	if err != nil {
		return nil, fmt.Errorf("read policy decision sequence: %w", err)
	}
	if !exists {
		return []PolicyDecision{}, nil
	}
	var counter etcdPolicyDecisionCounter
	if err := decodeEtcdValue(data, "policy_decision_counter", &counter); err != nil {
		return nil, err
	}
	if counter.Sequence < 0 {
		return nil, fmt.Errorf("%w: policy decision sequence is negative", errInvalidEtcdEncoding)
	}
	if int64(offset) >= counter.Sequence {
		return []PolicyDecision{}, nil
	}
	start := counter.Sequence - int64(offset)
	end := max(int64(1), start-int64(limit)+1)
	count := int(start - end + 1)
	decisions := make([]PolicyDecision, 0, count)
	readLimit := min(maxEtcdPageEntries, store.operationLimit())
	if readLimit < 1 {
		return nil, fmt.Errorf("%w: etcd policy reads require a positive operation limit", ErrInvalid)
	}
	keys := make([]string, 0, readLimit)
	sequences := make([]int64, 0, readLimit)
	var responseBytes int64
	for sequence := start; sequence >= end; sequence-- {
		key, err := etcdPolicyDecisionSequenceKey(sequence)
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
		sequences = append(sequences, sequence)
		if len(keys) == readLimit || sequence == end {
			values, _, err := store.GetMany(ctx, keys...)
			if err != nil {
				return nil, fmt.Errorf("read policy decision page: %w", err)
			}
			for index, key := range keys {
				kv, found := values[key]
				if !found {
					return nil, fmt.Errorf("%w: missing policy decision sequence %d", errInvalidEtcdEncoding, sequences[index])
				}
				responseBytes += int64(len(kv.Value))
				if responseBytes > maxEtcdPageResponseBytes {
					return nil, fmt.Errorf("%w: policy decision page exceeds %d bytes", ErrEtcdTxnTooLarge, maxEtcdPageResponseBytes)
				}
				var record etcdPolicyDecisionRecord
				if err := decodeEtcdValue(kv.Value, "policy_decision", &record); err != nil {
					return nil, err
				}
				if record.Sequence != sequences[index] || !validStoredPolicyDecision(record.Decision) {
					return nil, fmt.Errorf("%w: policy decision record does not match sequence key", errInvalidEtcdEncoding)
				}
				decisions = append(decisions, record.Decision)
			}
			keys = keys[:0]
			sequences = sequences[:0]
		}
	}
	return decisions, nil
}

func etcdPolicyDecisionSequenceKey(sequence int64) (string, error) {
	if sequence <= 0 {
		return "", fmt.Errorf("%w: policy decision sequence must be positive", ErrInvalid)
	}
	return etcdKey("policy-decisions", strconv.FormatInt(sequence, 10))
}

func validStoredPolicyDecision(decision PolicyDecision) bool {
	return decision.ID != "" && len(decision.ID) <= maxAuditAtomID && !decision.OccurredAt.IsZero() && validatePolicyDecision(decision.ActorID, decision.Outcome, decision.Code, decision.SubjectID) == nil
}

func samePolicyDecision(left, right PolicyDecision) bool {
	return left.ID == right.ID && left.ActorID == right.ActorID && left.Outcome == right.Outcome && left.Code == right.Code && left.SubjectID == right.SubjectID && left.OccurredAt.Equal(right.OccurredAt)
}

var (
	_ PolicyDecisionBackend = (*Store)(nil)
	_ PolicyDecisionBackend = (*EtcdAtomBackend)(nil)
)
