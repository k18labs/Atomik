package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const (
	AgentRecoveryDecisionAdopted = "adopted"
	AgentRecoveryDecisionBlocked = "blocked"
	AgentRecoveryDecisionStopped = "stopped"

	AgentRecoveryReasonRuntimeIdentityVerified  = "runtime_identity_verified"
	AgentRecoveryReasonRuntimeIdentityAmbiguous = "runtime_identity_ambiguous"
	AgentRecoveryReasonRunningProcessNotFound   = "running_process_not_found"
	AgentRecoveryReasonAssignmentNotAdoptable   = "assignment_not_adoptable"
	AgentRecoveryReasonControlPlaneUnavailable  = "control_plane_unavailable"
)

// AgentRecoveryDecision records an authenticated node agent's decision while
// reconciling persisted assignments after a restart.
type AgentRecoveryDecision struct {
	ID           string    `json:"id"`
	NodeID       string    `json:"node_id"`
	AssignmentID string    `json:"assignment_id"`
	FencingEpoch int64     `json:"fencing_epoch"`
	Decision     string    `json:"decision"`
	ReasonCode   string    `json:"reason_code"`
	OccurredAt   time.Time `json:"occurred_at"`
}

// RecordAgentRecoveryDecision appends one recovery outcome only when the
// reporting node is currently approved and presents its enrolled certificate.
func (s *Store) RecordAgentRecoveryDecision(ctx context.Context, nodeID, certificateFingerprint, assignmentID string, epoch int64, decision, reasonCode string) (AgentRecoveryDecision, error) {
	if ctx == nil {
		return AgentRecoveryDecision{}, fmt.Errorf("%w: recovery decision context is required", ErrInvalid)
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
	id, err := newID()
	if err != nil {
		return AgentRecoveryDecision{}, err
	}
	item := AgentRecoveryDecision{
		ID: id, NodeID: nodeID, AssignmentID: assignmentID,
		FencingEpoch: epoch, Decision: decision, ReasonCode: reasonCode,
		OccurredAt: time.Now().UTC(),
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AgentRecoveryDecision{}, fmt.Errorf("begin agent recovery decision: %w", err)
	}
	defer tx.Rollback()
	var status, enrolledFingerprint string
	err = tx.QueryRowContext(ctx, `SELECT status,certificate_fingerprint FROM enrolled_nodes WHERE id=?`, nodeID).Scan(&status, &enrolledFingerprint)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (status != NodeStatusApproved || enrolledFingerprint != certificateFingerprint) {
		return AgentRecoveryDecision{}, ErrNodeUnauthorized
	}
	if err != nil {
		return AgentRecoveryDecision{}, fmt.Errorf("validate agent recovery node: %w", err)
	}
	var existing AgentRecoveryDecision
	var existingOccurredAt string
	err = tx.QueryRowContext(ctx, `SELECT id,occurred_at FROM agent_recovery_decisions WHERE node_id=? AND assignment_id=? AND fencing_epoch=? AND decision=? AND reason_code=?`, nodeID, assignmentID, epoch, decision, reasonCode).Scan(&existing.ID, &existingOccurredAt)
	if err == nil {
		existing.NodeID = nodeID
		existing.AssignmentID = assignmentID
		existing.FencingEpoch = epoch
		existing.Decision = decision
		existing.ReasonCode = reasonCode
		existing.OccurredAt, err = time.Parse(time.RFC3339Nano, existingOccurredAt)
		if err != nil {
			return AgentRecoveryDecision{}, fmt.Errorf("parse existing agent recovery decision time: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return AgentRecoveryDecision{}, fmt.Errorf("commit agent recovery retry lookup: %w", err)
		}
		return existing, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return AgentRecoveryDecision{}, fmt.Errorf("find existing agent recovery decision: %w", err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO agent_recovery_decisions(id,node_id,assignment_id,fencing_epoch,decision,reason_code,occurred_at) VALUES(?,?,?,?,?,?,?)`, item.ID, item.NodeID, item.AssignmentID, item.FencingEpoch, item.Decision, item.ReasonCode, timestamp(item.OccurredAt))
	if err != nil {
		return AgentRecoveryDecision{}, fmt.Errorf("append agent recovery decision: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return AgentRecoveryDecision{}, fmt.Errorf("commit agent recovery decision: %w", err)
	}
	return item, nil
}

func validAgentRecoveryOutcome(decision, reason string) bool {
	switch reason {
	case AgentRecoveryReasonRuntimeIdentityVerified:
		return decision == AgentRecoveryDecisionAdopted
	case AgentRecoveryReasonRuntimeIdentityAmbiguous, AgentRecoveryReasonRunningProcessNotFound:
		return decision == AgentRecoveryDecisionBlocked
	case AgentRecoveryReasonAssignmentNotAdoptable, AgentRecoveryReasonControlPlaneUnavailable:
		return decision == AgentRecoveryDecisionBlocked || decision == AgentRecoveryDecisionStopped
	default:
		return false
	}
}

// ListAgentRecoveryDecisions returns immutable recovery outcomes in newest
// first order with bounded pagination.
func (s *Store) ListAgentRecoveryDecisions(ctx context.Context, limit, offset int) ([]AgentRecoveryDecision, error) {
	if limit < 1 || limit > MaxPageLimit || offset < 0 {
		return nil, fmt.Errorf("%w: agent recovery decision page limit must be 1..%d and offset nonnegative", ErrInvalid, MaxPageLimit)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,node_id,assignment_id,fencing_epoch,decision,reason_code,occurred_at FROM agent_recovery_decisions ORDER BY sequence DESC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("query agent recovery decisions: %w", err)
	}
	defer rows.Close()
	items := make([]AgentRecoveryDecision, 0, limit)
	for rows.Next() {
		var item AgentRecoveryDecision
		var occurredAt string
		if err := rows.Scan(&item.ID, &item.NodeID, &item.AssignmentID, &item.FencingEpoch, &item.Decision, &item.ReasonCode, &occurredAt); err != nil {
			return nil, fmt.Errorf("read agent recovery decision: %w", err)
		}
		item.OccurredAt, err = time.Parse(time.RFC3339Nano, occurredAt)
		if err != nil {
			return nil, fmt.Errorf("parse agent recovery decision time: %w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate agent recovery decisions: %w", err)
	}
	return items, nil
}
