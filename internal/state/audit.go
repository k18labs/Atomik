package state

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

const (
	AuditActionDeploy   = "deploy"
	AuditActionStop     = "stop"
	AuditActionScale    = "scale"
	AuditActionRollback = "rollback"
	maxAuditActorID     = 128
	maxAuditAtomID      = 128
	PolicyAccepted      = "accepted"
	PolicyRejected      = "rejected"
	maxPolicyCode       = 64
)

// PolicyDecision is a redacted append-only admission or scheduler decision.
// Code must be a stable reason code; manifests, request bodies, and secret
// values are never stored here.
type PolicyDecision struct {
	ID         string    `json:"id"`
	OccurredAt time.Time `json:"occurred_at"`
	ActorID    string    `json:"actor_id"`
	Outcome    string    `json:"outcome"`
	Code       string    `json:"code"`
	SubjectID  string    `json:"subject_id,omitempty"`
}

// AppendPolicyDecision records an authenticated admission or rejected scheduler
// result without storing submitted configuration or arbitrary error text.
func (s *Store) AppendPolicyDecision(ctx context.Context, actorID, outcome, code, subjectID string) (PolicyDecision, error) {
	if err := validatePolicyDecision(actorID, outcome, code, subjectID); err != nil {
		return PolicyDecision{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return PolicyDecision{}, fmt.Errorf("begin policy decision transaction: %w", err)
	}
	defer tx.Rollback()
	decision, err := insertPolicyDecision(ctx, tx, actorID, outcome, code, subjectID)
	if err != nil {
		return PolicyDecision{}, err
	}
	if err := tx.Commit(); err != nil {
		return PolicyDecision{}, fmt.Errorf("commit policy decision: %w", err)
	}
	return decision, nil
}

func validatePolicyDecision(actorID, outcome, code, subjectID string) error {
	if err := validateAuditActor(actorID); err != nil {
		return err
	}
	if (outcome != PolicyAccepted && outcome != PolicyRejected) || !validPolicyCode(code) || len(subjectID) > maxAuditAtomID {
		return fmt.Errorf("%w: invalid policy decision fields", ErrInvalid)
	}
	return nil
}

func insertPolicyDecision(ctx context.Context, tx *sql.Tx, actorID, outcome, code, subjectID string) (PolicyDecision, error) {
	if err := validatePolicyDecision(actorID, outcome, code, subjectID); err != nil {
		return PolicyDecision{}, err
	}
	id, err := newID()
	if err != nil {
		return PolicyDecision{}, fmt.Errorf("generate policy decision ID: %w", err)
	}
	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx, `INSERT INTO policy_decisions(id,occurred_at,actor_id,outcome,code,subject_id) VALUES(?,?,?,?,?,?)`, id, timestamp(now), actorID, outcome, code, subjectID); err != nil {
		return PolicyDecision{}, fmt.Errorf("append policy decision: %w", err)
	}
	return PolicyDecision{ID: id, OccurredAt: now, ActorID: actorID, Outcome: outcome, Code: code, SubjectID: subjectID}, nil
}

func validPolicyCode(code string) bool {
	if len(code) == 0 || len(code) > maxPolicyCode {
		return false
	}
	for _, r := range code {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' {
			return false
		}
	}
	return true
}

// ListPolicyDecisions returns newest admission decisions with bounded paging.
func (s *Store) ListPolicyDecisions(ctx context.Context, limit, offset int) ([]PolicyDecision, error) {
	if limit < 1 || limit > MaxPageLimit || offset < 0 {
		return nil, fmt.Errorf("%w: policy decision page limit must be 1..%d and offset nonnegative", ErrInvalid, MaxPageLimit)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,occurred_at,actor_id,outcome,code,subject_id FROM policy_decisions ORDER BY sequence DESC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("query policy decisions: %w", err)
	}
	defer rows.Close()
	decisions := make([]PolicyDecision, 0, limit)
	for rows.Next() {
		var item PolicyDecision
		var occurredAt string
		if err := rows.Scan(&item.ID, &occurredAt, &item.ActorID, &item.Outcome, &item.Code, &item.SubjectID); err != nil {
			return nil, fmt.Errorf("read policy decision: %w", err)
		}
		parsed, err := time.Parse(time.RFC3339Nano, occurredAt)
		if err != nil {
			return nil, fmt.Errorf("parse policy decision time: %w", err)
		}
		item.OccurredAt = parsed
		decisions = append(decisions, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate policy decisions: %w", err)
	}
	return decisions, nil
}

// AuditEvent is a bounded record of a successful management mutation.
// Payloads and secret values are intentionally excluded.
type AuditEvent struct {
	ID              string    `json:"id"`
	OccurredAt      time.Time `json:"occurred_at"`
	ActorID         string    `json:"actor_id"`
	Action          string    `json:"action"`
	AtomID          string    `json:"atom_id"`
	Generation      int64     `json:"generation"`
	ResourceVersion int64     `json:"resource_version"`
	Revision        int64     `json:"revision"`
	RollbackTarget  int64     `json:"rollback_target,omitempty"`
}

func validateAuditActor(actorID string) error {
	if strings.TrimSpace(actorID) == "" || len(actorID) > maxAuditActorID {
		return fmt.Errorf("%w: audit actor ID must contain 1..%d bytes", ErrInvalid, maxAuditActorID)
	}
	return nil
}

func validAuditAction(action string) bool {
	switch action {
	case AuditActionDeploy, AuditActionStop, AuditActionScale, AuditActionRollback:
		return true
	default:
		return false
	}
}

func insertAuditEvent(ctx context.Context, tx *sql.Tx, actorID, action, atomID string, generation, resourceVersion, revision, rollbackTarget int64) error {
	if actorID == "" {
		// Compatibility wrappers for non-API internal callers do not have an
		// authenticated actor and therefore do not create management events.
		return nil
	}
	if err := validateAuditActor(actorID); err != nil {
		return err
	}
	if !validAuditAction(action) || atomID == "" || len(atomID) > maxAuditAtomID || generation <= 0 || resourceVersion <= 0 || revision <= 0 || rollbackTarget < 0 {
		return fmt.Errorf("%w: invalid audit event fields", ErrInvalid)
	}
	id, err := newID()
	if err != nil {
		return fmt.Errorf("generate audit event ID: %w", err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO audit_events(id,occurred_at,actor_id,action,atom_id,generation,resource_version,revision,rollback_target) VALUES(?,?,?,?,?,?,?,?,?)`, id, timestamp(time.Now().UTC()), actorID, action, atomID, generation, resourceVersion, revision, rollbackTarget)
	if err != nil {
		return fmt.Errorf("append audit event: %w", err)
	}
	return nil
}

// ListAuditEvents returns the newest events, optionally filtered to one atom.
// Pagination is bounded so callers cannot materialize an unbounded audit log.
func (s *Store) ListAuditEvents(ctx context.Context, atomID string, limit, offset int) ([]AuditEvent, error) {
	if limit < 1 || limit > MaxPageLimit || offset < 0 || len(atomID) > maxAuditAtomID {
		return nil, fmt.Errorf("%w: audit page limit must be 1..%d and offset nonnegative", ErrInvalid, MaxPageLimit)
	}
	query := `SELECT id,occurred_at,actor_id,action,atom_id,generation,resource_version,revision,rollback_target FROM audit_events`
	args := []any{}
	if atomID != "" {
		query += ` WHERE atom_id=?`
		args = append(args, atomID)
	}
	query += ` ORDER BY sequence DESC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query audit events: %w", err)
	}
	defer rows.Close()
	events := make([]AuditEvent, 0, limit)
	for rows.Next() {
		var event AuditEvent
		var occurredAt string
		if err := rows.Scan(&event.ID, &occurredAt, &event.ActorID, &event.Action, &event.AtomID, &event.Generation, &event.ResourceVersion, &event.Revision, &event.RollbackTarget); err != nil {
			return nil, fmt.Errorf("read audit event: %w", err)
		}
		parsed, err := time.Parse(time.RFC3339Nano, occurredAt)
		if err != nil {
			return nil, fmt.Errorf("parse audit event time: %w", err)
		}
		event.OccurredAt = parsed
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate audit events: %w", err)
	}
	return events, nil
}
