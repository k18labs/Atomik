package state

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestAgentRecoveryDecisionsAreAuthenticatedIdempotentAndAppendOnly(t *testing.T) {
	s, _ := openTestStore(t)
	ctx := context.Background()
	registration := testNodeRegistration()
	if _, err := s.RegisterNode(ctx, registration); err != nil {
		t.Fatal(err)
	}

	first, err := s.RecordAgentRecoveryDecision(ctx, registration.ID, registration.CertificateFingerprint, "assignment-1", 2, AgentRecoveryDecisionAdopted, AgentRecoveryReasonRuntimeIdentityVerified)
	if err != nil {
		t.Fatalf("RecordAgentRecoveryDecision(): %v", err)
	}
	retry, err := s.RecordAgentRecoveryDecision(ctx, registration.ID, registration.CertificateFingerprint, "assignment-1", 2, AgentRecoveryDecisionAdopted, AgentRecoveryReasonRuntimeIdentityVerified)
	if err != nil {
		t.Fatalf("idempotent RecordAgentRecoveryDecision(): %v", err)
	}
	if retry != first {
		t.Fatalf("retry returned %#v, want original decision %#v", retry, first)
	}

	second, err := s.RecordAgentRecoveryDecision(ctx, registration.ID, registration.CertificateFingerprint, "assignment-2", 3, AgentRecoveryDecisionBlocked, AgentRecoveryReasonRuntimeIdentityAmbiguous)
	if err != nil {
		t.Fatalf("second RecordAgentRecoveryDecision(): %v", err)
	}
	items, err := s.ListAgentRecoveryDecisions(ctx, 10, 0)
	if err != nil {
		t.Fatalf("ListAgentRecoveryDecisions(): %v", err)
	}
	if len(items) != 2 || items[0] != second || items[1] != first {
		t.Fatalf("unexpected recovery decisions: %#v", items)
	}
	if _, err := s.ListAgentRecoveryDecisions(ctx, MaxPageLimit+1, 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversized page error=%v, want ErrInvalid", err)
	}

	if _, err := s.db.ExecContext(ctx, `UPDATE agent_recovery_decisions SET decision='stopped' WHERE id=?`, first.ID); err == nil {
		t.Fatal("SQLite allowed agent recovery decision update")
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM agent_recovery_decisions WHERE id=?`, first.ID); err == nil {
		t.Fatal("SQLite allowed agent recovery decision deletion")
	}
}

func TestRecordAgentRecoveryDecisionRequiresApprovedMatchingNode(t *testing.T) {
	s, _ := openTestStore(t)
	ctx := context.Background()
	registration := testNodeRegistration()
	if _, err := s.RecordAgentRecoveryDecision(ctx, registration.ID, registration.CertificateFingerprint, "assignment-1", 1, AgentRecoveryDecisionStopped, AgentRecoveryReasonAssignmentNotAdoptable); !errors.Is(err, ErrNodeUnauthorized) {
		t.Fatalf("unknown node error=%v, want ErrNodeUnauthorized", err)
	}
	if _, err := s.RegisterNode(ctx, registration); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordAgentRecoveryDecision(ctx, registration.ID, strings.Repeat("f", 64), "assignment-1", 1, AgentRecoveryDecisionStopped, AgentRecoveryReasonAssignmentNotAdoptable); !errors.Is(err, ErrNodeUnauthorized) {
		t.Fatalf("wrong fingerprint error=%v, want ErrNodeUnauthorized", err)
	}
	if err := s.RevokeNode(ctx, registration.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordAgentRecoveryDecision(ctx, registration.ID, registration.CertificateFingerprint, "assignment-1", 1, AgentRecoveryDecisionStopped, AgentRecoveryReasonAssignmentNotAdoptable); !errors.Is(err, ErrNodeUnauthorized) {
		t.Fatalf("revoked node error=%v, want ErrNodeUnauthorized", err)
	}
}

func TestRecordAgentRecoveryDecisionRejectsInvalidValues(t *testing.T) {
	s, _ := openTestStore(t)
	ctx := context.Background()
	registration := testNodeRegistration()
	if _, err := s.RegisterNode(ctx, registration); err != nil {
		t.Fatal(err)
	}
	valid := []any{registration.ID, registration.CertificateFingerprint, "assignment-1", int64(1), AgentRecoveryDecisionAdopted, AgentRecoveryReasonRuntimeIdentityVerified}
	cases := []struct {
		name  string
		index int
		value any
	}{
		{"empty assignment", 2, ""},
		{"long assignment", 2, strings.Repeat("a", 129)},
		{"zero epoch", 3, int64(0)},
		{"unknown decision", 4, "restarted"},
		{"unknown reason", 5, "guessed_reason"},
		{"inconsistent decision and reason", 5, AgentRecoveryReasonRunningProcessNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]any(nil), valid...)
			args[tc.index] = tc.value
			_, err := s.RecordAgentRecoveryDecision(ctx, args[0].(string), args[1].(string), args[2].(string), args[3].(int64), args[4].(string), args[5].(string))
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("error=%v, want ErrInvalid", err)
			}
		})
	}
}
