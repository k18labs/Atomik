package state

import (
	"context"
	"time"

	"github.com/k18labs/atomik/internal/domain"
)

// ManagementBackend is the durable operation surface required by the
// management API. Implementations must preserve the transaction boundaries
// documented by each operation, including audit and reservation records.
type ManagementBackend interface {
	Ping(context.Context) error
	CreateAtomAudited(context.Context, string, domain.Atom) (domain.Atom, error)
	GetAtom(context.Context, string) (domain.Atom, error)
	GetAtomByName(context.Context, string, string) (domain.Atom, error)
	UpdateSpecAudited(context.Context, string, string, string, int64, int64, domain.AtomSpec) (domain.Atom, error)
	UpdateSpecRollbackAudited(context.Context, string, string, int64, int64, domain.AtomSpec, int64) (domain.Atom, error)
	ListAuditEvents(context.Context, string, int, int) ([]AuditEvent, error)
	AppendPolicyDecision(context.Context, string, string, string, string) (PolicyDecision, error)
	ListPolicyDecisions(context.Context, int, int) ([]PolicyDecision, error)
	ListNodeAdminEvents(context.Context, int, int) ([]NodeAdminEvent, error)
	ListAgentRecoveryDecisions(context.Context, int, int) ([]AgentRecoveryDecision, error)
	RegisterNodeAudited(context.Context, string, NodeRegistration) (NodeRecord, error)
	RecordNodeHeartbeat(context.Context, string, string, NodeHeartbeat) (NodeRecord, error)
	RevokeNodeAudited(context.Context, string, string) error
	GetNode(context.Context, string) (NodeRecord, error)
	ListNodes(context.Context) ([]NodeRecord, error)
	CreateAssignmentSet(context.Context, string, string, int64, []AssignmentPlacement, time.Duration, time.Duration) ([]AssignmentRecord, error)
	ListAssignments(context.Context, string, int, int) ([]AssignmentRecord, error)
	ListAssignmentsForNode(context.Context, string, int, int) ([]AssignmentRecord, error)
	ListAssignmentEvents(context.Context, string, int, int) ([]AssignmentEvent, error)
	GetAssignment(context.Context, string) (AssignmentRecord, error)
	CancelProposedAssignment(context.Context, string, string, int64) (AssignmentRecord, error)
	RequestAssignmentStop(context.Context, string, string, int64) (AssignmentRecord, error)
	MarkAssignmentUnknown(context.Context, string, string, int64) (AssignmentRecord, error)
	GetRevision(context.Context, string, int64) (domain.Revision, error)
	ListAtomsPage(context.Context, string, int, int) ([]domain.Atom, int64, error)
	ListRevisionsPage(context.Context, string, int, int) ([]domain.Revision, int64, error)
}

// ControllerBackend is the durable desired-state surface used by the
// standalone reconciler.
type ControllerBackend interface {
	ListAtoms(context.Context, string) ([]domain.Atom, error)
	GetAtom(context.Context, string) (domain.Atom, error)
	UpdateStatus(context.Context, string, int64, domain.AtomStatus) (domain.Atom, error)
}

// AgentHeartbeatBackend stores an authenticated agent's latest capabilities.
type AgentHeartbeatBackend interface {
	RecordNodeHeartbeat(context.Context, string, string, NodeHeartbeat) (NodeRecord, error)
}

// AgentAssignmentBackend implements the assignment protocol over the
// authenticated node channel. All state transitions must remain fenced by node
// identity and assignment epoch.
type AgentAssignmentBackend interface {
	GetNode(context.Context, string) (NodeRecord, error)
	GetAtom(context.Context, string) (domain.Atom, error)
	ListAssignmentsForNode(context.Context, string, int, int) ([]AssignmentRecord, error)
	AcknowledgeAssignment(context.Context, string, string, string, int64) (AssignmentRecord, error)
	MarkAssignmentStarting(context.Context, string, string, string, int64) (AssignmentRecord, error)
	MarkAssignmentStarted(context.Context, string, string, string, int64) (AssignmentRecord, error)
	RenewAssignmentLease(context.Context, string, string, string, int64, time.Duration) (AssignmentRecord, error)
	MarkAssignmentStopped(context.Context, string, string, string, int64) (AssignmentRecord, error)
	RecordAgentRecoveryDecision(context.Context, string, string, string, int64, string, string) (AgentRecoveryDecision, error)
}

// DaemonBackend combines the persistence contracts needed by the management
// API, standalone controller, and authenticated agent endpoints.
type DaemonBackend interface {
	ManagementBackend
	ControllerBackend
	AgentHeartbeatBackend
	AgentAssignmentBackend
	BondNetworkBackend
	Close() error
}

var (
	_ ManagementBackend      = (*Store)(nil)
	_ ControllerBackend      = (*Store)(nil)
	_ AgentHeartbeatBackend  = (*Store)(nil)
	_ AgentAssignmentBackend = (*Store)(nil)
	_ DaemonBackend          = (*Store)(nil)
)
