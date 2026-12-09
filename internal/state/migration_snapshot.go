package state

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/network"
)

const MigrationSnapshotExportVersion = 1

var ErrMigrationSnapshotCorrupt = errors.New("SQLite migration snapshot contains inconsistent durable state")

// MigrationSnapshot is a read-only, lossless export of the durable SQLite
// rows. JSON columns remain byte slices so restore can reproduce their exact
// stored bytes, and append-only sequence values are retained explicitly.
type MigrationSnapshot struct {
	ExportVersion       int                            `json:"export_version"`
	SourceSchemaVersion int                            `json:"source_schema_version"`
	Counts              MigrationSnapshotCounts        `json:"counts"`
	SequenceHighWater   MigrationSequenceHighWater     `json:"sequence_high_water"`
	Atoms               []MigrationAtomRow             `json:"atoms"`
	Revisions           []MigrationRevisionRow         `json:"revisions"`
	AuditEvents         []MigrationAuditEventRow       `json:"audit_events"`
	PolicyDecisions     []MigrationPolicyDecisionRow   `json:"policy_decisions"`
	Nodes               []MigrationNodeRow             `json:"nodes"`
	NodeAdminEvents     []MigrationNodeAdminEventRow   `json:"node_admin_events"`
	Assignments         []MigrationAssignmentRow       `json:"assignments"`
	AssignmentEvents    []MigrationAssignmentEventRow  `json:"assignment_events"`
	RecoveryDecisions   []MigrationRecoveryDecisionRow `json:"recovery_decisions"`
	BondNetworkVersion  int64                          `json:"bond_network_version"`
	NodeOverlays        []MigrationNodeOverlayRow      `json:"node_overlays"`
	BondEndpoints       []MigrationBondEndpointRow     `json:"bond_endpoints"`
	Digest              string                         `json:"digest,omitempty"`
}

type MigrationSnapshotCounts struct {
	Atoms             int64 `json:"atoms"`
	Revisions         int64 `json:"revisions"`
	AuditEvents       int64 `json:"audit_events"`
	PolicyDecisions   int64 `json:"policy_decisions"`
	Nodes             int64 `json:"nodes"`
	NodeAdminEvents   int64 `json:"node_admin_events"`
	Assignments       int64 `json:"assignments"`
	AssignmentEvents  int64 `json:"assignment_events"`
	RecoveryDecisions int64 `json:"recovery_decisions"`
	NodeOverlays      int64 `json:"node_overlays"`
	BondEndpoints     int64 `json:"bond_endpoints"`
}

type MigrationNodeOverlayRow struct {
	NodeID      string `json:"node_id"`
	Version     int64  `json:"version"`
	OverlayJSON []byte `json:"overlay_json"`
	UpdatedAt   string `json:"updated_at"`
}

type MigrationBondEndpointRow struct {
	AssignmentID string `json:"assignment_id"`
	AtomID       string `json:"atom_id"`
	Generation   int64  `json:"generation"`
	ReplicaIndex int64  `json:"replica_index"`
	FencingEpoch int64  `json:"fencing_epoch"`
	NodeID       string `json:"node_id"`
	Version      int64  `json:"version"`
	Ready        int64  `json:"ready"`
	EndpointJSON []byte `json:"endpoint_json"`
	PublishedAt  string `json:"published_at"`
}

type MigrationSequenceHighWater struct {
	AuditEvents       int64 `json:"audit_events"`
	PolicyDecisions   int64 `json:"policy_decisions"`
	NodeAdminEvents   int64 `json:"node_admin_events"`
	AssignmentEvents  int64 `json:"assignment_events"`
	RecoveryDecisions int64 `json:"recovery_decisions"`
}

type MigrationAtomRow struct {
	ID              string `json:"id"`
	Namespace       string `json:"namespace"`
	Name            string `json:"name"`
	Generation      int64  `json:"generation"`
	ResourceVersion int64  `json:"resource_version"`
	CreatedAt       string `json:"created_at"`
	UpdatedAt       string `json:"updated_at"`
	SpecJSON        []byte `json:"spec_json"`
	StatusJSON      []byte `json:"status_json"`
}

type MigrationRevisionRow struct {
	ID             string `json:"id"`
	AtomID         string `json:"atom_id"`
	Number         int64  `json:"number"`
	Digest         string `json:"digest"`
	SpecJSON       []byte `json:"spec_json"`
	CreatedAt      string `json:"created_at"`
	CreatedBy      string `json:"created_by"`
	RollbackTarget int64  `json:"rollback_target"`
}

type MigrationAuditEventRow struct {
	Sequence        int64  `json:"sequence"`
	ID              string `json:"id"`
	OccurredAt      string `json:"occurred_at"`
	ActorID         string `json:"actor_id"`
	Action          string `json:"action"`
	AtomID          string `json:"atom_id"`
	Generation      int64  `json:"generation"`
	ResourceVersion int64  `json:"resource_version"`
	Revision        int64  `json:"revision"`
	RollbackTarget  int64  `json:"rollback_target"`
}

type MigrationPolicyDecisionRow struct {
	Sequence   int64  `json:"sequence"`
	ID         string `json:"id"`
	OccurredAt string `json:"occurred_at"`
	ActorID    string `json:"actor_id"`
	Outcome    string `json:"outcome"`
	Code       string `json:"code"`
	SubjectID  string `json:"subject_id"`
}

type MigrationNodeRow struct {
	ID                     string `json:"id"`
	CertificateFingerprint string `json:"certificate_fingerprint"`
	Status                 string `json:"status"`
	RegisteredAt           string `json:"registered_at"`
	RevokedAt              string `json:"revoked_at"`
	InfoJSON               []byte `json:"info_json"`
	HeartbeatAt            string `json:"heartbeat_at"`
	HeartbeatJSON          []byte `json:"heartbeat_json"`
}

type MigrationNodeAdminEventRow struct {
	Sequence   int64  `json:"sequence"`
	ID         string `json:"id"`
	OccurredAt string `json:"occurred_at"`
	ActorID    string `json:"actor_id"`
	Action     string `json:"action"`
	NodeID     string `json:"node_id"`
}

type MigrationAssignmentRow struct {
	ID                  string `json:"id"`
	AtomID              string `json:"atom_id"`
	ReplicaIndex        int64  `json:"replica_index"`
	FencingEpoch        int64  `json:"fencing_epoch"`
	Generation          int64  `json:"generation"`
	TargetNodeID        string `json:"target_node_id"`
	ReservedCPUMilli    int64  `json:"reserved_cpu_milli"`
	ReservedMemoryBytes int64  `json:"reserved_memory_bytes"`
	ReservedPIDs        int64  `json:"reserved_pids"`
	State               string `json:"state"`
	StopRequestedAt     string `json:"stop_requested_at"`
	LeaseExpiresAt      string `json:"lease_expires_at"`
	CreatedAt           string `json:"created_at"`
	UpdatedAt           string `json:"updated_at"`
}

type MigrationAssignmentEventRow struct {
	Sequence       int64  `json:"sequence"`
	ID             string `json:"id"`
	AssignmentID   string `json:"assignment_id"`
	OccurredAt     string `json:"occurred_at"`
	ActorID        string `json:"actor_id"`
	Event          string `json:"event"`
	LeaseExpiresAt string `json:"lease_expires_at"`
}

type MigrationRecoveryDecisionRow struct {
	Sequence     int64  `json:"sequence"`
	ID           string `json:"id"`
	NodeID       string `json:"node_id"`
	AssignmentID string `json:"assignment_id"`
	FencingEpoch int64  `json:"fencing_epoch"`
	Decision     string `json:"decision"`
	ReasonCode   string `json:"reason_code"`
	OccurredAt   string `json:"occurred_at"`
}

// ExportMigrationSnapshot reads all state tables from one read-only SQLite
// transaction. It does not migrate, repair, or modify the database.
func (s *Store) ExportMigrationSnapshot(ctx context.Context) (*MigrationSnapshot, error) {
	if s == nil || s.db == nil || ctx == nil {
		return nil, fmt.Errorf("%w: store and context are required", ErrInvalid)
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin migration snapshot read: %w", err)
	}
	defer tx.Rollback()
	snapshot := &MigrationSnapshot{
		ExportVersion: MigrationSnapshotExportVersion,
		Atoms:         []MigrationAtomRow{}, Revisions: []MigrationRevisionRow{}, AuditEvents: []MigrationAuditEventRow{},
		PolicyDecisions: []MigrationPolicyDecisionRow{}, Nodes: []MigrationNodeRow{}, NodeAdminEvents: []MigrationNodeAdminEventRow{},
		Assignments: []MigrationAssignmentRow{}, AssignmentEvents: []MigrationAssignmentEventRow{}, RecoveryDecisions: []MigrationRecoveryDecisionRow{},
		NodeOverlays: []MigrationNodeOverlayRow{}, BondEndpoints: []MigrationBondEndpointRow{},
	}
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version),0) FROM schema_migrations`).Scan(&snapshot.SourceSchemaVersion); err != nil {
		return nil, fmt.Errorf("read migration snapshot schema version: %w", err)
	}
	if snapshot.SourceSchemaVersion != schemaVersion {
		return nil, fmt.Errorf("%w: source schema version is %d, expected %d", ErrMigrationSnapshotCorrupt, snapshot.SourceSchemaVersion, schemaVersion)
	}
	if err := exportMigrationAtoms(ctx, tx, snapshot); err != nil {
		return nil, err
	}
	if err := exportMigrationRevisions(ctx, tx, snapshot); err != nil {
		return nil, err
	}
	if err := exportMigrationAuditEvents(ctx, tx, snapshot); err != nil {
		return nil, err
	}
	if err := exportMigrationPolicyDecisions(ctx, tx, snapshot); err != nil {
		return nil, err
	}
	if err := exportMigrationNodes(ctx, tx, snapshot); err != nil {
		return nil, err
	}
	if err := exportMigrationNodeAdminEvents(ctx, tx, snapshot); err != nil {
		return nil, err
	}
	if err := exportMigrationAssignments(ctx, tx, snapshot); err != nil {
		return nil, err
	}
	if err := exportMigrationAssignmentEvents(ctx, tx, snapshot); err != nil {
		return nil, err
	}
	if err := exportMigrationRecoveryDecisions(ctx, tx, snapshot); err != nil {
		return nil, err
	}
	if err := exportMigrationBondNetwork(ctx, tx, snapshot); err != nil {
		return nil, err
	}
	if err := exportMigrationSequenceHighWater(ctx, tx, snapshot); err != nil {
		return nil, err
	}
	setMigrationSnapshotCounts(snapshot)
	if err := validateMigrationSnapshot(snapshot); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("finish migration snapshot read: %w", err)
	}
	digest, err := migrationSnapshotDigest(snapshot)
	if err != nil {
		return nil, err
	}
	snapshot.Digest = digest
	return snapshot, nil
}

func exportMigrationBondNetwork(ctx context.Context, tx *sql.Tx, snapshot *MigrationSnapshot) error {
	if err := tx.QueryRowContext(ctx, `SELECT version FROM bond_network_meta WHERE id=1`).Scan(&snapshot.BondNetworkVersion); err != nil {
		return migrationSnapshotQueryError("bond_network_meta", err)
	}
	overlayRows, err := tx.QueryContext(ctx, `SELECT node_id,version,overlay_json,updated_at FROM bond_node_overlays ORDER BY node_id`)
	if err != nil {
		return migrationSnapshotQueryError("bond_node_overlays", err)
	}
	for overlayRows.Next() {
		var row MigrationNodeOverlayRow
		if err := overlayRows.Scan(&row.NodeID, &row.Version, &row.OverlayJSON, &row.UpdatedAt); err != nil {
			_ = overlayRows.Close()
			return migrationSnapshotQueryError("bond_node_overlays", err)
		}
		row.OverlayJSON = copyBytes(row.OverlayJSON)
		snapshot.NodeOverlays = append(snapshot.NodeOverlays, row)
	}
	if err := migrationSnapshotRowsError("bond_node_overlays", overlayRows); err != nil {
		_ = overlayRows.Close()
		return err
	}
	if err := overlayRows.Close(); err != nil {
		return migrationSnapshotQueryError("bond_node_overlays", err)
	}
	endpointRows, err := tx.QueryContext(ctx, `SELECT assignment_id,atom_id,generation,replica_index,fencing_epoch,node_id,version,ready,endpoint_json,published_at FROM bond_assignment_endpoints ORDER BY assignment_id`)
	if err != nil {
		return migrationSnapshotQueryError("bond_assignment_endpoints", err)
	}
	for endpointRows.Next() {
		var row MigrationBondEndpointRow
		if err := endpointRows.Scan(&row.AssignmentID, &row.AtomID, &row.Generation, &row.ReplicaIndex, &row.FencingEpoch, &row.NodeID, &row.Version, &row.Ready, &row.EndpointJSON, &row.PublishedAt); err != nil {
			_ = endpointRows.Close()
			return migrationSnapshotQueryError("bond_assignment_endpoints", err)
		}
		row.EndpointJSON = copyBytes(row.EndpointJSON)
		snapshot.BondEndpoints = append(snapshot.BondEndpoints, row)
	}
	if err := migrationSnapshotRowsError("bond_assignment_endpoints", endpointRows); err != nil {
		_ = endpointRows.Close()
		return err
	}
	if err := endpointRows.Close(); err != nil {
		return migrationSnapshotQueryError("bond_assignment_endpoints", err)
	}
	return nil
}

// VerifyMigrationSnapshot validates a serialized snapshot for offline import.
// It requires the canonical digest to be present and match the complete
// validated snapshot content.
func VerifyMigrationSnapshot(snapshot *MigrationSnapshot) error {
	if snapshot == nil {
		return fmt.Errorf("%w: migration snapshot is required", ErrMigrationSnapshotCorrupt)
	}
	if err := validateMigrationSnapshot(snapshot); err != nil {
		return err
	}
	if snapshot.Digest == "" {
		return fmt.Errorf("%w: snapshot digest is required", ErrMigrationSnapshotCorrupt)
	}
	digest, err := migrationSnapshotDigest(snapshot)
	if err != nil {
		return err
	}
	if snapshot.Digest != digest {
		return fmt.Errorf("%w: supplied snapshot digest does not match canonical content", ErrMigrationSnapshotCorrupt)
	}
	return nil
}

func exportMigrationAtoms(ctx context.Context, tx *sql.Tx, snapshot *MigrationSnapshot) error {
	rows, err := tx.QueryContext(ctx, `SELECT id,namespace,name,generation,resource_version,created_at,updated_at,spec_json,status_json FROM atoms ORDER BY id`)
	if err != nil {
		return migrationSnapshotQueryError("atoms", err)
	}
	defer rows.Close()
	for rows.Next() {
		var row MigrationAtomRow
		if err := rows.Scan(&row.ID, &row.Namespace, &row.Name, &row.Generation, &row.ResourceVersion, &row.CreatedAt, &row.UpdatedAt, &row.SpecJSON, &row.StatusJSON); err != nil {
			return migrationSnapshotQueryError("atoms", err)
		}
		row.SpecJSON, row.StatusJSON = copyBytes(row.SpecJSON), copyBytes(row.StatusJSON)
		snapshot.Atoms = append(snapshot.Atoms, row)
	}
	return migrationSnapshotRowsError("atoms", rows)
}

func exportMigrationRevisions(ctx context.Context, tx *sql.Tx, snapshot *MigrationSnapshot) error {
	rows, err := tx.QueryContext(ctx, `SELECT id,atom_id,number,digest,spec_json,created_at,created_by,rollback_target FROM revisions ORDER BY atom_id,number`)
	if err != nil {
		return migrationSnapshotQueryError("revisions", err)
	}
	defer rows.Close()
	for rows.Next() {
		var row MigrationRevisionRow
		if err := rows.Scan(&row.ID, &row.AtomID, &row.Number, &row.Digest, &row.SpecJSON, &row.CreatedAt, &row.CreatedBy, &row.RollbackTarget); err != nil {
			return migrationSnapshotQueryError("revisions", err)
		}
		row.SpecJSON = copyBytes(row.SpecJSON)
		snapshot.Revisions = append(snapshot.Revisions, row)
	}
	return migrationSnapshotRowsError("revisions", rows)
}

func exportMigrationAuditEvents(ctx context.Context, tx *sql.Tx, snapshot *MigrationSnapshot) error {
	rows, err := tx.QueryContext(ctx, `SELECT sequence,id,occurred_at,actor_id,action,atom_id,generation,resource_version,revision,rollback_target FROM audit_events ORDER BY sequence`)
	if err != nil {
		return migrationSnapshotQueryError("audit_events", err)
	}
	defer rows.Close()
	for rows.Next() {
		var row MigrationAuditEventRow
		if err := rows.Scan(&row.Sequence, &row.ID, &row.OccurredAt, &row.ActorID, &row.Action, &row.AtomID, &row.Generation, &row.ResourceVersion, &row.Revision, &row.RollbackTarget); err != nil {
			return migrationSnapshotQueryError("audit_events", err)
		}
		snapshot.AuditEvents = append(snapshot.AuditEvents, row)
	}
	return migrationSnapshotRowsError("audit_events", rows)
}

func exportMigrationPolicyDecisions(ctx context.Context, tx *sql.Tx, snapshot *MigrationSnapshot) error {
	rows, err := tx.QueryContext(ctx, `SELECT sequence,id,occurred_at,actor_id,outcome,code,subject_id FROM policy_decisions ORDER BY sequence`)
	if err != nil {
		return migrationSnapshotQueryError("policy_decisions", err)
	}
	defer rows.Close()
	for rows.Next() {
		var row MigrationPolicyDecisionRow
		if err := rows.Scan(&row.Sequence, &row.ID, &row.OccurredAt, &row.ActorID, &row.Outcome, &row.Code, &row.SubjectID); err != nil {
			return migrationSnapshotQueryError("policy_decisions", err)
		}
		snapshot.PolicyDecisions = append(snapshot.PolicyDecisions, row)
	}
	return migrationSnapshotRowsError("policy_decisions", rows)
}

func exportMigrationNodes(ctx context.Context, tx *sql.Tx, snapshot *MigrationSnapshot) error {
	rows, err := tx.QueryContext(ctx, `SELECT id,certificate_fingerprint,status,registered_at,revoked_at,info_json,heartbeat_at,heartbeat_json FROM enrolled_nodes ORDER BY id`)
	if err != nil {
		return migrationSnapshotQueryError("enrolled_nodes", err)
	}
	defer rows.Close()
	for rows.Next() {
		var row MigrationNodeRow
		if err := rows.Scan(&row.ID, &row.CertificateFingerprint, &row.Status, &row.RegisteredAt, &row.RevokedAt, &row.InfoJSON, &row.HeartbeatAt, &row.HeartbeatJSON); err != nil {
			return migrationSnapshotQueryError("enrolled_nodes", err)
		}
		row.InfoJSON, row.HeartbeatJSON = copyBytes(row.InfoJSON), copyBytes(row.HeartbeatJSON)
		snapshot.Nodes = append(snapshot.Nodes, row)
	}
	return migrationSnapshotRowsError("enrolled_nodes", rows)
}

func exportMigrationNodeAdminEvents(ctx context.Context, tx *sql.Tx, snapshot *MigrationSnapshot) error {
	rows, err := tx.QueryContext(ctx, `SELECT sequence,id,occurred_at,actor_id,action,node_id FROM node_admin_events ORDER BY sequence`)
	if err != nil {
		return migrationSnapshotQueryError("node_admin_events", err)
	}
	defer rows.Close()
	for rows.Next() {
		var row MigrationNodeAdminEventRow
		if err := rows.Scan(&row.Sequence, &row.ID, &row.OccurredAt, &row.ActorID, &row.Action, &row.NodeID); err != nil {
			return migrationSnapshotQueryError("node_admin_events", err)
		}
		snapshot.NodeAdminEvents = append(snapshot.NodeAdminEvents, row)
	}
	return migrationSnapshotRowsError("node_admin_events", rows)
}

func exportMigrationAssignments(ctx context.Context, tx *sql.Tx, snapshot *MigrationSnapshot) error {
	rows, err := tx.QueryContext(ctx, `SELECT id,atom_id,replica_index,fencing_epoch,generation,target_node_id,reserved_cpu_milli,reserved_memory_bytes,reserved_pids,state,stop_requested_at,lease_expires_at,created_at,updated_at FROM assignments ORDER BY id`)
	if err != nil {
		return migrationSnapshotQueryError("assignments", err)
	}
	defer rows.Close()
	for rows.Next() {
		var row MigrationAssignmentRow
		if err := rows.Scan(&row.ID, &row.AtomID, &row.ReplicaIndex, &row.FencingEpoch, &row.Generation, &row.TargetNodeID, &row.ReservedCPUMilli, &row.ReservedMemoryBytes, &row.ReservedPIDs, &row.State, &row.StopRequestedAt, &row.LeaseExpiresAt, &row.CreatedAt, &row.UpdatedAt); err != nil {
			return migrationSnapshotQueryError("assignments", err)
		}
		snapshot.Assignments = append(snapshot.Assignments, row)
	}
	return migrationSnapshotRowsError("assignments", rows)
}

func exportMigrationAssignmentEvents(ctx context.Context, tx *sql.Tx, snapshot *MigrationSnapshot) error {
	rows, err := tx.QueryContext(ctx, `SELECT sequence,id,assignment_id,occurred_at,actor_id,event,lease_expires_at FROM assignment_events ORDER BY sequence`)
	if err != nil {
		return migrationSnapshotQueryError("assignment_events", err)
	}
	defer rows.Close()
	for rows.Next() {
		var row MigrationAssignmentEventRow
		if err := rows.Scan(&row.Sequence, &row.ID, &row.AssignmentID, &row.OccurredAt, &row.ActorID, &row.Event, &row.LeaseExpiresAt); err != nil {
			return migrationSnapshotQueryError("assignment_events", err)
		}
		snapshot.AssignmentEvents = append(snapshot.AssignmentEvents, row)
	}
	return migrationSnapshotRowsError("assignment_events", rows)
}

func exportMigrationRecoveryDecisions(ctx context.Context, tx *sql.Tx, snapshot *MigrationSnapshot) error {
	rows, err := tx.QueryContext(ctx, `SELECT sequence,id,node_id,assignment_id,fencing_epoch,decision,reason_code,occurred_at FROM agent_recovery_decisions ORDER BY sequence`)
	if err != nil {
		return migrationSnapshotQueryError("agent_recovery_decisions", err)
	}
	defer rows.Close()
	for rows.Next() {
		var row MigrationRecoveryDecisionRow
		if err := rows.Scan(&row.Sequence, &row.ID, &row.NodeID, &row.AssignmentID, &row.FencingEpoch, &row.Decision, &row.ReasonCode, &row.OccurredAt); err != nil {
			return migrationSnapshotQueryError("agent_recovery_decisions", err)
		}
		snapshot.RecoveryDecisions = append(snapshot.RecoveryDecisions, row)
	}
	return migrationSnapshotRowsError("agent_recovery_decisions", rows)
}

func exportMigrationSequenceHighWater(ctx context.Context, tx *sql.Tx, snapshot *MigrationSnapshot) error {
	values := map[string]*int64{
		"audit_events":             &snapshot.SequenceHighWater.AuditEvents,
		"policy_decisions":         &snapshot.SequenceHighWater.PolicyDecisions,
		"node_admin_events":        &snapshot.SequenceHighWater.NodeAdminEvents,
		"assignment_events":        &snapshot.SequenceHighWater.AssignmentEvents,
		"agent_recovery_decisions": &snapshot.SequenceHighWater.RecoveryDecisions,
	}
	rows, err := tx.QueryContext(ctx, `SELECT name,seq FROM sqlite_sequence ORDER BY name`)
	if err != nil {
		return migrationSnapshotQueryError("sqlite_sequence", err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var sequence int64
		if err := rows.Scan(&name, &sequence); err != nil {
			return migrationSnapshotQueryError("sqlite_sequence", err)
		}
		destination, ok := values[name]
		if !ok || sequence < 0 {
			return migrationSnapshotCorrupt("unexpected SQLite sequence entry %q=%d", name, sequence)
		}
		*destination = sequence
	}
	return migrationSnapshotRowsError("sqlite_sequence", rows)
}

func setMigrationSnapshotCounts(snapshot *MigrationSnapshot) {
	snapshot.Counts = MigrationSnapshotCounts{
		Atoms: int64(len(snapshot.Atoms)), Revisions: int64(len(snapshot.Revisions)), AuditEvents: int64(len(snapshot.AuditEvents)),
		PolicyDecisions: int64(len(snapshot.PolicyDecisions)), Nodes: int64(len(snapshot.Nodes)), NodeAdminEvents: int64(len(snapshot.NodeAdminEvents)),
		Assignments: int64(len(snapshot.Assignments)), AssignmentEvents: int64(len(snapshot.AssignmentEvents)), RecoveryDecisions: int64(len(snapshot.RecoveryDecisions)),
		NodeOverlays: int64(len(snapshot.NodeOverlays)), BondEndpoints: int64(len(snapshot.BondEndpoints)),
	}
}

func validateMigrationSnapshot(snapshot *MigrationSnapshot) error {
	if snapshot.ExportVersion != MigrationSnapshotExportVersion || snapshot.SourceSchemaVersion != schemaVersion {
		return migrationSnapshotCorrupt("unsupported export or source schema version")
	}
	if snapshot.Counts != migrationSnapshotCountsFor(snapshot) {
		return migrationSnapshotCorrupt("row counts do not match exported rows")
	}
	atoms := make(map[string]MigrationAtomRow, len(snapshot.Atoms))
	atomNames := make(map[string]string, len(snapshot.Atoms))
	for _, row := range snapshot.Atoms {
		if row.ID == "" || row.Namespace == "" || row.Name == "" || row.Generation < 1 || row.ResourceVersion < 1 || !validTimestamp(row.CreatedAt) || !validTimestamp(row.UpdatedAt) || !json.Valid(row.SpecJSON) || !json.Valid(row.StatusJSON) {
			return migrationSnapshotCorrupt("invalid atom row %q", row.ID)
		}
		var spec domain.AtomSpec
		var status domain.AtomStatus
		if json.Unmarshal(row.SpecJSON, &spec) != nil || json.Unmarshal(row.StatusJSON, &status) != nil || spec.Namespace != row.Namespace || spec.Name != row.Name {
			return migrationSnapshotCorrupt("atom %q JSON and indexed columns disagree", row.ID)
		}
		createdAt, _ := time.Parse(time.RFC3339Nano, row.CreatedAt)
		updatedAt, _ := time.Parse(time.RFC3339Nano, row.UpdatedAt)
		if updatedAt.Before(createdAt) || status.DesiredReplicas != spec.Replicas || status.ObservedGeneration > row.Generation {
			return migrationSnapshotCorrupt("atom %q timestamps or desired status disagree", row.ID)
		}
		nameKey := row.Namespace + "\x00" + row.Name
		if existing, duplicate := atomNames[nameKey]; duplicate && existing != row.ID {
			return migrationSnapshotCorrupt("atoms %q and %q share a namespace/name key", existing, row.ID)
		}
		atomNames[nameKey] = row.ID
		if _, duplicate := atoms[row.ID]; duplicate {
			return migrationSnapshotCorrupt("duplicate atom ID %q", row.ID)
		}
		atoms[row.ID] = row
	}
	nodes := make(map[string]MigrationNodeRow, len(snapshot.Nodes))
	fingerprints := make(map[string]string, len(snapshot.Nodes))
	for _, row := range snapshot.Nodes {
		if err := validateNodeID(row.ID); err != nil {
			return migrationSnapshotCorrupt("invalid node identity %q", row.ID)
		}
		if _, duplicate := nodes[row.ID]; duplicate {
			return migrationSnapshotCorrupt("duplicate node ID %q", row.ID)
		}
		if err := validateFingerprint(row.CertificateFingerprint); err != nil {
			return migrationSnapshotCorrupt("invalid node fingerprint for %q", row.ID)
		}
		if previous, duplicate := fingerprints[row.CertificateFingerprint]; duplicate && previous != row.ID {
			return migrationSnapshotCorrupt("nodes %q and %q share a certificate fingerprint", previous, row.ID)
		}
		fingerprints[row.CertificateFingerprint] = row.ID
		if row.Status != NodeStatusApproved && row.Status != NodeStatusRevoked {
			return migrationSnapshotCorrupt("invalid status for node %q", row.ID)
		}
		if !validTimestamp(row.RegisteredAt) || row.RevokedAt != "" && !validTimestamp(row.RevokedAt) || row.HeartbeatAt != "" && !validTimestamp(row.HeartbeatAt) || !json.Valid(row.InfoJSON) || !json.Valid(row.HeartbeatJSON) {
			return migrationSnapshotCorrupt("invalid node row %q", row.ID)
		}
		if (row.Status == NodeStatusApproved) != (row.RevokedAt == "") {
			return migrationSnapshotCorrupt("node %q status and revocation time disagree", row.ID)
		}
		registeredAt, _ := time.Parse(time.RFC3339Nano, row.RegisteredAt)
		if row.RevokedAt != "" {
			revokedAt, _ := time.Parse(time.RFC3339Nano, row.RevokedAt)
			if revokedAt.Before(registeredAt) {
				return migrationSnapshotCorrupt("node %q was revoked before enrollment", row.ID)
			}
		}
		var info NodeHeartbeat
		if json.Unmarshal(row.InfoJSON, &info) != nil {
			return migrationSnapshotCorrupt("node %q info JSON is invalid", row.ID)
		}
		if row.HeartbeatAt != "" {
			var heartbeat NodeHeartbeat
			if json.Unmarshal(row.HeartbeatJSON, &heartbeat) != nil || validateNodeInfo(info) != nil || validateNodeInfo(heartbeat) != nil || !equalNodeHeartbeat(info, heartbeat) {
				return migrationSnapshotCorrupt("node %q heartbeat copies disagree", row.ID)
			}
		} else if string(row.HeartbeatJSON) != "{}" || !equalNodeHeartbeat(info, NodeHeartbeat{}) {
			return migrationSnapshotCorrupt("node %q has heartbeat data without a heartbeat time", row.ID)
		}
		nodes[row.ID] = row
	}
	revisionsByAtom := make(map[string]map[int64]MigrationRevisionRow, len(atoms))
	for _, row := range snapshot.Revisions {
		_, atomExists := atoms[row.AtomID]
		if !atomExists || row.ID == "" || row.Number <= 0 || row.Digest == "" || row.RollbackTarget < 0 || row.RollbackTarget >= row.Number || row.CreatedBy == "" || !validTimestamp(row.CreatedAt) || !json.Valid(row.SpecJSON) {
			return migrationSnapshotCorrupt("invalid revision %s/%d", row.AtomID, row.Number)
		}
		var spec domain.AtomSpec
		if json.Unmarshal(row.SpecJSON, &spec) != nil {
			return migrationSnapshotCorrupt("revision %s/%d has invalid spec JSON", row.AtomID, row.Number)
		}
		digest, err := domain.DigestSpec(spec)
		if err != nil || digest != row.Digest {
			return migrationSnapshotCorrupt("revision %s/%d digest does not match spec", row.AtomID, row.Number)
		}
		if revisionsByAtom[row.AtomID] == nil {
			revisionsByAtom[row.AtomID] = make(map[int64]MigrationRevisionRow)
		}
		if _, duplicate := revisionsByAtom[row.AtomID][row.Number]; duplicate {
			return migrationSnapshotCorrupt("duplicate revision %s/%d", row.AtomID, row.Number)
		}
		revisionsByAtom[row.AtomID][row.Number] = row
	}
	auditsByAtom := make(map[string]map[int64]MigrationAuditEventRow, len(atoms))
	var priorAuditSequence int64
	for _, row := range snapshot.AuditEvents {
		if row.Sequence <= priorAuditSequence || row.Sequence <= 0 || row.ID == "" || row.ActorID == "" || !validAuditAction(row.Action) || !validTimestamp(row.OccurredAt) || row.Generation <= 0 || row.ResourceVersion <= 0 || row.Revision <= 0 || row.RollbackTarget < 0 {
			return migrationSnapshotCorrupt("invalid audit event at sequence %d", row.Sequence)
		}
		priorAuditSequence = row.Sequence
		if _, ok := atoms[row.AtomID]; !ok {
			return migrationSnapshotCorrupt("audit event %d refers to missing atom", row.Sequence)
		}
		atom := atoms[row.AtomID]
		if row.Generation > atom.Generation || row.ResourceVersion > atom.ResourceVersion {
			return migrationSnapshotCorrupt("audit event %d is newer than its atom", row.Sequence)
		}
		if row.Action == AuditActionRollback && row.RollbackTarget == 0 || row.Action != AuditActionRollback && row.RollbackTarget != 0 {
			return migrationSnapshotCorrupt("audit event %d has inconsistent rollback metadata", row.Sequence)
		}
		if validateAuditActor(row.ActorID) != nil {
			return migrationSnapshotCorrupt("audit event %d has an invalid actor", row.Sequence)
		}
		if auditsByAtom[row.AtomID] == nil {
			auditsByAtom[row.AtomID] = make(map[int64]MigrationAuditEventRow)
		}
		if _, duplicate := auditsByAtom[row.AtomID][row.Revision]; duplicate {
			return migrationSnapshotCorrupt("multiple audit events for %s revision %d", row.AtomID, row.Revision)
		}
		auditsByAtom[row.AtomID][row.Revision] = row
	}
	for atomID, atom := range atoms {
		revisions := revisionsByAtom[atomID]
		if len(revisions) == 0 || int64(len(revisions)) != maxRevisionNumber(revisions) || len(auditsByAtom[atomID]) != len(revisions) {
			return migrationSnapshotCorrupt("atom %q revisions or audit history are missing or noncontiguous", atomID)
		}
		var priorGeneration, priorResourceVersion int64
		for number := int64(1); number <= int64(len(revisions)); number++ {
			revision, ok := revisions[number]
			if !ok {
				return migrationSnapshotCorrupt("atom %q is missing revision %d", atomID, number)
			}
			audit, ok := auditsByAtom[atomID][number]
			if !ok || audit.ActorID != revision.CreatedBy || audit.RollbackTarget != revision.RollbackTarget {
				return migrationSnapshotCorrupt("revision %s/%d is missing its matching audit event", atomID, number)
			}
			if number > 1 && (audit.Generation != priorGeneration+1 || audit.ResourceVersion <= priorResourceVersion) {
				return migrationSnapshotCorrupt("atom %q audit versions are not monotonic", atomID)
			}
			priorGeneration, priorResourceVersion = audit.Generation, audit.ResourceVersion
		}
		latest := revisions[int64(len(revisions))]
		if !bytes.Equal(latest.SpecJSON, atom.SpecJSON) || priorGeneration != atom.Generation || priorResourceVersion > atom.ResourceVersion {
			return migrationSnapshotCorrupt("atom %q current state disagrees with latest revision audit", atomID)
		}
		for _, revision := range revisions {
			if revision.RollbackTarget > 0 {
				if _, ok := revisions[revision.RollbackTarget]; !ok {
					return migrationSnapshotCorrupt("revision %s/%d has a missing rollback target", atomID, revision.Number)
				}
			}
		}
	}
	var priorPolicySequence int64
	for _, row := range snapshot.PolicyDecisions {
		if !validSequenceRow(row.Sequence, row.ID, row.OccurredAt) || validatePolicyDecision(row.ActorID, row.Outcome, row.Code, row.SubjectID) != nil {
			return migrationSnapshotCorrupt("invalid policy decision at sequence %d", row.Sequence)
		}
		if row.Sequence <= priorPolicySequence {
			return migrationSnapshotCorrupt("policy decisions are not in sequence order")
		}
		priorPolicySequence = row.Sequence
	}
	if err := validateMigrationNodeAdminEvents(snapshot, nodes); err != nil {
		return err
	}
	assignments := make(map[string]MigrationAssignmentRow, len(snapshot.Assignments))
	activeReplicas := make(map[string]string)
	assignmentEpochs := make(map[string]string)
	for _, row := range snapshot.Assignments {
		if row.ID == "" || row.ReplicaIndex < 0 || row.FencingEpoch <= 0 || row.Generation <= 0 || row.ReservedCPUMilli < 0 || row.ReservedMemoryBytes < 0 || row.ReservedPIDs < 0 || !validAssignmentState(AssignmentState(row.State)) || !validTimestamp(row.LeaseExpiresAt) || !validTimestamp(row.CreatedAt) || !validTimestamp(row.UpdatedAt) || row.StopRequestedAt != "" && !validTimestamp(row.StopRequestedAt) {
			return migrationSnapshotCorrupt("invalid assignment row %q", row.ID)
		}
		createdAt, _ := time.Parse(time.RFC3339Nano, row.CreatedAt)
		updatedAt, _ := time.Parse(time.RFC3339Nano, row.UpdatedAt)
		if updatedAt.Before(createdAt) || row.StopRequestedAt != "" && row.State != string(AssignmentAcknowledged) && row.State != string(AssignmentRunning) && row.State != string(AssignmentUnknown) && row.State != string(AssignmentStopped) {
			return migrationSnapshotCorrupt("assignment %q timestamps or stop request state disagree", row.ID)
		}
		atom, atomExists := atoms[row.AtomID]
		if !atomExists || row.Generation > atom.Generation {
			return migrationSnapshotCorrupt("assignment %q references a missing atom or future generation", row.ID)
		}
		if _, exists := nodes[row.TargetNodeID]; !exists {
			return migrationSnapshotCorrupt("assignment %q references a missing node", row.ID)
		}
		if _, duplicate := assignments[row.ID]; duplicate {
			return migrationSnapshotCorrupt("duplicate assignment ID %q", row.ID)
		}
		epochKey := fmt.Sprintf("%s\x00%d\x00%d", row.AtomID, row.ReplicaIndex, row.FencingEpoch)
		if previous, duplicate := assignmentEpochs[epochKey]; duplicate {
			return migrationSnapshotCorrupt("assignments %q and %q share an atom/replica/fencing epoch", previous, row.ID)
		}
		assignmentEpochs[epochKey] = row.ID
		if row.State != string(AssignmentStopped) {
			key := fmt.Sprintf("%s\x00%d", row.AtomID, row.ReplicaIndex)
			if previous, exists := activeReplicas[key]; exists {
				return migrationSnapshotCorrupt("assignments %q and %q both reserve the same replica", previous, row.ID)
			}
			activeReplicas[key] = row.ID
		}
		assignments[row.ID] = row
	}
	if err := validateMigrationBondNetwork(snapshot, nodes, atoms, assignments, revisionsByAtom); err != nil {
		return err
	}
	if err := validateMigrationAssignmentEvents(snapshot, assignments); err != nil {
		return err
	}
	if err := validateMigrationRecoveryDecisions(snapshot, nodes); err != nil {
		return err
	}
	validateHighWater := func(name string, high, last int64) error {
		if high < last || high < 0 {
			return migrationSnapshotCorrupt("sequence high-water for %s is below its rows", name)
		}
		return nil
	}
	if err := validateHighWater("audit_events", snapshot.SequenceHighWater.AuditEvents, lastAuditSequence(snapshot.AuditEvents)); err != nil {
		return err
	}
	if err := validateHighWater("policy_decisions", snapshot.SequenceHighWater.PolicyDecisions, lastPolicySequence(snapshot.PolicyDecisions)); err != nil {
		return err
	}
	if err := validateHighWater("node_admin_events", snapshot.SequenceHighWater.NodeAdminEvents, lastNodeAdminSequence(snapshot.NodeAdminEvents)); err != nil {
		return err
	}
	if err := validateHighWater("assignment_events", snapshot.SequenceHighWater.AssignmentEvents, lastAssignmentEventSequence(snapshot.AssignmentEvents)); err != nil {
		return err
	}
	if err := validateHighWater("agent_recovery_decisions", snapshot.SequenceHighWater.RecoveryDecisions, lastRecoverySequence(snapshot.RecoveryDecisions)); err != nil {
		return err
	}
	return nil
}

func validateMigrationBondNetwork(snapshot *MigrationSnapshot, nodes map[string]MigrationNodeRow, atoms map[string]MigrationAtomRow, assignments map[string]MigrationAssignmentRow, revisions map[string]map[int64]MigrationRevisionRow) error {
	if snapshot.BondNetworkVersion < 0 || snapshot.BondNetworkVersion < int64(len(snapshot.NodeOverlays)+len(snapshot.BondEndpoints)) {
		return migrationSnapshotCorrupt("Bond network view version is below its current records")
	}
	seenOverlays := make(map[string]NodeOverlay, len(snapshot.NodeOverlays))
	for _, row := range snapshot.NodeOverlays {
		if _, exists := nodes[row.NodeID]; !exists || row.Version <= 0 || !validTimestamp(row.UpdatedAt) || !json.Valid(row.OverlayJSON) {
			return migrationSnapshotCorrupt("invalid node overlay for %q", row.NodeID)
		}
		if _, duplicate := seenOverlays[row.NodeID]; duplicate {
			return migrationSnapshotCorrupt("duplicate node overlay for %q", row.NodeID)
		}
		var overlay NodeOverlay
		if json.Unmarshal(row.OverlayJSON, &overlay) != nil || validateLegacyNodeOverlay(overlay) != nil || overlay.NodeID != row.NodeID || overlay.Version != row.Version || !overlay.UpdatedAt.Equal(mustParseTimestamp(row.UpdatedAt)) {
			return migrationSnapshotCorrupt("node overlay %q JSON disagrees with indexed columns", row.NodeID)
		}
		for otherID, other := range seenOverlays {
			if sameWireGuardPublicKey(overlay.PublicKey, other.PublicKey) {
				return migrationSnapshotCorrupt("node overlays %q and %q share a WireGuard public key", row.NodeID, otherID)
			}
			if err := network.ValidateOverlayNonOverlap(overlay.OverlayCIDR, other.OverlayCIDR); err != nil {
				return migrationSnapshotCorrupt("node overlays %q and %q overlap", row.NodeID, otherID)
			}
		}
		seenOverlays[row.NodeID] = overlay
	}
	seenEndpoints := make(map[string]struct{}, len(snapshot.BondEndpoints))
	for _, row := range snapshot.BondEndpoints {
		assignment, assignmentExists := assignments[row.AssignmentID]
		_, atomExists := atoms[row.AtomID]
		if !assignmentExists || !atomExists || row.Generation <= 0 || row.ReplicaIndex < 0 || row.FencingEpoch <= 0 || row.Version <= 0 || row.Ready != 0 && row.Ready != 1 || !validTimestamp(row.PublishedAt) || !json.Valid(row.EndpointJSON) {
			return migrationSnapshotCorrupt("invalid Bond endpoint %q", row.AssignmentID)
		}
		if _, exists := nodes[row.NodeID]; !exists || assignment.AtomID != row.AtomID || assignment.Generation != row.Generation || assignment.ReplicaIndex != row.ReplicaIndex || assignment.FencingEpoch != row.FencingEpoch || assignment.TargetNodeID != row.NodeID {
			return migrationSnapshotCorrupt("Bond endpoint %q does not match its assignment", row.AssignmentID)
		}
		if _, duplicate := seenEndpoints[row.AssignmentID]; duplicate {
			return migrationSnapshotCorrupt("duplicate Bond endpoint %q", row.AssignmentID)
		}
		pinned, revisionExists := revisions[row.AtomID][row.Generation]
		if !revisionExists {
			return migrationSnapshotCorrupt("Bond endpoint %q references a missing pinned revision", row.AssignmentID)
		}
		var record EndpointRecord
		var spec domain.AtomSpec
		if json.Unmarshal(row.EndpointJSON, &record) != nil || json.Unmarshal(pinned.SpecJSON, &spec) != nil {
			return migrationSnapshotCorrupt("Bond endpoint %q JSON cannot be decoded", row.AssignmentID)
		}
		endpointState := normalizedEndpointState(record)
		validState := endpointState == EndpointReady && record.Ready || endpointState == EndpointClaimed && !record.Ready && record.Evidence != nil && !record.ValidUntil.IsZero() || endpointState == EndpointWithdrawn && !record.Ready
		if !validState || record.Ready != (row.Ready == 1) || record.Version != row.Version || !record.PublishedAt.Equal(mustParseTimestamp(row.PublishedAt)) || record.Endpoint.Identity.AtomID != row.AtomID || record.Endpoint.Identity.Generation != row.Generation || record.Endpoint.Identity.Replica != int(row.ReplicaIndex) || record.Endpoint.Identity.FencingEpoch != row.FencingEpoch || record.Endpoint.Identity.AssignmentID != row.AssignmentID || record.Endpoint.NodeID != row.NodeID || record.Endpoint.Service != spec.ServiceIdentity() || record.Endpoint.Validate() != nil {
			return migrationSnapshotCorrupt("Bond endpoint %q JSON disagrees with its assignment", row.AssignmentID)
		}
		seenEndpoints[row.AssignmentID] = struct{}{}
	}
	return nil
}

func mustParseTimestamp(value string) time.Time {
	parsed, _ := time.Parse(time.RFC3339Nano, value)
	return parsed
}

func validateMigrationNodeAdminEvents(snapshot *MigrationSnapshot, nodes map[string]MigrationNodeRow) error {
	var previous int64
	for _, row := range snapshot.NodeAdminEvents {
		if !validSequenceRow(row.Sequence, row.ID, row.OccurredAt) || row.Sequence <= previous || row.ActorID == "" || row.Action != "enroll" && row.Action != "revoke" {
			return migrationSnapshotCorrupt("invalid node admin event at sequence %d", row.Sequence)
		}
		previous = row.Sequence
		if _, exists := nodes[row.NodeID]; !exists {
			return migrationSnapshotCorrupt("node admin event %d references a missing node", row.Sequence)
		}
	}
	return nil
}

func validateMigrationAssignmentEvents(snapshot *MigrationSnapshot, assignments map[string]MigrationAssignmentRow) error {
	validEvents := map[string]bool{"proposed": true, "acknowledged": true, "starting": true, "running": true, "lease_renewed": true, "unknown": true, "stopped": true, "cancelled": true, "stop_requested": true}
	var previous int64
	histories := make(map[string]*migrationAssignmentHistory, len(assignments))
	for _, row := range snapshot.AssignmentEvents {
		if !validSequenceRow(row.Sequence, row.ID, row.OccurredAt) || row.Sequence <= previous || row.ActorID == "" || !validEvents[row.Event] || row.LeaseExpiresAt != "" && !validTimestamp(row.LeaseExpiresAt) {
			return migrationSnapshotCorrupt("invalid assignment event at sequence %d", row.Sequence)
		}
		previous = row.Sequence
		if _, exists := assignments[row.AssignmentID]; !exists {
			return migrationSnapshotCorrupt("assignment event %d references a missing assignment", row.Sequence)
		}
		history := histories[row.AssignmentID]
		if history == nil {
			history = &migrationAssignmentHistory{}
			histories[row.AssignmentID] = history
		}
		if err := history.apply(row); err != nil {
			return migrationSnapshotCorrupt("assignment %q has invalid event history at sequence %d: %v", row.AssignmentID, row.Sequence, err)
		}
	}
	for id, assignment := range assignments {
		history := histories[id]
		if history == nil || !history.proposed {
			return migrationSnapshotCorrupt("assignment %q is missing its proposed event", id)
		}
		if history.state != AssignmentState(assignment.State) || history.stopRequested != (assignment.StopRequestedAt != "") || history.leaseExpiresAt != assignment.LeaseExpiresAt {
			return migrationSnapshotCorrupt("assignment %q state disagrees with its latest event", id)
		}
		if history.stopRequestedAt != assignment.StopRequestedAt {
			return migrationSnapshotCorrupt("assignment %q stop request timestamp disagrees with its event", id)
		}
	}
	return nil
}

type migrationAssignmentHistory struct {
	state           AssignmentState
	proposed        bool
	stopRequested   bool
	stopRequestedAt string
	leaseExpiresAt  string
}

func (history *migrationAssignmentHistory) apply(event MigrationAssignmentEventRow) error {
	occurredAt, _ := time.Parse(time.RFC3339Nano, event.OccurredAt)
	leaseTime := time.Time{}
	if event.LeaseExpiresAt != "" {
		leaseTime, _ = time.Parse(time.RFC3339Nano, event.LeaseExpiresAt)
	}
	currentLease, _ := time.Parse(time.RFC3339Nano, history.leaseExpiresAt)
	switch event.Event {
	case "proposed":
		if history.proposed || history.state != "" || event.LeaseExpiresAt == "" || !leaseTime.After(occurredAt) {
			return errors.New("proposal must be the first event and carry a future lease")
		}
		history.proposed = true
		history.state = AssignmentProposed
		history.leaseExpiresAt = event.LeaseExpiresAt
	case "acknowledged":
		if history.state != AssignmentProposed || history.stopRequested || !occurredAt.Before(currentLease) || event.LeaseExpiresAt != "" {
			return errors.New("acknowledgment is not allowed from the current state")
		}
		history.state = AssignmentAcknowledged
	case "starting":
		if history.state != AssignmentAcknowledged || history.stopRequested || !occurredAt.Before(currentLease) || event.LeaseExpiresAt != "" {
			return errors.New("starting is not allowed from the current state")
		}
		history.state = AssignmentStarting
	case "running":
		if history.state != AssignmentStarting || history.stopRequested || !occurredAt.Before(currentLease) || event.LeaseExpiresAt != "" {
			return errors.New("running is not allowed from the current state")
		}
		history.state = AssignmentRunning
	case "lease_renewed":
		if history.state != AssignmentProposed && history.state != AssignmentAcknowledged && history.state != AssignmentStarting && history.state != AssignmentRunning || history.stopRequested || event.LeaseExpiresAt == "" || !occurredAt.Before(currentLease) || !leaseTime.After(currentLease) {
			return errors.New("lease renewal is not allowed or does not extend the current lease")
		}
		history.leaseExpiresAt = event.LeaseExpiresAt
	case "stop_requested":
		if history.state != AssignmentAcknowledged && history.state != AssignmentRunning || history.stopRequested || event.LeaseExpiresAt != "" {
			return errors.New("stop request is not allowed from the current state")
		}
		history.stopRequested = true
		history.stopRequestedAt = event.OccurredAt
	case "unknown":
		if history.state != AssignmentProposed && history.state != AssignmentAcknowledged && history.state != AssignmentStarting && history.state != AssignmentRunning || event.LeaseExpiresAt != "" {
			return errors.New("unknown transition is not allowed from the current state")
		}
		history.state = AssignmentUnknown
	case "stopped":
		if history.state != AssignmentProposed && history.state != AssignmentAcknowledged && history.state != AssignmentStarting && history.state != AssignmentRunning && history.state != AssignmentUnknown || event.LeaseExpiresAt != "" {
			return errors.New("confirmed stop is not allowed from the current state")
		}
		history.state = AssignmentStopped
	case "cancelled":
		if history.state != AssignmentProposed || history.stopRequested || event.LeaseExpiresAt != "" {
			return errors.New("cancellation is only valid for an unacknowledged proposal")
		}
		history.state = AssignmentStopped
	default:
		return errors.New("unknown assignment event")
	}
	return nil
}

func validateMigrationRecoveryDecisions(snapshot *MigrationSnapshot, nodes map[string]MigrationNodeRow) error {
	var previous int64
	for _, row := range snapshot.RecoveryDecisions {
		if !validSequenceRow(row.Sequence, row.ID, row.OccurredAt) || row.Sequence <= previous || row.AssignmentID == "" || row.FencingEpoch <= 0 || !validAgentRecoveryOutcome(row.Decision, row.ReasonCode) {
			return migrationSnapshotCorrupt("invalid recovery decision at sequence %d", row.Sequence)
		}
		previous = row.Sequence
		if _, exists := nodes[row.NodeID]; !exists {
			return migrationSnapshotCorrupt("recovery decision %d references a missing node", row.Sequence)
		}
	}
	return nil
}

func validSequenceRow(sequence int64, id, occurredAt string) bool {
	return sequence > 0 && id != "" && validTimestamp(occurredAt)
}
func validTimestamp(value string) bool {
	if value == "" {
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, value)
	return err == nil
}
func maxRevisionNumber(revisions map[int64]MigrationRevisionRow) int64 {
	var maximum int64
	for number := range revisions {
		if number > maximum {
			maximum = number
		}
	}
	return maximum
}
func migrationSnapshotCountsFor(snapshot *MigrationSnapshot) MigrationSnapshotCounts {
	return MigrationSnapshotCounts{Atoms: int64(len(snapshot.Atoms)), Revisions: int64(len(snapshot.Revisions)), AuditEvents: int64(len(snapshot.AuditEvents)), PolicyDecisions: int64(len(snapshot.PolicyDecisions)), Nodes: int64(len(snapshot.Nodes)), NodeAdminEvents: int64(len(snapshot.NodeAdminEvents)), Assignments: int64(len(snapshot.Assignments)), AssignmentEvents: int64(len(snapshot.AssignmentEvents)), RecoveryDecisions: int64(len(snapshot.RecoveryDecisions)), NodeOverlays: int64(len(snapshot.NodeOverlays)), BondEndpoints: int64(len(snapshot.BondEndpoints))}
}
func lastAuditSequence(rows []MigrationAuditEventRow) int64 {
	if len(rows) == 0 {
		return 0
	}
	return rows[len(rows)-1].Sequence
}
func lastPolicySequence(rows []MigrationPolicyDecisionRow) int64 {
	if len(rows) == 0 {
		return 0
	}
	return rows[len(rows)-1].Sequence
}
func lastNodeAdminSequence(rows []MigrationNodeAdminEventRow) int64 {
	if len(rows) == 0 {
		return 0
	}
	return rows[len(rows)-1].Sequence
}
func lastAssignmentEventSequence(rows []MigrationAssignmentEventRow) int64 {
	if len(rows) == 0 {
		return 0
	}
	return rows[len(rows)-1].Sequence
}
func lastRecoverySequence(rows []MigrationRecoveryDecisionRow) int64 {
	if len(rows) == 0 {
		return 0
	}
	return rows[len(rows)-1].Sequence
}
func migrationSnapshotCorrupt(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrMigrationSnapshotCorrupt, fmt.Sprintf(format, args...))
}
func migrationSnapshotQueryError(table string, err error) error {
	return fmt.Errorf("export migration snapshot %s: %w", table, err)
}
func migrationSnapshotRowsError(table string, rows *sql.Rows) error {
	if err := rows.Err(); err != nil {
		return migrationSnapshotQueryError(table, err)
	}
	return nil
}
func copyBytes(input []byte) []byte { return append([]byte(nil), input...) }

func migrationSnapshotDigest(snapshot *MigrationSnapshot) (string, error) {
	copy := *snapshot
	copy.Digest = ""
	encoded, err := json.Marshal(copy)
	if err != nil {
		return "", fmt.Errorf("encode canonical migration snapshot: %w", err)
	}
	digest := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

func equalNodeHeartbeat(left, right NodeHeartbeat) bool {
	leftJSON, leftErr := json.Marshal(left)
	rightJSON, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && string(leftJSON) == string(rightJSON)
}
