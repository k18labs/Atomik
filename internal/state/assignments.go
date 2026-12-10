package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/network"
)

const (
	AssignmentProposed     AssignmentState = "proposed"
	AssignmentAcknowledged AssignmentState = "acknowledged"
	AssignmentStarting     AssignmentState = "starting"
	AssignmentRunning      AssignmentState = "running"
	AssignmentUnknown      AssignmentState = "unknown"
	AssignmentStopped      AssignmentState = "stopped"
	maxAssignmentLease                     = 24 * time.Hour
	maxHeartbeatFreshness                  = 24 * time.Hour
	maxAssignmentReplicas                  = 10000
)

var distributedArtifactDigest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
var ErrBondDestinationNotReady = errors.New("Bond destination is not ready")

func containsString(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func bondNetworkRequired(spec domain.AtomSpec) bool {
	return len(spec.Network.Bonds) > 0 || spec.Network.Required || spec.Security.NetworkRequired || spec.Network.Provider == network.SupportedBondProviderVersion || spec.Security.NetworkProvider == network.SupportedBondProviderVersion
}

type AssignmentState string

// AssignmentPlacement selects a target for one zero-based workload replica.
type AssignmentPlacement struct {
	Replica             int            `json:"replica"`
	NodeID              string         `json:"node_id"`
	ExpectedHeartbeat   *NodeHeartbeat `json:"-"`
	ExpectedHeartbeatAt time.Time      `json:"-"`
}

// AssignmentRecord is a node-bound execution intent guarded by a fencing epoch.
type AssignmentRecord struct {
	ID              string                 `json:"id"`
	AtomID          string                 `json:"atom_id"`
	Replica         int                    `json:"replica"`
	FencingEpoch    int64                  `json:"fencing_epoch"`
	Generation      int64                  `json:"generation"`
	NodeID          string                 `json:"node_id"`
	Reserved        domain.ResourceRequest `json:"reserved"`
	State           AssignmentState        `json:"state"`
	StopRequestedAt *time.Time             `json:"stop_requested_at,omitempty"`
	LeaseExpiresAt  time.Time              `json:"lease_expires_at"`
	CreatedAt       time.Time              `json:"created_at"`
	UpdatedAt       time.Time              `json:"updated_at"`
}

// AssignmentEvent is an immutable lifecycle or lease event for an assignment.
type AssignmentEvent struct {
	ID             string    `json:"id"`
	AssignmentID   string    `json:"assignment_id"`
	OccurredAt     time.Time `json:"occurred_at"`
	ActorID        string    `json:"actor_id"`
	Event          string    `json:"event"`
	LeaseExpiresAt time.Time `json:"lease_expires_at,omitempty"`
}

// CreateAssignmentSet atomically reserves capacity for a complete generation.
// Expired assignments remain reserved until the node confirms they are stopped.
func (s *Store) CreateAssignmentSet(ctx context.Context, actorID, atomID string, expectedGeneration int64, placements []AssignmentPlacement, maxHeartbeatAge, leaseDuration time.Duration) ([]AssignmentRecord, error) {
	if err := validateAuditActor(actorID); err != nil {
		return nil, err
	}
	if atomID == "" || expectedGeneration <= 0 || len(placements) == 0 || len(placements) > maxAssignmentReplicas || maxHeartbeatAge <= 0 || maxHeartbeatAge > maxHeartbeatFreshness || leaseDuration <= 0 || leaseDuration > maxAssignmentLease {
		return nil, fmt.Errorf("%w: invalid assignment set parameters", ErrInvalid)
	}
	now := time.Now().UTC()
	leaseExpiry := now.Add(leaseDuration)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin assignment set: %w", err)
	}
	defer tx.Rollback()
	atom, err := scanAtom(tx.QueryRowContext(ctx, atomSelect+` WHERE id=?`, atomID))
	if err != nil {
		return nil, err
	}
	if atom.Metadata.Generation != expectedGeneration {
		return nil, fmt.Errorf("%w: desired generation changed", ErrConflict)
	}
	if err := validateDistributedExecutionSpec(atom.Spec); err != nil {
		return nil, err
	}
	if _, err := validateBondDestinationsSQLite(ctx, tx, atom.Spec, now); err != nil {
		return nil, err
	}
	if atom.Spec.Suspended {
		return nil, fmt.Errorf("%w: suspended workload cannot receive assignments", ErrConflict)
	}
	if atom.Spec.Replicas != len(placements) {
		return nil, fmt.Errorf("%w: placement set must contain every desired replica", ErrInvalid)
	}
	if atom.Spec.Replicas > maxAssignmentReplicas {
		return nil, fmt.Errorf("%w: desired replica count exceeds assignment bound", ErrInvalid)
	}
	reservation := atom.Spec.Resources.SchedulingReservation()
	if reservation.CPUMilli < 0 || reservation.MemoryBytes < 0 || reservation.PIDs < 0 {
		return nil, fmt.Errorf("%w: negative resource reservation", ErrInvalid)
	}
	seen := make(map[int]struct{}, len(placements))
	for _, placement := range placements {
		if placement.Replica < 0 || placement.Replica >= atom.Spec.Replicas {
			return nil, fmt.Errorf("%w: replica index outside desired range", ErrInvalid)
		}
		if err := validateNodeID(placement.NodeID); err != nil {
			return nil, err
		}
		if _, exists := seen[placement.Replica]; exists {
			return nil, fmt.Errorf("%w: duplicate replica index", ErrInvalid)
		}
		seen[placement.Replica] = struct{}{}
	}
	capacity := make(map[string]NodeCapacity)
	used := make(map[string]NodeCapacity)
	for _, placement := range placements {
		if _, ok := capacity[placement.NodeID]; ok {
			continue
		}
		var status, heartbeatAt string
		var infoJSON []byte
		err := tx.QueryRowContext(ctx, `SELECT status,heartbeat_at,info_json FROM enrolled_nodes WHERE id=?`, placement.NodeID).Scan(&status, &heartbeatAt, &infoJSON)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && status != NodeStatusApproved) {
			return nil, fmt.Errorf("%w: target node %s is not approved", ErrConflict, placement.NodeID)
		}
		if err != nil {
			return nil, fmt.Errorf("read target node: %w", err)
		}
		if heartbeatAt == "" {
			return nil, fmt.Errorf("%w: target node %s has no heartbeat", ErrConflict, placement.NodeID)
		}
		heartbeatTime, err := time.Parse(time.RFC3339Nano, heartbeatAt)
		if err != nil {
			return nil, fmt.Errorf("parse target heartbeat time: %w", err)
		}
		heartbeatAge := now.Sub(heartbeatTime)
		if heartbeatAge < 0 || heartbeatAge > maxHeartbeatAge {
			return nil, fmt.Errorf("%w: target node %s heartbeat is stale", ErrConflict, placement.NodeID)
		}
		var heartbeat NodeHeartbeat
		if err := json.Unmarshal(infoJSON, &heartbeat); err != nil {
			return nil, fmt.Errorf("decode target node heartbeat: %w", err)
		}
		if bondNetworkRequired(atom.Spec) {
			if heartbeat.OS != "linux" || heartbeat.Architecture != "amd64" && heartbeat.Architecture != "arm64" || !containsString(heartbeat.Runtimes, string(domain.RuntimeNative)) {
				return nil, fmt.Errorf("%w: target node %s lacks the Linux native execution contract required for network enforcement", ErrConflict, placement.NodeID)
			}
			if !heartbeat.Capabilities.BondEnforcement || !containsString(heartbeat.Capabilities.NetworkProviders, network.SupportedBondProviderVersion) {
				return nil, fmt.Errorf("%w: target node %s does not advertise the required Bond provider", ErrConflict, placement.NodeID)
			}
			for _, bond := range atom.Spec.Network.Bonds {
				_, protocol, bondErr := bond.ValidateFor(atom.Spec.ServiceIdentity())
				if bondErr != nil || !containsString(heartbeat.Capabilities.BondProtocols, string(protocol)) {
					return nil, fmt.Errorf("%w: target node %s cannot enforce the requested Bond protocol", ErrConflict, placement.NodeID)
				}
			}
			if _, enrolled, overlayErr := getNodeOverlayTx(ctx, tx, placement.NodeID); overlayErr != nil {
				return nil, overlayErr
			} else if !enrolled {
				return nil, fmt.Errorf("%w: target node %s has no registered Bond overlay", ErrConflict, placement.NodeID)
			}
		}
		for _, candidate := range placements {
			if candidate.NodeID != placement.NodeID || candidate.ExpectedHeartbeat == nil && candidate.ExpectedHeartbeatAt.IsZero() {
				continue
			}
			if candidate.ExpectedHeartbeat == nil || candidate.ExpectedHeartbeatAt.IsZero() || !candidate.ExpectedHeartbeatAt.Equal(heartbeatTime) || !reflect.DeepEqual(*candidate.ExpectedHeartbeat, heartbeat) {
				return nil, fmt.Errorf("%w: target node %s heartbeat changed after scheduling", ErrConflict, placement.NodeID)
			}
		}
		capacity[placement.NodeID] = heartbeat.Capacity
		used[placement.NodeID], err = reservationUse(ctx, tx, placement.NodeID)
		if err != nil {
			return nil, err
		}
	}
	for _, placement := range placements {
		nodeCapacity := capacity[placement.NodeID]
		nodeUsed := used[placement.NodeID]
		if !fitsResource(nodeUsed.CPUMilli, reservation.CPUMilli, nodeCapacity.CPUMilli) || !fitsResource(nodeUsed.MemoryBytes, reservation.MemoryBytes, nodeCapacity.MemoryBytes) || !fitsResource(nodeUsed.PIDs, reservation.PIDs, nodeCapacity.PIDs) {
			return nil, fmt.Errorf("%w: insufficient capacity on node %s", ErrConflict, placement.NodeID)
		}
		used[placement.NodeID] = NodeCapacity{CPUMilli: nodeUsed.CPUMilli + reservation.CPUMilli, MemoryBytes: nodeUsed.MemoryBytes + reservation.MemoryBytes, PIDs: nodeUsed.PIDs + reservation.PIDs}
	}
	assignments := make([]AssignmentRecord, 0, len(placements))
	for _, placement := range placements {
		var epoch int64
		var previousState string
		err := tx.QueryRowContext(ctx, `SELECT fencing_epoch,state FROM assignments WHERE atom_id=? AND replica_index=? ORDER BY fencing_epoch DESC LIMIT 1`, atomID, placement.Replica).Scan(&epoch, &previousState)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("read replica fencing epoch: %w", err)
		}
		if err == nil && previousState != string(AssignmentStopped) {
			return nil, fmt.Errorf("%w: replica %d still has unresolved assignment state %s", ErrConflict, placement.Replica, previousState)
		}
		if epoch == int64(^uint64(0)>>1) {
			return nil, fmt.Errorf("%w: fencing epoch exhausted", ErrConflict)
		}
		epoch++
		id, err := newID()
		if err != nil {
			return nil, err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO assignments(id,atom_id,replica_index,fencing_epoch,generation,target_node_id,reserved_cpu_milli,reserved_memory_bytes,reserved_pids,state,lease_expires_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,'proposed',?,?,?)`, id, atomID, placement.Replica, epoch, expectedGeneration, placement.NodeID, reservation.CPUMilli, reservation.MemoryBytes, reservation.PIDs, timestamp(leaseExpiry), timestamp(now), timestamp(now))
		if err != nil {
			return nil, fmt.Errorf("insert proposed assignment: %w", err)
		}
		if err := appendAssignmentEvent(ctx, tx, id, actorID, "proposed", now, leaseExpiry); err != nil {
			return nil, err
		}
		assignments = append(assignments, AssignmentRecord{ID: id, AtomID: atomID, Replica: placement.Replica, FencingEpoch: epoch, Generation: expectedGeneration, NodeID: placement.NodeID, Reserved: reservation, State: AssignmentProposed, LeaseExpiresAt: leaseExpiry, CreatedAt: now, UpdatedAt: now})
	}
	if _, err := insertPolicyDecision(ctx, tx, actorID, PolicyAccepted, "placement_accepted", atomID); err != nil {
		return nil, err
	}
	if bondNetworkRequired(atom.Spec) {
		validUntil, err := validateBondDestinationsSQLite(ctx, tx, atom.Spec, time.Now().UTC())
		if err != nil {
			return nil, err
		}
		commitAt := time.Now().UTC()
		if !validUntil.IsZero() && !commitAt.Before(validUntil) {
			return nil, fmt.Errorf("%w: Bond endpoint lease expired at reservation commit: %w", ErrConflict, ErrBondDestinationNotReady)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit assignment set: %w", err)
	}
	return assignments, nil
}

func (s *Store) AcknowledgeAssignment(ctx context.Context, assignmentID, nodeID, fingerprint string, fencingEpoch int64) (AssignmentRecord, error) {
	return s.transitionAssignment(ctx, assignmentID, nodeID, fingerprint, fencingEpoch, AssignmentAcknowledged)
}

// RequestAssignmentStop records an authorized workload operator's stop intent.
// It leaves the assignment and its reservation unresolved until the node
// confirms that execution has stopped.
func (s *Store) RequestAssignmentStop(ctx context.Context, actorID, assignmentID string, fencingEpoch int64) (AssignmentRecord, error) {
	if err := validateAuditActor(actorID); err != nil {
		return AssignmentRecord{}, err
	}
	if assignmentID == "" || fencingEpoch <= 0 {
		return AssignmentRecord{}, fmt.Errorf("%w: invalid assignment identity or epoch", ErrInvalid)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AssignmentRecord{}, fmt.Errorf("begin assignment stop request: %w", err)
	}
	defer tx.Rollback()
	item, err := scanAssignment(tx.QueryRowContext(ctx, assignmentSelect+` WHERE id=?`, assignmentID))
	if err != nil {
		return AssignmentRecord{}, err
	}
	if item.FencingEpoch != fencingEpoch {
		return AssignmentRecord{}, fmt.Errorf("%w: assignment fencing epoch mismatch", ErrConflict)
	}
	if item.State != AssignmentAcknowledged && item.State != AssignmentRunning {
		return AssignmentRecord{}, fmt.Errorf("%w: assignments can be stopped only before start or after running is confirmed", ErrConflict)
	}
	if item.StopRequestedAt != nil {
		return item, nil
	}
	now := time.Now().UTC()
	result, err := tx.ExecContext(ctx, `UPDATE assignments SET stop_requested_at=?,updated_at=? WHERE id=? AND fencing_epoch=? AND state IN ('acknowledged','running') AND stop_requested_at=''`, timestamp(now), timestamp(now), item.ID, item.FencingEpoch)
	if err != nil {
		return AssignmentRecord{}, fmt.Errorf("persist assignment stop request: %w", err)
	}
	if changed, err := result.RowsAffected(); err != nil {
		return AssignmentRecord{}, fmt.Errorf("verify assignment stop request: %w", err)
	} else if changed != 1 {
		return AssignmentRecord{}, fmt.Errorf("%w: assignment changed before stop request", ErrConflict)
	}
	if err := appendAssignmentEvent(ctx, tx, item.ID, actorID, "stop_requested", now, time.Time{}); err != nil {
		return AssignmentRecord{}, err
	}
	item.StopRequestedAt, item.UpdatedAt = &now, now
	if err := tx.Commit(); err != nil {
		return AssignmentRecord{}, fmt.Errorf("commit assignment stop request: %w", err)
	}
	return item, nil
}

func validateDistributedExecutionSpec(spec domain.AtomSpec) error {
	if spec.Digest == "" || !distributedArtifactDigest.MatchString(spec.Digest) {
		return fmt.Errorf("%w: distributed assignments require an immutable sha256 artifact digest", ErrInvalid)
	}
	selectedNetworkProvider := spec.Network.Provider
	if selectedNetworkProvider == "" {
		selectedNetworkProvider = spec.Security.NetworkProvider
	}
	if len(spec.Volumes) != 0 || spec.Runtime != domain.RuntimeNative || spec.Security.Isolation != domain.IsolationTrusted || spec.Security.Privileged || spec.Security.VerifySignature || spec.Resources.Limits != nil ||
		spec.Security.MemoryProvider != "" || spec.Security.MemoryProfile != "" || spec.Security.MemoryRequired || spec.Security.NetworkProvider != "" && spec.Security.NetworkProvider != network.SupportedBondProviderVersion ||
		spec.Network.Provider != "" && spec.Network.Provider != network.SupportedBondProviderVersion || spec.Network.Network != "" || spec.Network.Required && selectedNetworkProvider != network.SupportedBondProviderVersion || spec.Security.NetworkRequired && selectedNetworkProvider != network.SupportedBondProviderVersion || spec.Network.Public || len(spec.Network.Bonds) != 0 && selectedNetworkProvider != network.SupportedBondProviderVersion || len(spec.Security.AllowedProviders) != 0 {
		return fmt.Errorf("%w: distributed agents currently support only native trusted workloads without hard limits, signature checks, or external policy providers", ErrInvalid)
	}
	return nil
}

func validateBondDestinationsSQLite(ctx context.Context, tx *sql.Tx, spec domain.AtomSpec, now time.Time) (time.Time, error) {
	if len(spec.Network.Bonds) == 0 {
		return time.Time{}, nil
	}
	required := make(map[domain.ServiceIdentity]struct{}, len(spec.Network.Bonds))
	for _, bond := range spec.Network.Bonds {
		destination, _, bondErr := bond.ValidateFor(spec.ServiceIdentity())
		if bondErr != nil {
			return time.Time{}, fmt.Errorf("%w: invalid Bond destination", ErrInvalid)
		}
		required[destination] = struct{}{}
	}
	rows, err := tx.QueryContext(ctx, `SELECT e.assignment_id,e.endpoint_json,a.id,a.atom_id,a.generation,a.replica_index,a.fencing_epoch,a.target_node_id,a.state,a.stop_requested_at,a.lease_expires_at,n.status FROM bond_assignment_endpoints e JOIN assignments a ON a.id=e.assignment_id JOIN enrolled_nodes n ON n.id=e.node_id WHERE e.ready=1 ORDER BY e.atom_id,e.replica_index`)
	if err != nil {
		return time.Time{}, fmt.Errorf("read live Bond destinations: %w", err)
	}
	defer rows.Close()
	found := make(map[domain.ServiceIdentity]bool, len(required))
	validUntil := time.Time{}
	for rows.Next() {
		var raw []byte
		var endpointAssignment, assignmentID, atomID, nodeID, assignmentState, stopAt, leaseRaw, nodeStatus string
		var generation, epoch int64
		var replica int
		if err := rows.Scan(&endpointAssignment, &raw, &assignmentID, &atomID, &generation, &replica, &epoch, &nodeID, &assignmentState, &stopAt, &leaseRaw, &nodeStatus); err != nil {
			return time.Time{}, err
		}
		var record EndpointRecord
		if err := json.Unmarshal(raw, &record); err != nil {
			return time.Time{}, fmt.Errorf("decode Bond destination endpoint: %w", err)
		}
		if endpointAssignment != assignmentID || nodeStatus != NodeStatusApproved || assignmentState != string(AssignmentRunning) || stopAt != "" {
			continue
		}
		lease, err := parseAssignmentLease(leaseRaw)
		if err != nil {
			return time.Time{}, err
		}
		identity := record.Endpoint.Identity
		if !now.Before(lease) || identity.AssignmentID != assignmentID || identity.AtomID != atomID || identity.Generation != generation || identity.Replica != replica || identity.FencingEpoch != epoch || record.Endpoint.NodeID != nodeID || !record.Ready || record.State != EndpointReady || record.Evidence == nil || record.ValidUntil.IsZero() || !now.Before(record.ValidUntil) {
			continue
		}
		if err := record.Evidence.ValidateFor(identity); err != nil || record.Evidence.ProviderVersion != network.SupportedBondProviderVersion || record.Evidence.OverlayAddress != record.Endpoint.OverlayAddress || record.Evidence.VerifiedAt.After(now.Add(network.ProviderClockSkewTolerance)) {
			continue
		}
		service, err := atomServiceAtRevision(ctx, tx, atomID, generation)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return time.Time{}, err
		}
		if service != record.Endpoint.Service {
			continue
		}
		overlay, enrolled, err := getNodeOverlayTx(ctx, tx, nodeID)
		if err != nil {
			return time.Time{}, err
		}
		if !enrolled || !addressInOverlay(overlay.OverlayCIDR, record.Endpoint.OverlayAddress) {
			continue
		}
		if _, ok := required[service]; ok {
			found[service] = true
			validUntil = earlierBoundary(validUntil, record.ValidUntil)
			validUntil = earlierBoundary(validUntil, lease)
		}
	}
	if err := rows.Err(); err != nil {
		return time.Time{}, err
	}
	for service := range required {
		if !found[service] {
			return time.Time{}, fmt.Errorf("%w: required Bond destination %s has no live provider-evidenced ready endpoint: %w", ErrConflict, service, ErrBondDestinationNotReady)
		}
	}
	return validUntil, nil
}

func (s *Store) MarkAssignmentUnknown(ctx context.Context, actorID, assignmentID string, fencingEpoch int64) (AssignmentRecord, error) {
	if err := validateAuditActor(actorID); err != nil {
		return AssignmentRecord{}, err
	}
	if assignmentID == "" || fencingEpoch <= 0 {
		return AssignmentRecord{}, fmt.Errorf("%w: invalid assignment identity or epoch", ErrInvalid)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AssignmentRecord{}, fmt.Errorf("begin unknown assignment transition: %w", err)
	}
	defer tx.Rollback()
	item, err := scanAssignment(tx.QueryRowContext(ctx, assignmentSelect+` WHERE id=?`, assignmentID))
	if err != nil {
		return AssignmentRecord{}, err
	}
	if item.FencingEpoch != fencingEpoch {
		return AssignmentRecord{}, fmt.Errorf("%w: assignment fencing epoch mismatch", ErrConflict)
	}
	if item.State == AssignmentUnknown {
		return item, nil
	}
	if item.State != AssignmentProposed && item.State != AssignmentAcknowledged && item.State != AssignmentStarting && item.State != AssignmentRunning {
		return AssignmentRecord{}, fmt.Errorf("%w: cannot mark assignment unknown from state %s", ErrConflict, item.State)
	}
	now := time.Now().UTC()
	if err := writeAssignmentState(ctx, tx, item.ID, AssignmentUnknown, now); err != nil {
		return AssignmentRecord{}, err
	}
	if err := appendAssignmentEvent(ctx, tx, item.ID, actorID, string(AssignmentUnknown), now, time.Time{}); err != nil {
		return AssignmentRecord{}, err
	}
	item.State, item.UpdatedAt = AssignmentUnknown, now
	if err := tx.Commit(); err != nil {
		return AssignmentRecord{}, fmt.Errorf("commit unknown assignment transition: %w", err)
	}
	return item, nil
}

// CancelProposedAssignment cancels an assignment only while the agent has not
// acknowledged it. Agents must treat ACK as the permission boundary for work.
func (s *Store) CancelProposedAssignment(ctx context.Context, actorID, assignmentID string, fencingEpoch int64) (AssignmentRecord, error) {
	if err := validateAuditActor(actorID); err != nil {
		return AssignmentRecord{}, err
	}
	if assignmentID == "" || fencingEpoch <= 0 {
		return AssignmentRecord{}, fmt.Errorf("%w: invalid assignment identity or epoch", ErrInvalid)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AssignmentRecord{}, fmt.Errorf("begin assignment cancellation: %w", err)
	}
	defer tx.Rollback()
	item, err := scanAssignment(tx.QueryRowContext(ctx, assignmentSelect+` WHERE id=?`, assignmentID))
	if err != nil {
		return AssignmentRecord{}, err
	}
	if item.FencingEpoch != fencingEpoch {
		return AssignmentRecord{}, fmt.Errorf("%w: assignment fencing epoch mismatch", ErrConflict)
	}
	if item.State == AssignmentStopped {
		return item, nil
	}
	if item.State != AssignmentProposed {
		return AssignmentRecord{}, fmt.Errorf("%w: only unacknowledged proposals can be cancelled", ErrConflict)
	}
	now := time.Now().UTC()
	if err := writeAssignmentState(ctx, tx, item.ID, AssignmentStopped, now); err != nil {
		return AssignmentRecord{}, err
	}
	if err := appendAssignmentEvent(ctx, tx, item.ID, actorID, "cancelled", now, time.Time{}); err != nil {
		return AssignmentRecord{}, err
	}
	item.State, item.UpdatedAt = AssignmentStopped, now
	if err := tx.Commit(); err != nil {
		return AssignmentRecord{}, fmt.Errorf("commit assignment cancellation: %w", err)
	}
	return item, nil
}

func (s *Store) MarkAssignmentStopped(ctx context.Context, assignmentID, nodeID, fingerprint string, fencingEpoch int64) (AssignmentRecord, error) {
	return s.transitionAssignment(ctx, assignmentID, nodeID, fingerprint, fencingEpoch, AssignmentStopped)
}

// MarkAssignmentStarting atomically claims the launch boundary. An accepted
// operator stop on an acknowledged assignment wins this transaction and
// prevents the process from starting; a stop request cannot be accepted after
// the claim until the node reports the process running.
func (s *Store) MarkAssignmentStarting(ctx context.Context, assignmentID, nodeID, fingerprint string, fencingEpoch int64) (AssignmentRecord, error) {
	return s.transitionAssignment(ctx, assignmentID, nodeID, fingerprint, fencingEpoch, AssignmentStarting)
}

// MarkAssignmentStarted records that the process has been launched. If this
// call fails, the agent retains its process handle and retries without starting
// a duplicate process.
func (s *Store) MarkAssignmentStarted(ctx context.Context, assignmentID, nodeID, fingerprint string, fencingEpoch int64) (AssignmentRecord, error) {
	return s.transitionAssignment(ctx, assignmentID, nodeID, fingerprint, fencingEpoch, AssignmentRunning)
}

func (s *Store) transitionAssignment(ctx context.Context, assignmentID, nodeID, fingerprint string, fencingEpoch int64, target AssignmentState) (AssignmentRecord, error) {
	if assignmentID == "" || fencingEpoch <= 0 {
		return AssignmentRecord{}, fmt.Errorf("%w: invalid assignment identity or epoch", ErrInvalid)
	}
	if err := validateNodeID(nodeID); err != nil {
		return AssignmentRecord{}, err
	}
	if err := validateFingerprint(fingerprint); err != nil {
		return AssignmentRecord{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AssignmentRecord{}, fmt.Errorf("begin assignment transition: %w", err)
	}
	defer tx.Rollback()
	item, err := scanAssignment(tx.QueryRowContext(ctx, assignmentSelect+` WHERE id=?`, assignmentID))
	if err != nil {
		return AssignmentRecord{}, err
	}
	if item.FencingEpoch != fencingEpoch || item.NodeID != nodeID {
		return AssignmentRecord{}, fmt.Errorf("%w: assignment fencing identity mismatch", ErrConflict)
	}
	if err := verifyAssignmentNode(ctx, tx, nodeID, fingerprint); err != nil {
		return AssignmentRecord{}, err
	}
	if target == AssignmentAcknowledged || target == AssignmentStarting || target == AssignmentRunning {
		if !time.Now().UTC().Before(item.LeaseExpiresAt) {
			return AssignmentRecord{}, fmt.Errorf("%w: assignment lease expired", ErrConflict)
		}
	}
	if item.State == target {
		return item, nil
	}
	if target == AssignmentAcknowledged {
		if item.State != AssignmentProposed {
			return AssignmentRecord{}, fmt.Errorf("%w: cannot acknowledge assignment in state %s", ErrConflict, item.State)
		}
	} else if target == AssignmentStarting {
		if item.State != AssignmentAcknowledged || item.StopRequestedAt != nil {
			return AssignmentRecord{}, fmt.Errorf("%w: assignment is not eligible to start", ErrConflict)
		}
	} else if target == AssignmentRunning {
		if item.State != AssignmentStarting {
			return AssignmentRecord{}, fmt.Errorf("%w: assignment is not in the starting state", ErrConflict)
		}
	} else if target == AssignmentUnknown {
		if item.State != AssignmentProposed && item.State != AssignmentAcknowledged && item.State != AssignmentStarting && item.State != AssignmentRunning {
			return AssignmentRecord{}, fmt.Errorf("%w: cannot mark assignment unknown from state %s", ErrConflict, item.State)
		}
	} else if target == AssignmentStopped {
		if item.State == AssignmentStopped {
			return item, nil
		}
	} else {
		return AssignmentRecord{}, fmt.Errorf("%w: unsupported assignment transition", ErrInvalid)
	}
	now := time.Now().UTC()
	if err := writeAssignmentState(ctx, tx, item.ID, target, now); err != nil {
		return AssignmentRecord{}, err
	}
	if err := appendAssignmentEvent(ctx, tx, item.ID, "node:"+nodeID, string(target), now, time.Time{}); err != nil {
		return AssignmentRecord{}, err
	}
	item.State, item.UpdatedAt = target, now
	if err := tx.Commit(); err != nil {
		return AssignmentRecord{}, fmt.Errorf("commit assignment transition: %w", err)
	}
	return item, nil
}

func (s *Store) RenewAssignmentLease(ctx context.Context, assignmentID, nodeID, fingerprint string, fencingEpoch int64, leaseDuration time.Duration) (AssignmentRecord, error) {
	if leaseDuration <= 0 || leaseDuration > maxAssignmentLease {
		return AssignmentRecord{}, fmt.Errorf("%w: lease duration must be within 24 hours", ErrInvalid)
	}
	if assignmentID == "" || fencingEpoch <= 0 {
		return AssignmentRecord{}, fmt.Errorf("%w: invalid assignment identity or epoch", ErrInvalid)
	}
	if err := validateNodeID(nodeID); err != nil {
		return AssignmentRecord{}, err
	}
	if err := validateFingerprint(fingerprint); err != nil {
		return AssignmentRecord{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AssignmentRecord{}, fmt.Errorf("begin lease renewal: %w", err)
	}
	defer tx.Rollback()
	item, err := scanAssignment(tx.QueryRowContext(ctx, assignmentSelect+` WHERE id=?`, assignmentID))
	if err != nil {
		return AssignmentRecord{}, err
	}
	if item.FencingEpoch != fencingEpoch || item.NodeID != nodeID {
		return AssignmentRecord{}, fmt.Errorf("%w: assignment fencing identity mismatch", ErrConflict)
	}
	if err := verifyAssignmentNode(ctx, tx, nodeID, fingerprint); err != nil {
		return AssignmentRecord{}, err
	}
	if (item.State != AssignmentProposed && item.State != AssignmentAcknowledged && item.State != AssignmentStarting && item.State != AssignmentRunning) || item.StopRequestedAt != nil || !time.Now().UTC().Before(item.LeaseExpiresAt) {
		return AssignmentRecord{}, fmt.Errorf("%w: assignment is not eligible for lease renewal", ErrConflict)
	}
	now := time.Now().UTC()
	expires := now.Add(leaseDuration)
	if !expires.After(item.LeaseExpiresAt) {
		return AssignmentRecord{}, fmt.Errorf("%w: lease renewal must extend the current expiry", ErrInvalid)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE assignments SET lease_expires_at=?,updated_at=? WHERE id=? AND fencing_epoch=? AND state IN ('proposed','acknowledged','starting','running') AND stop_requested_at=''`, timestamp(expires), timestamp(now), item.ID, item.FencingEpoch); err != nil {
		return AssignmentRecord{}, fmt.Errorf("renew assignment lease: %w", err)
	}
	if err := appendAssignmentEvent(ctx, tx, item.ID, "node:"+nodeID, "lease_renewed", now, expires); err != nil {
		return AssignmentRecord{}, err
	}
	item.LeaseExpiresAt, item.UpdatedAt = expires, now
	if err := tx.Commit(); err != nil {
		return AssignmentRecord{}, fmt.Errorf("commit lease renewal: %w", err)
	}
	return item, nil
}

func (s *Store) GetAssignment(ctx context.Context, assignmentID string) (AssignmentRecord, error) {
	return scanAssignment(s.db.QueryRowContext(ctx, assignmentSelect+` WHERE id=?`, assignmentID))
}

func (s *Store) ListAssignments(ctx context.Context, atomID string, limit, offset int) ([]AssignmentRecord, error) {
	if atomID == "" || limit < 1 || limit > MaxPageLimit || offset < 0 {
		return nil, fmt.Errorf("%w: assignment page requires an atom ID, limit 1..%d, and nonnegative offset", ErrInvalid, MaxPageLimit)
	}
	rows, err := s.db.QueryContext(ctx, assignmentSelect+` WHERE atom_id=? ORDER BY replica_index,fencing_epoch LIMIT ? OFFSET ?`, atomID, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list assignments: %w", err)
	}
	defer rows.Close()
	items := make([]AssignmentRecord, 0, limit)
	for rows.Next() {
		item, err := scanAssignment(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read assignments: %w", err)
	}
	return items, nil
}

// ListAssignmentsForNode returns unresolved reservations, including expired
// leases and unknown execution states. Only explicit stopped confirmations
// remove an assignment from this capacity-planning view.
func (s *Store) ListAssignmentsForNode(ctx context.Context, nodeID string, limit, offset int) ([]AssignmentRecord, error) {
	if err := validateNodeID(nodeID); err != nil {
		return nil, err
	}
	if limit < 1 || limit > MaxPageLimit || offset < 0 {
		return nil, fmt.Errorf("%w: assignment page limit must be 1..%d and offset nonnegative", ErrInvalid, MaxPageLimit)
	}
	rows, err := s.db.QueryContext(ctx, assignmentSelect+` WHERE target_node_id=? AND state!='stopped' ORDER BY lease_expires_at,atom_id,replica_index LIMIT ? OFFSET ?`, nodeID, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list node assignments: %w", err)
	}
	defer rows.Close()
	items := make([]AssignmentRecord, 0, limit)
	for rows.Next() {
		item, err := scanAssignment(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read node assignments: %w", err)
	}
	return items, nil
}

func (s *Store) ListAssignmentEvents(ctx context.Context, assignmentID string, limit, offset int) ([]AssignmentEvent, error) {
	if assignmentID == "" || limit < 1 || limit > MaxPageLimit || offset < 0 {
		return nil, fmt.Errorf("%w: assignment event page requires an assignment ID, limit 1..%d, and nonnegative offset", ErrInvalid, MaxPageLimit)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,assignment_id,occurred_at,actor_id,event,lease_expires_at FROM assignment_events WHERE assignment_id=? ORDER BY sequence LIMIT ? OFFSET ?`, assignmentID, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list assignment events: %w", err)
	}
	defer rows.Close()
	events := make([]AssignmentEvent, 0, limit)
	for rows.Next() {
		var event AssignmentEvent
		var occurredAt, leaseExpiry string
		if err := rows.Scan(&event.ID, &event.AssignmentID, &occurredAt, &event.ActorID, &event.Event, &leaseExpiry); err != nil {
			return nil, fmt.Errorf("read assignment event: %w", err)
		}
		var parseErr error
		if event.OccurredAt, parseErr = time.Parse(time.RFC3339Nano, occurredAt); parseErr != nil {
			return nil, fmt.Errorf("parse assignment event time: %w", parseErr)
		}
		if leaseExpiry != "" {
			if event.LeaseExpiresAt, parseErr = time.Parse(time.RFC3339Nano, leaseExpiry); parseErr != nil {
				return nil, fmt.Errorf("parse assignment event lease: %w", parseErr)
			}
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate assignment events: %w", err)
	}
	return events, nil
}

const assignmentSelect = `SELECT id,atom_id,replica_index,fencing_epoch,generation,target_node_id,reserved_cpu_milli,reserved_memory_bytes,reserved_pids,state,stop_requested_at,lease_expires_at,created_at,updated_at FROM assignments`

type assignmentScanner interface{ Scan(...any) error }

func scanAssignment(row assignmentScanner) (AssignmentRecord, error) {
	var item AssignmentRecord
	var replica int64
	var state, stopRequested, expires, created, updated string
	err := row.Scan(&item.ID, &item.AtomID, &replica, &item.FencingEpoch, &item.Generation, &item.NodeID, &item.Reserved.CPUMilli, &item.Reserved.MemoryBytes, &item.Reserved.PIDs, &state, &stopRequested, &expires, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return AssignmentRecord{}, fmt.Errorf("%w: assignment", ErrNotFound)
	}
	if err != nil {
		return AssignmentRecord{}, fmt.Errorf("read assignment: %w", err)
	}
	item.Replica, item.State = int(replica), AssignmentState(state)
	var parseErr error
	if stopRequested != "" {
		var stopRequestedAt time.Time
		if stopRequestedAt, parseErr = time.Parse(time.RFC3339Nano, stopRequested); parseErr != nil {
			return AssignmentRecord{}, fmt.Errorf("parse assignment stop request time: %w", parseErr)
		}
		item.StopRequestedAt = &stopRequestedAt
	}
	if item.LeaseExpiresAt, parseErr = time.Parse(time.RFC3339Nano, expires); parseErr != nil {
		return AssignmentRecord{}, fmt.Errorf("parse assignment lease: %w", parseErr)
	}
	if item.CreatedAt, parseErr = time.Parse(time.RFC3339Nano, created); parseErr != nil {
		return AssignmentRecord{}, fmt.Errorf("parse assignment creation time: %w", parseErr)
	}
	if item.UpdatedAt, parseErr = time.Parse(time.RFC3339Nano, updated); parseErr != nil {
		return AssignmentRecord{}, fmt.Errorf("parse assignment update time: %w", parseErr)
	}
	return item, nil
}

func reservationUse(ctx context.Context, tx *sql.Tx, nodeID string) (NodeCapacity, error) {
	rows, err := tx.QueryContext(ctx, `SELECT reserved_cpu_milli,reserved_memory_bytes,reserved_pids FROM assignments WHERE target_node_id=? AND state!='stopped'`, nodeID)
	if err != nil {
		return NodeCapacity{}, fmt.Errorf("read existing reservations: %w", err)
	}
	defer rows.Close()
	var used NodeCapacity
	for rows.Next() {
		var cpu, memory, pids int64
		if err := rows.Scan(&cpu, &memory, &pids); err != nil {
			return NodeCapacity{}, err
		}
		var ok bool
		if used.CPUMilli, ok = addCapacity(used.CPUMilli, cpu); !ok {
			return NodeCapacity{}, fmt.Errorf("%w: existing CPU reservation overflow", ErrConflict)
		}
		if used.MemoryBytes, ok = addCapacity(used.MemoryBytes, memory); !ok {
			return NodeCapacity{}, fmt.Errorf("%w: existing memory reservation overflow", ErrConflict)
		}
		if used.PIDs, ok = addCapacity(used.PIDs, pids); !ok {
			return NodeCapacity{}, fmt.Errorf("%w: existing PID reservation overflow", ErrConflict)
		}
	}
	if err := rows.Err(); err != nil {
		return NodeCapacity{}, fmt.Errorf("iterate existing reservations: %w", err)
	}
	return used, nil
}

func addCapacity(current, add int64) (int64, bool) {
	if add < 0 || current > int64(^uint64(0)>>1)-add {
		return 0, false
	}
	return current + add, true
}
func fitsResource(used, requested, capacity int64) bool {
	return used >= 0 && requested >= 0 && capacity >= 0 && used <= capacity && requested <= capacity-used
}

func verifyAssignmentNode(ctx context.Context, tx *sql.Tx, nodeID, fingerprint string) error {
	var stored, status string
	err := tx.QueryRowContext(ctx, `SELECT certificate_fingerprint,status FROM enrolled_nodes WHERE id=?`, nodeID).Scan(&stored, &status)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (stored != fingerprint || status != NodeStatusApproved) {
		return ErrNodeUnauthorized
	}
	if err != nil {
		return fmt.Errorf("verify assignment node: %w", err)
	}
	return nil
}

func writeAssignmentState(ctx context.Context, tx *sql.Tx, id string, state AssignmentState, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `UPDATE assignments SET state=?,updated_at=? WHERE id=?`, string(state), timestamp(now), id); err != nil {
		return fmt.Errorf("update assignment state: %w", err)
	}
	return nil
}

func appendAssignmentEvent(ctx context.Context, tx *sql.Tx, assignmentID, actorID, event string, now, leaseExpiry time.Time) error {
	id, err := newID()
	if err != nil {
		return fmt.Errorf("generate assignment event ID: %w", err)
	}
	lease := ""
	if !leaseExpiry.IsZero() {
		lease = timestamp(leaseExpiry)
	}
	if len(actorID) == 0 || len(actorID) > 160 {
		return fmt.Errorf("%w: assignment event actor exceeds bounds", ErrInvalid)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO assignment_events(id,assignment_id,occurred_at,actor_id,event,lease_expires_at) VALUES(?,?,?,?,?,?)`, id, assignmentID, timestamp(now), actorID, event, lease); err != nil {
		return fmt.Errorf("append assignment event: %w", err)
	}
	return nil
}
