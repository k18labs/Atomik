package state

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/k18labs/atomik/internal/network"
)

var ErrNodeUnauthorized = errors.New("node is not approved for this certificate")

const MaxNodeCapabilities = 32

const (
	NodeStatusApproved = "approved"
	NodeStatusRevoked  = "revoked"
)

var nodeTokenPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

// NodeCapacity describes the resources available to the scheduler.
type NodeCapacity struct {
	CPUMilli    int64 `json:"cpu_milli"`
	MemoryBytes int64 `json:"memory_bytes"`
	PIDs        int64 `json:"pids"`
}

// NodeCapabilities describes the isolation, network, and memory modes a node supports.
type NodeCapabilities struct {
	SecretReferences              bool     `json:"secret_references,omitempty"`
	ArtifactSignatureVerification bool     `json:"artifact_signature_verification"`
	Isolation                     []string `json:"isolation,omitempty"`
	NetworkModes                  []string `json:"network_modes,omitempty"`
	MemoryModes                   []string `json:"memory_modes,omitempty"`
	StorageProviders              []string `json:"storage_providers,omitempty"`
	NetworkProviders              []string `json:"network_providers,omitempty"`
	BondEnforcement               bool     `json:"bond_enforcement,omitempty"`
	BondProtocols                 []string `json:"bond_protocols,omitempty"`
	MemoryProviders               []string `json:"memory_providers,omitempty"`
}

// NodeRegistration is the administrator-approved node identity.
type NodeRegistration struct {
	ID                     string `json:"id"`
	CertificateFingerprint string `json:"certificate_fingerprint"`
}

// NodeHeartbeat is the latest scheduler data reported by an approved node.
type NodeHeartbeat struct {
	OS            string            `json:"os"`
	Architecture  string            `json:"architecture"`
	Capacity      NodeCapacity      `json:"capacity"`
	Runtimes      []string          `json:"runtimes"`
	Labels        map[string]string `json:"labels,omitempty"`
	FailureDomain string            `json:"failure_domain,omitempty"`
	Capabilities  NodeCapabilities  `json:"capabilities"`
}

// NodeRecord combines its approved identity with current heartbeat data.
type NodeRecord struct {
	ID                     string            `json:"id"`
	CertificateFingerprint string            `json:"certificate_fingerprint"`
	Status                 string            `json:"status"`
	RegisteredAt           time.Time         `json:"registered_at"`
	RevokedAt              time.Time         `json:"revoked_at,omitempty"`
	OS                     string            `json:"os"`
	Architecture           string            `json:"architecture"`
	Capacity               NodeCapacity      `json:"capacity"`
	Runtimes               []string          `json:"runtimes"`
	Labels                 map[string]string `json:"labels,omitempty"`
	FailureDomain          string            `json:"failure_domain,omitempty"`
	Capabilities           NodeCapabilities  `json:"capabilities"`
	LastHeartbeat          time.Time         `json:"last_heartbeat,omitempty"`
	Heartbeat              *NodeHeartbeat    `json:"heartbeat,omitempty"`
}

// NodeAdminEvent records a successful administrator action on node enrollment.
type NodeAdminEvent struct {
	ID         string    `json:"id"`
	OccurredAt time.Time `json:"occurred_at"`
	ActorID    string    `json:"actor_id"`
	Action     string    `json:"action"`
	NodeID     string    `json:"node_id"`
}

// EnrolledNode is retained as an alias for callers using enrollment terminology.
type EnrolledNode = NodeRecord

func (s *Store) RegisterNode(ctx context.Context, registration NodeRegistration) (NodeRecord, error) {
	return s.registerNode(ctx, "", registration)
}

// RegisterNodeAudited atomically enrolls a node and records the administrator.
func (s *Store) RegisterNodeAudited(ctx context.Context, actorID string, registration NodeRegistration) (NodeRecord, error) {
	if err := validateAuditActor(actorID); err != nil {
		return NodeRecord{}, err
	}
	return s.registerNode(ctx, actorID, registration)
}

func (s *Store) registerNode(ctx context.Context, actorID string, registration NodeRegistration) (NodeRecord, error) {
	if err := validateNodeID(registration.ID); err != nil {
		return EnrolledNode{}, err
	}
	if err := validateFingerprint(registration.CertificateFingerprint); err != nil {
		return EnrolledNode{}, err
	}
	data, err := json.Marshal(NodeHeartbeat{})
	if err != nil {
		return EnrolledNode{}, fmt.Errorf("encode node registration: %w", err)
	}
	now := time.Now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return NodeRecord{}, fmt.Errorf("begin node enrollment: %w", err)
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO enrolled_nodes(id,certificate_fingerprint,status,registered_at,info_json) VALUES(?,?,?,?,?)`, registration.ID, registration.CertificateFingerprint, NodeStatusApproved, timestamp(now), data)
	if err != nil {
		if isUniqueViolation(err) {
			_ = tx.Rollback()
			var fingerprint string
			queryErr := s.db.QueryRowContext(ctx, `SELECT certificate_fingerprint FROM enrolled_nodes WHERE id=?`, registration.ID).Scan(&fingerprint)
			if queryErr == nil && fingerprint == registration.CertificateFingerprint {
				return s.GetNode(ctx, registration.ID)
			}
			return EnrolledNode{}, fmt.Errorf("%w: node ID or certificate fingerprint is already enrolled", ErrConflict)
		}
		return EnrolledNode{}, fmt.Errorf("insert node enrollment: %w", err)
	}
	if actorID != "" {
		if err := insertNodeAdminEvent(ctx, tx, actorID, "enroll", registration.ID); err != nil {
			return NodeRecord{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return NodeRecord{}, fmt.Errorf("commit node enrollment: %w", err)
	}
	return s.GetNode(ctx, registration.ID)
}

func (s *Store) GetNode(ctx context.Context, id string) (NodeRecord, error) {
	var node EnrolledNode
	var registeredAt, revokedAt, heartbeatAt string
	var infoJSON, heartbeatJSON []byte
	err := s.db.QueryRowContext(ctx, `SELECT id,certificate_fingerprint,status,registered_at,revoked_at,info_json,heartbeat_at,heartbeat_json FROM enrolled_nodes WHERE id=?`, id).Scan(&node.ID, &node.CertificateFingerprint, &node.Status, &registeredAt, &revokedAt, &infoJSON, &heartbeatAt, &heartbeatJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return EnrolledNode{}, fmt.Errorf("%w: node %s", ErrNotFound, id)
	}
	if err != nil {
		return EnrolledNode{}, fmt.Errorf("get node: %w", err)
	}
	node.RegisteredAt, err = time.Parse(time.RFC3339Nano, registeredAt)
	if err != nil {
		return EnrolledNode{}, fmt.Errorf("parse node registration time: %w", err)
	}
	if revokedAt != "" {
		node.RevokedAt, err = time.Parse(time.RFC3339Nano, revokedAt)
		if err != nil {
			return EnrolledNode{}, fmt.Errorf("parse node revocation time: %w", err)
		}
	}
	var info NodeHeartbeat
	if err := json.Unmarshal(infoJSON, &info); err != nil {
		return EnrolledNode{}, fmt.Errorf("decode node info: %w", err)
	}
	node.OS, node.Architecture, node.Capacity, node.Runtimes, node.Labels, node.FailureDomain, node.Capabilities = info.OS, info.Architecture, info.Capacity, info.Runtimes, info.Labels, info.FailureDomain, info.Capabilities
	if heartbeatAt != "" {
		node.LastHeartbeat, err = time.Parse(time.RFC3339Nano, heartbeatAt)
		if err != nil {
			return EnrolledNode{}, fmt.Errorf("parse node heartbeat time: %w", err)
		}
		var heartbeat NodeHeartbeat
		if err := json.Unmarshal(heartbeatJSON, &heartbeat); err != nil {
			return EnrolledNode{}, fmt.Errorf("decode node heartbeat: %w", err)
		}
		node.Heartbeat = &heartbeat
	}
	return node, nil
}

func (s *Store) ListNodes(ctx context.Context) ([]NodeRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM enrolled_nodes ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list nodes: %w", err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("read nodes: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close node list: %w", err)
	}
	nodes := make([]NodeRecord, 0, len(ids))
	for _, id := range ids {
		node, err := s.GetNode(ctx, id)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, node)
	}
	return nodes, nil
}

func (s *Store) RevokeNode(ctx context.Context, id string) error {
	return s.revokeNode(ctx, "", id)
}

// RevokeNodeAudited atomically revokes a node and records the administrator.
func (s *Store) RevokeNodeAudited(ctx context.Context, actorID, id string) error {
	if err := validateAuditActor(actorID); err != nil {
		return err
	}
	return s.revokeNode(ctx, actorID, id)
}

func (s *Store) revokeNode(ctx context.Context, actorID, id string) error {
	if err := validateNodeID(id); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin node revocation: %w", err)
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE enrolled_nodes SET status='revoked',revoked_at=? WHERE id=? AND status='approved'`, timestamp(time.Now().UTC()), id)
	if err != nil {
		return fmt.Errorf("revoke node: %w", err)
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 1 {
		if actorID != "" {
			if err := insertNodeAdminEvent(ctx, tx, actorID, "revoke", id); err != nil {
				return err
			}
		}
		return tx.Commit()
	}
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM enrolled_nodes WHERE id=?`, id).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: node %s", ErrNotFound, id)
	} else if err != nil {
		return err
	}
	return nil
}

func insertNodeAdminEvent(ctx context.Context, tx *sql.Tx, actorID, action, nodeID string) error {
	if action != "enroll" && action != "revoke" {
		return fmt.Errorf("%w: invalid node audit action", ErrInvalid)
	}
	id, err := newID()
	if err != nil {
		return fmt.Errorf("generate node audit ID: %w", err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO node_admin_events(id,occurred_at,actor_id,action,node_id) VALUES(?,?,?,?,?)`, id, timestamp(time.Now().UTC()), actorID, action, nodeID)
	if err != nil {
		return fmt.Errorf("append node admin event: %w", err)
	}
	return nil
}

func (s *Store) ListNodeAdminEvents(ctx context.Context, limit, offset int) ([]NodeAdminEvent, error) {
	if limit < 1 || limit > MaxPageLimit || offset < 0 {
		return nil, fmt.Errorf("%w: node audit page limit must be 1..%d and offset nonnegative", ErrInvalid, MaxPageLimit)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,occurred_at,actor_id,action,node_id FROM node_admin_events ORDER BY sequence DESC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("query node admin events: %w", err)
	}
	defer rows.Close()
	events := make([]NodeAdminEvent, 0, limit)
	for rows.Next() {
		var item NodeAdminEvent
		var occurredAt string
		if err := rows.Scan(&item.ID, &occurredAt, &item.ActorID, &item.Action, &item.NodeID); err != nil {
			return nil, fmt.Errorf("read node admin event: %w", err)
		}
		item.OccurredAt, err = time.Parse(time.RFC3339Nano, occurredAt)
		if err != nil {
			return nil, fmt.Errorf("parse node admin event time: %w", err)
		}
		events = append(events, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate node admin events: %w", err)
	}
	return events, nil
}

func (s *Store) RecordNodeHeartbeat(ctx context.Context, id, certificateFingerprint string, heartbeat NodeHeartbeat) (NodeRecord, error) {
	if err := validateNodeID(id); err != nil {
		return EnrolledNode{}, err
	}
	if err := validateFingerprint(certificateFingerprint); err != nil {
		return EnrolledNode{}, err
	}
	if err := validateNodeInfo(heartbeat); err != nil {
		return EnrolledNode{}, err
	}
	data, err := json.Marshal(heartbeat)
	if err != nil {
		return EnrolledNode{}, fmt.Errorf("encode node heartbeat: %w", err)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE enrolled_nodes SET heartbeat_at=?,heartbeat_json=?,info_json=? WHERE id=? AND certificate_fingerprint=? AND status='approved'`, timestamp(time.Now().UTC()), data, data, id, certificateFingerprint)
	if err != nil {
		return EnrolledNode{}, fmt.Errorf("record node heartbeat: %w", err)
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return EnrolledNode{}, err
	}
	if changed == 0 {
		return EnrolledNode{}, ErrNodeUnauthorized
	}
	return s.GetNode(ctx, id)
}

func validateNodeID(id string) error {
	if len(id) == 0 || len(id) > 128 || !nodeTokenPattern.MatchString(id) {
		return fmt.Errorf("%w: node ID must be 1..128 lowercase letters, digits, '.', '_' or '-'", ErrInvalid)
	}
	return nil
}
func validateFingerprint(value string) error {
	if len(value) != 64 || value != strings.ToLower(value) {
		return fmt.Errorf("%w: certificate fingerprint must be 64 lowercase hexadecimal characters", ErrInvalid)
	}
	if _, err := hex.DecodeString(value); err != nil {
		return fmt.Errorf("%w: certificate fingerprint must be 64 lowercase hexadecimal characters", ErrInvalid)
	}
	return nil
}
func validateNodeInfo(info NodeHeartbeat) error {
	if !validNodeToken(info.OS, 32) || !validNodeToken(info.Architecture, 32) {
		return fmt.Errorf("%w: node OS and architecture are required bounded tokens", ErrInvalid)
	}
	if info.Capacity.CPUMilli <= 0 || info.Capacity.CPUMilli > 1_000_000_000 || info.Capacity.MemoryBytes <= 0 || info.Capacity.MemoryBytes > 1<<60 {
		return fmt.Errorf("%w: node capacity is outside supported bounds", ErrInvalid)
	}
	if info.FailureDomain != "" && !validNodeToken(info.FailureDomain, 128) {
		return fmt.Errorf("%w: invalid failure domain", ErrInvalid)
	}
	if err := validateNodeList(info.Runtimes); err != nil {
		return err
	}
	if err := validateNodeList(info.Capabilities.Isolation); err != nil {
		return err
	}
	if err := validateNodeList(info.Capabilities.NetworkModes); err != nil {
		return err
	}
	if err := validateNodeList(info.Capabilities.MemoryModes); err != nil {
		return err
	}
	if err := validateNodeList(info.Capabilities.StorageProviders); err != nil {
		return err
	}
	if len(info.Capabilities.NetworkProviders) > MaxNodeCapabilities {
		return fmt.Errorf("%w: too many network provider capabilities", ErrInvalid)
	}
	for _, provider := range info.Capabilities.NetworkProviders {
		if provider != network.SupportedBondProviderVersion && !validNodeToken(provider, 64) {
			return fmt.Errorf("%w: unsupported network provider capability %q", ErrInvalid, provider)
		}
	}
	if err := validateNodeList(info.Capabilities.BondProtocols); err != nil {
		return err
	}
	if !info.Capabilities.BondEnforcement && len(info.Capabilities.BondProtocols) != 0 {
		return fmt.Errorf("%w: Bond protocols require advertised Bond enforcement", ErrInvalid)
	}
	for _, protocol := range info.Capabilities.BondProtocols {
		if protocol != "tcp" && protocol != "udp" {
			return fmt.Errorf("%w: unsupported Bond protocol %q", ErrInvalid, protocol)
		}
	}
	if err := validateNodeList(info.Capabilities.MemoryProviders); err != nil {
		return err
	}
	if info.Capacity.PIDs < 0 || info.Capacity.PIDs > 1_000_000_000 {
		return fmt.Errorf("%w: node PID capacity is outside supported bounds", ErrInvalid)
	}
	if len(info.Labels) > MaxNodeCapabilities {
		return fmt.Errorf("%w: too many node labels", ErrInvalid)
	}
	for key, value := range info.Labels {
		if !validNodeToken(key, 64) || len(value) > 256 || strings.ContainsAny(value, "\x00\r\n") {
			return fmt.Errorf("%w: invalid node label", ErrInvalid)
		}
	}
	return nil
}
func validateNodeList(values []string) error {
	if len(values) > MaxNodeCapabilities {
		return fmt.Errorf("%w: too many node capabilities or runtimes", ErrInvalid)
	}
	for _, value := range values {
		if !validNodeToken(value, 64) {
			return fmt.Errorf("%w: invalid node capability or runtime", ErrInvalid)
		}
	}
	return nil
}
func validNodeToken(value string, max int) bool {
	return len(value) > 0 && len(value) <= max && nodeTokenPattern.MatchString(value)
}
