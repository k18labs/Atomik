// Package state persists Atomik desired state and immutable revisions in SQLite.
package state

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	_ "modernc.org/sqlite"
)

var (
	ErrNotFound      = errors.New("atom not found")
	ErrConflict      = errors.New("resource version or generation conflict")
	ErrAlreadyExists = errors.New("atom already exists")
	ErrInvalid       = errors.New("invalid state operation")
)

// CurrentSchemaVersion is the current SQLite migration version.
const CurrentSchemaVersion = 12

const schemaVersion = CurrentSchemaVersion
const MaxPageLimit = 500

// Store is a durable, single-writer SQLite store. One open connection ensures
// that SQLite pragmas and transaction ordering are consistent for this process.
type Store struct {
	db          *sql.DB
	cleanupPath string
}

func Open(path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: database path is empty", ErrInvalid)
	}
	if strings.HasPrefix(path, "file:") {
		return nil, fmt.Errorf("%w: SQLite URI paths are not supported; provide a filesystem path or :memory:", ErrInvalid)
	}
	if path != ":memory:" {
		abs, err := filepath.Abs(path)
		if err != nil {
			return nil, fmt.Errorf("resolve database path: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
			return nil, fmt.Errorf("create database directory: %w", err)
		}
		path, err = secureDatabaseFile(abs)
		if err != nil {
			return nil, err
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	s := &Store{db: db}
	if err := s.configure(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) configure(ctx context.Context) error {
	for _, q := range []string{"PRAGMA busy_timeout = 5000", "PRAGMA foreign_keys = ON", "PRAGMA journal_mode = WAL", "PRAGMA synchronous = FULL"} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("configure sqlite (%s): %w", q, err)
		}
	}
	return nil
}

func (s *Store) migrate(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin schema migration: %w", err)
	}
	defer tx.Rollback()
	statements := []string{
		`CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS atoms (
			id TEXT PRIMARY KEY,
			namespace TEXT NOT NULL,
			name TEXT NOT NULL,
			generation INTEGER NOT NULL CHECK (generation > 0),
			resource_version INTEGER NOT NULL CHECK (resource_version > 0),
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			spec_json BLOB NOT NULL,
			status_json BLOB NOT NULL,
			UNIQUE(namespace, name)
		)`,
		`CREATE INDEX IF NOT EXISTS atoms_namespace_name ON atoms(namespace, name)`,
		`CREATE TABLE IF NOT EXISTS revisions (
			id TEXT PRIMARY KEY,
			atom_id TEXT NOT NULL REFERENCES atoms(id) ON DELETE RESTRICT,
			number INTEGER NOT NULL CHECK (number > 0),
			digest TEXT NOT NULL,
			spec_json BLOB NOT NULL,
			created_at TEXT NOT NULL,
			created_by TEXT NOT NULL DEFAULT '',
			rollback_target INTEGER NOT NULL DEFAULT 0 CHECK (rollback_target >= 0),
			UNIQUE(atom_id, number)
		)`,
		`CREATE INDEX IF NOT EXISTS revisions_atom_number ON revisions(atom_id, number DESC)`,
		`CREATE TRIGGER IF NOT EXISTS revisions_no_update
			BEFORE UPDATE ON revisions
			BEGIN SELECT RAISE(ABORT, 'revision history is immutable'); END`,
		`CREATE TRIGGER IF NOT EXISTS revisions_no_delete
			BEFORE DELETE ON revisions
			BEGIN SELECT RAISE(ABORT, 'revision history is immutable'); END`,
	}
	for _, q := range statements {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("apply schema: %w", err)
		}
	}
	var current int
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&current)
	if err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if current > schemaVersion {
		return fmt.Errorf("database schema version %d is newer than supported version %d", current, schemaVersion)
	}
	if current < 2 {
		// Version 1 databases already have the revisions table, but do not
		// record the rollback target of append-only rollback revisions.
		rows, err := tx.QueryContext(ctx, `PRAGMA table_info(revisions)`)
		if err != nil {
			return fmt.Errorf("inspect revision schema: %w", err)
		}
		hasRollbackTarget := false
		for rows.Next() {
			var cid, notNull, primaryKey int
			var name, columnType string
			var defaultValue any
			if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
				_ = rows.Close()
				return fmt.Errorf("read revision schema: %w", err)
			}
			if name == "rollback_target" {
				hasRollbackTarget = true
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("iterate revision schema: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close revision schema: %w", err)
		}
		if !hasRollbackTarget {
			if _, err := tx.ExecContext(ctx, `ALTER TABLE revisions ADD COLUMN rollback_target INTEGER NOT NULL DEFAULT 0 CHECK (rollback_target >= 0)`); err != nil {
				return fmt.Errorf("add revision rollback target: %w", err)
			}
		}
	}
	if current < 3 {
		for _, q := range []string{
			`CREATE TABLE IF NOT EXISTS audit_events (
				sequence INTEGER PRIMARY KEY AUTOINCREMENT,
				id TEXT NOT NULL UNIQUE,
				occurred_at TEXT NOT NULL,
				actor_id TEXT NOT NULL CHECK (length(actor_id) <= 128),
				action TEXT NOT NULL CHECK (action IN ('deploy','stop','scale','rollback')),
				atom_id TEXT NOT NULL REFERENCES atoms(id) ON DELETE RESTRICT,
				generation INTEGER NOT NULL CHECK (generation > 0),
				resource_version INTEGER NOT NULL CHECK (resource_version > 0),
				revision INTEGER NOT NULL CHECK (revision > 0),
				rollback_target INTEGER NOT NULL DEFAULT 0 CHECK (rollback_target >= 0)
			)`,
			`CREATE INDEX IF NOT EXISTS audit_events_atom_sequence ON audit_events(atom_id, sequence DESC)`,
			`CREATE TRIGGER IF NOT EXISTS audit_events_no_update
				BEFORE UPDATE ON audit_events
				BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END`,
			`CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
				BEFORE DELETE ON audit_events
				BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END`,
		} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return fmt.Errorf("create audit event schema: %w", err)
			}
		}
	}
	if current < 4 {
		for _, q := range []string{
			`CREATE TABLE IF NOT EXISTS policy_decisions (
				sequence INTEGER PRIMARY KEY AUTOINCREMENT,
				id TEXT NOT NULL UNIQUE,
				occurred_at TEXT NOT NULL,
				actor_id TEXT NOT NULL CHECK (length(actor_id) BETWEEN 1 AND 128),
				outcome TEXT NOT NULL CHECK (outcome IN ('accepted','rejected')),
				code TEXT NOT NULL CHECK (length(code) BETWEEN 1 AND 64),
				subject_id TEXT NOT NULL DEFAULT '' CHECK (length(subject_id) <= 128)
			)`,
			`CREATE INDEX IF NOT EXISTS policy_decisions_sequence ON policy_decisions(sequence DESC)`,
			`CREATE TRIGGER IF NOT EXISTS policy_decisions_no_update
				BEFORE UPDATE ON policy_decisions
				BEGIN SELECT RAISE(ABORT, 'policy decisions are append-only'); END`,
			`CREATE TRIGGER IF NOT EXISTS policy_decisions_no_delete
				BEFORE DELETE ON policy_decisions
				BEGIN SELECT RAISE(ABORT, 'policy decisions are append-only'); END`,
		} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return fmt.Errorf("create policy decision schema: %w", err)
			}
		}
	}
	if current < schemaVersion {
		if current < 5 {
			if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS enrolled_nodes (
				id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 128),
				certificate_fingerprint TEXT NOT NULL UNIQUE CHECK (length(certificate_fingerprint) = 64),
				status TEXT NOT NULL CHECK (status IN ('approved','revoked')),
				registered_at TEXT NOT NULL,
				revoked_at TEXT NOT NULL DEFAULT '',
				info_json BLOB NOT NULL,
				heartbeat_at TEXT NOT NULL DEFAULT '',
				heartbeat_json BLOB NOT NULL DEFAULT '{}'
			)`); err != nil {
				return fmt.Errorf("create enrolled node schema: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS enrolled_nodes_status_id ON enrolled_nodes(status,id)`); err != nil {
				return fmt.Errorf("index enrolled nodes: %w", err)
			}
		}
		if current < 6 {
			for _, q := range []string{
				`CREATE TABLE IF NOT EXISTS node_admin_events (
					sequence INTEGER PRIMARY KEY AUTOINCREMENT,
					id TEXT NOT NULL UNIQUE,
					occurred_at TEXT NOT NULL,
					actor_id TEXT NOT NULL CHECK (length(actor_id) BETWEEN 1 AND 128),
					action TEXT NOT NULL CHECK (action IN ('enroll','revoke')),
					node_id TEXT NOT NULL CHECK (length(node_id) BETWEEN 1 AND 128)
				)`,
				`CREATE INDEX IF NOT EXISTS node_admin_events_sequence ON node_admin_events(sequence DESC)`,
				`CREATE TRIGGER IF NOT EXISTS node_admin_events_no_update BEFORE UPDATE ON node_admin_events BEGIN SELECT RAISE(ABORT, 'node admin events are append-only'); END`,
				`CREATE TRIGGER IF NOT EXISTS node_admin_events_no_delete BEFORE DELETE ON node_admin_events BEGIN SELECT RAISE(ABORT, 'node admin events are append-only'); END`,
			} {
				if _, err := tx.ExecContext(ctx, q); err != nil {
					return fmt.Errorf("create node admin audit schema: %w", err)
				}
			}
		}
		if current < 7 {
			for _, q := range []string{
				`CREATE TABLE IF NOT EXISTS assignments (
					id TEXT PRIMARY KEY,
					atom_id TEXT NOT NULL REFERENCES atoms(id) ON DELETE RESTRICT,
					replica_index INTEGER NOT NULL CHECK (replica_index >= 0),
					fencing_epoch INTEGER NOT NULL CHECK (fencing_epoch > 0),
					generation INTEGER NOT NULL CHECK (generation > 0),
					target_node_id TEXT NOT NULL REFERENCES enrolled_nodes(id) ON DELETE RESTRICT,
					reserved_cpu_milli INTEGER NOT NULL CHECK (reserved_cpu_milli >= 0),
					reserved_memory_bytes INTEGER NOT NULL CHECK (reserved_memory_bytes >= 0),
					reserved_pids INTEGER NOT NULL CHECK (reserved_pids >= 0),
					state TEXT NOT NULL CHECK (state IN ('proposed','acknowledged','unknown','stopped')),
					lease_expires_at TEXT NOT NULL,
					created_at TEXT NOT NULL,
					updated_at TEXT NOT NULL,
					UNIQUE(atom_id, replica_index, fencing_epoch)
				)`,
				`CREATE UNIQUE INDEX IF NOT EXISTS assignments_one_unresolved_replica ON assignments(atom_id,replica_index) WHERE state != 'stopped'`,
				`CREATE INDEX IF NOT EXISTS assignments_node_state ON assignments(target_node_id,state)`,
				`CREATE INDEX IF NOT EXISTS assignments_atom_replica_epoch ON assignments(atom_id,replica_index,fencing_epoch DESC)`,
				`CREATE TABLE IF NOT EXISTS assignment_events (
					sequence INTEGER PRIMARY KEY AUTOINCREMENT,
					id TEXT NOT NULL UNIQUE,
					assignment_id TEXT NOT NULL REFERENCES assignments(id) ON DELETE RESTRICT,
					occurred_at TEXT NOT NULL,
					actor_id TEXT NOT NULL CHECK (length(actor_id) BETWEEN 1 AND 160),
					event TEXT NOT NULL CHECK (event IN ('proposed','acknowledged','lease_renewed','unknown','stopped','cancelled')),
					lease_expires_at TEXT NOT NULL DEFAULT ''
				)`,
				`CREATE INDEX IF NOT EXISTS assignment_events_sequence ON assignment_events(sequence DESC)`,
				`CREATE TRIGGER IF NOT EXISTS assignment_events_no_update BEFORE UPDATE ON assignment_events BEGIN SELECT RAISE(ABORT, 'assignment events are append-only'); END`,
				`CREATE TRIGGER IF NOT EXISTS assignment_events_no_delete BEFORE DELETE ON assignment_events BEGIN SELECT RAISE(ABORT, 'assignment events are append-only'); END`,
			} {
				if _, err := tx.ExecContext(ctx, q); err != nil {
					return fmt.Errorf("create assignment schema: %w", err)
				}
			}
		}
		if current < 8 {
			if _, err := tx.ExecContext(ctx, `ALTER TABLE assignments ADD COLUMN stop_requested_at TEXT NOT NULL DEFAULT ''`); err != nil {
				return fmt.Errorf("add assignment stop request column: %w", err)
			}
			for _, q := range []string{
				`DROP TRIGGER IF EXISTS assignment_events_no_update`,
				`DROP TRIGGER IF EXISTS assignment_events_no_delete`,
				`DROP INDEX IF EXISTS assignment_events_sequence`,
				`ALTER TABLE assignment_events RENAME TO assignment_events_v7`,
				`CREATE TABLE assignment_events (
					sequence INTEGER PRIMARY KEY AUTOINCREMENT,
					id TEXT NOT NULL UNIQUE,
					assignment_id TEXT NOT NULL REFERENCES assignments(id) ON DELETE RESTRICT,
					occurred_at TEXT NOT NULL,
					actor_id TEXT NOT NULL CHECK (length(actor_id) BETWEEN 1 AND 160),
					event TEXT NOT NULL CHECK (event IN ('proposed','acknowledged','lease_renewed','unknown','stopped','cancelled','stop_requested')),
					lease_expires_at TEXT NOT NULL DEFAULT ''
				)`,
				`INSERT INTO assignment_events(sequence,id,assignment_id,occurred_at,actor_id,event,lease_expires_at) SELECT sequence,id,assignment_id,occurred_at,actor_id,event,lease_expires_at FROM assignment_events_v7`,
				`DROP TABLE assignment_events_v7`,
				`CREATE INDEX assignment_events_sequence ON assignment_events(sequence DESC)`,
				`CREATE TRIGGER assignment_events_no_update BEFORE UPDATE ON assignment_events BEGIN SELECT RAISE(ABORT, 'assignment events are append-only'); END`,
				`CREATE TRIGGER assignment_events_no_delete BEFORE DELETE ON assignment_events BEGIN SELECT RAISE(ABORT, 'assignment events are append-only'); END`,
			} {
				if _, err := tx.ExecContext(ctx, q); err != nil {
					return fmt.Errorf("migrate assignment stop request audit schema: %w", err)
				}
			}
		}
		if current < 9 {
			for _, q := range []string{
				`DROP TRIGGER IF EXISTS assignment_events_no_update`,
				`DROP TRIGGER IF EXISTS assignment_events_no_delete`,
				`DROP INDEX IF EXISTS assignment_events_sequence`,
				`DROP INDEX IF EXISTS assignments_one_unresolved_replica`,
				`DROP INDEX IF EXISTS assignments_node_state`,
				`DROP INDEX IF EXISTS assignments_atom_replica_epoch`,
				`ALTER TABLE assignment_events RENAME TO assignment_events_v8`,
				`ALTER TABLE assignments RENAME TO assignments_v8`,
				`CREATE TABLE assignments (
					id TEXT PRIMARY KEY,
					atom_id TEXT NOT NULL REFERENCES atoms(id) ON DELETE RESTRICT,
					replica_index INTEGER NOT NULL CHECK (replica_index >= 0),
					fencing_epoch INTEGER NOT NULL CHECK (fencing_epoch > 0),
					generation INTEGER NOT NULL CHECK (generation > 0),
					target_node_id TEXT NOT NULL REFERENCES enrolled_nodes(id) ON DELETE RESTRICT,
					reserved_cpu_milli INTEGER NOT NULL CHECK (reserved_cpu_milli >= 0),
					reserved_memory_bytes INTEGER NOT NULL CHECK (reserved_memory_bytes >= 0),
					reserved_pids INTEGER NOT NULL CHECK (reserved_pids >= 0),
					state TEXT NOT NULL CHECK (state IN ('proposed','acknowledged','starting','running','unknown','stopped')),
					stop_requested_at TEXT NOT NULL DEFAULT '',
					lease_expires_at TEXT NOT NULL,
					created_at TEXT NOT NULL,
					updated_at TEXT NOT NULL,
					UNIQUE(atom_id, replica_index, fencing_epoch)
				)`,
				`INSERT INTO assignments(id,atom_id,replica_index,fencing_epoch,generation,target_node_id,reserved_cpu_milli,reserved_memory_bytes,reserved_pids,state,stop_requested_at,lease_expires_at,created_at,updated_at) SELECT id,atom_id,replica_index,fencing_epoch,generation,target_node_id,reserved_cpu_milli,reserved_memory_bytes,reserved_pids,state,stop_requested_at,lease_expires_at,created_at,updated_at FROM assignments_v8`,
				`CREATE TABLE assignment_events (
					sequence INTEGER PRIMARY KEY AUTOINCREMENT,
					id TEXT NOT NULL UNIQUE,
					assignment_id TEXT NOT NULL REFERENCES assignments(id) ON DELETE RESTRICT,
					occurred_at TEXT NOT NULL,
					actor_id TEXT NOT NULL CHECK (length(actor_id) BETWEEN 1 AND 160),
					event TEXT NOT NULL CHECK (event IN ('proposed','acknowledged','starting','running','lease_renewed','unknown','stopped','cancelled','stop_requested')),
					lease_expires_at TEXT NOT NULL DEFAULT ''
				)`,
				`INSERT INTO assignment_events(sequence,id,assignment_id,occurred_at,actor_id,event,lease_expires_at) SELECT sequence,id,assignment_id,occurred_at,actor_id,event,lease_expires_at FROM assignment_events_v8`,
				`DROP TABLE assignment_events_v8`,
				`DROP TABLE assignments_v8`,
				`CREATE UNIQUE INDEX assignments_one_unresolved_replica ON assignments(atom_id,replica_index) WHERE state != 'stopped'`,
				`CREATE INDEX assignments_node_state ON assignments(target_node_id,state)`,
				`CREATE INDEX assignments_atom_replica_epoch ON assignments(atom_id,replica_index,fencing_epoch DESC)`,
				`CREATE INDEX assignment_events_sequence ON assignment_events(sequence DESC)`,
				`CREATE TRIGGER assignment_events_no_update BEFORE UPDATE ON assignment_events BEGIN SELECT RAISE(ABORT, 'assignment events are append-only'); END`,
				`CREATE TRIGGER assignment_events_no_delete BEFORE DELETE ON assignment_events BEGIN SELECT RAISE(ABORT, 'assignment events are append-only'); END`,
			} {
				if _, err := tx.ExecContext(ctx, q); err != nil {
					return fmt.Errorf("migrate assignment launch state schema: %w", err)
				}
			}
		}
		if current < 10 {
			for _, q := range []string{
				`CREATE TABLE agent_recovery_decisions (
					sequence INTEGER PRIMARY KEY AUTOINCREMENT,
					id TEXT NOT NULL UNIQUE,
					node_id TEXT NOT NULL REFERENCES enrolled_nodes(id) ON DELETE RESTRICT,
					assignment_id TEXT NOT NULL CHECK (length(assignment_id) BETWEEN 1 AND 128),
					fencing_epoch INTEGER NOT NULL CHECK (fencing_epoch > 0),
					decision TEXT NOT NULL CHECK (decision IN ('adopted','blocked','stopped')),
					reason_code TEXT NOT NULL CHECK (reason_code IN ('runtime_identity_verified','runtime_identity_ambiguous','running_process_not_found','assignment_not_adoptable')),
					occurred_at TEXT NOT NULL,
					UNIQUE(node_id,assignment_id,fencing_epoch,decision,reason_code)
				)`,
				`CREATE INDEX agent_recovery_decisions_sequence ON agent_recovery_decisions(sequence DESC)`,
				`CREATE INDEX agent_recovery_decisions_node_sequence ON agent_recovery_decisions(node_id,sequence DESC)`,
				`CREATE TRIGGER agent_recovery_decisions_no_update BEFORE UPDATE ON agent_recovery_decisions BEGIN SELECT RAISE(ABORT, 'agent recovery decisions are append-only'); END`,
				`CREATE TRIGGER agent_recovery_decisions_no_delete BEFORE DELETE ON agent_recovery_decisions BEGIN SELECT RAISE(ABORT, 'agent recovery decisions are append-only'); END`,
			} {
				if _, err := tx.ExecContext(ctx, q); err != nil {
					return fmt.Errorf("create agent recovery decision schema: %w", err)
				}
			}
		}
		if current < 11 {
			for _, q := range []string{
				`CREATE TABLE bond_network_meta (id INTEGER PRIMARY KEY CHECK (id=1), version INTEGER NOT NULL CHECK (version >= 0))`,
				`INSERT INTO bond_network_meta(id,version) VALUES(1,0)`,
				`CREATE TABLE bond_node_overlays (
					node_id TEXT PRIMARY KEY REFERENCES enrolled_nodes(id) ON DELETE RESTRICT,
					version INTEGER NOT NULL CHECK (version > 0),
					overlay_json BLOB NOT NULL,
					updated_at TEXT NOT NULL
				)`,
				`CREATE TABLE bond_assignment_endpoints (
					assignment_id TEXT PRIMARY KEY REFERENCES assignments(id) ON DELETE RESTRICT,
					atom_id TEXT NOT NULL REFERENCES atoms(id) ON DELETE RESTRICT,
					generation INTEGER NOT NULL CHECK (generation > 0),
					replica_index INTEGER NOT NULL CHECK (replica_index >= 0),
					fencing_epoch INTEGER NOT NULL CHECK (fencing_epoch > 0),
					node_id TEXT NOT NULL REFERENCES enrolled_nodes(id) ON DELETE RESTRICT,
					version INTEGER NOT NULL CHECK (version > 0),
					ready INTEGER NOT NULL CHECK (ready IN (0,1)),
					endpoint_json BLOB NOT NULL,
					published_at TEXT NOT NULL
				)`,
				`CREATE INDEX bond_assignment_endpoints_atom_ready ON bond_assignment_endpoints(atom_id,generation,ready)`,
				`CREATE TRIGGER bond_node_overlays_no_delete BEFORE DELETE ON bond_node_overlays BEGIN SELECT RAISE(ABORT, 'node overlays require explicit fenced lifecycle'); END`,
			} {
				if _, err := tx.ExecContext(ctx, q); err != nil {
					return fmt.Errorf("create Bond network state schema: %w", err)
				}
			}
		}
		if current < 12 {
			for _, q := range []string{
				`CREATE TRIGGER bond_network_atoms_invalidate AFTER UPDATE ON atoms BEGIN UPDATE bond_network_meta SET version=version+1 WHERE id=1; END`,
				`CREATE TRIGGER bond_network_assignments_insert_invalidate AFTER INSERT ON assignments BEGIN UPDATE bond_network_meta SET version=version+1 WHERE id=1; END`,
				`CREATE TRIGGER bond_network_assignments_update_invalidate AFTER UPDATE ON assignments BEGIN UPDATE bond_network_meta SET version=version+1 WHERE id=1; END`,
				`CREATE TRIGGER bond_network_nodes_insert_invalidate AFTER INSERT ON enrolled_nodes BEGIN UPDATE bond_network_meta SET version=version+1 WHERE id=1; END`,
				`CREATE TRIGGER bond_network_nodes_update_invalidate AFTER UPDATE ON enrolled_nodes BEGIN UPDATE bond_network_meta SET version=version+1 WHERE id=1; END`,
			} {
				if _, err := tx.ExecContext(ctx, q); err != nil {
					return fmt.Errorf("create Bond network invalidation triggers: %w", err)
				}
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, schemaVersion, timestamp(time.Now())); err != nil {
			return fmt.Errorf("record schema version: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit schema migration: %w", err)
	}
	return nil
}

func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	var closeErr error
	db := s.db
	s.db = nil
	if db != nil {
		closeErr = db.Close()
	}
	if s.cleanupPath != "" {
		closeErr = errors.Join(closeErr, os.RemoveAll(s.cleanupPath))
		s.cleanupPath = ""
	}
	return closeErr
}

// Ping verifies that the durable state connection is available for readiness
// checks without exposing database errors through the health response.
func (s *Store) Ping(ctx context.Context) error {
	if s == nil || s.db == nil {
		return errors.New("state store is unavailable")
	}
	return s.db.PingContext(ctx)
}

func (s *Store) CreateAtom(ctx context.Context, atom domain.Atom) (domain.Atom, error) {
	return s.createAtom(ctx, "", atom)
}

// CreateAtomAudited creates a deployment and records the authenticated actor in
// the immutable revision and audit log in the same transaction.
func (s *Store) CreateAtomAudited(ctx context.Context, actorID string, atom domain.Atom) (domain.Atom, error) {
	if err := validateAuditActor(actorID); err != nil {
		return domain.Atom{}, err
	}
	return s.createAtom(ctx, actorID, atom)
}

func (s *Store) createAtom(ctx context.Context, actorID string, atom domain.Atom) (domain.Atom, error) {
	if atom.Spec.Name == "" {
		atom.Spec.Name = atom.Metadata.Name
	}
	if atom.Spec.Namespace == "" {
		atom.Spec.Namespace = atom.Metadata.Namespace
	}
	if atom.Spec.Name == "" {
		return domain.Atom{}, fmt.Errorf("%w: atom name is required", ErrInvalid)
	}
	if atom.Metadata.Namespace == "" {
		atom.Metadata.Namespace = atom.Spec.Namespace
	}
	if atom.Metadata.Namespace == "" {
		atom.Metadata.Namespace = "default"
	}
	if atom.Spec.Namespace == "" {
		atom.Spec.Namespace = atom.Metadata.Namespace
	}
	if atom.Metadata.Name == "" {
		atom.Metadata.Name = atom.Spec.Name
	}
	if atom.Metadata.Name != atom.Spec.Name || atom.Metadata.Namespace != atom.Spec.Namespace {
		return domain.Atom{}, fmt.Errorf("%w: metadata and spec identity differ", ErrInvalid)
	}
	if atom.Metadata.ID == "" {
		id, err := newID()
		if err != nil {
			return domain.Atom{}, err
		}
		atom.Metadata.ID = id
	}
	now := time.Now().UTC()
	if atom.Metadata.Generation == 0 {
		atom.Metadata.Generation = 1
	}
	if atom.Metadata.ResourceVersion == 0 {
		atom.Metadata.ResourceVersion = 1
	}
	if atom.Metadata.CreatedAt.IsZero() {
		atom.Metadata.CreatedAt = now
	}
	atom.Metadata.UpdatedAt = now
	if atom.Status.Phase == "" {
		atom.Status.Phase = domain.PhasePending
	}
	if atom.Status.DesiredReplicas == 0 {
		atom.Status.DesiredReplicas = atom.Spec.Replicas
	}
	if atom.Status.LastTransitionTime.IsZero() {
		atom.Status.LastTransitionTime = now
	}
	atom.Status.ObservedGeneration = 0
	specJSON, err := json.Marshal(atom.Spec)
	if err != nil {
		return domain.Atom{}, fmt.Errorf("encode atom spec: %w", err)
	}
	statusJSON, err := json.Marshal(atom.Status)
	if err != nil {
		return domain.Atom{}, fmt.Errorf("encode atom status: %w", err)
	}
	digest, err := domain.DigestSpec(atom.Spec)
	if err != nil {
		return domain.Atom{}, err
	}
	revisionID, err := newID()
	if err != nil {
		return domain.Atom{}, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.Atom{}, fmt.Errorf("begin atom creation: %w", err)
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO atoms(id,namespace,name,generation,resource_version,created_at,updated_at,spec_json,status_json) VALUES(?,?,?,?,?,?,?,?,?)`, atom.Metadata.ID, atom.Metadata.Namespace, atom.Metadata.Name, atom.Metadata.Generation, atom.Metadata.ResourceVersion, timestamp(atom.Metadata.CreatedAt), timestamp(atom.Metadata.UpdatedAt), specJSON, statusJSON)
	if err != nil {
		if isUniqueViolation(err) {
			return domain.Atom{}, fmt.Errorf("%w: %s/%s", ErrAlreadyExists, atom.Metadata.Namespace, atom.Metadata.Name)
		}
		return domain.Atom{}, fmt.Errorf("insert atom: %w", err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO revisions(id,atom_id,number,digest,spec_json,created_at,created_by) VALUES(?,?,?,?,?,?,?)`, revisionID, atom.Metadata.ID, 1, digest, specJSON, timestamp(now), actorID)
	if err != nil {
		return domain.Atom{}, fmt.Errorf("insert initial revision: %w", err)
	}
	if err := insertAuditEvent(ctx, tx, actorID, AuditActionDeploy, atom.Metadata.ID, atom.Metadata.Generation, atom.Metadata.ResourceVersion, 1, 0); err != nil {
		return domain.Atom{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.Atom{}, fmt.Errorf("commit atom creation: %w", err)
	}
	return atom, nil
}

func (s *Store) GetAtom(ctx context.Context, id string) (domain.Atom, error) {
	row := s.db.QueryRowContext(ctx, atomSelect+` WHERE id = ?`, id)
	return scanAtom(row)
}

func (s *Store) GetAtomByName(ctx context.Context, namespace, name string) (domain.Atom, error) {
	row := s.db.QueryRowContext(ctx, atomSelect+` WHERE namespace = ? AND name = ?`, namespace, name)
	return scanAtom(row)
}

func (s *Store) ListAtoms(ctx context.Context, namespace string) ([]domain.Atom, error) {
	q := atomSelect
	args := []any{}
	if namespace != "" {
		q += ` WHERE namespace = ?`
		args = append(args, namespace)
	}
	q += ` ORDER BY namespace, name`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list atoms: %w", err)
	}
	defer rows.Close()
	var atoms []domain.Atom
	for rows.Next() {
		a, err := scanAtom(rows)
		if err != nil {
			return nil, err
		}
		atoms = append(atoms, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read atoms: %w", err)
	}
	if atoms == nil {
		atoms = []domain.Atom{}
	}
	return atoms, nil
}

// ListAtomsPage counts the matching objects and reads only the requested page
// inside one SQLite read transaction so the page and total share a snapshot.
func (s *Store) ListAtomsPage(ctx context.Context, namespace string, limit, offset int) ([]domain.Atom, int64, error) {
	if limit < 1 || limit > MaxPageLimit || offset < 0 {
		return nil, 0, fmt.Errorf("%w: page limit must be 1..%d and offset nonnegative", ErrInvalid, MaxPageLimit)
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, 0, fmt.Errorf("begin atom page: %w", err)
	}
	defer tx.Rollback()
	var total int64
	countQuery := `SELECT COUNT(*) FROM atoms`
	args := []any{}
	if namespace != "" {
		countQuery += ` WHERE namespace=?`
		args = append(args, namespace)
	}
	if err := tx.QueryRowContext(ctx, countQuery, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count atoms: %w", err)
	}
	query := atomSelect
	if namespace != "" {
		query += ` WHERE namespace=?`
	}
	query += ` ORDER BY namespace,name LIMIT ? OFFSET ?`
	pageArgs := append(append([]any{}, args...), limit, offset)
	rows, err := tx.QueryContext(ctx, query, pageArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("query atom page: %w", err)
	}
	items := make([]domain.Atom, 0, limit)
	for rows.Next() {
		atom, err := scanAtom(rows)
		if err != nil {
			_ = rows.Close()
			return nil, 0, err
		}
		items = append(items, atom)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, 0, fmt.Errorf("read atom page: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, 0, fmt.Errorf("close atom page: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, 0, fmt.Errorf("finish atom page: %w", err)
	}
	return items, total, nil
}

func (s *Store) UpdateSpec(ctx context.Context, id string, expectedGeneration, expectedResourceVersion int64, spec domain.AtomSpec) (domain.Atom, error) {
	return s.updateSpec(ctx, "", "", id, expectedGeneration, expectedResourceVersion, spec, 0)
}

// UpdateSpecAudited appends an attributed revision and audit record for a
// management mutation. Only the fixed management actions are accepted.
func (s *Store) UpdateSpecAudited(ctx context.Context, actorID, action, id string, expectedGeneration, expectedResourceVersion int64, spec domain.AtomSpec) (domain.Atom, error) {
	if err := validateAuditActor(actorID); err != nil {
		return domain.Atom{}, err
	}
	if action != AuditActionDeploy && action != AuditActionStop && action != AuditActionScale {
		return domain.Atom{}, fmt.Errorf("%w: unsupported audit action", ErrInvalid)
	}
	return s.updateSpec(ctx, actorID, action, id, expectedGeneration, expectedResourceVersion, spec, 0)
}

// UpdateSpecRollback appends a desired revision and records which immutable
// revision it restores so retrying the default rollback is idempotent.
func (s *Store) UpdateSpecRollback(ctx context.Context, id string, expectedGeneration, expectedResourceVersion int64, spec domain.AtomSpec, rollbackTarget int64) (domain.Atom, error) {
	if rollbackTarget <= 0 {
		return domain.Atom{}, fmt.Errorf("%w: rollback target must be positive", ErrInvalid)
	}
	return s.updateSpec(ctx, "", "", id, expectedGeneration, expectedResourceVersion, spec, rollbackTarget)
}

// UpdateSpecRollbackAudited records a rollback together with its actor and
// immutable target marker in one transaction.
func (s *Store) UpdateSpecRollbackAudited(ctx context.Context, actorID, id string, expectedGeneration, expectedResourceVersion int64, spec domain.AtomSpec, rollbackTarget int64) (domain.Atom, error) {
	if err := validateAuditActor(actorID); err != nil {
		return domain.Atom{}, err
	}
	if rollbackTarget <= 0 {
		return domain.Atom{}, fmt.Errorf("%w: rollback target must be positive", ErrInvalid)
	}
	return s.updateSpec(ctx, actorID, AuditActionRollback, id, expectedGeneration, expectedResourceVersion, spec, rollbackTarget)
}

// UpdateSpecRollbackSystem records a rollback initiated by the controller as
// a system-attributed rollback audit event in the same transaction.
func (s *Store) UpdateSpecRollbackSystem(ctx context.Context, id string, expectedGeneration, expectedResourceVersion int64, spec domain.AtomSpec, rollbackTarget int64) (domain.Atom, error) {
	if rollbackTarget <= 0 {
		return domain.Atom{}, fmt.Errorf("%w: rollback target must be positive", ErrInvalid)
	}
	return s.updateSpec(ctx, "system:atomik-auto-rollback", AuditActionRollback, id, expectedGeneration, expectedResourceVersion, spec, rollbackTarget)
}

func (s *Store) updateSpec(ctx context.Context, actorID, auditAction, id string, expectedGeneration, expectedResourceVersion int64, spec domain.AtomSpec, rollbackTarget int64) (domain.Atom, error) {
	if expectedGeneration <= 0 || expectedResourceVersion <= 0 {
		return domain.Atom{}, fmt.Errorf("%w: expected versions must be positive", ErrInvalid)
	}
	if strings.TrimSpace(spec.Name) == "" {
		return domain.Atom{}, fmt.Errorf("%w: atom name is required", ErrInvalid)
	}
	namespace := namespaceForSpec(spec)
	spec.Namespace = namespace
	specJSON, err := json.Marshal(spec)
	if err != nil {
		return domain.Atom{}, fmt.Errorf("encode atom spec: %w", err)
	}
	digest, err := domain.DigestSpec(spec)
	if err != nil {
		return domain.Atom{}, err
	}
	revisionID, err := newID()
	if err != nil {
		return domain.Atom{}, err
	}
	now := time.Now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.Atom{}, fmt.Errorf("begin spec update: %w", err)
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE atoms SET namespace=?, name=?, spec_json=?, generation=generation+1, resource_version=resource_version+1, updated_at=? WHERE id=? AND generation=? AND resource_version=?`, namespace, spec.Name, specJSON, timestamp(now), id, expectedGeneration, expectedResourceVersion)
	if err != nil {
		if isUniqueViolation(err) {
			return domain.Atom{}, fmt.Errorf("%w: %s/%s", ErrAlreadyExists, namespace, spec.Name)
		}
		return domain.Atom{}, fmt.Errorf("update atom spec: %w", err)
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return domain.Atom{}, err
	}
	if changed == 0 {
		return domain.Atom{}, s.conflictOrMissing(ctx, tx, id)
	}
	var next int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(number),0)+1 FROM revisions WHERE atom_id=?`, id).Scan(&next); err != nil {
		return domain.Atom{}, fmt.Errorf("read revision number: %w", err)
	}
	if rollbackTarget > 0 {
		var exists int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM revisions WHERE atom_id=? AND number=?`, id, rollbackTarget).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return domain.Atom{}, fmt.Errorf("%w: rollback target revision %d does not exist for atom %s", ErrInvalid, rollbackTarget, id)
		}
		if err != nil {
			return domain.Atom{}, fmt.Errorf("validate rollback target: %w", err)
		}
		if rollbackTarget >= next {
			return domain.Atom{}, fmt.Errorf("%w: rollback target must be an earlier revision", ErrInvalid)
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO revisions(id,atom_id,number,digest,spec_json,created_at,created_by,rollback_target) VALUES(?,?,?,?,?,?,?,?)`, revisionID, id, next, digest, specJSON, timestamp(now), actorID, rollbackTarget)
	if err != nil {
		return domain.Atom{}, fmt.Errorf("append immutable revision: %w", err)
	}
	a, err := scanAtom(tx.QueryRowContext(ctx, atomSelect+` WHERE id=?`, id))
	if err != nil {
		return domain.Atom{}, err
	}
	a.Status.DesiredReplicas = spec.Replicas
	a.Status.ObservedGeneration = 0
	a.Status.Rollout = nil
	conditions := make([]domain.Condition, 0, len(a.Status.Conditions))
	for _, condition := range a.Status.Conditions {
		if condition.Type != "ReplicaRetry" && condition.Type != "ReplicaRetryExhausted" {
			conditions = append(conditions, condition)
		}
	}
	a.Status.Conditions = conditions
	statusJSON, err := json.Marshal(a.Status)
	if err != nil {
		return domain.Atom{}, fmt.Errorf("encode updated atom status: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE atoms SET status_json=? WHERE id=?`, statusJSON, id); err != nil {
		return domain.Atom{}, fmt.Errorf("update desired replica status: %w", err)
	}
	a.Status.DesiredReplicas = spec.Replicas
	if err := insertAuditEvent(ctx, tx, actorID, auditAction, id, a.Metadata.Generation, a.Metadata.ResourceVersion, next, rollbackTarget); err != nil {
		return domain.Atom{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.Atom{}, fmt.Errorf("commit spec update: %w", err)
	}
	return a, nil
}

func (s *Store) UpdateStatus(ctx context.Context, id string, expectedResourceVersion int64, status domain.AtomStatus) (domain.Atom, error) {
	if expectedResourceVersion <= 0 {
		return domain.Atom{}, fmt.Errorf("%w: expected resource version must be positive", ErrInvalid)
	}
	now := time.Now().UTC()
	if status.LastTransitionTime.IsZero() {
		status.LastTransitionTime = now
	}
	b, err := json.Marshal(status)
	if err != nil {
		return domain.Atom{}, fmt.Errorf("encode atom status: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.Atom{}, fmt.Errorf("begin status update: %w", err)
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE atoms SET status_json=?, resource_version=resource_version+1, updated_at=? WHERE id=? AND resource_version=?`, b, timestamp(now), id, expectedResourceVersion)
	if err != nil {
		return domain.Atom{}, fmt.Errorf("update atom status: %w", err)
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return domain.Atom{}, err
	}
	if changed == 0 {
		return domain.Atom{}, s.conflictOrMissing(ctx, tx, id)
	}
	a, err := scanAtom(tx.QueryRowContext(ctx, atomSelect+` WHERE id=?`, id))
	if err != nil {
		return domain.Atom{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.Atom{}, fmt.Errorf("commit status update: %w", err)
	}
	return a, nil
}

func (s *Store) GetRevision(ctx context.Context, atomID string, number int64) (domain.Revision, error) {
	return scanRevision(s.db.QueryRowContext(ctx, revisionSelect+` WHERE atom_id=? AND number=?`, atomID, number))
}

func (s *Store) ListRevisions(ctx context.Context, atomID string) ([]domain.Revision, error) {
	rows, err := s.db.QueryContext(ctx, revisionSelect+` WHERE atom_id=? ORDER BY number`, atomID)
	if err != nil {
		return nil, fmt.Errorf("list revisions: %w", err)
	}
	defer rows.Close()
	var revisions []domain.Revision
	for rows.Next() {
		r, err := scanRevision(rows)
		if err != nil {
			return nil, err
		}
		revisions = append(revisions, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read revisions: %w", err)
	}
	if revisions == nil {
		revisions = []domain.Revision{}
	}
	return revisions, nil
}

// ListRevisionsPage returns a bounded revision slice without materializing the
// atom's full revision history in application memory.
func (s *Store) ListRevisionsPage(ctx context.Context, atomID string, limit, offset int) ([]domain.Revision, int64, error) {
	if limit < 1 || limit > MaxPageLimit || offset < 0 {
		return nil, 0, fmt.Errorf("%w: page limit must be 1..%d and offset nonnegative", ErrInvalid, MaxPageLimit)
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, 0, fmt.Errorf("begin revision page: %w", err)
	}
	defer tx.Rollback()
	var total int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM revisions WHERE atom_id=?`, atomID).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count revisions: %w", err)
	}
	if total == 0 {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM atoms WHERE id=?`, atomID).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
			return nil, 0, fmt.Errorf("%w: %s", ErrNotFound, atomID)
		} else if err != nil {
			return nil, 0, fmt.Errorf("check atom for revisions: %w", err)
		}
	}
	rows, err := tx.QueryContext(ctx, revisionSelect+` WHERE atom_id=? ORDER BY number LIMIT ? OFFSET ?`, atomID, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("query revision page: %w", err)
	}
	items := make([]domain.Revision, 0, limit)
	for rows.Next() {
		revision, err := scanRevision(rows)
		if err != nil {
			_ = rows.Close()
			return nil, 0, err
		}
		items = append(items, revision)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, 0, fmt.Errorf("read revision page: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, 0, fmt.Errorf("close revision page: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, 0, fmt.Errorf("finish revision page: %w", err)
	}
	return items, total, nil
}

func (s *Store) conflictOrMissing(ctx context.Context, tx *sql.Tx, id string) error {
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM atoms WHERE id=?`, id).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: %s", ErrNotFound, id)
	} else if err != nil {
		return err
	}
	return ErrConflict
}

const atomSelect = `SELECT id,namespace,name,generation,resource_version,created_at,updated_at,spec_json,status_json FROM atoms`
const revisionSelect = `SELECT id,atom_id,number,digest,spec_json,created_at,created_by,rollback_target FROM revisions`

type scanner interface{ Scan(dest ...any) error }

func scanAtom(row scanner) (domain.Atom, error) {
	var a domain.Atom
	var created, updated string
	var specJSON, statusJSON []byte
	err := row.Scan(&a.Metadata.ID, &a.Metadata.Namespace, &a.Metadata.Name, &a.Metadata.Generation, &a.Metadata.ResourceVersion, &created, &updated, &specJSON, &statusJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Atom{}, ErrNotFound
	}
	if err != nil {
		return domain.Atom{}, fmt.Errorf("scan atom: %w", err)
	}
	a.Metadata.CreatedAt, err = parseTime(created)
	if err != nil {
		return domain.Atom{}, fmt.Errorf("parse atom creation time: %w", err)
	}
	a.Metadata.UpdatedAt, err = parseTime(updated)
	if err != nil {
		return domain.Atom{}, fmt.Errorf("parse atom update time: %w", err)
	}
	if err := json.Unmarshal(specJSON, &a.Spec); err != nil {
		return domain.Atom{}, fmt.Errorf("decode atom spec: %w", err)
	}
	if err := json.Unmarshal(statusJSON, &a.Status); err != nil {
		return domain.Atom{}, fmt.Errorf("decode atom status: %w", err)
	}
	return a, nil
}

func scanRevision(row scanner) (domain.Revision, error) {
	var r domain.Revision
	var created string
	err := row.Scan(&r.ID, &r.AtomID, &r.Number, &r.Digest, &r.Spec, &created, &r.CreatedBy, &r.RollbackTarget)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Revision{}, ErrNotFound
	}
	if err != nil {
		return domain.Revision{}, fmt.Errorf("scan revision: %w", err)
	}
	r.CreatedAt, err = parseTime(created)
	if err != nil {
		return domain.Revision{}, fmt.Errorf("parse revision time: %w", err)
	}
	return r, nil
}

func timestamp(t time.Time) string          { return t.UTC().Format(time.RFC3339Nano) }
func parseTime(v string) (time.Time, error) { return time.Parse(time.RFC3339Nano, v) }

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate object ID: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}

func isUniqueViolation(err error) bool {
	return strings.Contains(strings.ToLower(err.Error()), "unique constraint failed") || strings.Contains(strings.ToLower(err.Error()), "constraint failed: atoms")
}

// namespaceForSpec uses the default namespace when a manifest omits it.
func namespaceForSpec(spec domain.AtomSpec) string {
	if spec.Namespace == "" {
		return "default"
	}
	return spec.Namespace
}
