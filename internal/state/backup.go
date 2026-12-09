package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// BackupInfo describes the compatible schema and retained durable records in
// a SQLite backup. Credentials are stored separately from this database.
type BackupInfo struct {
	SchemaVersion              int
	AtomCount                  int64
	RevisionCount              int64
	NodeCount                  int64
	AssignmentCount            int64
	AssignmentEventCount       int64
	AgentRecoveryDecisionCount int64
}

// Backup creates a consistent SQLite snapshot at destination without closing
// the store. The destination must not exist. Snapshot bytes are first written
// in a private temporary directory, then linked into place without replacing
// a file created concurrently by another process.
func (s *Store) Backup(ctx context.Context, destination string) error {
	if strings.TrimSpace(destination) == "" {
		return fmt.Errorf("backup destination is empty")
	}
	abs, err := filepath.Abs(destination)
	if err != nil {
		return fmt.Errorf("resolve backup destination: %w", err)
	}
	if _, err := os.Lstat(abs); err == nil {
		return fmt.Errorf("backup destination already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect backup destination: %w", err)
	}
	parent := filepath.Dir(abs)
	info, err := os.Stat(parent)
	if err != nil {
		return fmt.Errorf("inspect backup directory: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("backup destination parent is not a directory")
	}
	tmpDir, err := os.MkdirTemp(parent, ".atomik-backup-*")
	if err != nil {
		return fmt.Errorf("create private backup directory: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	tmpPath := filepath.Join(tmpDir, "snapshot.sqlite")
	quotedPath := strings.ReplaceAll(tmpPath, "'", "''")
	if _, err := s.db.ExecContext(ctx, "VACUUM INTO '"+quotedPath+"'"); err != nil {
		return fmt.Errorf("create SQLite snapshot: %w", err)
	}
	if err := os.Chmod(tmpPath, 0600); err != nil {
		return fmt.Errorf("set backup permissions: %w", err)
	}
	f, err := os.OpenFile(tmpPath, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("open completed backup: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync backup: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close backup: %w", err)
	}
	if err := os.Link(tmpPath, abs); err != nil {
		return fmt.Errorf("publish backup without replacement: %w", err)
	}
	if err := syncDirectory(parent); err != nil {
		_ = os.Remove(abs)
		_ = syncDirectory(parent)
		return fmt.Errorf("sync published backup directory: %w", err)
	}
	return nil
}

// ValidateBackup checks that path is a private regular SQLite file with an
// intact database, a supported schema version and no foreign-key violations.
// It opens the file read-only and does not migrate or otherwise modify it.
func ValidateBackup(ctx context.Context, path string) (BackupInfo, error) {
	var result BackupInfo
	if strings.TrimSpace(path) == "" {
		return result, fmt.Errorf("backup path is empty")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return result, fmt.Errorf("resolve backup path: %w", err)
	}
	fileInfo, err := os.Lstat(abs)
	if err != nil {
		return result, fmt.Errorf("inspect backup: %w", err)
	}
	if !fileInfo.Mode().IsRegular() {
		return result, fmt.Errorf("backup must be a regular file, not a symlink")
	}
	if err := validateBackupPermissions(fileInfo); err != nil {
		return result, err
	}
	uriPath := filepath.ToSlash(abs)
	if runtime.GOOS == "windows" && len(uriPath) >= 2 && uriPath[1] == ':' {
		uriPath = "/" + uriPath
	}
	u := url.URL{Scheme: "file", Path: uriPath}
	query := u.String() + "?mode=ro"
	db, err := sql.Open("sqlite", query)
	if err != nil {
		return result, fmt.Errorf("open backup read-only: %w", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var check string
	if err := db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&check); err != nil {
		return result, fmt.Errorf("check backup integrity: %w", err)
	}
	if check != "ok" {
		return result, fmt.Errorf("backup integrity check failed: %s", check)
	}
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&result.SchemaVersion); err != nil {
		return result, fmt.Errorf("read backup schema version: %w", err)
	}
	if result.SchemaVersion == 0 {
		return result, fmt.Errorf("backup has no recorded schema version")
	}
	if result.SchemaVersion > schemaVersion {
		return result, fmt.Errorf("backup schema version %d is newer than supported version %d", result.SchemaVersion, schemaVersion)
	}
	if result.SchemaVersion < 1 {
		return result, fmt.Errorf("backup schema version %d is unsupported", result.SchemaVersion)
	}
	if result.SchemaVersion >= 3 {
		for _, name := range []string{"audit_events", "audit_events_no_update", "audit_events_no_delete"} {
			objectType := "table"
			if strings.HasPrefix(name, "audit_events_no_") {
				objectType = "trigger"
			}
			var count int
			if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_schema WHERE type=? AND name=?`, objectType, name).Scan(&count); err != nil {
				return result, fmt.Errorf("inspect backup audit schema: %w", err)
			}
			if count != 1 {
				return result, fmt.Errorf("backup schema %d is missing required %s %q", result.SchemaVersion, objectType, name)
			}
		}
	}
	if result.SchemaVersion >= 4 {
		for _, name := range []string{"policy_decisions", "policy_decisions_no_update", "policy_decisions_no_delete"} {
			objectType := "table"
			if strings.HasPrefix(name, "policy_decisions_no_") {
				objectType = "trigger"
			}
			var count int
			if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_schema WHERE type=? AND name=?`, objectType, name).Scan(&count); err != nil {
				return result, fmt.Errorf("inspect backup policy decision schema: %w", err)
			}
			if count != 1 {
				return result, fmt.Errorf("backup schema %d is missing required %s %q", result.SchemaVersion, objectType, name)
			}
		}
	}
	if result.SchemaVersion >= 5 {
		for _, name := range []string{"enrolled_nodes", "enrolled_nodes_status_id"} {
			objectType := "table"
			if name != "enrolled_nodes" {
				objectType = "index"
			}
			var count int
			if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_schema WHERE type=? AND name=?`, objectType, name).Scan(&count); err != nil {
				return result, fmt.Errorf("inspect backup node schema: %w", err)
			}
			if count != 1 {
				return result, fmt.Errorf("backup schema %d is missing required %s %q", result.SchemaVersion, objectType, name)
			}
		}
	}
	if result.SchemaVersion >= 6 {
		for _, name := range []string{"node_admin_events", "node_admin_events_sequence", "node_admin_events_no_update", "node_admin_events_no_delete"} {
			objectType := "table"
			if name == "node_admin_events_sequence" {
				objectType = "index"
			} else if strings.HasSuffix(name, "_no_update") || strings.HasSuffix(name, "_no_delete") {
				objectType = "trigger"
			}
			var count int
			if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_schema WHERE type=? AND name=?`, objectType, name).Scan(&count); err != nil {
				return result, fmt.Errorf("inspect backup node audit schema: %w", err)
			}
			if count != 1 {
				return result, fmt.Errorf("backup schema %d is missing required %s %q", result.SchemaVersion, objectType, name)
			}
		}
	}
	if result.SchemaVersion >= 7 {
		for _, name := range []string{"assignments", "assignments_one_unresolved_replica", "assignments_node_state", "assignments_atom_replica_epoch", "assignment_events", "assignment_events_sequence", "assignment_events_no_update", "assignment_events_no_delete"} {
			objectType := "table"
			switch name {
			case "assignments_one_unresolved_replica", "assignments_node_state", "assignments_atom_replica_epoch", "assignment_events_sequence":
				objectType = "index"
			case "assignment_events_no_update", "assignment_events_no_delete":
				objectType = "trigger"
			}
			var count int
			if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_schema WHERE type=? AND name=?`, objectType, name).Scan(&count); err != nil {
				return result, fmt.Errorf("inspect backup assignment schema: %w", err)
			}
			if count != 1 {
				return result, fmt.Errorf("backup schema %d is missing required %s %q", result.SchemaVersion, objectType, name)
			}
		}
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM assignments`).Scan(&result.AssignmentCount); err != nil {
			return result, fmt.Errorf("count backup assignments: %w", err)
		}
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM assignment_events`).Scan(&result.AssignmentEventCount); err != nil {
			return result, fmt.Errorf("count backup assignment events: %w", err)
		}
	}
	if result.SchemaVersion >= 8 {
		rows, err := db.QueryContext(ctx, `PRAGMA table_info(assignments)`)
		if err != nil {
			return result, fmt.Errorf("inspect backup assignment stop request schema: %w", err)
		}
		found := false
		for rows.Next() {
			var cid, notNull, primaryKey int
			var name, columnType string
			var defaultValue any
			if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
				_ = rows.Close()
				return result, fmt.Errorf("read backup assignment schema: %w", err)
			}
			if name == "stop_requested_at" {
				found = true
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return result, fmt.Errorf("iterate backup assignment schema: %w", err)
		}
		if err := rows.Close(); err != nil {
			return result, fmt.Errorf("close backup assignment schema: %w", err)
		}
		if !found {
			return result, fmt.Errorf("backup schema %d is missing assignments.stop_requested_at", result.SchemaVersion)
		}
	}
	if result.SchemaVersion >= 10 {
		for _, name := range []string{"agent_recovery_decisions", "agent_recovery_decisions_sequence", "agent_recovery_decisions_node_sequence", "agent_recovery_decisions_no_update", "agent_recovery_decisions_no_delete"} {
			objectType := "table"
			switch name {
			case "agent_recovery_decisions_sequence", "agent_recovery_decisions_node_sequence":
				objectType = "index"
			case "agent_recovery_decisions_no_update", "agent_recovery_decisions_no_delete":
				objectType = "trigger"
			}
			var count int
			if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_schema WHERE type=? AND name=?`, objectType, name).Scan(&count); err != nil {
				return result, fmt.Errorf("inspect backup agent recovery schema: %w", err)
			}
			if count != 1 {
				return result, fmt.Errorf("backup schema %d is missing required %s %q", result.SchemaVersion, objectType, name)
			}
		}
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM agent_recovery_decisions`).Scan(&result.AgentRecoveryDecisionCount); err != nil {
			return result, fmt.Errorf("count backup agent recovery decisions: %w", err)
		}
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM atoms`).Scan(&result.AtomCount); err != nil {
		return result, fmt.Errorf("count backup atoms: %w", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM revisions`).Scan(&result.RevisionCount); err != nil {
		return result, fmt.Errorf("count backup revisions: %w", err)
	}
	if result.SchemaVersion >= 5 {
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM enrolled_nodes`).Scan(&result.NodeCount); err != nil {
			return result, fmt.Errorf("count backup nodes: %w", err)
		}
	}
	rows, err := db.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return result, fmt.Errorf("check backup foreign keys: %w", err)
	}
	defer rows.Close()
	if rows.Next() {
		var table string
		var rowID any
		var parent string
		var constraint int
		if err := rows.Scan(&table, &rowID, &parent, &constraint); err != nil {
			return result, fmt.Errorf("read backup foreign-key check: %w", err)
		}
		return result, fmt.Errorf("backup has a foreign-key violation in table %q", table)
	}
	if err := rows.Err(); err != nil {
		return result, fmt.Errorf("iterate backup foreign-key check: %w", err)
	}
	return result, nil
}
