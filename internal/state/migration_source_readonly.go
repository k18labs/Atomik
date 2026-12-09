package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

const maxMigrationSourceCopyBytes int64 = 256 << 20

// OpenMigrationSourceReadOnly opens an existing current-schema SQLite database
// for migration export without running migrations or writing beside the source.
// It copies the database, WAL, and rollback journal to a private temporary
// directory first. SQLite may create or recover sidecars only in that copy.
// The caller must stop Atomik before exporting so the source files are stable.
func OpenMigrationSourceReadOnly(ctx context.Context, path string) (*Store, error) {
	if ctx == nil || strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: migration source path and context are required", ErrInvalid)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve migration source path: %w", err)
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return nil, fmt.Errorf("inspect migration source: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("migration source must be an existing regular file, not a symlink or special file")
	}
	if err := validateBackupPermissions(info); err != nil {
		return nil, fmt.Errorf("migration source: %w", err)
	}

	copyDir, err := makePrivateMigrationSourceCopyDir(abs)
	if err != nil {
		return nil, fmt.Errorf("create private migration source copy directory: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(copyDir)
		}
	}()
	copyPath := filepath.Join(copyDir, "atomik.db")
	if err := copyMigrationSourceFiles(abs, copyPath); err != nil {
		return nil, err
	}
	if err := recoverMigrationSourceCopy(ctx, copyPath); err != nil {
		return nil, err
	}

	uriPath := filepath.ToSlash(copyPath)
	if len(uriPath) >= 2 && uriPath[1] == ':' {
		uriPath = "/" + uriPath
	}
	u := url.URL{Scheme: "file", Path: uriPath}
	db, err := sql.Open("sqlite", u.String()+"?mode=ro")
	if err != nil {
		return nil, fmt.Errorf("open migration source copy read-only: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	closeOnError := func(err error) (*Store, error) {
		_ = db.Close()
		return nil, err
	}
	if err := db.PingContext(ctx); err != nil {
		return closeOnError(fmt.Errorf("connect to migration source copy read-only: %w", err))
	}
	var version int
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&version); err != nil {
		return closeOnError(fmt.Errorf("read migration source schema version: %w", err))
	}
	if version != schemaVersion {
		return closeOnError(fmt.Errorf("%w: migration source schema version is %d, expected %d; update the source with Atomik before exporting", ErrMigrationSnapshotCorrupt, version, schemaVersion))
	}
	var integrity string
	if err := db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&integrity); err != nil {
		return closeOnError(fmt.Errorf("check migration source integrity: %w", err))
	}
	if integrity != "ok" {
		return closeOnError(fmt.Errorf("migration source integrity check failed: %s", integrity))
	}
	store := &Store{db: db, cleanupPath: copyDir}
	cleanup = false
	return store, nil
}

func makePrivateMigrationSourceCopyDir(sourceDB string) (string, error) {
	sourceDir, err := filepath.EvalSymlinks(filepath.Dir(sourceDB))
	if err != nil {
		return "", fmt.Errorf("resolve migration source directory: %w", err)
	}
	primary := os.TempDir()
	parent := filepath.Dir(primary)
	bases := []string{primary, parent}
	if cache, cacheErr := os.UserCacheDir(); cacheErr == nil && cache != "" {
		resolvedCache, resolveErr := filepath.EvalSymlinks(cache)
		if os.IsNotExist(resolveErr) {
			if resolvedParent, parentErr := filepath.EvalSymlinks(filepath.Dir(cache)); parentErr == nil {
				resolvedCache = filepath.Join(resolvedParent, filepath.Base(cache))
				resolveErr = nil
			}
		}
		if resolveErr == nil && !pathWithin(sourceDir, resolvedCache) {
			if err := os.MkdirAll(resolvedCache, 0o700); err == nil {
				bases = append(bases, resolvedCache)
			}
		}
	}
	for _, base := range bases {
		resolvedBase, err := filepath.EvalSymlinks(base)
		if err != nil {
			continue
		}
		if samePath(resolvedBase, sourceDir) {
			continue
		}
		copyDir, err := os.MkdirTemp(base, "atomik-migration-source-")
		if err != nil {
			continue
		}
		resolvedCopy, resolveErr := filepath.EvalSymlinks(copyDir)
		if resolveErr == nil && !pathWithin(sourceDir, resolvedCopy) {
			return copyDir, nil
		}
		_ = os.RemoveAll(copyDir)
	}
	return "", errors.New("could not create a private migration copy directory outside the source directory")
}

func samePath(left, right string) bool {
	leftInfo, leftErr := os.Stat(left)
	rightInfo, rightErr := os.Stat(right)
	return leftErr == nil && rightErr == nil && os.SameFile(leftInfo, rightInfo)
}

func pathWithin(parent, candidate string) bool {
	relative, err := filepath.Rel(parent, candidate)
	if err != nil {
		return false
	}
	if relative == "." || relative == ".." {
		return relative == "."
	}
	return !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

func copyMigrationSourceFiles(sourceDB, copyDB string) error {
	var total int64
	for _, suffix := range []string{"", "-wal", "-journal"} {
		sourcePath := sourceDB + suffix
		info, err := os.Lstat(sourcePath)
		if os.IsNotExist(err) && suffix != "" {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect migration source component: %w", err)
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("migration source component %q must be a regular file, not a symlink or special file", sourcePath)
		}
		if err := validateBackupPermissions(info); err != nil {
			return fmt.Errorf("migration source component %q: %w", sourcePath, err)
		}
		if info.Size() < 0 || total+info.Size() > maxMigrationSourceCopyBytes {
			return fmt.Errorf("SQLite database, WAL, and journal exceed the %d-byte migration source limit", maxMigrationSourceCopyBytes)
		}
		input, err := os.Open(sourcePath)
		if err != nil {
			return fmt.Errorf("open migration source component: %w", err)
		}
		openedInfo, err := input.Stat()
		if err != nil {
			_ = input.Close()
			return fmt.Errorf("stat opened migration source component: %w", err)
		}
		if !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) || openedInfo.Size() != info.Size() {
			_ = input.Close()
			return errors.New("migration source changed while opening; ensure Atomik and its agents are stopped")
		}
		outputPath := copyDB + suffix
		output, err := os.OpenFile(outputPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			_ = input.Close()
			return fmt.Errorf("create private migration source component copy: %w", err)
		}
		written, copyErr := io.Copy(output, io.LimitReader(input, maxMigrationSourceCopyBytes-total+1))
		inputErr := input.Close()
		if copyErr != nil || inputErr != nil || written != info.Size() {
			_ = output.Close()
			if copyErr != nil || inputErr != nil {
				return fmt.Errorf("copy migration source component (copied %d of %d bytes): %w", written, info.Size(), errors.Join(copyErr, inputErr))
			}
			return fmt.Errorf("copy migration source component: source changed size (copied %d of %d bytes)", written, info.Size())
		}
		if err := output.Sync(); err != nil {
			_ = output.Close()
			return fmt.Errorf("sync private migration source component copy: %w", err)
		}
		if err := output.Close(); err != nil {
			return fmt.Errorf("close private migration source component copy: %w", err)
		}
		total += written
	}
	return nil
}

func recoverMigrationSourceCopy(ctx context.Context, copyPath string) error {
	// Open a writable handle only to the private copy. SQLite may roll back a
	// hot journal or rebuild the WAL shared-memory index here; no app schema
	// migration is run, and all such writes are discarded when the copy is
	// removed after export.
	db, err := sql.Open("sqlite", copyPath)
	if err != nil {
		return fmt.Errorf("open private migration source copy for SQLite recovery: %w", err)
	}
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return fmt.Errorf("connect to private migration source copy: %w", err)
	}
	var integrity string
	if err := db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&integrity); err != nil {
		_ = db.Close()
		return fmt.Errorf("recover and check private migration source copy: %w", err)
	}
	if err := db.Close(); err != nil {
		return fmt.Errorf("close private migration source copy: %w", err)
	}
	if integrity != "ok" {
		return fmt.Errorf("migration source copy integrity check failed: %s", integrity)
	}
	return nil
}
