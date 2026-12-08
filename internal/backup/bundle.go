// Package backup creates and restores versioned offline Atomik backups.
// Backup bundles contain SQLite state and credential hashes, never bearer tokens.
package backup

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/k18labs/atomik/internal/auth"
	"github.com/k18labs/atomik/internal/state"
)

const (
	formatVersion    = 1
	manifestName     = "manifest.json"
	databaseName     = "atomik.db"
	credentialsName  = "credentials.json"
	maxManifestBytes = 16 << 10
	maxCredentials   = 4 << 20
	maxDatabaseBytes = 8 << 30
	maxBundleEntries = 3
)

type manifest struct {
	FormatVersion int                   `json:"format_version"`
	CreatedAt     time.Time             `json:"created_at"`
	SchemaVersion int                   `json:"schema_version"`
	Files         map[string]fileRecord `json:"files"`
}

type fileRecord struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Create writes a self-contained ZIP backup without replacing an existing
// output. The archive contains a consistent SQLite snapshot, the credential
// hash file, and a manifest with the database schema version and file hashes.
// credentialsPath must be the private local credentials.json file.
func Create(ctx context.Context, store *state.Store, credentialsPath, outputPath string) error {
	if store == nil {
		return errors.New("backup state store is required")
	}
	if strings.TrimSpace(credentialsPath) == "" || strings.TrimSpace(outputPath) == "" {
		return errors.New("credentials and output paths are required")
	}
	credInfo, err := os.Lstat(credentialsPath)
	if err != nil {
		return fmt.Errorf("inspect credentials: %w", err)
	}
	if !credInfo.Mode().IsRegular() || credInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("credentials must be a regular file, not a symlink")
	}
	if credInfo.Size() > maxCredentials {
		return errors.New("credentials file exceeds backup size limit")
	}
	manager, err := auth.Open(credentialsPath)
	if err != nil {
		return fmt.Errorf("validate source credentials: %w", err)
	}
	if len(manager.List()) == 0 {
		return errors.New("cannot back up credentials with no active identities")
	}
	credentials, err := readPrivateRegular(credentialsPath, maxCredentials)
	if err != nil {
		return fmt.Errorf("read credentials: %w", err)
	}
	outputAbs, err := filepath.Abs(outputPath)
	if err != nil {
		return fmt.Errorf("resolve backup output: %w", err)
	}
	if _, err := os.Lstat(outputAbs); err == nil {
		return errors.New("backup output already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect backup output: %w", err)
	}
	parent := filepath.Dir(outputAbs)
	parentInfo, err := os.Stat(parent)
	if err != nil {
		return fmt.Errorf("inspect backup output directory: %w", err)
	}
	if !parentInfo.IsDir() {
		return errors.New("backup output parent is not a directory")
	}
	workDir, err := os.MkdirTemp(parent, ".atomik-backup-work-*")
	if err != nil {
		return fmt.Errorf("create private backup workspace: %w", err)
	}
	defer os.RemoveAll(workDir)
	credentialsPathInWork := filepath.Join(workDir, credentialsName)
	if err := writePrivate(credentialsPathInWork, credentials); err != nil {
		return fmt.Errorf("stage credentials: %w", err)
	}
	stagedManager, err := auth.Open(credentialsPathInWork)
	if err != nil {
		return fmt.Errorf("validate credentials: %w", err)
	}
	if len(stagedManager.List()) == 0 {
		return errors.New("cannot back up credentials with no active identities")
	}
	databasePath := filepath.Join(workDir, databaseName)
	if err := store.Backup(ctx, databasePath); err != nil {
		return err
	}
	databaseInfo, err := os.Stat(databasePath)
	if err != nil {
		return fmt.Errorf("inspect SQLite snapshot: %w", err)
	}
	if databaseInfo.Size() > maxDatabaseBytes {
		return errors.New("SQLite snapshot exceeds backup size limit")
	}
	info, err := state.ValidateBackup(ctx, databasePath)
	if err != nil {
		return fmt.Errorf("validate SQLite snapshot: %w", err)
	}
	if info.AtomCount < 0 || info.RevisionCount < 0 {
		return errors.New("SQLite snapshot contains invalid record counts")
	}
	files := map[string]fileRecord{}
	for name, path := range map[string]string{databaseName: databasePath, credentialsName: credentialsPathInWork} {
		record, err := hashFile(path)
		if err != nil {
			return fmt.Errorf("hash %s: %w", name, err)
		}
		files[name] = record
	}
	manifestBytes, err := json.Marshal(manifest{FormatVersion: formatVersion, CreatedAt: time.Now().UTC(), SchemaVersion: info.SchemaVersion, Files: files})
	if err != nil {
		return fmt.Errorf("encode backup manifest: %w", err)
	}
	archiveTemp, err := os.CreateTemp(parent, ".atomik-backup-*.tmp")
	if err != nil {
		return fmt.Errorf("create backup archive: %w", err)
	}
	archiveTempPath := archiveTemp.Name()
	defer os.Remove(archiveTempPath)
	if err := archiveTemp.Chmod(0600); err != nil {
		_ = archiveTemp.Close()
		return fmt.Errorf("secure backup archive: %w", err)
	}
	zipWriter := zip.NewWriter(archiveTemp)
	if err := writeEntry(zipWriter, manifestName, strings.NewReader(string(manifestBytes)), int64(len(manifestBytes))); err != nil {
		_ = zipWriter.Close()
		_ = archiveTemp.Close()
		return err
	}
	for _, name := range []string{databaseName, credentialsName} {
		path := databasePath
		if name == credentialsName {
			path = credentialsPathInWork
		}
		f, err := os.Open(path)
		if err != nil {
			_ = zipWriter.Close()
			_ = archiveTemp.Close()
			return fmt.Errorf("open staged %s: %w", name, err)
		}
		stat, err := f.Stat()
		if err != nil {
			_ = f.Close()
			_ = zipWriter.Close()
			_ = archiveTemp.Close()
			return fmt.Errorf("inspect staged %s: %w", name, err)
		}
		if err := writeEntry(zipWriter, name, f, stat.Size()); err != nil {
			_ = f.Close()
			_ = zipWriter.Close()
			_ = archiveTemp.Close()
			return err
		}
		if err := f.Close(); err != nil {
			_ = zipWriter.Close()
			_ = archiveTemp.Close()
			return fmt.Errorf("close staged %s: %w", name, err)
		}
	}
	if err := zipWriter.Close(); err != nil {
		_ = archiveTemp.Close()
		return fmt.Errorf("finish backup archive: %w", err)
	}
	if err := archiveTemp.Sync(); err != nil {
		_ = archiveTemp.Close()
		return fmt.Errorf("sync backup archive: %w", err)
	}
	if err := archiveTemp.Close(); err != nil {
		return fmt.Errorf("close backup archive: %w", err)
	}
	if err := os.Link(archiveTempPath, outputAbs); err != nil {
		return fmt.Errorf("publish backup without replacing existing output: %w", err)
	}
	if err := syncDir(parent); err != nil {
		_ = os.Remove(outputAbs)
		_ = syncDir(parent)
		return fmt.Errorf("sync published backup directory: %w", err)
	}
	return nil
}

// Restore verifies a bundle and atomically installs its database and
// credentials into a new data directory. Existing paths are never replaced.
func Restore(ctx context.Context, bundlePath, targetDataDir string) error {
	if strings.TrimSpace(bundlePath) == "" || strings.TrimSpace(targetDataDir) == "" {
		return errors.New("bundle and target data directory are required")
	}
	targetAbs, err := filepath.Abs(targetDataDir)
	if err != nil {
		return fmt.Errorf("resolve restore target: %w", err)
	}
	if _, err := os.Lstat(targetAbs); err == nil {
		return errors.New("restore target already exists; choose a new data directory")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect restore target: %w", err)
	}
	parent := filepath.Dir(targetAbs)
	parentInfo, err := os.Stat(parent)
	if err != nil {
		return fmt.Errorf("inspect restore target parent: %w", err)
	}
	if !parentInfo.IsDir() {
		return errors.New("restore target parent is not a directory")
	}
	bundleAbs, err := filepath.Abs(bundlePath)
	if err != nil {
		return fmt.Errorf("resolve backup bundle: %w", err)
	}
	bundleInfo, err := os.Lstat(bundleAbs)
	if err != nil {
		return fmt.Errorf("inspect backup bundle: %w", err)
	}
	if !bundleInfo.Mode().IsRegular() || bundleInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("backup bundle must be a regular file, not a symlink")
	}
	workDir, err := os.MkdirTemp(parent, ".atomik-restore-work-*")
	if err != nil {
		return fmt.Errorf("create private restore workspace: %w", err)
	}
	defer os.RemoveAll(workDir)
	databasePath := filepath.Join(workDir, databaseName)
	credentialsPath := filepath.Join(workDir, credentialsName)
	info, err := extractBundle(ctx, bundleAbs, workDir, databasePath, credentialsPath)
	if err != nil {
		return err
	}
	stateInfo, err := state.ValidateBackup(ctx, databasePath)
	if err != nil {
		return fmt.Errorf("validate restored SQLite snapshot: %w", err)
	}
	if stateInfo.SchemaVersion != info.SchemaVersion {
		return fmt.Errorf("backup manifest schema version %d does not match database version %d", info.SchemaVersion, stateInfo.SchemaVersion)
	}
	manager, err := auth.Open(credentialsPath)
	if err != nil {
		return fmt.Errorf("validate restored credentials: %w", err)
	}
	if len(manager.List()) == 0 {
		return errors.New("backup contains no active credentials")
	}
	if err := syncDir(workDir); err != nil {
		return fmt.Errorf("sync restore workspace: %w", err)
	}
	if err := renameNoReplace(workDir, targetAbs); err != nil {
		return fmt.Errorf("publish restored data directory without replacing existing target: %w", err)
	}
	if err := syncDir(parent); err != nil {
		rollbackErr := renameNoReplace(targetAbs, workDir)
		if rollbackErr == nil {
			_ = syncDir(parent)
			return fmt.Errorf("sync published restore directory: %w", err)
		}
		return errors.Join(fmt.Errorf("restore was published but its parent directory could not be synced: %w", err), fmt.Errorf("roll back published restore: %w", rollbackErr))
	}
	return nil
}

func extractBundle(ctx context.Context, bundlePath, workDir, databasePath, credentialsPath string) (manifest, error) {
	var result manifest
	bundleInfo, err := os.Lstat(bundlePath)
	if err != nil {
		return result, fmt.Errorf("inspect backup bundle: %w", err)
	}
	if !bundleInfo.Mode().IsRegular() || bundleInfo.Mode()&os.ModeSymlink != 0 {
		return result, errors.New("backup bundle must be a regular file, not a symlink")
	}
	archive, err := os.Open(bundlePath)
	if err != nil {
		return result, fmt.Errorf("open backup bundle: %w", err)
	}
	defer archive.Close()
	openedInfo, err := archive.Stat()
	if err != nil || !openedInfo.Mode().IsRegular() || !os.SameFile(bundleInfo, openedInfo) {
		return result, errors.New("backup bundle changed while opening")
	}
	r, err := zip.NewReader(archive, openedInfo.Size())
	if err != nil {
		return result, fmt.Errorf("read backup bundle: %w", err)
	}
	if len(r.File) != maxBundleEntries {
		return result, fmt.Errorf("backup bundle has %d entries; want exactly %d", len(r.File), maxBundleEntries)
	}
	entries := make(map[string]*zip.File, len(r.File))
	for _, f := range r.File {
		if f.Name != manifestName && f.Name != databaseName && f.Name != credentialsName {
			return result, fmt.Errorf("backup bundle contains unexpected entry %q", f.Name)
		}
		if _, exists := entries[f.Name]; exists {
			return result, fmt.Errorf("backup bundle contains duplicate entry %q", f.Name)
		}
		if !f.Mode().IsRegular() || f.UncompressedSize64 > maxEntrySize(f.Name) {
			return result, fmt.Errorf("backup bundle entry %q has an invalid type or size", f.Name)
		}
		entries[f.Name] = f
	}
	if len(entries) != maxBundleEntries {
		return result, errors.New("backup bundle is missing a required entry")
	}
	manifestBytes, err := readEntry(ctx, entries[manifestName], maxManifestBytes)
	if err != nil {
		return result, fmt.Errorf("read backup manifest: %w", err)
	}
	decoder := json.NewDecoder(strings.NewReader(string(manifestBytes)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil {
		return result, fmt.Errorf("decode backup manifest: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return result, errors.New("backup manifest contains trailing data")
	}
	if result.FormatVersion != formatVersion {
		return result, fmt.Errorf("unsupported backup format version %d", result.FormatVersion)
	}
	if result.CreatedAt.IsZero() || result.SchemaVersion < 1 || result.Files == nil || len(result.Files) != 2 {
		return result, errors.New("backup manifest is incomplete")
	}
	for _, name := range []string{databaseName, credentialsName} {
		record, ok := result.Files[name]
		if !ok || record.Size < 0 || record.SHA256 == "" {
			return result, fmt.Errorf("backup manifest is missing metadata for %q", name)
		}
		if _, err := hex.DecodeString(record.SHA256); err != nil || len(record.SHA256) != sha256.Size*2 {
			return result, fmt.Errorf("backup manifest has invalid checksum for %q", name)
		}
		if record.Size != int64(entries[name].UncompressedSize64) {
			return result, fmt.Errorf("backup manifest size for %q does not match archive", name)
		}
	}
	for _, spec := range []struct {
		name string
		path string
	}{{databaseName, databasePath}, {credentialsName, credentialsPath}} {
		if err := copyEntry(ctx, entries[spec.name], spec.path); err != nil {
			return result, fmt.Errorf("extract %s: %w", spec.name, err)
		}
		record, _ := result.Files[spec.name]
		actual, err := hashFile(spec.path)
		if err != nil {
			return result, fmt.Errorf("hash extracted %s: %w", spec.name, err)
		}
		if actual.Size != record.Size || actual.SHA256 != record.SHA256 {
			return result, fmt.Errorf("backup checksum mismatch for %q", spec.name)
		}
	}
	return result, nil
}

func maxEntrySize(name string) uint64 {
	switch name {
	case manifestName:
		return maxManifestBytes
	case credentialsName:
		return maxCredentials
	case databaseName:
		return maxDatabaseBytes
	default:
		return 0
	}
}

func readEntry(ctx context.Context, file *zip.File, max int64) ([]byte, error) {
	if file == nil || file.UncompressedSize64 > uint64(max) {
		return nil, errors.New("entry exceeds size limit")
	}
	r, err := file.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	limited := io.LimitReader(&contextReader{ctx: ctx, r: r}, max+1)
	b, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max || uint64(len(b)) != file.UncompressedSize64 {
		return nil, errors.New("entry size does not match archive metadata")
	}
	return b, nil
}

func copyEntry(ctx context.Context, file *zip.File, destination string) error {
	if file == nil || file.UncompressedSize64 > maxEntrySize(filepath.Base(destination)) {
		return errors.New("entry exceeds size limit")
	}
	r, err := file.Open()
	if err != nil {
		return err
	}
	defer r.Close()
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	limited := io.LimitReader(&contextReader{ctx: ctx, r: r}, int64(file.UncompressedSize64)+1)
	n, copyErr := io.Copy(out, limited)
	if copyErr == nil && uint64(n) != file.UncompressedSize64 {
		copyErr = errors.New("entry size does not match archive metadata")
	}
	if copyErr == nil {
		copyErr = out.Sync()
	}
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(destination)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(destination)
		return closeErr
	}
	return nil
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

func writeEntry(w *zip.Writer, name string, reader io.Reader, size int64) error {
	header := &zip.FileHeader{Name: name, Method: zip.Store, UncompressedSize64: uint64(size)}
	header.SetMode(0600)
	entry, err := w.CreateHeader(header)
	if err != nil {
		return fmt.Errorf("create archive entry %q: %w", name, err)
	}
	if _, err := io.Copy(entry, reader); err != nil {
		return fmt.Errorf("write archive entry %q: %w", name, err)
	}
	return nil
}

func hashFile(path string) (fileRecord, error) {
	var record fileRecord
	f, err := os.Open(path)
	if err != nil {
		return record, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return record, err
	}
	record.Size = n
	record.SHA256 = hex.EncodeToString(h.Sum(nil))
	return record, nil
}

func readPrivateRegular(path string, max int64) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Size() > max {
		return nil, errors.New("credentials must be a bounded regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !after.Mode().IsRegular() || !os.SameFile(before, after) || after.Size() > max {
		return nil, errors.New("credentials changed while opening")
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max || int64(len(b)) != after.Size() {
		return nil, errors.New("credentials changed while reading")
	}
	return b, nil
}

func writePrivate(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	return f.Close()
}
