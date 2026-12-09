// Command atomik-etcd-migrate transfers validated Atomik state from a stopped
// SQLite database into a TLS-protected Etcd namespace.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/k18labs/atomik/internal/state"
)

const (
	maxMigrationSnapshotBytes = 512 << 20
	maxMigrationSourceBytes   = 256 << 20
	maxMigrationTimeout       = time.Hour
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "atomik-etcd-migrate:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("use 'export' or 'import'")
	}
	switch args[0] {
	case "export":
		return runExport(args[1:], stdout, stderr)
	case "import":
		return runImport(args[1:], stdout, stderr)
	default:
		return fmt.Errorf("unknown command %q; use 'export' or 'import'", args[0])
	}
}

func runExport(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("export", flag.ContinueOnError)
	flags.SetOutput(stderr)
	database := flags.String("database", "", "path to the Atomik SQLite database")
	snapshotPath := flags.String("snapshot", "", "new output snapshot path (must not exist)")
	stopped := flags.Bool("confirm-stopped", false, "confirm Atomik and all agents are stopped")
	timeout := flags.Duration("timeout", 5*time.Minute, "maximum export time (1s through 1h)")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}
	if !*stopped {
		return errors.New("export requires --confirm-stopped after stopping Atomik and all agents")
	}
	if strings.TrimSpace(*database) == "" || strings.TrimSpace(*snapshotPath) == "" {
		return errors.New("export requires --database and --snapshot")
	}
	if err := validateTimeout(*timeout); err != nil {
		return err
	}
	if err := checkMigrationSourceSize(*database); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	source, err := state.OpenMigrationSourceReadOnly(ctx, *database)
	if err != nil {
		return err
	}
	defer source.Close()
	snapshot, err := source.ExportMigrationSnapshot(ctx)
	if err != nil {
		return err
	}
	if err := state.VerifyMigrationSnapshot(snapshot); err != nil {
		return fmt.Errorf("verify exported snapshot: %w", err)
	}
	encoded, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return fmt.Errorf("encode migration snapshot: %w", err)
	}
	encoded = append(encoded, '\n')
	if len(encoded) > maxMigrationSnapshotBytes {
		return fmt.Errorf("encoded migration snapshot is %d bytes; limit is %d", len(encoded), maxMigrationSnapshotBytes)
	}
	if err := writeSnapshotAtomically(*snapshotPath, encoded); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Exported verified snapshot %s (%d bytes); digest=%s; counts=%s\n", *snapshotPath, len(encoded), snapshot.Digest, formatCounts(snapshot.Counts))
	return nil
}

func runImport(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("import", flag.ContinueOnError)
	flags.SetOutput(stderr)
	snapshotPath := flags.String("snapshot", "", "validated SQLite migration snapshot JSON")
	endpointsRaw := flags.String("endpoints", "", "comma-separated HTTPS Etcd endpoints")
	caPath := flags.String("tls-ca", "", "Etcd CA certificate PEM")
	certPath := flags.String("tls-cert", "", "Etcd client certificate PEM")
	keyPath := flags.String("tls-key", "", "Etcd client private key PEM")
	stopped := flags.Bool("confirm-stopped", false, "confirm Atomik and all agents are stopped")
	timeout := flags.Duration("timeout", 30*time.Minute, "maximum import time (1s through 1h)")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}
	if !*stopped {
		return errors.New("import requires --confirm-stopped after stopping Atomik and all agents")
	}
	if strings.TrimSpace(*snapshotPath) == "" || strings.TrimSpace(*endpointsRaw) == "" || strings.TrimSpace(*caPath) == "" || strings.TrimSpace(*certPath) == "" || strings.TrimSpace(*keyPath) == "" {
		return errors.New("import requires --snapshot, --endpoints, --tls-ca, --tls-cert, and --tls-key")
	}
	if err := validateTimeout(*timeout); err != nil {
		return err
	}
	snapshot, err := readMigrationSnapshot(*snapshotPath)
	if err != nil {
		return err
	}
	tlsConfig, err := loadEtcdTLS(*caPath, *certPath, *keyPath)
	if err != nil {
		return err
	}
	endpoints, err := parseEndpoints(*endpointsRaw)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	etcdStore, err := state.OpenEtcd(ctx, state.EtcdOptions{
		Endpoints: endpoints, TLS: tlsConfig, DialTimeout: 5 * time.Second,
		MaxTxnOps: 32, MaxTxnBytes: 64 << 10,
	})
	if err != nil {
		return fmt.Errorf("open Etcd target: %w", err)
	}
	defer etcdStore.Close()
	if err := etcdStore.ImportMigrationSnapshot(ctx, snapshot); err != nil {
		return fmt.Errorf("import migration snapshot: %w", err)
	}
	fmt.Fprintf(stdout, "Imported and verified snapshot; digest=%s; counts=%s\n", snapshot.Digest, formatCounts(snapshot.Counts))
	return nil
}

func validateTimeout(timeout time.Duration) error {
	if timeout < time.Second || timeout > maxMigrationTimeout {
		return fmt.Errorf("timeout must be from 1s through %s", maxMigrationTimeout)
	}
	return nil
}

func checkMigrationSourceSize(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve migration source path: %w", err)
	}
	var total int64
	for _, candidate := range []string{abs, abs + "-wal", abs + "-shm", abs + "-journal"} {
		info, err := os.Lstat(candidate)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect migration source component: %w", err)
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("SQLite database and sidecar files must be regular files, not symlinks or special files")
		}
		total += info.Size()
		if total > maxMigrationSourceBytes {
			return fmt.Errorf("SQLite database and sidecars exceed the %d-byte migration source limit", maxMigrationSourceBytes)
		}
	}
	return nil
}

func readMigrationSnapshot(path string) (*state.MigrationSnapshot, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve snapshot path: %w", err)
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return nil, fmt.Errorf("inspect snapshot: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("snapshot must be a regular file, not a symlink or special file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("snapshot permissions are too broad; require mode 0600 or stricter")
	}
	if info.Size() <= 0 || info.Size() > maxMigrationSnapshotBytes {
		return nil, fmt.Errorf("snapshot size must be from 1 through %d bytes", maxMigrationSnapshotBytes)
	}
	file, err := os.Open(abs)
	if err != nil {
		return nil, fmt.Errorf("open snapshot: %w", err)
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat opened snapshot: %w", err)
	}
	if !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) {
		return nil, errors.New("snapshot changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxMigrationSnapshotBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read snapshot: %w", err)
	}
	if len(data) == 0 || len(data) > maxMigrationSnapshotBytes {
		return nil, fmt.Errorf("snapshot size must be from 1 through %d bytes", maxMigrationSnapshotBytes)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var snapshot state.MigrationSnapshot
	if err := decoder.Decode(&snapshot); err != nil {
		return nil, fmt.Errorf("decode migration snapshot: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("snapshot contains more than one JSON value")
		}
		return nil, fmt.Errorf("read snapshot terminator: %w", err)
	}
	if err := state.VerifyMigrationSnapshot(&snapshot); err != nil {
		return nil, fmt.Errorf("verify migration snapshot: %w", err)
	}
	return &snapshot, nil
}

func writeSnapshotAtomically(path string, data []byte) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("snapshot output path is required")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve snapshot output path: %w", err)
	}
	if _, err := os.Lstat(abs); err == nil {
		return fmt.Errorf("snapshot output already exists: %s", abs)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect snapshot output: %w", err)
	}
	dir := filepath.Dir(abs)
	dirInfo, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("inspect snapshot output directory: %w", err)
	}
	if !dirInfo.IsDir() {
		return errors.New("snapshot output parent must be a directory")
	}
	temp, err := os.CreateTemp(dir, ".atomik-etcd-migration-*.tmp")
	if err != nil {
		return fmt.Errorf("create private snapshot temporary file: %w", err)
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return fmt.Errorf("restrict temporary snapshot permissions: %w", err)
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return fmt.Errorf("write temporary snapshot: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return fmt.Errorf("sync temporary snapshot: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close temporary snapshot: %w", err)
	}
	// A hard link publishes the fully written file atomically and fails if the
	// destination was created by another process; os.Rename could overwrite it.
	if err := os.Link(tempPath, abs); err != nil {
		return fmt.Errorf("publish snapshot without overwriting an existing file: %w", err)
	}
	if runtime.GOOS != "windows" {
		directory, err := os.Open(dir)
		if err != nil {
			return fmt.Errorf("open snapshot output directory for sync: %w", err)
		}
		syncErr := directory.Sync()
		closeErr := directory.Close()
		if syncErr != nil || closeErr != nil {
			return fmt.Errorf("sync snapshot output directory: %w", errors.Join(syncErr, closeErr))
		}
	}
	return nil
}

func loadEtcdTLS(caPath, certPath, keyPath string) (*tls.Config, error) {
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("read Etcd CA certificate: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("Etcd CA file contains no valid certificates")
	}
	clientCert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load Etcd client certificate and key: %w", err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{clientCert}}, nil
}

func parseEndpoints(raw string) ([]string, error) {
	parts := strings.Split(raw, ",")
	endpoints := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		endpoint := strings.TrimSpace(part)
		parsed, err := url.Parse(endpoint)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
			return nil, fmt.Errorf("invalid Etcd endpoint %q: require an HTTPS URL without embedded credentials or paths", endpoint)
		}
		if _, exists := seen[endpoint]; exists {
			return nil, fmt.Errorf("duplicate Etcd endpoint %q", endpoint)
		}
		seen[endpoint] = struct{}{}
		endpoints = append(endpoints, endpoint)
	}
	if len(endpoints) == 0 {
		return nil, errors.New("at least one Etcd endpoint is required")
	}
	return endpoints, nil
}

func formatCounts(counts state.MigrationSnapshotCounts) string {
	encoded, _ := json.Marshal(counts)
	return string(encoded)
}
