package oci

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

const maxRegistryBytes = 1 << 20
const maxRegistryEntries = 4096

var (
	containerNamePattern = regexp.MustCompile(`^atomik-[a-f0-9]{32}$`)
	engineNamePattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$`)
	idPattern            = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
)

type OwnerIdentity struct {
	AtomID       string `json:"atom_id"`
	Generation   int64  `json:"generation"`
	Replica      int    `json:"replica"`
	AssignmentID string `json:"assignment_id,omitempty"`
	FencingEpoch int64  `json:"fencing_epoch,omitempty"`
}

type RecoveredContainer struct {
	Owner  OwnerIdentity `json:"owner"`
	Handle Handle        `json:"handle"`
	Status ProcessStatus `json:"status"`
}

type registryEntry struct {
	Owner     OwnerIdentity `json:"owner"`
	CreatedAt time.Time     `json:"created_at"`
}

type registryFile struct {
	Version   int                      `json:"version"`
	RuntimeID string                   `json:"runtime_id"`
	Entries   map[string]registryEntry `json:"entries"`
}

func validateOwner(owner OwnerIdentity) error {
	if !idPattern.MatchString(owner.AtomID) || owner.Generation <= 0 || owner.Replica < 0 {
		return errors.New("OCI workload owner requires an atom ID, positive generation, and non-negative replica")
	}
	if owner.AssignmentID == "" && owner.FencingEpoch == 0 {
		return nil
	}
	if !idPattern.MatchString(owner.AssignmentID) || owner.FencingEpoch <= 0 {
		return errors.New("OCI assignment ID and positive fencing epoch are required together")
	}
	return nil
}

func ownerLabels(owner OwnerIdentity) map[string]string {
	labels := map[string]string{
		"io.k18labs.atomik.atom-id":    owner.AtomID,
		"io.k18labs.atomik.generation": fmt.Sprintf("%d", owner.Generation),
		"io.k18labs.atomik.replica":    fmt.Sprintf("%d", owner.Replica),
	}
	if owner.AssignmentID != "" {
		labels["io.k18labs.atomik.assignment-id"] = owner.AssignmentID
		labels["io.k18labs.atomik.fencing-epoch"] = fmt.Sprintf("%d", owner.FencingEpoch)
	}
	return labels
}

func ownerFromLabels(labels map[string]string) (OwnerIdentity, error) {
	var owner OwnerIdentity
	owner.AtomID = labels["io.k18labs.atomik.atom-id"]
	generation, err := strconv.ParseInt(labels["io.k18labs.atomik.generation"], 10, 64)
	if err != nil || strconv.FormatInt(generation, 10) != labels["io.k18labs.atomik.generation"] {
		return OwnerIdentity{}, errors.New("missing or invalid Atomik generation label")
	}
	owner.Generation = generation
	replica, err := strconv.Atoi(labels["io.k18labs.atomik.replica"])
	if err != nil || strconv.Itoa(replica) != labels["io.k18labs.atomik.replica"] {
		return OwnerIdentity{}, errors.New("missing or invalid Atomik replica label")
	}
	owner.Replica = replica
	owner.AssignmentID = labels["io.k18labs.atomik.assignment-id"]
	if owner.AssignmentID != "" {
		epoch, err := strconv.ParseInt(labels["io.k18labs.atomik.fencing-epoch"], 10, 64)
		if err != nil || strconv.FormatInt(epoch, 10) != labels["io.k18labs.atomik.fencing-epoch"] {
			return OwnerIdentity{}, errors.New("missing or invalid Atomik fencing epoch label")
		}
		owner.FencingEpoch = epoch
	} else if labels["io.k18labs.atomik.fencing-epoch"] != "" {
		return OwnerIdentity{}, errors.New("fencing epoch label exists without assignment ID")
	}
	if err := validateOwner(owner); err != nil {
		return OwnerIdentity{}, err
	}
	return owner, nil
}

func sameOwner(a, b OwnerIdentity) bool { return a == b }

func readRegistry(filePath string) (registryFile, bool, error) {
	info, err := os.Lstat(filePath)
	if errors.Is(err, os.ErrNotExist) {
		return registryFile{}, false, nil
	}
	if err != nil {
		return registryFile{}, false, fmt.Errorf("inspect OCI recovery registry: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return registryFile{}, false, errors.New("OCI recovery registry must be a regular non-symlink file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return registryFile{}, false, errors.New("OCI recovery registry permissions are too broad; require mode 0600")
	}
	if info.Size() > maxRegistryBytes {
		return registryFile{}, false, errors.New("OCI recovery registry exceeds 1 MiB")
	}
	f, err := os.Open(filePath)
	if err != nil {
		return registryFile{}, false, fmt.Errorf("open OCI recovery registry: %w", err)
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return registryFile{}, false, errors.New("OCI recovery registry changed during inspection")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxRegistryBytes+1))
	if err != nil {
		return registryFile{}, false, fmt.Errorf("read OCI recovery registry: %w", err)
	}
	if len(b) > maxRegistryBytes {
		return registryFile{}, false, errors.New("OCI recovery registry exceeds 1 MiB")
	}
	var snapshot registryFile
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&snapshot); err != nil {
		return registryFile{}, false, fmt.Errorf("decode OCI recovery registry: %w", err)
	}
	if err := ensureJSONEOF(dec); err != nil {
		return registryFile{}, false, err
	}
	if snapshot.Version != 1 || !validRuntimeID(snapshot.RuntimeID) || len(snapshot.Entries) > maxRegistryEntries {
		return registryFile{}, false, errors.New("unsupported or invalid OCI recovery registry")
	}
	if snapshot.Entries == nil {
		snapshot.Entries = make(map[string]registryEntry)
	}
	for name, entry := range snapshot.Entries {
		if !containerNamePattern.MatchString(name) || entry.CreatedAt.IsZero() {
			return registryFile{}, false, errors.New("OCI recovery registry contains an invalid entry")
		}
		if err := validateOwner(entry.Owner); err != nil {
			return registryFile{}, false, fmt.Errorf("invalid OCI recovery owner: %w", err)
		}
	}
	return snapshot, true, nil
}

func recoveryMarkerPath(filePath string) string { return filePath + ".initialized" }

func readRecoveryMarker(markerPath string) (bool, error) {
	info, err := os.Lstat(markerPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect OCI recovery marker: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, errors.New("OCI recovery marker must be a regular non-symlink file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return false, errors.New("OCI recovery marker permissions are too broad; require mode 0600")
	}
	f, err := os.Open(markerPath)
	if err != nil {
		return false, fmt.Errorf("open OCI recovery marker: %w", err)
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return false, errors.New("OCI recovery marker changed during inspection")
	}
	b, err := io.ReadAll(io.LimitReader(f, 128))
	if err != nil || string(b) != "atomik-oci-recovery-v1\n" {
		return false, errors.New("OCI recovery marker is invalid")
	}
	return true, nil
}

func createRecoveryMarker(markerPath string) error {
	f, err := os.OpenFile(markerPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		if _, err := readRecoveryMarker(markerPath); err != nil {
			return err
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("create OCI recovery marker: %w", err)
	}
	if _, err := f.WriteString("atomik-oci-recovery-v1\n"); err != nil {
		_ = f.Close()
		_ = os.Remove(markerPath)
		return fmt.Errorf("write OCI recovery marker: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(markerPath)
		return fmt.Errorf("sync OCI recovery marker: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close OCI recovery marker: %w", err)
	}
	if runtime.GOOS != "windows" {
		dir, err := os.Open(filepath.Dir(markerPath))
		if err != nil {
			return fmt.Errorf("open OCI recovery directory: %w", err)
		}
		if err := errors.Join(dir.Sync(), dir.Close()); err != nil {
			return fmt.Errorf("sync OCI recovery directory: %w", err)
		}
	}
	return nil
}

func ensureJSONEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("OCI recovery registry contains trailing JSON")
		}
		return fmt.Errorf("OCI recovery registry contains trailing data: %w", err)
	}
	return nil
}

func (r *Runtime) persistRegistryLocked() error {
	if r.recoveryFile == "" {
		return errors.New("OCI recovery file is not configured")
	}
	if len(r.registry) > maxRegistryEntries {
		return errors.New("OCI recovery registry exceeds 4096 container limit")
	}
	dir := filepath.Dir(r.recoveryFile)
	if err := ensurePrivateRecoveryDirectory(dir); err != nil {
		return err
	}
	snapshot := registryFile{Version: 1, RuntimeID: r.identity, Entries: r.registry}
	b, err := json.Marshal(snapshot)
	if err != nil {
		return fmt.Errorf("encode OCI recovery registry: %w", err)
	}
	if len(b) > maxRegistryBytes {
		return errors.New("OCI recovery registry exceeds 1 MiB")
	}
	tmp, err := os.CreateTemp(dir, ".atomik-oci-recovery-*.tmp")
	if err != nil {
		return fmt.Errorf("create OCI recovery temporary file: %w", err)
	}
	name := tmp.Name()
	ok := false
	defer func() {
		_ = tmp.Close()
		if !ok {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		return fmt.Errorf("secure OCI recovery temporary file: %w", err)
	}
	if _, err := tmp.Write(b); err != nil {
		return fmt.Errorf("write OCI recovery registry: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync OCI recovery registry: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close OCI recovery registry: %w", err)
	}
	if err := os.Rename(name, r.recoveryFile); err != nil {
		return fmt.Errorf("replace OCI recovery registry: %w", err)
	}
	if runtime.GOOS != "windows" {
		f, err := os.Open(dir)
		if err != nil {
			return fmt.Errorf("open OCI recovery directory for sync: %w", err)
		}
		err = errors.Join(f.Sync(), f.Close())
		if err != nil {
			return fmt.Errorf("sync OCI recovery directory: %w", err)
		}
	}
	ok = true
	return nil
}

func ensurePrivateRecoveryDirectory(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create OCI recovery directory: %w", err)
	}
	info, err := os.Lstat(dir)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("OCI recovery parent must be a real directory")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return errors.New("OCI recovery directory permissions are too broad; require mode 0700")
	}
	return nil
}

func validRuntimeID(value string) bool {
	if len(value) != 32 {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func sortedContainerNames(entries map[string]registryEntry) []string {
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (r *Runtime) Recover(ctx context.Context) ([]RecoveredContainer, error) {
	if ctx == nil {
		return nil, errors.New("OCI recovery context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.recoveryFile == "" {
		return nil, errors.New("OCI recovery file is not configured")
	}
	allOutput, err := r.run(ctx, "ps", "--all", "--format", "{{.Names}}")
	if err != nil {
		return nil, fmt.Errorf("list all OCI containers for recovery: %w", err)
	}
	allNames := make(map[string]struct{})
	if allOutput != "" {
		for _, line := range strings.Split(allOutput, "\n") {
			name := strings.TrimSpace(line)
			if !engineNamePattern.MatchString(name) {
				return nil, errors.New("OCI engine returned a malformed container name during recovery")
			}
			if _, duplicate := allNames[name]; duplicate {
				return nil, errors.New("OCI engine returned duplicate container name during recovery")
			}
			allNames[name] = struct{}{}
		}
	}
	filteredOutput, err := r.run(ctx, "ps", "--all", "--filter", "label=io.k18labs.atomik.runtime="+r.identity, "--format", "{{.Names}}")
	if err != nil {
		return nil, fmt.Errorf("list labeled OCI containers for recovery: %w", err)
	}
	seen := make(map[string]struct{})
	if filteredOutput != "" {
		for _, line := range strings.Split(filteredOutput, "\n") {
			name := strings.TrimSpace(line)
			if !containerNamePattern.MatchString(name) {
				return nil, errors.New("OCI engine returned malformed labeled container name during recovery")
			}
			if _, duplicate := seen[name]; duplicate {
				return nil, errors.New("OCI engine returned duplicate labeled container name during recovery")
			}
			if _, registered := r.registry[name]; !registered {
				return nil, errors.New("OCI engine returned a labeled container absent from the recovery registry")
			}
			if _, listed := allNames[name]; !listed {
				return nil, errors.New("OCI engine returned inconsistent container listings during recovery")
			}
			seen[name] = struct{}{}
		}
	}
	recovered := make([]RecoveredContainer, 0, len(seen))
	for _, name := range sortedContainerNames(r.registry) {
		if _, exists := allNames[name]; !exists {
			continue
		}
		entry := r.registry[name]
		status, owner, err := r.inspectOwned(ctx, name)
		if err != nil {
			return nil, fmt.Errorf("verify OCI recovery container %s: %w", name, err)
		}
		if !sameOwner(owner, entry.Owner) {
			return nil, errors.New("OCI recovery container owner labels do not match durable registry")
		}
		if _, listed := seen[name]; !listed {
			return nil, errors.New("registered OCI container is missing its runtime ownership label")
		}
		recovered = append(recovered, RecoveredContainer{Owner: entry.Owner, Handle: Handle{ID: name}, Status: status})
	}
	// A successful complete engine listing that omits a registry entry means
	// the engine no longer has that container. Remove only these stale records.
	changed := false
	original := r.registry
	updated := make(map[string]registryEntry, len(original))
	for name, entry := range original {
		updated[name] = entry
	}
	for name := range r.registry {
		if _, exists := allNames[name]; !exists {
			delete(updated, name)
			changed = true
		}
	}
	if changed {
		r.registry = updated
		if err := r.persistRegistryLocked(); err != nil {
			r.registry = original
			return nil, fmt.Errorf("prune missing OCI containers from recovery registry: %w", err)
		}
		for name := range original {
			if _, exists := updated[name]; !exists {
				delete(r.known, name)
			}
		}
	}
	for _, item := range recovered {
		r.known[item.Handle.ID] = item.Owner
	}
	return recovered, nil
}

func (r *Runtime) inspectOwned(ctx context.Context, name string) (ProcessStatus, OwnerIdentity, error) {
	format := "{{json .Config.Labels}}\n{{.State.Status}}\n{{.State.ExitCode}}"
	output, err := r.run(ctx, "inspect", "--format", format, name)
	if err != nil {
		return ProcessStatus{}, OwnerIdentity{}, err
	}
	lines := strings.Split(output, "\n")
	if len(lines) != 3 {
		return ProcessStatus{}, OwnerIdentity{}, errors.New("malformed inspect output")
	}
	var labels map[string]string
	if err := json.Unmarshal([]byte(lines[0]), &labels); err != nil || labels == nil {
		return ProcessStatus{}, OwnerIdentity{}, errors.New("malformed container labels")
	}
	if labels["io.k18labs.atomik.runtime"] != r.identity {
		return ProcessStatus{}, OwnerIdentity{}, errors.New("container runtime label does not match")
	}
	owner, err := ownerFromLabels(labels)
	if err != nil {
		return ProcessStatus{}, OwnerIdentity{}, err
	}
	status := ProcessStatus{ID: name}
	switch lines[1] {
	case "created":
		status.State = ProcessCreated
	case "running":
		status.State = ProcessRunning
	case "exited", "dead":
		status.State = ProcessExited
	default:
		return ProcessStatus{}, OwnerIdentity{}, fmt.Errorf("unsupported container state %q", lines[1])
	}
	code, err := strconv.Atoi(lines[2])
	if err != nil || code < 0 {
		return ProcessStatus{}, OwnerIdentity{}, errors.New("invalid container exit code")
	}
	status.ExitCode = code
	return status, owner, nil
}
