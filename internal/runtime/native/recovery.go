package native

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/k18labs/atomik/internal/cgroup"
	"github.com/k18labs/atomik/internal/network"
)

var ErrRecoveryUnsupported = errors.New("verified process adoption is unsupported on this platform")

// UpdateNetworkEvidence persists a newer verified provider view for the
// existing process. Identity, namespace, address, and credentials stay bound
// to the original launch intent.
func (r *Runtime) UpdateNetworkEvidence(ctx context.Context, handle Handle, evidence network.Evidence) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	record := r.processes[handle.ID]
	if record == nil {
		return ErrUnknownHandle
	}
	entry, exists := r.recovery[handle.ID]
	if !exists || entry.Network == nil {
		return errors.New("process has no durable verified network state")
	}
	select {
	case <-record.done:
		return os.ErrProcessDone
	default:
	}
	if err := validateNetworkEvidence(entry.Owner, evidence); err != nil {
		return err
	}
	previous := entry.Network.Evidence
	if previous.NamespaceInode != evidence.NamespaceInode || previous.OverlayAddress != evidence.OverlayAddress ||
		previous.WorkloadAddress != evidence.WorkloadAddress || previous.ViewVersion > evidence.ViewVersion ||
		previous.ViewVersion == evidence.ViewVersion && previous.PolicyDigest != evidence.PolicyDigest {
		return network.ErrIdentityMismatch
	}
	if previous.Equal(evidence) {
		return nil
	}
	priorEntry := entry
	next := *entry.Network
	next.Evidence = evidence
	entry.Network = &next
	r.recovery[handle.ID] = entry
	if err := r.persistRecoveryLocked(); err != nil {
		r.recovery[handle.ID] = priorEntry
		return fmt.Errorf("persist updated native process network evidence: %w", err)
	}
	return nil
}

func validateWorkloadAssignmentIdentity(owner WorkloadIdentity) error {
	if owner.AssignmentID == "" && owner.FencingEpoch == 0 {
		return nil
	}
	if owner.AssignmentID == "" || owner.FencingEpoch <= 0 || owner.AtomID == "" || owner.Generation <= 0 || owner.Replica < 0 {
		return errors.New("assignment ID, positive fencing epoch, and valid workload identity are required together")
	}
	if len(owner.AssignmentID) > 128 {
		return errors.New("assignment ID is invalid")
	}
	for i, c := range owner.AssignmentID {
		valid := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || (i > 0 && (c == '.' || c == '_' || c == '-'))
		if !valid {
			return errors.New("assignment ID is invalid")
		}
	}
	return nil
}

// Recover verifies durable process identities and adopts only exact matches.
// An unknown record is returned to the controller and is never treated as an
// exited workload that can safely be restarted.
func (r *Runtime) Recover(ctx context.Context) ([]RecoveredProcess, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	if r.recoveryFile == "" {
		r.mu.Unlock()
		return nil, errors.New("process recovery file is not configured")
	}
	if err := r.loadRecoveryLocked(); err != nil {
		r.mu.Unlock()
		return nil, err
	}
	entries := make([]recoveryEntry, 0, len(r.recovery))
	protectedHandles := make([]string, 0, len(r.recovery))
	for _, entry := range r.recovery {
		entries = append(entries, entry)
		protectedHandles = append(protectedHandles, entry.HandleID)
	}
	if r.logStore != nil && !r.logStoreProtected {
		if err := r.logStore.Protect(protectedHandles); err != nil {
			r.mu.Unlock()
			return nil, fmt.Errorf("protect recovered workload logs: %w", err)
		}
		r.logStoreProtected = true
	}
	r.mu.Unlock()
	sort.Slice(entries, func(i, j int) bool { return entries[i].HandleID < entries[j].HandleID })

	recovered := make([]RecoveredProcess, 0, len(entries))
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return recovered, err
		}
		pid, ticks, err := findVerifiedProcess(entry)
		if err != nil {
			recovered = append(recovered, RecoveredProcess{Owner: entry.Owner, Handle: Handle{ID: entry.HandleID}, Unknown: err.Error()})
			continue
		}
		pidfd, err := openVerifiedPidfd(pid, ticks, entry.Token)
		if err != nil {
			recovered = append(recovered, RecoveredProcess{Owner: entry.Owner, Handle: Handle{ID: entry.HandleID}, Unknown: "pin verified process identity: " + err.Error()})
			continue
		}
		if entry.Network != nil {
			if err := verifyNetworkLaunchProcess(pid, ticks, entry.Token, entry.Network); err != nil {
				_ = closeProcessHandle(pidfd)
				recovered = append(recovered, RecoveredProcess{Owner: entry.Owner, Handle: Handle{ID: entry.HandleID}, Unknown: err.Error()})
				continue
			}
		}
		var group = (*cgroup.Group)(nil)
		if entry.Cgroup {
			if r.cgroupRoot == "" {
				_ = closeProcessHandle(pidfd)
				recovered = append(recovered, RecoveredProcess{Owner: entry.Owner, Handle: Handle{ID: entry.HandleID}, Unknown: "process used cgroup limits but no cgroup root is configured"})
				continue
			}
			group, err = cgroup.Adopt(r.cgroupRoot, strings.ReplaceAll(entry.HandleID, "-", ""), pid, nil)
			if err != nil {
				_ = closeProcessHandle(pidfd)
				recovered = append(recovered, RecoveredProcess{Owner: entry.Owner, Handle: Handle{ID: entry.HandleID}, Unknown: "verify process cgroup: " + err.Error()})
				continue
			}
		}
		proc, err := os.FindProcess(pid)
		if err != nil {
			_ = closeProcessHandle(pidfd)
			recovered = append(recovered, RecoveredProcess{Owner: entry.Owner, Handle: Handle{ID: entry.HandleID}, Unknown: "open verified process: " + err.Error()})
			continue
		}
		cmd := &exec.Cmd{Process: proc}
		record := &processRecord{
			cmd: cmd, stdout: newRingBuffer(r.logLimit), stderr: newRingBuffer(r.logLimit),
			startedAt: entry.StartedAt, done: make(chan struct{}), cgroup: group,
			pid: pid, startTicks: ticks, token: entry.Token, owner: entry.Owner, recovered: true, pidfd: pidfd, network: entry.Network,
		}
		r.mu.Lock()
		if existing := r.processes[entry.HandleID]; existing != nil {
			r.mu.Unlock()
			_ = closeProcessHandle(pidfd)
			if group != nil {
				_ = group.CloseFD()
			}
			continue
		}
		r.processes[entry.HandleID] = record
		r.mu.Unlock()
		go r.waitAdopted(entry.HandleID, record)
		status := ProcessStatus{ID: entry.HandleID, PID: pid, State: ProcessRunning, StartedAt: entry.StartedAt}
		item := RecoveredProcess{Owner: entry.Owner, Handle: Handle{ID: entry.HandleID}, Status: status}
		if entry.Network != nil {
			evidence := entry.Network.Evidence
			item.NetworkEvidence = &evidence
		}
		recovered = append(recovered, item)
	}
	return recovered, nil
}

func (r *Runtime) waitAdopted(id string, record *processRecord) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for range ticker.C {
		alive, err := verifyProcessIdentity(record.pid, record.startTicks, record.token)
		if err == nil && alive {
			err = verifyProcessNetworkNamespace(record.pid, record.network)
		}
		r.mu.Lock()
		if err != nil {
			record.identityError = err.Error()
			r.mu.Unlock()
			continue
		}
		record.identityError = ""
		if alive {
			r.mu.Unlock()
			continue
		}
		remaining := false
		if record.cgroup != nil {
			empty, groupErr := record.cgroup.Empty()
			if groupErr != nil {
				record.identityError = "inspect recovered cgroup: " + groupErr.Error()
				r.mu.Unlock()
				continue
			}
			remaining = !empty
		} else {
			remaining, err = processGroupHasMembers(record.pid)
			if err != nil {
				record.identityError = "inspect original process group: " + err.Error()
				r.mu.Unlock()
				continue
			}
		}
		if remaining {
			record.identityError = "main process exited but original process group still has live members"
			r.mu.Unlock()
			continue
		}
		if r.processes[id] == record {
			record.finishedAt = time.Now().UTC()
			code := -1
			record.exitCode = &code
			close(record.done)
		}
		r.mu.Unlock()
		return
	}
}

func (r *Runtime) loadRecoveryLocked() error {
	if r.recoveryLoaded {
		return nil
	}
	markerPath := r.recoveryFile + ".initialized"
	file, err := os.Open(r.recoveryFile)
	if errors.Is(err, os.ErrNotExist) {
		if _, markerErr := os.Lstat(markerPath); markerErr == nil {
			return errors.New("process recovery registry is missing after initialization; refusing to assume no workloads are running")
		} else if !errors.Is(markerErr, os.ErrNotExist) {
			return fmt.Errorf("inspect process recovery marker: %w", markerErr)
		}
		// Publish an empty registry and its marker before the runtime can start
		// any owned workload. On later boots, a missing registry is ambiguous.
		if err := r.persistRecoveryLocked(); err != nil {
			return fmt.Errorf("initialize process recovery registry: %w", err)
		}
		if err := createRecoveryMarker(markerPath); err != nil {
			return err
		}
		r.recoveryLoaded = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("open process recovery registry: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat process recovery registry: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("process recovery registry is not a regular file")
	}
	if info.Mode().Perm()&0077 != 0 {
		return errors.New("process recovery registry permissions are too broad; require mode 0600")
	}
	dec := json.NewDecoder(io.LimitReader(file, 4<<20))
	dec.DisallowUnknownFields()
	var snapshot recoveryFile
	if err := dec.Decode(&snapshot); err != nil {
		return fmt.Errorf("decode process recovery registry: %w", err)
	}
	if snapshot.Version != 1 || len(snapshot.Entries) > 4096 {
		return errors.New("unsupported or oversized process recovery registry")
	}
	for _, entry := range snapshot.Entries {
		if entry.HandleID == "" || entry.Token == "" || entry.Executable == "" || entry.StartedAt.IsZero() {
			return errors.New("invalid process recovery record")
		}
		if entry.Owner.AtomID == "" || entry.Owner.Generation <= 0 || entry.Owner.Replica < 0 {
			return errors.New("process recovery record has invalid workload identity")
		}
		if err := validateWorkloadAssignmentIdentity(entry.Owner); err != nil {
			return fmt.Errorf("process recovery record has invalid assignment identity: %w", err)
		}
		if err := validateNetworkRecovery(entry.Owner, entry.Network); err != nil {
			return fmt.Errorf("process recovery record has invalid network identity: %w", err)
		}
		if _, exists := r.recovery[entry.HandleID]; exists {
			return errors.New("duplicate handle in process recovery registry")
		}
		if len(entry.Token) != 64 || entry.Device == 0 || entry.Inode == 0 {
			return errors.New("process recovery record has incomplete verification data")
		}
		r.recovery[entry.HandleID] = entry
	}
	if err := createRecoveryMarker(markerPath); err != nil {
		return err
	}
	r.recoveryLoaded = true
	return nil
}

func createRecoveryMarker(path string) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		info, statErr := os.Lstat(path)
		if statErr != nil {
			return fmt.Errorf("inspect process recovery marker: %w", statErr)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("process recovery marker is not a regular file")
		}
		if info.Mode().Perm()&0o077 != 0 {
			return errors.New("process recovery marker permissions are too broad; require mode 0600")
		}
		content, readErr := os.ReadFile(path)
		if readErr != nil || string(content) != "atomik-process-recovery-v1\n" {
			return errors.New("process recovery marker is invalid")
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("create process recovery marker: %w", err)
	}
	if _, err := file.WriteString("atomik-process-recovery-v1\n"); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return fmt.Errorf("write process recovery marker: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return fmt.Errorf("sync process recovery marker: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close process recovery marker: %w", err)
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("open process recovery directory: %w", err)
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("sync process recovery directory: %w", err)
	}
	return nil
}

func (r *Runtime) persistRecoveryLocked() error {
	if r.recoveryFile == "" {
		return errors.New("process recovery file is not configured")
	}
	if err := os.MkdirAll(filepath.Dir(r.recoveryFile), 0700); err != nil {
		return fmt.Errorf("create recovery directory: %w", err)
	}
	entries := make([]recoveryEntry, 0, len(r.recovery))
	for _, entry := range r.recovery {
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].HandleID < entries[j].HandleID })
	b, err := json.Marshal(recoveryFile{Version: 1, Entries: entries})
	if err != nil {
		return fmt.Errorf("encode process recovery registry: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(r.recoveryFile), ".atomik-recovery-*.tmp")
	if err != nil {
		return fmt.Errorf("create recovery temp file: %w", err)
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
		return fmt.Errorf("protect recovery registry: %w", err)
	}
	if _, err := tmp.Write(b); err != nil {
		return fmt.Errorf("write recovery registry: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync recovery registry: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close recovery registry: %w", err)
	}
	if err := os.Rename(name, r.recoveryFile); err != nil {
		return fmt.Errorf("replace recovery registry: %w", err)
	}
	directory, err := os.Open(filepath.Dir(r.recoveryFile))
	if err != nil {
		return fmt.Errorf("open recovery directory for sync: %w", err)
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	if err := errors.Join(syncErr, closeErr); err != nil {
		return fmt.Errorf("sync recovery directory: %w", err)
	}
	ok = true
	return nil
}
