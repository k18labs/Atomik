package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"

	"github.com/k18labs/atomik/internal/network"
	"github.com/k18labs/atomik/internal/state"
)

const (
	stopConfirmationJournalVersion = 1
	maxStopConfirmationFileBytes   = 4 << 20
	maxStopConfirmationEntries     = 100_000
)

type stopConfirmation struct {
	AssignmentID       string                     `json:"assignment_id"`
	FencingEpoch       int64                      `json:"fencing_epoch"`
	CleanupComplete    bool                       `json:"cleanup_complete"`
	RecoveryReason     string                     `json:"recovery_reason,omitempty"`
	StopConfirmed      bool                       `json:"stop_confirmed,omitempty"`
	BondCleanupPending bool                       `json:"bond_cleanup_pending,omitempty"`
	BondInstalled      bool                       `json:"bond_installed,omitempty"`
	BondIdentity       network.AssignmentIdentity `json:"bond_identity,omitempty"`
	BondEvidence       network.Evidence           `json:"bond_evidence,omitempty"`
	BondRequest        network.InstallRequest     `json:"bond_request,omitempty"`
}

type stopConfirmationFile struct {
	Version int                `json:"version"`
	NodeID  string             `json:"node_id"`
	Entries []stopConfirmation `json:"entries"`
}

type stopConfirmationJournal struct {
	mu      sync.Mutex
	path    string
	nodeID  string
	entries map[string]stopConfirmation
}

func openStopConfirmationJournal(path, nodeID string) (*stopConfirmationJournal, error) {
	j := &stopConfirmationJournal{path: path, nodeID: nodeID, entries: make(map[string]stopConfirmation)}
	dirInfo, err := os.Lstat(filepath.Dir(path))
	if err != nil || dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return nil, errors.New("assignment stop journal directory must be a real directory")
	}
	if runtime.GOOS != "windows" && dirInfo.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("assignment stop journal directory permissions are too broad; require mode 0700 or stricter")
	}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return j, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open assignment stop journal: %w", err)
	}
	defer file.Close()
	pathInfo, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect assignment stop journal: %w", err)
	}
	fileInfo, err := file.Stat()
	if err != nil || pathInfo.Mode()&os.ModeSymlink != 0 || !pathInfo.Mode().IsRegular() || !os.SameFile(pathInfo, fileInfo) {
		return nil, errors.New("assignment stop journal must be a regular non-symlink file")
	}
	if runtime.GOOS != "windows" && fileInfo.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("assignment stop journal permissions are too broad; require mode 0600")
	}
	if fileInfo.Size() > maxStopConfirmationFileBytes {
		return nil, errors.New("assignment stop journal exceeds its size limit")
	}
	dec := json.NewDecoder(io.LimitReader(file, maxStopConfirmationFileBytes+1))
	dec.DisallowUnknownFields()
	var snapshot stopConfirmationFile
	if err := dec.Decode(&snapshot); err != nil {
		return nil, fmt.Errorf("decode assignment stop journal: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("assignment stop journal contains trailing data")
	}
	if snapshot.Version != stopConfirmationJournalVersion || snapshot.NodeID != nodeID || len(snapshot.Entries) > maxStopConfirmationEntries {
		return nil, errors.New("assignment stop journal has an unsupported version, node identity, or size")
	}
	for _, entry := range snapshot.Entries {
		if !validStopConfirmation(entry) {
			return nil, errors.New("assignment stop journal contains an invalid entry")
		}
		key := assignmentKey(entry.AssignmentID, entry.FencingEpoch)
		if _, exists := j.entries[key]; exists {
			return nil, errors.New("assignment stop journal contains duplicate assignment identities")
		}
		j.entries[key] = entry
	}
	return j, nil
}

func validRecoveryReason(reason string) bool {
	switch reason {
	case "", state.AgentRecoveryReasonAssignmentNotAdoptable, state.AgentRecoveryReasonControlPlaneUnavailable, state.AgentRecoveryReasonRunningProcessNotFound, state.AgentRecoveryReasonRuntimeIdentityAmbiguous:
		return true
	default:
		return false
	}
}

func validStopConfirmation(entry stopConfirmation) bool {
	if !validToken(entry.AssignmentID, 128, false) || entry.FencingEpoch <= 0 || !validRecoveryReason(entry.RecoveryReason) {
		return false
	}
	if !entry.BondCleanupPending {
		return entry.BondIdentity == (network.AssignmentIdentity{}) && entry.BondEvidence == (network.Evidence{}) && entry.BondRequest.Identity == (network.AssignmentIdentity{})
	}
	if entry.CleanupComplete || entry.BondIdentity.AssignmentID != entry.AssignmentID || entry.BondIdentity.FencingEpoch != entry.FencingEpoch || entry.BondRequest.Identity != entry.BondIdentity || entry.BondRequest.LocalEndpoint.Identity != entry.BondIdentity || entry.BondRequest.NodeID == "" {
		return false
	}
	if entry.BondInstalled {
		return entry.BondEvidence.ValidateFor(entry.BondIdentity) == nil
	}
	return entry.BondEvidence == (network.Evidence{})
}

func (j *stopConfirmationJournal) put(entry stopConfirmation) error {
	if j == nil {
		return nil
	}
	if !validStopConfirmation(entry) {
		return errors.New("invalid assignment stop confirmation")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	key := assignmentKey(entry.AssignmentID, entry.FencingEpoch)
	previous, existed := j.entries[key]
	j.entries[key] = entry
	if err := j.persistLocked(); err != nil {
		if existed {
			j.entries[key] = previous
		} else {
			delete(j.entries, key)
		}
		return err
	}
	return nil
}

func (j *stopConfirmationJournal) remove(assignmentID string, fencingEpoch int64) error {
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	key := assignmentKey(assignmentID, fencingEpoch)
	previous, existed := j.entries[key]
	if !existed {
		return nil
	}
	delete(j.entries, key)
	if err := j.persistLocked(); err != nil {
		j.entries[key] = previous
		return err
	}
	return nil
}

func (j *stopConfirmationJournal) snapshot() []stopConfirmation {
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	entries := make([]stopConfirmation, 0, len(j.entries))
	for _, entry := range j.entries {
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, k int) bool {
		if entries[i].AssignmentID == entries[k].AssignmentID {
			return entries[i].FencingEpoch < entries[k].FencingEpoch
		}
		return entries[i].AssignmentID < entries[k].AssignmentID
	})
	return entries
}

func (j *stopConfirmationJournal) persistLocked() error {
	if len(j.entries) > maxStopConfirmationEntries {
		return errors.New("assignment stop journal contains too many entries")
	}
	entries := make([]stopConfirmation, 0, len(j.entries))
	for _, entry := range j.entries {
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, k int) bool {
		if entries[i].AssignmentID == entries[k].AssignmentID {
			return entries[i].FencingEpoch < entries[k].FencingEpoch
		}
		return entries[i].AssignmentID < entries[k].AssignmentID
	})
	data, err := json.Marshal(stopConfirmationFile{Version: stopConfirmationJournalVersion, NodeID: j.nodeID, Entries: entries})
	if err != nil {
		return fmt.Errorf("encode assignment stop journal: %w", err)
	}
	if len(data) > maxStopConfirmationFileBytes {
		return errors.New("assignment stop journal exceeds its size limit")
	}
	dir := filepath.Dir(j.path)
	dirInfo, err := os.Lstat(dir)
	if err != nil || dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return errors.New("assignment stop journal directory must be a real directory")
	}
	if runtime.GOOS != "windows" && dirInfo.Mode().Perm()&0o077 != 0 {
		return errors.New("assignment stop journal directory permissions are too broad; require mode 0700 or stricter")
	}
	if info, err := os.Lstat(j.path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("assignment stop journal must be a regular non-symlink file")
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			return errors.New("assignment stop journal permissions are too broad; require mode 0600")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect assignment stop journal before replace: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".atomik-stop-confirmations-*.tmp")
	if err != nil {
		return fmt.Errorf("create assignment stop journal temporary file: %w", err)
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		_ = tmp.Close()
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("secure assignment stop journal: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write assignment stop journal: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync assignment stop journal: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close assignment stop journal: %w", err)
	}
	if err := os.Rename(tmpPath, j.path); err != nil {
		return fmt.Errorf("replace assignment stop journal: %w", err)
	}
	if runtime.GOOS != "windows" {
		directory, err := os.Open(dir)
		if err != nil {
			return fmt.Errorf("open assignment stop journal directory: %w", err)
		}
		syncErr := directory.Sync()
		closeErr := directory.Close()
		if err := errors.Join(syncErr, closeErr); err != nil {
			return fmt.Errorf("sync assignment stop journal directory: %w", err)
		}
	}
	ok = true
	return nil
}
