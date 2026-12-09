package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/runtime/native"
	"github.com/k18labs/atomik/internal/secrets"
	"github.com/k18labs/atomik/internal/state"
)

const (
	assignmentStopGrace       = 2 * time.Second
	assignmentRenewalInterval = 10 * time.Second
	assignmentRecoveryPoll    = 5 * time.Second
)

type AssignmentControl interface {
	ListAssignments(context.Context, string) ([]AssignmentEnvelope, error)
	RecordRecoveryDecision(context.Context, string, string, int64, string, string) error
	AcknowledgeAssignment(context.Context, string, string, int64) error
	MarkAssignmentStarting(context.Context, string, string, int64) error
	MarkAssignmentStarted(context.Context, string, string, int64) error
	RenewAssignmentLease(context.Context, string, string, int64) error
	MarkAssignmentStopped(context.Context, string, string, int64) error
}

type AssignmentRuntime interface {
	Prepare(context.Context, domain.AtomSpec) (native.Prepared, error)
	StartOwned(context.Context, native.Prepared, native.WorkloadIdentity) (native.Handle, error)
	Recover(context.Context) ([]native.RecoveredProcess, error)
	Inspect(context.Context, native.Handle) (native.ProcessStatus, error)
	Stop(context.Context, native.Handle, time.Duration) error
	Cleanup(context.Context, native.Handle) error
}

type AssignmentArtifacts interface {
	OpenDigest(string) (*os.File, error)
}

type managedAssignment struct {
	assignmentID              string
	fencingEpoch              int64
	handle                    native.Handle
	lastRenewal               time.Time
	leaseExpires              time.Time
	stopped                   bool
	recovered                 bool
	recoveryDecision          string
	recoveryReason            string
	recoveryDecisionPersisted bool
}

type pendingRecoveryDecision struct {
	assignmentID string
	fencingEpoch int64
	decision     string
	reasonCode   string
}

// AssignmentWorker reconciles fenced assignments with trusted native host
// processes. Native execution is process supervision, not sandboxing.
type AssignmentWorker struct {
	ctx            context.Context
	nodeID         string
	control        AssignmentControl
	runtime        AssignmentRuntime
	artifacts      AssignmentArtifacts
	secretResolver secrets.Resolver

	mu              sync.Mutex
	recovered       bool
	stopping        bool
	processes       map[string]*managedAssignment
	blocked         map[string]struct{}
	pendingRecovery map[string]pendingRecoveryDecision
	stopJournal     *stopConfirmationJournal
}

func NewAssignmentWorker(ctx context.Context, nodeID string, control AssignmentControl, runtime AssignmentRuntime, artifacts AssignmentArtifacts, resolvers ...secrets.Resolver) (*AssignmentWorker, error) {
	return newAssignmentWorker(ctx, nodeID, control, runtime, artifacts, "", resolvers...)
}

// NewAssignmentWorkerWithStopJournal creates a worker whose confirmed local
// stops are durably retried against the control plane after a restart.
func NewAssignmentWorkerWithStopJournal(ctx context.Context, nodeID string, control AssignmentControl, runtime AssignmentRuntime, artifacts AssignmentArtifacts, journalPath string, resolvers ...secrets.Resolver) (*AssignmentWorker, error) {
	if strings.TrimSpace(journalPath) == "" || !filepath.IsAbs(journalPath) || filepath.Clean(journalPath) != journalPath {
		return nil, errors.New("assignment stop journal path must be an absolute clean path")
	}
	return newAssignmentWorker(ctx, nodeID, control, runtime, artifacts, journalPath, resolvers...)
}

func newAssignmentWorker(ctx context.Context, nodeID string, control AssignmentControl, runtime AssignmentRuntime, artifacts AssignmentArtifacts, journalPath string, resolvers ...secrets.Resolver) (*AssignmentWorker, error) {
	if ctx == nil || !validToken(nodeID, 128, false) || control == nil || runtime == nil || artifacts == nil {
		return nil, errors.New("assignment worker requires a context, valid node ID, control client, native runtime, and artifact store")
	}
	var secretResolver secrets.Resolver
	if len(resolvers) > 0 {
		secretResolver = resolvers[0]
	}
	var stopJournal *stopConfirmationJournal
	if journalPath != "" {
		var err error
		stopJournal, err = openStopConfirmationJournal(journalPath, nodeID)
		if err != nil {
			return nil, err
		}
	}
	return &AssignmentWorker{
		ctx: ctx, nodeID: nodeID, control: control, runtime: runtime, artifacts: artifacts,
		secretResolver: secretResolver,
		processes:      make(map[string]*managedAssignment), blocked: make(map[string]struct{}), pendingRecovery: make(map[string]pendingRecoveryDecision), stopJournal: stopJournal,
	}, nil
}

// Reconcile performs one bounded assignment poll and lifecycle pass. Call it
// periodically; leases are renewed no more often than every ten seconds.
func (w *AssignmentWorker) Reconcile(ctx context.Context) error {
	if ctx == nil {
		return errors.New("assignment reconcile context is required")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.ctx.Err(); err != nil {
		return err
	}
	if stopErrs := w.flushStopConfirmations(ctx); len(stopErrs) != 0 {
		return errors.Join(stopErrs...)
	}
	var errs []error
	errs = append(errs, w.flushPendingRecoveryDecisions(ctx)...)
	if !w.recovered {
		recovered, err := w.runtime.Recover(ctx)
		if err != nil {
			return fmt.Errorf("recover assignment processes: %w", err)
		}
		for _, process := range recovered {
			owner := process.Owner
			if owner.AssignmentID == "" || owner.FencingEpoch <= 0 {
				continue
			}
			key := assignmentKey(owner.AssignmentID, owner.FencingEpoch)
			if process.Unknown != "" || process.Handle.ID == "" {
				w.blocked[key] = struct{}{}
				reason := state.AgentRecoveryReasonRuntimeIdentityAmbiguous
				if err := w.recordRecoveryDecision(ctx, owner.AssignmentID, owner.FencingEpoch, state.AgentRecoveryDecisionBlocked, reason); err != nil {
					errs = append(errs, fmt.Errorf("record ambiguous recovered process decision: %w", err))
				}
				// Keep a handle we can address in the reconciliation map. An
				// ambiguous runtime identity must never be adopted, but a usable
				// handle still lets us stop the process and confirm it exited.
				if process.Handle.ID != "" {
					w.processes[key] = &managedAssignment{
						assignmentID: owner.AssignmentID, fencingEpoch: owner.FencingEpoch,
						handle: process.Handle, lastRenewal: time.Now().UTC(), recovered: true,
						recoveryDecision: state.AgentRecoveryDecisionBlocked, recoveryReason: reason,
					}
				}
				continue
			}
			w.processes[key] = &managedAssignment{assignmentID: owner.AssignmentID, fencingEpoch: owner.FencingEpoch, handle: process.Handle, lastRenewal: time.Now().UTC(), recovered: true}
		}
		w.recovered = true
	}
	if err := w.stopExpiredLocal(ctx); err != nil {
		errs = append(errs, err)
	}
	listCtx, cancelList := w.listContextUntilLeaseExpiry(ctx)
	items, err := w.control.ListAssignments(listCtx, w.nodeID)
	cancelList()
	if err != nil {
		if stopErr := w.stopExpiredLocal(ctx); stopErr != nil {
			errs = append(errs, stopErr)
		}
		if stopErr := w.stopUnknownLeaseLocal(ctx); stopErr != nil {
			errs = append(errs, stopErr)
		}
		return errors.Join(append(errs, fmt.Errorf("list node assignments: %w", err))...)
	}
	current := make(map[string]AssignmentEnvelope, len(items))
	for _, item := range items {
		key := assignmentKey(item.Assignment.ID, item.Assignment.FencingEpoch)
		current[key] = item
	}
	processed := make(map[string]struct{}, len(w.processes))
	for key, process := range w.processes {
		processed[key] = struct{}{}
		if !process.leaseExpires.IsZero() {
			continue
		}
		item, exists := current[key]
		assignment := item.Assignment
		adoptable := process.recoveryDecision != state.AgentRecoveryDecisionBlocked && exists && (assignment.State == state.AssignmentAcknowledged || assignment.State == state.AssignmentStarting || assignment.State == state.AssignmentRunning) && item.Spec != nil && assignment.StopRequestedAt == nil && time.Now().UTC().Before(assignment.LeaseExpiresAt)
		if adoptable {
			process.leaseExpires = assignment.LeaseExpiresAt
			continue
		}
		if process.recovered && process.recoveryDecision == "" {
			process.recoveryDecision = state.AgentRecoveryDecisionBlocked
			process.recoveryReason = state.AgentRecoveryReasonAssignmentNotAdoptable
			if err := w.recordRecoveryDecision(ctx, process.assignmentID, process.fencingEpoch, state.AgentRecoveryDecisionBlocked, state.AgentRecoveryReasonAssignmentNotAdoptable); err != nil {
				errs = append(errs, fmt.Errorf("record non-adoptable recovered process decision: %w", err))
			} else {
				process.recoveryDecisionPersisted = true
			}
		}
		if err := w.stopManaged(ctx, key, process, exists); err != nil {
			errs = append(errs, err)
		}
	}
	for key, process := range w.processes {
		processed[key] = struct{}{}
		item, exists := current[key]
		if !exists || w.stopping || item.Assignment.StopRequestedAt != nil || item.Spec == nil || item.Assignment.State == state.AssignmentUnknown || !time.Now().UTC().Before(item.Assignment.LeaseExpiresAt) {
			if err := w.stopManaged(ctx, key, process, exists); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if process.recovered && process.recoveryDecision == "" {
			if err := w.recordRecoveryDecision(ctx, process.assignmentID, process.fencingEpoch, state.AgentRecoveryDecisionAdopted, state.AgentRecoveryReasonRuntimeIdentityVerified); err != nil {
				errs = append(errs, fmt.Errorf("record adopted recovered process decision: %w", err))
				w.forgetRecoveryDecision(process.assignmentID, process.fencingEpoch, state.AgentRecoveryDecisionAdopted, state.AgentRecoveryReasonRuntimeIdentityVerified)
				process.recoveryDecision = state.AgentRecoveryDecisionBlocked
				process.recoveryReason = state.AgentRecoveryReasonControlPlaneUnavailable
				if blockErr := w.recordRecoveryDecision(ctx, process.assignmentID, process.fencingEpoch, state.AgentRecoveryDecisionBlocked, process.recoveryReason); blockErr != nil {
					errs = append(errs, fmt.Errorf("record blocked recovery audit failure decision: %w", blockErr))
				} else {
					process.recoveryDecisionPersisted = true
				}
				if stopErr := w.stopManaged(ctx, key, process, true); stopErr != nil {
					errs = append(errs, stopErr)
				}
				continue
			}
			process.recoveryDecision = state.AgentRecoveryDecisionAdopted
			process.recoveryReason = state.AgentRecoveryReasonRuntimeIdentityVerified
			process.recoveryDecisionPersisted = true
		}
		if process.recovered && process.recoveryDecision == state.AgentRecoveryDecisionBlocked {
			if err := w.stopManaged(ctx, key, process, true); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if process.stopped {
			if err := w.confirmStopped(ctx, key, process, item.Assignment); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		process.leaseExpires = item.Assignment.LeaseExpiresAt
		status, inspectErr := w.runtime.Inspect(ctx, process.handle)
		if inspectErr != nil {
			errs = append(errs, fmt.Errorf("inspect assignment %s: %w", item.Assignment.ID, inspectErr))
			continue
		}
		if status.State == native.ProcessExited {
			if err := w.cleanupExited(ctx, key, process, item.Assignment); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if item.Assignment.State == state.AssignmentStarting {
			if err := w.control.MarkAssignmentStarted(ctx, w.nodeID, item.Assignment.ID, item.Assignment.FencingEpoch); err != nil {
				errs = append(errs, fmt.Errorf("record running assignment %s: %w", item.Assignment.ID, err))
				continue
			}
			item.Assignment.State = state.AssignmentRunning
		}
		if time.Since(process.lastRenewal) >= assignmentRenewalInterval {
			renewStarted := time.Now().UTC()
			renewCtx, cancelRenew := context.WithDeadline(ctx, process.leaseExpires)
			renewErr := w.control.RenewAssignmentLease(renewCtx, w.nodeID, item.Assignment.ID, item.Assignment.FencingEpoch)
			cancelRenew()
			if renewErr != nil {
				errs = append(errs, fmt.Errorf("renew assignment %s lease: %w", item.Assignment.ID, renewErr))
				if stopErr := w.stopManaged(ctx, key, process, true); stopErr != nil {
					errs = append(errs, stopErr)
				}
			} else {
				process.lastRenewal = time.Now().UTC()
				process.leaseExpires = renewStarted.Add(assignmentLeaseRenewal)
			}
		}
	}
	for _, item := range items {
		assignment := item.Assignment
		key := assignmentKey(assignment.ID, assignment.FencingEpoch)
		if _, handled := processed[key]; handled {
			continue
		}
		if _, exists := w.processes[key]; exists {
			continue
		}
		if _, blocked := w.blocked[key]; blocked {
			continue
		}
		if assignment.State == state.AssignmentRunning {
			// A running record without a process found by the durable runtime
			// recovery scan is ambiguous. Keep its reservation and never relaunch.
			if _, alreadyBlocked := w.blocked[key]; !alreadyBlocked {
				w.blocked[key] = struct{}{}
				if err := w.recordRecoveryDecision(ctx, assignment.ID, assignment.FencingEpoch, state.AgentRecoveryDecisionBlocked, state.AgentRecoveryReasonRunningProcessNotFound); err != nil {
					errs = append(errs, fmt.Errorf("record missing running process decision: %w", err))
				}
			}
			continue
		}
		if assignment.State == state.AssignmentProposed && (w.stopping || item.Spec == nil || assignment.StopRequestedAt != nil || !time.Now().UTC().Before(assignment.LeaseExpiresAt)) {
			if err := w.confirmUnlaunchedProposal(ctx, key, assignment); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if w.stopping || item.Spec == nil || assignment.State != state.AssignmentProposed && assignment.State != state.AssignmentAcknowledged && assignment.State != state.AssignmentStarting || assignment.StopRequestedAt != nil || !time.Now().UTC().Before(assignment.LeaseExpiresAt) {
			continue
		}
		if assignment.Generation <= 0 || assignment.Replica < 0 || assignment.AtomID == "" || item.Spec.Runtime != domain.RuntimeNative || item.Spec.Digest == "" {
			continue
		}
		alreadyAcknowledged := assignment.State != state.AssignmentProposed
		if err := w.startProposal(ctx, assignment, *item.Spec, alreadyAcknowledged); err != nil {
			errs = append(errs, fmt.Errorf("start assignment %s: %w", assignment.ID, err))
			_, alreadyManaged := w.processes[key]
			_, ambiguous := w.blocked[key]
			if !alreadyManaged && !ambiguous {
				if confirmErr := w.confirmUnlaunchedProposal(ctx, key, assignment); confirmErr != nil {
					errs = append(errs, confirmErr)
				}
			}
		}
	}
	return errors.Join(errs...)
}

func (w *AssignmentWorker) recordRecoveryDecision(ctx context.Context, assignmentID string, fencingEpoch int64, decision, reasonCode string) error {
	key := assignmentKey(assignmentID, fencingEpoch) + "/" + decision + "/" + reasonCode
	entry := pendingRecoveryDecision{assignmentID: assignmentID, fencingEpoch: fencingEpoch, decision: decision, reasonCode: reasonCode}
	if err := w.control.RecordRecoveryDecision(ctx, w.nodeID, assignmentID, fencingEpoch, decision, reasonCode); err != nil {
		w.pendingRecovery[key] = entry
		return err
	}
	delete(w.pendingRecovery, key)
	return nil
}

func (w *AssignmentWorker) forgetRecoveryDecision(assignmentID string, fencingEpoch int64, decision, reasonCode string) {
	key := assignmentKey(assignmentID, fencingEpoch) + "/" + decision + "/" + reasonCode
	delete(w.pendingRecovery, key)
}

func (w *AssignmentWorker) recordStoppedRecoveryDecision(ctx context.Context, process *managedAssignment) error {
	if !process.recovered || process.recoveryDecision != state.AgentRecoveryDecisionBlocked || process.recoveryReason == "" {
		return nil
	}
	if !process.recoveryDecisionPersisted {
		if err := w.recordRecoveryDecision(ctx, process.assignmentID, process.fencingEpoch, state.AgentRecoveryDecisionBlocked, process.recoveryReason); err != nil {
			return fmt.Errorf("confirm blocked recovery decision before stop outcome: %w", err)
		}
		process.recoveryDecisionPersisted = true
	}
	if err := w.recordRecoveryDecision(ctx, process.assignmentID, process.fencingEpoch, state.AgentRecoveryDecisionStopped, process.recoveryReason); err != nil {
		return fmt.Errorf("record stopped recovered process decision: %w", err)
	}
	process.recoveryDecision = state.AgentRecoveryDecisionStopped
	process.recoveryDecisionPersisted = true
	return nil
}

func (w *AssignmentWorker) flushPendingRecoveryDecisions(ctx context.Context) []error {
	keys := make([]string, 0, len(w.pendingRecovery))
	for key := range w.pendingRecovery {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var errs []error
	for _, key := range keys {
		entry := w.pendingRecovery[key]
		if err := w.recordRecoveryDecision(ctx, entry.assignmentID, entry.fencingEpoch, entry.decision, entry.reasonCode); err != nil {
			errs = append(errs, fmt.Errorf("retry recovery decision %s: %w", key, err))
		} else {
			for _, process := range w.processes {
				if process.assignmentID == entry.assignmentID && process.fencingEpoch == entry.fencingEpoch && process.recoveryDecision == entry.decision && process.recoveryReason == entry.reasonCode {
					process.recoveryDecisionPersisted = true
				}
			}
		}
	}
	return errs
}

func (w *AssignmentWorker) persistStopConfirmation(process *managedAssignment, cleanupComplete bool) error {
	if w.stopJournal == nil {
		return nil
	}
	reason := ""
	if process.recovered && process.recoveryDecision == state.AgentRecoveryDecisionBlocked {
		reason = process.recoveryReason
	}
	return w.stopJournal.put(stopConfirmation{AssignmentID: process.assignmentID, FencingEpoch: process.fencingEpoch, CleanupComplete: cleanupComplete, RecoveryReason: reason})
}

func (w *AssignmentWorker) removeStopConfirmation(assignmentID string, fencingEpoch int64) error {
	if w.stopJournal == nil {
		return nil
	}
	return w.stopJournal.remove(assignmentID, fencingEpoch)
}

func (w *AssignmentWorker) flushStopConfirmations(ctx context.Context) []error {
	if w.stopJournal == nil {
		return nil
	}
	var errs []error
	for _, entry := range w.stopJournal.snapshot() {
		if !entry.CleanupComplete {
			key := assignmentKey(entry.AssignmentID, entry.FencingEpoch)
			if process := w.processes[key]; process != nil {
				if process.stopped {
					entry.CleanupComplete = true
					if err := w.stopJournal.put(entry); err != nil {
						errs = append(errs, fmt.Errorf("persist completed cleanup for assignment %s: %w", entry.AssignmentID, err))
						continue
					}
				} else {
					// Let this live worker retry stop/cleanup below. On a fresh
					// process there is no handle to trust, so an incomplete journal
					// entry blocks all assignment reconciliation.
					continue
				}
			} else {
				errs = append(errs, fmt.Errorf("confirmed stop for assignment %s is journaled before runtime cleanup completed", entry.AssignmentID))
				continue
			}
		}
		if err := w.control.MarkAssignmentStopped(ctx, w.nodeID, entry.AssignmentID, entry.FencingEpoch); err != nil {
			errs = append(errs, fmt.Errorf("retry confirmed stop for assignment %s: %w", entry.AssignmentID, err))
			continue
		}
		if entry.RecoveryReason != "" {
			if err := w.control.RecordRecoveryDecision(ctx, w.nodeID, entry.AssignmentID, entry.FencingEpoch, state.AgentRecoveryDecisionBlocked, entry.RecoveryReason); err != nil {
				errs = append(errs, fmt.Errorf("retry blocked recovery audit for assignment %s: %w", entry.AssignmentID, err))
				continue
			}
			if err := w.control.RecordRecoveryDecision(ctx, w.nodeID, entry.AssignmentID, entry.FencingEpoch, state.AgentRecoveryDecisionStopped, entry.RecoveryReason); err != nil {
				errs = append(errs, fmt.Errorf("retry stopped recovery audit for assignment %s: %w", entry.AssignmentID, err))
				continue
			}
		}
		if err := w.stopJournal.remove(entry.AssignmentID, entry.FencingEpoch); err != nil {
			errs = append(errs, fmt.Errorf("remove confirmed stop journal entry for assignment %s: %w", entry.AssignmentID, err))
		}
	}
	return errs
}

func (w *AssignmentWorker) startProposal(ctx context.Context, assignment state.AssignmentRecord, spec domain.AtomSpec, alreadyAcknowledged bool) error {
	if len(spec.Volumes) > 0 {
		return errors.New("distributed agent assignments cannot use local volumes until durable owner-node pinning and mount support are available")
	}
	needsSecretRedaction := len(spec.SecretRefs) > 0
	file, err := w.artifacts.OpenDigest(spec.Digest)
	if err != nil {
		return fmt.Errorf("open verified artifact: %w", err)
	}
	defer file.Close()
	spec.Artifact = file.Name()
	if needsSecretRedaction {
		if w.secretResolver == nil {
			return errors.New("protected secret store is unavailable on this agent")
		}
		keys := make([]string, 0, len(spec.SecretRefs))
		for key := range spec.SecretRefs {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		if spec.Environment == nil {
			spec.Environment = make(map[string]string, len(keys))
		}
		for _, key := range keys {
			value, resolveErr := w.secretResolver.Resolve(ctx, spec.SecretRefs[key])
			if resolveErr != nil {
				return errors.New("a protected secret reference could not be resolved on this agent")
			}
			spec.Environment[key] = value
		}
		spec.SecretEnvKeys = keys
		spec.SecretRefs = nil
	}
	prepared, err := w.runtime.Prepare(ctx, spec)
	if err != nil {
		if needsSecretRedaction {
			return errors.New("runtime preparation failed for an assignment with protected secret references")
		}
		return fmt.Errorf("prepare trusted native workload: %w", err)
	}
	if !time.Now().UTC().Before(assignment.LeaseExpiresAt) || ctx.Err() != nil {
		return errors.New("assignment lease expired or reconcile was cancelled before acknowledgement")
	}
	if !alreadyAcknowledged {
		if err := w.control.AcknowledgeAssignment(ctx, w.nodeID, assignment.ID, assignment.FencingEpoch); err != nil {
			return fmt.Errorf("acknowledge assignment: %w", err)
		}
	}
	if !time.Now().UTC().Before(assignment.LeaseExpiresAt) || ctx.Err() != nil {
		return errors.New("assignment lease expired or reconcile was cancelled after acknowledgement")
	}
	if err := w.control.MarkAssignmentStarting(ctx, w.nodeID, assignment.ID, assignment.FencingEpoch); err != nil {
		return fmt.Errorf("claim assignment launch: %w", err)
	}
	if !time.Now().UTC().Before(assignment.LeaseExpiresAt) || ctx.Err() != nil {
		return errors.New("assignment lease expired or reconcile was cancelled after launch claim")
	}
	handle, err := w.runtime.StartOwned(ctx, prepared, native.WorkloadIdentity{
		AtomID: assignment.AtomID, Generation: assignment.Generation, Replica: assignment.Replica,
		AssignmentID: assignment.ID, FencingEpoch: assignment.FencingEpoch,
	})
	if err != nil {
		if needsSecretRedaction {
			err = errors.New("runtime start failed for an assignment with protected secret references")
		}
		if handle.ID != "" {
			w.blocked[assignmentKey(assignment.ID, assignment.FencingEpoch)] = struct{}{}
			return fmt.Errorf("start returned an ambiguous process handle: %w", err)
		}
		return fmt.Errorf("start durable native process: %w", err)
	}
	key := assignmentKey(assignment.ID, assignment.FencingEpoch)
	w.processes[key] = &managedAssignment{assignmentID: assignment.ID, fencingEpoch: assignment.FencingEpoch, handle: handle, lastRenewal: time.Now().UTC(), leaseExpires: assignment.LeaseExpiresAt}
	if err := w.control.MarkAssignmentStarted(ctx, w.nodeID, assignment.ID, assignment.FencingEpoch); err != nil {
		return fmt.Errorf("record running assignment: %w", err)
	}
	return nil
}

func (w *AssignmentWorker) stopExpiredLocal(ctx context.Context) error {
	now := time.Now().UTC()
	var errs []error
	for key, process := range w.processes {
		if process.stopped || process.leaseExpires.IsZero() || now.Before(process.leaseExpires) {
			continue
		}
		if err := w.stopManaged(ctx, key, process, true); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (w *AssignmentWorker) stopUnknownLeaseLocal(ctx context.Context) error {
	var errs []error
	for key, process := range w.processes {
		if process.stopped || !process.leaseExpires.IsZero() {
			continue
		}
		if process.recovered && process.recoveryDecision == "" {
			process.recoveryDecision = state.AgentRecoveryDecisionBlocked
			process.recoveryReason = state.AgentRecoveryReasonControlPlaneUnavailable
			if err := w.recordRecoveryDecision(ctx, process.assignmentID, process.fencingEpoch, state.AgentRecoveryDecisionBlocked, state.AgentRecoveryReasonControlPlaneUnavailable); err != nil {
				errs = append(errs, fmt.Errorf("record control-plane-unavailable recovery decision: %w", err))
			} else {
				process.recoveryDecisionPersisted = true
			}
		}
		if err := w.stopManaged(ctx, key, process, true); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (w *AssignmentWorker) listContextUntilLeaseExpiry(parent context.Context) (context.Context, context.CancelFunc) {
	earliest := time.Time{}
	now := time.Now()
	for _, process := range w.processes {
		if process.stopped {
			continue
		}
		expiry := process.leaseExpires
		if expiry.IsZero() {
			expiry = now.Add(assignmentRecoveryPoll)
		}
		if earliest.IsZero() || expiry.Before(earliest) {
			earliest = expiry
		}
	}
	if earliest.IsZero() {
		return parent, func() {}
	}
	if deadline, ok := parent.Deadline(); ok && !earliest.Before(deadline) {
		return parent, func() {}
	}
	return context.WithDeadline(parent, earliest)
}

func (w *AssignmentWorker) confirmUnlaunchedProposal(ctx context.Context, key string, assignment state.AssignmentRecord) error {
	process := &managedAssignment{assignmentID: assignment.ID, fencingEpoch: assignment.FencingEpoch, stopped: true}
	w.processes[key] = process
	if err := w.persistStopConfirmation(process, true); err != nil {
		return fmt.Errorf("persist unlaunched assignment stop %s: %w", assignment.ID, err)
	}
	if err := w.control.MarkAssignmentStopped(ctx, w.nodeID, assignment.ID, assignment.FencingEpoch); err != nil {
		return fmt.Errorf("confirm unlaunched proposal %s stopped: %w", assignment.ID, err)
	}
	if err := w.removeStopConfirmation(assignment.ID, assignment.FencingEpoch); err != nil {
		return fmt.Errorf("remove unlaunched assignment stop journal entry %s: %w", assignment.ID, err)
	}
	delete(w.processes, key)
	return nil
}

func (w *AssignmentWorker) stopManaged(ctx context.Context, key string, process *managedAssignment, remoteExists bool) error {
	if !process.stopped {
		if err := w.runtime.Stop(ctx, process.handle, assignmentStopGrace); err != nil {
			return fmt.Errorf("stop assignment process %s: %w", key, err)
		}
		status, err := w.runtime.Inspect(ctx, process.handle)
		if err != nil || status.State != native.ProcessExited {
			if err == nil {
				err = errors.New("runtime did not confirm process exit")
			}
			return fmt.Errorf("confirm stopped assignment process %s: %w", key, err)
		}
		if remoteExists {
			if err := w.persistStopConfirmation(process, false); err != nil {
				return fmt.Errorf("persist confirmed stop for assignment %s: %w", process.assignmentID, err)
			}
		}
		if err := w.runtime.Cleanup(ctx, process.handle); err != nil {
			return fmt.Errorf("clean up stopped assignment process %s: %w", key, err)
		}
		process.stopped = true
		if remoteExists {
			if err := w.persistStopConfirmation(process, true); err != nil {
				return fmt.Errorf("persist completed cleanup for assignment %s: %w", process.assignmentID, err)
			}
		}
	}
	if remoteExists {
		if err := w.persistStopConfirmation(process, true); err != nil {
			return fmt.Errorf("persist confirmed stop for assignment %s: %w", process.assignmentID, err)
		}
		if err := w.control.MarkAssignmentStopped(ctx, w.nodeID, process.assignmentID, process.fencingEpoch); err != nil {
			return fmt.Errorf("confirm stopped assignment %s: %w", process.assignmentID, err)
		}
	}
	if err := w.recordStoppedRecoveryDecision(ctx, process); err != nil {
		return err
	}
	if remoteExists {
		if err := w.removeStopConfirmation(process.assignmentID, process.fencingEpoch); err != nil {
			return fmt.Errorf("remove confirmed stop journal entry for assignment %s: %w", process.assignmentID, err)
		}
	}
	delete(w.processes, key)
	return nil
}

func (w *AssignmentWorker) cleanupExited(ctx context.Context, key string, process *managedAssignment, assignment state.AssignmentRecord) error {
	if err := w.persistStopConfirmation(process, false); err != nil {
		return fmt.Errorf("persist confirmed exit for assignment %s: %w", assignment.ID, err)
	}
	if err := w.runtime.Cleanup(ctx, process.handle); err != nil {
		return fmt.Errorf("clean up exited assignment %s: %w", assignment.ID, err)
	}
	process.stopped = true
	if err := w.persistStopConfirmation(process, true); err != nil {
		return fmt.Errorf("persist completed cleanup for assignment %s: %w", assignment.ID, err)
	}
	return w.confirmStopped(ctx, key, process, assignment)
}

func (w *AssignmentWorker) confirmStopped(ctx context.Context, key string, process *managedAssignment, assignment state.AssignmentRecord) error {
	if err := w.persistStopConfirmation(process, true); err != nil {
		return fmt.Errorf("persist confirmed exit for assignment %s: %w", assignment.ID, err)
	}
	if err := w.control.MarkAssignmentStopped(ctx, w.nodeID, assignment.ID, assignment.FencingEpoch); err != nil {
		return fmt.Errorf("confirm stopped assignment %s: %w", assignment.ID, err)
	}
	if err := w.recordStoppedRecoveryDecision(ctx, process); err != nil {
		return err
	}
	if err := w.removeStopConfirmation(assignment.ID, assignment.FencingEpoch); err != nil {
		return fmt.Errorf("remove confirmed stop journal entry for assignment %s: %w", assignment.ID, err)
	}
	delete(w.processes, key)
	return nil
}

// StopAll prevents new launches and stops every locally managed process. A
// failed control-plane confirmation remains retryable through a later call.
func (w *AssignmentWorker) StopAll(ctx context.Context) error {
	if ctx == nil {
		return errors.New("assignment stop context is required")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.stopping = true
	var errs []error
	for key, process := range w.processes {
		if err := w.stopManaged(ctx, key, process, true); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func assignmentKey(id string, epoch int64) string { return fmt.Sprintf("%s/%d", id, epoch) }
