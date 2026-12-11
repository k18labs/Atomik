package agent

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/network"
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

type BondAssignmentRuntime interface {
	PrepareInNetwork(context.Context, domain.AtomSpec) (native.Prepared, error)
	StartOwnedInNetwork(context.Context, native.Prepared, native.WorkloadIdentity, native.NetworkLaunch) (native.Handle, error)
	UpdateNetworkEvidence(context.Context, native.Handle, network.Evidence) error
	CheckHealth(context.Context, network.AssignmentIdentity, domain.HealthCheck, bool, []string) error
}

type BondAssignmentControl interface {
	GetBondNetworkViewForAssignment(context.Context, string, network.AssignmentIdentity, ...int64) (BondNetworkView, error)
	ClaimBondEndpoint(context.Context, string, BondEndpointClaimRequest) (state.EndpointRecord, error)
	PublishBondEndpoint(context.Context, string, BondEndpointPublicationRequest) (state.EndpointRecord, error)
}

type BondNodeOverlayControl interface {
	BondNodeOverlay(context.Context, string) (state.NodeOverlay, error)
	PublishNodeOverlay(context.Context, string, int64, state.NodeOverlay) (state.NodeOverlay, error)
}

type BondPeerSync interface {
	UpdatePeers(context.Context, []network.NodePeer, int64) error
}

type BondPeerDirectory interface {
	BondNodeOverlays(context.Context, string) ([]state.NodeOverlay, int64, error)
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
	bondRequest               network.InstallRequest
	bondEvidence              network.Evidence
	bondPrepared              network.PreparedNetwork
	bondEndpointVersion       int64
	bondClaimed               bool
	bondReady                 bool
	bondWithdrawn             bool
	nextHealthCheck           time.Time
	healthFailures            int
}

type pendingRecoveryDecision struct {
	assignmentID string
	fencingEpoch int64
	decision     string
	reasonCode   string
}

type pendingBondCleanup struct {
	identity  network.AssignmentIdentity
	evidence  network.Evidence
	request   network.InstallRequest
	installed bool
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

	mu                 sync.Mutex
	recovered          bool
	stopping           bool
	processes          map[string]*managedAssignment
	blocked            map[string]struct{}
	pendingRecovery    map[string]pendingRecoveryDecision
	pendingBondCleanup map[string]pendingBondCleanup
	stopJournal        *stopConfirmationJournal
	networkProvider    network.Provider
	bondControl        BondAssignmentControl
	workloadUID        uint32
	workloadGID        uint32
}

func NewAssignmentWorker(ctx context.Context, nodeID string, control AssignmentControl, runtime AssignmentRuntime, artifacts AssignmentArtifacts, resolvers ...secrets.Resolver) (*AssignmentWorker, error) {
	return newAssignmentWorker(ctx, nodeID, control, runtime, artifacts, "", resolvers...)
}

// ConfigureBonds enables network-aware assignment lifecycle after provider
// construction and before the worker starts reconciling.
func (w *AssignmentWorker) ConfigureBonds(provider network.Provider, control BondAssignmentControl, workloadUID, workloadGID uint32) error {
	if provider == nil || control == nil || workloadUID == 0 || workloadGID == 0 || workloadUID == ^uint32(0) || workloadGID == ^uint32(0) {
		return errors.New("Bond worker requires a provider, authenticated network control and dedicated workload UID/GID")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.recovered || len(w.processes) != 0 || w.networkProvider != nil {
		return errors.New("Bond worker must be configured before reconciliation")
	}
	var pendingEntries []stopConfirmation
	if w.stopJournal != nil {
		for _, entry := range w.stopJournal.snapshot() {
			if !entry.BondCleanupPending {
				continue
			}
			if entry.BondIdentity.AssignmentID == "" || entry.BondRequest.Identity != entry.BondIdentity || entry.BondRequest.NodeID != w.nodeID || entry.BondEvidence.Identity.AssignmentID != "" && entry.BondEvidence.ValidateFor(entry.BondIdentity) != nil {
				return errors.New("stop journal contains invalid pending Bond cleanup state")
			}
			pendingEntries = append(pendingEntries, entry)
		}
	}
	w.networkProvider, w.bondControl = provider, control
	w.workloadUID, w.workloadGID = workloadUID, workloadGID
	for _, entry := range pendingEntries {
		key := assignmentKey(entry.AssignmentID, entry.FencingEpoch)
		w.blocked[key] = struct{}{}
		w.pendingBondCleanup[key] = pendingBondCleanup{identity: entry.BondIdentity, evidence: entry.BondEvidence, request: entry.BondRequest, installed: entry.BondInstalled}
	}
	return nil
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
		processes:      make(map[string]*managedAssignment), blocked: make(map[string]struct{}), pendingRecovery: make(map[string]pendingRecoveryDecision), pendingBondCleanup: make(map[string]pendingBondCleanup), stopJournal: stopJournal,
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
	if w.stopJournal != nil {
		for _, entry := range w.stopJournal.snapshot() {
			if entry.BondCleanupPending && !entry.StopConfirmed {
				key := assignmentKey(entry.AssignmentID, entry.FencingEpoch)
				w.blocked[key] = struct{}{}
				w.pendingBondCleanup[key] = pendingBondCleanup{identity: entry.BondIdentity, evidence: entry.BondEvidence, request: entry.BondRequest, installed: entry.BondInstalled}
			}
		}
	}
	if stopErrs := w.flushStopConfirmations(ctx); len(stopErrs) != 0 {
		return errors.Join(stopErrs...)
	}
	if cleanupErrs := w.flushPendingBondCleanup(ctx); len(cleanupErrs) != 0 {
		return errors.Join(cleanupErrs...)
	}
	var errs []error
	errs = append(errs, w.flushPendingRecoveryDecisions(ctx)...)
	if w.networkProvider != nil && w.bondControl != nil {
		if syncer, ok := w.networkProvider.(BondPeerSync); ok {
			if directory, ok := w.bondControl.(BondPeerDirectory); ok {
				overlays, version, err := directory.BondNodeOverlays(ctx, w.nodeID)
				if err != nil {
					errs = append(errs, fmt.Errorf("refresh authenticated Bond node roster: %w", err))
				} else {
					peers := make([]network.NodePeer, 0, len(overlays))
					for _, peer := range overlays {
						if peer.NodeID != w.nodeID {
							peers = append(peers, network.NodePeer{NodeID: peer.NodeID, UnderlayAddress: peer.UnderlayAddress, ListenPort: peer.ListenPort, OverlayCIDR: peer.OverlayCIDR, PublicKey: peer.PublicKey})
						}
					}
					if err := syncer.UpdatePeers(ctx, peers, version); err != nil {
						errs = append(errs, fmt.Errorf("apply authenticated Bond node roster: %w", err))
					}
				}
			}
		}
	}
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
					blockedProcess := &managedAssignment{
						assignmentID: owner.AssignmentID, fencingEpoch: owner.FencingEpoch,
						handle: process.Handle, lastRenewal: time.Now().UTC(), recovered: true,
						recoveryDecision: state.AgentRecoveryDecisionBlocked, recoveryReason: reason,
					}
					if process.NetworkEvidence != nil {
						blockedProcess.bondEvidence = *process.NetworkEvidence
						blockedProcess.bondClaimed = true
					}
					w.processes[key] = blockedProcess
				}
				continue
			}
			managed := &managedAssignment{assignmentID: owner.AssignmentID, fencingEpoch: owner.FencingEpoch, handle: process.Handle, lastRenewal: time.Now().UTC(), recovered: true}
			if process.NetworkEvidence != nil {
				managed.bondEvidence = *process.NetworkEvidence
				managed.bondClaimed = true
			}
			w.processes[key] = managed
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
		if process.bondEvidence.Identity.AssignmentID != "" && process.bondRequest.Identity.AssignmentID == "" {
			if err := w.recoverManagedBond(ctx, process, item); err != nil {
				errs = append(errs, fmt.Errorf("recover Bond provider state for %s: %w", item.Assignment.ID, err))
				if stopErr := w.withdrawManagedBond(ctx, process); stopErr != nil {
					errs = append(errs, stopErr)
				}
				continue
			}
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
		if process.bondEvidence.Identity.AssignmentID != "" && item.Spec != nil {
			if err := w.reconcileBond(ctx, process, item.Spec); err != nil {
				errs = append(errs, fmt.Errorf("reconcile Bond policy/health for %s: %w", item.Assignment.ID, err))
				if stopErr := w.withdrawManagedBond(ctx, process); stopErr != nil {
					errs = append(errs, stopErr)
				}
			}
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
		if err := w.startProposal(ctx, assignment, *item.Spec, alreadyAcknowledged, item.BondNetworkViewVersion); err != nil {
			errs = append(errs, fmt.Errorf("start assignment %s: %w", assignment.ID, err))
			_, alreadyManaged := w.processes[key]
			_, ambiguous := w.blocked[key]
			if !alreadyManaged && !ambiguous && !errors.Is(err, native.ErrLaunchUnconfirmed) {
				if _, pending := w.pendingBondCleanup[key]; pending {
					continue
				}
				if confirmErr := w.confirmUnlaunchedProposal(ctx, key, assignment); confirmErr != nil {
					errs = append(errs, confirmErr)
				}
			}
		}
	}
	return errors.Join(errs...)
}

func (w *AssignmentWorker) recoverManagedBond(ctx context.Context, process *managedAssignment, item AssignmentEnvelope) error {
	if w.networkProvider == nil || w.bondControl == nil || item.Spec == nil || item.Spec.Network.Bonds == nil {
		return network.ErrUnavailable
	}
	runtime, ok := w.runtime.(BondAssignmentRuntime)
	if !ok {
		return network.ErrUnavailable
	}
	view, err := w.bondControl.GetBondNetworkViewForAssignment(ctx, w.nodeID, process.bondEvidence.Identity, process.bondEvidence.ViewVersion)
	if err != nil {
		return err
	}
	local := network.Endpoint{Identity: process.bondEvidence.Identity, Service: item.Spec.ServiceIdentity(), NodeID: w.nodeID, OverlayAddress: process.bondEvidence.OverlayAddress}
	request := bondInstallRequest(*item.Spec, process.bondEvidence.Identity, w.nodeID, local, view)
	prepared, evidence, err := w.networkProvider.Recover(ctx, request, process.bondEvidence)
	if err != nil {
		return err
	}
	if err := runtime.UpdateNetworkEvidence(ctx, process.handle, evidence); err != nil {
		return err
	}
	claim, claimed := findBondEndpoint(view, process.bondEvidence.Identity)
	if !claimed || claim.State == state.EndpointWithdrawn {
		return state.ErrConflict
	}
	process.bondRequest, process.bondPrepared, process.bondEvidence = request, prepared, evidence
	process.bondEndpointVersion = claim.Version
	process.bondClaimed = true
	process.bondReady = claim.State == state.EndpointReady && claim.Ready
	return nil
}

func findBondEndpoint(view BondNetworkView, identity network.AssignmentIdentity) (state.EndpointRecord, bool) {
	for _, endpoint := range view.Endpoints {
		if endpoint.Endpoint.Identity == identity {
			return endpoint, true
		}
	}
	return state.EndpointRecord{}, false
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

type preparedBondCleaner interface {
	CleanupPrepared(context.Context, network.AssignmentIdentity) error
}

func (w *AssignmentWorker) cleanupUnlaunchedBond(ctx context.Context, assignment state.AssignmentRecord, request network.InstallRequest, evidence network.Evidence, installed, claimed bool, endpointVersion int64) error {
	identity := request.Identity
	var cleanupErr error
	if installed {
		if claimed {
			if err := w.withdrawBondEndpoint(ctx, request, evidence, endpointVersion); err != nil {
				cleanupErr = fmt.Errorf("withdraw claimed Bond endpoint: %w", err)
			}
		}
		if cleanupErr == nil {
			cleanupErr = w.networkProvider.Withdraw(ctx, identity, evidence)
		}
		if cleanupErr == nil {
			cleanupErr = w.networkProvider.Remove(ctx, identity, evidence)
		}
	} else {
		cleaner, ok := w.networkProvider.(preparedBondCleaner)
		if !ok {
			return errors.New("Bond provider cannot recover cleanup for an incomplete install")
		}
		cleanupErr = cleaner.CleanupPrepared(ctx, identity)
	}
	if cleanupErr == nil {
		return nil
	}
	key := assignmentKey(assignment.ID, assignment.FencingEpoch)
	w.blocked[key] = struct{}{}
	pending := pendingBondCleanup{identity: identity, evidence: evidence, request: request, installed: installed}
	w.pendingBondCleanup[key] = pending
	if w.stopJournal == nil {
		return fmt.Errorf("Bond cleanup failed without durable journal; assignment blocked: %w", cleanupErr)
	}
	entry := stopConfirmation{AssignmentID: assignment.ID, FencingEpoch: assignment.FencingEpoch, CleanupComplete: false, BondCleanupPending: true, BondInstalled: installed, BondIdentity: identity, BondEvidence: evidence, BondRequest: request}
	if err := w.stopJournal.put(entry); err != nil {
		return errors.Join(cleanupErr, fmt.Errorf("persist pending Bond cleanup: %w", err))
	}
	return cleanupErr
}

func (w *AssignmentWorker) flushPendingBondCleanup(ctx context.Context) []error {
	keys := make([]string, 0, len(w.pendingBondCleanup))
	for key := range w.pendingBondCleanup {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var errs []error
	for _, key := range keys {
		pending := w.pendingBondCleanup[key]
		var err error
		if pending.installed {
			err = w.networkProvider.Withdraw(ctx, pending.identity, pending.evidence)
			if err == nil {
				err = w.networkProvider.Remove(ctx, pending.identity, pending.evidence)
			}
		} else if cleaner, ok := w.networkProvider.(preparedBondCleaner); ok {
			err = cleaner.CleanupPrepared(ctx, pending.identity)
		} else {
			err = network.ErrUnavailable
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("retry Bond cleanup %s: %w", key, err))
			continue
		}
		if w.stopJournal != nil {
			if err := w.stopJournal.remove(pending.identity.AssignmentID, pending.identity.FencingEpoch); err != nil {
				errs = append(errs, fmt.Errorf("clear Bond cleanup fence %s: %w", key, err))
				continue
			}
		}
		delete(w.pendingBondCleanup, key)
		delete(w.blocked, key)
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
	entry := stopConfirmation{AssignmentID: process.assignmentID, FencingEpoch: process.fencingEpoch, CleanupComplete: cleanupComplete, StopConfirmed: true, RecoveryReason: reason}
	if process.bondEvidence.Identity.AssignmentID != "" {
		entry.BondCleanupPending = !cleanupComplete
		entry.BondInstalled = true
		entry.BondIdentity = process.bondEvidence.Identity
		entry.BondEvidence = process.bondEvidence
		entry.BondRequest = process.bondRequest
	}
	return w.stopJournal.put(entry)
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
		if entry.BondCleanupPending {
			if w.networkProvider == nil {
				errs = append(errs, fmt.Errorf("Bond cleanup provider unavailable for assignment %s", entry.AssignmentID))
				continue
			}
			if entry.BondInstalled {
				if err := w.networkProvider.Withdraw(ctx, entry.BondIdentity, entry.BondEvidence); err != nil {
					errs = append(errs, fmt.Errorf("retry Bond withdrawal for assignment %s: %w", entry.AssignmentID, err))
					continue
				}
				if err := w.networkProvider.Remove(ctx, entry.BondIdentity, entry.BondEvidence); err != nil {
					errs = append(errs, fmt.Errorf("retry Bond removal for assignment %s: %w", entry.AssignmentID, err))
					continue
				}
			} else if cleaner, ok := w.networkProvider.(preparedBondCleaner); ok {
				if err := cleaner.CleanupPrepared(ctx, entry.BondIdentity); err != nil {
					errs = append(errs, fmt.Errorf("retry incomplete Bond install cleanup for assignment %s: %w", entry.AssignmentID, err))
					continue
				}
			} else {
				errs = append(errs, fmt.Errorf("Bond provider cannot clean incomplete install for assignment %s", entry.AssignmentID))
				continue
			}
			entry.BondCleanupPending = false
			if !entry.StopConfirmed {
				if err := w.stopJournal.remove(entry.AssignmentID, entry.FencingEpoch); err != nil {
					errs = append(errs, fmt.Errorf("clear pre-launch Bond cleanup fence for assignment %s: %w", entry.AssignmentID, err))
				}
				continue
			}
			entry.CleanupComplete = true
			if err := w.stopJournal.put(entry); err != nil {
				errs = append(errs, fmt.Errorf("persist completed Bond cleanup for assignment %s: %w", entry.AssignmentID, err))
				continue
			}
		}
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

func (w *AssignmentWorker) startProposal(ctx context.Context, assignment state.AssignmentRecord, spec domain.AtomSpec, alreadyAcknowledged bool, minimumViewVersion int64) error {
	if len(spec.Volumes) > 0 {
		return errors.New("distributed agent assignments cannot use local volumes until durable owner-node pinning and mount support are available")
	}
	// Every provider-enabled assignment must claim and publish an endpoint so
	// it can be selected as a Bond destination. Empty policy remains default
	// drop; this lifecycle only enrolls the workload and reports health.
	providerAvailable := w.networkProvider != nil && w.bondControl != nil
	usesBonds := assignmentUsesBondNetwork(spec, providerAvailable)
	if assignmentRequestsBondNetwork(spec) && !usesBonds {
		return fmt.Errorf("required Bond provider/control integration is unavailable: %w", network.ErrUnavailable)
	}
	var bondRequest network.InstallRequest
	var bondPrepared network.PreparedNetwork
	var bondEvidence network.Evidence
	var bondEndpointVersion int64
	cleanupBond := func(primary error, installed, claimed bool) error {
		if !usesBonds {
			return primary
		}
		if cleanupErr := w.cleanupUnlaunchedBond(ctx, assignment, bondRequest, bondEvidence, installed, claimed, bondEndpointVersion); cleanupErr != nil {
			return errors.Join(primary, cleanupErr)
		}
		return primary
	}
	if usesBonds {
		if syncer, ok := w.networkProvider.(BondPeerSync); ok {
			directory, directoryOK := w.bondControl.(BondPeerDirectory)
			if !directoryOK {
				return network.ErrUnavailable
			}
			overlays, peerVersion, peerErr := directory.BondNodeOverlays(ctx, w.nodeID)
			if peerErr != nil {
				return peerErr
			}
			peers := make([]network.NodePeer, 0, len(overlays))
			for _, peer := range overlays {
				if peer.NodeID != w.nodeID {
					peers = append(peers, network.NodePeer{NodeID: peer.NodeID, UnderlayAddress: peer.UnderlayAddress, ListenPort: peer.ListenPort, OverlayCIDR: peer.OverlayCIDR, PublicKey: peer.PublicKey})
				}
			}
			if err := syncer.UpdatePeers(ctx, peers, peerVersion); err != nil {
				return err
			}
		}
		request, prepared, err := w.prepareBondNetwork(ctx, assignment, spec, minimumViewVersion)
		if err != nil {
			return err
		}
		bondRequest, bondPrepared = request, prepared
		bondEvidence, err = w.networkProvider.Install(ctx, bondPrepared)
		if err != nil {
			return cleanupBond(fmt.Errorf("install Bond network before process launch: %w", err), false, false)
		}
		claim, err := w.claimBondEndpoint(ctx, bondRequest, bondEvidence)
		if err != nil {
			return cleanupBond(err, true, false)
		}
		bondEndpointVersion = claim.Version
		// Claims advance the shared view. Refresh and install that exact view
		// before readiness evidence can be published against it.
		bondRequest, bondPrepared, bondEvidence, err = w.refreshClaimedBond(ctx, bondRequest, bondEvidence)
		if err != nil {
			return cleanupBond(fmt.Errorf("refresh claimed Bond view before launch: %w", err), true, true)
		}
	}
	needsSecretRedaction := len(spec.SecretRefs) > 0
	file, err := w.artifacts.OpenDigest(spec.Digest)
	if err != nil {
		return cleanupBond(fmt.Errorf("open verified artifact: %w", err), true, bondEndpointVersion > 0)
	}
	defer file.Close()
	spec.Artifact = file.Name()
	if needsSecretRedaction {
		if w.secretResolver == nil {
			return cleanupBond(errors.New("protected secret store is unavailable on this agent"), true, bondEndpointVersion > 0)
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
				return cleanupBond(errors.New("a protected secret reference could not be resolved on this agent"), true, bondEndpointVersion > 0)
			}
			spec.Environment[key] = value
		}
		spec.SecretEnvKeys = keys
		spec.SecretRefs = nil
	}
	var prepared native.Prepared
	if usesBonds {
		runtime, ok := w.runtime.(BondAssignmentRuntime)
		if !ok {
			return cleanupBond(fmt.Errorf("native runtime lacks Bond launch integration: %w", network.ErrUnavailable), true, false)
		}
		prepared, err = runtime.PrepareInNetwork(ctx, spec)
	} else {
		prepared, err = w.runtime.Prepare(ctx, spec)
	}
	if err != nil {
		if needsSecretRedaction {
			return cleanupBond(errors.New("runtime preparation failed for an assignment with protected secret references"), true, false)
		}
		return cleanupBond(fmt.Errorf("prepare trusted native workload: %w", err), true, false)
	}
	if !time.Now().UTC().Before(assignment.LeaseExpiresAt) || ctx.Err() != nil {
		return cleanupBond(errors.New("assignment lease expired or reconcile was cancelled before acknowledgement"), true, false)
	}
	if !alreadyAcknowledged {
		if err := w.control.AcknowledgeAssignment(ctx, w.nodeID, assignment.ID, assignment.FencingEpoch); err != nil {
			return cleanupBond(fmt.Errorf("acknowledge assignment: %w", err), true, bondEndpointVersion > 0)
		}
	}
	if !time.Now().UTC().Before(assignment.LeaseExpiresAt) || ctx.Err() != nil {
		return cleanupBond(errors.New("assignment lease expired or reconcile was cancelled after acknowledgement"), true, bondEndpointVersion > 0)
	}
	if err := w.control.MarkAssignmentStarting(ctx, w.nodeID, assignment.ID, assignment.FencingEpoch); err != nil {
		return cleanupBond(fmt.Errorf("claim assignment launch: %w", err), true, bondEndpointVersion > 0)
	}
	if !time.Now().UTC().Before(assignment.LeaseExpiresAt) || ctx.Err() != nil {
		return cleanupBond(errors.New("assignment lease expired or reconcile was cancelled after launch claim"), true, bondEndpointVersion > 0)
	}
	owner := native.WorkloadIdentity{
		AtomID: assignment.AtomID, Generation: assignment.Generation, Replica: assignment.Replica,
		AssignmentID: assignment.ID, FencingEpoch: assignment.FencingEpoch,
	}
	var handle native.Handle
	if usesBonds {
		runtime := w.runtime.(BondAssignmentRuntime)
		handle, err = runtime.StartOwnedInNetwork(ctx, prepared, owner, native.NetworkLaunch{Target: bondPrepared.Launch, Evidence: bondEvidence, UID: w.workloadUID, GID: w.workloadGID})
	} else {
		handle, err = w.runtime.StartOwned(ctx, prepared, owner)
	}
	if err != nil {
		if usesBonds && errors.Is(err, native.ErrLaunchUnconfirmed) {
			key := assignmentKey(assignment.ID, assignment.FencingEpoch)
			w.blocked[key] = struct{}{}
			w.processes[key] = &managedAssignment{assignmentID: assignment.ID, fencingEpoch: assignment.FencingEpoch, handle: handle, leaseExpires: assignment.LeaseExpiresAt, bondRequest: bondRequest, bondEvidence: bondEvidence, bondPrepared: bondPrepared, bondClaimed: true, bondEndpointVersion: bondEndpointVersion}
			return err
		}
		if needsSecretRedaction {
			err = errors.New("runtime start failed for an assignment with protected secret references")
		}
		if usesBonds {
			if handle.ID == "" {
				err = cleanupBond(err, true, true)
			}
		}
		if handle.ID != "" {
			w.blocked[assignmentKey(assignment.ID, assignment.FencingEpoch)] = struct{}{}
			return fmt.Errorf("start returned an ambiguous process handle: %w", err)
		}
		return fmt.Errorf("start durable native process: %w", err)
	}
	key := assignmentKey(assignment.ID, assignment.FencingEpoch)
	process := &managedAssignment{assignmentID: assignment.ID, fencingEpoch: assignment.FencingEpoch, handle: handle, lastRenewal: time.Now().UTC(), leaseExpires: assignment.LeaseExpiresAt, bondRequest: bondRequest, bondEvidence: bondEvidence, bondPrepared: bondPrepared, bondClaimed: usesBonds, bondEndpointVersion: bondEndpointVersion, nextHealthCheck: time.Now().UTC()}
	w.processes[key] = process
	if usesBonds {
		if err := w.checkAndPublishBondReady(ctx, process, spec, true); err != nil {
			if stopErr := w.stopManaged(ctx, key, process, true); stopErr != nil {
				return errors.Join(fmt.Errorf("Bond workload health/readiness: %w", err), stopErr)
			}
			return fmt.Errorf("Bond workload health/readiness: %w", err)
		}
	}
	if err := w.control.MarkAssignmentStarted(ctx, w.nodeID, assignment.ID, assignment.FencingEpoch); err != nil {
		return fmt.Errorf("record running assignment: %w", err)
	}
	return nil
}

func assignmentUsesBondNetwork(spec domain.AtomSpec, providerAvailable bool) bool {
	return assignmentRequestsBondNetwork(spec) && providerAvailable
}

func assignmentRequestsBondNetwork(spec domain.AtomSpec) bool {
	return spec.Network.Provider != "" || spec.Security.NetworkProvider != "" || spec.Network.Required || spec.Security.NetworkRequired || len(spec.Network.Bonds) != 0
}

func singleNodeQuery(raw string) (string, error) {
	query, err := url.ParseQuery(raw)
	if err != nil || len(query) != 1 || len(query["node_id"]) != 1 || !validToken(query["node_id"][0], 128, false) {
		return "", errors.New("invalid node query")
	}
	return query["node_id"][0], nil
}

func (w *AssignmentWorker) refreshClaimedBond(ctx context.Context, request network.InstallRequest, evidence network.Evidence) (network.InstallRequest, network.PreparedNetwork, network.Evidence, error) {
	view, err := w.bondControl.GetBondNetworkViewForAssignment(ctx, w.nodeID, request.Identity, evidence.ViewVersion)
	if err != nil {
		return request, network.PreparedNetwork{}, evidence, err
	}
	request = bondInstallRequestFromRequest(request, view)
	updated, err := w.networkProvider.Reconcile(ctx, request, evidence)
	if err != nil {
		return request, network.PreparedNetwork{}, evidence, err
	}
	prepared, updated, err := w.networkProvider.Recover(ctx, request, updated)
	return request, prepared, updated, err
}

func (w *AssignmentWorker) prepareBondNetwork(ctx context.Context, assignment state.AssignmentRecord, spec domain.AtomSpec, minimumViewVersion int64) (network.InstallRequest, network.PreparedNetwork, error) {
	identity := network.AssignmentIdentity{AtomID: assignment.AtomID, Generation: assignment.Generation, Replica: assignment.Replica, AssignmentID: assignment.ID, FencingEpoch: assignment.FencingEpoch}
	view, err := w.bondControl.GetBondNetworkViewForAssignment(ctx, w.nodeID, identity, minimumViewVersion)
	if err != nil {
		return network.InstallRequest{}, network.PreparedNetwork{}, fmt.Errorf("get authenticated Bond network view: %w", err)
	}
	address, err := w.networkProvider.ReserveEndpoint(ctx, identity)
	if err != nil {
		return network.InstallRequest{}, network.PreparedNetwork{}, fmt.Errorf("reserve Bond endpoint: %w", err)
	}
	endpoint := network.Endpoint{Identity: identity, Service: spec.ServiceIdentity(), NodeID: w.nodeID, OverlayAddress: address}
	request := bondInstallRequest(spec, identity, w.nodeID, endpoint, view)
	prepared, err := w.networkProvider.Prepare(ctx, request)
	if err != nil {
		return network.InstallRequest{}, network.PreparedNetwork{}, fmt.Errorf("prepare Bond provider policy: %w", err)
	}
	return request, prepared, nil
}

func (w *AssignmentWorker) claimBondEndpoint(ctx context.Context, request network.InstallRequest, evidence network.Evidence) (state.EndpointRecord, error) {
	endpoint := request.LocalEndpoint
	record, err := w.bondControl.ClaimBondEndpoint(ctx, w.nodeID, BondEndpointClaimRequest{ExpectedVersion: 0, Endpoint: endpoint, Evidence: evidence})
	if err != nil {
		return state.EndpointRecord{}, fmt.Errorf("claim fenced Bond endpoint: %w", err)
	}
	return record, nil
}

func (w *AssignmentWorker) withdrawBondEndpoint(ctx context.Context, request network.InstallRequest, evidence network.Evidence, version int64) error {
	if w.bondControl == nil {
		return nil
	}
	healthy := false
	_, err := w.bondControl.PublishBondEndpoint(ctx, w.nodeID, BondEndpointPublicationRequest{ExpectedVersion: version, Endpoint: request.LocalEndpoint, Evidence: evidence, Healthy: &healthy})
	return err
}

func (w *AssignmentWorker) checkAndPublishBondReady(ctx context.Context, process *managedAssignment, spec domain.AtomSpec, initial bool) error {
	status, err := w.runtime.Inspect(ctx, process.handle)
	if err != nil || status.State != native.ProcessRunning {
		return fmt.Errorf("Bond process liveness check failed: %w", errors.Join(err, errors.New("workload process is not running")))
	}
	if initial || time.Now().UTC().After(process.nextHealthCheck) {
		if err := w.checkBondHealth(ctx, process, spec); err != nil {
			return err
		}
	}
	healthy := true
	publication := BondEndpointPublicationRequest{ExpectedVersion: process.bondEndpointVersion, Endpoint: process.bondRequest.LocalEndpoint, Evidence: process.bondEvidence, Healthy: &healthy}
	if _, err := w.bondControl.PublishBondEndpoint(ctx, w.nodeID, publication); err != nil {
		return fmt.Errorf("publish health-gated Bond endpoint: %w", err)
	}
	process.bondEndpointVersion++
	process.bondReady = true
	process.bondWithdrawn = false
	process.nextHealthCheck = time.Now().UTC().Add(spec.Health.Interval)
	return nil
}

func (w *AssignmentWorker) checkBondHealth(ctx context.Context, process *managedAssignment, spec domain.AtomSpec) error {
	if spec.Health.Kind == "" {
		return nil
	}
	if err := w.networkProvider.CheckHealth(ctx, process.bondRequest.Identity, spec.Health, true, explicitWorkerEnvironment(spec.Environment)); err != nil {
		process.healthFailures++
		if process.healthFailures >= max(1, spec.Health.FailureThreshold) && process.bondReady {
			if withdrawErr := w.withdrawBondEndpoint(ctx, process.bondRequest, process.bondEvidence, process.bondEndpointVersion); withdrawErr != nil {
				return errors.Join(err, withdrawErr)
			}
			process.bondEndpointVersion++
			process.bondReady = false
		}
		return err
	}
	process.healthFailures = 0
	return nil
}

func explicitWorkerEnvironment(environment map[string]string) []string {
	keys := make([]string, 0, len(environment))
	for key := range environment {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	values := make([]string, 0, len(keys))
	for _, key := range keys {
		values = append(values, key+"="+environment[key])
	}
	return values
}

func (w *AssignmentWorker) reconcileBond(ctx context.Context, process *managedAssignment, spec *domain.AtomSpec) error {
	if process.bondEvidence.Identity.AssignmentID == "" || w.networkProvider == nil || w.bondControl == nil {
		return nil
	}
	identity := process.bondEvidence.Identity
	view, err := w.bondControl.GetBondNetworkViewForAssignment(ctx, w.nodeID, identity, process.bondEvidence.ViewVersion)
	if err != nil {
		return err
	}
	request := bondInstallRequest(*spec, identity, w.nodeID, process.bondRequest.LocalEndpoint, view)
	// A refreshed view may revoke or alter this workload's authorized peers,
	// destinations, or ingress. Withdraw discovery before changing the policy;
	// health must also be checked before republishing readiness.
	healthDue := time.Now().UTC().After(process.nextHealthCheck)
	wasReady := process.bondReady
	if wasReady {
		if err := w.withdrawBondEndpoint(ctx, process.bondRequest, process.bondEvidence, process.bondEndpointVersion); err != nil {
			return err
		}
		process.bondEndpointVersion++
		process.bondReady = false
	}
	if healthDue && wasReady {
		if err := w.checkBondHealth(ctx, process, *spec); err != nil {
			return err
		}
	}
	evidence, err := w.networkProvider.Reconcile(ctx, request, process.bondEvidence)
	if err != nil {
		return err
	}
	runtime, ok := w.runtime.(BondAssignmentRuntime)
	if !ok {
		return network.ErrUnavailable
	}
	if err := runtime.UpdateNetworkEvidence(ctx, process.handle, evidence); err != nil {
		return err
	}
	process.bondRequest, process.bondEvidence = request, evidence
	return w.checkAndPublishBondReady(ctx, process, *spec, false)
}

func (w *AssignmentWorker) publishBondReady(ctx context.Context, process *managedAssignment) error {
	healthy := true
	_, err := w.bondControl.PublishBondEndpoint(ctx, w.nodeID, BondEndpointPublicationRequest{ExpectedVersion: process.bondEndpointVersion, Endpoint: process.bondRequest.LocalEndpoint, Evidence: process.bondEvidence, Healthy: &healthy})
	if err == nil {
		process.bondEndpointVersion++
		process.bondWithdrawn = false
	}
	return err
}

func (w *AssignmentWorker) withdrawManagedBond(ctx context.Context, process *managedAssignment) error {
	if process.bondEvidence.Identity.AssignmentID == "" || !process.bondClaimed {
		return nil
	}
	if process.bondReady {
		if err := w.withdrawBondEndpoint(ctx, process.bondRequest, process.bondEvidence, process.bondEndpointVersion); err != nil {
			return err
		}
		process.bondEndpointVersion++
		process.bondReady = false
	}
	if process.bondWithdrawn {
		return nil
	}
	if err := w.networkProvider.Withdraw(ctx, process.bondEvidence.Identity, process.bondEvidence); err != nil {
		return err
	}
	process.bondWithdrawn = true
	return nil
}

func (w *AssignmentWorker) removeManagedBond(ctx context.Context, process *managedAssignment) error {
	if process.bondEvidence.Identity.AssignmentID == "" {
		return nil
	}
	return w.networkProvider.Remove(ctx, process.bondEvidence.Identity, process.bondEvidence)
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
	if err := w.withdrawManagedBond(ctx, process); err != nil {
		return fmt.Errorf("withdraw Bond endpoint before stopping assignment %s: %w", key, err)
	}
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
		if err := w.removeManagedBond(ctx, process); err != nil {
			return fmt.Errorf("remove stopped assignment Bond network %s: %w", key, err)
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
	if err := w.withdrawManagedBond(ctx, process); err != nil {
		return fmt.Errorf("withdraw exited assignment Bond endpoint %s: %w", key, err)
	}
	if err := w.persistStopConfirmation(process, false); err != nil {
		return fmt.Errorf("persist confirmed exit for assignment %s: %w", assignment.ID, err)
	}
	if err := w.runtime.Cleanup(ctx, process.handle); err != nil {
		return fmt.Errorf("clean up exited assignment %s: %w", assignment.ID, err)
	}
	if err := w.removeManagedBond(ctx, process); err != nil {
		return fmt.Errorf("remove exited assignment Bond network %s: %w", key, err)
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
