// Package controller reconciles standalone desired atoms with trusted native
// processes. It adopts only process identities verified by the runtime; all
// ambiguous identities remain blocked as RuntimeStateUnknown.
package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/health"
	"github.com/k18labs/atomik/internal/observability"
	"github.com/k18labs/atomik/internal/runtime/adapter"
	"github.com/k18labs/atomik/internal/scheduler"
	"github.com/k18labs/atomik/internal/secrets"
	"github.com/k18labs/atomik/internal/state"
)

const (
	DefaultPollInterval       = time.Second
	DefaultStopGrace          = 2 * time.Second
	DefaultMaxReplicas        = 128
	DefaultMaxProcesses       = 512
	DefaultLogTailBytes       = 16 * 1024
	MaxLogTailBytes           = 64 * 1024
	maxConcurrentHealthProbes = 64
)

var ErrReplicaNotFound = errors.New("replica process not found")

// Store is the desired-state subset used by standalone reconciliation.
type Store interface {
	ListAtoms(ctx context.Context, namespace string) ([]domain.Atom, error)
	GetAtom(ctx context.Context, id string) (domain.Atom, error)
	UpdateStatus(ctx context.Context, id string, expectedResourceVersion int64, status domain.AtomStatus) (domain.Atom, error)
}

// Runtime is the runtime-neutral workload lifecycle surface supplied by the
// configured execution adapters.
type Runtime interface {
	Prepare(ctx context.Context, spec domain.AtomSpec) (adapter.Prepared, error)
	Start(ctx context.Context, prepared adapter.Prepared) (adapter.Handle, error)
	StartOwned(context.Context, adapter.Prepared, adapter.WorkloadIdentity) (adapter.Handle, error)
	Inspect(ctx context.Context, handle adapter.Handle) (adapter.ProcessStatus, error)
	Logs(ctx context.Context, handle adapter.Handle) (adapter.LogOutput, error)
	Stop(ctx context.Context, handle adapter.Handle, grace time.Duration) error
	Cleanup(ctx context.Context, handle adapter.Handle) error
	Recover(context.Context) ([]adapter.RecoveredProcess, error)
}

type Option func(*Controller)

func WithPollInterval(value time.Duration) Option {
	return func(c *Controller) {
		if value > 0 {
			c.pollInterval = value
		}
	}
}

func WithStopGrace(value time.Duration) Option {
	return func(c *Controller) {
		if value >= 0 {
			c.stopGrace = value
		}
	}
}

func WithMaxReplicas(value int) Option {
	return func(c *Controller) {
		if value > 0 {
			c.maxReplicas = value
		}
	}
}

func WithMaxProcesses(value int) Option {
	return func(c *Controller) {
		if value > 0 {
			c.maxProcesses = value
		}
	}
}

func WithMetrics(metrics *observability.Metrics) Option {
	return func(c *Controller) { c.metrics = metrics }
}

func WithSecretResolver(resolver secrets.Resolver) Option {
	return func(c *Controller) {
		c.secretResolver = resolver
		if resolver == nil {
			return
		}
		provider := c.nodeProvider
		c.nodeProvider = func() (scheduler.Node, error) {
			node, err := provider()
			if err != nil {
				return node, err
			}
			if node.Capabilities == nil {
				node.Capabilities = make(map[string]bool)
			}
			node.Capabilities["secret_references"] = true
			return node, nil
		}
	}
}

type Controller struct {
	store          Store
	runtime        Runtime
	pollInterval   time.Duration
	stopGrace      time.Duration
	maxReplicas    int
	maxProcesses   int
	nodeProvider   func() (scheduler.Node, error)
	metrics        *observability.Metrics
	secretResolver secrets.Resolver

	reconcileMu sync.Mutex
	mu          sync.RWMutex
	workloads   map[string]map[int64]*workload
	started     bool
	closed      bool
}

type workload struct {
	generation          int64
	spec                domain.AtomSpec
	resources           domain.ResourceRequest
	resolvedEnvironment map[string]string
	secretValues        []string
	instances           map[int]instance
	retries             map[int]int
	exhausted           map[int]bool
	nextAttempt         map[int]time.Time
	lastError           string
	failureReason       string
}

type instance struct {
	handle         adapter.Handle
	startedAt      time.Time
	lastHealthRun  time.Time
	healthFailures int
	healthy        bool
}

// ProcessSnapshot is a redacted operational view suitable for later logs and
// inspection endpoints. It contains no workload environment values.
type ProcessSnapshot struct {
	AtomID     string                `json:"atom_id"`
	Namespace  string                `json:"namespace"`
	Name       string                `json:"name"`
	Generation int64                 `json:"generation"`
	Replica    int                   `json:"replica"`
	Status     adapter.ProcessStatus `json:"status"`
	Logs       adapter.LogOutput     `json:"logs"`
}

func New(store Store, runtime Runtime, options ...Option) *Controller {
	c := &Controller{
		store: store, runtime: runtime,
		pollInterval: DefaultPollInterval,
		stopGrace:    DefaultStopGrace,
		maxReplicas:  DefaultMaxReplicas,
		maxProcesses: DefaultMaxProcesses,
		nodeProvider: localNode,
		workloads:    make(map[string]map[int64]*workload),
	}
	if runtimes, ok := runtime.(interface{ Available(domain.RuntimeKind) bool }); ok {
		hasOCI, hasWASM := runtimes.Available(domain.RuntimeOCI), runtimes.Available(domain.RuntimeWASM)
		switch {
		case hasOCI && hasWASM:
			c.nodeProvider = localNodeWithOCIAndWASM
		case hasOCI:
			c.nodeProvider = localNodeWithOCI
		case hasWASM:
			c.nodeProvider = localNodeWithWASM
		}
	}
	for _, option := range options {
		if option != nil {
			option(c)
		}
	}
	return c
}

func (c *Controller) attachRecovered(ctx context.Context, atoms []domain.Atom, recovered []adapter.RecoveredProcess) error {
	byID := make(map[string]*domain.Atom, len(atoms))
	for i := range atoms {
		byID[atoms[i].Metadata.ID] = &atoms[i]
	}
	for _, process := range recovered {
		atom := byID[process.Owner.AtomID]
		if atom == nil {
			if process.Unknown == "" {
				slog.Warn("verified orphan process found during recovery; stopping it", "atom_id", process.Owner.AtomID, "generation", process.Owner.Generation, "replica", process.Owner.Replica, "handle", process.Handle.ID)
				if err := c.runtime.Stop(ctx, process.Handle, c.stopGrace); err != nil {
					return fmt.Errorf("stop verified orphan process %s: %w", process.Handle.ID, err)
				}
				if err := c.runtime.Cleanup(ctx, process.Handle); err != nil {
					return fmt.Errorf("clean verified orphan process %s: %w", process.Handle.ID, err)
				}
			} else {
				slog.Error("unverified orphan process identity requires operator review", "atom_id", process.Owner.AtomID, "generation", process.Owner.Generation, "replica", process.Owner.Replica, "handle", process.Handle.ID, "reason", process.Unknown)
			}
			continue
		}
		if process.Unknown != "" {
			continue
		}
		spec, err := c.specForGeneration(ctx, *atom, process.Owner.Generation)
		if err != nil {
			return fmt.Errorf("load immutable spec for recovered atom %s generation %d: %w", process.Owner.AtomID, process.Owner.Generation, err)
		}
		c.mu.Lock()
		byGeneration := c.workloads[process.Owner.AtomID]
		if byGeneration == nil {
			byGeneration = make(map[int64]*workload)
			c.workloads[process.Owner.AtomID] = byGeneration
		}
		w := byGeneration[process.Owner.Generation]
		if w == nil {
			w = &workload{generation: process.Owner.Generation, spec: spec, resources: spec.Resources.SchedulingReservation(), instances: make(map[int]instance), retries: make(map[int]int), exhausted: make(map[int]bool), nextAttempt: make(map[int]time.Time)}
			byGeneration[process.Owner.Generation] = w
		}
		if _, duplicate := w.instances[process.Owner.Replica]; duplicate {
			c.mu.Unlock()
			return fmt.Errorf("multiple recovered processes claim atom %s replica %d", process.Owner.AtomID, process.Owner.Replica)
		}
		w.instances[process.Owner.Replica] = instance{handle: process.Handle, startedAt: process.Status.StartedAt}
		c.mu.Unlock()
	}
	return nil
}

type revisionReader interface {
	GetRevision(context.Context, string, int64) (domain.Revision, error)
}

type deploymentRollbackWriter interface {
	UpdateSpecRollbackSystem(context.Context, string, int64, int64, domain.AtomSpec, int64) (domain.Atom, error)
}

func (c *Controller) specForGeneration(ctx context.Context, atom domain.Atom, generation int64) (domain.AtomSpec, error) {
	if generation == atom.Metadata.Generation {
		return atom.Spec, nil
	}
	reader, ok := c.store.(revisionReader)
	if !ok {
		return domain.AtomSpec{}, errors.New("state store cannot read immutable revisions")
	}
	revision, err := reader.GetRevision(ctx, atom.Metadata.ID, generation)
	if err != nil {
		return domain.AtomSpec{}, err
	}
	if revision.AtomID != atom.Metadata.ID || revision.Number != generation {
		return domain.AtomSpec{}, errors.New("revision identity does not match the process generation")
	}
	var spec domain.AtomSpec
	if err := json.Unmarshal(revision.Spec, &spec); err != nil {
		return domain.AtomSpec{}, fmt.Errorf("decode immutable revision: %w", err)
	}
	digest, err := domain.DigestSpec(spec)
	if err != nil || digest != revision.Digest {
		return domain.AtomSpec{}, errors.New("immutable revision digest verification failed")
	}
	return spec, nil
}

func terminalDeploymentFailure(reason string) bool {
	switch reason {
	case "PrepareFailed", "StartFailed", "WorkloadExited", "RetriesExhausted", "HealthCheckFailed":
		return true
	default:
		return false
	}
}

func (c *Controller) rollbackFailedDeployment(ctx context.Context, atom *domain.Atom, reason string) (bool, error) {
	if !atom.Spec.Deployment.RollbackOnFailure || !terminalDeploymentFailure(reason) || atom.Metadata.Generation <= 1 {
		return false, nil
	}
	reader, ok := c.store.(revisionReader)
	if !ok {
		return false, errors.New("state store cannot read immutable revisions for automatic rollback")
	}
	currentRevision, err := reader.GetRevision(ctx, atom.Metadata.ID, atom.Metadata.Generation)
	if err != nil {
		return false, fmt.Errorf("read failed deployment revision before automatic rollback: %w", err)
	}
	if currentRevision.AtomID != atom.Metadata.ID || currentRevision.Number != atom.Metadata.Generation {
		return false, errors.New("failed deployment revision identity does not match the current generation")
	}
	var persistedSpec domain.AtomSpec
	if err := json.Unmarshal(currentRevision.Spec, &persistedSpec); err != nil {
		return false, fmt.Errorf("decode failed deployment revision before automatic rollback: %w", err)
	}
	persistedDigest, err := domain.DigestSpec(persistedSpec)
	if err != nil || persistedDigest != currentRevision.Digest {
		return false, errors.New("failed deployment revision digest verification failed")
	}
	currentDigest, err := domain.DigestSpec(atom.Spec)
	if err != nil || currentDigest != currentRevision.Digest {
		return false, errors.New("failed deployment revision does not match current desired spec")
	}
	if currentRevision.RollbackTarget != 0 {
		return false, nil // A restored revision is never automatically rolled back again.
	}
	previousGeneration := atom.Metadata.Generation - 1
	previousSpec, err := c.specForGeneration(ctx, *atom, previousGeneration)
	if err != nil {
		return false, fmt.Errorf("load prior immutable revision for automatic rollback: %w", err)
	}
	writer, ok := c.store.(deploymentRollbackWriter)
	if !ok {
		return false, errors.New("state store cannot persist automatic deployment rollback")
	}
	if _, err := writer.UpdateSpecRollbackSystem(ctx, atom.Metadata.ID, atom.Metadata.Generation, atom.Metadata.ResourceVersion, previousSpec, previousGeneration); err != nil {
		return false, fmt.Errorf("persist automatic rollback to revision %d: %w", previousGeneration, err)
	}
	return true, nil
}

// Run reconciles immediately and then on a bounded interval. It stops owned
// processes and resets their observed phase to Pending when ctx is cancelled.
func (c *Controller) Run(ctx context.Context) error {
	if c.store == nil || c.runtime == nil {
		return errors.New("controller requires a state store and runtime")
	}
	if err := c.ReconcileOnce(ctx); err != nil && !errors.Is(err, context.Canceled) {
		slog.Warn("initial reconciliation had errors", "error", err)
	}
	ticker := time.NewTicker(c.pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return c.Shutdown(shutdownCtx)
		case <-ticker.C:
			if err := c.ReconcileOnce(ctx); err != nil && !errors.Is(err, context.Canceled) {
				slog.Warn("reconciliation had errors", "error", err)
			}
		}
	}
}

// ReconcileOnce observes desired atoms and starts, inspects, restarts, or stops
// their local process instances. Calls are serialized to preserve idempotence.
func (c *Controller) ReconcileOnce(ctx context.Context) (result error) {
	startedAt := time.Now()
	defer func() {
		if c.metrics != nil {
			c.metrics.ObserveReconciliation(result == nil, time.Since(startedAt))
		}
	}()
	if c.store == nil || c.runtime == nil {
		return errors.New("controller requires a state store and runtime")
	}
	c.reconcileMu.Lock()
	defer c.reconcileMu.Unlock()
	c.mu.RLock()
	closed := c.closed
	c.mu.RUnlock()
	if closed {
		return errors.New("controller is shut down")
	}
	atoms, err := c.store.ListAtoms(ctx, "")
	if err != nil {
		return fmt.Errorf("list desired atoms: %w", err)
	}
	c.mu.RLock()
	startup := !c.started
	c.mu.RUnlock()
	var recovered []adapter.RecoveredProcess
	if startup {
		recovered, err = c.runtime.Recover(ctx)
		if err != nil {
			return fmt.Errorf("recover persisted workload identities: %w", err)
		}
		if err := c.attachRecovered(ctx, atoms, recovered); err != nil {
			return err
		}
		c.mu.Lock()
		c.started = true
		c.mu.Unlock()
	}
	unknownByAtom := make(map[string]string)
	for _, process := range recovered {
		if process.Unknown != "" && process.Owner.AtomID != "" {
			unknownByAtom[process.Owner.AtomID] = process.Unknown
		}
	}
	var failures []error
	sort.Slice(atoms, func(i, j int) bool {
		if atoms[i].Metadata.Namespace != atoms[j].Metadata.Namespace {
			return atoms[i].Metadata.Namespace < atoms[j].Metadata.Namespace
		}
		if atoms[i].Metadata.Name != atoms[j].Metadata.Name {
			return atoms[i].Metadata.Name < atoms[j].Metadata.Name
		}
		return atoms[i].Metadata.ID < atoms[j].Metadata.ID
	})
	node, nodeErr := c.nodeProvider()
	if nodeErr != nil {
		slog.Warn("local scheduling capacity unavailable", "error", nodeErr)
	}
	reservations := c.currentReservations(atoms)
	if c.metrics != nil {
		var reserved [3]int64
		for _, reservation := range reservations {
			reserved[0] = metricSaturatingAdd(reserved[0], reservation.Resources.CPUMilli)
			reserved[1] = metricSaturatingAdd(reserved[1], reservation.Resources.MemoryBytes)
			reserved[2] = metricSaturatingAdd(reserved[2], reservation.Resources.PIDs)
		}
		capacity := [3]int64{node.Capacity.CPUMilli, node.Capacity.MemoryBytes, node.Capacity.PIDs}
		c.metrics.SetStandaloneState(nodeErr == nil && node.Online, capacity, reserved, int64(len(reservations)))
	}
	for i := range atoms {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failures, err)...)
		}
		wasmCanRestart := startup && atoms[i].Spec.Runtime == domain.RuntimeWASM
		skipPlanning := atoms[i].Spec.Suspended || atoms[i].Status.Phase == domain.PhaseStopped || runtimeIdentityUnknown(atoms[i].Status) && !wasmCanRestart || unknownByAtom[atoms[i].Metadata.ID] != ""
		if _, _, blocked := readinessBlock(atoms[i].Status); blocked {
			skipPlanning = true
		}
		if startup && isActivePhase(atoms[i].Status.Phase) && !c.hasOwnedWorkload(atoms[i]) && atoms[i].Spec.Runtime != domain.RuntimeWASM {
			skipPlanning = true
		}
		plan, plannedReplicas := scheduler.Plan{}, []int{}
		var planErr error
		if !skipPlanning {
			plan, plannedReplicas, planErr = c.planAtom(atoms[i], node, reservations)
		}
		if planErr != nil {
			failures = append(failures, fmt.Errorf("%s/%s scheduling: %w", atoms[i].Metadata.Namespace, atoms[i].Metadata.Name, planErr))
			statusErr := c.updateStatus(ctx, &atoms[i], domain.PhaseFailed, "SchedulingFailed", planErr.Error(), atoms[i].Status.ReadyReplicas, 0)
			if statusErr != nil {
				failures = append(failures, statusErr)
			}
			continue
		}
		if unknown := unknownByAtom[atoms[i].Metadata.ID]; unknown != "" {
			addUnknownRuntimeCondition(&atoms[i])
			if err := c.updateStatus(ctx, &atoms[i], domain.PhaseFailed, "RuntimeStateUnknown", "persisted process identity could not be verified; automatic restart is blocked: "+unknown, 0, 0); err != nil {
				failures = append(failures, err)
			}
			continue
		}
		for _, placement := range plan.Placements {
			reservations = append(reservations, scheduler.Reservation{NodeID: placement.NodeID, AtomID: atoms[i].Metadata.ID, Generation: atoms[i].Metadata.Generation, Replica: plannedReplicas[placement.Replica], Resources: placement.Resources})
		}
		pendingReasons := make(map[int]scheduler.PendingReason, len(plan.Pending))
		for _, pending := range plan.Pending {
			if pending.Replica >= 0 && pending.Replica < len(plannedReplicas) {
				pendingReasons[plannedReplicas[pending.Replica]] = pending.Reason
			}
		}
		if err := c.reconcileAtom(ctx, &atoms[i], startup, plannedReplicasForPlan(plan, plannedReplicas), pendingReasons); err != nil {
			failures = append(failures, fmt.Errorf("%s/%s: %w", atoms[i].Metadata.Namespace, atoms[i].Metadata.Name, err))
		}
	}
	return errors.Join(failures...)
}

func metricSaturatingAdd(a, b int64) int64 {
	if b > 0 && a > int64(^uint64(0)>>1)-b {
		return int64(^uint64(0) >> 1)
	}
	return a + b
}

func (c *Controller) reconcileAtom(ctx context.Context, atom *domain.Atom, startup bool, planned map[int]bool, pending map[int]scheduler.PendingReason) error {
	if atom.Metadata.ID == "" {
		return errors.New("atom has no stable ID")
	}
	if startup && atom.Spec.Runtime == domain.RuntimeWASM && runtimeIdentityUnknown(atom.Status) {
		conditions := make([]domain.Condition, 0, len(atom.Status.Conditions))
		for _, condition := range atom.Status.Conditions {
			if condition.Type != "RuntimeStateUnknown" {
				conditions = append(conditions, condition)
			}
		}
		atom.Status.Conditions = conditions
		if err := c.updateStatus(ctx, atom, domain.PhasePending, "WASMRestarted", "prior in-process WASM guests ended with the previous daemon and will be started from desired state", 0, 0); err != nil {
			return err
		}
	}
	if runtimeIdentityUnknown(atom.Status) {
		if reason, message, blocked := readinessBlock(atom.Status); blocked {
			if atom.Status.Phase == domain.PhasePending && (atom.Status.Reason == reason || atom.Status.Reason == "NetworkPolicyEnforcementPending") {
				return nil
			}
			return c.updateStatus(ctx, atom, domain.PhasePending, reason, message, 0, 0)
		}
		if atom.Status.Phase == domain.PhaseFailed && atom.Status.Reason == "RuntimeStateUnknown" {
			return nil
		}
		return c.updateStatus(ctx, atom, domain.PhaseFailed, "RuntimeStateUnknown", "persisted workload has no verifiable process identity; automatic restart is blocked", atom.Status.ReadyReplicas, 0)
	}
	if startup && isActivePhase(atom.Status.Phase) && !c.hasOwnedWorkload(*atom) && atom.Spec.Runtime != domain.RuntimeWASM {
		if _, _, blocked := readinessBlock(atom.Status); blocked {
			addUnknownRuntimeCondition(atom)
		} else {
			addUnknownRuntimeCondition(atom)
			return c.updateStatus(ctx, atom, domain.PhaseFailed, "RuntimeStateUnknown", "persisted status is active but this daemon has no verifiable process identity; automatic restart is blocked", atom.Status.ReadyReplicas, 0)
		}
	}
	if atom.Spec.Suspended {
		return c.stopAtomWorkloads(ctx, atom, "workload was stopped by the operator", domain.PhaseStopped)
	}
	if isCurrentStopped(atom) {
		return c.stopAtomWorkloads(ctx, atom, "workload is stopped", domain.PhaseStopped)
	}
	if atom.Spec.Deployment.Strategy != "rolling" && atom.Status.Phase == domain.PhaseFailed && atom.Status.ObservedGeneration == atom.Metadata.Generation && terminalDeploymentFailure(atom.Status.Reason) {
		_, err := c.rollbackFailedDeployment(ctx, atom, atom.Status.Reason)
		return err // Terminal failures stay failed until a new spec generation is submitted.
	}
	c.mu.Lock()
	byGeneration := c.workloads[atom.Metadata.ID]
	if byGeneration == nil {
		byGeneration = make(map[int64]*workload)
		c.workloads[atom.Metadata.ID] = byGeneration
	}
	w := byGeneration[atom.Metadata.Generation]
	var previous []*workload
	for generation, existing := range byGeneration {
		if generation != atom.Metadata.Generation && len(existing.instances) > 0 {
			previous = append(previous, existing)
		}
	}
	sort.Slice(previous, func(i, j int) bool { return previous[i].generation < previous[j].generation })
	forceRecreate := false
	if atom.Spec.Deployment.Strategy == "rolling" && len(previous) > 1 {
		reader, ok := c.store.(revisionReader)
		if !ok {
			c.mu.Unlock()
			return errors.New("cannot verify rollback revision while multiple rollout generations are running")
		}
		revision, err := reader.GetRevision(ctx, atom.Metadata.ID, atom.Metadata.Generation)
		if err != nil {
			c.mu.Unlock()
			return fmt.Errorf("verify revision before reconciling multiple rollout generations: %w", err)
		}
		if revision.AtomID != atom.Metadata.ID || revision.Number != atom.Metadata.Generation {
			c.mu.Unlock()
			return errors.New("current revision identity does not match the active generation")
		}
		forceRecreate = revision.RollbackTarget > 0
		if !forceRecreate {
			c.mu.Unlock()
			return c.updateStatus(ctx, atom, domain.PhaseFailed, "RolloutStateInvalid", "multiple previous generations are still running; refusing to stop them automatically", atom.Status.ReadyReplicas, 0)
		}
	}
	rolling := atom.Spec.Deployment.Strategy == "rolling" && len(previous) == 1 && !forceRecreate
	if len(previous) > 0 && !rolling {
		c.mu.Unlock()
		for _, existing := range previous {
			if err := c.stopWorkload(ctx, atom, existing, "desired generation changed", domain.PhasePending); err != nil {
				return err
			}
		}
		c.mu.Lock()
		byGeneration = c.workloads[atom.Metadata.ID]
		for _, existing := range previous {
			delete(byGeneration, existing.generation)
		}
		w = byGeneration[atom.Metadata.Generation]
	}
	if w == nil {
		_, _, admissionBlocked := readinessBlock(atom.Status)
		if startup && len(previous) == 0 && isActivePhase(atom.Status.Phase) && !admissionBlocked && atom.Spec.Runtime != domain.RuntimeWASM {
			c.mu.Unlock()
			addUnknownRuntimeCondition(atom)
			return c.updateStatus(ctx, atom, domain.PhaseFailed, "RuntimeStateUnknown", "persisted status is active but this daemon has no verifiable process identity; automatic restart is blocked", atom.Status.ReadyReplicas, 0)
		}
		if startup && isActivePhase(atom.Status.Phase) && admissionBlocked {
			addUnknownRuntimeCondition(atom)
		}
		if isCurrentStopped(atom) {
			c.mu.Unlock()
			return nil
		}
		retries, exhausted := retryStateFromStatus(atom.Status)
		w = &workload{generation: atom.Metadata.Generation, spec: atom.Spec, resources: atom.Spec.Resources.SchedulingReservation(), instances: make(map[int]instance), retries: retries, exhausted: exhausted, nextAttempt: make(map[int]time.Time)}
		byGeneration[atom.Metadata.Generation] = w
	}
	if atom.Spec.Deployment.Strategy == "rolling" && atom.Status.Phase == domain.PhaseFailed && atom.Status.ObservedGeneration == atom.Metadata.Generation && terminalDeploymentFailure(atom.Status.Reason) {
		w.failureReason = atom.Status.Reason
		w.lastError = readyConditionMessage(atom.Status.Conditions)
	}
	c.mu.Unlock()

	if reason, message, blocked := readinessBlock(atom.Status); blocked {
		if c.hasAnyInstances(atom.Metadata.ID) {
			return c.stopAtomWorkloads(ctx, atom, message, domain.PhasePending)
		}
		if atom.Status.Phase == domain.PhasePending && atom.Status.Reason == reason {
			return nil
		}
		return c.updateStatus(ctx, atom, domain.PhasePending, reason, message, 0, 0)
	}
	if atom.Status.Phase == domain.PhaseFailed && atom.Status.Reason == "RuntimeStateUnknown" {
		return nil
	}
	if atom.Spec.Replicas < 1 || atom.Spec.Replicas > c.maxReplicas {
		return c.failAtom(ctx, atom, w, "ReplicaLimitExceeded", fmt.Sprintf("replicas must be between 1 and %d", c.maxReplicas))
	}
	if atom.Spec.Restart.Mode == "" {
		atom.Spec.Restart = domain.RestartPolicy{Mode: "on-failure", MaxRetries: 3, BackoffMillis: 1000}
	}
	if err := c.inspectInstances(ctx, atom, w); err != nil {
		return err
	}
	if atom.Spec.Health.Kind != "" {
		if err := c.probeInstances(ctx, atom, w); err != nil {
			return err
		}
	}
	if atom.Spec.Deployment.Strategy == "rolling" {
		if err := c.probePreviousReadiness(ctx, atom); err != nil {
			return err
		}
		inProgress, err := c.reconcileRolling(ctx, atom, w, planned, pending)
		if err != nil {
			return err
		}
		if inProgress {
			return nil
		}
		err = c.startMissing(ctx, atom, w, planned, pending)
		if w.failureReason != "" {
			rollout := atom.Status.Rollout
			if rollout == nil || rollout.TargetGeneration != atom.Metadata.Generation {
				rollout = &domain.RolloutStatus{PreviousGeneration: atom.Metadata.Generation - 1, TargetGeneration: atom.Metadata.Generation, DesiredReplicas: atom.Spec.Replicas, Phase: "Progressing", UpdatedAt: time.Now().UTC()}
			} else {
				copy := *rollout
				rollout = &copy
			}
			return c.failRolling(ctx, atom, w, nil, rollout, w.failureReason, w.lastError)
		}
		return err
	}
	return c.startMissing(ctx, atom, w, planned, pending)
}

func isCurrentStopped(atom *domain.Atom) bool {
	return atom.Status.Phase == domain.PhaseStopped && atom.Status.ObservedGeneration >= atom.Metadata.Generation
}

func (c *Controller) inspectInstances(ctx context.Context, atom *domain.Atom, w *workload) error {
	indices := make([]int, 0, len(w.instances))
	for index := range w.instances {
		indices = append(indices, index)
	}
	sort.Ints(indices)
	for _, index := range indices {
		current := w.instances[index]
		status, err := c.runtime.Inspect(ctx, current.handle)
		if err != nil {
			return c.failAtom(ctx, atom, w, "RuntimeStateUnknown", "native runtime could not confirm process state: "+err.Error())
		}
		if status.State == adapter.ProcessRunning {
			continue
		}
		if status.State != adapter.ProcessExited {
			return c.failAtom(ctx, atom, w, "RuntimeStateUnknown", "native runtime returned an unknown process state; refusing to restart it")
		}
		if err := c.runtime.Cleanup(ctx, current.handle); err != nil {
			return c.failAtom(ctx, atom, w, "CleanupFailed", "process exit was confirmed but runtime cleanup failed: "+err.Error())
		}
		delete(w.instances, index)
		reason, message := "WorkloadExited", fmt.Sprintf("replica %d exited with code %v", index, status.ExitCode)
		shouldRetry := atom.Spec.Restart.Mode == "always" || (atom.Spec.Restart.Mode == "on-failure" && (status.ExitCode == nil || *status.ExitCode != 0))
		if shouldRetry && c.allowRetry(atom, w, index) {
			w.retries[index]++
			if err := c.persistRetryState(ctx, atom, index, w.retries[index], false); err != nil {
				return err
			}
			w.nextAttempt[index] = time.Now().Add(retryDelay(atom.Spec.Restart, w.retries[index]))
			w.lastError = message
			phase := domain.PhasePending
			if len(w.instances) > 0 {
				phase = domain.PhaseRunning
			}
			if err := c.updateStatus(ctx, atom, phase, "RestartBackoff", message, readyReplicas(atom, w), atom.Metadata.Generation); err != nil {
				return err
			}
			continue
		}
		w.exhausted[index] = true
		if err := c.persistRetryState(ctx, atom, index, w.retries[index], true); err != nil {
			return err
		}
		if shouldRetry {
			reason = "RetriesExhausted"
			message = fmt.Sprintf("replica %d exited and exhausted %d retries", index, atom.Spec.Restart.MaxRetries)
		}
		w.failureReason = reason
		w.lastError = message
		ready := readyReplicas(atom, w)
		if err := c.updateStatus(ctx, atom, domain.PhaseFailed, reason, message, ready, atom.Metadata.Generation); err != nil {
			return err
		}
	}
	return nil
}

func (c *Controller) probeInstances(ctx context.Context, atom *domain.Atom, w *workload) error {
	indices := make([]int, 0, len(w.instances))
	for index := range w.instances {
		indices = append(indices, index)
	}
	sort.Ints(indices)
	type probeJob struct {
		index        int
		current      instance
		processAlive bool
		startedAt    time.Time
	}
	type probeResult struct {
		index   int
		err     error
		checked time.Time
	}
	jobs := make([]probeJob, 0, len(indices))
	for _, index := range indices {
		if err := ctx.Err(); err != nil {
			return err
		}
		current := w.instances[index]
		now := time.Now()
		if !current.lastHealthRun.IsZero() && now.Sub(current.lastHealthRun) < atom.Spec.Health.Interval {
			continue
		}
		status, err := c.runtime.Inspect(ctx, current.handle)
		if err != nil {
			return c.failAtom(ctx, atom, w, "RuntimeStateUnknown", "cannot inspect process before health check: "+err.Error())
		}
		jobs = append(jobs, probeJob{index: index, current: current, processAlive: status.State == adapter.ProcessRunning, startedAt: now})
	}
	if len(jobs) == 0 {
		return nil
	}
	results := make(chan probeResult, len(jobs))
	semaphore := make(chan struct{}, maxConcurrentHealthProbes)
	var wg sync.WaitGroup
	var environment []string
	if atom.Spec.Health.Kind == "exec" {
		spec, err := c.resolveWorkloadSpec(ctx, atom.Spec, w)
		if err != nil {
			return c.failAtom(ctx, atom, w, "SecretUnavailable", "a protected secret needed by the health check is unavailable")
		}
		environment = workloadEnvironment(spec.Environment)
	}
	for _, job := range jobs {
		job := job
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case semaphore <- struct{}{}:
				defer func() { <-semaphore }()
			case <-ctx.Done():
				results <- probeResult{index: job.index, err: ctx.Err(), checked: job.startedAt}
				return
			}
			err := health.Check(ctx, atom.Spec.Health, job.processAlive, environment, nil)
			results <- probeResult{index: job.index, err: err, checked: job.startedAt}
		}()
	}
	wg.Wait()
	close(results)
	outcomes := make(map[int]probeResult, len(jobs))
	for result := range results {
		outcomes[result.index] = result
	}
	for _, job := range jobs {
		if err := ctx.Err(); err != nil {
			return err
		}
		current := job.current
		result := outcomes[job.index]
		current.lastHealthRun = result.checked
		if result.err == nil {
			current.healthFailures = 0
			current.healthy = true
			w.instances[job.index] = current
			continue
		}
		current.healthy = false
		current.healthFailures++
		w.instances[job.index] = current
		w.lastError = result.err.Error()
		threshold := atom.Spec.Health.FailureThreshold
		if threshold < 1 {
			threshold = 3
		}
		if current.healthFailures < threshold {
			continue
		}
		if err := c.restartUnhealthy(ctx, atom, w, job.index, result.err); err != nil {
			return err
		}
	}
	return nil
}

func (c *Controller) restartUnhealthy(ctx context.Context, atom *domain.Atom, w *workload, index int, probeErr error) error {
	current, exists := w.instances[index]
	if !exists {
		return nil
	}
	if err := c.runtime.Stop(ctx, current.handle, c.stopGrace); err != nil {
		return c.failAtom(ctx, atom, w, "HealthCheckStopFailed", fmt.Sprintf("replica %d failed health checks and could not be stopped: %v", index, err))
	}
	status, err := c.runtime.Inspect(ctx, current.handle)
	if err != nil || status.State != adapter.ProcessExited {
		if err == nil {
			err = errors.New("runtime did not confirm process exit")
		}
		return c.failAtom(ctx, atom, w, "HealthCheckStopUnconfirmed", fmt.Sprintf("replica %d failed health checks but its exit is unconfirmed: %v", index, err))
	}
	if err := c.runtime.Cleanup(ctx, current.handle); err != nil {
		return c.failAtom(ctx, atom, w, "HealthCheckCleanupFailed", fmt.Sprintf("replica %d exited after health failure but cleanup failed: %v", index, err))
	}
	delete(w.instances, index)
	message := fmt.Sprintf("replica %d failed %d consecutive health checks: %v", index, current.healthFailures, probeErr)
	shouldRetry := atom.Spec.Restart.Mode == "always" || atom.Spec.Restart.Mode == "on-failure"
	if shouldRetry && c.allowRetry(atom, w, index) {
		w.retries[index]++
		if err := c.persistRetryState(ctx, atom, index, w.retries[index], false); err != nil {
			return err
		}
		w.nextAttempt[index] = time.Now().Add(retryDelay(atom.Spec.Restart, w.retries[index]))
		w.lastError = message
		return c.updateStatus(ctx, atom, domain.PhaseRunning, "HealthCheckFailed", message, readyReplicas(atom, w), atom.Metadata.Generation)
	}
	w.exhausted[index] = true
	if err := c.persistRetryState(ctx, atom, index, w.retries[index], true); err != nil {
		return err
	}
	w.failureReason = "HealthCheckFailed"
	w.lastError = message
	return c.updateStatus(ctx, atom, domain.PhaseFailed, "HealthCheckFailed", message, readyReplicas(atom, w), atom.Metadata.Generation)
}

func readyReplicas(atom *domain.Atom, w *workload) int {
	return readyReplicasForSpec(atom.Spec, w)
}

func readyReplicasForSpec(spec domain.AtomSpec, w *workload) int {
	if spec.Health.Kind == "" {
		return len(w.instances)
	}
	ready := 0
	for _, current := range w.instances {
		if current.healthy {
			ready++
		}
	}
	return ready
}

func workloadEnvironment(values map[string]string) []string {
	if len(values) == 0 {
		return []string{}
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	environment := make([]string, 0, len(keys))
	for _, key := range keys {
		environment = append(environment, key+"="+values[key])
	}
	return environment
}

func (c *Controller) resolveWorkloadSpec(ctx context.Context, original domain.AtomSpec, w *workload) (domain.AtomSpec, error) {
	spec := original
	environment := make(map[string]string, len(original.Environment)+len(original.SecretRefs))
	for key, value := range original.Environment {
		environment[key] = value
	}
	if len(original.SecretRefs) > 0 {
		secretKeys := make([]string, 0, len(original.SecretRefs))
		for key := range original.SecretRefs {
			secretKeys = append(secretKeys, key)
		}
		sort.Strings(secretKeys)
		spec.SecretEnvKeys = secretKeys
		if w.resolvedEnvironment != nil {
			for key, value := range w.resolvedEnvironment {
				environment[key] = value
			}
		} else {
			if c.secretResolver == nil {
				return domain.AtomSpec{}, errors.New("secret resolver is unavailable")
			}
			resolvedSecretValues := make([]string, 0, len(secretKeys))
			for key, reference := range original.SecretRefs {
				value, err := c.secretResolver.Resolve(ctx, reference)
				if err != nil {
					return domain.AtomSpec{}, errors.New("a protected secret reference could not be resolved")
				}
				environment[key] = value
				resolvedSecretValues = append(resolvedSecretValues, value)
			}
			w.secretValues = resolvedSecretValues
			w.resolvedEnvironment = environment
		}
	} else {
		spec.SecretEnvKeys = nil
	}
	spec.Environment = environment
	spec.SecretRefs = nil
	return spec, nil
}

// reconcileRolling starts one replacement at a time, waits for it to become
// ready, then confirms the matching old replica has stopped. At most one
// additional process is created during the rollout.
func (c *Controller) reconcileRolling(ctx context.Context, atom *domain.Atom, target *workload, planned map[int]bool, pending map[int]scheduler.PendingReason) (bool, error) {
	c.mu.RLock()
	byGeneration := c.workloads[atom.Metadata.ID]
	var previous []*workload
	for generation, existing := range byGeneration {
		if generation != atom.Metadata.Generation && len(existing.instances) > 0 {
			previous = append(previous, existing)
		}
	}
	c.mu.RUnlock()
	rollout := atom.Status.Rollout
	previousGeneration := atom.Metadata.Generation - 1
	if len(previous) == 1 {
		previousGeneration = previous[0].generation
	}
	if rollout == nil || rollout.TargetGeneration != atom.Metadata.Generation {
		rollout = &domain.RolloutStatus{
			PreviousGeneration: previousGeneration,
			TargetGeneration:   atom.Metadata.Generation,
			DesiredReplicas:    atom.Spec.Replicas,
			Phase:              "Progressing",
			UpdatedAt:          time.Now().UTC(),
		}
	}
	rolloutCopy := *rollout
	rollout = &rolloutCopy
	if target.failureReason != "" {
		return true, c.failRolling(ctx, atom, target, previous, rollout, target.failureReason, target.lastError)
	}
	if len(previous) > 1 {
		return true, c.failAtom(ctx, atom, target, "RolloutStateInvalid", "multiple previous generations are still running; refusing to continue the rolling update")
	}
	if rollout.Phase == "Failed" {
		return true, nil
	}
	rollout.DesiredReplicas = atom.Spec.Replicas
	rollout.UpdatedReplicas = len(target.instances)
	rollout.ReadyReplicas = readyReplicas(atom, target)
	rollout.OldReplicas = previousReplicas(previous)
	rollout.Phase = "Progressing"
	rollout.UpdatedAt = time.Now().UTC()
	if len(previous) == 0 {
		allTargetReady := len(target.instances) == atom.Spec.Replicas && readyReplicas(atom, target) == atom.Spec.Replicas
		if atom.Status.Rollout != nil && atom.Status.Rollout.TargetGeneration == atom.Metadata.Generation && atom.Status.Rollout.Phase != "Complete" && allTargetReady {
			rollout.Phase = "Complete"
			rollout.Reason = ""
			rollout.UpdatedReplicas = len(target.instances)
			rollout.ReadyReplicas = readyReplicas(atom, target)
			rollout.OldReplicas = 0
			if err := c.updateStatusWithRollout(ctx, atom, domain.PhaseReady, "", "rolling update completed; all old replicas are stopped", rollout.ReadyReplicas, atom.Metadata.Generation, rollout); err != nil {
				return true, err
			}
			return false, nil
		}
		return false, nil
	}
	old := previous[0]

	// Prefer replacing a replica with its same-index counterpart. This keeps
	// scale changes deterministic and avoids terminating any old replica before
	// all requested new replicas are ready.
	nextReplica := -1
	for index := 0; index < atom.Spec.Replicas; index++ {
		if _, exists := target.instances[index]; !exists && planned[index] {
			nextReplica = index
			break
		}
	}
	if nextReplica >= 0 {
		one := map[int]bool{nextReplica: true}
		if err := c.startMissing(ctx, atom, target, one, pending); err != nil {
			if target.failureReason == "" {
				return true, err
			}
			return true, errors.Join(err, c.failRolling(ctx, atom, target, previous, rollout, target.failureReason, target.lastError))
		}
		if target.failureReason != "" {
			return true, c.failRolling(ctx, atom, target, previous, rollout, target.failureReason, target.lastError)
		}
	}
	if target.failureReason != "" {
		return true, c.failRolling(ctx, atom, target, previous, rollout, target.failureReason, target.lastError)
	}

	allTargetReady := len(target.instances) == atom.Spec.Replicas && readyReplicas(atom, target) == atom.Spec.Replicas
	oldIndices := make([]int, 0, len(old.instances))
	for index := range old.instances {
		oldIndices = append(oldIndices, index)
	}
	sort.Ints(oldIndices)
	for _, index := range oldIndices {
		newReplica, replaced := target.instances[index]
		if index < atom.Spec.Replicas && (!replaced || !replicaReady(atom, newReplica)) && !allTargetReady {
			continue
		}
		if err := c.stopReplica(ctx, atom, old, index); err != nil {
			return true, err
		}
	}
	if nextReplica < 0 && atom.Spec.Deployment.MaxUnavailable > 0 && hasCapacityPending(pending) {
		minimumAvailable := atom.Spec.Replicas - atom.Spec.Deployment.MaxUnavailable
		available := readyReplicas(atom, target) + readyReplicasForSpec(old.spec, old)
		if available > minimumAvailable && len(old.instances) > 0 {
			index := -1
			for _, candidate := range oldIndices {
				if _, exists := old.instances[candidate]; exists {
					index = candidate
					if !replicaReadyForSpec(old.spec, old.instances[candidate]) {
						break
					}
				}
			}
			if index >= 0 {
				if err := c.stopReplica(ctx, atom, old, index); err != nil {
					return true, err
				}
				rollout.UpdatedReplicas = len(target.instances)
				rollout.ReadyReplicas = readyReplicas(atom, target)
				rollout.OldReplicas = previousReplicas(previous)
				rollout.UpdatedAt = time.Now().UTC()
				if err := c.updateStatusWithRollout(ctx, atom, domain.PhaseRunning, "RolloutCapacityReclaimed", "stopped one old replica within max_unavailable to free capacity for its replacement", rollout.ReadyReplicas, 0, rollout); err != nil {
					return true, err
				}
				return true, nil
			}
		}
	}

	rollout.UpdatedReplicas = len(target.instances)
	rollout.ReadyReplicas = readyReplicas(atom, target)
	rollout.OldReplicas = previousReplicas(previous)
	rollout.UpdatedAt = time.Now().UTC()
	if len(old.instances) == 0 && allTargetReady {
		clearWorkloadSecrets(old)
		rollout.Phase = "Complete"
		if err := c.updateStatusWithRollout(ctx, atom, domain.PhaseReady, "", "rolling update completed; all old replicas are stopped", rollout.ReadyReplicas, atom.Metadata.Generation, rollout); err != nil {
			return true, err
		}
		c.mu.Lock()
		delete(c.workloads[atom.Metadata.ID], old.generation)
		c.mu.Unlock()
		return false, nil
	}
	phase := domain.PhaseRunning
	if len(target.instances) == 0 {
		phase = domain.PhasePending
	}
	reason, message := "RolloutInProgress", "waiting for replacement replicas to become ready before stopping old replicas"
	if nextReplica < 0 && len(target.instances) < atom.Spec.Replicas {
		reason, message = "RolloutSchedulingPending", "replacement capacity is not currently available"
	}
	if err := c.updateStatusWithRollout(ctx, atom, phase, reason, message, rollout.ReadyReplicas, 0, rollout); err != nil {
		return true, err
	}
	return true, nil
}

func previousReplicas(previous []*workload) int {
	total := 0
	for _, w := range previous {
		total += len(w.instances)
	}
	return total
}

func readyConditionMessage(conditions []domain.Condition) string {
	for _, condition := range conditions {
		if condition.Type == "Ready" {
			return condition.Message
		}
	}
	return ""
}

func (c *Controller) failRolloutOnUnknown(ctx context.Context, atom *domain.Atom, w *workload, reason, message string) error {
	if err := c.failAtom(ctx, atom, w, reason, message); err != nil {
		return err
	}
	return errors.New("rolling update stopped because previous runtime state is unconfirmed")
}

func (c *Controller) failRolling(ctx context.Context, atom *domain.Atom, target *workload, previous []*workload, rollout *domain.RolloutStatus, reason, message string) error {
	if reason == "" {
		reason = "StartFailed"
	}
	if message == "" {
		message = "replacement failed"
	}
	rollout.Phase = "Failed"
	rollout.Reason = reason
	rollout.DesiredReplicas = atom.Spec.Replicas
	rollout.UpdatedReplicas = len(target.instances)
	rollout.ReadyReplicas = readyReplicas(atom, target)
	rollout.OldReplicas = previousReplicas(previous)
	rollout.UpdatedAt = time.Now().UTC()
	available := rollout.ReadyReplicas
	for _, old := range previous {
		available += readyReplicasForSpec(old.spec, old)
	}
	if available > atom.Spec.Replicas {
		available = atom.Spec.Replicas
	}
	if len(previous) > 0 {
		message += "; previous replicas remain available where they are still running"
	} else {
		message += "; no previous replicas remain running"
	}
	if err := c.updateStatusWithRollout(ctx, atom, domain.PhaseFailed, reason, message, available, atom.Metadata.Generation, rollout); err != nil {
		return err
	}
	_, err := c.rollbackFailedDeployment(ctx, atom, reason)
	return err
}

func (c *Controller) probePreviousReadiness(ctx context.Context, atom *domain.Atom) error {
	c.mu.RLock()
	byGeneration := c.workloads[atom.Metadata.ID]
	var previous []*workload
	for generation, existing := range byGeneration {
		if generation != atom.Metadata.Generation && len(existing.instances) > 0 && existing.spec.Health.Kind != "" {
			previous = append(previous, existing)
		}
	}
	c.mu.RUnlock()
	type probeJob struct {
		w       *workload
		index   int
		current instance
	}
	type probeResult struct {
		job probeJob
		err error
	}
	var jobs []probeJob
	environments := make(map[*workload][]string, len(previous))
	for _, w := range previous {
		indices := make([]int, 0, len(w.instances))
		for index := range w.instances {
			indices = append(indices, index)
		}
		sort.Ints(indices)
		for _, index := range indices {
			current := w.instances[index]
			now := time.Now()
			if !current.lastHealthRun.IsZero() && now.Sub(current.lastHealthRun) < w.spec.Health.Interval {
				continue
			}
			status, err := c.runtime.Inspect(ctx, current.handle)
			if err != nil {
				return c.failRolloutOnUnknown(ctx, atom, w, "RuntimeStateUnknown", fmt.Sprintf("cannot inspect previous generation %d replica %d before rollout: %v", w.generation, index, err))
			}
			if status.State != adapter.ProcessRunning {
				if status.State != adapter.ProcessExited {
					return c.failRolloutOnUnknown(ctx, atom, w, "RuntimeStateUnknown", fmt.Sprintf("previous generation %d replica %d has unknown runtime state", w.generation, index))
				}
				current.healthy = false
				w.instances[index] = current
				continue
			}
			if w.spec.Health.Kind == "exec" {
				if _, exists := environments[w]; !exists {
					launchSpec, resolveErr := c.resolveWorkloadSpec(ctx, w.spec, w)
					if resolveErr != nil {
						environments[w] = nil
					} else {
						environments[w] = workloadEnvironment(launchSpec.Environment)
					}
				}
				if environments[w] == nil {
					current.healthy = false
					current.lastHealthRun = now
					w.instances[index] = current
					continue
				}
			}
			jobs = append(jobs, probeJob{w: w, index: index, current: current})
		}
	}
	if len(jobs) == 0 {
		return nil
	}
	results := make(chan probeResult, len(jobs))
	semaphore := make(chan struct{}, maxConcurrentHealthProbes)
	var wg sync.WaitGroup
	for _, job := range jobs {
		job := job
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case semaphore <- struct{}{}:
				defer func() { <-semaphore }()
			case <-ctx.Done():
				results <- probeResult{job: job, err: ctx.Err()}
				return
			}
			results <- probeResult{job: job, err: health.Check(ctx, job.w.spec.Health, true, environments[job.w], nil)}
		}()
	}
	wg.Wait()
	close(results)
	for result := range results {
		current := result.job.current
		current.lastHealthRun = time.Now()
		if result.err == nil {
			current.healthy = true
			current.healthFailures = 0
		} else {
			current.healthy = false
			current.healthFailures++
		}
		result.job.w.instances[result.job.index] = current
	}
	return ctx.Err()
}

func replicaReady(atom *domain.Atom, replica instance) bool {
	return replicaReadyForSpec(atom.Spec, replica)
}

func replicaReadyForSpec(spec domain.AtomSpec, replica instance) bool {
	return spec.Health.Kind == "" || replica.healthy
}

func hasCapacityPending(pending map[int]scheduler.PendingReason) bool {
	for _, reason := range pending {
		if reason.Code == "insufficient_resources" {
			return true
		}
	}
	return false
}

func (c *Controller) stopReplica(ctx context.Context, atom *domain.Atom, w *workload, replica int) error {
	current, exists := w.instances[replica]
	if !exists {
		return nil
	}
	status, err := c.runtime.Inspect(ctx, current.handle)
	if err != nil {
		return c.failAtom(ctx, atom, w, "RolloutStopUnconfirmed", fmt.Sprintf("old replica %d state cannot be confirmed: %v", replica, err))
	}
	if status.State == adapter.ProcessRunning {
		if err := c.runtime.Stop(ctx, current.handle, c.stopGrace); err != nil {
			return c.failAtom(ctx, atom, w, "RolloutStopFailed", fmt.Sprintf("old replica %d could not be stopped: %v", replica, err))
		}
		status, err = c.runtime.Inspect(ctx, current.handle)
		if err != nil || status.State != adapter.ProcessExited {
			if err == nil {
				err = errors.New("runtime did not confirm process exit")
			}
			return c.failAtom(ctx, atom, w, "RolloutStopUnconfirmed", fmt.Sprintf("old replica %d exit is unconfirmed: %v", replica, err))
		}
	} else if status.State != adapter.ProcessExited {
		return c.failAtom(ctx, atom, w, "RolloutStopUnconfirmed", fmt.Sprintf("old replica %d has unknown state %q", replica, status.State))
	}
	if err := c.runtime.Cleanup(ctx, current.handle); err != nil {
		return c.failAtom(ctx, atom, w, "RolloutCleanupFailed", fmt.Sprintf("old replica %d stopped but cleanup failed: %v", replica, err))
	}
	delete(w.instances, replica)
	return nil
}

func (c *Controller) startMissing(ctx context.Context, atom *domain.Atom, w *workload, planned map[int]bool, pending map[int]scheduler.PendingReason) error {
	for index := 0; index < atom.Spec.Replicas; index++ {
		if _, exists := w.instances[index]; exists {
			continue
		}
		if !planned[index] {
			continue
		}
		if w.exhausted[index] {
			continue
		}
		if next := w.nextAttempt[index]; !next.IsZero() && time.Now().Before(next) {
			continue
		}
		if c.totalInstances() >= c.maxProcesses {
			return c.failAtom(ctx, atom, w, "ProcessLimitExceeded", fmt.Sprintf("controller process limit %d is reached", c.maxProcesses))
		}
		if err := c.updateStatus(ctx, atom, domain.PhasePreparing, "", "preparing workload", readyReplicas(atom, w), 0); err != nil {
			return err
		}
		launchSpec, err := c.resolveWorkloadSpec(ctx, atom.Spec, w)
		if err != nil {
			return c.updateStatus(ctx, atom, domain.PhasePending, "SecretUnavailable", "a protected secret reference could not be resolved", readyReplicas(atom, w), 0)
		}
		prepared, err := c.runtime.Prepare(ctx, launchSpec)
		if err != nil {
			w.exhausted[index] = true
			if len(atom.Spec.SecretRefs) > 0 {
				return c.failAtom(ctx, atom, w, "PrepareFailed", "runtime preparation failed for a workload with protected secret references")
			}
			return c.failAtom(ctx, atom, w, "PrepareFailed", err.Error())
		}
		handle, err := c.runtime.StartOwned(ctx, prepared, adapter.WorkloadIdentity{AtomID: atom.Metadata.ID, Generation: atom.Metadata.Generation, Replica: index})
		if err != nil {
			if len(atom.Spec.SecretRefs) > 0 {
				err = errors.New("runtime start failed for a workload with protected secret references")
			}
			return c.recordStartFailure(ctx, atom, w, index, "StartFailed", err)
		}
		status, err := c.runtime.Inspect(ctx, handle)
		if err != nil {
			_ = c.runtime.Stop(ctx, handle, c.stopGrace)
			return c.failAtom(ctx, atom, w, "RuntimeStateUnknown", "process started but its state cannot be confirmed: "+err.Error())
		}
		if status.State != adapter.ProcessRunning {
			_ = c.runtime.Cleanup(ctx, handle)
			return c.recordStartFailure(ctx, atom, w, index, "StartFailed", errors.New("process exited before it became ready"))
		}
		w.instances[index] = instance{handle: handle, startedAt: status.StartedAt}
		delete(w.nextAttempt, index)
		if err := c.updateStatus(ctx, atom, domain.PhaseRunning, "", "workload instance is running", readyReplicas(atom, w), atom.Metadata.Generation); err != nil {
			_ = c.runtime.Stop(context.Background(), handle, c.stopGrace)
			_ = c.runtime.Cleanup(context.Background(), handle)
			delete(w.instances, index)
			return err
		}
	}
	ready := readyReplicas(atom, w)
	if len(w.instances) == atom.Spec.Replicas && ready == atom.Spec.Replicas {
		message := "all requested workload instances are running; no health probe is configured"
		if atom.Spec.Health.Kind != "" {
			message = "all requested workload instances passed their health checks"
			w.lastError = ""
			w.failureReason = ""
		}
		return c.updateStatus(ctx, atom, domain.PhaseReady, "", message, ready, atom.Metadata.Generation)
	}
	if atom.Spec.Health.Kind != "" && len(w.instances) == atom.Spec.Replicas {
		reason, message := "HealthCheckPending", "waiting for all replicas to pass their health checks"
		if w.lastError != "" {
			reason, message = "HealthCheckFailed", w.lastError
		}
		return c.updateStatus(ctx, atom, domain.PhaseRunning, reason, message, ready, atom.Metadata.Generation)
	}
	if w.failureReason != "" {
		return c.updateStatus(ctx, atom, domain.PhaseFailed, w.failureReason, w.lastError, ready, atom.Metadata.Generation)
	}
	if len(w.instances) > 0 {
		for index := 0; index < atom.Spec.Replicas; index++ {
			if _, running := w.instances[index]; !running && pending[index].Message != "" {
				return c.updateStatus(ctx, atom, domain.PhaseRunning, "SchedulingPending", pending[index].Message, ready, 0)
			}
		}
		return c.updateStatus(ctx, atom, domain.PhaseRunning, "RestartBackoff", w.lastError, ready, atom.Metadata.Generation)
	}
	for index := 0; index < atom.Spec.Replicas; index++ {
		if pending[index].Message != "" {
			return c.updateStatus(ctx, atom, domain.PhasePending, "SchedulingPending", pending[index].Message, 0, 0)
		}
	}
	return nil
}

func (c *Controller) recordStartFailure(ctx context.Context, atom *domain.Atom, w *workload, index int, reason string, startErr error) error {
	if atom.Spec.Restart.Mode == "" {
		atom.Spec.Restart = domain.RestartPolicy{Mode: "on-failure", MaxRetries: 3, BackoffMillis: 1000}
	}
	shouldRetry := atom.Spec.Restart.Mode == "always" || atom.Spec.Restart.Mode == "on-failure"
	if shouldRetry && c.allowRetry(atom, w, index) {
		w.retries[index]++
		if err := c.persistRetryState(ctx, atom, index, w.retries[index], false); err != nil {
			return err
		}
		w.nextAttempt[index] = time.Now().Add(retryDelay(atom.Spec.Restart, w.retries[index]))
		w.lastError = startErr.Error()
		return c.updateStatus(ctx, atom, domain.PhaseFailed, "RestartBackoff", startErr.Error(), readyReplicas(atom, w), atom.Metadata.Generation)
	}
	w.exhausted[index] = true
	if err := c.persistRetryState(ctx, atom, index, w.retries[index], true); err != nil {
		return err
	}
	w.failureReason = reason
	return c.failAtom(ctx, atom, w, reason, startErr.Error())
}

func (c *Controller) allowRetry(atom *domain.Atom, w *workload, index int) bool {
	if atom.Spec.Restart.Mode == "never" {
		return false
	}
	max := atom.Spec.Restart.MaxRetries
	if max == 0 && atom.Spec.Restart.Mode == "" {
		max = 3
	}
	return w.retries[index] < max
}

func retryDelay(policy domain.RestartPolicy, attempt int) time.Duration {
	base := time.Duration(policy.BackoffMillis) * time.Millisecond
	if base <= 0 {
		base = time.Second
	}
	if attempt > 1 {
		for i := 1; i < attempt && base < 30*time.Second; i++ {
			base *= 2
		}
	}
	if base > 30*time.Second {
		base = 30 * time.Second
	}
	return base
}

func (c *Controller) failAtom(ctx context.Context, atom *domain.Atom, w *workload, reason, message string) error {
	w.lastError = message
	w.failureReason = reason
	for _, condition := range atom.Status.Conditions {
		if atom.Status.Phase == domain.PhaseFailed && atom.Status.Reason == reason && atom.Status.ReadyReplicas == len(w.instances) && condition.Type == "Ready" && condition.Status == "False" && condition.Reason == reason && condition.Message == message {
			return nil
		}
	}
	observed := atom.Metadata.Generation
	if reason == "RuntimeStateUnknown" || strings.Contains(reason, "Unconfirmed") {
		observed = 0
	}
	if err := c.updateStatus(ctx, atom, domain.PhaseFailed, reason, message, readyReplicas(atom, w), observed); err != nil {
		return err
	}
	if atom.Spec.Deployment.Strategy == "rolling" {
		return nil // reconcileRolling persists rollout failure state before attempting rollback.
	}
	_, err := c.rollbackFailedDeployment(ctx, atom, reason)
	return err
}

func (c *Controller) updateStatus(ctx context.Context, atom *domain.Atom, phase domain.Phase, reason, message string, ready int, observed int64) error {
	return c.updateStatusWithRollout(ctx, atom, phase, reason, message, ready, observed, atom.Status.Rollout)
}

func sameRollout(a, b *domain.RolloutStatus) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func sameRolloutState(a, b *domain.RolloutStatus) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.PreviousGeneration == b.PreviousGeneration && a.TargetGeneration == b.TargetGeneration &&
		a.DesiredReplicas == b.DesiredReplicas && a.UpdatedReplicas == b.UpdatedReplicas &&
		a.ReadyReplicas == b.ReadyReplicas && a.OldReplicas == b.OldReplicas &&
		a.Phase == b.Phase && a.Reason == b.Reason
}

func (c *Controller) updateStatusWithRollout(ctx context.Context, atom *domain.Atom, phase domain.Phase, reason, message string, ready int, observed int64, rollout *domain.RolloutStatus) error {
	status := atom.Status
	previousRollout := status.Rollout
	if rollout != nil {
		copy := *rollout
		rollout = &copy
		if previousRollout != nil && sameRolloutState(rollout, previousRollout) {
			rollout.UpdatedAt = previousRollout.UpdatedAt
		} else if rollout.UpdatedAt.IsZero() {
			rollout.UpdatedAt = time.Now().UTC()
		}
	}
	status.Rollout = rollout
	if status.DesiredReplicas == 0 {
		status.DesiredReplicas = atom.Spec.Replicas
	}
	readyStatus, readyReason := "False", reason
	if phase == domain.PhaseReady {
		readyStatus, readyReason = "True", "ProcessesRunning"
		if atom.Spec.Health.Kind != "" {
			readyReason = "HealthChecksPassed"
		}
	}
	healthConditionMatches := atom.Spec.Health.Kind == ""
	for _, condition := range status.Conditions {
		if condition.Type == "Ready" && status.Phase == phase && status.ReadyReplicas == ready && status.ObservedGeneration == observed && status.Reason == reason && sameRollout(rollout, previousRollout) && condition.Status == readyStatus && condition.Reason == readyReason && condition.Message == message {
			if atom.Spec.Health.Kind == "" {
				return nil
			}
		}
		if condition.Type == "HealthCheckReady" {
			conditionStatus, conditionReason := healthConditionFor(atom, phase, reason)
			healthConditionMatches = condition.Status == conditionStatus && condition.Reason == conditionReason && condition.Message == healthConditionMessage(atom, phase, reason, message)
		}
	}
	if status.Phase == phase && status.ReadyReplicas == ready && status.ObservedGeneration == observed && status.Reason == reason && sameRollout(rollout, previousRollout) && healthConditionMatches {
		for _, condition := range status.Conditions {
			if condition.Type == "Ready" && condition.Status == readyStatus && condition.Reason == readyReason && condition.Message == message {
				return nil
			}
		}
	}
	if status.Phase != phase {
		status.LastTransitionTime = time.Now().UTC()
	}
	status.Phase = phase
	status.ReadyReplicas = ready
	status.ObservedGeneration = observed
	status.Reason = reason
	conditions := make([]domain.Condition, 0, len(status.Conditions)+1)
	for _, condition := range status.Conditions {
		if condition.Type != "Ready" && condition.Type != "ResourceLimitsEnforced" && condition.Type != "HealthCheckReady" {
			conditions = append(conditions, condition)
		}
	}
	resourceLimits := domain.Condition{Type: "ResourceLimitsEnforced", Status: "False", Reason: "PlacementOnly", Message: "CPU, memory, and PID requests guide placement; no hard limits were requested", LastTransitionTime: time.Now().UTC()}
	if atom.Spec.Resources.Limits != nil {
		resourceLimits.Reason = "LimitsPending"
		resourceLimits.Message = "hard resource limits are requested and will be enforced as each replica starts"
		if phase == domain.PhaseFailed || phase == domain.PhaseStopped {
			resourceLimits.Reason = "LimitsNotActive"
			resourceLimits.Message = "hard resource limits are requested but are not active because the workload is not running"
		} else if phase == domain.PhaseReady && ready == atom.Spec.Replicas {
			resourceLimits.Status = "True"
			resourceLimits.Reason = "LimitsActive"
			resourceLimits.Message = "hard resource limits are active for all desired replicas"
		}
	}
	conditions = append(conditions, resourceLimits)
	if atom.Spec.Health.Kind != "" {
		healthStatus, healthReason := healthConditionFor(atom, phase, reason)
		conditions = append(conditions, domain.Condition{Type: "HealthCheckReady", Status: healthStatus, Reason: healthReason, Message: healthConditionMessage(atom, phase, reason, message), LastTransitionTime: time.Now().UTC()})
	}
	conditions = append(conditions, domain.Condition{Type: "Ready", Status: "False", Reason: reason, Message: message, LastTransitionTime: time.Now().UTC()})
	status.Conditions = conditions
	if phase == domain.PhaseReady {
		readyCondition := &status.Conditions[len(status.Conditions)-1]
		readyCondition.Status = "True"
		readyCondition.Reason = readyReason
	}
	updated, err := c.store.UpdateStatus(ctx, atom.Metadata.ID, atom.Metadata.ResourceVersion, status)
	if errors.Is(err, state.ErrConflict) {
		return fmt.Errorf("atom status changed concurrently; retry on next reconcile: %w", err)
	}
	if err != nil {
		return fmt.Errorf("update observed atom status: %w", err)
	}
	*atom = updated
	return nil
}

func healthConditionFor(atom *domain.Atom, phase domain.Phase, reason string) (string, string) {
	if atom.Spec.Health.Kind == "" {
		return "False", "NotConfigured"
	}
	if phase == domain.PhaseReady {
		return "True", "HealthChecksPassed"
	}
	if strings.HasPrefix(reason, "HealthCheck") {
		return "False", reason
	}
	return "False", "ProbePending"
}

func healthConditionMessage(atom *domain.Atom, phase domain.Phase, reason, message string) string {
	if atom.Spec.Health.Kind == "" {
		return "no health check is configured"
	}
	if phase == domain.PhaseReady {
		return "all desired replicas passed their configured health checks"
	}
	if strings.HasPrefix(reason, "HealthCheck") && message != "" {
		return message
	}
	return "waiting for all desired replicas to pass their configured health checks"
}

func (c *Controller) stopWorkload(ctx context.Context, atom *domain.Atom, w *workload, message string, finalPhase domain.Phase) error {
	if len(w.instances) == 0 {
		clearWorkloadSecrets(w)
		if finalPhase == domain.PhasePending {
			return c.updateStatus(ctx, atom, finalPhase, "GenerationChanged", message, 0, 0)
		}
		if finalPhase == domain.PhaseStopped {
			return c.updateStatus(ctx, atom, finalPhase, "Stopped", message, 0, atom.Metadata.Generation)
		}
		return nil
	}
	if err := c.updateStatus(ctx, atom, domain.PhaseDraining, "Stopping", message, readyReplicas(atom, w), 0); err != nil {
		return err
	}
	indices := make([]int, 0, len(w.instances))
	for index := range w.instances {
		indices = append(indices, index)
	}
	sort.Ints(indices)
	var failures []error
	for _, index := range indices {
		current := w.instances[index]
		if err := c.runtime.Stop(ctx, current.handle, c.stopGrace); err != nil {
			failures = append(failures, fmt.Errorf("stop replica %d: %w", index, err))
			continue
		}
		status, err := c.runtime.Inspect(ctx, current.handle)
		if err != nil || status.State != adapter.ProcessExited {
			if err == nil {
				err = errors.New("runtime did not confirm process exit")
			}
			failures = append(failures, fmt.Errorf("confirm replica %d exit: %w", index, err))
			continue
		}
		if err := c.runtime.Cleanup(ctx, current.handle); err != nil {
			failures = append(failures, fmt.Errorf("clean replica %d: %w", index, err))
			continue
		}
		delete(w.instances, index)
	}
	if err := errors.Join(failures...); err != nil {
		return c.updateStatus(ctx, atom, domain.PhaseFailed, "StopUnconfirmed", err.Error(), readyReplicas(atom, w), 0)
	}
	clearWorkloadSecrets(w)
	observed := int64(0)
	if finalPhase == domain.PhaseStopped {
		observed = atom.Metadata.Generation
	}
	return c.updateStatus(ctx, atom, finalPhase, map[domain.Phase]string{domain.PhasePending: "GenerationChanged", domain.PhaseStopped: "Stopped"}[finalPhase], message, 0, observed)
}

func clearWorkloadSecrets(w *workload) {
	for key := range w.resolvedEnvironment {
		w.resolvedEnvironment[key] = ""
	}
	for i := range w.secretValues {
		w.secretValues[i] = ""
	}
	w.resolvedEnvironment = nil
	w.secretValues = nil
}

func isActivePhase(phase domain.Phase) bool {
	switch phase {
	case domain.PhaseAssigned, domain.PhasePreparing, domain.PhaseRunning, domain.PhaseReady, domain.PhaseDraining:
		return true
	default:
		return false
	}
}

func readinessBlock(status domain.AtomStatus) (string, string, bool) {
	if status.Reason == "ReadinessBlocked" {
		return "ReadinessBlocked", "admission reports that readiness requirements are not enforced", true
	}
	if status.Reason == "NetworkPolicyEnforcementPending" {
		return "NetworkPolicyEnforcementPending", "network policy is not enforced; workload readiness is blocked", true
	}
	for _, condition := range status.Conditions {
		if condition.Type == "ReadinessBlocked" {
			return "ReadinessBlocked", condition.Message, true
		}
		if condition.Type == "NetworkPolicyEnforced" && (condition.Status == "False" || condition.Status == "Unknown") {
			message := condition.Message
			if message == "" {
				message = "network policy is not enforced; workload readiness is blocked"
			}
			return "NetworkPolicyEnforcementPending", message, true
		}
	}
	return "", "", false
}

func (c *Controller) hasAnyInstances(atomID string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, w := range c.workloads[atomID] {
		if len(w.instances) > 0 {
			return true
		}
	}
	return false
}

func (c *Controller) stopAtomWorkloads(ctx context.Context, atom *domain.Atom, message string, finalPhase domain.Phase) error {
	c.mu.RLock()
	byGeneration := c.workloads[atom.Metadata.ID]
	workloads := make([]*workload, 0, len(byGeneration))
	for _, w := range byGeneration {
		workloads = append(workloads, w)
	}
	c.mu.RUnlock()
	sort.Slice(workloads, func(i, j int) bool { return workloads[i].generation > workloads[j].generation })
	var failures []error
	for _, w := range workloads {
		if err := c.stopWorkload(ctx, atom, w, message, finalPhase); err != nil {
			failures = append(failures, err)
			continue
		}
		c.mu.Lock()
		delete(c.workloads[atom.Metadata.ID], w.generation)
		c.mu.Unlock()
	}
	return errors.Join(failures...)
}

func runtimeIdentityUnknown(status domain.AtomStatus) bool {
	if status.Reason == "RuntimeStateUnknown" {
		return true
	}
	for _, condition := range status.Conditions {
		if condition.Type == "RuntimeStateUnknown" && strings.EqualFold(condition.Status, "true") {
			return true
		}
	}
	return false
}

func addUnknownRuntimeCondition(atom *domain.Atom) {
	for _, condition := range atom.Status.Conditions {
		if condition.Type == "RuntimeStateUnknown" {
			return
		}
	}
	atom.Status.Conditions = append(atom.Status.Conditions, domain.Condition{Type: "RuntimeStateUnknown", Status: "True", Reason: "ProcessIdentityUnavailable", Message: "this daemon cannot verify or adopt the process recorded by prior status", LastTransitionTime: time.Now().UTC()})
}

func (c *Controller) totalInstances() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	total := 0
	for _, byGeneration := range c.workloads {
		for _, w := range byGeneration {
			total += len(w.instances)
		}
	}
	return total
}

// currentReservations counts locally running replicas. Native execution does
// not enforce these requested limits; they only keep placement decisions
// within the agent's advertised local capacity.
func (c *Controller) currentReservations(atoms []domain.Atom) []scheduler.Reservation {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var reservations []scheduler.Reservation
	desired := make(map[string]domain.Atom, len(atoms))
	for _, atom := range atoms {
		desired[atom.Metadata.ID] = atom
	}
	for atomID, byGeneration := range c.workloads {
		atom, exists := desired[atomID]
		if !exists || atom.Status.Phase == domain.PhaseStopped || runtimeIdentityUnknown(atom.Status) {
			continue
		}
		if _, _, blocked := readinessBlock(atom.Status); blocked {
			continue
		}
		for generation, w := range byGeneration {
			for replica := range w.instances {
				reservations = append(reservations, scheduler.Reservation{
					NodeID: localNodeID, AtomID: atomID, Generation: generation, Replica: replica,
					Resources: w.resources,
				})
			}
		}
	}
	return reservations
}

func (c *Controller) hasOwnedWorkload(atom domain.Atom) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	byGeneration := c.workloads[atom.Metadata.ID]
	if byGeneration[atom.Metadata.Generation] != nil {
		return true
	}
	if atom.Spec.Deployment.Strategy == "rolling" && len(byGeneration) > 0 {
		return true
	}
	if atom.Status.Rollout != nil {
		return byGeneration[atom.Status.Rollout.PreviousGeneration] != nil
	}
	return false
}

const localNodeID = "standalone-local"

func localNode() (scheduler.Node, error) {
	node := scheduler.Node{
		ID: localNodeID, OperatingSystem: runtime.GOOS, Architecture: runtime.GOARCH,
		Online: true, Runtimes: []domain.RuntimeKind{domain.RuntimeNative},
		IsolationClasses: []domain.IsolationClass{domain.IsolationTrusted},
		Labels:           map[string]string{"mode": "standalone"},
	}
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		// Give unsupported platforms enough valid capacity for BuildPlan to
		// return its explicit unsupported_platform reason.
		node.Capacity = domain.ResourceRequest{CPUMilli: 1000, MemoryBytes: 1, PIDs: 1}
		return node, nil
	}
	memory, err := linuxMemoryBytes()
	if err != nil {
		node.Online = false
		return node, nil
	}
	node.Capacity = domain.ResourceRequest{CPUMilli: int64(runtime.NumCPU()) * 1000, MemoryBytes: memory, PIDs: 4096}
	return node, nil
}

func localNodeWithOCI() (scheduler.Node, error) {
	node, err := localNode()
	if err != nil {
		return node, err
	}
	node.Runtimes = append(node.Runtimes, domain.RuntimeOCI)
	node.IsolationClasses = append(node.IsolationClasses, domain.IsolationRestricted)
	return node, nil
}

func localNodeWithWASM() (scheduler.Node, error) {
	node, err := localNode()
	if err != nil {
		return node, err
	}
	node.Runtimes = append(node.Runtimes, domain.RuntimeWASM)
	return node, nil
}

func localNodeWithOCIAndWASM() (scheduler.Node, error) {
	node, err := localNodeWithOCI()
	if err != nil {
		return node, err
	}
	node.Runtimes = append(node.Runtimes, domain.RuntimeWASM)
	return node, nil
}

func linuxMemoryBytes() (int64, error) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "MemAvailable:" {
			continue
		}
		kib, parseErr := strconv.ParseInt(fields[1], 10, 64)
		if parseErr != nil || kib <= 0 {
			return 0, errors.New("invalid MemAvailable in /proc/meminfo")
		}
		return kib * 1024, nil
	}
	return 0, errors.New("MemAvailable is missing from /proc/meminfo")
}

func retryStateFromStatus(status domain.AtomStatus) (map[int]int, map[int]bool) {
	retries, exhausted := make(map[int]int), make(map[int]bool)
	for _, condition := range status.Conditions {
		if condition.Type != "ReplicaRetry" && condition.Type != "ReplicaRetryExhausted" {
			continue
		}
		var replica, count int
		if _, err := fmt.Sscanf(condition.Reason, "replica-%d", &replica); err != nil {
			continue
		}
		if condition.Type == "ReplicaRetry" {
			if _, err := fmt.Sscanf(condition.Message, "retries=%d", &count); err == nil && count > retries[replica] {
				retries[replica] = count
			}
		} else {
			exhausted[replica] = true
		}
	}
	return retries, exhausted
}

func (c *Controller) persistRetryState(ctx context.Context, atom *domain.Atom, replica, count int, exhausted bool) error {
	status := atom.Status
	conditions := make([]domain.Condition, 0, len(status.Conditions)+1)
	for _, condition := range status.Conditions {
		if (condition.Type == "ReplicaRetry" || condition.Type == "ReplicaRetryExhausted") && condition.Reason == fmt.Sprintf("replica-%d", replica) {
			continue
		}
		conditions = append(conditions, condition)
	}
	typ, message := "ReplicaRetry", fmt.Sprintf("retries=%d", count)
	if exhausted {
		typ, message = "ReplicaRetryExhausted", "retry limit reached"
	}
	conditions = append(conditions, domain.Condition{Type: typ, Status: "True", Reason: fmt.Sprintf("replica-%d", replica), Message: message, LastTransitionTime: time.Now().UTC()})
	status.Conditions = conditions
	updated, err := c.store.UpdateStatus(ctx, atom.Metadata.ID, atom.Metadata.ResourceVersion, status)
	if errors.Is(err, state.ErrConflict) {
		return fmt.Errorf("atom status changed while persisting retry state: %w", err)
	}
	if err != nil {
		return fmt.Errorf("persist retry state: %w", err)
	}
	*atom = updated
	return nil
}

func (c *Controller) planAtom(atom domain.Atom, node scheduler.Node, reservations []scheduler.Reservation) (scheduler.Plan, []int, error) {
	if atom.Spec.Replicas < 1 || atom.Spec.Replicas > c.maxReplicas {
		return scheduler.Plan{}, nil, nil // reconcileAtom records the controller replica cap.
	}
	c.mu.RLock()
	w := c.workloads[atom.Metadata.ID][atom.Metadata.Generation]
	existing := make(map[int]struct{})
	backoff := make(map[int]bool)
	_, exhausted := retryStateFromStatus(atom.Status)
	if w != nil && w.generation == atom.Metadata.Generation {
		for replica := range w.instances {
			existing[replica] = struct{}{}
		}
		for replica, until := range w.nextAttempt {
			if time.Now().Before(until) {
				backoff[replica] = true
			}
		}
		for replica := range w.exhausted {
			exhausted[replica] = true
		}
	}
	c.mu.RUnlock()
	missing := make([]int, 0, atom.Spec.Replicas-len(existing))
	for replica := 0; replica < atom.Spec.Replicas; replica++ {
		if _, ok := existing[replica]; !ok && !exhausted[replica] && !backoff[replica] {
			missing = append(missing, replica)
		}
	}
	if len(missing) == 0 {
		return scheduler.Plan{Placements: []scheduler.Placement{}, Pending: []scheduler.PendingReplica{}}, missing, nil
	}
	spec := atom.Spec
	availableProcesses := c.maxProcesses - c.totalInstances()
	plannedCount := min(len(missing), max(0, availableProcesses))
	if plannedCount == 0 {
		plan := scheduler.Plan{Placements: []scheduler.Placement{}, Pending: make([]scheduler.PendingReplica, len(missing))}
		for i := range missing {
			plan.Pending[i] = scheduler.PendingReplica{Replica: i, Reason: scheduler.PendingReason{Code: "process_limit_exceeded", Message: fmt.Sprintf("controller process limit %d is reached", c.maxProcesses)}}
		}
		return plan, missing, nil
	}
	spec.Replicas = plannedCount
	scheduleStartedAt := time.Now()
	plan, err := scheduler.BuildPlan(spec, []scheduler.Node{node}, reservations)
	if c.metrics != nil {
		c.metrics.ObserveScheduling(err == nil, time.Since(scheduleStartedAt))
	}
	if err == nil && plannedCount < len(missing) {
		for i := plannedCount; i < len(missing); i++ {
			plan.Pending = append(plan.Pending, scheduler.PendingReplica{Replica: i, Reason: scheduler.PendingReason{Code: "process_limit_exceeded", Message: fmt.Sprintf("controller process limit %d is reached", c.maxProcesses)}})
		}
	}
	return plan, missing, err
}

func plannedReplicasForPlan(plan scheduler.Plan, replicas []int) map[int]bool {
	planned := make(map[int]bool, len(plan.Placements))
	for _, placement := range plan.Placements {
		if placement.Replica >= 0 && placement.Replica < len(replicas) {
			planned[replicas[placement.Replica]] = true
		}
	}
	return planned
}

// Snapshot returns sorted process status and bounded logs for one atom.
func (c *Controller) Snapshot(ctx context.Context, atomID string) ([]ProcessSnapshot, error) {
	c.reconcileMu.Lock()
	defer c.reconcileMu.Unlock()
	atom, err := c.store.GetAtom(ctx, atomID)
	if err != nil {
		return nil, fmt.Errorf("load atom for process snapshot: %w", err)
	}
	c.mu.RLock()
	w := c.workloads[atomID][atom.Metadata.Generation]
	if w == nil {
		c.mu.RUnlock()
		return []ProcessSnapshot{}, nil
	}
	instances := make(map[int]instance, len(w.instances))
	for k, v := range w.instances {
		instances[k] = v
	}
	c.mu.RUnlock()
	indices := make([]int, 0, len(instances))
	for index := range instances {
		indices = append(indices, index)
	}
	sort.Ints(indices)
	secretValues, secretErr := c.snapshotSecretValues(ctx, atom.Spec, w)
	out := make([]ProcessSnapshot, 0, len(indices))
	for _, index := range indices {
		current := instances[index]
		status, err := c.runtime.Inspect(ctx, current.handle)
		if err != nil {
			return nil, fmt.Errorf("inspect replica %d: %w", index, err)
		}
		logs, err := c.runtime.Logs(ctx, current.handle)
		if err != nil {
			return nil, fmt.Errorf("read logs for replica %d: %w", index, err)
		}
		if secretErr != nil {
			logs = adapter.LogOutput{Stdout: "[logs withheld because a referenced secret is unavailable]", Stderr: "", Limit: logs.Limit}
		} else {
			logs = redactLogs(logs, secretValues)
		}
		out = append(out, ProcessSnapshot{AtomID: atomID, Namespace: atom.Metadata.Namespace, Name: atom.Metadata.Name, Generation: w.generation, Replica: index, Status: status, Logs: logs})
	}
	return out, nil
}

// SnapshotReplica returns status and the bounded log tail for one replica. The
// returned stdout and stderr each contain at most 64 KiB; nonpositive requests
// use a 16 KiB tail. This avoids materializing logs for every process in an atom.
func (c *Controller) SnapshotReplica(ctx context.Context, atomID string, replica int, tailBytes int) (ProcessSnapshot, error) {
	c.reconcileMu.Lock()
	defer c.reconcileMu.Unlock()
	if tailBytes <= 0 {
		tailBytes = DefaultLogTailBytes
	}
	if tailBytes > MaxLogTailBytes {
		tailBytes = MaxLogTailBytes
	}
	atom, err := c.store.GetAtom(ctx, atomID)
	if err != nil {
		return ProcessSnapshot{}, fmt.Errorf("load atom for process snapshot: %w", err)
	}
	c.mu.RLock()
	w := c.workloads[atomID][atom.Metadata.Generation]
	if w == nil {
		c.mu.RUnlock()
		return ProcessSnapshot{}, ErrReplicaNotFound
	}
	current, ok := w.instances[replica]
	generation := w.generation
	c.mu.RUnlock()
	if !ok {
		return ProcessSnapshot{}, ErrReplicaNotFound
	}
	secretValues, secretErr := c.snapshotSecretValues(ctx, atom.Spec, w)
	status, err := c.runtime.Inspect(ctx, current.handle)
	if err != nil {
		return ProcessSnapshot{}, fmt.Errorf("inspect replica %d: %w", replica, err)
	}
	logs, err := c.runtime.Logs(ctx, current.handle)
	if err != nil {
		return ProcessSnapshot{}, fmt.Errorf("read logs for replica %d: %w", replica, err)
	}
	if secretErr != nil {
		logs = adapter.LogOutput{Stdout: "[logs withheld because a referenced secret is unavailable]", Stderr: "", Limit: logs.Limit}
	} else {
		logs = redactLogs(logs, secretValues)
	}
	logs.Stdout = tail(logs.Stdout, tailBytes)
	logs.Stderr = tail(logs.Stderr, tailBytes)
	logs.Limit = tailBytes
	return ProcessSnapshot{AtomID: atomID, Namespace: atom.Metadata.Namespace, Name: atom.Metadata.Name, Generation: generation, Replica: replica, Status: status, Logs: logs}, nil
}

func (c *Controller) snapshotSecretValues(ctx context.Context, spec domain.AtomSpec, w *workload) ([]string, error) {
	if len(spec.SecretRefs) == 0 {
		return nil, nil
	}
	if len(w.secretValues) == 0 {
		if _, err := c.resolveWorkloadSpec(ctx, spec, w); err != nil {
			return nil, err
		}
	}
	return append([]string(nil), w.secretValues...), nil
}

func redactLogs(logs adapter.LogOutput, values []string) adapter.LogOutput {
	for _, value := range values {
		if value == "" {
			continue
		}
		logs.Stdout = strings.ReplaceAll(logs.Stdout, value, "[REDACTED]")
		logs.Stderr = strings.ReplaceAll(logs.Stderr, value, "[REDACTED]")
	}
	return logs
}

func tail(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	return value[len(value)-limit:]
}

// Shutdown stops each process and records Pending only after exit is confirmed.
// Any process whose exit cannot be confirmed remains Failed/StopUnconfirmed.
func (c *Controller) Shutdown(ctx context.Context) error {
	c.reconcileMu.Lock()
	defer c.reconcileMu.Unlock()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	workloads := make(map[string][]*workload, len(c.workloads))
	for id, byGeneration := range c.workloads {
		for _, w := range byGeneration {
			workloads[id] = append(workloads[id], w)
		}
	}
	c.mu.Unlock()
	atoms, err := c.store.ListAtoms(ctx, "")
	if err != nil {
		return fmt.Errorf("list atoms during shutdown: %w", err)
	}
	byID := make(map[string]domain.Atom, len(atoms))
	for _, atom := range atoms {
		byID[atom.Metadata.ID] = atom
	}
	var failures []error
	for id, byGeneration := range workloads {
		atom, ok := byID[id]
		if !ok {
			continue
		}
		for _, w := range byGeneration {
			if err := c.stopWorkload(ctx, &atom, w, "controller is shutting down", domain.PhasePending); err != nil {
				failures = append(failures, fmt.Errorf("shutdown %s/%s: %w", atom.Metadata.Namespace, atom.Metadata.Name, err))
			}
		}
	}
	return errors.Join(failures...)
}
