package controller

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/observability"
	"github.com/k18labs/atomik/internal/runtime/native"
	"github.com/k18labs/atomik/internal/scheduler"
	"github.com/k18labs/atomik/internal/state"
)

type memoryStore struct {
	mu    sync.Mutex
	atoms map[string]domain.Atom
}

func newMemoryStore(atom domain.Atom) *memoryStore {
	if atom.Metadata.ResourceVersion == 0 {
		atom.Metadata.ResourceVersion = 1
	}
	if atom.Metadata.Generation == 0 {
		atom.Metadata.Generation = 1
	}
	if atom.Status.Phase == "" {
		atom.Status.Phase = domain.PhasePending
	}
	if atom.Status.DesiredReplicas == 0 {
		atom.Status.DesiredReplicas = atom.Spec.Replicas
	}
	return &memoryStore{atoms: map[string]domain.Atom{atom.Metadata.ID: atom}}
}

func (s *memoryStore) ListAtoms(_ context.Context, namespace string) ([]domain.Atom, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var atoms []domain.Atom
	for _, atom := range s.atoms {
		if namespace == "" || atom.Metadata.Namespace == namespace {
			atoms = append(atoms, atom)
		}
	}
	return atoms, nil
}

func (s *memoryStore) GetAtom(_ context.Context, id string) (domain.Atom, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	atom, ok := s.atoms[id]
	if !ok {
		return domain.Atom{}, state.ErrNotFound
	}
	return atom, nil
}

func (s *memoryStore) UpdateStatus(_ context.Context, id string, expected int64, status domain.AtomStatus) (domain.Atom, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	atom, ok := s.atoms[id]
	if !ok {
		return domain.Atom{}, state.ErrNotFound
	}
	if atom.Metadata.ResourceVersion != expected {
		return domain.Atom{}, state.ErrConflict
	}
	atom.Status = status
	atom.Metadata.ResourceVersion++
	s.atoms[id] = atom
	return atom, nil
}

func (s *memoryStore) atom() domain.Atom {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, atom := range s.atoms {
		return atom
	}
	return domain.Atom{}
}

type fakeRuntime struct {
	mu            sync.Mutex
	starts        int
	startFailures int
	prepareErr    error
	processes     map[string]native.ProcessStatus
	logs          map[string]native.LogOutput
	cleanups      int
	stops         int
}

type recoveringFakeRuntime struct {
	*fakeRuntime
	recovered []native.RecoveredProcess
}

func (r *recoveringFakeRuntime) Recover(context.Context) ([]native.RecoveredProcess, error) {
	return r.recovered, nil
}

func newFakeRuntime() *fakeRuntime {
	return &fakeRuntime{processes: make(map[string]native.ProcessStatus), logs: make(map[string]native.LogOutput)}
}

func newTestController(store Store, runtime Runtime, options ...Option) *Controller {
	c := New(store, runtime, options...)
	c.nodeProvider = func() (scheduler.Node, error) {
		return scheduler.Node{ID: localNodeID, OperatingSystem: "linux", Architecture: "amd64", Online: true,
			Runtimes: []domain.RuntimeKind{domain.RuntimeNative}, Capacity: domain.ResourceRequest{CPUMilli: 10000, MemoryBytes: 1 << 30, PIDs: 4096},
			IsolationClasses: []domain.IsolationClass{domain.IsolationTrusted}, Labels: map[string]string{"mode": "standalone"}}, nil
	}
	return c
}

func TestReconciliationAndSchedulingMetricsAreBoundedAndShared(t *testing.T) {
	metrics := observability.NewMetrics()
	store, runtime := newMemoryStore(testAtom()), newFakeRuntime()
	c := newTestController(store, runtime, WithMetrics(metrics))
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	output := metrics.Prometheus()
	for _, want := range []string{
		`atomik_reconciliations_total{result="success"} 1`,
		`atomik_scheduling_decisions_total{result="success"} 1`,
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("metrics missing %q:\n%s", want, output)
		}
	}
}

func TestFailedReconciliationMetricUsesFixedResultLabel(t *testing.T) {
	metrics := observability.NewMetrics()
	c := New(nil, nil, WithMetrics(metrics))
	if err := c.ReconcileOnce(context.Background()); err == nil {
		t.Fatal("ReconcileOnce() with missing dependencies succeeded")
	}
	output := metrics.Prometheus()
	if !strings.Contains(output, `atomik_reconciliations_total{result="error"} 1`) {
		t.Fatalf("failed reconciliation was not counted:\n%s", output)
	}
}

func (r *fakeRuntime) Prepare(_ context.Context, spec domain.AtomSpec) (native.Prepared, error) {
	if r.prepareErr != nil {
		return native.Prepared{}, r.prepareErr
	}
	if spec.Security.Isolation != domain.IsolationTrusted {
		return native.Prepared{}, native.ErrUnsupportedPolicy
	}
	return native.Prepared{}, nil
}

func (r *fakeRuntime) Start(_ context.Context, _ native.Prepared) (native.Handle, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.starts++
	if r.starts <= r.startFailures {
		return native.Handle{}, errors.New("temporary process table exhaustion")
	}
	id := fmt.Sprintf("process-%d", r.starts)
	r.processes[id] = native.ProcessStatus{ID: id, PID: r.starts, State: native.ProcessRunning, StartedAt: time.Now().UTC()}
	r.logs[id] = native.LogOutput{Stdout: "out", Stderr: "err", Limit: 32}
	return native.Handle{ID: id}, nil
}

func (r *fakeRuntime) Inspect(_ context.Context, handle native.Handle) (native.ProcessStatus, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	status, ok := r.processes[handle.ID]
	if !ok {
		return native.ProcessStatus{}, native.ErrUnknownHandle
	}
	return status, nil
}

func (r *fakeRuntime) Logs(_ context.Context, handle native.Handle) (native.LogOutput, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	logs, ok := r.logs[handle.ID]
	if !ok {
		return native.LogOutput{}, native.ErrUnknownHandle
	}
	return logs, nil
}

func (r *fakeRuntime) Stop(_ context.Context, handle native.Handle, _ time.Duration) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	status, ok := r.processes[handle.ID]
	if !ok {
		return native.ErrUnknownHandle
	}
	status.State = native.ProcessExited
	code := 0
	status.ExitCode = &code
	status.FinishedAt = time.Now().UTC()
	r.processes[handle.ID] = status
	r.stops++
	return nil
}

func (r *fakeRuntime) Cleanup(_ context.Context, handle native.Handle) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	status, ok := r.processes[handle.ID]
	if !ok {
		return native.ErrUnknownHandle
	}
	if status.State != native.ProcessExited {
		return errors.New("process is still running")
	}
	delete(r.processes, handle.ID)
	delete(r.logs, handle.ID)
	r.cleanups++
	return nil
}

func (r *fakeRuntime) exit(id string, code int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	status := r.processes[id]
	status.State = native.ProcessExited
	status.ExitCode = &code
	status.FinishedAt = time.Now().UTC()
	r.processes[id] = status
}

func (r *fakeRuntime) counts() (starts, stops, cleanups int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.starts, r.stops, r.cleanups
}

func testAtom() domain.Atom {
	return domain.Atom{
		Metadata: domain.ObjectMeta{ID: "atom-1", Namespace: "apps", Name: "backend"},
		Spec: domain.AtomSpec{
			SchemaVersion: 1, Name: "backend", Namespace: "apps", Runtime: domain.RuntimeNative,
			Artifact: "/bin/echo", Replicas: 1,
			Resources: domain.ResourceRequest{CPUMilli: 100, MemoryBytes: 1 << 20},
			Security:  domain.SecurityContract{Isolation: domain.IsolationTrusted},
			Restart:   domain.RestartPolicy{Mode: "on-failure", MaxRetries: 2, BackoffMillis: 1},
		},
		Status: domain.AtomStatus{Phase: domain.PhasePending, DesiredReplicas: 1},
	}
}

func TestPendingAtomBecomesReadyAndSnapshotIsBoundedAndRedacted(t *testing.T) {
	atom := testAtom()
	atom.Spec.Environment = map[string]string{"TOKEN": "secret-value"}
	store, runtime := newMemoryStore(atom), newFakeRuntime()
	c := newTestController(store, runtime)
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := store.atom().Status.Phase; got != domain.PhaseReady {
		t.Fatalf("phase = %s, want Ready", got)
	}
	resourceLimitsCondition := false
	for _, condition := range store.atom().Status.Conditions {
		if condition.Type == "ResourceLimitsEnforced" && condition.Status == "False" && condition.Reason == "PlacementOnly" {
			resourceLimitsCondition = true
		}
	}
	if !resourceLimitsCondition {
		t.Fatal("ready status did not disclose that native resource limits are placement-only")
	}
	starts, _, _ := runtime.counts()
	if starts != 1 {
		t.Fatalf("process starts = %d, want 1", starts)
	}
	snapshots, err := c.Snapshot(context.Background(), atom.Metadata.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshots) != 1 || snapshots[0].Status.State != native.ProcessRunning || snapshots[0].Logs.Limit != 32 {
		t.Fatalf("unexpected snapshot: %#v", snapshots)
	}
	if strings.Contains(fmt.Sprintf("%+v", snapshots), "secret-value") {
		t.Fatal("snapshot exposed workload environment")
	}
}

func TestResourceLimitsConditionTracksReplicaReadiness(t *testing.T) {
	atom := testAtom()
	atom.Spec.Replicas = 2
	atom.Spec.Resources.Limits = &domain.ResourceLimits{CPUMilli: 500, MemoryBytes: 8 << 20, PIDs: 64}
	atom.Status.DesiredReplicas = 2
	store := newMemoryStore(atom)
	c := newTestController(store, newFakeRuntime())
	atom = store.atom()

	if err := c.updateStatus(context.Background(), &atom, domain.PhasePending, "Scheduling", "waiting", 1, 1); err != nil {
		t.Fatal(err)
	}
	condition := resourceLimitsCondition(t, store.atom().Status.Conditions)
	if condition.Status != "False" || condition.Reason != "LimitsPending" {
		t.Fatalf("partial replicas condition = %#v, want pending/false", condition)
	}

	atom = store.atom()
	if err := c.updateStatus(context.Background(), &atom, domain.PhaseReady, "Ready", "running", 2, 1); err != nil {
		t.Fatal(err)
	}
	condition = resourceLimitsCondition(t, store.atom().Status.Conditions)
	if condition.Status != "True" || condition.Reason != "LimitsActive" {
		t.Fatalf("all replicas condition = %#v, want active/true", condition)
	}

	atom = store.atom()
	if err := c.updateStatus(context.Background(), &atom, domain.PhaseFailed, "StartFailed", "failed", 0, 1); err != nil {
		t.Fatal(err)
	}
	condition = resourceLimitsCondition(t, store.atom().Status.Conditions)
	if condition.Status != "False" || condition.Reason != "LimitsNotActive" {
		t.Fatalf("failed workload condition = %#v, want not-active/false", condition)
	}
}

func resourceLimitsCondition(t *testing.T, conditions []domain.Condition) domain.Condition {
	t.Helper()
	for _, condition := range conditions {
		if condition.Type == "ResourceLimitsEnforced" {
			return condition
		}
	}
	t.Fatal("ResourceLimitsEnforced condition missing")
	return domain.Condition{}
}

func TestControllerReservationsUseHardLimitCeilings(t *testing.T) {
	atom := testAtom()
	atom.Spec.Resources.Limits = &domain.ResourceLimits{CPUMilli: 500, MemoryBytes: 8 << 20, PIDs: 64}
	store, runtime := newMemoryStore(atom), newFakeRuntime()
	c := newTestController(store, runtime)
	c.nodeProvider = func() (scheduler.Node, error) {
		return scheduler.Node{ID: localNodeID, OperatingSystem: "linux", Architecture: "amd64", Online: true,
			Runtimes: []domain.RuntimeKind{domain.RuntimeNative}, Capacity: domain.ResourceRequest{CPUMilli: 2000, MemoryBytes: 1 << 30, PIDs: 4096},
			IsolationClasses: []domain.IsolationClass{domain.IsolationTrusted}}, nil
	}
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	reservations := c.currentReservations([]domain.Atom{store.atom()})
	if len(reservations) != 1 {
		t.Fatalf("reservations = %#v, want one active replica", reservations)
	}
	got := reservations[0].Resources
	if got.CPUMilli != 500 || got.MemoryBytes != 8<<20 || got.PIDs != 64 {
		t.Fatalf("active reservation used request instead of hard limits: %#v", got)
	}
}

func TestStartRetriesAreBounded(t *testing.T) {
	store, runtime := newMemoryStore(testAtom()), newFakeRuntime()
	runtime.startFailures = 10
	c := newTestController(store, runtime)
	for attempt := 0; attempt < 4; attempt++ {
		if err := c.ReconcileOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		if w := c.workloads["atom-1"]; w != nil {
			delete(w.nextAttempt, 0)
		}
		c.mu.Unlock()
	}
	starts, _, _ := runtime.counts()
	if starts != 3 {
		t.Fatalf("process starts = %d, want initial attempt plus two retries", starts)
	}
	atom := store.atom()
	if atom.Status.Phase != domain.PhaseFailed || atom.Status.Reason != "StartFailed" {
		t.Fatalf("final status = %#v", atom.Status)
	}
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	starts, _, _ = runtime.counts()
	if starts != 3 {
		t.Fatalf("controller retried exhausted workload: starts=%d", starts)
	}
}

func TestExitedProcessUsesBoundedRestartPolicy(t *testing.T) {
	atom := testAtom()
	atom.Spec.Restart.MaxRetries = 1
	store, runtime := newMemoryStore(atom), newFakeRuntime()
	c := newTestController(store, runtime)
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	runtime.exit("process-1", 1)
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	delete(c.workloads["atom-1"].nextAttempt, 0)
	c.mu.Unlock()
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	runtime.exit("process-2", 1)
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	starts, _, cleanups := runtime.counts()
	if starts != 2 || cleanups != 2 {
		t.Fatalf("starts=%d cleanups=%d, want 2 each", starts, cleanups)
	}
	if status := store.atom().Status; status.Phase != domain.PhaseFailed || status.Reason != "RetriesExhausted" {
		t.Fatalf("status = %#v", status)
	}
}

func TestHealthProbeControlsReadinessAndRestartsUnhealthyReplica(t *testing.T) {
	var response atomic.Int64
	response.Store(http.StatusNoContent)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(int(response.Load())) }))
	defer server.Close()
	atom := testAtom()
	atom.Spec.Health = domain.HealthCheck{Kind: "http", Target: server.URL, Interval: 100 * time.Millisecond, Timeout: 100 * time.Millisecond, FailureThreshold: 1}
	atom.Spec.Restart.BackoffMillis = 10000
	store, runtime := newMemoryStore(atom), newFakeRuntime()
	c := newTestController(store, runtime)
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := store.atom().Status; got.Phase != domain.PhaseRunning || got.ReadyReplicas != 0 {
		t.Fatalf("fresh process must wait for its first probe: %#v", got)
	}
	time.Sleep(2 * time.Millisecond)
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := store.atom().Status; got.Phase != domain.PhaseReady || got.ReadyReplicas != 1 {
		t.Fatalf("healthy replica did not become ready: %#v", got)
	}
	healthCondition := false
	for _, condition := range store.atom().Status.Conditions {
		if condition.Type == "HealthCheckReady" && condition.Status == "True" && condition.Reason == "HealthChecksPassed" {
			healthCondition = true
		}
	}
	if !healthCondition {
		t.Fatal("Ready status omitted successful HealthCheckReady condition")
	}
	response.Store(http.StatusServiceUnavailable)
	time.Sleep(110 * time.Millisecond)
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := store.atom().Status; got.ReadyReplicas != 0 || got.Reason != "HealthCheckFailed" {
		t.Fatalf("unhealthy replica was still reported ready: %#v", got)
	}
	starts, stops, cleanups := runtime.counts()
	if starts != 1 || stops != 1 || cleanups != 1 {
		t.Fatalf("health failure lifecycle starts=%d stops=%d cleanups=%d", starts, stops, cleanups)
	}
	if len(c.workloads[atom.Metadata.ID].instances) != 0 || c.workloads[atom.Metadata.ID].nextAttempt[0].IsZero() {
		t.Fatal("unhealthy process was not removed and placed in restart backoff")
	}
	response.Store(http.StatusNoContent)
	c.workloads[atom.Metadata.ID].nextAttempt[0] = time.Time{}
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := store.atom().Status; got.Phase != domain.PhaseReady || got.ReadyReplicas != 1 {
		t.Fatalf("recovered healthy replica did not become ready: %#v", got)
	}
}

func TestHealthProbeTimeoutRestartsAndCancellationStopsPromptly(t *testing.T) {
	started := make(chan struct{}, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-r.Context().Done()
	}))
	defer server.Close()
	atom := testAtom()
	atom.Spec.Health = domain.HealthCheck{Kind: "http", Target: server.URL, Interval: 50 * time.Millisecond, Timeout: 50 * time.Millisecond, FailureThreshold: 1}
	atom.Spec.Restart.BackoffMillis = 10000
	store, runtime := newMemoryStore(atom), newFakeRuntime()
	c := newTestController(store, runtime)
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	start := time.Now()
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("bounded health timeout took too long: %s", elapsed)
	}
	if got := store.atom().Status; got.ReadyReplicas != 0 || got.Reason != "HealthCheckFailed" {
		t.Fatalf("timed-out probe status = %#v", got)
	}
	<-started

	// Remove the backoff to start a fresh process, then prove daemon cancellation
	// interrupts an in-flight HTTP probe rather than waiting for its full limit.
	c.workloads[atom.Metadata.ID].nextAttempt[0] = time.Time{}
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	cancelCtx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.ReconcileOnce(cancelCtx) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		cancel()
		t.Fatal("health request did not start")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled reconcile error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("controller did not cancel in-flight health probe promptly")
	}
}

func TestShutdownStopsConfirmsAndCleansOwnedProcesses(t *testing.T) {
	store, runtime := newMemoryStore(testAtom()), newFakeRuntime()
	c := newTestController(store, runtime)
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	starts, stops, cleanups := runtime.counts()
	if starts != 1 || stops != 1 || cleanups != 1 {
		t.Fatalf("starts=%d stops=%d cleanups=%d", starts, stops, cleanups)
	}
	if got := store.atom().Status.Phase; got != domain.PhasePending {
		t.Fatalf("shutdown phase=%s, want Pending", got)
	}
	if snapshots, err := c.Snapshot(context.Background(), "atom-1"); err != nil || len(snapshots) != 0 {
		t.Fatalf("post-shutdown snapshot=%#v, err=%v", snapshots, err)
	}
}

func TestSuspendedGenerationStopsOwnedReplicasAndDoesNotRestart(t *testing.T) {
	store, runtime := newMemoryStore(testAtom()), newFakeRuntime()
	c := newTestController(store, runtime)
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	atom := store.atoms["atom-1"]
	atom.Spec.Suspended = true
	atom.Metadata.Generation++
	atom.Metadata.ResourceVersion++
	store.atoms["atom-1"] = atom
	store.mu.Unlock()
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := store.atom(); got.Status.Phase != domain.PhaseStopped || got.Status.ObservedGeneration != got.Metadata.Generation {
		t.Fatalf("suspended workload status=%#v metadata=%#v", got.Status, got.Metadata)
	}
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	starts, stops, cleanups := runtime.counts()
	if starts != 1 || stops != 1 || cleanups != 1 {
		t.Fatalf("starts=%d stops=%d cleanups=%d; expected one start and confirmed stop", starts, stops, cleanups)
	}
}

func TestActivePersistedStateIsNotTreatedAsStopped(t *testing.T) {
	atom := testAtom()
	atom.Status = domain.AtomStatus{Phase: domain.PhaseReady, DesiredReplicas: 1, ReadyReplicas: 1, ObservedGeneration: 1, Reason: "ProcessesRunning"}
	store, runtime := newMemoryStore(atom), newFakeRuntime()
	c := newTestController(store, runtime)
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := store.atom().Status; got.Phase != domain.PhaseFailed || got.Reason != "RuntimeStateUnknown" {
		t.Fatalf("status = %#v", got)
	}
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	starts, _, _ := runtime.counts()
	if starts != 0 {
		t.Fatalf("started %d processes while prior runtime state was unknown", starts)
	}
}

func TestSuspendedPersistedActiveStateIsNotFalselyReportedStopped(t *testing.T) {
	atom := testAtom()
	atom.Spec.Suspended = true
	atom.Status = domain.AtomStatus{Phase: domain.PhaseReady, DesiredReplicas: 1, ReadyReplicas: 1, ObservedGeneration: 1, Reason: "ProcessesRunning"}
	store, runtime := newMemoryStore(atom), newFakeRuntime()
	c := newTestController(store, runtime)
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := store.atom().Status
	if got.Phase != domain.PhaseFailed || got.Reason != "RuntimeStateUnknown" {
		t.Fatalf("unverifiable persisted process status=%#v", got)
	}
	starts, stops, _ := runtime.counts()
	if starts != 0 || stops != 0 {
		t.Fatalf("unknown process must not be started or falsely claimed stopped; starts=%d stops=%d", starts, stops)
	}
}

func TestUnverifiedRecoveredIdentityBlocksAutomaticRestart(t *testing.T) {
	atom := testAtom()
	store := newMemoryStore(atom)
	runtime := &recoveringFakeRuntime{fakeRuntime: newFakeRuntime(), recovered: []native.RecoveredProcess{{
		Owner:  native.WorkloadIdentity{AtomID: atom.Metadata.ID, Generation: atom.Metadata.Generation, Replica: 0},
		Handle: native.Handle{ID: "orphan-handle"}, Unknown: "PID start time did not match",
	}}}
	controller := newTestController(store, runtime)
	if err := controller.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	starts, _, _ := runtime.counts()
	if starts != 0 {
		t.Fatalf("started %d processes while a persisted identity was unverified", starts)
	}
	got := store.atom().Status
	if got.Phase != domain.PhaseFailed || got.Reason != "RuntimeStateUnknown" || !runtimeIdentityUnknown(got) {
		t.Fatalf("unverified process status = %#v", got)
	}
}

func TestAdmissionReadinessBlockKeepsAtomPending(t *testing.T) {
	atom := testAtom()
	atom.Status.Conditions = []domain.Condition{{Type: "NetworkPolicyEnforced", Status: "False", Reason: "NoProvider", Message: "Bonds are not enforced"}}
	store, runtime := newMemoryStore(atom), newFakeRuntime()
	c := newTestController(store, runtime)
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := store.atom().Status; got.Phase != domain.PhasePending || got.Reason != "NetworkPolicyEnforcementPending" {
		t.Fatalf("status = %#v", got)
	}
	starts, _, _ := runtime.counts()
	if starts != 0 {
		t.Fatalf("started %d processes despite admission readiness block", starts)
	}
}

func TestSnapshotReplicaReturnsOnlyRequestedCappedLogTail(t *testing.T) {
	atom := testAtom()
	atom.Spec.Replicas = 2
	atom.Status.DesiredReplicas = 2
	store, runtime := newMemoryStore(atom), newFakeRuntime()
	c := newTestController(store, runtime)
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	runtime.mu.Lock()
	runtime.logs["process-1"] = native.LogOutput{Stdout: strings.Repeat("a", 128), Stderr: strings.Repeat("b", 128), Limit: 256}
	runtime.logs["process-2"] = native.LogOutput{Stdout: strings.Repeat("c", 2*MaxLogTailBytes), Stderr: strings.Repeat("d", 2*MaxLogTailBytes), Limit: 2 * MaxLogTailBytes}
	runtime.mu.Unlock()
	snapshot, err := c.SnapshotReplica(context.Background(), atom.Metadata.ID, 0, 8)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Replica != 0 || snapshot.Logs.Stdout != "aaaaaaaa" || snapshot.Logs.Stderr != "bbbbbbbb" || snapshot.Logs.Limit != 8 {
		t.Fatalf("unexpected tail snapshot: %#v", snapshot)
	}
	large, err := c.SnapshotReplica(context.Background(), atom.Metadata.ID, 1, MaxLogTailBytes+1)
	if err != nil {
		t.Fatal(err)
	}
	if len(large.Logs.Stdout) != MaxLogTailBytes || len(large.Logs.Stderr) != MaxLogTailBytes || large.Logs.Limit != MaxLogTailBytes {
		t.Fatalf("log tail cap mismatch: stdout=%d stderr=%d limit=%d", len(large.Logs.Stdout), len(large.Logs.Stderr), large.Logs.Limit)
	}
	if _, err := c.SnapshotReplica(context.Background(), atom.Metadata.ID, 9, 10); !errors.Is(err, ErrReplicaNotFound) {
		t.Fatalf("missing replica error=%v", err)
	}
}

func TestSchedulerReservationsKeepSecondAtomPending(t *testing.T) {
	first, second := testAtom(), testAtom()
	second.Metadata.ID, second.Metadata.Name = "atom-2", "worker"
	store := newMemoryStore(first)
	second.Metadata.ResourceVersion, second.Metadata.Generation = 1, 1
	store.mu.Lock()
	store.atoms[second.Metadata.ID] = second
	store.mu.Unlock()
	runtime := newFakeRuntime()
	c := newTestController(store, runtime)
	c.nodeProvider = func() (scheduler.Node, error) {
		return scheduler.Node{ID: localNodeID, OperatingSystem: "linux", Architecture: "amd64", Online: true,
			Runtimes: []domain.RuntimeKind{domain.RuntimeNative}, Capacity: domain.ResourceRequest{CPUMilli: 150, MemoryBytes: 2 << 20, PIDs: 4096},
			IsolationClasses: []domain.IsolationClass{domain.IsolationTrusted}, Labels: map[string]string{"mode": "standalone"}}, nil
	}
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	starts, _, _ := runtime.counts()
	if starts != 1 {
		t.Fatalf("started %d processes; only one replica fits local capacity", starts)
	}
	secondStatus, err := store.GetAtom(context.Background(), "atom-2")
	if err != nil {
		t.Fatal(err)
	}
	if secondStatus.Status.Phase != domain.PhasePending || secondStatus.Status.Reason != "SchedulingPending" {
		t.Fatalf("second atom status=%#v; want pending scheduling status", secondStatus.Status)
	}
	found := false
	for _, condition := range secondStatus.Status.Conditions {
		if strings.Contains(condition.Message, "lacks unreserved") {
			found = true
		}
	}
	if !found {
		t.Fatalf("second atom has no actionable scheduler reason: %#v", secondStatus.Status.Conditions)
	}
}

func TestUnsupportedLocalPlatformDoesNotStartNativeProcess(t *testing.T) {
	store, runtime := newMemoryStore(testAtom()), newFakeRuntime()
	c := newTestController(store, runtime)
	c.nodeProvider = func() (scheduler.Node, error) {
		return scheduler.Node{ID: localNodeID, OperatingSystem: "windows", Architecture: "amd64", Online: true,
			Runtimes: []domain.RuntimeKind{domain.RuntimeNative}, Capacity: domain.ResourceRequest{CPUMilli: 1000, MemoryBytes: 1 << 30, PIDs: 4096},
			IsolationClasses: []domain.IsolationClass{domain.IsolationTrusted}}, nil
	}
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	starts, _, _ := runtime.counts()
	if starts != 0 {
		t.Fatalf("started %d native processes on an unsupported platform", starts)
	}
	status := store.atom().Status
	if status.Phase != domain.PhasePending || status.Reason != "SchedulingPending" {
		t.Fatalf("status=%#v", status)
	}
	if !strings.Contains(status.Conditions[0].Message, "unsupported") && !strings.Contains(status.Conditions[len(status.Conditions)-1].Message, "unsupported") {
		found := false
		for _, condition := range status.Conditions {
			if strings.Contains(condition.Message, "supported Linux") {
				found = true
			}
		}
		if !found {
			t.Fatalf("unsupported platform reason missing: %#v", status.Conditions)
		}
	}
}

func TestRetryBudgetSurvivesControllerRestart(t *testing.T) {
	atom := testAtom()
	atom.Spec.Restart.MaxRetries = 2
	store := newMemoryStore(atom)
	firstRuntime := newFakeRuntime()
	firstRuntime.startFailures = 10
	firstController := newTestController(store, firstRuntime)
	if err := firstController.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	secondRuntime := newFakeRuntime()
	secondRuntime.startFailures = 10
	secondController := newTestController(store, secondRuntime)
	if err := secondController.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	thirdRuntime := newFakeRuntime()
	thirdRuntime.startFailures = 10
	thirdController := newTestController(store, thirdRuntime)
	if err := thirdController.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	starts, _, _ := thirdRuntime.counts()
	if starts != 1 {
		t.Fatalf("third controller starts=%d, want final allowed retry", starts)
	}
	status := store.atom().Status
	if status.Phase != domain.PhaseFailed || status.Reason != "StartFailed" {
		t.Fatalf("final status=%#v", status)
	}
	foundExhausted := false
	for _, condition := range status.Conditions {
		if condition.Type == "ReplicaRetryExhausted" && condition.Reason == "replica-0" {
			foundExhausted = true
		}
	}
	if !foundExhausted {
		t.Fatalf("retry exhaustion was not persisted: %#v", status.Conditions)
	}

	fourthRuntime := newFakeRuntime()
	fourthRuntime.startFailures = 10
	fourthController := newTestController(store, fourthRuntime)
	if err := fourthController.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	starts, _, _ = fourthRuntime.counts()
	if starts != 0 {
		t.Fatalf("restarted controller retried exhausted replica %d times", starts)
	}
}

func TestActiveStateWithNetworkBlockNeverStartsAfterConditionClears(t *testing.T) {
	atom := testAtom()
	atom.Status = domain.AtomStatus{Phase: domain.PhaseReady, DesiredReplicas: 1, ReadyReplicas: 1, ObservedGeneration: 1, Reason: "ProcessesRunning", Conditions: []domain.Condition{{Type: "NetworkPolicyEnforced", Status: "False", Reason: "NoProvider", Message: "Bonds are not enforced"}}}
	store, runtime := newMemoryStore(atom), newFakeRuntime()
	c := newTestController(store, runtime)
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := store.atom().Status; got.Phase != domain.PhasePending || got.Reason != "NetworkPolicyEnforcementPending" {
		t.Fatalf("status = %#v", got)
	}
	store.mu.Lock()
	current := store.atoms[atom.Metadata.ID]
	current.Status.Conditions = nil // Simulate the provider condition disappearing after this daemon has marked runtime state unknown.
	store.atoms[atom.Metadata.ID] = current
	store.mu.Unlock()
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	starts, _, _ := runtime.counts()
	if starts != 0 {
		t.Fatalf("started %d processes after an unverified prior process lost its network block", starts)
	}
}
