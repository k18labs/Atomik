package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/observability"
	"github.com/k18labs/atomik/internal/runtime/adapter"
	"github.com/k18labs/atomik/internal/runtime/native"
	"github.com/k18labs/atomik/internal/runtime/oci"
	"github.com/k18labs/atomik/internal/scheduler"
	"github.com/k18labs/atomik/internal/state"
)

type memoryStore struct {
	mu        sync.Mutex
	atoms     map[string]domain.Atom
	revisions map[string]map[int64]domain.Revision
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
	specBytes, _ := json.Marshal(atom.Spec)
	digest, _ := domain.DigestSpec(atom.Spec)
	return &memoryStore{
		atoms: map[string]domain.Atom{atom.Metadata.ID: atom},
		revisions: map[string]map[int64]domain.Revision{atom.Metadata.ID: {
			1: {ID: "revision-1", AtomID: atom.Metadata.ID, Number: 1, Digest: digest, Spec: specBytes},
		}},
	}
}

func (s *memoryStore) GetRevision(_ context.Context, atomID string, number int64) (domain.Revision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	revision, ok := s.revisions[atomID][number]
	if !ok {
		return domain.Revision{}, state.ErrNotFound
	}
	return revision, nil
}

func (s *memoryStore) UpdateSpecRollbackSystem(_ context.Context, id string, expectedGeneration, expectedResourceVersion int64, spec domain.AtomSpec, rollbackTarget int64) (domain.Atom, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	atom, ok := s.atoms[id]
	if !ok {
		return domain.Atom{}, state.ErrNotFound
	}
	if atom.Metadata.Generation != expectedGeneration || atom.Metadata.ResourceVersion != expectedResourceVersion {
		return domain.Atom{}, state.ErrConflict
	}
	specBytes, err := json.Marshal(spec)
	if err != nil {
		return domain.Atom{}, err
	}
	digest, err := domain.DigestSpec(spec)
	if err != nil {
		return domain.Atom{}, err
	}
	atom.Metadata.Generation++
	atom.Metadata.ResourceVersion++
	atom.Spec = spec
	atom.Status.DesiredReplicas = spec.Replicas
	atom.Status.ObservedGeneration = 0
	atom.Status.Rollout = nil
	conditions := make([]domain.Condition, 0, len(atom.Status.Conditions))
	for _, condition := range atom.Status.Conditions {
		if condition.Type != "ReplicaRetry" && condition.Type != "ReplicaRetryExhausted" {
			conditions = append(conditions, condition)
		}
	}
	atom.Status.Conditions = conditions
	s.atoms[id] = atom
	s.revisions[id][atom.Metadata.Generation] = domain.Revision{ID: fmt.Sprintf("revision-%d", atom.Metadata.Generation), AtomID: id, Number: atom.Metadata.Generation, Digest: digest, Spec: specBytes, RollbackTarget: rollbackTarget}
	return atom, nil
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

func (s *memoryStore) setDesiredRevision(atom domain.Atom) {
	specBytes, _ := json.Marshal(atom.Spec)
	digest, _ := domain.DigestSpec(atom.Spec)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.atoms[atom.Metadata.ID] = atom
	s.revisions[atom.Metadata.ID][atom.Metadata.Generation] = domain.Revision{ID: fmt.Sprintf("revision-%d", atom.Metadata.Generation), AtomID: atom.Metadata.ID, Number: atom.Metadata.Generation, Digest: digest, Spec: specBytes}
}

type fakeRuntime struct {
	mu            sync.Mutex
	starts        int
	startFailures int
	prepareErr    error
	processes     map[string]adapter.ProcessStatus
	logs          map[string]adapter.LogOutput
	cleanups      int
	stops         int
	preparedSpec  domain.AtomSpec
	prepares      int
	startOutput   adapter.LogOutput
}

type recoveringFakeRuntime struct {
	*fakeRuntime
	recovered []adapter.RecoveredProcess
}

func (r *recoveringFakeRuntime) Recover(context.Context) ([]adapter.RecoveredProcess, error) {
	return r.recovered, nil
}

func newFakeRuntime() *fakeRuntime {
	return &fakeRuntime{processes: make(map[string]adapter.ProcessStatus), logs: make(map[string]adapter.LogOutput)}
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

func (r *fakeRuntime) Prepare(_ context.Context, spec domain.AtomSpec) (adapter.Prepared, error) {
	r.prepares++
	r.preparedSpec = spec
	if r.prepareErr != nil {
		return adapter.Prepared{}, r.prepareErr
	}
	if spec.Security.Isolation != domain.IsolationTrusted {
		return adapter.Prepared{}, native.ErrUnsupportedPolicy
	}
	return adapter.Prepared{}, nil
}

type testSecretResolver func(context.Context, string) (string, error)

func (f testSecretResolver) Resolve(ctx context.Context, reference string) (string, error) {
	return f(ctx, reference)
}

func TestControllerResolvesSecretReferencesOnlyForRuntimeLaunch(t *testing.T) {
	atom := testAtom()
	atom.Spec.SecretRefs = map[string]string{"API_TOKEN": "secret://backend-api-v1"}
	store, runtime := newMemoryStore(atom), newFakeRuntime()
	runtime.startOutput = adapter.LogOutput{Stdout: "got private-runtime-token", Stderr: "private-runtime-token", Limit: 64}
	resolver := testSecretResolver(func(_ context.Context, reference string) (string, error) {
		if reference != "secret://backend-api-v1" {
			t.Fatalf("unexpected reference resolved: %q", reference)
		}
		return "private-runtime-token", nil
	})
	c := newTestController(store, runtime, WithSecretResolver(resolver))
	c.nodeProvider = func() (scheduler.Node, error) {
		return scheduler.Node{
			ID: localNodeID, OperatingSystem: "linux", Architecture: "amd64", Online: true,
			Runtimes:         []domain.RuntimeKind{domain.RuntimeNative},
			Capacity:         domain.ResourceRequest{CPUMilli: 10000, MemoryBytes: 1 << 30, PIDs: 4096},
			IsolationClasses: []domain.IsolationClass{domain.IsolationTrusted},
			Capabilities:     map[string]bool{"secret_references": true},
			Labels:           map[string]string{"mode": "standalone"},
		}, nil
	}
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if runtime.preparedSpec.Environment["API_TOKEN"] != "private-runtime-token" || len(runtime.preparedSpec.SecretRefs) != 0 || len(runtime.preparedSpec.SecretEnvKeys) != 1 || runtime.preparedSpec.SecretEnvKeys[0] != "API_TOKEN" {
		t.Fatalf("runtime did not receive a resolved launch-only spec: %#v", runtime.preparedSpec)
	}
	persisted, err := store.GetAtom(context.Background(), atom.Metadata.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, leaked := persisted.Spec.Environment["API_TOKEN"]; leaked || persisted.Spec.SecretRefs["API_TOKEN"] != "secret://backend-api-v1" {
		t.Fatalf("resolved secret was written into durable desired state: %#v", persisted.Spec)
	}
	snapshot, err := c.SnapshotReplica(context.Background(), atom.Metadata.ID, 0, 64)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(snapshot.Logs.Stdout+snapshot.Logs.Stderr, "private-runtime-token") || !strings.Contains(snapshot.Logs.Stdout, "[REDACTED]") {
		t.Fatalf("workload logs exposed a referenced secret: %#v", snapshot.Logs)
	}
}

func TestControllerKeepsWorkloadPendingWhenSecretIsUnavailable(t *testing.T) {
	atom := testAtom()
	atom.Spec.SecretRefs = map[string]string{"API_TOKEN": "secret://missing-v1"}
	store, runtime := newMemoryStore(atom), newFakeRuntime()
	resolver := testSecretResolver(func(context.Context, string) (string, error) {
		return "", errors.New("private-value-must-not-appear")
	})
	c := newTestController(store, runtime, WithSecretResolver(resolver))
	c.nodeProvider = func() (scheduler.Node, error) {
		return scheduler.Node{ID: localNodeID, OperatingSystem: "linux", Architecture: "amd64", Online: true,
			Runtimes: []domain.RuntimeKind{domain.RuntimeNative}, Capacity: domain.ResourceRequest{CPUMilli: 10000, MemoryBytes: 1 << 30, PIDs: 4096},
			IsolationClasses: []domain.IsolationClass{domain.IsolationTrusted}, Capabilities: map[string]bool{"secret_references": true}}, nil
	}
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	persisted, err := store.GetAtom(context.Background(), atom.Metadata.ID)
	if err != nil {
		t.Fatal(err)
	}
	if persisted.Status.Phase != domain.PhasePending || persisted.Status.Reason != "SecretUnavailable" || strings.Contains(persisted.Status.Conditions[len(persisted.Status.Conditions)-1].Message, "private-value") {
		t.Fatalf("missing secret produced an unsafe status: %#v", persisted.Status)
	}
	if starts, _, _ := runtime.counts(); starts != 0 {
		t.Fatalf("runtime started without a resolved secret: %d starts", starts)
	}
}

func TestRollingUpdateWaitsForReplacementReadinessBeforeStoppingOldReplica(t *testing.T) {
	probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer probe.Close()
	atom := testAtom()
	atom.Spec.Health = domain.HealthCheck{Kind: "http", Target: probe.URL, Interval: 50 * time.Millisecond, Timeout: 25 * time.Millisecond, FailureThreshold: 1}
	store, runtime := newMemoryStore(atom), newFakeRuntime()
	c := newTestController(store, runtime)
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	old := store.atom()
	if old.Status.Phase != domain.PhaseReady {
		t.Fatalf("initial generation did not become ready: %#v", old.Status)
	}

	old.Spec.Artifact = "/bin/new-backend"
	old.Spec.Deployment.Strategy = "rolling"
	old.Metadata.Generation++
	old.Metadata.ResourceVersion++
	store.mu.Lock()
	store.atoms[old.Metadata.ID] = old
	store.mu.Unlock()
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	starts, stops, _ := runtime.counts()
	if starts != 2 || stops != 0 {
		t.Fatalf("old replica was stopped before its replacement passed readiness: starts=%d stops=%d", starts, stops)
	}
	first, err := runtime.Inspect(context.Background(), adapter.Handle{Runtime: domain.RuntimeNative, ID: "process-1"})
	if err != nil || first.State != adapter.ProcessRunning {
		t.Fatalf("old replica should remain running while replacement is unready: status=%#v err=%v", first, err)
	}
	progress := store.atom().Status.Rollout
	if progress == nil || progress.Phase != "Progressing" || progress.PreviousGeneration != 1 || progress.TargetGeneration != 2 || progress.OldReplicas != 1 || progress.UpdatedReplicas != 1 || progress.ReadyReplicas != 0 {
		t.Fatalf("rollout progress did not reflect the unready replacement: %#v", progress)
	}

	time.Sleep(60 * time.Millisecond)
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	starts, stops, _ = runtime.counts()
	if starts != 2 || stops != 1 {
		t.Fatalf("ready replacement did not trigger old replica drain: starts=%d stops=%d", starts, stops)
	}
	finished := store.atom()
	if finished.Status.Phase != domain.PhaseReady || finished.Status.Rollout == nil || finished.Status.Rollout.Phase != "Complete" || finished.Status.Rollout.OldReplicas != 0 || finished.Status.Rollout.ReadyReplicas != 1 {
		t.Fatalf("rollout did not complete after confirmed old-process exit: %#v", finished.Status)
	}
}

func TestRollingUpdateMaxUnavailableAllowsCapacityBoundedProgress(t *testing.T) {
	for _, test := range []struct {
		name           string
		maxUnavailable int
		wantStops      int
	}{
		{name: "zero unavailable preserves old replica", maxUnavailable: 0, wantStops: 0},
		{name: "one unavailable frees capacity", maxUnavailable: 1, wantStops: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			atom := testAtom()
			store, runtime := newMemoryStore(atom), newFakeRuntime()
			c := newTestController(store, runtime)
			c.nodeProvider = func() (scheduler.Node, error) {
				return scheduler.Node{ID: localNodeID, OperatingSystem: "linux", Architecture: "amd64", Online: true,
					Runtimes: []domain.RuntimeKind{domain.RuntimeNative}, Capacity: atom.Spec.Resources,
					IsolationClasses: []domain.IsolationClass{domain.IsolationTrusted}}, nil
			}
			if err := c.ReconcileOnce(context.Background()); err != nil {
				t.Fatal(err)
			}
			updated := store.atom()
			updated.Spec.Artifact = "/bin/new-backend"
			updated.Spec.Deployment = domain.DeploymentPolicy{Strategy: "rolling", MaxUnavailable: test.maxUnavailable}
			updated.Metadata.Generation++
			updated.Metadata.ResourceVersion++
			store.mu.Lock()
			store.atoms[updated.Metadata.ID] = updated
			store.mu.Unlock()

			if err := c.ReconcileOnce(context.Background()); err != nil {
				t.Fatal(err)
			}
			starts, stops, _ := runtime.counts()
			if starts != 1 || stops != test.wantStops {
				t.Fatalf("capacity-boundary rollout starts/stops = %d/%d, want 1/%d", starts, stops, test.wantStops)
			}
			if test.wantStops == 0 {
				oldStatus, err := runtime.Inspect(context.Background(), adapter.Handle{Runtime: domain.RuntimeNative, ID: "process-1"})
				if err != nil || oldStatus.State != adapter.ProcessRunning {
					t.Fatalf("max_unavailable=0 must preserve the old replica: status=%#v err=%v", oldStatus, err)
				}
			} else if c.totalInstances() != 0 {
				t.Fatalf("max_unavailable=1 did not reclaim capacity; tracked processes=%d", c.totalInstances())
			}
			if test.maxUnavailable == 1 {
				if err := c.ReconcileOnce(context.Background()); err != nil {
					t.Fatal(err)
				}
				starts, _, _ = runtime.counts()
				if starts != 2 {
					t.Fatalf("replacement did not start after capacity was reclaimed: starts=%d", starts)
				}
			}
		})
	}
}

func capacityBoundRollingDeployment(t *testing.T, rollbackOnFailure bool) (*memoryStore, *fakeRuntime, *Controller) {
	t.Helper()
	atom := testAtom()
	store, runtime := newMemoryStore(atom), newFakeRuntime()
	c := newTestController(store, runtime)
	c.nodeProvider = func() (scheduler.Node, error) {
		return scheduler.Node{ID: localNodeID, OperatingSystem: "linux", Architecture: "amd64", Online: true,
			Runtimes: []domain.RuntimeKind{domain.RuntimeNative}, Capacity: atom.Spec.Resources,
			IsolationClasses: []domain.IsolationClass{domain.IsolationTrusted}}, nil
	}
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	updated := store.atom()
	updated.Spec.Artifact = "/bin/new-backend"
	updated.Spec.Deployment = domain.DeploymentPolicy{Strategy: "rolling", MaxUnavailable: 1, RollbackOnFailure: rollbackOnFailure}
	updated.Metadata.Generation++
	updated.Metadata.ResourceVersion++
	updated.Status.ObservedGeneration = 0
	store.setDesiredRevision(updated)
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	starts, stops, _ := runtime.counts()
	if starts != 1 || stops != 1 || c.totalInstances() != 0 {
		t.Fatalf("capacity reclamation starts/stops/tracked=%d/%d/%d; want 1/1/0", starts, stops, c.totalInstances())
	}
	return store, runtime, c
}

func TestCapacityReclaimedRollingFailureStaysFailedAfterRestart(t *testing.T) {
	store, runtime, c := capacityBoundRollingDeployment(t, false)
	runtime.prepareErr = errors.New("replacement preparation failed")
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	failed := store.atom()
	if failed.Status.Phase != domain.PhaseFailed || failed.Status.Rollout == nil || failed.Status.Rollout.Phase != "Failed" || failed.Status.Rollout.OldReplicas != 0 {
		t.Fatalf("capacity-reclaimed failure did not persist a terminal rollout status: %#v", failed.Status)
	}
	startsBeforeRestart := runtime.prepares
	restartedRuntime := newFakeRuntime()
	restarted := newTestController(store, restartedRuntime)
	restarted.nodeProvider = c.nodeProvider
	if err := restarted.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if restartedRuntime.prepares != 0 || store.atom().Status.Rollout == nil || store.atom().Status.Rollout.Phase != "Failed" || runtime.prepares != startsBeforeRestart {
		t.Fatalf("failed rolling replacement retried after restart: old prepares=%d new prepares=%d status=%#v", runtime.prepares, restartedRuntime.prepares, store.atom().Status)
	}
}

func TestCapacityReclaimedRollingFailureRollsBackAndRestartsPriorRevision(t *testing.T) {
	store, runtime, c := capacityBoundRollingDeployment(t, true)
	runtime.prepareErr = errors.New("replacement preparation failed")
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	rolledBack := store.atom()
	if rolledBack.Metadata.Generation != 3 || rolledBack.Spec.Artifact != "/bin/echo" {
		t.Fatalf("rolling failure after reclaim did not restore prior revision: %#v", rolledBack)
	}
	revision, err := store.GetRevision(context.Background(), rolledBack.Metadata.ID, 3)
	if err != nil || revision.RollbackTarget != 1 {
		t.Fatalf("rollback revision=%#v err=%v", revision, err)
	}
	restartedRuntime := newFakeRuntime()
	restarted := newTestController(store, restartedRuntime)
	restarted.nodeProvider = c.nodeProvider
	if err := restarted.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	ready := store.atom()
	if ready.Metadata.Generation != 3 || ready.Status.Phase != domain.PhaseReady || restartedRuntime.preparedSpec.Artifact != "/bin/echo" {
		t.Fatalf("restored rolling revision did not recover: atom=%#v spec=%#v", ready, restartedRuntime.preparedSpec)
	}
}

func TestRecoveredPreviousGenerationIsProbedBeforeCapacityReclaim(t *testing.T) {
	var probes atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		probes.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	atom := testAtom()
	atom.Spec.Health = domain.HealthCheck{Kind: "http", Target: server.URL, Interval: time.Hour, Timeout: 100 * time.Millisecond, FailureThreshold: 1}
	store := newMemoryStore(atom)
	updated := store.atom()
	updated.Metadata.Generation = 2
	updated.Metadata.ResourceVersion = 2
	updated.Spec.Artifact = "/bin/new-backend"
	updated.Spec.Deployment = domain.DeploymentPolicy{Strategy: "rolling", MaxUnavailable: 1}
	updated.Status.Phase = domain.PhaseRunning
	updated.Status.ObservedGeneration = 2
	updated.Status.Rollout = &domain.RolloutStatus{PreviousGeneration: 1, TargetGeneration: 2, DesiredReplicas: 1, Phase: "Progressing", UpdatedAt: time.Now().UTC()}
	store.setDesiredRevision(updated)
	oldHandle := adapter.Handle{Runtime: domain.RuntimeNative, ID: "recovered-old"}
	runtime := &recoveringFakeRuntime{fakeRuntime: newFakeRuntime(), recovered: []adapter.RecoveredProcess{{
		Runtime: domain.RuntimeNative,
		Owner:   adapter.WorkloadIdentity{AtomID: atom.Metadata.ID, Generation: 1, Replica: 0},
		Handle:  oldHandle,
		Status:  adapter.ProcessStatus{ID: oldHandle.ID, State: adapter.ProcessRunning, StartedAt: time.Now().Add(-time.Minute)},
	}}}
	runtime.processes[oldHandle.ID] = adapter.ProcessStatus{ID: oldHandle.ID, State: adapter.ProcessRunning, StartedAt: time.Now().Add(-time.Minute)}
	c := newTestController(store, runtime)
	c.nodeProvider = func() (scheduler.Node, error) {
		return scheduler.Node{ID: localNodeID, OperatingSystem: "linux", Architecture: "amd64", Online: true,
			Runtimes: []domain.RuntimeKind{domain.RuntimeNative}, Capacity: atom.Spec.Resources,
			IsolationClasses: []domain.IsolationClass{domain.IsolationTrusted}}, nil
	}
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	starts, stops, _ := runtime.counts()
	if probes.Load() != 1 || starts != 0 || stops != 1 {
		t.Fatalf("recovered old process should be probed before reclaim: probes=%d starts=%d stops=%d", probes.Load(), starts, stops)
	}
	if got := store.atom().Status.Reason; got != "RolloutCapacityReclaimed" {
		t.Fatalf("rollout status reason = %q, want RolloutCapacityReclaimed", got)
	}
}

func TestRollingReplacementFailureKeepsOldGenerationRunning(t *testing.T) {
	atom := testAtom()
	store, runtime := newMemoryStore(atom), newFakeRuntime()
	c := newTestController(store, runtime)
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	updated := store.atom()
	updated.Spec.Artifact = "/bin/new-backend"
	updated.Spec.Deployment.Strategy = "rolling"
	updated.Metadata.Generation++
	updated.Metadata.ResourceVersion++
	store.mu.Lock()
	store.atoms[updated.Metadata.ID] = updated
	store.mu.Unlock()
	runtime.prepareErr = errors.New("replacement preparation failed")
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	persisted := store.atom()
	if persisted.Status.Rollout == nil || persisted.Status.Rollout.Phase != "Failed" || persisted.Status.Rollout.Reason != "PrepareFailed" || persisted.Status.Rollout.OldReplicas != 1 || persisted.Status.Rollout.ReadyReplicas != 0 {
		t.Fatalf("replacement failure was not durably recorded while preserving old readiness: %#v", persisted.Status)
	}
	oldStatus, err := runtime.Inspect(context.Background(), adapter.Handle{Runtime: domain.RuntimeNative, ID: "process-1"})
	if err != nil || oldStatus.State != adapter.ProcessRunning {
		t.Fatalf("old generation should remain running after replacement failure: status=%#v err=%v", oldStatus, err)
	}
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	starts, stops, _ := runtime.counts()
	if starts != 1 || stops != 0 {
		t.Fatalf("failed rollout retried or stopped the old generation unexpectedly: starts=%d stops=%d", starts, stops)
	}
}

func TestAutomaticRollbackRestoresPreviousRevisionAndStartsIt(t *testing.T) {
	atom := testAtom()
	atom.Spec.Deployment.RollbackOnFailure = true
	store, runtime := newMemoryStore(atom), newFakeRuntime()
	c := newTestController(store, runtime)
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	failedDeployment := store.atom()
	failedDeployment.Spec.Artifact = "/bin/failing-backend"
	failedDeployment.Metadata.Generation++
	failedDeployment.Metadata.ResourceVersion++
	failedDeployment.Status.ObservedGeneration = 0
	store.setDesiredRevision(failedDeployment)
	runtime.prepareErr = errors.New("replacement preparation failed")
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	rolledBack := store.atom()
	rollbackRevision, err := store.GetRevision(context.Background(), atom.Metadata.ID, rolledBack.Metadata.Generation)
	if err != nil {
		t.Fatal(err)
	}
	if rolledBack.Metadata.Generation != 3 || rolledBack.Spec.Artifact != atom.Spec.Artifact || rollbackRevision.RollbackTarget != 1 || rolledBack.Status.ObservedGeneration != 0 {
		t.Fatalf("failed deployment was not transactionally rolled back to revision 1: atom=%#v revision=%#v", rolledBack, rollbackRevision)
	}
	runtime.prepareErr = nil
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	ready := store.atom()
	if ready.Metadata.Generation != 3 || ready.Status.Phase != domain.PhaseReady || ready.Status.ObservedGeneration != 3 {
		t.Fatalf("restored revision did not reconcile to ready: %#v", ready)
	}
	if runtime.preparedSpec.Artifact != atom.Spec.Artifact {
		t.Fatalf("controller prepared %q after rollback, want prior artifact %q", runtime.preparedSpec.Artifact, atom.Spec.Artifact)
	}
}

func TestAutomaticRollbackDoesNotLoopOnRestoredRevisionFailure(t *testing.T) {
	atom := testAtom()
	atom.Spec.Deployment.RollbackOnFailure = true
	store, runtime := newMemoryStore(atom), newFakeRuntime()
	c := newTestController(store, runtime)
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	failedDeployment := store.atom()
	failedDeployment.Spec.Artifact = "/bin/failing-backend"
	failedDeployment.Metadata.Generation++
	failedDeployment.Metadata.ResourceVersion++
	failedDeployment.Status.ObservedGeneration = 0
	store.setDesiredRevision(failedDeployment)
	runtime.prepareErr = errors.New("replacement preparation failed")
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if store.atom().Metadata.Generation != 3 {
		t.Fatalf("first failure did not create one rollback revision: %#v", store.atom().Metadata)
	}
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	current := store.atom()
	if current.Metadata.Generation != 3 || current.Status.Phase != domain.PhaseFailed {
		t.Fatalf("failure of the restored revision caused a rollback loop: %#v", current)
	}
	if len(store.revisions[current.Metadata.ID]) != 3 {
		t.Fatalf("automatic rollback appended more than one restore revision: %d", len(store.revisions[current.Metadata.ID]))
	}
}

func TestAutomaticRollbackUsesTransactionalStateStoreAndAudit(t *testing.T) {
	ctx := context.Background()
	store, err := state.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	atomSpec := testAtom().Spec
	atomSpec.Deployment.RollbackOnFailure = true
	atom, err := store.CreateAtom(ctx, domain.Atom{Metadata: domain.ObjectMeta{ID: "auto-rollback-live", Namespace: "apps", Name: atomSpec.Name}, Spec: atomSpec})
	if err != nil {
		t.Fatal(err)
	}
	runtime := newFakeRuntime()
	c := newTestController(store, runtime)
	if err := c.ReconcileOnce(ctx); err != nil {
		t.Fatal(err)
	}
	atom, err = store.GetAtom(ctx, atom.Metadata.ID)
	if err != nil {
		t.Fatal(err)
	}
	failedSpec := atom.Spec
	failedSpec.Artifact = "/bin/failing-backend"
	if _, err := store.UpdateSpec(ctx, atom.Metadata.ID, atom.Metadata.Generation, atom.Metadata.ResourceVersion, failedSpec); err != nil {
		t.Fatal(err)
	}
	runtime.prepareErr = errors.New("injected preparation failure")
	if err := c.ReconcileOnce(ctx); err != nil {
		t.Fatal(err)
	}
	rolledBack, err := store.GetAtom(ctx, atom.Metadata.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rolledBack.Metadata.Generation != 3 || rolledBack.Spec.Artifact != atomSpec.Artifact || rolledBack.Status.ObservedGeneration != 0 {
		t.Fatalf("transactional rollback did not restore the prior spec: %#v", rolledBack)
	}
	revision, err := store.GetRevision(ctx, atom.Metadata.ID, 3)
	if err != nil || revision.RollbackTarget != 1 {
		t.Fatalf("rollback revision=%#v err=%v", revision, err)
	}
	events, err := store.ListAuditEvents(ctx, atom.Metadata.ID, 10, 0)
	if err != nil || len(events) != 1 || events[0].ActorID != "system:atomik-auto-rollback" || events[0].Action != state.AuditActionRollback || events[0].RollbackTarget != 1 {
		t.Fatalf("automatic rollback audit=%#v err=%v", events, err)
	}
	runtime.prepareErr = nil
	if err := c.ReconcileOnce(ctx); err != nil {
		t.Fatal(err)
	}
	ready, err := store.GetAtom(ctx, atom.Metadata.ID)
	if err != nil || ready.Status.Phase != domain.PhaseReady || ready.Status.ObservedGeneration != 3 {
		t.Fatalf("prior revision was not relaunched successfully: status=%#v err=%v", ready.Status, err)
	}
}

func TestAutomaticRollbackRefusesCorruptPreviousRevision(t *testing.T) {
	atom := testAtom()
	atom.Spec.Deployment.RollbackOnFailure = true
	store, runtime := newMemoryStore(atom), newFakeRuntime()
	c := newTestController(store, runtime)
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	failedDeployment := store.atom()
	failedDeployment.Spec.Artifact = "/bin/failing-backend"
	failedDeployment.Metadata.Generation++
	failedDeployment.Metadata.ResourceVersion++
	failedDeployment.Status.ObservedGeneration = 0
	store.setDesiredRevision(failedDeployment)
	store.mu.Lock()
	previous := store.revisions[atom.Metadata.ID][1]
	previous.Digest = "sha256:corrupt"
	store.revisions[atom.Metadata.ID][1] = previous
	store.mu.Unlock()
	runtime.prepareErr = errors.New("replacement preparation failed")
	if err := c.ReconcileOnce(context.Background()); err == nil {
		t.Fatal("automatic rollback succeeded with a corrupt prior revision")
	}
	current := store.atom()
	if current.Metadata.Generation != 2 || current.Status.Phase != domain.PhaseFailed || len(store.revisions[current.Metadata.ID]) != 2 {
		t.Fatalf("corrupt prior revision mutated desired deployment: atom=%#v revisions=%d", current, len(store.revisions[current.Metadata.ID]))
	}
}

func TestUpdateStatusPersistsRolloutOnlyChanges(t *testing.T) {
	store := newMemoryStore(testAtom())
	c := newTestController(store, newFakeRuntime())
	atom := store.atom()
	first := &domain.RolloutStatus{PreviousGeneration: 1, TargetGeneration: 2, DesiredReplicas: 1, Phase: "Progressing", UpdatedAt: time.Now().UTC()}
	if err := c.updateStatusWithRollout(context.Background(), &atom, domain.PhasePending, "RolloutSchedulingPending", "waiting for capacity", 0, 0, first); err != nil {
		t.Fatal(err)
	}
	resourceVersion := atom.Metadata.ResourceVersion
	second := *first
	second.UpdatedReplicas = 1
	second.UpdatedAt = second.UpdatedAt.Add(time.Second)
	if err := c.updateStatusWithRollout(context.Background(), &atom, domain.PhasePending, "RolloutSchedulingPending", "waiting for capacity", 0, 0, &second); err != nil {
		t.Fatal(err)
	}
	persisted := store.atom()
	if atom.Metadata.ResourceVersion != resourceVersion+1 || persisted.Status.Rollout == nil || persisted.Status.Rollout.UpdatedReplicas != 1 || !persisted.Status.Rollout.UpdatedAt.Equal(second.UpdatedAt) {
		t.Fatalf("rollout-only status update was skipped: version=%d status=%#v", atom.Metadata.ResourceVersion, persisted.Status.Rollout)
	}
	stableVersion := atom.Metadata.ResourceVersion
	second.UpdatedAt = second.UpdatedAt.Add(time.Minute)
	if err := c.updateStatusWithRollout(context.Background(), &atom, domain.PhasePending, "RolloutSchedulingPending", "waiting for capacity", 0, 0, &second); err != nil {
		t.Fatal(err)
	}
	if atom.Metadata.ResourceVersion != stableVersion || !atom.Status.Rollout.UpdatedAt.Equal(persisted.Status.Rollout.UpdatedAt) {
		t.Fatalf("unchanged rollout state churned resource version or timestamp: atom=%#v", atom.Status.Rollout)
	}
}

func TestControllerResumesRollingUpdateAfterRestartAndLoadsPriorRevision(t *testing.T) {
	atom := testAtom()
	store := newMemoryStore(atom)
	current := store.atom()
	current.Spec.Artifact = "/bin/new-backend"
	current.Spec.Deployment.Strategy = "rolling"
	current.Metadata.Generation = 2
	current.Metadata.ResourceVersion = 2
	current.Status.Phase = domain.PhaseRunning
	current.Status.ObservedGeneration = 2
	current.Status.Rollout = &domain.RolloutStatus{PreviousGeneration: 1, TargetGeneration: 2, DesiredReplicas: 1, UpdatedReplicas: 1, OldReplicas: 1, Phase: "Progressing", UpdatedAt: time.Now().UTC()}
	store.mu.Lock()
	store.atoms[current.Metadata.ID] = current
	store.mu.Unlock()

	startedAt := time.Now().Add(-time.Second)
	oldHandle := adapter.Handle{Runtime: domain.RuntimeNative, ID: "old-generation-process"}
	newHandle := adapter.Handle{Runtime: domain.RuntimeNative, ID: "new-generation-process"}
	runtime := &recoveringFakeRuntime{fakeRuntime: newFakeRuntime(), recovered: []adapter.RecoveredProcess{
		{Runtime: domain.RuntimeNative, Owner: adapter.WorkloadIdentity{AtomID: current.Metadata.ID, Generation: 1, Replica: 0}, Handle: oldHandle, Status: adapter.ProcessStatus{ID: oldHandle.ID, State: adapter.ProcessRunning, StartedAt: startedAt}},
		{Runtime: domain.RuntimeNative, Owner: adapter.WorkloadIdentity{AtomID: current.Metadata.ID, Generation: 2, Replica: 0}, Handle: newHandle, Status: adapter.ProcessStatus{ID: newHandle.ID, State: adapter.ProcessRunning, StartedAt: startedAt}},
	}}
	runtime.processes[oldHandle.ID] = adapter.ProcessStatus{ID: oldHandle.ID, State: adapter.ProcessRunning, StartedAt: startedAt}
	runtime.processes[newHandle.ID] = adapter.ProcessStatus{ID: newHandle.ID, State: adapter.ProcessRunning, StartedAt: startedAt}
	c := newTestController(store, runtime)
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	finished := store.atom()
	if finished.Status.Rollout == nil || finished.Status.Rollout.Phase != "Complete" || finished.Status.Rollout.OldReplicas != 0 || finished.Status.ReadyReplicas != 1 {
		t.Fatalf("restart did not complete the recovered rollout: %#v", finished.Status)
	}
	starts, stops, cleanups := runtime.counts()
	if starts != 0 || stops != 1 || cleanups != 1 {
		t.Fatalf("recovered previous generation was not stopped and cleaned: starts=%d stops=%d cleanups=%d", starts, stops, cleanups)
	}
	currentStatus, err := runtime.Inspect(context.Background(), newHandle)
	if err != nil || currentStatus.State != adapter.ProcessRunning {
		t.Fatalf("target generation did not remain running: status=%#v err=%v", currentStatus, err)
	}
}

func (r *fakeRuntime) Start(_ context.Context, _ adapter.Prepared) (adapter.Handle, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.starts++
	if r.starts <= r.startFailures {
		return adapter.Handle{}, errors.New("temporary process table exhaustion")
	}
	id := fmt.Sprintf("process-%d", r.starts)
	r.processes[id] = adapter.ProcessStatus{ID: id, PID: r.starts, State: adapter.ProcessRunning, StartedAt: time.Now().UTC()}
	if r.startOutput.Limit > 0 {
		r.logs[id] = r.startOutput
	} else {
		r.logs[id] = adapter.LogOutput{Stdout: "out", Stderr: "err", Limit: 32}
	}
	return adapter.Handle{Runtime: domain.RuntimeNative, ID: id}, nil
}

func (r *fakeRuntime) StartOwned(ctx context.Context, prepared adapter.Prepared, _ adapter.WorkloadIdentity) (adapter.Handle, error) {
	return r.Start(ctx, prepared)
}

func (*fakeRuntime) Recover(context.Context) ([]adapter.RecoveredProcess, error) { return nil, nil }

func (r *fakeRuntime) Inspect(_ context.Context, handle adapter.Handle) (adapter.ProcessStatus, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	status, ok := r.processes[handle.ID]
	if !ok {
		return adapter.ProcessStatus{}, native.ErrUnknownHandle
	}
	return status, nil
}

func (r *fakeRuntime) Logs(_ context.Context, handle adapter.Handle) (adapter.LogOutput, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	logs, ok := r.logs[handle.ID]
	if !ok {
		return adapter.LogOutput{}, native.ErrUnknownHandle
	}
	return logs, nil
}

func (r *fakeRuntime) Stop(_ context.Context, handle adapter.Handle, _ time.Duration) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	status, ok := r.processes[handle.ID]
	if !ok {
		return native.ErrUnknownHandle
	}
	status.State = adapter.ProcessExited
	code := 0
	status.ExitCode = &code
	status.FinishedAt = time.Now().UTC()
	r.processes[handle.ID] = status
	r.stops++
	return nil
}

func (r *fakeRuntime) Cleanup(_ context.Context, handle adapter.Handle) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	status, ok := r.processes[handle.ID]
	if !ok {
		return native.ErrUnknownHandle
	}
	if status.State != adapter.ProcessExited {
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
	status.State = adapter.ProcessExited
	status.ExitCode = &code
	status.FinishedAt = time.Now().UTC()
	r.processes[id] = status
}

func (r *fakeRuntime) counts() (starts, stops, cleanups int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.starts, r.stops, r.cleanups
}

type fakeOCIRuntime struct {
	starts   int
	owner    oci.OwnerIdentity
	prepared domain.AtomSpec
}

type fakeNativeAdapter struct{ starts int }

func (*fakeNativeAdapter) Prepare(context.Context, domain.AtomSpec) (native.Prepared, error) {
	return native.Prepared{}, nil
}
func (r *fakeNativeAdapter) Start(context.Context, native.Prepared) (native.Handle, error) {
	r.starts++
	return native.Handle{ID: "native-unowned"}, nil
}
func (r *fakeNativeAdapter) StartOwned(_ context.Context, _ native.Prepared, _ native.WorkloadIdentity) (native.Handle, error) {
	r.starts++
	return native.Handle{ID: "native-owned"}, nil
}
func (*fakeNativeAdapter) Inspect(context.Context, native.Handle) (native.ProcessStatus, error) {
	return native.ProcessStatus{State: native.ProcessRunning}, nil
}
func (*fakeNativeAdapter) Logs(context.Context, native.Handle) (native.LogOutput, error) {
	return native.LogOutput{}, nil
}
func (*fakeNativeAdapter) Stop(context.Context, native.Handle, time.Duration) error { return nil }
func (*fakeNativeAdapter) Cleanup(context.Context, native.Handle) error             { return nil }
func (*fakeNativeAdapter) Recover(context.Context) ([]native.RecoveredProcess, error) {
	return nil, nil
}

func (r *fakeOCIRuntime) Prepare(_ context.Context, spec domain.AtomSpec) (oci.Prepared, error) {
	r.prepared = spec
	return oci.Prepared{}, nil
}
func (*fakeOCIRuntime) Start(context.Context, oci.Prepared) (oci.Handle, error) {
	return oci.Handle{ID: "oci-unowned"}, nil
}
func (r *fakeOCIRuntime) StartOwned(_ context.Context, _ oci.Prepared, owner oci.OwnerIdentity) (oci.Handle, error) {
	r.starts++
	r.owner = owner
	return oci.Handle{ID: "oci-owned"}, nil
}
func (*fakeOCIRuntime) Inspect(_ context.Context, handle oci.Handle) (oci.ProcessStatus, error) {
	return oci.ProcessStatus{ID: handle.ID, State: oci.ProcessRunning}, nil
}
func (*fakeOCIRuntime) Logs(context.Context, oci.Handle) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader("oci output")), nil
}
func (*fakeOCIRuntime) Stop(context.Context, oci.Handle, time.Duration) error { return nil }
func (*fakeOCIRuntime) Cleanup(context.Context, oci.Handle) error             { return nil }
func (*fakeOCIRuntime) Recover(context.Context) ([]oci.RecoveredContainer, error) {
	return nil, nil
}

func TestControllerUsesRuntimeNeutralAdapterForOCIWorkloads(t *testing.T) {
	atom := testAtom()
	atom.Spec.Runtime = domain.RuntimeOCI
	atom.Spec.Security.Isolation = domain.IsolationRestricted
	atom.Spec.Volumes = []domain.VolumeClaim{{Name: "data", MountPath: "/var/lib/app"}}
	store := newMemoryStore(atom)
	nativeRuntime, ociRuntime := &fakeNativeAdapter{}, &fakeOCIRuntime{}
	registry, err := adapter.New(nativeRuntime, ociRuntime)
	if err != nil {
		t.Fatal(err)
	}
	c := newTestController(store, registry)
	c.nodeProvider = func() (scheduler.Node, error) {
		return scheduler.Node{ID: localNodeID, OperatingSystem: "linux", Architecture: "amd64", Online: true,
			Runtimes: []domain.RuntimeKind{domain.RuntimeNative, domain.RuntimeOCI}, Capacity: domain.ResourceRequest{CPUMilli: 10000, MemoryBytes: 1 << 30, PIDs: 4096},
			IsolationClasses: []domain.IsolationClass{domain.IsolationTrusted, domain.IsolationRestricted}}, nil
	}
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := store.atom().Status.Phase; got != domain.PhaseReady {
		t.Fatalf("OCI workload phase=%s want Ready", got)
	}
	if ociRuntime.starts != 1 || nativeRuntime.starts != 0 || ociRuntime.owner.AtomID != atom.Metadata.ID || ociRuntime.owner.Generation != store.atom().Metadata.Generation {
		t.Fatalf("runtime dispatch: OCI=%#v native=%#v", ociRuntime, nativeRuntime)
	}
	if ociRuntime.prepared.RuntimeOwnerID != atom.Metadata.ID {
		t.Fatalf("controller did not pass stable atom ID for volume identity: prepared=%q atom=%q", ociRuntime.prepared.RuntimeOwnerID, atom.Metadata.ID)
	}
}

func TestControllerSchedulesOnlyConfiguredRuntimeAdapters(t *testing.T) {
	nativeOnly, err := adapter.New(&fakeNativeAdapter{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller := New(newMemoryStore(testAtom()), nativeOnly)
	node, err := controller.nodeProvider()
	if err != nil {
		t.Fatal(err)
	}
	if containsRuntime(node.Runtimes, domain.RuntimeOCI) {
		t.Fatalf("native-only controller advertised OCI: %#v", node.Runtimes)
	}

	withOCI, err := adapter.New(&fakeNativeAdapter{}, &fakeOCIRuntime{})
	if err != nil {
		t.Fatal(err)
	}
	controller = New(newMemoryStore(testAtom()), withOCI)
	node, err = controller.nodeProvider()
	if err != nil {
		t.Fatal(err)
	}
	if !containsRuntime(node.Runtimes, domain.RuntimeOCI) || !containsIsolation(node.IsolationClasses, domain.IsolationRestricted) {
		t.Fatalf("configured OCI adapter was not schedulable: %#v", node)
	}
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
	if len(snapshots) != 1 || snapshots[0].Status.State != adapter.ProcessRunning || snapshots[0].Logs.Limit != 32 {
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
		if w := c.workloads["atom-1"][1]; w != nil {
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
	delete(c.workloads["atom-1"][1].nextAttempt, 0)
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
	if len(c.workloads[atom.Metadata.ID][1].instances) != 0 || c.workloads[atom.Metadata.ID][1].nextAttempt[0].IsZero() {
		t.Fatal("unhealthy process was not removed and placed in restart backoff")
	}
	response.Store(http.StatusNoContent)
	c.workloads[atom.Metadata.ID][1].nextAttempt[0] = time.Time{}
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
	c.workloads[atom.Metadata.ID][1].nextAttempt[0] = time.Time{}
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
	runtime := &recoveringFakeRuntime{fakeRuntime: newFakeRuntime(), recovered: []adapter.RecoveredProcess{{
		Owner:  adapter.WorkloadIdentity{AtomID: atom.Metadata.ID, Generation: atom.Metadata.Generation, Replica: 0},
		Handle: adapter.Handle{Runtime: domain.RuntimeNative, ID: "orphan-handle"}, Unknown: "PID start time did not match",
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

type fakeWASMControllerRuntime struct {
	starts int
}

func (*fakeWASMControllerRuntime) Available(kind domain.RuntimeKind) bool {
	return kind == domain.RuntimeWASM
}
func (*fakeWASMControllerRuntime) Prepare(context.Context, domain.AtomSpec) (adapter.Prepared, error) {
	return adapter.Prepared{}, nil
}
func (r *fakeWASMControllerRuntime) Start(context.Context, adapter.Prepared) (adapter.Handle, error) {
	r.starts++
	return adapter.Handle{Runtime: domain.RuntimeWASM, ID: fmt.Sprintf("guest-%d", r.starts)}, nil
}
func (r *fakeWASMControllerRuntime) StartOwned(ctx context.Context, prepared adapter.Prepared, _ adapter.WorkloadIdentity) (adapter.Handle, error) {
	return r.Start(ctx, prepared)
}
func (*fakeWASMControllerRuntime) Inspect(_ context.Context, handle adapter.Handle) (adapter.ProcessStatus, error) {
	return adapter.ProcessStatus{ID: handle.ID, State: adapter.ProcessRunning}, nil
}
func (*fakeWASMControllerRuntime) Logs(context.Context, adapter.Handle) (adapter.LogOutput, error) {
	return adapter.LogOutput{Limit: adapter.MaxLogBytes}, nil
}
func (*fakeWASMControllerRuntime) Stop(context.Context, adapter.Handle, time.Duration) error {
	return nil
}
func (*fakeWASMControllerRuntime) Cleanup(context.Context, adapter.Handle) error { return nil }
func (*fakeWASMControllerRuntime) Recover(context.Context) ([]adapter.RecoveredProcess, error) {
	return nil, nil
}

func TestActiveWASMDesiredStateRestartsAfterDaemonRestart(t *testing.T) {
	atom := testAtom()
	atom.Spec.Runtime = domain.RuntimeWASM
	atom.Spec.Resources.Limits = &domain.ResourceLimits{MemoryBytes: 16 << 20}
	atom.Status.Phase = domain.PhaseFailed
	atom.Status.Reason = "RuntimeStateUnknown"
	atom.Status.Conditions = []domain.Condition{{Type: "RuntimeStateUnknown", Status: "True", Reason: "ProcessIdentityUnavailable", Message: "legacy in-process runtime status"}}
	atom.Status.ObservedGeneration = atom.Metadata.Generation
	store := newMemoryStore(atom)
	runtime := &fakeWASMControllerRuntime{}
	c := New(store, runtime)
	c.nodeProvider = func() (scheduler.Node, error) {
		return scheduler.Node{ID: localNodeID, OperatingSystem: "linux", Architecture: "amd64", Online: true,
			Runtimes: []domain.RuntimeKind{domain.RuntimeWASM}, Capacity: domain.ResourceRequest{CPUMilli: 10000, MemoryBytes: 1 << 30, PIDs: 4096},
			IsolationClasses: []domain.IsolationClass{domain.IsolationTrusted}}, nil
	}
	if err := c.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := store.atom().Status
	if runtime.starts != 1 || got.Phase != domain.PhaseReady || got.Reason == "RuntimeStateUnknown" {
		t.Fatalf("daemon restart did not safely restart the in-process WASM guest: starts=%d status=%#v", runtime.starts, got)
	}
}

func TestControllerAdvertisesConfiguredWASMRuntimeToLocalScheduler(t *testing.T) {
	c := New(nil, &fakeWASMControllerRuntime{})
	node, err := c.nodeProvider()
	if err != nil {
		t.Fatal(err)
	}
	if !containsRuntime(node.Runtimes, domain.RuntimeWASM) {
		t.Fatalf("configured WASM runtime is missing from local scheduler capabilities: %#v", node.Runtimes)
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
	runtime.logs["process-1"] = adapter.LogOutput{Stdout: strings.Repeat("a", 128), Stderr: strings.Repeat("b", 128), Limit: 256}
	runtime.logs["process-2"] = adapter.LogOutput{Stdout: strings.Repeat("c", 2*MaxLogTailBytes), Stderr: strings.Repeat("d", 2*MaxLogTailBytes), Limit: 2 * MaxLogTailBytes}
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

func TestLocalNodeWithOCIAdvertisesRestrictedContainerRuntime(t *testing.T) {
	node, err := localNodeWithOCI()
	if err != nil {
		t.Fatal(err)
	}
	if !containsRuntime(node.Runtimes, domain.RuntimeOCI) || !containsIsolation(node.IsolationClasses, domain.IsolationRestricted) {
		t.Fatalf("OCI runtime or isolation missing from standalone node: %#v", node)
	}
}

func containsRuntime(values []domain.RuntimeKind, wanted domain.RuntimeKind) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func containsIsolation(values []domain.IsolationClass, wanted domain.IsolationClass) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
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
