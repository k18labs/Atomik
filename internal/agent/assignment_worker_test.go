package agent

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/artifact"
	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/network"
	"github.com/k18labs/atomik/internal/runtime/native"
	"github.com/k18labs/atomik/internal/state"
)

type workerControl struct {
	items               []AssignmentEnvelope
	order               []string
	listErr             error
	listCalls           int
	ackErr              error
	startingErr         error
	startedErr          error
	renewErr            error
	stopErrs            int
	recoveryDecisionErr error
	recoveryDecisions   []state.AgentRecoveryDecision
	stopped             int
	renewed             int
	acknowledge         int
	starting            int
	started             int
	stopAfterAck        bool
}

func TestAssignmentProviderEnrollmentIsIntentScoped(t *testing.T) {
	plain := domain.AtomSpec{}
	if assignmentUsesBondNetwork(plain, true) {
		t.Fatal("provider availability alone must not enroll an ordinary assignment")
	}
	for _, spec := range []domain.AtomSpec{
		{Network: domain.NetworkRequirement{Provider: "atomik/linux-v1"}},
		{Network: domain.NetworkRequirement{Required: true, Provider: "atomik/linux-v1"}},
		{Network: domain.NetworkRequirement{Bonds: []domain.Bond{{Protocol: "tcp"}}}},
	} {
		if !assignmentUsesBondNetwork(spec, true) {
			t.Fatalf("explicit provider/Bond intent did not enable endpoint enrollment: %#v", spec.Network)
		}
		if assignmentUsesBondNetwork(spec, false) {
			t.Fatalf("unavailable provider enabled endpoint enrollment: %#v", spec.Network)
		}
	}
}

func TestProviderOnlyAssignmentFailsClosedWhenProviderUnavailable(t *testing.T) {
	spec := domain.AtomSpec{Network: domain.NetworkRequirement{Provider: network.SupportedBondProviderVersion}}
	worker := &AssignmentWorker{}
	err := worker.startProposal(context.Background(), state.AssignmentRecord{}, spec, false, 0)
	if !errors.Is(err, network.ErrUnavailable) {
		t.Fatalf("provider-only assignment with unavailable provider error=%v, want ErrUnavailable before launch", err)
	}
}

func privateStopJournalTestDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "agent-state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func (c *workerControl) ListAssignments(ctx context.Context, _ string) ([]AssignmentEnvelope, error) {
	c.listCalls++
	if c.listErr != nil {
		return nil, c.listErr
	}
	return append([]AssignmentEnvelope(nil), c.items...), nil
}
func (c *workerControl) AcknowledgeAssignment(context.Context, string, string, int64) error {
	c.order = append(c.order, "ack")
	c.acknowledge++
	if c.ackErr != nil {
		return c.ackErr
	}
	if len(c.items) != 0 {
		c.items[0].Assignment.State = state.AssignmentAcknowledged
		if c.stopAfterAck {
			now := time.Now().UTC()
			c.items[0].Assignment.StopRequestedAt = &now
		}
	}
	return nil
}
func (c *workerControl) MarkAssignmentStarting(context.Context, string, string, int64) error {
	c.order = append(c.order, "starting")
	c.starting++
	if c.startingErr != nil {
		return c.startingErr
	}
	if len(c.items) != 0 && c.items[0].Assignment.StopRequestedAt != nil {
		return state.ErrConflict
	}
	if len(c.items) != 0 {
		c.items[0].Assignment.State = state.AssignmentStarting
	}
	return nil
}
func (c *workerControl) MarkAssignmentStarted(context.Context, string, string, int64) error {
	c.order = append(c.order, "started")
	c.started++
	if c.startedErr != nil {
		return c.startedErr
	}
	if len(c.items) != 0 {
		c.items[0].Assignment.State = state.AssignmentRunning
	}
	return nil
}
func (c *workerControl) RenewAssignmentLease(context.Context, string, string, int64) error {
	c.renewed++
	return c.renewErr
}
func (c *workerControl) MarkAssignmentStopped(context.Context, string, string, int64) error {
	c.stopped++
	if c.stopErrs > 0 {
		c.stopErrs--
		return errors.New("control plane unavailable")
	}
	if len(c.items) != 0 {
		c.items[0].Assignment.State = state.AssignmentStopped
	}
	return nil
}

func (c *workerControl) RecordRecoveryDecision(_ context.Context, nodeID, assignmentID string, fencingEpoch int64, decision, reasonCode string) error {
	c.recoveryDecisions = append(c.recoveryDecisions, state.AgentRecoveryDecision{
		NodeID: nodeID, AssignmentID: assignmentID, FencingEpoch: fencingEpoch, Decision: decision, ReasonCode: reasonCode,
	})
	return c.recoveryDecisionErr
}

type workerRuntime struct {
	order       []string
	recovered   []native.RecoveredProcess
	status      native.ProcessStatus
	prepareErr  error
	startErr    error
	inspectErr  error
	recoverErr  error
	prepareSpec domain.AtomSpec
	owner       native.WorkloadIdentity
	stopCalls   int
	cleanupCall int
}

func (r *workerRuntime) startCalls() int {
	count := 0
	for _, event := range r.order {
		if event == "start" {
			count++
		}
	}
	return count
}

func (r *workerRuntime) Prepare(_ context.Context, spec domain.AtomSpec) (native.Prepared, error) {
	r.order = append(r.order, "prepare")
	r.prepareSpec = spec
	if _, err := os.Stat(spec.Artifact); err != nil {
		return native.Prepared{}, err
	}
	return native.Prepared{}, r.prepareErr
}
func (r *workerRuntime) StartOwned(_ context.Context, _ native.Prepared, owner native.WorkloadIdentity) (native.Handle, error) {
	r.order = append(r.order, "start")
	r.owner = owner
	if r.startErr != nil {
		return native.Handle{}, r.startErr
	}
	r.status = native.ProcessStatus{State: native.ProcessRunning}
	return native.Handle{ID: "handle-a"}, nil
}
func (r *workerRuntime) Recover(context.Context) ([]native.RecoveredProcess, error) {
	return r.recovered, r.recoverErr
}
func (r *workerRuntime) Inspect(context.Context, native.Handle) (native.ProcessStatus, error) {
	return r.status, r.inspectErr
}
func (r *workerRuntime) Stop(context.Context, native.Handle, time.Duration) error {
	r.stopCalls++
	r.status.State = native.ProcessExited
	return nil
}
func (r *workerRuntime) Cleanup(context.Context, native.Handle) error {
	r.cleanupCall++
	return nil
}

func (r *workerRuntime) PrepareInNetwork(ctx context.Context, spec domain.AtomSpec) (native.Prepared, error) {
	return r.Prepare(ctx, spec)
}
func (r *workerRuntime) StartOwnedInNetwork(ctx context.Context, prepared native.Prepared, owner native.WorkloadIdentity, _ native.NetworkLaunch) (native.Handle, error) {
	return r.StartOwned(ctx, prepared, owner)
}
func (r *workerRuntime) UpdateNetworkEvidence(context.Context, native.Handle, network.Evidence) error {
	return nil
}
func (r *workerRuntime) CheckHealth(context.Context, network.AssignmentIdentity, domain.HealthCheck, bool, []string) error {
	return nil
}

func workerFixture(t *testing.T) (*AssignmentWorker, *workerControl, *workerRuntime, state.AssignmentRecord) {
	t.Helper()
	root := t.TempDir()
	source := filepath.Join(root, "program")
	if err := os.WriteFile(source, []byte("trusted native fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := artifact.Open(filepath.Join(root, "objects"))
	if err != nil {
		t.Fatal(err)
	}
	digest, err := store.Import(source)
	if err != nil {
		t.Fatal(err)
	}
	spec := domain.AtomSpec{Runtime: domain.RuntimeNative, Artifact: "/ignored", Digest: digest, Security: domain.SecurityContract{Isolation: domain.IsolationTrusted}}
	expiry := time.Now().UTC().Add(time.Minute)
	assignment := state.AssignmentRecord{ID: "assignment-a", AtomID: "atom-a", Replica: 0, Generation: 5, FencingEpoch: 3, NodeID: "node-a", State: state.AssignmentProposed, LeaseExpiresAt: expiry}
	control := &workerControl{items: []AssignmentEnvelope{{Assignment: assignment, Spec: &spec}}}
	runtime := &workerRuntime{}
	worker, err := NewAssignmentWorker(context.Background(), "node-a", control, runtime, store)
	if err != nil {
		t.Fatal(err)
	}
	return worker, control, runtime, assignment
}

func TestAssignmentWorkerPreparesThenAcknowledgesThenStartsOwnedProcess(t *testing.T) {
	worker, control, runtime, assignment := workerFixture(t)
	if err := worker.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(runtime.order, []string{"prepare", "start"}) || !reflect.DeepEqual(control.order, []string{"ack", "starting", "started"}) {
		t.Fatalf("runtime order=%v control order=%v", runtime.order, control.order)
	}
	if runtime.prepareSpec.Digest == "" || runtime.prepareSpec.Artifact == "/ignored" || runtime.owner.AssignmentID != assignment.ID || runtime.owner.FencingEpoch != assignment.FencingEpoch {
		t.Fatalf("prepared spec or owner did not bind digest and fencing identity: spec=%#v owner=%#v", runtime.prepareSpec, runtime.owner)
	}
	if err := worker.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(runtime.order) != 2 || control.acknowledge != 1 {
		t.Fatalf("duplicate launch after poll: runtime=%v ACKs=%d", runtime.order, control.acknowledge)
	}
}

func TestAssignmentWorkerRetriesRunningConfirmationWithoutDuplicateLaunch(t *testing.T) {
	worker, control, runtime, assignment := workerFixture(t)
	control.startedErr = errors.New("control plane unavailable")
	if err := worker.Reconcile(context.Background()); err == nil {
		t.Fatal("expected running confirmation failure")
	}
	key := assignmentKey(assignment.ID, assignment.FencingEpoch)
	if runtime.startCalls() != 1 || worker.processes[key] == nil || worker.processes[key].handle.ID == "" {
		t.Fatalf("process handle was not retained after confirmation failure: starts=%d processes=%#v", runtime.startCalls(), worker.processes)
	}
	control.startedErr = nil
	if err := worker.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if runtime.startCalls() != 1 || control.started != 2 || control.items[0].Assignment.State != state.AssignmentRunning {
		t.Fatalf("running confirmation retry relaunched or failed: starts=%d confirmations=%d state=%s", runtime.startCalls(), control.started, control.items[0].Assignment.State)
	}
}

func TestAssignmentWorkerStopsRecoveredProcessWithAmbiguousRuntimeIdentity(t *testing.T) {
	worker, control, runtime, assignment := workerFixture(t)
	runtime.recovered = []native.RecoveredProcess{{
		Owner:  native.WorkloadIdentity{AssignmentID: assignment.ID, FencingEpoch: assignment.FencingEpoch},
		Handle: native.Handle{ID: "ambiguous-handle"}, Unknown: "runtime identity could not be verified",
	}}
	if err := worker.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if runtime.stopCalls != 1 || runtime.cleanupCall != 1 {
		t.Fatalf("ambiguous recovered process was not stopped and cleaned up: stops=%d cleanup=%d", runtime.stopCalls, runtime.cleanupCall)
	}
	if len(worker.processes) != 0 {
		t.Fatalf("stopped ambiguous process remained managed: %#v", worker.processes)
	}
	if len(control.recoveryDecisions) < 2 || control.recoveryDecisions[0].Decision != state.AgentRecoveryDecisionBlocked || control.recoveryDecisions[len(control.recoveryDecisions)-1].Decision != state.AgentRecoveryDecisionStopped {
		t.Fatalf("recovery audit did not record blocked then stopped: %#v", control.recoveryDecisions)
	}
}

func TestAssignmentWorkerDoesNotLaunchAfterStopWinsBeforeStartClaim(t *testing.T) {
	worker, control, runtime, _ := workerFixture(t)
	control.stopAfterAck = true
	if err := worker.Reconcile(context.Background()); err == nil {
		t.Fatal("reconcile should report the rejected launch claim")
	}
	if runtime.startCalls() != 0 || control.starting != 1 || control.started != 0 || control.stopped != 1 {
		t.Fatalf("accepted stop did not fence start: starts=%d starting=%d started=%d stopped=%d", runtime.startCalls(), control.starting, control.started, control.stopped)
	}
}

func TestAssignmentWorkerResolvesAgentLocalSecretReferenceBeforePrepare(t *testing.T) {
	worker, control, runtime, _ := workerFixture(t)
	spec := *control.items[0].Spec
	spec.SecretRefs = map[string]string{"API_TOKEN": "secret://agent-api-v1"}
	control.items[0].Spec = &spec
	worker.secretResolver = testSecretResolver(func(_ context.Context, reference string) (string, error) {
		if reference != "secret://agent-api-v1" {
			t.Fatalf("unexpected secret reference: %q", reference)
		}
		return "agent-local-secret-value", nil
	})
	if err := worker.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if runtime.prepareSpec.Environment["API_TOKEN"] != "agent-local-secret-value" || len(runtime.prepareSpec.SecretRefs) != 0 || !reflect.DeepEqual(runtime.prepareSpec.SecretEnvKeys, []string{"API_TOKEN"}) {
		t.Fatalf("agent did not pass a resolved launch-only spec to its runtime: %#v", runtime.prepareSpec)
	}
	if control.items[0].Spec.SecretRefs["API_TOKEN"] != "secret://agent-api-v1" || control.items[0].Spec.Environment["API_TOKEN"] != "" {
		t.Fatalf("agent mutated the received durable spec: %#v", control.items[0].Spec)
	}
}

type testSecretResolver func(context.Context, string) (string, error)

func (f testSecretResolver) Resolve(ctx context.Context, reference string) (string, error) {
	return f(ctx, reference)
}

func TestAssignmentWorkerDoesNotLaunchUnsafeOrStaleEnvelopes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*AssignmentEnvelope)
	}{
		{"missing spec", func(e *AssignmentEnvelope) { e.Spec = nil }},
		{"unknown", func(e *AssignmentEnvelope) { e.Assignment.State = state.AssignmentUnknown }},
		{"stop requested", func(e *AssignmentEnvelope) { now := time.Now(); e.Assignment.StopRequestedAt = &now }},
		{"expired", func(e *AssignmentEnvelope) { e.Assignment.LeaseExpiresAt = time.Now().Add(-time.Second) }},
		{"non-native", func(e *AssignmentEnvelope) { e.Spec.Runtime = domain.RuntimeOCI }},
		{"missing digest", func(e *AssignmentEnvelope) { e.Spec.Digest = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			worker, control, runtime, _ := workerFixture(t)
			tc.mutate(&control.items[0])
			if err := worker.Reconcile(context.Background()); err != nil {
				t.Fatal(err)
			}
			if control.acknowledge != 0 || len(runtime.order) != 0 {
				t.Fatalf("unsafe envelope launched: ACKs=%d runtime=%v", control.acknowledge, runtime.order)
			}
		})
	}
}

func TestAssignmentWorkerConfirmsFailedStartAndDoesNotRetryAcknowledgedAssignment(t *testing.T) {
	worker, control, runtime, _ := workerFixture(t)
	runtime.startErr = errors.New("start failed")
	if err := worker.Reconcile(context.Background()); err == nil {
		t.Fatal("expected start error")
	}
	if control.acknowledge != 1 || control.stopped != 1 || runtime.stopCalls != 0 {
		t.Fatalf("failed start was not confirmed unlaunched: ACK=%d stopped=%d stop calls=%d", control.acknowledge, control.stopped, runtime.stopCalls)
	}
	if err := worker.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(runtime.order) != 2 || control.stopped != 1 {
		t.Fatalf("failed launch was retried or released twice: runtime=%v stopped=%d", runtime.order, control.stopped)
	}
}

func TestAssignmentWorkerConfirmsUnlaunchedFailuresAndRetriesRemoteConfirmation(t *testing.T) {
	for _, stage := range []string{"prepare", "ack", "start"} {
		t.Run(stage, func(t *testing.T) {
			worker, control, runtime, _ := workerFixture(t)
			control.stopErrs = 1
			switch stage {
			case "prepare":
				runtime.prepareErr = errors.New("prepare failed")
			case "ack":
				control.ackErr = errors.New("ack response failed")
			case "start":
				runtime.startErr = errors.New("start failed")
			}
			if err := worker.Reconcile(context.Background()); err == nil {
				t.Fatal("expected lifecycle and confirmation errors")
			}
			key := assignmentKey("assignment-a", 3)
			if pending := worker.processes[key]; pending == nil || !pending.stopped || pending.handle.ID != "" {
				t.Fatalf("failed confirmation was not retained: %#v", pending)
			}
			if err := worker.Reconcile(context.Background()); err != nil {
				t.Fatal(err)
			}
			if control.stopped != 2 || len(worker.processes) != 0 || runtime.stopCalls != 0 {
				t.Fatalf("confirmation retry state: confirmations=%d processes=%d stop calls=%d", control.stopped, len(worker.processes), runtime.stopCalls)
			}
			if stage == "prepare" && control.acknowledge != 0 || stage == "ack" && runtime.startCalls() != 0 {
				t.Fatalf("failure crossed lifecycle boundary: stage=%s ack=%d runtime=%v", stage, control.acknowledge, runtime.order)
			}
		})
	}
}

func TestAssignmentWorkerRetriesRemoteStoppedConfirmation(t *testing.T) {
	worker, control, runtime, _ := workerFixture(t)
	if err := worker.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	control.items[0].Assignment.StopRequestedAt = &now
	control.stopErrs = 1
	if err := worker.Reconcile(context.Background()); err == nil {
		t.Fatal("expected remote stop confirmation error")
	}
	if runtime.stopCalls != 1 || runtime.cleanupCall != 1 || len(worker.processes) != 1 || !worker.processes[assignmentKey("assignment-a", 3)].stopped {
		t.Fatalf("local stopped state not retained: stops=%d cleanup=%d processes=%#v", runtime.stopCalls, runtime.cleanupCall, worker.processes)
	}
	if err := worker.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if runtime.stopCalls != 1 || control.stopped != 2 || len(worker.processes) != 0 {
		t.Fatalf("confirmation retry did not complete: stops=%d remote=%d processes=%d", runtime.stopCalls, control.stopped, len(worker.processes))
	}
}

func TestAssignmentWorkerReplaysConfirmedStopAfterRestart(t *testing.T) {
	worker, control, runtime, assignment := workerFixture(t)
	journalPath := filepath.Join(privateStopJournalTestDir(t), "stop-confirmations.json")
	journal, err := openStopConfirmationJournal(journalPath, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	worker.stopJournal = journal
	if err := worker.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	runtime.status.State = native.ProcessExited
	control.stopErrs = 1
	if err := worker.Reconcile(context.Background()); err == nil {
		t.Fatal("expected stop confirmation failure")
	}
	if control.items[0].Assignment.State != state.AssignmentRunning {
		t.Fatalf("local exit released reservation before control-plane confirmation: %s", control.items[0].Assignment.State)
	}
	if len(journal.snapshot()) != 1 || journal.snapshot()[0].AssignmentID != assignment.ID || journal.snapshot()[0].FencingEpoch != assignment.FencingEpoch {
		t.Fatalf("confirmed stop was not durably journaled: %#v", journal.snapshot())
	}
	if runtime.cleanupCall != 1 {
		t.Fatalf("runtime cleanup calls=%d, want 1 before restart", runtime.cleanupCall)
	}

	secondRuntime := &workerRuntime{}
	second, err := NewAssignmentWorkerWithStopJournal(context.Background(), "node-a", control, secondRuntime, worker.artifacts, journalPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Reconcile(context.Background()); err != nil {
		t.Fatalf("replay pending confirmed stop after restart: %v", err)
	}
	if control.items[0].Assignment.State != state.AssignmentStopped || control.stopped != 2 {
		t.Fatalf("replayed stop state=%s confirmations=%d", control.items[0].Assignment.State, control.stopped)
	}
	if len(second.stopJournal.snapshot()) != 0 {
		t.Fatalf("confirmed journal entry remained after remote confirmation: %#v", second.stopJournal.snapshot())
	}
	if secondRuntime.startCalls() != 0 {
		t.Fatalf("worker relaunched stopped assignment %d times", secondRuntime.startCalls())
	}
}

func TestAssignmentWorkerDoesNotReplayStopBeforeCleanupCompletes(t *testing.T) {
	worker, control, _, assignment := workerFixture(t)
	journal, err := openStopConfirmationJournal(filepath.Join(privateStopJournalTestDir(t), "stop-confirmations.json"), "node-a")
	if err != nil {
		t.Fatal(err)
	}
	worker.stopJournal = journal
	if err := journal.put(stopConfirmation{AssignmentID: assignment.ID, FencingEpoch: assignment.FencingEpoch, CleanupComplete: false}); err != nil {
		t.Fatal(err)
	}
	if err := worker.Reconcile(context.Background()); err == nil {
		t.Fatal("incomplete cleanup journal unexpectedly allowed reconciliation")
	}
	if control.stopped != 0 {
		t.Fatalf("incomplete cleanup journal released assignment %d times", control.stopped)
	}
}

func TestStopConfirmationJournalRetainsBondCleanupEvidence(t *testing.T) {
	dir := privateStopJournalTestDir(t)
	path := filepath.Join(dir, "stop-confirmations.json")
	journal, err := openStopConfirmationJournal(path, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	identity := network.AssignmentIdentity{AtomID: "atom-a", Generation: 5, Replica: 0, AssignmentID: "assignment-a", FencingEpoch: 3}
	address := netip.MustParseAddr("10.240.0.8")
	endpoint := network.Endpoint{Identity: identity, Service: domain.ServiceIdentity{Namespace: "default", Name: "api"}, NodeID: "node-a", OverlayAddress: address}
	evidence := network.Evidence{ProviderVersion: network.SupportedBondProviderVersion, Identity: identity, NamespaceInode: 42, WorkloadAddress: address, OverlayAddress: address, PolicyDigest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ViewVersion: 4, VerifiedAt: time.Now().UTC()}
	request := network.InstallRequest{Identity: identity, NodeID: "node-a", LocalEndpoint: endpoint}
	entry := stopConfirmation{AssignmentID: identity.AssignmentID, FencingEpoch: identity.FencingEpoch, CleanupComplete: false, BondCleanupPending: true, BondInstalled: true, BondIdentity: identity, BondEvidence: evidence, BondRequest: request}
	if err := journal.put(entry); err != nil {
		t.Fatal(err)
	}
	reopened, err := openStopConfirmationJournal(path, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	got := reopened.snapshot()
	if len(got) != 1 || !got[0].BondCleanupPending || got[0].BondIdentity != identity || !got[0].BondEvidence.Equal(evidence) || got[0].BondRequest.Identity != identity {
		t.Fatalf("Bond cleanup fence did not survive restart: %#v", got)
	}
	if got[0].StopConfirmed || got[0].CleanupComplete {
		t.Fatalf("pre-launch cleanup was confused with process stop: %#v", got[0])
	}
	bad := entry
	bad.BondRequest.Identity.FencingEpoch++
	if err := reopened.put(bad); err == nil {
		t.Fatal("accepted Bond cleanup request for another fencing epoch")
	}
}

func TestStopConfirmationJournalLoadsLegacyVersionOneEntries(t *testing.T) {
	dir := privateStopJournalTestDir(t)
	path := filepath.Join(dir, "stop-confirmations.json")
	contents := `{"version":1,"node_id":"node-a","entries":[{"assignment_id":"assignment-a","fencing_epoch":3,"cleanup_complete":true}]}`
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	journal, err := openStopConfirmationJournal(path, "node-a")
	if err != nil {
		t.Fatalf("load compatible v1 stop journal: %v", err)
	}
	if entries := journal.snapshot(); len(entries) != 1 || entries[0].AssignmentID != "assignment-a" {
		t.Fatalf("legacy entries=%#v", entries)
	}
}

func TestAssignmentWorkerRenewsAndStopsOnRenewalFailure(t *testing.T) {
	worker, control, runtime, _ := workerFixture(t)
	if err := worker.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	worker.processes[assignmentKey("assignment-a", 3)].lastRenewal = time.Now().Add(-assignmentRenewalInterval - time.Second)
	if err := worker.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if control.renewed != 1 || runtime.stopCalls != 0 {
		t.Fatalf("active lease renewal: renewed=%d stopped=%d", control.renewed, runtime.stopCalls)
	}
	worker.processes[assignmentKey("assignment-a", 3)].lastRenewal = time.Now().Add(-assignmentRenewalInterval - time.Second)
	control.renewErr = errors.New("lease renewal failed")
	if err := worker.Reconcile(context.Background()); err == nil {
		t.Fatal("expected renewal error")
	}
	if runtime.stopCalls != 1 || control.stopped != 1 {
		t.Fatalf("renewal failure did not stop/confirm: stops=%d confirmations=%d", runtime.stopCalls, control.stopped)
	}
}

func TestAssignmentWorkerStopsAtLocalLeaseExpiryWhenPollFails(t *testing.T) {
	worker, control, runtime, _ := workerFixture(t)
	if err := worker.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	key := assignmentKey("assignment-a", 3)
	worker.processes[key].leaseExpires = time.Now().Add(-time.Second)
	control.listErr = errors.New("control plane unavailable")
	if err := worker.Reconcile(context.Background()); err == nil {
		t.Fatal("expected list failure")
	}
	if runtime.stopCalls != 1 || runtime.cleanupCall != 1 || control.stopped != 1 || len(worker.processes) != 0 {
		t.Fatalf("expired process survived failed poll: stops=%d cleanup=%d stopped=%d processes=%d", runtime.stopCalls, runtime.cleanupCall, control.stopped, len(worker.processes))
	}
}

func TestAssignmentWorkerRecoversByAssignmentEpochAndBlocksUnknownIdentity(t *testing.T) {
	worker, control, runtime, assignment := workerFixture(t)
	control.items[0].Assignment.State = state.AssignmentAcknowledged
	runtime.recovered = []native.RecoveredProcess{{
		Owner:  native.WorkloadIdentity{AtomID: assignment.AtomID, Generation: assignment.Generation, Replica: assignment.Replica, AssignmentID: assignment.ID, FencingEpoch: assignment.FencingEpoch},
		Handle: native.Handle{ID: "recovered"}, Status: native.ProcessStatus{State: native.ProcessRunning},
	}}
	if err := worker.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(runtime.order) != 0 || runtime.stopCalls != 0 || control.stopped != 0 || worker.processes[assignmentKey(assignment.ID, assignment.FencingEpoch)] == nil || worker.processes[assignmentKey(assignment.ID, assignment.FencingEpoch)].leaseExpires.IsZero() {
		t.Fatalf("valid recovered assignment was not adopted: order=%v stops=%d confirmations=%d processes=%#v", runtime.order, runtime.stopCalls, control.stopped, worker.processes)
	}
	if len(control.recoveryDecisions) != 1 || control.recoveryDecisions[0].Decision != state.AgentRecoveryDecisionAdopted || control.recoveryDecisions[0].ReasonCode != state.AgentRecoveryReasonRuntimeIdentityVerified {
		t.Fatalf("verified adoption decision not recorded: %#v", control.recoveryDecisions)
	}

	worker3, control3, runtime3, assignment3 := workerFixture(t)
	control3.items[0].Assignment.State = state.AssignmentAcknowledged
	control3.items[0].Assignment.LeaseExpiresAt = time.Now().Add(-time.Second)
	runtime3.recovered = []native.RecoveredProcess{{
		Owner:  native.WorkloadIdentity{AtomID: assignment3.AtomID, Generation: assignment3.Generation, Replica: assignment3.Replica, AssignmentID: assignment3.ID, FencingEpoch: assignment3.FencingEpoch},
		Handle: native.Handle{ID: "expired-recovered"}, Status: native.ProcessStatus{State: native.ProcessRunning},
	}}
	if err := worker3.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if runtime3.stopCalls != 1 || control3.stopped != 1 || len(worker3.processes) != 0 {
		t.Fatalf("expired recovered process was not stopped: stops=%d confirmations=%d processes=%#v", runtime3.stopCalls, control3.stopped, worker3.processes)
	}
	if len(control3.recoveryDecisions) != 2 || control3.recoveryDecisions[0].Decision != state.AgentRecoveryDecisionBlocked || control3.recoveryDecisions[0].ReasonCode != state.AgentRecoveryReasonAssignmentNotAdoptable || control3.recoveryDecisions[1].Decision != state.AgentRecoveryDecisionStopped {
		t.Fatalf("expired recovery refusal not recorded: %#v", control3.recoveryDecisions)
	}

	worker4, control4, runtime4, assignment4 := workerFixture(t)
	runtime4.recovered = []native.RecoveredProcess{{
		Owner:  native.WorkloadIdentity{AtomID: assignment4.AtomID, Generation: assignment4.Generation, Replica: assignment4.Replica, AssignmentID: assignment4.ID, FencingEpoch: assignment4.FencingEpoch},
		Handle: native.Handle{ID: "partition-recovered"}, Status: native.ProcessStatus{State: native.ProcessRunning},
	}}
	control4.listErr = errors.New("control plane unavailable")
	if err := worker4.Reconcile(context.Background()); err == nil {
		t.Fatal("expected assignment poll error")
	}
	if runtime4.stopCalls != 1 || runtime4.cleanupCall != 1 || control4.stopped != 1 || len(worker4.processes) != 0 {
		t.Fatalf("recovered process survived unavailable control plane: stops=%d cleanup=%d confirmations=%d processes=%#v", runtime4.stopCalls, runtime4.cleanupCall, control4.stopped, worker4.processes)
	}
	if len(control4.recoveryDecisions) != 2 || control4.recoveryDecisions[0].ReasonCode != state.AgentRecoveryReasonControlPlaneUnavailable || control4.recoveryDecisions[1].Decision != state.AgentRecoveryDecisionStopped {
		t.Fatalf("unavailable control plane recovery outcome not recorded: %#v", control4.recoveryDecisions)
	}

	worker2, control2, runtime2, assignment2 := workerFixture(t)
	runtime2.recovered = []native.RecoveredProcess{{
		Owner:   native.WorkloadIdentity{AtomID: assignment2.AtomID, Generation: assignment2.Generation, Replica: assignment2.Replica, AssignmentID: assignment2.ID, FencingEpoch: assignment2.FencingEpoch},
		Unknown: "cannot verify identity",
	}}
	if err := worker2.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(runtime2.order) != 0 || control2.acknowledge != 0 || len(worker2.blocked) != 1 {
		t.Fatalf("unknown recovered identity was executed: runtime=%v ACK=%d blocked=%v", runtime2.order, control2.acknowledge, worker2.blocked)
	}
	if len(control2.recoveryDecisions) != 1 || control2.recoveryDecisions[0].Decision != state.AgentRecoveryDecisionBlocked || control2.recoveryDecisions[0].ReasonCode != state.AgentRecoveryReasonRuntimeIdentityAmbiguous {
		t.Fatalf("ambiguous recovery decision not recorded: %#v", control2.recoveryDecisions)
	}
}

func TestAssignmentWorkerResumesAcknowledgedAssignmentWithoutLaunchIntent(t *testing.T) {
	_, control, _, assignment := workerFixture(t)
	control.items[0].Assignment.State = state.AssignmentAcknowledged
	runtime := &workerRuntime{}
	worker, err := NewAssignmentWorker(context.Background(), "node-a", control, runtime, mustWorkerArtifacts(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if runtime.startCalls() != 1 || control.acknowledge != 0 || runtime.owner.AssignmentID != assignment.ID || runtime.owner.FencingEpoch != assignment.FencingEpoch {
		t.Fatalf("acknowledged assignment did not resume under its existing epoch: starts=%d ACKs=%d owner=%#v", runtime.startCalls(), control.acknowledge, runtime.owner)
	}
}

func TestAssignmentWorkerRecoversStartingProcessAndRecordsRunning(t *testing.T) {
	worker, control, runtime, assignment := workerFixture(t)
	control.items[0].Assignment.State = state.AssignmentStarting
	runtime.status = native.ProcessStatus{State: native.ProcessRunning}
	runtime.recovered = []native.RecoveredProcess{{
		Owner:  native.WorkloadIdentity{AtomID: assignment.AtomID, Generation: assignment.Generation, Replica: assignment.Replica, AssignmentID: assignment.ID, FencingEpoch: assignment.FencingEpoch},
		Handle: native.Handle{ID: "recovered-handle"}, Status: runtime.status,
	}}
	if err := worker.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if runtime.startCalls() != 0 || control.started != 1 || control.items[0].Assignment.State != state.AssignmentRunning {
		t.Fatalf("recovery failed to finish running transition: starts=%d confirmations=%d state=%s", runtime.startCalls(), control.started, control.items[0].Assignment.State)
	}
}

func TestAssignmentWorkerDoesNotRelaunchRunningAssignmentWithoutRecoveredIdentity(t *testing.T) {
	worker, control, runtime, _ := workerFixture(t)
	control.items[0].Assignment.State = state.AssignmentRunning
	if err := worker.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	key := assignmentKey(control.items[0].Assignment.ID, control.items[0].Assignment.FencingEpoch)
	if runtime.startCalls() != 0 || control.acknowledge != 0 || len(worker.blocked) != 1 {
		t.Fatalf("running assignment without recovered identity was relaunched: starts=%d ACKs=%d blocked=%v", runtime.startCalls(), control.acknowledge, worker.blocked)
	}
	if _, ok := worker.blocked[key]; !ok {
		t.Fatalf("ambiguous running identity was not blocked: %#v", worker.blocked)
	}
	if len(control.recoveryDecisions) != 1 || control.recoveryDecisions[0].ReasonCode != state.AgentRecoveryReasonRunningProcessNotFound {
		t.Fatalf("missing running process decision not recorded: %#v", control.recoveryDecisions)
	}
}

func TestAssignmentWorkerRetriesRecoveryDecisionAuditWithoutUnblocking(t *testing.T) {
	worker, control, _, _ := workerFixture(t)
	control.items[0].Assignment.State = state.AssignmentRunning
	control.recoveryDecisionErr = errors.New("control plane unavailable")
	if err := worker.Reconcile(context.Background()); err == nil {
		t.Fatal("expected recovery audit error")
	}
	if len(worker.blocked) != 1 || len(worker.pendingRecovery) != 1 {
		t.Fatalf("failed audit changed fail-closed state: blocked=%v pending=%v", worker.blocked, worker.pendingRecovery)
	}
	control.recoveryDecisionErr = nil
	if err := worker.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(worker.blocked) != 1 || len(worker.pendingRecovery) != 0 || len(control.recoveryDecisions) != 2 {
		t.Fatalf("recovery audit retry lost or unblocked decision: blocked=%v pending=%v events=%#v", worker.blocked, worker.pendingRecovery, control.recoveryDecisions)
	}
}

func TestAssignmentWorkerDoesNotAdoptWhenRecoveryAuditIsUnavailable(t *testing.T) {
	worker, control, runtime, assignment := workerFixture(t)
	control.items[0].Assignment.State = state.AssignmentAcknowledged
	runtime.recovered = []native.RecoveredProcess{{
		Owner:  native.WorkloadIdentity{AtomID: assignment.AtomID, Generation: assignment.Generation, Replica: assignment.Replica, AssignmentID: assignment.ID, FencingEpoch: assignment.FencingEpoch},
		Handle: native.Handle{ID: "recovered-handle"}, Status: native.ProcessStatus{State: native.ProcessRunning},
	}}
	control.recoveryDecisionErr = errors.New("audit store unavailable")
	if err := worker.Reconcile(context.Background()); err == nil {
		t.Fatal("expected recovery audit error")
	}
	if runtime.stopCalls != 1 || runtime.startCalls() != 0 || control.started != 0 || control.renewed != 0 || len(worker.processes) != 1 || !worker.processes[assignmentKey(assignment.ID, assignment.FencingEpoch)].stopped {
		t.Fatalf("process continued without a durable adoption decision: stops=%d starts=%d started=%d renewed=%d processes=%#v", runtime.stopCalls, runtime.startCalls(), control.started, control.renewed, worker.processes)
	}
	control.recoveryDecisionErr = nil
	if err := worker.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(worker.pendingRecovery) != 0 || len(worker.processes) != 0 || runtime.startCalls() != 0 || control.renewed != 0 {
		t.Fatalf("recovery audit retry resumed an unadopted process: pending=%v processes=%v starts=%d renewals=%d", worker.pendingRecovery, worker.processes, runtime.startCalls(), control.renewed)
	}
}

func mustWorkerArtifacts(t *testing.T) *artifact.Store {
	t.Helper()
	root := t.TempDir()
	source := filepath.Join(root, "program")
	if err := os.WriteFile(source, []byte("trusted native fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := artifact.Open(filepath.Join(root, "objects"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Import(source); err != nil {
		t.Fatal(err)
	}
	return store
}

func TestAssignmentWorkerStopAllPreventsFutureStarts(t *testing.T) {
	worker, control, runtime, _ := workerFixture(t)
	if err := worker.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := worker.StopAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if runtime.stopCalls != 1 || control.stopped != 1 || len(worker.processes) != 0 {
		t.Fatalf("StopAll did not stop and confirm: stops=%d confirmations=%d processes=%d", runtime.stopCalls, control.stopped, len(worker.processes))
	}
	if err := worker.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(runtime.order) != 2 {
		t.Fatalf("worker launched after StopAll: %v", runtime.order)
	}
}
