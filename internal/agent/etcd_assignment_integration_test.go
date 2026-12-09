//go:build etcdintegration

package agent

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/artifact"
	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/state"
)

const etcdIntegrationQuorumLossEnv = "ATOMIK_ETCD_INTEGRATION_QUORUM_LOSS"

// TestEtcdBackedAssignmentWorkerMTLS exercises an authenticated agent against
// assignment state stored in the real three-member Etcd fixture.
func TestEtcdBackedAssignmentWorkerMTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	store := openEtcdAgentIntegrationStore(t, ctx)
	defer store.Close()
	backend, err := state.NewEtcdAtomBackend(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := backend.Ping(ctx); err != nil {
		t.Fatalf("Etcd fixture must have passed the conformance suite and be ready: %v", err)
	}

	root := t.TempDir()
	_, nodeLeaf, nodeCertPath, nodeKeyPath := writeAgentIdentity(t, root)
	fingerprintBytes := sha256.Sum256(nodeLeaf.Raw)
	fingerprint := hex.EncodeToString(fingerprintBytes[:])
	unique := fmt.Sprintf("%x", fingerprintBytes[:8])
	nodeID := "etcd-agent-" + unique
	if _, err := backend.RegisterNodeAudited(ctx, "etcd-agent-test", state.NodeRegistration{ID: nodeID, CertificateFingerprint: fingerprint}); err != nil {
		t.Fatalf("register Etcd-backed node: %v", err)
	}
	heartbeat := state.NodeHeartbeat{
		OS: "linux", Architecture: "amd64",
		Capacity:     state.NodeCapacity{CPUMilli: 2000, MemoryBytes: 2 << 30, PIDs: 128},
		Runtimes:     []string{"native"},
		Capabilities: state.NodeCapabilities{Isolation: []string{"trusted"}},
	}
	if _, err := backend.RecordNodeHeartbeat(ctx, nodeID, fingerprint, heartbeat); err != nil {
		t.Fatalf("record authenticated Etcd-backed heartbeat: %v", err)
	}

	artifacts, err := artifact.Open(filepath.Join(root, "artifacts"))
	if err != nil {
		t.Fatal(err)
	}
	artifactPath := filepath.Join(root, "program")
	if err := os.WriteFile(artifactPath, []byte("Etcd assignment integration fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	digest, err := artifacts.Import(artifactPath)
	if err != nil {
		t.Fatal(err)
	}
	name := "etcd-agent-" + unique
	spec := domain.AtomSpec{
		Name: name, Namespace: "default", Runtime: domain.RuntimeNative,
		Artifact: artifactPath, Digest: digest, Replicas: 1,
		Security: domain.SecurityContract{Isolation: domain.IsolationTrusted},
	}
	atom, err := backend.CreateAtomAudited(ctx, "etcd-agent-test", domain.Atom{Metadata: domain.ObjectMeta{Namespace: "default", Name: name}, Spec: spec})
	if err != nil {
		t.Fatalf("create Etcd-backed atom: %v", err)
	}
	node, err := backend.GetNode(ctx, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	assignments, err := backend.CreateAssignmentSet(ctx, "etcd-agent-test", atom.Metadata.ID, atom.Metadata.Generation, []state.AssignmentPlacement{{
		Replica: 0, NodeID: nodeID, ExpectedHeartbeat: node.Heartbeat, ExpectedHeartbeatAt: node.LastHeartbeat,
	}}, time.Minute, time.Minute)
	if err != nil || len(assignments) != 1 {
		t.Fatalf("create Etcd-backed assignment: count=%d err=%v", len(assignments), err)
	}

	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(nodeLeaf)
	server := httptest.NewUnstartedServer(NewHandler(backend))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientRoots}
	server.StartTLS()
	defer server.Close()
	serverCAPath := filepath.Join(root, "server-ca.pem")
	if err := os.WriteFile(serverCAPath, pemEncodeCertificate(server.Certificate().Raw), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(server.URL, nodeCertPath, nodeKeyPath, serverCAPath)
	if err != nil {
		t.Fatalf("create verified mTLS assignment client: %v", err)
	}
	defer client.http.CloseIdleConnections()

	runtime := &workerRuntime{}
	journalPath := filepath.Join(privateStopJournalTestDir(t), "stop-confirmations.json")
	worker, err := NewAssignmentWorkerWithStopJournal(ctx, nodeID, client, runtime, artifacts, journalPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.Reconcile(ctx); err != nil {
		t.Fatalf("reconcile Etcd-backed assignment over mTLS: %v", err)
	}
	current, err := backend.GetAssignment(ctx, assignments[0].ID)
	if err != nil || current.State != state.AssignmentRunning {
		t.Fatalf("Etcd state after worker reconcile=%#v err=%v; want running", current, err)
	}
	if runtime.startCalls() != 1 || runtime.owner.AssignmentID != assignments[0].ID || runtime.owner.FencingEpoch != assignments[0].FencingEpoch {
		t.Fatalf("worker runtime starts=%d owner=%#v; want one start bound to assignment fencing", runtime.startCalls(), runtime.owner)
	}
	if err := client.MarkAssignmentStarted(ctx, nodeID, assignments[0].ID, assignments[0].FencingEpoch+1); err == nil {
		t.Fatal("Etcd accepted a stale fencing epoch over mTLS")
	}
	current, err = backend.GetAssignment(ctx, assignments[0].ID)
	if err != nil || current.State != state.AssignmentRunning || current.FencingEpoch != assignments[0].FencingEpoch {
		t.Fatalf("stale transition changed Etcd assignment=%#v err=%v", current, err)
	}
	// Repeated delivery of the same assignment must be idempotent: the worker
	// renews the lease without starting a second process for the same fencing key.
	if err := worker.Reconcile(ctx); err != nil {
		t.Fatalf("reconcile duplicate Etcd assignment delivery: %v", err)
	}
	current, err = backend.GetAssignment(ctx, assignments[0].ID)
	if err != nil || current.State != state.AssignmentRunning || current.FencingEpoch != assignments[0].FencingEpoch {
		t.Fatalf("duplicate delivery changed Etcd assignment=%#v err=%v", current, err)
	}
	if runtime.startCalls() != 1 {
		t.Fatalf("duplicate assignment delivery started runtime %d times; want exactly once", runtime.startCalls())
	}
	if os.Getenv(etcdIntegrationQuorumLossEnv) == "1" {
		exerciseEtcdAgentQuorumLoss(t, ctx, backend, worker, client, runtime, artifacts, journalPath, nodeID, assignments[0])
		return
	}

	// Once the local lease expires, simulate the Etcd commit succeeding while
	// the successful HTTP response is lost. The durable journal must retain the
	// confirmation so a restarted worker can safely retry it.
	processKey := assignmentKey(assignments[0].ID, assignments[0].FencingEpoch)
	process := worker.processes[processKey]
	if process == nil {
		t.Fatal("worker lost the locally managed assignment process")
	}
	process.leaseExpires = time.Now().Add(-time.Second)
	originalTransport := client.http.Transport
	defer func() { client.http.Transport = originalTransport }()
	lostResponse := &lostStopResponseRoundTripper{base: originalTransport}
	client.http.Transport = lostResponse
	if err := worker.Reconcile(ctx); err == nil {
		t.Fatal("expected reconciliation to report the lost stop response")
	}
	if !lostResponse.lost {
		t.Fatal("test transport did not discard the successful stop response")
	}
	if process := worker.processes[processKey]; process == nil || !process.stopped {
		t.Fatalf("lost response did not retain stopped local process state: %#v", worker.processes)
	}
	if runtime.stopCalls != 1 || runtime.cleanupCall != 1 {
		t.Fatalf("lost response cleanup calls: stop=%d cleanup=%d; want one each", runtime.stopCalls, runtime.cleanupCall)
	}
	current, err = backend.GetAssignment(ctx, assignments[0].ID)
	if err != nil || current.State != state.AssignmentStopped {
		t.Fatalf("Etcd did not commit stop before response loss: %#v err=%v", current, err)
	}
	reserved, err := backend.ListAssignmentsForNode(ctx, nodeID, 10, 0)
	if err != nil || len(reserved) != 0 {
		t.Fatalf("Etcd retained reservation after committed stop: %#v err=%v", reserved, err)
	}
	journal := worker.stopJournal.snapshot()
	if len(journal) != 1 || journal[0].AssignmentID != assignments[0].ID || journal[0].FencingEpoch != assignments[0].FencingEpoch || !journal[0].CleanupComplete {
		t.Fatalf("stop journal did not retain the completed cleanup for retry: %#v", journal)
	}

	client.http.Transport = originalTransport
	restartedRuntime := &workerRuntime{}
	restartedWorker, err := NewAssignmentWorkerWithStopJournal(ctx, nodeID, client, restartedRuntime, artifacts, journalPath)
	if err != nil {
		t.Fatalf("reopen worker stop journal after restart: %v", err)
	}
	if err := restartedWorker.Reconcile(ctx); err != nil {
		t.Fatalf("replay stop confirmation after worker restart: %v", err)
	}
	current, err = backend.GetAssignment(ctx, assignments[0].ID)
	if err != nil || current.State != state.AssignmentStopped {
		t.Fatalf("Etcd assignment after confirmed stop=%#v err=%v", current, err)
	}
	reserved, err = backend.ListAssignmentsForNode(ctx, nodeID, 10, 0)
	if err != nil || len(reserved) != 0 {
		t.Fatalf("Etcd reservation after confirmed stop: %#v err=%v", reserved, err)
	}
	if journal := restartedWorker.stopJournal.snapshot(); len(journal) != 0 {
		t.Fatalf("stop journal remained after remote confirmation: %#v", journal)
	}
	if len(restartedWorker.processes) != 0 || runtime.stopCalls != 1 || runtime.cleanupCall != 1 || restartedRuntime.stopCalls != 0 || restartedRuntime.cleanupCall != 0 {
		t.Fatalf("stop replay duplicated cleanup or retained process: processes=%#v original-stop=%d original-cleanup=%d restarted-stop=%d restarted-cleanup=%d", restartedWorker.processes, runtime.stopCalls, runtime.cleanupCall, restartedRuntime.stopCalls, restartedRuntime.cleanupCall)
	}
}

type lostStopResponseRoundTripper struct {
	base http.RoundTripper
	lost bool
}

func (rt *lostStopResponseRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	base := rt.base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/stopped") && resp.StatusCode == http.StatusNoContent {
		_ = resp.Body.Close()
		rt.lost = true
		return nil, fmt.Errorf("simulated network loss after Etcd stop commit")
	}
	return resp, nil
}

func exerciseEtcdAgentQuorumLoss(t *testing.T, ctx context.Context, backend *state.EtcdAtomBackend, worker *AssignmentWorker, client *Client, runtime *workerRuntime, artifacts *artifact.Store, journalPath, nodeID string, assignment state.AssignmentRecord) {
	t.Helper()
	processKey := assignmentKey(assignment.ID, assignment.FencingEpoch)
	process := worker.processes[processKey]
	if process == nil || process.stopped {
		t.Fatalf("expected a running local process before quorum loss: %#v", process)
	}
	quorumStopped := false
	startMembers := func() error {
		restoreCtx, restoreCancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer restoreCancel()
		return etcdIntegrationCompose(restoreCtx, "up", "-d", "--wait", "--wait-timeout", "75", "etcd2", "etcd3")
	}
	restore := func() error {
		if err := startMembers(); err != nil {
			return err
		}
		restoreCtx, restoreCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer restoreCancel()
		if err := backend.Ping(restoreCtx); err != nil {
			return err
		}
		quorumStopped = false
		return nil
	}
	t.Cleanup(func() {
		if quorumStopped {
			if err := startMembers(); err != nil {
				t.Errorf("restore Etcd quorum after agent test: %v", err)
			}
		}
	})
	stopCtx, stopCancel := context.WithTimeout(ctx, 20*time.Second)
	err := etcdIntegrationCompose(stopCtx, "stop", "-t", "1", "etcd2", "etcd3")
	stopCancel()
	if err != nil {
		t.Fatalf("stop two Etcd members: %v", err)
	}
	quorumStopped = true

	process.leaseExpires = time.Now().Add(-time.Second)
	shortCtx, shortCancel := context.WithTimeout(ctx, 5*time.Second)
	err = worker.Reconcile(shortCtx)
	shortCancel()
	if err == nil {
		t.Fatal("expected lease-expiry reconciliation to report failed durable stop confirmation without quorum")
	}
	process = worker.processes[processKey]
	if process == nil || !process.stopped || runtime.stopCalls != 1 || runtime.cleanupCall != 1 {
		t.Fatalf("local process was not stopped and cleaned exactly once during quorum loss: process=%#v stop=%d cleanup=%d", process, runtime.stopCalls, runtime.cleanupCall)
	}
	journal := worker.stopJournal.snapshot()
	if len(journal) != 1 || journal[0].AssignmentID != assignment.ID || journal[0].FencingEpoch != assignment.FencingEpoch || !journal[0].CleanupComplete {
		t.Fatalf("durable local stop journal missing after quorum loss: %#v", journal)
	}
	if _, err := backend.GetAssignment(ctx, assignment.ID); err == nil {
		t.Fatal("linearizable assignment read succeeded without quorum")
	}
	if err := restore(); err != nil {
		t.Fatalf("restore Etcd quorum: %v", err)
	}
	current, err := backend.GetAssignment(ctx, assignment.ID)
	if err != nil || current.State != state.AssignmentRunning {
		t.Fatalf("quorum loss changed assignment before stop confirmation replay: %#v err=%v", current, err)
	}
	reserved, err := backend.ListAssignmentsForNode(ctx, nodeID, 10, 0)
	if err != nil || len(reserved) != 1 || reserved[0].ID != assignment.ID {
		t.Fatalf("quorum loss released the reservation before stop confirmation replay: %#v err=%v", reserved, err)
	}

	restartedRuntime := &workerRuntime{}
	restartedWorker, err := NewAssignmentWorkerWithStopJournal(ctx, nodeID, client, restartedRuntime, artifacts, journalPath)
	if err != nil {
		t.Fatalf("reopen worker stop journal after restart: %v", err)
	}
	if err := restartedWorker.Reconcile(ctx); err != nil {
		t.Fatalf("replay durable stop confirmation after quorum recovery: %v", err)
	}
	current, err = backend.GetAssignment(ctx, assignment.ID)
	if err != nil || current.State != state.AssignmentStopped {
		t.Fatalf("assignment after durable stop replay: %#v err=%v", current, err)
	}
	reserved, err = backend.ListAssignmentsForNode(ctx, nodeID, 10, 0)
	if err != nil || len(reserved) != 0 {
		t.Fatalf("reservation after confirmed stop replay: %#v err=%v", reserved, err)
	}
	if len(worker.stopJournal.snapshot()) != 1 || len(restartedWorker.stopJournal.snapshot()) != 0 {
		t.Fatalf("stop journal was not acknowledged exactly once after recovery: original=%#v restarted=%#v", worker.stopJournal.snapshot(), restartedWorker.stopJournal.snapshot())
	}
	if runtime.stopCalls != 1 || runtime.cleanupCall != 1 || restartedRuntime.stopCalls != 0 || restartedRuntime.cleanupCall != 0 {
		t.Fatalf("quorum recovery replay repeated process cleanup: original-stop=%d original-cleanup=%d restarted-stop=%d restarted-cleanup=%d", runtime.stopCalls, runtime.cleanupCall, restartedRuntime.stopCalls, restartedRuntime.cleanupCall)
	}
}

func etcdIntegrationCompose(ctx context.Context, args ...string) error {
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		return fmt.Errorf("resolve integration test source path for Docker Compose fixture")
	}
	composeFile := filepath.Join(filepath.Dir(sourceFile), "..", "..", "testdata", "etcd", "docker-compose.yml")
	composeArgs := append([]string{"compose", "--project-name", "atomik-etcd-integration", "-f", composeFile}, args...)
	command := exec.CommandContext(ctx, "docker", composeArgs...)
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("docker %s: %w: %s", strings.Join(composeArgs, " "), err, strings.TrimSpace(string(output)))
	}
	return nil
}

func openEtcdAgentIntegrationStore(t *testing.T, ctx context.Context) *state.EtcdStore {
	t.Helper()
	endpoints := strings.Split(strings.TrimSpace(os.Getenv("ATOMIK_ETCD_INTEGRATION_ENDPOINTS")), ",")
	caPath := strings.TrimSpace(os.Getenv("ATOMIK_ETCD_INTEGRATION_CA"))
	certPath := strings.TrimSpace(os.Getenv("ATOMIK_ETCD_INTEGRATION_CERT"))
	keyPath := strings.TrimSpace(os.Getenv("ATOMIK_ETCD_INTEGRATION_KEY"))
	if len(endpoints) < 3 || endpoints[0] == "" || caPath == "" || certPath == "" || keyPath == "" {
		t.Fatal("set the three-member Etcd integration endpoint and mTLS environment variables")
	}
	for i := range endpoints {
		endpoints[i] = strings.TrimSpace(endpoints[i])
	}
	clientCert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("load Etcd integration client identity: %v", err)
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatalf("read Etcd integration CA: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("Etcd integration CA has no usable certificates")
	}
	store, err := state.OpenEtcd(ctx, state.EtcdOptions{
		Endpoints:   endpoints,
		TLS:         &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{clientCert}},
		DialTimeout: 5 * time.Second, MaxTxnOps: 32, MaxTxnBytes: 64 << 10,
	})
	if err != nil {
		t.Fatalf("open real Etcd fixture: %v", err)
	}
	return store
}

func pemEncodeCertificate(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
