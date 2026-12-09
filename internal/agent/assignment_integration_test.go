package agent

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/artifact"
	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/runtime/native"
	"github.com/k18labs/atomik/internal/state"
)

func TestAssignmentWorkerEndToEndMTLSRecoveryAndStop(t *testing.T) {
	if os.Getenv("ATOMIK_ASSIGNMENT_HELPER") == "1" {
		for {
			time.Sleep(time.Hour)
		}
	}
	if runtime.GOOS != "linux" {
		t.Skip("durable native process recovery is supported on Linux only")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	root := t.TempDir()
	store, err := state.Open(filepath.Join(root, "control", "atomik.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	_, clientLeaf, clientCertPath, clientKeyPath := writeAgentIdentity(t, root)
	fingerprint := sha256.Sum256(clientLeaf.Raw)
	if _, err := store.RegisterNode(ctx, state.NodeRegistration{ID: "node-a", CertificateFingerprint: hex.EncodeToString(fingerprint[:])}); err != nil {
		t.Fatal(err)
	}
	heartbeat := state.NodeHeartbeat{
		OS: "linux", Architecture: "amd64",
		Capacity: state.NodeCapacity{CPUMilli: 2000, MemoryBytes: 2 << 30, PIDs: 128},
		Runtimes: []string{"native"}, Capabilities: state.NodeCapabilities{Isolation: []string{"trusted"}},
	}
	if _, err := store.RecordNodeHeartbeat(ctx, "node-a", hex.EncodeToString(fingerprint[:]), heartbeat); err != nil {
		t.Fatal(err)
	}

	artifacts, err := artifact.Open(filepath.Join(root, "agent", "artifacts"))
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := artifacts.Import(executable)
	if err != nil {
		t.Fatal(err)
	}
	spec := domain.AtomSpec{
		Name: "integration-worker", Namespace: "default", Runtime: domain.RuntimeNative,
		Artifact: executable, Digest: digest, Replicas: 1,
		Args:        []string{"-test.run=^TestAssignmentWorkerEndToEndMTLSRecoveryAndStop$"},
		Environment: map[string]string{"ATOMIK_ASSIGNMENT_HELPER": "1"},
		Security:    domain.SecurityContract{Isolation: domain.IsolationTrusted},
	}
	atom, err := store.CreateAtom(ctx, domain.Atom{Metadata: domain.ObjectMeta{Namespace: "default", Name: spec.Name}, Spec: spec})
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.GetNode(ctx, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	assignments, err := store.CreateAssignmentSet(ctx, "operator-1", atom.Metadata.ID, atom.Metadata.Generation, []state.AssignmentPlacement{{
		Replica: 0, NodeID: "node-a", ExpectedHeartbeat: node.Heartbeat, ExpectedHeartbeatAt: node.LastHeartbeat,
	}}, time.Minute, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	assignment := assignments[0]

	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(clientLeaf)
	server := httptest.NewUnstartedServer(NewHandler(store))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientRoots}
	server.StartTLS()
	defer server.Close()
	serverCAPath := filepath.Join(root, "server-ca.pem")
	if err := os.WriteFile(serverCAPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(server.URL, clientCertPath, clientKeyPath, serverCAPath)
	if err != nil {
		t.Fatalf("create verified mTLS assignment client: %v", err)
	}
	defer client.http.CloseIdleConnections()

	recoveryPath := filepath.Join(root, "agent", "processes.json")
	firstRuntime := native.New(native.WithRecoveryFile(recoveryPath))
	defer firstRuntime.Close()
	firstWorker, err := NewAssignmentWorker(ctx, "node-a", client, firstRuntime, artifacts)
	if err != nil {
		t.Fatal(err)
	}
	if err := firstWorker.Reconcile(ctx); err != nil {
		t.Fatalf("propose, acknowledge, start, and report running: %v", err)
	}
	item, err := store.GetAssignment(ctx, assignment.ID)
	if err != nil || item.State != state.AssignmentRunning {
		t.Fatalf("durable assignment after start=%#v err=%v", item, err)
	}
	if err := firstWorker.Reconcile(ctx); err != nil {
		t.Fatalf("idempotent worker poll: %v", err)
	}
	if len(firstWorker.processes) != 1 {
		t.Fatalf("first worker process count=%d, want 1", len(firstWorker.processes))
	}
	recoveryBytes, err := os.ReadFile(recoveryPath)
	if err != nil {
		t.Fatal(err)
	}
	var recoveryRegistry struct {
		Entries []json.RawMessage `json:"entries"`
	}
	if err := json.Unmarshal(recoveryBytes, &recoveryRegistry); err != nil || len(recoveryRegistry.Entries) != 1 {
		t.Fatalf("duplicate reconcile created extra durable processes: entries=%d err=%v", len(recoveryRegistry.Entries), err)
	}

	secondRuntime := native.New(native.WithRecoveryFile(recoveryPath))
	defer secondRuntime.Close()
	secondWorker, err := NewAssignmentWorker(ctx, "node-a", client, secondRuntime, artifacts)
	if err != nil {
		t.Fatal(err)
	}
	if err := secondWorker.Reconcile(ctx); err != nil {
		t.Fatalf("recover process after agent restart: %v", err)
	}
	if len(secondWorker.processes) != 1 {
		t.Fatalf("recovered worker process count=%d", len(secondWorker.processes))
	}
	status, err := secondRuntime.Inspect(ctx, secondWorker.processes[assignmentKey(assignment.ID, assignment.FencingEpoch)].handle)
	if err != nil || status.State != native.ProcessRunning {
		t.Fatalf("recovered process status=%#v err=%v", status, err)
	}
	if err := client.MarkAssignmentStarted(ctx, "node-a", assignment.ID, assignment.FencingEpoch+1); err == nil {
		t.Fatal("stale fencing epoch changed the recovered assignment")
	}
	item, err = store.GetAssignment(ctx, assignment.ID)
	if err != nil || item.State != state.AssignmentRunning {
		t.Fatalf("stale transition changed assignment state=%#v err=%v", item, err)
	}

	// Simulate a partition after the agent's local lease deadline passes. The
	// agent must stop its process, but the control plane must keep the reservation
	// until that node can confirm the stop; a missed lease alone is not takeover proof.
	processKey := assignmentKey(assignment.ID, assignment.FencingEpoch)
	secondWorker.processes[processKey].leaseExpires = time.Now().Add(-time.Second)
	processHandle := secondWorker.processes[processKey].handle
	originalTransport := client.http.Transport
	client.http.Transport = unavailableRoundTripper{}
	if err := secondWorker.Reconcile(ctx); err == nil {
		t.Fatal("expected control-plane partition error")
	}
	processStatus, inspectErr := secondRuntime.Inspect(ctx, processHandle)
	if inspectErr != nil || processStatus.State != native.ProcessExited || secondWorker.processes[processKey] == nil || !secondWorker.processes[processKey].stopped {
		t.Fatalf("partition did not stop and retain local process state: status=%#v inspect_err=%v processes=%#v", processStatus, inspectErr, secondWorker.processes)
	}
	item, err = store.GetAssignment(ctx, assignment.ID)
	if err != nil || item.State != state.AssignmentRunning {
		t.Fatalf("partition released assignment without remote stop confirmation: item=%#v err=%v", item, err)
	}
	unresolved, err := store.ListAssignmentsForNode(ctx, "node-a", 10, 0)
	if err != nil || len(unresolved) != 1 {
		t.Fatalf("partition released reservation: assignments=%#v err=%v", unresolved, err)
	}
	if _, err := store.CreateAssignmentSet(ctx, "operator-1", atom.Metadata.ID, atom.Metadata.Generation, []state.AssignmentPlacement{{Replica: 0, NodeID: "node-a"}}, time.Minute, time.Minute); err == nil {
		t.Fatal("expired partitioned assignment allowed duplicate replica takeover")
	}
	client.http.Transport = originalTransport
	if err := secondWorker.Reconcile(ctx); err != nil {
		t.Fatalf("confirm local stop after control-plane recovery: %v", err)
	}

	item, err = store.GetAssignment(ctx, assignment.ID)
	if err != nil || item.State != state.AssignmentStopped {
		t.Fatalf("assignment after partition recovery and confirmed stop=%#v err=%v", item, err)
	}
	unresolved, err = store.ListAssignmentsForNode(ctx, "node-a", 10, 0)
	if err != nil || len(unresolved) != 0 {
		t.Fatalf("reservation after confirmed stop=%#v err=%v", unresolved, err)
	}
	if len(firstWorker.processes) != 1 || len(secondWorker.processes) != 0 {
		t.Fatalf("duplicate or unreconciled worker state: first=%d second=%d", len(firstWorker.processes), len(secondWorker.processes))
	}
}

type unavailableRoundTripper struct{}

func (unavailableRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("simulated control-plane partition")
}

func writeAgentIdentity(t *testing.T, dir string) (tls.Certificate, *x509.Certificate, string, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(11), Subject: pkix.Name{CommonName: "node-a"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "agent-cert.pem")
	keyPath := filepath.Join(dir, "agent-key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	privateKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKey}), 0o600); err != nil {
		t.Fatal(err)
	}
	certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	return certificate, leaf, certPath, keyPath
}
