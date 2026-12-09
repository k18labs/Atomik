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
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/artifact"
	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/state"
)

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
	worker, err := NewAssignmentWorker(ctx, nodeID, client, runtime, artifacts)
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
