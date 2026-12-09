package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/network"
	"github.com/k18labs/atomik/internal/state"
)

type bondAPIRecorder struct {
	*assignmentRecorder
	view         state.BondNetworkView
	viewErr      error
	publishErr   error
	viewCalls    int
	publishCalls int
	withdrawals  int
	viewNode     string
	viewAtom     string
	viewGen      int64
	identity     network.AssignmentIdentity
	endpoint     state.EndpointRecord
	expected     int64
	revision     domain.Revision
}

func (s *bondAPIRecorder) PublishNodeOverlay(context.Context, string, string, int64, state.NodeOverlay) (state.NodeOverlay, error) {
	return state.NodeOverlay{}, state.ErrInvalid
}

func (s *bondAPIRecorder) PublishAssignmentEndpoint(_ context.Context, nodeID, fingerprint string, identity network.AssignmentIdentity, expected int64, endpoint state.EndpointRecord) (state.EndpointRecord, error) {
	s.publishCalls++
	s.nodeID, s.fingerprint, s.identity, s.expected, s.endpoint = nodeID, fingerprint, identity, expected, endpoint
	if s.publishErr != nil {
		return state.EndpointRecord{}, s.publishErr
	}
	endpoint.Version = expected + 1
	endpoint.PublishedAt = time.Now().UTC()
	return endpoint, nil
}

func (s *bondAPIRecorder) WithdrawAssignmentEndpoint(_ context.Context, nodeID, fingerprint string, identity network.AssignmentIdentity) error {
	s.withdrawals++
	s.nodeID, s.fingerprint, s.identity = nodeID, fingerprint, identity
	return s.publishErr
}

func (s *bondAPIRecorder) ListBondNetworkView(_ context.Context, nodeID, atomID string, generation int64) (state.BondNetworkView, error) {
	s.viewCalls++
	s.viewNode, s.viewAtom, s.viewGen = nodeID, atomID, generation
	if s.viewErr != nil {
		return state.BondNetworkView{}, s.viewErr
	}
	return s.view, nil
}

func (s *bondAPIRecorder) GetRevision(_ context.Context, atomID string, generation int64) (domain.Revision, error) {
	if atomID != s.revision.AtomID || generation != s.revision.Number {
		return domain.Revision{}, state.ErrNotFound
	}
	return s.revision, nil
}

func newBondAPIRecorder(t *testing.T, cert *x509.Certificate) *bondAPIRecorder {
	t.Helper()
	store := assignmentStoreFor(cert)
	store.atom.Spec.Namespace = "default"
	store.atom.Spec.Replicas = 1
	specJSON, err := json.Marshal(store.atom.Spec)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	return &bondAPIRecorder{
		assignmentRecorder: store,
		view:               state.BondNetworkView{Version: 7, EvaluatedAt: now, ValidUntil: now.Add(time.Minute), Peers: []state.NodeOverlay{}, Endpoints: []state.EndpointRecord{}},
		revision:           domain.Revision{AtomID: store.atom.Metadata.ID, Number: store.atom.Metadata.Generation, Spec: specJSON},
	}
}

func TestBondNetworkViewRequiresApprovedMatchingCertificateAndSourceAssignment(t *testing.T) {
	cert := certificate(t)
	for _, tc := range []struct {
		name        string
		queryNode   string
		status      string
		fingerprint string
		verified    bool
		viewErr     error
		want        int
	}{
		{name: "approved source assignment", queryNode: "node-a", status: state.NodeStatusApproved, verified: true, want: http.StatusOK},
		{name: "unregistered node", queryNode: "node-b", status: state.NodeStatusApproved, verified: true, want: http.StatusForbidden},
		{name: "revoked node", queryNode: "node-a", status: state.NodeStatusRevoked, verified: true, want: http.StatusForbidden},
		{name: "wrong certificate", queryNode: "node-a", status: state.NodeStatusApproved, fingerprint: strings.Repeat("0", 64), verified: true, want: http.StatusForbidden},
		{name: "unverified certificate", queryNode: "node-a", status: state.NodeStatusApproved, verified: false, want: http.StatusUnauthorized},
		{name: "wrong source assignment", queryNode: "node-a", status: state.NodeStatusApproved, verified: true, viewErr: state.ErrNodeUnauthorized, want: http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newBondAPIRecorder(t, cert)
			store.node.Status = tc.status
			if tc.fingerprint != "" {
				store.node.CertificateFingerprint = tc.fingerprint
			}
			store.viewErr = tc.viewErr
			req := assignmentRequest(t, cert, http.MethodGet, "/v1/agent/bond-network-view?node_id="+tc.queryNode+"&atom_id=atom-a&generation=3", "", tc.verified)
			rr := httptest.NewRecorder()
			NewHandler(store).ServeHTTP(rr, req)
			if rr.Code != tc.want {
				t.Fatalf("status=%d want %d body=%s", rr.Code, tc.want, rr.Body.String())
			}
			if tc.want != http.StatusOK && tc.name != "wrong source assignment" && store.viewCalls != 0 {
				t.Fatalf("network view queried before authorization: calls=%d", store.viewCalls)
			}
			if tc.name == "wrong source assignment" && store.viewCalls != 1 {
				t.Fatalf("wrong-source validation calls=%d, want one state check", store.viewCalls)
			}
			if tc.want == http.StatusOK && (store.viewCalls != 1 || store.viewNode != "node-a" || store.viewAtom != "atom-a" || store.viewGen != 3) {
				t.Fatalf("view calls=%d node=%q atom=%q generation=%d", store.viewCalls, store.viewNode, store.viewAtom, store.viewGen)
			}
		})
	}
}

func TestBondNetworkViewRejectsMalformedQueryAndExpiredView(t *testing.T) {
	cert := certificate(t)
	for _, path := range []string{
		"/v1/agent/bond-network-view?node_id=node-a&atom_id=atom-a",
		"/v1/agent/bond-network-view?node_id=node-a&node_id=node-b&atom_id=atom-a&generation=3",
		"/v1/agent/bond-network-view?node_id=node-a&atom_id=atom-a&generation=0",
		"/v1/agent/bond-network-view?node_id=node-a&atom_id=atom-a&generation=3&extra=x",
		"/v1/agent/bond-network-view?node_id=node-a&atom_id=atom-a&generation=3&min_version=-1",
	} {
		store := newBondAPIRecorder(t, cert)
		rr := httptest.NewRecorder()
		NewHandler(store).ServeHTTP(rr, assignmentRequest(t, cert, http.MethodGet, path, "", true))
		if rr.Code != http.StatusBadRequest || store.viewCalls != 0 {
			t.Fatalf("path=%s status=%d calls=%d body=%s", path, rr.Code, store.viewCalls, rr.Body.String())
		}
	}

	store := newBondAPIRecorder(t, cert)
	store.view.ValidUntil = time.Now().UTC().Add(-time.Second)
	rr := httptest.NewRecorder()
	NewHandler(store).ServeHTTP(rr, assignmentRequest(t, cert, http.MethodGet, "/v1/agent/bond-network-view?node_id=node-a&atom_id=atom-a&generation=3", "", true))
	if rr.Code != http.StatusConflict {
		t.Fatalf("expired view status=%d want %d body=%s", rr.Code, http.StatusConflict, rr.Body.String())
	}

	store = newBondAPIRecorder(t, cert)
	rr = httptest.NewRecorder()
	NewHandler(store).ServeHTTP(rr, assignmentRequest(t, cert, http.MethodGet, "/v1/agent/bond-network-view?node_id=node-a&atom_id=atom-a&generation=3&min_version=8", "", true))
	if rr.Code != http.StatusConflict {
		t.Fatalf("view below minimum version status=%d want %d body=%s", rr.Code, http.StatusConflict, rr.Body.String())
	}
}

func TestAssignmentEnvelopeCarriesBondNetworkViewVersion(t *testing.T) {
	cert := certificate(t)
	store := newBondAPIRecorder(t, cert)
	store.assignments[0].LeaseExpiresAt = time.Now().UTC().Add(time.Minute)
	rr := httptest.NewRecorder()
	NewHandler(store).ServeHTTP(rr, assignmentRequest(t, cert, http.MethodGet, "/v1/agent/assignments?node_id=node-a", "", true))
	if rr.Code != http.StatusOK {
		t.Fatalf("assignment status=%d body=%s", rr.Code, rr.Body.String())
	}
	var page AssignmentPage
	if err := json.Unmarshal(rr.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || page.Items[0].BondNetworkViewVersion != store.view.Version {
		t.Fatalf("assignment view version=%#v want %d", page.Items, store.view.Version)
	}
}

func TestBondEndpointPublicationValidatesEvidenceAndFencing(t *testing.T) {
	cert := certificate(t)
	store := newBondAPIRecorder(t, cert)
	identity := network.AssignmentIdentity{AtomID: "atom-a", Generation: 3, Replica: 0, AssignmentID: "assignment-a", FencingEpoch: 4}
	endpoint := network.Endpoint{Identity: identity, Service: domain.ServiceIdentity{Namespace: "default", Name: "demo"}, NodeID: "node-a", OverlayAddress: netip.MustParseAddr("10.240.0.1")}
	digest, err := network.PolicyDigest(network.InstallRequest{Spec: store.atom.Spec, Identity: identity, NodeID: "node-a", LocalEndpoint: endpoint, ViewVersion: store.view.Version})
	if err != nil {
		t.Fatal(err)
	}
	evidence := network.Evidence{ProviderVersion: "atomik/linux-test", Identity: identity, NamespaceInode: 88, WorkloadAddress: netip.MustParseAddr("10.20.0.1"), OverlayAddress: endpoint.OverlayAddress, PolicyDigest: digest, ViewVersion: store.view.Version, VerifiedAt: time.Now().UTC()}
	request := BondEndpointPublicationRequest{ExpectedVersion: 0, Endpoint: endpoint, Evidence: evidence, Healthy: true}
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	path := "/v1/agent/bond-endpoints?node_id=node-a"
	rr := httptest.NewRecorder()
	NewHandler(store).ServeHTTP(rr, assignmentRequest(t, cert, http.MethodPost, path, string(body), true))
	if rr.Code != http.StatusOK {
		t.Fatalf("publish status=%d want %d body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
	var published state.EndpointRecord
	if err := json.Unmarshal(rr.Body.Bytes(), &published); err != nil {
		t.Fatal(err)
	}
	if store.publishCalls != 1 || !store.endpoint.Ready || store.expected != 0 || store.identity != identity || published.Version != 1 {
		t.Fatalf("published=%#v calls=%d endpoint=%#v expected=%d identity=%#v", published, store.publishCalls, store.endpoint, store.expected, store.identity)
	}

	for _, tc := range []struct {
		name     string
		mutate   func(*BondEndpointPublicationRequest)
		storeErr error
	}{
		{name: "stale fencing epoch", mutate: func(r *BondEndpointPublicationRequest) {
			r.Endpoint.Identity.FencingEpoch++
			r.Evidence.Identity.FencingEpoch++
		}, storeErr: state.ErrConflict},
		{name: "evidence identity mismatch", mutate: func(r *BondEndpointPublicationRequest) { r.Evidence.Identity.FencingEpoch++ }},
		{name: "digest mismatch", mutate: func(r *BondEndpointPublicationRequest) { r.Evidence.PolicyDigest = "sha256:" + strings.Repeat("0", 64) }},
		{name: "view version mismatch", mutate: func(r *BondEndpointPublicationRequest) { r.Evidence.ViewVersion-- }},
		{name: "endpoint node mismatch", mutate: func(r *BondEndpointPublicationRequest) { r.Endpoint.NodeID = "node-b" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caseStore := newBondAPIRecorder(t, cert)
			caseStore.publishErr = tc.storeErr
			requestCopy := request
			tc.mutate(&requestCopy)
			if tc.name == "stale fencing epoch" {
				digest, err := network.PolicyDigest(network.InstallRequest{Spec: caseStore.atom.Spec, Identity: requestCopy.Endpoint.Identity, NodeID: "node-a", LocalEndpoint: requestCopy.Endpoint, ViewVersion: caseStore.view.Version})
				if err != nil {
					t.Fatal(err)
				}
				requestCopy.Evidence.PolicyDigest = digest
			}
			body, err := json.Marshal(requestCopy)
			if err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			NewHandler(caseStore).ServeHTTP(response, assignmentRequest(t, cert, http.MethodPost, path, string(body), true))
			if tc.name == "stale fencing epoch" && response.Code != http.StatusConflict {
				t.Fatalf("stale fencing epoch status=%d want %d body=%s", response.Code, http.StatusConflict, response.Body.String())
			}
			if response.Code < 400 || response.Code >= 500 {
				t.Fatalf("invalid publication status=%d body=%s", response.Code, response.Body.String())
			}
			if tc.name != "stale fencing epoch" && caseStore.publishCalls != 0 {
				t.Fatal("invalid evidence reached persistence")
			}
			if tc.name == "stale fencing epoch" && caseStore.publishCalls != 1 {
				t.Fatalf("stale epoch did not reach exact-epoch persistence: calls=%d", caseStore.publishCalls)
			}
		})
	}
}

func TestUnhealthyBondEndpointWithdrawsExactEpoch(t *testing.T) {
	cert := certificate(t)
	store := newBondAPIRecorder(t, cert)
	identity := network.AssignmentIdentity{AtomID: "atom-a", Generation: 3, Replica: 0, AssignmentID: "assignment-a", FencingEpoch: 4}
	request := BondEndpointPublicationRequest{ExpectedVersion: 1, Endpoint: network.Endpoint{Identity: identity, Service: domain.ServiceIdentity{Namespace: "default", Name: "demo"}, NodeID: "node-a", OverlayAddress: netip.MustParseAddr("10.240.0.1")}, Healthy: false}
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	NewHandler(store).ServeHTTP(rr, assignmentRequest(t, cert, http.MethodPost, "/v1/agent/bond-endpoints?node_id=node-a", string(body), true))
	if rr.Code != http.StatusNoContent || store.withdrawals != 1 || store.publishCalls != 0 || store.identity != identity {
		t.Fatalf("status=%d withdraw=%d publish=%d identity=%#v body=%s", rr.Code, store.withdrawals, store.publishCalls, store.identity, rr.Body.String())
	}
}

func TestBondViewClientRejectsNonMonotonicAndExpiredSnapshots(t *testing.T) {
	calls := 0
	minimums := make([]string, 0, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		minimums = append(minimums, r.URL.Query().Get("min_version"))
		w.Header().Set("Content-Type", "application/json")
		version := int64(4)
		if calls > 1 {
			version = 3
		}
		now := time.Now().UTC()
		_ = json.NewEncoder(w).Encode(state.BondNetworkView{Version: version, EvaluatedAt: now, ValidUntil: now.Add(time.Minute), Peers: []state.NodeOverlay{}, Endpoints: []state.EndpointRecord{}})
	}))
	defer server.Close()
	u, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{serverURL: u, http: server.Client()}
	first, err := client.GetBondNetworkView(context.Background(), "node-a", "atom-a", 3)
	if err != nil || first.Version != 4 {
		t.Fatalf("first view=%#v err=%v", first, err)
	}
	if _, err := client.GetBondNetworkView(context.Background(), "node-a", "atom-a", 3); err == nil {
		t.Fatal("accepted a lower network view version")
	}
	if len(minimums) != 2 || minimums[0] != "" || minimums[1] != "4" {
		t.Fatalf("minimum version query history=%v", minimums)
	}
}

func TestBondNetworkClientUsesVerifiedMTLSForViewAndEndpoint(t *testing.T) {
	pki := makeClientPKI(t)
	pair, err := tls.LoadX509KeyPair(pki.certFile, pki.keyFile)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	store := newBondAPIRecorder(t, leaf)
	server := startMTLSServer(t, pki, NewHandler(store))
	client, err := NewClient(server.URL, pki.certFile, pki.keyFile, pki.caFile)
	if err != nil {
		t.Fatal(err)
	}
	defer client.http.CloseIdleConnections()
	ctx := context.Background()
	view, err := client.GetBondNetworkView(ctx, "node-a", "atom-a", 3)
	if err != nil || view.Version != store.view.Version {
		t.Fatalf("mTLS view=%#v err=%v", view, err)
	}
	identity := network.AssignmentIdentity{AtomID: "atom-a", Generation: 3, Replica: 0, AssignmentID: "assignment-a", FencingEpoch: 4}
	endpoint := network.Endpoint{Identity: identity, Service: store.atom.Spec.ServiceIdentity(), NodeID: "node-a", OverlayAddress: netip.MustParseAddr("10.240.0.1")}
	digest, err := network.PolicyDigest(network.InstallRequest{Spec: store.atom.Spec, Identity: identity, NodeID: "node-a", LocalEndpoint: endpoint, ViewVersion: view.Version})
	if err != nil {
		t.Fatal(err)
	}
	evidence := network.Evidence{ProviderVersion: "atomik/linux-test", Identity: identity, NamespaceInode: 88, WorkloadAddress: netip.MustParseAddr("10.20.0.1"), OverlayAddress: endpoint.OverlayAddress, PolicyDigest: digest, ViewVersion: view.Version, VerifiedAt: time.Now().UTC()}
	published, err := client.PublishBondEndpoint(ctx, "node-a", BondEndpointPublicationRequest{ExpectedVersion: 0, Endpoint: endpoint, Evidence: evidence, Healthy: true})
	if err != nil || published.Version != 1 || !published.Ready {
		t.Fatalf("mTLS endpoint=%#v err=%v", published, err)
	}
}

func TestBondViewDoesNotResolveServiceWithoutMatchingBond(t *testing.T) {
	spec := domain.AtomSpec{Name: "api", Namespace: "default"}
	service := domain.ServiceIdentity{Namespace: "payments", Name: "ledger"}
	now := time.Now().UTC()
	view := state.BondNetworkView{Version: 1, EvaluatedAt: now, ValidUntil: now.Add(time.Minute), Peers: []state.NodeOverlay{}, Endpoints: []state.EndpointRecord{{Endpoint: network.Endpoint{Identity: network.AssignmentIdentity{AtomID: "atom-ledger", Generation: 1, Replica: 0, AssignmentID: "assignment-ledger", FencingEpoch: 1}, Service: service, NodeID: "node-ledger", OverlayAddress: netip.MustParseAddr("10.240.0.9")}, Ready: true, Version: 1, PublishedAt: now}}}
	query := "ledger.payments.svc.atomik"
	if got := ResolveBondService(spec, view, query); len(got) != 0 {
		t.Fatalf("unbonded DNS lookup returned endpoints %v", got)
	}
	spec.Network.Bonds = []domain.Bond{{Source: "default/api", Destination: "payments/ledger", Protocol: "tcp", Ports: []uint16{443}}}
	if got := ResolveBondService(spec, view, query); len(got) != 1 || got[0] != netip.MustParseAddr("10.240.0.9") {
		t.Fatalf("bonded DNS lookup returned %v", got)
	}
}

func TestBondStoreErrorDoesNotExposeDetails(t *testing.T) {
	cert := certificate(t)
	store := newBondAPIRecorder(t, cert)
	store.viewErr = errors.New("secret persistence detail")
	rr := httptest.NewRecorder()
	NewHandler(store).ServeHTTP(rr, assignmentRequest(t, cert, http.MethodGet, "/v1/agent/bond-network-view?node_id=node-a&atom_id=atom-a&generation=3", "", true))
	if rr.Code != http.StatusInternalServerError || strings.Contains(rr.Body.String(), "secret persistence detail") {
		t.Fatalf("status=%d leaked store error: %s", rr.Code, rr.Body.String())
	}
}
