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

func boolPointer(value bool) *bool { return &value }

func testBondIdentity() network.AssignmentIdentity {
	return network.AssignmentIdentity{AtomID: "atom-a", Generation: 3, Replica: 0, AssignmentID: "assignment-a", FencingEpoch: 4}
}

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
	published    *state.EndpointRecord
	claimed      *state.EndpointRecord
	revision     domain.Revision
}

func (s *bondAPIRecorder) PublishNodeOverlay(context.Context, string, string, int64, state.NodeOverlay) (state.NodeOverlay, error) {
	return state.NodeOverlay{}, state.ErrInvalid
}

func (s *bondAPIRecorder) GetBondNodeOverlay(context.Context, string) (state.NodeOverlay, error) {
	return state.NodeOverlay{}, state.ErrNotFound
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

func (s *bondAPIRecorder) PublishVerifiedAssignmentEndpoint(ctx context.Context, nodeID, fingerprint string, identity network.AssignmentIdentity, expected, viewVersion int64, validUntil time.Time, endpoint state.EndpointRecord, evidence network.Evidence) (state.EndpointRecord, error) {
	if s.published != nil && s.published.Ready && s.published.Endpoint == endpoint.Endpoint && s.published.Evidence != nil && *s.published.Evidence == evidence && (expected == s.published.Version || expected == s.published.Version-1) {
		return *s.published, nil
	}
	if evidence.ViewVersion != s.view.Version || !time.Now().UTC().Before(validUntil) {
		return state.EndpointRecord{}, state.ErrConflict
	}
	endpoint.Evidence = &evidence
	endpoint.ValidUntil = validUntil
	result, err := s.PublishAssignmentEndpoint(ctx, nodeID, fingerprint, identity, expected, endpoint)
	if err == nil {
		s.published = &result
	}
	return result, err
}

func (s *bondAPIRecorder) ClaimAssignmentEndpoint(_ context.Context, nodeID, fingerprint string, identity network.AssignmentIdentity, expected, viewVersion int64, validUntil time.Time, endpoint state.EndpointRecord, evidence network.Evidence) (state.EndpointRecord, error) {
	if s.claimed != nil && s.claimed.Endpoint == endpoint.Endpoint && s.claimed.Evidence != nil && s.claimed.Evidence.Equal(evidence) && (expected == s.claimed.Version-1 || expected == s.claimed.Version) {
		return *s.claimed, nil
	}
	if nodeID != s.node.ID || fingerprint != s.node.CertificateFingerprint || identity != s.identity && s.identity != (network.AssignmentIdentity{}) || viewVersion != s.view.Version || !time.Now().Before(validUntil) {
		return state.EndpointRecord{}, state.ErrConflict
	}
	endpoint.State, endpoint.Ready, endpoint.Version, endpoint.ValidUntil, endpoint.Evidence = state.EndpointClaimed, false, expected+1, validUntil, &evidence
	s.claimed = &endpoint
	s.view.Version++
	return endpoint, nil
}

func (s *bondAPIRecorder) WithdrawAssignmentEndpoint(_ context.Context, nodeID, fingerprint string, identity network.AssignmentIdentity) error {
	s.withdrawals++
	s.nodeID, s.fingerprint, s.identity = nodeID, fingerprint, identity
	return s.publishErr
}

func (s *bondAPIRecorder) WithdrawAssignmentEndpointVersion(ctx context.Context, nodeID, fingerprint string, identity network.AssignmentIdentity, expected int64) error {
	s.expected = expected
	return s.WithdrawAssignmentEndpoint(ctx, nodeID, fingerprint, identity)
}

func (s *bondAPIRecorder) ListBondNetworkView(_ context.Context, nodeID, atomID string, generation int64) (state.BondNetworkView, error) {
	s.viewCalls++
	s.viewNode, s.viewAtom, s.viewGen = nodeID, atomID, generation
	if s.viewErr != nil {
		return state.BondNetworkView{}, s.viewErr
	}
	return s.view, nil
}

func (s *bondAPIRecorder) ListBondNetworkViewForAssignment(_ context.Context, nodeID string, identity network.AssignmentIdentity) (state.BondNetworkView, error) {
	s.viewCalls++
	s.viewNode, s.viewAtom, s.viewGen, s.identity = nodeID, identity.AtomID, identity.Generation, identity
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
	store.atoms = map[string]domain.Atom{store.atom.Metadata.ID: store.atom}
	specJSON, err := json.Marshal(store.atom.Spec)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	return &bondAPIRecorder{
		assignmentRecorder: store,
		// Atom copies let assignment-feed regressions mix ordinary and bonded workloads.
		view:     state.BondNetworkView{Version: 7, EvaluatedAt: now, ValidUntil: now.Add(time.Minute), Peers: []state.NodeOverlay{}, Endpoints: []state.EndpointRecord{}},
		revision: domain.Revision{AtomID: store.atom.Metadata.ID, Number: store.atom.Metadata.Generation, Spec: specJSON},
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
			path := "/v1/agent/bond-network-view?node_id=" + tc.queryNode + "&atom_id=atom-a&generation=3&assignment_id=assignment-a&replica=0&fencing_epoch=4"
			req := assignmentRequest(t, cert, http.MethodGet, path, "", tc.verified)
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
		"/v1/agent/bond-network-view?node_id=node-a&node_id=node-b&atom_id=atom-a&generation=3&assignment_id=assignment-a&replica=0&fencing_epoch=4",
		"/v1/agent/bond-network-view?node_id=node-a&atom_id=atom-a&generation=0&assignment_id=assignment-a&replica=0&fencing_epoch=4",
		"/v1/agent/bond-network-view?node_id=node-a&atom_id=atom-a&generation=3&assignment_id=assignment-a&replica=0&fencing_epoch=4&extra=x",
		"/v1/agent/bond-network-view?node_id=node-a&atom_id=atom-a&generation=3&assignment_id=assignment-a&replica=0&fencing_epoch=4&min_version=-1",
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
	NewHandler(store).ServeHTTP(rr, assignmentRequest(t, cert, http.MethodGet, "/v1/agent/bond-network-view?node_id=node-a&atom_id=atom-a&generation=3&assignment_id=assignment-a&replica=0&fencing_epoch=4", "", true))
	if rr.Code != http.StatusConflict {
		t.Fatalf("expired view status=%d want %d body=%s", rr.Code, http.StatusConflict, rr.Body.String())
	}

	store = newBondAPIRecorder(t, cert)
	rr = httptest.NewRecorder()
	NewHandler(store).ServeHTTP(rr, assignmentRequest(t, cert, http.MethodGet, "/v1/agent/bond-network-view?node_id=node-a&atom_id=atom-a&generation=3&assignment_id=assignment-a&replica=0&fencing_epoch=4&min_version=8", "", true))
	if rr.Code != http.StatusConflict {
		t.Fatalf("view below minimum version status=%d want %d body=%s", rr.Code, http.StatusConflict, rr.Body.String())
	}
}

func TestAssignmentEnvelopeCarriesBondNetworkViewVersion(t *testing.T) {
	cert := certificate(t)
	store := newBondAPIRecorder(t, cert)
	store.assignments[0].LeaseExpiresAt = time.Now().UTC().Add(time.Minute)
	store.atom.Spec.Network.Bonds = []domain.Bond{{Source: "default/demo", Destination: "default/db", Protocol: "tcp", Ports: []uint16{5432}}}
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

func TestAssignmentFeedQueriesViewsOnlyForBondsAndReusesPageView(t *testing.T) {
	cert := certificate(t)
	t.Run("ordinary assignment remains deliverable when bonded view fails", func(t *testing.T) {
		store := newBondAPIRecorder(t, cert)
		store.viewErr = errors.New("temporary view read failure")
		ordinary := store.assignments[0]
		ordinary.ID = "ordinary-assignment"
		ordinary.AtomID = "ordinary-atom"
		ordinary.LeaseExpiresAt = time.Now().UTC().Add(time.Minute)
		bonded := ordinary
		bonded.ID = "bonded-assignment"
		bonded.AtomID = "bonded-atom"
		store.assignments = []state.AssignmentRecord{ordinary, bonded}
		plain := store.atom
		plain.Metadata.ID = ordinary.AtomID
		plain.Spec.Network.Bonds = nil
		bondedAtom := plain
		bondedAtom.Metadata.ID = bonded.AtomID
		bondedAtom.Spec.Network.Bonds = []domain.Bond{{Source: "default/demo", Destination: "default/db", Protocol: "tcp", Ports: []uint16{5432}}}
		store.atoms[ordinary.AtomID], store.atoms[bonded.AtomID] = plain, bondedAtom
		rr := httptest.NewRecorder()
		NewHandler(store).ServeHTTP(rr, assignmentRequest(t, cert, http.MethodGet, "/v1/agent/assignments?node_id=node-a", "", true))
		var page AssignmentPage
		if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &page) != nil || len(page.Items) != 2 || store.viewCalls != 1 {
			t.Fatalf("status=%d items=%d view calls=%d body=%s", rr.Code, len(page.Items), store.viewCalls, rr.Body.String())
		}
	})
	t.Run("same source generation reuses one view", func(t *testing.T) {
		store := newBondAPIRecorder(t, cert)
		store.atom.Spec.Network.Bonds = []domain.Bond{{Source: "default/demo", Destination: "default/db", Protocol: "tcp", Ports: []uint16{5432}}}
		store.atoms[store.atom.Metadata.ID] = store.atom
		first, second := store.assignments[0], store.assignments[0]
		first.ID, second.ID = "assignment-one", "assignment-two"
		first.Replica, second.Replica = 0, 1
		first.LeaseExpiresAt, second.LeaseExpiresAt = time.Now().UTC().Add(time.Minute), time.Now().UTC().Add(time.Minute)
		store.assignments = []state.AssignmentRecord{first, second}
		rr := httptest.NewRecorder()
		NewHandler(store).ServeHTTP(rr, assignmentRequest(t, cert, http.MethodGet, "/v1/agent/assignments?node_id=node-a", "", true))
		if rr.Code != http.StatusOK || store.viewCalls != 1 {
			t.Fatalf("status=%d view calls=%d body=%s", rr.Code, store.viewCalls, rr.Body.String())
		}
	})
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
	evidence := network.Evidence{ProviderVersion: network.SupportedBondProviderVersion, Identity: identity, NamespaceInode: 88, WorkloadAddress: netip.MustParseAddr("10.20.0.1"), OverlayAddress: endpoint.OverlayAddress, PolicyDigest: digest, ViewVersion: store.view.Version, VerifiedAt: time.Now().UTC()}
	request := BondEndpointPublicationRequest{ExpectedVersion: 0, Endpoint: endpoint, Evidence: evidence, Healthy: boolPointer(true)}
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
	store.view.Version++ // a lost HTTP response may be retried after another durable view write
	retry := httptest.NewRecorder()
	NewHandler(store).ServeHTTP(retry, assignmentRequest(t, cert, http.MethodPost, path, string(body), true))
	if retry.Code != http.StatusOK || store.publishCalls != 1 {
		t.Fatalf("exact stale-view retry status=%d publish calls=%d body=%s", retry.Code, store.publishCalls, retry.Body.String())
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
		{name: "unsupported provider", mutate: func(r *BondEndpointPublicationRequest) { r.Evidence.ProviderVersion = "atomik/linux-v999" }},
		{name: "far future evidence", mutate: func(r *BondEndpointPublicationRequest) {
			r.Evidence.VerifiedAt = time.Now().UTC().Add(network.ProviderClockSkewTolerance + time.Second)
		}},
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
	request := BondEndpointPublicationRequest{ExpectedVersion: 1, Endpoint: network.Endpoint{Identity: identity, Service: domain.ServiceIdentity{Namespace: "default", Name: "demo"}, NodeID: "node-a", OverlayAddress: netip.MustParseAddr("10.240.0.1")}, Healthy: boolPointer(false)}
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

func TestBondEndpointHealthMustBeExplicit(t *testing.T) {
	cert := certificate(t)
	store := newBondAPIRecorder(t, cert)
	identity := network.AssignmentIdentity{AtomID: "atom-a", Generation: 3, Replica: 0, AssignmentID: "assignment-a", FencingEpoch: 4}
	endpoint := network.Endpoint{Identity: identity, Service: domain.ServiceIdentity{Namespace: "default", Name: "demo"}, NodeID: "node-a", OverlayAddress: netip.MustParseAddr("10.240.0.1")}
	body, _ := json.Marshal(map[string]any{"expected_version": 0, "endpoint": endpoint})
	rr := httptest.NewRecorder()
	NewHandler(store).ServeHTTP(rr, assignmentRequest(t, cert, http.MethodPost, "/v1/agent/bond-endpoints?node_id=node-a", string(body), true))
	if rr.Code != http.StatusBadRequest || store.publishCalls != 0 || store.withdrawals != 0 {
		t.Fatalf("omitted health status=%d publish=%d withdraw=%d body=%s", rr.Code, store.publishCalls, store.withdrawals, rr.Body.String())
	}
}

func TestBondEndpointClaimRequiresExactNodeAndPolicyEvidence(t *testing.T) {
	cert := certificate(t)
	store := newBondAPIRecorder(t, cert)
	identity := testBondIdentity()
	endpoint := network.Endpoint{Identity: identity, Service: store.atom.Spec.ServiceIdentity(), NodeID: "node-a", OverlayAddress: netip.MustParseAddr("10.240.0.22")}
	install := network.InstallRequest{Spec: store.atom.Spec, Identity: identity, NodeID: "node-a", LocalEndpoint: endpoint, ViewVersion: store.view.Version, ViewValidUntil: store.view.ValidUntil}
	digest, err := network.PolicyDigest(install)
	if err != nil {
		t.Fatal(err)
	}
	evidence := network.Evidence{ProviderVersion: network.SupportedBondProviderVersion, Identity: identity, NamespaceInode: 99, WorkloadAddress: netip.MustParseAddr("10.20.0.22"), OverlayAddress: endpoint.OverlayAddress, PolicyDigest: digest, ViewVersion: store.view.Version, VerifiedAt: time.Now().UTC()}
	claim := BondEndpointClaimRequest{Endpoint: endpoint, Evidence: evidence}
	for _, tc := range []struct {
		name, path string
		want       int
		alter      func(*BondEndpointClaimRequest)
	}{
		{name: "wrong node", path: "/v1/agent/bond-endpoint-claims?node_id=node-b", want: http.StatusForbidden},
		{name: "wrong evidence", path: "/v1/agent/bond-endpoint-claims?node_id=node-a", want: http.StatusConflict, alter: func(c *BondEndpointClaimRequest) { c.Evidence.PolicyDigest = "sha256:" + strings.Repeat("0", 64) }},
		{name: "successful claim", path: "/v1/agent/bond-endpoint-claims?node_id=node-a", want: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := claim
			if tc.alter != nil {
				tc.alter(&request)
			}
			payload, _ := json.Marshal(request)
			rr := httptest.NewRecorder()
			NewHandler(store).ServeHTTP(rr, assignmentRequest(t, cert, http.MethodPost, tc.path, string(payload), true))
			if rr.Code != tc.want {
				t.Fatalf("status=%d want=%d body=%s", rr.Code, tc.want, rr.Body.String())
			}
			if tc.want == http.StatusOK {
				var record state.EndpointRecord
				if err := json.Unmarshal(rr.Body.Bytes(), &record); err != nil || record.State != state.EndpointClaimed || record.Ready || record.Endpoint != endpoint {
					t.Fatalf("claimed record=%+v err=%v", record, err)
				}
				// Simulate a lost first response: the view version has advanced,
				// but the same authenticated request must receive the durable claim.
				if tc.name == "successful claim" {
					retry := httptest.NewRecorder()
					NewHandler(store).ServeHTTP(retry, assignmentRequest(t, cert, http.MethodPost, tc.path, string(payload), true))
					var replay state.EndpointRecord
					if retry.Code != http.StatusOK || json.Unmarshal(retry.Body.Bytes(), &replay) != nil || replay.Version != record.Version || replay.Evidence == nil || !replay.Evidence.Equal(evidence) {
						t.Fatalf("claim replay status=%d record=%+v body=%s", retry.Code, replay, retry.Body.String())
					}
				}
			}
		})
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
	first, err := client.GetBondNetworkViewForAssignment(context.Background(), "node-a", testBondIdentity())
	if err != nil || first.Version != 4 {
		t.Fatalf("first view=%#v err=%v", first, err)
	}
	if _, err := client.GetBondNetworkViewForAssignment(context.Background(), "node-a", testBondIdentity()); err == nil {
		t.Fatal("accepted a lower network view version")
	}
	if len(minimums) != 2 || minimums[0] != "" || minimums[1] != "4" {
		t.Fatalf("minimum version query history=%v", minimums)
	}
	expiredServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		now := time.Now().UTC()
		_ = json.NewEncoder(w).Encode(state.BondNetworkView{Version: 1, EvaluatedAt: now.Add(-time.Minute), ValidUntil: now.Add(-time.Second), Peers: []state.NodeOverlay{}, Endpoints: []state.EndpointRecord{}})
	}))
	defer expiredServer.Close()
	expiredURL, _ := url.Parse(expiredServer.URL)
	expiredClient := &Client{serverURL: expiredURL, http: expiredServer.Client()}
	if _, err := expiredClient.GetBondNetworkViewForAssignment(context.Background(), "node-a", testBondIdentity()); err == nil {
		t.Fatal("accepted expired Bond network view")
	}
}

func TestBondViewClientAllowsSameVersionContentChangeOnlyAfterExpiry(t *testing.T) {
	calls := 0
	firstUntil := time.Now().UTC().Add(200 * time.Millisecond)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		now := time.Now().UTC()
		validUntil := firstUntil
		port := uint16(51820)
		if calls > 1 {
			port = 51821
		}
		if calls > 2 {
			validUntil = now.Add(time.Minute)
		}
		_ = json.NewEncoder(w).Encode(state.BondNetworkView{Version: 9, EvaluatedAt: now, ValidUntil: validUntil, Peers: []state.NodeOverlay{{NodeID: "node-peer", Version: 1, UnderlayAddress: netip.MustParseAddr("203.0.113.2"), ListenPort: port, OverlayCIDR: netip.MustParsePrefix("10.240.0.0/24"), PublicKey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}}, Endpoints: []state.EndpointRecord{}})
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	client := &Client{serverURL: u, http: server.Client()}
	if _, err := client.GetBondNetworkViewForAssignment(context.Background(), "node-a", testBondIdentity()); err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetBondNetworkViewForAssignment(context.Background(), "node-a", testBondIdentity()); err == nil {
		t.Fatal("accepted changed same-version view before prior ValidUntil")
	}
	time.Sleep(time.Until(firstUntil) + 10*time.Millisecond)
	if _, err := client.GetBondNetworkViewForAssignment(context.Background(), "node-a", testBondIdentity()); err != nil {
		t.Fatalf("rejected changed same-version view after prior ValidUntil: %v", err)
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
	store.view.Peers = []state.NodeOverlay{{NodeID: "node-peer", Version: 1, UnderlayAddress: netip.MustParseAddr("203.0.113.2"), ListenPort: 51820, OverlayCIDR: netip.MustParsePrefix("10.241.0.0/24"), PublicKey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}}
	server := startMTLSServer(t, pki, NewHandler(store))
	client, err := NewClient(server.URL, pki.certFile, pki.keyFile, pki.caFile)
	if err != nil {
		t.Fatal(err)
	}
	defer client.http.CloseIdleConnections()
	ctx := context.Background()
	identity := testBondIdentity()
	view, err := client.GetBondNetworkViewForAssignment(ctx, "node-a", identity)
	if err != nil || view.Version != store.view.Version {
		t.Fatalf("mTLS view=%#v err=%v", view, err)
	}
	endpoint := network.Endpoint{Identity: identity, Service: store.atom.Spec.ServiceIdentity(), NodeID: "node-a", OverlayAddress: netip.MustParseAddr("10.240.0.1")}
	install := network.InstallRequest{Spec: store.atom.Spec, Identity: identity, NodeID: "node-a", LocalEndpoint: endpoint, ViewVersion: view.Version, ViewValidUntil: view.ValidUntil}
	for _, peer := range view.Peers {
		install.Peers = append(install.Peers, network.NodePeer{NodeID: peer.NodeID, UnderlayAddress: peer.UnderlayAddress, ListenPort: peer.ListenPort, OverlayCIDR: peer.OverlayCIDR, PublicKey: peer.PublicKey})
	}
	digest, err := network.PolicyDigest(install)
	if err != nil {
		t.Fatal(err)
	}
	evidence := network.Evidence{ProviderVersion: network.SupportedBondProviderVersion, Identity: identity, NamespaceInode: 88, WorkloadAddress: netip.MustParseAddr("10.20.0.1"), OverlayAddress: endpoint.OverlayAddress, PolicyDigest: digest, ViewVersion: view.Version, VerifiedAt: time.Now()}
	publication := BondEndpointPublicationRequest{ExpectedVersion: 0, Endpoint: endpoint, Evidence: evidence, Healthy: boolPointer(true)}
	published, err := client.PublishBondEndpoint(ctx, "node-a", publication)
	if err != nil || published.Version != 1 || !published.Ready {
		t.Fatalf("mTLS endpoint=%#v err=%v", published, err)
	}
	publication.ExpectedVersion = published.Version
	ack, err := client.PublishBondEndpoint(ctx, "node-a", publication)
	if err != nil || ack.Version != published.Version || ack.Evidence == nil || !ack.Evidence.Equal(evidence) {
		t.Fatalf("same-version idempotent acknowledgment=%#v err=%v", ack, err)
	}
}

func TestBondViewDoesNotResolveServiceWithoutMatchingBond(t *testing.T) {
	spec := domain.AtomSpec{Name: "api", Namespace: "default"}
	service := domain.ServiceIdentity{Namespace: "payments", Name: "ledger"}
	now := time.Now().UTC()
	view := state.BondNetworkView{Version: 1, EvaluatedAt: now, ValidUntil: now.Add(time.Minute), Peers: []state.NodeOverlay{}, Endpoints: []state.EndpointRecord{{Endpoint: network.Endpoint{Identity: network.AssignmentIdentity{AtomID: "atom-ledger", Generation: 1, Replica: 0, AssignmentID: "assignment-ledger", FencingEpoch: 1}, Service: service, NodeID: "node-ledger", OverlayAddress: netip.MustParseAddr("10.240.0.9")}, State: state.EndpointReady, Ready: true, Version: 1, PublishedAt: now}}}
	query := "ledger.payments.svc.atomik"
	if got := ResolveBondService(spec, view, query); len(got) != 0 {
		t.Fatalf("unbonded DNS lookup returned endpoints %v", got)
	}
	spec.Network.Bonds = []domain.Bond{{Source: "default/api", Destination: "payments/ledger", Protocol: "tcp", Ports: []uint16{443}}}
	view.Endpoints[0].State = state.EndpointClaimed
	if got := ResolveBondService(spec, view, query); len(got) != 0 {
		t.Fatalf("claimed endpoint leaked into DNS: %v", got)
	}
	view.Endpoints[0].State = state.EndpointReady
	if got := ResolveBondService(spec, view, query); len(got) != 1 || got[0] != netip.MustParseAddr("10.240.0.9") {
		t.Fatalf("bonded DNS lookup returned %v", got)
	}
	view.IngressRules = []state.BondIngressRule{{Source: view.Endpoints[0].Endpoint, Protocol: domain.BondTCP, Ports: []uint16{443}, ValidUntil: now.Add(2 * time.Minute)}}
	if err := validateBondNetworkView(view, now); err == nil {
		t.Fatal("accepted ingress rule that outlives its pinned view")
	}
}

func TestBondStoreErrorDoesNotExposeDetails(t *testing.T) {
	cert := certificate(t)
	store := newBondAPIRecorder(t, cert)
	store.viewErr = errors.New("secret persistence detail")
	rr := httptest.NewRecorder()
	NewHandler(store).ServeHTTP(rr, assignmentRequest(t, cert, http.MethodGet, "/v1/agent/bond-network-view?node_id=node-a&atom_id=atom-a&generation=3&assignment_id=assignment-a&replica=0&fencing_epoch=4", "", true))
	if rr.Code != http.StatusInternalServerError || strings.Contains(rr.Body.String(), "secret persistence detail") {
		t.Fatalf("status=%d leaked store error: %s", rr.Code, rr.Body.String())
	}
}
