package agent

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/state"
)

type assignmentRecorder struct {
	node                                                                                                   state.NodeRecord
	atom                                                                                                   domain.Atom
	atoms                                                                                                  map[string]domain.Atom
	assignments                                                                                            []state.AssignmentRecord
	getNodeCalls, getAtomCalls, listCalls, ackCalls, startingCalls, startedCalls, renewCalls, stoppedCalls int
	recoveryCalls                                                                                          int
	nodeID, fingerprint, assignmentID                                                                      string
	epoch                                                                                                  int64
	renewFor                                                                                               time.Duration
	err, getErr, getAtomErr                                                                                error
}

func (s *assignmentRecorder) RecordNodeHeartbeat(context.Context, string, string, state.NodeHeartbeat) (state.EnrolledNode, error) {
	return state.EnrolledNode{}, nil
}
func (s *assignmentRecorder) GetNode(_ context.Context, id string) (state.NodeRecord, error) {
	s.getNodeCalls++
	if s.getErr != nil {
		return state.NodeRecord{}, s.getErr
	}
	if id != s.node.ID {
		return state.NodeRecord{}, state.ErrNotFound
	}
	return s.node, nil
}
func (s *assignmentRecorder) GetAtom(_ context.Context, id string) (domain.Atom, error) {
	s.getAtomCalls++
	if s.getAtomErr != nil {
		return domain.Atom{}, s.getAtomErr
	}
	if id != s.atom.Metadata.ID {
		if atom, ok := s.atoms[id]; ok {
			return atom, nil
		}
		return domain.Atom{}, state.ErrNotFound
	}
	return s.atom, nil
}
func (s *assignmentRecorder) ListAssignmentsForNode(_ context.Context, id string, limit, offset int) ([]state.AssignmentRecord, error) {
	s.listCalls++
	s.nodeID = id
	if s.err != nil {
		return nil, s.err
	}
	if offset >= len(s.assignments) {
		return []state.AssignmentRecord{}, nil
	}
	end := offset + limit
	if end > len(s.assignments) {
		end = len(s.assignments)
	}
	return s.assignments[offset:end], nil
}
func (s *assignmentRecorder) AcknowledgeAssignment(_ context.Context, id, nodeID, fingerprint string, epoch int64) (state.AssignmentRecord, error) {
	s.ackCalls++
	s.assignmentID, s.nodeID, s.fingerprint, s.epoch = id, nodeID, fingerprint, epoch
	return state.AssignmentRecord{}, s.err
}
func (s *assignmentRecorder) MarkAssignmentStarting(_ context.Context, id, nodeID, fingerprint string, epoch int64) (state.AssignmentRecord, error) {
	s.startingCalls++
	s.assignmentID, s.nodeID, s.fingerprint, s.epoch = id, nodeID, fingerprint, epoch
	return state.AssignmentRecord{}, s.err
}
func (s *assignmentRecorder) MarkAssignmentStarted(_ context.Context, id, nodeID, fingerprint string, epoch int64) (state.AssignmentRecord, error) {
	s.startedCalls++
	s.assignmentID, s.nodeID, s.fingerprint, s.epoch = id, nodeID, fingerprint, epoch
	return state.AssignmentRecord{}, s.err
}
func (s *assignmentRecorder) RenewAssignmentLease(_ context.Context, id, nodeID, fingerprint string, epoch int64, d time.Duration) (state.AssignmentRecord, error) {
	s.renewCalls++
	s.assignmentID, s.nodeID, s.fingerprint, s.epoch, s.renewFor = id, nodeID, fingerprint, epoch, d
	return state.AssignmentRecord{}, s.err
}
func (s *assignmentRecorder) MarkAssignmentStopped(_ context.Context, id, nodeID, fingerprint string, epoch int64) (state.AssignmentRecord, error) {
	s.stoppedCalls++
	s.assignmentID, s.nodeID, s.fingerprint, s.epoch = id, nodeID, fingerprint, epoch
	return state.AssignmentRecord{}, s.err
}

func (s *assignmentRecorder) RecordAgentRecoveryDecision(_ context.Context, nodeID, fingerprint, assignmentID string, epoch int64, decision, reasonCode string) (state.AgentRecoveryDecision, error) {
	s.recoveryCalls++
	s.nodeID, s.fingerprint, s.assignmentID, s.epoch = nodeID, fingerprint, assignmentID, epoch
	return state.AgentRecoveryDecision{NodeID: nodeID, AssignmentID: assignmentID, FencingEpoch: epoch, Decision: decision, ReasonCode: reasonCode}, s.err
}
func assignmentRequest(t *testing.T, cert *x509.Certificate, method, path, body string, verified bool) *http.Request {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	return requestWithTLS(req, []*x509.Certificate{cert}, verified)
}
func assignmentStoreFor(cert *x509.Certificate) *assignmentRecorder {
	fp := sha256.Sum256(cert.Raw)
	return &assignmentRecorder{
		node:        state.NodeRecord{ID: "node-a", CertificateFingerprint: hex.EncodeToString(fp[:]), Status: state.NodeStatusApproved},
		atom:        domain.Atom{Metadata: domain.ObjectMeta{ID: "atom-a", Generation: 3}, Spec: domain.AtomSpec{Name: "demo", Runtime: domain.RuntimeNative, Artifact: "/opt/demo"}},
		assignments: []state.AssignmentRecord{{ID: "assignment-a", AtomID: "atom-a", Generation: 3, NodeID: "node-a", FencingEpoch: 4, State: state.AssignmentProposed}},
	}
}

func TestAssignmentGETRequiresApprovedMatchingCertificate(t *testing.T) {
	cert := certificate(t)
	for _, tc := range []struct {
		name        string
		status      string
		fingerprint string
		verified    bool
		want        int
	}{{"approved", state.NodeStatusApproved, "", true, http.StatusOK}, {"revoked", state.NodeStatusRevoked, "", true, http.StatusForbidden}, {"wrong cert", state.NodeStatusApproved, strings.Repeat("0", 64), true, http.StatusForbidden}, {"unverified", state.NodeStatusApproved, "", false, http.StatusUnauthorized}} {
		t.Run(tc.name, func(t *testing.T) {
			store := assignmentStoreFor(cert)
			store.node.Status = tc.status
			if tc.name == "approved" {
				requestedAt := time.Now().UTC()
				store.assignments[0].StopRequestedAt = &requestedAt
			}
			if tc.fingerprint != "" {
				store.node.CertificateFingerprint = tc.fingerprint
			}
			rr := httptest.NewRecorder()
			NewHandler(store).ServeHTTP(rr, assignmentRequest(t, cert, "GET", "/v1/agent/assignments?node_id=node-a", "", tc.verified))
			if rr.Code != tc.want {
				t.Fatalf("status=%d want %d body=%s", rr.Code, tc.want, rr.Body.String())
			}
			if tc.want == http.StatusOK && (store.listCalls != 1 || store.nodeID != "node-a") {
				t.Fatalf("list calls=%d node=%s", store.listCalls, store.nodeID)
			}
			if tc.want == http.StatusOK && !strings.Contains(rr.Body.String(), `"stop_requested_at":"`) {
				t.Fatalf("stop request was not exposed to node: %s", rr.Body.String())
			}
			if tc.want != http.StatusOK && store.listCalls != 0 {
				t.Fatal("listed assignments for unauthorized node")
			}
		})
	}
}

func TestRecoveryDecisionRequiresApprovedCertificateAndPersists(t *testing.T) {
	cert := certificate(t)
	store := assignmentStoreFor(cert)
	req := assignmentRequest(t, cert, http.MethodPost, "/v1/agent/recovery-decisions?node_id=node-a", `{"assignment_id":"assignment-a","fencing_epoch":4,"decision":"blocked","reason_code":"running_process_not_found"}`, true)
	rr := httptest.NewRecorder()
	NewHandler(store).ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent || store.recoveryCalls != 1 || store.nodeID != "node-a" || store.fingerprint != store.node.CertificateFingerprint || store.assignmentID != "assignment-a" || store.epoch != 4 {
		t.Fatalf("status=%d calls=%d node=%q fingerprint=%q assignment=%q epoch=%d body=%s", rr.Code, store.recoveryCalls, store.nodeID, store.fingerprint, store.assignmentID, store.epoch, rr.Body.String())
	}
	wrongCert := certificate(t)
	unauthorized := assignmentRequest(t, wrongCert, http.MethodPost, "/v1/agent/recovery-decisions?node_id=node-a", `{"assignment_id":"assignment-a","fencing_epoch":4,"decision":"blocked","reason_code":"running_process_not_found"}`, true)
	rr = httptest.NewRecorder()
	NewHandler(store).ServeHTTP(rr, unauthorized)
	if rr.Code != http.StatusForbidden || store.recoveryCalls != 1 {
		t.Fatalf("unapproved certificate status=%d calls=%d", rr.Code, store.recoveryCalls)
	}
}

func TestAssignmentListIncludesSpecOnlyForMatchingGeneration(t *testing.T) {
	cert := certificate(t)
	store := assignmentStoreFor(cert)
	store.assignments = append(store.assignments, state.AssignmentRecord{
		ID: "assignment-stale", AtomID: "atom-a", Generation: 2, NodeID: "node-a", FencingEpoch: 1, State: state.AssignmentUnknown,
	})
	rr := httptest.NewRecorder()
	NewHandler(store).ServeHTTP(rr, assignmentRequest(t, cert, "GET", "/v1/agent/assignments?node_id=node-a", "", true))
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	var page AssignmentPage
	if err := json.Unmarshal(rr.Body.Bytes(), &page); err != nil {
		t.Fatalf("decode page: %v", err)
	}
	got := page.Items
	if len(got) != 2 || got[0].Assignment.ID != "assignment-a" || got[0].Spec == nil || got[0].Spec.Name != "demo" {
		t.Fatalf("matching generation envelope=%#v", got)
	}
	if got[1].Assignment.ID != "assignment-stale" || got[1].Spec != nil || got[1].SpecCurrent {
		t.Fatalf("stale generation envelope=%#v", got[1])
	}
	if store.getAtomCalls != 2 {
		t.Fatalf("GetAtom calls=%d want 2", store.getAtomCalls)
	}
}

func TestAssignmentListIsPaginatedAndSharesSpecsPerGeneration(t *testing.T) {
	cert := certificate(t)
	store := assignmentStoreFor(cert)
	store.assignments = make([]state.AssignmentRecord, assignmentFeedPageSize+1)
	for i := range store.assignments {
		store.assignments[i] = state.AssignmentRecord{ID: "assignment-" + strconv.Itoa(i), AtomID: "atom-a", Generation: 3, NodeID: "node-a", FencingEpoch: int64(i + 1), State: state.AssignmentProposed}
	}
	rr := httptest.NewRecorder()
	NewAssignmentHandler(store).ServeHTTP(rr, assignmentRequest(t, cert, "GET", "/v1/agent/assignments?node_id=node-a", "", true))
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	var page AssignmentPage
	if err := json.Unmarshal(rr.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != assignmentFeedPageSize || !page.HasMore || page.NextOffset != assignmentFeedPageSize {
		t.Fatalf("first page has %d items, more=%v next=%d", len(page.Items), page.HasMore, page.NextOffset)
	}
	if page.Items[0].Spec == nil || !page.Items[0].SpecCurrent {
		t.Fatal("first current generation assignment lacks its spec")
	}
	for i := 1; i < len(page.Items); i++ {
		if page.Items[i].Spec != nil || !page.Items[i].SpecCurrent {
			t.Fatalf("spec repeated or current marker missing at item %d", i)
		}
	}
	rr = httptest.NewRecorder()
	NewAssignmentHandler(store).ServeHTTP(rr, assignmentRequest(t, cert, "GET", "/v1/agent/assignments?node_id=node-a&limit=64&offset=64", "", true))
	if rr.Code != http.StatusOK {
		t.Fatalf("second page status=%d body=%s", rr.Code, rr.Body.String())
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || page.HasMore || page.NextOffset != assignmentFeedPageSize+1 {
		t.Fatalf("second page=%#v", page)
	}
}

func TestAssignmentTransitionsUseTLSIdentityAndFixedRenewal(t *testing.T) {
	cert := certificate(t)
	for _, tc := range []struct {
		action                                 string
		ack, renew, stopped, starting, started int
	}{{"ack", 1, 0, 0, 0, 0}, {"starting", 0, 0, 0, 1, 0}, {"started", 0, 0, 0, 0, 1}, {"lease-renewal", 0, 1, 0, 0, 0}, {"stopped", 0, 0, 1, 0, 0}} {
		t.Run(tc.action, func(t *testing.T) {
			store := assignmentStoreFor(cert)
			rr := httptest.NewRecorder()
			NewHandler(store).ServeHTTP(rr, assignmentRequest(t, cert, "POST", "/v1/agent/assignments/assignment-a/"+tc.action+"?node_id=node-a", `{"fencing_epoch":4}`, true))
			if rr.Code != http.StatusNoContent {
				t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
			}
			if store.ackCalls != tc.ack || store.renewCalls != tc.renew || store.stoppedCalls != tc.stopped || store.startingCalls != tc.starting || store.startedCalls != tc.started {
				t.Fatalf("ack=%d renew=%d stopped=%d starting=%d started=%d", store.ackCalls, store.renewCalls, store.stoppedCalls, store.startingCalls, store.startedCalls)
			}
			sum := sha256.Sum256(cert.Raw)
			if store.nodeID != "node-a" || store.fingerprint != hex.EncodeToString(sum[:]) || store.assignmentID != "assignment-a" || store.epoch != 4 {
				t.Fatalf("identity assignment=%q node=%q epoch=%d", store.assignmentID, store.nodeID, store.epoch)
			}
			if tc.action == "lease-renewal" && store.renewFor != 30*time.Second {
				t.Fatalf("renewal=%s", store.renewFor)
			}
		})
	}
}

func TestAssignmentClientFollowsPagesAndDeduplicatesSpecPointers(t *testing.T) {
	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Query().Get("node_id") != "node-a" || r.URL.Query().Get("limit") != "64" {
			t.Errorf("unexpected query: %s", r.URL.RawQuery)
		}
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		page := AssignmentPage{Items: []AssignmentEnvelope{{
			Assignment:  state.AssignmentRecord{ID: "assignment-" + strconv.Itoa(offset), AtomID: "atom-a", Generation: 7},
			SpecCurrent: true,
		}}}
		if offset == 0 {
			page.Items[0].Spec = &domain.AtomSpec{Name: "demo", Runtime: domain.RuntimeNative}
			page.HasMore = true
			page.NextOffset = 1
		} else {
			page.NextOffset = 2
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(page)
	}))
	defer server.Close()
	u, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{serverURL: u, http: server.Client()}
	items, err := client.ListAssignments(context.Background(), "node-a")
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 || len(items) != 2 || items[0].Spec == nil || items[1].Spec == nil || items[0].Spec != items[1].Spec {
		t.Fatalf("calls=%d items=%#v", calls, items)
	}
}

func TestAssignmentRejectsBadPathQueryAndBody(t *testing.T) {
	cert := certificate(t)
	for _, tc := range []struct{ name, method, path, body string }{{"unknown query", "GET", "/v1/agent/assignments?node_id=node-a&other=x", ""}, {"duplicate node", "GET", "/v1/agent/assignments?node_id=node-a&node_id=node-b", ""}, {"bad action", "POST", "/v1/agent/assignments/assignment-a/delete?node_id=node-a", `{"fencing_epoch":4}`}, {"bad epoch", "POST", "/v1/agent/assignments/assignment-a/ack?node_id=node-a", `{"fencing_epoch":0}`}, {"unknown json", "POST", "/v1/agent/assignments/assignment-a/ack?node_id=node-a", `{"fencing_epoch":4,"node_id":"node-a"}`}, {"trailing json", "POST", "/v1/agent/assignments/assignment-a/ack?node_id=node-a", `{"fencing_epoch":4} {}`}} {
		t.Run(tc.name, func(t *testing.T) {
			store := assignmentStoreFor(cert)
			rr := httptest.NewRecorder()
			NewHandler(store).ServeHTTP(rr, assignmentRequest(t, cert, tc.method, tc.path, tc.body, true))
			if rr.Code < 400 || rr.Code >= 500 {
				t.Fatalf("status=%d want 4xx", rr.Code)
			}
			if store.ackCalls+store.renewCalls+store.stoppedCalls+store.startingCalls+store.startedCalls+store.listCalls != 0 {
				t.Fatal("store transition/list called for invalid request")
			}
		})
	}
}
func TestAssignmentStoreErrorsAreGeneric(t *testing.T) {
	cert := certificate(t)
	for _, tc := range []struct {
		err  error
		want int
	}{{state.ErrNodeUnauthorized, http.StatusForbidden}, {state.ErrNotFound, http.StatusNotFound}, {state.ErrConflict, http.StatusConflict}, {errors.New("secret db detail"), http.StatusInternalServerError}} {
		store := assignmentStoreFor(cert)
		store.err = tc.err
		rr := httptest.NewRecorder()
		NewHandler(store).ServeHTTP(rr, assignmentRequest(t, cert, "POST", "/v1/agent/assignments/assignment-a/ack?node_id=node-a", `{"fencing_epoch":4}`, true))
		if rr.Code != tc.want {
			t.Fatalf("status=%d want %d", rr.Code, tc.want)
		}
		if strings.Contains(rr.Body.String(), "secret db detail") {
			t.Fatal("leaked store error")
		}
	}
}
func TestAssignmentClientMethodsUseExpectedRoutes(t *testing.T) {
	var requests []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			FencingEpoch int64 `json:"fencing_epoch"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		requests = append(requests, r.Method+" "+r.URL.RequestURI()+" "+string(r.Method)+"/"+string(rune(body.FencingEpoch)))
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"items":[],"next_offset":0,"has_more":false}`))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	u, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{serverURL: u, http: server.Client()}
	ctx := context.Background()
	if items, err := client.ListAssignments(ctx, "node-a"); err != nil || items == nil {
		t.Fatalf("list items=%v err=%v", items, err)
	}
	for _, call := range []func() error{
		func() error { return client.AcknowledgeAssignment(ctx, "node-a", "assignment-a", 4) },
		func() error { return client.MarkAssignmentStarting(ctx, "node-a", "assignment-a", 4) },
		func() error { return client.MarkAssignmentStarted(ctx, "node-a", "assignment-a", 4) },
		func() error { return client.RenewAssignmentLease(ctx, "node-a", "assignment-a", 4) },
		func() error { return client.MarkAssignmentStopped(ctx, "node-a", "assignment-a", 4) },
		func() error {
			return client.RecordRecoveryDecision(ctx, "node-a", "assignment-a", 4, state.AgentRecoveryDecisionAdopted, state.AgentRecoveryReasonRuntimeIdentityVerified)
		},
	} {
		if err := call(); err != nil {
			t.Fatal(err)
		}
	}
	if len(requests) != 7 {
		t.Fatalf("requests=%v", requests)
	}
	if !strings.Contains(requests[len(requests)-1], "POST /v1/agent/recovery-decisions?node_id=node-a") {
		t.Fatalf("recovery decision request used wrong route: %s", requests[len(requests)-1])
	}
	for _, req := range requests {
		if !strings.Contains(req, "node_id=node-a") {
			t.Errorf("missing node query: %s", req)
		}
	}
}
