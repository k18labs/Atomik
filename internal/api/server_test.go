package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/admission"
	"github.com/k18labs/atomik/internal/auth"
	"github.com/k18labs/atomik/internal/controller"
	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/network"
	"github.com/k18labs/atomik/internal/observability"
	"github.com/k18labs/atomik/internal/runtime/adapter"
	"github.com/k18labs/atomik/internal/state"
)

type fakeStore struct {
	atoms             map[string]domain.Atom
	revisions         map[string][]domain.Revision
	audit             []state.AuditEvent
	policy            []state.PolicyDecision
	recoveryDecisions []state.AgentRecoveryDecision
	nodes             map[string]state.EnrolledNode
	nodeEvents        []state.NodeAdminEvent
	assignments       []state.AssignmentRecord
	assignmentEvents  []state.AssignmentEvent
	lastPlacements    []state.AssignmentPlacement
	nextID            int
	pingErr           error
}

func newFakeStore() *fakeStore {
	return &fakeStore{atoms: map[string]domain.Atom{}, revisions: map[string][]domain.Revision{}, nodes: map[string]state.EnrolledNode{}}
}

func (f *fakeStore) Ping(context.Context) error { return f.pingErr }

func (f *fakeStore) CreateAtom(_ context.Context, atom domain.Atom) (domain.Atom, error) {
	for _, existing := range f.atoms {
		if existing.Metadata.Namespace == atom.Metadata.Namespace && existing.Metadata.Name == atom.Metadata.Name {
			return domain.Atom{}, state.ErrAlreadyExists
		}
	}
	f.nextID++
	atom.Metadata.ID = fmt.Sprintf("atom-%d", f.nextID)
	atom.Metadata.Generation, atom.Metadata.ResourceVersion = 1, 1
	atom.Metadata.CreatedAt, atom.Metadata.UpdatedAt = time.Now().UTC(), time.Now().UTC()
	f.atoms[atom.Metadata.ID] = atom
	b, _ := json.Marshal(atom.Spec)
	f.revisions[atom.Metadata.ID] = []domain.Revision{{ID: "revision-1", AtomID: atom.Metadata.ID, Number: 1, Digest: "sha256:abc", Spec: b, CreatedAt: atom.Metadata.CreatedAt}}
	return atom, nil
}

func (f *fakeStore) CreateAtomAudited(ctx context.Context, actorID string, atom domain.Atom) (domain.Atom, error) {
	created, err := f.CreateAtom(ctx, atom)
	if err != nil {
		return domain.Atom{}, err
	}
	f.revisions[created.Metadata.ID][0].CreatedBy = actorID
	f.appendAudit(actorID, state.AuditActionDeploy, created, 1, 0)
	return created, nil
}

func (f *fakeStore) GetAtom(_ context.Context, id string) (domain.Atom, error) {
	a, ok := f.atoms[id]
	if !ok {
		return domain.Atom{}, state.ErrNotFound
	}
	return a, nil
}

func (f *fakeStore) GetAtomByName(_ context.Context, namespace, name string) (domain.Atom, error) {
	for _, a := range f.atoms {
		if a.Metadata.Namespace == namespace && a.Metadata.Name == name {
			return a, nil
		}
	}
	return domain.Atom{}, state.ErrNotFound
}

func (f *fakeStore) UpdateSpec(_ context.Context, id string, expectedGeneration, expectedResourceVersion int64, spec domain.AtomSpec) (domain.Atom, error) {
	atom, ok := f.atoms[id]
	if !ok {
		return domain.Atom{}, state.ErrNotFound
	}
	if atom.Metadata.Generation != expectedGeneration || atom.Metadata.ResourceVersion != expectedResourceVersion {
		return domain.Atom{}, state.ErrConflict
	}
	atom.Spec = spec
	atom.Metadata.Generation++
	atom.Metadata.ResourceVersion++
	atom.Status.DesiredReplicas = spec.Replicas
	f.atoms[id] = atom
	encoded, _ := json.Marshal(spec)
	f.revisions[id] = append(f.revisions[id], domain.Revision{ID: fmt.Sprintf("revision-%d", len(f.revisions[id])+1), AtomID: id, Number: int64(len(f.revisions[id]) + 1), Digest: "sha256:updated", Spec: encoded, CreatedAt: time.Now().UTC()})
	return atom, nil
}

func (f *fakeStore) UpdateSpecAudited(ctx context.Context, actorID, action, id string, expectedGeneration, expectedResourceVersion int64, spec domain.AtomSpec) (domain.Atom, error) {
	updated, err := f.UpdateSpec(ctx, id, expectedGeneration, expectedResourceVersion, spec)
	if err != nil {
		return domain.Atom{}, err
	}
	revisions := f.revisions[id]
	revision := &revisions[len(revisions)-1]
	revision.CreatedBy = actorID
	f.revisions[id] = revisions
	f.appendAudit(actorID, action, updated, revision.Number, 0)
	return updated, nil
}

func (f *fakeStore) UpdateSpecRollback(ctx context.Context, id string, expectedGeneration, expectedResourceVersion int64, spec domain.AtomSpec, target int64) (domain.Atom, error) {
	atom, err := f.UpdateSpec(ctx, id, expectedGeneration, expectedResourceVersion, spec)
	if err != nil {
		return domain.Atom{}, err
	}
	revisions := f.revisions[id]
	revisions[len(revisions)-1].RollbackTarget = target
	f.revisions[id] = revisions
	return atom, nil
}

func (f *fakeStore) UpdateSpecRollbackAudited(ctx context.Context, actorID, id string, expectedGeneration, expectedResourceVersion int64, spec domain.AtomSpec, target int64) (domain.Atom, error) {
	updated, err := f.UpdateSpecRollback(ctx, id, expectedGeneration, expectedResourceVersion, spec, target)
	if err != nil {
		return domain.Atom{}, err
	}
	revisions := f.revisions[id]
	revision := &revisions[len(revisions)-1]
	revision.CreatedBy = actorID
	f.revisions[id] = revisions
	f.appendAudit(actorID, state.AuditActionRollback, updated, revision.Number, target)
	return updated, nil
}

func (f *fakeStore) appendAudit(actorID, action string, atom domain.Atom, revision, rollbackTarget int64) {
	f.audit = append(f.audit, state.AuditEvent{
		ID: fmt.Sprintf("audit-%d", len(f.audit)+1), OccurredAt: time.Now().UTC(), ActorID: actorID,
		Action: action, AtomID: atom.Metadata.ID, Generation: atom.Metadata.Generation,
		ResourceVersion: atom.Metadata.ResourceVersion, Revision: revision, RollbackTarget: rollbackTarget,
	})
}

func (f *fakeStore) ListAuditEvents(_ context.Context, atomID string, limit, offset int) ([]state.AuditEvent, error) {
	items := make([]state.AuditEvent, 0, len(f.audit))
	for i := len(f.audit) - 1; i >= 0; i-- {
		if atomID == "" || f.audit[i].AtomID == atomID {
			items = append(items, f.audit[i])
		}
	}
	if offset >= len(items) {
		return []state.AuditEvent{}, nil
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	return items[offset:end], nil
}

func (f *fakeStore) AppendPolicyDecision(_ context.Context, actorID, outcome, code, subjectID string) (state.PolicyDecision, error) {
	decision := state.PolicyDecision{ID: fmt.Sprintf("policy-%d", len(f.policy)+1), OccurredAt: time.Now().UTC(), ActorID: actorID, Outcome: outcome, Code: code, SubjectID: subjectID}
	f.policy = append(f.policy, decision)
	return decision, nil
}

func (f *fakeStore) ListPolicyDecisions(_ context.Context, limit, offset int) ([]state.PolicyDecision, error) {
	items := make([]state.PolicyDecision, len(f.policy))
	for i := range f.policy {
		items[len(items)-1-i] = f.policy[i]
	}
	if offset >= len(items) {
		return []state.PolicyDecision{}, nil
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	return items[offset:end], nil
}

func (f *fakeStore) ListAgentRecoveryDecisions(_ context.Context, limit, offset int) ([]state.AgentRecoveryDecision, error) {
	items := make([]state.AgentRecoveryDecision, len(f.recoveryDecisions))
	for i := range f.recoveryDecisions {
		items[len(items)-1-i] = f.recoveryDecisions[i]
	}
	if offset >= len(items) {
		return []state.AgentRecoveryDecision{}, nil
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	return items[offset:end], nil
}

func (f *fakeStore) RegisterNode(_ context.Context, registration state.NodeRegistration) (state.EnrolledNode, error) {
	if existing, ok := f.nodes[registration.ID]; ok {
		if existing.CertificateFingerprint == registration.CertificateFingerprint {
			return existing, nil
		}
		return state.EnrolledNode{}, state.ErrConflict
	}
	for _, existing := range f.nodes {
		if existing.CertificateFingerprint == registration.CertificateFingerprint {
			return state.EnrolledNode{}, state.ErrConflict
		}
	}
	node := state.EnrolledNode{ID: registration.ID, CertificateFingerprint: registration.CertificateFingerprint, Status: state.NodeStatusApproved, RegisteredAt: time.Now().UTC()}
	f.nodes[node.ID] = node
	return node, nil
}

func (f *fakeStore) RegisterNodeAudited(ctx context.Context, actor string, registration state.NodeRegistration) (state.NodeRecord, error) {
	node, err := f.RegisterNode(ctx, registration)
	if err == nil {
		f.nodeEvents = append(f.nodeEvents, state.NodeAdminEvent{ActorID: actor, Action: "enroll", NodeID: registration.ID})
	}
	return node, err
}

func (f *fakeStore) ListNodeAdminEvents(_ context.Context, limit, offset int) ([]state.NodeAdminEvent, error) {
	if offset >= len(f.nodeEvents) {
		return []state.NodeAdminEvent{}, nil
	}
	end := offset + limit
	if end > len(f.nodeEvents) {
		end = len(f.nodeEvents)
	}
	return append([]state.NodeAdminEvent(nil), f.nodeEvents[offset:end]...), nil
}

func (f *fakeStore) ListNodes(context.Context) ([]state.EnrolledNode, error) {
	nodes := make([]state.EnrolledNode, 0, len(f.nodes))
	for _, node := range f.nodes {
		nodes = append(nodes, node)
	}
	return nodes, nil
}

func (f *fakeStore) GetNode(_ context.Context, id string) (state.EnrolledNode, error) {
	node, ok := f.nodes[id]
	if !ok {
		return state.EnrolledNode{}, state.ErrNotFound
	}
	return node, nil
}

func (f *fakeStore) RevokeNode(_ context.Context, id string) error {
	node, ok := f.nodes[id]
	if !ok {
		return state.ErrNotFound
	}
	node.Status = state.NodeStatusRevoked
	f.nodes[id] = node
	return nil
}

func (f *fakeStore) RevokeNodeAudited(ctx context.Context, actor, id string) error {
	if err := f.RevokeNode(ctx, id); err != nil {
		return err
	}
	f.nodeEvents = append(f.nodeEvents, state.NodeAdminEvent{ActorID: actor, Action: "revoke", NodeID: id})
	return nil
}

func (f *fakeStore) RecordNodeHeartbeat(_ context.Context, id, fingerprint string, heartbeat state.NodeHeartbeat) (state.NodeRecord, error) {
	node, ok := f.nodes[id]
	if !ok || node.CertificateFingerprint != fingerprint || node.Status != state.NodeStatusApproved {
		return state.NodeRecord{}, state.ErrNodeUnauthorized
	}
	node.OS, node.Architecture, node.Capacity, node.Runtimes = heartbeat.OS, heartbeat.Architecture, heartbeat.Capacity, heartbeat.Runtimes
	node.Labels, node.FailureDomain, node.Capabilities = heartbeat.Labels, heartbeat.FailureDomain, heartbeat.Capabilities
	node.LastHeartbeat, node.Heartbeat = time.Now().UTC(), &heartbeat
	f.nodes[id] = node
	return node, nil
}

func (f *fakeStore) CreateAssignmentSet(_ context.Context, actorID, atomID string, generation int64, placements []state.AssignmentPlacement, maxHeartbeatAge, leaseDuration time.Duration) ([]state.AssignmentRecord, error) {
	f.lastPlacements = append([]state.AssignmentPlacement(nil), placements...)
	atom, ok := f.atoms[atomID]
	if !ok {
		return nil, state.ErrNotFound
	}
	if atom.Metadata.Generation != generation {
		return nil, state.ErrConflict
	}
	if len(placements) != atom.Spec.Replicas {
		return nil, state.ErrInvalid
	}
	now := time.Now().UTC()
	items := make([]state.AssignmentRecord, 0, len(placements))
	for _, placement := range placements {
		for _, old := range f.assignments {
			if old.AtomID == atomID && old.Replica == placement.Replica && old.State != state.AssignmentStopped {
				return nil, state.ErrConflict
			}
		}
		epoch := int64(1)
		for _, old := range f.assignments {
			if old.AtomID == atomID && old.Replica == placement.Replica && old.FencingEpoch >= epoch {
				epoch = old.FencingEpoch + 1
			}
		}
		item := state.AssignmentRecord{ID: fmt.Sprintf("assignment-%s-%d", atomID, placement.Replica), AtomID: atomID, Replica: placement.Replica, FencingEpoch: epoch, Generation: generation, NodeID: placement.NodeID, Reserved: atom.Spec.Resources.SchedulingReservation(), State: state.AssignmentProposed, LeaseExpiresAt: now.Add(leaseDuration), CreatedAt: now, UpdatedAt: now}
		f.assignments = append(f.assignments, item)
		f.assignmentEvents = append(f.assignmentEvents, state.AssignmentEvent{ID: fmt.Sprintf("event-%s-%d", atomID, placement.Replica), AssignmentID: item.ID, OccurredAt: now, ActorID: actorID, Event: "proposed", LeaseExpiresAt: item.LeaseExpiresAt})
		items = append(items, item)
	}
	f.AppendPolicyDecision(context.Background(), actorID, state.PolicyAccepted, "placement_accepted", atomID)
	return items, nil
}

func (f *fakeStore) GetAssignment(_ context.Context, id string) (state.AssignmentRecord, error) {
	for _, item := range f.assignments {
		if item.ID == id {
			return item, nil
		}
	}
	return state.AssignmentRecord{}, state.ErrNotFound
}

func (f *fakeStore) CancelProposedAssignment(_ context.Context, actorID, id string, epoch int64) (state.AssignmentRecord, error) {
	for i := range f.assignments {
		item := &f.assignments[i]
		if item.ID != id {
			continue
		}
		if item.FencingEpoch != epoch || item.State != state.AssignmentProposed {
			return state.AssignmentRecord{}, state.ErrConflict
		}
		item.State, item.UpdatedAt = state.AssignmentStopped, time.Now().UTC()
		f.assignmentEvents = append(f.assignmentEvents, state.AssignmentEvent{ID: fmt.Sprintf("cancel-%s", id), AssignmentID: id, OccurredAt: item.UpdatedAt, ActorID: actorID, Event: "cancelled"})
		return *item, nil
	}
	return state.AssignmentRecord{}, state.ErrNotFound
}

func (f *fakeStore) RequestAssignmentStop(_ context.Context, actorID, id string, epoch int64) (state.AssignmentRecord, error) {
	for i := range f.assignments {
		item := &f.assignments[i]
		if item.ID != id {
			continue
		}
		if item.FencingEpoch != epoch || item.State != state.AssignmentAcknowledged {
			return state.AssignmentRecord{}, state.ErrConflict
		}
		if item.StopRequestedAt != nil {
			return *item, nil
		}
		now := time.Now().UTC()
		item.StopRequestedAt, item.UpdatedAt = &now, now
		f.assignmentEvents = append(f.assignmentEvents, state.AssignmentEvent{ID: fmt.Sprintf("stop-%s", id), AssignmentID: id, OccurredAt: now, ActorID: actorID, Event: "stop_requested"})
		return *item, nil
	}
	return state.AssignmentRecord{}, state.ErrNotFound
}

func (f *fakeStore) MarkAssignmentUnknown(_ context.Context, actorID, id string, epoch int64) (state.AssignmentRecord, error) {
	for i := range f.assignments {
		item := &f.assignments[i]
		if item.ID != id {
			continue
		}
		if item.FencingEpoch != epoch {
			return state.AssignmentRecord{}, state.ErrConflict
		}
		item.State, item.UpdatedAt = state.AssignmentUnknown, time.Now().UTC()
		f.assignmentEvents = append(f.assignmentEvents, state.AssignmentEvent{ID: fmt.Sprintf("unknown-%s", id), AssignmentID: id, OccurredAt: item.UpdatedAt, ActorID: actorID, Event: "unknown"})
		return *item, nil
	}
	return state.AssignmentRecord{}, state.ErrNotFound
}

func (f *fakeStore) ListAssignmentEvents(_ context.Context, id string, limit, offset int) ([]state.AssignmentEvent, error) {
	var items []state.AssignmentEvent
	for _, event := range f.assignmentEvents {
		if event.AssignmentID == id {
			items = append(items, event)
		}
	}
	if offset >= len(items) {
		return []state.AssignmentEvent{}, nil
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	return append([]state.AssignmentEvent(nil), items[offset:end]...), nil
}

func (f *fakeStore) ListAssignments(_ context.Context, atomID string, limit, offset int) ([]state.AssignmentRecord, error) {
	var items []state.AssignmentRecord
	for _, item := range f.assignments {
		if item.AtomID == atomID {
			items = append(items, item)
		}
	}
	if offset >= len(items) {
		return []state.AssignmentRecord{}, nil
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	return append([]state.AssignmentRecord(nil), items[offset:end]...), nil
}

func (f *fakeStore) ListAssignmentsForNode(_ context.Context, nodeID string, limit, offset int) ([]state.AssignmentRecord, error) {
	var items []state.AssignmentRecord
	for _, item := range f.assignments {
		if item.NodeID == nodeID && item.State != state.AssignmentStopped {
			items = append(items, item)
		}
	}
	if offset >= len(items) {
		return []state.AssignmentRecord{}, nil
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	return append([]state.AssignmentRecord(nil), items[offset:end]...), nil
}

func (f *fakeStore) ListAtoms(_ context.Context, namespace string) ([]domain.Atom, error) {
	out := []domain.Atom{}
	for _, a := range f.atoms {
		if namespace == "" || a.Metadata.Namespace == namespace {
			out = append(out, a)
		}
	}
	return out, nil
}

func (f *fakeStore) ListAtomsPage(ctx context.Context, namespace string, limit, offset int) ([]domain.Atom, int64, error) {
	all, err := f.ListAtoms(ctx, namespace)
	if err != nil {
		return nil, 0, err
	}
	total := int64(len(all))
	if offset >= len(all) {
		return []domain.Atom{}, total, nil
	}
	end := offset + limit
	if end > len(all) {
		end = len(all)
	}
	return all[offset:end], total, nil
}

func (f *fakeStore) ListRevisions(_ context.Context, id string) ([]domain.Revision, error) {
	if _, ok := f.atoms[id]; !ok {
		return nil, state.ErrNotFound
	}
	return f.revisions[id], nil
}

func (f *fakeStore) GetRevision(_ context.Context, id string, number int64) (domain.Revision, error) {
	if _, ok := f.atoms[id]; !ok {
		return domain.Revision{}, state.ErrNotFound
	}
	for _, revision := range f.revisions[id] {
		if revision.Number == number {
			return revision, nil
		}
	}
	return domain.Revision{}, state.ErrNotFound
}

func (f *fakeStore) ListRevisionsPage(ctx context.Context, id string, limit, offset int) ([]domain.Revision, int64, error) {
	all, err := f.ListRevisions(ctx, id)
	if err != nil {
		return nil, 0, err
	}
	total := int64(len(all))
	if offset >= len(all) {
		return []domain.Revision{}, total, nil
	}
	end := offset + limit
	if end > len(all) {
		end = len(all)
	}
	return all[offset:end], total, nil
}

func newTestServer(t *testing.T, role auth.Role, namespace string) (*Server, string, *fakeStore) {
	t.Helper()
	manager, err := auth.Open(filepath.Join(t.TempDir(), "credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, token, err := manager.Create("test", role, namespace)
	if err != nil {
		t.Fatal(err)
	}
	store := newFakeStore()
	return New(store, manager), token, store
}

type fakeProcesses struct {
	called   bool
	replica  int
	tailSize int
}

func (f *fakeProcesses) SnapshotReplica(_ context.Context, atomID string, replica, tailSize int) (controller.ProcessSnapshot, error) {
	f.called, f.replica, f.tailSize = true, replica, tailSize
	return controller.ProcessSnapshot{AtomID: atomID, Replica: replica, Logs: adapter.LogOutput{Stdout: "safe output", Stderr: "safe error", Limit: tailSize}}, nil
}

func request(server *Server, method, target, token, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	server.Handler().ServeHTTP(w, r)
	return w
}

func TestMetricsEndpointRequiresAuthenticationAndUsesBoundedRoutes(t *testing.T) {
	server, token, _ := newTestServer(t, auth.RoleViewer, "default")
	request(server, http.MethodGet, "/v1/capabilities", token, "")
	metrics := request(server, http.MethodGet, "/metrics", token, "")
	if metrics.Code != http.StatusOK || !strings.Contains(metrics.Body.String(), `atomik_http_requests_total{route="/v1/capabilities",method="GET",status="2xx"} 1`) {
		t.Fatalf("authenticated metrics status=%d body=%q", metrics.Code, metrics.Body.String())
	}
	if strings.Contains(metrics.Body.String(), token) {
		t.Fatal("metrics output leaked the bearer token")
	}
	unauthorized := request(server, http.MethodGet, "/metrics", "", "")
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated metrics status=%d, want %d", unauthorized.Code, http.StatusUnauthorized)
	}
}

func TestMetricsEndpointIncludesSharedControllerMetrics(t *testing.T) {
	manager, err := auth.Open(filepath.Join(t.TempDir(), "credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, token, err := manager.Create("operator", auth.RoleAdmin, "*")
	if err != nil {
		t.Fatal(err)
	}
	metrics := observability.NewMetrics()
	metrics.ObserveReconciliation(true, time.Millisecond)
	server := NewWithMetrics(newFakeStore(), manager, metrics)
	response := request(server, http.MethodGet, "/metrics", token, "")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `atomik_reconciliations_total{result="success"} 1`) {
		t.Fatalf("shared metrics response status=%d body=%q", response.Code, response.Body.String())
	}
}

type multiStatusResponseWriter struct {
	header   http.Header
	statuses []int
}

func (w *multiStatusResponseWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}
func (w *multiStatusResponseWriter) Write(body []byte) (int, error) { return len(body), nil }
func (w *multiStatusResponseWriter) WriteHeader(status int) {
	w.statuses = append(w.statuses, status)
}

func TestMetricsStatusWriterCapturesFinalResponseAfterInterim(t *testing.T) {
	inner := &multiStatusResponseWriter{}
	tracked := &statusResponseWriter{ResponseWriter: inner}
	tracked.WriteHeader(http.StatusContinue)
	tracked.WriteHeader(http.StatusNoContent)
	if tracked.status != http.StatusNoContent {
		t.Fatalf("recorded status=%d, want final status %d", tracked.status, http.StatusNoContent)
	}
	if len(inner.statuses) != 2 || inner.statuses[0] != http.StatusContinue || inner.statuses[1] != http.StatusNoContent {
		t.Fatalf("underlying response statuses=%v", inner.statuses)
	}
}

func TestAuditAPIAttributesCommittedDeployAndScaleWithoutPayloads(t *testing.T) {
	ctx := context.Background()
	store, err := state.Open(filepath.Join(t.TempDir(), "atomik.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	manager, err := auth.Open(filepath.Join(t.TempDir(), "credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	operator, token, err := manager.Create("operator", auth.RoleAdmin, "*")
	if err != nil {
		t.Fatal(err)
	}
	server := New(store, manager)
	body, err := json.Marshal(createDeploymentRequest{Spec: validSpec()})
	if err != nil {
		t.Fatal(err)
	}
	createdResponse := request(server, http.MethodPost, "/v1/deployments", token, string(body))
	if createdResponse.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", createdResponse.Code, createdResponse.Body.String())
	}
	var created domain.Atom
	if err := json.Unmarshal(createdResponse.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	scaleBody := fmt.Sprintf(`{"replicas":2,"expected_generation":%d,"expected_resource_version":%d}`, created.Metadata.Generation, created.Metadata.ResourceVersion)
	scaled := request(server, http.MethodPost, "/v1/deployments/"+created.Metadata.ID+"/scale", token, scaleBody)
	if scaled.Code != http.StatusAccepted {
		t.Fatalf("scale status=%d body=%s", scaled.Code, scaled.Body.String())
	}
	malformed := request(server, http.MethodPost, "/v1/deployments", token, `{"spec":{}}`)
	if malformed.Code != http.StatusUnprocessableEntity {
		t.Fatalf("malformed deployment status=%d body=%s", malformed.Code, malformed.Body.String())
	}
	events, err := store.ListAuditEvents(ctx, created.Metadata.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].Action != state.AuditActionScale || events[1].Action != state.AuditActionDeploy {
		t.Fatalf("audit event sequence=%#v", events)
	}
	decisions, err := store.ListPolicyDecisions(ctx, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(decisions) != 3 || decisions[0].Outcome != state.PolicyRejected || decisions[1].SubjectID != created.Metadata.ID || decisions[2].Outcome != state.PolicyAccepted {
		t.Fatalf("policy decision sequence=%#v", decisions)
	}
	for _, decision := range decisions {
		if decision.ActorID != operator.ID || strings.Contains(decision.Code, " ") {
			t.Errorf("policy decision attribution or code is invalid: %#v", decision)
		}
	}
	policyListed := request(server, http.MethodGet, "/v1/policy-decisions", token, "")
	if policyListed.Code != http.StatusOK || !strings.Contains(policyListed.Body.String(), `"outcome":"rejected"`) {
		t.Fatalf("policy decision listing status=%d body=%s", policyListed.Code, policyListed.Body.String())
	}
	for _, event := range events {
		if event.ActorID != operator.ID || event.AtomID != created.Metadata.ID {
			t.Errorf("audit event attribution=%#v", event)
		}
	}
	revision, err := store.GetRevision(ctx, created.Metadata.ID, 1)
	if err != nil || revision.CreatedBy != operator.ID {
		t.Fatalf("initial revision actor=%q err=%v", revision.CreatedBy, err)
	}
	listed := request(server, http.MethodGet, "/v1/audit?atom_id="+created.Metadata.ID, token, "")
	if listed.Code != http.StatusOK || strings.Contains(listed.Body.String(), "do-not-return") {
		t.Fatalf("audit listing status=%d body=%s", listed.Code, listed.Body.String())
	}
	viewer, viewerToken, err := manager.Create("viewer", auth.RoleViewer, "default")
	if err != nil {
		t.Fatal(err)
	}
	if response := request(server, http.MethodGet, "/v1/audit", viewerToken, ""); response.Code != http.StatusForbidden {
		t.Fatalf("non-admin audit access status=%d, want forbidden for %s", response.Code, viewer.ID)
	}
	if response := request(server, http.MethodGet, "/v1/policy-decisions", viewerToken, ""); response.Code != http.StatusForbidden {
		t.Fatalf("non-admin policy audit access status=%d, want forbidden for %s", response.Code, viewer.ID)
	}
}

func TestNodeEnrollmentIsAdminOnlyAndCertificateFingerprintsStayPrivate(t *testing.T) {
	server, adminToken, store := newTestServer(t, auth.RoleAdmin, "")
	registration := state.NodeRegistration{ID: "edge-a", CertificateFingerprint: strings.Repeat("a", 64)}
	body, err := json.Marshal(registration)
	if err != nil {
		t.Fatal(err)
	}
	created := request(server, http.MethodPost, "/v1/nodes", adminToken, string(body))
	if created.Code != http.StatusCreated || strings.Contains(created.Body.String(), registration.CertificateFingerprint) {
		t.Fatalf("enrollment status=%d body=%s", created.Code, created.Body.String())
	}
	viewerServer, viewerToken, _ := newTestServer(t, auth.RoleViewer, "default")
	denied := request(viewerServer, http.MethodPost, "/v1/nodes", viewerToken, string(body))
	if denied.Code != http.StatusForbidden {
		t.Fatalf("viewer enrollment status=%d body=%s", denied.Code, denied.Body.String())
	}
	listed := request(server, http.MethodGet, "/v1/nodes", adminToken, "")
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"id":"edge-a"`) || strings.Contains(listed.Body.String(), registration.CertificateFingerprint) {
		t.Fatalf("node listing status=%d body=%s", listed.Code, listed.Body.String())
	}
	revoked := request(server, http.MethodPost, "/v1/nodes/edge-a/revoke", adminToken, "")
	if revoked.Code != http.StatusOK || !strings.Contains(revoked.Body.String(), `"status":"revoked"`) {
		t.Fatalf("node revocation status=%d body=%s", revoked.Code, revoked.Body.String())
	}
	if got := store.nodes["edge-a"].Status; got != state.NodeStatusRevoked {
		t.Fatalf("stored node status=%q", got)
	}
	events := request(server, http.MethodGet, "/v1/node-audit", adminToken, "")
	if events.Code != http.StatusOK || !strings.Contains(events.Body.String(), `"actor_id":"id_`) || !strings.Contains(events.Body.String(), `"action":"revoke"`) {
		t.Fatalf("node audit status=%d body=%s", events.Code, events.Body.String())
	}
	viewerEvents := request(viewerServer, http.MethodGet, "/v1/node-audit", viewerToken, "")
	if viewerEvents.Code != http.StatusForbidden {
		t.Fatalf("viewer node audit status=%d", viewerEvents.Code)
	}
}

func TestAgentRecoveryDecisionListingIsAdminOnly(t *testing.T) {
	server, adminToken, store := newTestServer(t, auth.RoleAdmin, "")
	store.recoveryDecisions = []state.AgentRecoveryDecision{{
		ID: "decision-1", NodeID: "node-a", AssignmentID: "assignment-a", FencingEpoch: 4,
		Decision: state.AgentRecoveryDecisionBlocked, ReasonCode: state.AgentRecoveryReasonRunningProcessNotFound,
		OccurredAt: time.Now().UTC(),
	}}
	adminResponse := request(server, http.MethodGet, "/v1/agent/recovery-decisions", adminToken, "")
	if adminResponse.Code != http.StatusOK || !strings.Contains(adminResponse.Body.String(), `"running_process_not_found"`) {
		t.Fatalf("admin recovery decision listing status=%d body=%s", adminResponse.Code, adminResponse.Body.String())
	}
	viewerManager, err := auth.Open(filepath.Join(t.TempDir(), "viewer-credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, viewerToken, err := viewerManager.Create("viewer", auth.RoleViewer, "default"); err != nil {
		t.Fatal(err)
	} else if response := request(New(store, viewerManager), http.MethodGet, "/v1/agent/recovery-decisions", viewerToken, ""); response.Code != http.StatusForbidden {
		t.Fatalf("non-admin recovery decision access status=%d, want forbidden", response.Code)
	}
}

func TestAssignmentSchedulingUsesFreshNodesAndRequiresCompletePlacement(t *testing.T) {
	server, token, store := newTestServer(t, auth.RoleAdmin, "")
	atom, err := store.CreateAtom(context.Background(), domain.Atom{Metadata: domain.ObjectMeta{Namespace: "default", Name: "api"}, Spec: validSpec()})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := strings.Repeat("c", 64)
	if _, err := store.RegisterNode(context.Background(), state.NodeRegistration{ID: "edge-a", CertificateFingerprint: fingerprint}); err != nil {
		t.Fatal(err)
	}
	heartbeat := state.NodeHeartbeat{OS: "linux", Architecture: "amd64", Capacity: state.NodeCapacity{CPUMilli: 2000, MemoryBytes: 2 << 30, PIDs: 128}, Runtimes: []string{"native"}, Capabilities: state.NodeCapabilities{Isolation: []string{"trusted"}}}
	if _, err := store.RecordNodeHeartbeat(context.Background(), "edge-a", fingerprint, heartbeat); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"atom_id":%q,"expected_generation":%d}`, atom.Metadata.ID, atom.Metadata.Generation)
	created := request(server, http.MethodPost, "/v1/assignments", token, body)
	if created.Code != http.StatusCreated || !strings.Contains(created.Body.String(), `"node_id":"edge-a"`) || !strings.Contains(created.Body.String(), `"fencing_epoch":1`) {
		t.Fatalf("assignment creation status=%d body=%s", created.Code, created.Body.String())
	}
	if len(store.policy) != 1 || store.policy[0].Outcome != state.PolicyAccepted || store.policy[0].Code != "placement_accepted" || store.policy[0].SubjectID != atom.Metadata.ID {
		t.Fatalf("accepted scheduler decision=%#v", store.policy)
	}
	if len(store.lastPlacements) != 1 || store.lastPlacements[0].ExpectedHeartbeat == nil || store.lastPlacements[0].ExpectedHeartbeatAt.IsZero() || store.lastPlacements[0].ExpectedHeartbeat.Architecture != heartbeat.Architecture {
		t.Fatalf("assignment did not carry the planned node heartbeat snapshot: %#v", store.lastPlacements)
	}
	listed := request(server, http.MethodGet, "/v1/assignments?atom_id="+atom.Metadata.ID, token, "")
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"state":"proposed"`) {
		t.Fatalf("assignment list status=%d body=%s", listed.Code, listed.Body.String())
	}
	events := request(server, http.MethodGet, "/v1/assignment-events?assignment_id="+store.assignments[0].ID, token, "")
	if events.Code != http.StatusOK || !strings.Contains(events.Body.String(), `"event":"proposed"`) || !strings.Contains(events.Body.String(), `"actor_id":"id_`) {
		t.Fatalf("assignment events status=%d body=%s", events.Code, events.Body.String())
	}
	duplicate := request(server, http.MethodPost, "/v1/assignments", token, body)
	if duplicate.Code != http.StatusOK || !strings.Contains(duplicate.Body.String(), `"idempotent":true`) {
		t.Fatalf("duplicate assignment status=%d body=%s", duplicate.Code, duplicate.Body.String())
	}
	cancelBody := fmt.Sprintf(`{"fencing_epoch":%d}`, store.assignments[0].FencingEpoch)
	cancelled := request(server, http.MethodPost, "/v1/assignments/"+store.assignments[0].ID+"/cancel", token, cancelBody)
	if cancelled.Code != http.StatusOK || !strings.Contains(cancelled.Body.String(), `"state":"stopped"`) {
		t.Fatalf("cancel proposal status=%d body=%s", cancelled.Code, cancelled.Body.String())
	}

	staleServer, staleToken, staleStore := newTestServer(t, auth.RoleAdmin, "")
	staleAtom, err := staleStore.CreateAtom(context.Background(), domain.Atom{Metadata: domain.ObjectMeta{Namespace: "default", Name: "stale"}, Spec: validSpec()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := staleStore.RegisterNode(context.Background(), state.NodeRegistration{ID: "edge-old", CertificateFingerprint: fingerprint}); err != nil {
		t.Fatal(err)
	}
	if _, err := staleStore.RecordNodeHeartbeat(context.Background(), "edge-old", fingerprint, heartbeat); err != nil {
		t.Fatal(err)
	}
	staleStore.nodes["edge-old"] = func() state.NodeRecord {
		n := staleStore.nodes["edge-old"]
		n.LastHeartbeat = time.Now().Add(-time.Minute)
		return n
	}()
	staleBody := fmt.Sprintf(`{"atom_id":%q,"expected_generation":%d}`, staleAtom.Metadata.ID, staleAtom.Metadata.Generation)
	response := request(staleServer, http.MethodPost, "/v1/assignments", staleToken, staleBody)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "node_not_ready") {
		t.Fatalf("stale node assignment status=%d body=%s", response.Code, response.Body.String())
	}
	if len(staleStore.policy) != 1 || staleStore.policy[0].Outcome != state.PolicyRejected || staleStore.policy[0].Code != "scheduler_node_not_ready" || staleStore.policy[0].SubjectID != staleAtom.Metadata.ID {
		t.Fatalf("rejected scheduler decision=%#v", staleStore.policy)
	}
}

func TestAssignmentSchedulingMapsAdvertisedSignatureVerificationCapability(t *testing.T) {
	server, token, store := newTestServer(t, auth.RoleAdmin, "")
	spec := validSpec()
	spec.Security.VerifySignature = true
	spec.Security.SignaturePath = "/operator-controlled/signatures/program.seal"
	spec.Digest = "sha256:" + strings.Repeat("a", 64)
	atom, err := store.CreateAtom(context.Background(), domain.Atom{Metadata: domain.ObjectMeta{Namespace: "default", Name: "signed-api"}, Spec: spec})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := strings.Repeat("d", 64)
	if _, err := store.RegisterNode(context.Background(), state.NodeRegistration{ID: "edge-signed", CertificateFingerprint: fingerprint}); err != nil {
		t.Fatal(err)
	}
	heartbeat := state.NodeHeartbeat{OS: "linux", Architecture: "amd64", Capacity: state.NodeCapacity{CPUMilli: 2000, MemoryBytes: 2 << 30, PIDs: 128}, Runtimes: []string{"native"}, Capabilities: state.NodeCapabilities{Isolation: []string{"trusted"}}}
	if _, err := store.RecordNodeHeartbeat(context.Background(), "edge-signed", fingerprint, heartbeat); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"atom_id":%q,"expected_generation":%d}`, atom.Metadata.ID, atom.Metadata.Generation)
	blocked := request(server, http.MethodPost, "/v1/assignments", token, body)
	if blocked.Code != http.StatusConflict || !strings.Contains(blocked.Body.String(), "signature_verification_unavailable") {
		t.Fatalf("node without signature capability was not filtered: status=%d body=%s", blocked.Code, blocked.Body.String())
	}
	heartbeat.Capabilities.ArtifactSignatureVerification = true
	if _, err := store.RecordNodeHeartbeat(context.Background(), "edge-signed", fingerprint, heartbeat); err != nil {
		t.Fatal(err)
	}
	placed := request(server, http.MethodPost, "/v1/assignments", token, body)
	if placed.Code != http.StatusCreated || !strings.Contains(placed.Body.String(), `"node_id":"edge-signed"`) {
		t.Fatalf("API plan omitted signature capability: status=%d body=%s", placed.Code, placed.Body.String())
	}
}

func TestSQLiteAPIRequiresProviderEndpointDespiteReadyAggregateStatus(t *testing.T) {
	ctx := context.Background()
	persistent, err := state.Open(filepath.Join(t.TempDir(), "atomik.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	manager, err := auth.Open(filepath.Join(t.TempDir(), "credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, token, err := manager.Create("test", auth.RoleAdmin, "")
	if err != nil {
		t.Fatal(err)
	}
	server := New(persistent, manager)
	sourceSpec := validSpec()
	sourceSpec.Name, sourceSpec.Namespace = "api", "default"
	sourceSpec.Digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	sourceSpec.Network.Provider = "atomik/linux-v1"
	sourceSpec.Network.Bonds = []domain.Bond{{Source: "default/api", Destination: "storage/database", Protocol: "tcp", Ports: []uint16{5432}}}
	createViaAPI := func(spec domain.AtomSpec) domain.Atom {
		t.Helper()
		payload, marshalErr := json.Marshal(map[string]any{"spec": spec})
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		created := request(server, http.MethodPost, "/v1/deployments", token, string(payload))
		if created.Code != http.StatusCreated {
			t.Fatalf("create %s/%s via API: status=%d body=%s", spec.Namespace, spec.Name, created.Code, created.Body.String())
		}
		atom, lookupErr := persistent.GetAtomByName(ctx, spec.Namespace, spec.Name)
		if lookupErr != nil {
			t.Fatal(lookupErr)
		}
		return atom
	}
	source := createViaAPI(sourceSpec)
	destinationSpec := validSpec()
	destinationSpec.Name, destinationSpec.Namespace = "database", "storage"
	destinationSpec.Digest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	destinationSpec.Network.Provider = "atomik/linux-v1"
	destination := createViaAPI(destinationSpec)
	destination.Status = domain.AtomStatus{Phase: domain.PhaseReady, ReadyReplicas: 1, ObservedGeneration: destination.Metadata.Generation}
	if _, err := persistent.UpdateStatus(ctx, destination.Metadata.ID, destination.Metadata.ResourceVersion, destination.Status); err != nil {
		t.Fatal(err)
	}
	fingerprint := strings.Repeat("f", 64)
	if _, err := persistent.RegisterNode(ctx, state.NodeRegistration{ID: "bond-edge-sqlite", CertificateFingerprint: fingerprint}); err != nil {
		t.Fatal(err)
	}
	heartbeat := state.NodeHeartbeat{OS: "linux", Architecture: "amd64", Capacity: state.NodeCapacity{CPUMilli: 2000, MemoryBytes: 2 << 30, PIDs: 128}, Runtimes: []string{"native"}, Capabilities: state.NodeCapabilities{BondEnforcement: true, BondProtocols: []string{"tcp"}, NetworkProviders: []string{"atomik/linux-v1"}}}
	if _, err := persistent.RecordNodeHeartbeat(ctx, "bond-edge-sqlite", fingerprint, heartbeat); err != nil {
		t.Fatal(err)
	}
	publicKeyBytes := make([]byte, 32)
	publicKeyBytes[0] = 1
	if _, err := persistent.PublishNodeOverlay(ctx, "bond-edge-sqlite", fingerprint, 0, state.NodeOverlay{UnderlayAddress: netip.MustParseAddr("198.51.100.19"), ListenPort: 51820, OverlayCIDR: netip.MustParsePrefix("10.240.0.0/24"), PublicKey: base64.StdEncoding.EncodeToString(publicKeyBytes)}); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf("{\"atom_id\":%q,\"expected_generation\":%d}", source.Metadata.ID, source.Metadata.Generation)
	response := request(server, http.MethodPost, "/v1/assignments", token, body)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"reason":"bond_destination_not_ready"`) {
		t.Fatalf("ready aggregate without endpoint status=%d body=%s", response.Code, response.Body.String())
	}
	assignments, err := persistent.ListAssignments(ctx, source.Metadata.ID, 10, 0)
	if err != nil || len(assignments) != 0 {
		t.Fatalf("failed endpoint preflight reserved assignments=%#v err=%v", assignments, err)
	}
	// Exercise the successful public API path with a real, fenced assignment
	// and a provider-evidenced endpoint in SQLite.
	targetAssignment, err := persistent.CreateAssignmentSet(ctx, "test-scheduler", destination.Metadata.ID, destination.Metadata.Generation, []state.AssignmentPlacement{{Replica: 0, NodeID: "bond-edge-sqlite"}}, time.Minute, time.Minute)
	if err != nil {
		t.Fatalf("create destination assignment: %v", err)
	}
	target := targetAssignment[0]
	if _, err := persistent.AcknowledgeAssignment(ctx, target.ID, "bond-edge-sqlite", fingerprint, target.FencingEpoch); err != nil {
		t.Fatal(err)
	}
	if _, err := persistent.MarkAssignmentStarting(ctx, target.ID, "bond-edge-sqlite", fingerprint, target.FencingEpoch); err != nil {
		t.Fatal(err)
	}
	target, err = persistent.MarkAssignmentStarted(ctx, target.ID, "bond-edge-sqlite", fingerprint, target.FencingEpoch)
	if err != nil {
		t.Fatal(err)
	}
	targetIdentity := network.AssignmentIdentity{AtomID: target.AtomID, Generation: target.Generation, Replica: target.Replica, AssignmentID: target.ID, FencingEpoch: target.FencingEpoch}
	targetView, err := persistent.ListBondNetworkViewForAssignment(ctx, "bond-edge-sqlite", targetIdentity)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := network.Endpoint{Identity: targetIdentity, Service: destinationSpec.ServiceIdentity(), NodeID: "bond-edge-sqlite", OverlayAddress: netip.MustParseAddr("10.240.0.2")}
	endpointRecord := state.EndpointRecord{Endpoint: endpoint}
	validUntil := targetView.ValidUntil
	proof := network.Evidence{ProviderVersion: network.SupportedBondProviderVersion, Identity: targetIdentity, NamespaceInode: 100, WorkloadAddress: netip.MustParseAddr("10.0.0.2"), OverlayAddress: endpoint.OverlayAddress, PolicyDigest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ViewVersion: targetView.Version, VerifiedAt: time.Now().UTC()}
	claimed, err := persistent.ClaimAssignmentEndpoint(ctx, "bond-edge-sqlite", fingerprint, targetIdentity, 0, targetView.Version, validUntil, endpointRecord, proof)
	if err != nil {
		t.Fatalf("claim target endpoint: %v", err)
	}
	promotionView, err := persistent.ListBondNetworkViewForAssignment(ctx, "bond-edge-sqlite", targetIdentity)
	if err != nil {
		t.Fatal(err)
	}
	proof.ViewVersion, proof.VerifiedAt = promotionView.Version, time.Now().UTC()
	if _, err := persistent.PublishVerifiedAssignmentEndpoint(ctx, "bond-edge-sqlite", fingerprint, targetIdentity, claimed.Version, promotionView.Version, validUntil, endpointRecord, proof); err != nil {
		t.Fatalf("publish verified destination endpoint: %v", err)
	}
	response = request(server, http.MethodPost, "/v1/assignments", token, body)
	if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), `"node_id":"bond-edge-sqlite"`) {
		t.Fatalf("real API failed to schedule against verified destination endpoint: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestStopRequestRequiresNamespaceWriteAndIsAudited(t *testing.T) {
	operatorServer, operatorToken, operatorStore := newTestServer(t, auth.RoleOperator, "default")
	atom, err := operatorStore.CreateAtom(context.Background(), domain.Atom{Metadata: domain.ObjectMeta{Namespace: "default", Name: "stop-target"}, Spec: validSpec()})
	if err != nil {
		t.Fatal(err)
	}
	assignment := state.AssignmentRecord{ID: "assignment-stop", AtomID: atom.Metadata.ID, NodeID: "node-a", FencingEpoch: 3, Generation: atom.Metadata.Generation, State: state.AssignmentAcknowledged}
	operatorStore.assignments = append(operatorStore.assignments, assignment)
	body := `{"fencing_epoch":3}`
	stopped := request(operatorServer, http.MethodPost, "/v1/assignments/assignment-stop/stop", operatorToken, body)
	if stopped.Code != http.StatusOK || !strings.Contains(stopped.Body.String(), `"stop_requested_at":"`) || !strings.Contains(stopped.Body.String(), `"state":"acknowledged"`) {
		t.Fatalf("stop request status=%d body=%s", stopped.Code, stopped.Body.String())
	}
	if len(operatorStore.assignmentEvents) != 1 || operatorStore.assignmentEvents[0].Event != "stop_requested" || !strings.HasPrefix(operatorStore.assignmentEvents[0].ActorID, "id_") {
		t.Fatalf("stop request audit events=%#v", operatorStore.assignmentEvents)
	}
	retry := request(operatorServer, http.MethodPost, "/v1/assignments/assignment-stop/stop", operatorToken, body)
	if retry.Code != http.StatusOK || strings.Count(retry.Body.String(), `"stop_requested_at":"`) != 1 {
		t.Fatalf("idempotent stop request status=%d body=%s", retry.Code, retry.Body.String())
	}
	if len(operatorStore.assignmentEvents) != 1 {
		t.Fatalf("repeated stop request added audit events: %#v", operatorStore.assignmentEvents)
	}

	for _, tc := range []struct {
		name      string
		role      auth.Role
		namespace string
	}{{"viewer", auth.RoleViewer, "default"}, {"cross-namespace operator", auth.RoleOperator, "other"}} {
		t.Run(tc.name, func(t *testing.T) {
			server, token, store := newTestServer(t, tc.role, tc.namespace)
			a, err := store.CreateAtom(context.Background(), domain.Atom{Metadata: domain.ObjectMeta{Namespace: "default", Name: "denied-stop"}, Spec: validSpec()})
			if err != nil {
				t.Fatal(err)
			}
			store.assignments = append(store.assignments, state.AssignmentRecord{ID: "assignment-denied", AtomID: a.Metadata.ID, FencingEpoch: 1, State: state.AssignmentAcknowledged})
			response := request(server, http.MethodPost, "/v1/assignments/assignment-denied/stop", token, `{"fencing_epoch":1}`)
			if response.Code != http.StatusForbidden {
				t.Fatalf("stop request status=%d body=%s", response.Code, response.Body.String())
			}
			if len(store.assignmentEvents) != 0 {
				t.Fatalf("denied stop wrote audit event: %#v", store.assignmentEvents)
			}
		})
	}
}

func TestDeploymentLogsRequireNamespaceReadAndCapTail(t *testing.T) {
	manager, err := auth.Open(filepath.Join(t.TempDir(), "credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, token, err := manager.Create("viewer", auth.RoleViewer, "default")
	if err != nil {
		t.Fatal(err)
	}
	store := newFakeStore()
	atom, err := store.CreateAtom(context.Background(), domain.Atom{Metadata: domain.ObjectMeta{Namespace: "default", Name: "api"}, Spec: validSpec()})
	if err != nil {
		t.Fatal(err)
	}
	processes := &fakeProcesses{}
	server := New(store, manager, processes)
	w := request(server, http.MethodGet, "/v1/deployments/"+atom.Metadata.ID+"/logs?replica=2&tail=999999", token, "")
	if w.Code != http.StatusBadRequest || processes.called {
		t.Fatalf("oversized tail status=%d called=%t body=%s", w.Code, processes.called, w.Body.String())
	}
	w = request(server, http.MethodGet, "/v1/deployments/"+atom.Metadata.ID+"/logs?replica=2&tail=1024", token, "")
	if w.Code != http.StatusOK || !processes.called || processes.replica != 2 || processes.tailSize != 1024 {
		t.Fatalf("logs status=%d provider=%#v body=%s", w.Code, processes, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "do-not-return") {
		t.Fatalf("logs endpoint exposed environment secret: %s", w.Body.String())
	}
	_, otherToken, err := manager.Create("other", auth.RoleViewer, "other")
	if err != nil {
		t.Fatal(err)
	}
	processes.called = false
	w = request(server, http.MethodGet, "/v1/deployments/"+atom.Metadata.ID+"/logs", otherToken, "")
	if w.Code != http.StatusForbidden || processes.called {
		t.Fatalf("cross-namespace logs status=%d provider-called=%t", w.Code, processes.called)
	}
}

func TestStopDeploymentUsesOptimisticVersionsAndOperatorAuthorization(t *testing.T) {
	s, token, store := newTestServer(t, auth.RoleOperator, "default")
	atom, err := store.CreateAtom(context.Background(), domain.Atom{Metadata: domain.ObjectMeta{Namespace: "default", Name: "api"}, Spec: validSpec()})
	if err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"expected_generation":%d,"expected_resource_version":%d}`, atom.Metadata.Generation, atom.Metadata.ResourceVersion)
	w := request(s, http.MethodPost, "/v1/deployments/"+atom.Metadata.ID+"/stop", token, body)
	if w.Code != http.StatusAccepted {
		t.Fatalf("stop status=%d body=%s", w.Code, w.Body.String())
	}
	updated, err := store.GetAtom(context.Background(), atom.Metadata.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !updated.Spec.Suspended || updated.Metadata.Generation != atom.Metadata.Generation+1 {
		t.Fatalf("stop did not persist a new suspended generation: %#v", updated)
	}
	stale := fmt.Sprintf(`{"expected_generation":%d,"expected_resource_version":%d}`, atom.Metadata.Generation, atom.Metadata.ResourceVersion)
	w = request(s, http.MethodPost, "/v1/deployments/"+atom.Metadata.ID+"/stop", token, stale)
	if w.Code != http.StatusConflict {
		t.Fatalf("stale stop status=%d body=%s", w.Code, w.Body.String())
	}
	current := fmt.Sprintf(`{"expected_generation":%d,"expected_resource_version":%d}`, updated.Metadata.Generation, updated.Metadata.ResourceVersion)
	w = request(s, http.MethodPost, "/v1/deployments/"+atom.Metadata.ID+"/stop", token, current)
	if w.Code != http.StatusAccepted {
		t.Fatalf("repeated stop status=%d body=%s", w.Code, w.Body.String())
	}
	again, err := store.GetAtom(context.Background(), atom.Metadata.ID)
	if err != nil || again.Metadata.Generation != updated.Metadata.Generation {
		t.Fatalf("repeated stop should be idempotent, got atom=%#v err=%v", again, err)
	}
	viewerServer, viewerToken, viewerStore := newTestServer(t, auth.RoleViewer, "default")
	if err != nil {
		t.Fatal(err)
	}
	viewerAtom, err := viewerStore.CreateAtom(context.Background(), domain.Atom{Metadata: domain.ObjectMeta{Namespace: "default", Name: "api"}, Spec: validSpec()})
	if err != nil {
		t.Fatal(err)
	}
	w = request(viewerServer, http.MethodPost, "/v1/deployments/"+viewerAtom.Metadata.ID+"/stop", viewerToken, fmt.Sprintf(`{"expected_generation":%d,"expected_resource_version":%d}`, viewerAtom.Metadata.Generation, viewerAtom.Metadata.ResourceVersion))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer stop status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestScaleDeploymentUsesCASBoundsAndIsIdempotent(t *testing.T) {
	s, token, store := newTestServer(t, auth.RoleOperator, "default")
	spec := validSpec()
	spec.Deployment.Strategy = "recreate"
	atom, err := store.CreateAtom(context.Background(), domain.Atom{Metadata: domain.ObjectMeta{Namespace: "default", Name: "api"}, Spec: spec})
	if err != nil {
		t.Fatal(err)
	}
	makeBody := func(replicas int, generation, resourceVersion int64) string {
		return fmt.Sprintf(`{"replicas":%d,"expected_generation":%d,"expected_resource_version":%d}`, replicas, generation, resourceVersion)
	}
	target := "/v1/deployments/" + atom.Metadata.ID + "/scale"
	w := request(s, http.MethodPost, target, token, makeBody(3, atom.Metadata.Generation, atom.Metadata.ResourceVersion))
	if w.Code != http.StatusAccepted {
		t.Fatalf("scale status=%d body=%s", w.Code, w.Body.String())
	}
	updated, err := store.GetAtom(context.Background(), atom.Metadata.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Spec.Replicas != 3 || updated.Metadata.Generation != atom.Metadata.Generation+1 {
		t.Fatalf("scale did not persist desired replicas: %#v", updated)
	}
	revisions := len(store.revisions[atom.Metadata.ID])
	w = request(s, http.MethodPost, target, token, makeBody(3, updated.Metadata.Generation, updated.Metadata.ResourceVersion))
	if w.Code != http.StatusOK || len(store.revisions[atom.Metadata.ID]) != revisions {
		t.Fatalf("idempotent scale status=%d revisions=%d body=%s", w.Code, len(store.revisions[atom.Metadata.ID]), w.Body.String())
	}
	w = request(s, http.MethodPost, target, token, makeBody(2, atom.Metadata.Generation, atom.Metadata.ResourceVersion))
	if w.Code != http.StatusConflict {
		t.Fatalf("stale scale status=%d body=%s", w.Code, w.Body.String())
	}
	w = request(s, http.MethodPost, target, token, makeBody(controller.DefaultMaxReplicas+1, updated.Metadata.Generation, updated.Metadata.ResourceVersion))
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("over-limit scale status=%d body=%s", w.Code, w.Body.String())
	}
	viewerServer, viewerToken, viewerStore := newTestServer(t, auth.RoleViewer, "default")
	viewerAtom, err := viewerStore.CreateAtom(context.Background(), domain.Atom{Metadata: domain.ObjectMeta{Namespace: "default", Name: "api"}, Spec: spec})
	if err != nil {
		t.Fatal(err)
	}
	w = request(viewerServer, http.MethodPost, "/v1/deployments/"+viewerAtom.Metadata.ID+"/scale", viewerToken, makeBody(2, viewerAtom.Metadata.Generation, viewerAtom.Metadata.ResourceVersion))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer scale status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestScaleDeploymentRejectsActiveRollingUpdate(t *testing.T) {
	s, token, store := newTestServer(t, auth.RoleOperator, "default")
	spec := validSpec()
	spec.Deployment = domain.DeploymentPolicy{Strategy: "rolling", MaxUnavailable: 1}
	atom, err := store.CreateAtom(context.Background(), domain.Atom{Metadata: domain.ObjectMeta{Namespace: "default", Name: "api"}, Spec: spec})
	if err != nil {
		t.Fatal(err)
	}
	atom.Status.Rollout = &domain.RolloutStatus{PreviousGeneration: 1, TargetGeneration: 2, DesiredReplicas: spec.Replicas, Phase: "Progressing"}
	store.atoms[atom.Metadata.ID] = atom
	path := "/v1/deployments/" + atom.Metadata.ID + "/scale"
	body := fmt.Sprintf(`{"replicas":3,"expected_generation":%d,"expected_resource_version":%d}`, atom.Metadata.Generation, atom.Metadata.ResourceVersion)
	w := request(s, http.MethodPost, path, token, body)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "rollout_in_progress") {
		t.Fatalf("active rollout scale status=%d body=%s", w.Code, w.Body.String())
	}
	unchanged, err := store.GetAtom(context.Background(), atom.Metadata.ID)
	if err != nil {
		t.Fatal(err)
	}
	if unchanged.Spec.Replicas != spec.Replicas || unchanged.Metadata.Generation != atom.Metadata.Generation {
		t.Fatalf("scale changed desired state during rollout: %#v", unchanged)
	}
}

func TestConcurrentScaleRequestsWithSameVersionAllowOnlyOneUpdate(t *testing.T) {
	ctx := context.Background()
	store, err := state.Open(filepath.Join(t.TempDir(), "atomik.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	atom, err := store.CreateAtom(ctx, domain.Atom{Metadata: domain.ObjectMeta{Namespace: "default", Name: "api"}, Spec: validSpec()})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := auth.Open(filepath.Join(t.TempDir(), "credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, token, err := manager.Create("operator", auth.RoleOperator, "default")
	if err != nil {
		t.Fatal(err)
	}
	server := New(store, manager)
	path := "/v1/deployments/" + atom.Metadata.ID + "/scale"
	body := func(replicas int) string {
		return fmt.Sprintf(`{"replicas":%d,"expected_generation":%d,"expected_resource_version":%d}`, replicas, atom.Metadata.Generation, atom.Metadata.ResourceVersion)
	}
	start := make(chan struct{})
	codes := make(chan int, 2)
	var wg sync.WaitGroup
	for _, replicas := range []int{2, 3} {
		wg.Add(1)
		go func(replicas int) {
			defer wg.Done()
			<-start
			codes <- request(server, http.MethodPost, path, token, body(replicas)).Code
		}(replicas)
	}
	close(start)
	wg.Wait()
	close(codes)
	accepted, conflicted := 0, 0
	for code := range codes {
		switch code {
		case http.StatusAccepted:
			accepted++
		case http.StatusConflict:
			conflicted++
		default:
			t.Errorf("concurrent scale returned unexpected status %d", code)
		}
	}
	if accepted != 1 || conflicted != 1 {
		t.Fatalf("concurrent scale outcomes: accepted=%d conflict=%d, want one each", accepted, conflicted)
	}
	updated, err := store.GetAtom(ctx, atom.Metadata.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Metadata.Generation != atom.Metadata.Generation+1 || updated.Metadata.ResourceVersion != atom.Metadata.ResourceVersion+1 || updated.Spec.Replicas != 2 && updated.Spec.Replicas != 3 {
		t.Fatalf("final state after concurrent CAS updates = %#v", updated)
	}
	revisions, err := store.ListRevisions(ctx, atom.Metadata.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(revisions) != 2 {
		t.Fatalf("concurrent updates created %d revisions, want initial plus one update", len(revisions))
	}
}

func TestRollbackDeploymentRestoresImmutableRevisionAndIsIdempotent(t *testing.T) {
	s, token, store := newTestServer(t, auth.RoleOperator, "default")
	atom, err := store.CreateAtom(context.Background(), domain.Atom{Metadata: domain.ObjectMeta{Namespace: "default", Name: "api"}, Spec: validSpec()})
	if err != nil {
		t.Fatal(err)
	}
	changed := atom.Spec
	changed.Replicas = 3
	current, err := store.UpdateSpec(context.Background(), atom.Metadata.ID, atom.Metadata.Generation, atom.Metadata.ResourceVersion, changed)
	if err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"expected_generation":%d,"expected_resource_version":%d}`, current.Metadata.Generation, current.Metadata.ResourceVersion)
	path := "/v1/deployments/" + atom.Metadata.ID + "/rollback"
	w := request(s, http.MethodPost, path, token, body)
	if w.Code != http.StatusAccepted || !strings.Contains(strings.ToLower(w.Header().Get("Warning")), "external side effects") {
		t.Fatalf("rollback status=%d warning=%q body=%s", w.Code, w.Header().Get("Warning"), w.Body.String())
	}
	rolledBack, err := store.GetAtom(context.Background(), atom.Metadata.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rolledBack.Spec.Replicas != 1 || rolledBack.Metadata.Generation != current.Metadata.Generation+1 {
		t.Fatalf("rollback did not restore revision 1: spec=%#v metadata=%#v", rolledBack.Spec, rolledBack.Metadata)
	}
	rollbackCount := len(store.revisions[atom.Metadata.ID])
	defaultRepeat := fmt.Sprintf(`{"expected_generation":%d,"expected_resource_version":%d}`, rolledBack.Metadata.Generation, rolledBack.Metadata.ResourceVersion)
	w = request(s, http.MethodPost, path, token, defaultRepeat)
	if w.Code != http.StatusOK || len(store.revisions[atom.Metadata.ID]) != rollbackCount {
		t.Fatalf("repeated default rollback should be idempotent; status=%d revisions=%d body=%s", w.Code, len(store.revisions[atom.Metadata.ID]), w.Body.String())
	}
	repeat := fmt.Sprintf(`{"revision":1,"expected_generation":%d,"expected_resource_version":%d}`, rolledBack.Metadata.Generation, rolledBack.Metadata.ResourceVersion)
	w = request(s, http.MethodPost, path, token, repeat)
	if w.Code != http.StatusOK || len(store.revisions[atom.Metadata.ID]) != rollbackCount {
		t.Fatalf("repeated rollback status=%d revisions=%d body=%s", w.Code, len(store.revisions[atom.Metadata.ID]), w.Body.String())
	}
	stale := request(s, http.MethodPost, path, token, body)
	if stale.Code != http.StatusConflict {
		t.Fatalf("stale rollback status=%d body=%s", stale.Code, stale.Body.String())
	}
}

func TestRollbackWithoutPreviousRevisionAndViewerAreRejected(t *testing.T) {
	s, token, store := newTestServer(t, auth.RoleOperator, "default")
	atom, err := store.CreateAtom(context.Background(), domain.Atom{Metadata: domain.ObjectMeta{Namespace: "default", Name: "api"}, Spec: validSpec()})
	if err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"expected_generation":%d,"expected_resource_version":%d}`, atom.Metadata.Generation, atom.Metadata.ResourceVersion)
	path := "/v1/deployments/" + atom.Metadata.ID + "/rollback"
	w := request(s, http.MethodPost, path, token, body)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "no_previous_revision") {
		t.Fatalf("rollback without history status=%d body=%s", w.Code, w.Body.String())
	}
	viewer, viewerToken, viewerStore := newTestServer(t, auth.RoleViewer, "default")
	viewerAtom, err := viewerStore.CreateAtom(context.Background(), domain.Atom{Metadata: domain.ObjectMeta{Namespace: "default", Name: "api"}, Spec: validSpec()})
	if err != nil {
		t.Fatal(err)
	}
	viewerBody := fmt.Sprintf(`{"expected_generation":%d,"expected_resource_version":%d}`, viewerAtom.Metadata.Generation, viewerAtom.Metadata.ResourceVersion)
	w = request(viewer, http.MethodPost, "/v1/deployments/"+viewerAtom.Metadata.ID+"/rollback", viewerToken, viewerBody)
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer rollback status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestRollbackRejectsInvalidStoredRevisionJSON(t *testing.T) {
	s, token, store := newTestServer(t, auth.RoleOperator, "default")
	atom, err := store.CreateAtom(context.Background(), domain.Atom{Metadata: domain.ObjectMeta{Namespace: "default", Name: "api"}, Spec: validSpec()})
	if err != nil {
		t.Fatal(err)
	}
	changed := atom.Spec
	changed.Replicas = 2
	current, err := store.UpdateSpec(context.Background(), atom.Metadata.ID, atom.Metadata.Generation, atom.Metadata.ResourceVersion, changed)
	if err != nil {
		t.Fatal(err)
	}
	store.revisions[atom.Metadata.ID][0].Spec = []byte("{")
	body := fmt.Sprintf(`{"revision":1,"expected_generation":%d,"expected_resource_version":%d}`, current.Metadata.Generation, current.Metadata.ResourceVersion)
	w := request(s, http.MethodPost, "/v1/deployments/"+atom.Metadata.ID+"/rollback", token, body)
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), `"code":"internal"`) {
		t.Fatalf("invalid stored revision status=%d body=%s", w.Code, w.Body.String())
	}
	unchanged, err := store.GetAtom(context.Background(), atom.Metadata.ID)
	if err != nil || unchanged.Spec.Replicas != 2 || unchanged.Metadata.Generation != current.Metadata.Generation {
		t.Fatalf("invalid revision mutated desired state: atom=%#v err=%v", unchanged, err)
	}
}

func validSpec() domain.AtomSpec {
	return domain.AtomSpec{
		SchemaVersion: 1, Name: "api", Runtime: domain.RuntimeNative, Artifact: "/bin/echo", Replicas: 1,
		Resources:   domain.ResourceRequest{CPUMilli: 100, MemoryBytes: 64 << 20},
		Security:    domain.SecurityContract{Isolation: domain.IsolationTrusted},
		Environment: map[string]string{"API_KEY": "do-not-return"},
	}
}

func TestAuthenticationRequiredForV1AndLivezRemainsAvailable(t *testing.T) {
	s, token, _ := newTestServer(t, auth.RoleAdmin, "")
	for _, bad := range []string{"", "invalid", token + "x"} {
		w := request(s, http.MethodGet, "/v1/atoms", bad, "")
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("token %q: status=%d body=%s", bad, w.Code, w.Body.String())
		}
		var envelope errorEnvelope
		if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil || envelope.Error.Code != "unauthorized" {
			t.Fatalf("invalid error envelope: %s", w.Body.String())
		}
	}
	if w := request(s, http.MethodGet, "/livez", "", ""); w.Code != http.StatusOK {
		t.Fatalf("livez status=%d", w.Code)
	}
}

func TestReadinessEndpointChecksStoreAndCredentialConfiguration(t *testing.T) {
	server, _, _ := newTestServer(t, auth.RoleAdmin, "")
	ready := request(server, http.MethodGet, "/readyz", "", "")
	if ready.Code != http.StatusOK || !strings.Contains(ready.Body.String(), `"status":"ready"`) {
		t.Fatalf("ready response status=%d body=%q", ready.Code, ready.Body.String())
	}
	if wrongMethod := request(server, http.MethodPost, "/readyz", "", ""); wrongMethod.Code != http.StatusMethodNotAllowed {
		t.Fatalf("ready wrong-method status=%d, want %d", wrongMethod.Code, http.StatusMethodNotAllowed)
	}
	unreadyStore := newFakeStore()
	unreadyStore.pingErr = fmt.Errorf("private database path")
	manager, err := auth.Open(filepath.Join(t.TempDir(), "credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := manager.Create("operator", auth.RoleAdmin, "*"); err != nil {
		t.Fatal(err)
	}
	unready := request(New(unreadyStore, manager), http.MethodGet, "/readyz", "", "")
	if unready.Code != http.StatusServiceUnavailable || strings.Contains(unready.Body.String(), "private database path") {
		t.Fatalf("unready response leaked details: status=%d body=%q", unready.Code, unready.Body.String())
	}
	missing := request(New(nil, nil), http.MethodGet, "/readyz", "", "")
	if missing.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing dependencies readiness status=%d, want %d", missing.Code, http.StatusServiceUnavailable)
	}
}

func TestNamespaceScopedIdentityCannotReadOrWriteOtherNamespace(t *testing.T) {
	s, token, store := newTestServer(t, auth.RoleViewer, "apps")
	atom, err := store.CreateAtom(context.Background(), domain.Atom{Metadata: domain.ObjectMeta{Namespace: "secrets", Name: "vault"}, Spec: domain.AtomSpec{Name: "vault", Namespace: "secrets"}})
	if err != nil {
		t.Fatal(err)
	}
	if w := request(s, http.MethodGet, "/v1/atoms?namespace=secrets", token, ""); w.Code != http.StatusForbidden {
		t.Fatalf("cross-namespace list status=%d", w.Code)
	}
	if w := request(s, http.MethodGet, "/v1/deployments/"+atom.Metadata.ID, token, ""); w.Code != http.StatusForbidden {
		t.Fatalf("cross-namespace get status=%d", w.Code)
	}
	if w := request(s, http.MethodPost, "/v1/deployments", token, `{"spec":{}}`); w.Code != http.StatusForbidden {
		t.Fatalf("read-only identity should be rejected before payload handling, status=%d", w.Code)
	}
}

func TestCreateListGetAndRevisionResponsesRedactEnvironment(t *testing.T) {
	s, token, store := newTestServer(t, auth.RoleAdmin, "")
	spec := validSpec()
	spec.SecretRefs = map[string]string{"DB_PASSWORD": "secret://database-password-v1"}
	body, err := json.Marshal(createDeploymentRequest{Spec: spec})
	if err != nil {
		t.Fatal(err)
	}
	w := request(s, http.MethodPost, "/v1/deployments", token, string(body))
	if w.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "do-not-return") || !strings.Contains(w.Body.String(), "[REDACTED]") || !strings.Contains(w.Body.String(), "secret://database-password-v1") {
		t.Fatalf("create response leaked environment value: %s", w.Body.String())
	}
	var atom domain.Atom
	if err := json.Unmarshal(w.Body.Bytes(), &atom); err != nil {
		t.Fatal(err)
	}
	if atom.Metadata.ID == "" {
		t.Fatal("created atom has no ID")
	}
	persisted, err := store.GetAtom(context.Background(), atom.Metadata.ID)
	if err != nil || persisted.Spec.SecretRefs["DB_PASSWORD"] != "secret://database-password-v1" {
		t.Fatalf("API persistence changed secret reference: %#v err=%v", persisted.Spec.SecretRefs, err)
	}
	if _, exists := persisted.Spec.Environment["DB_PASSWORD"]; exists {
		t.Fatal("API persisted a secret reference as a literal environment value")
	}

	list := request(s, http.MethodGet, "/v1/atoms", token, "")
	if list.Code != http.StatusOK || strings.Contains(list.Body.String(), "do-not-return") || !strings.Contains(list.Body.String(), "[REDACTED]") {
		t.Fatalf("list response status=%d body=%s", list.Code, list.Body.String())
	}
	get := request(s, http.MethodGet, "/v1/deployments/"+atom.Metadata.ID, token, "")
	if get.Code != http.StatusOK || strings.Contains(get.Body.String(), "do-not-return") {
		t.Fatalf("get response status=%d body=%s", get.Code, get.Body.String())
	}
	revs := request(s, http.MethodGet, "/v1/deployments/"+atom.Metadata.ID+"/revisions", token, "")
	if revs.Code != http.StatusOK || strings.Contains(revs.Body.String(), "do-not-return") || !strings.Contains(revs.Body.String(), "[REDACTED]") {
		t.Fatalf("revision response status=%d body=%s", revs.Code, revs.Body.String())
	}
}

func TestCreatePersistsAdmissionDegradationAndBlocksReadinessForUnenforcedBonds(t *testing.T) {
	s, token, _ := newTestServer(t, auth.RoleAdmin, "")
	spec := validSpec()
	spec.Security.MemoryProvider = "memguard"
	spec.Network.Provider = "vnet"
	spec.Network.Bonds = []domain.Bond{{Source: "default/api", Destination: "default/database", Protocol: "tcp", Ports: []uint16{5432}}}
	body, err := json.Marshal(createDeploymentRequest{Spec: spec})
	if err != nil {
		t.Fatal(err)
	}
	w := request(s, http.MethodPost, "/v1/deployments", token, string(body))
	if w.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", w.Code, w.Body.String())
	}
	var created domain.Atom
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Status.Phase != domain.PhasePending || created.Status.Reason != "NetworkPolicyEnforcementPending" {
		t.Fatalf("unenforced Bond must persist pending readiness state: %#v", created.Status)
	}
	reasons := map[string]bool{}
	for _, condition := range created.Status.Conditions {
		reasons[condition.Reason] = true
	}
	for _, reason := range []string{"OptionalMemoryProviderUnavailable", "OptionalNetworkProviderUnavailable", "BondPolicyNotEnforced"} {
		if !reasons[reason] {
			t.Fatalf("admission condition %q was not persisted: %#v", reason, created.Status.Conditions)
		}
	}
	if created.Spec.Namespace != "default" || created.Spec.Restart.Mode != "on-failure" || created.Spec.Deployment.Strategy != "recreate" {
		t.Fatalf("normalized spec was not persisted: %#v", created.Spec)
	}
}

func TestCreateRejectsRequiredCapabilitiesWithTypedSafeErrors(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*domain.AtomSpec)
		code   string
	}{
		{"restricted native isolation", func(s *domain.AtomSpec) { s.Security.Isolation = domain.IsolationRestricted }, "unsupported_capability"},
		{"required network", func(s *domain.AtomSpec) { s.Network.Provider = "vnet"; s.Network.Required = true }, "unsupported_capability"},
		{"required memory provider", func(s *domain.AtomSpec) { s.Security.MemoryProvider = "memguard"; s.Security.MemoryRequired = true }, "unsupported_capability"},
		{"required signature verification", func(s *domain.AtomSpec) {
			s.Security.VerifySignature = true
			s.Security.SignaturePath = "/operator-controlled/signatures/program.seal"
			s.Digest = "sha256:" + strings.Repeat("a", 64)
		}, "unsupported_capability"},
		{"runtime unavailable", func(s *domain.AtomSpec) { s.Runtime = domain.RuntimeOCI }, "unsupported_runtime"},
		{"architecture invalid", func(s *domain.AtomSpec) { s.Placement.Architectures = []string{"riscv64"} }, "invalid_spec"},
		{"architecture duplicate", func(s *domain.AtomSpec) { s.Placement.Architectures = []string{"amd64", "amd64"} }, "invalid_spec"},
		{"selector key empty", func(s *domain.AtomSpec) { s.Placement.NodeSelector = map[string]string{"": "node"} }, "invalid_spec"},
		{"selector value empty", func(s *domain.AtomSpec) { s.Placement.NodeSelector = map[string]string{"node.k18.io/pool": " "} }, "invalid_spec"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, token, _ := newTestServer(t, auth.RoleAdmin, "")
			spec := validSpec()
			tc.mutate(&spec)
			body, err := json.Marshal(createDeploymentRequest{Spec: spec})
			if err != nil {
				t.Fatal(err)
			}
			w := request(s, http.MethodPost, "/v1/deployments", token, string(body))
			if w.Code != http.StatusUnprocessableEntity {
				t.Fatalf("create status=%d body=%s", w.Code, w.Body.String())
			}
			var envelope errorEnvelope
			if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil {
				t.Fatal(err)
			}
			if envelope.Error.Code != tc.code {
				t.Fatalf("error code = %q, want %q (%s)", envelope.Error.Code, tc.code, w.Body.String())
			}
			if strings.Contains(w.Body.String(), "modernc") || strings.Contains(w.Body.String(), "internal/") {
				t.Fatalf("admission error exposed implementation detail: %s", w.Body.String())
			}
		})
	}
}

func TestCreateRejectsProviderAllowlistPolicyViolation(t *testing.T) {
	s, token, _ := newTestServer(t, auth.RoleAdmin, "")
	spec := validSpec()
	spec.Security.AllowedProviders = []string{"vnet"}
	spec.Security.MemoryProvider = "memguard"
	body, err := json.Marshal(createDeploymentRequest{Spec: spec})
	if err != nil {
		t.Fatal(err)
	}
	w := request(s, http.MethodPost, "/v1/deployments", token, string(body))
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), `"code":"policy_violation"`) {
		t.Fatalf("policy violation mapping: %d %s", w.Code, w.Body.String())
	}
}

func TestCreateRejectsUnknownMalformedAndOversizedJSON(t *testing.T) {
	s, token, _ := newTestServer(t, auth.RoleAdmin, "")
	unknown := `{"spec":{"schema_version":1,"name":"api","runtime":"native","artifact":"/bin/echo","replicas":1,"resources":{"cpu_millicores":100,"memory_bytes":100},"security":{"isolation":"trusted"},"extra":true}}`
	if w := request(s, http.MethodPost, "/v1/deployments", token, unknown); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown JSON field status=%d body=%s", w.Code, w.Body.String())
	}
	if w := request(s, http.MethodPost, "/v1/deployments", token, "{"); w.Code != http.StatusBadRequest {
		t.Fatalf("malformed JSON status=%d", w.Code)
	}
	large := strings.Repeat(" ", MaxRequestBytes+1)
	if w := request(s, http.MethodPost, "/v1/deployments", token, large); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize status=%d", w.Code)
	}
}

func TestUnknownRouteAndMethodUseStructuredErrors(t *testing.T) {
	s, token, _ := newTestServer(t, auth.RoleAdmin, "")
	if w := request(s, http.MethodGet, "/v1/unknown", token, ""); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), `"code":"not_found"`) {
		t.Fatalf("unknown route: %d %s", w.Code, w.Body.String())
	}
	if w := request(s, http.MethodDelete, "/v1/atoms", token, ""); w.Code != http.StatusMethodNotAllowed || !strings.Contains(w.Body.String(), `"code":"method_not_allowed"`) {
		t.Fatalf("wrong method: %d %s", w.Code, w.Body.String())
	}
}

func TestStoreErrorsAreMappedWithoutDetails(t *testing.T) {
	s, token, _ := newTestServer(t, auth.RoleAdmin, "")
	w := request(s, http.MethodGet, "/v1/deployments/missing", token, "")
	if w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "atom not found") {
		t.Fatalf("not-found mapping leaked store detail: %d %s", w.Code, w.Body.String())
	}
}

func TestCapabilitiesDoNotClaimUnavailableResourceEnforcement(t *testing.T) {
	t.Setenv("ATOMIK_CGROUP_ROOT", "")
	s, token, _ := newTestServer(t, auth.RoleAdmin, "")
	w := request(s, http.MethodGet, "/v1/capabilities", token, "")
	if w.Code != http.StatusOK {
		t.Fatalf("capabilities status=%d body=%s", w.Code, w.Body.String())
	}
	var result struct {
		Runtimes map[string]map[string]any `json:"runtimes"`
		Features map[string]bool           `json:"features"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	nativeCaps := result.Runtimes["native"]
	for _, key := range []string{"enforces_cpu_limits", "enforces_memory_limits", "enforces_pid_limits"} {
		if nativeCaps[key] != false {
			t.Fatalf("native capability %s=%v; response=%s", key, nativeCaps[key], w.Body.String())
		}
	}
	if result.Features["hard_resource_limits"] {
		t.Fatalf("hard_resource_limits must be false without delegated cgroup v2: %s", w.Body.String())
	}
	if !result.Features["health_checks"] {
		t.Fatalf("health_checks must be advertised when native checks are enforced: %s", w.Body.String())
	}
	if !result.Features["audit_log"] || !result.Features["prometheus_metrics"] || !result.Features["readiness"] ||
		!result.Features["reconciliation_metrics"] || !result.Features["scheduling_metrics"] || !result.Features["policy_audit"] {
		t.Fatalf("implemented observability features are missing from capabilities: %s", w.Body.String())
	}
	if !result.Features["durable_assignments"] || result.Features["distributed_agents"] {
		t.Fatalf("durable assignment storage must be reported separately from distributed execution: %s", w.Body.String())
	}
	if !result.Features["secret_references"] {
		t.Fatalf("configured local secret references are missing from capabilities: %s", w.Body.String())
	}
	if _, ok := nativeCaps["health_checks"]; !ok {
		t.Fatalf("native health check kinds are missing from capabilities: %s", w.Body.String())
	}
}

func TestInjectedOCICapabilitiesEnableOCIAdmissionAndReporting(t *testing.T) {
	server, token, _ := newTestServer(t, auth.RoleAdmin, "")
	runtimeCapabilities := admission.WithRuntimeCapabilities(admission.NativeCapabilities(), domain.RuntimeOCI, admission.RuntimeCapabilities{
		Available: true,
		IsolationClasses: map[domain.IsolationClass]bool{
			domain.IsolationTrusted: true, domain.IsolationRestricted: true,
		},
		EnforcesCPU: true, EnforcesMemory: true, EnforcesPIDs: true,
		HealthChecks: map[string]bool{"process": true},
	})
	server = NewWithCapabilities(server.store, server.credentials, server.metrics, runtimeCapabilities)
	capabilities := request(server, http.MethodGet, "/v1/capabilities", token, "")
	var result struct {
		Runtimes map[string]map[string]any `json:"runtimes"`
	}
	if capabilities.Code != http.StatusOK || json.Unmarshal(capabilities.Body.Bytes(), &result) != nil || result.Runtimes["oci"]["available"] != true {
		t.Fatalf("OCI capability report status=%d body=%s", capabilities.Code, capabilities.Body.String())
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	spec := validSpec()
	spec.Runtime, spec.Security.Isolation = domain.RuntimeOCI, domain.IsolationRestricted
	spec.Artifact, spec.Digest = "registry.example/team/api@"+digest, digest
	body, err := json.Marshal(createDeploymentRequest{Spec: spec})
	if err != nil {
		t.Fatal(err)
	}
	created := request(server, http.MethodPost, "/v1/deployments", token, string(body))
	if created.Code != http.StatusCreated {
		t.Fatalf("OCI create with enabled capabilities status=%d body=%s", created.Code, created.Body.String())
	}
}

func TestInjectedWASMCapabilitiesReportOnlyEnforcedMemory(t *testing.T) {
	server, token, _ := newTestServer(t, auth.RoleAdmin, "")
	runtimeCapabilities := admission.WithRuntimeCapabilities(admission.NativeCapabilities(), domain.RuntimeWASM, admission.WASMRuntimeCapabilities())
	server = NewWithCapabilities(server.store, server.credentials, server.metrics, runtimeCapabilities)
	w := request(server, http.MethodGet, "/v1/capabilities", token, "")
	var result struct {
		Runtimes map[string]map[string]any `json:"runtimes"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &result) != nil {
		t.Fatalf("WASM capabilities status=%d body=%s", w.Code, w.Body.String())
	}
	wasmCaps := result.Runtimes["wasm"]
	if wasmCaps["available"] != true || wasmCaps["enforces_memory_limits"] != true || wasmCaps["enforces_cpu_limits"] != false || wasmCaps["enforces_pid_limits"] != false {
		t.Fatalf("WASM capabilities overstated or omitted enforcement: %s", w.Body.String())
	}
	spec := validSpec()
	spec.Runtime = domain.RuntimeWASM
	spec.Digest = "sha256:" + strings.Repeat("a", 64)
	spec.Resources.MemoryBytes = 8 << 20
	spec.Resources.Limits = &domain.ResourceLimits{MemoryBytes: 32 << 20}
	body, err := json.Marshal(createDeploymentRequest{Spec: spec})
	if err != nil {
		t.Fatal(err)
	}
	created := request(server, http.MethodPost, "/v1/deployments", token, string(body))
	if created.Code != http.StatusCreated {
		t.Fatalf("valid WASM deployment status=%d body=%s", created.Code, created.Body.String())
	}
}

func TestAtomPaginationMetadataAndBounds(t *testing.T) {
	s, token, store := newTestServer(t, auth.RoleAdmin, "")
	for _, name := range []string{"api-one", "api-two", "api-three"} {
		spec := validSpec()
		spec.Name = name
		if _, err := store.CreateAtom(context.Background(), domain.Atom{Metadata: domain.ObjectMeta{Namespace: "default", Name: name}, Spec: spec}); err != nil {
			t.Fatal(err)
		}
	}
	w := request(s, http.MethodGet, "/v1/atoms", token, "")
	var defaultPage pageResponse[domain.Atom]
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &defaultPage) != nil {
		t.Fatalf("default page: %d %s", w.Code, w.Body.String())
	}
	if defaultPage.Count != 3 || defaultPage.Total != 3 || defaultPage.Limit != DefaultPageSize || defaultPage.Offset != 0 || defaultPage.NextOffset != nil {
		t.Fatalf("wrong default-page metadata: %#v", defaultPage)
	}
	w = request(s, http.MethodGet, "/v1/atoms?limit=2&offset=0", token, "")
	var first pageResponse[domain.Atom]
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &first) != nil {
		t.Fatalf("page one: %d %s", w.Code, w.Body.String())
	}
	if first.Count != 2 || first.Total != 3 || first.Limit != 2 || first.Offset != 0 || first.NextOffset == nil || *first.NextOffset != 2 {
		t.Fatalf("wrong first-page metadata: %#v", first)
	}
	w = request(s, http.MethodGet, "/v1/atoms?limit=2&offset=2", token, "")
	var last pageResponse[domain.Atom]
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &last) != nil {
		t.Fatalf("last page: %d %s", w.Code, w.Body.String())
	}
	if last.Count != 1 || last.Total != 3 || last.Offset != 2 || last.NextOffset != nil {
		t.Fatalf("wrong last-page metadata: %#v", last)
	}
	if !strings.Contains(w.Body.String(), `"next_offset":null`) {
		t.Fatalf("complete page must encode null next_offset: %s", w.Body.String())
	}
	for _, query := range []string{"limit=0", "limit=501", "limit=-1", "limit=nope", "limit=1&limit=2", "offset=-1", "offset=999999999999999999999999"} {
		w = request(s, http.MethodGet, "/v1/atoms?"+query, token, "")
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"code":"invalid_pagination"`) {
			t.Fatalf("query %q: %d %s", query, w.Code, w.Body.String())
		}
	}
}

func TestPaginationRejectsValueAbovePlatformInt(t *testing.T) {
	maxInt := uint64(^uint(0) >> 1)
	overflow := strconv.FormatUint(maxInt+1, 10)
	if _, err := parsePagination(httptest.NewRequest(http.MethodGet, "/?offset="+overflow, nil)); err == nil {
		t.Fatalf("pagination accepted offset %s above platform int max", overflow)
	}
}

func TestRevisionPaginationMetadataAndValidation(t *testing.T) {
	s, token, store := newTestServer(t, auth.RoleAdmin, "")
	atom, err := store.CreateAtom(context.Background(), domain.Atom{Spec: validSpec()})
	if err != nil {
		t.Fatal(err)
	}
	for i := 2; i <= 3; i++ {
		spec := validSpec()
		spec.Replicas = i
		b, _ := json.Marshal(spec)
		store.revisions[atom.Metadata.ID] = append(store.revisions[atom.Metadata.ID], domain.Revision{ID: fmt.Sprintf("revision-%d", i), AtomID: atom.Metadata.ID, Number: int64(i), Spec: b})
	}
	url := "/v1/deployments/" + atom.Metadata.ID + "/revisions"
	w := request(s, http.MethodGet, url+"?limit=2&offset=0", token, "")
	var first pageResponse[domain.Revision]
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &first) != nil {
		t.Fatalf("revision page one: %d %s", w.Code, w.Body.String())
	}
	if first.Count != 2 || first.Total != 3 || first.NextOffset == nil || *first.NextOffset != 2 {
		t.Fatalf("wrong revisions page metadata: %#v", first)
	}
	w = request(s, http.MethodGet, url+"?limit=2&offset=2", token, "")
	var last pageResponse[domain.Revision]
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &last) != nil {
		t.Fatalf("revision page last: %d %s", w.Code, w.Body.String())
	}
	if last.Count != 1 || last.Total != 3 || last.NextOffset != nil {
		t.Fatalf("wrong last revisions metadata: %#v", last)
	}
	w = request(s, http.MethodGet, url+"?limit=1000", token, "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid revision limit status=%d body=%s", w.Code, w.Body.String())
	}
}
