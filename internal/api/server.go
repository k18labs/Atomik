// Package api implements Atomik's authenticated, versioned management API.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/k18labs/atomik/internal/admission"
	"github.com/k18labs/atomik/internal/auth"
	"github.com/k18labs/atomik/internal/controller"
	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/network"
	"github.com/k18labs/atomik/internal/observability"
	"github.com/k18labs/atomik/internal/scheduler"
	"github.com/k18labs/atomik/internal/state"
)

const MaxRequestBytes = 1 << 20
const DefaultPageSize = 100
const MaxPageSize = state.MaxPageLimit

type Store = state.ManagementBackend

type Server struct {
	store        Store
	credentials  *auth.Manager
	metrics      *observability.Metrics
	capabilities admission.Capabilities
	localNode    map[string]any
	processes    interface {
		SnapshotReplica(context.Context, string, int, int) (controller.ProcessSnapshot, error)
	}
}

type identityKey struct{}

type errorEnvelope struct {
	Error apiError `json:"error"`
}

type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type pageResponse[T any] struct {
	Items      []T   `json:"items"`
	Count      int   `json:"count"`
	Total      int64 `json:"total"`
	Limit      int   `json:"limit"`
	Offset     int   `json:"offset"`
	NextOffset *int  `json:"next_offset"`
}

type pagination struct{ limit, offset int }

type collection[T any] struct {
	Items []T `json:"items"`
	Count int `json:"count"`
}

func newPageResponse[T any](p pagination, items []T, total int64) pageResponse[T] {
	result := pageResponse[T]{Items: items, Count: len(items), Total: total, Limit: p.limit, Offset: p.offset}
	if next := int64(p.offset) + int64(len(items)); next < total {
		value := int(next)
		result.NextOffset = &value
	}
	return result
}

func parsePagination(r *http.Request) (pagination, error) {
	page := pagination{limit: DefaultPageSize, offset: 0}
	for key, destination := range map[string]*int{"limit": &page.limit, "offset": &page.offset} {
		values, exists := r.URL.Query()[key]
		if !exists {
			continue
		}
		if len(values) != 1 || values[0] == "" {
			return pagination{}, fmt.Errorf("%s must appear once as a nonnegative integer", key)
		}
		value, err := strconv.ParseInt(values[0], 10, strconv.IntSize)
		if err != nil || value < 0 {
			return pagination{}, fmt.Errorf("%s must be a nonnegative integer", key)
		}
		*destination = int(value)
	}
	if page.limit < 1 || page.limit > MaxPageSize {
		return pagination{}, fmt.Errorf("limit must be between 1 and %d", MaxPageSize)
	}
	return page, nil
}

type createDeploymentRequest struct {
	Spec domain.AtomSpec `json:"spec"`
}

type stopDeploymentRequest struct {
	ExpectedGeneration      int64 `json:"expected_generation"`
	ExpectedResourceVersion int64 `json:"expected_resource_version"`
}

type scaleDeploymentRequest struct {
	Replicas                int   `json:"replicas"`
	ExpectedGeneration      int64 `json:"expected_generation"`
	ExpectedResourceVersion int64 `json:"expected_resource_version"`
}

type rollbackDeploymentRequest struct {
	Revision                int64 `json:"revision,omitempty"`
	ExpectedGeneration      int64 `json:"expected_generation"`
	ExpectedResourceVersion int64 `json:"expected_resource_version"`
}

func New(store Store, credentials *auth.Manager, processes ...interface {
	SnapshotReplica(context.Context, string, int, int) (controller.ProcessSnapshot, error)
}) *Server {
	return NewWithMetrics(store, credentials, observability.NewMetrics(), processes...)
}

// NewWithMetrics shares one bounded registry between API and controller
// instrumentation so /metrics includes both request and reconciliation data.
func NewWithMetrics(store Store, credentials *auth.Manager, metrics *observability.Metrics, processes ...interface {
	SnapshotReplica(context.Context, string, int, int) (controller.ProcessSnapshot, error)
}) *Server {
	return NewWithCapabilities(store, credentials, metrics, admission.NativeCapabilities(), processes...)
}

// NewWithCapabilities lets daemon startup pass facts from the selected,
// initialized runtime while keeping native-only defaults for existing callers.
func NewWithCapabilities(store Store, credentials *auth.Manager, metrics *observability.Metrics, capabilities admission.Capabilities, processes ...interface {
	SnapshotReplica(context.Context, string, int, int) (controller.ProcessSnapshot, error)
}) *Server {
	if metrics == nil {
		metrics = observability.NewMetrics()
	}
	server := &Server{store: store, credentials: credentials, metrics: metrics, capabilities: capabilities}
	if len(processes) > 0 {
		server.processes = processes[0]
	}
	return server
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		tracked := &statusResponseWriter{ResponseWriter: w}
		s.serveHTTP(tracked, r)
		status := tracked.status
		if status == 0 {
			status = http.StatusOK
		}
		s.metrics.ObserveRequest(r.URL.Path, r.Method, status, time.Since(started))
	})
}

type statusResponseWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusResponseWriter) WriteHeader(status int) {
	if status >= 100 && status < 200 && status != http.StatusSwitchingProtocols {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	if w.status != 0 {
		return
	}
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusResponseWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(body)
}

func (w *statusResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func boundedRequestBody(w http.ResponseWriter, r *http.Request) io.ReadCloser {
	if unwrapped, ok := w.(interface{ Unwrap() http.ResponseWriter }); ok {
		w = unwrapped.Unwrap()
	}
	return http.MaxBytesReader(w, r.Body, MaxRequestBytes)
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/livez" {
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}
	if r.URL.Path == "/readyz" {
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		if s.store == nil || s.credentials == nil || len(s.credentials.List()) == 0 || s.store.Ping(r.Context()) != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "not_ready"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
		return
	}
	if r.URL.Path == "/metrics" {
		if s.credentials == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "valid bearer token required")
			return
		}
		identity, err := bearerIdentity(r, s.credentials)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "valid bearer token required")
			return
		}
		if !identity.Allows("read", identity.Namespace) {
			writeError(w, http.StatusForbidden, "forbidden", "read access is not allowed")
			return
		}
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		s.metrics.Handler().ServeHTTP(w, r)
		return
	}
	if r.URL.Path == "/v1" || strings.HasPrefix(r.URL.Path, "/v1/") {
		if s.credentials == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "valid bearer token required")
			return
		}
		identity, err := bearerIdentity(r, s.credentials)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "valid bearer token required")
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), identityKey{}, identity))
		s.dispatchV1(w, r)
		return
	}
	writeError(w, http.StatusNotFound, "not_found", "resource not found")
}

func bearerIdentity(r *http.Request, manager *auth.Manager) (auth.Identity, error) {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return auth.Identity{}, errors.New("missing bearer token")
	}
	return manager.Authenticate(parts[1])
}

func (s *Server) dispatchV1(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	switch {
	case path == "/v1/capabilities":
		identity := identityFrom(r)
		if !identity.Allows("read", identity.Namespace) {
			writeError(w, http.StatusForbidden, "forbidden", "read access is not allowed")
			return
		}
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		nativeCaps := s.capabilities.Runtimes[domain.RuntimeNative]
		ociCaps := s.capabilities.Runtimes[domain.RuntimeOCI]
		wasmCaps := s.capabilities.Runtimes[domain.RuntimeWASM]
		hardResourceLimits := nativeCaps.EnforcesCPU && nativeCaps.EnforcesMemory && nativeCaps.EnforcesPIDs
		writeJSON(w, http.StatusOK, map[string]any{
			"api_version": "v1",
			"state":       "sqlite",
			"runtimes": map[string]any{
				"native": map[string]any{
					"available": true, "isolation": "trusted-host-process", "sandbox": false,
					"verify_signatures":   nativeCaps.VerifySignatures,
					"health_checks":       nativeCaps.HealthChecks,
					"enforces_cpu_limits": nativeCaps.EnforcesCPU, "enforces_memory_limits": nativeCaps.EnforcesMemory,
					"enforces_pid_limits": nativeCaps.EnforcesPIDs,
				},
				"oci": map[string]any{
					"available": ociCaps.Available, "isolation_classes": ociCaps.IsolationClasses,
					"verify_signatures":   false,
					"health_checks":       ociCaps.HealthChecks,
					"enforces_cpu_limits": ociCaps.EnforcesCPU, "enforces_memory_limits": ociCaps.EnforcesMemory,
					"enforces_pid_limits": ociCaps.EnforcesPIDs,
					"local_volumes":       ociCaps.SupportsLocalVolumes,
				},
				"wasm": map[string]any{
					"available": wasmCaps.Available, "isolation_classes": wasmCaps.IsolationClasses,
					"verify_signatures":   wasmCaps.VerifySignatures,
					"health_checks":       wasmCaps.HealthChecks,
					"enforces_cpu_limits": wasmCaps.EnforcesCPU, "enforces_memory_limits": wasmCaps.EnforcesMemory,
					"enforces_pid_limits": wasmCaps.EnforcesPIDs,
				},
				"microvm": map[string]any{"available": false},
			},
			"features": map[string]bool{
				"standalone": true, "distributed_agents": false, "network_policy": false,
				"signature_verification": s.capabilities.ArtifactSignatureVerifier, "hard_resource_limits": hardResourceLimits || ociCaps.Available && ociCaps.EnforcesCPU && ociCaps.EnforcesMemory && ociCaps.EnforcesPIDs,
				"health_checks": len(nativeCaps.HealthChecks) > 0, "audit_log": true, "prometheus_metrics": true,
				"reconciliation_metrics": true, "scheduling_metrics": true, "standalone_capacity_metrics": true, "readiness": true, "policy_audit": true,
				"agent_enrollment": true, "durable_assignments": true, "agent_recovery_audit": true, "secret_references": s.capabilities.SecretReferences,
			},
		})
	case path == "/v1/audit":
		s.listAuditEvents(w, r)
	case path == "/v1/policy-decisions":
		s.listPolicyDecisions(w, r)
	case path == "/v1/node-audit":
		s.listNodeAdminEvents(w, r)
	case path == "/v1/agent/recovery-decisions":
		s.listAgentRecoveryDecisions(w, r)
	case path == "/v1/nodes":
		if r.Method == http.MethodPost {
			s.enrollNode(w, r)
		} else {
			s.listNodes(w, r)
		}
	case strings.HasPrefix(path, "/v1/nodes/"):
		s.nodeRoute(w, r, strings.TrimPrefix(path, "/v1/nodes/"))
	case path == "/v1/assignments":
		if r.Method == http.MethodPost {
			s.createAssignments(w, r)
		} else {
			s.listAssignments(w, r)
		}
	case strings.HasPrefix(path, "/v1/assignments/"):
		s.assignmentRoute(w, r, strings.TrimPrefix(path, "/v1/assignments/"))
	case path == "/v1/assignment-events":
		s.listAssignmentEvents(w, r)
	case path == "/v1/atoms":
		s.listAtoms(w, r)
	case path == "/v1/deployments":
		s.createDeployment(w, r)
	case strings.HasPrefix(path, "/v1/deployments/"):
		s.deploymentRoute(w, r, strings.TrimPrefix(path, "/v1/deployments/"))
	default:
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
	}
}

const assignmentHeartbeatMaxAge = 30 * time.Second
const assignmentLeaseDuration = 30 * time.Second

type createAssignmentsRequest struct {
	AtomID             string `json:"atom_id"`
	ExpectedGeneration int64  `json:"expected_generation"`
}

func (s *Server) createAssignments(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "state store is unavailable")
		return
	}
	if !isJSON(r) {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "content type must be application/json")
		return
	}
	if r.ContentLength > MaxRequestBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds the 1 MiB limit")
		return
	}
	r.Body = boundedRequestBody(w, r)
	defer r.Body.Close()
	var body createAssignmentsRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "request must contain one object with atom_id and expected_generation")
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_json", "request must contain one JSON object")
		return
	}
	if body.AtomID == "" || body.ExpectedGeneration <= 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "atom_id and positive expected_generation are required")
		return
	}
	atom, err := s.store.GetAtom(r.Context(), body.AtomID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	identity := identityFrom(r)
	if !identity.Allows("write", atom.Metadata.Namespace) {
		writeError(w, http.StatusForbidden, "forbidden", "write access is not allowed in this namespace")
		return
	}
	if atom.Metadata.Generation != body.ExpectedGeneration {
		writeError(w, http.StatusConflict, "conflict", "deployment generation changed; inspect it before scheduling")
		return
	}
	if atom.Spec.Suspended {
		writeError(w, http.StatusConflict, "suspended", "suspended workloads cannot receive assignments")
		return
	}
	existing := make([]state.AssignmentRecord, 0)
	for offset := 0; ; offset += MaxPageSize {
		items, listErr := s.store.ListAssignments(r.Context(), atom.Metadata.ID, MaxPageSize, offset)
		if listErr != nil {
			writeStoreError(w, listErr)
			return
		}
		for _, item := range items {
			if item.State != state.AssignmentStopped {
				existing = append(existing, item)
			}
		}
		if len(items) < MaxPageSize {
			break
		}
	}
	if len(existing) > 0 {
		byReplica := make(map[int]state.AssignmentRecord, len(existing))
		complete := len(existing) == atom.Spec.Replicas
		for _, item := range existing {
			if item.Generation != body.ExpectedGeneration {
				complete = false
			}
			byReplica[item.Replica] = item
		}
		if complete {
			for replica := 0; replica < atom.Spec.Replicas; replica++ {
				if _, ok := byReplica[replica]; !ok {
					complete = false
					break
				}
			}
		}
		if complete {
			writeJSON(w, http.StatusOK, map[string]any{"assignments": existing, "idempotent": true})
			return
		}
		writeError(w, http.StatusConflict, "assignment_unresolved", "existing assignments must be confirmed stopped before scheduling this generation")
		return
	}
	nodes, err := s.store.ListNodes(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	planNodes := make([]scheduler.Node, 0, len(nodes))
	nodeSnapshots := make(map[string]state.NodeRecord, len(nodes))
	reservations := make([]scheduler.Reservation, 0)
	now := time.Now().UTC()
	for _, node := range nodes {
		nodeSnapshots[node.ID] = node
		online := node.Status == state.NodeStatusApproved && node.Heartbeat != nil && !node.LastHeartbeat.IsZero() && now.Sub(node.LastHeartbeat) >= 0 && now.Sub(node.LastHeartbeat) <= assignmentHeartbeatMaxAge
		if online && (len(atom.Spec.Network.Bonds) > 0 || atom.Spec.Network.Required || atom.Spec.Security.NetworkRequired || atom.Spec.Network.Provider == network.SupportedBondProviderVersion || atom.Spec.Security.NetworkProvider == network.SupportedBondProviderVersion) {
			if overlays, ok := s.store.(interface {
				GetBondNodeOverlay(context.Context, string) (state.NodeOverlay, error)
			}); ok {
				if _, overlayErr := overlays.GetBondNodeOverlay(r.Context(), node.ID); overlayErr != nil {
					online = false
				}
			}
		}
		planNode := scheduler.Node{ID: node.ID, OperatingSystem: node.OS, Architecture: node.Architecture, Online: online,
			Capacity: domain.ResourceRequest{CPUMilli: node.Capacity.CPUMilli, MemoryBytes: node.Capacity.MemoryBytes, PIDs: node.Capacity.PIDs},
			Labels:   node.Labels, FailureDomain: node.FailureDomain}
		for _, runtimeName := range node.Runtimes {
			planNode.Runtimes = append(planNode.Runtimes, domain.RuntimeKind(runtimeName))
		}
		for _, isolation := range node.Capabilities.Isolation {
			planNode.IsolationClasses = append(planNode.IsolationClasses, domain.IsolationClass(isolation))
		}
		planNode.MemoryProviders = append(planNode.MemoryProviders, node.Capabilities.MemoryProviders...)
		planNode.NetworkProviders = append(planNode.NetworkProviders, node.Capabilities.NetworkProviders...)
		planNode.StorageProviders = append(planNode.StorageProviders, node.Capabilities.StorageProviders...)
		planNode.Capabilities = map[string]bool{
			"secret_references":               node.Capabilities.SecretReferences,
			"artifact.signature_verification": node.Capabilities.ArtifactSignatureVerification,
			"network.bonds":                   node.Capabilities.BondEnforcement,
		}
		planNode.BondProtocols = append(planNode.BondProtocols, node.Capabilities.BondProtocols...)
		planNodes = append(planNodes, planNode)
		for offset := 0; ; offset += MaxPageSize {
			items, listErr := s.store.ListAssignmentsForNode(r.Context(), node.ID, MaxPageSize, offset)
			if listErr != nil {
				writeStoreError(w, listErr)
				return
			}
			for _, item := range items {
				reservations = append(reservations, scheduler.Reservation{NodeID: item.NodeID, AtomID: item.AtomID, Generation: item.Generation, Replica: item.Replica, Resources: item.Reserved})
			}
			if len(items) < MaxPageSize {
				break
			}
		}
	}
	plan, err := scheduler.BuildPlan(atom.Spec, planNodes, reservations)
	if err != nil {
		if !s.recordPolicyDecision(w, r, identity, state.PolicyRejected, "scheduler_invalid_spec", atom.Metadata.ID) {
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_spec", "workload cannot be scheduled with its current specification")
		return
	}
	if len(plan.Pending) > 0 || len(plan.Placements) != atom.Spec.Replicas {
		code := "scheduler_no_placement"
		message := "scheduler could not place every replica"
		if len(plan.Pending) > 0 && plan.Pending[0].Reason.Code != "" {
			code = "scheduler_" + plan.Pending[0].Reason.Code
			message = plan.Pending[0].Reason.Message
		}
		if !s.recordPolicyDecision(w, r, identity, state.PolicyRejected, code, atom.Metadata.ID) {
			return
		}
		writeJSON(w, http.StatusConflict, map[string]any{"error": apiError{Code: "placement_pending", Message: message}, "plan": plan})
		return
	}
	placements := make([]state.AssignmentPlacement, 0, len(plan.Placements))
	for _, placement := range plan.Placements {
		snapshot := nodeSnapshots[placement.NodeID]
		placements = append(placements, state.AssignmentPlacement{
			Replica: placement.Replica, NodeID: placement.NodeID,
			ExpectedHeartbeat: snapshot.Heartbeat, ExpectedHeartbeatAt: snapshot.LastHeartbeat,
		})
	}
	assignments, err := s.store.CreateAssignmentSet(r.Context(), identity.ID, atom.Metadata.ID, body.ExpectedGeneration, placements, assignmentHeartbeatMaxAge, assignmentLeaseDuration)
	if err != nil {
		if errors.Is(err, state.ErrBondDestinationNotReady) {
			if !s.recordPolicyDecision(w, r, identity, state.PolicyRejected, "bond_destination_not_ready", atom.Metadata.ID) {
				return
			}
			writeJSON(w, http.StatusConflict, map[string]any{"error": apiError{Code: "placement_pending", Message: "a required Bond destination has no live provider-evidenced endpoint"}, "reason": "bond_destination_not_ready"})
			return
		}
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"plan": plan, "assignments": assignments})
}

type assignmentTransitionRequest struct {
	FencingEpoch int64 `json:"fencing_epoch"`
}

func (s *Server) assignmentRoute(w http.ResponseWriter, r *http.Request, suffix string) {
	parts := strings.Split(suffix, "/")
	if len(parts) != 2 || parts[0] == "" || len(parts[0]) > 128 || strings.Contains(parts[0], "%") || (parts[1] != "cancel" && parts[1] != "unknown" && parts[1] != "stop") {
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
		return
	}
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "state store is unavailable")
		return
	}
	item, err := s.store.GetAssignment(r.Context(), parts[0])
	if err != nil {
		writeStoreError(w, err)
		return
	}
	atom, err := s.store.GetAtom(r.Context(), item.AtomID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	identity := identityFrom(r)
	if parts[1] == "unknown" {
		if identity.Role != auth.RoleAdmin {
			writeError(w, http.StatusForbidden, "forbidden", "administrator access is required")
			return
		}
	} else if !identity.Allows("write", atom.Metadata.Namespace) {
		writeError(w, http.StatusForbidden, "forbidden", "write access is not allowed in this namespace")
		return
	}
	if !isJSON(r) {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "content type must be application/json")
		return
	}
	if r.ContentLength > MaxRequestBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds the 1 MiB limit")
		return
	}
	r.Body = boundedRequestBody(w, r)
	defer r.Body.Close()
	var body assignmentTransitionRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil || body.FencingEpoch <= 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "request must contain one object with a positive fencing_epoch")
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_json", "request must contain one JSON object")
		return
	}
	if body.FencingEpoch != item.FencingEpoch {
		writeError(w, http.StatusConflict, "conflict", "assignment fencing epoch changed")
		return
	}
	var updated state.AssignmentRecord
	if parts[1] == "cancel" {
		updated, err = s.store.CancelProposedAssignment(r.Context(), identity.ID, item.ID, body.FencingEpoch)
	} else if parts[1] == "unknown" {
		updated, err = s.store.MarkAssignmentUnknown(r.Context(), identity.ID, item.ID, body.FencingEpoch)
	} else {
		updated, err = s.store.RequestAssignmentStop(r.Context(), identity.ID, item.ID, body.FencingEpoch)
	}
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) listAssignments(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "state store is unavailable")
		return
	}
	values, exists := r.URL.Query()["atom_id"]
	if !exists || len(values) != 1 || values[0] == "" {
		writeError(w, http.StatusBadRequest, "invalid_query", "atom_id must appear once")
		return
	}
	atom, err := s.store.GetAtom(r.Context(), values[0])
	if err != nil {
		writeStoreError(w, err)
		return
	}
	identity := identityFrom(r)
	if !identity.Allows("read", atom.Metadata.Namespace) {
		writeError(w, http.StatusForbidden, "forbidden", "read access is not allowed in this namespace")
		return
	}
	page, err := parsePagination(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_pagination", err.Error())
		return
	}
	items, err := s.store.ListAssignments(r.Context(), atom.Metadata.ID, page.limit, page.offset)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "count": len(items), "limit": page.limit, "offset": page.offset})
}

func (s *Server) listAssignmentEvents(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	if identityFrom(r).Role != auth.RoleAdmin {
		writeError(w, http.StatusForbidden, "forbidden", "administrator access is required")
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "state store is unavailable")
		return
	}
	values, exists := r.URL.Query()["assignment_id"]
	if !exists || len(values) != 1 || values[0] == "" {
		writeError(w, http.StatusBadRequest, "invalid_query", "assignment_id must appear once")
		return
	}
	page, err := parsePagination(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_pagination", err.Error())
		return
	}
	if _, err := s.store.GetAssignment(r.Context(), values[0]); err != nil {
		writeStoreError(w, err)
		return
	}
	items, err := s.store.ListAssignmentEvents(r.Context(), values[0], page.limit, page.offset)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "count": len(items), "limit": page.limit, "offset": page.offset})
}

func (s *Server) listAtoms(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	identity := identityFrom(r)
	namespace := r.URL.Query().Get("namespace")
	if identity.Role != auth.RoleAdmin {
		if namespace != "" && namespace != identity.Namespace {
			writeError(w, http.StatusForbidden, "forbidden", "namespace access is not allowed")
			return
		}
		namespace = identity.Namespace
	}
	if namespace != "" && !identity.Allows("read", namespace) {
		writeError(w, http.StatusForbidden, "forbidden", "namespace access is not allowed")
		return
	}
	page, err := parsePagination(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_pagination", err.Error())
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "state store is unavailable")
		return
	}
	items, total, err := s.store.ListAtomsPage(r.Context(), namespace, page.limit, page.offset)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "could not list workloads")
		return
	}
	for i := range items {
		items[i] = redactAtom(items[i])
	}
	writeJSON(w, http.StatusOK, newPageResponse(page, items, total))
}

func (s *Server) listAuditEvents(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	identity := identityFrom(r)
	if identity.Role != auth.RoleAdmin {
		writeError(w, http.StatusForbidden, "forbidden", "administrator access is required for audit events")
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "state store is unavailable")
		return
	}
	page, err := parsePagination(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_pagination", err.Error())
		return
	}
	atomIDs, exists := r.URL.Query()["atom_id"]
	if exists && len(atomIDs) != 1 {
		writeError(w, http.StatusBadRequest, "invalid_query", "atom_id must appear once")
		return
	}
	atomID := ""
	if len(atomIDs) == 1 {
		atomID = atomIDs[0]
	}
	items, err := s.store.ListAuditEvents(r.Context(), atomID, page.limit, page.offset)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "count": len(items), "limit": page.limit, "offset": page.offset})
}

func (s *Server) listPolicyDecisions(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	identity := identityFrom(r)
	if identity.Role != auth.RoleAdmin {
		writeError(w, http.StatusForbidden, "forbidden", "administrator access is required")
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "state store is unavailable")
		return
	}
	page, err := parsePagination(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_pagination", err.Error())
		return
	}
	items, err := s.store.ListPolicyDecisions(r.Context(), page.limit, page.offset)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "count": len(items), "limit": page.limit, "offset": page.offset})
}

func (s *Server) listNodeAdminEvents(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	if identityFrom(r).Role != auth.RoleAdmin {
		writeError(w, http.StatusForbidden, "forbidden", "administrator access is required")
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "state store is unavailable")
		return
	}
	page, err := parsePagination(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_pagination", err.Error())
		return
	}
	items, err := s.store.ListNodeAdminEvents(r.Context(), page.limit, page.offset)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "count": len(items), "limit": page.limit, "offset": page.offset})
}

func (s *Server) listAgentRecoveryDecisions(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	if identityFrom(r).Role != auth.RoleAdmin {
		writeError(w, http.StatusForbidden, "forbidden", "administrator access is required")
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "state store is unavailable")
		return
	}
	page, err := parsePagination(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_pagination", err.Error())
		return
	}
	items, err := s.store.ListAgentRecoveryDecisions(r.Context(), page.limit, page.offset)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "count": len(items), "limit": page.limit, "offset": page.offset})
}

func (s *Server) recordPolicyDecision(w http.ResponseWriter, r *http.Request, identity auth.Identity, outcome, code, subjectID string) bool {
	if _, err := s.store.AppendPolicyDecision(r.Context(), identity.ID, outcome, code, subjectID); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "policy decision could not be recorded")
		return false
	}
	return true
}

func admissionPolicyCode(err error) string {
	var admissionErr *admission.Error
	if errors.As(err, &admissionErr) {
		if code := string(admissionErr.Code); code != "" {
			return code
		}
	}
	return "policy_violation"
}

type nodeView struct {
	ID            string                 `json:"id"`
	Status        string                 `json:"status,omitempty"`
	RegisteredAt  time.Time              `json:"registered_at,omitempty"`
	RevokedAt     time.Time              `json:"revoked_at,omitempty"`
	OS            string                 `json:"os,omitempty"`
	Architecture  string                 `json:"architecture,omitempty"`
	Capacity      state.NodeCapacity     `json:"capacity,omitempty"`
	Runtimes      []string               `json:"runtimes,omitempty"`
	Labels        map[string]string      `json:"labels,omitempty"`
	FailureDomain string                 `json:"failure_domain,omitempty"`
	Capabilities  state.NodeCapabilities `json:"capabilities,omitempty"`
	LastHeartbeat time.Time              `json:"last_heartbeat,omitempty"`
}

func nodeViewOf(node state.NodeRecord) nodeView {
	return nodeView{ID: node.ID, Status: node.Status, RegisteredAt: node.RegisteredAt, RevokedAt: node.RevokedAt,
		OS: node.OS, Architecture: node.Architecture, Capacity: node.Capacity, Runtimes: node.Runtimes,
		Labels: node.Labels, FailureDomain: node.FailureDomain, Capabilities: node.Capabilities, LastHeartbeat: node.LastHeartbeat}
}

func (s *Server) listNodes(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	identity := identityFrom(r)
	if !identity.Allows("read", identity.Namespace) {
		writeError(w, http.StatusForbidden, "forbidden", "read access is not allowed")
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "state store is unavailable")
		return
	}
	nodes, err := s.store.ListNodes(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	items := make([]nodeView, 0, len(nodes)+1)
	if s.localNode != nil {
		local := nodeView{}
		if value, ok := s.localNode["id"].(string); ok {
			local.ID = value
		}
		if value, ok := s.localNode["os"].(string); ok {
			local.OS = value
		}
		if value, ok := s.localNode["architecture"].(string); ok {
			local.Architecture = value
		}
		items = append(items, local)
	}
	for _, node := range nodes {
		items = append(items, nodeViewOf(node))
	}
	writeJSON(w, http.StatusOK, collection[nodeView]{Items: items, Count: len(items)})
}

func (s *Server) enrollNode(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	identity := identityFrom(r)
	if identity.Role != auth.RoleAdmin {
		writeError(w, http.StatusForbidden, "forbidden", "administrator access is required to enroll nodes")
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "state store is unavailable")
		return
	}
	if !isJSON(r) {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "content type must be application/json")
		return
	}
	if r.ContentLength > MaxRequestBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds the 1 MiB limit")
		return
	}
	r.Body = boundedRequestBody(w, r)
	defer r.Body.Close()
	var registration state.NodeRegistration
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&registration); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds the 1 MiB limit")
		} else {
			writeError(w, http.StatusBadRequest, "invalid_json", "request must contain a node ID and certificate fingerprint")
		}
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_json", "request must contain one JSON object")
		return
	}
	node, err := s.store.RegisterNodeAudited(r.Context(), identity.ID, registration)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, nodeViewOf(node))
}

func (s *Server) nodeRoute(w http.ResponseWriter, r *http.Request, suffix string) {
	parts := strings.Split(suffix, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] != "revoke" || strings.Contains(parts[0], "%") || len(parts[0]) > 128 {
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
		return
	}
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	identity := identityFrom(r)
	if identity.Role != auth.RoleAdmin {
		writeError(w, http.StatusForbidden, "forbidden", "administrator access is required to revoke nodes")
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "state store is unavailable")
		return
	}
	if _, err := s.store.GetNode(r.Context(), parts[0]); err != nil {
		writeStoreError(w, err)
		return
	}
	if err := s.store.RevokeNodeAudited(r.Context(), identity.ID, parts[0]); err != nil {
		writeStoreError(w, err)
		return
	}
	node, err := s.store.GetNode(r.Context(), parts[0])
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, nodeViewOf(node))
}

func (s *Server) createDeployment(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	identity := identityFrom(r)
	if !identity.Allows("write", identity.Namespace) {
		writeError(w, http.StatusForbidden, "forbidden", "write access is not allowed")
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "state store is unavailable")
		return
	}
	if !isJSON(r) {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "content type must be application/json")
		return
	}
	if r.ContentLength > MaxRequestBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds the 1 MiB limit")
		return
	}
	r.Body = boundedRequestBody(w, r)
	defer r.Body.Close()
	var body createDeploymentRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds the 1 MiB limit")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_json", "request body must contain a valid deployment spec")
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_json", "request body must contain one JSON object")
		return
	}
	spec := body.Spec
	if spec.Namespace == "" && identity.Role != auth.RoleAdmin && identity.Namespace != "" {
		spec.Namespace = identity.Namespace
	}
	admitted, err := admission.Validate(spec, s.capabilities)
	if err != nil {
		if !s.recordPolicyDecision(w, r, identity, state.PolicyRejected, admissionPolicyCode(err), "") {
			return
		}
		writeAdmissionError(w, err)
		return
	}
	spec = admitted.Spec
	if !identity.Allows("write", spec.Namespace) {
		writeError(w, http.StatusForbidden, "forbidden", "write access is not allowed in this namespace")
		return
	}
	if !s.recordPolicyDecision(w, r, identity, state.PolicyAccepted, "admission_accepted", "") {
		return
	}
	now := time.Now().UTC()
	status := domain.AtomStatus{Phase: domain.PhasePending, DesiredReplicas: spec.Replicas, LastTransitionTime: now, Conditions: admitted.Conditions}
	if admitted.ReadinessBlocked {
		status.Reason = "NetworkPolicyEnforcementPending"
	}
	atom := domain.Atom{Metadata: domain.ObjectMeta{Namespace: spec.Namespace, Name: spec.Name}, Spec: spec, Status: status}
	created, err := s.store.CreateAtomAudited(r.Context(), identity.ID, atom)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	w.Header().Set("Location", "/v1/deployments/"+created.Metadata.ID)
	writeJSON(w, http.StatusCreated, redactAtom(created))
}

func (s *Server) deploymentRoute(w http.ResponseWriter, r *http.Request, suffix string) {
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "state store is unavailable")
		return
	}
	parts := strings.Split(suffix, "/")
	if len(parts) == 0 || parts[0] == "" {
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
		return
	}
	id := parts[0]
	if strings.Contains(id, "%") || len(id) > 128 {
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
		return
	}
	if len(parts) == 2 && parts[1] == "logs" {
		s.deploymentLogs(w, r, id)
		return
	}
	if len(parts) == 2 && parts[1] == "stop" {
		s.stopDeployment(w, r, id)
		return
	}
	if len(parts) == 2 && parts[1] == "scale" {
		s.scaleDeployment(w, r, id)
		return
	}
	if len(parts) == 2 && parts[1] == "rollback" {
		s.rollbackDeployment(w, r, id)
		return
	}
	if len(parts) == 2 && parts[1] == "revisions" {
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		atom, err := s.store.GetAtom(r.Context(), id)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		if !identityFrom(r).Allows("read", atom.Metadata.Namespace) {
			writeError(w, http.StatusForbidden, "forbidden", "namespace access is not allowed")
			return
		}
		page, err := parsePagination(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_pagination", err.Error())
			return
		}
		revisions, total, err := s.store.ListRevisionsPage(r.Context(), id, page.limit, page.offset)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		for i := range revisions {
			redacted, err := redactRevision(revisions[i])
			if err != nil {
				writeError(w, http.StatusInternalServerError, "internal", "could not encode revision")
				return
			}
			revisions[i] = redacted
		}
		writeJSON(w, http.StatusOK, newPageResponse(page, revisions, total))
		return
	}
	if len(parts) != 1 {
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
		return
	}
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	atom, err := s.store.GetAtom(r.Context(), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if !identityFrom(r).Allows("read", atom.Metadata.Namespace) {
		writeError(w, http.StatusForbidden, "forbidden", "namespace access is not allowed")
		return
	}
	writeJSON(w, http.StatusOK, redactAtom(atom))
}

func (s *Server) stopDeployment(w http.ResponseWriter, r *http.Request, id string) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	atom, err := s.store.GetAtom(r.Context(), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	identity := identityFrom(r)
	if !identity.Allows("write", atom.Metadata.Namespace) {
		writeError(w, http.StatusForbidden, "forbidden", "write access is not allowed in this namespace")
		return
	}
	if !isJSON(r) {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "content type must be application/json")
		return
	}
	if r.ContentLength > MaxRequestBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds the 1 MiB limit")
		return
	}
	r.Body = boundedRequestBody(w, r)
	defer r.Body.Close()
	var body stopDeploymentRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "request must include expected_generation and expected_resource_version")
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) || body.ExpectedGeneration < 1 || body.ExpectedResourceVersion < 1 {
		writeError(w, http.StatusBadRequest, "invalid_request", "request must contain one object with positive generation and resource version")
		return
	}
	if body.ExpectedGeneration != atom.Metadata.Generation || body.ExpectedResourceVersion != atom.Metadata.ResourceVersion {
		writeError(w, http.StatusConflict, "conflict", "deployment changed; inspect it again before stopping")
		return
	}
	if atom.Spec.Suspended {
		w.Header().Set("Location", "/v1/deployments/"+id)
		writeJSON(w, http.StatusAccepted, redactAtom(atom))
		return
	}
	atom.Spec.Suspended = true
	updated, err := s.store.UpdateSpecAudited(r.Context(), identity.ID, state.AuditActionStop, id, body.ExpectedGeneration, body.ExpectedResourceVersion, atom.Spec)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	w.Header().Set("Location", "/v1/deployments/"+id)
	writeJSON(w, http.StatusAccepted, redactAtom(updated))
}

func (s *Server) scaleDeployment(w http.ResponseWriter, r *http.Request, id string) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	atom, err := s.store.GetAtom(r.Context(), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	identity := identityFrom(r)
	if !identity.Allows("write", atom.Metadata.Namespace) {
		writeError(w, http.StatusForbidden, "forbidden", "write access is not allowed in this namespace")
		return
	}
	if !isJSON(r) {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "content type must be application/json")
		return
	}
	if r.ContentLength > MaxRequestBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds the 1 MiB limit")
		return
	}
	r.Body = boundedRequestBody(w, r)
	defer r.Body.Close()
	var body scaleDeploymentRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds the 1 MiB limit")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_json", "request must include replicas, expected_generation, and expected_resource_version")
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) || body.ExpectedGeneration < 1 || body.ExpectedResourceVersion < 1 {
		writeError(w, http.StatusBadRequest, "invalid_request", "request must contain one object with positive versions")
		return
	}
	if body.ExpectedGeneration != atom.Metadata.Generation || body.ExpectedResourceVersion != atom.Metadata.ResourceVersion {
		writeError(w, http.StatusConflict, "conflict", "deployment changed; inspect it again before scaling")
		return
	}
	if atom.Spec.Deployment.Strategy == "rolling" && atom.Status.Rollout != nil && atom.Status.Rollout.Phase != "Complete" {
		writeError(w, http.StatusConflict, "rollout_in_progress", "scaling is unavailable until the rolling deployment completes or is stopped")
		return
	}
	if body.Replicas < 1 || body.Replicas > controller.DefaultMaxReplicas {
		writeError(w, http.StatusUnprocessableEntity, "invalid_replicas", fmt.Sprintf("replicas must be between 1 and %d", controller.DefaultMaxReplicas))
		return
	}
	if atom.Spec.Replicas == body.Replicas {
		w.Header().Set("Location", "/v1/deployments/"+id)
		writeJSON(w, http.StatusOK, redactAtom(atom))
		return
	}
	updatedSpec := atom.Spec
	updatedSpec.Replicas = body.Replicas
	admitted, err := admission.Validate(updatedSpec, s.capabilities)
	if err != nil {
		if !s.recordPolicyDecision(w, r, identity, state.PolicyRejected, admissionPolicyCode(err), id) {
			return
		}
		writeAdmissionError(w, err)
		return
	}
	if !s.recordPolicyDecision(w, r, identity, state.PolicyAccepted, "admission_accepted", id) {
		return
	}
	updated, err := s.store.UpdateSpecAudited(r.Context(), identity.ID, state.AuditActionScale, id, body.ExpectedGeneration, body.ExpectedResourceVersion, admitted.Spec)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	w.Header().Set("Location", "/v1/deployments/"+id)
	writeJSON(w, http.StatusAccepted, redactAtom(updated))
}

func (s *Server) rollbackDeployment(w http.ResponseWriter, r *http.Request, id string) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	atom, err := s.store.GetAtom(r.Context(), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	identity := identityFrom(r)
	if !identity.Allows("write", atom.Metadata.Namespace) {
		writeError(w, http.StatusForbidden, "forbidden", "write access is not allowed in this namespace")
		return
	}
	if !isJSON(r) {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "content type must be application/json")
		return
	}
	if r.ContentLength > MaxRequestBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds the 1 MiB limit")
		return
	}
	r.Body = boundedRequestBody(w, r)
	defer r.Body.Close()
	var body rollbackDeploymentRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds the 1 MiB limit")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_json", "request must include expected_generation and expected_resource_version")
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) || body.ExpectedGeneration < 1 || body.ExpectedResourceVersion < 1 || body.Revision < 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "request must contain one object with positive versions and a nonnegative revision")
		return
	}
	if body.ExpectedGeneration != atom.Metadata.Generation || body.ExpectedResourceVersion != atom.Metadata.ResourceVersion {
		writeError(w, http.StatusConflict, "conflict", "deployment changed; inspect it again before rolling back")
		return
	}
	if body.Revision == 0 {
		_, total, err := s.store.ListRevisionsPage(r.Context(), id, 1, 0)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		if total < 2 || total > int64(^uint(0)>>1) {
			writeError(w, http.StatusConflict, "no_previous_revision", "deployment has no previous revision to restore")
			return
		}
		latest, _, err := s.store.ListRevisionsPage(r.Context(), id, 1, int(total-1))
		if err != nil {
			writeStoreError(w, err)
			return
		}
		if len(latest) != 1 || latest[0].Number < 2 {
			writeError(w, http.StatusConflict, "no_previous_revision", "deployment has no previous revision to restore")
			return
		}
		body.Revision = latest[0].RollbackTarget
		if body.Revision == 0 {
			body.Revision = latest[0].Number - 1
		}
	}
	revision, err := s.store.GetRevision(r.Context(), id, body.Revision)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	var restored domain.AtomSpec
	if err := json.Unmarshal(revision.Spec, &restored); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "stored revision is invalid")
		return
	}
	if restored.Name != atom.Metadata.Name || (restored.Namespace != "" && restored.Namespace != atom.Metadata.Namespace) {
		writeError(w, http.StatusUnprocessableEntity, "rollback_identity_change", "rollback cannot change the deployment name or namespace")
		return
	}
	// Older manifests may omit namespace. Keep rollback scoped to the current
	// object rather than allowing admission defaults to move it elsewhere.
	restored.Namespace = atom.Metadata.Namespace
	admitted, err := admission.Validate(restored, s.capabilities)
	if err != nil {
		if !s.recordPolicyDecision(w, r, identity, state.PolicyRejected, admissionPolicyCode(err), id) {
			return
		}
		writeAdmissionError(w, err)
		return
	}
	if !s.recordPolicyDecision(w, r, identity, state.PolicyAccepted, "admission_accepted", id) {
		return
	}
	if admitted.Spec.Replicas > controller.DefaultMaxReplicas {
		writeError(w, http.StatusUnprocessableEntity, "invalid_replicas", fmt.Sprintf("restored revision exceeds the controller limit of %d replicas", controller.DefaultMaxReplicas))
		return
	}
	currentSpec, err := json.Marshal(atom.Spec)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "could not compare deployment specs")
		return
	}
	rollbackSpec, err := json.Marshal(admitted.Spec)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "could not encode rollback spec")
		return
	}
	if string(currentSpec) == string(rollbackSpec) {
		w.Header().Set("Location", "/v1/deployments/"+id)
		w.Header().Set("Warning", `299 atomik "rollback restores desired state; it cannot undo external side effects and may resume workloads"`)
		writeJSON(w, http.StatusOK, redactAtom(atom))
		return
	}
	updated, err := s.store.UpdateSpecRollbackAudited(r.Context(), identity.ID, id, body.ExpectedGeneration, body.ExpectedResourceVersion, admitted.Spec, body.Revision)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	w.Header().Set("Location", "/v1/deployments/"+id)
	w.Header().Set("Warning", `299 atomik "rollback restores desired state; it cannot undo external side effects and may resume workloads"`)
	writeJSON(w, http.StatusAccepted, redactAtom(updated))
}

const defaultLogTailBytes = 16 << 10
const maxLogTailBytes = 64 << 10

func (s *Server) deploymentLogs(w http.ResponseWriter, r *http.Request, id string) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	atom, err := s.store.GetAtom(r.Context(), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if !identityFrom(r).Allows("read", atom.Metadata.Namespace) {
		writeError(w, http.StatusForbidden, "forbidden", "namespace access is not allowed")
		return
	}
	if s.processes == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "process log provider is unavailable")
		return
	}
	query := r.URL.Query()
	if len(query["replica"]) > 1 || len(query["tail"]) > 1 {
		writeError(w, http.StatusBadRequest, "invalid_query", "replica and tail may appear once")
		return
	}
	replica, tailBytes := 0, defaultLogTailBytes
	if values, ok := query["replica"]; ok {
		n, parseErr := strconv.Atoi(values[0])
		if parseErr != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "invalid_query", "replica must be a nonnegative integer")
			return
		}
		replica = n
	}
	if values, ok := query["tail"]; ok {
		n, parseErr := strconv.Atoi(values[0])
		if parseErr != nil || n < 1 || n > maxLogTailBytes {
			writeError(w, http.StatusBadRequest, "invalid_query", "tail must be between 1 and 65536 bytes")
			return
		}
		tailBytes = n
	}
	snapshot, err := s.processes.SnapshotReplica(r.Context(), id, replica, tailBytes)
	if errors.Is(err, controller.ErrReplicaNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "replica process not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "could not read replica logs")
		return
	}
	writeJSON(w, http.StatusOK, snapshot)
}

func isJSON(r *http.Request) bool {
	mediaType := strings.ToLower(strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0]))
	return mediaType == "application/json"
}
func identityFrom(r *http.Request) auth.Identity {
	identity, _ := r.Context().Value(identityKey{}).(auth.Identity)
	return identity
}
func redactAtom(atom domain.Atom) domain.Atom {
	if atom.Spec.Environment != nil {
		redacted := make(map[string]string, len(atom.Spec.Environment))
		for key := range atom.Spec.Environment {
			redacted[key] = "[REDACTED]"
		}
		atom.Spec.Environment = redacted
	}
	return atom
}

func bounded(value string, limit int) string {
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit])
}

func writeAdmissionError(w http.ResponseWriter, err error) {
	var admissionErr *admission.Error
	if !errors.As(err, &admissionErr) {
		writeError(w, http.StatusUnprocessableEntity, "invalid_spec", "workload spec did not pass admission checks")
		return
	}
	code := string(admissionErr.Code)
	switch admissionErr.Code {
	case admission.CodeInvalidSpec, admission.CodeUnsupportedRuntime, admission.CodeUnsupportedCapability, admission.CodePolicyViolation:
	default:
		code = "invalid_spec"
	}
	writeError(w, http.StatusUnprocessableEntity, code, bounded(admissionErr.Error(), 256))
}

func redactRevision(revision domain.Revision) (domain.Revision, error) {
	var spec domain.AtomSpec
	if err := json.Unmarshal(revision.Spec, &spec); err != nil {
		return domain.Revision{}, err
	}
	if spec.Environment != nil {
		for key := range spec.Environment {
			spec.Environment[key] = "[REDACTED]"
		}
		encoded, err := json.Marshal(spec)
		if err != nil {
			return domain.Revision{}, err
		}
		revision.Spec = encoded
	}
	return revision, nil
}

func requireMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method {
		return true
	}
	methodNotAllowed(w, method)
	return false
}
func methodNotAllowed(w http.ResponseWriter, method string) {
	w.Header().Set("Allow", method)
	writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
}

func writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, state.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
	case errors.Is(err, state.ErrAlreadyExists):
		writeError(w, http.StatusConflict, "already_exists", "workload already exists")
	case errors.Is(err, state.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", "resource version conflict")
	case errors.Is(err, state.ErrInvalid):
		writeError(w, http.StatusUnprocessableEntity, "invalid_request", "state operation is invalid")
	default:
		writeError(w, http.StatusInternalServerError, "internal", "state operation failed")
	}
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, errorEnvelope{Error: apiError{Code: code, Message: message}})
}
func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
