// Package api implements Atomik's authenticated, versioned management API.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/k18labs/atomik/internal/auth"
	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/state"
)

const MaxRequestBytes = 1 << 20
const DefaultPageSize = 100
const MaxPageSize = state.MaxPageLimit

type Store interface {
	CreateAtom(context.Context, domain.Atom) (domain.Atom, error)
	GetAtom(context.Context, string) (domain.Atom, error)
	GetAtomByName(context.Context, string, string) (domain.Atom, error)
	ListAtomsPage(context.Context, string, int, int) ([]domain.Atom, int64, error)
	ListRevisionsPage(context.Context, string, int, int) ([]domain.Revision, int64, error)
}

type Server struct {
	store       Store
	credentials *auth.Manager
	localNode   map[string]any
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
		value, err := strconv.ParseUint(values[0], 10, 64)
		if err != nil || value > uint64(^uint(0)>>1) {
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

var namePattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func New(store Store, credentials *auth.Manager) *Server {
	return &Server{store: store, credentials: credentials}
}

func (s *Server) Handler() http.Handler { return http.HandlerFunc(s.serveHTTP) }

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/livez" {
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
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
		writeJSON(w, http.StatusOK, map[string]any{
			"api_version": "v1",
			"state":       "sqlite",
			"runtimes": map[string]any{
				"native":  map[string]any{"available": true, "isolation": "trusted-host-process", "sandbox": false},
				"oci":     map[string]any{"available": false},
				"wasm":    map[string]any{"available": false},
				"microvm": map[string]any{"available": false},
			},
			"features": map[string]bool{"standalone": true, "distributed_agents": false, "network_policy": false, "signature_verification": false},
		})
	case path == "/v1/nodes":
		id := identityFrom(r)
		if !id.Allows("read", id.Namespace) {
			writeError(w, http.StatusForbidden, "forbidden", "read access is not allowed")
			return
		}
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		items := []map[string]any{}
		if s.localNode != nil {
			items = append(items, s.localNode)
		}
		writeJSON(w, http.StatusOK, collection[map[string]any]{Items: items, Count: len(items)})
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
	r.Body = http.MaxBytesReader(w, r.Body, MaxRequestBytes)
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
	degraded, err := validateSpec(&spec)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "invalid_spec", bounded(err.Error(), 256))
		return
	}
	if !identity.Allows("write", spec.Namespace) {
		writeError(w, http.StatusForbidden, "forbidden", "write access is not allowed in this namespace")
		return
	}
	now := time.Now().UTC()
	status := domain.AtomStatus{Phase: domain.PhasePending, DesiredReplicas: spec.Replicas, LastTransitionTime: now}
	for _, message := range degraded {
		status.Conditions = append(status.Conditions, domain.Condition{Type: "Degraded", Status: "True", Reason: "OptionalProviderUnavailable", Message: message, LastTransitionTime: now})
	}
	atom := domain.Atom{Metadata: domain.ObjectMeta{Namespace: spec.Namespace, Name: spec.Name}, Spec: spec, Status: status}
	created, err := s.store.CreateAtom(r.Context(), atom)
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

func validateSpec(spec *domain.AtomSpec) ([]string, error) {
	if spec.SchemaVersion != domain.CurrentSchemaVersion {
		return nil, fmt.Errorf("schema_version must be %d", domain.CurrentSchemaVersion)
	}
	if !namePattern.MatchString(spec.Name) {
		return nil, errors.New("spec.name must be a valid lowercase DNS-style name")
	}
	if spec.Namespace == "" {
		spec.Namespace = "default"
	}
	if !namePattern.MatchString(spec.Namespace) {
		return nil, errors.New("spec.namespace must be a valid lowercase DNS-style name")
	}
	if spec.Runtime != domain.RuntimeNative {
		return nil, fmt.Errorf("runtime %q is unavailable; supported runtime: native", spec.Runtime)
	}
	if strings.TrimSpace(spec.Artifact) == "" || strings.ContainsRune(spec.Artifact, '\x00') {
		return nil, errors.New("spec.artifact must be a non-empty executable path")
	}
	if spec.Replicas < 1 || spec.Replicas > 10000 {
		return nil, errors.New("spec.replicas must be between 1 and 10000")
	}
	if spec.Resources.CPUMilli <= 0 || spec.Resources.MemoryBytes <= 0 {
		return nil, errors.New("positive CPU and memory requests are required")
	}
	if spec.Resources.PIDs < 0 {
		return nil, errors.New("resources.pids cannot be negative")
	}
	if spec.Security.Isolation != domain.IsolationTrusted {
		return nil, errors.New("native workloads require security.isolation=trusted; native process supervision is not a sandbox")
	}
	if spec.Security.VerifySignature {
		return nil, errors.New("signature verification is required but no verifier is available")
	}
	if spec.Security.Privileged {
		return nil, errors.New("privileged workloads are unsupported")
	}
	if spec.Security.MemoryRequired {
		return nil, fmt.Errorf("required memory provider %q is unavailable", spec.Security.MemoryProvider)
	}
	if spec.Security.NetworkRequired || spec.Network.Required {
		return nil, fmt.Errorf("required network provider %q is unavailable", firstNonEmpty(spec.Security.NetworkProvider, spec.Network.Provider))
	}
	if spec.Network.Public {
		return nil, errors.New("public network exposure is unsupported without an exposure controller")
	}
	if strings.ContainsRune(spec.WorkingDir, '\x00') {
		return nil, errors.New("working_dir contains a NUL byte")
	}
	for key, value := range spec.Environment {
		if !validEnvName(key) || strings.ContainsRune(value, '\x00') {
			return nil, fmt.Errorf("invalid environment entry %q", key)
		}
	}
	for _, arg := range spec.Args {
		if strings.ContainsRune(arg, '\x00') {
			return nil, errors.New("args contain a NUL byte")
		}
	}
	if spec.Health.Kind != "" {
		if spec.Health.Kind != "process" && spec.Health.Kind != "http" && spec.Health.Kind != "exec" {
			return nil, errors.New("health.kind must be process, http, or exec")
		}
		if spec.Health.Interval <= 0 || spec.Health.Timeout <= 0 || spec.Health.Timeout > spec.Health.Interval {
			return nil, errors.New("health timeout and interval are invalid")
		}
		if (spec.Health.Kind == "http" || spec.Health.Kind == "exec") && strings.TrimSpace(spec.Health.Target) == "" {
			return nil, errors.New("health.target is required for HTTP and exec checks")
		}
	}
	if spec.Restart.Mode != "" && spec.Restart.Mode != "never" && spec.Restart.Mode != "on-failure" && spec.Restart.Mode != "always" {
		return nil, errors.New("restart.mode must be never, on-failure, or always")
	}
	if spec.Restart.MaxRetries < 0 || spec.Restart.MaxRetries > 100 || spec.Restart.BackoffMillis < 0 || spec.Restart.BackoffMillis > 86_400_000 {
		return nil, errors.New("restart retry or backoff limits are invalid")
	}
	if spec.Deployment.Strategy != "" && spec.Deployment.Strategy != "rolling" && spec.Deployment.Strategy != "recreate" {
		return nil, errors.New("deployment.strategy must be rolling or recreate")
	}
	if spec.Deployment.MaxUnavailable < 0 || spec.Deployment.MaxUnavailable > spec.Replicas {
		return nil, errors.New("deployment.max_unavailable is outside replica range")
	}
	var degraded []string
	if spec.Security.MemoryProvider != "" {
		degraded = append(degraded, fmt.Sprintf("optional memory provider %q is not installed; memory hardening is not enforced", spec.Security.MemoryProvider))
	}
	if provider := firstNonEmpty(spec.Security.NetworkProvider, spec.Network.Provider); provider != "" {
		degraded = append(degraded, fmt.Sprintf("optional network provider %q is not installed; network policy is not enforced", provider))
	}
	if len(spec.Network.Bonds) > 0 {
		degraded = append(degraded, "Bonds are recorded as intent only; no network policy backend enforces them")
	}
	return degraded, nil
}

func validEnvName(s string) bool {
	if s == "" {
		return false
	}
	for i, c := range s {
		if !(c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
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
