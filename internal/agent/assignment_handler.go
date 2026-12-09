package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/state"
)

const assignmentLeaseRenewal = 30 * time.Second

const (
	assignmentFeedPageSize = 64
	maxAssignmentPageBytes = 4 << 20
)

type AssignmentStore = state.AgentAssignmentBackend

// AssignmentEnvelope binds the current immutable desired spec to an assignment
// only while the workload generation still matches the reserved generation.
type AssignmentEnvelope struct {
	Assignment             state.AssignmentRecord `json:"assignment"`
	SpecCurrent            bool                   `json:"spec_current"`
	Spec                   *domain.AtomSpec       `json:"spec,omitempty"`
	BondNetworkViewVersion int64                  `json:"bond_network_view_version,omitempty"`
}

type AssignmentPage struct {
	Items      []AssignmentEnvelope `json:"items"`
	NextOffset int                  `json:"next_offset"`
	HasMore    bool                 `json:"has_more"`
}

type assignmentTransitionRequest struct {
	FencingEpoch int64 `json:"fencing_epoch"`
}

// NewAssignmentHandler serves the mTLS assignment lifecycle endpoints.
func NewAssignmentHandler(store AssignmentStore) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/agent/bond-network-view" || r.URL.Path == "/v1/agent/bond-endpoints" || r.URL.Path == "/v1/agent/bond-endpoint-claims" {
			if bondStore, ok := store.(BondNetworkStore); ok {
				NewBondNetworkHandler(bondStore).ServeHTTP(w, r)
				return
			}
			http.Error(w, "Bond network protocol unavailable", http.StatusNotImplemented)
			return
		}
		if r.URL.Path == "/v1/agent/bond-node-overlay" {
			if bondStore, ok := store.(BondNetworkStore); ok {
				NewBondNodeOverlayHandler(bondStore).ServeHTTP(w, r)
				return
			}
			http.Error(w, "Bond network protocol unavailable", http.StatusNotImplemented)
			return
		}
		if r.URL.Path == "/v1/agent/recovery-decisions" {
			serveRecoveryDecision(w, r, store)
			return
		}
		if r.URL.Path == "/v1/agent/assignments" {
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", http.MethodGet)
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			serveAssignmentList(w, r, store)
			return
		}
		parts := strings.Split(r.URL.Path, "/")
		if len(parts) != 6 || parts[1] != "v1" || parts[2] != "agent" || parts[3] != "assignments" || !validToken(parts[4], 128, false) {
			http.NotFound(w, r)
			return
		}
		action := parts[5]
		if action != "ack" && action != "starting" && action != "started" && action != "lease-renewal" && action != "stopped" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		serveAssignmentTransition(w, r, store, parts[4], action)
	})
}

type assignmentRecoveryDecisionRequest struct {
	AssignmentID string `json:"assignment_id"`
	FencingEpoch int64  `json:"fencing_epoch"`
	Decision     string `json:"decision"`
	ReasonCode   string `json:"reason_code"`
}

func serveRecoveryDecision(w http.ResponseWriter, r *http.Request, store AssignmentStore) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	peer, ok := peerIdentity(r)
	if !ok {
		http.Error(w, "verified client certificate required", http.StatusUnauthorized)
		return
	}
	nodeID, ok := assignmentNodeID(r.URL.RawQuery)
	if !ok {
		http.Error(w, "invalid recovery decision query", http.StatusBadRequest)
		return
	}
	approved, err := approvedAssignmentNode(r, store, nodeID, peer.fingerprint)
	if err != nil {
		writeAssignmentError(w, err)
		return
	}
	if !approved {
		http.Error(w, "node is not authorized", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var request assignmentRecoveryDecisionRequest
	if err := dec.Decode(&request); err != nil {
		writeDecodeError(w, err)
		return
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
		}
		http.Error(w, "invalid recovery decision", http.StatusBadRequest)
		return
	}
	if !validToken(request.AssignmentID, 128, false) || request.FencingEpoch <= 0 {
		http.Error(w, "invalid recovery decision", http.StatusBadRequest)
		return
	}
	_, err = store.RecordAgentRecoveryDecision(r.Context(), nodeID, peer.fingerprint, request.AssignmentID, request.FencingEpoch, request.Decision, request.ReasonCode)
	if err != nil {
		writeAssignmentError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func peerIdentity(r *http.Request) (*tlsPeer, bool) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return nil, false
	}
	leaf := r.TLS.PeerCertificates[0]
	if leaf == nil || len(leaf.Raw) == 0 || r.TLS.VerifiedChains[0][0] == nil || !bytes.Equal(leaf.Raw, r.TLS.VerifiedChains[0][0].Raw) {
		return nil, false
	}
	fingerprint := sha256.Sum256(leaf.Raw)
	return &tlsPeer{fingerprint: hex.EncodeToString(fingerprint[:])}, true
}

type tlsPeer struct{ fingerprint string }

func assignmentNodeID(rawQuery string) (string, bool) {
	query, err := url.ParseQuery(rawQuery)
	if err != nil || len(query) != 1 || len(query["node_id"]) != 1 || !validToken(query["node_id"][0], 128, false) {
		return "", false
	}
	return query["node_id"][0], true
}

func approvedAssignmentNode(r *http.Request, store AssignmentStore, nodeID, fingerprint string) (bool, error) {
	node, err := store.GetNode(r.Context(), nodeID)
	if errors.Is(err, state.ErrNotFound) || err == nil && (node.Status != state.NodeStatusApproved || node.CertificateFingerprint != fingerprint) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func serveAssignmentList(w http.ResponseWriter, r *http.Request, store AssignmentStore) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	peer, ok := peerIdentity(r)
	if !ok {
		http.Error(w, "verified client certificate required", http.StatusUnauthorized)
		return
	}
	nodeID, limit, offset, ok := assignmentPageQuery(r.URL.RawQuery)
	if !ok {
		http.Error(w, "invalid assignment query", http.StatusBadRequest)
		return
	}
	if ok, err := approvedAssignmentNode(r, store, nodeID, peer.fingerprint); err != nil {
		writeAssignmentError(w, err)
		return
	} else if !ok {
		http.Error(w, "node is not authorized", http.StatusForbidden)
		return
	}
	var networkStore interface {
		ListBondNetworkView(context.Context, string, string, int64) (BondNetworkView, error)
	}
	if typed, ok := store.(interface {
		ListBondNetworkView(context.Context, string, string, int64) (BondNetworkView, error)
	}); ok {
		networkStore = typed
	}
	assignments, err := store.ListAssignmentsForNode(r.Context(), nodeID, limit, offset)
	if err != nil {
		writeAssignmentError(w, err)
		return
	}
	page := AssignmentPage{Items: make([]AssignmentEnvelope, 0, len(assignments))}
	sentSpecs := make(map[string]struct{})
	bondViews := make(map[string]int64)
	bondViewChecked := make(map[string]bool)
	for i, assignment := range assignments {
		envelope := AssignmentEnvelope{Assignment: assignment}
		atom, err := store.GetAtom(r.Context(), assignment.AtomID)
		if err != nil && !errors.Is(err, state.ErrNotFound) {
			writeAssignmentError(w, err)
			return
		}
		if err == nil && atom.Metadata.Generation == assignment.Generation {
			envelope.SpecCurrent = true
			key := assignment.AtomID + "/" + strconv.FormatInt(assignment.Generation, 10)
			if _, sent := sentSpecs[key]; !sent {
				spec := atom.Spec
				envelope.Spec = &spec
				sentSpecs[key] = struct{}{}
			}
			if len(atom.Spec.Network.Bonds) > 0 && bondViewAssignmentEligible(assignment, time.Now().UTC()) {
				if networkStore != nil {
					key := assignment.AtomID + "/" + strconv.FormatInt(assignment.Generation, 10)
					version := bondViews[key]
					if !bondViewChecked[key] {
						bondViewChecked[key] = true
						view, viewErr := networkStore.ListBondNetworkView(r.Context(), nodeID, assignment.AtomID, assignment.Generation)
						if viewErr == nil && validateBondNetworkView(view, time.Now().UTC()) == nil {
							version = view.Version
							bondViews[key] = version
						}
					}
					envelope.BondNetworkViewVersion = version
				}
			}
		}
		page.Items = append(page.Items, envelope)
		page.NextOffset = offset + len(page.Items)
		candidate, marshalErr := json.Marshal(page)
		if marshalErr != nil {
			writeAssignmentError(w, marshalErr)
			return
		}
		if len(candidate) > maxAssignmentPageBytes {
			page.Items = page.Items[:len(page.Items)-1]
			if envelope.Spec != nil {
				delete(sentSpecs, assignment.AtomID+"/"+strconv.FormatInt(assignment.Generation, 10))
			}
			page.NextOffset = offset + len(page.Items)
			page.HasMore = true
			if len(page.Items) == 0 {
				http.Error(w, "assignment page exceeds response limit", http.StatusRequestEntityTooLarge)
				return
			}
			break
		}
		if i == len(assignments)-1 && len(assignments) == limit {
			page.HasMore = true
		}
	}
	body, err := json.Marshal(page)
	if err != nil || len(body) > maxAssignmentPageBytes {
		http.Error(w, "unable to encode assignment page", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}

func bondViewAssignmentEligible(assignment state.AssignmentRecord, now time.Time) bool {
	eligibleState := assignment.State == state.AssignmentProposed || assignment.State == state.AssignmentAcknowledged || assignment.State == state.AssignmentStarting || assignment.State == state.AssignmentRunning
	return eligibleState && assignment.StopRequestedAt == nil && now.Before(assignment.LeaseExpiresAt)
}

func assignmentPageQuery(rawQuery string) (string, int, int, bool) {
	query, err := url.ParseQuery(rawQuery)
	if err != nil || len(query) < 1 || len(query) > 3 || len(query["node_id"]) != 1 || !validToken(query["node_id"][0], 128, false) {
		return "", 0, 0, false
	}
	limit := assignmentFeedPageSize
	offset := 0
	if values, exists := query["limit"]; exists {
		if len(values) != 1 {
			return "", 0, 0, false
		}
		parsed, parseErr := strconv.Atoi(values[0])
		if parseErr != nil || parsed < 1 || parsed > assignmentFeedPageSize {
			return "", 0, 0, false
		}
		limit = parsed
	}
	if values, exists := query["offset"]; exists {
		if len(values) != 1 {
			return "", 0, 0, false
		}
		parsed, parseErr := strconv.Atoi(values[0])
		if parseErr != nil || parsed < 0 || parsed > 10_000_000 {
			return "", 0, 0, false
		}
		offset = parsed
	}
	for key := range query {
		if key != "node_id" && key != "limit" && key != "offset" {
			return "", 0, 0, false
		}
	}
	return query["node_id"][0], limit, offset, true
}

func serveAssignmentTransition(w http.ResponseWriter, r *http.Request, store AssignmentStore, assignmentID, action string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	peer, ok := peerIdentity(r)
	if !ok {
		http.Error(w, "verified client certificate required", http.StatusUnauthorized)
		return
	}
	nodeID, ok := assignmentNodeID(r.URL.RawQuery)
	if !ok {
		http.Error(w, "invalid assignment query", http.StatusBadRequest)
		return
	}
	approved, err := approvedAssignmentNode(r, store, nodeID, peer.fingerprint)
	if err != nil {
		writeAssignmentError(w, err)
		return
	}
	if !approved {
		http.Error(w, "node is not authorized", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var request assignmentTransitionRequest
	if err := dec.Decode(&request); err != nil {
		writeDecodeError(w, err)
		return
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
		}
		http.Error(w, "invalid assignment transition", http.StatusBadRequest)
		return
	}
	if request.FencingEpoch <= 0 {
		http.Error(w, "invalid assignment transition", http.StatusBadRequest)
		return
	}
	switch action {
	case "ack":
		_, err = store.AcknowledgeAssignment(r.Context(), assignmentID, nodeID, peer.fingerprint, request.FencingEpoch)
	case "starting":
		_, err = store.MarkAssignmentStarting(r.Context(), assignmentID, nodeID, peer.fingerprint, request.FencingEpoch)
	case "started":
		_, err = store.MarkAssignmentStarted(r.Context(), assignmentID, nodeID, peer.fingerprint, request.FencingEpoch)
	case "lease-renewal":
		_, err = store.RenewAssignmentLease(r.Context(), assignmentID, nodeID, peer.fingerprint, request.FencingEpoch, assignmentLeaseRenewal)
	case "stopped":
		_, err = store.MarkAssignmentStopped(r.Context(), assignmentID, nodeID, peer.fingerprint, request.FencingEpoch)
	}
	if err != nil {
		writeAssignmentError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeAssignmentError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, state.ErrNodeUnauthorized):
		http.Error(w, "node is not authorized", http.StatusForbidden)
	case errors.Is(err, state.ErrNotFound):
		http.Error(w, "assignment not found", http.StatusNotFound)
	case errors.Is(err, state.ErrConflict):
		http.Error(w, "assignment transition conflict", http.StatusConflict)
	case errors.Is(err, state.ErrInvalid):
		http.Error(w, "invalid assignment request", http.StatusBadRequest)
	default:
		http.Error(w, "unable to process assignment request", http.StatusInternalServerError)
	}
}
