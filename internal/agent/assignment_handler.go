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
	"strings"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/state"
)

const assignmentLeaseRenewal = 30 * time.Second

type AssignmentStore interface {
	GetNode(ctx context.Context, nodeID string) (state.NodeRecord, error)
	GetAtom(ctx context.Context, atomID string) (domain.Atom, error)
	ListAssignmentsForNode(ctx context.Context, nodeID string, limit, offset int) ([]state.AssignmentRecord, error)
	AcknowledgeAssignment(ctx context.Context, assignmentID, nodeID, fingerprint string, fencingEpoch int64) (state.AssignmentRecord, error)
	RenewAssignmentLease(ctx context.Context, assignmentID, nodeID, fingerprint string, fencingEpoch int64, leaseDuration time.Duration) (state.AssignmentRecord, error)
	MarkAssignmentStopped(ctx context.Context, assignmentID, nodeID, fingerprint string, fencingEpoch int64) (state.AssignmentRecord, error)
}

// AssignmentEnvelope binds the current immutable desired spec to an assignment
// only while the workload generation still matches the reserved generation.
type AssignmentEnvelope struct {
	Assignment state.AssignmentRecord `json:"assignment"`
	Spec       *domain.AtomSpec       `json:"spec,omitempty"`
}

type assignmentTransitionRequest struct {
	FencingEpoch int64 `json:"fencing_epoch"`
}

// NewAssignmentHandler serves the mTLS assignment lifecycle endpoints.
func NewAssignmentHandler(store AssignmentStore) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		if action != "ack" && action != "lease-renewal" && action != "stopped" {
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
	nodeID, ok := assignmentNodeID(r.URL.RawQuery)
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
	items := make([]AssignmentEnvelope, 0)
	for offset := 0; ; {
		page, err := store.ListAssignmentsForNode(r.Context(), nodeID, state.MaxPageLimit, offset)
		if err != nil {
			writeAssignmentError(w, err)
			return
		}
		for _, assignment := range page {
			envelope := AssignmentEnvelope{Assignment: assignment}
			atom, err := store.GetAtom(r.Context(), assignment.AtomID)
			if err != nil {
				writeAssignmentError(w, err)
				return
			}
			if atom.Metadata.Generation == assignment.Generation {
				spec := atom.Spec
				envelope.Spec = &spec
			}
			items = append(items, envelope)
		}
		if len(page) < state.MaxPageLimit {
			break
		}
		offset += len(page)
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(items); err != nil {
		return
	}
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
