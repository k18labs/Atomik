package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/network"
	"github.com/k18labs/atomik/internal/state"
)

const maxBondPublicationBody = 64 << 10

// BondNetworkStore is the authenticated control-plane surface needed by the
// Bonds agent protocol. Revision lookup keeps evidence tied to the assigned
// immutable workload generation.
type BondNetworkStore interface {
	AssignmentStore
	state.BondNetworkBackend
	GetRevision(context.Context, string, int64) (domain.Revision, error)
}

// BondEndpointPublicationRequest reports one exact assignment endpoint and
// provider proof. ExpectedVersion is the endpoint-record CAS version; Healthy
// false withdraws the exact assignment epoch.
type BondEndpointPublicationRequest struct {
	ExpectedVersion int64            `json:"expected_version"`
	Endpoint        network.Endpoint `json:"endpoint"`
	Evidence        network.Evidence `json:"evidence"`
	Healthy         *bool            `json:"healthy"`
}

// NewBondNetworkHandler serves authenticated Bond views and endpoint updates.
func NewBondNetworkHandler(store BondNetworkStore) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/agent/bond-network-view":
			serveBondNetworkView(w, r, store)
		case "/v1/agent/bond-endpoints":
			serveBondEndpointPublication(w, r, store)
		default:
			http.NotFound(w, r)
		}
	})
}

func serveBondNetworkView(w http.ResponseWriter, r *http.Request, store BondNetworkStore) {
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
	nodeID, atomID, generation, minimumVersion, ok := bondNetworkViewQuery(r.URL.RawQuery)
	if !ok {
		http.Error(w, "invalid Bond network view query", http.StatusBadRequest)
		return
	}
	approved, err := approvedAssignmentNode(r, store, nodeID, peer.fingerprint)
	if err != nil {
		writeBondNetworkError(w, err)
		return
	}
	if !approved {
		http.Error(w, "node is not authorized", http.StatusForbidden)
		return
	}
	view, err := store.ListBondNetworkView(r.Context(), nodeID, atomID, generation)
	if err != nil {
		writeBondNetworkError(w, err)
		return
	}
	if err := validateBondNetworkView(view, time.Now().UTC()); err != nil {
		http.Error(w, "Bond network view is expired or invalid", http.StatusConflict)
		return
	}
	if view.Version < minimumVersion {
		http.Error(w, "Bond network view is older than the requested minimum", http.StatusConflict)
		return
	}
	writeBondJSON(w, view)
}

func bondNetworkViewQuery(rawQuery string) (string, string, int64, int64, bool) {
	query, err := url.ParseQuery(rawQuery)
	if err != nil || len(query) < 3 || len(query) > 4 || len(query["node_id"]) != 1 || len(query["atom_id"]) != 1 || len(query["generation"]) != 1 {
		return "", "", 0, 0, false
	}
	nodeID, atomID := query.Get("node_id"), query.Get("atom_id")
	if !validToken(nodeID, 128, false) || !validToken(atomID, 128, false) {
		return "", "", 0, 0, false
	}
	generation, err := strconv.ParseInt(query.Get("generation"), 10, 64)
	if err != nil || generation < 1 {
		return "", "", 0, 0, false
	}
	var minimumVersion int64
	if values, exists := query["min_version"]; exists {
		if len(values) != 1 {
			return "", "", 0, 0, false
		}
		minimumVersion, err = strconv.ParseInt(values[0], 10, 64)
		if err != nil || minimumVersion < 0 {
			return "", "", 0, 0, false
		}
	}
	for key := range query {
		if key != "node_id" && key != "atom_id" && key != "generation" && key != "min_version" {
			return "", "", 0, 0, false
		}
	}
	return nodeID, atomID, generation, minimumVersion, true
}

func serveBondEndpointPublication(w http.ResponseWriter, r *http.Request, store BondNetworkStore) {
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
		http.Error(w, "invalid Bond endpoint query", http.StatusBadRequest)
		return
	}
	approved, err := approvedAssignmentNode(r, store, nodeID, peer.fingerprint)
	if err != nil {
		writeBondNetworkError(w, err)
		return
	}
	if !approved {
		http.Error(w, "node is not authorized", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBondPublicationBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var request BondEndpointPublicationRequest
	if err := dec.Decode(&request); err != nil {
		writeBondDecodeError(w, err)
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
		http.Error(w, "invalid Bond endpoint publication", http.StatusBadRequest)
		return
	}
	if request.ExpectedVersion < 0 || request.Healthy == nil || request.Endpoint.NodeID != nodeID || request.Endpoint.Validate() != nil {
		http.Error(w, "invalid Bond endpoint publication", http.StatusBadRequest)
		return
	}
	identity := request.Endpoint.Identity
	if err := identity.Validate(); err != nil {
		http.Error(w, "invalid Bond endpoint identity", http.StatusBadRequest)
		return
	}
	if !*request.Healthy {
		if err := store.WithdrawAssignmentEndpointVersion(r.Context(), nodeID, peer.fingerprint, identity, request.ExpectedVersion); err != nil {
			writeBondNetworkError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err := request.Evidence.ValidateFor(identity); err != nil || request.Evidence.ProviderVersion != network.SupportedBondProviderVersion || request.Evidence.VerifiedAt.After(time.Now().UTC().Add(network.ProviderClockSkewTolerance)) || request.Evidence.OverlayAddress != request.Endpoint.OverlayAddress {
		http.Error(w, "invalid Bond provider evidence", http.StatusBadRequest)
		return
	}
	revision, err := store.GetRevision(r.Context(), identity.AtomID, identity.Generation)
	if err != nil {
		writeBondNetworkError(w, err)
		return
	}
	var spec domain.AtomSpec
	if err := json.Unmarshal(revision.Spec, &spec); err != nil {
		http.Error(w, "invalid stored workload revision", http.StatusConflict)
		return
	}
	view, err := store.ListBondNetworkView(r.Context(), nodeID, identity.AtomID, identity.Generation)
	if err != nil {
		writeBondNetworkError(w, err)
		return
	}
	if err := validateBondNetworkView(view, time.Now().UTC()); err != nil {
		http.Error(w, "stale or invalid Bond network view", http.StatusConflict)
		return
	}
	if request.Evidence.ViewVersion == view.Version {
		destinations := make([]network.Endpoint, 0, len(view.Endpoints))
		for _, endpoint := range view.Endpoints {
			if !endpoint.Ready {
				continue
			}
			destinations = append(destinations, endpoint.Endpoint)
		}
		install := network.InstallRequest{Spec: spec, Identity: identity, NodeID: nodeID, LocalEndpoint: request.Endpoint, DestinationEndpoints: destinations, ViewVersion: view.Version}
		digest, digestErr := network.PolicyDigest(install)
		if digestErr != nil || digest != request.Evidence.PolicyDigest {
			http.Error(w, "Bond provider evidence does not match the authorized policy", http.StatusConflict)
			return
		}
	}
	endpointRecord, err := store.PublishVerifiedAssignmentEndpoint(r.Context(), nodeID, peer.fingerprint, identity, request.ExpectedVersion, request.Evidence.ViewVersion, view.ValidUntil, state.EndpointRecord{Endpoint: request.Endpoint, Ready: true}, request.Evidence)
	if err != nil {
		writeBondNetworkError(w, err)
		return
	}
	writeBondJSON(w, endpointRecord)
}

func writeBondDecodeError(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	http.Error(w, "invalid Bond endpoint publication", http.StatusBadRequest)
}

func validateBondNetworkView(view state.BondNetworkView, now time.Time) error {
	if view.Version < 0 || view.EvaluatedAt.IsZero() || view.ValidUntil.IsZero() || !view.ValidUntil.After(view.EvaluatedAt) || !now.Before(view.ValidUntil) || view.Peers == nil || view.Endpoints == nil {
		return fmt.Errorf("invalid or expired view")
	}
	seenPeers := make(map[string]struct{}, len(view.Peers))
	for _, peer := range view.Peers {
		if !validateBondPeerOverlay(peer) {
			return fmt.Errorf("invalid peer overlay")
		}
		if _, exists := seenPeers[peer.NodeID]; exists {
			return fmt.Errorf("duplicate peer overlay")
		}
		seenPeers[peer.NodeID] = struct{}{}
	}
	for _, endpoint := range view.Endpoints {
		if !endpoint.Ready || endpoint.Version < 1 || endpoint.PublishedAt.IsZero() || endpoint.Endpoint.Validate() != nil {
			return fmt.Errorf("invalid endpoint view")
		}
		if endpoint.Evidence != nil && (endpoint.ValidUntil.IsZero() || !endpoint.ValidUntil.After(view.EvaluatedAt)) {
			return fmt.Errorf("invalid endpoint proof validity")
		}
	}
	return nil
}

func writeBondJSON(w http.ResponseWriter, value any) {
	body, err := json.Marshal(value)
	if err != nil || len(body) > maxAssignmentPageBytes {
		http.Error(w, "unable to encode Bond response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}

func writeBondNetworkError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, state.ErrNodeUnauthorized):
		http.Error(w, "node is not authorized", http.StatusForbidden)
	case errors.Is(err, state.ErrNotFound):
		http.Error(w, "Bond assignment or generation not found", http.StatusNotFound)
	case errors.Is(err, state.ErrConflict):
		http.Error(w, "Bond network state conflict", http.StatusConflict)
	case errors.Is(err, state.ErrInvalid), errors.Is(err, network.ErrInvalid):
		http.Error(w, "invalid Bond network request", http.StatusBadRequest)
	default:
		http.Error(w, "unable to process Bond network request", http.StatusInternalServerError)
	}
}
