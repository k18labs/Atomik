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
		case "/v1/agent/bond-node-overlay":
			NewBondNodeOverlayHandler(store).ServeHTTP(w, r)
		case "/v1/agent/bond-node-overlays":
			serveBondNodeOverlays(w, r, store)
		case "/v1/agent/bond-network-view":
			serveBondNetworkView(w, r, store)
		case "/v1/agent/bond-endpoints":
			serveBondEndpointPublication(w, r, store)
		case "/v1/agent/bond-endpoint-claims":
			serveBondEndpointClaim(w, r, store)
		default:
			http.NotFound(w, r)
		}
	})
}

func serveBondNodeOverlays(w http.ResponseWriter, r *http.Request, store BondNetworkStore) {
	peer, ok := peerIdentity(r)
	if !ok {
		http.Error(w, "verified client certificate required", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	nodeID, valid := assignmentNodeID(r.URL.RawQuery)
	if !valid {
		http.Error(w, "invalid node query", http.StatusBadRequest)
		return
	}
	if approved, err := approvedAssignmentNode(r, store, nodeID, peer.fingerprint); err != nil {
		writeBondNetworkError(w, err)
		return
	} else if !approved {
		http.Error(w, "node is not authorized", http.StatusForbidden)
		return
	}
	list, ok := store.(interface {
		ListBondNodeOverlaysVersioned(context.Context, string) ([]state.NodeOverlay, int64, error)
	})
	if !ok {
		http.Error(w, "Bond node overlay list unavailable", http.StatusNotImplemented)
		return
	}
	overlays, version, err := list.ListBondNodeOverlaysVersioned(r.Context(), nodeID)
	if err != nil {
		writeBondNetworkError(w, err)
		return
	}
	if overlays == nil {
		overlays = []state.NodeOverlay{}
	}
	writeBondJSON(w, struct {
		Version  int64               `json:"version"`
		Overlays []state.NodeOverlay `json:"overlays"`
	}{Version: version, Overlays: overlays})
}

func NewBondNodeOverlayHandler(store BondNetworkStore) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			serveBondNodeOverlayGet(w, r, store)
			return
		}
		serveBondNodeOverlay(w, r, store)
	})
}

func serveBondNodeOverlayGet(w http.ResponseWriter, r *http.Request, store BondNetworkStore) {
	peer, ok := peerIdentity(r)
	if !ok {
		http.Error(w, "verified client certificate required", http.StatusUnauthorized)
		return
	}
	nodeID, err := singleNodeQuery(r.URL.RawQuery)
	if err != nil {
		http.Error(w, "invalid node query", http.StatusBadRequest)
		return
	}
	if approved, err := approvedAssignmentNode(r, store, nodeID, peer.fingerprint); err != nil {
		writeBondNetworkError(w, err)
		return
	} else if !approved {
		http.Error(w, "node is not authorized", http.StatusForbidden)
		return
	}
	views, ok := store.(interface {
		GetBondNodeOverlay(context.Context, string) (state.NodeOverlay, error)
	})
	if !ok {
		http.Error(w, "Bond node overlay lookup unavailable", http.StatusNotImplemented)
		return
	}
	overlay, err := views.GetBondNodeOverlay(r.Context(), nodeID)
	if err != nil {
		writeBondNetworkError(w, err)
		return
	}
	writeBondJSON(w, overlay)
}

func serveBondNodeOverlay(w http.ResponseWriter, r *http.Request, store BondNetworkStore) {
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
	nodeID, err := singleNodeQuery(r.URL.RawQuery)
	if err != nil {
		http.Error(w, "invalid node query", http.StatusBadRequest)
		return
	}
	if approved, err := approvedAssignmentNode(r, store, nodeID, peer.fingerprint); err != nil {
		writeBondNetworkError(w, err)
		return
	} else if !approved {
		http.Error(w, "node is not authorized", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBondPublicationBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var request struct {
		ExpectedVersion int64             `json:"expected_version"`
		Overlay         state.NodeOverlay `json:"overlay"`
	}
	if err := dec.Decode(&request); err != nil || request.ExpectedVersion < 0 || request.Overlay.NodeID != nodeID || request.Overlay.Version != 0 || request.Overlay.UnderlayAddress.Zone() != "" {
		writeBondDecodeError(w, errors.New("invalid overlay"))
		return
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		http.Error(w, "invalid Bond node overlay", http.StatusBadRequest)
		return
	}
	overlay, err := store.PublishNodeOverlay(r.Context(), nodeID, peer.fingerprint, request.ExpectedVersion, request.Overlay)
	if err != nil {
		writeBondNetworkError(w, err)
		return
	}
	writeBondJSON(w, overlay)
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
	nodeID, identity, minimumVersion, ok := bondNetworkViewQuery(r.URL.RawQuery)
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
	view, err := store.ListBondNetworkViewForAssignment(r.Context(), nodeID, identity)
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

func bondNetworkViewQuery(rawQuery string) (string, network.AssignmentIdentity, int64, bool) {
	query, err := url.ParseQuery(rawQuery)
	if err != nil || len(query) < 6 || len(query) > 7 {
		return "", network.AssignmentIdentity{}, 0, false
	}
	for _, key := range []string{"node_id", "atom_id", "generation", "assignment_id", "replica", "fencing_epoch"} {
		if len(query[key]) != 1 {
			return "", network.AssignmentIdentity{}, 0, false
		}
	}
	nodeID, atomID, assignmentID := query.Get("node_id"), query.Get("atom_id"), query.Get("assignment_id")
	if !validToken(nodeID, 128, false) || !validToken(atomID, 128, false) || !validToken(assignmentID, 128, false) {
		return "", network.AssignmentIdentity{}, 0, false
	}
	generation, err := strconv.ParseInt(query.Get("generation"), 10, 64)
	if err != nil || generation < 1 {
		return "", network.AssignmentIdentity{}, 0, false
	}
	replica, err := strconv.Atoi(query.Get("replica"))
	if err != nil || replica < 0 {
		return "", network.AssignmentIdentity{}, 0, false
	}
	epoch, err := strconv.ParseInt(query.Get("fencing_epoch"), 10, 64)
	if err != nil || epoch < 1 {
		return "", network.AssignmentIdentity{}, 0, false
	}
	identity := network.AssignmentIdentity{AtomID: atomID, Generation: generation, Replica: replica, AssignmentID: assignmentID, FencingEpoch: epoch}
	if identity.Validate() != nil {
		return "", network.AssignmentIdentity{}, 0, false
	}
	minimumVersion := int64(0)
	if values, exists := query["min_version"]; exists {
		if len(values) != 1 {
			return "", network.AssignmentIdentity{}, 0, false
		}
		minimumVersion, err = strconv.ParseInt(values[0], 10, 64)
		if err != nil || minimumVersion < 0 {
			return "", network.AssignmentIdentity{}, 0, false
		}
	}
	for key := range query {
		if key != "node_id" && key != "atom_id" && key != "generation" && key != "assignment_id" && key != "replica" && key != "fencing_epoch" && key != "min_version" {
			return "", network.AssignmentIdentity{}, 0, false
		}
	}
	return nodeID, identity, minimumVersion, true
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
	view, err := store.ListBondNetworkViewForAssignment(r.Context(), nodeID, identity)
	if err != nil {
		writeBondNetworkError(w, err)
		return
	}
	if err := validateBondNetworkView(view, time.Now().UTC()); err != nil {
		http.Error(w, "stale or invalid Bond network view", http.StatusConflict)
		return
	}
	if request.Evidence.ViewVersion == view.Version {
		install := bondInstallRequest(spec, identity, nodeID, request.Endpoint, view)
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

type BondEndpointClaimRequest struct {
	ExpectedVersion int64            `json:"expected_version"`
	Endpoint        network.Endpoint `json:"endpoint"`
	Evidence        network.Evidence `json:"evidence"`
}

func serveBondEndpointClaim(w http.ResponseWriter, r *http.Request, store BondNetworkStore) {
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
		http.Error(w, "invalid Bond endpoint claim query", http.StatusBadRequest)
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
	var request BondEndpointClaimRequest
	if err := dec.Decode(&request); err != nil {
		writeBondDecodeError(w, err)
		return
	}
	var extra any
	if !errors.Is(dec.Decode(&extra), io.EOF) {
		http.Error(w, "invalid Bond endpoint claim", http.StatusBadRequest)
		return
	}
	identity := request.Endpoint.Identity
	if request.ExpectedVersion < 0 || request.Endpoint.NodeID != nodeID || request.Endpoint.Validate() != nil || identity.Validate() != nil {
		http.Error(w, "invalid Bond endpoint claim", http.StatusBadRequest)
		return
	}
	if err := request.Evidence.ValidateFor(identity); err != nil || request.Evidence.ProviderVersion != network.SupportedBondProviderVersion || request.Evidence.VerifiedAt.After(time.Now().UTC().Add(network.ProviderClockSkewTolerance)) || request.Evidence.OverlayAddress != request.Endpoint.OverlayAddress {
		http.Error(w, "invalid Bond provider evidence", http.StatusBadRequest)
		return
	}
	view, err := store.ListBondNetworkViewForAssignment(r.Context(), nodeID, identity)
	if err != nil {
		writeBondNetworkError(w, err)
		return
	}
	if err := validateBondNetworkView(view, time.Now().UTC()); err != nil {
		http.Error(w, "stale or invalid Bond network view", http.StatusConflict)
		return
	}
	if request.Evidence.ViewVersion != view.Version {
		// A claim commits a network-view version bump. If its response was lost,
		// let the state backend acknowledge only an exact replay of that claim;
		// its durable record compares endpoint content, proof, epoch, and CAS.
		claimed, replayErr := store.ClaimAssignmentEndpoint(r.Context(), nodeID, peer.fingerprint, identity, request.ExpectedVersion, request.Evidence.ViewVersion, view.ValidUntil, state.EndpointRecord{Endpoint: request.Endpoint}, request.Evidence)
		if replayErr != nil {
			http.Error(w, "stale or invalid Bond network view", http.StatusConflict)
			return
		}
		writeBondJSON(w, claimed)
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
	install := bondInstallRequest(spec, identity, nodeID, request.Endpoint, view)
	digest, err := network.PolicyDigest(install)
	if err != nil || digest != request.Evidence.PolicyDigest {
		http.Error(w, "Bond provider evidence does not match the authorized policy", http.StatusConflict)
		return
	}
	claimed, err := store.ClaimAssignmentEndpoint(r.Context(), nodeID, peer.fingerprint, identity, request.ExpectedVersion, view.Version, view.ValidUntil, state.EndpointRecord{Endpoint: request.Endpoint}, request.Evidence)
	if err != nil {
		writeBondNetworkError(w, err)
		return
	}
	writeBondJSON(w, claimed)
}

func bondInstallRequest(spec domain.AtomSpec, identity network.AssignmentIdentity, nodeID string, local network.Endpoint, view state.BondNetworkView) network.InstallRequest {
	install := network.InstallRequest{Spec: spec, Identity: identity, NodeID: nodeID, LocalEndpoint: local, ViewVersion: view.Version, ViewValidUntil: view.ValidUntil}
	return addBondView(install, nodeID, view)
}

func bondInstallRequestFromRequest(previous network.InstallRequest, view state.BondNetworkView) network.InstallRequest {
	previous.ViewVersion = view.Version
	previous.ViewValidUntil = view.ValidUntil
	return addBondView(previous, previous.NodeID, view)
}

func addBondView(install network.InstallRequest, nodeID string, view state.BondNetworkView) network.InstallRequest {
	install.DestinationEndpoints = nil
	install.Peers = nil
	install.IngressRules = nil
	for _, record := range view.Endpoints {
		if record.Ready && record.State == state.EndpointReady {
			install.DestinationEndpoints = append(install.DestinationEndpoints, record.Endpoint)
		}
	}
	for _, peer := range view.Peers {
		if peer.NodeID != nodeID {
			install.Peers = append(install.Peers, network.NodePeer{NodeID: peer.NodeID, UnderlayAddress: peer.UnderlayAddress, ListenPort: peer.ListenPort, OverlayCIDR: peer.OverlayCIDR, PublicKey: peer.PublicKey})
		}
	}
	for _, rule := range view.IngressRules {
		install.IngressRules = append(install.IngressRules, network.IngressRule{Source: rule.Source, Protocol: rule.Protocol, Ports: rule.Ports, ValidUntil: rule.ValidUntil})
	}
	return install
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
		if endpoint.State != state.EndpointReady || !endpoint.Ready || endpoint.Version < 1 || endpoint.PublishedAt.IsZero() || endpoint.Endpoint.Validate() != nil {
			return fmt.Errorf("invalid endpoint view")
		}
		if endpoint.Evidence != nil && (endpoint.ValidUntil.IsZero() || !endpoint.ValidUntil.After(view.EvaluatedAt)) {
			return fmt.Errorf("invalid endpoint proof validity")
		}
	}
	for _, rule := range view.IngressRules {
		if rule.Source.Validate() != nil || (rule.Protocol != domain.BondTCP && rule.Protocol != domain.BondUDP) || len(rule.Ports) == 0 || rule.ValidUntil.IsZero() || !rule.ValidUntil.After(view.EvaluatedAt) || rule.ValidUntil.After(view.ValidUntil) {
			return fmt.Errorf("invalid ingress rule")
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
