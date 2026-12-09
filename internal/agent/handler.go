package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/k18labs/atomik/internal/state"
)

const maxHeartbeatBody = 64 << 10

// Store is the narrow persistence capability needed by the agent listener.
type Store = state.AgentHeartbeatBackend

// NewHandler serves the agent heartbeat protocol. The containing HTTP server
// must use TLS with client certificate verification enabled.
func NewHandler(store Store) http.Handler {
	var assignments http.Handler
	if assignmentStore, ok := store.(AssignmentStore); ok {
		assignments = NewAssignmentHandler(assignmentStore)
	}
	var bonds http.Handler
	bondStore, hasBondStore := store.(BondNetworkStore)
	if hasBondStore {
		bonds = NewBondNetworkHandler(bondStore)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if (r.URL.Path == "/v1/agent/bond-node-overlay" || r.URL.Path == "/v1/agent/bond-node-overlays" || r.URL.Path == "/v1/agent/bond-network-view" || r.URL.Path == "/v1/agent/bond-endpoints" || r.URL.Path == "/v1/agent/bond-endpoint-claims") && hasBondStore {
			bonds.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/v1/agent/assignments" || strings.HasPrefix(r.URL.Path, "/v1/agent/assignments/") || r.URL.Path == "/v1/agent/recovery-decisions" {
			if assignments == nil {
				http.Error(w, "assignment protocol unavailable", http.StatusNotImplemented)
				return
			}
			assignments.ServeHTTP(w, r)
			return
		}
		newHeartbeatHandler(store).ServeHTTP(w, r)
	})
}

func newHeartbeatHandler(store Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/agent/heartbeat" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
			http.Error(w, "verified client certificate required", http.StatusUnauthorized)
			return
		}
		cert := r.TLS.PeerCertificates[0]
		if cert == nil || len(cert.Raw) == 0 || r.TLS.VerifiedChains[0][0] == nil || !bytes.Equal(cert.Raw, r.TLS.VerifiedChains[0][0].Raw) {
			http.Error(w, "verified client certificate required", http.StatusUnauthorized)
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxHeartbeatBody)
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		var heartbeat state.NodeHeartbeat
		if err := dec.Decode(&heartbeat); err != nil {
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
			http.Error(w, "invalid heartbeat", http.StatusBadRequest)
			return
		}
		query, queryErr := url.ParseQuery(r.URL.RawQuery)
		if queryErr != nil || len(query) != 1 || len(query["node_id"]) != 1 || query["node_id"][0] == "" || !validToken(query["node_id"][0], 128, false) {
			http.Error(w, "invalid heartbeat", http.StatusBadRequest)
			return
		}
		nodeID := query["node_id"][0]
		if !validHeartbeat(heartbeat) {
			http.Error(w, "invalid heartbeat", http.StatusBadRequest)
			return
		}

		fingerprint := sha256.Sum256(cert.Raw)
		if _, err := store.RecordNodeHeartbeat(r.Context(), nodeID, hex.EncodeToString(fingerprint[:]), heartbeat); err != nil {
			if errors.Is(err, state.ErrNodeUnauthorized) {
				http.Error(w, "node is not authorized", http.StatusForbidden)
			} else if errors.Is(err, state.ErrInvalid) {
				http.Error(w, "invalid heartbeat", http.StatusBadRequest)
			} else {
				http.Error(w, "unable to record heartbeat", http.StatusInternalServerError)
			}
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

func writeDecodeError(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	http.Error(w, "invalid heartbeat", http.StatusBadRequest)
}

func validHeartbeat(h state.NodeHeartbeat) bool {
	if !validToken(h.OS, 32, false) || !validToken(h.Architecture, 32, false) || h.Capacity.CPUMilli <= 0 || h.Capacity.CPUMilli > 1_000_000_000 || h.Capacity.MemoryBytes <= 0 || h.Capacity.MemoryBytes > 1<<60 || !validToken(h.FailureDomain, 128, true) {
		return false
	}
	if !validList(h.Runtimes) || !validList(h.Capabilities.Isolation) || !validList(h.Capabilities.MemoryModes) || !validList(h.Capabilities.NetworkModes) || len(h.Labels) > 32 {
		return false
	}
	for k, v := range h.Labels {
		if !validToken(k, 64, false) || len(v) > 256 || strings.ContainsAny(v, "\x00\r\n") {
			return false
		}
	}
	return true
}

func validList(items []string) bool {
	if len(items) > 32 {
		return false
	}
	for _, item := range items {
		if !validToken(item, 64, false) {
			return false
		}
	}
	return true
}

func validToken(v string, max int, emptyOK bool) bool {
	if len(v) == 0 {
		return emptyOK
	}
	if len(v) > max || !(v[0] >= 'a' && v[0] <= 'z' || v[0] >= '0' && v[0] <= '9') {
		return false
	}
	for _, c := range v {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("._-", c)) {
			return false
		}
	}
	return true
}
