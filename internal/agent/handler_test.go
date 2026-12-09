package agent

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/state"
)

type heartbeatRecorder struct {
	nodeID, fingerprint string
	heartbeat           state.NodeHeartbeat
	calls               int
	err                 error
}

func (r *heartbeatRecorder) RecordNodeHeartbeat(_ context.Context, nodeID, fingerprint string, heartbeat state.NodeHeartbeat) (state.EnrolledNode, error) {
	r.calls++
	r.nodeID, r.fingerprint, r.heartbeat = nodeID, fingerprint, heartbeat
	return state.EnrolledNode{}, r.err
}
func requestWithTLS(req *http.Request, certs []*x509.Certificate, verified bool) *http.Request {
	stateTLS := &tls.ConnectionState{PeerCertificates: certs}
	if verified && len(certs) > 0 {
		stateTLS.VerifiedChains = [][]*x509.Certificate{{certs[0]}}
	}
	req.TLS = stateTLS
	return req
}
func certificate(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "node"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

const validBody = `{"os":"linux","architecture":"amd64","capacity":{"cpu_milli":2000,"memory_bytes":8589934592},"runtimes":["native"],"capabilities":{"isolation":["trusted"],"network_modes":[],"memory_modes":[]}}`

func TestHeartbeatRequiresVerifiedPeerChain(t *testing.T) {
	leaf := certificate(t)
	cases := []struct {
		name     string
		certs    []*x509.Certificate
		verified bool
	}{{"missing", nil, true}, {"unverified", []*x509.Certificate{leaf}, false}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &heartbeatRecorder{}
			req := httptest.NewRequest("POST", "/v1/agent/heartbeat?node_id=node-a", strings.NewReader(validBody))
			req = requestWithTLS(req, tc.certs, tc.verified)
			rr := httptest.NewRecorder()
			NewHandler(store).ServeHTTP(rr, req)
			if rr.Code != http.StatusUnauthorized {
				t.Fatalf("status=%d, want 401", rr.Code)
			}
			if store.calls != 0 {
				t.Fatalf("store called %d times", store.calls)
			}
		})
	}
}
func TestHeartbeatAcceptsIntermediateAndFingerprintsLeaf(t *testing.T) {
	leaf := certificate(t)
	intermediate := certificate(t)
	store := &heartbeatRecorder{}
	req := httptest.NewRequest("POST", "/v1/agent/heartbeat?node_id=node-a", strings.NewReader(validBody))
	req = requestWithTLS(req, []*x509.Certificate{leaf, intermediate}, true)
	rr := httptest.NewRecorder()
	NewHandler(store).ServeHTTP(rr, req)
	sum := sha256.Sum256(leaf.Raw)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	if store.calls != 1 || store.nodeID != "node-a" || store.fingerprint != hex.EncodeToString(sum[:]) {
		t.Fatalf("calls=%d nodeID=%q fingerprint=%q", store.calls, store.nodeID, store.fingerprint)
	}
	if store.heartbeat.OS != "linux" || store.heartbeat.Capacity.CPUMilli != 2000 {
		t.Fatalf("heartbeat=%#v", store.heartbeat)
	}
}
func TestHeartbeatRejectsBadRoutesMethodsAndJSON(t *testing.T) {
	leaf := certificate(t)
	cases := []struct{ name, method, path, body string }{{"get", "GET", "/v1/agent/heartbeat?node_id=node-a", validBody}, {"other_path", "POST", "/v1/agent/heartbeat/", validBody}, {"unknown", "POST", "/v1/agent/heartbeat?node_id=node-a", strings.TrimSuffix(validBody, "}") + `,"extra":true}`}, {"trailing", "POST", "/v1/agent/heartbeat?node_id=node-a", validBody + ` {}`}, {"missing_fields", "POST", "/v1/agent/heartbeat?node_id=node-a", `{"node_id":"node-a"}`}, {"too_long_node", "POST", "/v1/agent/heartbeat?node_id=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", validBody}, {"bad_capacity", "POST", "/v1/agent/heartbeat?node_id=node-a", strings.Replace(validBody, "2000", "0", 1)}, {"duplicate_query", "POST", "/v1/agent/heartbeat?node_id=node-a&node_id=node-b", validBody}, {"unknown_query", "POST", "/v1/agent/heartbeat?node_id=node-a&extra=x", validBody}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &heartbeatRecorder{}
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			req = requestWithTLS(req, []*x509.Certificate{leaf}, true)
			rr := httptest.NewRecorder()
			NewHandler(store).ServeHTTP(rr, req)
			if rr.Code < 400 || rr.Code >= 500 {
				t.Fatalf("status=%d, want 4xx", rr.Code)
			}
			if store.calls != 0 {
				t.Fatalf("store called %d times", store.calls)
			}
		})
	}
}
func TestHeartbeatRejectsOversizeAndStoreErrors(t *testing.T) {
	leaf := certificate(t)
	store := &heartbeatRecorder{}
	body := `{"os":"linux","architecture":"amd64","capacity":{"cpu_milli":1,"memory_bytes":1},"padding":"` + strings.Repeat("x", 65536) + `"}`
	req := httptest.NewRequest("POST", "/v1/agent/heartbeat?node_id=node-a", strings.NewReader(body))
	req = requestWithTLS(req, []*x509.Certificate{leaf}, true)
	rr := httptest.NewRecorder()
	NewHandler(store).ServeHTTP(rr, req)
	if rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status=%d", rr.Code)
	}
	store.err = context.Canceled
	req = httptest.NewRequest("POST", "/v1/agent/heartbeat?node_id=node-a", strings.NewReader(validBody))
	req = requestWithTLS(req, []*x509.Certificate{leaf}, true)
	rr = httptest.NewRecorder()
	NewHandler(store).ServeHTTP(rr, req)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d", rr.Code)
	}
}

func TestHeartbeatTokensMatchPersistedNodeTokenRules(t *testing.T) {
	for _, value := range []string{"node-a", "0node", "a.b_c-d"} {
		if !validToken(value, 128, false) {
			t.Errorf("validToken(%q)=false", value)
		}
	}
	for _, value := range []string{".node", "_node", "-node", "../node", ""} {
		if validToken(value, 128, false) {
			t.Errorf("validToken(%q)=true", value)
		}
	}
}
