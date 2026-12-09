package agent

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/state"
)

type clientPKI struct {
	caFile, badCAFile, certFile, keyFile string
	serverCert                           tls.Certificate
}

func makeClientPKI(t *testing.T) clientPKI {
	t.Helper()
	dir := t.TempDir()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	caT := &x509.Certificate{SerialNumber: big.NewInt(100), Subject: pkix.Name{CommonName: "test root"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, err := x509.CreateCertificate(rand.Reader, caT, caT, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(name string, usage x509.ExtKeyUsage) ([]byte, *rsa.PrivateKey) {
		key, e := rsa.GenerateKey(rand.Reader, 2048)
		if e != nil {
			t.Fatal(e)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(len(name) + 1)), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		der, e := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
		if e != nil {
			t.Fatal(e)
		}
		return der, key
	}
	serverDER, serverKey := issue("localhost", x509.ExtKeyUsageServerAuth)
	clientDER, clientKey := issue("agent", x509.ExtKeyUsageClientAuth)
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if e := os.WriteFile(path, data, 0600); e != nil {
			t.Fatal(e)
		}
		return path
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER})
	keyDER, e := x509.MarshalPKCS8PrivateKey(clientKey)
	if e != nil {
		t.Fatal(e)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	badKey, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	badT := *caT
	badT.SerialNumber = big.NewInt(200)
	badDER, e := x509.CreateCertificate(rand.Reader, &badT, &badT, &badKey.PublicKey, badKey)
	if e != nil {
		t.Fatal(e)
	}
	serverKeyDER, e := x509.MarshalPKCS8PrivateKey(serverKey)
	if e != nil {
		t.Fatal(e)
	}
	serverCert, e := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: serverKeyDER}))
	if e != nil {
		t.Fatal(e)
	}
	return clientPKI{caFile: write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})), badCAFile: write("bad-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: badDER})), certFile: write("client.pem", certPEM), keyFile: write("client-key.pem", keyPEM), serverCert: serverCert}
}
func startMTLSServer(t *testing.T, pki clientPKI, handler http.Handler) *httptest.Server {
	t.Helper()
	roots := x509.NewCertPool()
	caPEM, e := os.ReadFile(pki.caFile)
	if e != nil {
		t.Fatal(e)
	}
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to load test CA")
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pki.serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}
func heartbeatFixture() state.NodeHeartbeat {
	return state.NodeHeartbeat{OS: "linux", Architecture: "amd64", Capacity: state.NodeCapacity{CPUMilli: 2000, MemoryBytes: 8 << 30}, Runtimes: []string{"native"}, Capabilities: state.NodeCapabilities{Isolation: []string{"trusted"}, ArtifactSignatureVerification: true}}
}

func TestNewClientRequiresHTTPSURL(t *testing.T) {
	pki := makeClientPKI(t)
	for _, raw := range []string{"http://localhost:1234", "https:///missing", "https://user:pass@example.test", "https://example.test/path"} {
		t.Run(raw, func(t *testing.T) {
			if _, err := NewClient(raw, pki.certFile, pki.keyFile, pki.caFile); err == nil {
				t.Fatalf("NewClient(%q) succeeded", raw)
			}
		})
	}
}
func TestClientSendHeartbeatMTLS(t *testing.T) {
	pki := makeClientPKI(t)
	server := startMTLSServer(t, pki, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/agent/heartbeat" || r.URL.Query().Get("node_id") != "node-a" {
			t.Errorf("request target: %s %s", r.Method, r.URL.String())
		}
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			t.Error("client certificate missing")
		}
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		var hb state.NodeHeartbeat
		if e := dec.Decode(&hb); e != nil {
			t.Errorf("decode heartbeat: %v", e)
		}
		if hb.OS != "linux" || hb.Capacity.CPUMilli != 2000 || !hb.Capabilities.ArtifactSignatureVerification {
			t.Errorf("heartbeat=%#v", hb)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	client, err := NewClient(server.URL, pki.certFile, pki.keyFile, pki.caFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.SendHeartbeat(context.Background(), "node-a", heartbeatFixture()); err != nil {
		t.Fatal(err)
	}
}
func TestClientRejectsNoCertificateBadCARedirectAndServerError(t *testing.T) {
	t.Run("no certificate", func(t *testing.T) {
		pki := makeClientPKI(t)
		server := startMTLSServer(t, pki, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
		roots := x509.NewCertPool()
		b, _ := os.ReadFile(pki.caFile)
		roots.AppendCertsFromPEM(b)
		raw := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}}
		if _, err := raw.Get(server.URL); err == nil {
			t.Fatal("no-cert client unexpectedly passed mTLS")
		}
	})
	for _, tc := range []struct {
		name, ca string
		status   int
		body     string
	}{{"bad CA", "bad", 0, ""}, {"redirect", "good", http.StatusFound, ""}, {"server error", "good", http.StatusInternalServerError, "secret-response-body"}} {
		t.Run(tc.name, func(t *testing.T) {
			pki := makeClientPKI(t)
			status, body := tc.status, tc.body
			if tc.name == "redirect" {
				status = http.StatusFound
			}
			if tc.name == "server error" {
				status = http.StatusInternalServerError
			}
			server := startMTLSServer(t, pki, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.name == "redirect" {
					http.Redirect(w, r, "/elsewhere", status)
				} else {
					w.WriteHeader(status)
					_, _ = w.Write([]byte(body))
				}
			}))
			ca := pki.caFile
			if tc.ca == "bad" {
				ca = pki.badCAFile
			}
			client, err := NewClient(server.URL, pki.certFile, pki.keyFile, ca)
			if err != nil {
				t.Fatal(err)
			}
			err = client.SendHeartbeat(context.Background(), "node-a", heartbeatFixture())
			if err == nil {
				t.Fatal("SendHeartbeat succeeded")
			}
			if strings.Contains(err.Error(), body) && body != "" {
				t.Fatal("error exposed response body")
			}
			if tc.name == "bad CA" && !strings.Contains(err.Error(), "request failed") {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}
