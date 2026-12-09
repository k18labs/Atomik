package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"crypto/tls"
)

func TestLoadAgentTLSConfigRequiresVerifiedClientCertificates(t *testing.T) {
	certPath, keyPath, caPath := writeAgentTLSFiles(t)
	config, err := loadAgentTLSConfig(certPath, keyPath, caPath)
	if err != nil {
		t.Fatalf("loadAgentTLSConfig(): %v", err)
	}
	if config.MinVersion != tls.VersionTLS13 || config.ClientAuth != tls.RequireAndVerifyClientCert || config.ClientCAs == nil {
		t.Fatalf("agent TLS config does not require verified client certificates: %#v", config)
	}
	if len(config.Certificates) != 1 || len(config.ClientCAs.Subjects()) != 1 {
		t.Fatalf("server certificate or client CA missing: certificates=%d CA subjects=%d", len(config.Certificates), len(config.ClientCAs.Subjects()))
	}
}

func TestLoadAgentTLSConfigRejectsIncompleteOrInvalidTrustFiles(t *testing.T) {
	certPath, keyPath, caPath := writeAgentTLSFiles(t)
	for name, paths := range map[string][3]string{
		"missing key": {certPath, "", caPath},
		"invalid CA":  {certPath, keyPath, writeFile(t, "bad-ca.pem", []byte("not a certificate"))},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := loadAgentTLSConfig(paths[0], paths[1], paths[2]); err == nil {
				t.Fatal("loadAgentTLSConfig() succeeded with invalid trust configuration")
			}
		})
	}
}

func TestValidateAgentListenerOptionsRequiresAllOrNoTLSFiles(t *testing.T) {
	for name, options := range map[string][4]string{
		"disabled":                     {"", "", "", ""},
		"listener without credentials": {"0.0.0.0:7682", "", "", ""},
		"credentials without listener": {"", "cert", "key", "ca"},
		"complete":                     {"0.0.0.0:7682", "cert", "key", "ca"},
	} {
		t.Run(name, func(t *testing.T) {
			err := validateAgentListenerOptions(options[0], options[1], options[2], options[3])
			wantErr := name != "disabled" && name != "complete"
			if (err != nil) != wantErr {
				t.Fatalf("validateAgentListenerOptions() err=%v, wantErr=%t", err, wantErr)
			}
		})
	}
}

func writeAgentTLSFiles(t *testing.T) (certPath, keyPath, caPath string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Atomik test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverTemplate := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	certPath = writeFile(t, "server-cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER}))
	keyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPath = writeFile(t, "server-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	caPath = writeFile(t, "client-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	return
}

func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
