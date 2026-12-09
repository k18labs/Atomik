package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strings"
)

func validateAgentListenerOptions(address, certFile, keyFile, clientCAFile string) error {
	configuredFiles := certFile != "" || keyFile != "" || clientCAFile != ""
	if address == "" && !configuredFiles {
		return nil
	}
	if strings.TrimSpace(address) == "" || strings.TrimSpace(certFile) == "" || strings.TrimSpace(keyFile) == "" || strings.TrimSpace(clientCAFile) == "" {
		return fmt.Errorf("agent listener requires an address, server certificate, private key, and client CA")
	}
	return nil
}

func loadAgentTLSConfig(serverCertFile, serverKeyFile, clientCAFile string) (*tls.Config, error) {
	if strings.TrimSpace(serverCertFile) == "" || strings.TrimSpace(serverKeyFile) == "" || strings.TrimSpace(clientCAFile) == "" {
		return nil, fmt.Errorf("agent TLS requires server certificate, private key, and client CA files")
	}
	certificate, err := tls.LoadX509KeyPair(serverCertFile, serverKeyFile)
	if err != nil {
		return nil, fmt.Errorf("load agent server certificate and key: %w", err)
	}
	caPEM, err := os.ReadFile(clientCAFile)
	if err != nil {
		return nil, fmt.Errorf("read agent client CA file: %w", err)
	}
	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("agent client CA file contains no valid certificates")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{certificate},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCAs,
	}, nil
}
