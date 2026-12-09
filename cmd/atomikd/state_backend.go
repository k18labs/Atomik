package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/k18labs/atomik/internal/state"
)

const (
	defaultEtcdMaxTxnOps   = 32
	defaultEtcdMaxTxnBytes = 64 << 10
)

func validateStateBackendOptions(backend, endpoints, caFile, certFile, keyFile string) error {
	configuredEtcd := strings.TrimSpace(endpoints) != "" || strings.TrimSpace(caFile) != "" || strings.TrimSpace(certFile) != "" || strings.TrimSpace(keyFile) != ""
	switch backend {
	case "sqlite":
		if configuredEtcd {
			return errors.New("etcd connection flags require --state-backend etcd")
		}
	case "etcd":
		if strings.TrimSpace(endpoints) == "" || strings.TrimSpace(caFile) == "" || strings.TrimSpace(certFile) == "" || strings.TrimSpace(keyFile) == "" {
			return errors.New("--state-backend etcd requires --etcd-endpoints, --etcd-ca, --etcd-client-cert, and --etcd-client-key")
		}
		seen := make(map[string]struct{})
		for _, endpoint := range strings.Split(endpoints, ",") {
			endpoint = strings.TrimSpace(endpoint)
			if endpoint == "" {
				return errors.New("--etcd-endpoints contains an empty endpoint")
			}
			if _, exists := seen[endpoint]; exists {
				return fmt.Errorf("--etcd-endpoints contains duplicate endpoint %q", endpoint)
			}
			seen[endpoint] = struct{}{}
		}
	default:
		return fmt.Errorf("unsupported --state-backend %q (supported: sqlite, etcd)", backend)
	}
	return nil
}

func openStateBackend(ctx context.Context, backend, sqlitePath, endpoints, caFile, certFile, keyFile string) (state.DaemonBackend, error) {
	if ctx == nil {
		return nil, errors.New("state backend context is required")
	}
	if err := validateStateBackendOptions(backend, endpoints, caFile, certFile, keyFile); err != nil {
		return nil, err
	}
	if backend == "sqlite" {
		return state.Open(sqlitePath)
	}
	tlsConfig, err := loadEtcdClientTLS(caFile, certFile, keyFile)
	if err != nil {
		return nil, err
	}
	endpointList := strings.Split(endpoints, ",")
	for i := range endpointList {
		endpointList[i] = strings.TrimSpace(endpointList[i])
	}
	etcdStore, err := state.OpenEtcd(ctx, state.EtcdOptions{
		Endpoints: endpointList, TLS: tlsConfig, DialTimeout: 5 * time.Second,
		MaxTxnOps: defaultEtcdMaxTxnOps, MaxTxnBytes: defaultEtcdMaxTxnBytes,
	})
	if err != nil {
		return nil, fmt.Errorf("open Etcd state backend: %w", err)
	}
	backendStore, err := state.NewEtcdAtomBackend(etcdStore)
	if err != nil {
		_ = etcdStore.Close()
		return nil, err
	}
	// OpenEtcd only proves endpoint reachability. A daemon must also require a
	// completed offline import and a cleared recovery fence before it may serve.
	if err := backendStore.Ping(ctx); err != nil {
		_ = backendStore.Close()
		return nil, fmt.Errorf("Etcd state backend is not operationally ready: %w", err)
	}
	return backendStore, nil
}

func loadEtcdClientTLS(caFile, certFile, keyFile string) (*tls.Config, error) {
	if strings.TrimSpace(caFile) == "" || strings.TrimSpace(certFile) == "" || strings.TrimSpace(keyFile) == "" {
		return nil, errors.New("Etcd mutual TLS requires a CA, client certificate, and client key")
	}
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load Etcd client certificate and key: %w", err)
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read Etcd CA bundle: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("Etcd CA bundle contains no valid certificates")
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{certificate}}, nil
}
