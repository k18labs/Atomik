package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateStateBackendOptions(t *testing.T) {
	validEtcd := []string{"https://etcd-a:2379, https://etcd-b:2379", "ca.pem", "client.crt", "client.key"}
	tests := []struct {
		name    string
		backend string
		args    []string
		wantErr string
	}{
		{name: "sqlite default", backend: "sqlite"},
		{name: "etcd requires all TLS settings", backend: "etcd", wantErr: "requires --etcd-endpoints"},
		{name: "etcd with endpoints and mutual TLS", backend: "etcd", args: validEtcd},
		{name: "sqlite rejects Etcd settings", backend: "sqlite", args: validEtcd, wantErr: "require --state-backend etcd"},
		{name: "unknown backend", backend: "postgres", wantErr: "unsupported --state-backend"},
		{name: "empty endpoint item", backend: "etcd", args: []string{"https://etcd-a:2379,,https://etcd-b:2379", "ca.pem", "client.crt", "client.key"}, wantErr: "empty endpoint"},
		{name: "duplicate endpoint", backend: "etcd", args: []string{"https://etcd-a:2379,https://etcd-a:2379", "ca.pem", "client.crt", "client.key"}, wantErr: "duplicate endpoint"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			args := append([]string(nil), test.args...)
			for len(args) < 4 {
				args = append(args, "")
			}
			err := validateStateBackendOptions(test.backend, args[0], args[1], args[2], args[3])
			if test.wantErr == "" {
				if err != nil {
					t.Fatalf("validateStateBackendOptions() error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("validateStateBackendOptions() error = %v, want it to contain %q", err, test.wantErr)
			}
		})
	}
}

func TestOpenStateBackendSQLiteDefault(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "atomik.db")
	store, err := openStateBackend(context.Background(), "sqlite", storePath, "", "", "", "")
	if err != nil {
		t.Fatalf("openStateBackend(sqlite): %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.Ping(context.Background()); err != nil {
		t.Fatalf("SQLite backend Ping(): %v", err)
	}
}

func TestOpenStateBackendEtcdRequiresMutualTLSFiles(t *testing.T) {
	_, err := openStateBackend(context.Background(), "etcd", "unused.db", "https://etcd.example:2379", "missing-ca.pem", "missing-client.crt", "missing-client.key")
	if err == nil || !strings.Contains(err.Error(), "load Etcd client certificate") {
		t.Fatalf("openStateBackend(etcd) error = %v, want missing client certificate error", err)
	}
}
