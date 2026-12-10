//go:build etcdintegration

package state

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
)

// TestEtcdSnapshotRestoreRecovery runs against the source cluster started by
// scripts/test-etcd-integration.ps1. It takes a real etcd snapshot, restores
// three new members with a different cluster token, and verifies the Atomik
// fence blocks access until explicit recovery acknowledgement.
func TestEtcdSnapshotRestoreRecovery(t *testing.T) {
	options := etcdIntegrationOptions(t)
	if len(options.Endpoints) < 3 {
		t.Fatal("snapshot recovery requires the three-member fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	source, err := OpenEtcd(ctx, options)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	if err := source.Ping(ctx); err != nil {
		t.Fatal(err)
	}

	work := os.Getenv("ATOMIK_ETCD_TEST_DATA_DIR")
	if work == "" {
		t.Fatal("ATOMIK_ETCD_TEST_DATA_DIR is required")
	}
	snapshot := filepath.Join(work, "recovery-snapshot.db")
	key, err := etcdKey(etcdIntegrationCollection(t), "snapshot-recovery-proof")
	if err != nil {
		t.Fatal(err)
	}
	markerKey := etcdMigrationMarkerKey()
	ready := etcdMigrationMarker{Version: 1, State: "ready", ClusterID: source.clusterID}
	markerRaw, _, markerExists, err := source.migrationGet(ctx, markerKey)
	if err != nil {
		t.Fatalf("read source migration marker: %v", err)
	}
	if markerExists {
		marker, err := decodeEtcdMigrationMarker(markerRaw)
		if err != nil || marker.State != "ready" || marker.ClusterID != source.clusterID {
			t.Fatalf("source marker=%+v err=%v; want ready marker for current cluster", marker, err)
		}
	} else if ok, err := source.migrationSetMarker(ctx, 0, false, ready); err != nil || !ok {
		t.Fatalf("mark source state ready: ok=%v err=%v", ok, err)
	}
	defer func() { etcdIntegrationCleanup(t, context.Background(), source, []string{key, markerKey}) }()
	if ok, err := source.Transact(ctx, EtcdTransaction{If: []clientv3.Cmp{clientv3.Compare(clientv3.Version(key), "=", 0)}, Then: []EtcdMutation{{Key: key, Value: []byte("snapshot-state-survived")}}}); err != nil || !ok {
		t.Fatalf("seed source recovery proof: ok=%v err=%v", ok, err)
	}

	certDir := filepath.Join(work, "certs")
	snapshotArgs := append([]string{"run", "--rm"}, dockerHostUserArgs()...)
	snapshotArgs = append(snapshotArgs, "--network", "atomik-etcd-integration_default", "-v", work+":/backup", "-v", certDir+":/tls:ro", "quay.io/coreos/etcd:v3.7.3", "/usr/local/bin/etcdctl", "--endpoints=https://etcd1:2379", "--cacert=/tls/ca.crt", "--cert=/tls/client.crt", "--key=/tls/client.key", "snapshot", "save", "/backup/recovery-snapshot.db")
	if _, err := docker(ctx, snapshotArgs...); err != nil {
		t.Fatalf("save etcd snapshot: %v", err)
	}

	clusterToken := "atomik-recovery-" + strings.ReplaceAll(etcdIntegrationCollection(t), "/", "-")
	memberNames := []string{"etcd1", "etcd2", "etcd3"}
	ports := []string{"23901", "23902", "23903"}
	for _, name := range memberNames {
		memberDir := filepath.Join(work, "restored", name)
		if err := os.MkdirAll(memberDir, 0o700); err != nil {
			t.Fatal(err)
		}
		args := append([]string{"run", "--rm"}, dockerHostUserArgs()...)
		args = append(args, "-v", snapshot+":/snapshot.db:ro", "-v", memberDir+":/restored", "quay.io/coreos/etcd:v3.7.3", "/usr/local/bin/etcdutl", "snapshot", "restore", "/snapshot.db", "--name", name, "--data-dir", "/restored", "--initial-cluster", "etcd1=https://etcd1:2380,etcd2=https://etcd2:2380,etcd3=https://etcd3:2380", "--initial-cluster-token", clusterToken, "--initial-advertise-peer-urls", "https://"+name+":2380", "--bump-revision", "1000000", "--mark-compacted")
		if _, err := docker(ctx, args...); err != nil {
			t.Fatalf("restore member %s from snapshot: %v", name, err)
		}
	}

	composeFile := filepath.Join(work, "restored-compose.yml")
	composeText := restoredComposeYAML(work, ports, clusterToken)
	if err := os.WriteFile(composeFile, []byte(composeText), 0o600); err != nil {
		t.Fatal(err)
	}
	project := "atomik-recovered-" + fmt.Sprintf("%x", time.Now().UnixNano())
	compose := func(args ...string) ([]byte, error) {
		base := []string{"compose", "--project-name", project, "-f", composeFile}
		return docker(ctx, append(base, args...)...)
	}
	defer func() { _, _ = compose("down", "--volumes", "--remove-orphans") }()
	if _, err := compose("up", "-d", "--wait", "--wait-timeout", "90"); err != nil {
		t.Fatalf("start restored three-member cluster: %v", err)
	}

	recoveredOpts := options
	recoveredOpts.Endpoints = []string{"https://localhost:" + ports[0], "https://localhost:" + ports[1], "https://localhost:" + ports[2]}
	recovered, err := OpenEtcd(ctx, recoveredOpts)
	if err != nil {
		t.Fatalf("connect to restored cluster: %v", err)
	}
	defer recovered.Close()
	if recovered.clusterID == source.clusterID {
		t.Fatal("restored cluster reused the source cluster identity")
	}
	if err := recovered.VerifyOperationalReadiness(ctx); !errors.Is(err, ErrEtcdClusterIdentityMismatch) {
		t.Fatalf("readiness before fence = %v, want cluster identity mismatch", err)
	}
	if _, _, _, err := recovered.Get(ctx, key); !errors.Is(err, ErrEtcdClusterIdentityMismatch) {
		t.Fatalf("normal read before fence = %v, want cluster identity mismatch", err)
	}

	markerRaw, _, exists, err := recovered.migrationGet(ctx, markerKey)
	if err != nil || !exists {
		t.Fatalf("read restored marker exists=%v err=%v", exists, err)
	}
	marker, err := decodeEtcdMigrationMarker(markerRaw)
	if err != nil || marker.ClusterID != source.clusterID {
		t.Fatalf("restored marker=%+v err=%v; want source identity", marker, err)
	}
	snapshotBytes, err := os.ReadFile(snapshot)
	if err != nil {
		t.Fatalf("read saved snapshot for digest: %v", err)
	}
	digest := sha256.Sum256(snapshotBytes)
	fence := EtcdRecoveryFence{RecoveryID: clusterToken, SourceClusterID: formatEtcdClusterID(source.clusterID), RestoredClusterID: recovered.ClusterIDHex(), SnapshotDigest: "sha256:" + hex.EncodeToString(digest[:]), CreatedAt: time.Now().UTC()}
	if err := recovered.InstallEtcdRecoveryFence(ctx, fence); err != nil {
		t.Fatalf("install recovery fence: %v", err)
	}
	if err := recovered.VerifyEtcdRecoveryFence(ctx, fence.RecoveryID); err != nil {
		t.Fatalf("verify recovery fence: %v", err)
	}
	if err := recovered.VerifyOperationalReadiness(ctx); !errors.Is(err, ErrEtcdRecoveryFenceActive) {
		t.Fatalf("readiness while fenced = %v, want active fence", err)
	}
	if _, _, _, err := recovered.Get(ctx, key); !errors.Is(err, ErrEtcdRecoveryFenceActive) {
		t.Fatalf("normal read while fenced = %v, want active fence", err)
	}
	if err := recovered.AcknowledgeEtcdRecovery(ctx, fence.RecoveryID, true, false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("acknowledgement without both operator checks = %v, want invalid", err)
	}
	if err := recovered.AcknowledgeEtcdRecovery(ctx, fence.RecoveryID, true, true); err != nil {
		t.Fatalf("acknowledge recovery: %v", err)
	}
	if err := recovered.VerifyOperationalReadiness(ctx); err != nil {
		t.Fatalf("readiness after acknowledgement: %v", err)
	}
	value, _, exists, err := recovered.Get(ctx, key)
	if err != nil || !exists || string(value) != "snapshot-state-survived" {
		t.Fatalf("recovered value=%q exists=%v err=%v", value, exists, err)
	}
}

func dockerHostUserArgs() []string {
	if runtime.GOOS != "linux" {
		return nil
	}
	current, err := user.Current()
	if err != nil {
		panic("resolve Docker integration runner identity: " + err.Error())
	}
	return []string{"--user", current.Uid + ":" + current.Gid}
}

func docker(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("docker %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

func dockerCompose(ctx context.Context, args ...string) ([]byte, error) {
	_, sourceFile, _, _ := runtime.Caller(0)
	composePath := filepath.Join(filepath.Dir(sourceFile), "..", "..", "testdata", "etcd", "docker-compose.yml")
	all := append([]string{"compose", "--project-name", "atomik-etcd-integration", "-f", composePath}, args...)
	return docker(ctx, all...)
}

func restoredComposeYAML(work string, ports []string, clusterToken string) string {
	var b strings.Builder
	b.WriteString("services:\n")
	for i, name := range []string{"etcd1", "etcd2", "etcd3"} {
		fmt.Fprintf(&b, "  %s:\n    image: quay.io/coreos/etcd:v3.7.3\n    command:\n      - /usr/local/bin/etcd\n      - --name=%s\n      - --data-dir=/etcd-data\n      - --listen-client-urls=https://0.0.0.0:2379\n      - --advertise-client-urls=https://%s:2379\n      - --listen-peer-urls=https://0.0.0.0:2380\n      - --initial-advertise-peer-urls=https://%s:2380\n      - --initial-cluster=etcd1=https://etcd1:2380,etcd2=https://etcd2:2380,etcd3=https://etcd3:2380\n      - --initial-cluster-token=%s\n      - --initial-cluster-state=new\n      - --cert-file=/tls/server.crt\n      - --key-file=/tls/server.key\n      - --trusted-ca-file=/tls/ca.crt\n      - --client-cert-auth=true\n      - --peer-cert-file=/tls/server.crt\n      - --peer-key-file=/tls/server.key\n      - --peer-trusted-ca-file=/tls/ca.crt\n      - --peer-client-cert-auth=true\n    ports:\n      - 127.0.0.1:%s:2379\n    volumes:\n      - '%s:/etcd-data'\n      - '%s:/tls:ro'\n    healthcheck:\n      test: [CMD, etcdctl, --endpoints=https://localhost:2379, --cacert=/tls/ca.crt, --cert=/tls/client.crt, --key=/tls/client.key, endpoint, health]\n      interval: 2s\n      timeout: 2s\n      retries: 30\n      start_period: 5s\n", name, name, name, name, clusterToken, ports[i], filepath.ToSlash(filepath.Join(work, "restored", name)), filepath.ToSlash(filepath.Join(work, "certs")))
	}
	return b.String()
}
