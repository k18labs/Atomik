package main

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/network"
)

func TestResolveAgentDataDirCreatesNodeScopedPrivateDirectory(t *testing.T) {
	base := t.TempDir()
	path, err := resolveAgentDataDir(filepath.Join(base, "state"), "node-a")
	if err != nil {
		t.Fatalf("resolveAgentDataDir(): %v", err)
	}
	if path != filepath.Join(base, "state") {
		t.Fatalf("agent data path=%q", path)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("agent data permissions=%04o", info.Mode().Perm())
	}
}

func TestResolveAgentDataDirRejectsSharedExistingDirectoryWithoutChangingIt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows permissions are controlled by ACLs")
	}
	path := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveAgentDataDir(path, "node-a"); err == nil {
		t.Fatal("resolveAgentDataDir() accepted a shared directory")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("existing directory permissions changed to %04o", info.Mode().Perm())
	}
}

func TestBuildLocalAgentHeartbeatReportsOnlyDetectedNativeCapacity(t *testing.T) {
	heartbeat, err := buildLocalAgentHeartbeat("linux", "arm64", 4, []byte("MemTotal: 2097152 kB\nMemAvailable: 1048576 kB\n"), "zone-a", false)
	if err != nil {
		t.Fatalf("buildLocalAgentHeartbeat(): %v", err)
	}
	if heartbeat.OS != "linux" || heartbeat.Architecture != "arm64" || heartbeat.Capacity.CPUMilli != 4000 || heartbeat.Capacity.MemoryBytes != 1<<30 || heartbeat.Capacity.PIDs <= 0 {
		t.Fatalf("heartbeat capacity=%#v", heartbeat)
	}
	if len(heartbeat.Runtimes) != 1 || heartbeat.Runtimes[0] != "native" || heartbeat.FailureDomain != "zone-a" || len(heartbeat.Capabilities.Isolation) != 1 || heartbeat.Capabilities.Isolation[0] != "trusted" || !heartbeat.Capabilities.SecretReferences {
		t.Fatalf("heartbeat capabilities=%#v", heartbeat)
	}
}

func TestBuildLocalAgentHeartbeatAdvertisesConfiguredSignatureCapability(t *testing.T) {
	heartbeat, err := buildLocalAgentHeartbeat("linux", "amd64", 2, []byte("MemAvailable: 100 kB\n"), "", true)
	if err != nil {
		t.Fatalf("buildLocalAgentHeartbeat(): %v", err)
	}
	if !heartbeat.Capabilities.ArtifactSignatureVerification {
		t.Fatal("heartbeat omitted supported signature verification")
	}
}

func TestBondProviderCapabilitiesFlowIntoHeartbeat(t *testing.T) {
	heartbeat, err := buildLocalAgentHeartbeat("linux", "amd64", 2, []byte("MemAvailable: 100 kB\n"), "", false)
	if err != nil {
		t.Fatal(err)
	}
	heartbeat = applyBondProviderCapabilities(heartbeat, network.ProviderCapabilities{ProviderVersion: network.SupportedBondProviderVersion, Protocols: []domain.BondProtocol{domain.BondTCP, domain.BondUDP}})
	providerFound := false
	for _, provider := range heartbeat.Capabilities.NetworkProviders {
		if provider == network.SupportedBondProviderVersion {
			providerFound = true
		}
	}
	if !heartbeat.Capabilities.BondEnforcement || !providerFound || len(heartbeat.Capabilities.BondProtocols) != 2 {
		t.Fatalf("Bond provider capability missing from heartbeat: %#v", heartbeat.Capabilities)
	}
}

func TestAgentSignatureTrustConfigurationFailsClosedWhenMissingOrEmpty(t *testing.T) {
	verifier, err := loadAgentSignatureVerifier("")
	if err != nil || verifier != nil {
		t.Fatalf("empty trust dir returned verifier=%v err=%v", verifier, err)
	}
	emptyDir := t.TempDir()
	verifier, err = loadAgentSignatureVerifier(emptyDir)
	if err != nil {
		t.Fatalf("load empty trust dir: %v", err)
	}
	if verifier == nil || verifier.Available() {
		t.Fatalf("missing/empty trust keys were advertised as available: verifier=%v", verifier)
	}
}

func TestBuildLocalAgentHeartbeatRejectsUnsupportedAndInvalidCapacity(t *testing.T) {
	for _, tc := range []struct {
		name, os, arch string
		cpus           int
		mem            string
	}{
		{"unsupported OS", "windows", "amd64", 4, "MemAvailable: 100 kB\n"},
		{"unsupported arch", "linux", "386", 4, "MemAvailable: 100 kB\n"},
		{"no CPUs", "linux", "amd64", 0, "MemAvailable: 100 kB\n"},
		{"missing memory", "linux", "amd64", 2, "MemTotal: 100 kB\n"},
		{"invalid memory", "linux", "amd64", 2, "MemAvailable: nope kB\n"},
		{"negative memory", "linux", "amd64", 2, "MemAvailable: -1 kB\n"},
		{"oversized failure domain", "linux", "amd64", 2, "MemAvailable: 100 kB\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			domain := ""
			if strings.Contains(tc.name, "oversized") {
				domain = strings.Repeat("z", 129)
			}
			if _, err := buildLocalAgentHeartbeat(tc.os, tc.arch, tc.cpus, []byte(tc.mem), domain, false); err == nil {
				t.Fatal("buildLocalAgentHeartbeat() succeeded with invalid host capacity")
			}
		})
	}
}
func TestRunAgentRequiresBondsSettingsBeforeConnecting(t *testing.T) {
	for _, tc := range []struct {
		name, field string
		flags       []string
	}{
		{"no settings", "underlay-address", nil},
		{"no listen port", "listen-port", []string{"--bond-underlay-address", "192.0.2.5"}},
		{"no allocation", "overlay-cidr", []string{"--bond-underlay-address", "192.0.2.5", "--bond-listen-port", "51820"}},
		{"no state directory", "state-dir", []string{"--bond-underlay-address", "192.0.2.5", "--bond-listen-port", "51820", "--bond-overlay-cidr", "10.18.0.0/24"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"--node-id", "node-a", "--enable-bonds", "--bond-workload-uid", "10001", "--bond-workload-gid", "10001"}
			err := runAgent(append(args, tc.flags...))
			if err == nil || !strings.Contains(err.Error(), "--bond-"+tc.field) {
				t.Fatalf("runAgent() error = %v, want missing %s", err, tc.field)
			}
		})
	}
}

func TestRunAgentDoesNotStartWithoutBondsProvider(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux Bond provider is unavailable on this platform")
	}
	if _, err := os.Stat("/proc/self/ns/net"); err != nil {
		t.Skip("Linux network namespaces are unavailable on this host")
	}
	path := filepath.Join(t.TempDir(), "network")
	args := []string{"--node-id", "node-a", "--enable-bonds", "--bond-underlay-address", "192.0.2.5", "--bond-listen-port", "51820", "--bond-overlay-cidr", "10.18.0.0/24", "--bond-state-dir", path, "--bond-workload-uid", "10001", "--bond-workload-gid", "10001", "--server", "https://127.0.0.1:9443", "--tls-cert", "client.crt", "--tls-key", "client.key", "--server-ca", "server-ca.pem"}
	err := runAgentWithNetworkProvider(args, func(network.Config) (network.Provider, error) { return nil, network.ErrUnavailable })
	if err == nil || !strings.Contains(err.Error(), "network provider unavailable") {
		t.Fatalf("runAgent() error = %v, want unavailable provider", err)
	}
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() {
		t.Fatalf("private state directory was not prepared: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("Bonds state directory permissions = %04o", info.Mode().Perm())
	}
}

func TestRunAgentPassesValidatedConfigToBondsProvider(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "bonds")
	wantConfig := network.Config{
		NodeID:          "node-a",
		UnderlayAddress: netip.MustParseAddr("192.0.2.9"),
		ListenPort:      51821,
		OverlayCIDR:     netip.MustParsePrefix("10.19.0.0/24"),
		StateDir:        stateDir,
	}
	wantErr := errors.New("network construction failed")
	calls := 0
	newProvider := func(gotConfig network.Config) (network.Provider, error) {
		calls++
		if gotConfig != wantConfig {
			t.Errorf("provider config = %+v, want %+v", gotConfig, wantConfig)
		}
		if info, err := os.Stat(gotConfig.StateDir); err != nil || !info.IsDir() {
			t.Errorf("state directory unavailable during provider construction: %v", err)
		}
		return nil, wantErr
	}
	err := runAgentWithNetworkProvider([]string{"--node-id", "node-a", "--enable-bonds",
		"--bond-underlay-address", "192.0.2.9", "--bond-listen-port", "51821",
		"--bond-overlay-cidr", "10.19.0.0/24", "--bond-state-dir", stateDir,
		"--bond-workload-uid", "10001", "--bond-workload-gid", "10001"}, newProvider)
	if !errors.Is(err, wantErr) || calls != 1 {
		t.Fatalf("runAgentWithNetworkProvider() error = %v, construction calls = %d, want %v and one call", err, calls, wantErr)
	}
}
