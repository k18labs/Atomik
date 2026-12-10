package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	agentruntime "github.com/k18labs/atomik/internal/agent"
	"github.com/k18labs/atomik/internal/artifact"
	"github.com/k18labs/atomik/internal/config"
	"github.com/k18labs/atomik/internal/network"
	"github.com/k18labs/atomik/internal/paths"
	"github.com/k18labs/atomik/internal/runtime/native"
	"github.com/k18labs/atomik/internal/sealverify"
	"github.com/k18labs/atomik/internal/secrets"
	"github.com/k18labs/atomik/internal/state"
)

type networkProviderFactory func(network.Config) (network.Provider, error)

func runAgent(args []string) error {
	return runAgentWithNetworkProvider(args, func(cfg network.Config) (network.Provider, error) {
		return newPlatformBondProvider(cfg)
	})
}

func runAgentWithNetworkProvider(args []string, newNetworkProvider networkProviderFactory) error {
	flags := flag.NewFlagSet("atomikd agent", flag.ContinueOnError)
	serverURL := flags.String("server", "", "HTTPS URL of the Atomik mTLS agent listener")
	nodeID := flags.String("node-id", "", "administrator-enrolled node ID")
	clientCert := flags.String("tls-cert", "", "agent client certificate")
	clientKey := flags.String("tls-key", "", "agent client private key")
	serverCA := flags.String("server-ca", "", "CA bundle used to verify the Atomik server")
	dataDir := flags.String("data-dir", "", "private node-local artifact and process recovery directory")
	signatureTrustDir := flags.String("signature-trust-dir", "", "optional operator-managed directory of trusted OpenSSH Ed25519 .pub keys for Seal signatures")
	interval := flags.Duration("heartbeat-interval", 10*time.Second, "node heartbeat interval (1s-5m)")
	failureDomain := flags.String("failure-domain", "", "optional scheduler failure-domain label")
	var networkOptions config.AgentNetworkOptions
	var provider network.Provider
	var bondCapabilities network.ProviderCapabilities
	flags.BoolVar(&networkOptions.Enabled, "enable-bonds", false, "enable the node-local Bonds network provider")
	flags.StringVar(&networkOptions.UnderlayAddress, "bond-underlay-address", "", "reachable IP address for the WireGuard tunnel")
	flags.IntVar(&networkOptions.ListenPort, "bond-listen-port", 0, "WireGuard UDP listen port")
	flags.StringVar(&networkOptions.OverlayCIDR, "bond-overlay-cidr", "", "overlay CIDR allocated to this node")
	flags.StringVar(&networkOptions.StateDir, "bond-state-dir", "", "absolute path to private Bonds provider state")
	flags.UintVar(&networkOptions.WorkloadUID, "bond-workload-uid", 0, "dedicated unprivileged UID for native Bond workloads")
	flags.UintVar(&networkOptions.WorkloadGID, "bond-workload-gid", 0, "dedicated unprivileged GID for native Bond workloads")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}
	if *interval < time.Second || *interval > 5*time.Minute {
		return fmt.Errorf("heartbeat-interval must be between 1s and 5m")
	}
	if !validAgentLabel(*nodeID, 128) {
		return errors.New("node-id must contain 1..128 lowercase letters, digits, '.', '_' or '-'")
	}
	networkConfig, err := networkOptions.Validate()
	if err != nil {
		return err
	}
	if networkOptions.Enabled {
		networkConfig.StateDir, err = resolveAgentDataDir(networkConfig.StateDir, *nodeID)
		if err != nil {
			return fmt.Errorf("--bond-state-dir: %w", err)
		}
		networkConfig.NodeID = *nodeID
		provider, err = newNetworkProvider(networkConfig)
		if err != nil {
			return fmt.Errorf("initialize Bonds: %w", err)
		}
		bondCapabilities, err = provider.Capabilities(context.Background())
		if err != nil || bondCapabilities.ProviderVersion != network.SupportedBondProviderVersion {
			return fmt.Errorf("initialize Bonds capabilities: %w", errors.Join(err, network.ErrUnavailable))
		}
	}
	if provider != nil {
		defer func() {
			if closer, ok := provider.(interface{ Close() error }); ok {
				_ = closer.Close()
			}
		}()
	}
	if err := validateAgentListenerOptions("configured", *clientCert, *clientKey, *serverCA); err != nil {
		return err
	}
	client, err := agentruntime.NewClient(*serverURL, *clientCert, *clientKey, *serverCA)
	if err != nil {
		return err
	}
	signatureVerifier, err := loadAgentSignatureVerifier(*signatureTrustDir)
	if err != nil {
		return err
	}
	agentDir, err := resolveAgentDataDir(*dataDir, *nodeID)
	if err != nil {
		return err
	}
	artifacts, err := artifact.Open(filepath.Join(agentDir, "artifacts"))
	if err != nil {
		return err
	}
	secretStore, err := secrets.Open(filepath.Join(agentDir, "secrets"))
	if err != nil {
		return err
	}
	nativeRuntime := native.New(native.WithRecoveryFile(filepath.Join(agentDir, "processes.json")), native.WithArtifactSignatureVerifier(signatureVerifier))
	runtimeCapabilities, err := nativeRuntime.Capabilities(context.Background())
	if err != nil {
		_ = nativeRuntime.Close()
		return fmt.Errorf("read native runtime capabilities: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	worker, err := agentruntime.NewAssignmentWorkerWithStopJournal(ctx, *nodeID, client, nativeRuntime, artifacts, filepath.Join(agentDir, "stop-confirmations.json"), secretStore)
	if err != nil {
		_ = nativeRuntime.Close()
		return err
	}
	if networkOptions.Enabled {
		if err := worker.ConfigureBonds(provider, client, uint32(networkOptions.WorkloadUID), uint32(networkOptions.WorkloadGID)); err != nil {
			_ = nativeRuntime.Close()
			return err
		}
		publicKey, err := provider.PublicKey()
		if err != nil {
			_ = nativeRuntime.Close()
			return fmt.Errorf("load Bonds public key: %w", err)
		}
		existing, overlayErr := client.BondNodeOverlay(ctx, *nodeID)
		expectedVersion := int64(0)
		if overlayErr == nil {
			expectedVersion = existing.Version
		} else if !errors.Is(overlayErr, agentruntime.ErrBondNodeOverlayNotFound) {
			_ = nativeRuntime.Close()
			return fmt.Errorf("read existing Bonds node overlay: %w", overlayErr)
		}
		overlay := state.NodeOverlay{NodeID: *nodeID, UnderlayAddress: networkConfig.UnderlayAddress, ListenPort: networkConfig.ListenPort, OverlayCIDR: networkConfig.OverlayCIDR, PublicKey: publicKey}
		if _, err := client.PublishNodeOverlay(ctx, *nodeID, expectedVersion, overlay); err != nil {
			_ = nativeRuntime.Close()
			return fmt.Errorf("publish Bonds node overlay: %w", err)
		}
	}
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	reconcileTicker := time.NewTicker(5 * time.Second)
	defer reconcileTicker.Stop()
	refreshHeartbeat := func() {
		heartbeat, heartbeatErr := localAgentHeartbeat(*failureDomain, runtimeCapabilities.VerifySignatures)
		if heartbeatErr != nil {
			slog.Warn("agent capacity refresh failed", "node_id", *nodeID, "error", heartbeatErr)
		} else if networkOptions.Enabled {
			heartbeat = applyBondProviderCapabilities(heartbeat, bondCapabilities)
			if err := client.SendHeartbeat(ctx, *nodeID, heartbeat); err != nil {
				slog.Warn("agent heartbeat failed", "node_id", *nodeID, "error", err)
			} else {
				slog.Debug("agent heartbeat accepted", "node_id", *nodeID)
			}
		} else if err := client.SendHeartbeat(ctx, *nodeID, heartbeat); err != nil {
			slog.Warn("agent heartbeat failed", "node_id", *nodeID, "error", err)
		} else {
			slog.Debug("agent heartbeat accepted", "node_id", *nodeID)
		}
	}
	refreshAssignments := func() {
		if err := worker.Reconcile(ctx); err != nil && !errors.Is(err, context.Canceled) {
			slog.Warn("agent assignment reconciliation failed", "node_id", *nodeID, "error", err)
		}
	}
	refreshHeartbeat()
	refreshAssignments()
	for {
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			stopErr := worker.StopAll(shutdownCtx)
			cancel()
			return errors.Join(stopErr, nativeRuntime.Close())
		case <-ticker.C:
			refreshHeartbeat()
		case <-reconcileTicker.C:
			refreshAssignments()
		}
	}
}

func applyBondProviderCapabilities(heartbeat state.NodeHeartbeat, capabilities network.ProviderCapabilities) state.NodeHeartbeat {
	if capabilities.ProviderVersion != network.SupportedBondProviderVersion {
		return heartbeat
	}
	heartbeat.Capabilities.BondEnforcement = true
	for _, protocol := range capabilities.Protocols {
		heartbeat.Capabilities.BondProtocols = append(heartbeat.Capabilities.BondProtocols, string(protocol))
	}
	heartbeat.Capabilities.NetworkProviders = append(heartbeat.Capabilities.NetworkProviders, capabilities.ProviderVersion)
	return heartbeat
}

func resolveAgentDataDir(path, nodeID string) (string, error) {
	if path == "" {
		base, err := paths.DefaultDataDir()
		if err != nil {
			return "", err
		}
		path = filepath.Join(base, "agents", nodeID)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve agent data directory: %w", err)
	}
	created := false
	if _, err := os.Lstat(abs); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(abs, 0o700); err != nil {
			return "", fmt.Errorf("create agent data directory: %w", err)
		}
		created = true
	} else if err != nil {
		return "", fmt.Errorf("inspect agent data directory: %w", err)
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return "", fmt.Errorf("inspect agent data directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", errors.New("agent data directory must be a real directory")
	}
	if runtime.GOOS != "windows" {
		if created {
			if err := os.Chmod(abs, 0o700); err != nil {
				return "", fmt.Errorf("secure agent data directory: %w", err)
			}
		} else if info.Mode().Perm()&0o077 != 0 {
			return "", errors.New("agent data directory permissions are too broad; require mode 0700 or stricter")
		}
	}
	return abs, nil
}

func loadAgentSignatureVerifier(trustDir string) (*sealverify.Verifier, error) {
	if strings.TrimSpace(trustDir) == "" {
		return nil, nil
	}
	verifier, err := sealverify.LoadTrustDirectory(trustDir)
	if err != nil {
		return nil, fmt.Errorf("load agent artifact signature trust keys: %w", err)
	}
	if !verifier.Available() {
		slog.Warn("agent signature trust directory contains no keys; signed workload execution remains disabled")
	}
	return verifier, nil
}

func localAgentHeartbeat(failureDomain string, signatureVerification bool) (state.NodeHeartbeat, error) {
	memInfo, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return state.NodeHeartbeat{}, fmt.Errorf("read Linux memory capacity: %w", err)
	}
	return buildLocalAgentHeartbeat(runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), memInfo, failureDomain, signatureVerification)
}

func buildLocalAgentHeartbeat(osName, architecture string, cpuCount int, memInfo []byte, failureDomain string, signatureVerification bool) (state.NodeHeartbeat, error) {
	if osName != "linux" || (architecture != "amd64" && architecture != "arm64") {
		return state.NodeHeartbeat{}, fmt.Errorf("agent workload execution supports Linux amd64 and arm64 only")
	}
	if cpuCount < 1 || int64(cpuCount) > 1_000_000 {
		return state.NodeHeartbeat{}, fmt.Errorf("invalid local CPU capacity")
	}
	if failureDomain != "" && !validAgentLabel(failureDomain, 128) {
		return state.NodeHeartbeat{}, fmt.Errorf("failure-domain must be a bounded lowercase label")
	}
	memory, err := parseAgentAvailableMemory(memInfo)
	if err != nil {
		return state.NodeHeartbeat{}, err
	}
	return state.NodeHeartbeat{
		OS: osName, Architecture: architecture,
		Capacity: state.NodeCapacity{CPUMilli: int64(cpuCount) * 1000, MemoryBytes: memory, PIDs: 4096},
		Runtimes: []string{"native"}, FailureDomain: failureDomain,
		Capabilities: state.NodeCapabilities{Isolation: []string{"trusted"}, SecretReferences: true, ArtifactSignatureVerification: signatureVerification},
	}, nil
}

func parseAgentAvailableMemory(memInfo []byte) (int64, error) {
	for _, line := range strings.Split(string(memInfo), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "MemAvailable:" || fields[2] != "kB" {
			continue
		}
		kib, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || kib <= 0 || kib > (1<<60)/1024 {
			return 0, fmt.Errorf("invalid MemAvailable in /proc/meminfo")
		}
		return kib * 1024, nil
	}
	return 0, fmt.Errorf("MemAvailable is missing from /proc/meminfo")
}

func validAgentLabel(value string, max int) bool {
	if len(value) == 0 || len(value) > max || value != strings.ToLower(value) || !(value[0] >= 'a' && value[0] <= 'z' || value[0] >= '0' && value[0] <= '9') {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("._-", c)) {
			return false
		}
	}
	return true
}
