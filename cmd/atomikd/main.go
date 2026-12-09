// atomikd runs the local Atomik management API.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/k18labs/atomik/internal/admission"
	"github.com/k18labs/atomik/internal/agent"
	"github.com/k18labs/atomik/internal/api"
	"github.com/k18labs/atomik/internal/auth"
	"github.com/k18labs/atomik/internal/controller"
	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/logstore"
	"github.com/k18labs/atomik/internal/observability"
	"github.com/k18labs/atomik/internal/paths"
	"github.com/k18labs/atomik/internal/runtime/adapter"
	"github.com/k18labs/atomik/internal/runtime/native"
	"github.com/k18labs/atomik/internal/runtime/oci"
	"github.com/k18labs/atomik/internal/runtime/wasm"
	"github.com/k18labs/atomik/internal/sealverify"
	"github.com/k18labs/atomik/internal/secrets"
)

var version = "dev"

const (
	defaultWorkloadLogFileBytes  int64 = 16 << 10
	defaultWorkloadLogRotations        = 1
	defaultWorkloadLogTotalBytes int64 = 64 << 20
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		slog.Error("atomikd stopped", "error", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) > 0 && args[0] == "version" {
		fmt.Printf("atomikd %s\n", version)
		return nil
	}
	mode := "standalone"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		mode, args = args[0], args[1:]
	}
	if mode == "agent" {
		return runAgent(args)
	}
	if mode != "standalone" && mode != "server" {
		return fmt.Errorf("mode %q is not available; supported modes: standalone, server, agent", mode)
	}
	flags := flag.NewFlagSet("atomikd "+mode, flag.ContinueOnError)
	dataDirDefault, err := defaultDataDir()
	if err != nil {
		return err
	}
	dataDir := flags.String("data-dir", dataDirDefault, "private directory for local state and credentials")
	stateBackendName := flags.String("state-backend", "sqlite", "desired-state backend: sqlite or etcd")
	etcdEndpoints := flags.String("etcd-endpoints", "", "comma-separated HTTPS Etcd endpoints (required with --state-backend etcd)")
	etcdCAFile := flags.String("etcd-ca", "", "CA bundle for verifying Etcd server certificates")
	etcdClientCert := flags.String("etcd-client-cert", "", "client certificate for Etcd mutual TLS")
	etcdClientKey := flags.String("etcd-client-key", "", "client private key for Etcd mutual TLS")
	signatureTrustDir := flags.String("signature-trust-dir", "", "operator-managed directory of trusted OpenSSH Ed25519 .pub keys for Seal signatures")
	ociEngine := flags.String("oci-engine", "", "enable OCI workloads using this Docker or Podman CLI executable")
	volumeRoot := flags.String("volume-root", "", "private existing Linux directory for standalone OCI persistent volume claims")
	listen := flags.String("listen", "127.0.0.1:7681", "local management API address (loopback only)")
	agentListen := flags.String("agent-listen", "", "optional mTLS agent heartbeat listener address")
	agentServerCert := flags.String("agent-tls-cert", "", "server certificate for the mTLS agent listener")
	agentServerKey := flags.String("agent-tls-key", "", "private key for the mTLS agent listener")
	agentClientCA := flags.String("agent-client-ca", "", "CA bundle used to verify agent client certificates")
	logLimit := flags.Int("log-limit-bytes", native.DefaultLogLimitBytes, "maximum in-memory stdout and stderr tail bytes per process stream (1-65536)")
	logFileBytes := flags.Int64("log-file-bytes", defaultWorkloadLogFileBytes, "maximum bytes in each active and rotated stdout/stderr log file")
	logRotations := flags.Int("log-rotations", defaultWorkloadLogRotations, "number of rotated files retained per stdout/stderr stream")
	logTotalBytes := flags.Int64("log-retention-bytes", defaultWorkloadLogTotalBytes, "aggregate disk quota for retained workload logs")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}
	if err := validateStateBackendOptions(*stateBackendName, *etcdEndpoints, *etcdCAFile, *etcdClientCert, *etcdClientKey); err != nil {
		return err
	}
	if strings.TrimSpace(*volumeRoot) != "" && strings.TrimSpace(*ociEngine) == "" {
		return errors.New("--volume-root requires --oci-engine")
	}
	if err := validateAgentListenerOptions(*agentListen, *agentServerCert, *agentServerKey, *agentClientCA); err != nil {
		return err
	}
	if err := validateLogLimit(*logLimit); err != nil {
		return err
	}
	logOptions, err := workloadLogOptions(*logFileBytes, *logRotations, *logTotalBytes)
	if err != nil {
		return err
	}
	if !isLoopbackAddress(*listen) {
		return errors.New("the management API only accepts loopback addresses; expose node heartbeats through --agent-listen with mutual TLS")
	}
	if err := os.MkdirAll(*dataDir, 0700); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}
	if err := os.Chmod(*dataDir, 0700); err != nil && runtimeIsUnix() {
		return fmt.Errorf("secure data directory: %w", err)
	}
	secretStore, err := secrets.Open(filepath.Join(*dataDir, "secrets"))
	if err != nil {
		return err
	}
	dataDirLock, err := paths.AcquireDataDirLock(*dataDir)
	if err != nil {
		return err
	}
	defer dataDirLock.Close()
	logStore, err := logstore.Open(filepath.Join(*dataDir, "logs"), logOptions)
	if err != nil {
		return err
	}
	defer logStore.Close()
	credentials, err := auth.Open(filepath.Join(*dataDir, "credentials.json"))
	if err != nil {
		return err
	}
	if len(credentials.List()) == 0 {
		return errors.New("no local operator credential exists; run `atomik init` first")
	}
	stateOpenCtx, stateOpenCancel := context.WithTimeout(context.Background(), 10*time.Second)
	store, err := openStateBackend(stateOpenCtx, *stateBackendName, filepath.Join(*dataDir, "atomik.db"), *etcdEndpoints, *etcdCAFile, *etcdClientCert, *etcdClientKey)
	stateOpenCancel()
	if err != nil {
		return err
	}
	defer store.Close()
	var signatureVerifier *sealverify.Verifier
	if strings.TrimSpace(*signatureTrustDir) != "" {
		signatureVerifier, err = sealverify.LoadTrustDirectory(*signatureTrustDir)
		if err != nil {
			return fmt.Errorf("load artifact signature trust keys: %w", err)
		}
		if !signatureVerifier.Available() {
			slog.Warn("artifact signature verification is configured without trusted keys")
		}
	}

	var agentListener net.Listener
	var agentServer *http.Server
	if *agentListen != "" {
		tlsConfig, err := loadAgentTLSConfig(*agentServerCert, *agentServerKey, *agentClientCA)
		if err != nil {
			return err
		}
		plainListener, err := net.Listen("tcp", *agentListen)
		if err != nil {
			return fmt.Errorf("listen on mTLS agent address: %w", err)
		}
		agentListener = tls.NewListener(plainListener, tlsConfig)
		defer agentListener.Close()
		agentServer = &http.Server{
			Addr: *agentListen, Handler: agent.NewHandler(store),
			ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
			WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second,
			MaxHeaderBytes: 64 << 10,
		}
	}

	nativeRuntime := native.New(
		native.WithLogLimit(*logLimit),
		native.WithLogStore(logStore),
		native.WithCgroupRoot(os.Getenv("ATOMIK_CGROUP_ROOT")),
		native.WithRecoveryFile(filepath.Join(*dataDir, "processes.json")),
		native.WithArtifactSignatureVerifier(signatureVerifier),
	)
	var ociRuntime *oci.Runtime
	capabilities := admission.NativeCapabilities()
	if signatureVerifier != nil && signatureVerifier.Available() {
		capabilities.ArtifactSignatureVerifier = true
		nativeCaps := capabilities.Runtimes[domain.RuntimeNative]
		nativeCaps.VerifySignatures = true
		capabilities = admission.WithRuntimeCapabilities(capabilities, domain.RuntimeNative, nativeCaps)
	}
	if *ociEngine != "" {
		ociRuntime, err = oci.NewWithEngineRecoveryAndVolumeRoot(*ociEngine, filepath.Join(*dataDir, "containers.json"), *volumeRoot)
		if err != nil {
			return errors.Join(fmt.Errorf("initialize OCI runtime: %w", err), nativeRuntime.Close(), logStore.Close())
		}
		if err := ociRuntime.VerifyAvailable(context.Background()); err != nil {
			return errors.Join(err, ociRuntime.Close(), nativeRuntime.Close(), logStore.Close())
		}
		ociCaps, err := ociRuntime.Capabilities(context.Background())
		if err != nil {
			return errors.Join(err, ociRuntime.Close(), nativeRuntime.Close(), logStore.Close())
		}
		capabilities = admission.WithRuntimeCapabilities(capabilities, ociCaps.Runtime, admission.RuntimeCapabilities{
			Available: true,
			IsolationClasses: map[domain.IsolationClass]bool{
				domain.IsolationTrusted:    true,
				domain.IsolationRestricted: true,
			},
			EnforcesCPU: ociCaps.EnforcesCPU, EnforcesMemory: ociCaps.EnforcesMemory, EnforcesPIDs: ociCaps.EnforcesPIDs,
			HealthChecks: map[string]bool{"process": true}, SupportsLocalVolumes: ociCaps.SupportsLocalVolumes,
		})
	}
	wasmRuntime, err := wasm.New(wasm.WithArtifactSignatureVerifier(signatureVerifier))
	if err != nil {
		return errors.Join(fmt.Errorf("initialize WASI runtime: %w", err), nativeRuntime.Close(), closeOCIRuntime(ociRuntime), logStore.Close())
	}
	wasmCaps := admission.WASMRuntimeCapabilities()
	if signatureVerifier != nil && signatureVerifier.Available() {
		wasmCaps.VerifySignatures = true
		capabilities.ArtifactSignatureVerifier = true
	}
	capabilities = admission.WithRuntimeCapabilities(capabilities, domain.RuntimeWASM, wasmCaps)
	executionRuntime, err := adapter.New(nativeRuntime, ociRuntime, wasmRuntime)
	if err != nil {
		return errors.Join(err, nativeRuntime.Close(), closeOCIRuntime(ociRuntime), wasmRuntime.Close(), logStore.Close())
	}
	metrics := observability.NewMetrics()
	reconciler := controller.New(store, executionRuntime, controller.WithMetrics(metrics), controller.WithSecretResolver(secretStore))
	// Bind first so a second daemon cannot adopt workloads and then stop them
	// when it discovers the management address is already in use.
	listener, err := listenAndReconcile(*listen, func() error {
		// Complete recovery and log-retention protection before accepting mutations.
		if err := reconciler.ReconcileOnce(context.Background()); err != nil {
			slog.Warn("initial reconciliation had errors", "error", err)
		}
		return nil
	})
	if err != nil {
		return errors.Join(fmt.Errorf("listen or initial reconciliation: %w", err), executionRuntime.Close(), logStore.Close())
	}
	defer listener.Close()
	server := &http.Server{
		Addr:              listener.Addr().String(),
		Handler:           api.NewWithCapabilities(store, credentials, metrics, capabilities, reconciler).Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	controllerDone := make(chan error, 1)
	go func() { controllerDone <- reconciler.Run(ctx) }()
	type serveResult struct {
		name string
		err  error
	}
	errCh := make(chan serveResult, 2)
	go func() {
		slog.Info("local API listening", "address", listener.Addr().String(), "mode", mode)
		errCh <- serveResult{name: "local API", err: server.Serve(listener)}
	}()
	if agentServer != nil {
		go func() {
			slog.Info("mTLS agent API listening", "address", agentListener.Addr().String(), "mode", mode)
			errCh <- serveResult{name: "agent API", err: agentServer.Serve(agentListener)}
		}()
	}
	select {
	case result := <-errCh:
		stop()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		shutdownErr := shutdownServers(shutdownCtx, server, agentServer)
		cancel()
		controllerErr := <-controllerDone
		runtimeErr := executionRuntime.Close()
		logErr := logStore.Close()
		if errors.Is(result.err, http.ErrServerClosed) {
			result.err = nil
		} else if result.err != nil {
			result.err = fmt.Errorf("serve %s: %w", result.name, result.err)
		}
		return errors.Join(result.err, shutdownErr, controllerErr, runtimeErr, logErr)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		shutdownErr := shutdownServers(shutdownCtx, server, agentServer)
		cancel()
		stop()
		controllerErr := <-controllerDone
		runtimeErr := executionRuntime.Close()
		logErr := logStore.Close()
		if shutdownErr != nil {
			shutdownErr = fmt.Errorf("graceful API shutdown: %w", shutdownErr)
		}
		result := <-errCh
		if errors.Is(result.err, http.ErrServerClosed) {
			result.err = nil
		} else if result.err != nil {
			result.err = fmt.Errorf("serve %s: %w", result.name, result.err)
		}
		return errors.Join(shutdownErr, result.err, controllerErr, runtimeErr, logErr)
	}
}

func shutdownServers(ctx context.Context, servers ...*http.Server) error {
	var errs []error
	for _, server := range servers {
		if server == nil {
			continue
		}
		if err := server.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func closeOCIRuntime(runtime *oci.Runtime) error {
	if runtime == nil {
		return nil
	}
	return runtime.Close()
}

func defaultDataDir() (string, error) {
	return paths.DefaultDataDir()
}

func isLoopbackAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func listenAndReconcile(address string, reconcile func() error) (net.Listener, error) {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, fmt.Errorf("listen on local API: %w", err)
	}
	if err := reconcile(); err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("initial reconciliation: %w", err)
	}
	return listener, nil
}

func runtimeIsUnix() bool { return os.PathSeparator == '/' }

func validateLogLimit(bytes int) error {
	if bytes < 1 || bytes > native.MaxLogLimitBytes {
		return fmt.Errorf("log-limit-bytes must be between 1 and %d", native.MaxLogLimitBytes)
	}
	return nil
}

func workloadLogOptions(fileBytes int64, rotations int, totalBytes int64) (logstore.Options, error) {
	const (
		maxFileBytes  = int64(64 << 20)
		maxRotations  = 16
		maxTotalBytes = int64(1 << 30)
	)
	options := logstore.Options{
		MaxFileBytes: fileBytes, Rotations: rotations, TotalBytes: totalBytes,
		MaxActiveHandles: controller.DefaultMaxProcesses,
	}
	if fileBytes < 1 || fileBytes > maxFileBytes {
		return logstore.Options{}, fmt.Errorf("log-file-bytes must be between 1 and %d", maxFileBytes)
	}
	if rotations < 0 || rotations > maxRotations {
		return logstore.Options{}, fmt.Errorf("log-rotations must be between 0 and %d", maxRotations)
	}
	if totalBytes < 1 || totalBytes > maxTotalBytes {
		return logstore.Options{}, fmt.Errorf("log-retention-bytes must be between 1 and %d", maxTotalBytes)
	}
	perHandle := fileBytes * int64(rotations+1) * 2
	minimum := perHandle * int64(controller.DefaultMaxProcesses)
	if totalBytes < minimum {
		return logstore.Options{}, fmt.Errorf("log-retention-bytes must be at least %d to cover %d active processes", minimum, controller.DefaultMaxProcesses)
	}
	return options, nil
}
