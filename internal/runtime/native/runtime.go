// Package native supervises explicitly trusted host processes. It is not a
// sandbox: a native workload has the privileges of the Atomik agent account.
package native

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/k18labs/atomik/internal/cgroup"
	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/logstore"
	"github.com/k18labs/atomik/internal/network"
	"github.com/k18labs/atomik/internal/sealverify"
)

// Retain a bounded tail for each stream. At the controller's 512-process
// ceiling this limits in-memory log storage to 64 MiB.
const (
	DefaultLogLimitBytes = 64 << 10
	MaxLogLimitBytes     = 64 << 10
)

var runtimeIdentityCounter atomic.Uint64

var (
	ErrClosed            = errors.New("native runtime is closed")
	ErrUnsupportedPolicy = errors.New("native runtime cannot enforce the requested security policy")
	ErrUnknownHandle     = errors.New("unknown native process handle")
	ErrLaunchUnconfirmed = errors.New("native runtime could not confirm the failed launch exited")
)

type Option func(*Runtime)

// WithArtifactSignatureVerifier configures verification against the local
// operator-managed Seal trust bundle.
func WithArtifactSignatureVerifier(verifier *sealverify.Verifier) Option {
	return func(r *Runtime) { r.signatureVerifier = verifier }
}

// WithLogLimit changes the maximum retained bytes for each process stream.
// Values below one byte are ignored.
func WithLogLimit(bytes int) Option {
	return func(r *Runtime) {
		if bytes > 0 && bytes <= MaxLogLimitBytes {
			r.logLimit = bytes
		}
	}
}

type Capabilities struct {
	Runtime              domain.RuntimeKind `json:"runtime"`
	TrustModel           string             `json:"trust_model"`
	VerifySignatures     bool               `json:"verify_signatures"`
	Sandbox              bool               `json:"sandbox"`
	EnforcesCPU          bool               `json:"enforces_cpu"`
	EnforcesMemory       bool               `json:"enforces_memory"`
	EnforcesPIDs         bool               `json:"enforces_pids"`
	EnforcesNetworkBonds bool               `json:"enforces_network_bonds"`
	SupportsHealth       bool               `json:"supports_health_checks"`
	SupportsLogCapture   bool               `json:"supports_log_capture"`
	LogLimitBytes        int                `json:"log_limit_bytes"`
}

// Prepared is an opaque, validated launch request. Use Prepare rather than
// constructing one directly so unsupported mandatory policies are rejected.
type Prepared struct {
	runtimeID  string
	spec       domain.AtomSpec
	executable string
	network    bool
}

// NetworkLaunch supplies verified provider descriptors and operator-selected
// workload credentials. The credentials must be distinct from the agent's.
type NetworkLaunch struct {
	Target   network.NetworkLaunch
	Evidence network.Evidence
	UID      uint32
	GID      uint32
}

// Handle identifies a process owned by a Runtime. It is not a PID credential.
type Handle struct {
	ID string `json:"id"`
}

type ProcessState string

const (
	ProcessRunning ProcessState = "running"
	ProcessExited  ProcessState = "exited"
)

type ProcessStatus struct {
	ID         string       `json:"id"`
	PID        int          `json:"pid"`
	State      ProcessState `json:"state"`
	ExitCode   *int         `json:"exit_code,omitempty"`
	StartedAt  time.Time    `json:"started_at"`
	FinishedAt time.Time    `json:"finished_at,omitempty"`
	Error      string       `json:"error,omitempty"`
}

type LogOutput struct {
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
	Limit  int    `json:"limit_bytes_per_stream"`
}

type Runtime struct {
	mu                sync.RWMutex
	processes         map[string]*processRecord
	logLimit          int
	identity          string
	cgroupRoot        string
	cgroupAvailable   bool
	recoveryFile      string
	recoveryLoaded    bool
	recovery          map[string]recoveryEntry
	logStore          *logstore.Store
	logStoreProtected bool
	signatureVerifier *sealverify.Verifier
	closed            bool
	ctx               context.Context
	cancel            context.CancelFunc
}

type processRecord struct {
	cmd            *exec.Cmd
	stdout         *ringBuffer
	stderr         *ringBuffer
	stdoutRedactor *redactingWriter
	stderrRedactor *redactingWriter
	startedAt      time.Time
	finishedAt     time.Time
	exitCode       *int
	waitErr        error
	done           chan struct{}
	cgroup         *cgroup.Group
	pid            int
	startTicks     uint64
	token          string
	owner          WorkloadIdentity
	recovered      bool
	identityError  string
	pidfd          int
	network        *networkRecovery
}

// WorkloadIdentity ties a process to one desired atom generation and replica.
// It is persisted with a random child environment marker before launch so a
// daemon restart can find a process even if it crashes before recording its PID.
type WorkloadIdentity struct {
	AtomID       string `json:"atom_id"`
	Generation   int64  `json:"generation"`
	Replica      int    `json:"replica"`
	AssignmentID string `json:"assignment_id,omitempty"`
	FencingEpoch int64  `json:"fencing_epoch,omitempty"`
}

type RecoveredProcess struct {
	Owner           WorkloadIdentity  `json:"owner"`
	Handle          Handle            `json:"handle"`
	Status          ProcessStatus     `json:"status"`
	Unknown         string            `json:"unknown,omitempty"`
	NetworkEvidence *network.Evidence `json:"network_evidence,omitempty"`
}

type networkRecovery struct {
	Evidence        network.Evidence `json:"evidence"`
	NamespaceDevice uint64           `json:"namespace_device"`
	UID             uint32           `json:"uid"`
	GID             uint32           `json:"gid"`
}

type recoveryEntry struct {
	Owner      WorkloadIdentity `json:"owner"`
	HandleID   string           `json:"handle_id"`
	Token      string           `json:"token"`
	Executable string           `json:"executable"`
	Device     uint64           `json:"device"`
	Inode      uint64           `json:"inode"`
	PID        int              `json:"pid,omitempty"`
	StartTicks uint64           `json:"start_ticks,omitempty"`
	StartedAt  time.Time        `json:"started_at"`
	Cgroup     bool             `json:"cgroup,omitempty"`
	Network    *networkRecovery `json:"network,omitempty"`
}

type recoveryFile struct {
	Version int             `json:"version"`
	Entries []recoveryEntry `json:"entries"`
}

// WithCgroupRoot configures an already delegated cgroup v2 subtree. Atomik
// never enables controllers or creates groups outside this root.
func WithCgroupRoot(root string) Option {
	return func(r *Runtime) { r.cgroupRoot = root }
}

// WithRecoveryFile enables durable process identities for daemon restart
// recovery. The file is kept private and atomically replaced on each update.
func WithRecoveryFile(path string) Option {
	return func(r *Runtime) { r.recoveryFile = path }
}

// WithLogStore enables persistent, rotating workload stdout/stderr capture.
// The store is owned by the caller and must be protected during Recover
// before any workload starts.
func WithLogStore(store *logstore.Store) Option {
	return func(r *Runtime) { r.logStore = store }
}

func New(options ...Option) *Runtime {
	var randomID [16]byte
	if _, err := rand.Read(randomID[:]); err != nil {
		// A random identity only prevents accidental cross-runtime Prepared reuse;
		// process handles are independently generated from crypto/rand below.
		identity := fmt.Sprintf("fallback-%d-%d", time.Now().UnixNano(), runtimeIdentityCounter.Add(1))
		return newRuntime(identity, options...)
	}
	return newRuntime(hex.EncodeToString(randomID[:]), options...)
}

func newRuntime(identity string, options ...Option) *Runtime {
	ctx, cancel := context.WithCancel(context.Background())
	r := &Runtime{
		processes: make(map[string]*processRecord),
		recovery:  make(map[string]recoveryEntry),
		logLimit:  DefaultLogLimitBytes,
		identity:  identity,
		ctx:       ctx,
		cancel:    cancel,
	}
	for _, option := range options {
		if option != nil {
			option(r)
		}
	}
	if r.cgroupRoot != "" {
		r.cgroupAvailable = CgroupResourceLimitsAvailable(r.cgroupRoot)
	}
	return r
}

func (r *Runtime) Capabilities(ctx context.Context) (Capabilities, error) {
	if err := ctx.Err(); err != nil {
		return Capabilities{}, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return Capabilities{
		Runtime:              domain.RuntimeNative,
		TrustModel:           "trusted-host-process",
		VerifySignatures:     signatureLaunchSupported() && r.signatureVerifier != nil && r.signatureVerifier.Available(),
		Sandbox:              false,
		EnforcesCPU:          r.cgroupAvailable,
		EnforcesMemory:       r.cgroupAvailable,
		EnforcesPIDs:         r.cgroupAvailable,
		EnforcesNetworkBonds: false,
		SupportsHealth:       true,
		SupportsLogCapture:   true,
		LogLimitBytes:        r.logLimit,
	}, nil
}

// Prepare validates the native runtime's honest enforcement boundary. A
// native process is allowed only for an explicitly trusted workload. Required
// protections that this adapter cannot provide fail closed.
func (r *Runtime) Prepare(ctx context.Context, spec domain.AtomSpec) (Prepared, error) {
	return r.prepare(ctx, spec, false)
}

// PrepareInNetwork validates a native workload for an assignment launch backed
// by a verified network provider. StartOwnedInNetwork enforces that binding.
func (r *Runtime) PrepareInNetwork(ctx context.Context, spec domain.AtomSpec) (Prepared, error) {
	if !networkLaunchSupported() {
		return Prepared{}, fmt.Errorf("native Bond launch requires Linux: %w", ErrUnsupportedPolicy)
	}
	return r.prepare(ctx, spec, true)
}

func (r *Runtime) prepare(ctx context.Context, spec domain.AtomSpec, inNetwork bool) (Prepared, error) {
	if len(spec.SecretRefs) != 0 {
		return Prepared{}, errors.New("protected secret references must be resolved before native preparation")
	}
	if err := ctx.Err(); err != nil {
		return Prepared{}, err
	}
	if spec.Runtime != domain.RuntimeNative {
		return Prepared{}, fmt.Errorf("native runtime cannot run runtime %q", spec.Runtime)
	}
	if spec.Security.Isolation != domain.IsolationTrusted {
		return Prepared{}, fmt.Errorf("native runtime runs trusted host processes only; isolation %q: %w", spec.Security.Isolation, ErrUnsupportedPolicy)
	}
	if spec.Security.Privileged {
		return Prepared{}, fmt.Errorf("native runtime cannot change or constrain host privileges: %w", ErrUnsupportedPolicy)
	}
	if spec.Security.VerifySignature && (!signatureLaunchSupported() || r.signatureVerifier == nil || !r.signatureVerifier.Available()) {
		return Prepared{}, fmt.Errorf("native runtime has no supported pinned launch path or operator-configured Seal trust keys: %w", ErrUnsupportedPolicy)
	}
	if spec.Security.MemoryRequired {
		return Prepared{}, fmt.Errorf("native runtime has no required memory-hardening provider: %w", ErrUnsupportedPolicy)
	}
	if spec.Network.Public && inNetwork {
		return Prepared{}, fmt.Errorf("native Bond launch cannot expose a public network endpoint: %w", ErrUnsupportedPolicy)
	}
	if !inNetwork && (spec.Security.NetworkRequired || spec.Network.Required || len(spec.Network.Bonds) > 0) {
		return Prepared{}, fmt.Errorf("native runtime cannot enforce required network policy or Bonds: %w", ErrUnsupportedPolicy)
	}
	if spec.Resources.Limits != nil && hasResourceLimits(*spec.Resources.Limits) && !r.cgroupAvailable {
		return Prepared{}, fmt.Errorf("native runtime requires a delegated cgroup v2 root and CLONE_INTO_CGROUP for hard resource limits: %w", ErrUnsupportedPolicy)
	}
	if strings.TrimSpace(spec.Artifact) == "" {
		return Prepared{}, errors.New("native workload artifact is required")
	}
	if len(spec.Artifact) > 4096 {
		return Prepared{}, errors.New("native workload artifact path is too long")
	}
	if strings.ContainsRune(spec.Artifact, '\x00') {
		return Prepared{}, errors.New("native workload artifact contains a NUL byte")
	}
	if spec.WorkingDir != "" {
		if !filepath.IsAbs(spec.WorkingDir) {
			return Prepared{}, errors.New("native workload working_dir must be an absolute path")
		}
		info, err := os.Stat(spec.WorkingDir)
		if err != nil {
			return Prepared{}, fmt.Errorf("inspect working_dir: %w", err)
		}
		if !info.IsDir() {
			return Prepared{}, errors.New("native workload working_dir is not a directory")
		}
	}
	if err := validateEnvironment(spec.Environment); err != nil {
		return Prepared{}, err
	}
	executable, err := resolveExecutable(spec.Artifact)
	if err != nil {
		return Prepared{}, err
	}
	if err := validatePlatformExecutable(executable); err != nil {
		return Prepared{}, err
	}
	if err := verifyDigest(executable, spec.Digest); err != nil {
		return Prepared{}, err
	}
	if spec.Security.VerifySignature {
		if _, err := r.signatureVerifier.VerifyFile(ctx, executable, spec.Security.SignaturePath, spec.Digest); err != nil {
			return Prepared{}, fmt.Errorf("verify required artifact signature: %w", err)
		}
	}
	return Prepared{runtimeID: r.identity, spec: spec, executable: executable, network: inNetwork}, nil
}

func verifyDigest(path, expected string) error {
	if expected == "" {
		return nil
	}
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open artifact for digest verification: %w", err)
	}
	defer file.Close()
	return verifyDigestOpenFile(file, expected)
}

func verifyDigestOpenFile(file *os.File, expected string) error {
	if !strings.HasPrefix(expected, "sha256:") || len(expected) != len("sha256:")+sha256.Size*2 {
		return errors.New("artifact digest must use sha256:<64 lowercase hex characters>")
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("rewind artifact for digest verification: %w", err)
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return fmt.Errorf("read artifact for digest verification: %w", err)
	}
	actual := "sha256:" + hex.EncodeToString(hash.Sum(nil))
	if actual != expected {
		return fmt.Errorf("artifact digest mismatch: expected %s, got %s", expected, actual)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("rewind verified artifact: %w", err)
	}
	return nil
}

func validateEnvironment(values map[string]string) error {
	seen := make(map[string]string, len(values))
	for key, value := range values {
		if key == "" || strings.ContainsAny(key, "=\x00") || strings.ContainsRune(value, '\x00') {
			return fmt.Errorf("invalid environment variable %q", key)
		}
		if strings.EqualFold(key, "ATOMIK_RECOVERY_MARKER") {
			return errors.New("environment variable ATOMIK_RECOVERY_MARKER is reserved by the native runtime")
		}
		folded := strings.ToUpper(key)
		if prev, ok := seen[folded]; ok {
			return fmt.Errorf("environment variables %q and %q differ only by case", prev, key)
		}
		seen[folded] = key
	}
	return nil
}

func resolveExecutable(path string) (string, error) {
	if filepath.IsAbs(path) || strings.ContainsAny(path, `/\`) {
		abs, err := filepath.Abs(path)
		if err != nil {
			return "", fmt.Errorf("resolve native executable: %w", err)
		}
		path = abs
	}
	resolved, err := exec.LookPath(path)
	if err != nil {
		return "", fmt.Errorf("resolve native executable %q: %w", path, err)
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return "", fmt.Errorf("resolve native executable: %w", err)
	}
	resolved, err = filepath.EvalSymlinks(resolved)
	if err != nil {
		return "", fmt.Errorf("resolve native executable target: %w", err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("inspect native executable: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("native executable %q is not a regular file", resolved)
	}
	return resolved, nil
}

func (r *Runtime) Start(ctx context.Context, prepared Prepared) (Handle, error) {
	return r.StartOwned(ctx, prepared, WorkloadIdentity{})
}

// StartOwned persists the replica launch intent before creating the process.
// The random marker is inherited by the child and lets Recover locate it if
// the daemon exits between process creation and PID persistence.
func (r *Runtime) StartOwned(ctx context.Context, prepared Prepared, owner WorkloadIdentity) (Handle, error) {
	return r.startOwned(ctx, prepared, owner, nil)
}

// StartOwnedInNetwork joins the verified provider namespace before executing
// the pinned native workload. Kernel or identity failures block execution.
func (r *Runtime) StartOwnedInNetwork(ctx context.Context, prepared Prepared, owner WorkloadIdentity, launch NetworkLaunch) (Handle, error) {
	return r.startOwned(ctx, prepared, owner, &launch)
}

func (r *Runtime) startOwned(ctx context.Context, prepared Prepared, owner WorkloadIdentity, launch *NetworkLaunch) (Handle, error) {
	if err := ctx.Err(); err != nil {
		return Handle{}, err
	}
	if prepared.runtimeID != r.identity || prepared.executable == "" {
		return Handle{}, errors.New("prepared workload was not created by this native runtime")
	}
	if err := validateWorkloadAssignmentIdentity(owner); err != nil {
		return Handle{}, err
	}
	if prepared.network != (launch != nil) {
		return Handle{}, fmt.Errorf("native preparation and launch require the same network policy: %w", ErrUnsupportedPolicy)
	}
	if launch != nil {
		if err := validateNetworkLaunch(owner, *launch); err != nil {
			return Handle{}, err
		}
		if r.recoveryFile == "" {
			return Handle{}, errors.New("native Bond launch requires a configured recovery file")
		}
	}
	if owner.AtomID != "" && !processRecoverySupported() {
		return Handle{}, ErrRecoveryUnsupported
	}
	var launchArtifact *os.File
	if prepared.spec.Security.VerifySignature || launch != nil {
		if prepared.spec.Security.VerifySignature && (r.signatureVerifier == nil || !r.signatureVerifier.Available()) {
			return Handle{}, fmt.Errorf("required artifact signature verifier is unavailable: %w", ErrUnsupportedPolicy)
		}
		pathInfo, err := os.Lstat(prepared.executable)
		if err != nil || !pathInfo.Mode().IsRegular() || pathInfo.Mode()&os.ModeSymlink != 0 {
			return Handle{}, errors.New("signed artifact is unavailable or is not a regular file")
		}
		launchArtifact, err = os.Open(prepared.executable)
		if err != nil {
			return Handle{}, fmt.Errorf("open signed artifact for launch: %w", err)
		}
		defer launchArtifact.Close()
		openedInfo, err := launchArtifact.Stat()
		if err != nil || !os.SameFile(pathInfo, openedInfo) {
			return Handle{}, errors.New("signed artifact changed while opening for launch")
		}
		if prepared.spec.Digest != "" || prepared.spec.Security.VerifySignature {
			if err := verifyDigestOpenFile(launchArtifact, prepared.spec.Digest); err != nil {
				return Handle{}, err
			}
		}
		if prepared.spec.Security.VerifySignature {
			if _, err := r.signatureVerifier.VerifyOpenFile(ctx, launchArtifact, prepared.spec.Security.SignaturePath, prepared.spec.Digest); err != nil {
				return Handle{}, fmt.Errorf("recheck required artifact signature before launch: %w", err)
			}
		}
	} else if err := verifyDigest(prepared.executable, prepared.spec.Digest); err != nil {
		return Handle{}, err
	}
	id, err := newID()
	if err != nil {
		return Handle{}, fmt.Errorf("allocate process handle: %w", err)
	}
	var marker [32]byte
	if _, err := rand.Read(marker[:]); err != nil {
		return Handle{}, fmt.Errorf("allocate process recovery marker: %w", err)
	}
	token := hex.EncodeToString(marker[:])
	entry := recoveryEntry{Owner: owner, HandleID: id, Token: token, Executable: prepared.executable, StartedAt: time.Now().UTC()}
	if owner.AtomID != "" {
		if launchArtifact != nil {
			entry.Device, entry.Inode, err = executableFileIdentity(launchArtifact)
		} else {
			entry.Device, entry.Inode, err = executableIdentity(prepared.executable)
		}
		if err != nil {
			return Handle{}, fmt.Errorf("capture executable identity: %w", err)
		}
	}
	if limits := prepared.spec.Resources.Limits; limits != nil && hasResourceLimits(*limits) {
		entry.Cgroup = true
	}
	var group *cgroup.Group
	if limits := prepared.spec.Resources.Limits; limits != nil && hasResourceLimits(*limits) {
		group, err = cgroup.Create(r.cgroupRoot, strings.ReplaceAll(id, "-", ""), cgroup.Limits{
			CPUMilli: limits.CPUMilli, MemoryBytes: limits.MemoryBytes, PIDs: limits.PIDs,
		}, nil)
		if err != nil {
			return Handle{}, fmt.Errorf("prepare hard resource limits: %w", err)
		}
	}
	cleanupGroup := func() error {
		if group == nil {
			return nil
		}
		_ = group.Kill()
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		waitErr := group.WaitEmpty(cleanupCtx)
		removeErr := group.Remove()
		return errors.Join(waitErr, removeErr)
	}
	args := append([]string(nil), prepared.spec.Args...)
	cmd := exec.CommandContext(r.ctx, prepared.executable, args...)
	if launchArtifact != nil && launch == nil {
		if err := configurePinnedExecutable(cmd, launchArtifact, prepared.executable); err != nil {
			_ = cleanupGroup()
			return Handle{}, fmt.Errorf("pin signed executable for launch: %w", err)
		}
	}
	cmd.Dir = prepared.spec.WorkingDir
	cmd.Env = explicitEnvironment(prepared.spec.Environment)
	cmd.Env = append(cmd.Env, "ATOMIK_RECOVERY_MARKER="+token)
	stdout := newRingBuffer(r.logLimit)
	stderr := newRingBuffer(r.logLimit)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	secretValues := make([]string, 0, len(prepared.spec.SecretEnvKeys))
	for _, key := range prepared.spec.SecretEnvKeys {
		if value := prepared.spec.Environment[key]; value != "" {
			secretValues = append(secretValues, value)
		}
	}
	configureCommand(cmd)
	if group != nil {
		configureCgroupCommand(cmd, int(group.FD()))
	}
	var launcher *networkLauncher
	if launch != nil {
		launcher, entry.Network, err = prepareNetworkLauncher(ctx, cmd, *launch, launchArtifact)
		if err != nil {
			_ = cleanupGroup()
			return Handle{}, err
		}
		defer launcher.close()
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		_ = cleanupGroup()
		return Handle{}, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		r.mu.Unlock()
		_ = cleanupGroup()
		return Handle{}, err
	}
	if owner.AtomID != "" {
		if owner.Generation <= 0 || owner.Replica < 0 || r.recoveryFile == "" {
			r.mu.Unlock()
			_ = cleanupGroup()
			return Handle{}, errors.New("durable process recovery requires a valid owner and configured recovery file")
		}
		if err := r.loadRecoveryLocked(); err != nil {
			r.mu.Unlock()
			_ = cleanupGroup()
			return Handle{}, fmt.Errorf("load process recovery registry: %w", err)
		}
	}
	if r.logStore != nil {
		persistentStdout, persistentStderr, openErr := r.logStore.OpenHandle(id)
		if openErr != nil {
			r.mu.Unlock()
			_ = cleanupGroup()
			return Handle{}, fmt.Errorf("open persistent workload logs: %w", openErr)
		}
		cmd.Stdout = &captureWriter{memory: stdout, persistent: persistentStdout, handle: id, stream: "stdout"}
		cmd.Stderr = &captureWriter{memory: stderr, persistent: persistentStderr, handle: id, stream: "stderr"}
	}
	var stdoutRedactor, stderrRedactor *redactingWriter
	if len(secretValues) > 0 {
		stdoutRedactor = newRedactingWriter(cmd.Stdout, secretValues)
		stderrRedactor = newRedactingWriter(cmd.Stderr, secretValues)
		cmd.Stdout, cmd.Stderr = stdoutRedactor, stderrRedactor
	}
	if owner.AtomID != "" {
		r.recovery[id] = entry
		if err := r.persistRecoveryLocked(); err != nil {
			delete(r.recovery, id)
			if r.logStore != nil {
				_ = r.logStore.CloseHandle(id)
			}
			r.mu.Unlock()
			_ = cleanupGroup()
			return Handle{}, fmt.Errorf("persist process launch intent: %w", err)
		}
	}
	if err := cmd.Start(); err != nil {
		delete(r.recovery, id)
		_ = r.persistRecoveryLocked()
		if r.logStore != nil {
			_ = r.logStore.CloseHandle(id)
		}
		r.mu.Unlock()
		cleanupErr := cleanupGroup()
		if group != nil {
			return Handle{}, errors.Join(fmt.Errorf("start trusted process with CLONE_INTO_CGROUP (no unrestricted fallback): %w", err), cleanupErr)
		}
		return Handle{}, errors.Join(fmt.Errorf("start trusted native process: %w", err), cleanupErr)
	}
	pid := cmd.Process.Pid
	startTicks, identityErr := processStartTicks(pid)
	if launcher != nil {
		err := launcher.release(ctx, func() error {
			if identityErr != nil {
				return fmt.Errorf("read gated workload start time: %w", identityErr)
			}
			if err := verifyNetworkLaunchProcess(pid, startTicks, token, entry.Network); err != nil {
				return err
			}
			entry.PID, entry.StartTicks = pid, startTicks
			r.recovery[id] = entry
			return r.persistRecoveryLocked()
		})
		if err != nil {
			_ = killProcess(cmd)
			_ = cmd.Wait()
			cleanupErr := cleanupGroup()
			// The launcher cannot execute before receiving permission. Once
			// permission may have reached it, retain the recovery intent if
			// exit and containment cannot both be confirmed.
			exitConfirmed := false
			if cleanupErr == nil && cmd.ProcessState != nil {
				remaining, inspectErr := processGroupHasMembers(pid)
				if inspectErr == nil && !remaining {
					exitConfirmed = true
					delete(r.recovery, id)
					cleanupErr = r.persistRecoveryLocked()
				} else {
					cleanupErr = errors.Join(inspectErr, errors.New("cannot confirm gated workload tree exited"))
				}
			}
			if r.logStore != nil {
				_ = r.logStore.CloseHandle(id)
			}
			r.mu.Unlock()
			if !exitConfirmed {
				cleanupErr = errors.Join(cleanupErr, ErrLaunchUnconfirmed)
			}
			return Handle{}, errors.Join(fmt.Errorf("start native workload in its verified network: %w", err), cleanupErr)
		}
	}
	if identityErr != nil && owner.AtomID != "" {
		// Keep the child supervised and retain the PID-less durable intent. A
		// future daemon can locate it by marker; treating this as a launch error
		// could otherwise make the controller retry and start a duplicate.
		startTicks = 0
		slog.Warn("could not read native process start time; retaining marker-only recovery intent", "handle", id, "pid", pid, "error", identityErr)
	}
	if owner.AtomID != "" && identityErr == nil && launcher == nil {
		entry.PID, entry.StartTicks = pid, startTicks
		r.recovery[id] = entry
		// The pre-launch token entry remains sufficient if this update fails.
		if persistErr := r.persistRecoveryLocked(); persistErr != nil {
			slog.Warn("could not persist native process PID; restart recovery will locate the child by its launch marker", "handle", id, "pid", pid, "error", persistErr)
		}
	}
	record := &processRecord{
		cmd: cmd, stdout: stdout, stderr: stderr, stdoutRedactor: stdoutRedactor, stderrRedactor: stderrRedactor,
		startedAt: entry.StartedAt, done: make(chan struct{}), cgroup: group,
		pid: pid, startTicks: startTicks, token: token, owner: owner, pidfd: -1, network: entry.Network,
	}
	r.processes[id] = record
	r.mu.Unlock()
	go r.wait(id, record)
	return Handle{ID: id}, nil
}

func hasResourceLimits(limits domain.ResourceLimits) bool {
	return limits.CPUMilli > 0 || limits.MemoryBytes > 0 || limits.PIDs > 0
}

func explicitEnvironment(values map[string]string) []string {
	if len(values) == 0 {
		return []string{}
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	env := make([]string, 0, len(keys))
	for _, key := range keys {
		env = append(env, key+"="+values[key])
	}
	return env
}

func (r *Runtime) wait(id string, record *processRecord) {
	err := record.cmd.Wait()
	if record.stdoutRedactor != nil {
		if flushErr := record.stdoutRedactor.Flush(); flushErr != nil {
			slog.Warn("could not flush redacted stdout logs", "handle", id, "error", flushErr)
		}
	}
	if record.stderrRedactor != nil {
		if flushErr := record.stderrRedactor.Flush(); flushErr != nil {
			slog.Warn("could not flush redacted stderr logs", "handle", id, "error", flushErr)
		}
	}
	r.mu.Lock()
	record.waitErr = err
	record.finishedAt = time.Now().UTC()
	code := record.cmd.ProcessState.ExitCode()
	record.exitCode = &code
	r.mu.Unlock()
	r.waitForOwnedTree(id, record)
}

func (r *Runtime) waitForOwnedTree(id string, record *processRecord) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		remaining := false
		var err error
		if record.cgroup != nil {
			var empty bool
			empty, err = record.cgroup.Empty()
			remaining = !empty
		} else {
			remaining, err = processGroupHasMembers(record.pid)
		}
		r.mu.Lock()
		if err != nil {
			record.identityError = "cannot confirm workload process-group exit: " + err.Error()
		} else if remaining {
			record.identityError = "main process exited but workload descendants remain active"
		} else {
			record.identityError = ""
			if r.processes[id] == record {
				close(record.done)
			}
			r.mu.Unlock()
			return
		}
		r.mu.Unlock()
		<-ticker.C
	}
}

func (r *Runtime) record(handle Handle) (*processRecord, error) {
	if handle.ID == "" {
		return nil, ErrUnknownHandle
	}
	r.mu.RLock()
	record := r.processes[handle.ID]
	r.mu.RUnlock()
	if record == nil {
		return nil, ErrUnknownHandle
	}
	return record, nil
}

func (r *Runtime) Inspect(ctx context.Context, handle Handle) (ProcessStatus, error) {
	if err := ctx.Err(); err != nil {
		return ProcessStatus{}, err
	}
	record, err := r.record(handle)
	if err != nil {
		return ProcessStatus{}, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	status := ProcessStatus{ID: handle.ID, PID: record.pid, State: ProcessRunning, StartedAt: record.startedAt}
	if record.identityError != "" {
		return ProcessStatus{}, fmt.Errorf("verify adopted process identity: %s", record.identityError)
	}
	select {
	case <-record.done:
		status.State = ProcessExited
		status.FinishedAt = record.finishedAt
		if record.exitCode != nil {
			code := *record.exitCode
			status.ExitCode = &code
		}
		if record.waitErr != nil {
			var exitErr *exec.ExitError
			if !errors.As(record.waitErr, &exitErr) {
				status.Error = record.waitErr.Error()
			}
		}
	default:
	}
	return status, nil
}

func (r *Runtime) Logs(ctx context.Context, handle Handle) (LogOutput, error) {
	if err := ctx.Err(); err != nil {
		return LogOutput{}, err
	}
	record, err := r.record(handle)
	if err != nil {
		return LogOutput{}, err
	}
	stdout, stderr := record.stdout.String(), record.stderr.String()
	if r.logStore != nil && record.recovered {
		if data, readErr := r.logStore.ReadTail(handle.ID, "stdout", r.logLimit); readErr == nil {
			stdout = string(data)
		} else if !errors.Is(readErr, logstore.ErrNotFound) {
			return LogOutput{}, fmt.Errorf("read persistent stdout log: %w", readErr)
		}
		if data, readErr := r.logStore.ReadTail(handle.ID, "stderr", r.logLimit); readErr == nil {
			stderr = string(data)
		} else if !errors.Is(readErr, logstore.ErrNotFound) {
			return LogOutput{}, fmt.Errorf("read persistent stderr log: %w", readErr)
		}
	}
	return LogOutput{Stdout: stdout, Stderr: stderr, Limit: r.logLimit}, nil
}

func (r *Runtime) Stop(ctx context.Context, handle Handle, grace time.Duration) error {
	record, err := r.record(handle)
	if err != nil {
		return err
	}
	if record.cgroup != nil {
		return r.stopCgroup(ctx, record, grace)
	}
	select {
	case <-record.done:
		return nil
	default:
	}
	if err := signalRecord(record); err != nil {
		select {
		case <-record.done:
			return nil
		default:
		}
		if killErr := killRecord(record); killErr != nil {
			return fmt.Errorf("request process stop: %v; force stop: %w", err, killErr)
		}
	}
	if grace < 0 {
		grace = 0
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-record.done:
		return nil
	case <-ctx.Done():
		if killErr := killRecord(record); killErr != nil && !errors.Is(killErr, os.ErrProcessDone) {
			return fmt.Errorf("stop deadline ended: %v; force stop: %w", ctx.Err(), killErr)
		}
		if waitErr := waitRecordDone(record, 3*time.Second); waitErr != nil {
			return errors.Join(ctx.Err(), waitErr)
		}
		return ctx.Err()
	case <-timer.C:
		if killErr := killRecord(record); killErr != nil && !errors.Is(killErr, os.ErrProcessDone) {
			select {
			case <-record.done:
				return nil
			default:
			}
			return fmt.Errorf("force stop process: %w", killErr)
		}
		if err := waitRecordDone(record, 3*time.Second); err != nil {
			return err
		}
		return nil
	}
}

func waitRecordDone(record *processRecord, timeout time.Duration) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-record.done:
		return nil
	case <-timer.C:
		return errors.New("runtime could not confirm that the process group exited")
	}
}

func (r *Runtime) stopCgroup(ctx context.Context, record *processRecord, grace time.Duration) error {
	if grace < 0 {
		grace = 0
	}
	if empty, err := record.cgroup.Empty(); err != nil {
		return r.killAndWaitCgroup(record, fmt.Errorf("inspect cgroup before stop: %w", err))
	} else if empty {
		select {
		case <-record.done:
			return nil
		default:
		}
	}
	if err := signalRecord(record); err != nil {
		if empty, emptyErr := record.cgroup.Empty(); emptyErr == nil && empty {
			select {
			case <-record.done:
				return nil
			default:
			}
		}
		return r.killAndWaitCgroup(record, fmt.Errorf("request process-group stop: %w", err))
	}
	graceTimer := time.NewTimer(grace)
	defer graceTimer.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		empty, err := record.cgroup.Empty()
		if err != nil {
			return r.killAndWaitCgroup(record, fmt.Errorf("inspect cgroup after stop request: %w", err))
		}
		select {
		case <-record.done:
			if empty {
				return nil
			}
		default:
		}
		select {
		case <-ctx.Done():
			return r.killAndWaitCgroup(record, ctx.Err())
		case <-graceTimer.C:
			return r.killAndWaitCgroup(record, nil)
		case <-ticker.C:
		}
	}
}

func (r *Runtime) killAndWaitCgroup(record *processRecord, cause error) error {
	if record.recovered {
		alive, err := verifyProcessIdentity(record.pid, record.startTicks, record.token)
		if err != nil {
			return errors.Join(cause, fmt.Errorf("refuse cgroup cleanup for unverified process: %w", err))
		}
		if !alive {
			return errors.Join(cause, errors.New("recorded process exited before cgroup cleanup could be confirmed"))
		}
		if err := verifyProcessNetworkNamespace(record.pid, record.network); err != nil {
			return errors.Join(cause, fmt.Errorf("refuse cgroup cleanup for unverified network namespace: %w", err))
		}
	}
	killErr := record.cgroup.Kill()
	if killErr != nil {
		killErr = errors.Join(killErr, killRecord(record))
	}
	waitCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	emptyErr := record.cgroup.WaitEmpty(waitCtx)
	select {
	case <-record.done:
		if emptyErr == nil {
			return nil
		}
	case <-waitCtx.Done():
		return errors.Join(cause, killErr, emptyErr, fmt.Errorf("wait for main process exit: %w", waitCtx.Err()))
	}
	return errors.Join(cause, killErr, emptyErr)
}

// Cleanup removes a process record only after exit has been confirmed.
func (r *Runtime) Cleanup(ctx context.Context, handle Handle) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	record, err := r.record(handle)
	if err != nil {
		return err
	}
	select {
	case <-record.done:
	default:
		return errors.New("cannot clean up a process whose exit is not confirmed")
	}
	if record.cgroup != nil {
		if err := record.cgroup.Kill(); err != nil {
			return err
		}
		if err := record.cgroup.WaitEmpty(ctx); err != nil {
			return err
		}
		if err := record.cgroup.Remove(); err != nil {
			return err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.processes[handle.ID] != record {
		return ErrUnknownHandle
	}
	if entry, exists := r.recovery[handle.ID]; exists {
		delete(r.recovery, handle.ID)
		if err := r.persistRecoveryLocked(); err != nil {
			r.recovery[handle.ID] = entry
			return fmt.Errorf("remove recovered process identity: %w", err)
		}
	}
	if record.recovered {
		if err := closeRecordPidfd(record, closeProcessHandle); err != nil {
			return fmt.Errorf("close adopted process handle: %w", err)
		}
	}
	if r.logStore != nil {
		if err := r.logStore.CloseHandle(handle.ID); err != nil {
			return fmt.Errorf("close persistent workload logs: %w", err)
		}
	}
	delete(r.processes, handle.ID)
	return nil
}

// Close stops all processes the runtime owns and prevents further starts.
func (r *Runtime) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	ids := make([]string, 0, len(r.processes))
	for id := range r.processes {
		ids = append(ids, id)
	}
	r.mu.Unlock()

	var errs []error
	for _, id := range ids {
		handle := Handle{ID: id}
		if err := r.Stop(context.Background(), handle, 2*time.Second); err != nil {
			errs = append(errs, fmt.Errorf("stop %s: %w", id, err))
			continue
		}
		if err := r.Cleanup(context.Background(), handle); err != nil {
			errs = append(errs, fmt.Errorf("clean up %s: %w", id, err))
		}
	}
	r.cancel()
	return errors.Join(errs...)
}

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

type ringBuffer struct {
	mu    sync.Mutex
	data  []byte
	start int
	size  int
}

func newRingBuffer(limit int) *ringBuffer { return &ringBuffer{data: make([]byte, limit)} }

func (b *ringBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.data) == 0 {
		return len(p), nil
	}
	capBytes := len(b.data)
	if len(p) >= capBytes {
		copy(b.data, p[len(p)-capBytes:])
		b.start, b.size = 0, capBytes
		return len(p), nil
	}
	end := (b.start + b.size) % capBytes
	first := min(len(p), capBytes-end)
	copy(b.data[end:end+first], p[:first])
	copy(b.data[:len(p)-first], p[first:])
	if len(p) > capBytes-b.size {
		b.start = (b.start + len(p) - (capBytes - b.size)) % capBytes
		b.size = capBytes
	} else {
		b.size += len(p)
	}
	return len(p), nil
}

func (b *ringBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.size == 0 {
		return ""
	}
	first := min(b.size, len(b.data)-b.start)
	out := make([]byte, b.size)
	copy(out, b.data[b.start:b.start+first])
	copy(out[first:], b.data[:b.size-first])
	return string(out)
}

type captureWriter struct {
	memory     io.Writer
	persistent io.Writer
	handle     string
	stream     string
	warned     atomic.Bool
}

func closeRecordPidfd(record *processRecord, closeFn func(int) error) error {
	if record == nil || !record.recovered || record.pidfd < 0 {
		return nil
	}
	fd := record.pidfd
	// Mark it released before the syscall: some close errors still leave the
	// descriptor closed, and retrying could close an unrelated reused fd.
	record.pidfd = -1
	return closeFn(fd)
}

func (w *captureWriter) Write(p []byte) (int, error) {
	if w.persistent != nil {
		n, err := w.persistent.Write(p)
		if (err != nil || n != len(p)) && w.warned.CompareAndSwap(false, true) {
			if err == nil {
				err = io.ErrShortWrite
			}
			slog.Warn("persistent workload log write failed; continuing bounded in-memory capture", "handle", w.handle, "stream", w.stream, "error", err)
		}
	}
	n, err := w.memory.Write(p)
	if err != nil {
		return n, err
	}
	return len(p), nil
}

var _ io.Writer = (*ringBuffer)(nil)
var _ io.Writer = (*captureWriter)(nil)
