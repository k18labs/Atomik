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
)

// Retain a bounded tail for each stream. At the controller's 512-process
// ceiling this limits in-memory log storage to 64 MiB.
const defaultLogLimit = 64 << 10

var runtimeIdentityCounter atomic.Uint64

var (
	ErrClosed            = errors.New("native runtime is closed")
	ErrUnsupportedPolicy = errors.New("native runtime cannot enforce the requested security policy")
	ErrUnknownHandle     = errors.New("unknown native process handle")
)

type Option func(*Runtime)

// WithLogLimit changes the maximum retained bytes for each process stream.
// Values below one byte are ignored.
func WithLogLimit(bytes int) Option {
	return func(r *Runtime) {
		if bytes > 0 {
			r.logLimit = bytes
		}
	}
}

type Capabilities struct {
	Runtime              domain.RuntimeKind `json:"runtime"`
	TrustModel           string             `json:"trust_model"`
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
	mu              sync.RWMutex
	processes       map[string]*processRecord
	logLimit        int
	identity        string
	cgroupRoot      string
	cgroupAvailable bool
	closed          bool
	ctx             context.Context
	cancel          context.CancelFunc
}

type processRecord struct {
	cmd        *exec.Cmd
	stdout     *ringBuffer
	stderr     *ringBuffer
	startedAt  time.Time
	finishedAt time.Time
	exitCode   *int
	waitErr    error
	done       chan struct{}
	cgroup     *cgroup.Group
}

// WithCgroupRoot configures an already delegated cgroup v2 subtree. Atomik
// never enables controllers or creates groups outside this root.
func WithCgroupRoot(root string) Option {
	return func(r *Runtime) { r.cgroupRoot = root }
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
		logLimit:  defaultLogLimit,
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
		Sandbox:              false,
		EnforcesCPU:          r.cgroupAvailable,
		EnforcesMemory:       r.cgroupAvailable,
		EnforcesPIDs:         r.cgroupAvailable,
		EnforcesNetworkBonds: false,
		SupportsHealth:       false,
		SupportsLogCapture:   true,
		LogLimitBytes:        r.logLimit,
	}, nil
}

// Prepare validates the native runtime's honest enforcement boundary. A
// native process is allowed only for an explicitly trusted workload. Required
// protections that this adapter cannot provide fail closed.
func (r *Runtime) Prepare(ctx context.Context, spec domain.AtomSpec) (Prepared, error) {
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
	if spec.Security.VerifySignature {
		return Prepared{}, fmt.Errorf("native runtime has no artifact signature verifier: %w", ErrUnsupportedPolicy)
	}
	if spec.Security.MemoryRequired {
		return Prepared{}, fmt.Errorf("native runtime has no required memory-hardening provider: %w", ErrUnsupportedPolicy)
	}
	if spec.Security.NetworkRequired || spec.Network.Required || len(spec.Network.Bonds) > 0 {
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
	return Prepared{runtimeID: r.identity, spec: spec, executable: executable}, nil
}

func verifyDigest(path, expected string) error {
	if expected == "" {
		return nil
	}
	if !strings.HasPrefix(expected, "sha256:") || len(expected) != len("sha256:")+sha256.Size*2 {
		return errors.New("artifact digest must use sha256:<64 lowercase hex characters>")
	}
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open artifact for digest verification: %w", err)
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return fmt.Errorf("read artifact for digest verification: %w", err)
	}
	actual := "sha256:" + hex.EncodeToString(hash.Sum(nil))
	if actual != expected {
		return fmt.Errorf("artifact digest mismatch: expected %s, got %s", expected, actual)
	}
	return nil
}

func validateEnvironment(values map[string]string) error {
	seen := make(map[string]string, len(values))
	for key, value := range values {
		if key == "" || strings.ContainsAny(key, "=\x00") || strings.ContainsRune(value, '\x00') {
			return fmt.Errorf("invalid environment variable %q", key)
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
	if err := ctx.Err(); err != nil {
		return Handle{}, err
	}
	if prepared.runtimeID != r.identity || prepared.executable == "" {
		return Handle{}, errors.New("prepared workload was not created by this native runtime")
	}
	if err := verifyDigest(prepared.executable, prepared.spec.Digest); err != nil {
		return Handle{}, err
	}
	id, err := newID()
	if err != nil {
		return Handle{}, fmt.Errorf("allocate process handle: %w", err)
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
	cmd.Dir = prepared.spec.WorkingDir
	cmd.Env = explicitEnvironment(prepared.spec.Environment)
	stdout := newRingBuffer(r.logLimit)
	stderr := newRingBuffer(r.logLimit)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	configureCommand(cmd)
	if group != nil {
		configureCgroupCommand(cmd, int(group.FD()))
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
	if err := cmd.Start(); err != nil {
		r.mu.Unlock()
		cleanupErr := cleanupGroup()
		if group != nil {
			return Handle{}, errors.Join(fmt.Errorf("start trusted process with CLONE_INTO_CGROUP (no unrestricted fallback): %w", err), cleanupErr)
		}
		return Handle{}, errors.Join(fmt.Errorf("start trusted native process: %w", err), cleanupErr)
	}
	if group != nil {
		if err := group.CloseFD(); err != nil {
			_ = group.Kill()
			_ = killProcess(cmd)
			_ = cmd.Wait()
			cleanupErr := cleanupGroup()
			r.mu.Unlock()
			return Handle{}, errors.Join(fmt.Errorf("close cgroup directory after start: %w", err), cleanupErr)
		}
	}
	record := &processRecord{
		cmd: cmd, stdout: stdout, stderr: stderr, startedAt: time.Now().UTC(), done: make(chan struct{}), cgroup: group,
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
	r.mu.Lock()
	record.waitErr = err
	record.finishedAt = time.Now().UTC()
	code := record.cmd.ProcessState.ExitCode()
	record.exitCode = &code
	close(record.done)
	r.mu.Unlock()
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
	status := ProcessStatus{ID: handle.ID, PID: record.cmd.Process.Pid, State: ProcessRunning, StartedAt: record.startedAt}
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
	return LogOutput{Stdout: record.stdout.String(), Stderr: record.stderr.String(), Limit: r.logLimit}, nil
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
	if err := signalProcess(record.cmd); err != nil {
		select {
		case <-record.done:
			return nil
		default:
		}
		if killErr := killProcess(record.cmd); killErr != nil {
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
		if killErr := killProcess(record.cmd); killErr != nil && !errors.Is(killErr, os.ErrProcessDone) {
			return fmt.Errorf("stop deadline ended: %v; force stop: %w", ctx.Err(), killErr)
		}
		<-record.done
		return ctx.Err()
	case <-timer.C:
		if killErr := killProcess(record.cmd); killErr != nil && !errors.Is(killErr, os.ErrProcessDone) {
			select {
			case <-record.done:
				return nil
			default:
			}
			return fmt.Errorf("force stop process: %w", killErr)
		}
		<-record.done
		return nil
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
	if err := signalProcess(record.cmd); err != nil {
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
	killErr := record.cgroup.Kill()
	if killErr != nil {
		killErr = errors.Join(killErr, killProcess(record.cmd))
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

var _ io.Writer = (*ringBuffer)(nil)
