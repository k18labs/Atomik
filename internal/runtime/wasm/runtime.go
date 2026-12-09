// Package wasm runs digest-pinned WASI Preview 1 modules with wazero.
// Guests receive only their configured arguments and environment plus bounded
// standard streams. No host filesystem or network is preopened.
package wasm

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/sealverify"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
	"github.com/tetratelabs/wazero/sys"
)

const (
	maxArtifactBytes = 1 << 30
	maxOutputBytes   = 64 << 10
	wasmPageBytes    = 64 << 10
	maxMemoryPages   = 65536
)

var (
	ErrUnsupportedPolicy = errors.New("WASI runtime cannot enforce the requested policy")
	ErrUnknownHandle     = errors.New("unknown WASI guest handle")
)

type ProcessState string

const (
	ProcessCreated ProcessState = "created"
	ProcessRunning ProcessState = "running"
	ProcessExited  ProcessState = "exited"
)

type ProcessStatus struct {
	ID       string
	State    ProcessState
	ExitCode *int
	Error    string
}

type LogOutput struct {
	Stdout string
	Stderr string
	Limit  int
}

type WorkloadIdentity struct {
	AtomID       string
	Generation   int64
	Replica      int
	AssignmentID string
	FencingEpoch int64
}

type Prepared struct {
	runtimeID string
	spec      domain.AtomSpec
	module    []byte
	maxPages  uint32
	used      *atomic.Bool
}

type Handle struct {
	ID string
}

type RecoveredProcess struct {
	Owner   WorkloadIdentity
	Handle  Handle
	Status  ProcessStatus
	Unknown string
}

type Runtime struct {
	mu                sync.RWMutex
	identity          string
	guests            map[string]*guest
	closed            bool
	signatureVerifier *sealverify.Verifier
}

type Option func(*Runtime)

func WithArtifactSignatureVerifier(verifier *sealverify.Verifier) Option {
	return func(r *Runtime) { r.signatureVerifier = verifier }
}

type guest struct {
	mu        sync.RWMutex
	id        string
	owner     WorkloadIdentity
	wazero    wazero.Runtime
	compiled  wazero.CompiledModule
	cancel    context.CancelFunc
	done      chan struct{}
	state     ProcessState
	exitCode  *int
	errText   string
	stdout    *boundedWriter
	stderr    *boundedWriter
	closeOnce sync.Once
}

func New(options ...Option) (*Runtime, error) {
	var identity [16]byte
	if _, err := rand.Read(identity[:]); err != nil {
		return nil, fmt.Errorf("generate WASI runtime identity: %w", err)
	}
	runtime := &Runtime{identity: hex.EncodeToString(identity[:]), guests: make(map[string]*guest)}
	for _, option := range options {
		option(runtime)
	}
	return runtime, nil
}

func (r *Runtime) Prepare(ctx context.Context, spec domain.AtomSpec) (Prepared, error) {
	if ctx == nil {
		return Prepared{}, errors.New("WASI prepare context is required")
	}
	if err := ctx.Err(); err != nil {
		return Prepared{}, err
	}
	if spec.Runtime != domain.RuntimeWASM {
		return Prepared{}, fmt.Errorf("WASI runtime cannot run runtime %q", spec.Runtime)
	}
	if spec.Digest == "" || !validDigest(spec.Digest) {
		return Prepared{}, errors.New("WASI artifact requires digest sha256:<64 lowercase hex characters>")
	}
	if spec.Artifact == "" || len(spec.Artifact) > 4096 || strings.ContainsRune(spec.Artifact, '\x00') {
		return Prepared{}, errors.New("WASI artifact path is required and must be shorter than 4096 bytes")
	}
	if spec.Security.VerifySignature && (r.signatureVerifier == nil || !r.signatureVerifier.Available()) {
		return Prepared{}, fmt.Errorf("WASI runtime has no operator-configured Seal trust keys: %w", ErrUnsupportedPolicy)
	}
	if spec.Security.Privileged || spec.Security.MemoryRequired || spec.Security.NetworkRequired || spec.Security.Isolation == domain.IsolationRestricted || spec.Security.Isolation == domain.IsolationStrong {
		return Prepared{}, fmt.Errorf("WASI runtime cannot enforce the requested security contract: %w", ErrUnsupportedPolicy)
	}
	if spec.Security.Isolation != "" && spec.Security.Isolation != domain.IsolationTrusted {
		return Prepared{}, fmt.Errorf("unknown isolation class %q: %w", spec.Security.Isolation, ErrUnsupportedPolicy)
	}
	if spec.Network.Provider != "" || spec.Network.Network != "" || spec.Network.Required || spec.Network.Public || len(spec.Network.Bonds) > 0 {
		return Prepared{}, fmt.Errorf("WASI networking is disabled and network policy cannot be enforced: %w", ErrUnsupportedPolicy)
	}
	if spec.WorkingDir != "" {
		return Prepared{}, fmt.Errorf("WASI guests have no host filesystem or working directory: %w", ErrUnsupportedPolicy)
	}
	if spec.Health.Kind != "" && spec.Health.Kind != "process" {
		return Prepared{}, fmt.Errorf("WASI runtime only supports process health checks: %w", ErrUnsupportedPolicy)
	}
	if spec.Resources.Limits == nil || spec.Resources.Limits.MemoryBytes < wasmPageBytes {
		return Prepared{}, errors.New("WASI requires a guest memory limit of at least 65536 bytes")
	}
	if spec.Resources.Limits.CPUMilli != 0 || spec.Resources.Limits.PIDs != 0 {
		return Prepared{}, fmt.Errorf("WASI cannot enforce hard CPU or PID limits: %w", ErrUnsupportedPolicy)
	}
	if spec.Resources.Limits.MemoryBytes > int64(maxMemoryPages)*wasmPageBytes {
		return Prepared{}, errors.New("WASI memory limit exceeds the 4 GiB wasm32 maximum")
	}
	if err := validateArgs(spec.Args); err != nil {
		return Prepared{}, err
	}
	if err := validateEnvironment(spec.Environment); err != nil {
		return Prepared{}, err
	}
	module, err := readArtifact(spec.Artifact)
	if err != nil {
		return Prepared{}, err
	}
	sum := sha256.Sum256(module)
	if actual := "sha256:" + hex.EncodeToString(sum[:]); actual != spec.Digest {
		return Prepared{}, fmt.Errorf("WASI artifact digest mismatch: expected %s, got %s", spec.Digest, actual)
	}
	if spec.Security.VerifySignature {
		if _, err := r.signatureVerifier.VerifyFile(ctx, spec.Artifact, spec.Security.SignaturePath, spec.Digest); err != nil {
			return Prepared{}, fmt.Errorf("verify required WASI artifact signature: %w", err)
		}
	}
	maxPages := uint32(spec.Resources.Limits.MemoryBytes / wasmPageBytes)
	if maxPages > maxMemoryPages {
		maxPages = maxMemoryPages
	}
	config := wazero.NewRuntimeConfig().WithMemoryLimitPages(maxPages).WithCloseOnContextDone(true)
	validator := wazero.NewRuntimeWithConfig(ctx, config)
	compiled, err := validator.CompileModule(ctx, module)
	if err != nil {
		_ = validator.Close(ctx)
		return Prepared{}, fmt.Errorf("compile WASI Preview 1 module: %w", err)
	}
	_, err = wasi_snapshot_preview1.Instantiate(ctx, validator)
	if err != nil {
		_ = compiled.Close(ctx)
		_ = validator.Close(ctx)
		return Prepared{}, fmt.Errorf("initialize WASI Preview 1 host module: %w", err)
	}
	wasiHost := validator.Module(wasi_snapshot_preview1.ModuleName)
	if err := validateImports(compiled, wasiHost); err != nil {
		_ = compiled.Close(ctx)
		_ = validator.Close(ctx)
		return Prepared{}, err
	}
	preflightCtx, cancelPreflight := context.WithTimeout(ctx, 5*time.Second)
	_, err = validator.InstantiateModule(preflightCtx, compiled, wazero.NewModuleConfig().WithName("").WithStartFunctions())
	cancelPreflight()
	if err != nil {
		_ = compiled.Close(ctx)
		_ = validator.Close(ctx)
		return Prepared{}, fmt.Errorf("validate WASI module imports and initialization: %w", err)
	}
	_ = compiled.Close(ctx)
	_ = validator.Close(ctx)
	r.mu.RLock()
	closed := r.closed
	identity := r.identity
	r.mu.RUnlock()
	if closed {
		return Prepared{}, errors.New("WASI runtime is closed")
	}
	copySpec := spec
	copySpec.Args = append([]string(nil), spec.Args...)
	copySpec.Environment = make(map[string]string, len(spec.Environment))
	for key, value := range spec.Environment {
		copySpec.Environment[key] = value
	}
	return Prepared{runtimeID: identity, spec: copySpec, module: module, maxPages: maxPages, used: &atomic.Bool{}}, nil
}

func (r *Runtime) Start(ctx context.Context, prepared Prepared) (Handle, error) {
	return r.start(ctx, prepared, WorkloadIdentity{})
}

func (r *Runtime) StartOwned(ctx context.Context, prepared Prepared, owner WorkloadIdentity) (Handle, error) {
	if owner.AtomID == "" || owner.Generation < 1 || owner.Replica < 0 || (owner.AssignmentID == "") != (owner.FencingEpoch == 0) {
		return Handle{}, errors.New("WASI owner identity requires an atom ID, positive generation, and valid assignment fencing identity")
	}
	return r.start(ctx, prepared, owner)
}

func (r *Runtime) start(ctx context.Context, prepared Prepared, owner WorkloadIdentity) (Handle, error) {
	if ctx == nil {
		return Handle{}, errors.New("WASI start context is required")
	}
	if err := ctx.Err(); err != nil {
		return Handle{}, err
	}
	if prepared.runtimeID != r.identity || len(prepared.module) == 0 {
		return Handle{}, errors.New("prepared module does not belong to this WASI runtime")
	}
	if prepared.used == nil || !prepared.used.CompareAndSwap(false, true) {
		return Handle{}, errors.New("prepared WASI module can be started only once")
	}
	if prepared.spec.Security.VerifySignature {
		if r.signatureVerifier == nil || !r.signatureVerifier.Available() {
			return Handle{}, fmt.Errorf("required WASI signature verifier is unavailable: %w", ErrUnsupportedPolicy)
		}
		if _, err := r.signatureVerifier.VerifyFile(ctx, prepared.spec.Artifact, prepared.spec.Security.SignaturePath, prepared.spec.Digest); err != nil {
			return Handle{}, fmt.Errorf("recheck required WASI artifact signature before start: %w", err)
		}
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return Handle{}, errors.New("WASI runtime is closed")
	}
	r.mu.Unlock()

	wasmRuntime := wazero.NewRuntimeWithConfig(context.Background(), wazero.NewRuntimeConfig().WithMemoryLimitPages(prepared.maxPages).WithCloseOnContextDone(true))
	compiled, err := wasmRuntime.CompileModule(ctx, prepared.module)
	if err != nil {
		_ = wasmRuntime.Close(context.Background())
		return Handle{}, fmt.Errorf("compile WASI Preview 1 module: %w", err)
	}
	_, err = wasi_snapshot_preview1.Instantiate(context.Background(), wasmRuntime)
	if err != nil {
		_ = compiled.Close(context.Background())
		_ = wasmRuntime.Close(context.Background())
		return Handle{}, fmt.Errorf("instantiate WASI Preview 1 host module: %w", err)
	}
	wasiHost := wasmRuntime.Module(wasi_snapshot_preview1.ModuleName)
	if err := validateImports(compiled, wasiHost); err != nil {
		_ = compiled.Close(context.Background())
		_ = wasmRuntime.Close(context.Background())
		return Handle{}, err
	}
	runCtx, cancel := context.WithCancel(context.Background())
	var idBytes [16]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		cancel()
		_ = wasmRuntime.Close(context.Background())
		return Handle{}, fmt.Errorf("generate WASI guest ID: %w", err)
	}
	id := hex.EncodeToString(idBytes[:])
	stdout, stderr := &boundedWriter{limit: maxOutputBytes}, &boundedWriter{limit: maxOutputBytes}
	instance := &guest{id: id, owner: owner, wazero: wasmRuntime, compiled: compiled, cancel: cancel, done: make(chan struct{}), state: ProcessRunning, stdout: stdout, stderr: stderr}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		cancel()
		_ = wasmRuntime.Close(context.Background())
		return Handle{}, errors.New("WASI runtime is closed")
	}
	r.guests[id] = instance
	r.mu.Unlock()
	go r.runGuest(runCtx, instance, prepared.spec)
	return Handle{ID: id}, nil
}

func (r *Runtime) runGuest(ctx context.Context, instance *guest, spec domain.AtomSpec) {
	config := wazero.NewModuleConfig().WithName("").WithStdout(instance.stdout).WithStderr(instance.stderr)
	config = config.WithStartFunctions("_start")
	if len(spec.Args) > 0 {
		config = config.WithArgs(spec.Args...)
	}
	keys := make([]string, 0, len(spec.Environment))
	for key := range spec.Environment {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		config = config.WithEnv(key, spec.Environment[key])
	}
	module, err := instance.wazero.InstantiateModule(ctx, instance.compiled, config)
	if err == nil {
		if closeErr := module.Close(context.Background()); closeErr != nil {
			err = closeErr
		}
	}
	instance.finish(err)
}

func (g *guest) finish(err error) {
	g.closeOnce.Do(func() {
		g.mu.Lock()
		g.state = ProcessExited
		if err != nil {
			var exitErr *sys.ExitError
			if errors.As(err, &exitErr) {
				code := int(exitErr.ExitCode())
				g.exitCode = &code
				if code != 0 {
					g.errText = err.Error()
				}
			} else if !errors.Is(err, context.Canceled) {
				g.errText = err.Error()
				code := -1
				g.exitCode = &code
			}
		} else {
			code := 0
			g.exitCode = &code
		}
		g.mu.Unlock()
		g.cancel()
		_ = g.wazero.Close(context.Background())
		close(g.done)
	})
}

func (r *Runtime) Inspect(ctx context.Context, handle Handle) (ProcessStatus, error) {
	if ctx == nil {
		return ProcessStatus{}, errors.New("WASI inspect context is required")
	}
	if err := ctx.Err(); err != nil {
		return ProcessStatus{}, err
	}
	instance, err := r.lookup(handle)
	if err != nil {
		return ProcessStatus{}, err
	}
	instance.mu.RLock()
	defer instance.mu.RUnlock()
	status := ProcessStatus{ID: instance.id, State: instance.state, Error: instance.errText}
	if instance.exitCode != nil {
		code := *instance.exitCode
		status.ExitCode = &code
	}
	return status, nil
}

func (r *Runtime) Logs(ctx context.Context, handle Handle) (LogOutput, error) {
	if ctx == nil {
		return LogOutput{}, errors.New("WASI logs context is required")
	}
	if err := ctx.Err(); err != nil {
		return LogOutput{}, err
	}
	instance, err := r.lookup(handle)
	if err != nil {
		return LogOutput{}, err
	}
	return LogOutput{Stdout: instance.stdout.String(), Stderr: instance.stderr.String(), Limit: maxOutputBytes}, nil
}

func (r *Runtime) Stop(ctx context.Context, handle Handle, grace time.Duration) error {
	if ctx == nil {
		return errors.New("WASI stop context is required")
	}
	instance, err := r.lookup(handle)
	if err != nil {
		return err
	}
	instance.cancel()
	if grace <= 0 {
		grace = 5 * time.Second
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-instance.done:
		return nil
	case <-timer.C:
		return errors.New("WASI guest did not stop before the grace period expired")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r *Runtime) Cleanup(ctx context.Context, handle Handle) error {
	if ctx == nil {
		return errors.New("WASI cleanup context is required")
	}
	instance, err := r.lookup(handle)
	if err != nil {
		return err
	}
	instance.mu.RLock()
	running := instance.state != ProcessExited
	instance.mu.RUnlock()
	if running {
		if err := r.Stop(ctx, handle, 5*time.Second); err != nil {
			return err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.guests[handle.ID] != instance {
		return ErrUnknownHandle
	}
	delete(r.guests, handle.ID)
	return nil
}

func (r *Runtime) Recover(ctx context.Context) ([]RecoveredProcess, error) {
	if ctx == nil {
		return nil, errors.New("WASI recovery context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// WASI guests execute inside the daemon process. They are gone after a
	// daemon restart and are restarted from desired state by the controller.
	return nil, nil
}

func (r *Runtime) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	instances := make([]*guest, 0, len(r.guests))
	for _, instance := range r.guests {
		instances = append(instances, instance)
	}
	r.mu.Unlock()
	var errs []error
	for _, instance := range instances {
		instance.cancel()
		select {
		case <-instance.done:
		case <-time.After(5 * time.Second):
			errs = append(errs, fmt.Errorf("stop WASI guest %s: grace period expired", instance.id))
		}
	}
	return errors.Join(errs...)
}

func (r *Runtime) lookup(handle Handle) (*guest, error) {
	if handle.ID == "" {
		return nil, ErrUnknownHandle
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	instance := r.guests[handle.ID]
	if instance == nil {
		return nil, ErrUnknownHandle
	}
	return instance, nil
}

func validateImports(compiled wazero.CompiledModule, wasiHost api.Module) error {
	wasiFunctions := wasiHost.ExportedFunctionDefinitions()
	for _, imported := range compiled.ImportedFunctions() {
		module, name, ok := imported.Import()
		if !ok {
			continue
		}
		if module != wasi_snapshot_preview1.ModuleName {
			return fmt.Errorf("WASI module imports unsupported host module %q", module)
		}
		if strings.HasPrefix(name, "sock_") {
			return fmt.Errorf("WASI socket import %q is unsupported: %w", name, ErrUnsupportedPolicy)
		}
		if _, ok := wasiFunctions[name]; !ok {
			return fmt.Errorf("WASI import %q is unavailable in the configured host module", name)
		}
	}
	if len(compiled.ImportedMemories()) != 0 {
		return fmt.Errorf("WASI module cannot import host memory: %w", ErrUnsupportedPolicy)
	}
	return nil
}

func readArtifact(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect WASI artifact: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() < 8 || info.Size() > maxArtifactBytes {
		return nil, errors.New("WASI artifact must be a regular file between 8 bytes and 1 GiB")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open WASI artifact: %w", err)
	}
	defer file.Close()
	module, err := io.ReadAll(io.LimitReader(file, maxArtifactBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read WASI artifact: %w", err)
	}
	if len(module) < 8 || int64(len(module)) > maxArtifactBytes {
		return nil, errors.New("WASI artifact size changed during read or exceeded 1 GiB")
	}
	return module, nil
}

func validDigest(value string) bool {
	if len(value) != len("sha256:")+sha256.Size*2 || !strings.HasPrefix(value, "sha256:") {
		return false
	}
	for _, char := range value[len("sha256:"):] {
		if !(char >= '0' && char <= '9' || char >= 'a' && char <= 'f') {
			return false
		}
	}
	return true
}

func validateArgs(args []string) error {
	for _, arg := range args {
		if strings.ContainsRune(arg, '\x00') {
			return errors.New("WASI argument contains a NUL byte")
		}
	}
	return nil
}

func validateEnvironment(values map[string]string) error {
	seen := make(map[string]string, len(values))
	for key, value := range values {
		if key == "" || strings.ContainsAny(key, "=\x00") || strings.ContainsRune(value, '\x00') {
			return fmt.Errorf("invalid WASI environment variable %q", key)
		}
		folded := strings.ToUpper(key)
		if prior, ok := seen[folded]; ok {
			return fmt.Errorf("WASI environment variables %q and %q are not portable", prior, key)
		}
		seen[folded] = key
	}
	return nil
}

type boundedWriter struct {
	mu    sync.RWMutex
	limit int
	value []byte
}

func (w *boundedWriter) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.limit <= 0 {
		return len(data), nil
	}
	if len(data) >= w.limit {
		w.value = append(w.value[:0], data[len(data)-w.limit:]...)
		return len(data), nil
	}
	if overflow := len(w.value) + len(data) - w.limit; overflow > 0 {
		copy(w.value, w.value[overflow:])
		w.value = w.value[:len(w.value)-overflow]
	}
	w.value = append(w.value, data...)
	return len(data), nil
}

func (w *boundedWriter) String() string {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return string(append([]byte(nil), w.value...))
}

var _ io.Writer = (*boundedWriter)(nil)
