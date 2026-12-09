// Package oci runs digest-pinned OCI images through a Docker/Podman-compatible
// command line client. The adapter delegates isolation to the configured OCI
// engine and does not claim that its settings protect against a compromised
// host, engine, or administrator.
package oci

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/k18labs/atomik/internal/domain"
)

const (
	commandTimeout = 30 * time.Second
	maxOutputBytes = 64 << 10
)

var (
	ErrUnsupportedPolicy = errors.New("OCI runtime cannot enforce the requested policy")
	ErrUnknownHandle     = errors.New("unknown OCI container handle")
)

// Capabilities describe only settings sent to the configured engine. The
// engine and host must be configured and maintained by the operator.
type Capabilities struct {
	Runtime              domain.RuntimeKind `json:"runtime"`
	Engine               string             `json:"engine"`
	EnforcesCPU          bool               `json:"enforces_cpu"`
	EnforcesMemory       bool               `json:"enforces_memory"`
	EnforcesPIDs         bool               `json:"enforces_pids"`
	SupportsHealth       bool               `json:"supports_health_checks"`
	HealthChecks         []string           `json:"health_checks"`
	SupportsLogCapture   bool               `json:"supports_log_capture"`
	SupportsLocalVolumes bool               `json:"supports_local_volumes"`
}

// Prepared contains a validated immutable image reference and command.
type Prepared struct {
	runtimeID string
	image     string
	args      []string
	env       []string
	workdir   string
	labels    map[string]string
	limits    *domain.ResourceLimits
	readonly  bool
	mounts    []volumeMount
}

// Handle identifies an engine-owned container by a generated name. It is not
// a host process ID or a credential.
type Handle struct {
	ID string `json:"id"`
}

type ProcessState string

const (
	ProcessCreated ProcessState = "created"
	ProcessRunning ProcessState = "running"
	ProcessExited  ProcessState = "exited"
)

type ProcessStatus struct {
	ID       string       `json:"id"`
	State    ProcessState `json:"state"`
	ExitCode int          `json:"exit_code"`
}

// LogOutput contains bounded stdout and stderr tails from an OCI container.
type LogOutput struct {
	Stdout string
	Stderr string
}

// Runtime manages containers using the Docker/Podman-compatible CLI.
type Runtime struct {
	mu           sync.Mutex
	engine       string
	identity     string
	recoveryFile string
	volumeRoot   string
	registry     map[string]registryEntry
	known        map[string]OwnerIdentity
	closed       bool
}

// New detects Podman first and Docker second using PATH. No engine is started
// or installed automatically.
func New() (*Runtime, error) {
	for _, name := range []string{"podman", "docker"} {
		path, err := exec.LookPath(name)
		if err == nil {
			return NewWithEngine(path)
		}
	}
	return nil, errors.New("no supported OCI CLI found on PATH (looked for podman and docker)")
}

// NewWithEngine creates an adapter using the explicitly selected CLI.
func NewWithEngine(engine string) (*Runtime, error) {
	return newWithEngine(engine, "")
}

// NewWithRecoveryFile detects an engine and uses a private durable registry
// for container recovery across agent restarts.
func NewWithRecoveryFile(recoveryFile string) (*Runtime, error) {
	for _, name := range []string{"podman", "docker"} {
		path, err := exec.LookPath(name)
		if err == nil {
			return NewWithEngineAndRecoveryFile(path, recoveryFile)
		}
	}
	return nil, errors.New("no supported OCI CLI found on PATH (looked for podman and docker)")
}

// NewWithEngineAndRecoveryFile uses an explicitly selected CLI and a private
// durable registry. Its stored runtime ID remains stable when reopened.
func NewWithEngineAndRecoveryFile(engine, recoveryFile string) (*Runtime, error) {
	return NewWithEngineRecoveryAndVolumeRoot(engine, recoveryFile, "")
}

// NewWithEngineRecoveryAndVolumeRoot enables persistent local claims only when
// volumeRoot is an existing private directory resolved without symlinks.
func NewWithEngineRecoveryAndVolumeRoot(engine, recoveryFile, volumeRoot string) (*Runtime, error) {
	if strings.TrimSpace(recoveryFile) == "" {
		return nil, errors.New("OCI recovery file path is required")
	}
	recoveryFile, err := filepath.Abs(recoveryFile)
	if err != nil {
		return nil, fmt.Errorf("resolve OCI recovery file: %w", err)
	}
	if err := ensurePrivateRecoveryDirectory(filepath.Dir(recoveryFile)); err != nil {
		return nil, err
	}
	root, err := validateVolumeRoot(volumeRoot)
	if err != nil {
		return nil, err
	}
	return newWithEngine(engine, recoveryFile, root)
}

func newWithEngine(engine, recoveryFile string, volumeRoots ...string) (*Runtime, error) {
	if strings.TrimSpace(engine) == "" || strings.ContainsRune(engine, '\x00') {
		return nil, errors.New("OCI engine executable is required")
	}
	path, err := exec.LookPath(engine)
	if err != nil {
		return nil, fmt.Errorf("find OCI engine: %w", err)
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve OCI engine: %w", err)
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, fmt.Errorf("create OCI runtime identity: %w", err)
	}
	identity := hex.EncodeToString(id[:])
	volumeRoot := ""
	if len(volumeRoots) > 0 {
		volumeRoot = volumeRoots[0]
	}
	registry := make(map[string]registryEntry)
	if recoveryFile != "" {
		markerExists, err := readRecoveryMarker(recoveryMarkerPath(recoveryFile))
		if err != nil {
			return nil, err
		}
		snapshot, exists, err := readRegistry(recoveryFile)
		if err != nil {
			return nil, err
		}
		if markerExists && !exists {
			return nil, errors.New("OCI recovery registry is missing after initialization; refusing to assume no containers are running")
		}
		if exists {
			identity = snapshot.RuntimeID
			registry = snapshot.Entries
		}
		r := &Runtime{engine: path, identity: identity, recoveryFile: recoveryFile, volumeRoot: volumeRoot, registry: registry, known: make(map[string]OwnerIdentity)}
		if !exists {
			// Initialize the empty registry first, then publish its marker before
			// any owned container can be started.
			if err := r.persistRegistryLocked(); err != nil {
				return nil, fmt.Errorf("initialize OCI recovery registry: %w", err)
			}
		}
		if !markerExists {
			if err := createRecoveryMarker(recoveryMarkerPath(recoveryFile)); err != nil {
				return nil, err
			}
		}
		return r, nil
	}
	return &Runtime{engine: path, identity: identity, recoveryFile: recoveryFile, volumeRoot: volumeRoot, registry: registry, known: make(map[string]OwnerIdentity)}, nil
}

func (r *Runtime) Capabilities(ctx context.Context) (Capabilities, error) {
	if ctx == nil {
		return Capabilities{}, errors.New("OCI capabilities context is required")
	}
	if err := ctx.Err(); err != nil {
		return Capabilities{}, err
	}
	return Capabilities{
		Runtime: domain.RuntimeOCI, Engine: filepath.Base(r.engine),
		EnforcesCPU: true, EnforcesMemory: true, EnforcesPIDs: true,
		SupportsHealth: true, HealthChecks: []string{"process"}, SupportsLogCapture: true,
		SupportsLocalVolumes: r.volumeRoot != "",
	}, nil
}

// VerifyAvailable confirms that the selected CLI can reach its engine before
// the daemon advertises OCI workloads as runnable.
func (r *Runtime) VerifyAvailable(ctx context.Context) error {
	if ctx == nil {
		return errors.New("OCI availability context is required")
	}
	if _, err := r.run(ctx, "info"); err != nil {
		return fmt.Errorf("verify OCI engine availability: %w", err)
	}
	return nil
}

// Close prevents new container starts after daemon shutdown.
func (r *Runtime) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	return nil
}

// Prepare rejects requirements that this CLI adapter cannot prove or enforce.
// Every accepted image reference is pinned to the same SHA-256 in spec.Digest.
func (r *Runtime) Prepare(ctx context.Context, spec domain.AtomSpec) (Prepared, error) {
	if len(spec.SecretRefs) != 0 {
		return Prepared{}, errors.New("protected secret references must be resolved before OCI preparation")
	}
	if ctx == nil {
		return Prepared{}, errors.New("OCI prepare context is required")
	}
	if err := ctx.Err(); err != nil {
		return Prepared{}, err
	}
	if spec.Runtime != domain.RuntimeOCI {
		return Prepared{}, fmt.Errorf("OCI runtime cannot run runtime %q", spec.Runtime)
	}
	if spec.Artifact == "" || len(spec.Artifact) > 4096 || strings.ContainsAny(spec.Artifact, "\x00\r\n") {
		return Prepared{}, errors.New("OCI artifact must be an image reference without control characters")
	}
	if !validSHA256(spec.Digest) || !strings.HasSuffix(spec.Artifact, "@"+spec.Digest) {
		return Prepared{}, errors.New("OCI artifact must be pinned as image@sha256:<64 lowercase hex> and match digest")
	}
	if spec.Security.VerifySignature {
		return Prepared{}, fmt.Errorf("OCI image signature verification is not configured: %w", ErrUnsupportedPolicy)
	}
	if spec.Security.Privileged || spec.Security.Isolation == domain.IsolationStrong {
		return Prepared{}, fmt.Errorf("privileged and strong isolation are unsupported: %w", ErrUnsupportedPolicy)
	}
	if spec.Security.Isolation != "" && spec.Security.Isolation != domain.IsolationTrusted && spec.Security.Isolation != domain.IsolationRestricted {
		return Prepared{}, fmt.Errorf("unknown isolation class %q: %w", spec.Security.Isolation, ErrUnsupportedPolicy)
	}
	if spec.Security.MemoryRequired || spec.Security.NetworkRequired || spec.Network.Required {
		return Prepared{}, fmt.Errorf("required memory hardening or network policy is unsupported: %w", ErrUnsupportedPolicy)
	}
	if len(spec.Network.Bonds) > 0 {
		return Prepared{}, fmt.Errorf("network Bonds cannot be enforced: %w", ErrUnsupportedPolicy)
	}
	if !validObjectName(spec.Name) || spec.Namespace != "" && !validObjectName(spec.Namespace) {
		return Prepared{}, errors.New("OCI workload name and namespace must be lowercase DNS-style labels")
	}
	if len(spec.Volumes) > 0 && r.volumeRoot == "" {
		return Prepared{}, errors.New("OCI local persistent volumes require an operator-configured private volume root")
	}
	if len(spec.Volumes) > 0 && !validVolumeOwnerID(spec.RuntimeOwnerID) {
		return Prepared{}, errors.New("persistent OCI volume preparation requires the stable Atomik atom ID")
	}
	if err := validateVolumeClaims(spec.Volumes); err != nil {
		return Prepared{}, fmt.Errorf("invalid OCI persistent volume declaration: %w", err)
	}
	if spec.WorkingDir != "" && (!path.IsAbs(spec.WorkingDir) || strings.ContainsRune(spec.WorkingDir, '\x00') || strings.ContainsRune(spec.WorkingDir, '\\')) {
		return Prepared{}, errors.New("OCI working_dir must be an absolute container path")
	}
	if spec.Health.Kind != "" && spec.Health.Kind != "process" {
		return Prepared{}, fmt.Errorf("OCI adapter only supports process health checks: %w", ErrUnsupportedPolicy)
	}
	if spec.Resources.Limits != nil {
		l := *spec.Resources.Limits
		if l.CPUMilli < 0 || l.MemoryBytes < 0 || l.PIDs < 0 || l.CPUMilli == 0 && l.MemoryBytes == 0 && l.PIDs == 0 {
			return Prepared{}, errors.New("OCI resource limits must contain a positive supported value")
		}
	}
	for key, value := range spec.Environment {
		if key == "" || strings.ContainsAny(key, "=\x00\r\n") || strings.ContainsAny(value, "\x00\r\n") {
			return Prepared{}, fmt.Errorf("invalid OCI environment variable %q", key)
		}
	}
	args := append([]string(nil), spec.Args...)
	for _, arg := range args {
		if strings.ContainsRune(arg, '\x00') {
			return Prepared{}, errors.New("OCI command argument contains NUL")
		}
	}
	envKeys := make([]string, 0, len(spec.Environment))
	for key := range spec.Environment {
		envKeys = append(envKeys, key)
	}
	sort.Strings(envKeys)
	env := make([]string, 0, len(envKeys))
	for _, key := range envKeys {
		env = append(env, key+"="+spec.Environment[key])
	}
	labels := map[string]string{"io.k18labs.atomik.runtime": r.identity}
	if spec.Namespace != "" {
		labels["io.k18labs.atomik.namespace"] = spec.Namespace
	}
	labels["io.k18labs.atomik.name"] = spec.Name
	var limits *domain.ResourceLimits
	if spec.Resources.Limits != nil {
		copy := *spec.Resources.Limits
		limits = &copy
	}
	mounts := make([]volumeMount, 0, len(spec.Volumes))
	for _, claim := range spec.Volumes {
		source, err := persistentClaimPath(r.volumeRoot, spec.RuntimeOwnerID, claim.Name)
		if err != nil {
			return Prepared{}, fmt.Errorf("prepare persistent volume claim %q: %w", claim.Name, err)
		}
		mounts = append(mounts, volumeMount{source: source, target: claim.MountPath})
	}
	return Prepared{runtimeID: r.identity, image: spec.Artifact, args: args, env: env, workdir: spec.WorkingDir, labels: labels, limits: limits, readonly: true, mounts: mounts}, nil
}

func validObjectName(value string) bool {
	if len(value) < 1 || len(value) > 63 || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for i, c := range value {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' && i > 0 && i < len(value)-1 {
			continue
		}
		return false
	}
	return true
}

func validSHA256(value string) bool {
	if len(value) != len("sha256:")+64 || !strings.HasPrefix(value, "sha256:") {
		return false
	}
	for _, c := range value[len("sha256:"):] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (r *Runtime) Start(ctx context.Context, prepared Prepared) (Handle, error) {
	if r.recoveryFile != "" {
		return Handle{}, errors.New("durable OCI starts require StartOwned with workload identity")
	}
	return r.start(ctx, prepared, OwnerIdentity{}, false)
}

// StartOwned adds durable Atomik ownership labels and persists the container
// launch intent before asking the engine to create it.
func (r *Runtime) StartOwned(ctx context.Context, prepared Prepared, owner OwnerIdentity) (Handle, error) {
	if err := validateOwner(owner); err != nil {
		return Handle{}, err
	}
	return r.start(ctx, prepared, owner, true)
}

func (r *Runtime) start(ctx context.Context, prepared Prepared, owner OwnerIdentity, owned bool) (Handle, error) {
	if ctx == nil {
		return Handle{}, errors.New("OCI start context is required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return Handle{}, errors.New("OCI runtime is closed")
	}
	if prepared.runtimeID != r.identity || prepared.image == "" {
		return Handle{}, errors.New("prepared workload was not created by this OCI runtime")
	}
	if r.recoveryFile != "" && !owned {
		return Handle{}, errors.New("durable OCI starts require a workload owner identity")
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return Handle{}, fmt.Errorf("generate container name: %w", err)
	}
	name := "atomik-" + hex.EncodeToString(raw[:])
	labels := make(map[string]string, len(prepared.labels)+5)
	for key, value := range prepared.labels {
		labels[key] = value
	}
	if owned {
		for key, value := range ownerLabels(owner) {
			labels[key] = value
		}
	}
	if r.recoveryFile != "" {
		if len(r.registry) >= maxRegistryEntries {
			return Handle{}, errors.New("OCI recovery registry reached its 4096-container limit")
		}
		r.registry[name] = registryEntry{Owner: owner, CreatedAt: time.Now().UTC()}
		if err := r.persistRegistryLocked(); err != nil {
			delete(r.registry, name)
			return Handle{}, fmt.Errorf("persist OCI launch intent: %w", err)
		}
	}
	args := []string{"create", "--name", name, "--label", "io.k18labs.atomik.runtime=" + r.identity}
	labelKeys := make([]string, 0, len(labels))
	for key := range labels {
		labelKeys = append(labelKeys, key)
	}
	sort.Strings(labelKeys)
	for _, key := range labelKeys {
		value := labels[key]
		if key != "io.k18labs.atomik.runtime" {
			args = append(args, "--label", key+"="+value)
		}
	}
	if prepared.readonly {
		args = append(args, "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges")
	}
	for _, mount := range prepared.mounts {
		args = append(args, "--mount", "type=bind,source="+mount.source+",target="+mount.target+",rw")
	}
	// No Bond or network-provider policy is currently supported. Prevent the
	// engine's default bridge from granting unspecified network access.
	args = append(args, "--network", "none")
	if prepared.workdir != "" {
		args = append(args, "--workdir", prepared.workdir)
	}
	for _, value := range prepared.env {
		args = append(args, "--env", value)
	}
	if prepared.limits != nil {
		l := prepared.limits
		if l.CPUMilli > 0 {
			args = append(args, "--cpus", strconv.FormatFloat(float64(l.CPUMilli)/1000, 'f', 3, 64))
		}
		if l.MemoryBytes > 0 {
			args = append(args, "--memory", strconv.FormatInt(l.MemoryBytes, 10))
		}
		if l.PIDs > 0 {
			args = append(args, "--pids-limit", strconv.FormatInt(l.PIDs, 10))
		}
	}
	args = append(args, prepared.image)
	args = append(args, prepared.args...)
	output, err := r.run(ctx, args...)
	if err != nil {
		return Handle{}, errors.Join(fmt.Errorf("create OCI container: %w", err), r.removeFailedStart(name))
	}
	if !validContainerID(output) {
		return Handle{}, errors.Join(errors.New("OCI engine returned a malformed container ID"), r.removeFailedStart(name))
	}
	// Container name is generated locally and constrained here; never accept an
	// engine-provided value as a future CLI argument.
	h := Handle{ID: name}
	if _, err := r.run(ctx, "start", name); err != nil {
		return Handle{}, errors.Join(fmt.Errorf("start OCI container: %w", err), r.removeFailedStart(name))
	}
	r.known[name] = owner
	return h, nil
}

func (r *Runtime) removeFailedStart(name string) error {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	if _, err := r.run(ctx, "rm", "--force", name); err != nil {
		return fmt.Errorf("remove failed OCI container: %w", err)
	}
	if r.recoveryFile != "" {
		entry := r.registry[name]
		delete(r.registry, name)
		if err := r.persistRegistryLocked(); err != nil {
			r.registry[name] = entry
			return fmt.Errorf("remove failed OCI launch intent: %w", err)
		}
	}
	return nil
}

func validContainerID(value string) bool {
	if len(value) < 12 || len(value) > 64 || strings.TrimSpace(value) != value {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (r *Runtime) Inspect(ctx context.Context, handle Handle) (ProcessStatus, error) {
	if !r.knownHandle(handle) {
		return ProcessStatus{}, ErrUnknownHandle
	}
	output, err := r.run(ctx, "inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}", handle.ID)
	if err != nil {
		return ProcessStatus{}, fmt.Errorf("inspect OCI container: %w", err)
	}
	fields := strings.Fields(output)
	if len(fields) != 2 {
		return ProcessStatus{}, errors.New("OCI engine returned malformed inspect state")
	}
	status := ProcessStatus{ID: handle.ID}
	switch fields[0] {
	case "created":
		status.State = ProcessCreated
	case "running":
		status.State = ProcessRunning
	case "exited", "dead":
		status.State = ProcessExited
	default:
		return ProcessStatus{}, fmt.Errorf("OCI engine returned unsupported state %q", fields[0])
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil || code < 0 {
		return ProcessStatus{}, errors.New("OCI engine returned invalid exit code")
	}
	status.ExitCode = code
	return status, nil
}

func (r *Runtime) Stop(ctx context.Context, handle Handle, grace time.Duration) error {
	if !r.knownHandle(handle) {
		return ErrUnknownHandle
	}
	if grace < 0 {
		grace = 0
	}
	seconds := int(grace.Round(time.Second) / time.Second)
	if _, err := r.run(ctx, "stop", "--time", strconv.Itoa(seconds), handle.ID); err != nil {
		// Engine returns an error when a container is already stopped. Confirm
		// state before deciding whether that is a harmless repeated stop.
		status, inspectErr := r.Inspect(ctx, handle)
		if inspectErr == nil && status.State == ProcessExited {
			return nil
		}
		return errors.Join(fmt.Errorf("stop OCI container: %w", err), inspectErr)
	}
	status, err := r.Inspect(ctx, handle)
	if err != nil {
		return err
	}
	if status.State != ProcessExited {
		return errors.New("OCI engine did not confirm container exit")
	}
	return nil
}

func (r *Runtime) Cleanup(ctx context.Context, handle Handle) error {
	if !r.knownHandle(handle) {
		return ErrUnknownHandle
	}
	status, err := r.Inspect(ctx, handle)
	if err != nil {
		return err
	}
	if status.State != ProcessExited {
		return errors.New("cannot remove OCI container before confirmed exit")
	}
	if _, err := r.run(ctx, "rm", handle.ID); err != nil {
		return fmt.Errorf("remove OCI container: %w", err)
	}
	r.mu.Lock()
	if r.recoveryFile != "" {
		entry := r.registry[handle.ID]
		delete(r.registry, handle.ID)
		if err := r.persistRegistryLocked(); err != nil {
			r.registry[handle.ID] = entry
			r.mu.Unlock()
			return fmt.Errorf("remove OCI recovery record: %w", err)
		}
	}
	delete(r.known, handle.ID)
	r.mu.Unlock()
	return nil
}

func (r *Runtime) Logs(ctx context.Context, handle Handle) (io.ReadCloser, error) {
	logs, err := r.LogStreams(ctx, handle)
	if err != nil {
		return nil, err
	}
	combined := logs.Stdout
	if logs.Stderr != "" {
		if combined != "" && !strings.HasSuffix(combined, "\n") {
			combined += "\n"
		}
		combined += "[stderr]\n" + logs.Stderr
	}
	return io.NopCloser(strings.NewReader(combined)), nil
}

// LogStreams returns independently bounded stream tails for the adapter layer.
func (r *Runtime) LogStreams(ctx context.Context, handle Handle) (LogOutput, error) {
	if !r.knownHandle(handle) {
		return LogOutput{}, ErrUnknownHandle
	}
	if ctx == nil {
		return LogOutput{}, errors.New("OCI log context is required")
	}
	commandCtx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(commandCtx, r.engine, "logs", "--tail", "1000", handle.ID)
	var stdout, stderr tailBuffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if err != nil {
		cause := err
		if errors.Is(commandCtx.Err(), context.DeadlineExceeded) {
			cause = commandCtx.Err()
		}
		message := strings.TrimSpace(stderr.String())
		if message != "" {
			return LogOutput{}, fmt.Errorf("read OCI container logs: %w: %s", cause, message)
		}
		return LogOutput{}, fmt.Errorf("read OCI container logs: %w", cause)
	}
	return LogOutput{Stdout: stdout.String(), Stderr: stderr.String()}, nil
}

func (r *Runtime) knownHandle(handle Handle) bool {
	if handle.ID == "" {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.known[handle.ID]
	return ok
}

func (r *Runtime) run(parent context.Context, args ...string) (string, error) {
	if parent == nil {
		return "", errors.New("OCI command context is required")
	}
	ctx, cancel := context.WithTimeout(parent, commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.engine, args...)
	var stdout, stderr boundedBuffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		cause := err
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			cause = ctx.Err()
		}
		message := strings.TrimSpace(stderr.String())
		if message != "" {
			return "", fmt.Errorf("%w: %s", cause, message)
		}
		return "", cause
	}
	if stdout.overflow || stderr.overflow {
		return "", errors.New("OCI engine output exceeded 64 KiB limit")
	}
	return strings.TrimSpace(stdout.String()), nil
}

type boundedBuffer struct {
	data     []byte
	overflow bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if len(b.data)+len(p) > maxOutputBytes {
		b.overflow = true
		remaining := maxOutputBytes - len(b.data)
		if remaining > 0 {
			b.data = append(b.data, p[:remaining]...)
		}
		return len(p), nil
	}
	b.data = append(b.data, p...)
	return len(p), nil
}
func (b *boundedBuffer) String() string { return string(b.data) }

type tailBuffer struct{ data []byte }

func (b *tailBuffer) Write(p []byte) (int, error) {
	if len(p) >= maxOutputBytes {
		b.data = append(b.data[:0], p[len(p)-maxOutputBytes:]...)
		return len(p), nil
	}
	if overflow := len(b.data) + len(p) - maxOutputBytes; overflow > 0 {
		copy(b.data, b.data[overflow:])
		b.data = b.data[:len(b.data)-overflow]
	}
	b.data = append(b.data, p...)
	return len(p), nil
}

func (b *tailBuffer) String() string { return string(b.data) }
