// Package adapter provides a runtime-neutral lifecycle surface. It does not
// make a runtime eligible for scheduling or admission; callers must still
// advertise only capabilities that the selected adapter actually enforces.
package adapter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/runtime/native"
	"github.com/k18labs/atomik/internal/runtime/oci"
	"github.com/k18labs/atomik/internal/runtime/wasm"
)

const MaxLogBytes = 64 << 10

var ErrRuntimeUnavailable = errors.New("requested workload runtime is unavailable")

type NativeRuntime interface {
	Prepare(context.Context, domain.AtomSpec) (native.Prepared, error)
	Start(context.Context, native.Prepared) (native.Handle, error)
	StartOwned(context.Context, native.Prepared, native.WorkloadIdentity) (native.Handle, error)
	Inspect(context.Context, native.Handle) (native.ProcessStatus, error)
	Logs(context.Context, native.Handle) (native.LogOutput, error)
	Stop(context.Context, native.Handle, time.Duration) error
	Cleanup(context.Context, native.Handle) error
	Recover(context.Context) ([]native.RecoveredProcess, error)
}

type OCIRuntime interface {
	Prepare(context.Context, domain.AtomSpec) (oci.Prepared, error)
	Start(context.Context, oci.Prepared) (oci.Handle, error)
	StartOwned(context.Context, oci.Prepared, oci.OwnerIdentity) (oci.Handle, error)
	Inspect(context.Context, oci.Handle) (oci.ProcessStatus, error)
	Logs(context.Context, oci.Handle) (io.ReadCloser, error)
	Stop(context.Context, oci.Handle, time.Duration) error
	Cleanup(context.Context, oci.Handle) error
	Recover(context.Context) ([]oci.RecoveredContainer, error)
}

type WASMRuntime interface {
	Prepare(context.Context, domain.AtomSpec) (wasm.Prepared, error)
	Start(context.Context, wasm.Prepared) (wasm.Handle, error)
	StartOwned(context.Context, wasm.Prepared, wasm.WorkloadIdentity) (wasm.Handle, error)
	Inspect(context.Context, wasm.Handle) (wasm.ProcessStatus, error)
	Logs(context.Context, wasm.Handle) (wasm.LogOutput, error)
	Stop(context.Context, wasm.Handle, time.Duration) error
	Cleanup(context.Context, wasm.Handle) error
	Recover(context.Context) ([]wasm.RecoveredProcess, error)
}

type WorkloadIdentity struct {
	AtomID       string
	Generation   int64
	Replica      int
	AssignmentID string
	FencingEpoch int64
}

// Prepared is an opaque request produced by this Runtime. Its runtime-specific
// payload cannot be substituted across adapters.
type Prepared struct {
	runtime domain.RuntimeKind
	native  native.Prepared
	oci     oci.Prepared
	wasm    wasm.Prepared
	secrets []string
}

type Handle struct {
	Runtime domain.RuntimeKind `json:"runtime"`
	ID      string             `json:"id"`
	native  native.Handle
	oci     oci.Handle
	wasm    wasm.Handle
	secrets []string
}

type ProcessState string

const (
	ProcessCreated ProcessState = "created"
	ProcessRunning ProcessState = "running"
	ProcessExited  ProcessState = "exited"
)

type ProcessStatus struct {
	ID         string       `json:"id"`
	PID        int          `json:"pid,omitempty"`
	State      ProcessState `json:"state"`
	ExitCode   *int         `json:"exit_code,omitempty"`
	StartedAt  time.Time    `json:"started_at,omitempty"`
	FinishedAt time.Time    `json:"finished_at,omitempty"`
	Error      string       `json:"error,omitempty"`
}

type LogOutput struct {
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
	Limit  int    `json:"limit_bytes_per_stream"`
}

type RecoveredProcess struct {
	Runtime domain.RuntimeKind
	Owner   WorkloadIdentity
	Handle  Handle
	Status  ProcessStatus
	Unknown string
}

type Runtime struct {
	native NativeRuntime
	oci    OCIRuntime
	wasm   WASMRuntime
}

func secretValuesForSpec(spec domain.AtomSpec) []string {
	values := make([]string, 0, len(spec.SecretEnvKeys))
	for _, key := range spec.SecretEnvKeys {
		if value := spec.Environment[key]; value != "" {
			values = append(values, value)
		}
	}
	sort.Strings(values)
	return values
}

func redactLogOutput(logs LogOutput, values []string) LogOutput {
	for _, value := range values {
		if value == "" {
			continue
		}
		logs.Stdout = strings.ReplaceAll(logs.Stdout, value, "[REDACTED]")
		logs.Stderr = strings.ReplaceAll(logs.Stderr, value, "[REDACTED]")
	}
	logs.Stdout = tail(logs.Stdout, MaxLogBytes)
	logs.Stderr = tail(logs.Stderr, MaxLogBytes)
	return logs
}

func New(nativeRuntime NativeRuntime, ociRuntime OCIRuntime, wasmRuntimes ...WASMRuntime) (*Runtime, error) {
	if len(wasmRuntimes) > 1 {
		return nil, errors.New("only one WASM runtime adapter may be configured")
	}
	var wasmRuntime WASMRuntime
	if len(wasmRuntimes) == 1 {
		wasmRuntime = wasmRuntimes[0]
	}
	if isNilAdapter(nativeRuntime) {
		nativeRuntime = nil
	}
	if isNilAdapter(ociRuntime) {
		ociRuntime = nil
	}
	if isNilAdapter(wasmRuntime) {
		wasmRuntime = nil
	}
	if nativeRuntime == nil && ociRuntime == nil && wasmRuntime == nil {
		return nil, errors.New("at least one runtime adapter is required")
	}
	return &Runtime{native: nativeRuntime, oci: ociRuntime, wasm: wasmRuntime}, nil
}

func isNilAdapter(adapter any) bool {
	if adapter == nil {
		return true
	}
	value := reflect.ValueOf(adapter)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}

// Available reports whether this adapter has a concrete implementation for a
// runtime. Callers use it to publish only schedulable runtime choices.
func (r *Runtime) Available(kind domain.RuntimeKind) bool {
	switch kind {
	case domain.RuntimeNative:
		return r.native != nil
	case domain.RuntimeOCI:
		return r.oci != nil
	case domain.RuntimeWASM:
		return r.wasm != nil
	default:
		return false
	}
}

func (r *Runtime) Prepare(ctx context.Context, spec domain.AtomSpec) (Prepared, error) {
	if len(spec.SecretRefs) != 0 {
		return Prepared{}, errors.New("protected secret references must be resolved before runtime preparation")
	}
	secretValues := secretValuesForSpec(spec)
	switch spec.Runtime {
	case domain.RuntimeNative:
		if r.native == nil {
			return Prepared{}, fmt.Errorf("native: %w", ErrRuntimeUnavailable)
		}
		prepared, err := r.native.Prepare(ctx, spec)
		return Prepared{runtime: domain.RuntimeNative, native: prepared, secrets: secretValues}, err
	case domain.RuntimeOCI:
		if r.oci == nil {
			return Prepared{}, fmt.Errorf("oci: %w", ErrRuntimeUnavailable)
		}
		prepared, err := r.oci.Prepare(ctx, spec)
		return Prepared{runtime: domain.RuntimeOCI, oci: prepared, secrets: secretValues}, err
	case domain.RuntimeWASM:
		if r.wasm == nil {
			return Prepared{}, fmt.Errorf("wasm: %w", ErrRuntimeUnavailable)
		}
		prepared, err := r.wasm.Prepare(ctx, spec)
		return Prepared{runtime: domain.RuntimeWASM, wasm: prepared, secrets: secretValues}, err
	default:
		return Prepared{}, fmt.Errorf("runtime %q: %w", spec.Runtime, ErrRuntimeUnavailable)
	}
}

func (r *Runtime) Start(ctx context.Context, prepared Prepared) (Handle, error) {
	switch prepared.runtime {
	case domain.RuntimeNative:
		if r.native == nil {
			return Handle{}, ErrRuntimeUnavailable
		}
		handle, err := r.native.Start(ctx, prepared.native)
		return Handle{Runtime: domain.RuntimeNative, ID: handle.ID, native: handle, secrets: append([]string(nil), prepared.secrets...)}, err
	case domain.RuntimeOCI:
		if r.oci == nil {
			return Handle{}, ErrRuntimeUnavailable
		}
		handle, err := r.oci.Start(ctx, prepared.oci)
		return Handle{Runtime: domain.RuntimeOCI, ID: handle.ID, oci: handle, secrets: append([]string(nil), prepared.secrets...)}, err
	case domain.RuntimeWASM:
		if r.wasm == nil {
			return Handle{}, ErrRuntimeUnavailable
		}
		handle, err := r.wasm.Start(ctx, prepared.wasm)
		return Handle{Runtime: domain.RuntimeWASM, ID: handle.ID, wasm: handle, secrets: append([]string(nil), prepared.secrets...)}, err
	default:
		return Handle{}, errors.New("prepared workload has no supported runtime identity")
	}
}

func (r *Runtime) StartOwned(ctx context.Context, prepared Prepared, owner WorkloadIdentity) (Handle, error) {
	switch prepared.runtime {
	case domain.RuntimeNative:
		if r.native == nil {
			return Handle{}, ErrRuntimeUnavailable
		}
		handle, err := r.native.StartOwned(ctx, prepared.native, native.WorkloadIdentity{
			AtomID: owner.AtomID, Generation: owner.Generation, Replica: owner.Replica,
			AssignmentID: owner.AssignmentID, FencingEpoch: owner.FencingEpoch,
		})
		return Handle{Runtime: domain.RuntimeNative, ID: handle.ID, native: handle, secrets: append([]string(nil), prepared.secrets...)}, err
	case domain.RuntimeOCI:
		if r.oci == nil {
			return Handle{}, ErrRuntimeUnavailable
		}
		handle, err := r.oci.StartOwned(ctx, prepared.oci, oci.OwnerIdentity{
			AtomID: owner.AtomID, Generation: owner.Generation, Replica: owner.Replica,
			AssignmentID: owner.AssignmentID, FencingEpoch: owner.FencingEpoch,
		})
		return Handle{Runtime: domain.RuntimeOCI, ID: handle.ID, oci: handle, secrets: append([]string(nil), prepared.secrets...)}, err
	case domain.RuntimeWASM:
		if r.wasm == nil {
			return Handle{}, ErrRuntimeUnavailable
		}
		handle, err := r.wasm.StartOwned(ctx, prepared.wasm, wasm.WorkloadIdentity{
			AtomID: owner.AtomID, Generation: owner.Generation, Replica: owner.Replica,
			AssignmentID: owner.AssignmentID, FencingEpoch: owner.FencingEpoch,
		})
		return Handle{Runtime: domain.RuntimeWASM, ID: handle.ID, wasm: handle, secrets: append([]string(nil), prepared.secrets...)}, err
	default:
		return Handle{}, errors.New("prepared workload has no supported runtime identity")
	}
}

func (r *Runtime) Inspect(ctx context.Context, handle Handle) (ProcessStatus, error) {
	switch handle.Runtime {
	case domain.RuntimeNative:
		if r.native == nil {
			return ProcessStatus{}, ErrRuntimeUnavailable
		}
		status, err := r.native.Inspect(ctx, handle.native)
		return ProcessStatus{ID: status.ID, PID: status.PID, State: ProcessState(status.State), ExitCode: status.ExitCode,
			StartedAt: status.StartedAt, FinishedAt: status.FinishedAt, Error: status.Error}, err
	case domain.RuntimeOCI:
		if r.oci == nil {
			return ProcessStatus{}, ErrRuntimeUnavailable
		}
		status, err := r.oci.Inspect(ctx, handle.oci)
		var exitCode *int
		if err == nil {
			code := status.ExitCode
			exitCode = &code
		}
		return ProcessStatus{ID: status.ID, State: ProcessState(status.State), ExitCode: exitCode}, err
	case domain.RuntimeWASM:
		if r.wasm == nil {
			return ProcessStatus{}, ErrRuntimeUnavailable
		}
		status, err := r.wasm.Inspect(ctx, handle.wasm)
		return ProcessStatus{ID: status.ID, State: ProcessState(status.State), ExitCode: status.ExitCode, Error: status.Error}, err
	default:
		return ProcessStatus{}, errors.New("process handle has no supported runtime identity")
	}
}

func (r *Runtime) Logs(ctx context.Context, handle Handle) (LogOutput, error) {
	switch handle.Runtime {
	case domain.RuntimeNative:
		if r.native == nil {
			return LogOutput{}, ErrRuntimeUnavailable
		}
		logs, err := r.native.Logs(ctx, handle.native)
		return redactLogOutput(LogOutput{Stdout: logs.Stdout, Stderr: logs.Stderr, Limit: logs.Limit}, handle.secrets), err
	case domain.RuntimeOCI:
		if r.oci == nil {
			return LogOutput{}, ErrRuntimeUnavailable
		}
		if streamReader, ok := r.oci.(interface {
			LogStreams(context.Context, oci.Handle) (oci.LogOutput, error)
		}); ok {
			logs, err := streamReader.LogStreams(ctx, handle.oci)
			if err != nil {
				return LogOutput{}, err
			}
			return redactLogOutput(LogOutput{Stdout: tail(logs.Stdout, MaxLogBytes), Stderr: tail(logs.Stderr, MaxLogBytes), Limit: MaxLogBytes}, handle.secrets), nil
		}
		reader, err := r.oci.Logs(ctx, handle.oci)
		if err != nil {
			return LogOutput{}, err
		}
		defer reader.Close()
		limited, err := io.ReadAll(io.LimitReader(reader, MaxLogBytes+1))
		if err != nil {
			return LogOutput{}, fmt.Errorf("read OCI logs: %w", err)
		}
		return redactLogOutput(LogOutput{Stdout: tail(string(limited), MaxLogBytes), Limit: MaxLogBytes}, handle.secrets), nil
	case domain.RuntimeWASM:
		if r.wasm == nil {
			return LogOutput{}, ErrRuntimeUnavailable
		}
		logs, err := r.wasm.Logs(ctx, handle.wasm)
		if err != nil {
			return LogOutput{}, err
		}
		return redactLogOutput(LogOutput{Stdout: logs.Stdout, Stderr: logs.Stderr, Limit: logs.Limit}, handle.secrets), nil
	default:
		return LogOutput{}, errors.New("process handle has no supported runtime identity")
	}
}

func tail(value string, maxBytes int) string {
	if len(value) > maxBytes {
		return value[len(value)-maxBytes:]
	}
	return value
}

func (r *Runtime) Stop(ctx context.Context, handle Handle, grace time.Duration) error {
	switch handle.Runtime {
	case domain.RuntimeNative:
		if r.native == nil {
			return ErrRuntimeUnavailable
		}
		return r.native.Stop(ctx, handle.native, grace)
	case domain.RuntimeOCI:
		if r.oci == nil {
			return ErrRuntimeUnavailable
		}
		return r.oci.Stop(ctx, handle.oci, grace)
	case domain.RuntimeWASM:
		if r.wasm == nil {
			return ErrRuntimeUnavailable
		}
		return r.wasm.Stop(ctx, handle.wasm, grace)
	default:
		return errors.New("process handle has no supported runtime identity")
	}
}

func (r *Runtime) Cleanup(ctx context.Context, handle Handle) error {
	switch handle.Runtime {
	case domain.RuntimeNative:
		if r.native == nil {
			return ErrRuntimeUnavailable
		}
		return r.native.Cleanup(ctx, handle.native)
	case domain.RuntimeOCI:
		if r.oci == nil {
			return ErrRuntimeUnavailable
		}
		return r.oci.Cleanup(ctx, handle.oci)
	case domain.RuntimeWASM:
		if r.wasm == nil {
			return ErrRuntimeUnavailable
		}
		return r.wasm.Cleanup(ctx, handle.wasm)
	default:
		return errors.New("process handle has no supported runtime identity")
	}
}

func (r *Runtime) Recover(ctx context.Context) ([]RecoveredProcess, error) {
	var recovered []RecoveredProcess
	if r.native != nil {
		items, err := r.native.Recover(ctx)
		for _, item := range items {
			recovered = append(recovered, RecoveredProcess{
				Runtime: domain.RuntimeNative,
				Owner: WorkloadIdentity{AtomID: item.Owner.AtomID, Generation: item.Owner.Generation, Replica: item.Owner.Replica,
					AssignmentID: item.Owner.AssignmentID, FencingEpoch: item.Owner.FencingEpoch},
				Handle: Handle{Runtime: domain.RuntimeNative, ID: item.Handle.ID, native: item.Handle},
				Status: ProcessStatus{ID: item.Status.ID, PID: item.Status.PID, State: ProcessState(item.Status.State), ExitCode: item.Status.ExitCode,
					StartedAt: item.Status.StartedAt, FinishedAt: item.Status.FinishedAt, Error: item.Status.Error}, Unknown: item.Unknown,
			})
		}
		if err != nil {
			return recovered, fmt.Errorf("recover native processes: %w", err)
		}
	}
	if r.oci != nil {
		items, err := r.oci.Recover(ctx)
		for _, item := range items {
			recovered = append(recovered, RecoveredProcess{
				Runtime: domain.RuntimeOCI,
				Owner: WorkloadIdentity{AtomID: item.Owner.AtomID, Generation: item.Owner.Generation, Replica: item.Owner.Replica,
					AssignmentID: item.Owner.AssignmentID, FencingEpoch: item.Owner.FencingEpoch},
				Handle: Handle{Runtime: domain.RuntimeOCI, ID: item.Handle.ID, oci: item.Handle},
				Status: ProcessStatus{ID: item.Status.ID, State: ProcessState(item.Status.State)},
			})
		}
		if err != nil {
			return recovered, fmt.Errorf("recover OCI containers: %w", err)
		}
	}
	if r.wasm != nil {
		items, err := r.wasm.Recover(ctx)
		for _, item := range items {
			recovered = append(recovered, RecoveredProcess{
				Runtime: domain.RuntimeWASM,
				Owner: WorkloadIdentity{AtomID: item.Owner.AtomID, Generation: item.Owner.Generation, Replica: item.Owner.Replica,
					AssignmentID: item.Owner.AssignmentID, FencingEpoch: item.Owner.FencingEpoch},
				Handle: Handle{Runtime: domain.RuntimeWASM, ID: item.Handle.ID, wasm: item.Handle},
				Status: ProcessStatus{ID: item.Status.ID, State: ProcessState(item.Status.State), ExitCode: item.Status.ExitCode, Error: item.Status.Error}, Unknown: item.Unknown,
			})
		}
		if err != nil {
			return recovered, fmt.Errorf("recover WASM guests: %w", err)
		}
	}
	return recovered, nil
}

func (r *Runtime) Close() error {
	var errs []error
	if closer, ok := r.native.(interface{ Close() error }); ok {
		errs = append(errs, closer.Close())
	}
	if closer, ok := r.oci.(interface{ Close() error }); ok {
		errs = append(errs, closer.Close())
	}
	if closer, ok := r.wasm.(interface{ Close() error }); ok {
		errs = append(errs, closer.Close())
	}
	return errors.Join(errs...)
}
