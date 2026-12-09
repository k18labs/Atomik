package adapter

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/runtime/native"
	"github.com/k18labs/atomik/internal/runtime/oci"
)

type nativeRecorder struct {
	prepared, started, stopped, cleaned int
	owner                               native.WorkloadIdentity
	logs                                native.LogOutput
}

func (r *nativeRecorder) Prepare(context.Context, domain.AtomSpec) (native.Prepared, error) {
	r.prepared++
	return native.Prepared{}, nil
}
func (r *nativeRecorder) Start(context.Context, native.Prepared) (native.Handle, error) {
	r.started++
	return native.Handle{ID: "native-handle"}, nil
}
func (r *nativeRecorder) StartOwned(_ context.Context, _ native.Prepared, owner native.WorkloadIdentity) (native.Handle, error) {
	r.owner = owner
	r.started++
	return native.Handle{ID: "native-owned"}, nil
}
func (*nativeRecorder) Inspect(context.Context, native.Handle) (native.ProcessStatus, error) {
	return native.ProcessStatus{ID: "native-handle", State: native.ProcessRunning, PID: 44}, nil
}
func (r *nativeRecorder) Logs(context.Context, native.Handle) (native.LogOutput, error) {
	if r.logs.Limit != 0 {
		return r.logs, nil
	}
	return native.LogOutput{Stdout: "native output", Stderr: "native error", Limit: 10}, nil
}
func (r *nativeRecorder) Stop(context.Context, native.Handle, time.Duration) error {
	r.stopped++
	return nil
}
func (r *nativeRecorder) Cleanup(context.Context, native.Handle) error {
	r.cleaned++
	return nil
}
func (*nativeRecorder) Recover(context.Context) ([]native.RecoveredProcess, error) {
	return nil, nil
}

type ociRecorder struct {
	prepared, started, stopped, cleaned int
	owner                               oci.OwnerIdentity
	logs                                string
}

func (r *ociRecorder) Prepare(context.Context, domain.AtomSpec) (oci.Prepared, error) {
	r.prepared++
	return oci.Prepared{}, nil
}
func (r *ociRecorder) Start(context.Context, oci.Prepared) (oci.Handle, error) {
	r.started++
	return oci.Handle{ID: "oci-handle"}, nil
}
func (r *ociRecorder) StartOwned(_ context.Context, _ oci.Prepared, owner oci.OwnerIdentity) (oci.Handle, error) {
	r.owner = owner
	r.started++
	return oci.Handle{ID: "oci-owned"}, nil
}
func (*ociRecorder) Inspect(context.Context, oci.Handle) (oci.ProcessStatus, error) {
	return oci.ProcessStatus{ID: "oci-handle", State: oci.ProcessRunning}, nil
}
func (r *ociRecorder) Logs(context.Context, oci.Handle) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader(r.logs)), nil
}
func (r *ociRecorder) Stop(context.Context, oci.Handle, time.Duration) error {
	r.stopped++
	return nil
}
func (r *ociRecorder) Cleanup(context.Context, oci.Handle) error {
	r.cleaned++
	return nil
}
func (*ociRecorder) Recover(context.Context) ([]oci.RecoveredContainer, error) {
	return nil, nil
}

func TestRuntimeDispatchesPrepareAndOwnedStartByRuntimeKind(t *testing.T) {
	nativeAdapter, ociAdapter := &nativeRecorder{}, &ociRecorder{}
	runtime, err := New(nativeAdapter, ociAdapter)
	if err != nil {
		t.Fatal(err)
	}
	owner := WorkloadIdentity{AtomID: "atom-a", Generation: 3, Replica: 2, AssignmentID: "assignment-a", FencingEpoch: 4}
	for _, kind := range []domain.RuntimeKind{domain.RuntimeNative, domain.RuntimeOCI} {
		prepared, err := runtime.Prepare(context.Background(), domain.AtomSpec{Runtime: kind})
		if err != nil {
			t.Fatalf("prepare %s: %v", kind, err)
		}
		handle, err := runtime.StartOwned(context.Background(), prepared, owner)
		if err != nil {
			t.Fatalf("start %s: %v", kind, err)
		}
		if handle.Runtime != kind || handle.ID == "" {
			t.Fatalf("handle=%#v want runtime %s", handle, kind)
		}
		status, err := runtime.Inspect(context.Background(), handle)
		if err != nil || status.State != ProcessRunning {
			t.Fatalf("inspect %s: %#v %v", kind, status, err)
		}
		if err := runtime.Stop(context.Background(), handle, time.Second); err != nil {
			t.Fatalf("stop %s: %v", kind, err)
		}
		if err := runtime.Cleanup(context.Background(), handle); err != nil {
			t.Fatalf("cleanup %s: %v", kind, err)
		}
	}
	if nativeAdapter.prepared != 1 || nativeAdapter.started != 1 || nativeAdapter.owner.AssignmentID != owner.AssignmentID || nativeAdapter.owner.FencingEpoch != owner.FencingEpoch {
		t.Fatalf("native dispatch=%#v", nativeAdapter)
	}
	if ociAdapter.prepared != 1 || ociAdapter.started != 1 || ociAdapter.owner.AssignmentID != owner.AssignmentID || ociAdapter.owner.FencingEpoch != owner.FencingEpoch {
		t.Fatalf("OCI dispatch=%#v", ociAdapter)
	}
}

func TestRuntimeFailsClosedForUnavailableAndForgedPreparedRuntime(t *testing.T) {
	runtime, err := New(&nativeRecorder{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.Prepare(context.Background(), domain.AtomSpec{Runtime: domain.RuntimeOCI}); err == nil {
		t.Fatal("unavailable OCI runtime was accepted")
	}
	if _, err := runtime.Start(context.Background(), Prepared{runtime: domain.RuntimeOCI}); err == nil {
		t.Fatal("forged OCI prepared object was accepted")
	}
	if _, err := New(nil, nil); err == nil {
		t.Fatal("empty runtime registry was accepted")
	}
}

func TestRuntimeBoundsOCIOutputAndPreservesNativeStreams(t *testing.T) {
	ociAdapter := &ociRecorder{logs: strings.Repeat("x", MaxLogBytes+10)}
	runtime, err := New(&nativeRecorder{}, ociAdapter)
	if err != nil {
		t.Fatal(err)
	}
	logs, err := runtime.Logs(context.Background(), Handle{Runtime: domain.RuntimeOCI, ID: "oci-handle", oci: oci.Handle{ID: "oci-handle"}})
	if err != nil || len(logs.Stdout) != MaxLogBytes || logs.Stdout != strings.Repeat("x", MaxLogBytes) {
		t.Fatalf("OCI log bound=%d err=%v", len(logs.Stdout), err)
	}
	nativeLogs, err := runtime.Logs(context.Background(), Handle{Runtime: domain.RuntimeNative, ID: "native-handle", native: native.Handle{ID: "native-handle"}})
	if err != nil || nativeLogs.Stdout != "native output" || nativeLogs.Stderr != "native error" {
		t.Fatalf("native logs=%#v err=%v", nativeLogs, err)
	}
}

func TestRuntimeRedactsSecretValuesFromOCIAndNativeLogSnapshots(t *testing.T) {
	const secret = "private-value-42"
	ociAdapter := &ociRecorder{logs: "before " + secret + " after"}
	nativeAdapter := &nativeRecorder{logs: native.LogOutput{Stdout: "before " + secret + " after", Stderr: secret, Limit: MaxLogBytes}}
	runtime, err := New(nativeAdapter, ociAdapter)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := runtime.Prepare(context.Background(), domain.AtomSpec{
		Runtime: domain.RuntimeOCI, Environment: map[string]string{"TOKEN": secret}, SecretEnvKeys: []string{"TOKEN"},
	})
	if err != nil {
		t.Fatal(err)
	}
	handle, err := runtime.StartOwned(context.Background(), prepared, WorkloadIdentity{AtomID: "atom-a", Generation: 1})
	if err != nil {
		t.Fatal(err)
	}
	logs, err := runtime.Logs(context.Background(), handle)
	if err != nil || strings.Contains(logs.Stdout, secret) || !strings.Contains(logs.Stdout, "[REDACTED]") {
		t.Fatalf("OCI secret log redaction=%#v err=%v", logs, err)
	}
	prepared, err = runtime.Prepare(context.Background(), domain.AtomSpec{
		Runtime: domain.RuntimeNative, Environment: map[string]string{"TOKEN": secret}, SecretEnvKeys: []string{"TOKEN"},
	})
	if err != nil {
		t.Fatal(err)
	}
	handle, err = runtime.StartOwned(context.Background(), prepared, WorkloadIdentity{AtomID: "atom-a", Generation: 1})
	if err != nil {
		t.Fatal(err)
	}
	logs, err = runtime.Logs(context.Background(), handle)
	if err != nil || strings.Contains(logs.Stdout+logs.Stderr, secret) {
		t.Fatalf("native secret log redaction=%#v err=%v", logs, err)
	}
}

func TestAdapterReportsOnlyConfiguredRuntimes(t *testing.T) {
	nativeOnly, err := New(&nativeRecorder{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !nativeOnly.Available(domain.RuntimeNative) || nativeOnly.Available(domain.RuntimeOCI) {
		t.Fatal("native-only adapter advertised an unavailable OCI runtime")
	}
	withOCI, err := New(&nativeRecorder{}, &ociRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	if !withOCI.Available(domain.RuntimeNative) || !withOCI.Available(domain.RuntimeOCI) {
		t.Fatal("configured runtime adapter did not report both available runtimes")
	}
}
