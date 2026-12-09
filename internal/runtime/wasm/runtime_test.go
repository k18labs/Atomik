package wasm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
)

func TestPrepareRequiresDigestAndEnforcedMemoryLimit(t *testing.T) {
	runtime := newRuntimeForTest(t)
	path, digest := writeModule(t, emptyModule())
	spec := wasmSpec(path, digest)
	spec.Digest = ""
	if _, err := runtime.Prepare(context.Background(), spec); err == nil {
		t.Fatal("WASM prepare accepted a missing digest")
	}
	spec = wasmSpec(path, "sha256:"+strings.Repeat("0", 64))
	if _, err := runtime.Prepare(context.Background(), spec); err == nil {
		t.Fatal("WASM prepare accepted an artifact digest mismatch")
	}
	spec = wasmSpec(path, digest)
	spec.Resources.Limits = nil
	if _, err := runtime.Prepare(context.Background(), spec); err == nil {
		t.Fatal("WASM prepare accepted a missing guest memory limit")
	}
	spec = wasmSpec(path, digest)
	spec.Resources.MemoryBytes = int64(maxMemoryPages)*wasmPageBytes + 1
	spec.Resources.Limits.MemoryBytes = spec.Resources.MemoryBytes
	if _, err := runtime.Prepare(context.Background(), spec); err == nil {
		t.Fatal("WASM prepare accepted a memory ceiling above the supported wasm32 maximum")
	}
}

func TestPrepareRejectsMemoryExceededByModuleMinimum(t *testing.T) {
	runtime := newRuntimeForTest(t)
	path, digest := writeModule(t, memoryGrowModule(2, 2))
	spec := wasmSpec(path, digest)
	spec.Resources.Limits.MemoryBytes = 1 << 16
	if _, err := runtime.Prepare(context.Background(), spec); err == nil {
		t.Fatal("WASM module with a two page minimum was accepted under a one page ceiling")
	}
}

func TestPrepareRejectsUnsupportedHardLimitsAndHostCapabilities(t *testing.T) {
	runtime := newRuntimeForTest(t)
	path, digest := writeModule(t, emptyModule())
	for _, test := range []struct {
		name   string
		mutate func(*domain.AtomSpec)
	}{
		{"cpu limit", func(spec *domain.AtomSpec) { spec.Resources.Limits.CPUMilli = 1 }},
		{"pid limit", func(spec *domain.AtomSpec) { spec.Resources.Limits.PIDs = 1 }},
		{"filesystem working directory", func(spec *domain.AtomSpec) { spec.WorkingDir = "/tmp" }},
		{"network provider", func(spec *domain.AtomSpec) { spec.Network.Provider = "vnet" }},
		{"network bond", func(spec *domain.AtomSpec) {
			spec.Network.Bonds = []domain.Bond{{Source: "a", Destination: "b", Protocol: "tcp", Ports: []uint16{80}}}
		}},
		{"signature policy", func(spec *domain.AtomSpec) { spec.Security.VerifySignature = true }},
		{"restricted isolation claim", func(spec *domain.AtomSpec) { spec.Security.Isolation = domain.IsolationRestricted }},
	} {
		t.Run(test.name, func(t *testing.T) {
			spec := wasmSpec(path, digest)
			test.mutate(&spec)
			if _, err := runtime.Prepare(context.Background(), spec); err == nil {
				t.Fatal("unsupported WASI capability was accepted")
			}
		})
	}
}

func TestPrepareRejectsNetworkSocketImports(t *testing.T) {
	runtime := newRuntimeForTest(t)
	path, digest := writeModule(t, socketImportModule())
	if _, err := runtime.Prepare(context.Background(), wasmSpec(path, digest)); err == nil {
		t.Fatal("module importing WASI sockets was accepted")
	}
}

func TestPrepareRejectsUnavailableWASIImports(t *testing.T) {
	runtime := newRuntimeForTest(t)
	path, digest := writeModule(t, unsupportedImportModule())
	if _, err := runtime.Prepare(context.Background(), wasmSpec(path, digest)); err == nil {
		t.Fatal("module importing an unavailable WASI host function was accepted")
	}
}

func TestStartInspectAndCleanupWASIProgram(t *testing.T) {
	runtime := newRuntimeForTest(t)
	path, digest := writeModule(t, emptyModule())
	prepared, err := runtime.Prepare(context.Background(), wasmSpec(path, digest))
	if err != nil {
		t.Fatal(err)
	}
	handle, err := runtime.StartOwned(context.Background(), prepared, WorkloadIdentity{AtomID: "atom-1", Generation: 1, Replica: 0})
	if err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool {
		status, err := runtime.Inspect(context.Background(), handle)
		return err == nil && status.State == ProcessExited
	})
	status, err := runtime.Inspect(context.Background(), handle)
	if err != nil || status.ExitCode == nil || *status.ExitCode != 0 {
		t.Fatalf("completed guest status=%#v err=%v", status, err)
	}
	logs, err := runtime.Logs(context.Background(), handle)
	if err != nil || logs.Limit != maxOutputBytes {
		t.Fatalf("guest logs=%#v err=%v", logs, err)
	}
	if err := runtime.Cleanup(context.Background(), handle); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.Inspect(context.Background(), handle); !errors.Is(err, ErrUnknownHandle) {
		t.Fatalf("Inspect after cleanup error = %v", err)
	}
}

func TestStopCancelsInfiniteGuest(t *testing.T) {
	runtime := newRuntimeForTest(t)
	path, digest := writeModule(t, infiniteLoopModule())
	prepared, err := runtime.Prepare(context.Background(), wasmSpec(path, digest))
	if err != nil {
		t.Fatal(err)
	}
	handle, err := runtime.Start(context.Background(), prepared)
	if err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool {
		status, inspectErr := runtime.Inspect(context.Background(), handle)
		return inspectErr == nil && status.State == ProcessRunning
	})
	if err := runtime.Stop(context.Background(), handle, time.Second); err != nil {
		t.Fatal(err)
	}
	status, err := runtime.Inspect(context.Background(), handle)
	if err != nil || status.State != ProcessExited {
		t.Fatalf("cancelled guest status=%#v err=%v", status, err)
	}
	if err := runtime.Cleanup(context.Background(), handle); err != nil {
		t.Fatal(err)
	}
}

func TestGuestMemoryGrowthStopsAtConfiguredCeiling(t *testing.T) {
	runtime := newRuntimeForTest(t)
	path, digest := writeModule(t, memoryGrowPastCapModule())
	spec := wasmSpec(path, digest)
	spec.Resources.MemoryBytes = wasmPageBytes
	spec.Resources.Limits.MemoryBytes = wasmPageBytes
	prepared, err := runtime.Prepare(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := runtime.Start(context.Background(), prepared)
	if err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool {
		status, inspectErr := runtime.Inspect(context.Background(), handle)
		return inspectErr == nil && status.State == ProcessExited
	})
	status, err := runtime.Inspect(context.Background(), handle)
	if err != nil || status.ExitCode == nil || *status.ExitCode == 0 {
		t.Fatalf("guest did not trap after memory growth exceeded the configured ceiling: status=%#v err=%v", status, err)
	}
	if err := runtime.Cleanup(context.Background(), handle); err != nil {
		t.Fatal(err)
	}
}

func TestBoundedWriterKeepsOnlyTail(t *testing.T) {
	writer := &boundedWriter{limit: 8}
	if n, err := writer.Write([]byte("0123456789abcdef")); err != nil || n != 16 {
		t.Fatalf("Write() = %d, %v", n, err)
	}
	if got := writer.String(); got != "89abcdef" {
		t.Fatalf("bounded log tail = %q", got)
	}
}

func TestRecoverDoesNotAdoptInProcessGuests(t *testing.T) {
	runtime := newRuntimeForTest(t)
	processes, err := runtime.Recover(context.Background())
	if err != nil || len(processes) != 0 {
		t.Fatalf("Recover() = %#v, %v; in-process guests must not be adopted", processes, err)
	}
}

func newRuntimeForTest(t *testing.T) *Runtime {
	t.Helper()
	runtime, err := New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close() })
	return runtime
}

func wasmSpec(path, digest string) domain.AtomSpec {
	return domain.AtomSpec{
		SchemaVersion: domain.CurrentSchemaVersion,
		Name:          "guest",
		Namespace:     "test",
		Runtime:       domain.RuntimeWASM,
		Artifact:      path,
		Digest:        digest,
		Replicas:      1,
		Resources: domain.ResourceRequest{CPUMilli: 100, MemoryBytes: 1 << 20,
			Limits: &domain.ResourceLimits{MemoryBytes: 1 << 20}},
		Security: domain.SecurityContract{Isolation: domain.IsolationTrusted},
	}
}

func writeModule(t *testing.T, module []byte) (string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "guest.wasm")
	if err := os.WriteFile(path, module, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(module)
	return path, "sha256:" + hex.EncodeToString(sum[:])
}

func waitUntil(t *testing.T, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if check() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("condition was not met before timeout")
}

func emptyModule() []byte { return []byte{0, 'a', 's', 'm', 1, 0, 0, 0} }

func memoryGrowModule(minimum, maximum byte) []byte {
	return moduleWithMemory(minimum, maximum, []byte{0x41, 0x01, 0x40, 0x00, 0x1a, 0x0b})
}

func memoryGrowPastCapModule() []byte {
	module := []byte{0, 'a', 's', 'm', 1, 0, 0, 0}
	module = appendSection(module, 1, []byte{1, 0x60, 0, 0})
	module = appendSection(module, 3, []byte{1, 0})
	module = appendSection(module, 5, []byte{1, 0, 1}) // one page minimum, no declared maximum
	module = appendSection(module, 7, []byte{1, 6, '_', 's', 't', 'a', 'r', 't', 0, 0})
	instructions := []byte{0x41, 0x01, 0x40, 0x00, 0x1a, 0x41, 0x80, 0x80, 0x04, 0x41, 0x01, 0x36, 0x02, 0x00, 0x0b}
	body := append([]byte{0}, instructions...)
	return appendSection(module, 10, append([]byte{1, byte(len(body))}, body...))
}

func infiniteLoopModule() []byte {
	return moduleWithMemory(0, 0, []byte{0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b})
}

func moduleWithMemory(minimum, maximum byte, instructions []byte) []byte {
	module := []byte{0, 'a', 's', 'm', 1, 0, 0, 0}
	module = appendSection(module, 1, []byte{1, 0x60, 0, 0})
	module = appendSection(module, 3, []byte{1, 0})
	module = appendSection(module, 5, []byte{1, 1, minimum, maximum})
	module = appendSection(module, 7, []byte{1, 6, '_', 's', 't', 'a', 'r', 't', 0, 0})
	body := append([]byte{0}, instructions...)
	code := append([]byte{1, byte(len(body))}, body...)
	module = appendSection(module, 10, code)
	return module
}

func socketImportModule() []byte {
	return wasiImportModule("sock_accept")
}

func unsupportedImportModule() []byte {
	return wasiImportModule("unsupported_host_function")
}

func wasiImportModule(name string) []byte {
	module := []byte{0, 'a', 's', 'm', 1, 0, 0, 0}
	module = appendSection(module, 1, []byte{1, 0x60, 0, 0})
	importPayload := []byte{1}
	importPayload = appendWASMString(importPayload, "wasi_snapshot_preview1")
	importPayload = appendWASMString(importPayload, name)
	importPayload = append(importPayload, 0, 0)
	module = appendSection(module, 2, importPayload)
	module = appendSection(module, 3, []byte{1, 0})
	module = appendSection(module, 7, []byte{1, 6, '_', 's', 't', 'a', 'r', 't', 0, 1})
	module = appendSection(module, 10, []byte{1, 2, 0, 0x0b})
	return module
}

func appendSection(module []byte, id byte, payload []byte) []byte {
	module = append(module, id)
	module = appendULEB(module, uint32(len(payload)))
	return append(module, payload...)
}

func appendULEB(dst []byte, value uint32) []byte {
	for value >= 0x80 {
		dst = append(dst, byte(value)|0x80)
		value >>= 7
	}
	return append(dst, byte(value))
}

func appendWASMString(dst []byte, value string) []byte {
	dst = appendULEB(dst, uint32(len(value)))
	return append(dst, value...)
}
