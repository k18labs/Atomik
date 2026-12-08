package native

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
	"github.com/k18labs/atomik/internal/logstore"
)

func TestPrepareRejectsUnsupportedSecurityRequirements(t *testing.T) {
	r := New()
	t.Cleanup(func() { _ = r.Close() })
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	spec := domain.AtomSpec{Runtime: domain.RuntimeNative, Artifact: bin, Security: domain.SecurityContract{Isolation: domain.IsolationRestricted}}
	if _, err := r.Prepare(context.Background(), spec); err == nil || !strings.Contains(err.Error(), ErrUnsupportedPolicy.Error()) {
		t.Fatalf("Prepare() error = %v, want unsupported-policy error", err)
	}
	spec.Security.Isolation = domain.IsolationTrusted
	spec.Security.VerifySignature = true
	if _, err := r.Prepare(context.Background(), spec); err == nil || !strings.Contains(err.Error(), ErrUnsupportedPolicy.Error()) {
		t.Fatalf("Prepare() with required signature verification error = %v, want unsupported-policy error", err)
	}
}

func TestArtifactDigestIsCheckedBeforePrepareAndStart(t *testing.T) {
	r := New()
	t.Cleanup(func() { _ = r.Close() })
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	artifact := filepath.Join(t.TempDir(), "atomik-test-binary"+filepath.Ext(bin))
	if err := os.WriteFile(artifact, contents, 0700); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(contents)
	spec := domain.AtomSpec{
		Runtime: domain.RuntimeNative, Artifact: artifact, Digest: "sha256:" + hex.EncodeToString(digest[:]),
		Security: domain.SecurityContract{Isolation: domain.IsolationTrusted},
	}
	prepared, err := r.Prepare(context.Background(), spec)
	if err != nil {
		t.Fatalf("Prepare() valid digest: %v", err)
	}
	if err := os.WriteFile(artifact, []byte("changed after prepare"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Start(context.Background(), prepared); err == nil || !strings.Contains(err.Error(), "artifact digest mismatch") {
		t.Fatalf("Start() error = %v, want digest mismatch", err)
	}
	spec.Digest = "sha256:" + strings.Repeat("0", 64)
	if _, err := r.Prepare(context.Background(), spec); err == nil || !strings.Contains(err.Error(), "artifact digest mismatch") {
		t.Fatalf("Prepare() mismatched digest error = %v", err)
	}
}

func TestCapabilitiesDoNotClaimSandboxOrResourceEnforcement(t *testing.T) {
	r := New()
	defer r.Close()
	got, err := r.Capabilities(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Sandbox || got.EnforcesCPU || got.EnforcesMemory || got.EnforcesPIDs || got.EnforcesNetworkBonds {
		t.Fatalf("native capabilities overstate enforcement: %+v", got)
	}
	if got.TrustModel != "trusted-host-process" {
		t.Fatalf("TrustModel = %q", got.TrustModel)
	}
}

func TestHardResourceLimitsFailClosedWithoutDelegatedCgroup(t *testing.T) {
	r := New()
	t.Cleanup(func() { _ = r.Close() })
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	spec := domain.AtomSpec{
		Runtime: domain.RuntimeNative, Artifact: bin,
		Resources: domain.ResourceRequest{CPUMilli: 100, MemoryBytes: 1 << 20, Limits: &domain.ResourceLimits{CPUMilli: 200, MemoryBytes: 2 << 20, PIDs: 16}},
		Security:  domain.SecurityContract{Isolation: domain.IsolationTrusted},
	}
	if _, err := r.Prepare(context.Background(), spec); err == nil || !strings.Contains(err.Error(), ErrUnsupportedPolicy.Error()) {
		t.Fatalf("Prepare() without delegated cgroup root error = %v", err)
	}
	caps, err := r.Capabilities(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if caps.EnforcesCPU || caps.EnforcesMemory || caps.EnforcesPIDs {
		t.Fatalf("runtime claimed cgroup limits without a configured root: %#v", caps)
	}
}

func TestRingBufferRetainsOnlyTail(t *testing.T) {
	b := newRingBuffer(5)
	if _, err := b.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write([]byte("defgh")); err != nil {
		t.Fatal(err)
	}
	if got := b.String(); got != "defgh" {
		t.Fatalf("String() = %q, want %q", got, "defgh")
	}
}

func TestCloseRecordPidfdDoesNotRetryReleasedDescriptor(t *testing.T) {
	record := &processRecord{pidfd: 17, recovered: true}
	closeCalls := 0
	closeFn := func(fd int) error {
		closeCalls++
		if fd != 17 {
			t.Fatalf("closed fd=%d, want 17", fd)
		}
		return errors.New("simulated close error")
	}
	if err := closeRecordPidfd(record, closeFn); err == nil {
		t.Fatal("first close should return the simulated error")
	}
	if err := closeRecordPidfd(record, closeFn); err != nil {
		t.Fatalf("second close should be idempotent, got %v", err)
	}
	if closeCalls != 1 || record.pidfd != -1 {
		t.Fatalf("close calls=%d, retained fd=%d; want 1 call and no live fd", closeCalls, record.pidfd)
	}
}

func TestStartCapturesOutputWithExplicitEnvironment(t *testing.T) {
	if os.Getenv("ATOMIK_NATIVE_HELPER") == "1" {
		_, _ = os.Stdout.Write([]byte("native-stdout\n"))
		_, _ = os.Stderr.Write([]byte("native-stderr\n"))
		return
	}
	r := New(WithLogLimit(64))
	t.Cleanup(func() { _ = r.Close() })
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	spec := domain.AtomSpec{
		Runtime: domain.RuntimeNative, Artifact: bin,
		Args:        []string{"-test.run=^TestStartCapturesOutputWithExplicitEnvironment$"},
		Environment: map[string]string{"ATOMIK_NATIVE_HELPER": "1"},
		Security:    domain.SecurityContract{Isolation: domain.IsolationTrusted},
	}
	prepared, err := r.Prepare(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := r.Start(context.Background(), prepared)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		status, err := r.Inspect(context.Background(), handle)
		if err != nil {
			t.Fatal(err)
		}
		if status.State == ProcessExited {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("helper process did not exit")
		}
		time.Sleep(10 * time.Millisecond)
	}
	logs, err := r.Logs(context.Background(), handle)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.Stdout, "native-stdout") || !strings.Contains(logs.Stderr, "native-stderr") {
		t.Fatalf("unexpected captured logs: %+v", logs)
	}
	if logs.Limit != 64 {
		t.Fatalf("log limit = %d, want 64", logs.Limit)
	}
}

func TestStartPersistsOutputWithinConfiguredQuota(t *testing.T) {
	if os.Getenv("ATOMIK_NATIVE_HELPER") == "1" {
		_, _ = os.Stdout.Write([]byte("native-stdout\n"))
		_, _ = os.Stderr.Write([]byte("native-stderr\n"))
		return
	}
	store, err := logstore.Open(filepath.Join(t.TempDir(), "logs"), logstore.Options{
		MaxFileBytes: 64, Rotations: 1, TotalBytes: 256, MaxActiveHandles: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Protect(nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	r := New(WithLogLimit(64), WithLogStore(store))
	t.Cleanup(func() { _ = r.Close() })
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := r.Prepare(context.Background(), domain.AtomSpec{
		Runtime: domain.RuntimeNative, Artifact: bin,
		Args:        []string{"-test.run=^TestStartPersistsOutputWithinConfiguredQuota$"},
		Environment: map[string]string{"ATOMIK_NATIVE_HELPER": "1"},
		Security:    domain.SecurityContract{Isolation: domain.IsolationTrusted},
	})
	if err != nil {
		t.Fatal(err)
	}
	handle, err := r.Start(context.Background(), prepared)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		status, inspectErr := r.Inspect(context.Background(), handle)
		if inspectErr != nil {
			t.Fatal(inspectErr)
		}
		if status.State == ProcessExited {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("helper process did not exit")
		}
		time.Sleep(10 * time.Millisecond)
	}
	stdout, err := store.ReadTail(handle.ID, "stdout", 64)
	if err != nil || !strings.Contains(string(stdout), "native-stdout") {
		t.Fatalf("persistent stdout = %q, %v", stdout, err)
	}
	stderr, err := store.ReadTail(handle.ID, "stderr", 64)
	if err != nil || !strings.Contains(string(stderr), "native-stderr") {
		t.Fatalf("persistent stderr = %q, %v", stderr, err)
	}
}
