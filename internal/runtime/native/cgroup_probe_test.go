//go:build linux

package native

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
)

// TestCgroupLaunchProbeHelper is invoked only by the disposable CLONE_INTO_CGROUP
// capability probe. It intentionally performs no work beyond process startup.
func TestCgroupLaunchProbeHelper(t *testing.T) {
	if os.Getenv("ATOMIK_CGROUP_PROBE_HELPER") != "1" {
		return
	}
}

func TestCgroupResourceLimitProbeSkipsUnavailableDelegation(t *testing.T) {
	if CgroupResourceLimitsAvailable(t.TempDir()) {
		t.Fatal("ordinary temporary directory must not be treated as a delegated cgroup v2 root")
	}
}

func TestCgroupRuntimeLimitEnforcementIntegration(t *testing.T) {
	root := os.Getenv("ATOMIK_CGROUP_ROOT")
	if root == "" || !CgroupResourceLimitsAvailable(root) {
		t.Skip("requires delegated cgroup v2 CPU/memory/PID controllers and clone3 support")
	}
	runtime := New(WithCgroupRoot(root), WithStopGrace(20*time.Millisecond))
	t.Cleanup(func() { _ = runtime.Close() })
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	spec := domain.AtomSpec{
		Runtime: domain.RuntimeNative, Artifact: executable, Args: []string{"-test.run=^TestCgroupRuntimeWorkloadHelper$"},
		Environment: map[string]string{"ATOMIK_CGROUP_WORKLOAD_HELPER": "1"},
		Resources: domain.ResourceRequest{CPUMilli: 100, MemoryBytes: 16 << 20,
			Limits: &domain.ResourceLimits{CPUMilli: 200, MemoryBytes: 256 << 20, PIDs: 32}},
		Security: domain.SecurityContract{Isolation: domain.IsolationTrusted},
	}
	prepared, err := runtime.Prepare(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := runtime.Start(context.Background(), prepared)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	verifiedPlacement := false
	for {
		status, err := runtime.Inspect(context.Background(), handle)
		if err != nil {
			t.Fatal(err)
		}
		if status.State == ProcessExited {
			if status.ExitCode == nil || *status.ExitCode != 0 {
				t.Fatalf("limited helper exit code = %v, want 0", status.ExitCode)
			}
			break
		}
		if !verifiedPlacement {
			runtime.mu.RLock()
			record := runtime.processes[handle.ID]
			if record != nil && record.cgroup != nil {
				empty, emptyErr := record.cgroup.Empty()
				if emptyErr == nil && !empty {
					verifiedPlacement = true
				}
			}
			runtime.mu.RUnlock()
		}
		if time.Now().After(deadline) {
			t.Fatal("cgroup test workload did not exit")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !verifiedPlacement {
		t.Fatal("limited helper was never observed in its dedicated cgroup")
	}
	if err := runtime.Stop(context.Background(), handle, 20*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if err := runtime.Cleanup(context.Background(), handle); err != nil {
		t.Fatal(err)
	}
}

func TestCgroupRuntimeWorkloadHelper(t *testing.T) {
	if strings.TrimSpace(os.Getenv("ATOMIK_CGROUP_WORKLOAD_HELPER")) == "1" {
		time.Sleep(250 * time.Millisecond)
		return
	}
}
