//go:build linux

package native

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/logstore"
	"golang.org/x/sys/unix"
)

func TestRecoveryHelper(t *testing.T) {
	if os.Getenv("ATOMIK_RECOVERY_TEST_HELPER") != "1" {
		return
	}
	if output := os.Getenv("ATOMIK_RECOVERY_TEST_OUTPUT"); output != "" {
		_, _ = fmt.Fprintln(os.Stdout, output)
		_, _ = fmt.Fprintln(os.Stderr, output)
	}
	if os.Getenv("ATOMIK_RECOVERY_TEST_SIGNAL_OUTPUT") == "1" {
		signals := make(chan os.Signal, 1)
		signal.Notify(signals, syscall.SIGUSR1)
		<-signals
		_, _ = fmt.Fprintln(os.Stdout, "output-after-recovery-marker")
	}
	time.Sleep(30 * time.Second)
}

func TestRecoveryRestoresPersistentLogs(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	root := t.TempDir()
	registry := root + "/processes.json"
	logRoot := root + "/logs"
	logOptions := logstore.Options{MaxFileBytes: 64, Rotations: 1, TotalBytes: 512, MaxActiveHandles: 2}
	firstLogs, err := logstore.Open(logRoot, logOptions)
	if err != nil {
		t.Fatal(err)
	}
	if err := firstLogs.Protect(nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = firstLogs.Close() })
	first := New(WithRecoveryFile(registry), WithLogStore(firstLogs))
	t.Cleanup(func() { _ = first.Close() })
	prepared, err := first.Prepare(ctx, domain.AtomSpec{
		Runtime: domain.RuntimeNative, Artifact: os.Args[0], Args: []string{"-test.run=^TestRecoveryHelper$"},
		Environment: map[string]string{"ATOMIK_RECOVERY_TEST_HELPER": "1", "ATOMIK_RECOVERY_TEST_OUTPUT": "retained-output-marker", "ATOMIK_RECOVERY_TEST_SIGNAL_OUTPUT": "1"},
		Security:    domain.SecurityContract{Isolation: domain.IsolationTrusted},
	})
	if err != nil {
		t.Fatal(err)
	}
	owner := WorkloadIdentity{AtomID: "atom-test", Generation: 1, Replica: 0}
	handle, err := first.StartOwned(ctx, prepared, owner)
	if err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		stdout, stdoutErr := firstLogs.ReadTail(handle.ID, "stdout", 64)
		stderr, stderrErr := firstLogs.ReadTail(handle.ID, "stderr", 64)
		if stdoutErr == nil && stderrErr == nil && strings.Contains(string(stdout), "retained-output-marker") && strings.Contains(string(stderr), "retained-output-marker") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("helper output was not persisted before recovery: stdout=%q/%v stderr=%q/%v", stdout, stdoutErr, stderr, stderrErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := firstLogs.CloseHandle(handle.ID); err != nil {
		t.Fatal(err)
	}

	restartedLogs, err := logstore.Open(logRoot, logOptions)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restartedLogs.Close() })
	restarted := New(WithRecoveryFile(registry), WithLogStore(restartedLogs))
	t.Cleanup(func() { _ = restarted.Close() })
	recovered, err := restarted.Recover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(recovered) != 1 || recovered[0].Unknown != "" || recovered[0].Handle != handle {
		t.Fatalf("recovered workload = %#v", recovered)
	}
	logs, err := restarted.Logs(ctx, handle)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.Stdout, "retained-output-marker") || !strings.Contains(logs.Stderr, "retained-output-marker") {
		t.Fatalf("recovered logs = %+v", logs)
	}
	if err := unix.Kill(recovered[0].Status.PID, unix.SIGUSR1); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for {
		oldRuntimeLogs, logsErr := first.Logs(ctx, handle)
		if logsErr == nil && strings.Contains(oldRuntimeLogs.Stdout, "output-after-recovery-marker") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("helper did not emit post-recovery output: logs=%+v err=%v", oldRuntimeLogs, logsErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
	logs, err = restarted.Logs(ctx, handle)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logs.Stdout, "output-after-recovery-marker") {
		t.Fatalf("recovered runtime claimed to capture output from the old stdout pipe: %+v", logs)
	}
	if err := restarted.Stop(ctx, handle, 100*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if err := restarted.Cleanup(ctx, handle); err != nil {
		t.Fatal(err)
	}
	if err := first.Cleanup(ctx, handle); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if err := firstLogs.Close(); err != nil {
		t.Fatal(err)
	}
	if err := restarted.Close(); err != nil {
		t.Fatal(err)
	}
	if err := restartedLogs.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRecoverAdoptsVerifiedProcessAndPIDLessIntent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	registry := t.TempDir() + "/processes.json"
	first := New(WithRecoveryFile(registry))
	prepared, err := first.Prepare(ctx, domain.AtomSpec{
		Runtime: domain.RuntimeNative, Artifact: os.Args[0], Args: []string{"-test.run=^TestRecoveryHelper$"},
		Environment: map[string]string{"ATOMIK_RECOVERY_TEST_HELPER": "1"},
		Security:    domain.SecurityContract{Isolation: domain.IsolationTrusted},
	})
	if err != nil {
		t.Fatal(err)
	}
	owner := WorkloadIdentity{AtomID: "atom-test", Generation: 7, Replica: 2}
	handle, err := first.StartOwned(ctx, prepared, owner)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Close() }()
	status, err := first.Inspect(ctx, handle)
	if err != nil || status.State != ProcessRunning {
		t.Fatalf("original process status = %#v, %v", status, err)
	}

	// Simulate a crash after the durable launch intent but before the PID update.
	first.mu.Lock()
	entry := first.recovery[handle.ID]
	entry.PID, entry.StartTicks = 0, 0
	first.recovery[handle.ID] = entry
	if err := first.persistRecoveryLocked(); err != nil {
		first.mu.Unlock()
		t.Fatal(err)
	}
	first.mu.Unlock()

	restarted := New(WithRecoveryFile(registry))
	recovered, err := restarted.Recover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(recovered) != 1 || recovered[0].Unknown != "" || recovered[0].Owner != owner || recovered[0].Handle != handle || recovered[0].Status.State != ProcessRunning {
		t.Fatalf("recovered process = %#v", recovered)
	}
	if recovered[0].Status.PID != status.PID {
		t.Fatalf("adopted PID = %d, want %d", recovered[0].Status.PID, status.PID)
	}
	if err := restarted.Stop(ctx, handle, 100*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if err := restarted.Cleanup(ctx, handle); err != nil {
		t.Fatal(err)
	}
	if err := first.Cleanup(ctx, handle); err != nil {
		t.Fatal(err)
	}

	// Verify the normal persisted PID/start-time/executable/token path too.
	owner.Replica++
	exactHandle, err := first.StartOwned(ctx, prepared, owner)
	if err != nil {
		t.Fatal(err)
	}
	exactRuntime := New(WithRecoveryFile(registry))
	exact, err := exactRuntime.Recover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(exact) != 1 || exact[0].Unknown != "" || exact[0].Handle != exactHandle || exact[0].Owner != owner {
		t.Fatalf("exact-identity recovery = %#v", exact)
	}
	if err := exactRuntime.Stop(ctx, exactHandle, 100*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if err := exactRuntime.Cleanup(ctx, exactHandle); err != nil {
		t.Fatal(err)
	}
	if err := first.Cleanup(ctx, exactHandle); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(registry)
	if err != nil {
		t.Fatal(err)
	}
	var snapshot recoveryFile
	if err := json.Unmarshal(data, &snapshot); err != nil || len(snapshot.Entries) != 0 {
		t.Fatalf("recovery registry after cleanup = %#v, %v", snapshot, err)
	}
}

func TestRecoverRejectsMissingRegistryAfterInitialization(t *testing.T) {
	ctx := context.Background()
	registry := filepath.Join(t.TempDir(), "processes.json")
	first := New(WithRecoveryFile(registry))
	if recovered, err := first.Recover(ctx); err != nil || len(recovered) != 0 {
		t.Fatalf("initial recovery = %#v, %v", recovered, err)
	}
	if _, err := os.Stat(registry + ".initialized"); err != nil {
		t.Fatalf("recovery initialization marker missing: %v", err)
	}
	if err := os.Remove(registry); err != nil {
		t.Fatal(err)
	}
	restarted := New(WithRecoveryFile(registry))
	if recovered, err := restarted.Recover(ctx); err == nil || recovered != nil {
		t.Fatalf("missing initialized registry was treated as empty: recovered=%#v err=%v", recovered, err)
	}
}

func TestRecoverRejectsReusedPIDIdentity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	registry := t.TempDir() + "/processes.json"
	runtime := New(WithRecoveryFile(registry))
	prepared, err := runtime.Prepare(ctx, domain.AtomSpec{
		Runtime: domain.RuntimeNative, Artifact: os.Args[0], Args: []string{"-test.run=^TestRecoveryHelper$"},
		Environment: map[string]string{"ATOMIK_RECOVERY_TEST_HELPER": "1"},
		Security:    domain.SecurityContract{Isolation: domain.IsolationTrusted},
	})
	if err != nil {
		t.Fatal(err)
	}
	handle, err := runtime.StartOwned(ctx, prepared, WorkloadIdentity{AtomID: "atom-test", Generation: 1, Replica: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = runtime.Close() }()
	runtime.mu.Lock()
	entry := runtime.recovery[handle.ID]
	entry.StartTicks++
	runtime.recovery[handle.ID] = entry
	if err := runtime.persistRecoveryLocked(); err != nil {
		runtime.mu.Unlock()
		t.Fatal(err)
	}
	runtime.mu.Unlock()

	restarted := New(WithRecoveryFile(registry))
	recovered, err := restarted.Recover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(recovered) != 1 || recovered[0].Unknown == "" {
		t.Fatalf("mismatched start time was not reported unknown: %#v", recovered)
	}
	if _, err := restarted.Inspect(ctx, handle); err == nil {
		t.Fatal("runtime adopted a process with a mismatched start time")
	}
}
