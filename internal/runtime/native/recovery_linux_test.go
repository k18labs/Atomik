//go:build linux

package native

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
)

func TestRecoveryHelper(t *testing.T) {
	if os.Getenv("ATOMIK_RECOVERY_TEST_HELPER") != "1" {
		return
	}
	time.Sleep(30 * time.Second)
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
