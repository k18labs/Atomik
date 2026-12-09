package main

import (
	"context"
	"testing"

	"github.com/k18labs/atomik/internal/state"
)

func TestRecoveryCommandRequiresExplicitSafetyInputs(t *testing.T) {
	base := []string{"--endpoints", "https://localhost:2379", "--tls-ca", "ca.pem", "--tls-cert", "operator.crt", "--tls-key", "operator.key"}
	fenceArgs := append([]string{"fence"}, base...)
	fenceArgs = append(fenceArgs, "--recovery-id", "restore-1", "--source-cluster-id", "same", "--restored-cluster-id", "same", "--snapshot", "snapshot.db")
	if err := run(fenceArgs); err == nil {
		t.Fatal("fence accepted the source cluster identity as the restored identity")
	}
	ackArgs := append([]string{"acknowledge"}, base...)
	ackArgs = append(ackArgs, "--recovery-id", "restore-1", "--workloads-reconciled")
	if err := run(ackArgs); err == nil {
		t.Fatal("acknowledgement accepted without explicit credential rotation")
	}
}

type testFenceInstaller struct{ installed, verified bool }

func (f *testFenceInstaller) InstallEtcdRecoveryFence(_ context.Context, _ state.EtcdRecoveryFence) error {
	f.installed = true
	return nil
}
func (f *testFenceInstaller) VerifyEtcdRecoveryFence(_ context.Context, id string) error {
	if !f.installed || id != "restore-2" {
		return state.ErrEtcdRecoveryFenceInvalid
	}
	f.verified = true
	return nil
}

func TestFenceCommandVerifiesSuccessfulInstallation(t *testing.T) {
	fake := &testFenceInstaller{}
	fence := state.EtcdRecoveryFence{RecoveryID: "restore-2"}
	if err := installAndVerifyFence(context.Background(), fake, fence); err != nil {
		t.Fatalf("installAndVerifyFence: %v", err)
	}
	if !fake.installed || !fake.verified {
		t.Fatalf("install/verify state=%#v", fake)
	}
}
