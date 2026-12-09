package state

import (
	"errors"
	"testing"
	"time"
)

func TestEtcdRecoveryFenceValidation(t *testing.T) {
	valid := EtcdRecoveryFence{Version: 1, State: "fenced", RecoveryID: "restore-1", SourceClusterID: "old", RestoredClusterID: "new", SnapshotDigest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", CreatedAt: time.Now().UTC()}
	encoded, err := encodeEtcdValue(etcdRecoveryFenceKind, valid)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkEtcdRecoveryFence(nil, false); err != nil {
		t.Fatalf("missing fence should allow fresh cluster: %v", err)
	}
	if err := checkEtcdRecoveryFence(encoded, true); !errors.Is(err, ErrEtcdRecoveryFenceActive) {
		t.Fatalf("active fence check=%v", err)
	}
	valid.State, valid.CredentialsRotated, valid.WorkloadsReconciled = "cleared", true, true
	valid.ClearedAt = time.Now().UTC()
	encoded, err = encodeEtcdValue(etcdRecoveryFenceKind, valid)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkEtcdRecoveryFence(encoded, true); err != nil {
		t.Fatalf("cleared fence should allow state access: %v", err)
	}
	valid.WorkloadsReconciled = false
	if err := validateEtcdRecoveryFenceRecord(valid); !errors.Is(err, ErrEtcdRecoveryFenceInvalid) {
		t.Fatalf("unreconciled cleared fence accepted: %v", err)
	}
	if err := checkEtcdRecoveryFence([]byte("corrupt"), true); !errors.Is(err, ErrEtcdRecoveryFenceInvalid) {
		t.Fatalf("corrupt fence did not fail closed: %v", err)
	}
}
