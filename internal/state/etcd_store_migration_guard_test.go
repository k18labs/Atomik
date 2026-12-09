package state

import (
	"errors"
	"testing"
)

func TestEtcdMigrationMarkerReadinessAndCAS(t *testing.T) {
	if err := checkMigrationMarker(nil, false); err != nil {
		t.Fatalf("missing marker should be ready: %v", err)
	}
	missing, err := migrationReadyCompare(nil, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := missing.GetCompare(); got == nil || string(got.Key) != etcdMigrationMarkerKey() || got.GetVersion() != 0 {
		t.Fatalf("missing marker compare=%v", got)
	}

	readyBytes, err := encodeEtcdValue(etcdMigrationMarkerKind, etcdMigrationMarker{Version: 1, State: "ready"})
	if err != nil {
		t.Fatal(err)
	}
	if err := checkMigrationMarker(readyBytes, true); err != nil {
		t.Fatalf("ready marker rejected: %v", err)
	}
	readyCmp, err := migrationReadyCompare(readyBytes, true, 17)
	if err != nil {
		t.Fatal(err)
	}
	if readyCmp.GetCompare().GetTarget() != 2 || readyCmp.GetCompare().GetModRevision() != 17 {
		t.Fatalf("ready compare does not fence marker revision: %v", readyCmp.GetCompare())
	}

	importingBytes, err := encodeEtcdValue(etcdMigrationMarkerKind, etcdMigrationMarker{Version: 1, State: "importing"})
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(checkMigrationMarker(importingBytes, true), ErrEtcdMigrationInProgress) {
		t.Fatal("importing marker should reject normal reads")
	}
	if _, err := migrationReadyCompare(importingBytes, true, 18); !errors.Is(err, ErrEtcdMigrationInProgress) {
		t.Fatalf("importing compare error=%v", err)
	}
	if err := checkMigrationMarker([]byte(`{"bad":true}`), true); !errors.Is(err, ErrEtcdMigrationStateInvalid) {
		t.Fatalf("corrupt marker error=%v", err)
	}
}
