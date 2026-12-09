package state

import (
	"errors"
	"testing"
)

func TestEtcdMigrationMarkerReadinessAndCAS(t *testing.T) {
	if err := checkMigrationMarker(nil, false, 7); !errors.Is(err, ErrEtcdMigrationStateInvalid) {
		t.Fatalf("missing marker error=%v, want invalid state", err)
	}
	if _, err := migrationReadyCompare(nil, false, 0, 7); !errors.Is(err, ErrEtcdMigrationStateInvalid) {
		t.Fatalf("missing marker compare error=%v, want invalid state", err)
	}

	readyBytes, err := encodeEtcdValue(etcdMigrationMarkerKind, etcdMigrationMarker{Version: 1, State: "ready", ClusterID: 7})
	if err != nil {
		t.Fatal(err)
	}
	if err := checkMigrationMarker(readyBytes, true, 7); err != nil {
		t.Fatalf("ready marker rejected: %v", err)
	}
	readyCmp, err := migrationReadyCompare(readyBytes, true, 17, 7)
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
	if !errors.Is(checkMigrationMarker(importingBytes, true, 7), ErrEtcdMigrationInProgress) {
		t.Fatal("importing marker should reject normal reads")
	}
	if _, err := migrationReadyCompare(importingBytes, true, 18, 7); !errors.Is(err, ErrEtcdMigrationInProgress) {
		t.Fatalf("importing compare error=%v", err)
	}
	if err := checkMigrationMarker([]byte(`{"bad":true}`), true, 7); !errors.Is(err, ErrEtcdMigrationStateInvalid) {
		t.Fatalf("corrupt marker error=%v", err)
	}
	if _, err := migrationReadyCompare(readyBytes, true, 17, 8); !errors.Is(err, ErrEtcdClusterIdentityMismatch) {
		t.Fatalf("restored marker cluster identity error=%v", err)
	}
}
