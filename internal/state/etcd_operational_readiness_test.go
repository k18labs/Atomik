package state

import (
	"errors"
	"testing"
	"time"
)

func TestEtcdOperationalReadiness(t *testing.T) {
	ready, err := encodeEtcdValue(etcdMigrationMarkerKind, etcdMigrationMarker{Version: 1, State: "ready", ClusterID: 7})
	if err != nil {
		t.Fatal(err)
	}
	importing, err := encodeEtcdValue(etcdMigrationMarkerKind, etcdMigrationMarker{Version: 1, State: "importing"})
	if err != nil {
		t.Fatal(err)
	}
	activeFence, err := encodeEtcdValue(etcdRecoveryFenceKind, EtcdRecoveryFence{
		Version: 1, State: "fenced", RecoveryID: "restore-1", SourceClusterID: "old", RestoredClusterID: "new",
		SnapshotDigest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	restoredMarker, err := encodeEtcdValue(etcdMigrationMarkerKind, etcdMigrationMarker{Version: 1, State: "ready", ClusterID: 8})
	if err != nil {
		t.Fatal(err)
	}
	clearedFence, err := encodeEtcdValue(etcdRecoveryFenceKind, EtcdRecoveryFence{
		Version: 1, State: "cleared", RecoveryID: "restore-1", SourceClusterID: "old", RestoredClusterID: "new",
		SnapshotDigest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", CreatedAt: time.Now().UTC(),
		ClearedAt: time.Now().UTC(), CredentialsRotated: true, WorkloadsReconciled: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name        string
		marker      []byte
		markerExist bool
		fence       []byte
		fenceExist  bool
		wantErr     error
	}{
		{name: "ready with no restore fence", marker: ready, markerExist: true},
		{name: "ready with cleared restore fence", marker: ready, markerExist: true, fence: clearedFence, fenceExist: true},
		{name: "missing migration marker", wantErr: ErrEtcdMigrationStateInvalid},
		{name: "migration still importing", marker: importing, markerExist: true, wantErr: ErrEtcdMigrationInProgress},
		{name: "invalid migration marker", marker: []byte("invalid"), markerExist: true, wantErr: ErrEtcdMigrationStateInvalid},
		{name: "snapshot restored to a different cluster identity", marker: restoredMarker, markerExist: true, wantErr: ErrEtcdClusterIdentityMismatch},
		{name: "active restore fence", marker: ready, markerExist: true, fence: activeFence, fenceExist: true, wantErr: ErrEtcdRecoveryFenceActive},
		{name: "invalid restore fence", marker: ready, markerExist: true, fence: []byte("invalid"), fenceExist: true, wantErr: ErrEtcdRecoveryFenceInvalid},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateEtcdOperationalReadiness(test.marker, test.markerExist, test.fence, test.fenceExist, 7)
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("validateEtcdOperationalReadiness() error = %v, want %v", err, test.wantErr)
			}
		})
	}
}
