package state

import (
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
)

func TestEtcdWriteDeadlineRejectsAfterPreflightDelay(t *testing.T) {
	deadline := time.Now().UTC().Add(25 * time.Millisecond)
	time.Sleep(time.Until(deadline) + time.Millisecond)
	called := false
	err := submitEtcdTransactionBefore(deadline, func() error {
		called = true
		return nil
	})
	if !errors.Is(err, ErrConflict) || called {
		t.Fatalf("expired delayed preflight err=%v submit called=%v; want ErrConflict and no write RPC", err, called)
	}
	deadline = time.Now().UTC().Add(20 * time.Millisecond)
	err = submitEtcdTransactionBefore(deadline, func() error {
		time.Sleep(time.Until(deadline) + time.Millisecond)
		return nil
	})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("write completion after ValidUntil err=%v, want ErrConflict", err)
	}
}

func TestEtcdMigrationChunkBudgetIncludesBondViewMarker(t *testing.T) {
	key, err := etcdKey("nodes", "marker-budget-node")
	if err != nil {
		t.Fatal(err)
	}
	entries := []etcdMigrationPlanEntry{{Key: key, Value: []byte("node")}}
	digest := "sha256:" + strings.Repeat("a", 64)
	snapshot := &MigrationSnapshot{Digest: digest}
	placeholder := etcdMigrationMarker{Version: 1, State: "importing", ImportID: digest, SnapshotDigest: digest, PlanDigest: digest, ChunkCount: int64(^uint64(0) >> 1), NextChunk: int64(^uint64(0) >> 1), LastChunkDigest: "sha256:" + strings.Repeat("f", 64)}
	base := migrationChunkRequest(entries, placeholder)
	withMarker := withBondViewMarkerBudget(base)
	baseBytes := proto.Size(migrationTxnProto(base))
	markedBytes := proto.Size(migrationTxnProto(withMarker))
	if len(withMarker.If)+len(withMarker.Then) != len(base.If)+len(base.Then)+2 || markedBytes <= baseBytes {
		t.Fatalf("view marker budget ops=%d/%d bytes=%d/%d; want two extra ops and bytes", len(withMarker.If)+len(withMarker.Then), len(base.If)+len(base.Then), markedBytes, baseBytes)
	}
	if _, err := chunkEtcdMigrationPlan(entries, digest, snapshot, len(base.If)+len(base.Then), markedBytes); !errors.Is(err, ErrEtcdTxnTooLarge) {
		t.Fatalf("chunk plan without marker operation budget err=%v, want ErrEtcdTxnTooLarge", err)
	}
	if _, err := chunkEtcdMigrationPlan(entries, digest, snapshot, len(withMarker.If)+len(withMarker.Then), baseBytes); !errors.Is(err, ErrEtcdTxnTooLarge) {
		t.Fatalf("chunk plan without marker byte budget err=%v, want ErrEtcdTxnTooLarge", err)
	}
	if chunks, err := chunkEtcdMigrationPlan(entries, digest, snapshot, len(withMarker.If)+len(withMarker.Then), markedBytes); err != nil || len(chunks) != 1 {
		t.Fatalf("chunk plan at exact marker budget chunks=%d err=%v", len(chunks), err)
	}
}

func TestBondViewInvalidationTracksEveryViewInputCollection(t *testing.T) {
	for _, collection := range []string{"nodes", "assignments", "revisions", "bond-node-overlays", "bond-assignment-endpoints"} {
		key, err := etcdKey(collection, "sample")
		if err != nil {
			t.Fatal(err)
		}
		if !bondViewMutation([]EtcdMutation{{Key: key, Value: []byte("x")}}) {
			t.Errorf("mutation to %s did not request view invalidation", collection)
		}
	}
	for _, collection := range []string{"audit", "policy-decisions", "bond-view-version"} {
		key, err := etcdKey(collection, "sample")
		if err != nil {
			t.Fatal(err)
		}
		if bondViewMutation([]EtcdMutation{{Key: key, Value: []byte("x")}}) {
			t.Errorf("mutation to unrelated %s requested view invalidation", collection)
		}
	}
}

func TestEtcdListCursorAllowsNestedRevisionKeysOnly(t *testing.T) {
	prefix, err := etcdCollectionPrefix("revisions")
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, maxEtcdPageEntries+2)
	for number := 1; number <= maxEtcdPageEntries+2; number++ {
		key, err := etcdRevisionKey("cursor-atom", int64(number))
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	for _, key := range keys {
		if !validEtcdListCursor(prefix, key) {
			t.Errorf("nested revision cursor %q rejected", key)
		}
	}
	nodePrefix, err := etcdCollectionPrefix("nodes")
	if err != nil {
		t.Fatal(err)
	}
	nestedNode, err := etcdKey("nodes", "node-a", "child")
	if err != nil {
		t.Fatal(err)
	}
	if validEtcdListCursor(nodePrefix, nestedNode) {
		t.Fatalf("nested non-revision cursor %q accepted", nestedNode)
	}
	outside, err := etcdKey("nodes", "node-a")
	if err != nil {
		t.Fatal(err)
	}
	if validEtcdListCursor(prefix, outside) {
		t.Fatalf("out-of-prefix cursor %q accepted", outside)
	}
	if len(keys) <= maxEtcdPageEntries || !validEtcdListCursor(prefix, keys[maxEtcdPageEntries-1]) || !validEtcdListCursor(prefix, keys[maxEtcdPageEntries]) {
		t.Fatal("nested revision cursor validation failed across page boundary")
	}
}
