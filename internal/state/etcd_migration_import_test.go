package state

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"testing"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/proto"
)

type memoryEtcdMigrationValue struct {
	value   []byte
	mod     int64
	version int64
}
type memoryEtcdMigrationStore struct {
	values                map[string]memoryEtcdMigrationValue
	revision              int64
	maxOps                int
	maxBytes              int
	transactions          int
	loseNextChunkResponse bool
	cancelAfterChunk      context.CancelFunc
}

func newMemoryEtcdMigrationStore(maxOps, maxBytes int) *memoryEtcdMigrationStore {
	return &memoryEtcdMigrationStore{values: make(map[string]memoryEtcdMigrationValue), maxOps: maxOps, maxBytes: maxBytes}
}
func (s *memoryEtcdMigrationStore) operationLimit() int {
	if s.maxOps <= 1 {
		return 0
	}
	return s.maxOps - 1
}
func (s *memoryEtcdMigrationStore) transactionByteLimit() int {
	if s.maxBytes <= etcdMigrationGuardByteOverhead() {
		return 0
	}
	return s.maxBytes - etcdMigrationGuardByteOverhead()
}
func (s *memoryEtcdMigrationStore) migrationClusterID() uint64 { return 42 }
func (s *memoryEtcdMigrationStore) migrationGet(ctx context.Context, key string) ([]byte, int64, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, false, err
	}
	item, ok := s.values[key]
	if !ok {
		return nil, s.revision, false, nil
	}
	return append([]byte(nil), item.value...), item.mod, true, nil
}
func (s *memoryEtcdMigrationStore) migrationGetMany(ctx context.Context, keys ...string) (map[string]EtcdKV, int64, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	if len(keys) == 0 || len(keys) > maxEtcdReadKeys || len(keys) > s.maxOps {
		return nil, 0, ErrEtcdTxnTooLarge
	}
	out := make(map[string]EtcdKV, len(keys))
	for _, key := range keys {
		if v, ok := s.values[key]; ok {
			out[key] = EtcdKV{Key: key, Value: append([]byte(nil), v.value...), ModRevision: v.mod}
		}
	}
	return out, s.revision, nil
}
func (s *memoryEtcdMigrationStore) migrationList(ctx context.Context, prefix, startAfter string, _ int64, limit int64) ([]EtcdKV, int64, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, false, err
	}
	keys := make([]string, 0)
	start := prefix
	if startAfter != "" {
		start = startAfter + "\x00"
	}
	for k := range s.values {
		if len(k) >= len(prefix) && k[:len(prefix)] == prefix && k >= start {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	more := len(keys) > int(limit)
	if more {
		keys = keys[:limit]
	}
	values := make([]EtcdKV, 0, len(keys))
	for _, k := range keys {
		v := s.values[k]
		values = append(values, EtcdKV{Key: k, Value: append([]byte(nil), v.value...), ModRevision: v.mod})
	}
	return values, s.revision, more, nil
}
func (s *memoryEtcdMigrationStore) migrationTransact(ctx context.Context, tx EtcdTransaction) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if len(tx.If)+len(tx.Then) > s.maxOps {
		return false, ErrEtcdTxnTooLarge
	}
	if n := proto.Size(migrationTxnProto(tx)); n > s.maxBytes {
		return false, ErrEtcdTxnTooLarge
	}
	for _, cmp := range tx.If {
		c := cmp.GetCompare()
		item, exists := s.values[string(c.Key)]
		var actual, expected int64
		switch c.GetTarget() {
		case etcdserverpb.Compare_VERSION:
			if exists {
				actual = item.version
			}
			expected = c.GetVersion()
		case etcdserverpb.Compare_MOD:
			if exists {
				actual = item.mod
			}
			expected = c.GetModRevision()
		case etcdserverpb.Compare_VALUE:
			if !exists || string(item.value) != string(c.GetValue()) {
				return false, ErrEtcdCompareFailed
			}
			continue
		default:
			return false, ErrInvalid
		}
		if actual != expected {
			return false, ErrEtcdCompareFailed
		}
	}
	s.revision++
	s.transactions++
	for _, m := range tx.Then {
		if m.Delete {
			delete(s.values, m.Key)
			continue
		}
		old := s.values[m.Key]
		s.values[m.Key] = memoryEtcdMigrationValue{value: append([]byte(nil), m.Value...), mod: s.revision, version: old.version + 1}
	}
	if s.loseNextChunkResponse && len(tx.Then) > 1 {
		s.loseNextChunkResponse = false
		return false, errors.New("simulated lost chunk response")
	}
	if s.cancelAfterChunk != nil && len(tx.Then) > 1 {
		cancel := s.cancelAfterChunk
		s.cancelAfterChunk = nil
		cancel()
	}
	return true, nil
}
func (s *memoryEtcdMigrationStore) migrationSetMarker(ctx context.Context, expectedMod int64, exists bool, marker etcdMigrationMarker) (bool, error) {
	value, err := encodeEtcdValue(etcdMigrationMarkerKind, marker)
	if err != nil {
		return false, err
	}
	key := etcdMigrationMarkerKey()
	cmp := clientv3.Compare(clientv3.Version(key), "=", 0)
	if exists {
		cmp = clientv3.Compare(clientv3.ModRevision(key), "=", expectedMod)
	}
	return s.migrationTransact(ctx, EtcdTransaction{If: []clientv3.Cmp{cmp}, Then: []EtcdMutation{{Key: key, Value: value}}})
}
func (s *memoryEtcdMigrationStore) seed(key string, value []byte) {
	s.revision++
	s.values[key] = memoryEtcdMigrationValue{value: append([]byte(nil), value...), mod: s.revision, version: 1}
}

func smallEtcdMigrationSnapshot(t *testing.T, name string) *MigrationSnapshot {
	t.Helper()
	store, _ := openTestStore(t)
	atomInput := testAtom(name)
	_, err := store.CreateAtomAudited(context.Background(), "migration-admin", atomInput)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.ExportMigrationSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestEtcdMigrationPlanPreservesSourceRowsAndIsDeterministic(t *testing.T) {
	snapshot := smallEtcdMigrationSnapshot(t, "migration-plan-test")
	first, err := buildEtcdMigrationPlan(snapshot, snapshot.Digest)
	if err != nil {
		t.Fatal(err)
	}
	second, err := buildEtcdMigrationPlan(snapshot, snapshot.Digest)
	if err != nil {
		t.Fatal(err)
	}
	if first.Digest != second.Digest || first.SidecarCount != int64(snapshot.Counts.Atoms+snapshot.Counts.Revisions+snapshot.Counts.AuditEvents+snapshot.Counts.PolicyDecisions+snapshot.Counts.Nodes+snapshot.Counts.NodeAdminEvents+snapshot.Counts.Assignments+snapshot.Counts.AssignmentEvents+snapshot.Counts.RecoveryDecisions) {
		t.Fatalf("migration plan digest/sidecar count unstable: %#v %#v", first, second)
	}
	var found bool
	for _, entry := range first.Entries {
		var row etcdMigrationSourceRow
		if decodeEtcdValue(entry.Value, etcdMigrationRawKind, &row) == nil && row.Table == "atoms" {
			var atom MigrationAtomRow
			if err := json.Unmarshal(row.Row, &atom); err != nil {
				t.Fatal(err)
			}
			if !equalBytes(atom.SpecJSON, snapshot.Atoms[0].SpecJSON) || !equalBytes(atom.StatusJSON, snapshot.Atoms[0].StatusJSON) {
				t.Fatal("source sidecar changed raw atom JSON bytes")
			}
			found = true
		}
	}
	if !found {
		t.Fatal("migration plan omitted atom source sidecar")
	}
}

func TestEtcdMigrationImportResumeAndUncertainChunk(t *testing.T) {
	snapshot := smallEtcdMigrationSnapshot(t, "migration-resume-test")
	plan, err := buildEtcdMigrationPlan(snapshot, snapshot.Digest)
	if err != nil {
		t.Fatal(err)
	}
	chunks, err := chunkEtcdMigrationPlan(plan.Entries, plan.Digest, snapshot, 10, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) < 2 {
		t.Fatalf("fixture plan produced %d chunks, want multiple", len(chunks))
	}
	fake := newMemoryEtcdMigrationStore(10, 1<<20)
	ctx, cancel := context.WithCancel(context.Background())
	fake.cancelAfterChunk = cancel
	if err := importEtcdMigrationSnapshot(ctx, fake, snapshot, plan, chunks); err == nil {
		t.Fatal("interrupted importer unexpectedly completed")
	}
	cancel()
	markerRaw, _, exists, err := fake.migrationGet(context.Background(), etcdMigrationMarkerKey())
	if err != nil || !exists {
		t.Fatalf("interrupted marker exists=%v err=%v", exists, err)
	}
	marker, err := decodeEtcdMigrationMarker(markerRaw)
	if err != nil || marker.State != "importing" || marker.NextChunk != 1 {
		t.Fatalf("interrupted marker=%#v err=%v", marker, err)
	}
	if err := checkMigrationMarker(markerRaw, true, 42); !errors.Is(err, ErrEtcdMigrationInProgress) {
		t.Fatalf("normal availability during partial import err=%v", err)
	}
	fake.loseNextChunkResponse = true
	if err := importEtcdMigrationSnapshot(context.Background(), fake, snapshot, plan, chunks); err != nil {
		t.Fatalf("resume after committed-but-lost chunk response: %v", err)
	}
	markerRaw, _, _, _ = fake.migrationGet(context.Background(), etcdMigrationMarkerKey())
	marker, err = decodeEtcdMigrationMarker(markerRaw)
	if err != nil || marker.State != "ready" || marker.NextChunk != int64(len(chunks)) {
		t.Fatalf("ready marker=%#v err=%v", marker, err)
	}
	if err := verifyEtcdMigrationPlan(context.Background(), fake, plan); err != nil {
		t.Fatalf("full migration verification: %v", err)
	}
	if err := importEtcdMigrationSnapshot(context.Background(), fake, snapshot, plan, chunks); err != nil {
		t.Fatalf("idempotent repeat: %v", err)
	}
}

func TestEtcdMigrationVerificationAllowsOnlyCanonicalBondViewMarker(t *testing.T) {
	snapshot := smallEtcdMigrationSnapshot(t, "migration-bond-view-marker-test")
	plan, err := buildEtcdMigrationPlan(snapshot, snapshot.Digest)
	if err != nil {
		t.Fatal(err)
	}
	chunks, err := chunkEtcdMigrationPlan(plan.Entries, plan.Digest, snapshot, 10, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	fake := newMemoryEtcdMigrationStore(10, 1<<20)
	if err := importEtcdMigrationSnapshot(context.Background(), fake, snapshot, plan, chunks); err != nil {
		t.Fatalf("import snapshot: %v", err)
	}
	viewMarker := etcdBondViewVersionKey()
	fake.seed(viewMarker, []byte("bond-view-v1"))
	if err := verifyEtcdMigrationPlan(context.Background(), fake, plan); err != nil {
		t.Fatalf("verify with canonical Bond view marker: %v", err)
	}
	fake.seed(viewMarker, []byte("unexpected"))
	if err := verifyEtcdMigrationPlan(context.Background(), fake, plan); !errors.Is(err, ErrEtcdMigrationVerification) {
		t.Fatalf("verify with altered Bond view marker = %v, want migration verification error", err)
	}
}

func TestEtcdMigrationImportRejectsDifferentSnapshotAndCorruption(t *testing.T) {
	snapshot := smallEtcdMigrationSnapshot(t, "migration-corrupt-test")
	plan, _ := buildEtcdMigrationPlan(snapshot, snapshot.Digest)
	chunks, err := chunkEtcdMigrationPlan(plan.Entries, plan.Digest, snapshot, 10, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	fake := newMemoryEtcdMigrationStore(10, 1<<20)
	ctx, cancel := context.WithCancel(context.Background())
	fake.cancelAfterChunk = cancel
	_ = importEtcdMigrationSnapshot(ctx, fake, snapshot, plan, chunks)
	cancel()
	other := smallEtcdMigrationSnapshot(t, "migration-other-test")
	otherPlan, _ := buildEtcdMigrationPlan(other, other.Digest)
	otherChunks, err := chunkEtcdMigrationPlan(otherPlan.Entries, otherPlan.Digest, other, 10, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := importEtcdMigrationSnapshot(context.Background(), fake, other, otherPlan, otherChunks); !errors.Is(err, ErrEtcdMigrationConflict) {
		t.Fatalf("different snapshot resume error=%v", err)
	}
	var firstKey string
	for _, entry := range chunks[0] {
		firstKey = entry.Key
		break
	}
	fake.seed(firstKey, []byte("corrupt"))
	if err := importEtcdMigrationSnapshot(context.Background(), fake, snapshot, plan, chunks); !errors.Is(err, ErrEtcdMigrationVerification) {
		t.Fatalf("corrupt resume error=%v", err)
	}
}

func TestEtcdMigrationImportBoundsAndEmptyTarget(t *testing.T) {
	snapshot := smallEtcdMigrationSnapshot(t, "migration-bound-test")
	plan, _ := buildEtcdMigrationPlan(snapshot, snapshot.Digest)
	fake := newMemoryEtcdMigrationStore(3, 1<<20)
	if _, err := chunkEtcdMigrationPlan(plan.Entries, plan.Digest, snapshot, fake.maxOps, fake.maxBytes); !errors.Is(err, ErrEtcdTxnTooLarge) {
		t.Fatalf("too-small chunk bound err=%v", err)
	}
	if fake.transactions != 0 || len(fake.values) != 0 {
		t.Fatal("bound rejection wrote migration state")
	}
	fake = newMemoryEtcdMigrationStore(10, 1<<20)
	key, _ := etcdKey("atoms", "already-there")
	fake.seed(key, []byte("occupied"))
	chunks, err := chunkEtcdMigrationPlan(plan.Entries, plan.Digest, snapshot, fake.maxOps, fake.maxBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := importEtcdMigrationSnapshot(context.Background(), fake, snapshot, plan, chunks); !errors.Is(err, ErrEtcdMigrationTargetNotEmpty) {
		t.Fatalf("non-empty target error=%v", err)
	}
	if _, _, exists, _ := fake.migrationGet(context.Background(), etcdMigrationMarkerKey()); exists {
		t.Fatal("non-empty target acquired maintenance marker")
	}
}
