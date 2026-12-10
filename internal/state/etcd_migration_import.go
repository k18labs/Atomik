package state

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"go.etcd.io/etcd/api/v3/etcdserverpb"
	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/proto"
)

var (
	ErrEtcdMigrationConflict       = errors.New("etcd migration marker belongs to a different or incomplete import")
	ErrEtcdMigrationTargetNotEmpty = errors.New("etcd migration target already contains state")
	ErrEtcdMigrationVerification   = errors.New("etcd migration imported state did not verify")
)

const (
	etcdMigrationSidecarVersion = 1
	etcdMigrationRawKind        = "migration_source_row"
	etcdMigrationMetaKind       = "migration_source_metadata"
	etcdMigrationSequenceKind   = "migration_source_sequence"
)

type etcdMigrationImportStore interface {
	migrationGet(context.Context, string) ([]byte, int64, bool, error)
	migrationGetMany(context.Context, ...string) (map[string]EtcdKV, int64, error)
	migrationList(context.Context, string, string, int64, int64) ([]EtcdKV, int64, bool, error)
	migrationTransact(context.Context, EtcdTransaction) (bool, error)
	migrationSetMarker(context.Context, int64, bool, etcdMigrationMarker) (bool, error)
	migrationClusterID() uint64
	operationLimit() int
	transactionByteLimit() int
}

type etcdMigrationPlanEntry struct {
	Key   string
	Value []byte
}

type etcdMigrationPlan struct {
	Entries        []etcdMigrationPlanEntry
	Digest         string
	SnapshotDigest string
	SidecarCount   int64
}

type etcdMigrationSourceRow struct {
	Version        int             `json:"version"`
	SnapshotDigest string          `json:"snapshot_digest"`
	Table          string          `json:"table"`
	SourceKey      string          `json:"source_key"`
	Row            json.RawMessage `json:"row"`
}

type etcdMigrationSourceMetadata struct {
	Version             int                        `json:"version"`
	SnapshotDigest      string                     `json:"snapshot_digest"`
	ExportVersion       int                        `json:"export_version"`
	SourceSchemaVersion int                        `json:"source_schema_version"`
	Counts              MigrationSnapshotCounts    `json:"counts"`
	SequenceHighWater   MigrationSequenceHighWater `json:"sequence_high_water"`
	SidecarRows         int64                      `json:"sidecar_rows"`
}

type etcdMigrationSourceSequence struct {
	Version        int    `json:"version"`
	SnapshotDigest string `json:"snapshot_digest"`
	Sequence       int64  `json:"sequence"`
}

type etcdMigrationAtomPayload struct {
	Metadata domain.ObjectMeta `json:"metadata"`
	Spec     json.RawMessage   `json:"spec"`
	Status   json.RawMessage   `json:"status"`
}

// ImportMigrationSnapshot claims an empty Etcd namespace, installs a resumable
// maintenance marker, writes deterministic bounded chunks, verifies every
// typed and source-sidecar key, and only then restores normal availability.
func (s *EtcdStore) ImportMigrationSnapshot(ctx context.Context, snapshot *MigrationSnapshot) error {
	if s == nil || s.client == nil || ctx == nil || snapshot == nil {
		return fmt.Errorf("%w: Etcd store, context, and migration snapshot are required", ErrInvalid)
	}
	if err := validateMigrationSnapshot(snapshot); err != nil {
		return err
	}
	snapshotDigest, err := migrationSnapshotDigest(snapshot)
	if err != nil {
		return err
	}
	if snapshot.Digest != "" && snapshot.Digest != snapshotDigest {
		return fmt.Errorf("%w: supplied snapshot digest does not match canonical content", ErrMigrationSnapshotCorrupt)
	}
	plan, err := buildEtcdMigrationPlan(snapshot, snapshotDigest)
	if err != nil {
		return err
	}
	canonicalSnapshot := *snapshot
	canonicalSnapshot.Digest = snapshotDigest
	chunks, err := chunkEtcdMigrationPlan(plan.Entries, plan.Digest, &canonicalSnapshot, s.maxTxnOps, s.maxTxnBytes)
	if err != nil {
		return err
	}
	if len(chunks) == 0 {
		return fmt.Errorf("%w: migration plan has no rows", ErrMigrationSnapshotCorrupt)
	}
	if err := importEtcdMigrationSnapshot(ctx, s, snapshot, plan, chunks); err != nil {
		return err
	}
	return nil
}

func importEtcdMigrationSnapshot(ctx context.Context, store etcdMigrationImportStore, snapshot *MigrationSnapshot, plan etcdMigrationPlan, chunks [][]etcdMigrationPlanEntry) error {
	markerKey := etcdMigrationMarkerKey()
	markerRaw, markerRevision, exists, err := store.migrationGet(ctx, markerKey)
	if err != nil {
		return fmt.Errorf("read migration marker: %w", err)
	}
	marker := etcdMigrationMarker{Version: 1, State: "importing", ImportID: plan.SnapshotDigest, SnapshotDigest: plan.SnapshotDigest, PlanDigest: plan.Digest, Counts: snapshot.Counts, ChunkCount: int64(len(chunks))}
	if !exists {
		if err := requireEmptyEtcdMigrationTarget(ctx, store); err != nil {
			return err
		}
		claimed, claimErr := store.migrationSetMarker(ctx, 0, false, marker)
		if claimErr != nil && !errors.Is(claimErr, ErrEtcdCompareFailed) {
			return fmt.Errorf("claim Etcd migration namespace; result may be uncertain: %w", claimErr)
		}
		markerRaw, markerRevision, exists, err = store.migrationGet(ctx, markerKey)
		if err != nil {
			return fmt.Errorf("reconcile migration claim: %w", err)
		}
		if !exists {
			return fmt.Errorf("%w: migration claim was not observable", ErrEtcdMigrationVerification)
		}
		observedMarker := markerFromBytes(markerRaw)
		if observedMarker.State != "importing" || !sameEtcdMigrationPlan(marker, observedMarker) {
			return ErrEtcdMigrationConflict
		}
		if claimed && markerRevision <= 0 {
			return ErrEtcdMigrationStateInvalid
		}
		if claimed {
			if err := requireEmptyEtcdMigrationTarget(ctx, store); err != nil {
				return err
			}
		}
	} else {
		marker = markerFromBytes(markerRaw)
		if marker.Version != 1 || marker.State != "importing" && marker.State != "ready" {
			return ErrEtcdMigrationConflict
		}
		if !sameEtcdMigrationPlan(marker, etcdMigrationMarker{Version: 1, State: marker.State, ImportID: plan.SnapshotDigest, SnapshotDigest: plan.SnapshotDigest, PlanDigest: plan.Digest, Counts: snapshot.Counts, ChunkCount: int64(len(chunks))}) {
			return ErrEtcdMigrationConflict
		}
		if marker.State == "ready" {
			if marker.ClusterID != store.migrationClusterID() {
				return ErrEtcdClusterIdentityMismatch
			}
			if marker.NextChunk != int64(len(chunks)) || marker.LastChunkDigest != etcdMigrationChunkDigest(chunks[len(chunks)-1]) {
				return fmt.Errorf("%w: ready marker cursor or final chunk digest is invalid", ErrEtcdMigrationStateInvalid)
			}
			if err := verifyEtcdMigrationPlan(ctx, store, plan); err != nil {
				return err
			}
			return nil
		}
	}
	if marker.NextChunk < 0 || marker.NextChunk > int64(len(chunks)) {
		return fmt.Errorf("%w: invalid import cursor %d", ErrEtcdMigrationStateInvalid, marker.NextChunk)
	}
	if marker.NextChunk == 0 && marker.LastChunkDigest != "" || marker.NextChunk > 0 && marker.LastChunkDigest != etcdMigrationChunkDigest(chunks[marker.NextChunk-1]) {
		return fmt.Errorf("%w: import cursor does not match its last chunk digest", ErrEtcdMigrationStateInvalid)
	}
	if err := verifyCompletedEtcdMigrationChunks(ctx, store, chunks, marker.NextChunk); err != nil {
		return err
	}
	for chunkIndex := marker.NextChunk; chunkIndex < int64(len(chunks)); chunkIndex++ {
		chunk := chunks[chunkIndex]
		digest := etcdMigrationChunkDigest(chunk)
		updated := marker
		updated.State = "importing"
		updated.NextChunk = chunkIndex + 1
		updated.LastChunkDigest = digest
		if err := commitEtcdMigrationChunk(ctx, store, markerRevision, marker, updated, chunk); err != nil {
			return err
		}
		markerRaw, markerRevision, exists, err = store.migrationGet(ctx, markerKey)
		if err != nil || !exists {
			return fmt.Errorf("%w: read marker after chunk %d: %v", ErrEtcdMigrationVerification, chunkIndex, err)
		}
		marker = markerFromBytes(markerRaw)
		if !sameEtcdMigrationPlan(marker, etcdMigrationMarker{Version: 1, State: "importing", ImportID: plan.SnapshotDigest, SnapshotDigest: plan.SnapshotDigest, PlanDigest: plan.Digest, Counts: snapshot.Counts, ChunkCount: int64(len(chunks))}) || marker.NextChunk < chunkIndex+1 {
			return fmt.Errorf("%w: chunk %d marker cursor or digest mismatch", ErrEtcdMigrationVerification, chunkIndex)
		}
		if marker.NextChunk == chunkIndex+1 && marker.LastChunkDigest != digest {
			return fmt.Errorf("%w: chunk %d last chunk digest mismatch", ErrEtcdMigrationVerification, chunkIndex)
		}
		if err := verifyMigrationEntries(ctx, store, chunk); err != nil {
			return err
		}
		if marker.State == "ready" {
			return verifyEtcdMigrationPlan(ctx, store, plan)
		}
		chunkIndex = marker.NextChunk - 1
	}
	if err := verifyEtcdMigrationPlan(ctx, store, plan); err != nil {
		return err
	}
	ready := marker
	ready.State = "ready"
	ready.ClusterID = store.migrationClusterID()
	if ready.ClusterID == 0 {
		return ErrEtcdClusterIdentityMismatch
	}
	ready.NextChunk = int64(len(chunks))
	ready.LastChunkDigest = etcdMigrationChunkDigest(chunks[len(chunks)-1])
	activated, activateErr := store.migrationSetMarker(ctx, markerRevision, true, ready)
	if activateErr != nil || !activated {
		finalRaw, _, finalExists, readErr := store.migrationGet(ctx, markerKey)
		if readErr != nil || !finalExists {
			return fmt.Errorf("%w: readiness transition result cannot be confirmed: %v", ErrEtcdMigrationVerification, activateErr)
		}
		finalMarker := markerFromBytes(finalRaw)
		if !sameEtcdMigrationPlan(finalMarker, ready) || finalMarker.State != "ready" || finalMarker.ClusterID != ready.ClusterID {
			return fmt.Errorf("%w: readiness transition did not complete: %v", ErrEtcdMigrationConflict, activateErr)
		}
	}
	return nil
}

func markerFromBytes(raw []byte) etcdMigrationMarker {
	var marker etcdMigrationMarker
	if _, err := decodeEtcdMigrationMarker(raw); err == nil {
		_ = decodeEtcdValue(raw, etcdMigrationMarkerKind, &marker)
	}
	return marker
}

func sameEtcdMigrationPlan(actual, expected etcdMigrationMarker) bool {
	return actual.Version == expected.Version && actual.ImportID == expected.ImportID && actual.SnapshotDigest == expected.SnapshotDigest && actual.PlanDigest == expected.PlanDigest && actual.Counts == expected.Counts && actual.ChunkCount == expected.ChunkCount
}

func requireEmptyEtcdMigrationTarget(ctx context.Context, store etcdMigrationImportStore) error {
	prefix := etcdKeyPrefix
	startAfter := ""
	var revision int64
	for {
		page, pageRevision, more, err := store.migrationList(ctx, prefix, startAfter, revision, maxEtcdPageEntries)
		if err != nil {
			return fmt.Errorf("check Etcd migration target emptiness: %w", err)
		}
		if revision == 0 {
			revision = pageRevision
		}
		for _, value := range page {
			if value.Key == etcdKeyPrefix+"health" || value.Key == etcdMigrationMarkerKey() {
				continue
			}
			return ErrEtcdMigrationTargetNotEmpty
		}
		if !more {
			return nil
		}
		if len(page) == 0 {
			return fmt.Errorf("%w: empty page with more results during emptiness check", errInvalidEtcdEncoding)
		}
		startAfter = page[len(page)-1].Key
	}
}

func commitEtcdMigrationChunk(ctx context.Context, store etcdMigrationImportStore, markerRevision int64, current, next etcdMigrationMarker, entries []etcdMigrationPlanEntry) error {
	markerKey := etcdMigrationMarkerKey()
	for attempt := 0; attempt < 3; attempt++ {
		comparisons := []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(markerKey), "=", markerRevision)}
		mutations := make([]EtcdMutation, 0, len(entries)+1)
		for _, entry := range entries {
			comparisons = append(comparisons, clientv3.Compare(clientv3.Version(entry.Key), "=", 0))
			mutations = append(mutations, EtcdMutation{Key: entry.Key, Value: entry.Value})
		}
		markerValue, err := encodeEtcdValue(etcdMigrationMarkerKind, next)
		if err != nil {
			return err
		}
		mutations = append(mutations, EtcdMutation{Key: markerKey, Value: markerValue})
		succeeded, txnErr := store.migrationTransact(ctx, EtcdTransaction{If: comparisons, Then: mutations})
		if succeeded && txnErr == nil {
			return nil
		}
		observed, observedRevision, exists, readErr := store.migrationGet(ctx, markerKey)
		if readErr != nil || !exists {
			return fmt.Errorf("%w: chunk result and marker cannot be reconciled: %v", ErrEtcdMigrationVerification, txnErr)
		}
		observedMarker := markerFromBytes(observed)
		if observedMarker.NextChunk >= next.NextChunk && sameEtcdMigrationPlan(observedMarker, next) {
			if err := verifyMigrationEntries(ctx, store, entries); err != nil {
				return err
			}
			return nil
		}
		if observedRevision != markerRevision || !sameEtcdMigrationPlan(observedMarker, current) || observedMarker.NextChunk != current.NextChunk {
			return fmt.Errorf("%w: chunk transaction changed an unexpected marker: %v", ErrEtcdMigrationConflict, txnErr)
		}
		// An unchanged marker proves the atomic transaction did not commit. Check
		// that no chunk key appeared before repeating the same guarded request.
		if err := verifyMigrationKeysAbsent(ctx, store, entries); err != nil {
			return err
		}
	}
	return fmt.Errorf("%w: chunk transaction did not settle after bounded reconciliation", ErrEtcdMigrationVerification)
}

func verifyMigrationKeysAbsent(ctx context.Context, store etcdMigrationImportStore, entries []etcdMigrationPlanEntry) error {
	for start := 0; start < len(entries); start += maxEtcdReadKeys {
		end := min(start+maxEtcdReadKeys, len(entries))
		keys := make([]string, 0, end-start)
		for _, entry := range entries[start:end] {
			keys = append(keys, entry.Key)
		}
		values, _, err := store.migrationGetMany(ctx, keys...)
		if err != nil {
			return err
		}
		if len(values) != 0 {
			return fmt.Errorf("%w: chunk data exists while marker cursor did not advance", ErrEtcdMigrationVerification)
		}
	}
	return nil
}

func verifyCompletedEtcdMigrationChunks(ctx context.Context, store etcdMigrationImportStore, chunks [][]etcdMigrationPlanEntry, count int64) error {
	for i := int64(0); i < count; i++ {
		if err := verifyMigrationEntries(ctx, store, chunks[i]); err != nil {
			return err
		}
	}
	return nil
}

func verifyMigrationEntries(ctx context.Context, store etcdMigrationImportStore, entries []etcdMigrationPlanEntry) error {
	for start := 0; start < len(entries); start += maxEtcdReadKeys {
		end := min(start+maxEtcdReadKeys, len(entries))
		keys := make([]string, 0, end-start)
		for _, entry := range entries[start:end] {
			keys = append(keys, entry.Key)
		}
		values, _, err := store.migrationGetMany(ctx, keys...)
		if err != nil {
			return err
		}
		for _, expected := range entries[start:end] {
			actual, ok := values[expected.Key]
			if !ok || !equalBytes(actual.Value, expected.Value) {
				return fmt.Errorf("%w: key %q is missing or differs from migration plan", ErrEtcdMigrationVerification, expected.Key)
			}
		}
	}
	return nil
}

func verifyEtcdMigrationPlan(ctx context.Context, store etcdMigrationImportStore, plan etcdMigrationPlan) error {
	expected := make(map[string][]byte, len(plan.Entries))
	for _, entry := range plan.Entries {
		expected[entry.Key] = entry.Value
	}
	prefix, startAfter := etcdKeyPrefix, ""
	var revision int64
	seen := make(map[string]struct{}, len(expected))
	for {
		page, pageRevision, more, err := store.migrationList(ctx, prefix, startAfter, revision, maxEtcdPageEntries)
		if err != nil {
			return fmt.Errorf("verify imported Etcd keyspace: %w", err)
		}
		if revision == 0 {
			revision = pageRevision
		}
		for _, actual := range page {
			if actual.Key == etcdKeyPrefix+"health" || actual.Key == etcdMigrationMarkerKey() {
				continue
			}
			if actual.Key == etcdBondViewVersionKey() {
				if !equalBytes(actual.Value, []byte("bond-view-v1")) {
					return fmt.Errorf("%w: unexpected or altered Etcd key %q", ErrEtcdMigrationVerification, actual.Key)
				}
				continue
			}
			want, ok := expected[actual.Key]
			if !ok || !equalBytes(actual.Value, want) {
				return fmt.Errorf("%w: unexpected or altered Etcd key %q", ErrEtcdMigrationVerification, actual.Key)
			}
			seen[actual.Key] = struct{}{}
		}
		if !more {
			break
		}
		if len(page) == 0 {
			return fmt.Errorf("%w: empty page with more results during import verification", errInvalidEtcdEncoding)
		}
		startAfter = page[len(page)-1].Key
	}
	if int64(len(seen)) != int64(len(expected)) {
		return fmt.Errorf("%w: verified %d keys, expected %d", ErrEtcdMigrationVerification, len(seen), len(expected))
	}
	return nil
}

func chunkEtcdMigrationPlan(entries []etcdMigrationPlanEntry, planDigest string, snapshot *MigrationSnapshot, maxOps, maxBytes int) ([][]etcdMigrationPlanEntry, error) {
	if maxOps < 4 {
		return nil, fmt.Errorf("%w: migration chunk requires at least four operations, configured limit is %d", ErrEtcdTxnTooLarge, maxOps)
	}
	placeholder := etcdMigrationMarker{Version: 1, State: "importing", ImportID: snapshot.Digest, SnapshotDigest: snapshot.Digest, PlanDigest: planDigest, Counts: snapshot.Counts, ChunkCount: math.MaxInt64, NextChunk: math.MaxInt64, LastChunkDigest: "sha256:" + strings.Repeat("f", 64)}
	chunks := make([][]etcdMigrationPlanEntry, 0)
	for start := 0; start < len(entries); {
		var chunk []etcdMigrationPlanEntry
		for end := start; end < len(entries); end++ {
			candidate := append(append([]etcdMigrationPlanEntry(nil), chunk...), entries[end])
			txn := withBondViewMarkerBudget(migrationChunkRequest(candidate, placeholder))
			if len(txn.If)+len(txn.Then) > maxOps || proto.Size(migrationTxnProto(txn)) > maxBytes {
				if len(chunk) == 0 {
					return nil, fmt.Errorf("%w: migration row %q cannot fit a bounded transaction", ErrEtcdTxnTooLarge, entries[end].Key)
				}
				break
			}
			chunk = candidate
		}
		if len(chunk) == 0 {
			return nil, ErrEtcdTxnTooLarge
		}
		chunks = append(chunks, chunk)
		start += len(chunk)
	}
	return chunks, nil
}

// withBondViewMarkerBudget mirrors the compare and mutation appended by
// migrationTransact so chunk sizing includes both its operation and byte cost.
func withBondViewMarkerBudget(transaction EtcdTransaction) EtcdTransaction {
	if !bondViewMutation(transaction.Then) {
		return transaction
	}
	key := etcdBondViewVersionKey()
	transaction.If = append(transaction.If, clientv3.Compare(clientv3.ModRevision(key), "=", int64(^uint64(0)>>1)))
	transaction.Then = append(transaction.Then, EtcdMutation{Key: key, Value: []byte("bond-view-v1")})
	return transaction
}

func migrationChunkRequest(entries []etcdMigrationPlanEntry, marker etcdMigrationMarker) EtcdTransaction {
	comparisons := []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(etcdMigrationMarkerKey()), "=", int64(^uint64(0)>>1))}
	mutations := make([]EtcdMutation, 0, len(entries)+1)
	for _, entry := range entries {
		comparisons = append(comparisons, clientv3.Compare(clientv3.Version(entry.Key), "=", 0))
		mutations = append(mutations, EtcdMutation{Key: entry.Key, Value: entry.Value})
	}
	encoded, _ := encodeEtcdValue(etcdMigrationMarkerKind, marker)
	mutations = append(mutations, EtcdMutation{Key: etcdMigrationMarkerKey(), Value: encoded})
	return EtcdTransaction{If: comparisons, Then: mutations}
}

func migrationTxnProto(transaction EtcdTransaction) *etcdserverpb.TxnRequest {
	request := &etcdserverpb.TxnRequest{}
	for _, cmp := range transaction.If {
		request.Compare = append(request.Compare, cmp.GetCompare())
	}
	for _, mutation := range transaction.Then {
		request.Success = append(request.Success, mutationRequest(mutation))
	}
	return request
}

func etcdMigrationChunkDigest(entries []etcdMigrationPlanEntry) string {
	hash := sha256.New()
	for _, entry := range entries {
		_, _ = hash.Write([]byte(entry.Key))
		_, _ = hash.Write([]byte{0})
		_, _ = hash.Write(entry.Value)
		_, _ = hash.Write([]byte{0})
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil))
}

func buildEtcdMigrationPlan(snapshot *MigrationSnapshot, snapshotDigest string) (etcdMigrationPlan, error) {
	entries := make(map[string][]byte)
	addRaw := func(key string, value []byte) error {
		if err := validateEtcdKey(key); err != nil {
			return err
		}
		if _, exists := entries[key]; exists {
			return fmt.Errorf("%w: duplicate migration key %q", ErrMigrationSnapshotCorrupt, key)
		}
		entries[key] = append([]byte(nil), value...)
		return nil
	}
	add := func(key, kind string, value any) error {
		encoded, err := encodeEtcdValue(kind, value)
		if err != nil {
			return err
		}
		return addRaw(key, encoded)
	}
	plan := etcdMigrationPlan{SnapshotDigest: snapshotDigest}
	addSidecar := func(table, sourceKey string, row any) error {
		raw, err := json.Marshal(row)
		if err != nil {
			return err
		}
		key, err := etcdKey("migration-source-rows", table, sourceKey)
		if err != nil {
			return err
		}
		if err := add(key, etcdMigrationRawKind, etcdMigrationSourceRow{Version: etcdMigrationSidecarVersion, SnapshotDigest: snapshotDigest, Table: table, SourceKey: sourceKey, Row: raw}); err != nil {
			return err
		}
		plan.SidecarCount++
		return nil
	}
	if err := buildEtcdMigrationDomainEntries(snapshot, snapshotDigest, add, addRaw, addSidecar); err != nil {
		return plan, err
	}
	metaKey, _ := etcdKey("migration-source-metadata", snapshotDigest)
	if err := add(metaKey, etcdMigrationMetaKind, etcdMigrationSourceMetadata{Version: etcdMigrationSidecarVersion, SnapshotDigest: snapshotDigest, ExportVersion: snapshot.ExportVersion, SourceSchemaVersion: snapshot.SourceSchemaVersion, Counts: snapshot.Counts, SequenceHighWater: snapshot.SequenceHighWater, SidecarRows: plan.SidecarCount}); err != nil {
		return plan, err
	}
	for name, sequence := range map[string]int64{"audit_events": snapshot.SequenceHighWater.AuditEvents, "assignment_events": snapshot.SequenceHighWater.AssignmentEvents} {
		key, _ := etcdKey("migration-source-sequences", name)
		if err := add(key, etcdMigrationSequenceKind, etcdMigrationSourceSequence{Version: etcdMigrationSidecarVersion, SnapshotDigest: snapshotDigest, Sequence: sequence}); err != nil {
			return plan, err
		}
	}
	for key := range entries {
		plan.Entries = append(plan.Entries, etcdMigrationPlanEntry{Key: key, Value: entries[key]})
	}
	sort.Slice(plan.Entries, func(i, j int) bool { return plan.Entries[i].Key < plan.Entries[j].Key })
	encoded, err := json.Marshal(plan.Entries)
	if err != nil {
		return plan, err
	}
	digest := sha256.Sum256(encoded)
	plan.Digest = "sha256:" + hex.EncodeToString(digest[:])
	return plan, nil
}

func migrationTimestamp(raw string) (time.Time, error) { return time.Parse(time.RFC3339Nano, raw) }
func migrationSequenceKey(sequence int64) string       { return strconv.FormatInt(sequence, 10) }
func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func encodeEtcdRawValue(kind string, payload any) ([]byte, error) {
	encodedPayload, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(etcdValueEnvelope{Version: etcdValueVersion, Kind: kind, Payload: encodedPayload})
	if err != nil {
		return nil, err
	}
	if len(encoded) == 0 || len(encoded) > maxEtcdValueBytes {
		return nil, fmt.Errorf("%w: migration record value exceeds supported size", ErrEtcdTxnTooLarge)
	}
	return encoded, nil
}

func migrationRawAtomPayload(row MigrationAtomRow) (etcdMigrationAtomPayload, error) {
	created, err := migrationTimestamp(row.CreatedAt)
	if err != nil {
		return etcdMigrationAtomPayload{}, err
	}
	updated, err := migrationTimestamp(row.UpdatedAt)
	if err != nil {
		return etcdMigrationAtomPayload{}, err
	}
	return etcdMigrationAtomPayload{Metadata: domain.ObjectMeta{ID: row.ID, Namespace: row.Namespace, Name: row.Name, Generation: row.Generation, ResourceVersion: row.ResourceVersion, CreatedAt: created, UpdatedAt: updated}, Spec: append(json.RawMessage(nil), row.SpecJSON...), Status: append(json.RawMessage(nil), row.StatusJSON...)}, nil
}

func buildEtcdMigrationDomainEntries(snapshot *MigrationSnapshot, snapshotDigest string, add func(string, string, any) error, addRaw func(string, []byte) error, addSidecar func(string, string, any) error) error {
	initialGenerations := make(map[string]int64)
	for _, audit := range snapshot.AuditEvents {
		if audit.Revision == 1 {
			initialGenerations[audit.AtomID] = audit.Generation
		}
	}
	maxRevisions := make(map[string]int64)
	for _, row := range snapshot.Revisions {
		if row.Number > maxRevisions[row.AtomID] {
			maxRevisions[row.AtomID] = row.Number
		}
	}
	for _, row := range snapshot.Atoms {
		payload, err := migrationRawAtomPayload(row)
		if err != nil {
			return err
		}
		key, _ := etcdKey("atoms", row.ID)
		value, err := encodeEtcdRawValue("atom", payload)
		if err != nil {
			return err
		}
		if err := addRaw(key, value); err != nil {
			return err
		}
		nameKey, _ := etcdKey("atom-names", row.Namespace, row.Name)
		if err := add(nameKey, "atom_name_index", etcdAtomNameIndex{AtomID: row.ID}); err != nil {
			return err
		}
		initial, ok := initialGenerations[row.ID]
		if !ok || maxRevisions[row.ID] == 0 {
			return migrationSnapshotCorrupt("atom %q is missing revision one generation", row.ID)
		}
		counterKey, _ := etcdKey("revision-counters", row.ID)
		if err := add(counterKey, "revision_counter", etcdRevisionCounter{Count: maxRevisions[row.ID], InitialGeneration: initial}); err != nil {
			return err
		}
		if err := addSidecar("atoms", row.ID, row); err != nil {
			return err
		}
	}
	for _, row := range snapshot.Revisions {
		created, err := migrationTimestamp(row.CreatedAt)
		if err != nil {
			return err
		}
		revision := domain.Revision{ID: row.ID, AtomID: row.AtomID, Number: row.Number, Digest: row.Digest, Spec: append(json.RawMessage(nil), row.SpecJSON...), CreatedAt: created, CreatedBy: row.CreatedBy, RollbackTarget: row.RollbackTarget}
		key, _ := etcdRevisionKey(row.AtomID, row.Number)
		if err := add(key, "revision", revision); err != nil {
			return err
		}
		if err := addSidecar("revisions", row.AtomID+"/"+strconv.FormatInt(row.Number, 10), row); err != nil {
			return err
		}
	}
	for _, row := range snapshot.AuditEvents {
		occurred, err := migrationTimestamp(row.OccurredAt)
		if err != nil {
			return err
		}
		event := AuditEvent{ID: row.ID, OccurredAt: occurred, ActorID: row.ActorID, Action: row.Action, AtomID: row.AtomID, Generation: row.Generation, ResourceVersion: row.ResourceVersion, Revision: row.Revision, RollbackTarget: row.RollbackTarget}
		key, _ := etcdAuditKey(row.AtomID, row.Revision)
		if err := add(key, "audit_event", event); err != nil {
			return err
		}
		if err := addSidecar("audit_events", migrationSequenceKey(row.Sequence), row); err != nil {
			return err
		}
	}
	policyCounterKey, _ := etcdKey("policy-decision-counters", "global")
	if err := add(policyCounterKey, "policy_decision_counter", etcdPolicyDecisionCounter{Sequence: snapshot.SequenceHighWater.PolicyDecisions}); err != nil {
		return err
	}
	for _, row := range snapshot.PolicyDecisions {
		occurred, err := migrationTimestamp(row.OccurredAt)
		if err != nil {
			return err
		}
		decision := PolicyDecision{ID: row.ID, OccurredAt: occurred, ActorID: row.ActorID, Outcome: row.Outcome, Code: row.Code, SubjectID: row.SubjectID}
		key, _ := etcdPolicyDecisionSequenceKey(row.Sequence)
		if err := add(key, "policy_decision", etcdPolicyDecisionRecord{Sequence: row.Sequence, Decision: decision}); err != nil {
			return err
		}
		idKey, _ := etcdKey("policy-decision-ids", row.ID)
		if err := add(idKey, "policy_decision_id_index", etcdPolicyDecisionIndex{Sequence: row.Sequence}); err != nil {
			return err
		}
		if err := addSidecar("policy_decisions", migrationSequenceKey(row.Sequence), row); err != nil {
			return err
		}
	}
	for _, row := range snapshot.Nodes {
		registered, err := migrationTimestamp(row.RegisteredAt)
		if err != nil {
			return err
		}
		node := NodeRecord{ID: row.ID, CertificateFingerprint: row.CertificateFingerprint, Status: row.Status, RegisteredAt: registered}
		if row.RevokedAt != "" {
			node.RevokedAt, err = migrationTimestamp(row.RevokedAt)
			if err != nil {
				return err
			}
		}
		var info NodeHeartbeat
		if err := json.Unmarshal(row.InfoJSON, &info); err != nil {
			return migrationSnapshotCorrupt("node %q info JSON cannot decode: %v", row.ID, err)
		}
		node.OS, node.Architecture, node.Capacity, node.Runtimes, node.Labels, node.FailureDomain, node.Capabilities = info.OS, info.Architecture, info.Capacity, info.Runtimes, info.Labels, info.FailureDomain, info.Capabilities
		if row.HeartbeatAt != "" {
			node.LastHeartbeat, err = migrationTimestamp(row.HeartbeatAt)
			if err != nil {
				return err
			}
			var heartbeat NodeHeartbeat
			if err := json.Unmarshal(row.HeartbeatJSON, &heartbeat); err != nil {
				return err
			}
			node.Heartbeat = &heartbeat
		}
		key, _ := etcdKey("nodes", row.ID)
		if err := add(key, "node", node); err != nil {
			return err
		}
		fingerprintKey, _ := etcdKey("node-fingerprints", row.CertificateFingerprint)
		if err := add(fingerprintKey, "node_fingerprint_index", etcdNodeFingerprintIndex{NodeID: row.ID}); err != nil {
			return err
		}
		if err := addSidecar("nodes", row.ID, row); err != nil {
			return err
		}
	}
	if err := add(etcdBondNetworkVersionKey(), "bond_network_version", etcdBondNetworkVersion{Version: snapshot.BondNetworkVersion}); err != nil {
		return err
	}
	for _, row := range snapshot.NodeOverlays {
		var overlay NodeOverlay
		if err := json.Unmarshal(row.OverlayJSON, &overlay); err != nil {
			return migrationSnapshotCorrupt("node overlay %q cannot decode: %v", row.NodeID, err)
		}
		key := etcdBondNodeOverlayKey(row.NodeID)
		if err := add(key, "bond_node_overlay", overlay); err != nil {
			return err
		}
		if err := addSidecar("bond_node_overlays", row.NodeID, row); err != nil {
			return err
		}
	}
	nodeAdminCounterKey, _ := etcdKey("node-admin-event-counters", "global")
	if err := add(nodeAdminCounterKey, "node_admin_event_counter", etcdNodeAdminEventCounter{Count: snapshot.SequenceHighWater.NodeAdminEvents}); err != nil {
		return err
	}
	for _, row := range snapshot.NodeAdminEvents {
		occurred, err := migrationTimestamp(row.OccurredAt)
		if err != nil {
			return err
		}
		event := NodeAdminEvent{ID: row.ID, OccurredAt: occurred, ActorID: row.ActorID, Action: row.Action, NodeID: row.NodeID}
		key, _ := etcdNodeAdminEventKey(row.Sequence)
		if err := add(key, "node_admin_event", event); err != nil {
			return err
		}
		if err := addSidecar("node_admin_events", migrationSequenceKey(row.Sequence), row); err != nil {
			return err
		}
	}
	if err := buildEtcdMigrationAssignments(snapshot, add, addSidecar); err != nil {
		return err
	}
	for _, row := range snapshot.BondEndpoints {
		var endpoint EndpointRecord
		if err := json.Unmarshal(row.EndpointJSON, &endpoint); err != nil {
			return migrationSnapshotCorrupt("Bond endpoint %q cannot decode: %v", row.AssignmentID, err)
		}
		key := etcdBondEndpointKey(row.AssignmentID)
		if err := add(key, "bond_assignment_endpoint", endpoint); err != nil {
			return err
		}
		if err := addSidecar("bond_assignment_endpoints", row.AssignmentID, row); err != nil {
			return err
		}
	}
	recoveryCounterKey, _ := etcdKey("agent-recovery-decision-counters", "global")
	if err := add(recoveryCounterKey, "agent_recovery_decision_counter", etcdRecoveryDecisionCounter{Sequence: snapshot.SequenceHighWater.RecoveryDecisions}); err != nil {
		return err
	}
	for _, row := range snapshot.RecoveryDecisions {
		occurred, err := migrationTimestamp(row.OccurredAt)
		if err != nil {
			return err
		}
		decision := AgentRecoveryDecision{ID: row.ID, NodeID: row.NodeID, AssignmentID: row.AssignmentID, FencingEpoch: row.FencingEpoch, Decision: row.Decision, ReasonCode: row.ReasonCode, OccurredAt: occurred}
		key, _ := etcdRecoveryDecisionSequenceKey(row.Sequence)
		if err := add(key, "agent_recovery_decision", etcdRecoveryDecisionRecord{Sequence: row.Sequence, Decision: decision}); err != nil {
			return err
		}
		indexKey, _ := etcdRecoveryDecisionIdempotencyKey(row.NodeID, row.AssignmentID, row.FencingEpoch, row.Decision, row.ReasonCode)
		if err := add(indexKey, "agent_recovery_decision_idempotency", etcdRecoveryDecisionIndex{Sequence: row.Sequence, ID: row.ID}); err != nil {
			return err
		}
		if err := addSidecar("recovery_decisions", migrationSequenceKey(row.Sequence), row); err != nil {
			return err
		}
	}
	_ = snapshotDigest
	return nil
}

func buildEtcdMigrationAssignments(snapshot *MigrationSnapshot, add func(string, string, any) error, addSidecar func(string, string, any) error) error {
	assignments := make(map[string]AssignmentRecord, len(snapshot.Assignments))
	localSequences := make(map[string]int64, len(snapshot.Assignments))
	for _, row := range snapshot.Assignments {
		created, err := migrationTimestamp(row.CreatedAt)
		if err != nil {
			return err
		}
		updated, err := migrationTimestamp(row.UpdatedAt)
		if err != nil {
			return err
		}
		lease, err := migrationTimestamp(row.LeaseExpiresAt)
		if err != nil {
			return err
		}
		item := AssignmentRecord{ID: row.ID, AtomID: row.AtomID, Replica: int(row.ReplicaIndex), FencingEpoch: row.FencingEpoch, Generation: row.Generation, NodeID: row.TargetNodeID, Reserved: domain.ResourceRequest{CPUMilli: row.ReservedCPUMilli, MemoryBytes: row.ReservedMemoryBytes, PIDs: row.ReservedPIDs}, State: AssignmentState(row.State), LeaseExpiresAt: lease, CreatedAt: created, UpdatedAt: updated}
		if row.StopRequestedAt != "" {
			stop, err := migrationTimestamp(row.StopRequestedAt)
			if err != nil {
				return err
			}
			item.StopRequestedAt = &stop
		}
		key, _ := etcdKey("assignments", row.ID)
		if err := add(key, "assignment", item); err != nil {
			return err
		}
		assignments[row.ID] = item
		if err := addSidecar("assignments", row.ID, row); err != nil {
			return err
		}
	}
	heads := make(map[string]etcdAssignmentHead)
	nodeReservations := make(map[string]etcdNodeReservationHead)
	for _, node := range snapshot.Nodes {
		nodeReservations[node.ID] = etcdNodeReservationHead{}
	}
	for _, eventRow := range snapshot.AssignmentEvents {
		item, ok := assignments[eventRow.AssignmentID]
		if !ok {
			return migrationSnapshotCorrupt("assignment event references missing assignment %q", eventRow.AssignmentID)
		}
		localSequences[eventRow.AssignmentID]++
		occurred, err := migrationTimestamp(eventRow.OccurredAt)
		if err != nil {
			return err
		}
		event := AssignmentEvent{ID: eventRow.ID, AssignmentID: eventRow.AssignmentID, OccurredAt: occurred, ActorID: eventRow.ActorID, Event: eventRow.Event}
		if eventRow.LeaseExpiresAt != "" {
			event.LeaseExpiresAt, err = migrationTimestamp(eventRow.LeaseExpiresAt)
			if err != nil {
				return err
			}
		}
		key, _ := etcdAssignmentEventKey(eventRow.AssignmentID, localSequences[eventRow.AssignmentID])
		if err := add(key, "assignment_event", etcdAssignmentEventRecord{Sequence: localSequences[eventRow.AssignmentID], Event: event}); err != nil {
			return err
		}
		if err := addSidecar("assignment_events", migrationSequenceKey(eventRow.Sequence), eventRow); err != nil {
			return err
		}
		_ = item
	}
	for _, row := range snapshot.Assignments {
		item := assignments[row.ID]
		headKey, _ := etcdKey("assignment-heads", item.AtomID, strconv.Itoa(item.Replica))
		current, ok := heads[headKey]
		if !ok || item.FencingEpoch > current.Epoch {
			heads[headKey] = etcdAssignmentHead{Epoch: item.FencingEpoch, AssignmentID: item.ID, State: item.State, EventSequence: localSequences[item.ID]}
		}
		if item.State != AssignmentStopped {
			indexKey, _ := etcdKey("assignment-node-index", item.NodeID, item.ID)
			if err := add(indexKey, "assignment_node_index", etcdAssignmentNodeIndex{AssignmentID: item.ID}); err != nil {
				return err
			}
			reservation := nodeReservations[item.NodeID]
			var err error
			reservation.CPUMilli, err = checkedMigrationSum(reservation.CPUMilli, item.Reserved.CPUMilli)
			if err != nil {
				return err
			}
			reservation.MemoryBytes, err = checkedMigrationSum(reservation.MemoryBytes, item.Reserved.MemoryBytes)
			if err != nil {
				return err
			}
			reservation.PIDs, err = checkedMigrationSum(reservation.PIDs, item.Reserved.PIDs)
			if err != nil {
				return err
			}
			nodeReservations[item.NodeID] = reservation
		}
	}
	for key, head := range heads {
		if err := add(key, "assignment_head", head); err != nil {
			return err
		}
	}
	for nodeID, reservation := range nodeReservations {
		key, _ := etcdNodeAssignmentReservationKey(nodeID)
		if err := add(key, "node_reservation_head", reservation); err != nil {
			return err
		}
	}
	return nil
}

func checkedMigrationSum(current, value int64) (int64, error) {
	if value < 0 || current > math.MaxInt64-value {
		return 0, migrationSnapshotCorrupt("node reservation total overflows")
	}
	return current + value, nil
}
