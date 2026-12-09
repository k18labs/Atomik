package state

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/proto"
)

const (
	defaultEtcdDialTimeout   = 5 * time.Second
	maxSupportedEtcdTxnOps   = 100
	maxSupportedEtcdTxnBytes = 1 << 20
	maxEtcdPageEntries       = 4
	maxEtcdReadKeys          = 8
	maxEtcdReadDataKeys      = maxEtcdReadKeys - 2
	maxEtcdPageResponseBytes = 5 << 20
)

var (
	ErrEtcdCompareFailed           = errors.New("etcd compare failed; reconcile deterministic keys before retrying because an earlier attempt may have committed")
	ErrEtcdTxnTooLarge             = errors.New("etcd transaction exceeds configured limits")
	ErrEtcdMigrationInProgress     = errors.New("etcd migration is in progress")
	ErrEtcdMigrationStateInvalid   = errors.New("etcd migration control state is invalid")
	ErrEtcdRecoveryFenceActive     = errors.New("etcd recovery fence is active")
	ErrEtcdRecoveryFenceInvalid    = errors.New("etcd recovery fence is invalid")
	ErrEtcdClusterIdentityMismatch = errors.New("etcd cluster identity does not match the imported state")
)

const etcdMigrationMarkerKind = "migration_control"

type etcdMigrationMarker struct {
	Version         int                     `json:"version"`
	State           string                  `json:"state"`
	ClusterID       uint64                  `json:"cluster_id,omitempty"`
	ImportID        string                  `json:"import_id,omitempty"`
	SnapshotDigest  string                  `json:"snapshot_digest,omitempty"`
	PlanDigest      string                  `json:"plan_digest,omitempty"`
	Counts          MigrationSnapshotCounts `json:"counts,omitempty"`
	ChunkCount      int64                   `json:"chunk_count,omitempty"`
	NextChunk       int64                   `json:"next_chunk,omitempty"`
	LastChunkDigest string                  `json:"last_chunk_digest,omitempty"`
}

func etcdMigrationMarkerKey() string { return etcdKeyPrefix + "migration-control/c3RhdGU" }

func decodeEtcdMigrationMarker(raw []byte) (etcdMigrationMarker, error) {
	var marker etcdMigrationMarker
	if err := decodeEtcdValue(raw, etcdMigrationMarkerKind, &marker); err != nil {
		return marker, fmt.Errorf("%w: %v", ErrEtcdMigrationStateInvalid, err)
	}
	if marker.Version != 1 || (marker.State != "ready" && marker.State != "importing") || marker.State == "ready" && marker.ClusterID == 0 {
		return marker, ErrEtcdMigrationStateInvalid
	}
	return marker, nil
}

func migrationReadyCompare(raw []byte, exists bool, modRevision int64, clusterID uint64) (clientv3.Cmp, error) {
	key := etcdMigrationMarkerKey()
	if !exists {
		return clientv3.Cmp{}, ErrEtcdMigrationStateInvalid
	}
	marker, err := decodeEtcdMigrationMarker(raw)
	if err != nil {
		return clientv3.Cmp{}, err
	}
	if marker.State != "ready" {
		return clientv3.Cmp{}, ErrEtcdMigrationInProgress
	}
	if clusterID == 0 || marker.ClusterID != clusterID {
		return clientv3.Cmp{}, ErrEtcdClusterIdentityMismatch
	}
	if modRevision <= 0 {
		return clientv3.Cmp{}, ErrEtcdMigrationStateInvalid
	}
	return clientv3.Compare(clientv3.ModRevision(key), "=", modRevision), nil
}

func checkMigrationMarker(raw []byte, exists bool, clusterID uint64) error {
	if !exists {
		return ErrEtcdMigrationStateInvalid
	}
	marker, err := decodeEtcdMigrationMarker(raw)
	if err != nil {
		return err
	}
	if marker.State != "ready" {
		return ErrEtcdMigrationInProgress
	}
	if clusterID == 0 || marker.ClusterID != clusterID {
		return ErrEtcdClusterIdentityMismatch
	}
	return nil
}

func etcdMigrationGuardByteOverhead() int {
	comparison := clientv3.Compare(clientv3.ModRevision(etcdMigrationMarkerKey()), "=", int64(^uint64(0)>>1))
	return proto.Size(&etcdserverpb.TxnRequest{Compare: []*etcdserverpb.Compare{comparison.GetCompare()}})
}

func etcdRecoveryFenceGuardByteOverhead() int {
	comparison := clientv3.Compare(clientv3.Version(etcdRecoveryFenceKey()), "=", 0)
	return proto.Size(&etcdserverpb.TxnRequest{Compare: []*etcdserverpb.Compare{comparison.GetCompare()}})
}

func etcdStoreGuardByteOverhead() int {
	return etcdMigrationGuardByteOverhead() + etcdRecoveryFenceGuardByteOverhead()
}

// EtcdOptions bound every state transaction below etcd's documented default
// request limits. The operator must configure matching or larger limits on the
// etcd servers. Endpoints must use TLS; credentials are supplied by client
// certificates and never stored in the state backend.
type EtcdOptions struct {
	Endpoints   []string
	TLS         *tls.Config
	DialTimeout time.Duration
	MaxTxnOps   int
	MaxTxnBytes int
}

// EtcdStore provides linearizable reads and bounded atomic transactions. Its
// daemon-specific readiness check requires an imported ready marker and rejects
// an active restore fence; low-level importer and recovery operations continue
// to use Ping so they can access stores that are not yet ready for workloads.
type EtcdStore struct {
	client      *clientv3.Client
	clusterID   uint64
	maxTxnOps   int
	maxTxnBytes int
}

// EtcdMutation is one single-key write or delete within an atomic transaction.
type EtcdMutation struct {
	Key    string
	Value  []byte
	Delete bool
}

// EtcdKV is one key-value pair returned by a prefix read.
type EtcdKV struct {
	Key         string
	Value       []byte
	ModRevision int64
}

// EtcdTransaction groups compare predicates and their success mutations. A
// failed comparison never performs writes.
type EtcdTransaction struct {
	If       []clientv3.Cmp
	Then     []EtcdMutation
	NotAfter time.Time // optional wall-clock deadline for a time-bounded write
}

// OpenEtcd validates and opens a TLS-only etcd client and confirms that a
// linearizable read succeeds before returning it. A successful open does not
// promise that future quorum reads or writes will remain available.
func OpenEtcd(ctx context.Context, options EtcdOptions) (*EtcdStore, error) {
	if ctx == nil {
		return nil, fmt.Errorf("%w: etcd open context is required", ErrInvalid)
	}
	if len(options.Endpoints) == 0 {
		return nil, fmt.Errorf("%w: at least one etcd endpoint is required", ErrInvalid)
	}
	if options.TLS == nil || options.TLS.InsecureSkipVerify || (options.TLS.MinVersion != 0 && options.TLS.MinVersion < tls.VersionTLS12) {
		return nil, fmt.Errorf("%w: etcd TLS configuration with TLS 1.2 or newer is required", ErrInvalid)
	}
	for _, endpoint := range options.Endpoints {
		parsed, err := url.Parse(endpoint)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" && parsed.Path != "/" {
			return nil, fmt.Errorf("%w: etcd endpoints must be https URLs without embedded credentials", ErrInvalid)
		}
	}
	if options.DialTimeout == 0 {
		options.DialTimeout = defaultEtcdDialTimeout
	}
	if options.DialTimeout < time.Second || options.DialTimeout > 30*time.Second {
		return nil, fmt.Errorf("%w: etcd dial timeout must be from 1s through 30s", ErrInvalid)
	}
	if options.MaxTxnOps <= 0 || options.MaxTxnOps > maxSupportedEtcdTxnOps {
		return nil, fmt.Errorf("%w: etcd transaction operation limit must be from 1 through %d", ErrInvalid, maxSupportedEtcdTxnOps)
	}
	if options.MaxTxnBytes <= 0 || options.MaxTxnBytes > maxSupportedEtcdTxnBytes {
		return nil, fmt.Errorf("%w: etcd transaction byte limit must be from 1 through %d", ErrInvalid, maxSupportedEtcdTxnBytes)
	}
	tlsConfig := options.TLS.Clone()
	if tlsConfig.MinVersion < tls.VersionTLS12 {
		tlsConfig.MinVersion = tls.VersionTLS12
	}
	if len(tlsConfig.Certificates) == 0 && tlsConfig.GetClientCertificate == nil {
		return nil, fmt.Errorf("%w: etcd TLS client certificate is required", ErrInvalid)
	}
	client, err := clientv3.New(clientv3.Config{
		Endpoints:          append([]string(nil), options.Endpoints...),
		TLS:                tlsConfig,
		DialTimeout:        options.DialTimeout,
		RejectOldCluster:   true,
		MaxCallSendMsgSize: options.MaxTxnBytes,
		MaxCallRecvMsgSize: maxEtcdPageResponseBytes,
		// Retried writes are fenced by a compare on every mutated key below.
		MaxUnaryRetries:  1,
		AutoSyncInterval: 0,
	})
	if err != nil {
		return nil, fmt.Errorf("create etcd client: %w", err)
	}
	store := &EtcdStore{client: client, maxTxnOps: options.MaxTxnOps, maxTxnBytes: options.MaxTxnBytes}
	clusterID, err := store.readClusterID(ctx)
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("read Etcd cluster identity: %w", err)
	}
	store.clusterID = clusterID
	if err := store.Ping(ctx); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("connect to etcd with a linearizable read: %w", err)
	}
	return store, nil
}

func (s *EtcdStore) Close() error {
	if s == nil || s.client == nil {
		return nil
	}
	return s.client.Close()
}

func (s *EtcdStore) migrationClusterID() uint64 {
	if s == nil {
		return 0
	}
	return s.clusterID
}

// ClusterIDHex reports the Etcd cluster identity pinned when this store was
// opened, in the canonical lowercase hexadecimal form used by recovery records.
func (s *EtcdStore) ClusterIDHex() string {
	if s == nil || s.clusterID == 0 {
		return ""
	}
	return formatEtcdClusterID(s.clusterID)
}

// Ping uses etcd's default linearizable read semantics; it never requests a
// serializable member-local read.
func (s *EtcdStore) Ping(ctx context.Context) error {
	if s == nil || s.client == nil || ctx == nil {
		return fmt.Errorf("%w: etcd store and request context are required", ErrInvalid)
	}
	response, err := s.client.Get(ctx, etcdKeyPrefix+"health")
	if err != nil {
		return fmt.Errorf("linearizable etcd read: %w", err)
	}
	if response.Header == nil || response.Header.ClusterId == 0 || response.Header.ClusterId != s.clusterID {
		return ErrEtcdClusterIdentityMismatch
	}
	return nil
}

func (s *EtcdStore) readClusterID(ctx context.Context) (uint64, error) {
	if s == nil || s.client == nil || ctx == nil {
		return 0, fmt.Errorf("%w: etcd store and request context are required", ErrInvalid)
	}
	response, err := s.client.Get(ctx, etcdKeyPrefix+"health")
	if err != nil {
		return 0, fmt.Errorf("linearizable etcd read: %w", err)
	}
	if response.Header == nil || response.Header.ClusterId == 0 {
		return 0, ErrEtcdClusterIdentityMismatch
	}
	return response.Header.ClusterId, nil
}

func (s *EtcdStore) pinnedClusterID(responseClusterID uint64) error {
	if s == nil || s.clusterID == 0 || responseClusterID == 0 || responseClusterID != s.clusterID {
		return ErrEtcdClusterIdentityMismatch
	}
	return nil
}

// VerifyOperationalReadiness checks that the imported-state marker is present
// and ready and that no active or invalid restore fence blocks execution. It
// reads both control records in one linearizable transaction. OpenEtcd and Ping
// intentionally remain lower-level connection checks for offline migration and
// recovery tools.
func (s *EtcdStore) VerifyOperationalReadiness(ctx context.Context) error {
	if s == nil || s.client == nil || ctx == nil {
		return fmt.Errorf("%w: etcd store and request context are required", ErrInvalid)
	}
	response, err := s.client.Txn(ctx).Then(clientv3.OpGet(etcdMigrationMarkerKey()), clientv3.OpGet(etcdRecoveryFenceKey())).Commit()
	if err != nil {
		return fmt.Errorf("linearizable etcd operational readiness probe: %w", err)
	}
	if !response.Succeeded || len(response.Responses) != 2 {
		return fmt.Errorf("%w: invalid operational readiness probe response", errInvalidEtcdEncoding)
	}
	markerResponse := response.Responses[0].GetResponseRange()
	fenceResponse := response.Responses[1].GetResponseRange()
	if markerResponse == nil || fenceResponse == nil || len(markerResponse.Kvs) > 1 || len(fenceResponse.Kvs) > 1 {
		return fmt.Errorf("%w: invalid operational readiness control records", errInvalidEtcdEncoding)
	}
	var markerRaw, fenceRaw []byte
	markerExists, fenceExists := len(markerResponse.Kvs) == 1, len(fenceResponse.Kvs) == 1
	if markerExists {
		markerRaw = markerResponse.Kvs[0].Value
	}
	if fenceExists {
		fenceRaw = fenceResponse.Kvs[0].Value
	}
	if err := s.pinnedClusterID(response.Header.ClusterId); err != nil {
		return err
	}
	return validateEtcdOperationalReadiness(markerRaw, markerExists, fenceRaw, fenceExists, response.Header.ClusterId)
}

func validateEtcdOperationalReadiness(markerRaw []byte, markerExists bool, fenceRaw []byte, fenceExists bool, clusterID uint64) error {
	if err := checkEtcdRecoveryFence(fenceRaw, fenceExists); err != nil {
		return err
	}
	if !markerExists {
		return fmt.Errorf("%w: imported-state ready marker is missing", ErrEtcdMigrationStateInvalid)
	}
	return checkMigrationMarker(markerRaw, true, clusterID)
}

// Get performs a linearizable exact-key read and returns the value and its
// etcd modification revision. The bool is false when the key does not exist.
func (s *EtcdStore) Get(ctx context.Context, key string) ([]byte, int64, bool, error) {
	if s == nil || s.client == nil || ctx == nil {
		return nil, 0, false, fmt.Errorf("%w: etcd store and request context are required", ErrInvalid)
	}
	if err := validateEtcdKey(key); err != nil {
		return nil, 0, false, err
	}
	values, revision, err := s.GetMany(ctx, key)
	if err != nil {
		return nil, 0, false, err
	}
	kv, ok := values[key]
	if !ok {
		return nil, revision, false, nil
	}
	return append([]byte(nil), kv.Value...), kv.ModRevision, true, nil
}

// GetMany reads a bounded set of exact keys in one read-only etcd transaction.
// Every value and missing-key result belongs to the same linearizable revision.
func (s *EtcdStore) GetMany(ctx context.Context, keys ...string) (map[string]EtcdKV, int64, error) {
	if s == nil || s.client == nil || ctx == nil {
		return nil, 0, fmt.Errorf("%w: etcd store and request context are required", ErrInvalid)
	}
	if len(keys) == 0 || len(keys) > maxEtcdReadDataKeys {
		return nil, 0, fmt.Errorf("%w: exact-key read transaction must contain 1..%d data keys", ErrInvalid, maxEtcdReadDataKeys)
	}
	if len(keys)+2 > s.maxTxnOps {
		return nil, 0, fmt.Errorf("%w: guarded exact-key read requires %d operations, configured limit is %d", ErrEtcdTxnTooLarge, len(keys)+2, s.maxTxnOps)
	}
	seen := make(map[string]struct{}, len(keys))
	ops := make([]clientv3.Op, 0, len(keys)+2)
	ops = append(ops, clientv3.OpGet(etcdMigrationMarkerKey()), clientv3.OpGet(etcdRecoveryFenceKey()))
	request := &etcdserverpb.TxnRequest{Success: make([]*etcdserverpb.RequestOp, 0, len(keys)+2)}
	request.Success = append(request.Success,
		&etcdserverpb.RequestOp{Request: &etcdserverpb.RequestOp_RequestRange{RequestRange: &etcdserverpb.RangeRequest{Key: []byte(etcdMigrationMarkerKey())}}},
		&etcdserverpb.RequestOp{Request: &etcdserverpb.RequestOp_RequestRange{RequestRange: &etcdserverpb.RangeRequest{Key: []byte(etcdRecoveryFenceKey())}}},
	)
	for _, key := range keys {
		if err := validateEtcdKey(key); err != nil {
			return nil, 0, err
		}
		if key == etcdMigrationMarkerKey() || key == etcdRecoveryFenceKey() {
			return nil, 0, fmt.Errorf("%w: control key is reserved", ErrInvalid)
		}
		if _, duplicate := seen[key]; duplicate {
			return nil, 0, fmt.Errorf("%w: duplicate exact key in read transaction", ErrInvalid)
		}
		seen[key] = struct{}{}
		ops = append(ops, clientv3.OpGet(key))
		request.Success = append(request.Success, &etcdserverpb.RequestOp{Request: &etcdserverpb.RequestOp_RequestRange{RequestRange: &etcdserverpb.RangeRequest{Key: []byte(key)}}})
	}
	if requestBytes := proto.Size(request); requestBytes > s.maxTxnBytes {
		return nil, 0, fmt.Errorf("%w: encoded read transaction is %d bytes, limit is %d", ErrEtcdTxnTooLarge, requestBytes, s.maxTxnBytes)
	}
	response, err := s.client.Txn(ctx).Then(ops...).Commit()
	if err != nil {
		return nil, 0, fmt.Errorf("linearizable exact-key read transaction: %w", err)
	}
	if !response.Succeeded || len(response.Responses) != len(keys)+2 {
		return nil, 0, fmt.Errorf("%w: invalid exact-key read transaction response", errInvalidEtcdEncoding)
	}
	if err := s.pinnedClusterID(response.Header.ClusterId); err != nil {
		return nil, 0, err
	}
	markerResponse := response.Responses[0].GetResponseRange()
	fenceResponse := response.Responses[1].GetResponseRange()
	if markerResponse == nil || fenceResponse == nil || len(markerResponse.Kvs) > 1 || len(fenceResponse.Kvs) > 1 {
		return nil, 0, fmt.Errorf("%w: invalid migration marker response", errInvalidEtcdEncoding)
	}
	var markerRaw []byte
	if len(markerResponse.Kvs) == 1 {
		markerRaw = markerResponse.Kvs[0].Value
	}
	var fenceRaw []byte
	if len(fenceResponse.Kvs) == 1 {
		fenceRaw = fenceResponse.Kvs[0].Value
	}
	if err := checkEtcdRecoveryFence(fenceRaw, len(fenceResponse.Kvs) == 1); err != nil {
		return nil, 0, err
	}
	if err := checkMigrationMarker(markerRaw, len(markerResponse.Kvs) == 1, response.Header.ClusterId); err != nil {
		return nil, 0, err
	}
	values := make(map[string]EtcdKV, len(keys))
	for i, item := range response.Responses[2:] {
		rangeResponse := item.GetResponseRange()
		if rangeResponse == nil || len(rangeResponse.Kvs) > 1 {
			return nil, 0, fmt.Errorf("%w: invalid exact-key range response", errInvalidEtcdEncoding)
		}
		if len(rangeResponse.Kvs) == 1 {
			kv := rangeResponse.Kvs[0]
			if string(kv.Key) != keys[i] || len(kv.Value) > maxEtcdValueBytes {
				return nil, 0, fmt.Errorf("%w: exact-key response does not match request", errInvalidEtcdEncoding)
			}
			values[keys[i]] = EtcdKV{Key: keys[i], Value: append([]byte(nil), kv.Value...), ModRevision: kv.ModRevision}
		}
	}
	return values, response.Header.Revision, nil
}

// List performs a linearizable prefix read, capped to prevent an unbounded
// response from exhausting memory. Pass the returned revision and last key to
// the next call to keep pagination on the same etcd snapshot.
func (s *EtcdStore) List(ctx context.Context, prefix, startAfter string, revision, limit int64) ([]EtcdKV, int64, bool, error) {
	if s == nil || s.client == nil || ctx == nil {
		return nil, 0, false, fmt.Errorf("%w: etcd store and request context are required", ErrInvalid)
	}
	if err := validateEtcdPrefix(prefix); err != nil {
		return nil, 0, false, err
	}
	if revision < 0 {
		return nil, 0, false, fmt.Errorf("%w: etcd snapshot revision cannot be negative", ErrInvalid)
	}
	if limit <= 0 || limit > maxEtcdPageEntries {
		return nil, 0, false, fmt.Errorf("%w: etcd list limit must be from 1 through %d", ErrInvalid, maxEtcdPageEntries)
	}
	startKey := prefix
	if startAfter != "" {
		if !validEtcdListCursor(prefix, startAfter) {
			return nil, 0, false, fmt.Errorf("%w: etcd pagination key must be under the requested prefix", ErrInvalid)
		}
		startKey = startAfter + "\x00"
	}
	options := []clientv3.OpOption{clientv3.WithRange(clientv3.GetPrefixRangeEnd(prefix)), clientv3.WithLimit(limit)}
	if revision > 0 {
		options = append(options, clientv3.WithRev(revision))
	}
	if s.maxTxnOps < 3 {
		return nil, 0, false, fmt.Errorf("%w: guarded prefix read requires 3 operations, configured limit is %d", ErrEtcdTxnTooLarge, s.maxTxnOps)
	}
	// Read the current availability marker in this transaction even when the
	// caller pins page data to an older snapshot revision. Otherwise a pagination
	// cursor from before maintenance could continue through a partial import.
	readOps := []clientv3.Op{clientv3.OpGet(etcdMigrationMarkerKey()), clientv3.OpGet(etcdRecoveryFenceKey()), clientv3.OpGet(startKey, options...)}
	request := &etcdserverpb.TxnRequest{Success: []*etcdserverpb.RequestOp{
		{Request: &etcdserverpb.RequestOp_RequestRange{RequestRange: &etcdserverpb.RangeRequest{Key: []byte(etcdMigrationMarkerKey())}}},
		{Request: &etcdserverpb.RequestOp_RequestRange{RequestRange: &etcdserverpb.RangeRequest{Key: []byte(etcdRecoveryFenceKey())}}},
		{Request: &etcdserverpb.RequestOp_RequestRange{RequestRange: &etcdserverpb.RangeRequest{Key: []byte(startKey), RangeEnd: []byte(clientv3.GetPrefixRangeEnd(prefix)), Limit: limit, Revision: revision}}},
	}}
	if requestBytes := proto.Size(request); requestBytes > s.maxTxnBytes {
		return nil, 0, false, fmt.Errorf("%w: encoded prefix read transaction is %d bytes, limit is %d", ErrEtcdTxnTooLarge, requestBytes, s.maxTxnBytes)
	}
	response, err := s.client.Txn(ctx).Then(readOps...).Commit()
	if err != nil {
		return nil, 0, false, fmt.Errorf("linearizable etcd prefix read: %w", err)
	}
	if !response.Succeeded || len(response.Responses) != 3 {
		return nil, 0, false, fmt.Errorf("%w: invalid guarded prefix response", errInvalidEtcdEncoding)
	}
	if err := s.pinnedClusterID(response.Header.ClusterId); err != nil {
		return nil, 0, false, err
	}
	markerResponse := response.Responses[0].GetResponseRange()
	fenceResponse := response.Responses[1].GetResponseRange()
	dataResponse := response.Responses[2].GetResponseRange()
	if markerResponse == nil || fenceResponse == nil || dataResponse == nil || len(markerResponse.Kvs) > 1 || len(fenceResponse.Kvs) > 1 {
		return nil, 0, false, fmt.Errorf("%w: invalid guarded prefix range response", errInvalidEtcdEncoding)
	}
	var markerRaw []byte
	if len(markerResponse.Kvs) == 1 {
		markerRaw = markerResponse.Kvs[0].Value
	}
	var fenceRaw []byte
	if len(fenceResponse.Kvs) == 1 {
		fenceRaw = fenceResponse.Kvs[0].Value
	}
	if err := checkEtcdRecoveryFence(fenceRaw, len(fenceResponse.Kvs) == 1); err != nil {
		return nil, 0, false, err
	}
	if err := checkMigrationMarker(markerRaw, len(markerResponse.Kvs) == 1, response.Header.ClusterId); err != nil {
		return nil, 0, false, err
	}
	values := make([]EtcdKV, 0, len(dataResponse.Kvs))
	for _, kv := range dataResponse.Kvs {
		values = append(values, EtcdKV{Key: string(kv.Key), Value: append([]byte(nil), kv.Value...), ModRevision: kv.ModRevision})
	}
	snapshotRevision := revision
	if snapshotRevision == 0 {
		snapshotRevision = response.Header.Revision
	}
	return values, snapshotRevision, dataResponse.More, nil
}

func validEtcdListCursor(prefix, startAfter string) bool {
	if err := validateEtcdKey(startAfter); err != nil || !strings.HasPrefix(startAfter, prefix) {
		return false
	}
	if !strings.Contains(strings.TrimPrefix(startAfter, prefix), "/") {
		return true
	}
	revisionsPrefix, _ := etcdCollectionPrefix("revisions")
	return strings.HasPrefix(prefix, revisionsPrefix)
}

// Transact applies a compare-and-swap transaction atomically. The exact
// protobuf request size and operation count are checked before any RPC. A
// transport error can have an uncertain commit result. A false compare result
// also requires reconciliation: the client's bounded unary retry can observe
// a failed compare after an earlier attempt committed but lost its response.
// Callers must reconcile deterministic keys with fresh linearizable reads
// before retrying either outcome.
func (s *EtcdStore) Transact(ctx context.Context, transaction EtcdTransaction) (bool, error) {
	if s == nil || s.client == nil || ctx == nil {
		return false, fmt.Errorf("%w: etcd store and request context are required", ErrInvalid)
	}
	if !transaction.NotAfter.IsZero() {
		if !time.Now().UTC().Before(transaction.NotAfter) {
			return false, fmt.Errorf("%w: transaction deadline has expired", ErrConflict)
		}
		bounded, cancel := context.WithDeadline(ctx, transaction.NotAfter)
		defer cancel()
		ctx = bounded
	}
	if bondViewMutation(transaction.Then) {
		markerKey := etcdBondViewVersionKey()
		markerResponse, markerErr := s.client.Get(ctx, markerKey)
		if markerErr != nil {
			if isEtcdWriteDeadlineError(markerErr, transaction.NotAfter) {
				return false, fmt.Errorf("%w: deadline elapsed during Bond marker preflight", ErrConflict)
			}
			return false, fmt.Errorf("read Bond view invalidation marker: %w", markerErr)
		}
		if err := s.pinnedClusterID(markerResponse.Header.ClusterId); err != nil {
			return false, err
		}
		if len(markerResponse.Kvs) > 1 {
			return false, errInvalidEtcdEncoding
		}
		if len(markerResponse.Kvs) == 1 {
			transaction.If = append(transaction.If, clientv3.Compare(clientv3.ModRevision(markerKey), "=", markerResponse.Kvs[0].ModRevision))
		} else {
			transaction.If = append(transaction.If, clientv3.Compare(clientv3.Version(markerKey), "=", 0))
		}
		transaction.Then = append(transaction.Then, EtcdMutation{Key: markerKey, Value: []byte("bond-view-v1")})
	}
	operationCount := len(transaction.If) + len(transaction.Then) + 2
	if len(transaction.If) == 0 || len(transaction.Then) == 0 {
		return false, fmt.Errorf("%w: a guarded transaction requires at least one compare and one mutation", ErrInvalid)
	}
	if operationCount > s.maxTxnOps {
		return false, fmt.Errorf("%w: operation count %d exceeds limit %d", ErrEtcdTxnTooLarge, operationCount, s.maxTxnOps)
	}
	guardResponse, err := s.client.Txn(ctx).Then(clientv3.OpGet(etcdMigrationMarkerKey()), clientv3.OpGet(etcdRecoveryFenceKey())).Commit()
	if err != nil {
		if isEtcdWriteDeadlineError(err, transaction.NotAfter) {
			return false, fmt.Errorf("%w: deadline elapsed during Etcd maintenance preflight", ErrConflict)
		}
		return false, fmt.Errorf("read Etcd maintenance state before transaction: %w", err)
	}
	if !guardResponse.Succeeded || len(guardResponse.Responses) != 2 {
		return false, fmt.Errorf("%w: invalid Etcd maintenance state response", errInvalidEtcdEncoding)
	}
	if err := s.pinnedClusterID(guardResponse.Header.ClusterId); err != nil {
		return false, err
	}
	markerRange := guardResponse.Responses[0].GetResponseRange()
	fenceRange := guardResponse.Responses[1].GetResponseRange()
	if markerRange == nil || fenceRange == nil || len(markerRange.Kvs) > 1 || len(fenceRange.Kvs) > 1 {
		return false, fmt.Errorf("%w: invalid Etcd maintenance state response", errInvalidEtcdEncoding)
	}
	markerExists := len(markerRange.Kvs) == 1
	var markerRaw []byte
	if markerExists {
		markerRaw = append([]byte(nil), markerRange.Kvs[0].Value...)
	}
	var markerModRevision int64
	if markerExists {
		markerModRevision = markerRange.Kvs[0].ModRevision
	}
	fenceExists := len(fenceRange.Kvs) == 1
	var fenceRaw []byte
	var fenceModRevision int64
	if fenceExists {
		fenceRaw = append([]byte(nil), fenceRange.Kvs[0].Value...)
		fenceModRevision = fenceRange.Kvs[0].ModRevision
	}
	if err := checkEtcdRecoveryFence(fenceRaw, fenceExists); err != nil {
		return false, err
	}
	readyCompare, err := migrationReadyCompare(markerRaw, markerExists, markerModRevision, guardResponse.Header.ClusterId)
	if err != nil {
		return false, err
	}
	fenceCompare, err := etcdRecoveryFenceCompare(fenceExists, fenceModRevision)
	if err != nil {
		return false, err
	}
	request := &etcdserverpb.TxnRequest{}
	comparisons := make([]clientv3.Cmp, 0, len(transaction.If)+2)
	comparedKeys := make(map[string]struct{}, len(transaction.If))
	for _, comparison := range transaction.If {
		if err := validateEtcdKey(string(comparison.KeyBytes())); err != nil {
			return false, err
		}
		compareRequest := comparison.GetCompare()
		if compareRequest == nil {
			return false, fmt.Errorf("%w: empty etcd comparison", ErrInvalid)
		}
		if len(compareRequest.RangeEnd) != 0 {
			return false, fmt.Errorf("%w: etcd transactions require exact-key comparisons", ErrInvalid)
		}
		if compareRequest.GetResult() != etcdserverpb.Compare_EQUAL || compareRequest.GetTargetUnion() == nil || (compareRequest.GetTarget() != etcdserverpb.Compare_VERSION && compareRequest.GetTarget() != etcdserverpb.Compare_MOD && compareRequest.GetTarget() != etcdserverpb.Compare_VALUE) {
			return false, fmt.Errorf("%w: transaction guards must use equality on version, mod revision, or value", ErrInvalid)
		}
		if string(compareRequest.Key) == etcdMigrationMarkerKey() || string(compareRequest.Key) == etcdRecoveryFenceKey() {
			return false, fmt.Errorf("%w: control key compare is reserved for operator operations", ErrInvalid)
		}
		comparedKeys[string(compareRequest.Key)] = struct{}{}
		comparisons = append(comparisons, comparison.Clone())
		request.Compare = append(request.Compare, compareRequest)
	}
	comparisons = append(comparisons, readyCompare)
	request.Compare = append(request.Compare, readyCompare.GetCompare())
	comparisons = append(comparisons, fenceCompare)
	request.Compare = append(request.Compare, fenceCompare.GetCompare())
	thenOps, err := makeEtcdMutations(transaction.Then)
	if err != nil {
		return false, err
	}
	request.Success = make([]*etcdserverpb.RequestOp, 0, len(transaction.Then))
	mutatedKeys := make(map[string]struct{}, len(transaction.Then))
	for _, mutation := range transaction.Then {
		if mutation.Key == etcdMigrationMarkerKey() || mutation.Key == etcdRecoveryFenceKey() {
			return false, fmt.Errorf("%w: control key mutation is reserved for operator operations", ErrInvalid)
		}
		if _, ok := comparedKeys[mutation.Key]; !ok {
			return false, fmt.Errorf("%w: mutation of %q lacks an exact-key compare", ErrInvalid, mutation.Key)
		}
		if _, duplicate := mutatedKeys[mutation.Key]; duplicate {
			return false, fmt.Errorf("%w: duplicate mutation key %q", ErrInvalid, mutation.Key)
		}
		mutatedKeys[mutation.Key] = struct{}{}
		request.Success = append(request.Success, mutationRequest(mutation))
	}
	requestBytes := proto.Size(request)
	if requestBytes > s.maxTxnBytes {
		return false, fmt.Errorf("%w: encoded request is %d bytes, limit is %d", ErrEtcdTxnTooLarge, requestBytes, s.maxTxnBytes)
	}
	var response *clientv3.TxnResponse
	err = submitEtcdTransactionBefore(transaction.NotAfter, func() error {
		var submitErr error
		response, submitErr = s.client.Txn(ctx).If(comparisons...).Then(thenOps...).Commit()
		return submitErr
	})
	if err != nil {
		if !transaction.NotAfter.IsZero() && !time.Now().UTC().Before(transaction.NotAfter) {
			return false, fmt.Errorf("%w: transaction deadline elapsed before commit completed", ErrConflict)
		}
		return false, fmt.Errorf("etcd transaction result may be uncertain; reconcile keys before retrying: %w", err)
	}
	if err := s.pinnedClusterID(response.Header.ClusterId); err != nil {
		return false, err
	}
	if !response.Succeeded {
		return false, ErrEtcdCompareFailed
	}
	return true, nil
}

// submitEtcdTransactionBefore performs the final local deadline check after
// all preflight reads and immediately before the write RPC. Etcd cannot
// compare wall-clock time atomically, so callers must treat an uncertain or
// deadline result as not ready and reconcile through the durable endpoint.
func submitEtcdTransactionBefore(notAfter time.Time, submit func() error) error {
	if !notAfter.IsZero() && !time.Now().UTC().Before(notAfter) {
		return fmt.Errorf("%w: transaction deadline elapsed before write RPC", ErrConflict)
	}
	if err := submit(); err != nil {
		return err
	}
	if !notAfter.IsZero() && !time.Now().UTC().Before(notAfter) {
		return fmt.Errorf("%w: transaction completed after its deadline", ErrConflict)
	}
	return nil
}

func isEtcdWriteDeadlineError(err error, notAfter time.Time) bool {
	return !notAfter.IsZero() && (!time.Now().UTC().Before(notAfter) || errors.Is(err, context.DeadlineExceeded))
}

// bondViewMutation identifies state writes that can change an authorized
// Bond view. The marker is written in the same transaction as each such
// change, so endpoint publication can compare its exact snapshot revision.
func bondViewMutation(mutations []EtcdMutation) bool {
	for _, mutation := range mutations {
		for _, collection := range []string{"nodes", "assignments", "revisions", "bond-node-overlays", "bond-assignment-endpoints"} {
			prefix, _ := etcdCollectionPrefix(collection)
			if strings.HasPrefix(mutation.Key, prefix) {
				return true
			}
		}
	}
	return false
}

// migrationGet, migrationGetMany, migrationList, and migrationTransact are
// intentionally private: only the future offline importer may bypass normal
// readiness checks. They retain the same key, request-size, and transaction
// bounds as the normal store methods.
func (s *EtcdStore) migrationGet(ctx context.Context, key string) ([]byte, int64, bool, error) {
	if s == nil || s.client == nil || ctx == nil {
		return nil, 0, false, fmt.Errorf("%w: etcd store and request context are required", ErrInvalid)
	}
	if err := validateEtcdKey(key); err != nil {
		return nil, 0, false, err
	}
	response, err := s.client.Get(ctx, key)
	if err != nil {
		return nil, 0, false, err
	}
	if err := s.pinnedClusterID(response.Header.ClusterId); err != nil {
		return nil, 0, false, err
	}
	if len(response.Kvs) == 0 {
		return nil, response.Header.Revision, false, nil
	}
	if len(response.Kvs) != 1 || len(response.Kvs[0].Value) > maxEtcdValueBytes {
		return nil, 0, false, errInvalidEtcdEncoding
	}
	return append([]byte(nil), response.Kvs[0].Value...), response.Kvs[0].ModRevision, true, nil
}

func (s *EtcdStore) migrationGetMany(ctx context.Context, keys ...string) (map[string]EtcdKV, int64, error) {
	if s == nil || s.client == nil || ctx == nil {
		return nil, 0, fmt.Errorf("%w: etcd store and request context are required", ErrInvalid)
	}
	if len(keys) == 0 || len(keys) > maxEtcdReadKeys || len(keys) > s.maxTxnOps {
		return nil, 0, fmt.Errorf("%w: importer exact-key read exceeds bounds", ErrEtcdTxnTooLarge)
	}
	ops := make([]clientv3.Op, 0, len(keys))
	request := &etcdserverpb.TxnRequest{Success: make([]*etcdserverpb.RequestOp, 0, len(keys))}
	seen := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		if err := validateEtcdKey(key); err != nil {
			return nil, 0, err
		}
		if _, ok := seen[key]; ok {
			return nil, 0, fmt.Errorf("%w: duplicate importer read key", ErrInvalid)
		}
		seen[key] = struct{}{}
		ops = append(ops, clientv3.OpGet(key))
		request.Success = append(request.Success, &etcdserverpb.RequestOp{Request: &etcdserverpb.RequestOp_RequestRange{RequestRange: &etcdserverpb.RangeRequest{Key: []byte(key)}}})
	}
	if n := proto.Size(request); n > s.maxTxnBytes {
		return nil, 0, fmt.Errorf("%w: importer read request is %d bytes, limit is %d", ErrEtcdTxnTooLarge, n, s.maxTxnBytes)
	}
	response, err := s.client.Txn(ctx).Then(ops...).Commit()
	if err != nil {
		return nil, 0, err
	}
	if !response.Succeeded || len(response.Responses) != len(keys) {
		return nil, 0, errInvalidEtcdEncoding
	}
	if err := s.pinnedClusterID(response.Header.ClusterId); err != nil {
		return nil, 0, err
	}
	values := make(map[string]EtcdKV, len(keys))
	for i, item := range response.Responses {
		rr := item.GetResponseRange()
		if rr == nil || len(rr.Kvs) > 1 {
			return nil, 0, errInvalidEtcdEncoding
		}
		if len(rr.Kvs) == 1 {
			kv := rr.Kvs[0]
			if string(kv.Key) != keys[i] || len(kv.Value) > maxEtcdValueBytes {
				return nil, 0, errInvalidEtcdEncoding
			}
			values[keys[i]] = EtcdKV{Key: keys[i], Value: append([]byte(nil), kv.Value...), ModRevision: kv.ModRevision}
		}
	}
	return values, response.Header.Revision, nil
}

func (s *EtcdStore) migrationList(ctx context.Context, prefix, startAfter string, revision, limit int64) ([]EtcdKV, int64, bool, error) {
	if s == nil || s.client == nil || ctx == nil {
		return nil, 0, false, fmt.Errorf("%w: etcd store and request context are required", ErrInvalid)
	}
	if prefix == etcdKeyPrefix {
		// The importer must inspect the complete versioned namespace, which is
		// the one valid prefix that does not terminate at a collection boundary.
	} else if err := validateEtcdPrefix(prefix); err != nil {
		return nil, 0, false, err
	}
	if revision < 0 || limit <= 0 || limit > maxEtcdPageEntries {
		return nil, 0, false, fmt.Errorf("%w: invalid importer list bounds", ErrInvalid)
	}
	startKey := prefix
	if startAfter != "" {
		if prefix == etcdKeyPrefix {
			if !strings.HasPrefix(startAfter, prefix) || strings.ContainsRune(startAfter, '\x00') {
				return nil, 0, false, fmt.Errorf("%w: invalid importer root pagination key", ErrInvalid)
			}
		} else if err := validateEtcdKey(startAfter); err != nil || !strings.HasPrefix(startAfter, prefix) || strings.Contains(strings.TrimPrefix(startAfter, prefix), "/") {
			return nil, 0, false, fmt.Errorf("%w: invalid importer pagination key", ErrInvalid)
		}
		startKey = startAfter + "\x00"
	}
	if s.maxTxnOps < 1 {
		return nil, 0, false, fmt.Errorf("%w: importer read operation bound is zero", ErrEtcdTxnTooLarge)
	}
	options := []clientv3.OpOption{clientv3.WithRange(clientv3.GetPrefixRangeEnd(prefix)), clientv3.WithLimit(limit)}
	if revision > 0 {
		options = append(options, clientv3.WithRev(revision))
	}
	request := &etcdserverpb.TxnRequest{Success: []*etcdserverpb.RequestOp{{Request: &etcdserverpb.RequestOp_RequestRange{RequestRange: &etcdserverpb.RangeRequest{Key: []byte(startKey), RangeEnd: []byte(clientv3.GetPrefixRangeEnd(prefix)), Limit: limit, Revision: revision}}}}}
	if n := proto.Size(request); n > s.maxTxnBytes {
		return nil, 0, false, fmt.Errorf("%w: importer list request is %d bytes, limit is %d", ErrEtcdTxnTooLarge, n, s.maxTxnBytes)
	}
	resp, err := s.client.Txn(ctx).Then(clientv3.OpGet(startKey, options...)).Commit()
	if err != nil {
		return nil, 0, false, err
	}
	if !resp.Succeeded || len(resp.Responses) != 1 || resp.Responses[0].GetResponseRange() == nil {
		return nil, 0, false, errInvalidEtcdEncoding
	}
	if err := s.pinnedClusterID(resp.Header.ClusterId); err != nil {
		return nil, 0, false, err
	}
	rr := resp.Responses[0].GetResponseRange()
	values := make([]EtcdKV, 0, len(rr.Kvs))
	for _, kv := range rr.Kvs {
		values = append(values, EtcdKV{Key: string(kv.Key), Value: append([]byte(nil), kv.Value...), ModRevision: kv.ModRevision})
	}
	snapshot := revision
	if snapshot == 0 {
		snapshot = resp.Header.Revision
	}
	return values, snapshot, rr.More, nil
}

func (s *EtcdStore) migrationTransact(ctx context.Context, transaction EtcdTransaction) (bool, error) {
	if s == nil || s.client == nil || ctx == nil {
		return false, fmt.Errorf("%w: etcd store and request context are required", ErrInvalid)
	}
	if bondViewMutation(transaction.Then) {
		markerKey := etcdBondViewVersionKey()
		response, err := s.client.Get(ctx, markerKey)
		if err != nil {
			return false, err
		}
		if err := s.pinnedClusterID(response.Header.ClusterId); err != nil {
			return false, err
		}
		if len(response.Kvs) > 1 {
			return false, errInvalidEtcdEncoding
		}
		if len(response.Kvs) == 1 {
			transaction.If = append(transaction.If, clientv3.Compare(clientv3.ModRevision(markerKey), "=", response.Kvs[0].ModRevision))
		} else {
			transaction.If = append(transaction.If, clientv3.Compare(clientv3.Version(markerKey), "=", 0))
		}
		transaction.Then = append(transaction.Then, EtcdMutation{Key: markerKey, Value: []byte("bond-view-v1")})
	}
	if len(transaction.If) == 0 || len(transaction.Then) == 0 {
		return false, fmt.Errorf("%w: importer transaction requires compares and mutations", ErrInvalid)
	}
	if n := len(transaction.If) + len(transaction.Then); n > s.maxTxnOps {
		return false, fmt.Errorf("%w: importer transaction needs %d operations, limit is %d", ErrEtcdTxnTooLarge, n, s.maxTxnOps)
	}
	comparisons := make([]clientv3.Cmp, 0, len(transaction.If))
	request := &etcdserverpb.TxnRequest{}
	compared := make(map[string]struct{}, len(transaction.If))
	for _, cmp := range transaction.If {
		if err := validateEtcdKey(string(cmp.KeyBytes())); err != nil {
			return false, err
		}
		c := cmp.GetCompare()
		if c == nil || len(c.RangeEnd) != 0 || c.GetResult() != etcdserverpb.Compare_EQUAL || (c.GetTarget() != etcdserverpb.Compare_VERSION && c.GetTarget() != etcdserverpb.Compare_MOD && c.GetTarget() != etcdserverpb.Compare_VALUE) {
			return false, fmt.Errorf("%w: invalid importer compare", ErrInvalid)
		}
		if _, dup := compared[string(c.Key)]; dup {
			return false, fmt.Errorf("%w: duplicate importer compare", ErrInvalid)
		}
		compared[string(c.Key)] = struct{}{}
		comparisons = append(comparisons, cmp.Clone())
		request.Compare = append(request.Compare, c)
	}
	ops, err := makeEtcdMutations(transaction.Then)
	if err != nil {
		return false, err
	}
	request.Success = make([]*etcdserverpb.RequestOp, 0, len(transaction.Then))
	mutated := make(map[string]struct{}, len(transaction.Then))
	for _, m := range transaction.Then {
		if _, ok := compared[m.Key]; !ok {
			return false, fmt.Errorf("%w: importer mutation lacks compare", ErrInvalid)
		}
		if _, dup := mutated[m.Key]; dup {
			return false, fmt.Errorf("%w: duplicate importer mutation", ErrInvalid)
		}
		mutated[m.Key] = struct{}{}
		request.Success = append(request.Success, mutationRequest(m))
	}
	if n := proto.Size(request); n > s.maxTxnBytes {
		return false, fmt.Errorf("%w: importer transaction is %d bytes, limit is %d", ErrEtcdTxnTooLarge, n, s.maxTxnBytes)
	}
	resp, err := s.client.Txn(ctx).If(comparisons...).Then(ops...).Commit()
	if err != nil {
		return false, fmt.Errorf("importer transaction result may be uncertain: %w", err)
	}
	if err := s.pinnedClusterID(resp.Header.ClusterId); err != nil {
		return false, err
	}
	if !resp.Succeeded {
		return false, ErrEtcdCompareFailed
	}
	return true, nil
}

func (s *EtcdStore) migrationSetMarker(ctx context.Context, expectedModRevision int64, expectedExists bool, marker etcdMigrationMarker) (bool, error) {
	if marker.Version != 1 || (marker.State != "ready" && marker.State != "importing") {
		return false, ErrEtcdMigrationStateInvalid
	}
	encoded, err := encodeEtcdValue(etcdMigrationMarkerKind, marker)
	if err != nil {
		return false, err
	}
	key := etcdMigrationMarkerKey()
	var compare clientv3.Cmp
	if expectedExists && expectedModRevision > 0 {
		compare = clientv3.Compare(clientv3.ModRevision(key), "=", expectedModRevision)
	} else {
		if expectedExists {
			return false, ErrEtcdMigrationStateInvalid
		}
		compare = clientv3.Compare(clientv3.Version(key), "=", 0)
	}
	return s.migrationTransact(ctx, EtcdTransaction{If: []clientv3.Cmp{compare}, Then: []EtcdMutation{{Key: key, Value: encoded}}})
}

func makeEtcdMutations(mutations []EtcdMutation) ([]clientv3.Op, error) {
	ops := make([]clientv3.Op, 0, len(mutations))
	for _, mutation := range mutations {
		if err := validateEtcdKey(mutation.Key); err != nil {
			return nil, err
		}
		if mutation.Delete {
			if len(mutation.Value) != 0 {
				return nil, fmt.Errorf("%w: delete mutation must not include a value", ErrInvalid)
			}
			ops = append(ops, clientv3.OpDelete(mutation.Key))
			continue
		}
		if len(mutation.Value) == 0 || len(mutation.Value) > maxEtcdValueBytes {
			return nil, fmt.Errorf("%w: etcd put value length is invalid", ErrInvalid)
		}
		ops = append(ops, clientv3.OpPut(mutation.Key, string(mutation.Value)))
	}
	return ops, nil
}

func mutationRequest(mutation EtcdMutation) *etcdserverpb.RequestOp {
	if mutation.Delete {
		return &etcdserverpb.RequestOp{Request: &etcdserverpb.RequestOp_RequestDeleteRange{RequestDeleteRange: &etcdserverpb.DeleteRangeRequest{Key: []byte(mutation.Key)}}}
	}
	return &etcdserverpb.RequestOp{Request: &etcdserverpb.RequestOp_RequestPut{RequestPut: &etcdserverpb.PutRequest{Key: []byte(mutation.Key), Value: mutation.Value}}}
}

func validateEtcdKey(key string) error {
	if !strings.HasPrefix(key, etcdKeyPrefix) || len(key) <= len(etcdKeyPrefix) || strings.ContainsRune(key, '\x00') {
		return fmt.Errorf("%w: key is outside the Atomik etcd namespace", errInvalidEtcdEncoding)
	}
	parts := strings.Split(strings.TrimPrefix(key, etcdKeyPrefix), "/")
	if !validEtcdCollection(parts[0]) {
		return fmt.Errorf("%w: invalid etcd collection", errInvalidEtcdEncoding)
	}
	for _, part := range parts[1:] {
		decoded, err := base64.RawURLEncoding.DecodeString(part)
		if err != nil || len(decoded) == 0 || len(decoded) > maxEtcdKeyPartBytes || base64.RawURLEncoding.EncodeToString(decoded) != part {
			return fmt.Errorf("%w: invalid encoded etcd key component", errInvalidEtcdEncoding)
		}
	}
	return nil
}

func validateEtcdPrefix(prefix string) error {
	if !strings.HasSuffix(prefix, "/") {
		return fmt.Errorf("%w: etcd list prefix must end at a key boundary", errInvalidEtcdEncoding)
	}
	return validateEtcdKey(strings.TrimSuffix(prefix, "/"))
}
