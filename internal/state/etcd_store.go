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
	maxEtcdPageResponseBytes = 5 << 20
)

var (
	ErrEtcdCompareFailed = errors.New("etcd compare failed; reconcile deterministic keys before retrying because an earlier attempt may have committed")
	ErrEtcdTxnTooLarge   = errors.New("etcd transaction exceeds configured limits")
)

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

// EtcdStore provides linearizable reads and bounded atomic transactions. The
// higher-level EtcdAtomBackend implements ManagementBackend; daemon wiring stays
// gated until offline migration and backend-aware restore recovery are ready.
type EtcdStore struct {
	client      *clientv3.Client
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
	If   []clientv3.Cmp
	Then []EtcdMutation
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

// Ping uses etcd's default linearizable read semantics; it never requests a
// serializable member-local read.
func (s *EtcdStore) Ping(ctx context.Context) error {
	if s == nil || s.client == nil || ctx == nil {
		return fmt.Errorf("%w: etcd store and request context are required", ErrInvalid)
	}
	_, err := s.client.Get(ctx, etcdKeyPrefix+"health")
	if err != nil {
		return fmt.Errorf("linearizable etcd read: %w", err)
	}
	return nil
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
	response, err := s.client.Get(ctx, key)
	if err != nil {
		return nil, 0, false, fmt.Errorf("linearizable etcd get: %w", err)
	}
	if len(response.Kvs) == 0 {
		return nil, 0, false, nil
	}
	kv := response.Kvs[0]
	return append([]byte(nil), kv.Value...), kv.ModRevision, true, nil
}

// GetMany reads a bounded set of exact keys in one read-only etcd transaction.
// Every value and missing-key result belongs to the same linearizable revision.
func (s *EtcdStore) GetMany(ctx context.Context, keys ...string) (map[string]EtcdKV, int64, error) {
	if s == nil || s.client == nil || ctx == nil {
		return nil, 0, fmt.Errorf("%w: etcd store and request context are required", ErrInvalid)
	}
	if len(keys) == 0 || len(keys) > maxEtcdReadKeys || len(keys) > s.maxTxnOps {
		return nil, 0, fmt.Errorf("%w: exact-key read transaction must contain 1..%d keys and fit the configured operation bound", ErrInvalid, maxEtcdReadKeys)
	}
	seen := make(map[string]struct{}, len(keys))
	ops := make([]clientv3.Op, 0, len(keys))
	request := &etcdserverpb.TxnRequest{Success: make([]*etcdserverpb.RequestOp, 0, len(keys))}
	for _, key := range keys {
		if err := validateEtcdKey(key); err != nil {
			return nil, 0, err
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
	if !response.Succeeded || len(response.Responses) != len(keys) {
		return nil, 0, fmt.Errorf("%w: invalid exact-key read transaction response", errInvalidEtcdEncoding)
	}
	values := make(map[string]EtcdKV, len(keys))
	for i, item := range response.Responses {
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
		if err := validateEtcdKey(startAfter); err != nil || !strings.HasPrefix(startAfter, prefix) || strings.Contains(strings.TrimPrefix(startAfter, prefix), "/") {
			return nil, 0, false, fmt.Errorf("%w: etcd pagination key must be an immediate child of requested prefix", ErrInvalid)
		}
		startKey = startAfter + "\x00"
	}
	options := []clientv3.OpOption{clientv3.WithRange(clientv3.GetPrefixRangeEnd(prefix)), clientv3.WithLimit(limit)}
	if revision > 0 {
		options = append(options, clientv3.WithRev(revision))
	}
	response, err := s.client.Get(ctx, startKey, options...)
	if err != nil {
		return nil, 0, false, fmt.Errorf("linearizable etcd prefix read: %w", err)
	}
	values := make([]EtcdKV, 0, len(response.Kvs))
	for _, kv := range response.Kvs {
		values = append(values, EtcdKV{Key: string(kv.Key), Value: append([]byte(nil), kv.Value...), ModRevision: kv.ModRevision})
	}
	snapshotRevision := revision
	if snapshotRevision == 0 {
		snapshotRevision = response.Header.Revision
	}
	return values, snapshotRevision, response.More, nil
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
	operationCount := len(transaction.If) + len(transaction.Then)
	if len(transaction.If) == 0 || len(transaction.Then) == 0 {
		return false, fmt.Errorf("%w: a guarded transaction requires at least one compare and one mutation", ErrInvalid)
	}
	if operationCount > s.maxTxnOps {
		return false, fmt.Errorf("%w: operation count %d exceeds limit %d", ErrEtcdTxnTooLarge, operationCount, s.maxTxnOps)
	}
	request := &etcdserverpb.TxnRequest{}
	comparisons := make([]clientv3.Cmp, len(transaction.If))
	comparedKeys := make(map[string]struct{}, len(transaction.If))
	for i, comparison := range transaction.If {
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
		comparedKeys[string(compareRequest.Key)] = struct{}{}
		comparisons[i] = comparison.Clone()
		request.Compare = append(request.Compare, compareRequest)
	}
	thenOps, err := makeEtcdMutations(transaction.Then)
	if err != nil {
		return false, err
	}
	request.Success = make([]*etcdserverpb.RequestOp, 0, len(transaction.Then))
	mutatedKeys := make(map[string]struct{}, len(transaction.Then))
	for _, mutation := range transaction.Then {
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
	response, err := s.client.Txn(ctx).If(comparisons...).Then(thenOps...).Commit()
	if err != nil {
		return false, fmt.Errorf("etcd transaction result may be uncertain; reconcile keys before retrying: %w", err)
	}
	if !response.Succeeded {
		return false, ErrEtcdCompareFailed
	}
	return true, nil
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
