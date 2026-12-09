package state

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// The etcd namespace is versioned independently from the SQLite schema. A
// future etcd backend can change storage encodings without changing domain
// types or accidentally interpreting old keys as current records.
const (
	etcdKeyPrefix       = "/atomik/v1/"
	etcdValueVersion    = 1
	maxEtcdValueBytes   = 1 << 20
	maxEtcdKeyPartBytes = 512
)

var errInvalidEtcdEncoding = errors.New("invalid etcd state encoding")

// etcdKey returns a key below the versioned Atomik namespace. Every dynamic
// component is encoded as one opaque URL-safe segment so IDs cannot inject
// path separators or collide with the namespace structure.
func etcdKey(collection string, parts ...string) (string, error) {
	if !validEtcdCollection(collection) {
		return "", fmt.Errorf("%w: invalid collection", errInvalidEtcdEncoding)
	}
	var key strings.Builder
	key.WriteString(etcdKeyPrefix)
	key.WriteString(collection)
	for _, part := range parts {
		if len(part) == 0 || len(part) > maxEtcdKeyPartBytes {
			return "", fmt.Errorf("%w: key component length is invalid", errInvalidEtcdEncoding)
		}
		key.WriteByte('/')
		key.WriteString(base64.RawURLEncoding.EncodeToString([]byte(part)))
	}
	return key.String(), nil
}

func etcdCollectionPrefix(collection string) (string, error) {
	if !validEtcdCollection(collection) {
		return "", fmt.Errorf("%w: invalid collection", errInvalidEtcdEncoding)
	}
	return etcdKeyPrefix + collection + "/", nil
}

func validEtcdCollection(collection string) bool {
	if collection == "" || len(collection) > 64 || strings.ContainsAny(collection, "/\\") {
		return false
	}
	for i, r := range collection {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-') || (i == 0 && r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

type etcdValueEnvelope struct {
	Version int             `json:"version"`
	Kind    string          `json:"kind"`
	Payload json.RawMessage `json:"payload"`
}

// encodeEtcdValue wraps a record with an explicit format version and kind.
// The size bound prevents one value from exceeding Atomik's supported limit;
// callers must also account for aggregate transaction request size.
func encodeEtcdValue(kind string, value any) ([]byte, error) {
	if kind == "" || strings.ContainsAny(kind, "/\\") {
		return nil, fmt.Errorf("%w: invalid value kind", errInvalidEtcdEncoding)
	}
	payload, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("encode %s payload: %w", kind, err)
	}
	data, err := json.Marshal(etcdValueEnvelope{Version: etcdValueVersion, Kind: kind, Payload: payload})
	if err != nil {
		return nil, fmt.Errorf("encode %s envelope: %w", kind, err)
	}
	if len(data) > maxEtcdValueBytes {
		return nil, fmt.Errorf("%w: value exceeds %d bytes", errInvalidEtcdEncoding, maxEtcdValueBytes)
	}
	return data, nil
}

// decodeEtcdValue rejects unknown envelope fields, trailing JSON, unsupported
// versions, and mismatched record kinds before exposing a payload to callers.
func decodeEtcdValue(data []byte, expectedKind string, dst any) error {
	if len(data) == 0 || len(data) > maxEtcdValueBytes {
		return fmt.Errorf("%w: value length is invalid", errInvalidEtcdEncoding)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var envelope etcdValueEnvelope
	if err := decoder.Decode(&envelope); err != nil {
		return fmt.Errorf("%w: decode envelope: %v", errInvalidEtcdEncoding, err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("%w: trailing envelope data", errInvalidEtcdEncoding)
	}
	if envelope.Version != etcdValueVersion || envelope.Kind != expectedKind || len(envelope.Payload) == 0 || dst == nil {
		return fmt.Errorf("%w: version, kind, or payload is invalid", errInvalidEtcdEncoding)
	}
	payloadDecoder := json.NewDecoder(bytes.NewReader(envelope.Payload))
	payloadDecoder.DisallowUnknownFields()
	if err := payloadDecoder.Decode(dst); err != nil {
		return fmt.Errorf("%w: decode %s payload: %v", errInvalidEtcdEncoding, expectedKind, err)
	}
	if err := payloadDecoder.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("%w: trailing %s payload data", errInvalidEtcdEncoding, expectedKind)
	}
	return nil
}
