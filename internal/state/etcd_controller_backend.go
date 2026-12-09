package state

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	clientv3 "go.etcd.io/etcd/client/v3"
)

var _ ControllerBackend = (*EtcdAtomBackend)(nil)

const (
	maxEtcdAtomListEntries = 100_000
	maxEtcdAtomListBytes   = 64 << 20
)

func (b *EtcdAtomBackend) ListAtoms(ctx context.Context, namespace string) ([]domain.Atom, error) {
	if b == nil || b.store == nil || ctx == nil {
		return nil, fmt.Errorf("%w: etcd atom backend and context are required", ErrInvalid)
	}
	prefix, err := etcdCollectionPrefix("atoms")
	if err != nil {
		return nil, err
	}
	values := make([]EtcdKV, 0)
	var snapshotRevision int64
	startAfter := ""
	totalBytes := 0
	for {
		page, revision, more, err := b.store.List(ctx, prefix, startAfter, snapshotRevision, maxEtcdPageEntries)
		if err != nil {
			return nil, err
		}
		if snapshotRevision == 0 {
			snapshotRevision = revision
		}
		for _, value := range page {
			totalBytes += len(value.Key) + len(value.Value)
			if totalBytes > maxEtcdAtomListBytes {
				return nil, fmt.Errorf("%w: atom records exceed %d bytes", ErrEtcdListTooLarge, maxEtcdAtomListBytes)
			}
		}
		values = append(values, page...)
		if len(values) > maxEtcdAtomListEntries {
			return nil, fmt.Errorf("%w: atom count exceeds %d entries", ErrEtcdListTooLarge, maxEtcdAtomListEntries)
		}
		if !more {
			break
		}
		if len(page) == 0 {
			return nil, fmt.Errorf("%w: etcd atom list returned an empty page with more results", errInvalidEtcdEncoding)
		}
		startAfter = page[len(page)-1].Key
	}
	atoms := make([]domain.Atom, 0, len(values))
	for _, value := range values {
		var atom domain.Atom
		if err := decodeEtcdValue(value.Value, "atom", &atom); err != nil {
			return nil, err
		}
		expectedKey, keyErr := etcdKey("atoms", atom.Metadata.ID)
		if keyErr != nil || value.Key != expectedKey || atom.Metadata.Generation < 1 || atom.Metadata.ResourceVersion < 1 || atom.Metadata.Namespace != atom.Spec.Namespace || atom.Metadata.Name != atom.Spec.Name {
			return nil, fmt.Errorf("%w: atom identity or version does not match its key", errInvalidEtcdEncoding)
		}
		if namespace == "" || atom.Metadata.Namespace == namespace {
			atoms = append(atoms, atom)
		}
	}
	sort.Slice(atoms, func(i, j int) bool {
		if atoms[i].Metadata.Namespace != atoms[j].Metadata.Namespace {
			return atoms[i].Metadata.Namespace < atoms[j].Metadata.Namespace
		}
		if atoms[i].Metadata.Name != atoms[j].Metadata.Name {
			return atoms[i].Metadata.Name < atoms[j].Metadata.Name
		}
		return atoms[i].Metadata.ID < atoms[j].Metadata.ID
	})
	return atoms, nil
}

// ListAtomsPage implements bounded management pagination over the same stable,
// sorted atom view used by the controller. The etcd store caps the full scan so
// a large collection cannot grow memory without bound.
func (b *EtcdAtomBackend) ListAtomsPage(ctx context.Context, namespace string, limit, offset int) ([]domain.Atom, int64, error) {
	if limit < 1 || limit > MaxPageLimit || offset < 0 {
		return nil, 0, fmt.Errorf("%w: page limit must be 1..%d and offset nonnegative", ErrInvalid, MaxPageLimit)
	}
	atoms, err := b.ListAtoms(ctx, namespace)
	if err != nil {
		return nil, 0, err
	}
	total := int64(len(atoms))
	if offset >= len(atoms) {
		return []domain.Atom{}, total, nil
	}
	end := offset + limit
	if end < offset || end > len(atoms) {
		end = len(atoms)
	}
	return append([]domain.Atom(nil), atoms[offset:end]...), total, nil
}

func (b *EtcdAtomBackend) UpdateStatus(ctx context.Context, id string, expectedResourceVersion int64, status domain.AtomStatus) (domain.Atom, error) {
	if b == nil || b.store == nil || ctx == nil || expectedResourceVersion <= 0 {
		return domain.Atom{}, fmt.Errorf("%w: etcd atom backend, context, and positive expected resource version are required", ErrInvalid)
	}
	current, atomMod, err := b.getAtomWithRevision(ctx, id)
	if err != nil {
		return domain.Atom{}, err
	}
	if current.Metadata.ResourceVersion != expectedResourceVersion {
		return domain.Atom{}, ErrConflict
	}
	now := time.Now().UTC()
	if status.LastTransitionTime.IsZero() {
		status.LastTransitionTime = now
	}
	if current.Metadata.ResourceVersion == int64(^uint64(0)>>1) {
		return domain.Atom{}, fmt.Errorf("%w: atom resource version is exhausted", ErrInvalid)
	}
	updated := current
	updated.Status = status
	updated.Metadata.ResourceVersion++
	updated.Metadata.UpdatedAt = now
	key, err := etcdKey("atoms", id)
	if err != nil {
		return domain.Atom{}, err
	}
	value, err := encodeEtcdValue("atom", updated)
	if err != nil {
		return domain.Atom{}, err
	}
	succeeded, txnErr := b.store.Transact(ctx, EtcdTransaction{
		If:   []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(key), "=", atomMod)},
		Then: []EtcdMutation{{Key: key, Value: value}},
	})
	if txnErr == nil && succeeded {
		return updated, nil
	}
	if errors.Is(txnErr, ErrEtcdTxnTooLarge) || errors.Is(txnErr, ErrInvalid) {
		return domain.Atom{}, txnErr
	}
	latestBytes, _, latestExists, readErr := b.store.Get(ctx, key)
	if readErr != nil {
		if txnErr != nil && !errors.Is(txnErr, ErrEtcdCompareFailed) {
			return domain.Atom{}, fmt.Errorf("%w: update atom status: %v; reconcile result: %v", ErrEtcdOperationAmbiguous, txnErr, readErr)
		}
		return domain.Atom{}, readErr
	}
	if latestExists && bytes.Equal(latestBytes, value) {
		return updated, nil
	}
	if txnErr != nil && !errors.Is(txnErr, ErrEtcdCompareFailed) {
		return domain.Atom{}, fmt.Errorf("%w: update atom status: %v; latest atom differs from intended update", ErrEtcdOperationAmbiguous, txnErr)
	}
	if !latestExists {
		return domain.Atom{}, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	var latest domain.Atom
	if err := decodeEtcdValue(latestBytes, "atom", &latest); err != nil {
		return domain.Atom{}, err
	}
	if latest.Metadata.ResourceVersion != expectedResourceVersion {
		return domain.Atom{}, ErrConflict
	}
	if txnErr != nil {
		return domain.Atom{}, txnErr
	}
	return domain.Atom{}, ErrEtcdCompareFailed
}
