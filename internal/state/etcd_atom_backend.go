package state

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/k18labs/atomik/internal/domain"
)

// AtomRevisionBackend is the first backend-neutral management slice. It is
// intentionally smaller than ManagementBackend and is not used to configure
// the daemon. It covers only atom revisions and their actor-attributed audit.
type AtomRevisionBackend interface {
	Ping(context.Context) error
	CreateAtomAudited(context.Context, string, domain.Atom) (domain.Atom, error)
	GetAtom(context.Context, string) (domain.Atom, error)
	GetAtomByName(context.Context, string, string) (domain.Atom, error)
	UpdateSpecAudited(context.Context, string, string, string, int64, int64, domain.AtomSpec) (domain.Atom, error)
	UpdateSpecRollbackAudited(context.Context, string, string, int64, int64, domain.AtomSpec, int64) (domain.Atom, error)
	ListAuditEvents(context.Context, string, int, int) ([]AuditEvent, error)
	GetRevision(context.Context, string, int64) (domain.Revision, error)
	ListAtomsPage(context.Context, string, int, int) ([]domain.Atom, int64, error)
	ListRevisionsPage(context.Context, string, int, int) ([]domain.Revision, int64, error)
}

// EtcdAtomBackend implements the management operation contract. The daemon
// still keeps it unavailable for HA mode until offline migration and
// backend-aware snapshot/restore recovery gates are complete.
type EtcdAtomBackend struct{ store *EtcdStore }

var (
	ErrEtcdOperationAmbiguous                     = errors.New("etcd operation result is ambiguous; inspect state before retrying")
	ErrEtcdReadUnstable                           = errors.New("etcd key changed repeatedly during a bounded snapshot lookup")
	_                         AtomRevisionBackend = (*Store)(nil)
	_                         AtomRevisionBackend = (*EtcdAtomBackend)(nil)
	_                         ManagementBackend   = (*EtcdAtomBackend)(nil)
	_                         DaemonBackend       = (*EtcdAtomBackend)(nil)
)

func NewEtcdAtomBackend(store *EtcdStore) (*EtcdAtomBackend, error) {
	if store == nil || store.client == nil {
		return nil, fmt.Errorf("%w: etcd atom backend requires an open store", ErrInvalid)
	}
	return &EtcdAtomBackend{store: store}, nil
}

func (b *EtcdAtomBackend) Ping(ctx context.Context) error {
	return b.store.VerifyOperationalReadiness(ctx)
}

func (b *EtcdAtomBackend) Close() error {
	if b == nil || b.store == nil {
		return nil
	}
	return b.store.Close()
}

type etcdAtomNameIndex struct {
	AtomID string `json:"atom_id"`
}

type etcdRevisionCounter struct {
	Count             int64 `json:"count"`
	InitialGeneration int64 `json:"initial_generation"`
}

func (b *EtcdAtomBackend) CreateAtomAudited(ctx context.Context, actorID string, atom domain.Atom) (domain.Atom, error) {
	if ctx == nil {
		return domain.Atom{}, fmt.Errorf("%w: context is required", ErrInvalid)
	}
	if err := validateAuditActor(actorID); err != nil {
		return domain.Atom{}, err
	}
	if atom.Spec.Name == "" {
		atom.Spec.Name = atom.Metadata.Name
	}
	if atom.Spec.Namespace == "" {
		atom.Spec.Namespace = atom.Metadata.Namespace
	}
	if atom.Spec.Name == "" {
		return domain.Atom{}, fmt.Errorf("%w: atom name is required", ErrInvalid)
	}
	if atom.Metadata.Namespace == "" {
		atom.Metadata.Namespace = atom.Spec.Namespace
	}
	if atom.Metadata.Namespace == "" {
		atom.Metadata.Namespace = "default"
	}
	if atom.Spec.Namespace == "" {
		atom.Spec.Namespace = atom.Metadata.Namespace
	}
	if atom.Metadata.Name == "" {
		atom.Metadata.Name = atom.Spec.Name
	}
	if atom.Metadata.Name != atom.Spec.Name || atom.Metadata.Namespace != atom.Spec.Namespace {
		return domain.Atom{}, fmt.Errorf("%w: metadata and spec identity differ", ErrInvalid)
	}
	if atom.Metadata.ID == "" {
		id, err := newID()
		if err != nil {
			return domain.Atom{}, err
		}
		atom.Metadata.ID = id
	}
	if atom.Metadata.Generation == 0 {
		atom.Metadata.Generation = 1
	}
	if atom.Metadata.ResourceVersion == 0 {
		atom.Metadata.ResourceVersion = 1
	}
	if atom.Metadata.Generation < 1 || atom.Metadata.ResourceVersion < 1 {
		return domain.Atom{}, fmt.Errorf("%w: initial versions must be positive", ErrInvalid)
	}
	now := time.Now().UTC()
	if atom.Metadata.CreatedAt.IsZero() {
		atom.Metadata.CreatedAt = now
	}
	atom.Metadata.UpdatedAt = now
	if atom.Status.Phase == "" {
		atom.Status.Phase = domain.PhasePending
	}
	if atom.Status.DesiredReplicas == 0 {
		atom.Status.DesiredReplicas = atom.Spec.Replicas
	}
	if atom.Status.LastTransitionTime.IsZero() {
		atom.Status.LastTransitionTime = now
	}
	atom.Status.ObservedGeneration = 0

	revisionID, err := newID()
	if err != nil {
		return domain.Atom{}, err
	}
	eventID, err := newID()
	if err != nil {
		return domain.Atom{}, err
	}
	digest, err := domain.DigestSpec(atom.Spec)
	if err != nil {
		return domain.Atom{}, err
	}
	specJSON, err := json.Marshal(atom.Spec)
	if err != nil {
		return domain.Atom{}, fmt.Errorf("encode atom spec: %w", err)
	}
	revision := domain.Revision{ID: revisionID, AtomID: atom.Metadata.ID, Number: 1, Digest: digest, Spec: specJSON, CreatedAt: now, CreatedBy: actorID}
	event := AuditEvent{ID: eventID, OccurredAt: now, ActorID: actorID, Action: AuditActionDeploy, AtomID: atom.Metadata.ID, Generation: atom.Metadata.Generation, ResourceVersion: atom.Metadata.ResourceVersion, Revision: 1}
	index := etcdAtomNameIndex{AtomID: atom.Metadata.ID}
	counter := etcdRevisionCounter{Count: 1, InitialGeneration: atom.Metadata.Generation}
	atomKey, err := etcdKey("atoms", atom.Metadata.ID)
	if err != nil {
		return domain.Atom{}, err
	}
	nameKey, err := etcdKey("atom-names", atom.Metadata.Namespace, atom.Metadata.Name)
	if err != nil {
		return domain.Atom{}, err
	}
	revisionKey, err := etcdRevisionKey(atom.Metadata.ID, 1)
	if err != nil {
		return domain.Atom{}, err
	}
	eventKey, err := etcdAuditKey(atom.Metadata.ID, 1)
	if err != nil {
		return domain.Atom{}, err
	}
	counterKey, err := etcdKey("revision-counters", atom.Metadata.ID)
	if err != nil {
		return domain.Atom{}, err
	}
	atomValue, err := encodeEtcdValue("atom", atom)
	if err != nil {
		return domain.Atom{}, err
	}
	indexValue, err := encodeEtcdValue("atom_name_index", index)
	if err != nil {
		return domain.Atom{}, err
	}
	revisionValue, err := encodeEtcdValue("revision", revision)
	if err != nil {
		return domain.Atom{}, err
	}
	eventValue, err := encodeEtcdValue("audit_event", event)
	if err != nil {
		return domain.Atom{}, err
	}
	counterValue, err := encodeEtcdValue("revision_counter", counter)
	if err != nil {
		return domain.Atom{}, err
	}
	mutations := []EtcdMutation{{Key: atomKey, Value: atomValue}, {Key: nameKey, Value: indexValue}, {Key: revisionKey, Value: revisionValue}, {Key: eventKey, Value: eventValue}, {Key: counterKey, Value: counterValue}}
	comparisons := make([]clientv3.Cmp, 0, len(mutations))
	for _, mutation := range mutations {
		comparisons = append(comparisons, clientv3.Compare(clientv3.Version(mutation.Key), "=", 0))
	}
	succeeded, txnErr := b.store.Transact(ctx, EtcdTransaction{If: comparisons, Then: mutations})
	if txnErr == nil && succeeded {
		return atom, nil
	}
	if errors.Is(txnErr, ErrEtcdTxnTooLarge) || errors.Is(txnErr, ErrInvalid) {
		return domain.Atom{}, txnErr
	}
	committed, readErr := b.reconcileCreate(ctx, atom.Metadata.ID, atomKey, revisionKey, eventKey, counterKey, revisionValue, eventValue)
	if readErr != nil {
		return domain.Atom{}, fmt.Errorf("%w: reconcile atom create: %v (transaction: %v)", ErrEtcdOperationAmbiguous, readErr, txnErr)
	}
	if committed {
		return atom, nil
	}
	if txnErr != nil && !errors.Is(txnErr, ErrEtcdCompareFailed) {
		return domain.Atom{}, fmt.Errorf("%w: create atom %s: %v", ErrEtcdOperationAmbiguous, atom.Metadata.ID, txnErr)
	}
	if txnErr != nil {
		return domain.Atom{}, b.classifyCreateCompareFailure(ctx, atom, atomKey, nameKey, revisionKey, eventKey, counterKey)
	}
	return domain.Atom{}, ErrEtcdCompareFailed
}

func (b *EtcdAtomBackend) reconcileCreate(ctx context.Context, atomID, atomKey, revisionKey, eventKey, counterKey string, revisionValue, eventValue []byte) (bool, error) {
	// Revision and event IDs are freshly generated for this operation. Their
	// exact presence proves this transaction committed even if a later update
	// has already replaced the atom value or moved its name index.
	for key, expected := range map[string][]byte{revisionKey: revisionValue, eventKey: eventValue} {
		value, _, exists, err := b.store.Get(ctx, key)
		if err != nil {
			return false, err
		}
		if !exists || string(value) != string(expected) {
			return false, nil
		}
	}
	currentAtom, _, _, _, _, err := b.readAtomSnapshot(ctx, atomID)
	if err != nil {
		return false, err
	}
	return currentAtom.Metadata.ID == atomID, nil
}

func (b *EtcdAtomBackend) classifyCreateCompareFailure(ctx context.Context, atom domain.Atom, atomKey, nameKey, revisionKey, eventKey, counterKey string) error {
	atomData, _, atomExists, err := b.store.Get(ctx, atomKey)
	if err != nil {
		return err
	}
	nameData, _, nameExists, err := b.store.Get(ctx, nameKey)
	if err != nil {
		return err
	}
	_, _, revisionExists, err := b.store.Get(ctx, revisionKey)
	if err != nil {
		return err
	}
	_, _, eventExists, err := b.store.Get(ctx, eventKey)
	if err != nil {
		return err
	}
	_, _, counterExists, err := b.store.Get(ctx, counterKey)
	if err != nil {
		return err
	}
	if atomExists {
		var existing domain.Atom
		if err := decodeEtcdValue(atomData, "atom", &existing); err != nil {
			return err
		}
		if existing.Metadata.ID != atom.Metadata.ID {
			return fmt.Errorf("%w: atom key contains a different ID", errInvalidEtcdEncoding)
		}
		if _, _, _, _, _, err := b.readAtomSnapshot(ctx, existing.Metadata.ID); err != nil {
			return err
		}
		return fmt.Errorf("%w: atom ID %s", ErrAlreadyExists, atom.Metadata.ID)
	}
	if revisionExists || eventExists || counterExists {
		return fmt.Errorf("%w: atom creation records exist without their atom record", errInvalidEtcdEncoding)
	}
	if nameExists {
		var index etcdAtomNameIndex
		if err := decodeEtcdValue(nameData, "atom_name_index", &index); err != nil {
			return err
		}
		if index.AtomID == "" {
			return fmt.Errorf("%w: empty atom name index", errInvalidEtcdEncoding)
		}
		if index.AtomID != atom.Metadata.ID {
			return fmt.Errorf("%w: %s/%s", ErrAlreadyExists, atom.Metadata.Namespace, atom.Metadata.Name)
		}
		return fmt.Errorf("%w: name index exists without atom record", errInvalidEtcdEncoding)
	}
	return ErrEtcdCompareFailed
}

func (b *EtcdAtomBackend) GetAtom(ctx context.Context, id string) (domain.Atom, error) {
	key, err := etcdKey("atoms", id)
	if err != nil {
		return domain.Atom{}, err
	}
	data, _, exists, err := b.store.Get(ctx, key)
	if err != nil {
		return domain.Atom{}, err
	}
	if !exists {
		return domain.Atom{}, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	var atom domain.Atom
	if err := decodeEtcdValue(data, "atom", &atom); err != nil {
		return domain.Atom{}, err
	}
	if atom.Metadata.ID != id || atom.Metadata.Generation < 1 || atom.Metadata.ResourceVersion < 1 || atom.Metadata.Namespace != atom.Spec.Namespace || atom.Metadata.Name != atom.Spec.Name {
		return domain.Atom{}, fmt.Errorf("%w: atom identity or version does not match key", errInvalidEtcdEncoding)
	}
	return atom, nil
}

func (b *EtcdAtomBackend) GetAtomByName(ctx context.Context, namespace, name string) (domain.Atom, error) {
	if namespace == "" || name == "" {
		return domain.Atom{}, fmt.Errorf("%w: namespace and atom name are required", ErrInvalid)
	}
	key, err := etcdKey("atom-names", namespace, name)
	if err != nil {
		return domain.Atom{}, err
	}
	data, _, exists, err := b.store.Get(ctx, key)
	if err != nil {
		return domain.Atom{}, err
	}
	if !exists {
		return domain.Atom{}, fmt.Errorf("%w: %s/%s", ErrNotFound, namespace, name)
	}
	for attempt := 0; attempt < 4; attempt++ {
		var index etcdAtomNameIndex
		if err := decodeEtcdValue(data, "atom_name_index", &index); err != nil {
			return domain.Atom{}, err
		}
		if index.AtomID == "" {
			return domain.Atom{}, fmt.Errorf("%w: empty atom name index", errInvalidEtcdEncoding)
		}
		atomKey, err := etcdKey("atoms", index.AtomID)
		if err != nil {
			return domain.Atom{}, err
		}
		snapshot, _, err := b.store.GetMany(ctx, key, atomKey)
		if err != nil {
			return domain.Atom{}, err
		}
		nameKV, nameExists := snapshot[key]
		if !nameExists {
			return domain.Atom{}, fmt.Errorf("%w: %s/%s", ErrNotFound, namespace, name)
		}
		var snapshotIndex etcdAtomNameIndex
		if err := decodeEtcdValue(nameKV.Value, "atom_name_index", &snapshotIndex); err != nil {
			return domain.Atom{}, err
		}
		if snapshotIndex.AtomID != index.AtomID {
			data = nameKV.Value
			continue
		}
		atomKV, atomExists := snapshot[atomKey]
		if !atomExists {
			return domain.Atom{}, fmt.Errorf("%w: name index points to a missing atom", errInvalidEtcdEncoding)
		}
		var atom domain.Atom
		if err := decodeEtcdValue(atomKV.Value, "atom", &atom); err != nil {
			return domain.Atom{}, err
		}
		if atom.Metadata.ID != index.AtomID || atom.Metadata.Namespace != namespace || atom.Metadata.Name != name || atom.Spec.Namespace != namespace || atom.Spec.Name != name {
			return domain.Atom{}, fmt.Errorf("%w: atom and name index differ at the same etcd revision", errInvalidEtcdEncoding)
		}
		if atom.Metadata.Generation < 1 || atom.Metadata.ResourceVersion < 1 {
			return domain.Atom{}, fmt.Errorf("%w: atom has invalid versions", errInvalidEtcdEncoding)
		}
		return atom, nil
	}
	return domain.Atom{}, ErrEtcdReadUnstable
}

func (b *EtcdAtomBackend) UpdateSpecAudited(ctx context.Context, actorID, action, id string, expectedGeneration, expectedResourceVersion int64, spec domain.AtomSpec) (domain.Atom, error) {
	if err := validateAuditActor(actorID); err != nil {
		return domain.Atom{}, err
	}
	if action != AuditActionDeploy && action != AuditActionStop && action != AuditActionScale {
		return domain.Atom{}, fmt.Errorf("%w: unsupported audit action", ErrInvalid)
	}
	return b.updateSpecAudited(ctx, actorID, action, id, expectedGeneration, expectedResourceVersion, spec, 0)
}

func (b *EtcdAtomBackend) UpdateSpecRollbackAudited(ctx context.Context, actorID, id string, expectedGeneration, expectedResourceVersion int64, spec domain.AtomSpec, rollbackTarget int64) (domain.Atom, error) {
	if err := validateAuditActor(actorID); err != nil {
		return domain.Atom{}, err
	}
	if rollbackTarget <= 0 {
		return domain.Atom{}, fmt.Errorf("%w: rollback target must be positive", ErrInvalid)
	}
	return b.updateSpecAudited(ctx, actorID, AuditActionRollback, id, expectedGeneration, expectedResourceVersion, spec, rollbackTarget)
}

func (b *EtcdAtomBackend) updateSpecAudited(ctx context.Context, actorID, action, id string, expectedGeneration, expectedResourceVersion int64, spec domain.AtomSpec, rollbackTarget int64) (domain.Atom, error) {
	if ctx == nil || expectedGeneration <= 0 || expectedResourceVersion <= 0 {
		return domain.Atom{}, fmt.Errorf("%w: context and expected versions are required", ErrInvalid)
	}
	if strings.TrimSpace(spec.Name) == "" {
		return domain.Atom{}, fmt.Errorf("%w: atom name is required", ErrInvalid)
	}
	current, atomMod, counter, counterMod, oldIndexMod, err := b.readAtomSnapshot(ctx, id)
	if err != nil {
		return domain.Atom{}, err
	}
	if current.Metadata.Generation != expectedGeneration || current.Metadata.ResourceVersion != expectedResourceVersion {
		return domain.Atom{}, ErrConflict
	}
	newNamespace := namespaceForSpec(spec)
	spec.Namespace = newNamespace
	specJSON, err := json.Marshal(spec)
	if err != nil {
		return domain.Atom{}, fmt.Errorf("encode atom spec: %w", err)
	}
	digest, err := domain.DigestSpec(spec)
	if err != nil {
		return domain.Atom{}, err
	}
	counterKey, err := etcdKey("revision-counters", id)
	if err != nil {
		return domain.Atom{}, err
	}
	if counter.Count == int64(^uint64(0)>>1) {
		return domain.Atom{}, fmt.Errorf("%w: revision counter is invalid or exhausted", ErrInvalid)
	}
	next := counter.Count + 1
	if rollbackTarget > 0 {
		if rollbackTarget >= next {
			return domain.Atom{}, fmt.Errorf("%w: rollback target must be an earlier revision", ErrInvalid)
		}
		if _, err := b.GetRevision(ctx, id, rollbackTarget); err != nil {
			if errors.Is(err, ErrNotFound) {
				return domain.Atom{}, fmt.Errorf("%w: rollback target revision %d does not exist for atom %s", ErrInvalid, rollbackTarget, id)
			}
			return domain.Atom{}, fmt.Errorf("validate rollback target: %w", err)
		}
	}
	if expectedGeneration == int64(^uint64(0)>>1) || expectedResourceVersion == int64(^uint64(0)>>1) {
		return domain.Atom{}, fmt.Errorf("%w: atom version is exhausted", ErrInvalid)
	}
	now := time.Now().UTC()
	updated := current
	updated.Metadata.Generation++
	updated.Metadata.ResourceVersion++
	updated.Metadata.UpdatedAt = now
	updated.Metadata.Namespace = spec.Namespace
	updated.Metadata.Name = spec.Name
	updated.Spec = spec
	updated.Status.DesiredReplicas = spec.Replicas
	updated.Status.ObservedGeneration = 0
	updated.Status.Rollout = nil
	conditions := make([]domain.Condition, 0, len(updated.Status.Conditions))
	for _, condition := range updated.Status.Conditions {
		if condition.Type != "ReplicaRetry" && condition.Type != "ReplicaRetryExhausted" {
			conditions = append(conditions, condition)
		}
	}
	updated.Status.Conditions = conditions

	revisionID, err := newID()
	if err != nil {
		return domain.Atom{}, err
	}
	eventID, err := newID()
	if err != nil {
		return domain.Atom{}, err
	}
	revision := domain.Revision{ID: revisionID, AtomID: id, Number: next, Digest: digest, Spec: specJSON, CreatedAt: now, CreatedBy: actorID, RollbackTarget: rollbackTarget}
	event := AuditEvent{ID: eventID, OccurredAt: now, ActorID: actorID, Action: action, AtomID: id, Generation: updated.Metadata.Generation, ResourceVersion: updated.Metadata.ResourceVersion, Revision: next, RollbackTarget: rollbackTarget}
	atomKey, err := etcdKey("atoms", id)
	if err != nil {
		return domain.Atom{}, err
	}
	oldNameKey, err := etcdKey("atom-names", current.Metadata.Namespace, current.Metadata.Name)
	if err != nil {
		return domain.Atom{}, err
	}
	newNameKey, err := etcdKey("atom-names", updated.Metadata.Namespace, updated.Metadata.Name)
	if err != nil {
		return domain.Atom{}, err
	}
	revisionKey, err := etcdRevisionKey(id, next)
	if err != nil {
		return domain.Atom{}, err
	}
	eventKey, err := etcdAuditKey(id, next)
	if err != nil {
		return domain.Atom{}, err
	}
	newIndex := etcdAtomNameIndex{AtomID: id}
	newIndexBytes, err := encodeEtcdValue("atom_name_index", newIndex)
	if err != nil {
		return domain.Atom{}, err
	}
	newNameExists := oldNameKey != newNameKey
	if newNameExists {
		_, _, newNameExists, err = b.store.Get(ctx, newNameKey)
		if err != nil {
			return domain.Atom{}, err
		}
		if newNameExists {
			other, _, _, readErr := b.store.Get(ctx, newNameKey)
			if readErr != nil {
				return domain.Atom{}, readErr
			}
			var otherIndex etcdAtomNameIndex
			if err := decodeEtcdValue(other, "atom_name_index", &otherIndex); err != nil {
				return domain.Atom{}, err
			}
			if otherIndex.AtomID != id {
				return domain.Atom{}, fmt.Errorf("%w: %s/%s", ErrAlreadyExists, updated.Metadata.Namespace, updated.Metadata.Name)
			}
			return domain.Atom{}, fmt.Errorf("%w: stale self-referential atom name index", errInvalidEtcdEncoding)
		}
	}

	atomValue, err := encodeEtcdValue("atom", updated)
	if err != nil {
		return domain.Atom{}, err
	}
	revisionValue, err := encodeEtcdValue("revision", revision)
	if err != nil {
		return domain.Atom{}, err
	}
	eventValue, err := encodeEtcdValue("audit_event", event)
	if err != nil {
		return domain.Atom{}, err
	}
	counterValue, err := encodeEtcdValue("revision_counter", etcdRevisionCounter{Count: next, InitialGeneration: counter.InitialGeneration})
	if err != nil {
		return domain.Atom{}, err
	}
	comparisons := []clientv3.Cmp{
		clientv3.Compare(clientv3.ModRevision(atomKey), "=", atomMod),
		clientv3.Compare(clientv3.ModRevision(counterKey), "=", counterMod),
		clientv3.Compare(clientv3.ModRevision(oldNameKey), "=", oldIndexMod),
		clientv3.Compare(clientv3.Version(revisionKey), "=", 0),
		clientv3.Compare(clientv3.Version(eventKey), "=", 0),
	}
	mutations := []EtcdMutation{{Key: atomKey, Value: atomValue}, {Key: revisionKey, Value: revisionValue}, {Key: eventKey, Value: eventValue}, {Key: counterKey, Value: counterValue}}
	if newNameKey == oldNameKey {
		// Keep the existing index unchanged; its exact-key compare still protects
		// the transaction from a concurrent rename or external corruption.
	} else {
		comparisons = append(comparisons, clientv3.Compare(clientv3.Version(newNameKey), "=", 0))
		mutations = append(mutations, EtcdMutation{Key: oldNameKey, Delete: true}, EtcdMutation{Key: newNameKey, Value: newIndexBytes})
	}
	succeeded, txnErr := b.store.Transact(ctx, EtcdTransaction{If: comparisons, Then: mutations})
	if txnErr == nil && succeeded {
		return updated, nil
	}
	if errors.Is(txnErr, ErrEtcdTxnTooLarge) || errors.Is(txnErr, ErrInvalid) {
		return domain.Atom{}, txnErr
	}
	committed, readErr := b.reconcileUpdate(ctx, id, next, atomKey, revisionKey, eventKey, counterKey, revisionValue, eventValue)
	if readErr != nil {
		return domain.Atom{}, fmt.Errorf("%w: reconcile spec update: %v (transaction: %v)", ErrEtcdOperationAmbiguous, readErr, txnErr)
	}
	if committed {
		return updated, nil
	}
	if txnErr != nil && !errors.Is(txnErr, ErrEtcdCompareFailed) {
		return domain.Atom{}, fmt.Errorf("%w: update atom %s: %v", ErrEtcdOperationAmbiguous, id, txnErr)
	}
	return domain.Atom{}, b.classifyUpdateCompareFailure(ctx, id, expectedGeneration, expectedResourceVersion, next, counter.Count, oldNameKey, newNameKey, updated)
}

func (b *EtcdAtomBackend) reconcileUpdate(ctx context.Context, id string, number int64, atomKey, revisionKey, eventKey, counterKey string, revisionValue, eventValue []byte) (bool, error) {
	for key, expectedValue := range map[string][]byte{revisionKey: revisionValue, eventKey: eventValue} {
		value, _, exists, err := b.store.Get(ctx, key)
		if err != nil {
			return false, err
		}
		if !exists || string(value) != string(expectedValue) {
			return false, nil
		}
	}
	current, _, counter, _, _, err := b.readAtomSnapshot(ctx, id)
	if err != nil {
		return false, err
	}
	if current.Metadata.ID != id || counter.Count < number {
		return false, nil
	}
	return true, nil
}

func (b *EtcdAtomBackend) GetRevision(ctx context.Context, atomID string, number int64) (domain.Revision, error) {
	if number <= 0 {
		return domain.Revision{}, fmt.Errorf("%w: revision number must be positive", ErrInvalid)
	}
	key, err := etcdRevisionKey(atomID, number)
	if err != nil {
		return domain.Revision{}, err
	}
	data, _, exists, err := b.store.Get(ctx, key)
	if err != nil {
		return domain.Revision{}, err
	}
	if !exists {
		return domain.Revision{}, fmt.Errorf("%w: revision %s/%d", ErrNotFound, atomID, number)
	}
	var revision domain.Revision
	if err := decodeEtcdValue(data, "revision", &revision); err != nil {
		return domain.Revision{}, err
	}
	if revision.AtomID != atomID || revision.Number != number || revision.ID == "" || revision.Digest == "" {
		return domain.Revision{}, fmt.Errorf("%w: revision identity does not match key", errInvalidEtcdEncoding)
	}
	return revision, nil
}

func (b *EtcdAtomBackend) ListRevisionsPage(ctx context.Context, atomID string, limit, offset int) ([]domain.Revision, int64, error) {
	if limit < 1 || limit > MaxPageLimit || offset < 0 {
		return nil, 0, fmt.Errorf("%w: page limit must be 1..%d and offset nonnegative", ErrInvalid, MaxPageLimit)
	}
	_, _, counter, _, _, err := b.readAtomSnapshot(ctx, atomID)
	if err != nil {
		return nil, 0, err
	}
	total := counter.Count
	if int64(offset) >= total {
		return []domain.Revision{}, total, nil
	}
	end := total
	if int64(limit) <= total-int64(offset) {
		end = int64(offset) + int64(limit)
	}
	items := make([]domain.Revision, 0, end-int64(offset))
	var usedBytes int64
	for number := int64(offset) + 1; number <= end; number++ {
		revision, err := b.GetRevision(ctx, atomID, number)
		if err != nil {
			return nil, 0, fmt.Errorf("read revision page item %d: %w", number, err)
		}
		encoded, err := json.Marshal(revision)
		if err != nil {
			return nil, 0, err
		}
		usedBytes += int64(len(encoded))
		if usedBytes > maxEtcdPageResponseBytes {
			return nil, 0, fmt.Errorf("%w: revision page exceeds %d bytes", ErrEtcdTxnTooLarge, maxEtcdPageResponseBytes)
		}
		items = append(items, revision)
	}
	return items, total, nil
}

func (b *EtcdAtomBackend) ListAuditEvents(ctx context.Context, atomID string, limit, offset int) ([]AuditEvent, error) {
	if atomID == "" || len(atomID) > maxAuditAtomID || limit < 1 || limit > MaxPageLimit || offset < 0 {
		return nil, fmt.Errorf("%w: per-atom audit page requires an atom ID and a bounded page", ErrInvalid)
	}
	_, _, counter, _, _, err := b.readAtomSnapshot(ctx, atomID)
	if err != nil {
		return nil, err
	}
	total := counter.Count
	if int64(offset) >= total {
		return []AuditEvent{}, nil
	}
	start := total - int64(offset)
	end := max(int64(1), start-int64(limit)+1)
	items := make([]AuditEvent, 0, start-end+1)
	for number := start; number >= end; number-- {
		key, err := etcdAuditKey(atomID, number)
		if err != nil {
			return nil, err
		}
		data, _, exists, err := b.store.Get(ctx, key)
		if err != nil {
			return nil, err
		}
		if !exists {
			return nil, fmt.Errorf("%w: missing audit event for atom %s revision %d", errInvalidEtcdEncoding, atomID, number)
		}
		var event AuditEvent
		if err := decodeEtcdValue(data, "audit_event", &event); err != nil {
			return nil, err
		}
		if event.AtomID != atomID || event.Revision != number || event.ID == "" || !validAuditAction(event.Action) {
			return nil, fmt.Errorf("%w: audit event identity does not match key", errInvalidEtcdEncoding)
		}
		items = append(items, event)
	}
	return items, nil
}

func (b *EtcdAtomBackend) getAtomWithRevision(ctx context.Context, id string) (domain.Atom, int64, error) {
	atom, atomMod, _, _, _, err := b.readAtomSnapshot(ctx, id)
	return atom, atomMod, err
}

func (b *EtcdAtomBackend) readAtomSnapshot(ctx context.Context, id string) (domain.Atom, int64, etcdRevisionCounter, int64, int64, error) {
	key, err := etcdKey("atoms", id)
	if err != nil {
		return domain.Atom{}, 0, etcdRevisionCounter{}, 0, 0, err
	}
	counterKey, err := etcdKey("revision-counters", id)
	if err != nil {
		return domain.Atom{}, 0, etcdRevisionCounter{}, 0, 0, err
	}
	for attempt := 0; attempt < 4; attempt++ {
		first, _, err := b.store.GetMany(ctx, key, counterKey)
		if err != nil {
			return domain.Atom{}, 0, etcdRevisionCounter{}, 0, 0, err
		}
		atomKV, atomExists := first[key]
		if !atomExists {
			return domain.Atom{}, 0, etcdRevisionCounter{}, 0, 0, fmt.Errorf("%w: %s", ErrNotFound, id)
		}
		counterKV, counterExists := first[counterKey]
		if !counterExists {
			return domain.Atom{}, 0, etcdRevisionCounter{}, 0, 0, fmt.Errorf("%w: revision counter for atom %s", ErrNotFound, id)
		}
		var atom domain.Atom
		if err := decodeEtcdValue(atomKV.Value, "atom", &atom); err != nil {
			return domain.Atom{}, 0, etcdRevisionCounter{}, 0, 0, err
		}
		var counter etcdRevisionCounter
		if err := decodeEtcdValue(counterKV.Value, "revision_counter", &counter); err != nil {
			return domain.Atom{}, 0, etcdRevisionCounter{}, 0, 0, err
		}
		nameKey, err := etcdKey("atom-names", atom.Metadata.Namespace, atom.Metadata.Name)
		if err != nil {
			return domain.Atom{}, 0, etcdRevisionCounter{}, 0, 0, err
		}
		revisionKey, err := etcdRevisionKey(id, counter.Count)
		if err != nil {
			return domain.Atom{}, 0, etcdRevisionCounter{}, 0, 0, err
		}
		auditKey, err := etcdAuditKey(id, counter.Count)
		if err != nil {
			return domain.Atom{}, 0, etcdRevisionCounter{}, 0, 0, err
		}
		second, _, err := b.store.GetMany(ctx, key, counterKey, nameKey, revisionKey, auditKey)
		if err != nil {
			return domain.Atom{}, 0, etcdRevisionCounter{}, 0, 0, err
		}
		latestAtom, atomExists := second[key]
		latestCounter, counterExists := second[counterKey]
		if !atomExists || !counterExists {
			continue
		}
		if latestAtom.ModRevision != atomKV.ModRevision || latestCounter.ModRevision != counterKV.ModRevision {
			continue
		}
		if err := validateAtomSnapshot(id, latestAtom, latestCounter, second, nameKey, revisionKey, auditKey); err != nil {
			return domain.Atom{}, 0, etcdRevisionCounter{}, 0, 0, err
		}
		var stableCounter etcdRevisionCounter
		if err := decodeEtcdValue(latestCounter.Value, "revision_counter", &stableCounter); err != nil {
			return domain.Atom{}, 0, etcdRevisionCounter{}, 0, 0, err
		}
		return atom, atomKV.ModRevision, stableCounter, counterKV.ModRevision, second[nameKey].ModRevision, nil
	}
	return domain.Atom{}, 0, etcdRevisionCounter{}, 0, 0, ErrEtcdReadUnstable
}

func validateAtomSnapshot(id string, atomKV, counterKV EtcdKV, values map[string]EtcdKV, nameKey, revisionKey, auditKey string) error {
	var atom domain.Atom
	if err := decodeEtcdValue(atomKV.Value, "atom", &atom); err != nil {
		return err
	}
	if atom.Metadata.ID != id || atom.Metadata.Generation < 1 || atom.Metadata.ResourceVersion < 1 || atom.Metadata.Namespace != atom.Spec.Namespace || atom.Metadata.Name != atom.Spec.Name {
		return fmt.Errorf("%w: atom identity or version does not match key", errInvalidEtcdEncoding)
	}
	var counter etcdRevisionCounter
	if err := decodeEtcdValue(counterKV.Value, "revision_counter", &counter); err != nil {
		return err
	}
	maxInt := int64(^uint64(0) >> 1)
	if counter.Count < 1 || counter.InitialGeneration < 1 || counter.Count-1 > maxInt-counter.InitialGeneration || atom.Metadata.Generation != counter.InitialGeneration+counter.Count-1 {
		return fmt.Errorf("%w: atom generation does not match revision counter", errInvalidEtcdEncoding)
	}
	name, ok := values[nameKey]
	if !ok {
		return fmt.Errorf("%w: current atom name index is missing", errInvalidEtcdEncoding)
	}
	var index etcdAtomNameIndex
	if err := decodeEtcdValue(name.Value, "atom_name_index", &index); err != nil {
		return err
	}
	if index.AtomID != id {
		return fmt.Errorf("%w: current atom name index points to another atom", errInvalidEtcdEncoding)
	}
	revisionKV, ok := values[revisionKey]
	if !ok {
		return fmt.Errorf("%w: latest revision is missing", errInvalidEtcdEncoding)
	}
	var revision domain.Revision
	if err := decodeEtcdValue(revisionKV.Value, "revision", &revision); err != nil {
		return err
	}
	if revision.AtomID != id || revision.Number != counter.Count || revision.ID == "" || revision.Digest == "" || revision.CreatedAt.IsZero() {
		return fmt.Errorf("%w: latest revision does not match counter", errInvalidEtcdEncoding)
	}
	auditKV, ok := values[auditKey]
	if !ok {
		return fmt.Errorf("%w: latest revision audit is missing", errInvalidEtcdEncoding)
	}
	var audit AuditEvent
	if err := decodeEtcdValue(auditKV.Value, "audit_event", &audit); err != nil {
		return err
	}
	if audit.AtomID != id || audit.Revision != counter.Count || audit.Generation != atom.Metadata.Generation || audit.ResourceVersion > atom.Metadata.ResourceVersion || audit.ActorID == "" || !validAuditAction(audit.Action) {
		return fmt.Errorf("%w: latest revision audit does not match current atom", errInvalidEtcdEncoding)
	}
	return nil
}

func (b *EtcdAtomBackend) getRevisionCount(ctx context.Context, atomID string) (int64, error) {
	key, err := etcdKey("revision-counters", atomID)
	if err != nil {
		return 0, err
	}
	data, _, exists, err := b.store.Get(ctx, key)
	if err != nil {
		return 0, err
	}
	if !exists {
		return 0, fmt.Errorf("%w: revision counter for atom %s", ErrNotFound, atomID)
	}
	var counter etcdRevisionCounter
	if err := decodeEtcdValue(data, "revision_counter", &counter); err != nil {
		return 0, err
	}
	if counter.Count < 1 || counter.InitialGeneration < 1 {
		return 0, fmt.Errorf("%w: invalid revision counter", errInvalidEtcdEncoding)
	}
	return counter.Count, nil
}

func (b *EtcdAtomBackend) classifyUpdateCompareFailure(ctx context.Context, atomID string, expectedGeneration, expectedResourceVersion, next, previousCount int64, oldNameKey, newNameKey string, requested domain.Atom) error {
	current, _, counter, _, _, err := b.readAtomSnapshot(ctx, atomID)
	if err != nil {
		return err
	}
	if current.Metadata.Generation != expectedGeneration || current.Metadata.ResourceVersion != expectedResourceVersion {
		return ErrConflict
	}
	if counter.Count != previousCount {
		return fmt.Errorf("%w: revision counter advanced without an atom version transition", errInvalidEtcdEncoding)
	}
	revisionKey, err := etcdRevisionKey(atomID, next)
	if err != nil {
		return err
	}
	eventKey, err := etcdAuditKey(atomID, next)
	if err != nil {
		return err
	}
	for _, key := range []string{revisionKey, eventKey} {
		if _, _, exists, err := b.store.Get(ctx, key); err != nil {
			return err
		} else if exists {
			latest, _, latestCounter, _, _, snapshotErr := b.readAtomSnapshot(ctx, atomID)
			if snapshotErr != nil {
				return snapshotErr
			}
			if latest.Metadata.Generation != expectedGeneration || latest.Metadata.ResourceVersion != expectedResourceVersion || latestCounter.Count != previousCount {
				return ErrConflict
			}
			return fmt.Errorf("%w: next revision or audit key exists without a committed atom update", errInvalidEtcdEncoding)
		}
	}
	if oldNameKey != newNameKey {
		nameData, _, exists, err := b.store.Get(ctx, newNameKey)
		if err != nil {
			return err
		}
		if exists {
			var index etcdAtomNameIndex
			if err := decodeEtcdValue(nameData, "atom_name_index", &index); err != nil {
				return err
			}
			if index.AtomID != atomID {
				return fmt.Errorf("%w: %s/%s", ErrAlreadyExists, requested.Metadata.Namespace, requested.Metadata.Name)
			}
			return fmt.Errorf("%w: target name index points to the atom while current atom still has its old name", errInvalidEtcdEncoding)
		}
	}
	return ErrEtcdCompareFailed
}

func (b *EtcdAtomBackend) validateEtcdAtomIndexAndHistory(ctx context.Context, atom domain.Atom, minimumCount int64) error {
	if atom.Metadata.ID == "" || atom.Metadata.Generation < 1 || atom.Metadata.ResourceVersion < 1 || atom.Metadata.Namespace != atom.Spec.Namespace || atom.Metadata.Name != atom.Spec.Name {
		return fmt.Errorf("%w: atom identity or version is inconsistent", errInvalidEtcdEncoding)
	}
	nameKey, err := etcdKey("atom-names", atom.Metadata.Namespace, atom.Metadata.Name)
	if err != nil {
		return err
	}
	nameData, _, exists, err := b.store.Get(ctx, nameKey)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("%w: current atom name index is missing", errInvalidEtcdEncoding)
	}
	var nameIndex etcdAtomNameIndex
	if err := decodeEtcdValue(nameData, "atom_name_index", &nameIndex); err != nil {
		return err
	}
	if nameIndex.AtomID != atom.Metadata.ID {
		return fmt.Errorf("%w: current atom name index points to another atom", errInvalidEtcdEncoding)
	}
	counterKey, err := etcdKey("revision-counters", atom.Metadata.ID)
	if err != nil {
		return err
	}
	counterData, _, exists, err := b.store.Get(ctx, counterKey)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("%w: revision counter is missing", errInvalidEtcdEncoding)
	}
	var counter etcdRevisionCounter
	if err := decodeEtcdValue(counterData, "revision_counter", &counter); err != nil {
		return err
	}
	maxInt := int64(^uint64(0) >> 1)
	if counter.Count < 1 || counter.InitialGeneration < 1 || counter.Count < minimumCount || counter.Count-1 > maxInt-counter.InitialGeneration {
		return fmt.Errorf("%w: revision counter is invalid", errInvalidEtcdEncoding)
	}
	expectedGeneration := counter.InitialGeneration + counter.Count - 1
	if atom.Metadata.Generation != expectedGeneration {
		return fmt.Errorf("%w: current generation does not match revision counter", errInvalidEtcdEncoding)
	}
	latestRevision, err := b.GetRevision(ctx, atom.Metadata.ID, counter.Count)
	if err != nil {
		return fmt.Errorf("validate latest revision: %w", err)
	}
	if latestRevision.ID == "" || latestRevision.CreatedAt.IsZero() {
		return fmt.Errorf("%w: latest revision is incomplete", errInvalidEtcdEncoding)
	}
	latestAuditKey, err := etcdAuditKey(atom.Metadata.ID, counter.Count)
	if err != nil {
		return err
	}
	latestAuditData, _, exists, err := b.store.Get(ctx, latestAuditKey)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("%w: latest revision audit is missing", errInvalidEtcdEncoding)
	}
	var latestAudit AuditEvent
	if err := decodeEtcdValue(latestAuditData, "audit_event", &latestAudit); err != nil {
		return err
	}
	if latestAudit.AtomID != atom.Metadata.ID || latestAudit.Revision != counter.Count || latestAudit.Generation != atom.Metadata.Generation || latestAudit.ResourceVersion > atom.Metadata.ResourceVersion || latestAudit.ActorID == "" || !validAuditAction(latestAudit.Action) {
		return fmt.Errorf("%w: latest revision audit does not match current atom", errInvalidEtcdEncoding)
	}
	return nil
}

func etcdRevisionKey(atomID string, number int64) (string, error) {
	if number <= 0 {
		return "", fmt.Errorf("%w: revision number must be positive", ErrInvalid)
	}
	return etcdKey("revisions", atomID, strconv.FormatInt(number, 10))
}

func etcdAuditKey(atomID string, number int64) (string, error) {
	if number <= 0 {
		return "", fmt.Errorf("%w: audit revision must be positive", ErrInvalid)
	}
	return etcdKey("audit-events", atomID, strconv.FormatInt(number, 10))
}
