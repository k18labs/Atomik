package state

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
)

const etcdRecoveryFenceKind = "recovery_fence"

type EtcdRecoveryFence struct {
	Version             int       `json:"version"`
	State               string    `json:"state"`
	RecoveryID          string    `json:"recovery_id"`
	SourceClusterID     string    `json:"source_cluster_id"`
	RestoredClusterID   string    `json:"restored_cluster_id"`
	SnapshotDigest      string    `json:"snapshot_digest"`
	CreatedAt           time.Time `json:"created_at"`
	ClearedAt           time.Time `json:"cleared_at,omitempty"`
	CredentialsRotated  bool      `json:"credentials_rotated,omitempty"`
	WorkloadsReconciled bool      `json:"workloads_reconciled,omitempty"`
}

func etcdRecoveryFenceKey() string { return etcdKeyPrefix + "recovery-control/ZmVuY2U" }

func formatEtcdClusterID(clusterID uint64) string {
	return strconv.FormatUint(clusterID, 16)
}

func validateEtcdRecoveryFenceRecord(f EtcdRecoveryFence) error {
	digest := strings.TrimPrefix(f.SnapshotDigest, "sha256:")
	_, digestErr := hex.DecodeString(digest)
	if f.Version != 1 || (f.State != "fenced" && f.State != "cleared") || strings.TrimSpace(f.RecoveryID) == "" || strings.TrimSpace(f.SourceClusterID) == "" || strings.TrimSpace(f.RestoredClusterID) == "" || f.SourceClusterID == f.RestoredClusterID || len(digest) != 64 || digestErr != nil || f.CreatedAt.IsZero() {
		return ErrEtcdRecoveryFenceInvalid
	}
	if f.State == "fenced" && (f.CredentialsRotated || f.WorkloadsReconciled || !f.ClearedAt.IsZero()) {
		return ErrEtcdRecoveryFenceInvalid
	}
	if f.State == "cleared" && (!f.CredentialsRotated || !f.WorkloadsReconciled || f.ClearedAt.IsZero()) {
		return ErrEtcdRecoveryFenceInvalid
	}
	return nil
}

func decodeEtcdRecoveryFence(raw []byte) (EtcdRecoveryFence, error) {
	var fence EtcdRecoveryFence
	if err := decodeEtcdValue(raw, etcdRecoveryFenceKind, &fence); err != nil {
		return fence, fmt.Errorf("%w: %v", ErrEtcdRecoveryFenceInvalid, err)
	}
	if err := validateEtcdRecoveryFenceRecord(fence); err != nil {
		return fence, err
	}
	return fence, nil
}

func checkEtcdRecoveryFence(raw []byte, exists bool) error {
	if !exists {
		return nil
	}
	fence, err := decodeEtcdRecoveryFence(raw)
	if err != nil {
		return err
	}
	if fence.State == "fenced" {
		return ErrEtcdRecoveryFenceActive
	}
	return nil
}

func etcdRecoveryFenceCompare(exists bool, modRevision int64) (clientv3.Cmp, error) {
	key := etcdRecoveryFenceKey()
	if !exists {
		return clientv3.Compare(clientv3.Version(key), "=", 0), nil
	}
	if modRevision <= 0 {
		return clientv3.Cmp{}, ErrEtcdRecoveryFenceInvalid
	}
	return clientv3.Compare(clientv3.ModRevision(key), "=", modRevision), nil
}

// InstallEtcdRecoveryFence blocks all ordinary EtcdStore state reads and
// writes until AcknowledgeEtcdRecovery records both required operator checks.
// It is intended for an operator tool after restoring and starting a new Etcd
// cluster, before any Atomik process is started.
func (s *EtcdStore) InstallEtcdRecoveryFence(ctx context.Context, fence EtcdRecoveryFence) error {
	if s == nil || s.client == nil || ctx == nil {
		return fmt.Errorf("%w: EtcdStore and context are required", ErrInvalid)
	}
	fence.Version, fence.State = 1, "fenced"
	fence.ClearedAt = time.Time{}
	fence.CredentialsRotated, fence.WorkloadsReconciled = false, false
	key := etcdRecoveryFenceKey()
	markerKey := etcdMigrationMarkerKey()
	for attempts := 0; attempts < 3; attempts++ {
		response, err := s.client.Txn(ctx).Then(clientv3.OpGet(markerKey), clientv3.OpGet(key)).Commit()
		if err != nil {
			return fmt.Errorf("read migration marker and recovery fence: %w", err)
		}
		if !response.Succeeded || len(response.Responses) != 2 {
			return fmt.Errorf("%w: invalid recovery control read", errInvalidEtcdEncoding)
		}
		if err := s.pinnedClusterID(response.Header.ClusterId); err != nil {
			return err
		}
		markerRange := response.Responses[0].GetResponseRange()
		fenceRange := response.Responses[1].GetResponseRange()
		if markerRange == nil || fenceRange == nil || len(markerRange.Kvs) > 1 || len(fenceRange.Kvs) > 1 {
			return fmt.Errorf("%w: invalid recovery control records", errInvalidEtcdEncoding)
		}
		if len(markerRange.Kvs) != 1 {
			return ErrEtcdMigrationStateInvalid
		}
		marker, err := decodeEtcdMigrationMarker(markerRange.Kvs[0].Value)
		if err != nil {
			return err
		}
		if marker.State != "ready" {
			return ErrEtcdMigrationInProgress
		}
		if marker.ClusterID == s.clusterID {
			return fmt.Errorf("%w: recovery fencing requires a restored Etcd cluster identity", ErrEtcdRecoveryFenceInvalid)
		}
		sourceID, restoredID := formatEtcdClusterID(marker.ClusterID), formatEtcdClusterID(s.clusterID)
		if fence.SourceClusterID != "" && fence.SourceClusterID != sourceID {
			return fmt.Errorf("%w: supplied source cluster ID does not match imported state", ErrEtcdRecoveryFenceInvalid)
		}
		if fence.RestoredClusterID != "" && fence.RestoredClusterID != restoredID {
			return fmt.Errorf("%w: supplied restored cluster ID does not match the live Etcd cluster", ErrEtcdRecoveryFenceInvalid)
		}
		fence.SourceClusterID, fence.RestoredClusterID = sourceID, restoredID
		if err := validateEtcdRecoveryFenceRecord(fence); err != nil {
			return err
		}
		encoded, err := encodeEtcdValue(etcdRecoveryFenceKind, fence)
		if err != nil {
			return err
		}
		fenceExists := len(fenceRange.Kvs) == 1
		var compare clientv3.Cmp
		if fenceExists {
			current, decodeErr := decodeEtcdRecoveryFence(fenceRange.Kvs[0].Value)
			if decodeErr != nil {
				return decodeErr
			}
			if current.RecoveryID == fence.RecoveryID && current.State == "fenced" && current.SourceClusterID == fence.SourceClusterID && current.RestoredClusterID == fence.RestoredClusterID && current.SnapshotDigest == fence.SnapshotDigest {
				return nil
			}
			if current.State != "cleared" {
				return ErrEtcdRecoveryFenceActive
			}
			compare, err = etcdRecoveryFenceCompare(true, fenceRange.Kvs[0].ModRevision)
		} else {
			compare, err = etcdRecoveryFenceCompare(false, 0)
		}
		if err != nil {
			return err
		}
		markerCompare := clientv3.Compare(clientv3.ModRevision(markerKey), "=", markerRange.Kvs[0].ModRevision)
		result, err := s.client.Txn(ctx).If(markerCompare, compare).Then(clientv3.OpPut(key, string(encoded))).Commit()
		if err != nil {
			return fmt.Errorf("install recovery fence result may be uncertain; reconcile recovery ID %q: %w", fence.RecoveryID, err)
		}
		if err := s.pinnedClusterID(result.Header.ClusterId); err != nil {
			return err
		}
		if result.Succeeded {
			return nil
		}
	}
	return errors.Join(ErrEtcdCompareFailed, ErrEtcdRecoveryFenceActive)
}

// VerifyEtcdRecoveryFence performs a linearizable operator probe of the
// control record without going through ordinary reads, which must be blocked
// while the fence is active. It is used by the restore CLI to verify that the
// just-installed recovery ID is the active fence.
func (s *EtcdStore) VerifyEtcdRecoveryFence(ctx context.Context, recoveryID string) error {
	if s == nil || s.client == nil || ctx == nil || strings.TrimSpace(recoveryID) == "" {
		return fmt.Errorf("%w: EtcdStore, context, and recovery ID are required", ErrInvalid)
	}
	response, err := s.client.Get(ctx, etcdRecoveryFenceKey())
	if err != nil {
		return fmt.Errorf("read recovery fence probe: %w", err)
	}
	if err := s.pinnedClusterID(response.Header.ClusterId); err != nil {
		return err
	}
	if len(response.Kvs) != 1 {
		return fmt.Errorf("%w: recovery fence is missing", ErrEtcdRecoveryFenceInvalid)
	}
	fence, err := decodeEtcdRecoveryFence(response.Kvs[0].Value)
	if err != nil {
		return err
	}
	if fence.State != "fenced" || fence.RecoveryID != recoveryID {
		return fmt.Errorf("%w: expected recovery ID is not actively fenced", ErrEtcdRecoveryFenceInvalid)
	}
	return nil
}

// AcknowledgeEtcdRecovery removes the execution block only when the operator
// explicitly confirms credential rotation and old-workload reconciliation.
// Lease expiry or a cleared assignment record is not accepted as proof.
func (s *EtcdStore) AcknowledgeEtcdRecovery(ctx context.Context, recoveryID string, credentialsRotated, workloadsReconciled bool) error {
	if s == nil || s.client == nil || ctx == nil {
		return fmt.Errorf("%w: EtcdStore and context are required", ErrInvalid)
	}
	if strings.TrimSpace(recoveryID) == "" || !credentialsRotated || !workloadsReconciled {
		return fmt.Errorf("%w: recovery approval requires the exact recovery ID, rotated credentials, and reconciled old workloads", ErrInvalid)
	}
	key := etcdRecoveryFenceKey()
	markerKey := etcdMigrationMarkerKey()
	response, err := s.client.Txn(ctx).Then(clientv3.OpGet(markerKey), clientv3.OpGet(key)).Commit()
	if err != nil {
		return fmt.Errorf("read migration marker and recovery fence: %w", err)
	}
	if !response.Succeeded || len(response.Responses) != 2 || response.Responses[0].GetResponseRange() == nil || response.Responses[1].GetResponseRange() == nil {
		return fmt.Errorf("%w: invalid recovery control read", errInvalidEtcdEncoding)
	}
	if err := s.pinnedClusterID(response.Header.ClusterId); err != nil {
		return err
	}
	markerRange, fenceRange := response.Responses[0].GetResponseRange(), response.Responses[1].GetResponseRange()
	if len(markerRange.Kvs) != 1 || len(fenceRange.Kvs) != 1 {
		return fmt.Errorf("%w: no active recovery fence", ErrEtcdRecoveryFenceInvalid)
	}
	marker, err := decodeEtcdMigrationMarker(markerRange.Kvs[0].Value)
	if err != nil {
		return err
	}
	fence, err := decodeEtcdRecoveryFence(fenceRange.Kvs[0].Value)
	if err != nil {
		return err
	}
	if fence.RecoveryID != recoveryID {
		return fmt.Errorf("%w: recovery ID does not match active fence", ErrEtcdRecoveryFenceInvalid)
	}
	if fence.State == "cleared" {
		if marker.ClusterID != s.clusterID || fence.RestoredClusterID != formatEtcdClusterID(s.clusterID) {
			return ErrEtcdClusterIdentityMismatch
		}
		return nil
	}
	if marker.State != "ready" || marker.ClusterID == 0 || fence.SourceClusterID != formatEtcdClusterID(marker.ClusterID) || fence.RestoredClusterID != formatEtcdClusterID(s.clusterID) {
		return ErrEtcdClusterIdentityMismatch
	}
	marker.ClusterID = s.clusterID
	fence.State, fence.CredentialsRotated, fence.WorkloadsReconciled = "cleared", true, true
	fence.ClearedAt = time.Now().UTC()
	if err := validateEtcdRecoveryFenceRecord(fence); err != nil {
		return err
	}
	encoded, err := encodeEtcdValue(etcdRecoveryFenceKind, fence)
	if err != nil {
		return err
	}
	encodedMarker, err := encodeEtcdValue(etcdMigrationMarkerKind, marker)
	if err != nil {
		return err
	}
	markerCompare := clientv3.Compare(clientv3.ModRevision(markerKey), "=", markerRange.Kvs[0].ModRevision)
	fenceCompare := clientv3.Compare(clientv3.ModRevision(key), "=", fenceRange.Kvs[0].ModRevision)
	result, err := s.client.Txn(ctx).If(markerCompare, fenceCompare).Then(clientv3.OpPut(markerKey, string(encodedMarker)), clientv3.OpPut(key, string(encoded))).Commit()
	if err != nil {
		return fmt.Errorf("clear recovery fence result may be uncertain; reconcile recovery ID %q: %w", recoveryID, err)
	}
	if !result.Succeeded {
		return ErrEtcdCompareFailed
	}
	if err := s.pinnedClusterID(result.Header.ClusterId); err != nil {
		return err
	}
	return nil
}
