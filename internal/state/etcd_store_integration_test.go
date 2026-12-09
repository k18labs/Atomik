//go:build etcdintegration

package state

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	clientv3 "go.etcd.io/etcd/client/v3"
)

const (
	etcdIntegrationEndpointsEnv  = "ATOMIK_ETCD_INTEGRATION_ENDPOINTS"
	etcdIntegrationCAEnv         = "ATOMIK_ETCD_INTEGRATION_CA"
	etcdIntegrationCertEnv       = "ATOMIK_ETCD_INTEGRATION_CERT"
	etcdIntegrationKeyEnv        = "ATOMIK_ETCD_INTEGRATION_KEY"
	etcdIntegrationQuorumLossEnv = "ATOMIK_ETCD_INTEGRATION_QUORUM_LOSS"
)

func TestEtcdStoreRealQuorum(t *testing.T) {
	options := etcdIntegrationOptions(t)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	t.Run("TLS validation and mutual authentication", func(t *testing.T) {
		invalid := options
		invalid.TLS = nil
		if _, err := OpenEtcd(ctx, invalid); !errors.Is(err, ErrInvalid) {
			t.Fatalf("OpenEtcd without TLS = %v, want ErrInvalid", err)
		}

		invalid = options
		invalid.Endpoints = []string{"http://localhost:2379"}
		if _, err := OpenEtcd(ctx, invalid); !errors.Is(err, ErrInvalid) {
			t.Fatalf("OpenEtcd with a non-TLS endpoint = %v, want ErrInvalid", err)
		}

		invalid = options
		invalid.TLS = options.TLS.Clone()
		invalid.TLS.InsecureSkipVerify = true
		if _, err := OpenEtcd(ctx, invalid); !errors.Is(err, ErrInvalid) {
			t.Fatalf("OpenEtcd with certificate verification disabled = %v, want ErrInvalid", err)
		}

		invalid = options
		invalid.TLS = options.TLS.Clone()
		invalid.TLS.Certificates = nil
		invalid.TLS.GetClientCertificate = nil
		if _, err := OpenEtcd(ctx, invalid); !errors.Is(err, ErrInvalid) {
			t.Fatalf("OpenEtcd without a client certificate = %v, want ErrInvalid", err)
		}

		invalid = options
		invalid.TLS = options.TLS.Clone()
		invalid.TLS.MinVersion = tls.VersionTLS11
		if _, err := OpenEtcd(ctx, invalid); !errors.Is(err, ErrInvalid) {
			t.Fatalf("OpenEtcd with TLS below 1.2 = %v, want ErrInvalid", err)
		}

		invalid = options
		invalid.TLS = options.TLS.Clone()
		invalid.TLS.RootCAs = x509.NewCertPool()
		badRootCtx, badRootCancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer badRootCancel()
		if badRootStore, err := OpenEtcd(badRootCtx, invalid); err == nil {
			_ = badRootStore.Close()
			t.Fatal("OpenEtcd accepted an etcd server certificate from an untrusted CA")
		}

		invalid = options
		invalid.TLS = options.TLS.Clone()
		invalid.TLS.Certificates = []tls.Certificate{etcdUntrustedClientCertificate(t)}
		badClientCtx, badClientCancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer badClientCancel()
		if badClientStore, err := OpenEtcd(badClientCtx, invalid); err == nil {
			_ = badClientStore.Close()
			t.Fatal("OpenEtcd accepted a client certificate not issued by the fixture CA")
		}
	})

	store, err := OpenEtcd(ctx, options)
	if err != nil {
		t.Fatalf("OpenEtcd against the fixture quorum: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.Ping(ctx); err != nil {
		t.Fatalf("linearizable Ping: %v", err)
	}
	if err := store.VerifyOperationalReadiness(ctx); !errors.Is(err, ErrEtcdMigrationStateInvalid) {
		t.Fatalf("operational readiness without imported state = %v, want missing ready marker", err)
	}
	members, err := store.client.MemberList(ctx)
	if err != nil {
		t.Fatalf("read etcd member list: %v", err)
	}
	if len(members.Members) < 3 {
		t.Fatalf("fixture reports %d etcd members; a real quorum test needs at least 3", len(members.Members))
	}

	t.Run("migration readiness fences normal reads and writes", func(t *testing.T) {
		collection := etcdIntegrationCollection(t)
		key, err := etcdKey(collection, "guarded")
		if err != nil {
			t.Fatal(err)
		}
		markerKey := etcdMigrationMarkerKey()
		started, err := store.migrationSetMarker(ctx, 0, false, etcdMigrationMarker{Version: 1, State: "importing"})
		if err != nil || !started {
			t.Fatalf("enter importing succeeded=%v err=%v", started, err)
		}
		defer func() {
			_, currentRevision, exists, getErr := store.migrationGet(context.Background(), markerKey)
			if getErr == nil && exists {
				_, _ = store.migrationTransact(context.Background(), EtcdTransaction{If: []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(markerKey), "=", currentRevision)}, Then: []EtcdMutation{{Key: markerKey, Delete: true}}})
			}
		}()
		_, importingRevision, exists, err := store.migrationGet(ctx, markerKey)
		if err != nil || !exists {
			t.Fatalf("read importer marker exists=%v err=%v", exists, err)
		}
		if err := store.VerifyOperationalReadiness(ctx); !errors.Is(err, ErrEtcdMigrationInProgress) {
			t.Fatalf("operational readiness while importing = %v, want migration in progress", err)
		}
		if _, _, _, err := store.Get(ctx, key); !errors.Is(err, ErrEtcdMigrationInProgress) {
			t.Fatalf("Get while importing err=%v", err)
		}
		if _, _, err := store.GetMany(ctx, key); !errors.Is(err, ErrEtcdMigrationInProgress) {
			t.Fatalf("GetMany while importing err=%v", err)
		}
		if _, _, _, err := store.List(ctx, etcdKeyPrefix+"migration-test/", "", 0, 1); !errors.Is(err, ErrEtcdMigrationInProgress) {
			t.Fatalf("List while importing err=%v", err)
		}
		if _, err := store.Transact(ctx, EtcdTransaction{If: []clientv3.Cmp{clientv3.Compare(clientv3.Version(key), "=", 0)}, Then: []EtcdMutation{{Key: key, Value: []byte("blocked")}}}); !errors.Is(err, ErrEtcdMigrationInProgress) {
			t.Fatalf("Transact while importing err=%v", err)
		}
		ready := etcdMigrationMarker{Version: 1, State: "ready", ClusterID: store.clusterID}
		updated, err := store.migrationSetMarker(ctx, importingRevision, true, ready)
		if err != nil || !updated {
			t.Fatalf("leave importing succeeded=%v err=%v", updated, err)
		}
		if err := store.VerifyOperationalReadiness(ctx); err != nil {
			t.Fatalf("operational readiness after import: %v", err)
		}
		if _, _, exists, err := store.Get(ctx, key); err != nil || exists {
			t.Fatalf("Get once ready exists=%v err=%v", exists, err)
		}
		if ok, err := store.Transact(ctx, EtcdTransaction{If: []clientv3.Cmp{clientv3.Compare(clientv3.Version(key), "=", 0)}, Then: []EtcdMutation{{Key: key, Value: []byte("ready")}}}); err != nil || !ok {
			t.Fatalf("normal write after ready succeeded=%v err=%v", ok, err)
		}
		// A transaction holding the previous implicit-ready compare cannot commit
		// after the maintenance marker changes.
		readyBytes, readyRevision, readyExists, err := store.migrationGet(ctx, markerKey)
		if err != nil || !readyExists {
			t.Fatalf("read ready marker exists=%v err=%v", readyExists, err)
		}
		staleReady, err := migrationReadyCompare(readyBytes, true, readyRevision, store.clusterID)
		if err != nil {
			t.Fatal(err)
		}
		prefix, err := etcdCollectionPrefix(collection)
		if err != nil {
			t.Fatal(err)
		}
		_, oldListRevision, _, err := store.List(ctx, prefix, "", 0, 1)
		if err != nil {
			t.Fatalf("capture old list revision: %v", err)
		}
		if _, err := store.migrationSetMarker(ctx, readyRevision, true, etcdMigrationMarker{Version: 1, State: "importing"}); err != nil {
			t.Fatal(err)
		}
		_, importingRevision2, _, err := store.migrationGet(ctx, markerKey)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.migrationSetMarker(ctx, importingRevision2, true, ready); err != nil {
			t.Fatal(err)
		}
		if ok, err := store.migrationSetMarker(ctx, readyRevision, true, etcdMigrationMarker{Version: 1, State: "importing"}); ok || !errors.Is(err, ErrEtcdCompareFailed) {
			t.Fatalf("stale importer marker transition succeeded=%v err=%v", ok, err)
		}
		if ok, err := store.migrationTransact(ctx, EtcdTransaction{If: []clientv3.Cmp{staleReady, clientv3.Compare(clientv3.Version(key), "=", 0)}, Then: []EtcdMutation{{Key: key, Value: []byte("should-not-write")}}}); ok || !errors.Is(err, ErrEtcdCompareFailed) {
			t.Fatalf("stale ready→importing→ready guard succeeded=%v err=%v", ok, err)
		}
		_, readyRevision2, _, err := store.migrationGet(ctx, markerKey)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.migrationSetMarker(ctx, readyRevision2, true, etcdMigrationMarker{Version: 1, State: "importing"}); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := store.List(ctx, prefix, "", oldListRevision, 1); !errors.Is(err, ErrEtcdMigrationInProgress) {
			t.Fatalf("historical List while currently importing err=%v", err)
		}
		_, importingRevisionAgain, _, err := store.migrationGet(ctx, markerKey)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = store.migrationTransact(ctx, EtcdTransaction{If: []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(markerKey), "=", importingRevisionAgain)}, Then: []EtcdMutation{{Key: markerKey, Delete: true}}})
		if value, _, _, err := store.migrationGet(ctx, key); err != nil || string(value) != "ready" {
			t.Fatalf("stale guard changed data to %q err=%v", value, err)
		}
		if _, _, _, err := store.Get(ctx, key); !errors.Is(err, ErrEtcdMigrationStateInvalid) {
			t.Fatalf("Get after ready marker deletion err=%v, want invalid migration state", err)
		}
		if _, _, err := store.GetMany(ctx, key); !errors.Is(err, ErrEtcdMigrationStateInvalid) {
			t.Fatalf("GetMany after ready marker deletion err=%v, want invalid migration state", err)
		}
		if _, _, _, err := store.List(ctx, prefix, "", 0, 1); !errors.Is(err, ErrEtcdMigrationStateInvalid) {
			t.Fatalf("List after ready marker deletion err=%v, want invalid migration state", err)
		}
		if ok, err := store.Transact(ctx, EtcdTransaction{If: []clientv3.Cmp{clientv3.Compare(clientv3.Version(key), "=", 0)}, Then: []EtcdMutation{{Key: key, Value: []byte("must-not-write-without-marker")}}}); ok || !errors.Is(err, ErrEtcdMigrationStateInvalid) {
			t.Fatalf("Transact after ready marker deletion succeeded=%v err=%v, want invalid migration state", ok, err)
		}
		etcdIntegrationCleanup(t, ctx, store, []string{key})
	})

	t.Run("SQLite snapshot imports atomically before readiness", func(t *testing.T) {
		source, _ := openTestStore(t)
		atom, err := source.CreateAtomAudited(ctx, "migration-source-admin", testAtom("real-quorum-import"))
		if err != nil {
			t.Fatal(err)
		}
		snapshot, err := source.ExportMigrationSnapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.ImportMigrationSnapshot(ctx, snapshot); err != nil {
			t.Fatalf("ImportMigrationSnapshot: %v", err)
		}
		imported, err := NewEtcdAtomBackend(store)
		if err != nil {
			t.Fatal(err)
		}
		got, err := imported.GetAtom(ctx, atom.Metadata.ID)
		if err != nil || got.Metadata.ID != atom.Metadata.ID || got.Spec.Name != atom.Spec.Name {
			t.Fatalf("imported atom=%#v err=%v", got, err)
		}
		byName, err := imported.GetAtomByName(ctx, atom.Metadata.Namespace, atom.Spec.Name)
		if err != nil || byName.Metadata.ID != atom.Metadata.ID {
			t.Fatalf("imported atom by name=%#v err=%v", byName, err)
		}
		if _, err := imported.GetRevision(ctx, atom.Metadata.ID, 1); err != nil {
			t.Fatalf("imported revision: %v", err)
		}
		audits, err := imported.ListAuditEvents(ctx, atom.Metadata.ID, 10, 0)
		if err != nil || len(audits) != 1 {
			t.Fatalf("imported audit rows=%#v err=%v", audits, err)
		}
		// The shared quorum fixture's later conformance group expects its active
		// atom namespace to be isolated. Keep the source-only sidecars and marker
		// as an import record, and remove this active source atom after verifying it.
		etcdIntegrationCleanup(t, ctx, store, etcdAtomConformanceCleanupKeys([]domain.Atom{atom}))
		backendName, err := newID()
		if err != nil {
			t.Fatal(err)
		}
		created := runAtomRevisionAuditConformance(t, imported, "after-import-"+backendName)
		etcdIntegrationCleanup(t, ctx, store, etcdAtomConformanceCleanupKeys(created))
	})

	t.Run("atom revision backend conformance", func(t *testing.T) {
		backend, err := NewEtcdAtomBackend(store)
		if err != nil {
			t.Fatal(err)
		}
		nameID, err := newID()
		if err != nil {
			t.Fatal(err)
		}
		atoms := runAtomRevisionAuditConformance(t, backend, "backend-contract-"+nameID)
		etcdIntegrationCleanup(t, ctx, store, etcdAtomConformanceCleanupKeys(atoms))
		concurrentID, err := newID()
		if err != nil {
			t.Fatal(err)
		}
		concurrent := runConcurrentSpecUpdateConformance(t, backend, "backend-concurrent-"+concurrentID)
		etcdIntegrationCleanup(t, ctx, store, etcdAtomConformanceCleanupKeys([]domain.Atom{concurrent}))
	})

	t.Run("node admin backend conformance", func(t *testing.T) {
		runEtcdNodeAdminBackendConformance(t, store, ctx)
	})

	t.Run("policy decision backend conformance", func(t *testing.T) {
		runEtcdPolicyDecisionBackendConformance(t, store)
	})

	t.Run("controller backend conformance", func(t *testing.T) {
		runEtcdControllerBackendConformance(t, store)
	})

	t.Run("agent recovery decision backend conformance", func(t *testing.T) {
		runEtcdAgentRecoveryDecisionBackendConformance(t, store)
	})

	t.Run("assignment reservation backend conformance", func(t *testing.T) {
		runEtcdAssignmentBackendConformance(t, store, ctx)
	})

	t.Run("assignment lifecycle backend conformance", func(t *testing.T) {
		runEtcdAssignmentLifecycleConformance(t, store, ctx)
	})

	t.Run("linearizable get and snapshot pagination", func(t *testing.T) {
		collection := etcdIntegrationCollection(t)
		prefix, err := etcdCollectionPrefix(collection)
		if err != nil {
			t.Fatal(err)
		}
		keys := make([]string, 0, 7)
		for i := 0; i < 6; i++ {
			key, err := etcdKey(collection, fmt.Sprintf("item-%02d", i))
			if err != nil {
				t.Fatal(err)
			}
			keys = append(keys, key)
			etcdIntegrationPut(t, ctx, store, key, []byte(fmt.Sprintf("value-%02d", i)))
		}
		t.Cleanup(func() { etcdIntegrationCleanup(t, ctx, store, keys) })

		firstPage, revision, more, err := store.List(ctx, prefix, "", 0, 2)
		if err != nil || len(firstPage) != 2 || !more || revision <= 0 {
			t.Fatalf("first page=%#v revision=%d more=%v err=%v", firstPage, revision, more, err)
		}
		startAfter := firstPage[len(firstPage)-1].Key

		lateKey, err := etcdKey(collection, "late-item")
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, lateKey)
		etcdIntegrationPut(t, ctx, store, lateKey, []byte("outside-snapshot"))

		all := append([]EtcdKV(nil), firstPage...)
		for page := 0; page < 4 && more; page++ {
			items, pageRevision, pageMore, listErr := store.List(ctx, prefix, startAfter, revision, 2)
			if listErr != nil {
				t.Fatalf("next page: %v", listErr)
			}
			if pageRevision != revision {
				t.Fatalf("snapshot revision changed from %d to %d", revision, pageRevision)
			}
			if len(items) == 0 {
				t.Fatal("pagination reported more items but returned an empty page")
			}
			all = append(all, items...)
			startAfter = items[len(items)-1].Key
			more = pageMore
		}
		if more {
			t.Fatal("pagination did not finish within the bounded test pages")
		}
		if len(all) != 6 {
			t.Fatalf("snapshot returned %d entries, want 6 (late write must not appear)", len(all))
		}
		gotKeys := make([]string, len(all))
		for i := range all {
			gotKeys[i] = all[i].Key
			if i > 0 && all[i-1].Key >= all[i].Key {
				t.Fatalf("page keys are not strictly ordered: %q then %q", all[i-1].Key, all[i].Key)
			}
		}
		sort.Strings(keys[:6])
		if strings.Join(gotKeys, "\n") != strings.Join(keys[:6], "\n") {
			t.Fatalf("snapshot keys=%q, want %q", gotKeys, keys[:6])
		}
		value, _, exists, err := store.Get(ctx, firstPage[0].Key)
		if err != nil || !exists || string(value) != string(firstPage[0].Value) {
			t.Fatalf("linearizable Get value=%q exists=%v err=%v", value, exists, err)
		}
		missingKey, err := etcdKey(collection, "missing")
		if err != nil {
			t.Fatal(err)
		}
		if _, _, exists, err := store.Get(ctx, missingKey); err != nil || exists {
			t.Fatalf("linearizable Get missing exists=%v err=%v", exists, err)
		}
	})

	t.Run("guarded CAS and atomic compare failures", func(t *testing.T) {
		collection := etcdIntegrationCollection(t)
		keyA, err := etcdKey(collection, "a")
		if err != nil {
			t.Fatal(err)
		}
		keyB, err := etcdKey(collection, "b")
		if err != nil {
			t.Fatal(err)
		}
		keys := []string{keyA, keyB}
		defer etcdIntegrationCleanup(t, ctx, store, keys)

		succeeded, err := store.Transact(ctx, EtcdTransaction{
			If: []clientv3.Cmp{
				clientv3.Compare(clientv3.Version(keyA), "=", 0),
				clientv3.Compare(clientv3.Version(keyB), "=", 0),
			},
			Then: []EtcdMutation{{Key: keyA, Value: []byte("first")}, {Key: keyB, Value: []byte("second")}},
		})
		if err != nil || !succeeded {
			t.Fatalf("guarded multi-key create succeeded=%v err=%v", succeeded, err)
		}
		valueA, revisionA, exists, err := store.Get(ctx, keyA)
		if err != nil || !exists || string(valueA) != "first" {
			t.Fatalf("read key A value=%q exists=%v err=%v", valueA, exists, err)
		}
		valueB, _, exists, err := store.Get(ctx, keyB)
		if err != nil || !exists || string(valueB) != "second" {
			t.Fatalf("read key B value=%q exists=%v err=%v", valueB, exists, err)
		}

		succeeded, err = store.Transact(ctx, EtcdTransaction{
			If:   []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(keyA), "=", revisionA)},
			Then: []EtcdMutation{{Key: keyA, Value: []byte("updated")}},
		})
		if err != nil || !succeeded {
			t.Fatalf("guarded update succeeded=%v err=%v", succeeded, err)
		}
		succeeded, err = store.Transact(ctx, EtcdTransaction{
			If: []clientv3.Cmp{
				clientv3.Compare(clientv3.ModRevision(keyA), "=", revisionA),
				clientv3.Compare(clientv3.ModRevision(keyB), "=", 0),
			},
			Then: []EtcdMutation{{Key: keyA, Value: []byte("must-not-apply")}, {Key: keyB, Value: []byte("must-not-apply")}},
		})
		if succeeded || !errors.Is(err, ErrEtcdCompareFailed) {
			t.Fatalf("stale compare succeeded=%v err=%v, want ErrEtcdCompareFailed", succeeded, err)
		}
		valueA, _, _, err = store.Get(ctx, keyA)
		if err != nil || string(valueA) != "updated" {
			t.Fatalf("failed compare partially changed key A to %q, err=%v", valueA, err)
		}
		valueB, _, _, err = store.Get(ctx, keyB)
		if err != nil || string(valueB) != "second" {
			t.Fatalf("failed compare partially changed key B to %q, err=%v", valueB, err)
		}
	})

	t.Run("transaction operation and byte bounds", func(t *testing.T) {
		collection := etcdIntegrationCollection(t)
		keyA, err := etcdKey(collection, "a")
		if err != nil {
			t.Fatal(err)
		}
		keyB, err := etcdKey(collection, "b")
		if err != nil {
			t.Fatal(err)
		}
		keyC, err := etcdKey(collection, "c")
		if err != nil {
			t.Fatal(err)
		}
		boundedOps := &EtcdStore{client: store.client, clusterID: store.clusterID, maxTxnOps: 2, maxTxnBytes: options.MaxTxnBytes}
		_, err = boundedOps.Transact(ctx, EtcdTransaction{
			If:   []clientv3.Cmp{clientv3.Compare(clientv3.Version(keyA), "=", 0)},
			Then: []EtcdMutation{{Key: keyA, Value: []byte("a")}, {Key: keyB, Value: []byte("b")}},
		})
		if !errors.Is(err, ErrEtcdTxnTooLarge) {
			t.Fatalf("over-operation transaction error=%v, want ErrEtcdTxnTooLarge", err)
		}

		boundedBytes := &EtcdStore{client: store.client, clusterID: store.clusterID, maxTxnOps: 4, maxTxnBytes: 256}
		_, err = boundedBytes.Transact(ctx, EtcdTransaction{
			If:   []clientv3.Cmp{clientv3.Compare(clientv3.Version(keyC), "=", 0)},
			Then: []EtcdMutation{{Key: keyC, Value: make([]byte, 512)}},
		})
		if !errors.Is(err, ErrEtcdTxnTooLarge) {
			t.Fatalf("over-byte transaction error=%v, want ErrEtcdTxnTooLarge", err)
		}
		for _, key := range []string{keyA, keyB, keyC} {
			if _, _, exists, getErr := store.Get(ctx, key); getErr != nil || exists {
				t.Fatalf("rejected transaction wrote %q: exists=%v err=%v", key, exists, getErr)
			}
		}
	})

	t.Run("uncertain retry is reconciled with a linearizable read", func(t *testing.T) {
		collection := etcdIntegrationCollection(t)
		key, err := etcdKey(collection, "ambiguous")
		if err != nil {
			t.Fatal(err)
		}
		defer etcdIntegrationCleanup(t, ctx, store, []string{key})

		transaction := EtcdTransaction{
			If:   []clientv3.Cmp{clientv3.Compare(clientv3.Version(key), "=", 0)},
			Then: []EtcdMutation{{Key: key, Value: []byte("committed-on-first-attempt")}},
		}
		// Discard the first response to model a caller that cannot trust whether
		// it reached the caller. The fixture does not inject a transport drop;
		// it verifies the retry and reconciliation behavior after a commit.
		if _, err := store.Transact(ctx, transaction); err != nil {
			t.Fatalf("first transaction: %v", err)
		}
		if succeeded, err := store.Transact(ctx, transaction); succeeded || !errors.Is(err, ErrEtcdCompareFailed) {
			t.Fatalf("same-guard retry succeeded=%v err=%v, want compare failure", succeeded, err)
		}
		value, _, exists, err := store.Get(ctx, key)
		if err != nil || !exists || string(value) != "committed-on-first-attempt" {
			t.Fatalf("reconciled value=%q exists=%v err=%v", value, exists, err)
		}
	})

	t.Run("restore execution fence blocks state access until explicit recovery approval", func(t *testing.T) {
		markerRaw, markerRevision, markerExists, err := store.migrationGet(ctx, etcdMigrationMarkerKey())
		if err != nil || !markerExists {
			t.Fatalf("read ready marker before restore simulation exists=%v err=%v", markerExists, err)
		}
		marker, err := decodeEtcdMigrationMarker(markerRaw)
		if err != nil {
			t.Fatal(err)
		}
		sourceClusterID := store.clusterID ^ 1
		if sourceClusterID == 0 {
			sourceClusterID = 2
		}
		marker.ClusterID = sourceClusterID
		if changed, err := store.migrationSetMarker(ctx, markerRevision, true, marker); err != nil || !changed {
			t.Fatalf("simulate restored snapshot marker change changed=%v err=%v", changed, err)
		}
		if err := store.VerifyOperationalReadiness(ctx); !errors.Is(err, ErrEtcdClusterIdentityMismatch) {
			t.Fatalf("readiness on restored cluster before fence = %v, want identity mismatch", err)
		}
		fence := EtcdRecoveryFence{RecoveryID: "itest-recovery-" + etcdIntegrationCollection(t), SourceClusterID: formatEtcdClusterID(sourceClusterID), RestoredClusterID: formatEtcdClusterID(store.clusterID), SnapshotDigest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", CreatedAt: time.Now().UTC()}
		if err := store.InstallEtcdRecoveryFence(ctx, fence); err != nil {
			t.Fatalf("install recovery fence: %v", err)
		}
		if err := store.VerifyEtcdRecoveryFence(ctx, fence.RecoveryID); err != nil {
			t.Fatalf("verify CLI-style recovery fence probe: %v", err)
		}
		if err := store.VerifyOperationalReadiness(ctx); !errors.Is(err, ErrEtcdRecoveryFenceActive) {
			t.Fatalf("operational readiness while restore fenced = %v, want active fence", err)
		}
		defer func() { _ = store.AcknowledgeEtcdRecovery(context.Background(), fence.RecoveryID, true, true) }()
		if _, _, _, err := store.Get(ctx, "/atomik/v1/health"); !errors.Is(err, ErrEtcdRecoveryFenceActive) {
			t.Fatalf("Get while fenced=%v", err)
		}
		if _, _, err := store.GetMany(ctx, "/atomik/v1/health"); !errors.Is(err, ErrEtcdRecoveryFenceActive) {
			t.Fatalf("GetMany while fenced=%v", err)
		}
		fencePrefix, _ := etcdCollectionPrefix("recovery-fence-test")
		if _, _, _, err := store.List(ctx, fencePrefix, "", 0, 1); !errors.Is(err, ErrEtcdRecoveryFenceActive) {
			t.Fatalf("List while fenced=%v", err)
		}
		if _, err := store.Transact(ctx, EtcdTransaction{If: []clientv3.Cmp{clientv3.Compare(clientv3.Version("/atomik/v1/recovery-fence-write"), "=", 0)}, Then: []EtcdMutation{{Key: "/atomik/v1/recovery-fence-write", Value: []byte("blocked")}}}); !errors.Is(err, ErrEtcdRecoveryFenceActive) {
			t.Fatalf("Transact while fenced=%v", err)
		}
		if err := store.AcknowledgeEtcdRecovery(ctx, fence.RecoveryID, false, true); !errors.Is(err, ErrInvalid) {
			t.Fatalf("approval without credential rotation=%v", err)
		}
		if err := store.AcknowledgeEtcdRecovery(ctx, fence.RecoveryID, true, true); err != nil {
			t.Fatalf("explicit recovery acknowledgement: %v", err)
		}
		if err := store.VerifyOperationalReadiness(ctx); err != nil {
			t.Fatalf("operational readiness after recovery acknowledgement: %v", err)
		}
		if _, _, _, err := store.Get(ctx, "/atomik/v1/health"); err != nil {
			t.Fatalf("Get after recovery approval=%v", err)
		}
	})
	t.Run("linearizable operations fail closed without a quorum", func(t *testing.T) {
		if os.Getenv(etcdIntegrationQuorumLossEnv) != "1" {
			t.Skipf("set %s=1 to stop and restart two local fixture members", etcdIntegrationQuorumLossEnv)
		}

		// Register recovery before stopping members so every failure path restores
		// the fixture before the outer suite continues or exits.
		restored := false
		restore := func() error {
			restoreCtx, restoreCancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer restoreCancel()
			if err := etcdIntegrationCompose(restoreCtx, "up", "-d", "--wait", "--wait-timeout", "75", "etcd2", "etcd3"); err != nil {
				return fmt.Errorf("restart etcd quorum members: %w", err)
			}
			if err := store.Ping(restoreCtx); err != nil {
				return fmt.Errorf("linearizable ping after quorum recovery: %w", err)
			}
			return nil
		}
		t.Cleanup(func() {
			if restored {
				return
			}
			if err := restore(); err != nil {
				t.Errorf("restore fixture quorum during cleanup: %v", err)
			}
		})

		stopCtx, stopCancel := context.WithTimeout(context.Background(), 20*time.Second)
		stopErr := etcdIntegrationCompose(stopCtx, "stop", "-t", "1", "etcd2", "etcd3")
		stopCancel()
		if stopErr != nil {
			t.Fatalf("stop two etcd members: %v", stopErr)
		}

		collection := etcdIntegrationCollection(t)
		key, err := etcdKey(collection, "must-not-commit")
		if err != nil {
			t.Fatal(err)
		}
		readCtx, readCancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
		_, _, _, readErr := store.Get(readCtx, key)
		readCancel()
		if readErr == nil {
			t.Fatal("linearizable Get succeeded while two of three etcd members were stopped")
		}

		writeCtx, writeCancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
		succeeded, writeErr := store.Transact(writeCtx, EtcdTransaction{
			If:   []clientv3.Cmp{clientv3.Compare(clientv3.Version(key), "=", 0)},
			Then: []EtcdMutation{{Key: key, Value: []byte("must-not-commit-without-quorum")}},
		})
		writeCancel()
		if succeeded || writeErr == nil {
			t.Fatalf("write without quorum succeeded=%v err=%v; want a fail-closed error", succeeded, writeErr)
		}

		if err := restore(); err != nil {
			t.Fatalf("restore etcd quorum: %v", err)
		}
		restored = true
		afterRecoveryCtx, afterRecoveryCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer afterRecoveryCancel()
		value, _, exists, err := store.Get(afterRecoveryCtx, key)
		if err != nil || exists {
			t.Fatalf("after quorum recovery key exists=%v value=%q err=%v; failed write must not commit", exists, value, err)
		}
	})
}

func etcdIntegrationCompose(ctx context.Context, args ...string) error {
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		return errors.New("resolve integration test source path for Docker Compose fixture")
	}
	composeFile := filepath.Join(filepath.Dir(sourceFile), "..", "..", "testdata", "etcd", "docker-compose.yml")
	composeArgs := append([]string{"compose", "--project-name", "atomik-etcd-integration", "-f", composeFile}, args...)
	command := exec.CommandContext(ctx, "docker", composeArgs...)
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("docker %s: %w: %s", strings.Join(composeArgs, " "), err, strings.TrimSpace(string(output)))
	}
	return nil
}

func etcdIntegrationOptions(t *testing.T) EtcdOptions {
	t.Helper()
	endpointsRaw := strings.TrimSpace(os.Getenv(etcdIntegrationEndpointsEnv))
	caPath := strings.TrimSpace(os.Getenv(etcdIntegrationCAEnv))
	certPath := strings.TrimSpace(os.Getenv(etcdIntegrationCertEnv))
	keyPath := strings.TrimSpace(os.Getenv(etcdIntegrationKeyEnv))
	if endpointsRaw == "" && caPath == "" && certPath == "" && keyPath == "" {
		t.Skipf("set %s, %s, %s, and %s to run against a real etcd quorum", etcdIntegrationEndpointsEnv, etcdIntegrationCAEnv, etcdIntegrationCertEnv, etcdIntegrationKeyEnv)
	}
	if endpointsRaw == "" || caPath == "" || certPath == "" || keyPath == "" {
		t.Fatalf("all etcd integration settings must be set: %s, %s, %s, %s", etcdIntegrationEndpointsEnv, etcdIntegrationCAEnv, etcdIntegrationCertEnv, etcdIntegrationKeyEnv)
	}
	endpoints := strings.Split(endpointsRaw, ",")
	if len(endpoints) < 3 {
		t.Fatalf("%s must contain at least three endpoints for a real quorum test", etcdIntegrationEndpointsEnv)
	}
	for i := range endpoints {
		endpoints[i] = strings.TrimSpace(endpoints[i])
	}
	clientCertificate, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("load etcd integration client certificate: %v", err)
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatalf("read etcd integration CA: %v", err)
	}
	rootCAs := x509.NewCertPool()
	if !rootCAs.AppendCertsFromPEM(caPEM) {
		t.Fatalf("%s contains no usable CA certificate", etcdIntegrationCAEnv)
	}
	return EtcdOptions{
		Endpoints: endpoints,
		TLS: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			RootCAs:      rootCAs,
			Certificates: []tls.Certificate{clientCertificate},
		},
		DialTimeout: 5 * time.Second,
		MaxTxnOps:   32,
		MaxTxnBytes: 64 << 10,
	}
}

func etcdIntegrationCollection(t *testing.T) string {
	t.Helper()
	return fmt.Sprintf("itest-%d-%x", time.Now().UTC().UnixNano(), uint64(os.Getpid()))
}

func etcdIntegrationPut(t *testing.T, ctx context.Context, store *EtcdStore, key string, value []byte) {
	t.Helper()
	succeeded, err := store.Transact(ctx, EtcdTransaction{
		If:   []clientv3.Cmp{clientv3.Compare(clientv3.Version(key), "=", 0)},
		Then: []EtcdMutation{{Key: key, Value: value}},
	})
	if err != nil || !succeeded {
		t.Fatalf("create integration key %q: succeeded=%v err=%v", key, succeeded, err)
	}
}

func etcdIntegrationCleanup(t *testing.T, ctx context.Context, store *EtcdStore, keys []string) {
	t.Helper()
	for _, key := range keys {
		_, revision, exists, err := store.migrationGet(ctx, key)
		if err != nil || !exists {
			continue
		}
		_, _ = store.migrationTransact(ctx, EtcdTransaction{
			If:   []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(key), "=", revision)},
			Then: []EtcdMutation{{Key: key, Delete: true}},
		})
	}
}

func etcdUntrustedClientCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	certificate := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "untrusted-atomik-test-client"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(5 * time.Minute),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKey})
	clientCertificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return clientCertificate
}
