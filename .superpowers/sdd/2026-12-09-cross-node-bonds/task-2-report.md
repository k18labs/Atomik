# Task 2 report — Bond peer and endpoint persistence

## Scope

- Added a backend contract for authenticated, versioned node overlays; assignment-fenced ready endpoint records; and Bond-filtered network views.
- SQLite schema version 11 stores node overlays, endpoint records, and a global monotonically increasing Bond network view version. Overlay collision checks and endpoint changes run in transactions.
- Etcd stores versioned overlay and endpoint records. CAS operations compare enrolled node/certificate state, expected record versions, and the shared network version. Overlay allocation races are serialized through the shared network version key.
- Network views include only ready endpoints whose current assignment is running, whose Atom generation is current, whose service is an authorized Bond destination, whose node is approved, and whose address remains inside that node's overlay allocation. Peer data contains public keys only.
- SQLite migration snapshot export/validation now preserves and checks network metadata, overlays, and endpoints. Etcd migration import planning emits the corresponding typed records and source sidecars.
- The endpoint-view test seeds a stored Bond declaration only in its test helper after creating ordinary assignments. This keeps Task 2 focused on storage while preserving the existing distributed-execution admission boundary; Task 7 owns Bond-aware assignment/readiness policy.

## RED

```powershell
go test ./internal/state -run TestSQLiteBondOverlayBackendConformance -count=1
```

Exit code 1 before implementation: compile failures reported the missing `NodeOverlay` type and `Store.PublishNodeOverlay` method, as expected for the new contract. The first draft also exposed a test call using the wrong return shape for `ValidateOverlayNonOverlap`; corrected before implementation verification.

## GREEN

```powershell
go test ./internal/state -run 'TestSQLiteBond(Overlay|Endpoint)BackendConformance' -count=1
```

Passed. Covers certificate authorization, stale overlay and endpoint versions, idempotent retries, private CIDR rejection, overlap validation and concurrent claims, exact fencing-epoch withdrawal, and endpoint/peer authorization filtering.

```powershell
go test ./internal/state -count=1
```

Passed on the final rerun. One earlier run intermittently failed the existing `TestAssignmentAckUnknownLeaseExpiryAndFencing` lease-renewal timing assertion; the isolated test and complete state suite passed immediately afterward and on the final rerun.

```powershell
go test ./internal/state -run TestExportMigrationSnapshotPreservesDurableRowsAndDigest -count=1 -v
```

Passed. The snapshot includes one overlay, one endpoint, network version 2, and the Etcd migration plan contains all three corresponding typed keys.

```powershell
go test -tags=etcdintegration ./internal/state -run TestEtcdBondNetworkBackendConformance -count=1 -v
```

Compiled and skipped with exit code 0 because `ATOMIK_ETCD_INTEGRATION_ENDPOINTS`, `ATOMIK_ETCD_INTEGRATION_CA`, `ATOMIK_ETCD_INTEGRATION_CERT`, and `ATOMIK_ETCD_INTEGRATION_KEY` are unset. Real-quorum Etcd behavior remains unverified in this environment.

`git diff --cached --check` passed with no whitespace errors.

## Review and commit

Inspected the staged state, storage, and migration changes. No unrelated files were staged. The Task 2 commit is recorded in the SDD ledger by the controller after independent review.

## Independent review fixes (follow-up)

### Behavior changes

- Bind each view read to an eligible, leased source assignment on the requesting approved node. SQLite reads node, source assignment, pinned revisions, endpoint rows, and overlay rows in one read transaction. Etcd reads all corresponding collections at one pinned cluster revision; the returned view version is that snapshot revision.
- SQLite schema version 12 adds invalidation triggers for Atom edits, assignment inserts/transitions/lease updates, and enrolled-node inserts/updates. These changes advance the view version even when no endpoint row is written. The Etcd snapshot revision changes for those writes by construction.
- Endpoint publication now rejects stopped-requested and expired assignments and resolves service identity from the assignment's immutable generation revision. Views retain healthy prior-generation endpoints during desired-generation changes, and exclude expired or stopping destinations.
- Endpoint withdrawal stores a versioned `ready=false` tombstone. Exact lost-response publish retries return the prior successful record; delayed expected-version-zero republish after withdrawal conflicts. Tombstone IPs remain reserved while their assignment is not stopped and are released after exact-epoch stop confirmation.
- Endpoint publication checks node-local address ownership. Etcd serializes competing endpoint publications through the shared network metadata CAS; SQLite uses its transaction. Views return empty peer and endpoint slices for a no-Bond source.
- The Etcd integration fixture now seeds the immutable generation revision alongside the Atom spec so it exercises the same persisted source declaration as SQLite.

### Regression evidence

The shared backend conformance adds checks for unauthorized view access from another approved node, lost-response retry, stale retry after withdrawal, exact tombstone reservation and later release, stop-request and lease-expiry rejection, same-node concurrent duplicate-IP publication, state-only view version changes, prior-generation endpoint visibility after a desired-generation update, and empty no-Bond parity. Existing overlay overlap tests cover concurrent atomic allocation.

During RED, the new checks exposed: stale replay being accepted after withdrawal, publication allowed after stop/lease expiry, view access without a source assignment, and initial fixture mismatch when reading immutable generation revisions. Each was corrected before GREEN.

Etcd RED execution against a real backend is unavailable because this environment has no Etcd quorum credentials. The tagged integration target compiles and reports its explicit skip. This is not recorded as a passing Etcd runtime test.

### GREEN and checks

```powershell
go test ./internal/state -run 'TestSQLiteBond(Overlay|Endpoint)BackendConformance' -count=1
go test ./internal/state -count=1
go test -tags=etcdintegration ./internal/state -run TestEtcdBondNetworkBackendConformance -count=1 -v
git diff --check
```

SQLite focused conformance and the full state suite passed. `git diff --check` passed. The tagged Etcd test compiled and skipped because `ATOMIK_ETCD_INTEGRATION_ENDPOINTS`, `ATOMIK_ETCD_INTEGRATION_CA`, `ATOMIK_ETCD_INTEGRATION_CERT`, and `ATOMIK_ETCD_INTEGRATION_KEY` are unset. One full-suite run hit the existing timing-sensitive `TestAssignmentAckUnknownLeaseExpiryAndFencing` renewal assertion; the immediate full-suite rerun passed.

The migration snapshot assertion now checks that the persisted network version is at least its initial value because view invalidation triggers advance it for intervening node and assignment writes.

## Independent review fixes (second follow-up)

### Behavior changes

- `BondNetworkView` now carries `EvaluatedAt` and `ValidUntil`. Both backends capture one evaluation instant and use it for source ownership and endpoint lease filtering. The earliest lease expiry among eligible source assignments and included destinations bounds the response. Callers must discard the view at or after `ValidUntil`, even if a refresh has the same durable-state `Version`; lease expiration itself does not write state.
- Endpoint overlay addresses are immutable within an assignment epoch, including after withdrawal. A new assignment epoch can claim the address after the old assignment is confirmed stopped.
- SQLite lease checks parse RFC3339Nano values into instants; membership queries no longer compare the variable-width timestamp strings lexically.
- Snapshot validation accepts a consistent ready endpoint or withdrawal tombstone (`ready` 1 or 0), checks the JSON readiness against the indexed value, and validates service identity against the pinned generation revision. The snapshot regression withdraws before export, calls `VerifyMigrationSnapshot`, and builds the Etcd import plan with the tombstone intact.
- Etcd prefix pagination accepts nested cursors only below `revisions/`, while still requiring the cursor to remain under the requested prefix. The tagged conformance fixture asserts it has more revisions than one page and lists them at a pinned revision.
- The stop-request publish/view-version check uses its own live, unexpired endpoint and does not depend on the withdrawn or lease-expired endpoint fixture.

### RED evidence

The Etcd pagination regression was run against the prior immediate-child-only cursor rule:

```powershell
go test ./internal/state -run TestEtcdListCursorAllowsNestedRevisionKeysOnly -count=1
```

It failed as expected, reporting nested revision cursors `/atomik/v1/revisions/Y3Vyc29yLWF0b20/MQ` through `Ng` rejected and `nested revision cursor validation failed across page boundary`.

### GREEN and checks

```powershell
go test ./internal/state -run 'TestSQLiteBondEndpointBackendConformance|TestAssignmentLeaseTimestampComparisonUsesInstants|TestEtcdListCursorAllowsNestedRevisionKeysOnly|TestExportMigrationSnapshotPreservesDurableRowsAndDigest' -count=1
go test ./internal/state -count=1
go test -tags=etcdintegration ./internal/state -run TestEtcdBondNetworkBackendConformance -count=1 -v
git diff --check
```

The focused regression set and full `internal/state` suite passed. `git diff --check` passed. The Etcd-tagged test compiled, then skipped with output requiring `ATOMIK_ETCD_INTEGRATION_ENDPOINTS`, `ATOMIK_ETCD_INTEGRATION_CA`, `ATOMIK_ETCD_INTEGRATION_CERT`, and `ATOMIK_ETCD_INTEGRATION_KEY`. Thus Etcd pagination has unit RED/GREEN evidence, but the nested multi-page view and import behavior could not be exercised against a real quorum in this environment.

## Stop-request discovery regression follow-up

Added `stop-probe` to the source Atom's persisted Bond destinations. The shared backend conformance now verifies its endpoint is advertised before stop is requested, then disappears from the refreshed view after stop request while the assignment lease is still valid; publication is also rejected.

```powershell
go test ./internal/state -run TestSQLiteBondEndpointBackendConformance -count=1
go test ./internal/state -count=1
git diff --check
```

Focused conformance, full state suite, and diff check passed.
