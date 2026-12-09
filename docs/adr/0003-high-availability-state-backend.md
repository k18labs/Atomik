# ADR 0003: High-availability state backend

**Status:** Accepted as the v0.9 implementation direction; backend support remains pending  
**Date:** 2026-12-09

## Context

The current `state.Store` directly owns a single-writer SQLite database. Its
schema migrations use SQLite-specific SQL, and its backup path uses `VACUUM
INTO`. Business operations rely on transactions to commit desired revisions,
resource reservations, assignment fencing epochs, lease transitions, and audit
events together. Copying SQLite backups to another machine does not provide
quorum writes, leader election, or safe failover.

Atomik standalone mode must continue to need no external service. The design
calls for an established Raft-backed state service and identifies etcd as its
candidate. etcd provides atomic transactions and strict-serializable KV
operations by default, while a transaction can compare keys and write several
values together. Its request and transaction limits have to fit Atomik's
largest safety-critical state mutation.

## Decision

- Keep SQLite as the default standalone backend. Do not share a SQLite database
  file over a network filesystem or label asynchronous database copying as HA.
- Implement an optional etcd v3 backend using its maintained Go client and
  built-in Raft consensus. Atomik will not embed a consensus protocol or manage
  etcd membership. The operator provisions and secures an etcd cluster.
- Use linearizable reads for state that affects authorization, placement,
  reservations, generations, leases, fencing, revocation, and readiness. Do not
  use etcd serializable member-local reads for these decisions.
- Keep each state mutation atomic: desired state and revision history; all
  replica assignments, reservations, and proposal events; each lifecycle state
  transition and its event; and each administrator decision with the change it
  records. Use etcd transaction comparisons for optimistic concurrency and
  fencing.
- Measure worst-case encoded values and transaction sizes before implementation.
  Validate the configured etcd request-size and transaction-operation limits at
  startup. If a complete atomic operation cannot fit those limits, reject it
  before writing. Do not add a multi-step transaction protocol that can expose
  partial reservations or partial generations.
- If the etcd cluster cannot reach quorum, mutations and safety-critical reads
  fail closed. Do not redirect them to a local SQLite cache or a stale member.
- Preserve operation-level atomicity for desired-state updates, assignment
  reservations and fencing epochs, node revocation, and their audit events.
  Backend conformance tests must include concurrent allocation, duplicate
  retries, leader loss during commit, uncertain commit results, failover, and
  split-brain prevention.
- Version the etcd key layout and value encodings. Migrate SQLite state with an
  offline, validated export/import while the control plane and agents are
  stopped; do not dual-write SQLite and etcd during cutover. Validate imported
  generations, revisions, assignments, audit history, and reservations before
  enabling mutations.
- Keep backup and restore backend-aware. SQLite backups remain SQLite files.
  etcd backups use its snapshot and restore tools and include integrity,
  revision, membership, and restore-validation checks. Credentials remain
  external to database backups.
- Treat restore to an earlier point as a control-plane recovery event. Restore
  into a new etcd cluster identity, bump and compact the restored revision to
  invalidate watches and client caches, and establish a new fencing boundary
  before agents may execute again. Revoke or rotate old node credentials when
  required by the recovery procedure.
- Preserve offline standalone restore and administrator-token recovery without
  requiring PostgreSQL.

## Consequences

HA mode requires an operator-managed etcd cluster, network access, credentials,
monitoring, and snapshots. Standalone installations remain self-contained.
When quorum is unavailable, etcd cannot commit updates; Atomik preserves that
behavior instead of accepting writes on a partitioned minority. Large
transactions and values may require explicit server limit configuration, so
the implementation must test the configured bounds and reject oversized work
before any mutation.

## Current implementation status

The repository now has versioned Etcd records and guarded transactions for the
management state, assignment lifecycle, agent protocol, and recovery decisions.
The SQLite exporter and Etcd importer preserve source rows and sequence
metadata, use digest-bound resumable chunks, and verify the target before
marking the import ready. Operator tooling documents Etcd snapshot save and
restore into a new cluster identity, and a persistent recovery fence blocks
normal state access until credential rotation and old-workload reconciliation
are explicitly acknowledged. A durable agent-local journal also retries
confirmed stops after restart without releasing reservations early.

These are implementation slices, not an HA release declaration. The daemon can
now explicitly select Etcd with `--state-backend etcd` and mTLS settings. It
requires an imported ready marker and refuses startup when a restore fence is
active or invalid; `/readyz` repeats this operational readiness probe. The
default SQLite path and its zero-service standalone mode are unchanged. The
Etcd backend does not enable distributed-agent capability or claim production
HA readiness. The `atomik-etcd-migrate` offline export/import command workflow
is implemented, as are the Etcd snapshot and restore tools. The CLI requires
the operator to confirm Atomik and all agents are stopped; it transfers only
database state, not credentials, secrets, artifacts, logs, or volume data.
The release-gate suite now demonstrates that assignment creation, stop
confirmation, node revocation, and audited writes fail closed during quorum
loss, and that snapshot restore/recovery succeeds against a real three-member
cluster. The restore helper records
operator assertions; it does not prove credentials were rotated or old
workloads were stopped. Snapshot identity is also bound in the migration
marker: after a restore into a different Etcd cluster, readiness and normal
state operations remain blocked even if the recovery-fence key is missing. The
fence acknowledgement atomically rebinds the marker to the restored cluster ID.

## Alternatives considered

- **SQLite with replicated files:** rejected because file replication does not
  provide a transactional quorum or writer fencing.
- **Implement Raft inside Atomik:** rejected because building and maintaining a
  consensus system would duplicate mature database functionality and expand the
  security-critical codebase.
- **PostgreSQL with external synchronous replication:** not selected because
  PostgreSQL alone does not supply the Raft-backed state service called for by
  the design, and safe promotion would add a separate cluster-manager
  dependency.
- **Asynchronous replicas or etcd serializable reads for safety decisions:**
  rejected because either may expose state older than the latest committed
  generation, revocation, or fencing epoch.

## Implementation gates

1. Define a backend-neutral state-operation interface and conformance suite,
   keeping SQLite behavior unchanged. (Implemented for the current daemon
   operation surfaces.)
2. Implement versioned etcd key encodings and transactions, and prove the
   complete replica-set and reservation operations fit configured server
   limits.
3. Implement a validated offline SQLite-to-etcd import and etcd snapshot/restore
   workflow; prohibit cross-backend backup interchange. (Implemented and
   exercised by the real three-member snapshot restore/recovery test.)
4. Demonstrate quorum loss during assignment creation, stop confirmation,
   revocation, and audit commit without duplicate execution or released
   reservations. (Covered by the real three-member quorum-loss release test.)
5. Keep HA and distributed-agent capabilities disabled until partition, restore,
   and recovery tests pass against a real three-member etcd cluster.

## References

- [etcd API guarantees](https://etcd.io/docs/v3.6/learning/api_guarantees/)
- [etcd v3 transaction API](https://etcd.io/docs/v3.6/dev-guide/api_reference_v3/)
- [etcd disaster recovery](https://etcd.io/docs/v3.6/op-guide/recovery/)
