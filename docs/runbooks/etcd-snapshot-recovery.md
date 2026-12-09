# Etcd snapshot and restore

Atomik's Etcd backend is experimental. This runbook covers the operator migration and recovery steps; HA and distributed-agent capabilities remain gated until quorum and recovery tests pass.

## Migrate the SQLite state

Stop Atomik and all agents, then export from the current SQLite schema. The exporter opens the database read-only and does not apply schema migrations. It refuses output overwrite and writes a bounded, digest-bound snapshot:

```powershell
go run ./cmd/atomik-etcd-migrate export `
  --database C:\Atomik\data\atomik.db `
  --snapshot C:\Atomik\secure\atomik-migration.json `
  --confirm-stopped
```

Import into a new, empty Etcd namespace with an operator-managed TLS client certificate:

```powershell
go run ./cmd/atomik-etcd-migrate import `
  --snapshot C:\Atomik\secure\atomik-migration.json `
  --endpoints "https://etcd-1:2379,https://etcd-2:2379,https://etcd-3:2379" `
  --tls-ca C:\Atomik\operator\ca.crt `
  --tls-cert C:\Atomik\operator\migration.crt `
  --tls-key C:\Atomik\operator\migration.key `
  --confirm-stopped
```

The exporter limits SQLite database plus sidecars to 256 MiB and copies the database, WAL, and rollback journal into a private temporary directory outside the source directory. SQLite may create or recover sidecars only in that copy; export removes it when finished. Snapshots are limited to 512 MiB and use mode 0600 on POSIX. On Windows, keep the per-user temporary and snapshot directories ACL-protected. Import rejects unknown JSON fields, trailing JSON values, schema or digest mismatch, and invalid durable state. It preserves the importer's empty-target check, resumable same-digest behavior, bounded chunks, and final exact verification. These commands transfer Atomik database state only; credentials, secrets, artifacts, logs, and local volume contents need separate handling. Keep the source and all agents stopped through export and import, and do not resume the SQLite control plane after cutover.

## Save and validate a snapshot

Use an etcdctl/etcdutl pair compatible with the source cluster. Store the snapshot in an access-controlled location; it contains application state and audit history.

```powershell
./scripts/etcd-snapshot-recovery.ps1 `
  -Action save `
  -Endpoints "https://etcd-1:2379,https://etcd-2:2379,https://etcd-3:2379" `
  -CACert ./operator/ca.crt -ClientCert ./operator/client.crt -ClientKey ./operator/client.key `
  -Snapshot ./backups/atomik.db.snapshot
```

The helper runs `etcdctl snapshot save`, validates the result with `etcdutl snapshot status`, and prints both Etcd's snapshot hash and a SHA-256 digest of the file.

## Restore into a new cluster identity

Stop Atomik and agents first. Restore to a new data directory with a new cluster identity and the revision bump/compaction flags. Do not reuse the old cluster token.

```powershell
./scripts/etcd-snapshot-recovery.ps1 `
  -Action restore -Snapshot ./backups/atomik.db.snapshot `
  -SourceClusterID atomik-prod-2026-a -NewClusterID atomik-recovery-2026-b `
  -MemberName recovery-1 `
  -InitialCluster "recovery-1=https://etcd-recovery-1:2380,recovery-2=https://etcd-recovery-2:2380,recovery-3=https://etcd-recovery-3:2380" `
  -PeerURLs "https://etcd-recovery-1:2380" -DataDir ./etcd-recovery-data
```

After provisioning the new cluster, start Etcd only. Before starting any Atomik process, install the persistent execution fence using a TLS operator certificate:

```powershell
go run ./cmd/atomik-etcd-recovery fence `
  --endpoints "https://etcd-recovery-1:2379,https://etcd-recovery-2:2379,https://etcd-recovery-3:2379" `
  --tls-ca ./operator/ca.crt --tls-cert ./operator/client.crt --tls-key ./operator/client.key `
  --recovery-id restore-2026-12-09-01 `
  --snapshot ./backups/atomik.db.snapshot
```

The import marker binds the saved state to the source Etcd cluster ID. After snapshot restore, Etcd has a different cluster ID, so daemon readiness and normal reads/writes fail closed even before the fence is installed. The `fence` command compares the imported source ID with the live restored ID, writes both IDs into the recovery record, and verifies that ordinary operations are blocked. Optional `--source-cluster-id` and `--restored-cluster-id` flags are accepted only as lowercase hexadecimal cross-checks; the command derives the IDs from the imported marker and live Etcd response.

While active, the fence blocks all normal EtcdStore state reads and writes, including assignment reads and mutations. It is stored outside domain keys and survives restarts. The `fence` command verifies a normal read is blocked before reporting success.

Then rotate or revoke credentials held by old agents and confirm old workloads are stopped or reconciled. Only after both checks, clear the fence:

```powershell
go run ./cmd/atomik-etcd-recovery acknowledge `
  --endpoints "https://etcd-recovery-1:2379,https://etcd-recovery-2:2379,https://etcd-recovery-3:2379" `
  --tls-ca ./operator/ca.crt --tls-cert ./operator/client.crt --tls-key ./operator/client.key `
  --recovery-id restore-2026-12-09-01 --credentials-rotated --workloads-reconciled
```

The acknowledgement is an explicit operator action recorded in the recovery marker. Lease expiry alone cannot clear the fence. If the recovery ID is lost or the marker is corrupt, ordinary Atomik state access stays blocked; investigate the Etcd state offline rather than deleting the marker blindly.

## Limits

- The save/restore PowerShell helper checks the Etcd snapshot hash/status and requires a new cluster token. It does not provision membership, configure TLS, start Etcd, or rotate credentials.
- The operator must install and acknowledge the fence before starting Atomik. The imported marker remains bound to the source cluster ID until acknowledgement atomically clears the fence and rebinds it to the restored ID. Keep Atomik stopped through both operator checks.
- Atomik HA daemon wiring remains gated. This procedure does not establish production HA readiness or prove that every agent implementation enforces credential rotation.
