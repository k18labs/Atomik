# Etcd snapshot and restore

Atomik's Etcd backend is not enabled by this runbook. It documents a safe operator sequence for an Etcd-backed state directory while HA remains gated.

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
  --source-cluster-id atomik-prod-2026-a --restored-cluster-id atomik-recovery-2026-b `
  --snapshot ./backups/atomik.db.snapshot
```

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
- The operator must install the fence before starting Atomik. The runtime fail-closed guarantee begins when that marker is installed; keep Atomik stopped between restore and fence installation.
- Atomik HA daemon wiring remains gated. This procedure does not establish production HA readiness or prove that every agent implementation enforces credential rotation.
