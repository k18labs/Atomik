# atomik

> Minimal infrastructure. Maximum control.

Atomik is a proposed security-first workload orchestrator for native programs, OCI containers, WebAssembly modules, and eventually microVMs. It is designed to be useful on one Linux machine before operating as a distributed system. Containers are optional.

The architecture and requirements live in [`DESIGN.md`](DESIGN.md). The implementation follows its roadmap. Features are marked supported only after their enforcement and recovery behavior exists; process supervision alone is not a sandbox and Atomik does not claim Kubernetes compatibility or production security certification.

## Current status

Atomik is under active development. The standalone daemon reconciles desired replicas to trusted native host processes and, when explicitly enabled, OCI image containers. Both are scheduled against local capacity and support authenticated inspection, bounded logs, stop requests, explicit scaling, and revision rollback. Rolling deployments replace replicas after readiness checks, preserve old replicas until replacements are ready, and honor `deployment.max_unavailable` when capacity requires reclaiming an old replica. A failed rolling deployment remains recorded and can restore the prior revision when `deployment.rollback_on_failure = true`; rollback cannot undo external side effects and may resume workloads. Scaling uses recreate behavior, so replicas may have downtime. `atomik artifact import` stores a local executable in a SHA-256-addressed store and prints the path and digest to use in a manifest. OCI images must be pinned to a SHA-256 digest. On POSIX systems the store directory is mode 0700 and imported files are mode 0500. On Windows, restrict the data directory with an ACL for the Atomik service identity because portable mode bits do not secure files there. Native and WASI file artifacts can require a Seal v1 detached signature; the daemon loads trusted public keys only from the operator-managed directory passed with `--signature-trust-dir`, verifies the admitted SHA-256 bytes at preparation, and verifies the same open native executable again at launch. OCI signature verification remains unsupported and fails closed. See [artifact signature verification](docs/artifact-signatures.md). Values under `[resources]` are placement requests; optional `[resources.limits]` ceilings are enforced with cgroup v2 for native processes only when `ATOMIK_CGROUP_ROOT` points to a usable delegated subtree; OCI limits are sent to the selected engine. Hard limits do not make native processes a sandbox: they still run with the daemon user's privileges. OCI containers use a read-only root, drop Linux capabilities, disable privilege escalation, and have networking disabled. This is engine-managed container isolation, not a boundary against a compromised host or container engine. OCI currently supports process health checks only; HTTP/exec checks, signatures, mandatory networking, Bonds enforcement, and mandatory memory providers are unsupported. Required capability gaps fail admission; Bonds block readiness. Optional unavailable providers are reported degraded and do not grant network access. OCI stdout and stderr are returned as bounded recent snapshots. Native workloads support process, HTTP, and exec readiness probes with bounded timeouts, periodic checks, a configurable consecutive failure threshold, readiness conditions, and restart backoff. HTTP probes use absolute HTTP(S) URLs, reject redirects, and accept only 2xx responses. Exec probes use clean absolute paths without a shell and run with the workload environment, but still have the daemon user's privileges. Automatic rollback on terminal prepare, start, exit, retry-exhaustion, or health-check failures is available when `deployment.rollback_on_failure = true`; the restored spec is appended as an audited revision and rollback attempts do not loop. The distributed assignment protocol is implemented, including node authentication, fencing, and stop confirmation. The `distributed_agents` capability remains disabled until restart, partition, and recovery release gates pass. On Linux, the daemon stores private launch identities in `processes.json`, injects a random marker before process start, and adopts a process after restart only after checking the marker, PID start time, executable device/inode, and process-group identity. OCI recovery uses a private `containers.json` registry and verifies engine labels against stored owner identity. Ambiguous identities stay `RuntimeStateUnknown` and block automatic restart. Recovered native processes require Linux `pidfd` support for safe stop operations; if it is unavailable, Atomik refuses to signal them. The in-memory native stdout/stderr tail is configurable with `atomikd standalone --log-limit-bytes` (1–65536 bytes per stream and process) and is not restored after a daemon restart. Persistent native log rotation and retention use the configured disk quota described below. Windows builds do not support process adoption and are development-only for daemon execution.

Until the standalone lifecycle and documented release gates are complete, treat the project as experimental and do not use it to protect hostile workloads. The mTLS agent supports administrator-approved enrollment, capability heartbeats, and a limited assignment worker for digest-pinned trusted native processes. It does not support OCI/WASI, distributed resource limits, or full partition and recovery handling; do not treat native process supervision as a sandbox.

### Native Linux Bonds

The distributed native Linux provider implements cross-node Bonds with authenticated WireGuard peer rosters, workload network namespaces, default-drop nftables rules, and per-assignment DNS. It checks provider state before launch and publishes only endpoints that pass provider evidence and health checks. Configure an underlay address, a unique private IPv4 overlay CIDR, UDP listen port, persistent private state directory, and dedicated unprivileged workload UID/GID on each enrolled agent. The agent requires `CAP_NET_ADMIN`, `CAP_SYS_ADMIN`, kernel WireGuard, and nftables `NFT_META_TIME_NS`; do not grant these privileges to workloads. See the [Linux Bond provider runbook](docs/runbooks/linux-bond-provider.md).

Bonds remain experimental. Push and pull request CI runs the privileged native Linux dataplane on amd64 and arm64, including WireGuard connectivity, namespace DNS, allowed and denied TCP/UDP traffic, provider reconstruction after restart, stale-epoch cleanup rejection, tunnel loss and key rotation, live policy drift, endpoint withdrawal, expiring network views, and exact cleanup. The amd64 CI gate also verifies real provider traffic through Etcd quorum loss: traffic stays available while its authenticated view remains valid, stops after expiry, and returns after quorum restoration and provider reconciliation. OCI, WASI, Windows, IPv6 overlays, standalone mode, public ingress, and unrestricted egress do not have Bond enforcement and fail closed when Bonds are required. A capability report alone is not proof of enforcement. The Linux shared-kernel provider is not a sandbox against a compromised host or administrator. Target-kernel and underlay validation and an independent security review remain production gates. vNET is not used or modified by this integration.

`[health]` requires `kind`, `interval`, and `timeout`; `http` and `exec` also require `target`. Timeouts are capped at 2 seconds to keep periodic reconciliation and shutdown responsive. `failure_threshold` defaults to 3 and may be set from 1 to 100. Exec probes run with the daemon's privileges; use them only for trusted workloads and never treat them as a sandbox boundary.

Workload stdout and stderr are stored under the daemon's private `logs/` directory. `atomikd standalone` accepts `--log-file-bytes`, `--log-rotations`, and `--log-retention-bytes` to set per-file size, rotation count, and the total stored log-data quota. A separate fixed ceiling of 32768 retained files bounds file-system overhead. Active process logs are protected from retention pruning. Logs captured before a daemon restart remain available after verified process recovery. The adopted process cannot be reattached to its old stdout/stderr pipe, so its new output is not captured until it is relaunched.

## WASI Preview 1 workloads

Atomik embeds wazero to run WASI Preview 1 modules. Import a `.wasm` artifact with `atomik artifact import`, then pin the resulting path and SHA-256 digest in the manifest. CLI validation checks the manifest and digest format; the daemon verifies the artifact bytes against the digest before starting the guest. The runtime passes only manifest arguments and environment values, captures stdout and stderr with 64 KiB tails, and exposes no host directories or network sockets. `working_dir`, network requirements, and non-process health probes are unsupported. Secrets are available only when explicitly referenced into the guest environment.

Every WASM workload must set `[resources.limits].memory_bytes` between 64 KiB and 4 GiB. Atomik applies this ceiling to guest linear memory in 64 KiB WebAssembly pages; this does not cap total daemon memory. CPU and PID requests are placement metadata, and hard CPU/PID ceilings are rejected. WASM runs inside the daemon process, so daemon restart stops the guest and reconciliation starts it again from desired state. This is a runtime boundary for guest memory and WASI host calls, not an operating-system sandbox or protection from a compromised host/runtime. Only WASI Preview 1 compatibility is supported; other WASI versions and host capabilities are not enabled.

Example: [`examples/wasm.toml`](examples/wasm.toml).
## Local setup

```sh
go run ./cmd/atomik init
# Save the one-time ATOMIK_TOKEN printed by init in your shell environment.
go run ./cmd/atomikd standalone
```

To enable local OCI execution, pass an installed and running Docker or Podman CLI explicitly. Atomik checks engine access at startup and records container recovery state in the same private data directory:

```sh
go run ./cmd/atomikd standalone --oci-engine /usr/bin/podman
```

Validate and deploy an OCI manifest with `atomik validate --oci <manifest.toml>` and `atomik deploy --oci <manifest.toml>`. The daemon remains native-only unless `--oci-engine` is set; the CLI flag only enables OCI policy checks locally, and the daemon makes the final admission decision.

Standalone OCI workloads can declare up to eight persistent local claims. Configure an existing Linux directory owned by the daemon user with exactly mode `0700`:

```sh
atomikd standalone --oci-engine /usr/bin/podman --volume-root /var/lib/atomik/volumes
```

```toml
[[volumes]]
name = "data"
mount_path = "/var/lib/app"
```

The daemon derives each host directory from the Atomik atom ID and claim name, rejects symlink traversal, and mounts it read-write. Every replica of the same atom shares the same claim directory, so concurrent replicas can write the same files; applications must coordinate shared access themselves. Rollback and container cleanup never delete claim data. Claims are currently unsupported for native, WASM, Windows OCI, and distributed agent assignments. Atomik does not set per-claim size quotas or reclaim old claim directories automatically; monitor the configured root and remove data only after checking its owner. There is no automatic migration or backup of volume contents.

In another shell, set `ATOMIK_TOKEN` and use `atomik doctor`, `atomik validate <manifest.toml>`, `atomik plan <manifest.toml>`, `atomik deploy <manifest.toml>`, `atomik atoms list`, `atomik inspect <id|namespace/name>`, `atomik logs <id|namespace/name>`, `atomik stop <id|namespace/name>`, `atomik scale <id|namespace/name> --replicas N`, and `atomik rollback <id|namespace/name>`. Stop requests are recorded as a new desired generation; the daemon reports Stopped after it confirms process exit. If process identity is unknown after a daemon restart, Atomik reports that uncertainty instead of claiming the workload stopped. The daemon binds to loopback by default. Plain HTTP bearer tokens are allowed only to loopback endpoints; remote endpoints require HTTPS.

If the administrator token is lost, stop the daemon and run `atomik auth rotate-admin --data-dir <path>` for the same data directory. This requires exclusive data-directory access, revokes all existing credentials, and prints a new administrator token once. Backups preserve token hashes, not plaintext tokens; keep tokens in a secure password manager. If all tokens are lost after restoring a backup, rotate the administrator credential before restarting the daemon.

Manifests can refer to locally provisioned environment secrets without storing their values in desired state or revisions:

```sh
atomik secret set --data-dir /var/lib/atomik --from-file ./api-token backend-api-v1
```

The command prints `secret://backend-api-v1`. Add it to the manifest as `[atom.secret_refs] API_TOKEN = "secret://backend-api-v1"`. Secret names are immutable; use a new name when rotating a value and update the manifest reference. Secret files are limited to 64 KiB and are kept under `<data-dir>/secrets` with mode 0700 for the directory and 0600 for files on POSIX systems. On Windows, protect the data directory with an ACL for the Atomik service identity. Secret files are not included in backups, so provision them on a restored host and on each agent that may run the workload. Native workloads run as the daemon's user and can access that user's files, so this store does not isolate secrets from other same-user processes. OCI workloads receive only their selected secret values as environment variables; the host and container engine remain trusted.

Authenticated `GET /metrics` exposes Prometheus request counts and latency histograms with bounded route, method, and status labels, plus fixed-label reconciliation and scheduling counters and duration histograms. In standalone mode it also reports local node availability and reserved CPU, memory, and PID gauges; these reservations guide placement and do not claim that native resource limits are enforced. Administrators can review the append-only management log at `GET /v1/audit`, admission and distributed placement decisions at `GET /v1/policy-decisions`, and node enrollment/revocation actions at `GET /v1/node-audit`. Policy records contain the actor, accepted/rejected outcome, a bounded reason code, and optional subject ID; they exclude manifests and request bodies. Accepted placement records are committed with assignment reservations, and pending placement records preserve the scheduler's stable reason code.

### Experimental Etcd state backend

The daemon can use the implemented Etcd management backend when selected explicitly. SQLite remains the default and needs no external service. Etcd mode requires HTTPS endpoints and an operator-provisioned mTLS CA, client certificate, and key:

```sh
atomikd standalone \
  --state-backend etcd \
  --etcd-endpoints https://etcd-a.example:2379,https://etcd-b.example:2379,https://etcd-c.example:2379 \
  --etcd-ca /etc/atomik/etcd-ca.crt \
  --etcd-client-cert /etc/atomik/atomik-client.crt \
  --etcd-client-key /etc/atomik/atomik-client.key
```

The daemon refuses to start unless the cluster has a completed migration ready marker bound to the live Etcd cluster ID and no active or invalid restore fence. `/readyz` repeats those checks, and every normal Etcd read/write requires the ready marker to remain present. Restoring a snapshot into Etcd creates a different cluster ID, so readiness stays blocked even if the restored snapshot has no recovery-fence key; the recovery acknowledgement must atomically clear the fence and rebind the marker. `OpenEtcd` alone only checks connectivity and is not a readiness signal. The backend remains experimental: CI runs real three-member quorum, assignment-fencing, authenticated-agent, snapshot-recovery, and fail-closed quorum-loss checks, but daemon wiring does not enable `distributed_agents` or claim HA production readiness. The fence acknowledgement records operator assertions; it cannot prove that credentials were actually rotated or old workloads were stopped.

Offline state migration is available with `atomik-etcd-migrate`. Stop Atomik and all agents first. Export reads the current-schema SQLite database without running migrations, writes a digest-bound JSON snapshot to a new private file, and refuses to overwrite an existing output:

```sh
go run ./cmd/atomik-etcd-migrate export \
  --database /var/lib/atomik/atomik.db \
  --snapshot /secure/atomik-migration.json \
  --confirm-stopped
```

Import the snapshot into a new, empty Etcd namespace using an operator-provisioned mTLS client identity:

```sh
go run ./cmd/atomik-etcd-migrate import \
  --snapshot /secure/atomik-migration.json \
  --endpoints https://etcd-a.example:2379,https://etcd-b.example:2379,https://etcd-c.example:2379 \
  --tls-ca /etc/atomik/etcd-ca.crt \
  --tls-cert /etc/atomik/migration-client.crt \
  --tls-key /etc/atomik/migration-client.key \
  --confirm-stopped
```

The exporter accepts only the current SQLite schema and caps database plus sidecars at 256 MiB. It copies the database, WAL, and rollback journal to a private temporary directory outside the source directory before opening SQLite; any sidecar creation or journal recovery occurs only in that temporary copy, which is deleted when export finishes. Snapshot files are capped at 512 MiB, use mode 0600 on POSIX, and are published atomically without replacement. On Windows, keep the per-user temporary and snapshot directories protected by ACLs. Import checks the snapshot's schema, row invariants, canonical digest, JSON fields, and size before contacting Etcd; the existing importer still requires an empty target or a resumable import of the same digest and verifies all imported rows before marking it ready. The real-cluster integration suite exercises snapshot recovery and quorum loss. Migration transfers Atomik state only; it does not transfer credentials, secrets, artifacts, logs, or volume contents. Etcd mode remains experimental and distributed/HA capabilities stay disabled.

### Etcd integration checks

The optional Etcd v3 backend can be checked against a real three-member quorum. This suite uses short-lived, test-only TLS keys and a local Docker Compose cluster. CI runs the full suite on every push and pull request to `main`; running it does not enable Etcd mode in the daemon or prove production HA readiness.

On Linux or macOS with Go, Docker Compose, and GNU Make installed, run:

```sh
make test-etcd-integration
```

On Windows PowerShell, run:

```powershell
./scripts/test-etcd-integration.ps1
```

The suite verifies TLS configuration and mTLS rejection, confirms the server reports at least three members, exercises linearizable reads and snapshot pagination, guarded writes, restore fences, assignment fencing, and authenticated agent behavior after a lost stop response and during quorum loss. The Etcd Bond backend conformance test also proves ready endpoint views fail closed during a real quorum loss and recover the authorized endpoint after quorum returns. It stops two of three members and checks that critical operations fail closed, then restarts them and checks recovery. A separate privileged Linux integration test runs the real Bond provider and TCP traffic through that same failure and recovery sequence. The uncertain-write case models a committed first attempt whose result was not trusted by the caller; it does not inject a network proxy that drops an actual transaction response. The quorum-loss cases require control of the local Docker Compose fixture and are skipped when using operator-managed cluster instructions below. These tests provide repeatable release-gate evidence but do not prove production HA readiness. Test data, TLS certificates, and member data live under temporary directories or disposable Docker volumes and are deleted when the test finishes. Use these generated credentials only for the local test cluster.

For an operator-managed test cluster, the same suite can run directly with `ATOMIK_ETCD_INTEGRATION_ENDPOINTS` (at least three HTTPS endpoints), `ATOMIK_ETCD_INTEGRATION_CA`, `ATOMIK_ETCD_INTEGRATION_CERT`, and `ATOMIK_ETCD_INTEGRATION_KEY` set to its TLS files. Use absolute paths because Go runs the test from the package directory:

```sh
go test -tags=etcdintegration ./internal/state -run '^TestEtcdStoreRealQuorum$' -count=1 -v
```

The test checks the cluster member list and skips in ordinary builds unless the `etcdintegration` build tag is enabled. It exercises `EtcdStore` primitives and backend conformance against a real quorum, but does not prove assignment-level failover or production HA readiness.

To enable the heartbeat listener, provide an operator-managed server certificate, private key, and CA bundle for agent client certificates:

```sh
atomikd standalone \
  --agent-listen 0.0.0.0:7682 \
  --agent-tls-cert /etc/atomik/server.crt \
  --agent-tls-key /etc/atomik/server.key \
  --agent-client-ca /etc/atomik/agents-ca.crt
```

An administrator approves each client certificate fingerprint with `POST /v1/nodes` using `{"id":"edge-a","certificate_fingerprint":"<lowercase SHA-256 of certificate DER>"}`. Enrollment does not make the node schedulable until its mTLS heartbeat arrives. Before scheduling a workload, import the same executable on each worker node using `atomik artifact import --data-dir /var/lib/atomik-agent ./worker`; each import must produce the workload's pinned digest. Run the agent with that same node-local directory, for example `atomikd agent --data-dir /var/lib/atomik-agent --server https://control.example:7682 --node-id edge-a --tls-cert agent.crt --tls-key agent.key --server-ca server-ca.crt`. Revoke a node with `POST /v1/nodes/edge-a/revoke`. Enrollment and revocation are recorded atomically with actor attribution in the append-only `GET /v1/node-audit` log. The listener never accepts bearer-token-only agent requests.

The control plane can create complete, capacity-checked assignments with `POST /v1/assignments` and inspect their generations, leases, and fencing history with `GET /v1/assignments?atom_id=<id>`. Assignment creation checks fresh mTLS heartbeats, placement constraints, current reservations, the desired generation, a pinned SHA-256 digest, and the currently supported native/trusted execution policy in a transaction. The agent verifies the local artifact digest, prepares the process, acknowledges with its fencing epoch, claims the `starting` state, starts the process, then records `running`. A stop request accepted while an assignment is acknowledged prevents the launch claim. During the short `starting` transition, stop requests return a conflict and can be retried once the agent records `running`. The reservation remains held until an authenticated node confirms it stopped. Lease expiration never frees a reservation or permits takeover. `distributed_agents` remains unsupported until restart, partition, and failure recovery behavior is fully tested.

`GET /livez` reports process liveness. `GET /readyz` reports readiness only when the state store responds and at least one active management credential is configured; both endpoints return generic health status without exposing internal errors.

Create a validated SQLite and credential backup with `atomik backup create --output <file> --data-dir <path>` while the daemon is stopped. Restore it with `atomik backup restore --input <file> --data-dir <new-path>`; restore only publishes to a new data directory and never overwrites an existing one. Restore publication is supported on Linux and Windows. Backups do not contain workload processes or logs. Stop workloads on the source host before bringing restored desired state online elsewhere, or both hosts could run the same workloads.

Import an executable into the private content-addressed store under the same data directory used by the daemon:

```sh
atomik artifact import --data-dir /path/to/atomik-state ./server
```

Use the printed `Path` as `[atom].artifact` and its `Digest` as `[atom].digest`. Imports are limited to 1 GiB. On POSIX systems the files are read-only to other users; Windows requires a restrictive data directory ACL. Artifact import does not verify signatures or publisher identity; runtime signature checks are described in [artifact-signatures.md](docs/artifact-signatures.md).

Hard native limits require an operator-provisioned, writable cgroup v2 subtree with `cpu`, `memory`, and `pids` delegated and enabled. Set `ATOMIK_CGROUP_ROOT` to that subtree in both shells before starting the daemon or validating manifests. Atomik checks `clone3(CLONE_INTO_CGROUP)` support and rejects limits if the probe fails; it never starts a workload without the requested limits as a fallback. It does not enable controllers in a parent cgroup.

```toml
[resources]
cpu_millicores = 500
memory_bytes = 268435456
pids = 32

[resources.limits]
cpu_millicores = 1000
memory_bytes = 536870912
pids = 64
```

The `[resources]` values reserve scheduling capacity. The separate `[resources.limits]` values become hard per-workload cgroup ceilings and must be at least their matching requests. Native workloads remain trusted host processes, not isolated sandboxes.

## Design goals

- Standalone operation with no external database or K18Labs service.
- Declarative desired state with explicit observed status and reconciliation.
- Local durable state and immutable deployment revisions.
- Authentication and authorization before management mutations.
- Mandatory security requirements fail closed when unsupported.
- Runtime adapters for native, OCI, WASI, and later microVM workloads.
- Linux AMD64 and ARM64, including edge nodes.

## Build

Install the Go version specified in [`go.mod`](go.mod), then run:

```sh
go build ./...
go test ./...
```

Linux is the target execution platform. Cross-platform compilation is useful for development tools, but it does not mean workload execution is supported on those systems.

## Roadmap

The release sequence and acceptance criteria are in [`DESIGN.md`](DESIGN.md), starting with a single-node native workload MVP, then staged deployments, distributed agents, OCI, security contracts and Bonds, WASI, HA, and production release gates.

Run the deterministic scheduler benchmark with `go run ./cmd/atomik-bench`; methodology and five-run Linux amd64/arm64 baselines are in [`benchmarks/README.md`](benchmarks/README.md).

## License

Apache-2.0. See [`LICENSE`](LICENSE).
