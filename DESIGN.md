# atomik — Technical Design Specification

> Minimal infrastructure. Maximum control.

**Organization:** K18Labs  
**Repository:** `k18labs/atomik`  
**Status:** Proposed architecture, v0.1 draft  
**Language:** Go  
**License:** Apache-2.0

## 1. Vision

atomik is a lightweight, security-first distributed workload orchestration platform. It manages native executables, OCI containers, WebAssembly modules and eventually microVMs through a common declarative interface. Containers are an option, not a prerequisite. Its signature features are security contracts, authorized communication relationships (Bonds), capability-aware scheduling and transactional deployment coordination.

The platform must be useful on one Linux machine before becoming a distributed system. It must operate independently of Kubernetes and other K18Labs projects. vNET, memguard, seal and relay are optional integrations. There is no vFS dependency or custom filesystem requirement.

## 2. Goals and non-goals

- Simple installation, local operation and predictable resource usage.
- Declarative desired state with explicit status and reconciliation.
- Runtime-independent workload lifecycle and resource accounting.
- Least privilege, authenticated management and explicit authorization from the first release.
- Refusal to start workloads when mandatory security requirements cannot be met.
- Reproducible deployment revisions, staged updates and bounded recovery.
- Linux AMD64 and ARM64, including resource-constrained edge nodes.

Non-goals: Kubernetes API compatibility, implementing a new hypervisor or container engine, arbitrary hostile native-code isolation on a shared kernel, custom cryptography, a custom distributed filesystem, and globally atomic external application side effects.

## 3. Architecture

```mermaid
flowchart TD
  CLI[CLI / API client] --> API[Authenticated management API]
  API --> STORE[Desired state store]
  STORE --> CTRL[Reconciliation controller]
  CTRL --> SCHED[Scheduler and admission]
  SCHED --> STORE
  STORE --> DISP[Assignment dispatcher]
  DISP --> A[Node agent A]
  DISP --> B[Node agent B]
  A --> R1[Runtime adapter]
  B --> R2[Runtime adapter]
  R1 --> W1[Native / OCI workload]
  R2 --> W2[WASM / microVM workload]
  A --> OBS[Status and telemetry]
  B --> OBS
  OBS --> CTRL
```

Control plane: API, authorization, admission, scheduling, reconciliation, durable state and assignment dispatch. Data plane: node agents, runtime adapters, local resource enforcement, health checks and network policy integration. Application traffic does not traverse the control plane by default.

A single binary may expose `atomikd server`, `atomikd agent` and `atomikd standalone` modes; a separate `atomik` client keeps management credentials outside the daemon. Standalone mode combines server and agent without requiring a network listener. Distributed mode uses authenticated channels. The privileged operations boundary is separate from the management API; runtime adapters receive only narrowly scoped requests.

## 4. Technology choices

| Area | Proposed choice |
|---|---|
| Language | Go, supported stable release pinned in go.mod |
| Concurrency | Context cancellation, bounded goroutines and queues |
| API | Versioned HTTP/JSON management API |
| Agent transport | Authenticated TLS channel; gRPC candidate |
| Local state | SQLite, transactional single-writer model |
| HA state | etcd v3, versioned key-value backend and no custom consensus; experimental implementation, production HA pending release gates ([ADR 0003](docs/adr/0003-high-availability-state-backend.md)) |
| Configuration | TOML with strict schema validation |
| OCI | Existing OCI-compatible runtime adapter |
| WASM | wazero, WASI Preview 1 |
| MicroVM | Existing VMM, candidate Firecracker on supported Linux hosts |
| Metrics | Prometheus-compatible endpoint |
| Logs | Structured slog / JSON |
| Build | Go modules, go build, Makefile convenience targets |

Dependencies are candidates until compatibility, maintenance and licensing are reviewed. SQLite is not replicated by copying live database files. The HA implementation must use a separately validated state backend.

## 5. Domain model

| Object | Meaning |
|---|---|
| AtomSpec | Desired definition of a workload |
| Atom | Individual scheduled workload instance |
| Molecule | Related workload definitions and dependency graph |
| Node | Authenticated machine with resources and capabilities |
| Cluster | Administrative and scheduling domain |
| Bond | Explicitly authorized communication relationship |
| Reaction | Scheduled or event-triggered job (future) |
| Revision | Immutable version of a deployment specification |
| Assignment | Node-bound execution intent with generation and lease |
| Volume | Reference to supported persistent or temporary storage |
| SecurityContract | Mandatory and optional enforceable requirements |

Objects have stable IDs, namespace, generation, creation timestamp and resource version. Names are human-readable identifiers, not authentication credentials. Status records observed generation, conditions, reason codes and last transition time. Desired state and observed state remain distinct.

## 6. Workload lifecycle

```mermaid
stateDiagram-v2
  [*] --> Pending
  Pending --> Assigned
  Assigned --> Preparing
  Preparing --> Running
  Running --> Ready
  Ready --> Draining
  Running --> Failed
  Preparing --> Failed
  Ready --> Failed
  Draining --> Stopped
  Failed --> Pending: bounded retry
  Stopped --> [*]
```

Readiness is separate from process liveness. A successful batch job terminates rather than being restarted as a service. Agents reconcile actual runtime state against assignment IDs and generations; repeated requests are idempotent. Cancellation, deadlines, cleanup and restart budgets are explicit. Unknown runtime state must not be treated as stopped. Recovery after agent restart adopts only verified matching workloads and reports orphans for controlled cleanup. Adoption, blocked recovery and confirmed stop decisions are persisted for administrator review.

## 7. Runtime abstraction

The adapter interface covers capability discovery, preparation, start, stop, inspection, health, logs and cleanup. It returns structured errors and runtime-specific capability evidence. Runtime handles are opaque. Unsupported operations are explicit, not silently emulated.

```go
// Illustrative interface, not a frozen public API.
type Runtime interface {
    Capabilities(ctx context.Context) (Capabilities, error)
    Prepare(ctx context.Context, spec WorkloadSpec) (Prepared, error)
    Start(ctx context.Context, prepared Prepared) (Handle, error)
    Inspect(ctx context.Context, h Handle) (Status, error)
    Stop(ctx context.Context, h Handle, grace time.Duration) error
    Cleanup(ctx context.Context, h Handle) error
}
```

Native: supervised, explicitly authorized local applications; do not claim process supervision is a sandbox. OCI: delegate isolation and image lifecycle to an established runtime. WASM: explicit host capabilities and resource limits, with documented WASI compatibility. MicroVM: hardware-backed isolation through an established VMM, with platform capability checks. k18 support is experimental and deferred.

The supported WASM adapter embeds wazero and implements WASI Preview 1. Guests receive only manifest arguments and environment values; host directories and network sockets are not exposed. A required hard limit from 64 KiB through 4 GiB caps guest linear memory in 64 KiB pages. CPU/PID requests are placement metadata and hard CPU/PID limits are unsupported. Guests run in the daemon process, end when it exits, and restart from desired state. This does not cap total daemon memory or create an operating-system security boundary.

## 8. Scheduling

Scheduling has admission, eligibility filtering, scoring, reservation and assignment phases. Eligibility includes architecture, runtime, available resources, placement constraints, storage availability and required security capabilities. Scoring favors balanced utilization, locality and failure-domain spreading. Stable tie-breaking makes decisions explainable.

Reservations are committed transactionally with assignment creation to avoid double allocation. Requests and limits are distinct; memory overcommit is disabled initially. Failed preparation releases reservations only after confirmed cleanup. Pending workloads expose actionable reasons such as insufficient resources or unsupported mandatory protection. Priority, preemption and autoscaling are later features; initial scaling is explicit replica count.

## 9. Security model

Trust boundaries: operator/API, control plane/state store, control plane/node, node/runtime, workload/workload and artifact source. The initial threat model covers unauthorized management, accidental misconfiguration, untrusted workload artifacts, credential exposure, resource abuse and compromised workloads. A compromised host kernel or privileged node administrator is outside the guarantees of shared-kernel isolation.

Management uses authenticated identities, role-based authorization and namespace-scoped permissions. Node enrollment is administrator-approved, credentials are revocable and transport uses established TLS implementations. Secrets are references to protected storage, never embedded in logs or ordinary manifests. Workload artifacts are identified by immutable digest; Linux native and WASI file artifacts can require Seal v1 detached Ed25519 signatures selected against operator-managed OpenSSH public keys. Verification must complete against the admitted digest, and native execution uses the same opened file descriptor that was rechecked before launch. OCI signature verification remains unsupported and required policy fails closed. No signature or key bytes are persisted or logged. No mandatory telemetry leaves the deployment.

Security contracts describe required isolation class, privilege restrictions, artifact verification, network policy and optional memory hardening. Admission checks syntax and feasibility; the agent checks actual enforcement before reporting readiness. Capability claims are authenticated but are not proof against a compromised node; hardware attestation is future work. Mandatory unavailable protections reject placement. Drift produces a condition and a documented containment or stop decision. Never silently downgrade isolation.

## 10. Bonds and networking

Bonds represent authorized service communication, with source identity, destination identity, protocol and permitted ports. A Bond is intent, not proof of enforcement. The initial Atomik-native provider supports distributed native workloads on Linux amd64 and arm64 using enrolled-node mTLS, kernel WireGuard, per-workload network namespaces and veth links, default-drop nftables policy, and assignment-scoped DNS. The provider confirms installed policy before launch and gates endpoint readiness on provider evidence and workload health. Service discovery returns only healthy authorized endpoints; DNS alone is not access control. Public exposure and arbitrary egress are unsupported. OCI, WASI, Windows, IPv6 overlays, and standalone Bonds fail closed. The provider needs `CAP_NET_ADMIN`, `CAP_SYS_ADMIN`, kernel WireGuard, nftables `NFT_META_TIME_NS`, reachable operator-configured underlay addresses, and unique private RFC1918 IPv4 overlay allocations. CI runs the live packet path on amd64 and arm64, including provider restart recovery, stale-epoch cleanup rejection, tunnel loss and key rotation, policy drift, and endpoint withdrawal. Cross-node provider behavior during a control-plane partition and independent security review remain release gates; this implementation is not a production security certification. See [the Linux Bond runbook](docs/runbooks/linux-bond-provider.md) and [ADR 0002](docs/adr/0002-artifact-trust-and-bond-enforcement.md). vNET remains unchanged and is not the Bond enforcement backend.

## 11. Storage

Use existing host filesystems, runtime volume mechanisms and explicitly configured storage providers. Volumes declare ownership, access mode, persistence and placement constraints. Local persistent volumes constrain scheduling to the owning node unless a supported migration mechanism exists. Cleanup must distinguish temporary data from persistent data. No automatic deletion of persistent data during rollback. No vFS dependency.

## 12. Distributed state and failure handling

Standalone state uses transactions and durable revision history. Distributed agents receive assignments with monotonically increasing generations. Stale assignments are rejected. Heartbeats communicate liveness and resource observations; leases bound assignment validity. Network partitions cannot guarantee both continuous availability and exclusive execution. For workloads requiring exclusivity, do not reschedule until the previous execution is confirmed stopped or an appropriate fencing mechanism establishes safety. Lease expiration alone is not proof of termination.

HA requires quorum-backed writes, leader election, consistent reservation updates and tested recovery. During loss of quorum, reject new mutations; agents follow documented existing-workload lease policy. Backup and restore include schema version, revision history and credential recovery procedures. State migrations are tested against prior supported versions. No split-brain claims until partition tests pass.

## 13. Atomic deployments

A deployment revision is immutable. The controller validates the manifest, resolves artifacts, checks capabilities and stages a bounded rollout. New instances must pass readiness checks before old instances are drained. Commit updates the active revision in the state store. Failure triggers cleanup and restoration of the previous desired revision where feasible. Rollback cannot undo database migrations, external requests or other irreversible application effects. Multi-node deployment is coordinated, not a globally atomic transaction. Stateful workloads require explicit migration and rollback policy.

## 14. Configuration example

```toml
schema_version = 1
[atom]
name = "backend"
runtime = "native"
artifact = "./server"
replicas = 3
[resources]
cpu_millicores = 2000
memory_bytes = 536870912
[security]
isolation = "restricted"
verify_signature = true
signature_path = "/etc/atomik/signatures/backend.seal"
privileged = false
[security.memory]
provider = "memguard"
profile = "hardened"
required = false
[network]
provider = "vnet"
network = "production"
required = true
[health]
interval = "10s"
timeout = "2s"
[deployment]
strategy = "rolling"
max_unavailable = 1
rollback_on_failure = true
```

This is a proposed schema. Local artifacts must be imported and resolved to immutable digests before distributed execution. Unknown fields, invalid units, unsupported runtime requirements and conflicting policies are rejected. A required provider must be available; optional providers must report degraded status. Secrets use references rather than literal values.

## 15. CLI and management API

```text
atomik init
atomik deploy app.toml
atomik validate app.toml
atomik plan app.toml
atomik atoms list
atomik inspect backend
atomik scale backend --replicas 5
atomik logs backend
atomik rollback backend
atomik nodes list
atomik status
atomik doctor
```

| Method | Resource | Purpose |
|---|---|---|
| GET | /v1/nodes | List authorized nodes |
| GET | /v1/node-audit | List administrator node enrollment and revocation events |
| GET | /v1/agent/recovery-decisions | List administrator-visible, certificate-attributed agent recovery decisions |
| POST | /v1/assignments | Plan and transactionally reserve a complete workload generation |
| GET | /v1/assignments?atom_id={id} | List the workload's assignment and fencing history |
| GET | /v1/assignment-events?assignment_id={id} | List administrator and node assignment transition events |
| POST | /v1/assignments/{id}/cancel | Cancel an unacknowledged proposal |
| POST | /v1/assignments/{id}/stop | Ask a node to stop an acknowledged assignment |
| POST | /v1/assignments/{id}/unknown | Record admin-observed execution uncertainty |
| GET | /v1/atoms | List workloads and status |
| POST | /v1/deployments | Submit desired revision |
| GET | /v1/deployments/{id} | Inspect rollout |
| POST | /v1/deployments/{id}/rollback | Request rollback |
| GET | /v1/operations/{id} | Track asynchronous operation |
| GET | /v1/capabilities | Discover supported features |

Mutations require authorization, input validation, idempotency keys where appropriate and optimistic concurrency for updates. Responses use structured error codes, pagination and bounded payloads. API versions and compatibility policy are documented. CLI exit codes distinguish invalid configuration, unavailable service, rejected operation and runtime failure.

## 16. Observability and operations

Structured logs include workload ID, revision, node, operation ID and reason code. Metrics include queue depth, reconciliation latency, scheduling latency, node health, resource reservations, rollout failures and agent footprint. Avoid unbounded metric labels and sensitive payloads. Audit records cover management changes, node enrollment, policy decisions, agent recovery decisions and deployment revisions. Log retention, rotation and quotas are configurable. Health endpoints distinguish liveness from readiness. Diagnostics expose capability and configuration failures without revealing credentials.

## 17. K18Labs integrations

| Project | Optional role |
|---|---|
| vNET | Private networks and enforceable network policy |
| memguard | Memory hardening for compatible native workloads |
| seal | Trust integration, subject to its actual supported interfaces |
| relay | Connectivity integration, subject to its actual supported interfaces |
| k18 / k18-arm | Future experimental host support |

Integrations use versioned adapters and explicit capability negotiation. None is required for standalone operation. Atomik verifies Seal v1 detached Ed25519 file signatures for Linux native and WASI artifacts against operator-managed keys; OCI signatures remain unsupported. memguard is an in-process allocator hardening library for compatible applications, not a process sandbox or general protection for arbitrary binaries. Atomik's initial Bonds backend is the native Linux provider described in Section 10; vNET has no Atomik workload-attachment or authenticated agent-control interface and remains unchanged. Relay is an optional reverse proxy, not a workload network-policy provider. k18-arm is a future host-platform experiment, not a guest runtime. MicroVMs and the unsupported integrations remain unavailable until their enforcement, identity, and recovery contracts are implemented; see [ADR 0002](docs/adr/0002-artifact-trust-and-bond-enforcement.md) and [ADR 0004](docs/adr/0004-microvm-and-k18-integration-evaluation.md).

## 18. Repository layout

```text
atomik/
  cmd/atomik/
  cmd/atomikd/
  internal/api/
  internal/auth/
  internal/admission/
  internal/controller/
  internal/scheduler/
  internal/state/
  internal/agent/
  internal/runtime/native/
  internal/runtime/oci/
  internal/runtime/wasm/
  internal/runtime/microvm/
  internal/network/
  internal/storage/
  internal/security/
  internal/health/
  internal/discovery/
  internal/telemetry/
  internal/integrations/
  pkg/api/v1/
  schemas/
  configs/
  examples/
  tests/integration/
  tests/partition/
  tests/security/
  benchmarks/
  docs/adr/
  packaging/
  assets/
  .github/workflows/
  go.mod
  go.sum
  DESIGN.md
  README.md
  SECURITY.md
  CONTRIBUTING.md
  LICENSE
```

Keep implementation packages internal by default. Public SDK types should not expose database or runtime implementation details.

## 19. Testing and release gates

Unit tests cover manifest validation, scheduling constraints, resource accounting, state transitions and authorization. Property tests exercise valid lifecycle sequences and reservation invariants. Go race detection covers concurrent controller and agent behavior. Integration tests use owned local fixtures and isolated test environments. Test agent restart, duplicate delivery, stale generation, failed preparation, exhausted resources, health failures, rollback, disk errors and network partitions. Security tests verify denied management actions, unavailable mandatory protections and workload isolation claims. Cross-platform build and native execution tests cover Linux AMD64 and ARM64. Fuzz parsers and state-machine inputs using synthetic fixtures. Release gates include dependency review, reproducible build checks, SBOM, signed artifacts, documented limitations and regression tests. Production readiness requires independent security review and recovery testing.

## 20. Performance targets

| Metric | Initial target |
|---|---|
| Idle agent RSS | <= 32 MiB |
| Idle control plane RSS | <= 128 MiB |
| Local scheduling decision | <= 10 ms p95 for a defined small cluster |
| Minimum cluster | 1 node |
| Mandatory external services in standalone mode | 0 |

These targets are not yet validated on representative operator hardware. Five-run scheduler, SQLite commit, and native process lifecycle baselines on GitHub-hosted Linux amd64 and arm64 runners are recorded in [`benchmarks/README.md`](benchmarks/README.md); they do not cover sustained CPU, concurrent workload capacity, end-to-end deployment latency, idle daemon/agent RSS, or recovery time. Continue measuring p50/p95/p99 latency, CPU, RSS, throughput, queue depth, and recovery time with fixed workload counts, runtime versions, and warmup periods. Separate scheduler computation from durable commit and workload startup. Compare against equivalent configurations of existing orchestrators, not unmatched feature sets. Go garbage collection and runtime overhead must be measured rather than assumed negligible.

## 21. Roadmap

| Version | Scope and acceptance gate |
|---|---|
| 0.1 | Standalone native supervision; local authorization, durable state, restart recovery and explicit trusted-workload boundary |
| 0.2 | Manifests, resource limits, health checks, manual scaling; tested accounting and validation |
| 0.3 | Authenticated distributed agents, scheduling, leases; duplicate and partition handling |
| 0.4 | OCI adapter; verified lifecycle and supported isolation |
| 0.5 | Security contracts and native Linux Bonds; mandatory enforcement checks and privileged amd64/arm64 dataplane gates |
| 0.6 | Optional vNET and memguard adapters; compatibility and failure tests |
| 0.7 | Revisioned rolling deployment and rollback; readiness and recovery tests |
| 0.8 | WASI Preview 1 adapter; guest-memory capability and resource enforcement tests |
| 0.9 | HA state backend; quorum, backup and partition tests |
| 1.0 | Stable APIs, documented guarantees, security review and published benchmarks |
| 2.0+ | MicroVMs, edge orchestration, Reactions, adaptive isolation and advanced attestation |

Security basics are not deferred until 0.5. Each release must enforce the protections it advertises.

## 22. MVP acceptance criteria

A single Linux node can initialize atomik, validate a manifest, deploy an authorized native service, inspect its state, enforce supported resource limits, collect bounded logs, restart according to policy and stop cleanly. State survives daemon restart. Invalid manifests and unauthorized operations fail explicitly. Required unsupported security features prevent execution. No external database or other K18Labs service is required. Tests demonstrate correctness; benchmarks report actual resource use.

## 23. Open architectural decisions

- Select minimum Go and Linux kernel versions after compatibility testing.
- Validate SQLite driver and HA state backend; decide whether gRPC is justified.
- Select an OCI engine and review its license; wazero is selected for WASI Preview 1 under Apache-2.0.
- Define exact isolation classes and provider capability evidence.
- Decide whether Molecule, Bond and Reaction terminology remains public.
- Confirm the Atomik product name with the K18Labs maintainers before stable release.
- Establish release-specific performance budgets and benchmark fixtures.

## 24. Branding and positioning

Use the approved atomik hexagonal orbital mark with green nucleus (#4ADE80) and light stroke (#EDEDED). The product name is lowercase `atomik`. The project is a proposed runtime-agnostic secure compute orchestrator, not a claim of Kubernetes feature parity or production security certification. All interfaces and targets in this document are proposed until implemented and validated.
