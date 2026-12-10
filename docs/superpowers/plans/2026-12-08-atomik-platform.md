# Atomik Platform Implementation Plan

> **For agentic workers:** Work in small increments and keep each package boundary explicit. Design source: `DESIGN.md`.

**Goal:** Implement Atomik as a security-first workload orchestrator that is useful on one Linux node and grows into a distributed runtime platform along the design roadmap.

**Architecture:** A Go monorepo with a shared domain model, strict TOML admission, transactional SQLite state for standalone mode, authenticated versioned HTTP management, a controller/reconciler, scheduler, and runtime adapters. Standalone combines server and agent locally; distributed transport and HA state are added after the single-node lifecycle is sound.

**Tech Stack:** Go, HTTP/JSON, SQLite, strict TOML, slog, OCI adapter, wazero WASI adapter, Linux resource controls where enforceable.

**Spec:** `DESIGN.md`

## Global Constraints

- Standalone operation requires zero external services.
- Workloads are never described as sandboxed merely because a native process is supervised.
- Unsupported mandatory security requirements reject admission; no silent downgrade.
- Desired and observed state stay distinct; mutations are transactional and generation-aware.
- Memory overcommit starts disabled; unknown runtime state is never treated as stopped.
- OCI, WASM, microVM, HA, and K18 integrations use existing providers; do not implement custom engines, consensus, cryptography, or filesystems.
- Persistent volume data is never deleted automatically during rollback.
- Linux AMD64 and ARM64 are supported targets; verify portability on both.
- Keep implementation packages internal unless a stable SDK type is explicitly required.

## Review Focus

- Unknown TOML fields and unsupported mandatory capabilities must fail with actionable errors.
- Concurrent reservations and stale generations must not double-allocate or execute obsolete work.
- API mutations without valid local identity and authorization must be denied.
- Shutdown/restart and ambiguous process state must not orphan or duplicate workloads.
- Rollback must preserve persistent data and must not claim to undo external side effects.

## Phases

1. Repository foundations: module, package contracts, CI/build/release metadata, CLI and daemon entry points.
2. Standalone MVP: strict manifests, local authorization, durable state/revision history, native runtime, resource limits, bounded logs, health and restart policy, inspection and clean shutdown/recovery.
3. Deployments: reconciliation, planning, scaling, immutable revisions, staged rollout and rollback.
4. Security and networking: SecurityContract admission/enforcement evidence, Bonds, capability negotiation, optional K18 adapters.
5. Distributed operation: authenticated node enrollment, agents, assignment generations/leases, scheduling reservations and partition behavior.
6. Runtime expansion: OCI and WASI adapters, then supported microVM integration.
7. Operations and release: backup/restore, metrics/audit, benchmarks, fuzz/integration/security tests, SBOM and signed release artifacts.

Each phase is delivered in small commits to the public `k18labs/Atomik` repository after local verification. Roadmap features remain explicitly marked unsupported until their enforcement and recovery behavior is implemented.

## Package Map

- `cmd/atomik`: user CLI and local HTTP client.
- `cmd/atomikd`: daemon modes and process lifecycle.
- `internal/domain`: shared spec/status/revision and lifecycle types.
- `internal/config`: strict TOML load, defaults and semantic validation.
- `internal/state`: durable transactions and schema migrations.
- `internal/auth`: local credential, identity, role and namespace checks.
- `internal/api`: HTTP routes, middleware, bounded JSON and error envelopes.
- `internal/runtime/*`: provider-specific lifecycle adapters.
- `internal/admission`, `scheduler`, `controller`, `agent`: core control/data plane.
- `pkg/api/v1`: versioned public wire types only.

## Initial Work Items

- [x] Establish repository metadata, module, CI, docs and executable entry points.
- [x] Define shared domain interfaces and strict manifest validation.
- [x] Implement transactional SQLite desired state and revision store.
- [x] Implement local API authentication/authorization and management endpoints.
- [x] Implement native runtime lifecycle and safe shutdown/recovery contracts.
- [x] Verify configured SHA-256 artifact digests before preparation and again before launch.
- [x] Add private content-addressed artifact imports and a CLI command that prints the pinned path and digest.
- [x] Keep the native deployment strategy honest: default to recreate and reject unimplemented rolling updates.
- [x] Wire standalone mode with local reconciliation, deploy/validate/plan/inspect/logs/status/stop, and clean shutdown.
- [x] Implement user initiated stop with generation/resource-version checks and confirmed shutdown status.
- [x] Implement explicit replica scaling with generation/resource-version checks and idempotent same-count requests.
- [x] Implement revision rollback with generation/resource-version checks and append-only rollback target markers.
- [x] Bound in-memory stdout/stderr tails and persist bounded restart budgets.
- [x] Add Linux resource enforcement and native health checks with bounded periodic probes.
- [x] Make per-stream in-memory log tail capacity configurable while preserving the 64 KiB hard ceiling.
- [x] Add persistent stdout/stderr log rotation and an aggregate disk quota with active-process protection.
- [x] Add validated offline state and credential backups with documented restore and administrator-token recovery.
- [x] Add integration tests for restart, duplicate operations, stale generations, resource enforcement, and health checks.
- [x] Add controller tests for bounded retries, pending placement, unknown runtime state, blocked readiness, and bounded logs; add API namespace and log bound checks.
- [x] Push verified changes continuously and review repository state after each integration.

## Remaining DESIGN.md milestones

- [x] Add bounded HTTP request metrics and append-only actor-attributed audit records for deploy, stop, scale, and rollback.
- [x] Add bounded reconciliation and scheduling counters with duration histograms to the shared Prometheus registry.
- [x] Add a readiness endpoint that distinguishes process liveness from state-store and credential readiness.
- [x] Add standalone reservation and node-health gauges with fixed labels; native reservation gauges are advisory placement values, not enforcement evidence.
- [x] Add append-only actor-attributed audit records for API admission decisions and an admin-only listing endpoint.
- [x] Record redacted accepted and pending scheduler placement decisions; accepted decisions share the assignment transaction.
- [x] Persist certificate-attributed agent recovery decisions and expose them through an administrator-only audit endpoint.
- [x] Add admin-approved node identity enrollment, certificate-bound mTLS heartbeats, revocation, and a Linux agent command that reports capabilities.
- [x] Record administrator-attributed node enrollment and revocation in an append-only audit log, atomically with each change.
- [x] Add transactional per-replica assignments with monotonic fencing epochs, fresh-heartbeat and capacity checks, append-only transition history, fail-closed unknown state, pinned native/trusted policy checks, and audited node stop requests.
- [x] Execute pinned native/trusted assignments over mTLS with lease renewal, fencing checks, stop confirmation, and durable Linux process recovery decisions.
- [x] Test end-to-end assignment execution, restart adoption, stale fencing, administrator stop, and a control-plane partition after lease expiry; keep the reservation held until stop confirmation returns.
- [x] Persist append-only, certificate-attributed agent recovery decisions and prevent recovered workload adoption until the decision is durably recorded.
- [x] Add Go fuzz targets for strict TOML manifest parsing and SQLite assignment lifecycle sequences that check fencing and reservation invariants.
- [x] Build authenticated distributed agents with enrollment, generations, leases, fencing, and partition recovery tests. General distributed capability remains disabled pending the shared-state and broader partition/recovery release gates below.
- [x] Add the wazero WASI Preview 1 adapter with bounded guest memory, explicit environment/arguments, no host directories or sockets, and truthful runtime capability reporting.
- [x] Add the OCI adapter with digest-pinned image lifecycle and truthful capability reporting; unsupported mandatory OCI features fail closed.
- [x] Evaluate microVM and optional K18 integrations without overstating their guarantees; see ADR 0004. No new runtime or provider is enabled by this evaluation.
- [x] Verify Seal v1 detached Ed25519 signatures for Linux native and WASI file artifacts against operator-managed public keys; recheck the admitted digest at execution and keep unsupported runtimes fail-closed.
- [x] Implement enforceable Bonds using an authenticated provider that confirms assignment-scoped install, recovery, and cleanup. Native Linux amd64/arm64 CI verifies the real dataplane; an amd64 three-member Etcd gate verifies traffic across quorum loss, fail-closed expiry, and provider reconciliation after quorum recovery. Production claims still require representative target-hardware validation, published release attestation checks, and independent security review.
- [x] Inspect Seal and vNET integration surfaces; document the trust, enforcement-evidence, recovery, and unsupported-provider boundaries in ADR 0002.
- [x] Add integration, failure-injection, security, and fuzz coverage for disk errors, failed preparation, rollback, and network partitions. SQLite full-disk transaction rollback now has dedicated failure-injection coverage; agent partition/recovery, deployment preparation/rollback, and manifest fuzz coverage are also present.
- [x] Add reproducible Linux release builds with local archive/checksum verification and a tag-only SBOM/provenance attestation workflow; the release workflow has not yet been run on a version tag.
- [x] Add scheduler, audited SQLite state-commit, and native process lifecycle benchmark tools, plus five-run Linux amd64 and native Linux arm64 reports from a manual GitHub-hosted baseline workflow; preliminary Windows, Docker Desktop, emulated ARM64, and short idle control-plane/agent observations are also recorded.
- [x] Complete Etcd partition/recovery coverage and shared-state fencing before considering general distributed operation: real-quorum tests cover stop confirmation after quorum loss and after a committed response is lost, plus concurrent reservations and stale-epoch rejection across independent clients. HA and distributed capability claims remain disabled pending broader release gates.
- [ ] Complete representative-hardware, sustained CPU, concurrency, recovery, and end-to-end performance measurements; validate a published release's SBOM/attestations; and obtain an independent security review before production claims.
- [x] Select etcd v3 as the optional Raft-backed HA state direction; document atomicity, partition, migration, and recovery gates in ADR 0003.
- [x] Centralize API, controller, and agent persistence contracts in `internal/state`, retaining SQLite as the standalone default and adding an experimental etcd implementation.
- [x] Add the versioned etcd key namespace, bounded strict record envelopes, TLS-only client, linearizable reads, snapshot pagination, compare-and-swap writes, and exact transaction size bounds.
- [x] Implement versioned etcd management, assignment, reservation, node, audit, and agent lifecycle operations behind the backend interfaces.
- [x] Wire explicit daemon etcd selection with mTLS, imported-marker readiness, restore fencing, and no HA/distributed capability claim.
- [x] Add a validated offline export/import CLI against a real ready-marked etcd target; export is read-only and import is digest-bound, resumable, bounded, and verified before readiness.
- [x] Add an integration harness against a real mutual-TLS three-member etcd quorum for management and assignment/reservation conformance.
- [x] Exercise the assignment worker over mutual TLS against the shared Etcd backend, including stale fencing rejection, control-plane partition recovery, and real quorum loss while stopping. Verify the local process is cleaned once, the durable stop journal and reservation remain until quorum returns, and restart replay commits stop confirmation.
- [x] Complete quorum-loss tests for assignment creation, stop confirmation, node revocation, and audit commits, plus end-to-end restore/recovery against a real three-member cluster. HA and distributed-agent capabilities remain disabled until broader distributed partition and fencing gates pass.

