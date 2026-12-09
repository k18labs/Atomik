# Distributed Assignment Start Fencing Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ensure an accepted stop request cannot race with a distributed agent launch, and prove the complete assignment lifecycle across the authenticated transport, durable store, and native process runtime.

**Architecture:** Add explicit `starting` and `running` assignment states. The agent first claims the launch transactionally; an operator stop can win while the assignment is acknowledged, while stop requests during `starting` return a retryable conflict. After the native runtime starts, the agent records `running`; recovery retries that transition for a verified process and never releases ambiguous reservations.

**Tech Stack:** Go, SQLite transactions, HTTP over mutual TLS, existing native runtime identity recovery.

**Spec:** `DESIGN.md` sections 6, 12, 15, 19 and roadmap milestone 0.3.

**Interfaces:** `state.Store.MarkAssignmentStarting(ctx context.Context, assignmentID, nodeID, fingerprint string, fencingEpoch int64) (AssignmentRecord, error)` and `MarkAssignmentStarted` use the same signature and append node-attributed state events in one transaction. The agent `AssignmentControl` exposes `MarkAssignmentStarting(context.Context, string, string, int64) error` and `MarkAssignmentStarted(context.Context, string, string, int64) error`; the mTLS client maps these to the `starting` and `started` actions.

## Global Constraints

- Stale assignments are rejected using monotonically increasing generations.
- Lease expiration alone is not proof of termination; reservations remain until a node confirms stopped.
- Unknown runtime state must not be treated as stopped.
- Distributed execution remains limited to digest-pinned trusted native workloads until other policies are enforced.
- Agent transport uses administrator-approved identities and established TLS implementations.

## Review Focus

- A stop committed before the launch claim prevents process start.
- A stop attempted while launch state is in progress is not reported as accepted.
- A process started before a control-plane response loss is adopted by its verified assignment identity, not duplicated.
- Restart between launch claim and process creation can safely resume the same assignment epoch.
- Reservations remain held until a confirmed stop transition.

---

### Task 1: Add transactional assignment start states

**Files:** `internal/state/assignments.go`, `internal/state/assignments_test.go`.

- [x] Add `AssignmentStarting` and `AssignmentRunning` states.
- [x] Add tests proving `MarkAssignmentStarting` requires an acknowledged, unexpired assignment with no stop request, is idempotent in `starting`, and rejects stopped, stale, or stop-requested assignments.
- [x] Add tests proving `MarkAssignmentStarted` requires `starting`, is idempotent in `running`, and appends immutable node-attributed events.
- [x] Change `RequestAssignmentStop` so acknowledged assignments can be stopped before launch, running assignments can be stopped normally, and starting assignments return `ErrConflict` without recording a stop.
- [x] Permit lease renewal for proposed, acknowledged, starting, and running states while preserving stop-request and lease-expiry checks.
- [x] Permit authenticated node stop confirmation from every live state; only confirmed stopped state releases reservations.
- [x] Run `go test ./internal/state`.

### Task 2: Wire mutual-TLS transitions into the assignment worker

**Files:** `internal/agent/assignment_handler.go`, `internal/agent/assignment_client.go`, `internal/agent/assignment_worker.go`, their tests.

- [x] Test and implement authenticated `starting` and `started` transition endpoints, including node, certificate fingerprint, and fencing epoch checks.
- [x] Update the worker to claim `starting` after preparation and ACK, launch only after the claim succeeds, then record `running` after `StartOwned` succeeds.
- [x] Retain a launched local process if recording `running` fails; retry the transition after the next poll without launching again.
- [x] Recover verified local processes whose assignment is `starting` by recording `running`; block unknown identities and keep their reservations.
- [x] Test a stop committed during ACK response prevents the `starting` transition and native start; test a stop attempted during `starting` conflicts and can succeed after `running`.
- [x] Run `go test ./internal/agent`.

### Task 3: Verify the end-to-end authenticated process lifecycle

**Files:** `internal/agent/assignment_worker_test.go` or a focused integration test under `internal/agent/`.

- [x] Use a real SQLite state store, enrolled node certificate, mutual-TLS HTTP server/client, content-addressed native test artifact, and native runtime with durable process identity recovery.
- [x] Exercise proposal, ACK, start claim, process start, running confirmation, agent restart/recovery, stop request, node stop confirmation, and reservation release.
- [x] Assert a duplicate reconcile does not launch a second process and a stale fencing epoch cannot change the recovered process state.
- [ ] Run the focused end-to-end test on Linux and `go test ./...`.

### Task 4: Document and publish the verified protocol

**Files:** `README.md`, `docs/superpowers/plans/2026-12-08-atomik-platform.md`, this plan.

- [x] Document the stateful stop/start behavior and retry response during the launch transition.
- [ ] Update the platform checklist only for behavior now proven by tests; keep `distributed_agents` unsupported until full partition and recovery criteria pass.
- [ ] Run `go test -race ./...`, `go vet ./...`, Linux AMD64/ARM64 builds, and `git diff --check`.
- [ ] Commit and push the verified change; confirm GitHub CI and CodeQL.
