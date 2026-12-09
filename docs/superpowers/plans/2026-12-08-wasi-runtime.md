# WASI Runtime Implementation Plan

> **For agentic workers:** Implement in small steps with test-first changes; the user has requested subagent assistance for this project.

**Goal:** Add a supported WASI Preview 1 runtime with honest capability reporting, bounded guest memory, safe cancellation, and restart behavior that does not misidentify dead guests.

**Architecture:** Embed wazero in the daemon. Give each prepared guest an isolated runtime with no host filesystem or sockets, explicit spec arguments and environment, bounded logs, and a configured linear-memory ceiling. Extend the existing runtime union and admission facts; after daemon restart, restart WASM desired state because in-process guests cannot survive the daemon.

**Tech Stack:** Go, wazero, WASI Preview 1, existing Atomik runtime/admission/controller.

**Spec:** `DESIGN.md` sections 7–9 and roadmap milestone 0.8; `docs/superpowers/plans/2026-12-08-atomik-platform.md`.

## Global Constraints

- Keep host filesystem and network access unavailable; do not inherit the daemon environment.
- Only advertise resource limits the runtime enforces. Memory means guest linear memory, not total daemon RSS.
- Reject unsupported hard CPU/PID limits, network requirements, signatures, and isolation claims.
- Keep WASM handles in-process; daemon restart ends guests and must permit safe reconciliation from desired state.
- Preserve bounded, redacted logs and immutable artifact digest verification.
- Build and test Linux AMD64 and ARM64; keep Windows development builds compiling.
- Keep Atomik under Apache-2.0; wazero is Apache-2.0.

## Review Focus

- A guest that traps, exits, hits its memory cap, or is cancelled must be inspected and cleaned up without leaked goroutines or runtimes.
- Recovered desired state must restart WASM after daemon restart without treating an absent in-process guest as unknown or double-running it.
- WASI imports must not grant filesystem, network, ambient environment, or unbounded output access.
- Runtime, CLI validation, API capability reporting, and scheduler eligibility must agree on WASM availability and enforcement.
- Rolling replacements and automatic rollback must use the same WASM lifecycle and recovery rules.

## Tasks

### Task 1: Add the wazero WASI runtime

**Files:** Create `internal/runtime/wasm/runtime.go`, `internal/runtime/wasm/runtime_test.go`; modify `go.mod`, `go.sum`.

- [x] Test invalid artifact, digest mismatch, missing/unavailable WASI imports, bounded stdout/stderr, guest memory cap, cancellation, exit inspection, cleanup, and non-adoption after restart.
- [x] Verify a new unavailable-import test fails before fixing WASI host import validation.
- [x] Implement `wasm.Runtime` with `Prepare`, `Start`, `StartOwned`, `Inspect`, `Logs`, `Stop`, `Cleanup`, `Recover`, and `Close`; use wazero WASI Preview 1, `WithCloseOnContextDone`, and a page limit derived from `Resources.Limits.MemoryBytes`.
- [x] Run `go test ./internal/runtime/wasm`.

### Task 2: Integrate the runtime-neutral adapter

**Files:** Modify `internal/runtime/adapter/adapter.go`, `internal/runtime/adapter/adapter_test.go`.

- [x] Test availability and prepare/start/inspect/logs/stop/cleanup/recover dispatch for WASM.
- [x] Add WASM payloads to opaque prepared and handle values, and dispatch to the runtime.
- [x] Run `go test ./internal/runtime/adapter`.

### Task 3: Wire honest capabilities and startup recovery

**Files:** Modify `internal/admission/admission.go`, `internal/admission/admission_test.go`, `cmd/atomikd/main.go`, `cmd/atomik/main.go`, `internal/controller/controller.go`, `internal/controller/controller_test.go`, `internal/api/server.go`, `internal/api/server_test.go`.

- [x] Test admission rejects WASM without required memory ceiling and rejects unsupported hard CPU/PID limits and required network/security capabilities.
- [x] Wire the in-process runtime into daemon composition, local CLI validation, node runtime eligibility, and API capability output.
- [x] Test daemon restart re-plans and restarts an active WASM desired generation while native/OCI unknown identity handling stays unchanged.
- [x] Run focused admission, CLI, controller, and API tests.

### Task 4: Document and verify milestone 0.8

**Files:** Modify `README.md`, `DESIGN.md`, platform plan, and add a WASI example under `examples/`.

- [x] Document preview1 compatibility, host access restrictions, memory-cap scope, unavailable CPU/PID ceilings, restart interruption, and trusted-host limitation.
- [x] Run `go test ./...`, `go test -race ./...`, `go vet ./...`, Linux AMD64/ARM64 builds, and `git diff --check`.
- [ ] Commit and push the verified milestone; confirm GitHub CI and CodeQL.
