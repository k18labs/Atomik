# Etcd Release Gates in CI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Run Atomik's real Etcd quorum, assignment fencing, agent response-loss and quorum-loss, snapshot recovery, and fail-closed tests automatically in CI.

**Architecture:** Add a CI job that provisions the repository's isolated three-member Etcd Docker Compose fixture through the Make target. Keep the POSIX and PowerShell runners aligned on the same six test functions, exercising the agent test in both response-loss modes.

**Tech Stack:** Go 1.27.4, GitHub Actions, Docker Compose, Etcd 3.7.3.

**Spec:** `DESIGN.md` sections 19 and 22; `docs/adr/0003-high-availability-state-backend.md`.

## Global Constraints

- SQLite remains the default state backend; Etcd remains experimental until all release gates are satisfied.
- CI uses short-lived test-only TLS credentials and an isolated GitHub-hosted runner.
- Distributed agents remain disabled until restart, partition, and recovery behavior is proven.

## Review Focus

- Docker fixture startup failure must fail the job and clean up containers and temporary credentials.
- Missing any one of the six integration test functions or either agent failure mode must fail the CI job.
- The Etcd job must not grant repository write or OIDC permissions.
- The change must not enable Etcd or distributed agents in the production daemon.

---

### Task 1: Make the full Etcd release-gate suite routine

**Files:**
- Modify: `.github/workflows/ci.yml`
- Modify: `Makefile`
- Modify: `README.md`

**Interfaces:**
- Reuse `testdata/etcd/docker-compose.yml` and `scripts/etcd-integration-certs` as the isolated fixture; keep `scripts/test-etcd-integration.ps1` and the Make target aligned.

- [x] Add a CI job that runs the integration target on a GitHub-hosted Ubuntu runner with Go and Docker Compose available.
- [x] Run all six named release-gate test functions in the Make target and exercise the agent test with both response-loss and quorum-loss conditions. Bond backend conformance additionally verifies ready endpoint views fail closed during a real Etcd quorum loss and recover after quorum returns; live Linux provider reconciliation during that outage remains a separate Bond release gate.
- [x] Update README to state which gates CI executes while preserving the experimental status and caveats.
- [x] Run the suite locally, run formatting and static checks, cross-build Linux amd64/arm64, run the race suite, and parse the workflow YAML.
