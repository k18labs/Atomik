# Cross-Node Linux Bonds Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` to execute this plan task-by-task and review each deliverable.

**Goal:** Enforce and discover cross-node Bonds for native Linux workloads using WireGuard, isolated network namespaces, nftables, and assignment-fenced endpoint state.

**Architecture:** Add a versioned Bond provider and endpoint catalog to the existing authenticated distributed-agent control plane. Agents exchange public WireGuard configuration and assignment-scoped views over enrolled-node mTLS; each agent installs a per-workload network namespace and default-deny policy before launching the pinned native executable. Exact provider-proved endpoint claims reserve addresses before health checks, but only ready endpoints appear in outbound discovery and DNS. Destination views contain only claimed/ready incoming source assignments authorized by the pinned Bond policy. Exact assignment epochs govern recovery and cleanup.

**Tech Stack:** Go 1.27.4, SQLite and Etcd state backends, existing node mTLS API, Linux network namespaces, WireGuard (`golang.zx2c4.com/wireguard/wgctrl` at `v0.0.0-20241231184526-a9ab2273dd10`), rtnetlink (`github.com/vishvananda/netlink v1.3.1`), nftables (`github.com/google/nftables v0.3.0`), DNS (`github.com/miekg/dns v1.1.74`).

**Spec:** `docs/superpowers/specs/2026-12-09-cross-node-bonds-design.md`

## Global Constraints

- Change Atomik only; preserve Apache-2.0.
- Support native Linux amd64 and arm64 only in the first version.
- Require operator-configured reachable underlay addresses and non-overlapping RFC1918 IPv4 overlay CIDRs; never infer routability from a control-plane connection.
- Generate and retain private keys locally; exchange public keys only over authenticated enrolled-node control.
- Use `namespace/name` service identity. Accept TCP and UDP with non-zero uint16 ports.
- Install namespace and policy before exec; default deny; do not mutate global host firewall policy.
- Bind overlay, endpoint, namespace, and policy state to node identity and atom/generation/replica/assignment/fencing epoch.
- Never release capacity on lease expiry alone; confirm process exit and exact-epoch cleanup first.
- Keep OCI, WASI, Windows, public ingress, unrestricted egress, and unsupported modes fail-closed.

**Ruling:** The first Linux provider supports IPv4 overlays only. The earlier ULA allowance was broader than the implemented kernel policy: IPv6 neighbor discovery and firewall behavior are not implemented. IPv6 remains unsupported and fail-closed until its dataplane and privileged tests exist.

## Review Focus

1. **Stale epoch cleanup:** prove a delayed stop cannot remove a newer peer, IP, route, DNS record, or nftables rule.
2. **Pre-exec traffic window:** prove no user executable runs before namespace and default-deny policy verification.
3. **Agent privilege inheritance:** prove workload children cannot administer the host network or escape into the host network namespace.
4. **Partition and recovery:** prove lease expiry, daemon restart, and ambiguous process identity never release an endpoint while the old process may still send traffic.
5. **Snapshot authorization:** prove agents receive only authenticated, monotonic peer and endpoint views and DNS never exposes unauthorized endpoints.

---

### Task 1: Define network configuration and typed provider contracts

**Files:**
- Modify: `internal/domain/types.go`
- Modify: `internal/config/config.go`
- Modify: `internal/config/config_test.go`
- Modify: `cmd/atomikd/agent_mode.go`
- Modify: `cmd/atomikd/agent_mode_test.go`
- Create: `internal/network/provider.go`
- Create: `internal/network/provider_test.go`
- Modify: `internal/admission/admission.go`
- Modify: `internal/admission/admission_test.go`

**Interfaces:**
- `ProviderCapabilities` reports provider version, Linux architectures, protocols, and required host privileges; it does not assert per-assignment enforcement.
- `AssignmentIdentity` contains atom ID, generation, replica, assignment ID, and fencing epoch.
- `InstallRequest` contains the immutable Atom spec, assignment identity, node identity, local endpoint, authorized destination endpoints, and a monotonic network-view version.
- `Evidence` contains provider version, assignment identity, namespace inode, workload/overlay addresses, policy digest, view version, and verification time.
- `Provider` exposes `Prepare`, `Install`, `Verify`, `Recover`, `Withdraw`, and `Remove` with contexts and typed evidence/errors.

- [x] Add failing tests for malformed underlay address, invalid overlay CIDR and pairwise overlap, unsupported protocol, port zero, source identity mismatch, and namespace/name destination parsing.
- [x] Run `go test ./internal/config ./internal/admission ./internal/network` and confirm each new test fails for the intended missing contract.
- [x] Add workload-manifest parsing tests for namespace/name service identity and operator configuration tests for underlay address, UDP listen port, overlay allocation, and private state directory. Keep daemon networking settings separate from workload manifests.
- [x] Wire validated operator network settings from `cmd/atomikd/agent_mode.go` into the provider and reject enabling Bonds when required settings are absent.
- [x] Add typed versioned provider and evidence models with strict identity validation, native-runtime/private-network enforcement, and canonical policy digest computation.
- [x] Run the focused tests and `go test ./internal/config ./internal/admission ./internal/network`.

### Task 2: Persist node peer and workload endpoint state in both backends

**Files:**
- Modify: `internal/state/nodes.go`
- Modify: `internal/state/assignments.go`
- Modify: `internal/state/backend.go`
- Modify: `internal/state/etcd_node_backend.go`
- Modify: `internal/state/etcd_assignment_agent_backend.go`
- Create: `internal/state/network_backend.go`
- Create: `internal/state/network_backend_test.go`
- Modify: `internal/state/store.go` (SQLite schema version and migrations)
- Modify: relevant SQLite/Etcd backend conformance tests and snapshot migration files

**Interfaces:**
- `PublishNodeOverlay(ctx, nodeID, certificateFingerprint, expectedVersion, overlay NodeOverlay) (NodeOverlay, error)` accepts only an enrolled node's authenticated heartbeat identity and advances its monotonic version.
- `PublishAssignmentEndpoint(ctx, nodeID, certificateFingerprint, identity AssignmentIdentity, expectedVersion, endpoint EndpointRecord) (EndpointRecord, error)` is idempotent for the same epoch and rejects stale epochs.
- `WithdrawAssignmentEndpoint(ctx, nodeID, certificateFingerprint, identity AssignmentIdentity) error` withdraws only the exact current assignment epoch.
- `ListBondNetworkView(ctx, nodeID, atomID, generation) (NetworkView, error)` returns only peers and ready endpoints authorized for that source Atom's Bonds.
- Endpoint records have distinct `claimed`, `ready`, and `withdrawn` states. `ClaimAssignmentEndpoint` reserves the exact provider-evidenced endpoint before health without advertising it in outbound endpoint discovery.
- `ListBondNetworkViewForAssignment(ctx,nodeID,identity)` verifies exact node/assignment/replica/generation/fencing epoch and returns incoming `IngressRules` only from live claimed/ready source assignments whose pinned Bond policy targets this destination service. Rules include exact source endpoint, protocol, ports, and proof/lease-bounded deadline.

- [x] Add shared backend conformance tests for unauthorized node, stale version, stale fencing epoch, duplicate publish, endpoint withdrawal, and authorization filtering.
- [x] Test atomic overlay publication rejects a prefix overlapping another enrolled node's allocation.
- [x] Verify RED against SQLite and Etcd implementations.
- [x] Add versioned records and atomic compare-and-set transactions to SQLite and Etcd; preserve snapshot/restore and migration validation.
- [x] Run `go test ./internal/state` and Etcd integration conformance for the new methods.

### Task 3: Add authenticated agent API for network views and readiness

**Files:**
- Modify: `internal/agent/assignment_handler.go`
- Modify: `internal/agent/assignment_client.go`
- Modify: `internal/agent/client.go`
- Modify: `internal/agent/handler.go`
- Modify: `internal/agent/handler_test.go`
- Modify: `internal/agent/assignment_handler.go`
- Modify: `internal/agent/assignments_test.go`
- Modify: `internal/agent/assignments_test.go`
- Modify: `cmd/atomikd/agent_mode.go`

**Interfaces:**
- `GetBondNetworkView(ctx, nodeID, atomID, generation) (NetworkView, error)` uses the existing node mTLS identity and returns a versioned, authorization-filtered view.
- GET views require exact `AssignmentIdentity`; a node-scoped view without assignment identity cannot authorize destination ingress.
- `ClaimBondEndpoint` validates provider evidence and the exact destination-scoped view digest, then persists a non-ready claim. Healthy publication transitions the claim to ready; withdrawal tombstones the exact epoch.
- `PublishBondEndpoint(ctx, nodeID, identity, evidence, health) error` validates certificate/node binding, assignment epoch, provider version, evidence digest, and health state.
- Assignment envelopes carry the network-view version needed to reject stale snapshots; no private key is ever serialized.

- [x] Add tests proving unregistered, revoked, wrong-certificate, stale-epoch, wrong-source, and non-monotonic view requests are rejected; verify `<name>.<namespace>.svc.atomik` resolution exposes no endpoint without a matching Bond.
- [x] Run focused API/agent tests and observe expected failures.
- [x] Implement handlers/client serialization using existing mutual TLS and node authorization middleware; ensure logs omit public/private key material and endpoint secrets.
- [x] Run `go test ./internal/api ./internal/agent` and Etcd-backed agent integration tests.

### Task 4: Implement Linux WireGuard, namespace, veth, nftables, and DNS primitives

**Files:**
- Create: `internal/network/linux/provider_linux.go`
- Create: `internal/network/linux/wireguard_linux.go`
- Create: `internal/network/linux/namespace_linux.go`
- Create: `internal/network/linux/firewall_linux.go`
- Create: `internal/network/linux/dns_linux.go`
- Create: corresponding unit and privileged Linux integration tests
- Modify: `go.mod`, `go.sum`

**Interfaces:**
- `NewLinuxProvider(Config, StateStore, KernelOps) (*Provider, error)` validates host configuration and supports injectable kernel operations.
- `Provider.ReserveEndpoint(ctx, AssignmentIdentity)` deterministically reserves a collision-safe address from the node overlay allocation; Task 6 places this exact address in `InstallRequest.LocalEndpoint`, and `Prepare` refuses to silently substitute a different address.
- `InstallRequest` carries validated `NodePeer` records (node ID, underlay address/port, overlay prefix, public WireGuard key) from the authenticated network view; peers are sorted into the canonical policy digest.
- `InstallRequest` also carries exact destination-scoped `IngressRules` (source endpoint, TCP/UDP ports, proof deadline); broad ingress is never inferred. Both peer and ingress sets are included in the canonical policy digest.
- `(*Provider).Prepare(ctx, InstallRequest) (PreparedNetwork, error)` verifies the exact durable address reservation and records intent before kernel changes.
- `(*Provider).Install(ctx, PreparedNetwork) (Evidence, error)` installs WireGuard peers/routes, per-assignment namespace/veth, DNS authorization, and Atomik-owned nftables policy, then reads kernel state back before returning evidence.
- `Provider.Reconcile(ctx, InstallRequest, prior Evidence)` updates a live exact-epoch assignment for a newer view; shared node WireGuard peers/routes are reference-counted across assignment journals, while firewall/DNS policy remains per workload.
- Each workload namespace uses an assignment-specific DNS listener bound to its host-side veth gateway and an immutable resolver configuration file; only that workload's veth may query that listener. Resolver configuration must not modify the host resolver.
- `(*Provider).Remove(ctx, AssignmentIdentity, Evidence) error` deletes only kernel objects whose ownership metadata and fencing epoch match the evidence.

- [x] Test input-to-kernel conversion with fake `KernelOps`: deterministic interface names, no shell or raw manifest strings, TCP/UDP/port ranges, exact source/destination sets, default drop, same-node and cross-node routes.
- [x] Test failure rollback at each install step and prove rollback does not remove resources owned by another epoch.
- [x] Implement real kernel operations with the pinned Go modules in the Tech Stack; use no global chain flush and no subprocess shell.
- [x] Add Linux privileged tests gated by `ATOMIK_NETWORK_INTEGRATION=1` that create two local WireGuard peers and namespaces, verify allowed ports, denied ports, endpoint DNS answers, and cleanup.
- [x] Run focused unit tests and privileged tests on native Linux amd64 and arm64; skip with an explicit reason only when the host lacks required kernel support.

### Task 5: Add a pre-exec namespace launcher without weakening native identity

**Files:**
- Modify: `internal/runtime/native/runtime.go`
- Modify: `internal/runtime/native/process_linux.go`
- Modify: `internal/runtime/native/recovery_linux.go`
- Modify: `internal/runtime/native/recovery.go`
- Create: internal launcher and recovery tests
- Modify: `cmd/atomikd/main.go` or release packaging if a helper executable is required

**Interfaces:**
- Add `StartOwnedInNetwork(ctx, prepared, owner, launch NetworkLaunch) (Handle, error)` while keeping existing non-network starts unchanged.
- `NetworkLaunch` carries only provider-owned namespace and resolver-configuration file handles plus verified privilege-drop settings; it cannot accept arbitrary user commands. `OpenNamespace` and `OpenResolverConfig` return provider-prepared descriptors for the Task 5 launcher to pin and bind into the child.
- Linux `SysProcAttr` construction merges `Setpgid`, `CLONE_NEWNET`, existing cgroup-v2 `UseCgroupFD`, and process identity settings instead of replacing them.

- [x] Add failing tests for namespace creation before executable entry, signed FD pinning, cgroup + netns combinations, child capability removal, launcher handshake cancellation, and recovery metadata matching.
- [x] Verify tests fail before implementation and pass afterward.
- [x] Implement a bounded, authenticated parent/launcher handshake so the workload remains blocked until provider verification succeeds; execute the verified artifact descriptor in the same PID/process group.
- [x] Persist namespace inode and provider evidence in recovery state; reject ambiguous adoption and refuse unsafe signal/cleanup fallbacks.
- [x] Run `go test ./internal/runtime/native` including Linux recovery and cgroup tests.

### Task 6: Reconcile endpoints, health, DNS views, and cleanup in the agent

**Files:**
- Modify: `internal/agent/assignment_worker.go`
- Modify: `internal/agent/assignment_worker_test.go`
- Modify: `internal/agent/stop_confirmation_journal.go`
- Modify: `internal/agent/stop_confirmation_journal_test.go`
- Modify: `cmd/atomikd/agent_mode.go`

**Interfaces:**
- `AssignmentWorker` receives a `network.Provider` and authenticated network-control client.
- `managedAssignment` persists provider evidence and endpoint publication version with its assignment epoch.
- `startProposal` installs/verifies networking before invoking `StartOwnedInNetwork`; readiness publication follows process and configured health checks.
- Stop flow withdraws endpoints before process termination, confirms exit, removes exact-epoch networking, then acknowledges stop and releases reservation.

- [x] Add failing tests for no-exec-before-network-ready, health-gated endpoint publication, lease expiry, control-plane loss, endpoint withdrawal, exact-epoch cleanup, and provider recovery after worker restart.
- [x] Implement endpoint publication and renewal; keep existing firewall restrictions active while process exit is uncertain.
- [x] Implement configured `HealthCheck` evaluation for distributed native assignments; without a configured probe use identity-checked process liveness.
- [x] Ensure missing destinations remain pending/retryable and unsupported runtime/provider conditions never launch.
- [x] Run `go test ./internal/agent` and agent assignment integration tests.

### Task 7: Make scheduling and controller readiness Bond-aware

**Files:**
- Modify: `internal/scheduler/scheduler.go`
- Modify: `internal/scheduler/scheduler_test.go`
- Modify: `internal/controller/controller.go`
- Modify: `internal/controller/controller_test.go`
- Modify: `internal/admission/admission.go`

- [x] Add failing tests for unresolved destinations, cross-namespace identity, destination readiness changes, rolling replacement overlap, and required provider/host-configuration gaps.
- [x] Keep unresolved required destinations pending with a stable condition/reason; do not create a partial endpoint policy or consume placement reservation before a destination is routable.
- [x] Filter candidate nodes to Linux-native Bond-capable agents with valid underlay/overlay configuration and authenticated current peer state.
- [x] Ensure readiness requires both provider evidence and configured workload health; any drift withdraws endpoint advertisement before new traffic is permitted.
- [x] Run `go test ./internal/scheduler ./internal/controller ./internal/admission`.

### Task 8: Add cross-node failure tests, CI gates, documentation, and operational setup

**Files:**
- Create: `internal/network` end-to-end Linux integration suite
- Modify: `.github/workflows/ci.yml`
- Modify: `DESIGN.md`
- Modify: `README.md`
- Create: `docs/runbooks/linux-bond-provider.md`
- Modify: `docs/adr/0002-artifact-trust-and-bond-enforcement.md`

- [x] Add privileged end-to-end coverage for node-key rotation, stale-epoch cleanup rejection, tunnel loss, provider restart recovery, endpoint withdrawal, policy drift, and fail-closed behavior for expired network views on native amd64 and arm64 runners.
- [x] Exercise the live Linux Bond provider and traffic path while its authenticated network-view control plane loses Etcd quorum, then verify provider reconciliation after quorum returns. CI verified live TCP traffic remained available with 1m28s remaining on both authenticated view requests, stopped after those views expired, and recovered after the Etcd quorum and providers were restored (98.6s test on native Linux amd64).
- [x] Add privileged Linux CI jobs for amd64 and arm64 which verify actual WireGuard, namespace, DNS, and nftables behavior; keep ordinary unprivileged jobs independent.
- [x] Update ADR 0002 to record the approved Linux provider and keep vNET unchanged.
- [x] Document required privileges, kernel support, underlay port/address, overlay CIDR uniqueness, key-file permissions/rotation, troubleshooting, failure reasons, and unsupported runtimes.
- [x] Run `gofmt`, `go vet ./...`, `go test -race ./...`, `go build ./...`, Linux cross-builds, Etcd integration suite, and privileged network integration on both native architectures.
- [x] Update the platform plan and implementation docs with measured behavior and explicit remaining production gates; commit and push Atomik changes, then verify GitHub Actions and CodeQL.
