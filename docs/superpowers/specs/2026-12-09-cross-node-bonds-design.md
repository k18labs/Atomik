# Cross-Node Linux Bonds Design

## Intent

Implement the Bond networking described in `DESIGN.md` for trusted native workloads on Linux amd64 and arm64. A Bond names an authorized service relationship, protocol, and ports. Atomik must provide real endpoint discovery and enforce traffic across nodes; it must not report a Bond as active merely because a node advertises a capability.

## Goals

- Place each supported native workload in its own Linux network namespace before its executable starts.
- Connect participating nodes with a kernel WireGuard overlay using operator-configured, routable underlay addresses. A node key is generated and retained by that node; only the public key is exchanged, through the existing enrolled-node mTLS control channel.
- Use `namespace/name` as the stable service identity. A Bond source must identify the declaring Atom; a destination must resolve to one or more current, ready assignments of that service.
- Map the service identity `namespace/name` to the in-overlay DNS name `<name>.<namespace>.svc.atomik`. Each namespace resolver answers this name only for a source that has an authorized Bond to that identity. DNS queries are intercepted locally; arbitrary external DNS and egress remain denied.
- Provide in-namespace service discovery for ready, authorized destinations. Enforce authorization separately in nftables; DNS answers are not access control.
- Default deny workload traffic. Permit only the declared Bond protocols and ports to the resolved destination endpoints. Do not modify global host firewall policy or expose host services.
- Bind every endpoint, overlay peer, route, namespace, and policy to node identity and the complete assignment identity, including fencing epoch. A stale epoch may not replace or remove a newer epoch's state.
- Confirm policy and overlay state before launching the executable or acknowledging the assignment as started. Remove discovery first, confirm workload exit, then clean exact-epoch networking before confirming stop and releasing capacity.
- On restart, verify recovered process identity, namespace inode, interface, peer, and policy against durable assignment state. Ambiguity blocks adoption and unsafe cleanup.
- Preserve Apache-2.0 licensing and make changes only in Atomik.

## Non-goals

- Cross-platform, OCI, WASI, public ingress, host networking, NAT egress, or general-purpose VPN service.
- vNET modifications or reliance on vNET as an Atomik attachment provider.
- Treating a compromised host kernel or administrator as contained.
- Transparent live migration or globally atomic multi-node deployments.

## Approaches considered

1. **Kernel WireGuard with Atomik-managed namespaces and nftables (selected).** Mature kernel dataplane and low overhead; requires Linux WireGuard support plus `CAP_NET_ADMIN` and namespace setup privileges on each agent. Node underlay reachability and overlay CIDRs must be configured by the operator. Unsupported hosts fail closed.
2. **Userspace WireGuard.** Avoids a kernel WireGuard module dependency, but adds a long-running userspace dataplane and resource/packaging overhead; it still requires namespace and interface privileges and the same authenticated peer and service-discovery control plane.
3. **External CNI integration.** Delegates parts of the dataplane, but adds external host configuration and does not provide Atomik's assignment-fenced endpoint catalog or Bond-specific policy lifecycle.

## Architecture and contracts

- The Linux agent owns a versioned provider implementation. It creates an Atomik-scoped WireGuard interface and routes, plus per-assignment namespaces, veth interfaces, and nftables rules. Names and rules are derived from validated opaque IDs, never manifest strings. Operations use netlink or fixed argument vectors; no shell interpolation and no global forwarding-chain flushes.
- Node configuration supplies the tunnel listen port, an explicit reachable underlay address, and a non-overlapping overlay CIDR allocation. The agent generates its private key locally in a mode-0700 state directory. The authenticated control plane stores/distributes public configuration only. Key changes are explicit, authenticated, and fenced; private keys never enter manifests, assignment payloads, or logs.
- The authenticated control plane publishes versioned, node-authorized peer configuration and assignment-scoped workload views. View requests include the exact Atom ID, generation, replica, assignment ID, and fencing epoch; the control plane confirms the assignment belongs to the mTLS node. Ready endpoints include readiness evidence. Endpoint records have distinct `claimed`, `ready`, and `withdrawn` states. A provider-evidenced address claim reserves the exact endpoint after network installation and before health checks, but claims are excluded from outbound endpoint discovery and DNS.
- Destination-scoped views include `IngressRules` only for exact source assignments whose pinned Bond policy targets the destination service. Each rule carries the source endpoint identity/address, protocol, ports, and a deadline bounded by source proof, source lease, destination lease, and view validity. Claims may be used for these incoming rules during health bootstrap; they do not make the source discoverable as a ready service. Agents reject stale versions, invalid transport identity, and non-monotonic assignment epochs.
- A local DNS resolver in each workload network namespace answers only for destinations authorized by that source's Bond set and only while endpoints are ready. It returns overlay addresses. nftables remains authoritative: outbound and inbound permits use exact workload endpoint, protocol, and port selectors; inbound NEW traffic comes only from destination-scoped `IngressRules`, with ESTABLISHED or RELATED return traffic. Endpoint withdrawal precedes process stop; readiness loss revokes DNS and policy before any replacement endpoint is advertised.
- The provider lifecycle is transactional and idempotent: `Prepare` reserves deterministic endpoint identity, `Install` creates namespace/link/route/firewall state and verifies it, `Recover` validates or reconstructs exact-epoch state, and `Remove` deletes only state matching the recorded epoch. A per-assignment journal is durable before launch. Cleanup failure retains the reservation and blocks reassignment.
- The native launcher must enter the prepared namespace before executing the already verified executable descriptor and must not give workloads the agent's network-administration privileges. Existing process identity and cgroup launch settings must continue to work together. Any inability to guarantee pre-exec isolation, privilege separation, or artifact pinning blocks launch.
- The scheduler and controller must ensure every required destination is resolvable and routable before launch. Same-node and cross-node endpoints use one service identity contract. During rollout, old and new generations may be advertised only while their own assignment and policy evidence remains valid.
- Provider evidence is versioned and per-assignment: assignment identity, namespace identity, overlay address, policy digest, provider version, peer/config version, and verification time. Node heartbeat capability is not evidence.

## Readiness, retries, and stop semantics

- For a destination assignment, readiness means its fenced process is confirmed running and any configured `HealthCheck` succeeds. When no probe is configured, process liveness is the readiness check. Agents report endpoint health to the authenticated control plane; endpoints are published only from current assignment epochs.
- A source whose required destination has no ready endpoint remains pending with a specific Bond-destination reason. It is retried on normal reconciliation after endpoint snapshots change; it is not launched with a partial Bond set. Rollouts may retain the previous healthy generation until replacements and their endpoint policies are ready.
- The Bond schema accepts `tcp` and `udp`, with one or more non-zero `uint16` ports, matching the existing domain model. Other protocols and port zero are rejected at admission.
- During a control-plane partition, an agent may keep existing policy only until the assignment lease expires. At lease expiry it stops the process, retains restrictive network policy while exit is uncertain, and removes policy/endpoint state only after runtime identity checks confirm exit. Lease expiry alone does not release capacity. This follows the existing assignment lease and stop-confirmation protocol.
- Process exit evidence is the native runtime's identity-checked exited state (including its existing pidfd/process-group recovery rules). The provider then removes only the assignment's exact-epoch state; the agent confirms the stop and releases the reservation only after provider cleanup succeeds.

## Failure behavior and boundaries

- Missing node address, overlapping/invalid CIDR, unsupported kernel tools/features, missing privileges, unready destination, tunnel loss, control-plane partition, stale epoch, or policy drift blocks readiness and new starts.
- On lease/control loss, keep the existing restrictive policy while stopping the workload. Do not release overlay addresses or reschedule solely because a lease expired; confirmed process exit or a separate verified fence is required.
- If the host cannot prevent the workload from inheriting network-administration privilege or escaping its namespace, the provider must refuse to claim enforcement. Restricted/strong isolation remains unsupported until separately implemented.
- Only native Linux workloads are eligible in the first version. OCI, WASI, Windows, standalone mode without the distributed provider, and unsupported Bonds remain rejected or pending, never silently downgraded.
- Public exposure and unrestricted egress remain unsupported.

## Acceptance criteria

- An allowed cross-node Bond connection succeeds only on declared ports; undeclared protocol/port, unrelated workload, host, and unauthorized service traffic is denied.
- A workload cannot send traffic before its namespace and policy are installed, and cannot acquire agent network-admin privilege.
- Endpoints are discoverable only while ready and authorized. Endpoint removal, stale epochs, restart recovery, key rotation, and node/tunnel loss do not expose traffic or remove newer policy.
- Failure to verify any policy, overlay, process, or cleanup identity leaves the assignment unready and retains capacity until safe cleanup is confirmed.
- Ordinary unit tests cover validation, state transitions, exact-epoch cleanup, and recovery decisions. A privileged Linux integration suite exercises actual namespaces, WireGuard peers, DNS, and nftables on both amd64 and arm64 before production claims.

## Builder decisions still to make

- Select maintained Go netlink/nftables/WireGuard libraries or fixed system tools, based on available packages and reliable rollback semantics.
- Define the authenticated API/state-store representation for peer configuration, exact assignment-scoped views, provider-evidenced claims, ready publication, withdrawn tombstones, and destination-scoped incoming Bond rules with proof/lease deadlines.
- Define safe workload privilege separation compatible with Atomik's existing service installation and artifact-launch identity.
- Land the feature behind disabled capability gates until the authenticated endpoint catalog and privileged Linux integration acceptance criteria are complete.
