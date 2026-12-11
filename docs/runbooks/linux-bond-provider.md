# Linux Bond provider

The native Linux Bond provider connects enrolled agents with a kernel WireGuard overlay and gives each bonded workload its own network namespace, veth pair, nftables policy, and local DNS resolver. Bonds are supported only for native workloads on Linux amd64 and arm64. OCI, WASI, Windows, and standalone mode do not provide Bond enforcement.

## Host requirements

- Linux with network namespaces, veth, nftables, kernel WireGuard support, and the `NFT_META_TIME_NS` nftables metadata expression (kernel nf_tables UAPI key 30). The provider uses this kernel timestamp to enforce absolute authorization deadlines even if a netlink update is delayed.
- Agent privileges to create namespaces and interfaces, configure routes and WireGuard, and manage the Atomik-owned nftables table. The provider requires `CAP_SYS_ADMIN` and `CAP_NET_ADMIN`; do not grant these capabilities to workloads.
- Host IPv4 forwarding must be enabled. Configure the host firewall to permit forwarding between Atomik-managed workload veth interfaces (`akv*`) and the node WireGuard interface (`akwg0`) in both directions. Keep unrelated forwarding denied; per-workload nftables policy enforces each Bond tuple before packets leave its namespace.
- A routable underlay IP address and UDP reachability on the configured WireGuard listen port between every participating node.
- A unique, non-overlapping private IPv4 overlay allocation for each node. Workload IPv6 is not supported by this provider version.
- A dedicated nonzero UID and GID used for workload processes.
- A private, persistent state directory writable only by the agent service account. Keep it across restarts; it contains the node's private WireGuard key and provider journal.

## Configure an agent

Start the distributed agent with Bonds explicitly enabled and configure the same values in its service unit:

```sh
atomikd agent \
  --node-id node-a \
  --enable-bonds \
  --bond-underlay-address 192.0.2.10 \
  --bond-listen-port 51820 \
  --bond-overlay-cidr 10.80.0.0/24 \
  --bond-state-dir /var/lib/atomik/bonds \
  --bond-workload-uid 10001 \
  --bond-workload-gid 10001
```

Use a different reachable underlay address and private overlay CIDR on each node. Overlay allocations must not overlap. The agent creates and retains its WireGuard private key locally, then registers only its public key and network addresses over the enrolled-node mTLS channel. Peer roster reads and updates require an approved node certificate. Unapproved nodes are excluded from the roster.

The service manager should grant the network capabilities only to the Atomik agent process, keep its state directory mode `0700`, and prevent workload users from accessing the key or journal. Workloads inherit the configured dedicated UID/GID and receive no host network administration capability.

## Workload policy

Declare a service identity and explicit Bonds in the workload manifest. Each Bond names a destination as `namespace/name`, a protocol, and allowed destination ports. Only ready, authenticated endpoints for those identities are discoverable. DNS names use `<service>.<namespace>.svc.atomik`; DNS is discovery only, while nftables enforces the authorized source, destination, protocol, and port tuples. Public exposure and arbitrary egress are not enabled by Bonds.

Use a process or application health check where the workload needs more than process liveness for readiness. On health or policy failure the agent withdraws readiness before changing or removing the endpoint. A failed provider check leaves the workload unready.

## Operations

- Keep underlay addresses, overlay CIDRs, UDP ports, and node public keys consistent with the enrolled-node registry. Key rotation is published as a newer overlay version; the provider replaces its peer roster from that authenticated snapshot.
- Back up the agent state directory only while preserving its private permissions. Restore it with the same node identity and validate the private key and provider journal before starting workloads.
- Do not delete namespaces, WireGuard interfaces, veth links, routes, or nftables state manually while assignments are running. Stop assignments through Atomik so endpoint withdrawal and exact-epoch cleanup can be confirmed.
- If the agent cannot verify provider state or process identity, it fails closed and retains assignment capacity until cleanup is confirmed.

## Verification status

Portable Go tests and Linux provider unit tests cover policy construction, journal behavior, peer rotation/removal, namespace launch evidence, restart recovery, and rollback with fake kernel operations. On 2026-12-11, the current-main source at `ae5826a973fc32d5bb2ce14f240edc097176eef4` passed `go vet ./...` and `go build ./...`; its race-enabled full Go suite passed after correcting the invalid real-namespace health-check fixture on the `validation/linux-health-fixture` branch. The same corrected source passed `TestLinuxPrivilegedIntegration` under WSL2 Ubuntu 24.04 on an AMD64 developer host. This test exercised allowed and denied TCP/UDP traffic, endpoint DNS and cleanup over a real two-node WireGuard path. It is not representative target-hardware evidence. Push and pull request CI also runs the live multi-node packet path on isolated native Linux amd64 and arm64 runners. An amd64 Etcd integration gate verifies Bond traffic during quorum loss, traffic denial after authenticated view expiry, and provider reconciliation after quorum recovery; that gate was not rerun locally in this validation pass. Production claims remain gated on representative target hardware and underlay validation, full performance and recovery measurements, a published release with verified SBOM and provenance attestations, and a separate independent security review.
