# Task 4 implementation report

## Scope delivered

- Added the Linux WireGuard, namespace, veth, routes, per-workload nftables, and authoritative DNS provider primitives. The provider uses exact assignment fencing, durable address/ownership reservations, monotonic full-view reconciliation, and a node-scoped WireGuard peer union.
- Added the cross-node peer contract to `network.InstallRequest`; peer configs validate keys, addresses, ports, node identity, non-overlapping prefixes, and endpoint-prefix membership. Public keys are carried in request views; private keys stay in the local 0600 state file.
- Added `ReserveEndpoint` and `NetworkLaunch.OpenResolverConfig()` for Task 6 and Task 5 handoffs. IPv4/IPv6 forwarding is checked but never changed on the host.
- Added fake-KernelOps rollback, ownership, address, shared-peer-reference, reconciliation, and actual UDP/TCP DNS listener tests.
- Added a real privileged integration test path gated by `ATOMIK_NETWORK_INTEGRATION=1`. It builds a temporary node-B network namespace behind an owned underlay veth, a separate destination workload namespace/veth, and a second WireGuard peer. It checks TCP/UDP 443 echo, TCP/UDP 444 denial, the authorized DNS endpoint answer, and provider assignment cleanup. Host forwarding and capabilities are preflighted; only forwarding inside the disposable node-B namespace is enabled by the test.

## Verification

```text
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -o %TEMP%\atomik-integration.test ./internal/network/linux
exit 0
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c -o %TEMP%\atomik-integration-arm64.test ./internal/network/linux
exit 0
go test ./internal/network -count=1
ok github.com/k18labs/atomik/internal/network 0.042s
wsl.exe bash -lc 'ATOMIK_NETWORK_INTEGRATION=1 /mnt/c/Users/imattas/AppData/Local/Temp/atomik-integration.test -test.v'
```

The Linux test binary passed all unprivileged tests. The gated real dataplane test reported:

```text
SKIP: privileged Bond dataplane integration skipped: effective CAP_NET_ADMIN missing (CapEff=0000000000000000)
```

The WSL2 kernel is `6.18.58.1-microsoft-standard-WSL2`; this account has no effective `CAP_NET_ADMIN` or `CAP_SYS_ADMIN`. Thus the real WireGuard/nftables packet path was not run here; this is not evidence of production dataplane enforcement. The gated test is compiled and ready for a privileged Linux runner, but its live assertions remain unverified locally.

`git diff --check` passed (Git reported only working-tree LF/CRLF normalization notices).

## Review follow-up: destination-scoped ingress and claims

- Added durable endpoint states `claimed`, `ready`, and `withdrawn`; snapshot validation/import/export preserve the claimed state and require provider evidence. Claims reserve addresses but remain out of ready endpoint discovery and DNS.
- Added exact-assignment network views keyed by atom, generation, replica, assignment ID, and fencing epoch. Destination views include only incoming rules from live, proved source assignments whose pinned Bond targets the destination service. Rules carry exact source endpoint, protocol, ports, and the minimum of source proof/lease and destination/view deadlines.
- Added authenticated claim POST and assignment-scoped GET routes. Provider evidence is checked against the destination-scoped policy digest; Task3 endpoint publication now includes authenticated peer and ingress data in that digest.
- Updated the approved design spec and implementation plan with claim bootstrap, ingress authorization, and discovery behavior.
- Added conformance coverage for wrong node/assignment, stale epoch, lease expiry, revoked destination, unbonded claimed source exclusion, migration persistence, and claim visibility only in exact inbound rules. Provider digest tests verify exact source identity, protocol, ports, and deadline affect the digest.
- `go test ./internal/network ./internal/state ./internal/agent ./internal/api -count=1 -timeout=120s` passed. Linux provider tests cross-compiled for amd64 and arm64 and passed on WSL2. `atomikd` and the four affected package test binaries cross-compiled for both architectures.
- The gated integration still skips locally because WSL2 reports `CapEff=0000000000000000` and lacks `CAP_NET_ADMIN`. Actual packet enforcement remains unverified here.

Further review items remain under correction, including canonical full nftables readback and additional route/namespace ownership audits; this follow-up does not claim those are complete.
