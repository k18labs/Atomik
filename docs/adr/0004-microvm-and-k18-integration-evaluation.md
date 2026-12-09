# ADR 0004: MicroVM and K18 integration evaluation

**Status:** Evaluated; no microVM or new K18 runtime adapter selected  
**Date:** 2026-12-09

## Context

Atomik currently supervises trusted native processes, delegates OCI lifecycle to
an existing engine, and runs WASI modules with explicit host capabilities.
`RuntimeMicroVM` is reserved in the domain model but has no runtime adapter. K18
projects have distinct roles and guarantees; sharing an organization name does
not make them interchangeable as workload isolation providers.

## Decision

- Keep Firecracker as the leading microVM candidate, not an enabled runtime. Its
  documented target is Linux on x86-64 or AArch64 with access to KVM and
  `/dev/kvm`. Production use is expected to run under its jailer or an equally
  restrictive boundary, including namespaces, cgroups, resource limits,
  privilege drop, and seccomp. A daemon flag that launches an unjailed VMM is
  not an acceptable first implementation.
- Do not implement a microVM adapter until Atomik can securely provision
  digest-pinned guest kernels and root filesystems, own the Firecracker API
  socket, manage TAP/network policy through an authenticated provider, recover
  VMM identity across daemon restart, and fence stale generations through
  prepare/start/stop/cleanup. The adapter must fail closed if KVM, jailer,
  storage, network enforcement, or recovery evidence is unavailable.
- Do not treat k18-arm as a guest image or microVM runtime. Its documented
  direction is a freestanding AArch64 UEFI system and kernel, which is a
  potential future host platform project, not an Atomik-managed guest runtime.
- Keep memguard optional and limited to compatible applications that link and
  initialize its in-process allocator. It does not isolate a process and cannot
  be advertised as memory protection for arbitrary native or OCI workloads.
- Keep Relay in the optional ingress/connectivity category. Its configured
  reverse-proxy routes do not provide assignment-scoped east-west network
  policy and cannot enforce Bonds.
- Keep Seal integration as currently implemented: operator-managed Seal v1
  detached Ed25519 file signatures are verified for Linux native and WASI
  artifacts. OCI signature verification remains unsupported.
- Keep vNET unavailable as an Atomik Bond provider until it exposes an
  authenticated agent-control path and a workload-attachment API that returns
  assignment-scoped install, recovery, and cleanup evidence. Its current
  desired-state network policy and local dataplane do not establish those
  Atomik guarantees.

## Consequences

Atomik continues to report microVM and unsupported K18 capabilities as
unavailable. This evaluation does not enable new execution paths. It avoids
using an unjailed VMM, an in-process allocator, a reverse proxy, or a desired
network policy record as a substitute for verified workload isolation or Bond
enforcement.

## References

- [Firecracker getting started](https://github.com/firecracker-microvm/firecracker/blob/main/docs/getting-started.md)
- [Firecracker production host recommendations](https://github.com/firecracker-microvm/firecracker/blob/main/docs/prod-host-setup.md)
- [Firecracker seccomp](https://github.com/firecracker-microvm/firecracker/blob/main/docs/seccomp.md)
- [Atomik artifact signature verification](../artifact-signatures.md)
- [ADR 0002: Artifact trust and Bond enforcement](0002-artifact-trust-and-bond-enforcement.md)
