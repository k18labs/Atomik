# Independent Atomik Bonds security review handoff

**Status:** Prepared for review; no external reviewer has assessed or endorsed
this document. This handoff is not an audit report and does not close the
independent-review gate.

## Review target

- Repository: `k18labs/Atomik`
- Commit: `30b01330009d555c88f30b10164ad627d5ae3411`
- Scope: Atomik Bonds and the trusted code paths that authorize, install,
  enforce, recover, and remove Bond policy.
- User-facing source link: `https://github.com/k18labs/Atomik/tree/30b01330009d555c88f30b10164ad627d5ae3411`
- Production policy: [SECURITY.md](../../SECURITY.md) says Atomik is experimental
  and must not be relied on for hostile-workload isolation or production
  security guarantees before all release gates and an independent review pass.

## Architecture and trust boundaries

Read these sources first:

- [DESIGN.md](../../DESIGN.md), especially security boundaries and §20.
- [ADR 0002: artifact trust and Bond enforcement](../adr/0002-artifact-trust-and-bond-enforcement.md).
- [Linux Bond provider operations](../runbooks/linux-bond-provider.md).
- [Bond qualification protocol](../../benchmarks/bond-qualification-record.md).
- Codex Security internal scan `d577d7de-1123-4971-ae6e-ab142675ce56`, bound to
  the previous `ae5826a973fc32d5bb2ce14f240edc097176eef4` snapshot (context
  only; it did not cover changes from `01ce855` through the review target, its report
  is stored in the originating Codex environment, and it is not independent).

The host kernel and root administrator are trusted. Review how Atomik enforces
policy against a malicious workload and an unauthorized, stale, or compromised
agent while the kernel and administrator remain trusted. Focus trust
transitions at:

1. Management policy/revision state to the mTLS agent protocol.
2. Approved node certificate identity to assignment and endpoint lifecycle
   operations.
3. Assignment generation and fencing epoch to durable provider state and
   kernel object ownership.
4. Provider evidence and verified namespace descriptors to native workload
   launch, credential drop, and descriptor inheritance.
5. Authenticated node overlay/peer data to WireGuard, routes, nftables, and
   assignment-scoped DNS.
6. Partial failures, restarts, lease/view expiry, and cleanup to readiness,
   endpoint withdrawal, reservation retention, and recovery.

## Required review questions

- Can an unapproved, revoked, stale, or cross-node certificate publish or
  discover endpoints, alter peer state, or transition an assignment?
- Can request parsing, identity confusion, replay, CAS races, or a stale view
  grant traffic outside a declared `namespace/name`, protocol, and port tuple?
- Can forged, replayed, or mismatched provider evidence make an assignment
  ready without matching the installed policy and namespace inode?
- Can route, nftables, DNS, namespace, WireGuard, or key operations adopt or
  remove objects owned by another assignment or by the host?
- Can failure during install, reconcile, withdraw, stop, restart, or cleanup
  release an address/endpoint while a workload may still send traffic?
- Can workload-controlled argv, environment, working directory, file
  descriptors, namespaces, credentials, or inherited capabilities cross the
  native launch boundary before verification and privilege drop?
- Can local unprivileged users read or replace the WireGuard key, provider
  journal, stop-confirmation journal, or resolver snapshots?
- Are any kernel, firewall, IPv6, runtime, or deployment limitations represented
  as stronger enforcement than the implementation proves?

## Existing evidence (not a substitute for review)

- Commit `966b6ae` passes CI and CodeQL. CI covers race-enabled Go tests,
  architecture builds, real Bond packet paths on native Linux amd64/arm64, and
  amd64 Bond recovery during Etcd quorum loss.
- Five-run component benchmark artifacts are linked from
  [benchmarks/README.md](../../benchmarks/README.md); they do not prove
  representative-host performance, Bond capacity, or recovery-time targets.
- A Codex internal security review of the preceding Bond implementation found
  no reportable finding across six surfaces. Its workflow and authorship are
  not independent of this project and it does not satisfy this review request.
- No release tag or release currently exists; SBOM and provenance attestation
  verification for a published release remains open.

## Reviewer record (to be completed by the external reviewer)

- Reviewer name, organization, and relevant qualifications:
- Independence/conflict-of-interest statement:
- Review date and exact commit reviewed:
- Methods, tools, versions, and code/configuration included:
- Threat model and deployment assumptions accepted or changed:
- Findings (severity, affected paths, impact, reproduction, remediation):
- Areas not reviewed and reason:
- Retest evidence for remediated findings:
- Residual risks and required mitigations:
- Overall conclusion and precise guarantees supported:
- Reviewer signature or verifiable report reference:

An incomplete record, internal scan, passing CI run, or unsigned statement is
not an independent review and must not be used to make production claims.
