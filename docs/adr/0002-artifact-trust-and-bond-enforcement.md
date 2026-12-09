# ADR 0002: Artifact trust and Bond enforcement

**Status:** Seal v1 verifier implemented for Linux native and WASI files; Bond provider remains pending
**Date:** 2026-12-09

## Context

Atomik accepts immutable artifact digests and has optional signature and Bond
requirements. Required protections must block execution when unavailable, and a
node capability report is scheduling input rather than proof that enforcement
occurred. The `seal` project provides detached Ed25519 signatures with explicit
public-key selection. Its signature record identifies a signer but does not
establish trust. The `vNET` project provides desired-state network policy and
local dataplane reconciliation, but does not currently expose an Atomik
workload-attachment API or node-authenticated control channel.

## Decision

### Artifact signature trust

- Verify the exact immutable artifact bytes named by the admitted SHA-256 digest
  against a detached Seal file signature before any runtime can start the
  workload. Recheck at the last trusted launch boundary so a prepared artifact
  cannot be swapped after verification.
- Obtain the detached signature and trusted public key through separate,
  operator-controlled inputs. Never accept a trust key or signature sidecar
  supplied only by the artifact itself.
- Keep trust keys in administrator-managed local configuration, referenced by
  stable key fingerprint. Support explicit key rotation and removal; do not
  invent online key discovery or implicit trust-on-first-use.
- Reject required signature verification unless both the verifier and an
  applicable trusted key are configured. A valid signature from an unknown key
  is rejected. The Seal v1 detached Ed25519 verifier is implemented for Linux
  native and WASI file artifacts; unsupported runtimes, including OCI, remain
  fail-closed. See [artifact signature verification](../artifact-signatures.md).
- Record only a bounded outcome and reason code. Do not persist signature
  contents, public-key bytes, or artifact data in audit records.

### Bonds and network policy

- Treat Bonds as source workload identity, destination workload identity,
  protocol, and permitted ports. Resolve those identities to concrete runtime
  endpoints only inside the network provider adapter.
- Require a versioned provider contract with explicit capabilities and
  per-assignment install evidence. The provider must confirm policy is active
  before Atomik reports the workload ready, and must report cleanup completion
  before the assignment reservation is released.
- Bind installed policy to Atomik workload ID, generation, replica, and fencing
  epoch. Stale agents must not overwrite or remove policy owned by a newer
  assignment.
- Keep Bonds unsupported unless an adapter can install, verify, recover, and
  remove policy through an authenticated local control surface. A capability
  heartbeat alone is not enforcement evidence.
- Do not claim that existing vNET APIs enforce Atomik Bonds. Reconsider a vNET
  adapter after vNET exposes a narrow workload attachment API and an
  authenticated agent control path.

## Consequences

Signature verification needs an operator-managed trust bundle and a verifier
whose supported Seal format version is pinned and tested. Key rotation is
explicit, and there is no automatic network lookup. Bond enforcement needs a
provider lifecycle tied to assignment recovery and fencing, not only placement
filters. Required policies remain unavailable on nodes until that evidence
exists; optional policies may only be reported as degraded and must never be
described as enforced.

## Alternatives considered

- **Trust the key embedded in a Seal signature:** rejected because the signature
  identifies a key but cannot establish that the operator trusts it.
- **Download trusted keys from an artifact or release endpoint:** rejected
  because the artifact source would control both the content and its trust
  decision.
- **Treat reported node capabilities as enforcement proof:** rejected because
  heartbeat authentication cannot prove a host applied policy or ran the
  verifier.
- **Call vNET's current management API as a Bond adapter:** deferred because it
  manages network desired state, not Atomik assignment-scoped attachments, and
  has no remote agent control channel.
- **Implement a custom signature format or network dataplane:** rejected in
  favor of established Seal formats and an existing provider with a suitable
  future interface.
