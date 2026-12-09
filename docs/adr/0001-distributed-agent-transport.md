# ADR 0001: Distributed agent transport and enrollment

**Status:** Accepted for the initial distributed-agent implementation  
**Date:** 2026-12-09

## Context

Atomik currently supports a loopback management API and standalone native
execution. Distributed mode needs administrator-approved node identity,
authenticated heartbeats, replay-safe assignment generations, bounded leases,
and safe behavior when the control plane is unreachable. The design specifies
an authenticated TLS channel and identifies gRPC as a candidate; it does not
freeze a transport or a certificate issuance system.

## Decision

- Use HTTPS with mutual TLS and the existing bounded HTTP/JSON conventions for
  the first agent control channel. This reuses the current API runtime and does
  not add a second RPC dependency. The wire protocol remains versioned.
- Require operators to provision certificates from their trusted CA. Atomik
  stores the approved node ID and SHA-256 certificate fingerprint, not private
  keys, and rejects heartbeats for unknown or revoked fingerprints.
- Enroll nodes through an authenticated administrator operation. Enrollment
  does not grant workload placement until the node has sent a validated,
  authenticated capability heartbeat.
- Treat lease expiry as loss of node liveness only. It is not proof that a
  workload stopped. Exclusive work is not reassigned unless termination or a
  separate fencing action is confirmed.
- Keep distributed scheduling disabled until assignment generations,
  reservation transactions, lease renewal, and partition recovery tests are
  integrated. Do not advertise the feature based on enrollment or heartbeat
  support alone.

## Consequences

Operators must manage a CA and client certificates. This avoids custom
cryptography and makes revocation explicit, while requiring a separate
certificate rotation workflow. HTTP/JSON is straightforward to inspect and
version; a later move to gRPC would require compatibility review. The first
implementation must keep heartbeat and assignment payloads bounded and avoid
logging certificate material or workload secrets.

## Alternatives considered

- **Bearer tokens over TLS:** simpler provisioning but creates a reusable
  credential with weaker channel binding; not selected for node identity.
- **gRPC over mTLS:** typed streaming can suit long-lived control channels,
  but adds dependency and protocol machinery before message semantics have
  stabilized; reconsider after the first agent protocol is measured.
- **Atomik-issued certificates:** convenient enrollment, but requires a secure
  CA and certificate lifecycle service inside the control plane; outside the
  initial standalone milestone.
