# Task 4 cross-layer ingress fix report

## Changes

- Assignment-scoped SQLite Bond views now read exact destination authorization, the base outbound view, ingress sources, and peer overlays in one read transaction with one evaluation timestamp and network version.
- Etcd assignment-scoped views pin destination authorization, outbound data, ingress data, revisions, overlays, and node records to one Etcd revision. The pinned base-view helper captures the same evaluation time used by ingress authorization.
- Ingress rules are capped after the final view validity boundary is computed, and agent validation rejects rules that outlive the view.
- Verified endpoint readiness now requires an existing claimed endpoint. Exact claim retries replay their recorded response, and the legacy unverified publication method remains available for older fixtures/import paths.
- Legacy ready endpoint rows with an empty state are normalized to `ready` in serialized outbound views. DNS accepts only explicit ready endpoints.

## Verification

- Added coverage for claim replay, claim-to-ready promotion, legacy imported endpoint normalization, claimed endpoint DNS exclusion, stale ingress deadlines, and deadline capping in both source orders.
- `go test ./internal/state ./internal/agent ./internal/api` passed.

## Limits

- The ingress deadline source-order test exercises the final capping helper directly; privileged and multi-node Linux packet-path validation is tracked separately by the Linux provider work.
