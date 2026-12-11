# Atomik Bonds qualification record

Use one record per target platform and release candidate. Keep raw benchmark
JSON, command output, host configuration and recovery logs beside this record.
Do not present developer VMs, emulated architectures or hosted CI runners as
representative operator hardware.

## Repeatable Bond recovery gate

On the target Linux host, check out the exact release candidate and run the
repository's privileged real-network/Etcd integration gate:

```sh
git rev-parse HEAD
uname -a
go version
lscpu
free -h
ip -brief address
nft --version
wg --version
docker version
docker compose version
make test-etcd-bond-integration
```

The command starts an ephemeral three-member TLS Etcd fixture, then runs
`TestLinuxPrivilegedEtcdBondQuorumRecovery` with real WireGuard, namespaces,
nftables and workload traffic while Etcd quorum is lost and restored. Run it at
least five times on each representative target platform and retain each full
stdout/stderr log. Any failed or skipped test is a failed/inconclusive sample,
not a pass. Record the test's observed traffic/readiness/fencing outcomes and
elapsed time for outage detection, safe view expiry, quorum restoration and
provider reconciliation. Measure deployment and workload performance
separately; this failure-injection test is not a sustained load benchmark.

This gate needs a root-capable Linux host, Go version from `go.mod`, Docker
Engine and Compose v2, network namespace/nftables/WireGuard support, and the
ability to run the test's cleanup. Use an isolated disposable host because the
fixture is privileged. Do not run on a shared production host. For target-host
acceptance, the operator must provide the environment and pre-agreed
performance/recovery thresholds; GitHub-hosted CI is regression evidence, not
a substitute for the operator's actual kernel, firewall and underlay.

The command was attempted on WSL2 Ubuntu 24.04 against current-main source on
2026-12-11. It did not start: Docker Desktop reported that its `docker`
executable was not available in this WSL distribution because WSL integration
is not enabled. This is an environment prerequisite failure, not a test pass or
a Bond dataplane failure. The host is a development desktop and would not
qualify as representative operator hardware even if the Docker prerequisite
were enabled.

## Target system

- Atomik commit and release tag:
- Hardware model, CPU model/count, memory, storage:
- Distribution, kernel, architecture, Go version:
- WireGuard implementation, nftables version, firewall policy:
- Underlay type, link speed, RTT/loss, node count and topology:
- Workload UID/GID and runtime mode:
- Operator/environment represented and reason for selection:
- Date, operator, instrumentation and raw-artifact locations:

## Workload and method

- Workload image/binary digest and service topology:
- Bond rules, protocols, ports and number of endpoints:
- Concurrent workload/replica counts and request rate:
- Run duration, warmup, repeat count and background load:
- Tool versions and exact commands/configuration:
- Metrics: p50/p95/p99 latency, throughput, queue depth, sustained CPU,
  process and agent RSS, errors, retries and drops:
- Separate scheduler computation, durable state commit, startup and full
  end-to-end deployment measurements:
- Comparison baseline and evidence that configurations are equivalent:
- Pre-agreed acceptance thresholds and owner:

## Recovery and failure cases

Record start/end timestamps, detection time, recovery time, traffic outcome,
endpoint readiness, assignment reservation/fencing state, operator actions,
and raw logs for every repetition.

- Agent restart while workloads are running:
- Node reboot and provider-state recovery:
- WireGuard tunnel/device loss and restoration:
- Underlay interruption and restoration:
- Control-plane quorum loss and restoration:
- Lease/view expiry and stale endpoint withdrawal:
- Workload crash during startup, running state, and cleanup:
- Key rotation and peer roster reconciliation:
- Firewall/policy drift and restoration:
- Exact-epoch cleanup, including an injected cleanup failure:

## Results and disposition

- Results by scenario and repetition (link raw artifacts):
- Failed or inconclusive runs and explanation:
- Deviations from the planned method:
- Open defects and mitigations:
- Reviewer/approver and date:
- Gate decision with rationale:

An empty or partial record is not evidence that a gate passed. Production
claims remain gated until representative hardware performance and recovery
results, tagged-release SBOM/provenance verification and an independent
security review are recorded.

## Evidence completion checklist

Track each release candidate and target platform independently. Link immutable raw
artifacts and keep the reviewed source commit identical across the target-host
runs, release tag, SBOM/provenance subjects, and independent review.

| Gate | Required evidence | Current result |
| --- | --- | --- |
| Representative amd64 target | Host identity/configuration, operator rationale, agreed thresholds, at least five full Bond performance runs and five quorum-recovery runs, raw logs and disposition | Open; no qualifying target-host bundle recorded |
| Representative arm64 target (if claimed) | Same evidence on native arm64 hardware, not emulation | Open; no qualifying target-host bundle recorded |
| Published release | Exact version/tag and source commit; GitHub release asset inventory; SBOM subject/digest; verified SBOM and provenance attestations whose subjects match the release artifacts | Open; repository has no release tag |
| Independent security review | Reviewer qualifications and independence statement; exact reviewed commit; scope/methods; findings and retests; residual risk; signed report or verifiable reference | Open; handoff prepared, no external report |
| Production claim decision | All applicable platform gates accepted; release attestations verified; independent review closed; named approver and rationale recorded | **Gated** |

Do not record a gate as passed from a workflow badge alone. For the release gate,
retain the exact verifier command and output and check the attestation signer,
issuer, predicate type, subject digest and repository/workflow identity against
the release that users will obtain. For security review, a report must identify
the exact commit and unresolved findings must have documented severity and
mitigation; internal scans are supporting context only.
## Current evidence status (2026-12-11, 16:34 UTC)

- Current source: `8e6f3a6545c5c79a4d09df475dee455deca1213b` on `main`.
- On Windows amd64 with Go 1.27.4, `go vet ./...`, `go test -race ./...`,
  `go test ./scripts/release -count=1 -v`, and `go test -run '^$' ./...`
  completed successfully. These developer-host checks are supplemental; they
  are not Linux target-hardware Bond qualification.
- WSL could not launch `/bin/sh` because its user database entries were missing;
  the privileged Etcd/WireGuard recovery fixture was not run locally.
- GitHub Actions is enabled with all actions allowed, but run
  [48824590798](https://github.com/k18labs/Atomik/actions/runs/48824590798)
  remains queued with no runner assigned. Recent CI and CodeQL runs are also
  queued; no result is inferred from that state.
- GitHub reports zero repository tags and zero releases. No release SBOM or
  provenance attestation exists to verify. The release workflow runs only on
  `v*` tags and publishes after building and attesting outputs.
- No representative target-host results, recovery repetitions, host details,
  acceptance thresholds, release version, or independent-review report are
  available in the workspace or environment configuration.
- Five-run hosted amd64/arm64 component benchmarks in `benchmarks/README.md`
  do not measure Bond workload performance or target-host recovery.
An empty or partial record is not evidence that a gate passed. Production
claims remain gated until representative hardware performance and recovery
results, tagged-release SBOM/provenance verification and an independent
security review are recorded.
