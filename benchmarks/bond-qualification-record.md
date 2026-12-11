# Atomik Bonds qualification record

Use one record per target platform and release candidate. Keep raw benchmark
JSON, command output, host configuration and recovery logs beside this record.
Do not present developer VMs, emulated architectures or hosted CI runners as
representative operator hardware.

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
