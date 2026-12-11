# Atomik benchmarks

## Evidence review (2026-12-11)

Validation was performed against `origin/main` commit
`ae5826a973fc32d5bb2ce14f240edc097176eef4`. `go vet ./...` and `go build
./...` completed without diagnostics. The initial `go test -race ./...` exposed
an invalid Linux health-check test fixture: it installed fake kernel state but
then asked the provider to verify a real workload namespace. Replacing that
fixture with a real namespace provider and a durable state store made the full
race-enabled suite pass. The patch is on the validation branch and has not been
merged to `main`.

With that fixture correction applied to the same source revision,
`ATOMIK_NETWORK_INTEGRATION=1 go test -race ./internal/network/linux -run
TestLinuxPrivilegedIntegration -count=1 -v` passed in WSL2 Ubuntu 24.04 on the
development host (AMD Ryzen 7 7800X3D; 8 vCPUs and 32 GiB exposed by the VM;
Linux amd64, Go 1.27.4). It exercised the real two-node WireGuard path, allowed
TCP and UDP, denied destination ports, DNS and exact cleanup. This is useful
kernel-path evidence on a developer VM; it does not represent an operator's
hardware, kernel, firewall or underlay. The Etcd quorum/recovery integration
was not rerun locally in this pass.

GitHub-hosted five-run baselines provide repeated native amd64 and arm64
component benchmark data. They do not measure representative Bond performance,
sustained CPU, concurrent workload capacity, end-to-end deployment latency,
idle daemon RSS or recovery time. A tagged release and its SBOM/provenance
attestations, representative target-hardware results and a separate
independent security review remain open gates.

The five-run `main` workflow was rerun on 2026-12-11 for the same source
revision. See [run 48809455800](https://github.com/k18labs/Atomik/actions/runs/48809455800)
and its downloadable artifacts `atomik-linux-amd64-benchmarks-ae5826a973fc32d5bb2ce14f240edc097176eef4`
and `atomik-linux-arm64-benchmarks-ae5826a973fc32d5bb2ce14f240edc097176eef4`.
Both jobs passed. The amd64 runner reported an AMD EPYC 7763, 4 vCPUs, 15,984
MiB, Linux 7.0.0-1020-azure and Go 1.27.4; the arm64 runner reported AArch64,
4 vCPUs, 15,941 MiB, Linux 7.0.0-1020-azure and Go 1.27.4. For the scheduler's
10-node/10-replica synthetic scenario, the median of five sample-mean p95
values was 40.18 µs on amd64 (39.41–40.97 µs) and 39.33 µs on arm64
(38.77–41.28 µs). Audited SQLite create p50/p95/p99 ranges across the five
runs were 519–668/642–825/914–2,416 µs on amd64 and 478–651/663–928/770–1,376
µs on arm64. Native `/bin/sleep` durable-start p95 ranged from 1.98–2.59 ms
on amd64 and 2.23–2.98 ms on arm64; stop/cleanup p95 ranged from 3.68–4.79 ms
and 3.12–3.78 ms, respectively. The downloadable artifacts contain all raw
samples and exact run metadata. These synthetic scheduler, standalone SQLite,
and process lifecycle measurements do not represent bonded workload launch,
sustained CPU, concurrency, recovery, idle daemon/agent memory, or target-host
capacity.

`go run ./cmd/atomik-bench -samples 100 -hardware "CPU and memory description"`
measures the scheduler's deterministic
placement planner without a daemon, database, or workload processes. It emits
JSON containing the Go version, OS, architecture, CPU count, `GOMAXPROCS`, and
per-scenario p50/p95/p99 latency, mean latency, planning throughput, and
average allocations. Scenarios cover 1, 10, and 100 nodes crossed with 1, 10,
and 100 replicas. Each scenario warms up for 20 plans, then each sample runs
until it has taken at least 50 ms to reduce clock-resolution noise. The p50,
p95, and p99 fields describe the distribution of per-sample mean plan latency,
not the distribution of individual call timings. The report includes the
average number of plans in each timed sample.

The nodes are synthetic Linux workers with native/trusted support, equal
capacity, and three failure domains. Each requested replica reserves 100
millicores, 64 MiB, and one PID. The report therefore measures scheduler plan
computation only. It does not measure persistent transaction latency, process
startup, runtime RSS/CPU, queueing under concurrent requests, or recovery time;
those require separate end-to-end fixtures before the corresponding DESIGN.md
targets can be marked measured.

For comparable results, use the same Go version and hardware, keep other work
off the machine, run at least five reports, and retain each JSON output with
the exact commit SHA. Do not compare results across architectures or claim
production capacity from this synthetic workload. Linux AMD64 and ARM64
measurements should be collected separately before making platform claims.

`windows-amd64-scheduler.json` records one 100-sample run on an AMD Ryzen 7
7800X3D development host with Go 1.27.4. The 10-node/10-replica scenario
measured a 74.9 µs p95 sample mean, and the 100-node/100-replica scenario
measured a 4.77 ms p95 sample mean. This is preliminary Windows evidence only; it does not satisfy Linux
release performance gates or the broader RSS, CPU, startup, and recovery
measurements in DESIGN.md §20.

`linux-amd64-docker-desktop-88a8dd8.json` records one 100-sample run using
Go 1.27.4 in Docker Desktop's Linux VM on an AMD Ryzen 7 7800X3D host. The
container reported 32 GiB of memory and 8 visible CPUs. The 10-node/10-replica
scenario measured a 66.1 µs p95 sample mean; 100 nodes/100 replicas measured
3.55 ms. The filename records the source commit (`88a8dd8`). This single
containerized run is preliminary Linux evidence, not a bare-metal comparison;
repeat runs and Linux ARM64 plus persistent-commit, startup, RSS, CPU, and
recovery measurements remain open.

Five additional 100-sample runs from commit `fa86956` are recorded as
`linux-amd64-docker-desktop-fa86956-run1.json` through `run5.json`. Across the
five reports, the median per-run p95 sample mean was 47.9 µs for 10 nodes/10
replicas (range 34.0–99.0 µs) and 4.14 ms for 100 nodes/100 replicas (range
3.27–18.91 ms). The spread is high, especially for the largest scenario, so
this Docker Desktop set is still preliminary and does not close the Linux
performance gate. Repeat on a quieter, representative Linux host before using
the numbers for capacity decisions.

Five further 100-sample runs from commit `7862323` are recorded as
`linux-amd64-docker-desktop-7862323-run1.json` through `run5.json`. The median
per-run p95 sample mean was 163.4 µs for 10 nodes/10 replicas (range
79.9–370.6 µs) and 7.37 ms for 100 nodes/100 replicas (range 4.27–44.56 ms).
This run set has substantial variance and is slower than the earlier five-run
set at both sizes. The host was not isolated from background work, so this is
evidence of benchmark instability rather than a reliable capacity comparison;
the Linux performance gate remains open.

Five 100-sample runs from the source tree corresponding to commit `d6e76b2`
are recorded as `linux-amd64-docker-desktop-d6e76b2-run1.json` through `run5.json`.
The median per-run p95 sample mean was 32.3 µs for 10 nodes/10 replicas
(range 31.6–68.8 µs) and 3.09 ms for 100 nodes/100 replicas
(range 2.97–3.21 ms). These measurements cover planner computation only; the
10-node result is consistent with the 10 ms initial target, but sample means
do not establish the p95 of individual scheduling decisions or include durable
state, queues, or workload start. End-to-end performance gates remain open.

`cmd/atomik-runtime-bench` measures a local Linux native process lifecycle. It
uses an explicitly trusted executable (default `/bin/sleep`), hashes it before
preparation, persists process recovery records, times start and confirmed
stop/cleanup, and samples RSS once from `/proc/<pid>/statm` after start. The RSS
values are not peak RSS. Reports include p50, p95, and p99 for durable start,
stop/cleanup, and sampled RSS. This is a small process fixture and excludes the
daemon, SQLite, concurrent workloads, CPU use, and crash-recovery time; do not
use it as a production capacity claim. Run five times and retain each report:

```sh
ATOMIK_SOURCE_REVISION="$(git rev-parse HEAD)" go run ./cmd/atomik-runtime-bench \
  -samples 100 \
  -hardware "record CPU and memory here" > native-lifecycle.json
```

`cmd/atomik-state-bench` measures one standalone SQLite `CreateAtomAudited`
operation per sample. Each operation writes the desired atom, immutable
revision, and audit event through the normal transaction with SQLite WAL and
`synchronous=FULL`. Schema creation and configurable warmups are excluded.
This measures durable state latency without the HTTP API, scheduler, queues, or
workload start; it complements the planner and runtime fixtures rather than
representing end-to-end deployment time. Run five times and retain each report:

```sh
ATOMIK_SOURCE_REVISION="$(git rev-parse HEAD)" go run ./cmd/atomik-state-bench \
  -samples 100 \
  -warmup 10 \
  -hardware "record CPU and memory here" > sqlite-audited-create.json
```

Five 100-sample Linux AMD64 runs from commit `2545948` are recorded as
`linux-amd64-docker-desktop-2545948-state-create-run1.json` through `run5.json`.
For audited SQLite creates, median per-run p50 latency was 1.17 ms
(range 1.07–1.28 ms), p95 was 1.61 ms (1.32–2.05 ms), and p99 was 2.50 ms
(1.64–4.76 ms). Median throughput was 882 operations/second
(760–1,006). These preliminary results use a temporary database inside the
Docker Desktop Linux VM. They include SQLite WAL `synchronous=FULL` durable
audited creates, but exclude the HTTP API, controller scheduling, and workload
startup; the p99 spread also warrants repeats on quieter representative Linux
hardware before capacity decisions.

`linux-amd64-docker-desktop-7094299-native-lifecycle.json` is one 20-sample
preliminary run on the same Docker Desktop Linux VM described above. Durable
start measured 4.24 ms p50 / 8.94 ms p95; stop and cleanup measured 2.25 ms
p50 / 2.82 ms p95; observed one-time RSS was 1.70 MiB p50 / 1.79 MiB p95.
This result does not close end-to-end performance targets.

Example:

```sh
go run ./cmd/atomik-bench -samples 1000 -hardware "record CPU and memory here" > scheduler.json
```

Five 100-sample native lifecycle runs from commit `5f38c60` are recorded as
`linux-amd64-docker-desktop-5f38c60-run1.json` through `run5.json`. Across the
five reports, median per-run durable start p50 was 4.15 ms (range 4.08–4.18 ms)
and p95 was 4.87 ms (4.82–7.17 ms). Stop and cleanup p50 was 2.18 ms
(2.16–2.20 ms), and p95 was 2.54 ms (2.48–2.69 ms). The one-time observed
workload RSS p50 was 1.70 MiB (1.69–1.71 MiB); RSS p95 was 1.71 MiB
(1.71–1.71 MiB). These figures describe `/bin/sleep` in a Docker Desktop Linux
VM and include durable recovery-record writes in startup. They do not measure
peak RSS, idle Atomik memory, CPU, concurrency, recovery, or production capacity.
The broader performance targets in DESIGN.md §20 remain unmeasured.

## Native Linux baseline workflow

The manual `Linux performance baselines` GitHub Actions workflow runs five
repeats of the scheduler planner, audited SQLite create, and native process
lifecycle benchmarks on native Linux amd64 and arm64 GitHub-hosted runners.
Each run records the source revision, runner model, CPU, memory, kernel, Go
version, and raw JSON reports as downloadable workflow artifacts. Dispatch it
from the Actions tab or with:

```sh
gh workflow run performance.yml --repo k18labs/Atomik --ref main
```

The first five-run sample is recorded under
[`linux-hosted-84d73b3`](linux-hosted-84d73b3) for source revision
`84d73b36b5d1e4d5043827a8bbe10be7cc7d6bd8`. It ran on GitHub-hosted
`ubuntu-24.04` (Intel Xeon 6975P-C, 4 vCPUs, 15.7 GiB) and
`ubuntu-24.04-arm` (AArch64, 4 vCPUs, 15.9 GiB), both with Go 1.27.4.
Across five runs, the 10-node/10-replica scheduler scenario had median per-run
sample-mean p95 latency of 30.5 µs on amd64 and 38.9 µs on arm64. Audited
SQLite create median p50/p95/p99 latencies were 268/322/521 µs on amd64 and
562/1,103/1,926 µs on arm64. Native `/bin/sleep` lifecycle median durable-start
p50/p95/p99 was 0.87/1.06/1.25 ms on amd64 and 1.68/2.13/2.55 ms on arm64;
stop/cleanup was 1.58/1.94/2.35 ms and 2.63/3.08/3.26 ms, respectively. The
sampled workload RSS is a single-process fixture, not Atomik daemon or peak
RSS.

These hosted-runner samples provide repeatable native-architecture baselines.
They do not replace repeated measurements on representative operator hardware,
or measure sustained CPU, concurrent workload capacity, full deployment
latency, idle control-plane/agent RSS, or recovery time. The broader performance
targets in DESIGN.md §20 remain open until those measurements are recorded.

An idle standalone daemon built from the source tree corresponding to commit
`e115874` was started in a Go 1.27.4 Linux AMD64 container under Docker Desktop
on the same development host. After startup, two process snapshots 15 seconds apart
reported 23,004 KiB and 23,208 KiB RSS, with 0.0% CPU in both snapshots. This
is a short idle observation, not a CPU average or peak-memory measurement; it
does not cover concurrent workloads, sustained operation, or a representative
production host.

An enrolled, idle agent built from the same source tree ran beside the daemon
and a three-member Etcd fixture in a Go 1.27.4 Linux AMD64 container under
Docker Desktop. Two process snapshots 15 seconds apart reported 21,332 KiB and
21,328 KiB RSS, with 0.0% CPU in both snapshots. It sent its initial mTLS
heartbeat and remained connected; no workload was assigned. This short
observation is below the initial 32 MiB idle-agent RSS target, but it is not a
sustained CPU average or production-host capacity result.

Five 100-sample ARM64 lifecycle reports from commit `b3a39a1` are recorded as
`linux-arm64-docker-emulated-b3a39a1d8336c6a7e13abf69c193feddb1c0dd9c-native-lifecycle-run1.json`
through the corresponding `run5.json`. They ran
an ARM64 Go toolchain and workload under Docker's ARM64 emulation on the same
x86-64 Docker Desktop VM, so QEMU translation is part of every measurement.
Across the five reports, median per-run durable start p50 was 7.47 ms
(7.24–8.42 ms) and p95 was 13.40 ms (12.72–24.28 ms). Stop and cleanup p50
was 3.14 ms (3.06–3.28 ms), and p95 was 4.94 ms (3.83–7.15 ms). One-time
observed workload RSS p50 was 10.97 MiB (10.97–10.97 MiB), and p95 was
11.27 MiB (11.17–11.33 MiB). This checks the ARM64 binary and process fixture
under emulation only; it is not native ARM64 performance evidence, and its
latencies and memory use must not be compared with native AMD64 results as
architecture overhead. A native Linux ARM64 host is still required to close
the ARM64 measurement gap.

Five 100-sample lifecycle reports from commit `97806e1` include p99 values and
are recorded as `linux-amd64-docker-desktop-97806e11a31491194ff38f6f484f68bf3601dbc1-native-lifecycle-run1.json`
through the corresponding `run5.json`. On the same Docker Desktop Linux VM,
the median per-run durable start p50 was 4.45 ms (range 4.34–4.49 ms), p95 was
6.04 ms (4.83–8.72 ms), and p99 was 8.49 ms (6.95–12.10 ms). Stop and cleanup
p50 was 2.32 ms (2.29–2.36 ms), p95 was 3.13 ms (2.55–4.82 ms), and p99 was
5.18 ms (3.58–7.38 ms). The one-time observed RSS p50 median was 1,708,032
bytes (1,699,840–1,712,128), p95 was 1,794,048 bytes (1,794,048–1,798,144),
and p99 was 1,802,240 bytes (1,798,144–1,802,240). These are per-run
percentiles summarized across five reports; RSS remains a single sample per
process, not peak RSS. Background load and the small `/bin/sleep` fixture limit
their use to preliminary measurements, not capacity claims.
