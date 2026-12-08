# atomik

> Minimal infrastructure. Maximum control.

Atomik is a proposed security-first workload orchestrator for native programs, OCI containers, WebAssembly modules, and eventually microVMs. It is designed to be useful on one Linux machine before operating as a distributed system. Containers are optional.

The architecture and requirements live in [`DESIGN.md`](DESIGN.md). The implementation follows its roadmap. Features are marked supported only after their enforcement and recovery behavior exists; process supervision alone is not a sandbox and Atomik does not claim Kubernetes compatibility or production security certification.

## Current status

Atomik is under active development. The standalone daemon now reconciles desired replicas to trusted native host processes, schedules them against local capacity, and exposes authenticated deployment inspection and bounded replica logs. It does not provide sandbox isolation or hard CPU/memory enforcement, health probes, rolling updates, scale/rollback controls, distributed agents, or OCI/WASI runtimes. Native processes run with the daemon user's privileges.

Until the standalone lifecycle and documented release gates are complete, treat the project as experimental and do not use it to protect hostile workloads.

## Local setup

```sh
go run ./cmd/atomik init
# Save the one-time ATOMIK_TOKEN printed by init in your shell environment.
go run ./cmd/atomikd standalone
```

In another shell, set `ATOMIK_TOKEN` and use `atomik doctor`, `atomik validate <manifest.toml>`, `atomik plan <manifest.toml>`, `atomik deploy <manifest.toml>`, `atomik atoms list`, `atomik inspect <id|namespace/name>`, and `atomik logs <id|namespace/name>`. The daemon binds to loopback by default. Plain HTTP bearer tokens are allowed only to loopback endpoints; remote endpoints require HTTPS.

## Design goals

- Standalone operation with no external database or K18Labs service.
- Declarative desired state with explicit observed status and reconciliation.
- Local durable state and immutable deployment revisions.
- Authentication and authorization before management mutations.
- Mandatory security requirements fail closed when unsupported.
- Runtime adapters for native, OCI, WASI, and later microVM workloads.
- Linux AMD64 and ARM64, including edge nodes.

## Build

Install the Go version specified in [`go.mod`](go.mod), then run:

```sh
go build ./...
go test ./...
```

Linux is the target execution platform. Cross-platform compilation is useful for development tools, but it does not mean workload execution is supported on those systems.

## Roadmap

The release sequence and acceptance criteria are in [`DESIGN.md`](DESIGN.md), starting with a single-node native workload MVP, then staged deployments, distributed agents, OCI, security contracts and Bonds, WASI, HA, and production release gates.

## License

Apache-2.0. See [`LICENSE`](LICENSE).
