# Contributing

Read [`DESIGN.md`](DESIGN.md) before proposing runtime, state, scheduling, or security changes. The design is authoritative for project scope and records open decisions explicitly.

## Development

- Use the Go version in `go.mod`.
- Keep implementation packages under `internal/` unless a stable public API is required.
- Add tests for lifecycle, authorization, persistence, concurrency, failure recovery, and input validation.
- Run `gofmt -w` on changed Go files, `go test ./...`, `go vet ./...`, and `go build ./...` before submitting.
- Do not claim isolation or enforcement that the selected runtime cannot prove.
- Keep dependencies small and review their maintenance and licensing.

## Changes

Describe the behavior, threat assumptions, unsupported cases, and test evidence. Changes affecting a security contract or persisted schema should include migration and failure behavior.
