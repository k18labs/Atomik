# Linux releases

The release workflow runs only when a `v*` tag is pushed. It uses the Go version
declared in `go.mod` and builds `atomik` and `atomikd` for Linux amd64 and arm64
with cgo disabled, VCS data removed, and trimmed build paths. Each architecture
gets a deterministic tar.gz containing both binaries and the Apache-2.0
`LICENSE`. The workflow also creates an SPDX JSON SBOM and `SHA256SUMS`, attests
the release outputs and the SBOM for each archive, then uploads the files to a
GitHub Release with `gh`.

## Build and verify locally

Run from a POSIX shell with the Go version in `go.mod` installed:

```sh
VERSION=v1.2.3 SOURCE_DATE_EPOCH="$(git log -1 --format=%ct HEAD)" make release-check
```

This cross-builds both Linux architectures, writes the archives under `dist/`,
creates checksums, and checks archive contents and hashes. Use the same version
and timestamp to reproduce the same archive bytes. To verify again later:

```sh
go run ./scripts/release verify --dir dist
sha256sum -c dist/SHA256SUMS
```

The workflow SBOM is generated with Anchore's pinned `anchore/sbom-action`
release. To generate one locally with Syft installed, run:

```sh
syft dir:. -o spdx-json=dist/atomik_sbom.spdx.json
go run ./scripts/release finalize --dir dist
go run ./scripts/release verify --dir dist
```

## Verify a published release

After downloading an archive and `SHA256SUMS`, check the checksum and GitHub
build provenance:

```sh
sha256sum -c SHA256SUMS
gh attestation verify atomik_v1.2.3_linux_amd64.tar.gz -R k18labs/Atomik
```

To verify the SPDX SBOM attestation associated with an archive:

```sh
gh attestation verify atomik_v1.2.3_linux_amd64.tar.gz \
  -R k18labs/Atomik \
  --predicate-type https://spdx.dev/Document/v2.3
```

GitHub attestations require the release workflow to have `id-token: write` and
`attestations: write`. The workflow keeps `contents: write` scoped to the
release job for `gh release create`.
