# Artifact signature verification

Atomik verifies Seal v1 detached file signatures for native executable files and WASI module files when a manifest sets `security.verify_signature = true`. Verification is an execution check, not a safety assessment: a trusted signature says that the selected key signed those exact bytes. It does not say that the program is harmless.

## Operator trust keys

Create a directory managed by the Atomik service administrator and place trusted OpenSSH Ed25519 `.pub` files in it. Start the daemon with:

```sh
atomikd standalone --signature-trust-dir /etc/atomik/trusted-artifact-keys
```

The directory must exist and must not be a symlink. Atomik reads regular `.pub` files from it at startup. Key additions and removals take effect after restarting the daemon. Keep the trust directory writable only by administrators. Atomik does not copy the keys into its database, accept keys from an artifact or signature, or fetch keys over the network. Trust a key only after checking its SHA-256 fingerprint through an independent channel.

An empty directory configures no trusted keys. The daemon reports signature verification as unavailable; workloads requiring it fail admission. OCI image signatures are not yet supported and remain unavailable even when this key directory is configured.

Agents use the same operator-managed trust model. Start an agent with `atomikd agent --signature-trust-dir /etc/atomik/trusted-artifact-keys`; it loads the public keys locally and advertises signature verification support in its heartbeat only when the runtime can enforce it. The controller uses that capability when building scheduler plans, so a workload that requires signature verification is not assigned to an agent that cannot provide it. Keep the directory provisioned and managed by the operator on every eligible agent.

## Detached signature input

Create an artifact signature with Seal and pass its separate signature file through the manifest. Keep the signature file under operator control and outside the artifact itself. For example:

```toml
[atom]
name = "backend"
runtime = "native"
artifact = "/var/lib/atomik/artifacts/<sha256>"
digest = "sha256:<64 lowercase hex characters>"

[security]
isolation = "trusted"
verify_signature = true
signature_path = "/etc/atomik/signatures/backend.seal"
```

The trusted signer is selected by comparing the key embedded in the Seal SSHSIG record with each operator-loaded public key. A valid signature made by a key outside the trust directory is rejected. The signature must be a Seal v1 `object file` record using Ed25519, SSHSIG, SHA-256, and namespace `seal-file-v1`; Seal manifest signatures are not accepted for executable files.

## Verification boundary

Atomik checks the Seal signature and exact file size/SHA-256 against the admitted digest before runtime preparation. Native launch opens the artifact once, rechecks both digest and signature on that open descriptor, then asks Linux to execute that same descriptor through procfs; replacing the path after admission cannot substitute another file. WASI compiles the bytes whose digest and signature were checked during preparation and rechecks the signature before starting the guest. Platforms without the Linux pinned-file launch path reject required native signature verification.

Atomik does not record signature or public-key bytes in the database, audit trail, logs, or recovery registry. Errors use bounded reason text and do not include key or signature contents. A compromised daemon account can change its trust directory or runtime; this feature does not protect against a compromised host or daemon identity.
