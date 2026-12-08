# Security Policy

This repository follows the [K18Labs organization security policy](https://github.com/k18labs/.github/blob/main/SECURITY.md). The project-specific notes below supplement that shared reporting and disclosure policy.

Atomik is experimental. Do not rely on it for hostile workload isolation or production security guarantees until the design's release gates and an independent security review are complete.

## Scope and guarantees

The project is intended to enforce explicit management authorization and the security capabilities that a selected runtime can demonstrate. Unsupported mandatory protections must prevent execution. Native process supervision is not a sandbox; a compromised host kernel or privileged node administrator is outside the protection boundary.

## Reporting

Please report suspected vulnerabilities privately to the repository maintainers through GitHub's security advisory feature. Include the affected version or commit, impact, and a minimal reproduction. Avoid posting secrets or exploit details in public issues before maintainers have had a chance to respond.

## Supported versions

No production release is currently supported. Security fixes are made on the default development branch until versioned release support is published.
