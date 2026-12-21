# Known issues

| Area | Status | Resolution evidence |
| --- | --- | --- |
| Authenticated vault and recovery I/O | Open | Verify the v1 profile and reference vector using maintained COSE and age codecs. Verify an authenticated age fixture, fresh content keys, fail-closed format migration, and staged restore. [Vault format](../security/VAULT_FORMAT.md) · [Recovery model](../security/RECOVERY_MODEL.md) |
| Hybrid key establishment | Open | Reviewed protocol and maintained interoperable implementation for the intended algorithm pairing and each intended use. [Cryptography design](../security/CRYPTOGRAPHY.md) |
| Cargo advisory and policy tooling | Blocked | The exact library dependency graph received a static archive, license, MSRV, and OSV review. Approve eligible coverage separately for automated Cargo extensions. [Dependency register](DEPENDENCY_REGISTER.md) |
| Dependabot | Blocked | Obtain a decision on hosted service coverage and authorization for the configuration that activates updates. [Dormant configuration](../examples/dependabot.yml) |
| Private vulnerability reports | Blocked | The published policy exists. GitHub's private vulnerability reporting endpoint returned `enabled: false`. Enabling it is a remote setting change that requires explicit authorization. [Security policy](../../SECURITY.md) |
| Hosted release dry run | Pending | Run the local-only release workflow on GitHub runners using an authorized branch push and dispatch. Verify checks and artifact contents on each platform. [Release guide](../RELEASING.md) |
| External security review | Pending | Record an independent review and resulting remediation before claiming the stable release gate. |

See [pending authorization](AUTHORIZATION.md) for the remote action and extension coverage decisions.
