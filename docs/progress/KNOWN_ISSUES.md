# Known issues

| Area | Status | Resolution evidence |
| --- | --- | --- |
| Vault file and recovery format | Open | Reviewed canonical encoding, parameter bounds, nonce policy, recovery envelopes, and golden fixture tests. [Format requirements](../security/VAULT_FORMAT.md) · [Recovery model](../security/RECOVERY_MODEL.md) |
| Hybrid key establishment | Open | Reviewed protocol and maintained interoperable implementation for the intended algorithm pairing and each intended use. [Cryptography design](../security/CRYPTOGRAPHY.md) |
| Cargo advisory and policy tooling | Blocked | Obtain a decision on acceptable coverage for Cargo extensions and verify cargo-audit and cargo-deny against the lockfile and policy. [Dependency register](DEPENDENCY_REGISTER.md) |
| Dependabot | Blocked | Obtain a decision on hosted service coverage and authorization for the configuration that activates updates. [Dormant configuration](../examples/dependabot.yml) |
| Private vulnerability reports | Blocked | The published policy exists. GitHub's private vulnerability reporting endpoint returned `enabled: false`. Enabling it is a remote setting change that requires explicit authorization. [Security policy](../../SECURITY.md) |
| Hosted release dry run | Pending | Run the local-only release workflow on GitHub runners using an authorized branch push and dispatch. Verify checks and artifact contents on each platform. [Release guide](../RELEASING.md) |
| External security review | Pending | Record an independent review and resulting remediation before claiming the stable release gate. |
