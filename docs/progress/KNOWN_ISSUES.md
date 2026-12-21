# Known issues

| Area | Status | Resolution evidence |
| --- | --- | --- |
| Durable vault storage | Resolved locally | [`vault-storage`](../../crates/vault-storage/src/lib.rs) with 21 tests on Windows; hosted Linux and macOS runs pending in [pull request 1](https://github.com/Web4everyone32/LorexisVault/pull/1). |
| Recovery decryption | Resolved locally | [`vault-recovery`](../../crates/vault-recovery/src/package.rs) interoperates in both directions with the independent Python implementation. Export and restore orchestration remain. |
| Whole-snapshot replay | Accepted limitation | A complete older v1 snapshot still unlocks, as tested. Detection needs an independent trusted freshness reference. |
| Release rehearsal tooling | Resolved | The dry run supports Windows PowerShell 5.1 and PowerShell 7 and passed locally under 5.1. |
| Hybrid key establishment | Decided, not implemented | [ADR 0004](../decisions/ADR-0004-post-quantum-protocols.md) selects published protocols per use. Evidence rows in the ADR remain open. |
| Cargo advisory and policy tooling | Resolved | cargo-audit and cargo-deny run locally and in CI. [Dependency register](DEPENDENCY_REGISTER.md) |
| Dependabot | Resolved | [Configuration](../../.github/dependabot.yml) |
| Private vulnerability reports | Resolved | Enabled on 2026-12-22. [Security policy](../../SECURITY.md) |
| Hosted release dry run | Pending | Run the local-only release workflow on GitHub runners using an authorized branch push and dispatch. Verify checks and artifact contents on each platform. [Release guide](../RELEASING.md) |
| External security review | Pending | Record an independent review and resulting remediation before claiming the stable release gate. |
| Hard-link publishing | Open | `create` and `backup_to` publish by hard link and fail on file systems without links, such as FAT32, exFAT, and some network shares. |
| Plaintext copy buffers in recovery | Accepted for now | Streaming buffers are freed, not explicitly zeroized. Records inside the snapshot stay COSE-encrypted. |

See [authorization](AUTHORIZATION.md) for the standing maintainer decision.
