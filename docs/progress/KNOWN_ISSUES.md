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
| Hard-link publishing | Resolved locally | `create` and `backup_to` fall back to an exclusive-create copy without hard links. Not tested on a real FAT, exFAT, or network volume. A crash during the copy can leave a partial file at the destination, which later opens are refused and must be removed by hand. |
| Plaintext copy buffers in recovery | Accepted for now | Streaming buffers are freed, not explicitly zeroized. Records inside the snapshot stay COSE-encrypted. |
| Published but not flushed | Accepted | On Unix, if flushing the parent directory fails after publishing, the call returns an error while the new file stays; a retry reports that it exists. Nothing is overwritten. |
| Restore from read-only media | Open | Restore stages next to the package, so a package on read-only media must be copied first. |
| Crash leftovers | Open | A killed export or restore leaves a `.lvtmp` working directory (holding a snapshot whose records are still encrypted), and storage can leave a `.tmp` file. Nothing cleans them up automatically. |
| Windows staging permissions | Open | Staging files and new vaults inherit the directory's ACL on Windows; owner-only modes apply on Unix. |
| Restored record identifiers | Accepted | A restored vault keeps the source record identifiers, so the two files are linkable by metadata. |
| CLI exit codes for malformed passphrases | Open | An empty or overlong new passphrase, a mismatched confirmation, or an invalid recovery passphrase exits 1; an empty vault passphrase exits 3. Malformed input should exit 2. |
| Extra standard input | Open | `--passphrase-stdin` ignores lines left over after a command, so a script that feeds lines in the wrong order can go unnoticed. |
| Unverified backup left behind | Open | If `backup` fails after writing, the copy stays on disk and the message does not say so. |
| Non-secret fields in arguments | Accepted | Titles, `--username`, `--url`, and `--tag` come from arguments and appear in shell history and process lists; secrets never do. |

See [authorization](AUTHORIZATION.md) for the standing maintainer decision.
