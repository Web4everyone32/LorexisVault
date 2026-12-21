# Test evidence

## Baseline

At `11d5d65` on Windows, stable Rust passed formatting, strict Clippy, a locked build, the Cargo test command with zero tests, and documentation generation. GitHub's initial scaffold run also passed on Linux, macOS, and Windows. That hosted run predates the changes below. [Baseline workflow run](https://github.com/Web4everyone32/LorexisVault/actions/runs/50882469226)

## Initial engineering milestone

| Check | Outcome | Evidence |
| --- | --- | --- |
| `cargo +stable fmt --all -- --check` | PASSED | Workspace formatting on Windows. |
| `cargo +stable clippy --workspace --all-targets --locked --offline -- -D warnings` | PASSED | Strict Clippy on Windows. |
| `cargo +stable build --workspace --locked --offline` | PASSED | Both workspace members built on Windows. |
| `cargo +stable test --workspace --locked --offline` | PASSED | Nine tests on Windows with Rust 1.100.1. Five CLI integration tests and four core unit tests passed. Zero doctests. |
| `cargo +1.88 build --workspace --locked --offline` and `cargo +1.88 test --workspace --locked --offline` | PASSED | Windows MSRV 1.88.0 built and passed the same nine tests. |
| `cargo +stable doc --workspace --no-deps --locked --offline` | PASSED | Documentation generated on Windows. |
| `scripts/release-dry-run.ps1 -ExpectedTag v0.0.0` | PASSED | Built an offline native Windows ZIP, checked extracted file hashes and help and version output, and independently verified the archive checksum. Rejected the mismatched tag `v9.9.9`. |
| `git diff --check`, TOML and YAML parsing, Markdown links, and checklist totals | PASSED | Static consistency checks on the local changes. |
| `cargo +stable tree --workspace --locked --offline --edges all` | PASSED | Two local packages and zero third-party Cargo dependencies. |
| `cargo audit` and `cargo deny check` | BLOCKED | Cargo reported that both subcommands were unavailable. Config syntax was checked as TOML. Runtime policy and advisory checks remain unverified. |
| New hosted CI, Unix-only CLI test, Linux and macOS archives | NOT RUN | An authorized push and dispatch are needed for hosted runs. The existing local Ubuntu distributions checked did not supply Rust or PowerShell. |
| Cryptographic vectors, vault reopens, migration, restore, and signed publication | NOT APPLICABLE | The implementation has no cryptographic backend or vault file format, and no release was attempted. |

CLI tests use synthetic inputs for default help, short and long flags, excess input, input redaction, and non-UTF-8 arguments on Unix. Core tests verify the initial generation, zero rejection, monotonic increment, and overflow rejection. The independently assigned reviewer repeated Windows formatting, Clippy, and test checks and found two packaging issues. The archive now includes a download-specific README, and tag validation checks every workspace member.

## Format and cryptography milestone

The starting local commits were `82b2d2a` and `5f671de`. Commands using `--offline` used the verified package cache under `target/phase2-review/registry` as their process-local Cargo home.

| Check | Outcome | Evidence |
| --- | --- | --- |
| Stable workspace formatting, strict Clippy, locked offline build, test, and docs | PASSED | Windows Rust 1.100.1. All 32 Rust tests passed. Five CLI integration tests, four core tests, eight format preflight tests, and 15 crypto tests. Zero doctests. |
| Rust 1.88.0 workspace build and tests, locked and offline | PASSED | All 32 tests passed on Windows. The Unix-only CLI argument test is excluded on Windows. |
| `python crates/vault-format/tests/sqlite_schema.py` | PASSED | Six independent SQLite tests passed on Windows and again in the installed Ubuntu WSL distribution. |
| `python crates/vault-format/tests/cose_fixture.py` | PASSED | The independent Python cryptography vector reproduced both objects, validated slot unwrap, and rejected changed AAD. A separate reviewer independently decoded the fixture and verified content-key unwrap, decrypted manifest and record, record digest, and rejection of changed tags and wrapped keys. |
| Windows native release rehearsal | PASSED | Ran the 32-test suite and built the ZIP at development tag `v0.0.0`. The extracted executable passed help/version checks, the checksum was independently verified, and tag `v9.9.9` was rejected. SHA-256 of the verified archive was `96db736de98d6384db3257e73f6c475454650224590df87e57506143e0d2cb17`. |
| Cross-platform release configuration | PASSED for available checks | Workflow YAML, Bash, and PowerShell syntax passed. GNU tar on Ubuntu WSL and BSD tar on Windows passed tests on synthetic archive contents. The GNU tar check verified executable mode. Full native Linux and macOS archive runs are pending. |
| Exact dependency evidence | PASSED | The integrated lock and 30 staged registry checksums matched the reviewed graphs. License alternatives and declared MSRVs were checked. OSV returned zero advisory IDs for the exact versions. [Dependency evidence](DEPENDENCY_REGISTER.md) |
| Hosted CI, hosted release rehearsal, and Unix-only Rust test | NOT RUN | Hosted validation is prepared and awaits an authorized push and dispatch. [Pending authorization](AUTHORIZATION.md) |
| `cargo audit`, `cargo deny check`, and Dependabot | BLOCKED | No approved complete extension coverage for these tools or the hosted service. The static dependency review above did not install or activate them. |
| Production COSE and age interoperability, vault unlock, and recovery | NOT RUN | Await the production codecs and authenticated storage path. SQLite and age header fixtures exercise structural checks. |

Independent review aligned the SQL KWP slot to exactly 40 bytes and the passphrase-change requirement to atomic re-encryption of the manifest alongside the slot. It also verified the final public seal/open API and the exact-length check that rejects valid but shorter wrapped KWP payloads.
