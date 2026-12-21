# Test evidence

## Baseline

At `11d5d65` on Windows, stable Rust passed formatting, strict Clippy, a locked build, the Cargo test command with zero tests, and documentation generation. GitHub's initial scaffold run also passed on Linux, macOS, and Windows. That hosted run predates the changes below. [Baseline workflow run](https://github.com/Web4everyone32/LorexisVault/actions/runs/50882469226)

## Local foundation verification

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
