# Dependency register

## Workspace dependencies

The locked Cargo graph contains only `lvault` and `vault-core`, both developed in this repository. The graph was inspected with `cargo +stable tree --workspace --locked --offline --edges all`. There are no third-party Cargo packages to check against advisories or licenses in this snapshot.

Evaluate the exact versions, maintainer provenance, advisories, licenses, features, targets, transitive dependencies, and standard vectors before introducing a cryptographic crate. See [ADR 0002](../decisions/ADR-0002-cryptographic-libraries.md).

## Development and release tooling

| Tool | State | Evidence and coverage |
| --- | --- | --- |
| Rust, Cargo, rustfmt, Clippy | Existing | Installation and lockfile checks are recorded in [test evidence](TEST_EVIDENCE.md). |
| GitHub Actions | Existing | The workflow uses Git and the runner's system tools. Hosted jobs for this local milestone await a separately authorized push. |
| cargo-audit and cargo-deny | Blocked | Neither Cargo subcommand is installed. SkillSpector identifies agent skill and MCP inputs and supports transitive inspection of npm artifacts. That coverage does not establish inspection of a Rust Cargo extension and its complete Cargo dependency graph. No staged-bundle scan or clean report is claimed. Tool activation awaits a maintainer decision. |
| Dependabot | Blocked | The GitHub-managed service cannot be staged as the exact hosted bundle with transitive dependencies for a SkillSpector scan. The example configuration is inert. Activation awaits a maintainer decision and remote authorization. |
| Proptest | Deferred | Evaluate when a vault parser, format encoder, or state transition has an invariant that warrants generated cases. Current tests have no external development dependencies. |
