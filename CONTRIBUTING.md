# Contributing to LorexisVault

Use [GitHub Issues](https://github.com/Web4everyone32/LorexisVault/issues) for ordinary bugs and feature proposals. Describe the behavior and context, and use synthetic data in examples. Follow the [security policy](SECURITY.md) for suspected vulnerabilities.

## Bug report format

Use the [bug report template](.github/ISSUE_TEMPLATE/bug_report.md).

1. **What happened?** Describe the observed behavior and what you expected.
2. **Steps to reproduce** — Include a minimal example using synthetic data.
3. **Environment** — Include the commit or version, operating system, and Rust version if relevant.

## Feature request format

Use the [feature request template](.github/ISSUE_TEMPLATE/feature_request.md).

1. **Problem** — Describe the workflow and what you are trying to accomplish.
2. **Proposed change** — Describe the behavior you would like to see.

## Local checks

Install Rust through rustup. The repository selects stable Cargo, rustfmt, and Clippy. The workspace supports Rust 1.89.0 and newer, and building it needs a C compiler for the bundled SQLite. Run the checks from the repository root.

```sh
rustup component add rustfmt clippy --toolchain stable
cargo +stable fmt --all -- --check
cargo +stable clippy --workspace --all-targets --locked -- -D warnings
cargo +stable build --workspace --locked
cargo +stable test --workspace --locked
cargo +stable doc --workspace --no-deps --locked
```

See the [release guide](docs/RELEASING.md) for the packaging dry run and [project progress](docs/progress/MASTER_PROGRESS.md) for verification evidence.

## Pull request format

Use a short title that starts with a verb, such as `Document how to build the CLI`. Use the [pull request template](.github/pull_request_template.md) to cover three points.

1. **Summary** — Describe what changed and why.
2. **Related issue** — Link the issue if there is one. Use `Fixes #123` when the pull request resolves it.
3. **Verification** — List the checks you ran and any checks that are still pending. Add a regression test when changing behavior.

Discuss design changes to cryptography, storage formats, recovery, or permission boundaries before implementation so reviewers can evaluate compatibility and security assumptions.
