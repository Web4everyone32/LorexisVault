# Contributing to LorexisVault

Use [GitHub Issues](https://github.com/Web4everyone32/LorexisVault/issues) for ordinary bugs and feature proposals. Describe the behavior and context, and use synthetic data in examples. Follow the [security policy](SECURITY.md) for suspected vulnerabilities.

## Local checks

Install stable Rust with Cargo, rustfmt, and Clippy, then run the checks from the repository root.

```sh
rustup component add rustfmt clippy --toolchain stable
cargo +stable fmt --all -- --check
cargo +stable clippy --workspace --all-targets --locked -- -D warnings
cargo +stable test --workspace --locked
cargo +stable doc --workspace --no-deps --locked
```

## Pull request format

Use a short title that starts with a verb, such as `Document how to build the CLI`. Use the [pull request template](.github/pull_request_template.md) to cover three points.

1. **Summary** — Describe what changed and why.
2. **Related issue** — Link the issue if there is one. Use `Fixes #123` when the pull request resolves it.
3. **Verification** — List the checks you ran and any checks that are still pending. Add a regression test when changing behavior.

Discuss design changes to cryptography, storage formats, recovery, or permission boundaries before implementation so reviewers can evaluate compatibility and security assumptions.
