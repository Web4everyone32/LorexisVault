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

Open a pull request that explains the change, links the related issue when available, and records the checks you ran. Add regression coverage when behavior changes. Discuss design changes to cryptography, storage formats, recovery, or permission boundaries before implementation so reviewers can evaluate compatibility and security assumptions.
