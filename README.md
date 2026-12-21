# LorexisVault

LorexisVault is an open-source project building an offline-first password and secrets manager in Rust. The repository is in early development. The current CLI exposes help and version information. Keep real credentials out of development builds, fixtures, issues, and logs.

## Build from source

Install stable Rust with Cargo using [rustup](https://rustup.rs/).

```sh
cargo build --workspace --locked
cargo run --locked -p lvault -- --help
```

- [Roadmap](ROADMAP.md) describes the planned releases.
- [Contributing](CONTRIBUTING.md) covers local checks and pull requests.
- [Code of conduct](CODE_OF_CONDUCT.md) sets expectations for project spaces.
- [Security policy](SECURITY.md) explains how to report a vulnerability privately.

## License

LorexisVault is licensed under the [Apache License, Version 2.0](LICENSE).
