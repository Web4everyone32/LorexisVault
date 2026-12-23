# Contributing to LorexisVault

Thank you for helping. Bug reports, tests on Linux desktops, documentation and code are all welcome.

Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md). Report a suspected vulnerability privately, as the [security policy](SECURITY.md) describes, and never in a public issue.

**Use made-up data only.** Never put a real password, passphrase or vault file in an issue, a test, a log or a screenshot.

## Report a bug or propose a feature

Open a [GitHub issue](https://github.com/Web4everyone32/LorexisVault/issues/new/choose) with one of the two templates. Look at the [known issues](docs/KNOWN_ISSUES.md) and the [roadmap](ROADMAP.md) first.

Discuss a change to cryptography, the storage format, recovery or a permission boundary in an issue before you write it, so that compatibility and security can be considered early.

## Set up

The [development guide](docs/DEVELOPMENT.md) covers the tools, dependencies, build, tests and common problems. To find your way around the code, read the [architecture](docs/architecture/SYSTEM_ARCHITECTURE.md), the [crate boundaries](docs/architecture/CRATE_BOUNDARIES.md) and the [design decisions](docs/decisions/README.md).

## Rules for changes

### Code

- Use Rust 2024 and keep the workspace building on the minimum Rust version, 1.92.
- Inherit the workspace metadata and lints. `unsafe` code is forbidden in this project's crates.
- Keep domain types independent of storage, user interface, network and cryptographic libraries. Keep the command line tool and the desktop shell thin.
- Return typed errors and handle partial failures, retries and concurrent writers where they occur.
- Do not break documented `lvault` output or exit codes without saying so in the changelog.
- Create a crate only when it has a clear responsibility and a caller.
- Add a regression test when you change behavior or fix a bug.

### Security

- Keep plaintext secrets out of logs, error messages, command arguments, telemetry and persistent storage.
- Every feature that works offline must stay independent of the network.
- Use maintained implementations of published standards. Do not add custom cryptography.
- Do not lower production key derivation parameters, including in tests.
- Read the [threat model](docs/security/THREAT_MODEL.md), the [cryptography design](docs/security/CRYPTOGRAPHY.md) and the related decision records before you change a security boundary.
- Do not describe anything as audited or independently reviewed unless a published external review can be cited.

### Dependencies

Add a dependency only when it is clearly worth its cost. Review the exact version, source, license, advisories, features, transitive packages, build scripts, target support and maintenance, and record the result in [dependencies](docs/DEPENDENCIES.md). Then run the [dependency checks](docs/DEVELOPMENT.md#dependency-checks).

### Documentation

Update the documentation in the same pull request as the behavior it describes. Add user-visible changes to the [changelog](CHANGELOG.md), and write a [decision record](docs/decisions/README.md) for a significant design choice. Tick a roadmap item only when it is implemented and tested.

The MCP server on the roadmap is a [deferred phase](docs/decisions/ADR-0012-optimized-mcp.md). Please do not open pull requests for it, or for macOS support, without agreeing on it in an issue first.

## Pull requests

1. Create a branch from `main` and keep the change to one topic.
2. Run the [checks](docs/DEVELOPMENT.md#test) that apply to what you changed.
3. Write commit messages in the imperative with a prefix: `feat:`, `fix:`, `test:`, `docs:`, `ci:`, `build:` or `security:`.
4. Open the pull request with the template. Say what changed and why, link the issue, and list the checks you ran and any you could not run.

CI runs formatting, Clippy, tests on Windows and Linux, the minimum Rust version, the dependency checks, the package builds and the end-to-end test. A maintainer reviews and merges the pull request after the checks pass.

Maintainers follow the [release guide](docs/RELEASING.md) to publish a version.

## License

Contributions are licensed under the [Apache License 2.0](LICENSE), like the rest of the project.
