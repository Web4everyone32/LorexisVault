# LorexisVault

**An open-source, offline-first password and secrets manager under development in Rust.**

[Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Releases](https://github.com/Web4everyone32/LorexisVault/releases) · [Apache 2.0](LICENSE)

LorexisVault aims to let you manage passwords and developer credentials on your own device, even without an internet connection. The first goal is a local vault you can create, lock, back up and restore from the command line. Later milestones add post-quantum key exchange for sharing, optional self-hosted sync and controlled access for applications and AI agents.

> [!WARNING]
> **Early development.** The current `lvault` CLI exposes help and version information. Use synthetic data only. Keep real passwords, recovery codes, private keys and API tokens out of development builds, test fixtures, issues and logs.

## Try the CLI

Install [Git](https://git-scm.com/) and the [stable Rust toolchain](https://rustup.rs/) with Cargo. Run these commands from a terminal.

```sh
git clone https://github.com/Web4everyone32/LorexisVault.git
cd LorexisVault
cargo build --workspace --locked
cargo run --locked -p lvault -- --help
cargo run --locked -p lvault -- --version
```

The last two commands print usage information and the CLI version. Neither requires a vault or credentials.

## What we’re building

| For | Planned workflow |
| --- | --- |
| Individuals | Generate a unique password, save it locally and restore the vault from an encrypted backup. |
| Developers | Keep API keys separate by project and grant a specific process access to the credential it needs. |
| Teams | Share selected credentials with verified recipients and review who has access. |
| AI tool builders | Let an agent request an approved operation through the Model Context Protocol (MCP) without returning the underlying token to the model. |

## Planned architecture

The Rust core will own vault operations, key handling and access decisions. Desktop, mobile and browser clients will share that core. The local vault must remain usable when the sync service is unavailable.

```mermaid
flowchart TD
    CLI[CLI] --> Core[Rust vault core]
    Apps[Desktop and mobile] --> Core
    Browser[Browser extension] --> Core
    Agent[MCP client] --> Policy[Permission and approval checks]
    Policy -->|Approved operation| Core
    Policy -->|Denied| Stop[Reject request]
    Core --> Keys[Local key management]
    Core --> Store[Encrypted local records]
    Store --> Backup[Encrypted backup]
    Store -->|Optional| Sync[Self-hosted sync]
```

For example, a developer could allow an agent to read a build status from one repository. The proposed integration would check the repository, operation and approval expiry, use the credential locally, and return only the permitted status fields. A request to reveal the token or access another repository would be denied.

## Where post-quantum cryptography fits

The design separates local storage from exchanging keys between devices. When you save a password, the client needs to encrypt a record. When you share it with a second device, the clients also need a way to establish a shared secret and verify the recipient.

| Design area | Proposed approach |
| --- | --- |
| Unlocking | Use Argon2id to derive a key from the master passphrase and protect a randomly generated vault key. |
| Local storage | Encrypt records and sensitive metadata with AES-256-GCM. Define nonce management and version the storage format. |
| Device pairing and sharing | Use published hybrid protocols: RFC 10024 groups for TLS and the age `mlkem768x25519` recipient for files ([ADR 0004](docs/decisions/ADR-0004-post-quantum-protocols.md)). Verify device identities before sharing keys. |
| Authenticity | Evaluate ML-DSA-87 signatures for device authorization and signed exports. |
| Synchronization | Encrypt changes on the client, keep decryption keys off the server and document which metadata remains visible. |

These are design targets. The protocol, library choices, recovery process and implementation still need testing and independent review. Post-quantum key exchange cannot protect an unlocked vault on a compromised device or undo a recipient’s earlier copy of a secret.

Design references include [NIST FIPS 203 for ML-KEM](https://csrc.nist.gov/pubs/fips/203/final), [NIST FIPS 204 for ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) and [RFC 9106 for Argon2](https://www.rfc-editor.org/rfc/rfc9106.html).

## Packages and releases

The following versions are **planned milestones**. Check [GitHub Releases](https://github.com/Web4everyone32/LorexisVault/releases) for published downloads and release notes.

| Target | Planned distribution |
| --- | --- |
| `v0.0.1` | Cryptographic foundation and verification tests |
| `v0.0.2` | Standalone CLI archives for Linux, macOS and Windows |
| `v0.1.0` | Desktop installers and browser extensions |
| `v0.2.0` | Additional authentication and security controls |
| `v0.3.0` | Mobile testing builds and a self-hosted sync image on GitHub Container Registry |
| `v0.4.0` | Rust, Python, TypeScript and Go SDKs |
| `v0.5.0` | MCP server container image |
| `v0.6.0` | Organization and team access controls |
| `v0.9.0` | Release candidate for final verification |
| `v1.0.0` | Stable release after independent review and resolution of release blockers |

The release plan calls for signed artifacts, a signed SHA-256 checksum manifest, build provenance, a software bill of materials and upgrade instructions. Each release should explain which vault formats it can read and how to recover if migration fails.

See the [full roadmap](ROADMAP.md) for the development phases and release criteria.

## Repository guide

| Path | Purpose |
| --- | --- |
| [apps/cli](apps/cli/) | Entry point for the `lvault` command |
| [crates/vault-core](crates/vault-core/) | Shared Rust library under development |
| [Cargo.toml](Cargo.toml) | Workspace configuration |
| [Cargo.lock](Cargo.lock) | Pinned dependency resolution for locked builds |
| [.github](.github/) | GitHub project configuration |

## Contributing

Start with the [contribution guide](CONTRIBUTING.md) and [code of conduct](CODE_OF_CONDUCT.md). Useful first contributions include checking the build instructions on a new platform, adding CLI tests and documenting how a failed restore should behave.

Run the workspace tests from the repository root.

```sh
cargo test --workspace --locked
```

For a bug report, include your operating system, Rust version, reproduction steps and expected behavior. Use invented credentials in examples and remove sensitive information from logs and screenshots.

## Reporting a security issue

Follow the [security policy](SECURITY.md) to report a suspected vulnerability privately. Keep sensitive details out of public issues and pull requests.

## License

LorexisVault is licensed under the [Apache License, Version 2.0](LICENSE).
