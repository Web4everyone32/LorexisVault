# LorexisVault

**An open-source, offline-first desktop password and secrets manager with a Rust core.**

[![CI](https://github.com/Web4everyone32/LorexisVault/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Web4everyone32/LorexisVault/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Web4everyone32/LorexisVault?include_prereleases&label=release)](https://github.com/Web4everyone32/LorexisVault/releases)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

[Download](docs/DESKTOP_DOWNLOAD.md) · [Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Changelog](CHANGELOG.md)

LorexisVault keeps passwords and notes in one encrypted file on your own computer. It needs no account, makes no network connections of its own, and works offline.

> [!WARNING]
> **Experimental software.** LorexisVault has had no external security audit, and its packages are not signed. Do not store real passwords, recovery codes, private keys or API tokens in it yet. Try it with made-up data.

![The LorexisVault workspace in the dark theme, with made-up entries](docs/assets/screenshots/vault-dark.png)

<details>
<summary>More screenshots</summary>

All of them show the real application with made-up data.

![The workspace in the light theme](docs/assets/screenshots/vault-light.png)
![The password generator](docs/assets/screenshots/generator-dark.png)
![The unlock screen](docs/assets/screenshots/unlock.png)

</details>

## Install

The current version is [v0.1.0-alpha.1](https://github.com/Web4everyone32/LorexisVault/releases/tag/v0.1.0-alpha.1), an experimental prerelease for 64-bit Intel and AMD computers.

| System | Download |
| --- | --- |
| Windows, for your account (recommended) | [EXE installer](https://github.com/Web4everyone32/LorexisVault/releases/download/v0.1.0-alpha.1/LorexisVault_0.1.0-alpha.1_x64-setup.exe), 303 MB |
| Windows, for all users | [MSI installer](https://github.com/Web4everyone32/LorexisVault/releases/download/v0.1.0-alpha.1/LorexisVault_0.1.0-alpha.1_x64_en-US.msi), 301 MB |
| Ubuntu 22.04 or later | [DEB package](https://github.com/Web4everyone32/LorexisVault/releases/download/v0.1.0-alpha.1/LorexisVault_0.1.0-alpha.1_amd64.deb), 6 MB |
| Fedora | [RPM package](https://github.com/Web4everyone32/LorexisVault/releases/download/v0.1.0-alpha.1/LorexisVault-0.1.0-alpha.1-1.x86_64.rpm), 6 MB |

The Windows files are large because they contain Microsoft's WebView2 installer. Windows warns about them, because they are not signed.

Check a file before you install it. The release has [SHA-256 checksums](https://github.com/Web4everyone32/LorexisVault/releases/download/v0.1.0-alpha.1/SHA256SUMS), a [software bill of materials](https://github.com/Web4everyone32/LorexisVault/releases/download/v0.1.0-alpha.1/LorexisVault_0.1.0-alpha.1_sbom.cdx.json) and GitHub build attestations. [Download and install](docs/DESKTOP_DOWNLOAD.md) explains the check, the warnings and the installation. The [release notes](docs/releases/v0.1.0-alpha.1.md) list the known issues.

An AppImage is built and tested but not offered yet, because the license notices of some system libraries in it are missing. The application does not update itself. Other systems are not supported; [macOS is deferred indefinitely](docs/archive/macos/README.md).

## What works today

- Create, open, unlock and lock a vault, with automatic locking.
- Logins and secure notes with favorites, categories, tags, custom fields, password history, search and a trash.
- A password generator, and clipboard clearing after a time limit and on locking.
- Verified encrypted backups, and recovery packages that restore to a new vault.
- Passphrase changes and vault key rotation.
- Light and dark themes, and keyboard navigation.
- `lvault`, a command line tool for the same vault files. It has no download yet; [build it from source](#build-from-source).

## What is planned

Importing from other tools, signed packages and updates, post-quantum key exchange for sharing, optional self-hosted sync, browser extensions, mobile applications, and controlled access for developer tools and AI agents. The engine that decides what an agent may do exists, but nothing uses it yet. None of the others is available. The [roadmap](ROADMAP.md) shows what is done and what is open.

## Security

| Area | Approach |
| --- | --- |
| Unlocking | Argon2id derives a key from the passphrase, which protects a randomly generated vault key. |
| Storage | Records, including titles and other descriptive fields, are encrypted with AES-256-GCM in a SQLite file. |
| Recovery packages | Encrypted with a separate passphrase in the age v1 format. |
| Application | Keys and vault operations stay in Rust. The interface can call only a fixed list of commands and has no network access of its own. |

Known limits:

- Nobody can recover a forgotten passphrase.
- The number of records, their padded sizes, some technical identifiers and settings, and the file's change times stay visible to someone who has the file.
- An older copy of a vault still opens, and LorexisVault cannot tell that it is old.
- Passphrases you type and values you reveal pass through the webview's memory, which cannot be wiped reliably.
- A compromised computer can read an unlocked vault.

See the [vault format](docs/security/VAULT_FORMAT.md), [recovery model](docs/security/RECOVERY_MODEL.md), [desktop design](docs/decisions/ADR-0011-desktop-application.md) and [known issues](docs/KNOWN_ISSUES.md).

## Build from source

You need [Git](https://git-scm.com/), [Rust](https://rustup.rs/) 1.92 or later and a C compiler.

```sh
git clone https://github.com/Web4everyone32/LorexisVault.git
cd LorexisVault
cargo run --release --locked -p lvault -- --help
```

The desktop application also needs [Node.js](https://nodejs.org/) and the [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) for your system.

```sh
cd apps/desktop
npm ci
npm run tauri -- build
```

The [development guide](docs/DEVELOPMENT.md) covers the tests, other checks and common problems.

## Repository guide

| Path | Purpose |
| --- | --- |
| [apps/desktop](apps/desktop/) | The desktop application: Tauri shell and React interface |
| [apps/cli](apps/cli/) | The `lvault` command line tool |
| [crates/vault-app](crates/vault-app/) | Sessions, entries, backup and settings for the desktop application |
| [crates/vault-core](crates/vault-core/) | Unlocking, entries and key changes |
| [crates/vault-crypto](crates/vault-crypto/), [crates/vault-format](crates/vault-format/) | Cryptography and the vault format |
| [crates/vault-storage](crates/vault-storage/), [crates/vault-recovery](crates/vault-recovery/) | The SQLite file, backups and recovery packages |
| [crates/vault-agent-auth](crates/vault-agent-auth/), [crates/vault-agent-store](crates/vault-agent-store/) | Agent authorization, not used by any command yet |
| [docs](docs/) | Architecture, design decisions, security model, development and release guides |

## Contributing

Start with the [contribution guide](CONTRIBUTING.md) and [code of conduct](CODE_OF_CONDUCT.md). Trying the application on your system and reporting what you see is especially useful, because many Linux desktops have had little testing. Use made-up credentials in examples, and remove sensitive information from logs and screenshots.

Report a suspected vulnerability privately, as the [security policy](SECURITY.md) describes.

## License

LorexisVault is licensed under the [Apache License, Version 2.0](LICENSE).
