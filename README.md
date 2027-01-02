<div align="center">

<img src="apps/desktop/icons/icon.svg" alt="LorexisVault logo: a green shield with the letter L" width="112" height="112">

# LorexisVault

**Your passwords. Your device. Your control.**

[![Release](https://img.shields.io/github/v/release/Web4everyone32/LorexisVault?include_prereleases&label=release)](https://github.com/Web4everyone32/LorexisVault/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/Web4everyone32/LorexisVault/ci.yml?branch=main&label=build)](https://github.com/Web4everyone32/LorexisVault/actions/workflows/ci.yml?query=branch%3Amain)
[![License](https://img.shields.io/github/license/Web4everyone32/LorexisVault?label=license)](LICENSE)
[![Downloads](https://img.shields.io/github/downloads/Web4everyone32/LorexisVault/total?label=downloads)](https://github.com/Web4everyone32/LorexisVault/releases)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20Linux-blue)](#supported-platforms)
[![Status: experimental](https://img.shields.io/badge/status-experimental%20alpha-orange)](#security-and-privacy)

[Download](#download) · [Installation](#installation) · [Features](#features) · [Screenshots](#screenshots) · [Documentation](#documentation) · [Roadmap](#roadmap) · [Contributing](#contributing) · [Security](#security-and-privacy)

</div>

> [!WARNING]
> **Experimental software.** LorexisVault has not undergone an independent security audit. Published packages are currently unsigned. Do not use it to store real passwords, recovery codes, private keys or other sensitive credentials yet. Use fictional test data.

## What is LorexisVault?

LorexisVault is a free, open-source, offline-first password manager built with Python and React. It keeps passwords and secure notes in an encrypted vault on your own computer, without requiring a cloud account.

![The main window in the dark theme: entries on the left, and a selected login with its password hidden](docs/assets/screenshots/vault-dark.png)

## Why LorexisVault?

- **Your vault is a file you keep.** You choose where it is saved, and you can copy or move it like any other file.
- **It works offline.** There is no account and no telemetry, and the application makes no network connections of its own.
- **It is open.** The code, the [vault format](docs/security/VAULT_FORMAT.md) and the [known limits](docs/KNOWN_ISSUES.md) are public.

## Screenshots

These show the real application with made-up data.

<details>
<summary><strong>Light theme</strong>: the same vault in light colors</summary>

![The main window in the light theme, with six made-up entries](docs/assets/screenshots/vault-light.png)

</details>

<details>
<summary><strong>Password generator</strong>: choose the length and the kinds of characters</summary>

![The password generator with a 24-character password, a length slider and four character options](docs/assets/screenshots/generator-dark.png)

</details>

<details>
<summary><strong>Unlock screen</strong>: a locked vault asks for its passphrase</summary>

![The unlock screen of a vault named Personal, with a passphrase field](docs/assets/screenshots/unlock.png)

</details>

## Features

### Available today

| | |
| --- | --- |
| **Vault** | Encrypted local vaults, automatic locking, passphrase changes, vault key replacement |
| **Entries** | Logins and secure notes, custom fields, password history, trash |
| **Organization** | Search, categories, tags, favorites |
| **Passwords** | A generator, and checks for short, missing and shared passwords |
| **Copies** | Encrypted backups and recovery packages, checked after they are written |
| **Comfort** | Light and dark themes, keyboard shortcuts, clipboard clearing |

### Experimental

The whole application is an alpha version. These parts are at an earlier stage:

- **`lvault`**, a command line tool for the same vault files. It has no download yet, so you [build it from source](#building-from-source).
- **An engine that decides what an AI agent may do.** Nothing in the application uses it yet.

### Planned

Importing from other password managers, signed packages, and more. None of it is available today. See the [roadmap](#roadmap).

## Supported platforms

LorexisVault needs a 64-bit Intel or AMD processor (x64). There is no ARM version.

| System | Tested automatically | Expected to work, not tested |
| --- | --- | --- |
| Windows | Windows Server 2025 | Windows 10 and 11 |
| Ubuntu | 22.04 and 26.04 | Other versions from 22.04 on |
| Fedora | 44 | Newer versions |

The tests install, start and remove each package on a fresh machine. Nobody has tested it by hand on a real Linux desktop yet, so [your report](#reporting-issues) helps. macOS is not supported.

## Download

You do not need Python or any programming knowledge to install a published version. The current one is [v0.1.0-alpha.1](https://github.com/Web4everyone32/LorexisVault/releases/tag/v0.1.0-alpha.1), an experimental prerelease for x64 computers. It was written in Rust. The code in this repository has since moved to Python and will be the next prerelease, which opens the same vaults.

| System | Package | Download | Requirements |
| --- | --- | --- | --- |
| Windows | **EXE, recommended** | [LorexisVault_0.1.0-alpha.1_x64-setup.exe](https://github.com/Web4everyone32/LorexisVault/releases/download/v0.1.0-alpha.1/LorexisVault_0.1.0-alpha.1_x64-setup.exe) (303 MB) | None. Installs for your account |
| Windows | MSI | [LorexisVault_0.1.0-alpha.1_x64_en-US.msi](https://github.com/Web4everyone32/LorexisVault/releases/download/v0.1.0-alpha.1/LorexisVault_0.1.0-alpha.1_x64_en-US.msi) (301 MB) | Administrator rights. Installs for all users |
| Ubuntu | DEB | [LorexisVault_0.1.0-alpha.1_amd64.deb](https://github.com/Web4everyone32/LorexisVault/releases/download/v0.1.0-alpha.1/LorexisVault_0.1.0-alpha.1_amd64.deb) (6 MB) | Ubuntu 22.04 or later |
| Fedora | RPM | [LorexisVault-0.1.0-alpha.1-1.x86_64.rpm](https://github.com/Web4everyone32/LorexisVault/releases/download/v0.1.0-alpha.1/LorexisVault-0.1.0-alpha.1-1.x86_64.rpm) (6 MB) | WebKitGTK 4.1 |

Also download [SHA256SUMS](https://github.com/Web4everyone32/LorexisVault/releases/download/v0.1.0-alpha.1/SHA256SUMS) to check your file. The steps below expect both files in your **Downloads** folder.

## Installation

[Windows](#windows) · [Ubuntu](#ubuntu) · [Fedora](#fedora) · [Updating](#updating) · [Uninstalling](#uninstalling)

### Windows

1. **Check the file.** Open PowerShell and run these commands. The two long codes must be the same; capital letters do not matter.

   ```powershell
   cd ~\Downloads
   (Get-FileHash .\LorexisVault_0.1.0-alpha.1_x64-setup.exe -Algorithm SHA256).Hash
   Select-String "x64-setup.exe" .\SHA256SUMS
   ```

2. **Install.** Open the EXE and follow the steps.
3. **Start.** Open **LorexisVault** from the Start menu.

Windows may warn that it does not recognize the application, because the file is not signed. The warning means that Windows cannot tell who made it. Continue only if the codes matched, and keep your antivirus and SmartScreen turned on. [What the warnings mean](docs/DESKTOP_DOWNLOAD.md#windows).

The interface uses Microsoft's WebView2, which current Windows versions normally include. The installer contains it and adds it if it is missing, which is why the file is large.

Use the MSI instead of the EXE to install for every account on the computer. Do not install both.

### Ubuntu

1. **Check the file.** The result must say `OK`.

   ```sh
   cd ~/Downloads
   sha256sum --check --ignore-missing SHA256SUMS
   ```

2. **Install.** `apt` also installs the libraries that LorexisVault needs.

   ```sh
   sudo apt update
   sudo apt install ./LorexisVault_0.1.0-alpha.1_amd64.deb
   ```

3. **Start.** Open **LorexisVault** from your applications, or run `lorexis-vault`.

### Fedora

1. **Check the file.** The result must say `OK`.

   ```sh
   cd ~/Downloads
   sha256sum --check --ignore-missing SHA256SUMS
   ```

2. **Install.** `dnf` also installs the libraries that LorexisVault needs.

   ```sh
   sudo dnf install ./LorexisVault-0.1.0-alpha.1-1.x86_64.rpm
   ```

3. **Start.** Open **LorexisVault** from your applications, or run `lorexis-vault`.

### Updating

LorexisVault does not update itself or check for new versions. Look at the [releases page](https://github.com/Web4everyone32/LorexisVault/releases), [make a backup](#getting-started), close the application, and install the new package in the same way. An alpha version may change the vault format, so read its release notes first.

### Uninstalling

| System | How |
| --- | --- |
| Windows | **Settings > Apps > Installed apps > LorexisVault > Uninstall** |
| Ubuntu | `sudo apt remove lorexis-vault` |
| Fedora | `sudo dnf remove lorexis-vault` |

Uninstalling leaves your vaults and backups in place. Your settings stay too, unless you select **Delete the application data** when the EXE version asks. Make a backup first anyway, and note where your vault file is.

Something went wrong? See [common installation problems](docs/DESKTOP_DOWNLOAD.md#common-problems). The [full installation guide](docs/DESKTOP_DOWNLOAD.md) also covers stronger file checks and where your data is.

## Getting started

Try these steps with made-up data.

1. **Start LorexisVault** and choose **Create a vault**.
2. **Choose location** decides where the vault file is saved, for example `Test.lvault` in your documents.
3. **Choose a passphrase** of at least 12 characters. Several unrelated words picked at random work well. Repeat it, confirm that you understand it cannot be reset, and select **Create vault**.
4. **Add a login.** Select **New entry > Login**. Enter a title such as `Example Mail` and the username `alex@example.com`.
5. **Generate a password** with **Generate** beside the password field, then select **Save**.
6. **Add a note.** Select **New entry > Secure note**, write something made up, and save it.
7. **Search** with the field at the top, or press <kbd>Ctrl</kbd>+<kbd>K</kbd>.
8. **Lock the vault** with the lock button, or press <kbd>Ctrl</kbd>+<kbd>L</kbd>.
9. **Unlock it** with your passphrase.
10. **Make a backup.** Open **Backup and recovery** and choose **Back up**.

Press <kbd>?</kbd> in an open vault to see every keyboard shortcut.

### Keep your vault safe

| Question | Answer |
| --- | --- |
| What if I forget the passphrase? | **Nobody can reset it.** Without it, the vault, its backups and its recovery packages cannot be opened. |
| Where is my vault? | In the file you chose. LorexisVault makes no other copy by itself. |
| What if I lose the file? | You need a backup or a recovery package. Without one, the entries are gone. |
| Which copies should I make? | A **backup** opens with the vault passphrase of that time. Keep one on another drive. |
| Do I need a recovery package? | No, it is optional. It adds a second layer of encryption for places you trust less. **Restoring needs both its own passphrase and the vault passphrase of that time**, so it does not help if you forget the vault passphrase. |

To use a backup, choose **Open a vault or backup** on the start screen. To use a recovery package, choose **Restore from a recovery package**, which makes a new vault file.

## Security and privacy

| Topic | How it works |
| --- | --- |
| Storage | One file on your computer. Each entry, including its title, is encrypted with AES-256-GCM. |
| Unlocking | Argon2id turns your passphrase into a key, slowly on purpose, to make guessing expensive. That key protects the random key of the vault. |
| Account and network | None needed. The application makes no network connections of its own. |
| Backups | They stay encrypted, and each one is checked after it is written. |
| Separation | Keys and vault files are handled in Python. The interface can use only a fixed list of commands. |

**What it does not protect against:**

- Malicious software on your computer can read an unlocked vault.
- Anyone with the file can see roughly how many entries it has, their rounded sizes and when the file changed.
- An older copy of a vault still opens, and LorexisVault cannot tell that it is old.
- Passphrases, keys and values you reveal pass through memory that cannot be wiped reliably.

Read more in the [threat model](docs/security/THREAT_MODEL.md), the [cryptography design](docs/security/CRYPTOGRAPHY.md), the [recovery model](docs/security/RECOVERY_MODEL.md) and the [known issues](docs/KNOWN_ISSUES.md).

## Technology stack

| Part | Built with |
| --- | --- |
| Core and command line tool | Python, Click |
| Desktop application | PySide6 with Qt WebEngine |
| Interface | React, TypeScript, Tailwind CSS, Radix UI, Zustand, Vite |
| Storage | SQLite with encrypted records |
| Cryptography | The `cryptography` package with OpenSSL (Argon2id, AES-256-GCM, HKDF), COSE structures, age v1 for recovery packages |
| Tests | pytest, Hypothesis, Vitest, an end-to-end test of the built application, GitHub Actions |

## Building from source

You need [Git](https://git-scm.com/) and [Python](https://www.python.org/) 3.12 or later. This runs the command line tool:

```sh
git clone https://github.com/Web4everyone32/LorexisVault.git
cd LorexisVault
python -m venv .venv
```

Activate the environment with `.venv\Scripts\Activate.ps1` in PowerShell, or `. .venv/bin/activate` on Linux. Then:

```sh
python -m pip install --require-hashes -r requirements/dev.txt
python -m lorexisvault.cli --help
```

The desktop application also needs [Node.js](https://nodejs.org/) and, on Linux, some system libraries. Development is supported on Windows and Linux.

```sh
npm ci --prefix apps/desktop
npm run --prefix apps/desktop build
python -m lorexisvault.desktop
```

<details>
<summary><strong>Build, test, format and lint commands</strong></summary>

| Task | Command |
| --- | --- |
| Build the programs, then the installers | `python scripts/package.py programs`, then `python scripts/package.py installers` |
| Test the Python code | `python -m pytest -n auto` |
| Test the interface | `npm test --prefix apps/desktop` |
| Format the Python code | `ruff format .` |
| Format the interface code | `npm run --prefix apps/desktop format` |
| Lint the Python code and check its types | `ruff check .` and `mypy` |
| Lint the interface code | `npm run --prefix apps/desktop check` |

</details>

The [development guide](docs/DEVELOPMENT.md) has the exact versions, the Linux packages, all checks and common problems.

### Repository guide

| Path | Purpose |
| --- | --- |
| [apps/desktop](apps/desktop/) | The React interface and the end-to-end test |
| [lorexisvault](lorexisvault/) | The Python package, with one folder for each part below |
| [core](lorexisvault/core/), [entries](lorexisvault/entries/), [generator](lorexisvault/generator/) | Unlocking, key changes, entries and passwords |
| [crypto](lorexisvault/crypto/), [vault_format](lorexisvault/vault_format/) | Cryptography and the vault format |
| [storage](lorexisvault/storage/), [recovery](lorexisvault/recovery/) | The SQLite file, backups and recovery packages |
| [application](lorexisvault/application/), [desktop](lorexisvault/desktop/) | Sessions and settings, and the window around the interface |
| [cli](lorexisvault/cli/) | The `lvault` command line tool |
| [authorization](lorexisvault/authorization/) | Agent authorization, not used by any command yet |
| [packaging](packaging/), [scripts](scripts/), [requirements](requirements/) | Installers, tools and locked dependencies |
| [tests](tests/) | Tests of the Python code, and [files of earlier versions](tests/fixtures/README.md) |

## Documentation

| For | Read |
| --- | --- |
| Users | [Download and install](docs/DESKTOP_DOWNLOAD.md) · [Known issues](docs/KNOWN_ISSUES.md) · [Changelog](CHANGELOG.md) |
| Contributors | [Contributing](CONTRIBUTING.md) · [Development guide](docs/DEVELOPMENT.md) · [Architecture](docs/architecture/SYSTEM_ARCHITECTURE.md) · [Design decisions](docs/decisions/README.md) |
| Security researchers | [Security policy](SECURITY.md) · [Threat model](docs/security/THREAT_MODEL.md) · [Vault format](docs/security/VAULT_FORMAT.md) · [Key management](docs/security/KEY_MANAGEMENT.md) |

## Roadmap

| Stage | What |
| --- | --- |
| **Done** | The first desktop prerelease, with the [features above](#available-today) |
| **Now** | Collecting reports about the prerelease |
| **Planned** | Import from other password managers, signed packages and updates, browser extensions, post-quantum key exchange for sharing, optional self-hosted sync, mobile applications, developer integrations |
| **Deferred** | [Optimized MCP with dynamic tool discovery](docs/decisions/ADR-0012-optimized-mcp.md), an optional way for AI tools to use a vault without ever seeing a password. macOS support, with no date |

Plans have no dates and can change. The [full roadmap](ROADMAP.md) lists every step.

## Contributing

Everyone is welcome, also for a first contribution. You can help without writing code: try the application on your system, report what confuses you, or improve a guide.

Start with the [contribution guide](CONTRIBUTING.md). Issues marked [good first issue](https://github.com/Web4everyone32/LorexisVault/labels/good%20first%20issue) and [help wanted](https://github.com/Web4everyone32/LorexisVault/labels/help%20wanted) are good places to begin when there are any. The [code of conduct](CODE_OF_CONDUCT.md) applies everywhere in the project.

## Reporting issues

[Open an issue](https://github.com/Web4everyone32/LorexisVault/issues/new/choose) and pick the form that fits. Issues are public, so use made-up data and **never include a real vault, password, passphrase or key**.

## Responsible security disclosure

Please do not report a vulnerability in a public issue. Use [private vulnerability reporting](https://github.com/Web4everyone32/LorexisVault/security/advisories/new), as the [security policy](SECURITY.md) describes.

## License

LorexisVault is free software under the [Apache License, Version 2.0](LICENSE).
