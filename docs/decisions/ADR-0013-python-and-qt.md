# ADR 0013: Python core and Qt desktop application

**Status** Accepted on 2026-12-30 by maintainer decision and implemented. Supersedes [ADR 0001](ADR-0001-rust-workspace.md), the libraries chosen in [ADR 0002](ADR-0002-cryptographic-libraries.md), [ADR 0005](ADR-0005-recovery-library.md) and [ADR 0006](ADR-0006-sqlite-binding.md), and the toolkit chosen in [ADR 0011](ADR-0011-desktop-application.md). Their formats, limits and security rules stay in force.

## Context

Version 0.1.0-alpha.1 was written in Rust, with a Tauri shell around the React interface. The maintainer decided to continue in Python and TypeScript. The vault format, the recovery packages, the interface and the behavior of `lvault` had to stay the same, so that nobody loses a vault and nothing has to be learned again.

## Decision

| Part | 0.1.0-alpha.1 | Now |
| --- | --- | --- |
| Core and command line | Rust workspace | One Python package, `lorexisvault`, for Python 3.12 or later |
| Cryptography | RustCrypto | [cryptography](https://cryptography.io/) |
| COSE and CBOR | `coset` | A strict encoder and decoder for the few forms that the format allows |
| Recovery packages | `age` crate | The age v1 passphrase profile on the primitives of `cryptography` |
| Storage | `rusqlite` with its own SQLite | `sqlite3` of the Python runtime |
| Command line parser | `clap` | Click |
| Desktop shell | Tauri 2 with the webview of the system | PySide6 with Qt WebEngine |
| Packages | Tauri bundler | PyInstaller, NSIS, WiX 3.14, dpkg-deb and rpmbuild |

The React interface is the same code. Only the module that talks to the shell changed.

## Rules

The rules of ADR 0011 hold, with Python in the place of Rust. These details are new:

1. The page is served from files inside the package under the scheme `lorexisvault:`. There is no local web server. Requests to any other address are refused, and the network of the engine is turned off.
2. The page reaches Python through one object with one method, which takes a command name and JSON. Only names on a fixed list run. Arguments and results are checked against their types.
3. The engine keeps no profile on the disk, and refuses permissions, downloads and new windows. Its sandbox stays on. Variables of the environment that change the engine are removed at the start.
4. `lvault` and the core never import Qt.
5. The code has strict type annotations. Errors that reach a person never contain a secret.
6. Every dependency is locked with hashes and installed from wheels only.

## Compatibility

Vaults, backups, recovery packages and settings of 0.1.0-alpha.1 open unchanged, and that version opens those written now. The tests keep [files written by the Rust version](../../tests/fixtures/README.md) and check them against the independent implementations as before.

## Consequences

- **Memory.** Keys and decrypted records are kept in buffers that are overwritten after use, but Python cannot guarantee that no copy remains. Libraries take and return immutable values, the interpreter copies text while it converts it, and freed memory is not cleared. This is weaker than in the Rust version, whose types wiped most of their own buffers. Neither protects against a program that can read the memory of the process. See [known issues](../KNOWN_ISSUES.md#security).
- **Rust in a dependency.** LorexisVault has no Rust code, and building it needs no Rust compiler. The wheels of `cryptography` contain a compiled Rust module around OpenSSL. PyCryptodome with argon2-cffi was the alternative without Rust. It was rejected, because `cryptography` is more widely reviewed, covers every primitive with one project, and releases security fixes of OpenSSL quickly.
- **Code we now own.** The age profile and the CBOR codec are small and strict, and are checked in both directions against independent implementations and the reference `age` program. They add no cryptographic primitive.
- **The browser engine ships with the application.** It behaves the same on every system and needs no WebView2 or WebKitGTK. In return, security fixes of Chromium reach people only through a new version of LorexisVault. The interface loads nothing from the network, which limits how such a flaw could be reached.
- **Size.** The Linux packages are much larger than before. The Windows installers are smaller, because they no longer carry the WebView2 installer.
- **License.** Qt and PySide6 are used under the LGPL 3.0. They stay separate files in the installed folder, so that they can be replaced.
- **Speed.** Argon2id and the ciphers are still native code. On one Windows computer, `lvault --version` took 0.20 seconds instead of 0.01, and `lvault list` on an empty vault took 0.44 seconds instead of 0.55. Large vaults were not compared.
