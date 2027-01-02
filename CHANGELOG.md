# Changelog

LorexisVault uses [Semantic Versioning](https://semver.org/). The desktop application's prerelease and the command line tool share one version. Record user-visible changes under Unreleased and move them into a versioned section when a release is approved.

## Unreleased

Nothing yet.

## 0.2.0-alpha.1 - 2027-01-02

An experimental prerelease of the desktop application, and the first version written in Python.

- Rebuilt LorexisVault in Python. The desktop application now uses PySide6 with Qt WebEngine instead of Tauri. The interface, the commands of `lvault` and the vault format are the same. Vaults, backups, recovery packages and settings of 0.1.0-alpha.1 open unchanged, and that version can open those written now. See [ADR 0013](docs/decisions/ADR-0013-python-and-qt.md).
- The packages contain their own browser engine. WebView2 and WebKitGTK are no longer needed. The Windows installers are about a third of their earlier size, and the Linux packages are larger.
- Building from source needs Python and Node.js, and no compiler.
- The DEB installs an AppArmor profile, which the sandbox of the browser engine needs on Ubuntu 24.04 and later.
- The EXE uninstaller no longer offers to delete the settings. They always stay.
- The SBOM lists React, which was missing in 0.1.0-alpha.1.
- Secrets in memory are overwritten after use where that is possible, with fewer guarantees than before. See [known issues](docs/KNOWN_ISSUES.md#security).

## 0.1.0-alpha.1 - 2026-12-23

The first published version: an experimental prerelease of the desktop application. This section lists everything developed so far. The packages contain only the desktop application; `lvault` is built from source.

- Added the LorexisVault desktop application for Windows and Linux: create, open, unlock and lock vaults; logins and secure notes with favorites, categories, tags, custom fields, search and trash; a password generator; verified backups and recovery packages; passphrase and key changes; automatic locking and clipboard clearing; light and dark themes; and keyboard navigation. It works offline and reads the same vault files as `lvault`.
- Fixed a case on Linux where reading a vault's header could drop another operation's file lock in the same process, and made commits flush to the disk more strictly.
- Added a pure Rust agent authorization engine with capability grants, operation-bound approvals, rate and concurrency accounting, revocation, and a kill switch.
- Added sealed agent authorization state that several processes share, with call leases and a way to disable agents without unlocking the vault. No command uses it yet.
- Established the Rust workspace, `lvault` help and version commands, and contributor documentation.
- Documented architecture and foundation requirements for the first vault format and key lifecycle.
- Added cross-platform validation and a local CLI packaging rehearsal.
- Specified the v1 vault and recovery formats and added synthetic compatibility fixtures and framing checks.
- Added a local cryptographic adapter for Argon2id, AES-256-GCM, HKDF-SHA-256, AES-256-KW/KWP, and operating-system randomness. The sealing interface generates a fresh content key and IV for each invocation.
- Added the strict v1 COSE object, authenticated context, and manifest codecs using `coset`, verified in both directions against an independent Python implementation.
- Added authenticated in-memory unlock, lock, record changes, passphrase change, and vault key rotation over complete v1 row sets.
- Added a strict recovery header preflight and an independently generated synthetic age v1 recovery package.
- Added SQLite vault storage with atomic compare-and-swap commits, recovery from interrupted writes, exact schema and version checks, and standalone backups.
- Added age v1 recovery package encryption and decryption, verified in both directions against an independent implementation.
- Added re-keying of a vault into a new identity for restores.
- Recorded the post-quantum protocol choice for each use, the age library decision, and the SQLite binding decision with Rust 1.89 for the storage and recovery crates.
- Added cargo-audit, cargo-deny, Dependabot, and independent interoperability checks to CI, and made the release dry run work under Windows PowerShell 5.1.
- Enabled private vulnerability reporting.
- Added `lvault` vault commands for creating, unlocking, editing, searching, backing up, exporting, and restoring vaults, plus `config`, `completions`, and `doctor`.
- Changed `lvault remove` during development: it now moves an entry to the trash, where all its data stays in the vault and in later backups and exports. Scripts that must destroy an entry need `remove --purge --yes`.
- Added `trash`, `untrash`, `empty-trash`, `history`, and `duplicates`, and categories and custom fields.
- Added entry encoding version 2 with length padding. Earlier development builds cannot read entries saved by this one.
- `--passphrase-stdin` now rejects unread lines, and every command given it waits for standard input to close. `LVAULT_CONFIG` must be an absolute path.
- Restored vaults now get new record identifiers.
