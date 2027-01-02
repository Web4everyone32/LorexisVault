# ADR 0011: Desktop application on Tauri 2

> The toolkit and the core were replaced on 2026-12-30 by [ADR 0013](ADR-0013-python-and-qt.md). The product direction and the rules stay in force, with Python in the place of Rust.

**Status** Accepted on 2026-12-22 by maintainer decision. Supersedes the egui proposal in [ADR 0008](ADR-0008-desktop-framework.md); its measurements remain valid background.

## Decision

LorexisVault is a desktop-first product. The primary deliverable is an installable password and secrets manager for Windows and Linux. macOS was part of this decision until 2026-12-23, when the maintainer [deferred it indefinitely](../archive/macos/README.md); its source code stays. `lvault` stays supported as the developer interface. MCP and MCP Harbor stay optional and separate.

The desktop application uses Tauri 2, React, TypeScript, Tailwind CSS, shadcn/ui, Lucide and Zustand over the existing Rust crates.

| Location | Responsibility |
| --- | --- |
| `crates/vault-app` | Session, entry, backup, recovery and settings operations for an interactive client. No Tauri types. |
| `apps/desktop/src-tauri` | Window, commands, native file dialogs, clipboard, timers. No vault logic. |
| `apps/desktop/src` | Interface. Holds no key and keeps no secret longer than the view that shows it. |

## Accepted exposure

The interface runs in the platform webview. A passphrase that is typed, and a value that is revealed or edited, exist as JavaScript strings. They cannot be wiped, only released. ADR 0008 preferred egui for this reason. The rules below limit which values reach the webview and for how long; they do not remove the exposure, and they do not protect against a compromised operating system account.

## Rules

1. Keys, cryptography, file access, search, password generation, clipboard writes and lock timing run in Rust.
2. Lists and details carry no secret. A password, note, hidden field or old password crosses only through `entry_reveal`, one field per explicit user action.
3. Copying goes from the vault to the clipboard in Rust, without passing through the interface, except for a password that the generator just showed.
4. The interface never supplies a file path. Rust opens the native dialog, keeps the chosen path, and returns a display name.
5. Every command is declared in the build manifest and granted to the one window. No plugin, shell, HTTP or file-system permission exists.
6. The content security policy allows only bundled files and IPC. The build has no HTTP client.
7. Rust locks after the idle limit, using the larger of monotonic and wall-clock elapsed time so that sleep counts. Locking works while another operation runs. The interface then drops all vault state.
8. The clipboard is cleared after its limit, on lock and on exit, only if it still holds the value LorexisVault wrote. Clipboard-history exclusion is requested where the platform supports it.
9. Nothing secret goes to web storage, persisted stores, logs, window titles or error messages. The webview runs without a persistent profile.
10. Passphrases are asked for again for backup, export, passphrase change and key rotation. The session never keeps one.
11. The application always uses `KdfProfile::V1_DEFAULT` for new vaults. Tests inject a cheaper profile through a constructor that the application does not call.

## Secure notes

The entry encoding has no kind field, and this decision does not change it. An entry with an empty username, password and URL is a secure note; every other entry is a login. `vault-app` requires a login to have at least one of the three and a note to have none, so the rule is exact for entries saved by the application. Entries written by `lvault` follow the same reading.

## Supporting decisions

- **Rust 1.92** becomes the workspace minimum, because the maintained Tauri 2.13 line needs it and [ADR 0006](ADR-0006-sqlite-binding.md) rejects split minimums.
- **Dialogs** use `rfd` directly with its GTK 3 backend. The Tauri dialog plugin needs Rust 1.94 and brings a file-system plugin. The single-instance plugin brings unmaintained `zbus` crates; it is not used, and concurrent instances are handled by the storage compare-and-swap.
- **Licenses**: five MPL-2.0 crates and one Apache-2.0 WITH LLVM-exception crate are allowed by name in `deny.toml`. The two BSL-1.0 crates behind `arboard` are added by name with that dependency.
- **WebView2** is embedded in the Windows installers as the offline installer, so that installation needs no network. That case has not been tested.
- **Updates** are not checked. Signed updates need a private key held by the maintainer and network access, so the updater stays out of the build until both are decided. Experimental releases carry checksums, an SBOM and GitHub build attestations.
- **Code signing** needs paid accounts. Until they exist, Windows builds are unsigned and the release notes must say so.
