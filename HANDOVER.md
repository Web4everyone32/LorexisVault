# Handover

State on 2026-12-23, when active development was paused. To continue, see [RESUME_DEVELOPMENT.md](RESUME_DEVELOPMENT.md).

## What LorexisVault is

An offline desktop password and secrets manager: a Tauri 2 application with a React interface over a Rust core. `lvault` is a command line tool for the same vault files. It is experimental, not externally audited and not signed. Do not store real credentials in it.

## Published

[v0.1.0-alpha.1](https://github.com/Web4everyone32/LorexisVault/releases/tag/v0.1.0-alpha.1) is a public experimental prerelease for Windows (EXE, MSI) and Linux (DEB, RPM), built from `0fb1966`. The release holds the installers, `SHA256SUMS` and the SBOM, and GitHub holds the build attestations. [Release status](docs/progress/RELEASE_STATUS.md) lists the evidence.

## Finished

- The vault format, cryptography, storage with crash recovery, encrypted backups and recovery packages.
- Passphrase change and vault key rotation.
- The desktop application: logins and notes, search, trash, password generator, automatic locking, clipboard clearing and themes.
- The `lvault` commands, except `import`.
- The agent authorization engine and its sealed state. Nothing uses them yet.
- CI on Windows and Linux with end-to-end tests, and a release workflow that tests every package.

The [roadmap](ROADMAP.md) has 95 of 353 items done.

## Open

- [Pull request 7](https://github.com/Web4everyone32/LorexisVault/pull/7) updates jsdom, a library used only by the interface tests. On 2026-12-23 it passed every interface check on top of `37f324e`. It needs Node.js 22.22.2, 24.15 or 26 or later. The maintainer has not decided about merging it.
- The CI runs on `main` for the last two documentation merges, [c172bda](https://github.com/Web4everyone32/LorexisVault/actions/runs/51257072176) and [37f324e](https://github.com/Web4everyone32/LorexisVault/actions/runs/51257330693), had not finished when this was written.
- [Next tasks](docs/progress/NEXT_TASKS.md) are in order. The first is to act on reports about the alpha.
- [Known issues](docs/progress/KNOWN_ISSUES.md) include no AppImage, because license notices are missing, and no protection against an older copy of a vault.
- Not tested: offline installation on Windows without WebView2, screen readers, and real Linux desktops.

## Only the maintainer can do

- Get a code-signing certificate for Windows and an update signing key.
- Set protection rules for `main` and release tags.
- Approve the EFF word list for passphrases.
- Arrange an external security audit. It is required before version 1.

## Deferred

- **Optimized MCP with dynamic tool discovery** (Phase 25, [ADR 0012](docs/decisions/ADR-0012-optimized-mcp.md)). Documentation only. Do not start it unless the maintainer asks.
- **macOS**, unsupported and deferred indefinitely ([archive](docs/archive/macos/README.md)). Its source code stays.
- Sync, sharing, mobile applications, browser extensions and post-quantum recipients are later roadmap phases.

## Local cleanup

On 2026-12-23 build output, installed npm packages, test vaults with made-up data, downloaded installers and the finished agent worktrees were removed from the development machine. Every branch and tag was kept. Nothing that was removed is needed, and RESUME_DEVELOPMENT.md rebuilds it.
