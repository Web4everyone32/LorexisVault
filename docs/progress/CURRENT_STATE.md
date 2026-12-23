# Current state

Updated 2026-12-23. LorexisVault is desktop first ([ADR 0011](../decisions/ADR-0011-desktop-application.md)); the workspace MSRV is Rust 1.92. [Pull request 6](https://github.com/Web4everyone32/LorexisVault/pull/6), the desktop application, is merged. The first prerelease, [v0.1.0-alpha.1](https://github.com/Web4everyone32/LorexisVault/releases/tag/v0.1.0-alpha.1), is published for Windows and Linux; see [release status](RELEASE_STATUS.md).

## Implemented on main

- `vault-crypto` and `vault-format`: the cryptographic adapter and the strict v1 COSE, SQLite, and age codecs.
- `vault-core`: unlock, record changes, passphrase change, key rotation, re-keying, and entry encoding v2 with length padding, password history, custom fields, categories, and trash.
- `vault-storage`: SQLite persistence with compare-and-swap commits, crash recovery, backups, a publishing fallback for file systems without hard links, and cleanup of its own stale temporary files.
- `vault-recovery`: age v1 export and restore. A restore is verified before it is published.
- `lvault`: the vault commands, protected prompts, configuration, and shell completions. `lvault --help` lists them.
- `vault-agent-auth` and `vault-agent-store`: the agent authorization engine, and its sealed state shared between processes ([ADR 0010](../decisions/ADR-0010-agent-state-store.md)). No command uses them yet.

## Desktop application

Version `0.1.0-alpha.1`:

- `vault-app`: the interactive service for sessions, entries, backup, recovery and settings.
- `apps/desktop/src-tauri`: the window, 33 narrowly granted commands, native dialogs, clipboard and timers.
- `apps/desktop/src`: the interface.
- `apps/desktop/e2e`: a test that drives the built application.
- `scripts/desktop-*` and `desktop-release.yml`: packages, install checks, SBOM and a draft release.

Independent AI reviews of the Rust half, the interface and the packaging have no critical or high finding open. They are not an external audit. The AppImage is built and tested but not released, because the notices of some system libraries in it are missing.

## Not implemented

`import`, rollback protection, schema migration, a post-quantum recovery recipient, the MCP server and agent commands, signed packages, and signed updates. See the [roadmap](../../ROADMAP.md).

## Not verified

fish completion syntax, interactive prompts in a Windows console, real FAT or exFAT volumes, and any MCP performance claim. No external security audit has taken place.

## Continuation handoff

Read [next tasks](NEXT_TASKS.md), [known issues](KNOWN_ISSUES.md), [test evidence](TEST_EVIDENCE.md), [CLAUDE.md](../../CLAUDE.md), and [AGENTS.md](../../AGENTS.md). Compare them with `git status`, `git worktree list`, and `git log`.
