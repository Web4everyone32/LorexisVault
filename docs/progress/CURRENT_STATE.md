# Current state

`main` is 22 commits ahead of `origin/main`; the same commits are pushed as `integrate/storage-recovery` for [pull request 1](https://github.com/Web4everyone32/LorexisVault/pull/1). Rust 2024 uses stable Rust for development. The MSRV is Rust 1.88.0 for `vault-core`, `vault-crypto`, `vault-format`, and the CLI, and Rust 1.89 for `vault-storage` and `vault-recovery` ([ADR 0006](../decisions/ADR-0006-sqlite-binding.md)). The CLI still supports only help and version.

## Implemented

- `vault-crypto` adapts RustCrypto Argon2id, AES-256-GCM, HKDF-SHA-256, AES-256-KW/KWP, SHA-256, OS randomness, and zeroizing buffers.
- `vault-format` preflights SQLite snapshot and age headers, owns the canonical schema and fixtures, and strictly encodes and decodes v1 COSE objects, contexts, the manifest, and record wrappers with `coset` 0.4.2.
- `vault-core` authenticates unlock and stages record insert, replace, and remove, passphrase change, key rotation, and re-keying into a new vault identity.
- `vault-storage` persists snapshots in SQLite through `rusqlite` 0.44.0 (bundled SQLite 3.55.0): no-overwrite publishing, defensive connection settings, exact schema and version verification, compare-and-swap commits in `BEGIN IMMEDIATE`, hot-journal recovery after an aborted writer, and standalone backups.
- `vault-recovery` writes and reads age v1 scrypt packages (work factor 18) through `age` 0.13.0 after the format preflight. Both directions are checked against an independent Python implementation. The X-Wing recipient is evaluated in tests only.

## Not implemented

Export and restore orchestration across storage and recovery, protected terminal input, CLI vault commands, rollback (freshness) protection, schema migration beyond version rejection, publishing on file systems without hard links, and every phase after 5 apart from the noted Phase 34 items.

## Continuation handoff

Read this file, [next tasks](NEXT_TASKS.md), [test evidence](TEST_EVIDENCE.md), [CLAUDE.md](../../CLAUDE.md), and [AGENTS.md](../../AGENTS.md). Offline commands can use the process-local Cargo home `target/phase4-review/registry`, which holds all 171 locked registry archives; a fresh checkout builds with Cargo's default registry access. Reconcile with `git status --short --branch`, `git worktree list`, and `git log -5 --oneline`.
