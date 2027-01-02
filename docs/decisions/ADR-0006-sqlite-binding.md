# ADR 0006 — SQLite binding and storage MSRV

> Superseded on 2026-12-30 by [ADR 0013](ADR-0013-python-and-qt.md), which uses the `sqlite3` module of Python.

> The workspace minimum has since moved to Rust 1.92; see [ADR 0011](ADR-0011-desktop-application.md).

**Status** Accepted. Implemented in `crates/vault-storage`.

## Context

[ADR 0003](ADR-0003-local-storage.md) selects SQLite as the container. The maintained Rust binding is `rusqlite`. RUSTSEC-2026-0459 (SQLite before 3.54.0 can return uninitialized page-cache memory for a database opened with a mismatched `-wal` sibling) affects `libsqlite3-sys` 0.38.2 and earlier. The fixed `libsqlite3-sys` 0.39.0 and later ship with `rusqlite` 0.41 and later, which declare Rust 1.89. The newest `rusqlite` that supports Rust 1.88, 0.40.2, bundles the affected SQLite 3.53.2.

## Decision

Use `rusqlite` 0.44.0 with `libsqlite3-sys` 0.41.0 and its bundled SQLite 3.55.0. Enable only the `bundled`, `backup`, and `limits` features. Raise the workspace MSRV from Rust 1.88 to Rust 1.89. An interim split, with Rust 1.89 only for `vault-storage` and `vault-recovery`, was replaced on 2026-12-22 because the CLI vault commands depend on storage, so every shipped binary needs Rust 1.89 anyway. The library crates `vault-core`, `vault-crypto`, and `vault-format` still built and passed their tests on Rust 1.88 at that point, but that is not a supported configuration. CI checks the workspace on Rust 1.89.

The bundled build compiles SQLite with `SQLITE_ENABLE_LOAD_EXTENSION`. The storage layer never enables extension loading, enables defensive mode, and disables trusted schema on every connection.

## Consequences

Building the workspace requires a C compiler. Every workspace member requires Rust 1.89. The 11 SQLite-side packages are recorded in the [dependency register](https://github.com/Web4everyone32/LorexisVault/blob/v0.1.0-alpha.1/docs/DEPENDENCIES.md#storage-and-recovery-review).
