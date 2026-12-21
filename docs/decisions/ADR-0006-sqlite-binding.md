# ADR 0006 — SQLite binding and storage MSRV

**Status** Accepted. Implementation is in progress in `crates/vault-storage`.

## Context

[ADR 0003](ADR-0003-local-storage.md) selects SQLite as the container. The maintained Rust binding is `rusqlite`. RUSTSEC-2026-0459 (SQLite before 3.54.0 can return uninitialized page-cache memory for a database opened with a mismatched `-wal` sibling) affects `libsqlite3-sys` 0.38.2 and earlier. The fixed `libsqlite3-sys` 0.39.0 and later ship with `rusqlite` 0.41 and later, which declare Rust 1.89. The newest `rusqlite` that supports Rust 1.88, 0.40.2, bundles the affected SQLite 3.53.2.

## Decision

Use `rusqlite` 0.44.0 with `libsqlite3-sys` 0.41.0 and its bundled SQLite 3.55.0. Enable only the `bundled`, `backup`, and `limits` features. Declare `rust-version = "1.89"` in `vault-storage` and in `vault-recovery`, which depends on it. All other members keep the workspace MSRV of Rust 1.88. CI checks Rust 1.88 for the other members and Rust 1.89 for these two.

The bundled build compiles SQLite with `SQLITE_ENABLE_LOAD_EXTENSION`. The storage layer never enables extension loading, enables defensive mode, and disables trusted schema on every connection.

## Consequences

Building the workspace requires a C compiler. A client that links storage, including the future CLI vault commands, requires Rust 1.89. The 11 SQLite-side packages are recorded in the [dependency register](../progress/DEPENDENCY_REGISTER.md#phase-4-dependency-review).
