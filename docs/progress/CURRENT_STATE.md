# Current state

The checkout is `main`, with local commits ahead of `origin/main` and nothing pushed. Rust 2024 uses stable Rust for development and declares Rust 1.88.0 as its minimum supported version. The CLI still supports only help and version.

## Implemented

- `vault-crypto` adapts RustCrypto Argon2id, AES-256-GCM, HKDF-SHA-256, AES-256-KW/KWP, SHA-256, OS randomness, and zeroizing buffers. Sealing generates a fresh content key and IV for every attempt.
- `vault-format` preflights SQLite snapshot and age headers, owns the canonical schema and fixtures, and strictly encodes and decodes v1 COSE objects, authenticated contexts, the manifest, and record wrappers using `coset` 0.4.2. `preflight_recovery_header` checks the exact one-stanza scrypt layout before any derivation.
- `vault-core` authenticates unlock over a complete in-memory row set and stages record insert, replace, and remove, passphrase change, and vault key rotation. Operations never modify their input snapshot, and each requires the snapshot it authenticated.

## Not implemented

SQLite reading and writing, durable atomic commit, the interrupted-rotation policy, Rust age decryption and recovery export or restore, protected terminal input, and CLI vault commands. Post-quantum and hybrid protocols are not integrated.

## Continuation handoff

Start with this file, [next tasks](NEXT_TASKS.md), [test evidence](TEST_EVIDENCE.md), [pending authorization](AUTHORIZATION.md), and the root [agent instructions](../../AGENTS.md). Offline commands use the process-local Cargo home `target/phase3-review/registry`, which holds the 46 locked registry archives. A fresh checkout builds with the committed lockfile through Cargo's default registry access. Reconcile with `git status --short --branch` and `git log -5 --oneline`.

The age implementation choice awaits a maintainer decision because `age` 0.13.0 resolves to 146 registry packages, 116 of them absent from the current lockfile. See the [dependency register](DEPENDENCY_REGISTER.md#age-implementation-review-pending).
