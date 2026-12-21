# Crate boundaries

The [root manifest](../../Cargo.toml) defines the current workspace. Add planned crates when they have an implemented responsibility and a real caller or verification path.

| Location | Status | Responsibility |
| --- | --- | --- |
| `apps/cli` | Present | Parse arguments, manage terminal or script I/O, and map typed failures to exit codes. Invoke core operations when available. |
| `crates/vault-core` | Present | Own domain types, vault state, and the operations exposed to clients. Connect decoded v1 objects to the cryptographic adapter, authenticate unlock, and stage passphrase change, rotation, and record changes as complete row sets. |
| `crates/vault-crypto` | Present | Adapt established symmetric cryptography, KDFs, key wrapping, OS randomness, and owned secret buffers. The sealing interface generates a fresh content key and IV per invocation. Callers provide validated format context. |
| `crates/vault-format` | Present | Preflight closed SQLite snapshots and binary recovery markers. Own the canonical SQL, structural fixtures, and the strict v1 COSE, context, and manifest codecs. Never receives keys or passphrases. |
| `crates/vault-pqc` | Planned | Adapt established post-quantum primitives and any supported reviewed protocol. Own applicable interoperability tests. |
| `crates/vault-keys` | Planned | Own key creation, wrapping policy, lifecycle, and authorization to use key material. |
| `crates/vault-storage` | Planned | Own transactional persistence, schema migrations, and consistent snapshots of encrypted records. |
| `crates/vault-recovery` | Planned | Own backup and recovery orchestration as those workflows are implemented. |

Dependency direction runs from the CLI to core and from core to the services it coordinates. Lower-level crates remain independent of user interfaces and core orchestration. Storage handles opaque ciphertext and approved structural metadata without receiving an unlock passphrase or raw vault key. Internal representations stay private until a caller needs an API. Avoid generic crypto-provider or persistence traits until a concrete substitution or testing need exists.

Future applications and services in the [roadmap](../../ROADMAP.md) should have their own boundaries. The first vault operations must remain usable with those crates absent.
