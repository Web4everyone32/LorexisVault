# Crate boundaries

The [root manifest](../../Cargo.toml) defines the current workspace. Add planned crates when they have an implemented responsibility and a real caller or verification path.

| Location | Status | Responsibility |
| --- | --- | --- |
| `apps/cli` | Present | Parse arguments, manage terminal or script I/O, and map typed failures to exit codes. Run the vault operations of the crates below. |
| `crates/vault-app` | Present | Own the interactive session, entry, backup, recovery and settings operations for the desktop application. No user interface types. Uses `vault-crypto` directly for hashing and randomness. |
| `apps/desktop` | Present | Show the interface and connect it to `vault-app` through declared commands. No vault logic. |
| `crates/vault-core` | Present | Own domain types, vault state, and the operations exposed to clients. Connect decoded v1 objects to the cryptographic adapter, authenticate unlock, and stage passphrase change, rotation, and record changes as complete row sets. |
| `crates/vault-crypto` | Present | Adapt established symmetric cryptography, KDFs, key wrapping, OS randomness, and owned secret buffers. The sealing interface generates a fresh content key and IV per invocation. Callers provide validated format context. |
| `crates/vault-format` | Present | Preflight closed SQLite snapshots and binary recovery markers. Own the canonical SQL, structural fixtures, and the strict v1 COSE, context, and manifest codecs. Never receives keys or passphrases. |
| `crates/vault-pqc` | Planned | Adapt established post-quantum primitives and any supported reviewed protocol. Own applicable interoperability tests. |
| `crates/vault-keys` | Planned | Own key creation, wrapping policy, lifecycle, and authorization to use key material. |
| `crates/vault-storage` | Present | Own transactional persistence and consistent snapshots of encrypted records, and the separate file of opaque sealed agent state. Never receives keys. Schema migration is planned. |
| `crates/vault-recovery` | Present | Own encrypted export and verified restore of recovery packages. |
| `crates/vault-agent-auth` | Present | Decide agent requests from policy state in memory. No dependencies, I/O, clock, or MCP types. |
| `crates/vault-agent-store` | Present | Seal, encode, and share agent policy state between processes, with separate administrator and agent interfaces. Receives the derived agent state key, never the vault key. |

Dependencies run from the clients (`apps/cli`, and `apps/desktop` through `vault-app`) to `vault-core`, `vault-storage` and `vault-recovery`, and from those to `vault-crypto` and `vault-format`. Lower-level crates remain independent of user interfaces and core orchestration. Storage handles opaque ciphertext and approved structural metadata without receiving an unlock passphrase or raw vault key. Internal representations stay private until a caller needs an API. Avoid generic crypto-provider or persistence traits until a concrete substitution or testing need exists.

Future applications and services in the [roadmap](../../ROADMAP.md) should have their own boundaries. Local vault operations must stay usable without them.
