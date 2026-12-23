# Master progress

The [roadmap](../../ROADMAP.md) has 353 checklist items, including the eight release workflow steps. Ninety-three are complete and 260 remain. The foundation milestone (Phases 0–4) has 34 complete and 16 remaining. Eleven of them cover the Phase 26 engine and its stored state.

## Foundation gates

| Phase | Current status | Acceptance evidence and open work |
| --- | --- | --- |
| 0. Research and specification | Complete | The [v1 vault format](../security/VAULT_FORMAT.md) and [recovery profile](../security/RECOVERY_MODEL.md) specify framing, size bounds, authenticated context, corruption behavior, and migration. Local fixtures cover SQLite framing and schema, the age marker, and reference COSE authentication. |
| 1. Engineering foundation | Complete | Workspace, MSRV 1.89, checks, cargo-audit, cargo-deny, Dependabot, synthetic fixtures, docs, and packaging are in place, and private vulnerability reporting is enabled. The hosted [release dry run](https://github.com/Web4everyone32/LorexisVault/actions/runs/50931229239) passed on macOS, Ubuntu, and Windows (PowerShell 7 and 5.1) without publishing. |
| 2. Cryptographic engine | Complete | The maintained-library [adapter](../../crates/vault-crypto/src/lib.rs) implements OS randomness, Argon2id, AES-GCM, HKDF, AES key wrapping, SHA-256, and zeroizing owned data. Public sealing makes one invocation per freshly generated content key. The [v1 codec](../../crates/vault-format/src/v1.rs) rejects unknown tags, wrapper versions, and alternate suites before authentication, and the [recovery preflight](../../crates/vault-format/src/recovery.rs) rejects other age layouts. [Test evidence](TEST_EVIDENCE.md) covers vectors, both-direction COSE interoperability, and fail-closed handling. |
| 3. Post-quantum cryptography | Decided | [ADR 0004](../decisions/ADR-0004-post-quantum-protocols.md) selects the age `mlkem768x25519` recipient for files, RFC 10024 groups for TLS, and ML-DSA-87 for signatures. The age X-Wing recipient round-trips in an evaluation test. No item is complete until the ADR's evidence rows are met. |
| 4. Key management | In progress | Random vault keys, passphrase change, and rotation are complete: each change is staged as a complete row set and committed atomically by [`vault-storage`](../../crates/vault-storage/src/lib.rs), with persistence tests. `interrupted_rotation_and_passphrase_change_keep_the_base` aborts a writer process after it has written a staged rotation, and separately a passphrase change, inside one transaction; reopening restores the base rows, generation, and passphrase. Protected passphrase input, per-entry and device keys, revocation, recovery keys, hardware storage, and disposal evidence remain open. |

Phases 6, 9, and 11 have started through the `lvault` CLI: adding, editing, removing, searching, and generating credentials; initializing vaults; backup, export, package verification, and restore; and scripting through `--passphrase-stdin` are covered by the CLI integration tests. Protected terminal prompts are implemented but have no automated test, so that item stays open.

Phase 5 is in progress: encrypted records, vault creation, open and lock, transactions, atomic writes, corruption detection, and interrupted-write recovery are complete. Descriptive fields are encrypted and record lengths are padded ([ADR 0007](../decisions/ADR-0007-metadata-exposure.md)); record count and random identifiers stay visible. Schema migration remains.

Phase 26 covers capability, scope, approval, revocation, and interruption decisions in the pure engine. `vault-agent-store` keeps that state sealed and shared between processes, and its decoder rejects unknown capabilities, fields, and constraints. Phase 25 still owns end-to-end enforcement: the administrator surface, transport, and filtering. See [agent authorization](../security/AGENT_AUTHORIZATION.md).

Phase 34's three checked items are the existing [contributor guide](../../CONTRIBUTING.md), [issue templates](../../.github/ISSUE_TEMPLATE/), and [pull request template](../../.github/pull_request_template.md). See [known issues](KNOWN_ISSUES.md) for blockers, [next tasks](NEXT_TASKS.md) for the handoff, and the [dependency register](DEPENDENCY_REGISTER.md) for deferred tooling.

Phases 7, 8 and 10 have started through the desktop application on `feat/desktop-foundation`. The checked items are covered by component tests, Rust tests and the end-to-end test of the built application. Open in Phase 10 are the security dashboard, accessibility testing with a screen reader, and packages verified on all three systems. The Phase 8 item about clearing buffers stays open, because JavaScript strings cannot be wiped.

## Phase counts

| Phase | Completed | Remaining |
| --- | ---: | ---: |
| 0 | 10 | 0 |
| 1 | 10 | 0 |
| 2 | 10 | 0 |
| 3 | 0 | 10 |
| 4 | 4 | 6 |
| 5 | 9 | 1 |
| 6 | 11 | 1 |
| 7 | 1 | 9 |
| 8 | 5 | 4 |
| 9 | 7 | 2 |
| 10 | 10 | 3 |
| 11 | 2 | 6 |
| 12 | 0 | 9 |
| 13 | 0 | 10 |
| 14 | 0 | 8 |
| 15 | 0 | 8 |
| 16 | 0 | 7 |
| 17 | 0 | 9 |
| 18 | 0 | 10 |
| 19 | 0 | 8 |
| 20 | 0 | 9 |
| 21 | 0 | 9 |
| 22 | 0 | 9 |
| 23 | 0 | 8 |
| 24 | 0 | 9 |
| 25 | 0 | 16 |
| 26 | 11 | 3 |
| 27 | 0 | 12 |
| 28 | 0 | 8 |
| 29 | 0 | 7 |
| 30 | 0 | 8 |
| 31 | 0 | 10 |
| 32 | 0 | 8 |
| 33 | 0 | 8 |
| 34 | 3 | 7 |
| 35 | 0 | 10 |
| Release workflow | 0 | 8 |
| **Total** | **93** | **260** |
