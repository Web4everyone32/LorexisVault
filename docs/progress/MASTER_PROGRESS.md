# Master progress

The [roadmap](../../ROADMAP.md) has 337 checklist items, including the eight release workflow steps. Thirty are complete and 307 remain. The foundation milestone has 27 complete and 23 remaining. The previous local milestone had 19 complete overall and 16 complete in the foundation.

## Foundation gates

| Phase | Current status | Acceptance evidence and open work |
| --- | --- | --- |
| 0. Research and specification | Complete | The [v1 vault format](../security/VAULT_FORMAT.md) and [recovery profile](../security/RECOVERY_MODEL.md) specify framing, size bounds, authenticated context, corruption behavior, and migration. Local fixtures cover SQLite framing and schema, the age marker, and reference COSE authentication. |
| 1. Engineering foundation | In progress | Workspace, MSRV, checks, synthetic fixtures, docs, and local packaging are in place. The exact locked dependency graph was reviewed. Hosted release dispatch and operational private vulnerability reporting await [authorization](AUTHORIZATION.md). |
| 2. Cryptographic engine | In progress | The maintained-library [adapter](../../crates/vault-crypto/src/lib.rs) implements OS randomness, Argon2id, AES-GCM, HKDF, AES key wrapping, and zeroizing owned data. Public sealing makes one invocation per freshly generated content key. [Test evidence](TEST_EVIDENCE.md) covers vectors and fail-closed handling. The authenticated codec that validates and dispatches persisted suite versions is still open. |
| 3. Post-quantum cryptography | Prepared | [Candidate review](../security/POST_QUANTUM.md) records maintained libraries and available hybrid protocol profiles. Protocol choice, identity binding, and interoperability with the intended pairing and recipient flows remain open. |
| 4. Key management | Prepared | Key generation, wrapping, and checked generation ordering are available building blocks. [Transition requirements](../security/KEY_MANAGEMENT.md) describe authenticated unlock, interruption, lock, rotation, and restore. Vault lifecycle integration and testing remain open. |

Phase 34's three checked items are the existing [contributor guide](../../CONTRIBUTING.md), [issue templates](../../.github/ISSUE_TEMPLATE/), and [pull request template](../../.github/pull_request_template.md). See [known issues](KNOWN_ISSUES.md) for blockers, [next tasks](NEXT_TASKS.md) for the handoff, and the [dependency register](DEPENDENCY_REGISTER.md) for deferred tooling.

## Phase counts

| Phase | Completed | Remaining |
| --- | ---: | ---: |
| 0 | 10 | 0 |
| 1 | 8 | 2 |
| 2 | 9 | 1 |
| 3 | 0 | 10 |
| 4 | 0 | 10 |
| 5 | 0 | 10 |
| 6 | 0 | 12 |
| 7 | 0 | 10 |
| 8 | 0 | 9 |
| 9 | 0 | 9 |
| 10 | 0 | 13 |
| 11 | 0 | 8 |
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
| 25 | 0 | 9 |
| 26 | 0 | 9 |
| 27 | 0 | 8 |
| 28 | 0 | 8 |
| 29 | 0 | 7 |
| 30 | 0 | 8 |
| 31 | 0 | 10 |
| 32 | 0 | 8 |
| 33 | 0 | 8 |
| 34 | 3 | 7 |
| 35 | 0 | 10 |
| Release workflow | 0 | 8 |
| **Total** | **30** | **307** |
