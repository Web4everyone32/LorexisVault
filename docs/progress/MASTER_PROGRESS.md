# Master progress

The [roadmap](../../ROADMAP.md) has 337 checklist items, including the eight release workflow steps. Nineteen are complete and 318 remain. The foundation milestone has 16 complete and 34 remaining.

## Foundation gates

| Phase | Current status | Acceptance evidence and open work |
| --- | --- | --- |
| 0. Research and specification | In progress | Product requirements, prior-art research, and acceptance evidence are in the [architecture](../architecture/SYSTEM_ARCHITECTURE.md). The [threat model](../security/THREAT_MODEL.md), [trust boundaries](../security/SECURITY_BOUNDARIES.md), [cryptographic requirements](../security/CRYPTOGRAPHY.md), [key lifecycle](../security/KEY_MANAGEMENT.md), and [recovery model](../security/RECOVERY_MODEL.md) specify the intended system. The [vault format](../security/VAULT_FORMAT.md) remains a requirements draft until bytes, bounds, migration and fixtures are specified. [Workspace](../decisions/ADR-0001-rust-workspace.md), [library selection](../decisions/ADR-0002-cryptographic-libraries.md), and [storage](../decisions/ADR-0003-local-storage.md) decisions are recorded. |
| 1. Engineering foundation | In progress | Workspace, MSRV, lints, CLI and core tests, contribution docs, and changelog are in place. [Test evidence](TEST_EVIDENCE.md) covers local checks and packaging. Hosted dry run, external audit tooling, and operational private reporting are open. Dependabot remains an inactive draft. |
| 2. Cryptographic engine | Waiting on Phases 0 and 1 | Integrate maintained libraries behind a narrow adapter. Verify standard vectors, randomness error propagation, invalid data rejection, supported version checks, and documented nonce handling. [Cryptographic requirements](../security/CRYPTOGRAPHY.md) |
| 3. Post-quantum cryptography | Waiting on earlier phases and protocol choice | Select a reviewed interoperable protocol and verify algorithm implementations, identity binding, suite compatibility, migration and downgrade rejection. [Protocol gate](../security/CRYPTOGRAPHY.md) |
| 4. Key management | Waiting on earlier phases | Verify unlock, locking and key disposal, interrupted rotation, recovery, and supported platform adapters using synthetic vault data. Checked generation arithmetic is preparatory domain code. [Key management](../security/KEY_MANAGEMENT.md) · [Recovery model](../security/RECOVERY_MODEL.md) |

Phase 34's three checked items are the existing [contributor guide](../../CONTRIBUTING.md), [issue templates](../../.github/ISSUE_TEMPLATE/), and [pull request template](../../.github/pull_request_template.md). See [known issues](KNOWN_ISSUES.md) for blockers, [next tasks](NEXT_TASKS.md) for the handoff, and the [dependency register](DEPENDENCY_REGISTER.md) for deferred tooling.

## Phase counts

| Phase | Completed | Remaining |
| --- | ---: | ---: |
| 0 | 9 | 1 |
| 1 | 7 | 3 |
| 2 | 0 | 10 |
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
| **Total** | **19** | **318** |
