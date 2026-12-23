# Release status

[v0.1.0-alpha.1](https://github.com/Web4everyone32/LorexisVault/releases/tag/v0.1.0-alpha.1), an experimental prerelease of the desktop application, was published on 2026-12-23 from `0fb1966`. The two milestones below are not released.

| Milestone | Target | State | Outstanding acceptance criteria |
| --- | --- | --- | --- |
| Cryptographic foundation | v0.0.1 | Not eligible (evaluated 2026-12-22) | Phases 0–2 are complete. Phase 3 has 0 of 10 items and Phase 4 has 3 of 10. The release workflow steps in the [roadmap](../../ROADMAP.md#release-workflow) are all open. Signing can use keyless GitHub artifact attestations, because the repository is public, so no key needs to be held |
| Functional offline CLI vault | v0.0.2 | Not eligible (evaluated 2026-12-22) | Phases 5–9 have 17 of 50 items. `import` is not implemented, and 19 of the 20 required commands exist with integration tests. Also requires v0.0.1 |

## Criteria for an experimental desktop release

Set on 2026-12-23, before any of them was evaluated. The maintainer removed the macOS parts later that day ([archive](../archive/macos/README.md)). A desktop prerelease (`v0.1.0-alpha.N`) is independent of the milestones above and claims none of them. All of these must hold for the tagged commit:

1. It is on `main`, and every CI job passed on Windows and Linux.
2. The end-to-end test passed on the built application on Windows and Linux, including the native dialogs, the clipboard, backup, and restore.
3. The release workflow installed, started and removed every package on fresh machines.
4. An independent AI review found no open critical or high problem. The notes state that this is not an audit.
5. The dependency checks report no unaccepted advisory, and the packages carry the third-party license notices.
6. Checksums, the SBOM and build attestations are attached and were verified after download.
7. The notes state that the release is experimental, unaudited and unsigned, does not update itself, and list the known limits.

### Result for v0.1.0-alpha.1

| Criterion | Result |
| --- | --- |
| 1. On `main` with every CI job passed | Met: [run 51252368008](https://github.com/Web4everyone32/LorexisVault/actions/runs/51252368008) |
| 2. End-to-end test on Windows and Linux | Met: the same run |
| 3. Packages installed, started and removed on fresh machines | Met: [release run 51254381782](https://github.com/Web4everyone32/LorexisVault/actions/runs/51254381782) |
| 4. Independent AI review | Met: no critical, high or medium finding at `a26dd92`. Its six low findings were fixed afterwards and not reviewed again |
| 5. Dependency checks and license notices | Met: the same runs. RUSTSEC-2026-0374 is [accepted](../decisions/ADR-0005-recovery-library.md) |
| 6. Checksums, SBOM and attestations | Met: checked on the downloaded draft files before publishing |
| 7. Notes state the limits | Met: [release notes](../releases/v0.1.0-alpha.1.md) |

A manual test on real hardware, signing and signed updates are not required for an alpha and stay listed as open.

Release notes go in [docs/releases](../releases/README.md). Follow [release preparation](../RELEASING.md).
