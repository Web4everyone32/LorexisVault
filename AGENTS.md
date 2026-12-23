# LorexisVault agent instructions

Start by reading [ROADMAP.md](ROADMAP.md), [current state](docs/progress/CURRENT_STATE.md), [next tasks](docs/progress/NEXT_TASKS.md), and [test evidence](docs/progress/TEST_EVIDENCE.md). Inspect the worktree, branch, history, and relevant files. Preserve existing changes. Resume from repository evidence and record any discrepancy in the progress documents.

## Architecture and scope

LorexisVault is a desktop-first application ([ADR 0011](docs/decisions/ADR-0011-desktop-application.md)). The Rust workspace contains the desktop shell under `apps/desktop`, the `lvault` CLI under `apps/cli`, the interactive service layer under `crates/vault-app`, domain types under `crates/vault-core`, structural format checks under `crates/vault-format`, and adapters for established cryptographic libraries under `crates/vault-crypto`. Keep the CLI at the presentation boundary and domain types independent of storage, UI, network, and cryptographic providers. See [architecture](docs/architecture/SYSTEM_ARCHITECTURE.md), [crate boundaries](docs/architecture/CRATE_BOUNDARIES.md), and [data flow](docs/architecture/DATA_FLOW.md). Create crates when they acquire a defined responsibility and callers.

Desktop work (Phase 10) runs in parallel with remaining backend phases where the interfaces it needs are stable. Keep mobile, AI, and enterprise work out of desktop and foundation changes.

## Rust engineering

- Use Rust 2024 and the workspace minimum supported Rust version (MSRV). Use stable Rust for development formatting and Clippy, and check the MSRV in CI.
- Inherit workspace package metadata and lints. Keep `unsafe_code = "forbid"` in project code. Keep domain errors typed and preserve earlier CLI contracts.
- Reuse project APIs, minimize dependencies, and propagate failures explicitly. Address interactions between retries, partial failures, and concurrent writers at their boundaries.

## Security and dependencies

- Use only synthetic secrets in fixtures and support material. Keep plaintext secrets out of logs, persistent storage, command arguments, and telemetry. Keep offline features independent of network access.
- Integrate maintained implementations of established standards and reviewed protocols. Keep algorithm selection and format versioning explicit. Review the [threat model](docs/security/THREAT_MODEL.md), [cryptography design](docs/security/CRYPTOGRAPHY.md), and applicable ADRs before modifying a security boundary. Verify standards vectors and functional interoperability. Claim independent review only when a completed review can be cited.
- Review every dependency addition or update for the precise version, source, license, advisory status, features, transitive dependencies, target support, and maintenance. Record the decision in the [dependency register](docs/progress/DEPENDENCY_REGISTER.md).
- Verify dependencies and development tools with ecosystem supply-chain tooling: lockfile checksums, `cargo audit`, `cargo deny check`, OSV, and Dependabot. Install tools only from their official registries or release pages. SkillSpector is not used in this project (maintainer decision, 2026-12-22).
- Follow [SECURITY.md](SECURITY.md) for disclosure. Document unresolved risks and verify availability of the private reporting channel before claiming it is operational.

## Validation and phase completion

Run formatting, Clippy with warnings denied, locked builds and tests, documentation generation, and `git diff --check`. Run dependency checks and release dry runs as applicable. Add regression coverage for new behavior and failures. Record commands, test counts, toolchain, platform, and actual outcomes as PASSED, FAILED, NOT RUN, BLOCKED, or NOT APPLICABLE.

Mark a roadmap item complete only when acceptance criteria and evidence exist. Keep partial work, release prerequisites, open decisions, and independent verification gaps visible in [master progress](docs/progress/MASTER_PROGRESS.md). Update the changelog, ADRs, documentation, and progress records alongside changes that affect them.

## Git, releases, and delegation

- Use scoped commits with conventional-commit prefixes (`feat:`, `fix:`, `test:`, `docs:`, `ci:`, `build:`, `security:`, `release:`) and imperative subjects. Review staged changes for unrelated work and secrets. The maintainer has granted standing authorization (2026-12-22) to push verified work, open and merge pull requests, run workflows, configure dependency monitoring and private vulnerability reporting, and create tags, releases, and packages whose documented acceptance criteria are met. Never force-push, rewrite published history, expose credentials, incur charges, or publish under other namespaces.
- Follow [release preparation](docs/RELEASING.md). Verify the dry run first. Use semantic versions and match protected tags to package versions before publishing. Stable releases require the documented reviews, signing, checksums, SBOM, provenance, compatibility notes, and recovery checks.
- Assign each subagent exclusive files and use isolated worktrees when supported. The lead owns root Cargo metadata, the lockfile, this file, the roadmap, progress records, and integration. Coordinate prerequisites before dependent work starts. Review and validate integrated changes centrally.

Before handoff, update current state, next tasks, decisions, known issues, test evidence, dependency decisions, and phase counts with repository-verifiable facts.
