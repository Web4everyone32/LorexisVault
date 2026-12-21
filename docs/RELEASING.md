# Release verification

## CLI archive dry run

Run from the repository root with stable Rust and either Windows PowerShell 5.1 or PowerShell 7 or later. Linux and macOS need PowerShell 7 (`pwsh`) and `tar`. The workspace tests compile the SQLite C sources bundled with `rusqlite` for `vault-storage`, so a C compiler is also required: the MSVC C++ Build Tools on Windows (the `cc` crate locates them without a developer prompt), and `cc` (GCC or Clang, such as the Xcode Command Line Tools) on Linux and macOS.

```powershell
# Windows PowerShell 5.1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/release-dry-run.ps1
# PowerShell 7 on any platform
pwsh -File scripts/release-dry-run.ps1
```

The script checks workspace tests, builds the native release binary, packages it with the [download README](CLI_DOWNLOAD.md) and license, and checks that the archive holds exactly those files and that the unpacked copies match. It runs help and version smoke checks from the unpacked binary. It writes an unsigned SHA-256 manifest (UTF-8 without a byte order mark), verifies the archive against it, and retains the files under `target/release-dry-run/` with the default Cargo target directory.

Use `-ExpectedTag vX.Y.Z` to verify a release tag matches every workspace package version; a mismatched tag fails before any build starts. Use `-Offline` to pass `--offline` to Cargo when the dependency cache is already populated, and `-Toolchain <name>` to select a rustup toolchain other than `stable`.

The GitHub Actions dry run checks the selected ref on Linux and macOS with PowerShell 7 and on Windows with both PowerShell 7 and Windows PowerShell 5.1, after the workflow reaches the default branch. Each job first confirms that a mismatched tag is rejected. Dispatch it from a branch to verify packaging before tagging, or from a matching tag to verify tag consistency. Each job uses the runner's native target and keeps its archive on the runner. The workflow's token has read access to the repository contents.

## Continuous integration checks

The Rust CI workflow runs formatting, Clippy with warnings denied, locked builds and tests, and documentation generation with stable Rust on Linux, Windows and macOS. After the tests, each platform installs exactly `cryptography==49.0.0` from wheels into a fresh virtual environment and runs the independent Python interoperability checks:

```sh
python crates/vault-format/tests/cose_fixture.py
python crates/vault-format/tests/cose_fixture.py --verify-rust target/tmp/rust-v1-vault.json
python crates/vault-format/tests/age_fixture.py
```

`target/tmp/rust-v1-vault.json` is written by the `vault-core` interoperability tests. A pending step will verify a Rust-written recovery package at `target/tmp/rust-recovery.age` with `age_fixture.py --verify-rust`; until that package is produced it only emits a notice. Linux also checks the SQLite format fixtures with `sqlite_schema.py`.

The minimum supported Rust version is split. Rust 1.88 covers the workspace except `vault-storage` and `vault-recovery`, which require Rust 1.89 because `rusqlite` 0.44.0, needed for the bundled SQLite 3.54 security fix, requires it. CI builds and tests each set on Linux with its own toolchain:

```sh
cargo +1.88.0 test --workspace --exclude vault-storage --exclude vault-recovery --locked
cargo +1.89.0 test -p vault-storage -p vault-recovery --locked
```

A crate that depends on `vault-storage` or `vault-recovery` inherits the Rust 1.89 requirement and must move to the second set.

## Hosted rehearsal

After authorization to push and dispatch, make the workflow available on the default branch and select the branch or tag to rehearse. Record that ref's commit before dispatch so the results can be tied to the reviewed source.

```sh
gh workflow run release-dry-run.yml --repo Web4everyone32/LorexisVault --ref <branch-or-tag>
gh run list --repo Web4everyone32/LorexisVault --workflow release-dry-run.yml
gh run watch <run-id> --repo Web4everyone32/LorexisVault --exit-status
```

Confirm that the run used the expected commit and that the Ubuntu, Windows, and macOS jobs each verified a native archive. Record the run URL, tested commit, platform triples, test outcomes, and SHA-256 manifests from the job logs in [test evidence](progress/TEST_EVIDENCE.md).

## Release gates

Before publishing, set and protect the version tag, verify the committed lockfile and dependency checks, and repeat the dry run for every supported target. Validate clean installation, upgrades and synthetic vault restore once those features exist. Review the changelog, supported platforms, format compatibility and recovery instructions.

Shipping through GitHub Releases requires a maintainer-approved publish step with signed archives and checksums, a software bill of materials, build provenance and verification of fresh downloads against the signing identity. Future GHCR images also require immutable digest verification. Enable registry publication for eligible crates only after reviewing package contents and metadata. See the [roadmap](../ROADMAP.md) for distribution targets.

If a release is faulty, withdraw the affected distribution where supported, publish an advisory or release notice, and issue a corrected version. Preserve immutable tags and artifact identities.

## Dependency checks

Run `cargo audit` against the committed lockfile and `cargo deny check` against the repository policy when approved audited tools and the RustSec database are available. Track tool versions, sources and scan or advisory evidence in the dependency register.

The [Dependabot configuration draft](examples/dependabot.yml) schedules Cargo updates. Bot activation depends on the required extension review and authorization to change the GitHub default branch. Apply it as `.github/dependabot.yml` after those gates are met. Review dependency updates before merging.
