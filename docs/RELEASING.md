# Release verification

## CLI archive dry run

Run from the repository root with stable Rust and PowerShell 7. Linux and macOS also require `tar`.

```powershell
pwsh -File scripts/release-dry-run.ps1
```

The script checks workspace tests, builds the native release binary, packages it with the [download README](CLI_DOWNLOAD.md) and license, and compares the unpacked files. It runs help and version smoke checks from the unpacked binary. It writes an unsigned SHA-256 manifest and retains the files under `target/release-dry-run/` with the default Cargo target directory.

Use `-ExpectedTag vX.Y.Z` to verify a release tag matches every workspace package version. The GitHub Actions dry run checks the selected ref on Windows, macOS and Linux after the workflow reaches the default branch. Dispatch it from a branch to verify packaging before tagging, or from a matching tag to verify tag consistency. Each job uses the runner's native target and keeps its archive on the runner. The workflow's token has read access to the repository contents.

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
