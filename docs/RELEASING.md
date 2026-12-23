# Release verification

## CLI archive dry run

Run from the repository root with stable Rust and either Windows PowerShell 5.1 or PowerShell 7 or later. Linux needs PowerShell 7 (`pwsh`) and `tar`. The workspace tests compile the SQLite C sources bundled with `rusqlite` for `vault-storage`, so a C compiler is also required: the MSVC C++ Build Tools on Windows (the `cc` crate locates them without a developer prompt), and `cc` (GCC or Clang) on Linux.

```powershell
# Windows PowerShell 5.1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/release-dry-run.ps1
# PowerShell 7 on any platform
pwsh -File scripts/release-dry-run.ps1
```

The script checks workspace tests, builds the native release binary, packages it with the [download README](CLI_DOWNLOAD.md) and license, and checks that the archive holds exactly those files and that the unpacked copies match. It runs help and version smoke checks from the unpacked binary. It writes an unsigned SHA-256 manifest (UTF-8 without a byte order mark), verifies the archive against it, and retains the files under `target/release-dry-run/` with the default Cargo target directory.

Use `-ExpectedTag vX.Y.Z` to verify a release tag matches every workspace package version; a mismatched tag fails before any build starts. Use `-Offline` to pass `--offline` to Cargo when the dependency cache is already populated, and `-Toolchain <name>` to select a rustup toolchain other than `stable`.

The GitHub Actions dry run checks the selected ref on Linux with PowerShell 7 and on Windows with both PowerShell 7 and Windows PowerShell 5.1, after the workflow reaches the default branch. Each job first confirms that a mismatched tag is rejected. Dispatch it from a branch to verify packaging before tagging, or from a matching tag to verify tag consistency. Each job uses the runner's native target and keeps its archive on the runner. The workflow's token has read access to the repository contents.

## Continuous integration checks

The Rust CI workflow runs formatting, Clippy with warnings denied, locked builds and tests, and documentation generation with stable Rust on Linux and Windows. After the tests, each platform installs exactly `cryptography==49.0.0` from wheels into a fresh virtual environment and runs the independent Python interoperability checks:

```sh
python crates/vault-format/tests/cose_fixture.py
python crates/vault-format/tests/cose_fixture.py --verify-rust target/tmp/rust-v1-vault.json
python crates/vault-format/tests/age_fixture.py
```

`target/tmp/rust-v1-vault.json` is written by the `vault-core` interoperability tests, and `target/tmp/rust-recovery.age` by the `vault-recovery` tests; `age_fixture.py --verify-rust` decrypts the latter independently. Linux also checks the SQLite format fixtures with `sqlite_schema.py` and runs the ignored 1 GiB recovery input test in release.

The minimum supported Rust version is 1.92 for the whole workspace, because Tauri 2.13 requires it ([ADR 0011](decisions/ADR-0011-desktop-application.md)). CI builds and tests it on Linux:

```sh
cargo +1.92.0 test --workspace --locked
```

## Hosted rehearsal

Select the branch or tag to rehearse, and note its commit so that the results can be tied to the reviewed source.

```sh
gh workflow run release-dry-run.yml --repo Web4everyone32/LorexisVault --ref <branch-or-tag>
gh run list --repo Web4everyone32/LorexisVault --workflow release-dry-run.yml
gh run watch <run-id> --repo Web4everyone32/LorexisVault --exit-status
```

Confirm that the run used the expected commit and that the Ubuntu and Windows jobs each verified a native archive. Link the run in the release pull request.

## Desktop packages

[desktop-release.yml](../.github/workflows/desktop-release.yml) builds the Windows EXE and MSI, and the Linux DEB, RPM and AppImage. It installs, starts and removes them on fresh runners, runs `cargo audit` and `cargo deny`, then writes the SBOM and `SHA256SUMS`. A dispatched run is a dry run by default and keeps its files as workflow artifacts:

```sh
gh workflow run desktop-release.yml --repo Web4everyone32/LorexisVault --ref <branch-or-tag>
```

### Set the version

The Cargo workspace version is the source. Edit `version` under `[workspace.package]` in `Cargo.toml`, then copy it to the other files and check them:

```sh
node scripts/desktop-version.mjs --write
node scripts/desktop-version.mjs --tag v<version>
```

This updates `Cargo.lock`, `apps/desktop/package.json`, its lockfile, and the Windows Installer version in `tauri.conf.json`. `tauri.conf.json` has no `version` of its own, so Tauri reads Cargo's.

Use `X.Y.Z`, or `X.Y.Z-alpha.N`, `-beta.N` or `-rc.N` with N from 1 to 9999. The script rejects anything else, because the package formats differ:

| Format | `0.1.0-alpha.1` becomes | Reason |
| --- | --- | --- |
| EXE, AppImage | `0.1.0-alpha.1` | Accepted unchanged |
| MSI | `0.1.0.1` | Four numbers only. Beta adds 10000 to N, rc adds 20000, and a final release uses 30000 |
| RPM | `0.1.0~alpha.1` | Tauri writes the tilde, which sorts before `0.1.0` |
| DEB | `0.1.0~alpha.1` | Tauri keeps the hyphen, which sorts after `0.1.0`. `desktop-repack-deb.sh` corrects it |

Windows Installer ignores the fourth number when it compares versions. An MSI therefore replaces any other build with the same `X.Y.Z`, also an older one.

### Create a draft release

1. Write `docs/releases/<tag>.md` from the [template](releases/TEMPLATE-desktop.md).
2. Merge the version and the notes to the default branch, and pass a dry run there.
3. Wait until every job of `ci.yml` has passed on that commit of the default branch. The release workflow refuses the tag otherwise.
4. Push the tag `v<version>` or `desktop-v<version>` on that commit.

The tag starts the workflow. It stops if the tag, a version, the notes or the branch does not match. After every check has passed, one job with write access attests the files and creates a **draft** prerelease. That job runs no code from the repository. Nothing is public until the maintainer publishes the draft. Download the draft's files, verify them, and install them on real machines first.

The workflow has no pull request trigger, needs no secret, and refuses files that reach GitHub's 2 GiB limit for one release asset.

### Third-party notices

`apps/desktop/src/generated/third-party-notices.txt` holds the license texts of the third-party code in the application. It is committed, shown in the application, and installed by every package. After a dependency change, write it again and commit it:

```sh
cargo fetch --locked
npm ci --prefix apps/desktop
node scripts/desktop-notices.mjs
```

The release workflow runs it with `--check` and stops if the file is stale. A package without a license text is an error. Look up the text in its repository and add it to `scripts/desktop-notices.json` with the exact version and the reason.

### What the evidence covers

- On Windows the workflow drives the installed application through its interface, with a real vault, native dialogs and the clipboard.
- On Linux it checks that the installed application shows the first screen: it captures the window and looks for the colors of the interface. It keeps the images as artifacts. The packaged application refuses test drivers there, so `ci.yml` tests its functions in a separate test build.
- Linux is checked on Ubuntu 22.04, the newest hosted Ubuntu, and Fedora 44. Debian is not checked.

- The SBOM is CycloneDX 1.5. `scripts/desktop-sbom.mjs` writes it from `cargo tree`, `cargo metadata`, `Cargo.lock` and `npm sbom`, so it needs no extra tool. It also lists the bundled SQLite source, Tailwind CSS and the embedded WebView2 installer. It does not list the system libraries inside the AppImage, the AppImage runtime, or the code that NSIS and WiX add to the installers. The document names these gaps.
- The AppImage is built and tested but withheld from the release, because the notices of some system libraries in it are missing. To offer it, collect every notice, say where the source of the LGPL libraries is, and add it to the released files in `desktop-release.yml` and `desktop-assemble.sh`.
- Tauri downloads the WebView2 installer, NSIS, WiX and the AppImage tools during the build. The workflow checks Microsoft's signature on the WebView2 installer. It does not check the other tools itself.
- Hosted Windows runners already have WebView2, so installing offline on a computer without it is untested. Test it on a machine without WebView2 and without a network.
- The Windows packages have no trusted signature. That needs a code signing certificate.

### Open item: signed updates

The application has no updater. Adding one needs these decisions and steps from the maintainer:

- An update signing key pair, generated and held by the maintainer. The public key goes into `tauri.conf.json`. The private key and its password must never enter the repository. If the key is lost, installed copies can no longer be updated this way.
- Where signing happens: on the maintainer's machine, or in a protected GitHub environment that holds the key as a secret.
- An HTTPS endpoint for the update manifest, such as a file on GitHub Releases.
- A decision on network access, because the application makes no network connection today. This changes [ADR 0011](decisions/ADR-0011-desktop-application.md). Prefer a check that the user starts, and keep every other feature offline.
- A dependency review of the updater plugin and its HTTP client, the Tauri permission for it, and protection against downgrades.

An update signature does not replace Windows code signing.

## Release gates

An experimental desktop prerelease (`v0.1.0-alpha.N`) must meet all of these for the tagged commit:

1. It is on `main`, and every CI job passed on Windows and Linux.
2. The end-to-end test passed on the built application on both systems, including native dialogs, the clipboard, backup and restore.
3. The release workflow installed, started and removed every package on fresh machines.
4. The changes were reviewed, and no critical or high problem is open.
5. The dependency checks report no unaccepted advisory, and the packages carry the third-party license notices.
6. The checksums, the SBOM and the build attestations are attached and were verified after download.
7. The notes say that the release is experimental, unaudited and unsigned and does not update itself, and they list the known limits.

A stable release also needs signed packages, a completed independent security assessment, and a tested upgrade path.

Before publishing, set and protect the version tag, verify the committed lockfile and dependency checks, and repeat the dry run for every supported target. Validate clean installation, upgrades and synthetic vault restore once those features exist. Review the changelog, supported platforms, format compatibility and recovery instructions.

Shipping through GitHub Releases requires a maintainer-approved publish step with signed archives and checksums, a software bill of materials, build provenance and verification of fresh downloads against the signing identity. Future GHCR images also require immutable digest verification. Enable registry publication for eligible crates only after reviewing package contents and metadata. See the [roadmap](../ROADMAP.md) for distribution targets.

If a release is faulty, withdraw the affected distribution where supported, publish an advisory or release notice, and issue a corrected version. Preserve immutable tags and artifact identities.

## Dependency checks

CI runs `cargo audit` against the committed lockfile and `cargo deny check` against the repository policy. The tool versions and accepted advisories are in [dependencies](DEPENDENCIES.md).

[Dependabot](../.github/dependabot.yml) opens weekly update pull requests. Review each one against that register before merging.
