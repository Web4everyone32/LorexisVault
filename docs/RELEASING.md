# Release guide

This guide is for the maintainer. It covers the version, the packages, the checks and the gates of a release.

[desktop-release.yml](../.github/workflows/desktop-release.yml) builds the Windows EXE and MSI and the Linux DEB and RPM. It installs, starts and removes them on fresh runners, checks the dependencies, and writes the SBOM and `SHA256SUMS`. A dispatched run is a dry run by default and keeps its files as workflow artifacts:

```sh
gh workflow run desktop-release.yml --repo Web4everyone32/LorexisVault --ref <branch-or-tag>
```

The workflow has no pull request trigger, needs no secret, and refuses files that reach GitHub's 2 GiB limit for one release asset.

## Set the version

The source is `__version__` in `lorexisvault/__init__.py`. Edit it, then copy it to the interface and check it:

```sh
python scripts/version.py --write
python scripts/version.py --tag v<version>
```

Use `X.Y.Z`, or `X.Y.Z-alpha.N`, `-beta.N` or `-rc.N` with N from 1 to 9999. The script rejects anything else, because the package formats differ:

| Format | `0.2.0-alpha.1` becomes | Reason |
| --- | --- | --- |
| EXE | `0.2.0-alpha.1` | Accepted unchanged |
| MSI | `0.2.0.1` | Four numbers only. Beta adds 10000 to N, rc adds 20000, and a final release uses 30000 |
| DEB, RPM | `0.2.0~alpha.1` | The tilde sorts before `0.2.0` |

Windows Installer ignores the fourth number when it compares versions. An MSI therefore replaces any other build with the same `X.Y.Z`, also an older one.

## Create a draft release

1. Write `docs/releases/<tag>.md` from the [template](releases/TEMPLATE-desktop.md).
2. Merge the version and the notes to the default branch, and pass a dry run there.
3. Wait until every job of `ci.yml` has passed on that commit of the default branch. The release workflow refuses the tag otherwise.
4. Push the tag `v<version>` on that commit.

The tag starts the workflow. It stops if the tag, a version, the notes or the branch does not match. After every check has passed, one job with write access attests the files and creates a **draft** prerelease. That job runs no code from the repository. Nothing is public until the maintainer publishes the draft. Download the draft's files, verify them, and install them on real machines first.

## Third-party notices

`apps/desktop/src/generated/third-party-notices.txt` holds the license texts of the third-party code in the application. It is committed, shown in the application, and installed by every package. After a dependency change, write it again and commit it:

```sh
npm ci --prefix apps/desktop
python scripts/notices.py
```

CI runs it with `--check` and fails if the file is stale, a text is missing, or a license is not on the list in the script. Texts that a package leaves out are in [packaging/licenses](../packaging/licenses/).

After an update of Qt, run `python scripts/qt_notices.py` first. It collects the licenses of Chromium and the other code inside Qt from the Qt documentation of that exact version.

## What the evidence covers

- On every pull request, `ci.yml` drives the packaged programs on Windows and Ubuntu 22.04 with a real vault, native dialogs and the clipboard. That build has one more program, which opens a test port. The released packages do not contain it.
- The release workflow installs the packages, captures the window and looks for the colors of the interface. It keeps the images as artifacts. It also installs the packages over 0.1.0-alpha.1, and checks that files standing for a vault and for the settings stay as they are.
- Linux is checked on Ubuntu 22.04, the newest hosted Ubuntu, and Fedora 44. Debian is not checked.
- The SBOM is CycloneDX 1.5 and comes from the locks and the installed packages. It lists the Python and npm packages, the Python runtime, the Rust crates and OpenSSL inside `cryptography`, and the browser engine. It does not list every library inside Chromium or the code that NSIS and WiX add to the installers. The document names these gaps.
- The packages have no trusted signature. That needs a code signing certificate.

## The command line tool

`python scripts/package.py archive` writes an archive of `lvault` with its [readme](CLI_DOWNLOAD.md), the license and the notices. CI builds it on both systems and runs the command line tests against the unpacked program. It is not part of a release yet.

## Release gates

An experimental desktop prerelease (`vX.Y.Z-alpha.N`) must meet all of these for the tagged commit:

1. It is on `main`, and every CI job passed on Windows and Linux.
2. The end-to-end test passed on both systems, including native dialogs, the clipboard, backup and restore.
3. Vaults, backups and recovery packages of earlier versions open.
4. The release workflow installed, started and removed every package on fresh machines.
5. The changes were reviewed, and no critical or high problem is open.
6. The dependency checks report no unaccepted advisory, and the packages carry the third-party license notices.
7. The checksums, the SBOM and the build attestations are attached and were verified after download.
8. The notes say that the release is experimental, unaudited and unsigned and does not update itself, and they list the known limits.

A stable release also needs signed packages and a completed independent security assessment.

If a release is faulty, publish an advisory or a notice, and issue a corrected version. Never replace the files of a published release or move its tag.

## Open item: signed updates

The application has no updater. Adding one needs these decisions and steps from the maintainer:

- An update signing key pair, generated and held by the maintainer. The public key goes into the application. The private key and its password must never enter the repository. If the key is lost, installed copies can no longer be updated this way.
- Where signing happens: on the maintainer's machine, or in a protected GitHub environment that holds the key as a secret.
- An HTTPS endpoint for the update manifest, such as a file on GitHub Releases.
- A decision on network access, because the application makes no network connection today. This changes [ADR 0011](decisions/ADR-0011-desktop-application.md). Prefer a check that the user starts, and keep every other feature offline.
- A dependency review of the updater and its HTTP client, and protection against downgrades.

An update signature does not replace Windows code signing.
