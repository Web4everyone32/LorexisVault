# macOS: unsupported and deferred indefinitely

On 2026-12-23 the maintainer removed macOS from the active project. It is not a supported platform, it is not planned for any release, and no workflow, test, package or release requirement covers it. Only an explicit decision by the maintainer brings it back.

Nothing for macOS has been published.

## What stays

- The code for macOS was part of the Rust version. It left the source tree when LorexisVault moved to Python ([ADR 0013](../../decisions/ADR-0013-python-and-qt.md)) and stays [in the history](https://github.com/Web4everyone32/LorexisVault/tree/v0.1.0-alpha.1).
- The icon file [icon.icns](icon.icns), in this folder.

The Python version has never been built or tested on macOS.

## What was removed

- The macOS jobs of `ci.yml`, `desktop-release.yml` and `release-dry-run.yml`.
- The DMG and application bundle targets, and the DMG in the list of release files.
- The macOS targets of the SBOM and of the third-party notices.
- The macOS sections of the download guide, release criteria, roadmap and release notes.

The verification script, its workflow job and the license texts of the macOS packages are kept in this folder: [desktop-verify-macos.sh](desktop-verify-macos.sh), [verify-job.yml.txt](verify-job.yml.txt) and [desktop-notices.json](desktop-notices.json). Nothing uses them.

## State when it was archived

- The last full macOS results are from `2012686` ([CI](https://github.com/Web4everyone32/LorexisVault/actions/runs/51232142238)) and `28ee78a` ([release workflow without publishing](https://github.com/Web4everyone32/LorexisVault/actions/runs/51232212028)). The DMG was installed and started on macOS 15 on Intel and macOS 26 on Apple silicon.
- macOS had no end-to-end test, because its webview has no WebDriver.
- With the dark theme chosen on a light system, macOS 15 showed some text in the color of the light theme for a moment after starting ([pictures](https://github.com/Web4everyone32/LorexisVault/actions/runs/51242911023)). It was right about three seconds later.
- The application had only an ad hoc signature. Distribution without warnings needs an Apple Developer ID and notarization.
- GitHub often had no macOS machine available, which delayed every run.

## If it is ever resumed

The Python version needs its own work for macOS: packages, signing, dialogs, the clipboard and file locks. Commit `82ba9f7` is the last one with macOS in the workflows and shows what was checked.
