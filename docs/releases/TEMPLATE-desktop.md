<!-- TEMPLATE, NOT A RELEASE. Copy to <tag>.md, replace every {{...}} with a fact
     from the release, and delete this comment. State only what was checked. -->

# LorexisVault {{version}} (experimental)

This is an experimental prerelease of the LorexisVault desktop application, an offline password and secrets manager. **It has had no external security audit.** Do not make it the only place where you keep a password you cannot afford to lose.

## Before you install

- The Windows and macOS files are **not signed** by a certificate authority or notarized by Apple. Your system will warn you. The Linux packages are not signed either.
- [Download and install](https://github.com/Web4everyone32/LorexisVault/blob/{{tag}}/docs/DESKTOP_DOWNLOAD.md) explains which file to choose, what the warnings mean, and how to check a file.
- The application does not check for updates.
- {{Offline installation: "Installing on Windows without WebView2 and without a network was tested on ..." or "... has not been tested."}}

## Supported systems

| System | Files | Checked on |
| --- | --- | --- |
| Windows x64 | EXE, MSI | {{Windows versions from the workflow run and manual tests}} |
| macOS 13.3 or later, Apple silicon and Intel | DMG | {{macOS versions}} |
| Linux x86-64 | DEB, RPM, AppImage | {{distributions and versions}} |

## Changes

{{User-visible changes from CHANGELOG.md}}

## Known issues

{{Open issues that affect users, or "None known."}}

## Vault format and compatibility

- Vault format: {{format version}}
- Opens vaults written by: {{versions, including lvault}}
- Older versions that can open vaults saved by this one: {{versions, or "None"}}

## Backup and recovery

Make an encrypted backup before you install a new version. {{Exact restore steps, as tested with this build}}

## Verify the download

`SHA256SUMS` lists every file. Each file in it has a GitHub build attestation for commit {{full commit hash}}, built by {{workflow run URL}}:

```sh
gh attestation verify <file> --repo Web4everyone32/LorexisVault \
  --signer-workflow Web4everyone32/LorexisVault/.github/workflows/desktop-release.yml \
  --source-ref refs/tags/{{tag}}
```

`LorexisVault_{{version}}_sbom.cdx.json` lists the Rust crates and npm packages in CycloneDX format. It does not list the system libraries inside the AppImage, the AppImage runtime, or the code that NSIS and WiX add to the Windows installers. The application shows the license notices of its third-party code, and every package contains them as a file.
