# Download and install LorexisVault for desktop

LorexisVault is experimental. No external security audit has been done. Do not make it the only place where you keep a password you cannot afford to lose.

Download only from [GitHub Releases](https://github.com/Web4everyone32/LorexisVault/releases). If no desktop release is listed there, none has been published. The application works offline and does not check for updates. Look at the releases page for new versions.

## Choose a file

| System | File | Notes |
| --- | --- | --- |
| Windows, 64-bit Intel or AMD | `LorexisVault_<version>_x64-setup.exe` | Recommended. Installs for your account only |
| Windows, all users | `LorexisVault_<version>_x64_en-US.msi` | Needs administrator rights |
| macOS 13.3 or later | `LorexisVault_<version>_universal.dmg` | Apple silicon and Intel |
| Ubuntu 22.04 or later | `LorexisVault_<version>_amd64.deb` | 64-bit Intel or AMD. Needs WebKitGTK 4.1, version 2.40 or later. Debian should work with the same packages but has not been tested |
| Fedora | `LorexisVault-<version>-1.x86_64.rpm` | 64-bit Intel or AMD. The release workflow checks one Fedora version |
| Other Linux | `LorexisVault_<version>_amd64.AppImage` | Runs without installation. Needs glibc 2.35 or later |

The Windows files are large because they contain Microsoft's WebView2 installer. It runs only if WebView2 is missing, and it is meant to work without a network. That case has not been tested yet.

Use either the EXE or the MSI, not both. To change, uninstall the first one before installing the other.

## Check the file

Do this before opening it. It shows that the file is the one the project built. It does not show that the software is safe.

Download `SHA256SUMS` from the same release. Compute the digest of your file and compare it with the line for that file.

```powershell
# Windows PowerShell
Get-FileHash .\LorexisVault_<version>_x64-setup.exe -Algorithm SHA256
```

```sh
# macOS
shasum -a 256 LorexisVault_<version>_universal.dmg
# Linux
sha256sum --check --ignore-missing SHA256SUMS
```

The checksum file comes from the same place as the download. For a stronger check, install the [GitHub CLI](https://cli.github.com), sign in, and verify the build attestation. `<tag>` is the tag of the release, such as `v0.1.0-alpha.1`. The check shows that this repository's release workflow built the file from that tag.

```sh
gh attestation verify <file> --repo Web4everyone32/LorexisVault \
  --signer-workflow Web4everyone32/LorexisVault/.github/workflows/desktop-release.yml \
  --source-ref refs/tags/<tag>
```

If a check fails, delete the file and [report it](https://github.com/Web4everyone32/LorexisVault/security/policy).

## Windows

**Install.** Open the EXE and follow the steps.

**The warning.** The files are not signed with a code signing certificate. Microsoft Defender SmartScreen may show "Windows protected your PC" and say that it prevented an unrecognized app from starting. The publisher is shown as unknown. This means that Windows cannot tell who made the file. It is not a virus report. If you checked the file as described above and want to continue, choose **More info**, then **Run anyway**. This allows this one file. Do not turn SmartScreen off.

The MSI asks for administrator rights and shows an unknown publisher.

If Smart App Control is on, Windows can block the application, and there is no exception for a single application. Do not turn it off for LorexisVault. This release is then not suitable for that computer.

**Uninstall.** Open **Settings > Apps > Installed apps**, find LorexisVault and choose **Uninstall**. The EXE uninstaller offers **Delete the application data**. It is off by default. If you select it, your settings are deleted, along with everything else in the two folders listed under [Where your data is](#where-your-data-is).

## macOS

**Install.** Open the DMG, accept the license, and drag LorexisVault to **Applications**. Eject the disk image.

**The warning.** The application has no Apple Developer ID signature and Apple has not notarized it. It carries only an ad hoc signature, which Apple silicon needs to run it and which does not name a developer. The first time you open it, macOS says that it cannot check the application for malware or cannot verify the developer, and does not open it. If you checked the file as described above and want to continue:

1. Close the message. Do not move the application to the Trash.
2. Open **System Settings > Privacy & Security** and scroll down to **Security**.
3. Choose **Open Anyway** next to the LorexisVault message, then confirm.

This allows this one application. Do not turn Gatekeeper off, and do not change which applications are allowed in general. If macOS says that the application is damaged, delete it and check the download again.

**Uninstall.** Quit LorexisVault and move it from **Applications** to the Trash.

## Linux

The packages are not signed. Your package manager may say so.

**DEB.**

```sh
sudo apt install ./LorexisVault_<version>_amd64.deb
sudo apt remove lorexis-vault
```

**RPM.**

```sh
sudo dnf install ./LorexisVault-<version>-1.x86_64.rpm
sudo dnf remove lorexis-vault
```

**AppImage.** Make the file executable, then open it. To uninstall, delete the file.

```sh
chmod +x LorexisVault_<version>_amd64.AppImage
./LorexisVault_<version>_amd64.AppImage
```

If it reports that FUSE is missing, install your distribution's FUSE 2 package, or start it with `--appimage-extract-and-run`. The AppImage contains copies of system libraries from its build machine. They get security fixes only with a new LorexisVault release. Prefer the DEB or RPM where it works.

## Where your data is

**Vaults** are the `.lvault` files that you saved, in the folders that you chose. LorexisVault makes no automatic copy elsewhere. Write down where they are and back them up.

**Settings** hold your preferences and the location of the last vault you used, so its file name and folder can be read there. They hold no password or passphrase. They are in a folder named `io.github.web4everyone32.lorexisvault`:

| System | Settings | Webview files |
| --- | --- | --- |
| Windows | `%APPDATA%` | `%LOCALAPPDATA%` |
| macOS | `~/Library/Application Support` | `~/Library/WebKit` and `~/Library/Caches` |
| Linux | `~/.config` | `~/.local/share` and `~/.cache` |

## What uninstalling leaves

Uninstalling removes the application and its shortcuts. It leaves your vaults, backups, settings and webview files. On Windows it can also leave a registry key named `LorexisVault contributors` that remembers the installation folder, and the shared WebView2 runtime.

Delete the settings folder yourself if you no longer want it. Never save a vault inside it.

## Licenses

LorexisVault is licensed under Apache 2.0. The notices of the third-party code in it are shown in the application and installed as a file:

| Package | File |
| --- | --- |
| EXE and MSI | `third-party-notices.txt` in the installation folder |
| DMG | `LorexisVault.app/Contents/Resources/third-party-notices.txt` |
| DEB | `/usr/share/doc/lorexis-vault/copyright` |
| RPM | `/usr/share/licenses/lorexis-vault/third-party-notices.txt` |
| AppImage | `usr/share/doc/lorexis-vault/copyright`, after `--appimage-extract` |

The AppImage also contains system libraries from Ubuntu 22.04. The build tool copies the notices it finds for them into `usr/share/doc` inside it, and some are missing.

## Get help

Report problems in [GitHub Issues](https://github.com/Web4everyone32/LorexisVault/issues). Use made-up data and never post a password, a passphrase or a vault. Report a suspected vulnerability privately, as the [security policy](https://github.com/Web4everyone32/LorexisVault/security/policy) describes.
