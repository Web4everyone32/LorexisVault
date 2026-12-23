# Download and install LorexisVault for desktop

The [README](../README.md#installation) has the short version of this guide, with links to the current files.

LorexisVault is experimental. No external security audit has been done. Do not store real credentials in it yet. Try it with made-up data.

Download only from [GitHub Releases](https://github.com/Web4everyone32/LorexisVault/releases). If no desktop release is listed there, none has been published. The application works offline and does not check for updates. Look at the releases page for new versions.

## Choose a file

| System | File | Notes |
| --- | --- | --- |
| Windows, 64-bit Intel or AMD | `LorexisVault_<version>_x64-setup.exe` | Recommended. Installs for your account only |
| Windows, all users | `LorexisVault_<version>_x64_en-US.msi` | Needs administrator rights |
| Ubuntu 22.04 or later | `LorexisVault_<version>_amd64.deb` | 64-bit Intel or AMD. Needs WebKitGTK 4.1, version 2.40 or later. Debian should work with the same packages but has not been tested |
| Fedora | `LorexisVault-<version>-1.x86_64.rpm` | 64-bit Intel or AMD. The release workflow checks one Fedora version |

The Windows files are large because they contain Microsoft's WebView2 installer. It runs only if WebView2 is missing, and it is meant to work without a network. That case has not been tested yet.

There is no version for macOS. It is unsupported and [deferred indefinitely](archive/macos/README.md).

Use either the EXE or the MSI, not both. To change, uninstall the first one before installing the other.

## Check the file

Do this before opening it. It shows that the file is the one the project built. It does not show that the software is safe.

Download `SHA256SUMS` from the same release. Compute the digest of your file and compare it with the line for that file.

```powershell
# Windows PowerShell
Get-FileHash .\LorexisVault_<version>_x64-setup.exe -Algorithm SHA256
```

```sh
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

## Linux

The packages are not signed. Your package manager may say so.

**DEB.**

```sh
sudo apt update
sudo apt install ./LorexisVault_<version>_amd64.deb
```

**RPM.**

```sh
sudo dnf install ./LorexisVault-<version>-1.x86_64.rpm
```

**Start.** Open LorexisVault from your applications, or run `lorexis-vault`.

**Uninstall.** Run `sudo apt remove lorexis-vault` or `sudo dnf remove lorexis-vault`.

An AppImage is built and tested but not offered yet, because it contains system libraries and the license notices of some of them are missing.

## Update

LorexisVault does not update itself. To install a newer version:

1. Read its release notes. An alpha version may change the vault format, and an older version may then not open the vault any more.
2. Save a backup in **Backup and recovery**.
3. Lock the vault and close the application.
4. Install the new package over the old one, with the same kind of file as before.

Only one version has been published, so updating has not been tested yet.

## Common problems

| Problem | What to do |
| --- | --- |
| The checksum does not match | Delete the file and download it again from [GitHub Releases](https://github.com/Web4everyone32/LorexisVault/releases). If it still differs, do not open it, and [report it](https://github.com/Web4everyone32/LorexisVault/security/policy). |
| `sha256sum` says that no file was verified | The package and `SHA256SUMS` must be in the folder where you run the command, with their original names. |
| Windows or an antivirus program blocks the file | Check the file as described above. Do not turn off your protection. If the file is right and still blocked, [report it](https://github.com/Web4everyone32/LorexisVault/issues/new/choose). |
| `apt` says `Unsupported file` or cannot find the package | Start the file name with `./` and run the command in the folder of the file. |
| `apt` cannot install `libwebkit2gtk-4.1-0` | Run `sudo apt update` and install pending updates. Ubuntu versions before 22.04 do not have this library. |
| `apt` notes that the download is performed unsandboxed | This is harmless. It appears because the file is in your home folder. |
| The package is for another architecture | There are packages only for 64-bit Intel and AMD processors, not for ARM. |
| The application does not start on Linux | Run `lorexis-vault` in a terminal and [report](https://github.com/Web4everyone32/LorexisVault/issues/new/choose) what it prints, without personal paths. |

## Where your data is

**Vaults** are the `.lvault` files that you saved, in the folders that you chose. LorexisVault makes no automatic copy elsewhere. Write down where they are and back them up.

**Settings** hold your preferences and the location of the last vault you used, so its file name and folder can be read there. They hold no password or passphrase. They are in a folder named `io.github.web4everyone32.lorexisvault`:

| System | Settings | Webview files |
| --- | --- | --- |
| Windows | `%APPDATA%` | `%LOCALAPPDATA%` |
| Linux | `~/.config` | `~/.local/share` and `~/.cache` |

## What uninstalling leaves

Uninstalling removes the application and its shortcuts. It leaves your vaults, backups, settings and webview files. On Windows it can also leave a registry key named `LorexisVault contributors` that remembers the installation folder, and the shared WebView2 runtime.

Delete the settings folder yourself if you no longer want it. Never save a vault inside it.

## Licenses

LorexisVault is licensed under Apache 2.0. The notices of the third-party code in it are shown in the application and installed as a file:

| Package | File |
| --- | --- |
| EXE and MSI | `third-party-notices.txt` in the installation folder |
| DEB | `/usr/share/doc/lorexis-vault/copyright` |
| RPM | `/usr/share/licenses/lorexis-vault/third-party-notices.txt` |

## Get help

Report problems in [GitHub Issues](https://github.com/Web4everyone32/LorexisVault/issues). Use made-up data and never post a password, a passphrase or a vault. Report a suspected vulnerability privately, as the [security policy](https://github.com/Web4everyone32/LorexisVault/security/policy) describes.
