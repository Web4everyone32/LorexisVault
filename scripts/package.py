"""Builds the programs and the packages of LorexisVault for this system.

    python scripts/package.py programs     build/python/dist/{desktop,cli}
    python scripts/package.py installers   setup program and MSI, or DEB and RPM
    python scripts/package.py archive      the command line tool on its own

Install requirements/package.txt and run ``npm ci`` and ``npm run build`` in
apps/desktop first. Results are in build/packages. Windows needs NSIS 3 and
WiX 3.14, Linux needs dpkg-dev and rpmbuild, and the Linux packages depend on
the system libraries of the machine that builds them.
"""

import argparse
import gzip
import os
import re
import shutil
import subprocess
import sys
import tarfile
import uuid
import zipfile
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath
from xml.sax.saxutils import quoteattr

from version import linux_version, read_version, windows_version

ROOT = Path(__file__).resolve().parents[1]
DESKTOP = ROOT / "apps" / "desktop"
WORK = ROOT / "build" / "python"
PROGRAMS = WORK / "dist"
PACKAGES = ROOT / "build" / "packages"
NOTICES = DESKTOP / "src" / "generated" / "third-party-notices.txt"

PRODUCT = "LorexisVault"
PACKAGE = "lorexis-vault"
PUBLISHER = "LorexisVault contributors"
COPYRIGHT = "LorexisVault contributors, Apache License 2.0"
SUMMARY = "Offline password and secrets manager (experimental)"
DESCRIPTION = (
    "LorexisVault keeps passwords and secure notes in an encrypted vault file on this computer. "
    "It works offline and has no account or telemetry. This is experimental software without an "
    "external security audit."
)
HOMEPAGE = "https://github.com/Web4everyone32/LorexisVault"
# The same as in 0.1.0-alpha.1, so that Windows Installer replaces that version.
UPGRADE_CODE = uuid.uuid5(uuid.NAMESPACE_DNS, f"{PRODUCT}.exe.app.x64")


def run(*command: object, cwd: Path = ROOT, env: dict[str, str] | None = None) -> str:
    """Runs a program and returns its output, which is shown only if it fails."""
    done = subprocess.run(
        [str(part) for part in command],
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if done.returncode != 0:
        print(done.stdout, file=sys.stderr)
        sys.exit(f"error: {Path(str(command[0])).name} ended with {done.returncode}")
    return done.stdout


def at_once(*builds: Callable[[], Path]) -> list[Path]:
    with ThreadPoolExecutor() as pool:
        return [started.result() for started in [pool.submit(build) for build in builds]]


def fresh(folder: Path) -> Path:
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True)
    return folder


def files_in(folder: Path) -> list[str]:
    found = (path for path in folder.rglob("*") if path.is_symlink() or not path.is_dir())
    return sorted(path.relative_to(folder).as_posix() for path in found)


def build_programs() -> None:
    version = read_version()
    if not (DESKTOP / "dist" / "index.html").is_file():
        sys.exit("error: the interface is not built; run npm run build in apps/desktop")
    WORK.mkdir(parents=True, exist_ok=True)
    numbers = tuple(int(part) for part in (windows_version(version) or "").split("."))
    for name, description in (
        (PACKAGE, SUMMARY),
        (f"{PACKAGE}-e2e", "Test program, not for use"),
        ("lvault", "Command line tool of LorexisVault (experimental)"),
    ):
        strings = {
            "CompanyName": PUBLISHER,
            "FileDescription": description,
            "FileVersion": version,
            "InternalName": name,
            "LegalCopyright": COPYRIGHT,
            "OriginalFilename": f"{name}.exe",
            "ProductName": PRODUCT,
            "ProductVersion": version,
        }
        entries = ", ".join(f"StringStruct({key!r}, {text!r})" for key, text in strings.items())
        (WORK / f"{name}.version").write_text(
            f"VSVersionInfo(ffi=FixedFileInfo(filevers={numbers}, prodvers={numbers}), kids=["
            f"StringFileInfo([StringTable('040904B0', [{entries}])]), "
            "VarFileInfo([VarStruct('Translation', [1033, 1200])])])\n",
            encoding="utf-8",
        )
    fresh(PROGRAMS)
    options = ["--noconfirm", "--log-level", "WARN"]
    options += ["--workpath", str(WORK / "work"), "--distpath", str(PROGRAMS)]
    environment = {**os.environ, "PYTHONPATH": str(ROOT)}
    run(
        *(sys.executable, "-m", "PyInstaller", *options, "packaging/lorexisvault.spec"),
        env=environment,
    )
    for folder in sorted(PROGRAMS.iterdir()):
        files = files_in(folder)
        size = sum((folder / file).lstat().st_size for file in files)
        print(f"Built {folder.name}: {len(files)} files, {size / 1_000_000:.0f} MB")


def application() -> Path:
    """The finished application, without the program for tests."""
    folder = PROGRAMS / "desktop"
    if not folder.is_dir():
        sys.exit("error: nothing is built; run python scripts/package.py programs")
    if list(folder.glob(f"{PACKAGE}-e2e*")):
        sys.exit("error: this build has the test program; build again without LOREXIS_E2E")
    return folder


# Windows


def tool(name: str, *places: Path) -> Path:
    for place in places:
        if (place / name).is_file():
            return place / name
    found = shutil.which(name)
    if found is None:
        sys.exit(f"error: {name} is not installed")
    return Path(found)


def windows_tree() -> Path:
    tree = fresh(WORK / "windows") / "tree"
    shutil.copytree(application(), tree)
    shutil.copy(NOTICES, tree)
    shutil.copy(ROOT / "LICENSE", tree / "LICENSE.txt")
    return tree


def build_setup(tree: Path) -> Path:
    version = read_version()
    output = PACKAGES / f"{PRODUCT}_{version}_x64-setup.exe"
    install: list[str] = []
    remove: list[str] = []
    folders: set[PurePosixPath] = set()
    current = None
    for file in files_in(tree):
        path = PurePosixPath(file)
        if path.parent != current:
            current = path.parent
            install.append(f'SetOutPath "{windows_path("$INSTDIR", current)}"')
        install.append(f'File "{tree / file}"')
        remove.append(f'Delete "{windows_path("$INSTDIR", path)}"')
        folders.update(path.parents)
    folders.discard(PurePosixPath())
    remove += [f'RMDir "{windows_path("$INSTDIR", folder)}"' for folder in sorted(folders)[::-1]]
    lists = {"FILES": install, "REMOVALS": remove}
    for name, lines in lists.items():
        (tree.parent / f"{name}.nsh").write_text("\n".join(lines) + "\n", encoding="utf-8-sig")
    size = sum((tree / file).stat().st_size for file in files_in(tree))
    definitions = {
        "VERSION": version,
        "FILE_VERSION": windows_version(version),
        "OUTPUT": output,
        "COPYRIGHT": COPYRIGHT,
        "HOMEPAGE": HOMEPAGE,
        "ICON": DESKTOP / "icons" / "icon.ico",
        "LICENSE": ROOT / "LICENSE",
        "SIZE": size // 1024,
        **{name: tree.parent / f"{name}.nsh" for name in lists},
    }
    makensis = tool(
        "makensis.exe",
        Path(os.environ.get("PROGRAMFILES(X86)", "")) / "NSIS",
    )
    run(
        makensis,
        "/V2",
        "/WX",
        *(f"/D{name}={text}" for name, text in definitions.items()),
        ROOT / "packaging" / "windows" / "installer.nsi",
    )
    return output


def windows_path(base: str, path: PurePosixPath) -> str:
    return "\\".join((base, *path.parts))


def build_msi(tree: Path) -> Path:
    version = read_version()
    output = PACKAGES / f"{PRODUCT}_{version}_x64_en-US.msi"
    source = tree.parent / "product.wxs"
    source.write_text(wix_source(tree, windows_version(version) or ""), encoding="utf-8")
    wix = Path(os.environ.get("WIX", "")) / "bin"
    extensions = ["-ext", "WixUIExtension", "-ext", "WixUtilExtension"]
    compiled = tree.parent / "product.wixobj"
    run(
        *(tool("candle.exe", wix), "-nologo", "-arch", "x64", *extensions),
        *("-out", compiled, source),
    )
    run(
        *(tool("light.exe", wix), "-nologo", "-cultures:en-us", "-spdb", *extensions),
        *("-out", output, compiled),
    )
    return output


def wix_source(tree: Path, version: str) -> str:
    """One component for each file, with an identifier that stays the same."""

    def name(kind: str, path: str) -> str:
        return f"{kind}_{uuid.uuid5(UPGRADE_CODE, path).hex}"

    components: list[str] = []

    def folder(path: Path) -> str:
        lines = []
        for item in sorted(path.iterdir()):
            relative = item.relative_to(tree).as_posix()
            if item.is_dir():
                lines.append(f'<Directory Id="{name("d", relative)}" Name={quoteattr(item.name)}>')
                lines += [folder(item), "</Directory>"]
                continue
            component = name("c", relative)
            components.append(component)
            file = "Program" if relative == f"{PACKAGE}.exe" else name("f", relative)
            lines.append(
                f'<Component Id="{component}" Guid="{uuid.uuid5(UPGRADE_CODE, relative)}">'
                f'<File Id="{file}" Source={quoteattr(str(item))} KeyPath="yes"/></Component>'
            )
        return "\n".join(lines)

    content = folder(tree)
    references = "\n".join(f'<ComponentRef Id="{component}"/>' for component in components)
    icon = quoteattr(str(DESKTOP / "icons" / "icon.ico"))
    shortcut = (
        f'Name="{PRODUCT}" Target="[INSTALLDIR]{PACKAGE}.exe" WorkingDirectory="INSTALLDIR" '
        'Icon="Icon.ico"'
    )
    key = f"Software\\{PUBLISHER}\\{PRODUCT}"
    value = f'<RegistryValue Root="HKCU" Key="{key}" Type="integer" Value="1" KeyPath="yes" Name='
    return f"""<?xml version="1.0" encoding="utf-8"?>
<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">
<Product Id="*" Name="{PRODUCT}" Language="1033" Version="{version}"
  Manufacturer="{PUBLISHER}" UpgradeCode="{UPGRADE_CODE}">
<Package InstallerVersion="500" Compressed="yes" InstallScope="perMachine" Platform="x64"
  Description="{SUMMARY}"/>
<MajorUpgrade Schedule="afterInstallInitialize"
  DowngradeErrorMessage="A newer version of {PRODUCT} is already installed."/>
<MediaTemplate EmbedCab="yes" CompressionLevel="high"/>
<Icon Id="Icon.ico" SourceFile={icon}/>
<Property Id="ARPPRODUCTICON" Value="Icon.ico"/>
<Property Id="ARPURLINFOABOUT" Value="{HOMEPAGE}"/>
<Property Id="WIXUI_INSTALLDIR" Value="INSTALLDIR"/>
<Property Id="WIXUI_EXITDIALOGOPTIONALCHECKBOXTEXT" Value="Start {PRODUCT}"/>
<Property Id="WixShellExecTarget" Value="[#Program]"/>
<Property Id="INSTALLEDTO">
<RegistrySearch Id="InstalledTo" Root="HKLM" Key="{key}" Name="InstallFolder" Type="raw"
  Win64="yes"/>
</Property>
<SetProperty Id="INSTALLDIR" Value="[INSTALLEDTO]" After="AppSearch"
  >INSTALLEDTO AND NOT INSTALLDIR</SetProperty>
<CustomAction Id="StartProgram" BinaryKey="WixCA" DllEntry="WixShellExec" Impersonate="yes"/>
<UI>
<UIRef Id="WixUI_InstallDir"/>
<Publish Dialog="WelcomeDlg" Control="Next" Event="NewDialog" Value="InstallDirDlg"
  Order="2">1</Publish>
<Publish Dialog="InstallDirDlg" Control="Back" Event="NewDialog" Value="WelcomeDlg"
  Order="2">1</Publish>
<Publish Dialog="ExitDialog" Control="Finish" Event="DoAction" Value="StartProgram"
  >WIXUI_EXITDIALOGOPTIONALCHECKBOX = 1 AND NOT Installed</Publish>
</UI>
<Directory Id="TARGETDIR" Name="SourceDir">
<Directory Id="ProgramFiles64Folder">
<Directory Id="INSTALLDIR" Name="{PRODUCT}">
<!-- When 0.1.0-alpha.1 is replaced, it can leave an entry in its folder. Windows
     Installer removes only folders that it created, so both go before the files come.
     To remove the folder later, it has to know where the user put it. -->
<Component Id="InstallFolder" Guid="{uuid.uuid5(UPGRADE_CODE, "install folder")}">
<RegistryValue Root="HKLM" Key="{key}" Name="InstallFolder" Type="string"
  Value="[INSTALLDIR]" KeyPath="yes"/>
<RemoveFile Id="EarlierEntry" Name="Uninstall {PRODUCT}.lnk" On="install"/>
<RemoveFolder Id="InstallFolder" On="both"/>
</Component>
{content}
</Directory>
</Directory>
<Directory Id="ProgramMenuFolder">
<Directory Id="ProgramsFolder" Name="{PRODUCT}">
<Component Id="StartMenuEntry" Guid="{uuid.uuid5(UPGRADE_CODE, "start menu entry")}">
<Shortcut Id="StartMenuShortcut" {shortcut}/>
<RemoveFolder Id="ProgramsFolder" On="uninstall"/>
{value}"StartMenuEntry"/>
</Component>
</Directory>
</Directory>
<Directory Id="DesktopFolder">
<Component Id="DesktopEntry" Guid="{uuid.uuid5(UPGRADE_CODE, "desktop entry")}">
<Shortcut Id="DesktopShortcut" {shortcut}/>
{value}"DesktopEntry"/>
</Component>
</Directory>
</Directory>
<Feature Id="Application" Title="{PRODUCT}" Level="1" Absent="disallow">
{references}
<ComponentRef Id="InstallFolder"/>
<ComponentRef Id="StartMenuEntry"/>
<ComponentRef Id="DesktopEntry"/>
</Feature>
</Product>
</Wix>
"""


# Linux


def linux_tree(name: str) -> Path:
    """The files that the DEB and the RPM share."""
    tree = fresh(WORK / name)
    library = tree / "usr" / "lib" / PACKAGE
    shutil.copytree(application(), library, symlinks=True)
    binaries = tree / "usr" / "bin"
    binaries.mkdir(parents=True)
    (binaries / PACKAGE).symlink_to(f"../lib/{PACKAGE}/{PACKAGE}")
    share = tree / "usr" / "share"
    (share / "applications").mkdir(parents=True)
    shutil.copy(ROOT / "packaging" / "linux" / f"{PRODUCT}.desktop", share / "applications")
    for size in ("32x32", "128x128", "256x256"):
        folder = share / "icons" / "hicolor" / size / "apps"
        folder.mkdir(parents=True)
        shutil.copy(DESKTOP / "icons" / f"{size}.png", folder / f"{PACKAGE}.png")
    return tree


def set_modes(tree: Path) -> None:
    for path in [tree, *tree.rglob("*")]:
        if not path.is_symlink():
            program = path.is_dir() or path.stat().st_mode & 0o100
            path.chmod(0o755 if program else 0o644)


def machine_code(tree: Path) -> list[Path]:
    found = []
    for file in files_in(tree):
        path = tree / file
        if not path.is_symlink():
            with path.open("rb") as stream:
                if stream.read(4) == b"\x7fELF":
                    found.append(path)
    return found


def build_deb() -> Path:
    version = read_version()
    output = PACKAGES / f"{PRODUCT}_{version}_amd64.deb"
    tree = linux_tree("deb")
    documents = tree / "usr" / "share" / "doc" / PACKAGE
    documents.mkdir(parents=True)
    shutil.copy(NOTICES, documents / "copyright")
    extra = tree / "usr" / "share" / PACKAGE
    extra.mkdir(parents=True)
    shutil.copy(ROOT / "packaging" / "linux" / "apparmor-profile", extra)
    set_modes(tree)

    # dpkg-shlibdeps wants to run in a source package.
    source = fresh(WORK / "deb-source")
    (source / "debian").mkdir()
    (source / "debian" / "control").write_text(
        f"Source: {PACKAGE}\n\nPackage: {PACKAGE}\nArchitecture: amd64\n"
    )
    # The theme plugins use GTK where it is present, and are skipped elsewhere.
    code = [path for path in machine_code(tree) if path.parent.name != "platformthemes"]
    folders = sorted({path.parent for path in code})
    result = run(
        "dpkg-shlibdeps",
        "-O",
        # The libraries inside the package have no such information.
        "--ignore-missing-info",
        *(f"-l{folder}" for folder in folders),
        *(f"-e{path}" for path in code),
        cwd=source,
    )
    found = re.search(r"^shlibs:Depends=(.+)$", result, re.MULTILINE)
    if found is None:
        sys.exit(f"error: dpkg-shlibdeps found no dependencies\n{result}")

    control = tree / "DEBIAN"
    control.mkdir()
    size = sum((tree / file).lstat().st_size for file in files_in(tree)) // 1024
    (control / "control").write_text(
        f"Package: {PACKAGE}\nVersion: {linux_version(version)}\nArchitecture: amd64\n"
        f"Maintainer: {PUBLISHER}\nInstalled-Size: {size}\n"
        f"Depends: {found[1]}\nRecommends: libgtk-3-0 | libgtk-3-0t64\n"
        f"Section: utils\nPriority: optional\nHomepage: {HOMEPAGE}\n"
        f"Description: {SUMMARY}\n {DESCRIPTION}\n",
        encoding="utf-8",
    )
    for script in ("postinst", "prerm"):
        shutil.copy(ROOT / "packaging" / "linux" / script, control)
        (control / script).chmod(0o755)
    run("dpkg-deb", "--root-owner-group", "-Zxz", "--build", tree, output)
    return output


def build_rpm() -> Path:
    version = read_version()
    tree = linux_tree("rpm")
    licenses = tree / "usr" / "share" / "licenses" / PACKAGE
    licenses.mkdir(parents=True)
    shutil.copy(ROOT / "LICENSE", licenses)
    shutil.copy(NOTICES, licenses)
    set_modes(tree)
    top = fresh(WORK / "rpm-work")
    bundled = "|".join(
        # A backslash would need a different number of backslashes in front of it
        # for each part of rpm that reads this, so dots stand for special letters.
        sorted(
            {re.sub(r"[^\w-]", ".", Path(file).name) for file in files_in(tree) if ".so" in file}
        )
    )
    # In a file, because the list is longer than a command may be.
    macros = top / "macros.spec"
    macros.write_text(
        f"%global app_version {linux_version(version)}\n%global tree {tree}\n"
        f"%global bundled {bundled}\n"
        + (ROOT / "packaging" / "linux" / f"{PACKAGE}.spec").read_text("utf-8"),
        encoding="utf-8",
    )
    run("rpmbuild", "-bb", "--target", "x86_64", "--define", f"_topdir {top}", macros)
    built = list((top / "RPMS").rglob("*.rpm"))
    if len(built) != 1:
        sys.exit(f"error: rpmbuild made {len(built)} packages")
    output = PACKAGES / f"{PRODUCT}-{version}-1.x86_64.rpm"
    shutil.copy(built[0], output)
    return output


# The command line tool


def build_archive() -> Path:
    version = read_version()
    system = "windows-x64" if sys.platform == "win32" else "linux-x64"
    name = f"lvault-{version}-{system}"
    tree = fresh(WORK / "archive") / name
    shutil.copytree(PROGRAMS / "cli", tree, symlinks=True)
    shutil.copy(ROOT / "LICENSE", tree)
    shutil.copy(NOTICES, tree)
    shutil.copy(ROOT / "docs" / "CLI_DOWNLOAD.md", tree / "README.md")
    if sys.platform == "win32":
        output = PACKAGES / f"{name}.zip"
        with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
            for file in files_in(tree):
                archive.write(tree / file, f"{name}/{file}")
    else:
        output = PACKAGES / f"{name}.tar.gz"
        set_modes(tree)
        with gzip.open(output, "wb") as packed, tarfile.open(fileobj=packed, mode="w") as archive:
            archive.add(tree, name, filter=without_owner)
    return output


def without_owner(entry: tarfile.TarInfo) -> tarfile.TarInfo:
    entry.uid = entry.gid = 0
    entry.uname = entry.gname = "root"
    return entry


def main() -> None:
    parser = argparse.ArgumentParser(description="Build the packages of LorexisVault.")
    parser.add_argument("what", choices=("programs", "installers", "archive"))
    what = parser.parse_args().what
    PACKAGES.mkdir(parents=True, exist_ok=True)
    if what == "programs":
        build_programs()
        return
    if what == "archive":
        outputs = [build_archive()]
    elif sys.platform == "win32":
        tree = windows_tree()
        outputs = at_once(lambda: build_setup(tree), lambda: build_msi(tree))
    else:
        outputs = at_once(build_deb, build_rpm)
    for output in outputs:
        print(f"Wrote {output.name}: {output.stat().st_size / 1_000_000:.0f} MB")


if __name__ == "__main__":
    main()
