# PyInstaller: the desktop application and the command line tool, each in a
# folder of its own. Use scripts/package.py, which also checks the result.
#
# LOREXIS_E2E=1 adds a program that opens a debugging port for the end-to-end
# test. Packages never contain it.
import os
import re
import sys
from pathlib import Path

from PyInstaller.depend import bindepend
from PyInstaller.utils.hooks import collect_data_files

ROOT = Path(SPECPATH).parent
DESKTOP = ROOT / "apps" / "desktop"
WORK = Path(workpath).parents[1]
windows = sys.platform == "win32"

# Modules that the hooks would bring, but nothing uses.
EXCLUDES = ["tkinter", "unittest", "pydoc", "doctest", "lzma", "bz2"]
PLUGINS = {
    "egldeviceintegrations": (),
    "imageformats": ("qico",),
    "platforminputcontexts": ("composeplatforminputcontextplugin", "ibusplatforminputcontextplugin"),
    "platforms": ("qwindows", "qxcb", "qwayland", "qoffscreen"),
    "platformthemes": ("qgtk3", "qxdgdesktopportal"),
    "styles": ("qmodernwindowsstyle",),
    "wayland-decoration-client": ("",),
    "wayland-graphics-integration-client": ("",),
    "wayland-shell-integration": ("",),
    "xcbglintegrations": ("",),
}
"""The plugins to keep, by the start of their names."""


def name_of(entry):
    return entry[0].replace("\\", "/")


def ours(entry):
    """Whether a library belongs to Python or a locked package. Everything else
    comes from the build machine, and the packages depend on it instead."""
    if entry[2] == "SYMLINK":
        return True
    source = Path(entry[1]).resolve()
    prefixes = (sys.prefix, sys.base_prefix)
    return any(source.is_relative_to(Path(prefix).resolve()) for prefix in prefixes)


def from_python(entry):
    """Take a library of Python from Python. The hooks also search the PATH,
    where another program can have one of the same name."""
    own = Path(sys.base_prefix) / "DLLs" / Path(entry[0]).name
    if windows and not ours(entry) and own.is_file():
        return (own.name, str(own), entry[2])
    return entry


def refuse_gaps(binaries):
    """Stop if a file needs a library that is neither here nor in Windows."""
    present = {name_of(entry).rsplit("/", 1)[-1].lower() for entry in binaries}
    system = Path(os.environ["SYSTEMROOT"]) / "System32"
    for entry in binaries:
        for wanted, _ in bindepend.get_imports(entry[1]):
            name = Path(wanted).name.lower()
            if name not in present and not name.startswith("api-ms-") and not (system / name).exists():
                sys.exit(f"error: {name_of(entry)} needs {name}, which is missing")


def needed_from_qt(binaries):
    """The parts of Qt that the application loads. The hooks collect every
    library that some unused QML module could want."""
    in_qt = {
        name_of(entry): entry
        for entry in binaries
        if name_of(entry).startswith("PySide6/") and entry[2] != "SYMLINK"
    }
    by_file = {name.rsplit("/", 1)[1].lower(): name for name in in_qt}
    code = "".join(path.read_text("utf-8") for path in (ROOT / "lorexisvault").rglob("*.py"))
    modules = set(re.findall(r"from PySide6\.(\w+) import", code))
    # Loaded by the modules of the browser engine.
    modules |= {"QtNetwork", "QtPrintSupport"}
    todo = []
    for name in in_qt:
        parts, file = name.split("/"), name.rsplit("/", 1)[1]
        if len(parts) == 2 and file.split(".")[0] in modules and ".py" not in file.split(".")[0]:
            todo.append(name)
        elif "plugins" in parts:
            starts = PLUGINS.get(parts[-2], ())
            if file.removeprefix("lib").startswith(starts) and starts:
                todo.append(name)
        elif file.startswith("QtWebEngineProcess") or parts[1:] == ["__init__.py"]:
            todo.append(name)
    keep = set()
    while todo:
        name = todo.pop()
        if name in keep:
            continue
        keep.add(name)
        for wanted, _ in bindepend.get_imports(in_qt[name][1]):
            found = by_file.get(Path(wanted).name.lower())
            if found:
                todo.append(found)
    return [entry for entry in binaries if name_of(entry) not in in_qt or name_of(entry) in keep]


def wanted_data(entry):
    name = name_of(entry)
    if name.startswith("PySide6/"):
        return "/resources/" in name and "devtools" not in name and ".debug." not in name or (
            name.endswith("/qtwebengine_locales/en-US.pak")
        )
    return True


def analyse(script, datas=()):
    found = Analysis(
        [str(script)],
        pathex=[str(ROOT)],
        datas=[*collect_data_files("lorexisvault", excludes=["**/*.py"]), *datas],
        hookspath=[str(ROOT / "packaging" / "hooks")],
        excludes=EXCLUDES,
    )
    binaries = [from_python(entry) for entry in found.binaries]
    found.binaries = needed_from_qt([entry for entry in binaries if ours(entry)])
    if windows:
        refuse_gaps(found.binaries)
    found.datas = [entry for entry in found.datas if wanted_data(entry)]
    return found


def program(name, analysis, *, console, script=None):
    scripts = analysis.scripts
    if script:
        scripts = [entry for entry in scripts if entry[0].startswith("pyi")]
        scripts.append((script.stem, str(script), "PYSOURCE"))
    return EXE(
        PYZ(analysis.pure),
        scripts,
        exclude_binaries=True,
        name=name,
        console=console,
        icon=str(DESKTOP / "icons" / "icon.ico") if windows else None,
        version=str(WORK / f"{name}.version") if windows else None,
        upx=False,
    )


icon = "icon.ico" if windows else "icon.png"
datas = [(str(DESKTOP / "dist"), "interface"), (str(DESKTOP / "icons" / icon), "icons")]
app = analyse(ROOT / "packaging" / "desktop.py", datas=datas)
parts = [program("lorexis-vault", app, console=False), app.binaries, app.datas]
if os.environ.get("LOREXIS_E2E") == "1":
    script = DESKTOP / "e2e" / "app.py"
    parts.append(program("lorexis-vault-e2e", app, console=False, script=script))
COLLECT(*parts, name="desktop", upx=False)

cli = analyse(ROOT / "packaging" / "lvault.py")
COLLECT(program("lvault", cli, console=True), cli.binaries, cli.datas, name="cli", upx=False)
