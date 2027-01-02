"""Writes the license notices of the third-party code inside the packages.

    python scripts/notices.py            write the file
    python scripts/notices.py --check    fail if the committed file is stale

The texts come from the installed Python packages, apps/desktop/node_modules,
and packaging/licenses, which holds those that no package contains. Install
requirements/package.txt and run ``npm ci`` first; this script uses no network.
A package without a license text, or with a license that is not in ALLOWED, is
an error. The output is the same on every machine.
"""

import argparse
import json
import re
import sys
from dataclasses import dataclass
from importlib.metadata import Distribution, distribution
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DESKTOP = ROOT / "apps" / "desktop"
LICENSES = ROOT / "packaging" / "licenses"
OUTPUT = DESKTOP / "src" / "generated" / "third-party-notices.txt"

ALLOWED = {
    "0BSD",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "MIT",
    "MIT-0",
    "OFL-1.1",
    "Unicode-3.0",
    "Zlib",
}
QT = "LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only"
# Packages with another license, each after a review of its terms.
REVIEWED = {
    "pyside6-addons": QT,
    "pyside6-essentials": QT,
    "pyside6-webengine": QT,
    "shiboken6": QT,
}
# Development packages whose own code or CSS is copied into the bundle.
BUNDLED_TOOLS = ("tailwindcss", "vite", "rolldown")
LICENSE_FILE = re.compile(
    r"(?i)(licen[cs]es?|copying|copyright|notice|unlicense|authors|third-party-licenses?|ofl)"
    r"([-_. ]|$)"
)
OTHER_FOLDERS = {"node_modules", "test", "tests", "example", "examples", "assets", "doc", "docs"}
CODE = {".js", ".mjs", ".cjs", ".ts", ".json"}
# Libraries inside the Python runtime, and the files with their texts.
RUNTIME = {
    "bzip2": "bzip2",
    "Expat": "expat",
    "libedit": "libedit",
    "libffi": "libffi",
    "liblzma": "liblzma",
    "libmpdec": "mpdecimal",
    "libuuid": "libuuid",
    "ncurses": "ncurses",
    "OpenSSL": "openssl-3",
    "SQLite": "sqlite",
    "zlib": "zlib",
}


@dataclass(frozen=True, slots=True)
class Part:
    name: str
    license: str
    source: str
    texts: tuple[str, ...]
    note: str = ""


class Notices:
    def __init__(self) -> None:
        self.problems: list[str] = []
        # Two texts are the same if only white space differs.
        self.texts: dict[str, str] = {}

    def add(self, raw: str, owner: str) -> str:
        text = "\n".join(line.rstrip() for line in raw.removeprefix("\ufeff").splitlines())
        text = text.strip("\n")
        key = " ".join(text.split())
        if not key:
            self.problems.append(f"{owner} has an empty license file")
        self.texts.setdefault(key, text)
        return key

    def add_file(self, path: Path, owner: str) -> str:
        return self.add(path.read_text("utf-8"), owner)

    def check_license(self, name: str, expression: str) -> None:
        if REVIEWED.get(name.lower()) == expression:
            return
        # Every part of an AND, and one alternative of each OR.
        for needed in expression.replace("(", "").replace(")", "").split(" AND "):
            if not ALLOWED.intersection(needed.split(" OR ")):
                self.problems.append(f"{name} has the license '{expression}', which is not allowed")
                return


def python_packages(notices: Notices) -> list[Part]:
    lock = (ROOT / "requirements" / "app.txt").read_text("utf-8")
    parts = []
    for name, version in re.findall(r"^([a-z0-9-]+)==([^\s;]+)", lock, re.MULTILINE):
        package = distribution(name)
        if package.version != version:
            notices.problems.append(f"{name} {package.version} is installed, not {version}")
        terms = package.metadata["License-Expression"]
        notices.check_license(name, terms)
        if name in REVIEWED:
            keys = [
                notices.add_file(LICENSES / f"{text}.txt", name) for text in ("LGPL-3.0", "GPL-3.0")
            ]
        else:
            keys = [
                notices.add(text, name)
                for file in package.metadata.get_all("License-File") or []
                if (text := package.read_text(f"licenses/{file}"))
            ]
        if not keys:
            notices.problems.append(f"{name} has no license text")
        source = f"https://pypi.org/project/{name}/{version}/"
        parts.append(Part(f"{name} {version}", terms, source, tuple(keys)))
    return parts


def crates(notices: Notices) -> list[Part]:
    """The Rust code that is compiled into the wheels of cryptography."""
    package = distribution("cryptography")
    apache = notices.add(package_text(package, "licenses/LICENSE.APACHE"), "cryptography")
    content = json.loads(package_text(package, "sboms/cryptography-rust.cyclonedx.json"))
    parts = []
    for item in sorted(content["components"], key=lambda item: (item["name"], item["version"])):
        name, version = item["name"], item["version"]
        if name.startswith("cryptography") or item.get("scope") == "excluded":
            continue
        terms = " AND ".join(
            entry.get("expression") or entry["license"]["id"] for entry in item["licenses"]
        )
        notices.check_license(name, terms)
        keys = [apache] if "Apache-2.0" in terms else []
        own = LICENSES / "crates" / f"{name.removesuffix('_derive')}.txt"
        if own.is_file():
            keys.append(notices.add_file(own, name))
        if not keys:
            notices.problems.append(f"the crate {name} has no text in packaging/licenses/crates")
        source = f"https://crates.io/crates/{name}/{version}"
        author = item.get("author") or ""
        note = "By " + re.sub(r"\s*<[^>]*>", "", author) if author else ""
        parts.append(Part(f"{name} {version}", terms, source, tuple(keys), note))
    return parts


def package_text(package: Distribution, file: str) -> str:
    text = package.read_text(file)
    if text is None:
        raise SystemExit(f"error: {package.name} has no {file}")
    return text


def license_files(folder: Path) -> list[Path]:
    found: list[Path] = []
    for item in sorted(folder.iterdir(), key=lambda item: item.name):
        if item.is_dir():
            if item.name.lower() not in OTHER_FOLDERS:
                found += license_files(item)
        elif LICENSE_FILE.match(item.name) and item.suffix not in CODE:
            found.append(item)
    return found


def npm_packages(notices: Notices) -> list[Part]:
    lock = json.loads((DESKTOP / "package-lock.json").read_text("utf-8"))["packages"]
    parts = []
    tools = set(BUNDLED_TOOLS)
    for path, entry in lock.items():
        name = path.rpartition("node_modules/")[2]
        tool = name in BUNDLED_TOOLS and path == f"node_modules/{name}"
        # Type declarations produce no code.
        if not path or name.startswith("@types/"):
            continue
        if (entry.get("dev") or entry.get("devOptional")) and not tool:
            continue
        tools.discard(name)
        folder = DESKTOP / path
        version = entry["version"]
        try:
            installed = json.loads((folder / "package.json").read_text("utf-8"))["version"]
        except FileNotFoundError:
            installed = "nothing"
        if installed != version:
            notices.problems.append(f"{path}: {installed} is installed, not {version}; run npm ci")
            continue
        keys = []
        for file in license_files(folder):
            text = file.read_text("utf-8")
            if name == "vite":
                # Then follow the notices of code that runs only in the build tool.
                text = re.split(r"(?m)^# Licenses of bundled dependencies$", text)[0]
            keys.append(notices.add(text, name))
        terms = entry.get("license", "")
        notices.check_license(name, terms)
        if not keys:
            notices.problems.append(f"{name} {version} has no license file")
        source = f"https://www.npmjs.com/package/{name}/v/{version}"
        parts.append(Part(f"{name} {version}", terms, source, tuple(dict.fromkeys(keys))))
    for name in tools:
        notices.problems.append(f"{name} is not in the lockfile")
    return sorted(parts, key=lambda part: part.name)


def other_parts(notices: Notices) -> list[Part]:
    parts = [
        Part(
            "shadcn/ui components",
            "MIT",
            "https://github.com/shadcn-ui/ui/blob/6ea6856f5a1082d4d9c231559b6bc3ee73827493/LICENSE.md",
            (notices.add_file(LICENSES / "shadcn-ui.txt", "shadcn/ui"),),
            "Copied into apps/desktop/src/components/ui and changed there.",
        ),
        Part(
            "CPython 3.13",
            "PSF-2.0",
            "https://www.python.org/",
            (notices.add_file(LICENSES / "python" / "cpython.txt", "CPython"),),
            "The Python runtime, from https://github.com/astral-sh/python-build-standalone",
        ),
        Part(
            f"PyInstaller {distribution('pyinstaller').version} start program",
            "GPL-2.0-or-later WITH Bootloader-exception",
            "https://pyinstaller.org/",
            (
                notices.add(
                    package_text(distribution("pyinstaller"), "licenses/COPYING.txt"), "PyInstaller"
                ),
            ),
            "The exception allows its use in programs with any license.",
        ),
    ]
    for name, file in RUNTIME.items():
        text = notices.add_file(LICENSES / "python" / f"{file}.txt", name)
        parts.append(Part(name, "see the text", "", (text,), "Part of the Python runtime."))
    built = json.loads(package_text(distribution("cryptography"), "sboms/sbom.json"))
    for item in built["components"]:
        apache = package_text(distribution("cryptography"), "licenses/LICENSE.APACHE")
        parts.append(
            Part(
                f"{item['name']} {item['version']}",
                "Apache-2.0",
                "https://www.openssl.org/",
                (notices.add(apache, "OpenSSL"),),
                "Part of the cryptography package.",
            )
        )
    return sorted(parts, key=lambda part: part.name.lower())


def qt_notices(notices: Notices) -> str:
    """Qt's own collection, with each repeated text only once."""
    content = (LICENSES / "qt.txt").read_text("utf-8")
    version = distribution("pyside6-essentials").version
    if f"Qt {version} " not in content.partition("\n")[0]:
        notices.problems.append(f"packaging/licenses/qt.txt is not for Qt {version}")
    return content.strip()


def listing(parts: list[Part], numbers: dict[str, int]) -> str:
    blocks = []
    for part in parts:
        texts = " ".join(f"[{numbers[key]}]" for key in part.texts)
        lines = [part.name, f"  License: {part.license}", f"  Text: {texts}"]
        lines += [f"  {line}" for line in (part.source, part.note) if line]
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks)


def document(notices: Notices) -> tuple[str, str]:
    own = notices.add_file(ROOT / "LICENSE", "LorexisVault")
    sections = {
        "Runtime and other components": other_parts(notices),
        "Python packages": python_packages(notices),
        "Rust code inside the cryptography package": crates(notices),
        "Interface packages (npm)": npm_packages(notices),
    }
    keys = [own] + [key for parts in sections.values() for part in parts for key in part.texts]
    numbers = {key: index for index, key in enumerate(dict.fromkeys(keys), 1)}
    rule = "=" * 78
    blocks = [INTRODUCTION.strip()]
    for title, parts in sections.items():
        blocks += [f"{rule}\n{title}\n{rule}", listing(parts, numbers)]
    blocks.append(f"{rule}\nTexts\n{rule}")
    blocks += [f"{'-' * 78}\n[{number}]\n\n{notices.texts[key]}" for key, number in numbers.items()]
    blocks.append(f"{rule}\nCode inside Qt and its browser engine\n{rule}")
    blocks.append(qt_notices(notices))
    summary = ", ".join(f"{len(parts)} in '{title}'" for title, parts in sections.items())
    return "\n\n".join(blocks) + "\n", f"{summary}, {len(numbers)} texts"


INTRODUCTION = """
LorexisVault: license and third-party notices

LorexisVault is licensed under the Apache License, Version 2.0, text [1].
Copyright LorexisVault contributors.

It contains the third-party software listed below. The numbers point to the
full texts. Where a package offers a choice of licenses, LorexisVault uses the
first one whose text is given.

Qt and Qt for Python (PySide6, Shiboken) are used under the GNU Lesser General
Public License, version 3. They are separate library files in the installed
folder, unchanged from the packages on https://pypi.org, and you may replace
them with your own build of the same version. Their source code is at
https://download.qt.io/official_releases/ and https://code.qt.io. LorexisVault
does not restrict modification of these libraries, or reverse engineering to
debug such a modification.

The lists cover every supported system. Some packages are used on one only, and
the command line tool contains neither Qt nor the interface.

This file does not cover programs that only build the application, system
libraries that the Linux packages depend on but do not contain, the parts of
NSIS and WiX in the Windows installers, and the Microsoft C and C++ runtime.
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Write the third-party notices.")
    parser.add_argument("--check", action="store_true")
    options = parser.parse_args()

    notices = Notices()
    content, summary = document(notices)
    for problem in notices.problems:
        print(f"error: {problem}", file=sys.stderr)
    if notices.problems:
        sys.exit(1)
    if options.check:
        if not OUTPUT.is_file() or OUTPUT.read_text("utf-8") != content:
            sys.exit(f"error: {OUTPUT.name} is stale; run python scripts/notices.py and commit it")
        print(f"The third-party notices are current: {summary}")
    else:
        OUTPUT.parent.mkdir(parents=True, exist_ok=True)
        OUTPUT.write_text(content, encoding="utf-8", newline="\n")
        print(f"Wrote {OUTPUT.name}: {summary}")


if __name__ == "__main__":
    main()
