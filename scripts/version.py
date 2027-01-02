"""Checks that every version in the repository agrees with the package.

    python scripts/version.py                 check all files
    python scripts/version.py --tag <tag>     also check a release tag
    python scripts/version.py --write         copy the version into the other files

``__version__`` in lorexisvault/__init__.py is the only one edited by hand.
Prints the version on standard output.
"""

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DESKTOP = ROOT / "apps" / "desktop"
NUMBER = r"(0|[1-9]\d*)"
VERSION = re.compile(
    rf"{NUMBER}\.{NUMBER}\.{NUMBER}(?:-(alpha|beta|rc)\.([1-9]\d{{0,3}}))?", re.ASCII
)
# Windows Installer versions are four numbers and have no prerelease part.
# Ranks keep them in release order: alpha.N, then beta.N, then rc.N, then final.
RANK = {"alpha": 0, "beta": 10_000, "rc": 20_000}
FINAL = 30_000


def read_version() -> str:
    source = (ROOT / "lorexisvault" / "__init__.py").read_text("utf-8")
    found = re.search(r'^__version__ = "([^"]+)"$', source, re.MULTILINE)
    if found is None:
        raise SystemExit("error: lorexisvault/__init__.py has no __version__")
    return found[1]


def windows_version(version: str) -> str | None:
    """The version as four numbers, or ``None`` if a package format refuses it."""
    match = VERSION.fullmatch(version)
    if match is None:
        return None
    major, minor, patch, stage, number = match.groups()
    if int(major) > 255 or int(minor) > 255 or int(patch) > 65_535:
        return None
    build = RANK[stage] + int(number) if stage else FINAL
    return f"{major}.{minor}.{patch}.{build}"


def linux_version(version: str) -> str:
    """The version for DEB and RPM. A tilde sorts first, so a prerelease is
    older than its release."""
    return version.replace("-", "~", 1)


def main() -> None:
    parser = argparse.ArgumentParser(description="Check the versions.")
    parser.add_argument("--tag")
    parser.add_argument("--write", action="store_true")
    options = parser.parse_args()

    version = read_version()
    if windows_version(version) is None:
        sys.exit(
            f"error: version '{version}' is not X.Y.Z or X.Y.Z-(alpha|beta|rc).N "
            "with values every package format accepts"
        )
    problems = []
    for path in (DESKTOP / "package.json", DESKTOP / "package-lock.json"):
        content = json.loads(path.read_text("utf-8"))
        places = [content]
        if "packages" in content:
            places.append(content["packages"][""])
        if options.write:
            for place in places:
                place["version"] = version
            text = json.dumps(content, indent=2, ensure_ascii=False)
            path.write_text(text + "\n", encoding="utf-8", newline="\n")
        found = {place["version"] for place in places}
        if found != {version}:
            problems.append(f"{path.name} has version {', '.join(sorted(found))}, not {version}")
    if options.tag not in {None, f"v{version}", f"desktop-v{version}"}:
        problems.append(f"tag '{options.tag}' is neither 'v{version}' nor 'desktop-v{version}'")
    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    if problems:
        sys.exit(1)
    print(version)


if __name__ == "__main__":
    main()
