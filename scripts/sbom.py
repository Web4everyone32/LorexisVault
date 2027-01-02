"""Writes one CycloneDX 1.5 document for the desktop application.

    python scripts/sbom.py --out <file> [--commit <sha>]

It lists the locked Python and npm packages, the Rust crates and OpenSSL inside
the cryptography package, the Python runtime, and the browser engine. Install
requirements/package.txt and run ``npm ci`` first.
"""

import argparse
import json
import platform
import re
import shutil
import sqlite3
import ssl
import subprocess
import sys
import uuid
from datetime import UTC, datetime
from importlib.metadata import distribution
from pathlib import Path
from typing import Any

from PySide6.QtWebEngineCore import (
    qWebEngineChromiumSecurityPatchVersion,
    qWebEngineChromiumVersion,
)
from version import read_version

ROOT = Path(__file__).resolve().parents[1]
DESKTOP = ROOT / "apps" / "desktop"
HOMEPAGE = "https://github.com/Web4everyone32/LorexisVault"
# Its base CSS and the styles it generates are part of the interface.
BUNDLED_TOOL = "tailwindcss"

type Component = dict[str, Any]
type Graph = dict[str, set[str]]


def own(name: str, value: str) -> dict[str, str]:
    return {"name": f"lorexisvault:{name}", "value": value}


def library(name: str, version: str, terms: str, purl: str, **more: object) -> Component:
    return {
        "type": "library",
        "bom-ref": purl,
        "name": name,
        "version": version,
        "scope": "required",
        "licenses": [{"expression": terms}],
        "purl": purl,
        **more,
    }


def locked(name: str) -> dict[str, tuple[str, list[str]]]:
    """Each package of a lock, with its version and hashes."""
    text = (ROOT / "requirements" / f"{name}.txt").read_text("utf-8")
    found = {}
    for block in re.split(r"^(?=[a-z0-9])", text, flags=re.MULTILINE)[1:]:
        match = re.match(r"([a-z0-9-]+)==([^\s;]+)", block)
        if match is None:
            sys.exit(f"error: unexpected entry in {name}.txt: {block.splitlines()[0]}")
        found[match[1]] = (match[2], re.findall(r"sha256:([0-9a-f]{64})", block))
    return found


def python_parts(graph: Graph, root: str) -> list[Component]:
    packages = locked("app")
    purls = {name: f"pkg:pypi/{name}@{version}" for name, (version, _) in packages.items()}
    parts = []
    for name, (version, hashes) in packages.items():
        package = distribution(name)
        parts.append(
            library(
                name,
                version,
                package.metadata["License-Expression"],
                purls[name],
                properties=[
                    own("ecosystem", "pypi"),
                    own("hashes", "sha256 of each accepted wheel or archive: " + " ".join(hashes)),
                ],
            )
        )
        needs = {
            re.split(r"[^a-z0-9-]", need.lower().replace("_", "-"), maxsplit=1)[0]
            for need in package.requires or []
            if "extra ==" not in need
        }
        graph[purls[name]] = {purls[need] for need in needs if need in purls}
        graph[root].add(purls[name])
    return parts


def crypto_parts(graph: Graph) -> list[Component]:
    """What the wheel of cryptography says it was built from."""
    package = distribution("cryptography")
    parent = f"pkg:pypi/cryptography@{package.version}"
    parts = []
    crates = json.loads(package.read_text("sboms/cryptography-rust.cyclonedx.json") or "")
    for crate in crates["components"]:
        if crate["name"].startswith("cryptography"):
            continue
        purl = f"pkg:cargo/{crate['name']}@{crate['version']}"
        parts.append(
            {
                "type": "library",
                "bom-ref": purl,
                "name": crate["name"],
                "version": crate["version"],
                "scope": crate.get("scope", "required"),
                "licenses": crate.get("licenses", []),
                "hashes": crate.get("hashes", []),
                "purl": purl,
                "properties": [
                    own("ecosystem", "cargo"),
                    own("use", "Compiled into the wheel of cryptography by its authors."),
                ],
            }
        )
    for item in json.loads(package.read_text("sboms/sbom.json") or "")["components"]:
        purl = f"pkg:generic/{item['name']}@{item['version']}"
        parts.append(
            library(
                item["name"],
                item["version"],
                "Apache-2.0",
                purl,
                hashes=item.get("hashes", []),
                description="Linked into the cryptography package.",
            )
        )
    for part in parts:
        graph[part["bom-ref"]] = set()
        graph[parent].add(part["bom-ref"])
    return parts


def npm_parts(graph: Graph, root: str) -> list[Component]:
    npm = shutil.which("npm")
    if npm is None:
        sys.exit("error: npm is not installed")

    command = [npm, "sbom", "--sbom-format=cyclonedx", "--package-lock-only"]
    output = subprocess.run(command, cwd=DESKTOP, stdout=subprocess.PIPE, check=True).stdout
    everything: dict[str, Any] = json.loads(output)
    lock = json.loads((DESKTOP / "package-lock.json").read_text("utf-8"))["packages"]

    def in_bundle(part: Component) -> bool:
        # npm's own --omit=dev also drops React, because development tools want it too.
        places = [
            item["value"]
            for item in part.get("properties", [])
            if item["name"] == "cdx:npm:package:path"
        ]
        return any(not {"dev", "devOptional"} & lock[place].keys() for place in places)

    parts = [part for part in everything["components"] if in_bundle(part)]
    missing = lock[""]["dependencies"].keys() - {
        item["value"].removeprefix("node_modules/") for part in parts for item in part["properties"]
    }
    if missing:
        sys.exit(f"error: the list lacks {', '.join(sorted(missing))}")
    tool = next(item for item in everything["components"] if item["name"] == BUNDLED_TOOL)
    parts.append({**tool, "scope": "required"})
    references = {part["bom-ref"] for part in parts}
    top = everything["metadata"]["component"]["bom-ref"]
    for part in parts:
        part["properties"] = [*part.get("properties", []), own("ecosystem", "npm")]
    for entry in everything["dependencies"]:
        if entry["ref"] in references | {top}:
            target = root if entry["ref"] == top else entry["ref"]
            graph.setdefault(target, set()).update(references & set(entry.get("dependsOn", [])))
    graph[tool["bom-ref"]] = set()
    graph[root].add(tool["bom-ref"])
    return parts


def runtime_parts(graph: Graph, root: str) -> list[Component]:
    python = platform.python_version()
    engine = str(qWebEngineChromiumVersion())
    fixes = str(qWebEngineChromiumSecurityPatchVersion())
    installer = distribution("pyinstaller").version
    openssl = ssl.OPENSSL_VERSION.split()[1]
    database = sqlite3.sqlite_version
    cpython = f"pkg:generic/cpython@{python}"
    qt = f"pkg:pypi/pyside6-webengine@{distribution('pyside6-webengine').version}"
    bootloader = f"pkg:pypi/pyinstaller@{installer}"
    parts = [
        library(
            "cpython",
            python,
            "PSF-2.0",
            cpython,
            description="From https://github.com/astral-sh/python-build-standalone",
        ),
        library("openssl", openssl, "Apache-2.0", f"pkg:generic/openssl@{openssl}?in=cpython"),
        library("sqlite", database, "blessing", f"pkg:generic/sqlite@{database}"),
        library(
            "chromium",
            engine,
            "BSD-3-Clause",
            f"pkg:generic/chromium@{engine}",
            description=(
                f"The parts that Qt WebEngine contains, with security fixes up to {fixes}"
            ),
        ),
        library(
            "pyinstaller",
            installer,
            "GPL-2.0-or-later WITH Bootloader-exception",
            bootloader,
            description="Its start program is part of each executable.",
        ),
    ]
    for part in parts:
        graph[part["bom-ref"]] = set()
    graph[root] |= {cpython, bootloader}
    graph[cpython] = {parts[1]["bom-ref"], parts[2]["bom-ref"]}
    graph[qt].add(parts[3]["bom-ref"])
    return parts


def main() -> None:
    parser = argparse.ArgumentParser(description="Write the SBOM.")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--commit")
    options = parser.parse_args()

    version = read_version()
    root = f"lorexisvault:application@{version}"
    graph: Graph = {root: set()}
    components = [
        *python_parts(graph, root),
        *crypto_parts(graph),
        *npm_parts(graph, root),
        *runtime_parts(graph, root),
    ]
    components.sort(key=lambda component: component["bom-ref"])
    references = [root, *(component["bom-ref"] for component in components)]
    if len(set(references)) != len(references):
        sys.exit("error: a component is listed twice")
    for name, needs in graph.items():
        unknown = ({name} | needs) - set(references)
        if unknown:
            sys.exit(f"error: unknown components in the graph: {', '.join(sorted(unknown))}")

    gaps = (
        "The other libraries inside Qt, Chromium and the Python runtime are not listed. "
        "third-party-notices.txt names them.",
        "The parts of NSIS and WiX in the Windows installers and the Microsoft C and C++ runtime "
        "are not listed.",
        "The Linux packages name the system libraries that they need as dependencies.",
    )
    document = {
        "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {
                "components": [
                    {"type": "application", "name": "scripts/sbom.py", "version": version}
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": root,
                "name": "LorexisVault",
                "version": version,
                "licenses": [{"expression": "Apache-2.0"}],
                "externalReferences": [{"type": "vcs", "url": HOMEPAGE}],
            },
            "properties": [
                *([own("commit", options.commit)] if options.commit else []),
                *(own("gap", gap) for gap in gaps),
            ],
        },
        "components": components,
        "dependencies": [
            {"ref": name, "dependsOn": sorted(needs)} for name, needs in sorted(graph.items())
        ],
    }
    text = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
    options.out.write_text(text, encoding="utf-8", newline="\n")
    print(f"Wrote {options.out}: {len(components)} components")


if __name__ == "__main__":
    main()
