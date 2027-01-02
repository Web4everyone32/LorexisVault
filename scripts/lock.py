"""Writes the locked requirements from pyproject.toml. Needs uv.

    python scripts/lock.py             keep the locked versions where possible
    python scripts/lock.py --upgrade   take the newest allowed versions

Every lock holds hashes for Windows and Linux, and CI installs from wheels only.
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCKS = {
    "app": [],
    "package": ["--group", "package"],
    "dev": ["--group", "dev"],
}


def main() -> None:
    upgrade = sys.argv[1:] == ["--upgrade"]
    if sys.argv[1:] and not upgrade:
        sys.exit("usage: lock.py [--upgrade]")
    # The larger lock decides, so that all of them agree.
    for name, groups in reversed(LOCKS.items()):
        output = f"requirements/{name}.txt"
        command = ["uv", "pip", "compile", "--quiet", "--universal", "--generate-hashes"]
        command += ["--python", sys.executable, "--python-version", "3.12"]
        command += ["--no-annotate", "--no-emit-index-url"]
        command += ["--custom-compile-command", "python scripts/lock.py"]
        command += ["pyproject.toml", "--extra", "desktop", *groups, "--output-file", output]
        if name != "dev":
            command += ["--constraint", "requirements/dev.txt"]
        if upgrade:
            command.append("--upgrade")
        subprocess.run(command, cwd=ROOT, check=True)
        print(f"Wrote {output}")
    # The tool itself, which scripts/ci-setup.sh installs with pip.
    command = ["uv", "pip", "compile", "--quiet", "--universal", "--generate-hashes"]
    command += ["--python", sys.executable, "--python-version", "3.10", "--no-annotate"]
    command += ["--custom-compile-command", "python scripts/lock.py"]
    command += ["requirements/uv.in", "--output-file", "requirements/uv.txt"]
    subprocess.run(command, cwd=ROOT, check=True)
    print("Wrote requirements/uv.txt")


if __name__ == "__main__":
    main()
