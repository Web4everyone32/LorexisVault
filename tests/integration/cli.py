"""Runs ``lvault`` against its own directory. Every secret is synthetic.

Commands run in this process unless ``LVAULT_BINARY`` names a built
executable, so the same tests also check a packaged program.
"""

import io
import json
import os
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import pytest

from lorexisvault.cli import console
from lorexisvault.cli.main import main

BINARY = os.environ.get("LVAULT_BINARY")
COMMAND = [BINARY] if BINARY else [sys.executable, "-m", "lorexisvault.cli"]
ROOT = Path(__file__).parents[2]

PASSPHRASE = "synthetic-vault-passphrase-41"
MINIMUM = ("--kdf-profile", "minimum")


@dataclass(frozen=True, slots=True)
class Result:
    code: int
    out: str
    err: str


def lines(*values: str) -> str:
    return "".join(f"{value}\n" for value in values)


def environment(directory: Path) -> dict[str, str]:
    """Point every location ``lvault`` uses into ``directory``."""
    data = str(directory / "data")
    return dict.fromkeys(("APPDATA", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "HOME"), data)


def process_environment(directory: Path) -> dict[str, str]:
    inherited = {k: v for k, v in os.environ.items() if k not in ("LVAULT_VAULT", "LVAULT_CONFIG")}
    return {**inherited, "PYTHONPATH": str(ROOT), **environment(directory)}


class Sandbox:
    def __init__(self, directory: Path, patch: pytest.MonkeyPatch) -> None:
        self.dir = directory
        self.vault = directory / "vault.lvault"
        self.transcript = ""
        """Everything printed, to check for leaked secrets."""
        self._patch = patch
        for name, value in environment(directory).items():
            patch.setenv(name, value)
        for name in ("LVAULT_VAULT", "LVAULT_CONFIG"):
            patch.delenv(name, raising=False)
        patch.setattr(console, "stdin_is_terminal", lambda: False)

    def run(self, *args: str | Path, stdin: str | bytes = "") -> Result:
        """Run ``lvault`` with these arguments and standard input."""
        given = stdin.encode() if isinstance(stdin, str) else stdin
        result = self._spawn(args, given) if BINARY else self._call(args, given)
        self.transcript += result.out + result.err
        return result

    def _spawn(self, args: Sequence[str | Path], stdin: bytes) -> Result:
        done = subprocess.run([*COMMAND, *args], input=stdin, capture_output=True, check=False)
        return Result(done.returncode, done.stdout.decode(), done.stderr.decode())

    def _call(self, args: Sequence[str | Path], stdin: bytes) -> Result:
        source = self.dir / "stdin"
        source.write_bytes(stdin)
        out, err = io.BytesIO(), io.BytesIO()
        with source.open(encoding="utf-8") as file, self._patch.context() as patch:
            patch.setattr(sys, "stdin", file)
            patch.setattr(sys, "stdout", io.TextIOWrapper(out))
            patch.setattr(sys, "stderr", io.TextIOWrapper(err))
            code = main([str(arg) for arg in args])
            sys.stdout.flush()
            sys.stderr.flush()
            result = Result(int(code), out.getvalue().decode(), err.getvalue().decode())
        source.unlink()
        return result

    def on_vault(self, *args: str | Path, stdin: str = "") -> Result:
        return self.run("--vault", self.vault, "--passphrase-stdin", *args, stdin=stdin)

    def plain(self, *args: str | Path, code: int = 0) -> Result:
        """Run a command whose only secret is the vault passphrase."""
        return expect(self.on_vault(*args, stdin=lines(PASSPHRASE)), code)

    def init(self) -> None:
        expect(self.on_vault("init", *MINIMUM, stdin=lines(PASSPHRASE, PASSPHRASE)), 0)

    def add(self, title: str, password: str, *extra: str) -> str:
        """Add an entry and return its short identifier."""
        result = self.on_vault("add", title, *extra, stdin=lines(PASSPHRASE, password, password))
        return expect(result, 0).out.split()[2]


def expect(result: Result, code: int) -> Result:
    assert result.code == code, json.dumps([result.out, result.err])
    return result


def vault_bytes(vault: Path) -> bytes:
    """Every byte of the vault and of any sidecar."""
    sidecars = (Path(f"{vault}{suffix}") for suffix in ("-journal", "-wal", "-shm"))
    return vault.read_bytes() + b"".join(path.read_bytes() for path in sidecars if path.exists())


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Sandbox:
    return Sandbox(tmp_path, monkeypatch)


@pytest.fixture
def ready(box: Sandbox) -> Sandbox:
    """A sandbox with an empty vault."""
    box.init()
    return box
