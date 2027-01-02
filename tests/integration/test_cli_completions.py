"""The completion scripts, parsed by their shells where those are installed.

With ``LVAULT_REQUIRE_INTERACTIVE_CHECKS=1`` a missing shell fails the test
instead of skipping it, so CI cannot pass without the check.
"""

import base64
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from lorexisvault.cli.completions import SHELLS, script
from lorexisvault.cli.specs import COMMANDS, KDF_PROFILE

from .cli import Sandbox, box, expect

__all__ = ["box"]


def installed(program: str) -> str:
    found = shutil.which(program)
    if found is None:
        if os.environ.get("LVAULT_REQUIRE_INTERACTIVE_CHECKS") == "1":
            pytest.fail(f"{program} is required but not installed")
        pytest.skip(f"{program} is not installed")
    return found


@pytest.mark.parametrize("shell", SHELLS)
def test_every_script_offers_every_command_and_visible_option(box: Sandbox, shell: str) -> None:
    result = expect(box.run("completions", shell), 0)
    assert result.err == ""
    text = result.out
    assert text == script(shell)
    for spec in COMMANDS:
        assert spec.name in text
        for option in spec.options:
            if option is not KDF_PROFILE:
                name = option.name.removeprefix("--")
                assert (f"-l {name}" if shell == "fish" else option.name) in text
    assert "passphrase-stdin" in text
    assert "kdf-profile" not in text


def test_scripts_register_themselves(box: Sandbox) -> None:
    start = {
        "bash": "complete -o bashdefault -o default -F _lvault lvault",
        "zsh": "#compdef lvault\n",
        "fish": "complete -c lvault -n __fish_use_subcommand -a init",
        "powershell": "Register-ArgumentCompleter -Native -CommandName lvault",
    }
    for shell, text in start.items():
        assert text in box.run("completions", shell).out


def test_unknown_or_missing_shells_are_refused_without_echo(box: Sandbox) -> None:
    secret = "synthetic-shell-name"
    for args in ([], [secret], ["bash", "zsh"], ["--vault"]):
        result = expect(box.run("completions", *args), 2)
        assert result.out == ""
        assert secret not in result.err


@pytest.mark.skipif(sys.platform == "win32", reason="bash on Windows may be the WSL launcher")
@pytest.mark.parametrize("shell", ["bash", "zsh", "fish"])
def test_unix_scripts_parse(tmp_path: Path, shell: str) -> None:
    program = installed(shell)
    path = tmp_path / "script"
    path.write_text(script(shell) or "", "utf-8")
    done = subprocess.run([program, "-n", path], capture_output=True, check=False)
    assert done.returncode == 0, done.stderr


def test_powershell_loads_the_script_and_completes(tmp_path: Path) -> None:
    program = installed("powershell" if sys.platform == "win32" else "pwsh")
    path = str(tmp_path / "script.ps1").replace("'", "''")
    Path(path).write_text(script("powershell") or "", "utf-8")
    probe = f"""
$ErrorActionPreference = 'Stop'
$errors = $null
[System.Management.Automation.Language.Parser]::ParseFile('{path}', [ref]$null, [ref]$errors) | Out-Null
if ($errors.Count -gt 0) {{ $errors | ForEach-Object {{ $_.Message }}; exit 3 }}
Get-Content -Raw -LiteralPath '{path}' | Invoke-Expression
foreach ($line in @('lvault versi', 'lvault list --fav', 'lvault --vault x.lvault rot', 'lvault completions po')) {{
    $result = TabExpansion2 -inputScript $line -cursorColumn $line.Length
    Write-Output (($result.CompletionMatches | ForEach-Object {{ $_.CompletionText }}) -join ',')
}}
"""  # noqa: E501
    # -EncodedCommand avoids both quoting and the script execution policy.
    encoded = base64.b64encode(probe.encode("utf-16-le"))
    done = subprocess.run(
        [program, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert done.stdout.split() == ["version", "--favorites", "rotate-key", "powershell"]
