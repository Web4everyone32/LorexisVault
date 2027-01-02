"""Where the vault and the configuration file are.

The vault path comes from ``--vault``, then ``LVAULT_VAULT``, then the
``vault`` key of the configuration file, then the platform's default.
"""

import enum
import os
import sys
from collections.abc import Callable, Mapping
from pathlib import Path

from .errors import rejected, runtime, usage

type Environment = Mapping[str, str]


class Source(enum.Enum):
    """Where the vault path came from."""

    FLAG = "--vault option"
    ENV = "LVAULT_VAULT environment variable"
    CONFIG = "configuration file"
    DEFAULT = "platform default"


def vault_path(
    flag: str | None,
    configured: Callable[[], Path | None],
    env: Environment = os.environ,
) -> tuple[Path, Source]:
    """Resolve the vault path.

    ``configured`` reads the configuration file. It is called only when the
    option and the environment variable are both absent.
    """
    if flag is not None:
        if not flag:
            raise usage("--vault needs a non-empty path")
        return Path(flag), Source.FLAG
    if given := env.get("LVAULT_VAULT"):
        return Path(given), Source.ENV
    if path := configured():
        return path, Source.CONFIG
    if sys.platform == "win32" or sys.platform == "darwin":
        directory = _application_directory(env)
    else:
        directory = _xdg_directory(env, "XDG_DATA_HOME", ".local/share")
    if directory is None:
        raise runtime(
            "cannot determine the default vault location; use --vault or set LVAULT_VAULT"
        )
    return directory / "vault.lvault", Source.DEFAULT


def config_path(env: Environment = os.environ) -> Path:
    """``LVAULT_CONFIG``, or a file in the platform's directory."""
    if given := env.get("LVAULT_CONFIG"):
        path = Path(given)
        if not path.is_absolute():
            raise rejected("LVAULT_CONFIG must be an absolute path")
        return path
    if sys.platform == "win32" or sys.platform == "darwin":
        directory = _application_directory(env)
    else:
        directory = _xdg_directory(env, "XDG_CONFIG_HOME", ".config")
    if directory is None:
        raise runtime(
            "cannot determine the configuration file location; "
            "set LVAULT_CONFIG to an absolute path"
        )
    return directory / "config"


def _absolute(env: Environment, name: str) -> Path | None:
    """An absolute directory from an environment variable."""
    path = Path(env.get(name, ""))
    return path if path.is_absolute() else None


def _application_directory(env: Environment) -> Path | None:
    """Windows and macOS keep data and configuration in one place."""
    if sys.platform == "win32":
        base = _absolute(env, "APPDATA")
    else:
        home = _absolute(env, "HOME")
        base = home / "Library" / "Application Support" if home else None
    return base / "LorexisVault" if base else None


def _xdg_directory(env: Environment, name: str, fallback: str) -> Path | None:
    base = _absolute(env, name)
    if base is None and (home := _absolute(env, "HOME")):
        base = home / fallback
    return base / "lorexisvault" if base else None
