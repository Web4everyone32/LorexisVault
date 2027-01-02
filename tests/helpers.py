"""Shared test helpers. All data is synthetic."""

import json
from collections.abc import Iterator
from contextlib import contextmanager
from enum import Enum
from pathlib import Path
from typing import Any

import pytest

from lorexisvault.utilities.errors import KindError

FIXTURES = Path(__file__).parent / "fixtures"
RUST = FIXTURES / "rust"


@contextmanager
def fails(kind: Enum, detail: object = None) -> Iterator[None]:
    """Require a typed failure of exactly this kind."""
    with pytest.raises(KindError) as caught:
        yield
    assert caught.value.kind is kind
    if detail is not None:
        assert caught.value.detail == detail


def cose_vector() -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads((FIXTURES / "v1-cose-synthetic.json").read_text("utf-8"))
    return loaded


def rust_manifest() -> dict[str, str]:
    loaded: dict[str, str] = json.loads((RUST / "manifest.json").read_text("utf-8"))
    return loaded
