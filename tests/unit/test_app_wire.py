"""The strict JSON form of the application's values."""

import json
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from lorexisvault.application import (
    CustomFieldDraft,
    CustomRef,
    EntryDraft,
    EntryKind,
    FieldRef,
    HistoryRef,
    ListQuery,
    PlainField,
    SecretText,
    SessionPhase,
    SessionView,
    Settings,
    VaultRef,
    View,
)
from lorexisvault.application.wire import WireError, camel, decode, encode, parse_json

DRAFT: dict[str, Any] = {
    "id": None,
    "revision": None,
    "kind": "login",
    "title": "Example",
    "username": "synthetic-user",
    "url": "",
    "category": "Work",
    "tags": ["a"],
    "favorite": False,
    "password": {"action": "set", "value": "synthetic-secret"},
    "notes": {"action": "keep"},
    "customFields": [{"name": "pin", "hidden": True, "value": {"action": "keep"}}],
}


def test_values_have_the_names_of_the_interface() -> None:
    assert encode(SessionView(SessionPhase.NO_VAULT, None)) == {"phase": "noVault", "vault": None}
    assert encode(SessionView(SessionPhase.LOCKED, VaultRef("a", "/b"))) == {
        "phase": "locked",
        "vault": {"name": "a", "location": "/b"},
    }
    assert encode(SecretText("synthetic")) == "synthetic"
    assert camel("auto_lock_minutes") == "autoLockMinutes"
    with pytest.raises(TypeError, match=r"^object$"):
        encode(object())


def test_a_draft_is_decoded_with_its_secrets_redacted() -> None:
    draft = decode(EntryDraft, DRAFT)
    assert (draft.kind, draft.title, draft.tags) == (EntryKind.LOGIN, "Example", ["a"])
    assert draft.password is not None
    assert draft.password.expose() == "synthetic-secret"
    assert draft.notes is None
    assert draft.custom_fields == [CustomFieldDraft("pin", True, None)]
    assert "synthetic-secret" not in repr(draft)


@pytest.mark.parametrize(
    "change",
    [
        {"unknown": 1},
        {"title": None},
        {"title": 1},
        {"title": "\ud800"},
        {"favorite": 0},
        {"favorite": "true"},
        {"kind": "other"},
        {"kind": ["login"]},
        {"tags": "a"},
        {"tags": [1]},
        {"category": False},
        {"password": None},
        {"password": "synthetic-secret"},
        {"password": {"action": "set"}},
        {"password": {"action": "set", "value": None}},
        {"password": {"action": "set", "value": "a", "more": 1}},
        {"password": {"action": "keep", "value": "a"}},
        {"password": {"action": "drop"}},
        {"password": {"value": "a"}},
        {"customFields": [{"name": "pin", "hidden": True}]},
        {"customFields": {}},
    ],
)
def test_malformed_drafts_are_refused_without_their_contents(change: dict[str, Any]) -> None:
    with pytest.raises(WireError, match=r"^malformed value$") as caught:
        decode(EntryDraft, DRAFT | change)
    assert caught.value.__context__ is None


@pytest.mark.parametrize("name", [name for name in DRAFT if name not in {"id", "revision"}])
def test_required_names_must_be_present(name: str) -> None:
    given = {key: value for key, value in DRAFT.items() if key != name}
    if name == "category":
        assert decode(EntryDraft, given).category is None
    else:
        with pytest.raises(WireError):
            decode(EntryDraft, given)


def test_queries_have_defaults() -> None:
    assert decode(ListQuery, {}) == ListQuery()
    assert decode(ListQuery, {"view": "trash", "tag": "a"}) == ListQuery(View.TRASH, tag="a")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ({"kind": "password"}, PlainField.PASSWORD),
        ({"kind": "username"}, PlainField.USERNAME),
        ({"kind": "custom", "name": "pin"}, CustomRef("pin")),
        ({"kind": "history", "index": 2, "revision": "ab"}, HistoryRef(2, "ab")),
    ],
)
def test_field_references(value: Any, expected: object) -> None:
    kind: Any = FieldRef
    assert decode(kind, value) == expected


@pytest.mark.parametrize(
    "value",
    [
        None,
        "password",
        {},
        {"kind": "password", "name": "x"},
        {"kind": "title"},
        {"kind": "custom"},
        {"kind": "custom", "name": 1},
        {"kind": "history", "index": -1, "revision": ""},
        {"kind": "history", "index": True, "revision": ""},
        {"kind": "history", "index": 1.0, "revision": ""},
        {"kind": "history", "index": 1 << 64, "revision": ""},
        {"kind": "history", "index": 0},
    ],
)
def test_malformed_field_references_are_refused(value: Any) -> None:
    kind: Any = FieldRef
    with pytest.raises(WireError):
        decode(kind, value)


@pytest.mark.parametrize(
    "text",
    ["", "{", "NaN", "Infinity", "-Infinity", '{"a":1,"a":1}', "[" * 200_000, "1" * 5000],
)
def test_json_outside_the_standard_is_refused_without_its_text(text: str) -> None:
    with pytest.raises(WireError, match=r"^malformed value$") as caught:
        parse_json(text)
    assert caught.value.__context__ is None


@given(
    st.recursive(
        st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False) | st.text(),
        lambda inner: st.lists(inner) | st.dictionaries(st.text(), inner),
    )
)
def test_arbitrary_values_are_decoded_or_refused(value: Any) -> None:
    for kind in (EntryDraft, ListQuery, Settings, FieldRef):
        make: Any = kind
        try:
            decode(make, value)
        except WireError:
            continue


def test_settings_survive_the_round_trip() -> None:
    assert decode(Settings, parse_json(json.dumps(encode(Settings())))) == Settings()
