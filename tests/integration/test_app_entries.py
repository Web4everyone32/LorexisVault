"""Saving, listing, revealing and deleting entries."""

import json
from dataclasses import replace
from functools import partial

import pytest

from lorexisvault.application import (
    AppError,
    CustomFieldDraft,
    CustomRef,
    EntryDraft,
    EntryKind,
    EntrySummary,
    ErrorCode,
    FieldRef,
    GeneratorOptions,
    HistoryRef,
    ListQuery,
    NamedCount,
    PlainField,
    SecretText,
    View,
)
from lorexisvault.application.wire import encode

from .app import PASSPHRASE, PASSWORD, START, App, app, edit, empty, invalid, login, note, refused

__all__ = ["app", "empty"]


def custom(name: str, hidden: bool, value: str | None) -> CustomFieldDraft:
    return CustomFieldDraft(name, hidden, None if value is None else SecretText(value))


def full(title: str) -> EntryDraft:
    """A login with every field filled."""
    return replace(
        login(title),
        url="https://www.example.com/login",
        category="Work",
        tags=["zeta", "alpha", "zeta"],
        favorite=True,
        notes=SecretText("synthetic-notes-beta"),
        custom_fields=[
            custom("pin", True, "synthetic-pin-gamma"),
            custom("branch", False, "synthetic branch"),
        ],
    )


def titles(entries: list[EntrySummary]) -> list[str]:
    return [entry.title for entry in entries]


def test_details_and_lists_carry_no_secret(app: App) -> None:
    detail = app.add(full("Example"))
    assert detail.has_password
    assert detail.has_notes
    assert detail.tags == ["alpha", "zeta"]
    assert (detail.created, detail.modified) == (START, START)
    assert [item.value for item in detail.custom_fields] == ["synthetic branch", None]
    assert app.service.entry(detail.id) == detail

    listed = app.service.list(ListQuery())
    assert listed.entries[0].host == "example.com"
    overview = app.service.overview()
    shown = json.dumps([encode(item) for item in (detail, listed, overview)])
    shown += repr((detail, listed, overview))
    for hidden in (PASSWORD, "notes-beta", "pin-gamma"):
        assert hidden not in shown


def test_drafts_revealed_values_and_errors_do_not_print_secrets(app: App) -> None:
    draft = full("Example")
    entry_id = app.add(draft).id
    revealed = app.service.reveal(entry_id, PlainField.PASSWORD)
    with pytest.raises(AppError) as error:
        app.service.save(replace(draft, title=""))
    with pytest.raises(AppError) as wrong:
        app.unlock("synthetic wrong one")
    shown = "".join(f"{value!r}{value}" for value in (draft, revealed, error.value, wrong.value))
    for hidden in (PASSWORD, "notes-beta", "pin-gamma", "wrong one", "main"):
        assert hidden not in shown


def test_every_field_is_revealed_by_name(app: App) -> None:
    detail = app.add(full("Example"))
    password = SecretText("synthetic-password-next")
    revision = app.add(replace(edit(detail), password=password)).revision
    cases: list[tuple[FieldRef, str]] = [
        (PlainField.USERNAME, "synthetic-user"),
        (PlainField.URL, "https://www.example.com/login"),
        (PlainField.PASSWORD, "synthetic-password-next"),
        (PlainField.NOTES, "synthetic-notes-beta"),
        (CustomRef("pin"), "synthetic-pin-gamma"),
        (CustomRef("branch"), "synthetic branch"),
        (HistoryRef(0, revision), PASSWORD),
    ]
    for field, value in cases:
        assert app.reveal(detail.id, field) == value
    for missing in (CustomRef("none"), HistoryRef(1, revision)):
        with refused(ErrorCode.NOT_FOUND):
            app.reveal(detail.id, missing)


@pytest.mark.parametrize("entry_id", ["", "zz", "0" * 32, "ab" * 16, "é" * 16, "AB" * 16, "٣" * 32])
def test_unknown_and_malformed_identifiers_are_not_found(app: App, entry_id: str) -> None:
    with refused(ErrorCode.NOT_FOUND):
        app.service.entry(entry_id)
    with refused(ErrorCode.NOT_FOUND):
        app.service.trash(entry_id)


def test_consecutive_edits_build_on_each_other(app: App) -> None:
    first = app.add(full("one"))
    app.clock.pass_(10)
    second = app.add(replace(edit(first), title="two"))
    assert second.revision != first.revision
    assert (second.created, second.modified) == (START, START + 10)
    third = app.add(replace(edit(second), username="synthetic-other"))
    assert (third.title, third.username) == ("two", "synthetic-other")
    assert app.service.entry(first.id) == third

    # An edit of an earlier revision is refused before anything is written.
    with refused(ErrorCode.CONFLICT):
        app.service.save(replace(edit(first), title="stale"))
    with invalid("revision"):
        app.service.save(replace(edit(third), revision=None))
    assert app.service.entry(first.id) == third
    # Everything kept survived both edits.
    assert app.reveal(first.id, PlainField.PASSWORD) == PASSWORD
    assert app.reveal(first.id, PlainField.NOTES) == "synthetic-notes-beta"
    assert third.custom_fields == first.custom_fields


def test_the_kind_must_match_the_fields(app: App) -> None:
    bare = replace(login("one"), username="", password=None)
    with invalid("username"):
        app.service.save(bare)
    with invalid("username"):
        app.service.save(replace(bare, password=SecretText("")))
    # Any one of the three makes a login.
    stored = app.add(replace(bare, password=SecretText(PASSWORD)))
    assert stored.kind is EntryKind.LOGIN
    app.add(replace(bare, url="example.com"))

    # A kept password counts, in both directions.
    kept = app.add(edit(stored))
    as_note = replace(edit(kept), kind=EntryKind.NOTE)
    with invalid("password"):
        app.service.save(as_note)
    with invalid("username"):
        app.service.save(replace(edit(kept), password=SecretText("")))
    converted = app.add(replace(as_note, password=SecretText("")))
    assert converted.kind is EntryKind.NOTE
    # The removed password stays in the history.
    assert len(converted.history) == 1

    assert app.add(note("text")).kind is EntryKind.NOTE
    for field, draft in (
        ("username", replace(note("n"), username="x")),
        ("url", replace(note("n"), url="x")),
        ("password", replace(note("n"), password=SecretText("x"))),
    ):
        with invalid(field):
            app.service.save(draft)


def test_invalid_fields_are_named(app: App) -> None:
    long = "x" * 40_000
    change = partial(replace, login("a"))
    for field, draft in (
        ("title", change(title="")),
        ("username", change(username=long)),
        ("url", change(url=long)),
        ("password", change(password=SecretText(long))),
        ("notes", change(notes=SecretText(long))),
        ("category", change(category="a\nb")),
        ("tags", change(tags=[""])),
        ("customFields", change(custom_fields=[custom("", False, "x")])),
        (
            "customFields",
            change(custom_fields=[custom("a", False, "x"), custom("a", True, "y")]),
        ),
    ):
        with invalid(field):
            app.service.save(draft)
    assert app.titles() == []
    assert app.add(change(category="")).category is None


def test_kept_custom_fields_must_exist_unchanged(app: App) -> None:
    with invalid("customFields"):
        app.service.save(replace(login("one"), custom_fields=[custom("pin", True, None)]))
    stored = app.add(full("one"))
    for bad in (custom("pin", False, None), custom("renamed", True, None)):
        with invalid("customFields"):
            app.service.save(replace(edit(stored), custom_fields=[bad]))
    # One kept, one replaced and made hidden, one added; order is free.
    following = app.add(
        replace(
            edit(stored),
            custom_fields=[
                custom("pin", True, None),
                custom("extra", False, "synthetic extra"),
                custom("branch", True, "synthetic moved"),
            ],
        )
    )
    assert [(item.name, item.hidden, item.value) for item in following.custom_fields] == [
        ("branch", True, None),
        ("extra", False, "synthetic extra"),
        ("pin", True, None),
    ]
    assert app.reveal(following.id, CustomRef("pin")) == "synthetic-pin-gamma"
    # A field missing from the draft is removed.
    following = app.add(replace(edit(following), custom_fields=[]))
    assert following.custom_fields == []
    with refused(ErrorCode.NOT_FOUND):
        app.reveal(following.id, CustomRef("pin"))


def test_an_edit_is_limited_by_its_result_and_not_by_the_old_values(app: App) -> None:
    large = "x" * 30_000
    stored = app.add(
        replace(login("one"), notes=SecretText(large), custom_fields=[custom("a", False, large)])
    )
    saved = app.add(
        replace(
            edit(stored),
            notes=SecretText(""),
            custom_fields=[custom("b", False, large), custom("c", False, large)],
        )
    )
    assert len(saved.custom_fields) == 2


def test_replaced_passwords_are_kept_newest_first(app: App) -> None:
    detail = app.add(login("one"))
    for step, password in enumerate(("synthetic-second", "synthetic-third")):
        app.clock.pass_(10)
        detail = app.add(replace(edit(detail), password=SecretText(password)))
        assert len(detail.history) == step + 1
    # Saving the same password again records nothing.
    detail = app.add(replace(edit(detail), password=SecretText("synthetic-third")))
    times = [(item.index, item.replaced_at) for item in detail.history]
    assert times == [(0, START + 20), (1, START + 10)]
    former = [app.reveal(detail.id, HistoryRef(index, detail.revision)) for index in (0, 1)]
    assert former == ["synthetic-second", PASSWORD]


def test_a_history_position_from_an_earlier_revision_is_a_conflict(app: App) -> None:
    first = app.add(login("one"))
    seen = app.add(replace(edit(first), password=SecretText("synthetic-second")))

    def newest(revision: str) -> str:
        return app.reveal(seen.id, HistoryRef(0, revision))

    assert newest(seen.revision) == PASSWORD
    now = app.add(replace(edit(seen), password=SecretText("synthetic-third")))
    # Position 0 is another password now.
    for stale in (seen.revision, ""):
        with refused(ErrorCode.CONFLICT):
            newest(stale)
    assert newest(now.revision) == "synthetic-second"
    # A new vault key changes no contents, so the view stays valid.
    app.service.rotate_key(SecretText(PASSPHRASE))
    assert newest(now.revision) == "synthetic-second"


def test_lists_filter_and_sort(app: App) -> None:
    app.add(full("banana"))
    app.add(replace(login("Apple"), category="Home", tags=["alpha"]))
    app.add(note("cherry"))
    gone = app.add(replace(login("date"), category="Gone"))
    app.service.trash(gone.id)

    for view, expected in (
        (View.ALL, ["Apple", "banana", "cherry"]),
        (View.LOGINS, ["Apple", "banana"]),
        (View.NOTES, ["cherry"]),
        (View.FAVORITES, ["banana"]),
        (View.TRASH, ["date"]),
    ):
        assert app.titles(ListQuery(view=view)) == expected
    assert app.titles(ListQuery(tag="alpha", category="Work")) == ["banana"]

    listed = app.service.list(ListQuery(text="nothing matches"))
    assert listed.entries == []
    assert listed.categories == [NamedCount("Home", 1), NamedCount("Work", 1)]
    assert listed.tags == [NamedCount("alpha", 2), NamedCount("zeta", 1)]


def test_search_matches_visible_fields_and_never_a_secret(app: App) -> None:
    detail = app.add(full("Banana"))
    app.add(replace(edit(detail), password=SecretText("synthetic-password-next")))
    for text in ("banANA", " synthetic-USER ", "example.com/log", "work", "zet", ""):
        assert app.titles(ListQuery(text=text)) == ["Banana"], text
    for text in ("password-next", PASSWORD, "notes-beta", "pin-gamma", "synthetic branch", "pin"):
        assert app.titles(ListQuery(text=text)) == [], text


def test_trash_restore_and_permanent_deletion(app: App) -> None:
    one, two, three = (app.add(login(title)) for title in ("one", "two", "three"))
    with refused(ErrorCode.NOT_FOUND):
        app.service.purge(one.id)
    app.clock.pass_(10)
    app.service.trash(one.id)
    trashed = app.service.entry(one.id)
    assert trashed.trashed_at == START + 10
    # Trashing again changes nothing.
    app.clock.pass_(10)
    app.service.trash(one.id)
    assert app.service.entry(one.id) == trashed
    assert app.service.untrash(one.id).trashed_at is None
    assert len(app.titles()) == 3

    app.service.trash(one.id)
    app.service.purge(one.id)
    with refused(ErrorCode.NOT_FOUND):
        app.service.entry(one.id)
    assert app.service.empty_trash() == 0
    app.service.trash(two.id)
    app.service.trash(three.id)
    app.add(note("four"))
    assert app.service.empty_trash() == 2
    app.service.lock()
    app.unlock()
    assert app.titles() == ["four"]
    assert app.service.overview().trashed == 0


def test_favorites_are_set_and_cleared(app: App) -> None:
    one = app.add(login("one"))
    on = app.service.set_favorite(one.id, True)
    assert on.favorite
    assert on.revision != one.revision
    # No change, no write.
    before = app.vault.read_bytes()
    assert app.service.set_favorite(one.id, True) == on
    assert app.vault.read_bytes() == before
    assert not app.service.set_favorite(one.id, False).favorite


def test_the_overview_reports_facts_outside_the_trash(app: App) -> None:
    def add(title: str, password: str) -> str:
        app.clock.pass_(1)
        return app.add(replace(login(title), password=SecretText(password))).id

    add("none", "")
    add("eleven", "elevenchars")
    add("umlauts", "é" * 12)
    add("same b", PASSWORD)
    add("same a", PASSWORD)
    gone = add("same trashed", PASSWORD)
    add("other b", "synthetic-shared-two")
    add("other a", "synthetic-shared-two")
    app.service.trash(gone)
    app.clock.pass_(1)
    app.add(replace(note("text"), favorite=True))

    overview = app.service.overview()
    assert (overview.logins, overview.notes) == (7, 1)
    assert (overview.favorites, overview.trashed) == (1, 1)
    assert titles(overview.without_password) == ["none"]
    assert titles(overview.short_passwords) == ["eleven"]
    assert [titles(group.entries) for group in overview.reused_passwords] == [
        ["other a", "other b"],
        ["same a", "same b"],
    ]
    assert titles(overview.recent) == ["text", "other a", "other b", "same a", "same b", "umlauts"]


def test_passwords_are_generated_without_a_session(empty: App) -> None:
    assert len(empty.service.generate(GeneratorOptions()).expose()) == 24
    digits = GeneratorOptions(length=8, lowercase=False, uppercase=False, symbols=False)
    password = empty.service.generate(digits).expose()
    assert password.isascii()
    assert password.isdigit()
    for length in (0, 7, 129):
        with invalid("length"):
            empty.service.generate(GeneratorOptions(length=length))
    with invalid("classes"):
        empty.service.generate(replace(digits, digits=False))


def test_an_undecodable_record_is_reported_as_damaged(app: App) -> None:
    app.elsewhere(lambda vault, snapshot: vault.insert_record(snapshot, b"synthetic")[1])
    app.service.lock()
    app.unlock()
    with refused(ErrorCode.DAMAGED):
        app.titles()


def test_former_passwords_can_be_cleared_and_a_dropped_history_is_reported(app: App) -> None:
    one = app.add(login("one"))
    two = app.add(replace(edit(one), password=SecretText("synthetic-second")))
    assert (len(two.history), two.history_dropped) == (1, False)
    cleared = app.service.clear_history(two.id)
    assert cleared.history == []
    assert cleared.has_password
    assert cleared.revision != two.revision
    same = app.service.clear_history(two.id)
    assert same.revision == cleared.revision

    # Fill the entry until the old password no longer fits beside the new one.
    app.add(replace(edit(same), password=SecretText("p" * 4000)))
    large = app.service.clear_history(same.id)
    filled = None
    for step in range(200):
        filler = custom("filler", True, "c" * (29_900 - step * 8))
        draft = replace(edit(large), notes=SecretText("n" * 32_000), custom_fields=[filler])
        try:
            filled = app.service.save(draft)
        except AppError:
            continue
        break
    assert filled is not None
    last = app.add(replace(edit(filled), password=SecretText("synthetic-last")))
    assert last.history_dropped
    assert last.history == []
    assert not app.service.entry(last.id).history_dropped
