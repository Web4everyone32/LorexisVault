"""Password history, the trash, categories, custom fields, duplicate reports,
tags, search, and the entry size limit through ``lvault``."""

import pytest

from lorexisvault.storage import VaultStore

from .cli import PASSPHRASE, Sandbox, box, expect, lines, ready, vault_bytes

__all__ = ["box", "ready"]

FIRST = "synthetic-first-password-Aa1"
SECOND = "synthetic-second-password-Bb2"
THIRD = "synthetic-third-password-Cc3"
HIDDEN_VALUE = "synthetic-hidden-pin-9157"
TEXT_VALUE = "synthetic-account-number-text"


def change(box: Sandbox, title: str, password: str) -> str:
    stdin = lines(PASSPHRASE, password, password)
    return expect(box.on_vault("edit", title, "--password", stdin=stdin), 0).err


def records(box: Sandbox) -> str:
    return expect(box.on_vault("status"), 0).out.splitlines()[-1].split(" (")[0]


def test_edit_records_password_history_and_history_clears_it(ready: Sandbox) -> None:
    box = ready
    box.add("Mail", FIRST)
    assert "no former passwords" in box.plain("history", "Mail").out
    # Setting the same password again records nothing.
    for password in (SECOND, THIRD, THIRD):
        change(box, "Mail", password)
    # A generated password also records the replaced one.
    box.plain("edit", "Mail", "--generate")

    rows = box.plain("history", "Mail").out.splitlines()
    assert len(rows) == 3
    assert rows[0].startswith("1  replaced ")
    assert not any(secret in row for row in rows for secret in (FIRST, SECOND, THIRD))
    rows = box.plain("history", "Mail", "--show-passwords").out.splitlines()
    for row, password in zip(rows, (THIRD, SECOND, FIRST), strict=True):
        assert row.endswith(f"password: {password}")
    assert "former passwords: 3" in box.plain("get", "Mail").out

    # Clearing needs --yes in stdin mode, checked before unlocking, and --yes
    # means nothing without --clear.
    before = vault_bytes(box.vault)
    assert "needs --yes" in expect(box.on_vault("history", "Mail", "--clear"), 2).err
    box.plain("history", "Mail", "--yes", code=2)
    box.plain("history", "Mail", "--clear", "--show-passwords", "--yes", code=2)
    assert vault_bytes(box.vault) == before

    clear = ("history", "Mail", "--clear", "--yes")
    assert "Cleared the password history" in box.plain(*clear).out
    assert "no former passwords" in box.plain("history", "Mail").out
    assert "no former passwords to clear" in box.plain(*clear).out
    box.plain("history", "Missing", code=5)
    for secret in (PASSPHRASE, FIRST, SECOND, THIRD):
        assert secret.encode() not in vault_bytes(box.vault)
    assert PASSPHRASE not in box.transcript


def test_removed_entries_wait_in_the_trash(ready: Sandbox) -> None:
    box = ready
    mail = box.add("Mail", FIRST)
    box.add("Bank", SECOND)
    stdin = lines(PASSPHRASE, "synthetic-trash-notes")
    expect(box.on_vault("edit", "Mail", "--notes", stdin=stdin), 0)

    expect(box.on_vault("remove", "Mail"), 2)
    removed = box.plain("remove", "Mail", "--yes").out
    assert "to the trash" in removed
    assert "lvault untrash" in removed

    # Trashed entries are hidden from the ordinary commands.
    listed = box.plain("list").out
    assert "Mail" not in listed
    assert "Bank" in listed
    assert box.plain("search", "mail").out == ""
    for args in (
        ["get", "Mail"],
        ["get", mail],
        ["edit", "Mail", "--favorite"],
        ["history", "Mail"],
        ["remove", "Mail", "--yes"],
    ):
        box.plain(*args, code=5)
    # Titles stay unique across the trash.
    result = expect(box.on_vault("add", "Mail", stdin=lines(PASSPHRASE, FIRST, FIRST)), 4)
    assert "trash" in result.err
    box.plain("edit", "Bank", "--title", "Mail", code=4)
    [row] = box.plain("trash").out.splitlines()
    assert row.startswith(f"{mail}  Mail  (trashed ")

    # untrash matches only trashed entries.
    assert "not found in the trash" in box.plain("untrash", "Bank", code=5).err
    assert "Restored entry" in box.plain("untrash", mail).out
    assert "notes: synthetic-trash-notes" in box.plain("get", "Mail").out
    assert box.plain("get", "Mail", "--field", "password").out == f"{FIRST}\n"
    assert box.plain("trash").out == ""


def test_purge_and_empty_trash_delete_permanently(ready: Sandbox) -> None:
    box = ready
    for title in ("Mail", "Bank", "One", "Two", "Three"):
        box.add(title, THIRD)
    box.plain("remove", "Mail", "--yes")
    expect(box.on_vault("remove", "Mail", "--purge"), 2)
    for title in ("Mail", "Bank"):
        purged = box.plain("remove", title, "--purge", "--yes").out
        assert "Permanently deleted entry" in purged
    assert records(box) == "records: 3"

    for title in ("One", "Two"):
        box.plain("remove", title, "--yes")
    assert "needs --yes" in expect(box.on_vault("empty-trash"), 2).err
    assert "Permanently deleted 2 entries" in box.plain("empty-trash", "--yes").out
    assert records(box) == "records: 1"
    assert "Three" in box.plain("list").out
    assert "The trash is empty" in box.plain("empty-trash", "--yes").out
    assert "verified 1 entries" in box.plain("unlock").out


def test_categories_label_filter_and_clear(ready: Sandbox) -> None:
    box = ready
    box.add("Mail", FIRST, "--category", "Work")
    box.add("Bank", SECOND)
    box.plain("edit", "Bank", "--category", "Finance")
    [row] = box.plain("list", "--category", "Work").out.splitlines()
    assert "Mail" in row
    # Category filters match exactly.
    assert box.plain("list", "--category", "work").out == ""
    assert "Bank" in box.plain("search", "finance").out
    assert "category: Work" in box.plain("get", "Mail").out
    assert box.plain("get", "Bank", "--field", "category").out == "Finance\n"
    box.plain("edit", "Mail", "--clear-category")
    assert "category: (none)" in box.plain("get", "Mail").out
    assert box.plain("list", "--category", "Work").out == ""

    # Invalid labels and conflicting options exit 2 before any secret is read.
    before = vault_bytes(box.vault)
    for args in (
        ["edit", "Mail", "--category", "bad\x1blabel"],
        ["edit", "Mail", "--category", "   "],
        ["edit", "Mail", "--category", "a\u202eb"],
        ["edit", "Mail", "--category", "A", "--clear-category"],
        ["add", "New", "--category", "bad\x07"],
    ):
        assert "label" not in expect(box.on_vault(*args), 2).err
    assert vault_bytes(box.vault) == before


def test_custom_fields_are_prompted_and_hidden_ones_shown_on_request(ready: Sandbox) -> None:
    box = ready
    stdin = lines(PASSPHRASE, FIRST, FIRST, HIDDEN_VALUE)
    expect(box.on_vault("add", "Mail", "--field-set", "pin", "--hidden", stdin=stdin), 0)
    stdin = lines(PASSPHRASE, TEXT_VALUE, "synthetic\x1b[2Jvalue")
    args = ("edit", "Mail", "--field-set", "account", "--field-set", "note")
    expect(box.on_vault(*args, stdin=stdin), 0)

    shown = box.plain("get", "Mail").out
    assert f"field account: {TEXT_VALUE}" in shown
    assert "field note: synthetic\\u{1b}[2Jvalue" in shown
    assert "field pin: ******** (hidden" in shown
    assert HIDDEN_VALUE not in shown
    assert "\x1b" not in shown
    assert f"field pin: {HIDDEN_VALUE}" in box.plain("get", "Mail", "--show-password").out
    assert box.plain("get", "Mail", "--custom", "pin").out == f"{HIDDEN_VALUE}\n"
    assert box.plain("get", "Mail", "--custom", "note").out == "synthetic\\u{1b}[2Jvalue\n"
    missing = box.plain("get", "Mail", "--custom", "synthetic-missing", code=5)
    assert "synthetic-missing" not in missing.err
    for extra in (["--field", "title"], ["--show-password"]):
        expect(box.on_vault("get", "Mail", "--custom", "pin", *extra), 2)

    # Replacing a hidden field without --hidden keeps it hidden.
    stdin = lines(PASSPHRASE, "synthetic-new-pin-4402")
    expect(box.on_vault("edit", "Mail", "--field-set", "pin", stdin=stdin), 0)
    shown = box.plain("get", "Mail").out
    assert "field pin: ******** (hidden" in shown
    assert "synthetic-new-pin-4402" not in shown

    # Mistakes change nothing.
    before = vault_bytes(box.vault)
    for code, command in (
        (2, ["edit", "Mail", "--hidden"]),
        (2, ["add", "New", "--hidden"]),
        (2, ["edit", "Mail", "--field-set", "a", "--field-set", "a"]),
        (2, ["edit", "Mail", "--field-set", "a", "--field-remove", "a"]),
        (2, ["edit", "Mail", "--field-set", "bad\x1bname"]),
        (5, ["edit", "Mail", "--field-remove", "synthetic-missing"]),
    ):
        result = box.on_vault(*command, stdin=lines(PASSPHRASE, "synthetic-unused"))
        assert "synthetic-missing" not in expect(result, code).err
    assert vault_bytes(box.vault) == before

    box.plain("edit", "Mail", "--field-remove", "account")
    shown = box.plain("get", "Mail").out
    assert "field account" not in shown
    assert "field note" in shown
    for secret in (HIDDEN_VALUE, TEXT_VALUE, "synthetic-new-pin-4402"):
        assert secret.encode() not in vault_bytes(box.vault)


def test_duplicates_reports_groups_without_showing_passwords(ready: Sandbox) -> None:
    box = ready
    assert "Entries that share a password: none" in box.plain("duplicates").out
    alpha = box.add("Alpha", FIRST)
    beta = box.add("Beta", FIRST)
    user = ("--username", "synthetic-user", "--url")
    gamma = box.add("Gamma", SECOND, *user, "https://www.example.test/login")
    delta = box.add("Delta", THIRD, *user, "https://EXAMPLE.test:443/other")
    # A trashed entry with a shared password is not compared.
    box.add("Trashed", FIRST)
    box.plain("remove", "Trashed", "--yes")
    shown = box.plain("duplicates").out
    assert f"  {alpha} (Alpha), {beta} (Beta)\n" in shown
    assert f"  {delta} (Delta), {gamma} (Gamma)\n" in shown
    for hidden in ("Trashed", FIRST, SECOND, THIRD, "synthetic-user"):
        assert hidden not in shown


def test_oversized_entries_exit_2_without_changes(ready: Sandbox) -> None:
    ready.add("Mail", FIRST)
    before = vault_bytes(ready.vault)
    notes, value = "n" * 32 * 1024, "v" * 32 * 1024
    for args, given in (
        (("add", "Big"), lines(PASSPHRASE, FIRST, FIRST)),
        (("edit", "Mail"), lines(PASSPHRASE)),
    ):
        stdin = given + lines(notes, value)
        result = ready.on_vault(*args, "--notes", "--field-set", "blob", stdin=stdin)
        assert "the entry would exceed the 64 KiB limit" in expect(result, 2).err
    assert vault_bytes(ready.vault) == before


def test_a_password_change_that_cannot_keep_history_says_so(ready: Sandbox) -> None:
    old, new = "o" * 4096, "w" * 4096
    ready.add("Full", old)
    # Fill the entry so that the old password no longer fits in the history.
    filler = "f" * (64 * 1024 - 32 * 1024 - 4096 - 2000)
    stdin = lines(PASSPHRASE, "n" * 32 * 1024, filler)
    expect(ready.on_vault("edit", "Full", "--notes", "--field-set", "filler", stdin=stdin), 0)
    warning = change(ready, "Full", new)
    assert "too large to keep in the history" in warning
    assert old not in warning
    assert "no former passwords" in ready.plain("history", "Full").out
    assert ready.plain("get", "Full", "--field", "password").out == f"{new}\n"


@pytest.mark.parametrize(
    "given", [("--field-set", "pin=SYNTH1234"), ("--field-set=pin=SYNTH1234",)]
)
def test_field_set_refuses_a_value_in_the_argument(ready: Sandbox, given: tuple[str, ...]) -> None:
    result = ready.plain("add", "A", *given, "--hidden", code=2)
    assert "takes only a name" in result.err
    assert "SYNTH1234" not in result.err
    assert ready.plain("list").out == ""


def test_stored_record_lengths_hide_content_sizes(ready: Sandbox) -> None:
    """ADR 0007: the stored record length shows only the padding bucket."""

    def add(title: str, notes: str) -> None:
        stdin = lines(PASSPHRASE, "synthetic-pw", "synthetic-pw", notes)
        expect(ready.on_vault("add", title, "--notes", stdin=stdin), 0)

    def lengths() -> list[int]:
        with VaultStore.open(ready.vault) as store:
            return [len(record.envelope) for record in store.load().records]

    add("A", "n")
    add("Longer title", "n" * 120)
    first, second = lengths()
    assert first == second
    # The comparison is not vacuous: a larger bucket gives a longer record.
    add("Big", "n" * 400)
    assert max(lengths()) > first


def test_favorites_and_tags_filter_listings(ready: Sandbox) -> None:
    box = ready
    box.add("Mail", FIRST, "--tag", "work", "--tag", "email")
    box.plain("add", "Bank", "--favorite", "--tag", "finance", "--generate")
    box.add("Forum", "")

    def listed(*args: str) -> list[str]:
        return [row.split("  ", 1)[1] for row in box.plain("list", *args).out.splitlines()]

    assert listed() == ["Bank *", "Forum", "Mail"]
    assert listed("--favorites") == ["Bank *"]
    assert listed("--tag", "finance") == ["Bank *"]
    assert listed("--tag", "work") == ["Mail"]
    assert listed("--tag", "work", "--favorites") == []
    assert listed("--tag", "absent") == []

    box.plain("edit", "Mail", "--favorite")
    assert listed() == ["Bank *", "Forum", "Mail *"]
    assert listed("--tag", "work", "--favorites") == ["Mail *"]
    box.plain("edit", "Bank", "--no-favorite")
    assert listed("--favorites") == ["Mail *"]
    assert "favorite: no" in box.plain("get", "Bank").out

    # Tags changed by edit drive the filter and the search.
    box.plain("edit", "Forum", "--tag", "hobby", "--tag", "social")
    assert listed("--tag", "hobby") == ["Forum"]
    [row] = box.plain("search", "SOCIAL").out.splitlines()
    assert row.endswith("  Forum")
    box.plain("edit", "Forum", "--remove-tag", "hobby")
    assert listed("--tag", "hobby") == []
    assert listed("--tag", "social") == ["Forum"]
    box.plain("edit", "Forum", "--clear-tags")
    assert listed("--tag", "social") == []
    assert "tags: \n" in box.plain("get", "Forum").out


def test_search_never_matches_or_prints_secret_fields(ready: Sandbox) -> None:
    password, notes = "synthetic-pw-uniquetoken-7Kq", "synthetic-notes-hiddenword-Lm2"
    visible = ("--username", "synthetic-portal-user", "--url", "https://portal.example.test")
    stdin = lines(PASSPHRASE, password, password, notes)
    args = ("add", "Portal", *visible, "--tag", "intranet", "--notes")
    expect(ready.on_vault(*args, stdin=stdin), 0)
    for query in (password, "uniquetoken", "7kq", notes, "hiddenword", "LM2"):
        assert ready.plain("search", query).out == ""
    # Matches on visible fields show only the short id and the title.
    for query in ("portal", "synthetic-portal-user", "EXAMPLE.TEST", "intranet"):
        [row] = ready.plain("search", query).out.splitlines()
        identifier, title = row.split("  ")
        assert len(identifier) == 8
        assert title == "Portal"
    for secret in (password, notes, PASSPHRASE):
        assert secret not in ready.transcript
    assert notes.encode() not in vault_bytes(ready.vault)


def test_stored_values_cannot_emit_terminal_sequences(ready: Sandbox) -> None:
    stdin = lines(PASSPHRASE, FIRST, FIRST, "note\x1b]0;title\x07")
    args = ("add", "Tricky", "--username", "u\x1b[2Jser", "--notes")
    expect(ready.on_vault(*args, stdin=stdin), 0)
    for field, shown in (
        ("username", "u\\u{1b}[2Jser"),
        ("notes", "note\\u{1b}]0;title\\u{7}"),
    ):
        assert ready.plain("get", "Tricky", "--field", field).out == f"{shown}\n"
