"""Commands that read and change entries."""

import sys

from lorexisvault.core import Staged
from lorexisvault.entries import (
    CustomFieldKind,
    Entry,
    PasswordChange,
    duplicate_groups,
)
from lorexisvault.generator import (
    DEFAULT_GENERATED_LENGTH,
    MAX_GENERATED_LENGTH,
    MIN_GENERATED_LENGTH,
    PasswordClasses,
    generate_password,
)
from lorexisvault.vault_format.v1 import RecordId

from . import config
from .context import Context, Entries, Scope, now, select, selector, short_id
from .errors import CliError, conflict, not_found, rejected, usage
from .parser import Parsed
from .prompt import Prompter
from .specs import EDIT_OPTIONS, GENERATOR_OPTIONS
from .text import display, display_lines

_FIELDS = ("id", "title", "username", "password", "url", "notes", "category")


def generate(_: Context, parsed: Parsed) -> None:
    print(_generated(parsed))


def _generated(parsed: Parsed) -> str:
    return generate_password(_length(parsed), _classes(parsed))


def _classes(parsed: Parsed) -> PasswordClasses:
    return PasswordClasses(
        lowercase=not parsed.has("--no-lowercase"),
        uppercase=not parsed.has("--no-uppercase"),
        digits=not parsed.has("--no-digits"),
        symbols=not parsed.has("--no-symbols"),
    )


def _length(parsed: Parsed) -> int:
    """``--length``, else the ``generate.length`` setting, else 24."""
    text = parsed.value("--length")
    if text is None:
        return config.load().generate_length or DEFAULT_GENERATED_LENGTH
    length = config.generated_length(text)
    if length is None:
        raise usage(f"--length must be {MIN_GENERATED_LENGTH} to {MAX_GENERATED_LENGTH}")
    return length


def _check_generator_options(parsed: Parsed) -> None:
    """Refuse wrong generator options before any secret is read."""
    if parsed.has("--generate"):
        _length(parsed)
    elif any(parsed.has(option.name) for option in GENERATOR_OPTIONS):
        raise usage("generator options need --generate")


def _read_password(prompter: Prompter, parsed: Parsed) -> str:
    if parsed.has("--generate"):
        return _generated(parsed)
    return prompter.new_secret(
        "Entry password (empty for none): ", "Confirm entry password: ", "entry password"
    )


def _read_notes(prompter: Prompter) -> str:
    return prompter.secret("Entry notes (one line): ", "entry notes")


def _custom_field_names(parsed: Parsed) -> tuple[list[str], list[str]]:
    """The custom fields to set and to remove, checked before any secret is
    read."""
    names, removed = parsed.values("--field-set"), parsed.values("--field-remove")
    if parsed.has("--hidden") and not names:
        raise usage("--hidden needs --field-set")
    probe = Entry("probe", 0)
    seen: set[str] = set()
    for name in names:
        # ``--field-set pin=1234`` would store the value as a visible name.
        if "=" in name:
            raise rejected(
                "--field-set takes only a name, without =; the value is prompted for. "
                "A value given as an argument may remain in shell history"
            )
        probe.set_custom_field(name, "", CustomFieldKind.TEXT)
        if name in seen:
            raise usage("a custom field name is given more than once")
        if name in removed:
            raise usage("a custom field cannot be set and removed in one command")
        seen.add(name)
    return names, removed


def _read_custom_fields(prompter: Prompter, entry: Entry, names: list[str], hidden: bool) -> None:
    """Read each value from its own prompt or line, in argument order.

    A new field is text unless ``hidden``; an existing field keeps its kind
    unless ``hidden`` makes it hidden.
    """
    for name in names:
        value = prompter.secret(f"Value for custom field {display(name)}: ", "custom field value")
        stored = entry.custom_field(name)
        kind = stored.kind if stored else CustomFieldKind.TEXT
        entry.set_custom_field(name, value, CustomFieldKind.HIDDEN if hidden else kind)


def _title_conflict() -> CliError:
    return conflict(
        "an entry with this title already exists "
        "(titles are unique across the trash too; see lvault trash)"
    )


def _label(record_id: RecordId, entry: Entry) -> str:
    return f"{short_id(record_id)} ({display(entry.title)})"


def _stamp(entry: Entry, time: int) -> None:
    entry.modified = max(time, entry.created)


def add(ctx: Context, parsed: Parsed) -> None:
    option, positional = parsed.value("--title"), parsed.positional(0, "title")
    if option is not None and positional is not None:
        raise usage("give the title once")
    title = positional if option is None else option
    if title is None:
        raise usage("add needs a title")
    if any(parsed.has(item.name) for item in GENERATOR_OPTIONS) and not parsed.has("--generate"):
        raise usage("generator options need --generate")
    fields, _ = _custom_field_names(parsed)
    entry = Entry(title, now())
    entry.username = parsed.value("--username") or ""
    entry.url = parsed.value("--url") or ""
    entry.set_tags(parsed.values("--tag"))
    entry.category = parsed.value("--category")
    entry.favorite = parsed.has("--favorite")
    _check_generator_options(parsed)

    unlocked = ctx.unlock()
    if any(existing.title == entry.title for _, existing in unlocked.entries()):
        raise _title_conflict()
    entry.password = _read_password(ctx.prompter, parsed)
    if parsed.has("--notes"):
        entry.notes = _read_notes(ctx.prompter)
    _read_custom_fields(ctx.prompter, entry, fields, parsed.has("--hidden"))
    ctx.prompter.ensure_consumed()
    record_id = unlocked.add(entry)
    print(f"Added entry {_label(record_id, entry)}")
    if parsed.has("--generate"):
        print("A generated password was stored. Show it with lvault get --field password.")


def get(ctx: Context, parsed: Parsed) -> None:
    wanted = selector(parsed, "get")
    field, custom = parsed.value("--field"), parsed.value("--custom")
    if field is not None and field not in _FIELDS:
        raise usage("--field must be id, title, username, password, url, notes, or category")
    parsed.exclusive("--field", "--show-password")
    parsed.exclusive("--custom", "--show-password")
    parsed.exclusive("--custom", "--field")
    unlocked = ctx.unlock()
    ctx.prompter.ensure_consumed()
    record_id, entry = select(unlocked.entries(), wanted, Scope.LIVE)
    if custom is not None:
        print(_custom_value(entry, custom))
    elif field is not None:
        print(_field(record_id, entry, field))
    else:
        _print_entry(record_id, entry, show=parsed.has("--show-password"))


def _custom_value(entry: Entry, name: str) -> str:
    stored = entry.custom_field(name)
    if stored is None:
        raise not_found("the entry has no custom field with that name")
    # A hidden value is printed exactly, like ``--field password``, so scripts
    # can use it; a text value is escaped like other fields.
    return stored.value if stored.kind is CustomFieldKind.HIDDEN else display(stored.value)


def _field(record_id: RecordId, entry: Entry, name: str) -> str:
    match name:
        case "id":
            return record_id.hex()
        case "password":
            # Exactly, so scripts can use it.
            return entry.password
        case "notes":
            return display_lines(entry.notes)
        case "category":
            return display(entry.category or "")
    return display({"title": entry.title, "username": entry.username, "url": entry.url}[name])


def _print_entry(record_id: RecordId, entry: Entry, *, show: bool) -> None:
    if show:
        password = display(entry.password)
    elif entry.password:
        password = "******** (hidden; use --show-password or --field password)"
    else:
        password = "(none)"
    lines = [
        f"id: {record_id.hex()}",
        f"title: {display(entry.title)}",
        f"username: {display(entry.username)}",
        f"password: {password}",
        f"url: {display(entry.url)}",
        f"notes: {display(entry.notes)}",
        f"tags: {display(', '.join(entry.tags))}",
        f"category: {'(none)' if entry.category is None else display(entry.category)}",
    ]
    for item in entry.custom_fields:
        hidden = item.kind is CustomFieldKind.HIDDEN and not show
        value = (
            "******** (hidden; use --show-password or --custom NAME)"
            if hidden
            else display(item.value)
        )
        lines.append(f"field {display(item.name)}: {value}")
    lines += [
        f"favorite: {'yes' if entry.favorite else 'no'}",
        f"former passwords: {len(entry.password_history)} (see lvault history)",
        f"created: {entry.created}",
        f"modified: {entry.modified}",
    ]
    print("\n".join(lines))


def _print_summary(entries: Entries) -> None:
    for record_id, entry in entries:
        star = " *" if entry.favorite else ""
        print(f"{short_id(record_id)}  {display(entry.title)}{star}")


def list_(ctx: Context, parsed: Parsed) -> None:
    tag, category = parsed.value("--tag"), parsed.value("--category")
    unlocked = ctx.unlock()
    ctx.prompter.ensure_consumed()
    _print_summary(
        [
            (record_id, entry)
            for record_id, entry in unlocked.entries()
            if not entry.is_trashed
            and (entry.favorite or not parsed.has("--favorites"))
            and (tag is None or tag in entry.tags)
            and (category is None or entry.category == category)
        ]
    )


def search(ctx: Context, parsed: Parsed) -> None:
    text = parsed.positional(0, "search query")
    if text is None:
        raise usage("search needs a query")
    query = text.lower()
    if not query:
        raise usage("search needs a non-empty query")
    unlocked = ctx.unlock()
    ctx.prompter.ensure_consumed()

    def matches(entry: Entry) -> bool:
        visible = (entry.title, entry.username, entry.url, entry.category or "", *entry.tags)
        return not entry.is_trashed and any(query in value.lower() for value in visible)

    _print_summary([item for item in unlocked.entries() if matches(item[1])])


def edit(ctx: Context, parsed: Parsed) -> None:
    wanted = selector(parsed, "edit")
    parsed.exclusive("--password", "--generate")
    parsed.exclusive("--notes", "--clear-notes")
    parsed.exclusive("--favorite", "--no-favorite")
    parsed.exclusive("--category", "--clear-category")
    if any(parsed.has(item.name) for item in GENERATOR_OPTIONS) and not parsed.has("--generate"):
        raise usage("generator options need --generate")
    if not any(
        parsed.has(option.name)
        for option in EDIT_OPTIONS
        if option not in GENERATOR_OPTIONS and option.name != "--hidden"
    ):
        raise usage("edit needs at least one change")
    _check_generator_options(parsed)
    fields, removed_fields = _custom_field_names(parsed)
    # Checked before any secret is asked for.
    Entry("probe", 0).category = parsed.value("--category")

    unlocked = ctx.unlock()
    entries = unlocked.entries()
    record_id, entry = select(entries, wanted, Scope.LIVE)
    time = now()
    if (title := parsed.value("--title")) is not None:
        entry.title = title
        if any(key != record_id and other.title == title for key, other in entries):
            raise _title_conflict()
    for name in removed_fields:
        if not entry.remove_custom_field(name):
            raise not_found("the entry has no custom field with that name; nothing was changed")
    _edit_labels(entry, parsed)
    dropped = False
    if parsed.has("--password") or parsed.has("--generate"):
        # The replaced password goes to the history with this time.
        change = entry.change_password(_read_password(ctx.prompter, parsed), time)
        dropped = change is PasswordChange.HISTORY_DROPPED
    if parsed.has("--notes"):
        entry.notes = _read_notes(ctx.prompter)
    if parsed.has("--clear-notes"):
        entry.notes = ""
    _read_custom_fields(ctx.prompter, entry, fields, parsed.has("--hidden"))
    ctx.prompter.ensure_consumed()
    _stamp(entry, time)
    unlocked.put(record_id, entry)
    print(f"Updated entry {_label(record_id, entry)}")
    if dropped:
        print(
            "note: the previous password was too large to keep in the history, "
            "so the password history of this entry was emptied",
            file=sys.stderr,
        )


def _edit_labels(entry: Entry, parsed: Parsed) -> None:
    """Apply the changes that need no secret input."""
    if (username := parsed.value("--username")) is not None:
        entry.username = username
    if (url := parsed.value("--url")) is not None:
        entry.url = url
    if parsed.has("--favorite") or parsed.has("--no-favorite"):
        entry.favorite = parsed.has("--favorite")
    if parsed.has("--category") or parsed.has("--clear-category"):
        entry.category = parsed.value("--category")
    removed = parsed.values("--remove-tag")
    kept = [] if parsed.has("--clear-tags") else [tag for tag in entry.tags if tag not in removed]
    entry.set_tags([*kept, *parsed.values("--tag")])


def remove(ctx: Context, parsed: Parsed) -> None:
    wanted = selector(parsed, "remove")
    purge = parsed.has("--purge")
    confirmed = ctx.require_yes(parsed, "remove")
    unlocked = ctx.unlock()
    record_id, entry = select(unlocked.entries(), wanted, Scope.ALL if purge else Scope.LIVE)
    ctx.prompter.ensure_consumed()
    label = _label(record_id, entry)
    question = (
        f"Permanently delete entry {label}? This cannot be undone."
        if purge
        else f"Move entry {label} to the trash?"
    )
    if not confirmed and not ctx.prompter.confirm(question):
        print("Nothing was removed.")
        return
    if purge:
        unlocked.commit(unlocked.session.remove_record(unlocked.snapshot, record_id).snapshot)
        print(f"Permanently deleted entry {label}")
        return
    time = now()
    entry.trash(time)
    _stamp(entry, time)
    unlocked.put(record_id, entry)
    print(
        f"Moved entry {label} to the trash. Restore it with lvault untrash "
        f"{short_id(record_id)}; lvault empty-trash deletes it permanently."
    )


def trash(ctx: Context, _: Parsed) -> None:
    unlocked = ctx.unlock()
    ctx.prompter.ensure_consumed()
    for record_id, entry in unlocked.entries():
        if entry.is_trashed:
            title = display(entry.title)
            print(f"{short_id(record_id)}  {title}  (trashed {entry.trashed_at})")


def live_title_exists(entries: Entries, record_id: RecordId, title: str) -> bool:
    """Whether another entry outside the trash has this title."""
    return any(
        key != record_id and not entry.is_trashed and entry.title == title for key, entry in entries
    )


def untrash(ctx: Context, parsed: Parsed) -> None:
    wanted = selector(parsed, "untrash")
    unlocked = ctx.unlock()
    ctx.prompter.ensure_consumed()
    entries = unlocked.entries()
    record_id, entry = select(entries, wanted, Scope.TRASHED)
    # These commands keep titles unique across the trash, but another writer
    # of the format may not have.
    if live_title_exists(entries, record_id, entry.title):
        raise conflict("a live entry already has this title; rename it first. Nothing was changed")
    entry.restore()
    _stamp(entry, now())
    unlocked.put(record_id, entry)
    print(f"Restored entry {_label(record_id, entry)} from the trash")


def empty_trash(ctx: Context, parsed: Parsed) -> None:
    confirmed = ctx.require_yes(parsed, "empty-trash")
    unlocked = ctx.unlock()
    ctx.prompter.ensure_consumed()
    trashed = [record_id for record_id, entry in unlocked.entries() if entry.is_trashed]
    if not trashed:
        print("The trash is empty; nothing was deleted.")
        return
    question = f"Permanently delete {len(trashed)} entries in the trash? This cannot be undone."
    if not confirmed and not ctx.prompter.confirm(question):
        print("Nothing was deleted.")
        return
    # Chain the removals, so one commit deletes every trashed entry.
    staged = Staged(unlocked.snapshot, unlocked.session)
    for record_id in trashed:
        staged = staged.session.remove_record(staged.snapshot, record_id)
    unlocked.commit(staged.snapshot)
    print(f"Permanently deleted {len(trashed)} entries from the trash.")


def history(ctx: Context, parsed: Parsed) -> None:
    wanted = selector(parsed, "history")
    parsed.exclusive("--clear", "--show-passwords")
    clear = parsed.has("--clear")
    if parsed.has("--yes") and not clear:
        raise usage("--yes needs --clear")
    confirmed = clear and ctx.require_yes(parsed, "history --clear")
    unlocked = ctx.unlock()
    ctx.prompter.ensure_consumed()
    record_id, entry = select(unlocked.entries(), wanted, Scope.LIVE)
    label, former = _label(record_id, entry), entry.password_history
    if not clear:
        if not former:
            print(f"Entry {label} has no former passwords.")
        # Newest first; each line gives the time that password was replaced.
        for number, item in enumerate(reversed(former), 1):
            shown = (
                f"  password: {display(item.password)}" if parsed.has("--show-passwords") else ""
            )
            print(f"{number}  replaced {item.replaced_at}{shown}")
        return
    if not former:
        print("There are no former passwords to clear.")
        return
    question = f"Delete {len(former)} former password(s) of entry {label}? This cannot be undone."
    if not confirmed and not ctx.prompter.confirm(question):
        print("Nothing was cleared.")
        return
    entry.clear_password_history()
    _stamp(entry, now())
    unlocked.put(record_id, entry)
    print(f"Cleared the password history of entry {label}")


def duplicates(ctx: Context, _: Parsed) -> None:
    unlocked = ctx.unlock()
    ctx.prompter.ensure_consumed()
    entries = unlocked.entries()
    labels = {record_id: _label(record_id, entry) for record_id, entry in entries}
    groups = duplicate_groups(entries)
    for heading, found in (
        ("Entries that share a password", groups.same_password),
        ("Entries with the same login (website host and username)", groups.same_login),
    ):
        print(f"{heading}:" if found else f"{heading}: none")
        for members in found:
            print(f"  {', '.join(labels[record_id] for record_id in members)}")
    print("Entries in the trash are not compared. Passwords are never shown.")
