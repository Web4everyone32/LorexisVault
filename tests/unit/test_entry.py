"""Entry encoding: round trips, strict rejections, and redaction."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from lorexisvault.entries import (
    CustomFieldKind,
    Entry,
    EntryError,
    EntryErrorKind,
    EntryField,
    PasswordChange,
    duplicate_groups,
    normalized_host,
)
from lorexisvault.entries.entry import (
    ENTRY_SIZE_BUCKETS,
    ENTRY_VERSION,
    LEGACY_ENTRY_VERSION,
    MAX_CATEGORY_BYTES,
    MAX_CUSTOM_FIELD_NAME_CHARS,
    MAX_CUSTOM_FIELD_VALUE_BYTES,
    MAX_CUSTOM_FIELDS,
    MAX_ENTRY_BYTES,
    MAX_NOTES_BYTES,
    MAX_PASSWORD_BYTES,
    MAX_PASSWORD_HISTORY,
    MAX_TAG_BYTES,
    MAX_TAGS,
    MAX_TITLE_CHARS,
    MAX_URL_BYTES,
    MAX_USERNAME_BYTES,
    padded_len,
)
from tests.helpers import fails

PASSWORD = "synthetic-entry-password-7Q"
OLD_PASSWORD = "synthetic-old-password-3K"
NOTES = "synthetic recovery note"
HIDDEN_VALUE = "synthetic-hidden-pin-8812"
TEXT_VALUE = "synthetic-text-value-55"
TEXT, HIDDEN = CustomFieldKind.TEXT, CustomFieldKind.HIDDEN
FIELD = EntryErrorKind.INVALID_FIELD


def sample() -> Entry:
    entry = Entry("Example account", 1_700_000_000)
    entry.username = "synthetic-user@example.test"
    entry.password = PASSWORD
    entry.url = "https://example.test/login"
    entry.notes = NOTES
    entry.favorite = True
    entry.set_tags(["work", "email", "work"])
    entry.modified = 1_700_000_100
    return entry


def full_sample() -> Entry:
    entry = sample()
    entry.password = OLD_PASSWORD
    entry.change_password(PASSWORD, 1_700_000_050)
    entry.category = "Finance"
    entry.set_custom_field("PIN", HIDDEN_VALUE, HIDDEN)
    entry.set_custom_field("Account", TEXT_VALUE, TEXT)
    entry.trash(1_700_000_200)
    return entry


def minimal() -> bytes:
    """The encoding of an entry with a one-byte title and nothing else."""
    return bytes(Entry("t", 5).encode())


def text(value: bytes) -> bytes:
    return len(value).to_bytes(2) + value


def u64(value: int) -> bytes:
    return value.to_bytes(8)


def raw(title: bytes = b"t", favorite: int = 0, tags: tuple[bytes, ...] = ()) -> bytes:
    """A version 1 encoding from raw parts, so invalid ones can be tested."""
    return b"".join(
        (
            bytes([LEGACY_ENTRY_VERSION]),
            text(title),
            text(b"") * 4,
            bytes([favorite]),
            u64(1),
            u64(2),
            bytes([len(tags)]),
            *(bytes([len(tag)]) + tag for tag in tags),
        )
    )


def v2_body(tail: bytes) -> bytes:
    return bytes([ENTRY_VERSION]) + raw()[1:] + tail


def pad(body: bytes) -> bytes:
    """Append the canonical padding to an unpadded version 2 body."""
    unpadded = len(body) + 2
    total = padded_len(unpadded)
    assert total is not None
    return body + (total - unpadded).to_bytes(2) + bytes(total - unpadded)


def v2(tail: bytes) -> bytes:
    """A canonical encoding with the given category, trashed, history, and fields."""
    return pad(v2_body(tail))


V1_MINIMAL = b"\x01\x00\x01t" + bytes(8) + b"\x00" + u64(5) + u64(5) + b"\x00"


def test_round_trip_preserves_every_field() -> None:
    entry = sample()
    data = entry.encode()
    decoded = Entry.decode(data)
    assert decoded == entry
    assert decoded.title == "Example account"
    assert decoded.username == "synthetic-user@example.test"
    assert decoded.password == PASSWORD
    assert decoded.url == "https://example.test/login"
    assert decoded.notes == NOTES
    assert decoded.favorite
    assert decoded.tags == ("email", "work")
    assert (decoded.created, decoded.modified) == (1_700_000_000, 1_700_000_100)
    assert decoded.encode() == data


def test_version_1_vector_decodes_to_an_entry_with_empty_v2_fields() -> None:
    decoded = Entry.decode(V1_MINIMAL)
    assert decoded == Entry("t", 5)
    assert decoded.category is None
    assert not decoded.is_trashed
    assert decoded.password_history == ()
    assert decoded.custom_fields == ()


def test_encoding_is_deterministic_and_versioned() -> None:
    # No category, not trashed, no history or custom fields.
    expected = b"\x02" + V1_MINIMAL[1:] + bytes(4)
    padding = 256 - len(expected) - 2
    assert minimal() == expected + padding.to_bytes(2) + bytes(padding)
    assert sample().encode() == sample().encode()


def test_unicode_and_maximum_fields_round_trip() -> None:
    entry = maximal()
    entry.category = None
    entry.modified = (1 << 64) - 1
    data = entry.encode()
    assert len(data) <= MAX_ENTRY_BYTES
    assert Entry.decode(data) == entry


@pytest.mark.parametrize("make", [sample, full_sample])
def test_every_byte_of_a_valid_encoding_is_required(make: type[Entry]) -> None:
    data = bytes(make().encode())  # type: ignore[call-arg]
    for length in range(len(data)):
        with fails(EntryErrorKind.TRUNCATED):
            Entry.decode(data[:length])
    with fails(EntryErrorKind.TRAILING_DATA):
        Entry.decode(data + b"\0")


def test_trailing_data_unknown_versions_and_oversize_input_are_rejected() -> None:
    with fails(EntryErrorKind.TRAILING_DATA):
        Entry.decode(minimal() + b"\0")
    # Version 1 inputs carry no padding.
    with fails(EntryErrorKind.TRAILING_DATA):
        Entry.decode(V1_MINIMAL + b"\0\0")
    for version in (0, 3, 0xFF):
        with fails(EntryErrorKind.UNSUPPORTED_VERSION):
            Entry.decode(bytes([version]) + minimal()[1:])
    with fails(EntryErrorKind.TOO_LARGE):
        Entry.decode(minimal().ljust(MAX_ENTRY_BYTES + 1, b"\0"))


def test_invalid_utf8_is_rejected() -> None:
    surrogate = b"\x01" + text(b"t") + text(b"") + text(b"\xed\xa0\x80")
    for data in (raw(b"\xff"), raw(tags=(b"\xc3",)), surrogate):
        with fails(EntryErrorKind.INVALID_UTF8):
            Entry.decode(data)
    # A Python string can hold a lone surrogate, which has no encoding.
    entry = Entry("t", 0)
    for name in ("title", "username", "password", "url", "notes", "category"):
        with fails(EntryErrorKind.INVALID_UTF8):
            setattr(entry, name, "a\ud800")
    with fails(EntryErrorKind.INVALID_UTF8):
        entry.set_custom_field("a", "\udfff", TEXT)
    assert entry == Entry("t", 0)


def test_invalid_titles_are_rejected() -> None:
    long = "a" * (MAX_TITLE_CHARS + 1)
    for title in ("", long, "line\nbreak", "esc\x1b[31m"):
        with fails(FIELD, EntryField.TITLE):
            Entry(title, 0)
    entry = Entry("ok", 0)
    with fails(FIELD, EntryField.TITLE):
        entry.title = ""
    assert entry.title == "ok"
    for data in (b"", b"a\tb", long.encode()):
        with fails(FIELD, EntryField.TITLE):
            Entry.decode(raw(data))


@pytest.mark.parametrize(
    ("index", "name", "limit", "field"),
    [
        (0, "username", MAX_USERNAME_BYTES, EntryField.USERNAME),
        (1, "password", MAX_PASSWORD_BYTES, EntryField.PASSWORD),
        (2, "url", MAX_URL_BYTES, EntryField.URL),
        (3, "notes", MAX_NOTES_BYTES, EntryField.NOTES),
    ],
)
def test_oversize_fields_are_rejected_by_setters_and_decoder(
    index: int, name: str, limit: int, field: EntryField
) -> None:
    with fails(FIELD, field):
        setattr(Entry("t", 0), name, "x" * (limit + 1))
    fields = [text(b"")] * 4
    fields[index] = text(b"x" * (limit + 1))
    with fails(FIELD, field):
        Entry.decode(b"\x01" + text(b"t") + b"".join(fields) + bytes(18))


def test_favorite_flag_must_be_canonical() -> None:
    assert not Entry.decode(raw(favorite=0)).favorite
    assert Entry.decode(raw(favorite=1)).favorite
    for flag in (2, 0x80, 0xFF):
        with fails(EntryErrorKind.INVALID_FLAG):
            Entry.decode(raw(favorite=flag))


def test_tags_must_be_strictly_ascending() -> None:
    assert Entry.decode(raw(tags=(b"a", b"b"))).tags == ("a", "b")
    for tags in ((b"b", b"a"), (b"a", b"a")):
        with fails(EntryErrorKind.UNSORTED_TAGS):
            Entry.decode(raw(tags=tags))


def test_invalid_tags_are_rejected() -> None:
    entry = Entry("t", 0)
    for tag in ("", "x" * (MAX_TAG_BYTES + 1), "a\x07"):
        with fails(FIELD, EntryField.TAG):
            entry.set_tags([tag])
    names = [f"{i:03}" for i in range(MAX_TAGS + 1)]
    with fails(EntryErrorKind.TOO_MANY_TAGS):
        entry.set_tags(names)
    assert entry.tags == ()
    for data in (b"", b"x" * 65, b"a\nb"):
        with fails(FIELD, EntryField.TAG):
            Entry.decode(raw(tags=(data,)))
    with fails(EntryErrorKind.TOO_MANY_TAGS):
        Entry.decode(raw(tags=tuple(name.encode() for name in names)))


def test_debug_output_redacts_secret_fields() -> None:
    entry = full_sample()
    shown = repr(entry)
    for value in (PASSWORD, OLD_PASSWORD, HIDDEN_VALUE, TEXT_VALUE, NOTES):
        assert value not in shown
    assert "synthetic-user" not in shown
    assert "example.test" not in shown
    for value in ("Example account", "PIN", "HIDDEN", "Finance", "1700000050"):
        assert value in shown
    assert OLD_PASSWORD not in repr(entry.password_history[0])
    assert HIDDEN_VALUE not in repr(entry.custom_field("PIN"))


def test_errors_name_fields_without_values() -> None:
    assert str(EntryError(FIELD, EntryField.PASSWORD)) == "invalid entry password"
    assert (
        str(EntryError(FIELD, EntryField.CUSTOM_FIELD_VALUE)) == "invalid entry custom field value"
    )
    for kind in EntryErrorKind:
        assert str(EntryError(kind))


def test_version_2_round_trip_preserves_every_field() -> None:
    entry = full_sample()
    data = entry.encode()
    assert data[0] == ENTRY_VERSION
    assert len(data) in ENTRY_SIZE_BUCKETS
    decoded = Entry.decode(data)
    assert decoded == entry
    assert decoded.password == PASSWORD
    assert decoded.category == "Finance"
    assert decoded.trashed_at == 1_700_000_200
    (item,) = decoded.password_history
    assert (item.password, item.replaced_at) == (OLD_PASSWORD, 1_700_000_050)
    assert [field.name for field in decoded.custom_fields] == ["Account", "PIN"]
    pin = decoded.custom_field("PIN")
    assert pin is not None
    assert (pin.value, pin.kind) == (HIDDEN_VALUE, HIDDEN)
    assert decoded.encode() == data


def test_version_1_entries_re_encode_as_version_2() -> None:
    decoded = Entry.decode(raw(b"Legacy", 1, (b"a", b"b")))
    assert (decoded.title, decoded.favorite, decoded.tags) == ("Legacy", True, ("a", "b"))
    data = decoded.encode()
    assert data[0] == ENTRY_VERSION
    assert Entry.decode(data) == decoded


def test_padded_len_follows_the_buckets() -> None:
    for unpadded, expected in [
        (0, 256),
        (256, 256),
        (257, 512),
        (2049, 4096),
        (4097, 8192),
        (8193, 12288),
        (MAX_ENTRY_BYTES, MAX_ENTRY_BYTES),
        (MAX_ENTRY_BYTES + 1, None),
    ]:
        assert padded_len(unpadded) == expected
    assert len(ENTRY_SIZE_BUCKETS) == 20
    assert ENTRY_SIZE_BUCKETS[-1] == MAX_ENTRY_BYTES
    assert sorted(set(ENTRY_SIZE_BUCKETS)) == list(ENTRY_SIZE_BUCKETS)


def test_padding_hides_small_differences_in_content_size() -> None:
    short, long = Entry("t", 0), Entry("t", 0)
    short.notes, long.notes = "n" * 10, "n" * 200
    assert len(short.encode()) == len(long.encode()) == 256


@pytest.mark.parametrize(("size", "expected"), [(256, 256), (257, 512), (4096, 4096)])
def test_encodings_land_exactly_on_bucket_boundaries(size: int, expected: int) -> None:
    entry = Entry("t", 0)
    entry.notes = "n" * (size - 36)  # The other fields take 36 unpadded bytes.
    data = entry.encode()
    assert len(data) == expected
    assert Entry.decode(data) == entry


def test_nonzero_padding_is_rejected() -> None:
    for offset, value in ((255, 1), (50, 0x80)):
        data = bytearray(minimal())
        data[offset] = value
        with fails(EntryErrorKind.INVALID_PADDING):
            Entry.decode(data)


def test_non_canonical_padding_lengths_are_rejected() -> None:
    body = v2_body(bytes(4))
    unpadded = len(body) + 2
    # A larger bucket than needed, no padding, and one byte short of a bucket.
    for total in (512, unpadded, 255):
        with fails(EntryErrorKind.INVALID_PADDING):
            Entry.decode(body + (total - unpadded).to_bytes(2) + bytes(total - unpadded))
    room = 256 - unpadded
    for claimed, kind in (
        (room + 1, EntryErrorKind.TRUNCATED),
        (room - 1, EntryErrorKind.TRAILING_DATA),
    ):
        with fails(kind):
            Entry.decode(body + claimed.to_bytes(2) + bytes(room))
    expected = Entry("t", 1)
    expected.modified = 2
    assert Entry.decode(v2(bytes(4))) == expected


def test_trashed_flag_and_category_must_be_canonical() -> None:
    with fails(EntryErrorKind.INVALID_FLAG):
        Entry.decode(v2(b"\0\2\0\0"))
    assert Entry.decode(v2(b"\0\1" + u64(9) + b"\0\0")).trashed_at == 9
    assert Entry.decode(v2(b"\2ok\0\0\0")).category == "ok"
    size = MAX_CATEGORY_BYTES + 1
    for tail in (b"\3a\nb\0\0\0", bytes([size]) + b"c" * size + bytes(3)):
        with fails(FIELD, EntryField.CATEGORY):
            Entry.decode(v2(tail))


def history_tail(*items: tuple[int, bytes]) -> bytes:
    encoded = b"".join(u64(at) + text(password) for at, password in items)
    return bytes([0, 0, len(items)]) + encoded + b"\0"


def test_history_must_be_bounded_and_non_empty() -> None:
    items = [(i, b"p") for i in range(MAX_PASSWORD_HISTORY + 1)]
    decoded = Entry.decode(v2(history_tail(*items[:-1])))
    assert len(decoded.password_history) == MAX_PASSWORD_HISTORY
    with fails(EntryErrorKind.TOO_MANY_HISTORY_ITEMS):
        Entry.decode(v2(history_tail(*items)))
    for password in (b"", b"p" * (MAX_PASSWORD_BYTES + 1)):
        with fails(FIELD, EntryField.PASSWORD_HISTORY):
            Entry.decode(v2(history_tail((1, password))))
    # Order is insertion order, so decreasing timestamps are accepted.
    decoded = Entry.decode(v2(history_tail((9, b"a"), (3, b"b"))))
    assert [item.replaced_at for item in decoded.password_history] == [9, 3]


def custom_tail(*fields: tuple[bytes, int, bytes]) -> bytes:
    encoded = b"".join(text(name) + bytes([kind]) + text(value) for name, kind, value in fields)
    return bytes([0, 0, 0, len(fields)]) + encoded


def test_custom_fields_must_be_canonical() -> None:
    decoded = Entry.decode(v2(custom_tail((b"a", 0, b"x"), (b"b", 1, b""))))
    assert [field.kind for field in decoded.custom_fields] == [TEXT, HIDDEN]
    for fields in ([(b"b", 0, b""), (b"a", 0, b"")], [(b"a", 0, b""), (b"a", 1, b"")]):
        with fails(EntryErrorKind.UNSORTED_CUSTOM_FIELDS):
            Entry.decode(v2(custom_tail(*fields)))
    for kind in (2, 0x80, 0xFF):
        with fails(EntryErrorKind.INVALID_CUSTOM_FIELD_KIND):
            Entry.decode(v2(custom_tail((b"a", kind, b""))))
    for name in (b"", b"a\tb", b"n" * (MAX_CUSTOM_FIELD_NAME_CHARS + 1)):
        with fails(FIELD, EntryField.CUSTOM_FIELD_NAME):
            Entry.decode(v2(custom_tail((name, 0, b""))))
    with fails(EntryErrorKind.INVALID_UTF8):
        Entry.decode(v2(custom_tail((b"a", 0, b"\xff"))))
    names = [f"{i:03}".encode() for i in range(MAX_CUSTOM_FIELDS + 1)]
    with fails(EntryErrorKind.TOO_MANY_CUSTOM_FIELDS):
        Entry.decode(v2(custom_tail(*((name, 0, b"") for name in names))))
    # Values may hold line breaks, like notes.
    field = Entry.decode(v2(custom_tail((b"a", 0, b"line\nbreak")))).custom_field("a")
    assert field is not None
    assert field.value == "line\nbreak"


def test_change_password_records_history() -> None:
    entry = Entry("t", 0)
    # Neither an empty nor an unchanged password is recorded.
    assert entry.change_password("first", 10) is PasswordChange.NOT_RECORDED
    assert entry.change_password("first", 11) is PasswordChange.NOT_RECORDED
    assert not list(entry.password_history)
    assert entry.change_password("second", 12) is PasswordChange.RECORDED
    assert entry.password == "second"
    assert [(old.password, old.replaced_at) for old in entry.password_history] == [("first", 12)]
    assert entry.modified == 0
    entry.password = "third"
    assert [old.password for old in entry.password_history] == ["first"]
    entry.change_password("", 13)
    assert [old.password for old in entry.password_history] == ["first", "third"]
    with fails(FIELD, EntryField.PASSWORD):
        entry.change_password("p" * (MAX_PASSWORD_BYTES + 1), 14)
    assert len(entry.password_history) == 2
    entry.clear_password_history()
    assert not list(entry.password_history)


def test_history_evicts_the_oldest_beyond_the_bound() -> None:
    entry = Entry("t", 0)
    entry.password = "p0"
    for i in range(1, 26):
        entry.change_password(f"p{i}", 100 + i)
    assert [(item.password, item.replaced_at) for item in entry.password_history] == [
        (f"p{i}", 101 + i) for i in range(5, 25)
    ]
    assert entry.password == "p25"
    assert Entry.decode(entry.encode()) == entry


def maximal() -> Entry:
    """An entry whose version 1 fields and category are at their maxima."""
    entry = Entry("é" * MAX_TITLE_CHARS, 0)
    entry.username = "u" * MAX_USERNAME_BYTES
    entry.password = "p" * MAX_PASSWORD_BYTES
    entry.url = "h" * MAX_URL_BYTES
    entry.notes = "n" * MAX_NOTES_BYTES
    entry.set_tags(f"{i:0>{MAX_TAG_BYTES}}" for i in range(MAX_TAGS))
    entry.category = "c" * MAX_CATEGORY_BYTES
    return entry


def test_history_evicts_by_size_to_stay_within_the_limit() -> None:
    entry = maximal()
    for i in range(MAX_PASSWORD_HISTORY):
        entry.change_password(f"{i:0>{MAX_PASSWORD_BYTES}}", i)
        assert len(entry.encode()) <= MAX_ENTRY_BYTES
    times = [item.replaced_at for item in entry.password_history]
    assert 0 < len(times) < MAX_PASSWORD_HISTORY
    # The newest former password is kept and the oldest were evicted.
    assert times[-1] == MAX_PASSWORD_HISTORY - 1
    assert times == sorted(set(times))
    entry.trash(1)
    data = entry.encode()
    assert len(data) <= MAX_ENTRY_BYTES
    assert Entry.decode(data) == entry


def near_limit(password: str, history: str) -> Entry:
    """An entry whose budget is used exactly."""
    entry = Entry("t", 0)
    entry.password = history
    entry.change_password(password, 1)
    index = 0
    while (room := MAX_ENTRY_BYTES - entry._budget_len()) > 0:
        value = min(room - 7, MAX_CUSTOM_FIELD_VALUE_BYTES)
        entry.set_custom_field(f"{index:02}", "v" * value, TEXT)
        index += 1
    assert entry._budget_len() == MAX_ENTRY_BYTES
    return entry


def test_change_password_fits_after_evicting_the_whole_history() -> None:
    # Growing the password by 1096 bytes fits once the 1110-byte history item
    # is evicted, but recording the 3000-byte old password does not.
    entry = near_limit("o" * 3000, "h" * 1100)
    following = "n" * MAX_PASSWORD_BYTES
    assert entry.change_password(following, 2) is PasswordChange.HISTORY_DROPPED
    assert entry.password == following
    assert not list(entry.password_history)
    assert Entry.decode(entry.encode()) == entry


def test_change_password_refuses_when_even_an_empty_history_overflows() -> None:
    entry = near_limit("old", "h")
    before = entry.copy()
    with fails(EntryErrorKind.TOO_LARGE):
        entry.change_password("n" * 100, 2)
    assert entry == before


def test_setters_refuse_to_exceed_the_total_limit() -> None:
    entry = maximal()
    refused = None
    for index in range(MAX_CUSTOM_FIELDS):
        try:
            entry.set_custom_field(f"f{index:02}", "v" * 4096, HIDDEN)
        except EntryError as error:
            refused = error.kind
            break
    assert refused is EntryErrorKind.TOO_LARGE
    assert entry.custom_fields
    before = entry.copy()
    entry.notes = "n" * MAX_NOTES_BYTES
    with fails(EntryErrorKind.TOO_LARGE):
        entry.set_custom_field("zz", "v" * 4096, TEXT)
    assert entry == before
    entry.trash(5)
    data = entry.encode()
    assert len(data) in ENTRY_SIZE_BUCKETS
    assert Entry.decode(data) == entry


def test_decoder_rejects_entries_the_mutators_cannot_build() -> None:
    # An untrashed entry whose unpadded length leaves no room for trashing.
    base = len(v2_body(custom_tail((b"a", 0, b""), (b"b", 0, b"")))) + 2
    first = b"x" * MAX_CUSTOM_FIELD_VALUE_BYTES
    second = b"y" * (MAX_ENTRY_BYTES - 4 - base - len(first))
    data = v2(custom_tail((b"a", 0, first), (b"b", 0, second)))
    assert len(data) == MAX_ENTRY_BYTES
    with fails(EntryErrorKind.TOO_LARGE):
        Entry.decode(data)


def test_custom_fields_are_sorted_replaced_and_removed() -> None:
    entry = Entry("t", 0)
    entry.set_custom_field("b", "1", TEXT)
    entry.set_custom_field("a", "2", TEXT)
    entry.set_custom_field("b", "3", HIDDEN)
    assert [(f.name, f.value) for f in entry.custom_fields] == [("a", "2"), ("b", "3")]
    assert entry.remove_custom_field("a")
    assert not entry.remove_custom_field("a")
    assert len(entry.custom_fields) == 1
    for name in ("", "a\x07"):
        with fails(FIELD, EntryField.CUSTOM_FIELD_NAME):
            entry.set_custom_field(name, "", TEXT)
    with fails(FIELD, EntryField.CUSTOM_FIELD_VALUE):
        entry.set_custom_field("v", "v" * (MAX_CUSTOM_FIELD_VALUE_BYTES + 1), TEXT)
    full = Entry("t", 0)
    for i in range(MAX_CUSTOM_FIELDS):
        full.set_custom_field(f"{i:02}", "", TEXT)
    with fails(EntryErrorKind.TOO_MANY_CUSTOM_FIELDS):
        full.set_custom_field("new", "", TEXT)
    full.set_custom_field("00", "replace", TEXT)
    assert Entry.decode(full.encode()) == full


def test_category_is_validated_like_a_tag() -> None:
    entry = Entry("t", 0)
    entry.category = "Work"
    for category in ("", "a\nb", "c" * (MAX_CATEGORY_BYTES + 1)):
        with fails(FIELD, EntryField.CATEGORY):
            entry.category = category
    assert entry.category == "Work"
    entry.category = None
    assert entry.category is None


def test_trash_and_restore() -> None:
    entry = Entry("t", 0)
    before = entry.is_trashed
    entry.trash(10)
    assert (before, entry.is_trashed) == (False, True)
    entry.trash(20)  # Trashing again keeps the first time.
    assert [entry.trashed_at] == [10]
    assert Entry.decode(entry.encode()).trashed_at == 10
    entry.restore()
    assert entry.trashed_at is None
    assert Entry.decode(entry.encode()) == entry


@pytest.mark.parametrize(
    "label",
    [
        "\u202egpj.exe",
        "a\u200bb",
        "line\u2028sep",
        "\ufeffbom",
        "soft\u00ad",
        " ",
        "  \t",
        "\u3000",
    ],
)
def test_labels_reject_invisible_and_blank_text(label: str) -> None:
    with fails(FIELD, EntryField.TITLE):
        Entry(label, 0)
    entry = Entry("Café · Mail", 0)
    with fails(FIELD, EntryField.TAG):
        entry.set_tags([label])
    with fails(FIELD, EntryField.CATEGORY):
        entry.category = label
    with fails(FIELD, EntryField.CUSTOM_FIELD_NAME):
        entry.set_custom_field(label, "", TEXT)


@given(st.binary(max_size=120), st.sampled_from([b"", b"\1", b"\2", v2_body(b"")]))
def test_arbitrary_bytes_fail_with_a_typed_error(data: bytes, prefix: bytes) -> None:
    for candidate in (prefix + data, pad(prefix + data)):
        try:
            entry = Entry.decode(candidate)
        except EntryError:
            continue
        if candidate[0] == ENTRY_VERSION:
            assert entry.encode() == candidate


@given(
    st.text(max_size=300),
    st.text(max_size=300),
    st.lists(st.text(min_size=1, max_size=10), max_size=5),
    st.dictionaries(st.text(min_size=1, max_size=10), st.text(max_size=50), max_size=5),
)
def test_accepted_values_round_trip(
    password: str, notes: str, tags: list[str], fields: dict[str, str]
) -> None:
    entry = Entry("t", 0)
    try:
        entry.password = password
        entry.notes = notes
        entry.set_tags(tags)
        for name, value in fields.items():
            entry.set_custom_field(name, value, HIDDEN)
    except EntryError:
        pass
    assert Entry.decode(entry.encode()) == entry


def login(username: str, url: str, password: str) -> Entry:
    entry = Entry("t", 0)
    entry.username, entry.url, entry.password = username, url, password
    return entry


def test_duplicate_groups_find_reused_passwords_and_logins() -> None:
    trashed = login("alice", "https://example.test", "synthetic-shared-1")
    trashed.trash(1)
    groups = duplicate_groups(
        [
            (1, login("alice", "https://Example.test/login", "synthetic-shared-1")),
            (2, login("bob", "https://other.test", "synthetic-unique-2")),
            (3, login("alice", "http://www.example.test:8443/x?y#z", "synthetic-shared-1")),
            (4, login("", "https://example.test", "")),
            (5, login("bob", "other.test/path", "")),
            (6, trashed),
            (7, login("Alice", "https://example.test", "synthetic-unique-3")),
        ]
    )
    assert groups.same_password == [[1, 3]]
    assert groups.same_login == [[1, 3], [2, 5]]
    assert "synthetic" not in repr(groups)


def test_duplicate_groups_of_unique_entries_are_empty() -> None:
    entries = [
        ("a", login("u1", "https://a.test", "synthetic-1")),
        ("b", login("u1", "https://b.test", "synthetic-2")),
    ]
    for given_entries in (entries, []):
        groups = duplicate_groups(given_entries)
        assert groups.same_password == groups.same_login == []


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://Example.TEST/path", "example.test"),
        ("https://user:pw@example.test:443/", "example.test"),
        ("https://www.example.test.", "example.test"),
        ("example.test/login", "example.test"),
        ("  example.test  ", "example.test"),
        ("http://[2001:DB8::1]:8080/", "2001:db8::1"),
        ("android-app://com.example.app", "com.example.app"),
        ("", None),
        ("https://", None),
        ("https:///path", None),
        ("https://exa mple.test", None),
        ("http://[::1", None),
        ("http://\x1cexample.test", None),
        ("https://İ.test", "İ.test"),
    ],
)
def test_hosts_are_normalized(url: str, expected: str | None) -> None:
    assert normalized_host(url) == expected
