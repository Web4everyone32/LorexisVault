"""Text, identifiers, destinations, capabilities, and limits."""

import re
from collections.abc import Callable
from dataclasses import replace

import pytest

from lorexisvault.authorization.destination import (
    Destination,
    DestinationErrorKind,
    Scheme,
)
from lorexisvault.authorization.model import (
    TIME_MAX,
    Capability,
    DeniedError,
    EntryField,
    Identity,
    IdentityErrorKind,
    LimitErrorKind,
    Limits,
    ReasonCode,
    add_time,
)
from lorexisvault.authorization.text import (
    ApprovalId,
    Category,
    DisplayName,
    EntryRef,
    OperationDescription,
    ParameterName,
    Tag,
    TextErrorKind,
    agent_id,
    instance_id,
    operation_digest,
)
from tests.helpers import fails

from .agents import agent, at, empty, instance

E = DestinationErrorKind


def test_labels_reject_bad_text() -> None:
    for value, kind in (
        ("", TextErrorKind.EMPTY),
        ("a" * 65, TextErrorKind.TOO_LONG),
        ("\u00e9" * 33, TextErrorKind.TOO_LONG),
        ("bad\nname", TextErrorKind.INVALID_CHARACTER),
        ("evil\u202etxt", TextErrorKind.INVALID_CHARACTER),
        ("zero\u200bwidth", TextErrorKind.INVALID_CHARACTER),
        ("lone\ud800surrogate", TextErrorKind.INVALID_CHARACTER),
        (" padded", TextErrorKind.SURROUNDING_WHITESPACE),
    ):
        with fails(kind):
            DisplayName(value)
    DisplayName("a" * 64)
    DisplayName("Release helper ü")
    Tag("work")
    Tag("work ")  # Entry labels may be padded.
    Category("Logins")
    OperationDescription("Update entry fields: title")
    OperationDescription("a" * 1024)
    with fails(TextErrorKind.EMPTY):
        Tag("   ")
    Tag("caf\u00e9")
    Tag("\U000e0080x")  # Just past the tag characters.


@pytest.mark.parametrize(
    "char",
    "\u00ad\u061c\u180e\u2028\u2029\ufff9\ufffb\U000e0041\U000e0000\U000e007f\u3164\u034f"
    "\u115f\u1160\uffa0\u200b\u200d\u2066\ufeff\u0085",
    ids=lambda char: f"{ord(char):04X}",
)
def test_labels_reject_invisible_characters(char: str) -> None:
    for make in (Tag, OperationDescription):
        with fails(TextErrorKind.INVALID_CHARACTER):
            make(f"a{char}b")


def test_entry_references_and_parameters_are_ascii_tokens() -> None:
    EntryRef("rec_01-AZ")
    EntryRef("a" * 128)
    ParameterName("new_title2")
    for make, value, kind in (
        (EntryRef, "a/b", TextErrorKind.INVALID_CHARACTER),
        (EntryRef, "a\n", TextErrorKind.INVALID_CHARACTER),
        (EntryRef, "a" * 129, TextErrorKind.TOO_LONG),
        (EntryRef, "", TextErrorKind.EMPTY),
        (ParameterName, "Title", TextErrorKind.INVALID_CHARACTER),
        (ParameterName, "2title", TextErrorKind.INVALID_CHARACTER),
        (ParameterName, "ti-tle", TextErrorKind.INVALID_CHARACTER),
    ):
        with fails(kind):
            make(value)


def test_vault_data_is_redacted() -> None:
    for value in (
        Tag("synthetic-secret-tag"),
        EntryRef("synthetic_ref"),
        OperationDescription("synthetic description"),
        Destination.parse("https://synthetic-host.example"),
    ):
        assert "synthetic" not in repr(value)


def test_identifiers_are_strict() -> None:
    last = bytes(15) + b"\x01"
    assert agent_id(last) == last
    for make in (agent_id, instance_id):
        for bad in (bytes(16), b"\x01" * 15, b"\x01" * 17):
            with fails(TextErrorKind.INVALID_IDENTIFIER):
                make(bad)
    with fails(TextErrorKind.INVALID_IDENTIFIER):
        operation_digest(bytes(31))


def test_approval_identifiers_round_trip_and_parse_strictly() -> None:
    hexadecimal = "a1" * 16
    approval = ApprovalId(instance_id(instance(0xA1)), 42)
    assert str(approval) == f"{hexadecimal}-42"
    assert ApprovalId.parse(str(approval)) == approval
    for bad in (
        "",
        "-1",
        f"{'A1' * 16}-1",
        f"{hexadecimal}-01",
        f"{hexadecimal}-+1",
        f"{hexadecimal}-",
        f"{hexadecimal}-1\n",
        f"{hexadecimal}-١",
        f"{'a1' * 15}-1",
        f"{'00' * 16}-1",
        f"{hexadecimal}-99999999999999999999",
    ):
        with fails(TextErrorKind.INVALID_IDENTIFIER):
            ApprovalId.parse(bad)


def test_capabilities_and_fields_parse_strictly() -> None:
    assert len(Capability) == 9
    assert Capability("entries.inspect") is Capability.ENTRIES_INSPECT
    for bad in (
        "",
        "entries",
        "Entries.List",
        "entries.list ",
        " entries.list",
        "entries.list\0",
        "entries.*",
        "*",
        "entries.read",
        "credential.use.any",
        "credential.*",
        "vault_status",
    ):
        with pytest.raises(ValueError, match="is not a valid"):
            Capability(bad)
    for bad in ("password", "notes", "username", "history", "totp", "Host", "url"):
        with pytest.raises(ValueError, match="is not a valid"):
            EntryField(bad)


def test_reason_codes_are_unique_and_coarse_for_agents() -> None:
    values = [code.value for code in ReasonCode]
    assert len(set(values)) == len(ReasonCode.__members__)
    assert all(re.fullmatch("[a-z_]+", value) for value in values)
    assert {code.mcp_error_code for code in ReasonCode} == {"denied", "limit_exceeded"}
    assert str(DeniedError(ReasonCode.TAG_NOT_ALLOWED)) == "denied"
    assert str(DeniedError(ReasonCode.CALL_EXPIRED)) == "limit_exceeded"


def test_accepts_canonical_origins() -> None:
    destination = Destination.parse("https://api.example.com")
    assert destination == Destination(Scheme.HTTPS, "api.example.com", 443)
    assert destination == Destination.parse("https://api.example.com:443")
    assert destination.origin == "https://api.example.com:443"
    assert Destination.parse("http://intranet.example:8080").port == 8080
    assert Destination.parse("http://intranet.example").port == 80
    for good in (
        "https://xn--bcher-kva.example",
        "https://a-b.c0.example:65535",
        f"https://{'a' * 63}.example",
    ):
        Destination.parse(good)


@pytest.mark.parametrize(
    ("value", "kind"),
    [
        ("", E.UNSUPPORTED_SCHEME),
        ("api.example.com", E.UNSUPPORTED_SCHEME),
        ("HTTPS://api.example.com", E.UNSUPPORTED_SCHEME),
        ("ftp://api.example.com", E.UNSUPPORTED_SCHEME),
        ("https:/api.example.com", E.UNSUPPORTED_SCHEME),
        ("https://API.example.com", E.NON_CANONICAL),
        ("https://api.example.com.", E.NON_CANONICAL),
        ("https://user@api.example.com", E.USERINFO),
        ("https://user:pw@api.example.com", E.USERINFO),
        ("https://api.example.com@evil.example", E.USERINFO),
        ("https://api%2eexample.com", E.PERCENT_ENCODED),
        ("https://*.example.com", E.WILDCARD),
        ("https://api.example.com/", E.NOT_AN_ORIGIN),
        ("https://api.example.com/path", E.NOT_AN_ORIGIN),
        ("https://api.example.com?q", E.NOT_AN_ORIGIN),
        ("https://api.example.com#f", E.NOT_AN_ORIGIN),
        ("https://api.example.com\\x", E.NOT_AN_ORIGIN),
        ("https://bücher.example", E.NON_ASCII),
        ("https://ápi.example.com", E.NON_ASCII),
        ("https://api.example.com ", E.WHITESPACE),
        ("https://api.exa mple.com", E.WHITESPACE),
        ("https://api.example.com\n", E.WHITESPACE),
        ("https://api.example.com:", E.INVALID_PORT),
        ("https://api.example.com:0", E.INVALID_PORT),
        ("https://api.example.com:0443", E.INVALID_PORT),
        ("https://api.example.com:+443", E.INVALID_PORT),
        ("https://api.example.com:65536", E.INVALID_PORT),
        ("https://api.example.com:44a", E.INVALID_PORT),
        ("https://api.example.com:443:1", E.INVALID_PORT),
        ("https://127.0.0.1", E.IP_LITERAL),
        ("https://93.184.215.14", E.IP_LITERAL),
        ("https://127.1", E.IP_LITERAL),
        ("https://2130706433", E.IP_LITERAL),
        ("https://0x7f.0x1", E.IP_LITERAL),
        ("https://[::1]", E.IP_LITERAL),
        ("https://[::1]:443", E.IP_LITERAL),
        ("https://localhost", E.INVALID_HOST),
        ("https://", E.INVALID_HOST),
        ("https://.example.com", E.INVALID_HOST),
        ("https://api..example.com", E.INVALID_HOST),
        ("https://-api.example.com", E.INVALID_HOST),
        ("https://api-.example.com", E.INVALID_HOST),
        ("https://ab--cd.example.com", E.INVALID_HOST),
        ("https://xn--.example.com", E.INVALID_HOST),
        ("https://api_x.example.com", E.INVALID_HOST),
        ("https://api.example.1com", E.INVALID_HOST),
        (f"https://{'a' * 64}.example", E.INVALID_HOST),
        (f"https://{'abcdefghi.' * 25}example", E.INVALID_HOST),
    ],
)
def test_rejects_near_misses(value: str, kind: DestinationErrorKind) -> None:
    with fails(kind):
        Destination.parse(value)


def test_destination_parts_are_validated() -> None:
    for host, port, kind in (
        ("api.example.com", 0, E.INVALID_PORT),
        ("api.example.com:443", 443, E.INVALID_HOST),
        ("a@b.example", 443, E.USERINFO),
    ):
        with fails(kind):
            Destination(Scheme.HTTPS, host, port)


def test_time_saturates() -> None:
    assert add_time(TIME_MAX, 1_000) == TIME_MAX
    assert add_time(1_000, 5) == 1_005


def test_default_limits_match_the_specification() -> None:
    assert Limits() == Limits(
        max_concurrent_calls=4,
        max_calls_per_window=60,
        rate_window=60_000,
        call_timeout=10_000,
        max_result_items=100,
        max_result_bytes=65_536,
        approval_ttl=300_000,
        max_grant_lifetime=86_400_000,
        max_pending_approvals=16,
    )
    Limits().validate()


@pytest.mark.parametrize(
    ("names", "value", "kind"),
    [
        (
            "max_concurrent_calls max_calls_per_window max_result_items max_result_bytes "
            "max_pending_approvals",
            0,
            LimitErrorKind.ZERO_LIMIT,
        ),
        (
            "rate_window call_timeout approval_ttl max_grant_lifetime",
            0,
            LimitErrorKind.DURATION_TOO_SHORT,
        ),
        ("max_concurrent_calls", 1 << 32, LimitErrorKind.OUT_OF_RANGE),
        ("call_timeout max_result_bytes", 1 << 64, LimitErrorKind.OUT_OF_RANGE),
    ],
)
def test_limits_are_validated(names: str, value: int, kind: LimitErrorKind) -> None:
    for name in names.split():
        change: dict[str, int] = {name: value}
        with fails(kind):
            empty(replace(Limits(), **change))


def test_result_caps_are_inclusive() -> None:
    limits = Limits()
    limits.check_result(100, 65_536)
    with fails(ReasonCode.RESULT_TOO_MANY_ITEMS):
        limits.check_result(101, 1)
    with fails(ReasonCode.RESULT_TOO_LARGE):
        limits.check_result(1, 65_537)
    small = Limits(max_result_items=2, max_result_bytes=10)
    small.check_result(2, 10)
    refused: list[tuple[Callable[[], None], ReasonCode]] = [
        (lambda: small.check_result(3, 11), ReasonCode.RESULT_TOO_MANY_ITEMS),
        (lambda: small.check_result(2, 11), ReasonCode.RESULT_TOO_LARGE),
    ]
    for call, kind in refused:
        with fails(kind):
            call()


def test_an_identity_must_outlive_its_creation() -> None:
    with fails(IdentityErrorKind.EXPIRY_NOT_AFTER_CREATION):
        Identity(agent(1), DisplayName("Synthetic"), at(5), at(5))
