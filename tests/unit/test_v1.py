"""v1 COSE codec checks against the independently generated vector."""

import time

import pytest
from hypothesis import given
from hypothesis import strategies as st

from lorexisvault.vault_format import FormatError, FormatErrorKind, cbor, v1
from tests.helpers import cose_vector, fails

VECTOR: dict[str, str] = cose_vector()["hex"]
MALFORMED = FormatErrorKind.MALFORMED


def raw(name: str) -> bytes:
    return bytes.fromhex(VECTOR[name])


VAULT = v1.vault_id(raw("vault_id"))
RECORD = v1.record_id(raw("record_id"))
GENERATION = v1.decode_generation(raw("generation"))
SLOT = v1.PassphraseSlot(raw("salt"), 65536, 3, 1, raw("wrapped_key"))
SAMPLE = raw("record_cose")

PROTECTED = bytes.fromhex("43a10103")
IV = bytes.fromhex("a1054c") + b"\x07" * 12
CIPHERTEXT = b"\x50" + bytes(16)


def recipient(unprotected: str = "a10124", wrapped: int = 40) -> bytes:
    return bytes.fromhex("818340" + unprotected) + bytes([0x58, wrapped]) + b"\x09" * wrapped


def assemble(
    protected: bytes = PROTECTED,
    unprotected: bytes = IV,
    ciphertext: bytes = CIPHERTEXT,
    recipients: bytes | None = None,
) -> bytes:
    """Build an object from raw CBOR pieces to test individual profile rules."""
    tail = recipient() if recipients is None else recipients
    return bytes.fromhex("d86084") + protected + unprotected + ciphertext + tail


def test_contexts_match_independent_vector() -> None:
    assert v1.record_context(VAULT, GENERATION, RECORD) == raw("record_external_aad")
    assert v1.manifest_context(VAULT, GENERATION, SLOT) == raw("manifest_external_aad")
    # ["Encrypt", h'a10103', external_aad] per RFC 9052 section 5.3.
    assert v1.enc_structure(b"\xaa") == b"\x83\x67Encrypt\x43\xa1\x01\x03\x41\xaa"


def test_agent_state_context_has_its_own_role() -> None:
    context = v1.agent_state_context(v1.vault_id(b"\x11" * 16), v1.agent_state_id(b"\x22" * 16))
    # ["LVLT", 1, 2, vault_id, state_id]
    assert context == b"\x85\x64LVLT\x01\x02\x50" + b"\x11" * 16 + b"\x50" + b"\x22" * 16


def test_fixture_objects_decode_and_reencode_exactly() -> None:
    for name in ("record_cose", "manifest_cose"):
        assert v1.encode_object(v1.decode_object(raw(name))) == raw(name)
    assert v1.decode_object(SAMPLE).iv == raw("record_iv")


def test_fixture_plaintexts_decode() -> None:
    entries = v1.decode_manifest(raw("manifest_plaintext"))
    assert [(entry.record_id, entry.generation) for entry in entries] == [(RECORD, GENERATION)]
    assert v1.encode_manifest(entries) == raw("manifest_plaintext")
    contents = v1.decode_record_plaintext(memoryview(raw("record_plaintext")))
    assert contents == b"synthetic record bytes"
    assert v1.encode_record_plaintext(contents) == raw("record_plaintext")


def test_rejects_unknown_tag_and_untagged_input() -> None:
    with fails(FormatErrorKind.UNSUPPORTED_VERSION):
        v1.decode_object(b"\xd8\x61" + SAMPLE[2:])  # tag 97, COSE_Mac
    with fails(FormatErrorKind.WRONG_FORMAT):
        v1.decode_object(SAMPLE[2:])
    with fails(MALFORMED):
        v1.decode_object(b"\xd9\x00\x60" + SAMPLE[2:])  # Non-minimal tag 96.


def test_rejects_alternate_content_and_wrap_algorithms() -> None:
    a128 = SAMPLE[:6] + b"\x01" + SAMPLE[7:]  # Protected header {1: 1} (A128GCM).
    # Recipient {1: -3} (A128KW) in place of {1: -5}.
    a128kw = SAMPLE.replace(b"\xa1\x01\x24", b"\xa1\x01\x22")
    for changed in (a128, a128kw):
        assert changed != SAMPLE
        with fails(FormatErrorKind.UNSUPPORTED_ALGORITHM):
            v1.decode_object(changed)


def test_rejects_every_truncation_trailing_data_and_oversize() -> None:
    for length in range(len(SAMPLE)):
        with pytest.raises(FormatError):
            v1.decode_object(SAMPLE[:length])
    with fails(MALFORMED):
        v1.decode_object(SAMPLE + b"\0")
    with fails(FormatErrorKind.TOO_LARGE):
        v1.decode_object(b"\xd8" * (v1.MAX_OBJECT_BYTES + 1))


def test_hand_built_minimal_object_is_accepted() -> None:
    decoded = v1.decode_object(assemble())
    assert decoded.iv == b"\x07" * 12
    assert v1.encode_object(decoded) == assemble()


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(assemble(protected=bytes.fromhex("45a201030440")), id="extra-protected"),
        pytest.param(
            assemble(unprotected=bytes.fromhex("a2044101054c") + b"\x07" * 12), id="unprotected-kid"
        ),
        pytest.param(assemble(unprotected=bytes.fromhex("a1054b") + b"\x07" * 11), id="short-iv"),
        pytest.param(assemble(ciphertext=b"\xf6"), id="detached"),
        pytest.param(
            assemble(recipients=b"\x82" + recipient()[1:] + recipient()[1:]), id="two-recipients"
        ),
        pytest.param(assemble(recipients=b"\x80"), id="no-recipients"),
        pytest.param(assemble(recipients=recipient(wrapped=32)), id="short-wrapped-key"),
        pytest.param(assemble(recipients=recipient("a20124044101")), id="recipient-kid"),
        pytest.param(
            assemble(recipients=b"\x81\x83\x41\xa0" + recipient()[3:]), id="recipient-protected-map"
        ),
        pytest.param(assemble(ciphertext=b"\x58\x10" + bytes(16)), id="non-minimal-length"),
        pytest.param(
            assemble(ciphertext=b"\x5f\x50" + bytes(16) + b"\xff"), id="indefinite-length"
        ),
        pytest.param(assemble(unprotected=b"\xa2" + IV[1:] + IV[1:]), id="duplicate-label"),
        pytest.param(assemble(ciphertext=b"\x4f" + bytes(15)), id="short-ciphertext"),
        pytest.param(bytes.fromhex("d8608443a10103a05affffffff"), id="huge-string"),
        pytest.param(bytes.fromhex("d8608443a10103a0409affffffff"), id="huge-array"),
    ],
)
def test_rejects_profile_deviations(data: bytes) -> None:
    with pytest.raises(FormatError):
        v1.decode_object(data)


def test_full_size_hostile_input_is_rejected_quickly() -> None:
    data = bytes.fromhex("d8608443a10103") + IV + CIPHERTEXT
    count = v1.MAX_OBJECT_BYTES - len(data) - 5
    data = (data + b"\x9a" + count.to_bytes(4)).ljust(v1.MAX_OBJECT_BYTES, b"\0")
    started = time.monotonic()
    with fails(MALFORMED):
        v1.decode_object(data)
    manifest = b"\x82\x01\x9a" + (v1.MAX_OBJECT_BYTES - 7).to_bytes(4)
    with pytest.raises(FormatError):
        v1.decode_manifest(manifest.ljust(v1.MAX_OBJECT_BYTES, b"\0"))
    assert time.monotonic() - started < 1


def entry(byte: int) -> v1.ManifestEntry:
    return v1.ManifestEntry(v1.record_id(bytes([byte]) * 16), 1, bytes([byte]) * 32)


def test_manifest_rules() -> None:
    encoded = v1.encode_manifest([entry(1), entry(2)])
    assert v1.decode_manifest(encoded) == [entry(1), entry(2)]
    assert v1.decode_manifest(b"\x82\x01\x80") == []
    for unordered in ([entry(2), entry(1)], [entry(1), entry(1)]):
        with fails(FormatErrorKind.INVALID_SNAPSHOT):
            v1.encode_manifest(unordered)
    half = (len(encoded) - 3) // 2
    zero_id = b"\x82\x01\x81\x83\x50" + bytes(16) + b"\x48" + (1).to_bytes(8) + b"\x58\x20"
    for data, kind in [
        (encoded[:3] + encoded[3 + half :] + encoded[3 : 3 + half], MALFORMED),
        (encoded[:1] + b"\x02" + encoded[2:], FormatErrorKind.UNSUPPORTED_VERSION),
        (encoded + b"\0", MALFORMED),
        (zero_id + bytes(32), FormatErrorKind.INVALID_PARAMETERS),
        # Correct length but one-byte items instead of the entry template.
        (b"\x82\x01\x81" + bytes(61), MALFORMED),
        (bytes.fromhex("82019affffffff"), FormatErrorKind.TOO_LARGE),
        (bytes.fromhex("820181835affffffff"), MALFORMED),
    ]:
        with fails(kind):
            v1.decode_manifest(data)


def test_record_plaintext_rules() -> None:
    for data, kind in [
        (b"\x82\x02\x40", FormatErrorKind.UNSUPPORTED_VERSION),
        (b"\x82\x01\x41", MALFORMED),
        (b"\x82\x01\x40\x00", MALFORMED),
        (b"\x82\x01\x60", MALFORMED),
    ]:
        with fails(kind):
            v1.decode_record_plaintext(memoryview(data))
    assert v1.decode_record_plaintext(memoryview(b"\x82\x01\x40")) == b""
    with fails(FormatErrorKind.TOO_LARGE):
        v1.encode_record_plaintext(bytes(v1.MAX_OBJECT_BYTES - 6))


@given(st.integers(0, 70_000))
def test_record_plaintext_round_trips(length: int) -> None:
    contents = b"\x05" * length
    encoded = v1.encode_record_plaintext(contents)
    assert v1.decode_record_plaintext(memoryview(encoded)) == contents


@given(st.binary(max_size=200))
def test_arbitrary_bytes_never_decode_differently(data: bytes) -> None:
    for prefix in (b"", SAMPLE[:7], SAMPLE[:22]):
        try:
            decoded = v1.decode_object(prefix + data)
        except FormatError:
            continue
        assert v1.encode_object(decoded) == prefix + data


def test_identifiers_generations_and_parameters() -> None:
    for make in (v1.vault_id, v1.record_id, v1.agent_state_id):
        for value in (bytes(16), b"\x01" * 15, b"\x01" * 17):
            with fails(FormatErrorKind.INVALID_PARAMETERS):
                make(value)
    with fails(FormatErrorKind.INVALID_PARAMETERS):
        v1.decode_generation(bytes(8))
    assert v1.decode_generation(b"\xff" * 8) == v1.MAX_GENERATION
    assert v1.encode_generation(v1.MAX_GENERATION) == b"\xff" * 8
    for good in [(65536, 1, 1), (262_144, 3, 4), (131_072, 6, 1)]:
        v1.validate_argon2id(*good)
    for bad in [
        (65532, 1, 1),
        (262_148, 1, 1),
        (65536, 0, 1),
        (65536, 7, 1),
        (65536, 1, 0),
        (65536, 1, 5),
        (65540, 1, 2),
        (262_144, 4, 1),
    ]:
        with fails(FormatErrorKind.INVALID_PARAMETERS):
            v1.validate_argon2id(*bad)


def test_encode_rejects_short_ciphertext() -> None:
    with fails(FormatErrorKind.TRUNCATED):
        v1.encode_object(v1.EncryptedObject(bytes(12), bytes(15), bytes(40)))


@given(st.integers(0, (1 << 64) - 1), st.sampled_from([0, 2, 3, 4, 6]))
def test_heads_round_trip(value: int, major: int) -> None:
    encoded = cbor.head(major, value)
    assert cbor.read_head(encoded) == (major, value, len(encoded))


@pytest.mark.parametrize(
    "data", ["1817", "1900ff", "1a0000ffff", "1b00000000ffffffff", "5f", "9f", "1c"]
)
def test_rejects_non_minimal_indefinite_and_reserved_heads(data: str) -> None:
    with fails(MALFORMED):
        cbor.read_head(bytes.fromhex(data))


@pytest.mark.parametrize("data", ["", "18", "1a0000"])
def test_rejects_truncated_heads(data: str) -> None:
    with fails(FormatErrorKind.TRUNCATED):
        cbor.read_head(bytes.fromhex(data))


def test_versioned_pair_reports_unknown_version_before_contents() -> None:
    assert cbor.versioned_pair(b"\x82\x01\xff", 1) == 2
    with fails(FormatErrorKind.UNSUPPORTED_VERSION):
        cbor.versioned_pair(b"\x82\x02", 1)
    for data in (b"\x83\x01", b"\x82\x41"):
        with fails(MALFORMED):
            cbor.versioned_pair(data, 1)
