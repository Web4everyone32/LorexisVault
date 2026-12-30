"""Structural types and encoders for the v1 vault profile.

This module handles public framing only. It never receives a passphrase or a
key. Callers authenticate decoded objects through the cryptographic adapter
before trusting any field that the format marks as authenticated.
"""

from collections.abc import Sequence
from dataclasses import dataclass, field
from itertools import pairwise
from typing import NewType

from . import cbor
from .cbor import Buffer
from .errors import FormatError, FormatErrorKind

MAX_OBJECT_BYTES = 16 * 1024 * 1024
"""Largest encoded manifest or record object."""
MAX_RECORDS = 100_000
"""Largest number of records in one vault."""
PLAINTEXT_VERSION = 1
"""Wrapper version of manifest and record plaintexts."""
FORMAT_VERSION = 1
"""Application format version carried in every external AAD."""
MAX_GENERATION = (1 << 64) - 1

_ROLE_MANIFEST = 0
_ROLE_RECORD = 1
_ROLE_AGENT_STATE = 2
_COSE_ENCRYPT_TAG = 96
_MANIFEST_ENTRY_BYTES = 1 + 17 + 9 + 34
"""Encoded ``[bstr16, bstr8, bstr32]``."""
_PROTECTED_A256GCM = bytes.fromhex("a10103")
"""Encoded protected header ``{1: 3}``."""

VaultId = NewType("VaultId", bytes)
"""A nonzero random 16-byte vault identifier."""
RecordId = NewType("RecordId", bytes)
"""A nonzero random 16-byte record identifier."""
AgentStateId = NewType("AgentStateId", bytes)
"""A nonzero random 16-byte identifier of one agent authorization state file."""


def _identifier(value: bytes) -> bytes:
    if len(value) != 16 or value == bytes(16):
        raise FormatError(FormatErrorKind.INVALID_PARAMETERS)
    return bytes(value)


def vault_id(value: bytes) -> VaultId:
    """Accept 16 nonzero identifier bytes."""
    return VaultId(_identifier(value))


def record_id(value: bytes) -> RecordId:
    """Accept 16 nonzero identifier bytes."""
    return RecordId(_identifier(value))


def agent_state_id(value: bytes) -> AgentStateId:
    """Accept 16 nonzero identifier bytes."""
    return AgentStateId(_identifier(value))


def decode_generation(value: bytes) -> int:
    """Decode a stored generation: exactly eight big-endian bytes, nonzero."""
    generation = int.from_bytes(value)
    if len(value) != 8 or generation == 0:
        raise FormatError(FormatErrorKind.INVALID_PARAMETERS)
    return generation


def encode_generation(generation: int) -> bytes:
    """Encode a generation as its eight-byte stored form."""
    return generation.to_bytes(8)


def validate_argon2id(memory_kib: int, passes: int, lanes: int) -> None:
    """Check v1 Argon2id parameters.

    64-256 MiB, 1-6 passes, 1-4 lanes, memory divisible by four times the
    lanes, and memory times passes at most 768 MiB.
    """
    if (
        not 65_536 <= memory_kib <= 262_144
        or not 1 <= passes <= 6
        or not 1 <= lanes <= 4
        or memory_kib % (4 * lanes) != 0
        or memory_kib * passes > 786_432
    ):
        raise FormatError(FormatErrorKind.INVALID_PARAMETERS)


@dataclass(frozen=True, slots=True)
class PassphraseSlot:
    """The public fields of the passphrase slot row."""

    salt: bytes
    memory_kib: int
    passes: int
    lanes: int
    wrapped_key: bytes

    def validate(self) -> None:
        """Enforce the v1 bounds before any derivation."""
        if len(self.salt) != 16 or len(self.wrapped_key) != 40:
            raise FormatError(FormatErrorKind.MALFORMED)
        validate_argon2id(self.memory_kib, self.passes, self.lanes)


@dataclass(frozen=True, slots=True)
class VaultHeader:
    """The single ``vault_header`` row."""

    vault_id: VaultId
    active_generation: int
    sealed_manifest: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class RecordRow:
    """One ``vault_record`` row."""

    record_id: RecordId
    generation: int
    envelope: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class VaultSnapshot:
    """The complete set of v1 rows, as read from or committed to one transaction."""

    header: VaultHeader
    slot: PassphraseSlot
    records: tuple[RecordRow, ...]

    def validate_structure(self) -> None:
        """Check counts, sizes, generations, and parameter bounds.

        This does not authenticate anything and runs before any derivation.
        """
        self.slot.validate()
        _check_object_len(len(self.header.sealed_manifest))
        if len(self.records) > MAX_RECORDS:
            raise FormatError(FormatErrorKind.TOO_LARGE)
        for record in self.records:
            _check_object_len(len(record.envelope))
            if record.generation != self.header.active_generation:
                raise FormatError(FormatErrorKind.INVALID_SNAPSHOT)
        if len({record.record_id for record in self.records}) != len(self.records):
            raise FormatError(FormatErrorKind.INVALID_SNAPSHOT)


def _check_object_len(length: int) -> None:
    if length == 0:
        raise FormatError(FormatErrorKind.TRUNCATED)
    if length > MAX_OBJECT_BYTES:
        raise FormatError(FormatErrorKind.TOO_LARGE)


def _context(role: int, *items: bytes) -> bytes:
    return cbor.array(cbor.text("LVLT"), cbor.unsigned(FORMAT_VERSION), cbor.unsigned(role), *items)


def manifest_context(vault: VaultId, generation: int, slot: PassphraseSlot) -> bytes:
    """External AAD of the manifest, binding it to the vault and its slot."""
    return _context(
        _ROLE_MANIFEST,
        cbor.byte_string(vault),
        cbor.byte_string(encode_generation(generation)),
        cbor.byte_string(slot.salt),
        cbor.unsigned(slot.memory_kib),
        cbor.unsigned(slot.passes),
        cbor.unsigned(slot.lanes),
        cbor.byte_string(slot.wrapped_key),
    )


def record_context(vault: VaultId, generation: int, record: RecordId) -> bytes:
    """External AAD of a record, binding it to its role, vault, generation, and id."""
    return _context(
        _ROLE_RECORD,
        cbor.byte_string(vault),
        cbor.byte_string(encode_generation(generation)),
        cbor.byte_string(record),
    )


def agent_state_context(vault: VaultId, state: AgentStateId) -> bytes:
    """External AAD of sealed agent authorization state.

    It binds the state to its role, vault, and state file. The object is
    stored outside the vault file.
    """
    return _context(_ROLE_AGENT_STATE, cbor.byte_string(vault), cbor.byte_string(state))


def enc_structure(external_aad: bytes) -> bytes:
    """The RFC 9052 ``Enc_structure`` for the v1 protected header.

    This is the AEAD associated data for the content layer.
    """
    return cbor.array(
        cbor.text("Encrypt"), cbor.byte_string(_PROTECTED_A256GCM), cbor.byte_string(external_aad)
    )


@dataclass(frozen=True, slots=True)
class EncryptedObject:
    """The cryptographic fields of a v1 ``COSE_Encrypt`` object."""

    iv: bytes
    ciphertext_and_tag: bytes = field(repr=False)
    wrapped_content_key: bytes = field(repr=False)


# The object is 96([h'a10103', {5: iv}, ciphertext, [[h'', {1: -5}, wrapped]]]).
# Only the ciphertext length varies, so these fixed parts are the encoding.
_OBJECT_PREFIX = bytes.fromhex("d8608443a10103a1054c")
_RECIPIENT_PREFIX = bytes.fromhex("818340a101")
_ALG_A256KW = 0x24
_WRAPPED_HEAD = bytes.fromhex("5828")
_IV_END = len(_OBJECT_PREFIX) + 12


def encode_object(value: EncryptedObject) -> bytes:
    """Encode a tagged v1 ``COSE_Encrypt`` object."""
    if len(value.ciphertext_and_tag) < 16:
        raise FormatError(FormatErrorKind.TRUNCATED)
    if len(value.ciphertext_and_tag) > MAX_OBJECT_BYTES:
        raise FormatError(FormatErrorKind.TOO_LARGE)
    if len(value.iv) != 12 or len(value.wrapped_content_key) != 40:
        raise FormatError(FormatErrorKind.MALFORMED)
    encoded = b"".join(
        (
            _OBJECT_PREFIX,
            value.iv,
            cbor.head(cbor.MAJOR_BYTES, len(value.ciphertext_and_tag)),
            value.ciphertext_and_tag,
            _RECIPIENT_PREFIX,
            bytes([_ALG_A256KW]),
            _WRAPPED_HEAD,
            value.wrapped_content_key,
        )
    )
    _check_object_len(len(encoded))
    return encoded


def decode_object(data: bytes) -> EncryptedObject:
    """Decode a tagged v1 ``COSE_Encrypt`` object under the exact v1 profile.

    The input must be deterministically encoded, carry only the v1 headers,
    and contain one A256KW recipient. This does not authenticate the object.
    """
    _check_object_len(len(data))
    tag = cbor.read_head(data)
    if tag.major != cbor.MAJOR_TAG:
        raise FormatError(FormatErrorKind.WRONG_FORMAT)
    if tag.value != _COSE_ENCRYPT_TAG:
        raise FormatError(FormatErrorKind.UNSUPPORTED_VERSION)
    _expect(data, 2, _OBJECT_PREFIX[2:6], FormatErrorKind.MALFORMED)
    _expect(data, 6, _OBJECT_PREFIX[6:7], FormatErrorKind.UNSUPPORTED_ALGORITHM)
    _expect(data, 7, _OBJECT_PREFIX[7:10], FormatErrorKind.MALFORMED)
    if len(data) < _IV_END:
        raise FormatError(FormatErrorKind.TRUNCATED)
    head = cbor.read_head(data, _IV_END)
    if head.major != cbor.MAJOR_BYTES:
        raise FormatError(FormatErrorKind.MALFORMED)
    start = _IV_END + head.length
    end = start + head.value
    if end > len(data) or head.value < 16:
        raise FormatError(FormatErrorKind.TRUNCATED)
    recipient = data[end : end + 49]
    if recipient[:5] != _RECIPIENT_PREFIX:
        raise FormatError(FormatErrorKind.MALFORMED)
    if recipient[5:6] != bytes([_ALG_A256KW]):
        raise FormatError(FormatErrorKind.UNSUPPORTED_ALGORITHM)
    if len(recipient) != 48 or recipient[6:8] != _WRAPPED_HEAD:
        raise FormatError(FormatErrorKind.MALFORMED)
    return EncryptedObject(data[len(_OBJECT_PREFIX) : _IV_END], data[start:end], recipient[8:])


def _expect(data: bytes, offset: int, expected: bytes, otherwise: FormatErrorKind) -> None:
    found = data[offset : offset + len(expected)]
    if len(found) != len(expected):
        raise FormatError(FormatErrorKind.TRUNCATED)
    if found != expected:
        raise FormatError(otherwise)


@dataclass(frozen=True, slots=True)
class ManifestEntry:
    """One authenticated manifest entry."""

    record_id: RecordId
    generation: int
    digest: bytes
    """SHA-256 of the exact stored record object bytes."""


def encode_manifest(entries: Sequence[ManifestEntry]) -> bytes:
    """Encode manifest plaintext ``[1, [[record_id, generation, digest], ...]]``.

    Entries must be strictly ordered by record identifier.
    """
    if len(entries) > MAX_RECORDS:
        raise FormatError(FormatErrorKind.TOO_LARGE)
    if any(a.record_id >= b.record_id for a, b in pairwise(entries)):
        raise FormatError(FormatErrorKind.INVALID_SNAPSHOT)
    rows = (
        cbor.array(
            cbor.byte_string(entry.record_id),
            cbor.byte_string(encode_generation(entry.generation)),
            cbor.byte_string(entry.digest),
        )
        for entry in entries
    )
    return cbor.array(cbor.unsigned(PLAINTEXT_VERSION), cbor.array(*rows))


def decode_manifest(plaintext: Buffer) -> list[ManifestEntry]:
    """Decode authenticated manifest plaintext under the v1 rules."""
    _check_object_len(len(plaintext))
    offset = cbor.versioned_pair(plaintext, PLAINTEXT_VERSION)
    head = cbor.read_head(plaintext, offset)
    if head.major != cbor.MAJOR_ARRAY:
        raise FormatError(FormatErrorKind.MALFORMED)
    if head.value > MAX_RECORDS:
        raise FormatError(FormatErrorKind.TOO_LARGE)
    # Each entry encodes to exactly 61 bytes, so the count fixes the length.
    offset += head.length
    if len(plaintext) - offset != head.value * _MANIFEST_ENTRY_BYTES:
        raise FormatError(FormatErrorKind.MALFORMED)
    rows = bytes(plaintext[offset:])
    entries: list[ManifestEntry] = []
    for start in range(0, len(rows), _MANIFEST_ENTRY_BYTES):
        row = rows[start : start + _MANIFEST_ENTRY_BYTES]
        if row[:2] != b"\x83\x50" or row[18] != 0x48 or row[27:29] != b"\x58\x20":
            raise FormatError(FormatErrorKind.MALFORMED)
        entry = ManifestEntry(record_id(row[2:18]), decode_generation(row[19:27]), row[29:])
        if entries and entries[-1].record_id >= entry.record_id:
            raise FormatError(FormatErrorKind.MALFORMED)
        entries.append(entry)
    return entries


def encode_record_plaintext(contents: Buffer) -> bytearray:
    """Encode record plaintext ``[1, contents]``. The caller wipes the result."""
    if len(contents) + 7 > MAX_OBJECT_BYTES:
        raise FormatError(FormatErrorKind.TOO_LARGE)
    prefix = b"\x82\x01" + cbor.head(cbor.MAJOR_BYTES, len(contents))
    # Allocated at its final size, so no smaller copy is left behind.
    output = bytearray(len(prefix) + len(contents))
    output[: len(prefix)] = prefix
    output[len(prefix) :] = contents
    return output


def decode_record_plaintext(plaintext: memoryview) -> memoryview:
    """Borrow the opaque contents of authenticated record plaintext."""
    offset = cbor.versioned_pair(plaintext, PLAINTEXT_VERSION)
    head = cbor.read_head(plaintext, offset)
    contents = plaintext[offset + head.length :]
    if head.major != cbor.MAJOR_BYTES or head.value != len(contents):
        raise FormatError(FormatErrorKind.MALFORMED)
    return contents
