"""Authenticated v1 vault state and key lifecycle transitions.

Every operation reads a :class:`VaultSnapshot` and, on success, returns a new
staged snapshot. Inputs are never modified, so a failed operation leaves the
prior snapshot usable. Durable atomic commit of a staged snapshot is the
storage layer's responsibility.
"""

import enum
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from typing import ClassVar

from lorexisvault.crypto import (
    Argon2idParams,
    CryptoError,
    CryptoErrorKind,
    KeyWrapAlgorithm,
    Plaintext,
    SealedContent,
    SecretKey,
    derive_passphrase_key,
    derive_subkey,
    open_content,
    random_bytes,
    seal_content,
    sha256,
    unwrap_key,
    wipe,
    wrap_key,
)
from lorexisvault.utilities.errors import KindError
from lorexisvault.utilities.text import decode_utf8
from lorexisvault.vault_format import FormatError, FormatErrorKind, v1
from lorexisvault.vault_format.v1 import (
    EncryptedObject,
    ManifestEntry,
    PassphraseSlot,
    RecordId,
    RecordRow,
    VaultHeader,
    VaultId,
    VaultSnapshot,
)

MAX_PASSPHRASE_BYTES = 1024
INITIAL_GENERATION = 1
_ID_ATTEMPTS = 8
_AGENT_STATE_KEY_LABEL = b"LorexisVault agent state key v1\0"

type Buffer = bytes | bytearray | memoryview


@dataclass(frozen=True, slots=True)
class KdfProfile:
    """Argon2id work factors for a new passphrase slot."""

    memory_kib: int
    passes: int
    lanes: int

    V1_DEFAULT: ClassVar["KdfProfile"]
    """256 MiB, three passes, four lanes."""
    V1_MINIMUM: ClassVar["KdfProfile"]
    """The weakest accepted profile, for tests only."""


KdfProfile.V1_DEFAULT = KdfProfile(262_144, 3, 4)
KdfProfile.V1_MINIMUM = KdfProfile(65_536, 1, 1)


class VaultErrorKind(enum.Enum):
    INVALID_PASSPHRASE = "passphrase must be 1 to 1024 bytes of UTF-8"
    UNLOCK_FAILED = "could not unlock the vault"
    """The passphrase is wrong or the slot or manifest was altered. The two
    cannot be told apart."""
    FORMAT = "vault format error"
    """The detail is the :class:`FormatError`."""
    INTEGRITY_FAILURE = "vault integrity check failed"
    CONFLICT = "vault changed since it was unlocked"
    RECORD_NOT_FOUND = "record not found"
    TOO_MANY_RECORDS = "vault record limit reached"
    GENERATION_EXHAUSTED = "key generation cannot advance"
    CRYPTO = "cryptographic failure"
    """The detail is the :class:`CryptoError`."""


class VaultError(KindError[VaultErrorKind]):
    """A vault operation failed."""

    def __str__(self) -> str:
        text = super().__str__()
        return text if self.detail is None else f"{text}: {self.detail}"


@contextmanager
def _translated() -> Iterator[None]:
    """Report failures of the lower layers as a :class:`VaultError`."""
    try:
        yield
    except FormatError as error:
        raise VaultError(VaultErrorKind.FORMAT, error) from None
    except CryptoError as error:
        raise VaultError(VaultErrorKind.CRYPTO, error) from None


class RecordContents:
    """The authenticated contents of one record."""

    __slots__ = ("_length", "_plaintext")

    def __init__(self, plaintext: Plaintext, length: int) -> None:
        self._plaintext = plaintext
        self._length = length

    def expose_secret(self) -> memoryview:
        """Borrow the contents, read-only, for an authorized operation."""
        view = self._plaintext.expose_secret()
        return view[len(view) - self._length :]

    def wipe(self) -> None:
        self._plaintext.wipe()

    def __enter__(self) -> "RecordContents":
        return self

    def __exit__(self, *_: object) -> None:
        self.wipe()

    def __repr__(self) -> str:
        return "RecordContents([redacted])"


@dataclass(frozen=True, slots=True)
class Staged:
    """An uncommitted snapshot and the session that matches it."""

    snapshot: VaultSnapshot
    session: "UnlockedVault"


class UnlockedVault:
    """An authenticated vault and its key.

    It exists only after the passphrase slot, manifest, and visible record
    rows authenticate. :meth:`lock` overwrites the key, after which every
    operation that needs it raises ``ValueError``.
    """

    __slots__ = ("_entries", "_generation", "_key", "_sealed_manifest", "_slot", "_vault_id")

    def __init__(
        self,
        vault_id: VaultId,
        generation: int,
        key: SecretKey,
        slot: PassphraseSlot,
        sealed_manifest: bytes,
        entries: Iterable[ManifestEntry],
    ) -> None:
        self._vault_id = vault_id
        self._generation = generation
        self._key = key
        self._slot = slot
        self._sealed_manifest = sealed_manifest
        self._entries = {entry.record_id: entry for entry in entries}

    def __repr__(self) -> str:
        return (
            f"UnlockedVault(vault_id={self._vault_id.hex()}, generation={self._generation}, "
            f"records={len(self._entries)})"
        )

    @staticmethod
    @_translated()
    def create(passphrase: Buffer, profile: KdfProfile) -> Staged:
        """Create an empty vault with a random identifier and key."""
        _check_passphrase(passphrase)
        v1.validate_argon2id(profile.memory_kib, profile.passes, profile.lanes)
        vault_id = _random_id(v1.vault_id)
        key = SecretKey.generate()
        slot = _new_slot(passphrase, profile, key)
        return _stage(vault_id, INITIAL_GENERATION, key, slot, ())

    @staticmethod
    @_translated()
    def unlock(snapshot: VaultSnapshot, passphrase: Buffer) -> "UnlockedVault":
        """Authenticate a snapshot with its passphrase.

        Structural checks run before any derivation. Record contents are
        authenticated when they are read.
        """
        _check_passphrase(passphrase)
        snapshot.validate_structure()
        manifest = v1.decode_object(snapshot.header.sealed_manifest)
        with _slot_key(snapshot.slot, passphrase) as slot_key:
            key = _unwrap(snapshot.slot, slot_key)
        return UnlockedVault._authenticate(snapshot, manifest, key)

    @_translated()
    def reopen(self, snapshot: VaultSnapshot) -> "UnlockedVault":
        """Authenticate a changed snapshot of the same vault with the held key.

        Raises ``CONFLICT`` if the vault, key generation, or passphrase slot
        differs. This does not detect that ``snapshot`` is older.
        """
        snapshot.validate_structure()
        if (
            snapshot.header.vault_id != self._vault_id
            or snapshot.header.active_generation != self._generation
            or snapshot.slot != self._slot
        ):
            raise VaultError(VaultErrorKind.CONFLICT)
        manifest = v1.decode_object(snapshot.header.sealed_manifest)
        return self._authenticate(snapshot, manifest, self._key.duplicate())

    @staticmethod
    def _authenticate(
        snapshot: VaultSnapshot, manifest: EncryptedObject, key: SecretKey
    ) -> "UnlockedVault":
        header = snapshot.header
        context = v1.manifest_context(header.vault_id, header.active_generation, snapshot.slot)
        try:
            plaintext = _open_decoded(key, context, manifest)
        except CryptoError as error:
            if error.kind is CryptoErrorKind.AUTHENTICATION_FAILED:
                raise VaultError(VaultErrorKind.UNLOCK_FAILED) from None
            raise
        # The manifest is authenticated, so a decoding failure here means the
        # writer produced invalid data under the vault key.
        try:
            entries = v1.decode_manifest(plaintext.expose_secret())
        except FormatError:
            raise VaultError(VaultErrorKind.INTEGRITY_FAILURE) from None
        session = UnlockedVault(
            header.vault_id,
            header.active_generation,
            key,
            snapshot.slot,
            header.sealed_manifest,
            entries,
        )
        if not session._matches_rows(snapshot):
            raise VaultError(VaultErrorKind.INTEGRITY_FAILURE)
        return session

    @property
    def vault_id(self) -> VaultId:
        return self._vault_id

    @property
    def generation(self) -> int:
        """The ordinal of the current key. It orders keys of one vault only."""
        return self._generation

    @property
    def record_ids(self) -> tuple[RecordId, ...]:
        """The authenticated record identifiers in ascending order."""
        return tuple(self._entries)

    @_translated()
    def agent_state_key(self) -> SecretKey:
        """The key that seals this vault's agent authorization state.

        It is derived for the vault and its key generation, and opens none of
        the vault's own objects.
        """
        context = _AGENT_STATE_KEY_LABEL + self._vault_id + v1.encode_generation(self._generation)
        return derive_subkey(self._key, None, context)

    def lock(self) -> None:
        """Overwrite the vault key."""
        self._key.wipe()

    @_translated()
    def read_record(self, snapshot: VaultSnapshot, record_id: RecordId) -> RecordContents:
        """Authenticate and decrypt one record of the current snapshot."""
        self._ensure_current(snapshot)
        for row in snapshot.records:
            if row.record_id == record_id:
                return self._open_record(row)
        raise VaultError(VaultErrorKind.RECORD_NOT_FOUND)

    @_translated()
    def read_all(self, snapshot: VaultSnapshot) -> list[tuple[RecordId, RecordContents]]:
        """Authenticate and decrypt every record, in stored order."""
        self._ensure_current(snapshot)
        return [(row.record_id, self._open_record(row)) for row in snapshot.records]

    @_translated()
    def verify_all(self, snapshot: VaultSnapshot) -> None:
        """Authenticate every record and discard the contents."""
        self._ensure_current(snapshot)
        for row in snapshot.records:
            self._open_record(row).wipe()

    @_translated()
    def insert_record(self, snapshot: VaultSnapshot, contents: Buffer) -> tuple[RecordId, Staged]:
        """Stage a new record under a random identifier."""
        self._ensure_current(snapshot)
        record_id = _random_id(v1.record_id, self._entries)
        return record_id, self._stage_record(snapshot, record_id, contents)

    @_translated()
    def put_record(self, snapshot: VaultSnapshot, record_id: RecordId, contents: Buffer) -> Staged:
        """Stage new contents for an existing record."""
        self._ensure_current(snapshot)
        self._require_record(record_id)
        return self._stage_record(snapshot, record_id, contents)

    @_translated()
    def remove_record(self, snapshot: VaultSnapshot, record_id: RecordId) -> Staged:
        """Stage the removal of an existing record."""
        self._ensure_current(snapshot)
        self._require_record(record_id)
        return self._restage([row for row in snapshot.records if row.record_id != record_id])

    @_translated()
    def change_passphrase(
        self, snapshot: VaultSnapshot, current: Buffer, new: Buffer, profile: KdfProfile
    ) -> Staged:
        """Stage a new passphrase slot for the same vault key.

        Copies of the old file still open with the old passphrase. Use
        :meth:`rotate` as well to protect later contents from an old slot.
        """
        self._ensure_current(snapshot)
        _check_passphrase(new)
        v1.validate_argon2id(profile.memory_kib, profile.passes, profile.lanes)
        self._reauthenticate(current).wipe()
        slot = _new_slot(new, profile, self._key)
        return _stage(
            self._vault_id, self._generation, self._key.duplicate(), slot, snapshot.records
        )

    @_translated()
    def rotate(self, snapshot: VaultSnapshot, passphrase: Buffer) -> Staged:
        """Stage a new vault key and re-encrypt every record under it."""
        self._ensure_current(snapshot)
        if self._generation >= v1.MAX_GENERATION:
            raise VaultError(VaultErrorKind.GENERATION_EXHAUSTED)
        generation = self._generation + 1
        with self._reauthenticate(passphrase) as slot_key:
            key = SecretKey.generate()
            records = [
                self._reseal(row, key, self._vault_id, generation, row.record_id)
                for row in snapshot.records
            ]
            wrapped = wrap_key(KeyWrapAlgorithm.AES_256_KWP, slot_key, key)
        slot = replace(self._slot, wrapped_key=wrapped)
        return _stage(self._vault_id, generation, key, slot, records)

    @_translated()
    def rekey_into_new_vault(
        self, snapshot: VaultSnapshot, passphrase: Buffer, profile: KdfProfile
    ) -> Staged:
        """Stage an independent vault with the same record contents.

        The vault identifier, key, salt, and every record identifier are new.
        Row ``i`` of the result holds the contents of row ``i``.
        """
        self._ensure_current(snapshot)
        v1.validate_argon2id(profile.memory_kib, profile.passes, profile.lanes)
        self._reauthenticate(passphrase).wipe()
        vault_id = _random_id(v1.vault_id, (self._vault_id,))
        key = SecretKey.generate()
        # Every identifier in either vault, so a new one is never reused.
        taken = {row.record_id for row in snapshot.records}
        records = []
        for row in snapshot.records:
            record_id = _random_id(v1.record_id, taken)
            taken.add(record_id)
            records.append(self._reseal(row, key, vault_id, INITIAL_GENERATION, record_id))
        slot = _new_slot(passphrase, profile, key)
        return _stage(vault_id, INITIAL_GENERATION, key, slot, records)

    def _reseal(
        self,
        row: RecordRow,
        key: SecretKey,
        vault_id: VaultId,
        generation: int,
        record_id: RecordId,
    ) -> RecordRow:
        with self._open_record(row) as contents:
            return _seal_record(key, vault_id, generation, record_id, contents.expose_secret())

    def _reauthenticate(self, passphrase: Buffer) -> SecretKey:
        _check_passphrase(passphrase)
        slot_key = _slot_key(self._slot, passphrase)
        # The slot was authenticated through the manifest context at unlock,
        # so a successful unwrap proves the passphrase.
        _unwrap(self._slot, slot_key).wipe()
        return slot_key

    def _require_record(self, record_id: RecordId) -> None:
        if record_id not in self._entries:
            raise VaultError(VaultErrorKind.RECORD_NOT_FOUND)

    def _ensure_current(self, snapshot: VaultSnapshot) -> None:
        header = snapshot.header
        if (
            header.vault_id != self._vault_id
            or header.active_generation != self._generation
            or header.sealed_manifest != self._sealed_manifest
            or snapshot.slot != self._slot
            or not self._matches_rows(snapshot)
        ):
            raise VaultError(VaultErrorKind.CONFLICT)

    def _matches_rows(self, snapshot: VaultSnapshot) -> bool:
        """Whether the stored rows are exactly those of the manifest."""
        generation = snapshot.header.active_generation
        return self._entries == {
            row.record_id: ManifestEntry(row.record_id, row.generation, sha256(row.envelope))
            for row in snapshot.records
            if row.generation == generation
        } and len(self._entries) == len(snapshot.records)

    def _open_record(self, row: RecordRow) -> RecordContents:
        entry = self._entries.get(row.record_id)
        if (
            entry is None
            or entry.generation != row.generation
            or entry.digest != sha256(row.envelope)
        ):
            raise VaultError(VaultErrorKind.INTEGRITY_FAILURE)
        context = v1.record_context(self._vault_id, row.generation, row.record_id)
        try:
            plaintext = open_object(self._key, context, row.envelope)
            contents = v1.decode_record_plaintext(plaintext.expose_secret())
        except (FormatError, CryptoError):
            raise VaultError(VaultErrorKind.INTEGRITY_FAILURE) from None
        return RecordContents(plaintext, len(contents))

    def _stage_record(
        self, snapshot: VaultSnapshot, record_id: RecordId, contents: Buffer
    ) -> Staged:
        records = [row for row in snapshot.records if row.record_id != record_id]
        if len(records) >= v1.MAX_RECORDS:
            raise VaultError(VaultErrorKind.TOO_MANY_RECORDS)
        records.append(
            _seal_record(self._key, self._vault_id, self._generation, record_id, contents)
        )
        return self._restage(records)

    def _restage(self, records: Iterable[RecordRow]) -> Staged:
        return _stage(self._vault_id, self._generation, self._key.duplicate(), self._slot, records)


def _stage(
    vault_id: VaultId,
    generation: int,
    key: SecretKey,
    slot: PassphraseSlot,
    records: Iterable[RecordRow],
) -> Staged:
    """Seal a manifest of ``records`` and return the matching session."""
    rows = tuple(records)
    entries = sorted(
        (ManifestEntry(row.record_id, generation, sha256(row.envelope)) for row in rows),
        key=lambda entry: entry.record_id,
    )
    context = v1.manifest_context(vault_id, generation, slot)
    sealed = seal_object(key, context, v1.encode_manifest(entries))
    return Staged(
        VaultSnapshot(VaultHeader(vault_id, generation, sealed), slot, rows),
        UnlockedVault(vault_id, generation, key, slot, sealed, entries),
    )


def _check_passphrase(passphrase: Buffer) -> None:
    if not 0 < len(passphrase) <= MAX_PASSPHRASE_BYTES or decode_utf8(passphrase) is None:
        raise VaultError(VaultErrorKind.INVALID_PASSPHRASE)


def _slot_key(slot: PassphraseSlot, passphrase: Buffer) -> SecretKey:
    slot.validate()
    params = Argon2idParams(slot.memory_kib, slot.passes, slot.lanes)
    return derive_passphrase_key(passphrase, slot.salt, params)


def _new_slot(passphrase: Buffer, profile: KdfProfile, key: SecretKey) -> PassphraseSlot:
    slot = PassphraseSlot(
        random_bytes(16), profile.memory_kib, profile.passes, profile.lanes, bytes(40)
    )
    with _slot_key(slot, passphrase) as slot_key:
        return replace(slot, wrapped_key=wrap_key(KeyWrapAlgorithm.AES_256_KWP, slot_key, key))


def _unwrap(slot: PassphraseSlot, slot_key: SecretKey) -> SecretKey:
    try:
        return unwrap_key(KeyWrapAlgorithm.AES_256_KWP, slot_key, slot.wrapped_key)
    except CryptoError:
        raise VaultError(VaultErrorKind.UNLOCK_FAILED) from None


def _random_id[Id: bytes](make: Callable[[bytes], Id], taken: Iterable[Id] = ()) -> Id:
    known = frozenset(taken)
    for _ in range(_ID_ATTEMPTS):
        try:
            identifier = make(random_bytes(16))
        except FormatError as error:
            if error.kind is FormatErrorKind.INVALID_PARAMETERS:
                continue
            raise
        if identifier not in known:
            return identifier
    raise CryptoError(CryptoErrorKind.RANDOMNESS_UNAVAILABLE)


def _seal_record(
    key: SecretKey, vault_id: VaultId, generation: int, record_id: RecordId, contents: Buffer
) -> RecordRow:
    plaintext = v1.encode_record_plaintext(contents)
    try:
        context = v1.record_context(vault_id, generation, record_id)
        return RecordRow(record_id, generation, seal_object(key, context, plaintext))
    finally:
        wipe(plaintext)


def seal_object(key: SecretKey, external_aad: bytes, plaintext: Buffer) -> bytes:
    """Encrypt plaintext into an encoded v1 object bound to ``external_aad``."""
    sealed = seal_content(key, v1.enc_structure(external_aad), plaintext)
    return v1.encode_object(
        EncryptedObject(sealed.iv, sealed.ciphertext_and_tag, sealed.wrapped_content_key)
    )


def open_object(key: SecretKey, external_aad: bytes, data: bytes) -> Plaintext:
    """Decode, authenticate, and decrypt an encoded v1 object."""
    return _open_decoded(key, external_aad, v1.decode_object(data))


def _open_decoded(key: SecretKey, external_aad: bytes, value: EncryptedObject) -> Plaintext:
    content = SealedContent(value.iv, value.ciphertext_and_tag, value.wrapped_content_key)
    return open_content(key, v1.enc_structure(external_aad), content)
