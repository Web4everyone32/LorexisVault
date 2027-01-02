"""The core opens the independent vector, and its vaults open independently."""

import json
from pathlib import Path

from lorexisvault.core import KdfProfile, UnlockedVault
from lorexisvault.core.vault import open_object
from lorexisvault.crypto import (
    Argon2idParams,
    CryptoErrorKind,
    KeyWrapAlgorithm,
    SecretKey,
    derive_passphrase_key,
    sha256,
    unwrap_key,
)
from lorexisvault.vault_format import v1
from tests.compatibility.independent import cose_fixture
from tests.helpers import cose_vector, fails

VECTOR = cose_vector()
HEX = {name: bytes.fromhex(value) for name, value in VECTOR["hex"].items()}
PASSPHRASE = VECTOR["passphrase"].encode()


def test_opens_independent_objects_with_the_fixture_vault_key() -> None:
    key = SecretKey(HEX["vault_key"])
    for name in ("record", "manifest"):
        opened = open_object(key, HEX[f"{name}_external_aad"], HEX[f"{name}_cose"])
        assert opened.expose_secret() == HEX[f"{name}_plaintext"]
    (entry,) = v1.decode_manifest(HEX["manifest_plaintext"])
    assert entry.digest == sha256(HEX["record_cose"])
    # The record context does not open the manifest, and vice versa.
    for context, sealed in (("manifest", "record"), ("record", "manifest")):
        with fails(CryptoErrorKind.AUTHENTICATION_FAILED):
            open_object(key, HEX[f"{context}_external_aad"], HEX[f"{sealed}_cose"])


def test_derives_and_unwraps_the_independent_slot() -> None:
    slot_key = derive_passphrase_key(PASSPHRASE, HEX["salt"], Argon2idParams(65536, 3, 1))
    assert slot_key.expose_secret() == HEX["slot_key"]
    key = unwrap_key(KeyWrapAlgorithm.AES_256_KWP, slot_key, HEX["wrapped_key"])
    assert key.expose_secret() == HEX["vault_key"]


def test_unlocks_the_independent_vault_end_to_end() -> None:
    record = v1.record_id(HEX["record_id"])
    snapshot = v1.VaultSnapshot(
        v1.VaultHeader(v1.vault_id(HEX["vault_id"]), 1, HEX["manifest_cose"]),
        v1.PassphraseSlot(HEX["salt"], 65536, 3, 1, HEX["wrapped_key"]),
        (v1.RecordRow(record, 1, HEX["record_cose"]),),
    )
    session = UnlockedVault.unlock(snapshot, PASSPHRASE)
    assert session.read_record(snapshot, record).expose_secret() == b"synthetic record bytes"
    assert session.generation == 1


def test_a_new_vault_opens_independently(tmp_path: Path) -> None:
    passphrase, contents = b"public synthetic python passphrase", b"synthetic record"
    empty = UnlockedVault.create(passphrase, KdfProfile.V1_MINIMUM)
    record, staged = empty.session.insert_record(empty.snapshot, contents)
    header, slot = staged.snapshot.header, staged.snapshot.slot
    written = {
        "passphrase": passphrase.decode(),
        "argon2id": [slot.memory_kib, slot.passes, slot.lanes],
        "hex": {
            "vault_id": header.vault_id.hex(),
            "generation": v1.encode_generation(header.active_generation).hex(),
            "salt": slot.salt.hex(),
            "wrapped_key": slot.wrapped_key.hex(),
            "manifest_cose": header.sealed_manifest.hex(),
            "record_id": record.hex(),
            "record_cose": staged.snapshot.records[0].envelope.hex(),
            "record_contents": contents.hex(),
        },
    }
    path = tmp_path / "vault.json"
    path.write_text(json.dumps(written), "utf-8")
    cose_fixture.verify_written(path)
