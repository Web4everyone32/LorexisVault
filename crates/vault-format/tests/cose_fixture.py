"""Check a public synthetic v1 COSE vector with Python cryptography."""

import hashlib
import json
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.keywrap import (
    aes_key_unwrap_with_padding,
    aes_key_wrap,
    aes_key_wrap_with_padding,
)

FIXTURE = Path(__file__).parent / "fixtures" / "v1-cose-synthetic.json"
PROTECTED = bytes.fromhex("a10103")  # {1: 3}, A256GCM


def head(kind, value):
    if value < 24:
        return bytes([kind | value])
    if value <= 255:
        return bytes([kind | 24, value])
    if value <= 65535:
        return bytes([kind | 25]) + value.to_bytes(2, "big")
    return bytes([kind | 26]) + value.to_bytes(4, "big")


def cbor(value):
    """Encode only the unsigned integers, strings, and arrays in the vector."""
    if isinstance(value, int):
        return head(0, value)
    if isinstance(value, bytes):
        return head(0x40, len(value)) + value
    if isinstance(value, str):
        encoded = value.encode("utf-8")
        return head(0x60, len(encoded)) + encoded
    if isinstance(value, list):
        return head(0x80, len(value)) + b"".join(map(cbor, value))
    raise TypeError(type(value))


def seal(wrapping_key, content_key, iv, context, plaintext):
    aad = cbor(["Encrypt", PROTECTED, context])
    cipher = AESGCM(content_key)
    ciphertext = cipher.encrypt(iv, plaintext, aad)
    assert cipher.decrypt(iv, ciphertext, aad) == plaintext
    try:
        cipher.decrypt(iv, ciphertext, aad[:-1] + bytes([aad[-1] ^ 1]))
    except InvalidTag:
        pass
    else:
        raise AssertionError("altered external AAD authenticated")
    # Tagged COSE_Encrypt. The last field is [[h'', {1: -5}, wrapped key]].
    return (
        bytes.fromhex("d86084")
        + cbor(PROTECTED)
        + bytes.fromhex("a105")
        + cbor(iv)
        + cbor(ciphertext)
        + bytes.fromhex("818340a10124")
        + cbor(aes_key_wrap(wrapping_key, content_key))
    )


def build_fixture():
    # The fixed keys, passphrase, and IVs are public synthetic inputs.
    vault_id = bytes(range(16))
    record_id = bytes(range(16, 32))
    generation = (1).to_bytes(8, "big")
    salt = bytes(range(32, 48))
    vault_key = bytes(range(48, 80))
    record_cek = bytes(range(80, 112))
    manifest_cek = bytes(range(112, 144))
    record_iv = bytes(range(144, 156))
    manifest_iv = bytes(range(156, 168))
    passphrase = "public synthetic fixture passphrase"
    memory_kib, passes, lanes = 65536, 3, 1
    slot_key = Argon2id(
        salt=salt, length=32, iterations=passes, lanes=lanes, memory_cost=memory_kib
    ).derive(passphrase.encode())
    wrapped_key = aes_key_wrap_with_padding(slot_key, vault_key)
    assert aes_key_unwrap_with_padding(slot_key, wrapped_key) == vault_key
    record_context = cbor(["LVLT", 1, 1, vault_id, generation, record_id])
    record_plaintext = cbor([1, b"synthetic record bytes"])
    record = seal(vault_key, record_cek, record_iv, record_context, record_plaintext)
    manifest_context = cbor(
        ["LVLT", 1, 0, vault_id, generation, salt, memory_kib, passes, lanes, wrapped_key]
    )
    manifest_plaintext = cbor([1, [[record_id, generation, hashlib.sha256(record).digest()]]])
    manifest = seal(vault_key, manifest_cek, manifest_iv, manifest_context, manifest_plaintext)
    vector = {
        "vault_id": vault_id, "record_id": record_id, "generation": generation,
        "salt": salt, "vault_key": vault_key, "slot_key": slot_key, "wrapped_key": wrapped_key,
        "record_cek": record_cek, "record_iv": record_iv, "record_external_aad": record_context,
        "record_plaintext": record_plaintext, "record_cose": record, "manifest_cek": manifest_cek,
        "manifest_iv": manifest_iv, "manifest_external_aad": manifest_context,
        "manifest_plaintext": manifest_plaintext, "manifest_cose": manifest,
    }
    return {
        "passphrase": passphrase,
        "argon2id": {"memory_kib": memory_kib, "passes": passes, "lanes": lanes},
        "hex": {name: value.hex() for name, value in vector.items()},
    }


if __name__ == "__main__":
    expected = build_fixture()
    if sys.argv[1:] == ["--regenerate"]:
        FIXTURE.write_text(json.dumps(expected, indent=2) + "\n", encoding="utf-8")
    elif sys.argv[1:]:
        raise SystemExit("usage: python cose_fixture.py [--regenerate]")
    elif json.loads(FIXTURE.read_text(encoding="utf-8")) != expected:
        raise SystemExit("COSE v1 fixture did not match")
    else:
        print("COSE v1 authenticated fixture matched")
