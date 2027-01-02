"""Build or check a public synthetic v1 recovery package in binary age v1.

The package is written from the age v1 specification with Python
cryptography, independently of the application. It uses one
scrypt stanza with work factor 18 and wraps the synthetic v1 SQLite fixture.
All inputs, including the passphrase, file key, salt, and nonce, are public.
https://age-encryption.org/v1
"""

import base64
import hashlib
import hmac
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

FIXTURES = Path(__file__).parents[2] / "fixtures"
PACKAGE = FIXTURES / "v1-recovery-synthetic.age"
SNAPSHOT = FIXTURES / "v1-structural.sqlite"
PASSPHRASE = b"public synthetic recovery passphrase"
WORK_FACTOR = 18
CHUNK = 64 * 1024


def b64(data):
    return base64.b64encode(data).rstrip(b"=")


def unb64(text):
    data = base64.b64decode(text + b"=" * (-len(text) % 4), validate=True)
    if b64(data) != text:
        raise ValueError("non-canonical base64")
    return data


def hkdf(ikm, salt, info):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


def scrypt_key(passphrase, salt, work_factor):
    return Scrypt(
        salt=b"age-encryption.org/v1/scrypt" + salt, length=32, n=1 << work_factor, r=8, p=1
    ).derive(passphrase)


def stream_nonce(counter, last):
    return counter.to_bytes(11, "big") + (b"\x01" if last else b"\x00")


def encrypt(passphrase, plaintext, file_key, salt, payload_nonce):
    wrap_key = scrypt_key(passphrase, salt, WORK_FACTOR)
    body = ChaCha20Poly1305(wrap_key).encrypt(bytes(12), file_key, None)
    header = (
        b"age-encryption.org/v1\n"
        + b"-> scrypt "
        + b64(salt)
        + b" "
        + str(WORK_FACTOR).encode()
        + b"\n"
        + b64(body)
        + b"\n"
        + b"---"
    )
    mac = hmac.new(hkdf(file_key, b"", b"header"), header, hashlib.sha256).digest()
    cipher = ChaCha20Poly1305(hkdf(file_key, payload_nonce, b"payload"))
    chunks = [plaintext[i : i + CHUNK] for i in range(0, len(plaintext), CHUNK)] or [b""]
    payload = b"".join(
        cipher.encrypt(stream_nonce(n, n == len(chunks) - 1), chunk, None)
        for n, chunk in enumerate(chunks)
    )
    return header + b" " + b64(mac) + b"\n" + payload_nonce + payload


def decrypt(passphrase, package):
    """Decrypt the exact v1 recovery profile, failing closed on any deviation."""
    lines = package.split(b"\n", 4)
    if len(lines) != 5 or lines[0] != b"age-encryption.org/v1":
        raise ValueError("unexpected header")
    stanza = lines[1].split(b" ")
    if len(stanza) != 4 or stanza[:2] != [b"->", b"scrypt"] or stanza[3] != b"18":
        raise ValueError("unexpected stanza")
    salt = unb64(stanza[2])
    body = unb64(lines[2])
    if len(salt) != 16 or len(body) != 32 or not lines[3].startswith(b"--- "):
        raise ValueError("unexpected stanza body")
    file_key = ChaCha20Poly1305(scrypt_key(passphrase, salt, WORK_FACTOR)).decrypt(
        bytes(12), body, None
    )
    header = b"\n".join(lines[:3]) + b"\n---"
    mac = unb64(lines[3][4:])
    expected = hmac.new(hkdf(file_key, b"", b"header"), header, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected):
        raise ValueError("header MAC mismatch")
    rest = lines[4]
    payload_nonce, payload = rest[:16], rest[16:]
    cipher = ChaCha20Poly1305(hkdf(file_key, payload_nonce, b"payload"))
    size = CHUNK + 16
    count = max(1, -(-len(payload) // size))
    plaintext = b"".join(
        cipher.decrypt(stream_nonce(n, n == count - 1), payload[n * size : (n + 1) * size], None)
        for n in range(count)
    )
    if count > 1 and len(payload) - (count - 1) * size == 16:
        raise ValueError("empty final chunk after a full chunk")
    return plaintext


def build():
    # Public synthetic inputs. A real export uses library-generated randomness.
    return encrypt(
        PASSPHRASE,
        SNAPSHOT.read_bytes(),
        file_key=bytes(range(0xA0, 0xB0)),
        salt=bytes(range(0xB0, 0xC0)),
        payload_nonce=bytes(range(0xC0, 0xD0)),
    )


def check():
    package = PACKAGE.read_bytes()
    assert package == build(), "recovery fixture did not match"
    assert decrypt(PASSPHRASE, package) == SNAPSHOT.read_bytes()
    for name, altered in [
        ("passphrase", None),
        ("header", package.replace(b"scrypt ", b"scrypt  ", 1)),
        ("mac", package[:120] + bytes([package[120] ^ 1]) + package[121:]),
        ("payload", package[:-5] + bytes([package[-5] ^ 1]) + package[-4:]),
        ("truncated", package[:-17]),
    ]:
        try:
            decrypt(
                b"wrong synthetic passphrase" if altered is None else PASSPHRASE,
                package if altered is None else altered,
            )
        except (InvalidTag, ValueError):
            continue
        raise AssertionError(f"{name} change was accepted")


WRITTEN_PASSPHRASE = b"public synthetic python recovery passphrase"


def verify_written(package_path):
    """Independently decrypt a package written by the application."""
    package = Path(package_path).read_bytes()
    plaintext = Path(package_path).with_suffix(".bin").read_bytes()
    header = package.split(b"\n", 2)
    assert header[0] == b"age-encryption.org/v1", "unexpected version line"
    stanza = header[1].split(b" ")
    assert stanza[:2] == [b"->", b"scrypt"] and stanza[3] == b"18", "unexpected stanza"
    assert decrypt(WRITTEN_PASSPHRASE, package) == plaintext, "plaintext differs"
    try:
        decrypt(b"wrong synthetic passphrase", package)
    except (InvalidTag, ValueError):
        return
    raise AssertionError("wrong passphrase was accepted")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--verify":
        verify_written(sys.argv[2])
        print("Application-written age v1 recovery package verified independently")
        raise SystemExit(0)
    if sys.argv[1:] == ["--regenerate"]:
        PACKAGE.write_bytes(build())
    elif sys.argv[1:]:
        raise SystemExit("usage: python age_fixture.py [--regenerate | --verify PATH]")
    check()
    print("age v1 recovery fixture matched and authenticated")
