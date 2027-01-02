"""Published vectors and misuse tests for the cryptographic adapter."""

import copy
import gc
import pickle

import pytest
from cryptography.hazmat.primitives import keywrap

from lorexisvault import crypto
from lorexisvault.crypto import (
    Argon2idParams,
    CryptoErrorKind,
    KeyWrapAlgorithm,
    Plaintext,
    SecretBuffer,
    SecretKey,
    derive_passphrase_key,
    derive_scrypt_key,
    derive_subkey,
    hmac_sha256,
    open_content,
    seal_content,
    sha256,
    unwrap_key,
    wrap_key,
)
from tests.helpers import fails

KW = KeyWrapAlgorithm.AES_256_KW
KWP = KeyWrapAlgorithm.AES_256_KWP
AUTH = CryptoErrorKind.AUTHENTICATION_FAILED


def key(byte: int) -> SecretKey:
    return SecretKey(bytes([byte]) * 32)


def test_rfc_9106_argon2id_vector() -> None:
    # RFC 9106 section 5.3 includes test-only secret and associated data.
    derived = crypto._argon2id(
        b"\x01" * 32, b"\x02" * 16, Argon2idParams(32, 3, 4), ad=b"\x04" * 12, secret=b"\x03" * 8
    )
    assert derived.expose_secret().hex() == (
        "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
    )


@pytest.mark.parametrize(
    "work",
    [
        (0, 1, 1),
        (8, 0, 1),
        (8, 1, 0),
        (8, 1, 2),
        (256 * 1024 + 1, 1, 1),
        (64, 11, 1),
        (72, 1, 9),
    ],
)
def test_argon2id_rejects_invalid_and_excessive_work(work: tuple[int, int, int]) -> None:
    with fails(CryptoErrorKind.INVALID_KDF_PARAMETERS):
        Argon2idParams(*work)


def test_rfc_4231_hmac_vector() -> None:
    # Test case 2. HMAC pads a short key with zeros, so this one is the same.
    tag = hmac_sha256(SecretKey(b"Jefe".ljust(32, b"\0")), b"what do ya want for nothing?")
    assert tag.hex() == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"


def test_passphrase_derivation_uses_salt() -> None:
    params = Argon2idParams(32, 2, 1)
    first = derive_passphrase_key(b"synthetic", b"\x02" * 16, params)
    repeated = derive_passphrase_key(b"synthetic", b"\x02" * 16, params)
    changed = derive_passphrase_key(b"synthetic", b"\x03" * 16, params)
    assert first.expose_secret() == repeated.expose_secret()
    assert first.expose_secret() != changed.expose_secret()
    with fails(CryptoErrorKind.DERIVATION_FAILED):
        derive_passphrase_key(b"synthetic", b"\x02" * 15, params)


def test_rfc_5869_hkdf_sha256_vector() -> None:
    # RFC 5869 A.1, test case 1. The first 32 of its 42 bytes, which HKDF
    # produces as its first block whatever the requested length.
    derived = derive_subkey(
        b"\x0b" * 22, bytes.fromhex("000102030405060708090a0b0c"), bytes(range(0xF0, 0xFA))
    )
    assert derived.expose_secret().hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
    )


def test_hkdf_separates_purposes() -> None:
    root = key(7)
    record = derive_subkey(root, None, b"test:record")
    wrap = derive_subkey(root, None, b"test:wrap")
    assert record.expose_secret() != wrap.expose_secret()


def test_rfc_7914_scrypt_vector() -> None:
    # RFC 7914 section 12, the N=16384, r=8, p=1 case, first 32 of 64 bytes.
    derived = derive_scrypt_key(b"pleaseletmein", b"SodiumChloride", 14)
    assert derived.expose_secret().hex() == (
        "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2"
    )


def test_aes_256_gcm_known_answer() -> None:
    # GCM submission test case 14, as archived in BoringSSL's aes_256_gcm_tests.txt.
    zero, nonce, data = SecretKey(bytes(32)), bytes(12), bytes(16)
    expected = bytes.fromhex("cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919")
    assert crypto._seal(zero, nonce, b"", data) == expected
    assert crypto._open(zero, nonce, b"", expected).expose_secret() == data


def test_aes_256_gcm_rejects_modified_inputs() -> None:
    nonce, aad, secret = b"\x04" * 12, b"synthetic metadata", b"synthetic plaintext"
    sealed = crypto._seal(key(3), nonce, aad, secret)
    assert crypto._open(key(3), nonce, aad, sealed).expose_secret() == secret
    first = bytes([sealed[0] ^ 1]) + sealed[1:]
    last = sealed[:-1] + bytes([sealed[-1] ^ 1])
    for args in [
        (key(3), nonce, b"different metadata", sealed),
        (key(3), b"\x05" * 12, aad, sealed),
        (key(4), nonce, aad, sealed),
        (key(3), nonce, aad, first),
        (key(3), nonce, aad, last),
        (key(3), nonce, aad, bytes(15)),
    ]:
        with fails(AUTH):
            crypto._open(*args)


def test_rfc_3394_section_4_6_vector() -> None:
    kek = SecretKey(bytes(range(32)))
    data = SecretKey(bytes.fromhex("00112233445566778899aabbccddeeff") + bytes(range(16)))
    expected = bytes.fromhex(
        "28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21"
    )
    assert wrap_key(KW, kek, data) == expected
    assert unwrap_key(KW, kek, expected).expose_secret() == data.expose_secret()


def test_wycheproof_kwp_vector_167() -> None:
    # C2SP/wycheproof, testvectors_v1/aes_kwp_test.json, tcId 167.
    kek = SecretKey(
        bytes.fromhex("38e1b1d075d9d852b9a6c01c8ff6965af01bac457a4e339ae3e1d7b2ffacc0cd")
    )
    data = SecretKey(
        bytes.fromhex("80ad6820f1c90981e2ca42b817a345c1179d0a11d8e23a8adc0505e13d87295a")
    )
    expected = bytes.fromhex(
        "b63b7e0fec7e315816233db6758fd3e744b9f6a40862bdf866487e53bcb950d8b2649269e51b4475"
    )
    assert wrap_key(KWP, kek, data) == expected
    assert unwrap_key(KWP, kek, expected).expose_secret() == data.expose_secret()


@pytest.mark.parametrize(("algorithm", "other"), [(KW, KWP), (KWP, KW)])
def test_unwrap_rejects_wrong_key_algorithm_and_modified_bytes(
    algorithm: KeyWrapAlgorithm, other: KeyWrapAlgorithm
) -> None:
    wrapped = wrap_key(algorithm, key(1), key(2))
    changed = bytearray(wrapped)
    changed[20] ^= 1
    for args in [
        (algorithm, key(3), wrapped),
        (other, key(1), wrapped),
        (algorithm, key(1), bytes(changed)),
        (algorithm, key(1), wrapped[:-8]),
        (algorithm, key(1), b""),
    ]:
        with fails(AUTH):
            unwrap_key(*args)


def test_unwrap_kwp_rejects_valid_shorter_plaintext_with_same_wrapped_length() -> None:
    wrapped = keywrap.aes_key_wrap_with_padding(b"\x01" * 32, b"\x02" * 31)
    assert len(wrapped) == 40
    with fails(AUTH):
        unwrap_key(KWP, key(1), wrapped)


def test_secrets_are_redacted_and_not_copied_or_serialized() -> None:
    secret = key(3)
    opened = Plaintext(SecretBuffer(b"synthetic secret"))
    assert repr(secret) == str(secret) == "SecretKey([redacted])"
    assert repr(opened) == "Plaintext([redacted])"
    for action in (copy.copy, copy.deepcopy, pickle.dumps):
        with pytest.raises(TypeError):
            action(secret)
    duplicate = secret.duplicate()
    secret.wipe()
    assert duplicate.expose_secret() == b"\x03" * 32


def test_owned_buffers_are_overwritten() -> None:
    buffer = SecretBuffer(b"synthetic secret")
    with Plaintext(buffer) as opened:
        assert opened.expose_secret() == b"synthetic secret"
        with pytest.raises(TypeError):
            opened.expose_secret()[0] = 0
    assert buffer == bytes(16)
    with pytest.raises(ValueError, match="wiped"):
        opened.expose_secret()


def test_a_view_of_a_temporary_secret_stays_valid() -> None:
    view = SecretKey(b"\x07" * 32).expose_secret()
    gc.collect()
    assert view == b"\x07" * 32


def test_collected_buffers_are_overwritten(monkeypatch: pytest.MonkeyPatch) -> None:
    wiped = []

    def record(buffer: bytearray) -> None:
        wiped.append(bytes(buffer))
        buffer[:] = bytes(len(buffer))

    monkeypatch.setattr(crypto, "wipe", record)
    secret = SecretKey(b"\x07" * 32)
    del secret
    gc.collect()
    assert b"\x07" * 32 in wiped


def test_randomness_generates_distinct_keys() -> None:
    assert SecretKey.generate().expose_secret() != SecretKey.generate().expose_secret()


def test_random_failure_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    def unavailable(count: int) -> bytes:
        raise OSError("synthetic")

    monkeypatch.setattr("lorexisvault.crypto.os.urandom", unavailable)
    with fails(CryptoErrorKind.RANDOMNESS_UNAVAILABLE):
        SecretKey.generate()


def test_content_sealing_uses_a_fresh_key_for_each_attempt() -> None:
    kek, aad, plaintext = key(0x53), b"test COSE Enc_structure", b"synthetic record"
    first, second = (seal_content(kek, aad, plaintext) for _ in range(2))
    assert first.wrapped_content_key != second.wrapped_content_key
    assert first.iv != second.iv
    for content in (first, second):
        assert open_content(kek, aad, content).expose_secret() == plaintext
        with fails(AUTH):
            open_content(kek, b"different context", content)


def test_sha256_fips_180_vectors() -> None:
    # FIPS 180-2 appendix B.1 ("abc") and the empty message.
    assert sha256(b"abc").hex() == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )
    assert sha256(b"").hex() == ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
