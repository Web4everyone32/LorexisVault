"""Local vault cryptography backed by an established library.

This is the only package that imports ``cryptography``. Callers own format
context, key separation, and write coordination.

Python cannot guarantee that a secret leaves memory. Buffers owned by
:class:`SecretKey` and :class:`Plaintext` are overwritten when they are wiped
or collected, but the interpreter, the cryptographic library, and callers can
hold copies that are not.
"""

import contextlib
import enum
import hashlib
import hmac
import os
from collections.abc import Callable
from dataclasses import dataclass
from types import TracebackType
from typing import NoReturn, Self, cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, keywrap
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.hmac import HMAC
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from lorexisvault.utilities.errors import KindError

KEY_BYTES = 32
SALT_BYTES = 16
IV_BYTES = 12
TAG_BYTES = 16
WRAPPED_KEY_BYTES = 40

type Buffer = bytes | bytearray | memoryview


class CryptoErrorKind(enum.Enum):
    INVALID_KDF_PARAMETERS = "invalid or unsupported Argon2id parameters"
    ALLOCATION_FAILED = "could not allocate cryptographic workspace"
    DERIVATION_FAILED = "key derivation failed"
    RANDOMNESS_UNAVAILABLE = "operating system randomness unavailable"
    ENCRYPTION_FAILED = "encryption failed"
    KEY_WRAP_FAILED = "key wrapping failed"
    AUTHENTICATION_FAILED = "ciphertext authentication failed"


class CryptoError(KindError[CryptoErrorKind]):
    """A cryptographic failure without secret inputs."""


def wipe(buffer: bytearray) -> None:
    """Overwrite a buffer in place."""
    buffer[:] = bytes(len(buffer))


class SecretBuffer(bytearray):
    """A buffer that is overwritten when it is collected.

    A borrowed view keeps the buffer alive, so a view of a temporary secret
    never turns into zeros while it is in use.
    """

    __slots__ = ()

    def __del__(self) -> None:
        wipe(self)


class _Secret:
    """An owned buffer that is redacted, not copied or pickled, and wiped."""

    __slots__ = ("_buffer",)

    def __init__(self, buffer: SecretBuffer) -> None:
        self._buffer: SecretBuffer | None = buffer

    def expose_secret(self) -> memoryview:
        """Borrow the bytes, read-only, for an authorized operation.

        Raises ``ValueError`` after :meth:`wipe`, so an overwritten key is
        never used as a key of zeros.
        """
        if self._buffer is None:
            raise ValueError("the secret was wiped")
        return memoryview(self._buffer).toreadonly()

    def wipe(self) -> None:
        """Overwrite and release the owned buffer."""
        buffer, self._buffer = self._buffer, None
        if buffer is not None:
            wipe(buffer)

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        self.wipe()

    def __repr__(self) -> str:
        return f"{type(self).__name__}([redacted])"

    def __copy__(self) -> NoReturn:
        raise TypeError("secrets are not copied implicitly")

    def __deepcopy__(self, memo: object) -> NoReturn:
        raise TypeError("secrets are not copied implicitly")

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        raise TypeError("secrets are not serialized")


class SecretKey(_Secret):
    """A 32-byte secret key."""

    __slots__ = ()

    def __init__(self, data: Buffer) -> None:
        if len(data) != KEY_BYTES:
            raise ValueError("a secret key has 32 bytes")
        super().__init__(SecretBuffer(data))

    @classmethod
    def generate(cls) -> Self:
        """Generate a key using the operating system's random source."""
        return cls(random_bytes(KEY_BYTES))

    def duplicate(self) -> "SecretKey":
        """Copy the key into a new owned buffer."""
        return SecretKey(self.expose_secret())


class Plaintext(_Secret):
    """Authenticated plaintext."""

    __slots__ = ()

    def __len__(self) -> int:
        return len(self.expose_secret())


@dataclass(frozen=True, slots=True)
class Argon2idParams:
    """Argon2id v19 work factors for a 32-byte output.

    Work is capped at 256 MiB, ten passes, and eight lanes before anything is
    allocated. Callers apply their format's stricter limits.
    """

    memory_kib: int
    passes: int
    lanes: int

    def __post_init__(self) -> None:
        if not (
            1 <= self.lanes <= 8
            and 1 <= self.passes <= 10
            and 8 * self.lanes <= self.memory_kib <= 256 * 1024
        ):
            raise CryptoError(CryptoErrorKind.INVALID_KDF_PARAMETERS)


def derive_passphrase_key(passphrase: Buffer, salt: bytes, params: Argon2idParams) -> SecretKey:
    """Derive a key from a passphrase and its 16-byte salt using Argon2id v19."""
    _require(len(salt) == SALT_BYTES, CryptoErrorKind.DERIVATION_FAILED)
    return _argon2id(passphrase, salt, params)


def _argon2id(
    passphrase: Buffer,
    salt: bytes,
    params: Argon2idParams,
    ad: bytes | None = None,
    secret: bytes | None = None,
) -> SecretKey:
    engine = Argon2id(
        salt=salt,
        length=KEY_BYTES,
        iterations=params.passes,
        lanes=params.lanes,
        memory_cost=params.memory_kib,
        ad=ad,
        secret=secret,
    )
    # The library accepts any buffer here, which avoids an unwiped copy.
    source = cast(bytes, passphrase)
    return _derived(lambda output: engine.derive_into(source, output))


def _derived(derive: Callable[[bytearray], object]) -> SecretKey:
    output = SecretBuffer(KEY_BYTES)
    failed = None
    try:
        derive(output)
    except MemoryError:
        failed = CryptoErrorKind.ALLOCATION_FAILED
    except Exception:
        failed = CryptoErrorKind.DERIVATION_FAILED
    if failed is not None:
        raise CryptoError(failed)
    return SecretKey(output)


def derive_subkey(key: SecretKey | Buffer, salt: bytes | None, context: bytes) -> SecretKey:
    """Derive a 32-byte subkey with HKDF-SHA-256 from high-entropy key material.

    Supply distinct, unambiguous versioned contexts for different purposes.
    """
    material = key.expose_secret() if isinstance(key, SecretKey) else key
    engine = HKDF(algorithm=hashes.SHA256(), length=KEY_BYTES, salt=salt, info=context)
    return _derived(lambda output: engine.derive_into(material, output))


def derive_scrypt_key(passphrase: Buffer, salt: bytes, log_n: int) -> SecretKey:
    """Derive a key with scrypt (r=8, p=1), as age v1 recipients do."""
    engine = Scrypt(salt=salt, length=KEY_BYTES, n=1 << log_n, r=8, p=1)
    return _derived(lambda output: engine.derive_into(passphrase, output))


def hmac_sha256(key: SecretKey, data: Buffer) -> bytes:
    """An HMAC-SHA-256 tag. Compare tags with :func:`same_bytes`."""
    # Not hmac.digest: without OpenSSL it falls back to code that refuses the
    # type of this key.
    engine = HMAC(key.expose_secret(), hashes.SHA256())
    engine.update(data)
    return engine.finalize()


def same_bytes(first: Buffer, second: Buffer) -> bool:
    """Compare two byte strings without revealing where they differ."""
    return hmac.compare_digest(first, second)


def sha256(data: Buffer) -> bytes:
    """SHA-256 digest of public data, such as stored ciphertext objects."""
    return hashlib.sha256(data).digest()


def random_bytes(count: int) -> bytes:
    """Bytes from the operating system's random source."""
    value = None
    with contextlib.suppress(OSError, NotImplementedError):
        value = os.urandom(count)
    if value is None:
        raise CryptoError(CryptoErrorKind.RANDOMNESS_UNAVAILABLE)
    return value


class KeyWrapAlgorithm(enum.Enum):
    """The key wrap algorithm. Select it from the authenticated suite."""

    AES_256_KW = "A256KW"
    """AES Key Wrap with the default RFC 3394 IV."""
    AES_256_KWP = "A256KWP"
    """AES Key Wrap with Padding, RFC 5649."""


def wrap_key(algorithm: KeyWrapAlgorithm, wrapping_key: SecretKey, key: SecretKey) -> bytes:
    """Wrap a 32-byte key using a dedicated key-encryption key.

    These algorithms authenticate the wrapped bytes. Callers separately
    authenticate the surrounding metadata, algorithm choice, and purpose.
    """
    kek, secret = bytes(wrapping_key.expose_secret()), bytes(key.expose_secret())
    wrapped = None
    try:
        if algorithm is KeyWrapAlgorithm.AES_256_KW:
            wrapped = keywrap.aes_key_wrap(kek, secret)
        else:
            wrapped = keywrap.aes_key_wrap_with_padding(kek, secret)
    except Exception:  # noqa: S110 - reported below without the original error
        pass
    if wrapped is None or len(wrapped) != WRAPPED_KEY_BYTES:
        raise CryptoError(CryptoErrorKind.KEY_WRAP_FAILED)
    return wrapped


def unwrap_key(algorithm: KeyWrapAlgorithm, wrapping_key: SecretKey, wrapped: Buffer) -> SecretKey:
    """Unwrap and authenticate a 40-byte wrapped key.

    Releases only a complete 32-byte secret.
    """
    _require(len(wrapped) == WRAPPED_KEY_BYTES, CryptoErrorKind.AUTHENTICATION_FAILED)
    kek = bytes(wrapping_key.expose_secret())
    opened = b""
    try:
        if algorithm is KeyWrapAlgorithm.AES_256_KW:
            opened = keywrap.aes_key_unwrap(kek, bytes(wrapped))
        else:
            opened = keywrap.aes_key_unwrap_with_padding(kek, bytes(wrapped))
    except Exception:  # noqa: S110 - reported below without the original error
        pass
    # KWP can decode fewer than 32 bytes from a 40-byte input.
    _require(len(opened) == KEY_BYTES, CryptoErrorKind.AUTHENTICATION_FAILED)
    return SecretKey(opened)


@dataclass(frozen=True, slots=True)
class SealedContent:
    """Cryptographic fields of a COSE A256GCM object with one A256KW recipient."""

    iv: bytes
    ciphertext_and_tag: bytes
    wrapped_content_key: bytes


def seal_content(wrapping_key: SecretKey, aad: bytes, plaintext: Buffer) -> SealedContent:
    """Encrypt one object using a fresh content key and IV.

    The wrapping key belongs to the recipient. Supply the encoded COSE
    Enc_structure as AAD. Each call makes one encryption with its generated
    key and returns only the wrapped form.
    """
    with SecretKey.generate() as key:
        iv = random_bytes(IV_BYTES)
        sealed = _seal(key, iv, aad, plaintext)
        wrapped = wrap_key(KeyWrapAlgorithm.AES_256_KW, wrapping_key, key)
    return SealedContent(iv, sealed, wrapped)


def open_content(wrapping_key: SecretKey, aad: bytes, content: SealedContent) -> Plaintext:
    """Unwrap and authenticate an object's cryptographic fields.

    The caller has validated the headers and size and reconstructed the AAD.
    """
    with unwrap_key(KeyWrapAlgorithm.AES_256_KW, wrapping_key, content.wrapped_content_key) as key:
        return _open(key, content.iv, aad, content.ciphertext_and_tag)


def _seal(key: SecretKey, iv: bytes, aad: bytes, plaintext: Buffer) -> bytes:
    sealed = None
    failed = CryptoErrorKind.ENCRYPTION_FAILED
    try:
        sealed = AESGCM(key.expose_secret()).encrypt(iv, plaintext, aad)
    except MemoryError:
        failed = CryptoErrorKind.ALLOCATION_FAILED
    except Exception:  # noqa: S110 - reported below without the original error
        pass
    if sealed is None:
        raise CryptoError(failed)
    return sealed


def _open(key: SecretKey, iv: bytes, aad: bytes, sealed: Buffer) -> Plaintext:
    _require(
        len(iv) == IV_BYTES and len(sealed) >= TAG_BYTES, CryptoErrorKind.AUTHENTICATION_FAILED
    )
    failed = None
    output = SecretBuffer()
    try:
        output = SecretBuffer(len(sealed) - TAG_BYTES)
        AESGCM(key.expose_secret()).decrypt_into(iv, sealed, aad, output)
    except MemoryError:
        failed = CryptoErrorKind.ALLOCATION_FAILED
    except InvalidTag:
        failed = CryptoErrorKind.AUTHENTICATION_FAILED
    if failed is not None:
        raise CryptoError(failed)
    return Plaintext(output)


class ChunkCipher:
    """ChaCha20-Poly1305 under one key, for the age v1 header and payload."""

    __slots__ = ("_cipher",)

    def __init__(self, key: SecretKey) -> None:
        self._cipher = ChaCha20Poly1305(key.expose_secret())

    def seal(self, nonce: bytes, plaintext: Buffer) -> bytes:
        return self._cipher.encrypt(nonce, plaintext, None)

    def open(self, nonce: bytes, sealed: Buffer) -> bytes:
        """Authenticate and decrypt.

        Raises ``CryptoError`` with ``AUTHENTICATION_FAILED``.
        """
        opened = None
        with contextlib.suppress(InvalidTag):
            opened = self._cipher.decrypt(nonce, sealed, None)
        if opened is None:
            raise CryptoError(CryptoErrorKind.AUTHENTICATION_FAILED)
        return opened


def _require(condition: bool, kind: CryptoErrorKind) -> None:
    if not condition:
        raise CryptoError(kind)
