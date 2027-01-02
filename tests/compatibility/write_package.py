"""Write a recovery package for the independent checker.

Run ``python -m tests.compatibility.write_package DIR``, then give ``DIR`` to
``tests/compatibility/independent/age_binary_interop.py``, which decrypts
``recovery.age`` with the age command line tool and compares the result with
``recovery.bin``.
"""

import io
import sys
from pathlib import Path

from lorexisvault.recovery import encrypt_package
from tests.compatibility.independent.age_binary_interop import WRITTEN_PASSPHRASE


def synthetic(length: int) -> bytes:
    """Deterministic public bytes that are not a repeating 64 KiB pattern."""
    return bytes((i * 31 ^ i >> 9) & 0xFF for i in range(length))


def main(directory: Path) -> None:
    plaintext = synthetic(200 * 1024 + 123)
    (directory / "recovery.bin").write_bytes(plaintext)
    with (directory / "recovery.age").open("xb") as output:
        encrypt_package(WRITTEN_PASSPHRASE, io.BytesIO(plaintext), output)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
