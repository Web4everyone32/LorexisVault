"""Versioned framing for the documented vault and recovery formats.

The preflight checks inspect only public bytes. :mod:`.v1` encodes and
strictly decodes the v1 COSE objects, authenticated contexts, and manifest.
Authentication belongs to the cryptographic adapter, and SQLite access to the
storage layer.
"""

from .errors import FormatError, FormatErrorKind
from .framing import preflight_recovery, preflight_snapshot
from .recovery import (
    MAX_RECOVERY_HEADER_BYTES,
    MAX_RECOVERY_PLAINTEXT_BYTES,
    RECOVERY_WORK_FACTOR,
    RecoveryHeader,
    preflight_recovery_header,
)

__all__ = [
    "MAX_RECOVERY_HEADER_BYTES",
    "MAX_RECOVERY_PLAINTEXT_BYTES",
    "RECOVERY_WORK_FACTOR",
    "FormatError",
    "FormatErrorKind",
    "RecoveryHeader",
    "preflight_recovery",
    "preflight_recovery_header",
    "preflight_snapshot",
]
