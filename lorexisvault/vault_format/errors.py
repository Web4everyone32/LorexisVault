"""Failures of the public format checks."""

import enum

from lorexisvault.utilities.errors import KindError


class FormatErrorKind(enum.Enum):
    TRUNCATED = "file header is truncated"
    """The prefix is shorter than the required public header."""
    WRONG_FORMAT = "unrecognized file format"
    """The file does not identify the expected format."""
    UNSUPPORTED_VERSION = "unsupported file format version"
    """The version is not supported by this reader."""
    TOO_LARGE = "file exceeds the supported size limit"
    """The reported size exceeds the format limit."""
    INVALID_SNAPSHOT = "invalid vault snapshot structure"
    """The database header or row set does not describe an accepted snapshot."""
    MALFORMED = "malformed or non-canonical encoding"
    """The encoding deviates from the deterministic v1 profile."""
    UNSUPPORTED_ALGORITHM = "unsupported algorithm suite"
    """The object names an algorithm outside the v1 suite."""
    INVALID_PARAMETERS = "parameter outside the supported bounds"
    """A parameter or identifier is outside the v1 bounds."""


class FormatError(KindError[FormatErrorKind]):
    """A public framing or encoding check failed."""
