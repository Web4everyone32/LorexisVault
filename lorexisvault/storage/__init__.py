"""Transactional SQLite persistence for vaults and agent state.

:class:`VaultStore` stores the encrypted rows of a vault snapshot in the
canonical v1 schema. It never receives a passphrase or a key and never
decrypts anything.

Every connection enables SQLite's defensive mode, disables trusted schema,
triggers, views, and extension loading, sets bounded limits, and uses the
rollback journal in ``DELETE`` mode with full synchronization and secure
deletion. Opening a vault checks the public header, the pragmas, and the exact
schema before any row is read.

New files are written to a temporary sibling, closed, flushed, checked, and
then published without replacing an existing file: with a hard link where the
file system supports one, and otherwise, as on FAT32, exFAT, and some network
shares, by copying into a newly created destination that is flushed and
compared byte for byte. A copied destination is visible at its final path
while it is being written; its SQLite header is written last, so an
interrupted copy leaves a file that is rejected as not a vault and must be
removed by hand.

A call that fails after publishing removes the file it published. A crash can
leave temporary files behind; :func:`stale_temporaries` lists them.

Standalone v1 snapshots carry no freshness proof. This package cannot detect
the replacement of a whole vault file with an older valid snapshot.
"""

from .agent_state import MAX_AGENT_STATE_BYTES, AgentStateFile, AgentStateRow
from .errors import StorageError, StorageErrorKind
from .files import has_reserved_suffix
from .permissions import broad_access_warning
from .temporaries import (
    STALE_TEMPORARY_MIN_AGE,
    parse_temp_name,
    remove_stale_temporary,
    stale_temporaries,
)
from .vault_store import VaultStore

__all__ = [
    "MAX_AGENT_STATE_BYTES",
    "STALE_TEMPORARY_MIN_AGE",
    "AgentStateFile",
    "AgentStateRow",
    "StorageError",
    "StorageErrorKind",
    "VaultStore",
    "broad_access_warning",
    "has_reserved_suffix",
    "parse_temp_name",
    "remove_stale_temporary",
    "stale_temporaries",
]
