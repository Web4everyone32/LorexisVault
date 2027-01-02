"""A process that dies in the middle of a write transaction.

Run as ``python -m tests.integration.interrupted_writer MODE PATH``. It spills
changed pages into the main file and exits without committing or closing.
"""

import os
import sqlite3
import sys
from pathlib import Path

from lorexisvault.core import UnlockedVault
from lorexisvault.vault_format.v1 import encode_generation

from .storage import NEW_PASSPHRASE, PASSPHRASE, PROFILE, load

_BEGIN = (
    "PRAGMA journal_mode = DELETE; PRAGMA synchronous = FULL; PRAGMA cache_size = 1;"
    "PRAGMA cache_spill = ON; BEGIN IMMEDIATE;"
)


def main(mode: str, path: Path) -> None:
    conn = sqlite3.connect(path, isolation_level=None)
    if mode == "agent":
        conn.executescript(_BEGIN)
        conn.execute(
            "UPDATE agent_state SET sealed_state = randomblob(1048576), disable_requested = 1"
        )
    elif mode == "raw":
        load(path)
        conn.executescript(_BEGIN)
        conn.execute("DELETE FROM vault_record")
        conn.execute("UPDATE vault_header SET sealed_manifest = zeroblob(1048576)")
        conn.execute("UPDATE passphrase_slot SET salt = zeroblob(16)")
        for index in range(1, 9):
            conn.execute(
                "INSERT INTO vault_record (record_id, generation, envelope) "
                "VALUES (?, ?, randomblob(1048576))",
                (bytes([0x30] * 15 + [index]), encode_generation(1)),
            )
    else:
        base = load(path)
        session = UnlockedVault.unlock(base, PASSPHRASE)
        if mode == "rotate":
            following = session.rotate(base, PASSPHRASE).snapshot
        else:
            assert mode == "passphrase"
            following = session.change_passphrase(
                base, PASSPHRASE, NEW_PASSPHRASE, PROFILE
            ).snapshot
        conn.executescript(_BEGIN)
        header, slot = following.header, following.slot
        conn.execute(
            "UPDATE vault_header SET vault_id = ?, active_generation = ?, sealed_manifest = ?",
            (header.vault_id, encode_generation(header.active_generation), header.sealed_manifest),
        )
        conn.execute(
            "UPDATE passphrase_slot SET salt = ?, memory_kib = ?, passes = ?, lanes = ?, "
            "wrapped_key = ?",
            (slot.salt, slot.memory_kib, slot.passes, slot.lanes, slot.wrapped_key),
        )
        for row in following.records:
            conn.execute(
                "REPLACE INTO vault_record (record_id, generation, envelope) VALUES (?, ?, ?)",
                (row.record_id, encode_generation(row.generation), row.envelope),
            )
    os._exit(3)


if __name__ == "__main__":
    main(sys.argv[1], Path(sys.argv[2]))
