"""Independently exercise the v1 schema using Python's SQLite binding."""

import sqlite3
import sys
import unittest
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SCHEMA = (ROOT / "lorexisvault" / "vault_format" / "schema" / "v1.sql").read_text(encoding="utf-8")
FIXTURE = ROOT / "tests" / "fixtures" / "v1-structural.sqlite"
VAULT_ID = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
RECORD_ID = bytes.fromhex("101112131415161718191a1b1c1d1e1f")
GENERATION = (1).to_bytes(8, "big")


def create_snapshot():
    with closing(sqlite3.connect(":memory:")) as database:
        database.executescript(SCHEMA)
        database.execute("INSERT INTO vault_header VALUES (1, ?, ?, x'01')", (VAULT_ID, GENERATION))
        database.execute(
            "INSERT INTO passphrase_slot VALUES (1, zeroblob(16), 65536, 3, 1, zeroblob(40))"
        )
        database.execute("INSERT INTO vault_record VALUES (?, ?, x'03')", (RECORD_ID, GENERATION))
        database.commit()
        return database.serialize()


class V1SchemaTests(unittest.TestCase):
    def setUp(self):
        self.database = sqlite3.connect(":memory:")
        self.addCleanup(self.database.close)
        self.database.deserialize(FIXTURE.read_bytes())

    def test_fixture_is_a_valid_sqlite_database_with_the_expected_rows(self):
        self.assertEqual(self.database.execute("PRAGMA integrity_check").fetchone(), ("ok",))
        self.assertEqual(self.database.execute("PRAGMA application_id").fetchone(), (0x4C564C54,))
        self.assertEqual(self.database.execute("PRAGMA user_version").fetchone(), (1,))
        self.assertEqual(
            self.database.execute("SELECT * FROM vault_header").fetchall(),
            [(1, VAULT_ID, GENERATION, bytes([1]))],
        )
        self.assertEqual(
            self.database.execute("SELECT * FROM passphrase_slot").fetchall(),
            [(1, bytes(16), 65536, 3, 1, bytes(40))],
        )
        self.assertEqual(
            self.database.execute("SELECT * FROM vault_record").fetchall(),
            [(RECORD_ID, GENERATION, bytes([3]))],
        )

    def test_fixture_schema_matches_the_canonical_schema(self):
        with closing(sqlite3.connect(":memory:")) as generated:
            generated.deserialize(create_snapshot())
            query = "SELECT name, sql FROM sqlite_schema ORDER BY name"
            self.assertEqual(
                self.database.execute(query).fetchall(),
                generated.execute(query).fetchall(),
            )

    def test_rejects_zero_id_and_zero_generation(self):
        for statement in (
            "UPDATE vault_header SET vault_id = zeroblob(16)",
            "UPDATE vault_header SET active_generation = zeroblob(8)",
            "UPDATE vault_record SET record_id = zeroblob(16)",
            "UPDATE vault_record SET generation = zeroblob(8)",
        ):
            with self.subTest(statement=statement), self.assertRaises(sqlite3.IntegrityError):
                self.database.execute(statement)

    def test_rejects_excessive_or_misaligned_passphrase_slot_cost(self):
        for statement in (
            "UPDATE passphrase_slot SET memory_kib = 262144, passes = 4",
            "UPDATE passphrase_slot SET memory_kib = 65537",
            "UPDATE passphrase_slot SET memory_kib = 262148",
            "UPDATE passphrase_slot SET passes = 7",
            "UPDATE passphrase_slot SET lanes = 5",
        ):
            with self.subTest(statement=statement), self.assertRaises(sqlite3.IntegrityError):
                self.database.execute(statement)

    def test_rejects_duplicate_records_and_empty_envelope(self):
        for statement in (
            "INSERT INTO vault_record SELECT * FROM vault_record",
            "UPDATE vault_record SET envelope = x''",
        ):
            with self.subTest(statement=statement), self.assertRaises(sqlite3.IntegrityError):
                self.database.execute(statement)

    def test_rejects_wrapped_key_lengths_other_than_40(self):
        for length in (39, 41):
            with self.subTest(length=length), self.assertRaises(sqlite3.IntegrityError):
                self.database.execute(
                    "UPDATE passphrase_slot SET wrapped_key = zeroblob(?)", (length,)
                )


if __name__ == "__main__":
    if sys.argv[1:] == ["--regenerate"]:
        FIXTURE.parent.mkdir(parents=True, exist_ok=True)
        FIXTURE.write_bytes(create_snapshot())
    else:
        unittest.main()
