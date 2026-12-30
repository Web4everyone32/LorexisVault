PRAGMA page_size = 4096;
PRAGMA journal_mode = DELETE;
PRAGMA application_id = 0x4c564c54;
PRAGMA user_version = 1;

CREATE TABLE vault_header (
    singleton INTEGER NOT NULL PRIMARY KEY CHECK (singleton = 1),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16 AND vault_id <> zeroblob(16)),
    active_generation BLOB NOT NULL CHECK (length(active_generation) = 8 AND active_generation <> zeroblob(8)),
    sealed_manifest BLOB NOT NULL CHECK (length(sealed_manifest) BETWEEN 1 AND 16777216)
) STRICT, WITHOUT ROWID;

CREATE TABLE passphrase_slot (
    singleton INTEGER NOT NULL PRIMARY KEY CHECK (singleton = 1),
    salt BLOB NOT NULL CHECK (length(salt) = 16),
    memory_kib INTEGER NOT NULL CHECK (memory_kib BETWEEN 65536 AND 262144),
    passes INTEGER NOT NULL CHECK (passes BETWEEN 1 AND 6),
    lanes INTEGER NOT NULL CHECK (lanes BETWEEN 1 AND 4),
    wrapped_key BLOB NOT NULL CHECK (length(wrapped_key) = 40),
    CHECK (memory_kib % (4 * lanes) = 0 AND memory_kib * passes <= 786432)
) STRICT, WITHOUT ROWID;

CREATE TABLE vault_record (
    record_id BLOB NOT NULL PRIMARY KEY CHECK (length(record_id) = 16 AND record_id <> zeroblob(16)),
    generation BLOB NOT NULL CHECK (length(generation) = 8 AND generation <> zeroblob(8)),
    envelope BLOB NOT NULL CHECK (length(envelope) BETWEEN 1 AND 16777216)
) STRICT, WITHOUT ROWID;
