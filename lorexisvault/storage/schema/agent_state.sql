PRAGMA page_size = 4096;
PRAGMA journal_mode = DELETE;
PRAGMA application_id = 0x4c564153;
PRAGMA user_version = 1;

CREATE TABLE agent_state (
    singleton INTEGER NOT NULL PRIMARY KEY CHECK (singleton = 1),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16 AND vault_id <> zeroblob(16)),
    state_id BLOB NOT NULL CHECK (length(state_id) = 16 AND state_id <> zeroblob(16)),
    disable_requested INTEGER NOT NULL CHECK (disable_requested IN (0, 1)),
    sealed_state BLOB NOT NULL CHECK (length(sealed_state) BETWEEN 1 AND 1048576)
) STRICT, WITHOUT ROWID;
