# Vault format requirements

Status is a pre-implementation specification of invariants. Byte-level encoding, identifiers, sizes, nonce allocation, and compatibility fixtures remain pending. There is no persisted vault format in the initial scaffold.

| Logical component | Required behavior |
| --- | --- |
| Public framing | Distinguish vault files and backups. Identify a format version, suite, and vault context with bounded fields. Reject unknown identifiers without fallback. |
| Unlock metadata | Carry the password KDF version, salt, bounded parameters, wrapped vault key, and key generation needed to select the unlock context. Authenticate all security-relevant metadata before trusting the resulting context. |
| Encrypted records | Store nonce, authenticated ciphertext, tag, and required context. Authenticate record identity, vault identity, purpose, and version. Protect mutable descriptive metadata as ciphertext. |
| Persistent state | Commit records and security metadata atomically. Define locking and nonce continuity across writers, crashes, imports, and restores before implementing writes. |
| Backup container | Provide separate framing for a portable snapshot, a supported recovery method, and staging semantics for restore. |

Define canonical field encodings and authenticated data, field lengths and resource caps, key and nonce lifetimes, unsupported-version errors, and a transactional migration contract before selecting an on-disk version identifier. Choose how unsigned key generations map to the signed SQLite INTEGER range or to a fixed-width encoding. Treat a verified snapshot as evidence of integrity within that snapshot. If freshness is needed, design a separate trusted reference and verify rollback behavior.

Before format acceptance, maintain small synthetic golden files for each supported version and test independent read and write paths, corruption and truncation, cross-vault record substitution, failed migration, and recovery after interrupted writes.
