# ADR 0003 — SQLite as the encrypted vault container

> The code moved to `lorexisvault/storage` with [ADR 0013](ADR-0013-python-and-qt.md). The decision is unchanged.

**Status** Accepted and implemented in `crates/vault-storage`.

## Context

The local vault needs transactional updates, interruption recovery, and a consistent backup of encrypted records. SQLite is the storage engine proposed by the roadmap.

## Decision

Use SQLite to store application-encrypted record envelopes and approved structural metadata. Persist all sensitive record fields through authenticated encryption before passing data to SQLite. Manage schema and envelope versions separately. Reject unsupported formats and group related storage changes in one transaction.

Evaluate a supported SQLite snapshot mechanism for live backups. Treat rollback journals, WAL files, and temporary files as part of the storage boundary. [SQLite atomic commit](https://www.sqlite.org/atomiccommit.html) · [SQLite temporary files](https://www.sqlite.org/tempfiles.html) · [SQLite backup API](https://www.sqlite.org/backup.html)

## Alternatives

A single encrypted flat file can simplify copies, but the app would own replacement, concurrency, and recovery behavior. Database-wide encryption is another option. It would introduce a different library and key-handling boundary and does not remove the need to specify backup compatibility.

## Consequences

Application-level encryption protects record contents and sensitive fields. The database container can reveal structural metadata, file size, and activity. Search and indexing of sensitive fields need a design that keeps plaintext out of persistent SQLite state. The wrapper, journal mode, schema, snapshots, and migration process require cross-platform verification before release.

## Evidence required for implementation

Verify failure atomicity, concurrency, interrupted writes, migration, backup consistency, and absence of synthetic plaintext markers in the database and sidecar files. The format specification must define which public metadata the container may store.
