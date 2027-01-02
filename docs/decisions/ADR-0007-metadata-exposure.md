# ADR 0007 — Metadata exposure in the vault file

> The code moved to `lorexisvault/entries` with [ADR 0013](ADR-0013-python-and-qt.md). The decision is unchanged.

**Status** Accepted. Implemented, with entry padding in `crates/vault-core/src/entry.rs`.

## Context

The roadmap's Phase 5 item "Encrypt sensitive metadata" needs a definition of which metadata is sensitive. In v1, every descriptive field of an entry is inside its encrypted record: title, username, URL, tags, favorite flag, notes, and the password. So is the manifest that lists the records. The [v1 format](../security/VAULT_FORMAT.md) leaves these visible to anyone who can read the file:

| Visible item | What it reveals | Handling |
| --- | --- | --- |
| Vault identifier | Links copies of the same vault | Accepted; restore assigns a new one |
| Record identifiers | Link records across copies and backups | Random; restore assigns new ones (see the recovery work for review item I3) |
| Record count | Roughly how many entries the vault holds | Accepted in v1; hiding it needs dummy records, deferred |
| Record and manifest sizes | The length of each entry, including notes and passwords, to within a few bytes | Pad inside the entry encoding |
| Generations | Whether records were rewritten since the last key rotation | All records carry the active generation, so nothing per record |
| KDF parameters and salt | The work factor an attacker must pay | Must be public to derive the key |
| File times and journal activity | When the vault was last changed | Out of scope for the file format |

## Decision

1. Pad every entry's plaintext before it is encrypted. Entry encoding version 2 ends with a padding field. The encoder picks the padding so the total encoded length is the smallest bucket at or above the unpadded length. The buckets are 256, 512, 1024, 2048 and 4096 bytes, then each multiple of 4096 up to the 64 KiB entry limit. The decoder requires the padding bytes to be zero and the total to equal a bucket size. This is plain length padding of plaintext that the existing COSE profile then encrypts; it adds no cryptographic construction.
2. Leave the v1 SQLite schema, the COSE profile and the vault format version unchanged. Padding lives inside the encrypted plaintext, so the container does not change and no schema migration is needed for it.
3. Accept the record count and vault identifier as visible in v1, and say so in the format document. Revisit the count with dummy records if a later format is designed.

## Consequences

Entries of similar size are indistinguishable by length. Small entries cost up to 256 bytes each, which stays well inside the 1 GiB file limit at the 100,000-record maximum. Entries written by earlier builds keep their exact length until they are next edited and written as version 2. The roadmap item can be checked when version 2 encoding is written by the CLI and a test shows that entries with different content sizes produce equal-length records.
