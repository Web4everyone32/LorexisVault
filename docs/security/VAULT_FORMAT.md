# Vault file format v1

The v1 vault is a SQLite 3 database containing encrypted objects. Its SQLite layout and its cryptographic profile are specified here. The Rust code preflights standalone snapshot headers. [`vault-format`](../../crates/vault-format/src/v1.rs) encodes and strictly decodes the COSE objects, contexts, and manifest using `coset`. [`vault-core`](../../crates/vault-core/src/vault.rs) authenticates and transitions complete row sets in memory. [`vault-storage`](../../crates/vault-storage/src/lib.rs) reads and writes the rows, verifies the exact schema and `user_version`, and commits staged snapshots atomically with compare-and-swap. Migration to a later version is not implemented; other versions are rejected.

## Container and limits

Use the [canonical SQL schema](../../crates/vault-format/schema/v1.sql). Writers use SQLite 3.37 or newer, 4096-byte pages, UTF-8, schema format 4, zero reserved bytes, and rollback journal mode DELETE. Set `application_id` to `0x4c564c54` (ASCII `LVLT`) and `user_version` to `1`. Schema and package versions are independent. The file length limit is 1 GiB and the record limit is 100,000; both apply, so the total size of all records must fit in 1 GiB. Writers enforce the file limit with `max_page_count` 262144, so a commit that would exceed it fails without changes. Destinations whose names end in `-journal`, `-wal`, or `-shm` are refused, because SQLite would treat them as sidecars of another database. Use only the three declared application tables and their implicit indexes. Reject unexpected virtual tables, triggers, views, or extra columns. Open untrusted attachments with SQLite's defensive mode and trusted schema disabled, with extension loading unavailable and execution and allocation limits set. [SQLite file format](https://www.sqlite.org/fileformat.html) · [STRICT tables](https://www.sqlite.org/stricttables.html)

The snapshot preflight is limited to closed standalone databases. Reject a wrong magic, application ID, version, page size, file layout, reserved bytes, or unsupported journal flags. Require a current header page count and an exact file length. Open a live vault through SQLite with its rollback journal present when required. Do not delete a journal to force the file past preflight. Ensure that the same stable file supplies the bytes and length for validation.

| Table | Requirements |
| --- | --- |
| `vault_header` | Exactly one row. Nonzero random 16-byte vault identifier, active generation, and encrypted manifest. |
| `passphrase_slot` | Exactly one row. A fresh 16-byte salt, bounded Argon2id parameters, and the 40-byte wrapped vault key. The generation is the active generation from `vault_header`. |
| `vault_record` | Unique nonzero random 16-byte record identifier, generation equal to the active generation, and an encrypted object. Each encrypted object and manifest is at most 16 MiB. Generate identifiers with the OS CSPRNG and retry collisions. Keep descriptive fields, record types, and values inside the object. |

Generations are nonzero unsigned 64-bit integers, stored as exactly eight big-endian bytes so both SQLite and readers preserve the full range. Changes to the wrapped key, active generation, manifest, and records take effect atomically. Keep live drafts and credentials out of SQL values and sidecars. The container exposes identifiers, counts, sizes, and timing.

## Unlock slot

Accept the exact UTF-8 passphrase bytes without Unicode normalization, from 1 to 1024 bytes. Derive the 32-byte passphrase wrapping key with Argon2id v19 (version `0x13`), using the stored salt, memory in KiB, passes, and lanes. Before derivation, enforce the SQL bounds in the application as well. Memory must be 65536–262144 KiB, passes 1–6, lanes 1–4, memory divisible by four times the lane count, and memory times passes at most 786432. Calibrate the writer within these bounds on supported hardware. Generate each vault generation key as 32 independent random bytes. Store the key under AES-KWP with the passphrase wrapping key and the default RFC 5649 alternative initial value. A 32-byte input yields exactly 40 bytes. Release temporary key material after use. [Argon2id](https://www.rfc-editor.org/rfc/rfc9106.html) · [AES-KWP](https://www.rfc-editor.org/rfc/rfc5649.html)

Unlock requires successful key unwrap, manifest decryption, and validation of metadata and the manifest binding. An unwrapped key alone does not establish an unlocked state. Keep wrong credentials and unauthenticated changes to slot data indistinguishable at the user interface. For a passphrase change, wrap the existing vault generation key with a fresh salt and new passphrase key, then re-seal the unchanged manifest contents under the new slot context. Commit the new slot and manifest together. The record envelopes and active generation are unchanged by this operation. Vault key rotation re-authenticates the passphrase, keeps the slot's salt and work factors, and wraps the new generation key under the same passphrase wrapping key, so it needs one derivation. A passphrase change always draws a fresh salt.

## COSE encrypted objects

Encode each manifest and record as a tagged `COSE_Encrypt` object (CBOR tag 96), using the following application profile of published standards. Use RFC 8949 core deterministic encoding, definite lengths, minimal type encoding, unique map labels, and exactly one complete top-level object. Reject indefinite lengths, duplicate or extra labels, trailing bytes, detached ciphertext, unknown tags, and all alternate suites. The CBOR layer uses a bounded, maintained decoder. [CBOR](https://www.rfc-editor.org/rfc/rfc8949.html#section-4.2.1) · [COSE structures](https://www.rfc-editor.org/rfc/rfc9052.html) · [COSE algorithms](https://www.rfc-editor.org/rfc/rfc9053.html)

- The top-level protected header is the encoded map `{1: 3}` (A256GCM). The unprotected header is exactly `{5: IV}` with a 12-byte byte string. The ciphertext carries the 16-byte authentication tag at the end, as specified by COSE.
- Use a one-element recipients array. The sole recipient is the three-element array `[h'', {1: -5}, wrapped_cek]` (A256KW). The 40-byte `wrapped_cek` byte string uses COSE AES Key Wrap, under the current 32-byte vault generation key. This is RFC 3394 for content keys, distinct from RFC 5649 for the passphrase slot.
- Use a fresh 32-byte CSPRNG-generated content encryption key and an independent 12-byte random IV for each invocation. A content key belongs to one encryption attempt. Drop it on success or failure and discard output on error. Retries, crashes, restores, and rotations must never resume an encryption with a previously generated content key. This avoids a durable nonce counter and makes aborted writes or restored state independent of future nonce allocation. No writer may derive content keys from row identifiers.
- Supply the deterministic CBOR application context below as the external AAD. Use the standard COSE `Enc_structure` from RFC 9052 to incorporate that byte string. The context is reconstructed from the caller-selected format and stored row metadata.

| Object | External AAD CBOR value | Authenticated plaintext |
| --- | --- | --- |
| Manifest | `["LVLT", 1, 0, vault_id, generation, salt, memory_kib, passes, lanes, wrapped_key]` | `[1, [[record_id, generation, digest], ...]]` where each digest is the 32-byte SHA-256 of the exact stored COSE record bytes. Sort strictly by unsigned lexicographical record identifier. |
| Record | `["LVLT", 1, 1, vault_id, generation, record_id]` | `[1, record_bytes]` where the second element is the byte string supplied by the application record codec. The vault format treats these contents as opaque. |

Role 2 is used outside the vault file, for the [agent state file](../decisions/ADR-0010-agent-state-store.md): `["LVLT", 1, 2, vault_id, state_id]` under the derived agent state key.

In these arrays, `"LVLT"` is a text string and identifiers, generation, salt, wrapped key, digests, and record contents are byte strings. Other fields are unsigned integers. CBOR wrapper versions must be known before decoding the wrapper. Application record codec compatibility remains an independent layer.

Authenticate the manifest and enforce an exact match of its ordered set to the visible row set before normal use. A record must match its manifest digest and authenticate under its own role, identity, vault, generation, and version before conveying any plaintext to its caller. Missing, duplicate, swapped, or previously revised records fail these checks against the current manifest. A valid whole older snapshot can still be replayed. Standalone v1 does not assert freshness; anti-rollback across complete snapshots requires an independent trusted reference.

## Entry plaintext

The record contents that `lvault` stores are credential entries encoded by [`vault-core`](../../crates/vault-core/src/entry.rs); the vault format still treats them as opaque bytes. The encoding is deterministic and strictly canonical, and integers are big-endian. Writers produce version 2. Readers accept version 2 and version 1; a version 1 entry decodes with empty version 2 fields and is rewritten as version 2 on its next save.

| Field | Encoding |
| --- | --- |
| version | one byte, `2` (or `1`) |
| title, username, password, url, notes | u16 length then UTF-8; limits 256 scalar values (no control characters), 1024, 4096, 4096, and 32768 bytes |
| favorite | one byte, `0` or `1` |
| created, modified | u64 Unix seconds each |
| tags | u8 count (at most 64), each a u8 length then 1–64 bytes without control characters, strictly ascending |
| category (v2) | u8 length, `0` for none, else 1–64 bytes validated like a tag |
| trashed (v2) | `0`, or `1` then u64 Unix seconds |
| password history (v2) | u8 count (at most 20), oldest first, each a u64 replacement time then a u16-prefixed former password of 1–4096 bytes |
| custom fields (v2) | u8 count (at most 32), strictly ascending by name bytes, each a u16-prefixed name (1–64 scalar values, no control characters), a kind byte (`0` text, `1` hidden), and a u16-prefixed value of up to 32768 bytes |
| padding (v2) | u16 length then that many `0x00` bytes |

Version 1 ends after the tags. In version 2 the padding brings the whole encoding to exactly the smallest bucket that holds the other fields and the padding prefix. The buckets are 256, 512, 1024, 2048, and 4096 bytes, then every multiple of 4096 up to the 64 KiB entry limit, which includes the padding. Writers keep every entry within that limit, reserving room for the trashed time, and evict the oldest former passwords first when the history would not fit. Readers reject nonzero padding and any other padding length, and reject an entry that is not trashed and whose unpadded length exceeds the limit minus the 8 reserved bytes. This is length padding inside the encrypted plaintext, not a cryptographic construction; the record's ciphertext length still reveals its bucket. ADR 0007 records the decision. Readers also reject unknown versions, truncation, trailing data, invalid UTF-8, oversize fields and lists, unknown flags and kinds, and duplicate or unsorted tags and custom fields.

## Compatibility, corruption, and migration

Unknown application versions, profile tags, and unsupported encrypted wrapper versions return an incompatibility error. v1 has no pre-v1 reader and no downgrade path. A future migration must open the old vault with its explicit reader, authenticate every source object, create a separate staged destination using fresh keys and the new writer, verify all destination objects, and publish only after success. Preserve the original until the destination is verified and the caller approves a replacement. A failure or interruption must leave the original usable.

Distinguish structural corruption from unsupported format. Reject corrupted input before performing unbounded work. Do not overwrite, auto-repair, partially unlock, or export records from a vault whose integrity cannot be established. Keep the original and any required journal files for recovery. Authenticate complete backups before restore, following the [recovery package specification](RECOVERY_MODEL.md).

The [fixtures](../../crates/vault-format/tests/fixtures/) cover framing and schema compatibility, including an independently generated authenticated COSE vector with public test keys. The Rust codec reproduces that vector's contexts and encodings, and `vault-core` unlocks it end to end. The Python checker independently opens a Rust-written vault. Rust tests cover wrong credentials, altered slot and manifest data, malformed and non-canonical objects, alternate suites and tags, truncation, single-record rollback and substitution, cross-vault records, and manifest completeness. Interrupted SQLite writes, migration, and the authenticated age fixture remain open. v1 has no earlier format, so migration testing is limited to rejecting unknown versions.
