# Vault file format v1

The v1 vault is a SQLite 3 database containing encrypted objects. Its SQLite layout and its cryptographic profile are specified here. The Rust code preflights standalone snapshot headers. [`vault-format`](../../crates/vault-format/src/v1.rs) encodes and strictly decodes the COSE objects, contexts, and manifest using `coset`. [`vault-core`](../../crates/vault-core/src/vault.rs) authenticates and transitions complete row sets in memory. SQLite reading and writing, durable atomic commit, and migration belong to the storage layer and are not implemented.

## Container and limits

Use the [canonical SQL schema](../../crates/vault-format/schema/v1.sql). Writers use SQLite 3.37 or newer, 4096-byte pages, UTF-8, schema format 4, zero reserved bytes, and rollback journal mode DELETE. Set `application_id` to `0x4c564c54` (ASCII `LVLT`) and `user_version` to `1`. Schema and package versions are independent. The length limit is 1 GiB and the record limit is 100,000. Use only the three declared application tables and their implicit indexes. Reject unexpected virtual tables, triggers, views, or extra columns. Open untrusted attachments with SQLite's defensive mode and trusted schema disabled, with extension loading unavailable and execution and allocation limits set. [SQLite file format](https://www.sqlite.org/fileformat.html) · [STRICT tables](https://www.sqlite.org/stricttables.html)

The snapshot preflight is limited to closed standalone databases. Reject a wrong magic, application ID, version, page size, file layout, reserved bytes, or unsupported journal flags. Require a current header page count and an exact file length. Open a live vault through SQLite with its rollback journal present when required. Do not delete a journal to force the file past preflight. Ensure that the same stable file supplies the bytes and length for validation.

| Table | Requirements |
| --- | --- |
| `vault_header` | Exactly one row. Nonzero random 16-byte vault identifier, active generation, and encrypted manifest. |
| `passphrase_slot` | Exactly one row. A fresh 16-byte salt, bounded Argon2id parameters, and the 40-byte wrapped vault key. The generation is the active generation from `vault_header`. |
| `vault_record` | Unique nonzero random 16-byte record identifier, generation equal to the active generation, and an encrypted object. Each encrypted object and manifest is at most 16 MiB. Generate identifiers with the OS CSPRNG and retry collisions. Keep descriptive fields, record types, and values inside the object. |

Generations are nonzero unsigned 64-bit integers, stored as exactly eight big-endian bytes so both SQLite and readers preserve the full range. Changes to the wrapped key, active generation, manifest, and records take effect atomically. Keep live drafts and credentials out of SQL values and sidecars. The container exposes identifiers, counts, sizes, and timing.

## Unlock slot

Accept the exact UTF-8 passphrase bytes without Unicode normalization, from 1 to 1024 bytes. Derive the 32-byte passphrase wrapping key with Argon2id v19 (version `0x13`), using the stored salt, memory in KiB, passes, and lanes. Before derivation, enforce the SQL bounds in the application as well. Memory must be 65536–262144 KiB, passes 1–6, lanes 1–4, memory divisible by four times the lane count, and memory times passes at most 786432. Calibrate the writer within these bounds on supported hardware. Generate each vault generation key as 32 independent random bytes. Store the key under AES-KWP with the passphrase wrapping key and the default RFC 5649 alternative initial value. A 32-byte input yields exactly 40 bytes. Release temporary key material after use. [Argon2id](https://www.rfc-editor.org/rfc/rfc9106.html) · [AES-KWP](https://www.rfc-editor.org/rfc/rfc5649.html)

Unlock requires successful key unwrap, manifest decryption, and validation of metadata and the manifest binding. An unwrapped key alone does not establish an unlocked state. Keep wrong credentials and unauthenticated changes to slot data indistinguishable at the user interface. For a passphrase change, wrap the existing vault generation key with a fresh salt and new passphrase key, then re-seal the unchanged manifest contents under the new slot context. Commit the new slot and manifest together. The record envelopes and active generation are unchanged by this operation.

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

In these arrays, `"LVLT"` is a text string and identifiers, generation, salt, wrapped key, digests, and record contents are byte strings. Other fields are unsigned integers. CBOR wrapper versions must be known before decoding the wrapper. Application record codec compatibility remains an independent layer.

Authenticate the manifest and enforce an exact match of its ordered set to the visible row set before normal use. A record must match its manifest digest and authenticate under its own role, identity, vault, generation, and version before conveying any plaintext to its caller. Missing, duplicate, swapped, or previously revised records fail these checks against the current manifest. A valid whole older snapshot can still be replayed. Standalone v1 does not assert freshness; anti-rollback across complete snapshots requires an independent trusted reference.

## Compatibility, corruption, and migration

Unknown application versions, profile tags, and unsupported encrypted wrapper versions return an incompatibility error. v1 has no pre-v1 reader and no downgrade path. A future migration must open the old vault with its explicit reader, authenticate every source object, create a separate staged destination using fresh keys and the new writer, verify all destination objects, and publish only after success. Preserve the original until the destination is verified and the caller approves a replacement. A failure or interruption must leave the original usable.

Distinguish structural corruption from unsupported format. Reject corrupted input before performing unbounded work. Do not overwrite, auto-repair, partially unlock, or export records from a vault whose integrity cannot be established. Keep the original and any required journal files for recovery. Authenticate complete backups before restore, following the [recovery package specification](RECOVERY_MODEL.md).

The [fixtures](../../crates/vault-format/tests/fixtures/) cover framing and schema compatibility, including an independently generated authenticated COSE vector with public test keys. The Rust codec reproduces that vector's contexts and encodings, and `vault-core` unlocks it end to end. The Python checker independently opens a Rust-written vault. Rust tests cover wrong credentials, altered slot and manifest data, malformed and non-canonical objects, alternate suites and tags, truncation, single-record rollback and substitution, cross-vault records, and manifest completeness. Interrupted SQLite writes, migration, and the authenticated age fixture remain open. v1 has no earlier format, so migration testing is limited to rejecting unknown versions.
