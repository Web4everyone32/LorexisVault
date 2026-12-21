# Recovery package v1

Use binary [age v1](https://age-encryption.org/v1) with one standard scrypt passphrase recipient. The only payload is one standalone [v1 SQLite snapshot](VAULT_FORMAT.md). This profile excludes ASCII armor, compression, plugin recipients, extra payloads, and SQLite sidecars. The age layer uses its standard scrypt and ChaCha20-Poly1305. The vault retains its independent Argon2id unlock slot and COSE objects.

Use a separate high-entropy recovery passphrase for age. Keep it separate from the package. Restore also requires the vault passphrase in use when the snapshot was created. Previously distributed copies retain their original credentials.

## Export

1. Create a consistent snapshot using SQLite's backup API and close it. Normalize it to DELETE journal mode. Validate the standalone database and authenticate its manifest and records. [SQLite Backup API](https://www.sqlite.org/backup.html)
2. Use a maintained age implementation with binary v1 output, one scrypt stanza, a fresh library-generated salt, work factor `log2(N) = 18`, and exact recovery passphrase bytes in UTF-8 without normalization (1–1024 bytes).
3. Bound the header through its authenticator and newline to 4096 bytes, the encrypted file to 1 GiB plus 1 MiB, and plaintext to 1 GiB. Use restricted staging, flush completed output before atomic publication where supported, and preserve existing backups on failure.

## Restore

1. Check the stable file length and binary marker before expensive parsing. Require the scrypt parameters and stanza layout of the export profile with a library-supported pre-derivation work factor limit. Bound the header input to 4096 bytes. Reject unexpected recipients, malformed headers, unknown versions, and unsupported costs.
2. Decrypt into restricted staging with a 1 GiB plaintext cap. Verify the age header and stream through the authenticated terminal chunk and EOF before SQLite opens the staged bytes. Any authentication error invalidates and discards all staged output. Preserve the source package.
3. Verify the exact inner schema, page integrity, metadata, manifest, and complete record set. Authenticate all inner data before accepting restore. A valid outer envelope alone cannot establish vault integrity.
4. Restore to a separate destination by default. Before enabling writes, mint a fresh vault identifier and key, re-encrypt all objects in the new context, and rebuild the unlock slot with fresh salt. Verify the new vault before publishing. Replacing a live vault requires separate approval and a preserved original. A failed or interrupted restore leaves the original intact.

The package supports offline restoration with both passphrases. A valid package represents a point-in-time snapshot. Recipient-encrypted sharing and independent freshness evidence require separate profiles. Before shipping the v1 implementation, verify independent age interoperability, wrong credentials, corrupt and truncated packages, file limits, and interrupted restore using synthetic data. The format crate checks the public marker and coarse size bound. `preflight_recovery_header` checks the exact header layout before any derivation: one canonical scrypt stanza with work factor 18, one 32-byte body line, a canonical MAC line within 4096 bytes, a minimum payload, and the 1 GiB plaintext bound implied by the file length. The [synthetic package](../../crates/vault-format/tests/fixtures/v1-recovery-synthetic.age) is written from the age specification with Python cryptography and wraps the structural SQLite fixture. Its generator authenticates it and rejects a wrong passphrase, altered header, MAC, payload, and truncation. Decryption in Rust awaits the age implementation decision, so no second age implementation has verified the package yet.
