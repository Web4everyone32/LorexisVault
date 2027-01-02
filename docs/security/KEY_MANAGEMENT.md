# Key management

| Material | Creation and use | Rotation and disposal |
| --- | --- | --- |
| Master passphrase | Read locally with protected input and derive a wrapping key using Argon2id. | Re-authenticate for a change and atomically replace the slot and the manifest bound to it. Release passphrase and temporary key buffers as soon as practical. |
| Vault key | Obtain a fresh random key from the OS. Keep a wrapped copy in the vault and retain the plaintext key only during an unlocked session. | Introduce a new generation when rotating. Preserve old generations only for the duration required by migration. Renew secrets and keys as appropriate after compromise. |
| Record key | Use purpose-specific keys scoped to the vault and record design. Persist only context and the wrapped key where needed. | Define what changes on overwrite, deletion, and migration before allocating persistent keys. |
| Agent state key | Derive from the vault key with HKDF-SHA-256 under a purpose label, the vault identifier, and the key generation. It seals only the agent state file and is available only while the vault is unlocked. | It changes with vault key rotation: commit the vault, then reseal the state. State that was not resealed no longer opens and denies every agent. |
| Device key | Generate per-device key material by purpose and verify the associated identity before authorization. | Revoke future authorization and rotate affected shared keys where applicable. Copies acquired before revocation remain outside local control. |
| Recovery key | Generate separate high-entropy recovery material through the approved recovery mechanism. | Replacing the recovery credential updates recovery protection for future exports. Treat already distributed recovery copies separately. |

Lock and failed unlock must discard owned temporary and session material. The owned buffers are overwritten, but copies that Python or a library made can stay in memory. Treat erasure guarantees for process memory, OS memory, SSD blocks, old backups, and synced snapshots separately. Hardware-backed storage is a future adapter with an explicit per-platform fallback policy. A provider failure must be surfaced to the user.

Use generation-aware metadata and test interrupted rotation, restore with older key material, and rejection of revoked authorization in the scope where revocation is supported.

## Transition requirements

| Transition | Preconditions and commit behavior |
| --- | --- |
| Unlock | Bound untrusted metadata before any derivation. Verify the unlock and authenticated vault context before creating an unlocked handle. Discard temporary keys on failure. |
| Passphrase change | Require an authenticated unlocked handle and confirmation of the new passphrase. Re-encrypt the manifest with the new slot context and an independently generated content key and IV. Commit the manifest and slot together. A failed commit leaves the prior slot and manifest usable. |
| Vault key rotation | Generate fresh key material and a checked successor generation. Commit only against the expected vault identity and source generation. A losing writer or failed transaction discards its candidate. Select a documented recovery policy for each interrupted migration state before enabling writes. |
| Recovery into a writable vault | Stage and authenticate the backup before any replace operation. Treat the restored snapshot as potentially old. Establish fresh encryption state before the first new write and avoid resuming a nonce sequence from an older snapshot. |
| Lock, revoke, or close | End applicable authorization promptly. Release locally owned secret buffers. Where a device or recipient could already have copied material, rotate or replace the secrets needed by the remaining trusted parties. |

Keep signing, recipient encryption, wrapping, and record-encryption key uses separate. A generation orders keys within one vault lineage. Authenticate the vault identity and generation in the storage context, and use a separate trusted freshness reference when rollback detection is required.
