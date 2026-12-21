# Key management

| Material | Creation and use | Rotation and disposal |
| --- | --- | --- |
| Master passphrase | Read locally with protected input and derive a wrapping key using Argon2id. | Re-authenticate for a change and replace the wrap under fresh derivation parameters in one transaction. Release passphrase and temporary key buffers as soon as practical. |
| Vault key | Obtain a fresh random key from the OS. Keep a wrapped copy in the vault and retain the plaintext key only during an unlocked session. | Introduce a new generation when rotating. Preserve old generations only for the duration required by migration. Renew secrets and keys as appropriate after compromise. |
| Record key | Use purpose-specific keys scoped to the vault and record design. Persist only context and the wrapped key where needed. | Define what changes on overwrite, deletion, and migration before allocating persistent keys. |
| Device key | Generate per-device key material by purpose and verify the associated identity before authorization. | Revoke future authorization and rotate affected shared keys where applicable. Copies acquired before revocation remain outside local control. |
| Recovery key | Generate separate high-entropy recovery material through the approved recovery mechanism. | Replacing the recovery credential updates recovery protection for future exports. Treat already distributed recovery copies separately. |

Lock and failed unlock must discard owned temporary and session material. Treat erasure guarantees for OS memory, SSD blocks, old backups, and synced snapshots separately. Hardware-backed storage is a future adapter with an explicit per-platform fallback policy. A provider failure must be surfaced to the user.

Use generation-aware metadata and test interrupted rotation, restore with older key material, and rejection of revoked authorization in the scope where revocation is supported.
