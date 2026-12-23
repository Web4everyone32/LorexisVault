# Vault data flow

This page follows vault data through the application. The [cryptography design](../security/CRYPTOGRAPHY.md) and the [vault format](../security/VAULT_FORMAT.md) define the exact algorithms, parameters, encodings and compatibility rules.

```mermaid
flowchart LR
    User[Local user] --> Client[Desktop application or lvault]
    Client --> Core[Vault core and unlocked state]
    Core --> KeyOps[Key management and cryptography]
    Core -->|Ciphertext and structural metadata| Disk[Local vault storage]
    Disk -->|Untrusted encoded records| Core
    Disk -->|Consistent encrypted snapshot| Backup[Backup destination]
```

1. **Open and unlock.** Read the format header as untrusted input and validate its version, sizes, and resource bounds before expensive operations. Receive the passphrase through a protected input path. Establish an unlocked state only after cryptographic authentication succeeds.
2. **Read.** Load encoded records and verify integrity before decoding or releasing plaintext. Return only data the caller requested and is allowed to receive. Keep diagnostics free of secret values.
3. **Write.** Prepare and authenticate encrypted records in memory. Submit only ciphertext and approved structural fields to storage. Commit dependent updates together and report success after the storage transaction commits.
4. **Lock.** End access through the unlocked state, release owned sensitive buffers and keep persistent state encrypted.
5. **Back up and restore.** Capture a consistent encrypted snapshot. Restore through a staged destination with format and integrity checks before any replacement of user data. Preserve the original vault if restore fails.

Unlocked data exists in the client process during an approved operation. Local storage, sidecar files, backups, and later sync infrastructure are outside that plaintext boundary. Even encrypted files may disclose size, modification timing, and other structural metadata. Track the allowed fields in the storage and format specifications.
