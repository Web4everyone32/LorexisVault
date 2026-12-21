# Recovery model

An encrypted backup is a portable copy intended for restoration by its authorized holder. Keep local passphrase unlock, optional recovery protection, and future recipient-encrypted export as distinct workflows. Recovery must work offline for a complete supported backup with the required credential.

1. Select an export version and construct the authenticated export using the approved cipher suite and recovery mechanism. Write through an atomic replacement when supported by the destination filesystem.
2. Record only the metadata needed to identify the compatible reader, key, and format. Keep recovery material separate from the export and document how to store a separate copy.
3. At restore, bound untrusted input and authenticate the package before interpreting decrypted records. Stage output and check consistency before changing a live vault. Keep the current vault available until restoration succeeds.
4. Explain conflicts and format incompatibility before replacing any data. Report invalid or incomplete backups without exposing private values in errors.

Acceptance requires an offline restore on a separate installation, checks for incorrect credentials and altered files, a simulated interrupted restore, and migration from each supported format using synthetic fixtures. Resolve the package framing, recovery credential workflow, and recipient protocol before implementing the respective export commands.
