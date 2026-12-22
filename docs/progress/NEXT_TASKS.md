# Next tasks

1. Merge [pull request 1](https://github.com/Web4everyone32/LorexisVault/pull/1) once hosted CI passes on Linux, Windows, and macOS, then dispatch the release dry run workflow on `main`.
2. Implement export and restore in `vault-recovery`: storage backup, unlock and `verify_all`, age encryption, and no-overwrite publishing; restore through preflight, decryption into a staging file, untrusted open, unlock, verification, `rekey_into_new_vault`, and creation of a new destination.
3. Add a publishing fallback for file systems without hard links (exclusive create of the final path, then copy and fsync) and test it.
4. Add protected passphrase input and the first CLI vault commands (`init`, `unlock` checks, `add`, `get`, `list`, `remove`, `change-password`, `rotate-key`, `backup`, `restore`, `export`) with integration tests and synthetic credentials.
5. Specify a trusted freshness mechanism for rollback detection before claiming rollback protection.
6. Decide per-entry keys, sensitive metadata encryption, and schema migration paths for Phase 4 and 5 remaining items.
7. Run an independent review of storage, recovery, and the CLI vault commands and reverify each correction.
