# Next tasks

1. Decide the age implementation in [pending authorization](AUTHORIZATION.md). If `age` 0.13.0 is approved, stage and review its exact graph, add a `vault-recovery` crate that runs `preflight_recovery_header` before the library, and decrypt the [synthetic package](../../crates/vault-format/tests/fixtures/v1-recovery-synthetic.age) as the cross-implementation check. Then test a wrong passphrase, corrupt and truncated packages, file limits, and staged restore.
2. Select and review a SQLite binding for Phase 5. Read and write the v1 rows in one transaction with the documented pragmas and defensive settings. Verify durable commit and failure atomicity for staged snapshots, interrupted writes, journal handling, and absence of plaintext markers in the database and sidecars.
3. Choose the interrupted-rotation and passphrase-change commit policy against the storage transaction. Then close the Phase 4 passphrase change and rotation items with durable tests.
4. Add protected passphrase input and confirmation to the CLI, and the first vault commands, using synthetic credentials.
5. Decide the hybrid protocol pairing for device pairing and recipient encryption. See [post-quantum candidates](../security/POST_QUANTUM.md). This is a design decision, not a local engineering task.
6. After the decisions in [pending authorization](AUTHORIZATION.md), run hosted CI and release rehearsal on Linux, Windows, and macOS and enable private vulnerability reporting. Repeat dependency checks for the changed lockfile.
