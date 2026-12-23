# Known issues

| Area | Status | Resolution evidence |
| --- | --- | --- |
| Durable vault storage | Resolved | [`vault-storage`](../../crates/vault-storage/src/lib.rs), tested on hosted Linux, Windows, and macOS runners in pull requests 1 and 2. |
| Recovery decryption | Resolved locally | [`vault-recovery`](../../crates/vault-recovery/src/package.rs) interoperates in both directions with the independent Python implementation. Export and restore orchestration remain. |
| Whole-snapshot replay | Accepted limitation | A complete older v1 snapshot still unlocks, as tested. Detection needs an independent trusted freshness reference. |
| Release rehearsal tooling | Resolved | The dry run supports Windows PowerShell 5.1 and PowerShell 7 and passed locally under 5.1. |
| Hybrid key establishment | Decided, not implemented | [ADR 0004](../decisions/ADR-0004-post-quantum-protocols.md) selects published protocols per use. Evidence rows in the ADR remain open. |
| Cargo advisory and policy tooling | Resolved | cargo-audit and cargo-deny run locally and in CI. [Dependency register](DEPENDENCY_REGISTER.md) |
| Dependabot | Resolved | [Configuration](../../.github/dependabot.yml) |
| Private vulnerability reports | Resolved | Enabled on 2026-12-22. [Security policy](../../SECURITY.md) |
| Hosted release dry run | Resolved | [Run 50931229239](https://github.com/Web4everyone32/LorexisVault/actions/runs/50931229239) passed on macOS, Ubuntu, and Windows under PowerShell 7 and 5.1 without publishing. |
| External security review | Pending | No independent external assessment has taken place. AI subagent reviews are recorded in [test evidence](TEST_EVIDENCE.md) and are not audits. Required before v1.0.0. |
| Durable agent authorization | Resolved locally | [`vault-agent-store`](../../crates/vault-agent-store/src/lib.rs) seals the state and shares it between processes ([ADR 0010](../decisions/ADR-0010-agent-state-store.md)). No server or command uses it yet. |
| Agent state replay | Accepted limitation | An older valid state file is accepted and revives spent uses, approvals, and revoked grants until they expire, as tested. Detection needs the same trusted freshness reference as the vault. |
| Agent state growth | Partly resolved | The state is limited to 1 MiB, with 256 KiB kept free for agents. `Policy::remove_ended_grants` makes room, but no command calls it yet, and revoked identities stay. Many agents with full approval queues could still fill the reserve, which denies them until approvals expire. |
| Vault commits and power loss | Resolved locally | Vault connections now use `synchronous = EXTRA` and `fullfsync`, as agent state does, so the directory is flushed after the journal is removed. SQLite cannot flush directories on Windows. Not tested with a real power loss. |
| Agent state after key rotation | Open | A rotated vault key no longer opens the agent state until `AdminStore::reseal` runs. The command that rotates a vault must call it once agents can be configured. |
| Lock loss on Unix when a vault is opened | Resolved locally | Reading a vault header through a separate handle could drop the process's own SQLite locks ([SQLite: how to corrupt](https://www.sqlite.org/howtocorrupt.html), section 2.2). `vault-storage` now reads headers only under an exclusive gate that every vault transaction holds shared, and never inside its own transaction. The original loss was never reproduced. Code outside `vault-storage` must not open a live vault file. |
| Hard-link publishing | Resolved locally | `create`, `backup_to`, export, and restore fall back to an exclusive-create copy after any hard-link failure. The copy writes the SQLite header last, so an interrupted copy leaves a file that open rejects (wrong format or truncated); it is still not atomic, because the standard library has no rename that refuses to replace, and the partial file must be removed by hand. Not tested on a real FAT, exFAT, or network volume. |
| Plaintext copy buffers in recovery | Accepted for now | Streaming buffers are freed, not explicitly zeroized. Records inside the snapshot stay COSE-encrypted. |
| Published but not flushed | Resolved locally | An error after publishing removes the published file if it is still the one this call created, and keeps it when another process holds it. The removal may not survive a crash after a failed directory flush; the file would then be a complete vault. The Unix path has not yet run in CI. |
| Read-only media | Partly resolved | Restore stages next to the destination, so a package on read-only media restores. `verify-package` still stages next to the package and fails there. Read-only enforcement was tested only on Unix (not yet run); Windows ignores the read-only attribute on directories. |
| Crash leftovers | Partly resolved | Storage temporaries (`.<name>.lvault-tmp-<pid>-<hex>-<n>.tmp`) and export and restore working directories (`.lvault-XXXXXXXX-XXXXXXXX-XXXXXXXX.lvtmp`) have fixed names. `VaultStore::stale_temporaries`, `remove_stale_temporary`, `find_work_dirs`, and `remove_work_dir` list and remove them explicitly, refusing links, junctions, unknown files, and files in use. No CLI command calls them yet. Leftovers named by earlier builds are not recognised. |
| Windows file permissions | Verified, not enforced | Vaults, backups, and staging files carry exactly the directory's inherited ACL (tested against a control file); in a directory restricted to the user, the vault is private. Storage cannot set ACLs without unsafe code. `broad_access_warning` reports read access for Everyone, Users, Authenticated Users, Guests, Anonymous Logon, and Interactive, and is advisory only. |
| Restored record identifiers | Resolved | Restore assigns every record a fresh random identifier that no source record has. Record count, envelope lengths, and decrypted contents still correspond. |
| CLI exit codes for malformed passphrases | Resolved | Malformed new or recovery passphrases and mismatched confirmations exit 2; wrong credentials exit 3. |
| Extra standard input | Resolved | Unread non-empty `--passphrase-stdin` lines exit 2 before any change or output. |
| Unverified backup left behind | Resolved | `backup` removes a copy it created that fails verification. Tested at unit level only. |
| Non-secret fields in arguments | Accepted | Titles, `--username`, `--url`, and `--tag` come from arguments and appear in shell history and process lists; secrets never do. |
| Duplicated publish logic | Open | The no-replace publish code exists in both `vault-storage` and `vault-recovery`; storage should expose one function. |
| Passphrase wordlist | Blocked on maintainer | The generator is implemented against a wordlist parameter. Shipping the EFF large wordlist (CC BY 3.0 US) needs maintainer approval. |
| Secrets in the webview | Accepted | Typed passphrases and revealed values become JavaScript strings that cannot be wiped. [ADR 0011](../decisions/ADR-0011-desktop-application.md) limits what crosses and for how long. |
| `LVAULT_VAULT` validation | Open | Unlike the config `vault` key, it accepts relative paths and invisible characters; printed paths are escaped. |
| fish completions and Windows terminal prompts | NOT RUN | CI has no fish, and no test drives a Windows console. Neither is verified. |
| Clipboard clearing | Accepted | Checking and clearing are separate system calls, so text that another program copies between them is lost. A program that hangs while it owns a Wayland clipboard can delay the answer to an unlock. |
| Lock when minimized on Wayland | Accepted | The protocol does not report minimizing. The settings say so; the idle limit still locks. |
| Dark text at the start on macOS 15 | Accepted | When the dark theme is chosen and the system is light, inherited text keeps the light theme's color for a moment after starting. It was right in pictures taken about three seconds later, and after every later theme change: [run 51242911023](https://github.com/Web4everyone32/LorexisVault/actions/runs/51242911023). The image check of the release workflow fails if such text stays. |
| AppImage | Withheld | The license notices of some system libraries in it are missing. [Release preparation](../RELEASING.md#what-the-evidence-covers) says what is needed. |
| Rust standard library notices | Open | The notices give its MIT license and refer to `COPYRIGHT-library.html` of the Rust distribution, which is not included. |
| Automated tests of the packaged Linux application | Accepted | Its private page context refuses automation. CI drives a separate build with that context off, and checks the packaged one by its window image. |

See [authorization](AUTHORIZATION.md) for the standing maintainer decision.
