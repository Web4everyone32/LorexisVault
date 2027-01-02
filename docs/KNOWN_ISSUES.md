# Known issues and limits

LorexisVault is experimental and has had no external security audit. This page lists what does not work, what has not been tested and which limits are accepted for now. Report anything else in [GitHub Issues](https://github.com/Web4everyone32/LorexisVault/issues), or privately if it affects [security](../SECURITY.md).

## Security

| Area | Limit |
| --- | --- |
| Older copies of a vault | A complete older copy still unlocks, and LorexisVault cannot tell that it is old. Detecting this needs a trusted record outside the vault file. |
| Secrets in Python memory | Keys and decrypted records are overwritten after use, but copies can remain. Python and its libraries make immutable copies that cannot be wiped. Lock the vault when you do not need it, and close the application before you hibernate or hand over the computer. [ADR 0013](decisions/ADR-0013-python-and-qt.md#consequences) |
| Updates of the browser engine | Security fixes of Chromium arrive only with a new version of LorexisVault. The engine loads only the bundled interface and has no network access. |
| Secrets in the interface | Typed passphrases and revealed values become JavaScript strings, which cannot be wiped. [ADR 0011](decisions/ADR-0011-desktop-application.md) limits what crosses into the interface and for how long. |
| Clipboard | Checking and clearing are separate system calls, so text that another program copies between them is lost. A program that hangs while it owns a Wayland clipboard can delay an unlock. |
| Copy buffers during recovery | Streaming buffers are freed but not wiped. The records in them are still encrypted. |
| Fields given as arguments | Titles, `--username`, `--url` and `--tag` appear in the shell history and process lists. `lvault` never takes a secret this way. |
| File permissions on Windows | Vaults, backups and working files inherit the permissions of their folder. LorexisVault cannot set them. The storage library can detect when broad groups can read a file, but the application and `lvault` do not show this yet, so keep vaults in a private folder. |
| Visible metadata | The number of records, padded sizes and random identifiers can be read without the passphrase ([ADR 0007](decisions/ADR-0007-metadata-exposure.md)). |

## Files and storage

| Area | Limit |
| --- | --- |
| Loss of power | Commits are flushed strictly, but SQLite cannot flush folders on Windows. A real loss of power has not been tested. |
| File systems without hard links | Creating, backing up, exporting and restoring fall back to a copy that is not atomic. An interrupted copy leaves a file that LorexisVault refuses to open and that you must delete. This has not been tested on real FAT, exFAT or network volumes. |
| After a crash | Temporary files and folders can stay behind, named `.<name>.lvault-tmp-….tmp` and `.lvault-….lvtmp`. The libraries can list and remove them safely, but no command does so yet. |
| Read-only media | A recovery package on read-only media can be restored. `lvault verify-package` fails there, because it works next to the package. |
| Other programs | Code that opens a live vault file outside `lorexisvault.storage` can make SQLite lose its locks on Unix ([SQLite: how to corrupt](https://www.sqlite.org/howtocorrupt.html), section 2.2). |
| Schema changes | There is no migration to a later vault schema yet. |

## Desktop application and packages

| Area | Limit |
| --- | --- |
| Signing and updates | The packages are not signed, and the application does not update itself. |
| AppImage | There is none. |
| Size | The Linux packages contain the whole browser engine, so they are large. |
| Locking when minimized | Wayland does not report minimizing, so this setting has no effect there. The idle limit still locks the vault. |
| Screen readers | Automated accessibility rules pass, but nobody has tested with a screen reader. |
| Tests of the packages | The packaged application refuses automation. CI drives the same files with one more program that opens a test port, and checks the packaged one by an image of its window. |

## Command line tool

| Area | Limit |
| --- | --- |
| `LVAULT_VAULT` | Accepts relative paths and invisible characters, unlike the `vault` setting. |
| fish completions and Windows consoles | The completion syntax for fish and the interactive prompts in a Windows console have no automated test. |
| Passphrase generator | Not available, because no word list is included yet. |
| Import | There is no `import` command yet. |

## Agent authorization

No command or server uses this engine yet. These limits must be settled before one does.

| Area | Limit |
| --- | --- |
| Older state files | A valid older file is accepted. It revives spent uses, approvals and revoked grants until they expire. |
| Growth | The state is limited to 1 MiB. Revoked identities stay in it, and many agents with full approval queues could fill the space kept free, which denies them until approvals expire. |
| Key rotation | After a vault key is rotated, the state cannot be opened until `AdminStore::reseal` runs. No command calls it yet. |
