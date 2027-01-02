# Threat model

Scope covers the offline desktop application, the `lvault` command line tool, and their vaults, backups and recovery packages. Future device pairing, sync and sharing are included only where they constrain the current design. No external security audit has taken place.

| Asset | Security objective |
| --- | --- |
| Passphrase, vault key, recovery keys | Restrict access to the authorized local process and intended recovery holder. |
| Stored credentials and sensitive metadata | Keep contents confidential and authenticate each record and its context. |
| Vault configuration and key metadata | Authenticate security-relevant parameters and keep untrusted resource requests bounded. |
| Local data and backups | Preserve a recoverable copy through interrupted or failed writes. |

| Threat | Control and verification |
| --- | --- |
| Theft of an encrypted vault or backup | Protect independent vault keys with a passphrase-derived key or authorized recovery path. Verify with standard vectors and export and restore tests. Offline guessing remains possible, so document the importance of passphrase strength. |
| Modified, truncated, or substituted storage | Authenticate ciphertext and bind it to vault, object, version, and intended purpose. Test cross-record and cross-vault substitution, altered headers, and truncated inputs. |
| Untrusted or hostile file inputs | Reject unsupported versions and invalid lengths before allocation or derivation. Test oversized headers, resource requests, and malformed units. |
| Crashes or concurrent writers | Use atomic storage transactions and a nonce design that accounts for failed writes and concurrent updates. Tests cover crash recovery and concurrent writers. |
| Accidental disclosure through diagnostics or OS facilities | Keep secrets out of arguments and logs, redact errors and debug output, shorten plaintext lifetimes, and test entry points using synthetic data. |
| An AI agent, its generated code, or injected instructions through the optional MCP server | The server returns no secrets to the agent, authorizes every call independently of the client and its permission mode, requires out-of-band human approval bound to the exact operation, limits concurrency, rate, time, and result size, and never runs generated code. See [agent authorization](AGENT_AUTHORIZATION.md). Not implemented yet. |
| Script injection into the desktop interface | Bundled content only, a strict content security policy, a browser engine with its sandbox and without network access, a fixed list of commands, and no command that returns more than one secret or accepts a path. An injected script in an unlocked session could still request fields one by one. |
| Clipboard and screen capture by other local programs | Timed clipboard clearing, history exclusion where supported, masking by default, and optional exclusion of the window from capture. Other programs of the same user can still read the clipboard before it is cleared. |
| A flaw in the bundled browser engine | The engine loads only the bundled interface, so an attacker has no direct way to give it content. Text from a vault or a restored file is shown as text, never as HTML. Fixes need a new version of the application. |
| Secrets left in memory | Owned buffers are overwritten after use, but copies can remain until the application closes. Locking limits how long secrets are needed. Not a protection against a program that can read the memory of the process. |
| A compromised dependency or distribution channel | Review pinned direct and transitive packages, and install them only with matching hashes. Verify release provenance and signatures before trusting updates. |

Trust assumes an uncompromised OS, random source, application build, and authorized device while processing plaintext. Malware or a privileged user on that device can defeat local protections. Encryption provides no guarantee of freshness for a restored standalone snapshot without a separate trusted freshness reference. Availability after loss of all usable credentials or all copies depends on the user's recovery material and backups.

See [security boundaries](SECURITY_BOUNDARIES.md), [key management](KEY_MANAGEMENT.md), and [recovery](RECOVERY_MODEL.md).
