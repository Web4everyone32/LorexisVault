# Security boundaries

| Boundary | Data allowed to cross | Requirements |
| --- | --- | --- |
| Local caller to vault core | Explicit commands, authorization state, and protected passphrase input | Reject operations requiring an unlocked vault when locked. Use protected terminal input for passphrases and keep sensitive data out of arguments and diagnostics. |
| Desktop interface (webview) to the Rust application | Declared commands only. Passphrases and edited values inward; summaries, and single revealed fields on explicit request, outward | Treat the interface as less trusted than Rust. Authorize each command per window, allow no remote content, supply no file paths from the interface, and lock from Rust. Values that reach JavaScript cannot be wiped. [ADR 0011](../decisions/ADR-0011-desktop-application.md) |
| Vault core to cryptographic libraries | Minimal typed byte views and explicit operation context | Keep algorithm objects behind the adapter. Propagate failures and make plaintext available only after authentication. |
| Vault core to filesystem or storage backend | Ciphertext, authenticated context, bounded public framing, and nonsecret operational data | Treat storage input as untrusted and authenticate before use. Keep atomic commits, restrictive local permissions, and transport of secrets in memory within the client boundary. |
| Client to backup destination | Encrypted backup plus necessary public version and recipient metadata | Verify integrity and access controls before restore. Treat storage services as untrusted for confidentiality and integrity. |
| MCP client to the optional `lvault-mcp` server (deferred) | Validated tool calls from one authenticated agent identity; minimum non-secret results | Treat the client, the model, and any code it runs as untrusted. Authorize each call, never return secrets, take approvals only through LorexisVault, and bound resource use. [ADR 0012](../decisions/ADR-0012-optimized-mcp.md) |
| Authorized device to network or future peer | Authorized protocol messages and encrypted data | Identify and authenticate the peer before key sharing. Record metadata the service observes. Maintain client ownership of decryption keys. |

The CLI, vault core, and cryptographic adapter share a process trust boundary. Rust module visibility and ownership reduce accidental exposure but do not isolate components from a process compromise. Logging, crash reporting, clipboard handling, and subprocess launches require explicit review whenever a command that outputs plaintext is added or changed.
