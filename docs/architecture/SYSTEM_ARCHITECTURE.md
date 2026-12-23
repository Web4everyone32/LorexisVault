# System architecture and product requirements

## Scope

LorexisVault is an offline-first password and secrets manager. The first user is an individual or developer working on one trusted device. The CLI is the first client. Teams, remote synchronization, mobile and desktop clients, browser extensions, and agent-mediated access belong to later [roadmap milestones](../../ROADMAP.md).

The existing CLI provides help and version output. The following requirements describe the planned foundation and offline vault.

| Milestone | Requirement | Acceptance evidence |
| --- | --- | --- |
| v0.0.1 | Implement cryptographic operations through maintained libraries and scope key material to the operation that needs it. Version persisted formats and reject unsupported suites explicitly. | Known-answer tests for the supported library operations, malformed input and tamper rejection, and functional interoperability evidence for any claimed protocol. |
| v0.0.1 | Document the format, attacker assumptions, supported key lifecycle, and recovery limits before a build handles user data. | Reviewed specifications with evidence linked to each accepted roadmap item. |
| v0.0.2 | Create, unlock, manage, and lock a local vault without a network connection or account. | Create and reopen a synthetic vault, exercise credential operations, and test wrong-passphrase and locked-state behavior on supported systems. |
| v0.0.2 | Keep credentials and sensitive metadata out of persistent plaintext, command-line arguments, diagnostics, and test artifacts. | Inspect database, sidecars, and command outputs using synthetic plaintext markers. Test error paths as well as successful operations. |
| v0.0.2 | Back up and restore encrypted data without depending on a hosted service. Preserve the current vault if validation or restore fails. | Restore a synthetic backup into a separate destination, reject corrupted input, and verify that an interrupted operation preserves the last committed state. |

## Components

The CLI handles argument parsing, protected input when implemented, and user-facing output. The core library owns vault operations and state transitions. Dedicated libraries will implement cryptographic adapters, key lifecycle, and persistence when those responsibilities land. The storage boundary accepts ciphertext and approved public metadata. Recovery and sync will use explicit operations on encrypted artifacts. See [crate boundaries](CRATE_BOUNDARIES.md) and [data flow](DATA_FLOW.md). AI agents reach the vault only through the optional, separate and deferred MCP server described in the [MCP architecture](MCP_ARCHITECTURE.md); the vault core has no MCP, LLM, or cloud dependency.

## Existing password managers

| Product | Local storage and sync | Format and recovery lesson |
| --- | --- | --- |
| KeePass | A local encrypted database covers credentials and metadata. Copies of the database can be kept separately for backup. | Publish compatibility rules for each file version. Test restoring a copied encrypted vault with its original credentials. [KeePass security](https://keepass.info/help/base/security.html) · [KeePass FAQ](https://keepass.info/help/kb/faq.html) · [KDBX format](https://keepass.info/help/kb/kdbx.html) |
| Bitwarden | Clients encrypt vault data around server-mediated sync. Exports can use the account encryption key or a separate password. | Separate sync availability from recovery. Document which key or passphrase is required to restore each export. [Bitwarden security whitepaper](https://bitwarden.com/help/bitwarden-security-white-paper/) · [Bitwarden export documentation](https://bitwarden.com/help/export-your-data/) |

LorexisVault adopts a local vault as the first product target. Future sync follows a separate client-side encryption boundary. The file format and backup documentation must identify which metadata is encrypted, which versions can open each artifact, and which credentials a restore requires.

## Open design decisions

The supported key lifecycle and recovery mechanism, precise envelope encoding, algorithm suite selection, and test vectors belong in the security specifications. Persistent storage begins after the foundation. Treat downstream support and compatibility as unverified until representative implementations and fixtures exist.
