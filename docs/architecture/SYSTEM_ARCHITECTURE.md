# System architecture

LorexisVault is an offline-first password and secrets manager. Its first user is an individual or developer working on one trusted device. The desktop application is the main product ([ADR 0011](../decisions/ADR-0011-desktop-application.md), [ADR 0013](../decisions/ADR-0013-python-and-qt.md)), and `lvault` offers the same vaults on the command line.

## Components

Each box except the interface is a module of the Python package `lorexisvault`.

```mermaid
flowchart TD
    UI[React interface] -->|Listed commands| Shell[desktop, with Qt]
    Shell --> App[application]
    CLI[cli, lvault] --> Core[core]
    CLI --> Storage[storage]
    CLI --> Recovery[recovery]
    App --> Core
    App --> Storage
    App --> Recovery
    Core --> Crypto[crypto]
    Core --> Format[vault_format]
    Storage --> File[(Encrypted vault file)]
    Recovery --> Package[(Recovery package)]
```

- The interface shows data and sends commands. It holds no vault logic, and Python owns locking, dialogs, the clipboard and timers.
- `core` owns unlocking, records and key changes. It has no dependency on a user interface, SQLite, MCP, an LLM or a cloud service.
- `storage` receives ciphertext and a few approved public fields, and never a key.
- `authorization` decides what an AI agent may do. Nothing uses them yet. Agents will reach a vault only through the optional, deferred server in the [MCP architecture](MCP_ARCHITECTURE.md).

[Module boundaries](MODULE_BOUNDARIES.md) gives the responsibility of each module, [data flow](DATA_FLOW.md) follows a vault from unlocking to backup, and [security boundaries](../security/SECURITY_BOUNDARIES.md) says what may cross between them.

## Requirements

| Requirement | How it is checked |
| --- | --- |
| Use maintained cryptographic libraries. Version every stored format and reject unknown versions and algorithms. | Known-answer tests, malformed and altered input, and separate implementations in both directions |
| Create, unlock, change and lock a vault without a network connection or an account. | Integration tests of the command line tool, and an end-to-end test of the built application |
| Keep credentials and sensitive metadata out of plaintext files, arguments, diagnostics and test output. | Searches for synthetic markers in files, output and the page after locking |
| Back up and restore without a hosted service, and keep the current vault if either fails. | Restores to a new file, damaged packages, and processes stopped in the middle of a write |

## Lessons from other password managers

| Product | Local storage and sync | Format and recovery lesson |
| --- | --- | --- |
| KeePass | A local encrypted database covers credentials and metadata. Copies of the database can be kept separately for backup. | Publish compatibility rules for each file version. Test restoring a copied encrypted vault with its original credentials. [KeePass security](https://keepass.info/help/base/security.html) · [KeePass FAQ](https://keepass.info/help/kb/faq.html) · [KDBX format](https://keepass.info/help/kb/kdbx.html) |
| Bitwarden | Clients encrypt vault data around server-mediated sync. Exports can use the account encryption key or a separate password. | Separate sync availability from recovery. Document which key or passphrase is required to restore each export. [Bitwarden security whitepaper](https://bitwarden.com/help/bitwarden-security-white-paper/) · [Bitwarden export documentation](https://bitwarden.com/help/export-your-data/) |

LorexisVault therefore starts with a local vault. Any later sync will have its own client-side encryption boundary.

## Open design questions

- How a vault moves to a later schema version.
- Where to keep trusted state that can reveal an older copy of a vault.
- How an unlocked vault is shared with a separate MCP server process.
- Which container and signing context to use for [post-quantum signatures](../security/POST_QUANTUM.md).
