# Architecture decision records

A decision record explains one significant design choice: the context, the decision and its consequences. Records describe the project at the time they were written. When a decision changes, add a new record and mark the old one as superseded.

| Record | Decision | Status |
| --- | --- | --- |
| [0001](ADR-0001-rust-workspace.md) | One Rust workspace with shared metadata, a committed lockfile and no unsafe project code | Accepted |
| [0002](ADR-0002-cryptographic-libraries.md) | RustCrypto libraries for symmetric cryptography and `coset` for COSE structures | Accepted |
| [0003](ADR-0003-local-storage.md) | SQLite as the container for separately encrypted records | Accepted |
| [0004](ADR-0004-post-quantum-protocols.md) | Published post-quantum protocols for each use, and no custom hybrids | Accepted, not implemented |
| [0005](ADR-0005-recovery-library.md) | The `age` library for recovery packages | Accepted |
| [0006](ADR-0006-sqlite-binding.md) | `rusqlite` with bundled SQLite | Accepted |
| [0007](ADR-0007-metadata-exposure.md) | What a vault file reveals without its passphrase | Accepted |
| [0008](ADR-0008-desktop-framework.md) | Comparison of desktop toolkits, with egui proposed | Superseded by 0011 |
| [0009](ADR-0009-mcp-and-code-mode.md) | MCP security rules, and compatibility with Code Mode | Superseded by 0012, except its security rules |
| [0010](ADR-0010-agent-state-store.md) | Agent authorization state in its own sealed file | Accepted |
| [0011](ADR-0011-desktop-application.md) | A desktop-first product on Tauri 2 and React | Accepted |
| [0012](ADR-0012-optimized-mcp.md) | Optimized MCP with dynamic tool discovery | Accepted, deferred |

To add a record, take the next number and use the sections **Status**, **Context**, **Decision** and **Consequences**.
