# Next tasks

1. Stop reading vault headers through a second file handle while SQLite holds a lock. Decide on `synchronous = EXTRA` for vault files in the same change. See "Lock loss on Unix" and "Vault commits and power loss" in [known issues](KNOWN_ISSUES.md).
2. Add the `lvault agent` administrator commands over [`AdminStore`](../../crates/vault-agent-store/src/lib.rs): identities and their tokens, grants, approvals, `disable`, and clock reset. Reseal the state in every command that rotates the vault key, and remove expired records.
3. Decide how an unlocked session gives the server its keys (an open question in the [MCP architecture](../architecture/MCP_ARCHITECTURE.md)), then build `lvault-mcp` after extension review under the [SDK conditions](DEPENDENCY_REGISTER.md#mcp-sdk-review).
4. Write the MCP benchmark harness and scenarios. Make no performance claim before it has been run.
5. Report stale temporary files and work directories in `lvault doctor` and add a cleanup command.
6. Add `lvault import`, the one required command that is missing.
7. Share one no-replace publishing routine between storage and recovery, and let `verify-package` work on read-only media.
8. Specify schema migration and a trusted freshness mechanism. Do not claim rollback protection before the latter is implemented and verified.
9. Add the release workflow with attestations.

Waiting for the project owner: the desktop framework decision ([ADR 0008](../decisions/ADR-0008-desktop-framework.md)), the EFF word list, and code-signing accounts.
