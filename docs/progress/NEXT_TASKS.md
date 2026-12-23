# Next tasks

1. Finish pull request 6: review fixes, green hosted checks including the end-to-end test, and the [release criteria](RELEASE_STATUS.md). Then dry-run the desktop release workflow from `main` and publish the experimental prerelease.
2. Add the `lvault agent` administrator commands over [`AdminStore`](../../crates/vault-agent-store/src/lib.rs): identities and their tokens, grants, approvals, `disable`, and clock reset. Reseal the state in every command that rotates the vault key, and remove expired records.
3. Decide how an unlocked session gives the server its keys (an open question in the [MCP architecture](../architecture/MCP_ARCHITECTURE.md)), then build `lvault-mcp` after extension review under the [SDK conditions](DEPENDENCY_REGISTER.md#mcp-sdk-review).
4. Write the MCP benchmark harness and scenarios. Make no performance claim before it has been run.
5. Report stale temporary files and work directories in `lvault doctor` and add a cleanup command.
6. Add `lvault import`, the one required command that is missing.
7. Share one no-replace publishing routine between storage and recovery, and let `verify-package` work on read-only media.
8. Specify schema migration and a trusted freshness mechanism. Do not claim rollback protection before the latter is implemented and verified.
9. Test installation on a clean Windows machine without a network and on real macOS and Linux desktops.

Waiting for the project owner: code-signing accounts for Windows and macOS, a signing key for updates, protection rules for `main` and release tags, and the EFF word list.
