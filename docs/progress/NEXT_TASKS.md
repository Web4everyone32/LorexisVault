# Next tasks

1. Finish pull request 6: review fixes, green hosted checks including the end-to-end test, and the [release criteria](RELEASE_STATUS.md). Then dry-run the desktop release workflow from `main` and publish the experimental prerelease.
2. Add the `lvault agent` administrator commands over [`AdminStore`](../../crates/vault-agent-store/src/lib.rs): identities and their tokens, grants, approvals, `disable`, and clock reset. Reseal the state in every command that rotates the vault key, and remove expired records.
3. Report stale temporary files and work directories in `lvault doctor` and add a cleanup command.
4. Add `lvault import`, the one required command that is missing.
5. Share one no-replace publishing routine between storage and recovery, and let `verify-package` work on read-only media.
6. Specify schema migration and a trusted freshness mechanism. Do not claim rollback protection before the latter is implemented and verified.
7. Test installation on a clean Windows machine without a network and on real Linux desktops.

Waiting for the project owner: a code-signing certificate for Windows, a signing key for updates, protection rules for `main` and release tags, and the EFF word list.

The MCP server is a later phase and not a current task ([ADR 0012](../decisions/ADR-0012-optimized-mcp.md)).
