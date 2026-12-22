# Next tasks

1. Design and verify durable authorization state with authenticated storage, atomic decisions and updates, and cross-process concurrency and interruption. See the [agent authorization spec](../security/AGENT_AUTHORIZATION.md).
2. Build the `lvault-mcp` server after extension review under the [SDK conditions](DEPENDENCY_REGISTER.md#mcp-sdk-review), and the `lvault agent` administrator commands.
3. Write the MCP benchmark harness and scenarios. Make no performance claim before it has been run.
4. Report stale temporary files and work directories in `lvault doctor` and add a cleanup command.
5. Add `lvault import`, the one required command that is missing.
6. Share one no-replace publishing routine between storage and recovery, and let `verify-package` work on read-only media.
7. Specify schema migration and a trusted freshness mechanism. Do not claim rollback protection before the latter is implemented and verified.
8. Add the release workflow with attestations.

Waiting for the project owner: the desktop framework decision ([ADR 0008](../decisions/ADR-0008-desktop-framework.md)), the EFF word list, and code-signing accounts.
