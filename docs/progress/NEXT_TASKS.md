# Next tasks

1. Resolve the version-one vault framing decisions in [vault format](../security/VAULT_FORMAT.md). Specify canonical encodings, field and resource bounds, authenticated context, nonce continuity, key generation identifiers, and recovery framing. Review the result against storage transactions and keep synthetic compatibility fixtures with it.
2. Resolve audit tool coverage in the [dependency register](DEPENDENCY_REGISTER.md). If approved, audit the exact locked graph and check the cargo-deny policy. Enable Dependabot only after its hosted-service coverage limitation and the GitHub change are approved.
3. With remote authorization, enable and verify private vulnerability reporting and run the release rehearsal on GitHub's Linux, Windows, and macOS runners. Record runner names, results, and the tested commit. The repository must stay at the development version until release criteria are met.
4. After Phases 0 and 1 close, review maintained library versions for the symmetric cryptographic adapter, select a verifiable set, and integrate standard known-answer vectors and failure tests.
5. Choose a reviewed protocol and maintained implementation for the actual hybrid use case. Verify authentication, downgrade handling, and cross-implementation behavior. Then implement the key lifecycle and recovery design with stage-specific acceptance tests.
