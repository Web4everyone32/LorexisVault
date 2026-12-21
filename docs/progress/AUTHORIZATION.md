# Pending authorization

Local Rust builds, fixture tests, dependency evidence reviews, and archive rehearsals can proceed while these decisions remain open.

| Action | Required authorization | Verification after approval |
| --- | --- | --- |
| Hosted CI and release rehearsal | Push the reviewed commit and dispatch the read-only GitHub Actions workflow. The workflow must first be present on the default branch. | Check the run's commit, platform triples, jobs, and archive checksum output. [Hosted rehearsal procedure](../RELEASING.md#hosted-rehearsal) |
| Private vulnerability reporting | Enable the GitHub repository setting. | Confirm the setting and availability of the private submission form. The last verified setting was disabled. [Security policy](../../SECURITY.md) |
| cargo-audit and cargo-deny | Decide how to handle incomplete SkillSpector coverage of each exact Cargo tool bundle and its dependencies before activation. | Record the approved coverage, tool versions, advisory database, configuration, and results. [Dependency register](DEPENDENCY_REGISTER.md) |
| age implementation | Approve or reject `age` 0.13.0 with its 146 registry packages, 116 of them new to the lockfile, an older `age` release, or another approach for the recovery package. | Stage and review the exact graph, record it in the dependency register, and decrypt the independent synthetic package. [Review notes](DEPENDENCY_REGISTER.md#age-implementation-review-pending) |
| Dependabot | Decide how to handle coverage of the hosted service and approve enabling its repository configuration. | Verify the service configuration and review the update workflow. [Configuration draft](../examples/dependabot.yml) |

Package and release publication require separate authorization and milestone acceptance.
