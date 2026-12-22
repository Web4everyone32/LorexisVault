# Authorization

On 2026-12-22 the maintainer granted standing authorization for project development: pushing verified work, opening, reviewing, and merging pull requests, running and configuring workflows, Dependabot and dependency auditing, private vulnerability reporting, tags, prereleases and releases, and publishing verified packages and container images whose documented acceptance criteria are met. The same decision removed SkillSpector from this project's process.

Still excluded: force-pushing or rewriting published history, deleting releases or packages without explicit approval, exposing credentials, disabling branch protection, incurring charges, accepting legal agreements, publishing under other accounts or namespaces, and claiming an external audit without evidence.

| Action | State | Evidence |
| --- | --- | --- |
| Private vulnerability reporting | Enabled 2026-12-22 | `GET /repos/Web4everyone32/LorexisVault/private-vulnerability-reporting` returned `{"enabled":true}` |
| Dependabot | Configured | [.github/dependabot.yml](../../.github/dependabot.yml), weekly Cargo and GitHub Actions updates |
| cargo-audit and cargo-deny | Installed and in CI | cargo-audit 0.23.0 and cargo-deny 0.22.3 from crates.io with `--locked`; see the [dependency register](DEPENDENCY_REGISTER.md) |
| Hosted CI | Running | [Pull request 1](https://github.com/Web4everyone32/LorexisVault/pull/1) |
| Package and release publication | Not started | No milestone acceptance criteria are met yet; see [release status](RELEASE_STATUS.md) |
