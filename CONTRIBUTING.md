# Contributing to LorexisVault

Thank you for helping. Every kind of contribution counts, and a first one is as welcome as the fiftieth.

| If you are | You could |
| --- | --- |
| New to open source | Fix something unclear in a guide, or pick a [good first issue](https://github.com/Web4everyone32/LorexisVault/labels/good%20first%20issue) |
| A user | Try the application on your system and report what you see, especially on Linux desktops |
| A Python developer | Work on the core in `lorexisvault/` or the `lvault` command line tool |
| A frontend developer | Improve the React interface in `apps/desktop/src`, and its accessibility |
| A writer | Make the guides shorter and clearer |
| A security researcher | Review the [threat model](docs/security/THREAT_MODEL.md) and the [vault format](docs/security/VAULT_FORMAT.md), and report weaknesses [privately](SECURITY.md) |

Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md). Report a suspected vulnerability privately, as the [security policy](SECURITY.md) describes, and never in a public issue.

**Use made-up data only.** Never put a real password, passphrase or vault file in an issue, a test, a log or a screenshot.

## Report a bug or propose a feature

Look at the [known issues](docs/KNOWN_ISSUES.md), the [roadmap](ROADMAP.md) and the [open issues](https://github.com/Web4everyone32/LorexisVault/issues) first. Then [open an issue](https://github.com/Web4everyone32/LorexisVault/issues/new/choose) with the form that fits: a bug, a feature, the documentation, an installation, performance or usability.

A useful bug report has the version, the system and the shortest steps that show the problem. A useful feature request starts with the problem, not with the solution.

Discuss a change to cryptography, the storage format, recovery or a permission boundary in an issue before you write it, so that compatibility and security can be considered early.

## Find something to work on

- [good first issue](https://github.com/Web4everyone32/LorexisVault/labels/good%20first%20issue): small and well described.
- [beginner-friendly](https://github.com/Web4everyone32/LorexisVault/labels/beginner-friendly): needs little knowledge of the project.
- [help wanted](https://github.com/Web4everyone32/LorexisVault/labels/help%20wanted): maintainers are looking for someone.

A list can be empty. You can then propose something in an issue. Leave a comment before you start on an issue, so that two people do not do the same work. Small fixes need no issue.

## Set up

The [development guide](docs/DEVELOPMENT.md) covers the tools, dependencies, build, tests and common problems. To find your way around the code, read the [architecture](docs/architecture/SYSTEM_ARCHITECTURE.md), the [module boundaries](docs/architecture/MODULE_BOUNDARIES.md) and the [design decisions](docs/decisions/README.md).

## Rules for changes

### Code

- Support Python 3.12 and later. Annotate every function; mypy runs in strict mode.
- Let Ruff format the code, and fix what it reports instead of silencing it.
- Import Qt only in `lorexisvault/desktop`. The core and `lvault` must work without it.
- Keep domain types independent of storage, user interface, network and cryptographic libraries. Keep the command line tool and the desktop shell thin.
- Return typed errors and handle partial failures, retries and concurrent writers where they occur.
- Do not break documented `lvault` output or exit codes without saying so in the changelog.
- Create a module only when it has a clear responsibility and a caller.
- Add a regression test when you change behavior or fix a bug.

### Security

- Keep plaintext secrets out of logs, error messages, command arguments, telemetry and persistent storage.
- Every feature that works offline must stay independent of the network.
- Use maintained implementations of published standards. Do not add custom cryptography.
- Do not lower production key derivation parameters, including in tests.
- Read the [threat model](docs/security/THREAT_MODEL.md), the [cryptography design](docs/security/CRYPTOGRAPHY.md) and the related decision records before you change a security boundary.
- Do not describe anything as audited or independently reviewed unless a published external review can be cited.

### Dependencies

Add a dependency only when it is clearly worth its cost. Review the exact version, source, license, advisories, transitive packages, compiled code, wheels and maintenance, and record the result in [dependencies](docs/DEPENDENCIES.md). Then run the [dependency checks](docs/DEVELOPMENT.md#dependency-checks).

### Documentation

Update the documentation in the same pull request as the behavior it describes. Add user-visible changes to the [changelog](CHANGELOG.md), and write a [decision record](docs/decisions/README.md) for a significant design choice. Tick a roadmap item only when it is implemented and tested.

The MCP server on the roadmap is a [deferred phase](docs/decisions/ADR-0012-optimized-mcp.md). Please do not open pull requests for it, or for macOS support, without agreeing on it in an issue first.

## Pull requests

1. Create a branch from `main` and keep the change to one topic.
2. Run the [checks](docs/DEVELOPMENT.md#test) that apply to what you changed.
3. Write commit messages in the imperative with a prefix: `feat:`, `fix:`, `test:`, `docs:`, `ci:`, `build:`, `chore:` or `security:`.
4. Open the pull request with the template. Say what changed and why, link the issue, and list the checks you ran and any you could not run.

CI runs formatting, linting, type checks, tests on Windows and Linux, the minimum Python version, the dependency checks, the package builds and the end-to-end test. A maintainer reviews and merges the pull request after the checks pass.

## Labels

Fixed rules set most labels. They look at the form and title of an issue, and at the changed files of a pull request. They run when you open or edit an issue, and about every half hour for open pull requests. You do not need to set any label yourself.

| Labels | Meaning | Set by |
| --- | --- | --- |
| `type:` | The kind of work, such as a bug or documentation | Rules, corrected by maintainers |
| `area:` | The part of the project | Rules, corrected by maintainers |
| `platform:` | The system on which it happens | Rules, corrected by maintainers |
| `status:` | Where the work stands. New issues start with `status: triage` | Maintainers, except `status: triage` |
| `priority:` | How soon it matters | Maintainers only |
| `security`, `privacy` | Public security and privacy work | Maintainers. `security: review-required` is also set for changes to sensitive code |
| `size:` | How large a pull request is | Rules |
| Community and future ideas | Invitations to help, and ideas for later | Maintainers |

The rules never set a priority, never close, approve or merge anything, and leave labels alone that a person added or removed. If a label is wrong, say so in a comment.

The size counts added and deleted lines, without lockfiles and generated files. A change of only binary files counts as XS.

| `size: XS` | `size: S` | `size: M` | `size: L` | `size: XL` |
| --- | --- | --- | --- | --- |
| Up to 10 | 11 to 50 | 51 to 200 | 201 to 500 | More than 500 |

Smaller pull requests are easier to review, but there is no limit.

**Priorities.** Maintainers look first at the risk of losing data and at security, then at how many people are affected and whether there is a workaround. A priority is not a promise of a date.

**Changing the labels.** The definitions are in [labels.yml](.github/labels.yml) and the rules in [rules.mjs](.github/scripts/rules.mjs). Test a change with `node --test .github/scripts/labels.test.mjs`.

## Releases

Maintainers follow the [release guide](docs/RELEASING.md) to publish a version.

## License

Contributions are licensed under the [Apache License 2.0](LICENSE), like the rest of the project.
