# Security policy

LorexisVault is experimental. It has had no external security audit, and no version is supported for production use. Do not store real credentials in it yet. The [threat model](docs/security/THREAT_MODEL.md) and the [known issues](docs/KNOWN_ISSUES.md) describe what it protects and where its limits are.

Prereleases of the desktop application (`v0.1.0-alpha.N`) are published for testing. Only the newest one receives fixes, as a new version. There are no automatic updates, so watch the [releases page](https://github.com/Web4everyone32/LorexisVault/releases). The packages are not signed; [download and install](docs/DESKTOP_DOWNLOAD.md#check-the-file) explains how to check them.

## Report a vulnerability

Report vulnerabilities through [GitHub private vulnerability reporting](https://github.com/Web4everyone32/LorexisVault/security/advisories/new). Keep suspected vulnerabilities out of public issues, pull requests, and discussions.

Include the affected version or commit, impact, and enough information for maintainers to investigate using synthetic data. Keep credentials, vault files, and personal data out of the report. Coordinate disclosure with maintainers in the private advisory.
