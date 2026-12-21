# LorexisVault roadmap

LorexisVault is being developed in stages. A milestone is complete when its implementation and acceptance criteria are documented and verified. Review the security design before implementing features that handle real secrets.

| Milestone | Planned scope |
| --- | --- |
| Repository foundation | Rust workspace, contributor documentation, CI, and private vulnerability reporting |
| v0.0.1 | Threat model, vault format, cryptographic architecture, and key management |
| v0.0.2 | Encrypted local storage, vault operations, authentication, and CLI |
| v0.1.0 | Desktop MVP, backup and recovery, import, and browser integration |
| v0.2.0 | Advanced authentication and security hardening |
| v0.3.0 | Synchronization, device management, sharing, and mobile apps |
| v0.4.0 | Developer secrets management, integrations, and SDKs |
| v0.5.0 | AI and MCP integration with scoped authorization |
| v0.6.0 | Organizations, enterprise identity, and governance |
| v0.9.0 | Release candidate, verification, and independent security review |
| v1.0.0 | Reviewed stable release, signed distribution, and migration documentation |

Start with an offline vault. Define the trust boundaries, key lifecycle, and file format before choosing the implementation. Add deterministic fixtures and acceptance criteria as each design and feature lands.
