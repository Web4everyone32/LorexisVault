# LorexisVault — Master development roadmap

An open-source, offline-first desktop password and secrets manager built on a Rust core for individuals, developers, organizations and AI agents.

**Desktop first.** The primary deliverable is an installable application for Windows and Linux. macOS is unsupported and deferred indefinitely ([archive](docs/archive/macos/README.md)). The `lvault` CLI is the developer interface. MCP and MCP Harbor are optional integrations, deferred to a later phase. Desktop work runs in parallel with remaining backend work ([ADR 0011](docs/decisions/ADR-0011-desktop-application.md)).

**Repository** `lorexis-vault` · **CLI** `lvault` · **Proposed license** Apache 2.0

Check a task only when its implementation and verification evidence are available. See [master progress](docs/progress/MASTER_PROGRESS.md) for acceptance criteria, tests and unresolved risks.

## Release milestones

| Version | Phases | Deliverable |
|---|---|---|
| v0.0.1 | 0–4 | Cryptographic foundation |
| v0.0.2 | 5–9 | Functional offline vault |
| v0.1.0 | 10–13 | Desktop MVP |
| v0.2.0 | 14–17 | Advanced security |
| v0.3.0 | 18–21 | Cross-platform ecosystem |
| v0.4.0 | 22–24 | Developer secrets platform |
| v0.5.0 | 25–27 | AI and MCP integration |
| v0.6.0 | 28–30 | Enterprise capabilities |
| v0.9.0 | 31–34 | Release candidate |
| v1.0.0 | 35 | Reviewed stable release |

## Packages and GitHub Releases

Each milestone can ship independently once its checks pass. Mark experimental builds as pre-releases. Reserve the stable channel for reviewed builds that meet Phase 35 criteria.

| First target | Distribution channel | Planned downloads or packages |
|---|---|---|
| v0.0.2 | GitHub Releases | Standalone `lvault` CLI archives for Windows and Linux |
| v0.1.0 | GitHub Releases | Windows EXE and MSI, Linux AppImage, DEB and RPM. Experimental pre-releases may ship earlier |
| v0.1.0 | Browser stores | Browser extension builds with links from the release notes |
| v0.3.0 | GitHub Packages via GHCR | Self-hosted sync server image with version tag and immutable digest |
| v0.3.0 | Mobile distribution | Android and iOS builds through their respective testing channels |
| v0.4.0 | Language registries | Rust crates on crates.io, Python wheels on PyPI, TypeScript SDK on npm and tagged Go modules |
| v0.5.0 | GitHub Packages via GHCR | Deferred: MCP server image linked to the source repository |

### Release workflow

- [ ] Trigger a GitHub Actions build from a protected version tag and check that package versions match.
- [ ] Run tests and dependency checks, then build from the tagged commit on each supported platform.
- [ ] Test clean installation, upgrade, sample vault unlock and restore with synthetic credentials.
- [ ] Sign the final artifacts. Attach a signed SHA-256 checksum manifest, software bill of materials and build provenance.
- [x] Draft release notes with supported architectures, changes, known issues, vault format compatibility and recovery instructions.
- [ ] Require maintainer approval before publishing packages and the matching GitHub Release.
- [ ] Verify a fresh download against the trusted signing identity and signed checksum manifest. Confirm container digests and package links.
- [ ] Document how to withdraw a faulty release and issue a corrected version without overwriting published artifacts.

Distribution references · [GitHub Releases](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases) · [GitHub Container Registry](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry)

## Proposed technology stack

| Area | Choice |
|---|---|
| Core and CLI | Rust, Clap |
| Desktop | Tauri 2, React, TypeScript, Tailwind CSS, shadcn/ui, Lucide, Zustand |
| Storage | SQLite with encrypted records |
| Mobile | Kotlin and Swift with shared Rust core |
| Backend | Axum, Tokio |
| Local encryption | AES-256-GCM, Argon2id, HKDF |
| Key establishment | Hybrid ML-KEM through published protocols: age `mlkem768x25519` (X-Wing) for recipient files and RFC 10024 groups for TLS ([ADR 0004](docs/decisions/ADR-0004-post-quantum-protocols.md)) |
| Signatures | ML-DSA-87 |
| Memory handling | Zeroize, Secrecy |
| Authentication | FIDO2, WebAuthn |
| AI integration | MCP Harbor |
| Verification | Cargo test, Proptest, cargo-fuzz, GitHub Actions |

## System architecture

```mermaid
flowchart TD
    A[Desktop] --> F[Rust vault core]
    B[Mobile] --> F
    C[Browser extension] --> F
    D[CLI] --> F
    E[SDK] --> F
    F --> G[Authentication]
    F --> H[Cryptographic engine]
    F --> I[Vault engine]
    F --> J[Policy engine]
    H --> K[Post-quantum key establishment and signatures]
    H --> L[Symmetric encryption]
    I --> M[Encrypted storage]
    I --> N[Secrets manager]
    M --> O[Sync engine]
    M --> P[Backup and recovery]
    O --> Q[Self-hosted server]
    J --> R[Audit engine]
    T[AI agents] --> S[Optional lvault-mcp server, stdio] --> U[Agent authorization engine] --> J
```

Local records use symmetric encryption. The post-quantum work covers recipient key establishment, device pairing, recovery packages and signatures. Keep vault decryption keys on authorized clients and document any metadata the sync server can observe. The MCP server is optional and separate from the vault core, which has no dependency on MCP, an LLM, a cloud service, or an API key. LorexisVault never runs model-generated code ([ADR 0012](docs/decisions/ADR-0012-optimized-mcp.md), [MCP architecture](docs/architecture/MCP_ARCHITECTURE.md)).

## Stage I — Foundation

### Phase 0 — Research and specification

- [x] Study existing password managers
- [x] Review NIST post-quantum standards
- [x] Define product requirements
- [x] Write the threat model
- [x] Map trust boundaries
- [x] Design the cryptographic architecture
- [x] Define key lifecycles
- [x] Specify the vault file format
- [x] Set library selection criteria
- [x] Record architecture decisions

### Phase 1 — Repository and engineering foundation

- [x] Initialize Rust workspace
- [x] Separate crates by responsibility
- [x] Configure rustfmt and Clippy
- [x] Configure GitHub Actions and dry-run the release workflow without publishing
- [x] Audit dependencies
- [x] Set up test fixtures
- [x] Write contribution guidelines
- [x] Publish a private vulnerability reporting process
- [x] Adopt semantic versioning
- [x] Generate documentation

### Phase 2 — Cryptographic engine

- [x] Use OS-backed secure randomness
- [x] Derive keys with Argon2id
- [x] Authenticate and encrypt records with AES-256-GCM
- [x] Derive purpose-specific keys with HKDF
- [x] Wrap encryption keys
- [x] Zeroize sensitive buffers
- [x] Enforce nonce uniqueness per key
- [x] Version cryptographic formats
- [x] Isolate cryptographic library interfaces
- [x] Verify standard test vectors

### Phase 3 — Post-quantum cryptography

- [ ] Evaluate the age `mlkem768x25519` (X-Wing, ML-KEM-768 + X25519) recipient through the age crate
- [ ] Integrate ML-DSA-87 with a selected signature container and versioned context
- [ ] Evaluate RFC 10024 hybrid TLS groups through a maintained TLS library without classical-only fallback
- [ ] Verify the selected hybrid protocols against vectors and independent peers
- [ ] Authenticate device identities
- [ ] Sign encrypted exports
- [ ] Encrypt for specific recipients
- [ ] Version algorithm suites
- [ ] Implement migration without silent downgrade
- [ ] Test interoperability

### Phase 4 — Key management system

- [ ] Manage master passphrases
- [x] Generate random vault keys
- [x] Generate per-entry keys
- [ ] Manage device-specific keys
- [x] Rotate keys
- [ ] Revoke keys
- [x] Change the master passphrase
- [ ] Manage recovery keys
- [ ] Integrate hardware-backed key storage
- [ ] Document and test key disposal

## Stage II — Functional password manager

### Phase 5 — Encrypted storage engine

- [x] Encrypt SQLite records
- [x] Encrypt sensitive metadata
- [x] Create a vault
- [x] Open and lock vaults
- [x] Manage transactions
- [x] Implement atomic writes
- [x] Detect corruption
- [ ] Migrate schemas
- [x] Recover from interrupted writes
- [x] Isolate multiple vaults

### Phase 6 — Password management

- [x] Add credentials
- [x] Edit credentials
- [x] Delete credentials
- [x] Generate passwords
- [ ] Generate passphrases
- [x] Track password history
- [x] Search and filter
- [x] Organize with categories and tags
- [x] Mark favorites
- [x] Detect duplicates
- [x] Support custom fields
- [x] Restore deleted entries from a recycle bin

### Phase 7 — Secure information storage

- [x] Secure notes
- [ ] Payment cards
- [ ] Identity documents
- [ ] API keys
- [ ] SSH keys
- [ ] Database credentials
- [ ] Recovery codes
- [ ] Software licenses
- [ ] Encrypted attachments
- [ ] Custom secret types

### Phase 8 — Authentication and session security

- [x] Authenticate master passphrases
- [x] Lock automatically
- [x] Expire sessions
- [x] Clear copied secrets from the clipboard
- [x] Mask sensitive fields
- [ ] Throttle local unlock attempts
- [ ] Detect operating system locks
- [ ] Clear sensitive buffers on lock
- [ ] Reject unauthorized requests

### Phase 9 — CLI application

- [x] Initialize vaults
- [ ] Authenticate with protected prompts
- [x] Manage credentials
- [x] Generate passwords
- [x] Search securely
- [x] Back up and restore
- [x] Manage configuration
- [ ] Generate shell completions
- [x] Support scripting without placing secrets in command arguments

Proposed commands

```sh
lvault init
lvault unlock
lvault add
lvault list
lvault get
lvault generate
lvault backup
lvault restore
lvault lock
```

## Stage III — User applications

### Phase 10 — Desktop application

- [x] Build a Tauri shell
- [x] Guide onboarding
- [x] Create unlock screen
- [x] Build dashboard
- [x] Manage credentials
- [x] Add password generator
- [x] Edit secure notes
- [ ] Display security dashboard
- [x] Configure settings
- [x] Offer light and dark themes
- [x] Support keyboard shortcuts
- [ ] Test accessibility
- [x] Build for Windows and Linux

### Phase 11 — Backup and recovery

- [x] Export encrypted vaults
- [ ] Protect recovery packages with the age hybrid post-quantum recipient profile, separate from the scrypt v1 passphrase profile
- [ ] Automate encrypted backups
- [x] Verify backup integrity
- [ ] Create recovery kits
- [ ] Preview restores
- [ ] Restore earlier versions
- [ ] Run recovery simulations

### Phase 12 — Import and migration

- [ ] Import Bitwarden
- [ ] Import KeePass
- [ ] Import 1Password
- [ ] Import Chrome passwords
- [ ] Import Firefox passwords
- [ ] Parse CSV
- [ ] Resolve duplicates
- [ ] Validate migrated records
- [ ] Avoid plaintext temporary copies

### Phase 13 — Browser extension

- [ ] Support Chrome
- [ ] Support Firefox
- [ ] Support Edge
- [ ] Authenticate native messaging
- [ ] Require approval for autofill
- [ ] Offer password capture
- [ ] Generate passwords
- [ ] Match domains
- [ ] Validate origins before filling
- [ ] Minimize extension permissions

## Stage IV — Advanced security

### Phase 14 — Password security intelligence

- [ ] Estimate password strength
- [ ] Detect reuse
- [ ] Detect weak passwords
- [ ] Monitor compromised credentials
- [ ] Use privacy-preserving breach checks
- [ ] Alert on expiring credentials
- [ ] Recommend corrective actions
- [ ] Show vault health

### Phase 15 — Advanced authentication

- [ ] FIDO2 security keys
- [ ] WebAuthn
- [ ] Passkeys
- [ ] Windows Hello
- [ ] Touch ID
- [ ] Android biometrics
- [ ] Hardware-backed unlock
- [ ] Authentication recovery workflows

### Phase 16 — Authenticator

- [ ] Generate TOTP codes
- [ ] Support HOTP
- [ ] Enroll via QR code
- [ ] Encrypt authenticator seeds
- [ ] Manage recovery codes
- [ ] Migrate authenticators
- [ ] Offer separate storage for second factors

### Phase 17 — Security hardening

- [ ] Protect sensitive memory
- [ ] Restrict application permissions
- [ ] Limit clipboard exposure
- [ ] Sanitize logs
- [ ] Monitor dependencies
- [ ] Verify updates
- [ ] Sign releases
- [ ] Protect the software supply chain
- [ ] Run security regression tests

## Stage V — Synchronization and sharing

### Phase 18 — Zero-knowledge synchronization

- [ ] Encrypt on the client
- [ ] Build a self-hosted server
- [ ] Specify encrypted sync messages
- [ ] Queue offline changes
- [ ] Resolve conflicts
- [ ] Sync incrementally
- [ ] Preserve version history
- [ ] Reject replayed messages
- [ ] Detect rollback against trusted local state
- [ ] Minimize visible metadata

### Phase 19 — Device management

- [ ] Register devices
- [ ] Pair devices using post-quantum key establishment
- [ ] Support QR pairing
- [ ] Manage trusted devices
- [ ] Authorize devices
- [ ] Revoke devices
- [ ] Show device activity
- [ ] Rotate affected keys after revocation

### Phase 20 — Secure sharing

- [ ] Share individual credentials
- [ ] Encrypt for each recipient
- [ ] Manage shared vaults
- [ ] Expire access
- [ ] Revoke future access
- [ ] Manage permissions
- [ ] Sign invitations
- [ ] Audit sharing events
- [ ] Provide emergency access

### Phase 21 — Mobile applications

- [ ] Build Android client
- [ ] Build iOS client
- [ ] Reuse Rust core
- [ ] Integrate mobile autofill
- [ ] Support biometric unlock
- [ ] Synchronize encrypted data
- [ ] Work offline
- [ ] Pair mobile devices
- [ ] Keep secrets out of notifications

## Stage VI — Developer secrets platform

### Phase 22 — Developer secrets manager

- [ ] Manage environment variables
- [ ] Store API keys
- [ ] Manage database credentials
- [ ] Manage SSH keys
- [ ] Store cloud credentials
- [ ] Support service accounts
- [ ] Version secrets
- [ ] Expire secrets
- [ ] Isolate projects

### Phase 23 — Developer integrations

- [ ] VS Code
- [ ] JetBrains
- [ ] GitHub Actions
- [ ] Docker
- [ ] Kubernetes
- [ ] SSH agent
- [ ] Local development environments
- [ ] Inject secrets only into authorized processes

### Phase 24 — SDK and APIs

- [ ] Rust SDK
- [ ] Python SDK
- [ ] TypeScript SDK
- [ ] Go SDK
- [ ] Authenticated local API
- [ ] Scoped access tokens
- [ ] Permission management
- [ ] API reference
- [ ] Integration examples

## Stage VII — AI and MCP integration

### Phase 25 — Optimized MCP with dynamic tool discovery

**Deferred.** This is a future development phase. It has not started and blocks no release. The decision and its reasons are in [ADR 0012](docs/decisions/ADR-0012-optimized-mcp.md).

- [ ] Ship `lvault-mcp` as a standalone, optional stdio server with no network listener
- [ ] Load tool definitions lazily, starting from a small set of discovery tools
- [ ] Return tool schemas only on demand
- [ ] Offer semantic tool search that runs locally and needs no LLM
- [ ] Limit discovery to tools the identity may use, without revealing that others exist
- [ ] Authorize every call separately from discovery
- [ ] Identify and authenticate agents
- [ ] Keep context and token use small with compact, filtered, paginated and size-limited results
- [ ] Isolate credentials strictly and never expose a raw password or other secret to the LLM
- [ ] Require human approval for sensitive operations, outside the MCP client
- [ ] Record every call in a redacted audit log that no MCP tool can read or change
- [ ] Declare typed input and output schemas and validate results before sending
- [ ] Enforce per-identity concurrency, rate, timeout and result-size limits
- [ ] Verify compatibility with Claude Desktop and Claude Code
- [ ] Connect MCP Harbor as an optional adapter
- [ ] Benchmark performance and token efficiency against standard MCP before claiming any improvement

### Phase 26 — Agent authorization engine

- [ ] Role-based controls
- [ ] Attribute-based controls
- [x] Capability-based permissions
- [x] Temporary authorization
- [x] Domain restrictions
- [ ] Application restrictions
- [x] Operation restrictions
- [x] Approval expiry
- [x] Emergency kill switch
- [x] Implement the engine as a pure library with no I/O, clock, or MCP dependency
- [x] Decide every call from server-side state and validated parameters, ignoring tool annotations and client permission modes
- [x] Bind approvals to an operation digest, one use, and an expiry, granted only outside the MCP client
- [x] Revoke identities and grants with effect on the next decision
- [x] Reject unknown capabilities and constraints instead of ignoring them

### Phase 27 — Secretless AI operations

- [ ] Scope API operations
- [ ] Authenticate approved applications
- [ ] Limit credential use to the authorized request
- [ ] Sanitize responses
- [ ] Prevent secret exposure
- [ ] Test prompt injection resistance
- [ ] Isolate agent sessions
- [ ] Monitor agent activity
- [ ] Treat all model-generated code as untrusted and never execute it in LorexisVault
- [ ] Use credentials in server-side operations for allowlisted destinations without returning them
- [ ] Assume every returned value can leave the machine through client code
- [ ] Use opaque per-session entry handles instead of record identifiers

```mermaid
flowchart TD
    A[AI agent] --> B[MCP Harbor] --> C[LorexisVault MCP]
    C --> D[Policy engine]
    D -->|Denied| F[Reject]
    D -->|Approval needed| G{User approval}
    G -->|Denied| F
    G -->|Approved| H[Operation executor]
    D -->|Allowed| H
    H --> I[Vault core] --> J[Approved service]
    J --> K[Sanitized result] --> A
    H --> L[Redacted audit log]
    F --> L
```

## Stage VIII — Enterprise capabilities

### Phase 28 — Organization management

- [ ] Organizations and teams
- [ ] Shared organization vaults
- [ ] Tenant isolation
- [ ] Role-based permissions
- [ ] Separation of duties
- [ ] Administrative policies
- [ ] Employee onboarding
- [ ] Employee offboarding

### Phase 29 — Enterprise identity

- [ ] OpenID Connect
- [ ] SAML SSO
- [ ] SCIM provisioning
- [ ] LDAP integration
- [ ] Identity provider integration
- [ ] Enterprise key management
- [ ] Hardware security modules

### Phase 30 — Governance and compliance

- [ ] Tamper-evident audit logs
- [ ] Access reviews
- [ ] Security policy enforcement
- [ ] Credential rotation policies
- [ ] Approval workflows
- [ ] Compliance evidence exports
- [ ] Data retention controls
- [ ] SIEM integration

## Stage IX — Engineering assurance and stable release

### Phase 31 — Testing and verification

- [ ] Unit tests
- [ ] Integration tests
- [ ] End-to-end tests
- [ ] Property-based tests
- [ ] Fuzz tests
- [ ] Mutation tests
- [ ] Cryptographic known-answer tests
- [ ] Cross-platform tests
- [ ] Backup and recovery tests
- [ ] Concurrency tests

### Phase 32 — Performance engineering

- [ ] Benchmark encryption
- [ ] Benchmark decryption
- [ ] Benchmark post-quantum operations
- [ ] Profile memory
- [ ] Measure unlock latency
- [ ] Test large vaults
- [ ] Benchmark synchronization
- [ ] Monitor performance regressions

### Phase 33 — Independent security assessment

- [ ] Commission independent cryptographic design review
- [ ] Arrange external code audit
- [ ] Assess application security
- [ ] Review dependencies
- [ ] Validate threat model
- [ ] Track remediation
- [ ] Verify fixes independently
- [ ] Publish assessment report

### Phase 34 — Open-source ecosystem

- [x] Contributor documentation
- [ ] Architecture documentation
- [ ] Developer tutorials
- [ ] Good first issues
- [x] Issue templates
- [x] Pull request templates
- [ ] Community governance
- [ ] Responsible disclosure program
- [ ] Public benchmarks
- [ ] Project website

### Phase 35 — Stable packages and releases

- [ ] Reproduce builds
- [ ] Sign binaries
- [ ] Generate software bill of materials
- [ ] Verify secure update distribution
- [ ] Package installers
- [ ] Publish container images
- [ ] Write release notes
- [ ] Document migration
- [ ] Document disaster recovery
- [ ] Confirm independent review and resolution of release blockers

## Proposed repository structure

```text
lorexis-vault/
├── Cargo.toml
├── crates/
│   ├── vault-core/
│   ├── vault-crypto/
│   ├── vault-pqc/
│   ├── vault-keys/
│   ├── vault-storage/
│   ├── vault-auth/
│   ├── vault-generator/
│   ├── vault-policy/
│   ├── vault-sync/
│   ├── vault-sharing/
│   ├── vault-audit/
│   └── vault-recovery/
├── apps/
│   ├── desktop/
│   ├── cli/
│   ├── android/
│   ├── ios/
│   └── browser-extension/
├── services/
│   ├── sync-server/
│   ├── mcp-server/
│   └── policy-server/
├── sdk/
│   ├── rust/
│   ├── python/
│   ├── typescript/
│   └── go/
├── integrations/
├── security/
├── benchmarks/
├── fuzz/
├── tests/
├── docs/
├── examples/
├── deployment/
├── .github/
├── ARCHITECTURE.md
├── THREAT_MODEL.md
├── CRYPTOGRAPHY.md
├── SECURITY.md
├── CONTRIBUTING.md
├── ROADMAP.md
├── LICENSE
└── README.md
```

## Engineering principles

- Use established cryptographic libraries. Exclude custom primitives.
- Keep plaintext secrets out of persistent storage, logs and telemetry.
- Keep local vault operations independent of cloud services.
- Restrict AI agents to authorized operations.
- Reject silent cryptographic downgrades and unverified updates.
- Begin security testing with the first implementation phase.
- Record acceptance criteria and verification evidence for every phase.
- Treat the project as experimental pending independent security review.

## Development priorities

| Priority | Scope |
|---|---|
| P0 | Rust cryptographic engine, post-quantum key establishment, encrypted storage, CLI, automated security tests |
| P1 | Desktop application, encrypted backup and recovery, browser extension |
| P2 | Synchronization, developer secrets, MCP Harbor integration |
| P3 | Mobile applications and enterprise capabilities |
