# Post-quantum protocols and implementation candidates

> The libraries reviewed here are for Rust, which LorexisVault no longer uses ([ADR 0013](../decisions/ADR-0013-python-and-qt.md)). The choice of protocols stands. Python libraries must be reviewed before any of this work starts. The current version has no post-quantum code.

The first vault format uses local symmetric encryption and password-derived unlock. Post-quantum key establishment applies to recipient-encrypted files and recovery packages, and to authenticated device synchronization. Signatures are a separate integration. [ADR 0004](../decisions/ADR-0004-post-quantum-protocols.md) records the protocol for each use. The project defines no custom hybrid construction. ML-KEM and X25519 come from those protocol implementations, so direct ML-KEM libraries such as `ml-kem` and `libcrux-ml-kem` are not planned as direct integrations under ADR 0004.

| Use | Selected protocol | Status |
| --- | --- | --- |
| Recipient-encrypted files and recovery | age `mlkem768x25519` recipient (X-Wing: ML-KEM-768 with X25519, through HPKE), via the `age` crate | Evaluation. Not a supported vault format. |
| Signatures | ML-DSA-87 | Planned. Container, context, and library open. |
| TLS synchronization | RFC 10024 groups through a maintained TLS library | Evaluation. Provider and peer tests open. |

The original roadmap pair of X25519 and ML-KEM-1024 has no reviewed protocol, so the decision replaces it. The age recipient provides ML-KEM-768, security category 3. ML-KEM-1024, category 5, stays available for TLS through `SecP384r1MLKEM1024`. [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)

## Recipient files and recovery

The [age specification](https://c2sp.org/age) defines `mlkem768x25519` stanzas with HPKE base mode, the `MLKEM768-X25519` KEM from `draft-ietf-hpke-pq-03`, HKDF-SHA256, ChaCha20-Poly1305, and info `age-encryption.org/mlkem768x25519`. Recipients are Bech32 strings with prefix `age1pq`. [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html) (Informational) defines HPKE. The [post-quantum HPKE draft](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/) is at `-05` with no RFC. [Concrete hybrid KEMs](https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/) states the construction is identical to [X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) `-10`. The X-Wing draft is at `-11`.

The locked `age` 0.13.0 provides this recipient as `age::pq` without a feature gate. It uses `hpke` 0.15.3 `XWingRejectNonContrib`, which depends on `x-wing` 0.1.1 and `ml-kem` 0.3.7. The ADR lists source locations. The crate is pre-1.0 and renamed its tagged stanzas in 0.13.0, so a vault profile pins the exact stanza tag.

The scrypt v1 [recovery profile](RECOVERY_MODEL.md) stays separate. age requires the scrypt stanza to be the only stanza, so a hybrid recovery profile is a different package version. Restore accepts only the stanza set of the declared profile.

Acceptance evidence: a dependency register entry, the [CCTV age vectors](https://github.com/C2SP/CCTV/tree/main/age) including hybrid cases, round trips in both directions with [Go age](https://github.com/FiloSottile/age/releases) v1.4.0, rejection of mixed, classical, and unknown stanzas by the project's preflight (the `age` crate itself accepts a mixed classical and hybrid header), and synthetic-key migration tests.

## Signatures

ML-DSA-87 remains the planned algorithm. [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) lists errata planned for a future revision. Before activating signing, choose a standard signature container and a versioned signing context. Specify which identities and key purposes a verifier accepts, then check exact encodings and cross-implementation verification.

| Candidate | Fit | Acceptance evidence needed |
| --- | --- | --- |
| RustCrypto `ml-dsa` | Pure Rust FIPS 204 candidate with ML-DSA-87. Check the exact release and transitive dependencies against the MSRV and target matrix. | Published vectors, key import and export with an independent implementation, context handling, cleanup, and advisory status. Treat upstream audit notices and recent security fixes as release selection inputs. [ML-DSA](https://docs.rs/ml-dsa/latest/ml_dsa/) · [ML-DSA changelog](https://docs.rs/crate/ml-dsa/0.1.3/source/CHANGELOG.md) |
| libcrux `libcrux-ml-dsa` | Independent candidate with formal verification work. Upstream describes the library as pre-release. | Verification scope for the exact portable and accelerated code paths, supported compiler and targets, cleanup behavior, and license obligations. [libcrux](https://github.com/celabshq/libcrux) · [ML-DSA](https://docs.rs/libcrux-ml-dsa/latest/libcrux_ml_dsa/) |

## TLS synchronization

[RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) defines `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024` for TLS 1.3. In `rustls` 0.23.49 these groups exist only in the `aws_lc_rs` provider, which adds a C build dependency. The `ring` provider offers none. [aws-lc-rs groups](https://docs.rs/rustls/latest/rustls/crypto/aws_lc_rs/kx_group/index.html) · [ring groups](https://docs.rs/rustls/latest/rustls/crypto/ring/kx_group/index.html)

The provider's default group contents have not been verified. Configure the selected hybrid groups explicitly and reject classical-only negotiation unless a versioned policy allows it. Define authenticated device identities. Verify the negotiated group against an independent peer, and check that a classical-only peer fails. The provider codepoints have not yet been checked against RFC 10024.

The [`vault-recovery`](https://github.com/Web4everyone32/LorexisVault/blob/v0.1.0-alpha.1/crates/vault-recovery/Cargo.toml) dependency on `age` 0.13.0 already places `hpke`, `x-wing`, and `ml-kem` in the [lock graph](https://github.com/Web4everyone32/LorexisVault/blob/v0.1.0-alpha.1/Cargo.lock). No project code calls `age::pq`, and no post-quantum profile is active.
