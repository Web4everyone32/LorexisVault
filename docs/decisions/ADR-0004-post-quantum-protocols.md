# ADR 0004 — Post-quantum protocol selection

> The Rust libraries named here no longer apply since [ADR 0013](ADR-0013-python-and-qt.md). The protocols stand, and Python libraries must be reviewed first.

**Status** Accepted by the maintainer on 2026-12-22. Implementation is pending evidence. No post-quantum format, dependency activation, or roadmap item is complete because of this record.

## Context

The roadmap required ML-KEM-1024 with X25519 through a reviewed hybrid protocol. No reviewed protocol defines that pair:

- [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) (Standards Track, August 2026) defines the TLS 1.3 groups `X25519MLKEM768` (0x11EC), `SecP256r1MLKEM768` (0x11EB), and `SecP384r1MLKEM1024` (0x11ED). ML-KEM-1024 is paired only with P-384.
- The [post-quantum HPKE draft](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/) (`-05`, 6 July 2026, hpke WG document, no RFC) defines `MLKEM768-X25519` (0x647a), `MLKEM768-P256`, `MLKEM1024-P384`, and pure ML-KEM. It pairs X25519 only with ML-KEM-768.
- The [age specification](https://c2sp.org/age) defines the native `mlkem768x25519` recipient. It uses HPKE base mode with the `MLKEM768-X25519` KEM from `draft-ietf-hpke-pq-03`, HKDF-SHA256, ChaCha20-Poly1305, and info `age-encryption.org/mlkem768x25519`. Recipients use the Bech32 prefix `age1pq` and identities `AGE-SECRET-KEY-PQ-`.
- [draft-irtf-cfrg-concrete-hybrid-kems-04](https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/) states that its ML-KEM-768 and X25519 construction is identical to X-Wing in `draft-connolly-cfrg-xwing-kem-10`. The [X-Wing draft](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) is now `-11` (23 September 2026), an individual Independent Submission with no formal IETF standing.

Source paths such as `age-0.13.0/src/lib.rs:275` refer to the published crates.io archives of the versions locked in [Cargo.lock](https://github.com/Web4everyone32/LorexisVault/blob/v0.1.0-alpha.1/Cargo.lock), reviewed on 2026-12-22.

Building a new X25519 and ML-KEM-1024 combiner would be a custom protocol without review, vectors, or interoperable peers.

## Decision

1. **Recipient-encrypted files and recovery.** Evaluate the age `mlkem768x25519` hybrid recipient through the `age` crate. This is an evaluation target, not a supported vault format. `age` 0.13.0 exposes it as `age::pq` without a feature gate (`age-0.13.0/src/lib.rs:275`, `src/native.rs:6`). It encrypts with `hpke::kem::XWingRejectNonContrib` (`src/native/pq.rs:30`), and uses the stanza tag and info string at `src/native/pq.rs:25-26` and the `age1pq` prefix at `src/native.rs:20`. `hpke` 0.15.3 is a non-optional dependency with the `alloc`, `chacha`, `mlkem`, `nistp`, and `x25519` features (`age-0.13.0/Cargo.toml:195-203`). Its `mlkem` feature pulls in `x-wing` 0.1.1 and `ml-kem` (`hpke-0.15.3/Cargo.toml:79-83`). The HPKE calls are `age-core-0.13.0/src/primitives.rs:171-216`.
2. **Signatures.** ML-DSA-87 remains the planned signature algorithm ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)). The signature container, signing context, key purposes, and library remain open.
3. **TLS synchronization.** Evaluate the RFC 10024 groups through a maintained TLS library. The client and server must not fall back to a classical-only group unless an explicit, versioned policy allows it. The negotiated group must be observable in tests.
4. **No custom hybrids.** The project does not define its own KEM combiner, HPKE suite, stanza type, or TLS group. Each use selects a published construction and an established implementation.

## Consequences

- **Security level.** FIPS 203 §8 places ML-KEM-768 in security category 3 and ML-KEM-1024 in category 5 ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)). The age hybrid recipient therefore provides category 3 post-quantum protection, not the category 5 target of the original roadmap. age offers no ML-KEM-1024 recipient: `mlkem768p256tag` also uses ML-KEM-768. Category 5 remains available for TLS through `SecP384r1MLKEM1024`, which pairs it with P-384 instead of X25519.
- **Draft dependency.** The age recipient depends on HPKE and KEM drafts that have not been published as RFCs. The documents cite different versions: the age spec cites `hpke-pq-03`, `hpke` 0.15.3 cites `hpke-pq-03` for X-Wing (`hpke-0.15.3/src/kem/xwing.rs:4,167-168`), and the `x-wing` 0.1.1 README states it matches X-Wing draft 06 (`x-wing-0.1.1/README.md:14`), while the current draft is `-11`. Wire compatibility across these versions has not been verified. Only interoperability tests settle it.
- **Pre-1.0 library.** The `age` crate states that versions before 1.0 are beta releases for testing (`age-0.13.0/src/lib.rs:25-26`). Release 0.13.0 renamed the tagged stanzas from `mlkem768p256tag` to `mlkem768p256tagv2`, and older identities ignore the new stanzas (`age-0.13.0/CHANGELOG.md:30-34`). Interoperability is therefore limited to implementations of the same age stanza version. A vault profile must pin the exact stanza tag.
- **Passphrase recovery is separate.** age requires an scrypt stanza to be the only stanza in a header ([age spec](https://c2sp.org/age); `age-0.13.0/src/native/scrypt.rs:96`). The crate enforces this when encrypting through a per-file random label (`src/native/scrypt.rs:156-157`) and `EncryptError::MixedRecipientAndPassphrase` (`src/protocol.rs:88-100`). A package cannot carry both the v1 passphrase stanza and a hybrid recipient. The scrypt v1 profile has no public-key exchange, so "post-quantum key establishment" applies only to a keypair-recipient profile. age 0.13.0 gives the scrypt recipient the `postquantum` label (`age-0.13.0/CHANGELOG.md:53-54`). The project does not count that label as post-quantum key establishment.
- **TLS provider.** In `rustls` 0.23.49 the three RFC 10024 groups exist only in the `aws_lc_rs` provider. The `ring` provider has none ([aws-lc-rs groups](https://docs.rs/rustls/latest/rustls/crypto/aws_lc_rs/kx_group/index.html), [ring groups](https://docs.rs/rustls/latest/rustls/crypto/ring/kx_group/index.html)). The project has not verified which groups the provider offers by default, so the configuration must list the selected hybrid groups explicitly rather than rely on the default. The `X25519MLKEM768` documentation links `draft-ietf-tls-ecdhe-mlkem` rather than the RFC. `aws-lc-rs` adds a C build dependency to the target matrix.

## Migration requirements

- Version each recipient profile separately: scrypt v1, and any hybrid recipient profile. The package declares its profile, and restore accepts only the stanza set that profile defines. A stanza that merely decrypts is insufficient.
- Never downgrade silently. Reject a classical X25519 recipient, a mixed classical and post-quantum header, or an unexpected stanza tag in a hybrid profile. The `age` crate accepts a mixed header when one stanza matches: the bundled `hybrid_and_x25519` vector expects success (`age-0.13.0/tests/testdata/testkit/hybrid_and_x25519`). The project's header preflight must enforce the profile before decryption.
- The scrypt v1 profile remains supported for existing packages. Converting a package to another profile re-encrypts the whole file. If the hybrid profile becomes the default, the existing passphrase-only packages need a documented re-export path, and earlier copies keep their original protection.
- Retire a profile in stages: stop creating it, warn on restore, and remove restore only after a documented notice period and a verified re-encryption path.
- Treat an age stanza rename or draft revision as a new profile version with new vectors.

## Evidence required

| Roadmap use | Evidence before checking an item |
| --- | --- |
| Hybrid recipient files and recovery | Dependency register entry. The [CCTV age vectors](https://github.com/C2SP/CCTV/tree/main/age) pass, together with the 19 testkit cases with `hybrid` in their names bundled with the crate (`age-0.13.0/tests/testdata/testkit/`). Round trips in both directions with [Go age](https://github.com/FiloSottile/age/releases) v1.4.0. Header preflight rejects mixed, classical, and unknown stanzas. Profile and migration tests use synthetic keys only. |
| ML-DSA-87 signatures | Selected library and container. FIPS 204 vectors. Context and key-purpose tests. Cross-implementation verification. |
| TLS synchronization | Selected provider and pinned groups. A handshake with an independent peer negotiates the RFC 10024 group. A classical-only peer fails. Codepoints are checked against RFC 10024 in the provider source. Authenticated device identities. |
