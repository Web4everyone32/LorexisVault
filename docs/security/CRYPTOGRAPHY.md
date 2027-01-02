# Cryptographic architecture

This design specifies responsibilities and verification gates. Algorithm implementations belong in established libraries and application-specific framing requires review before persisted use.

| Purpose | Design and verification |
| --- | --- |
| Randomness | Request cryptographic randomness from the OS and propagate failures. Test failure handling through a controlled test-only source. |
| Passphrase input | Use Argon2id with a fresh salt for each derivation context. Persist parameters, bound work before running the KDF, and calibrate supported profiles against platform limits. Verify with RFC 9106 vectors. |
| Purpose-specific keys | Derive subkeys from appropriate key material using HKDF with distinct versioned contexts. Verify RFC 5869 vectors and tests for differing contexts. |
| Local encryption | Use AES-256-GCM with a full 128-bit tag and 96-bit nonces. Specify nonce allocation, invocation bounds, and restart, concurrency and recovery behavior before storage integration. Bind object identity, role, and version in authenticated data. |
| Key wrapping | The adapter implements RFC 3394 AES-KW for COSE content keys and RFC 5649 AES-KWP for the passphrase slot. Known-answer tests verify each operation. The format layer validates algorithm identifiers and authenticates context. |
| Sensitive memory | Keep owned keys and plaintext in redacted buffers that are overwritten after use. This is best effort: Python and the libraries make immutable copies that cannot be wiped ([ADR 0013](../decisions/ADR-0013-python-and-qt.md#consequences)). OS copies, paging, and crash dumps remain separate concerns. |

[ADR 0004](../decisions/ADR-0004-post-quantum-protocols.md) selects a published protocol for each post-quantum use and replaces the roadmap's X25519 and ML-KEM-1024 pair, which no reviewed protocol defines:

- Recipient-encrypted files and recovery: evaluate the age `mlkem768x25519` recipient, which is X-Wing (ML-KEM-768 with X25519) through HPKE. It is not a supported vault format. [age specification](https://c2sp.org/age)
- TLS synchronization: evaluate the RFC 10024 groups `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024` through a maintained TLS library, without classical-only fallback unless an explicit policy allows it. [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)
- Signatures: ML-DSA-87 remains planned. The container, signing context, and library remain open. [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)

ML-KEM-768 is security category 3 and ML-KEM-1024 is category 5 under [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) §8. The age recipient therefore provides category 3. A KEM establishes a shared secret only. Recipient identity and device authorization need verified trust anchors and an authenticated protocol. Check pending FIPS errata and verify standard vectors and interoperability with the exact releases before any profile is supported. The project defines no custom hybrid combiner or format.

Local design references include [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html), [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html), [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final), and [RFC 5649](https://www.rfc-editor.org/rfc/rfc5649.html).

See the [post-quantum protocol review](POST_QUANTUM.md) for library and protocol acceptance gates.

The public content sealing operation generates a fresh random key and IV per attempt and returns the key only in wrapped form. The caller must supply the exact COSE authenticated context. The adapter overwrites the key and plaintext buffers that it owns. Copies made by the interpreter, the library, the OS, and callers have independent lifetimes, and nothing guarantees that they are erased.
