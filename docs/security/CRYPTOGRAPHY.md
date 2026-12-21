# Cryptographic architecture

This design specifies responsibilities and verification gates. Algorithm implementations belong in established libraries and application-specific framing requires review before persisted use.

| Purpose | Design and verification |
| --- | --- |
| Randomness | Request cryptographic randomness from the OS and propagate failures. Test failure handling through a controlled test-only source. |
| Passphrase input | Use Argon2id with a fresh salt for each derivation context. Persist parameters, bound work before running the KDF, and calibrate supported profiles against platform limits. Verify with RFC 9106 vectors. |
| Purpose-specific keys | Derive subkeys from appropriate key material using HKDF with distinct versioned contexts. Verify RFC 5869 vectors and tests for differing contexts. |
| Local encryption | Use AES-256-GCM with a full 128-bit tag and 96-bit nonces. Specify nonce allocation, invocation bounds, and restart, concurrency and recovery behavior before storage integration. Bind object identity, role, and version in authenticated data. |
| Key wrapping | The adapter implements RFC 3394 AES-KW for COSE content keys and RFC 5649 AES-KWP for the passphrase slot. Known-answer tests verify each operation. The format layer validates algorithm identifiers and authenticates context. |
| Sensitive memory | Use owned, redacted secret values with zeroization on drop where available. Verify which library buffers and expanded keys are covered. OS copies, paging, and crash dumps remain separate concerns. |

ML-KEM-1024 targets establishment of a shared secret. Recipient identity requires a separate authenticated protocol and verified trust anchors. ML-DSA-87 targets signatures. Define key trust and signature context before using it for device authorization or exports. Check pending errata and verify standard vectors with the exact candidate releases. [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)

RFC 10024 defines X25519 with ML-KEM-768 and P-384 with ML-KEM-1024 for TLS 1.3. The roadmap's X25519 and ML-KEM-1024 pairing still needs a reviewed protocol decision. TLS transport protection and recipient-encrypted archives have distinct requirements. Resolve the approved pairing and protocol for each use, with a maintained implementation and interoperability vectors, before introducing a hybrid format. [RFC 10024](https://datatracker.ietf.org/doc/html/rfc10024) · [IETF Post-Quantum HPKE draft](https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq)

Local design references include [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html), [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html), [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final), and [RFC 5649](https://www.rfc-editor.org/rfc/rfc5649.html).

See the [post-quantum candidate review](POST_QUANTUM.md) for library and protocol acceptance gates.

The public content sealing operation generates a fresh random key and IV per attempt and returns the key only in wrapped form. The caller must supply the exact COSE authenticated context. The adapter wipes owned key, plaintext, and designated work buffers. Compiler, backend, OS, and caller copies have independent lifetimes.
