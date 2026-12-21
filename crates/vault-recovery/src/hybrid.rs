//! Evaluation of the age hybrid post-quantum recipient. Not a vault format.
//!
//! This module is compiled only for tests. It records how age 0.13.0
//! exposes the standardized hybrid recipient so the post-quantum decision can
//! cite working evidence. LorexisVault does not write, accept, or support this
//! recipient in any vault or recovery format, and [`crate::decrypt_package`]
//! rejects it.
//!
//! Findings for `age` 0.13.0 with `default-features = false`:
//!
//! - `age::pq` is exported without a feature gate (`src/lib.rs:275`).
//! - The KEM is `hpke::kem::XWingRejectNonContrib` (`src/native/pq.rs:30`),
//!   X-Wing combining ML-KEM-768 and X25519, used through HPKE.
//! - The stanza type is `mlkem768x25519` (`src/native/pq.rs:25`) with one
//!   argument, the 1120-byte encapsulated key in base64
//!   (`src/native/pq.rs:107`), and a 32-byte body.
//! - The HPKE info string is `age-encryption.org/mlkem768x25519`
//!   (`src/native/pq.rs:26`).
//! - Recipients are Bech32 with HRP `age1pq` (`src/native.rs:20`), so encoded
//!   recipients start with `age1pq1`. Identities use HRP
//!   `AGE-SECRET-KEY-PQ-` (`src/native/pq.rs:23`), encoded in upper case.
//! - The recipient carries the `postquantum` label and can only be combined
//!   with other post-quantum recipients (`src/native/pq.rs:145`,
//!   `src/native.rs:31`).

use std::io::Write;
use std::iter;

use age::secrecy::ExposeSecret;
use age::{DecryptError, Decryptor, Encryptor, pq};

const STANZA_TAG: &str = "mlkem768x25519";
const RECIPIENT_PREFIX: &str = "age1pq1";
const IDENTITY_PREFIX: &str = "AGE-SECRET-KEY-PQ-1";

fn encrypt(recipient: &pq::Recipient, plaintext: &[u8]) -> Vec<u8> {
    let encryptor =
        Encryptor::with_recipients(iter::once(recipient as &dyn age::Recipient)).unwrap();
    let mut writer = encryptor.wrap_output(Vec::new()).unwrap();
    writer.write_all(plaintext).unwrap();
    writer.finish().unwrap()
}

fn decrypt(identity: &pq::Identity, package: &[u8]) -> Result<Vec<u8>, DecryptError> {
    let decryptor = Decryptor::new(package)?;
    let mut reader = decryptor.decrypt(iter::once(identity as &dyn age::Identity))?;
    let mut plaintext = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut plaintext)?;
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RecoveryError;
    use vault_format::FormatError;

    #[test]
    fn hybrid_recipient_round_trips_and_identifies_its_stanza() {
        let identity = pq::Identity::generate();
        let recipient = identity.to_public();
        let encoded = recipient.to_string();
        assert!(encoded.starts_with(RECIPIENT_PREFIX));
        assert_eq!(encoded.parse::<pq::Recipient>().unwrap(), recipient);

        let secret = identity.to_string();
        assert!(secret.expose_secret().starts_with(IDENTITY_PREFIX));
        let reparsed: pq::Identity = secret.expose_secret().parse().unwrap();
        assert_eq!(reparsed.to_public(), recipient);

        let plaintext = b"public synthetic hybrid evaluation payload".repeat(2000);
        let package = encrypt(&recipient, &plaintext);
        let header_line = format!("\n-> {STANZA_TAG} ");
        assert!(
            package
                .windows(header_line.len())
                .any(|window| window == header_line.as_bytes())
        );
        let decryptor = Decryptor::new(&package[..]).unwrap();
        assert_eq!(decryptor.has_recipient_stanza_tag(STANZA_TAG), Some(true));
        assert_eq!(decryptor.has_recipient_stanza_tag("scrypt"), Some(false));
        assert!(!decryptor.is_scrypt());

        assert_eq!(decrypt(&reparsed, &package).unwrap(), plaintext);
        assert!(matches!(
            decrypt(&pq::Identity::generate(), &package),
            Err(DecryptError::NoMatchingKeys)
        ));
    }

    #[test]
    fn recovery_decryption_rejects_a_hybrid_package_before_derivation() {
        let package = encrypt(&pq::Identity::generate().to_public(), b"synthetic");
        let result = crate::decrypt_package(
            b"public synthetic recovery passphrase",
            &package,
            package.len() as u64,
            &package[..],
            Vec::new(),
        );
        // Preflight rejects the stanza type before any scrypt work.
        assert_eq!(
            result.map(|(_, len)| len),
            Err(RecoveryError::Format(FormatError::UnsupportedAlgorithm))
        );
    }
}
