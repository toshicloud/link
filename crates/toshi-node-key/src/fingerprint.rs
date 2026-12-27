//! The fingerprint a person compares when pairing two nodes: `SHA256:` and the standard base64 of the SHA-256 of
//! the node's Ed25519 public key, without padding. Two nodes show theirs side by side, and the same 43 characters on
//! both screens is the proof that no relay sits in the middle: a relay that swapped a key would change the
//! fingerprint the joining node shows. [`Fingerprint::matches`] compares a pin's against a key in constant time.

use std::fmt;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::GeneralPurpose;
use base64::engine::{DecodePaddingMode, GeneralPurposeConfig};

use sha2::{Digest, Sha256};

use crate::constant_time;

/// The prefix every display form starts with.
pub const PREFIX: &str = "SHA256:";

/// The engine a fingerprint reads and writes with: the standard alphabet, padding optional, so a pin another tool
/// wrote with padding stays readable and a fingerprint this module writes has none.
const ENGINE: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// The SHA-256 of a node's public key, as a person compares it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    /// `public`'s fingerprint.
    pub fn of(public: &[u8; 32]) -> Fingerprint {
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&Sha256::digest(public));
        Fingerprint(digest)
    }

    /// The digest itself.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The fingerprint `text` writes, or `None` when it is not one.
    ///
    /// The text is `SHA256:` and the base64 of exactly 32 bytes.
    pub fn parse(text: &str) -> Option<Fingerprint> {
        let encoded = text.strip_prefix(PREFIX)?;
        let decoded = ENGINE.decode(encoded).ok()?;
        let bytes: [u8; 32] = decoded.try_into().ok()?;
        Some(Fingerprint(bytes))
    }

    /// Whether this is the fingerprint of the key `public`, compared in constant time.
    pub fn matches(&self, public: &[u8; 32]) -> bool {
        constant_time::eq(&self.0, Fingerprint::of(public).as_bytes())
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{PREFIX}{}", ENGINE.encode(self.0))
    }
}

impl FromStr for Fingerprint {
    type Err = InvalidFingerprint;

    fn from_str(text: &str) -> Result<Fingerprint, InvalidFingerprint> {
        Fingerprint::parse(text).ok_or(InvalidFingerprint)
    }
}

/// Why a string is not a fingerprint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidFingerprint;

impl fmt::Display for InvalidFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "not a fingerprint: expected {PREFIX} and the base64 of 32 bytes"
        )
    }
}

impl std::error::Error for InvalidFingerprint {}

#[cfg(test)]
mod tests {
    use super::{Fingerprint, InvalidFingerprint, PREFIX};

    /// The SHA-256 of 32 zero bytes, standard base64 without padding.
    const ZERO_DIGEST: &str = "SHA256:Zmh6rfhivXdsj8GLjp+OIAiXFIVu4jOzkCpZHQ1fKSU";

    #[test]
    fn a_key_has_one_fingerprint_however_it_is_spelled() {
        let fingerprint = Fingerprint::of(&[0u8; 32]);
        assert_eq!(fingerprint.to_string(), ZERO_DIGEST);
        assert_eq!(Fingerprint::parse(ZERO_DIGEST), Some(fingerprint));
        assert_eq!(ZERO_DIGEST.parse::<Fingerprint>(), Ok(fingerprint));
        // A pin another tool wrote with the canonical padding is the same fingerprint.
        assert_eq!(
            Fingerprint::parse(&format!(
                "{PREFIX}Zmh6rfhivXdsj8GLjp+OIAiXFIVu4jOzkCpZHQ1fKSU="
            )),
            Some(fingerprint)
        );
    }

    #[test]
    fn different_keys_have_different_fingerprints() {
        let one = Fingerprint::of(&[1u8; 32]);
        let two = Fingerprint::of(&[2u8; 32]);
        assert_ne!(one, two);
        assert!(!one.matches(&[2u8; 32]));
        assert!(one.matches(&[1u8; 32]));
    }

    #[test]
    fn text_that_is_not_a_fingerprint_is_refused() {
        for text in [
            "",
            "SHA256:",
            "sha256:Zmh6rfhivXdsj8GLjp+OIAiXFIVu4jOzkCpZHQ1fKSU",
            "SHA256:Zmh6rfhivXdsj8GLjp+OIAiXFIVu4jOzkCpZHQ1fKS",
            "SHA256:Zmh6rfhivXdsj8GLjp+OIAiXFIVu4jOzkCpZHQ1fKSUAA",
            "SHA256:Zmh6rfhivXdsj8GLjp+OIAiXFIVu4jOzkCpZHQ1fK!U",
            "Zmh6rfhivXdsj8GLjp+OIAiXFIVu4jOzkCpZHQ1fKSU",
        ] {
            assert_eq!(Fingerprint::parse(text), None, "{text:?} parsed");
            assert_eq!(
                text.parse::<Fingerprint>(),
                Err(InvalidFingerprint),
                "{text:?} parsed"
            );
        }
    }
}
