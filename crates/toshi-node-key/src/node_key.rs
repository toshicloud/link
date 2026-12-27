//! The node key: the Ed25519 key a node is known by. The link layer signs each link's ephemeral Noise static key
//! with it, so a peer that pinned the public key at pairing knows the link's other end is this node.
//!
//! It is never the key that seals data keys at rest. A pairing token carries its public half, never the seed. This
//! module holds the key in memory only; persisting the seed is the caller's responsibility. The signing key zeroizes
//! itself on drop, and a generated seed is zeroized once the key holds it.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::fingerprint::Fingerprint;

/// The seed's length.
pub const SEED_LEN: usize = 32;

/// Why a node key could not be made.
#[derive(Debug)]
pub enum NodeKeyError {
    /// The operating system's random source failed.
    Random,
    /// A signature that is not the key's over the message, under Ed25519's strict rules.
    BadSignature,
}

impl fmt::Display for NodeKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NodeKeyError::Random => write!(f, "the operating system's random source failed"),
            NodeKeyError::BadSignature => {
                write!(f, "the signature is not the key's over the message")
            }
        }
    }
}

impl std::error::Error for NodeKeyError {}

/// The node's Ed25519 signing key.
pub struct NodeKey {
    signing: SigningKey,
}

impl fmt::Debug for NodeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeKey").finish_non_exhaustive()
    }
}

impl NodeKey {
    /// A key from the operating system's random source.
    pub fn generate() -> Result<NodeKey, NodeKeyError> {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        getrandom::fill(seed.as_mut_slice()).map_err(|_| NodeKeyError::Random)?;
        Ok(NodeKey::from_seed(&seed))
    }

    /// The key a 32-byte seed gives.
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> NodeKey {
        NodeKey {
            signing: SigningKey::from_bytes(seed),
        }
    }

    /// The public key peers pin.
    pub fn public(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// The Ed25519 signature over `message`.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }

    /// This node's id: [`node_id`] of its public key.
    pub fn node_id(&self) -> String {
        node_id(&self.public())
    }

    /// The fingerprint a person compares when pairing with this node.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of(&self.public())
    }
}

/// The node id a public key gives: the standard base64 of its 32 bytes, the same 44 characters on the wire, in a
/// peer's config and in a log line, so no surface invents its own spelling.
pub fn node_id(public: &[u8; 32]) -> String {
    STANDARD.encode(public)
}

/// Whether `signature` is `public`'s over `message`, under Ed25519's strict rules: a small-order or non-canonical
/// key or signature fails.
pub fn verify(public: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    match VerifyingKey::from_bytes(public) {
        Ok(key) => key
            .verify_strict(message, &Signature::from_bytes(signature))
            .is_ok(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::node_id;

    #[test]
    fn the_all_zero_key_has_a_fixed_node_id() {
        // The standard base64 of 32 zero bytes: the one spelling a peer, a config and a log line share.
        assert_eq!(
            node_id(&[0u8; 32]),
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        );
    }
}
