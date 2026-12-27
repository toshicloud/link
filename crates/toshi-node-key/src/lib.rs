//! `toshi-node-key`: an Ed25519 node signing key, its SHA-256 fingerprint, and constant-time equality.
//!
//! Pure cryptography with no OS keychain, filesystem, or Noise dependency, so downstream crates needing
//! node identity and fingerprint checks can depend on this leaf crate directly.

#![forbid(unsafe_code)]

pub mod constant_time;
pub mod fingerprint;
pub mod node_key;

pub use fingerprint::{Fingerprint, InvalidFingerprint, PREFIX as FINGERPRINT_PREFIX};
pub use node_key::{NodeKey, NodeKeyError, SEED_LEN, node_id, verify};
