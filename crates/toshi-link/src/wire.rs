//! The link's bytes, version 1:
//!
//! 1. The initiator writes a 12-byte cleartext preamble: a 10-byte ASCII magic (default `toshi-link`) and its
//!    version as a big-endian `u16`. A responder that reads another magic or a version it does not implement closes
//!    without writing a byte. The preamble is the Noise prologue, so a rewritten version fails the handshake too.
//! 2. Every Noise message, handshake and transport alike, is a big-endian `u16` length and that many bytes. A
//!    handshake message over [`MAX_HANDSHAKE_MESSAGE`] closes the link.
//! 3. Message 1's payload is empty. Messages 2 and 3 carry the [`Hello`]: fields of a `u8` tag, a big-endian `u16`
//!    length, and the value; a receiver ignores a tag it does not know, so a later version can add one.
//! 4. A transport frame's plaintext is a kind byte and a body: [`KIND_DATA`] with 1 to [`MAX_DATA`] bytes, or
//!    [`KIND_CLOSE`] with none. The link is a byte stream: a write longer than one frame is split, and the reader
//!    does not see where.
//!
//! Callers that need protocol domain separation can supply a custom [`WireProtocol`] with its own 10-byte preamble
//! magic and signature label via [`crate::Options::protocol`].

use crate::LinkError;
use crate::noise::{MAX_MESSAGE, TAG_LEN};

/// The default preamble magic.
pub const MAGIC: &[u8; 10] = b"toshi-link";
/// The link version this crate speaks, and the highest it implements.
pub const VERSION: u16 = 1;
/// The preamble's length: the 10-byte magic and a `u16`.
pub const PREAMBLE_LEN: usize = 12;
/// The longest handshake message a peer may send. Version 1's are under 200 bytes.
pub const MAX_HANDSHAKE_MESSAGE: usize = 1024;
/// The kind byte of a data frame and of the close frame.
pub const KIND_DATA: u8 = 0;
pub const KIND_CLOSE: u8 = 1;
/// The most payload one data frame carries: a Noise message's 65535 bytes, less the tag and the kind byte.
pub const MAX_DATA: usize = MAX_MESSAGE - TAG_LEN - 1;

/// The default label the node key signs under, kept apart from anything else the node key signs (such as a key
/// rotation).
pub const SIGNATURE_LABEL: &[u8] = b"toshi-agent link v1 static key";
/// The role byte of the responder's signature (in message 2) and of the initiator's (in message 3).
pub const ROLE_RESPONDER: u8 = b'R';
pub const ROLE_INITIATOR: u8 = b'I';

/// The [`Hello`]'s field tags.
pub const FIELD_NODE_KEY: u8 = 1;
pub const FIELD_SIGNATURE: u8 = 2;
pub const FIELD_HIGHEST: u8 = 3;

/// Protocol domain-separation identifiers for the cleartext preamble and Ed25519 static-key signatures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireProtocol {
    /// Cleartext preamble magic prefix (10 bytes, followed by a big-endian `u16` version).
    pub magic: &'static [u8; 10],
    /// Domain-separation label prefixed to every Ed25519 static-key signature.
    pub signature_label: &'static [u8],
}

impl WireProtocol {
    /// The default protocol configuration using [`MAGIC`] and [`SIGNATURE_LABEL`].
    pub const DEFAULT: WireProtocol = WireProtocol {
        magic: MAGIC,
        signature_label: SIGNATURE_LABEL,
    };

    /// Creates a protocol configuration with a custom 10-byte preamble magic and signature domain-separation label.
    pub const fn new(magic: &'static [u8; 10], signature_label: &'static [u8]) -> Self {
        Self {
            magic,
            signature_label,
        }
    }

    /// The preamble for `version` using this protocol's magic.
    pub fn preamble(&self, version: u16) -> [u8; PREAMBLE_LEN] {
        let mut out = [0u8; PREAMBLE_LEN];
        out[..self.magic.len()].copy_from_slice(self.magic);
        out[self.magic.len()..].copy_from_slice(&version.to_be_bytes());
        out
    }

    /// The version a preamble asks for, if it starts with this protocol's magic.
    pub fn preamble_version(&self, bytes: &[u8; PREAMBLE_LEN]) -> Result<u16, LinkError> {
        let magic_len = self.magic.len();
        if &bytes[..magic_len] != self.magic {
            return Err(LinkError::NotALink);
        }
        Ok(u16::from_be_bytes([bytes[magic_len], bytes[magic_len + 1]]))
    }

    /// What a side's node key signs: this protocol's signature label, the role, the running handshake hash just
    /// before the side writes its message, and the side's own X25519 static key for this link.
    pub fn signed_bytes(&self, role: u8, handshake_hash: &[u8], static_key: &[u8; 32]) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(self.signature_label.len() + 1 + handshake_hash.len() + 32);
        out.extend_from_slice(self.signature_label);
        out.push(role);
        out.extend_from_slice(handshake_hash);
        out.extend_from_slice(static_key);
        out
    }
}

impl Default for WireProtocol {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The preamble for `version` under [`WireProtocol::DEFAULT`].
pub fn preamble(version: u16) -> [u8; PREAMBLE_LEN] {
    WireProtocol::DEFAULT.preamble(version)
}

/// The version a preamble asks for, if it matches [`WireProtocol::DEFAULT`].
pub fn preamble_version(bytes: &[u8; PREAMBLE_LEN]) -> Result<u16, LinkError> {
    WireProtocol::DEFAULT.preamble_version(bytes)
}

/// What a side's node key signs under [`WireProtocol::DEFAULT`]: [`SIGNATURE_LABEL`], the role, the running
/// handshake hash just before the side writes its message, and the side's own X25519 static key for this link.
pub fn signed_bytes(role: u8, handshake_hash: &[u8], static_key: &[u8; 32]) -> Vec<u8> {
    WireProtocol::DEFAULT.signed_bytes(role, handshake_hash, static_key)
}

/// The handshake payload of messages 2 and 3: who the sender is and what it speaks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    /// The sender's Ed25519 node public key.
    pub node_key: [u8; 32],
    /// Its signature over [`signed_bytes`].
    pub signature: [u8; 64],
    /// The highest link version the sender implements.
    pub highest: u16,
}

fn field(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
}

impl Hello {
    /// The fields, in tag order.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(3 * 3 + 32 + 64 + 2);
        field(&mut out, FIELD_NODE_KEY, &self.node_key);
        field(&mut out, FIELD_SIGNATURE, &self.signature);
        field(&mut out, FIELD_HIGHEST, &self.highest.to_be_bytes());
        out
    }

    /// The fields back. Each known tag must appear once with its exact length; an unknown tag is skipped.
    pub fn decode(mut bytes: &[u8]) -> Result<Hello, LinkError> {
        let (mut node_key, mut signature, mut highest) = (None, None, None);
        while !bytes.is_empty() {
            if bytes.len() < 3 {
                return Err(LinkError::Handshake("a handshake field cut short"));
            }
            let tag = bytes[0];
            let len = u16::from_be_bytes([bytes[1], bytes[2]]) as usize;
            let Some(value) = bytes.get(3..3 + len) else {
                return Err(LinkError::Handshake("a handshake field cut short"));
            };
            bytes = &bytes[3 + len..];
            let slot_was_empty = match tag {
                FIELD_NODE_KEY => node_key.replace(value).is_none(),
                FIELD_SIGNATURE => signature.replace(value).is_none(),
                FIELD_HIGHEST => highest.replace(value).is_none(),
                _ => true,
            };
            if !slot_was_empty {
                return Err(LinkError::Handshake("a handshake field given twice"));
            }
        }
        let missing = LinkError::Handshake("a handshake field missing");
        let wrong = LinkError::Handshake("a handshake field of the wrong length");
        let node_key = node_key
            .ok_or_else(|| missing.clone())?
            .try_into()
            .map_err(|_| wrong.clone())?;
        let signature = signature
            .ok_or_else(|| missing.clone())?
            .try_into()
            .map_err(|_| wrong.clone())?;
        let highest: [u8; 2] = highest.ok_or(missing)?.try_into().map_err(|_| wrong)?;
        Ok(Hello {
            node_key,
            signature,
            highest: u16::from_be_bytes(highest),
        })
    }
}

/// One frame: the body's big-endian `u16` length, then the body.
pub fn frame(body: &[u8]) -> Vec<u8> {
    debug_assert!(body.len() <= MAX_MESSAGE);
    let mut out = Vec::with_capacity(2 + body.len());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello() -> Hello {
        Hello {
            node_key: [1; 32],
            signature: [2; 64],
            highest: 1,
        }
    }

    #[test]
    fn the_frame_capacity_is_65518_payload_bytes() {
        assert_eq!(MAX_DATA, 65518);
        assert_eq!(MAX_DATA + 1 + TAG_LEN, 65535);
    }

    #[test]
    fn the_preamble_is_the_magic_and_a_big_endian_version() {
        assert_eq!(&preamble(1), b"toshi-link\x00\x01");
        assert_eq!(preamble_version(&preamble(258)), Ok(258));
        assert_eq!(
            preamble_version(b"toshi-lonk\x00\x01"),
            Err(LinkError::NotALink)
        );
    }

    #[test]
    fn a_hello_round_trips_and_an_unknown_field_is_skipped() {
        assert_eq!(Hello::decode(&hello().encode()), Ok(hello()));
        let mut extended = hello().encode();
        field(&mut extended, 9, b"a later version's field");
        assert_eq!(Hello::decode(&extended), Ok(hello()));
    }

    #[test]
    fn a_hello_with_a_field_twice_missing_cut_short_or_of_the_wrong_length_is_refused() {
        let mut twice = hello().encode();
        field(&mut twice, FIELD_NODE_KEY, &[3; 32]);
        assert_eq!(
            Hello::decode(&twice),
            Err(LinkError::Handshake("a handshake field given twice"))
        );
        let mut missing = Vec::new();
        field(&mut missing, FIELD_NODE_KEY, &[1; 32]);
        field(&mut missing, FIELD_SIGNATURE, &[2; 64]);
        assert_eq!(
            Hello::decode(&missing),
            Err(LinkError::Handshake("a handshake field missing"))
        );
        let encoded = hello().encode();
        assert_eq!(
            Hello::decode(&encoded[..encoded.len() - 1]),
            Err(LinkError::Handshake("a handshake field cut short"))
        );
        let mut short_key = Vec::new();
        field(&mut short_key, FIELD_NODE_KEY, &[1; 31]);
        field(&mut short_key, FIELD_SIGNATURE, &[2; 64]);
        field(&mut short_key, FIELD_HIGHEST, &[0, 1]);
        assert_eq!(
            Hello::decode(&short_key),
            Err(LinkError::Handshake(
                "a handshake field of the wrong length"
            ))
        );
    }

    #[test]
    fn the_signed_bytes_are_label_role_hash_and_static_in_that_order() {
        let bytes = signed_bytes(ROLE_RESPONDER, &[9; 32], &[8; 32]);
        assert_eq!(&bytes[..SIGNATURE_LABEL.len()], SIGNATURE_LABEL);
        assert_eq!(bytes[SIGNATURE_LABEL.len()], b'R');
        assert_eq!(
            &bytes[SIGNATURE_LABEL.len() + 1..SIGNATURE_LABEL.len() + 33],
            &[9; 32]
        );
        assert_eq!(&bytes[SIGNATURE_LABEL.len() + 33..], &[8; 32]);
        assert_ne!(
            bytes,
            signed_bytes(ROLE_INITIATOR, &[9; 32], &[8; 32]),
            "the role is bound"
        );
    }

    #[test]
    fn default_wire_protocol_matches_constants_byte_for_byte() {
        let explicit = WireProtocol::new(b"toshi-link", b"toshi-agent link v1 static key");
        assert_eq!(explicit, WireProtocol::DEFAULT);
        assert_eq!(explicit, WireProtocol::default());
        assert_eq!(explicit.preamble(VERSION), preamble(VERSION));
        assert_eq!(explicit.preamble(VERSION), *b"toshi-link\x00\x01");
        let hash = [0x42u8; 32];
        let static_key = [0x24u8; 32];
        assert_eq!(
            explicit.signed_bytes(ROLE_RESPONDER, &hash, &static_key),
            signed_bytes(ROLE_RESPONDER, &hash, &static_key)
        );
        assert_eq!(
            explicit.signed_bytes(ROLE_INITIATOR, &hash, &static_key),
            signed_bytes(ROLE_INITIATOR, &hash, &static_key)
        );
    }

    #[test]
    fn custom_wire_protocol_isolates_preamble_and_signed_bytes() {
        let custom = WireProtocol::new(b"other-link", b"other link v1 static key");
        assert_eq!(&custom.preamble(VERSION), b"other-link\x00\x01");
        assert_eq!(
            custom.preamble_version(&custom.preamble(VERSION)),
            Ok(VERSION)
        );
        assert_eq!(
            custom.preamble_version(&preamble(VERSION)),
            Err(LinkError::NotALink)
        );
        assert_eq!(
            preamble_version(&custom.preamble(VERSION)),
            Err(LinkError::NotALink)
        );
        let hash = [9u8; 32];
        let static_key = [8u8; 32];
        let custom_signed = custom.signed_bytes(ROLE_RESPONDER, &hash, &static_key);
        assert_eq!(
            &custom_signed[..b"other link v1 static key".len()],
            b"other link v1 static key"
        );
        assert_ne!(
            custom_signed,
            signed_bytes(ROLE_RESPONDER, &hash, &static_key)
        );
    }
}
