//! `toshi-link`: authenticated, end-to-end encrypted framing over any ordered byte stream.
//!
//! Two nodes authenticate each other by their pinned Ed25519 node keys and communicate over any reliable ordered
//! byte stream (such as a pipe, stdio, or Unix socket). The carrier only ever sees ciphertext.
//!
//! - [`wire`]: the bytes of version 1: the preamble, [`WireProtocol`] domain separation, the framing, the handshake
//!   payload, and the signed bytes.
//! - [`initiate`] and [`respond`]: the handshake, `Noise_XX_25519_ChaChaPoly_SHA256`, with each side's node key
//!   signing the link's fresh static key and the running handshake hash, checked against the pins before any
//!   application byte moves. They return a [`Link`]: a reader and a writer of the plaintext byte stream.
//!
//! Every `snow` call lives in one private module (`noise`), so the Noise library is a swap of one file.

#![forbid(unsafe_code)]

use std::fmt;
use std::io;

mod link;
mod noise;
pub mod wire;

pub use link::{Link, LinkReader, LinkWriter, Options, Outbound, initiate, respond};
pub use noise::PROTOCOL;
/// The node key the handshake proves a peer by, re-exported so callers of [`initiate`] or [`respond`] name the same
/// type without adding a direct dependency on `toshi-node-key`.
pub use toshi_node_key::NodeKey;
pub use wire::WireProtocol;

/// Why a link failed or closed. Every one of them closes the link: nothing after it is read or delivered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkError {
    /// The carrier failed.
    Io(io::ErrorKind, String),
    /// The first bytes are not a link preamble.
    NotALink,
    /// The preamble names a version this node does not implement.
    UnknownVersion(u16),
    /// Both sides implement a version above the one in use: someone forced the older one.
    Downgrade { used: u16, highest: u16 },
    /// A handshake message broke the protocol: what was wrong.
    Handshake(&'static str),
    /// The peer's node key signature over its static key and the handshake hash does not verify.
    BadSignature,
    /// The responder: the initiator's node key is not pinned.
    Unpinned,
    /// The initiator: the peer answered with a node key other than the one pinned for it.
    WrongKey,
    /// The peer presented this node's own key.
    OwnKey,
    /// The handshake did not finish within its bound.
    Timeout,
    /// The stream ended before an authenticated close frame, between frames or inside one.
    Truncated,
    /// A frame failed to decrypt: replayed, reordered, altered or forged.
    Decrypt,
    /// A frame decrypted to something no version 1 sender writes.
    Malformed(&'static str),
    /// Bytes arrived after the peer's close frame.
    AfterClose,
    /// This side's send nonces ran out: it sent its close frame and ends the link.
    Exhausted,
    /// The link is closed: this side wrote its close frame, or failed before, or its reader failed.
    Closed,
    /// The operating system's random source failed.
    Random,
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LinkError::Io(_, message) => write!(f, "the link's carrier failed: {message}"),
            LinkError::NotALink => write!(f, "the peer did not start with a link preamble"),
            LinkError::UnknownVersion(v) => write!(
                f,
                "the peer asked for link version {v}, which this node does not speak"
            ),
            LinkError::Downgrade { used, highest } => {
                write!(
                    f,
                    "both sides speak link version {highest} but the link used {used}: refused as a downgrade"
                )
            }
            LinkError::Handshake(why) => write!(f, "the link handshake failed: {why}"),
            LinkError::BadSignature => write!(f, "the peer's node key signature does not verify"),
            LinkError::Unpinned => {
                write!(f, "the peer's node key is not pinned; pair with it first")
            }
            LinkError::WrongKey => write!(f, "the peer's node key is not the one pinned for it"),
            LinkError::OwnKey => write!(f, "the peer presented this node's own key"),
            LinkError::Timeout => write!(f, "the link handshake did not finish in time"),
            LinkError::Truncated => write!(f, "the link ended without a close frame"),
            LinkError::Decrypt => write!(
                f,
                "a link frame failed to decrypt (replayed, reordered or altered)"
            ),
            LinkError::Malformed(why) => write!(f, "a malformed link frame: {why}"),
            LinkError::AfterClose => write!(f, "bytes arrived after the peer closed the link"),
            LinkError::Exhausted => write!(f, "the link's nonces ran out; it closed"),
            LinkError::Closed => write!(f, "the link is closed"),
            LinkError::Random => write!(f, "the operating system's random source failed"),
        }
    }
}

impl std::error::Error for LinkError {}

impl From<io::Error> for LinkError {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            return LinkError::Truncated;
        }
        match e
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<LinkError>())
        {
            Some(link) => link.clone(),
            None => LinkError::Io(e.kind(), e.to_string()),
        }
    }
}

impl From<LinkError> for io::Error {
    fn from(e: LinkError) -> Self {
        match e {
            LinkError::Io(kind, message) => io::Error::new(kind, message),
            other => io::Error::other(other),
        }
    }
}
