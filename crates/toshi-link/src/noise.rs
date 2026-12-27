//! The one module that names `snow`. Everything cryptographic the link does goes through these two types, so
//! changing the Noise library or its resolver changes only this file.
//!
//! `snow` is built with `default-features = false` and only the primitives the protocol name uses: X25519
//! (`curve25519-dalek`), ChaChaPoly (`chacha20poly1305`), SHA-256 (`sha2`), and the operating system's random
//! source (`getrandom`). `snow` has had no formal audit. The link uses its stateful `TransportState`, which counts
//! nonces itself, on an ordered stream. `snow` does not wipe its key material on drop, which is a residual of this
//! choice.
//!
//! `snow`'s X25519 returns whatever the multiplication gives, the all-zero output of a low-order point included,
//! and never fails. The link wraps its resolver so that output fails the key agreement (RFC 7748 section 6.1),
//! before the handshake mixes it in.

use snow::params::{CipherChoice, DHChoice, HashChoice};
use snow::resolvers::{CryptoResolver, DefaultResolver};
use snow::types::{Cipher, Dh, Hash, Random};
use zeroize::Zeroizing;

use crate::LinkError;

/// The Noise protocol, compared byte for byte when it is parsed.
pub const PROTOCOL: &str = "Noise_XX_25519_ChaChaPoly_SHA256";

/// The largest Noise message, and the AEAD tag each encrypted one carries.
pub const MAX_MESSAGE: usize = 65535;
pub const TAG_LEN: usize = 16;

fn noise_error(error: snow::Error) -> LinkError {
    match error {
        snow::Error::Decrypt => LinkError::Decrypt,
        snow::Error::Rng => LinkError::Random,
        snow::Error::Dh => LinkError::Handshake("a key agreement failed (a low-order point)"),
        snow::Error::Input => LinkError::Malformed("a message of the wrong length"),
        snow::Error::State(_) => LinkError::Exhausted,
        _ => LinkError::Handshake("the Noise state refused the message"),
    }
}

/// snow's own resolver, with its key agreement held to a contributory output.
struct Resolver;

impl CryptoResolver for Resolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        DefaultResolver.resolve_rng()
    }

    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        DefaultResolver
            .resolve_dh(choice)
            .map(|dh| Box::new(Contributory(dh)) as Box<dyn Dh>)
    }

    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        DefaultResolver.resolve_hash(choice)
    }

    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        DefaultResolver.resolve_cipher(choice)
    }
}

/// A key agreement that fails when its output is all zero: the peer's key was a point of low order, and the secret
/// it gives is one anyone can compute.
struct Contributory(Box<dyn Dh>);

impl Dh for Contributory {
    fn name(&self) -> &'static str {
        self.0.name()
    }

    fn pub_len(&self) -> usize {
        self.0.pub_len()
    }

    fn priv_len(&self) -> usize {
        self.0.priv_len()
    }

    fn set(&mut self, privkey: &[u8]) {
        self.0.set(privkey)
    }

    fn generate(&mut self, rng: &mut dyn Random) -> Result<(), snow::Error> {
        self.0.generate(rng)
    }

    fn pubkey(&self) -> &[u8] {
        self.0.pubkey()
    }

    fn privkey(&self) -> &[u8] {
        self.0.privkey()
    }

    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), snow::Error> {
        self.0.dh(pubkey, out)?;
        // Every byte is read whatever it holds, so the check takes the same time for every output.
        let len = self.0.dh_len().min(out.len());
        if out[..len].iter().fold(0u8, |any, byte| any | byte) == 0 {
            return Err(snow::Error::Dh);
        }
        Ok(())
    }

    fn dh_len(&self) -> usize {
        self.0.dh_len()
    }
}

fn params() -> Result<snow::params::NoiseParams, LinkError> {
    let params: snow::params::NoiseParams = PROTOCOL.parse().map_err(noise_error)?;
    if params.name != PROTOCOL {
        return Err(LinkError::Handshake(
            "the Noise protocol name did not round-trip",
        ));
    }
    Ok(params)
}

/// One side's handshake in progress, with the X25519 static it generated for this link alone.
pub struct Handshake {
    state: snow::HandshakeState,
    local_static: [u8; 32],
}

impl Handshake {
    /// The initiator's or the responder's state, with `prologue` mixed in first. The static key is fresh for this
    /// link: the node key only signs it, and is never used as a Noise key.
    pub fn new(initiator: bool, prologue: &[u8]) -> Result<Handshake, LinkError> {
        let builder = snow::Builder::with_resolver(params()?, Box::new(Resolver));
        let keypair = builder.generate_keypair().map_err(noise_error)?;
        let private = Zeroizing::new(keypair.private);
        let local_static: [u8; 32] = keypair
            .public
            .as_slice()
            .try_into()
            .map_err(|_| LinkError::Handshake("a static key of the wrong length"))?;
        let builder = builder
            .local_private_key(&private)
            .map_err(noise_error)?
            .prologue(prologue)
            .map_err(noise_error)?;
        let state = if initiator {
            builder.build_initiator()
        } else {
            builder.build_responder()
        }
        .map_err(noise_error)?;
        Ok(Handshake {
            state,
            local_static,
        })
    }

    /// The next handshake message, carrying `payload`.
    pub fn write(&mut self, payload: &[u8]) -> Result<Vec<u8>, LinkError> {
        let mut message = vec![0u8; MAX_MESSAGE];
        let n = self
            .state
            .write_message(payload, &mut message)
            .map_err(noise_error)?;
        message.truncate(n);
        Ok(message)
    }

    /// The payload of the peer's next handshake message.
    pub fn read(&mut self, message: &[u8]) -> Result<Vec<u8>, LinkError> {
        let mut payload = vec![0u8; MAX_MESSAGE];
        let n = self
            .state
            .read_message(message, &mut payload)
            .map_err(noise_error)?;
        payload.truncate(n);
        Ok(payload)
    }

    /// The running handshake hash `h` at this point of the handshake.
    pub fn hash(&self) -> Vec<u8> {
        self.state.get_handshake_hash().to_vec()
    }

    /// This side's X25519 static public key.
    pub fn local_static(&self) -> [u8; 32] {
        self.local_static
    }

    /// The peer's X25519 static public key, once its message carried it: snow's own record, never a key a payload
    /// claims.
    pub fn remote_static(&self) -> Option<[u8; 32]> {
        self.state
            .get_remote_static()
            .and_then(|k| k.try_into().ok())
    }

    /// The transport phase, once the last handshake message is written or read.
    pub fn finish(self) -> Result<Transport, LinkError> {
        if !self.state.is_handshake_finished() {
            return Err(LinkError::Handshake("the handshake is not finished"));
        }
        Ok(Transport {
            state: self.state.into_transport_mode().map_err(noise_error)?,
        })
    }
}

/// The transport phase: one cipher state each way, with the nonces snow counts.
pub struct Transport {
    state: snow::TransportState,
}

impl Transport {
    /// `plaintext` sealed under the next send nonce.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, LinkError> {
        let mut message = vec![0u8; plaintext.len() + TAG_LEN];
        let n = self
            .state
            .write_message(plaintext, &mut message)
            .map_err(noise_error)?;
        message.truncate(n);
        Ok(message)
    }

    /// The plaintext of `message` under the next receive nonce. A replayed, reordered or altered message fails.
    pub fn open(&mut self, message: &[u8]) -> Result<Vec<u8>, LinkError> {
        if message.len() < TAG_LEN {
            return Err(LinkError::Malformed(
                "a transport frame shorter than its tag",
            ));
        }
        let mut plaintext = vec![0u8; message.len()];
        let n = self
            .state
            .read_message(message, &mut plaintext)
            .map_err(noise_error)?;
        plaintext.truncate(n);
        Ok(plaintext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Handshake, Handshake) {
        (
            Handshake::new(true, b"prologue").unwrap(),
            Handshake::new(false, b"prologue").unwrap(),
        )
    }

    #[test]
    fn the_protocol_name_parses_to_exactly_itself() {
        assert_eq!(params().unwrap().name, "Noise_XX_25519_ChaChaPoly_SHA256");
    }

    /// The signature binds the running hash, so both sides must read the same `h` at each
    /// step, and it must move with each message.
    #[test]
    fn snow_gives_both_sides_the_same_running_hash_mid_handshake_and_it_moves_per_message() {
        let (mut i, mut r) = pair();
        let start = i.hash();
        let m1 = i.write(&[]).unwrap();
        assert!(r.read(&m1).unwrap().is_empty());
        let h1 = i.hash();
        assert_eq!(h1, r.hash(), "after message 1");
        assert_ne!(h1, start);
        let m2 = r.write(b"two").unwrap();
        assert_eq!(i.read(&m2).unwrap(), b"two");
        let h2 = i.hash();
        assert_eq!(h2, r.hash(), "after message 2");
        assert_ne!(h2, h1);
        assert_eq!(i.remote_static(), Some(r.local_static()));
        let m3 = i.write(b"three").unwrap();
        assert_eq!(r.read(&m3).unwrap(), b"three");
        assert_eq!(r.remote_static(), Some(i.local_static()));
        let (mut ti, mut tr) = (i.finish().unwrap(), r.finish().unwrap());
        let sealed = ti.seal(b"data").unwrap();
        assert_eq!(tr.open(&sealed).unwrap(), b"data");
        // Twin: the same message again is a replay, under the next nonce, and fails.
        assert_eq!(tr.open(&sealed), Err(LinkError::Decrypt));
    }

    #[test]
    fn a_different_prologue_fails_at_the_first_encrypted_payload() {
        let mut i = Handshake::new(true, b"toshi-link\x00\x01").unwrap();
        let mut r = Handshake::new(false, b"toshi-link\x00\x02").unwrap();
        r.read(&i.write(&[]).unwrap()).unwrap();
        let m2 = r.write(b"payload").unwrap();
        assert_eq!(i.read(&m2), Err(LinkError::Decrypt));
    }

    #[test]
    fn a_low_order_key_from_the_peer_fails_the_key_agreement() {
        // Points of small order on Curve25519: a clamped scalar times any of them is all zero, so the key agreement
        // would mix in a secret anyone knows.
        let mut one = [0u8; 32];
        one[0] = 1;
        let order_8: [u8; 32] = [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ];
        for point in [[0u8; 32], one, order_8] {
            let mut r = Handshake::new(false, b"prologue").unwrap();
            // Message 1 under XX is the initiator's ephemeral key alone, so a peer can put any point there.
            assert!(r.read(&point).unwrap().is_empty());
            let refused = Err(LinkError::Handshake(
                "a key agreement failed (a low-order point)",
            ));
            assert_eq!(r.write(&[]), refused, "{point:02x?}");
        }
        // Twin: an honest ephemeral key goes on to message 2.
        let (mut i, mut r) = pair();
        assert!(r.read(&i.write(&[]).unwrap()).unwrap().is_empty());
        assert!(r.write(&[]).is_ok());
    }

    #[test]
    fn each_link_gets_a_fresh_static_key() {
        let (a, b) = pair();
        assert_ne!(a.local_static(), b.local_static());
        assert_ne!(
            Handshake::new(true, b"").unwrap().local_static(),
            a.local_static()
        );
    }
}
