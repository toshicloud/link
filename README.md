# toshicloud/link

Ed25519 node identity keys and Noise XX encrypted node-to-node link framing in Rust.

Both crates use `#![forbid(unsafe_code)]`, Rust edition 2024 (MSRV 1.93), and are dual-licensed under Apache-2.0 or MIT.

## Workspace Crates

### `toshi-node-key`

Pure Ed25519 node identity cryptography with **zero `snow` dependency**, no filesystem access, and no OS keychain dependency:

- `NodeKey` — in-memory Ed25519 signing key (`generate`, `from_seed`, `public`, `sign`, `node_id`, `fingerprint`), zeroized on drop.
- `node_id` — standard base64 encoding of a 32-byte Ed25519 public key.
- `verify` — strict Ed25519 signature verification (rejects small-order and non-canonical keys/signatures).
- `Fingerprint` — `SHA256:<base64>` display/parse type with constant-time `matches`.
- `constant_time::eq` — length-checked constant-time byte-slice comparison.

### `toshi-link`

Authenticated, end-to-end encrypted framing over any ordered byte stream using `Noise_XX_25519_ChaChaPoly_SHA256`:

- `initiate` / `respond` — mutual Noise XX handshake where each side signs its fresh per-link X25519 static key and the running handshake hash with its Ed25519 `NodeKey`, verified against peer pins before any application byte is sent.
- `Link`, `LinkReader`, `LinkWriter` — `std::io::Read` / `std::io::Write` byte stream halves with authenticated close frames and nonce exhaustion protection.
- `Outbound` — trait for the carrier write half (`UnixStream` implemented on Unix).
- `wire` — protocol constants, `WireProtocol`, preamble helpers, `Hello` TLV encoding/decoding, and length-prefixed framing.
- Re-exports `NodeKey` from `toshi-node-key`.

All `snow` calls live inside a single private module (`noise`), wrapping `snow`'s X25519 resolver to reject low-order points whose shared secret is all zero (RFC 7748 section 6.1).

## Wire Protocol (v1)

1. **Preamble (12 bytes):** 10-byte ASCII magic (default `toshi-link`) followed by a big-endian `u16` version (`1`). The responder closes without writing a byte on unknown magic or version. The preamble is fed into Noise as the prologue.
2. **Framing:** Every handshake and transport message is prefixed with a big-endian `u16` length. Handshake messages over 1024 bytes close the link.
3. **Handshake payloads:** Message 1 carries an empty payload. Messages 2 and 3 carry a `Hello` TLV record containing the sender's Ed25519 public key, signature over `signature_label || role || handshake_hash || static_key` (`role` is `b'R'` for responder, `b'I'` for initiator), and highest supported version (for downgrade detection). Unknown TLV tags are skipped for forward compatibility.
4. **Transport frames:** Each decrypted payload starts with a kind byte: `0` (`KIND_DATA`) followed by `1..=65518` bytes, or `1` (`KIND_CLOSE`) with an empty body.

## Custom `WireProtocol`

Callers can isolate separate protocols by configuring a custom 10-byte preamble magic and signature domain-separation label:

```rust
use toshi_link::{Options, WireProtocol};

const MY_PROTOCOL: WireProtocol = WireProtocol::new(
    b"my-app-lnk",
    b"my-app link v1 static key",
);

let options = Options {
    protocol: MY_PROTOCOL,
    ..Options::default()
};
```

Peers configured with a different magic are rejected at the preamble with `LinkError::NotALink` before any Noise bytes are written. Peers sharing the magic but using a different signature label are rejected with `LinkError::BadSignature` before message 3 or any application data is sent.

## Checking

```sh
cargo test --workspace --all-targets
cargo test --workspace --doc
cargo clippy --workspace --all-targets -- -D warnings
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.