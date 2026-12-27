//! The handshake and the transport over one ordered byte stream.
//!
//! A thread reads the carrier and hands whole frames over a bounded channel, so the handshake can wait with a
//! deadline whatever the carrier is, and a stalled peer is closed when the bound runs out. The order of checks is
//! the security of it:
//!
//! - The initiator verifies the responder's signature and pin after message 2 and before it writes message 3, so
//!   its node key never goes to an impostor.
//! - The responder verifies the initiator after message 3, before it writes any transport frame.
//! - "Sent" under XX: the responder must send message 2 before it knows the initiator, so a refused link has sent
//!   no application byte and, from the initiator, no message 3.

use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

use toshi_node_key::{NodeKey, verify};

use crate::LinkError;
use crate::noise::{Handshake, Transport};
use crate::wire::{self, Hello, WireProtocol};

/// What a link may do, beyond its keys.
#[derive(Clone, Debug)]
pub struct Options {
    /// How long the whole handshake may take, from the preamble to the last message.
    pub timeout: Duration,
    /// The highest link version this side claims in its handshake payload. Only [`wire::VERSION`] is spoken; a
    /// test raises it to prove the downgrade check.
    pub highest: u16,
    /// How many frames this side may send, its close frame included. Noise needs only that a session ends before
    /// its nonce runs out; the default leaves the last nonce below 2^64 - 1 for the close frame, and a test lowers it.
    pub max_frames: u64,
    /// The preamble magic and signature domain-separation label for this link.
    pub protocol: WireProtocol,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            timeout: Duration::from_secs(10),
            highest: wire::VERSION,
            max_frames: u64::MAX - 1,
            protocol: WireProtocol::DEFAULT,
        }
    }
}

/// What the carrier thread hands over.
enum Event {
    Preamble([u8; wire::PREAMBLE_LEN]),
    Frame(Vec<u8>),
    /// The stream ended cleanly at a frame boundary.
    End,
    Failed(LinkError),
}

/// Read `buf` fully, or report a clean end when the stream ends before its first byte.
fn read_full(reader: &mut impl Read, buf: &mut [u8]) -> Result<bool, LinkError> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) if filled == 0 => return Ok(false),
            Ok(0) => return Err(LinkError::Truncated),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(true)
}

/// Start the carrier thread: the preamble first when this side responds, then one frame after another.
fn spawn_reader<R: Read + Send + 'static>(mut reader: R, preamble: bool) -> Receiver<Event> {
    let (send, receive) = mpsc::sync_channel(4);
    std::thread::spawn(move || {
        if preamble {
            let mut bytes = [0u8; wire::PREAMBLE_LEN];
            let event = match read_full(&mut reader, &mut bytes) {
                Ok(true) => Event::Preamble(bytes),
                Ok(false) => Event::End,
                Err(e) => Event::Failed(e),
            };
            let stop = !matches!(event, Event::Preamble(_));
            if send.send(event).is_err() || stop {
                return;
            }
        }
        loop {
            let mut len = [0u8; 2];
            let event = match read_full(&mut reader, &mut len) {
                Ok(false) => Event::End,
                Err(e) => Event::Failed(e),
                Ok(true) => {
                    let mut body = vec![0u8; u16::from_be_bytes(len) as usize];
                    // An empty body reads as a whole frame; a body the stream ends inside is truncated.
                    match read_full(&mut reader, &mut body) {
                        Ok(true) => Event::Frame(body),
                        Ok(false) => Event::Failed(LinkError::Truncated),
                        Err(e) => Event::Failed(e),
                    }
                }
            };
            let stop = !matches!(event, Event::Frame(_));
            if send.send(event).is_err() || stop {
                return;
            }
        }
    });
    receive
}

/// The handshake's wait for the next event, bounded by the deadline.
fn next(events: &Receiver<Event>, deadline: Instant) -> Result<Event, LinkError> {
    match events.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(event) => Ok(event),
        Err(RecvTimeoutError::Timeout) => Err(LinkError::Timeout),
        Err(RecvTimeoutError::Disconnected) => Err(LinkError::Truncated),
    }
}

/// The next handshake message, no longer than version 1 allows.
fn handshake_message(events: &Receiver<Event>, deadline: Instant) -> Result<Vec<u8>, LinkError> {
    match next(events, deadline)? {
        Event::Frame(body) if body.len() > wire::MAX_HANDSHAKE_MESSAGE => {
            Err(LinkError::Handshake("a handshake message over 1024 bytes"))
        }
        Event::Frame(body) => Ok(body),
        Event::End => Err(LinkError::Truncated),
        Event::Failed(e) => Err(e),
        Event::Preamble(_) => Err(LinkError::Handshake("a second preamble")),
    }
}

/// The carrier's write half: where the link writes its frames, and how it ends that direction.
///
/// The link reads the carrier on a thread of its own, which holds the read half until the peer ends its direction.
/// Dropping the write half alone may then end nothing (two clones of one socket are one socket), so the link ends
/// its direction itself: after its close frame, after a failed write, and when its handshake fails. A failed link
/// writes nothing more.
pub trait Outbound: Write + Send + 'static {
    /// End this direction: the peer reads the end of the stream after the last byte written. The link drops the
    /// half right after, so a carrier whose write half closes when dropped has nothing to do here.
    fn end(&mut self) -> io::Result<()>;

    /// The link is over: its handshake failed, its reader failed, or both its halves are gone. End this direction
    /// and, where the carrier can, its read half too, so the link's reader thread stops now and not when the peer
    /// lets go. The default ends this direction only: over a carrier whose halves are apart, the reader stops when
    /// the peer ends its own.
    fn abort(&mut self) -> io::Result<()> {
        self.end()
    }
}

#[cfg(unix)]
impl Outbound for std::os::unix::net::UnixStream {
    fn end(&mut self) -> io::Result<()> {
        self.shutdown(std::net::Shutdown::Write)
    }

    /// One socket carries both halves, so shutting both stops the reader's read at once. Each direction is shut by a
    /// call of its own: once the peer has ended its direction, macOS refuses `Shutdown::Both` as not connected and
    /// leaves this one open. A direction refused that way is already shut, which is no error here.
    fn abort(&mut self) -> io::Result<()> {
        use std::net::Shutdown;
        let [write, read] = [Shutdown::Write, Shutdown::Read].map(|how| match self.shutdown(how) {
            Err(e) if e.kind() == io::ErrorKind::NotConnected => Ok(()),
            shut => shut,
        });
        write.and(read)
    }
}

fn send(writer: &mut impl Write, body: &[u8]) -> Result<(), LinkError> {
    writer.write_all(&wire::frame(body))?;
    writer.flush()?;
    Ok(())
}

/// This side's handshake payload, signed over the running hash just before it is written.
fn hello(key: &NodeKey, role: u8, handshake: &Handshake, options: &Options) -> Vec<u8> {
    let signed = options
        .protocol
        .signed_bytes(role, &handshake.hash(), &handshake.local_static());
    Hello {
        node_key: key.public(),
        signature: key.sign(&signed),
        highest: options.highest,
    }
    .encode()
}

/// The peer's payload, checked: never this node's own key, a strict signature over the static snow recorded for
/// it and the hash this side held before it read the message, and no downgrade.
fn check_hello(
    key: &NodeKey,
    payload: &[u8],
    role: u8,
    hash_before: &[u8],
    remote_static: Option<[u8; 32]>,
    options: &Options,
) -> Result<Hello, LinkError> {
    let hello = Hello::decode(payload)?;
    if hello.node_key == key.public() {
        return Err(LinkError::OwnKey);
    }
    let remote_static = remote_static.ok_or(LinkError::Handshake("no static key from the peer"))?;
    let signed = options
        .protocol
        .signed_bytes(role, hash_before, &remote_static);
    if !verify(&hello.node_key, &signed, &hello.signature) {
        return Err(LinkError::BadSignature);
    }
    let highest = hello.highest.min(options.highest);
    if highest > wire::VERSION {
        return Err(LinkError::Downgrade {
            used: wire::VERSION,
            highest,
        });
    }
    Ok(hello)
}

/// A handshake that went through: the peer's node key, the carrier's frames and the transport keys.
struct Handshaken {
    peer: [u8; 32],
    events: Receiver<Event>,
    transport: Transport,
}

/// The link over a handshake's outcome. A failed handshake aborts the carrier, so the peer reads the end whatever
/// still holds the carrier open, and this side's reader thread stops where the carrier lets it.
fn finish<W: Outbound>(
    outcome: Result<Handshaken, LinkError>,
    mut writer: W,
    options: &Options,
) -> Result<Link, LinkError> {
    match outcome {
        Ok(Handshaken {
            peer,
            events,
            transport,
        }) => Ok(Link::new(peer, events, writer, transport, options)),
        Err(e) => {
            let _ = writer.abort();
            Err(e)
        }
    }
}

/// Dial side: write the preamble, run XX, and accept only `peer`, the node key pinned for the peer this side
/// dialled.
pub fn initiate<R, W>(
    reader: R,
    mut writer: W,
    key: &NodeKey,
    peer: &[u8; 32],
    options: &Options,
) -> Result<Link, LinkError>
where
    R: Read + Send + 'static,
    W: Outbound,
{
    let outcome = initiate_on(reader, &mut writer, key, peer, options);
    finish(outcome, writer, options)
}

fn initiate_on<R>(
    reader: R,
    writer: &mut impl Write,
    key: &NodeKey,
    peer: &[u8; 32],
    options: &Options,
) -> Result<Handshaken, LinkError>
where
    R: Read + Send + 'static,
{
    let deadline = Instant::now() + options.timeout;
    if *peer == key.public() {
        return Err(LinkError::OwnKey);
    }
    let events = spawn_reader(reader, false);
    let preamble = options.protocol.preamble(wire::VERSION);
    writer.write_all(&preamble)?;
    let mut handshake = Handshake::new(true, &preamble)?;
    send(writer, &handshake.write(&[])?)?;
    let hash_1 = handshake.hash();
    let message_2 = handshake_message(&events, deadline)?;
    let payload = handshake.read(&message_2)?;
    let hello_2 = check_hello(
        key,
        &payload,
        wire::ROLE_RESPONDER,
        &hash_1,
        handshake.remote_static(),
        options,
    )?;
    if hello_2.node_key != *peer {
        return Err(LinkError::WrongKey);
    }
    let payload = hello(key, wire::ROLE_INITIATOR, &handshake, options);
    send(writer, &handshake.write(&payload)?)?;
    Ok(Handshaken {
        peer: hello_2.node_key,
        events,
        transport: handshake.finish()?,
    })
}

/// Listen side: read the preamble, run XX, and accept an initiator whose node key `pinned` holds.
pub fn respond<R, W>(
    reader: R,
    mut writer: W,
    key: &NodeKey,
    pinned: &dyn Fn(&[u8; 32]) -> bool,
    options: &Options,
) -> Result<Link, LinkError>
where
    R: Read + Send + 'static,
    W: Outbound,
{
    let outcome = respond_on(reader, &mut writer, key, pinned, options);
    finish(outcome, writer, options)
}

fn respond_on<R>(
    reader: R,
    writer: &mut impl Write,
    key: &NodeKey,
    pinned: &dyn Fn(&[u8; 32]) -> bool,
    options: &Options,
) -> Result<Handshaken, LinkError>
where
    R: Read + Send + 'static,
{
    let deadline = Instant::now() + options.timeout;
    let events = spawn_reader(reader, true);
    let preamble = match next(&events, deadline)? {
        Event::Preamble(bytes) => bytes,
        Event::End => return Err(LinkError::Truncated),
        Event::Failed(e) => return Err(e),
        Event::Frame(_) => return Err(LinkError::NotALink),
    };
    let version = options.protocol.preamble_version(&preamble)?;
    if version != wire::VERSION {
        return Err(LinkError::UnknownVersion(version));
    }
    let mut handshake = Handshake::new(false, &preamble)?;
    let message_1 = handshake_message(&events, deadline)?;
    if !handshake.read(&message_1)?.is_empty() {
        return Err(LinkError::Handshake("message 1 carries a payload"));
    }
    let payload = hello(key, wire::ROLE_RESPONDER, &handshake, options);
    send(writer, &handshake.write(&payload)?)?;
    let hash_2 = handshake.hash();
    let message_3 = handshake_message(&events, deadline)?;
    let payload = handshake.read(&message_3)?;
    let hello_3 = check_hello(
        key,
        &payload,
        wire::ROLE_INITIATOR,
        &hash_2,
        handshake.remote_static(),
        options,
    )?;
    if !pinned(&hello_3.node_key) {
        return Err(LinkError::Unpinned);
    }
    Ok(Handshaken {
        peer: hello_3.node_key,
        events,
        transport: handshake.finish()?,
    })
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The carrier's write half, which the writer writes through and either half may abort.
struct Carrier {
    out: Box<dyn Outbound>,
    aborted: bool,
}

impl Carrier {
    fn abort(&mut self) {
        if !self.aborted {
            self.aborted = true;
            let _ = self.out.abort();
        }
    }
}

/// What the link's two halves share beyond the keys: the carrier, and how far each half has gone. The half that goes
/// last aborts the carrier, and so does a reader that fails, so the reader thread stops whatever the peer holds
/// open. The flags sit outside the carrier's lock, so a half never waits on a write the other has in flight.
struct Shared {
    carrier: Mutex<Carrier>,
    /// The writer ended its direction: it closed, failed a write or was dropped.
    writer_closed: AtomicBool,
    /// The reader was dropped.
    reader_gone: AtomicBool,
    /// The reader failed: the link is over, and nothing more goes out.
    failed: AtomicBool,
}

impl Shared {
    fn abort(&self) {
        lock(&self.carrier).abort();
    }
}

/// An authenticated link: the peer's node key, and the plaintext stream each way.
pub struct Link {
    peer: [u8; 32],
    reader: LinkReader,
    writer: LinkWriter,
}

impl Link {
    fn new<W: Outbound>(
        peer: [u8; 32],
        events: Receiver<Event>,
        writer: W,
        transport: Transport,
        options: &Options,
    ) -> Link {
        let transport = Arc::new(Mutex::new(transport));
        let shared = Arc::new(Shared {
            carrier: Mutex::new(Carrier {
                out: Box::new(writer),
                aborted: false,
            }),
            writer_closed: AtomicBool::new(false),
            reader_gone: AtomicBool::new(false),
            failed: AtomicBool::new(false),
        });
        Link {
            peer,
            reader: LinkReader {
                events,
                transport: Arc::clone(&transport),
                shared: Arc::clone(&shared),
                buffer: Vec::new(),
                at: 0,
                state: None,
            },
            writer: LinkWriter {
                shared,
                transport,
                sent: 0,
                max_frames: options.max_frames,
                closed: false,
            },
        }
    }

    /// The peer's node public key, the one its pin holds.
    pub fn peer(&self) -> [u8; 32] {
        self.peer
    }

    /// The two halves, for a reader and a writer on different threads.
    pub fn split(self) -> (LinkReader, LinkWriter) {
        (self.reader, self.writer)
    }
}

/// The plaintext the peer sends. It ends (`Ok(0)`) only after the peer's close frame and a clean end of the stream;
/// every other end is an error, and an error is final: it closes the writer too and aborts the carrier.
pub struct LinkReader {
    events: Receiver<Event>,
    transport: Arc<Mutex<Transport>>,
    shared: Arc<Shared>,
    buffer: Vec<u8>,
    at: usize,
    /// None while open; Some(Ok) once closed cleanly; Some(Err) once failed.
    state: Option<Result<(), LinkError>>,
}

impl LinkReader {
    fn fail(&mut self, error: LinkError) -> io::Error {
        self.state = Some(Err(error.clone()));
        self.shared.failed.store(true, Ordering::SeqCst);
        // A writer with a write in flight holds the carrier: it sees the failure when the write returns, and aborts.
        match self.shared.carrier.try_lock() {
            Ok(mut carrier) => carrier.abort(),
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner().abort(),
            Err(TryLockError::WouldBlock) => {}
        }
        error.into()
    }

    /// After the close frame the stream must end there.
    fn after_close(&mut self) -> io::Result<usize> {
        match self.events.recv() {
            Ok(Event::End) | Err(_) => {
                self.state = Some(Ok(()));
                Ok(0)
            }
            Ok(Event::Failed(LinkError::Truncated) | Event::Frame(_) | Event::Preamble(_)) => {
                Err(self.fail(LinkError::AfterClose))
            }
            Ok(Event::Failed(e)) => Err(self.fail(e)),
        }
    }
}

impl Drop for LinkReader {
    /// A reader dropped after its writer ended is the last half: it aborts the carrier. Before then the writer's own
    /// end does it.
    fn drop(&mut self) {
        self.shared.reader_gone.store(true, Ordering::SeqCst);
        if self.shared.writer_closed.load(Ordering::SeqCst) {
            self.shared.abort();
        }
    }
}

impl Read for LinkReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.at < self.buffer.len() {
                let n = out.len().min(self.buffer.len() - self.at);
                out[..n].copy_from_slice(&self.buffer[self.at..self.at + n]);
                self.at += n;
                return Ok(n);
            }
            match &self.state {
                Some(Ok(())) => return Ok(0),
                Some(Err(e)) => return Err(e.clone().into()),
                None => {}
            }
            if out.is_empty() {
                return Ok(0);
            }
            let frame = match self.events.recv() {
                Ok(Event::Frame(frame)) => frame,
                Ok(Event::End) | Err(_) => return Err(self.fail(LinkError::Truncated)),
                Ok(Event::Failed(e)) => return Err(self.fail(e)),
                Ok(Event::Preamble(_)) => {
                    return Err(self.fail(LinkError::Malformed("a preamble mid-link")));
                }
            };
            let opened = lock(&self.transport).open(&frame);
            let mut plaintext = match opened {
                Ok(plaintext) => plaintext,
                Err(e) => return Err(self.fail(e)),
            };
            match plaintext.first() {
                None => return Err(self.fail(LinkError::Malformed("an empty plaintext"))),
                Some(&wire::KIND_DATA) if plaintext.len() == 1 => {
                    return Err(self.fail(LinkError::Malformed("a data frame with no data")));
                }
                Some(&wire::KIND_DATA) => {
                    plaintext.remove(0);
                    self.buffer = plaintext;
                    self.at = 0;
                }
                Some(&wire::KIND_CLOSE) if plaintext.len() == 1 => return self.after_close(),
                Some(&wire::KIND_CLOSE) => {
                    return Err(self.fail(LinkError::Malformed("a close frame with a body")));
                }
                Some(_) => return Err(self.fail(LinkError::Malformed("an unknown kind byte"))),
            }
        }
    }
}

/// The plaintext this side sends. One writer, so frames are sealed and written in one order. Closing or dropping it
/// sends the close frame and ends this direction; until then the peer would read the end as truncated. Once its
/// reader has failed it sends nothing more, its close frame included.
pub struct LinkWriter {
    shared: Arc<Shared>,
    transport: Arc<Mutex<Transport>>,
    sent: u64,
    max_frames: u64,
    closed: bool,
}

impl LinkWriter {
    fn seal_and_send(&mut self, plaintext: &[u8]) -> Result<(), LinkError> {
        let sent = {
            let mut carrier = lock(&self.shared.carrier);
            if self.shared.failed.load(Ordering::SeqCst) {
                carrier.abort();
                return Err(LinkError::Closed);
            }
            let sealed = lock(&self.transport).seal(plaintext)?;
            self.sent += 1;
            send(&mut carrier.out, &sealed)
        };
        // A reader that failed while this write held the carrier left the abort to it.
        if self.shared.failed.load(Ordering::SeqCst) {
            self.shared.abort();
        }
        sent
    }

    /// End this direction. When the reader is gone or failed, this is the last of the link: abort the carrier.
    fn end(&mut self) -> io::Result<()> {
        let mut carrier = lock(&self.shared.carrier);
        let ended = carrier.out.end();
        self.shared.writer_closed.store(true, Ordering::SeqCst);
        if self.shared.reader_gone.load(Ordering::SeqCst)
            || self.shared.failed.load(Ordering::SeqCst)
        {
            carrier.abort();
        }
        ended
    }

    /// Send the close frame, the authenticated end of this side's stream, then end this direction of the carrier.
    pub fn close(&mut self) -> Result<(), LinkError> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        let sent = self.seal_and_send(&[wire::KIND_CLOSE]);
        let ended = self.end();
        sent?;
        ended.map_err(LinkError::from)
    }

    /// A failed write: nothing more goes out, and the peer reads the end.
    fn fail(&mut self) {
        self.closed = true;
        let _ = self.end();
    }

    /// How many frames this side has sent.
    pub fn sent(&self) -> u64 {
        self.sent
    }
}

impl Write for LinkWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.closed {
            return Err(LinkError::Closed.into());
        }
        if self.shared.failed.load(Ordering::SeqCst) {
            self.fail();
            return Err(LinkError::Closed.into());
        }
        if data.is_empty() {
            return Ok(0);
        }
        if self.sent + 1 >= self.max_frames {
            self.close()?;
            return Err(LinkError::Exhausted.into());
        }
        let n = data.len().min(wire::MAX_DATA);
        let mut plaintext = Vec::with_capacity(n + 1);
        plaintext.push(wire::KIND_DATA);
        plaintext.extend_from_slice(&data[..n]);
        if let Err(e) = self.seal_and_send(&plaintext) {
            self.fail();
            return Err(e.into());
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        lock(&self.shared.carrier).out.flush()
    }
}

impl Drop for LinkWriter {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::net::UnixStream;

    use super::*;

    fn key() -> NodeKey {
        NodeKey::generate().unwrap()
    }

    /// A socket pair whose reads and writes give up after 10 s, on every clone: a regression fails the test
    /// instead of hanging the run.
    fn sockets() -> (UnixStream, UnixStream) {
        let (a, b) = UnixStream::pair().unwrap();
        for s in [&a, &b] {
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
        }
        (a, b)
    }

    /// A linked pair over a socket pair: (initiator, responder).
    fn pair() -> (Link, Link) {
        let (a, b) = sockets();
        let (ik, rk) = (key(), key());
        let (i_pub, r_pub) = (ik.public(), rk.public());
        let responder = std::thread::spawn(move || {
            respond(
                b.try_clone().unwrap(),
                b,
                &rk,
                &move |k: &[u8; 32]| *k == i_pub,
                &Options::default(),
            )
            .unwrap()
        });
        let initiator =
            initiate(a.try_clone().unwrap(), a, &ik, &r_pub, &Options::default()).unwrap();
        (initiator, responder.join().unwrap())
    }

    fn signed_hello(
        signer: &NodeKey,
        role: u8,
        hash: &[u8],
        static_key: &[u8; 32],
        highest: u16,
    ) -> Vec<u8> {
        let signature = signer.sign(&wire::signed_bytes(role, hash, static_key));
        Hello {
            node_key: signer.public(),
            signature,
            highest,
        }
        .encode()
    }

    #[test]
    fn a_valid_signature_over_another_static_another_hash_or_another_role_does_not_verify() {
        let (local, peer) = (key(), key());
        let (hash, other_hash) = ([7u8; 32], [8u8; 32]);
        let (static_key, other_static) = ([1u8; 32], [2u8; 32]);
        let options = Options::default();
        let check = |payload: &[u8]| {
            check_hello(
                &local,
                payload,
                wire::ROLE_RESPONDER,
                &hash,
                Some(static_key),
                &options,
            )
        };
        let other = signed_hello(&peer, wire::ROLE_RESPONDER, &hash, &other_static, 1);
        assert_eq!(
            check(&other),
            Err(LinkError::BadSignature),
            "a signature over another static"
        );
        let other = signed_hello(&peer, wire::ROLE_RESPONDER, &other_hash, &static_key, 1);
        assert_eq!(
            check(&other),
            Err(LinkError::BadSignature),
            "a signature over another handshake hash"
        );
        let other = signed_hello(&peer, wire::ROLE_INITIATOR, &hash, &static_key, 1);
        assert_eq!(
            check(&other),
            Err(LinkError::BadSignature),
            "the initiator's signature reflected back"
        );
        // Twin: the signature over exactly what the receiver holds.
        let good = signed_hello(&peer, wire::ROLE_RESPONDER, &hash, &static_key, 1);
        assert_eq!(check(&good).unwrap().node_key, peer.public());
    }

    #[test]
    fn the_receiver_refuses_its_own_key_and_a_peer_with_no_static() {
        let local = key();
        let options = Options::default();
        let own = signed_hello(&local, wire::ROLE_INITIATOR, &[7; 32], &[1; 32], 1);
        assert_eq!(
            check_hello(
                &local,
                &own,
                wire::ROLE_INITIATOR,
                &[7; 32],
                Some([1; 32]),
                &options
            ),
            Err(LinkError::OwnKey)
        );
        let other = signed_hello(&key(), wire::ROLE_INITIATOR, &[7; 32], &[1; 32], 1);
        assert_eq!(
            check_hello(
                &local,
                &other,
                wire::ROLE_INITIATOR,
                &[7; 32],
                None,
                &options
            ),
            Err(LinkError::Handshake("no static key from the peer"))
        );
    }

    #[test]
    fn message_1_with_a_payload_is_refused_and_without_one_the_responder_answers() {
        for payload in [&b"x"[..], &b""[..]] {
            let (mut peer, b) = sockets();
            let preamble = wire::preamble(wire::VERSION);
            peer.write_all(&preamble).unwrap();
            let mut handshake = Handshake::new(true, &preamble).unwrap();
            peer.write_all(&wire::frame(&handshake.write(payload).unwrap()))
                .unwrap();
            let options = Options {
                timeout: Duration::from_millis(300),
                ..Options::default()
            };
            let k = key();
            let result = respond(b.try_clone().unwrap(), b, &k, &|_| true, &options);
            match payload {
                b"x" => assert_eq!(
                    result.err(),
                    Some(LinkError::Handshake("message 1 carries a payload"))
                ),
                // Twin: an empty payload goes on; the responder writes message 2 and waits for message 3.
                _ => {
                    assert_eq!(result.err(), Some(LinkError::Timeout));
                    let mut len = [0u8; 2];
                    peer.read_exact(&mut len).unwrap();
                    assert!(u16::from_be_bytes(len) > 0, "message 2 was written");
                }
            }
        }
    }

    #[test]
    fn a_frame_no_version_1_sender_writes_closes_the_link() {
        for (plaintext, why) in [
            (&[][..], "an empty plaintext"),
            (&[wire::KIND_DATA][..], "a data frame with no data"),
            (&[wire::KIND_CLOSE, 9][..], "a close frame with a body"),
            (&[7, 1][..], "an unknown kind byte"),
        ] {
            let (initiator, responder) = pair();
            let (_ir, mut iw) = initiator.split();
            let (mut rr, _rw) = responder.split();
            iw.seal_and_send(plaintext).unwrap();
            let mut out = [0u8; 8];
            assert_eq!(
                rr.read(&mut out).map_err(LinkError::from),
                Err(LinkError::Malformed(why))
            );
            std::mem::forget(iw);
        }
        // Twin: a data frame with one byte reads as that byte.
        let (initiator, responder) = pair();
        let (_ir, mut iw) = initiator.split();
        let (mut rr, _rw) = responder.split();
        iw.seal_and_send(&[wire::KIND_DATA, b'x']).unwrap();
        let mut out = [0u8; 8];
        assert_eq!(rr.read(&mut out).unwrap(), 1);
        assert_eq!(out[0], b'x');
    }
}
