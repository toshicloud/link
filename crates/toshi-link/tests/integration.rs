//! The link over a real byte stream, with a relay in the middle that can drop, duplicate, reorder, alter or cut
//! frames: nodes trust each other only through keys pinned at pairing. Every hostile case
//! has its twin, the same setup without the attack, which must link.
//!
//! "Sent" is counted at the relay: a refused link carries no application byte, and from a refused initiator no
//! message 3 (the responder must send message 2 before it knows who dialled).

#![cfg(unix)]

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use toshi_link::wire::{self, MAX_DATA};
use toshi_link::{Link, LinkError, LinkReader, Options, WireProtocol, initiate, respond};
use toshi_node_key::NodeKey;

fn key() -> NodeKey {
    NodeKey::generate().unwrap()
}

/// How long any socket read or write in these tests may wait: far above what a passing test takes.
const WAIT: Duration = Duration::from_secs(10);

/// A connected socket pair whose reads and writes give up after [`WAIT`]. The bound is the socket's, so it holds
/// on every clone: the link's reader thread, the relay's pumps (and so their joins) and the test's own reads. A
/// regression then fails its test instead of hanging the run.
fn pair() -> (UnixStream, UnixStream) {
    let (a, b) = UnixStream::pair().unwrap();
    for s in [&a, &b] {
        s.set_read_timeout(Some(WAIT)).unwrap();
        s.set_write_timeout(Some(WAIT)).unwrap();
    }
    (a, b)
}

/// What the relay does with one frame.
enum Act {
    Pass,
    /// Write these raw bytes instead (framing included).
    Raw(Vec<u8>),
    /// Write these raw bytes, then end the stream.
    RawThenEnd(Vec<u8>),
    /// End the stream without forwarding.
    End,
}

type Hook = Box<dyn FnMut(usize, &[u8]) -> Act + Send>;

fn pass() -> Hook {
    Box::new(|_, _| Act::Pass)
}

/// The frames each direction carried, in order, after the preamble.
#[derive(Default)]
struct Tap {
    from_initiator: Vec<Vec<u8>>,
    from_responder: Vec<Vec<u8>>,
}

fn read_exact_or_end(r: &mut UnixStream, buf: &mut [u8]) -> bool {
    r.read_exact(buf).is_ok()
}

/// Forward `from` to `to` frame by frame through `hook`, recording each frame it read.
fn pump(
    mut from: UnixStream,
    mut to: UnixStream,
    preamble: bool,
    mut hook: Hook,
    tap: Arc<Mutex<Tap>>,
    initiator: bool,
) {
    if preamble {
        let mut p = [0u8; wire::PREAMBLE_LEN];
        if !read_exact_or_end(&mut from, &mut p) || to.write_all(&p).is_err() {
            let _ = to.shutdown(std::net::Shutdown::Write);
            return;
        }
    }
    let mut index = 0;
    loop {
        let mut len = [0u8; 2];
        if !read_exact_or_end(&mut from, &mut len) {
            break;
        }
        let mut body = vec![0u8; u16::from_be_bytes(len) as usize];
        if !read_exact_or_end(&mut from, &mut body) {
            break;
        }
        {
            let mut tap = tap.lock().unwrap();
            if initiator {
                tap.from_initiator.push(body.clone())
            } else {
                tap.from_responder.push(body.clone())
            }
        }
        let act = hook(index, &body);
        index += 1;
        let ok = match act {
            Act::Pass => to.write_all(&wire::frame(&body)).is_ok(),
            Act::Raw(bytes) => to.write_all(&bytes).is_ok(),
            Act::RawThenEnd(bytes) => {
                let _ = to.write_all(&bytes);
                false
            }
            Act::End => false,
        };
        if !ok {
            break;
        }
    }
    let _ = to.shutdown(std::net::Shutdown::Write);
}

/// A responder and an initiator joined through the relay.
struct Run {
    initiator: Result<Link, LinkError>,
    responder: Result<Link, LinkError>,
    tap: Arc<Mutex<Tap>>,
    /// The relay's pumps: from the initiator, and from the responder. A refused side drops its stream, so its
    /// pump ends; joining it first means a stray frame cannot hide from the count.
    pumps: [Option<JoinHandle<()>>; 2],
}

/// The frames the refused initiator sent, counted once its stream has ended.
fn refused_initiator_sent(run: &mut Run) -> usize {
    run.pumps[0].take().unwrap().join().unwrap();
    sent_by_initiator(&run.tap)
}

/// The frames the refused responder sent, counted once its stream has ended.
fn refused_responder_sent(run: &mut Run) -> usize {
    run.pumps[1].take().unwrap().join().unwrap();
    sent_by_responder(&run.tap)
}

/// How many frames the initiator and the responder sent, as the relay saw them.
fn sent_by_initiator(tap: &Mutex<Tap>) -> usize {
    tap.lock().unwrap().from_initiator.len()
}

fn sent_by_responder(tap: &Mutex<Tap>) -> usize {
    tap.lock().unwrap().from_responder.len()
}

struct Setup {
    initiator_key: NodeKey,
    responder_key: NodeKey,
    /// The key the initiator expects of the responder.
    expect: [u8; 32],
    /// The keys the responder accepts.
    pins: Vec<[u8; 32]>,
    initiator_options: Options,
    responder_options: Options,
    to_responder: Hook,
    to_initiator: Hook,
}

impl Setup {
    fn new() -> Setup {
        let (initiator_key, responder_key) = (key(), key());
        let expect = responder_key.public();
        let pins = vec![initiator_key.public()];
        Setup {
            initiator_key,
            responder_key,
            expect,
            pins,
            initiator_options: Options::default(),
            responder_options: Options::default(),
            to_responder: pass(),
            to_initiator: pass(),
        }
    }

    fn run(self) -> Run {
        let (i_side, relay_i) = pair();
        let (relay_r, r_side) = pair();
        let tap = Arc::new(Mutex::new(Tap::default()));
        let mut pumps: Vec<JoinHandle<()>> = vec![
            {
                let (from, to, tap) = (
                    relay_i.try_clone().unwrap(),
                    relay_r.try_clone().unwrap(),
                    Arc::clone(&tap),
                );
                let hook = self.to_responder;
                std::thread::spawn(move || pump(from, to, true, hook, tap, true))
            },
            {
                let (from, to, tap) = (relay_r, relay_i, Arc::clone(&tap));
                let hook = self.to_initiator;
                std::thread::spawn(move || pump(from, to, false, hook, tap, false))
            },
        ];
        let (responder_key, pins, options) =
            (self.responder_key, self.pins, self.responder_options);
        // A refused side's carrier is shut, as a transport does when its link fails: the link's reader thread
        // stops, and the relay sees the end.
        let responder = std::thread::spawn(move || {
            let pinned = move |k: &[u8; 32]| pins.contains(k);
            let shut = r_side.try_clone().unwrap();
            let result = respond(
                r_side.try_clone().unwrap(),
                r_side,
                &responder_key,
                &pinned,
                &options,
            );
            if result.is_err() {
                let _ = shut.shutdown(std::net::Shutdown::Both);
            }
            (result, responder_key)
        });
        let shut = i_side.try_clone().unwrap();
        let initiator = initiate(
            i_side.try_clone().unwrap(),
            i_side,
            &self.initiator_key,
            &self.expect,
            &self.initiator_options,
        );
        if initiator.is_err() {
            let _ = shut.shutdown(std::net::Shutdown::Both);
        }
        let (responder, _key) = responder.join().unwrap();
        let from_responder = pumps.pop();
        let from_initiator = pumps.pop();
        Run {
            initiator,
            responder,
            tap,
            pumps: [from_initiator, from_responder],
        }
    }
}

fn err<T>(result: Result<T, LinkError>) -> LinkError {
    match result {
        Ok(_) => panic!("expected the link to fail"),
        Err(e) => e,
    }
}

fn read_all(link: Link) -> (Result<Vec<u8>, LinkError>, toshi_link::LinkWriter) {
    let (mut reader, writer) = link.split();
    let mut out = Vec::new();
    let result = reader
        .read_to_end(&mut out)
        .map(|_| out)
        .map_err(LinkError::from);
    (result, writer)
}

#[test]
fn a_pinned_peer_links_both_ways_and_the_close_frame_ends_the_stream() {
    let setup = Setup::new();
    let (i_pub, r_pub) = (setup.initiator_key.public(), setup.responder_key.public());
    let run = Setup { ..setup }.run();
    let (initiator, responder) = (run.initiator.unwrap(), run.responder.unwrap());
    assert_eq!(initiator.peer(), r_pub);
    assert_eq!(responder.peer(), i_pub);
    let (mut ir, mut iw) = initiator.split();
    let (mut rr, mut rw) = responder.split();
    iw.write_all(b"hello from the initiator").unwrap();
    rw.write_all(b"and from the responder").unwrap();
    let mut buf = vec![0u8; 24];
    rr.read_exact(&mut buf).unwrap();
    assert_eq!(buf, b"hello from the initiator");
    let mut buf = vec![0u8; 22];
    ir.read_exact(&mut buf).unwrap();
    assert_eq!(buf, b"and from the responder");
    drop(iw);
    let mut rest = Vec::new();
    assert_eq!(
        rr.read_to_end(&mut rest).unwrap(),
        0,
        "the close frame then the end: a clean end"
    );
}

#[test]
fn an_unpinned_initiator_is_refused_after_message_3_and_the_responder_sends_nothing_more() {
    let mut setup = Setup::new();
    setup.pins = vec![key().public()];
    let mut run = setup.run();
    assert_eq!(
        err(run.responder.as_ref().map(|_| ()).map_err(Clone::clone)),
        LinkError::Unpinned
    );
    assert_eq!(
        refused_responder_sent(&mut run),
        1,
        "message 2 only: no application byte"
    );
    // Twin: the same initiator, pinned, links.
    let run = Setup::new().run();
    assert!(run.responder.is_ok() && run.initiator.is_ok());
}

#[test]
fn a_pinned_peer_whose_key_changed_is_refused_by_both_sides() {
    // The initiator dials a name pinned to an old key; the node there now has a new one.
    let mut setup = Setup::new();
    setup.expect = key().public();
    let mut run = setup.run();
    assert_eq!(
        err(run.initiator.as_ref().map(|_| ()).map_err(Clone::clone)),
        LinkError::WrongKey
    );
    assert_eq!(
        refused_initiator_sent(&mut run),
        1,
        "message 1 only: no message 3, so the initiator's key never leaves"
    );
    // The responder pinned the initiator's old key; the initiator comes back with a new one.
    let mut setup = Setup::new();
    let old = setup.initiator_key.public();
    setup.initiator_key = key();
    setup.pins = vec![old];
    let run = setup.run();
    assert_eq!(err(run.responder), LinkError::Unpinned);
    // Twin: keys unchanged, both sides link, and the initiator sends message 3.
    let run = Setup::new().run();
    assert!(run.initiator.is_ok() && run.responder.is_ok());
    assert_eq!(sent_by_initiator(&run.tap), 2);
}

#[test]
fn a_frame_cut_inside_or_a_stream_cut_between_frames_reads_as_truncated() {
    // Frames from the initiator: 0 is message 1, 1 is message 3, 2 the first data frame, 3 the second.
    for cut_inside in [true, false] {
        let mut setup = Setup::new();
        setup.to_responder = Box::new(move |i, body| match (i, cut_inside) {
            (2, true) => Act::RawThenEnd(wire::frame(body)[..body.len() / 2].to_vec()),
            (3, false) => Act::End,
            _ => Act::Pass,
        });
        let run = setup.run();
        let (_ir, mut iw) = run.initiator.unwrap().split();
        iw.write_all(b"first").unwrap();
        iw.write_all(b"second").unwrap();
        let (result, _w) = read_all(run.responder.unwrap());
        assert_eq!(
            result,
            Err(LinkError::Truncated),
            "cut inside a frame: {cut_inside}"
        );
        std::mem::forget(iw);
    }
    // Twin: the same stream with its close frame ends cleanly with both writes.
    let run = Setup::new().run();
    let (_ir, mut iw) = run.initiator.unwrap().split();
    iw.write_all(b"first").unwrap();
    iw.write_all(b"second").unwrap();
    iw.close().unwrap();
    let (result, _w) = read_all(run.responder.unwrap());
    assert_eq!(result.unwrap(), b"firstsecond");
}

#[test]
fn a_replayed_reordered_or_altered_frame_fails_to_decrypt_and_ends_the_link() {
    let attacks: Vec<(&str, Hook)> = vec![
        ("replayed", {
            let mut first = None;
            Box::new(move |i, body| {
                if i == 2 {
                    first = Some(body.to_vec());
                }
                match (i, &first) {
                    (3, Some(f)) => Act::Raw([wire::frame(f), wire::frame(body)].concat()),
                    _ => Act::Pass,
                }
            })
        }),
        ("reordered", {
            let mut held = None;
            Box::new(move |i, body| match i {
                2 => {
                    held = Some(body.to_vec());
                    Act::Raw(Vec::new())
                }
                3 => Act::Raw([wire::frame(body), wire::frame(held.as_deref().unwrap())].concat()),
                _ => Act::Pass,
            })
        }),
        (
            "altered",
            Box::new(|i, body| {
                if i == 2 {
                    let mut b = body.to_vec();
                    b[0] ^= 0x01;
                    Act::Raw(wire::frame(&b))
                } else {
                    Act::Pass
                }
            }),
        ),
    ];
    for (name, hook) in attacks {
        let mut setup = Setup::new();
        setup.to_responder = hook;
        let run = setup.run();
        let (_ir, mut iw) = run.initiator.unwrap().split();
        iw.write_all(b"one").unwrap();
        iw.write_all(b"two").unwrap();
        iw.close().unwrap();
        let (mut rr, _rw) = run.responder.unwrap().split();
        let mut out = Vec::new();
        let result = rr.read_to_end(&mut out).map_err(LinkError::from);
        assert_eq!(result, Err(LinkError::Decrypt), "{name}");
        assert!(
            out.is_empty() || out == b"one",
            "{name}: nothing from the bad frame is delivered"
        );
        let mut more = [0u8; 4];
        assert_eq!(
            rr.read(&mut more).map_err(LinkError::from),
            Err(LinkError::Decrypt),
            "{name}: the error is final"
        );
    }
}

#[test]
fn a_payload_of_65518_bytes_leaves_as_one_frame_and_65519_as_two() {
    for (len, frames) in [(MAX_DATA, 1u64), (MAX_DATA + 1, 2)] {
        let run = Setup::new().run();
        let (_ir, mut iw) = run.initiator.unwrap().split();
        let data = vec![0x5au8; len];
        let writer = std::thread::spawn(move || {
            iw.write_all(&data).unwrap();
            let sent = iw.sent();
            iw.close().unwrap();
            sent
        });
        let (result, _w) = read_all(run.responder.unwrap());
        assert_eq!(result.unwrap().len(), len);
        assert_eq!(writer.join().unwrap(), frames, "{len} bytes");
    }
}

#[test]
fn a_handshake_message_over_1024_bytes_closes_the_link() {
    let mut setup = Setup::new();
    setup.to_responder = Box::new(|i, body| {
        if i == 0 {
            let mut big = body.to_vec();
            big.resize(wire::MAX_HANDSHAKE_MESSAGE + 1, 0);
            Act::Raw(wire::frame(&big))
        } else {
            Act::Pass
        }
    });
    let mut run = setup.run();
    assert_eq!(
        err(run.responder.as_ref().map(|_| ()).map_err(Clone::clone)),
        LinkError::Handshake("a handshake message over 1024 bytes")
    );
    assert_eq!(refused_responder_sent(&mut run), 0);
}

#[test]
fn a_handshake_that_stalls_is_closed_at_its_bound() {
    let bound = Duration::from_millis(300);
    // A responder whose peer opens the stream and says nothing.
    let (quiet, r_side) = pair();
    let k = key();
    let started = Instant::now();
    let result = respond(
        r_side.try_clone().unwrap(),
        r_side,
        &k,
        &|_| true,
        &Options {
            timeout: bound,
            ..Options::default()
        },
    );
    assert_eq!(err(result), LinkError::Timeout);
    assert!(
        started.elapsed() < bound * 10,
        "closed near its bound, not later"
    );
    // An initiator whose responder never answers.
    let (i_side, silent) = pair();
    let started = Instant::now();
    let result = initiate(
        i_side.try_clone().unwrap(),
        i_side,
        &k,
        &key().public(),
        &Options {
            timeout: bound,
            ..Options::default()
        },
    );
    assert_eq!(err(result), LinkError::Timeout);
    assert!(started.elapsed() < bound * 10);
    drop((quiet, silent));
    // Twin: a peer that answers within the same bound links.
    let mut setup = Setup::new();
    setup.initiator_options.timeout = Duration::from_secs(5);
    setup.responder_options.timeout = Duration::from_secs(5);
    let run = setup.run();
    assert!(run.initiator.is_ok() && run.responder.is_ok());
}

#[test]
fn a_preamble_of_an_unknown_version_or_another_protocol_is_closed_before_any_noise_byte() {
    for (preamble, expected) in [
        (wire::preamble(2), LinkError::UnknownVersion(2)),
        (wire::preamble(0), LinkError::UnknownVersion(0)),
        (*b"SSH-2.0-x\r\n\0", LinkError::NotALink),
    ] {
        let (mut peer, r_side) = pair();
        peer.write_all(&preamble).unwrap();
        peer.write_all(&wire::frame(&[0u8; 32])).unwrap();
        let k = key();
        let result = respond(
            r_side.try_clone().unwrap(),
            r_side,
            &k,
            &|_| true,
            &Options::default(),
        );
        assert_eq!(err(result), expected);
        let mut written = Vec::new();
        peer.read_to_end(&mut written).unwrap();
        assert!(
            written.is_empty(),
            "{expected:?}: the responder wrote no byte"
        );
    }
    // Twin: version 1's preamble goes on to the handshake, which a real initiator completes.
    let run = Setup::new().run();
    assert!(run.responder.is_ok());
}

#[test]
fn bytes_after_the_close_frame_are_an_error_and_never_delivered() {
    for extra in [vec![0u8], wire::frame(&[1u8; 40])] {
        let mut setup = Setup::new();
        setup.to_responder = Box::new(move |i, body| {
            if i == 3 {
                Act::Raw([wire::frame(body), extra.clone()].concat())
            } else {
                Act::Pass
            }
        });
        let run = setup.run();
        let (_ir, mut iw) = run.initiator.unwrap().split();
        iw.write_all(b"data").unwrap();
        iw.close().unwrap();
        drop(iw);
        let (mut rr, _rw) = run.responder.unwrap().split();
        let mut out = Vec::new();
        let result = rr.read_to_end(&mut out).map_err(LinkError::from);
        assert_eq!(result, Err(LinkError::AfterClose));
        assert_eq!(
            out, b"data",
            "what came before the close is delivered, nothing after"
        );
    }
    // Twin: the close frame, then the end of the stream.
    let run = Setup::new().run();
    let (_ir, mut iw) = run.initiator.unwrap().split();
    iw.write_all(b"data").unwrap();
    drop(iw);
    let (result, _w) = read_all(run.responder.unwrap());
    assert_eq!(result.unwrap(), b"data");
}

#[test]
fn a_side_whose_nonces_run_out_sends_its_close_frame_and_ends_the_link() {
    // max_frames counts every frame this side sends, its close included: 3 leaves room for two data frames.
    for (max_frames, third_ok) in [(3u64, false), (4, true)] {
        let mut setup = Setup::new();
        setup.initiator_options.max_frames = max_frames;
        let run = setup.run();
        let (_ir, mut iw) = run.initiator.unwrap().split();
        iw.write_all(b"one").unwrap();
        iw.write_all(b"two").unwrap();
        let third = iw.write_all(b"three").map_err(LinkError::from);
        assert_eq!(third.is_ok(), third_ok, "max_frames {max_frames}");
        if !third_ok {
            assert_eq!(third, Err(LinkError::Exhausted));
            assert_eq!(
                iw.sent(),
                max_frames,
                "the last nonce went to the close frame"
            );
            assert_eq!(
                iw.write_all(b"four").map_err(LinkError::from),
                Err(LinkError::Closed)
            );
        }
        drop(iw);
        let (result, _w) = read_all(run.responder.unwrap());
        assert_eq!(
            result.unwrap(),
            if third_ok {
                &b"onetwothree"[..]
            } else {
                &b"onetwo"[..]
            }
        );
    }
}

#[test]
fn both_sides_speaking_a_higher_version_over_version_1_is_refused_as_a_downgrade() {
    let mut setup = Setup::new();
    setup.initiator_options.highest = 2;
    setup.responder_options.highest = 2;
    let mut run = setup.run();
    assert_eq!(
        err(run.initiator.as_ref().map(|_| ()).map_err(Clone::clone)),
        LinkError::Downgrade {
            used: 1,
            highest: 2
        }
    );
    assert_eq!(
        refused_initiator_sent(&mut run),
        1,
        "refused before message 3"
    );
    // Twin: only one side speaks version 2, so version 1 is the best they share.
    let mut setup = Setup::new();
    setup.initiator_options.highest = 2;
    let run = setup.run();
    assert!(run.initiator.is_ok() && run.responder.is_ok());
}

#[test]
fn a_node_never_links_to_its_own_key() {
    let k = key();
    let (i_side, _other) = pair();
    let result = initiate(
        i_side.try_clone().unwrap(),
        i_side,
        &k,
        &k.public(),
        &Options::default(),
    );
    assert_eq!(err(result), LinkError::OwnKey);
}

#[test]
fn a_custom_wire_protocol_links_matching_peers_and_rejects_mismatched_magic_or_label() {
    const PROTO_A: WireProtocol = WireProtocol::new(b"app-a-link", b"app-a link v1 static key");
    const PROTO_B: WireProtocol = WireProtocol::new(b"app-b-link", b"app-a link v1 static key");
    const PROTO_C: WireProtocol = WireProtocol::new(b"app-a-link", b"app-c link v1 static key");

    // Matching custom protocol links cleanly both ways.
    let mut setup = Setup::new();
    setup.initiator_options.protocol = PROTO_A;
    setup.responder_options.protocol = PROTO_A;
    let run = setup.run();
    let (initiator, responder) = (run.initiator.unwrap(), run.responder.unwrap());
    let (_ir, mut iw) = initiator.split();
    iw.write_all(b"custom-proto-ok").unwrap();
    drop(iw);
    let (result, _rw) = read_all(responder);
    assert_eq!(result.unwrap(), b"custom-proto-ok");

    // Mismatched preamble magic is rejected before any Noise byte leaves the responder.
    let mut setup = Setup::new();
    setup.initiator_options.protocol = PROTO_A;
    setup.responder_options.protocol = PROTO_B;
    let mut run = setup.run();
    assert_eq!(
        err(run.responder.as_ref().map(|_| ()).map_err(Clone::clone)),
        LinkError::NotALink
    );
    assert_eq!(refused_responder_sent(&mut run), 0);

    // Matching magic with mismatched signature label fails signature verification before message 3.
    let mut setup = Setup::new();
    setup.initiator_options.protocol = PROTO_A;
    setup.responder_options.protocol = PROTO_C;
    let mut run = setup.run();
    assert_eq!(
        err(run.initiator.as_ref().map(|_| ()).map_err(Clone::clone)),
        LinkError::BadSignature
    );
    assert_eq!(
        refused_initiator_sent(&mut run),
        1,
        "message 1 only: no message 3"
    );
}

/// The responder's read half, which its reader thread owns until it stops. The fields drop in this order, so once
/// `_running` disconnects, the thread has let go of the carrier.
struct ReadHalf {
    carrier: UnixStream,
    _running: Sender<()>,
}

impl Read for ReadHalf {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.carrier.read(buf)
    }
}

/// The responder's reader thread stops, though the initiator still holds its end open. Its read has no timeout, so
/// only an abort of the carrier ends it.
fn assert_reader_stops(running: &Receiver<()>, why: &str) {
    assert_eq!(
        running.recv_timeout(WAIT),
        Err(RecvTimeoutError::Disconnected),
        "{why}"
    );
}

/// The peer reads the end of the carrier with no close frame before it. It reads on a thread of its own, so an end
/// that never comes fails the test instead of hanging it.
fn assert_peer_reads_a_cut(mut peer: LinkReader) {
    let (send, ended) = mpsc::channel();
    std::thread::spawn(move || send.send(peer.read(&mut [0u8; 8]).map_err(LinkError::from)));
    assert_eq!(
        ended.recv_timeout(WAIT),
        Ok(Err(LinkError::Truncated)),
        "the peer reads the end"
    );
}

/// The carrier refuses the peer's write. Linux refuses it as soon as the other side shuts both ways; macOS takes and
/// drops the bytes until every descriptor of the other side is closed.
fn assert_refuses(raw: &mut UnixStream, why: &str) {
    let refused = raw.write(&[0]).expect_err(why);
    assert_eq!(refused.kind(), std::io::ErrorKind::BrokenPipe, "{refused}");
}

/// A linked pair over a socket pair with no read timeout, with the initiator's own end of the socket beside it, and
/// a channel that disconnects when the responder's reader thread stops. The initiator stays silent and holds its end
/// open, so a reader thread on the responder's side that nothing aborts waits for as long as the test runs.
fn linked_with_no_read_timeout() -> (Link, Link, UnixStream, Receiver<()>) {
    let (a, b) = UnixStream::pair().unwrap();
    for s in [&a, &b] {
        s.set_write_timeout(Some(WAIT)).unwrap();
    }
    let raw = a.try_clone().unwrap();
    let (send, running) = mpsc::channel();
    let read_half = ReadHalf {
        carrier: b.try_clone().unwrap(),
        _running: send,
    };
    let (ik, rk) = (key(), key());
    let (i_pub, r_pub) = (ik.public(), rk.public());
    let responder = std::thread::spawn(move || {
        respond(
            read_half,
            b,
            &rk,
            &move |k: &[u8; 32]| *k == i_pub,
            &Options::default(),
        )
        .unwrap()
    });
    let initiator = initiate(a.try_clone().unwrap(), a, &ik, &r_pub, &Options::default()).unwrap();
    (initiator, responder.join().unwrap(), raw, running)
}

#[test]
fn a_dropped_link_aborts_its_carrier_while_the_peer_holds_its_end_open() {
    let (initiator, responder, mut raw, running) = linked_with_no_read_timeout();
    drop(responder);
    // The responder's socket is shut both ways, so its reader thread reads its end and stops.
    #[cfg(target_os = "linux")]
    assert_refuses(&mut raw, "a write into a carrier the dropped link aborted");
    assert_reader_stops(&running, "the dropped link aborted its carrier");
    assert_refuses(
        &mut raw,
        "a write into a carrier the dropped link let go of",
    );
    let (result, _iw) = read_all(initiator);
    assert_eq!(result.unwrap(), b"", "the close frame, then a clean end");
    // Twin: a dropped writer alone ends its own direction only. The peer reads its close frame and a clean end, and
    // what the peer still writes, the reader still reads.
    let (initiator, responder, _raw, running) = linked_with_no_read_timeout();
    let (mut rr, rw) = responder.split();
    drop(rw);
    let (mut ir, mut iw) = initiator.split();
    let mut ended = Vec::new();
    assert_eq!(
        ir.read_to_end(&mut ended).unwrap(),
        0,
        "the close frame, then a clean end"
    );
    iw.write_all(b"still here").unwrap();
    let mut got = [0u8; 10];
    rr.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"still here");
    assert_eq!(
        running.try_recv(),
        Err(TryRecvError::Empty),
        "the reader thread runs on"
    );
}

#[test]
fn split_halves_dropped_writer_first_abort_the_carrier_when_the_reader_goes() {
    let (initiator, responder, mut raw, running) = linked_with_no_read_timeout();
    let (rr, rw) = responder.split();
    drop(rw);
    // With its reader still held, the dropped writer ended its own direction only: the carrier still takes the
    // peer's bytes.
    raw.write_all(&[0])
        .expect("a write into a carrier whose reader is still held");
    assert_eq!(
        running.try_recv(),
        Err(TryRecvError::Empty),
        "the reader thread runs until the reader goes"
    );
    drop(rr);
    // The reader was the last half, so its drop shut the responder's socket both ways.
    #[cfg(target_os = "linux")]
    assert_refuses(
        &mut raw,
        "a write into a carrier the last dropped half aborted",
    );
    assert_reader_stops(&running, "the last dropped half aborted the carrier");
    assert_refuses(&mut raw, "a write into a carrier both halves let go of");
    drop(initiator);
}

#[test]
fn a_reader_that_fails_closes_its_writer_and_aborts_the_carrier() {
    let (initiator, responder, mut raw, running) = linked_with_no_read_timeout();
    let (mut rr, mut rw) = responder.split();
    // A frame no key sealed, written past the initiator's link straight onto the carrier.
    raw.write_all(&wire::frame(&[0u8; 32])).unwrap();
    let mut out = [0u8; 8];
    assert_eq!(
        rr.read(&mut out).map_err(LinkError::from),
        Err(LinkError::Decrypt)
    );
    // The failure alone aborts the carrier, before the writer is used and with both halves still held: the reader
    // thread stops, and the peer reads an end with no close frame before it.
    #[cfg(target_os = "linux")]
    assert_refuses(&mut raw, "a write into a carrier the failed reader aborted");
    assert_reader_stops(&running, "the failed reader aborted the carrier");
    let (ir, _iw) = initiator.split();
    assert_peer_reads_a_cut(ir);
    assert_eq!(
        rw.write(b"x").map_err(LinkError::from),
        Err(LinkError::Closed),
        "nothing goes out after its reader failed"
    );
    // Twin: a frame the peer sealed reads as its data, and the writer goes on.
    let (initiator, responder, _raw, _running) = linked_with_no_read_timeout();
    let (mut rr, mut rw) = responder.split();
    let (mut ir, mut iw) = initiator.split();
    iw.write_all(b"x").unwrap();
    assert_eq!(rr.read(&mut out).unwrap(), 1);
    rw.write_all(b"y").unwrap();
    assert_eq!(ir.read(&mut out).unwrap(), 1);
    assert_eq!(out[0], b'y');
}

#[test]
fn a_reader_the_peer_cut_off_ends_this_direction_while_both_halves_are_held() {
    let (initiator, responder, raw, _running) = linked_with_no_read_timeout();
    let (mut ir, _iw) = initiator.split();
    let (mut rr, mut rw) = responder.split();
    // The peer ends its direction with no close frame. Until the reader sees that, the writer goes on.
    raw.shutdown(std::net::Shutdown::Write).unwrap();
    let mut out = [0u8; 8];
    rw.write_all(b"y").unwrap();
    assert_eq!(ir.read(&mut out).unwrap(), 1);
    assert_eq!(out[0], b'y');
    assert_eq!(
        rr.read(&mut out).map_err(LinkError::from),
        Err(LinkError::Truncated)
    );
    // The failure alone ends this direction too, with the writer unused since and both halves still held.
    assert_peer_reads_a_cut(ir);
    assert_eq!(
        rw.write(b"x").map_err(LinkError::from),
        Err(LinkError::Closed),
        "nothing goes out after its reader failed"
    );
}
