//! `ws_io` (2026-12-11 A7-1): the open request's layout (the same bytes as Java's `WsHandshake`,
//! `JvmTests.wsFrames`), the answer mapping, and whole connections through a broker with a Java
//! stand-in that plays the relay: masked frames out, fragments and pings in, the limits, the
//! close, a dead connection, a cancel on a request's deadline, and the P-256 request.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use yw_core::secret::Zeroizing;
use yw_engine::walletconnect::worker::{ConnectError, RelayConnector};
use yw_platform::http::{HttpError, HttpsUrl};
use yw_platform::ws::WsLink;

use super::{
    CONNECT_TIMEOUT_MS, OPEN_VERSION, P256_BODY, WsConnector, WsSocket, encode_open, open,
    p256_verify, upgrade_key, upgrade_request,
};
use crate::io_request::{IoBroker, Op, parse_frame, status};

const RELAY: &str =
    "https://relay.walletconnect.org/?auth=eyJ0.eyJ1.c2ln&projectId=0123456789abcdef&ua=wc-2";
/// The key of the pinned open request (`JvmTests.wsFrames` reads the same bytes).
const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

/// The pinned open request for `https://mock.test:8443/ws/echo` with [`KEY`].
pub(super) const PINNED_OPEN: &str = "01\
    983a0000\
    fb20\
    09\
    6d6f636b2e74657374\
    18\
    6447686c49484e68625842735a5342756232356a5a513d3d\
    ba00";

fn leak() -> &'static IoBroker {
    Box::leak(Box::new(IoBroker::new()))
}

fn hex(bytes: &[u8]) -> String {
    yw_core::hex::encode(bytes)
}

/// One server frame (unmasked).
fn server(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![if fin { 0x80 } else { 0 } | opcode];
    if payload.len() < 126 {
        frame.push(u8::try_from(payload.len()).unwrap());
    } else if let Ok(short) = u16::try_from(payload.len()) {
        frame.push(126);
        frame.extend_from_slice(&short.to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&u64::try_from(payload.len()).unwrap().to_be_bytes());
    }
    frame.extend_from_slice(payload);
    frame
}

/// A client frame unmasked: (fin, opcode, payload); `None` for an unmasked or broken one.
fn unmask(frame: &[u8]) -> Option<(bool, u8, Vec<u8>)> {
    let first = *frame.first()?;
    let second = *frame.get(1)?;
    if second & 0x80 == 0 {
        return None;
    }
    let (length, at) = match second & 0x7f {
        126 => (
            usize::from(u16::from_be_bytes(frame.get(2..4)?.try_into().ok()?)),
            4,
        ),
        127 => (
            usize::try_from(u64::from_be_bytes(frame.get(2..10)?.try_into().ok()?)).ok()?,
            10,
        ),
        short => (usize::from(short), 2),
    };
    let mask = frame.get(at..at + 4)?;
    let payload = frame.get(at + 4..)?;
    if payload.len() != length {
        return None;
    }
    let payload = payload
        .iter()
        .zip(mask.iter().cycle())
        .map(|(byte, key)| byte ^ key)
        .collect();
    Some((first & 0x80 != 0, first & 0x0f, payload))
}

/// What the stand-in saw.
#[derive(Default)]
struct Seen {
    /// Client frames written, unmasked: (opcode, payload).
    written: Vec<(u8, Vec<u8>)>,
    closes: usize,
    cancels: Vec<u64>,
    opens: Vec<Vec<u8>>,
}

/// The Java stand-in: answers the open with `open`, serves reads from `inbox` (an empty answer
/// after 2 ms when nothing waits; a `None` chunk answers `WS_CLOSED`), records writes and closes.
struct Java {
    seen: Arc<Mutex<Seen>>,
    inbox: Arc<Mutex<VecDeque<Option<Vec<u8>>>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Java {
    fn start(broker: &'static IoBroker, open: (i32, Vec<u8>)) -> Self {
        Self::with(broker, open, true)
    }

    fn with(broker: &'static IoBroker, open: (i32, Vec<u8>), answer_reads: bool) -> Self {
        let seen = Arc::new(Mutex::new(Seen::default()));
        let inbox: Arc<Mutex<VecDeque<Option<Vec<u8>>>>> = Arc::default();
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (seen, inbox, stop) = (Arc::clone(&seen), Arc::clone(&inbox), Arc::clone(&stop));
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    let Some(frame) = broker.take(Duration::from_millis(20)) else {
                        continue;
                    };
                    let (op, _kind, id, body) = parse_frame(&frame).unwrap();
                    let answer = |code: i32, bytes: &[u8]| {
                        broker.complete(id, code, Zeroizing::new(bytes.to_vec()));
                    };
                    match op {
                        20 => {
                            seen.lock().unwrap().opens.push(body.to_vec());
                            answer(open.0, &open.1);
                        }
                        21 if answer_reads => {
                            let next = inbox.lock().unwrap().pop_front();
                            match next {
                                Some(Some(bytes)) => answer(status::OK, &bytes),
                                Some(None) => answer(status::WS_CLOSED, &[]),
                                None => {
                                    std::thread::sleep(Duration::from_millis(2));
                                    answer(status::OK, &[]);
                                }
                            }
                        }
                        21 => {}
                        22 => {
                            let (_, frame) = body.split_at(8);
                            let (fin, opcode, payload) = unmask(frame).unwrap();
                            assert!(fin);
                            seen.lock().unwrap().written.push((opcode, payload));
                            answer(status::OK, &[]);
                        }
                        23 => {
                            seen.lock().unwrap().closes += 1;
                            answer(status::OK, &[]);
                        }
                        6 => seen.lock().unwrap().cancels.push(id),
                        _ => answer(status::BAD_REQUEST, &[]),
                    }
                }
            })
        };
        Self {
            seen,
            inbox,
            stop,
            thread: Some(thread),
        }
    }

    fn feed(&self, bytes: Vec<u8>) {
        self.inbox.lock().unwrap().push_back(Some(bytes));
    }

    fn end_stream(&self) {
        self.inbox.lock().unwrap().push_back(None);
    }

    fn written(&self) -> Vec<(u8, Vec<u8>)> {
        self.seen.lock().unwrap().written.clone()
    }

    fn closes(&self) -> usize {
        self.seen.lock().unwrap().closes
    }
}

impl Drop for Java {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn ok_101() -> (i32, Vec<u8>) {
    (status::OK, 101_u16.to_le_bytes().to_vec())
}

fn connect(broker: &'static IoBroker) -> WsSocket {
    open(broker, &HttpsUrl::parse(RELAY).unwrap()).unwrap()
}

#[test]
fn the_open_request_is_pinned_and_carries_the_upgrade() {
    let url = HttpsUrl::parse("https://mock.test:8443/ws/echo").unwrap();
    let body = encode_open(&url, KEY).unwrap();
    let request = upgrade_request(&url, KEY).unwrap();
    let head = body.get(..body.len() - request.len()).unwrap();
    assert_eq!(hex(head), PINNED_OPEN);
    assert_eq!(body.first(), Some(&OPEN_VERSION));
    assert_eq!(CONNECT_TIMEOUT_MS, 15_000);
    assert_eq!(
        String::from_utf8(request.to_vec()).unwrap(),
        "GET /ws/echo HTTP/1.1\r\nHost: mock.test:8443\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\nUser-Agent: YourWallet/3\r\n\r\n"
    );
    // The relay's target (auth token and project id) is in the request bytes only.
    let relay = HttpsUrl::parse(RELAY).unwrap();
    let body = encode_open(&relay, KEY).unwrap();
    let text = String::from_utf8_lossy(&body).into_owned();
    assert!(text.contains("GET /?auth=eyJ0.eyJ1.c2ln&projectId=0123456789abcdef&ua=wc-2 HTTP/1.1"));
    assert!(text.contains("\r\nHost: relay.walletconnect.org\r\n"));
    assert_eq!(body.get(5..7), Some(&443_u16.to_le_bytes()[..]));
    // A fresh key is 16 random bytes in base64, different each time.
    let (first, second) = (upgrade_key().unwrap(), upgrade_key().unwrap());
    assert_eq!(first.len(), 24);
    assert!(first.ends_with("=="));
    assert_ne!(first, second);
}

#[test]
fn an_ip_literal_host_is_refused_before_anything_is_queued() {
    let broker = leak();
    // 2026-12-11 A7-1 review: also the inet_aton forms with a letter in them.
    for url in [
        "https://10.0.2.2:8443/",
        "https://[::1]/",
        "https://0x7f.1/",
        "https://1.0x7f/",
        "https://0x7f.0.0.1/",
        "https://0x7f000001/",
    ] {
        let url = HttpsUrl::parse(url).unwrap();
        assert_eq!(open(broker, &url).unwrap_err(), HttpError::InvalidUrl);
    }
    assert_eq!(broker.waiting(), 0);
    for host in [
        "relay.walletconnect.org",
        "mock.test",
        "localhost",
        "a1.xn--p1ai",
    ] {
        assert!(super::dns_name(host), "{host}");
    }
    for host in [
        "0x7f.1",
        "1.0x7f",
        "0x7f.0.0.1",
        "127.0.0.1",
        "[::1]",
        ".mock.test",
        "mock.test.",
    ] {
        assert!(!super::dns_name(host), "{host}");
    }
}

#[test]
fn the_open_answer_maps_to_the_relay_errors() {
    type Case = ((i32, Vec<u8>), Result<(), ConnectError>);
    let cases: [Case; 7] = [
        (ok_101(), Ok(())),
        (
            (status::OK, 401_u16.to_le_bytes().to_vec()),
            Err(ConnectError::Unauthorized(401)),
        ),
        (
            (status::OK, 403_u16.to_le_bytes().to_vec()),
            Err(ConnectError::Unauthorized(403)),
        ),
        (
            (status::OK, 200_u16.to_le_bytes().to_vec()),
            Err(ConnectError::Network),
        ),
        (
            (status::WS_HANDSHAKE, Vec::new()),
            Err(ConnectError::Network),
        ),
        ((status::HTTP_TLS, Vec::new()), Err(ConnectError::Network)),
        ((status::OK, vec![101]), Err(ConnectError::Network)),
    ];
    for (answer, want) in cases {
        let broker = leak();
        let java = Java::start(broker, answer);
        let got = WsConnector::new(broker).connect(RELAY).map(|_| ());
        assert_eq!(got, want);
        assert_eq!(java.seen.lock().unwrap().opens.len(), 1);
    }
    // Errors carry codes only.
    let broker = leak();
    let _java = Java::start(broker, (status::HTTP_TLS, Vec::new()));
    assert_eq!(
        open(broker, &HttpsUrl::parse(RELAY).unwrap()).unwrap_err(),
        HttpError::Tls
    );
}

#[test]
fn a_text_goes_out_as_one_masked_frame() {
    let broker = leak();
    let java = Java::start(broker, ok_101());
    let socket = connect(broker);
    assert!(socket.send(r#"{"id":1,"jsonrpc":"2.0","method":"irn_subscribe"}"#));
    assert_eq!(
        java.written(),
        [(
            0x1,
            br#"{"id":1,"jsonrpc":"2.0","method":"irn_subscribe"}"#.to_vec()
        )]
    );
    // Over the limit: nothing is sent and the connection is dropped (fail closed).
    assert!(!socket.send(&"x".repeat(super::ws_frame::MAX_MESSAGE_BYTES + 1)));
    assert_eq!(java.written().len(), 1);
    assert_eq!(java.closes(), 1);
    assert!(!socket.send("after"));
}

#[test]
fn fragments_are_joined_and_a_ping_is_answered() {
    let broker = leak();
    let java = Java::start(broker, ok_101());
    let socket = connect(broker);
    let mut bytes = server(false, 0x1, b"{\"id\":");
    bytes.extend(server(true, 0x9, b"hi"));
    bytes.extend(server(false, 0x0, b"7,"));
    // Split mid-frame.
    let tail = server(true, 0x0, b"\"result\":true}");
    let (a, b) = tail.split_at(3);
    bytes.extend_from_slice(a);
    java.feed(bytes);
    java.feed(b.to_vec());
    assert_eq!(
        socket.receive().as_deref(),
        Some(r#"{"id":7,"result":true}"#)
    );
    assert_eq!(java.written(), [(0xA, b"hi".to_vec())]);
    java.feed(server(true, 0x1, b"second"));
    assert_eq!(socket.receive().as_deref(), Some("second"));
    assert_eq!(java.closes(), 0);
}

#[test]
fn an_oversized_or_broken_stream_closes_with_its_code() {
    for (stream, code) in [
        (
            {
                let mut header = vec![0x81, 127];
                header.extend_from_slice(
                    &u64::try_from(super::ws_frame::MAX_MESSAGE_BYTES + 1)
                        .unwrap()
                        .to_be_bytes(),
                );
                header
            },
            1009_u16,
        ),
        (vec![0x81, 0x81, 1, 2, 3, 4, 0x41], 1002),
        (server(true, 0x1, &[0xc3, 0x28]), 1007),
    ] {
        let broker = leak();
        let java = Java::start(broker, ok_101());
        let socket = connect(broker);
        java.feed(stream);
        assert_eq!(socket.receive(), None);
        assert_eq!(java.written(), [(0x8, code.to_be_bytes().to_vec())]);
        assert_eq!(java.closes(), 1);
        assert_eq!(socket.receive(), None);
    }
}

#[test]
fn the_peers_close_is_echoed_and_the_socket_dropped() {
    let broker = leak();
    let java = Java::start(broker, ok_101());
    let socket = connect(broker);
    java.feed(server(true, 0x8, &1001_u16.to_be_bytes()));
    assert_eq!(socket.receive(), None);
    assert_eq!(java.written(), [(0x8, 1001_u16.to_be_bytes().to_vec())]);
    assert_eq!(java.closes(), 1);
    // The end of the stream without a close frame drops it too.
    let broker = leak();
    let java = Java::start(broker, ok_101());
    let socket = connect(broker);
    java.end_stream();
    assert_eq!(socket.receive(), None);
    assert_eq!(java.closes(), 1);
}

#[test]
fn our_close_waits_for_the_peers_then_drops_the_socket() {
    let broker = leak();
    let java = Java::start(broker, ok_101());
    let socket = Arc::new(connect(broker));
    let reader = {
        let socket = Arc::clone(&socket);
        std::thread::spawn(move || socket.receive())
    };
    std::thread::sleep(Duration::from_millis(50));
    let closer = {
        let socket = Arc::clone(&socket);
        std::thread::spawn(move || socket.abort())
    };
    // The peer answers our close.
    std::thread::sleep(Duration::from_millis(100));
    java.feed(server(true, 0x8, &1000_u16.to_be_bytes()));
    closer.join().unwrap();
    assert_eq!(reader.join().unwrap(), None);
    assert_eq!(java.written(), [(0x8, 1000_u16.to_be_bytes().to_vec())]);
    assert_eq!(java.closes(), 1);
    assert!(!socket.send("after"));
    // With no peer answer the close gives up after its 2 s and drops the socket all the same.
    let broker = leak();
    let java = Java::start(broker, ok_101());
    let socket = connect(broker);
    let started = std::time::Instant::now();
    socket.abort();
    assert!(started.elapsed() >= Duration::from_millis(1_900));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(java.closes(), 1);
    assert_eq!(socket.receive(), None);
}

#[test]
fn a_silent_connection_is_pinged_then_dropped_as_dead() {
    let broker = leak();
    let java = Java::start(broker, ok_101());
    // A connection with a 60 ms keepalive (the stand-in does not check the number).
    let socket = WsSocket::new(broker, 1, 60);
    let started = std::time::Instant::now();
    assert_eq!(socket.receive(), None);
    assert!(started.elapsed() >= Duration::from_millis(110));
    assert_eq!(java.written(), [(0x9, Vec::new())]);
    assert_eq!(java.closes(), 1);
    // A pong keeps it alive: answered pings, then the stream ends.
    let broker = leak();
    let java = Java::start(broker, ok_101());
    let socket = Arc::new(WsSocket::new(broker, 1, 200));
    let reader = {
        let socket = Arc::clone(&socket);
        std::thread::spawn(move || socket.receive())
    };
    for _ in 0..10 {
        std::thread::sleep(Duration::from_millis(50));
        java.feed(server(true, 0xA, b""));
    }
    java.feed(server(true, 0x1, b"alive"));
    assert_eq!(reader.join().unwrap().as_deref(), Some("alive"));
    assert!(
        java.written()
            .iter()
            .filter(|(opcode, _)| *opcode == 0x9)
            .count()
            >= 2
    );
    assert_eq!(java.closes(), 0);
}

#[test]
fn a_read_java_holds_past_its_deadline_is_cancelled() {
    let broker = leak();
    let java = Java::with(broker, ok_101(), false);
    let started = std::time::Instant::now();
    let read = broker.request_ws(Op::WsRead, &[0; 16], 16, Duration::from_millis(300));
    assert!(read.is_err());
    assert!(started.elapsed() < Duration::from_secs(2));
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(java.seen.lock().unwrap().cancels.len(), 1);
    // The socket lane takes only socket ops; the Keystore entry refuses them.
    assert!(
        broker
            .request_ws(Op::Wrap, &[], 0, Duration::from_millis(10))
            .is_err()
    );
    assert!(
        broker
            .request(Op::WsOpen, 0, &[], Duration::from_millis(10))
            .is_err()
    );
}

#[test]
fn the_p256_check_is_valid_only_for_javas_yes() {
    let (x, y, digest, signature) = ([1; 32], [2; 32], [3; 32], [4; 64]);
    for (answer, want) in [
        ((status::OK, vec![1]), true),
        ((status::OK, vec![0]), false),
        ((status::OK, vec![1, 1]), false),
        ((status::OK, Vec::new()), false),
        ((status::OTHER, vec![1]), false),
    ] {
        let broker = leak();
        let body = Arc::new(Mutex::new(Vec::new()));
        let java = {
            let body = Arc::clone(&body);
            std::thread::spawn(move || {
                let frame = broker.take(Duration::from_secs(2)).unwrap();
                let (op, kind, id, got) = parse_frame(&frame).unwrap();
                assert_eq!((op, kind), (24, 0));
                body.lock().unwrap().extend_from_slice(got);
                broker.complete(id, answer.0, Zeroizing::new(answer.1));
            })
        };
        assert_eq!(p256_verify(broker, &x, &y, &digest, &signature), want);
        java.join().unwrap();
        let body = body.lock().unwrap();
        assert_eq!(body.len(), P256_BODY);
        assert_eq!(body.get(..32), Some(&[1; 32][..]));
        assert_eq!(body.get(96..), Some(&[4; 64][..]));
    }
}
