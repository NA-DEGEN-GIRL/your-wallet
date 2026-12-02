//! `http_io` (2026-11-26 A3-2): the request and answer layouts (the same bytes as Java's
//! `HttpFrame`, `JvmTests.httpFrames`), the header rules, the error mapping, and whole requests
//! through a broker with a Java stand-in (deadline, cancel, late answer).

use std::sync::Arc;
use std::time::Duration;

use yw_core::secret::Zeroizing;
use yw_engine::explain::request::LlmTransport;
use yw_platform::http::{
    EndpointUrl, HttpError, HttpsUrl, MAX_CONTENT_TYPE_BYTES, MAX_REQUEST_BODY, MAX_RESPONSE_CAP,
    Timeouts, Transport,
};

use super::{
    ANSWER_HEADER, HttpIo, MAX_HEADERS, METHOD_GET, METHOD_POST, RESERVED_HEADERS, answer_max,
    decode_answer, encode_request, error_of, os,
};
use crate::io_request::{IoBroker, IoError, Op, parse_frame, status};

const RPC: Timeouts = Timeouts {
    resolve_ms: 5_000,
    connect_ms: 5_000,
    send_ms: 10_000,
    receive_ms: 10_000,
};

fn url(text: &str) -> HttpsUrl {
    HttpsUrl::parse(text).unwrap()
}

/// The pinned request of `JvmTests.httpFrames`: a POST to `https://mock.test/evm/1` with one header
/// and a 2-byte body, cap 4 096, connect 5 000 ms, read 10 000 ms.
pub(super) const PINNED_REQUEST: &str = "0102\
    88130000\
    10270000\
    00100000\
    1700\
    68747470733a2f2f6d6f636b2e746573742f65766d2f31\
    01\
    06\
    416363657074\
    1000\
    6170706c69636174696f6e2f6a736f6e\
    02000000\
    7b7d";

/// The reserved header names in order, joined with commas: `JvmTests.httpFrames` compares Java's
/// `HttpFrame.RESERVED` with the same string, so the two lists stay equal (2026-11-27 A3-2 review:
/// before, Java checked only the count).
pub(super) const PINNED_RESERVED: &str = "host,content-length,transfer-encoding,connection,\
    keep-alive,upgrade,te,trailer,expect,cookie,cookie2,origin,referer,user-agent,accept-encoding,\
    proxy-authorization,proxy-connection";

#[test]
fn the_reserved_header_list_is_pinned() {
    assert_eq!(RESERVED_HEADERS.join(","), PINNED_RESERVED);
}

#[test]
fn the_request_layout() {
    let frame = encode_request(
        METHOD_POST,
        &RPC,
        &url("https://mock.test/evm/1"),
        &[("Accept", b"application/json")],
        b"{}",
        4_096,
    )
    .unwrap();
    assert_eq!(yw_core::hex::encode(&frame), PINNED_REQUEST);
    // A GET: no body, its cap clamped to the platform cap.
    let get = encode_request(
        METHOD_GET,
        &RPC,
        &url("https://Mock.Test:8443/a?b=1"),
        &[],
        &[],
        usize::MAX,
    )
    .unwrap();
    assert_eq!(&get[..2], &[1, METHOD_GET]);
    let cap = u32::from_le_bytes(get[10..14].try_into().unwrap());
    assert_eq!(usize::try_from(cap).unwrap(), MAX_RESPONSE_CAP);
    let url_len = usize::from(u16::from_le_bytes([get[14], get[15]]));
    assert_eq!(&get[16..16 + url_len], b"https://mock.test:8443/a?b=1");
    assert_eq!(&get[16 + url_len..], &[0, 0, 0, 0, 0]);
}

#[test]
fn headers_the_stack_owns_are_refused() {
    let target = url("https://mock.test/");
    for name in [
        "Host",
        "cookie",
        "COOKIE2",
        "Origin",
        "Referer",
        "User-Agent",
        "Accept-Encoding",
        "Content-Length",
        "Transfer-Encoding",
        "Connection",
        "Upgrade",
        "Proxy-Authorization",
        "Proxy-Anything",
        "TE",
        "Expect",
    ] {
        assert_eq!(
            encode_request(METHOD_POST, &RPC, &target, &[(name, b"x")], &[], 64).map(|_| ()),
            Err(HttpError::InvalidHeader),
            "{name}"
        );
    }
    for (name, value) in [
        ("Bad Name", &b"x"[..]),
        ("X-A", &b"line\r\nX-B: y"[..]),
        ("", &b"x"[..]),
    ] {
        assert_eq!(
            encode_request(METHOD_POST, &RPC, &target, &[(name, value)], &[], 64).map(|_| ()),
            Err(HttpError::InvalidHeader)
        );
    }
    let many: Vec<(&str, &[u8])> = (0..=MAX_HEADERS).map(|_| ("X-A", &b"1"[..])).collect();
    assert_eq!(
        encode_request(METHOD_POST, &RPC, &target, &many, &[], 64).map(|_| ()),
        Err(HttpError::InvalidHeader)
    );
    assert_eq!(
        encode_request(
            METHOD_POST,
            &RPC,
            &target,
            &[],
            &vec![0; MAX_REQUEST_BODY + 1],
            64
        )
        .map(|_| ()),
        Err(HttpError::TooLarge)
    );
    assert_eq!(
        encode_request(METHOD_GET, &RPC, &target, &[], b"x", 64).map(|_| ()),
        Err(HttpError::TooLarge),
        "a GET has no body"
    );
    assert!(
        encode_request(
            METHOD_POST,
            &RPC,
            &target,
            &[("Authorization", b"Bearer t")],
            &[],
            64
        )
        .is_ok()
    );
}

fn answer(status: u16, content_type: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = status.to_le_bytes().to_vec();
    out.extend_from_slice(&u16::try_from(content_type.len()).unwrap().to_le_bytes());
    out.extend_from_slice(content_type);
    out.extend_from_slice(body);
    out
}

#[test]
fn the_answer_layout() {
    let good = decode_answer(&answer(200, b"application/json", b"{\"a\":1}"), 64).unwrap();
    assert_eq!(good.status, 200);
    assert_eq!(good.content_type.as_deref(), Some("application/json"));
    assert_eq!(good.body, b"{\"a\":1}");
    let bare = decode_answer(&answer(307, b"", b""), 64).unwrap();
    assert_eq!(
        (bare.status, bare.content_type, bare.body),
        (307, None, vec![])
    );
    assert_eq!(
        decode_answer(&answer(200, b"", &[7; 64]), 64).unwrap().body,
        [7; 64]
    );
    for broken in [
        vec![],
        vec![200, 0, 0],
        answer(99, b"", b""),
        answer(600, b"", b""),
        answer(200, b"\x01", b""),
        answer(200, b"text/\xe2", b""),
        answer(200, &[b'a'; MAX_CONTENT_TYPE_BYTES + 1], b""),
        answer(200, b"", &[0; 65]),
        {
            let mut short = answer(200, b"abc", b"");
            short.truncate(ANSWER_HEADER + 2);
            short
        },
    ] {
        assert_eq!(decode_answer(&broken, 64), None, "{broken:?}");
    }
    assert_eq!(
        answer_max(64),
        64 + ANSWER_HEADER + MAX_CONTENT_TYPE_BYTES,
        "the broker reads the cap and the answer's header"
    );
    assert_eq!(
        answer_max(usize::MAX),
        MAX_RESPONSE_CAP + ANSWER_HEADER + MAX_CONTENT_TYPE_BYTES
    );
}

#[test]
fn every_failure_after_queueing_is_a_timeout_or_an_os_error() {
    assert_eq!(error_of(IoError::Timeout), HttpError::Timeout);
    assert_eq!(error_of(IoError::Busy), HttpError::Os(os::BUSY));
    assert_eq!(error_of(IoError::Poisoned), HttpError::Os(os::OTHER));
    for (code, expected) in [
        (status::HTTP_TIMEOUT, HttpError::Timeout),
        (status::HTTP_CANCELED, HttpError::Timeout),
        (status::HTTP_TLS, HttpError::Tls),
        (status::HTTP_TOO_LARGE, HttpError::TooLarge),
        (status::HTTP_DNS, HttpError::Os(os::DNS)),
        (status::HTTP_NET, HttpError::Os(os::NET)),
        (status::BAD_REQUEST, HttpError::Os(os::OTHER)),
        (status::OTHER, HttpError::Os(os::OTHER)),
        (status::KEY_MISSING, HttpError::Os(os::OTHER)),
        (-1, HttpError::Os(os::OTHER)),
    ] {
        assert_eq!(error_of(IoError::Status(code)), expected, "{code}");
    }
    // Never `InvalidUrl` (`E-KEY-003`, "fix the URL") or a refusal for a request that left.
    for code in -2..20 {
        assert_ne!(error_of(IoError::Status(code)), HttpError::InvalidUrl);
    }
}

/// A Java stand-in on the broker: serves `count` HTTP frames with `answer(request body)`.
fn java(
    broker: Arc<IoBroker>,
    count: usize,
    answer: impl Fn(&[u8]) -> (i32, Vec<u8>) + Send + 'static,
) -> std::thread::JoinHandle<Vec<Vec<u8>>> {
    std::thread::spawn(move || {
        let mut seen = Vec::new();
        while seen.len() < count {
            let Some(frame) = broker.take(Duration::from_secs(5)) else {
                break;
            };
            let (op, _, id, body) = parse_frame(&frame).unwrap();
            assert_eq!(op, Op::Http.number());
            let (code, reply) = answer(body);
            seen.push(body.to_vec());
            broker.complete(id, code, Zeroizing::new(reply));
        }
        seen
    })
}

/// A request body's method, caller headers (name, value) and body.
type Parts = (u8, Vec<(String, Vec<u8>)>, Vec<u8>);

/// The parts of a request body.
fn parts(request: &[u8]) -> Parts {
    let url_len = usize::from(u16::from_le_bytes([request[14], request[15]]));
    let mut at = 16 + url_len;
    let count = request[at];
    at += 1;
    let mut headers = Vec::new();
    for _ in 0..count {
        let name_len = usize::from(request[at]);
        let name = String::from_utf8(request[at + 1..at + 1 + name_len].to_vec()).unwrap();
        at += 1 + name_len;
        let value_len = usize::from(u16::from_le_bytes([request[at], request[at + 1]]));
        headers.push((name, request[at + 2..at + 2 + value_len].to_vec()));
        at += 2 + value_len;
    }
    let body_len =
        usize::try_from(u32::from_le_bytes(request[at..at + 4].try_into().unwrap())).unwrap();
    (
        request[1],
        headers,
        request[at + 4..at + 4 + body_len].to_vec(),
    )
}

#[test]
fn transport_requests_carry_exactly_their_headers() {
    let broker = Arc::new(IoBroker::new());
    let server = java(Arc::clone(&broker), 4, |_| {
        (status::OK, answer(200, b"application/json", b"[1]"))
    });
    let io = HttpIo::new(&broker, RPC);
    let target = url("https://mock.test/evm/1");
    let reply = io.post_json(&target, b"{\"id\":1}", 1_024).unwrap();
    assert_eq!((reply.status, reply.body), (200, b"[1]".to_vec()));
    let got = io.http_get(&target, 1_024).unwrap();
    assert_eq!(got.content_type.as_deref(), Some("application/json"));
    io.http_post_text(&target, b"00", 1_024).unwrap();
    let llm = <HttpIo<'_> as LlmTransport>::post(
        &io,
        &EndpointUrl::parse("https://mock.test/llm").unwrap(),
        &[("Authorization", "Bearer k")],
        b"{}",
        1_024,
    )
    .unwrap();
    assert_eq!(llm.status, 200);
    let seen: Vec<_> = server
        .join()
        .unwrap()
        .iter()
        .map(Vec::as_slice)
        .map(parts)
        .collect();
    let header = |name: &str, value: &[u8]| (name.to_owned(), value.to_vec());
    assert_eq!(
        seen,
        [
            (
                METHOD_POST,
                vec![
                    header("Accept", b"application/json"),
                    header("Content-Type", b"application/json")
                ],
                b"{\"id\":1}".to_vec()
            ),
            (
                METHOD_GET,
                vec![header("Accept", b"application/json")],
                vec![]
            ),
            (
                METHOD_POST,
                vec![header("Content-Type", b"text/plain")],
                b"00".to_vec()
            ),
            (
                METHOD_POST,
                vec![header("Authorization", b"Bearer k")],
                b"{}".to_vec()
            ),
        ]
    );
    // D8: no loopback http:// endpoint on Android; nothing is queued.
    assert_eq!(
        <HttpIo<'_> as LlmTransport>::post(
            &io,
            &EndpointUrl::parse("http://127.0.0.1:8080/v1").unwrap(),
            &[],
            b"{}",
            64,
        )
        .map(|_| ()),
        Err(HttpError::InvalidUrl)
    );
    assert_eq!(broker.waiting(), 0);
}

#[test]
fn java_failures_and_broken_answers_map_to_fixed_errors() {
    let broker = Arc::new(IoBroker::new());
    let server = java(Arc::clone(&broker), 4, |body| match body.last() {
        Some(b'1') => (status::HTTP_TLS, Vec::new()),
        Some(b'2') => (status::HTTP_DNS, Vec::new()),
        Some(b'3') => (status::OK, vec![200, 0]),
        _ => (status::OK, answer(200, b"", &[0; 65])),
    });
    let io = HttpIo::new(&broker, RPC);
    let target = url("https://mock.test/");
    assert_eq!(
        io.post_json(&target, b"1", 64).map(|_| ()),
        Err(HttpError::Tls)
    );
    assert_eq!(
        io.post_json(&target, b"2", 64).map(|_| ()),
        Err(HttpError::Os(os::DNS))
    );
    assert_eq!(
        io.post_json(&target, b"3", 64).map(|_| ()),
        Err(HttpError::Os(os::PROTOCOL))
    );
    assert_eq!(
        io.post_json(&target, b"4", 64).map(|_| ()),
        Err(HttpError::Os(os::PROTOCOL)),
        "a body over the cap"
    );
    server.join().unwrap();
}

/// The total deadline is Rust's: a request Java holds past it fails with `Timeout`, Java gets a
/// cancel, and the late answer changes nothing.
/// (2026-12-03 A3-13d, spec/15 §18 91 (6)) The total is 2 003 ms, not 83 ms: under the gate's
/// load the stand-in thread once did not take the frame within 83 ms, so the request left the
/// queue untaken and the stand-in's `take` found nothing (exit 23, the same race as the
/// `io_request` test of §18 90 (6)); the call is now also held to have waited the whole deadline.
#[test]
fn the_deadline_cancels_and_drops_the_late_answer() {
    let broker = Arc::new(IoBroker::new());
    let short = Timeouts {
        resolve_ms: 1,
        connect_ms: 1,
        send_ms: 1,
        receive_ms: 2_000,
    };
    let deadline = Duration::from_millis(short.total_ms());
    let java = std::thread::spawn({
        let broker = Arc::clone(&broker);
        move || {
            let frame = broker.take(Duration::from_secs(5)).unwrap();
            let (_, _, id, _) = parse_frame(&frame).unwrap();
            let cancel = broker.take(Duration::from_secs(5)).unwrap();
            assert_eq!(
                parse_frame(&cancel),
                Some((Op::Cancel.number(), 0, id, &[][..]))
            );
            broker.complete(id, status::OK, Zeroizing::new(answer(200, b"", b"late")))
        }
    });
    let io = HttpIo::new(&broker, short);
    let started = std::time::Instant::now();
    assert_eq!(
        io.post_json(&url("https://mock.test/"), b"{}", 64)
            .map(|_| ()),
        Err(HttpError::Timeout)
    );
    let waited = started.elapsed();
    assert!(waited >= deadline, "{waited:?}");
    assert!(waited < Duration::from_secs(5), "{waited:?}");
    assert!(!java.join().unwrap(), "the late answer was not taken");
    assert_eq!((broker.waiting(), broker.http_held()), (0, 0));
    assert!(format!("{io:?}").starts_with("HttpIo"));
    assert!(!format!("{io:?}").contains("mock"));
}
