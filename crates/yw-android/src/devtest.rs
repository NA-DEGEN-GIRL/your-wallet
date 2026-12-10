//! The `-DeviceTest` debug build's test points (spec/09 §2.6): compiled only into a debug APK built
//! with `scripts/build-android.ps1 -Variant debug -DeviceTest` (`--cfg yw_device_test`; never by
//! the gate, never into a release APK).
//!
//! 2026-11-25 A2-5: the panic test's fault points ([`fault_points`], read by the status call).
//! 2026-11-25 A2 device run: also read by the start input once it started the shell (Java has not
//! sent the status request since A2-6, so the test could not run on the device).
//!
//! 2026-11-29 A3-11: the engine's fault points ([`install_fault_hook`], installed by the start
//! input): `point <name>` in the fault file ends the process at that point of a send.
//!
//! 2026-11-27 A3-4: the Argon2 memory probe ([`kdf_probe`], read by the start input) and the forced
//! refusal between two runs ([`refuse_between`], read by the shell's step between them).
//!
//! 2026-12-08 A6-3: the card probe ([`card_probe`], read by the start input) and the card
//! loopback Java's loopback ports call ([`card_loopback`], read by `call`): the probe's card jobs
//! go through the real `AndroidCards`, the broker and Java's card thread to a mock card
//! (`crate::card_loopback`), never to NFC or USB.
//!
//! 2026-11-25 A2-8: the A2-4b device round trip is gone. It made (or unlocked) a vault from the
//! public test vector under a fixed synthetic password on its own thread at every start, on the
//! same data folder the key worker now opens; the real flows (W01 → W08 → W10, W05, W02) and a
//! process kill between them are the device-key round trip now (spec/09 §2.6, A2 device run).
//! Before, that thread logged `devtest.done step=<created|reopened> …`.

use yw_engine::logging::{self, Field};

/// The fault file of [`fault_points`]: `<data folder>/devtest.fault`, written by hand with
/// `run-as` on the debuggable `-DeviceTest` APK (spec/09 §2.6). Read at most this many bytes.
const FAULT_FILE: &str = "devtest.fault";
const FAULT_MAX: u64 = 16;

/// The panic test of A2-5 (2026-11-25; spec/15 §5.3, spec/09 §2.1 fault injection, the
/// Android form of `YW_FAULT_POINT`): when the fault file holds exactly `call` (optionally with
/// one line end), the status call (or the start input) panics on its own (Java's) thread;
/// `thread`, a new Rust thread panics while that call waits. Either way the panic hook must wipe the slots, write the
/// one `app.panic` line and `_exit(70)` (no tombstone, no crash record). Anything else, or no
/// file, does nothing. Compiled only with `--cfg yw_device_test` (never the gate's or a release
/// build); the status call and the start input (2026-11-25 A2 device run) are its only callers.
pub(crate) fn fault_points() {
    let Some(data) = crate::shell::data() else {
        return;
    };
    let Ok(file) = std::fs::File::open(data.join(FAULT_FILE)) else {
        return;
    };
    let mut named = Vec::new();
    if std::io::Read::read_to_end(&mut std::io::Read::take(file, FAULT_MAX), &mut named).is_err() {
        return;
    }
    let point = named.strip_suffix(b"\n").unwrap_or(&named);
    match point {
        b"call" => {
            logging::warn(
                "devtest",
                "devtest.fault",
                &[("point", Field::Word("call"))],
            );
            panic_now();
        }
        b"thread" => {
            logging::warn(
                "devtest",
                "devtest.fault",
                &[("point", Field::Word("thread"))],
            );
            if std::thread::Builder::new()
                .name("devtest-fault".into())
                .spawn(panic_now)
                .is_ok()
            {
                // The hook ends the process from the other thread.
                std::thread::sleep(std::time::Duration::from_secs(10));
            }
        }
        _ => {}
    }
}

/// The engine's fault points this build can end the process at (2026-11-29 A3-11, spec/09 §2.1,
/// §2.6): the EVM send's kill points (the consume and the journal's signed write; the post itself
/// is killed from outside while the mock holds its answer, `scripts/mock-chain.mjs` `hangsend`)
/// and the other chains' journal and post points, by their `yw_engine::workers::journal::
/// fault_point` names.
const ENGINE_POINTS: [&str; 7] = [
    "approval.before_consume",
    "approval.after_consume",
    "evm.after_journal_signed",
    "evm.after_send_raw",
    "sol.after_journal_pending",
    "sol.after_send",
    "btc.after_broadcasting",
];

/// Installs the engine's fault hook (2026-11-29 A3-11): [`engine_point`]. Compiled only with
/// `--cfg yw_device_test`; the start input is its only caller.
pub(crate) fn install_fault_hook() {
    yw_engine::workers::journal::set_fault_hook(engine_point);
}

/// The engine's fault points on Android (2026-11-29 A3-11, the Android form of `YW_FAULT_POINT`,
/// whose branch a `--release` libyw compiles out): when the fault file of [`fault_points`] holds
/// exactly `point <name>` (optionally with one line end) and the engine reaches the point of that
/// name (one of [`ENGINE_POINTS`]), one `devtest.fault` line names it and the process ends as a
/// kill would (slots wiped, `_exit`, `crate::panic_hook::fatal_end`; no unwinding, so nothing after
/// the point runs). Anything else does nothing.
fn engine_point(name: &str) {
    let Some(&point) = ENGINE_POINTS.iter().find(|point| **point == name) else {
        return;
    };
    let Some(data) = crate::shell::data() else {
        return;
    };
    let Ok(file) = std::fs::File::open(data.join(FAULT_FILE)) else {
        return;
    };
    let mut named = Vec::new();
    if std::io::Read::read_to_end(&mut std::io::Read::take(file, POINT_MAX), &mut named).is_err() {
        return;
    }
    let named = named.strip_suffix(b"\n").unwrap_or(&named);
    if named.strip_prefix(b"point ") != Some(point.as_bytes()) {
        return;
    }
    logging::warn("devtest", "devtest.fault", &[("point", Field::Word(point))]);
    logging::flush();
    crate::panic_hook::fatal_end();
}

/// The longest fault file [`engine_point`] reads (`point ` and the longest name, with room).
const POINT_MAX: u64 = 64;

#[expect(
    clippy::panic,
    reason = "the A2-5 fault point panics on purpose (-DeviceTest builds only)"
)]
fn panic_now() {
    panic!("devtest fault point");
}

/// The HTTP probe file of [`http_probe`] (2026-11-26 A3-2): `<data folder>/devtest.http`, written
/// with `run-as` on the debuggable `-DeviceTest` APK. Read at most this many bytes.
const HTTP_FILE: &str = "devtest.http";
const HTTP_MAX: u64 = 8_192;

/// The transport probe of A3-2 (spec/15 §12, spec/09 §2.6): when the probe file exists, one
/// thread (a Rust worker, as the RPC worker) runs its lines through the same transport the RPC
/// worker has (`crate::http_io::HttpIo` over the broker, the RPC timeouts) and logs one
/// `devtest.http` line per request: its line number, the outcome word, the status, the body
/// length and the time taken — never the URL, a header or the body. The lines (ASCII, `#` starts
/// a comment): `get <url> <cap>`, `post <url> <cap>` (an empty JSON object), `rpc <url>` (one
/// `eth_chainId` through the shared JSON-RPC client; logs the chain id), `par <n> <url>` (`n` ≤ 8
/// GETs at once, cap 1 024), `key` (one Keystore-lane memory-facts request while the others
/// run: its time shows that the HTTP lane did not hold it) and `sleep <ms>`. Compiled only with `--cfg
/// yw_device_test`; the start input is its only caller.
pub(crate) fn http_probe() {
    let Some(data) = crate::shell::data() else {
        return;
    };
    let Ok(file) = std::fs::File::open(data.join(HTTP_FILE)) else {
        return;
    };
    let mut text = Vec::new();
    if std::io::Read::read_to_end(&mut std::io::Read::take(file, HTTP_MAX), &mut text).is_err() {
        return;
    }
    let Ok(text) = String::from_utf8(text) else {
        return;
    };
    let _ = std::thread::Builder::new()
        .name("devtest-http".into())
        .spawn(move || run_probe(&text));
}

fn run_probe(text: &str) {
    use std::sync::Arc;
    use std::time::Instant;
    use yw_platform::http::{HttpsUrl, Transport};

    let io: Arc<crate::http_io::HttpIo<'static>> = Arc::new(crate::http_io::HttpIo::new(
        &crate::shell::BROKER,
        yw_engine::rpc::RPC_TIMEOUTS,
    ));
    let mut running: Vec<std::thread::JoinHandle<()>> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let number = u64::try_from(index).map_or(0, |at| at.saturating_add(1));
        let parts: Vec<&str> = line.split_whitespace().collect();
        let started = Instant::now();
        let ms =
            |started: Instant| u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        match parts.as_slice() {
            [] => {}
            [first, ..] if first.starts_with('#') => {}
            ["get" | "post", url, cap] => {
                let (Ok(url), Ok(cap)) = (HttpsUrl::parse(url), cap.parse::<usize>()) else {
                    log_line(number, "bad_line", None, 0, 0);
                    continue;
                };
                let result = if parts.first() == Some(&"get") {
                    io.http_get(&url, cap)
                } else {
                    io.post_json(&url, b"{}", cap)
                        .map(|reply| yw_platform::http::Response {
                            status: reply.status,
                            content_type: None,
                            body: reply.body,
                        })
                };
                log_result(number, &result, ms(started));
            }
            ["rpc", url] => match HttpsUrl::parse(url) {
                Ok(url) => probe_rpc(io.as_ref(), &url, number, started),
                Err(_) => log_line(number, "bad_line", None, 0, 0),
            },
            ["par", count, url] => {
                let (Ok(url), Ok(count)) = (HttpsUrl::parse(url), count.parse::<u64>()) else {
                    log_line(number, "bad_line", None, 0, 0);
                    continue;
                };
                for at in 0..count.min(8) {
                    let io = Arc::clone(&io);
                    let url = url.clone();
                    let sub = number.saturating_mul(100).saturating_add(at);
                    if let Ok(handle) = std::thread::Builder::new()
                        .name("devtest-par".into())
                        .spawn(move || {
                            let started = Instant::now();
                            let result = io.http_get(&url, 1_024);
                            log_result(sub, &result, ms(started));
                        })
                    {
                        running.push(handle);
                    }
                }
                // Let the requests reach Java before the next line.
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
            ["sleep", millis] => {
                let millis = millis.parse::<u64>().unwrap_or(0).min(120_000);
                std::thread::sleep(std::time::Duration::from_millis(millis));
            }
            ["key"] => {
                let facts = crate::device_key::memory_facts(
                    &crate::shell::BROKER,
                    crate::device_key::FACTS_TIMEOUT,
                );
                log_line(
                    number,
                    if facts.is_some() {
                        "key_ok"
                    } else {
                        "key_failed"
                    },
                    None,
                    0,
                    ms(started),
                );
            }
            _ => log_line(number, "bad_line", None, 0, 0),
        }
    }
    for handle in running {
        let _ = handle.join();
    }
    logging::info("devtest", "devtest.http_done", &[]);
    logging::flush();
}

/// One `eth_chainId` through the shared JSON-RPC client (the `rpc` line): the chain id, or the
/// classified code.
fn probe_rpc(
    io: &crate::http_io::HttpIo<'static>,
    url: &yw_platform::http::HttpsUrl,
    number: u64,
    started: std::time::Instant,
) {
    let client = yw_engine::rpc::RpcClient::new(io);
    let result = client.call(url, "eth_chainId", yw_json::Value::Array(Vec::new()));
    let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    match result {
        Ok(value) => {
            let chain = value
                .as_str()
                .and_then(|hex| hex.strip_prefix("0x"))
                .and_then(|hex| u64::from_str_radix(hex, 16).ok())
                .unwrap_or(0);
            logging::info(
                "devtest",
                "devtest.http",
                &[
                    ("n", Field::Num(number)),
                    ("result", Field::Word("rpc_ok")),
                    ("chain", Field::Num(chain)),
                    ("ms", Field::Num(ms)),
                ],
            );
        }
        Err(failure) => logging::info(
            "devtest",
            "devtest.http",
            &[
                ("n", Field::Num(number)),
                ("result", Field::Word("rpc_failed")),
                ("code", Field::Code(yw_engine::rpc::classify(failure))),
                ("ms", Field::Num(ms)),
            ],
        ),
    }
}

fn log_result(
    number: u64,
    result: &Result<yw_platform::http::Response, yw_platform::http::HttpError>,
    ms: u64,
) {
    use yw_platform::http::HttpError;
    match result {
        Ok(response) => log_line(
            number,
            "ok",
            Some(response.status),
            u64::try_from(response.body.len()).unwrap_or(u64::MAX),
            ms,
        ),
        Err(error) => {
            let word = match error {
                HttpError::Timeout => "timeout",
                HttpError::Tls => "tls",
                HttpError::TooLarge => "too_large",
                HttpError::InvalidUrl => "invalid_url",
                HttpError::InvalidHeader => "invalid_header",
                HttpError::UpgradeRefused(_) => "upgrade",
                HttpError::Os(crate::http_io::os::DNS) => "dns",
                HttpError::Os(crate::http_io::os::NET) => "net",
                HttpError::Os(crate::http_io::os::BUSY) => "busy",
                HttpError::Os(crate::http_io::os::PROTOCOL) => "protocol",
                HttpError::Os(_) => "os",
            };
            log_line(number, word, None, 0, ms);
        }
    }
}

fn log_line(number: u64, word: &'static str, status: Option<u16>, bytes: u64, ms: u64) {
    logging::info(
        "devtest",
        "devtest.http",
        &[
            ("n", Field::Num(number)),
            ("result", Field::Word(word)),
            ("status", Field::Num(status.map_or(0, u64::from))),
            ("bytes", Field::Num(bytes)),
            ("ms", Field::Num(ms)),
        ],
    );
}

/// The relay socket probe file of [`ws_probe`] (2026-12-11 A7-1): `<data folder>/devtest.ws`,
/// written with `run-as` on the debuggable `-DeviceTest` APK. Read at most this many bytes.
const WS_FILE: &str = "devtest.ws";
const WS_MAX: u64 = 8_192;

/// The relay socket probe of A7-1 (spec/15 §12, spec/09 §2.6): when the probe file exists, one
/// thread runs its lines through the connector the relay worker gets (`crate::ws_io`, the
/// broker's socket lane, Java's `WsWorker`) and logs one `devtest.ws` line per line: its line
/// number, the outcome word, the HTTP status of a refused upgrade, the bytes of a message and the
/// time taken — never the URL or a message. The lines (ASCII, `#` starts a comment): `open <url>`
/// (connect and close), `echo <url> <n>` (one text of `n` bytes, at most 4 MiB, and the answer's
/// length), `recv <url>` (the first message's length, or `closed`), `dead <url>` (receive until
/// the connection ends: the keepalive's verdict on a server that stops answering), `relay <url>`
/// (one `irn_subscribe` and its answer), `p256 good|bad` (the RFC 6979 A.2.5 vector, or it with
/// another digest, through Java's `Signature`) and `sleep <ms>`. Compiled only with `--cfg
/// yw_device_test`; the start input is its only caller.
pub(crate) fn ws_probe() {
    let Some(data) = crate::shell::data() else {
        return;
    };
    let Ok(file) = std::fs::File::open(data.join(WS_FILE)) else {
        return;
    };
    let mut text = Vec::new();
    if std::io::Read::read_to_end(&mut std::io::Read::take(file, WS_MAX), &mut text).is_err() {
        return;
    }
    let Ok(text) = String::from_utf8(text) else {
        return;
    };
    let _ = std::thread::Builder::new()
        .name("devtest-ws".into())
        .spawn(move || run_ws_probe(&text));
}

#[expect(
    clippy::too_many_lines,
    reason = "one table of probe lines, each a few calls and one log line (-DeviceTest builds only)"
)]
fn run_ws_probe(text: &str) {
    use std::time::Instant;
    use yw_platform::http::{HttpError, HttpsUrl};
    use yw_platform::ws::WsLink;

    // The connector's own path (`ws_io::open`, which `WsConnector::connect` maps to the relay
    // worker's `ConnectError`), so the line says which check refused.
    let open = |url: &str| -> Result<crate::ws_io::WsSocket, (&'static str, u32)> {
        let url = HttpsUrl::parse(url).map_err(|_| ("invalid_url", 0))?;
        crate::ws_io::open(&crate::shell::BROKER, &url).map_err(|error| match error {
            HttpError::UpgradeRefused(status) => ("refused", u32::from(status)),
            HttpError::Tls => ("tls", 0),
            HttpError::Timeout => ("timeout", 0),
            HttpError::InvalidUrl => ("invalid_url", 0),
            HttpError::Os(crate::ws_io::os::HANDSHAKE) => ("handshake", 0),
            HttpError::Os(crate::ws_io::os::DNS) => ("dns", 0),
            HttpError::Os(crate::ws_io::os::NET) => ("net", 0),
            HttpError::Os(crate::ws_io::os::BUSY) => ("busy", 0),
            HttpError::Os(code) => ("os", code),
            HttpError::InvalidHeader | HttpError::TooLarge => ("other", 0),
        })
    };
    for (index, line) in text.lines().enumerate() {
        let number = u64::try_from(index).map_or(0, |at| at.saturating_add(1));
        let parts: Vec<&str> = line.split_whitespace().collect();
        let started = Instant::now();
        let ms = || u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        match parts.as_slice() {
            [] => {}
            [first, ..] if first.starts_with('#') => {}
            ["open", url] => match open(url) {
                Ok(link) => {
                    link.abort();
                    ws_line(number, "open_ok", 0, 0, ms());
                }
                Err((word, code)) => ws_line(number, word, code, 0, ms()),
            },
            ["echo", url, size] => {
                let size = size.parse::<usize>().unwrap_or(0).min(4 * 1_048_576);
                match open(url) {
                    Ok(link) => {
                        let sent = link.send(&"e".repeat(size));
                        let back = if sent { link.receive() } else { None };
                        let word = match &back {
                            Some(text) if text.len() == size && text.bytes().all(|b| b == b'e') => {
                                "echo_ok"
                            }
                            Some(_) => "echo_other",
                            None if sent => "closed",
                            None => "send_failed",
                        };
                        let bytes = back.map_or(0, |text| u64::try_from(text.len()).unwrap_or(0));
                        link.abort();
                        ws_line(number, word, 0, bytes, ms());
                    }
                    Err((word, code)) => ws_line(number, word, code, 0, ms()),
                }
            }
            ["recv" | "dead", url] => match open(url) {
                Ok(link) => {
                    let first = link.receive();
                    let (word, bytes) = match (&first, parts.first()) {
                        (Some(text), Some(&"recv")) => {
                            ("message", u64::try_from(text.len()).unwrap_or(0))
                        }
                        (Some(_), _) => {
                            // `dead`: keep receiving until the keepalive ends it.
                            while link.receive().is_some() {}
                            ("ended", 0)
                        }
                        (None, Some(&"dead")) => ("ended", 0),
                        (None, _) => ("closed", 0),
                    };
                    link.abort();
                    ws_line(number, word, 0, bytes, ms());
                }
                Err((word, code)) => ws_line(number, word, code, 0, ms()),
            },
            ["relay", url] => match open(url) {
                Ok(link) => {
                    let sent = link.send(
                        r#"{"id":1,"jsonrpc":"2.0","method":"irn_subscribe","params":{"topic":"0000000000000000000000000000000000000000000000000000000000000000"}}"#,
                    );
                    let back = if sent { link.receive() } else { None };
                    let word = match &back {
                        Some(text) if text.contains("\"result\"") => "relay_ok",
                        Some(_) => "relay_other",
                        None => "closed",
                    };
                    let bytes = back.map_or(0, |text| u64::try_from(text.len()).unwrap_or(0));
                    link.abort();
                    ws_line(number, word, 0, bytes, ms());
                }
                Err((word, code)) => ws_line(number, word, code, 0, ms()),
            },
            ["p256", which] => {
                let hex32 = |text: &str| -> [u8; 32] {
                    let bytes = yw_core::hex::decode(text).unwrap_or_default();
                    <[u8; 32]>::try_from(bytes.as_slice()).unwrap_or([0; 32])
                };
                let x = hex32("60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6");
                let y = hex32("7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299");
                let r = hex32("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716");
                let s = hex32("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8");
                let mut digest = yw_core::codec::sha256(b"sample");
                if *which == "bad"
                    && let Some(first) = digest.first_mut()
                {
                    *first ^= 1;
                }
                let mut signature = [0_u8; 64];
                let (head, tail) = signature.split_at_mut(32);
                head.copy_from_slice(&r);
                tail.copy_from_slice(&s);
                let valid = crate::shell::p256_verify(&x, &y, &digest, &signature);
                ws_line(
                    number,
                    if valid { "p256_valid" } else { "p256_invalid" },
                    0,
                    0,
                    ms(),
                );
            }
            ["sleep", millis] => {
                let millis = millis.parse::<u64>().unwrap_or(0).min(120_000);
                std::thread::sleep(std::time::Duration::from_millis(millis));
            }
            _ => ws_line(number, "bad_line", 0, 0, 0),
        }
    }
    logging::info("devtest", "devtest.ws_done", &[]);
    logging::flush();
}

fn ws_line(number: u64, word: &'static str, status: u32, bytes: u64, ms: u64) {
    logging::info(
        "devtest",
        "devtest.ws",
        &[
            ("n", Field::Num(number)),
            ("result", Field::Word(word)),
            ("status", Field::Num(u64::from(status))),
            ("bytes", Field::Num(bytes)),
            ("ms", Field::Num(ms)),
        ],
    );
}

/// The forced refusal between two Argon2 runs (2026-11-27 A3-4; spec/15 §5.3 (나), spec/09 §2.6):
/// `true` when the fault file of [`fault_points`] holds exactly `between` (optionally with one line
/// end). Then the shell's step between the runs (`crate::shell::argon2_between`) refuses as on a
/// low-memory device, so the refusal's path (the call ends before any write, the old password
/// still valid) can be run on an emulator. It only refuses: nothing here lets a run through.
/// Compiled only with `--cfg yw_device_test`; that step is its only caller.
pub(crate) fn refuse_between() -> bool {
    let Some(data) = crate::shell::data() else {
        return false;
    };
    let Ok(file) = std::fs::File::open(data.join(FAULT_FILE)) else {
        return false;
    };
    let mut named = Vec::new();
    if std::io::Read::read_to_end(&mut std::io::Read::take(file, FAULT_MAX), &mut named).is_err() {
        return false;
    }
    named.strip_suffix(b"\n").unwrap_or(&named) == b"between"
}

/// The short foreground service's end is dropped (2026-12-11 A7-2; spec/15 §12.1, spec/09 §2.6):
/// `true` for an end frame (`crate::ui_host::WC_SERVICE_END`) when the fault file of
/// [`fault_points`] holds exactly `wc_keep` (optionally with one line end), so Java's
/// `WcSendService` runs on after the answer and its own three-minute end can be seen on an
/// emulator. It only keeps the service up (the relay worker's lifetime is untouched). Compiled
/// only with `--cfg yw_device_test`; `crate::shell::post_frames` is its only caller.
pub(crate) fn keeps_service(frame: &[u8]) -> bool {
    if !frame.starts_with(crate::ui_host::WC_SERVICE_END) {
        return false;
    }
    let Some(data) = crate::shell::data() else {
        return false;
    };
    let Ok(file) = std::fs::File::open(data.join(FAULT_FILE)) else {
        return false;
    };
    let mut named = Vec::new();
    if std::io::Read::read_to_end(&mut std::io::Read::take(file, FAULT_MAX), &mut named).is_err() {
        return false;
    }
    let keep = named.strip_suffix(b"\n").unwrap_or(&named) == b"wc_keep";
    if keep {
        logging::warn("devtest", "devtest.wc_keep", &[]);
    }
    keep
}

/// The pairing file of [`wc_pair_link`] (2026-12-11 A7-2): `<data folder>/devtest.wcpair`, written
/// with `run-as` on the debuggable `-DeviceTest` APK; read once and deleted.
const WC_PAIR_FILE: &str = "devtest.wcpair";
/// The longest pairing link read (the link edit's limit, `EditField::WcUri`).
const WC_PAIR_MAX: u64 = 2_048;

/// The lab's mock dApp pairing (2026-12-11 A7-2; spec/09 §2.6, spec/15 §12.1): the `wc:` link of
/// [`WC_PAIR_FILE`], taken once (the file is deleted first) as a wiped string, for
/// `crate::shell::ui_input` to pair with as `연결` with the link typed would — the only way to
/// pair on Android until A7-3's pairing input (the link edit takes no text on the wire). One
/// `devtest.wcpair` line with its length only (the link holds the pairing key). Compiled only
/// with `--cfg yw_device_test`.
pub(crate) fn wc_pair_link() -> Option<yw_core::secret::Zeroizing<String>> {
    let data = crate::shell::data()?;
    let path = data.join(WC_PAIR_FILE);
    let file = std::fs::File::open(&path).ok()?;
    let mut bytes = yw_core::secret::Zeroizing::new(Vec::new());
    let read = std::io::Read::read_to_end(&mut std::io::Read::take(file, WC_PAIR_MAX), &mut bytes);
    let _ = std::fs::remove_file(&path);
    read.ok()?;
    let text = core::str::from_utf8(&bytes).ok()?.trim();
    if !text.starts_with("wc:") {
        return None;
    }
    let link = yw_core::secret::Zeroizing::new(text.to_owned());
    logging::warn(
        "devtest",
        "devtest.wcpair",
        &[(
            "len",
            Field::Num(u64::try_from(link.len()).unwrap_or(u64::MAX)),
        )],
    );
    Some(link)
}

/// The memory probe file of [`kdf_probe`] (2026-11-27 A3-4): `<data folder>/devtest.kdf`, written
/// with `run-as` on the debuggable `-DeviceTest` APK.
const KDF_FILE: &str = "devtest.kdf";
/// The probe's own folders under the data folder (never the wallet's files).
const KDF_DIR: &str = "devtest-kdf";
const KDF_OTHER_DIR: &str = "devtest-kdf-other";
/// Synthetic throwaway passwords of the probe's vaults (public test vector, no funds).
const KDF_PASSWORDS: [&[u8]; 3] = [
    b"devtest kdf password one",
    b"devtest kdf password two",
    b"devtest kdf password three",
];

/// The peak memory probe of A3-4 (2026-11-27; spec/15 §5.3 (나), spec/09 §2.6): when the probe
/// file exists, one thread makes a vault from the public test vector under synthetic passwords in
/// its own folder [`KDF_DIR`] (removed first; never the wallet's folder) on the shell's real key
/// platform (`crate::shell::platform`: the memory check, `M_PURGE` after, and between two runs
/// the purge and the check again), and logs one `devtest.kdf` line per vault call: the call, its
/// outcome word, the derivations it asks for, the peak `VmRSS` sampled every 2 ms during it, the
/// `VmRSS` before it (both KiB) and its time. The calls: an import (one run), an unlock (one), a
/// password change (two, with the platform's step between), when the file starts with `nopurge`
/// also a second change whose step is a no-op (the control: the memory a change holds without the
/// purge between; the memory check before it still runs), and a `.prev` recovery from `Locked`
/// (two: the main file is a second vault's, made in [`KDF_OTHER_DIR`] under another password, so
/// it does not open and `.prev` is restored). [`KDF_OTHER_DIR`] stays for the S07 recovery run,
/// whose script copies its `vault.ywv` over the wallet's (spec/09 §2.6). Compiled only with
/// `--cfg yw_device_test`; the start input is its only caller.
pub(crate) fn kdf_probe() {
    let Some(data) = crate::shell::data() else {
        return;
    };
    let Ok(text) = std::fs::read(data.join(KDF_FILE)) else {
        return;
    };
    let control = text.starts_with(b"nopurge");
    let data = data.to_path_buf();
    let _ = std::thread::Builder::new()
        .name("devtest-kdf".into())
        .spawn(move || {
            run_kdf_probe(&data, control);
            logging::info("devtest", "devtest.kdf_done", &[]);
            logging::flush();
        });
}

fn run_kdf_probe(data: &std::path::Path, control: bool) {
    use yw_core::password::VaultPassword;
    use yw_core::vault::{FileKind, Vault};
    use yw_engine::workers::key::platform::{KdfRuns, KeyPlatform};

    let platform = crate::shell::platform();
    let now = crate::shell::now_unix_ms() / 1000;
    let [Ok(first), Ok(second), Ok(third)] = KDF_PASSWORDS.map(VaultPassword::new) else {
        return;
    };
    // The public test vector (spec/02 §11.4), built so that no phrase is written out.
    let about = format!("{} about", ["abandon"; 11].join(" "));
    let dir = data.join(KDF_DIR);
    let other = data.join(KDF_OTHER_DIR);
    for folder in [&dir, &other] {
        let _ = std::fs::remove_dir_all(folder);
    }
    let open = |folder: &std::path::Path| {
        platform
            .open_storage(folder)
            .ok()
            .and_then(|storage| Vault::load(storage).ok())
    };
    let Some(mut vault) = open(&dir) else {
        kdf_line("open", "failed", 0, (0, 0), 0);
        return;
    };
    measure("import", 1, || {
        let slot = platform.new_slot()?;
        let _kdf = platform.kdf_begin(KdfRuns::One)?;
        vault.import_mnemonic(&first, &about, None, slot, now)
    });
    vault.lock();
    measure("unlock", 1, || {
        let slot = platform.new_slot()?;
        let _kdf = platform.kdf_begin(KdfRuns::One)?;
        vault.unlock(&first, slot).map(|_| ())
    });
    let readable = |_: FileKind, _: &[u8]| true;
    measure("change", 2, || {
        let kdf = platform.kdf_begin(KdfRuns::Two)?;
        vault
            .change_password(&first, &second, &readable, &mut || kdf.between())
            .map(|_| ())
    });
    let mut current = &second;
    if control {
        measure("change_nopurge", 2, || {
            let _kdf = platform.kdf_begin(KdfRuns::Two)?;
            vault
                .change_password(&second, &first, &readable, &mut || Ok(()))
                .map(|_| ())
        });
        current = &first;
    }
    vault.lock();
    drop(vault);
    // A second vault under another password; its `vault.ywv` replaces the probe vault's main file.
    let Some(mut made) = open(&other) else {
        kdf_line("other", "failed", 0, (0, 0), 0);
        return;
    };
    measure("other", 1, || {
        let slot = platform.new_slot()?;
        let _kdf = platform.kdf_begin(KdfRuns::One)?;
        made.import_mnemonic(&third, &about, None, slot, now)
    });
    made.lock();
    drop(made);
    let name = "vault.ywv";
    if std::fs::copy(other.join(name), dir.join(name)).is_err() {
        kdf_line("copy", "failed", 0, (0, 0), 0);
        return;
    }
    let Some(mut vault) = open(&dir) else {
        kdf_line("reopen", "failed", 0, (0, 0), 0);
        return;
    };
    measure("recover", 2, || {
        let slot = platform.new_slot()?;
        let kdf = platform.kdf_begin(KdfRuns::Two)?;
        vault
            .recover_from_prev(current, slot, now, &mut || kdf.between())
            .map(|_| ())
    });
    vault.lock();
}

/// Runs `call` while a thread samples `VmRSS` every 2 ms, and logs its line.
fn measure(
    op: &'static str,
    runs: u64,
    call: impl FnOnce() -> Result<(), yw_core::error::VaultError>,
) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    let before = vm_rss_kib().unwrap_or(0);
    let stop = Arc::new(AtomicBool::new(false));
    let peak = Arc::new(AtomicU64::new(before));
    let sampler = {
        let stop = Arc::clone(&stop);
        let peak = Arc::clone(&peak);
        std::thread::Builder::new()
            .name("devtest-rss".into())
            .spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    if let Some(now) = vm_rss_kib() {
                        peak.fetch_max(now, Ordering::SeqCst);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
            })
            .ok()
    };
    let started = std::time::Instant::now();
    let result = call();
    let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    stop.store(true, Ordering::SeqCst);
    if let Some(sampler) = sampler {
        let _ = sampler.join();
    }
    let word = match result {
        Ok(()) => "ok",
        Err(yw_core::error::VaultError::OutOfMemory) => "refused",
        Err(_) => "failed",
    };
    kdf_line(op, word, runs, (peak.load(Ordering::SeqCst), before), ms);
}

fn kdf_line(op: &'static str, word: &'static str, runs: u64, kib: (u64, u64), ms: u64) {
    logging::info(
        "devtest",
        "devtest.kdf",
        &[
            ("op", Field::Word(op)),
            ("result", Field::Word(word)),
            ("runs", Field::Num(runs)),
            ("peak_kib", Field::Num(kib.0)),
            ("before_kib", Field::Num(kib.1)),
            ("ms", Field::Num(ms)),
        ],
    );
}

/// `VmRSS` of `/proc/self/status`, in KiB.
fn vm_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|line| line.starts_with("VmRSS:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

/// The card probe file of [`card_probe`] (2026-12-08 A6-3): `<data folder>/devtest.card`,
/// written with `run-as` on the debuggable `-DeviceTest` APK. Read at most this many bytes.
const CARD_FILE: &str = "devtest.card";
const CARD_MAX: u64 = 1_024;

/// The loopback the card probe's current line set up (`None`: no loopback, every loopback input
/// is refused).
static LOOP: std::sync::Mutex<Option<crate::card_loopback::Loopback>> = std::sync::Mutex::new(None);

/// A `Native.call` input of Java's loopback ports (2026-12-08 A6-3, spec/09 §2.6): `None` for
/// any other input; for one whose first byte is [`crate::card_loopback::CARD_TAG`], the answer of
/// the loopback the card probe set up (`BAD_REQUEST` while none is). Compiled only with
/// `--cfg yw_device_test`; `call` is its only caller.
pub(crate) fn card_loopback(input: &[u8]) -> Option<yw_core::secret::Zeroizing<Vec<u8>>> {
    let rest = input.strip_prefix(&[crate::card_loopback::CARD_TAG])?;
    let mut guard = LOOP.lock().ok()?;
    Some(match guard.as_mut() {
        Some(lane) => lane.answer(rest),
        None => yw_core::secret::Zeroizing::new(vec![
            u8::try_from(crate::io_request::status::BAD_REQUEST).unwrap_or(0xFF),
        ]),
    })
}

/// The card probe of A6-3 (2026-12-08; spec/15 §10, §18 113 (6), spec/09 §2.6): when the probe
/// file exists, one thread runs its lines, one card mode each (`crate::card_loopback::Mode`;
/// `#` starts a comment), plus `cipher` (the management cipher's known answers through Java's
/// provider) and `sleep <ms>`. A mode line sets up the loopback and runs the probe's three card
/// jobs (`crate::card_loopback::probe`) on its own `AndroidCards` over the real broker, with the
/// wait bit [`crate::card_io::ALLOW_LOOPBACK`] (Java's card thread then serves the wait with its
/// loopback ports, never NFC or USB) and a 3 s wait; one `devtest.card` line logs the mode, the
/// three outcome words and what the loopback saw (waits, frames, releases, resets) — never a
/// byte. The thread starts 2 s after the start input (Java's card thread first serves the
/// wallet's start). Compiled only with `--cfg yw_device_test`; the start input is its only caller.
pub(crate) fn card_probe() {
    let Some(data) = crate::shell::data() else {
        return;
    };
    let Ok(file) = std::fs::File::open(data.join(CARD_FILE)) else {
        return;
    };
    let mut text = Vec::new();
    if std::io::Read::read_to_end(&mut std::io::Read::take(file, CARD_MAX), &mut text).is_err() {
        return;
    }
    let Ok(text) = String::from_utf8(text) else {
        return;
    };
    let _ = std::thread::Builder::new()
        .name("devtest-card".into())
        .spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(2));
            for (index, line) in text.lines().enumerate() {
                let number = u64::try_from(index).map_or(0, |at| at.saturating_add(1));
                run_card_line(number, line);
            }
            if !KEEP_LOOP.load(std::sync::atomic::Ordering::Acquire)
                && let Ok(mut guard) = LOOP.lock()
            {
                *guard = None;
            }
            logging::info("devtest", "devtest.card_done", &[]);
            logging::flush();
        });
}

fn run_card_line(number: u64, line: &str) {
    use crate::card_io::{ALLOW_LOOPBACK, ALLOW_NFC, ALLOW_USB, AndroidCards};
    use crate::card_loopback::{Loopback, Mode, probe};

    let words: Vec<&str> = line.split_whitespace().collect();
    match words.as_slice() {
        [] => return,
        [first, ..] if first.starts_with('#') => return,
        ["cipher"] => {
            card_cipher(number);
            return;
        }
        ["sleep", millis] => {
            let millis = millis.parse::<u64>().unwrap_or(0).min(60_000);
            std::thread::sleep(std::time::Duration::from_millis(millis));
            return;
        }
        ["flow", rest @ ..] => {
            card_flow(number, rest);
            return;
        }
        ["app", rest @ ..] => {
            card_app(number, rest);
            return;
        }
        _ => {}
    }
    let Some((mode, gone)) = Mode::parse(&words) else {
        logging::info(
            "devtest",
            "devtest.card",
            &[
                ("n", Field::Num(number)),
                ("result", Field::Word("bad_line")),
            ],
        );
        return;
    };
    if let Ok(mut guard) = LOOP.lock() {
        *guard = Some(Loopback::new(mode, gone));
    }
    let queue = std::sync::Arc::new(yw_engine::events::KeyQueue::default());
    let mut cards = AndroidCards::new(
        &crate::shell::BROKER,
        yw_engine::yubikey::CardStop::new(queue),
        ALLOW_NFC | ALLOW_USB | ALLOW_LOOPBACK,
    )
    .with_wait_max(std::time::Duration::from_secs(3));
    let started = std::time::Instant::now();
    let [identify, verify, change] = probe(&mut cards);
    let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let seen = LOOP
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().map(|lane| lane.seen().clone()))
        .unwrap_or_default();
    let flags = seen.releases.iter().fold(0_u64, |all, flags| {
        all.saturating_mul(10).saturating_add(u64::from(*flags))
    });
    logging::info(
        "devtest",
        "devtest.card",
        &[
            ("n", Field::Num(number)),
            ("mode", Field::Word(mode.word())),
            ("gone", Field::Num(gone.unwrap_or(0))),
            ("identify", Field::Word(identify)),
            ("verify", Field::Word(verify)),
            ("change", Field::Word(change)),
            ("waits", Field::Num(seen.waits)),
            ("frames", Field::Num(seen.frames)),
            (
                "releases",
                Field::Num(u64::try_from(seen.releases.len()).unwrap_or(u64::MAX)),
            ),
            ("release_flags", Field::Num(flags)),
            ("resets", Field::Num(seen.resets)),
            ("ms", Field::Num(ms)),
        ],
    );
    logging::flush();
}

/// `flow <mode>` (2026-12-09 A6-4, spec/15 §10, spec/09 §2.6): every S20/S21 card operation
/// (`crate::card_loopback::flow`) through Java's card thread and its loopback port, one
/// `devtest.card_flow` line per step (its word and outcome word, never a value).
fn card_flow(number: u64, words: &[&str]) {
    use crate::card_io::{ALLOW_LOOPBACK, ALLOW_NFC, ALLOW_USB, AndroidCards};
    use crate::card_loopback::{Loopback, Mode, flow};

    let Some((mode, gone)) = Mode::parse(words) else {
        logging::info(
            "devtest",
            "devtest.card_flow",
            &[("n", Field::Num(number)), ("step", Field::Word("bad_line"))],
        );
        return;
    };
    if let Ok(mut guard) = LOOP.lock() {
        *guard = Some(Loopback::new(mode, gone));
    }
    let queue = std::sync::Arc::new(yw_engine::events::KeyQueue::default());
    let mut cards = AndroidCards::new(
        &crate::shell::BROKER,
        yw_engine::yubikey::CardStop::new(queue),
        ALLOW_NFC | ALLOW_USB | ALLOW_LOOPBACK,
    )
    .with_wait_max(std::time::Duration::from_secs(3));
    for (step, outcome) in flow(&mut cards) {
        logging::info(
            "devtest",
            "devtest.card_flow",
            &[
                ("n", Field::Num(number)),
                ("mode", Field::Word(mode.word())),
                ("step", Field::Word(step)),
                ("result", Field::Word(outcome)),
            ],
        );
    }
    logging::flush();
}

/// `app <mode>` (2026-12-09 A6-4, spec/15 §10, spec/09 §2.6): the app's own card source (the
/// wallet's S20/S21, W11 and W12) also takes the loopback from now on, with this mode's mock card
/// (serial `crate::card_loopback::SERIAL`, its `OpenPGP` user PIN `crate::card_loopback::PIN`,
/// the other PINs factory); the loopback stays after the probe ends. The NFC signing switch still
/// decides a tag (`nfc`): the loopback bit is added after it. One `devtest.card_app` line.
fn card_app(number: u64, words: &[&str]) {
    use crate::card_loopback::{Loopback, Mode};

    let parsed = Mode::parse(words);
    if let Some((mode, gone)) = parsed
        && let Ok(mut guard) = LOOP.lock()
    {
        *guard = Some(Loopback::new(mode, gone));
        crate::card_io::devtest_allow(crate::card_io::ALLOW_LOOPBACK);
        KEEP_LOOP.store(true, std::sync::atomic::Ordering::Release);
    }
    logging::info(
        "devtest",
        "devtest.card_app",
        &[
            ("n", Field::Num(number)),
            (
                "mode",
                Field::Word(parsed.map_or("bad_line", |(mode, _)| mode.word())),
            ),
        ],
    );
    logging::flush();
}

/// An `app` line kept the loopback for the app's own source (2026-12-09 A6-4): the probe's end
/// leaves it.
static KEEP_LOOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The management cipher's known answers through Java's provider (2026-12-08 A6-3, spec/15 §18
/// 113 (6)): the `YubiKey`'s 3DES factory key (K1 = K2 = K3, single DES under `0102…08`: a
/// provider that refuses such a key breaks every card on its default key) and FIPS-197 C.1–C.3,
/// each encrypted and decrypted through `crate::card_io::BrokerCipher` and Java's `CardCipher`.
/// Public test vectors only. One `devtest.cipher` line per vector: its name and `ok`, `wrong` or
/// `failed`.
fn card_cipher(number: u64) {
    /// A vector: its log word, the algorithm, the key, the plain block and the cipher block.
    type CipherVector<'a> = (
        &'static str,
        MgmtAlgorithm,
        &'a [u8],
        Vec<u8>,
        &'static [u8],
    );

    use yw_core::yubikey::piv::{MgmtAlgorithm, MgmtCipher};

    let factory = [1_u8, 2, 3, 4, 5, 6, 7, 8].repeat(3);
    let aes_key: Vec<u8> = (0_u8..32).collect();
    let plain: Vec<u8> = (0_u8..16).map(|at| at.wrapping_mul(0x11)).collect();
    let vectors: [CipherVector<'_>; 5] = [
        (
            "3des_factory_1",
            MgmtAlgorithm::TripleDes,
            &factory,
            b"The qufc".to_vec(),
            &[0xbd, 0x0b, 0x28, 0xa8, 0xd8, 0x2c, 0x0d, 0x93],
        ),
        (
            "3des_factory_0",
            MgmtAlgorithm::TripleDes,
            &factory,
            vec![0; 8],
            &[0xb0, 0x73, 0xdc, 0x3f, 0xb2, 0x09, 0x53, 0x6d],
        ),
        (
            "aes128",
            MgmtAlgorithm::Aes128,
            aes_key.get(..16).unwrap_or(&[]),
            plain.clone(),
            &[
                0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
                0xc5, 0x5a,
            ],
        ),
        (
            "aes192",
            MgmtAlgorithm::Aes192,
            aes_key.get(..24).unwrap_or(&[]),
            plain.clone(),
            &[
                0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0, 0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d,
                0x71, 0x91,
            ],
        ),
        (
            "aes256",
            MgmtAlgorithm::Aes256,
            &aes_key,
            plain,
            &[
                0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
                0x60, 0x89,
            ],
        ),
    ];
    let cipher = crate::card_io::BrokerCipher::new(&crate::shell::BROKER);
    for (name, algorithm, key, block, want) in vectors {
        let word = match cipher.encrypt_block(algorithm, key, &block) {
            Ok(out) if out.as_slice() == want => match cipher.decrypt_block(algorithm, key, want) {
                Ok(back) if back.as_slice() == block.as_slice() => "ok",
                Ok(_) => "wrong",
                Err(_) => "failed",
            },
            Ok(_) => "wrong",
            Err(_) => "failed",
        };
        logging::info(
            "devtest",
            "devtest.cipher",
            &[
                ("n", Field::Num(number)),
                ("vector", Field::Word(name)),
                ("result", Field::Word(word)),
            ],
        );
    }
    logging::flush();
}
