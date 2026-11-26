//! The `-DeviceTest` debug build's test points (spec/09 §2.6): compiled only into a debug APK built
//! with `scripts/build-android.ps1 -Variant debug -DeviceTest` (`--cfg yw_device_test`; never by
//! the gate, never into a release APK).
//!
//! 2026-11-25 A2-5: the panic test's fault points ([`fault_points`], read by the status call).
//! 2026-11-25 A2 device run: also read by the start input once it started the shell (Java has not
//! sent the status request since A2-6, so the test could not run on the device).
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
