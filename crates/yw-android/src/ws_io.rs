//! The Android `WalletConnect` relay socket and platform parts (spec/15 §12, spec/13 §4, §7;
//! 2026-12-11 A7-1): yw-engine's `RelayConnector`/`RelayLink` over the platform I/O broker's
//! relay socket lane, and the `WcPlatform` the shell hands the wallet. Rust never calls Java: a
//! Rust thread queues a socket request and waits; Java's `WsWorker` answers it.
//!
//! - **Java's half** (spec/15 §12): it opens the TCP connection, makes TLS on it with the platform
//!   default `SSLSocketFactory` (the network security config's trust: system CAs only, certificate
//!   transparency on API 36+), TLS 1.3 or 1.2 only, **the host name checked**
//!   (`setEndpointIdentificationAlgorithm("HTTPS")`, SNI set, and the default host name verifier
//!   again after the handshake: a plain `SSLSocket` checks no host name), sends the upgrade request
//!   Rust wrote ([`upgrade_request`]) and checks the answer: `101`, `Upgrade: websocket`,
//!   `Connection: upgrade`, `Sec-WebSocket-Accept` = base64(SHA-1(key ‖ GUID)) (SHA-1 is not in
//!   Rust's allow list, `MessageDigest` is a platform class), no extension and no subprotocol, the
//!   header block at most 16 KiB. From then on Java carries bytes: a read answers what came in
//!   within [`READ_WAIT_MS`] (or nothing), a write sends one frame, the close drops the socket.
//! - **Rust's half**: the request bytes, the key ([`upgrade_key`], 16 bytes of the OS RNG) and,
//!   over the bytes, yw-engine's `walletconnect::ws_frame`: masked client frames, the parser and
//!   its limits (4 MiB), the ping every 15 s with a dead connection after a silent interval, the
//!   close frame and at most 2 s for the peer's. A protocol error sends the close code and drops
//!   the socket. A connection Java holds whose Rust request timed out is closed by the cancel
//!   frame.
//! - **Secrets on the way** (spec/15 §2.4, §3.2): the relay URL holds the auth JWT and the
//!   project id. They go to Java only as the request's bytes (a `byte[]` Java writes to the TLS
//!   stream and zeroes; never a `String`); the host name is the one `String`. The relay messages
//!   are the encrypted Sign protocol's. Nothing here logs a URL, a host, a header or a message
//!   (`Debug` prints the connection number only).
//! - **The answer of the open** ([`OPEN_ANSWER`] bytes): the HTTP status, 101 only for an upgrade
//!   that passed every check; any other status (401/403: the relay refused the project id or the
//!   auth token, spec/13 §4) and Java has dropped the socket.
//!
//! Also the Verify API's parts of `WcPlatform` (spec/13 §7): its HTTP client is the shared HTTPS
//! transport (`crate::http_io::HttpIo`, 5 s per phase as Windows), and the attestation's P-256
//! check is Java's `Signature` ([`p256_verify`], `Op::P256`): only a valid signature counts, any
//! failure is "not valid" (Verify then says unknown, never verified).
//!
//! Platform-neutral (std only, no `unsafe`): the gate's Windows build tests it against a stand-in
//! Java thread, and Java's `WsHandshake` reads the same layout (`JvmTests`).
#![forbid(unsafe_code)]

use core::fmt;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use yw_core::secret::Zeroizing;
use yw_engine::services::WcPlatform;
use yw_engine::walletconnect::verify::{P256Verify, VerifyHttp};
use yw_engine::walletconnect::worker::{ConnectError, RelayConnector, RelayLink, connect_error};
use yw_engine::walletconnect::ws_frame::{
    self, CLOSE_NORMAL, CLOSE_WAIT_MS, Decoder, Event, Liveness, PING_INTERVAL_MS, READ_MAX, Tick,
};
use yw_platform::http::{HttpError, HttpsUrl, Timeouts};
use yw_platform::ws::WsLink;

use crate::http_io::HttpIo;
use crate::io_request::{IoBroker, IoError, Op, status};

/// The open request layout's version byte.
pub const OPEN_VERSION: u8 = 1;
/// Java's connect timeout, and its read timeout while it waits for the TLS handshake and the
/// upgrade's answer (yw-win's one 15 s timeout per phase).
pub const CONNECT_TIMEOUT_MS: u32 = 15_000;
/// The open's whole deadline in Rust: the connect, the handshake and the answer, with room.
pub const OPEN_DEADLINE: Duration = Duration::from_secs(35);
/// The most bytes of the server's answer header block Java reads (`WinHTTP`'s 16 KiB).
pub const HANDSHAKE_MAX: usize = 16_384;
/// The open's answer: the HTTP status (2 bytes, little-endian).
pub const OPEN_ANSWER: usize = 2;
/// How long Java holds a read for bytes before it answers with none.
pub const READ_WAIT_MS: u32 = 1_000;
/// A read's deadline in Rust: the wait and room for the queue.
pub const READ_DEADLINE: Duration = Duration::from_secs(6);
/// A write's deadline (one frame of at most 4 MiB).
pub const WRITE_DEADLINE: Duration = Duration::from_secs(15);
/// The close request's deadline.
pub const CLOSE_DEADLINE: Duration = Duration::from_millis(CLOSE_WAIT_MS);
/// The Verify API client's timeouts (Windows: 5 s for each phase, `WinWcPlatform`).
pub const VERIFY_TIMEOUTS: Timeouts = Timeouts {
    resolve_ms: 5_000,
    connect_ms: 5_000,
    send_ms: 5_000,
    receive_ms: 5_000,
};
/// The P-256 check's deadline.
pub const P256_DEADLINE: Duration = Duration::from_secs(5);
/// The P-256 check's body: x, y, the digest, r and s.
pub const P256_BODY: usize = 32 * 5;
/// The `User-Agent` of the upgrade (as every HTTPS request of the wallet, spec/15 §12).
pub const USER_AGENT: &str = "YourWallet/3";

/// The OS-error codes of this socket (fixed numbers, spec/15 §3.3): what `HttpError::Os` carries.
pub mod os {
    /// The host name did not resolve.
    pub const DNS: u32 = 1;
    /// The connection failed or broke.
    pub const NET: u32 = 2;
    /// The socket lane is full (nothing was queued).
    pub const BUSY: u32 = 3;
    /// Java's answer broke the layout.
    pub const PROTOCOL: u32 = 4;
    /// Java could not read the request, or failed otherwise.
    pub const OTHER: u32 = 5;
    /// The upgrade's answer failed a check (`Sec-WebSocket-Accept`, `Upgrade`, `Connection`, an
    /// extension, the header block).
    pub const HANDSHAKE: u32 = 6;
    /// The OS RNG failed (no key, no mask: nothing is sent).
    pub const RANDOM: u32 = 7;
}

/// A fresh `Sec-WebSocket-Key`: 16 bytes of the OS RNG, base64 (24 ASCII bytes).
///
/// # Errors
///
/// [`HttpError::Os`] ([`os::RANDOM`]) when the RNG failed.
pub fn upgrade_key() -> Result<String, HttpError> {
    // 2026-12-13 (A7-13): a checked draw (before, the raw `fill_random`).
    let nonce = yw_core::entropy::random_bytes::<16>().map_err(|_| HttpError::Os(os::RANDOM))?;
    Ok(yw_core::codec::base64::encode(&nonce))
}

/// Whether `host` is a DNS name this socket opens: not an IP literal (the relay is a name, and
/// Java's SNI takes names only). Its last label starts with a lowercase letter (2026-12-11 A7-1
/// review: before, one letter anywhere was enough, so an `inet_aton` form such as `0x7f.1` or
/// `1.0x7f`, which Bionic's resolver dials as an address, passed; every part of such a form is a
/// number, decimal, octal or `0x` hex, so none starts with a letter).
fn dns_name(host: &str) -> bool {
    !host.starts_with('[')
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host
            .rsplit('.')
            .next()
            .and_then(|last| last.bytes().next())
            .is_some_and(|first| first.is_ascii_lowercase())
}

/// The upgrade request for `url` with `key` (RFC 6455 §4.1), wiped on drop: its target holds the
/// relay's auth token and project id.
///
/// # Errors
///
/// [`HttpError::InvalidUrl`] for an IP-literal host.
pub fn upgrade_request(url: &HttpsUrl, key: &str) -> Result<Zeroizing<Vec<u8>>, HttpError> {
    if !dns_name(url.host()) {
        return Err(HttpError::InvalidUrl);
    }
    let host = match url.port() {
        Some(port) => format!("{}:{port}", url.host()),
        None => url.host().to_owned(),
    };
    let mut request = Zeroizing::new(Vec::with_capacity(url.path().len().saturating_add(256)));
    for part in [
        "GET ",
        url.path(),
        " HTTP/1.1\r\nHost: ",
        &host,
        "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ",
        key,
        "\r\nSec-WebSocket-Version: 13\r\nUser-Agent: ",
        USER_AGENT,
        "\r\n\r\n",
    ] {
        request.extend_from_slice(part.as_bytes());
    }
    Ok(request)
}

/// The open request as Java reads it (little-endian): version (1) ‖ connect ms (4) ‖ port (2) ‖
/// host length (1) ‖ host ‖ key length (1) ‖ key ‖ request length (2) ‖ request. Wiped on drop.
///
/// # Errors
///
/// [`HttpError::InvalidUrl`] for an IP-literal host or a request that does not fit.
pub fn encode_open(url: &HttpsUrl, key: &str) -> Result<Zeroizing<Vec<u8>>, HttpError> {
    let request = upgrade_request(url, key)?;
    let host = url.host().as_bytes();
    let mut body = Zeroizing::new(Vec::with_capacity(request.len().saturating_add(300)));
    body.push(OPEN_VERSION);
    body.extend_from_slice(&CONNECT_TIMEOUT_MS.to_le_bytes());
    body.extend_from_slice(&url.port().unwrap_or(443).to_le_bytes());
    body.push(u8::try_from(host.len()).map_err(|_| HttpError::InvalidUrl)?);
    body.extend_from_slice(host);
    body.push(u8::try_from(key.len()).map_err(|_| HttpError::InvalidUrl)?);
    body.extend_from_slice(key.as_bytes());
    body.extend_from_slice(
        &u16::try_from(request.len())
            .map_err(|_| HttpError::InvalidUrl)?
            .to_le_bytes(),
    );
    body.extend_from_slice(&request);
    Ok(body)
}

/// The `HttpError` of a failed socket request (codes only).
const fn socket_error(error: IoError) -> HttpError {
    match error {
        IoError::Timeout | IoError::Status(status::HTTP_TIMEOUT) => HttpError::Timeout,
        IoError::Status(status::HTTP_TLS) => HttpError::Tls,
        IoError::Status(status::WS_HANDSHAKE) => HttpError::Os(os::HANDSHAKE),
        IoError::Status(status::HTTP_DNS) => HttpError::Os(os::DNS),
        IoError::Status(status::HTTP_NET | status::WS_CLOSED) => HttpError::Os(os::NET),
        IoError::Busy => HttpError::Os(os::BUSY),
        IoError::Status(_) | IoError::Poisoned => HttpError::Os(os::OTHER),
    }
}

/// Opens the relay socket for `url` (module doc).
///
/// # Errors
///
/// [`HttpError`]: `UpgradeRefused(status)` for an answer other than 101 (401/403: the relay
/// refused the project id or the auth token), `Tls` for a refused certificate or host name,
/// `Os(HANDSHAKE)` for a 101 that failed a check, `Timeout`, or another `Os` code.
pub fn open(broker: &'static IoBroker, url: &HttpsUrl) -> Result<WsSocket, HttpError> {
    let key = upgrade_key()?;
    let body = encode_open(url, &key)?;
    let (connection, answer) = broker
        .request_ws(Op::WsOpen, &body, OPEN_ANSWER, OPEN_DEADLINE)
        .map_err(socket_error)?;
    let status = <[u8; OPEN_ANSWER]>::try_from(answer.as_slice())
        .map(u16::from_le_bytes)
        .map_err(|_| HttpError::Os(os::PROTOCOL))?;
    if status != 101 {
        return Err(HttpError::UpgradeRefused(status));
    }
    Ok(WsSocket::new(broker, connection, PING_INTERVAL_MS))
}

/// What the receiving side holds.
struct Receiving {
    decoder: Decoder,
    liveness: Liveness,
}

/// The state both sides read (a close in progress, the socket dropped).
#[derive(Default)]
struct Shared {
    /// Our close frame was (or is being) sent.
    closing: bool,
    /// The peer's close frame or the end of its stream was read.
    peer_closed: bool,
    /// The close request was sent: the connection is gone.
    done: bool,
}

/// One open relay socket (module doc): yw-platform's `WsLink`.
pub struct WsSocket {
    broker: &'static IoBroker,
    connection: u64,
    started: Instant,
    send: Mutex<()>,
    receive: Mutex<Receiving>,
    shared: Mutex<Shared>,
    changed: Condvar,
}

impl fmt::Debug for WsSocket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WsSocket")
            .field("connection", &self.connection)
            .finish_non_exhaustive()
    }
}

fn guard<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(PoisonError::into_inner)
}

impl WsSocket {
    /// The connection `connection` Java opened, pinging every `ping_ms` (tests pass less).
    #[must_use]
    pub fn new(broker: &'static IoBroker, connection: u64, ping_ms: u64) -> Self {
        Self {
            broker,
            connection,
            started: Instant::now(),
            send: Mutex::new(()),
            receive: Mutex::new(Receiving {
                decoder: Decoder::new(),
                liveness: Liveness::with_interval(0, ping_ms),
            }),
            shared: Mutex::new(Shared::default()),
            changed: Condvar::new(),
        }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn gone(&self) -> bool {
        guard(&self.shared).done
    }

    /// Sends one frame (`None`: the encoder refused it, or the RNG gave no mask). `false` when it
    /// was not sent; the connection is then dropped.
    fn write(&self, frame: Option<Vec<u8>>, deadline: Duration) -> bool {
        let Some(frame) = frame else {
            self.finish();
            return false;
        };
        let sending = guard(&self.send);
        if self.gone() {
            return false;
        }
        let mut body = Zeroizing::new(Vec::with_capacity(frame.len().saturating_add(8)));
        body.extend_from_slice(&self.connection.to_le_bytes());
        body.extend_from_slice(&frame);
        let sent = self
            .broker
            .request_ws(Op::WsWrite, &body, 0, deadline)
            .is_ok();
        drop(sending);
        if !sent {
            self.finish();
        }
        sent
    }

    /// Drops the socket once: the close request (a read Java holds then ends), and wakes a close
    /// waiting for the peer.
    fn finish(&self) {
        {
            let mut shared = guard(&self.shared);
            if shared.done {
                return;
            }
            shared.done = true;
            self.changed.notify_all();
        }
        let _ = self.broker.request_ws(
            Op::WsClose,
            &self.connection.to_le_bytes(),
            0,
            CLOSE_DEADLINE,
        );
    }

    /// The peer closed (its close frame or the end of its stream): wakes a close that waits.
    fn peer_closed(&self) {
        let mut shared = guard(&self.shared);
        shared.peer_closed = true;
        self.changed.notify_all();
    }

    /// One read: the bytes that came in (maybe none), `None` when the connection broke or ended.
    fn read(&self) -> Option<Zeroizing<Vec<u8>>> {
        let mut body = [0_u8; 16];
        let (connection, rest) = body.split_at_mut(8);
        connection.copy_from_slice(&self.connection.to_le_bytes());
        let (most, wait) = rest.split_at_mut(4);
        most.copy_from_slice(&u32::try_from(READ_MAX).unwrap_or(u32::MAX).to_le_bytes());
        wait.copy_from_slice(&READ_WAIT_MS.to_le_bytes());
        self.broker
            .request_ws(Op::WsRead, &body, READ_MAX, READ_DEADLINE)
            .ok()
            .map(|(_, bytes)| bytes)
    }

    /// The next text message, `None` when the connection is closed (module doc).
    fn next_text(&self) -> Option<String> {
        let mut receiving = guard(&self.receive);
        loop {
            if self.gone() {
                return None;
            }
            match receiving.decoder.next_event() {
                Ok(Some(Event::Text(text))) => return Some(text),
                Ok(Some(Event::Ping(payload))) => {
                    if !self.write(
                        mask_and(|mask| ws_frame::pong(&payload, mask)),
                        WRITE_DEADLINE,
                    ) {
                        return None;
                    }
                    continue;
                }
                Ok(Some(Event::Pong)) => continue,
                Ok(Some(Event::Close(code))) => {
                    let closing = guard(&self.shared).closing;
                    if !closing {
                        // Echo the close (RFC 6455 §5.5.1), then drop the socket.
                        let code = code.unwrap_or(CLOSE_NORMAL);
                        let _ = self
                            .write(mask_and(|mask| ws_frame::close(code, mask)), CLOSE_DEADLINE);
                    }
                    self.peer_closed();
                    self.finish();
                    return None;
                }
                Ok(None) => {}
                Err(error) => {
                    let code = error.close_code();
                    let _ =
                        self.write(mask_and(|mask| ws_frame::close(code, mask)), CLOSE_DEADLINE);
                    self.finish();
                    return None;
                }
            }
            match receiving.liveness.tick(self.now_ms()) {
                Tick::Wait => {}
                Tick::Ping => {
                    if !self.write(mask_and(ws_frame::ping), WRITE_DEADLINE) {
                        return None;
                    }
                }
                Tick::Dead => {
                    self.finish();
                    return None;
                }
            }
            let Some(bytes) = self.read() else {
                self.peer_closed();
                self.finish();
                return None;
            };
            if !bytes.is_empty() {
                receiving.liveness.heard();
                if let Err(error) = receiving.decoder.push(&bytes) {
                    let code = error.close_code();
                    let _ =
                        self.write(mask_and(|mask| ws_frame::close(code, mask)), CLOSE_DEADLINE);
                    self.finish();
                    return None;
                }
            }
        }
    }

    /// Our close (module doc): the close frame, at most [`CLOSE_WAIT_MS`] for the peer's (read by
    /// the receiving side), then the socket is dropped. A receive waiting returns `None`.
    fn close(&self) {
        {
            let mut shared = guard(&self.shared);
            if shared.closing || shared.done {
                return;
            }
            shared.closing = true;
        }
        if self.write(
            mask_and(|mask| ws_frame::close(CLOSE_NORMAL, mask)),
            CLOSE_DEADLINE,
        ) {
            let deadline = Instant::now().checked_add(CLOSE_DEADLINE);
            let mut shared = guard(&self.shared);
            while !shared.peer_closed && !shared.done {
                let Some(left) = deadline
                    .and_then(|deadline| deadline.checked_duration_since(Instant::now()))
                    .filter(|left| !left.is_zero())
                else {
                    break;
                };
                shared = self
                    .changed
                    .wait_timeout(shared, left)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
        }
        self.finish();
    }
}

/// A frame made with a fresh mask (`None` when the RNG failed or the encoder refused).
fn mask_and(make: impl FnOnce([u8; 4]) -> Option<Vec<u8>>) -> Option<Vec<u8>> {
    ws_frame::mask().and_then(make)
}

impl WsLink for WsSocket {
    fn send(&self, text: &str) -> bool {
        {
            let shared = guard(&self.shared);
            if shared.closing || shared.done {
                return false;
            }
        }
        self.write(mask_and(|mask| ws_frame::text(text, mask)), WRITE_DEADLINE)
    }

    fn receive(&self) -> Option<String> {
        self.next_text()
    }

    fn abort(&self) {
        self.close();
    }
}

impl Drop for WsSocket {
    fn drop(&mut self) {
        self.finish();
    }
}

/// The relay connector over [`open`].
#[derive(Debug)]
pub struct WsConnector {
    broker: &'static IoBroker,
}

impl WsConnector {
    /// A connector on `broker`.
    #[must_use]
    pub const fn new(broker: &'static IoBroker) -> Self {
        Self { broker }
    }
}

impl RelayConnector for WsConnector {
    fn connect(&mut self, url: &str) -> Result<Arc<dyn RelayLink>, ConnectError> {
        let url = HttpsUrl::parse(url).map_err(|_| ConnectError::Network)?;
        match open(self.broker, &url) {
            Ok(socket) => Ok(Arc::new(socket)),
            Err(error) => Err(connect_error(error)),
        }
    }
}

/// The P-256 ECDSA check of a Verify v3 attestation through Java's `Signature` (module doc):
/// `true` only for Java's answer "valid"; a failed request, any other answer or a non-OK status is
/// `false`.
#[must_use]
pub fn p256_verify(
    broker: &IoBroker,
    x: &[u8; 32],
    y: &[u8; 32],
    digest: &[u8; 32],
    signature: &[u8; 64],
) -> bool {
    let mut body = [0_u8; P256_BODY];
    for (chunk, part) in body.chunks_mut(32).zip([
        &x[..],
        &y[..],
        &digest[..],
        &signature[..32],
        &signature[32..],
    ]) {
        chunk.copy_from_slice(part);
    }
    matches!(
        broker
            .request(Op::P256, 0, &body, P256_DEADLINE)
            .as_deref()
            .map(Vec::as_slice),
        Ok([1])
    )
}

/// The Android `WalletConnect` platform parts (`yw_engine::services::WcPlatform`): [`WsConnector`],
/// the Verify API's [`HttpIo`] with [`VERIFY_TIMEOUTS`], and `p256` (the shell's wrapper of
/// [`p256_verify`] on its broker: a plain fn, as the engine's seam takes).
pub struct AndroidWcPlatform {
    broker: &'static IoBroker,
    p256: P256Verify,
}

impl fmt::Debug for AndroidWcPlatform {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AndroidWcPlatform")
    }
}

impl AndroidWcPlatform {
    /// The parts on `broker`, with `p256` the shell's check.
    #[must_use]
    pub const fn new(broker: &'static IoBroker, p256: P256Verify) -> Self {
        Self { broker, p256 }
    }
}

impl WcPlatform for AndroidWcPlatform {
    fn connector(&self) -> Box<dyn RelayConnector> {
        Box::new(WsConnector::new(self.broker))
    }

    fn verify_http(&self) -> Option<Box<dyn VerifyHttp + Send>> {
        Some(Box::new(HttpIo::new(self.broker, VERIFY_TIMEOUTS)))
    }

    fn p256(&self) -> P256Verify {
        self.p256
    }

    /// 2026-12-11 A7-2 (spec/15 §12.1): the relay only in front and unlocked, an approved answer
    /// through the short foreground service.
    fn front_only(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests;
