//! The Android HTTPS transport (spec/15 §12, §3.2; 2026-11-26 A3-2): yw-platform's [`Transport`]
//! (and the header-carrying post a later step's AI explanation uses) over the platform I/O broker's
//! HTTP lane. Rust never calls Java: a Rust thread encodes one request, queues it with
//! [`IoBroker::request_http`] and waits; Java's HTTP pool (`dev.yw.app.HttpWorker`, four threads
//! apart from the Keystore thread) runs it on `HttpsURLConnection` and answers with `ioComplete`.
//!
//! - **What Java gets** ([`encode_request`]): the method, Java's own connect and read timeouts,
//!   the response cap, the URL (an [`HttpsUrl`] only, so the network security config's cleartext
//!   exception for `localhost` and `127.0.0.1`, which is the `WebView`'s, never reaches this client),
//!   the caller's headers and the body. Java adds exactly `User-Agent: YourWallet/3` (as yw-win)
//!   and `Accept-Encoding: identity`; a header Java or the stack owns ([`RESERVED_HEADERS`]:
//!   `Host`, `Cookie`, `Origin`, `Referer`, `User-Agent`, `Content-Length`, …) is refused here and
//!   again in Java. Redirects, caches and cookies are off and TLS is 1.2 or 1.3 (Java's side).
//! - **The deadline is Rust's**: the request's total ([`Timeouts::total_ms`], as yw-win) runs from
//!   the call, queueing included. When it passes the call fails with [`HttpError::Timeout`] and,
//!   if Java holds the request, the broker sends a cancel and Java calls `disconnect()`; the late
//!   answer is dropped and wiped (`crate::io_request`). Name resolution cannot be interrupted in
//!   Java, so a request stuck there keeps its pool place until Java gives up; the call does not
//!   wait for that.
//! - **A timeout or a broken connection is never "not sent"**: every failure after the frame was
//!   queued is [`HttpError::Timeout`] or [`HttpError::Os`] (or `Tls`/`TooLarge`), which the shared
//!   pipelines treat as an unknown outcome for a broadcast (a journaled send stays tracked, spec/03
//!   §5.3, spec/08 §12.1), never as a refusal.
//! - **The answer** ([`decode_answer`]): status (2) ‖ `Content-Type` length (2) ‖ `Content-Type`
//!   (printable ASCII, at most [`MAX_CONTENT_TYPE_BYTES`]) ‖ body (at most the cap). Rust reads at
//!   most [`answer_max`] bytes of it (the broker's per-request limit); anything else is refused.
//! - **Secrets on the way** (spec/15 §2.4, §3.2): an RPC URL can hold a token. It goes to Java in
//!   the request frame (a `byte[]` Java zeroes after use) and becomes a Java `String` (`new
//!   URL(…)`) while the request runs, which cannot be wiped; so do header values (`setRequestProperty`
//!   takes `String`s; the RPC pipelines send none that is secret, the AI explanation's API key is
//!   A7-5's). The Rust copies are wiped on drop. Nothing here logs a URL, host or header
//!   (`Debug` prints the kind only).
//!
//! Platform-neutral (std only, no `unsafe`): the gate's Windows build tests it, and Java's
//! `HttpFrame` reads and writes the same layout (`JvmTests`).
#![forbid(unsafe_code)]

use core::fmt;
use std::time::Duration;

use yw_core::secret::Zeroizing;
use yw_platform::http::{
    EndpointUrl, HttpError, HttpReply, HttpsUrl, MAX_CONTENT_TYPE_BYTES, MAX_REQUEST_BODY,
    MAX_RESPONSE_CAP, Response, Timeouts, Transport, valid_header,
};

use crate::io_request::{IoBroker, IoError, status};

/// The request layout's version byte (the first byte of every request body).
pub const REQUEST_VERSION: u8 = 1;
/// The method byte of a GET.
pub const METHOD_GET: u8 = 1;
/// The method byte of a POST.
pub const METHOD_POST: u8 = 2;
/// The most caller headers of one request.
pub const MAX_HEADERS: usize = 16;
/// The answer's fixed part: status (2) and the `Content-Type` length (2).
pub const ANSWER_HEADER: usize = 4;

/// Header names the caller may not set (compared ignoring case): Java or its HTTP stack owns them,
/// or they would carry what spec/01 §7.4 forbids (cookies, `Origin`, `Referer`, a device
/// `User-Agent`, compression, a proxy or a protocol switch).
pub const RESERVED_HEADERS: [&str; 17] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "upgrade",
    "te",
    "trailer",
    "expect",
    "cookie",
    "cookie2",
    "origin",
    "referer",
    "user-agent",
    "accept-encoding",
    "proxy-authorization",
    "proxy-connection",
];

/// The OS-error codes of this transport (no OS code exists on this path; fixed numbers, spec/15
/// §3.3): what `HttpError::Os` carries.
pub mod os {
    /// The host name did not resolve.
    pub const DNS: u32 = 1;
    /// The connection failed or broke.
    pub const NET: u32 = 2;
    /// The HTTP lane is full (nothing was queued).
    pub const BUSY: u32 = 3;
    /// Java's answer broke the layout.
    pub const PROTOCOL: u32 = 4;
    /// Java could not read the request, or failed otherwise.
    pub const OTHER: u32 = 5;
}

/// The most answer bytes Rust reads for a request capped at `max_response`.
#[must_use]
pub const fn answer_max(max_response: usize) -> usize {
    let max = if max_response < MAX_RESPONSE_CAP {
        max_response
    } else {
        MAX_RESPONSE_CAP
    };
    max.saturating_add(ANSWER_HEADER)
        .saturating_add(MAX_CONTENT_TYPE_BYTES)
}

fn reserved(name: &str) -> bool {
    RESERVED_HEADERS
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(name))
        || name.len() >= 6
            && name
                .get(..6)
                .is_some_and(|head| head.eq_ignore_ascii_case("proxy-"))
}

/// Puts `value` as `u16` little-endian (`None` when it does not fit).
fn put_u16(out: &mut Vec<u8>, value: usize) -> Option<()> {
    out.extend_from_slice(&u16::try_from(value).ok()?.to_le_bytes());
    Some(())
}

fn put_u32(out: &mut Vec<u8>, value: u64) -> Option<()> {
    out.extend_from_slice(&u32::try_from(value).ok()?.to_le_bytes());
    Some(())
}

/// One request as Java reads it (little-endian): version (1) ‖ method (1) ‖ connect ms (4) ‖ read
/// ms (4) ‖ response cap (4) ‖ URL length (2) ‖ URL ‖ header count (1) ‖ per header: name length
/// (1) ‖ name ‖ value length (2) ‖ value ‖ body length (4) ‖ body. Wiped on drop.
///
/// # Errors
///
/// [`HttpError::InvalidHeader`] for a header that breaks the rule or is reserved, or too many;
/// [`HttpError::TooLarge`] for a body over [`MAX_REQUEST_BODY`]; [`HttpError::InvalidUrl`] when
/// the URL does not fit (never for an [`HttpsUrl`]).
pub fn encode_request(
    method: u8,
    timeouts: &Timeouts,
    url: &HttpsUrl,
    headers: &[(&str, &[u8])],
    body: &[u8],
    max_response: usize,
) -> Result<Zeroizing<Vec<u8>>, HttpError> {
    if headers.len() > MAX_HEADERS {
        return Err(HttpError::InvalidHeader);
    }
    for (name, value) in headers {
        if !valid_header(name, value) || reserved(name) {
            return Err(HttpError::InvalidHeader);
        }
    }
    if body.len() > MAX_REQUEST_BODY || (method == METHOD_GET && !body.is_empty()) {
        return Err(HttpError::TooLarge);
    }
    let text = url.expose().as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(
        32_usize
            .saturating_add(text.len())
            .saturating_add(body.len())
            .saturating_add(headers.len().saturating_mul(80)),
    ));
    out.push(REQUEST_VERSION);
    out.push(method);
    // Java's own phase timeouts: connect (name resolution is not bounded in Java) and each read.
    let connect = u64::from(timeouts.connect_ms).max(1);
    let read = u64::from(timeouts.receive_ms).max(1);
    let cap = max_response.min(MAX_RESPONSE_CAP);
    put_u32(&mut out, connect).ok_or(HttpError::InvalidUrl)?;
    put_u32(&mut out, read).ok_or(HttpError::InvalidUrl)?;
    put_u32(
        &mut out,
        u64::try_from(cap).map_err(|_| HttpError::TooLarge)?,
    )
    .ok_or(HttpError::TooLarge)?;
    put_u16(&mut out, text.len()).ok_or(HttpError::InvalidUrl)?;
    out.extend_from_slice(text);
    out.push(u8::try_from(headers.len()).map_err(|_| HttpError::InvalidHeader)?);
    for (name, value) in headers {
        out.push(u8::try_from(name.len()).map_err(|_| HttpError::InvalidHeader)?);
        out.extend_from_slice(name.as_bytes());
        put_u16(&mut out, value.len()).ok_or(HttpError::InvalidHeader)?;
        out.extend_from_slice(value);
    }
    put_u32(
        &mut out,
        u64::try_from(body.len()).map_err(|_| HttpError::TooLarge)?,
    )
    .ok_or(HttpError::TooLarge)?;
    out.extend_from_slice(body);
    Ok(out)
}

/// Java's answer of a request capped at `max_response`: status, `Content-Type` (`None` when
/// absent) and body. `None` when it breaks the layout (a short header, a length past the end, a
/// `Content-Type` that is not printable ASCII or too long, a status outside 100–599, or a body over
/// the cap: Java never sends one).
#[must_use]
pub fn decode_answer(answer: &[u8], max_response: usize) -> Option<Response> {
    let (head, rest) = answer.split_at_checked(ANSWER_HEADER)?;
    let [s0, s1, t0, t1] = *head else {
        return None;
    };
    let status = u16::from_le_bytes([s0, s1]);
    if !(100..=599).contains(&status) {
        return None;
    }
    let type_len = usize::from(u16::from_le_bytes([t0, t1]));
    if type_len > MAX_CONTENT_TYPE_BYTES {
        return None;
    }
    let (content_type, body) = rest.split_at_checked(type_len)?;
    if !content_type.iter().all(|byte| (0x20..=0x7E).contains(byte)) {
        return None;
    }
    if body.len() > max_response.min(MAX_RESPONSE_CAP) {
        return None;
    }
    let content_type = (type_len > 0)
        .then(|| String::from_utf8(content_type.to_vec()).ok())
        .flatten();
    Some(Response {
        status,
        content_type,
        body: body.to_vec(),
    })
}

/// The transport's error for a broker failure (module doc: a failure after queueing is never "not
/// sent").
#[must_use]
pub const fn error_of(error: IoError) -> HttpError {
    match error {
        IoError::Timeout => HttpError::Timeout,
        IoError::Busy => HttpError::Os(os::BUSY),
        IoError::Poisoned => HttpError::Os(os::OTHER),
        IoError::Status(code) => match code {
            status::HTTP_TIMEOUT | status::HTTP_CANCELED => HttpError::Timeout,
            status::HTTP_TLS => HttpError::Tls,
            status::HTTP_TOO_LARGE => HttpError::TooLarge,
            status::HTTP_DNS => HttpError::Os(os::DNS),
            status::HTTP_NET => HttpError::Os(os::NET),
            _ => HttpError::Os(os::OTHER),
        },
    }
}

/// The HTTPS client over a broker (module doc). One for the RPC worker; each request is
/// independent (Java's pool reuses connections, never cookies).
pub struct HttpIo<'b> {
    broker: &'b IoBroker,
    timeouts: Timeouts,
    /// Whose requests these are: the wallet's, the in-app browser's page reads (2026-12-05 A4-7
    /// review: `IoBroker::request_http_page`, behind the wallet's own) or the AI explanation's
    /// (2026-12-12 A7-5 review: `IoBroker::request_http_llm`, behind the wallet's own; before, a
    /// `pages` flag).
    share: Share,
}

/// Whose requests an [`HttpIo`] sends: which of the broker's HTTP queues they wait in
/// (2026-12-12 A7-5 review).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Share {
    Wallet,
    Pages,
    Llm,
}

impl fmt::Debug for HttpIo<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpIo")
            .field("total_ms", &self.timeouts.total_ms())
            .finish_non_exhaustive()
    }
}

impl<'b> HttpIo<'b> {
    /// A client whose requests run through `broker` with `timeouts`.
    #[must_use]
    pub const fn new(broker: &'b IoBroker, timeouts: Timeouts) -> Self {
        Self {
            broker,
            timeouts,
            share: Share::Wallet,
        }
    }

    /// The client of the in-app browser's page reads (2026-12-05 A4-7 review, spec/15 §18 105
    /// (4)): its requests wait in the broker's page-read queue and hold at most
    /// `crate::io_request::HTTP_PAGE_POOL` of Java's pool places, behind the wallet's requests.
    #[must_use]
    pub const fn pages(broker: &'b IoBroker, timeouts: Timeouts) -> Self {
        Self {
            broker,
            timeouts,
            share: Share::Pages,
        }
    }

    /// The client of the AI explanation (2026-12-12 A7-5 review, spec/15 §18 125 (7),
    /// `crate::llm_io`): its requests wait in the broker's AI queue and hold at most
    /// `crate::io_request::HTTP_LLM_POOL` of Java's pool places, behind the wallet's requests.
    #[must_use]
    pub const fn llm(broker: &'b IoBroker, timeouts: Timeouts) -> Self {
        Self {
            broker,
            timeouts,
            share: Share::Llm,
        }
    }

    /// One request with exactly the caller's `headers` (and Java's two).
    ///
    /// # Errors
    ///
    /// [`HttpError`] (module doc).
    pub fn request(
        &self,
        method: u8,
        url: &HttpsUrl,
        headers: &[(&str, &[u8])],
        body: &[u8],
        max_response: usize,
    ) -> Result<Response, HttpError> {
        let max_response = max_response.min(MAX_RESPONSE_CAP);
        let frame = encode_request(method, &self.timeouts, url, headers, body, max_response)?;
        let total = Duration::from_millis(self.timeouts.total_ms());
        let limit = answer_max(max_response);
        let answer = match self.share {
            Share::Wallet => self.broker.request_http(&frame, limit, total),
            Share::Pages => self.broker.request_http_page(&frame, limit, total),
            Share::Llm => self.broker.request_http_llm(&frame, limit, total),
        }
        .map_err(error_of)?;
        decode_answer(&answer, max_response).ok_or(HttpError::Os(os::PROTOCOL))
    }

    /// POSTs `body` with the caller's `headers` (the AI explanation's request, spec/06 §4.1: a
    /// bearer or API-key header; an RPC POST carries none).
    ///
    /// # Errors
    ///
    /// [`HttpError`].
    pub fn post(
        &self,
        url: &HttpsUrl,
        headers: &[(&str, &[u8])],
        body: &[u8],
        max_response: usize,
    ) -> Result<Response, HttpError> {
        self.request(METHOD_POST, url, headers, body, max_response)
    }
}

const JSON: &[u8] = b"application/json";

impl Transport for HttpIo<'_> {
    fn post_json(
        &self,
        url: &HttpsUrl,
        body: &[u8],
        max_response: usize,
    ) -> Result<HttpReply, HttpError> {
        self.post(
            url,
            &[("Accept", JSON), ("Content-Type", JSON)],
            body,
            max_response,
        )
        .map(|response| HttpReply {
            status: response.status,
            body: response.body,
        })
    }

    fn http_get(&self, url: &HttpsUrl, max_response: usize) -> Result<Response, HttpError> {
        self.request(METHOD_GET, url, &[("Accept", JSON)], &[], max_response)
    }

    fn http_post_text(
        &self,
        url: &HttpsUrl,
        body: &[u8],
        max_response: usize,
    ) -> Result<Response, HttpError> {
        self.post(url, &[("Content-Type", b"text/plain")], body, max_response)
    }
}

/// The AI explanation's transport seam (spec/06 §4.1): HTTPS only — a loopback `http://` endpoint
/// is refused on Android (spec/15 §12, §18 57, D8: any app on the phone can listen on a loopback
/// port). 2026-12-12 A7-5: wired, `crate::llm_io::factory` is the shell's `Services::llm` (before,
/// "not wired yet: `Services::llm` stays empty until A7-5").
impl yw_engine::explain::request::LlmTransport for HttpIo<'_> {
    fn post(
        &self,
        url: &EndpointUrl,
        headers: &[(&str, &str)],
        body: &[u8],
        max_response: usize,
    ) -> Result<yw_engine::explain::request::HttpResponse, HttpError> {
        let EndpointUrl::Https(url) = url else {
            return Err(HttpError::InvalidUrl);
        };
        let headers: Vec<(&str, &[u8])> = headers
            .iter()
            .map(|(name, value)| (*name, value.as_bytes()))
            .collect();
        let response = Self::post(self, url, &headers, body, max_response)?;
        Ok(yw_engine::explain::request::HttpResponse {
            status: response.status,
            content_type: response.content_type,
            body: response.body,
        })
    }
}

#[cfg(test)]
mod tests;
