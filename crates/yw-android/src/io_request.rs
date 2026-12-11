//! Platform I/O requests (spec/15 §3.2, §18 42 N9; 2026-11-25 A2-4b): how Rust work that needs a
//! Java service (the Keystore device key, the memory facts) gets it without Rust ever calling
//! Java. A Rust thread asks [`IoBroker::request`] and blocks; Java's I/O thread takes the request
//! with `next` ([`IoBroker::take`]), does the work and answers with `ioComplete`
//! ([`IoBroker::complete`]).
//!
//! - Request ids count up from 1 and are never reused (a broker that would wrap refuses).
//! - A request has a deadline. When it passes, the request fails (fail closed: that read or write
//!   did not happen) and is taken out of the queue if Java has not taken it yet.
//! - An answer for an id that is not waiting (late, unknown, answered twice) is dropped and its
//!   body wiped ([`Zeroizing`]).
//! - A request body and an answer body are wiped when dropped: the wrap request carries the plain
//!   32-byte file key (the one exception to "no secret in `next`", spec/15 §3.2), the unwrap
//!   answer carries it back.
//!
//! The frame `next` returns (little-endian): `0x01` (an I/O request) ‖ op ‖ kind ‖ id (8) ‖ body.
//! 2026-11-25 A2-6: or `0x02` ‖ a UI frame (yw-json, UTF-8: the screen model and the effects Java
//! applies, `crate::ui_host`), posted with [`IoBroker::post_ui`]. Java's I/O thread hands a UI
//! frame to the main thread. An I/O request goes first (a Rust thread waits for it); at most
//! [`UI_MAX`] UI frames wait. A full queue first drops what a later queued model makes useless
//! (an older model, and the field writes and reveals of a model before it, [`UiKind`]); when that
//! frees nothing, it drops every waiting UI frame and tells the poster, who sends the state again
//! (`crate::ui_host::UiHost::resync`). 2026-11-25 A2-6 review: before, a full queue dropped its
//! oldest frame of any kind, so a lost field write, timer or copy left the screen silently wrong.
//! Platform-neutral (std only, no `unsafe`): the gate's Windows build tests it, and Java's
//! `IoFrame` reads the same layout (`JvmTests`).
//!
//! 2026-11-26 A3-2 (spec/15 §3.2, §12): two lanes. The Keystore lane (wrap, unwrap, memory facts,
//! create) is as before: at most [`QUEUE_MAX`] waiting, answers of at most [`ANSWER_MAX`] bytes,
//! served one at a time by Java's I/O thread. The HTTP lane ([`IoBroker::request_http`], the
//! transport of `crate::http_io`) has its own waiting limit [`HTTP_QUEUE_MAX`], an answer limit
//! per request (the response cap plus the answer header), and Java runs it on its own pool of
//! [`HTTP_POOL`] threads, never on the I/O thread: `take` hands out an HTTP frame only while
//! fewer than [`HTTP_POOL`] HTTP requests are in Java's hands, so a slow server can neither
//! delay a Keystore write nor queue work in Java without bound. An HTTP request whose deadline
//! passed after Java took it gets a cancel frame (op 6, the same id, no body; Java disconnects)
//! and keeps its pool place until Java answers (the late answer is dropped and wiped). `take`
//! hands out cancels first, then Keystore requests, then HTTP requests, then UI frames. Before,
//! there was one lane: every answer was read up to 256 bytes and every op waited in one queue.
//!
//! 2026-12-04 A5-4 (spec/15 §3.2, §6.2): a third lane, the fingerprint prompt. A prompt waits for
//! a person, so neither the key worker nor Java's I/O thread may wait for it (correction 24): the
//! key worker only submits it ([`IoBroker::submit_prompt`], at most [`PROMPT_MAX`] waiting) and
//! returns; a thread of its own ([`IoBroker::wait_prompt`]) waits for the answer and hands it to
//! the key queue; Java's I/O thread hands the frame to `BioKeys`, which shows the system prompt
//! and answers later with `ioComplete`. [`IoBroker::cancel_prompt`] (a lock, a newer prompt) and a
//! passed deadline end the wait at once and queue a cancel frame (op 6, the same id), which closes
//! the prompt; Java's late answer is dropped and wiped. `take` hands out a prompt after the
//! Keystore requests and before the HTTP requests. The fingerprint key's status and delete
//! (ops 7, 8) are Keystore-lane requests (no person).
//!
//! 2026-12-04 A5-6 (spec/15 §9.4, §3.2): a fourth lane, the paste. It has no request frame: a
//! secret window's paste press makes one waiting id ([`IoBroker::submit_clip`], at most one —
//! a newer one forgets the older), the screen host names it in the UI frame `s_paste`, Java's main
//! thread reads the clipboard and answers the id with `ioComplete` (the text as UTF-16LE, at most
//! [`CLIP_ANSWER_MAX`] bytes), then sends the input `s_clip` naming the id, and the host takes the
//! answer with [`IoBroker::take_clip`] (never waiting: Java answered before it sent the input). The
//! pasted text so never goes through `call`'s JSON; an answer of an id that no longer waits is
//! dropped and wiped like any other.

//!
//! 2026-12-11 A7-3 (spec/15 §12.2, §3.2): a lane like the paste's, the hand-over: the
//! `WalletConnect` panel's pairing inputs (a paste on the main screen, a link another app or a
//! page of the in-app browser handed to Java) make one waiting id
//! ([`IoBroker::submit_hand`], no frame; at most one per [`Hand`] — a newer one forgets the
//! older; the camera scanner's frames have a slot of their own, so a link offered while the
//! scanner runs does not end its frame and the other way round), the
//! screen host names it in a UI frame, Java answers it with `ioComplete` and then sends an input
//! naming the id, and the host takes the answer with [`IoBroker::take_hand`]. The link (it holds
//! the pairing `symKey`) so never goes through `call`'s JSON. Its own lane, so a secret
//! window's paste never forgets it (and the other way round).
//!
//! 2026-12-05 A4-7 (spec/15 §7.4, §7.5): a fifth lane, the in-app browser's page texts. The
//! document host (`crate::doc_host`) hands each text for a page to [`IoBroker::post_page`]; `next`
//! gives it out as `0x03` ‖ link (4) ‖ tab (4) ‖ generation (4) ‖ text ([`FRAME_PAGE`]), after
//! the UI frames, and Java's I/O thread hands it to the relay link (`WalletService`), which sends
//! it to `:browser` only while that link is the one named. At most [`PAGE_QUEUE_MAX`] texts and
//! [`PAGE_BYTES_MAX`] bytes wait; a text past either is dropped (the page's request then ends by
//! the bridge's own wait; nothing else waits on it).
//!
//! 2026-12-05 A4-7 review (spec/15 §12, §18 105 (4)): the in-app browser's page reads (the
//! dispatcher's read workers, `crate::http_io::HttpIo::pages`) wait in a queue of their own
//! ([`IoBroker::request_http_page`], at most [`HTTP_PAGE_QUEUE_MAX`]) and share Java's pool with
//! the wallet's HTTP requests, but `take` hands one out only after every waiting wallet request and
//! only while fewer than [`HTTP_PAGE_POOL`] page reads are in Java's hands: any page, connected or
//! not, could otherwise hold all [`HTTP_POOL`] places with slow reads for up to 30 s each, and the
//! wallet's own requests (an approval's simulation, nonce and fees, a broadcast) would wait behind
//! them past their deadlines. Before, page reads went through the wallet's HTTP lane.
//!
//! 2026-12-12 A7-5 review (spec/15 §12, §18 125 (7)): the AI explanation's requests (the
//! explanation worker and the connection test, `crate::llm_io`, `crate::http_io::HttpIo::llm`)
//! wait in a queue of their own too ([`IoBroker::request_http_llm`], at most
//! [`HTTP_LLM_QUEUE_MAX`]) and `take` hands one out only after every waiting wallet request and
//! only while fewer than [`HTTP_LLM_POOL`] are in Java's hands: an LLM answer is slow by nature
//! (about 40 s at most, a DNS wait Java cannot interrupt), so with the page reads' two places it
//! could otherwise leave an approval's re-simulation or broadcast no place before its deadline.
//! With both shares held the wallet still finds `HTTP_POOL - HTTP_PAGE_POOL - HTTP_LLM_POOL`
//! places. Before (A7-5), the AI requests went through the wallet's HTTP lane with no cap.
//!
//! 2026-12-08 A6-1 (spec/15 §10, §3.2): a sixth lane, the `YubiKey` card. A card job of the key
//! worker waits for a person (an NFC tap, a USB card plugged in) and then exchanges frames with the
//! card, so it never shares Java's Keystore I/O thread: Java hands every card op to a card thread of
//! its own (`CardWorker`), and `take` hands a card frame out after the Keystore requests and the
//! prompt and before the HTTP requests. At most [`CARD_QUEUE_MAX`] card request waits at once (a
//! card job is one sequence of frames). The wait for a card ([`Op::CardWait`]) is submitted and
//! polled ([`IoBroker::submit_card`], [`IoBroker::poll_card`]) so the card source can stop it
//! between polls ([`IoBroker::cancel_card`]: a cancel frame, op 6, ends Java's wait); since the
//! A6-1 review (2026-12-08) so is every frame the card source may still stop (a frame before the
//! first one that needs a reset), and `cancel_card` says when Java had answered the request
//! already, so that a card Java found for a wait the source then stopped is let go. Every other
//! card op is one request with its deadline ([`IoBroker::request_card`]), cancelled the same way
//! when the deadline passes after Java took it. A card frame Java never got is answered
//! [`status::OTHER`] at once ([`IoBroker::undelivered`]). The frames carry APDUs (a PIN in a
//! VERIFY, a key in an import) and the PIV management key (op 19): wiped here on drop, zeroed by
//! Java after use (the Java-heap copies are the residual of spec/15 §2.4).
//!
//! 2026-12-11 A7-1 (spec/15 §12, §3.2, spec/13 §4): a seventh lane, the `WalletConnect` relay
//! socket (`crate::ws_io`). Java opens the TLS socket and makes the upgrade ([`Op::WsOpen`]; the
//! connection is named by that request's id), then carries bytes only: a read ([`Op::WsRead`],
//! answered with what came in or nothing after a short wait), a write ([`Op::WsWrite`]) and the
//! close ([`Op::WsClose`]). Java runs them on the connection's own threads (`WsWorker`), never on
//! the I/O thread; `take` hands a socket frame out after the card requests and before the HTTP
//! requests. At most [`WS_QUEUE_MAX`] wait at once (the relay link sends one read and one write
//! at a time). A socket request whose deadline passes after Java took it gets a cancel frame,
//! which closes its connection (fail closed); one Java never got is answered [`status::OTHER`] at
//! once ([`IoBroker::undelivered`]). The Verify attestation's P-256 check ([`Op::P256`]) is a
//! Keystore-lane request (no person, no network: Java's `Signature` on the I/O thread).

use core::fmt;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use yw_core::secret::Zeroizing;

/// The first byte of an I/O request frame.
pub const FRAME_IO: u8 = 0x01;
/// The first byte of a UI frame (2026-11-25 A2-6).
pub const FRAME_UI: u8 = 0x02;
/// The most UI frames waiting for Java (2026-11-25 A2-6).
pub const UI_MAX: usize = 256;
/// The first byte of a page text for `:browser` (2026-12-05 A4-7).
pub const FRAME_PAGE: u8 = 0x03;
/// The page frame's header: tag, link, tab, generation (2026-12-05 A4-7).
pub const PAGE_HEADER: usize = 1 + 4 + 4 + 4;
/// The most page texts waiting for Java (2026-12-05 A4-7).
pub const PAGE_QUEUE_MAX: usize = 256;
/// The most page text bytes waiting for Java (2026-12-05 A4-7): eight answers of the largest size.
pub const PAGE_BYTES_MAX: usize = 8 * 1_048_576;
/// The frame header: kind byte, op, kind, id.
pub const FRAME_HEADER: usize = 1 + 1 + 1 + 8;
/// The largest body Rust reads from the `ioComplete` of a Keystore-lane request (the ops' answers
/// are at most 60 bytes). 2026-11-26 A3-2: the HTTP lane's limit is per request.
pub const ANSWER_MAX: usize = 256;
/// The longest paste answer Rust reads (2026-12-04 A5-6): the paste bound of 4 096 UTF-16 units
/// (Windows `PASTE_MAX_UTF16_UNITS`) as UTF-16LE.
pub const CLIP_ANSWER_MAX: usize = 8_192;
/// The most Keystore-lane requests waiting at once (more fail at once: nothing queues without
/// bound). 2026-11-26 A3-2: the HTTP lane has its own limit, [`HTTP_QUEUE_MAX`].
pub const QUEUE_MAX: usize = 16;
/// The most HTTP-lane requests waiting at once, taken or not (2026-11-26 A3-2).
pub const HTTP_QUEUE_MAX: usize = 16;
/// The most HTTP requests in Java's hands at once: the size of Java's HTTP pool (2026-11-26 A3-2).
pub const HTTP_POOL: usize = 4;
/// The most HTTP requests of the in-app browser's page reads in Java's hands at once (2026-12-05
/// A4-7 review, spec/15 §18 105 (4)): the pool less two places, which the wallet's own requests
/// always find (module doc).
pub const HTTP_PAGE_POOL: usize = HTTP_POOL - 2;
/// The most page-read requests waiting at once, taken or not (2026-12-05 A4-7 review): twice the
/// read workers.
pub const HTTP_PAGE_QUEUE_MAX: usize = 8;
/// The most AI explanation requests in Java's hands at once (2026-12-12 A7-5 review, spec/15
/// §18 125 (7), module doc): one, behind the wallet's own requests.
pub const HTTP_LLM_POOL: usize = 1;
/// The most AI explanation requests waiting at once, taken or not (2026-12-12 A7-5 review): the
/// explanation worker's one and the connection tests'.
pub const HTTP_LLM_QUEUE_MAX: usize = 4;
// The wallet's own requests always keep a place with both shares held (2026-12-12 A7-5 review).
const _: () = assert!(HTTP_PAGE_POOL + HTTP_LLM_POOL < HTTP_POOL);
/// The most fingerprint prompts waiting at once (2026-12-04 A5-4): one.
pub const PROMPT_MAX: usize = 1;
/// The status [`IoBroker::wait_prompt`] gives a prompt [`IoBroker::cancel_prompt`] ended (never
/// one of Java's).
pub const PROMPT_CANCELLED: i32 = -1;
/// The most card requests waiting at once (2026-12-08 A6-1): one, a card job's frames go one by
/// one.
pub const CARD_QUEUE_MAX: usize = 1;
/// The most relay socket requests waiting at once, taken or not (2026-12-11 A7-1): an open, a
/// read, a write and a close of two connections (an old one closing while a new one opens).
pub const WS_QUEUE_MAX: usize = 8;

/// What a UI frame is to the queue (2026-11-25 A2-6 review; module doc).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiKind {
    /// A screen model: a later model replaces it.
    Model,
    /// A field write or a reveal: it names a slot of the model before it, so a later model makes
    /// it useless too (Java drops a frame of another model).
    OfModel,
    /// Anything else (the scroll to the top, a timer, a copy): never dropped while room can be
    /// made.
    Other,
}

/// A platform service op.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// Wrap a 32-byte file key with the device key (body: the key; answer: 60 bytes).
    Wrap,
    /// Unwrap a wrapped file key (body: 60 bytes; answer: the 32-byte key).
    Unwrap,
    /// The memory facts before an Argon2 run (body: none; answer: [`crate::kdf_gate`]'s 25 bytes).
    Memory,
    /// Make the device key when there is none, never replacing one (body: none, kind 0; answer:
    /// none). The only op that makes the key: a wrap and an unwrap never do (spec/15 §5.2;
    /// 2026-11-25 A2-4b review, before a wrap made a missing key).
    Create,
    /// One HTTPS request (2026-11-26 A3-2, the HTTP lane; body and answer: `crate::http_io`).
    Http,
    /// Disconnect the HTTP request of this id (2026-11-26 A3-2; kind 0, no body, no answer): made
    /// by the broker when the request's deadline passed after Java took it, never requested.
    /// 2026-12-04 A5-4: also for a fingerprint prompt that was cancelled or timed out.
    Cancel,
    /// The fingerprint facts (2026-12-04 A5-4; body: none; answer: 2 bytes, `crate::bio`).
    BioStatus,
    /// Delete `yw.bio.v1` (body: none; answer: none).
    BioDelete,
    /// Make a new `yw.bio.v1` and, after a fingerprint, wrap the 32-byte bio key (prompt lane;
    /// body: key ‖ texts; answer: level ‖ 60 bytes).
    BioSeal,
    /// After a fingerprint, unwrap 60 bytes with `yw.bio.v1` (prompt lane; body: wrapped ‖ texts;
    /// answer: the 32-byte bio key).
    BioOpen,
    /// Fingerprint approval's key `yw.confirm.v1` (2026-12-04 A5-5, spec/15 §6.4; body: none;
    /// answer: 1 byte, `crate::bio::confirm_key_of`).
    ConfirmStatus,
    /// Make a new `yw.confirm.v1`, replacing one there (body: none; answer: its level byte).
    ConfirmMake,
    /// Delete `yw.confirm.v1` (body: none; answer: none).
    ConfirmDelete,
    /// After a fingerprint, the MAC of the 32-byte approval digest with `yw.confirm.v1` (prompt
    /// lane; body: digest ‖ texts; answer: level ‖ 32-byte MAC, never used but its length).
    ConfirmPrompt,
    /// Wait for a `YubiKey` (2026-12-08 A6-1, the card lane; body: 1 byte, the transports allowed,
    /// `crate::card_io::ALLOW_NFC`/`ALLOW_USB`; answer: `crate::card_io`'s card facts). Ended by
    /// a cancel frame when the card source stops.
    CardWait,
    /// One APDU frame to the NFC tag (`IsoDep.transceive`; body: the frame; answer: data ‖ SW).
    CardNfc,
    /// One USB CCID exchange (body: the bulk-OUT message, empty for a read only; answer: one
    /// bulk-IN message, `crate::ccid`).
    CardUsb,
    /// Let the card go (body: 1 byte, `crate::card_io::RELEASE_*`; answer: none).
    CardRelease,
    /// One AES or 3DES block of the PIV management-key authentication (`javax.crypto`, ECB, no
    /// padding; body: algorithm ‖ direction ‖ key ‖ block, no length byte (the algorithm fixes both
    /// lengths; 2026-12-08 A6-1 review: this said "key length ‖" by mistake); answer: the block).
    CardCipher,
    /// Open the relay socket: TLS with the host name checked, the HTTP upgrade and its
    /// `Sec-WebSocket-Accept` check (2026-12-11 A7-1, the socket lane; body and answer:
    /// `crate::ws_io`). The connection is named by this request's id from then on.
    WsOpen,
    /// Bytes that came in on a connection (body: connection ‖ most bytes ‖ wait ms; answer: 0 to
    /// that many bytes).
    WsRead,
    /// Bytes to send on a connection (body: connection ‖ bytes; answer: none).
    WsWrite,
    /// Close a connection (body: connection; answer: none).
    WsClose,
    /// The Verify attestation's ES256 check (2026-12-11 A7-1; Keystore lane; body: x ‖ y ‖ the
    /// SHA-256 digest ‖ r ‖ s, 160 bytes; answer: 1 byte, 1 for a valid signature).
    P256,
}

impl Op {
    /// The frame's op byte.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Wrap => 1,
            Self::Unwrap => 2,
            Self::Memory => 3,
            Self::Create => 4,
            Self::Http => 5,
            Self::Cancel => 6,
            Self::BioStatus => 7,
            Self::BioDelete => 8,
            Self::BioSeal => 9,
            Self::BioOpen => 10,
            Self::ConfirmStatus => 11,
            Self::ConfirmMake => 12,
            Self::ConfirmDelete => 13,
            Self::ConfirmPrompt => 14,
            Self::CardWait => 15,
            Self::CardNfc => 16,
            Self::CardUsb => 17,
            Self::CardRelease => 18,
            Self::CardCipher => 19,
            Self::WsOpen => 20,
            Self::WsRead => 21,
            Self::WsWrite => 22,
            Self::WsClose => 23,
            Self::P256 => 24,
        }
    }
}

/// Which lane a waiting request is in (2026-11-26 A3-2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lane {
    Keystore,
    Http,
    /// 2026-12-05 A4-7 review: the in-app browser's page reads (module doc).
    PageHttp,
    /// 2026-12-12 A7-5 review: the AI explanation's requests (module doc).
    LlmHttp,
    /// 2026-12-04 A5-4.
    Prompt,
    /// 2026-12-04 A5-6: a paste's answer (no frame; module doc).
    Clip,
    /// 2026-12-11 A7-3: a pairing input's hand-over (no frame; module doc), by slot.
    Hand(Hand),
    /// 2026-12-08 A6-1: the `YubiKey` card (module doc).
    Card,
    /// 2026-12-11 A7-1: the relay socket (module doc).
    Ws,
}

/// The slots of the hand-over lane (2026-12-11 A7-3, module doc): at most one id waits in each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hand {
    /// A pairing link (a paste, another app's or the in-app browser's).
    Link,
    /// A camera frame of the QR scanner.
    Frame,
}

/// The answer statuses Java sends (fixed numbers, never an exception text, spec/15 §3.3).
pub mod status {
    /// Done; the body is the answer.
    pub const OK: i32 = 0;
    /// The device key does not exist (wrap and unwrap; 2026-11-25 A2-4b review: before, only an
    /// unwrap answered it, a wrap made the key).
    pub const KEY_MISSING: i32 = 1;
    /// The device key could not be made or loaded.
    pub const KEY_FAILED: i32 = 2;
    /// The cipher refused (a bad tag, a wrong key).
    pub const CRYPTO_FAILED: i32 = 3;
    /// The device is locked (`setUnlockedDeviceRequired`).
    pub const DEVICE_LOCKED: i32 = 4;
    /// Java could not read the request.
    pub const BAD_REQUEST: i32 = 5;
    /// Anything else.
    pub const OTHER: i32 = 6;
    /// HTTP (2026-11-26 A3-2): a connect or read timeout of Java's own.
    pub const HTTP_TIMEOUT: i32 = 7;
    /// HTTP: the TLS handshake, the certificate or the host name was refused.
    pub const HTTP_TLS: i32 = 8;
    /// HTTP: the response is larger than the request's cap.
    pub const HTTP_TOO_LARGE: i32 = 9;
    /// HTTP: the host name did not resolve.
    pub const HTTP_DNS: i32 = 10;
    /// HTTP: the connection failed or broke (refused, reset, closed early).
    pub const HTTP_NET: i32 = 11;
    /// HTTP: Java disconnected it on a cancel frame (the answer is late by then and dropped).
    pub const HTTP_CANCELED: i32 = 12;
    /// Fingerprint (2026-12-04 A5-4): the prompt ended without a fingerprint and may be tried
    /// again (the negative button, error 5 or 10, the device locked): "back" of spec/15 §6.4 (2).
    pub const BIO_BACK: i32 = 13;
    /// Fingerprint: the prompt was blocked (error 7 or 9, any other error, a success that was not
    /// a fingerprint or whose cipher failed): "blocked" of spec/15 §6.4 (2).
    pub const BIO_BLOCKED: i32 = 14;
    /// Paste (2026-12-04 A5-6, spec/15 §9.4): the clipboard holds no text.
    pub const CLIP_EMPTY: i32 = 15;
    /// Paste: the clipboard's text is longer than the paste bound (it was not read into the
    /// answer; the clipboard was emptied all the same).
    pub const CLIP_TOO_LONG: i32 = 16;
    /// Paste: the window could not read the clipboard (not in front, not focused, its
    /// `FLAG_SECURE` not read back, or the system refused).
    pub const CLIP_REFUSED: i32 = 17;
    /// Card (2026-12-08 A6-1, spec/15 §10): the tag left the field or the USB card was unplugged.
    pub const CARD_GONE: i32 = 18;
    /// Card: another app holds the USB interface.
    pub const CARD_BUSY: i32 = 19;
    /// Card: the person refused the USB device permission.
    pub const CARD_DENIED: i32 = 20;
    /// Card: this phone cannot (no NFC, NFC off, an NFC tag whose frames are shorter than 261
    /// bytes, no USB host), or Java does not serve the op yet.
    pub const CARD_UNSUPPORTED: i32 = 21;
    /// Relay socket (2026-12-11 A7-1, spec/15 §12): the server answered the upgrade with 101 but
    /// its `Sec-WebSocket-Accept`, `Upgrade` or `Connection` was wrong, it named an extension or a
    /// subprotocol, or its header block broke the rules or passed 16 KiB.
    pub const WS_HANDSHAKE: i32 = 22;
    /// Relay socket: the connection is closed (the peer ended the stream, or it was closed).
    pub const WS_CLOSED: i32 = 23;
}

/// Why a request got no answer. Codes only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoError {
    /// No answer before the deadline.
    Timeout,
    /// Java answered with this non-OK status.
    Status(i32),
    /// Too many requests waiting, or the id counter is spent.
    Busy,
    /// A lock was poisoned (another thread panicked; the process is ending).
    Poisoned,
}

impl fmt::Display for IoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => formatter.write_str("platform request timed out"),
            Self::Status(code) => write!(formatter, "platform request failed ({code})"),
            Self::Busy => formatter.write_str("platform requests busy"),
            Self::Poisoned => formatter.write_str("platform requests unavailable"),
        }
    }
}

impl std::error::Error for IoError {}

/// One queued request: the frame Java will get (wiped on drop).
struct Queued {
    id: u64,
    frame: Zeroizing<Vec<u8>>,
}

/// What a waiting id has.
enum Answer {
    Waiting,
    Done(i32, Zeroizing<Vec<u8>>),
}

/// A waiting id: its answer, its lane and the most answer bytes Rust reads for it.
struct Entry {
    answer: Answer,
    lane: Lane,
    limit: usize,
}

struct State {
    last_id: u64,
    /// Keystore-lane requests not yet taken.
    queue: VecDeque<Queued>,
    /// HTTP-lane requests not yet taken (2026-11-26 A3-2).
    http_queue: VecDeque<Queued>,
    /// HTTP ids Java holds and has not answered, answered late or not (2026-11-26 A3-2).
    http_out: BTreeSet<u64>,
    /// Page-read requests not yet taken (2026-12-05 A4-7 review).
    page_http_queue: VecDeque<Queued>,
    /// The page-read ids among `http_out` (2026-12-05 A4-7 review).
    page_http_out: BTreeSet<u64>,
    /// AI explanation requests not yet taken (2026-12-12 A7-5 review).
    llm_http_queue: VecDeque<Queued>,
    /// The AI explanation ids among `http_out` (2026-12-12 A7-5 review).
    llm_http_out: BTreeSet<u64>,
    /// Ids whose cancel frame Java has not taken yet (2026-11-26 A3-2).
    cancels: VecDeque<u64>,
    /// Fingerprint prompts not yet taken (2026-12-04 A5-4).
    prompt_queue: VecDeque<Queued>,
    /// Card requests not yet taken (2026-12-08 A6-1).
    card_queue: VecDeque<Queued>,
    /// Relay socket requests not yet taken (2026-12-11 A7-1).
    ws_queue: VecDeque<Queued>,
    /// UI frames for Java, tagged, with their kind (2026-11-25 A2-6).
    ui: VecDeque<(UiKind, Vec<u8>)>,
    /// Page frames for Java, tagged (2026-12-05 A4-7), and their bytes.
    page: VecDeque<Vec<u8>>,
    page_bytes: usize,
    waiting: BTreeMap<u64, Entry>,
}

impl State {
    fn count(&self, lane: Lane) -> usize {
        // 2026-12-04 (A5-4 review): a prompt already ended (cancelled, its answer waiting for its
        // waiter thread to take it) holds no place: the next prompt, asked right after the cancel,
        // was refused `Busy` until that thread woke. Before, every entry of the lane counted.
        self.waiting
            .values()
            .filter(|entry| {
                entry.lane == lane
                    && (!matches!(lane, Lane::Prompt | Lane::Card)
                        || matches!(entry.answer, Answer::Waiting))
            })
            .count()
    }
}

/// A request frame: `FRAME_IO` ‖ op ‖ kind ‖ id ‖ body, wiped on drop.
fn frame_of(op: Op, kind: u8, id: u64, body: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut frame = Zeroizing::new(Vec::with_capacity(FRAME_HEADER.saturating_add(body.len())));
    frame.push(FRAME_IO);
    frame.push(op.number());
    frame.push(kind);
    frame.extend_from_slice(&id.to_le_bytes());
    frame.extend_from_slice(body);
    frame
}

/// The request broker (module doc). One per process (`IoBroker::new` is `const`).
pub struct IoBroker {
    state: Mutex<State>,
    /// Signalled when a request is queued (Java's `next` waits on it).
    queued: Condvar,
    /// Signalled when an answer arrives (the requesters wait on it).
    answered: Condvar,
}

impl fmt::Debug for IoBroker {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("IoBroker")
    }
}

impl Default for IoBroker {
    fn default() -> Self {
        Self::new()
    }
}

impl IoBroker {
    /// An empty broker.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: Mutex::new(State {
                last_id: 0,
                queue: VecDeque::new(),
                http_queue: VecDeque::new(),
                http_out: BTreeSet::new(),
                page_http_queue: VecDeque::new(),
                page_http_out: BTreeSet::new(),
                llm_http_queue: VecDeque::new(),
                llm_http_out: BTreeSet::new(),
                cancels: VecDeque::new(),
                prompt_queue: VecDeque::new(),
                card_queue: VecDeque::new(),
                ws_queue: VecDeque::new(),
                ui: VecDeque::new(),
                page: VecDeque::new(),
                page_bytes: 0,
                waiting: BTreeMap::new(),
            }),
            queued: Condvar::new(),
            answered: Condvar::new(),
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, State>, IoError> {
        self.state.lock().map_err(|_| IoError::Poisoned)
    }

    /// Queues `op` for `kind` with `body` and waits up to `timeout` for Java's answer.
    ///
    /// # Errors
    ///
    /// [`IoError`]: no answer in time, a non-OK status, too many waiting, or a poisoned lock.
    pub fn request(
        &self,
        op: Op,
        kind: u8,
        body: &[u8],
        timeout: Duration,
    ) -> Result<Zeroizing<Vec<u8>>, IoError> {
        if matches!(
            op,
            Op::Http | Op::Cancel | Op::BioSeal | Op::BioOpen | Op::ConfirmPrompt
        ) || is_card(op)
            || is_ws(op)
        {
            // 2026-11-26 A3-2: the HTTP lane has its own entry; a cancel is never requested.
            // 2026-12-04 A5-4: neither is a prompt, which is never waited for here.
            // 2026-12-08 A6-1: nor a card op (the card lane, never Java's Keystore thread).
            // 2026-12-11 A7-1: nor a relay socket op (the socket lane).
            return Err(IoError::Busy);
        }
        self.queue_and_wait(Lane::Keystore, op, kind, body, ANSWER_MAX, timeout)
    }

    /// Queues one HTTP-lane request (`body`: `crate::http_io`'s request) and waits up to
    /// `timeout` for its answer, reading at most `answer_max` bytes of it (2026-11-26 A3-2, module
    /// doc). When the deadline passes the request fails with [`IoError::Timeout`]; if Java holds it
    /// by then, a cancel frame asks Java to disconnect it.
    ///
    /// # Errors
    ///
    /// [`IoError`]: no answer in time, a non-OK status, the lane full, or a poisoned lock.
    pub fn request_http(
        &self,
        body: &[u8],
        answer_max: usize,
        timeout: Duration,
    ) -> Result<Zeroizing<Vec<u8>>, IoError> {
        self.queue_and_wait(Lane::Http, Op::Http, 0, body, answer_max, timeout)
    }

    /// As [`Self::request_http`], for a page read of the in-app browser (2026-12-05 A4-7 review,
    /// module doc): at most [`HTTP_PAGE_QUEUE_MAX`] wait and at most [`HTTP_PAGE_POOL`] are in
    /// Java's hands, behind the wallet's own HTTP requests.
    ///
    /// # Errors
    ///
    /// As [`Self::request_http`].
    pub fn request_http_page(
        &self,
        body: &[u8],
        answer_max: usize,
        timeout: Duration,
    ) -> Result<Zeroizing<Vec<u8>>, IoError> {
        self.queue_and_wait(Lane::PageHttp, Op::Http, 0, body, answer_max, timeout)
    }

    /// As [`Self::request_http`], for an AI explanation request (2026-12-12 A7-5 review, module
    /// doc): at most [`HTTP_LLM_QUEUE_MAX`] wait and at most [`HTTP_LLM_POOL`] is in Java's hands,
    /// behind the wallet's own HTTP requests.
    ///
    /// # Errors
    ///
    /// As [`Self::request_http`].
    pub fn request_http_llm(
        &self,
        body: &[u8],
        answer_max: usize,
        timeout: Duration,
    ) -> Result<Zeroizing<Vec<u8>>, IoError> {
        self.queue_and_wait(Lane::LlmHttp, Op::Http, 0, body, answer_max, timeout)
    }

    /// Queues one card op (2026-12-08 A6-1, module doc; not [`Op::CardWait`], which is polled) and
    /// waits up to `timeout` for its answer, reading at most `limit` bytes of it. When the deadline
    /// passes the request fails with [`IoError::Timeout`]; if Java holds it by then, a cancel frame
    /// ends it in Java.
    ///
    /// # Errors
    ///
    /// [`IoError`]: another op, no answer in time, a non-OK status, a card request already
    /// waiting, or a poisoned lock.
    pub fn request_card(
        &self,
        op: Op,
        body: &[u8],
        limit: usize,
        timeout: Duration,
    ) -> Result<Zeroizing<Vec<u8>>, IoError> {
        if !is_card(op) || op == Op::CardWait {
            return Err(IoError::Busy);
        }
        self.queue_and_wait(Lane::Card, op, 0, body, limit, timeout)
    }

    /// Queues one relay socket op (2026-12-11 A7-1, module doc) and waits up to `timeout` for its
    /// answer, reading at most `limit` bytes of it; the answer comes with the request's id (an
    /// open's id names its connection). When the deadline passes the request fails with
    /// [`IoError::Timeout`]; if Java holds it by then, a cancel frame closes its connection.
    ///
    /// # Errors
    ///
    /// [`IoError`]: another op, no answer in time, a non-OK status, the lane full, or a poisoned
    /// lock.
    pub fn request_ws(
        &self,
        op: Op,
        body: &[u8],
        limit: usize,
        timeout: Duration,
    ) -> Result<(u64, Zeroizing<Vec<u8>>), IoError> {
        if !is_ws(op) {
            return Err(IoError::Busy);
        }
        let deadline = Instant::now().checked_add(timeout).ok_or(IoError::Busy)?;
        let mut state = self.lock()?;
        let id = self.submit(&mut state, Lane::Ws, op, 0, body, limit)?;
        self.wait(state, id, deadline).map(|answer| (id, answer))
    }

    /// Queues the card op `op` (2026-12-08 A6-1: the wait for a card, [`Op::CardWait`]; since the
    /// A6-1 review the same day any card op the card source may still stop) and returns its id at
    /// once; its answer (at most `limit` bytes) is read by [`Self::poll_card`].
    ///
    /// # Errors
    ///
    /// [`IoError::Busy`] for an op that is no card op, when a card request already waits or the id
    /// counter is spent, [`IoError::Poisoned`].
    pub fn submit_card(&self, op: Op, body: &[u8], limit: usize) -> Result<u64, IoError> {
        if !is_card(op) {
            return Err(IoError::Busy);
        }
        let mut state = self.lock()?;
        self.submit(&mut state, Lane::Card, op, 0, body, limit)
    }

    /// Waits up to `slice` for the answer of the card wait `id` (2026-12-08 A6-1): `Ok(Some(_))`
    /// with it (the id is forgotten), `Ok(None)` while Java has not answered (the id keeps
    /// waiting: the caller polls again or calls [`Self::cancel_card`]).
    ///
    /// # Errors
    ///
    /// [`IoError::Status`] for a non-OK answer, [`IoError::Timeout`] for an id that no longer
    /// waits, [`IoError::Poisoned`].
    pub fn poll_card(
        &self,
        id: u64,
        slice: Duration,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, IoError> {
        let deadline = Instant::now().checked_add(slice).ok_or(IoError::Busy)?;
        let mut state = self.lock()?;
        loop {
            match state.waiting.get(&id) {
                Some(Entry {
                    answer: Answer::Done(..),
                    lane: Lane::Card,
                    ..
                }) => {
                    return match state.waiting.remove(&id).map(|entry| entry.answer) {
                        Some(Answer::Done(status::OK, body)) => Ok(Some(body)),
                        Some(Answer::Done(code, _body)) => Err(IoError::Status(code)),
                        _ => Err(IoError::Poisoned),
                    };
                }
                Some(Entry {
                    lane: Lane::Card, ..
                }) => {}
                _ => return Err(IoError::Timeout),
            }
            let Some(left) = deadline
                .checked_duration_since(Instant::now())
                .filter(|left| !left.is_zero())
            else {
                return Ok(None);
            };
            state = self
                .answered
                .wait_timeout(state, left)
                .map_err(|_| IoError::Poisoned)?
                .0;
        }
    }

    /// Ends the card request `id` (2026-12-08 A6-1): forgotten (a later answer is dropped and
    /// wiped), taken out of the queue if Java has not taken it, else a cancel frame ends it in
    /// Java. Nothing for an id that is no card request.
    ///
    /// Returns whether Java had already answered it OK (2026-12-08 A6-1 review): for a wait, Java
    /// then holds the card it found and gets no cancel frame, so the caller lets the card go
    /// ([`Op::CardRelease`]). Before, the answer was dropped with no word and Java kept a card
    /// Rust had forgotten. (An OK answer that comes after the cancel frame is Java's to undo: a
    /// cancel of a wait Java has answered lets that card go, spec/15 §3.2, A6-3.)
    pub fn cancel_card(&self, id: u64) -> bool {
        let Ok(mut state) = self.lock() else {
            return false;
        };
        let Some(entry) = state.waiting.get(&id) else {
            return false;
        };
        if entry.lane != Lane::Card {
            return false;
        }
        let answered = matches!(entry.answer, Answer::Done(..));
        let held = matches!(entry.answer, Answer::Done(status::OK, _));
        state.waiting.remove(&id);
        let untaken = state.card_queue.len();
        state.card_queue.retain(|queued| queued.id != id);
        if !answered && state.card_queue.len() == untaken {
            state.cancels.push_back(id);
            self.queued.notify_one();
        }
        held
    }

    /// Queues one fingerprint prompt (`op` [`Op::BioSeal`], [`Op::BioOpen`] or, since 2026-12-04 A5-5,
    /// [`Op::ConfirmPrompt`]) and returns its
    /// id at once (2026-12-04 A5-4, module doc): its answer is read by [`Self::wait_prompt`] (at
    /// most `limit` bytes), never by the caller.
    ///
    /// # Errors
    ///
    /// [`IoError::Busy`] for another op or a prompt already waiting, [`IoError::Poisoned`].
    pub fn submit_prompt(&self, op: Op, body: &[u8], limit: usize) -> Result<u64, IoError> {
        if !matches!(op, Op::BioSeal | Op::BioOpen | Op::ConfirmPrompt) {
            return Err(IoError::Busy);
        }
        let mut state = self.lock()?;
        self.submit(&mut state, Lane::Prompt, op, 0, body, limit)
    }

    /// Waits up to `timeout` for the answer of the prompt `id` (2026-12-04 A5-4). A passed
    /// deadline forgets the id and queues a cancel frame (Java closes the prompt);
    /// [`Self::cancel_prompt`] ends the wait with [`PROMPT_CANCELLED`].
    ///
    /// # Errors
    ///
    /// [`IoError`]: no answer in time, a non-OK status (or [`PROMPT_CANCELLED`]), a poisoned lock.
    pub fn wait_prompt(&self, id: u64, timeout: Duration) -> Result<Zeroizing<Vec<u8>>, IoError> {
        let deadline = Instant::now().checked_add(timeout).ok_or(IoError::Busy)?;
        let state = self.lock()?;
        self.wait(state, id, deadline)
    }

    /// Ends the prompt `id` (2026-12-04 A5-4): its wait returns [`PROMPT_CANCELLED`], a cancel
    /// frame closes it in Java, and Java's answer, if one still comes, is dropped. Nothing for an
    /// id that no longer waits.
    pub fn cancel_prompt(&self, id: u64) {
        let Ok(mut state) = self.lock() else {
            return;
        };
        let Some(entry) = state.waiting.get_mut(&id) else {
            return;
        };
        if entry.lane != Lane::Prompt || !matches!(entry.answer, Answer::Waiting) {
            return;
        }
        entry.answer = Answer::Done(PROMPT_CANCELLED, Zeroizing::new(Vec::new()));
        let untaken = state.prompt_queue.len();
        state.prompt_queue.retain(|queued| queued.id != id);
        if state.prompt_queue.len() == untaken {
            // Java holds it: close the prompt.
            state.cancels.push_back(id);
            self.queued.notify_one();
        }
        self.answered.notify_all();
    }

    /// Ends the prompt `id` that no thread will wait for (2026-12-04 A5-4 review: its waiter
    /// could not be started): as [`Self::cancel_prompt`], and the entry goes at once instead of
    /// staying for a waiter that never comes.
    pub fn forget_prompt(&self, id: u64) {
        self.cancel_prompt(id);
        if let Ok(mut state) = self.lock()
            && state
                .waiting
                .get(&id)
                .is_some_and(|entry| entry.lane == Lane::Prompt)
        {
            state.waiting.remove(&id);
        }
    }

    /// A new paste id (2026-12-04 A5-6, module doc): no frame is queued (the screen host names it
    /// in `s_paste`); Java's answer to it is read up to [`CLIP_ANSWER_MAX`] bytes. A paste id
    /// still waiting is forgotten first (its late answer is dropped and wiped): at most one.
    ///
    /// # Errors
    ///
    /// [`IoError::Busy`] when the id counter is spent, [`IoError::Poisoned`].
    pub fn submit_clip(&self) -> Result<u64, IoError> {
        let mut state = self.lock()?;
        state.waiting.retain(|_, entry| entry.lane != Lane::Clip);
        let id = state.last_id.checked_add(1).ok_or(IoError::Busy)?;
        state.last_id = id;
        state.waiting.insert(
            id,
            Entry {
                answer: Answer::Waiting,
                lane: Lane::Clip,
                limit: CLIP_ANSWER_MAX,
            },
        );
        Ok(id)
    }

    /// The answer of the paste id `id`, taken at once and never waited for (2026-12-04 A5-6): the
    /// id is forgotten whatever it holds, so a later answer is dropped.
    ///
    /// # Errors
    ///
    /// [`IoError::Status`] for a non-OK answer, [`IoError::Timeout`] when Java has not answered
    /// (or `id` is no paste id), [`IoError::Poisoned`].
    pub fn take_clip(&self, id: u64) -> Result<Zeroizing<Vec<u8>>, IoError> {
        let mut state = self.lock()?;
        if !state
            .waiting
            .get(&id)
            .is_some_and(|entry| entry.lane == Lane::Clip)
        {
            return Err(IoError::Timeout);
        }
        match state.waiting.remove(&id).map(|entry| entry.answer) {
            Some(Answer::Done(status::OK, body)) => Ok(body),
            Some(Answer::Done(code, _body)) => Err(IoError::Status(code)),
            _ => Err(IoError::Timeout),
        }
    }

    /// Forgets every paste id (2026-12-04 A5-6: the window closed, the wallet locked, the wait ran
    /// out); a later answer is dropped and wiped.
    pub fn forget_clip(&self) {
        if let Ok(mut state) = self.lock() {
            state.waiting.retain(|_, entry| entry.lane != Lane::Clip);
        }
    }

    /// A new hand-over id of `hand` (2026-12-11 A7-3, module doc) whose answer is read up to
    /// `limit` bytes: no frame is queued (the screen host names it in its UI frame). An id of the
    /// same slot still waiting is forgotten first (its late answer is dropped and wiped): at most
    /// one per slot.
    ///
    /// # Errors
    ///
    /// [`IoError::Busy`] when the id counter is spent, [`IoError::Poisoned`].
    pub fn submit_hand(&self, hand: Hand, limit: usize) -> Result<u64, IoError> {
        let mut state = self.lock()?;
        state
            .waiting
            .retain(|_, entry| entry.lane != Lane::Hand(hand));
        let id = state.last_id.checked_add(1).ok_or(IoError::Busy)?;
        state.last_id = id;
        state.waiting.insert(
            id,
            Entry {
                answer: Answer::Waiting,
                lane: Lane::Hand(hand),
                limit,
            },
        );
        Ok(id)
    }

    /// The answer of the hand-over id `id` of `hand`, taken at once and never waited for (2026-12-11 A7-3):
    /// the id is forgotten whatever it holds, so a later answer is dropped.
    ///
    /// # Errors
    ///
    /// [`IoError::Status`] for a non-OK answer, [`IoError::Timeout`] when Java has not answered
    /// (or `id` is no hand-over id), [`IoError::Poisoned`].
    pub fn take_hand(&self, hand: Hand, id: u64) -> Result<Zeroizing<Vec<u8>>, IoError> {
        let mut state = self.lock()?;
        if !state
            .waiting
            .get(&id)
            .is_some_and(|entry| entry.lane == Lane::Hand(hand))
        {
            return Err(IoError::Timeout);
        }
        match state.waiting.remove(&id).map(|entry| entry.answer) {
            Some(Answer::Done(status::OK, body)) => Ok(body),
            Some(Answer::Done(code, _body)) => Err(IoError::Status(code)),
            _ => Err(IoError::Timeout),
        }
    }

    /// Forgets the hand-over id of `hand` (2026-12-11 A7-3: the wallet locked, the wait ran out,
    /// the scanner closed); a later answer is dropped and wiped.
    pub fn forget_hand(&self, hand: Hand) {
        if let Ok(mut state) = self.lock() {
            state
                .waiting
                .retain(|_, entry| entry.lane != Lane::Hand(hand));
        }
    }

    /// Queues a request of `lane` and returns its id (the caller holds the lock).
    fn submit(
        &self,
        state: &mut MutexGuard<'_, State>,
        lane: Lane,
        op: Op,
        kind: u8,
        body: &[u8],
        limit: usize,
    ) -> Result<u64, IoError> {
        let max = match lane {
            Lane::Keystore => QUEUE_MAX,
            Lane::Http => HTTP_QUEUE_MAX,
            Lane::PageHttp => HTTP_PAGE_QUEUE_MAX,
            Lane::LlmHttp => HTTP_LLM_QUEUE_MAX,
            Lane::Prompt | Lane::Clip | Lane::Hand(_) => PROMPT_MAX,
            Lane::Card => CARD_QUEUE_MAX,
            Lane::Ws => WS_QUEUE_MAX,
        };
        if state.count(lane) >= max {
            return Err(IoError::Busy);
        }
        let id = state.last_id.checked_add(1).ok_or(IoError::Busy)?;
        state.last_id = id;
        let queued = Queued {
            id,
            frame: frame_of(op, kind, id, body),
        };
        match lane {
            Lane::Keystore => state.queue.push_back(queued),
            Lane::Http => state.http_queue.push_back(queued),
            Lane::PageHttp => state.page_http_queue.push_back(queued),
            Lane::LlmHttp => state.llm_http_queue.push_back(queued),
            Lane::Prompt => state.prompt_queue.push_back(queued),
            Lane::Card => state.card_queue.push_back(queued),
            Lane::Ws => state.ws_queue.push_back(queued),
            // Never submitted here (`submit_clip` and `submit_hand` make their ids without a
            // frame).
            Lane::Clip | Lane::Hand(_) => return Err(IoError::Busy),
        }
        state.waiting.insert(
            id,
            Entry {
                answer: Answer::Waiting,
                lane,
                limit,
            },
        );
        self.queued.notify_one();
        Ok(id)
    }

    fn queue_and_wait(
        &self,
        lane: Lane,
        op: Op,
        kind: u8,
        body: &[u8],
        limit: usize,
        timeout: Duration,
    ) -> Result<Zeroizing<Vec<u8>>, IoError> {
        let deadline = Instant::now().checked_add(timeout).ok_or(IoError::Busy)?;
        let mut state = self.lock()?;
        let id = self.submit(&mut state, lane, op, kind, body, limit)?;
        self.wait(state, id, deadline)
    }

    /// Waits for the answer of `id` until `deadline` (module doc).
    fn wait(
        &self,
        mut state: MutexGuard<'_, State>,
        id: u64,
        deadline: Instant,
    ) -> Result<Zeroizing<Vec<u8>>, IoError> {
        loop {
            match state.waiting.get(&id) {
                Some(Entry {
                    answer: Answer::Done(..),
                    ..
                }) => {
                    return match state.waiting.remove(&id).map(|entry| entry.answer) {
                        Some(Answer::Done(status::OK, body)) => Ok(body),
                        Some(Answer::Done(code, _body)) => Err(IoError::Status(code)),
                        _ => Err(IoError::Poisoned),
                    };
                }
                Some(_) => {}
                // Not (or no longer) waiting: nothing will answer it.
                None => return Err(IoError::Timeout),
            }
            let now = Instant::now();
            let Some(left) = deadline
                .checked_duration_since(now)
                .filter(|left| !left.is_zero())
            else {
                // Fail closed: forget the id (a late answer is dropped) and the request too if Java
                // has not taken it; an HTTP request Java holds is cancelled (2026-11-26 A3-2), and
                // so is a prompt Java holds (2026-12-04 A5-4), a card request Java holds
                // (2026-12-08 A6-1) and a relay socket request Java holds (2026-12-11 A7-1).
                let lane = state.waiting.remove(&id).map(|entry| entry.lane);
                state.queue.retain(|queued| queued.id != id);
                state.http_queue.retain(|queued| queued.id != id);
                state.page_http_queue.retain(|queued| queued.id != id);
                state.llm_http_queue.retain(|queued| queued.id != id);
                let untaken = state
                    .prompt_queue
                    .len()
                    .saturating_add(state.card_queue.len())
                    .saturating_add(state.ws_queue.len());
                state.prompt_queue.retain(|queued| queued.id != id);
                state.card_queue.retain(|queued| queued.id != id);
                state.ws_queue.retain(|queued| queued.id != id);
                let taken = untaken
                    == state
                        .prompt_queue
                        .len()
                        .saturating_add(state.card_queue.len())
                        .saturating_add(state.ws_queue.len());
                if state.http_out.contains(&id)
                    || (matches!(lane, Some(Lane::Prompt | Lane::Card | Lane::Ws)) && taken)
                {
                    state.cancels.push_back(id);
                    self.queued.notify_one();
                }
                return Err(IoError::Timeout);
            };
            state = self
                .answered
                .wait_timeout(state, left)
                .map_err(|_| IoError::Poisoned)?
                .0;
        }
    }

    /// Java's `next`: the next frame, waiting up to `timeout` for one; `None` when none came. The
    /// frame leaves the broker (the caller copies it to Java and drops it). 2026-11-26 A3-2: a
    /// cancel first, then the oldest Keystore request, then the oldest HTTP request while fewer
    /// than [`HTTP_POOL`] are in Java's hands, then a UI frame.
    #[must_use]
    pub fn take(&self, timeout: Duration) -> Option<Zeroizing<Vec<u8>>> {
        let deadline = Instant::now().checked_add(timeout)?;
        let mut state = self.lock().ok()?;
        loop {
            if let Some(id) = state.cancels.pop_front() {
                return Some(frame_of(Op::Cancel, 0, id, &[]));
            }
            if let Some(queued) = state.queue.pop_front() {
                return Some(queued.frame);
            }
            if let Some(queued) = state.prompt_queue.pop_front() {
                return Some(queued.frame);
            }
            // 2026-12-08 A6-1: then a card request.
            if let Some(queued) = state.card_queue.pop_front() {
                return Some(queued.frame);
            }
            // 2026-12-11 A7-1: then a relay socket request.
            if let Some(queued) = state.ws_queue.pop_front() {
                return Some(queued.frame);
            }
            if state.http_out.len() < HTTP_POOL
                && let Some(queued) = state.http_queue.pop_front()
            {
                state.http_out.insert(queued.id);
                return Some(queued.frame);
            }
            // 2026-12-12 A7-5 review: an AI explanation request only after every waiting wallet
            // request, and only while fewer than HTTP_LLM_POOL are in Java's hands.
            if state.http_out.len() < HTTP_POOL
                && state.llm_http_out.len() < HTTP_LLM_POOL
                && let Some(queued) = state.llm_http_queue.pop_front()
            {
                state.http_out.insert(queued.id);
                state.llm_http_out.insert(queued.id);
                return Some(queued.frame);
            }
            // 2026-12-05 A4-7 review: a page read only after every waiting wallet request, and
            // only while fewer than HTTP_PAGE_POOL page reads are in Java's hands.
            if state.http_out.len() < HTTP_POOL
                && state.page_http_out.len() < HTTP_PAGE_POOL
                && let Some(queued) = state.page_http_queue.pop_front()
            {
                state.http_out.insert(queued.id);
                state.page_http_out.insert(queued.id);
                return Some(queued.frame);
            }
            if let Some((_, frame)) = state.ui.pop_front() {
                return Some(Zeroizing::new(frame));
            }
            // 2026-12-05 A4-7: then a page text.
            if let Some(frame) = state.page.pop_front() {
                state.page_bytes = state.page_bytes.saturating_sub(frame.len());
                return Some(Zeroizing::new(frame));
            }
            let left = deadline
                .checked_duration_since(Instant::now())
                .filter(|left| !left.is_zero())?;
            state = self.queued.wait_timeout(state, left).ok()?.0;
        }
    }

    /// Queues one UI frame (`json` of `kind`, tagged here with [`FRAME_UI`]) for Java's `next`
    /// (2026-11-25 A2-6). A full queue first drops what a later queued model makes useless; when
    /// that frees nothing, every waiting UI frame is dropped, this one is not queued, and the
    /// answer is `false`: the caller must send the screen's state again (module doc; 2026-11-25
    /// A2-6 review). Nothing happens on a poisoned lock (`true`: the process is ending).
    #[must_use]
    pub fn post_ui(&self, kind: UiKind, json: &[u8]) -> bool {
        let Ok(mut state) = self.lock() else {
            return true;
        };
        if state.ui.len() >= UI_MAX {
            // Keep the last model, everything after it, and every frame no model replaces.
            if let Some(last) = state
                .ui
                .iter()
                .rposition(|(kind, _)| *kind == UiKind::Model)
            {
                let mut at = 0_usize;
                state.ui.retain(|(kind, _)| {
                    let keep = at >= last || *kind == UiKind::Other;
                    at = at.saturating_add(1);
                    keep
                });
            }
            if state.ui.len() >= UI_MAX {
                state.ui.clear();
                return false;
            }
        }
        let mut frame = Vec::with_capacity(json.len().saturating_add(1));
        frame.push(FRAME_UI);
        frame.extend_from_slice(json);
        state.ui.push_back((kind, frame));
        self.queued.notify_one();
        true
    }

    /// Queues one text for a page of `:browser` (2026-12-05 A4-7, module doc), tagged here with
    /// [`FRAME_PAGE`]. `false` (and nothing queued) when the queue holds [`PAGE_QUEUE_MAX`] texts
    /// or the text would pass [`PAGE_BYTES_MAX`] waiting bytes, or the lock is poisoned.
    #[must_use]
    pub fn post_page(&self, link: u32, tab: u32, generation: u32, text: &[u8]) -> bool {
        let Ok(mut state) = self.lock() else {
            return false;
        };
        let size = PAGE_HEADER.saturating_add(text.len());
        if state.page.len() >= PAGE_QUEUE_MAX
            || state.page_bytes.saturating_add(size) > PAGE_BYTES_MAX
        {
            return false;
        }
        let mut frame = Vec::with_capacity(size);
        frame.push(FRAME_PAGE);
        frame.extend_from_slice(&link.to_le_bytes());
        frame.extend_from_slice(&tab.to_le_bytes());
        frame.extend_from_slice(&generation.to_le_bytes());
        frame.extend_from_slice(text);
        state.page_bytes = state.page_bytes.saturating_add(size);
        state.page.push_back(frame);
        self.queued.notify_one();
        true
    }

    /// Java's `ioComplete`: the answer of `id`. Dropped (and `body` wiped) unless `id` is waiting
    /// and unanswered. Returns whether it was taken. 2026-11-26 A3-2: any answer of an HTTP id
    /// Java held, late or not, gives its pool place back.
    pub fn complete(&self, id: u64, status: i32, body: Zeroizing<Vec<u8>>) -> bool {
        let Ok(mut state) = self.lock() else {
            return false;
        };
        let held = state.http_out.remove(&id);
        state.page_http_out.remove(&id);
        state.llm_http_out.remove(&id);
        if held
            && !(state.http_queue.is_empty()
                && state.page_http_queue.is_empty()
                && state.llm_http_queue.is_empty())
        {
            self.queued.notify_one();
        }
        match state.waiting.get_mut(&id) {
            Some(Entry {
                answer: answer @ Answer::Waiting,
                ..
            }) => {
                *answer = Answer::Done(status, body);
                self.answered.notify_all();
                true
            }
            _ => false,
        }
    }

    /// `next` took `frame` from [`IoBroker::take`] but could not hand it to Java (the Java array
    /// could not be made, e.g. no memory for a frame of about 1 MiB; 2026-11-27 A3-2 review). An
    /// HTTP request (op 5) is answered [`status::OTHER`] at once and its pool place given back:
    /// Java never saw it, so no answer would ever come, and four such losses would have closed the
    /// HTTP lane for the life of the process. Any other frame is left as before (a Keystore
    /// request ends at its deadline; a lost cancel leaves the request to Java's own timeouts and
    /// repeated disconnects; a UI frame is gone). 2026-12-04 (A5-4 review): a fingerprint prompt
    /// (ops 9, 10; since 2026-12-04 A5-5 also 14) is answered [`status::BIO_BLOCKED`] at once the same way — Java never showed it,
    /// so it would have held the one prompt place until its 3-minute deadline.
    pub fn undelivered(&self, frame: &[u8]) {
        if let Some((op, _kind, id, _body)) = parse_frame(frame) {
            if op == Op::Http.number() {
                self.complete(id, status::OTHER, Zeroizing::new(Vec::new()));
            } else if op == Op::BioSeal.number()
                || op == Op::BioOpen.number()
                || op == Op::ConfirmPrompt.number()
            {
                self.complete(id, status::BIO_BLOCKED, Zeroizing::new(Vec::new()));
            } else if is_card_number(op) || is_ws_number(op) {
                // 2026-12-08 A6-1: a card frame Java never got ends at once; 2026-12-11 A7-1: so
                // does a relay socket frame.
                self.complete(id, status::OTHER, Zeroizing::new(Vec::new()));
            }
        }
    }

    /// The most answer bytes Rust reads for `id` (2026-11-26 A3-2; spec/15 §3.2): its own limit
    /// while it waits unanswered ([`ANSWER_MAX`] on the Keystore lane, its cap on the HTTP lane),
    /// else 0 (a late, unknown or second answer: its body is not read).
    #[must_use]
    pub fn answer_limit(&self, id: u64) -> usize {
        self.lock().map_or(0, |state| match state.waiting.get(&id) {
            Some(Entry {
                answer: Answer::Waiting,
                limit,
                ..
            }) => *limit,
            _ => 0,
        })
    }

    /// How many requests wait for an answer (tests and the panic-free shutdown check).
    #[must_use]
    pub fn waiting(&self) -> usize {
        self.lock().map_or(0, |state| state.waiting.len())
    }

    /// How many HTTP requests Java holds, answered late or not yet (tests; 2026-11-26 A3-2).
    #[must_use]
    pub fn http_held(&self) -> usize {
        self.lock().map_or(0, |state| state.http_out.len())
    }
}

/// Whether `op` is a card-lane op (2026-12-08 A6-1).
const fn is_card(op: Op) -> bool {
    matches!(
        op,
        Op::CardWait | Op::CardNfc | Op::CardUsb | Op::CardRelease | Op::CardCipher
    )
}

/// Whether the op byte `op` is a card-lane op (2026-12-08 A6-1).
fn is_card_number(op: u8) -> bool {
    [
        Op::CardWait,
        Op::CardNfc,
        Op::CardUsb,
        Op::CardRelease,
        Op::CardCipher,
    ]
    .iter()
    .any(|card| card.number() == op)
}

/// Whether `op` is a relay socket op (2026-12-11 A7-1; not [`Op::P256`], a Keystore-lane op).
const fn is_ws(op: Op) -> bool {
    matches!(op, Op::WsOpen | Op::WsRead | Op::WsWrite | Op::WsClose)
}

/// Whether the op byte `op` is a relay socket op (2026-12-11 A7-1).
fn is_ws_number(op: u8) -> bool {
    [Op::WsOpen, Op::WsRead, Op::WsWrite, Op::WsClose]
        .iter()
        .any(|ws| ws.number() == op)
}

/// The parts of a request frame (what Java's `IoFrame` reads), for tests and checks.
#[must_use]
pub fn parse_frame(frame: &[u8]) -> Option<(u8, u8, u64, &[u8])> {
    let (head, body) = frame.split_at_checked(FRAME_HEADER)?;
    let [tag, op, kind, id @ ..] = head else {
        return None;
    };
    if *tag != FRAME_IO {
        return None;
    }
    let id = u64::from_le_bytes(<[u8; 8]>::try_from(id).ok()?);
    Some((*op, *kind, id, body))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use yw_core::secret::Zeroizing;

    use super::{
        ANSWER_MAX, CLIP_ANSWER_MAX, FRAME_IO, FRAME_UI, HTTP_LLM_POOL, HTTP_LLM_QUEUE_MAX,
        HTTP_PAGE_POOL, HTTP_PAGE_QUEUE_MAX, HTTP_POOL, HTTP_QUEUE_MAX, IoBroker, IoError, Op,
        QUEUE_MAX, UI_MAX, UiKind, parse_frame, status,
    };

    const LONG: Duration = Duration::from_secs(5);
    const SHORT: Duration = Duration::from_millis(50);
    /// (2026-12-03 A3-13d, spec/15 §18 91 (6)) The deadline of a request the test's own stand-in
    /// takes before it times out: 2 s, not 100–200 ms, so that a loaded gate cannot let the
    /// deadline pass before the stand-in took the frame (the race of §18 90 (6)). One constant for
    /// every such test (2026-12-03 A3-13d review), so that none is shortened alone.
    const TAKEN_DEADLINE: Duration = Duration::from_secs(2);

    /// A Java stand-in: answers every request with `answer(op, body)`.
    fn serve(
        broker: Arc<IoBroker>,
        count: usize,
        answer: impl Fn(u8, &[u8]) -> (i32, Vec<u8>) + Send + 'static,
    ) -> std::thread::JoinHandle<Vec<u64>> {
        std::thread::spawn(move || {
            let mut ids = Vec::new();
            while ids.len() < count {
                let Some(frame) = broker.take(LONG) else {
                    break;
                };
                let (op, _kind, id, body) = parse_frame(&frame).unwrap();
                let (code, reply) = answer(op, body);
                ids.push(id);
                broker.complete(id, code, Zeroizing::new(reply));
            }
            ids
        })
    }

    /// 2026-12-04 A5-4 (spec/15 §3.2, §6.2): a prompt is submitted without waiting, one at a time,
    /// is never a `request`, comes after the Keystore requests, and is answered to its own waiter;
    /// a cancel ends that wait at once, sends Java a cancel frame and drops Java's late answer.
    #[test]
    fn a_prompt_is_submitted_waited_for_elsewhere_and_cancelled() {
        let broker = Arc::new(IoBroker::new());
        assert_eq!(
            broker.request(Op::BioSeal, 0, &[], SHORT).map(|_| ()),
            Err(IoError::Busy)
        );
        assert_eq!(broker.submit_prompt(Op::Wrap, &[], 32), Err(IoError::Busy));
        let id = broker.submit_prompt(Op::BioOpen, &[1; 60], 32).unwrap();
        assert_eq!(
            broker.submit_prompt(Op::BioOpen, &[1; 60], 32),
            Err(IoError::Busy),
            "one prompt at a time"
        );
        // A Keystore request queued later is taken first.
        let keystore = std::thread::spawn({
            let broker = Arc::clone(&broker);
            move || {
                broker
                    .request(Op::BioStatus, 0, &[], LONG)
                    .map(|body| body.to_vec())
            }
        });
        while broker.waiting() < 2 {
            std::thread::sleep(Duration::from_millis(1));
        }
        let frame = broker.take(LONG).unwrap();
        let (op, _, first, _) = parse_frame(&frame).unwrap();
        assert_eq!(
            op,
            Op::BioStatus.number(),
            "the Keystore request before the prompt"
        );
        broker.complete(first, status::OK, Zeroizing::new(vec![1, 0]));
        assert_eq!(keystore.join().unwrap().unwrap(), [1, 0]);
        assert_ne!(first, id);
        let frame = broker.take(LONG).unwrap();
        let (op, _, taken, body) = parse_frame(&frame).unwrap();
        assert_eq!((op, taken, body.len()), (Op::BioOpen.number(), id, 60));
        // Its waiter gets the answer.
        let waiter = std::thread::spawn({
            let broker = Arc::clone(&broker);
            move || broker.wait_prompt(id, LONG).map(|body| body.to_vec())
        });
        assert!(broker.complete(id, status::OK, Zeroizing::new(vec![5; 32])));
        assert_eq!(waiter.join().unwrap().unwrap(), vec![5; 32]);
        // A cancelled prompt: the wait ends at once, Java gets a cancel frame, its answer drops.
        let id = broker.submit_prompt(Op::BioSeal, &[2; 40], 61).unwrap();
        let frame = broker.take(LONG).unwrap();
        assert_eq!(parse_frame(&frame).unwrap().2, id);
        let waiter = std::thread::spawn({
            let broker = Arc::clone(&broker);
            move || broker.wait_prompt(id, LONG).map(|body| body.to_vec())
        });
        broker.cancel_prompt(id);
        assert_eq!(
            waiter.join().unwrap(),
            Err(IoError::Status(super::PROMPT_CANCELLED))
        );
        let frame = broker.take(LONG).unwrap();
        assert_eq!(
            parse_frame(&frame).map(|(op, _, other, _)| (op, other)),
            Some((Op::Cancel.number(), id))
        );
        assert!(!broker.complete(id, status::OK, Zeroizing::new(vec![1; 61])));
        assert_eq!(broker.waiting(), 0);
        // A prompt past its deadline is cancelled too; one never taken leaves the queue.
        let id = broker.submit_prompt(Op::BioOpen, &[3; 60], 32).unwrap();
        assert_eq!(
            broker.wait_prompt(id, SHORT).map(|_| ()),
            Err(IoError::Timeout)
        );
        assert!(
            broker.take(SHORT).is_none(),
            "an untaken prompt is simply gone"
        );
        assert_eq!(broker.waiting(), 0);
    }

    /// 2026-12-04 (A5-4 review): a cancelled prompt holds no place, so the next one is taken at
    /// once even before the cancelled one's waiter woke; a prompt no thread waits for is forgotten
    /// whole; a prompt frame `next` could not hand to Java ends blocked at once.
    #[test]
    fn a_cancelled_or_lost_prompt_frees_the_prompt_place() {
        let broker = Arc::new(IoBroker::new());
        let first = broker.submit_prompt(Op::BioOpen, &[1; 60], 32).unwrap();
        broker.take(LONG).unwrap();
        broker.cancel_prompt(first);
        // The first's waiter has not run: its entry is still there, ended.
        assert_eq!(broker.waiting(), 1);
        let second = broker.submit_prompt(Op::BioOpen, &[1; 60], 32).unwrap();
        assert_eq!(
            broker.wait_prompt(first, LONG).map(|_| ()),
            Err(IoError::Status(super::PROMPT_CANCELLED))
        );
        // No waiter for the second: forgotten, nothing left, the place free.
        broker.forget_prompt(second);
        assert_eq!(broker.waiting(), 0);
        let third = broker.submit_prompt(Op::BioSeal, &[2; 40], 61).unwrap();
        // Java gets the first's cancel and the third's frame; the second was never taken, so
        // nothing of it.
        let mut frames = Vec::new();
        while let Some(frame) = broker.take(SHORT) {
            frames.push(parse_frame(&frame).map(|(op, _, id, _)| (op, id)).unwrap());
        }
        assert_eq!(
            frames,
            [(Op::Cancel.number(), first), (Op::BioSeal.number(), third)]
        );
        // The third's frame could not be handed to Java: blocked at once, the place free.
        broker.undelivered(&super::frame_of(Op::BioSeal, 0, third, &[2; 40]));
        assert_eq!(
            broker.wait_prompt(third, SHORT).map(|_| ()),
            Err(IoError::Status(status::BIO_BLOCKED))
        );
        // 2026-12-04 A5-5: fingerprint approval's prompt is a prompt like the others.
        assert_eq!(
            broker.request(Op::ConfirmPrompt, 0, &[], SHORT).map(|_| ()),
            Err(IoError::Busy)
        );
        let fourth = broker
            .submit_prompt(Op::ConfirmPrompt, &[5; 40], 33)
            .unwrap();
        broker.undelivered(&super::frame_of(Op::ConfirmPrompt, 0, fourth, &[5; 40]));
        assert_eq!(
            broker.wait_prompt(fourth, SHORT).map(|_| ()),
            Err(IoError::Status(status::BIO_BLOCKED))
        );
        assert_eq!(broker.waiting(), 0);
        assert!(broker.submit_prompt(Op::BioOpen, &[1; 60], 32).is_ok());
    }

    #[test]
    fn a_request_gets_its_answer_and_ids_count_up() {
        let broker = Arc::new(IoBroker::new());
        let java = serve(Arc::clone(&broker), 3, |op, body| {
            (status::OK, [&[op][..], body].concat())
        });
        for round in 1..=3_u8 {
            let answer = broker.request(Op::Wrap, 2, &[round; 32], LONG).unwrap();
            assert_eq!(answer[0], 1);
            assert_eq!(&answer[1..], &[round; 32]);
        }
        assert_eq!(java.join().unwrap(), [1, 2, 3]);
        assert_eq!(broker.waiting(), 0);
    }

    #[test]
    fn the_frame_layout() {
        let broker = Arc::new(IoBroker::new());
        let java = std::thread::spawn({
            let broker = Arc::clone(&broker);
            move || {
                let frame = broker.take(LONG).unwrap();
                let copy = frame.to_vec();
                let (_, _, id, _) = parse_frame(&frame).unwrap();
                broker.complete(id, status::OK, Zeroizing::new(Vec::new()));
                copy
            }
        });
        broker.request(Op::Unwrap, 3, &[0xab, 0xcd], LONG).unwrap();
        let frame = java.join().unwrap();
        assert_eq!(frame, [FRAME_IO, 2, 3, 1, 0, 0, 0, 0, 0, 0, 0, 0xab, 0xcd]);
        assert_eq!(parse_frame(&[0x02; 12]), None);
        assert_eq!(parse_frame(&[FRAME_IO; 10]), None);
        assert_eq!(Op::Memory.number(), 3);
        assert_eq!(Op::Create.number(), 4);
    }

    #[test]
    fn a_status_is_an_error_and_the_body_is_dropped() {
        let broker = Arc::new(IoBroker::new());
        let java = serve(Arc::clone(&broker), 1, |_, _| {
            (status::KEY_MISSING, vec![9; 32])
        });
        assert_eq!(
            broker.request(Op::Unwrap, 1, &[0; 60], LONG).map(|_| ()),
            Err(IoError::Status(status::KEY_MISSING))
        );
        java.join().unwrap();
    }

    #[test]
    fn timeout_fails_closed_and_late_answers_are_dropped() {
        let broker = IoBroker::new();
        // Nobody serves: the request times out and leaves the queue.
        assert_eq!(
            broker.request(Op::Memory, 0, &[], SHORT).map(|_| ()),
            Err(IoError::Timeout)
        );
        assert_eq!(broker.waiting(), 0);
        assert!(
            broker.take(Duration::ZERO).is_none(),
            "the timed-out request was withdrawn"
        );
        // The late answer for id 1 is dropped; the next request is id 2, never 1 again.
        assert!(!broker.complete(1, status::OK, Zeroizing::new(vec![1; 32])));
        let broker = Arc::new(broker);
        let java = serve(Arc::clone(&broker), 1, |_, _| (status::OK, Vec::new()));
        broker.request(Op::Memory, 0, &[], LONG).unwrap();
        assert_eq!(java.join().unwrap(), [2]);
        assert!(
            !broker.complete(2, status::OK, Zeroizing::new(Vec::new())),
            "answered twice"
        );
    }

    /// (2026-12-02 A3-13c review) The request's deadline is `TAKEN_DEADLINE` (2 s; 2026-12-03 A3-13d
    /// review: the module constant, before a local `TAKEN` of the same value), not `SHORT`, and the
    /// stand-in answers only after the request returned: before, a 50 ms deadline could pass
    /// before the stand-in thread took the frame under load (the request then left the queue and
    /// `take` found nothing), which failed the gate once (exit 23) with no fault in the broker.
    #[test]
    fn a_taken_request_that_times_out_drops_its_answer() {
        let broker = Arc::new(IoBroker::new());
        let (timed_out, wait_for_it) = std::sync::mpsc::channel::<()>();
        let java = std::thread::spawn({
            let broker = Arc::clone(&broker);
            move || {
                let frame = broker.take(LONG).unwrap();
                let (_, _, id, _) = parse_frame(&frame).unwrap();
                wait_for_it.recv_timeout(LONG).unwrap();
                broker.complete(id, status::OK, Zeroizing::new(vec![7; 32]))
            }
        });
        assert_eq!(
            broker
                .request(Op::Unwrap, 1, &[0; 60], TAKEN_DEADLINE)
                .map(|_| ()),
            Err(IoError::Timeout)
        );
        timed_out.send(()).unwrap();
        assert!(!java.join().unwrap(), "the late answer was not taken");
        assert_eq!(broker.waiting(), 0);
    }

    #[test]
    fn the_queue_is_bounded() {
        let broker = Arc::new(IoBroker::new());
        let waiters: Vec<_> = (0..QUEUE_MAX)
            .map(|_| {
                let broker = Arc::clone(&broker);
                std::thread::spawn(move || broker.request(Op::Memory, 0, &[], LONG).map(|_| ()))
            })
            .collect();
        while broker.waiting() < QUEUE_MAX {
            std::thread::yield_now();
        }
        assert_eq!(
            broker.request(Op::Memory, 0, &[], LONG).map(|_| ()),
            Err(IoError::Busy)
        );
        let java = serve(Arc::clone(&broker), QUEUE_MAX, |_, _| {
            (status::OK, Vec::new())
        });
        for waiter in waiters {
            assert_eq!(waiter.join().unwrap(), Ok(()));
        }
        java.join().unwrap();
    }

    #[test]
    fn take_waits_and_gives_up() {
        let broker = IoBroker::new();
        assert!(broker.take(SHORT).is_none());
    }

    /// 2026-11-25 A2-6: UI frames are tagged and come after a waiting I/O request, in order.
    #[test]
    fn ui_frames_follow_requests_in_order() {
        let broker = Arc::new(IoBroker::new());
        assert!(broker.post_ui(UiKind::Other, b"{\"t\":\"top\"}"));
        let requester = std::thread::spawn({
            let broker = Arc::clone(&broker);
            move || broker.request(Op::Memory, 0, &[], LONG).is_ok()
        });
        // Java's side: whichever comes first, the request is never behind a UI frame queued later.
        let first = broker.take(LONG).unwrap();
        let first = if first[0] == FRAME_UI {
            assert_eq!(&first[1..], b"{\"t\":\"top\"}");
            broker.take(LONG).unwrap()
        } else {
            first
        };
        let (_, _, id, _) = parse_frame(&first).unwrap();
        assert!(broker.complete(id, status::OK, Zeroizing::new(Vec::new())));
        assert!(requester.join().unwrap());
    }

    fn drain_ui(broker: &IoBroker) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| broker.take(Duration::ZERO))
            .map(|frame| frame[1..].to_vec())
            .collect()
    }

    /// 2026-11-25 A2-6 review: a full queue drops only what a later model replaces (older models
    /// and their field writes and reveals), never a timer, copy or scroll frame.
    #[test]
    fn a_full_ui_queue_drops_only_replaced_frames() {
        let broker = IoBroker::new();
        assert!(broker.post_ui(UiKind::Other, b"timer"));
        for at in 0..UI_MAX - 3 {
            let kind = if at % 2 == 0 {
                UiKind::Model
            } else {
                UiKind::OfModel
            };
            assert!(broker.post_ui(kind, format!("m{at}").as_bytes()));
        }
        assert!(broker.post_ui(UiKind::Other, b"copy"));
        assert!(broker.post_ui(UiKind::OfModel, b"field"));
        // Full: the next frame drops every model and write before the last model.
        assert!(broker.post_ui(UiKind::Other, b"top"));
        // The last model is `m{UI_MAX - 4}` (an even index): it and what follows it stay.
        let last = UI_MAX - 4;
        assert_eq!(
            drain_ui(&broker),
            [
                b"timer".to_vec(),
                format!("m{last}").into_bytes(),
                b"copy".to_vec(),
                b"field".to_vec(),
                b"top".to_vec(),
            ]
        );
    }

    /// 2026-11-26 A3-2: Java holds at most `HTTP_POOL` HTTP requests; a Keystore request queued
    /// behind waiting HTTP requests goes first; the HTTP lane's limit leaves the Keystore lane's
    /// whole.
    #[test]
    fn the_http_lane_never_starves_the_keystore_lane() {
        let broker = Arc::new(IoBroker::new());
        let http: Vec<_> = (0..HTTP_QUEUE_MAX)
            .map(|_| {
                let broker = Arc::clone(&broker);
                std::thread::spawn(move || broker.request_http(b"req", 64, LONG).map(|_| ()))
            })
            .collect();
        while broker.waiting() < HTTP_QUEUE_MAX {
            std::thread::yield_now();
        }
        assert_eq!(
            broker.request_http(b"req", 64, LONG).map(|_| ()),
            Err(IoError::Busy),
            "the HTTP lane is full"
        );
        // Java takes the pool's worth of HTTP frames and holds them (stalled sockets).
        let held: Vec<u64> = (0..HTTP_POOL)
            .map(|_| {
                let frame = broker.take(SHORT).unwrap();
                let (op, _, id, body) = parse_frame(&frame).unwrap();
                assert_eq!((op, body), (Op::Http.number(), &b"req"[..]));
                id
            })
            .collect();
        assert_eq!(broker.http_held(), HTTP_POOL);
        assert!(broker.take(SHORT).is_none(), "no fifth HTTP frame");
        // A Keystore request still goes through at once.
        let keystore = std::thread::spawn({
            let broker = Arc::clone(&broker);
            move || broker.request(Op::Memory, 0, &[], LONG).map(|_| ())
        });
        let frame = broker.take(LONG).unwrap();
        let (op, _, id, _) = parse_frame(&frame).unwrap();
        assert_eq!(op, Op::Memory.number());
        assert!(broker.complete(id, status::OK, Zeroizing::new(Vec::new())));
        assert_eq!(keystore.join().unwrap(), Ok(()));
        // An answer gives a pool place back.
        assert!(broker.complete(held[0], status::OK, Zeroizing::new(vec![1])));
        let next = broker.take(SHORT).expect("the next HTTP frame");
        let (_, _, next, _) = parse_frame(&next).unwrap();
        assert!(broker.complete(next, status::OK, Zeroizing::new(Vec::new())));
        for id in held.iter().skip(1) {
            broker.complete(*id, status::HTTP_NET, Zeroizing::new(Vec::new()));
        }
        while let Some(frame) = broker.take(SHORT) {
            let (_, _, id, _) = parse_frame(&frame).unwrap();
            broker.complete(id, status::OK, Zeroizing::new(Vec::new()));
        }
        let mut ok = 0;
        for one in http {
            if one.join().unwrap().is_ok() {
                ok += 1;
            }
        }
        assert_eq!(ok, HTTP_QUEUE_MAX - (HTTP_POOL - 1));
        assert_eq!((broker.waiting(), broker.http_held()), (0, 0));
    }

    /// 2026-12-05 A4-7 review (spec/15 §18 105 (4)): page reads that never end hold at most
    /// `HTTP_PAGE_POOL` places; a wallet request queued behind more of them is handed out at once,
    /// and while one waits no page read goes before it.
    #[test]
    fn page_reads_never_hold_the_wallets_http_places() {
        let broker = Arc::new(IoBroker::new());
        let reads: Vec<_> = (0..HTTP_PAGE_QUEUE_MAX)
            .map(|_| {
                let broker = Arc::clone(&broker);
                std::thread::spawn(move || broker.request_http_page(b"page", 64, LONG).map(|_| ()))
            })
            .collect();
        while broker.waiting() < HTTP_PAGE_QUEUE_MAX {
            std::thread::yield_now();
        }
        assert_eq!(
            broker.request_http_page(b"page", 64, LONG).map(|_| ()),
            Err(IoError::Busy),
            "the page-read queue is full"
        );
        // Java takes the page reads' share and holds it (slow reads); no third page read.
        let held: Vec<u64> = (0..HTTP_PAGE_POOL)
            .map(|_| {
                let frame = broker.take(SHORT).unwrap();
                let (op, _, id, body) = parse_frame(&frame).unwrap();
                assert_eq!((op, body), (Op::Http.number(), &b"page"[..]));
                id
            })
            .collect();
        assert!(broker.take(SHORT).is_none(), "no third page read");
        // The wallet's requests each find a place at once, one after the other.
        let wallet: Vec<_> = (0..HTTP_POOL - HTTP_PAGE_POOL)
            .map(|_| {
                std::thread::spawn({
                    let broker = Arc::clone(&broker);
                    move || broker.request_http(b"rpc", 64, LONG).map(|_| ())
                })
            })
            .collect();
        let mut taken = Vec::new();
        for _ in 0..wallet.len() {
            let frame = broker.take(LONG).unwrap();
            let (_, _, id, body) = parse_frame(&frame).unwrap();
            assert_eq!(body, &b"rpc"[..]);
            taken.push(id);
        }
        assert_eq!(broker.http_held(), HTTP_POOL);
        // A page read's answer frees a place: with a wallet request waiting, it goes first.
        let late = std::thread::spawn({
            let broker = Arc::clone(&broker);
            move || broker.request_http(b"rpc", 64, LONG).map(|_| ())
        });
        while broker.waiting() < HTTP_PAGE_QUEUE_MAX + HTTP_POOL - HTTP_PAGE_POOL + 1 {
            std::thread::yield_now();
        }
        assert!(broker.complete(held[0], status::OK, Zeroizing::new(Vec::new())));
        let frame = broker.take(LONG).unwrap();
        let (_, _, id, body) = parse_frame(&frame).unwrap();
        assert_eq!(
            body,
            &b"rpc"[..],
            "the wallet's request before the page reads"
        );
        taken.push(id);
        for id in taken {
            assert!(broker.complete(id, status::OK, Zeroizing::new(Vec::new())));
        }
        for one in wallet {
            assert_eq!(one.join().unwrap(), Ok(()));
        }
        assert_eq!(late.join().unwrap(), Ok(()));
        broker.complete(held[1], status::OK, Zeroizing::new(Vec::new()));
        while let Some(frame) = broker.take(SHORT) {
            let (_, _, id, body) = parse_frame(&frame).unwrap();
            assert_eq!(body, &b"page"[..]);
            broker.complete(id, status::OK, Zeroizing::new(Vec::new()));
        }
        for one in reads {
            assert_eq!(one.join().unwrap(), Ok(()));
        }
        assert_eq!((broker.waiting(), broker.http_held()), (0, 0));
    }

    /// 2026-12-12 A7-5 review (spec/15 §18 125 (7)): with the page reads' share and the AI
    /// explanation's share held by slow requests that never end, a wallet request still finds a
    /// place at once; no second AI request goes to Java while one is held, and a waiting wallet
    /// request goes before a waiting AI request when a place frees.
    #[test]
    fn ai_requests_never_take_the_wallets_last_http_place() {
        let broker = Arc::new(IoBroker::new());
        let spawn = |what: &'static [u8]| {
            let broker = Arc::clone(&broker);
            std::thread::spawn(move || match what {
                b"page" => broker.request_http_page(what, 64, LONG).map(|_| ()),
                b"llm" => broker.request_http_llm(what, 64, LONG).map(|_| ()),
                _ => broker.request_http(what, 64, LONG).map(|_| ()),
            })
        };
        let pages: Vec<_> = (0..HTTP_PAGE_POOL).map(|_| spawn(b"page")).collect();
        let llms: Vec<_> = (0..HTTP_LLM_QUEUE_MAX).map(|_| spawn(b"llm")).collect();
        while broker.waiting() < HTTP_PAGE_POOL + HTTP_LLM_QUEUE_MAX {
            std::thread::yield_now();
        }
        assert_eq!(
            broker.request_http_llm(b"llm", 64, LONG).map(|_| ()),
            Err(IoError::Busy),
            "the AI queue is full"
        );
        // Java takes the AI share and the page share and holds them.
        let mut held = Vec::new();
        let shares = HTTP_PAGE_POOL + HTTP_LLM_POOL;
        for _ in 0..shares {
            let frame = broker.take(SHORT).unwrap();
            let (op, _, id, body) = parse_frame(&frame).unwrap();
            assert_eq!(op, Op::Http.number());
            held.push((id, body.to_vec()));
        }
        assert_eq!(
            held.iter().filter(|(_, body)| body == b"llm").count(),
            HTTP_LLM_POOL
        );
        assert!(broker.take(SHORT).is_none(), "no second AI request");
        assert_eq!(broker.http_held(), HTTP_LLM_POOL + HTTP_PAGE_POOL);
        // The wallet's request finds the place left at once.
        let wallet = spawn(b"rpc");
        let frame = broker.take(LONG).unwrap();
        let (_, _, wallet_id, body) = parse_frame(&frame).unwrap();
        assert_eq!(body, &b"rpc"[..]);
        assert_eq!(broker.http_held(), HTTP_POOL);
        // The AI request's answer frees its place: a wallet request waiting goes first.
        let late = spawn(b"rpc");
        while broker.waiting() < HTTP_PAGE_POOL + HTTP_LLM_QUEUE_MAX + 2 {
            std::thread::yield_now();
        }
        let (llm_id, _) = held
            .iter()
            .find(|(_, body)| body == b"llm")
            .cloned()
            .unwrap();
        assert!(broker.complete(llm_id, status::OK, Zeroizing::new(Vec::new())));
        let frame = broker.take(LONG).unwrap();
        let (_, _, late_id, body) = parse_frame(&frame).unwrap();
        assert_eq!(body, &b"rpc"[..], "the wallet's request before the AI's");
        assert!(
            broker.take(SHORT).is_none(),
            "no place left for the next AI request"
        );
        for id in [wallet_id, late_id] {
            assert!(broker.complete(id, status::OK, Zeroizing::new(Vec::new())));
        }
        assert_eq!(wallet.join().unwrap(), Ok(()));
        assert_eq!(late.join().unwrap(), Ok(()));
        // The rest drain: the AI requests one at a time.
        for (id, _) in held.iter().filter(|(_, body)| body == b"page") {
            assert!(broker.complete(*id, status::OK, Zeroizing::new(Vec::new())));
        }
        for _ in 1..HTTP_LLM_QUEUE_MAX {
            let frame = broker.take(LONG).unwrap();
            let (_, _, id, body) = parse_frame(&frame).unwrap();
            assert_eq!(body, &b"llm"[..]);
            assert!(broker.take(SHORT).is_none(), "one AI request at a time");
            assert!(broker.complete(id, status::OK, Zeroizing::new(Vec::new())));
        }
        for one in pages.into_iter().chain(llms) {
            assert_eq!(one.join().unwrap(), Ok(()));
        }
        assert_eq!((broker.waiting(), broker.http_held()), (0, 0));
    }

    /// 2026-11-26 A3-2: an HTTP request past its deadline in Java's hands is cancelled (the cancel
    /// goes first), keeps its pool place until Java answers, and that late answer is not read.
    #[test]
    fn a_late_http_request_is_cancelled_and_holds_its_place_until_answered() {
        let broker = Arc::new(IoBroker::new());
        let requester = std::thread::spawn({
            let broker = Arc::clone(&broker);
            move || broker.request_http(b"slow", 4_096, TAKEN_DEADLINE)
        });
        let frame = broker.take(LONG).unwrap();
        let (_, _, id, _) = parse_frame(&frame).unwrap();
        assert_eq!(broker.answer_limit(id), 4_096);
        assert_eq!(requester.join().unwrap().map(|_| ()), Err(IoError::Timeout));
        assert_eq!(broker.answer_limit(id), 0, "a late answer is not read");
        let cancel = broker.take(LONG).unwrap();
        assert_eq!(
            parse_frame(&cancel),
            Some((Op::Cancel.number(), 0, id, &[][..]))
        );
        assert_eq!(
            broker.http_held(),
            1,
            "the place is held until Java answers"
        );
        assert!(!broker.complete(id, status::HTTP_CANCELED, Zeroizing::new(Vec::new())));
        assert_eq!((broker.waiting(), broker.http_held()), (0, 0));
        // A request that times out before Java took it leaves no frame and no cancel.
        assert_eq!(
            broker
                .request_http(b"x", 8, Duration::from_millis(1))
                .map(|_| ()),
            Err(IoError::Timeout)
        );
        // (Nobody took it: the HTTP queue is empty again, and no cancel was made.)
        assert!(broker.take(Duration::ZERO).is_none());
        assert_eq!(
            broker.request(Op::Http, 0, &[], SHORT).map(|_| ()),
            Err(IoError::Busy),
            "the Keystore entry refuses the HTTP ops"
        );
        assert_eq!(
            broker.request(Op::Cancel, 0, &[], SHORT).map(|_| ()),
            Err(IoError::Busy)
        );
    }

    /// 2026-11-27 A3-2 review: an HTTP frame taken but not handed to Java (`next` could not make
    /// the Java array) is answered OTHER and gives its pool place back; another frame does not.
    #[test]
    fn a_frame_taken_but_not_delivered_gives_its_place_back() {
        let broker = Arc::new(IoBroker::new());
        let requester = std::thread::spawn({
            let broker = Arc::clone(&broker);
            move || broker.request_http(b"lost", 64, LONG).map(|_| ())
        });
        let frame = broker.take(LONG).unwrap();
        assert_eq!(broker.http_held(), 1);
        broker.undelivered(&frame);
        assert_eq!(
            requester.join().unwrap(),
            Err(IoError::Status(status::OTHER))
        );
        assert_eq!((broker.waiting(), broker.http_held()), (0, 0));
        // A second report of the same frame, a Keystore frame, a cancel and garbage change nothing.
        broker.undelivered(&frame);
        let keystore = std::thread::spawn({
            let broker = Arc::clone(&broker);
            move || broker.request(Op::Memory, 0, &[], LONG)
        });
        let taken = broker.take(LONG).unwrap();
        broker.undelivered(&taken);
        broker.undelivered(&[FRAME_IO, Op::Cancel.number(), 0, 9, 0, 0, 0, 0, 0, 0, 0]);
        broker.undelivered(&[0xff; 3]);
        assert_eq!(broker.waiting(), 1, "the Keystore request still waits");
        let (_, _, id, _) = parse_frame(&taken).unwrap();
        assert!(broker.complete(id, status::OK, Zeroizing::new(vec![1])));
        assert_eq!(
            keystore.join().unwrap().map(|body| body.to_vec()),
            Ok(vec![1])
        );
        assert_eq!((broker.waiting(), broker.http_held()), (0, 0));
    }

    /// 2026-11-26 A3-2: the Keystore lane reads at most `ANSWER_MAX` answer bytes; an unknown id
    /// none.
    #[test]
    fn answer_limits_are_per_request() {
        let broker = Arc::new(IoBroker::new());
        let requester = std::thread::spawn({
            let broker = Arc::clone(&broker);
            move || broker.request(Op::Unwrap, 1, &[0; 60], LONG).map(|_| ())
        });
        let frame = broker.take(LONG).unwrap();
        let (_, _, id, _) = parse_frame(&frame).unwrap();
        assert_eq!(broker.answer_limit(id), ANSWER_MAX);
        assert_eq!(broker.answer_limit(id + 1), 0);
        broker.complete(id, status::OK, Zeroizing::new(vec![0; 32]));
        assert_eq!(requester.join().unwrap(), Ok(()));
        assert_eq!(broker.answer_limit(id), 0);
        assert_eq!(Op::Http.number(), 5);
        assert_eq!(Op::Cancel.number(), 6);
        assert_eq!(
            (
                status::CLIP_EMPTY,
                status::CLIP_TOO_LONG,
                status::CLIP_REFUSED
            ),
            (15, 16, 17)
        );
    }

    /// 2026-12-04 A5-6 (spec/15 §9.4): a paste id has no frame, its answer is read up to the paste
    /// bound, taken once without waiting, and a newer id or a forget drops an older one's answer.
    #[test]
    fn a_paste_answer_is_taken_once_and_never_queued() {
        let broker = IoBroker::new();
        let first = broker.submit_clip().unwrap();
        assert!(broker.take(Duration::ZERO).is_none(), "no frame");
        assert_eq!(broker.answer_limit(first), CLIP_ANSWER_MAX);
        let second = broker.submit_clip().unwrap();
        assert!(second > first);
        assert_eq!(broker.answer_limit(first), 0, "the older id is forgotten");
        assert!(!broker.complete(first, status::OK, Zeroizing::new(vec![0x61, 0])));
        assert_eq!(broker.take_clip(first), Err(IoError::Timeout));
        assert_eq!(
            broker.take_clip(second),
            Err(IoError::Timeout),
            "not answered"
        );
        assert_eq!(broker.answer_limit(second), 0, "a take forgets it");
        let third = broker.submit_clip().unwrap();
        assert!(broker.complete(third, status::OK, Zeroizing::new(vec![0x61, 0])));
        assert_eq!(broker.take_clip(third).unwrap().as_slice(), [0x61, 0]);
        assert_eq!(broker.take_clip(third), Err(IoError::Timeout), "taken once");
        let fourth = broker.submit_clip().unwrap();
        assert!(broker.complete(fourth, status::CLIP_TOO_LONG, Zeroizing::new(Vec::new())));
        assert_eq!(
            broker.take_clip(fourth),
            Err(IoError::Status(status::CLIP_TOO_LONG))
        );
        let fifth = broker.submit_clip().unwrap();
        broker.forget_clip();
        assert!(!broker.complete(fifth, status::OK, Zeroizing::new(vec![0x61, 0])));
        assert_eq!(broker.waiting(), 0);
        // A Keystore id is no paste id.
        assert_eq!(broker.take_clip(1), Err(IoError::Timeout));
    }

    /// 2026-11-25 A2-6 review: when nothing can be dropped, every waiting frame goes and the
    /// poster is told (it sends the state again); the queue takes frames again at once.
    #[test]
    fn a_full_ui_queue_with_nothing_replaced_asks_for_a_resync() {
        let broker = IoBroker::new();
        for at in 0..UI_MAX {
            assert!(broker.post_ui(UiKind::Other, at.to_string().as_bytes()));
        }
        assert!(!broker.post_ui(UiKind::Model, b"late"));
        assert!(broker.take(Duration::ZERO).is_none(), "all dropped");
        assert!(broker.post_ui(UiKind::Model, b"fresh"));
        assert_eq!(drain_ui(&broker), [b"fresh".to_vec()]);
    }
    /// 2026-12-05 A4-7: the page lane comes after the UI frames, tagged, and is bounded.
    #[test]
    fn page_texts_follow_the_ui_frames_and_are_bounded() {
        let broker = IoBroker::new();
        assert!(broker.post_page(2, 3, 4, b"{}"));
        assert!(broker.post_ui(UiKind::Other, b"ui"));
        let first = broker.take(Duration::ZERO).unwrap();
        assert_eq!(first.first(), Some(&FRAME_UI));
        let second = broker.take(Duration::ZERO).unwrap();
        assert_eq!(
            second.as_slice(),
            &[
                super::FRAME_PAGE,
                2,
                0,
                0,
                0,
                3,
                0,
                0,
                0,
                4,
                0,
                0,
                0,
                b'{',
                b'}'
            ]
        );
        assert!(broker.take(Duration::ZERO).is_none());
        let big = vec![b' '; 1_048_576];
        for _ in 0..7 {
            assert!(broker.post_page(1, 1, 1, &big));
        }
        // An eighth answer of the largest size passes the byte bound with the headers.
        assert!(!broker.post_page(1, 1, 1, &big));
        assert!(broker.post_page(1, 1, 1, b"{}"));
        for _ in 0..8 {
            assert!(broker.take(Duration::ZERO).is_some());
        }
        for _ in 0..super::PAGE_QUEUE_MAX {
            assert!(broker.post_page(1, 1, 1, b"{}"));
        }
        assert!(!broker.post_page(1, 1, 1, b"{}"));
    }

    /// 2026-12-08 A6-1 (spec/15 §10, §3.2): the card lane. A card op is never a Keystore request;
    /// a card frame comes after the Keystore requests and before the HTTP ones; a card wait Java
    /// holds never holds a Keystore request back; a cancelled wait sends Java a cancel frame and
    /// drops its late answer; one never taken simply leaves; a lost card frame ends at once.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one walk through the card lane's rules"
    )]
    fn the_card_lane_waits_apart_and_is_cancelled() {
        let broker = Arc::new(IoBroker::new());
        for op in [
            Op::CardWait,
            Op::CardNfc,
            Op::CardUsb,
            Op::CardRelease,
            Op::CardCipher,
        ] {
            assert_eq!(
                broker.request(op, 0, &[1], SHORT).map(|_| ()),
                Err(IoError::Busy),
                "a card op on the Keystore lane"
            );
        }
        for op in [Op::CardWait, Op::Wrap, Op::Http] {
            assert_eq!(
                broker.request_card(op, &[1], 8, SHORT).map(|_| ()),
                Err(IoError::Busy)
            );
        }
        // A card wait Java holds: a Keystore write still goes through.
        let wait = broker.submit_card(Op::CardWait, &[3], 16).unwrap();
        assert_eq!(
            broker.submit_card(Op::CardWait, &[3], 16),
            Err(IoError::Busy),
            "one at a time"
        );
        let frame = broker.take(LONG).unwrap();
        assert_eq!(
            parse_frame(&frame).map(|(op, _, id, body)| (op, id, body.to_vec())),
            Some((Op::CardWait.number(), wait, vec![3]))
        );
        assert_eq!(broker.poll_card(wait, SHORT), Ok(None));
        let java = serve(Arc::clone(&broker), 1, |op, _| {
            assert_eq!(op, Op::Wrap.number());
            (status::OK, vec![9; 60])
        });
        assert_eq!(
            broker
                .request(Op::Wrap, 0, &[1; 32], LONG)
                .map(|body| body.len()),
            Ok(60)
        );
        java.join().unwrap();
        // The wait is stopped: a cancel frame, the late answer dropped, the place free.
        assert!(!broker.cancel_card(wait), "Java had not answered");
        let frame = broker.take(LONG).unwrap();
        assert_eq!(
            parse_frame(&frame).map(|(op, _, id, _)| (op, id)),
            Some((Op::Cancel.number(), wait))
        );
        assert!(!broker.complete(wait, status::OK, Zeroizing::new(vec![1; 5])));
        assert_eq!(broker.poll_card(wait, SHORT), Err(IoError::Timeout));
        assert_eq!(broker.waiting(), 0);
        // A wait answered: polled once.
        let wait = broker.submit_card(Op::CardWait, &[1], 16).unwrap();
        broker.take(LONG).unwrap();
        assert!(broker.complete(wait, status::OK, Zeroizing::new(vec![1, 0, 1, 0, 0])));
        assert_eq!(
            broker
                .poll_card(wait, LONG)
                .map(|body| body.map(|body| body.to_vec())),
            Ok(Some(vec![1, 0, 1, 0, 0]))
        );
        // A wait never taken leaves the queue without a cancel frame.
        let wait = broker.submit_card(Op::CardWait, &[1], 16).unwrap();
        assert!(!broker.cancel_card(wait));
        assert!(broker.take(SHORT).is_none());
        // 2026-12-08 A6-1 review: a wait Java answered OK between the poll and the stop. No cancel
        // frame (Java's wait is over), the place is free, and the caller learns that Java holds a
        // card (it lets it go); a wait Java answered with a failure holds none.
        let wait = broker.submit_card(Op::CardWait, &[1], 16).unwrap();
        broker.take(LONG).unwrap();
        assert_eq!(broker.poll_card(wait, SHORT), Ok(None));
        assert!(broker.complete(wait, status::OK, Zeroizing::new(vec![1, 0, 1, 0, 0])));
        assert!(broker.cancel_card(wait), "Java holds the card it found");
        assert!(broker.take(SHORT).is_none(), "no cancel frame");
        assert_eq!(broker.waiting(), 0);
        let wait = broker.submit_card(Op::CardWait, &[1], 16).unwrap();
        broker.take(LONG).unwrap();
        assert!(broker.complete(wait, status::CARD_GONE, Zeroizing::new(Vec::new())));
        assert!(!broker.cancel_card(wait));
        assert!(broker.take(SHORT).is_none());
        // Any card op may be submitted and polled (a frame the card source may still stop), never
        // another op.
        assert_eq!(broker.submit_card(Op::Wrap, &[1], 16), Err(IoError::Busy));
        let frame = broker
            .submit_card(Op::CardNfc, &[0, 0xA4, 4, 0], 258)
            .unwrap();
        let taken = broker.take(LONG).unwrap();
        assert_eq!(
            parse_frame(&taken).map(|(op, _, id, _)| (op, id)),
            Some((Op::CardNfc.number(), frame))
        );
        assert!(!broker.cancel_card(frame));
        let taken = broker.take(LONG).unwrap();
        assert_eq!(
            parse_frame(&taken).map(|(op, _, id, _)| (op, id)),
            Some((Op::Cancel.number(), frame))
        );
        // Order: Keystore, then card, then HTTP.
        let http = std::thread::spawn({
            let broker = Arc::clone(&broker);
            move || broker.request_http(&[1], 64, LONG).map(|_| ())
        });
        while broker.waiting() < 1 {
            std::thread::sleep(Duration::from_millis(1));
        }
        let card = std::thread::spawn({
            let broker = Arc::clone(&broker);
            move || {
                broker
                    .request_card(Op::CardNfc, &[0, 0xA4, 4, 0], 258, LONG)
                    .map(|body| body.to_vec())
            }
        });
        while broker.waiting() < 2 {
            std::thread::sleep(Duration::from_millis(1));
        }
        let keystore = std::thread::spawn({
            let broker = Arc::clone(&broker);
            move || broker.request(Op::Memory, 0, &[], LONG).map(|_| ())
        });
        while broker.waiting() < 3 {
            std::thread::sleep(Duration::from_millis(1));
        }
        let mut order = Vec::new();
        for _ in 0..3 {
            let frame = broker.take(LONG).unwrap();
            let (op, _, id, _) = parse_frame(&frame).unwrap();
            order.push(op);
            let body = if op == Op::CardNfc.number() {
                vec![0x90, 0]
            } else {
                Vec::new()
            };
            broker.complete(id, status::OK, Zeroizing::new(body));
        }
        assert_eq!(
            order,
            [Op::Memory.number(), Op::CardNfc.number(), Op::Http.number()]
        );
        assert_eq!(card.join().unwrap().unwrap(), [0x90, 0]);
        keystore.join().unwrap().unwrap();
        http.join().unwrap().unwrap();
        // A card request past its deadline after Java took it is cancelled in Java.
        let late = std::thread::spawn({
            let broker = Arc::clone(&broker);
            move || {
                broker
                    .request_card(Op::CardUsb, &[0x65; 10], 300, TAKEN_DEADLINE)
                    .map(|_| ())
            }
        });
        let frame = broker.take(LONG).unwrap();
        let (_, _, id, _) = parse_frame(&frame).unwrap();
        assert_eq!(late.join().unwrap(), Err(IoError::Timeout));
        let frame = broker.take(LONG).unwrap();
        assert_eq!(
            parse_frame(&frame).map(|(op, _, other, _)| (op, other)),
            Some((Op::Cancel.number(), id))
        );
        // A card frame `next` could not hand over ends OTHER at once.
        let lost = std::thread::spawn({
            let broker = Arc::clone(&broker);
            move || {
                broker
                    .request_card(Op::CardCipher, &[1, 1, 16], 16, LONG)
                    .map(|_| ())
            }
        });
        let frame = broker.take(LONG).unwrap();
        broker.undelivered(&frame);
        assert_eq!(lost.join().unwrap(), Err(IoError::Status(status::OTHER)));
        assert_eq!(broker.waiting(), 0);
    }
}
