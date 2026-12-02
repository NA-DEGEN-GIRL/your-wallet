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
/// The frame header: kind byte, op, kind, id.
pub const FRAME_HEADER: usize = 1 + 1 + 1 + 8;
/// The largest body Rust reads from the `ioComplete` of a Keystore-lane request (the ops' answers
/// are at most 60 bytes). 2026-11-26 A3-2: the HTTP lane's limit is per request.
pub const ANSWER_MAX: usize = 256;
/// The most Keystore-lane requests waiting at once (more fail at once: nothing queues without
/// bound). 2026-11-26 A3-2: the HTTP lane has its own limit, [`HTTP_QUEUE_MAX`].
pub const QUEUE_MAX: usize = 16;
/// The most HTTP-lane requests waiting at once, taken or not (2026-11-26 A3-2).
pub const HTTP_QUEUE_MAX: usize = 16;
/// The most HTTP requests in Java's hands at once: the size of Java's HTTP pool (2026-11-26 A3-2).
pub const HTTP_POOL: usize = 4;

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
    Cancel,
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
        }
    }
}

/// Which lane a waiting request is in (2026-11-26 A3-2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lane {
    Keystore,
    Http,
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
    /// Ids whose cancel frame Java has not taken yet (2026-11-26 A3-2).
    cancels: VecDeque<u64>,
    /// UI frames for Java, tagged, with their kind (2026-11-25 A2-6).
    ui: VecDeque<(UiKind, Vec<u8>)>,
    waiting: BTreeMap<u64, Entry>,
}

impl State {
    fn count(&self, lane: Lane) -> usize {
        self.waiting
            .values()
            .filter(|entry| entry.lane == lane)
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
                cancels: VecDeque::new(),
                ui: VecDeque::new(),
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
        if matches!(op, Op::Http | Op::Cancel) {
            // 2026-11-26 A3-2: the HTTP lane has its own entry; a cancel is never requested.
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
        let max = match lane {
            Lane::Keystore => QUEUE_MAX,
            Lane::Http => HTTP_QUEUE_MAX,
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
        loop {
            if let Some(Entry {
                answer: Answer::Done(..),
                ..
            }) = state.waiting.get(&id)
            {
                return match state.waiting.remove(&id).map(|entry| entry.answer) {
                    Some(Answer::Done(status::OK, body)) => Ok(body),
                    Some(Answer::Done(code, _body)) => Err(IoError::Status(code)),
                    _ => Err(IoError::Poisoned),
                };
            }
            let now = Instant::now();
            let Some(left) = deadline
                .checked_duration_since(now)
                .filter(|left| !left.is_zero())
            else {
                // Fail closed: forget the id (a late answer is dropped) and the request too if Java
                // has not taken it; an HTTP request Java holds is cancelled (2026-11-26 A3-2).
                state.waiting.remove(&id);
                state.queue.retain(|queued| queued.id != id);
                state.http_queue.retain(|queued| queued.id != id);
                if state.http_out.contains(&id) {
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
            if state.http_out.len() < HTTP_POOL
                && let Some(queued) = state.http_queue.pop_front()
            {
                state.http_out.insert(queued.id);
                return Some(queued.frame);
            }
            if let Some((_, frame)) = state.ui.pop_front() {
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

    /// Java's `ioComplete`: the answer of `id`. Dropped (and `body` wiped) unless `id` is waiting
    /// and unanswered. Returns whether it was taken. 2026-11-26 A3-2: any answer of an HTTP id
    /// Java held, late or not, gives its pool place back.
    pub fn complete(&self, id: u64, status: i32, body: Zeroizing<Vec<u8>>) -> bool {
        let Ok(mut state) = self.lock() else {
            return false;
        };
        if state.http_out.remove(&id) && !state.http_queue.is_empty() {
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
    /// repeated disconnects; a UI frame is gone).
    pub fn undelivered(&self, frame: &[u8]) {
        if let Some((op, _kind, id, _body)) = parse_frame(frame)
            && op == Op::Http.number()
        {
            self.complete(id, status::OTHER, Zeroizing::new(Vec::new()));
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
        ANSWER_MAX, FRAME_IO, FRAME_UI, HTTP_POOL, HTTP_QUEUE_MAX, IoBroker, IoError, Op,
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
}
