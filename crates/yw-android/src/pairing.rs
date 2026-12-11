//! The `WalletConnect` pairing inputs' shell half (spec/15 §12.2, §3.2; 2026-12-11 A7-3): the
//! paste of the main screen, a `wc:` link another app opened (the link Activity, shipped off,
//! spec/15 §18 68) and a `wc:` link a page of the in-app browser followed after a tap. Each only
//! prefills the panel (yw-engine `Wallet::wc_prefill`); `연결` is the person's own press.
//!
//! - **The link never goes through `call`.** It holds the pairing `symKey`, so it comes as the
//!   answer of a hand-over id (`crate::io_request::IoBroker::submit_hand`, no frame): the host
//!   names the id in a UI frame — `{"t":"wc_paste","id":N}` (read the clipboard once, empty it)
//!   or `{"t":"wc_read","id":N}` (hand over the link Java holds) —, Java answers the id with
//!   `ioComplete` (UTF-16LE, at most [`ANSWER_MAX`] bytes, its byte array zeroed right after)
//!   and then sends `{"t":"wc_got","id":N}`, which carries no text. The host takes the answer only
//!   for the id it asked, once; an id that waited [`WAIT_MS`] is forgotten and its late answer
//!   dropped and wiped.
//! - **Java's other inputs** (strict yw-json, exactly these members, at most [`INPUT_MAX`]
//!   bytes): `{"t":"wc_offer","from":"app"|"browser"}` — Java holds a link another app opened or
//!   `:browser` relayed; the host asks for it (`wc_read`) — and `{"t":"wc_links","on":B}`, the
//!   other-app link Activity's state as the package manager reports it (after a switch, at each
//!   start of the main screen). The frame `{"t":"wc_links","on":B}` asks Java to turn it on or
//!   off.
//! - **The check.** Every answer passes yw-engine `walletconnect::pairing::link_of_units` (trimmed,
//!   printable ASCII, at most 2 048 units, starts like `wc:`); a text that is not a link is never
//!   copied out of the wiped buffer. The wallet then parses it as a pairing link before it holds
//!   it.
//!
//! No frame, input, log line or `Debug` here carries a link. Platform-neutral (no `unsafe`): the
//! gate's Windows build tests it.
#![forbid(unsafe_code)]

use yw_core::secret::Zeroizing;
use yw_engine::cmd::WcNote;
use yw_engine::walletconnect::pairing::{PairFail, PairFrom, link_of_units};
use yw_json::{Number, Object, Value};

use crate::io_request::{Hand, IoBroker, IoError, status};

/// The most bytes a hand-over answer may have: 4 096 UTF-16 units (Java's `ClipText.UNITS_MAX`;
/// a pasted text with white space around a link of at most 2 048 units).
pub const ANSWER_MAX: usize = 8_192;

/// How long a hand-over waits for Java's `wc_got` before it is forgotten (the main timer's tick).
pub const WAIT_MS: u64 = 10_000;

/// The largest input of this half.
pub const INPUT_MAX: usize = 256;

/// How every input of this half begins.
const HEAD: &[u8] = b"{\"t\":\"wc_";

/// One input of this half.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairInput {
    /// Java holds a link from another app ([`PairFrom::OtherApp`]) or the in-app browser
    /// ([`PairFrom::Browser`]).
    Offer(PairFrom),
    /// Java answered the hand-over id with `ioComplete`.
    Got(u64),
    /// The other-app link Activity's state.
    Links(bool),
}

/// Whether `bytes` is one of this half's inputs (`wc_…`, which no other input begins with).
#[must_use]
pub fn is_pairing_input(bytes: &[u8]) -> bool {
    bytes.starts_with(HEAD)
}

/// The input in `bytes`, if it is exactly one of this half's.
#[must_use]
pub fn decode(bytes: &[u8]) -> Option<PairInput> {
    if bytes.len() > INPUT_MAX || !is_pairing_input(bytes) {
        return None;
    }
    let limits = yw_json::Limits {
        max_bytes: INPUT_MAX,
        max_depth: 2,
        max_nodes: 8,
        max_items: 4,
    };
    let value = yw_json::parse(bytes, &limits).ok()?;
    let object = value.as_object()?;
    if object.len() != 2 {
        return None;
    }
    match object.get("t")?.as_str()? {
        "wc_offer" => match object.get("from")?.as_str()? {
            "app" => Some(PairInput::Offer(PairFrom::OtherApp)),
            "browser" => Some(PairInput::Offer(PairFrom::Browser)),
            _ => None,
        },
        "wc_got" => Some(PairInput::Got(object.get("id")?.as_number()?.as_u64()?)),
        "wc_links" => Some(PairInput::Links(object.get("on")?.as_bool()?)),
        _ => None,
    }
}

/// The hand-over that waits for Java.
#[derive(Clone, Copy, Debug)]
struct Pending {
    id: u64,
    from: PairFrom,
    at_ms: u64,
}

/// The pairing inputs' state: at most one hand-over waits.
#[derive(Debug, Default)]
pub struct PairingHost {
    pending: Option<Pending>,
}

impl PairingHost {
    /// Nothing waits.
    #[must_use]
    pub const fn new() -> Self {
        Self { pending: None }
    }

    /// Asks Java for the link of `from` (a newer ask forgets an older one): the paste's
    /// `wc_paste` or the held link's `wc_read`, naming a new hand-over id. The note to hand the
    /// wallet when no id could be made.
    pub fn ask(
        &mut self,
        broker: Option<&IoBroker>,
        from: PairFrom,
        now_ms: u64,
        frames: &mut Vec<Vec<u8>>,
    ) -> Option<WcNote> {
        self.pending = None;
        let Some(id) = broker.and_then(|broker| broker.submit_hand(Hand::Link, ANSWER_MAX).ok())
        else {
            return Some(WcNote::Failed {
                from,
                why: PairFail::Refused,
            });
        };
        self.pending = Some(Pending {
            id,
            from,
            at_ms: now_ms,
        });
        let kind = if from == PairFrom::Paste {
            "wc_paste"
        } else {
            "wc_read"
        };
        frames.push(id_frame(kind, id));
        None
    }

    /// Java's `wc_got` of `id`: the answer of the waiting hand-over, taken once, as a note for
    /// the wallet; nothing for an id this host does not wait for (late, repeated, foreign).
    pub fn got(&mut self, broker: Option<&IoBroker>, id: u64) -> Option<WcNote> {
        let pending = self.pending.filter(|pending| pending.id == id)?;
        self.pending = None;
        let answer = broker.map_or(Err(IoError::Timeout), |broker| {
            broker.take_hand(Hand::Link, id)
        });
        Some(note_of(pending.from, answer))
    }

    /// The main timer's tick: a hand-over that waited [`WAIT_MS`] is forgotten (its late answer
    /// is dropped and wiped), and the wallet is told nothing came.
    pub fn tick(&mut self, broker: Option<&IoBroker>, now_ms: u64) -> Option<WcNote> {
        let pending = self
            .pending
            .filter(|pending| now_ms.saturating_sub(pending.at_ms) >= WAIT_MS)?;
        self.pending = None;
        if let Some(broker) = broker {
            broker.forget_hand(Hand::Link);
        }
        Some(WcNote::Failed {
            from: pending.from,
            why: PairFail::Refused,
        })
    }

    /// The lock: the waiting hand-over is forgotten (a late answer is dropped and wiped).
    pub fn clear(&mut self, broker: Option<&IoBroker>) {
        if self.pending.take().is_some()
            && let Some(broker) = broker
        {
            broker.forget_hand(Hand::Link);
        }
    }

    /// Whether a hand-over waits (tests).
    #[must_use]
    pub const fn waiting(&self) -> bool {
        self.pending.is_some()
    }
}

/// The note of Java's answer to a hand-over of `from`: the link of an `OK` body of even length
/// (UTF-16LE), else what its status says. The body is wiped when the answer drops.
#[must_use]
pub fn note_of(from: PairFrom, answer: Result<Zeroizing<Vec<u8>>, IoError>) -> WcNote {
    let failed = |why| WcNote::Failed { from, why };
    match answer {
        Ok(body) => {
            if body.is_empty() {
                return failed(PairFail::Empty);
            }
            if body.len() % 2 != 0 || body.len() > ANSWER_MAX {
                return failed(PairFail::Refused);
            }
            let mut units = Zeroizing::new(Vec::with_capacity(body.len() / 2));
            units.extend(
                body.chunks_exact(2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]])),
            );
            match link_of_units(&units) {
                Ok(link) => WcNote::Prefill { from, link },
                Err(why) => failed(why),
            }
        }
        Err(IoError::Status(status::CLIP_EMPTY)) => failed(PairFail::Empty),
        Err(IoError::Status(status::CLIP_TOO_LONG)) => failed(PairFail::TooLong),
        Err(_) => failed(PairFail::Refused),
    }
}

/// `{"t":"wc_links","on":B}`: turn the other-app link Activity on or off.
#[must_use]
pub fn links_frame(on: bool) -> Vec<u8> {
    yw_json::to_vec(&object(vec![
        ("t", Value::String("wc_links".to_owned())),
        ("on", Value::Bool(on)),
    ]))
}

/// `{"t":"<kind>","id":N}`.
fn id_frame(kind: &str, id: u64) -> Vec<u8> {
    yw_json::to_vec(&object(vec![
        ("t", Value::String(kind.to_owned())),
        ("id", Value::Number(Number::from_u64(id))),
    ]))
}

fn object(members: Vec<(&str, Value)>) -> Value {
    Object::from_pairs(
        members
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
    .map_or(Value::Null, Value::Object)
}

#[cfg(test)]
mod tests;
