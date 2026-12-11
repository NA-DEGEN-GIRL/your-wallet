//! The camera QR scanner's shell half (spec/15 §12.2 ④, §9.1, §3.2; 2026-12-11 A7-3): the
//! `WalletConnect` panel's `QR 스캔` opens Java's `QrScanActivity`, whose camera frames come to
//! Rust one at a time, and the first frame whose QR code is a pairing link only prefills the panel.
//!
//! - **The window.** An open is two-phase like a secret window's (spec/15 §9.1 N23): the frame
//!   `{"t":"q_open","serial":S,"title":…,"help":…,"cancel":…}` (Rust's fixed texts) starts the
//!   window, which sets `FLAG_SECURE` before its content and on its preview surface
//!   (`SurfaceView.setSecure`), reads the flag back and answers
//!   `{"t":"q_ready","serial":S,"win":W,"secure":B}` (`W` counts the instances up from 1). Only a
//!   secure ready of the asked serial with a new instance opens it; any other ready is closed
//!   (`{"t":"q_close","serial":S}`), and no ready within [`OPEN_WAIT_MS`] ends the ask. The
//!   camera permission is asked by that window only, the first time a person presses `QR 스캔`.
//! - **Frames.** Rust asks for one frame at a time with a hand-over id of the broker's frame slot
//!   (`crate::io_request::Hand::Frame`): `{"t":"q_next","win":W,"id":N}`. Java answers the id with
//!   `ioComplete` — the next camera frame's Y plane copied row by row by its `rowStride`, as
//!   width (u16 LE) ‖ height (u16 LE) ‖ `width × height` luma bytes ([`frame_of`]), its byte
//!   array zeroed right after — and sends `{"t":"q_got","win":W,"id":N}`, which carries nothing
//!   else. Rust decodes it (yw-engine `qr_decode::decode_luma_text`, the screenshot reader; the
//!   luma is wiped on drop) and asks for the next frame until one holds a pairing link (then the
//!   window closes and the wallet gets the link, only to prefill) or the scan ran [`SCAN_MS`].
//!   A frame not answered within [`FRAME_WAIT_MS`] is asked again. Nothing of a frame is kept.
//! - **The end.** `{"t":"q_end","serial":S,"win":W,"why":"cancel"|"denied"|"no_camera"|"failed"|"gone"}`
//!   (`W` 0 before the ready): the person's `취소` or Back, a refused permission, no camera, a
//!   camera error, the window gone. A lock, the background and the screen going off close it
//!   (`ui_host`).
//!
//! No frame, input, log line or `Debug` here carries a link or a pixel. Platform-neutral (no
//! `unsafe`): the gate's Windows build tests it.
#![forbid(unsafe_code)]

use yw_core::lang::Lang;
use yw_core::secret::Zeroizing;
use yw_engine::cmd::WcNote;
use yw_engine::logging::{self, Field};
use yw_engine::walletconnect::pairing::{PairFail, PairFrom, link_of_units, text};
use yw_engine::walletconnect::qr_decode::decode_luma_text;
use yw_json::{Number, Object, Value};

use crate::io_request::{Hand, IoBroker};

/// The first serial of a scanner window (far from the secret sessions' and the credential
/// windows' ranges; Java keeps the scanner apart anyway).
pub const SERIAL_BASE: u64 = 1 << 41;

/// How long an open waits for Java's ready answer.
pub const OPEN_WAIT_MS: u64 = 10_000;

/// How long a scan runs without reading a pairing link before it ends.
pub const SCAN_MS: u64 = 120_000;

/// How long a frame may wait for Java before it is asked again.
pub const FRAME_WAIT_MS: u64 = 5_000;

/// The smallest and largest frame side Rust takes, and the most pixels.
pub const SIDE_MIN: usize = 64;
/// See [`SIDE_MIN`].
pub const SIDE_MAX: usize = 1_920;
/// See [`SIDE_MIN`] (1920 × 1080).
pub const PIXELS_MAX: usize = 1_920 * 1_080;

/// The most answer bytes of a frame: its 4-byte size and its luma.
pub const FRAME_ANSWER_MAX: usize = 4 + PIXELS_MAX;

/// The largest input of this half.
pub const INPUT_MAX: usize = 256;

/// How every input of this half begins.
const HEAD: &[u8] = b"{\"t\":\"q_";

/// How a scan ended, as Java says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// The person's `취소` or Back.
    Cancel,
    /// The camera permission was refused.
    Denied,
    /// No camera could be opened.
    NoCamera,
    /// The camera failed.
    Failed,
    /// The window went away (the system ended it).
    Gone,
}

/// One input of the scanner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanInput {
    /// The window of `serial` (instance `win`) is attached and read its `FLAG_SECURE` back.
    Ready {
        /// The scan the window was opened for.
        serial: u64,
        /// The window instance.
        win: u32,
        /// `FLAG_SECURE` read back.
        secure: bool,
    },
    /// Window `win` answered the frame id `id`.
    Got {
        /// The window.
        win: u32,
        /// The hand-over id.
        id: u64,
    },
    /// The scan of `serial` ended (window `win`, 0 before its ready).
    End {
        /// The scan.
        serial: u64,
        /// The window, 0 before its ready.
        win: u32,
        /// Why.
        why: End,
    },
}

/// Whether `bytes` is one of the scanner's inputs (`q_…`).
#[must_use]
pub fn is_scan_input(bytes: &[u8]) -> bool {
    bytes.starts_with(HEAD)
}

/// The input in `bytes`, if it is exactly one of the scanner's.
#[must_use]
pub fn decode(bytes: &[u8]) -> Option<ScanInput> {
    if bytes.len() > INPUT_MAX || !is_scan_input(bytes) {
        return None;
    }
    let limits = yw_json::Limits {
        max_bytes: INPUT_MAX,
        max_depth: 2,
        max_nodes: 12,
        max_items: 6,
    };
    let value = yw_json::parse(bytes, &limits).ok()?;
    let object = value.as_object()?;
    let number = |key: &str| object.get(key)?.as_number()?.as_u64();
    let win = |key: &str| u32::try_from(number(key)?).ok();
    match (object.get("t")?.as_str()?, object.len()) {
        ("q_ready", 4) => Some(ScanInput::Ready {
            serial: number("serial")?,
            win: win("win").filter(|win| *win > 0)?,
            secure: object.get("secure")?.as_bool()?,
        }),
        ("q_got", 3) => Some(ScanInput::Got {
            win: win("win").filter(|win| *win > 0)?,
            id: number("id")?,
        }),
        ("q_end", 4) => Some(ScanInput::End {
            serial: number("serial")?,
            win: win("win")?,
            why: match object.get("why")?.as_str()? {
                "cancel" => End::Cancel,
                "denied" => End::Denied,
                "no_camera" => End::NoCamera,
                "failed" => End::Failed,
                "gone" => End::Gone,
                _ => return None,
            },
        }),
        _ => None,
    }
}

/// A frame's luma from Java's answer (module doc): `None` unless the body is exactly its stated
/// size within the bounds. The answer is wiped when it drops; the luma is a wiped copy.
#[must_use]
pub fn frame_of(body: &[u8]) -> Option<(usize, usize, Zeroizing<Vec<u8>>)> {
    let width = usize::from(u16::from_le_bytes([*body.first()?, *body.get(1)?]));
    let height = usize::from(u16::from_le_bytes([*body.get(2)?, *body.get(3)?]));
    let pixels = width.checked_mul(height)?;
    if !(SIDE_MIN..=SIDE_MAX).contains(&width)
        || !(SIDE_MIN..=SIDE_MAX).contains(&height)
        || pixels > PIXELS_MAX
        || body.len() != pixels.checked_add(4)?
    {
        return None;
    }
    let mut luma = Zeroizing::new(Vec::with_capacity(pixels));
    luma.extend_from_slice(body.get(4..)?);
    Some((width, height, luma))
}

/// The pairing link in a frame, if its QR code holds one (module doc).
#[must_use]
pub fn link_in_frame(body: &[u8]) -> Option<Zeroizing<String>> {
    let (width, height, luma) = frame_of(body)?;
    let text = decode_luma_text(width, height, luma)?;
    let units: Zeroizing<Vec<u16>> = Zeroizing::new(text.encode_utf16().collect());
    link_of_units(&units).ok()
}

#[derive(Clone, Copy, Debug)]
struct Asked {
    serial: u64,
    at_ms: u64,
}

#[derive(Clone, Copy, Debug)]
struct Open {
    serial: u64,
    win: u32,
    since_ms: u64,
    /// The frame asked and when.
    frame: Option<(u64, u64)>,
    /// Frames read (for the log line at the end).
    frames: u32,
}

/// The scanner's state: at most one scan.
#[derive(Debug)]
pub struct ScanHost {
    asked: Option<Asked>,
    open: Option<Open>,
    last_serial: u64,
    last_win: u32,
}

impl Default for ScanHost {
    fn default() -> Self {
        Self::new()
    }
}

impl ScanHost {
    /// No scan.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            asked: None,
            open: None,
            last_serial: SERIAL_BASE,
            last_win: 0,
        }
    }

    /// Whether a scan is asked or open.
    #[must_use]
    pub const fn busy(&self) -> bool {
        self.asked.is_some() || self.open.is_some()
    }

    /// The open window, if one is open (tests).
    #[must_use]
    pub fn open_win(&self) -> Option<u32> {
        self.open.map(|open| open.win)
    }

    /// Asks Java for a scanner window (the first phase), ending any scan first.
    pub fn ask(
        &mut self,
        broker: Option<&IoBroker>,
        lang: Lang,
        now_ms: u64,
        frames: &mut Vec<Vec<u8>>,
    ) {
        self.close(broker, frames);
        self.last_serial = self.last_serial.saturating_add(1);
        let serial = self.last_serial;
        self.asked = Some(Asked {
            serial,
            at_ms: now_ms,
        });
        frames.push(object_frame(vec![
            ("t", Value::String("q_open".to_owned())),
            ("serial", Value::Number(Number::from_u64(serial))),
            (
                "title",
                Value::String(text::SCAN_TITLE.get(lang).to_owned()),
            ),
            ("help", Value::String(text::SCAN_HELP.get(lang).to_owned())),
            (
                "cancel",
                Value::String(text::SCAN_CANCEL.get(lang).to_owned()),
            ),
        ]));
    }

    /// Ends the scan (a lock, the background, the screen off): its window closes and a frame
    /// that waits is forgotten (its late answer is dropped and wiped). Nothing for the wallet.
    pub fn close(&mut self, broker: Option<&IoBroker>, frames: &mut Vec<Vec<u8>>) {
        if let Some(asked) = self.asked.take() {
            frames.push(close_frame(asked.serial));
        }
        if let Some(open) = self.open.take() {
            frames.push(close_frame(open.serial));
        }
        if let Some(broker) = broker {
            broker.forget_hand(Hand::Frame);
        }
    }

    /// One input (module doc): the note for the wallet, if the scan ended with one.
    pub fn input(
        &mut self,
        input: ScanInput,
        broker: Option<&IoBroker>,
        now_ms: u64,
        frames: &mut Vec<Vec<u8>>,
    ) -> Option<WcNote> {
        match input {
            ScanInput::Ready {
                serial,
                win,
                secure,
            } => {
                let fresh = win > self.last_win;
                self.last_win = self.last_win.max(win);
                let Some(asked) = self.asked.filter(|asked| asked.serial == serial && fresh) else {
                    frames.push(close_frame(serial));
                    return None;
                };
                self.asked = None;
                if !secure {
                    logging::warn("walletconnect", "scan.flag_secure=failed", &[]);
                    frames.push(close_frame(asked.serial));
                    return Some(failed(PairFail::Refused));
                }
                self.open = Some(Open {
                    serial,
                    win,
                    since_ms: now_ms,
                    frame: None,
                    frames: 0,
                });
                logging::info("walletconnect", "scan.open", &[]);
                self.next(broker, now_ms, frames)
            }
            ScanInput::Got { win, id } => {
                let open = self.open.filter(|open| {
                    open.win == win && open.frame.is_some_and(|(asked, _)| asked == id)
                })?;
                let link = broker
                    .and_then(|broker| broker.take_hand(Hand::Frame, id).ok())
                    .and_then(|body| link_in_frame(&body));
                if let Some(open) = self.open.as_mut() {
                    open.frame = None;
                    open.frames = open.frames.saturating_add(1);
                }
                if let Some(link) = link {
                    logging::info(
                        "walletconnect",
                        "scan.read",
                        &[("frames", Field::Num(u64::from(open.frames) + 1))],
                    );
                    self.open = None;
                    frames.push(close_frame(open.serial));
                    return Some(WcNote::Prefill {
                        from: PairFrom::Camera,
                        link,
                    });
                }
                self.next(broker, now_ms, frames)
            }
            ScanInput::End { serial, win, why } => {
                let ours = self.asked.is_some_and(|asked| asked.serial == serial)
                    || self
                        .open
                        .is_some_and(|open| open.serial == serial && (win == 0 || open.win == win));
                if !ours {
                    return None;
                }
                let read = self.open.map_or(0, |open| open.frames);
                self.asked = None;
                self.open = None;
                if let Some(broker) = broker {
                    broker.forget_hand(Hand::Frame);
                }
                logging::info(
                    "walletconnect",
                    "scan.end",
                    &[
                        ("why", Field::Word(end_word(why))),
                        ("frames", Field::Num(u64::from(read))),
                    ],
                );
                match why {
                    End::Cancel | End::Gone => None,
                    End::Denied => Some(failed(PairFail::CameraDenied)),
                    End::NoCamera => Some(failed(PairFail::NoCamera)),
                    End::Failed => Some(failed(PairFail::Refused)),
                }
            }
        }
    }

    /// The main timer's tick: an ask with no ready in [`OPEN_WAIT_MS`] ends (the wallet is told);
    /// a scan that ran [`SCAN_MS`] ends (told it read nothing); a frame not answered in
    /// [`FRAME_WAIT_MS`] is asked again.
    pub fn tick(
        &mut self,
        broker: Option<&IoBroker>,
        now_ms: u64,
        frames: &mut Vec<Vec<u8>>,
    ) -> Option<WcNote> {
        if let Some(asked) = self
            .asked
            .filter(|asked| now_ms.saturating_sub(asked.at_ms) >= OPEN_WAIT_MS)
        {
            self.asked = None;
            frames.push(close_frame(asked.serial));
            logging::warn("walletconnect", "scan.open_timeout", &[]);
            return Some(failed(PairFail::Refused));
        }
        let open = self.open?;
        if now_ms.saturating_sub(open.since_ms) >= SCAN_MS {
            self.close(broker, frames);
            logging::info(
                "walletconnect",
                "scan.timeout",
                &[("frames", Field::Num(u64::from(open.frames)))],
            );
            return Some(failed(PairFail::NotFound));
        }
        if open
            .frame
            .is_some_and(|(_, at)| now_ms.saturating_sub(at) >= FRAME_WAIT_MS)
        {
            return self.next(broker, now_ms, frames);
        }
        None
    }

    /// Asks Java for the next frame (a new id of the frame slot; an older one is forgotten).
    fn next(
        &mut self,
        broker: Option<&IoBroker>,
        now_ms: u64,
        frames: &mut Vec<Vec<u8>>,
    ) -> Option<WcNote> {
        let open = self.open?;
        let Some(id) =
            broker.and_then(|broker| broker.submit_hand(Hand::Frame, FRAME_ANSWER_MAX).ok())
        else {
            self.open = None;
            frames.push(close_frame(open.serial));
            return Some(failed(PairFail::Refused));
        };
        if let Some(open) = self.open.as_mut() {
            open.frame = Some((id, now_ms));
        }
        frames.push(object_frame(vec![
            ("t", Value::String("q_next".to_owned())),
            ("win", Value::Number(Number::from_u64(u64::from(open.win)))),
            ("id", Value::Number(Number::from_u64(id))),
        ]));
        None
    }
}

const fn failed(why: PairFail) -> WcNote {
    WcNote::Failed {
        from: PairFrom::Camera,
        why,
    }
}

const fn end_word(why: End) -> &'static str {
    match why {
        End::Cancel => "cancel",
        End::Denied => "denied",
        End::NoCamera => "no_camera",
        End::Failed => "failed",
        End::Gone => "gone",
    }
}

/// `{"t":"q_close","serial":S}`.
#[must_use]
pub fn close_frame(serial: u64) -> Vec<u8> {
    object_frame(vec![
        ("t", Value::String("q_close".to_owned())),
        ("serial", Value::Number(Number::from_u64(serial))),
    ])
}

fn object_frame(members: Vec<(&str, Value)>) -> Vec<u8> {
    yw_json::to_vec(
        &Object::from_pairs(
            members
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value))
                .collect(),
        )
        .map_or(Value::Null, Value::Object),
    )
}

#[cfg(test)]
pub(crate) mod tests;
