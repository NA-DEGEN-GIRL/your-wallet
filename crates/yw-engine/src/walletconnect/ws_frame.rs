//! RFC 6455 client framing for a platform whose socket carries only bytes (spec/15 §12, spec/13
//! §4; 2026-12-11 A7-1). Windows lets `WinHTTP` frame the relay connection (yw-win `ws`); Android's
//! Java opens the TLS socket, makes the HTTP upgrade and checks `Sec-WebSocket-Accept`, and from
//! then on carries bytes only, so the framing, the masking, the limits and the keepalive are this
//! module's — pure logic, the same rules as `WinHTTP`'s:
//!
//! - **Client frames** ([`encode`]): always one final frame (the client never fragments), always
//!   masked with a fresh 4-byte mask from the OS RNG ([`mask`]; no mask, no frame: fail closed),
//!   a text message at most [`MAX_MESSAGE_BYTES`], a control frame at most
//!   [`MAX_CONTROL_PAYLOAD`] bytes.
//! - **Server frames** ([`Decoder`]): unmasked, no RSV bit (no extension was negotiated), a known
//!   opcode, the length in its shortest form, control frames final and at most 125 bytes, a
//!   continuation only inside a fragmented message and no new message inside one, a message (its
//!   fragments joined, binary ones counted and dropped as `WinHTTP` skips them) at most
//!   [`MAX_MESSAGE_BYTES`], a text message valid UTF-8, a close body empty or a valid code with a
//!   UTF-8 reason. Anything else is a [`FrameError`] and ends the connection with its close code.
//!   The buffer never holds more than one frame and one read ([`BUFFER_MAX`]).
//! - **Keepalive** ([`Liveness`]): a ping every [`PING_INTERVAL_MS`] (as `WinHTTP`'s 15 s
//!   keepalive); when nothing at all came in since the last ping, the connection is dead.
//! - **Close**: a close frame, then at most [`CLOSE_WAIT_MS`] for the peer's (as `WinHTTP`'s 2 s
//!   close timeout); the shell then drops the socket.
//!
//! No time, no I/O, no allocation without a bound: the shell (yw-android `ws_io`) feeds bytes in,
//! takes events and frames out, and passes the time. Fuzzed by `tests/fuzz_lite_ws_frame.rs`.
#![deny(clippy::indexing_slicing)]

use core::fmt;

/// The largest message either side sends or takes (yw-win `ws::MAX_MESSAGE_BYTES`).
pub const MAX_MESSAGE_BYTES: usize = 4 * 1_048_576;
/// The largest control frame payload (RFC 6455 §5.5).
pub const MAX_CONTROL_PAYLOAD: usize = 125;
/// The longest frame header: 2 bytes, an 8-byte length, a 4-byte mask.
pub const MAX_HEADER: usize = 14;
/// The most bytes the shell reads at once and pushes into the [`Decoder`].
pub const READ_MAX: usize = 65_536;
/// The most bytes the [`Decoder`] holds: one whole frame of the largest size and one read.
pub const BUFFER_MAX: usize = MAX_MESSAGE_BYTES + MAX_HEADER + READ_MAX;
/// A ping this often (yw-win sets `WINHTTP_OPTION_WEB_SOCKET_KEEPALIVE_INTERVAL` to 15 s).
pub const PING_INTERVAL_MS: u64 = 15_000;
/// After our close frame, the peer's is awaited this long (yw-win
/// `WINHTTP_OPTION_WEB_SOCKET_CLOSE_TIMEOUT`).
pub const CLOSE_WAIT_MS: u64 = 2_000;
/// Normal closure.
pub const CLOSE_NORMAL: u16 = 1000;

/// A frame's opcode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opcode {
    /// A later fragment.
    Continuation,
    /// A UTF-8 text message.
    Text,
    /// A binary message.
    Binary,
    /// Close.
    Close,
    /// Ping.
    Ping,
    /// Pong.
    Pong,
}

impl Opcode {
    const fn number(self) -> u8 {
        match self {
            Self::Continuation => 0x0,
            Self::Text => 0x1,
            Self::Binary => 0x2,
            Self::Close => 0x8,
            Self::Ping => 0x9,
            Self::Pong => 0xA,
        }
    }

    const fn of(number: u8) -> Option<Self> {
        match number {
            0x0 => Some(Self::Continuation),
            0x1 => Some(Self::Text),
            0x2 => Some(Self::Binary),
            0x8 => Some(Self::Close),
            0x9 => Some(Self::Ping),
            0xA => Some(Self::Pong),
            _ => None,
        }
    }

    const fn is_control(self) -> bool {
        matches!(self, Self::Close | Self::Ping | Self::Pong)
    }
}

/// Why the server's bytes end the connection. Codes only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// An RSV bit was set (no extension was negotiated).
    Reserved,
    /// The server masked a frame.
    Masked,
    /// An unknown opcode.
    Opcode,
    /// A control frame longer than 125 bytes or not final.
    Control,
    /// A length not in its shortest form, or with the top bit set.
    Length,
    /// A frame or a message over [`MAX_MESSAGE_BYTES`], or more bytes than [`BUFFER_MAX`].
    TooLarge,
    /// A continuation outside a message, or a new message inside one.
    Fragment,
    /// A text message or a close reason that is not UTF-8.
    Utf8,
    /// A close body of one byte or with a code no peer may send.
    CloseBody,
}

impl FrameError {
    /// The close code our close frame carries for this error (RFC 6455 §7.4.1).
    #[must_use]
    pub const fn close_code(self) -> u16 {
        match self {
            Self::TooLarge => 1009,
            Self::Utf8 => 1007,
            _ => 1002,
        }
    }
}

impl fmt::Display for FrameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let word = match self {
            Self::Reserved => "reserved bit",
            Self::Masked => "masked server frame",
            Self::Opcode => "unknown opcode",
            Self::Control => "bad control frame",
            Self::Length => "bad length",
            Self::TooLarge => "too large",
            Self::Fragment => "bad fragment",
            Self::Utf8 => "not UTF-8",
            Self::CloseBody => "bad close body",
        };
        write!(formatter, "WebSocket frame refused: {word}")
    }
}

impl std::error::Error for FrameError {}

/// A fresh frame mask from the OS RNG; `None` when the RNG failed (no frame is then sent).
#[must_use]
pub fn mask() -> Option<[u8; 4]> {
    // 2026-12-13 (A7-13): through the checked helper (four bytes are too short to judge one draw).
    yw_core::entropy::random_bytes::<4>().ok()
}

/// One final client frame of `opcode` with `payload`, masked with `mask`; `None` for a control
/// frame over [`MAX_CONTROL_PAYLOAD`], a continuation, or a payload over [`MAX_MESSAGE_BYTES`].
#[must_use]
pub fn encode(opcode: Opcode, payload: &[u8], mask: [u8; 4]) -> Option<Vec<u8>> {
    if opcode == Opcode::Continuation
        || payload.len() > MAX_MESSAGE_BYTES
        || (opcode.is_control() && payload.len() > MAX_CONTROL_PAYLOAD)
    {
        return None;
    }
    let mut frame = Vec::with_capacity(payload.len().saturating_add(MAX_HEADER));
    frame.push(0x80 | opcode.number());
    let length = payload.len();
    if length < 126 {
        frame.push(0x80 | u8::try_from(length).ok()?);
    } else if let Ok(short) = u16::try_from(length) {
        frame.push(0x80 | 0x7E);
        frame.extend_from_slice(&short.to_be_bytes());
    } else {
        frame.push(0x80 | 0x7F);
        frame.extend_from_slice(&u64::try_from(length).ok()?.to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    frame.extend(
        payload
            .iter()
            .zip(mask.iter().cycle())
            .map(|(byte, key)| byte ^ key),
    );
    Some(frame)
}

/// A text message frame (`None` over [`MAX_MESSAGE_BYTES`]).
#[must_use]
pub fn text(text: &str, mask: [u8; 4]) -> Option<Vec<u8>> {
    encode(Opcode::Text, text.as_bytes(), mask)
}

/// A ping frame with no payload.
#[must_use]
pub fn ping(mask: [u8; 4]) -> Option<Vec<u8>> {
    encode(Opcode::Ping, &[], mask)
}

/// The pong answering a ping with `payload`.
#[must_use]
pub fn pong(payload: &[u8], mask: [u8; 4]) -> Option<Vec<u8>> {
    encode(Opcode::Pong, payload, mask)
}

/// A close frame with `code` and no reason.
#[must_use]
pub fn close(code: u16, mask: [u8; 4]) -> Option<Vec<u8>> {
    encode(Opcode::Close, &code.to_be_bytes(), mask)
}

/// What the server sent.
#[derive(Clone, PartialEq, Eq)]
pub enum Event {
    /// A whole text message.
    Text(String),
    /// A ping (answer it with a [`pong`] of this payload).
    Ping(Vec<u8>),
    /// A pong.
    Pong,
    /// The server's close frame, with its code if it sent one. Nothing follows.
    Close(Option<u16>),
}

impl fmt::Debug for Event {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Lengths only: a relay message is encrypted but still the wallet's traffic.
        match self {
            Self::Text(text) => write!(formatter, "Text({} bytes)", text.len()),
            Self::Ping(payload) => write!(formatter, "Ping({} bytes)", payload.len()),
            Self::Pong => formatter.write_str("Pong"),
            Self::Close(code) => formatter.debug_tuple("Close").field(code).finish(),
        }
    }
}

/// The parsed header of the frame at the buffer's start.
struct Header {
    fin: bool,
    opcode: Opcode,
    start: usize,
    length: usize,
}

/// The server-side parser (module doc).
#[derive(Default)]
pub struct Decoder {
    buffer: Vec<u8>,
    /// Bytes at the buffer's start already parsed, dropped at the next [`Self::push`].
    /// 2026-12-13 (A7-14, fable I9): before, every frame moved the rest of the buffer, so many
    /// small frames in one read cost time quadratic in their number.
    consumed: usize,
    /// The fragments of the message in progress, and whether it is text.
    message: Vec<u8>,
    message_text: Option<bool>,
    closed: bool,
}

impl fmt::Debug for Decoder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Decoder")
            .field("buffered", &self.buffer.len().saturating_sub(self.consumed))
            .field("message", &self.message.len())
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl Decoder {
    /// An empty decoder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether the server's close frame was read (nothing more is parsed).
    #[must_use]
    pub const fn closed(&self) -> bool {
        self.closed
    }

    /// Adds bytes read from the socket.
    ///
    /// # Errors
    ///
    /// [`FrameError::TooLarge`] when the buffer would pass [`BUFFER_MAX`] (a caller that pushes at
    /// most [`READ_MAX`] bytes between [`Self::next_event`] calls never reaches it).
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), FrameError> {
        if self.closed {
            return Ok(());
        }
        if self.consumed > 0 {
            self.buffer.drain(..self.consumed.min(self.buffer.len()));
            self.consumed = 0;
        }
        if self.buffer.len().saturating_add(bytes.len()) > BUFFER_MAX {
            return Err(FrameError::TooLarge);
        }
        self.buffer.extend_from_slice(bytes);
        Ok(())
    }

    /// The next event, `None` while the buffer holds no whole frame that completes one.
    ///
    /// # Errors
    ///
    /// A [`FrameError`]: the connection must end (with [`FrameError::close_code`]).
    pub fn next_event(&mut self) -> Result<Option<Event>, FrameError> {
        loop {
            if self.closed {
                return Ok(None);
            }
            let Some(header) = self.header()? else {
                return Ok(None);
            };
            let start = self
                .consumed
                .checked_add(header.start)
                .ok_or(FrameError::TooLarge)?;
            let end = start
                .checked_add(header.length)
                .ok_or(FrameError::TooLarge)?;
            let Some(payload) = self.buffer.get(start..end) else {
                return Ok(None);
            };
            let payload = payload.to_vec();
            self.consumed = end;
            if let Some(event) = self.frame(&header, payload)? {
                return Ok(Some(event));
            }
        }
    }

    /// Parses the header at the start of the unparsed bytes (`start` counted from there);
    /// `None` while it is incomplete.
    fn header(&self) -> Result<Option<Header>, FrameError> {
        let buffer = self.buffer.get(self.consumed..).unwrap_or_default();
        let (Some(&first), Some(&second)) = (buffer.first(), buffer.get(1)) else {
            return Ok(None);
        };
        if first & 0x70 != 0 {
            return Err(FrameError::Reserved);
        }
        if second & 0x80 != 0 {
            return Err(FrameError::Masked);
        }
        let opcode = Opcode::of(first & 0x0F).ok_or(FrameError::Opcode)?;
        let fin = first & 0x80 != 0;
        let (length, start) = match second & 0x7F {
            126 => {
                let Some(bytes) = buffer.get(2..4) else {
                    return Ok(None);
                };
                let length =
                    u16::from_be_bytes(<[u8; 2]>::try_from(bytes).map_err(|_| FrameError::Length)?);
                if length < 126 {
                    return Err(FrameError::Length);
                }
                (u64::from(length), 4)
            }
            127 => {
                let Some(bytes) = buffer.get(2..10) else {
                    return Ok(None);
                };
                let length =
                    u64::from_be_bytes(<[u8; 8]>::try_from(bytes).map_err(|_| FrameError::Length)?);
                if length >> 63 != 0 || u16::try_from(length).is_ok() {
                    return Err(FrameError::Length);
                }
                (length, 10)
            }
            short => (u64::from(short), 2),
        };
        let length = usize::try_from(length).map_err(|_| FrameError::TooLarge)?;
        if opcode.is_control() && (!fin || length > MAX_CONTROL_PAYLOAD) {
            return Err(FrameError::Control);
        }
        // A data frame may not take the message past the limit (checked before its bytes are
        // buffered, so the buffer stays at one frame).
        let so_far = if opcode == Opcode::Continuation {
            self.message.len()
        } else {
            0
        };
        if so_far.saturating_add(length) > MAX_MESSAGE_BYTES {
            return Err(FrameError::TooLarge);
        }
        Ok(Some(Header {
            fin,
            opcode,
            start,
            length,
        }))
    }

    /// One whole frame: an event, or `None` for a fragment that completes nothing.
    fn frame(&mut self, header: &Header, payload: Vec<u8>) -> Result<Option<Event>, FrameError> {
        match header.opcode {
            Opcode::Ping => Ok(Some(Event::Ping(payload))),
            Opcode::Pong => Ok(Some(Event::Pong)),
            Opcode::Close => {
                let code = close_code(&payload)?;
                self.closed = true;
                self.buffer.clear();
                self.consumed = 0;
                self.message.clear();
                Ok(Some(Event::Close(code)))
            }
            Opcode::Text | Opcode::Binary => {
                if self.message_text.is_some() {
                    return Err(FrameError::Fragment);
                }
                let text = header.opcode == Opcode::Text;
                if header.fin {
                    return message(text, payload);
                }
                self.message = payload;
                self.message_text = Some(text);
                Ok(None)
            }
            Opcode::Continuation => {
                let Some(text) = self.message_text else {
                    return Err(FrameError::Fragment);
                };
                self.message.extend_from_slice(&payload);
                if !header.fin {
                    return Ok(None);
                }
                self.message_text = None;
                message(text, core::mem::take(&mut self.message))
            }
        }
    }
}

/// A whole message: text as an event, binary dropped (as `WinHTTP`'s receive skips it).
fn message(text: bool, bytes: Vec<u8>) -> Result<Option<Event>, FrameError> {
    if !text {
        return Ok(None);
    }
    String::from_utf8(bytes)
        .map(|text| Some(Event::Text(text)))
        .map_err(|_| FrameError::Utf8)
}

/// The code of a close body (RFC 6455 §5.5.1, §7.4).
fn close_code(payload: &[u8]) -> Result<Option<u16>, FrameError> {
    let Some((code, reason)) = payload.split_at_checked(2) else {
        return if payload.is_empty() {
            Ok(None)
        } else {
            Err(FrameError::CloseBody)
        };
    };
    let code = u16::from_be_bytes(<[u8; 2]>::try_from(code).map_err(|_| FrameError::CloseBody)?);
    let sendable = matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999);
    if !sendable {
        return Err(FrameError::CloseBody);
    }
    core::str::from_utf8(reason).map_err(|_| FrameError::Utf8)?;
    Ok(Some(code))
}

/// What the keepalive wants now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tick {
    /// Nothing to do.
    Wait,
    /// Send a ping.
    Ping,
    /// Nothing came in since the last ping: the connection is dead.
    Dead,
}

/// The keepalive (module doc): a ping every [`PING_INTERVAL_MS`], dead when nothing came in
/// between two pings.
#[derive(Clone, Copy, Debug)]
pub struct Liveness {
    interval_ms: u64,
    last_ping_ms: u64,
    heard: bool,
}

impl Liveness {
    /// Starts at `now_ms` (a connection that just opened counts as heard).
    #[must_use]
    pub const fn new(now_ms: u64) -> Self {
        Self::with_interval(now_ms, PING_INTERVAL_MS)
    }

    /// As [`Self::new`] with another interval (tests).
    #[must_use]
    pub const fn with_interval(now_ms: u64, interval_ms: u64) -> Self {
        Self {
            interval_ms,
            last_ping_ms: now_ms,
            heard: true,
        }
    }

    /// Bytes came in.
    pub const fn heard(&mut self) {
        self.heard = true;
    }

    /// What to do at `now_ms` (a clock that went back waits).
    pub const fn tick(&mut self, now_ms: u64) -> Tick {
        if now_ms.saturating_sub(self.last_ping_ms) < self.interval_ms {
            return Tick::Wait;
        }
        if !self.heard {
            return Tick::Dead;
        }
        self.heard = false;
        self.last_ping_ms = now_ms;
        Tick::Ping
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CLOSE_NORMAL, Decoder, Event, FrameError, Liveness, MAX_MESSAGE_BYTES, Opcode, Tick, close,
        encode, ping, pong, text,
    };

    const MASK: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];

    /// A server frame (unmasked).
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

    fn events(bytes: &[u8]) -> Result<Vec<Event>, FrameError> {
        let mut decoder = Decoder::new();
        decoder.push(bytes)?;
        let mut out = Vec::new();
        while let Some(event) = decoder.next_event()? {
            out.push(event);
        }
        Ok(out)
    }

    #[test]
    fn rfc_6455_masked_hello_is_the_example_bytes() {
        // RFC 6455 §5.7: "A single-frame masked text message".
        assert_eq!(
            text("Hello", MASK).unwrap(),
            [
                0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58
            ]
        );
        // And the unmasked server form reads back.
        assert_eq!(
            events(&[0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f]).unwrap(),
            [Event::Text("Hello".to_owned())]
        );
    }

    #[test]
    fn client_frames_are_final_masked_and_bounded() {
        for length in [0, 125, 126, 65_535, 65_536] {
            let payload = vec![0x41_u8; length];
            let frame = encode(Opcode::Text, &payload, MASK).unwrap();
            assert_eq!(frame.first(), Some(&0x81));
            assert_eq!(frame.get(1).map(|byte| byte & 0x80), Some(0x80));
            let header = match length {
                0..=125 => 2,
                126..=65_535 => 4,
                _ => 10,
            };
            assert_eq!(frame.len(), header + 4 + length);
            let unmasked: Vec<u8> = frame
                .get(header + 4..)
                .unwrap()
                .iter()
                .zip(MASK.iter().cycle())
                .map(|(byte, key)| byte ^ key)
                .collect();
            assert_eq!(unmasked, payload);
        }
        assert!(encode(Opcode::Text, &vec![0; MAX_MESSAGE_BYTES + 1], MASK).is_none());
        assert!(encode(Opcode::Ping, &[0; 126], MASK).is_none());
        assert!(encode(Opcode::Continuation, b"x", MASK).is_none());
        assert_eq!(ping(MASK).unwrap(), [0x89, 0x80, 0x37, 0xfa, 0x21, 0x3d]);
        assert_eq!(
            pong(b"", MASK).unwrap(),
            [0x8A, 0x80, 0x37, 0xfa, 0x21, 0x3d]
        );
        let close_frame = close(CLOSE_NORMAL, MASK).unwrap();
        assert_eq!(close_frame.get(..2), Some(&[0x88, 0x82][..]));
    }

    #[test]
    fn fragments_join_and_control_frames_may_come_between() {
        let mut bytes = server(false, 0x1, b"Hel");
        bytes.extend(server(true, 0x9, b"p"));
        bytes.extend(server(false, 0x0, b"l"));
        bytes.extend(server(true, 0x0, b"o"));
        assert_eq!(
            events(&bytes).unwrap(),
            [Event::Ping(b"p".to_vec()), Event::Text("Hello".to_owned())]
        );
        // Byte by byte gives the same.
        let mut decoder = Decoder::new();
        let mut out = Vec::new();
        for byte in &bytes {
            decoder.push(&[*byte]).unwrap();
            while let Some(event) = decoder.next_event().unwrap() {
                out.push(event);
            }
        }
        assert_eq!(
            out,
            [Event::Ping(b"p".to_vec()), Event::Text("Hello".to_owned())]
        );
        // A binary message is dropped; the text after it is read.
        let mut bytes = server(true, 0x2, &[0xff, 0x00]);
        bytes.extend(server(true, 0x1, b"ok"));
        assert_eq!(events(&bytes).unwrap(), [Event::Text("ok".to_owned())]);
    }

    #[test]
    fn protocol_errors_end_the_connection() {
        let refused = |bytes: &[u8], error: FrameError| {
            assert_eq!(events(bytes).unwrap_err(), error, "{bytes:02x?}");
        };
        refused(&[0x91, 0x00], FrameError::Reserved);
        refused(&[0x81, 0x81, 1, 2, 3, 4, 0x41], FrameError::Masked);
        refused(&[0x83, 0x00], FrameError::Opcode);
        refused(&server(false, 0x9, b""), FrameError::Control);
        refused(&server(true, 0x9, &[0; 126]), FrameError::Control);
        refused(&[0x81, 126, 0x00, 0x05], FrameError::Length);
        refused(
            &[0x81, 127, 0, 0, 0, 0, 0, 0, 0xff, 0xff],
            FrameError::Length,
        );
        refused(&[0x81, 127, 0x80, 0, 0, 0, 0, 1, 0, 0], FrameError::Length);
        refused(&server(true, 0x0, b"x"), FrameError::Fragment);
        let mut nested = server(false, 0x1, b"a");
        nested.extend(server(true, 0x1, b"b"));
        refused(&nested, FrameError::Fragment);
        refused(&server(true, 0x1, &[0xc3, 0x28]), FrameError::Utf8);
        refused(&server(true, 0x8, &[0x03]), FrameError::CloseBody);
        refused(
            &server(true, 0x8, &1005_u16.to_be_bytes()),
            FrameError::CloseBody,
        );
        assert_eq!(FrameError::TooLarge.close_code(), 1009);
        assert_eq!(FrameError::Utf8.close_code(), 1007);
        assert_eq!(FrameError::Masked.close_code(), 1002);
    }

    #[test]
    fn an_oversized_frame_or_message_is_refused_before_its_bytes() {
        // The header alone is enough: 4 MiB + 1 announced.
        let mut header = vec![0x81, 127];
        header.extend_from_slice(&u64::try_from(MAX_MESSAGE_BYTES + 1).unwrap().to_be_bytes());
        assert_eq!(events(&header).unwrap_err(), FrameError::TooLarge);
        // Fragments that add up past the limit, refused at the last fragment's header.
        let half = vec![0x41_u8; MAX_MESSAGE_BYTES / 2];
        let mut decoder = Decoder::new();
        decoder.push(&server(false, 0x1, &half)).unwrap();
        assert_eq!(decoder.next_event().unwrap(), None);
        let mut last = vec![0x80, 127];
        last.extend_from_slice(&u64::try_from(half.len() + 1).unwrap().to_be_bytes());
        decoder.push(&last).unwrap();
        assert_eq!(decoder.next_event().unwrap_err(), FrameError::TooLarge);
        // A frame of exactly the limit is read, pushed one read at a time.
        let exact = vec![0x41_u8; MAX_MESSAGE_BYTES];
        let mut decoder = Decoder::new();
        let mut read = false;
        for chunk in server(true, 0x1, &exact).chunks(super::READ_MAX) {
            decoder.push(chunk).unwrap();
            if let Some(event) = decoder.next_event().unwrap() {
                assert!(matches!(event, Event::Text(text) if text.len() == MAX_MESSAGE_BYTES));
                read = true;
            }
        }
        assert!(read);
        // More than one frame and one read is never held.
        let mut decoder = Decoder::new();
        assert_eq!(
            decoder
                .push(&vec![0_u8; super::BUFFER_MAX + 1])
                .unwrap_err(),
            FrameError::TooLarge
        );
    }

    #[test]
    fn a_close_ends_the_stream() {
        let mut bytes = server(true, 0x8, &1000_u16.to_be_bytes());
        bytes.extend(server(true, 0x1, b"after"));
        assert_eq!(events(&bytes).unwrap(), [Event::Close(Some(1000))]);
        assert_eq!(
            events(&server(true, 0x8, b"")).unwrap(),
            [Event::Close(None)]
        );
    }

    #[test]
    fn liveness_pings_then_declares_a_silent_connection_dead() {
        let mut live = Liveness::with_interval(1_000, 100);
        assert_eq!(live.tick(1_050), Tick::Wait);
        assert_eq!(live.tick(1_100), Tick::Ping);
        assert_eq!(live.tick(1_150), Tick::Wait);
        live.heard();
        assert_eq!(live.tick(1_200), Tick::Ping);
        assert_eq!(live.tick(1_300), Tick::Dead);
        // A clock that went back waits.
        assert_eq!(live.tick(5), Tick::Wait);
    }
}
