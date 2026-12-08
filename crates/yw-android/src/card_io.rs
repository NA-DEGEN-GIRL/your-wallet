//! The `YubiKey` on Android (2026-12-08 A6-1, spec/15 §10, spec/10 §5.1, §9.2): the engine's
//! [`CardSource`] over the I/O broker's card lane ([`crate::io_request`] ops 15–19), with the
//! NFC transport (`IsoDep` frames), the USB transport ([`crate::ccid`] over bulk messages) and
//! the PIV management-key cipher (`javax.crypto`). Platform-neutral (std only, no `unsafe`):
//! Java's card thread does the platform calls and knows nothing of the frames.
//!
//! One [`CardSource::each_card`] is one card session:
//!
//! 1. It waits for a card ([`IoBroker::submit_card`], polled every [`POLL`]): a tap on the back of
//!    the phone or a card on USB, at most [`WAIT_MAX`] (the card step's own 120 s, spec/10 §9).
//!    The wait ends at once — [`TransportFault::NoCard`], nothing sent — when the key worker must
//!    lock or shut down ([`CardStop`]): a lock never waits behind a person who does not tap.
//! 2. NFC: a phone whose `IsoDep` frames are shorter than [`FRAME_MAX`] (261) bytes is refused
//!    ([`TransportFault::NoReader`]). USB: the reader's class facts are checked and the card
//!    power-cycled ([`Ccid::open`]).
//! 3. The visit runs on the card. Before every frame the stop is asked again, until the first
//!    frame that needs a reset (`yubikey::needs_reset`: VERIFY, management-key authentication, a
//!    signature, a write): from that frame on the session is never stopped (spec/10 §10, a card job
//!    past its PIN finishes; it ends by the card's own answers and the per-frame deadlines). A
//!    stopped session answers every later frame [`TransportFault::NoCard`]: a PIN is never sent
//!    after a lock was asked for. A frame is never sent twice: any transport error ends the
//!    session (every later frame fails with the same error), so a PIN whose VERIFY was lost with
//!    the tag is not tried again behind the person's back (spec/10 §9.1; the engine asks for the
//!    PIN again).
//! 4. It lets the card go ([`Op::CardRelease`]). A session that sent a reset-needing frame resets
//!    the card (spec/10 §5.1): on USB Rust powers the card off ([`Ccid::power_off`]) and tells Java
//!    so ([`RELEASE_RESET_DONE`]); on NFC (and on USB when the power-off failed) Java resets it
//!    ([`RELEASE_RESET`]: the tag is reactivated, A6-3).
//!
//! The frames carry what the APDUs carry (a PIN, a key to import) and op 19 the management key:
//! every Rust copy is [`Zeroizing`], Java zeroes its arrays after use, and nothing of them is
//! logged or printed (`Debug` names counts and kinds only). The management cipher exists only
//! inside a session ([`BrokerCipher`] is made for the visit) and does one block of an
//! authentication: one algorithm of the four, the exact key and block lengths, the answer exactly
//! one block.

use core::fmt;
use std::time::{Duration, Instant};

use yw_core::secret::Zeroizing;
use yw_core::yubikey::piv::{MgmtAlgorithm, MgmtCipher};
use yw_core::yubikey::{CardError, CardTransport, TransportFault, needs_reset};
use yw_engine::logging::{self, Field};
use yw_engine::yubikey::{CardSource, CardStop, CardVisit};

use crate::ccid::{Bulk, Ccid, FRAME_MAX, MESSAGE_MAX, RESPONSE_MAX};
use crate::io_request::{IoBroker, IoError, Op, status};

/// The wait's body bit: an NFC tap is taken.
pub const ALLOW_NFC: u8 = 0x01;
/// The wait's body bit: a USB card is taken.
pub const ALLOW_USB: u8 = 0x02;
/// The wait's answer: an NFC tag (then the 4-byte max transceive length).
pub const KIND_NFC: u8 = 1;
/// The wait's answer: a USB CCID reader (then `dwMaxCCIDMessageLength` and `dwFeatures`).
pub const KIND_USB: u8 = 2;
/// The release body bit: the session sent a frame that needs a reset.
pub const RELEASE_RESET: u8 = 0x01;
/// The release body bit: Rust reset the card itself (USB power-off done).
pub const RELEASE_RESET_DONE: u8 = 0x02;
/// The cipher body's direction byte: encrypt.
pub const CIPHER_ENCRYPT: u8 = 1;
/// The cipher body's direction byte: decrypt.
pub const CIPHER_DECRYPT: u8 = 2;
/// The longest wait for a card: the card step's 120 s (spec/10 §9).
pub const WAIT_MAX: Duration = Duration::from_mins(2);
/// How often the wait asks whether it must stop.
pub const POLL: Duration = Duration::from_millis(100);
/// One NFC frame's deadline (Java's `IsoDep` timeout is about 5 s; a touch waits up to 15 s).
pub const NFC_TIMEOUT: Duration = Duration::from_secs(30);
/// The cipher's deadline.
pub const CIPHER_TIMEOUT: Duration = Duration::from_secs(5);
/// The release's deadline.
pub const RELEASE_TIMEOUT: Duration = Duration::from_secs(5);
/// The longest wait answer: kind ‖ max (4) ‖ features (4).
pub const WAIT_ANSWER_MAX: usize = 9;

/// The engine's card source on Android (module doc). `Debug` names its transports only.
pub struct AndroidCards {
    broker: &'static IoBroker,
    stop: CardStop,
    allow: u8,
    wait_max: Duration,
}

impl fmt::Debug for AndroidCards {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AndroidCards")
            .field("allow", &self.allow)
            .finish_non_exhaustive()
    }
}

impl AndroidCards {
    /// A source over `broker` that stops on `stop` and takes the transports of `allow`
    /// ([`ALLOW_NFC`], [`ALLOW_USB`]; NFC only when the NFC switch is on, spec/15 §10).
    #[must_use]
    pub const fn new(broker: &'static IoBroker, stop: CardStop, allow: u8) -> Self {
        Self {
            broker,
            stop,
            allow,
            wait_max: WAIT_MAX,
        }
    }

    /// The same with a shorter wait (tests).
    #[must_use]
    pub const fn with_wait_max(mut self, wait_max: Duration) -> Self {
        self.wait_max = wait_max;
        self
    }

    /// Waits for a card (module doc, step 1): its facts, or why none came.
    fn wait_for_card(&self) -> Result<Facts, CardError> {
        if self.stop.stopped() {
            return Err(CardError::Transport(TransportFault::NoCard));
        }
        let id = self
            .broker
            .submit_card(&[self.allow], WAIT_ANSWER_MAX)
            .map_err(|error| card_error(error, false))?;
        let started = Instant::now();
        loop {
            match self.broker.poll_card(id, POLL) {
                Ok(Some(answer)) => return self.facts_of(&answer),
                Ok(None) => {}
                Err(error) => return Err(card_error(error, false)),
            }
            if self.stop.stopped() || started.elapsed() >= self.wait_max {
                self.broker.cancel_card(id);
                logging::info(
                    "card",
                    "card.wait_ended",
                    &[(
                        "why",
                        Field::Word(if self.stop.stopped() { "stop" } else { "time" }),
                    )],
                );
                return Err(CardError::Transport(TransportFault::NoCard));
            }
        }
    }

    /// The wait's answer (module doc, step 2): a kind this source allowed, in its exact length.
    fn facts_of(&self, answer: &[u8]) -> Result<Facts, CardError> {
        let facts = match answer {
            [KIND_NFC, max @ ..] if self.allow & ALLOW_NFC != 0 => {
                <[u8; 4]>::try_from(max).ok().map(|max| Facts::Nfc {
                    max: u32::from_le_bytes(max),
                })
            }
            [KIND_USB, rest @ ..] if self.allow & ALLOW_USB != 0 => {
                <[u8; 8]>::try_from(rest).ok().map(|rest| {
                    let [m0, m1, m2, m3, f0, f1, f2, f3] = rest;
                    Facts::Usb {
                        max: u32::from_le_bytes([m0, m1, m2, m3]),
                        features: u32::from_le_bytes([f0, f1, f2, f3]),
                    }
                })
            }
            _ => None,
        };
        facts.ok_or_else(|| {
            // Java holds a card it should not have, or said nothing readable: let it go.
            self.release(false, false);
            CardError::Transport(TransportFault::Io)
        })
    }

    /// Lets the card go (module doc, step 4). A failure is logged: Java's own end (the tag out of
    /// the field, the USB connection closed) follows.
    fn release(&self, reset: bool, done: bool) {
        let mut flags = 0;
        if reset {
            flags |= RELEASE_RESET;
        }
        if done {
            flags |= RELEASE_RESET_DONE;
        }
        if let Err(error) = self
            .broker
            .request_card(Op::CardRelease, &[flags], 0, RELEASE_TIMEOUT)
        {
            logging::warn(
                "card",
                "card.release_failed",
                &[("error", Field::Word(io_word(error)))],
            );
        }
    }
}

/// What Java found.
#[derive(Clone, Copy)]
enum Facts {
    Nfc { max: u32 },
    Usb { max: u32, features: u32 },
}

impl CardSource for AndroidCards {
    fn each_card(&mut self, visit: &mut CardVisit<'_>) -> Result<(), CardError> {
        let facts = self.wait_for_card()?;
        let link = match facts {
            Facts::Nfc { max } => {
                if usize::try_from(max).unwrap_or(usize::MAX) < FRAME_MAX {
                    self.release(false, false);
                    return Err(CardError::Transport(TransportFault::NoReader));
                }
                Link::Nfc
            }
            Facts::Usb { max, features } => {
                let opened =
                    Ccid::new(BrokerBulk(self.broker), max, features).and_then(|mut ccid| {
                        ccid.open()?;
                        Ok(ccid)
                    });
                match opened {
                    Ok(ccid) => Link::Usb(ccid),
                    Err(error) => {
                        // The power-on may have begun: a reset is never wrong here.
                        self.release(true, false);
                        return Err(error);
                    }
                }
            }
        };
        let mut session = Session {
            broker: self.broker,
            stop: &self.stop,
            link,
            committed: false,
            ended: None,
            frames: 0,
        };
        let cipher = BrokerCipher {
            broker: self.broker,
        };
        let _ = visit(&mut session, &cipher);
        let (reset, done) = session.close();
        logging::info(
            "card",
            "card.session",
            &[
                ("frames", Field::Num(session.frames)),
                ("reset", Field::Word(if reset { "yes" } else { "no" })),
            ],
        );
        self.release(reset, done);
        Ok(())
    }
}

/// The transport under one session.
enum Link {
    Nfc,
    Usb(Ccid<BrokerBulk>),
}

/// One card session (module doc, step 3): the engine's [`CardTransport`].
struct Session<'s> {
    broker: &'static IoBroker,
    stop: &'s CardStop,
    link: Link,
    /// A reset-needing frame went out: never stopped from here on, and reset at the end.
    committed: bool,
    /// The error that ended the session: every later frame fails with it.
    ended: Option<CardError>,
    frames: u64,
}

impl Session<'_> {
    /// Ends the session: whether the card needs a reset, and whether Rust did it.
    fn close(&mut self) -> (bool, bool) {
        if !self.committed {
            return (false, false);
        }
        match &mut self.link {
            Link::Nfc => (true, false),
            Link::Usb(ccid) => match ccid.power_off() {
                Ok(()) => (true, true),
                Err(error) => {
                    logging::warn(
                        "card",
                        "card.power_off_failed",
                        &[("error", Field::Word(card_word(error)))],
                    );
                    (true, false)
                }
            },
        }
    }
}

impl CardTransport for Session<'_> {
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, CardError> {
        if let Some(error) = self.ended {
            return Err(error);
        }
        if command.len() > FRAME_MAX {
            return Err(CardError::TooLarge);
        }
        if !self.committed {
            if self.stop.stopped() {
                let error = CardError::Transport(TransportFault::NoCard);
                self.ended = Some(error);
                logging::info("card", "card.stopped", &[]);
                return Err(error);
            }
            // Marked before it is sent: a frame that fails half-way is reset too (spec/10 §5.1).
            self.committed = needs_reset(command);
        }
        self.frames = self.frames.saturating_add(1);
        let answer = match &mut self.link {
            Link::Nfc => self
                .broker
                .request_card(Op::CardNfc, command, RESPONSE_MAX, NFC_TIMEOUT)
                .map_err(|error| card_error(error, true))
                .and_then(|answer| {
                    if answer.len() < 2 {
                        Err(CardError::Malformed)
                    } else {
                        Ok(answer.to_vec())
                    }
                }),
            Link::Usb(ccid) => ccid.transmit(command),
        };
        if let Err(error) = answer {
            self.ended = Some(error);
        }
        answer
    }
}

/// [`Bulk`] over the broker (op 17).
struct BrokerBulk(&'static IoBroker);

impl Bulk for BrokerBulk {
    fn exchange(&mut self, out: &[u8], timeout: Duration) -> Result<Zeroizing<Vec<u8>>, CardError> {
        self.0
            .request_card(Op::CardUsb, out, MESSAGE_MAX, timeout)
            .map_err(|error| card_error(error, true))
    }
}

/// The PIV management-key cipher over the broker (op 19, module doc). Made only for a session's
/// visit.
struct BrokerCipher {
    broker: &'static IoBroker,
}

impl BrokerCipher {
    fn block(
        &self,
        direction: u8,
        algorithm: MgmtAlgorithm,
        key: &[u8],
        block: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CardError> {
        if key.len() != algorithm.key_len() || block.len() != algorithm.block_len() {
            return Err(CardError::Internal);
        }
        let mut body = Zeroizing::new(Vec::with_capacity(2 + key.len() + block.len()));
        body.push(algorithm.code());
        body.push(direction);
        body.extend_from_slice(key);
        body.extend_from_slice(block);
        let answer = self
            .broker
            .request_card(Op::CardCipher, &body, block.len(), CIPHER_TIMEOUT)
            .map_err(|_| CardError::Internal)?;
        if answer.len() == block.len() {
            Ok(answer)
        } else {
            Err(CardError::Internal)
        }
    }
}

impl MgmtCipher for BrokerCipher {
    fn encrypt_block(
        &self,
        algorithm: MgmtAlgorithm,
        key: &[u8],
        block: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CardError> {
        self.block(CIPHER_ENCRYPT, algorithm, key, block)
    }

    fn decrypt_block(
        &self,
        algorithm: MgmtAlgorithm,
        key: &[u8],
        block: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CardError> {
        self.block(CIPHER_DECRYPT, algorithm, key, block)
    }
}

/// A broker failure as a card error. `exchanging`: during a session (a card gone is
/// [`CardError::CardRemoved`]) rather than while waiting.
const fn card_error(error: IoError, exchanging: bool) -> CardError {
    match error {
        IoError::Status(status::CARD_GONE) if exchanging => CardError::CardRemoved,
        IoError::Status(status::CARD_GONE | status::CARD_DENIED) => {
            CardError::Transport(TransportFault::NoCard)
        }
        IoError::Status(status::CARD_BUSY) | IoError::Busy => {
            CardError::Transport(TransportFault::Busy)
        }
        IoError::Status(status::CARD_UNSUPPORTED) => CardError::Transport(TransportFault::NoReader),
        IoError::Poisoned => CardError::Internal,
        IoError::Timeout | IoError::Status(_) => CardError::Transport(TransportFault::Io),
    }
}

/// A broker failure's log word.
const fn io_word(error: IoError) -> &'static str {
    match error {
        IoError::Timeout => "timeout",
        IoError::Status(_) => "status",
        IoError::Busy => "busy",
        IoError::Poisoned => "poisoned",
    }
}

/// A card error's log word (never a value).
const fn card_word(error: CardError) -> &'static str {
    match error {
        CardError::CardRemoved => "removed",
        CardError::Malformed => "malformed",
        CardError::Transport(TransportFault::Busy) => "busy",
        CardError::Transport(TransportFault::NoCard) => "no_card",
        CardError::Transport(_) => "transport",
        _ => "other",
    }
}

#[cfg(test)]
mod tests;
