//! USB CCID, the smart-card class of a `YubiKey` plugged in by USB-C (2026-12-08 A6-1, spec/15
//! §10, spec/10 §5.1; USB CCID rev. 1.1). Platform-neutral (std only, no `unsafe`): Java moves the
//! bulk messages ([`Bulk`], `crate::card_io`'s broker op 17) and knows nothing of their content;
//! this module builds every bulk-OUT message and reads every bulk-IN answer.
//!
//! - Only an APDU-level reader is taken (`dwFeatures` short or short-and-extended APDU exchange):
//!   one `PC_to_RDR_XfrBlock` carries one whole short APDU frame (at most [`FRAME_MAX`] bytes), so
//!   a reader whose largest message ([`MESSAGE_MIN`]) cannot carry one is refused. Command
//!   chaining is therefore never needed; response chaining (`bChainParameter` 1, 3, 2, asked for
//!   with `wLevelParameter` `0x10`) is read.
//! - A time extension (`bStatus` command status 2, the card waits for a touch) is read again with
//!   no new message, until the exchange's own deadline ([`EXCHANGE_MAX`]) or [`MESSAGES_MAX`]
//!   answers: a reader that extends without end cannot hold the key worker past either. Every read
//!   is one [`Bulk::exchange`], so a [`Bulk`] that can be stopped (`crate::card_io`'s, before the
//!   commit line and during [`Ccid::open`], 2026-12-08 A6-1 review) ends the loop at its next read
//!   with its own error.
//! - Every answer is checked whole before any of it is used: its type, slot, sequence number,
//!   reserved status bits and exact length (`dwLength` equals the bytes after the header: a
//!   truncated or padded answer is [`CardError::Malformed`], never data), the chain order, and the
//!   whole response (at most [`RESPONSE_MAX`] bytes, at least the two status bytes).
//! - A failed command maps to the card's state: no card is [`CardError::CardRemoved`] during an
//!   exchange ([`TransportFault::NoCard`] at power-on), a busy slot is
//!   [`TransportFault::Busy`], anything else [`TransportFault::Io`].
//! - A frame is never sent twice: after any error the caller ends the session (`crate::card_io`).
//! - The reset of spec/10 §5.1 is [`Ccid::power_off`] (`PC_to_RDR_IccPowerOff`: the card loses
//!   power, every verified PIN and management-key authentication is gone); a session begins with a
//!   power cycle ([`Ccid::open`]), so nothing a former session left verified carries into it.
//!
//! Messages and answers are wiped on drop ([`Zeroizing`]): a VERIFY carries a PIN, an import a key.
#![deny(clippy::indexing_slicing)]

use core::fmt;
use std::time::{Duration, Instant};

use yw_core::secret::Zeroizing;
use yw_core::yubikey::{CardError, TransportFault};

/// The CCID message header: type, `dwLength`, `bSlot`, `bSeq` and three bytes of the message.
pub const HEADER: usize = 10;
/// The longest APDU frame the wallet sends (`ApduMode::Short`, spec/15 §10).
pub const FRAME_MAX: usize = 261;
/// The longest response to one short APDU: 256 data bytes and the two status bytes.
pub const RESPONSE_MAX: usize = 258;
/// The smallest `dwMaxCCIDMessageLength` taken: one whole frame in one message.
pub const MESSAGE_MIN: usize = HEADER + FRAME_MAX;
/// The most bytes of one bulk-IN answer read (a header and the longest response; a reader that
/// declares more is held to this).
pub const MESSAGE_MAX: usize = HEADER + RESPONSE_MAX;
/// The longest ATR (ISO 7816-3).
pub const ATR_MAX: usize = 33;
/// `dwFeatures`: the exchange level bits.
pub const LEVEL_MASK: u32 = 0x0007_0000;
/// `dwFeatures`: short APDU level exchange.
pub const LEVEL_SHORT: u32 = 0x0002_0000;
/// `dwFeatures`: short and extended APDU level exchange (a `YubiKey`).
pub const LEVEL_EXTENDED: u32 = 0x0004_0000;
/// The longest one exchange (a command and every answer to it) may take: the card's 15 s touch
/// wait with room for the reader (spec/10 §9.2).
pub const EXCHANGE_MAX: Duration = Duration::from_secs(30);
/// The most bulk-IN answers one command may take (time extensions and chain parts).
pub const MESSAGES_MAX: usize = 1_024;

const PC_ICC_POWER_ON: u8 = 0x62;
const PC_ICC_POWER_OFF: u8 = 0x63;
const PC_GET_SLOT_STATUS: u8 = 0x65;
const PC_XFR_BLOCK: u8 = 0x6F;
const RDR_DATA_BLOCK: u8 = 0x80;
const RDR_SLOT_STATUS: u8 = 0x81;
/// `bError` of a failed command: the slot is busy with another command.
const ERROR_SLOT_BUSY: u8 = 0xE0;
/// `wLevelParameter` asking for the next part of a chained response.
const LEVEL_NEXT_PART: u16 = 0x0010;

/// The USB bulk pipes of one CCID interface.
pub trait Bulk {
    /// Writes `out` to the bulk-OUT pipe (nothing when empty) and reads one bulk-IN message,
    /// waiting at most `timeout`.
    ///
    /// # Errors
    ///
    /// [`CardError::CardRemoved`] (unplugged), [`CardError::Transport`] (anything else).
    fn exchange(&mut self, out: &[u8], timeout: Duration) -> Result<Zeroizing<Vec<u8>>, CardError>;
}

/// The card's state in the slot (`bStatus` bits 0–1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Icc {
    /// Present and powered.
    Active,
    /// Present, not powered.
    Inactive,
    /// No card.
    Absent,
}

/// One checked answer.
struct Answer {
    icc: Icc,
    /// `bStatus` bits 6–7: 0 done, 1 failed, 2 time extension.
    command: u8,
    error: u8,
    /// `bChainParameter` (a data block) or `bClockStatus` (a slot status).
    param: u8,
    data: Zeroizing<Vec<u8>>,
}

/// One CCID slot over [`Bulk`] (module doc). `Debug` names no bytes.
pub struct Ccid<B> {
    bulk: B,
    seq: u8,
    /// The largest answer read: the reader's `dwMaxCCIDMessageLength`, at most [`MESSAGE_MAX`].
    message_max: usize,
}

impl<B> fmt::Debug for Ccid<B> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Ccid")
            .field("message_max", &self.message_max)
            .finish_non_exhaustive()
    }
}

impl<B: Bulk> Ccid<B> {
    /// A slot of a reader whose class descriptor says `max_message` (`dwMaxCCIDMessageLength`) and
    /// `features` (`dwFeatures`).
    ///
    /// # Errors
    ///
    /// [`TransportFault::NoReader`]: not an APDU-level reader, or its messages cannot carry one
    /// frame (module doc).
    pub fn new(bulk: B, max_message: u32, features: u32) -> Result<Self, CardError> {
        let level = features & LEVEL_MASK;
        let max = usize::try_from(max_message).unwrap_or(usize::MAX);
        if !(level == LEVEL_SHORT || level == LEVEL_EXTENDED) || max < MESSAGE_MIN {
            return Err(CardError::Transport(TransportFault::NoReader));
        }
        Ok(Self {
            bulk,
            seq: 0,
            message_max: max.min(MESSAGE_MAX),
        })
    }

    /// The bulk pipes (tests; since the 2026-12-08 A6-1 review also `crate::card_io`, which arms
    /// and disarms its stop there).
    pub const fn bulk(&mut self) -> &mut B {
        &mut self.bulk
    }

    /// Starts a session: powers a powered card off first, then on (module doc).
    ///
    /// # Errors
    ///
    /// [`TransportFault::NoCard`] for an empty slot, else as [`Self::power_on`].
    pub fn open(&mut self) -> Result<(), CardError> {
        match self.slot_status()? {
            Icc::Absent => return Err(CardError::Transport(TransportFault::NoCard)),
            Icc::Active => self.power_off()?,
            Icc::Inactive => {}
        }
        self.power_on()
    }

    /// `PC_to_RDR_GetSlotStatus`.
    ///
    /// # Errors
    ///
    /// A malformed answer, a failed command with a card present, the bulk pipes' error.
    pub fn slot_status(&mut self) -> Result<Icc, CardError> {
        let deadline = deadline_in(EXCHANGE_MAX)?;
        let (message, seq) = self.message(PC_GET_SLOT_STATUS, [0; 3], &[]);
        let answer = self.answer(&message, RDR_SLOT_STATUS, seq, deadline)?;
        match (answer.command, answer.icc) {
            (0, icc) | (1, icc @ Icc::Absent) => Ok(icc),
            _ => Err(failure(&answer, false)),
        }
    }

    /// `PC_to_RDR_IccPowerOn` (automatic voltage); the ATR is read and dropped.
    ///
    /// # Errors
    ///
    /// [`TransportFault::NoCard`], [`TransportFault::Busy`], [`TransportFault::Io`],
    /// [`CardError::Malformed`], the bulk pipes' error.
    pub fn power_on(&mut self) -> Result<(), CardError> {
        let deadline = deadline_in(EXCHANGE_MAX)?;
        let (message, seq) = self.message(PC_ICC_POWER_ON, [0; 3], &[]);
        let mut out: &[u8] = &message;
        for _ in 0..MESSAGES_MAX {
            let answer = self.answer(out, RDR_DATA_BLOCK, seq, deadline)?;
            out = &[];
            match answer.command {
                2 if answer.data.is_empty() => {}
                0 if answer.icc == Icc::Active
                    && answer.param == 0
                    && !answer.data.is_empty()
                    && answer.data.len() <= ATR_MAX =>
                {
                    return Ok(());
                }
                1 => return Err(failure(&answer, false)),
                _ => return Err(CardError::Malformed),
            }
        }
        Err(CardError::Transport(TransportFault::Io))
    }

    /// `PC_to_RDR_IccPowerOff`: the reset of spec/10 §5.1. A card already gone needs no reset.
    ///
    /// # Errors
    ///
    /// A malformed answer (or one that still says powered), a failed command with a card
    /// present, the bulk pipes' error.
    pub fn power_off(&mut self) -> Result<(), CardError> {
        let deadline = deadline_in(EXCHANGE_MAX)?;
        let (message, seq) = self.message(PC_ICC_POWER_OFF, [0; 3], &[]);
        let answer = self.answer(&message, RDR_SLOT_STATUS, seq, deadline)?;
        match (answer.command, answer.icc) {
            (0, Icc::Inactive | Icc::Absent) | (1, Icc::Absent) => Ok(()),
            (0, Icc::Active) => Err(CardError::Malformed),
            _ => Err(failure(&answer, false)),
        }
    }

    /// One APDU frame: `data ‖ SW1 SW2` (module doc).
    ///
    /// # Errors
    ///
    /// [`CardError::TooLarge`] for a frame over [`FRAME_MAX`] (nothing sent),
    /// [`CardError::CardRemoved`], [`CardError::Malformed`], [`CardError::Transport`].
    pub fn transmit(&mut self, frame: &[u8]) -> Result<Vec<u8>, CardError> {
        if frame.len() > FRAME_MAX {
            return Err(CardError::TooLarge);
        }
        let deadline = deadline_in(EXCHANGE_MAX)?;
        let (mut message, mut seq) = self.message(PC_XFR_BLOCK, [0; 3], frame);
        let mut response: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        let mut first = true;
        let mut fresh = true;
        for _ in 0..MESSAGES_MAX {
            let out: &[u8] = if fresh { &message } else { &[] };
            let answer = self.answer(out, RDR_DATA_BLOCK, seq, deadline)?;
            fresh = false;
            match answer.command {
                2 if answer.data.is_empty() => continue,
                0 if answer.icc == Icc::Active => {}
                1 => return Err(failure(&answer, true)),
                _ => return Err(CardError::Malformed),
            }
            // 0 whole, 1 first of several, 3 a middle part, 2 the last part.
            let done = match (first, answer.param) {
                (true, 0x00) | (false, 0x02) => true,
                (true, 0x01) | (false, 0x03) => false,
                _ => return Err(CardError::Malformed),
            };
            if response.len().saturating_add(answer.data.len()) > RESPONSE_MAX {
                return Err(CardError::Malformed);
            }
            response.extend_from_slice(&answer.data);
            if done {
                if response.len() < 2 {
                    return Err(CardError::Malformed);
                }
                return Ok(response.to_vec());
            }
            first = false;
            let next = LEVEL_NEXT_PART.to_le_bytes();
            (message, seq) = self.message(PC_XFR_BLOCK, [0, next[0], next[1]], &[]);
            fresh = true;
        }
        Err(CardError::Transport(TransportFault::Io))
    }

    /// A bulk-OUT message of type `kind` for slot 0 with the next sequence number.
    fn message(&mut self, kind: u8, specific: [u8; 3], data: &[u8]) -> (Zeroizing<Vec<u8>>, u8) {
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        let length = u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes();
        let mut message = Zeroizing::new(Vec::with_capacity(HEADER.saturating_add(data.len())));
        message.push(kind);
        message.extend_from_slice(&length);
        message.push(0);
        message.push(seq);
        message.extend_from_slice(&specific);
        message.extend_from_slice(data);
        (message, seq)
    }

    /// Sends `out` (nothing when empty) and reads and checks one answer.
    fn answer(
        &mut self,
        out: &[u8],
        kind: u8,
        seq: u8,
        deadline: Instant,
    ) -> Result<Answer, CardError> {
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or(CardError::Transport(TransportFault::Io))?;
        let message = self.bulk.exchange(out, left)?;
        parse(&message, kind, seq, self.message_max)
    }
}

/// The deadline `budget` from now.
fn deadline_in(budget: Duration) -> Result<Instant, CardError> {
    Instant::now()
        .checked_add(budget)
        .ok_or(CardError::Transport(TransportFault::Io))
}

/// What a failed command means (module doc).
const fn failure(answer: &Answer, exchanging: bool) -> CardError {
    match answer.icc {
        Icc::Absent if exchanging => CardError::CardRemoved,
        Icc::Absent => CardError::Transport(TransportFault::NoCard),
        _ if answer.error == ERROR_SLOT_BUSY => CardError::Transport(TransportFault::Busy),
        _ => CardError::Transport(TransportFault::Io),
    }
}

/// Checks one answer whole (module doc): type `kind`, slot 0, sequence `seq`, reserved status bits
/// clear, `dwLength` equal to the bytes after the header, at most `max` bytes in all, and no data
/// in a slot status.
fn parse(message: &[u8], kind: u8, seq: u8, max: usize) -> Result<Answer, CardError> {
    if message.len() > max {
        return Err(CardError::Malformed);
    }
    let (head, data) = message
        .split_at_checked(HEADER)
        .ok_or(CardError::Malformed)?;
    let [ty, l0, l1, l2, l3, slot, sequence, status, error, param] = head else {
        return Err(CardError::Malformed);
    };
    let length = u32::from_le_bytes([*l0, *l1, *l2, *l3]);
    if *ty != kind
        || usize::try_from(length).ok() != Some(data.len())
        || *slot != 0
        || *sequence != seq
        || status & 0x3C != 0
        || (kind == RDR_SLOT_STATUS && !data.is_empty())
    {
        return Err(CardError::Malformed);
    }
    let icc = match status & 0x03 {
        0 => Icc::Active,
        1 => Icc::Inactive,
        2 => Icc::Absent,
        _ => return Err(CardError::Malformed),
    };
    let command = status >> 6;
    if command == 3 {
        return Err(CardError::Malformed);
    }
    Ok(Answer {
        icc,
        command,
        error: *error,
        param: *param,
        data: Zeroizing::new(data.to_vec()),
    })
}

#[cfg(test)]
mod tests;
