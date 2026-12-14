//! The `-DeviceTest` card loopback (2026-12-08 A6-3, spec/09 §2.6, spec/15 §10): the APDU
//! emulator `yubikey::mock::MockCard` behind a stand-in NFC tag or USB CCID reader, for Java's card
//! thread to talk to when it has no card (an emulator) and the wait asked for the loopback
//! (`crate::card_io::ALLOW_LOOPBACK`). Java's loopback ports (`CardLoop`, debuggable APKs only)
//! turn each platform call of the NFC and USB transports into one `Native.call` input
//! `[CARD_TAG, op, body…]` and read back `[status, body…]`; everything above them — the card
//! thread's queue, cancel and release rules, the frames of ops 15–18, Rust's `AndroidCards`, the
//! engine's card jobs — is the production path.
//!
//! Compiled only into the gate's tests and a `--cfg yw_device_test` build (never a release APK):
//! source check `the_card_loopback_is_device_test_only`. No real card, no secret but the mock's
//! public test PINs.
//!
//! The modes (one per `devtest.card` line, `crate::devtest`): `nfc [max]` (a tag, max transceive
//! length, default 261), `usb` (a Yubico CCID device), `reader` (another CCID reader), `never`
//! (no card comes: the wait is ended only by Rust's cancel), `none` (no transport: unsupported),
//! `denied` (the USB permission refused), `busy` (another app holds the interface); `gone <n>`
//! after a card mode makes the card leave after `n` frames (the tag out of the field, the USB cable
//! pulled).

use yw_core::secret::Zeroizing;
use yw_core::yubikey::enrol::EnrolError;
use yw_core::yubikey::mock::MockCard;
use yw_core::yubikey::plan::Curve;
use yw_core::yubikey::{CardError, CardTransport, TransportFault};
use yw_engine::yubikey::{
    CardJobError, CardSource, PinTarget, change_card_pin, single_card, verify_card_pin,
};

use crate::card_io::{KIND_NFC, KIND_USB, KIND_USB_READER, RELEASE_RESET, RELEASE_RESET_DONE};
use crate::io_request::{Op, status};

/// The first byte of a loopback input (distinct from the page tag and from `{`).
pub const CARD_TAG: u8 = 0xC7;
/// The status byte of a wait that has no card yet: Java asks again after a pause.
pub const PENDING: u8 = 0xFF;
/// The mock card's serial (a throwaway emulator card).
pub const SERIAL: u32 = 7_700_031;
/// The mock card's `OpenPGP` user PIN: a synthetic value, not the factory `123456`, which the
/// engine never sends (`yubikey::is_factory_secret`).
pub const PIN: &[u8] = b"24681357";
/// The PIN the probe's change sets (synthetic).
const NEW_PIN: &[u8] = b"13572468";
/// The stand-in reader's `dwMaxCCIDMessageLength` and `dwFeatures` (APDU-level exchange).
const USB_MAX: u32 = 3_072;
const USB_FEATURES: u32 = 0x0004_00BA;

/// How the loopback's card shows up (module doc).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// A tag with this max transceive length.
    Nfc(u32),
    /// A Yubico CCID device.
    Usb,
    /// Another CCID reader.
    Reader,
    /// No card comes.
    Never,
    /// No transport.
    Unsupported,
    /// The USB permission refused.
    Denied,
    /// Another app holds the interface.
    Busy,
}

impl Mode {
    /// The mode of one `devtest.card` line's words, and its `gone` count.
    #[must_use]
    pub fn parse(words: &[&str]) -> Option<(Self, Option<u64>)> {
        let (mode, rest) = match words {
            ["nfc", max, rest @ ..] if max.parse::<u32>().is_ok() => {
                (Self::Nfc(max.parse().ok()?), rest)
            }
            ["nfc", rest @ ..] => (Self::Nfc(261), rest),
            ["usb", rest @ ..] => (Self::Usb, rest),
            ["reader", rest @ ..] => (Self::Reader, rest),
            ["never"] => (Self::Never, &[][..]),
            ["none"] => (Self::Unsupported, &[][..]),
            ["denied"] => (Self::Denied, &[][..]),
            ["busy"] => (Self::Busy, &[][..]),
            _ => return None,
        };
        match rest {
            [] => Some((mode, None)),
            ["gone", frames] => Some((mode, Some(frames.parse().ok()?))),
            _ => None,
        }
    }

    /// The mode's log word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Nfc(_) => "nfc",
            Self::Usb => "usb",
            Self::Reader => "reader",
            Self::Never => "never",
            Self::Unsupported => "none",
            Self::Denied => "denied",
            Self::Busy => "busy",
        }
    }
}

/// What the loopback saw (counts and flags only).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    /// Wait inputs (a `never` wait counts each of Java's asks).
    pub waits: u64,
    /// NFC frames and USB bulk messages.
    pub frames: u64,
    /// The release flags, in order.
    pub releases: Vec<u8>,
    /// Card resets (a reset release, a USB power-off).
    pub resets: u64,
}

/// The loopback (module doc).
pub struct Loopback {
    mode: Mode,
    gone_after: Option<u64>,
    /// The card left: every later frame is `CARD_GONE` until the next wait.
    gone: bool,
    card: MockCard,
    powered: bool,
    seen: Seen,
}

impl core::fmt::Debug for Loopback {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Loopback")
            .field("mode", &self.mode)
            .field("seen", &self.seen)
            .finish_non_exhaustive()
    }
}

impl Loopback {
    /// A loopback of `mode` whose card leaves after `gone_after` frames.
    #[must_use]
    pub fn new(mode: Mode, gone_after: Option<u64>) -> Self {
        let mut card = MockCard::new(SERIAL);
        card.pw1 = PIN.to_vec();
        Self {
            mode,
            gone_after,
            gone: false,
            card,
            powered: true,
            seen: Seen::default(),
        }
    }

    /// What it saw.
    #[must_use]
    pub const fn seen(&self) -> &Seen {
        &self.seen
    }

    /// The answer `[status, body…]` to one input `[op, body…]` (the tag already taken off).
    pub fn answer(&mut self, input: &[u8]) -> Zeroizing<Vec<u8>> {
        let Some((&op, body)) = input.split_first() else {
            return reply(status::BAD_REQUEST, &[]);
        };
        if op == Op::CardWait.number() {
            self.wait()
        } else if op == Op::CardNfc.number() {
            self.frame(body, true)
        } else if op == Op::CardUsb.number() {
            self.frame(body, false)
        } else if op == Op::CardRelease.number() {
            let flags = body.first().copied().unwrap_or(0);
            self.seen.releases.push(flags);
            if flags & RELEASE_RESET != 0 && flags & RELEASE_RESET_DONE == 0 {
                self.reset();
            }
            reply(status::OK, &[])
        } else if op == Op::CardCipher.number() {
            Self::cipher(body)
        } else {
            reply(status::BAD_REQUEST, &[])
        }
    }

    /// The management cipher of a session on this card (2026-12-09 A6-4): `[algorithm,
    /// direction, key, block]` through the emulator's own toy cipher, which its PIV management-key
    /// check uses (Java routes a loopback session's cipher frames here, `CardLoop.Loop.cipher`).
    fn cipher(body: &[u8]) -> Zeroizing<Vec<u8>> {
        use yw_core::yubikey::mock::ToyCipher;
        use yw_core::yubikey::piv::{MgmtAlgorithm, MgmtCipher};

        let Some((&code, rest)) = body.split_first() else {
            return reply(status::BAD_REQUEST, &[]);
        };
        let Some((&direction, rest)) = rest.split_first() else {
            return reply(status::BAD_REQUEST, &[]);
        };
        let Some(algorithm) = MgmtAlgorithm::from_code(code) else {
            return reply(status::BAD_REQUEST, &[]);
        };
        if rest.len() != algorithm.key_len().saturating_add(algorithm.block_len()) {
            return reply(status::BAD_REQUEST, &[]);
        }
        let (key, block) = rest.split_at(algorithm.key_len());
        let result = match direction {
            crate::card_io::CIPHER_ENCRYPT => ToyCipher.encrypt_block(algorithm, key, block),
            crate::card_io::CIPHER_DECRYPT => ToyCipher.decrypt_block(algorithm, key, block),
            _ => return reply(status::BAD_REQUEST, &[]),
        };
        match result {
            Ok(block) => reply(status::OK, &block),
            Err(_) => reply(status::OTHER, &[]),
        }
    }

    fn wait(&mut self) -> Zeroizing<Vec<u8>> {
        self.seen.waits = self.seen.waits.saturating_add(1);
        self.gone = false;
        let usb = |kind: u8| {
            let mut facts = vec![kind];
            facts.extend_from_slice(&USB_MAX.to_le_bytes());
            facts.extend_from_slice(&USB_FEATURES.to_le_bytes());
            facts
        };
        match self.mode {
            Mode::Nfc(max) => {
                let mut facts = vec![KIND_NFC];
                facts.extend_from_slice(&max.to_le_bytes());
                reply(status::OK, &facts)
            }
            Mode::Usb => reply(status::OK, &usb(KIND_USB)),
            Mode::Reader => reply(status::OK, &usb(KIND_USB_READER)),
            Mode::Never => Zeroizing::new(vec![PENDING]),
            Mode::Unsupported => reply(status::CARD_UNSUPPORTED, &[]),
            Mode::Denied => reply(status::CARD_DENIED, &[]),
            Mode::Busy => reply(status::CARD_BUSY, &[]),
        }
    }

    fn frame(&mut self, body: &[u8], nfc: bool) -> Zeroizing<Vec<u8>> {
        let is_nfc = matches!(self.mode, Mode::Nfc(_));
        if nfc != is_nfc || !matches!(self.mode, Mode::Nfc(_) | Mode::Usb | Mode::Reader) {
            return reply(status::BAD_REQUEST, &[]);
        }
        if self.gone
            || self
                .gone_after
                .is_some_and(|after| self.seen.frames >= after)
        {
            if !self.gone {
                // The card left the field (or the cable was pulled): its state is gone.
                self.reset();
            }
            self.gone = true;
            return reply(status::CARD_GONE, &[]);
        }
        self.seen.frames = self.seen.frames.saturating_add(1);
        if nfc {
            return match self.card.transmit(body) {
                Ok(answer) => reply(status::OK, &answer),
                Err(_) => reply(status::OTHER, &[]),
            };
        }
        if body.is_empty() {
            // A re-read: this reader never sends a time extension, so nothing is pending.
            return reply(status::OTHER, &[]);
        }
        let message = self.ccid(body);
        reply(status::OK, &message)
    }

    /// One CCID command message's answer (one block, no time extension, no chaining).
    fn ccid(&mut self, out: &[u8]) -> Vec<u8> {
        let kind = out.first().copied().unwrap_or(0);
        let seq = out.get(6).copied().unwrap_or(0);
        let slot = |state: u8| vec![0x81, 0, 0, 0, 0, 0, seq, state, 0, 0];
        match kind {
            0x65 => slot(u8::from(!self.powered)),
            0x63 => {
                self.reset();
                self.powered = false;
                slot(1)
            }
            0x62 => {
                self.powered = true;
                block(seq, &[0x3B, 0x8C, 0x80, 0x01])
            }
            0x6F => {
                let data = out.get(10..).unwrap_or(&[]);
                match self.card.transmit(data) {
                    Ok(answer) => block(seq, &answer),
                    // A failed command: slot status "command failed", no data.
                    Err(_) => vec![0x80, 0, 0, 0, 0, 0, seq, 0x40, 0, 0],
                }
            }
            // Unknown message: "command not supported".
            _ => vec![0x81, 0, 0, 0, 0, 0, seq, 0x40, 0, 0],
        }
    }

    fn reset(&mut self) {
        self.card.warm_reset();
        self.seen.resets = self.seen.resets.saturating_add(1);
    }
}

/// The probe's three card jobs, in order (2026-12-08 A6-3): a read-only identification (SELECT,
/// serial), a PIN check (VERIFY with the mock's [`PIN`]: the session is reset at its end) and a
/// PIN change (a write: refused before any frame over a tag or another reader, done over a Yubico
/// device). Each is one wait and one session.
pub const PROBE_STEPS: [&str; 3] = ["identify", "verify", "change"];

/// Runs [`PROBE_STEPS`] on `cards`: each step's outcome word ([`job_word`]).
pub fn probe(cards: &mut dyn CardSource) -> [&'static str; 3] {
    let identify = match single_card(cards) {
        Ok(facts) if facts.serial == SERIAL => "ok",
        Ok(_) => "serial",
        Err(error) => job_word(error),
    };
    let verify =
        verify_card_pin(cards, SERIAL, Curve::Secp256k1, PIN).map_or_else(job_word, |()| "ok");
    let change = change_card_pin(cards, SERIAL, PinTarget::OpenPgpUser, (PIN, NEW_PIN), false)
        .map_or_else(job_word, |()| "ok");
    [identify, verify, change]
}

/// The S20/S21 card operations of A6-4 (2026-12-09, spec/15 §10, spec/09 §2.6) on one source,
/// in a wallet's order: identify, enrol (`OpenPGP` SIG for EVM, PIV 82 for Solana; the public
/// test seed "abandon … about"), the signatures of every chain family (the EVM digest of EVM and
/// `HyperCore`, the Solana message, the secp256k1 sighash of Bitcoin and Zcash), the record check,
/// "`YubiKey` 연결하기 (복구 단어 없이)" (scan, its record and the connect), a PIN change and back,
/// re-slotting (`OpenPGP` AUT for EVM account 1) and the reset of this wallet's slots. Each step
/// a log word (never a value); a step that needs an earlier one's record says `skipped`.
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "one scenario: every card operation of the wizard and the settings in order"
)]
pub fn flow(cards: &mut dyn CardSource) -> Vec<(&'static str, &'static str)> {
    use yw_core::bip32::path::AccountIndex;
    use yw_core::yubikey::connect::KeyUse;
    use yw_core::yubikey::manage::{ClearMethod, ClearPlan};
    use yw_core::yubikey::plan::{CardSlot, KeyRole, PgpKey, PivSlot, PlannedSlot};
    use yw_engine::yubikey::{
        EnrolSecrets, check_record, clear_card, connect_card_serial, enrol_card_serial,
        reslot_card, scan_single, sign_btc_sighash, sign_evm_digest, sign_sol_message,
    };

    let word = |result: Result<(), CardJobError>| result.map_or_else(job_word, |()| "ok");
    let mut steps = Vec::new();
    steps.push((
        "identify",
        match single_card(cards) {
            Ok(facts) if facts.serial == SERIAL => "ok",
            Ok(_) => "serial",
            Err(error) => job_word(error),
        },
    ));
    let phrase = format!("{} about", ["abandon"; 11].join(" "));
    let Some(seed) = yw_core::bip39::Mnemonic::parse(&phrase)
        .ok()
        .and_then(|mnemonic| {
            mnemonic
                .to_seed(&yw_core::password::Bip39Passphrase::empty())
                .ok()
        })
    else {
        steps.push(("enrol", "seed"));
        return steps;
    };
    let seed: [u8; 64] = *seed.expose();
    let evm = KeyRole::Evm {
        index: AccountIndex::ZERO,
        btc: None,
    };
    let sol = KeyRole::Sol {
        index: AccountIndex::ZERO,
    };
    let Ok(piv82) = PivSlot::new(0x82) else {
        steps.push(("enrol", "slot"));
        return steps;
    };
    let secrets = EnrolSecrets {
        admin_pin: b"12345678",
        management_key: &yw_core::yubikey::piv::DEFAULT_MANAGEMENT_KEY,
        piv_pin: b"",
        admin_last_try: false,
        piv_last_try: false,
        overwrite: false,
    };
    let enrolled = enrol_card_serial(
        cards,
        SERIAL,
        &seed,
        &[
            PlannedSlot::recommended(CardSlot::OpenPgp(PgpKey::Sig), evm),
            PlannedSlot::recommended(CardSlot::Piv(piv82), sol),
        ],
        &[],
        &secrets,
    );
    let Ok(enrolled) = enrolled else {
        steps.push(("enrol", enrolled.err().map_or("other", job_word)));
        return steps;
    };
    steps.push(("enrol", "ok"));
    let records = vec![enrolled.record];
    // 2026-12-14 (A7-13 review): the single signatures take the nonce record (spec/10 §6.6).
    let mut nonces = yw_core::yubikey::nonce::NonceRecord::default();
    steps.push((
        "sign_evm",
        word(
            sign_evm_digest(
                cards,
                &records,
                AccountIndex::ZERO,
                PIN,
                [5; 32],
                &mut nonces,
            )
            .map(drop),
        ),
    ));
    steps.push((
        "sign_sol",
        word(
            sign_sol_message(
                cards,
                &records,
                AccountIndex::ZERO,
                b"123456",
                &[7; 200],
                &mut nonces,
            )
            .map(drop),
        ),
    ));
    steps.push((
        "sign_btc_zec",
        word(sign_btc_sighash(cards, &records, evm, PIN, [6; 32], &mut nonces).map(drop)),
    ));
    steps.push((
        "check",
        match records.first().map(|record| check_record(cards, record)) {
            Some(Ok(results)) if results.iter().all(Result::is_ok) => "ok",
            Some(Ok(_)) => "mismatch",
            Some(Err(error)) => job_word(error),
            None => "skipped",
        },
    ));
    // "YubiKey 연결하기 (복구 단어 없이)": a wallet with no record reads the card's keys.
    let choices = [
        (CardSlot::OpenPgp(PgpKey::Sig), KeyUse::Evm),
        (CardSlot::Piv(piv82), KeyUse::Sol),
    ];
    steps.push((
        "connect",
        match scan_single(cards) {
            Ok(scan) => match yw_core::yubikey::connect::connect_record(&scan, &choices, &[]) {
                Ok(expected) => {
                    word(connect_card_serial(cards, SERIAL, &choices, &expected, &[]).map(drop))
                }
                Err(_) => "record",
            },
            Err(error) => job_word(error),
        },
    ));
    steps.push((
        "pin_change",
        word(change_card_pin(
            cards,
            SERIAL,
            PinTarget::OpenPgpUser,
            (PIN, NEW_PIN),
            false,
        )),
    ));
    steps.push((
        "pin_back",
        word(change_card_pin(
            cards,
            SERIAL,
            PinTarget::OpenPgpUser,
            (NEW_PIN, PIN),
            false,
        )),
    ));
    let Some(record) = records.first() else {
        return steps;
    };
    let reslotted = reslot_card(
        cards,
        &seed,
        record,
        &[PlannedSlot::recommended(
            CardSlot::OpenPgp(PgpKey::Aut),
            KeyRole::Evm {
                index: AccountIndex::new(1).unwrap_or(AccountIndex::ZERO),
                btc: None,
            },
        )],
        &[],
        (b"12345678", false),
    );
    let record = match reslotted {
        Ok(enrolled) => {
            steps.push(("reslot", "ok"));
            enrolled.record
        }
        Err(error) => {
            steps.push(("reslot", job_word(error)));
            record.clone()
        }
    };
    steps.push((
        "reset",
        word(
            clear_card(
                cards,
                &record,
                ClearPlan {
                    openpgp: Some(ClearMethod::OurSlots),
                    piv: Some(ClearMethod::OurSlots),
                },
                (b"12345678", false),
                (b"123456", false),
            )
            .map(drop),
        ),
    ));
    steps
}

/// A card job's failure as a log word (never a value).
#[must_use]
pub const fn job_word(error: CardJobError) -> &'static str {
    match error {
        CardJobError::NoCard | CardJobError::Card(CardError::Transport(TransportFault::NoCard)) => {
            "no_card"
        }
        CardJobError::Card(CardError::Transport(TransportFault::NoReader)) => "no_reader",
        CardJobError::Card(CardError::Transport(TransportFault::Busy)) => "busy",
        CardJobError::Card(CardError::NfcRefused)
        | CardJobError::Enrol(EnrolError::Card(CardError::NfcRefused)) => "nfc_refused",
        CardJobError::Card(CardError::CardRemoved) | CardJobError::Removed { .. } => "removed",
        CardJobError::Card(CardError::Transport(_)) => "transport",
        _ => "other",
    }
}

fn block(seq: u8, data: &[u8]) -> Vec<u8> {
    let mut message = vec![0x80];
    message.extend_from_slice(&u32::try_from(data.len()).unwrap_or(0).to_le_bytes());
    message.extend_from_slice(&[0, seq, 0, 0, 0]);
    message.extend_from_slice(data);
    message
}

fn reply(code: i32, body: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut answer = Zeroizing::new(Vec::with_capacity(1 + body.len()));
    answer.push(u8::try_from(code).unwrap_or(PENDING));
    answer.extend_from_slice(body);
    answer
}

/// The `[status, body…]` answer as Java reads it (tests).
#[cfg(test)]
fn split(answer: &[u8]) -> (u8, Vec<u8>) {
    let (first, rest) = answer
        .split_first()
        .map_or((PENDING, &[][..]), |(a, b)| (*a, b));
    (first, rest.to_vec())
}

#[cfg(test)]
mod tests;
