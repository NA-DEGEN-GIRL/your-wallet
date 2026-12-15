//! `YubiKey` glue for the key worker (spec/10 §4, §7, §9.2): the [`CardSource`] that visits the
//! inserted cards (the emulator in tests), and the operations the worker runs on a card
//! (enrolment, digest signing, management). The Windows PC/SC transport and CNG cipher are
//! `card_pcsc` in yw-app (2026-11-17, spec/15 §11.4 S2; before, they were here).
//!
//! Every PIN, admin PIN and management key reaches these functions as a borrowed buffer that
//! the job owns and wipes when it finishes (no caching between operations, spec/10 §9.1).

use yw_core::bip32::path::AccountIndex;
use yw_core::lang::Lang;
use yw_core::yubikey::apdu::ApduMode;
use yw_core::yubikey::enrol::{EnrolAuth, EnrolError, Enrolled, enrol_card, identify};
use yw_core::yubikey::nonce::NonceRecord;
use yw_core::yubikey::piv::{ManagementState, MgmtCipher};
use yw_core::yubikey::plan::{Curve, KeyRole, PlannedSlot, slot_on_card};
use yw_core::yubikey::record::{HwKeyRecord, HwPublicKey};
use yw_core::yubikey::sign::{CardKey, sign_evm_checked};
use yw_core::yubikey::{CardError, CardLink, CardTransport, TransportFault};

/// The framing used with every reader: short APDUs with chaining work on USB and NFC alike
/// (spec/10 §5.1).
pub const MODE: ApduMode = ApduMode::Short;

/// The visitor of [`CardSource::each_card`]: a transport to one card and the management-key
/// cipher; returns `true` to stop.
pub type CardVisit<'a> = dyn FnMut(&mut dyn CardTransport, &dyn MgmtCipher) -> bool + 'a;

/// Visits the inserted cards.
pub trait CardSource: Send {
    /// Calls `visit` with each present card (one exclusive transaction each) until it returns
    /// `true`.
    ///
    /// # Errors
    ///
    /// Reader errors before any card was visited (no service, no reader).
    fn each_card(&mut self, visit: &mut CardVisit<'_>) -> Result<(), CardError>;

    /// Whether one [`Self::each_card`] is one card brought to the phone by a person (2026-12-08
    /// A6-2, spec/15 §10, spec/10 §9.2): Android's source, where a card signing job is one tap —
    /// the PIN check, the consume and every signature in one card session ([`card_job`]). The
    /// Windows PC/SC source and the emulator source visit the inserted cards and keep the PIN
    /// check and each signature a session of its own (`false`, unchanged).
    fn one_tap(&self) -> bool {
        false
    }
}

/// When a platform card source that waits for a person must stop (2026-12-08 A6-1, spec/15 §10,
/// spec/10 §9.2): Android's source waits for an NFC tap or a USB card inside the key worker's job,
/// and a lock must never wait behind that. It asks [`Self::stopped`] while it waits and before
/// every frame until the first frame that needs the card reset (`yubikey::needs_reset`: VERIFY,
/// management-key authentication, a signature, a write); past that frame it never stops (spec/10
/// §10: a card job past its PIN finishes). Stopped: a `Lock` or `Shutdown` waits in the key queue
/// ([`crate::events::KeyQueue::lock_waiting`]). The Windows PC/SC source never waits for a person and does not
/// read it. Since 2026-12-08 A6-2 also stopped: the wallet asked the running card signing job to
/// stop because its site's request ended (page gone, grant revoked;
/// [`crate::events::KeyQueue::stop_card`], spec/10 §9.2, spec/15 §18 114).
#[derive(Clone)]
pub struct CardStop {
    queue: std::sync::Arc<crate::events::KeyQueue>,
}

impl CardStop {
    /// The stop of the key worker that pops from `queue`.
    #[must_use]
    pub const fn new(queue: std::sync::Arc<crate::events::KeyQueue>) -> Self {
        Self { queue }
    }

    /// Whether the wait must end now.
    #[must_use]
    pub fn stopped(&self) -> bool {
        self.reason().is_some()
    }

    /// Why the wait must end (a log word, 2026-12-08 A6-2): `lock` (a lock or shutdown waits),
    /// `site` (the step's site request ended), or `None`.
    #[must_use]
    pub fn reason(&self) -> Option<&'static str> {
        if self.queue.lock_waiting() {
            Some("lock")
        } else if self.queue.card_stop_asked() {
            Some("site")
        } else {
            None
        }
    }
}

impl core::fmt::Debug for CardStop {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("CardStop")
            .field("stopped", &self.stopped())
            .finish()
    }
}

/// The NFC signing switch as the platform card source reads it (2026-12-09 A6-4, spec/15 §10,
/// §18 66, 116; Android only, `crate::services::Services::card_nfc`): the wallet keeps it equal
/// to "unlocked, and the sealed meta's `android_card_nfc` is on" (`Wallet::card_nfc_sync`), and
/// Android's source takes an NFC tag (or another USB card reader, which may be contactless) only
/// while it reads on at the start of a wait. Off by default and after every lock: a wait that
/// starts while it is off never asks Java for NFC. Shared between the wallet's thread and the key
/// worker's; one atomic flag, no secret.
#[derive(Clone, Default)]
pub struct NfcSwitch {
    on: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl NfcSwitch {
    /// A switch that is off.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether NFC may be used now.
    #[must_use]
    pub fn on(&self) -> bool {
        self.on.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Sets it (the wallet only).
    pub fn set(&self, on: bool) {
        self.on.store(on, std::sync::atomic::Ordering::Release);
    }
}

impl core::fmt::Debug for NfcSwitch {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("NfcSwitch")
            .field("on", &self.on())
            .finish()
    }
}

/// Why a card operation of the worker failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardJobError {
    /// No card answered (no reader, no card, or no card with the key).
    NoCard,
    /// Cards were present but none holds the key (`WrongCard`) — the most specific error seen.
    Card(CardError),
    /// Enrolment refused or failed.
    Enrol(EnrolError),
    /// The card left during a one-tap card job ([`card_job`], 2026-12-08 A6-2, spec/10 §9.2)
    /// before its approval was spent: `pin_sent` when the PIN's VERIFY had gone out (one try may
    /// be used — the card answers it only once the PIN is checked), else no try was used. The
    /// PIN is never sent again in that session; the person enters it again.
    Removed {
        /// The VERIFY was sent.
        pin_sent: bool,
    },
    /// A one-tap card job ([`card_job`], 2026-12-08 A6-2 review, spec/10 §9.1) found the PIN of
    /// card `serial` with one try left before its VERIFY: nothing was sent (only the read-only
    /// counter read) and the approval is unused. The one-tap shell reads no counter before the
    /// PIN is typed (that read would be a tap of its own), so the warning Windows shows before
    /// the entry comes here, and the PIN goes to that card only when it is submitted again
    /// (`last_try`).
    PinLastTry {
        /// The card whose PIN has one try left.
        serial: u32,
    },
    /// A one-tap card job ([`card_job`], 2026-12-09 android-a6 phase review, spec/10 §9.1) whose
    /// VERIFY card `serial` refused with one try left: shown as `WrongPin { retries: 1 }` ("one
    /// more mistake locks it"), and the approval is unused. The serial is the person's warning
    /// already given, so the next submit's job sends the PIN to that card (`last_try`) instead of
    /// holding it back once more ([`Self::PinLastTry`]). Before, the one-tap job answered
    /// `Card(WrongPin { retries: 1 })` with no serial, and the warned resubmit was held back
    /// and had to be submitted a third time.
    WrongPinLast {
        /// The card whose PIN has one try left after the refused VERIFY.
        serial: u32,
    },
    /// A card signature repeated the nonce (`r` / Ed25519 `R`) of an earlier signature of its key
    /// over another content, or the key was blocked for that before (2026-12-13 A7-13, spec/10
    /// §6.6, `yw_core::yubikey::nonce`): the signature was never used and every card signing job
    /// of that key is refused before the card is asked. Not retryable.
    NonceRepeated,
}

impl CardJobError {
    /// The card error inside, if any (logs).
    #[must_use]
    pub const fn card_error(self) -> Option<CardError> {
        match self {
            Self::Card(error)
            | Self::Enrol(EnrolError::Card(error) | EnrolError::Partial(error)) => Some(error),
            Self::Removed { .. } => Some(CardError::CardRemoved),
            Self::WrongPinLast { .. } => Some(CardError::WrongPin { retries: 1 }),
            Self::NoCard | Self::Enrol(_) | Self::PinLastTry { .. } | Self::NonceRepeated => None,
        }
    }

    /// Log fields for a failed card job: the error's variant name and status word (D28: no
    /// secrets).
    #[must_use]
    pub fn log_fields(self) -> [(&'static str, crate::logging::Field<'static>); 2] {
        let card = self.card_error();
        [
            (
                "error",
                crate::logging::Field::Word(card.map_or("no_card_error", CardError::log_name)),
            ),
            (
                "sw",
                crate::logging::Field::Num(
                    card.and_then(CardError::status_word).map_or(0, u64::from),
                ),
            ),
        ]
    }
}

/// Fixed texts of the card glue: PIN names, counters, blocked-PIN advice (spec/10 §9.1;
/// English spec/14). The W12 windows keep their own copies of the [`PinTarget`] texts
/// (`secret::text`; 2026-11-20, S4 P7a1: before yw-app `ui::secret_text`); tests compare them.
pub mod text {
    yw_core::texts! {
        NAME_OPENPGP_ADMIN = "OpenPGP 관리자 PIN" / "OpenPGP admin PIN";
        NAME_PIV_MANAGEMENT = "PIV 관리 키(PIN 보호)" / "PIV management key (PIN-protected)";
        TITLE_CHANGE_OPENPGP_PIN = "OpenPGP PIN 바꾸기" / "Change OpenPGP PIN";
        TITLE_CHANGE_ADMIN_PIN = "OpenPGP 관리자 PIN 바꾸기" / "Change OpenPGP admin PIN";
        TITLE_CHANGE_PIV_PIN = "PIV PIN 바꾸기" / "Change PIV PIN";
        TITLE_CHANGE_PIV_PUK = "PIV PUK 바꾸기" / "Change PIV PUK";
        RULE_OPENPGP_PIN = "영문·숫자·기호(ASCII) 6–127자입니다(공장 기본값 123456)."
            / "Letters, digits and symbols (ASCII), 6–127 characters (factory default 123456).";
        RULE_ADMIN_PIN = "영문·숫자·기호(ASCII) 8–127자입니다(공장 기본값 12345678)."
            / "Letters, digits and symbols (ASCII), 8–127 characters (factory default 12345678).";
        RULE_PIV_PIN = "영문·숫자·기호(ASCII) 6–8자입니다(공장 기본값 123456)."
            / "Letters, digits and symbols (ASCII), 6–8 characters (factory default 123456).";
        RULE_PIV_PUK = "영문·숫자·기호(ASCII) 6–8자입니다(공장 기본값 12345678)."
            / "Letters, digits and symbols (ASCII), 6–8 characters (factory default 12345678).";
        /// `{0}`: the secret's name.
        WRONG_LAST(1) = "{0}이 틀렸습니다. 남은 시도 1회 — 한 번 더 틀리면 잠깁니다."
            / "Wrong {0}. 1 try left — one more mistake locks it.";
        /// `{0}`: the secret's name, `{1}`: tries left.
        WRONG(2) = "{0}이 틀렸습니다. 남은 시도 {1}회." / "Wrong {0}. {1} tries left.";
        COUNTER_LOCKED(1) = "{0}: 잠김 — 남은 시도가 없습니다." / "{0}: locked — no tries left.";
        COUNTER_LAST(1) = "{0}: 남은 시도 1회 — 한 번 더 틀리면 잠깁니다."
            / "{0}: 1 try left — one more mistake locks it.";
        COUNTER(2) = "{0}: 남은 시도 {1}회" / "{0}: {1} tries left";
        BLOCKED_PW1 = "OpenPGP PIN이 잠겼습니다. 관리자 PIN으로 풀 수 있습니다(ykman openpgp access unblock-pin). 관리자 PIN도 모르면 설정 → YubiKey의 'YubiKey의 키 지우기…'에서 OpenPGP 애플릿 초기화 뒤 다시 등록하세요."
            / "The OpenPGP PIN is locked. You can unlock it with the admin PIN (ykman openpgp access unblock-pin). If you do not know the admin PIN either, reset the OpenPGP applet in Settings → YubiKey → 'Erase keys on the YubiKey…' and enrol again.";
        BLOCKED_PW3 = "OpenPGP 관리자 PIN이 잠겼습니다. 서명은 지금처럼 OpenPGP PIN으로 됩니다. 키 넣기·슬롯 구성 바꾸기·PIN 풀기만 막히며, 다시 쓰려면 OpenPGP 초기화(그 애플릿의 키가 지워짐)가 필요합니다."
            / "The OpenPGP admin PIN is locked. Signing still works with the OpenPGP PIN. Only importing keys, changing the slot layout and unlocking PINs are blocked; using them again needs an OpenPGP reset (which erases that applet's keys).";
        BLOCKED_PIV_PIN = "PIV PIN이 잠겼습니다. PUK로 풀 수 있습니다(ykman piv access unblock-pin)."
            / "The PIV PIN is locked. You can unlock it with the PUK (ykman piv access unblock-pin).";
        BLOCKED_PUK = "PIV PUK이 잠겼습니다. 이제 PIV PIN이 잠기면 PIV 초기화 말고는 방법이 없으니 PIV PIN을 잊지 마세요."
            / "The PIV PUK is locked. If the PIV PIN now locks, only a PIV reset is left, so do not forget the PIV PIN.";
        /// `{0}`: the backup cards (`#serial` or `name (#serial)`, 2026-11-15), `{1}`: its Korean
        /// particle (English omits it).
        BACKUP_SIGNS(2) = "백업 YubiKey {0}{1} 계속 서명할 수 있습니다."
            / "Backup YubiKey {0} can keep signing.";
        BLOCKED_PW3_ONLY_HERE = "OpenPGP 관리자 PIN이 잠겼습니다. 서명은 지금처럼 OpenPGP PIN으로 됩니다. 키 넣기·슬롯 구성 바꾸기·PIN 풀기만 막힙니다. 다시 쓰려면 OpenPGP 초기화(그 애플릿의 키가 지워짐)가 필요하지만, 이 카드의 키는 복구 단어가 없어 초기화하면 영구히 사라지니 초기화하지 마세요."
            / "The OpenPGP admin PIN is locked. Signing still works with the OpenPGP PIN. Only importing keys, changing the slot layout and unlocking PINs are blocked. Using them again needs an OpenPGP reset (which erases that applet's keys), but this card's keys have no recovery words and a reset would lose them for good, so do not reset.";
        BLOCKED_PW1_ONLY_HERE = "OpenPGP PIN이 잠겼습니다. 이 키는 복구 단어가 없어 초기화하면 영구히 사라집니다. 관리자 PIN으로 PIN을 푸는 방법(ykman openpgp access unblock-pin)만 쓰고 초기화하지 마세요."
            / "The OpenPGP PIN is locked. This key has no recovery words, so a reset would lose it for good. Only unlock the PIN with the admin PIN (ykman openpgp access unblock-pin); do not reset.";
        BLOCKED_PW1_WORDS = "OpenPGP PIN이 잠겼습니다. 관리자 PIN으로 풀 수 있습니다(ykman openpgp access unblock-pin). 관리자 PIN도 모르면 OpenPGP 초기화 뒤 같은 복구 단어로 다시 등록하세요."
            / "The OpenPGP PIN is locked. You can unlock it with the admin PIN (ykman openpgp access unblock-pin). If you do not know the admin PIN either, reset OpenPGP and enrol again with the same recovery words.";
        BLOCKED_PW1_PLAIN = "OpenPGP PIN이 잠겼습니다. 관리자 PIN으로 풀 수 있습니다(ykman openpgp access unblock-pin)."
            / "The OpenPGP PIN is locked. You can unlock it with the admin PIN (ykman openpgp access unblock-pin).";
        BLOCKED_PIV_ONLY_HERE = "PIV PIN이 잠겼습니다. 이 Solana 키는 복구 단어가 없어 PIV 초기화하면 영구히 사라집니다. PUK로 PIN을 푸는 방법(ykman piv access unblock-pin)만 쓰고 초기화하지 마세요."
            / "The PIV PIN is locked. This Solana key has no recovery words, so a PIV reset would lose it for good. Only unlock the PIN with the PUK (ykman piv access unblock-pin); do not reset.";
        BLOCKED_PIV_WORDS = "PIV PIN이 잠겼습니다. PUK로 풀 수 있습니다(ykman piv access unblock-pin). PUK도 잠기면 PIV 초기화(Solana 키 삭제) 뒤 같은 복구 단어로 다시 등록하세요."
            / "The PIV PIN is locked. You can unlock it with the PUK (ykman piv access unblock-pin). If the PUK is locked too, reset PIV (erases the Solana keys) and enrol again with the same recovery words.";
        BLOCKED_PUK_ONLY_HERE = "PIV PUK이 잠겼습니다. 이제 PIV PIN까지 잠기면 PIV 초기화(Solana 키 삭제)밖에 없고, 이 Solana 키는 복구 단어가 없어 그때 영구히 사라집니다. PIV PIN을 잊지 마세요."
            / "The PIV PUK is locked. If the PIV PIN now locks too, only a PIV reset (erases the Solana keys) is left, and this Solana key has no recovery words, so it would then be lost for good. Do not forget the PIV PIN.";
        /// A one-tap card job whose card left before the PIN was sent (2026-12-08 A6-2).
        TAP_LOST = "YubiKey가 PIN을 받기 전에 떨어졌습니다. PIN 시도는 쓰이지 않았습니다. PIN을 다시 입력하고 끝날 때까지 대고 있으세요."
            / "The YubiKey left before it got the PIN. No PIN try was used. Enter the PIN again and hold the key until it is done.";
        /// A one-tap card job whose card left after the PIN was sent (2026-12-08 A6-2).
        TAP_LOST_PIN = "YubiKey가 PIN을 확인하는 중에 떨어졌습니다. PIN 시도 1회가 쓰였을 수 있습니다. PIN을 다시 입력하고 끝날 때까지 대고 있으세요."
            / "The YubiKey left while checking the PIN. One PIN try may have been used. Enter the PIN again and hold the key until it is done.";
        /// A one-tap card job that found one PIN try left and sent nothing (2026-12-08 A6-2
        /// review, spec/10 §9.1).
        TAP_LAST_TRY = "이 YubiKey의 PIN은 남은 시도가 1회입니다 — 한 번 더 틀리면 PIN이 잠깁니다. PIN은 보내지 않았습니다. 맞는 PIN인지 확인하고 다시 입력하면 그때 보냅니다."
            / "This YubiKey's PIN has 1 try left — one more mistake locks the PIN. The PIN was not sent. Check it and enter it again; it is sent then.";
        /// A card signature that repeated its key's nonce, or a key blocked for that (2026-12-13
        /// A7-13, spec/10 §6.6).
        NONCE_REPEATED = "이 YubiKey 키가 서로 다른 내용에 같은 서명 난수(r)를 썼습니다. 이 서명을 내보내면 개인 키가 드러날 수 있어 내보내지 않았고, 이 키의 YubiKey 서명은 이제 막혔습니다. 복구 단어가 있으면 그 단어로 연 지갑에서 이 키의 자산을 새 주소로 옮기세요."
            / "This YubiKey key used the same signature nonce (r) for two different contents. Releasing this signature could reveal the private key, so it was not released, and YubiKey signing with this key is now blocked. If you have its recovery words, move this key's funds to a new address from a wallet opened with them.";
        /// Y01's cause line per card (2026-12-13 A7-13, spec/10 §10): `{0}` the serial, `{1}` the
        /// firmware.
        EUCLEAK_CARD(2) = "YubiKey #{0} 펌웨어 {1}" / "YubiKey #{0} firmware {1}";
        BLOCKED_PUK_RESET = "PIV PUK이 잠겼습니다. 이제 PIV PIN이 잠기면 PIV 초기화(Solana 키 삭제) 말고는 방법이 없으니 PIV PIN을 잊지 마세요."
            / "The PIV PUK is locked. If the PIV PIN now locks, only a PIV reset (erases the Solana keys) is left, so do not forget the PIV PIN.";
    }
}

impl CardJobError {
    /// The user-facing text in `lang`; `Display` is the Korean text.
    #[must_use]
    pub fn text_in(self, lang: Lang) -> String {
        match self {
            Self::NoCard => CardError::Transport(TransportFault::NoCard).text_in(lang),
            Self::Card(error) => error.text_in(lang),
            Self::Enrol(error) => error.text_in(lang),
            Self::Removed { pin_sent: false } => text::TAP_LOST.get(lang).to_owned(),
            Self::Removed { pin_sent: true } => text::TAP_LOST_PIN.get(lang).to_owned(),
            Self::PinLastTry { .. } => text::TAP_LAST_TRY.get(lang).to_owned(),
            Self::WrongPinLast { .. } => CardError::WrongPin { retries: 1 }.text_in(lang),
            Self::NonceRepeated => text::NONCE_REPEATED.get(lang).to_owned(),
        }
    }
}

impl core::fmt::Display for CardJobError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(&self.text_in(Lang::Ko))
    }
}

/// The cards [`CardSource::each_card`] visited without finding the one wanted: whether a card
/// answered with another serial, and the most specific identification failure (a missing
/// applet — another kind of smart card — counts only when nothing else answered). Reported when
/// no card matched, instead of calling every failure "another card" (spec/10 §7.3).
#[derive(Clone, Copy, Debug, Default)]
struct Unmatched {
    other: bool,
    failure: Option<CardError>,
}

impl Unmatched {
    /// A card that could not be identified.
    fn failed(&mut self, error: EnrolError) {
        let error = match error {
            EnrolError::Card(error) | EnrolError::Partial(error) => error,
            EnrolError::SerialMismatch => CardError::MultipleCards,
            EnrolError::Plan(_) | EnrolError::Key(_) => CardError::Internal,
        };
        if self.failure.is_none() || self.failure == Some(CardError::AppletMissing) {
            self.failure = Some(error);
        }
    }

    /// The error when no card matched.
    fn error(self) -> CardJobError {
        match self.failure {
            Some(error) if error != CardError::AppletMissing || !self.other => {
                CardJobError::Card(error)
            }
            _ if self.other => CardJobError::Card(CardError::WrongCard),
            _ => CardJobError::NoCard,
        }
    }
}

/// Runs `operation` once on the first inserted card that holds the key of `role` (found by the
/// serial the card reports and the vault slot map), with that card's [`CardKey`] (recorded
/// public key). Cards that do not hold the key are skipped; when only such cards answered the
/// error is [`CardError::WrongCard`] (or why a card could not be identified, [`Unmatched`]).
fn on_card<T>(
    source: &mut dyn CardSource,
    records: &[HwKeyRecord],
    role: KeyRole,
    operation: &mut dyn FnMut(&mut dyn CardTransport, &CardKey) -> Result<T, CardError>,
) -> Result<T, CardJobError> {
    let (pgp, piv) = match role.curve() {
        Curve::Secp256k1 => (true, false),
        Curve::Ed25519 => (false, true),
    };
    let mut result: Option<Result<T, CardError>> = None;
    let mut unmatched = Unmatched::default();
    source
        .each_card(&mut |transport, _| {
            let serial = match identify(transport, MODE, pgp, piv) {
                Ok((serial, _)) => serial,
                Err(error) => {
                    unmatched.failed(error);
                    return false;
                }
            };
            let Some(holder) = slot_on_card(records, role, serial) else {
                unmatched.other = true;
                return false;
            };
            let Some(public) = records
                .iter()
                .find(|record| record.serial == serial)
                .and_then(|record| record.slots.iter().find(|slot| slot.slot == holder.slot))
                .map(|slot| slot.public)
            else {
                return false;
            };
            let key = CardKey {
                serial,
                slot: holder.slot,
                public,
            };
            result = Some(operation(transport, &key));
            true
        })
        .map_err(CardJobError::Card)?;
    match result {
        Some(outcome) => outcome.map_err(CardJobError::Card),
        None => Err(unmatched.error()),
    }
}

/// The PIN check before an approved operation is spent (spec/10 §9.2,
/// `yubikey::sign::check_pin`: serial, recorded key, one VERIFY; no write, no touch). A wrong
/// PIN, another card or no card is reported while the approval is still unused, so the app can
/// ask for the PIN again.
///
/// # Errors
///
/// [`CardJobError::NoCard`], [`CardJobError::Card`].
pub fn check_pin(
    source: &mut dyn CardSource,
    records: &[HwKeyRecord],
    role: KeyRole,
    pin: &[u8],
) -> Result<(), CardJobError> {
    on_card(source, records, role, &mut |transport, key| {
        yw_core::yubikey::sign::check_pin(transport, MODE, key, pin)
    })
}

/// Signs `digest` with `YubiKey` EVM account `index` on the first inserted card that holds it
/// (`yubikey::sign::sign_evm`: serial and public key checked before the PIN is sent, low-s,
/// recovery id against the recorded key). Since 2026-12-14 (A7-13 review, spec/10 §6.6) checked
/// against `nonces` like every card signature ([`CardSigner::Sessions`]): a blocked key sends no
/// frame and a repeated nonce is never returned.
///
/// # Errors
///
/// [`CardJobError::NoCard`], [`CardJobError::Card`] (PIN, touch, wrong card, bad signature),
/// [`CardJobError::NonceRepeated`].
pub fn sign_evm_digest(
    source: &mut dyn CardSource,
    records: &[HwKeyRecord],
    index: AccountIndex,
    pin: &[u8],
    digest: [u8; 32],
    nonces: &mut NonceRecord,
) -> Result<(u8, [u8; 64]), CardJobError> {
    let role = KeyRole::Evm { index, btc: None };
    refuse_blocked(records, role, nonces)?;
    CardSigner::Sessions {
        source,
        records,
        role,
        pin,
        nonces,
    }
    .evm(digest)
}

/// Signs the Solana `message` bytes with `YubiKey` Solana account `index` (PIV Ed25519,
/// `yubikey::sign::sign_sol`: serial and slot key checked first, `verify_strict` against the
/// recorded key); checked against `nonces` like [`sign_evm_digest`] (2026-12-14).
///
/// # Errors
///
/// [`CardJobError::NoCard`], [`CardJobError::Card`], [`CardJobError::NonceRepeated`].
pub fn sign_sol_message(
    source: &mut dyn CardSource,
    records: &[HwKeyRecord],
    index: AccountIndex,
    pin: &[u8],
    message: &[u8],
    nonces: &mut NonceRecord,
) -> Result<[u8; 64], CardJobError> {
    let role = KeyRole::Sol { index };
    refuse_blocked(records, role, nonces)?;
    CardSigner::Sessions {
        source,
        records,
        role,
        pin,
        nonces,
    }
    .sol(message)
}

/// Signs one Bitcoin sighash with the `YubiKey` key of `role` (`yubikey::sign::sign_btc`: DER,
/// low-s, verified against the recorded key); checked against `nonces` like
/// [`sign_evm_digest`] (2026-12-14).
///
/// # Errors
///
/// [`CardJobError::NoCard`], [`CardJobError::Card`], [`CardJobError::NonceRepeated`].
pub fn sign_btc_sighash(
    source: &mut dyn CardSource,
    records: &[HwKeyRecord],
    role: KeyRole,
    pin: &[u8],
    sighash: [u8; 32],
    nonces: &mut NonceRecord,
) -> Result<Vec<u8>, CardJobError> {
    refuse_blocked(records, role, nonces)?;
    CardSigner::Sessions {
        source,
        records,
        role,
        pin,
        nonces,
    }
    .btc(sighash)
}

/// A key blocked for a repeated nonce is refused before the card is asked (no frame, no PIN;
/// 2026-12-13 A7-13, spec/10 §6.6): [`card_job`] and the single signatures above.
fn refuse_blocked(
    records: &[HwKeyRecord],
    role: KeyRole,
    nonces: &NonceRecord,
) -> Result<(), CardJobError> {
    if role_publics(records, role)
        .iter()
        .any(|public| nonces.blocked(public))
    {
        crate::logging::warn("key", "card.nonce_blocked", &[]);
        return Err(CardJobError::NonceRepeated);
    }
    Ok(())
}

/// Where the signatures of one card signing job go ([`card_job`], 2026-12-08 A6-2, spec/10 §9.2).
pub enum CardSigner<'a> {
    /// Windows and the emulator source (unchanged): each signature is a card session of its own
    /// on the first inserted card holding the key (serial, recorded key, VERIFY, signature).
    Sessions {
        /// The cards.
        source: &'a mut dyn CardSource,
        /// The enrolled cards.
        records: &'a [HwKeyRecord],
        /// The key.
        role: KeyRole,
        /// The PIN the job checked.
        pin: &'a [u8],
        /// The nonce record every signature is checked against (2026-12-13 A7-13).
        nonces: &'a mut NonceRecord,
    },
    /// One tap (Android): the session the PIN was just checked in. Each signature selects the
    /// applet, checks serial and key and verifies the same PIN again (`OpenPGP` PW1 may hold
    /// for one signature only), all in that session.
    Session {
        /// The card's transport.
        transport: &'a mut dyn CardTransport,
        /// The key on it.
        key: CardKey,
        /// The PIN the job checked.
        pin: &'a [u8],
        /// The nonce record every signature is checked against (2026-12-13 A7-13).
        nonces: &'a mut NonceRecord,
    },
}

/// Checks a card signature's nonce against the record (2026-12-13 A7-13, spec/10 §6.6) and passes
/// `value` on only when it is not a repeat: `r` is the ECDSA `r` (or the Ed25519 `R`), `None` when
/// it could not be read (refused like a bad signature). A repeat blocks the key and is logged with
/// no value.
fn nonce_checked<T>(
    nonces: &mut NonceRecord,
    public: &HwPublicKey,
    r: Option<[u8; 32]>,
    digest: &[u8; 32],
    value: T,
) -> Result<T, CardJobError> {
    let r = r.ok_or(CardJobError::Card(CardError::BadSignature))?;
    if nonces.check(public, &r, digest).is_err() {
        crate::logging::warn("key", "card.nonce_repeated", &[]);
        return Err(CardJobError::NonceRepeated);
    }
    Ok(value)
}

/// The `R` of an Ed25519 signature and the SHA-256 of its message (the nonce record's digest).
fn ed25519_nonce(signature: &[u8; 64], message: &[u8]) -> (Option<[u8; 32]>, [u8; 32]) {
    (
        signature.get(..32).and_then(|r| r.try_into().ok()),
        yw_core::codec::sha256(message),
    )
}

/// The public keys of `role` on the enrolled cards (every card holding it: backups hold the same
/// key), for the nonce record's blocked check before a card is asked (2026-12-13 A7-13).
fn role_publics(records: &[HwKeyRecord], role: KeyRole) -> Vec<HwPublicKey> {
    records
        .iter()
        .filter_map(|record| {
            let holder = slot_on_card(records, role, record.serial)?;
            record
                .slots
                .iter()
                .find(|slot| slot.slot == holder.slot)
                .map(|slot| slot.public)
        })
        .collect()
}

impl core::fmt::Debug for CardSigner<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(match self {
            Self::Sessions { .. } => "CardSigner::Sessions",
            Self::Session { .. } => "CardSigner::Session",
        })
    }
}

impl CardSigner<'_> {
    /// An EVM signature of `digest` ([`sign_evm_digest`]'s checks).
    ///
    /// # Errors
    ///
    /// [`CardJobError::NoCard`], [`CardJobError::Card`].
    pub fn evm(&mut self, digest: [u8; 32]) -> Result<(u8, [u8; 64]), CardJobError> {
        let (signed, public, nonces) = match self {
            Self::Sessions {
                source,
                records,
                role,
                pin,
                nonces,
            } => {
                let (signed, public) = on_card(*source, records, *role, &mut |transport, key| {
                    sign_evm_checked(transport, MODE, key, pin, digest).map(|out| (out, key.public))
                })?;
                (signed, public, nonces)
            }
            Self::Session {
                transport,
                key,
                pin,
                nonces,
            } => (
                sign_evm_checked(*transport, MODE, key, pin, digest).map_err(CardJobError::Card)?,
                key.public,
                nonces,
            ),
        };
        let r = signed.1.get(..32).and_then(|r| r.try_into().ok());
        nonce_checked(nonces, &public, r, &digest, signed)
    }

    /// A Solana signature of `message` ([`sign_sol_message`]'s checks).
    ///
    /// # Errors
    ///
    /// [`CardJobError::NoCard`], [`CardJobError::Card`].
    pub fn sol(&mut self, message: &[u8]) -> Result<[u8; 64], CardJobError> {
        let (signature, public, nonces) = match self {
            Self::Sessions {
                source,
                records,
                role,
                pin,
                nonces,
            } => {
                let (signature, public) =
                    on_card(*source, records, *role, &mut |transport, key| {
                        yw_core::yubikey::sign::sign_sol(transport, MODE, key, pin, message)
                            .map(|out| (out, key.public))
                    })?;
                (signature, public, nonces)
            }
            Self::Session {
                transport,
                key,
                pin,
                nonces,
            } => (
                yw_core::yubikey::sign::sign_sol(*transport, MODE, key, pin, message)
                    .map_err(CardJobError::Card)?,
                key.public,
                nonces,
            ),
        };
        let (r, digest) = ed25519_nonce(&signature, message);
        nonce_checked(nonces, &public, r, &digest, signature)
    }

    /// A Bitcoin (or Zcash transparent) signature of `sighash` ([`sign_btc_sighash`]'s checks).
    ///
    /// # Errors
    ///
    /// [`CardJobError::NoCard`], [`CardJobError::Card`].
    pub fn btc(&mut self, sighash: [u8; 32]) -> Result<Vec<u8>, CardJobError> {
        let (der, public, nonces) = match self {
            Self::Sessions {
                source,
                records,
                role,
                pin,
                nonces,
            } => {
                let (der, public) = on_card(*source, records, *role, &mut |transport, key| {
                    yw_core::yubikey::sign::sign_btc_checked(transport, MODE, key, pin, sighash)
                        .map(|out| (out, key.public))
                })?;
                (der, public, nonces)
            }
            Self::Session {
                transport,
                key,
                pin,
                nonces,
            } => (
                yw_core::yubikey::sign::sign_btc_checked(*transport, MODE, key, pin, sighash)
                    .map_err(CardJobError::Card)?,
                key.public,
                nonces,
            ),
        };
        let r = yw_core::yubikey::sig::der_r(&der);
        nonce_checked(nonces, &public, r, &sighash, der)
    }
}

/// A transport that notes whether a VERIFY (INS `20`) went out ([`card_job`]).
struct PinWatch<'t> {
    inner: &'t mut dyn CardTransport,
    sent: bool,
}

impl CardTransport for PinWatch<'_> {
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, CardError> {
        if command.get(1) == Some(&0x20) {
            self.sent = true;
        }
        self.inner.transmit(command)
    }

    fn link(&self) -> CardLink {
        self.inner.link()
    }
}

/// A card signing job (spec/10 §9.2; 2026-12-08 A6-2, spec/15 §10): the PIN check, then `job`
/// with the [`CardSigner`] its signatures go to. `job` runs at most once, only after the PIN was
/// checked; it consumes the approval and makes and reports every signature. `Err` means `job`
/// did not run: the approval is still unused.
///
/// - A source that visits inserted cards (Windows, the emulator source; unchanged): the PIN check
///   is a card session of its own ([`check_pin`]), and each signature another
///   ([`CardSigner::Sessions`]).
/// - A one-tap source ([`CardSource::one_tap`], Android): one card session for everything —
///   SELECT, serial, recorded key, VERIFY, then `job` with [`CardSigner::Session`] on the same
///   card. VERIFY is the first frame that changes the card's state and goes out as late as it
///   can; a card that leaves before it is [`CardJobError::Removed`] `{ pin_sent: false }` (no
///   try used), during it `{ pin_sent: true }` — any transport failure once the VERIFY went out
///   counts as the card leaving (2026-12-08 A6-2 review: before, only `CardRemoved` did, and a
///   tag lost in a VERIFY exchange that timed out said only "I/O error", not that a try may be
///   used). The PIN is never sent again after a transport error: the session ends with it
///   (yw-android `card_io`); a successful check is followed by one VERIFY per signature, with the
///   same PIN ([`CardSigner::Session`]). A card that leaves after the check is the signing step's
///   own failure (the approval is spent and the failure reported, as for a card pulled during a
///   Windows signature).
/// - The last try (one-tap only, 2026-12-08 A6-2 review, spec/10 §9.1): the one-tap shell reads no
///   counter before the PIN is typed, so right before the VERIFY the job reads the PIN's tries
///   left (read-only: `OpenPGP` `6E`/`C4`, PIV GET METADATA `80`, no reset needed). With one try
///   left on a card other than `last_try` nothing more is sent: [`CardJobError::PinLastTry`]
///   (the approval unused, W11 shows the warning) — the VERIFY goes to that card only when the
///   person submits the PIN again (`last_try` = its serial). Windows reads the counters when W11
///   opens and ignores `last_try` (unchanged). (2026-12-09 android-a6 phase review) A VERIFY that
///   card refused with one try left is [`CardJobError::WrongPinLast`] with its serial: W11 has
///   then warned already, and the wallet confirms that card for the next submit.
///
/// # Errors
///
/// [`CardJobError::NoCard`], [`CardJobError::Card`] (PIN, wrong card), [`CardJobError::Removed`],
/// [`CardJobError::PinLastTry`], [`CardJobError::WrongPinLast`].
pub fn card_job<T>(
    source: &mut dyn CardSource,
    records: &[HwKeyRecord],
    role: KeyRole,
    (pin, last_try): (&[u8], Option<u32>),
    nonces: &mut NonceRecord,
    job: &mut dyn FnMut(&mut CardSigner<'_>) -> T,
) -> Result<T, CardJobError> {
    // 2026-12-13 (A7-13, spec/10 §6.6): a key blocked for a repeated nonce is refused before the
    // card is asked (no frame, no PIN), on every source.
    refuse_blocked(records, role, nonces)?;
    if !source.one_tap() {
        check_pin(source, records, role, pin)?;
        return Ok(job(&mut CardSigner::Sessions {
            source,
            records,
            role,
            pin,
            nonces,
        }));
    }
    let mut output = None;
    let mut pin_sent = false;
    let mut held_back = None;
    let mut wrong_last = None;
    let visited = on_card(source, records, role, &mut |transport, key| {
        let mut watch = PinWatch {
            inner: transport,
            sent: false,
        };
        if last_try != Some(key.serial) && pin_tries_left(&mut watch, role)? == Some(1) {
            held_back = Some(key.serial);
            return Ok(());
        }
        let checked = yw_core::yubikey::sign::check_pin(&mut watch, MODE, key, pin);
        pin_sent = watch.sent;
        // 2026-12-09 android-a6 phase review: the card that refused the PIN with one try left
        // (`CardJobError::WrongPinLast`).
        if matches!(checked, Err(CardError::WrongPin { retries: 1 })) {
            wrong_last = Some(key.serial);
        }
        checked?;
        output = Some(job(&mut CardSigner::Session {
            transport,
            key: *key,
            pin,
            nonces: &mut *nonces,
        }));
        Ok(())
    });
    // The job's outcome counts even when the source failed after the visit (letting the card go).
    if let Some(output) = output {
        return Ok(output);
    }
    if let Some(serial) = held_back {
        return Err(CardJobError::PinLastTry { serial });
    }
    if let (Err(CardJobError::Card(CardError::WrongPin { retries: 1 })), Some(serial)) =
        (visited, wrong_last)
    {
        return Err(CardJobError::WrongPinLast { serial });
    }
    match visited {
        Err(CardJobError::Card(CardError::CardRemoved)) => Err(CardJobError::Removed { pin_sent }),
        Err(CardJobError::Card(CardError::Transport(_))) if pin_sent => {
            Err(CardJobError::Removed { pin_sent })
        }
        Err(error) => Err(error),
        Ok(()) => Err(CardJobError::Card(CardError::Internal)),
    }
}

/// The tries left of the PIN that signs for `role` ([`card_job`]'s last-try read, 2026-12-08 A6-2
/// review): `OpenPGP` PW1 from the application data, the PIV PIN from GET METADATA `80` — both
/// read-only, no try spent. `None` when the card does not say (a PIV firmware before 5.3 has no
/// metadata: as on Windows, where the counter line is then missing too).
///
/// # Errors
///
/// A transport failure or a card that left ([`CardError::CardRemoved`]): nothing more is sent.
fn pin_tries_left(
    transport: &mut dyn CardTransport,
    role: KeyRole,
) -> Result<Option<u8>, CardError> {
    let read = match role.curve() {
        Curve::Secp256k1 => yw_core::yubikey::openpgp::OpenPgp::open(transport, MODE)
            .map(|session| session.app.retries.first().copied()),
        Curve::Ed25519 => yw_core::yubikey::piv::Piv::open(transport, MODE)
            .and_then(|mut session| session.pin_metadata())
            .map(|(_, retries)| Some(retries)),
    };
    match read {
        Ok(left) => Ok(left),
        Err(error @ (CardError::CardRemoved | CardError::Transport(_))) => Err(error),
        Err(_) => Ok(None),
    }
}

/// How a card is shown to the user (spec/10 §8, 2026-11-15): `name (#serial)` when the user named
/// it (meta `hw_card_names`), else `#serial` — the serial printed on the device always stays next
/// to the name. Display only (app chrome, never a digested display field).
#[must_use]
pub fn card_label(names: &[(u32, String)], serial: u32) -> String {
    names
        .iter()
        .find(|(known, _)| *known == serial)
        .map_or_else(
            || format!("#{serial}"),
            |(_, name)| format!("{name} (#{serial})"),
        )
}

/// A card in a short place (2026-11-15, the account drop-down's `YubiKey: 메인·백업`): its name
/// alone, `#serial` when unnamed. Everywhere else the serial stays next to the name
/// ([`card_label`]).
#[must_use]
pub fn card_short_label(names: &[(u32, String)], serial: u32) -> String {
    names
        .iter()
        .find(|(known, _)| *known == serial)
        .map_or_else(|| format!("#{serial}"), |(_, name)| name.clone())
}

/// [`card_label`] of each of `serials`, joined with `separator`.
#[must_use]
pub fn card_labels(names: &[(u32, String)], serials: &[u32], separator: &str) -> String {
    serials
        .iter()
        .map(|serial| card_label(names, *serial))
        .collect::<Vec<_>>()
        .join(separator)
}

/// The serials of the enrolled cards holding the key of `role`, in record order (the PIN
/// window lists them).
#[must_use]
pub fn holders(records: &[HwKeyRecord], role: KeyRole) -> Vec<u32> {
    let identity = role.key_identity();
    records
        .iter()
        .filter(|record| {
            record
                .slots
                .iter()
                .any(|slot| slot.role.key_identity() == identity)
        })
        .map(|record| record.serial)
        .collect()
}

/// The PIN length bounds of the applet holding a key of `role` (spec/10 §9.1): `OpenPGP` PW1
/// 6–127, PIV PIN 6–8.
#[must_use]
pub const fn pin_bounds(role: KeyRole) -> (u8, u8) {
    match role.curve() {
        Curve::Secp256k1 => (6, 127),
        Curve::Ed25519 => (6, 8),
    }
}

/// The card key role of an approval signed on a `YubiKey` (spec/10 §10): an EVM approval of
/// `EvmKeySource::Hardware`, a Solana transfer, message or dApp transaction of
/// `SolKeySource::Hardware`, a Bitcoin message of `BtcKeySource::Hardware`. `None` for a
/// software approval (and for a Bitcoin send, whose key is the plan's account:
/// [`btc_plan_role`]).
#[must_use]
pub fn approval_role(approved: &yw_core::approval::Approved) -> Option<KeyRole> {
    role_of(&approved.signer(), approved.payload())
}

/// [`approval_role`] of a request's signer and payload (before it is approved: the approval
/// window's `YubiKey로 서명` badge, which is app chrome outside the digested display).
#[must_use]
pub fn role_of(
    signer: &yw_core::approval::Signer,
    payload: &yw_core::approval::SigningPayload,
) -> Option<KeyRole> {
    use yw_core::approval::{Signer, SigningPayload};
    use yw_core::slip10::SolKeySource;
    use yw_core::vault::EvmKeySource;
    if let Signer::Evm(EvmKeySource::Hardware(index)) = *signer {
        return Some(KeyRole::Evm { index, btc: None });
    }
    match payload {
        SigningPayload::SolTransfer(intent) => match intent.source {
            SolKeySource::Hardware(index) => Some(KeyRole::Sol { index }),
            _ => None,
        },
        SigningPayload::SolMessage(payload) => match payload.source {
            SolKeySource::Hardware(index) => Some(KeyRole::Sol { index }),
            _ => None,
        },
        // dApp transactions (spec/07 §20.5): without this arm `card_begin` would refuse the
        // approval and the software path would refuse the hardware key.
        SigningPayload::SolTx(payload) => match payload.source {
            SolKeySource::Hardware(index) => Some(KeyRole::Sol { index }),
            _ => None,
        },
        SigningPayload::BtcMessage(payload) => match payload.source {
            yw_core::btc::account::BtcKeySource::Hardware { key, script_type } => {
                key.role(payload.network, script_type)
            }
            _ => None,
        },
        _ => None,
    }
}

/// The cards among `records` that hold the key of `role` as an ECDSA (secp256k1, `OpenPGP`) key on
/// firmware exposed to YSA-2024-03 (2026-12-13 A7-13, spec/10 §2, §10;
/// `yw_core::yubikey::eucleak_affected`), with their firmware, in record order. Empty for an
/// Ed25519 (PIV) key: PIV Ed25519 needs 5.7.0 already.
#[must_use]
pub fn eucleak_cards(
    records: &[HwKeyRecord],
    role: KeyRole,
) -> Vec<(u32, yw_core::yubikey::Firmware)> {
    if role.curve() != Curve::Secp256k1 {
        return Vec::new();
    }
    records
        .iter()
        .filter(|record| {
            yw_core::yubikey::eucleak_affected(record.firmware)
                && slot_on_card(records, role, record.serial).is_some()
        })
        .map(|record| (record.serial, record.firmware))
        .collect()
}

/// A draft about to be shown that a `YubiKey` key signs (`role`) on a card listed by
/// [`eucleak_cards`] gets the High warning Y01 with a cause line naming those cards and their
/// firmware (2026-12-13 A7-13, spec/10 §10, spec/03 §10, review fable F2); every chain, both
/// platforms, every card source. Like the `WalletConnect` warning it always gets a slot (at
/// [`yw_core::approval::MAX_DISPLAY_WARNINGS`] the least severe one gives way), and a level only
/// rises. Returns `false` when the display could not be rebuilt: the caller must not show the
/// draft (fail closed).
#[must_use]
pub fn decorate_card_firmware(
    draft: &mut yw_core::approval::ApprovalDraft,
    records: &[HwKeyRecord],
    role: Option<KeyRole>,
) -> bool {
    use yw_core::approval::{ApprovalDisplay, MAX_DISPLAY_WARNINGS};
    let Some(role) = role else {
        return true;
    };
    let cards = eucleak_cards(records, role);
    if cards.is_empty() {
        return true;
    }
    let lang = draft.display.lang;
    let cause = cards
        .iter()
        .map(|(serial, firmware)| {
            text::EUCLEAK_CARD.fill(lang, [&serial.to_string(), &firmware.to_string()])
        })
        .collect::<Vec<_>>()
        .join(", ");
    let mut warnings = draft.display.warnings.clone();
    if warnings.len() >= MAX_DISPLAY_WARNINGS {
        yw_core::evm::risk::sort_warnings(&mut warnings);
        // 2026-12-14 (A7-13 review): the least severe warning that is not the `WalletConnect`
        // one (family C, added just before, spec/13 §7: never shown without it) gives way;
        // before, the least severe of all, usually that C04.
        let Some(at) = warnings
            .iter()
            .rposition(|warning| warning.rule.family() != b'C')
        else {
            return false;
        };
        warnings.remove(at);
        warnings.truncate(MAX_DISPLAY_WARNINGS - 1);
    }
    warnings.push(yw_core::evm::risk::warning(
        lang,
        yw_core::evm::risk::Y01,
        Some(&cause),
    ));
    match ApprovalDisplay::new(
        lang,
        draft.display.title.clone(),
        draft.display.fields.clone(),
        warnings,
    ) {
        Ok(display) => {
            draft.display = display;
            true
        }
        Err(_) => false,
    }
}

/// The card key role of a Bitcoin plan of a `YubiKey` account (every input uses the account's
/// one key); `None` for a software account.
#[must_use]
pub fn btc_plan_role(plan: &yw_core::btc::SendPlan) -> Option<KeyRole> {
    match *plan.account() {
        yw_core::btc::account::BtcAccountKey::Hardware {
            key, script_type, ..
        } => key.role(plan.network(), script_type),
        _ => None,
    }
}

/// The card key role of a Zcash plan of a `YubiKey` account (spec/10 §6.4); `None` for a
/// software account.
#[must_use]
pub const fn zec_plan_role(plan: &yw_core::zec::ZecPlan) -> Option<KeyRole> {
    match plan.account.source {
        yw_core::zec::ZecKeySource::Hardware { index } => Some(KeyRole::Zec {
            network: plan.account.network,
            index,
        }),
        _ => None,
    }
}

/// Card credentials for [`enrol_card_serial`] (borrowed from the job's wiped buffers).
pub struct EnrolSecrets<'a> {
    /// `OpenPGP` admin PIN.
    pub admin_pin: &'a [u8],
    /// PIV management key (empty when the plan has no PIV slot or the key is PIN-protected).
    pub management_key: &'a [u8],
    /// PIV PIN (only for a PIN-protected management key; otherwise empty).
    pub piv_pin: &'a [u8],
    /// The user confirmed spending the admin PIN's last try ([`admin_guard`]).
    pub admin_last_try: bool,
    /// The user confirmed spending the PIV PIN's last try ([`pin_guard`]; 2026-12-13 A7-14).
    pub piv_last_try: bool,
    /// The user saw the keys already in the planned slots ([`occupied_serial`]) and confirmed
    /// that they are destroyed (`enrol::EnrolAuth::overwrite`).
    pub overwrite: bool,
}

impl core::fmt::Debug for EnrolSecrets<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("EnrolSecrets([REDACTED])")
    }
}

/// The tries left of a card's PINs (read-only: `OpenPGP` `6E`/`C4`, PIV GET METADATA `80` and
/// `81`), shown in W11/W12 before the PIN is entered (spec/10 §9.1). `None` = applet missing or
/// not read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PinCounters {
    /// The card.
    pub serial: u32,
    /// `OpenPGP` PW1.
    pub pw1: Option<u8>,
    /// `OpenPGP` PW3 (admin PIN).
    pub pw3: Option<u8>,
    /// PIV PIN.
    pub piv_pin: Option<u8>,
    /// PIV PUK.
    pub puk: Option<u8>,
}

/// Which card secret a counter line or an error is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinKind {
    /// `OpenPGP` PIN (PW1).
    OpenPgpUser,
    /// `OpenPGP` admin PIN (PW3).
    OpenPgpAdmin,
    /// PIV PIN.
    PivPin,
    /// PIV PUK.
    PivPuk,
}

impl PinKind {
    /// The name in sentences.
    #[must_use]
    pub const fn name(self, lang: Lang) -> &'static str {
        match self {
            Self::OpenPgpUser => "OpenPGP PIN",
            Self::OpenPgpAdmin => text::NAME_OPENPGP_ADMIN.get(lang),
            Self::PivPin => "PIV PIN",
            Self::PivPuk => "PIV PUK",
        }
    }

    /// What a blocked secret means and how it is unblocked.
    const fn blocked(self, lang: Lang) -> &'static str {
        match self {
            Self::OpenPgpUser => text::BLOCKED_PW1,
            // Signing goes on with the user PIN (2026-11-10: it never said so).
            Self::OpenPgpAdmin => text::BLOCKED_PW3,
            Self::PivPin => text::BLOCKED_PIV_PIN,
            Self::PivPuk => text::BLOCKED_PUK,
        }
        .get(lang)
    }

    /// What a blocked secret means for the card's keys (spec/10 §9.1, 2026-11-10): whether they
    /// come back from recovery words — a key without words that only this card holds must never
    /// be reset away — and which backup card keeps signing. Unknown context: [`Self::blocked`].
    fn blocked_in(self, lang: Lang, context: &PinContext) -> String {
        let Some(words) = context.words else {
            return self.blocked(lang).to_owned();
        };
        let backup = if context.backups.is_empty() {
            String::new()
        } else {
            // Joined with ", " (2026-11-16): "·" ran into short card names ("01·#…·02").
            let cards = context.backups.join(", ");
            let particle = crate::text::direction_particle(&cards);
            format!(" {}", text::BACKUP_SIGNS.fill(lang, [&cards, particle]))
        };
        let only_here = !words && context.backups.is_empty();
        let sentence = match (self, only_here, words) {
            (Self::OpenPgpAdmin, true, _) => text::BLOCKED_PW3_ONLY_HERE,
            (Self::OpenPgpAdmin, false, _) => text::BLOCKED_PW3,
            (Self::OpenPgpUser, true, _) => text::BLOCKED_PW1_ONLY_HERE,
            (Self::OpenPgpUser, false, true) => text::BLOCKED_PW1_WORDS,
            (Self::OpenPgpUser, false, false) => text::BLOCKED_PW1_PLAIN,
            (Self::PivPin, true, _) => text::BLOCKED_PIV_ONLY_HERE,
            (Self::PivPin, false, true) => text::BLOCKED_PIV_WORDS,
            (Self::PivPin, false, false) => text::BLOCKED_PIV_PIN,
            (Self::PivPuk, true, _) => text::BLOCKED_PUK_ONLY_HERE,
            (Self::PivPuk, false, _) => text::BLOCKED_PUK_RESET,
        };
        format!("{}{backup}", sentence.get(lang))
    }

    /// The text of a card error of an operation that sent this secret (spec/10 §9.1): a wrong
    /// or blocked value names this secret with the tries left; any other error keeps its text.
    #[must_use]
    pub fn error_text(self, lang: Lang, error: CardError) -> String {
        self.error_text_in(lang, error, &PinContext::default())
    }

    /// [`Self::error_text`] with what the card's keys are ([`PinContext`]): a blocked secret
    /// says what is safe to do for those keys (W11, W12, the `YubiKey` list's results).
    #[must_use]
    pub fn error_text_in(self, lang: Lang, error: CardError, context: &PinContext) -> String {
        match error {
            CardError::WrongPin { retries: 1 } => text::WRONG_LAST.fill(lang, [self.name(lang)]),
            CardError::WrongPin {
                retries: retries @ 2..,
            } => text::WRONG.fill(lang, [self.name(lang), &retries.to_string()]),
            CardError::WrongPin { retries: 0 } | CardError::PinBlocked => {
                self.blocked_in(lang, context)
            }
            other => other.text_in(lang),
        }
    }
}

/// What a card's PINs guard (2026-11-10): whether the keys of that applet come back from
/// recovery words, and the other enrolled cards holding the same keys. `words: None` (not known,
/// e.g. a card not yet enrolled) keeps the general sentences.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinContext {
    /// Every key of the applet has a known path (`None`: not known).
    pub words: Option<bool>,
    /// Backup cards holding the same keys, as shown ([`card_label`], serial ascending).
    pub backups: Vec<String>,
}

impl PinContext {
    /// The context of `kind` on card `serial` of `records`; `names` are the cards' names (meta
    /// `hw_card_names`).
    #[must_use]
    pub fn of(
        records: &[HwKeyRecord],
        names: &[(u32, String)],
        serial: u32,
        kind: PinKind,
    ) -> Self {
        let Some(record) = records.iter().find(|record| record.serial == serial) else {
            return Self::default();
        };
        let curve = match kind {
            PinKind::OpenPgpUser | PinKind::OpenPgpAdmin => Curve::Secp256k1,
            PinKind::PivPin | PinKind::PivPuk => Curve::Ed25519,
        };
        let slots: Vec<_> = record
            .slots
            .iter()
            .filter(|slot| slot.role.curve() == curve)
            .collect();
        if slots.is_empty() {
            return Self::default();
        }
        let mut backups: Vec<u32> = records
            .iter()
            .filter(|other| other.serial != serial)
            .filter(|other| {
                slots.iter().all(|slot| {
                    other
                        .slots
                        .iter()
                        .any(|held| held.role.key_identity() == slot.role.key_identity())
                })
            })
            .map(|other| other.serial)
            .collect();
        backups.sort_unstable();
        Self {
            words: Some(slots.iter().all(|slot| slot.path_known)),
            backups: backups
                .iter()
                .map(|backup| card_label(names, *backup))
                .collect(),
        }
    }
}

impl PinCounters {
    /// The tries-left lines of `kinds` that were read (spec/10 §9.1: shown before the PIN is
    /// entered; one try left warns that the next mistake blocks it).
    #[must_use]
    pub fn lines(self, lang: Lang, kinds: &[PinKind]) -> Vec<String> {
        kinds
            .iter()
            .filter_map(|kind| {
                let left = match kind {
                    PinKind::OpenPgpUser => self.pw1,
                    PinKind::OpenPgpAdmin => self.pw3,
                    PinKind::PivPin => self.piv_pin,
                    PinKind::PivPuk => self.puk,
                };
                let name = kind.name(lang);
                Some(match left? {
                    0 => text::COUNTER_LOCKED.fill(lang, [name]),
                    1 => text::COUNTER_LAST.fill(lang, [name]),
                    left => text::COUNTER.fill(lang, [name, &left.to_string()]),
                })
            })
            .collect()
    }
}

impl CardJobError {
    /// The job was refused because the `OpenPGP` admin PIN has one try left and the user did not
    /// confirm spending it (nothing was sent).
    #[must_use]
    pub const fn is_admin_last_try(self) -> bool {
        matches!(
            self,
            Self::Card(CardError::AdminLastTry)
                | Self::Enrol(EnrolError::Card(CardError::AdminLastTry))
        )
    }

    /// The job was refused because the PIV PUK has one try left and the user did not confirm
    /// spending it (nothing was sent).
    #[must_use]
    pub const fn is_puk_last_try(self) -> bool {
        matches!(self, Self::Card(CardError::PukLastTry))
    }

    /// The job was refused because the PIV PIN has one try left and the user did not confirm
    /// spending it (nothing was sent; 2026-12-13 A7-14).
    #[must_use]
    pub const fn is_piv_pin_last_try(self) -> bool {
        matches!(
            self,
            Self::Card(CardError::PivPinLastTry)
                | Self::Enrol(EnrolError::Card(CardError::PivPinLastTry))
        )
    }

    /// The text of this failure of an operation that sent `kind` ([`PinKind::error_text`]).
    #[must_use]
    pub fn text_for(self, lang: Lang, kind: PinKind) -> String {
        self.text_for_in(lang, kind, &PinContext::default())
    }

    /// [`Self::text_for`] with the card's [`PinContext`] (2026-11-10).
    #[must_use]
    pub fn text_for_in(self, lang: Lang, kind: PinKind, context: &PinContext) -> String {
        match self {
            Self::Card(error) => kind.error_text_in(lang, error, context),
            Self::WrongPinLast { .. } => {
                kind.error_text_in(lang, CardError::WrongPin { retries: 1 }, context)
            }
            Self::Enrol(EnrolError::Card(error) | EnrolError::Partial(error)) => {
                kind.error_text_in(lang, error, context)
            }
            Self::NoCard
            | Self::Enrol(_)
            | Self::Removed { .. }
            | Self::PinLastTry { .. }
            | Self::NonceRepeated => self.text_in(lang),
        }
    }
}

/// The one inserted card (spec/10 §7.3: enrolment, adoption and the credentials probe refuse
/// to guess between several): serial, firmware and PIN counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CardFacts {
    /// Serial.
    pub serial: u32,
    /// Firmware.
    pub firmware: yw_core::yubikey::Firmware,
    /// PIN tries left.
    pub counters: PinCounters,
}

/// The serial and firmware a card reports (`OpenPGP` first, else PIV); when neither applet
/// answers, the more specific of the two failures (`OpenPGP`'s unless it is only missing).
fn card_identity(
    transport: &mut dyn CardTransport,
) -> Result<(u32, yw_core::yubikey::Firmware), EnrolError> {
    identify(transport, MODE, true, false).or_else(|pgp| {
        identify(transport, MODE, false, true).map_err(|piv| match pgp {
            EnrolError::Card(CardError::AppletMissing) => piv,
            other => other,
        })
    })
}

/// The PIN counters of the card on `transport` (read-only, nothing is verified).
fn read_counters(transport: &mut dyn CardTransport, serial: u32) -> PinCounters {
    let mut counters = PinCounters {
        serial,
        ..PinCounters::default()
    };
    if let Ok(session) = yw_core::yubikey::openpgp::OpenPgp::open(transport, MODE) {
        let [pw1, _, pw3] = session.app.retries;
        counters.pw1 = Some(pw1);
        counters.pw3 = Some(pw3);
    }
    if let Ok(mut session) = yw_core::yubikey::piv::Piv::open(transport, MODE) {
        counters.piv_pin = session.pin_metadata().ok().map(|(_, retries)| retries);
        counters.puk = session.puk_metadata().ok().map(|(_, retries)| retries);
    }
    counters
}

/// The single inserted `YubiKey` (spec/10 §7.3): every card is identified (read-only); more
/// than one is refused ([`CardError::MultipleCards`]: the user is asked to connect one card).
///
/// # Errors
///
/// [`CardJobError::NoCard`], [`CardJobError::Card`] (`MultipleCards`, reader errors).
pub fn single_card(source: &mut dyn CardSource) -> Result<CardFacts, CardJobError> {
    let mut found: Vec<CardFacts> = Vec::new();
    let mut unmatched = Unmatched::default();
    source
        .each_card(&mut |transport, _| {
            match card_identity(transport) {
                Ok((serial, firmware)) => found.push(CardFacts {
                    serial,
                    firmware,
                    counters: read_counters(transport, serial),
                }),
                Err(error) => unmatched.failed(error),
            }
            false
        })
        .map_err(CardJobError::Card)?;
    match found.as_slice() {
        [] => Err(unmatched.error()),
        [one] => Ok(*one),
        _ => Err(CardJobError::Card(CardError::MultipleCards)),
    }
}

/// The PIN counters of card `serial`.
///
/// # Errors
///
/// [`CardJobError::NoCard`], [`CardJobError::Card`] (`WrongCard`).
pub fn counters_of(source: &mut dyn CardSource, serial: u32) -> Result<PinCounters, CardJobError> {
    on_serial_any(source, serial, &mut |transport, _| {
        Ok(read_counters(transport, serial))
    })
}

/// The PIN counters of the inserted card that holds `role` (the W11 card step).
///
/// # Errors
///
/// [`CardJobError::NoCard`], [`CardJobError::Card`] (`WrongCard`).
pub fn counters_for_role(
    source: &mut dyn CardSource,
    records: &[HwKeyRecord],
    role: KeyRole,
) -> Result<PinCounters, CardJobError> {
    on_card(source, records, role, &mut |transport, key| {
        Ok(read_counters(transport, key.serial))
    })
}

/// spec/10 §9.1: the `OpenPGP` admin PIN is not sent while the card has one try left unless the
/// user confirmed it (`last_try`, after seeing [`CardError::AdminLastTry`]). Read-only.
///
/// # Errors
///
/// [`CardError::AdminLastTry`].
pub fn admin_guard(transport: &mut dyn CardTransport, last_try: bool) -> Result<(), CardError> {
    if last_try {
        return Ok(());
    }
    match yw_core::yubikey::openpgp::OpenPgp::open(transport, MODE) {
        Ok(session) if session.app.retries.get(2) == Some(&1) => Err(CardError::AdminLastTry),
        _ => Ok(()),
    }
}

/// spec/10 §9.1: the PIV PUK is not sent while it has one try left unless the user confirmed it
/// (`last_try`, after seeing [`CardError::PukLastTry`]) — a blocked PUK can no longer unblock the
/// PIV PIN. Read-only (GET METADATA `81`).
///
/// # Errors
///
/// [`CardError::PukLastTry`].
pub fn puk_guard(transport: &mut dyn CardTransport, last_try: bool) -> Result<(), CardError> {
    if last_try {
        return Ok(());
    }
    match yw_core::yubikey::piv::Piv::open(transport, MODE)
        .and_then(|mut session| session.puk_metadata())
    {
        Ok((_, 1)) => Err(CardError::PukLastTry),
        _ => Ok(()),
    }
}

/// spec/10 §9.1 (2026-12-13 A7-14, fable F7): the PIV PIN is not sent by an enrolment, the
/// management-key protection or an applet clear while it has one try left unless the user confirmed
/// it (`last_try`, after seeing [`CardError::PivPinLastTry`]) — the rule the admin PIN and the PUK
/// already had. Read-only (GET METADATA `80`). Before, those writes sent it unasked: a mistyped PIN
/// at one try left blocked it. 2026-12-14 (A7-14 review): also the PIV PIN's change and "PIN 하나로
/// 통일" with a typed current value, which send the current PIN too. The connect flow's optional
/// ownership check (`verify_card_pin`) is not guarded: the user asks for it, it writes nothing,
/// and a wrong value's text carries the tries left (spec/15 §18 133 (7)).
///
/// # Errors
///
/// [`CardError::PivPinLastTry`].
pub fn pin_guard(transport: &mut dyn CardTransport, last_try: bool) -> Result<(), CardError> {
    if last_try {
        return Ok(());
    }
    match yw_core::yubikey::piv::Piv::open(transport, MODE)
        .and_then(|mut session| session.pin_metadata())
    {
        Ok((_, 1)) => Err(CardError::PivPinLastTry),
        _ => Ok(()),
    }
}

/// The applets a plan uses.
fn plan_applets(slots: &[PlannedSlot]) -> (bool, bool) {
    (
        slots
            .iter()
            .any(|slot| slot.role.curve() == Curve::Secp256k1),
        slots.iter().any(|slot| slot.role.curve() == Curve::Ed25519),
    )
}

/// Enrols card `serial` (identified by [`single_card`] at the credentials step) with `slots`
/// (spec/10 §7.3). Another card is refused before anything is written.
///
/// # Errors
///
/// [`CardJobError::NoCard`], [`CardJobError::Card`] (`WrongCard`), [`CardJobError::Enrol`].
pub fn enrol_card_serial(
    source: &mut dyn CardSource,
    serial: u32,
    seed: &[u8; 64],
    slots: &[PlannedSlot],
    records: &[HwKeyRecord],
    secrets: &EnrolSecrets<'_>,
) -> Result<Enrolled, CardJobError> {
    // 2026-12-13 (A7-13, RNG review F-02): a checked draw (before, the raw `fill_random`).
    let challenge = yw_core::entropy::random_bytes::<16>()
        .map_err(|error| CardJobError::Enrol(EnrolError::Key(error)))?;
    let applets = plan_applets(slots);
    on_serial_enrol(
        source,
        serial,
        applets,
        Reach::Contact,
        &mut |transport, cipher| {
            if applets.0 && !secrets.admin_pin.is_empty() {
                admin_guard(transport, secrets.admin_last_try)?;
            }
            if applets.1 && !secrets.piv_pin.is_empty() {
                pin_guard(transport, secrets.piv_last_try)?;
            }
            let auth = EnrolAuth {
                admin_pin: secrets.admin_pin,
                management_key: secrets.management_key,
                piv_pin: secrets.piv_pin,
                cipher: Some(cipher),
                challenge,
                overwrite: secrets.overwrite,
            };
            enrol_card(transport, MODE, seed, slots, records, &auth)
        },
    )
}

/// The planned slots of card `serial` that hold a key the plan would destroy
/// (`enrol::occupied_slots`, read-only, no PIN; a key the plan derives or an enrolled card of
/// `records` holds is not listed): shown at the credentials step before an import (spec/10
/// §7.4).
///
/// # Errors
///
/// [`CardJobError::NoCard`], [`CardJobError::Card`] (`WrongCard`, why the card could not be
/// identified), [`CardJobError::Enrol`] (the read failed).
pub fn occupied_serial(
    source: &mut dyn CardSource,
    serial: u32,
    seed: &[u8; 64],
    slots: &[PlannedSlot],
    records: &[HwKeyRecord],
) -> Result<Vec<yw_core::yubikey::enrol::Occupant>, CardJobError> {
    on_serial_enrol(
        source,
        serial,
        plan_applets(slots),
        Reach::Any,
        &mut |transport, _| {
            yw_core::yubikey::enrol::occupied_slots(transport, MODE, seed, slots, records)
        },
    )
}

/// "가져오기 없이 등록" (spec/10 §7.5) on card `serial`: the record of keys already on the card,
/// built with read-only commands only (`enrol::adopt_card`).
///
/// # Errors
///
/// [`CardJobError::NoCard`], [`CardJobError::Card`] (`WrongCard`), [`CardJobError::Enrol`].
pub fn adopt_card_serial(
    source: &mut dyn CardSource,
    serial: u32,
    seed: &[u8; 64],
    slots: &[PlannedSlot],
    records: &[HwKeyRecord],
) -> Result<Enrolled, CardJobError> {
    on_serial_enrol(
        source,
        serial,
        plan_applets(slots),
        Reach::Any,
        &mut |transport, _| {
            yw_core::yubikey::enrol::adopt_card(transport, MODE, seed, slots, records)
        },
    )
}

/// Which card secret a defaults change replaces (spec/10 §9.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinTarget {
    /// `OpenPGP` user PIN PW1 (6–127, factory `123456`).
    OpenPgpUser,
    /// `OpenPGP` admin PIN PW3 (8–127, factory `12345678`).
    OpenPgpAdmin,
    /// PIV PIN (6–8, factory `123456`).
    PivPin,
    /// PIV PUK (6–8, factory `12345678`).
    PivPuk,
}

impl PinTarget {
    /// Length bounds (spec/10 §9.1).
    #[must_use]
    pub const fn bounds(self) -> (u8, u8) {
        match self {
            Self::OpenPgpUser => (6, 127),
            Self::OpenPgpAdmin => (8, 127),
            Self::PivPin | Self::PivPuk => (6, 8),
        }
    }

    /// The secret's name in sentences.
    #[must_use]
    pub const fn name(self, lang: Lang) -> &'static str {
        match self {
            Self::OpenPgpUser => "OpenPGP PIN",
            Self::OpenPgpAdmin => text::NAME_OPENPGP_ADMIN.get(lang),
            Self::PivPin => "PIV PIN",
            Self::PivPuk => "PIV PUK",
        }
    }

    /// The W12 title.
    #[must_use]
    pub const fn change_title(self, lang: Lang) -> &'static str {
        match self {
            Self::OpenPgpUser => text::TITLE_CHANGE_OPENPGP_PIN,
            Self::OpenPgpAdmin => text::TITLE_CHANGE_ADMIN_PIN,
            Self::PivPin => text::TITLE_CHANGE_PIV_PIN,
            Self::PivPuk => text::TITLE_CHANGE_PIV_PUK,
        }
        .get(lang)
    }

    /// The length rule and the factory value.
    #[must_use]
    pub const fn rule(self, lang: Lang) -> &'static str {
        match self {
            Self::OpenPgpUser => text::RULE_OPENPGP_PIN,
            Self::OpenPgpAdmin => text::RULE_ADMIN_PIN,
            Self::PivPin => text::RULE_PIV_PIN,
            Self::PivPuk => text::RULE_PIV_PUK,
        }
        .get(lang)
    }

    const fn applets(self) -> (bool, bool) {
        match self {
            Self::OpenPgpUser | Self::OpenPgpAdmin => (true, false),
            Self::PivPin | Self::PivPuk => (false, true),
        }
    }

    /// The secret as a counter / error kind.
    #[must_use]
    pub const fn kind(self) -> PinKind {
        match self {
            Self::OpenPgpUser => PinKind::OpenPgpUser,
            Self::OpenPgpAdmin => PinKind::OpenPgpAdmin,
            Self::PivPin => PinKind::PivPin,
            Self::PivPuk => PinKind::PivPuk,
        }
    }
}

/// The links an operation of [`on_serial`] / [`on_serial_enrol`] may run over (2026-12-08 A6-2,
/// spec/15 §10, spec/10 §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reach {
    /// Any link: reads, the PIN check, adopting a card's keys (spec/10 §7.5).
    Any,
    /// Not NFC, whose frames go in clear: an operation that sends a secret to be written — a key
    /// import, a new PIN, PUK or admin PIN, the PIV management key — or erases (enrolment,
    /// "PIN 설정", PIN changes, management-key protection, re-slot, clear). Over NFC it is
    /// refused before any frame ([`CardError::NfcRefused`]).
    Contact,
}

impl Reach {
    /// Whether `transport` is refused (nothing is sent on it).
    fn refuses(self, transport: &dyn CardTransport) -> bool {
        self == Self::Contact && transport.link() == CardLink::Nfc
    }
}

/// A card operation of [`on_serial`].
type CardOperation<'a, T> =
    dyn FnMut(&mut dyn CardTransport, &dyn MgmtCipher) -> Result<T, CardError> + 'a;

/// Runs `operation` once on the inserted card whose serial is `serial` (read with the applets
/// `pgp` / `piv`); other cards are skipped ([`CardError::WrongCard`] when only they answered, or
/// why a card could not be identified, [`Unmatched`]).
fn on_serial<T>(
    source: &mut dyn CardSource,
    serial: u32,
    (pgp, piv): (bool, bool),
    reach: Reach,
    operation: &mut CardOperation<'_, T>,
) -> Result<T, CardJobError> {
    let mut result: Option<Result<T, CardError>> = None;
    let mut unmatched = Unmatched::default();
    source
        .each_card(&mut |transport, cipher| {
            if reach.refuses(transport) {
                result = Some(Err(CardError::NfcRefused));
                return true;
            }
            match identify(transport, MODE, pgp, piv) {
                Ok((found, _)) if found == serial => {}
                Ok(_) => {
                    unmatched.other = true;
                    return false;
                }
                Err(error) => {
                    unmatched.failed(error);
                    return false;
                }
            }
            result = Some(operation(transport, cipher));
            true
        })
        .map_err(CardJobError::Card)?;
    match result {
        Some(outcome) => outcome.map_err(CardJobError::Card),
        None => Err(unmatched.error()),
    }
}

/// [`on_serial`] for a card identified by whichever applet it has.
fn on_serial_any<T>(
    source: &mut dyn CardSource,
    serial: u32,
    operation: &mut CardOperation<'_, T>,
) -> Result<T, CardJobError> {
    let mut result: Option<Result<T, CardError>> = None;
    let mut unmatched = Unmatched::default();
    source
        .each_card(&mut |transport, cipher| {
            match card_identity(transport) {
                Ok((found, _)) if found == serial => {}
                Ok(_) => {
                    unmatched.other = true;
                    return false;
                }
                Err(error) => {
                    unmatched.failed(error);
                    return false;
                }
            }
            result = Some(operation(transport, cipher));
            true
        })
        .map_err(CardJobError::Card)?;
    match result {
        Some(outcome) => outcome.map_err(CardJobError::Card),
        None => Err(unmatched.error()),
    }
}

/// Changes a PIN or PUK of card `serial` (spec/10 §9.3: `OpenPGP` CHANGE REFERENCE DATA `81` /
/// `83`, PIV `80` / `81`). A factory value ([`yw_core::yubikey::FACTORY_SECRETS`]) is never set.
/// The last try of either `OpenPGP` PIN, the PUK or the PIV PIN needs
/// `last_try` ([`admin_guard`], [`puk_guard`], [`pin_guard`]).
///
/// # Errors
///
/// [`CardJobError::NoCard`], [`CardJobError::Card`] (wrong current value with the tries left,
/// blocked, format, another card, `DefaultPin`, `AdminLastTry`, `PukLastTry`).
pub fn change_card_pin(
    source: &mut dyn CardSource,
    serial: u32,
    target: PinTarget,
    (old, new): (&[u8], &[u8]),
    last_try: bool,
) -> Result<(), CardJobError> {
    if yw_core::yubikey::is_factory_secret(new) {
        return Err(CardJobError::Card(CardError::DefaultPin));
    }
    on_serial(
        source,
        serial,
        target.applets(),
        Reach::Contact,
        &mut |transport, _| match target {
            PinTarget::OpenPgpUser | PinTarget::OpenPgpAdmin => {
                if target == PinTarget::OpenPgpAdmin {
                    admin_guard(transport, last_try)?;
                }
                let mut pgp = yw_core::yubikey::openpgp::OpenPgp::open(transport, MODE)?;
                // 2026-12-15: W12 on a tap source has no preflight. Read PW1 on
                // this very card before CHANGE, even on hosts with a preflight.
                if target == PinTarget::OpenPgpUser
                    && !last_try
                    && pgp.app.retries.first() == Some(&1)
                {
                    return Err(CardError::UserLastTry);
                }
                pgp.change_pin(target == PinTarget::OpenPgpAdmin, old, new)
            }
            PinTarget::PivPin | PinTarget::PivPuk => {
                if target == PinTarget::PivPuk {
                    puk_guard(transport, last_try)?;
                } else {
                    // 2026-12-14 (A7-14 review): CHANGE REFERENCE sends the current PIV PIN.
                    pin_guard(transport, last_try)?;
                }
                yw_core::yubikey::piv::Piv::open(transport, MODE)?.change_reference(
                    target == PinTarget::PivPuk,
                    old,
                    new,
                )
            }
        },
    )
}

/// A management-key authentication challenge: a checked draw (2026-12-13 A7-13, RNG review F-02;
/// before, the raw `fill_random`).
fn fresh_challenge() -> Result<[u8; 16], CardJobError> {
    yw_core::entropy::random_bytes::<16>().map_err(|_| CardJobError::Card(CardError::Internal))
}

/// The PIV management key state of card `serial` (read-only: GET METADATA `9B`, GET DATA ADMIN
/// DATA), for the wizard's credentials step (spec/10 §7.3).
///
/// # Errors
///
/// [`CardJobError::NoCard`], [`CardJobError::Card`] (`WrongCard`).
pub fn probe_management(
    source: &mut dyn CardSource,
    serial: u32,
) -> Result<ManagementState, CardJobError> {
    on_serial(
        source,
        serial,
        (false, true),
        Reach::Any,
        &mut |transport, _| {
            yw_core::yubikey::piv::Piv::open(transport, MODE)
                .and_then(|mut session| session.management_state())
        },
    )
}

/// "PIV 관리 키 자동 보호" of card `serial` (spec/10 §9.3, `Piv::protect_management_key`, the
/// equivalent of `ykman piv access change-management-key --generate --protect`): a random
/// AES-192 key made on this PC, stored PIN-protected on the card, never shown.
///
/// # Errors
///
/// [`CardJobError::NoCard`], [`CardJobError::Card`] (wrong PIN, a custom key the wallet does
/// not know, another card).
pub fn protect_management_key(
    source: &mut dyn CardSource,
    serial: u32,
    (pin, last_try): (&[u8], bool),
) -> Result<(), CardJobError> {
    let challenge = fresh_challenge()?;
    on_serial(
        source,
        serial,
        (false, true),
        Reach::Contact,
        &mut |transport, cipher| {
            pin_guard(transport, last_try)?;
            yw_core::yubikey::piv::Piv::open(transport, MODE)?
                .protect_management_key(pin, cipher, &challenge)
        },
    )
}

/// One step of "PIN 설정" (spec/10 §9.3), in the order they run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefaultsStep {
    /// PIV PIN.
    PivPin,
    /// PIV PUK.
    PivPuk,
    /// PIV management key: generated and stored PIN-protected (needs the new PIN).
    PivManagement,
    /// `OpenPGP` admin PIN (PW3).
    OpenPgpAdmin,
    /// `OpenPGP` user PIN (PW1).
    OpenPgpUser,
}

impl DefaultsStep {
    /// The name in sentences.
    #[must_use]
    pub const fn name(self, lang: Lang) -> &'static str {
        match self {
            Self::PivPin => "PIV PIN",
            Self::PivPuk => "PIV PUK",
            Self::PivManagement => text::NAME_PIV_MANAGEMENT.get(lang),
            Self::OpenPgpAdmin => text::NAME_OPENPGP_ADMIN.get(lang),
            Self::OpenPgpUser => "OpenPGP PIN",
        }
    }

    const fn factory(self) -> &'static [u8] {
        match self {
            Self::PivPin | Self::OpenPgpUser | Self::PivManagement => b"123456",
            Self::PivPuk | Self::OpenPgpAdmin => b"12345678",
        }
    }

    /// The secret this step sends, which its errors name (the management-key step verifies the
    /// new PIV PIN).
    #[must_use]
    pub const fn kind(self) -> PinKind {
        match self {
            Self::PivPin | Self::PivManagement => PinKind::PivPin,
            Self::PivPuk => PinKind::PivPuk,
            Self::OpenPgpAdmin => PinKind::OpenPgpAdmin,
            Self::OpenPgpUser => PinKind::OpenPgpUser,
        }
    }
}

/// What "PIN 설정" did: the steps done in order, the ones skipped (applet missing or already
/// PIN-protected), and the step that failed (nothing after it ran).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinReport {
    /// Done, in order.
    pub done: Vec<DefaultsStep>,
    /// Skipped.
    pub skipped: Vec<DefaultsStep>,
    /// The failed step and why.
    pub failed: Option<(DefaultsStep, CardError)>,
}

impl PinReport {
    fn step(&mut self, step: DefaultsStep, result: Result<(), CardError>) -> bool {
        match result {
            Ok(()) => {
                self.done.push(step);
                true
            }
            Err(error) => {
                self.failed = Some((step, error));
                false
            }
        }
    }

    fn piv(
        &mut self,
        session: &mut yw_core::yubikey::piv::Piv<'_>,
        (old_pin, old_puk): (&[u8], &[u8]),
        new: &[u8],
        cipher: &dyn MgmtCipher,
        challenge: &[u8; 16],
    ) {
        if !self.step(
            DefaultsStep::PivPin,
            session.change_reference(false, old_pin, new),
        ) || !self.step(
            DefaultsStep::PivPuk,
            session.change_reference(true, old_puk, new),
        ) {
            return;
        }
        match session.management_state() {
            Ok(state) if state.protected && !state.default => {
                self.skipped.push(DefaultsStep::PivManagement);
            }
            Ok(_) => {
                self.step(
                    DefaultsStep::PivManagement,
                    session.protect_management_key(new, cipher, challenge),
                );
            }
            Err(error) => self.failed = Some((DefaultsStep::PivManagement, error)),
        }
    }
}

/// The step of "PIN 설정" that failed and why.
type StepError = (DefaultsStep, CardError);

/// The current PIV PIN and PUK that "PIN 하나로 통일" sends (spec/10 §9.3, 2026-11-16). The card
/// says, without spending a try (GET METADATA `80`/`81`), whether each is still the factory value:
/// a factory one gets the factory value whatever `current` is (a run that stopped after the PIN
/// left the PUK at the factory value), a blocked one is not sent (`PinBlocked`), and an empty
/// `current` for one that is no longer the factory value is refused (`NotFactory`). Before, an
/// empty `current` always sent the factory values: a user who had forgotten an earlier
/// unification spent a PIV PIN try with every attempt until the PIN locked. Without metadata
/// (firmware before 5.3) it is as before.
fn piv_current<'v>(
    session: &mut yw_core::yubikey::piv::Piv<'_>,
    current: &'v [u8],
) -> Result<(&'v [u8], &'v [u8]), StepError> {
    let old = |step: DefaultsStep, metadata: Result<(bool, u8), CardError>| match metadata {
        Ok((_, 0)) => Err((step, CardError::PinBlocked)),
        Ok((true, _)) => Ok(step.factory()),
        Ok((false, _)) if current.is_empty() => Err((step, CardError::NotFactory)),
        _ if current.is_empty() => Ok(step.factory()),
        _ => Ok(current),
    };
    let pin = old(DefaultsStep::PivPin, session.pin_metadata())?;
    let puk = old(DefaultsStep::PivPuk, session.puk_metadata())?;
    Ok((pin, puk))
}

/// The confirmations of a last try (spec/10 §9.1) a "PIN 설정" job carries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LastTries {
    /// The `OpenPGP` admin PIN's last try may be spent ([`admin_guard`]).
    pub admin: bool,
    /// The PIV PUK's last try may be spent ([`puk_guard`]).
    pub puk: bool,
    /// The PIV PIN's last try may be spent ([`pin_guard`]; 2026-12-14 A7-14 review): a typed
    /// `current` is sent as the PIV PIN.
    pub piv: bool,
}

/// "PIN 하나로 통일" of card `serial` (spec/10 §9.3): one `new` value (8 characters, valid for
/// every applet) replaces, in this order, the PIV PIN, the PIV PUK, the management key
/// (generated and stored PIN-protected with the new PIN), the `OpenPGP` admin PIN and the
/// `OpenPGP` user PIN. `current` empty = the factory values; otherwise the one current value of
/// all four (PIV: as the card reports, [`piv_current`]). A factory `new` value is refused before the card is touched (`12345678` would
/// "change" the factory PUK and admin PIN to themselves and clear the factory-PIN note). The
/// last tries of the admin PIN, the PUK and (2026-12-14, for a typed `current`) the PIV PIN are
/// checked first (`last_tries`). The first failure
/// stops the sequence; the report says what changed. An applet the card lacks is skipped.
/// `applets` are the ones used to identify the card (its record's).
///
/// # Errors
///
/// [`CardJobError::NoCard`], [`CardJobError::Card`] (`DefaultPin`, `WrongCard`, the serial
/// could not be read).
pub fn set_pins(
    source: &mut dyn CardSource,
    serial: u32,
    applets: (bool, bool),
    (current, new): (&[u8], &[u8]),
    last_tries: LastTries,
) -> Result<PinReport, CardJobError> {
    if yw_core::yubikey::is_factory_secret(new) {
        return Err(CardJobError::Card(CardError::DefaultPin));
    }
    let challenge = fresh_challenge()?;
    let old = |step: DefaultsStep| -> &[u8] {
        if current.is_empty() {
            step.factory()
        } else {
            current
        }
    };
    on_serial(
        source,
        serial,
        applets,
        Reach::Contact,
        &mut |transport, cipher| {
            let mut report = PinReport::default();
            // The last tries of the admin PIN and the PUK are refused before anything changes
            // (spec/10 §9.1).
            if let Err(error) = admin_guard(transport, last_tries.admin) {
                report.failed = Some((DefaultsStep::OpenPgpAdmin, error));
                return Ok(report);
            }
            if let Err(error) = puk_guard(transport, last_tries.puk) {
                report.failed = Some((DefaultsStep::PivPuk, error));
                return Ok(report);
            }
            // 2026-12-14 (A7-14 review): a typed current value goes as the PIV PIN (CHANGE
            // REFERENCE); on a unified card the PUK holds the same value and cannot rescue it.
            // An empty one sends only the factory value, which the card says is still set.
            if !current.is_empty()
                && let Err(error) = pin_guard(transport, last_tries.piv)
            {
                report.failed = Some((DefaultsStep::PivPin, error));
                return Ok(report);
            }
            match yw_core::yubikey::piv::Piv::open(transport, MODE) {
                Ok(mut session) => match piv_current(&mut session, current) {
                    Ok(old) => report.piv(&mut session, old, new, cipher, &challenge),
                    Err(failed) => report.failed = Some(failed),
                },
                Err(CardError::AppletMissing | CardError::FirmwareTooOld) => {
                    report.skipped.extend([
                        DefaultsStep::PivPin,
                        DefaultsStep::PivPuk,
                        DefaultsStep::PivManagement,
                    ]);
                }
                Err(error) => report.failed = Some((DefaultsStep::PivPin, error)),
            }
            if report.failed.is_some() {
                return Ok(report);
            }
            match yw_core::yubikey::openpgp::OpenPgp::open(transport, MODE) {
                Ok(mut session) => {
                    let _ = report.step(
                        DefaultsStep::OpenPgpAdmin,
                        session.change_pin(true, old(DefaultsStep::OpenPgpAdmin), new),
                    ) && report.step(
                        DefaultsStep::OpenPgpUser,
                        session.change_pin(false, old(DefaultsStep::OpenPgpUser), new),
                    );
                }
                Err(CardError::AppletMissing | CardError::FirmwareTooOld) => report
                    .skipped
                    .extend([DefaultsStep::OpenPgpAdmin, DefaultsStep::OpenPgpUser]),
                Err(error) => report.failed = Some((DefaultsStep::OpenPgpAdmin, error)),
            }
            Ok(report)
        },
    )
}

/// "다시 확인" (spec/10 §7.3-6): on card `record.serial`, every recorded slot's public key is read
/// again (`sign::check_key`, read-only). One result per slot, in record order.
///
/// # Errors
///
/// [`CardJobError::NoCard`], [`CardJobError::Card`] (no card with that serial answered).
pub fn check_record(
    source: &mut dyn CardSource,
    record: &HwKeyRecord,
) -> Result<Vec<Result<(), CardError>>, CardJobError> {
    let pgp = record
        .slots
        .iter()
        .any(|slot| slot.role.curve() == Curve::Secp256k1);
    let piv = record
        .slots
        .iter()
        .any(|slot| slot.role.curve() == Curve::Ed25519);
    on_serial(
        source,
        record.serial,
        (pgp, piv),
        Reach::Any,
        &mut |transport, _| {
            Ok(record
                .slots
                .iter()
                .map(|slot| {
                    yw_core::yubikey::sign::check_key(
                        transport,
                        MODE,
                        &CardKey {
                            serial: record.serial,
                            slot: slot.slot,
                            public: slot.public,
                        },
                    )
                })
                .collect())
        },
    )
}

/// An enrolment-style operation of [`on_serial_enrol`].
type EnrolOperation<'a, T> =
    dyn FnMut(&mut dyn CardTransport, &dyn MgmtCipher) -> Result<T, EnrolError> + 'a;

/// [`on_serial`] for operations that fail with an [`EnrolError`] (re-slot, clear).
fn on_serial_enrol<T>(
    source: &mut dyn CardSource,
    serial: u32,
    (pgp, piv): (bool, bool),
    reach: Reach,
    operation: &mut EnrolOperation<'_, T>,
) -> Result<T, CardJobError> {
    let mut result: Option<Result<T, EnrolError>> = None;
    let mut unmatched = Unmatched::default();
    source
        .each_card(&mut |transport, cipher| {
            if reach.refuses(transport) {
                result = Some(Err(EnrolError::Card(CardError::NfcRefused)));
                return true;
            }
            match identify(transport, MODE, pgp, piv) {
                Ok((found, _)) if found == serial => {}
                Ok(_) => {
                    unmatched.other = true;
                    return false;
                }
                Err(error) => {
                    unmatched.failed(error);
                    return false;
                }
            }
            result = Some(operation(transport, cipher));
            true
        })
        .map_err(CardJobError::Card)?;
    match result {
        Some(outcome) => outcome.map_err(CardJobError::Enrol),
        None => Err(unmatched.error()),
    }
}

/// "`YubiKey` 연결하기 (복구 단어 없이)" (spec/10 §7.6): the keys of the single inserted card,
/// read without a PIN (`yubikey::connect::scan_card`). Several cards are refused like the
/// wizard's identification ([`CardError::MultipleCards`]); nothing is written.
///
/// # Errors
///
/// [`CardJobError::NoCard`], [`CardJobError::Card`] (`MultipleCards`, reader errors),
/// [`CardJobError::Enrol`] (the scan failed).
pub fn scan_single(
    source: &mut dyn CardSource,
) -> Result<yw_core::yubikey::connect::CardScan, CardJobError> {
    let mut found: Vec<Result<yw_core::yubikey::connect::CardScan, EnrolError>> = Vec::new();
    let mut unmatched = Unmatched::default();
    source
        .each_card(&mut |transport, _| {
            match card_identity(transport) {
                Ok(_) => found.push(yw_core::yubikey::connect::scan_card(transport, MODE)),
                Err(error) => unmatched.failed(error),
            }
            false
        })
        .map_err(CardJobError::Card)?;
    if found.len() > 1 {
        return Err(CardJobError::Card(CardError::MultipleCards));
    }
    found
        .pop()
        .ok_or_else(|| unmatched.error())?
        .map_err(CardJobError::Enrol)
}

/// Runs `operation` on the inserted card `serial` (identified by whichever applet answers).
fn on_serial_connect<T>(
    source: &mut dyn CardSource,
    serial: u32,
    operation: &mut dyn FnMut(&mut dyn CardTransport) -> Result<T, EnrolError>,
) -> Result<T, CardJobError> {
    let mut result: Option<Result<T, EnrolError>> = None;
    let mut unmatched = Unmatched::default();
    source
        .each_card(&mut |transport, _| {
            match card_identity(transport) {
                Ok((found, _)) if found == serial => {}
                Ok(_) => {
                    unmatched.other = true;
                    return false;
                }
                Err(error) => {
                    unmatched.failed(error);
                    return false;
                }
            }
            result = Some(operation(transport));
            true
        })
        .map_err(CardJobError::Card)?;
    match result {
        Some(outcome) => outcome.map_err(CardJobError::Enrol),
        None => Err(unmatched.error()),
    }
}

/// "저장" of the connect flow: a fresh read-only scan of card `serial`, which must still hold
/// the keys of the confirmed `expected` record (`yubikey::connect::connect_card`).
///
/// # Errors
///
/// [`CardJobError::NoCard`], [`CardJobError::Card`] (`WrongCard`), [`CardJobError::Enrol`].
pub fn connect_card_serial(
    source: &mut dyn CardSource,
    serial: u32,
    choices: &[(
        yw_core::yubikey::plan::CardSlot,
        yw_core::yubikey::connect::KeyUse,
    )],
    expected: &HwKeyRecord,
    records: &[HwKeyRecord],
) -> Result<Enrolled, CardJobError> {
    on_serial_connect(source, serial, &mut |transport| {
        yw_core::yubikey::connect::connect_card(transport, MODE, serial, choices, expected, records)
    })
}

/// The optional ownership check of the connect flow (`yubikey::connect::verify_pin`: one
/// VERIFY of the user PIN of the applet holding `curve` keys on card `serial`).
///
/// # Errors
///
/// [`CardJobError::NoCard`], [`CardJobError::Card`] (`WrongCard`, wrong PIN with the tries
/// left, blocked, `PinFormat` for the factory PIN which is never sent).
pub fn verify_card_pin(
    source: &mut dyn CardSource,
    serial: u32,
    curve: Curve,
    pin: &[u8],
) -> Result<(), CardJobError> {
    on_serial_any(source, serial, &mut |transport, _| {
        yw_core::yubikey::connect::verify_pin(transport, MODE, serial, curve, pin)
    })
}

/// "슬롯 구성 바꾸기" of the inserted card `record.serial` (spec/10 §15.1,
/// `yubikey::manage::reslot_card`): the new `OpenPGP` keys from `seed`, read back and compared;
/// the new record and whether the factory admin PIN worked.
///
/// # Errors
///
/// [`CardJobError::NoCard`], [`CardJobError::Card`] (`WrongCard`), [`CardJobError::Enrol`].
pub fn reslot_card(
    source: &mut dyn CardSource,
    seed: &[u8; 64],
    record: &HwKeyRecord,
    openpgp: &[PlannedSlot],
    others: &[HwKeyRecord],
    (admin_pin, last_try): (&[u8], bool),
) -> Result<Enrolled, CardJobError> {
    on_serial_enrol(
        source,
        record.serial,
        (true, false),
        Reach::Contact,
        &mut |transport, _| {
            admin_guard(transport, last_try)?;
            yw_core::yubikey::manage::reslot_card(
                transport, MODE, seed, record, openpgp, others, admin_pin,
            )
        },
    )
}

/// "`YubiKey` 비우기" of the inserted card `record.serial` (spec/10 §15.2–§15.3,
/// `yubikey::manage::clear_card`).
///
/// # Errors
///
/// [`CardJobError::NoCard`], [`CardJobError::Card`] (`WrongCard`), [`CardJobError::Enrol`]
/// (identification).
pub fn clear_card(
    source: &mut dyn CardSource,
    record: &HwKeyRecord,
    plan: yw_core::yubikey::manage::ClearPlan,
    (admin_pin, last_try): (&[u8], bool),
    (piv_pin, piv_last_try): (&[u8], bool),
) -> Result<yw_core::yubikey::manage::ClearReport, CardJobError> {
    let challenge = fresh_challenge()?;
    on_serial_enrol(
        source,
        record.serial,
        (plan.openpgp.is_some(), plan.piv.is_some()),
        Reach::Contact,
        &mut |transport, cipher| {
            if !admin_pin.is_empty() {
                admin_guard(transport, last_try)?;
            }
            if !piv_pin.is_empty() {
                pin_guard(transport, piv_last_try)?;
            }
            let auth = yw_core::yubikey::manage::ClearAuth {
                admin_pin,
                piv_pin,
                cipher: Some(cipher),
                challenge,
            };
            yw_core::yubikey::manage::clear_card(transport, MODE, record, plan, &auth)
        },
    )
}

/// The emulator as a card source (tests of the key worker and the app). Always compiled and
/// public, hidden from the docs (2026-11-17, spec/15 §11.4 S2; before, `cfg(test)`): the tests
/// that use it move to another crate, and `cfg(test)` does not cross crates. Only test code
/// constructs it (the yw-app source scan `mock_source_is_built_only_by_tests`); the key worker
/// gets the PC/SC source from `main.rs`.
#[doc(hidden)]
pub struct MockSource {
    /// The inserted emulated cards.
    pub cards: std::sync::Arc<std::sync::Mutex<Vec<yw_core::yubikey::mock::MockCard>>>,
}

impl std::fmt::Debug for MockSource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("MockSource").finish_non_exhaustive()
    }
}

/// One job on an emulated card: as with the PC/SC transport, a job that sent an instruction of
/// `yubikey::needs_reset` ends with a warm reset of the card.
struct MockJob<'c> {
    card: &'c mut yw_core::yubikey::mock::MockCard,
    reset: bool,
}

impl CardTransport for MockJob<'_> {
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, CardError> {
        if yw_core::yubikey::needs_reset(command) {
            self.reset = true;
        }
        self.card.transmit(command)
    }

    /// The emulator's link (2026-12-08 A6-2 review: a wrapper forwards `link`, yw-android
    /// source check `every_card_transport_wrapper_forwards_its_link`; the emulator is a contact
    /// card, so nothing changes).
    fn link(&self) -> CardLink {
        self.card.link()
    }
}

impl CardSource for MockSource {
    fn each_card(&mut self, visit: &mut CardVisit<'_>) -> Result<(), CardError> {
        let mut cards = self.cards.lock().map_err(|_| CardError::Internal)?;
        if cards.is_empty() {
            return Err(CardError::Transport(TransportFault::NoCard));
        }
        for card in cards.iter_mut() {
            let mut job = MockJob { card, reset: false };
            let stop = visit(&mut job, &yw_core::yubikey::mock::ToyCipher);
            if job.reset {
                job.card.warm_reset();
            }
            if stop {
                break;
            }
        }
        Ok(())
    }
}

/// A card source with no readers: every visit is `NoReader`, as on a PC without a smart-card
/// reader. The source of tests that run the key worker on real wallet files but use no card
/// (2026-11-17 S2 review: before, they got the PC/SC readers of the machine through
/// `store::WinKeyPlatform::deps`; now only `main.rs` gets those, which the yw-app source scan
/// `pcsc_readers_only_from_main` checks). Always compiled for the same reason as the emulator
/// source; it reaches no card, so it needs no scan of its own.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Default)]
pub struct NoReaders;

impl CardSource for NoReaders {
    fn each_card(&mut self, _visit: &mut CardVisit<'_>) -> Result<(), CardError> {
        Err(CardError::Transport(TransportFault::NoReader))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use yw_core::lang::Lang;
    use yw_core::yubikey::mock::MockCard;
    use yw_core::yubikey::openpgp::{self, OpenPgp};
    use yw_core::yubikey::plan::PgpKey;
    use yw_core::yubikey::{CardTransport, apdu};

    use super::{CardSource, MODE, MockSource};

    /// spec/10 §9.1 (2026-11-10): a blocked PIN of a key without recovery words that only one
    /// card holds never advises a reset (it would destroy the key); with recovery words it
    /// does; a backup card is named; the admin PIN says signing goes on.
    #[test]
    fn a_blocked_pin_of_a_key_without_words_never_advises_a_reset() {
        use yw_core::bip32::path::AccountIndex;
        use yw_core::yubikey::plan::{CardSlot, KeyRole, PinPolicy, TouchPolicy};
        use yw_core::yubikey::record::{HwKeyRecord, HwPublicKey, RecordedSlot};
        use yw_core::yubikey::{CardError, Firmware};

        use super::{PinContext, PinKind};
        fn kind_text(kind: PinKind, context: &PinContext) -> String {
            kind.error_text_in(Lang::Ko, CardError::PinBlocked, context)
        }
        let record = |serial: u32, index: u32, known: bool| HwKeyRecord {
            serial,
            firmware: Firmware::new(5, 7, 4),
            fingerprint: [0; 4],
            slots: vec![RecordedSlot {
                slot: CardSlot::OpenPgp(PgpKey::Sig),
                role: KeyRole::Evm {
                    index: AccountIndex::new(index).unwrap(),
                    btc: None,
                },
                touch: TouchPolicy::Always,
                pin: PinPolicy::NotApplicable,
                public: HwPublicKey::Secp256k1([2; 33]),
                path_known: known,
            }],
        };
        let blocked = |records: &[HwKeyRecord], kind: PinKind| {
            kind_text(kind, &PinContext::of(records, &[], 7_700_001, kind))
        };
        let alone = [record(7_700_001, 900, false)];
        let text = blocked(&alone, PinKind::OpenPgpUser);
        assert!(text.contains("초기화하지 마세요"), "{text}");
        assert!(!text.contains("초기화 뒤"), "{text}");
        assert!(text.contains("ykman openpgp access unblock-pin"));
        let words = [record(7_700_001, 0, true)];
        assert!(blocked(&words, PinKind::OpenPgpUser).contains("같은 복구 단어로 다시 등록"));
        let backed = [record(7_700_001, 900, false), record(7_700_002, 900, false)];
        assert!(
            blocked(&backed, PinKind::OpenPgpUser)
                .ends_with("백업 YubiKey #7700002로 계속 서명할 수 있습니다.")
        );
        // A named backup card (2026-11-15): its name with the serial, the particle of the name.
        let names = [(7_700_002, "메인".to_owned())];
        assert!(
            kind_text(
                PinKind::OpenPgpUser,
                &PinContext::of(&backed, &names, 7_700_001, PinKind::OpenPgpUser)
            )
            .ends_with("백업 YubiKey 메인 (#7700002)으로 계속 서명할 수 있습니다.")
        );
        assert_eq!(super::card_label(&names, 7_700_002), "메인 (#7700002)");
        assert_eq!(super::card_label(&names, 7_700_001), "#7700001");
        assert!(
            blocked(&words, PinKind::OpenPgpAdmin)
                .contains("서명은 지금처럼 OpenPGP PIN으로 됩니다")
        );
        // Without a context (a card not enrolled) the general sentence stays.
        assert_eq!(
            PinKind::OpenPgpUser.error_text(Lang::Ko, CardError::PinBlocked),
            kind_text(PinKind::OpenPgpUser, &PinContext::default())
        );
        // English (spec/14): no Hangul, the backup card still named.
        let english = PinKind::OpenPgpUser.error_text_in(
            Lang::En,
            CardError::PinBlocked,
            &PinContext::of(&backed, &[], 7_700_001, PinKind::OpenPgpUser),
        );
        assert!(
            english.ends_with(" Backup YubiKey #7700002 can keep signing."),
            "{english}"
        );
        assert!(!yw_core::lang::has_hangul(&english));
    }

    /// Every catalogue entry of the card glue keeps its placeholders and has English without
    /// Hangul; the PIN counter lines and errors have no Hangul in English (spec/14).
    #[test]
    fn english_card_glue_texts_have_no_korean() {
        use super::{PinCounters, PinKind, PinTarget};
        use yw_core::lang::{has_hangul, placeholders};
        use yw_core::yubikey::CardError;
        for entry in super::text::ALL {
            assert!(!has_hangul(entry.en), "{}", entry.name);
            for index in 0..entry.args {
                assert!(
                    placeholders(entry.ko).contains(&index)
                        || placeholders(entry.en).contains(&index),
                    "{}",
                    entry.name
                );
            }
        }
        let counters = PinCounters {
            serial: 7,
            pw1: Some(0),
            pw3: Some(1),
            piv_pin: Some(3),
            puk: Some(2),
        };
        let kinds = [
            PinKind::OpenPgpUser,
            PinKind::OpenPgpAdmin,
            PinKind::PivPin,
            PinKind::PivPuk,
        ];
        for line in counters.lines(Lang::En, &kinds) {
            assert!(!has_hangul(&line), "{line}");
        }
        assert_eq!(
            counters.lines(Lang::En, &[PinKind::PivPin]),
            vec!["PIV PIN: 3 tries left".to_owned()]
        );
        for kind in kinds {
            for error in [
                CardError::WrongPin { retries: 1 },
                CardError::WrongPin { retries: 2 },
                CardError::PinBlocked,
                CardError::MultipleCards,
            ] {
                assert!(!has_hangul(&kind.error_text(Lang::En, error)));
            }
        }
        for target in [
            PinTarget::OpenPgpUser,
            PinTarget::OpenPgpAdmin,
            PinTarget::PivPin,
            PinTarget::PivPuk,
        ] {
            assert!(!has_hangul(target.name(Lang::En)));
            assert!(!has_hangul(target.change_title(Lang::En)));
            assert!(!has_hangul(target.rule(Lang::En)));
        }
        assert!(!has_hangul(&super::CardJobError::NoCard.text_in(Lang::En)));
    }

    /// spec/10 §9.3 (2026-11-16): "PIN 하나로 통일" with an empty current value on a card whose
    /// PIV PIN is no longer the factory value sends nothing (before, every attempt spent a PIV
    /// PIN try); a PUK still at the factory value gets it even when a current value is given.
    #[test]
    fn unifying_from_factory_values_never_spends_a_try_of_a_changed_piv_pin() {
        use yw_core::yubikey::CardError;

        use super::{DefaultsStep, LastTries};
        let mut card = MockCard::new(7_700_010);
        card.piv_pin = b"24681357".to_vec();
        let cards = Arc::new(Mutex::new(vec![card]));
        let mut source = MockSource {
            cards: Arc::clone(&cards),
        };
        let mut unify = |current: &[u8]| {
            super::set_pins(
                &mut source,
                7_700_010,
                (true, true),
                (current, b"97531864"),
                LastTries::default(),
            )
            .unwrap()
        };
        let report = unify(b"");
        assert!(report.done.is_empty());
        assert_eq!(
            report.failed,
            Some((DefaultsStep::PivPin, CardError::NotFactory))
        );
        assert_eq!(cards.lock().unwrap()[0].piv_retries, 3);
        let report = unify(b"24681357");
        assert_eq!(
            report.done[..2],
            [DefaultsStep::PivPin, DefaultsStep::PivPuk]
        );
        let card = &cards.lock().unwrap()[0];
        assert_eq!(card.piv_puk, b"97531864");
        assert_eq!(card.piv_puk_retries, 3);
    }

    /// spec/10 §5.1: the PIN check is a card job of its own before the signing job. A program
    /// that gets the reader in between (or after any job) and sends PSO:CDS without SELECT or
    /// VERIFY gets no signature — also from a factory card, whose PW1 stays valid.
    #[test]
    fn a_card_job_that_verified_a_pin_leaves_nothing_verified() {
        let mut card = MockCard::new(7_700_009);
        assert!(!card.pw1_single_use);
        card.pgp_attributes[0] = openpgp::secp256k1_attributes();
        card.pgp_keys[0] = Some([7; 32]);
        let cards = Arc::new(Mutex::new(vec![card]));
        let mut source = MockSource {
            cards: Arc::clone(&cards),
        };
        let other_program_signs = || {
            let frames = apdu::encode(&openpgp::sign(PgpKey::Sig, &[9; 32]), MODE).unwrap();
            let answer = cards.lock().unwrap()[0].transmit(&frames[0]).unwrap();
            answer.ends_with(&[0x90, 0x00])
        };
        // The PIN check (`sign::check_pin`): SELECT, reads, VERIFY 81.
        source
            .each_card(&mut |transport, _| {
                let mut session = OpenPgp::open(transport, MODE).unwrap();
                assert_eq!(session.verify(PgpKey::Sig.pw(), b"123456"), Ok(()));
                true
            })
            .unwrap();
        assert!(!other_program_signs());
        // The signing job: VERIFY 81 and PSO:CDS; the factory PW1 would stay valid after it.
        source
            .each_card(&mut |transport, _| {
                let mut session = OpenPgp::open(transport, MODE).unwrap();
                assert!(
                    session
                        .sign_digest(PgpKey::Sig, b"123456", &[1; 32])
                        .is_ok()
                );
                true
            })
            .unwrap();
        assert!(!other_program_signs());
    }

    /// spec/07 §20.5 (E8): a dApp transaction of a `YubiKey` Solana account has the card's Solana
    /// role, so `card_begin` takes it to the card; a software account has none.
    #[test]
    fn dapp_transactions_of_a_yubikey_account_go_to_the_card() {
        use yw_core::approval::{Signer, SigningPayload};
        use yw_core::bip32::path::AccountIndex;
        use yw_core::slip10::SolKeySource;
        use yw_core::sol::dapp::{SolSendOptions, SolTxMode, SolTxPayload};
        use yw_core::yubikey::plan::KeyRole;
        let index = AccountIndex::new(2).unwrap();
        let payload = |source| {
            SigningPayload::SolTx(Box::new(SolTxPayload {
                source,
                public: [7; 32],
                mode: SolTxMode::SignOnly,
                options: SolSendOptions::default(),
                items: Vec::new(),
            }))
        };
        assert_eq!(
            super::role_of(
                &Signer::FromPayload,
                &payload(SolKeySource::Hardware(index))
            ),
            Some(KeyRole::Sol { index })
        );
        assert_eq!(
            super::role_of(
                &Signer::FromPayload,
                &payload(SolKeySource::Standard(index))
            ),
            None
        );
    }

    /// 2026-12-08 A6-1 (spec/15 §10): a card wait stops exactly while a `Lock` or `Shutdown`
    /// waits in the key queue, whatever else is queued.
    #[test]
    fn a_card_wait_stops_while_a_lock_waits() {
        use crate::events::{KeyJob, KeyQueue};
        use std::sync::Arc;

        let queue = Arc::new(KeyQueue::default());
        let stop = super::CardStop::new(Arc::clone(&queue));
        assert!(!stop.stopped(), "an empty queue");
        queue.push(1, KeyJob::Load);
        assert!(!stop.stopped(), "another job");
        queue.stop_card();
        assert!(stop.stopped(), "signing was cancelled");
        queue
            .managing_card
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(!stop.stopped(), "the management job has no signing ticket");
        queue.push(2, KeyJob::Lock);
        assert!(stop.stopped(), "a lock waits");
        assert!(format!("{stop:?}").contains("stopped: true"));
        while !queue.is_empty() {
            let _ = queue.pop();
        }
        assert!(!stop.stopped(), "the lock ran");
        queue.push(3, KeyJob::Shutdown);
        assert!(stop.stopped(), "a shutdown waits");
    }
}

/// A one-tap card source over the emulator for the tests (2026-12-08 A6-2): like Android's
/// source (yw-android `card_io`), one [`CardSource::each_card`] is one card session on the first
/// card — reset when it begins and, after a frame of `yubikey::needs_reset`, when it ends —
/// with the link it says, a [`CardStop`] asked before the card and before every frame until the
/// first reset-needing frame, and a card that leaves on cue: every frame from then on fails with
/// [`CardError::CardRemoved`] (never sent again).
#[cfg(test)]
pub(crate) mod tap {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use yw_core::yubikey::mock::MockCard;
    use yw_core::yubikey::{CardError, CardLink, CardTransport, TransportFault, needs_reset};

    use super::{CardSource, CardStop, CardVisit};

    /// When the card leaves.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Leave {
        /// Never.
        Never,
        /// As the first frame with this instruction goes out (it never reaches the card).
        On(u8),
        /// Right after the first frame with this instruction was answered.
        After(u8),
        /// The first frame with this instruction reaches the card but its answer is lost to a
        /// transport failure (a timed-out exchange, 2026-12-08 A6-2 review).
        Fail(u8),
    }

    pub(crate) struct TapSource {
        pub(crate) cards: Arc<Mutex<Vec<MockCard>>>,
        /// The card the person brings (an index into `cards`).
        pub(crate) card: usize,
        pub(crate) link: CardLink,
        pub(crate) sessions: Arc<AtomicUsize>,
        pub(crate) leave: Leave,
        pub(crate) stop: Option<CardStop>,
        /// The instruction of every frame that went out (a lock of its own: the card's is held
        /// during the session).
        pub(crate) sent: Arc<Mutex<Vec<u8>>>,
    }

    impl TapSource {
        pub(crate) fn new(cards: &Arc<Mutex<Vec<MockCard>>>, link: CardLink) -> Self {
            Self {
                cards: Arc::clone(cards),
                card: 0,
                link,
                sessions: Arc::new(AtomicUsize::new(0)),
                leave: Leave::Never,
                stop: None,
                sent: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    struct TapJob<'c> {
        card: &'c mut MockCard,
        link: CardLink,
        leave: Leave,
        stop: Option<&'c CardStop>,
        committed: bool,
        gone: Option<CardError>,
        sent: &'c Mutex<Vec<u8>>,
    }

    impl CardTransport for TapJob<'_> {
        fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, CardError> {
            if let Some(error) = self.gone {
                return Err(error);
            }
            if !self.committed && self.stop.is_some_and(CardStop::stopped) {
                let error = CardError::Transport(TransportFault::NoCard);
                self.gone = Some(error);
                return Err(error);
            }
            let ins = command.get(1).copied();
            if let Leave::On(cue) = self.leave
                && ins == Some(cue)
            {
                self.gone = Some(CardError::CardRemoved);
                return Err(CardError::CardRemoved);
            }
            self.committed |= needs_reset(command);
            if let (Ok(mut sent), Some(ins)) = (self.sent.lock(), ins) {
                sent.push(ins);
            }
            let answer = self.card.transmit(command);
            if let Leave::After(cue) = self.leave
                && ins == Some(cue)
            {
                self.gone = Some(CardError::CardRemoved);
            }
            if let Leave::Fail(cue) = self.leave
                && ins == Some(cue)
            {
                let error = CardError::Transport(TransportFault::Io);
                self.gone = Some(error);
                return Err(error);
            }
            answer
        }

        fn link(&self) -> CardLink {
            self.link
        }
    }

    /// The card source of a card signing test of the key worker (2026-12-08 A6-2): the emulator
    /// source as Windows' PC/SC for `None`, else one tap of card `card` over `link`, with its
    /// session count.
    pub(crate) fn source(
        cards: &Arc<Mutex<Vec<MockCard>>>,
        tap: Option<(CardLink, usize)>,
    ) -> (Box<dyn CardSource>, Arc<AtomicUsize>) {
        match tap {
            None => (
                Box::new(super::MockSource {
                    cards: Arc::clone(cards),
                }),
                Arc::new(AtomicUsize::new(0)),
            ),
            Some((link, card)) => {
                let mut source = TapSource::new(cards, link);
                source.card = card;
                let sessions = Arc::clone(&source.sessions);
                (Box::new(source), sessions)
            }
        }
    }

    impl CardSource for TapSource {
        fn one_tap(&self) -> bool {
            true
        }

        fn each_card(&mut self, visit: &mut CardVisit<'_>) -> Result<(), CardError> {
            if self.stop.as_ref().is_some_and(CardStop::stopped) {
                return Err(CardError::Transport(TransportFault::NoCard));
            }
            let mut cards = self.cards.lock().map_err(|_| CardError::Internal)?;
            let Some(card) = cards.get_mut(self.card) else {
                return Err(CardError::Transport(TransportFault::NoCard));
            };
            self.sessions.fetch_add(1, Ordering::SeqCst);
            card.warm_reset();
            let mut job = TapJob {
                card,
                link: self.link,
                leave: self.leave,
                stop: self.stop.as_ref(),
                committed: false,
                gone: None,
                sent: &self.sent,
            };
            let _ = visit(&mut job, &yw_core::yubikey::mock::ToyCipher);
            if job.committed {
                job.card.warm_reset();
            }
            Ok(())
        }
    }
}

/// One tap = one job and the NFC rules (2026-12-08 A6-2, spec/15 §10, spec/10 §5.1, §9.2).
#[cfg(test)]
mod one_tap_tests {
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};

    use yw_core::bip32::path::AccountIndex;
    use yw_core::yubikey::mock::MockCard;
    use yw_core::yubikey::plan::{CardSlot, KeyRole, PgpKey, PivSlot, PlannedSlot};
    use yw_core::yubikey::record::HwKeyRecord;
    use yw_core::yubikey::{CardError, CardLink, TransportFault};

    use super::tap::{Leave, TapSource};
    use super::{CardJobError, CardSigner, CardStop, EnrolSecrets, MockSource, card_job};

    const SERIAL: u32 = 7_700_021;
    const VERIFY: u8 = 0x20;
    /// `OpenPGP` PSO (sign) and INTERNAL AUTHENTICATE, PIV GENERAL AUTHENTICATE.
    const SIGN: [u8; 3] = [0x2A, 0x88, 0x87];

    fn evm() -> KeyRole {
        KeyRole::Evm {
            index: AccountIndex::ZERO,
            btc: None,
        }
    }

    fn sol() -> KeyRole {
        KeyRole::Sol {
            index: AccountIndex::ZERO,
        }
    }

    /// An emulated card with an EVM key (`OpenPGP` SIG) and a Solana key (PIV 82), enrolled.
    fn enrolled() -> (Arc<Mutex<Vec<MockCard>>>, Vec<HwKeyRecord>) {
        let cards = Arc::new(Mutex::new(vec![MockCard::new(SERIAL)]));
        let enrolled = super::enrol_card_serial(
            &mut MockSource {
                cards: Arc::clone(&cards),
            },
            SERIAL,
            &[7; 64],
            &[
                PlannedSlot::recommended(CardSlot::OpenPgp(PgpKey::Sig), evm()),
                PlannedSlot::recommended(CardSlot::Piv(PivSlot::new(0x82).unwrap()), sol()),
            ],
            &[],
            &EnrolSecrets {
                admin_pin: b"12345678",
                management_key: &yw_core::yubikey::piv::DEFAULT_MANAGEMENT_KEY,
                piv_pin: b"",
                admin_last_try: false,
                piv_last_try: false,
                overwrite: false,
            },
        )
        .unwrap();
        cards.lock().unwrap()[0].log.clear();
        (cards, vec![enrolled.record])
    }

    fn log(cards: &Arc<Mutex<Vec<MockCard>>>) -> Vec<u8> {
        cards.lock().unwrap()[0]
            .log
            .iter()
            .map(|[_, ins, _, _]| *ins)
            .collect()
    }

    /// The signatures a job makes.
    #[derive(Clone, Copy, Debug)]
    enum Sigs {
        Evm,
        Sol,
        /// Bitcoin inputs (secp256k1 on `OpenPGP`).
        Btc(usize),
    }

    fn sign(signer: &mut CardSigner<'_>, sigs: Sigs) -> Result<usize, CardJobError> {
        match sigs {
            Sigs::Evm => signer.evm([3; 32]).map(|_| 1),
            Sigs::Sol => signer.sol(b"one tap").map(|_| 1),
            Sigs::Btc(inputs) => {
                for input in 0..inputs {
                    signer.btc([u8::try_from(input).unwrap(); 32])?;
                }
                Ok(inputs)
            }
        }
    }

    /// Every signing path on NFC and on USB-C: one card session; the PIN's VERIFY is sent
    /// before the job runs and before any signature; nothing written; the job ran once on the
    /// session signer and made every signature.
    #[test]
    fn a_tap_job_is_one_session_with_verify_before_every_signature() {
        for link in [CardLink::Nfc, CardLink::Contact] {
            for (role, sigs) in [
                (evm(), Sigs::Evm),
                (sol(), Sigs::Sol),
                (evm(), Sigs::Btc(1)),
                (evm(), Sigs::Btc(3)),
            ] {
                let (cards, records) = enrolled();
                let mut source = TapSource::new(&cards, link);
                let sessions = Arc::clone(&source.sessions);
                let sent = Arc::clone(&source.sent);
                let mut runs = 0;
                let made = card_job(
                    &mut source,
                    &records,
                    role,
                    (b"123456", None),
                    &mut yw_core::yubikey::nonce::NonceRecord::default(),
                    &mut |signer| {
                        runs += 1;
                        assert!(matches!(signer, CardSigner::Session { .. }));
                        // The PIN was checked before the job (the approval is spent in it).
                        let before = sent.lock().unwrap().clone();
                        assert!(before.contains(&VERIFY), "{link:?} {sigs:?}");
                        assert!(!before.iter().any(|ins| SIGN.contains(ins)));
                        sign(signer, sigs)
                    },
                )
                .unwrap()
                .unwrap();
                let expected = match sigs {
                    Sigs::Btc(inputs) => inputs,
                    _ => 1,
                };
                assert_eq!((runs, made), (1, expected), "{link:?} {sigs:?}");
                assert_eq!(
                    sessions.load(Ordering::SeqCst),
                    1,
                    "one tap {link:?} {sigs:?}"
                );
                let ins = log(&cards);
                let first_verify = ins.iter().position(|ins| *ins == VERIFY).unwrap();
                let first_sign = ins.iter().position(|ins| SIGN.contains(ins)).unwrap();
                assert!(first_verify < first_sign, "{link:?} {sigs:?} {ins:02X?}");
                assert_eq!(
                    ins.iter().filter(|ins| SIGN.contains(ins)).count(),
                    expected,
                    "every signature made"
                );
                assert!(
                    !cards.lock().unwrap()[0].saw_write(),
                    "signing writes nothing"
                );
            }
        }
    }

    /// Windows (the emulator source, as PC/SC) is unchanged: the PIN check is a session of its
    /// own and each signature another, with its own VERIFY.
    #[test]
    fn the_windows_source_keeps_a_session_per_signature() {
        let (cards, records) = enrolled();
        let made = card_job(
            &mut MockSource {
                cards: Arc::clone(&cards),
            },
            &records,
            evm(),
            (b"123456", None),
            &mut yw_core::yubikey::nonce::NonceRecord::default(),
            &mut |signer| {
                assert!(matches!(signer, CardSigner::Sessions { .. }));
                sign(signer, Sigs::Btc(2))
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(made, 2);
        let ins = log(&cards);
        assert_eq!(
            ins.iter().fold(0, |n, ins| n + usize::from(*ins == VERIFY)),
            3,
            "{ins:02X?}"
        );
    }

    /// 2026-12-13 (A7-13, spec/10 §6.6): a card that signs two different digests with one nonce.
    /// On the Windows source and on a tap (NFC and USB-C), for EVM and Bitcoin signatures alike:
    /// the same digest signed again is no repeat; the second digest's signature is refused
    /// (`NonceRepeated`, never returned) and blocks the key; the key's next job sends nothing.
    #[test]
    fn a_repeated_card_nonce_is_refused_and_blocks_the_key() {
        use yw_core::yubikey::nonce::NonceRecord;
        for tap in [None, Some(CardLink::Nfc), Some(CardLink::Contact)] {
            // 2026-12-14 (A7-13 review): PIV Ed25519 (Solana) too, a card repeating `R`.
            for sigs in [Sigs::Evm, Sigs::Btc(1), Sigs::Sol] {
                let (cards, records) = enrolled();
                cards.lock().unwrap()[0].repeat_nonce = true;
                let mut nonces = NonceRecord::default();
                let role = if matches!(sigs, Sigs::Sol) {
                    sol()
                } else {
                    evm()
                };
                let run = |nonces: &mut NonceRecord, digests: &[[u8; 32]]| {
                    let mut windows = MockSource {
                        cards: Arc::clone(&cards),
                    };
                    let mut tapped = tap.map(|link| TapSource::new(&cards, link));
                    let source: &mut dyn super::CardSource = match tapped.as_mut() {
                        Some(tapped) => tapped,
                        None => &mut windows,
                    };
                    card_job(
                        source,
                        &records,
                        role,
                        (b"123456", None),
                        nonces,
                        &mut |signer| {
                            for digest in digests {
                                match sigs {
                                    Sigs::Btc(_) => {
                                        signer.btc(*digest)?;
                                    }
                                    Sigs::Evm => {
                                        signer.evm(*digest)?;
                                    }
                                    Sigs::Sol => {
                                        signer.sol(digest)?;
                                    }
                                }
                            }
                            Ok::<(), CardJobError>(())
                        },
                    )
                };
                run(&mut nonces, &[[1; 32]]).unwrap().unwrap();
                run(&mut nonces, &[[1; 32], [1; 32]]).unwrap().unwrap();
                assert_eq!(
                    run(&mut nonces, &[[2; 32]]).unwrap(),
                    Err(CardJobError::NonceRepeated),
                    "{tap:?} {sigs:?}"
                );
                assert!(nonces.take_changed());
                cards.lock().unwrap()[0].log.clear();
                assert_eq!(
                    run(&mut nonces, &[[3; 32]]).map(|_| ()),
                    Err(CardJobError::NonceRepeated)
                );
                assert!(log(&cards).is_empty(), "no frame for a blocked key");
                assert!(
                    !CardJobError::NonceRepeated
                        .text_in(yw_core::lang::Lang::En)
                        .is_empty()
                );
            }
        }
        // A card that does not repeat its nonce signs many digests into one record.
        let (cards, records) = enrolled();
        let mut nonces = NonceRecord::default();
        let digests: Vec<[u8; 32]> = (1..=12).map(|n| [n; 32]).collect();
        card_job(
            &mut MockSource {
                cards: Arc::clone(&cards),
            },
            &records,
            evm(),
            (b"123456", None),
            &mut nonces,
            &mut |signer| {
                for digest in &digests {
                    signer.btc(*digest)?;
                    signer.evm(*digest)?;
                }
                Ok::<(), CardJobError>(())
            },
        )
        .unwrap()
        .unwrap();
        assert!(nonces.take_changed());
        assert_eq!(nonces.blocked_keys(), 0);
    }

    /// 2026-12-13 (A7-13, spec/10 §2, §10): a card signing approval whose key is on an `OpenPGP`
    /// card before firmware 5.7.0 (YSA-2024-03) gets the High warning Y01 naming the card; a
    /// 5.7.x card, a PIV Ed25519 key and a software signer get nothing; a level only rises.
    #[test]
    fn a_card_before_5_7_adds_the_high_warning_y01() {
        use yw_core::approval::{
            AccountRef, ApprovalDisplay, ApprovalDraft, ApprovalId, ApprovalKind, ApprovalOrigin,
            ChainRef, RiskLevel, Signer, SigningPayload, SimulationBinding,
        };
        use yw_core::vault::EvmKeySource;
        let draft = |signer: Signer, warnings| ApprovalDraft {
            id: ApprovalId([1; 16]),
            origin: ApprovalOrigin::App,
            chain: ChainRef::Evm {
                chain_id: 1,
                genesis: [0; 32],
            },
            account: AccountRef::Evm(yw_core::evm::Address::from_bytes([0; 20])),
            signer,
            kind: ApprovalKind::EvmPersonalSign,
            payload: SigningPayload::EvmPersonal(b"x".to_vec()),
            display: ApprovalDisplay::new(
                yw_core::lang::Lang::En,
                "title".to_owned(),
                Vec::new(),
                warnings,
            )
            .unwrap(),
            simulation: SimulationBinding::NotApplicable,
        };
        let card = Signer::Evm(EvmKeySource::Hardware(AccountIndex::ZERO));
        let (_, mut records) = enrolled();
        let role = super::role_of(&card, &SigningPayload::EvmPersonal(Vec::new()));
        assert_eq!(role, Some(evm()));
        // 5.7.4 (the emulator): unchanged.
        let mut shown = draft(card, Vec::new());
        assert!(super::decorate_card_firmware(&mut shown, &records, role));
        assert_eq!(shown, draft(card, Vec::new()));
        // 5.4.3: Y01, High, with the card and its firmware.
        records[0].firmware = yw_core::yubikey::Firmware::new(5, 4, 3);
        assert_eq!(super::eucleak_cards(&records, evm()).len(), 1);
        assert!(
            super::eucleak_cards(&records, sol()).is_empty(),
            "PIV Ed25519"
        );
        assert!(super::decorate_card_firmware(&mut shown, &records, role));
        assert_eq!(shown.display.risk, RiskLevel::High);
        assert!(shown.display.ack_required);
        let warning = &shown.display.warnings[0];
        assert_eq!(warning.rule, yw_core::evm::risk::Y01);
        assert!(
            warning
                .text
                .ends_with(&format!("YubiKey #{SERIAL} firmware 5.4.3")),
            "{}",
            warning.text
        );
        // A software signer: nothing.
        let software = Signer::Evm(EvmKeySource::Derived(AccountIndex::ZERO));
        let mut plain = draft(software, Vec::new());
        assert!(super::decorate_card_firmware(
            &mut plain,
            &records,
            super::role_of(&software, &SigningPayload::EvmPersonal(Vec::new()))
        ));
        assert_eq!(plain, draft(software, Vec::new()));
        // A Blocked request stays Blocked.
        let blocked =
            yw_core::evm::risk::warning(yw_core::lang::Lang::En, yw_core::evm::risk::E05, None);
        let mut hard = draft(card, vec![blocked]);
        assert!(super::decorate_card_firmware(&mut hard, &records, role));
        assert_eq!(hard.display.risk, RiskLevel::Blocked);
        assert_eq!(hard.display.warnings.len(), 2);
        // 2026-12-14 (A7-13 review): a full list of a `WalletConnect` request keeps its C04
        // (spec/13 §7) and gets Y01; a less severe other warning gives way.
        let lang = yw_core::lang::Lang::En;
        let mut full: Vec<_> = (0..yw_core::approval::MAX_DISPLAY_WARNINGS - 1)
            .map(|n| {
                yw_core::evm::risk::warning(lang, yw_core::evm::risk::E30, Some(&format!("{n}")))
            })
            .collect();
        full.push(yw_core::evm::risk::warning(
            lang,
            yw_core::evm::risk::C04,
            None,
        ));
        let mut wc = draft(card, full);
        assert!(super::decorate_card_firmware(&mut wc, &records, role));
        let rules: Vec<_> = wc.display.warnings.iter().map(|w| w.rule).collect();
        assert_eq!(rules.len(), yw_core::approval::MAX_DISPLAY_WARNINGS);
        assert!(
            rules.contains(&yw_core::evm::risk::C04),
            "the Verify warning stays"
        );
        assert!(rules.contains(&yw_core::evm::risk::Y01));
    }

    /// 2026-12-14 (A7-13 review, spec/10 §6.6): the single card signatures (tests and the
    /// `-DeviceTest` loopback) are checked against the nonce record too: a repeat is never
    /// returned and a blocked key sends no frame; EVM, Bitcoin and Solana (PIV Ed25519).
    #[test]
    fn single_card_signatures_check_the_nonce_record() {
        use yw_core::yubikey::nonce::NonceRecord;
        let (cards, records) = enrolled();
        cards.lock().unwrap()[0].repeat_nonce = true;
        let mut source = MockSource {
            cards: Arc::clone(&cards),
        };
        let mut nonces = NonceRecord::default();
        let pin = b"123456";
        super::sign_evm_digest(
            &mut source,
            &records,
            AccountIndex::ZERO,
            pin,
            [1; 32],
            &mut nonces,
        )
        .unwrap();
        assert_eq!(
            super::sign_evm_digest(
                &mut source,
                &records,
                AccountIndex::ZERO,
                pin,
                [2; 32],
                &mut nonces
            ),
            Err(CardJobError::NonceRepeated)
        );
        cards.lock().unwrap()[0].log.clear();
        assert_eq!(
            super::sign_btc_sighash(&mut source, &records, evm(), pin, [3; 32], &mut nonces),
            Err(CardJobError::NonceRepeated)
        );
        assert!(log(&cards).is_empty(), "no frame for a blocked key");
        super::sign_sol_message(
            &mut source,
            &records,
            AccountIndex::ZERO,
            pin,
            b"one",
            &mut nonces,
        )
        .unwrap();
        assert_eq!(
            super::sign_sol_message(
                &mut source,
                &records,
                AccountIndex::ZERO,
                pin,
                b"two",
                &mut nonces
            ),
            Err(CardJobError::NonceRepeated)
        );
        assert_eq!(nonces.blocked_keys(), 2);
    }

    /// A card that asks one touch per session (P0-17's reading): one tap asks it once for
    /// three inputs; the Windows source asks for each.
    #[test]
    fn a_touch_per_session_card_is_touched_once_per_tap() {
        for tap in [true, false] {
            let (cards, records) = enrolled();
            cards.lock().unwrap()[0].touch_per_session = true;
            let mut tapped = TapSource::new(&cards, CardLink::Nfc);
            let mut windows = MockSource {
                cards: Arc::clone(&cards),
            };
            let source: &mut dyn super::CardSource = if tap { &mut tapped } else { &mut windows };
            card_job(
                source,
                &records,
                evm(),
                (b"123456", None),
                &mut yw_core::yubikey::nonce::NonceRecord::default(),
                &mut |signer| sign(signer, Sigs::Btc(3)),
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                cards.lock().unwrap()[0].touches,
                if tap { 1 } else { 3 },
                "tap {tap}"
            );
        }
    }

    /// A wrong PIN: the job does not run (the approval stays unused), nothing is signed.
    #[test]
    fn a_wrong_pin_runs_no_job() {
        for link in [CardLink::Nfc, CardLink::Contact] {
            let (cards, records) = enrolled();
            let error = card_job::<()>(
                &mut TapSource::new(&cards, link),
                &records,
                evm(),
                (b"654321", None),
                &mut yw_core::yubikey::nonce::NonceRecord::default(),
                &mut |_| unreachable!("the job runs only after the PIN check"),
            )
            .unwrap_err();
            assert!(matches!(
                error,
                CardJobError::Card(CardError::WrongPin { .. })
            ));
            assert!(!log(&cards).iter().any(|ins| SIGN.contains(ins)));
        }
    }

    /// The card leaves: before the VERIFY no try is used and no VERIFY was sent; as the VERIFY
    /// goes out, the try may be used (said so); after the VERIFY the job runs once, its
    /// signature fails and the PIN is never sent again.
    #[test]
    fn a_card_that_leaves_spends_no_try_before_its_verify() {
        for link in [CardLink::Nfc, CardLink::Contact] {
            let (cards, records) = enrolled();
            let retries = cards.lock().unwrap()[0].pgp_retries;
            let mut source = TapSource::new(&cards, link);
            source.leave = Leave::On(0xA4);
            let error = card_job::<()>(
                &mut source,
                &records,
                evm(),
                (b"123456", None),
                &mut yw_core::yubikey::nonce::NonceRecord::default(),
                &mut |_| unreachable!("no job without the card"),
            )
            .unwrap_err();
            assert_eq!(error, CardJobError::Removed { pin_sent: false });
            assert!(!log(&cards).contains(&VERIFY));
            assert_eq!(cards.lock().unwrap()[0].pgp_retries, retries, "no try used");

            let mut source = TapSource::new(&cards, link);
            source.leave = Leave::On(VERIFY);
            let error = card_job::<()>(
                &mut source,
                &records,
                evm(),
                (b"123456", None),
                &mut yw_core::yubikey::nonce::NonceRecord::default(),
                &mut |_| unreachable!("no job without the PIN check"),
            )
            .unwrap_err();
            assert_eq!(error, CardJobError::Removed { pin_sent: true });
            assert_eq!(
                error.text_in(yw_core::lang::Lang::Ko),
                super::text::TAP_LOST_PIN.ko
            );

            cards.lock().unwrap()[0].log.clear();
            let mut source = TapSource::new(&cards, link);
            source.leave = Leave::After(VERIFY);
            let mut runs = 0;
            let signed = card_job(
                &mut source,
                &records,
                evm(),
                (b"123456", None),
                &mut yw_core::yubikey::nonce::NonceRecord::default(),
                &mut |signer| {
                    runs += 1;
                    sign(signer, Sigs::Btc(2))
                },
            )
            .unwrap();
            assert_eq!(
                runs, 1,
                "the job ran: its approval is spent and its failure reported"
            );
            assert_eq!(signed, Err(CardJobError::Card(CardError::CardRemoved)));
            assert_eq!(
                log(&cards)
                    .iter()
                    .fold(0, |n, ins| n + usize::from(*ins == VERIFY)),
                1,
                "the PIN is sent once"
            );
        }
    }

    /// 2026-12-08 A6-2 review (spec/10 §9.1): a card whose PIN has one try left gets no VERIFY
    /// on the first submit — only the read-only counter read — and the approval stays unused
    /// (`PinLastTry` with that card's serial; the try is not spent). Confirmed for another card,
    /// it is still held back; confirmed for this card, the VERIFY and the signature go. A
    /// transport failure in the VERIFY says a try may be used. Windows reads the counters when
    /// W11 opens and is unchanged (it sends the VERIFY; `last_try` is not read).
    #[test]
    fn a_last_try_card_gets_no_verify_until_it_is_confirmed() {
        for (link, role, sigs) in [
            (CardLink::Nfc, evm(), Sigs::Evm),
            (CardLink::Contact, evm(), Sigs::Btc(2)),
            (CardLink::Nfc, sol(), Sigs::Sol),
            (CardLink::Contact, sol(), Sigs::Sol),
        ] {
            let (cards, records) = enrolled();
            let left = |cards: &Arc<Mutex<Vec<MockCard>>>| {
                let card = &cards.lock().unwrap()[0];
                if role == evm() {
                    card.pgp_retries[0]
                } else {
                    card.piv_retries
                }
            };
            {
                let card = &mut cards.lock().unwrap()[0];
                card.pgp_retries[0] = 1;
                card.piv_retries = 1;
            }
            for confirmed in [None, Some(SERIAL + 1)] {
                let mut source = TapSource::new(&cards, link);
                let sessions = Arc::clone(&source.sessions);
                let error = card_job::<()>(
                    &mut source,
                    &records,
                    role,
                    (b"123456", confirmed),
                    &mut yw_core::yubikey::nonce::NonceRecord::default(),
                    &mut |_| unreachable!("held back"),
                )
                .unwrap_err();
                assert_eq!(error, CardJobError::PinLastTry { serial: SERIAL });
                assert_eq!(sessions.load(Ordering::SeqCst), 1);
                let ins = log(&cards);
                assert!(!ins.contains(&VERIFY), "{link:?} {role:?} {ins:02X?}");
                assert!(!ins.iter().any(|ins| SIGN.contains(ins)));
                assert_eq!(left(&cards), 1, "no try spent");
            }
            let mut source = TapSource::new(&cards, link);
            let made = card_job(
                &mut source,
                &records,
                role,
                (b"123456", Some(SERIAL)),
                &mut yw_core::yubikey::nonce::NonceRecord::default(),
                &mut |signer| sign(signer, sigs),
            )
            .unwrap()
            .unwrap();
            assert!(made >= 1);
            let ins = log(&cards);
            let first_verify = ins.iter().position(|ins| *ins == VERIFY).unwrap();
            let first_sign = ins.iter().position(|ins| SIGN.contains(ins)).unwrap();
            assert!(first_verify < first_sign);
            assert_eq!(left(&cards), 3, "the right PIN resets the counter");
        }
        // A tag lost during the confirmed VERIFY's exchange (a transport failure, not only
        // `CardRemoved`): a try may be used, said so.
        let (cards, records) = enrolled();
        cards.lock().unwrap()[0].pgp_retries[0] = 1;
        let mut source = TapSource::new(&cards, CardLink::Nfc);
        source.leave = Leave::Fail(VERIFY);
        let error = card_job::<()>(
            &mut source,
            &records,
            evm(),
            (b"123456", Some(SERIAL)),
            &mut yw_core::yubikey::nonce::NonceRecord::default(),
            &mut |_| unreachable!("no job without the PIN check"),
        )
        .unwrap_err();
        assert_eq!(error, CardJobError::Removed { pin_sent: true });
        // Windows: unchanged, the VERIFY goes (the counter was shown when W11 opened).
        let (cards, records) = enrolled();
        cards.lock().unwrap()[0].pgp_retries[0] = 1;
        card_job(
            &mut MockSource {
                cards: Arc::clone(&cards),
            },
            &records,
            evm(),
            (b"123456", None),
            &mut yw_core::yubikey::nonce::NonceRecord::default(),
            &mut |signer| sign(signer, Sigs::Evm),
        )
        .unwrap()
        .unwrap();
        assert!(log(&cards).contains(&VERIFY));
    }

    /// 2026-12-09 android-a6 phase review (spec/10 §9.1): a wrong PIN that leaves one try comes
    /// back with the card's serial (`WrongPinLast`, the "one more mistake locks it" text), so the
    /// wallet can confirm that card: the warned resubmit (`last_try` = that serial) sends its
    /// VERIFY at once; one not confirmed is still held back. Windows keeps `Card(WrongPin)`.
    #[test]
    fn a_wrong_pin_with_one_try_left_names_its_card() {
        for (link, role, sigs) in [
            (CardLink::Nfc, evm(), Sigs::Evm),
            (CardLink::Contact, sol(), Sigs::Sol),
        ] {
            let (cards, records) = enrolled();
            {
                let card = &mut cards.lock().unwrap()[0];
                card.pgp_retries[0] = 2;
                card.piv_retries = 2;
            }
            let error = card_job::<()>(
                &mut TapSource::new(&cards, link),
                &records,
                role,
                (b"654321", None),
                &mut yw_core::yubikey::nonce::NonceRecord::default(),
                &mut |_| unreachable!("the job runs only after the PIN check"),
            )
            .unwrap_err();
            assert_eq!(error, CardJobError::WrongPinLast { serial: SERIAL });
            assert_eq!(
                error.text_in(yw_core::lang::Lang::Ko),
                CardError::WrongPin { retries: 1 }.text_in(yw_core::lang::Lang::Ko)
            );
            assert_eq!(error.card_error(), Some(CardError::WrongPin { retries: 1 }));
            let error = card_job::<()>(
                &mut TapSource::new(&cards, link),
                &records,
                role,
                (b"123456", None),
                &mut yw_core::yubikey::nonce::NonceRecord::default(),
                &mut |_| unreachable!("held back"),
            )
            .unwrap_err();
            assert_eq!(error, CardJobError::PinLastTry { serial: SERIAL });
            cards.lock().unwrap()[0].log.clear();
            card_job(
                &mut TapSource::new(&cards, link),
                &records,
                role,
                (b"123456", Some(SERIAL)),
                &mut yw_core::yubikey::nonce::NonceRecord::default(),
                &mut |signer| sign(signer, sigs),
            )
            .unwrap()
            .unwrap();
            assert!(log(&cards).contains(&VERIFY), "{link:?}");
        }
        let (cards, records) = enrolled();
        cards.lock().unwrap()[0].pgp_retries[0] = 2;
        let error = card_job::<()>(
            &mut MockSource {
                cards: Arc::clone(&cards),
            },
            &records,
            evm(),
            (b"654321", None),
            &mut yw_core::yubikey::nonce::NonceRecord::default(),
            &mut |_| unreachable!("the job runs only after the PIN check"),
        )
        .unwrap_err();
        assert_eq!(
            error,
            CardJobError::Card(CardError::WrongPin { retries: 1 })
        );
    }

    /// A stop asked before the card (a lock, or the step's site request ended) sends nothing;
    /// its reason is logged.
    #[test]
    fn a_stop_before_the_card_sends_nothing() {
        let queue = Arc::new(crate::events::KeyQueue::default());
        let stop = CardStop::new(Arc::clone(&queue));
        assert_eq!(stop.reason(), None);
        queue.stop_card();
        assert_eq!(stop.reason(), Some("site"));
        let (cards, records) = enrolled();
        let mut source = TapSource::new(&cards, CardLink::Nfc);
        source.stop = Some(stop.clone());
        let error = card_job::<()>(
            &mut source,
            &records,
            evm(),
            (b"123456", None),
            &mut yw_core::yubikey::nonce::NonceRecord::default(),
            &mut |_| unreachable!("stopped"),
        )
        .unwrap_err();
        assert_eq!(
            error,
            CardJobError::Card(CardError::Transport(TransportFault::NoCard))
        );
        assert!(log(&cards).is_empty());
        queue.card_go();
        assert_eq!(stop.reason(), None);
        queue.push(0, crate::events::KeyJob::Lock);
        assert_eq!(stop.reason(), Some("lock"));
    }

    /// 2026-12-13 (A7-14, fable F7, spec/10 §9.1): an enrolment, the management-key protection
    /// and an applet clear send no PIV PIN at its last try until the user confirmed it; then it
    /// goes.
    #[test]
    fn a_piv_pin_at_its_last_try_is_sent_only_when_confirmed() {
        use yw_core::yubikey::manage::{ClearMethod, ClearPlan};
        let (cards, records) = enrolled();
        let record = &records[0];
        cards.lock().unwrap()[0].piv_retries = 1;
        let mut source = MockSource {
            cards: Arc::clone(&cards),
        };
        let enrol = super::enrol_card_serial(
            &mut source,
            SERIAL,
            &[7; 64],
            &[PlannedSlot::recommended(
                CardSlot::Piv(PivSlot::new(0x83).unwrap()),
                KeyRole::Sol {
                    index: AccountIndex::new(1).unwrap(),
                },
            )],
            &records,
            &EnrolSecrets {
                admin_pin: b"",
                management_key: b"",
                piv_pin: b"123456",
                admin_last_try: false,
                piv_last_try: false,
                overwrite: false,
            },
        );
        assert!(enrol.is_err_and(CardJobError::is_piv_pin_last_try));
        let clear = super::clear_card(
            &mut source,
            record,
            ClearPlan {
                openpgp: None,
                piv: Some(ClearMethod::OurSlots),
            },
            (b"", false),
            (b"123456", false),
        );
        assert!(clear.is_err_and(CardJobError::is_piv_pin_last_try));
        let protect = super::protect_management_key(&mut source, SERIAL, (b"123456", false));
        assert_eq!(protect, Err(CardJobError::Card(CardError::PivPinLastTry)));
        assert!(!log(&cards).contains(&VERIFY), "no PIN was sent");
        assert_eq!(cards.lock().unwrap()[0].piv_retries, 1);
        assert!(super::protect_management_key(&mut source, SERIAL, (b"123456", true)).is_ok());
        assert!(log(&cards).contains(&VERIFY));
        assert_eq!(cards.lock().unwrap()[0].piv_retries, 3);
        // 2026-12-14 (A7-14 review): the PIV PIN's change and "PIN 하나로 통일" with a typed
        // current value send the current PIN too: the same rule.
        cards.lock().unwrap()[0].piv_retries = 1;
        let unify = super::set_pins(
            &mut source,
            SERIAL,
            (true, true),
            (b"123456", b"97531086"),
            super::LastTries::default(),
        )
        .unwrap();
        assert!(unify.done.is_empty());
        assert_eq!(
            unify.failed,
            Some((super::DefaultsStep::PivPin, CardError::PivPinLastTry))
        );
        let change = |source: &mut MockSource, last_try| {
            super::change_card_pin(
                source,
                SERIAL,
                super::PinTarget::PivPin,
                (b"123456", b"975310"),
                last_try,
            )
        };
        assert_eq!(
            change(&mut source, false),
            Err(CardJobError::Card(CardError::PivPinLastTry))
        );
        assert_eq!(cards.lock().unwrap()[0].piv_pin, b"123456");
        assert!(change(&mut source, true).is_ok());
        assert_eq!(cards.lock().unwrap()[0].piv_pin, b"975310");
    }
    /// Over NFC every operation that sends a secret to be written (a key import, a new PIN,
    /// PUK or admin PIN, the PIV management key) or erases is refused before any frame; over
    /// USB-C it reaches the card.
    #[test]
    fn nfc_refuses_every_write_before_any_frame() {
        use super::{LastTries, PinTarget};
        let refused = |error: CardJobError| {
            matches!(
                error,
                CardJobError::Card(CardError::NfcRefused)
                    | CardJobError::Enrol(yw_core::yubikey::enrol::EnrolError::Card(
                        CardError::NfcRefused
                    ))
            )
        };
        for link in [CardLink::Nfc, CardLink::Contact] {
            let (cards, records) = enrolled();
            let record = &records[0];
            let mut source = TapSource::new(&cards, link);
            let results = [
                super::enrol_card_serial(
                    &mut source,
                    SERIAL,
                    &[8; 64],
                    &[PlannedSlot::recommended(
                        CardSlot::OpenPgp(PgpKey::Aut),
                        KeyRole::Evm {
                            index: AccountIndex::new(1).unwrap(),
                            btc: None,
                        },
                    )],
                    &records,
                    &EnrolSecrets {
                        admin_pin: b"12345678",
                        management_key: b"",
                        piv_pin: b"",
                        admin_last_try: false,
                        piv_last_try: false,
                        overwrite: false,
                    },
                )
                .map(drop),
                super::change_card_pin(
                    &mut source,
                    SERIAL,
                    PinTarget::OpenPgpUser,
                    (b"123456", b"24681357"),
                    false,
                ),
                super::protect_management_key(&mut source, SERIAL, (b"123456", false)),
                super::set_pins(
                    &mut source,
                    SERIAL,
                    (true, true),
                    (b"", b"24681357"),
                    LastTries::default(),
                )
                .map(drop),
                super::reslot_card(
                    &mut source,
                    &[7; 64],
                    record,
                    &[],
                    &[],
                    (b"12345678", false),
                )
                .map(drop),
                super::clear_card(
                    &mut source,
                    record,
                    yw_core::yubikey::manage::ClearPlan {
                        openpgp: None,
                        piv: Some(yw_core::yubikey::manage::ClearMethod::OurSlots),
                    },
                    (b"", false),
                    (b"123456", false),
                )
                .map(drop),
            ];
            for (index, result) in results.into_iter().enumerate() {
                let is_refused = result.is_err_and(refused);
                assert_eq!(is_refused, link == CardLink::Nfc, "{link:?} op {index}");
            }
            if link == CardLink::Nfc {
                assert!(log(&cards).is_empty(), "nothing sent over NFC");
            } else {
                assert!(!log(&cards).is_empty(), "USB-C reaches the card");
            }
        }
    }

    /// Over NFC the reads, the PIN check, adopting a card's keys (spec/10 §7.5) and connecting
    /// without words (§7.6) run; none writes.
    #[test]
    fn nfc_allows_reads_the_pin_check_and_adopting() {
        let (cards, records) = enrolled();
        let mut source = TapSource::new(&cards, CardLink::Nfc);
        assert_eq!(super::single_card(&mut source).unwrap().serial, SERIAL);
        assert!(super::counters_of(&mut source, SERIAL).is_ok());
        assert!(super::check_record(&mut source, &records[0]).is_ok());
        assert!(super::probe_management(&mut source, SERIAL).is_ok());
        // The PIN check reaches the card (a wrong PIN is the card's answer).
        assert!(matches!(
            super::verify_card_pin(
                &mut source,
                SERIAL,
                yw_core::yubikey::plan::Curve::Secp256k1,
                b"24681357"
            ),
            Err(CardJobError::Card(CardError::WrongPin { .. }))
        ));
        assert!(super::scan_single(&mut source).is_ok());
        let slots = [PlannedSlot::recommended(
            CardSlot::OpenPgp(PgpKey::Sig),
            evm(),
        )];
        let adopted = super::adopt_card_serial(&mut source, SERIAL, &[7; 64], &slots, &[]);
        assert!(
            !matches!(
                adopted,
                Err(CardJobError::Card(CardError::NfcRefused)
                    | CardJobError::Enrol(yw_core::yubikey::enrol::EnrolError::Card(
                        CardError::NfcRefused
                    )))
            ),
            "{adopted:?}"
        );
        assert!(!cards.lock().unwrap()[0].saw_write());
    }
}
