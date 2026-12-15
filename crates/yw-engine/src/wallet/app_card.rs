//! The `YubiKey` card step after approval (spec/10 §9.2, §10) and the enrolment entry point the
//! wizard calls (spec/10 §7).
//!
//! An approval whose signer is a `YubiKey` key (EVM `EvmKeySource::Hardware`, Solana
//! `SolKeySource::Hardware`, a Bitcoin account `BtcAccountKey::Hardware`, a Solana/Bitcoin dApp
//! message of such a source) is consumed as usual, then held here instead of going to the
//! software signing job: the PIN window W11 (`SecretKind::CardPin`, `Purpose::CardSign`) opens,
//! and its submitted PIN — a `Zeroizing` buffer moved straight into the card job and wiped with
//! it, never kept between operations — goes with the approval to `SignEvmCard`,
//! `SignMessageCard`, `SignChainMessageCard`, `SignSolCard` (after the blockhash) or
//! `SignBtcCard`. Cancelling the window drops the approval and answers a dApp with 4001: nothing
//! is signed.
//!
//! The card step has its own bound of 120 s from the approval (spec/10 §10). The key worker
//! checks the PIN on the card before the approval is used; a wrong PIN, another card or no card
//! returns the unused approval (`KeyOutcome::CardUnused`) and the window opens again with the
//! reason while the step is still within its bound (a blocked PIN ends it). Every other result
//! flows through the existing signing outcomes.

use yw_core::approval::Approved;
use yw_core::lang::Lang;
use yw_core::policy::ProviderError;
use yw_core::secret::Zeroizing;
use yw_core::yubikey::CardError;
use yw_core::yubikey::plan::{KeyRole, PlannedSlot};
use yw_core::yubikey::record::HwKeyRecord;

use crate::events::{
    ChainMessageSigned, EvmSigned, KeyJob, KeyOutcome, MessageSigned, SignInfo, SignTicket,
    YubiKeyJobError,
};
use crate::logging::{self, Field};
use crate::secret::{SecretFormOp, SecretKind};
use crate::wallet::{AppMode, Purpose, Wallet};
use crate::yubikey::CardJobError;

use crate::wallet::secret_session::AfterShown;

/// The card step's own bound after the approval click (spec/10 §10: PIN entry and touch).
pub const CARD_STEP_MS: u64 = 120_000;

/// What a held approval is signed with once the PIN is in.
#[derive(Clone, Debug)]
pub enum CardJobKind {
    /// An EVM transaction (`SignEvmCard`, the `Signed` journal commit).
    EvmTx {
        /// Record fields.
        info: SignInfo,
    },
    /// `personal_sign` / `eth_signTypedData_v4` (`SignMessageCard`).
    EvmMessage {
        /// Typed data.
        typed: bool,
    },
    /// A Solana or Bitcoin dApp message (`SignChainMessageCard`).
    ChainMessage,
    /// A SOL transfer: the blockhash is fetched after the PIN, then `SignSolCard`.
    SolTransfer {
        /// Cluster of the transfer.
        cluster: yw_core::sol::SolCluster,
    },
    /// A Solana dApp send (spec/07 §20.8): the pre-sign check runs after the PIN, then
    /// `SignSolDappCard` (one touch). The waiter is the step's ticket.
    SolDappSend {
        /// Cluster of the request.
        cluster: yw_core::sol::SolCluster,
    },
    /// A BTC send (`SignBtcCard`, one card signature per input).
    Btc {
        /// The approved plan.
        plan: Box<yw_core::btc::SendPlan>,
        /// Core tip of the plan.
        tip_height: u32,
    },
    /// A ZEC send (`SignZecCard`, one card signature per input; spec/10 §6.4).
    Zec {
        /// The approved plan.
        plan: Box<yw_core::zec::ZecPlan>,
    },
}

/// One approval waiting for (or signing with) the card.
pub struct CardStep {
    /// Step id (`Purpose::CardSign`).
    pub id: u64,
    /// The consumed approval while the PIN is awaited (`None` while the card job runs).
    /// 2026-11-23 (S4d E1, preflight critic C2 i): private to the card step's module (no shell
    /// reaches an `Approved`, critique A-15); [`CardStep::holds_approval`] says whether it is held.
    approved: Option<Box<Approved>>,
    /// Its id (matches the approval coming back from the worker).
    pub approval_id: yw_core::approval::ApprovalId,
    /// What to dispatch.
    pub kind: CardJobKind,
    /// The waiter of EVM / message jobs.
    pub ticket: Option<SignTicket>,
    /// The key on the card.
    pub role: KeyRole,
    /// Monotonic deadline of the card step.
    pub deadline_ms: u64,
    /// Card signatures the operation needs (Bitcoin inputs).
    pub touches: u8,
    /// Why the PIN is asked again (the previous attempt's card error).
    pub error: Option<String>,
    /// The worker returned the approval for a retry: its failure outcome is not shown.
    pub swallow_failure: bool,
    /// The tries left of the card holding the key, read when the step began (spec/10 §9.1:
    /// shown before the PIN is entered).
    pub counters: Option<crate::yubikey::PinCounters>,
    /// What that read found instead (2026-11-10): the card is missing, another program holds
    /// it, or another card is connected — said in W11 before the PIN is entered.
    pub presence: Option<String>,
    /// A one-tap step whose job runs and whose site's request ended: the job was asked to stop
    /// before its PIN reaches the card (2026-12-08 A6-2, spec/10 §9.2, spec/15 §18 114).
    site_stop: bool,
    /// The card whose PIN's one try left this step's one-tap job found and held back
    /// (`CardJobError::PinLastTry`, 2026-12-08 A6-2 review, spec/10 §9.1): W11 showed the
    /// warning, and the next submit sends the PIN to that card only (`KeyJob::*Card` `last_try`).
    /// Since the 2026-12-09 android-a6 phase review also the card that refused a wrong PIN with
    /// one try left (`CardJobError::WrongPinLast`), whose text was that warning.
    last_try: Option<u32>,
    /// A one-tap step past its PIN whose job the wallet asked to stop (2026-12-09 A6-4, spec/10
    /// §9.2, spec/15 §10): the person's `YubiKey 기다림 취소`, or its 120 s bound. A job not yet
    /// past its VERIFY then ends with no card and the step ends as cancelled or expired; a job
    /// past it finishes (spec/10 §10).
    own_stop: Option<CardOwnStop>,
}

/// Why the wallet stopped a one-tap step's job (2026-12-09 A6-4, [`CardStep`]'s `own_stop`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardOwnStop {
    /// The header band's `YubiKey 기다림 취소`: ends as cancelled (a dApp gets 4001).
    Person,
    /// The step's 120 s bound: ends as failed with `STEP_EXPIRED_CANCELLED`.
    Expired,
}

/// The send form that opened a card step (spec/10 §9.2, 2026-11-10): where its touch prompt and
/// cancel note go — next to that form's `검토`, as its signature results do — or `Site` (a dApp
/// request, a speed-up or cancel: the header band).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardForm {
    /// EVM S11.
    EvmSend,
    /// The Solana send form.
    SolSend,
    /// The Bitcoin send form.
    BtcSend,
    /// The Bitcoin fee-bump form.
    BtcBump,
    /// The Zcash tab's 보내기 card.
    ZecSend,
    /// S-HC.
    HyperCore,
    /// No form (the header band).
    Site,
}

/// The card step's progress line as last placed (the touch prompt): cleared when the card's
/// result comes, from the form and from the header band.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardNotice {
    /// Text.
    pub text: String,
    /// The form whose line holds it, or `Site` for the header band.
    pub form: CardForm,
}

/// Fixed texts of the card signing step and the enrolment result (spec/10 §9, §10; English
/// spec/14).
pub mod text {
    yw_core::texts! {
        WAIT_NFC = "YubiKey를 휴대폰 뒷면에 대고 기다리세요. USB-C로 연결했다면 깜박일 때 터치하세요." / "Hold the YubiKey to the back of the phone and wait. On USB-C, touch it when it blinks.";
        NFC_EARLY = "현재 USB-C 서명만 켜져 있습니다." / "Only USB-C signing is enabled.";
        NFC_SETTINGS = "NFC 서명 설정 ▸" / "NFC signing settings ▸";

        /// W11's touch prompt after the PIN (2026-11-10): one touch.
        CARD_TOUCH = "PIN을 확인하는 중… YubiKey가 깜박이면 15초 안에 터치하세요"
            / "Checking the PIN… When the YubiKey blinks, touch it within 15 s";
        /// The cancel note of the card step.
        CARD_CANCELLED = "YubiKey 서명을 취소했습니다. 아무것도 서명하지 않았습니다."
            / "YubiKey signing cancelled. Nothing was signed.";
        /// A dApp request waiting for its PIN whose site was disconnected (spec/10 §9.2,
        /// 2026-11-13).
        CARD_SITE_REVOKED = "사이트 연결이 해제되어 YubiKey 서명을 취소했습니다. 아무것도 서명하지 않았습니다."
            / "The site was disconnected, so YubiKey signing was cancelled. Nothing was signed.";
        /// A dApp request waiting for its PIN that its page ended — closed, reloaded or
        /// cancelled (spec/10 §9.2, 2026-11-13).
        CARD_SITE_GONE = "사이트의 요청이 끝나(페이지를 닫았거나 이동함) YubiKey 서명을 취소했습니다. 아무것도 서명하지 않았습니다."
            / "The site's request ended (the page was closed or left), so YubiKey signing was cancelled. Nothing was signed.";
        /// The prompt after the PIN on a one-tap shell (2026-12-08 A6-2, spec/15 §10): `{0}` the
        /// signatures (a USB-C card asks a touch for each).
        CARD_HOLD(1) = "YubiKey를 휴대폰 뒷면에 대고 끝날 때까지 떼지 마세요(NFC). USB-C로 연결했다면 깜박일 때마다 터치하세요(모두 {0}회)."
            / "Hold the YubiKey to the back of the phone until it is done (NFC). On USB-C, touch it each time it blinks ({0} in all).";
        /// The prompt after the PIN on a one-tap shell whose NFC signing switch is off (2026-12-09
        /// A6-4, spec/15 §10, §18 114 (6)): USB-C only; `{0}` the signatures.
        CARD_HOLD_USB(1) = "YubiKey를 USB-C로 연결하고 깜박일 때마다 터치하세요(모두 {0}회). 끝날 때까지 빼지 마세요."
            / "Connect the YubiKey by USB-C and touch it each time it blinks ({0} in all). Do not unplug it until it is done.";
        /// W11's transport line on a one-tap shell, NFC signing on (2026-12-09 A6-4, spec/15
        /// §10): the card comes after the PIN.
        TAP_NFC_ON = "PIN을 낸 뒤 YubiKey를 휴대폰 뒷면에 대거나(NFC) USB-C로 연결하세요."
            / "After you submit the PIN, hold the YubiKey to the back of the phone (NFC) or connect it by USB-C.";
        /// The same, NFC signing off (its default).
        TAP_NFC_OFF = "PIN을 낸 뒤 YubiKey를 USB-C로 연결하세요. NFC 서명은 꺼져 있습니다(설정 → YubiKey)."
            / "After you submit the PIN, connect the YubiKey by USB-C. NFC signing is off (Settings → YubiKey).";
        /// What is not confirmed (2026-12-09 A6-4, spec/15 §10, §18 66): said in W11 and in
        /// Settings → YubiKey of a one-tap shell until the owner's real-card checks (P0-17,
        /// AND-Y1·Y2).
        TAP_UNCONFIRMED = "이 휴대폰의 YubiKey 연결(NFC·USB-C)은 아직 실제 카드로 확인하지 않았습니다."
            / "YubiKey over NFC and USB-C on this phone has not been checked with a real card yet.";
        /// The header band while a one-tap job waits for the card (2026-12-09 A6-4, spec/10
        /// §9.2, spec/15 §10). 2026-12-09 A6-4 review: says that a PIN already sent finishes;
        /// before, "120 s after the approval it ends without signing", which a job past its
        /// VERIFY at the bound does not do (spec/10 §10).
        WAIT_NOW = "YubiKey를 USB-C로 연결하고 깜박일 때 터치하세요" / "Connect your YubiKey by USB-C and touch it when it blinks";
        WAIT_BAND = "YubiKey를 기다리는 중입니다. 승인 뒤 120초 안에 YubiKey에 닿지 않으면 서명하지 않고 끝냅니다(PIN이 이미 YubiKey에 갔다면 서명이 끝납니다)."
            / "Waiting for the YubiKey. If it is not reached within 120 s of the approval, the wait ends without signing (if the PIN already reached the YubiKey, the signing finishes).";
        /// The band's button.
        WAIT_STOP = "YubiKey 기다림 취소" / "Stop waiting for the YubiKey";
        /// The band once the stop was asked: a job past its PIN finishes (spec/10 §10).
        WAIT_STOPPING = "멈추는 중… PIN이 이미 YubiKey에 갔다면 서명이 끝납니다."
            / "Stopping… If the PIN already reached the YubiKey, the signing finishes.";
        TOUCH_PER_INPUT(1) = "YubiKey가 깜박일 때마다 터치하세요 — 모두 {0}회(입력마다 한 번)"
            / "Touch the YubiKey each time it blinks — {0} times in all (once per input)";
        TOUCH_PER_TX(1) = "YubiKey가 깜박일 때마다 터치하세요 — 모두 {0}회(거래마다 한 번)"
            / "Touch the YubiKey each time it blinks — {0} times in all (once per transaction)";
        DEFAULT_ADMIN = "OpenPGP 관리자 PIN이 기본값(12345678)입니다. 사용자 PIN(기본 123456)과 함께 바꾸세요."
            / "The OpenPGP admin PIN is the default (12345678). Change it together with the user PIN (default 123456).";
        DEFAULT_PIV_PIN = "PIV PIN이 기본값(123456)입니다. PIN과 PUK를 바꾸세요."
            / "The PIV PIN is the default (123456). Change the PIN and the PUK.";
        DEFAULT_PIV_MANAGEMENT = "PIV 관리 키가 기본값입니다. 'PIN 설정'이 새 관리 키를 자동으로 만들어 PIN으로 보호합니다(적거나 입력할 필요 없음)."
            / "The PIV management key is the default. 'Set PIN' makes a new management key automatically and protects it with the PIN (nothing to write down or enter).";
        /// The refusal of a card signing while the card uses factory PINs (spec/10 §9.3).
        FACTORY_PIN = "이 YubiKey는 아직 공장 기본 PIN을 쓰고 있어 서명하지 않았습니다. 먼저 'PIN 설정'으로 PIN을 바꾸세요 (설정 → YubiKey). 아무것도 서명하지 않았습니다."
            / "This YubiKey still uses its factory default PIN, so it did not sign. First change the PIN with 'Set PIN' (Settings → YubiKey). Nothing was signed.";
        /// A card approval while another card signature is in progress (spec/10 §9.2).
        BUSY = "다른 YubiKey 서명이 진행 중이어서 방금 승인한 요청은 서명하지 않았습니다. 진행 중인 서명이 끝난 뒤(YubiKey 터치) 다시 시도하세요."
            / "Another YubiKey signature is in progress, so the request you just approved was not signed. Try again after the running signature finishes (YubiKey touch).";
        /// `{0}` the card (`Wallet::card_name`: `name (#serial)` or `#serial`, 2026-11-15; the
        /// same for every `{…}` card below), `{1}` slot count.
        ENROLLED(2) = "YubiKey {0}을(를) 등록했습니다 (슬롯 {1}개)." / "YubiKey {0} enrolled ({1} slots).";
        /// The tag of a dApp connect-window row (after two spaces): `{0}` the card.
        CONNECT_TAG(1) = "[YubiKey {0} PIN 설정 전 — 서명 불가]" / "[YubiKey {0} PIN not set — cannot sign]";
        /// `{0}` the card.
        PIN_BANNER(1) = "YubiKey {0} PIN 설정 전 — 이 계정은 받기만 되고, 보내기·서명은 PIN을 바꾼 뒤에 됩니다."
            / "YubiKey {0} PIN not set — this account can only receive; sending and signing work after the PIN is changed.";
        /// The `PIN 설정` button (the `YubiKey` list's action of the same name).
        SET_PIN = "PIN 설정" / "Set PIN";
        /// `{0}` the site, `{1}` the card.
        REFUSE_DEFAULTS(2) = "{0}의 서명 요청을 거부했습니다: YubiKey {1}의 PIN이 아직 공장 기본값이라 서명하지 않았습니다 — 설정 → YubiKey → PIN 설정"
            / "Refused the signature request of {0}: YubiKey {1} still has its factory default PIN, so nothing was signed — Settings → YubiKey → Set PIN";
        /// `{0}` the connected card, `{1}` the wanted cards, `{2}` its particle, `{3}` the
        /// wanted cards with `YubiKey` (English).
        PRESENCE_OTHER_CARD(4) = "연결된 YubiKey {0}에는 이 키가 없습니다 — {1}{2} 연결하세요"
            / "The connected YubiKey {0} does not hold this key — connect {3}";
        /// `{0}` the wanted cards, `{1}` its particle.
        PRESENCE_NOT_FOUND(2) = "{0}{1} 찾지 못했습니다 — 연결한 뒤 PIN을 입력하세요"
            / "{0} not found — connect it, then enter the PIN";
        PRESENCE_BUSY = "다른 프로그램(gpg-agent 등)이 YubiKey를 쓰고 있습니다 — 그 프로그램을 닫은 뒤 확인을 누르세요"
            / "Another program (gpg-agent, …) is using the YubiKey — close that program, then press OK";
        /// `{0}` the wanted cards (`#…`), `{1}` its particle, `{2}` with `YubiKey` (English).
        PRESENCE_WRONG_CARD(3) = "연결된 YubiKey에는 이 키가 없습니다 — {0}{1} 연결하세요"
            / "The connected YubiKey does not hold this key — connect {2}";
        /// `{0}` the key's title, `{1}` its path.
        DETAIL_KEY(2) = "서명할 키: {0} ({1})" / "Key to sign with: {0} ({1})";
        DETAIL_NO_RECORDS = "이 키를 가진 YubiKey 기록을 아직 불러오지 못했습니다."
            / "The records of the YubiKeys holding this key have not loaded yet.";
        DETAIL_HOLDERS(1) = "이 키를 가진 YubiKey: {0}" / "YubiKeys holding this key: {0}";
        STEP_EXPIRED = "YubiKey 단계 시간(120초)이 지나 서명하지 않았습니다."
            / "The YubiKey step time (120 s) ran out, so nothing was signed.";
        STEP_EXPIRED_CANCELLED = "YubiKey 단계 시간(120초)이 지나 서명을 취소했습니다."
            / "The YubiKey step time (120 s) ran out, so signing was cancelled.";
        /// The source of a `YubiKey` account: {0} the cards holding its key (names, `#serial`
        /// when unnamed). 2026-11-23 (S4d E0b): was `ui::screens_accounts::text`.
        SOURCE_CARDS(1) = "YubiKey: {0}" / "YubiKey: {0}";
        /// After the first two cards: {0} how many more. 2026-11-23 (S4d E0b): was
        /// `ui::screens_accounts::text`.
        MORE_CARDS(1) = " +{0}" / " +{0}";
    }
}

/// W11's touch prompt after the PIN, Korean (tests).
#[doc(hidden)]
pub const T_CARD_TOUCH: &str = text::CARD_TOUCH.ko;
/// The cancel note of the card step, Korean (tests).
pub(crate) const T_CARD_CANCELLED: &str = text::CARD_CANCELLED.ko;
/// A dApp request waiting for its PIN whose site was disconnected, Korean (tests).
#[doc(hidden)]
pub const T_CARD_SITE_REVOKED: &str = text::CARD_SITE_REVOKED.ko;
/// A dApp request waiting for its PIN that its page ended, Korean (tests).
#[doc(hidden)]
pub const T_CARD_SITE_GONE: &str = text::CARD_SITE_GONE.ko;

/// The card signatures (touches) a card job needs (spec/10 §6.4): one per input of a Bitcoin or
/// Zcash plan, one per transaction of a sign-only Solana dApp request, otherwise one.
#[must_use]
pub fn approval_touches(approved: &Approved, kind: &CardJobKind) -> u8 {
    let count = match kind {
        CardJobKind::Btc { plan, .. } => plan.inputs().len(),
        CardJobKind::Zec { plan } => plan.inputs.len(),
        CardJobKind::ChainMessage => match approved.payload() {
            yw_core::approval::SigningPayload::SolTx(payload) => payload.items.len(),
            _ => 1,
        },
        _ => 1,
    };
    u8::try_from(count).unwrap_or(u8::MAX)
}

/// The touch prompt of a card job of `touches` card signatures (Bitcoin and Zcash: one per
/// input; a sign-only Solana dApp request: one per transaction).
#[must_use]
pub fn touch_text_in(lang: Lang, kind: &CardJobKind, touches: u8) -> String {
    match kind {
        CardJobKind::Btc { .. } | CardJobKind::Zec { .. } => {
            text::TOUCH_PER_INPUT.fill(lang, [&touches.to_string()])
        }
        CardJobKind::ChainMessage if touches > 1 => {
            text::TOUCH_PER_TX.fill(lang, [&touches.to_string()])
        }
        _ => text::CARD_TOUCH.get(lang).to_owned(),
    }
}

/// [`touch_text_in`] in Korean (tests).
#[doc(hidden)]
#[must_use]
pub fn touch_text(kind: &CardJobKind, touches: u8) -> String {
    touch_text_in(Lang::Ko, kind, touches)
}

impl CardStep {
    /// Whether the step holds its consumed approval (waiting for the PIN) (2026-11-23, S4d E1,
    /// preflight critic C2 i: the test facts read this; before E1, the field).
    #[must_use]
    pub(crate) const fn holds_approval(&self) -> bool {
        self.approved.is_some()
    }

    /// Whether the wallet asked this one-tap step's job to stop (`own_stop`; tests, 2026-12-09
    /// android-a6 phase review).
    pub(crate) const fn own_stopped(&self) -> bool {
        self.own_stop.is_some()
    }
}

impl core::fmt::Debug for CardStep {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("CardStep")
            .field("id", &self.id)
            .field("waiting_pin", &self.approved.is_some())
            .finish_non_exhaustive()
    }
}

/// A PIN held between the PIN window and the job that needs a network answer first (the SOL
/// blockhash): wiped on drop, never printed.
pub struct PinBuffer(Zeroizing<Vec<u8>>);

impl PinBuffer {
    /// Wraps a PIN buffer.
    #[must_use]
    pub const fn new(pin: Zeroizing<Vec<u8>>) -> Self {
        Self(pin)
    }

    /// Moves the buffer out (into a key job).
    #[must_use]
    pub fn into_inner(self) -> Zeroizing<Vec<u8>> {
        self.0
    }
}

impl core::fmt::Debug for PinBuffer {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("PinBuffer([REDACTED])")
    }
}

/// What the enrolment wizard hands to [`Wallet::enrol_yubikey`]: every secret is moved into the
/// `EnrolYubiKey` job and wiped with it.
pub struct EnrolRequest {
    /// Mnemonic text (entered once).
    pub phrase: Zeroizing<Vec<u8>>,
    /// Optional BIP39 passphrase.
    pub passphrase: Option<Zeroizing<Vec<u8>>>,
    /// The validated slot plan.
    pub slots: Vec<PlannedSlot>,
    /// `OpenPGP` admin PIN (PW3).
    pub admin_pin: Zeroizing<Vec<u8>>,
    /// PIV management key bytes (empty without PIV slots).
    pub management_key: Zeroizing<Vec<u8>>,
}

impl core::fmt::Debug for EnrolRequest {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            formatter,
            "EnrolRequest({} slots, [REDACTED])",
            self.slots.len()
        )
    }
}

/// The last enrolment as the wizard shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnrolState {
    /// `EnrolYubiKey` queued.
    Running,
    /// Enrolled: the card serial, its slot count and the defaults-to-change lines (spec/10
    /// §9.3; empty when nothing was left at its default).
    Done {
        /// Serial.
        serial: u32,
        /// Slots written.
        slots: usize,
        /// "기본값을 바꾸세요" lines.
        defaults: Vec<String>,
    },
    /// Failed (the text to show; spec/10 §7.4: earlier slots may be written).
    Failed(String),
}

/// `YubiKey` UI state.
#[derive(Debug, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent flags of the YubiKey screens"
)]
pub struct CardUi {
    /// The approval in the card step (one at a time).
    pub step: Option<CardStep>,
    next_id: u64,
    /// The enrolled cards' slot maps (vault tag 5; refreshed after unlock and enrolment).
    pub records: Vec<HwKeyRecord>,
    /// The last enrolment.
    pub enrol: Option<EnrolState>,
    /// Keys of the last enrolment: their hidden accounts become visible at the next meta load.
    pending_unhide: Vec<KeyRole>,
    /// The vault record ids of [`CardUi::records`] (same order).
    pub record_ids: Vec<yw_core::vault::RecordId>,
    /// The enrolment wizard (spec/10 §7).
    pub wizard: Option<crate::wallet::app_yubikey::YkWizard>,
    /// The record `삭제` was pressed for.
    pub remove_target: Option<yw_core::vault::RecordId>,
    /// A card enrolled with factory defaults before the meta existed (new `YubiKey` wallet):
    /// joins `hw_accounts.defaults` at the next meta load.
    pending_default: Option<u32>,
    /// The card whose "PIN 설정" card is open in the `YubiKey` list (spec/10 §9.3).
    pub pin_serial: Option<u32>,
    /// The card whose name is being edited in the `YubiKey` list (2026-11-15).
    pub rename: Option<u32>,
    /// "PIN 설정" mode: `false` = "8자리 하나로 통일", `true` = one value each.
    pub pins_separate: bool,
    /// The mode was picked by the user this run; until then it follows the factory values seen
    /// (2026-11-10: all three → 통일, some → 하나씩 따로, unknown → 통일).
    pub pins_chosen: bool,
    /// 'PIN 안내 ▸' is open (this run's memory).
    pub pin_guide_open: bool,
    /// The result screen's '슬롯·주소 자세히 ▸' is open (this run's memory).
    pub result_details_open: bool,
    /// The open card action of the `YubiKey` list ("슬롯 구성 바꾸기" / "`YubiKey` 비우기",
    /// spec/10 §15).
    pub manage: Option<crate::wallet::app_yubikey::manage::YkManage>,
    /// The card whose next admin-PIN job may spend the PIN's last try: the user saw
    /// `AdminLastTry` and submits again (spec/10 §9.1). Used once.
    pub admin_last_try: Option<u32>,
    /// W12 warned for this card’s PW1 change, consumed by its next submission.
    pub(crate) user_last_try: Option<u32>,
    /// The same for the PIV PUK (`PukLastTry`).
    pub puk_last_try: Option<u32>,
    /// The same for the PIV PIN of an enrolment, the management-key protection and an applet
    /// clear (`PivPinLastTry`; 2026-12-13 A7-14).
    pub piv_last_try: Option<u32>,
    /// A card signing was refused because the card still uses factory PINs: the main window
    /// shows "PIN 설정" for it (spec/10 §9.3).
    pub pin_needed: Option<u32>,
    /// PIN changes made from the `YubiKey` list in this session (card, secret).
    pub list_changed: Vec<(u32, crate::yubikey::PinTarget)>,
    /// Cards whose management key was protected from the `YubiKey` list in this session.
    pub list_protected: Vec<u32>,
    /// The factory values a card action of this session saw (a re-slot under the factory admin
    /// PIN): "PIN 설정" of the list then asks only for those (spec/10 §9.3).
    pub list_defaults: Vec<(u32, yw_core::yubikey::enrol::DefaultsSeen)>,
    /// The card step's touch prompt where it was placed (2026-11-10).
    pub notice: Option<CardNotice>,
    /// The waiter ticket of a step [`Wallet::card_site_check`] ended while the worker's failure of
    /// its refused PIN was still to come (2026-11-13): that failure is dropped once, as the
    /// step's own `swallow_failure` would have — the step ended because its site went away, and
    /// no card error band is shown beside that notice.
    ended_unused: Option<SignTicket>,
}

impl CardUi {
    /// Forgets everything of the unlocked session (the held approval, the wizard and their
    /// buffers are dropped).
    pub fn clear(&mut self) {
        self.step = None;
        self.records.clear();
        self.record_ids.clear();
        self.enrol = None;
        self.wizard = None;
        self.remove_target = None;
        self.pending_default = None;
        self.pin_serial = None;
        self.rename = None;
        self.pins_separate = false;
        self.pins_chosen = false;
        self.pin_guide_open = false;
        self.result_details_open = false;
        self.pending_unhide.clear();
        self.manage = None;
        self.admin_last_try = None;
        self.user_last_try = None;
        self.puk_last_try = None;
        self.piv_last_try = None;
        self.pin_needed = None;
        self.list_changed.clear();
        self.list_protected.clear();
        self.list_defaults.clear();
        self.notice = None;
        self.ended_unused = None;
    }

    /// The factory values seen for card `serial` in this session ([`CardUi::list_defaults`]).
    #[must_use]
    pub fn seen_defaults(&self, serial: u32) -> Option<yw_core::yubikey::enrol::DefaultsSeen> {
        self.list_defaults
            .iter()
            .find(|(other, _)| *other == serial)
            .map(|(_, seen)| *seen)
    }

    /// Every factory secret of card `serial` was changed from the `YubiKey` list in this session
    /// ("하나씩 따로"): the ones a card action of this session saw, else every secret of the
    /// card's applets with the PIV management key protected.
    #[must_use]
    pub fn list_pins_done(&self, serial: u32) -> bool {
        use crate::yubikey::PinTarget;
        use yw_core::yubikey::plan::Curve;
        let changed = |target| self.list_changed.contains(&(serial, target));
        let openpgp = changed(PinTarget::OpenPgpUser) && changed(PinTarget::OpenPgpAdmin);
        let piv = changed(PinTarget::PivPin) && changed(PinTarget::PivPuk);
        let protected = self.list_protected.contains(&serial);
        if let Some(seen) = self.seen_defaults(serial) {
            return (!seen.openpgp_admin || openpgp)
                && (!seen.piv_pin || piv)
                && (!seen.piv_management || protected);
        }
        let Some(record) = self.records.iter().find(|record| record.serial == serial) else {
            return false;
        };
        let has = |curve| record.slots.iter().any(|slot| slot.role.curve() == curve);
        (!has(Curve::Secp256k1) || openpgp) && (!has(Curve::Ed25519) || (piv && protected))
    }

    /// The new wallet's card noted with factory PINs before its meta existed is `serial`.
    #[must_use]
    pub const fn pending_default_is(&self, serial: u32) -> bool {
        matches!(self.pending_default, Some(other) if other == serial)
    }

    /// Card `serial`'s PINs were all changed: it no longer joins the defaults at the next meta
    /// load.
    pub fn forget_pending_default(&mut self, serial: u32) {
        if self.pending_default_is(serial) {
            self.pending_default = None;
        }
    }

    /// Keys whose hidden accounts become visible at the next meta load (after a card change).
    pub fn unhide_later(&mut self, roles: impl IntoIterator<Item = KeyRole>) {
        self.pending_unhide.extend(roles);
    }
}

/// The defaults-to-change lines of an enrolment (spec/10 §9.3).
#[must_use]
pub fn defaults_lines(lang: Lang, defaults: yw_core::yubikey::enrol::DefaultsSeen) -> Vec<String> {
    let mut lines = Vec::new();
    if defaults.openpgp_admin {
        lines.push(text::DEFAULT_ADMIN.get(lang).to_owned());
    }
    if defaults.piv_pin {
        lines.push(text::DEFAULT_PIV_PIN.get(lang).to_owned());
    }
    if defaults.piv_management {
        lines.push(text::DEFAULT_PIV_MANAGEMENT.get(lang).to_owned());
    }
    lines
}

/// The approval window's `YubiKey` badge (spec/10 §10): `YubiKey로 서명`, the cards holding the
/// key (`name (#serial)` or `#serial`, `names` = meta `hw_card_names`, 2026-11-15) and the
/// touches the operation needs. It is app chrome next to the header badges; it is not part of
/// the digested display (spec/03 §11.3), which stays exactly the core's.
#[must_use]
pub fn card_badge(
    lang: yw_core::lang::Lang,
    (records, names): (&[HwKeyRecord], &[(u32, String)]),
    role: KeyRole,
    touches: usize,
) -> String {
    card_badge_on(lang, (records, names), role, touches, CardReach::Inserted)
}

/// How the shell's card reaches the phone or PC, as the badge and the card step's prompts say it
/// (2026-12-09 A6-4, spec/15 §10, §18 114 (6), 116).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardReach {
    /// Windows (PC/SC): the inserted card, a touch per signature (`터치 N회`).
    Inserted,
    /// A one-tap shell (`Services::card_tap`) whose NFC signing switch is off: USB-C only
    /// (`USB-C 터치 N회`).
    UsbC,
    /// A one-tap shell whose NFC signing switch is on: `NFC 탭 1회 · USB 터치 N회`.
    NfcOrUsbC,
}

/// [`card_badge`] of a shell whose card job is one tap (2026-12-08 A6-2, spec/15 §10,
/// `Services::card_tap`): `NFC 탭 1회 · USB 터치 N회` instead of `터치 N회`. 2026-12-09 A6-4
/// (§18 114 (6)): by [`CardReach`] — with the NFC signing switch off the badge says USB-C only
/// (`USB-C 터치 N회`); before, a one-tap shell always said `NFC 탭 1회`, which was wrong while
/// NFC signing is off (its default).
#[must_use]
pub fn card_badge_on(
    lang: yw_core::lang::Lang,
    (records, names): (&[HwKeyRecord], &[(u32, String)]),
    role: KeyRole,
    touches: usize,
    reach: CardReach,
) -> String {
    use crate::approval::text;
    let serials = crate::yubikey::holders(records, role);
    let mut badge = text::BADGE_YUBIKEY.get(lang).to_owned();
    if !serials.is_empty() {
        badge.push_str(" · ");
        badge.push_str(&crate::yubikey::card_labels(names, &serials, ", "));
    }
    let touches = touches.max(1).to_string();
    let touches_text = match reach {
        CardReach::Inserted => text::BADGE_TOUCHES,
        CardReach::UsbC => text::BADGE_USB_TOUCHES,
        CardReach::NfcOrUsbC => text::BADGE_TAP_TOUCHES,
    };
    badge.push_str(&touches_text.fill(lang, [&touches]));
    badge
}

fn job_error_text(lang: Lang, error: YubiKeyJobError) -> String {
    match error {
        YubiKeyJobError::Key(error) => crate::errors::key_code(error).text_in(lang),
        YubiKeyJobError::Vault(error) => crate::errors::vault_code(error).text_in(lang),
        YubiKeyJobError::Card(error) => error.text_in(lang),
        YubiKeyJobError::Busy => crate::wallet::app_yubikey::text::YK_BUSY
            .get(lang)
            .to_owned(),
    }
}

/// Whether the PIN window may open again after a refused PIN check (a blocked PIN — also a
/// wrong PIN with no try left —, an internal error or an enrolment error end the step).
const fn retryable(error: CardJobError) -> bool {
    match error {
        CardJobError::Card(error) => error.pin_retryable(),
        // 2026-12-08 A6-2: the card left before the approval was spent (one-tap job).
        // 2026-12-08 A6-2 review: the last try held back, nothing sent.
        // 2026-12-09 android-a6 phase review: a wrong PIN with one try left (one-tap job).
        CardJobError::NoCard
        | CardJobError::Removed { .. }
        | CardJobError::PinLastTry { .. }
        | CardJobError::WrongPinLast { .. } => true,
        // 2026-12-13 A7-13 (spec/10 §6.6): a key blocked for a repeated nonce stays blocked.
        CardJobError::Enrol(_) | CardJobError::NonceRepeated => false,
    }
}

// The refusal of a card signing while the card uses factory PINs ([`text::FACTORY_PIN`],
// spec/10 §9.3): since 2026-11-10 the yellow T-YK-PIN-NEEDED band (with `PIN 설정`) says it
// instead; the text is left for a factory value typed for a key no enrolled card holds (no card
// to point to). A card approval while another card signature is in progress (its PIN entered,
// waiting for the touch) is not signed, the running one continues ([`text::BUSY`], spec/10
// §9.2).

impl Wallet {
    // ----- card names (meta `hw_card_names`, spec/10 §8, 2026-11-15) -------------------------

    /// The user's names of the enrolled cards (`(serial, name)`; empty while locked).
    #[must_use]
    pub(crate) fn card_names(&self) -> &[(u32, String)] {
        self.meta
            .as_ref()
            .map_or(&[], |meta| meta.hw_card_names.as_slice())
    }

    /// Card `serial` as shown everywhere (Settings, the PIN window, the approval badge, the
    /// removal and backup texts): `name (#serial)` or `#serial` ([`crate::yubikey::card_label`]).
    #[must_use]
    pub fn card_name(&self, serial: u32) -> String {
        crate::yubikey::card_label(self.card_names(), serial)
    }

    /// [`Wallet::card_name`] of each of `serials`, joined with `separator`.
    #[must_use]
    pub(crate) fn card_name_list(&self, serials: &[u32], separator: &str) -> String {
        crate::yubikey::card_labels(self.card_names(), serials, separator)
    }

    /// [`crate::yubikey::PinContext::of`] with the cards' names.
    #[must_use]
    pub(crate) fn pin_context(
        &self,
        serial: u32,
        kind: crate::yubikey::PinKind,
    ) -> crate::yubikey::PinContext {
        crate::yubikey::PinContext::of(&self.card.records, self.card_names(), serial, kind)
    }

    // ----- enrolment entry point (the wizard, spec/10 §7) ------------------------------------

    /// Enrols the inserted `YubiKey` (spec/10 §7.3): queues `KeyJob::EnrolYubiKey` with the
    /// request's buffers (moved, wiped with the job). The result arrives in
    /// [`Wallet::on_yubikey_enrolled`]: the accounts are reconciled from vault tag 5 (meta reload)
    /// and [`CardUi::enrol`] tells the wizard the serial and the defaults to change.
    pub fn enrol_yubikey(&mut self, request: EnrolRequest) {
        let EnrolRequest {
            phrase,
            passphrase,
            slots,
            admin_pin,
            management_key,
        } = request;
        self.card.enrol = Some(EnrolState::Running);
        self.key(KeyJob::EnrolYubiKey {
            phrase,
            passphrase,
            slots,
            admin_pin,
            management_key,
        });
    }

    /// `EnrolYubiKey` finished: on success the card's serial joins `hw_accounts.defaults` when a
    /// factory default was seen, the enrolled keys' accounts are shown again if hidden, and the
    /// accounts are refreshed (`HardwareKeys` + `LoadMeta`, which reconciles EVM, Solana and
    /// Bitcoin accounts from the slot map).
    pub fn on_yubikey_enrolled(
        &mut self,
        result: Result<
            (yw_core::vault::RecordId, yw_core::yubikey::enrol::Enrolled),
            YubiKeyJobError,
        >,
    ) {
        self.yk_enrolled(&result);
        match result {
            Ok((_, enrolled)) => {
                let serial = enrolled.record.serial;
                let defaults = defaults_lines(self.settings.language, enrolled.defaults);
                if !defaults.is_empty() && self.meta.is_none() {
                    self.card.pending_default = Some(serial);
                }
                logging::info(
                    "app",
                    "yubikey.enrolled",
                    &[(
                        "slots",
                        Field::Num(u64::try_from(enrolled.record.slots.len()).unwrap_or(0)),
                    )],
                );
                if !defaults.is_empty()
                    && let Some(meta) = self.meta.as_mut()
                    && !meta.hw_accounts.defaults.contains(&serial)
                {
                    meta.hw_accounts.defaults.push(serial);
                    meta.hw_accounts.defaults.sort_unstable();
                    meta.hw_accounts.defaults.truncate(8);
                    self.save_meta();
                }
                self.card.pending_unhide =
                    enrolled.record.slots.iter().map(|slot| slot.role).collect();
                self.card.enrol = Some(EnrolState::Done {
                    serial,
                    slots: enrolled.record.slots.len(),
                    defaults: defaults.clone(),
                });
                let mut text = text::ENROLLED.fill(
                    self.settings.language,
                    [
                        &self.card_name(serial),
                        &enrolled.record.slots.len().to_string(),
                    ],
                );
                for line in &defaults {
                    text.push(' ');
                    text.push_str(line);
                }
                if self.card.wizard.is_none() {
                    self.info = Some(text);
                }
                self.key(KeyJob::HardwareKeys);
                self.request_meta();
            }
            Err(error) => {
                match error {
                    YubiKeyJobError::Card(card) => {
                        logging::info("app", "yubikey.enrol_failed", &card.log_fields());
                    }
                    _ => logging::info("app", "yubikey.enrol_failed", &[]),
                }
                let mut text = job_error_text(self.settings.language, error);
                if matches!(
                    error,
                    YubiKeyJobError::Card(CardJobError::Enrol(
                        yw_core::yubikey::enrol::EnrolError::Partial(_)
                    ))
                ) {
                    text.push(' ');
                    text.push_str(
                        crate::wallet::app_yubikey::text::YK_PARTIAL.get(self.settings.language),
                    );
                }
                self.card.enrol = Some(EnrolState::Failed(text.clone()));
                // The wizard's result screen shows it (with the §7.4 note).
                if self.card.wizard.is_none() {
                    self.banner(None, text);
                }
            }
        }
        self.refresh();
    }

    /// After a meta load: the slot maps for the PIN window, and the accounts of the last
    /// enrolment shown again.
    pub(crate) fn card_after_meta(&mut self) {
        self.key(KeyJob::HardwareKeys);
        if let Some(serial) = self.card.pending_default.take()
            && let Some(meta) = self.meta.as_mut()
            && !meta.hw_accounts.defaults.contains(&serial)
        {
            meta.hw_accounts.defaults.push(serial);
            meta.hw_accounts.defaults.sort_unstable();
            meta.hw_accounts.defaults.truncate(8);
            self.save_meta();
        }
        let roles = core::mem::take(&mut self.card.pending_unhide);
        if roles.is_empty() {
            return;
        }
        let Some(meta) = self.meta.as_mut() else {
            return;
        };
        let mut changed = false;
        for role in roles {
            let (list, index) = match role {
                KeyRole::Evm { index, .. } => (&mut meta.hw_accounts.evm, index.get()),
                KeyRole::Sol { index } => (&mut meta.hw_accounts.sol, index.get()),
                KeyRole::Btc { .. } | KeyRole::Zec { .. } => continue,
            };
            for account in list.iter_mut().filter(|account| account.index == index) {
                changed |= account.hidden;
                account.hidden = false;
            }
        }
        if changed {
            self.save_meta();
        }
    }

    /// `HardwareKeys` finished.
    pub(crate) fn on_hardware_keys(
        &mut self,
        result: Result<Vec<yw_core::vault::HardwareKey>, yw_core::error::VaultError>,
    ) {
        if let Ok(keys) = result {
            self.card.record_ids = keys.iter().map(|key| key.id).collect();
            self.card.records = keys.into_iter().map(|key| key.record).collect();
            self.zec_card_records_changed();
            self.refresh();
        }
    }

    // ----- the card step ---------------------------------------------------------------------

    /// Whether an approval is signed on a `YubiKey` (its role), for the hand-off after consume.
    #[must_use]
    pub(crate) fn card_role(approved: &Approved, kind: &CardJobKind) -> Option<KeyRole> {
        match kind {
            CardJobKind::Btc { plan, .. } => crate::yubikey::btc_plan_role(plan),
            CardJobKind::Zec { plan } => crate::yubikey::zec_plan_role(plan),
            _ => crate::yubikey::approval_role(approved),
        }
    }

    /// Holds a consumed `YubiKey` approval and opens the PIN window (spec/10 §9.2). Returns the
    /// approval back when it is not a card approval (the caller signs it in software).
    pub(crate) fn card_begin(
        &mut self,
        approved: Approved,
        kind: CardJobKind,
        ticket: Option<SignTicket>,
    ) -> Result<(), Box<Approved>> {
        let Some(role) = Self::card_role(&approved, &kind) else {
            return Err(Box::new(approved));
        };
        let touches = approval_touches(&approved, &kind);
        self.card.next_id = self.card.next_id.wrapping_add(1);
        let step = CardStep {
            id: self.card.next_id,
            approval_id: approved.id(),
            approved: Some(Box::new(approved)),
            kind,
            ticket,
            role,
            deadline_ms: self.clock.now_ms().saturating_add(CARD_STEP_MS),
            touches,
            error: None,
            swallow_failure: false,
            counters: None,
            presence: None,
            site_stop: false,
            last_try: None,
            own_stop: None,
        };
        if let Some(previous) = self.card.step.take() {
            if previous.approved.is_none() {
                // The older step's PIN is in: its card job runs (or waits for its blockhash)
                // and its result is final — never answered as cancelled, since it may still be
                // signed, journaled and sent. This approval is not used: nothing is signed for
                // it, so its waiter gets 4001 and its own send slot is released.
                self.card.step = Some(previous);
                logging::info("app", "card.busy_refused", &[]);
                self.card_resolve_cancelled(step);
                self.banner(None, text::BUSY.get(self.settings.language).to_owned());
                self.refresh();
                return Ok(());
            }
            // One card step at a time: an older one still waiting for its PIN ends as
            // cancelled (nothing was signed for it).
            self.card_resolve_cancelled(previous);
        }
        // spec/10 §9.3: a card still on its factory PINs (noted at enrolment, cleared by "PIN
        // 설정") does not sign; the approval is dropped before any PIN is asked. One band says
        // it, the yellow T-YK-PIN-NEEDED with its `PIN 설정` (2026-11-10: not also the red
        // T-CARD-FACTORY-PIN).
        if let Some(serial) = self.card_on_defaults(role) {
            logging::info("app", "card.factory_pin_refused", &[]);
            self.card.pin_needed = Some(serial);
            self.card_resolve_failed(step, None);
            return Ok(());
        }
        self.card.step = Some(step);
        logging::info("app", "card.step", &[]);
        self.card_open_pin();
        if self.services.card_tap {
            // One tap = one job (2026-12-08 A6-2, spec/15 §10): no card is read before the PIN
            // (the read would be a tap of its own); the PIN check reads the tries left.
            return Ok(());
        }
        // The tries left, shown before the PIN is entered (spec/10 §9.1; read-only).
        self.key(KeyJob::YubiKey(
            crate::workers::key::yubikey::YkJob::Counters(
                crate::workers::key::yubikey::CounterTarget::Key(role),
            ),
        ));
        Ok(())
    }

    /// A card holding `role` that is still in `hw_accounts.defaults` (factory PINs seen at
    /// enrolment and not yet changed). The card step refuses such a key ([`Self::card_begin`],
    /// the last line of defence); since 2026-11-10 the forms, account cards, connect rows and
    /// dApp signing requests say it first, from this same check.
    pub(crate) fn card_on_defaults(&self, role: KeyRole) -> Option<u32> {
        let meta = self.meta.as_ref()?;
        crate::yubikey::holders(&self.card.records, role)
            .into_iter()
            .find(|serial| meta.hw_accounts.defaults.contains(serial))
    }

    /// [`Self::card_on_defaults`] of an EVM key source.
    pub(crate) fn evm_card_gate(&self, source: yw_core::vault::EvmKeySource) -> Option<u32> {
        match source {
            yw_core::vault::EvmKeySource::Hardware(index) => {
                self.card_on_defaults(KeyRole::Evm { index, btc: None })
            }
            _ => None,
        }
    }

    /// [`Self::card_on_defaults`] of the selected EVM account (S11 and S-HC sign with it).
    pub(crate) fn evm_selected_card_gate(&self) -> Option<u32> {
        self.selected_account()
            .and_then(|(_, source, _)| self.evm_card_gate(source))
    }

    /// [`Self::card_on_defaults`] of an EVM account of this wallet.
    pub(crate) fn evm_account_card_gate(
        &self,
        account: &yw_core::evm::address::Address,
    ) -> Option<u32> {
        self.account_source(account)
            .and_then(|source| self.evm_card_gate(source))
    }

    /// [`Self::card_on_defaults`] of a Solana key source.
    pub(crate) fn sol_card_gate(&self, source: yw_core::slip10::SolKeySource) -> Option<u32> {
        match source {
            yw_core::slip10::SolKeySource::Hardware(index) => {
                self.card_on_defaults(KeyRole::Sol { index })
            }
            _ => None,
        }
    }

    /// [`Self::card_on_defaults`] of a Bitcoin key source of the settings network.
    pub(crate) fn btc_source_card_gate(&self, source: &yw_core::btc::BtcKeySource) -> Option<u32> {
        match *source {
            yw_core::btc::BtcKeySource::Hardware { key, script_type } => key
                .role(self.btc_network_now(), script_type)
                .and_then(|role| self.card_on_defaults(role)),
            _ => None,
        }
    }

    /// [`Self::card_on_defaults`] of the selected Bitcoin account.
    pub(crate) fn btc_selected_card_gate(&self) -> Option<u32> {
        let ctx = self.btc_ctx();
        let account = ctx.btc_meta().map(|meta| *meta.account())?;
        match account {
            yw_core::btc::account::BtcAccountKey::Hardware {
                key, script_type, ..
            } => key
                .role(self.btc_network_now(), script_type)
                .and_then(|role| self.card_on_defaults(role)),
            _ => None,
        }
    }

    /// [`Self::card_on_defaults`] of the Zcash account of the shown network.
    pub(crate) fn zec_card_gate(&self) -> Option<u32> {
        let account = self.zec_account()?;
        match account.source {
            yw_core::zec::ZecKeySource::Hardware { index } => self.card_on_defaults(KeyRole::Zec {
                network: account.network,
                index,
            }),
            _ => None,
        }
    }

    /// The tag of a dApp connect-window row whose `YubiKey` is still on its factory PINs.
    #[must_use]
    pub(crate) fn card_connect_tag(&self, serial: Option<u32>) -> String {
        serial.map_or_else(String::new, |serial| {
            format!(
                "  {}",
                text::CONNECT_TAG.fill(self.settings.language, [&self.card_name(serial)])
            )
        })
    }
}

impl Wallet {
    /// Refuses a dApp signing request of a `YubiKey` key still on its factory PINs: 4100 before
    /// any window (the card step would refuse it only after the approval), and one notice
    /// saying where the PIN is set.
    pub(crate) fn refuse_card_defaults(&mut self, site: &crate::browser::SiteRequest, serial: u32) {
        let text = text::REFUSE_DEFAULTS.fill(
            self.settings.language,
            [&self.origin_display(&site.origin), &self.card_name(serial)],
        );
        if !self.banners.iter().any(|banner| banner.text == text) {
            self.notice(text, crate::screen::Tone::Warn);
            self.refresh();
        }
        logging::info("browser", "site.sign_card_defaults", &[]);
        self.respond(
            &site.reply,
            Err(yw_core::policy::ProviderError::Unauthorized),
        );
    }

    /// `Counters` of the card step's key arrived: the open W11 shows them — or, before the PIN
    /// is entered, what the read found instead (2026-11-10): the card is not connected, another
    /// program holds it, or the connected card does not hold this key (`CardJobError` kinds).
    pub(crate) fn card_counters(
        &mut self,
        role: KeyRole,
        result: Result<crate::yubikey::PinCounters, CardJobError>,
    ) {
        let lang = self.settings.language;
        let holders = crate::yubikey::holders(&self.card.records, role);
        let wanted = if holders.is_empty() {
            "YubiKey".to_owned()
        } else {
            format!("YubiKey {}", self.card_name_list(&holders, "·"))
        };
        let connected = match &result {
            Ok(counters) => self.card_name(counters.serial),
            Err(_) => String::new(),
        };
        let Some(step) = self.card.step.as_mut().filter(|step| step.role == role) else {
            return;
        };
        let card = wanted.trim_start_matches("YubiKey ");
        // The particle follows how the last digit is read (#…2 → 를, #…8 → 을), or the name
        // before `(#serial)` of a named card (2026-11-15).
        let card_object = crate::text::object_particle(card);
        let wanted_object = crate::text::object_particle(&wanted);
        match result {
            Ok(counters) if holders.is_empty() || holders.contains(&counters.serial) => {
                step.counters = Some(counters);
                step.presence = None;
            }
            // The only card connected (read for its serial) does not hold this key.
            Ok(_) => {
                step.presence = Some(
                    text::PRESENCE_OTHER_CARD.fill(lang, [&connected, card, card_object, &wanted]),
                );
            }
            Err(
                CardJobError::NoCard
                | CardJobError::Card(CardError::Transport(
                    yw_core::yubikey::TransportFault::NoReader
                    | yw_core::yubikey::TransportFault::NoCard,
                )),
            ) => {
                step.presence = Some(text::PRESENCE_NOT_FOUND.fill(lang, [&wanted, wanted_object]));
            }
            Err(CardJobError::Card(CardError::Transport(
                yw_core::yubikey::TransportFault::Busy,
            ))) => {
                step.presence = Some(text::PRESENCE_BUSY.get(lang).to_owned());
            }
            Err(CardJobError::Card(CardError::WrongCard)) => {
                step.presence =
                    Some(text::PRESENCE_WRONG_CARD.fill(lang, [card, card_object, &wanted]));
            }
            Err(error @ CardJobError::Card(CardError::Transport(_) | CardError::CardRemoved)) => {
                step.presence = Some(error.text_in(lang));
            }
            Err(_) => return,
        }
        let id = step.id;
        if self.secret_purpose() == Some(Purpose::CardSign(id))
            && let Some(step) = self.card.step.as_ref()
        {
            let details = self.card_details(step);
            self.secret_form(SecretFormOp::Details(details));
        }
    }

    /// The card W11's first step names (2026-11-15): the first card holding `role`, as shown
    /// everywhere else (`name (#serial)` or `#serial`); `None` while no record holds it.
    pub(crate) fn card_step_card(&self, role: KeyRole) -> Option<String> {
        crate::yubikey::holders(&self.card.records, role)
            .first()
            .map(|serial| self.card_name(*serial))
    }

    /// The non-secret lines of the PIN window: the cards holding the key, the last error and
    /// the last-try warning.
    pub(crate) fn card_details(&self, step: &CardStep) -> Vec<String> {
        let lang = self.settings.language;
        let serials = crate::yubikey::holders(&self.card.records, step.role);
        let mut lines = vec![text::DETAIL_KEY.fill(
            lang,
            [&step.role.title_in(lang), &step.role.path_text_in(lang)],
        )];
        if serials.is_empty() {
            lines.push(text::DETAIL_NO_RECORDS.get(lang).to_owned());
        } else {
            lines.push(text::DETAIL_HOLDERS.fill(lang, [&self.card_name_list(&serials, ", ")]));
        }
        if let Some(presence) = &step.presence {
            lines.push(presence.clone());
        }
        if let Some(counters) = step.counters {
            let kind = match step.role.curve() {
                yw_core::yubikey::plan::Curve::Secp256k1 => crate::yubikey::PinKind::OpenPgpUser,
                yw_core::yubikey::plan::Curve::Ed25519 => crate::yubikey::PinKind::PivPin,
            };
            let card = self.card_name(counters.serial);
            for line in counters.lines(lang, &[kind]) {
                lines.push(format!("YubiKey {card} {line}"));
            }
        }
        // 2026-12-09 A6-4 (spec/15 §10): on a one-tap shell, how the card comes after the PIN
        // and that this has not been checked with a real card (P0-17).
        match self.card_reach() {
            CardReach::Inserted => {}
            CardReach::UsbC => {
                lines.push(text::TAP_NFC_OFF.get(lang).to_owned());
                lines.push(text::TAP_UNCONFIRMED.get(lang).to_owned());
            }
            CardReach::NfcOrUsbC => {
                lines.push(text::TAP_NFC_ON.get(lang).to_owned());
                lines.push(text::TAP_UNCONFIRMED.get(lang).to_owned());
            }
        }
        lines
    }

    fn card_open_pin(&mut self) {
        let Some(step) = self.card.step.as_ref() else {
            return;
        };
        let (min, max) = crate::yubikey::pin_bounds(step.role);
        let kind = SecretKind::CardPin {
            min,
            max,
            touches: step.touches,
            per_tx: matches!(step.kind, CardJobKind::ChainMessage),
            serial: crate::yubikey::holders(&self.card.records, step.role)
                .first()
                .copied()
                .unwrap_or(0),
        };
        let details = self.card_details(step);
        let error = step.error.clone();
        let id = step.id;
        let card = self.card_step_card(step.role);
        // 2026-11-20 (S4 P9): the card, details and error lines are made once W11 is shown, in
        // this order (before, `secret_form` right after the open; a refused W11 got none).
        self.open_input_then(
            kind,
            Purpose::CardSign(id),
            true,
            AfterShown::Forms(vec![
                SecretFormOp::Card(card),
                SecretFormOp::Details(details),
                SecretFormOp::Error(error),
            ]),
        );
    }

    /// Whether the card step `id` waits for its PIN (tests, the tour).
    #[must_use]
    pub fn card_waiting(&self, id: u64) -> bool {
        self.card
            .step
            .as_ref()
            .is_some_and(|step| step.id == id && step.approved.is_some())
    }

    /// The card whose last PIN try the running card step's person confirmed ([`CardStep`]
    /// `last_try`, 2026-12-08 A6-2 review): what a card job dispatched after its network step
    /// (SOL transfer, dApp send) carries.
    pub(crate) fn card_last_try(&self) -> Option<u32> {
        self.card.step.as_ref().and_then(|step| step.last_try)
    }

    /// The id of the card step waiting for its PIN, if any.
    #[must_use]
    pub fn card_waiting_id(&self) -> Option<u64> {
        self.card
            .step
            .as_ref()
            .filter(|step| step.approved.is_some())
            .map(|step| step.id)
    }

    /// W11 submitted: the PIN (moved) and the held approval go to the card job — unless the
    /// step's dApp request can no longer be answered (its page went away or its site's grant no
    /// longer names the signer, [`Self::card_site_check`]): then the PIN is wiped unused and
    /// nothing is signed.
    #[expect(
        clippy::too_many_lines,
        reason = "one submit: the checks, then one job per kind (2026-12-08 A6-2 review added `last_try`)"
    )]
    pub(crate) fn card_submit(&mut self, id: u64, pin: Zeroizing<Vec<u8>>) {
        self.close_secret();
        if self.card_waiting(id) && self.card_site_check() {
            drop(pin);
            return;
        }
        let now = self.clock.now_ms();
        let Some(step) = self.card.step.as_mut().filter(|step| step.id == id) else {
            drop(pin);
            return;
        };
        let Some(approved) = step.approved.take() else {
            drop(pin);
            return;
        };
        if yw_core::yubikey::is_factory_secret(&pin) {
            // spec/10 §9.3: a factory value (the user PIN's 123456, or the 12345678 of the
            // admin PIN and PUK) is never sent for a signature.
            drop(pin);
            drop(approved);
            if let Some(step) = self.card.step.take() {
                self.card.pin_needed = crate::yubikey::holders(&self.card.records, step.role)
                    .first()
                    .copied();
                logging::info("app", "card.factory_pin_refused", &[]);
                // The yellow T-YK-PIN-NEEDED band with `PIN 설정` says it (one band); a key no
                // enrolled card holds has no such band, so the red text says it.
                let text = self
                    .card
                    .pin_needed
                    .is_none()
                    .then_some(text::FACTORY_PIN.get(self.settings.language));
                self.card_resolve_failed(step, text);
            }
            return;
        }
        if now >= step.deadline_ms {
            drop(pin);
            drop(approved);
            if let Some(step) = self.card.step.take() {
                self.card_resolve_failed(
                    step,
                    Some(text::STEP_EXPIRED.get(self.settings.language)),
                );
            }
            return;
        }
        step.error = None;
        step.presence = None;
        step.site_stop = false;
        let last_try = step.last_try;
        let ticket = step.ticket;
        let kind = step.kind.clone();
        let touches = step.touches;
        let touch = self.card_prompt(&kind, touches);
        // This step's job goes out: no stop is asked of it (2026-12-08 A6-2).
        self.key_queue.card_go();
        let form = self.card_form(&kind, ticket);
        match kind {
            CardJobKind::EvmTx { info } => self.key(KeyJob::SignEvmCard {
                ticket: ticket.unwrap_or(SignTicket(0)),
                approved,
                info,
                pin,
                last_try,
            }),
            CardJobKind::EvmMessage { typed } => self.key(KeyJob::SignMessageCard {
                ticket: ticket.unwrap_or(SignTicket(0)),
                approved,
                typed,
                pin,
                last_try,
            }),
            CardJobKind::ChainMessage => self.key(KeyJob::SignChainMessageCard {
                ticket: ticket.unwrap_or(SignTicket(0)),
                approved,
                pin,
                last_try,
            }),
            CardJobKind::SolTransfer { cluster } => {
                // The SOL signing deadline runs from here: the blockhash is fetched now.
                self.sol_consumed_card(*approved, cluster, now, PinBuffer::new(pin));
            }
            CardJobKind::SolDappSend { cluster } => {
                // The pre-sign check runs now; the signing deadline starts at its answer.
                self.sol_dapp_presign(
                    *approved,
                    cluster,
                    Some(PinBuffer::new(pin)),
                    ticket.unwrap_or(SignTicket(0)),
                );
            }
            CardJobKind::Btc { plan, tip_height } => self.key(KeyJob::SignBtcCard {
                approved,
                plan,
                tip_height,
                now_unix_ms: self.clock.now_unix_ms(),
                pin,
                last_try,
            }),
            CardJobKind::Zec { plan } => self.key(KeyJob::Zec(Box::new(
                crate::workers::journal::zec::ZecKeyJob::SignCard {
                    approved,
                    plan,
                    now_unix_ms: self.clock.now_unix_ms(),
                    pin,
                    last_try,
                },
            ))),
        }
        // The touch prompt goes next to the `검토` of the form that opened the step (the header
        // band for a dApp request), and is cleared when the card's result comes — only while the
        // step still runs (a SOL transfer whose blockhash step failed at once has ended).
        if self.card.step.as_ref().is_some_and(|step| step.id == id) {
            self.card_notice_set(form, touch, true);
        }
        self.refresh();
    }

    /// The prompt placed when the PIN went to the card: touch it ([`touch_text_in`]), or, on a
    /// one-tap shell, hold it until done (2026-12-08 A6-2, [`text::CARD_HOLD`]).
    fn card_prompt(&self, kind: &CardJobKind, touches: u8) -> String {
        let lang = self.settings.language;
        let touches_text = touches.max(1).to_string();
        // 2026-12-09 A6-4 (§18 114 (6)): by the NFC signing switch; before, always the NFC words.
        match self.card_reach() {
            CardReach::Inserted => touch_text_in(lang, kind, touches),
            CardReach::UsbC => text::CARD_HOLD_USB.fill(lang, [&touches_text]),
            CardReach::NfcOrUsbC => text::CARD_HOLD.fill(lang, [&touches_text]),
        }
    }

    /// How this shell's card reaches it (2026-12-09 A6-4, [`CardReach`]): Windows `Inserted`; a
    /// one-tap shell `NfcOrUsbC` only while NFC signing is on ([`Self::card_nfc_on`]).
    pub(crate) fn card_reach(&self) -> CardReach {
        if !self.services.card_tap {
            CardReach::Inserted
        } else if self.card_nfc_on() {
            CardReach::NfcOrUsbC
        } else {
            CardReach::UsbC
        }
    }

    /// Whether NFC signing is on (2026-12-09 A6-4, spec/15 §10, §18 66, 116): a shell with the
    /// switch (`Services::card_nfc`, Android), unlocked, whose sealed meta says on. Off without a
    /// meta (fail closed).
    pub(crate) fn card_nfc_on(&self) -> bool {
        self.services.card_nfc.is_some()
            && matches!(self.mode, AppMode::Unlocked { .. })
            && self.meta.as_ref().is_some_and(|meta| meta.card_nfc)
    }

    /// Sets the shell's switch to [`Self::card_nfc_on`] (2026-12-09 A6-4): after every change of
    /// the wallet's screen (`Wallet::refresh`), when a meta is loaded and at the lock.
    pub(crate) fn card_nfc_sync(&self) {
        if let Some(switch) = &self.services.card_nfc {
            switch.set(self.card_nfc_on());
        }
    }

    /// Settings → `YubiKey` `NFC 서명` `켜기`/`끄기` (2026-12-09 A6-4, spec/15 §10, §18 66, 116;
    /// Android only): the sealed meta's switch, saved at once; the shell's switch follows. Since
    /// the 2026-12-09 A6-4 review `켜기` reaches this only after W03's password was checked
    /// (`Purpose::CardNfcOn`, `KeyOutcome::PasswordChecked`); `끄기` at once.
    pub(crate) fn card_nfc_set(&mut self, on: bool) {
        if self.services.card_nfc.is_none() || !matches!(self.mode, AppMode::Unlocked { .. }) {
            return;
        }
        if let Some(meta) = self.meta.as_mut()
            && meta.card_nfc != on
        {
            meta.card_nfc = on;
            logging::info(
                "app",
                "card.nfc_switch",
                &[("on", Field::Word(if on { "yes" } else { "no" }))],
            );
            self.save_meta();
        }
        self.card_nfc_sync();
        self.refresh();
    }

    /// W11 cancelled (or closed, or timed out): nothing is signed.
    pub(crate) fn card_cancel(&mut self, id: u64) {
        let Some(step) = self.card.step.take() else {
            return;
        };
        if step.id != id || step.approved.is_none() {
            self.card.step = Some(step);
            return;
        }
        let form = self.card_form(&step.kind, step.ticket);
        self.card_resolve_cancelled(step);
        let cancelled = text::CARD_CANCELLED.get(self.settings.language);
        self.card_notice_set(form, cancelled.to_owned(), false);
        self.refresh();
    }

    /// Why the dApp request of the card step waiting for its PIN can no longer be signed for
    /// (spec/05 §4.5, spec/10 §9.2, 2026-11-13): its page went away — closed, reloaded,
    /// navigated or the request cancelled, so the dispatcher no longer holds it — (4001), or its
    /// site's grant no longer names the signer — a disconnect in S13 or by the dApp itself
    /// (`wallet_revokePermissions`, `sol_disconnect`, `btc_disconnect`), a `WalletConnect`
    /// session ended, the account hidden or removed — (4100). `None` for an app send, a step
    /// past its PIN, or a request that can still be answered.
    fn card_site_gone(&self) -> Option<ProviderError> {
        let ticket = self
            .card
            .step
            .as_ref()
            .filter(|step| step.approved.is_some())?
            .ticket?;
        self.card_ticket_gone(ticket)
    }

    /// [`Self::card_site_gone`] of the dApp request of waiter `ticket`, whatever the step's state.
    fn card_ticket_gone(&self, ticket: SignTicket) -> Option<ProviderError> {
        let browser = self.browser.as_ref()?;
        let waiter = browser.waiters.get(&ticket)?;
        let reply = waiter.reply()?;
        if !browser.core.is_pending(&reply) {
            return Some(ProviderError::UserRejected);
        }
        (!self.waiter_grant_holds(waiter)).then_some(ProviderError::Unauthorized)
    }

    /// Ends the card step waiting for its PIN when its dApp request can no longer be answered
    /// ([`Self::card_site_gone`]): W11 closes, the held approval is dropped (nothing is signed),
    /// the waiter gets 4100 (grant gone) or 4001 (page gone), the step's send slot is released
    /// and the header band says why. Returns whether it ended. A step past its PIN is left alone:
    /// its card job finishes (an APDU already sent completes, spec/10 §10) and its answer checks
    /// the grant again (spec/05 §4.5). Called on every revoke, account removal and page cancel,
    /// at PIN submission and before W11 opens again after a refused PIN.
    pub(crate) fn card_site_check(&mut self) -> bool {
        self.card_site_stop();
        let Some(error) = self.card_site_gone() else {
            return false;
        };
        let Some(step) = self.card.step.take() else {
            return false;
        };
        if self.secret_purpose() == Some(Purpose::CardSign(step.id)) {
            self.close_secret();
        }
        logging::info("app", "card.site_ended", &[]);
        self.card_notice_clear();
        let CardStep {
            ticket,
            kind,
            approved,
            swallow_failure,
            ..
        } = step;
        drop(approved);
        if swallow_failure {
            // Ended between a refused PIN's returned approval and that job's failure (from
            // `card_unused` itself, or a revoke in between): the failure still comes and is not
            // shown (2026-11-13; before, it reached `on_signed`, whose red card-error band
            // contradicted this notice).
            self.card.ended_unused = ticket;
        }
        if let Some(reply) = ticket
            .and_then(|ticket| self.take_sign_waiter(ticket))
            .and_then(|waiter| waiter.reply())
        {
            self.respond(&reply, Err(error.clone()));
        }
        self.card_release(&kind, ticket);
        let ended = if error == ProviderError::Unauthorized {
            text::CARD_SITE_REVOKED
        } else {
            text::CARD_SITE_GONE
        };
        let ended = ended.get(self.settings.language);
        self.card_notice_set(CardForm::Site, ended.to_owned(), false);
        self.refresh();
        true
    }

    /// On a one-tap shell (`Services::card_tap`), a step past its PIN whose site's request ended
    /// asks its job to stop (2026-12-08 A6-2, spec/10 §9.2, spec/15 §18 114): the card source
    /// waits for the person's card inside the job, and a job not yet past its VERIFY then ends
    /// with no card — its approval comes back unused ([`Self::card_unused`]), which ends the step
    /// like a step waiting for its PIN (4001 / 4100, nothing signed). A job past its VERIFY
    /// finishes (spec/10 §10) and its answer checks the grant again (spec/05 §4.5). Windows keeps
    /// a step past its PIN alone: its card job never waits for a person.
    fn card_site_stop(&mut self) {
        if !self.services.card_tap {
            return;
        }
        let Some(ticket) = self
            .card
            .step
            .as_ref()
            .filter(|step| step.approved.is_none() && !step.site_stop)
            .and_then(|step| step.ticket)
        else {
            return;
        };
        if self.card_ticket_gone(ticket).is_none() {
            return;
        }
        self.key_queue.stop_card();
        if let Some(step) = self.card.step.as_mut() {
            step.site_stop = true;
        }
        logging::info("app", "card.site_stop", &[]);
    }

    /// Asks a one-tap step's running job to stop (2026-12-09 A6-4, spec/10 §9.2, spec/15 §10):
    /// the header band's `YubiKey 기다림 취소` or the step's 120 s bound. Only on a one-tap shell,
    /// only for a step past its PIN, once. The job's approval comes back unused when it had not
    /// reached its VERIFY ([`Self::card_unused`]); a job past it finishes.
    pub(crate) fn card_wait_stop(&mut self, why: CardOwnStop) {
        if !self.services.card_tap {
            return;
        }
        let Some(step) = self.card.step.as_mut() else {
            return;
        };
        // 2026-12-09 A6-4 review: a step its site already stopped (`site_stop`) is left to that
        // stop, whose end answers the site (4100 / 4001 and the revoke notice); before, the 120 s
        // bound reached before the job's end turned it into an expiry (-32603).
        if step.approved.is_some() || step.own_stop.is_some() || step.site_stop {
            return;
        }
        step.own_stop = Some(why);
        self.key_queue.stop_card();
        logging::info(
            "app",
            "card.wait_stop",
            &[(
                "why",
                Field::Word(match why {
                    CardOwnStop::Person => "person",
                    CardOwnStop::Expired => "expired",
                }),
            )],
        );
        self.refresh();
    }

    /// Whether the header band offers `YubiKey 기다림 취소` (2026-12-09 A6-4): a one-tap step
    /// past its PIN, `Some(stopping)`. 2026-12-09 android-a6 phase review (spec/15 §10 'A6 단계
    /// 검토의 몫'): `pub`, so the Android shell tells Java while a one-tap job waits for the card
    /// (yw-android `ui_host`'s `card_wait` frame), which puts the main screen in front of an
    /// in-app browser tab for the wait; before, `pub(crate)`.
    #[must_use]
    pub fn card_tap_waiting(&self) -> Option<bool> {
        if !self.services.card_tap {
            return None;
        }
        let step = self.card.step.as_ref()?;
        step.approved
            .is_none()
            .then_some(step.own_stop.is_some() || step.site_stop)
    }

    /// The form that opened a step of `kind` (its waiter `ticket`).
    fn card_form(&self, kind: &CardJobKind, ticket: Option<SignTicket>) -> CardForm {
        match kind {
            CardJobKind::EvmTx { .. } => {
                if ticket.is_some_and(|ticket| {
                    self.evm.signing.get(&ticket).is_some_and(|slot| slot.form)
                }) {
                    CardForm::EvmSend
                } else {
                    CardForm::Site
                }
            }
            CardJobKind::EvmMessage { .. } => {
                if ticket.is_some_and(|ticket| self.hypercore.pending.contains_key(&ticket)) {
                    CardForm::HyperCore
                } else {
                    CardForm::Site
                }
            }
            CardJobKind::ChainMessage | CardJobKind::SolDappSend { .. } => CardForm::Site,
            CardJobKind::SolTransfer { .. } => CardForm::SolSend,
            CardJobKind::Btc { plan, .. } => {
                if plan.replaces().is_some() {
                    CardForm::BtcBump
                } else {
                    CardForm::BtcSend
                }
            }
            CardJobKind::Zec { .. } => CardForm::ZecSend,
        }
    }

    /// Whether `form` is the screen shown now.
    fn card_form_shown(&self, form: CardForm) -> bool {
        use crate::wallet::Screen;
        match form {
            CardForm::EvmSend => matches!(self.screen, Screen::Send),
            CardForm::SolSend => matches!(self.screen, Screen::SolSend),
            CardForm::BtcSend => matches!(self.screen, Screen::BtcSend),
            CardForm::BtcBump => matches!(self.screen, Screen::BtcBump),
            CardForm::ZecSend => {
                matches!(self.screen, Screen::Main)
                    && self
                        .meta
                        .as_ref()
                        .is_some_and(|meta| meta.prefs.tab == crate::meta::Tab::Zec)
            }
            CardForm::HyperCore => matches!(self.screen, Screen::HyperCore),
            CardForm::Site => false,
        }
    }

    /// The line next to `form`'s `검토`.
    fn card_form_line(&mut self, form: CardForm) -> Option<&mut Option<String>> {
        match form {
            CardForm::EvmSend => Some(&mut self.evm.send.info),
            CardForm::SolSend => Some(&mut self.sol.send.info),
            CardForm::BtcSend => Some(&mut self.btc.send.info),
            CardForm::BtcBump => Some(&mut self.btc.bump.info),
            CardForm::ZecSend => Some(&mut self.zec.send_info),
            CardForm::HyperCore => Some(&mut self.hypercore.form.info),
            CardForm::Site => None,
        }
    }

    /// Says `text` of the card step next to `form`'s `검토` when that form is on screen, else in
    /// the header band (spec/10 §9.2, 2026-11-10; like a signature's result, `on_signed`). A
    /// `progress` line (the touch prompt) is remembered so the card's result clears it.
    fn card_notice_set(&mut self, form: CardForm, text: String, progress: bool) {
        self.card_notice_clear();
        let placed = if self.card_form_shown(form) {
            form
        } else {
            CardForm::Site
        };
        match self.card_form_line(placed) {
            Some(line) => *line = Some(text.clone()),
            None => self.info = Some(text.clone()),
        }
        if progress {
            self.card.notice = Some(CardNotice { text, form: placed });
        }
    }

    /// The card's result came (signed, failed, cancelled, the PIN asked again): the touch prompt
    /// leaves the form's line and the header band.
    pub(crate) fn card_notice_clear(&mut self) {
        let Some(notice) = self.card.notice.take() else {
            return;
        };
        if let Some(line) = self.card_form_line(notice.form)
            && line.as_deref() == Some(notice.text.as_str())
        {
            *line = None;
        }
        if self.info.as_deref() == Some(notice.text.as_str()) {
            self.info = None;
        }
    }

    /// Ends a step whose approval was not used: a dApp gets 4001 (user rejected), the in-flight
    /// slot of the send is released.
    fn card_resolve_cancelled(&mut self, step: CardStep) {
        logging::info("app", "card.cancelled", &[]);
        self.card_notice_clear();
        let CardStep { ticket, kind, .. } = step;
        if let Some(ticket) = ticket {
            self.browser_sign_cancelled(ticket);
        }
        self.card_release(&kind, ticket);
    }

    /// Ends a step without a signature for another reason (`text` shown as a header band; `None`
    /// when another band says it — the factory-PIN refusal's T-YK-PIN-NEEDED).
    fn card_resolve_failed(&mut self, step: CardStep, text: Option<&str>) {
        logging::info("app", "card.failed", &[]);
        self.card_notice_clear();
        let CardStep { ticket, kind, .. } = step;
        if let Some(ticket) = ticket {
            match kind {
                CardJobKind::EvmMessage { .. } => {
                    self.browser_message_signed(MessageSigned {
                        ticket,
                        result: Err(crate::events::MessageSignFailure::Card(CardJobError::Card(
                            CardError::Conditions,
                        ))),
                    });
                }
                // A dApp send's waiter is a chain waiter too: -32603, nothing was signed.
                CardJobKind::ChainMessage | CardJobKind::SolDappSend { .. } => {
                    self.browser_chain_message_signed(&ChainMessageSigned {
                        ticket,
                        result: Err(false),
                    });
                }
                _ => self.browser_tx_signed(ticket, Err(())),
            }
        }
        self.card_release(&kind, ticket);
        if let Some(text) = text {
            self.banner(None, text.to_owned());
        }
        self.refresh();
    }

    /// The send slot of a step that ends without a signature: an EVM transaction releases only
    /// the slot of its own approval (by its ticket, spec/03 §3.6), never another open one's.
    fn card_release(&mut self, kind: &CardJobKind, ticket: Option<SignTicket>) {
        match kind {
            CardJobKind::EvmTx { .. } => {
                if let Some(ticket) = ticket {
                    self.release_signing(ticket);
                }
            }
            CardJobKind::SolTransfer { .. } => self.sol.slot = None,
            CardJobKind::SolDappSend { .. } => {
                if let Some(ticket) = ticket {
                    self.sol
                        .dapp_presign
                        .retain(|_, pending| pending.ticket != ticket);
                }
            }
            CardJobKind::Btc { .. } => self.btc.slot = false,
            CardJobKind::Zec { .. } => self.zec_card_cancelled(),
            CardJobKind::EvmMessage { .. } | CardJobKind::ChainMessage => {}
        }
    }

    /// A `SignChainMessageCard` signature repeated its key's nonce (2026-12-14 A7-13 review,
    /// spec/10 §6.6): the key is blocked now; the header band says so (the site got -32603 with no
    /// text of its own). Before, the app said nothing until the key's next card job.
    pub(crate) fn card_nonce_repeated(&mut self) {
        let text = CardJobError::NonceRepeated.text_in(self.settings.language);
        self.banner(None, text);
        self.refresh();
    }

    /// The worker returned an unused approval after a refused PIN check: while the step is
    /// within its bound and the error allows it, the PIN window opens again (the failure outcome
    /// that follows is then not shown); otherwise the approval is dropped and the failure is
    /// shown as usual.
    fn card_unused(&mut self, approved: Box<Approved>, error: CardJobError) {
        let now = self.clock.now_ms();
        // 2026-12-13 A7-13 (spec/10 §6.6): a key blocked for a repeated nonce is said in the
        // header band on every path (a site's message answer carries no text of its own).
        if error == CardJobError::NonceRepeated {
            let text = error.text_in(self.settings.language);
            self.banner(None, text);
        }
        let Some(step) = self.card.step.as_mut() else {
            return;
        };
        if step.approved.is_some() || step.approval_id != approved.id() {
            return;
        }
        logging::info(
            "app",
            "card.pin_refused",
            &[(
                "error",
                Field::Word(match error {
                    CardJobError::Card(error) => error.log_name(),
                    CardJobError::NoCard => "no_card",
                    CardJobError::Enrol(_) => "enrol",
                    CardJobError::Removed { pin_sent: false } => "removed",
                    CardJobError::Removed { pin_sent: true } => "removed_pin_sent",
                    CardJobError::PinLastTry { .. } => "pin_last_try",
                    CardJobError::WrongPinLast { .. } => "wrong_pin_last",
                    CardJobError::NonceRepeated => "nonce_repeated",
                }),
            )],
        );
        // 2026-12-09 A6-4 review: the site's stop is decided first, so a revoke or page cancel
        // after the person's own stop still answers the site with its own end (4100 / 4001 and
        // the revoke notice); before, the wallet's stop was checked first and won.
        if step.site_stop {
            // The job stopped for its site (2026-12-08 A6-2): the step ends as one waiting for
            // its PIN would, whatever its deadline or error (nothing was signed).
            step.site_stop = false;
            step.approved = Some(approved);
            step.swallow_failure = true;
            self.key_queue.card_go();
            if self.card_site_check() {
                return;
            }
            let Some(step) = self.card.step.as_mut() else {
                return;
            };
            let Some(approved) = step.approved.take() else {
                return;
            };
            if step.own_stop.is_some() {
                // The wallet stopped it too: it ends with the job's failure (`card_filter`).
                drop(approved);
                return;
            }
            step.swallow_failure = false;
            self.card_unused_retry(approved, error, now);
            return;
        }
        if step.own_stop.is_some() {
            // The wallet stopped the job (2026-12-09 A6-4): nothing was signed. The step ends
            // when the job's failure comes (`card_filter`), which is then not shown.
            drop(approved);
            step.swallow_failure = true;
            self.key_queue.card_go();
            return;
        }
        self.card_unused_retry(approved, error, now);
    }

    /// [`Self::card_unused`] of a step that may ask for the PIN again.
    fn card_unused_retry(&mut self, approved: Box<Approved>, error: CardJobError, now: u64) {
        let Some(step) = self.card.step.as_mut() else {
            return;
        };
        if !retryable(error) || now >= step.deadline_ms {
            return;
        }
        step.approved = Some(approved);
        step.swallow_failure = true;
        // A wrong PIN's text names the PIN and carries the tries left ("한 번 더 틀리면
        // 잠깁니다" at one).
        let kind = match step.role.curve() {
            yw_core::yubikey::plan::Curve::Secp256k1 => crate::yubikey::PinKind::OpenPgpUser,
            yw_core::yubikey::plan::Curve::Ed25519 => crate::yubikey::PinKind::PivPin,
        };
        if let CardJobError::Card(CardError::WrongPin { retries }) = error
            && let Some(counters) = step.counters.as_mut()
        {
            match kind {
                crate::yubikey::PinKind::OpenPgpUser => counters.pw1 = Some(retries),
                _ => counters.piv_pin = Some(retries),
            }
        }
        if let CardJobError::PinLastTry { serial } | CardJobError::WrongPinLast { serial } = error {
            // 2026-12-08 A6-2 review (spec/10 §9.1): the one-tap job held the PIN back from a card
            // with one try left. W11 opens again with that card's counter line ("남은 시도 1회 —
            // 한 번 더 틀리면 잠깁니다") before the PIN is typed again, and the next submit sends
            // it to that card. 2026-12-09 android-a6 phase review: so does a wrong PIN that left
            // that card one try (`WrongPinLast`, its text the warning); before, the one-tap step
            // had no counters and no serial, so the warned resubmit was held back once more
            // (`PinLastTry`) and the PIN had to be submitted a third time.
            let mut counters = crate::yubikey::PinCounters {
                serial,
                ..crate::yubikey::PinCounters::default()
            };
            match kind {
                crate::yubikey::PinKind::OpenPgpUser => counters.pw1 = Some(1),
                _ => counters.piv_pin = Some(1),
            }
            step.counters = Some(counters);
            step.last_try = Some(serial);
        }
        // A blocked PIN says what is safe for this card's keys (2026-11-10).
        let serial = step.counters.map(|counters| counters.serial).or_else(|| {
            crate::yubikey::holders(&self.card.records, step.role)
                .first()
                .copied()
        });
        let names = self
            .meta
            .as_ref()
            .map_or(&[][..], |meta| meta.hw_card_names.as_slice());
        let context = serial.map_or_else(crate::yubikey::PinContext::default, |serial| {
            crate::yubikey::PinContext::of(&self.card.records, names, serial, kind)
        });
        step.error = Some(error.text_for_in(self.settings.language, kind, &context));
        // A site disconnected (or a page gone) while the card checked the PIN: the step ends
        // here instead of asking for the PIN again (2026-11-13).
        if self.card_site_check() {
            return;
        }
        self.card_open_pin();
    }

    /// The waiter ticket of a dApp signing outcome (EVM transaction or message, Solana or Bitcoin
    /// message, Solana dApp send).
    fn card_outcome_ticket(outcome: &KeyOutcome) -> Option<SignTicket> {
        match outcome {
            KeyOutcome::SignedEvm(EvmSigned { ticket, .. })
            | KeyOutcome::SignedMessage(MessageSigned { ticket, .. })
            | KeyOutcome::SignedChainMessage(ChainMessageSigned { ticket, .. })
            | KeyOutcome::SignedSolDapp(crate::events::SolDappSigned { ticket, .. }) => {
                Some(*ticket)
            }
            _ => None,
        }
    }

    /// Whether `outcome` is the final outcome of the card step's job.
    fn card_outcome_matches(step: &CardStep, outcome: &KeyOutcome) -> bool {
        match (&step.kind, outcome) {
            (CardJobKind::EvmTx { .. }, KeyOutcome::SignedEvm(EvmSigned { ticket, .. }))
            | (
                CardJobKind::EvmMessage { .. },
                KeyOutcome::SignedMessage(MessageSigned { ticket, .. }),
            )
            | (
                CardJobKind::ChainMessage,
                KeyOutcome::SignedChainMessage(ChainMessageSigned { ticket, .. }),
            )
            | (
                CardJobKind::SolDappSend { .. },
                KeyOutcome::SignedSolDapp(crate::events::SolDappSigned { ticket, .. }),
            ) => step.ticket == Some(*ticket),
            (CardJobKind::SolTransfer { .. }, KeyOutcome::SignedSol(_))
            | (CardJobKind::Btc { .. }, KeyOutcome::SignedBtc(_)) => true,
            (CardJobKind::Zec { .. }, KeyOutcome::Zec(outcome)) => outcome.is_signed(),
            _ => false,
        }
    }

    /// The card step's view of a key outcome, before the usual handling: `None` when it was
    /// taken here (a returned approval, or the failure of an attempt that is asked again).
    pub(crate) fn card_filter(&mut self, outcome: KeyOutcome) -> Option<KeyOutcome> {
        if let KeyOutcome::CardUnused(approved, error) = outcome {
            // The card answered (the PIN is asked again or the step ends): no touch is due.
            self.card_notice_clear();
            self.card_unused(approved, error);
            return None;
        }
        // The failure of a refused PIN whose step ended because its site went away (2026-11-13).
        if self.card.ended_unused.is_some()
            && Self::card_outcome_ticket(&outcome) == self.card.ended_unused
        {
            self.card.ended_unused = None;
            return None;
        }
        let Some(step) = self.card.step.as_ref() else {
            return Some(outcome);
        };
        if !Self::card_outcome_matches(step, &outcome) {
            return Some(outcome);
        }
        // The card's result (signed or failed): the touch prompt goes.
        self.card_notice_clear();
        let Some(step) = self.card.step.as_mut() else {
            return Some(outcome);
        };
        if step.swallow_failure {
            step.swallow_failure = false;
            if step.approved.is_none()
                && let Some(why) = step.own_stop
                && let Some(step) = self.card.step.take()
            {
                // 2026-12-09 A6-4: the job the wallet stopped ended with no card.
                match why {
                    CardOwnStop::Person => {
                        let form = self.card_form(&step.kind, step.ticket);
                        self.card_resolve_cancelled(step);
                        let lang = self.settings.language;
                        self.card_notice_set(
                            form,
                            text::CARD_CANCELLED.get(lang).to_owned(),
                            false,
                        );
                        self.refresh();
                    }
                    CardOwnStop::Expired => self.card_resolve_failed(
                        step,
                        Some(text::STEP_EXPIRED_CANCELLED.get(self.settings.language)),
                    ),
                }
            }
            return None;
        }
        if step.approved.is_none() {
            // The job ran: its outcome is final (shown by the usual handler).
            if step.site_stop || step.own_stop.is_some() {
                // It passed its VERIFY before the stop and finished (2026-12-08 A6-2).
                self.key_queue.card_go();
            }
            self.card.step = None;
        }
        Some(outcome)
    }

    /// Main timer: the card step's 120 s bound, and a PIN window that is gone (closed without
    /// a cancel, refused by capture exclusion) ends the step as cancelled.
    pub(crate) fn card_tick(&mut self, now: u64) {
        let Some(step) = self.card.step.as_ref() else {
            return;
        };
        if step.approved.is_none() {
            // 2026-12-09 A6-4 (spec/10 §9.2): a one-tap job still waiting for the card at the
            // step's bound is asked to stop; before, it waited until its own 120 s wait ended.
            if now >= step.deadline_ms {
                self.card_wait_stop(CardOwnStop::Expired);
            }
            return;
        }
        let id = step.id;
        let expired = now >= step.deadline_ms;
        let window_gone = self.secret_purpose() != Some(Purpose::CardSign(id));
        if !expired && !window_gone {
            return;
        }
        if self.secret_purpose() == Some(Purpose::CardSign(id)) {
            self.close_secret();
        }
        if let Some(step) = self.card.step.take() {
            if expired {
                self.card_resolve_failed(
                    step,
                    Some(text::STEP_EXPIRED_CANCELLED.get(self.settings.language)),
                );
            } else {
                self.card_resolve_cancelled(step);
                self.refresh();
            }
        }
    }

    /// A SOL card transfer that will not reach the card (its blockhash step failed after the
    /// PIN): the in-flight step ends (the pending entry, with the PIN, is already dropped).
    pub(crate) fn card_abandon_sol(&mut self) {
        if self.card.step.as_ref().is_some_and(|step| {
            step.approved.is_none() && matches!(step.kind, CardJobKind::SolTransfer { .. })
        }) {
            self.key_queue.card_go();
            self.card.step = None;
            self.card_notice_clear();
        }
    }

    /// A card dApp send that will not reach the card (its pre-sign check failed or the request
    /// ended after the PIN): the in-flight step of `ticket` ends (its pending entry, with the
    /// PIN, is already dropped).
    pub(crate) fn card_abandon_dapp(&mut self, ticket: SignTicket) {
        if self.card.step.as_ref().is_some_and(|step| {
            step.approved.is_none()
                && step.ticket == Some(ticket)
                && matches!(step.kind, CardJobKind::SolDappSend { .. })
        }) {
            self.key_queue.card_go();
            self.card.step = None;
            self.card_notice_clear();
        }
    }

    /// Lock: the held approval and any PIN are dropped; a dApp waiter gets 4001.
    pub(crate) fn card_lock(&mut self) {
        if let Some(step) = self.card.step.take() {
            let waiting = step.approved.is_some();
            if waiting {
                self.card_resolve_cancelled(step);
            }
        }
        self.card_notice_clear();
        self.card.clear();
        self.key_queue.card_go();
        // 2026-12-09 A6-4: NFC signing is off while locked, whatever the meta says.
        if let Some(switch) = &self.services.card_nfc {
            switch.set(false);
        }
    }
}

/// Holder cards named in a source before ` +N`. 2026-11-23 (spec/15 §11.4 S4d E0b): moved here
/// with `Wallet::card_source` from `ui::screens_accounts` (unchanged).
const SHOWN_CARDS: usize = 2;

impl Wallet {
    /// The source of a `YubiKey` account (2026-11-15): `YubiKey: 메인·백업` — the cards holding
    /// the key of `role` by name (`#serial` when unnamed; the serial stays in Settings and the
    /// PIN window, the item is kept short), more than two as the first two + ` +N`. `YubiKey`
    /// alone when no card record holds it (or the role is not known).
    #[must_use]
    pub(crate) fn card_source(&self, role: Option<KeyRole>) -> String {
        let lang = self.settings.language;
        let serials = role.map_or_else(Vec::new, |role| {
            crate::yubikey::holders(&self.card.records, role)
        });
        if serials.is_empty() {
            return "YubiKey".to_owned();
        }
        let mut cards = serials
            .iter()
            .take(SHOWN_CARDS)
            .map(|serial| crate::yubikey::card_short_label(self.card_names(), *serial))
            .collect::<Vec<_>>()
            .join("·");
        if let Some(more) = serials
            .len()
            .checked_sub(SHOWN_CARDS)
            .filter(|more| *more > 0)
        {
            cards.push_str(&text::MORE_CARDS.fill(lang, [&more.to_string()]));
        }
        text::SOURCE_CARDS.fill(lang, [&cards])
    }
}

#[cfg(test)]
mod tests {
    use yw_core::approval::ApprovalStore;
    use yw_core::bip32::path::AccountIndex;
    use yw_core::slip10::SolKeySource;
    use yw_core::sol::SolCluster;
    use yw_core::sol::dapp::{
        SolSendOptions, SolTxFacts, SolTxItemFacts, SolTxMode, SolTxRequest, build_sol_tx_request,
    };
    use yw_core::sol::display::SimSummary;

    use super::{CardJobKind, T_CARD_TOUCH, approval_touches, touch_text};

    /// spec/07 §20.8, spec/10 §6.4 (moved from the key worker's card test, 2026-11-17): the card
    /// step of a sign-only dApp request of three transactions asks for one touch per
    /// transaction; a single touch keeps the plain prompt.
    #[test]
    fn chain_message_touches_one_per_transaction() {
        let public = yw_core::codec::base58::base58_decode_32(
            "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk",
        )
        .unwrap();
        let tx = |tag: u8| {
            let mut out = vec![1_u8];
            out.extend_from_slice(&[0; 64]);
            out.extend_from_slice(&[1, 0, 1, 2]);
            out.extend_from_slice(&public);
            out.extend_from_slice(&[5; 32]);
            out.extend_from_slice(&[7; 32]);
            out.extend_from_slice(&[1, 1, 1, 0, 1, tag]);
            out
        };
        let item = SolTxItemFacts {
            tables: Ok((0, Vec::new())),
            pre: Vec::new(),
            post: None,
            sim: SimSummary::NoResult,
            sim_replaced_blockhash: false,
            rpc_fee: Some(5_000),
            blockhash_valid: Some(true),
        };
        let request = SolTxRequest {
            id: yw_core::approval::ApprovalId([9; 16]),
            origin: yw_core::policy::BrowserOrigin::parse("https://app.example").unwrap(),
            cluster: SolCluster::Devnet,
            source: SolKeySource::Hardware(AccountIndex::ZERO),
            public,
            label: "Solana 1".to_owned(),
            mode: SolTxMode::SignOnly,
            options: SolSendOptions::default(),
            txs: (1..=3).map(tx).collect(),
        };
        let facts = SolTxFacts {
            items: vec![item; 3],
            mints: Vec::new(),
            unread_mints: Vec::new(),
            known: Vec::new(),
            fee_cap: 100_000,
        };
        let draft = build_sol_tx_request(yw_core::lang::Lang::Ko, &request, &facts).unwrap();
        let mut store = ApprovalStore::new();
        let issued = store.issue(draft, 1, 1_800_000_000_000).unwrap();
        let approved = store.consume(issued.id, issued.digest, 2).unwrap();
        let kind = CardJobKind::ChainMessage;
        let touch_count = approval_touches(&approved, &kind);
        assert_eq!(touch_count, 3);
        assert_eq!(
            touch_text(&kind, touch_count),
            "YubiKey가 깜박일 때마다 터치하세요 — 모두 3회(거래마다 한 번)"
        );
        assert_eq!(touch_text(&kind, 1), T_CARD_TOUCH);
    }
}
