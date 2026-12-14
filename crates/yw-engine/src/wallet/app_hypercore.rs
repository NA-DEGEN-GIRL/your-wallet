//! `HyperCore` on the UI thread (D34, spec/11 §8): the card on the EVM tab (balances), the
//! transfer form (S-HC), the approval item (`HyperCore 전송`, kind 0x40), the signed-action
//! submission and the session activity. Trading is out of scope.
//!
//! Flow: form → [`HcApprovalItem`] → A01 (draft built in yw-core from the item) → consume →
//! `SignMessage { typed: true }` (vault) or the card step (`YubiKey`) → the signature comes back
//! through [`Wallet::hc_message_signed`] → `POST /exchange` on the RPC worker → the reply status is
//! the activity status (Hyperliquid has no transaction hash; the nonce/time is the key) →
//! balances refresh.

use std::collections::HashMap;

use yw_core::approval::Approved;
use yw_core::evm::address::Address;
use yw_core::evm::amount::{U256, parse_units};
use yw_core::evm::eip712::{DecodedTypedData, HlUserAction, KnownSchema, TdNode};
use yw_core::hypercore::display::{HcRecipient, HlSiteFacts};
use yw_core::hypercore::{
    HcAction, HcExchangeReply, HcKind, HcNetwork, HcPayload, HcToken, USD_DECIMALS,
    WITHDRAW_FEE_USDC, parse_amount,
};
use yw_core::lang::Lang;
use yw_core::vault::EvmKeySource;

use crate::approval::{QueueOutcome, QueueSource};
use crate::browser::SiteRequest;
use crate::cmd::HcPress;
use crate::cmd::Row;
use crate::events::{KeyJob, MessageSignFailure, MessageSigned, SignTicket};
use crate::flow::evm::form::{AddressNote, check_recipient};
use crate::form::EditField;
use crate::hypercore::{HcBalances, HcEndpoint, HcEvent, HcRpcJob, api_available, api_units};
use crate::logging::{self, Field};
use crate::wallet::app_evm::{QueuedItem, SendAsset};
use crate::wallet::{AppMode, Screen, Wallet};
use crate::workers::rpc::RpcJob;

/// Balance refresh while the card or S-HC is visible.
pub const HC_REFRESH_MS: u64 = 15_000;
/// Session activity rows kept.
const MAX_ACTIVITY: usize = 50;

/// The `HyperCore` form and activity texts (spec/11 §8; English spec/14).
pub mod text {
    yw_core::texts! {
        /// S-HC while the balances load (a status, not an input error).
        LOADING = "HyperCore 잔액을 불러오는 중입니다" / "Loading the HyperCore balances";
        /// A withdrawal to the signing account itself (the form's default): information, not
        /// the "보내는 계정과 같은 주소" warning of a send.
        WITHDRAW_OWN = "서명 계정과 같은 주소 — Arbitrum One의 내 주소로 출금합니다."
            / "Same address as the signing account — withdraws to your own address on Arbitrum One.";
        STATUS_SIGNING = "서명 중" / "Signing";
        STATUS_SUBMITTING = "전송 중" / "Sending";
        STATUS_OK = "성공 (Hyperliquid status ok)" / "Succeeded (Hyperliquid status ok)";
        STATUS_REJECTED(1) = "거부됨 (status err): {0}" / "Rejected (status err): {0}";
        STATUS_UNKNOWN(1) = "결과 불명 — 잔액을 확인하세요 ({0})"
            / "Outcome unknown — check the balances ({0})";
        STATUS_NOT_SIGNED(1) = "서명하지 않음 — {0}" / "Not signed — {0}";
        LOCK_CANCELLED = "잠겨서 취소됨" / "cancelled by the lock";
        CANCELLED = "취소됨" / "cancelled";
        NO_RPC_WORKER = "RPC 작업자를 사용할 수 없습니다" / "The RPC worker is not available";
        SELECT_ACCOUNT = "계정을 선택하세요" / "Select an account";
        LOAD_FAILED = "HyperCore 잔액을 불러오지 못했습니다 — 위의 '새로고침'을 누르세요"
            / "Could not load the HyperCore balances — press 'Refresh' above";
        /// 2026-12-14 (A7-12 review, spec/11 §5): an action of the account is waiting for its
        /// approval, signature or answer, so the balances are no base for another one.
        ACTION_OPEN = "진행 중인 HyperCore 작업이 끝난 뒤 잔액을 다시 불러와 검사합니다"
            / "The balances are checked again once the HyperCore action in progress ends";
        NO_SPOT_META = "토큰 정보(spotMeta)를 확인할 수 없습니다"
            / "The token information (spotMeta) cannot be checked";
        NOT_LINKED = "이 토큰은 HyperEVM에 연결되어 있지 않습니다"
            / "This token is not linked to HyperEVM";
        PICK_TOKEN = "HyperEVM으로 옮길 토큰을 고르세요" / "Choose the token to move to HyperEVM";
        SYSTEM_RECIPIENT = "HyperEVM 시스템 주소입니다 — HyperEVM으로 옮기려면 'HyperEVM으로 이동'을 쓰세요"
            / "This is a HyperEVM system address — to move to HyperEVM, use 'Move to HyperEVM'";
        ENTER_AMOUNT = "금액을 입력하세요" / "Enter an amount";
        BAD_AMOUNT(1) = "금액 형식이 올바르지 않습니다 (소수 {0}자리까지)"
            / "Invalid amount (up to {0} decimals)";
        NO_BALANCE = "잔액을 확인할 수 없습니다" / "The balance cannot be checked";
        BELOW_FEE(1) = "출금 금액은 수수료 {0} USDC보다 커야 합니다"
            / "The withdrawal amount must be more than the {0} USDC fee";
        INSUFFICIENT = "잔액이 부족합니다" / "Insufficient balance";
        BAD_ACTION = "작업 형식이 올바르지 않습니다" / "The action is malformed";
        EXPIRED = "승인 시간이 지났습니다. 다시 검토하세요." / "The approval timed out. Review again.";
        NO_HYPEREVM(1) = "HyperEVM(chainId {0})이 등록되어 있지 않습니다. 설정 → EVM 체인에서 추가하세요."
            / "HyperEVM (chainId {0}) is not registered. Add it in Settings → EVM chains.";
        HYPE_ONLY_2222 = "HYPE는 0x2222…2222로만 HyperCore로 옮길 수 있습니다 — 이 시스템 주소로 보내면 잃을 수 있습니다"
            / "HYPE moves to HyperCore only through 0x2222…2222 — sending it to this system address may lose it";
        ADDRESS_2222_HYPE = "0x2222…2222는 HYPE 전용 시스템 주소입니다 — 토큰을 보내면 잃을 수 있습니다"
            / "0x2222…2222 is the system address for HYPE only — tokens sent there may be lost";
        NO_TOKEN_INFO = "HyperCore 토큰 정보를 확인할 수 없어 시스템 주소를 검증하지 못했습니다 — EVM 탭의 HyperCore 카드에서 새로고침하세요"
            / "The HyperCore token information cannot be checked, so the system address was not verified — refresh on the HyperCore card of the EVM tab";
        WRONG_SYSTEM(1) = "이 시스템 주소(토큰 index {0})에 연결된 토큰이 아닙니다 — 보내면 잃을 수 있습니다"
            / "This token is not the one linked to this system address (token index {0}) — sending it may lose it";
        /// 2026-11-23 (S4d E0b): was `ui::screens_hypercore::text` (the panel handler's notices).
        API_INVALID = "HTTPS 주소가 아닙니다 (https://…, ?·# 없이)."
            / "Not an HTTPS address (https://…, without ? or #).";
        /// 2026-11-23 (S4d E0b): was `ui::screens_hypercore::text` (the panel handler's notices).
        API_SAVED = "테스트넷 API 주소를 저장했습니다." / "Saved the testnet API address.";
    }
}

/// What the S-HC form does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HcFormKind {
    /// `보내기(Core)`: perp USDC (`usdSend`) or a spot token (`spotSend`).
    #[default]
    Send,
    /// `현물↔선물 이동` (`usdClassTransfer`).
    ClassTransfer,
    /// `Arbitrum으로 출금` (`withdraw3`).
    Withdraw,
    /// `HyperEVM으로 이동` (`sendAsset` to the token's system address).
    ToEvm,
}

/// The asset of the send / `HyperEVM` form.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HcAsset {
    /// Perp USDC (`usdSend`).
    #[default]
    PerpUsdc,
    /// A spot token by index (`spotSend` / `sendAsset`).
    Spot(u32),
}

/// S-HC form state.
#[derive(Clone, Debug, Default)]
pub struct HcForm {
    /// Kind.
    pub kind: HcFormKind,
    /// Asset.
    pub asset: HcAsset,
    /// Recipient text.
    pub to_text: String,
    /// Amount text.
    pub amount_text: String,
    /// `usdClassTransfer` direction: spot → perp.
    pub to_perp: bool,
    /// `주소 전체를 직접 확인했습니다` (look-alike).
    pub ack: bool,
    /// The recipient `ack` was given for: another recipient (another look-alike included) needs
    /// its own, like S11 and the Bitcoin form.
    pub ack_for: Option<Address>,
    /// The recipient of the last check.
    pub recipient: Option<Address>,
    /// Recipient notes of the last check.
    pub notes: Vec<AddressNote>,
    /// Validation message (blocks `검토`).
    pub error: Option<String>,
    /// Info line (after review, expiry).
    pub info: Option<String>,
    /// Last edit (monotonic ms) awaiting validation (500 ms debounce, like S11).
    pub dirty_ms: Option<u64>,
}

/// Status of a submitted action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HcStatus {
    /// Approved, waiting for the signature.
    Signing,
    /// Signed and posted.
    Submitting,
    /// `status: ok`.
    Ok,
    /// `status: err` with the server message.
    Rejected(String),
    /// No answer (the action may still have been processed — check the balances).
    Unknown(String),
    /// Not signed (card failure, error).
    NotSigned(String),
    /// Not signed: the wallet locked first.
    NotSignedLocked,
    /// Not signed: the signing step was cancelled.
    NotSignedCancelled,
}

impl HcStatus {
    /// Display text.
    #[must_use]
    pub fn text(&self, lang: Lang) -> String {
        match self {
            Self::Signing => text::STATUS_SIGNING.get(lang).to_owned(),
            Self::Submitting => text::STATUS_SUBMITTING.get(lang).to_owned(),
            Self::Ok => text::STATUS_OK.get(lang).to_owned(),
            Self::Rejected(message) => text::STATUS_REJECTED.fill(lang, [message]),
            Self::Unknown(message) => text::STATUS_UNKNOWN.fill(lang, [message]),
            Self::NotSigned(message) => text::STATUS_NOT_SIGNED.fill(lang, [message]),
            Self::NotSignedLocked => {
                text::STATUS_NOT_SIGNED.fill(lang, [text::LOCK_CANCELLED.get(lang)])
            }
            Self::NotSignedCancelled => {
                text::STATUS_NOT_SIGNED.fill(lang, [text::CANCELLED.get(lang)])
            }
        }
    }
}

/// One submitted action of this run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HcActivity {
    /// Network.
    pub network: HcNetwork,
    /// Nonce (= `time`, unix ms).
    pub nonce: u64,
    /// Account.
    pub account: Address,
    /// Kind.
    pub kind: HcKind,
    /// Amount with its symbol.
    pub amount: String,
    /// Recipient.
    pub to: Option<Address>,
    /// Status.
    pub status: HcStatus,
}

/// A queued `HyperCore 전송` approval.
#[derive(Clone, Debug)]
pub struct HcApprovalItem {
    /// The action (nonce fixed at `검토`).
    pub action: HcAction,
    /// Signing account.
    pub account: Address,
    /// Key source.
    pub signer: EvmKeySource,
    /// The spot token (`spotSend`, `sendAsset`).
    pub token: Option<HcToken>,
    /// Recipient checks.
    pub recipient: HcRecipient,
}

/// `HyperCore` UI state.
#[derive(Debug, Default)]
pub struct HcUi {
    /// Outstanding load job.
    pub job: u64,
    /// A load is running.
    pub loading: bool,
    /// `spotMeta` of a network.
    pub tokens: Option<(HcNetwork, Vec<HcToken>)>,
    /// Balances of an account on a network.
    pub balances: Option<(HcNetwork, Address, HcBalances)>,
    /// Last load error.
    pub error: Option<String>,
    /// Last load (monotonic ms).
    pub loaded_ms: Option<u64>,
    /// S-HC.
    pub form: HcForm,
    /// Signing jobs waiting for their signature.
    pub pending: HashMap<SignTicket, HcAction>,
    /// The `YubiKey` signature that keeps S-HC open until the card answers (2026-11-10).
    pub card_ticket: Option<SignTicket>,
    /// Session activity, newest first.
    pub activity: Vec<HcActivity>,
    /// Settings: testnet API text.
    pub api_text: Option<String>,
    /// Settings message.
    pub settings_message: Option<String>,
    /// The S10 card was unfolded with `펼치기 ▸` (this run only, 2026-11-10).
    pub unfolded: bool,
    /// The last action nonce this run issued (2026-12-13 A7-12, spec/11 §4, review F-05), with
    /// the meta's [`crate::meta::Meta::hc_last_nonce`] the floor of the next: kept by the lock,
    /// so a session without a written meta (the alternate passphrase's) never repeats one either.
    pub last_nonce: u64,
}

impl HcUi {
    /// Drops everything account-related (lock).
    pub fn clear_unlocked(&mut self) {
        self.balances = None;
        self.error = None;
        self.loading = false;
        self.loaded_ms = None;
        self.form = HcForm::default();
        for action in std::mem::take(&mut self.pending).into_values() {
            if let Some(row) = self
                .activity
                .iter_mut()
                .find(|row| row.network == action.network && row.nonce == action.nonce)
            {
                row.status = HcStatus::NotSignedLocked;
            }
        }
    }

    /// The token of `index` on `network`.
    #[must_use]
    pub fn token(&self, network: HcNetwork, index: u32) -> Option<&HcToken> {
        self.tokens
            .as_ref()
            .filter(|(net, _)| *net == network)
            .and_then(|(_, tokens)| tokens.iter().find(|token| token.index == index))
    }
}

impl Wallet {
    /// The S-HC checks of a dApp-requested Hyperliquid transfer (spec/11 §7): the recipient check
    /// of its `destination` (own accounts, address book, look-alikes — the form's
    /// [`check_recipient`]) and the cached `spotMeta` of its `hyperliquidChain`. `None` for other
    /// typed data.
    pub(crate) fn hl_site_facts(
        &self,
        typed: &DecodedTypedData,
        account: &Address,
    ) -> Option<HlSiteFacts> {
        let Some(KnownSchema::HyperliquidUser(HlUserAction::Transfer(_))) = typed.schema else {
            return None;
        };
        let text = |name: &str| typed.root.field(name).and_then(TdNode::string);
        let network = text("hyperliquidChain").and_then(|chain| {
            [HcNetwork::Mainnet, HcNetwork::Testnet]
                .into_iter()
                .find(|network| network.chain_name() == chain)
        });
        let spot_meta = self
            .hypercore
            .tokens
            .as_ref()
            .filter(|(net, _)| Some(*net) == network)
            .map(|(_, tokens)| tokens.clone());
        let known = self.known_addresses();
        let recipient = text("destination")
            .and_then(|destination| check_recipient(destination, account, None, &known).ok())
            .map(|(_, notes)| HcRecipient {
                look_alike: notes.iter().any(AddressNote::needs_ack),
                not_in_book: notes.contains(&AddressNote::NotInBook),
                notes: notes
                    .iter()
                    .map(|note| note.text_in(self.approval_lang()))
                    .collect(),
            });
        Some(HlSiteFacts {
            recipient,
            spot_meta,
        })
    }

    /// The origin that may use the Hyperliquid L1 Agent exception for `site` (spec/11 §7): the
    /// extension site origin only (the browser vouches for it). A `WalletConnect` session never
    /// does, even with Verify `Valid`: the attested origin is what the dApp's own environment
    /// reported to the Verify server, which a dApp run outside a browser (the pairing URI shown
    /// on a phishing page) can choose — so its L1 Agent documents keep the T01 rejection.
    pub(crate) fn hl_l1_origin(site: &SiteRequest) -> Option<String> {
        (!crate::walletconnect::is_session_origin(&site.origin))
            .then(|| site.origin.as_str().to_owned())
    }

    /// The card's network.
    #[must_use]
    pub(crate) const fn hc_network(&self) -> HcNetwork {
        self.settings.hypercore.network
    }

    fn hc_endpoint(&self, network: HcNetwork) -> HcEndpoint {
        HcEndpoint {
            network,
            api: self.settings.hypercore_api(network),
            lang: self.settings.language,
        }
    }

    /// Whether the card is shown (setting on, unlocked).
    #[must_use]
    pub(crate) fn hc_visible(&self) -> bool {
        self.settings.hypercore.enabled && matches!(self.mode, AppMode::Unlocked { .. })
    }

    /// Balances of the selected account on the card's network (and `spotMeta` once).
    pub fn hc_refresh(&mut self) {
        if !self.hc_visible() {
            return;
        }
        let Some((account, ..)) = self.selected_account() else {
            return;
        };
        let network = self.hc_network();
        let meta = self
            .hypercore
            .tokens
            .as_ref()
            .is_none_or(|(net, _)| *net != network);
        self.hypercore.job = self.hypercore.job.wrapping_add(1);
        self.hypercore.loading = true;
        self.hypercore.loaded_ms = Some(self.clock.now_ms());
        let job = HcRpcJob::Load {
            job: self.hypercore.job,
            endpoint: self.hc_endpoint(network),
            account,
            meta,
        };
        if !self.rpc(RpcJob::HyperCore(Box::new(job))) {
            self.hypercore.loading = false;
            self.hypercore.error = Some(text::NO_RPC_WORKER.get(self.settings.language).to_owned());
        }
    }

    /// Main-timer part: refresh while S10 shows the card or S-HC is open (a failed load is
    /// retried there too).
    pub fn hc_tick(&mut self, now: u64) {
        let due = self
            .hypercore
            .loaded_ms
            .is_none_or(|at| now.saturating_sub(at) >= HC_REFRESH_MS);
        if due
            && matches!(self.screen, Screen::Main | Screen::HyperCore)
            && !self.hypercore.loading
            && !self.main_hidden()
        {
            self.hc_refresh();
        }
        if let Some(changed) = self.hypercore.form.dirty_ms
            && now.saturating_sub(changed) >= crate::wallet::app_evm::SEND_DEBOUNCE_MS
        {
            self.hypercore.form.dirty_ms = None;
            self.hc_validate();
            self.refresh();
        }
    }

    /// RPC worker results.
    pub fn hc_rpc_event(&mut self, event: HcEvent) {
        match event {
            HcEvent::Loaded {
                job,
                network,
                account,
                meta,
                balances,
            } => {
                if job != self.hypercore.job {
                    return;
                }
                self.hypercore.loading = false;
                match meta {
                    Some(Ok(tokens)) => self.hypercore.tokens = Some((network, tokens)),
                    Some(Err(text)) => self.hypercore.error = Some(text),
                    None => {}
                }
                match balances {
                    Ok(balances) => {
                        self.hypercore.balances = Some((network, account, balances));
                        if self.hypercore.tokens.is_some() {
                            self.hypercore.error = None;
                        }
                    }
                    // 2026-12-13 (A7-12, spec/11 §5, review F05): a failed refresh drops the
                    // balances, so `최대` and the amount check use none until a load succeeds
                    // (before, the last good answer stayed under the error band and could fill
                    // `최대` and pass the check after it had changed).
                    Err(text) => {
                        self.hypercore.balances = None;
                        self.hypercore.error = Some(text);
                    }
                }
                if matches!(self.screen, Screen::HyperCore) {
                    self.hc_validate();
                }
                self.refresh();
            }
            HcEvent::Submitted {
                network,
                nonce,
                result,
            } => {
                let status = match result {
                    Ok(HcExchangeReply::Ok) => HcStatus::Ok,
                    Ok(HcExchangeReply::Err(message)) => {
                        HcStatus::Rejected(yw_core::approval::escape_untrusted(&message).text)
                    }
                    Err(text) => HcStatus::Unknown(text),
                };
                self.hc_set_status(network, nonce, status);
                // 2026-12-13 (A7-12, review F05): the balances before an action that may have
                // moved funds are no base for the next one: dropped until the reload answers.
                self.hypercore.balances = None;
                self.hc_refresh();
                if matches!(self.screen, Screen::HyperCore) {
                    self.hc_validate();
                }
                self.refresh();
            }
        }
    }

    fn hc_set_status(&mut self, network: HcNetwork, nonce: u64, status: HcStatus) {
        if let Some(row) = self
            .hypercore
            .activity
            .iter_mut()
            .find(|row| row.network == network && row.nonce == nonce)
        {
            row.status = status;
        }
    }

    /// Opens S-HC for `kind`.
    pub fn hc_open_form(&mut self, kind: HcFormKind) {
        let own = self
            .selected_account()
            .map(|(account, ..)| account.to_checksum())
            .unwrap_or_default();
        self.hypercore.form = HcForm {
            kind,
            to_text: if kind == HcFormKind::Withdraw {
                own
            } else {
                String::new()
            },
            to_perp: true,
            asset: match kind {
                HcFormKind::ToEvm => self
                    .hc_evm_tokens()
                    .first()
                    .map_or(HcAsset::PerpUsdc, |token| HcAsset::Spot(token.index)),
                _ => HcAsset::PerpUsdc,
            },
            ..HcForm::default()
        };
        self.set_screen(Screen::HyperCore);
        self.hc_refresh();
        self.hc_validate();
    }

    /// Spot tokens with a balance and a `HyperEVM` link (the `HyperEVM으로 이동` choices).
    #[must_use]
    pub(crate) fn hc_evm_tokens(&self) -> Vec<HcToken> {
        let network = self.hc_network();
        self.hc_spot_rows()
            .into_iter()
            .filter_map(|(index, _, _)| self.hypercore.token(network, index).cloned())
            .filter(|token| token.evm.is_some() && token.evm_transfer_decimals().is_some())
            .collect()
    }

    /// Spot balances of the selected account: `(token index, coin, available text)`.
    #[must_use]
    pub(crate) fn hc_spot_rows(&self) -> Vec<(u32, String, String)> {
        let network = self.hc_network();
        let account = self.selected_account().map(|(account, ..)| account);
        let Some((net, owner, balances)) = self.hypercore.balances.as_ref() else {
            return Vec::new();
        };
        if *net != network || Some(*owner) != account {
            return Vec::new();
        }
        balances
            .spot
            .iter()
            .filter(|balance| api_units(&balance.total, 18).is_some_and(|units| !units.is_zero()))
            .map(|balance| (balance.token, balance.coin.clone(), balance.total.clone()))
            .collect()
    }

    /// The current account's balances on the card network, if loaded.
    #[must_use]
    pub(crate) fn hc_balances(&self) -> Option<&HcBalances> {
        let account = self.selected_account().map(|(account, ..)| account)?;
        let (net, owner, balances) = self.hypercore.balances.as_ref()?;
        (*net == self.hc_network() && *owner == account).then_some(balances)
    }

    /// Whether an action of the selected account on the card network is queued or shown for
    /// approval, being signed or posted (2026-12-14, A7-12 review, spec/11 §5): its funds may
    /// already be spent, so the balances read before it are no base for `최대` or the amount
    /// check until it ends (and its answer drops them, `HcEvent::Submitted`).
    #[must_use]
    pub(crate) fn hc_action_open(&self) -> bool {
        let Some((account, ..)) = self.selected_account() else {
            return false;
        };
        let network = self.hc_network();
        self.evm
            .queue
            .find(|item| {
                matches!(item, QueuedItem::HyperCore(hc)
                    if hc.account == account && hc.action.network == network)
            })
            .is_some()
            || self.hypercore.activity.iter().any(|row| {
                row.network == network
                    && row.account == account
                    && matches!(row.status, HcStatus::Signing | HcStatus::Submitting)
            })
    }

    /// Available units of the form's source balance and its decimals (none while an action of
    /// the account is open, [`Self::hc_action_open`]).
    fn hc_available(&self, kind: HcFormKind, asset: HcAsset, to_perp: bool) -> Option<(U256, u8)> {
        if self.hc_action_open() {
            return None;
        }
        let balances = self.hc_balances()?;
        let spot = |index: u32, decimals: u8| {
            balances
                .spot
                .iter()
                .find(|balance| balance.token == index)
                // 2026-12-13 (A7-12, review F06): `total − hold` at the texts' own precision,
                // then truncated once (before, each was cut to `decimals` first, which could
                // round the result up; and an unreadable hold counted as none).
                .and_then(|balance| api_available(&balance.total, &balance.hold, decimals))
                .unwrap_or(U256::ZERO)
        };
        let perp = || api_units(&balances.perp.withdrawable, USD_DECIMALS);
        match (kind, asset) {
            (HcFormKind::ClassTransfer, _) if to_perp => {
                Some((spot(0, USD_DECIMALS), USD_DECIMALS))
            }
            (HcFormKind::ClassTransfer | HcFormKind::Withdraw, _)
            | (HcFormKind::Send, HcAsset::PerpUsdc) => Some((perp()?, USD_DECIMALS)),
            (HcFormKind::Send | HcFormKind::ToEvm, HcAsset::Spot(index)) => {
                let token = self.hypercore.token(self.hc_network(), index)?;
                Some((spot(index, token.wei_decimals), token.wei_decimals))
            }
            (HcFormKind::ToEvm, HcAsset::PerpUsdc) => None,
        }
    }

    /// The form's available amount as wire text at the form's own decimals (fewer than the
    /// balance's for a `HyperEVM` move: the rest is cut, never rounded up) and its symbol: what
    /// `최대` fills. `None` until the balances and `spotMeta` are loaded.
    #[must_use]
    pub fn hc_form_available(&self) -> Option<(String, String)> {
        let form = &self.hypercore.form;
        let (available, balance_decimals) =
            self.hc_available(form.kind, form.asset, form.to_perp)?;
        let token = match form.asset {
            HcAsset::Spot(index) => Some(self.hypercore.token(self.hc_network(), index)?),
            HcAsset::PerpUsdc => None,
        };
        let decimals = match (form.kind, token) {
            (HcFormKind::ToEvm, Some(token)) => token.evm_transfer_decimals()?,
            (HcFormKind::Send, Some(token)) => token.wei_decimals,
            (HcFormKind::ToEvm, None) => return None,
            _ => USD_DECIMALS,
        };
        let scale = 10_u64
            .checked_pow(u32::from(balance_decimals.checked_sub(decimals)?))
            .and_then(core::num::NonZeroU64::new)?;
        let (units, _) = available.div_rem_u64(scale);
        let symbol = token.map_or_else(
            || "USDC".to_owned(),
            |token| yw_core::approval::escape_untrusted(&token.name).text,
        );
        Some((yw_core::hypercore::wire_amount(&units, decimals), symbol))
    }

    /// `최대`: the whole available amount (a withdrawal's fee comes out of it, spec/11 §5-3).
    pub fn hc_fill_max(&mut self) {
        let Some((amount, _)) = self.hc_form_available() else {
            return;
        };
        self.hypercore.form.amount_text.clone_from(&amount);
        self.hypercore.form.dirty_ms = None;
        // 2026-11-18 (S3 C7): the write is `Effect::SetField`, applied at once inside this
        // borrow (before, `controls.set_text`), so the edit's `EN_CHANGE` is still not seen and
        // `dirty_ms` stays cleared.
        self.emit(crate::effect::Effect::SetField {
            field: crate::form::EditField::HcAmount,
            text: amount,
        });
        self.hc_validate();
        self.refresh();
    }

    /// Validates S-HC and returns the action and its item parts when it is complete.
    #[expect(
        clippy::too_many_lines,
        reason = "one block per form kind of spec/11 §8"
    )]
    fn hc_build(&self) -> Result<(HcPayload, Option<HcToken>, HcRecipient), String> {
        let lang = self.settings.language;
        let err = |text: yw_core::lang::Text| text.get(lang).to_owned();
        let form = &self.hypercore.form;
        let (sender, ..) = self
            .selected_account()
            .ok_or_else(|| err(text::SELECT_ACCOUNT))?;
        if self.hc_action_open() {
            return Err(err(text::ACTION_OPEN));
        }
        if self.hc_balances().is_none() {
            return Err(if self.hypercore.loading {
                err(text::LOADING)
            } else {
                err(text::LOAD_FAILED)
            });
        }
        let network = self.hc_network();
        let token = match form.asset {
            HcAsset::Spot(index) => Some(
                self.hypercore
                    .token(network, index)
                    .cloned()
                    .ok_or_else(|| err(text::NO_SPOT_META))?,
            ),
            HcAsset::PerpUsdc => None,
        };
        let decimals = match (form.kind, &token) {
            (HcFormKind::ToEvm, Some(token)) => token
                .evm_transfer_decimals()
                .ok_or_else(|| err(text::NOT_LINKED))?,
            (HcFormKind::Send, Some(token)) => token.wei_decimals,
            (HcFormKind::ToEvm, None) => return Err(err(text::PICK_TOKEN)),
            _ => USD_DECIMALS,
        };
        let recipient_of = |text: &str| -> Result<(Address, HcRecipient), String> {
            let known = self.known_addresses();
            let (address, notes) =
                check_recipient(text, &sender, None, &known).map_err(|code| code.text_in(lang))?;
            // A system address only moves its own token to HyperEVM; Send/Withdraw to one
            // loses the funds (spec/11 §5).
            if yw_core::hypercore::system_address_index(&address).is_some()
                || address == yw_core::hypercore::HYPE_SYSTEM_ADDRESS
            {
                return Err(err(text::SYSTEM_RECIPIENT));
            }
            Ok((
                address,
                HcRecipient {
                    look_alike: notes.iter().any(AddressNote::needs_ack),
                    not_in_book: notes.contains(&AddressNote::NotInBook),
                    notes: notes
                        .iter()
                        .map(|note| {
                            if form.kind == HcFormKind::Withdraw
                                && *note == AddressNote::SameAsSender
                            {
                                err(text::WITHDRAW_OWN)
                            } else {
                                note.text_in(lang)
                            }
                        })
                        .collect(),
                },
            ))
        };
        let (units, amount) = if form.amount_text.trim().is_empty() {
            return Err(err(text::ENTER_AMOUNT));
        } else {
            parse_amount(&form.amount_text, decimals)
                .map_err(|_| text::BAD_AMOUNT.fill(lang, [&decimals.to_string()]))?
        };
        let (available, available_decimals) = self
            .hc_available(form.kind, form.asset, form.to_perp)
            .ok_or_else(|| err(text::NO_BALANCE))?;
        // The amount is parsed at the form's decimals (fewer for HyperEVM moves), the balance at
        // weiDecimals: compare in the balance's units.
        let units_at_balance = available_decimals
            .checked_sub(decimals)
            .and_then(U256::checked_pow10)
            .and_then(|scale| units.checked_mul(scale))
            .ok_or_else(|| err(text::NO_BALANCE))?;
        let fee = if form.kind == HcFormKind::Withdraw {
            parse_units(WITHDRAW_FEE_USDC, USD_DECIMALS).unwrap_or(U256::ZERO)
        } else {
            U256::ZERO
        };
        if form.kind == HcFormKind::Withdraw && units <= fee {
            return Err(text::BELOW_FEE.fill(lang, [WITHDRAW_FEE_USDC]));
        }
        // The withdrawal fee comes out of the amount itself (Arbitrum receives amount − fee),
        // so the whole withdrawable balance can be withdrawn.
        if units_at_balance > available {
            return Err(err(text::INSUFFICIENT));
        }
        let payload = match (form.kind, &token) {
            (HcFormKind::Send, None) => {
                let (destination, recipient) = recipient_of(&form.to_text)?;
                return Ok((
                    HcPayload::UsdSend {
                        destination,
                        amount,
                    },
                    None,
                    recipient,
                ));
            }
            (HcFormKind::Send, Some(token)) => {
                let (destination, recipient) = recipient_of(&form.to_text)?;
                return Ok((
                    HcPayload::SpotSend {
                        destination,
                        token: token.wire(),
                        amount,
                    },
                    Some(token.clone()),
                    recipient,
                ));
            }
            (HcFormKind::Withdraw, _) => {
                let (destination, recipient) = recipient_of(&form.to_text)?;
                return Ok((
                    HcPayload::Withdraw {
                        destination,
                        amount,
                    },
                    None,
                    recipient,
                ));
            }
            (HcFormKind::ClassTransfer, _) => HcPayload::UsdClassTransfer {
                amount,
                to_perp: form.to_perp,
            },
            (HcFormKind::ToEvm, Some(token)) => HcPayload::SendAsset {
                destination: token.system_address(),
                source_dex: "spot".to_owned(),
                destination_dex: "spot".to_owned(),
                token: token.wire(),
                amount,
            },
            (HcFormKind::ToEvm, None) => return Err(err(text::PICK_TOKEN)),
        };
        Ok((payload, token, HcRecipient::default()))
    }

    /// Re-checks the form (after every edit and load).
    pub fn hc_validate(&mut self) {
        let result = self.hc_build();
        let known = self.known_addresses();
        let checked = match self.selected_account() {
            Some((sender, ..)) if !self.hypercore.form.to_text.trim().is_empty() => {
                check_recipient(&self.hypercore.form.to_text, &sender, None, &known).ok()
            }
            _ => None,
        };
        let recipient = checked.as_ref().map(|(address, _)| *address);
        let form = &mut self.hypercore.form;
        // The acknowledgement belongs to one address: any change of the recipient drops it.
        if form.recipient != recipient {
            form.ack = false;
            form.ack_for = None;
        }
        form.recipient = recipient;
        match (result, checked) {
            (Ok((_, _, checks)), checked) => {
                form.error = None;
                form.notes = checked.map(|(_, notes)| notes).unwrap_or_default();
                if !checks.look_alike {
                    form.ack = false;
                    form.ack_for = None;
                }
            }
            (Err(text), _) => {
                form.error = Some(text);
                form.notes.clear();
            }
        }
    }

    /// `주소 전체를 직접 확인했습니다` toggled: it covers the recipient checked last only.
    pub fn hc_toggle_ack(&mut self) {
        let form = &mut self.hypercore.form;
        form.ack = !form.ack && form.recipient.is_some();
        form.ack_for = if form.ack { form.recipient } else { None };
        self.refresh();
    }

    /// `검토` allowed.
    #[must_use]
    pub fn hc_can_review(&self) -> bool {
        let form = &self.hypercore.form;
        let look_alike = form.notes.iter().any(AddressNote::needs_ack);
        let acknowledged = form.ack && form.ack_for.is_some() && form.ack_for == form.recipient;
        form.error.is_none()
            && (!look_alike || acknowledged)
            && matches!(self.mode, AppMode::Unlocked { .. })
            && self.hypercore.pending.is_empty()
            // U7: the signing account's phrase waits for its backup quiz (the band says so).
            && !self.mn_send_blocked(self.evm_selected_gate())
            // spec/10 §9.3: the YubiKey is still on its factory PINs (the band says so).
            && self.evm_selected_card_gate().is_none()
    }

    /// The next action nonce (spec/11 §4): the wall-clock ms, but always above the last one this
    /// wallet issued (this run's, or the meta's from an earlier run). 2026-12-13 (A7-12, review
    /// F-05): before, the wall clock alone, so a clock set back (or two reviews in one ms) could
    /// sign one nonce twice and the activity row of the first take the second's answer.
    #[must_use]
    pub(crate) fn hc_next_nonce(&self) -> u64 {
        let last = self
            .meta
            .as_ref()
            .map_or(0, |meta| meta.hc_last_nonce)
            .max(self.hypercore.last_nonce);
        self.clock.now_unix_ms().max(last.saturating_add(1))
    }

    /// `검토`: queue the approval (the nonce is [`Self::hc_next_nonce`], 2026-12-13; before, the
    /// current wall-clock ms).
    pub fn hc_review(&mut self) {
        self.hc_validate();
        if !self.hc_can_review() {
            self.refresh();
            return;
        }
        let Ok((payload, token, recipient)) = self.hc_build() else {
            return;
        };
        let Some((account, signer, _)) = self.selected_account() else {
            return;
        };
        let nonce = self.hc_next_nonce();
        let action = HcAction::new(self.hc_network(), nonce, payload);
        if action.validate().is_err() {
            self.hypercore.form.error =
                Some(text::BAD_ACTION.get(self.settings.language).to_owned());
            self.refresh();
            return;
        }
        // The nonce is spent now, approved or not: the next one is above it.
        self.hypercore.last_nonce = nonce;
        if let Some(meta) = self.meta.as_mut() {
            meta.hc_last_nonce = nonce;
            self.save_meta();
        }
        let item = HcApprovalItem {
            action,
            account,
            signer,
            token,
            recipient,
        };
        if self
            .evm
            .queue
            .enqueue(QueueSource::App, QueuedItem::HyperCore(Box::new(item)))
            .is_ok()
        {
            self.hypercore.form.info = None;
            self.show_next_approval();
        } else {
            self.hypercore.form.info =
                Some(crate::errors::ErrorCode::App005.text_in(self.settings.language));
            self.refresh();
        }
    }

    /// Builds the draft of a queued item at its first Ready display.
    pub(crate) fn prepare_hypercore(&mut self, item: &HcApprovalItem) {
        let Ok(id) = Self::new_approval_id() else {
            self.show_failure(
                crate::errors::ErrorCode::Vlt005,
                false,
                crate::errors::ErrorCode::Vlt005.text_in(self.approval_lang()),
            );
            return;
        };
        let input = yw_core::hypercore::display::HcApprovalInput {
            action: &item.action,
            account: item.account,
            signer: item.signer,
            token: item.token.as_ref(),
            recipient: item.recipient.clone(),
        };
        match yw_core::hypercore::display::build_hypercore_request(self.approval_lang(), id, &input)
        {
            Ok(draft) => self.show_ready_draft_at(draft, None, self.clock.now_unix_ms()),
            Err(_) => self.show_failure(
                crate::errors::ErrorCode::App009,
                false,
                crate::errors::ErrorCode::App009.text_in(self.approval_lang()),
            ),
        }
    }

    /// `consume` succeeded: sign on the vault or the card (`YubiKey`), then submit.
    pub(crate) fn hc_consumed(&mut self, approved: Approved, item: &HcApprovalItem) {
        let ticket = self.push_sign_waiter(crate::wallet::app_browser::SignWaiter::App);
        self.hypercore.pending.insert(ticket, item.action.clone());
        let amount = match &item.token {
            Some(token) => format!(
                "{} {}",
                item.action.amount(),
                yw_core::approval::escape_untrusted(&token.name).text
            ),
            None => format!("{} USDC", item.action.amount()),
        };
        self.hypercore.activity.insert(
            0,
            HcActivity {
                network: item.action.network,
                nonce: item.action.nonce,
                account: item.account,
                kind: item.action.kind(),
                amount,
                to: item.action.destination(),
                status: HcStatus::Signing,
            },
        );
        self.hypercore.activity.truncate(MAX_ACTIVITY);
        self.hypercore.form = HcForm::default();
        logging::info(
            "app",
            "hypercore.approved",
            &[
                ("net", Field::Word(item.action.network.as_str())),
                ("type", Field::Word(item.action.kind().wire_type())),
            ],
        );
        if let Err(approved) = self.card_begin(
            approved,
            crate::wallet::app_card::CardJobKind::EvmMessage { typed: true },
            Some(ticket),
        ) {
            self.key(KeyJob::SignMessage {
                ticket,
                approved,
                typed: true,
            });
        }
        // A YubiKey signature keeps S-HC until the card answers: its PIN window, then the
        // touch prompt next to `검토` (2026-11-10). Otherwise the activity row says the rest.
        let card_step = self
            .card
            .step
            .as_ref()
            .is_some_and(|step| step.ticket == Some(ticket));
        if card_step {
            self.hypercore.card_ticket = Some(ticket);
        } else if matches!(self.screen, Screen::HyperCore) {
            self.set_screen(Screen::Main);
        }
        self.refresh();
    }

    /// A message signature finished: `true` when it was a `HyperCore` job (then posted).
    pub(crate) fn hc_message_signed(&mut self, signed: &MessageSigned) -> bool {
        let Some(action) = self.hypercore.pending.remove(&signed.ticket) else {
            return false;
        };
        let _ = self.take_sign_waiter(signed.ticket);
        // A card signature kept S-HC open: the activity row shows the rest.
        if self.hypercore.card_ticket == Some(signed.ticket) {
            self.hypercore.card_ticket = None;
            if matches!(self.screen, Screen::HyperCore) {
                self.set_screen(Screen::Main);
            }
        }
        match &signed.result {
            Ok(signature) => {
                let job = HcRpcJob::Submit {
                    endpoint: self.hc_endpoint(action.network),
                    nonce: action.nonce,
                    body: action.exchange_body(signature),
                };
                let status = if self.rpc(RpcJob::HyperCore(Box::new(job))) {
                    HcStatus::Submitting
                } else {
                    HcStatus::Unknown(text::NO_RPC_WORKER.get(self.settings.language).to_owned())
                };
                self.hc_set_status(action.network, action.nonce, status);
            }
            Err(failure) => {
                let status = match failure {
                    MessageSignFailure::Locked => HcStatus::NotSignedLocked,
                    MessageSignFailure::Card(error) => HcStatus::NotSigned(error.to_string()),
                    MessageSignFailure::Sign(error) => HcStatus::NotSigned(error.to_string()),
                };
                self.hc_set_status(action.network, action.nonce, status);
            }
        }
        if matches!(self.screen, Screen::HyperCore) {
            self.hc_validate();
        }
        self.refresh();
        true
    }

    /// A consumed signing job was cancelled (lock, card window closed): `true` when it was ours.
    pub(crate) fn hc_sign_cancelled(&mut self, ticket: SignTicket) -> bool {
        let Some(action) = self.hypercore.pending.remove(&ticket) else {
            return false;
        };
        if self.hypercore.card_ticket == Some(ticket) {
            self.hypercore.card_ticket = None;
        }
        self.hc_set_status(action.network, action.nonce, HcStatus::NotSignedCancelled);
        if matches!(self.screen, Screen::HyperCore) {
            self.hc_validate();
        }
        true
    }

    /// An approval ended.
    pub(crate) fn hc_approval_finished(&mut self, outcome: QueueOutcome) {
        if outcome == QueueOutcome::Expired {
            self.hypercore.form.info = Some(text::EXPIRED.get(self.settings.language).to_owned());
        }
        logging::info(
            "app",
            "approval.finished",
            &[(
                "outcome",
                Field::Word(crate::wallet::app_evm::outcome_name(outcome)),
            )],
        );
        // 2026-12-14 (A7-12 review): an action that ended unapproved frees the balances.
        if matches!(self.screen, Screen::HyperCore) {
            self.hc_validate();
        }
        self.refresh();
    }

    /// `HyperEVM에서 Core로 이동`: the EVM send form on `HyperEVM` with HYPE's system address
    /// (another linked token: choose it in the form; the recipient guard checks the pair).
    pub fn hc_open_from_evm(&mut self) {
        let chain_id = self.hc_network().hyperevm_chain_id();
        if !self.settings.registered_evm().contains(&chain_id) {
            self.notice(
                text::NO_HYPEREVM.fill(self.settings.language, [&chain_id.to_string()]),
                crate::screen::Tone::Warn,
            );
            return;
        }
        if self.settings.evm_chain_id != chain_id {
            let mut settings = self.settings.clone();
            settings.evm_chain_id = chain_id;
            self.save_settings(settings, "evmChainId");
            self.evm_balances_due();
        }
        self.evm.send = crate::wallet::app_evm::SendForm {
            asset: SendAsset::Native,
            to_text: yw_core::hypercore::HYPE_SYSTEM_ADDRESS.to_checksum(),
            ..crate::wallet::app_evm::SendForm::default()
        };
        self.open_send();
        self.validate_send(true);
    }

    /// The `HyperEVM` system-address guard of the EVM send form (spec/11 §5.5): on `HyperEVM`, a
    /// recipient that is a system address must match the asset — HYPE (native) only to
    /// `0x2222…2222`, a token only to the system address whose `spotMeta` link is that token.
    /// `None` = fine or not a system address.
    #[must_use]
    pub fn hc_system_recipient_error(
        &self,
        chain_id: u64,
        recipient: &Address,
        asset: SendAsset,
    ) -> Option<String> {
        let lang = self.settings.language;
        let network = [HcNetwork::Mainnet, HcNetwork::Testnet]
            .into_iter()
            .find(|network| network.hyperevm_chain_id() == chain_id)?;
        let hype = *recipient == yw_core::hypercore::HYPE_SYSTEM_ADDRESS;
        let index = yw_core::hypercore::system_address_index(recipient);
        if !hype && index.is_none() {
            return None;
        }
        match (asset, hype, index) {
            (SendAsset::Native, true, _) | (SendAsset::Token(_), false, None) => None,
            (SendAsset::Native, false, _) => Some(text::HYPE_ONLY_2222.get(lang).to_owned()),
            (SendAsset::Token(_), true, _) => Some(text::ADDRESS_2222_HYPE.get(lang).to_owned()),
            (SendAsset::Token(token), false, Some(index)) => {
                let Some(linked) = self.hypercore.token(network, index) else {
                    return Some(text::NO_TOKEN_INFO.get(lang).to_owned());
                };
                let ok = linked.evm.is_some_and(|link| link.address == token);
                (!ok).then(|| text::WRONG_SYSTEM.fill(lang, [&index.to_string()]))
            }
        }
    }
}

/// The EVM chains next to which the `HyperCore` card is always unfolded: `HyperEVM` mainnet and
/// testnet (`HyperEVM으로 이동`·`HyperEVM에서 Core로 이동`) and Arbitrum One and Sepolia (withdrawals
/// arrive there, spec/11 §8). 2026-11-23 (S4d E0b): moved here unchanged from
/// `ui::screens_hypercore` with `hc_foldable`.
pub const HC_UNFOLDED_CHAINS: [u64; 4] = [999, 998, 42_161, 421_614];

// 2026-11-23 (spec/15 §11.4 S4d E0b): moved here unchanged from `ui::screens_hypercore` (wallet code in a
// render file): the panel's handlers and the folding rule.

impl Wallet {
    /// Whether the `HyperCore` card may be folded to one line (2026-11-10): the selected EVM
    /// chain is not one the card works with ([`HC_UNFOLDED_CHAINS`]) and no `HyperCore` action of
    /// the selected account is being signed or sent.
    #[must_use]
    pub(crate) fn hc_foldable(&self) -> bool {
        let account = self.selected_account().map(|(account, ..)| account);
        let network = self.hc_network();
        !HC_UNFOLDED_CHAINS.contains(&self.settings.evm_chain_id)
            && !self.hypercore.activity.iter().any(|row| {
                row.network == network
                    && Some(row.account) == account
                    && matches!(
                        row.status,
                        crate::wallet::app_hypercore::HcStatus::Signing
                            | crate::wallet::app_hypercore::HcStatus::Submitting
                    )
            })
    }
}

impl Wallet {
    /// `HyperCore` presses (2026-11-18, S3 C7: an `HcPress`; before, the control id, and
    /// `false` for an id that was not one of them).
    pub(crate) fn on_hc(&mut self, press: HcPress) {
        match press {
            HcPress::Refresh => {
                self.hc_refresh();
                if matches!(self.screen, crate::wallet::Screen::HyperCore) {
                    self.hc_validate();
                }
                self.refresh();
            }
            HcPress::Max => self.hc_fill_max(),
            HcPress::OpenSend => self.hc_open_form(HcFormKind::Send),
            HcPress::OpenClass => self.hc_open_form(HcFormKind::ClassTransfer),
            HcPress::OpenWithdraw => self.hc_open_form(HcFormKind::Withdraw),
            HcPress::OpenToEvm => self.hc_open_form(HcFormKind::ToEvm),
            HcPress::OpenFromEvm => self.hc_open_from_evm(),
            HcPress::NetMainnet | HcPress::NetTestnet => {
                let network = if press == HcPress::NetMainnet {
                    HcNetwork::Mainnet
                } else {
                    HcNetwork::Testnet
                };
                if network != self.settings.hypercore.network {
                    let mut settings = self.settings.clone();
                    settings.hypercore.network = network;
                    self.save_settings(settings, "hypercore");
                    self.hypercore.balances = None;
                    self.hypercore.error = None;
                    self.hc_refresh();
                }
            }
            HcPress::Ack => self.hc_toggle_ack(),
            HcPress::Review => self.hc_review(),
            HcPress::Cancel => self.return_to(crate::wallet::Screen::Main),
            HcPress::Expand | HcPress::Collapse => {
                self.hypercore.unfolded = press == HcPress::Expand;
                self.refresh();
            }
            HcPress::DirToPerp | HcPress::DirToSpot => {
                self.hypercore.form.to_perp = press == HcPress::DirToPerp;
                self.hc_validate();
                self.refresh();
            }
            HcPress::AssetPerp => {
                self.hypercore.form.asset = HcAsset::PerpUsdc;
                self.hc_validate();
                self.refresh();
            }
            HcPress::Enabled => {
                let mut settings = self.settings.clone();
                settings.hypercore.enabled = !settings.hypercore.enabled;
                self.save_settings(settings, "hypercore");
                self.hc_refresh();
            }
            HcPress::ApiSave | HcPress::ApiDefault => {
                let text = if press == HcPress::ApiDefault {
                    yw_core::hypercore::TESTNET_API.to_owned()
                } else {
                    self.hypercore
                        .api_text
                        .clone()
                        .unwrap_or_else(|| self.settings.hypercore.testnet_api.clone())
                };
                if let Some(api) = crate::settings::validate_hypercore_api(&text) {
                    let mut settings = self.settings.clone();
                    settings.hypercore.testnet_api = api;
                    self.hypercore.api_text = None;
                    self.hypercore.settings_message =
                        Some(text::API_SAVED.get(self.settings.language).to_owned());
                    self.save_settings(settings, "hypercore");
                } else {
                    self.hypercore.settings_message =
                        Some(text::API_INVALID.get(self.settings.language).to_owned());
                    self.refresh();
                }
            }
            HcPress::Asset(Row(row)) => {
                let row = usize::from(row);
                let index = match self.hypercore.form.kind {
                    HcFormKind::ToEvm => self.hc_evm_tokens().get(row).map(|token| token.index),
                    _ => self.hc_spot_rows().get(row).map(|(index, ..)| *index),
                };
                if let Some(index) = index {
                    self.hypercore.form.asset = HcAsset::Spot(index);
                    self.hc_validate();
                    self.refresh();
                }
            }
        }
    }

    /// `EN_CHANGE` of a `HyperCore` edit (2026-11-18, S3 C7: the field and its text from
    /// `Cmd::Edit`; before, the control id and a read of the edit here); `false` when `field`
    /// is not one of them.
    pub(crate) fn on_hc_edit(&mut self, field: EditField, text: &str) -> bool {
        if ![EditField::HcTo, EditField::HcAmount, EditField::HcApi].contains(&field) {
            return false;
        }
        let now = self.clock.now_ms();
        match field {
            EditField::HcTo => {
                text.clone_into(&mut self.hypercore.form.to_text);
                self.hypercore.form.dirty_ms = Some(now);
            }
            EditField::HcAmount => {
                text.clone_into(&mut self.hypercore.form.amount_text);
                self.hypercore.form.dirty_ms = Some(now);
            }
            _ => self.hypercore.api_text = Some(text.to_owned()),
        }
        true
    }
}
