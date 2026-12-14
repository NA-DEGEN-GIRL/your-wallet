//! Solana dApp transactions on the UI thread (spec/07 §20, spec/05 §3.6): the refusals of a
//! granted request before its window (no endpoint, too many pending sends), the RPC preview and
//! the approval draft built from it, and the hand-off of an approved request to the key worker.
//! A sign-only request goes the chain-message route (`SignChainMessage(Card)`, answered by
//! `browser_chain_message_signed` after the grant re-check). A send runs the pre-sign RPC check
//! (`RpcJob::SolDappPreSign`), then `SignSolDapp(Card)` journals it first (version 3), the
//! broadcast loop sends it and the dApp gets the transaction id after the first round. The
//! wallet never builds or changes these transactions; the core signs the exact approved bytes
//! in our slot.

use std::collections::HashMap;

use yw_core::approval::{ApprovalDraft, Approved, SigningPayload};
use yw_core::journal::sol::{
    SOL_DAPP_MAX_PENDING, SOL_DAPP_MAX_PENDING_TOTAL, SolRecord, SolTxState, pending_dapp_count,
    pending_dapp_total,
};
use yw_core::lang::Lang;
use yw_core::policy::{BrowserOrigin, ProviderError};
use yw_core::sol::broadcast::Outcome;
use yw_core::sol::dapp::{
    PreSignCheck, SolTxMode, SolTxRequest, SolTxSignError, build_sol_tx_request, parse_wire_tx,
};
use yw_core::sol::{SolAddress, SolCluster};
use yw_json::Value;

use crate::browser::{Reply, SiteKind, SiteRequest};
use crate::errors::ErrorCode;
use crate::events::{KeyJob, SignTicket, SolDappSigned, SolSignFailure};
use crate::logging::{self, Field};
use crate::sol::flow::{DappPreview, DappPreviewJob, PreSignError, TrackResult};
use crate::text::{json_object, json_str};
use crate::wallet::app_browser::SignWaiter;
use crate::wallet::app_card::{CardJobKind, PinBuffer};
use crate::wallet::app_chain_sites::ChainAnswer;
use crate::wallet::app_evm::QueuedItem;
use crate::wallet::app_sol::SolTrackState;
use crate::wallet::{AppMode, Wallet};
use crate::workers::rpc::RpcJob;

/// Fixed texts of the dApp Solana sends on the UI thread (spec/07 §20, spec/14).
pub mod text {
    yw_core::texts! {
        /// S10 title of a journaled dApp send (origin).
        TITLE_PENDING(1) = "사이트 거래 진행 중 · {0}" / "Site transaction in progress · {0}";
        TITLE(1) = "사이트 거래 · {0}" / "Site transaction · {0}";
        /// Pre-sign check reasons.
        BLOCKHASH_EXPIRED = "거래의 블록해시가 만료되었습니다. 사이트에서 다시 요청하세요"
            / "The transaction's blockhash has expired. Request it again from the site";
        TABLES_CHANGED = "조회 테이블 주소가 승인한 값과 달라졌습니다. 서명하지 않았습니다"
            / "The lookup table addresses changed from the approved ones. Nothing was signed";
        /// Bands (reason).
        SEND_FAILED(1) = "사이트 거래를 보내지 못했습니다: {0}" / "Could not send the site transaction: {0}";
        SIGN_FAILED(1) = "사이트 거래에 서명하지 못했습니다: {0}" / "Could not sign the site transaction: {0}";
    }
}

/// An approved dApp send waiting for its pre-sign check (spec/07 §20.10-2).
#[derive(Debug)]
pub struct PendingDappSign {
    /// The waiter that answers it.
    pub ticket: SignTicket,
    /// The one-time approval. 2026-11-23 (S4d E1, preflight critic C2 ii): private to this module
    /// with the PIN (no shell reaches an `Approved` or a PIN, critique A-15).
    approved: Box<Approved>,
    /// The `YubiKey` PIN of a card send: moved into `SignSolDappCard` with the check, wiped
    /// with this entry otherwise.
    pin: Option<PinBuffer>,
    /// The requesting site (journal version 3 origin).
    pub origin: String,
}

impl PendingDappSign {
    /// An entry (2026-11-23, S4d E1: for `testkit::pending_dapp_sign`; the wallet builds its
    /// entries in [`Wallet::sol_dapp_presign`]).
    pub(crate) const fn new(
        ticket: SignTicket,
        approved: Box<Approved>,
        pin: Option<PinBuffer>,
        origin: String,
    ) -> Self {
        Self {
            ticket,
            approved,
            pin,
            origin,
        }
    }
}

/// The sends waiting for their pre-sign check, by RPC job id (2026-11-23, S4d E1, preflight
/// critic C2 ii; before, a plain `HashMap` field of `SolUi`): what takes an entry out (and with it
/// its approval and PIN) is crate-private; a shell or test reads the waiters only, and a test
/// inserts an entry built through `testkit::pending_dapp_sign`.
#[derive(Debug, Default)]
pub struct PresignMap(HashMap<u64, PendingDappSign>);

impl PresignMap {
    /// Adds the entry of job `job`.
    pub fn insert<P: Into<PendingDappSign>>(&mut self, job: u64, pending: P) {
        self.0.insert(job, pending.into());
    }

    /// Takes the entry of job `job` out.
    pub(crate) fn remove(&mut self, job: u64) -> Option<PendingDappSign> {
        self.0.remove(&job)
    }

    /// Drops every entry (approvals and PINs wiped).
    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }

    /// Keeps the entries `keep` says to.
    pub(crate) fn retain(&mut self, keep: impl FnMut(&u64, &mut PendingDappSign) -> bool) {
        self.0.retain(keep);
    }

    /// Takes every entry out.
    pub(crate) fn drain(&mut self) -> std::collections::hash_map::Drain<'_, u64, PendingDappSign> {
        self.0.drain()
    }

    /// No send waits.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The waiting sends (their tickets and origins; the approval and PIN are private).
    pub fn values(&self) -> impl Iterator<Item = &PendingDappSign> {
        self.0.values()
    }
}

/// A journaled dApp send whose answer waits for the first broadcast round (spec/07 §20.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolBroadcast {
    /// Who gets the answer.
    pub reply: Reply,
    /// Our signing account (`publicKey` of the answer; its grant is checked again).
    pub public: [u8; 32],
    /// The requesting site.
    pub origin: BrowserOrigin,
    /// `minContextSlot` of the dApp's options: the first send only.
    pub min_context_slot: Option<u64>,
}

/// The answer of `sol_signAndSendTransaction` (spec/05 §3.6): `{publicKey, signature}` with the
/// transaction id (signature 0, the fee payer's) in lowercase hex.
#[must_use]
pub fn sol_send_answer(public: &[u8; 32], tx_id: &[u8; 64]) -> Value {
    json_object(vec![
        (
            "publicKey",
            json_str(&yw_core::codec::base58::base58_encode(public)),
        ),
        ("signature", json_str(&yw_core::hex::encode(tx_id))),
    ])
}

/// Whether the first broadcast round of a dApp send fails it for the dApp (-32603 `Transaction
/// broadcast failed.`, spec/05 §5): expiry is proven, or a deterministic preflight error refused
/// the send and stopped the re-sends — and the wallet then never sends it again by itself
/// (`Wallet::browser_sol_broadcast` keeps the stop for the run, [`SolUi::dapp_failed`]).
/// Everything else (sent, found, landed, failed on chain, a transient lookup failure) is
/// answered with the transaction id: the record is journaled and the loop keeps sending it.
///
/// 2026-12-13 (A7-12, spec/07 §20.8, spec/05 §5, review F03; 주인 위임 결정(2026-11-26)): the
/// RPC answering another signature (`RpcAnomaly`) and a genesis mismatch answer the
/// transaction id too, as the result is unknown: the anomalous RPC took the bytes and may have
/// passed them on, and the mismatched record is sent again once the URL is right. Before, both
/// answered -32603 while the record stayed `Pending` and was still sent — a site could tell its
/// user that a payment failed which then landed. A preflight error after such an anomaly is no
/// failure either.
///
/// 2026-12-14 (A7-12 review, spec/07 §20.8): a round that found the transaction landed or
/// failed on chain answers the id whatever its loop state still says (before, a record whose
/// site had been told it failed kept its preflight error, and a later approval of the same bytes
/// whose round found them confirmed was answered -32603); and a preflight refusal fails the
/// answer only while no earlier send of these bytes may be on the network
/// ([`LoopState::maybe_sent`], which a record of an earlier run and one whose earlier round was
/// accepted carry): before, a re-send refused after an accepted first send answered -32603 for
/// bytes that could still land.
///
/// [`SolUi::dapp_failed`]: crate::wallet::app_sol::SolUi::dapp_failed
/// [`LoopState::maybe_sent`]: yw_core::sol::broadcast::LoopState::maybe_sent
#[must_use]
pub fn sol_round_failed(result: &TrackResult) -> bool {
    match result.outcome {
        Ok(Outcome::Expired) => true,
        Ok(Outcome::Landed { .. } | Outcome::FailedOnChain { .. }) => false,
        Ok(Outcome::Pending { .. }) | Err(_) => {
            result.state.preflight_err.is_some()
                && result.state.stop_rebroadcast
                && !result.state.anomaly
                && !result.state.maybe_sent
        }
    }
}

/// The S10 title of a journaled dApp send (spec/07 §20.9): "사이트 거래 진행 중 · origin" while
/// it is `Pending`, then "사이트 거래 · origin" as its activity row says; empty for a wallet send.
#[must_use]
pub fn dapp_record_title(lang: Lang, record: &SolRecord) -> String {
    match &record.dapp {
        Some(dapp) if record.state == SolTxState::Pending => {
            text::TITLE_PENDING.fill(lang, [&dapp.origin])
        }
        Some(dapp) => text::TITLE.fill(lang, [&dapp.origin]),
        None => String::new(),
    }
}

/// The reason of a failed pre-sign check, after "사이트 거래를 보내지 못했습니다: ".
fn presign_reason(lang: Lang, error: PreSignError) -> String {
    match error {
        PreSignError::BlockhashExpired => text::BLOCKHASH_EXPIRED.get(lang).to_owned(),
        PreSignError::TablesChanged => text::TABLES_CHANGED.get(lang).to_owned(),
        PreSignError::ClusterMismatch => ErrorCode::Rpc006.text_in(lang),
        PreSignError::RpcAnomaly => ErrorCode::Rpc005.text_in(lang),
        PreSignError::Rpc(code) => code.text_in(lang),
    }
}

/// The reason of a dApp send that was not signed or journaled, after "사이트 거래에 서명하지
/// 못했습니다: ".
fn sign_reason(lang: Lang, failure: SolSignFailure) -> String {
    match failure {
        SolSignFailure::DappSign(SolTxSignError::Vault(error)) => {
            crate::errors::vault_code(error).text_in(lang)
        }
        SolSignFailure::DappSign(error) => error.text_in(lang),
        SolSignFailure::DappCard(error) | SolSignFailure::Card(error) => error.text_in(lang),
        SolSignFailure::JournalFull => ErrorCode::Tx005.text_in(lang),
        SolSignFailure::JournalWrite(_) => ErrorCode::Vlt003.text_in(lang),
        SolSignFailure::Sign(_)
        | SolSignFailure::AlreadySigned
        | SolSignFailure::Locked
        | SolSignFailure::TooManyPending => ErrorCode::Tx003.text_in(lang),
    }
}

impl Wallet {
    /// Why a granted dApp transaction request of `public` on `cluster` ends before its window
    /// (spec/05 §3.6): `cluster` is no longer the wallet's (-32602, Q16: switched while it
    /// waited), no endpoint for the cluster (4901; the preview needs RPC), or for a send the
    /// (cluster, signer) or whole-journal cap of pending dApp sends (-32002). `None`: open the
    /// window.
    pub(crate) fn sol_dapp_refusal(
        &self,
        public: &[u8; 32],
        cluster: SolCluster,
        mode: SolTxMode,
    ) -> Option<ProviderError> {
        if cluster != self.sol_cluster() {
            return Some(ProviderError::InvalidParams);
        }
        if self.sol_endpoint(cluster).is_err() {
            return Some(ProviderError::ChainUnavailable);
        }
        if mode == SolTxMode::SignAndSend {
            let records = self.sol_records();
            let signer = SolAddress::from_bytes(*public);
            if pending_dapp_count(&records, cluster, &signer) >= SOL_DAPP_MAX_PENDING
                || pending_dapp_total(&records) >= SOL_DAPP_MAX_PENDING_TOTAL
            {
                return Some(ProviderError::TransactionPending);
            }
        }
        None
    }

    /// The preview on the RPC worker (called by `prepare_site`, spec/07 §20.7).
    pub(crate) fn prepare_sol_dapp(&mut self, job: u64, site: &SiteRequest) {
        let SiteKind::SolTx {
            public,
            cluster,
            txs,
            ..
        } = &site.kind
        else {
            self.show_failure(
                ErrorCode::App009,
                false,
                ErrorCode::App009.text_in(self.approval_lang()),
            );
            return;
        };
        // The request's cluster, never the one shown now: the preview facts, the draft and the
        // signature all belong to the cluster the dApp asked for.
        let endpoint = match self.sol_endpoint(*cluster) {
            Ok(endpoint) => endpoint,
            Err(code) => {
                self.show_failure(code, false, code.text_in(self.approval_lang()));
                return;
            }
        };
        let sent = self.rpc(RpcJob::SolDappPreview(Box::new(DappPreviewJob {
            job,
            endpoint,
            wallet: SolAddress::from_bytes(*public),
            txs: txs.clone(),
        })));
        if !sent {
            self.show_failure(
                ErrorCode::Rpc001,
                true,
                ErrorCode::Rpc001.text_in(self.approval_lang()),
            );
        }
    }

    /// The preview of the shown request finished: its draft ([`Self::sol_dapp_draft`]) or the
    /// failure goes to the window.
    pub(crate) fn on_sol_dapp_previewed(
        &mut self,
        job: u64,
        result: Result<DappPreview, ErrorCode>,
    ) {
        let site = match self.evm.approval.as_ref() {
            Some(flow) if flow.job() == job => match flow.item() {
                QueuedItem::Site(site) => site.clone(),
                _ => return,
            },
            _ => return,
        };
        match self.sol_dapp_draft(&site, result) {
            Ok(draft) => self.show_ready_draft(draft, None),
            Err((code, retryable)) => {
                self.show_failure(code, retryable, code.text_in(self.approval_lang()));
            }
        }
    }

    /// The approval draft of the dApp transaction request `site` from its preview: the core
    /// builder with the address book, own accounts and the fee cap, on the request's cluster.
    /// Otherwise the window's failure `(code, retryable)`, never a draft without the preview (no
    /// X01): the wallet switched to another cluster since the request came (Q16) or a genesis
    /// mismatch is E-RPC-006, not retried; a transport error keeps its own code.
    pub(crate) fn sol_dapp_draft(
        &self,
        site: &SiteRequest,
        result: Result<DappPreview, ErrorCode>,
    ) -> Result<ApprovalDraft, (ErrorCode, bool)> {
        let SiteKind::SolTx {
            public,
            cluster,
            txs,
            mode,
            options,
            ..
        } = &site.kind
        else {
            return Err((ErrorCode::App009, false));
        };
        if *cluster != self.sol_cluster() {
            logging::warn("app", "sol.dapp_cluster_changed", &[]);
            return Err((ErrorCode::Rpc006, false));
        }
        let preview = result.map_err(|code| {
            logging::warn(
                "app",
                "sol.dapp_preview_failed",
                &[("code", Field::Code(code))],
            );
            (code, crate::sol::flow::retryable(code))
        })?;
        let row = self
            .sol_dapp_rows()
            .into_iter()
            .find(|row| row.public == *public)
            .ok_or((ErrorCode::App009, false))?;
        let id = Self::new_approval_id().map_err(|_| (ErrorCode::Vlt005, false))?;
        let request = SolTxRequest {
            id,
            origin: site.origin.clone(),
            cluster: *cluster,
            source: row.source,
            public: *public,
            label: row.label,
            mode: *mode,
            options: *options,
            txs: txs.clone(),
        };
        let facts = preview.into_facts(self.sol_known(), self.settings.solana.max_fee_lamports);
        build_sol_tx_request(self.approval_lang(), &request, &facts)
            .map_err(|_| (ErrorCode::App009, false))
    }

    /// An approved dApp transaction request (spec/07 §20.8): the waiter that answers it, then a
    /// sign-only request goes the chain-message route — a `YubiKey` account through its PIN
    /// (one touch per transaction), otherwise `SignChainMessage`; nothing is sent or journaled.
    /// A send goes to its pre-sign check — a `YubiKey` account after its PIN (the signing
    /// deadline starts at the check's answer, after the PIN).
    pub(crate) fn sol_dapp_consumed(&mut self, approved: Approved, site: &SiteRequest) {
        let (
            SiteKind::SolTx {
                public,
                cluster,
                batch,
                ..
            },
            SigningPayload::SolTx(payload),
        ) = (&site.kind, approved.payload())
        else {
            self.respond(&site.reply, Err(ProviderError::Internal));
            return;
        };
        let send = payload.mode == SolTxMode::SignAndSend;
        let cluster = *cluster;
        let answer = ChainAnswer::SolTx {
            public: *public,
            origin: site.origin.clone(),
            batch: *batch,
            send,
        };
        let ticket = self.push_sign_waiter(SignWaiter::Chain(site.reply, Box::new(answer)));
        if send {
            if let Err(approved) =
                self.card_begin(approved, CardJobKind::SolDappSend { cluster }, Some(ticket))
            {
                self.sol_dapp_presign(*approved, cluster, None, ticket);
            }
        } else if let Err(approved) =
            self.card_begin(approved, CardJobKind::ChainMessage, Some(ticket))
        {
            self.key(KeyJob::SignChainMessage { ticket, approved });
        }
    }

    /// The pre-sign check of an approved send (spec/07 §20.10-2) on the request's cluster:
    /// genesis, the transaction's blockhash still valid, its lookup tables re-resolved and
    /// `lastValidBlockHeight` bound. No endpoint answers 4901.
    pub(crate) fn sol_dapp_presign(
        &mut self,
        approved: Approved,
        cluster: SolCluster,
        pin: Option<PinBuffer>,
        ticket: SignTicket,
    ) {
        let origin = self
            .browser
            .as_ref()
            .and_then(|browser| match browser.waiters.get(&ticket) {
                Some(SignWaiter::Chain(_, answer)) => match &**answer {
                    ChainAnswer::SolTx {
                        origin, send: true, ..
                    } => Some(origin.as_str().to_owned()),
                    _ => None,
                },
                _ => None,
            });
        let Some(origin) = origin else {
            // Nobody waits for it any more: nothing is signed.
            self.card_abandon_dapp(ticket);
            return;
        };
        let message = match approved.payload() {
            SigningPayload::SolTx(payload) => payload
                .items
                .first()
                .and_then(|item| parse_wire_tx(&item.wire).ok())
                .map(|wire| wire.message),
            _ => None,
        };
        let Some(message) = message else {
            self.sol_dapp_send_failed(ticket, ProviderError::Internal, None);
            return;
        };
        let endpoint = match self.sol_endpoint(cluster) {
            Ok(endpoint) => endpoint,
            Err(code) => {
                self.sol_dapp_send_failed(
                    ticket,
                    ProviderError::ChainUnavailable,
                    Some(code.text_in(self.settings.language)),
                );
                return;
            }
        };
        let job = self.sol.job();
        self.sol.dapp_presign.insert(
            job,
            PendingDappSign {
                ticket,
                approved: Box::new(approved),
                pin,
                origin,
            },
        );
        let sent = self.rpc(RpcJob::SolDappPreSign {
            job,
            endpoint,
            message: Box::new(message),
        });
        if !sent {
            self.sol.dapp_presign.remove(job);
            self.sol_dapp_send_failed(
                ticket,
                ProviderError::Internal,
                Some(ErrorCode::Rpc001.text_in(self.settings.language)),
            );
        }
    }

    /// The pre-sign check finished: the key worker signs and journals the send (the 20 s
    /// signing deadline runs from now), or the dApp gets -32603 `BroadcastFailed` with the
    /// reason in a band. A check whose entry is gone (the lock answered it) is dropped.
    pub(crate) fn on_sol_dapp_presigned(
        &mut self,
        job: u64,
        result: Result<(u64, PreSignCheck), PreSignError>,
    ) {
        let Some(pending) = self.sol.dapp_presign.remove(job) else {
            return;
        };
        let PendingDappSign {
            ticket,
            approved,
            pin,
            origin,
        } = pending;
        match result {
            Ok((last_valid_block_height, check)) => {
                // The injected clock (2026-11-19, S4 B1a; before, `yw_win::time::monotonic_ms`
                // with a `cfg(test)` approval test clock read).
                let consumed_at_ms = self.clock.now_ms();
                let now_unix_ms = self.clock.now_unix_ms();
                match pin {
                    Some(pin) => self.key(KeyJob::SignSolDappCard {
                        ticket,
                        approved,
                        consumed_at_ms,
                        now_unix_ms,
                        last_valid_block_height,
                        check,
                        origin,
                        pin: pin.into_inner(),
                        last_try: self.card_last_try(),
                    }),
                    None => self.key(KeyJob::SignSolDapp {
                        ticket,
                        approved,
                        consumed_at_ms,
                        now_unix_ms,
                        last_valid_block_height,
                        check,
                        origin,
                    }),
                }
            }
            Err(error) => {
                drop(approved);
                drop(pin);
                logging::warn(
                    "app",
                    "sol.dapp_presign_failed",
                    &[(
                        "reason",
                        Field::Word(match error {
                            PreSignError::Rpc(_) => "rpc",
                            PreSignError::ClusterMismatch => "cluster",
                            PreSignError::RpcAnomaly => "anomaly",
                            PreSignError::BlockhashExpired => "blockhash",
                            PreSignError::TablesChanged => "tables",
                        }),
                    )],
                );
                self.sol_dapp_send_failed(
                    ticket,
                    ProviderError::BroadcastFailed,
                    Some(presign_reason(self.settings.language, error)),
                );
            }
        }
    }

    /// A dApp send ends before signing: its waiter gets `error`, a card step after the PIN
    /// ends, and `reason` (when given) goes to a band "사이트 거래를 보내지 못했습니다: …".
    fn sol_dapp_send_failed(
        &mut self,
        ticket: SignTicket,
        error: ProviderError,
        reason: Option<String>,
    ) {
        self.card_abandon_dapp(ticket);
        if let Some(SignWaiter::Chain(reply, _)) = self.take_sign_waiter(ticket) {
            self.respond(&reply, Err(error));
        }
        if let Some(reason) = reason {
            let text = text::SEND_FAILED.fill(self.settings.language, [&reason]);
            self.banner(None, text);
        }
        self.refresh();
    }

    /// `SignSolDapp` finished (spec/07 §20.8). Journaled: the broadcast loop tracks the record and
    /// the dApp's answer waits for its first round — or comes now while locked (the loop resumes
    /// after unlock) or when the same transaction was approved before and has ended. Before the
    /// answer the origin's grant must still name the key (4100 otherwise; the transaction is
    /// journaled and still broadcast, spec/07 §20.10-4). A lock before signing answers 4001, the
    /// caps -32002, anything else -32603 with the reason in a band.
    pub(crate) fn on_sol_dapp_signed(&mut self, signed: SolDappSigned) {
        let SolDappSigned { ticket, result } = signed;
        if matches!(result, Err(SolSignFailure::Locked)) {
            self.browser_sign_cancelled(ticket);
            return;
        }
        let unlocked = matches!(self.mode, AppMode::Unlocked { .. });
        if let Ok(summary) = &result {
            logging::info(
                "app",
                "sol.dapp_signed",
                &[
                    (
                        "net",
                        Field::Net(crate::workers::journal::sol_network(summary.cluster)),
                    ),
                    (
                        "reused",
                        Field::Word(if summary.reused { "yes" } else { "no" }),
                    ),
                ],
            );
            self.sol_dapp_seen(summary.tx_id, summary.reused);
            if unlocked && !summary.reused {
                // Signed just now after the pre-sign genesis check.
                self.sol
                    .tracking
                    .entry(summary.tx_id)
                    .or_insert(SolTrackState {
                        next_ms: 0,
                        genesis_checked: true,
                        ..SolTrackState::default()
                    });
            }
        }
        let Some(SignWaiter::Chain(reply, answer)) = self.take_sign_waiter(ticket) else {
            return;
        };
        let ChainAnswer::SolTx {
            public,
            origin,
            send: true,
            ..
        } = *answer
        else {
            self.respond(&reply, Err(ProviderError::Internal));
            return;
        };
        match result {
            Ok(summary) => {
                if unlocked && !self.sol_grant_holds(&origin, &public) {
                    logging::info("browser", "sol_tx.grant_gone", &[]);
                    self.respond(&reply, Err(ProviderError::Unauthorized));
                    return;
                }
                // The same bytes approved before: answered now unless that record is still
                // pending and its loop runs (then with its next round).
                let running = self.sol_records().iter().any(|record| {
                    record.signature() == summary.tx_id && record.state == SolTxState::Pending
                }) && self
                    .sol
                    .tracking
                    .get(&summary.tx_id)
                    .is_some_and(|state| state.halt.is_none());
                if !unlocked || (summary.reused && !running) {
                    self.respond(&reply, Ok(sol_send_answer(&public, &summary.tx_id)));
                    return;
                }
                if let Some(browser) = self.browser.as_mut() {
                    browser
                        .sol_broadcasts
                        .entry(summary.tx_id)
                        .or_default()
                        .push(SolBroadcast {
                            reply,
                            public,
                            origin,
                            // A reused record's first send already happened: `minContextSlot`
                            // is for that send only (spec/07 §20.8, Q11), never a re-send.
                            min_context_slot: if summary.reused {
                                None
                            } else {
                                summary.min_context_slot
                            },
                        });
                }
                // The injected clock (2026-11-19, S4 B1a; before, `yw_win::time::monotonic_ms`
                // with a `cfg(test)` approval test clock read).
                let now = self.clock.now_ms();
                self.sol_tick_tracking(now);
                self.refresh();
            }
            Err(SolSignFailure::TooManyPending) => {
                self.respond(&reply, Err(ProviderError::TransactionPending));
            }
            Err(failure) => {
                logging::warn("app", "sol.dapp_sign_failed", &[]);
                self.respond(&reply, Err(ProviderError::Internal));
                let lang = self.settings.language;
                let reason = sign_reason(lang, failure);
                self.banner(None, text::SIGN_FAILED.fill(lang, [&reason]));
                self.refresh();
            }
        }
    }

    /// The dApp record `tx_id` was signed (or approved again) in this run (2026-12-13 A7-12,
    /// spec/07 §20.8): its automatic re-sends are this run's to decide, so a record of an earlier
    /// run that this approval names again leaves its pause — unless its site was told it failed
    /// (`SolUi::dapp_failed`), whose stop stays.
    ///
    /// 2026-12-14 (A7-12 review): a `reused` record this run had not seen before is one of an
    /// earlier run, whose sends may be on the network: its loop state says so
    /// (`LoopState::maybe_sent`, `SolUi::dapp_sent`), so a refusal of its re-send never fails
    /// the answer.
    fn sol_dapp_seen(&mut self, tx_id: [u8; 64], reused: bool) {
        if reused && self.sol.dapp_seen.insert(tx_id) {
            self.sol.dapp_sent.insert(tx_id);
            if let Some(state) = self.sol.tracking.get_mut(&tx_id) {
                state.state.maybe_sent = true;
            }
        }
        self.sol.dapp_seen.insert(tx_id);
        if !self.sol.dapp_failed.contains_key(&tx_id)
            && let Some(state) = self.sol.tracking.get_mut(&tx_id)
            && state.state.stop_rebroadcast
            && state.state.preflight_err.is_none()
        {
            state.send_now = true;
            state.next_ms = 0;
        }
    }

    /// `minContextSlot` for a send of the dApp record `signature`: only while its answer waits
    /// for the first round (spec/07 §20.8).
    pub(crate) fn sol_dapp_min_context_slot(&self, signature: &[u8; 64]) -> Option<u64> {
        self.browser
            .as_ref()?
            .sol_broadcasts
            .get(signature)?
            .iter()
            .filter_map(|broadcast| broadcast.min_context_slot)
            .max()
    }

    /// A broadcast round of a record finished: the dApp sends waiting for it are answered once
    /// ([`sol_round_failed`]: -32603, otherwise the transaction id while the grant still names
    /// the key, 4100 when it does not).
    pub(crate) fn browser_sol_broadcast(&mut self, result: &TrackResult) {
        let Some(waiting) = self
            .browser
            .as_mut()
            .and_then(|browser| browser.sol_broadcasts.remove(&result.signature))
        else {
            return;
        };
        let failed = sol_round_failed(result);
        // 2026-12-13 (A7-12, review F03): the stop goes before the failure answer and holds for
        // the rest of the run (a lock or URL change rebuilds the loop state from the journal).
        if failed
            && let Some(code) = result.state.preflight_err
            && !matches!(result.outcome, Ok(Outcome::Expired))
        {
            self.sol.dapp_failed.insert(result.signature, code);
            if let Some(state) = self.sol.tracking.get_mut(&result.signature) {
                state.state.stop_rebroadcast = true;
                state.state.preflight_err = Some(code);
                state.send_now = false;
            }
        }
        for broadcast in waiting {
            let body = if failed {
                Err(ProviderError::BroadcastFailed)
            } else if self.sol_grant_holds(&broadcast.origin, &broadcast.public) {
                Ok(sol_send_answer(&broadcast.public, &result.signature))
            } else {
                Err(ProviderError::Unauthorized)
            };
            self.respond(&broadcast.reply, body);
        }
    }

    /// Lock (spec/07 §20.10-5, before the Solana state is cleared): a send still waiting for its
    /// pre-sign check gets 4001 (its approval and PIN are dropped, nothing signed); a journaled
    /// send waiting for its first round gets its transaction id now (the loop resumes from the
    /// journal after unlock; the grants are already put away by the lock, so none is checked).
    pub(crate) fn sol_dapp_lock(&mut self) {
        let tickets: Vec<SignTicket> = self
            .sol
            .dapp_presign
            .drain()
            .map(|(_, pending)| pending.ticket)
            .collect();
        for ticket in tickets {
            self.browser_sign_cancelled(ticket);
        }
        let waiting: Vec<([u8; 64], Vec<SolBroadcast>)> = self
            .browser
            .as_mut()
            .map(|browser| browser.sol_broadcasts.drain().collect())
            .unwrap_or_default();
        for (tx_id, list) in waiting {
            for broadcast in list {
                self.respond(
                    &broadcast.reply,
                    Ok(sol_send_answer(&broadcast.public, &tx_id)),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use yw_core::journal::sol::{SolDappMeta, SolRecord, SolTxState};
    use yw_core::sol::broadcast::{LoopState, Outcome};

    use yw_core::lang::Lang;

    use super::{dapp_record_title, sol_round_failed, sol_send_answer};
    use crate::errors::ErrorCode;
    use crate::sol::flow::TrackResult;

    fn round(
        state: LoopState,
        genesis_ok: Option<bool>,
        outcome: Result<Outcome, ErrorCode>,
    ) -> TrackResult {
        TrackResult {
            signature: [1; 64],
            state,
            outcome,
            genesis_ok,
            sends: 1,
            generation: 0,
        }
    }

    /// spec/05 §5: the first round fails a dApp send only when nothing will send it without a
    /// new request; a transient failure, a landing or an on-chain failure answer the id.
    /// 2026-12-13 (A7-12, review F03): so do another signature from the RPC and a genesis
    /// mismatch, whose result is unknown (before, both failed the answer while the record was
    /// still sent).
    #[test]
    fn only_a_round_that_ends_the_sends_fails_the_answer() {
        let pending = Ok(Outcome::Pending { notice: false });
        let stopped = LoopState {
            preflight_err: Some(9),
            stop_rebroadcast: true,
            ..LoopState::default()
        };
        let out = LoopState {
            maybe_sent: true,
            ..stopped
        };
        for (state, genesis, outcome, failed) in [
            (LoopState::default(), Some(true), pending, false),
            (LoopState::default(), None, Err(ErrorCode::Rpc002), false),
            (
                LoopState::default(),
                None,
                Ok(Outcome::Landed { slot: 9 }),
                false,
            ),
            (
                LoopState::default(),
                None,
                Ok(Outcome::FailedOnChain { slot: 9, err: 9 }),
                false,
            ),
            (
                LoopState::default(),
                Some(false),
                Err(ErrorCode::Rpc006),
                false,
            ),
            (LoopState::default(), None, Ok(Outcome::Expired), true),
            (
                LoopState {
                    anomaly: true,
                    ..stopped
                },
                None,
                pending,
                false,
            ),
            (stopped, None, pending, true),
            (
                LoopState {
                    anomaly: true,
                    ..LoopState::default()
                },
                None,
                pending,
                false,
            ),
            // 2026-12-14 (A7-12 review): a confirmed transaction is never a failure for its
            // site, whatever stop its loop state still carries.
            (stopped, None, Ok(Outcome::Landed { slot: 9 }), false),
            (
                stopped,
                None,
                Ok(Outcome::FailedOnChain { slot: 9, err: 9 }),
                false,
            ),
            // A refusal after a send that may be on the network: the result is unknown.
            (out, None, pending, false),
            (out, None, Ok(Outcome::Expired), true),
        ] {
            assert_eq!(
                sol_round_failed(&round(state, genesis, outcome)),
                failed,
                "{state:?} {genesis:?} {outcome:?}"
            );
        }
    }

    /// spec/05 §3.6: `{publicKey: base58, signature: hex(signature 0)}`.
    #[test]
    fn the_send_answer_is_the_key_and_the_transaction_id() {
        let value = sol_send_answer(&[0; 32], &[0xab; 64]);
        assert_eq!(
            String::from_utf8(yw_json::to_vec(&value)).unwrap(),
            format!(
                r#"{{"publicKey":"11111111111111111111111111111111","signature":"{}"}}"#,
                "ab".repeat(64)
            )
        );
    }

    /// spec/07 §20.9: S10 names the site of a dApp send ("진행 중" only while `Pending`).
    #[test]
    fn a_dapp_record_is_titled_by_its_site() {
        let mut record = SolRecord {
            state: SolTxState::Pending,
            cluster: yw_core::sol::SolCluster::Devnet,
            source: yw_core::slip10::SolKeySource::Standard(
                yw_core::bip32::path::AccountIndex::ZERO,
            ),
            intent_id: [0; 16],
            intent_hash: [0; 32],
            signed_at_ms: 1,
            last_valid_block_height: 1,
            terminal_slot: 0,
            terminal_err: 0,
            tx: vec![1; 66],
            dapp: Some(SolDappMeta {
                public: [1; 32],
                signer_slot: 0,
                flags: 1,
                origin: "https://app.example".to_owned(),
            }),
        };
        assert_eq!(
            dapp_record_title(Lang::Ko, &record),
            "사이트 거래 진행 중 · https://app.example"
        );
        record.state = SolTxState::Landed;
        assert_eq!(
            dapp_record_title(Lang::Ko, &record),
            "사이트 거래 · https://app.example"
        );
        assert_eq!(
            dapp_record_title(Lang::En, &record),
            "Site transaction · https://app.example"
        );
        record.dapp = None;
        assert_eq!(dapp_record_title(Lang::Ko, &record), "");
    }
}
