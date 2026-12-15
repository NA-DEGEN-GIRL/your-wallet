//! The `WalletConnect` worker thread (spec/13 §4–§5): one relay WebSocket (JSON-RPC `irn_*`),
//! the [`Engine`], the Verify check, and the bridge to the browser dispatcher as a virtual
//! connection. Session requests become dispatcher requests of the session's synthetic origin, so
//! they meet the same grants, rate limits, approval queue, risk rules and simulation as the
//! extension — except that a locked wallet refuses them (4100) instead of opening the password
//! window (counted, and reported once at the next unlock), `eth_accounts` is empty while locked,
//! and a rejected, expired or timed-out request holds the session's next ones off for
//! [`REQUEST_COOLDOWN_MS`]. Proposals become an `eth_requestAccounts` of the session origin: the
//! connect window's answer approves or rejects, and the panel says which ([`ProposalEnd`]).
//!
//! Inputs arrive on one channel: UI commands, relay text frames (from a reader thread per
//! connection), and the dispatcher's answers and events (through [`WcOutlet`]).

use core::fmt::Write as _;
use std::collections::HashMap;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};

use yw_core::evm::address::{Address, parse_address};
use yw_core::lang::Lang;
use yw_core::policy::{BrowserOrigin, Method, ProviderError};
use yw_core::secret::Zeroizing;
use yw_json::{Limits, Value};

use super::engine::{
    Engine, Notice, Out, ProposalView, Publish, SETTLE_TAG, Session, SessionRequest,
};
use super::store::WcStore;
use super::verify::{P256Verify, VerifyHttp, VerifyKey};
use super::{Metadata, VerifyStatus, session_origin};
use crate::browser::envelope::{
    BrowserContext, BrowserEvent, Correlation, Id16, Id32, RequestEnvelope, chain_id_hex,
};
use crate::browser::{BrowserCore, ConnId, INTERACTIVE_DEADLINE_MS, Outbound, Outlet, VaultView};
use crate::logging::{self, Field};
use crate::settings::valid_project_id;
use crate::text::{json_object, json_str, json_u64};

/// The dispatcher session id of the bridge (one virtual connection).
const SESSION_ID: Id32 = Id32([0x57; 32]);
/// Reconnect backoff bounds.
const BACKOFF_MIN_MS: u64 = 1_000;
const BACKOFF_MAX_MS: u64 = 60_000;
/// After an authentication refusal (bad project id) the relay is retried this rarely.
const AUTH_RETRY_MS: u64 = 300_000;
/// An idle connection (no topic left) closes after this.
const IDLE_CLOSE_MS: u64 = 10_000;
/// Relay JWT lifetime (`CRYPTO_JWT_TTL` = 1 day).
const JWT_TTL_S: u64 = 86_400;
/// Messages kept while the relay is down.
const MAX_QUEUED: usize = 256;
/// After a session's signing request was rejected, expired or timed out, its next ones are
/// refused (4001) for this long (and the UI ends its already waiting ones, 4001): a dApp cannot
/// keep an approval window up continuously (spec/13 §5.2).
pub const REQUEST_COOLDOWN_MS: u64 = 15_000;
/// After an Android lock ([`Lifetime::Locked`]) the relay connection stays only this long, for the
/// answers the lock made (4100); an answer made later is dropped, never sent at the next unlock
/// (2026-12-11 A7-2, spec/15 §12.1).
pub const LOCK_FLUSH_MS: u64 = 2_000;
/// The longest a [`WcCommand::Hold`] keeps the relay connection while the app is in the
/// background: the short foreground service's three minutes (2026-12-11 A7-2, spec/15 §12.1).
pub const HOLD_MS: u64 = 180_000;
/// The most answers held at once (each one is a pressed approval; more are not held).
const MAX_HELD: usize = 64;
/// After going to the background ([`Lifetime::Away`]) with a request still awaiting its answer,
/// the relay connection stays this long more (2026-12-11 A7-2 review, spec/15 §12.1, §18 121
/// (4)): Java's `back` (the Activities' `onStop`) and the screen-off broadcast come from two
/// sources in no fixed order, and a lock that comes right after `back` still finds the
/// connection for its answers (4100, and the shown request's 4001). Nothing new is taken
/// meanwhile.
pub const AWAY_GRACE_MS: u64 = 2_000;
/// The longest a request may wait in the relay's mailbox (the `wc_sessionRequest` TTL of the
/// reference sign-client): on Android a request whose relay `publishedAt` is older is answered
/// 8000 without a window, and a newer one's deadline is at most this after it (2026-12-11 A7-2
/// review, spec/15 §12.1, §18 121 (2)).
pub const MAILBOX_TTL_S: u64 = 300;

/// Android's relay lifetime (2026-12-11 A7-2, spec/15 §12.1, spec/13 §8): the app-level front
/// (§5.4) and the lock, as the wallet last told the worker ([`WcCommand::Lifetime`]). A worker that
/// was never told (Windows: `Services::walletconnect`'s `WcPlatform::front_only` is `false`)
/// keeps the rule of spec/13 §4 and §8: connected while it has a topic, locked or not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lifetime {
    /// In front and unlocked: connected while there is a topic (spec/13 §4), as on Windows.
    Front,
    /// In the background, unlocked: no new connection and no new request; the connection is
    /// closed at once unless an approved answer is held ([`WcCommand::Hold`]), then right after
    /// the last held answer went out (or [`HOLD_MS`] passed), and unless a request still awaits
    /// its answer, then after [`AWAY_GRACE_MS`]. While the connection is up, every answer made
    /// goes out on it (a held one, the dispatcher's deadline or cancel answers, a session update);
    /// once it is closed, answers wait for the front (2026-12-11 A7-2 review: before, this said
    /// "answers made meanwhile wait for the front", which held only once it was closed).
    Away,
    /// Locked: the answers the lock made (4100) go out within [`LOCK_FLUSH_MS`] while the
    /// connection is up; then it closes, and no answer is kept for later.
    Locked,
}

/// A relay message that answers a dApp: a session request's answer (1109) or a proposal's
/// (1101 approve with its settle 1102, 1120 reject). An Android lock drops those it could not send.
const fn is_answer(tag: u32) -> bool {
    matches!(tag, 1_101 | 1_102 | 1_109 | 1_120)
}

const RELAY_LIMITS: Limits = Limits {
    max_bytes: 4 * 1_048_576,
    max_depth: 16,
    max_nodes: 4_096,
    max_items: 2_048,
};

/// A relay connection (the platform WebSocket; an in-memory pair in tests). 2026-11-17 S2: the
/// trait is `yw_platform::ws::WsLink` (before: defined here, with the impl for
/// yw-win `ws::WebSocket`, which now lives in yw-win).
pub use yw_platform::ws::WsLink as RelayLink;

/// Opens relay connections.
pub trait RelayConnector: Send {
    /// Connects to `url` (`https://…` form of the `wss://` URL with `auth`, `projectId`, `ua`).
    ///
    /// # Errors
    ///
    /// A [`ConnectError`].
    fn connect(&mut self, url: &str) -> Result<Arc<dyn RelayLink>, ConnectError>;
}

/// Why a relay connection failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectError {
    /// The relay refused the project id or the auth token (HTTP 401/403).
    Unauthorized(u32),
    /// Network, TLS or another failure.
    Network,
}

/// Maps a relay WebSocket failure: a 401/403 answer to the upgrade is the relay refusing the
/// project id or auth token (spec/13 §2, 5-minute backoff); anything else is a network failure.
/// (2026-11-17: the refusal is `HttpError::UpgradeRefused`; before it was `Os` with the API name
/// `WinHttpReceiveResponse` and the status as the code.)
#[must_use]
pub fn connect_error(error: yw_platform::http::HttpError) -> ConnectError {
    match error {
        yw_platform::http::HttpError::UpgradeRefused(status @ (401 | 403)) => {
            ConnectError::Unauthorized(u32::from(status))
        }
        _ => ConnectError::Network,
    }
}

/// UI commands.
///
/// 2026-11-21 (S4 F15): `Debug` is written by hand so that `Pair` prints its length only (the
/// link holds the `symKey`); the other variants print as the derived `Debug` did. Nothing prints
/// a `WcCommand` today.
#[derive(Clone, PartialEq, Eq)]
pub enum WcCommand {
    /// The Reown project id (`None`: not set — the relay stays off).
    Configure(Option<Zeroizing<String>>),
    /// The unlocked meta state (first unlock only; later ones keep the live state).
    Load(Box<WcStore>),
    /// A pasted or decoded pairing URI. Wiped on drop (2026-11-21, S4 F15, spec/13 §6: the
    /// link holds the `symKey`; before, a plain `String`, `wc_pair`'s trimmed copy).
    Pair(Zeroizing<String>),
    /// Disconnect one session.
    Disconnect([u8; 32]),
    /// The dispatcher's grants changed (the UI wrote them: an account hidden or removed, a site
    /// disconnected, a connect approved): each session follows its grant — gone → the session
    /// ends (`wc_sessionDelete`), other accounts → `wc_sessionUpdate` + `accountsChanged`.
    SyncGrants,
    /// Android's relay lifetime changed (2026-12-11 A7-2, spec/15 §12.1; [`Lifetime`]). Windows
    /// never sends it.
    Lifetime(Lifetime),
    /// The approval of the dispatcher request with this id was pressed (2026-12-11 A7-2, spec/15
    /// §12.1; Android only): its answer goes out over the connection even if the app goes to the
    /// background meanwhile, for at most [`HOLD_MS`]. The worker says whether it holds any
    /// ([`WcEvent::Sending`]) after each one and whenever that changes. `seq` counts the holds
    /// the wallet sent; every [`WcEvent::Sending`] carries the last one the worker took.
    Hold {
        /// The dispatcher request id.
        request: [u8; 16],
        /// The wallet's count of holds sent.
        seq: u64,
    },
    /// Stop.
    Shutdown,
}

impl core::fmt::Debug for WcCommand {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Configure(project) => formatter
                .debug_tuple("Configure")
                .field(&project.is_some())
                .finish(),
            Self::Load(store) => formatter.debug_tuple("Load").field(store).finish(),
            Self::Pair(text) => formatter.debug_tuple("Pair").field(&text.len()).finish(),
            Self::Disconnect(topic) => formatter.debug_tuple("Disconnect").field(topic).finish(),
            Self::SyncGrants => formatter.write_str("SyncGrants"),
            Self::Lifetime(lifetime) => formatter.debug_tuple("Lifetime").field(lifetime).finish(),
            Self::Hold { seq, .. } => formatter.debug_struct("Hold").field("seq", seq).finish(),
            Self::Shutdown => formatter.write_str("Shutdown"),
        }
    }
}

/// The relay state for the UI.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum RelayStatus {
    /// No project id.
    #[default]
    NoProject,
    /// Nothing to listen to (no session or pairing).
    Idle,
    /// Connecting or reconnecting.
    Connecting,
    /// Connected.
    Connected,
    /// The relay refused the project id (HTTP status).
    Unauthorized(u32),
    /// The last attempt failed (network); retrying.
    Offline,
}

impl RelayStatus {
    /// The status line.
    #[must_use]
    pub fn text(&self, lang: Lang) -> String {
        match self {
            Self::NoProject => text::RELAY_NO_PROJECT.get(lang).to_owned(),
            Self::Idle => text::RELAY_IDLE.get(lang).to_owned(),
            Self::Connecting => text::RELAY_CONNECTING.get(lang).to_owned(),
            Self::Connected => text::RELAY_CONNECTED.get(lang).to_owned(),
            Self::Unauthorized(code) => text::RELAY_UNAUTHORIZED.fill(lang, [&code.to_string()]),
            Self::Offline => text::RELAY_OFFLINE.get(lang).to_owned(),
        }
    }
}

/// A message for the `WalletConnect` panel, worded on the UI thread in the app language
/// ([`WcNotice::text`]; 2026-11-14: the worker sent finished Korean text before).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WcNotice {
    /// The pasted text is not a usable pairing URI.
    Uri(yw_core::walletconnect::UriError),
    /// No Reown project id saved.
    NoProject,
    /// The wallet is locked.
    Locked,
    /// The pairing URI expired.
    Expired,
    /// Paired; waiting for the dApp's proposal.
    Waiting,
    /// An engine notice with the registry names of the chains it lists.
    Engine(Notice, Vec<(u64, String)>),
}

impl WcNotice {
    /// The panel text.
    #[must_use]
    pub fn text(&self, lang: Lang) -> String {
        match self {
            Self::Uri(error) => error.message(lang).to_owned(),
            Self::NoProject => text::PAIR_NO_PROJECT.get(lang).to_owned(),
            Self::Locked => text::PAIR_LOCKED.get(lang).to_owned(),
            Self::Expired => text::PAIR_EXPIRED.get(lang).to_owned(),
            Self::Waiting => text::PAIR_WAITING.get(lang).to_owned(),
            Self::Engine(notice, labels) => {
                let label = |id: u64| {
                    labels
                        .iter()
                        .find(|(chain, _)| *chain == id)
                        .map_or_else(|| format!("eip155:{id}"), |(_, name)| name.clone())
                };
                notice_text(lang, notice, &label)
            }
        }
    }
}

/// A session row for the UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionView {
    /// Topic.
    pub topic: [u8; 32],
    /// Synthetic dispatcher origin.
    pub origin: BrowserOrigin,
    /// Claimed metadata.
    pub peer: Metadata,
    /// Verify result.
    pub verify: VerifyStatus,
    /// Accounts.
    pub accounts: Vec<Address>,
    /// Chains.
    pub chains: Vec<u64>,
    /// Expiry (Unix s).
    pub expiry: u64,
    /// Approved at (Unix s).
    pub created: u64,
    /// The dApp confirmed the session (answered its settle or used it); `false` is shown as
    /// `연결 확인 중` until it does or the session ends ([`super::engine::SETTLE_ACK_S`]).
    pub acknowledged: bool,
}

/// How a proposal's connect request ended (the panel says so instead of "arrived").
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProposalEnd {
    /// Approved: the session exists.
    Connected,
    /// Approved after the proposal lapsed (or with no session slot left): nothing connected.
    TooLate,
    /// Approved, but its messages could not be built (the system random source failed):
    /// nothing connected (2026-12-13 A7-14, spec/13 §3.3).
    NotSent,
    /// Refused while the wallet was locked (4100 at once — no password window for a remote
    /// dApp — or its window closed by the lock).
    Locked,
    /// Refused with this answer (rejected, expired, no EVM account, …).
    Refused(ProviderError),
}

/// Events for the UI thread.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WcEvent {
    /// Relay state.
    Status(RelayStatus),
    /// A verified proposal (its connect request follows on the dispatcher).
    Proposal(Box<ProposalView>),
    /// The proposal of this session topic finished, and how.
    ProposalDone([u8; 32], ProposalEnd),
    /// The session list and the state to persist in meta.
    Sessions(Vec<SessionView>, Box<WcStore>),
    /// A session ended: the UI removes its grant and its waiting requests.
    Ended(BrowserOrigin),
    /// A message for the `WalletConnect` panel (pairing errors, refused proposals etc.).
    Notice(WcNotice),
    /// Connect and signing requests refused (4100) while the wallet was locked, reported once
    /// at the next unlock (no window was opened for them).
    RefusedWhileLocked(u32),
    /// Whether an approved answer is held now ([`WcCommand::Hold`]; 2026-12-11 A7-2, spec/15
    /// §12.1, Android only), after the hold `seq` ([`WcCommand::Hold`]) was taken: `false` ends the
    /// short foreground service unless the wallet sent a later hold.
    Sending {
        /// An answer is held.
        on: bool,
        /// The last hold taken.
        seq: u64,
    },
}

/// Where worker events go (the UI event queue; a recorder in tests).
pub trait WcSink: Send + Sync {
    /// Delivers an event.
    fn push(&self, event: WcEvent);
}

/// Worker inputs.
#[derive(Debug)]
pub enum Input {
    /// A UI command.
    Command(WcCommand),
    /// A relay text frame of connection `generation`.
    Relay(u64, String),
    /// Connection `generation` closed.
    Closed(u64),
    /// A dispatcher answer or event.
    Dispatcher(Outbound),
}

/// The dispatcher outlet of the bridge.
pub struct WcOutlet(Mutex<Sender<Input>>);

impl core::fmt::Debug for WcOutlet {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("WcOutlet")
    }
}

impl Outlet for WcOutlet {
    fn send(&self, outbound: Outbound) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .send(Input::Dispatcher(outbound))
            .is_ok()
    }
}

/// What a dispatcher request of the bridge answers.
#[derive(Clone, Debug)]
enum Waiting {
    /// The connect window of the proposal of session topic `proposal` (session origin `origin`).
    Connect {
        proposal: [u8; 32],
        origin: BrowserOrigin,
    },
    /// A session request.
    Request { topic: [u8; 32], id: u64 },
}

/// The pending relay RPCs of ours.
#[derive(Clone, Debug)]
enum RelayCall {
    Subscribe([u8; 32]),
    Other,
}

/// The worker.
pub struct Worker {
    engine: Engine,
    core: Arc<BrowserCore>,
    conn: ConnId,
    sink: Arc<dyn WcSink>,
    connector: Box<dyn RelayConnector>,
    http: Option<Box<dyn VerifyHttp + Send>>,
    p256: P256Verify,
    /// The platform word of the relay user agent (S3 D2).
    ua_platform: &'static str,
    verify_key: Option<VerifyKey>,
    project_id: Option<Zeroizing<String>>,
    client_seed: Option<Zeroizing<[u8; 32]>>,
    loaded: bool,
    link: Option<Arc<dyn RelayLink>>,
    generation: u64,
    tx: Sender<Input>,
    subscribed: HashMap<[u8; 32], String>,
    calls: HashMap<u64, RelayCall>,
    queued: Vec<Publish>,
    next_attempt_ms: u64,
    backoff_ms: u64,
    idle_since_ms: Option<u64>,
    waiting: HashMap<[u8; 16], Waiting>,
    /// Session topic → monotonic ms until which its signing requests are refused (after one was
    /// rejected, expired or timed out).
    cooldowns: HashMap<[u8; 32], u64>,
    /// Requests refused (4100) while the wallet was locked since the last unlock.
    locked_refusals: u32,
    counter: u64,
    /// The last relay call id ([`Self::next_id`]; 0 before the first).
    relay_id: u64,
    status: RelayStatus,
    /// Android's lifetime (2026-12-11 A7-2; [`Lifetime`]); `None`: never told (Windows).
    lifetime: Option<Lifetime>,
    /// After an Android lock: the monotonic ms until which the lock's answers may still be sent.
    lock_flush_until: Option<u64>,
    /// Dispatcher request ids whose approval was pressed, each with the monotonic ms its hold
    /// ends at ([`WcCommand::Hold`]).
    held: HashMap<[u8; 16], u64>,
    /// What the last [`WcEvent::Sending`] said.
    sending: bool,
    /// The last [`WcCommand::Hold`]'s `seq`.
    hold_seq: u64,
    /// After going to the background: the monotonic ms until which [`AWAY_GRACE_MS`] keeps the
    /// connection for a request still awaiting its answer (2026-12-11 A7-2 review).
    away_until: Option<u64>,
    /// The connection `generation` on which an `irn_subscription` was left unacknowledged away
    /// from the front: back in front that connection is replaced, so the relay gives the message
    /// again (2026-12-11 A7-2 review, spec/15 §18 121 (2)).
    unacked_on: Option<u64>,
}

impl core::fmt::Debug for Worker {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("Worker")
    }
}

fn hex(topic: &[u8; 32]) -> String {
    yw_core::hex::encode(topic)
}

/// The relay call id after `last` ([`Worker::next_id`]): `last + 1`, the first one after the
/// SDK's time shape `now_ms × 1000`, 1 again past 2^53 − 1, and never a key of `live` (the calls
/// waiting for their answer). `None` only if every candidate is live, which `live`'s bound rules
/// out.
pub(super) fn next_relay_id<V>(last: u64, now_ms: u64, live: &HashMap<u64, V>) -> Option<u64> {
    const MAX_SAFE: u64 = (1 << 53) - 1;
    let mut id = if last == 0 {
        now_ms.saturating_mul(1_000).min(MAX_SAFE)
    } else {
        last
    };
    for _ in 0..=live.len() {
        id = if id >= MAX_SAFE {
            1
        } else {
            id.saturating_add(1)
        };
        if !live.contains_key(&id) {
            return Some(id);
        }
    }
    None
}

/// The relay user agent (`wc-2/rust-yourwallet-{version}/{platform}`, spec/13 §4; the relay
/// spec's `protocol/sdk/os` form). 2026-11-18 (S3 D2): the platform word is the shell's
/// argument (Windows: `"windows"`, the same bytes as before); before, `/windows` was fixed.
#[must_use]
pub fn relay_ua(platform: &str) -> String {
    format!(
        "wc-2/rust-yourwallet-{}/{platform}",
        env!("CARGO_PKG_VERSION")
    )
}

fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// The panel's words for an engine [`Notice`]: wallet text only (nothing the dApp sent is
/// repeated), chains by `label` (this wallet's registry name, else `eip155:N`).
#[must_use]
pub fn notice_text(lang: Lang, notice: &Notice, label: &dyn Fn(u64) -> String) -> String {
    let add_chain = text::HINT_ADD_CHAIN.get(lang);
    let evm_only = text::HINT_EVM_ONLY.get(lang);
    let new_link = text::HINT_NEW_LINK.get(lang);
    let list = |chains: &[u64]| {
        let mut parts: Vec<String> = chains.iter().take(4).map(|id| label(*id)).collect();
        if chains.len() > 4 {
            parts.push(text::MORE_CHAINS.fill(lang, [&(chains.len() - 4).to_string()]));
        }
        parts.join(", ")
    };
    match notice {
        Notice::MissingChains { chains, non_evm } => {
            let mut parts = Vec::new();
            if !chains.is_empty() {
                parts.push(list(chains));
            }
            if *non_evm {
                parts.push(text::NON_EVM_NETWORKS.get(lang).to_owned());
            }
            let hint = if chains.is_empty() {
                evm_only
            } else {
                add_chain
            };
            text::REFUSED_MISSING.fill(lang, [&parts.join(", "), hint])
        }
        Notice::NonEvmOnly => text::REFUSED_NON_EVM_ONLY.fill(lang, [evm_only]),
        Notice::NoChains(chains) if chains.is_empty() => {
            text::REFUSED_NO_CHAIN.get(lang).to_owned()
        }
        Notice::NoChains(chains) => {
            text::REFUSED_NONE_USABLE.fill(lang, [&list(chains), add_chain])
        }
        Notice::Malformed => text::REFUSED_MALFORMED.get(lang).to_owned(),
        Notice::Cooling => {
            text::COOLING.fill(lang, [&super::engine::PROPOSAL_COOLDOWN_S.to_string()])
        }
        Notice::PairingUsed => text::PAIRING_USED.fill(lang, [new_link]),
        Notice::Busy => text::BUSY.get(lang).to_owned(),
        Notice::PairingExpired => text::PAIRING_EXPIRED.fill(lang, [new_link]),
        Notice::SettleRefused => text::SETTLE_REFUSED.get(lang).to_owned(),
        Notice::Unconfirmed => text::UNCONFIRMED.fill(lang, [new_link]),
        Notice::NotSent => text::NOT_SENT.get(lang).to_owned(),
    }
}

/// The worker's panel texts (spec/13 §6; English spec/14).
pub mod text {
    yw_core::texts! {
        RELAY_NO_PROJECT = "Reown Project ID가 없어 WalletConnect가 꺼져 있습니다"
            / "WalletConnect is off: no Reown Project ID";
        RELAY_IDLE = "대기 중 (연결된 세션 없음)" / "Idle (no connected session)";
        RELAY_CONNECTING = "릴레이에 연결하는 중…" / "Connecting to the relay…";
        RELAY_CONNECTED = "릴레이에 연결됨" / "Connected to the relay";
        RELAY_UNAUTHORIZED(1) = "릴레이가 Project ID를 거부했습니다 (HTTP {0}) — dashboard.reown.com에서 ID와 허용 출처 설정을 확인하세요"
            / "The relay refused the Project ID (HTTP {0}) — check the ID and the allowed origins at dashboard.reown.com";
        RELAY_OFFLINE = "릴레이에 연결할 수 없습니다 — 다시 시도하는 중"
            / "Cannot connect to the relay — retrying";
        HINT_ADD_CHAIN = "설정 → EVM 체인에서 그 네트워크를 추가하거나 RPC를 확인한 뒤 dApp에서 다시 연결하세요."
            / "Add that network or check its RPC in Settings → EVM chains, then connect again from the dApp.";
        HINT_EVM_ONLY = "이 지갑의 WalletConnect는 EVM 네트워크만 지원합니다."
            / "This wallet's WalletConnect supports EVM networks only.";
        HINT_NEW_LINK = "dApp에서 새 QR/링크를 받아 다시 연결하세요."
            / "Get a new QR code or link from the dApp and connect again.";
        MORE_CHAINS(1) = "외 {0}개" / "and {0} more";
        NON_EVM_NETWORKS = "EVM이 아닌 네트워크(Solana·Bitcoin 등)"
            / "non-EVM networks (Solana, Bitcoin, etc.)";
        REFUSED_MISSING(2) = "연결 요청을 거절했습니다: dApp이 이 지갑에서 쓸 수 없는 네트워크를 필수로 요구합니다 — {0}. {1}"
            / "Connection request refused: the dApp requires networks this wallet cannot use — {0}. {1}";
        REFUSED_NON_EVM_ONLY(1) = "연결 요청을 거절했습니다: dApp이 EVM이 아닌 네트워크(Solana·Bitcoin 등)만 요청했습니다. {0}"
            / "Connection request refused: the dApp asked only for non-EVM networks (Solana, Bitcoin, etc.). {0}";
        REFUSED_NO_CHAIN = "연결 요청을 거절했습니다: dApp이 연결할 EVM 네트워크를 지정하지 않았습니다."
            / "Connection request refused: the dApp named no EVM network to connect to.";
        REFUSED_NONE_USABLE(2) = "연결 요청을 거절했습니다: dApp이 요청한 네트워크({0}) 중 이 지갑에서 쓸 수 있는 것이 없습니다. {1}"
            / "Connection request refused: none of the networks the dApp asked for ({0}) can be used in this wallet. {1}";
        REFUSED_MALFORMED = "연결 요청을 거절했습니다: dApp이 보낸 연결 요청의 형식이 올바르지 않습니다."
            / "Connection request refused: the dApp's connection request is malformed.";
        COOLING(1) = "방금 거절했거나 시간이 지난 연결 요청과 같은 연결 주소라 {0}초 동안은 새 요청을 받지 않습니다. 잠시 뒤 dApp에서 다시 연결하세요."
            / "Same link as a connection request just refused or timed out: no new request is taken for {0} s. Connect again from the dApp in a moment.";
        PAIRING_USED(1) = "이 연결 주소(QR/링크)는 이미 쓰였습니다. {0}"
            / "This link (QR/link) was already used. {0}";
        BUSY = "처리하지 않은 연결 요청이 많아 새 요청을 거절했습니다. 열린 연결 창부터 처리하세요."
            / "Too many connection requests are pending, so the new one was refused. Handle the open connection windows first.";
        PAIRING_EXPIRED(1) = "dApp의 연결 요청이 오지 않은 채 연결 주소가 만료되었습니다. {0}"
            / "The link expired before the dApp sent a connection request. {0}";
        SETTLE_REFUSED = "dApp이 방금 승인한 연결을 받아들이지 않아 그 WalletConnect 세션을 지웠습니다. dApp에서 다시 연결하세요."
            / "The dApp did not accept the connection just approved, so that WalletConnect session was removed. Connect again from the dApp.";
        UNCONFIRMED(1) = "dApp이 WalletConnect 연결을 확인하지 않아 세션을 끊었습니다(dApp 창이 닫혔을 수 있습니다). 필요하면 {0}"
            / "The dApp did not confirm the WalletConnect connection, so the session was disconnected (the dApp window may have closed). If needed: {0}";
        // 2026-12-13 A7-14 (spec/13 §3.3): a message the system random source left unbuilt.
        // 2026-12-14 (A7-14 review): true of every such message (an answer or event changes
        // nothing; a disconnect or a removed account or network holds here); before, it said only
        // that the change it would have announced was not made.
        NOT_SENT = "WalletConnect 메시지를 dApp에 보내지 못했습니다: 시스템 난수를 얻지 못해 암호화할 수 없었습니다. 알리려던 것이 연결 연장이나 네트워크 추가였다면 하지 않았고, 연결 끊기나 계정·네트워크 제외였다면 dApp에 알리지 못한 채 이 지갑에는 적용했습니다."
            / "A WalletConnect message could not be sent to the dApp: the system random source failed, so it could not be encrypted. If it announced a longer connection or a new network, that was not made; if it announced a disconnect or a removed account or network, that holds here though the dApp was not told.";
        PAIR_NO_PROJECT = "먼저 Reown Project ID를 저장하세요 (연결된 사이트 → WalletConnect)."
            / "Save a Reown Project ID first (Connected sites → WalletConnect).";
        PAIR_LOCKED = "지갑 잠금을 해제한 뒤 다시 시도하세요." / "Unlock the wallet, then try again.";
        PAIR_EXPIRED = "연결 주소가 만료되었습니다. dApp에서 새 WalletConnect 주소를 받으세요."
            / "The link has expired. Get a new WalletConnect link from the dApp.";
        PAIR_WAITING = "dApp의 연결 요청을 기다리는 중입니다…"
            / "Waiting for the dApp's connection request…";
        // 2026-12-11 A7-2 (spec/15 §12.1, Android only): the short foreground service's
        // notification text and its channel's name; no address, amount, origin or dApp name.
        SERVICE_TEXT = "서명 응답을 보내는 중" / "Sending the signing answer";
        SERVICE_CHANNEL = "WalletConnect 응답" / "WalletConnect answers";
    }
}

impl Worker {
    /// A worker on `core` (opens the virtual connection) and its input sender. `p256` is the
    /// platform's ES256 check of Verify v3 attestations (Windows: yw-win `cng::p256_verify`).
    /// `ua_platform` is the last word of the relay user agent ([`relay_ua`]; Windows:
    /// `"windows"`; 2026-11-18 S3 D2, before it was fixed here).
    pub fn new(
        core: Arc<BrowserCore>,
        sink: Arc<dyn WcSink>,
        connector: Box<dyn RelayConnector>,
        http: Option<Box<dyn VerifyHttp + Send>>,
        p256: P256Verify,
        ua_platform: &'static str,
    ) -> (Self, Sender<Input>, Receiver<Input>) {
        let (tx, rx) = std::sync::mpsc::channel();
        let conn = core.open_virtual_connection(Box::new(WcOutlet(Mutex::new(tx.clone()))));
        let worker = Self {
            engine: Engine::new(),
            core,
            conn,
            sink,
            connector,
            http,
            p256,
            ua_platform,
            verify_key: None,
            project_id: None,
            client_seed: None,
            loaded: false,
            link: None,
            generation: 0,
            tx: tx.clone(),
            subscribed: HashMap::new(),
            calls: HashMap::new(),
            queued: Vec::new(),
            next_attempt_ms: 0,
            backoff_ms: BACKOFF_MIN_MS,
            idle_since_ms: None,
            waiting: HashMap::new(),
            cooldowns: HashMap::new(),
            locked_refusals: 0,
            counter: 0,
            relay_id: 0,
            status: RelayStatus::NoProject,
            lifetime: None,
            lock_flush_until: None,
            held: HashMap::new(),
            sending: false,
            hold_seq: 0,
            away_until: None,
            unacked_on: None,
        };
        (worker, tx, rx)
    }

    fn now_ms(&self) -> u64 {
        self.core.clock().now_ms()
    }

    fn now_s(&self) -> u64 {
        self.core.clock().now_unix_ms() / 1_000
    }

    /// Runs until [`WcCommand::Shutdown`] or the channel closes.
    pub fn run(mut self, rx: &Receiver<Input>) {
        loop {
            match rx.recv_timeout(std::time::Duration::from_millis(500)) {
                Ok(Input::Command(WcCommand::Shutdown)) | Err(RecvTimeoutError::Disconnected) => {
                    break;
                }
                Ok(input) => {
                    // The registry as of this input (a chain deleted while waiting is gone).
                    self.refresh_chains();
                    self.handle(input);
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
            self.refresh_chains();
            self.tick();
        }
        if let Some(link) = self.link.take() {
            link.abort();
        }
        self.core.close_connection(self.conn);
    }

    /// Handles one input (tests drive the worker through this and [`Self::tick`]).
    pub fn handle(&mut self, input: Input) {
        match input {
            Input::Command(command) => self.command(command),
            Input::Relay(generation, text) if generation == self.generation => self.relay(&text),
            Input::Closed(generation) if generation == self.generation => self.closed(),
            Input::Relay(..) | Input::Closed(_) => {}
            Input::Dispatcher(outbound) => self.dispatcher(outbound),
        }
        self.keep_lifetime();
    }

    fn set_status(&mut self, status: RelayStatus) {
        if self.status != status {
            self.status = status.clone();
            self.sink.push(WcEvent::Status(status));
        }
    }

    fn command(&mut self, command: WcCommand) {
        match command {
            WcCommand::Configure(project_id) => {
                let changed = self.project_id != project_id;
                self.project_id = project_id.filter(|id| valid_project_id(id));
                if changed {
                    self.next_attempt_ms = 0;
                    self.backoff_ms = BACKOFF_MIN_MS;
                    if let Some(link) = self.link.take() {
                        link.abort();
                    }
                    self.subscribed.clear();
                }
                if self.project_id.is_none() {
                    self.set_status(RelayStatus::NoProject);
                }
            }
            WcCommand::Load(store) => {
                if self.loaded && store.client_seed != self.client_seed {
                    // Another wallet's meta (after a reset): the live sessions, proposals and
                    // relay identity belong to the old one and go without a trace in the new.
                    self.forget_wallet();
                }
                if !self.loaded {
                    self.loaded = true;
                    self.client_seed.clone_from(&store.client_seed);
                    let now = self.now_s();
                    let outs = self.engine.restore(store.sessions, now);
                    self.apply(outs);
                    // Restored sessions hear their origin's events (account hidden or removed,
                    // site disconnected) before they make any request.
                    let topics: Vec<[u8; 32]> =
                        self.engine.sessions().iter().map(|s| s.topic).collect();
                    for topic in topics {
                        self.attach(topic);
                    }
                }
                // A session whose grant went (or whose accounts changed) while this worker could
                // not hear it follows the grant now; grants of sessions that no longer exist
                // (deleted while locked) are pruned by the UI from the snapshot below.
                self.sync_grants(None);
                self.push_sessions();
                // `Load` follows every unlock: what was refused meanwhile is said once.
                if self.locked_refusals > 0 {
                    self.sink
                        .push(WcEvent::RefusedWhileLocked(self.locked_refusals));
                    self.locked_refusals = 0;
                }
            }
            WcCommand::Pair(text) => self.pair(&text),
            WcCommand::Disconnect(topic) => {
                let now = self.now_s();
                let outs = self.engine.disconnect(&topic, now);
                self.apply(outs);
            }
            WcCommand::SyncGrants => self.sync_grants(None),
            WcCommand::Lifetime(lifetime) => self.set_lifetime(lifetime),
            WcCommand::Hold { request, seq } => self.hold(request, seq),
            WcCommand::Shutdown => {}
        }
    }

    // ----- Android's lifetime (2026-12-11 A7-2, spec/15 §12.1) -------------------------------

    /// [`WcCommand::Lifetime`]: back in front, the next tick connects at once (the backoff of a
    /// refused project id stays); a lock starts the [`LOCK_FLUSH_MS`] window for the answers it
    /// made (they came on this channel before the command), drops every hold and every answer
    /// still waiting to be sent; [`Self::keep_lifetime`] closes what may no longer stay open.
    ///
    /// 2026-12-11 A7-2 review (spec/15 §18 121 (2), (4)): back in front, a connection that kept
    /// running away from the front (a held answer, [`AWAY_GRACE_MS`], a lock's 2 s) and left an
    /// `irn_subscription` unacknowledged is replaced at once — the relay gives a message again
    /// only to a new subscription, and on the same connection the request would wait unseen
    /// until some later reconnect and could expire; the background starts [`AWAY_GRACE_MS`].
    fn set_lifetime(&mut self, lifetime: Lifetime) {
        let before = self.lifetime.replace(lifetime);
        let now = self.now_ms();
        match lifetime {
            Lifetime::Front => {
                self.lock_flush_until = None;
                self.away_until = None;
                if before != Some(Lifetime::Front)
                    && !matches!(self.status, RelayStatus::Unauthorized(_))
                {
                    self.next_attempt_ms = 0;
                    self.backoff_ms = BACKOFF_MIN_MS;
                }
                if self.unacked_on.take() == Some(self.generation)
                    && let Some(link) = self.link.take()
                {
                    self.generation = self.generation.wrapping_add(1);
                    self.subscribed.clear();
                    self.idle_since_ms = None;
                    link.abort();
                    logging::info("walletconnect", "relay.renewed", &[]);
                }
            }
            Lifetime::Away => {
                if before != Some(Lifetime::Away) {
                    self.away_until = Some(now.saturating_add(AWAY_GRACE_MS));
                }
            }
            Lifetime::Locked => {
                self.away_until = None;
                if before != Some(Lifetime::Locked) {
                    self.lock_flush_until = Some(now.saturating_add(LOCK_FLUSH_MS));
                }
                self.held.clear();
                let before = self.queued.len();
                self.queued.retain(|publish| !is_answer(publish.tag));
                if self.queued.len() != before {
                    logging::info(
                        "walletconnect",
                        "answers.dropped",
                        &[(
                            "n",
                            Field::Num(u64::try_from(before - self.queued.len()).unwrap_or(0)),
                        )],
                    );
                }
            }
        }
        logging::info(
            "walletconnect",
            "lifetime",
            &[(
                "now",
                Field::Word(match lifetime {
                    Lifetime::Front => "front",
                    Lifetime::Away => "away",
                    Lifetime::Locked => "locked",
                }),
            )],
        );
    }

    /// [`WcCommand::Hold`]: only an Android worker that is not locked holds, and only a request
    /// of its own still waiting for its answer; [`WcEvent::Sending`] says the outcome either way
    /// (the wallet already started the service when it sent the hold).
    fn hold(&mut self, request: [u8; 16], seq: u64) {
        self.hold_seq = seq;
        if matches!(self.lifetime, Some(Lifetime::Front | Lifetime::Away))
            && matches!(self.waiting.get(&request), Some(Waiting::Request { .. }))
            && (self.held.len() < MAX_HELD || self.held.contains_key(&request))
        {
            let until = self.now_ms().saturating_add(HOLD_MS);
            self.held.insert(request, until);
        }
        self.sending = !self.held.is_empty();
        self.sink.push(WcEvent::Sending {
            on: self.sending,
            seq: self.hold_seq,
        });
    }

    /// Whether the worker may open a connection and take new requests: never told (Windows) or in
    /// front (Android).
    const fn may_connect(&self) -> bool {
        matches!(self.lifetime, None | Some(Lifetime::Front))
    }

    /// Whether the [`LOCK_FLUSH_MS`] window of an Android lock is still open.
    fn lock_flushing(&self) -> bool {
        let now = self.now_ms();
        self.lock_flush_until.is_some_and(|until| now < until)
    }

    /// Android's rule after every input and tick: holds past [`HOLD_MS`] end; in the background
    /// the connection stays only while an answer is held or, for [`AWAY_GRACE_MS`] after going
    /// there, one is still awaited (2026-12-11 A7-2 review), locked only while the lock's answers
    /// may still go and one is still awaited; then it is closed (its reader's end is no failure).
    /// [`WcEvent::Sending`] when the holds changed.
    fn keep_lifetime(&mut self) {
        let Some(lifetime) = self.lifetime else {
            return;
        };
        let now = self.now_ms();
        self.held.retain(|_, until| *until > now);
        let away_grace = self.away_until.is_some_and(|until| now < until);
        let keep = match lifetime {
            Lifetime::Front => true,
            Lifetime::Away => !self.held.is_empty() || (away_grace && !self.waiting.is_empty()),
            Lifetime::Locked => self.lock_flushing() && !self.waiting.is_empty(),
        };
        if !keep && let Some(link) = self.link.take() {
            self.generation = self.generation.wrapping_add(1);
            self.subscribed.clear();
            self.idle_since_ms = None;
            link.abort();
            logging::info("walletconnect", "relay.paused", &[]);
        }
        let sending = !self.held.is_empty();
        if sending != self.sending {
            self.sending = sending;
            self.sink.push(WcEvent::Sending {
                on: sending,
                seq: self.hold_seq,
            });
        }
    }

    /// Android (2026-12-11 A7-2 review, spec/15 §12.1, §18 121 (2)): a session request waits in
    /// the relay's mailbox for at most [`MAILBOX_TTL_S`] after the relay's `publishedAt`, whatever
    /// TTL the dApp published it with (the relay takes up to 30 days) and whether or not it sent
    /// `expiryTimestamp`. An older one is answered 8000 with no window; a newer one's expiry is
    /// cut to that bound, so its window's deadline is too. A `publishedAt` missing or later than
    /// now counts as now (the bound then is the receipt's 300 s). A clock more than 300 s ahead
    /// of the relay's refuses every mailbox request — as a dApp's `expiryTimestamp` already does.
    fn mailbox_bound(&self, outs: Vec<Out>, published_s: Option<u64>, now_s: u64) -> Vec<Out> {
        let bound = published_s
            .map_or(now_s, |published| published.min(now_s))
            .saturating_add(MAILBOX_TTL_S);
        let mut kept = Vec::with_capacity(outs.len());
        for out in outs {
            match out {
                Out::Request(request) if bound <= now_s => {
                    logging::info("walletconnect", "request.stale", &[]);
                    kept.extend(self.engine.respond(
                        &request.topic,
                        request.id,
                        Err((8_000, "Session request expired".to_owned())),
                    ));
                }
                Out::Request(mut request) => {
                    request.expiry = Some(request.expiry.map_or(bound, |e| e.min(bound)));
                    kept.push(Out::Request(request));
                }
                other => kept.push(other),
            }
        }
        kept
    }

    /// Registers session `topic`'s synthetic origin as a document of the bridge connection.
    fn attach(&self, topic: [u8; 32]) {
        if let Some(origin) = session_origin(&topic) {
            self.core
                .attach_virtual_document(self.conn, SESSION_ID, Id32(topic), &origin);
        }
    }

    /// Each session (or only `only`) follows its dispatcher grant while unlocked (spec/13 §5.3):
    /// no grant → the session ends (`wc_sessionDelete`); other accounts → `wc_sessionUpdate` +
    /// `accountsChanged`. Locked (grants not loaded): nothing — the session waits for the unlock.
    fn sync_grants(&mut self, only: Option<[u8; 32]>) {
        let Some(grants) = self.core.grants_if_unlocked() else {
            return;
        };
        let now = self.now_s();
        let sessions: Vec<([u8; 32], Vec<Address>, Option<u64>)> = self
            .engine
            .sessions()
            .iter()
            .filter(|s| only.is_none_or(|topic| topic == s.topic))
            .map(|s| (s.topic, s.accounts.clone(), s.chains.first().copied()))
            .collect();
        for (topic, accounts, first_chain) in sessions {
            let Some(origin) = session_origin(&topic) else {
                continue;
            };
            match grants.iter().find(|grant| grant.origin == origin) {
                None => {
                    logging::info("walletconnect", "session.grant_gone", &[]);
                    let outs = self.engine.disconnect(&topic, now);
                    self.apply(outs);
                }
                Some(grant) if grant.accounts != accounts => {
                    let outs = self
                        .engine
                        .update(&topic, Some(grant.accounts.clone()), None, now);
                    self.apply(outs);
                    if let Some(chain) = first_chain {
                        let outs =
                            self.engine
                                .emit(&topic, "accountsChanged", chain, self.now_ms());
                        self.apply(outs);
                    }
                }
                Some(_) => {}
            }
        }
    }

    /// Drops every piece of wallet state (sessions, proposals, pairings, waiting answers, the
    /// relay key and connection); the next [`WcCommand::Load`] starts afresh.
    fn forget_wallet(&mut self) {
        if let Some(link) = self.link.take() {
            link.abort();
        }
        self.generation = self.generation.wrapping_add(1);
        self.engine = Engine::new();
        self.refresh_chains();
        self.subscribed.clear();
        self.calls.clear();
        self.queued.clear();
        self.waiting.clear();
        self.cooldowns.clear();
        self.held.clear();
        self.locked_refusals = 0;
        self.client_seed = None;
        self.loaded = false;
        self.next_attempt_ms = 0;
        self.backoff_ms = BACKOFF_MIN_MS;
        logging::info("walletconnect", "state.replaced", &[]);
    }

    /// Pairs with the link of a [`WcCommand::Pair`] (a wiped string since S4 F15).
    /// 2026-11-21 (S4 F17, spec/13 §6, spec/15 §18 item 17): `parse_pairing_uri`'s copies of
    /// it (the percent-decoded query keys and values, the `symKey` hex included, and the
    /// whole-link decode of a `wc%3A` link) are wiped on drop too; before, plain `String`s.
    fn pair(&mut self, text: &str) {
        let uri = match yw_core::walletconnect::parse_pairing_uri(text) {
            Ok(uri) => uri,
            Err(error) => {
                self.sink.push(WcEvent::Notice(WcNotice::Uri(error)));
                return;
            }
        };
        if self.project_id.is_none() {
            self.sink.push(WcEvent::Notice(WcNotice::NoProject));
            return;
        }
        if !self.loaded || self.client_seed.is_none() {
            self.sink.push(WcEvent::Notice(WcNotice::Locked));
            return;
        }
        let now = self.now_s();
        if uri.expired(now) {
            self.sink.push(WcEvent::Notice(WcNotice::Expired));
            return;
        }
        let outs = self.engine.pair(&uri, now);
        self.apply(outs);
        self.sink.push(WcEvent::Notice(WcNotice::Waiting));
    }

    // ----- relay connection ------------------------------------------------------------

    /// 2026-12-11 (A7-2, spec/15 §12.1): and, on Android, only in front and unlocked
    /// ([`Self::may_connect`]); Windows unchanged.
    fn wants_connection(&self) -> bool {
        self.may_connect()
            && self.project_id.is_some()
            && self.client_seed.is_some()
            && !self.engine.topics().is_empty()
    }

    /// Periodic work: session expiry, (re)connect with backoff, idle close. 2026-12-11 (A7-2,
    /// spec/15 §12.1): on Android away from the front the connection is [`Self::keep_lifetime`]'s
    /// (no idle close of its own then); Windows unchanged.
    pub fn tick(&mut self) {
        let now_s = self.now_s();
        let outs = self.engine.tick(now_s);
        self.apply(outs);
        let now = self.now_ms();
        if self.wants_connection() {
            self.idle_since_ms = None;
            if self.link.is_none() && now >= self.next_attempt_ms {
                self.connect(now);
            }
        } else if self.link.is_some() && self.may_connect() {
            let since = *self.idle_since_ms.get_or_insert(now);
            if now.saturating_sub(since) >= IDLE_CLOSE_MS {
                if let Some(link) = self.link.take() {
                    link.abort();
                }
                self.subscribed.clear();
                self.idle_since_ms = None;
            }
        }
        if self.link.is_none() && self.project_id.is_some() && !self.wants_connection() {
            self.set_status(RelayStatus::Idle);
        }
        self.keep_lifetime();
    }

    fn relay_url(&self) -> Option<Zeroizing<String>> {
        let project = self.project_id.as_ref()?;
        let seed = self.client_seed.as_ref()?;
        // 2026-12-13 (A7-13): a checked draw (before, the raw `fill_random`).
        let sub = yw_core::entropy::random_bytes::<32>().ok()?;
        let jwt = yw_core::walletconnect::relay_auth_jwt(
            seed,
            &hex(&sub),
            yw_core::walletconnect::RELAY_URL,
            self.now_s(),
            JWT_TTL_S,
        )?;
        Some(Zeroizing::new(format!(
            "https://relay.walletconnect.org/?auth={}&projectId={}&ua={}",
            jwt.as_str(),
            project.as_str(),
            percent_encode(&relay_ua(self.ua_platform))
        )))
    }

    fn connect(&mut self, now: u64) {
        let Some(url) = self.relay_url() else {
            return;
        };
        self.set_status(RelayStatus::Connecting);
        match self.connector.connect(&url) {
            Ok(link) => {
                self.generation = self.generation.wrapping_add(1);
                let generation = self.generation;
                let reader = Arc::clone(&link);
                let tx = self.tx.clone();
                let spawned = std::thread::Builder::new()
                    .name("yw-wc-read".to_owned())
                    .spawn(move || {
                        while let Some(text) = reader.receive() {
                            if tx.send(Input::Relay(generation, text)).is_err() {
                                return;
                            }
                        }
                        let _ = tx.send(Input::Closed(generation));
                    });
                if spawned.is_err() {
                    link.abort();
                    self.next_attempt_ms = now.saturating_add(self.backoff_ms);
                    return;
                }
                self.link = Some(link);
                self.backoff_ms = BACKOFF_MIN_MS;
                self.subscribed.clear();
                logging::info("walletconnect", "relay.connected", &[]);
                self.set_status(RelayStatus::Connected);
                for topic in self.engine.topics() {
                    self.subscribe(topic);
                }
                for publish in core::mem::take(&mut self.queued) {
                    self.send_publish(&publish);
                }
            }
            Err(ConnectError::Unauthorized(code)) => {
                logging::warn(
                    "walletconnect",
                    "relay.unauthorized",
                    &[("code", Field::Num(u64::from(code)))],
                );
                self.next_attempt_ms = now.saturating_add(AUTH_RETRY_MS);
                self.set_status(RelayStatus::Unauthorized(code));
            }
            Err(ConnectError::Network) => {
                logging::info("walletconnect", "relay.failed", &[]);
                self.next_attempt_ms = now.saturating_add(self.backoff_ms);
                self.backoff_ms = (self.backoff_ms * 2).min(BACKOFF_MAX_MS);
                self.set_status(RelayStatus::Offline);
            }
        }
    }

    fn closed(&mut self) {
        self.link = None;
        self.subscribed.clear();
        let now = self.now_ms();
        self.next_attempt_ms = now.saturating_add(self.backoff_ms);
        self.backoff_ms = (self.backoff_ms * 2).min(BACKOFF_MAX_MS);
        logging::info("walletconnect", "relay.closed", &[]);
        self.set_status(RelayStatus::Offline);
    }

    /// The id of a relay call of ours (2026-12-13 A7-14, codex-rng F-04): one after the last,
    /// starting at the SDK's time-shaped id, back to 1 past 2^53 − 1 (JSON's exact integers),
    /// and never the id of a call still waiting for its answer. Before, each id was the time
    /// shape plus a counter, its random digits silently `000` when the random source failed,
    /// and a repeat overwrote the waiting call.
    fn next_id(&mut self) -> Option<u64> {
        let id = next_relay_id(self.relay_id, self.now_ms(), &self.calls)?;
        self.relay_id = id;
        Some(id)
    }

    fn send_rpc(&mut self, method: &str, params: Value, call: RelayCall) -> bool {
        let Some(link) = self.link.clone() else {
            return false;
        };
        let Some(id) = self.next_id() else {
            return false;
        };
        let text = yw_json::to_vec(&json_object(vec![
            ("id", json_u64(id)),
            ("jsonrpc", json_str("2.0")),
            ("method", json_str(method)),
            ("params", params),
        ]));
        let Ok(text) = String::from_utf8(text) else {
            return false;
        };
        self.calls.insert(id, call);
        if self.calls.len() > 1_024 {
            self.calls.clear();
        }
        link.send(&text)
    }

    fn subscribe(&mut self, topic: [u8; 32]) {
        if self.subscribed.contains_key(&topic) {
            return;
        }
        let params = json_object(vec![("topic", json_str(&hex(&topic)))]);
        let _ = self.send_rpc("irn_subscribe", params, RelayCall::Subscribe(topic));
    }

    fn unsubscribe(&mut self, topic: [u8; 32]) {
        if let Some(id) = self.subscribed.remove(&topic) {
            let params = json_object(vec![
                ("topic", json_str(&hex(&topic))),
                ("id", json_str(&id)),
            ]);
            let _ = self.send_rpc("irn_unsubscribe", params, RelayCall::Other);
        }
    }

    /// 2026-12-11 (A7-2, spec/15 §12.1): an Android lock sends an answer only inside its
    /// [`LOCK_FLUSH_MS`] window and never keeps one for later (a dApp sees its request expire);
    /// Windows unchanged.
    fn send_publish(&mut self, publish: &Publish) {
        let locked = self.lifetime == Some(Lifetime::Locked) && is_answer(publish.tag);
        if locked && !self.lock_flushing() {
            logging::info("walletconnect", "answer.dropped", &[]);
            return;
        }
        let params = json_object(vec![
            ("topic", json_str(&hex(&publish.topic))),
            ("message", json_str(&publish.message)),
            ("ttl", json_u64(u64::from(publish.ttl))),
            ("tag", json_u64(u64::from(publish.tag))),
        ]);
        if self.send_rpc("irn_publish", params, RelayCall::Other) {
            if publish.tag == SETTLE_TAG {
                // The settle is on its way (not just queued while offline): the wait for the
                // dApp's confirmation starts now.
                let now = self.now_s();
                self.engine.settle_reachable(&publish.topic, now);
            }
        } else if locked {
            logging::info("walletconnect", "answer.dropped", &[]);
        } else if self.queued.len() < MAX_QUEUED {
            self.queued.push(publish.clone());
        }
    }

    fn relay(&mut self, text: &str) {
        let Ok(value) = yw_json::parse(text.as_bytes(), &RELAY_LIMITS) else {
            return;
        };
        let Some(object) = value.as_object() else {
            return;
        };
        let method = object.get("method").and_then(Value::as_str);
        if method == Some("irn_subscription") {
            // 2026-12-11 (A7-2, spec/15 §12.1): on Android away from the front (the one held
            // answer going out, or the lock's 4100s) nothing new is taken — not acknowledged
            // either, so the relay keeps it in the mailbox for the next connection. (2026-12-11
            // A7-2 review: and this connection is replaced back in front, `unacked_on`, since the
            // relay gives it again only to a new subscription.)
            if !self.may_connect() {
                self.unacked_on = Some(self.generation);
                return;
            }
            if let (Some(id), Some(link)) = (object.get("id"), self.link.clone()) {
                let ack = yw_json::to_vec(&json_object(vec![
                    ("id", id.clone()),
                    ("jsonrpc", json_str("2.0")),
                    ("result", Value::Bool(true)),
                ]));
                if let Ok(ack) = String::from_utf8(ack) {
                    let _ = link.send(&ack);
                }
            }
            let data = object
                .get("params")
                .and_then(Value::as_object)
                .and_then(|p| p.get("data"))
                .and_then(Value::as_object);
            let topic = data
                .and_then(|d| d.get("topic"))
                .and_then(Value::as_str)
                .and_then(|t| yw_core::hex::decode_array::<32>(t).ok());
            let message = data.and_then(|d| d.get("message")).and_then(Value::as_str);
            let attestation = data
                .and_then(|d| d.get("attestation"))
                .and_then(Value::as_str);
            if let (Some(topic), Some(message)) = (topic, message) {
                let now = self.now_s();
                let mut outs = self.engine.on_message(&topic, message, attestation, now);
                if self.lifetime.is_some() {
                    let published_s = data
                        .and_then(|d| d.get("publishedAt"))
                        .and_then(Value::as_number)
                        .and_then(yw_json::Number::as_u64)
                        .map(|ms| ms / 1_000);
                    outs = self.mailbox_bound(outs, published_s, now);
                }
                self.apply(outs);
            }
            return;
        }
        // A response to one of our calls.
        let Some(id) = object
            .get("id")
            .and_then(Value::as_number)
            .and_then(yw_json::Number::as_u64)
        else {
            return;
        };
        match (self.calls.remove(&id), object.get("result")) {
            (Some(RelayCall::Subscribe(topic)), Some(result)) => {
                let subscription = result.as_str().unwrap_or("").to_owned();
                self.subscribed.insert(topic, subscription);
                // A restored session the dApp had not confirmed can hear it from now on.
                let now = self.now_s();
                self.engine.settle_reachable(&topic, now);
            }
            (Some(_), None) => {
                logging::info("walletconnect", "relay.rpc_error", &[]);
            }
            _ => {}
        }
    }

    // ----- engine outputs --------------------------------------------------------------

    fn apply(&mut self, outs: Vec<Out>) {
        for out in outs {
            match out {
                Out::Subscribe(topic) => self.subscribe(topic),
                Out::Unsubscribe(topic) => self.unsubscribe(topic),
                Out::Publish(publish) => self.send_publish(&publish),
                Out::Proposal(view, input) => self.proposal(*view, &input),
                Out::Request(request) => self.request(&request),
                Out::SessionsChanged => self.push_sessions(),
                Out::Ended(topic) => {
                    if let Some(origin) = session_origin(&topic) {
                        self.sink.push(WcEvent::Ended(origin));
                    }
                }
                Out::Notice(notice) => {
                    let wallet = self.core.wallet();
                    let ids: &[u64] = match &notice {
                        Notice::MissingChains { chains, .. } | Notice::NoChains(chains) => chains,
                        _ => &[],
                    };
                    let labels = ids
                        .iter()
                        .filter_map(|id| {
                            wallet
                                .chains
                                .iter()
                                .find(|entry| entry.info.chain_id == *id)
                                .map(|entry| (*id, format!("{} (eip155:{id})", entry.info.name)))
                        })
                        .collect();
                    self.sink
                        .push(WcEvent::Notice(WcNotice::Engine(notice, labels)));
                }
            }
        }
    }

    fn push_sessions(&self) {
        let views = self
            .engine
            .sessions()
            .iter()
            .filter_map(|session| {
                Some(SessionView {
                    topic: session.topic,
                    origin: session_origin(&session.topic)?,
                    peer: session.peer.clone(),
                    verify: session.verify,
                    accounts: session.accounts.clone(),
                    chains: session.chains.clone(),
                    expiry: session.expiry,
                    created: session.created,
                    acknowledged: session.acknowledged,
                })
            })
            .collect();
        let store = WcStore {
            client_seed: self.client_seed.clone(),
            sessions: self.engine.sessions().to_vec(),
        };
        self.sink.push(WcEvent::Sessions(views, Box::new(store)));
    }

    fn proposal(&mut self, mut view: ProposalView, input: &super::engine::VerifyInput) {
        let now = self.now_s();
        let p256 = self.p256;
        let status = self.http.as_ref().map_or(VerifyStatus::Unknown, |http| {
            super::verify::resolve(
                &**http,
                p256,
                &mut self.verify_key,
                input,
                &view.peer.url,
                now,
            )
        });
        self.engine.set_verify(&view.session_topic, status);
        view.verify = status;
        let Some(origin) = session_origin(&view.session_topic) else {
            return;
        };
        logging::info(
            "walletconnect",
            "proposal",
            &[("verify", Field::Word(status.as_str()))],
        );
        self.sink.push(WcEvent::Proposal(Box::new(view.clone())));
        let deadline = view.expiry.saturating_mul(1_000).min(
            self.core
                .clock()
                .now_unix_ms()
                .saturating_add(INTERACTIVE_DEADLINE_MS),
        );
        // The session origin starts on the first offered chain.
        let Some(first) = view.chains.first().copied() else {
            return;
        };
        self.submit(
            origin.clone(),
            view.session_topic,
            (Method::RequestAccounts, Value::Array(Vec::new()), first),
            deadline,
            Waiting::Connect {
                proposal: view.session_topic,
                origin,
            },
        );
    }

    /// Hands `(method, params, chain)` to the dispatcher as a request of `origin` running on
    /// `chain` (refused 4901 when that chain is not registered or is blocked by then).
    fn submit(
        &mut self,
        origin: BrowserOrigin,
        activation: [u8; 32],
        (method, params, chain_id): (Method, Value, u64),
        deadline_unix_ms: u64,
        waiting: Waiting,
    ) {
        self.counter = self.counter.wrapping_add(1);
        let mut request_id = [0_u8; 16];
        request_id[8..].copy_from_slice(&self.counter.to_be_bytes());
        request_id[0] = 0x57;
        let correlation = Correlation {
            session_id: SESSION_ID,
            sequence: self.counter,
            activation_nonce: Id32(activation),
            request_id: Id16(request_id),
        };
        self.waiting.insert(request_id, waiting);
        let envelope = RequestEnvelope {
            correlation,
            deadline_unix_ms,
            profile_install_id: Id32([0; 32]),
            method: method.as_str().to_owned(),
            params,
            route: method.route(),
            context: BrowserContext {
                tab_id: 0,
                document_id: "walletconnect".to_owned(),
                origin,
                channel_nonce: Id32(activation),
                compat_mode: None,
            },
        };
        self.core.submit(self.conn, &envelope, chain_id);
    }

    fn cool_down(&mut self, topic: [u8; 32]) {
        let now = self.now_ms();
        self.cooldowns.retain(|_, until| *until > now);
        if self.cooldowns.len() < super::engine::MAX_SESSIONS * 2 {
            self.cooldowns
                .insert(topic, now.saturating_add(REQUEST_COOLDOWN_MS));
        }
    }

    fn cooling(&self, topic: &[u8; 32]) -> bool {
        let now = self.now_ms();
        self.cooldowns.get(topic).is_some_and(|until| *until > now)
    }

    fn answer(&mut self, topic: &[u8; 32], id: u64, result: Result<Value, (i64, String)>) {
        let outs = self.engine.respond(topic, id, result);
        self.apply(outs);
    }

    fn request(&mut self, request: &SessionRequest) {
        let Some(session) = self.engine.session(&request.topic).cloned() else {
            return;
        };
        let Some(origin) = session_origin(&request.topic) else {
            return;
        };
        let unsupported = || (4_200_i64, "Unsupported method.".to_owned());
        match request.method.as_str() {
            "eth_accounts" => {
                // The grant's accounts, like the extension's `eth_accounts`: none while locked
                // (spec/05 §4.4) or once the grant is gone; an account hidden or removed a moment
                // ago is never answered from the session's older list.
                let accounts: Vec<[u8; 20]> = self
                    .core
                    .grants_if_unlocked()
                    .and_then(|grants| grants.into_iter().find(|grant| grant.origin == origin))
                    .map(|grant| grant.accounts.iter().map(|a| *a.as_bytes()).collect())
                    .unwrap_or_default();
                let accounts = crate::browser::envelope::accounts_value(&accounts);
                self.answer(&request.topic, request.id, Ok(accounts));
            }
            "personal_sign" | "eth_signTypedData_v4" | "eth_sendTransaction"
                if self.cooling(&request.topic) =>
            {
                // Rejected or expired a moment ago: no new window yet (spec/13 §7.3).
                let error = ProviderError::UserRejected;
                self.answer(
                    &request.topic,
                    request.id,
                    Err((error.code(), error.message().to_owned())),
                );
            }
            "eth_chainId" => self.answer(
                &request.topic,
                request.id,
                Ok(json_str(&chain_id_hex(request.chain_id))),
            ),
            "wallet_switchEthereumChain" => self.switch_chain(&session, request),
            "personal_sign" | "eth_signTypedData_v4" | "eth_sendTransaction" => {
                let Some(method) = Method::parse(&request.method) else {
                    self.answer(&request.topic, request.id, Err(unsupported()));
                    return;
                };
                // The dApp's own deadline when it sent one (it gives up then: an approval shown
                // later could be answered after the dApp already asked again), at most 10 min.
                let now = self.core.clock().now_unix_ms();
                let longest = now.saturating_add(INTERACTIVE_DEADLINE_MS);
                let deadline = request
                    .expiry
                    .map_or(longest, |expiry| expiry.saturating_mul(1_000).min(longest));
                // Runs on the request's chain or not at all (the dispatcher moves the origin to
                // it under its lock, or refuses 4901).
                self.submit(
                    origin,
                    request.topic,
                    (method, request.params.clone(), request.chain_id),
                    deadline,
                    Waiting::Request {
                        topic: request.topic,
                        id: request.id,
                    },
                );
            }
            _ => self.answer(&request.topic, request.id, Err(unsupported())),
        }
    }

    fn switch_chain(&mut self, session: &Session, request: &SessionRequest) {
        let target = request
            .params
            .as_array()
            .and_then(|p| p.first())
            .and_then(Value::as_object)
            .and_then(|o| o.get("chainId"))
            .and_then(Value::as_str)
            .and_then(|text| text.strip_prefix("0x"))
            .and_then(|digits| u64::from_str_radix(digits, 16).ok());
        let Some(target) = target else {
            let error = ProviderError::InvalidParams;
            self.answer(
                &request.topic,
                request.id,
                Err((error.code(), error.message().to_owned())),
            );
            return;
        };
        let wallet = self.core.wallet();
        let refusal = if !wallet.registered(target) {
            Some(ProviderError::UnrecognizedChain)
        } else if wallet.blocked.contains(&target) {
            Some(ProviderError::ChainUnavailable)
        } else {
            None
        };
        if let Some(error) = refusal {
            self.answer(
                &request.topic,
                request.id,
                Err((error.code(), error.message().to_owned())),
            );
            return;
        }
        let now = self.now_s();
        if !session.chains.contains(&target) {
            let outs = self.engine.update(&request.topic, None, Some(target), now);
            self.apply(outs);
            // 2026-12-13 (A7-14, codex-rng F-03): the update could not be built, so the
            // session did not take the chain: no switch.
            if !self
                .engine
                .session(&request.topic)
                .is_some_and(|s| s.chains.contains(&target))
            {
                let error = ProviderError::Internal;
                self.answer(
                    &request.topic,
                    request.id,
                    Err((error.code(), error.message().to_owned())),
                );
                return;
            }
        }
        if let Some(origin) = session_origin(&request.topic) {
            self.core.set_origin_chain(&origin, target);
        }
        self.answer(&request.topic, request.id, Ok(Value::Null));
        let outs = self
            .engine
            .emit(&request.topic, "chainChanged", target, self.now_ms());
        self.apply(outs);
    }

    // ----- dispatcher answers and events -----------------------------------------------

    fn dispatcher(&mut self, outbound: Outbound) {
        match outbound {
            Outbound::Response { correlation, body } => {
                let Some(waiting) = self.waiting.remove(&correlation.request_id.0) else {
                    return;
                };
                match waiting {
                    Waiting::Connect { proposal, origin } => {
                        self.connect_answer(proposal, &origin, &body);
                    }
                    Waiting::Request { topic, id } => {
                        // 2026-12-11 (A7-2, spec/15 §12.1): a held answer is made now; the
                        // background connection closes after it ([`Self::keep_lifetime`]).
                        self.held.remove(&correlation.request_id.0);
                        // Ended without an answer (the dApp's own short deadline included):
                        // the session's next requests wait (spec/13 §5.2).
                        if matches!(
                            body,
                            Err(ProviderError::UserRejected
                                | ProviderError::Expired
                                | ProviderError::TimedOut)
                        ) {
                            self.cool_down(topic);
                        }
                        self.refused_while_locked(&body);
                        let result = body.map_err(|e| (e.code(), e.message().to_owned()));
                        self.answer(&topic, id, result);
                    }
                }
            }
            Outbound::Event {
                activation_nonce,
                event,
                ..
            } => self.dispatcher_event(activation_nonce.0, &event),
        }
    }

    /// Whether an error answer came while the wallet is locked (or starting). A 4100 then was
    /// given without any window (none opens for a remote dApp): counted, and reported at the
    /// next unlock.
    fn refused_while_locked(&mut self, body: &Result<Value, ProviderError>) -> bool {
        let Err(error) = body else {
            return false;
        };
        let locked = matches!(
            self.core.wallet().vault,
            VaultView::Locked | VaultView::Starting
        );
        if locked && matches!(error, ProviderError::Unauthorized) {
            self.locked_refusals = self.locked_refusals.saturating_add(1);
        }
        locked
    }

    fn connect_answer(
        &mut self,
        proposal: [u8; 32],
        origin: &BrowserOrigin,
        body: &Result<Value, ProviderError>,
    ) {
        let now = self.now_s();
        // Refused at once while locked, or the shown window closed by the lock.
        let locked = self.refused_while_locked(body);
        let accounts: Option<Vec<Address>> = body.as_ref().ok().and_then(|value| {
            value
                .as_array()?
                .iter()
                .map(|item| parse_address(item.as_str()?).ok())
                .collect()
        });
        // The window answered for exactly this proposal's session origin: anything else never
        // approves (the grant it may have stored goes).
        let accounts = accounts
            .filter(|list| !list.is_empty() && super::topic_of_origin(origin) == Some(proposal));
        let (outs, end) = if let Some(accounts) = accounts {
            let mut outs = self.engine.approve(&proposal, accounts, now);
            let not_sent = Out::Notice(Notice::NotSent);
            if self.engine.session(&proposal).is_some() {
                self.attach(proposal);
                (outs, ProposalEnd::Connected)
            } else if outs.contains(&not_sent) {
                // 2026-12-13 (A7-14, codex-rng F-03): its messages could not be built, so nothing
                // connected; the panel says so (once, not also as a notice), and the grant the
                // window stored goes.
                outs.retain(|out| *out != not_sent);
                self.core.remove_grant(origin);
                self.sink.push(WcEvent::Ended(origin.clone()));
                (outs, ProposalEnd::NotSent)
            } else {
                // The proposal expired meanwhile (or no session fits): the grant the window
                // stored goes again.
                self.core.remove_grant(origin);
                self.sink.push(WcEvent::Ended(origin.clone()));
                (outs, ProposalEnd::TooLate)
            }
        } else {
            if body.is_ok() {
                // Accounts for another origin (never expected): undo the stored grant.
                self.core.remove_grant(origin);
            }
            let end = match body {
                Err(_) if locked => ProposalEnd::Locked,
                Err(error) => ProposalEnd::Refused(error.clone()),
                Ok(_) => ProposalEnd::Refused(ProviderError::Internal),
            };
            (self.engine.reject(&proposal, 5_000, "User rejected."), end)
        };
        self.apply(outs);
        self.sink.push(WcEvent::ProposalDone(proposal, end));
    }

    fn dispatcher_event(&mut self, topic: [u8; 32], event: &BrowserEvent) {
        let Some(chains) = self.engine.session(&topic).map(|s| s.chains.clone()) else {
            return;
        };
        match event {
            // The session follows its grant as it is now (read with the vault state under one
            // dispatcher lock): lock empties every grant but keeps the session (requests wait
            // for the unlock); unlocked without the grant, the user disconnected the site; other
            // accounts, one was hidden or removed.
            BrowserEvent::AccountsChanged(_) => self.sync_grants(Some(topic)),
            BrowserEvent::ChainChanged(chain) if chains.contains(chain) => {
                let outs = self
                    .engine
                    .emit(&topic, "chainChanged", *chain, self.now_ms());
                self.apply(outs);
            }
            _ => {}
        }
    }

    /// Refreshes the chains the engine offers (registered and not blocked; called before every
    /// input and tick by the run loop) and, while unlocked, drops chains no longer registered
    /// from the sessions (`wc_sessionUpdate`, or the session ends without a chain left).
    pub fn refresh_chains(&mut self) {
        let wallet = self.core.wallet();
        self.engine.supported_chains = wallet
            .chains
            .iter()
            .map(|entry| entry.info.chain_id)
            .filter(|id| !wallet.blocked.contains(id))
            .collect();
        if wallet.vault == VaultView::Unlocked && !wallet.chains.is_empty() {
            let registered: Vec<u64> = wallet.chains.iter().map(|e| e.info.chain_id).collect();
            let outs = self.engine.prune_chains(&registered, self.now_s());
            self.apply(outs);
        }
    }
}

/// A running worker: its input sender and thread.
#[derive(Debug)]
pub struct WcHandle {
    /// Inputs.
    pub tx: Sender<Input>,
    /// Thread.
    pub thread: Option<std::thread::JoinHandle<()>>,
}

impl WcHandle {
    /// Sends a command (`false` when the worker is gone).
    #[must_use]
    pub fn send(&self, command: WcCommand) -> bool {
        self.tx.send(Input::Command(command)).is_ok()
    }
}

/// Starts the worker thread (`p256`, `ua_platform`: see [`Worker::new`]).
#[must_use]
pub fn start(
    core: Arc<BrowserCore>,
    sink: Arc<dyn WcSink>,
    connector: Box<dyn RelayConnector>,
    http: Option<Box<dyn VerifyHttp + Send>>,
    p256: P256Verify,
    ua_platform: &'static str,
) -> Option<WcHandle> {
    let (worker, tx, rx) = Worker::new(core, sink, connector, http, p256, ua_platform);
    let thread = std::thread::Builder::new()
        .name("yw-walletconnect".to_owned())
        .spawn(move || worker.run(&rx))
        .ok()?;
    Some(WcHandle {
        tx,
        thread: Some(thread),
    })
}
