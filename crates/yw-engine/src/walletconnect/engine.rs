//! The `WalletConnect` Sign v2 wallet engine (spec/13 §3–§5): pairings, proposals, sessions and
//! the client-to-client JSON-RPC of `clients/sign/rpc-methods.md` over typed envelopes. Pure: no
//! I/O, no clock (callers pass Unix seconds); the only OS call is the CSPRNG for keys, nonces and
//! ids. The worker (`walletconnect::worker`; in yw-app until S2 E3) moves
//! [`Out::Publish`]/[`Out::Subscribe`] to the relay and the other outputs to the dispatcher and
//! the UI.
//!
//! Tags and TTLs (`ENGINE_RPC_OPTS` of the reference sign-client): propose response 1101 /
//! reject 1120 (300 s), settle 1102 (300 s), update 1104 and extend 1106 (86,400 s), request
//! response 1109 (300 s; 900 s used by the SDK), event 1110 (300 s), delete 1112 (86,400 s),
//! ping response 1115 (30 s), pairing ping response 1003 and delete response 1001.

use std::collections::VecDeque;

use yw_core::evm::address::Address;
use yw_core::secret::Zeroizing;
use yw_core::walletconnect::{
    Envelope, X25519Secret, derive_sym_key, open_envelope, seal_envelope, topic_of,
};
use yw_json::{Limits, Value};

use super::{Metadata, VerifyStatus, chain_caip2, parse_caip2};
use crate::text::{json_object, json_str, json_u64};

/// Session lifetime (`SESSION_EXPIRY` = 7 days).
pub const SESSION_TTL_S: u64 = 7 * 86_400;
/// A session is extended when less than this is left and the dApp is active.
pub const EXTEND_WHEN_LEFT_S: u64 = 2 * 86_400;
/// Proposals the engine keeps (oldest dropped).
pub const MAX_PROPOSALS: usize = 8;
/// Sessions (the connected-sites bound is shared with browser grants).
pub const MAX_SESSIONS: usize = 64;
/// Methods the wallet serves (spec/13 §5); anything else in a request is answered 4200.
pub const WALLET_METHODS: [&str; 6] = [
    "eth_accounts",
    "eth_chainId",
    "personal_sign",
    "eth_signTypedData_v4",
    "eth_sendTransaction",
    "wallet_switchEthereumChain",
];
/// Events the wallet emits.
pub const WALLET_EVENTS: [&str; 2] = ["chainChanged", "accountsChanged"];
/// The `eip155` method names a proposal may list (the EIP-1193/wallet RPC names `eip155` dApps
/// and the reference `AppKit` ask for). A required method outside this list is left out of the
/// session (counted, [`ProposalView::dropped_names`]); one inside it but outside
/// [`WALLET_METHODS`] is granted and answered 4200.
pub const KNOWN_METHODS: [&str; 26] = [
    "eth_accounts",
    "eth_requestAccounts",
    "eth_chainId",
    "eth_sendTransaction",
    "eth_signTransaction",
    "eth_sendRawTransaction",
    "eth_sign",
    "personal_sign",
    "eth_signTypedData",
    "eth_signTypedData_v3",
    "eth_signTypedData_v4",
    "wallet_switchEthereumChain",
    "wallet_addEthereumChain",
    "wallet_getPermissions",
    "wallet_requestPermissions",
    "wallet_revokePermissions",
    "wallet_registerOnboarding",
    "wallet_watchAsset",
    "wallet_scanQRCode",
    "wallet_sendCalls",
    "wallet_getCallsStatus",
    "wallet_showCallsStatus",
    "wallet_getCapabilities",
    "wallet_grantPermissions",
    "wallet_getAssets",
    "personal_ecRecover",
];
/// The `eip155` event names a proposal may list (others are left out, counted).
pub const KNOWN_EVENTS: [&str; 5] = [
    "chainChanged",
    "accountsChanged",
    "connect",
    "disconnect",
    "message",
];
/// Namespace keys read per `requiredNamespaces`/`optionalNamespaces` object (more required ones
/// refuse the proposal; more optional ones are ignored).
pub const MAX_NAMESPACES: usize = 16;
const RECENT_IDS: usize = 512;
/// After a proposal was rejected or expired, its pairing may not open another connect window for
/// this long (a dApp cannot keep a window — and so the paused idle clock — up continuously).
pub const PROPOSAL_COOLDOWN_S: u64 = 15;
/// A pairing URI is good for at most this long (its `expiryTimestamp` can only shorten it, to no
/// less than a minute); a pairing whose proposal created a session leaves at once.
pub const PAIRING_TTL_S: u64 = 300;
/// Proposals one pairing may make (then it is refused without a connect window).
pub const MAX_PROPOSALS_PER_PAIRING: usize = 3;
/// The IRN tag of `wc_sessionSettle`.
pub const SETTLE_TAG: u32 = 1102;
/// An approved session the dApp has not confirmed (its `wc_sessionSettle` unanswered, nothing
/// asked on it) is disconnected this long after the settle could first reach the dApp: the
/// settle lives 300 s at the relay, the dApp's answer 300 s more, plus a minute's margin.
pub const SETTLE_ACK_S: u64 = 660;

/// Whether `name` is a plain RPC name: 1–64 ASCII letters, digits, `_` or `:`.
#[must_use]
pub fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':')
}

/// Whether a session may carry method `name` ([`KNOWN_METHODS`]).
#[must_use]
pub fn known_method(name: &str) -> bool {
    plain_name(name) && KNOWN_METHODS.contains(&name)
}

/// Whether a session may carry event `name` ([`KNOWN_EVENTS`]).
#[must_use]
pub fn known_event(name: &str) -> bool {
    plain_name(name) && KNOWN_EVENTS.contains(&name)
}

const LIMITS: Limits = Limits {
    max_bytes: 1_048_576,
    max_depth: 32,
    max_nodes: 65_536,
    max_items: 32_768,
};

/// One relay publish.
#[derive(Clone, PartialEq, Eq)]
pub struct Publish {
    /// Topic.
    pub topic: [u8; 32],
    /// Envelope (base64).
    pub message: String,
    /// IRN tag.
    pub tag: u32,
    /// IRN TTL (seconds).
    pub ttl: u32,
}

impl core::fmt::Debug for Publish {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "Publish(tag {})", self.tag)
    }
}

/// A pending session proposal as shown to the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposalView {
    /// JSON-RPC id of `wc_sessionPropose`.
    pub id: u64,
    /// The session topic the approval will create (known before approval: our key is chosen).
    pub session_topic: [u8; 32],
    /// Self-claimed dApp metadata.
    pub peer: Metadata,
    /// Chains that will be approved (required ∪ supported optional), in request order.
    pub chains: Vec<u64>,
    /// Required methods outside [`WALLET_METHODS`] (granted in the namespace but answered 4200);
    /// [`KNOWN_METHODS`] names only.
    pub unsupported_methods: Vec<String>,
    /// Required method and event names left out of the session (not in [`KNOWN_METHODS`]/
    /// [`KNOWN_EVENTS`], or not plain names); only counted, never shown.
    pub dropped_names: usize,
    /// Verify result.
    pub verify: VerifyStatus,
    /// Proposal expiry (Unix s).
    pub expiry: u64,
}

/// What the worker needs to run the Verify check of a proposal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyInput {
    /// The relay message's `attestation` (a Verify v3 JWT), if any.
    pub attestation: Option<String>,
    /// `sha256(decrypted JSON)` hex (the v2 attestation id).
    pub hash: String,
    /// `sha256(encrypted message)` hex (the v3 JWT `id`).
    pub encrypted_id: String,
}

/// An incoming `wc_sessionRequest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRequest {
    /// Session topic.
    pub topic: [u8; 32],
    /// JSON-RPC id.
    pub id: u64,
    /// `chainId` (eip155 reference).
    pub chain_id: u64,
    /// Method.
    pub method: String,
    /// Params.
    pub params: Value,
    /// `request.expiryTimestamp` (Unix s; `request.expiry` of older dApps), if set.
    pub expiry: Option<u64>,
}

/// Something the user should hear about that has no window of its own: a proposal refused
/// before its connect window, a pairing that lapsed unused, a session the dApp never confirmed.
/// The worker words it (`worker::notice_text`); nothing the dApp sent is shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notice {
    /// Required chains this wallet does not have or has blocked (`eip155` references), and
    /// whether a non-EVM namespace was required too.
    MissingChains {
        /// The `eip155` chains.
        chains: Vec<u64>,
        /// A non-`eip155` namespace or chain was required.
        non_evm: bool,
    },
    /// Only non-EVM namespaces were named (e.g. a Solana-only dApp).
    NonEvmOnly,
    /// None of the named `eip155` chains is usable here (the optional ones asked for).
    NoChains(Vec<u64>),
    /// A malformed proposal (params, proposer key, relay protocol or chain ids).
    Malformed,
    /// The pairing's last proposal was rejected or lapsed a moment ago.
    Cooling,
    /// The pairing already made its session or took its proposals: a new link is needed.
    PairingUsed,
    /// Too many proposals are pending.
    Busy,
    /// A pairing lapsed without any proposal.
    PairingExpired,
    /// The dApp answered the settle of a session just approved with an error (it dropped it).
    SettleRefused,
    /// The dApp never confirmed a session ([`SETTLE_ACK_S`]); it was disconnected.
    Unconfirmed,
    /// A message of ours could not be built ([`NotSent`]): nothing of it went out, and what it
    /// would have granted (a session, a chain, a longer expiry) was not committed (2026-12-13
    /// A7-14, spec/13 §3.3).
    NotSent,
}

/// Engine output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Out {
    /// Subscribe a topic.
    Subscribe([u8; 32]),
    /// Unsubscribe a topic.
    Unsubscribe([u8; 32]),
    /// Publish a message.
    Publish(Publish),
    /// A new proposal (to verify, then show).
    Proposal(Box<ProposalView>, VerifyInput),
    /// A session request for the wallet.
    Request(Box<SessionRequest>),
    /// The settled session list changed (persist it).
    SessionsChanged,
    /// A session ended (peer delete, expiry or our disconnect).
    Ended([u8; 32]),
    /// Something to tell the user (the worker turns it into a panel notice).
    Notice(Notice),
}

/// A settled (or settling) session.
#[derive(Clone, PartialEq, Eq)]
pub struct Session {
    /// Topic.
    pub topic: [u8; 32],
    /// Symmetric key.
    pub sym_key: Zeroizing<[u8; 32]>,
    /// The dApp's X25519 public key.
    pub peer_public: [u8; 32],
    /// Self-claimed dApp metadata.
    pub peer: Metadata,
    /// Granted accounts (all on every chain).
    pub accounts: Vec<Address>,
    /// Granted chains.
    pub chains: Vec<u64>,
    /// Granted methods.
    pub methods: Vec<String>,
    /// Granted events.
    pub events: Vec<String>,
    /// Expiry (Unix s).
    pub expiry: u64,
    /// Settle acknowledged by the dApp.
    pub acknowledged: bool,
    /// Verify result at connect time.
    pub verify: VerifyStatus,
    /// When approved (Unix s).
    pub created: u64,
}

impl core::fmt::Debug for Session {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("Session([REDACTED])")
    }
}

impl Session {
    /// The `eip155` session namespace.
    #[must_use]
    pub fn namespaces(&self) -> Value {
        let accounts: Vec<Value> = self
            .chains
            .iter()
            .flat_map(|chain| {
                self.accounts.iter().map(move |account| {
                    json_str(&format!(
                        "{}:0x{}",
                        chain_caip2(*chain),
                        yw_core::hex::encode(account.as_bytes())
                    ))
                })
            })
            .collect();
        json_object(vec![(
            "eip155",
            json_object(vec![
                (
                    "chains",
                    Value::Array(
                        self.chains
                            .iter()
                            .map(|c| json_str(&chain_caip2(*c)))
                            .collect(),
                    ),
                ),
                ("accounts", Value::Array(accounts)),
                (
                    "methods",
                    Value::Array(self.methods.iter().map(|m| json_str(m)).collect()),
                ),
                (
                    "events",
                    Value::Array(self.events.iter().map(|e| json_str(e)).collect()),
                ),
            ]),
        )])
    }
}

struct Pairing {
    topic: [u8; 32],
    sym_key: Zeroizing<[u8; 32]>,
    expiry: u64,
    /// Proposals received (duplicates of a pending id excluded).
    proposals: usize,
    /// A proposal of this pairing created a session: no further proposal is taken, and the
    /// pairing leaves once none of its proposals is pending.
    settled: bool,
}

struct Proposal {
    view: ProposalView,
    pairing_topic: [u8; 32],
    proposer_public: [u8; 32],
    secret: X25519Secret,
    sym_key: Zeroizing<[u8; 32]>,
    methods: Vec<String>,
    events: Vec<String>,
}

/// A session the dApp has not confirmed yet (its settle unanswered, nothing asked on it).
#[derive(Clone, Copy, Debug)]
struct Settling {
    topic: [u8; 32],
    /// The settle's JSON-RPC id (`None`: restored from meta, which does not keep it).
    id: Option<u64>,
    /// When the settle could first reach the dApp (Unix s): its publish went out, or the
    /// restored session's topic was subscribed. [`SETTLE_ACK_S`] counts from here.
    since: Option<u64>,
}

/// Our metadata in `wc_sessionSettle`.
#[must_use]
pub fn wallet_metadata() -> Value {
    json_object(vec![
        ("name", json_str("Your Wallet")),
        (
            "description",
            json_str("Your Wallet (Windows desktop wallet)"),
        ),
        ("url", json_str("https://localhost")),
        ("icons", Value::Array(Vec::new())),
    ])
}

/// A message of ours could not be built: the system random source failed (its IV or id), or the
/// topic has no key. Nothing of it was sent (2026-12-13 A7-14, spec/13 §3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotSent;

#[cfg(test)]
thread_local! {
    /// Test builds only: every draw of [`random_bytes`] fails while set (2026-12-13 A7-14).
    pub(super) static FAIL_RANDOM: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// `N` checked random bytes (2026-12-13 A7-13, RNG review F-02: an IV that looks stuck is refused
/// and nothing is sent; before, the raw `fill_random`).
fn random_bytes<const N: usize>() -> Result<[u8; N], NotSent> {
    #[cfg(test)]
    if FAIL_RANDOM.with(core::cell::Cell::get) {
        return Err(NotSent);
    }
    yw_core::entropy::random_bytes::<N>().map_err(|_| NotSent)
}

/// A JSON-RPC id: Unix ms × 1000 + 3 random digits (the SDK's `payloadId` shape, ≤ 2^53).
/// 2026-12-13 (A7-14, codex-rng F-04): `None` when the random source fails; before, its digits
/// were silently `000`.
#[must_use]
pub fn new_id(now_ms: u64) -> Option<u64> {
    let extra = u64::from(u16::from_le_bytes(random_bytes::<2>().ok()?)) % 1_000;
    Some(now_ms.saturating_mul(1_000).saturating_add(extra))
}

/// Our own requests' ids kept to refuse a repeat ([`Engine::fresh_id`]).
const ISSUED_IDS: usize = 64;

fn error_value(code: i64, message: &str) -> Value {
    json_object(vec![
        (
            "code",
            yw_json::Number::from_literal(&code.to_string()).map_or(Value::Null, Value::Number),
        ),
        ("message", json_str(message)),
    ])
}

fn rpc_request(id: u64, method: &str, params: Value) -> Value {
    json_object(vec![
        ("id", json_u64(id)),
        ("jsonrpc", json_str("2.0")),
        ("method", json_str(method)),
        ("params", params),
    ])
}

fn rpc_result(id: u64, result: Value) -> Value {
    json_object(vec![
        ("id", json_u64(id)),
        ("jsonrpc", json_str("2.0")),
        ("result", result),
    ])
}

fn rpc_error(id: u64, code: i64, message: &str) -> Value {
    json_object(vec![
        ("id", json_u64(id)),
        ("jsonrpc", json_str("2.0")),
        ("error", error_value(code, message)),
    ])
}

fn strings(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .filter(|text| text.len() <= 128)
                .map(str::to_owned)
                .take(256)
                .collect()
        })
        .unwrap_or_default()
}

fn push_unique(list: &mut Vec<String>, item: &str) {
    if !list.iter().any(|known| known == item) {
        list.push(item.to_owned());
    }
}

/// Which namespaces a proposal named at all, in either object.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Named {
    /// None (both objects absent or empty): every chain of the wallet.
    #[default]
    Nothing,
    /// Only non-eip155 ones (a Solana-only dApp).
    OtherOnly,
    /// An eip155 one.
    Eip155,
}

/// The parsed proposal namespaces: eip155 chain references (required, optional), whether a
/// non-eip155 namespace was required, which namespaces were named at all, the requested known
/// methods and events, and how many requested names were left out.
#[derive(Debug, Default)]
struct Requested {
    required: Vec<u64>,
    optional: Vec<u64>,
    foreign_required: bool,
    named: Named,
    bad_required: bool,
    methods: Vec<String>,
    events: Vec<String>,
    dropped: usize,
}

fn read_namespaces(value: Option<&Value>, required: bool, into: &mut Requested) {
    let Some(object) = value.and_then(Value::as_object) else {
        return;
    };
    if object.iter().next().is_some() {
        into.named = into.named.max(Named::OtherOnly);
    }
    if required && object.iter().count() > MAX_NAMESPACES {
        // Requirements this wallet would not even read cannot be met.
        into.bad_required = true;
        return;
    }
    for (key, namespace) in object.iter().take(MAX_NAMESPACES) {
        let namespace_object = namespace.as_object();
        let mut chains = strings(namespace_object.and_then(|o| o.get("chains")));
        // `eip155:10` as the key stands for that one chain (namespaces spec 1.3).
        if key.contains(':') {
            chains.push(key.to_owned());
        }
        let is_eip155 = key == "eip155" || key.starts_with("eip155:");
        if !is_eip155 {
            // Solana, Bitcoin and other namespaces are out of scope (spec/13 §9): a required one
            // refuses the proposal, an optional one is left out of the session.
            if required {
                into.foreign_required = true;
            }
            continue;
        }
        into.named = Named::Eip155;
        for chain in &chains {
            match parse_caip2(chain) {
                Some(id) => {
                    let list = if required {
                        &mut into.required
                    } else {
                        &mut into.optional
                    };
                    if !list.contains(&id) {
                        list.push(id);
                    }
                }
                None if required => into.bad_required = true,
                None => {}
            }
        }
        if required {
            // Only known plain names enter the session (and the connect window); the rest are
            // counted. The lists are bounded by the allowlists.
            for method in strings(namespace_object.and_then(|o| o.get("methods"))) {
                if known_method(&method) {
                    push_unique(&mut into.methods, &method);
                } else {
                    into.dropped = into.dropped.saturating_add(1);
                }
            }
            for event in strings(namespace_object.and_then(|o| o.get("events"))) {
                if known_event(&event) {
                    push_unique(&mut into.events, &event);
                } else {
                    into.dropped = into.dropped.saturating_add(1);
                }
            }
        }
    }
}

/// The wallet engine.
pub struct Engine {
    pairings: Vec<Pairing>,
    proposals: Vec<Proposal>,
    sessions: Vec<Session>,
    recent: VecDeque<([u8; 32], u64)>,
    /// Pairings whose last proposal was rejected or expired: (pairing topic, until Unix s). A
    /// new proposal on them meanwhile is refused without a connect window (spec/13 §7.3).
    cooldowns: Vec<([u8; 32], u64)>,
    /// Sessions the dApp has not confirmed yet (one entry per such session).
    settling: Vec<Settling>,
    /// The latest `now` a caller passed (the clock of [`Self::reject`], which takes none).
    last_now: u64,
    /// The ids of our latest requests ([`Self::fresh_id`]).
    issued: VecDeque<u64>,
    /// The wallet's supported chains (registered EVM chains), set by the worker.
    pub supported_chains: Vec<u64>,
}

impl core::fmt::Debug for Engine {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            formatter,
            "Engine({} sessions, {} proposals)",
            self.sessions.len(),
            self.proposals.len()
        )
    }
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

impl Engine {
    /// An empty engine.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pairings: Vec::new(),
            proposals: Vec::new(),
            sessions: Vec::new(),
            recent: VecDeque::new(),
            cooldowns: Vec::new(),
            settling: Vec::new(),
            last_now: 0,
            issued: VecDeque::new(),
            supported_chains: Vec::new(),
        }
    }

    /// The id of a request of ours (2026-12-13 A7-14, codex-rng F-04): [`new_id`], drawn again
    /// while it equals the id of one of our latest requests or of a settle still waiting for its
    /// answer, at most four times. `None` when the random source fails or no fresh id came.
    fn fresh_id(&mut self, now_ms: u64) -> Option<u64> {
        for _ in 0..4 {
            let id = new_id(now_ms)?;
            let live =
                self.issued.contains(&id) || self.settling.iter().any(|entry| entry.id == Some(id));
            if !live {
                if self.issued.len() >= ISSUED_IDS {
                    self.issued.pop_front();
                }
                self.issued.push_back(id);
                return Some(id);
            }
        }
        None
    }

    fn cool_down(&mut self, pairing_topic: [u8; 32]) {
        let now = self.last_now;
        self.cooldowns
            .retain(|(topic, until)| *topic != pairing_topic && *until > now);
        if self.cooldowns.len() >= MAX_PROPOSALS * 4 {
            self.cooldowns.remove(0);
        }
        self.cooldowns
            .push((pairing_topic, now.saturating_add(PROPOSAL_COOLDOWN_S)));
    }

    fn cooling(&self, pairing_topic: &[u8; 32], now: u64) -> bool {
        self.cooldowns
            .iter()
            .any(|(topic, until)| topic == pairing_topic && *until > now)
    }

    /// The sessions.
    #[must_use]
    pub fn sessions(&self) -> &[Session] {
        &self.sessions
    }

    /// The session of `topic`.
    #[must_use]
    pub fn session(&self, topic: &[u8; 32]) -> Option<&Session> {
        self.sessions.iter().find(|s| s.topic == *topic)
    }

    /// The pending proposal whose approval creates session `session_topic`. Proposals are keyed
    /// by this wallet-chosen topic, never by the dApp-chosen JSON-RPC id (two pairings may reuse
    /// an id).
    #[must_use]
    pub fn proposal(&self, session_topic: &[u8; 32]) -> Option<&ProposalView> {
        self.proposals
            .iter()
            .find(|p| p.view.session_topic == *session_topic)
            .map(|p| &p.view)
    }

    /// Every topic the relay connection must be subscribed to.
    #[must_use]
    pub fn topics(&self) -> Vec<[u8; 32]> {
        self.pairings
            .iter()
            .map(|p| p.topic)
            .chain(self.sessions.iter().map(|s| s.topic))
            .collect()
    }

    /// Restores stored sessions (at unlock); expired ones are dropped. One the dApp had not
    /// confirmed waits for it again once its topic is subscribed ([`Self::settle_reachable`]).
    pub fn restore(&mut self, sessions: Vec<Session>, now: u64) -> Vec<Out> {
        let mut out = Vec::new();
        for session in sessions {
            if session.expiry > now
                && !self
                    .sessions
                    .iter()
                    .any(|known| known.topic == session.topic)
                && self.sessions.len() < MAX_SESSIONS
            {
                out.push(Out::Subscribe(session.topic));
                if !session.acknowledged {
                    self.settling.push(Settling {
                        topic: session.topic,
                        id: None,
                        since: None,
                    });
                }
                self.sessions.push(session);
            }
        }
        out
    }

    /// The settle of unconfirmed session `topic` can reach the dApp from `now` on (Unix s): its
    /// publish went out on the relay, or the session's topic was subscribed. The wait for the
    /// dApp's confirmation ([`SETTLE_ACK_S`]) starts at the first such moment.
    pub fn settle_reachable(&mut self, topic: &[u8; 32], now: u64) {
        if let Some(entry) = self
            .settling
            .iter_mut()
            .find(|entry| entry.topic == *topic && entry.since.is_none())
        {
            entry.since = Some(now);
        }
    }

    /// The dApp holds session `topic` (it answered our message or asked something on it): the
    /// session is confirmed.
    fn confirmed(&mut self, topic: &[u8; 32]) -> Vec<Out> {
        self.settling.retain(|entry| entry.topic != *topic);
        match self.sessions.iter_mut().find(|s| s.topic == *topic) {
            Some(session) if !session.acknowledged => {
                session.acknowledged = true;
                vec![Out::SessionsChanged]
            }
            _ => Vec::new(),
        }
    }

    /// A response to one of our messages on `topic`: a result confirms an unconfirmed session;
    /// an error answering its settle means the dApp refused it (the reference
    /// `onSessionSettleResponse` drops the session too). Other errors say nothing about it.
    fn on_response(&mut self, topic: &[u8; 32], id: u64, ok: bool, failed: bool) -> Vec<Out> {
        if self.session(topic).is_none_or(|s| s.acknowledged) {
            return Vec::new();
        }
        if ok {
            return self.confirmed(topic);
        }
        if failed
            && self
                .settling
                .iter()
                .any(|entry| entry.topic == *topic && entry.id == Some(id))
        {
            let mut out = self.drop_session(topic);
            out.push(Out::Notice(Notice::SettleRefused));
            return out;
        }
        Vec::new()
    }

    /// `pair(uri)`: remembers the pairing key and subscribes its topic; the proposal arrives as a
    /// relay message.
    ///
    /// The pairing lives at most [`PAIRING_TTL_S`] (the URI's `expiryTimestamp` can only shorten
    /// it, to no less than a minute) and takes at most [`MAX_PROPOSALS_PER_PAIRING`] proposals.
    pub fn pair(&mut self, uri: &yw_core::walletconnect::PairingUri, now: u64) -> Vec<Out> {
        let mut out = Vec::new();
        // The same URI again starts over; lapsed pairings without a pending proposal go.
        let gone: Vec<[u8; 32]> = self
            .pairings
            .iter()
            .filter(|p| p.topic == uri.topic || (p.expiry <= now && !self.has_proposal(&p.topic)))
            .map(|p| p.topic)
            .collect();
        self.pairings.retain(|p| !gone.contains(&p.topic));
        out.extend(
            gone.into_iter()
                .filter(|topic| *topic != uri.topic)
                .map(Out::Unsubscribe),
        );
        if self.pairings.len() >= MAX_PROPOSALS {
            let oldest = self.pairings.remove(0);
            out.push(Out::Unsubscribe(oldest.topic));
        }
        let expiry = uri
            .expiry
            .unwrap_or(now + PAIRING_TTL_S)
            .min(now + PAIRING_TTL_S)
            .max(now + 60);
        self.pairings.push(Pairing {
            topic: uri.topic,
            sym_key: uri.sym_key.clone(),
            expiry,
            proposals: 0,
            settled: false,
        });
        out.push(Out::Subscribe(uri.topic));
        out
    }

    fn has_proposal(&self, pairing_topic: &[u8; 32]) -> bool {
        self.proposals
            .iter()
            .any(|q| q.pairing_topic == *pairing_topic)
    }

    /// Pairings that created a session leave (unsubscribed) once none of their proposals is
    /// pending: one pairing URI makes one session (spec/13 §9).
    fn retire_settled(&mut self) -> Vec<Out> {
        let retired: Vec<[u8; 32]> = self
            .pairings
            .iter()
            .filter(|p| p.settled && !self.has_proposal(&p.topic))
            .map(|p| p.topic)
            .collect();
        self.pairings.retain(|p| !retired.contains(&p.topic));
        retired.into_iter().map(Out::Unsubscribe).collect()
    }

    fn key_of(&self, topic: &[u8; 32]) -> Option<Zeroizing<[u8; 32]>> {
        self.sessions
            .iter()
            .find(|s| s.topic == *topic)
            .map(|s| s.sym_key.clone())
            .or_else(|| {
                self.pairings
                    .iter()
                    .find(|p| p.topic == *topic)
                    .map(|p| p.sym_key.clone())
            })
    }

    /// `value` sealed under `key` for `topic`. 2026-12-13 (A7-14, codex-rng F-03): a failed IV
    /// draw or seal is [`NotSent`]; before, the message was silently left out while the change
    /// it announced was committed.
    fn seal(
        key: &[u8; 32],
        topic: [u8; 32],
        value: &Value,
        tag: u32,
        ttl: u32,
    ) -> Result<Out, NotSent> {
        let iv = random_bytes::<12>()?;
        let message = seal_envelope(key, &iv, &yw_json::to_vec(value), None).ok_or(NotSent)?;
        Ok(Out::Publish(Publish {
            topic,
            message,
            tag,
            ttl,
        }))
    }

    /// `value` for `topic` under its key: `Ok(None)` when the topic has no key (gone meanwhile,
    /// nothing to send to), [`NotSent`] when the message could not be built.
    fn publish(
        &self,
        topic: [u8; 32],
        value: &Value,
        tag: u32,
        ttl: u32,
    ) -> Result<Option<Out>, NotSent> {
        match self.key_of(&topic) {
            Some(key) => Self::seal(&key, topic, value, tag, ttl).map(Some),
            None => Ok(None),
        }
    }

    /// [`Self::publish`] of a message that commits nothing: one that could not be built is the
    /// user's [`Notice::NotSent`] (2026-12-13 A7-14).
    fn send(&self, topic: [u8; 32], value: &Value, tag: u32, ttl: u32) -> Option<Out> {
        self.publish(topic, value, tag, ttl)
            .unwrap_or(Some(Out::Notice(Notice::NotSent)))
    }

    /// A relay message on `topic` (`message` = base64 envelope).
    pub fn on_message(
        &mut self,
        topic: &[u8; 32],
        message: &str,
        attestation: Option<&str>,
        now: u64,
    ) -> Vec<Out> {
        self.last_now = self.last_now.max(now);
        let Some(key) = self.key_of(topic) else {
            return Vec::new();
        };
        let Some(Envelope::Type0 { iv, sealed }) = Envelope::decode(message) else {
            return Vec::new();
        };
        let Some(plain) = open_envelope(&key, &Envelope::Type0 { iv, sealed }) else {
            return Vec::new();
        };
        let Ok(value) = yw_json::parse(&plain, &LIMITS) else {
            return Vec::new();
        };
        let Some(object) = value.as_object() else {
            return Vec::new();
        };
        let Some(id) = object
            .get("id")
            .and_then(Value::as_number)
            .and_then(yw_json::Number::as_u64)
        else {
            return Vec::new();
        };
        let Some(method) = object.get("method").and_then(Value::as_str) else {
            // A response to one of ours.
            let ok = object.get("result").is_some();
            let failed = object.get("error").is_some();
            return self.on_response(topic, id, ok, failed);
        };
        // At-least-once delivery: a request seen before is not handled twice.
        if self.recent.contains(&(*topic, id)) {
            return Vec::new();
        }
        if self.recent.len() >= RECENT_IDS {
            self.recent.pop_front();
        }
        self.recent.push_back((*topic, id));
        let params = object.get("params").cloned().unwrap_or(Value::Null);
        let hash = yw_core::hex::encode(&yw_core::codec::sha256(&plain));
        let encrypted_id = yw_core::hex::encode(&yw_core::codec::sha256(message.as_bytes()));
        let is_session = self.sessions.iter().any(|s| s.topic == *topic);
        match method {
            "wc_sessionPropose" if !is_session => {
                let verify = VerifyInput {
                    attestation: attestation.filter(|a| !a.is_empty()).map(str::to_owned),
                    hash,
                    encrypted_id,
                };
                self.on_propose(*topic, id, &params, verify, now)
            }
            // Only the dApp sends these on a session: it holds the session (confirmed).
            "wc_sessionRequest" if is_session => {
                let mut out = self.confirmed(topic);
                out.extend(self.on_request(*topic, id, &params, now));
                out
            }
            "wc_sessionPing" => {
                let mut out = if is_session {
                    self.confirmed(topic)
                } else {
                    Vec::new()
                };
                out.extend(self.send(*topic, &rpc_result(id, Value::Bool(true)), 1115, 30));
                out
            }
            "wc_pairingPing" => self
                .send(*topic, &rpc_result(id, Value::Bool(true)), 1003, 30)
                .into_iter()
                .collect(),
            "wc_sessionDelete" if is_session => {
                let mut out: Vec<Out> = self
                    .send(*topic, &rpc_result(id, Value::Bool(true)), 1113, 86_400)
                    .into_iter()
                    .collect();
                out.extend(self.drop_session(topic));
                out
            }
            // On a pairing topic only: a session's peer sending it on the session topic must not
            // unsubscribe the session (its requests would go unheard until a reconnect).
            "wc_pairingDelete" if !is_session => {
                let out: Vec<Out> = self
                    .send(*topic, &rpc_result(id, Value::Bool(true)), 1001, 86_400)
                    .into_iter()
                    .collect();
                self.pairings.retain(|p| p.topic != *topic);
                let mut out = out;
                out.push(Out::Unsubscribe(*topic));
                out
            }
            // One-click auth (`wc_sessionAuthenticate`) is not supported: no answer, the dApp falls
            // back to its proposal (spec/13 §9); unknown methods are ignored the same way.
            // Only the controller (this wallet) may update or extend; events go wallet → dApp.
            "wc_sessionUpdate" | "wc_sessionExtend" | "wc_sessionEvent" if is_session => self
                .send(
                    *topic,
                    &rpc_error(id, 3003, "Unauthorized update request"),
                    1105,
                    86_400,
                )
                .into_iter()
                .collect(),
            _ => Vec::new(),
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the proposal checks of the namespaces spec in order"
    )]
    fn on_propose(
        &mut self,
        pairing_topic: [u8; 32],
        id: u64,
        params: &Value,
        verify: VerifyInput,
        now: u64,
    ) -> Vec<Out> {
        // Every refusal before the connect window also tells the user why (wallet text only):
        // the dApp alone would otherwise know, and the panel would keep waiting.
        let reject = |engine: &Self, code: i64, message: &str, notice: Notice| -> Vec<Out> {
            let mut out: Vec<Out> = engine
                .send(pairing_topic, &rpc_error(id, code, message), 1120, 300)
                .into_iter()
                .collect();
            out.push(Out::Notice(notice));
            out
        };
        if self.cooling(&pairing_topic, now) {
            return reject(self, 5000, "User rejected.", Notice::Cooling);
        }
        // A JSON-RPC id already pending (on any pairing) is not a second proposal: ids are chosen
        // by the dApp, so one pairing could otherwise shadow another's. No answer (a redelivery
        // past the duplicate window must not reject the pending proposal) and not counted.
        if self.proposals.iter().any(|p| p.view.id == id) {
            return Vec::new();
        }
        // One pairing, a few proposals, and none after it made a session (spec/13 §5.1).
        let Some(pairing) = self.pairings.iter_mut().find(|p| p.topic == pairing_topic) else {
            return Vec::new();
        };
        if pairing.settled || pairing.proposals >= MAX_PROPOSALS_PER_PAIRING {
            return reject(self, 5000, "User rejected.", Notice::PairingUsed);
        }
        pairing.proposals += 1;
        let Some(object) = params.as_object() else {
            return reject(self, 1006, "Invalid proposal namespaces", Notice::Malformed);
        };
        let proposer = object.get("proposer").and_then(Value::as_object);
        let Some(proposer_public) = proposer
            .and_then(|p| p.get("publicKey"))
            .and_then(Value::as_str)
            .and_then(|text| yw_core::hex::decode_array::<32>(&text.to_ascii_lowercase()).ok())
        else {
            return reject(self, 1006, "Invalid proposer", Notice::Malformed);
        };
        let relay_ok = object
            .get("relays")
            .and_then(Value::as_array)
            .is_none_or(|relays| {
                relays.iter().any(|relay| {
                    relay
                        .as_object()
                        .and_then(|r| r.get("protocol"))
                        .and_then(Value::as_str)
                        == Some(yw_core::walletconnect::RELAY_PROTOCOL)
                })
            });
        if !relay_ok {
            return reject(self, 5100, "Unsupported relay protocol", Notice::Malformed);
        }
        let peer = Metadata::from_value(proposer.and_then(|p| p.get("metadata")));
        let mut requested = Requested::default();
        read_namespaces(object.get("requiredNamespaces"), true, &mut requested);
        read_namespaces(object.get("optionalNamespaces"), false, &mut requested);
        if requested.bad_required {
            return reject(
                self,
                5100,
                "Chains must be CAIP-2 compliant",
                Notice::Malformed,
            );
        }
        let missing: Vec<u64> = requested
            .required
            .iter()
            .copied()
            .filter(|chain| !self.supported_chains.contains(chain))
            .collect();
        if requested.foreign_required || !missing.is_empty() {
            let notice = Notice::MissingChains {
                chains: missing,
                non_evm: requested.foreign_required,
            };
            return reject(self, 5100, "Unsupported chains", notice);
        }
        let mut chains: Vec<u64> = requested.required.clone();
        for chain in &requested.optional {
            if self.supported_chains.contains(chain) && !chains.contains(chain) {
                chains.push(*chain);
            }
        }
        if requested.named == Named::Nothing {
            // No namespaces at all (namespaces spec 1.9, the reference `buildApprovedNamespaces`):
            // every chain of the wallet. One naming only other namespaces (a Solana-only dApp)
            // gets none — it never asked for EVM addresses.
            chains.clone_from(&self.supported_chains);
        }
        chains.retain(|chain| self.supported_chains.contains(chain));
        if chains.is_empty() {
            let notice = if requested.named == Named::Eip155 {
                Notice::NoChains(requested.optional.clone())
            } else {
                Notice::NonEvmOnly
            };
            return reject(self, 5100, "Unsupported chains", notice);
        }
        // Full: the newcomer is refused (a pending proposal — perhaps the user's own — is never
        // pushed out by others).
        if self.proposals.len() >= MAX_PROPOSALS {
            return reject(self, 5000, "User rejected.", Notice::Busy);
        }
        let expiry = object
            .get("expiryTimestamp")
            .and_then(Value::as_number)
            .and_then(yw_json::Number::as_u64)
            .unwrap_or(now + 300)
            .min(now + 3_600);
        let mut methods: Vec<String> = WALLET_METHODS.iter().map(|m| (*m).to_owned()).collect();
        let unsupported: Vec<String> = requested
            .methods
            .iter()
            .filter(|m| !WALLET_METHODS.contains(&m.as_str()))
            .cloned()
            .collect();
        for method in &requested.methods {
            push_unique(&mut methods, method);
        }
        let mut events: Vec<String> = WALLET_EVENTS.iter().map(|e| (*e).to_owned()).collect();
        for event in &requested.events {
            push_unique(&mut events, event);
        }
        let Ok(secret) = X25519Secret::generate() else {
            return Vec::new();
        };
        let Some(sym_key) = derive_sym_key(&secret, &proposer_public) else {
            return reject(self, 1006, "Invalid proposer", Notice::Malformed);
        };
        let session_topic = topic_of(&sym_key);
        let view = ProposalView {
            id,
            session_topic,
            peer,
            chains,
            unsupported_methods: unsupported,
            dropped_names: requested.dropped,
            verify: VerifyStatus::Unknown,
            expiry,
        };
        self.proposals.push(Proposal {
            view: view.clone(),
            pairing_topic,
            proposer_public,
            secret,
            sym_key,
            methods,
            events,
        });
        vec![Out::Proposal(Box::new(view), verify)]
    }

    /// Records the Verify result of the proposal of `session_topic`.
    pub fn set_verify(&mut self, session_topic: &[u8; 32], verify: VerifyStatus) {
        if let Some(proposal) = self
            .proposals
            .iter_mut()
            .find(|p| p.view.session_topic == *session_topic)
        {
            proposal.view.verify = verify;
        }
    }

    /// Approves the proposal of `session_topic` with `accounts` on its chains: the response on
    /// the pairing topic, the subscription and `wc_sessionSettle` on the session topic
    /// (spec/13 §3.3).
    pub fn approve(
        &mut self,
        session_topic: &[u8; 32],
        accounts: Vec<Address>,
        now: u64,
    ) -> Vec<Out> {
        let Some(index) = self
            .proposals
            .iter()
            .position(|p| p.view.session_topic == *session_topic)
        else {
            return Vec::new();
        };
        if accounts.is_empty() || self.sessions.len() >= MAX_SESSIONS {
            return self.reject(session_topic, 5000, "User rejected.");
        }
        let proposal = self.proposals.remove(index);
        let id = proposal.view.id;
        let session = Session {
            topic: proposal.view.session_topic,
            sym_key: proposal.sym_key.clone(),
            peer_public: proposal.proposer_public,
            peer: proposal.view.peer.clone(),
            accounts,
            chains: proposal.view.chains.clone(),
            methods: proposal.methods.clone(),
            events: proposal.events.clone(),
            expiry: now + SESSION_TTL_S,
            acknowledged: false,
            verify: proposal.view.verify,
            created: now,
        };
        let settle = json_object(vec![
            ("relay", json_object(vec![("protocol", json_str("irn"))])),
            ("namespaces", session.namespaces()),
            (
                "controller",
                json_object(vec![
                    (
                        "publicKey",
                        json_str(&yw_core::hex::encode(&proposal.secret.public())),
                    ),
                    ("metadata", wallet_metadata()),
                ]),
            ),
            ("expiry", json_u64(session.expiry)),
        ]);
        let response = rpc_result(
            id,
            json_object(vec![
                ("relay", json_object(vec![("protocol", json_str("irn"))])),
                (
                    "responderPublicKey",
                    json_str(&yw_core::hex::encode(&proposal.secret.public())),
                ),
            ]),
        );
        let topic = session.topic;
        // 2026-12-13 (A7-14, codex-rng F-03): both messages are built before anything is
        // committed. One that cannot be built (the random source failed) or a pairing gone
        // meanwhile (no key to answer on) abandons the approval: no session, no grant, and the
        // user hears why ([`Notice::NotSent`]). Before, the session was stored first and a
        // message that could not be built was silently left out.
        let settle_id = self.fresh_id(now.saturating_mul(1_000));
        let settle_out = settle_id.ok_or(NotSent).and_then(|settle_id| {
            Self::seal(
                &session.sym_key,
                topic,
                &rpc_request(settle_id, "wc_sessionSettle", settle),
                SETTLE_TAG,
                300,
            )
        });
        let response_out = self.publish(proposal.pairing_topic, &response, 1101, 300);
        let (settle_id, settle_out, response_out) = match (settle_id, settle_out, response_out) {
            (Some(settle_id), Ok(settle_out), Ok(Some(response_out))) => {
                (settle_id, settle_out, response_out)
            }
            (_, Err(NotSent), _) | (_, _, Err(NotSent)) | (None, ..) => {
                let mut out = vec![Out::Notice(Notice::NotSent)];
                out.extend(self.retire_settled());
                return out;
            }
            (_, _, Ok(None)) => return self.retire_settled(),
        };
        self.sessions.push(session);
        // Unconfirmed until the dApp answers the settle (or uses the session); its wait starts
        // when the settle actually goes out ([`Self::settle_reachable`]).
        self.settling.retain(|entry| entry.topic != topic);
        self.settling.push(Settling {
            topic,
            id: Some(settle_id),
            since: None,
        });
        let mut out = vec![Out::Subscribe(topic), settle_out, response_out];
        // The pairing made its session: it takes no more proposals and leaves (unsubscribed)
        // once its other pending ones, if any, are answered.
        if let Some(pairing) = self
            .pairings
            .iter_mut()
            .find(|p| p.topic == proposal.pairing_topic)
        {
            pairing.settled = true;
        }
        out.extend(self.retire_settled());
        out.push(Out::SessionsChanged);
        out
    }

    /// Rejects the proposal of `session_topic` (5000 user rejected, 5100 unsupported chains, …).
    pub fn reject(&mut self, session_topic: &[u8; 32], code: i64, message: &str) -> Vec<Out> {
        let Some(index) = self
            .proposals
            .iter()
            .position(|p| p.view.session_topic == *session_topic)
        else {
            return Vec::new();
        };
        let proposal = self.proposals.remove(index);
        if code == 5000 {
            self.cool_down(proposal.pairing_topic);
        }
        let mut out: Vec<Out> = self
            .send(
                proposal.pairing_topic,
                &rpc_error(proposal.view.id, code, message),
                1120,
                300,
            )
            .into_iter()
            .collect();
        out.extend(self.retire_settled());
        out
    }

    fn on_request(&mut self, topic: [u8; 32], id: u64, params: &Value, now: u64) -> Vec<Out> {
        let object = params.as_object();
        let request = object
            .and_then(|o| o.get("request"))
            .and_then(Value::as_object);
        let method = request
            .and_then(|r| r.get("method"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let chain = object
            .and_then(|o| o.get("chainId"))
            .and_then(Value::as_str)
            .and_then(parse_caip2);
        // The reference sign-client sends `request.expiryTimestamp` (Unix s, 300 s by default);
        // `request.expiry` is the older name the specs page still shows.
        let number = |key: &str| {
            request
                .and_then(|r| r.get(key))
                .and_then(Value::as_number)
                .and_then(yw_json::Number::as_u64)
        };
        let expiry = number("expiryTimestamp").or_else(|| number("expiry"));
        let Some(session) = self.sessions.iter().find(|s| s.topic == topic) else {
            return Vec::new();
        };
        let error = |engine: &Self, code: i64, message: &str| -> Vec<Out> {
            engine
                .send(topic, &rpc_error(id, code, message), 1109, 300)
                .into_iter()
                .collect()
        };
        if session.expiry <= now {
            return error(self, 7001, "No session for topic");
        }
        // The chain must be one of the session's and still registered (and not blocked) now: a
        // request is never run on another chain (spec/13 §5.2).
        let Some(chain_id) =
            chain.filter(|c| session.chains.contains(c) && self.supported_chains.contains(c))
        else {
            return error(self, 5100, "Unsupported chains");
        };
        if !session.methods.iter().any(|m| m == method) {
            return error(self, 5101, "Unsupported methods");
        }
        if expiry.is_some_and(|expiry| expiry <= now) {
            return error(self, 8000, "Session request expired");
        }
        let params = request
            .and_then(|r| r.get("params"))
            .cloned()
            .unwrap_or(Value::Array(Vec::new()));
        let mut out = Vec::new();
        // An active dApp keeps its session: extend when less than two days are left.
        if session.expiry.saturating_sub(now) < EXTEND_WHEN_LEFT_S {
            out.extend(self.extend(&topic, now));
        }
        out.push(Out::Request(Box::new(SessionRequest {
            topic,
            id,
            chain_id,
            method: method.to_owned(),
            params,
            expiry,
        })));
        out
    }

    /// Answers a session request.
    #[must_use]
    pub fn respond(
        &self,
        topic: &[u8; 32],
        id: u64,
        result: Result<Value, (i64, String)>,
    ) -> Vec<Out> {
        let value = match result {
            Ok(result) => rpc_result(id, result),
            Err((code, message)) => rpc_error(id, code, &message),
        };
        self.send(*topic, &value, 1109, 300).into_iter().collect()
    }

    /// A request of ours on `topic`: a fresh id ([`Self::fresh_id`]) and the sealed message
    /// (`Ok(None)`: the topic has no key).
    fn request(
        &mut self,
        topic: [u8; 32],
        (method, params): (&str, Value),
        (tag, ttl): (u32, u32),
        now_ms: u64,
    ) -> Result<Option<Out>, NotSent> {
        let id = self.fresh_id(now_ms).ok_or(NotSent)?;
        self.publish(topic, &rpc_request(id, method, params), tag, ttl)
    }

    /// `wc_sessionEvent` (`chainChanged` data = the chain id number; `accountsChanged` data = the
    /// CAIP-10 accounts of the chain).
    pub fn emit(&mut self, topic: &[u8; 32], name: &str, chain_id: u64, now_ms: u64) -> Vec<Out> {
        let Some(session) = self.session(topic) else {
            return Vec::new();
        };
        let data = match name {
            "chainChanged" => json_u64(chain_id),
            _ => Value::Array(
                session
                    .accounts
                    .iter()
                    .map(|a| {
                        json_str(&format!(
                            "{}:0x{}",
                            chain_caip2(chain_id),
                            yw_core::hex::encode(a.as_bytes())
                        ))
                    })
                    .collect(),
            ),
        };
        let params = json_object(vec![
            (
                "event",
                json_object(vec![("name", json_str(name)), ("data", data)]),
            ),
            ("chainId", json_str(&chain_caip2(chain_id))),
        ]);
        self.request(*topic, ("wc_sessionEvent", params), (1110, 300), now_ms)
            .unwrap_or(Some(Out::Notice(Notice::NotSent)))
            .into_iter()
            .collect()
    }

    /// `wc_sessionUpdate` with new accounts and/or chains. 2026-12-13 (A7-14, codex-rng F-03):
    /// the session takes them only once the update is built; when it cannot be (the random
    /// source failed) no chain or account is added, an account no longer listed still leaves
    /// (the narrowing holds without the dApp's word), and the user hears why.
    pub fn update(
        &mut self,
        topic: &[u8; 32],
        accounts: Option<Vec<Address>>,
        add_chain: Option<u64>,
        now: u64,
    ) -> Vec<Out> {
        let Some(mut next) = self.session(topic).cloned() else {
            return Vec::new();
        };
        if let Some(accounts) = accounts.filter(|a| !a.is_empty()) {
            next.accounts = accounts;
        }
        if let Some(chain) = add_chain
            && !next.chains.contains(&chain)
        {
            next.chains.push(chain);
        }
        let params = json_object(vec![("namespaces", next.namespaces())]);
        let sent = self.request(
            *topic,
            ("wc_sessionUpdate", params),
            (1104, 86_400),
            now.saturating_mul(1_000),
        );
        let Some(session) = self.sessions.iter_mut().find(|s| s.topic == *topic) else {
            return Vec::new();
        };
        if let Ok(sent) = sent {
            *session = next;
            let mut out: Vec<Out> = sent.into_iter().collect();
            out.push(Out::SessionsChanged);
            out
        } else {
            session.accounts.retain(|a| next.accounts.contains(a));
            if session.accounts.is_empty() {
                // 2026-12-14 (A7-14 review): every account it named left (the grant's accounts were
                // replaced): a session with none is no state the store reads back, so the narrowing to
                // nothing is a disconnect (`wc_sessionDelete` if it can be built, the session gone
                // either way). Before, the session was kept with no account and vanished silently at
                // the next start.
                return self.disconnect(topic, now);
            }
            vec![Out::Notice(Notice::NotSent), Out::SessionsChanged]
        }
    }

    /// `wc_sessionUpdate` of a narrowing already made (chains removed): it holds whether or not
    /// the update could be built.
    fn send_update(&mut self, topic: &[u8; 32], now: u64) -> Vec<Out> {
        let Some(session) = self.session(topic) else {
            return Vec::new();
        };
        let params = json_object(vec![("namespaces", session.namespaces())]);
        let mut out: Vec<Out> = self
            .request(
                *topic,
                ("wc_sessionUpdate", params),
                (1104, 86_400),
                now.saturating_mul(1_000),
            )
            .unwrap_or(Some(Out::Notice(Notice::NotSent)))
            .into_iter()
            .collect();
        out.push(Out::SessionsChanged);
        out
    }

    /// Chains no longer registered leave every session (`wc_sessionUpdate`); a session left
    /// without a chain is disconnected (spec/13 §5.2). `registered` is the wallet's registered
    /// EVM chains (blocked ones included: a blocked chain is refused per request, not dropped).
    pub fn prune_chains(&mut self, registered: &[u64], now: u64) -> Vec<Out> {
        let mut out = Vec::new();
        let stale: Vec<[u8; 32]> = self
            .sessions
            .iter()
            .filter(|s| s.chains.iter().any(|c| !registered.contains(c)))
            .map(|s| s.topic)
            .collect();
        for topic in stale {
            let Some(session) = self.sessions.iter_mut().find(|s| s.topic == topic) else {
                continue;
            };
            session.chains.retain(|c| registered.contains(c));
            if session.chains.is_empty() {
                out.extend(self.disconnect(&topic, now));
            } else {
                out.extend(self.send_update(&topic, now));
            }
        }
        out
    }

    /// `wc_sessionExtend` to now + 7 days. 2026-12-13 (A7-14, codex-rng F-03): the new expiry is
    /// kept only once the extend is built; before, it was kept even when the message was not.
    pub fn extend(&mut self, topic: &[u8; 32], now: u64) -> Vec<Out> {
        if self.session(topic).is_none() {
            return Vec::new();
        }
        let expiry = now + SESSION_TTL_S;
        let params = json_object(vec![("expiry", json_u64(expiry))]);
        let sent = self.request(
            *topic,
            ("wc_sessionExtend", params),
            (1106, 86_400),
            now.saturating_mul(1_000),
        );
        match sent {
            Ok(sent) => {
                if let Some(session) = self.sessions.iter_mut().find(|s| s.topic == *topic) {
                    session.expiry = expiry;
                }
                let mut out: Vec<Out> = sent.into_iter().collect();
                out.push(Out::SessionsChanged);
                out
            }
            Err(NotSent) => vec![Out::Notice(Notice::NotSent)],
        }
    }

    /// Our disconnect: `wc_sessionDelete` (6000 user disconnected), then the session is dropped
    /// (also when the delete could not be built: the session ends here whatever the dApp hears).
    pub fn disconnect(&mut self, topic: &[u8; 32], now: u64) -> Vec<Out> {
        if self.session(topic).is_none() {
            return Vec::new();
        }
        let params = json_object(vec![
            ("code", json_u64(6_000)),
            ("message", json_str("User disconnected.")),
        ]);
        let mut out: Vec<Out> = self
            .request(
                *topic,
                ("wc_sessionDelete", params),
                (1112, 86_400),
                now.saturating_mul(1_000),
            )
            .unwrap_or(Some(Out::Notice(Notice::NotSent)))
            .into_iter()
            .collect();
        out.extend(self.drop_session(topic));
        out
    }
    fn drop_session(&mut self, topic: &[u8; 32]) -> Vec<Out> {
        self.settling.retain(|entry| entry.topic != *topic);
        let before = self.sessions.len();
        self.sessions.retain(|s| s.topic != *topic);
        if before == self.sessions.len() {
            return Vec::new();
        }
        vec![
            Out::Unsubscribe(*topic),
            Out::Ended(*topic),
            Out::SessionsChanged,
        ]
    }

    /// Expiry of sessions, proposals and pairings; sessions the dApp never confirmed end.
    pub fn tick(&mut self, now: u64) -> Vec<Out> {
        let mut out = Vec::new();
        let expired: Vec<[u8; 32]> = self
            .sessions
            .iter()
            .filter(|s| s.expiry <= now)
            .map(|s| s.topic)
            .collect();
        for topic in expired {
            out.extend(self.drop_session(&topic));
        }
        // Approved, but the dApp never answered the settle nor used the session within
        // SETTLE_ACK_S of the settle reaching the relay (its tab closed, its SDK dropped the
        // settle): a dead "connected" session and grant would otherwise stay for 7 days.
        let unconfirmed: Vec<[u8; 32]> = self
            .settling
            .iter()
            .filter(|entry| {
                entry
                    .since
                    .is_some_and(|since| now >= since.saturating_add(SETTLE_ACK_S))
            })
            .map(|entry| entry.topic)
            .collect();
        for topic in unconfirmed {
            let ended = self.disconnect(&topic, now);
            self.settling.retain(|entry| entry.topic != topic);
            if !ended.is_empty() {
                out.extend(ended);
                out.push(Out::Notice(Notice::Unconfirmed));
            }
        }
        self.last_now = self.last_now.max(now);
        let lapsed: Vec<[u8; 32]> = self
            .proposals
            .iter()
            .filter(|p| p.view.expiry <= now)
            .map(|p| p.pairing_topic)
            .collect();
        for pairing in lapsed {
            self.cool_down(pairing);
        }
        self.proposals.retain(|p| p.view.expiry > now);
        self.cooldowns.retain(|(_, until)| *until > now);
        let gone: Vec<[u8; 32]> = self
            .pairings
            .iter()
            .filter(|p| {
                p.expiry <= now && !self.proposals.iter().any(|q| q.pairing_topic == p.topic)
            })
            .map(|p| p.topic)
            .collect();
        for topic in gone {
            // A pairing no proposal ever came on (the dApp closed, a Project ID problem on its
            // side): the panel stops saying it is waiting.
            let unused = self
                .pairings
                .iter()
                .any(|p| p.topic == topic && p.proposals == 0 && !p.settled);
            self.pairings.retain(|p| p.topic != topic);
            out.push(Out::Unsubscribe(topic));
            if unused {
                out.push(Out::Notice(Notice::PairingExpired));
            }
        }
        out.extend(self.retire_settled());
        out
    }
}
