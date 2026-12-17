//! The browser bridge (spec/05, M5): envelope v1, dApp parameter rules, the per-connection
//! dispatcher with its permission/chain state and the read workers. The platform runs the
//! named-pipe transport (yw-app `browser::server`) and drives this module.
//! (2026-11-17, S2 E3: before, this module was yw-app `browser` and also held the pipe server,
//! which stayed in yw-app when the rest moved here.)
//!
//! Thread model (spec/05 §8.3–§8.4, spec/04 §1.2): the platform's server gives each pipe
//! connection a reader thread
//! ([`BrowserCore::handle_frame`] — answers "immediate" methods from memory, never waits for RPC
//! or approvals) and a writer thread (assigns the outbound `sequence`); reads go to
//! [`read::run_worker`] threads; approval-class requests go to the UI thread as
//! [`DappEvent::Request`]. The UI owns meta; grants changed by the reader thread (revoke,
//! chain switch) are mirrored to meta through [`DappEvent::GrantChanged`].
//!
//! (2026-12-05 A4-3, spec/15 §7.6) [`router`] is the Android document router: the extension
//! background router's limits, deadlines and envelope building in Rust, in front of the same
//! [`BrowserCore`]. Windows keeps the extension's router; the shared golden
//! `extension/native-host/v1-router.golden.json` keeps the two the same.
//!
//! (2026-12-05 A4-8, spec/15 §7.1–§7.4) [`tab`] holds the in-app browser's own texts, which the
//! Android shell sends to `:browser` (no text lives there).
//!
//! (2026-12-17, spec/15 §7.1, §18 144) [`history`] holds the in-app browser's visited origins,
//! which its address bar suggests.

pub mod bookmark;
pub mod chain_params;
pub mod dispatch;
pub mod envelope;
pub mod grants;
pub mod history;
pub mod params;
pub mod read;
pub mod router;
pub mod tab;

use yw_core::evm::address::Address;
use yw_core::evm::chain::ChainInfo;
use yw_core::policy::{BrowserOrigin, Method};
use yw_json::Value;
use yw_platform::http::HttpsUrl;

pub use dispatch::BrowserCore;
use envelope::{BrowserEvent, CompatMode, Correlation, Id16, Id32};
use params::TxParams;

/// Test clock shared by the dispatcher and `WalletConnect` worker unit tests: monotonic time from
/// `Instant`, offset by a day so a fresh clock never reads near zero. Never used in production,
/// which keeps the Windows `SystemClock` (yw-app `system_clock`).
/// (2026-11-17, spec/15 §11.4 S2 E2: moved here from `flow::evm`, which moved to yw-engine, where
/// a `cfg(test)` item is not visible to these tests; both users move to yw-engine in E3. Before
/// the P5–P8 review the two test modules each had a copy.)
/// Wall time is a fixed day (2026-11-17T00:00:00Z) plus the elapsed time. (2026-11-17, S2 E3:
/// before, it was `SystemTime::now()`, which the yw-engine clippy policy forbids, spec/01 §5.1;
/// the tests that compare with it read this clock.)
#[cfg(test)]
pub(crate) struct StdClock(pub(crate) std::time::Instant);

#[cfg(test)]
impl yw_platform::Clock for StdClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.0.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .saturating_add(86_400_000)
    }

    fn now_unix_ms(&self) -> u64 {
        u64::try_from(self.0.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .saturating_add(1_794_873_600_000)
    }

    fn sleep_ms(&self, ms: u64) {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
}

/// The pinned extension id file, compiled in (spec/05 §2.3).
const EXTENSION_ID_FILE: &str = include_str!("../../../../extension/extension-id.txt");

/// The pinned extension id (32 `a`–`p`), `None` if the file is malformed.
#[must_use]
pub fn pinned_extension_id() -> Option<&'static str> {
    let id = EXTENSION_ID_FILE.trim_end();
    (id.len() == 32 && id.bytes().all(|byte| (b'a'..=b'p').contains(&byte))).then_some(id)
}

/// `chrome-extension://<id>/`.
#[must_use]
pub fn pinned_origin() -> Option<String> {
    pinned_extension_id().map(|id| format!("chrome-extension://{id}/"))
}

/// Read deadline (D23).
pub const READ_DEADLINE_MS: u64 = 60_000;
/// Connect/signing deadline including unlock and review (D23).
pub const INTERACTIVE_DEADLINE_MS: u64 = 600_000;
/// Hello wait after a connection (spec/05 §8.2).
pub const HELLO_TIMEOUT_MS: u64 = 2_000;
/// Token refill per document per second.
pub const RATE_PER_DOCUMENT: u32 = 20;
/// Token bucket capacity and initial value.
pub const RATE_BURST: u32 = 40;
/// Reads waiting or running per document.
pub const MAX_READS_PER_DOCUMENT: usize = 64;
/// Reads waiting or running overall.
pub const MAX_READS_GLOBAL: usize = 256;
/// Reads waiting or running for one origin that is not connected (no grant while unlocked), over
/// all its documents: one site cannot take every global read slot (spec/05 §8.4).
pub const MAX_READS_PER_UNCONNECTED_ORIGIN: usize = 64;
/// Documents of one origin in the document table: a site churning activations evicts its own
/// oldest documents, not other sites' (spec/05 §4.8).
pub const MAX_DOCUMENTS_PER_ORIGIN: usize = 64;
/// After the user dismisses the unlock window opened for dApp requests (`나중에`), approval-class
/// requests that would open it again from origins not connected at lock time are rejected (4001)
/// for this long instead of popping the window (spec/05 §4.4).
pub const UNLOCK_PROMPT_COOLDOWN_MS: u64 = 30_000;
/// Read worker threads.
pub const READ_WORKERS: usize = 4;
/// Approval items per origin (shared with the UI queue).
pub const MAX_APPROVALS_PER_ORIGIN: usize = crate::approval::MAX_APPROVALS_PER_ORIGIN;
/// Approval items overall.
pub const MAX_APPROVALS_GLOBAL: usize = crate::approval::MAX_APPROVALS_GLOBAL;
/// Document table bound (LRU).
pub const MAX_DOCUMENTS: usize = 512;
/// Origin chain cache bound (LRU, spec/05 §4.3).
pub const MAX_CHAIN_CACHE: usize = 512;
/// Largest serialized read result (1 MiB − 4 KiB, spec/05 §3.5).
pub const MAX_RESULT_BYTES: usize = 1_044_480;
/// `eth_getLogs` range bound.
pub const MAX_LOGS_BLOCK_RANGE: u64 = params::MAX_LOGS_BLOCK_RANGE;
/// Block-number cache age for one-sided `eth_getLogs` ranges.
pub const LOGS_BLOCK_CACHE_MS: u64 = 12_000;

/// A pipe connection id (process-local).
pub type ConnId = u64;

/// The request a response belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Reply {
    /// Connection.
    pub conn: ConnId,
    /// Correlation of the request.
    pub correlation: Correlation,
}

impl Reply {
    /// The pending-table key.
    #[must_use]
    pub const fn key(&self) -> RequestKey {
        RequestKey {
            conn: self.conn,
            activation: self.correlation.activation_nonce,
            request: self.correlation.request_id,
        }
    }
}

/// `(connection, activationNonce, requestId)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RequestKey {
    /// Connection.
    pub conn: ConnId,
    /// Document activation.
    pub activation: Id32,
    /// Request id.
    pub request: Id16,
}

/// A frame for a connection's writer thread (it assigns `sequence`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outbound {
    /// A response.
    Response {
        /// Request correlation.
        correlation: Correlation,
        /// Result or error.
        body: Result<Value, yw_core::policy::ProviderError>,
    },
    /// An event.
    Event {
        /// The connection's last request session.
        session_id: Id32,
        /// Target document.
        activation_nonce: Id32,
        /// Event.
        event: BrowserEvent,
    },
}

/// Where a connection's outbound frames go (the writer channel; tests record them).
pub trait Outlet: Send {
    /// Queues a frame; `false` when the writer is gone.
    fn send(&self, outbound: Outbound) -> bool;
}

impl Outlet for std::sync::mpsc::Sender<Outbound> {
    fn send(&self, outbound: Outbound) -> bool {
        Self::send(self, outbound).is_ok()
    }
}

/// The vault state as the dispatcher needs it (spec/05 §4.4, D30).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultView {
    /// Before the first load result: requests needing the wallet wait like `Locked`.
    Starting,
    /// No wallet: account methods 4100, `eth_accounts` `[]`.
    NoVault,
    /// Locked (also unlocking / passphrase steps): wait for the unlock window.
    Locked,
    /// Backup not confirmed: connect and signing 4100.
    BackupPending,
    /// Unlocked: grants known.
    Unlocked,
    /// Unlocked with a BIP39 passphrase that failed its check value (`Wallet::passphrase_unverified`,
    /// spec/02 §7.5): no grants (meta stays in memory), reads continue, connect and signing
    /// requests end 4100 `ProviderError::PassphraseUnverified`.
    PassphraseUnverified,
    /// Damaged vault or shutting down: like `NoVault`.
    Unavailable,
}

/// A registered EVM chain for the dispatcher and read workers.
#[derive(Clone)]
pub struct ChainEntry {
    /// Definition (with the pinned genesis if any).
    pub info: ChainInfo,
    /// `rpc:eip155:<chainId>` URL (secret, D13), `None` = no endpoint.
    pub url: Option<HttpsUrl>,
}

impl core::fmt::Debug for ChainEntry {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "ChainEntry(eip155:{})", self.info.chain_id)
    }
}

/// The UI-owned part of the dispatcher state (replaced as a whole by the UI thread).
#[derive(Clone, Debug)]
pub struct WalletView {
    /// Vault state.
    pub vault: VaultView,
    /// Registered EVM chains (built-ins + user chains, spec/05 §4.3).
    pub chains: Vec<ChainEntry>,
    /// `RpcMismatch` chains (blocked: switch 4901, reads 4901).
    pub blocked: Vec<u64>,
    /// `settings.json` `evmChainId`.
    pub evm_chain_id: u64,
    /// `allowLocalhostDapps`.
    pub allow_localhost: bool,
    /// The settings Solana cluster (SIWS `Chain ID`, approval binding).
    pub sol_cluster: yw_core::sol::SolCluster,
    /// The settings Bitcoin network (`btc_getNetwork`; grants of another network are unused).
    pub btc_network: yw_core::btc::BtcNetwork,
    /// settings `bitcoin.enabled`: when off, `btc_*` requests other than `btc_getNetwork` and
    /// `btc_disconnect` end 4100 `BtcDisabled` (spec/05 §4.9).
    pub btc_enabled: bool,
    /// The Solana public keys dApps may use now (the visible accounts, `Wallet::sol_dapp_rows`;
    /// empty while locked): a grant naming another key is not used (spec/05 §4.9).
    pub sol_accounts: Vec<[u8; 32]>,
    /// The Bitcoin addresses dApps may use now on `btc_network` (`Wallet::btc_dapp_rows`; empty
    /// while locked): a grant with any other address is not used.
    pub btc_accounts: Vec<String>,
}

impl Default for WalletView {
    fn default() -> Self {
        Self {
            vault: VaultView::Starting,
            chains: Vec::new(),
            blocked: Vec::new(),
            evm_chain_id: yw_core::evm::chain::SEPOLIA,
            allow_localhost: false,
            sol_cluster: yw_core::sol::SolCluster::Devnet,
            btc_network: yw_core::btc::BtcNetwork::Testnet4,
            btc_enabled: false,
            sol_accounts: Vec::new(),
            btc_accounts: Vec::new(),
        }
    }
}

impl WalletView {
    /// Whether `chain_id` is registered.
    #[must_use]
    pub fn registered(&self, chain_id: u64) -> bool {
        self.chains
            .iter()
            .any(|entry| entry.info.chain_id == chain_id)
    }

    /// The entry of a registered chain.
    #[must_use]
    pub fn chain(&self, chain_id: u64) -> Option<&ChainEntry> {
        self.chains
            .iter()
            .find(|entry| entry.info.chain_id == chain_id)
    }

    /// Whether a Solana grant names a key dApps may use now.
    #[must_use]
    pub fn sol_usable(&self, grant: &yw_core::policy::SolGrant) -> bool {
        self.sol_accounts.contains(&grant.public)
    }

    /// Whether a Bitcoin grant may be used now: Bitcoin on, the settings network, and every
    /// address still one of the wallet's (a grant with a missing address is not used at all).
    #[must_use]
    pub fn btc_usable(&self, grant: &yw_core::policy::BtcGrant) -> bool {
        self.btc_enabled
            && grant.network == self.btc_network
            && grant
                .addresses
                .iter()
                .all(|entry| self.btc_accounts.contains(&entry.address))
    }
}

/// What an approval-class request asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SiteKind {
    /// `eth_requestAccounts` (window only when not connected).
    RequestAccounts,
    /// `wallet_requestPermissions` (always a window).
    RequestPermissions,
    /// `wallet_revokePermissions` without a wallet session (no vault, backup pending): refused
    /// 4100 before the queue. Unlocked and locked revokes are answered by the dispatcher (a
    /// locked one is remembered for the unlock, spec/05 §4.4); the UI handling stays for safety.
    Revoke,
    /// `eth_sendTransaction`.
    Send(Box<TxParams>),
    /// `personal_sign`.
    PersonalSign {
        /// Account.
        account: Address,
        /// Message bytes.
        message: Vec<u8>,
    },
    /// `eth_signTypedData_v4` (already validated against the origin chain).
    TypedData {
        /// Account.
        account: Address,
        /// Source bytes.
        source: Vec<u8>,
        /// The object.
        value: Value,
    },
    /// `sol_connect` (window: pick one Solana account).
    SolConnect,
    /// `btc_requestAccounts` (window: one address per purpose).
    BtcConnect(Vec<yw_core::policy::BtcPurpose>),
    /// `sol_signMessage` / `sol_signIn` (the SIWS text already built from the validated input).
    SolSign {
        /// Signing account (a granted one).
        public: [u8; 32],
        /// Message bytes.
        message: Vec<u8>,
        /// `sol_signIn`.
        sign_in: bool,
    },
    /// `sol_signTransaction` / `sol_signAllTransactions` / `sol_signAndSendTransaction` (spec/07
    /// §20): the dApp's transactions, already parsed with `public` as a signer.
    SolTx {
        /// Signing account (a granted one).
        public: [u8; 32],
        /// The cluster the request is bound to: the dApp's `chain`, else the wallet's cluster
        /// when it arrived. The preflight, the preview and the draft use it, and refuse it once
        /// it is no longer the wallet's cluster (spec/05 §3.6, -32602).
        cluster: yw_core::sol::SolCluster,
        /// The wire transactions, in request order.
        txs: Vec<Vec<u8>>,
        /// Sign only or sign and send.
        mode: yw_core::sol::dapp::SolTxMode,
        /// `sol_signAllTransactions` (answered with a list).
        batch: bool,
        /// Send options (default for sign-only).
        options: yw_core::sol::dapp::SolSendOptions,
    },
    /// `btc_signMessage`.
    BtcSign {
        /// Signing address (a granted one).
        address: String,
        /// Message bytes (UTF-8).
        message: Vec<u8>,
        /// Requested protocol, `None` = the address type's default.
        protocol: Option<yw_core::btc::msgsign::BtcMessageProtocol>,
    },
}

impl SiteKind {
    /// Connect-window requests (`-32002` duplicates, spec/05 §4.2-1).
    #[must_use]
    pub const fn is_connect(&self) -> bool {
        matches!(
            self,
            Self::RequestAccounts
                | Self::RequestPermissions
                | Self::SolConnect
                | Self::BtcConnect(_)
        )
    }

    /// The chain family (grants, revocation and duplicate-window checks are per family).
    #[must_use]
    pub const fn family(&self) -> yw_core::policy::Family {
        match self {
            Self::SolConnect | Self::SolSign { .. } | Self::SolTx { .. } => {
                yw_core::policy::Family::Solana
            }
            Self::BtcConnect(_) | Self::BtcSign { .. } => yw_core::policy::Family::Bitcoin,
            _ => yw_core::policy::Family::Evm,
        }
    }

    /// Signing requests (spec/05 §4.5: revoked while waiting → 4100).
    #[must_use]
    pub const fn is_signing(&self) -> bool {
        matches!(
            self,
            Self::Send(_)
                | Self::PersonalSign { .. }
                | Self::TypedData { .. }
                | Self::SolSign { .. }
                | Self::SolTx { .. }
                | Self::BtcSign { .. }
        )
    }
}

/// A request for the UI approval queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteRequest {
    /// Where to answer.
    pub reply: Reply,
    /// Origin.
    pub origin: BrowserOrigin,
    /// The origin chain at request time (spec/05 §4.3: used even if the chain changes later).
    pub chain_id: u64,
    /// Request deadline (monotonic ms, spec/05 §6.4).
    pub deadline_ms: u64,
    /// Method (logs).
    pub method: Method,
    /// What to do.
    pub kind: SiteKind,
    /// The extension compatibility mode of the requesting page (spec/05 §2.12): a badge in the
    /// connect and approval windows only, the origin above stays the real site.
    pub compat_mode: Option<CompatMode>,
}

/// A grant change made by the reader thread that the UI must persist in meta.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantChange {
    /// `wallet_switchEthereumChain` while connected and unlocked.
    Chain(u64),
    /// `wallet_revokePermissions` while unlocked.
    Revoked,
    /// `sol_disconnect` while unlocked.
    SolRevoked,
    /// `btc_disconnect` while unlocked.
    BtcRevoked,
}

/// Events for the UI thread.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DappEvent {
    /// An approval-class request.
    Request(Box<SiteRequest>),
    /// An approval-class request was cancelled (extension cancel or connection closed): close
    /// its window or drop it from the queue, no response.
    Cancel(RequestKey),
    /// A connection closed with these approval-class requests pending, in request-id order: each
    /// is cancelled like [`DappEvent::Cancel`], the waiting ones first in this order and the
    /// shown one last, so no next window opens only to close (2026-12-05 A4-4, spec/15 §18 10;
    /// never empty). Since 2026-12-07 (android-a4 phase review, spec/15 §18 110 (1)) also the
    /// requests the Android document router ends in one step (a document's end,
    /// [`BrowserCore::handle_cancels`]).
    Closed(Vec<RequestKey>),
    /// Persist a grant change.
    GrantChanged {
        /// Origin.
        origin: BrowserOrigin,
        /// Change.
        change: GrantChange,
    },
    /// A connect the dispatcher refused at once for a reason the user can fix in the app
    /// (Bitcoin off, spec/05 §4.9): the app says where. Sent for a connect request only, never
    /// for the silent account reads, and only while a wallet exists.
    ConnectRefused {
        /// Origin.
        origin: BrowserOrigin,
        /// The answer the page got.
        error: yw_core::policy::ProviderError,
    },
    /// A read worker checked a chain (999 first-use pin, blocked state).
    ChainChecked {
        /// Chain.
        chain_id: u64,
        /// Result.
        check: crate::flow::evm::ChainCheck,
    },
    /// The number of live pipe connections changed (status line).
    Connections(usize),
}

/// The UI side of the dispatcher (the event queue in the app, a recorder in tests).
pub trait DappSink: Send + Sync {
    /// Delivers an event; `false` when the queue is full.
    fn push(&self, event: DappEvent) -> bool;
}

/// The dApp answer of a finished queue item (spec/04 §3.1 table, spec/05 §5); `None` for
/// `Approved` (answered by the flow with the result) and `Cancelled` (no response).
#[must_use]
pub const fn outcome_error(
    outcome: crate::approval::QueueOutcome,
) -> Option<yw_core::policy::ProviderError> {
    use crate::approval::QueueOutcome;
    use yw_core::policy::ProviderError;
    match outcome {
        QueueOutcome::Approved | QueueOutcome::Cancelled => None,
        QueueOutcome::Rejected => Some(ProviderError::UserRejected),
        QueueOutcome::Expired => Some(ProviderError::Expired),
        QueueOutcome::TimedOut => Some(ProviderError::TimedOut),
        QueueOutcome::Revoked | QueueOutcome::NotReady => Some(ProviderError::Unauthorized),
        QueueOutcome::PassphraseUnverified => Some(ProviderError::PassphraseUnverified),
        QueueOutcome::TooManyPending => Some(ProviderError::TooManyPending),
        QueueOutcome::Shutdown => Some(ProviderError::ConnectionClosed),
    }
}
