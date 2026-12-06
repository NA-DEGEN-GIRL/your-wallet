//! The Android document router (spec/15 §7.6, spec/05 §2.8): the extension background router
//! (`extension/src/background-core.js`) ported to Rust for the in-app browser, whose page bridge
//! runs in the page's own JS world and is not trusted.
//!
//! (2026-12-05 A4-3, spec/15 §7.6, §18 101, 주인 위임 결정(2026-11-26).) Windows keeps the
//! extension's own router; this one runs in the Android main process between the `:browser`
//! relay and [`BrowserCore`]. Same constants, error codes and texts, same steps in the same order
//! as `BackgroundRouter.handleRequest`; both are pinned by the shared golden
//! `extension/native-host/v1-router.golden.json` (spec/05 §10.3), which the JS and the Rust tests
//! run as the same scenarios.
//!
//! - **Documents.** One activation per document `(tab, generation)` ([`DocKey`]), made by
//!   [`DocumentRouter::connect`] with the origin the caller took from `WebView`'s
//!   `sourceOrigin` (never from a message). Its `activationNonce` is not a secret on Android
//!   (spec/15 §7.5): the page's world can read it; the bound is `(tab, generation, origin)`.
//!   At most [`MAX_ACTIVE_DOCUMENTS`]: a full table closes the idle document used longest ago, or
//!   refuses the new one. A newer generation of a tab ends the older one's activation; an older
//!   generation than one already seen for the tab is refused.
//! - **Requests.** The content→background messages of spec/05 §2.6 as JSON text, parsed with the
//!   exact key sets of `shared.parseContentMessage` and the `REQUEST` limits. Per document token
//!   bucket ([`RATE_PER_SECOND`], [`RATE_BURST`]; kept with the tab's newest generation, so a
//!   reconnect or a page `disconnect` of the same document does not refill it — 2026-12-05 A4-3
//!   review, spec/15 §18 101 (3)), [`MAX_PENDING_PER_DOCUMENT`] and
//!   [`MAX_GLOBAL_PENDING`], the envelope v1 built here (spec/05 §6.1) and checked against the
//!   `REQUEST` limits, then handed to the dispatcher ([`NativeLink::send`], in production
//!   [`BrowserCore::handle_frame`]), which applies its own spec/05 §8.4 limits after these, as on
//!   Windows. Deadlines [`READ_DEADLINE_MS`] / [`INTERACTIVE_DEADLINE_MS`]: on expiry the page
//!   gets -32603 `Request timed out.` and the dispatcher a `cancel` with reason `deadline`.
//! - **Answers.** The dispatcher's [`Outbound`] frames reach the router through [`RouterInbox`]
//!   (an [`Outlet`] queue with a doorbell) and are matched by `(activationNonce, requestId)` and
//!   the request's sequence; anything else is dropped. Page messages leave as [`PageOut`] for
//!   the caller to post to that document only.
//! - **Document ends.** (2026-12-07 android-a4 phase review, spec/15 §18 10·110 (1).) The
//!   `cancel` frames of every document one entry ends go to the dispatcher together
//!   ([`NativeLink::send_cancels`]), which ends their approvals as one batch: the shown window
//!   closes last and no next window of the same document opens only to close.
//! - **Compatibility mode.** (2026-12-07 android-a4 phase review, spec/05 §2.12 Android, spec/15
//!   §18 110 (2).) The page bridge runs in the page's world, so a request's `compatMode` is the
//!   page's word. With [`DocumentRouter::set_compat_modes`] (the Android host: the settings'
//!   modes) a mode that is not its family's there is dropped, so a page cannot put a badge the
//!   user did not choose on its windows.
//!
//! The router never blocks and never calls back into its caller: the inbox's doorbell must only
//! schedule a later [`DocumentRouter::pump`] (the dispatcher rings it while holding its own lock).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use yw_core::policy::{BrowserOrigin, Family, Method, ProviderError, Route};
use yw_json::{Limits, Number, Object, Value};

use super::envelope::{
    BrowserEvent, CompatMode, Id16, Id32, MAX_FRAME_BYTES, MAX_SAFE_INTEGER, NAMESPACE,
    PROTOCOL_VERSION, error_value, event_parts, valid_reason,
};
use super::{BrowserCore, ConnId, Outbound, Outlet};
/// The deadlines of spec/05 §2.8 step 6 and §6.4, the dispatcher's own (one value each).
pub use super::{INTERACTIVE_DEADLINE_MS, READ_DEADLINE_MS};
use crate::flow::evm::Clock;
use crate::settings::BrowserModes;
use crate::text::{json_object, json_str, json_u64};

/// Documents with an activation (`background-core.js` `MAX_ACTIVE_DOCUMENTS`).
pub const MAX_ACTIVE_DOCUMENTS: usize = 128;
/// Requests waiting for the dispatcher over all documents (`MAX_GLOBAL_PENDING`).
pub const MAX_GLOBAL_PENDING: usize = 512;
/// Requests waiting for the dispatcher per document (`MAX_PENDING_PER_DOCUMENT`).
pub const MAX_PENDING_PER_DOCUMENT: usize = 64;
/// Token refill per document per second (`RATE_PER_SECOND`; the dispatcher's own bucket is
/// [`super::RATE_PER_DOCUMENT`]).
pub const RATE_PER_SECOND: u64 = 40;
/// Token bucket capacity and start value (`RATE_BURST`; the dispatcher's is [`super::RATE_BURST`]).
pub const RATE_BURST: u64 = 80;
/// The cancel reason when a document ends without its own reason (`DEFAULT_DISCONNECT_REASON`).
pub const DEFAULT_DISCONNECT_REASON: &str = "content-port-disconnect";
/// The cancel reason of an evicted idle document.
pub const EVICTED_REASON: &str = "document-evicted";
/// The cancel reason of a page `cancel`.
pub const PAGE_CANCEL_REASON: &str = "page-cancel";
/// The cancel reason of an expired request.
pub const DEADLINE_REASON: &str = "deadline";
/// The cancel reason when a newer generation of the tab replaces the document (spec/15 §7.5: the
/// extension's `pagehide` → content `disconnect`).
pub const NAVIGATED_REASON: &str = "document-pagehide";
/// Dispatcher frames the inbox holds before it drops new ones (a dropped answer ends at its
/// deadline; at most [`MAX_GLOBAL_PENDING`] answers can be due at once, the rest are events).
pub const MAX_INBOX: usize = 8_192;
/// Tabs whose newest generation (and that document's token bucket) is remembered (only an
/// abusive relay comes near: the browser has at most 8 tabs, spec/15 §7.1). When full, tabs
/// without an activation are forgotten; at most [`MAX_ACTIVE_DOCUMENTS`] tabs have one, so that
/// always makes room.
pub const MAX_TRACKED_TABS: usize = 256;

// Forgetting the tabs without an activation always frees a slot (2026-12-05 A4-3 review: the
// "still full" refusal after it could never run and went).
const _: () = assert!(MAX_ACTIVE_DOCUMENTS < MAX_TRACKED_TABS);

/// A document: the tab and its document generation (spec/15 §7.5), both given by the relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DocKey {
    /// Tab id.
    pub tab: u64,
    /// Document generation of that tab.
    pub generation: u64,
}

/// What the router asks the caller to deliver to a document's bridge.
#[derive(Clone, PartialEq, Eq)]
pub enum PageOut {
    /// A background→content message of spec/05 §2.6 (`activated`, `response`, `event`) as JSON
    /// text, for this document only.
    Message {
        /// Document.
        doc: DocKey,
        /// JSON text.
        json: Vec<u8>,
    },
    /// The document's port is closed (refused or evicted): the bridge answers its waiting
    /// requests 4900 and connects again at its next request (spec/05 §2.7).
    Closed {
        /// Document.
        doc: DocKey,
    },
}

impl core::fmt::Debug for PageOut {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Results and payloads are dApp data (D28): lengths only.
        match self {
            Self::Message { doc, json } => write!(formatter, "Message({doc:?}, {} B)", json.len()),
            Self::Closed { doc } => write!(formatter, "Closed({doc:?})"),
        }
    }
}

/// The dispatcher side of the router (production: [`CoreLink`]; tests record frames).
pub trait NativeLink: Send {
    /// Delivers one envelope v1 frame (a `request` or a `cancel`).
    fn send(&self, frame: &[u8]);
    /// Delivers the `cancel` frames of one step that ended documents (a document's end, a closed
    /// tab, a lost link), in order. The default sends them one by one; [`CoreLink`] hands them to
    /// the dispatcher together, so their approvals end as one batch (2026-12-07 android-a4 phase
    /// review, spec/15 §18 10·110 (1)).
    fn send_cancels(&self, frames: &[Vec<u8>]) {
        for frame in frames {
            self.send(frame);
        }
    }
    /// Whether the dispatcher still takes requests (`false` once stopped: 4900
    /// `Wallet is unavailable.`, like a native host that cannot be reached).
    fn available(&self) -> bool;
    /// The router is shutting down: release the connection.
    fn close(&self) {}
}

/// The dispatcher frames for the router: an [`Outlet`] queue and a doorbell.
#[derive(Clone)]
pub struct RouterInbox {
    queue: Arc<Mutex<VecDeque<Outbound>>>,
    bell: Arc<dyn Fn() + Send + Sync>,
}

impl core::fmt::Debug for RouterInbox {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("RouterInbox")
    }
}

impl RouterInbox {
    /// An inbox whose `bell` is rung after every queued frame. The bell runs on the
    /// dispatcher's thread while it holds its lock: it must only schedule a
    /// [`DocumentRouter::pump`], never run one.
    #[must_use]
    pub fn new(bell: Arc<dyn Fn() + Send + Sync>) -> Self {
        Self {
            queue: Arc::new(Mutex::new(VecDeque::new())),
            bell,
        }
    }

    fn lock(&self) -> MutexGuard<'_, VecDeque<Outbound>> {
        self.queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn take(&self) -> Option<Outbound> {
        self.lock().pop_front()
    }
}

impl Outlet for RouterInbox {
    fn send(&self, outbound: Outbound) -> bool {
        let queued = {
            let mut queue = self.lock();
            let room = queue.len() < MAX_INBOX;
            if room {
                queue.push_back(outbound);
            }
            room
        };
        if queued {
            (self.bell)();
        }
        queued
    }
}

/// The production [`NativeLink`]: one [`BrowserCore`] connection for the router's life.
pub struct CoreLink {
    core: Arc<BrowserCore>,
    conn: ConnId,
}

impl core::fmt::Debug for CoreLink {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "CoreLink({})", self.conn)
    }
}

impl CoreLink {
    /// Opens a dispatcher connection whose answers and events go to `inbox`.
    #[must_use]
    pub fn open(core: Arc<BrowserCore>, inbox: &RouterInbox) -> Self {
        let conn = core.open_connection(Box::new(inbox.clone()));
        Self { core, conn }
    }
}

impl NativeLink for CoreLink {
    fn send(&self, frame: &[u8]) {
        self.core.handle_frame(self.conn, frame);
    }

    fn send_cancels(&self, frames: &[Vec<u8>]) {
        self.core.handle_cancels(self.conn, frames);
    }

    fn available(&self) -> bool {
        !self.core.is_stopped()
    }

    fn close(&self) {
        self.core.close_connection(self.conn);
    }
}

/// Source of the 32-byte identifiers (`activationNonce`, `channelNonce`, `sessionId`,
/// `profileInstallId`); `None` when no randomness is available.
pub type IdSource = Box<dyn FnMut() -> Option<[u8; 32]> + Send>;

/// The OS CSPRNG as an [`IdSource`].
#[must_use]
pub fn os_ids() -> IdSource {
    Box::new(|| {
        let mut bytes = [0_u8; 32];
        yw_core::entropy::fill_random(&mut bytes).ok()?;
        Some(bytes)
    })
}

/// Fixed configuration of a router.
pub struct RouterConfig {
    /// The extension id the dispatcher is pinned to (its `context.extensionId` rule; on Android
    /// the router stands in for the extension, so the value carries no meaning).
    pub extension_id: String,
    /// Time.
    pub clock: Arc<dyn Clock>,
    /// Identifiers.
    pub ids: IdSource,
}

impl core::fmt::Debug for RouterConfig {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("RouterConfig")
    }
}

#[derive(Clone, Copy, Debug)]
struct Record {
    id: Id16,
    sequence: u64,
    due_ms: u64,
}

struct Activation {
    nonce: Id32,
    channel: Id32,
    origin: BrowserOrigin,
    /// In arrival order (= sequence order).
    pending: Vec<Record>,
    last_used: u64,
    created: u64,
}

/// What is remembered of a tab: its newest generation and that document's token bucket.
///
/// (2026-12-05 A4-3 review, spec/15 §7.6, §18 101 (3).) The bucket belongs to the document, not
/// to its activation: on Android the bridge runs in the page's world, so the page itself can end
/// an activation (`disconnect`) and connect again. Before, every activation started with a full
/// bucket, so a page that reconnected in a loop sent any number of requests at one instant.
/// A newer generation (a navigation) starts a full bucket, as a new document does on Windows.
struct TabMemory {
    generation: u64,
    /// Tokens × 1000.
    milli_tokens: u64,
    tokens_at: u64,
}

/// A page message after its key and value checks (`shared.parseContentMessage`).
enum ContentMessage {
    Request {
        id: Id16,
        method: String,
        params: Value,
        compat: Option<CompatMode>,
    },
    Cancel {
        id: Id16,
    },
    Disconnect {
        reason: String,
    },
}

/// The document router (module docs).
pub struct DocumentRouter<L: NativeLink> {
    link: L,
    inbox: RouterInbox,
    clock: Arc<dyn Clock>,
    ids: IdSource,
    extension_id: String,
    profile_install_id: Id32,
    session_id: Id32,
    out_sequence: u64,
    docs: HashMap<DocKey, Activation>,
    by_nonce: HashMap<Id32, DocKey>,
    tabs: HashMap<u64, TabMemory>,
    pending_count: usize,
    use_counter: u64,
    created_counter: u64,
    closed: bool,
    out: Vec<PageOut>,
    /// The `cancel` frames of the documents the current step ended, sent together at its end
    /// ([`NativeLink::send_cancels`]; 2026-12-07 android-a4 phase review, spec/15 §18 110 (1)).
    ending: Vec<Vec<u8>>,
    /// The compatibility modes a request's `compatMode` must equal (`None`: the page's word, as
    /// the extension's router takes the content script's; module docs, "Compatibility mode").
    compat_modes: Option<BrowserModes>,
}

impl<L: NativeLink> core::fmt::Debug for DocumentRouter<L> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            formatter,
            "DocumentRouter(documents {}, pending {})",
            self.docs.len(),
            self.pending_count
        )
    }
}

fn int_field(value: Option<&Value>) -> Option<u64> {
    value
        .and_then(Value::as_number)
        .and_then(Number::as_u64_allow_dot_zero)
}

fn exact_keys(object: &Object, keys: &[&str]) -> bool {
    object.len() == keys.len() && keys.iter().all(|key| object.get(key).is_some())
}

/// `shared.methodFamily`: by name prefix, for any string (an unknown method too).
fn prefix_family(method: &str) -> Family {
    if method.starts_with("sol_") {
        Family::Solana
    } else if method.starts_with("btc_") {
        Family::Bitcoin
    } else {
        Family::Evm
    }
}

/// Whether `mode` is the mode of its family in `modes` (`BrowserModes::words`: EVM, Solana,
/// Bitcoin).
fn mode_is_chosen(modes: BrowserModes, mode: CompatMode) -> bool {
    let slot = match mode.family() {
        Family::Evm => 0,
        Family::Solana => 1,
        Family::Bitcoin => 2,
    };
    modes.words().split(',').nth(slot) == Some(mode.as_str())
}

/// The keys every content→background message has.
const BASE: [&str; 4] = ["namespace", "version", "kind", "activationNonce"];

/// `shared.parseContentMessage` over JSON text.
fn parse_content(bytes: &[u8], nonce: &Id32) -> Option<ContentMessage> {
    let value = yw_json::parse(bytes, &Limits::REQUEST).ok()?;
    let object = value.as_object()?;
    if object.get("namespace").and_then(Value::as_str) != Some(NAMESPACE)
        || int_field(object.get("version")) != Some(PROTOCOL_VERSION)
        || object.get("activationNonce").and_then(Value::as_str) != Some(nonce.hex().as_str())
    {
        return None;
    }
    let id = || {
        object
            .get("id")
            .and_then(Value::as_str)
            .and_then(Id16::parse)
    };
    let reason = || {
        object
            .get("reason")
            .and_then(Value::as_str)
            .filter(|reason| valid_reason(reason))
    };
    match object.get("kind").and_then(Value::as_str)? {
        "request" => {
            let keys = [BASE.as_slice(), &["id", "method", "params"]].concat();
            let with_compat = object.get("compatMode").is_some();
            let expected = keys.len() + usize::from(with_compat);
            if object.len() != expected || !keys.iter().all(|key| object.get(key).is_some()) {
                return None;
            }
            let method = object.get("method").and_then(Value::as_str)?;
            let params = object.get("params")?;
            if params.as_array().is_none() && params.as_object().is_none() {
                return None;
            }
            let compat = if with_compat {
                let mode = CompatMode::parse(object.get("compatMode").and_then(Value::as_str)?)?;
                if mode.family() != prefix_family(method) {
                    return None;
                }
                Some(mode)
            } else {
                None
            };
            Some(ContentMessage::Request {
                id: id()?,
                method: method.to_owned(),
                params: params.clone(),
                compat,
            })
        }
        "cancel" => {
            let keys = [BASE.as_slice(), &["id", "reason"]].concat();
            if !exact_keys(object, &keys) {
                return None;
            }
            reason()?;
            Some(ContentMessage::Cancel { id: id()? })
        }
        "disconnect" => {
            let keys = [BASE.as_slice(), &["reason"]].concat();
            if !exact_keys(object, &keys) {
                return None;
            }
            Some(ContentMessage::Disconnect {
                reason: reason()?.to_owned(),
            })
        }
        _ => None,
    }
}

/// `shared.validEvent` over a dispatcher event.
fn valid_event(event: &BrowserEvent) -> bool {
    match event {
        BrowserEvent::AccountsChanged(accounts) => accounts.len() <= 16,
        BrowserEvent::ChainChanged(chain_id) => *chain_id != 0,
        BrowserEvent::SolAccountsChanged(keys) => keys.len() <= 1,
        BrowserEvent::BtcAccountsChanged(addresses) => {
            addresses.len() <= 2
                && addresses.iter().all(|address| {
                    (14..=90).contains(&address.len())
                        && address.bytes().all(|byte| byte.is_ascii_alphanumeric())
                })
        }
    }
}

fn base_message(kind: &'static str, nonce: &Id32) -> Vec<(&'static str, Value)> {
    vec![
        ("namespace", json_str(NAMESPACE)),
        ("version", json_u64(PROTOCOL_VERSION)),
        ("kind", json_str(kind)),
        ("activationNonce", json_str(&nonce.hex())),
    ]
}

impl<L: NativeLink> DocumentRouter<L> {
    /// A router over `link`, whose dispatcher answers arrive in `inbox` (the same inbox the link
    /// was opened with). `None` when no identifier could be drawn.
    pub fn new(link: L, inbox: RouterInbox, mut config: RouterConfig) -> Option<Self> {
        let mut draw =
            || (config.ids)().and_then(|bytes| Id32::parse(&yw_core::hex::encode(&bytes)));
        let profile_install_id = draw()?;
        let session_id = draw()?;
        Some(Self {
            link,
            inbox,
            clock: config.clock,
            ids: config.ids,
            extension_id: config.extension_id,
            profile_install_id,
            session_id,
            out_sequence: 0,
            docs: HashMap::new(),
            by_nonce: HashMap::new(),
            tabs: HashMap::new(),
            pending_count: 0,
            use_counter: 0,
            created_counter: 0,
            closed: false,
            out: Vec::new(),
            ending: Vec::new(),
            compat_modes: None,
        })
    }

    /// Takes a request's `compatMode` only when it is the mode of its family in `modes` (the
    /// Android host passes the settings' modes, spec/05 §2.12 Android); any other is dropped and
    /// the request goes on without a badge. `None` (the default) takes the page's word, as the
    /// extension's router takes the content script's (the shared golden's scenarios).
    pub const fn set_compat_modes(&mut self, modes: Option<BrowserModes>) {
        self.compat_modes = modes;
    }

    /// Takes the page messages produced so far, in order.
    pub fn take_out(&mut self) -> Vec<PageOut> {
        std::mem::take(&mut self.out)
    }

    /// Documents with an activation.
    #[must_use]
    pub fn document_count(&self) -> usize {
        self.docs.len()
    }

    /// Requests waiting for the dispatcher.
    #[must_use]
    pub const fn pending_count(&self) -> usize {
        self.pending_count
    }

    /// Tabs whose newest generation and token bucket are remembered (at most
    /// [`MAX_TRACKED_TABS`]; 2026-12-06 A4-10: read by the Android host's bound checks).
    #[must_use]
    pub fn tracked_tabs(&self) -> usize {
        self.tabs.len()
    }

    /// Requests of `doc` waiting for the dispatcher.
    #[must_use]
    pub fn pending_of(&self, doc: DocKey) -> usize {
        self.docs
            .get(&doc)
            .map_or(0, |activation| activation.pending.len())
    }

    /// The activation nonce of `doc` (not a secret, spec/15 §7.5).
    #[must_use]
    pub fn activation_of(&self, doc: DocKey) -> Option<Id32> {
        self.docs.get(&doc).map(|activation| activation.nonce)
    }

    /// The monotonic time of the next deadline, if any request waits.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        self.docs
            .values()
            .flat_map(|activation| activation.pending.iter().map(|record| record.due_ms))
            .min()
    }

    fn issue(&mut self) -> Option<Id32> {
        for _ in 0..16 {
            let bytes = (self.ids)()?;
            let Some(candidate) = Id32::parse(&yw_core::hex::encode(&bytes)) else {
                continue;
            };
            if candidate != self.session_id
                && candidate != self.profile_install_id
                && !self.by_nonce.contains_key(&candidate)
                && !self
                    .docs
                    .values()
                    .any(|activation| activation.channel == candidate)
            {
                return Some(candidate);
            }
        }
        None
    }

    /// A port opened by `doc`'s bridge (`attachContent`). `origin` is the document's
    /// `sourceOrigin` as `WebView` gave it, already checked by the caller (spec/15 §7.2); the
    /// router never takes an origin from a message. On success the document gets `activated`;
    /// otherwise its port is closed ([`PageOut::Closed`]). A live activation of the same document
    /// is replaced (its waiting requests are cancelled, as a closed port's), a live older
    /// generation of the tab ends with reason `document-pagehide`, and an older generation than
    /// one seen for the tab is refused. A reconnect of the same document keeps its token bucket.
    pub fn connect(&mut self, doc: DocKey, origin: BrowserOrigin) -> bool {
        let connected = self.connect_inner(doc, origin);
        if !connected {
            self.out.push(PageOut::Closed { doc });
        }
        self.flush_ending();
        self.pump();
        connected
    }

    fn connect_inner(&mut self, doc: DocKey, origin: BrowserOrigin) -> bool {
        if self.closed || doc.tab > MAX_SAFE_INTEGER || doc.generation > MAX_SAFE_INTEGER {
            return false;
        }
        if self
            .tabs
            .get(&doc.tab)
            .is_some_and(|seen| doc.generation < seen.generation)
        {
            return false;
        }
        let older: Vec<DocKey> = self
            .docs
            .keys()
            .filter(|key| key.tab == doc.tab && key.generation < doc.generation)
            .copied()
            .collect();
        for key in older {
            self.detach(key, NAVIGATED_REASON);
        }
        if self.docs.contains_key(&doc) {
            self.detach(doc, DEFAULT_DISCONNECT_REASON);
        }
        if !self.tabs.contains_key(&doc.tab) && self.tabs.len() >= MAX_TRACKED_TABS {
            // Leaves at most `MAX_ACTIVE_DOCUMENTS` (< `MAX_TRACKED_TABS`) tabs: always room.
            let live: Vec<u64> = self.docs.keys().map(|key| key.tab).collect();
            self.tabs.retain(|tab, _| live.contains(tab));
        }
        let Some(nonce) = self.issue() else {
            return false;
        };
        // Reserve the nonce before the channel is drawn, so the two differ.
        self.by_nonce.insert(nonce, doc);
        let Some(channel) = self.issue() else {
            self.by_nonce.remove(&nonce);
            return false;
        };
        if self.docs.len() >= MAX_ACTIVE_DOCUMENTS && !self.evict_idle() {
            self.by_nonce.remove(&nonce);
            return false;
        }
        let now = self.clock.now_ms();
        // The same document keeps its bucket; a new tab or a newer generation starts full.
        if self
            .tabs
            .get(&doc.tab)
            .is_none_or(|seen| seen.generation != doc.generation)
        {
            self.tabs.insert(
                doc.tab,
                TabMemory {
                    generation: doc.generation,
                    milli_tokens: RATE_BURST * 1_000,
                    tokens_at: now,
                },
            );
        }
        self.use_counter = self.use_counter.saturating_add(1);
        self.created_counter = self.created_counter.saturating_add(1);
        self.docs.insert(
            doc,
            Activation {
                nonce,
                channel,
                origin,
                pending: Vec::new(),
                last_used: self.use_counter,
                created: self.created_counter,
            },
        );
        let message = json_object(base_message("activated", &nonce));
        self.out.push(PageOut::Message {
            doc,
            json: yw_json::to_vec(&message),
        });
        true
    }

    /// A message from `doc`'s bridge (JSON text) that `WebView` gave with `origin`: a
    /// `request`, `cancel` or `disconnect` of spec/05 §2.6 for this document's activation.
    /// Anything else — another document's nonce, another origin, an internal kind, an unknown
    /// or missing key — is dropped without an answer.
    pub fn receive(&mut self, doc: DocKey, origin: &BrowserOrigin, bytes: &[u8]) {
        let message = self
            .docs
            .get(&doc)
            .filter(|activation| activation.origin == *origin)
            .and_then(|activation| parse_content(bytes, &activation.nonce));
        match message {
            Some(ContentMessage::Request {
                id,
                method,
                params,
                compat,
            }) => self.request(doc, id, &method, params, compat),
            Some(ContentMessage::Cancel { id }) => self.cancel(doc, id, PAGE_CANCEL_REASON),
            Some(ContentMessage::Disconnect { reason }) => self.detach(doc, &reason),
            None => {}
        }
        self.flush_ending();
        self.pump();
    }

    /// `doc`'s port closed, its generation ended or its tab closed (spec/15 §7.5): its waiting
    /// requests are cancelled with `reason` (an invalid reason is `content-port-disconnect`), in
    /// one batch ([`NativeLink::send_cancels`]).
    pub fn disconnect(&mut self, doc: DocKey, reason: &str) {
        self.detach(doc, reason);
        self.flush_ending();
        self.pump();
    }

    /// Every document of `tab` ends (the tab closed), as [`DocumentRouter::disconnect`].
    pub fn disconnect_tab(&mut self, tab: u64, reason: &str) {
        self.disconnect_tabs(&[tab], reason);
    }

    /// Every document of every tab in `tabs` ends (a lost or replaced link), as
    /// [`DocumentRouter::disconnect`]: all their waiting requests are cancelled in one batch, so
    /// no window of one ending tab opens only to close when the next tab's requests end
    /// (2026-12-07 android-a4 phase review, spec/15 §18 110 (1)).
    pub fn disconnect_tabs(&mut self, tabs: &[u64], reason: &str) {
        let mut keys: Vec<DocKey> = self
            .docs
            .keys()
            .filter(|key| tabs.contains(&key.tab))
            .copied()
            .collect();
        keys.sort_unstable();
        for key in keys {
            self.detach(key, reason);
        }
        self.flush_ending();
        self.pump();
    }

    /// Ends the requests whose deadline passed: -32603 `Request timed out.` to the page and a
    /// `cancel` (reason `deadline`) to the dispatcher, in deadline order.
    pub fn expire_due(&mut self) {
        let now = self.clock.now_ms();
        let mut due: Vec<(u64, u64, DocKey, Id16)> = self
            .docs
            .iter()
            .flat_map(|(doc, activation)| {
                activation
                    .pending
                    .iter()
                    .filter(|record| record.due_ms <= now)
                    .map(|record| (record.due_ms, record.sequence, *doc, record.id))
            })
            .collect();
        due.sort_unstable_by_key(|(due_ms, sequence, _, _)| (*due_ms, *sequence));
        for (_, _, doc, id) in due {
            if let Some(record) = self.remove_pending(doc, id) {
                self.respond(doc, id, Err(&ProviderError::TimedOut));
                self.send_cancel(doc, &record, DEADLINE_REASON);
            }
        }
        self.pump();
    }

    /// Processes the dispatcher frames queued in the inbox (call it when the doorbell rang).
    pub fn pump(&mut self) {
        while let Some(outbound) = self.inbox.take() {
            self.receive_native(outbound);
        }
    }

    /// The browser's life ended: every waiting request gets 4900 `Wallet connection closed.` (in
    /// document then arrival order), the dispatcher connection is closed and every later
    /// request or port is refused.
    pub fn shutdown(&mut self) {
        if self.closed {
            return;
        }
        self.pump();
        self.closed = true;
        let mut order: Vec<(u64, DocKey)> = self
            .docs
            .iter()
            .map(|(doc, activation)| (activation.created, *doc))
            .collect();
        order.sort_unstable();
        for (_, doc) in order {
            let ids: Vec<Id16> = self
                .docs
                .get(&doc)
                .map(|activation| activation.pending.iter().map(|record| record.id).collect())
                .unwrap_or_default();
            for id in ids {
                if self.remove_pending(doc, id).is_some() {
                    self.respond(doc, id, Err(&ProviderError::ConnectionClosed));
                }
            }
        }
        self.link.close();
    }

    // ----- steps ------------------------------------------------------------------------

    /// `BackgroundRouter.handleRequest`, step by step.
    fn request(
        &mut self,
        doc: DocKey,
        id: Id16,
        method: &str,
        params: Value,
        compat: Option<CompatMode>,
    ) {
        let use_counter = self.use_counter.saturating_add(1);
        {
            let Some(activation) = self.docs.get_mut(&doc) else {
                return;
            };
            // 1. A request id already waiting: ignored.
            if activation.pending.iter().any(|record| record.id == id) {
                return;
            }
            activation.last_used = use_counter;
        }
        self.use_counter = use_counter;
        // 2. Method table.
        let Some(route) = Method::parse(method).map(Method::route) else {
            self.respond(doc, id, Err(&ProviderError::UnsupportedMethod));
            return;
        };
        let now = self.clock.now_ms();
        let now_unix = self.clock.now_unix_ms();
        if now_unix > MAX_SAFE_INTEGER {
            self.respond(doc, id, Err(&ProviderError::Internal));
            return;
        }
        // 3. Token bucket (the document's, kept across its reconnects; none = refused), then the
        // pending limits.
        let allowed = self
            .tabs
            .get_mut(&doc.tab)
            .filter(|memory| memory.generation == doc.generation)
            .is_some_and(|memory| Self::take_token(memory, now));
        if !allowed {
            self.respond(doc, id, Err(&ProviderError::RateLimited));
            return;
        }
        if self.pending_count >= MAX_GLOBAL_PENDING
            || self.pending_of(doc) >= MAX_PENDING_PER_DOCUMENT
        {
            self.respond(doc, id, Err(&ProviderError::TooManyPending));
            return;
        }
        // 4–5. The dispatcher.
        if self.closed || !self.link.available() {
            self.respond(doc, id, Err(&ProviderError::Unavailable));
            return;
        }
        // 6. The envelope.
        let deadline_ms = if route == Route::Read {
            READ_DEADLINE_MS
        } else {
            INTERACTIVE_DEADLINE_MS
        };
        let sequence = self.out_sequence.saturating_add(1);
        let deadline_unix = now_unix.saturating_add(deadline_ms);
        if sequence > MAX_SAFE_INTEGER || deadline_unix > MAX_SAFE_INTEGER {
            self.respond(doc, id, Err(&ProviderError::Internal));
            return;
        }
        let Some(activation) = self.docs.get(&doc) else {
            return;
        };
        // The badge's mode (spec/05 §2.12 Android): only the family's mode in the settings the
        // host passed; the page's own word otherwise reaches the window (2026-12-07 android-a4
        // phase review, spec/15 §18 110 (2)).
        let compat = compat.filter(|mode| {
            self.compat_modes
                .is_none_or(|modes| mode_is_chosen(modes, *mode))
        });
        let envelope = self.request_envelope(
            activation,
            doc,
            sequence,
            deadline_unix,
            id,
            method,
            params,
            route,
            compat,
        );
        let frame = yw_json::to_vec(&envelope);
        if yw_json::parse(&frame, &Limits::REQUEST).is_err() {
            self.respond(doc, id, Err(&ProviderError::RequestTooLarge));
            return;
        }
        // 7. Send, waiting, deadline.
        self.out_sequence = sequence;
        let Some(activation) = self.docs.get_mut(&doc) else {
            return;
        };
        activation.pending.push(Record {
            id,
            sequence,
            due_ms: now.saturating_add(deadline_ms),
        });
        self.pending_count = self.pending_count.saturating_add(1);
        self.send_now(&frame);
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the spec/05 §6.1 request fields, built in one place"
    )]
    fn request_envelope(
        &self,
        activation: &Activation,
        doc: DocKey,
        sequence: u64,
        deadline_unix: u64,
        id: Id16,
        method: &str,
        params: Value,
        route: Route,
        compat: Option<CompatMode>,
    ) -> Value {
        let origin = activation.origin.as_str();
        let mut context = vec![
            ("browserFamily", json_str("chrome")),
            ("extensionId", json_str(&self.extension_id)),
            ("tabId", json_u64(doc.tab)),
            ("frameId", json_u64(0)),
            (
                "documentId",
                json_str(&format!("{}:{}", doc.tab, doc.generation)),
            ),
            ("topOrigin", json_str(origin)),
            ("frameOrigin", json_str(origin)),
            ("documentLifecycle", json_str("active")),
            ("channelNonce", json_str(&activation.channel.hex())),
        ];
        if let Some(mode) = compat {
            context.push(("compatMode", json_str(mode.as_str())));
        }
        json_object(vec![
            ("namespace", json_str(NAMESPACE)),
            ("version", json_u64(PROTOCOL_VERSION)),
            ("role", json_str("extension")),
            ("kind", json_str("request")),
            ("sessionId", json_str(&self.session_id.hex())),
            ("sequence", json_u64(sequence)),
            ("deadlineUnixMs", json_u64(deadline_unix)),
            ("profileInstallId", json_str(&self.profile_install_id.hex())),
            ("activationNonce", json_str(&activation.nonce.hex())),
            ("requestId", json_str(&id.hex())),
            ("method", json_str(method)),
            ("params", params),
            ("route", json_str(route.as_str())),
            ("context", json_object(context)),
        ])
    }

    /// `takeToken` in thousandths of a token (exact where the JS float is exact).
    fn take_token(memory: &mut TabMemory, now: u64) -> bool {
        let elapsed = now.saturating_sub(memory.tokens_at);
        memory.milli_tokens = memory
            .milli_tokens
            .saturating_add(elapsed.saturating_mul(RATE_PER_SECOND))
            .min(RATE_BURST * 1_000);
        memory.tokens_at = now;
        if memory.milli_tokens < 1_000 {
            return false;
        }
        memory.milli_tokens -= 1_000;
        true
    }

    fn cancel(&mut self, doc: DocKey, id: Id16, reason: &str) {
        if let Some(record) = self.remove_pending(doc, id) {
            self.send_cancel(doc, &record, reason);
        }
    }

    /// `detach`: the activation ends and its waiting requests are cancelled in arrival order.
    /// The `cancel` frames wait in [`Self::ending`] until the public entry ends
    /// ([`Self::flush_ending`]), so the dispatcher gets every document the step ended as one
    /// batch (2026-12-07 android-a4 phase review, spec/15 §18 110 (1); before, each frame was
    /// sent here, and each became its own `DappEvent::Cancel`).
    fn detach(&mut self, doc: DocKey, reason: &str) {
        let Some(activation) = self.docs.remove(&doc) else {
            return;
        };
        self.by_nonce.remove(&activation.nonce);
        let reason = if valid_reason(reason) {
            reason
        } else {
            DEFAULT_DISCONNECT_REASON
        };
        self.pending_count = self.pending_count.saturating_sub(activation.pending.len());
        for record in &activation.pending {
            if let Some(frame) = self.cancel_frame(&activation.nonce, record, reason) {
                self.ending.push(frame);
            }
        }
    }

    /// Sends the step's waiting `cancel` frames ([`Self::detach`]) as one batch.
    fn flush_ending(&mut self) {
        if self.ending.is_empty() {
            return;
        }
        let frames = std::mem::take(&mut self.ending);
        self.link.send_cancels(&frames);
    }

    /// Sends one frame now, after any waiting `cancel` frames (their sequences are lower).
    fn send_now(&mut self, frame: &[u8]) {
        self.flush_ending();
        self.link.send(frame);
    }

    /// `evictIdleActivation`: the idle document used longest ago; `false` when none is idle.
    fn evict_idle(&mut self) -> bool {
        let victim = self
            .docs
            .iter()
            .filter(|(_, activation)| activation.pending.is_empty())
            .min_by_key(|(_, activation)| activation.last_used)
            .map(|(doc, _)| *doc);
        let Some(victim) = victim else {
            return false;
        };
        self.detach(victim, EVICTED_REASON);
        self.out.push(PageOut::Closed { doc: victim });
        true
    }

    fn remove_pending(&mut self, doc: DocKey, id: Id16) -> Option<Record> {
        let activation = self.docs.get_mut(&doc)?;
        let index = activation
            .pending
            .iter()
            .position(|record| record.id == id)?;
        let record = activation.pending.remove(index);
        self.pending_count = self.pending_count.saturating_sub(1);
        Some(record)
    }

    fn send_cancel(&mut self, doc: DocKey, record: &Record, reason: &str) {
        if let Some(nonce) = self.docs.get(&doc).map(|activation| activation.nonce) {
            self.send_cancel_for(&nonce, record, reason);
        }
    }

    fn send_cancel_for(&mut self, nonce: &Id32, record: &Record, reason: &str) {
        if let Some(frame) = self.cancel_frame(nonce, record, reason) {
            self.send_now(&frame);
        }
    }

    /// The `cancel` frame for `record` with the next sequence; `None` once closed or past the
    /// largest sequence.
    fn cancel_frame(&mut self, nonce: &Id32, record: &Record, reason: &str) -> Option<Vec<u8>> {
        if self.closed {
            return None;
        }
        let sequence = self.out_sequence.saturating_add(1);
        if sequence > MAX_SAFE_INTEGER {
            return None;
        }
        self.out_sequence = sequence;
        Some(yw_json::to_vec(&json_object(vec![
            ("namespace", json_str(NAMESPACE)),
            ("version", json_u64(PROTOCOL_VERSION)),
            ("role", json_str("extension")),
            ("kind", json_str("cancel")),
            ("sessionId", json_str(&self.session_id.hex())),
            ("sequence", json_u64(sequence)),
            ("activationNonce", json_str(&nonce.hex())),
            ("requestId", json_str(&record.id.hex())),
            ("requestSequence", json_u64(record.sequence)),
            ("reason", json_str(reason)),
        ])))
    }

    /// `receiveNative` for the in-process dispatcher: a response only for a waiting request of
    /// a live activation with the same sequence, an event only for a live activation.
    fn receive_native(&mut self, outbound: Outbound) {
        match outbound {
            Outbound::Response { correlation, body } => {
                if correlation.session_id != self.session_id {
                    return;
                }
                let Some(doc) = self.by_nonce.get(&correlation.activation_nonce).copied() else {
                    return;
                };
                let matches = self.docs.get(&doc).is_some_and(|activation| {
                    activation.pending.iter().any(|record| {
                        record.id == correlation.request_id
                            && record.sequence == correlation.sequence
                    })
                });
                if matches && self.remove_pending(doc, correlation.request_id).is_some() {
                    self.respond(doc, correlation.request_id, body.as_ref());
                }
            }
            Outbound::Event {
                session_id,
                activation_nonce,
                event,
            } => {
                if session_id != self.session_id || !valid_event(&event) {
                    return;
                }
                let Some(doc) = self.by_nonce.get(&activation_nonce).copied() else {
                    return;
                };
                if !self.docs.contains_key(&doc) {
                    return;
                }
                let (name, payload) = event_parts(&event);
                let mut pairs = base_message("event", &activation_nonce);
                pairs.push(("event", json_str(name)));
                pairs.push(("payload", payload));
                self.out.push(PageOut::Message {
                    doc,
                    json: yw_json::to_vec(&json_object(pairs)),
                });
            }
        }
    }

    /// A `response` to the page. A result that would break the `RESPONSE` limits is replaced
    /// by -32603 `Response too large.`, as the Windows writer does (`encode_response`).
    fn respond(&mut self, doc: DocKey, id: Id16, body: Result<&Value, &ProviderError>) {
        let Some(nonce) = self.docs.get(&doc).map(|activation| activation.nonce) else {
            return;
        };
        let message = |body: Result<&Value, &ProviderError>| {
            let mut pairs = base_message("response", &nonce);
            pairs.push(("id", json_str(&id.hex())));
            match body {
                Ok(result) => pairs.push(("result", result.clone())),
                Err(error) => pairs.push(("error", error_value(error))),
            }
            yw_json::to_vec(&json_object(pairs))
        };
        let mut json = message(body);
        if body.is_ok()
            && (json.len() > MAX_FRAME_BYTES || yw_json::parse(&json, &Limits::RESPONSE).is_err())
        {
            json = message(Err(&ProviderError::ResponseTooLarge));
        }
        self.out.push(PageOut::Message { doc, json });
    }
}
