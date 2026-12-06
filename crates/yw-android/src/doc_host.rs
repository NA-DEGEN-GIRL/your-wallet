//! The document host (spec/15 §7.5, §7.6, spec/05 §2.6 Android rows; 2026-12-05 A4-7): the main
//! process's end of the in-app browser's page messages, between the relay link (Java
//! `WalletService`, which hands each frame of `:browser` to `call`) and yw-engine's
//! `browser::router::DocumentRouter` over the wallet's one `BrowserCore` connection
//! (`browser::router::CoreLink`, opened once per process: the browser's life is the process's).
//! Platform-neutral (no `unsafe`, no JNI): the gate's Windows build tests it.
//!
//! - **Inputs** ([`decode`]): a binary frame that no other `call` input begins with
//!   ([`PAGE_TAG`]): kind ‖ link ‖ tab ‖ generation ‖ origin ‖ text (little-endian). `link` is
//!   the relay link's number (Java counts the HELLOs it took): a frame of another link than the
//!   last [`PageInput::Link`] is dropped, and every answer carries the link it was made for, so
//!   an answer for a `:browser` that died never reaches the next one's tab of the same number.
//! - **Documents**: a tab's documents are its generations as `:browser` numbers them
//!   (`DocGenerations`). A message is taken only for the tab's open generation (after its
//!   `GEN_UP`, before its `CANCEL` or a newer `GEN_UP`), with an origin that
//!   `BrowserOrigin::parse` accepts (an opaque `null`, a scheme other than https/http, a path:
//!   refused) and, for an `http` origin, only while the localhost toggle is on; the generation's
//!   first message fixes its origin and a later one of another origin is dropped. `isMainFrame`
//!   was checked by `:browser` (it relays no other) and cannot be checked again here.
//! - **Ports**: the bridge's `port-open`/`port-close` (exact keys, a 32-hex port) are read here,
//!   by the same rule as `PageText`; a `port-open` connects the document in the router with that
//!   origin (its answer `activated` or `port-closed`), every other message of the document goes
//!   to the router only while a port is open, and every router message for the page leaves
//!   wrapped as `port-message` with the port it belongs to (`port-closed` for a closed one) —
//!   only for the document's current generation and port. Anything else is dropped unanswered.
//! - **Ends**: a newer generation (`GEN_UP`), the generation's end (`CANCEL`), the tab's close and
//!   the link's end disconnect the documents in the router with `document-pagehide` (the lost link:
//!   `content-port-disconnect`): their waiting requests are cancelled at the dispatcher, which
//!   closes an approval window of theirs as a page cancel (4001 recorded, nothing signed, a card
//!   step still waiting for its PIN ended; yw-engine `Wallet::cancel_site`). Since 2026-12-07
//!   (android-a4 phase review, spec/15 §18 110 (1)) the requests one input ends reach the wallet
//!   as one batch (`DappEvent::Closed`, `Wallet::cancel_closed`): the waiting ones leave first,
//!   the shown window closes last, and no next window of an ending document opens only to close.
//! - **Compatibility mode** (2026-12-07 android-a4 phase review, spec/05 §2.12 Android): a
//!   request's `compatMode` reaches the windows' badge only when it is its family's mode in the
//!   settings ([`DocHost::set_compat_modes`], `off` until set); any other is dropped.
//! - **Answers** leave as [`PageReply`] (the shell posts them for `next` as the page frame
//!   `crate::io_request::FRAME_PAGE`); `:browser` posts one only to its tab's proxy of that
//!   generation (`BrowserActivity.reply`), the third check after the router's (activation, origin)
//!   and this host's (link, generation, port).
//! - **Router tabs** (2026-12-05 A4-7 review, spec/15 §18 105 (1)): the router lives as long as
//!   the process and remembers each of its tabs' newest generation (and that document's token
//!   bucket), while a new `:browser` numbers its tabs and generations from 1 again. So the router
//!   never sees `:browser`'s tab number: each (link, tab) gets a router tab drawn once from a
//!   counter when the tab is first announced on its link, and the answers are mapped back. Before
//!   the review the router's tab was `:browser`'s, and after a `:browser` restart the first tab's
//!   documents got `port-closed` until it had loaded more documents than the dead life's tab.
//! - The router's inbox doorbell ([`bell`]) only marks the host as due and rings the shell's
//!   events doorbell; the next entry pumps ([`DocHost::pump`]).
//!
//! No log line carries an origin, a port or a text (D28): only counts.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use yw_core::policy::BrowserOrigin;
use yw_engine::browser::envelope::MAX_SAFE_INTEGER;
use yw_engine::browser::router::{
    DEFAULT_DISCONNECT_REASON, DocKey, DocumentRouter, NAVIGATED_REASON, NativeLink, PageOut,
};
use yw_engine::settings::BrowserModes;
use yw_json::{Limits, Value};

/// The first byte of a page input (no JSON input, no interim input begins with it).
pub const PAGE_TAG: u8 = 0xB7;
/// The relay link's HELLO was taken (a new `:browser`, or the same one again).
pub const KIND_LINK: u8 = 1;
/// The relay link ended (`:browser` died).
pub const KIND_LOST: u8 = 2;
/// A tab opened (`RelayFrame.TAB_OPEN`).
pub const KIND_TAB_OPEN: u8 = 3;
/// A tab closed (`RelayFrame.TAB_CLOSE`).
pub const KIND_TAB_CLOSE: u8 = 4;
/// A tab's new document (`RelayFrame.GEN_UP`).
pub const KIND_GEN_UP: u8 = 5;
/// A document's generation ended (`RelayFrame.CANCEL`).
pub const KIND_CANCEL: u8 = 6;
/// A page message (`RelayFrame.MESSAGE`).
pub const KIND_MESSAGE: u8 = 7;
/// The page input's header: tag, kind, link, tab, generation, origin length.
pub const HEADER: usize = 1 + 1 + 4 + 4 + 4 + 2;
/// The longest origin (`RelayFrame.ORIGIN_MAX`, spec/05 §4.7).
pub const ORIGIN_MAX: usize = 256;
/// The longest page message (`RelayFrame.MESSAGE_MAX`, spec/05 §2.9 `REQUEST` maxBytes).
pub const MESSAGE_MAX: usize = 1_048_576;
/// The longest page input `call` reads.
pub const PAGE_INPUT_MAX: usize = HEADER + ORIGIN_MAX + MESSAGE_MAX;
/// The tabs the host keeps (Java `WalletService.TABS_MAX`; `:browser` has fewer).
pub const TABS_MAX: usize = 64;
/// The longest text read as a `port-open`/`port-close` (Java `PageText`).
pub const PORT_TEXT_MAX: usize = 256;

const NAMESPACE: &str = "your-wallet";

/// One page input (module doc).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PageInput<'a> {
    /// The relay link `link` is up (every tab of an older link ended).
    Link {
        /// Link number.
        link: u32,
    },
    /// The relay link `link` ended.
    Lost {
        /// Link number.
        link: u32,
    },
    /// A tab opened.
    TabOpen {
        /// Link number.
        link: u32,
        /// Tab.
        tab: u32,
    },
    /// A tab closed.
    TabClose {
        /// Link number.
        link: u32,
        /// Tab.
        tab: u32,
    },
    /// A tab's new document.
    GenUp {
        /// Link number.
        link: u32,
        /// Tab.
        tab: u32,
        /// Its generation.
        generation: u32,
    },
    /// A document's generation ended.
    Cancel {
        /// Link number.
        link: u32,
        /// Tab.
        tab: u32,
        /// The generation that ended.
        generation: u32,
    },
    /// A page message `:browser` relayed.
    Message {
        /// Link number.
        link: u32,
        /// Tab.
        tab: u32,
        /// Its generation.
        generation: u32,
        /// `WebView`'s `sourceOrigin`, printable ASCII.
        origin: &'a str,
        /// The text, UTF-8.
        text: &'a [u8],
    },
}

impl core::fmt::Debug for PageInput<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // D28: no origin, no text.
        match self {
            Self::Message {
                tab,
                generation,
                text,
                ..
            } => {
                write!(formatter, "Message({tab}/{generation}, {} B)", text.len())
            }
            Self::Link { link } => write!(formatter, "Link({link})"),
            Self::Lost { link } => write!(formatter, "Lost({link})"),
            Self::TabOpen { tab, .. } => write!(formatter, "TabOpen({tab})"),
            Self::TabClose { tab, .. } => write!(formatter, "TabClose({tab})"),
            Self::GenUp {
                tab, generation, ..
            } => write!(formatter, "GenUp({tab}/{generation})"),
            Self::Cancel {
                tab, generation, ..
            } => {
                write!(formatter, "Cancel({tab}/{generation})")
            }
        }
    }
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    let slice = bytes.get(at..end)?;
    Some(u32::from_le_bytes(<[u8; 4]>::try_from(slice).ok()?))
}

/// A positive Java `int` (tabs and generations are 1 ..= `i32::MAX`).
fn positive(value: u32) -> Option<u32> {
    (value > 0 && i32::try_from(value).is_ok()).then_some(value)
}

/// Reads a page input; `None` for anything else (a wrong tag or kind, a value out of its bounds,
/// an origin that is not printable ASCII, a text that is not UTF-8, a length that does not fit).
#[must_use]
pub fn decode(bytes: &[u8]) -> Option<PageInput<'_>> {
    if bytes.len() < HEADER || bytes.len() > PAGE_INPUT_MAX || bytes.first() != Some(&PAGE_TAG) {
        return None;
    }
    let kind = *bytes.get(1)?;
    let link = positive(u32_at(bytes, 2)?)?;
    let tab = u32_at(bytes, 6)?;
    let generation = u32_at(bytes, 10)?;
    let origin_len = usize::from(u16::from_le_bytes([*bytes.get(14)?, *bytes.get(15)?]));
    let rest = bytes.get(HEADER..)?;
    if kind != KIND_MESSAGE {
        // A control frame has no origin and no text.
        if origin_len != 0 || !rest.is_empty() {
            return None;
        }
        return match kind {
            KIND_LINK if tab == 0 && generation == 0 => Some(PageInput::Link { link }),
            KIND_LOST if tab == 0 && generation == 0 => Some(PageInput::Lost { link }),
            KIND_TAB_OPEN if generation == 0 => Some(PageInput::TabOpen {
                link,
                tab: positive(tab)?,
            }),
            KIND_TAB_CLOSE if generation == 0 => Some(PageInput::TabClose {
                link,
                tab: positive(tab)?,
            }),
            KIND_GEN_UP => Some(PageInput::GenUp {
                link,
                tab: positive(tab)?,
                generation: positive(generation)?,
            }),
            KIND_CANCEL => Some(PageInput::Cancel {
                link,
                tab: positive(tab)?,
                generation: positive(generation)?,
            }),
            _ => None,
        };
    }
    if origin_len == 0 || origin_len > ORIGIN_MAX {
        return None;
    }
    let (origin, text) = rest.split_at_checked(origin_len)?;
    if text.len() > MESSAGE_MAX || !origin.iter().all(|byte| (0x21..=0x7e).contains(byte)) {
        return None;
    }
    let origin = core::str::from_utf8(origin).ok()?;
    core::str::from_utf8(text).ok()?;
    Some(PageInput::Message {
        link,
        tab: positive(tab)?,
        generation: positive(generation)?,
        origin,
        text,
    })
}

/// Encodes a page input (tests and the Java contract's mirror, `PageWire`).
#[must_use]
pub fn encode(
    kind: u8,
    link: u32,
    tab: u32,
    generation: u32,
    origin: &[u8],
    text: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        HEADER
            .saturating_add(origin.len())
            .saturating_add(text.len()),
    );
    out.push(PAGE_TAG);
    out.push(kind);
    out.extend_from_slice(&link.to_le_bytes());
    out.extend_from_slice(&tab.to_le_bytes());
    out.extend_from_slice(&generation.to_le_bytes());
    let origin_len = u16::try_from(origin.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&origin_len.to_le_bytes());
    out.extend_from_slice(origin);
    out.extend_from_slice(text);
    out
}

/// A text for one document of `:browser` (module doc).
#[derive(Clone, PartialEq, Eq)]
pub struct PageReply {
    /// The relay link it was made for.
    pub link: u32,
    /// Tab.
    pub tab: u32,
    /// Generation.
    pub generation: u32,
    /// The bridge's message (`port-message` or `port-closed`), UTF-8 JSON.
    pub text: Vec<u8>,
}

impl core::fmt::Debug for PageReply {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            formatter,
            "PageReply({}:{}/{}, {} B)",
            self.link,
            self.tab,
            self.generation,
            self.text.len()
        )
    }
}

/// The router inbox's doorbell (module doc): marks `due` and rings `ring` once until the next
/// [`DocHost::pump`]. It runs on the dispatcher's thread while the dispatcher holds its lock, so
/// `ring` must only schedule (the shell's events doorbell posts a UI frame).
#[must_use]
pub fn bell(due: Arc<AtomicBool>, ring: fn()) -> Arc<dyn Fn() + Send + Sync> {
    Arc::new(move || {
        if !due.swap(true, Ordering::AcqRel) {
            ring();
        }
    })
}

/// What the host keeps of a tab.
#[derive(Debug)]
struct TabDoc {
    /// The router's tab for this (link, tab): drawn once when the tab is first announced on its
    /// link and never drawn again (module doc, "Router tabs").
    router_tab: u64,
    /// Its newest generation (0: none yet).
    generation: u32,
    /// Whether that generation is open (not ended by `CANCEL`).
    open: bool,
    /// The origin of the generation's first message.
    origin: Option<BrowserOrigin>,
    /// The open port (32 lowercase hex).
    port: Option<String>,
}

impl TabDoc {
    const fn new(router_tab: u64) -> Self {
        Self {
            router_tab,
            generation: 0,
            open: false,
            origin: None,
            port: None,
        }
    }
}

/// What the host dropped (tests; no log line per page message).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Drops {
    /// Frames of another link.
    pub stale_link: u64,
    /// Messages of an unknown tab, another generation or an ended one.
    pub stale_document: u64,
    /// Messages whose origin was refused (unparsable, opaque, `http` with the toggle off, or not
    /// the generation's origin).
    pub origin: u64,
    /// Messages with no open port, or a `port-close` of another port.
    pub no_port: u64,
    /// Control frames out of order (an unknown tab, an old generation, a full table).
    pub control: u64,
}

/// The document host (module doc).
pub struct DocHost<L: NativeLink> {
    router: DocumentRouter<L>,
    link: u32,
    tabs: BTreeMap<u32, TabDoc>,
    /// The last router tab drawn (module doc, "Router tabs").
    last_router_tab: u64,
    out: Vec<PageReply>,
    due: Arc<AtomicBool>,
    drops: Drops,
}

impl<L: NativeLink> core::fmt::Debug for DocHost<L> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            formatter,
            "DocHost(link {}, tabs {}, out {})",
            self.link,
            self.tabs.len(),
            self.out.len()
        )
    }
}

/// The port of a `port-open` or `port-close` text of `kind` (exact keys, 32 lowercase hex).
fn port_of(text: &[u8], kind: &str) -> Option<String> {
    if text.len() > PORT_TEXT_MAX {
        return None;
    }
    let value = yw_json::parse(text, &Limits::REQUEST).ok()?;
    let object = value.as_object()?;
    let port = object.get("port").and_then(Value::as_str)?;
    (object.len() == 4
        && object.get("namespace").and_then(Value::as_str) == Some(NAMESPACE)
        && object
            .get("version")
            .and_then(Value::as_number)
            .and_then(yw_json::Number::as_u64)
            == Some(1)
        && object.get("kind").and_then(Value::as_str) == Some(kind)
        && port.len() == 32
        && port
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
    .then(|| port.to_owned())
}

/// `{"namespace":"your-wallet","version":1,"kind":"port-message","port":P,"message":M}`, with the
/// router's JSON `message` inserted as it is.
fn port_message(port: &str, message: &[u8]) -> Vec<u8> {
    let head = format!(
        "{{\"namespace\":\"{NAMESPACE}\",\"version\":1,\"kind\":\"port-message\",\"port\":\"{port}\",\"message\":"
    );
    let mut out = Vec::with_capacity(head.len().saturating_add(message.len()).saturating_add(1));
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(message);
    out.push(b'}');
    out
}

/// `{"namespace":"your-wallet","version":1,"kind":"port-closed","port":P}` (Java
/// `PageText.portClosed`).
fn port_closed(port: &str) -> Vec<u8> {
    format!(
        "{{\"namespace\":\"{NAMESPACE}\",\"version\":1,\"kind\":\"port-closed\",\"port\":\"{port}\"}}"
    )
    .into_bytes()
}

/// The router's key of a document: the router tab ("Router tabs") and the generation.
fn doc_key(router_tab: u64, generation: u32) -> DocKey {
    DocKey {
        tab: router_tab,
        generation: u64::from(generation),
    }
}

impl<L: NativeLink> DocHost<L> {
    /// A host over `router`, whose inbox doorbell sets `due` ([`bell`]). Until
    /// [`DocHost::set_compat_modes`] every family's mode is `off`, so no request carries a
    /// compatibility badge (2026-12-07 android-a4 phase review, spec/15 §18 110 (2)).
    #[must_use]
    pub fn new(mut router: DocumentRouter<L>, due: Arc<AtomicBool>) -> Self {
        router.set_compat_modes(Some(BrowserModes::OFF));
        Self {
            router,
            link: 0,
            tabs: BTreeMap::new(),
            last_router_tab: 0,
            out: Vec::new(),
            due,
            drops: Drops {
                stale_link: 0,
                stale_document: 0,
                origin: 0,
                no_port: 0,
                control: 0,
            },
        }
    }

    /// The compatibility modes of the settings now (spec/05 §2.12 Android): a request's
    /// `compatMode` reaches the dispatcher (the windows' badge) only when it is its family's
    /// mode here; any other is dropped, since the page bridge runs in the page's world and a page
    /// can send any word (2026-12-07 android-a4 phase review, spec/15 §18 110 (2)).
    pub const fn set_compat_modes(&mut self, modes: BrowserModes) {
        self.router.set_compat_modes(Some(modes));
    }

    /// What was dropped so far.
    #[must_use]
    pub const fn drops(&self) -> Drops {
        self.drops
    }

    /// The router (tests).
    #[must_use]
    pub const fn router(&self) -> &DocumentRouter<L> {
        &self.router
    }

    /// The tabs the host keeps (at most [`TABS_MAX`]; 2026-12-06 A4-10, tests).
    #[must_use]
    pub fn tab_count(&self) -> usize {
        self.tabs.len()
    }

    /// The router's key of this link's `tab` at `generation` (tests; module doc, "Router tabs").
    #[must_use]
    pub fn router_key(&self, tab: u32, generation: u32) -> Option<DocKey> {
        self.tabs
            .get(&tab)
            .map(|doc| doc_key(doc.router_tab, generation))
    }

    /// One page input (module doc); `allow_localhost` is the wallet's localhost toggle now.
    /// `false` when the bytes are no page input.
    pub fn input(&mut self, bytes: &[u8], allow_localhost: bool) -> bool {
        let Some(input) = decode(bytes) else {
            return false;
        };
        self.take(input, allow_localhost);
        self.collect();
        true
    }

    fn take(&mut self, input: PageInput<'_>, allow_localhost: bool) {
        match input {
            PageInput::Link { link } => {
                if link != self.link {
                    self.end_all(DEFAULT_DISCONNECT_REASON);
                    self.link = link;
                }
            }
            PageInput::Lost { link } => {
                if link == self.link {
                    self.end_all(DEFAULT_DISCONNECT_REASON);
                    self.link = 0;
                } else {
                    self.drops.stale_link += 1;
                }
            }
            PageInput::TabOpen { link, tab } => {
                if self.current(link) {
                    self.tab_open(tab);
                }
            }
            PageInput::TabClose { link, tab } => {
                if !self.current(link) {
                    return;
                }
                if let Some(doc) = self.tabs.remove(&tab) {
                    self.router.disconnect_tab(doc.router_tab, NAVIGATED_REASON);
                } else {
                    self.drops.control += 1;
                }
            }
            PageInput::GenUp {
                link,
                tab,
                generation,
            } => {
                if !self.current(link) {
                    return;
                }
                let Some(doc) = self.tabs.get_mut(&tab) else {
                    self.drops.control += 1;
                    return;
                };
                if generation <= doc.generation {
                    self.drops.control += 1;
                    return;
                }
                let older = (doc.open, doc.generation);
                *doc = TabDoc {
                    router_tab: doc.router_tab,
                    generation,
                    open: true,
                    origin: None,
                    port: None,
                };
                if older.0 {
                    self.router
                        .disconnect(doc_key(doc.router_tab, older.1), NAVIGATED_REASON);
                }
            }
            PageInput::Cancel {
                link,
                tab,
                generation,
            } => {
                if !self.current(link) {
                    return;
                }
                match self.tabs.get_mut(&tab) {
                    Some(doc) if doc.open && doc.generation == generation => {
                        doc.open = false;
                        doc.port = None;
                        self.router
                            .disconnect(doc_key(doc.router_tab, generation), NAVIGATED_REASON);
                    }
                    _ => self.drops.control += 1,
                }
            }
            PageInput::Message {
                link,
                tab,
                generation,
                origin,
                text,
            } => {
                if self.current(link) {
                    self.message(tab, generation, origin, text, allow_localhost);
                }
            }
        }
    }

    /// A tab of the current link opened: it gets a router tab never used before (module doc,
    /// "Router tabs"); past the router's largest tab (never reached) the tab is refused (fail
    /// closed).
    fn tab_open(&mut self, tab: u32) {
        if self.tabs.contains_key(&tab) {
            return;
        }
        if self.tabs.len() >= TABS_MAX {
            self.drops.control += 1;
            return;
        }
        let Some(router_tab) = self
            .last_router_tab
            .checked_add(1)
            .filter(|next| *next <= MAX_SAFE_INTEGER)
        else {
            self.drops.control += 1;
            return;
        };
        self.last_router_tab = router_tab;
        self.tabs.insert(tab, TabDoc::new(router_tab));
    }

    /// Whether `link` is the current link (else the frame is counted and dropped).
    fn current(&mut self, link: u32) -> bool {
        let current = link == self.link && link != 0;
        if !current {
            self.drops.stale_link += 1;
        }
        current
    }

    fn message(
        &mut self,
        tab: u32,
        generation: u32,
        origin: &str,
        text: &[u8],
        allow_localhost: bool,
    ) {
        let Some(doc) = self
            .tabs
            .get_mut(&tab)
            .filter(|doc| doc.open && doc.generation == generation)
        else {
            self.drops.stale_document += 1;
            return;
        };
        // spec/15 §7.2, spec/05 §4.6–§4.7: the engine's own check of WebView's sourceOrigin.
        let Some(origin) = BrowserOrigin::parse(origin)
            .filter(|origin| !origin.is_http() || allow_localhost)
            .filter(|origin| doc.origin.as_ref().is_none_or(|first| first == origin))
        else {
            self.drops.origin += 1;
            return;
        };
        if doc.origin.is_none() {
            doc.origin = Some(origin.clone());
        }
        let key = doc_key(doc.router_tab, generation);
        if let Some(port) = port_of(text, "port-open") {
            doc.port = Some(port);
            self.router.connect(key, origin);
            return;
        }
        if let Some(closing) = port_of(text, "port-close") {
            if doc.port.as_deref() == Some(closing.as_str()) {
                doc.port = None;
                self.router.disconnect(key, DEFAULT_DISCONNECT_REASON);
            } else {
                self.drops.no_port += 1;
            }
            return;
        }
        if doc.port.is_none() {
            self.drops.no_port += 1;
            return;
        }
        self.router.receive(key, &origin, text);
    }

    /// Ends every tab's documents (a new or a lost link), all in one batch at the dispatcher
    /// (2026-12-07 android-a4 phase review, spec/15 §18 110 (1): before, one batch per tab, so the
    /// next tab's waiting request could open its window only to close at the next tab's end).
    fn end_all(&mut self, reason: &str) {
        let tabs: Vec<u64> = self.tabs.values().map(|doc| doc.router_tab).collect();
        self.tabs.clear();
        self.router.disconnect_tabs(&tabs, reason);
        // The router's messages for them go nowhere.
        drop(self.router.take_out());
    }

    /// The router's page messages, wrapped for the current document and port only.
    fn collect(&mut self) {
        for out in self.router.take_out() {
            let doc = match &out {
                PageOut::Message { doc, .. } | PageOut::Closed { doc } => *doc,
            };
            // The router's tab back to this link's tab (module doc, "Router tabs"): a tab of an
            // ended link, or a closed one, is no longer in the table.
            let Some((tab, state)) = self.tabs.iter_mut().find(|(_, state)| {
                state.router_tab == doc.tab
                    && state.open
                    && u64::from(state.generation) == doc.generation
            }) else {
                continue;
            };
            let tab = *tab;
            let Some(port) = state.port.clone() else {
                continue;
            };
            let text = match out {
                PageOut::Message { json, .. } => port_message(&port, &json),
                PageOut::Closed { .. } => {
                    state.port = None;
                    port_closed(&port)
                }
            };
            self.out.push(PageReply {
                link: self.link,
                tab,
                generation: state.generation,
                text,
            });
        }
    }

    /// The dispatcher's answers and events that the doorbell announced.
    pub fn pump(&mut self) {
        self.due.store(false, Ordering::Release);
        self.router.pump();
        self.collect();
    }

    /// The requests whose deadline passed (the main timer's tick).
    pub fn tick(&mut self) {
        self.router.expire_due();
        self.collect();
    }

    /// The texts for `:browser` made so far, in order.
    pub fn take_out(&mut self) -> Vec<PageReply> {
        core::mem::take(&mut self.out)
    }
}

#[cfg(test)]
mod tests;
