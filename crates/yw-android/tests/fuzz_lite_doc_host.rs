//! spec/09 §2.4 `android_doc_host` target (2026-12-06 A4-10, spec/15 §7.5–§7.6): the main
//! process's document host `yw::doc_host::DocHost` over the real yw-engine dispatcher and document
//! router, fed what a broken or hostile `:browser` could send — link, tab, generation and cancel
//! frames in and out of order, page messages (ports opened and closed, requests that answer at once,
//! read, or wait for the wallet, from the document's origin, another, an opaque or a plain-http one,
//! with the localhost toggle on or off), xorshift64* mutations of all of them — with the wallet
//! answering some waiting requests, read workers finishing some reads, the lock and the unlock, a
//! page pouring 100 requests out at one instant, time moving on (the main timer's tick:
//! deadlines) and the router's randomness failing once (since the A4-10 review, 2026-12-07: the
//! next `port-open` is refused and answered `port-closed`; the host's own inputs cannot make the
//! router refuse one — a full or evicting router is out of their reach, 64 tabs < 128 documents);
//! a fresh lab (a new main process) every 5,000 steps. Invariants: no panic; every text for the page
//! goes to the current link and to a document that is open now, wrapped for the port that document
//! has open now (a `port-closed` closes it); the host keeps at most 64 tabs and the router at most
//! 128 documents, 256 tab memories, 512 waiting requests and 64 per document; a request (a read or
//! one handed to the wallet) whose document's activation ended is never still waiting at the
//! dispatcher. A shadow of the host's documents is kept from the same bytes through the public
//! decoder, so mutated frames that still decode are followed too.
//! Run with `cargo test --release -p yw-android --test fuzz_lite_doc_host -- --ignored`.

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use yw::doc_host::{
    self, DocHost, KIND_CANCEL, KIND_GEN_UP, KIND_LINK, KIND_LOST, KIND_MESSAGE, KIND_TAB_CLOSE,
    KIND_TAB_OPEN, PageInput, PageReply, TABS_MAX,
};
use yw_core::policy::{BrowserOrigin, ConnectedSite, ProviderError};
use yw_engine::browser::dispatch::ReadTask;
use yw_engine::browser::router::{
    CoreLink, DocumentRouter, MAX_ACTIVE_DOCUMENTS, MAX_GLOBAL_PENDING, MAX_PENDING_PER_DOCUMENT,
    MAX_TRACKED_TABS, RouterConfig, RouterInbox,
};
use yw_engine::browser::{
    BrowserCore, ChainEntry, DappEvent, DappSink, Reply, VaultView, WalletView,
};
use yw_engine::flow::evm::chain_info;
use yw_engine::settings::Settings;
use yw_json::{Limits, Value};

const EXTENSION: &str = "abcdefghijklmnopabcdefghijklmnop";
const ACCOUNT: &str = "0x1111111111111111111111111111111111111111";
/// Origins: two https sites (the first connected), loopback http (the toggle decides), and refused
/// ones (an opaque document, plain http, a path, another scheme).
const ORIGINS: [&str; 7] = [
    "https://dapp.example",
    "https://other.example",
    "http://localhost:5173",
    "null",
    "http://dapp.example",
    "https://dapp.example/path",
    "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
];
const METHODS: [(&str, &str); 8] = [
    ("eth_chainId", "[]"),
    ("eth_blockNumber", "[]"),
    ("eth_accounts", "[]"),
    ("eth_requestAccounts", "[]"),
    (
        "personal_sign",
        r#"["0x48656c6c6f","0x1111111111111111111111111111111111111111"]"#,
    ),
    ("wallet_switchEthereumChain", r#"[{"chainId":"0x1"}]"#),
    ("eth_sign", "[]"),
    ("no_such_method", "[]"),
];

struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) % bound.max(1)
    }

    fn index(&mut self, len: usize) -> usize {
        usize::try_from(self.below(u64::try_from(len).unwrap_or(u64::MAX))).unwrap_or(0)
    }

    fn small(&mut self, bound: u64) -> u32 {
        u32::try_from(self.below(bound)).unwrap_or(0)
    }

    fn mutate(&mut self, mut input: Vec<u8>) -> Vec<u8> {
        for _ in 0..=self.below(3) {
            match self.below(4) {
                0 if !input.is_empty() => {
                    let at = self.index(input.len());
                    let bit = self.below(8);
                    if let Some(byte) = input.get_mut(at) {
                        *byte ^= 1 << bit;
                    }
                }
                1 => {
                    let at = self.index(input.len() + 1);
                    input.insert(at, u8::try_from(self.below(256)).unwrap_or(0));
                }
                2 if !input.is_empty() => {
                    let at = self.index(input.len());
                    input.remove(at);
                }
                _ => {
                    let length = self.index(input.len() + 1);
                    input.truncate(length);
                }
            }
        }
        input
    }
}

#[derive(Debug, Default)]
struct TestClock(AtomicU64);

impl yw_platform::clock::Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }

    fn now_unix_ms(&self) -> u64 {
        1_794_873_600_000
    }

    fn sleep_ms(&self, _ms: u64) {}
}

#[derive(Default)]
struct Sink(Mutex<Vec<DappEvent>>);

impl DappSink for Sink {
    fn push(&self, event: DappEvent) -> bool {
        self.0.lock().map(|mut list| list.push(event)).is_ok()
    }
}

impl Sink {
    fn take(&self) -> Vec<DappEvent> {
        self.0
            .lock()
            .map(|mut list| std::mem::take(&mut *list))
            .unwrap_or_default()
    }
}

fn rung() {}

/// What a run met (the empty-run guard; kept across fresh labs).
#[derive(Debug, Default)]
struct Seen {
    activated: u64,
    results: u64,
    timed_out: u64,
    limited: u64,
    closed: u64,
    events: u64,
    handed: u64,
    queued: u64,
    most_documents: usize,
}

/// What the host keeps of a tab, as the shadow follows it.
#[derive(Clone, Default)]
struct ShadowTab {
    generation: u32,
    open: bool,
    origin: Option<BrowserOrigin>,
    port: Option<String>,
}

/// The shadow of the host's documents (`DocHost`'s module doc, rule by rule).
#[derive(Default)]
struct Shadow {
    link: u32,
    tabs: BTreeMap<u32, ShadowTab>,
}

/// The port of a `port-open`/`port-close` text of `kind` (Java `PageText`'s rule).
fn port_of(text: &[u8], kind: &str) -> Option<String> {
    if text.len() > doc_host::PORT_TEXT_MAX {
        return None;
    }
    let value = yw_json::parse(text, &Limits::REQUEST).ok()?;
    let object = value.as_object()?;
    let port = object.get("port").and_then(Value::as_str)?;
    (object.len() == 4
        && object.get("namespace").and_then(Value::as_str) == Some("your-wallet")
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

impl Shadow {
    fn current(&self, link: u32) -> bool {
        link == self.link && link != 0
    }

    fn apply(&mut self, input: PageInput<'_>, allow_localhost: bool) {
        match input {
            PageInput::Link { link } => {
                if link != self.link {
                    self.tabs.clear();
                    self.link = link;
                }
            }
            PageInput::Lost { link } => {
                if link == self.link {
                    self.tabs.clear();
                    self.link = 0;
                }
            }
            PageInput::TabOpen { link, tab } => {
                if self.current(link) && !self.tabs.contains_key(&tab) && self.tabs.len() < TABS_MAX
                {
                    self.tabs.insert(tab, ShadowTab::default());
                }
            }
            PageInput::TabClose { link, tab } => {
                if self.current(link) {
                    self.tabs.remove(&tab);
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
                if let Some(doc) = self
                    .tabs
                    .get_mut(&tab)
                    .filter(|doc| generation > doc.generation)
                {
                    *doc = ShadowTab {
                        generation,
                        open: true,
                        origin: None,
                        port: None,
                    };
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
                if let Some(doc) = self
                    .tabs
                    .get_mut(&tab)
                    .filter(|doc| doc.open && doc.generation == generation)
                {
                    doc.open = false;
                    doc.port = None;
                }
            }
            PageInput::Message {
                link,
                tab,
                generation,
                origin,
                text,
            } => {
                if !self.current(link) {
                    return;
                }
                let Some(doc) = self
                    .tabs
                    .get_mut(&tab)
                    .filter(|doc| doc.open && doc.generation == generation)
                else {
                    return;
                };
                let Some(origin) = BrowserOrigin::parse(origin)
                    .filter(|origin| !origin.is_http() || allow_localhost)
                    .filter(|origin| doc.origin.as_ref().is_none_or(|first| first == origin))
                else {
                    return;
                };
                if doc.origin.is_none() {
                    doc.origin = Some(origin);
                }
                if let Some(port) = port_of(text, "port-open") {
                    doc.port = Some(port);
                } else if let Some(port) = port_of(text, "port-close")
                    && doc.port.as_deref() == Some(port.as_str())
                {
                    doc.port = None;
                }
            }
        }
    }

    /// A text the host made for the page: it must be for the current link and an open document,
    /// on the port that document has open now.
    fn check(&mut self, reply: &PageReply) {
        assert!(self.current(reply.link), "{reply:?} for link {}", self.link);
        let doc = self
            .tabs
            .get_mut(&reply.tab)
            .filter(|doc| doc.open && doc.generation == reply.generation);
        assert!(doc.is_some(), "{reply:?}: no open document");
        let Some(doc) = doc else {
            return;
        };
        let value = yw_json::parse(&reply.text, &Limits::RESPONSE).unwrap_or(Value::Null);
        let object = value.as_object();
        let field = |key: &str| {
            object
                .and_then(|object| object.get(key))
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        assert_eq!(field("port"), doc.port, "{reply:?}: not the open port");
        let kind = field("kind");
        assert!(
            matches!(kind.as_deref(), Some("port-closed" | "port-message")),
            "{reply:?}"
        );
        match kind.as_deref() {
            Some("port-closed") => doc.port = None,
            Some("port-message") => {
                let inner = object
                    .and_then(|object| object.get("message"))
                    .and_then(Value::as_object)
                    .and_then(|message| message.get("kind"))
                    .and_then(Value::as_str);
                assert!(
                    matches!(inner, Some("activated" | "response" | "event")),
                    "{reply:?}"
                );
            }
            _ => {}
        }
    }
}

struct Lab {
    host: DocHost<CoreLink>,
    core: Arc<BrowserCore>,
    sink: Arc<Sink>,
    clock: Arc<TestClock>,
    shadow: Shadow,
    /// Requests handed to the wallet (their replies) and reads queued for a worker.
    waiting: Vec<Reply>,
    reads: Vec<ReadTask>,
    /// Activation nonces the page was told (per tab), to build requests the router can read.
    nonces: BTreeMap<u32, String>,
    allow_localhost: bool,
    /// The router's next id draw fails (the OS CSPRNG failing once).
    ids_fail: Arc<AtomicBool>,
    seen: Seen,
}

fn new_lab() -> Option<Lab> {
    let sink = Arc::new(Sink::default());
    let clock = Arc::new(TestClock::default());
    let core = BrowserCore::new(
        EXTENSION,
        Arc::clone(&sink) as Arc<dyn DappSink>,
        Arc::clone(&clock) as Arc<dyn yw_platform::clock::Clock>,
    );
    let settings = Settings::default();
    core.set_wallet(WalletView {
        vault: VaultView::Unlocked,
        chains: [1, 11_155_111]
            .into_iter()
            .filter_map(|id| chain_info(&settings, id).map(|info| ChainEntry { info, url: None }))
            .collect(),
        blocked: Vec::new(),
        evm_chain_id: settings.evm_chain_id,
        allow_localhost: true,
        sol_cluster: yw_core::sol::SolCluster::Mainnet,
        btc_network: yw_core::btc::BtcNetwork::Mainnet,
        btc_enabled: false,
        sol_accounts: Vec::new(),
        btc_accounts: Vec::new(),
    });
    let account = yw_core::evm::address::parse_address(ACCOUNT).ok();
    let origin = BrowserOrigin::parse(ORIGINS[0]);
    if let (Some(account), Some(origin)) = (account, origin)
        && let Some(grant) = ConnectedSite::new(origin, vec![account], 11_155_111, 0)
    {
        core.upsert_grant(grant);
    }
    let due = Arc::new(AtomicBool::new(false));
    let inbox = RouterInbox::new(doc_host::bell(Arc::clone(&due), rung));
    let link = CoreLink::open(Arc::clone(&core), &inbox);
    let ids_fail = Arc::new(AtomicBool::new(false));
    let mut os = yw_engine::browser::router::os_ids();
    let fail = Arc::clone(&ids_fail);
    let router = DocumentRouter::new(
        link,
        inbox,
        RouterConfig {
            extension_id: EXTENSION.to_owned(),
            clock: Arc::clone(&clock) as Arc<dyn yw_platform::clock::Clock>,
            ids: Box::new(move || {
                if fail.swap(false, Ordering::SeqCst) {
                    None
                } else {
                    os()
                }
            }),
        },
    )?;
    let _ = sink.take();
    Some(Lab {
        host: DocHost::new(router, due),
        core,
        sink,
        clock,
        shadow: Shadow::default(),
        waiting: Vec::new(),
        reads: Vec::new(),
        nonces: BTreeMap::new(),
        allow_localhost: false,
        ids_fail,
        seen: Seen::default(),
    })
}

fn header(kind: &str) -> String {
    format!(r#""namespace":"your-wallet","version":1,"kind":"{kind}""#)
}

impl Lab {
    /// One input as `:browser` would send it (or a mutation of it).
    fn input(&mut self, rng: &mut Rng) -> Vec<u8> {
        let link = match self.shadow.link {
            0 => 1,
            current => match rng.below(40) {
                0 => current.saturating_add(1),
                1 => current.saturating_sub(1).max(1),
                _ => current,
            },
        };
        let known: Vec<u32> = self.shadow.tabs.keys().copied().collect();
        let tab = if known.is_empty() || rng.below(8) == 0 {
            rng.small(80) + 1
        } else {
            known[rng.index(known.len())]
        };
        let generation = self
            .shadow
            .tabs
            .get(&tab)
            .map_or(1, |doc| doc.generation)
            .saturating_add(rng.small(3))
            .saturating_sub(u32::from(rng.below(6) == 0))
            .max(1);
        let control = |kind: u8, tab: u32, generation: u32| {
            doc_host::encode(kind, link, tab, generation, &[], &[])
        };
        let bytes = match rng.below(400) {
            0 => control(KIND_LINK, 0, 0),
            1 => control(KIND_LOST, 0, 0),
            2..=29 => control(KIND_TAB_OPEN, rng.small(80) + 1, 0),
            30..=41 => control(KIND_TAB_CLOSE, tab, 0),
            42..=81 => control(KIND_GEN_UP, tab, generation),
            82..=89 => control(KIND_CANCEL, tab, generation),
            _ => {
                // Mostly the document's own origin; sometimes any of the list.
                let own = self
                    .shadow
                    .tabs
                    .get(&tab)
                    .and_then(|doc| doc.origin.as_ref())
                    .map(|origin| origin.as_str().to_owned());
                let origin = match own {
                    Some(own) if rng.below(6) != 0 => own,
                    _ if rng.below(4) == 0 => ORIGINS[rng.index(ORIGINS.len())].to_owned(),
                    _ => ORIGINS[rng.index(3)].to_owned(),
                };
                let text = self.text(rng, tab);
                doc_host::encode(
                    KIND_MESSAGE,
                    link,
                    tab,
                    self.shadow
                        .tabs
                        .get(&tab)
                        .filter(|_| rng.below(10) != 0)
                        .map_or(generation, |doc| doc.generation),
                    origin.as_bytes(),
                    text.as_bytes(),
                )
            }
        };
        if rng.below(12) == 0 {
            rng.mutate(bytes)
        } else {
            bytes
        }
    }

    /// A page message for `tab`: a port opened or closed, or a request with the nonce it was given.
    fn text(&mut self, rng: &mut Rng, tab: u32) -> String {
        let doc = self.shadow.tabs.get(&tab);
        let unconnected = doc.is_some_and(|doc| doc.open && doc.port.is_none());
        let open = doc.and_then(|doc| doc.port.clone());
        let port = match (open, rng.below(4)) {
            (Some(port), 0..=2) => port,
            _ => format!("{:032x}", rng.below(u64::MAX)),
        };
        // A document with no port mostly opens one first, as the bridge does at its first request.
        let pick = if unconnected && rng.below(10) < 7 {
            0
        } else {
            rng.below(100)
        };
        match pick {
            0..=7 => format!(r#"{{{},"port":"{port}"}}"#, header("port-open")),
            8..=12 => format!(r#"{{{},"port":"{port}"}}"#, header("port-close")),
            13..=15 => {
                let nonce = self.nonces.get(&tab).cloned().unwrap_or_default();
                format!(
                    r#"{{{},"activationNonce":"{nonce}","reason":"content-port-disconnect"}}"#,
                    header("disconnect")
                )
            }
            _ => {
                let nonce = self.nonces.get(&tab).cloned().unwrap_or_default();
                let (method, params) = METHODS[rng.index(METHODS.len())];
                format!(
                    r#"{{{},"activationNonce":"{nonce}","id":"{:032x}","method":"{method}","params":{params}}}"#,
                    header("request"),
                    rng.below(64)
                )
            }
        }
    }

    /// Delivers what the host made, checks it, and remembers the nonces the page was told.
    fn deliver(&mut self) {
        for reply in self.host.take_out() {
            self.shadow.check(&reply);
            let value = yw_json::parse(&reply.text, &Limits::RESPONSE).unwrap_or(Value::Null);
            let message = value
                .as_object()
                .and_then(|object| object.get("message"))
                .and_then(Value::as_object);
            let Some(message) = message else {
                self.seen.closed += 1;
                continue;
            };
            let text = |key: &str| message.get(key).and_then(Value::as_str);
            match text("kind") {
                Some("activated") => {
                    self.seen.activated += 1;
                    if let Some(nonce) = text("activationNonce") {
                        self.nonces.insert(reply.tab, nonce.to_owned());
                    }
                }
                Some("event") => self.seen.events += 1,
                _ => {
                    let code = message
                        .get("error")
                        .and_then(Value::as_object)
                        .and_then(|error| error.get("code"))
                        .and_then(Value::as_number)
                        .and_then(yw_json::Number::as_i64);
                    match code {
                        None => self.seen.results += 1,
                        Some(-32_603) => self.seen.timed_out += 1,
                        Some(-32_005) => self.seen.limited += 1,
                        Some(_) => {}
                    }
                }
            }
        }
        for event in self.sink.take() {
            if let DappEvent::Request(request) = event {
                self.seen.handed += 1;
                self.waiting.push(request.reply);
            }
        }
        while let Some(task) = self.core.try_next_read() {
            self.seen.queued += 1;
            self.reads.push(task);
        }
        self.seen.most_documents = self
            .seen
            .most_documents
            .max(self.host.router().document_count());
    }

    /// The bounds and the "no request outlives its document" rule.
    fn check_bounds(&mut self) {
        let router = self.host.router();
        assert!(self.host.tab_count() <= TABS_MAX);
        assert!(self.host.tab_count() == self.shadow.tabs.len());
        assert!(router.document_count() <= MAX_ACTIVE_DOCUMENTS);
        assert!(router.document_count() <= self.host.tab_count());
        assert!(router.tracked_tabs() <= MAX_TRACKED_TABS);
        assert!(router.pending_count() <= MAX_GLOBAL_PENDING);
        let mut live = HashSet::new();
        for (tab, doc) in &self.shadow.tabs {
            let key = self.host.router_key(*tab, doc.generation);
            assert!(key.is_some(), "tab {tab} unknown to the host");
            let Some(key) = key else {
                continue;
            };
            assert!(router.pending_of(key) <= MAX_PENDING_PER_DOCUMENT);
            if let Some(nonce) = router.activation_of(key) {
                assert!(doc.open, "an activation of an ended document");
                live.insert(nonce);
            }
        }
        let core = &self.core;
        self.waiting.retain(|reply| core.is_pending(reply));
        self.reads.retain(|task| core.is_pending(&task.reply));
        for reply in self
            .waiting
            .iter()
            .chain(self.reads.iter().map(|task| &task.reply))
        {
            assert!(
                live.contains(&reply.correlation.activation_nonce),
                "a request outlived its document"
            );
        }
    }

    fn step(&mut self, rng: &mut Rng) {
        match rng.below(40) {
            0 => {
                // The main timer: time moves on, deadlines end requests.
                let ms = [10, 500, 1_000, 30_000, 61_000, 601_000][rng.index(6)];
                self.clock.0.fetch_add(ms, Ordering::SeqCst);
                self.host.tick();
            }
            1 if !self.waiting.is_empty() => {
                let at = rng.index(self.waiting.len());
                let reply = self.waiting.swap_remove(at);
                let said = if rng.below(2) == 0 {
                    Ok(Value::String("0x00".to_owned()))
                } else {
                    Err(ProviderError::UserRejected)
                };
                let _ = self.core.respond(&reply, said);
                self.host.pump();
            }
            2 if !self.reads.is_empty() => {
                let at = rng.index(self.reads.len());
                let task = self.reads.swap_remove(at);
                self.core
                    .finish_read(&task, Ok(Value::String("0x10".to_owned())));
                self.host.pump();
            }
            3 => {
                self.core.lock_wallet();
                self.host.pump();
            }
            4 => {
                let grants = self.core.grants();
                let _ = self.core.unlock_wallet(grants);
                self.host.pump();
            }
            5 => self.allow_localhost = !self.allow_localhost,
            6 => {
                // A page that pours requests out at one instant (spec/15 §7.6 token buckets).
                let connected: Vec<(u32, u32, BrowserOrigin)> = self
                    .shadow
                    .tabs
                    .iter()
                    .filter(|(_, doc)| doc.open && doc.port.is_some())
                    .filter_map(|(tab, doc)| Some((*tab, doc.generation, doc.origin.clone()?)))
                    .collect();
                if !connected.is_empty() {
                    let (tab, generation, origin) = connected[rng.index(connected.len())].clone();
                    let nonce = self.nonces.get(&tab).cloned().unwrap_or_default();
                    for id in 0..100 {
                        let text = format!(
                            r#"{{{},"activationNonce":"{nonce}","id":"{:032x}","method":"eth_chainId","params":[]}}"#,
                            header("request"),
                            1_000 + id
                        );
                        let bytes = doc_host::encode(
                            KIND_MESSAGE,
                            self.shadow.link,
                            tab,
                            generation,
                            origin.as_str().as_bytes(),
                            text.as_bytes(),
                        );
                        assert!(self.host.input(&bytes, self.allow_localhost));
                    }
                }
            }
            7 => self.ids_fail.store(true, Ordering::SeqCst),
            _ => {
                let bytes = self.input(rng);
                if let Some(input) = doc_host::decode(&bytes) {
                    self.shadow.apply(input, self.allow_localhost);
                }
                let taken = self.host.input(&bytes, self.allow_localhost);
                assert_eq!(taken, doc_host::decode(&bytes).is_some());
                if rng.below(3) == 0 {
                    self.host.pump();
                }
            }
        }
        self.deliver();
        self.check_bounds();
    }
}

/// Iterations: `YW_FUZZ_RUNS` when set to a positive number (the short smoke run of
/// `scripts/check.ps1`), otherwise 1,000,000 (spec/09 §2.4).
#[expect(
    clippy::disallowed_methods,
    reason = "the iteration count of a test tool; yw-android itself never reads the environment"
)]
fn runs() -> u32 {
    std::env::var("YW_FUZZ_RUNS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|&runs| runs > 0)
        .unwrap_or(1_000_000)
}

#[test]
#[ignore = "fuzz-lite: run with --ignored (scripts/check.ps1 runs it with YW_FUZZ_RUNS)"]
fn fuzz_lite_android_doc_host() {
    let mut rng = Rng(0x5eed_d0c0_a410_0001);
    let mut lab = new_lab().expect("a router (randomness)");
    let mut seen = Seen::default();
    let add = |lab: &Lab, seen: &mut Seen| {
        seen.activated += lab.seen.activated;
        seen.results += lab.seen.results;
        seen.timed_out += lab.seen.timed_out;
        seen.limited += lab.seen.limited;
        seen.closed += lab.seen.closed;
        seen.events += lab.seen.events;
        seen.handed += lab.seen.handed;
        seen.queued += lab.seen.queued;
        seen.most_documents = seen.most_documents.max(lab.seen.most_documents);
    };
    for run in 0..runs() {
        // A fresh process now and then (the router lives as long as the main process).
        if run % 5_000 == 4_999 {
            add(&lab, &mut seen);
            lab = new_lab().expect("a router (randomness)");
        }
        lab.step(&mut rng);
    }
    add(&lab, &mut seen);
    assert!(
        runs() < 1_000 || (seen.activated > 0 && seen.results > 0 && seen.handed > 0),
        "an empty run: {seen:?}"
    );
    // The gate's 20,000 steps met every limit and deadline (2026-12-06: 11,319 rate-limited, 36
    // timed out, 19 documents at once; since the A4-10 review, 2026-12-07, with the id failures:
    // 9,047 rate-limited, 22 timed out, 125 ports closed, 16 documents at once).
    assert!(
        runs() < 20_000
            || (seen.limited > 0
                && seen.timed_out > 0
                && seen.queued > 0
                && seen.events > 0
                && seen.closed > 0
                && seen.most_documents >= 8),
        "a thin run: {seen:?}"
    );
}
