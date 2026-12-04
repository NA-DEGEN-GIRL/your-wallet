//! spec/09 §2.4 `router` target (2026-12-05 A4-3, spec/15 §7.6): the Android document router
//! `browser::router::DocumentRouter` driven by 1,000,000 xorshift64* steps over a fake
//! dispatcher: connects of 300 tabs and their generations from two origins, page messages
//! (valid ones and byte mutations of them, from the document's origin or another), dispatcher
//! answers (current, stale, foreign), events, time and port closes. Invariants: no panic; at most
//! 128 documents, 512 pending requests, 64 per document, the pending count the sum of the
//! documents' (2026-12-05 A4-3 review: a reconnect leaves none behind); every dispatcher frame is a valid
//! envelope v1 of the dispatcher's own parser whose origin is the origin its document connected
//! with; the page gets a response only for an id it sent to that document, at most once per
//! request it sent; nothing reaches a document that was never activated.
//! Run with `cargo test --release -p yw-engine --test fuzz_lite_router -- --ignored`.

mod common;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use common::FakeClock;
use common::browser::GOLDEN_ID;
use yw_core::policy::BrowserOrigin;
use yw_engine::browser::envelope::{BrowserEvent, Correlation, Id32, Inbound, parse_inbound};
use yw_engine::browser::router::{
    DEFAULT_DISCONNECT_REASON, DocKey, DocumentRouter, MAX_ACTIVE_DOCUMENTS, MAX_GLOBAL_PENDING,
    MAX_PENDING_PER_DOCUMENT, NativeLink, PageOut, RouterConfig, RouterInbox,
};
use yw_engine::browser::{Outbound, Outlet};
use yw_engine::text::{json_object, json_str};
use yw_json::{Limits, Number, Value};

const METHODS: [&str; 8] = [
    "eth_chainId",
    "eth_requestAccounts",
    "eth_sendTransaction",
    "eth_blockNumber",
    "sol_connect",
    "btc_requestAccounts",
    "wallet_addEthereumChain",
    "no_such_method",
];
const MODES: [Option<&str>; 4] = [None, Some("metamask"), Some("phantom"), Some("xverse")];
const TABS: u64 = 300;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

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

#[derive(Clone, Default)]
struct Frames(Arc<Mutex<Vec<Vec<u8>>>>);

impl NativeLink for Frames {
    fn send(&self, frame: &[u8]) {
        if let Ok(mut frames) = self.0.lock() {
            frames.push(frame.to_vec());
        }
    }

    fn available(&self) -> bool {
        true
    }
}

impl Frames {
    fn take(&self) -> Vec<Vec<u8>> {
        self.0
            .lock()
            .map(|mut frames| std::mem::take(&mut *frames))
            .unwrap_or_default()
    }
}

fn n(value: u64) -> Value {
    Value::Number(Number::from_u64(value))
}

/// Iterations: `YW_FUZZ_RUNS` when set to a positive number (the short smoke run of
/// `scripts/check.ps1`), otherwise 1,000,000 (spec/09 §2.4).
#[expect(
    clippy::disallowed_methods,
    reason = "the iteration count of a test tool; yw-engine itself never reads the environment"
)]
fn runs() -> u64 {
    std::env::var("YW_FUZZ_RUNS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|&runs| runs > 0)
        .unwrap_or(1_000_000)
}

/// The id of a page message that reads as a request (whatever the router then makes of it).
fn asked_id(bytes: &[u8]) -> Option<String> {
    let value = yw_json::parse(bytes, &Limits::REQUEST).ok()?;
    let object = value.as_object()?;
    (object.get("kind")?.as_str()? == "request")
        .then(|| object.get("id")?.as_str().map(str::to_owned))
        .flatten()
}

/// One router and what the test knows about it.
struct World {
    router: DocumentRouter<Frames>,
    frames: Frames,
    inbox: RouterInbox,
    clock: Arc<FakeClock>,
    /// The origin of each document's last successful connect.
    connected: HashMap<DocKey, BrowserOrigin>,
    /// Documents that were ever activated.
    activated: HashSet<DocKey>,
    nonces: HashMap<DocKey, Id32>,
    /// Request messages the page sent per (document, id text), as the bytes read after any
    /// mutation, minus the responses it got.
    asked: HashMap<(DocKey, String), u64>,
    /// Request frames the dispatcher got (for answers).
    sent: Vec<Correlation>,
    session: Option<Id32>,
    /// Responses the page got.
    answered: u64,
    next_tab_generation: HashMap<u64, u64>,
}

impl World {
    fn new(seed: u64) -> Option<Self> {
        let frames = Frames::default();
        let inbox = RouterInbox::new(Arc::new(|| {}));
        let clock = Arc::new(FakeClock::at(1_700_000_000_000));
        let mut counter = seed;
        let router = DocumentRouter::new(
            frames.clone(),
            inbox.clone(),
            RouterConfig {
                extension_id: GOLDEN_ID.to_owned(),
                clock: Arc::clone(&clock) as Arc<dyn yw_engine::flow::evm::Clock>,
                ids: Box::new(move || {
                    counter = counter.wrapping_add(1);
                    let mut bytes = [0_u8; 32];
                    bytes[..8].copy_from_slice(&counter.to_be_bytes());
                    bytes[31] = 1;
                    Some(bytes)
                }),
            },
        )?;
        Some(Self {
            router,
            frames,
            inbox,
            clock,
            connected: HashMap::new(),
            activated: HashSet::new(),
            nonces: HashMap::new(),
            asked: HashMap::new(),
            sent: Vec::new(),
            session: None,
            answered: 0,
            next_tab_generation: HashMap::new(),
        })
    }

    fn message(&self, rng: &mut Rng, doc: DocKey) -> Vec<u8> {
        let nonce = match (self.nonces.get(&doc), rng.below(8)) {
            (Some(nonce), 1..) => nonce.hex(),
            _ => "f".repeat(64),
        };
        let id = 1 + rng.below(80);
        let base = vec![("namespace", json_str("your-wallet")), ("version", n(1))];
        let pairs = match rng.below(10) {
            0 => {
                let mut pairs = base;
                pairs.extend([
                    ("kind", json_str("cancel")),
                    ("activationNonce", json_str(&nonce)),
                    ("id", json_str(&format!("{id:032x}"))),
                    ("reason", json_str("page-cancel")),
                ]);
                pairs
            }
            1 => {
                let mut pairs = base;
                pairs.extend([
                    ("kind", json_str("disconnect")),
                    ("activationNonce", json_str(&nonce)),
                    ("reason", json_str("pagehide")),
                ]);
                pairs
            }
            _ => {
                let mut pairs = base;
                let method = METHODS[rng.index(METHODS.len())];
                pairs.extend([
                    ("kind", json_str("request")),
                    ("activationNonce", json_str(&nonce)),
                    ("id", json_str(&format!("{id:032x}"))),
                    ("method", json_str(method)),
                    ("params", Value::Array(Vec::new())),
                ]);
                if let Some(mode) = MODES[rng.index(MODES.len())] {
                    pairs.push(("compatMode", json_str(mode)));
                }
                pairs
            }
        };
        let bytes = yw_json::to_vec(&json_object(pairs));
        if rng.below(4) == 0 {
            rng.mutate(bytes)
        } else {
            bytes
        }
    }

    fn step(&mut self, rng: &mut Rng, origins: &[BrowserOrigin; 2]) -> TestResult {
        let tab = rng.below(TABS);
        let generation = *self.next_tab_generation.get(&tab).unwrap_or(&1);
        match rng.below(20) {
            0..=3 => {
                let generation = match rng.below(6) {
                    0 => generation.saturating_sub(1),
                    1 => {
                        self.next_tab_generation.insert(tab, generation + 1);
                        generation + 1
                    }
                    _ => generation,
                };
                let doc = DocKey { tab, generation };
                let origin = origins[rng.index(2)].clone();
                if self.router.connect(doc, origin.clone()) {
                    self.connected.insert(doc, origin);
                }
            }
            4..=11 => {
                let doc = DocKey { tab, generation };
                let bytes = self.message(rng, doc);
                let honest = self.connected.get(&doc).cloned();
                let origin = match (honest, rng.below(10)) {
                    (Some(origin), 1..) => origin,
                    _ => origins[rng.index(2)].clone(),
                };
                if let Some(id) = asked_id(&bytes) {
                    *self.asked.entry((doc, id)).or_insert(0) += 1;
                }
                self.router.receive(doc, &origin, &bytes);
            }
            12..=14 if !self.sent.is_empty() => {
                let mut correlation = self.sent[rng.index(self.sent.len())];
                match rng.below(8) {
                    0 => correlation.sequence += 1,
                    1 => correlation.session_id = Id32([9; 32]),
                    2 => correlation.activation_nonce = Id32([8; 32]),
                    _ => {}
                }
                let body = if rng.below(3) == 0 {
                    Err(yw_core::policy::ProviderError::UserRejected)
                } else {
                    Ok(json_str("0x1"))
                };
                self.inbox.send(Outbound::Response { correlation, body });
                self.router.pump();
            }
            15 => {
                if let (Some(session), Some(nonce)) = (
                    self.session,
                    self.nonces
                        .values()
                        .nth(rng.index(self.nonces.len().max(1))),
                ) {
                    self.inbox.send(Outbound::Event {
                        session_id: session,
                        activation_nonce: *nonce,
                        event: BrowserEvent::ChainChanged(rng.below(3)),
                    });
                    self.router.pump();
                }
            }
            16 | 17 => {
                self.clock.advance(rng.below(120_000));
                self.router.expire_due();
            }
            18 => self
                .router
                .disconnect(DocKey { tab, generation }, DEFAULT_DISCONNECT_REASON),
            _ => self.router.disconnect_tab(tab, "pagehide"),
        }
        self.check()
    }

    fn check(&mut self) -> TestResult {
        assert!(self.router.document_count() <= MAX_ACTIVE_DOCUMENTS);
        assert!(self.router.pending_count() <= MAX_GLOBAL_PENDING);
        for doc in self.nonces.keys() {
            assert!(self.router.pending_of(*doc) <= MAX_PENDING_PER_DOCUMENT);
        }
        for frame in self.frames.take() {
            let inbound = parse_inbound(&frame, GOLDEN_ID, true);
            let Ok(inbound) = inbound else {
                return Err(
                    format!("the dispatcher got a frame its parser refuses: {inbound:?}").into(),
                );
            };
            if let Inbound::Request(request) = inbound {
                let doc = self.nonces.iter().find_map(|(doc, nonce)| {
                    (*nonce == request.correlation.activation_nonce).then_some(*doc)
                });
                let doc = doc.ok_or("a request of an unknown activation")?;
                assert_eq!(
                    self.connected.get(&doc).map(BrowserOrigin::as_str),
                    Some(request.context.origin.as_str())
                );
                assert_eq!(request.context.tab_id, doc.tab);
                assert_eq!(
                    request.context.document_id,
                    format!("{}:{}", doc.tab, doc.generation)
                );
                self.session = Some(request.correlation.session_id);
                if self.sent.len() >= 4_096 {
                    self.sent.remove(0);
                }
                self.sent.push(request.correlation);
            }
        }
        for out in self.router.take_out() {
            match out {
                PageOut::Closed { doc } => {
                    self.nonces.remove(&doc);
                }
                PageOut::Message { doc, json } => {
                    let value = yw_json::parse(&json, &Limits::RESPONSE)?;
                    let object = value.as_object();
                    let kind = object.and_then(|o| o.get("kind")).and_then(Value::as_str);
                    match kind {
                        Some("activated") => {
                            let nonce = object
                                .and_then(|o| o.get("activationNonce"))
                                .and_then(Value::as_str)
                                .and_then(Id32::parse);
                            let nonce = nonce.ok_or("an activation without a nonce")?;
                            self.activated.insert(doc);
                            self.nonces.insert(doc, nonce);
                        }
                        Some("response") => {
                            assert!(self.activated.contains(&doc));
                            let id = object
                                .and_then(|o| o.get("id"))
                                .and_then(Value::as_str)
                                .ok_or("a response without an id")?
                                .to_owned();
                            let left = self.asked.get_mut(&(doc, id.clone()));
                            let left = left.filter(|left| **left > 0).ok_or_else(|| {
                                format!("a response the page never asked for: {doc:?} {id}")
                            })?;
                            *left -= 1;
                            self.answered += 1;
                        }
                        Some("event") => assert!(self.activated.contains(&doc)),
                        _ => return Err("an unknown page message".into()),
                    }
                }
            }
        }
        // Every live document was activated and not closed since, so it is a key of `nonces`.
        let sum: usize = self
            .nonces
            .keys()
            .map(|doc| self.router.pending_of(*doc))
            .sum();
        assert_eq!(sum, self.router.pending_count());
        Ok(())
    }
}

#[test]
#[ignore = "fuzz-lite (spec/09 §2.4 fallback)"]
fn fuzz_lite_router() -> TestResult {
    let origins = [
        BrowserOrigin::parse("https://dapp.example").ok_or("origin")?,
        BrowserOrigin::parse("https://other.example").ok_or("origin")?,
    ];
    let mut rng = Rng(0x726f_7574_6572_2121);
    let mut world = World::new(0).ok_or("router")?;
    let mut responses = 0_u64;
    let mut most_pending = 0;
    for run in 0..runs() {
        if rng.below(20_000) == 0 {
            world.router.shutdown();
            world.check()?;
            world = World::new(run << 20).ok_or("router")?;
        }
        let before = world.answered;
        world.step(&mut rng, &origins)?;
        responses += world.answered - before;
        most_pending = most_pending.max(world.router.pending_count());
    }
    assert!(responses > 0);
    assert!(most_pending > 0);
    Ok(())
}
