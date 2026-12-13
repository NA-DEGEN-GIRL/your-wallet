//! The document host over the real dispatcher (2026-12-05 A4-7, spec/15 §7.5): the relay's
//! frames as `:browser` sends them, scripted, and what reaches which document.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use yw_engine::browser::router::{CoreLink, DocumentRouter, RouterConfig, RouterInbox};
use yw_engine::browser::{BrowserCore, ChainEntry, DappEvent, DappSink, VaultView, WalletView};
use yw_engine::flow::evm::chain_info;
use yw_engine::settings::Settings;
use yw_json::{Limits, Value};

use super::{
    DocHost, KIND_CANCEL, KIND_GEN_UP, KIND_LINK, KIND_LOST, KIND_MESSAGE, KIND_TAB_CLOSE,
    KIND_TAB_OPEN, PAGE_TAG, PageInput, PageReply, decode, encode,
};

const SITE: &str = "https://dapp.example";
const PORT_A: &str = "0123456789abcdef0123456789abcdef";
const PORT_B: &str = "fedcba9876543210fedcba9876543210";
const EXTENSION: &str = "abcdefghijklmnopabcdefghijklmnop";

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

struct Lab {
    host: DocHost<CoreLink>,
    core: Arc<BrowserCore>,
    sink: Arc<Sink>,
    clock: Arc<TestClock>,
    due: Arc<AtomicBool>,
}

fn rung() {}

fn lab(vault: VaultView) -> Lab {
    let sink = Arc::new(Sink::default());
    let clock = Arc::new(TestClock::default());
    let core = BrowserCore::new(
        EXTENSION,
        Arc::clone(&sink) as Arc<dyn DappSink>,
        Arc::clone(&clock) as Arc<dyn yw_platform::clock::Clock>,
    );
    let settings = Settings::default();
    core.set_wallet(WalletView {
        vault,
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
    let due = Arc::new(AtomicBool::new(false));
    let inbox = RouterInbox::new(super::bell(Arc::clone(&due), rung));
    let link = CoreLink::open(Arc::clone(&core), &inbox);
    let router = DocumentRouter::new(
        link,
        inbox,
        RouterConfig {
            extension_id: EXTENSION.to_owned(),
            clock: Arc::clone(&clock) as Arc<dyn yw_platform::clock::Clock>,
            ids: yw_engine::browser::router::os_ids(),
        },
    )
    .unwrap();
    let _ = sink.take();
    Lab {
        host: DocHost::new(router, Arc::clone(&due)),
        core,
        sink,
        clock,
        due,
    }
}

fn control(kind: u8, link: u32, tab: u32, generation: u32) -> Vec<u8> {
    encode(kind, link, tab, generation, &[], &[])
}

fn message(link: u32, tab: u32, generation: u32, origin: &str, text: &str) -> Vec<u8> {
    encode(
        KIND_MESSAGE,
        link,
        tab,
        generation,
        origin.as_bytes(),
        text.as_bytes(),
    )
}

fn port_open(port: &str) -> String {
    format!(r#"{{"namespace":"your-wallet","version":1,"kind":"port-open","port":"{port}"}}"#)
}

fn port_close(port: &str) -> String {
    format!(r#"{{"namespace":"your-wallet","version":1,"kind":"port-close","port":"{port}"}}"#)
}

fn request(nonce: &str, id: u64, method: &str) -> String {
    format!(
        r#"{{"namespace":"your-wallet","version":1,"kind":"request","activationNonce":"{nonce}","id":"{id:032x}","method":"{method}","params":[]}}"#
    )
}

/// A reply's wrapper: (port, kind, the router message or `None` for `port-closed`).
fn unwrap(reply: &PageReply) -> (String, String, Option<Value>) {
    let value = yw_json::parse(&reply.text, &Limits::RESPONSE).unwrap();
    let object = value.as_object().unwrap();
    let text = |key: &str| {
        object
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    (text("port"), text("kind"), object.get("message").cloned())
}

fn kind_of(message: &Value) -> String {
    message
        .as_object()
        .and_then(|object| object.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn nonce_of(message: &Value) -> String {
    message
        .as_object()
        .and_then(|object| object.get("activationNonce"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

impl Lab {
    fn feed(&mut self, bytes: &[u8], allow_localhost: bool) -> Vec<PageReply> {
        assert!(self.host.input(bytes, allow_localhost), "a page input");
        self.host.pump();
        self.host.take_out()
    }

    /// Link 1, tab 1, generation `generation`, and a port opened on it: the activation nonce.
    fn open(&mut self, link: u32, generation: u32, port: &str) -> String {
        let _ = self.feed(&control(KIND_LINK, link, 0, 0), false);
        let _ = self.feed(&control(KIND_TAB_OPEN, link, 1, 0), false);
        let _ = self.feed(&control(KIND_GEN_UP, link, 1, generation), false);
        let replies = self.feed(&message(link, 1, generation, SITE, &port_open(port)), false);
        assert_eq!(replies.len(), 1, "{replies:?}");
        let (to, kind, inner) = unwrap(&replies[0]);
        assert_eq!((to.as_str(), kind.as_str()), (port, "port-message"));
        let inner = inner.unwrap_or(Value::Null);
        assert_eq!(kind_of(&inner), "activated");
        assert_eq!(
            (replies[0].link, replies[0].tab, replies[0].generation),
            (link, 1, generation)
        );
        nonce_of(&inner)
    }
}

#[test]
fn the_page_input_is_strict() {
    let good = message(1, 2, 3, SITE, "{}");
    assert!(matches!(
        decode(&good),
        Some(PageInput::Message {
            link: 1,
            tab: 2,
            generation: 3,
            ..
        })
    ));
    // Wrong tag, link 0, tab 0, a negative Java int, an empty or non-ASCII origin, a text that is
    // not UTF-8, a control frame with a body, an unknown kind, a short header.
    let mut tag = good.clone();
    tag[0] = b'{';
    assert!(decode(&tag).is_none());
    assert!(decode(&message(0, 2, 3, SITE, "{}")).is_none());
    assert!(decode(&message(1, 0, 3, SITE, "{}")).is_none());
    assert!(decode(&message(1, 2, 0x8000_0000, SITE, "{}")).is_none());
    assert!(decode(&message(1, 2, 3, "", "{}")).is_none());
    assert!(decode(&message(1, 2, 3, "https://d\u{e9}.example", "{}")).is_none());
    assert!(
        decode(&encode(
            KIND_MESSAGE,
            1,
            2,
            3,
            SITE.as_bytes(),
            &[0xff, 0xfe]
        ))
        .is_none()
    );
    assert!(decode(&encode(KIND_GEN_UP, 1, 2, 3, b"x", &[])).is_none());
    assert!(decode(&encode(KIND_GEN_UP, 1, 2, 3, &[], b"x")).is_none());
    assert!(decode(&control(9, 1, 2, 3)).is_none());
    assert!(decode(&control(KIND_TAB_OPEN, 1, 2, 3)).is_none());
    assert!(decode(&control(KIND_LINK, 1, 2, 0)).is_none());
    assert!(decode(&good[..super::HEADER - 1]).is_none());
    let mut long = message(1, 2, 3, SITE, "");
    long.resize(super::PAGE_INPUT_MAX + 1, b' ');
    assert!(decode(&long).is_none());
    assert_eq!(good[0], PAGE_TAG);
    assert!(decode(&control(KIND_CANCEL, 1, 2, 3)).is_some());
    assert!(decode(&control(KIND_TAB_CLOSE, 1, 2, 0)).is_some());
    assert!(decode(&control(KIND_LOST, 1, 0, 0)).is_some());
}

#[test]
fn a_port_open_is_answered_on_its_port_only() {
    let mut lab = lab(VaultView::Unlocked);
    let nonce = lab.open(1, 1, PORT_A);
    // A request: its answer comes on the same port, for the same document.
    let replies = lab.feed(
        &message(1, 1, 1, SITE, &request(&nonce, 1, "eth_chainId")),
        false,
    );
    assert_eq!(replies.len(), 1, "{replies:?}");
    let (to, _, inner) = unwrap(&replies[0]);
    assert_eq!(to, PORT_A);
    assert_eq!(kind_of(&inner.unwrap_or(Value::Null)), "response");
    // The same document opens another port: the answers go to it, and a request with the
    // replaced activation's nonce is never answered.
    let replies = lab.feed(&message(1, 1, 1, SITE, &port_open(PORT_B)), false);
    assert_eq!(inner_kind(&replies[0]), "activated");
    let (to, _, inner) = unwrap(&replies[0]);
    assert_eq!(to, PORT_B);
    let fresh = nonce_of(&inner.unwrap_or(Value::Null));
    assert_ne!(fresh, nonce);
    let replies = lab.feed(
        &message(1, 1, 1, SITE, &request(&nonce, 2, "eth_chainId")),
        false,
    );
    assert!(replies.is_empty(), "{replies:?}");
    // A port-close of another port changes nothing; of this one ends the activation.
    assert!(
        lab.feed(&message(1, 1, 1, SITE, &port_close(PORT_A)), false)
            .is_empty()
    );
    assert!(
        lab.feed(&message(1, 1, 1, SITE, &port_close(PORT_B)), false)
            .is_empty()
    );
    assert!(
        lab.feed(
            &message(1, 1, 1, SITE, &request(&fresh, 3, "eth_chainId")),
            false
        )
        .is_empty()
    );
    assert_eq!(lab.host.router().document_count(), 0);
    assert!(lab.host.drops().no_port >= 2);
}

#[test]
fn stale_links_generations_and_nonces_are_never_answered() {
    let mut lab = lab(VaultView::Unlocked);
    let nonce = lab.open(1, 1, PORT_A);
    // A new document of the tab: the old generation's replayed request is dropped.
    assert!(lab.feed(&control(KIND_GEN_UP, 1, 1, 2), false).is_empty());
    let replay = message(1, 1, 1, SITE, &request(&nonce, 1, "eth_chainId"));
    assert!(lab.feed(&replay, false).is_empty());
    // The new document with the old nonce, before and after its own port: nothing.
    let stale_nonce = message(1, 1, 2, SITE, &request(&nonce, 1, "eth_chainId"));
    assert!(lab.feed(&stale_nonce, false).is_empty());
    let replies = lab.feed(&message(1, 1, 2, SITE, &port_open(PORT_B)), false);
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].generation, 2);
    assert_eq!(inner_kind(&replies[0]), "activated");
    assert!(lab.feed(&stale_nonce, false).is_empty());
    // An older generation announced again: refused.
    assert!(lab.feed(&control(KIND_GEN_UP, 1, 1, 1), false).is_empty());
    // A new link (a new `:browser`): every frame of the old link is dropped, and the tab must be
    // announced again.
    assert!(lab.feed(&control(KIND_LINK, 2, 0, 0), false).is_empty());
    assert!(
        lab.feed(&message(1, 1, 2, SITE, &port_open(PORT_A)), false)
            .is_empty()
    );
    assert!(
        lab.feed(&message(2, 1, 2, SITE, &port_open(PORT_A)), false)
            .is_empty()
    );
    assert_eq!(lab.host.router().document_count(), 0);
    let drops = lab.host.drops();
    assert!(
        drops.stale_link >= 1
            && drops.stale_document >= 2
            && drops.no_port >= 1
            && drops.control >= 1,
        "{drops:?}"
    );
    // The new link's own document is answered, under link 2: activated (2026-12-05 A4-7 review:
    // before, only the count was checked, and the reply was `port-closed`).
    let _ = lab.feed(&control(KIND_TAB_OPEN, 2, 1, 0), false);
    let _ = lab.feed(&control(KIND_GEN_UP, 2, 1, 1), false);
    let replies = lab.feed(&message(2, 1, 1, SITE, &port_open(PORT_A)), false);
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].link, 2);
    assert_eq!(inner_kind(&replies[0]), "activated");
}

/// The bridge message's own kind inside a reply (`port-closed` for a closed port).
fn inner_kind(reply: &PageReply) -> String {
    let (_, kind, inner) = unwrap(reply);
    inner.map_or(kind, |inner| kind_of(&inner))
}

/// 2026-12-05 A4-7 review (spec/15 §18 105 (1)): a new `:browser` numbers its tabs and
/// generations from 1 again, while the router lives on. The old life's tab 1 reached generation 3;
/// after the link was lost and a new one taken, the new life's tab 1 at generation 1 connects,
/// is answered, and gets nothing of the old life's documents.
#[test]
fn a_new_browser_life_starts_its_tabs_afresh() {
    let mut lab = lab(VaultView::Unlocked);
    let old = lab.open(1, 1, PORT_A);
    for generation in 2..=3 {
        let _ = lab.feed(&control(KIND_GEN_UP, 1, 1, generation), false);
    }
    let replies = lab.feed(&message(1, 1, 3, SITE, &port_open(PORT_B)), false);
    assert_eq!(inner_kind(&replies[0]), "activated");
    // `:browser` died; a new one links, opens tab 1 and its first document.
    let _ = lab.feed(&control(KIND_LOST, 1, 0, 0), false);
    let nonce = lab.open(2, 1, PORT_A);
    assert_ne!(nonce, old);
    let replies = lab.feed(
        &message(2, 1, 1, SITE, &request(&nonce, 1, "eth_chainId")),
        false,
    );
    assert_eq!(replies.len(), 1, "{replies:?}");
    assert_eq!(inner_kind(&replies[0]), "response");
    assert_eq!(
        (replies[0].link, replies[0].tab, replies[0].generation),
        (2, 1, 1)
    );
    // A second relink without a `LOST` (the same `:browser` linked again): the same.
    let nonce = lab.open(3, 1, PORT_B);
    let replies = lab.feed(
        &message(3, 1, 1, SITE, &request(&nonce, 2, "eth_chainId")),
        false,
    );
    assert_eq!(inner_kind(&replies[0]), "response");
    assert_eq!(lab.host.router().document_count(), 1);
}

/// The event and its accounts in a reply (`None`: no event).
fn event_of(reply: &PageReply) -> Option<(String, Value)> {
    let (_, _, inner) = unwrap(reply);
    let inner = inner?;
    let object = inner.as_object()?;
    (object.get("kind").and_then(Value::as_str) == Some("event")).then(|| {
        (
            object
                .get("event")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            object.get("payload").cloned().unwrap_or(Value::Null),
        )
    })
}

/// 2026-12-05 A4-7 review (spec/05 §4.4, spec/15 §7.5): the lock's `accountsChanged([])` reaches
/// the connected document; after a navigation, the unlock's accounts reach only the new document.
#[test]
fn lock_then_unlock_reaches_only_the_current_document() {
    let mut lab = lab(VaultView::Unlocked);
    let account =
        yw_core::evm::address::parse_address("0x1111111111111111111111111111111111111111").unwrap();
    let origin = yw_core::policy::BrowserOrigin::parse(SITE).unwrap();
    let grant = yw_core::policy::ConnectedSite::new(origin, vec![account], 1, 0).unwrap();
    lab.core.upsert_grant(grant.clone());
    let nonce = lab.open(1, 1, PORT_A);
    let replies = lab.feed(
        &message(1, 1, 1, SITE, &request(&nonce, 1, "eth_chainId")),
        false,
    );
    assert_eq!(inner_kind(&replies[0]), "response");
    lab.core.lock_wallet();
    lab.host.pump();
    let replies = lab.host.take_out();
    let events: Vec<_> = replies.iter().filter_map(event_of).collect();
    assert_eq!(events.len(), 1, "{replies:?}");
    assert_eq!(events[0].0, "accountsChanged");
    assert_eq!(events[0].1.as_array().map(<[Value]>::len), Some(0));
    assert_eq!(replies[0].generation, 1);
    // The tab's next document, which asked once (its session); then the unlock.
    let _ = lab.feed(&control(KIND_GEN_UP, 1, 1, 2), false);
    let replies = lab.feed(&message(1, 1, 2, SITE, &port_open(PORT_B)), false);
    assert_eq!(inner_kind(&replies[0]), "activated");
    let fresh = nonce_of(&unwrap(&replies[0]).2.unwrap_or(Value::Null));
    let replies = lab.feed(
        &message(1, 1, 2, SITE, &request(&fresh, 2, "eth_chainId")),
        false,
    );
    assert_eq!(inner_kind(&replies[0]), "response");
    let _ = lab.core.unlock_wallet(vec![grant]);
    lab.host.pump();
    let replies = lab.host.take_out();
    assert!(!replies.is_empty());
    assert!(
        replies.iter().all(|reply| reply.generation == 2),
        "{replies:?}"
    );
    let accounts = replies
        .iter()
        .filter_map(event_of)
        .find(|(name, _)| name == "accountsChanged")
        .map(|(_, payload)| payload.as_array().map_or(0, <[Value]>::len));
    assert_eq!(accounts, Some(1));
}

#[test]
fn origins_are_checked_again_here() {
    let mut lab = lab(VaultView::Unlocked);
    let _ = lab.feed(&control(KIND_LINK, 1, 0, 0), false);
    let _ = lab.feed(&control(KIND_TAB_OPEN, 1, 1, 0), false);
    let _ = lab.feed(&control(KIND_GEN_UP, 1, 1, 1), false);
    for refused in [
        "null",
        "file://",
        "https://dapp.example/path",
        "http://dapp.example",
        "http://localhost:5173",
        "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
        // 2026-12-13 (A7-14, fable F4): never the wallet's synthetic WalletConnect origin.
        "https://0123456789abcdef0123456789abcdef.fedcba9876543210fedcba9876543210.walletconnect.invalid",
        "https://dapp.invalid",
    ] {
        assert!(
            lab.feed(&message(1, 1, 1, refused, &port_open(PORT_A)), false)
                .is_empty(),
            "{refused}"
        );
    }
    assert_eq!(lab.host.drops().origin, 8);
    // With the toggle on, the loopback origin connects.
    let replies = lab.feed(
        &message(1, 1, 1, "http://localhost:5173", &port_open(PORT_A)),
        true,
    );
    assert_eq!(replies.len(), 1);
    assert_eq!(inner_kind(&replies[0]), "activated");
    // The generation's origin is fixed: another origin's message is dropped.
    assert!(
        lab.feed(&message(1, 1, 1, SITE, &port_open(PORT_B)), true)
            .is_empty()
    );
    // The toggle turned off: the loopback document's messages are dropped from then on.
    assert!(
        lab.feed(
            &message(1, 1, 1, "http://localhost:5173", &port_open(PORT_B)),
            false
        )
        .is_empty()
    );
    assert_eq!(lab.host.drops().origin, 10);
}

#[test]
fn a_navigation_or_a_page_cancel_ends_the_approval() {
    let mut lab = lab(VaultView::Unlocked);
    let nonce = lab.open(1, 1, PORT_A);
    let replies = lab.feed(
        &message(1, 1, 1, SITE, &request(&nonce, 1, "eth_requestAccounts")),
        false,
    );
    assert!(replies.is_empty(), "an approval waits: {replies:?}");
    let events = lab.sink.take();
    assert!(
        events
            .iter()
            .any(|event| matches!(event, DappEvent::Request(_))),
        "{}",
        events.len()
    );
    // The next document of the tab: the dispatcher cancels the approval, the page gets nothing.
    let replies = lab.feed(&control(KIND_GEN_UP, 1, 1, 2), false);
    assert!(replies.is_empty(), "{replies:?}");
    assert!(
        lab.sink
            .take()
            .iter()
            .any(|event| matches!(event, DappEvent::Closed(keys) if keys.len() == 1))
    );
    // The same by CANCEL (the generation ends with no new one yet).
    let _ = lab.feed(&message(1, 1, 2, SITE, &port_open(PORT_B)), false);
    let nonce = lab
        .host
        .router()
        .activation_of(lab.host.router_key(1, 2).unwrap())
        .map(|id| id.hex())
        .unwrap_or_default();
    let _ = lab.feed(
        &message(1, 1, 2, SITE, &request(&nonce, 2, "eth_requestAccounts")),
        false,
    );
    assert!(
        lab.sink
            .take()
            .iter()
            .any(|event| matches!(event, DappEvent::Request(_)))
    );
    assert!(lab.feed(&control(KIND_CANCEL, 1, 1, 2), false).is_empty());
    assert!(
        lab.sink
            .take()
            .iter()
            .any(|event| matches!(event, DappEvent::Closed(keys) if keys.len() == 1))
    );
    // The ended generation takes nothing more.
    assert!(
        lab.feed(&message(1, 1, 2, SITE, &port_open(PORT_A)), false)
            .is_empty()
    );
    assert_eq!(lab.host.router().document_count(), 0);
}

#[test]
fn a_closed_tab_or_a_lost_link_ends_its_requests() {
    let mut lab = lab(VaultView::Unlocked);
    let nonce = lab.open(1, 1, PORT_A);
    let _ = lab.feed(
        &message(1, 1, 1, SITE, &request(&nonce, 1, "eth_requestAccounts")),
        false,
    );
    let _ = lab.sink.take();
    let _ = lab.feed(&control(KIND_TAB_CLOSE, 1, 1, 0), false);
    assert!(
        lab.sink
            .take()
            .iter()
            .any(|event| matches!(event, DappEvent::Closed(keys) if keys.len() == 1))
    );
    let nonce = lab.open(1, 1, PORT_A);
    let _ = lab.feed(
        &message(1, 1, 1, SITE, &request(&nonce, 2, "eth_requestAccounts")),
        false,
    );
    let _ = lab.sink.take();
    // A lost link of another number changes nothing; the current one's ends every document.
    let _ = lab.feed(&control(KIND_LOST, 7, 0, 0), false);
    assert!(lab.sink.take().is_empty());
    let _ = lab.feed(&control(KIND_LOST, 1, 0, 0), false);
    assert!(
        lab.sink
            .take()
            .iter()
            .any(|event| matches!(event, DappEvent::Closed(keys) if keys.len() == 1))
    );
    assert!(
        lab.feed(&message(1, 1, 1, SITE, &port_open(PORT_A)), false)
            .is_empty()
    );
}

/// A `personal_sign` of the granted account (a request the wallet shows a window for).
fn sign_request(nonce: &str, id: u64) -> String {
    format!(
        r#"{{"namespace":"your-wallet","version":1,"kind":"request","activationNonce":"{nonce}","id":"{id:032x}","method":"personal_sign","params":["0x68656c6c6f","0x1111111111111111111111111111111111111111"]}}"#
    )
}

/// The one `Closed` batch among `events` (none: `None`), and that nothing came as `Cancel`.
fn closed_batch(events: &[DappEvent]) -> Option<Vec<yw_engine::browser::RequestKey>> {
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, DappEvent::Cancel(_))),
        "a document's end is never one Cancel per request"
    );
    let batches: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            DappEvent::Closed(keys) => Some(keys.clone()),
            _ => None,
        })
        .collect();
    assert!(batches.len() <= 1, "one batch: {}", batches.len());
    batches.into_iter().next()
}

/// 2026-12-07 android-a4 phase review (spec/15 §18 10·110 (1)): the requests one input ends — a
/// document's two waiting approvals at its navigation, or every tab's at a lost link — reach the
/// wallet as one `Closed` in request-id order, so the wallet closes the shown window last and
/// opens no window of an ending document. Before, each became its own `Cancel` in arrival order,
/// and the shown request (the first to arrive) closed first, which opened the next one's window
/// only for the next `Cancel` to close it (yw-engine `tests/site_closed.rs` pins the wallet's
/// half over this same router).
#[test]
fn a_documents_end_cancels_its_requests_in_one_batch() {
    let mut lab = lab(VaultView::Unlocked);
    let account =
        yw_core::evm::address::parse_address("0x1111111111111111111111111111111111111111").unwrap();
    let origin = yw_core::policy::BrowserOrigin::parse(SITE).unwrap();
    lab.core
        .upsert_grant(yw_core::policy::ConnectedSite::new(origin, vec![account], 1, 0).unwrap());
    let nonce = lab.open(1, 1, PORT_A);
    for id in [7, 2] {
        assert!(
            lab.feed(&message(1, 1, 1, SITE, &sign_request(&nonce, id)), false)
                .is_empty()
        );
    }
    let asked = lab.sink.take();
    assert_eq!(
        asked
            .iter()
            .filter(|event| matches!(event, DappEvent::Request(_)))
            .count(),
        2
    );
    // The navigation: one batch, request 2 before request 7.
    let _ = lab.feed(&control(KIND_GEN_UP, 1, 1, 2), false);
    let keys = closed_batch(&lab.sink.take()).unwrap();
    assert_eq!(keys.len(), 2);
    assert!(keys[0].request < keys[1].request, "request-id order");
    // Two tabs with one waiting approval each, then the link is lost: one batch for both.
    let replies = lab.feed(&message(1, 1, 2, SITE, &port_open(PORT_B)), false);
    let second = nonce_of(&unwrap(&replies[0]).2.unwrap_or(Value::Null));
    assert!(
        lab.feed(&message(1, 1, 2, SITE, &sign_request(&second, 3)), false)
            .is_empty()
    );
    let _ = lab.feed(&control(KIND_TAB_OPEN, 1, 2, 0), false);
    let _ = lab.feed(&control(KIND_GEN_UP, 1, 2, 1), false);
    let replies = lab.feed(&message(1, 2, 1, SITE, &port_open(PORT_A)), false);
    let third = nonce_of(&unwrap(&replies[0]).2.unwrap_or(Value::Null));
    assert!(
        lab.feed(&message(1, 2, 1, SITE, &sign_request(&third, 4)), false)
            .is_empty()
    );
    let _ = lab.sink.take();
    let _ = lab.feed(&control(KIND_LOST, 1, 0, 0), false);
    let keys = closed_batch(&lab.sink.take()).unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(lab.host.router().pending_count(), 0);
}

/// 2026-12-07 android-a4 phase review (spec/05 §2.12 Android, spec/15 §18 110 (2)): the page
/// bridge runs in the page's world, so a request's `compatMode` is the page's word. It reaches
/// the dispatcher (the windows' badge) only when it is its family's mode in the settings; until
/// the host is told the modes, every family is `off`.
#[test]
fn a_compat_mode_reaches_the_badge_only_when_chosen() {
    let mut lab = lab(VaultView::Unlocked);
    let nonce = lab.open(1, 1, PORT_A);
    let connect = |id: u64, mode: &str| {
        format!(
            r#"{{"namespace":"your-wallet","version":1,"kind":"request","activationNonce":"{nonce}","id":"{id:032x}","method":"eth_requestAccounts","params":[],"compatMode":"{mode}"}}"#
        )
    };
    let badge = |lab: &mut Lab, id: u64, mode: &str| {
        let _ = lab.feed(&message(1, 1, 1, SITE, &connect(id, mode)), false);
        let requests: Vec<_> = lab
            .sink
            .take()
            .into_iter()
            .filter_map(|event| match event {
                DappEvent::Request(site) => Some(site.compat_mode),
                _ => None,
            })
            .collect();
        assert_eq!(requests.len(), 1, "{id}: the request still goes on");
        // The page cancels it, so the origin's next connect is a new request.
        let cancel = format!(
            r#"{{"namespace":"your-wallet","version":1,"kind":"cancel","activationNonce":"{nonce}","id":"{id:032x}","reason":"page-cancel"}}"#
        );
        let _ = lab.feed(&message(1, 1, 1, SITE, &cancel), false);
        let _ = lab.sink.take();
        requests[0]
    };
    // The host's start: every family off, the page's word is dropped.
    assert_eq!(badge(&mut lab, 1, "metamask"), None);
    let chosen = yw_engine::settings::BrowserModes::parse("metamask,off,off").unwrap();
    lab.host.set_compat_modes(chosen);
    assert_eq!(
        badge(&mut lab, 2, "metamask"),
        Some(yw_engine::browser::envelope::CompatMode::MetaMask)
    );
    // Another mode of the same family than the one chosen: dropped.
    assert_eq!(badge(&mut lab, 3, "rabby"), None);
}

#[test]
fn the_doorbell_rings_once_until_the_pump() {
    let mut lab = lab(VaultView::Unlocked);
    let nonce = lab.open(1, 1, PORT_A);
    assert!(!lab.due.load(Ordering::SeqCst));
    // An answer the dispatcher sends from outside the host (here: a read the dispatcher answers
    // at once) marks the host due; the pump clears it and delivers the answer.
    assert!(lab.host.input(
        &message(1, 1, 1, SITE, &request(&nonce, 1, "eth_chainId")),
        false
    ));
    let first = lab.host.take_out();
    let due = lab.due.load(Ordering::SeqCst);
    lab.host.pump();
    let second = lab.host.take_out();
    assert_eq!(first.len() + second.len(), 1);
    assert!(due || !first.is_empty());
    assert!(!lab.due.load(Ordering::SeqCst));
}

#[test]
fn a_request_past_its_deadline_ends_on_the_tick() {
    let mut lab = lab(VaultView::Unlocked);
    let nonce = lab.open(1, 1, PORT_A);
    let _ = lab.feed(
        &message(1, 1, 1, SITE, &request(&nonce, 1, "eth_requestAccounts")),
        false,
    );
    let _ = lab.sink.take();
    lab.clock.0.store(
        yw_engine::browser::INTERACTIVE_DEADLINE_MS + 1,
        Ordering::SeqCst,
    );
    lab.host.tick();
    let replies = lab.host.take_out();
    assert_eq!(replies.len(), 1, "{replies:?}");
    let (to, _, inner) = unwrap(&replies[0]);
    assert_eq!(to, PORT_A);
    assert_eq!(kind_of(&inner.unwrap_or(Value::Null)), "response");
    assert!(
        lab.sink
            .take()
            .iter()
            .any(|event| matches!(event, DappEvent::Cancel(_)))
    );
}

/// The bytes Java's `PageWire` writes (its JVM test `pageWire` pins the same arrays).
#[test]
fn the_java_bytes_are_read() {
    let gen_up = [0xB7, 5, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0, 0];
    assert!(matches!(
        decode(&gen_up),
        Some(PageInput::GenUp {
            link: 1,
            tab: 2,
            generation: 3
        })
    ));
    let mut message = vec![0xB7, 7, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 17, 0];
    message.extend_from_slice(b"https://a.example{}");
    assert!(matches!(
        decode(&message),
        Some(PageInput::Message {
            link: 1,
            tab: 2,
            generation: 3,
            origin: "https://a.example",
            text: b"{}",
        })
    ));
    let link = [0xB7, 1, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert!(matches!(decode(&link), Some(PageInput::Link { link: 4 })));
    assert_eq!(encode(KIND_GEN_UP, 1, 2, 3, &[], &[]), gen_up);
}

mod limits;
mod scenarios;
