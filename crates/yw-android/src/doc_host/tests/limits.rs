//! The limits and deadlines of spec/15 §7.6 as the page meets them through the document host and the
//! real dispatcher, and the bounds of what a hostile page can make the main process keep
//! (2026-12-06 A4-10, spec/09 §2.6 A4-10). The router's own rules are pinned by the shared golden
//! (`v1-router.golden.json`) and fuzz-lite `router`; these pin that they reach the page the same
//! way behind `:browser`'s frames: a reconnecting page gets no new burst, a waiting read ends at its
//! deadline with -32603, the 65th waiting request of a document gets -32005, a request the router
//! cannot read is dropped unanswered, and documents, tabs and waiting requests stay bounded however
//! many documents a page loads — no request outlives its document.

use std::sync::atomic::Ordering;

use yw_engine::browser::router::{
    MAX_PENDING_PER_DOCUMENT, MAX_TRACKED_TABS, RATE_BURST, READ_DEADLINE_MS,
};
use yw_engine::browser::{DappEvent, Reply, VaultView};

use super::scenarios::{A, Doc, Said, ask_text, grant, port_of_tab, responses, sign_params};
use super::{
    KIND_GEN_UP, KIND_TAB_CLOSE, KIND_TAB_OPEN, Lab, control, inner_kind, lab, message, nonce_of,
    port_close, port_open, unwrap,
};

/// What `said` is, for the counts below: `Ok`, or the code and text of the error.
fn sorted(said: &Said) -> (bool, i64, String) {
    match said {
        Ok(_) => (true, 0, String::new()),
        Err((code, text)) => (false, *code, text.clone()),
    }
}

impl Lab {
    /// The clock moves `ms` on and the host takes the main timer's tick.
    fn later(&mut self, ms: u64) -> Vec<super::PageReply> {
        self.clock.0.fetch_add(ms, Ordering::SeqCst);
        self.host.tick();
        self.host.pump();
        self.host.take_out()
    }

    /// Tab `tab`'s document at generation `generation` opens port `port`: its new activation.
    fn reopen(&mut self, tab: u32, generation: u32, port: &str) -> Doc {
        let replies = self.feed(&message(1, tab, generation, A, &port_open(port)), false);
        assert_eq!(replies.len(), 1, "{replies:?}");
        assert_eq!(inner_kind(&replies[0]), "activated");
        Doc {
            tab,
            origin: A,
            nonce: nonce_of(&unwrap(&replies[0]).2.unwrap_or(yw_json::Value::Null)),
        }
    }

    /// A request of `doc` at `generation` (the scenarios' `ask` is generation 1 only).
    fn ask_at(
        &mut self,
        doc: &Doc,
        generation: u32,
        id: u64,
        method: &str,
        params: &str,
    ) -> Vec<super::PageReply> {
        let text = ask_text(&doc.nonce, id, method, params);
        self.feed(&message(1, doc.tab, generation, doc.origin, &text), false)
    }

    /// The dispatcher's replies of the approval-class requests handed to the wallet since the
    /// last call (nothing else of the sink is kept).
    fn site_replies(&self) -> Vec<Reply> {
        self.asked()
            .into_iter()
            .map(|request| request.reply)
            .collect()
    }
}

/// spec/15 §7.6, §18 101 (3): the token bucket is the document's, so a page that ends its port and
/// opens another again and again in one instant gets no more answers than one burst; the dispatcher's
/// own bucket ([05] §8.4) is per activation and lies behind it. Time refills it.
#[test]
fn a_reconnecting_page_gets_no_new_burst() {
    let mut lab = lab(VaultView::Unlocked);
    lab.link_up();
    let mut doc = lab.tab(1, A);
    let mut port = port_of_tab(1);
    let (mut answered, mut limited, mut id) = (0_u64, 0_u64, 0_u64);
    for round in 0..5_u32 {
        for _ in 0..100 {
            id += 1;
            for (_, _, said) in responses(&lab.ask(&doc, id, "eth_chainId", "[]")) {
                let (ok, code, text) = sorted(&said);
                if ok {
                    answered += 1;
                } else {
                    assert_eq!((code, text.as_str()), (-32005, "Rate limit exceeded."));
                    limited += 1;
                }
            }
        }
        // The page's bridge ends its port and opens another: a new activation, the same document.
        assert!(
            lab.feed(&message(1, 1, 1, A, &port_close(&port)), false)
                .is_empty()
        );
        port = format!("{:032x}", 0x100 + round);
        doc = lab.reopen(1, 1, &port);
    }
    assert_eq!(answered + limited, 500, "every request is answered");
    assert!(
        answered > 0 && answered <= RATE_BURST,
        "{answered} answered in one instant"
    );
    // Two seconds later the bucket has refilled: the next reads are answered.
    let _ = lab.later(2_000);
    for _ in 0..10 {
        id += 1;
        let said = responses(&lab.ask(&doc, id, "eth_chainId", "[]"));
        assert!(matches!(said.as_slice(), [(1, _, Ok(_))]), "{said:?}");
    }
}

/// spec/15 §7.6 (`READ_DEADLINE_MS`, -32603 `Request timed out.`) and `MAX_PENDING_PER_DOCUMENT`
/// (-32005 `Too many pending requests.`): reads that no read worker takes (the lab has none) wait;
/// the 65th waiting request of the document is refused at once; each waiting one ends at its
/// deadline, not a moment before, and is no longer waiting at the dispatcher (a late worker's
/// answer reaches nobody).
#[test]
fn a_waiting_read_ends_at_its_deadline_and_a_full_document_is_refused() {
    let mut lab = lab(VaultView::Unlocked);
    lab.link_up();
    let doc = lab.tab(1, A);
    let started = lab.clock.0.load(Ordering::SeqCst);
    let pending = u64::try_from(MAX_PENDING_PER_DOCUMENT).unwrap();
    for id in 1..=pending {
        // Spread over time so that neither bucket is what refuses.
        if id % 16 == 0 {
            let _ = lab.later(1_000);
        }
        let replies = lab.ask(&doc, id, "eth_blockNumber", "[]");
        assert!(replies.is_empty(), "read {id} waits: {replies:?}");
    }
    let key = lab.host.router_key(1, 1).unwrap();
    assert_eq!(lab.host.router().pending_of(key), MAX_PENDING_PER_DOCUMENT);
    let said = responses(&lab.ask(&doc, pending + 1, "eth_blockNumber", "[]"));
    assert_eq!(
        said,
        vec![(
            1,
            pending + 1,
            Err((-32005, "Too many pending requests.".to_owned()))
        )]
    );
    // A worker took the first read and is still busy with it.
    let task = lab.core.try_next_read().expect("a queued read");
    assert!(lab.core.is_pending(&task.reply));
    // Just before the first deadline: nothing.
    let now = lab.clock.0.load(Ordering::SeqCst);
    let replies = lab.later(started + READ_DEADLINE_MS - 1 - now);
    assert!(responses(&replies).is_empty(), "{replies:?}");
    // At it, and up to the last one's: every read ends -32603, once.
    let replies = lab.later(10_000);
    let said = responses(&replies);
    assert_eq!(said.len(), MAX_PENDING_PER_DOCUMENT, "{said:?}");
    assert!(said.iter().all(|(tab, _, said)| *tab == 1
        && sorted(said) == (false, -32603, "Request timed out.".to_owned())));
    assert_eq!(lab.host.router().pending_count(), 0);
    assert!(!lab.core.is_pending(&task.reply));
    lab.core
        .finish_read(&task, Ok(yw_json::Value::String("0x1".to_owned())));
    lab.host.pump();
    assert!(
        lab.host.take_out().is_empty(),
        "the late answer reaches nobody"
    );
}

/// spec/15 §7.6 (2026-12-05 A4-3 review, §18 101 (6)): `:browser` answers a message over the
/// byte limit (-32600) and never passes it on; one that comes anyway is not a page input. A
/// message under it that the router cannot read by `REQUEST`'s limits or its key set (too many
/// items, too deep, an extra key, an internal kind) is dropped unanswered and never waits.
#[test]
fn an_oversize_or_unreadable_request_is_dropped_unanswered() {
    let mut lab = lab(VaultView::Unlocked);
    lab.link_up();
    let doc = lab.tab(1, A);
    let huge = format!(
        r#"{{"namespace":"your-wallet","version":1,"kind":"request","activationNonce":"{}","id":"{:032x}","method":"eth_chainId","params":["{}"]}}"#,
        doc.nonce,
        1,
        "a".repeat(super::super::MESSAGE_MAX)
    );
    assert!(!lab.host.input(&message(1, 1, 1, A, &huge), false));
    let items = format!("[{}0]", "0,".repeat(4_200));
    let deep = format!("{}0{}", "[".repeat(40), "]".repeat(40));
    let extra = format!(
        r#"{{"namespace":"your-wallet","version":1,"kind":"request","activationNonce":"{}","id":"{:032x}","method":"eth_chainId","params":[],"origin":"https://dapp.example"}}"#,
        doc.nonce, 4
    );
    let internal = format!(
        r#"{{"namespace":"your-wallet","version":1,"kind":"response","activationNonce":"{}","id":"{:032x}","result":"0x1"}}"#,
        doc.nonce, 5
    );
    for text in [
        ask_text(&doc.nonce, 2, "eth_chainId", &items),
        ask_text(&doc.nonce, 3, "eth_chainId", &deep),
        extra,
        internal,
    ] {
        assert!(
            lab.feed(&message(1, 1, 1, A, &text), false).is_empty(),
            "{} B",
            text.len()
        );
    }
    assert_eq!(lab.host.router().pending_count(), 0);
    assert!(lab.sink.take().is_empty());
    // The document still works.
    let said = responses(&lab.ask(&doc, 6, "eth_chainId", "[]"));
    assert!(matches!(said.as_slice(), [(1, 6, Ok(_))]), "{said:?}");
}

/// spec/15 §7.5–§7.6, the review's "unbounded growth" and "request surviving its page": eight tabs
/// load 17 documents each (136 documents, more than the router's 128), each document opening its
/// port and asking for a signature that waits for the wallet; then 300 more tabs open, load a
/// document and close. The host keeps at most its 64 tabs and the router at most its 256 tab
/// memories and only the live documents; a request of an ended document is never still waiting at
/// the dispatcher, and only the live documents' requests are.
#[test]
fn documents_stay_bounded_and_no_request_outlives_its_document() {
    let mut lab = lab(VaultView::Unlocked);
    grant(&lab, A);
    lab.link_up();
    let mut asked: Vec<(u32, u32, Reply)> = Vec::new();
    let mut id = 0_u64;
    for tab in 1..=8_u32 {
        let _ = lab.feed(&control(KIND_TAB_OPEN, 1, tab, 0), false);
    }
    for generation in 1..=17_u32 {
        for tab in 1..=8_u32 {
            let _ = lab.feed(&control(KIND_GEN_UP, 1, tab, generation), false);
            let doc = lab.reopen(tab, generation, &port_of_tab(tab));
            id += 1;
            let replies = lab.ask_at(&doc, generation, id, "personal_sign", &sign_params());
            assert!(responses(&replies).is_empty(), "{replies:?}");
            let replies = lab.site_replies();
            assert_eq!(
                replies.len(),
                1,
                "one approval for document {tab}/{generation}"
            );
            asked.push((tab, generation, replies[0]));
            assert!(lab.host.router().document_count() <= 8);
        }
    }
    for (tab, generation, reply) in &asked {
        assert_eq!(
            lab.core.is_pending(reply),
            *generation == 17,
            "document {tab}/{generation}"
        );
    }
    assert_eq!(lab.host.router().pending_count(), 8);
    for tab in 9..=308_u32 {
        let _ = lab.feed(&control(KIND_TAB_OPEN, 1, tab, 0), false);
        let _ = lab.feed(&control(KIND_GEN_UP, 1, tab, 1), false);
        let doc = lab.reopen(tab, 1, &port_of_tab(tab));
        let said = responses(&lab.ask_at(&doc, 1, 1, "eth_chainId", "[]"));
        assert!(matches!(said.as_slice(), [(_, 1, Ok(_))]), "{said:?}");
        let _ = lab.feed(&control(KIND_TAB_CLOSE, 1, tab, 0), false);
        assert!(lab.host.tab_count() <= super::super::TABS_MAX);
        assert!(lab.host.router().tracked_tabs() <= MAX_TRACKED_TABS);
        assert_eq!(lab.host.router().document_count(), 8);
    }
    assert_eq!(lab.host.tab_count(), 8);
    assert_eq!(lab.host.router().pending_count(), 8);
    // The eight live documents' requests end with their tabs; then nothing waits anywhere.
    for tab in 1..=8_u32 {
        let _ = lab.feed(&control(KIND_TAB_CLOSE, 1, tab, 0), false);
    }
    assert!(
        asked
            .iter()
            .all(|(_, _, reply)| !lab.core.is_pending(reply))
    );
    assert_eq!(lab.host.router().document_count(), 0);
    assert_eq!(lab.host.router().pending_count(), 0);
    let cancels = lab
        .sink
        .take()
        .into_iter()
        .filter(|event| matches!(event, DappEvent::Cancel(_) | DappEvent::Closed(_)))
        .count();
    assert!(cancels >= 8, "{cancels}");
}
