//! The test-dapp's scenarios over the document host and the real dispatcher with several tabs and
//! origins at once (2026-12-06 A4-9, spec/15 §7.5, spec/05 §3–§5, spec/09 §2.6 A4-9). The
//! wallet's own answer to an approval-class request is the dispatcher's `respond`, as the wallet
//! gives it after its window; what these pin is the Android part: which document an answer or an
//! event reaches, and that the page sees the canonical error codes and texts of spec/05 §5.

use yw_core::policy::{BrowserOrigin, ConnectedSite};
use yw_engine::browser::params::TxParams;
use yw_engine::browser::{DappEvent, SiteKind, SiteRequest, VaultView};
use yw_json::Value;

use super::{
    KIND_CANCEL, KIND_GEN_UP, KIND_LINK, KIND_TAB_OPEN, Lab, PageReply, control, event_of,
    inner_kind, kind_of, lab, message, nonce_of, port_open, unwrap,
};

pub(super) const A: &str = "https://dapp.example";
const B: &str = "https://other.example";
const ACCOUNT: &str = "0x1111111111111111111111111111111111111111";
const SEPOLIA: u64 = 11_155_111;
/// spec/05 §5 `Invalid params: <rule>` of a type other than 0 and 2 (EIP-7702's 0x4 among them).
const TYPE_RULE: &str = "Invalid params: transaction type is not supported (only 0 and 2).";
/// spec/05 §5 `Invalid params: <rule>` of a `chainId` other than the origin's chain.
const CHAIN_RULE: &str = "Invalid params: chainId does not match the site's network.";

/// A tab's open document: its tab, origin and activation nonce.
pub(super) struct Doc {
    pub(super) tab: u32,
    pub(super) origin: &'static str,
    pub(super) nonce: String,
}

/// The tab's own port (32 hex digits, one per tab).
pub(super) fn port_of_tab(tab: u32) -> String {
    format!("{tab:032x}")
}

pub(super) fn ask_text(nonce: &str, id: u64, method: &str, params: &str) -> String {
    format!(
        r#"{{"namespace":"your-wallet","version":1,"kind":"request","activationNonce":"{nonce}","id":"{id:032x}","method":"{method}","params":{params}}}"#
    )
}

/// What a response says: `Ok(result)` or `Err((code, message))`.
pub(super) type Said = Result<Value, (i64, String)>;

/// The responses among `replies`: (tab, request id, what it says).
pub(super) fn responses(replies: &[PageReply]) -> Vec<(u32, u64, Said)> {
    replies
        .iter()
        .filter_map(|reply| {
            let (_, _, inner) = unwrap(reply);
            let inner = inner?;
            if kind_of(&inner) != "response" {
                return None;
            }
            let object = inner.as_object()?;
            let id = u64::from_str_radix(object.get("id").and_then(Value::as_str)?, 16).ok()?;
            let said = match object.get("error").and_then(Value::as_object) {
                Some(error) => Err((
                    error
                        .get("code")
                        .and_then(Value::as_number)
                        .and_then(yw_json::Number::as_i64)
                        .unwrap_or_default(),
                    error
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                )),
                None => Ok(object.get("result").cloned().unwrap_or(Value::Null)),
            };
            Some((reply.tab, id, said))
        })
        .collect()
}

/// The events among `replies`: (tab, name, payload).
fn events(replies: &[PageReply]) -> Vec<(u32, String, Value)> {
    replies
        .iter()
        .filter_map(|reply| event_of(reply).map(|(name, payload)| (reply.tab, name, payload)))
        .collect()
}

fn origin(text: &str) -> BrowserOrigin {
    BrowserOrigin::parse(text).unwrap()
}

pub(super) fn grant(lab: &Lab, site: &str) {
    let account = yw_core::evm::address::parse_address(ACCOUNT).unwrap();
    lab.core
        .upsert_grant(ConnectedSite::new(origin(site), vec![account], SEPOLIA, 0).unwrap());
}

pub(super) fn sign_params() -> String {
    format!(r#"["0x48656c6c6f","{ACCOUNT}"]"#)
}

impl Lab {
    /// Link 1 (once per lab).
    pub(super) fn link_up(&mut self) {
        let _ = self.feed(&control(KIND_LINK, 1, 0, 0), false);
    }

    /// Tab `tab` of link 1 at generation 1 with `origin`, its port open.
    pub(super) fn tab(&mut self, tab: u32, origin: &'static str) -> Doc {
        let _ = self.feed(&control(KIND_TAB_OPEN, 1, tab, 0), false);
        let _ = self.feed(&control(KIND_GEN_UP, 1, tab, 1), false);
        let replies = self.feed(
            &message(1, tab, 1, origin, &port_open(&port_of_tab(tab))),
            false,
        );
        assert_eq!(replies.len(), 1, "{replies:?}");
        assert_eq!(replies[0].tab, tab);
        assert_eq!(inner_kind(&replies[0]), "activated");
        Doc {
            tab,
            origin,
            nonce: nonce_of(&unwrap(&replies[0]).2.unwrap_or(Value::Null)),
        }
    }

    pub(super) fn ask(&mut self, doc: &Doc, id: u64, method: &str, params: &str) -> Vec<PageReply> {
        let text = ask_text(&doc.nonce, id, method, params);
        self.feed(&message(1, doc.tab, 1, doc.origin, &text), false)
    }

    /// The approval-class requests the dispatcher handed the wallet since the last call.
    pub(super) fn asked(&self) -> Vec<SiteRequest> {
        self.sink
            .take()
            .into_iter()
            .filter_map(|event| match event {
                DappEvent::Request(request) => Some(*request),
                _ => None,
            })
            .collect()
    }

    /// The wallet answers `request` (after its window) and the host delivers it.
    fn answer(
        &mut self,
        request: &SiteRequest,
        said: Result<Value, yw_core::policy::ProviderError>,
    ) -> Vec<PageReply> {
        let _ = self.core.respond(&request.reply, said);
        self.host.pump();
        self.host.take_out()
    }
}

/// Two tabs of two origins and a third tab of the first origin, open at once: each read's answer
/// goes to the document that asked, each document using the same request id in turn (the reads are
/// answered at once, so no two of them are in flight together; two documents' same id in flight at
/// once is `an_approval_answer_reaches_only_the_document_that_asked`; 2026-12-06 A4-9 review: before,
/// this said "even when two documents use the same request id"); a connected origin's documents
/// read its account, the other origin's document reads none.
#[test]
fn every_tab_gets_only_its_own_answers() {
    let mut lab = lab(VaultView::Unlocked);
    lab.link_up();
    grant(&lab, A);
    let one = lab.tab(1, A);
    let two = lab.tab(2, B);
    let three = lab.tab(3, A);
    for doc in [&one, &two, &three] {
        let replies = lab.ask(doc, 7, "eth_accounts", "[]");
        let said = responses(&replies);
        assert_eq!(said.len(), 1, "{replies:?}");
        assert_eq!((said[0].0, said[0].1), (doc.tab, 7));
        let accounts = said[0]
            .2
            .as_ref()
            .unwrap()
            .as_array()
            .map_or(0, <[Value]>::len);
        assert_eq!(accounts, usize::from(doc.origin == A), "tab {}", doc.tab);
    }
}

/// Approval from another tab (spec/15 §7.5): tab 2 (origin B) asks to connect while tab 1 (origin
/// A) asks for a signature, both with request id 1 and in flight together. The wallet answers them
/// in the reverse order; each answer reaches only its own document and a second answer reaches
/// none. When tab 1 navigates first, the Android generation step ends its request at the
/// dispatcher (`DappEvent::Closed`), so the late answer has nothing to deliver and reaches neither
/// the old nor the new document (2026-12-06 A4-9 review: that step pins the dispatcher's drop
/// through the generation step, not the host's routing), and the old nonce's replay queues nothing.
#[test]
fn an_approval_answer_reaches_only_the_document_that_asked() {
    let mut lab = lab(VaultView::Unlocked);
    lab.link_up();
    grant(&lab, A);
    let one = lab.tab(1, A);
    let two = lab.tab(2, B);
    assert!(lab.ask(&one, 1, "personal_sign", &sign_params()).is_empty());
    assert!(lab.ask(&two, 1, "eth_requestAccounts", "[]").is_empty());
    let asked = lab.asked();
    assert_eq!(asked.len(), 2);
    let of = |site: &str| {
        asked
            .iter()
            .find(|request| request.origin == origin(site))
            .unwrap()
            .clone()
    };
    let (sign, connect) = (of(A), of(B));
    // B's connect first: only tab 2 hears it.
    let replies = lab.answer(&connect, Ok(Value::Array(Vec::new())));
    let said = responses(&replies);
    assert_eq!(said.len(), 1, "{replies:?}");
    assert_eq!((said[0].0, said[0].1), (2, 1));
    // The same answer again: nobody.
    assert!(responses(&lab.answer(&connect, Ok(Value::Null))).is_empty());
    // Tab 1 navigates before its signature's answer: the request ends at the dispatcher, and the
    // late answer reaches neither document.
    // (2026-12-07 android-a4 phase review: a document's end is one `Closed`, spec/15 §18 110 (1).)
    let _ = lab.feed(&control(KIND_GEN_UP, 1, 1, 2), false);
    assert!(
        lab.sink
            .take()
            .iter()
            .any(|event| matches!(event, DappEvent::Closed(keys) if keys.len() == 1))
    );
    let replies = lab.feed(&message(1, 1, 2, A, &port_open(&port_of_tab(9))), false);
    assert_eq!(inner_kind(&replies[0]), "activated");
    let late = lab.answer(&sign, Ok(Value::String("0x00".to_owned())));
    assert!(responses(&late).is_empty(), "{late:?}");
    // The new document replays the old document's request with the old nonce: no answer, nothing
    // queued.
    let replay = ask_text(&one.nonce, 1, "personal_sign", &sign_params());
    assert!(lab.feed(&message(1, 1, 2, A, &replay), false).is_empty());
    assert!(lab.asked().is_empty());
}

/// `wallet_switchEthereumChain` from one tab (spec/05 §4.3: the chain is the origin's): every
/// document of that origin that has asked once (§4.8) hears `chainChanged` and reads the new
/// chain at once; the other origin's
/// document hears nothing and keeps its chain. A revoke from a tab: every document of the origin
/// hears `accountsChanged([])`, its next signature request is 4100 at once with no window, and
/// the other origin's document is untouched.
#[test]
fn a_switch_or_a_revoke_reaches_every_document_of_the_origin_only() {
    let mut lab = lab(VaultView::Unlocked);
    lab.link_up();
    grant(&lab, A);
    let one = lab.tab(1, A);
    let two = lab.tab(2, B);
    let three = lab.tab(3, A);
    let chain = |lab: &mut Lab, doc: &Doc| {
        let replies = lab.ask(doc, 2, "eth_chainId", "[]");
        responses(&replies)[0].2.clone().unwrap()
    };
    // spec/05 §4.8: a document that never asked hears no event; each asks once first.
    for doc in [&one, &two, &three] {
        assert_eq!(chain(&mut lab, doc).as_str(), Some("0xaa36a7"));
    }
    let replies = lab.ask(
        &one,
        1,
        "wallet_switchEthereumChain",
        r#"[{"chainId":"0x1"}]"#,
    );
    let said = responses(&replies);
    assert_eq!(said.len(), 1, "{replies:?}");
    assert_eq!(said[0].2, Ok(Value::Null));
    let heard = events(&replies);
    let mut tabs: Vec<u32> = heard
        .iter()
        .filter(|(_, name, payload)| name == "chainChanged" && payload.as_str() == Some("0x1"))
        .map(|(tab, _, _)| *tab)
        .collect();
    tabs.sort_unstable();
    assert_eq!(tabs, [1, 3], "{heard:?}");
    assert_eq!(chain(&mut lab, &three).as_str(), Some("0x1"));
    assert_eq!(chain(&mut lab, &two).as_str(), Some("0xaa36a7"));
    // The revoke.
    let replies = lab.ask(
        &three,
        3,
        "wallet_revokePermissions",
        r#"[{"eth_accounts":{}}]"#,
    );
    assert_eq!(responses(&replies).len(), 1, "{replies:?}");
    assert!(responses(&replies)[0].2.is_ok(), "{replies:?}");
    let heard = events(&replies);
    let mut tabs: Vec<u32> = heard
        .iter()
        .filter(|(_, name, payload)| {
            name == "accountsChanged" && payload.as_array().is_some_and(<[Value]>::is_empty)
        })
        .map(|(tab, _, _)| *tab)
        .collect();
    tabs.sort_unstable();
    assert_eq!(tabs, [1, 3], "{heard:?}");
    let _ = lab.sink.take();
    let replies = lab.ask(&one, 4, "personal_sign", &sign_params());
    assert_eq!(
        responses(&replies)[0].2,
        Err((4100, "Unauthorized.".to_owned()))
    );
    assert!(lab.asked().is_empty());
}

/// A send queued before another tab of the same origin switches the chain keeps the chain it was
/// asked on (spec/05 §4.3: `SiteRequest.chain_id` is the origin chain at request time), the
/// page's fee values reach no `SiteRequest` (spec/03 §3.2 E31: `TxParams` holds only that fee
/// fields were present; the wallet computes the fees) and, after the switch, a send that still
/// names the old chain is refused with no window while one without `chainId` is asked on the new
/// chain (2026-12-06 A4-9 review: before, the stale chain and the page fee rested on the lab run and
/// the engine's own tests only).
#[test]
fn a_queued_send_keeps_its_chain_and_takes_no_page_fee() {
    let mut lab = lab(VaultView::Unlocked);
    lab.link_up();
    grant(&lab, A);
    let one = lab.tab(1, A);
    let three = lab.tab(3, A);
    for doc in [&one, &three] {
        let replies = lab.ask(doc, 2, "eth_chainId", "[]");
        assert_eq!(
            responses(&replies)[0].2.as_ref().unwrap().as_str(),
            Some("0xaa36a7")
        );
    }
    // The controls of the error-code test's two sends: type 0x2 and the origin's chainId, with
    // page fees (gasPrice too) that must not be used.
    let fees = r#""gasPrice":"0x1","maxFeePerGas":"0x1","maxPriorityFeePerGas":"0x1""#;
    let send = |chain: &str| {
        format!(
            r#"[{{"from":"{ACCOUNT}","to":"{ACCOUNT}","value":"0x1","type":"0x2","gas":"0x5208"{chain},{fees}}}]"#
        )
    };
    assert!(
        lab.ask(
            &one,
            1,
            "eth_sendTransaction",
            &send(r#","chainId":"0xaa36a7""#)
        )
        .is_empty()
    );
    // Tab 3 switches the origin's chain while tab 1's send waits.
    let replies = lab.ask(
        &three,
        3,
        "wallet_switchEthereumChain",
        r#"[{"chainId":"0x1"}]"#,
    );
    assert_eq!(responses(&replies)[0].2, Ok(Value::Null));
    let mut tabs: Vec<u32> = events(&replies)
        .iter()
        .filter(|(_, name, _)| name == "chainChanged")
        .map(|(tab, _, _)| *tab)
        .collect();
    tabs.sort_unstable();
    assert_eq!(tabs, [1, 3]);
    let asked = lab.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].origin, origin(A));
    assert_eq!(asked[0].chain_id, SEPOLIA, "the chain it was asked on");
    let tx = match &asked[0].kind {
        SiteKind::Send(tx) => Some(tx),
        _ => None,
    }
    .expect("a send");
    // Every field named: a fee value added to `TxParams` fails to compile here.
    let TxParams {
        from,
        to,
        value: _,
        data,
        gas,
        nonce,
        chain_id,
        fee_fields,
        access_list,
    } = tx.as_ref();
    let account = yw_core::evm::address::parse_address(ACCOUNT).unwrap();
    assert_eq!((*from, *to), (account, account));
    assert!(data.is_empty() && access_list.is_empty() && nonce.is_none());
    assert_eq!((*gas, *chain_id), (Some(0x5208), Some(SEPOLIA)));
    assert!(*fee_fields, "seen, never used");
    // After the switch: the old chain is refused at once, no chainId is asked on the new one.
    let replies = lab.ask(
        &one,
        4,
        "eth_sendTransaction",
        &send(r#","chainId":"0xaa36a7""#),
    );
    assert_eq!(
        responses(&replies)[0].2,
        Err((-32602, CHAIN_RULE.to_owned()))
    );
    assert!(lab.asked().is_empty());
    assert!(
        lab.ask(&one, 5, "eth_sendTransaction", &send(""))
            .is_empty()
    );
    let asked = lab.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].chain_id, 1);
}

/// The page sees spec/05 §5's codes and texts exactly (the canonical table; `yw-core`
/// `tests/policy.rs` pins the same strings and docs/dapp-integration.md §7 lists them), through
/// the Android path: router, dispatcher, host.
#[test]
fn the_page_sees_the_canonical_error_codes() {
    let mut lab = lab(VaultView::Unlocked);
    lab.link_up();
    grant(&lab, A);
    let one = lab.tab(1, A);
    let two = lab.tab(2, B);
    let cases: [(&Doc, &str, String, i64, &str); 8] = [
        (&two, "personal_sign", sign_params(), 4100, "Unauthorized."),
        (&one, "eth_sign", sign_params(), 4200, "Unsupported method."),
        (&one, "foo_bar", "[]".to_owned(), 4200, "Unsupported method."),
        (
            &one,
            "wallet_addEthereumChain",
            r#"[{"chainId":"0x89","chainName":"x","nativeCurrency":{"name":"x","symbol":"X","decimals":18},"rpcUrls":["https://rpc.example"]}]"#.to_owned(),
            4200,
            "Unsupported method.",
        ),
        (
            &one,
            "wallet_switchEthereumChain",
            r#"[{"chainId":"0x89"}]"#.to_owned(),
            4902,
            "Unrecognized chain.",
        ),
        (
            &one,
            "eth_signTypedData_v3",
            "[]".to_owned(),
            4200,
            "Unsupported method.",
        ),
        (
            &one,
            "eth_sendTransaction",
            format!(r#"[{{"from":"{ACCOUNT}","to":"{ACCOUNT}","type":"0x4"}}]"#),
            -32602,
            TYPE_RULE,
        ),
        (
            &one,
            "eth_sendTransaction",
            format!(r#"[{{"from":"{ACCOUNT}","to":"{ACCOUNT}","value":"0x1","chainId":"0x1"}}]"#),
            -32602,
            CHAIN_RULE,
        ),
    ];
    // 2026-12-06 A4-9 review: the two sends' full `Invalid params: <rule>` texts (spec/05 §5, the
    // engine's `params` tests and `TxRule::ChainId`); before, only the prefix was checked, so a
    // refusal for another rule passed. Their controls, the same sends with type 0x2 and the
    // origin's chainId, are accepted in `a_queued_send_keeps_its_chain_and_takes_no_page_fee`.
    for (id, (doc, method, params, code, text)) in (10_u64..).zip(cases) {
        let replies = lab.ask(doc, id, method, &params);
        let said = responses(&replies);
        assert_eq!(said.len(), 1, "{method}: {replies:?}");
        let (got_code, got_text) = said[0].2.clone().unwrap_err();
        assert_eq!(got_code, code, "{method}");
        assert_eq!(got_text, text, "{method}");
    }
    assert!(lab.asked().is_empty(), "no window for any of them");
    // A second connect of the origin while one waits: -32002 at once.
    assert!(lab.ask(&two, 30, "eth_requestAccounts", "[]").is_empty());
    let replies = lab.ask(&two, 31, "eth_requestAccounts", "[]");
    assert_eq!(
        responses(&replies)[0].2,
        Err((-32002, "Request already pending.".to_owned()))
    );
}

/// The approval queue's limits (spec/04 §3, AGENTS.md §6, the A3 end's carried row): 16 waiting
/// requests of one origin, spread over two of its tabs; the 17th, from either tab, is -32005 at
/// once with no window; 64 in all over four origins, the 65th of a fifth origin refused the
/// same. Ending one tab's document frees its places.
#[test]
fn the_approval_queue_limits_hold_across_tabs_and_origins() {
    const OTHERS: [&str; 3] = [
        "https://c.example",
        "https://d.example",
        "https://e.example",
    ];
    let mut lab = lab(VaultView::Unlocked);
    lab.link_up();
    grant(&lab, A);
    for site in OTHERS {
        grant(&lab, site);
    }
    grant(&lab, "https://f.example");
    let one = lab.tab(1, A);
    let two = lab.tab(2, A);
    let full = || Err((-32005, "Too many pending requests.".to_owned()));
    for id in 1..=16_u64 {
        let doc = if id % 2 == 0 { &two } else { &one };
        assert!(lab.ask(doc, id, "personal_sign", &sign_params()).is_empty());
    }
    assert_eq!(lab.asked().len(), 16);
    for doc in [&one, &two] {
        let replies = lab.ask(doc, 17, "personal_sign", &sign_params());
        assert_eq!(responses(&replies)[0].2, full());
    }
    assert!(lab.asked().is_empty());
    // Three more origins, 16 each: 64 in all.
    for (index, site) in (3_u32..).zip(OTHERS) {
        let doc = lab.tab(index, site);
        for id in 1..=16_u64 {
            assert!(
                lab.ask(&doc, id, "personal_sign", &sign_params())
                    .is_empty()
            );
        }
    }
    assert_eq!(lab.asked().len(), 48);
    let sixth = lab.tab(6, "https://f.example");
    let replies = lab.ask(&sixth, 1, "personal_sign", &sign_params());
    assert_eq!(responses(&replies)[0].2, full());
    // Tab 2's document ends: its eight requests leave the queue, and the fifth origin is taken.
    let _ = lab.feed(&control(KIND_CANCEL, 1, 2, 1), false);
    let cancelled = lab
        .sink
        .take()
        .iter()
        .map(|event| match event {
            DappEvent::Cancel(_) => 1,
            DappEvent::Closed(keys) => keys.len(),
            _ => 0,
        })
        .sum::<usize>();
    assert_eq!(cancelled, 8);
    assert!(
        lab.ask(&sixth, 2, "personal_sign", &sign_params())
            .is_empty()
    );
    assert_eq!(lab.asked().len(), 1);
}
