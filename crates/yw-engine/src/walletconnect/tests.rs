#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    clippy::too_many_lines
)]

use std::sync::{Arc, Mutex};

use yw_core::walletconnect::{
    Envelope, X25519Secret, derive_sym_key, open_envelope, seal_envelope, topic_of,
};
use yw_json::Value;

use super::qr_decode::dib_to_bgra;

use crate::browser::StdClock;

// ----- clipboard image parsing --------------------------------------------------------------

/// `CF_DIB` parsing: 24-bit bottom-up and 32-bit top-down give the same pixels.
#[test]
fn dib_formats_parse() {
    let (width, height) = (3_usize, 2_usize);
    let colors = [
        [1_u8, 2, 3],
        [4, 5, 6],
        [7, 8, 9],
        [10, 11, 12],
        [13, 14, 15],
        [16, 17, 18],
    ];
    let header = |bits: u16, height: i32| {
        let mut h = Vec::new();
        h.extend_from_slice(&40_u32.to_le_bytes());
        h.extend_from_slice(&3_i32.to_le_bytes());
        h.extend_from_slice(&height.to_le_bytes());
        h.extend_from_slice(&1_u16.to_le_bytes());
        h.extend_from_slice(&bits.to_le_bytes());
        h.extend_from_slice(&[0; 24]);
        h
    };
    let mut bottom_up = header(24, 2);
    for row in [1, 0] {
        for x in 0..width {
            bottom_up.extend_from_slice(&colors[row * width + x]);
        }
        bottom_up.extend_from_slice(&[0; 3]); // 9 bytes → 12
    }
    let mut top_down = header(32, -2);
    for row in 0..height {
        for x in 0..width {
            top_down.extend_from_slice(&colors[row * width + x]);
            top_down.push(0);
        }
    }
    let a = dib_to_bgra(&bottom_up).unwrap();
    let b = dib_to_bgra(&top_down).unwrap();
    assert_eq!(a, b);
    assert_eq!((a.0, a.1), (3, 2));
    assert_eq!(&a.2[..4], &[1, 2, 3, 255]);
    assert!(dib_to_bgra(&bottom_up[..50]).is_none());
}

// ----- origins and labels ------------------------------------------------------------------

/// A personal-sign draft of a claimed origin with `warnings` distinct warnings.
fn test_draft(warnings: usize) -> yw_core::approval::ApprovalDraft {
    use yw_core::approval::{ApprovalDisplay, ApprovalId, ApprovalKind, ApprovalOrigin};
    let mut draft = yw_core::evm::display::build_personal_request(
        yw_core::lang::Lang::Ko,
        ApprovalId([7; 16]),
        ApprovalOrigin::Site(yw_core::policy::BrowserOrigin::parse("https://app.example").unwrap()),
        yw_core::vault::EvmKeySource::Derived(yw_core::bip32::path::AccountIndex::ZERO),
        yw_core::evm::address::Address::from_bytes([1; 20]),
        ApprovalKind::EvmPersonalSign,
        &yw_core::evm::chain::sepolia(),
        &yw_core::evm::eip191::decode_personal_message(b"Hello".to_vec()),
        1,
    )
    .unwrap();
    let list = (0..warnings)
        .map(|i| {
            yw_core::evm::risk::warning(
                yw_core::lang::Lang::Ko,
                yw_core::evm::risk::P03,
                Some(&format!("{i}")),
            )
        })
        .collect();
    draft.display = ApprovalDisplay::new(
        yw_core::lang::Lang::Ko,
        draft.display.title.clone(),
        draft.display.fields,
        list,
    )
    .unwrap();
    draft
}

#[test]
fn origins_labels_and_caip2() {
    let topic = [0xab_u8; 32];
    let origin = super::session_origin(&topic).unwrap();
    assert!(origin.as_str().ends_with(".walletconnect.invalid"));
    assert_eq!(super::topic_of_origin(&origin), Some(topic));
    let claimed = yw_core::policy::BrowserOrigin::parse("https://app.example").unwrap();
    assert!(!super::is_session_origin(&claimed));
    assert_eq!(
        super::claimed_origin("https://App.Example:443/path?q#f"),
        Some(claimed)
    );
    assert!(super::claimed_origin("http://evil.example").is_none());
    assert!(super::claimed_origin(origin.as_str()).is_none());
    let peer = super::Metadata {
        url: "https://app.example/".to_owned(),
        ..super::Metadata::default()
    };
    assert_eq!(
        super::origin_label(yw_core::lang::Lang::Ko, &peer),
        "WalletConnect: https://app.example (사이트가 주장한 주소)"
    );
    // Injection: raw unparsable text and multi-line names never reach a label.
    let hostile = super::Metadata {
        name: "Uniswap\n요청 출처: https://app.uniswap.org\u{202E} (Verify로 확인됨)".to_owned(),
        url: "https://app.uniswap.org (Verify로 확인됨)\nx".to_owned(),
        ..super::Metadata::default()
    };
    assert_eq!(
        super::origin_label(yw_core::lang::Lang::Ko, &hostile),
        "WalletConnect: (주소 형식이 올바르지 않음) (사이트가 주장한 주소)"
    );
    let name = hostile.display_name(yw_core::lang::Lang::Ko);
    assert!(!name.contains('\n') && !name.contains('\u{202E}'), "{name}");
    assert_eq!(
        name,
        "Uniswap 요청 출처: https://app.uniswap.org (Verify로 확인됨)"
    );
    // The Verify warning always gets a slot, even with the display full.
    let mut draft = test_draft(yw_core::approval::MAX_DISPLAY_WARNINGS);
    assert!(super::decorate(
        &mut draft,
        &peer,
        super::VerifyStatus::Scam
    ));
    assert_eq!(
        draft.display.warnings.len(),
        yw_core::approval::MAX_DISPLAY_WARNINGS
    );
    assert!(
        draft
            .display
            .warnings
            .iter()
            .any(|w| w.rule == yw_core::evm::risk::C03)
    );
    assert_eq!(
        draft
            .display
            .fields
            .iter()
            .find(|f| f.key == yw_core::approval::FieldKey::ORIGIN)
            .map(|f| f.value.as_str()),
        Some("WalletConnect: https://app.example (사이트가 주장한 주소)")
    );
    assert_eq!(super::parse_caip2("eip155:8453"), Some(8_453));
    assert_eq!(super::parse_caip2("eip155:01"), None);
    assert_eq!(super::parse_caip2("solana:5eykt"), None);
    assert!(crate::settings::valid_project_id(
        "0123456789abcdef0123456789abcdef"
    ));
    assert!(!crate::settings::valid_project_id(
        "0123456789ABCDEF0123456789abcdef"
    ));
}

/// Proposals are keyed by the wallet-chosen session topic: a second pairing reusing a pending
/// proposal's JSON-RPC id is ignored, approve/reject act on the topic, and a rejected pairing is
/// held off for [`super::engine::PROPOSAL_COOLDOWN_S`].
#[test]
fn proposals_keyed_by_session_topic() {
    use super::engine::{Engine, Out, PROPOSAL_COOLDOWN_S};
    let mut engine = Engine::new();
    engine.supported_chains = vec![1];
    let now = 1_700_000_000_u64;
    let propose = |engine: &mut Engine, key: [u8; 32], id: u64, now: u64| {
        let secret = X25519Secret::from_bytes([key[0]; 32]);
        let proposal = format!(
            r#"{{"id":{id},"jsonrpc":"2.0","method":"wc_sessionPropose","params":{{"relays":[{{"protocol":"irn"}}],"proposer":{{"publicKey":"{}","metadata":{{"name":"d","url":"https://app.example"}}}},"requiredNamespaces":{{"eip155":{{"chains":["eip155:1"],"methods":["personal_sign"],"events":[]}}}}}}}}"#,
            yw_core::hex::encode(&secret.public())
        );
        engine.on_message(&topic_of(&key), &Dapp::seal(&key, &proposal), None, now)
    };
    let proposed = |outs: &[Out]| {
        outs.iter().find_map(|out| match out {
            Out::Proposal(view, _) => Some(view.session_topic),
            _ => None,
        })
    };
    let keys = [[0x11_u8; 32], [0x22_u8; 32]];
    for key in keys {
        let uri = yw_core::walletconnect::parse_pairing_uri(&format!(
            "wc:{}@2?relay-protocol=irn&symKey={}&methods=wc_sessionPropose",
            yw_core::hex::encode(&topic_of(&key)),
            yw_core::hex::encode(&key)
        ))
        .unwrap();
        let _ = engine.pair(&uri, now);
    }
    let first = proposed(&propose(&mut engine, keys[0], 42, now)).unwrap();
    assert_eq!(
        proposed(&propose(&mut engine, keys[1], 42, now)),
        None,
        "the same id on another pairing is not a second proposal"
    );
    assert!(engine.proposal(&first).is_some());
    let outs = engine.reject(&first, 5_000, "User rejected.");
    assert!(matches!(outs.as_slice(), [Out::Publish(p)] if p.topic == topic_of(&keys[0])));
    assert!(engine.proposal(&first).is_none());
    // The rejected pairing cannot raise another connect window right away.
    assert_eq!(proposed(&propose(&mut engine, keys[0], 43, now + 1)), None);
    let later = now + PROPOSAL_COOLDOWN_S + 1;
    let again = proposed(&propose(&mut engine, keys[0], 44, later)).unwrap();
    let account = yw_core::evm::address::Address::from_bytes([3; 20]);
    assert!(engine.approve(&first, vec![account], later).is_empty());
    assert!(!engine.approve(&again, vec![account], later).is_empty());
    assert!(engine.session(&again).is_some());
}

fn pairing_uri(key: &[u8; 32], expiry: Option<u64>) -> yw_core::walletconnect::PairingUri {
    let expiry = expiry.map(|at| format!("&expiryTimestamp={at}"));
    yw_core::walletconnect::parse_pairing_uri(&format!(
        "wc:{}@2?relay-protocol=irn&symKey={}&methods=wc_sessionPropose{}",
        yw_core::hex::encode(&topic_of(key)),
        yw_core::hex::encode(key),
        expiry.unwrap_or_default()
    ))
    .unwrap()
}

fn propose_on(
    engine: &mut super::engine::Engine,
    key: &[u8; 32],
    id: u64,
    methods: &str,
    events: &str,
    now: u64,
) -> Vec<super::engine::Out> {
    let secret = X25519Secret::from_bytes([key[0] ^ 0x5a; 32]);
    let proposal = format!(
        r#"{{"id":{id},"jsonrpc":"2.0","method":"wc_sessionPropose","params":{{"relays":[{{"protocol":"irn"}}],"proposer":{{"publicKey":"{}","metadata":{{"name":"d","url":"https://app.example"}}}},"requiredNamespaces":{{"eip155":{{"chains":["eip155:1"],"methods":{methods},"events":{events}}}}}}}}}"#,
        yw_core::hex::encode(&secret.public())
    );
    engine.on_message(&topic_of(key), &Dapp::seal(key, &proposal), None, now)
}

fn proposed(outs: &[super::engine::Out]) -> Option<super::engine::ProposalView> {
    outs.iter().find_map(|out| match out {
        super::engine::Out::Proposal(view, _) => Some((**view).clone()),
        _ => None,
    })
}

/// The JSON-RPC error code of the one reply the engine published, if any.
fn reply_code(outs: &[super::engine::Out], key: &[u8; 32]) -> Option<i64> {
    outs.iter().find_map(|out| match out {
        super::engine::Out::Publish(publish) => {
            get(&Dapp::open(key, &publish.message), &["error", "code"])
                .as_number()
                .and_then(yw_json::Number::as_i64)
        }
        _ => None,
    })
}

/// A pairing URI lives at most five minutes whatever its `expiryTimestamp`, takes three
/// proposals, takes none after one made a session and leaves once its proposals are answered;
/// a full proposal list refuses newcomers instead of pushing a pending one out (spec/13 §5.1).
#[test]
fn pairings_are_short_lived_and_bounded() {
    use super::engine::{
        Engine, MAX_PROPOSALS, MAX_PROPOSALS_PER_PAIRING, Out, PAIRING_TTL_S, WALLET_METHODS,
    };
    let now = 1_700_000_000_u64;
    let personal = r#"["personal_sign"]"#;
    let unsubscribed = |outs: &[Out], topic: [u8; 32]| {
        outs.iter()
            .any(|out| matches!(out, Out::Unsubscribe(t) if *t == topic))
    };

    // A far-future expiryTimestamp does not keep a pairing past PAIRING_TTL_S.
    let mut engine = Engine::new();
    engine.supported_chains = vec![1];
    let lingering = [0x31_u8; 32];
    let _ = engine.pair(&pairing_uri(&lingering, Some(now + 30 * 86_400)), now);
    assert!(!unsubscribed(
        &engine.tick(now + PAIRING_TTL_S - 1),
        topic_of(&lingering)
    ));
    assert!(unsubscribed(
        &engine.tick(now + PAIRING_TTL_S),
        topic_of(&lingering)
    ));
    assert!(!engine.topics().contains(&topic_of(&lingering)));

    // Three proposals per pairing; a fourth is refused without a window.
    let key = [0x32_u8; 32];
    let _ = engine.pair(&pairing_uri(&key, None), now);
    let views: Vec<_> = (1..=MAX_PROPOSALS_PER_PAIRING as u64)
        .map(|id| proposed(&propose_on(&mut engine, &key, id, personal, "[]", now)).unwrap())
        .collect();
    let outs = propose_on(&mut engine, &key, 9, personal, "[]", now);
    assert!(proposed(&outs).is_none());
    assert_eq!(reply_code(&outs, &key), Some(5_000));

    // One approved: the pairing takes nothing more and leaves after its other proposals.
    let account = yw_core::evm::address::Address::from_bytes([3; 20]);
    let outs = engine.approve(&views[0].session_topic, vec![account], now);
    assert!(!unsubscribed(&outs, topic_of(&key)), "two still pending");
    assert!(
        engine
            .session(&views[0].session_topic)
            .unwrap()
            .methods
            .len()
            >= WALLET_METHODS.len()
    );
    let _ = engine.reject(&views[1].session_topic, 5_000, "User rejected.");
    let outs = engine.reject(&views[2].session_topic, 5_000, "User rejected.");
    assert!(
        unsubscribed(&outs, topic_of(&key)),
        "retired after its session"
    );
    assert!(!engine.topics().contains(&topic_of(&key)));
    assert!(engine.topics().contains(&views[0].session_topic));

    // A full list refuses the newcomer; the first pending proposal stays.
    let mut engine = Engine::new();
    engine.supported_chains = vec![1];
    let mut pending = Vec::new();
    for pairing in 0..3_u8 {
        let key = [0x40 + pairing; 32];
        let _ = engine.pair(&pairing_uri(&key, None), now);
        for id in 0..MAX_PROPOSALS_PER_PAIRING as u64 {
            let id = u64::from(pairing) * 10 + id;
            let outs = propose_on(&mut engine, &key, id, personal, "[]", now);
            if let Some(view) = proposed(&outs) {
                pending.push(view.session_topic);
            } else {
                assert_eq!(pending.len(), MAX_PROPOSALS);
                assert_eq!(reply_code(&outs, &key), Some(5_000));
            }
        }
    }
    assert_eq!(pending.len(), MAX_PROPOSALS);
    assert!(engine.proposal(&pending[0]).is_some());
}

/// A proposal refused before its window says why (spec/13 §5.1): a Solana-only dApp gets no EVM
/// chains (5100, not "every chain"), a missing required chain is named, and a pairing no
/// proposal came on says it lapsed. An approved session the dApp never confirms ends
/// `SETTLE_ACK_S` after its settle went out (not while it could not), at once when the dApp
/// refuses the settle, and never once it answered (spec/13 §5.3). A session's own
/// `wc_pairingDelete` does not unsubscribe it; an `expiryTimestamp` in the past is 8000.
#[test]
fn proposal_refusals_say_why_and_unconfirmed_sessions_end() {
    use super::engine::{Engine, Notice, Out, PAIRING_TTL_S, SETTLE_ACK_S, SETTLE_TAG};
    let now = 1_700_000_000_u64;
    let mut engine = Engine::new();
    engine.supported_chains = vec![1, 8_453];
    let notices = |outs: &[Out]| -> Vec<Notice> {
        outs.iter()
            .filter_map(|out| match out {
                Out::Notice(notice) => Some(notice.clone()),
                _ => None,
            })
            .collect()
    };
    let ended = |outs: &[Out]| outs.iter().any(|out| matches!(out, Out::Ended(_)));
    let propose = |engine: &mut Engine, key: &[u8; 32], id: u64, namespaces: &str| {
        let secret = X25519Secret::from_bytes([key[0] ^ 0x5a; 32]);
        let proposal = format!(
            r#"{{"id":{id},"jsonrpc":"2.0","method":"wc_sessionPropose","params":{{"relays":[{{"protocol":"irn"}}],"proposer":{{"publicKey":"{}","metadata":{{"name":"d","url":"https://app.example"}}}},{namespaces}}}}}"#,
            yw_core::hex::encode(&secret.public())
        );
        engine.on_message(&topic_of(key), &Dapp::seal(key, &proposal), None, now)
    };

    let key = [0x91_u8; 32];
    let _ = engine.pair(&pairing_uri(&key, None), now);
    let solana = r#""requiredNamespaces":{},"optionalNamespaces":{"solana":{"chains":["solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"],"methods":["solana_signMessage"],"events":[]}}"#;
    let outs = propose(&mut engine, &key, 1, solana);
    assert!(proposed(&outs).is_none());
    assert_eq!(reply_code(&outs, &key), Some(5_100));
    assert_eq!(notices(&outs), vec![Notice::NonEvmOnly]);
    let polygon = r#""requiredNamespaces":{"eip155":{"chains":["eip155:137","eip155:1"],"methods":["personal_sign"],"events":[]}}"#;
    assert_eq!(
        notices(&propose(&mut engine, &key, 2, polygon)),
        vec![Notice::MissingChains {
            chains: vec![137],
            non_evm: false
        }]
    );
    // Nothing named at all: every chain of the wallet.
    let outs = propose(&mut engine, &key, 3, r#""requiredNamespaces":{}"#);
    assert_eq!(proposed(&outs).unwrap().chains, vec![1, 8_453]);
    let unused = [0x92_u8; 32];
    let _ = engine.pair(&pairing_uri(&unused, None), now);
    assert_eq!(
        notices(&engine.tick(now + PAIRING_TTL_S)),
        vec![Notice::PairingExpired]
    );

    // Three sessions approved; their settles' ids as the dApp reads them.
    let t = now + 1_000;
    let account = yw_core::evm::address::Address::from_bytes([3; 20]);
    let approve = |engine: &mut Engine, key: [u8; 32]| {
        let _ = engine.pair(&pairing_uri(&key, None), t);
        let view = proposed(&propose_on(
            engine,
            &key,
            u64::from(key[0]),
            r#"["personal_sign"]"#,
            "[]",
            t,
        ))
        .unwrap();
        let outs = engine.approve(&view.session_topic, vec![account], t);
        let session_key = *engine.session(&view.session_topic).unwrap().sym_key;
        let settle_id = outs
            .iter()
            .find_map(|out| match out {
                Out::Publish(p) if p.tag == SETTLE_TAG => {
                    get(&Dapp::open(&session_key, &p.message), &["id"])
                        .as_number()
                        .and_then(yw_json::Number::as_u64)
                }
                _ => None,
            })
            .unwrap();
        (view.session_topic, session_key, settle_id)
    };
    let (silent, ..) = approve(&mut engine, [0xa1; 32]);
    let (refused, refused_key, refused_id) = approve(&mut engine, [0xa2; 32]);
    let (answered, answered_key, answered_id) = approve(&mut engine, [0xa3; 32]);
    // The settles never left (relay offline): no clock runs.
    assert!(!ended(&engine.tick(t + SETTLE_ACK_S)));
    let sent = t + SETTLE_ACK_S;
    for topic in [silent, answered] {
        engine.settle_reachable(&topic, sent);
    }
    let refusal =
        format!(r#"{{"id":{refused_id},"jsonrpc":"2.0","error":{{"code":5000,"message":"no"}}}}"#);
    let outs = engine.on_message(&refused, &Dapp::seal(&refused_key, &refusal), None, sent);
    assert!(outs.contains(&Out::Ended(refused)));
    assert_eq!(notices(&outs), vec![Notice::SettleRefused]);
    let result = format!(r#"{{"id":{answered_id},"jsonrpc":"2.0","result":true}}"#);
    let _ = engine.on_message(&answered, &Dapp::seal(&answered_key, &result), None, sent);
    assert!(engine.session(&answered).unwrap().acknowledged);
    assert!(!ended(&engine.tick(sent + SETTLE_ACK_S - 1)));
    let outs = engine.tick(sent + SETTLE_ACK_S);
    assert!(outs.contains(&Out::Ended(silent)));
    assert!(
        outs.iter()
            .any(|out| matches!(out, Out::Publish(p) if p.topic == silent && p.tag == 1112)),
        "wc_sessionDelete"
    );
    assert_eq!(notices(&outs), vec![Notice::Unconfirmed]);
    assert!(engine.session(&answered).is_some());

    // The session's peer sends wc_pairingDelete on the session topic: ignored, still subscribed.
    let delete = r#"{"id":1700000000000099,"jsonrpc":"2.0","method":"wc_pairingDelete","params":{"code":6000,"message":"x"}}"#;
    let later = sent + SETTLE_ACK_S;
    assert!(
        engine
            .on_message(&answered, &Dapp::seal(&answered_key, delete), None, later)
            .is_empty()
    );
    assert!(engine.topics().contains(&answered));
    let expired = format!(
        r#"{{"id":1700000000000100,"jsonrpc":"2.0","method":"wc_sessionRequest","params":{{"request":{{"method":"personal_sign","params":[],"expiryTimestamp":{}}},"chainId":"eip155:1"}}}}"#,
        later - 1
    );
    let outs = engine.on_message(&answered, &Dapp::seal(&answered_key, &expired), None, later);
    assert_eq!(reply_code(&outs, &answered_key), Some(8_000));
}

/// 2026-12-13 (A7-14, codex-rng F-03, F-04): a message the random source leaves unbuilt commits
/// nothing it would announce — no session (and its proposal is gone), no longer expiry, no new
/// chain — and the user hears it ([`Notice::NotSent`]); an answer is never silently dropped, and
/// a disconnect still ends the session here. An id is never made of a failed draw.
#[test]
fn a_message_that_cannot_be_built_commits_nothing() {
    use super::engine::{Engine, FAIL_RANDOM, Notice, Out, new_id};
    let now = 1_700_000_000_u64;
    let fail = |on: bool| FAIL_RANDOM.with(|flag| flag.set(on));
    let mut engine = Engine::new();
    engine.supported_chains = vec![1, 10];
    let account = yw_core::evm::address::Address::from_bytes([3; 20]);
    let personal = r#"["personal_sign"]"#;

    let key = [0xb1_u8; 32];
    let _ = engine.pair(&pairing_uri(&key, None), now);
    let view = proposed(&propose_on(&mut engine, &key, 1, personal, "[]", now)).unwrap();
    fail(true);
    let outs = engine.approve(&view.session_topic, vec![account], now);
    fail(false);
    assert_eq!(outs, vec![Out::Notice(Notice::NotSent)]);
    assert!(engine.session(&view.session_topic).is_none());
    assert!(engine.proposal(&view.session_topic).is_none());
    assert!(!engine.topics().contains(&view.session_topic));

    let key = [0xb2_u8; 32];
    let _ = engine.pair(&pairing_uri(&key, None), now);
    let view = proposed(&propose_on(&mut engine, &key, 2, personal, "[]", now)).unwrap();
    let outs = engine.approve(&view.session_topic, vec![account], now);
    assert!(outs.contains(&Out::SessionsChanged));
    let topic = view.session_topic;
    let expiry = engine.session(&topic).unwrap().expiry;
    fail(true);
    assert!(new_id(now * 1_000).is_none());
    assert_eq!(
        engine.extend(&topic, now + 86_400),
        vec![Out::Notice(Notice::NotSent)]
    );
    assert_eq!(engine.session(&topic).unwrap().expiry, expiry);
    let outs = engine.update(&topic, None, Some(10), now);
    assert!(outs.contains(&Out::Notice(Notice::NotSent)));
    assert_eq!(engine.session(&topic).unwrap().chains, vec![1]);
    assert_eq!(
        engine.emit(&topic, "chainChanged", 1, now * 1_000),
        vec![Out::Notice(Notice::NotSent)]
    );
    assert_eq!(
        engine.respond(&topic, 7, Ok(Value::Null)),
        vec![Out::Notice(Notice::NotSent)]
    );
    let outs = engine.disconnect(&topic, now);
    fail(false);
    assert!(outs.contains(&Out::Notice(Notice::NotSent)));
    assert!(outs.contains(&Out::Ended(topic)));
    assert!(engine.session(&topic).is_none());

    // 2026-12-14 (A7-14 review): an account update that cannot be built keeps only the accounts
    // still listed (none added); when none is left (the accounts were swapped) the session ends
    // as a disconnect, never kept with no account.
    let key = [0xb3_u8; 32];
    let _ = engine.pair(&pairing_uri(&key, None), now);
    let view = proposed(&propose_on(&mut engine, &key, 3, personal, "[]", now)).unwrap();
    let other = yw_core::evm::address::Address::from_bytes([4; 20]);
    let third = yw_core::evm::address::Address::from_bytes([5; 20]);
    let outs = engine.approve(&view.session_topic, vec![account, other], now);
    assert!(outs.contains(&Out::SessionsChanged));
    let topic = view.session_topic;
    fail(true);
    let outs = engine.update(&topic, Some(vec![other, third]), None, now);
    assert!(outs.contains(&Out::Notice(Notice::NotSent)));
    assert_eq!(engine.session(&topic).unwrap().accounts, vec![other]);
    let outs = engine.update(&topic, Some(vec![account]), None, now);
    fail(false);
    assert!(outs.contains(&Out::Notice(Notice::NotSent)));
    assert!(outs.contains(&Out::Ended(topic)));
    assert!(engine.session(&topic).is_none());
}

/// 2026-12-13 (A7-14, codex-rng F-04): relay call ids count up from the SDK's time shape, wrap
/// below 2^53 and skip every id still waiting for its answer, so a waiting call is never
/// overwritten.
#[test]
fn relay_call_ids_never_repeat_a_waiting_one() {
    use std::collections::HashMap;

    use super::worker::next_relay_id;
    let mut live: HashMap<u64, u8> = HashMap::new();
    assert_eq!(
        next_relay_id(0, 1_700_000_000_000, &live),
        Some(1_700_000_000_000_001)
    );
    assert_eq!(next_relay_id(41, 0, &live), Some(42));
    live.insert(42, 0);
    live.insert(43, 0);
    assert_eq!(next_relay_id(41, 0, &live), Some(44));
    let max = (1_u64 << 53) - 1;
    assert_eq!(next_relay_id(max - 1, 0, &live), Some(max));
    assert_eq!(next_relay_id(max, 0, &live), Some(1));
    live.insert(1, 0);
    assert_eq!(next_relay_id(max, 0, &live), Some(2));
    assert_eq!(
        next_relay_id(0, u64::MAX, &HashMap::<u64, u8>::new()),
        Some(1)
    );
}
/// Required method and event names enter the session only when known and plain (the rest are
/// counted, never shown or stored); stored sessions are filtered the same way on read.
#[test]
fn proposal_names_are_allowlisted() {
    use super::engine::{Engine, WALLET_METHODS};
    let now = 1_700_000_000_u64;
    let mut engine = Engine::new();
    engine.supported_chains = vec![1];
    let key = [0x61_u8; 32];
    let _ = engine.pair(&pairing_uri(&key, None), now);
    let long = "a".repeat(100);
    // A right-to-left override inside a name (sent as the raw character).
    let bidi = char::from_u32(0x202e).unwrap();
    let methods = format!(
        r#"["personal_sign","eth_sign","wallet_unknownThing","evil{bidi}name","{long}","eth_sign"]"#
    );
    let events = r#"["chainChanged","message","bad event","x\ny"]"#;
    let view = proposed(&propose_on(&mut engine, &key, 1, &methods, events, now)).unwrap();
    assert_eq!(view.unsupported_methods, vec!["eth_sign".to_owned()]);
    assert_eq!(view.dropped_names, 5);
    let account = yw_core::evm::address::Address::from_bytes([3; 20]);
    let _ = engine.approve(&view.session_topic, vec![account], now);
    let session = engine.session(&view.session_topic).unwrap().clone();
    let mut expected: Vec<String> = WALLET_METHODS.iter().map(|m| (*m).to_owned()).collect();
    expected.push("eth_sign".to_owned());
    assert_eq!(session.methods, expected);
    assert_eq!(
        session.events,
        vec!["chainChanged", "accountsChanged", "message"]
    );

    // A session stored with other names keeps only the known ones.
    let mut stored = session;
    stored.methods.push("wallet_unknownThing".to_owned());
    stored.events.push("bad event".to_owned());
    let store = super::store::WcStore {
        client_seed: None,
        sessions: vec![stored.clone()],
    };
    let read = super::store::WcStore::from_value(Some(&store.to_value()));
    assert_eq!(read.sessions[0].methods, expected);
    assert_eq!(
        read.sessions[0].events,
        vec!["chainChanged", "accountsChanged", "message"]
    );
}

/// A session request on a chain the wallet no longer has (deleted, or blocked) is refused 5100
/// instead of running on another chain, and deleted chains leave the session (an update, or the
/// session ends with none left).
#[test]
fn session_chains_follow_the_registry() {
    use super::engine::{Engine, Out};
    let now = 1_700_000_000_u64;
    let key = [0x71_u8; 32];
    let topic = topic_of(&key);
    let mut engine = Engine::new();
    engine.supported_chains = vec![1];
    let _ = engine.restore(vec![test_session(&key, vec![1, 11_155_111], now)], now);
    let request = |engine: &mut Engine, id: u64, chain: u64| {
        let text = format!(
            r#"{{"id":{id},"jsonrpc":"2.0","method":"wc_sessionRequest","params":{{"request":{{"method":"eth_chainId","params":[]}},"chainId":"eip155:{chain}"}}}}"#
        );
        engine.on_message(&topic, &Dapp::seal(&key, &text), None, now)
    };
    assert_eq!(
        reply_code(&request(&mut engine, 1, 11_155_111), &key),
        Some(5_100)
    );
    assert!(
        request(&mut engine, 2, 1)
            .iter()
            .any(|out| matches!(out, Out::Request(r) if r.chain_id == 1))
    );
    // Sepolia deleted: the session drops it (wc_sessionUpdate on its topic).
    let outs = engine.prune_chains(&[1], now);
    let update = outs
        .iter()
        .find_map(|out| match out {
            Out::Publish(p) if p.tag == 1104 => Some(Dapp::open(&key, &p.message)),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        get(&update, &["params", "namespaces", "eip155", "chains"]),
        &json(r#"["eip155:1"]"#)
    );
    assert_eq!(engine.session(&topic).unwrap().chains, vec![1]);
    assert!(engine.prune_chains(&[1], now).is_empty());
    // No chain left: the session ends.
    let outs = engine.prune_chains(&[5], now);
    assert!(
        outs.iter()
            .any(|out| matches!(out, Out::Ended(t) if *t == topic))
    );
    assert!(engine.session(&topic).is_none());
}

fn test_session(key: &[u8; 32], chains: Vec<u64>, now: u64) -> super::engine::Session {
    super::engine::Session {
        topic: topic_of(key),
        sym_key: yw_core::secret::Zeroizing::new(*key),
        peer_public: [7; 32],
        peer: super::Metadata::default(),
        accounts: vec![yw_core::evm::address::Address::from_bytes([3; 20])],
        chains,
        methods: super::engine::WALLET_METHODS
            .iter()
            .map(|m| (*m).to_owned())
            .collect(),
        events: super::engine::WALLET_EVENTS
            .iter()
            .map(|e| (*e).to_owned())
            .collect(),
        expiry: now + 86_400,
        acknowledged: true,
        verify: super::VerifyStatus::Unknown,
        created: now,
    }
}

/// The claims check of `check_attestation` on the ES256 example of RFC 7515 Appendix A.3: the
/// RFC payload has `exp` but no `id`, so even an accepted signature is not an attestation.
/// (2026-11-17 S2: the signature check against real CNG moved to yw-win `tests/cng.rs`; here
/// the platform check is a stub.)
#[test]
fn es256_rfc7515_claims_are_not_an_attestation() {
    let decode = |text: &str| yw_core::walletconnect::base64url_decode(text).unwrap();
    let x: [u8; 32] = decode("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU")
        .try_into()
        .unwrap();
    let y: [u8; 32] = decode("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0")
        .try_into()
        .unwrap();
    let jws = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";
    let key = super::verify::VerifyKey {
        x,
        y,
        expires_at: u64::MAX,
    };
    let seen = Arc::new(Mutex::new(None));
    let record = Arc::clone(&seen);
    let check = move |x: &[u8; 32], y: &[u8; 32], d: &[u8; 32], s: &[u8; 64]| {
        *record.lock().unwrap() = Some((*x, *y, *d, *s));
        true
    };
    assert!(super::verify::check_attestation(jws, &key, "id", 0, &check).is_none());
    // The check saw the key, sha256 of `header.payload` and the raw `r ‖ s`.
    let (input, signature) = jws.rsplit_once('.').unwrap();
    let signature: [u8; 64] = decode(signature).try_into().unwrap();
    assert_eq!(
        *seen.lock().unwrap(),
        Some((x, y, yw_core::codec::sha256(input.as_bytes()), signature))
    );
}

/// The Verify HTTP stub of the `resolve` tests: the v3 public key, and a v2 answer that is
/// never there (404).
struct VerifyStub {
    key: Vec<u8>,
    gets: Mutex<Vec<String>>,
}

impl super::verify::VerifyHttp for VerifyStub {
    fn get(&self, url: &str) -> Option<(u16, Vec<u8>)> {
        self.gets.lock().unwrap().push(url.to_owned());
        if url.ends_with("/v3/public-key") {
            Some((200, self.key.clone()))
        } else {
            Some((404, Vec::new()))
        }
    }
}

fn no_p256(_: &[u8; 32], _: &[u8; 32], _: &[u8; 32], _: &[u8; 64]) -> bool {
    false
}

fn any_p256(_: &[u8; 32], _: &[u8; 32], _: &[u8; 32], _: &[u8; 64]) -> bool {
    true
}

/// `resolve` uses the P-256 check it is given (2026-11-17 S2: a parameter, before a direct CNG
/// call): an accepted v3 attestation decides the status without the v2 request; a rejected one
/// falls back to v2, whose 404 is unknown.
#[test]
fn resolve_uses_the_given_p256_check() {
    use super::engine::VerifyInput;
    use super::verify::resolve;
    use yw_core::walletconnect::base64url_encode;
    let now = 1_800_000_000;
    let header = base64url_encode(br#"{"alg":"ES256","typ":"JWT"}"#);
    let payload = base64url_encode(
        format!(
            r#"{{"exp":{},"id":"enc-id","origin":"https://app.example","isScam":false,"isVerified":true}}"#,
            now + 60
        )
        .as_bytes(),
    );
    let jwt = format!("{header}.{payload}.{}", base64url_encode(&[9; 64]));
    let coordinate = base64url_encode(&[1; 32]);
    let key = format!(
        r#"{{"publicKey":{{"crv":"P-256","kty":"EC","x":"{coordinate}","y":"{coordinate}"}},"expiresAt":{}}}"#,
        now + 3_600
    );
    let stub = || VerifyStub {
        key: key.clone().into_bytes(),
        gets: Mutex::new(Vec::new()),
    };
    let input = VerifyInput {
        attestation: Some(jwt),
        hash: "abc".to_owned(),
        encrypted_id: "enc-id".to_owned(),
    };
    let accepted = stub();
    let mut cache = None;
    assert_eq!(
        resolve(
            &accepted,
            any_p256,
            &mut cache,
            &input,
            "https://app.example",
            now
        ),
        super::VerifyStatus::Valid
    );
    assert_eq!(accepted.gets.lock().unwrap().len(), 1, "public key only");
    assert!(cache.is_some());
    let rejected = stub();
    let mut cache = None;
    assert_eq!(
        resolve(
            &rejected,
            no_p256,
            &mut cache,
            &input,
            "https://app.example",
            now
        ),
        super::VerifyStatus::Unknown
    );
    let gets = rejected.gets.lock().unwrap();
    assert_eq!(gets.len(), 2);
    assert!(gets[1].contains("/attestation/abc?v2Supported=true"));
}

#[test]
fn verify_status_rules() {
    use super::VerifyStatus;
    use super::verify::{Attestation, status_of};
    let attested = |origin: &str, scam: bool, verified: bool| Attestation {
        origin: origin.to_owned(),
        is_scam: scam,
        is_verified: verified,
    };
    let claimed = "https://app.example/x";
    assert_eq!(status_of(None, claimed), VerifyStatus::Unknown);
    assert_eq!(
        status_of(Some(&attested("https://app.example", false, true)), claimed),
        VerifyStatus::Valid
    );
    assert_eq!(
        status_of(
            Some(&attested("https://evil.example", false, true)),
            claimed
        ),
        VerifyStatus::Invalid
    );
    assert_eq!(
        status_of(Some(&attested("https://app.example", true, true)), claimed),
        VerifyStatus::Scam
    );
    assert_eq!(
        status_of(
            Some(&attested("https://app.example", false, false)),
            claimed
        ),
        VerifyStatus::Unknown
    );
    // An attested origin this wallet cannot parse is still another origin than the claimed one
    // (a phishing page on plain http, IPv6, an extension page, an opaque origin) — unless it is
    // the claimed URL's own origin, which this wallet cannot judge.
    for origin in [
        "http://phish.example",
        "https://[::1]:8443",
        "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
        "null",
    ] {
        assert_eq!(
            status_of(Some(&attested(origin, false, true)), claimed),
            VerifyStatus::Invalid,
            "{origin}"
        );
    }
    assert_eq!(
        status_of(
            Some(&attested("http://192.168.0.7:3000", false, true)),
            "HTTP://192.168.0.7:3000/app"
        ),
        VerifyStatus::Unknown
    );
    // The live Verify public key format (fetched 2026-11-06 from /v3/public-key).
    let key = super::verify::parse_public_key(br#"{"publicKey":{"crv":"P-256","ext":true,"key_ops":["verify"],"kty":"EC","x":"CbL4DOYOb1ntd-8OmExO-oS0DWCMC00DntrymJoB8tk","y":"KTFwjHtQxGTDR91VsOypcdBfvbo6sAMj5p4Wb-9hRA0"},"expiresAt":1796560949}"#).unwrap();
    assert_eq!(key.expires_at, 1_796_560_949);
    assert_eq!(key.x[0], 0x09);
}

// ----- mocked end-to-end session -----------------------------------------------------------

/// The relay side of a mocked connection: frames the worker sent, frames to deliver.
#[derive(Default)]
struct MockWire {
    sent: Mutex<Vec<String>>,
    inbox: Mutex<std::collections::VecDeque<String>>,
    closed: std::sync::atomic::AtomicBool,
}

struct MockLink(Arc<MockWire>);

impl super::worker::RelayLink for MockLink {
    fn send(&self, text: &str) -> bool {
        self.0.sent.lock().unwrap().push(text.to_owned());
        true
    }

    fn receive(&self) -> Option<String> {
        loop {
            if self.0.closed.load(std::sync::atomic::Ordering::Acquire) {
                return None;
            }
            if let Some(text) = self.0.inbox.lock().unwrap().pop_front() {
                return Some(text);
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }

    fn abort(&self) {
        self.0
            .closed
            .store(true, std::sync::atomic::Ordering::Release);
    }
}

struct MockConnector(Arc<MockWire>, Arc<Mutex<Vec<String>>>);

impl super::worker::RelayConnector for MockConnector {
    fn connect(
        &mut self,
        url: &str,
    ) -> Result<Arc<dyn super::worker::RelayLink>, super::worker::ConnectError> {
        self.1.lock().unwrap().push(url.to_owned());
        Ok(Arc::new(MockLink(Arc::clone(&self.0))))
    }
}

#[derive(Default)]
struct Recorder {
    dapp: Mutex<Vec<crate::browser::DappEvent>>,
    wc: Mutex<Vec<super::worker::WcEvent>>,
}

impl crate::browser::DappSink for Recorder {
    fn push(&self, event: crate::browser::DappEvent) -> bool {
        self.dapp.lock().unwrap().push(event);
        true
    }
}

struct WcRecorder(Arc<Recorder>);

impl super::worker::WcSink for WcRecorder {
    fn push(&self, event: super::worker::WcEvent) {
        self.0.wc.lock().unwrap().push(event);
    }
}

fn json(text: &str) -> Value {
    yw_json::parse(text.as_bytes(), &yw_json::Limits::RESPONSE).unwrap()
}

fn get<'a>(value: &'a Value, path: &[&str]) -> &'a Value {
    path.iter()
        .fold(value, |v, key| v.as_object().unwrap().get(key).unwrap())
}

/// The dApp side: decrypts what the wallet publishes on a topic.
struct Dapp {
    pairing_key: [u8; 32],
    pairing_topic: [u8; 32],
    secret: X25519Secret,
    session_key: Option<[u8; 32]>,
}

impl Dapp {
    fn seal(key: &[u8; 32], value: &str) -> String {
        seal_envelope(key, &[5; 12], value.as_bytes(), None).unwrap()
    }

    fn open(key: &[u8; 32], message: &str) -> Value {
        let envelope = Envelope::decode(message).unwrap();
        let plain = open_envelope(key, &envelope).unwrap();
        yw_json::parse(&plain, &yw_json::Limits::RESPONSE).unwrap()
    }
}

fn subscription(topic: &[u8; 32], message: &str) -> String {
    format!(
        r#"{{"id":{},"jsonrpc":"2.0","method":"irn_subscription","params":{{"id":"s","data":{{"topic":"{}","message":"{message}","attestation":null,"publishedAt":1,"tag":1100}}}}}}"#,
        7_000_000_u64 + u64::from(topic[0]),
        yw_core::hex::encode(topic)
    )
}

/// The `irn_publish` frames sent so far: `(topic, message, tag)`.
fn publishes(wire: &MockWire) -> Vec<([u8; 32], String, u64)> {
    wire.sent
        .lock()
        .unwrap()
        .iter()
        .map(|text| json(text))
        .filter(|v| {
            v.as_object()
                .and_then(|o| o.get("method"))
                .and_then(Value::as_str)
                == Some("irn_publish")
        })
        .map(|v| {
            let params = get(&v, &["params"]);
            (
                yw_core::hex::decode_array::<32>(get(params, &["topic"]).as_str().unwrap())
                    .unwrap(),
                get(params, &["message"]).as_str().unwrap().to_owned(),
                get(params, &["tag"]).as_number().unwrap().as_u64().unwrap(),
            )
        })
        .collect()
}

/// One full session over a mocked relay (spec/13 §3–§5): pair → proposal → connect window
/// (answered like the UI does) → settle → `personal_sign` through the dispatcher (answered with a
/// dummy value: nothing is ever signed here) → local `eth_chainId` → unsupported `eth_sign`
/// 4200 → ping → disconnect. Every message is decrypted on the dApp side with keys derived
/// independently from the proposal key agreement.
#[test]
fn mocked_end_to_end_session() {
    use super::worker::{Input, WcCommand, WcEvent, Worker};
    use crate::browser::{BrowserCore, ChainEntry, DappEvent, SiteKind, VaultView, WalletView};

    let recorder = Arc::new(Recorder::default());
    let clock = Arc::new(StdClock(std::time::Instant::now()));
    let core = BrowserCore::new(
        "abcdefghijklmnopabcdefghijklmnop",
        Arc::clone(&recorder) as Arc<dyn crate::browser::DappSink>,
        Arc::clone(&clock) as Arc<dyn yw_platform::Clock>,
    );
    let chain = |id: u64| ChainEntry {
        info: yw_core::evm::chain::builtin_chain(id).unwrap(),
        url: None,
    };
    core.set_wallet(WalletView {
        vault: VaultView::Unlocked,
        chains: vec![chain(1), chain(yw_core::evm::chain::SEPOLIA)],
        evm_chain_id: 1,
        ..WalletView::default()
    });
    let wire = Arc::new(MockWire::default());
    let urls = Arc::new(Mutex::new(Vec::new()));
    let (mut worker, _tx, rx) = Worker::new(
        Arc::clone(&core),
        Arc::new(WcRecorder(Arc::clone(&recorder))),
        Box::new(MockConnector(Arc::clone(&wire), Arc::clone(&urls))),
        None,
        no_p256,
        "windows",
    );
    worker.refresh_chains();
    // Until something arrived and then 40 quiet rounds (5 ms each); up to 2 s for the first
    // input, since a loaded machine (the whole gate running) delays the mock relay thread.
    let pump = |worker: &mut Worker| {
        let mut seen = false;
        let mut quiet = 0;
        for _ in 0..400 {
            std::thread::sleep(std::time::Duration::from_millis(5));
            let mut got = false;
            while let Ok(input) = rx.try_recv() {
                worker.handle(input);
                got = true;
            }
            if got {
                seen = true;
                quiet = 0;
            } else {
                quiet += 1;
            }
            if seen && quiet >= 40 {
                break;
            }
        }
    };

    // The dApp's pairing.
    let pairing_key = [0x42_u8; 32];
    let dapp = Dapp {
        pairing_key,
        pairing_topic: topic_of(&pairing_key),
        secret: X25519Secret::from_bytes([0x24; 32]),
        session_key: None,
    };
    let uri = format!(
        "wc:{}@2?relay-protocol=irn&symKey={}&methods=wc_sessionPropose",
        yw_core::hex::encode(&dapp.pairing_topic),
        yw_core::hex::encode(&pairing_key)
    );
    worker.handle(Input::Command(WcCommand::Configure(Some(
        yw_core::secret::Zeroizing::new("0123456789abcdef0123456789abcdef".to_owned()),
    ))));
    worker.handle(Input::Command(WcCommand::Load(Box::new(
        super::store::WcStore {
            client_seed: Some(yw_core::secret::Zeroizing::new([9; 32])),
            sessions: Vec::new(),
        },
    ))));
    worker.handle(Input::Command(WcCommand::Pair(
        yw_core::secret::Zeroizing::new(uri),
    )));
    worker.tick();
    let url = urls.lock().unwrap()[0].clone();
    assert!(url.starts_with(
        "https://relay.walletconnect.org/?auth=eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9."
    ));
    assert!(url.contains("&projectId=0123456789abcdef0123456789abcdef&ua=wc-2%2Frust-yourwallet-"));
    // The Windows user agent, byte for byte as before the platform argument (S3 D2).
    assert!(url.ends_with(&format!(
        "&ua=wc-2%2Frust-yourwallet-{}%2Fwindows",
        env!("CARGO_PKG_VERSION")
    )));
    let subscribe = json(&wire.sent.lock().unwrap()[0]);
    assert_eq!(get(&subscribe, &["method"]).as_str(), Some("irn_subscribe"));
    assert_eq!(
        get(&subscribe, &["params", "topic"]).as_str().unwrap(),
        yw_core::hex::encode(&dapp.pairing_topic)
    );

    // wc_sessionPropose on the pairing topic.
    let proposal = format!(
        r#"{{"id":1700000000000001,"jsonrpc":"2.0","method":"wc_sessionPropose","params":{{"relays":[{{"protocol":"irn"}}],"proposer":{{"publicKey":"{}","metadata":{{"name":"Example dApp","description":"d","url":"https://app.example","icons":[]}}}},"requiredNamespaces":{{"eip155":{{"chains":["eip155:1"],"methods":["eth_sendTransaction","personal_sign","eth_sign"],"events":["chainChanged","accountsChanged"]}}}},"optionalNamespaces":{{"eip155":{{"chains":["eip155:11155111","eip155:137"],"methods":["eth_signTypedData_v4"],"events":[]}}}}}}}}"#,
        yw_core::hex::encode(&dapp.secret.public())
    );
    wire.inbox.lock().unwrap().push_back(subscription(
        &dapp.pairing_topic,
        &Dapp::seal(&pairing_key, &proposal),
    ));
    pump(&mut worker);
    let view = recorder
        .wc
        .lock()
        .unwrap()
        .iter()
        .find_map(|event| match event {
            WcEvent::Proposal(view) => Some(view.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        view.chains,
        vec![1, yw_core::evm::chain::SEPOLIA],
        "137 is not registered"
    );
    assert_eq!(view.verify, super::VerifyStatus::Unknown);
    assert_eq!(view.unsupported_methods, vec!["eth_sign".to_owned()]);
    let origin = super::session_origin(&view.session_topic).unwrap();
    // The connect window request (the UI answers it like `Wallet::connect_approved`).
    let connect = recorder
        .dapp
        .lock()
        .unwrap()
        .iter()
        .find_map(|event| match event {
            DappEvent::Request(site) if site.origin == origin => Some((**site).clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(connect.kind, SiteKind::RequestAccounts);
    let account =
        yw_core::evm::address::parse_address("0x9858effd232b4033e47d90003d41ec34ecaeda94").unwrap();
    core.respond(
        &connect.reply,
        Ok(crate::browser::envelope::accounts_value(&[
            *account.as_bytes()
        ])),
    );
    core.upsert_grant(
        yw_core::policy::ConnectedSite::new(origin.clone(), vec![account], 1, 0).unwrap(),
    );
    pump(&mut worker);

    // The dApp reads the approval on the pairing topic and derives the session key.
    let sent = publishes(&wire);
    let response = sent
        .iter()
        .find(|(topic, _, tag)| *topic == dapp.pairing_topic && *tag == 1101)
        .unwrap();
    let response = Dapp::open(&dapp.pairing_key, &response.1);
    let responder = yw_core::hex::decode_array::<32>(
        get(&response, &["result", "responderPublicKey"])
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let session_key = *derive_sym_key(&dapp.secret, &responder).unwrap();
    let dapp = Dapp {
        session_key: Some(session_key),
        ..dapp
    };
    let session_topic = topic_of(&session_key);
    assert_eq!(session_topic, view.session_topic);
    let settle = sent
        .iter()
        .find(|(topic, _, tag)| *topic == session_topic && *tag == 1102)
        .unwrap();
    let settle = Dapp::open(&session_key, &settle.1);
    assert_eq!(get(&settle, &["method"]).as_str(), Some("wc_sessionSettle"));
    let namespace = get(&settle, &["params", "namespaces", "eip155"]);
    let accounts: Vec<&str> = get(namespace, &["accounts"])
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        accounts,
        vec![
            "eip155:1:0x9858effd232b4033e47d90003d41ec34ecaeda94",
            "eip155:11155111:0x9858effd232b4033e47d90003d41ec34ecaeda94"
        ]
    );
    let methods: Vec<&str> = get(namespace, &["methods"])
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(methods.contains(&"personal_sign") && methods.contains(&"eth_sign"));
    let key = dapp.session_key.unwrap();

    // personal_sign → dispatcher → the UI queue (answered with a dummy value; never signed). The
    // reference sign-client puts its deadline in `request.expiryTimestamp` (5 min by default).
    let soon = yw_platform::Clock::now_unix_ms(&*clock) / 1000 + 300;
    let request = format!(
        r#"{{"id":1700000000000002,"jsonrpc":"2.0","method":"wc_sessionRequest","params":{{"request":{{"method":"personal_sign","params":["0x48656c6c6f","0x9858effd232b4033e47d90003d41ec34ecaeda94"],"expiryTimestamp":{soon}}},"chainId":"eip155:11155111"}}}}"#
    );
    wire.inbox
        .lock()
        .unwrap()
        .push_back(subscription(&session_topic, &Dapp::seal(&key, &request)));
    pump(&mut worker);
    let sign = recorder
        .dapp
        .lock()
        .unwrap()
        .iter()
        .find_map(|event| match event {
            DappEvent::Request(site)
                if site.origin == origin && site.kind != SiteKind::RequestAccounts =>
            {
                Some((**site).clone())
            }
            _ => None,
        })
        .unwrap();
    assert!(matches!(&sign.kind, SiteKind::PersonalSign { message, .. } if message == b"Hello"));
    assert_eq!(
        sign.chain_id,
        yw_core::evm::chain::SEPOLIA,
        "the request's chain"
    );
    assert!(
        sign.deadline_ms <= yw_platform::Clock::now_ms(&*clock) + 300_000,
        "the dApp's own deadline, not the 10-minute default"
    );
    core.respond(&sign.reply, Ok(Value::String("0xdummy".to_owned())));
    // Local answers and refusals.
    for text in [
        r#"{"id":1700000000000003,"jsonrpc":"2.0","method":"wc_sessionRequest","params":{"request":{"method":"eth_chainId","params":[]},"chainId":"eip155:1"}}"#,
        r#"{"id":1700000000000004,"jsonrpc":"2.0","method":"wc_sessionRequest","params":{"request":{"method":"eth_sign","params":[]},"chainId":"eip155:1"}}"#,
        r#"{"id":1700000000000005,"jsonrpc":"2.0","method":"wc_sessionRequest","params":{"request":{"method":"personal_sign","params":[]},"chainId":"eip155:137"}}"#,
        r#"{"id":1700000000000006,"jsonrpc":"2.0","method":"wc_sessionPing","params":{}}"#,
    ] {
        wire.inbox
            .lock()
            .unwrap()
            .push_back(subscription(&session_topic, &Dapp::seal(&key, text)));
    }
    pump(&mut worker);
    let answers: Vec<(u64, Value)> = publishes(&wire)
        .into_iter()
        .filter(|(topic, _, tag)| *topic == session_topic && (*tag == 1109 || *tag == 1115))
        .map(|(_, message, tag)| (tag, Dapp::open(&key, &message)))
        .collect();
    let by_id = |id: u64| {
        answers
            .iter()
            .find(|(_, v)| get(v, &["id"]).as_number().unwrap().as_u64() == Some(id))
            .unwrap()
    };
    assert_eq!(
        get(&by_id(1_700_000_000_000_002).1, &["result"]).as_str(),
        Some("0xdummy")
    );
    assert_eq!(
        get(&by_id(1_700_000_000_000_003).1, &["result"]).as_str(),
        Some("0x1")
    );
    assert_eq!(
        get(&by_id(1_700_000_000_000_004).1, &["error", "code"])
            .as_number()
            .unwrap()
            .as_i64(),
        Some(4_200)
    );
    assert_eq!(
        get(&by_id(1_700_000_000_000_005).1, &["error", "code"])
            .as_number()
            .unwrap()
            .as_i64(),
        Some(5_100)
    );
    let ping = by_id(1_700_000_000_000_006);
    assert_eq!(ping.0, 1115);
    assert_eq!(get(&ping.1, &["result"]), &Value::Bool(true));

    // The stored state survives a round trip (meta key `walletconnect`).
    let store = recorder
        .wc
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find_map(|event| match event {
            WcEvent::Sessions(_, store) => Some(store.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(store.sessions.len(), 1);
    let again = super::store::WcStore::from_value(Some(&store.to_value()));
    assert_eq!(again, *store);

    // Disconnect: wc_sessionDelete (6000) and the session ends.
    worker.handle(Input::Command(WcCommand::Disconnect(session_topic)));
    let delete = publishes(&wire)
        .into_iter()
        .find(|(topic, _, tag)| *topic == session_topic && *tag == 1112)
        .unwrap();
    let delete = Dapp::open(&key, &delete.1);
    assert_eq!(
        get(&delete, &["params", "code"])
            .as_number()
            .unwrap()
            .as_u64(),
        Some(6_000)
    );
    assert!(
        recorder
            .wc
            .lock()
            .unwrap()
            .iter()
            .any(|event| matches!(event, WcEvent::Ended(ended) if *ended == origin))
    );
    let _ = Envelope::decode;
}

/// Sessions restored at unlock follow their grants before making any request (spec/13 §5.3): a
/// session whose grant is gone ends at `Load`; hiding one of two accounts sends
/// `wc_sessionUpdate` + `accountsChanged` and `eth_accounts` answers from the grant; removing
/// the grant (S13 `연결 해제`, `모든 사이트 연결 해제`) sends `wc_sessionDelete`. A chain
/// deleted from the registry leaves the session and requests on it are refused.
#[test]
fn restored_sessions_follow_grants_and_chains() {
    use super::worker::{Input, WcCommand, WcEvent, Worker};
    use crate::browser::{BrowserCore, ChainEntry, VaultView, WalletView};
    use yw_core::evm::address::Address;

    let recorder = Arc::new(Recorder::default());
    let core = BrowserCore::new(
        "abcdefghijklmnopabcdefghijklmnop",
        Arc::clone(&recorder) as Arc<dyn crate::browser::DappSink>,
        Arc::new(StdClock(std::time::Instant::now())),
    );
    let chain = |id: u64| ChainEntry {
        info: yw_core::evm::chain::builtin_chain(id).unwrap(),
        url: None,
    };
    let view = |chains: Vec<ChainEntry>| WalletView {
        vault: VaultView::Unlocked,
        chains,
        evm_chain_id: 1,
        ..WalletView::default()
    };
    core.set_wallet(view(vec![chain(1), chain(yw_core::evm::chain::SEPOLIA)]));
    let now = yw_platform::Clock::now_unix_ms(&StdClock(std::time::Instant::now())) / 1000;
    let (kept, gone) = ([0x81_u8; 32], [0x82_u8; 32]);
    let (first, second) = (Address::from_bytes([1; 20]), Address::from_bytes([2; 20]));
    let mut session = test_session(&kept, vec![1, yw_core::evm::chain::SEPOLIA], now);
    session.accounts = vec![first, second];
    let origin = super::session_origin(&topic_of(&kept)).unwrap();
    // Only the first session still has its grant (the other's went while nobody listened).
    core.upsert_grant(
        yw_core::policy::ConnectedSite::new(origin.clone(), vec![first, second], 1, 0).unwrap(),
    );

    let wire = Arc::new(MockWire::default());
    let (mut worker, _tx, rx) = Worker::new(
        Arc::clone(&core),
        Arc::new(WcRecorder(Arc::clone(&recorder))),
        Box::new(MockConnector(
            Arc::clone(&wire),
            Arc::new(Mutex::new(Vec::new())),
        )),
        None,
        no_p256,
        "windows",
    );
    worker.refresh_chains();
    // Until something arrived and then 40 quiet rounds (5 ms each); up to 2 s for the first
    // input, since a loaded machine (the whole gate running) delays the mock relay thread.
    let pump = |worker: &mut Worker| {
        let mut seen = false;
        let mut quiet = 0;
        for _ in 0..400 {
            std::thread::sleep(std::time::Duration::from_millis(5));
            let mut got = false;
            while let Ok(input) = rx.try_recv() {
                worker.handle(input);
                got = true;
            }
            if got {
                seen = true;
                quiet = 0;
            } else {
                quiet += 1;
            }
            if seen && quiet >= 40 {
                break;
            }
        }
    };
    let sent_on = |key: &[u8; 32], tag: u64| -> Vec<Value> {
        publishes(&wire)
            .into_iter()
            .filter(|(topic, _, t)| *topic == topic_of(key) && *t == tag)
            .map(|(_, message, _)| Dapp::open(key, &message))
            .collect()
    };
    worker.handle(Input::Command(WcCommand::Configure(Some(
        yw_core::secret::Zeroizing::new("0123456789abcdef0123456789abcdef".to_owned()),
    ))));
    worker.handle(Input::Command(WcCommand::Load(Box::new(
        super::store::WcStore {
            client_seed: Some(yw_core::secret::Zeroizing::new([9; 32])),
            sessions: vec![session, test_session(&gone, vec![1], now)],
        },
    ))));
    worker.tick();
    pump(&mut worker);
    assert_eq!(sent_on(&gone, 1112).len(), 1, "no grant: wc_sessionDelete");
    assert!(sent_on(&kept, 1112).is_empty());

    // An account hidden: the dispatcher's accountsChanged reaches the restored session.
    let _ = core.remove_account(&second);
    pump(&mut worker);
    let update = sent_on(&kept, 1104);
    assert_eq!(
        get(&update[0], &["params", "namespaces", "eip155", "accounts"])
            .as_array()
            .unwrap()
            .len(),
        2,
        "one account on two chains"
    );
    let event = sent_on(&kept, 1110);
    assert_eq!(
        get(&event[0], &["params", "event", "name"]).as_str(),
        Some("accountsChanged")
    );
    // eth_accounts answers from the grant.
    let request = r#"{"id":1700000000000011,"jsonrpc":"2.0","method":"wc_sessionRequest","params":{"request":{"method":"eth_accounts","params":[]},"chainId":"eip155:1"}}"#;
    wire.inbox
        .lock()
        .unwrap()
        .push_back(subscription(&topic_of(&kept), &Dapp::seal(&kept, request)));
    pump(&mut worker);
    let answer = sent_on(&kept, 1109);
    assert_eq!(
        get(&answer[0], &["result"]),
        &json(r#"["0x0101010101010101010101010101010101010101"]"#)
    );

    // Sepolia deleted from the registry: it leaves the session; a request on it is refused.
    core.set_wallet(view(vec![chain(1)]));
    worker.refresh_chains();
    assert_eq!(sent_on(&kept, 1104).len(), 2);
    let request = r#"{"id":1700000000000012,"jsonrpc":"2.0","method":"wc_sessionRequest","params":{"request":{"method":"personal_sign","params":["0x48","0x0101010101010101010101010101010101010101"]},"chainId":"eip155:11155111"}}"#;
    wire.inbox
        .lock()
        .unwrap()
        .push_back(subscription(&topic_of(&kept), &Dapp::seal(&kept, request)));
    pump(&mut worker);
    let refused = sent_on(&kept, 1109);
    assert_eq!(
        get(&refused[1], &["error", "code"])
            .as_number()
            .unwrap()
            .as_i64(),
        Some(5_100)
    );

    // The grant removed (S13 `연결 해제`, `모든 사이트 연결 해제`): the session ends.
    assert!(core.remove_grant(&origin));
    pump(&mut worker);
    assert_eq!(sent_on(&kept, 1112).len(), 1);
    assert!(
        recorder
            .wc
            .lock()
            .unwrap()
            .iter()
            .any(|event| matches!(event, WcEvent::Ended(ended) if *ended == origin))
    );
}

// ----- Relay connect errors (spec/13 §2) ----------------------------------------------------

/// A 401/403 answer to the WebSocket upgrade is the relay refusing the project id (the 5-minute
/// backoff); every other failure, including other statuses and OS errors, is a network failure.
#[test]
fn relay_connect_error_mapping() {
    use super::worker::{ConnectError, connect_error};
    use yw_platform::http::HttpError;
    assert_eq!(
        connect_error(HttpError::UpgradeRefused(401)),
        ConnectError::Unauthorized(401)
    );
    assert_eq!(
        connect_error(HttpError::UpgradeRefused(403)),
        ConnectError::Unauthorized(403)
    );
    for other in [
        HttpError::UpgradeRefused(200),
        HttpError::UpgradeRefused(404),
        HttpError::UpgradeRefused(500),
        HttpError::Os(401),
        HttpError::Os(403),
        HttpError::Os(0),
        HttpError::Timeout,
        HttpError::Tls,
        HttpError::TooLarge,
        HttpError::InvalidUrl,
        HttpError::InvalidHeader,
    ] {
        assert_eq!(connect_error(other), ConnectError::Network, "{other:?}");
    }
}

/// S3 D2 (spec/13 §4, spec/15 §11.1): the relay user agent ends with the shell's platform word;
/// Windows' is the string the worker used before the argument existed.
#[test]
fn relay_ua_names_the_platform() {
    let version = env!("CARGO_PKG_VERSION");
    assert_eq!(
        super::worker::relay_ua("windows"),
        format!("wc-2/rust-yourwallet-{version}/windows")
    );
    assert_eq!(
        super::worker::relay_ua("android"),
        format!("wc-2/rust-yourwallet-{version}/android")
    );
}

/// S4 F15 (2026-11-21, spec/13 §6, spec/15 §18 item 15): the QR decoder's grayscale copy and
/// the pairing link handed to the worker are wiped buffers, and `WcCommand`'s `Debug` prints the
/// link's length only (the link holds the `symKey`); the other variants print as before.
/// 2026-11-21 (F15 review): the wiped types are pinned by typed bindings (`Gray`'s luma through
/// the `cfg(test)` accessor `Gray::luma`, `decode_bgra_text`'s return, `WcCommand::Pair`'s
/// field), so going back to a plain `Vec` or `String` no longer compiles; before, only `Pair`
/// was pinned.
#[test]
fn qr_buffers_are_wiped_and_pair_debug_prints_the_length_only() {
    use super::qr_decode::{Gray, decode, decode_bgra_text};
    use super::worker::WcCommand;
    let link = "wc:7f6e@2?relay-protocol=irn&symKey=0123";
    let wiped: yw_core::secret::Zeroizing<String> =
        yw_core::secret::Zeroizing::new(link.to_owned());
    let pair = WcCommand::Pair(wiped);
    let WcCommand::Pair(field) = &pair else {
        panic!("not a Pair")
    };
    assert_eq!(field.as_str(), link);
    let printed = format!("{pair:?}");
    assert_eq!(printed, format!("Pair({})", link.len()));
    assert!(!printed.contains("symKey"));
    assert_eq!(format!("{:?}", WcCommand::SyncGrants), "SyncGrants");
    assert_eq!(format!("{:?}", WcCommand::Shutdown), "Shutdown");
    assert_eq!(
        format!("{:?}", WcCommand::Disconnect([0; 32])),
        format!("Disconnect({:?})", [0_u8; 32])
    );
    assert_eq!(
        format!(
            "{:?}",
            WcCommand::Configure(Some(yw_core::secret::Zeroizing::new("p".to_owned())))
        ),
        "Configure(true)"
    );
    // Sizes are checked as before: a wrong length is refused, a blank image has no code.
    assert!(Gray::new(4, 4, vec![255; 15]).is_none());
    assert!(Gray::from_bgra(2, 2, &[255; 15]).is_none());
    let blank = Gray::from_bgra(8, 8, &[255; 8 * 8 * 4]).unwrap();
    assert_eq!(blank, Gray::new(8, 8, vec![255; 64]).unwrap());
    let luma: &yw_core::secret::Zeroizing<Vec<u8>> = blank.luma();
    assert_eq!(luma.as_slice(), &[255_u8; 64][..]);
    assert!(decode(&blank).is_none());
    let text: Option<yw_core::secret::Zeroizing<String>> =
        decode_bgra_text(8, 8, &[255; 8 * 8 * 4]);
    assert!(text.is_none());
}

// ----- Android's relay lifetime (2026-12-11 A7-2, spec/15 §12.1) ----------------------------

/// A clock the test moves (monotonic ms; Unix time a fixed day plus that).
struct LabClock(std::sync::atomic::AtomicU64);

impl yw_platform::Clock for LabClock {
    fn now_ms(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::Acquire)
    }

    fn now_unix_ms(&self) -> u64 {
        1_794_873_600_000 + self.now_ms()
    }

    fn sleep_ms(&self, _ms: u64) {}
}

impl LabClock {
    fn advance(&self, ms: u64) {
        self.0.fetch_add(ms, std::sync::atomic::Ordering::AcqRel);
    }
}

/// A connector that opens a fresh mocked connection each time (the relay side of each kept).
struct FreshWires(Arc<Mutex<Vec<Arc<MockWire>>>>);

impl super::worker::RelayConnector for FreshWires {
    fn connect(
        &mut self,
        _url: &str,
    ) -> Result<Arc<dyn super::worker::RelayLink>, super::worker::ConnectError> {
        let wire = Arc::new(MockWire::default());
        self.0.lock().unwrap().push(Arc::clone(&wire));
        Ok(Arc::new(MockLink(wire)))
    }
}

/// An `irn_subscription` with its own relay message id (the ack names it) and the relay's
/// `publishedAt` (Unix ms; 2026-12-11 A7-2 review: before, always 1).
fn subscription_with_id(irn_id: u64, published_ms: u64, topic: &[u8; 32], message: &str) -> String {
    format!(
        r#"{{"id":{irn_id},"jsonrpc":"2.0","method":"irn_subscription","params":{{"id":"s","data":{{"topic":"{}","message":"{message}","attestation":null,"publishedAt":{published_ms},"tag":1108}}}}}}"#,
        yw_core::hex::encode(topic)
    )
}

/// Whether the worker acknowledged relay message `irn_id` on `wire`.
fn acked(wire: &MockWire, irn_id: u64) -> bool {
    wire.sent.lock().unwrap().iter().any(|text| {
        let value = json(text);
        let object = value.as_object().unwrap();
        object.get("method").is_none()
            && object
                .get("id")
                .and_then(Value::as_number)
                .and_then(yw_json::Number::as_u64)
                == Some(irn_id)
    })
}

/// The session answers (1109) on `wire`, decrypted: `(id, result or error code)`.
fn answers(wire: &MockWire, key: &[u8; 32]) -> Vec<(u64, Result<Value, i64>)> {
    let topic = topic_of(key);
    publishes(wire)
        .into_iter()
        .filter(|(t, _, tag)| *t == topic && *tag == 1109)
        .map(|(_, message, _)| {
            let value = Dapp::open(key, &message);
            let id = get(&value, &["id"]).as_number().unwrap().as_u64().unwrap();
            let object = value.as_object().unwrap();
            let body = object.get("result").cloned().ok_or_else(|| {
                get(&value, &["error", "code"])
                    .as_number()
                    .unwrap()
                    .as_i64()
                    .unwrap()
            });
            (id, body)
        })
        .collect()
}

/// spec/15 §12.1 on Android (2026-12-11 A7-2), every case against a mocked relay and a restored
/// session: connected only in front; going to the background closes the connection at once and
/// keeps the request (its answer, made meanwhile, waits and goes out at the next connection in
/// front — never 4100); an approved answer that is held keeps the connection in the background
/// until it went out (no new request is taken or acknowledged meanwhile), and at most
/// [`HOLD_MS`]; a lock sends the answers it made (4100) and closes, keeps the connection up to
/// [`LOCK_FLUSH_MS`] for answers still awaited, then drops what comes later (never sent at the
/// next unlock) and holds nothing; a worker never told (Windows) keeps spec/13 §4.
#[test]
fn android_relay_lifetime_follows_the_front_and_the_lock() {
    use super::worker::{
        AWAY_GRACE_MS, HOLD_MS, Input, LOCK_FLUSH_MS, Lifetime, WcCommand, WcEvent, Worker,
    };
    use crate::browser::{BrowserCore, ChainEntry, DappEvent, SiteRequest, VaultView, WalletView};
    use yw_core::evm::address::Address;
    use yw_core::policy::ProviderError;

    let recorder = Arc::new(Recorder::default());
    let clock = Arc::new(LabClock(std::sync::atomic::AtomicU64::new(1_000)));
    let core = BrowserCore::new(
        "abcdefghijklmnopabcdefghijklmnop",
        Arc::clone(&recorder) as Arc<dyn crate::browser::DappSink>,
        Arc::clone(&clock) as Arc<dyn yw_platform::Clock>,
    );
    core.set_wallet(WalletView {
        vault: VaultView::Unlocked,
        chains: vec![ChainEntry {
            info: yw_core::evm::chain::builtin_chain(1).unwrap(),
            url: None,
        }],
        evm_chain_id: 1,
        ..WalletView::default()
    });
    let now_s = yw_platform::Clock::now_unix_ms(&*clock) / 1000;
    let key = [0x91_u8; 32];
    let topic = topic_of(&key);
    let origin = super::session_origin(&topic).unwrap();
    let account = Address::from_bytes([3; 20]);
    core.upsert_grant(
        yw_core::policy::ConnectedSite::new(origin.clone(), vec![account], 1, 0).unwrap(),
    );
    let wires = Arc::new(Mutex::new(Vec::<Arc<MockWire>>::new()));
    let (mut worker, tx, rx) = Worker::new(
        Arc::clone(&core),
        Arc::new(WcRecorder(Arc::clone(&recorder))),
        Box::new(FreshWires(Arc::clone(&wires))),
        None,
        no_p256,
        "android",
    );
    worker.refresh_chains();
    let pump = |worker: &mut Worker| {
        let mut quiet = 0;
        for _ in 0..400 {
            std::thread::sleep(std::time::Duration::from_millis(5));
            let mut got = false;
            while let Ok(input) = rx.try_recv() {
                worker.handle(input);
                got = true;
            }
            quiet = if got { 0 } else { quiet + 1 };
            if quiet >= 30 {
                break;
            }
        }
    };
    let wire = |n: usize| Arc::clone(&wires.lock().unwrap()[n]);
    let opened = || wires.lock().unwrap().len();
    let closed = |n: usize| {
        wires.lock().unwrap()[n]
            .closed
            .load(std::sync::atomic::Ordering::Acquire)
    };
    let mut next_id = 1_700_000_000_000_100_u64;
    // A dApp request on the session topic of the newest connection: its `id` and the request the
    // dispatcher queued for the window (`None`: none came).
    let mut ask = |worker: &mut Worker, irn: u64| -> (u64, Option<SiteRequest>) {
        next_id += 1;
        let id = next_id;
        let expiry = yw_platform::Clock::now_unix_ms(&*clock) / 1000 + 300;
        let text = format!(
            r#"{{"id":{id},"jsonrpc":"2.0","method":"wc_sessionRequest","params":{{"request":{{"method":"personal_sign","params":["0x48656c6c6f","0x{}"],"expiryTimestamp":{expiry}}},"chainId":"eip155:1"}}}}"#,
            yw_core::hex::encode(account.as_bytes())
        );
        let last = wires.lock().unwrap().len() - 1;
        wire(last)
            .inbox
            .lock()
            .unwrap()
            .push_back(subscription_with_id(
                irn,
                yw_platform::Clock::now_unix_ms(&*clock),
                &topic,
                &Dapp::seal(&key, &text),
            ));
        pump(worker);
        let site = recorder
            .dapp
            .lock()
            .unwrap()
            .drain(..)
            .rev()
            .find_map(|event| match event {
                DappEvent::Request(site) if site.origin == origin => Some(*site),
                _ => None,
            });
        (id, site)
    };
    let sending = || {
        recorder
            .wc
            .lock()
            .unwrap()
            .iter()
            .filter_map(|event| match event {
                WcEvent::Sending { on, seq } => Some((*on, *seq)),
                _ => None,
            })
            .collect::<Vec<_>>()
    };

    // Told before its project id and sessions (as the wallet does), the worker connects in front.
    worker.handle(Input::Command(WcCommand::Lifetime(Lifetime::Front)));
    worker.handle(Input::Command(WcCommand::Configure(Some(
        yw_core::secret::Zeroizing::new("0123456789abcdef0123456789abcdef".to_owned()),
    ))));
    worker.handle(Input::Command(WcCommand::Load(Box::new(
        super::store::WcStore {
            client_seed: Some(yw_core::secret::Zeroizing::new([9; 32])),
            sessions: vec![test_session(&key, vec![1], now_s)],
        },
    ))));
    worker.tick();
    assert_eq!(opened(), 1, "connected in front");

    // 1. A request in front, then the background before its answer: the connection closes once
    // `AWAY_GRACE_MS` passed (2026-12-11 A7-2 review: before, at once), no new one opens while
    // away; the answer made after that waits and goes out at the next connection in front — the
    // request's own answer, never 4100.
    let (first, site) = ask(&mut worker, 9_001);
    let site = site.unwrap();
    assert!(acked(&wire(0), 9_001), "taken in front");
    worker.handle(Input::Command(WcCommand::Lifetime(Lifetime::Away)));
    assert!(!closed(0), "kept for a lock that comes right after");
    clock.advance(AWAY_GRACE_MS - 1);
    worker.tick();
    assert!(!closed(0));
    clock.advance(1);
    worker.tick();
    assert!(closed(0), "closed once the grace ended");
    core.respond(&site.reply, Ok(Value::String("0xsigned".to_owned())));
    pump(&mut worker);
    clock.advance(120_000);
    worker.tick();
    assert_eq!(opened(), 1, "no connection while away");
    assert!(answers(&wire(0), &key).is_empty());
    worker.handle(Input::Command(WcCommand::Lifetime(Lifetime::Front)));
    worker.tick();
    assert_eq!(opened(), 2, "reconnected in front at once");
    assert_eq!(
        answers(&wire(1), &key),
        vec![(first, Ok(Value::String("0xsigned".to_owned())))],
        "the resumed request's own answer, not 4100"
    );

    // 2. A held answer: the background keeps the connection for it; a request coming meanwhile is
    // neither taken nor acknowledged (the relay keeps it); the answer goes out, then the
    // connection closes and the hold ends.
    let (second, site) = ask(&mut worker, 9_002);
    let site = site.unwrap();
    worker.handle(Input::Command(WcCommand::Hold {
        request: site.reply.correlation.request_id.0,
        seq: 1,
    }));
    assert_eq!(sending(), vec![(true, 1)]);
    worker.handle(Input::Command(WcCommand::Lifetime(Lifetime::Away)));
    assert!(!closed(1), "kept for the held answer");
    let (_, taken) = ask(&mut worker, 9_003);
    assert!(taken.is_none(), "no new request while away");
    assert!(
        !acked(&wire(1), 9_003),
        "not acknowledged: the relay keeps it"
    );
    core.respond(&site.reply, Ok(Value::String("0xheld".to_owned())));
    pump(&mut worker);
    assert!(
        answers(&wire(1), &key).contains(&(second, Ok(Value::String("0xheld".to_owned())))),
        "the held answer went out in the background"
    );
    assert!(closed(1), "closed right after it");
    assert_eq!(sending(), vec![(true, 1), (false, 1)]);
    worker.tick();
    assert_eq!(opened(), 2);

    // 3. A hold ends after three minutes even when its answer never came.
    worker.handle(Input::Command(WcCommand::Lifetime(Lifetime::Front)));
    worker.tick();
    assert_eq!(opened(), 3);
    let (_, site) = ask(&mut worker, 9_004);
    let stuck = site.unwrap();
    worker.handle(Input::Command(WcCommand::Hold {
        request: stuck.reply.correlation.request_id.0,
        seq: 2,
    }));
    worker.handle(Input::Command(WcCommand::Lifetime(Lifetime::Away)));
    clock.advance(HOLD_MS - 1);
    worker.tick();
    assert!(!closed(2));
    clock.advance(1);
    worker.tick();
    assert!(closed(2), "closed when the hold's three minutes ended");
    assert_eq!(sending().last(), Some(&(false, 2)));
    // A hold of a request the worker is not waiting for holds nothing, and says so.
    worker.handle(Input::Command(WcCommand::Hold {
        request: [0x77; 16],
        seq: 3,
    }));
    assert_eq!(sending().last(), Some(&(false, 3)));

    // 4. The lock: its 4100 answers (on the channel before it, as the wallet sends them) go out,
    // then the connection closes at once — nothing left to wait for.
    worker.handle(Input::Command(WcCommand::Lifetime(Lifetime::Front)));
    worker.tick();
    assert_eq!(opened(), 4);
    core.respond(&stuck.reply, Err(ProviderError::Unauthorized));
    let (third, site) = ask(&mut worker, 9_005);
    let site = site.unwrap();
    core.respond(&site.reply, Err(ProviderError::Unauthorized));
    tx.send(Input::Command(WcCommand::Lifetime(Lifetime::Locked)))
        .unwrap();
    pump(&mut worker);
    assert!(answers(&wire(3), &key).contains(&(third, Err(4_100))));
    assert!(closed(3), "closed after the lock's answers");
    clock.advance(60_000);
    worker.tick();
    assert_eq!(opened(), 4, "no connection while locked");
    // A hold while locked holds nothing.
    worker.handle(Input::Command(WcCommand::Hold {
        request: [0x78; 16],
        seq: 4,
    }));
    assert_eq!(sending().last(), Some(&(false, 4)));

    // 5. A lock with an answer still awaited keeps the connection up to 2 s for it; one made
    // later is dropped, and the next unlock does not send it.
    worker.handle(Input::Command(WcCommand::Lifetime(Lifetime::Front)));
    worker.tick();
    assert_eq!(opened(), 5);
    let (fourth, site) = ask(&mut worker, 9_006);
    let early = site.unwrap();
    let (fifth, site) = ask(&mut worker, 9_007);
    let late = site.unwrap();
    worker.handle(Input::Command(WcCommand::Lifetime(Lifetime::Locked)));
    assert!(!closed(4), "kept for the lock's answers");
    core.respond(&early.reply, Err(ProviderError::Unauthorized));
    pump(&mut worker);
    assert!(answers(&wire(4), &key).contains(&(fourth, Err(4_100))));
    clock.advance(LOCK_FLUSH_MS);
    worker.tick();
    assert!(closed(4), "closed when the lock's 2 s ended");
    core.respond(&late.reply, Err(ProviderError::Unauthorized));
    pump(&mut worker);
    worker.handle(Input::Command(WcCommand::Lifetime(Lifetime::Front)));
    worker.tick();
    assert_eq!(opened(), 6);
    pump(&mut worker);
    assert!(
        !answers(&wire(5), &key).iter().any(|(id, _)| *id == fifth),
        "an answer the lock could not send is never sent later"
    );
    assert!(!answers(&wire(4), &key).iter().any(|(id, _)| *id == fifth));

    // 6. (2026-12-11 A7-2 review, spec/15 §18 121 (2)) Back in front with a held answer and
    // nothing left unacknowledged: the same connection stays. Then away again, a request comes
    // and is left unacknowledged: back in front before the held answer, that connection is
    // replaced at once and the new one subscribes, so the relay gives the request again (the
    // mock wire does not: the test posts it on the new connection), and it is taken there; the
    // held answer goes out on the new connection.
    let subscribes_on = |n: usize| {
        wire(n)
            .sent
            .lock()
            .unwrap()
            .iter()
            .any(|text| text.contains("\"irn_subscribe\""))
    };
    let (sixth, site) = ask(&mut worker, 9_008);
    let held = site.unwrap();
    worker.handle(Input::Command(WcCommand::Hold {
        request: held.reply.correlation.request_id.0,
        seq: 5,
    }));
    worker.handle(Input::Command(WcCommand::Lifetime(Lifetime::Away)));
    worker.handle(Input::Command(WcCommand::Lifetime(Lifetime::Front)));
    worker.tick();
    assert!(!closed(5), "nothing unacknowledged: the connection stays");
    assert_eq!(opened(), 6);
    worker.handle(Input::Command(WcCommand::Lifetime(Lifetime::Away)));
    let (_, taken) = ask(&mut worker, 9_009);
    assert!(taken.is_none() && !acked(&wire(5), 9_009));
    assert!(!closed(5), "kept for the held answer");
    worker.handle(Input::Command(WcCommand::Lifetime(Lifetime::Front)));
    assert!(closed(5), "replaced at once back in front");
    worker.tick();
    assert_eq!(opened(), 7, "a new connection at once");
    assert!(
        subscribes_on(6),
        "subscribed again: the relay gives the mailbox again"
    );
    let (redelivered, again) = ask(&mut worker, 9_009);
    let again = again.expect("the request is taken on the new connection");
    assert!(acked(&wire(6), 9_009));
    core.respond(&again.reply, Ok(Value::String("0xagain".to_owned())));
    pump(&mut worker);
    assert!(
        answers(&wire(6), &key).contains(&(redelivered, Ok(Value::String("0xagain".to_owned()))))
    );
    core.respond(&held.reply, Ok(Value::String("0xsixth".to_owned())));
    pump(&mut worker);
    assert!(answers(&wire(6), &key).contains(&(sixth, Ok(Value::String("0xsixth".to_owned())))));
    assert_eq!(sending().last(), Some(&(false, 5)));

    // 7. (2026-12-11 A7-2 review, spec/15 §18 121 (4)) Java's `back` before the screen-off
    // lock: the background keeps the connection `AWAY_GRACE_MS` while a request awaits its
    // answer, so the lock that comes right after still sends its 4100, then closes.
    let mut waiting_requests = Vec::new();
    for irn in [9_010, 9_011] {
        let (id, site) = ask(&mut worker, irn);
        waiting_requests.push((id, site.unwrap()));
    }
    worker.handle(Input::Command(WcCommand::Lifetime(Lifetime::Away)));
    assert!(!closed(6));
    clock.advance(AWAY_GRACE_MS / 2);
    worker.tick();
    for (_, site) in &waiting_requests {
        core.respond(&site.reply, Err(ProviderError::Unauthorized));
    }
    tx.send(Input::Command(WcCommand::Lifetime(Lifetime::Locked)))
        .unwrap();
    pump(&mut worker);
    for (id, _) in &waiting_requests {
        assert!(answers(&wire(6), &key).contains(&(*id, Err(4_100))));
    }
    assert!(closed(6), "closed after the lock's answers");

    // 8. (2026-12-11 A7-2 review, spec/15 §12.1, §18 121 (2)) A request the relay published
    // more than 300 s ago, with no `expiryTimestamp` of its own, is answered 8000 with no window;
    // one published 200 s ago gets a deadline at most 100 s from now.
    worker.handle(Input::Command(WcCommand::Lifetime(Lifetime::Front)));
    worker.tick();
    assert_eq!(opened(), 8);
    let mailbox = |worker: &mut Worker, irn: u64, id: u64, age_ms: u64| -> Option<SiteRequest> {
        let text = format!(
            r#"{{"id":{id},"jsonrpc":"2.0","method":"wc_sessionRequest","params":{{"request":{{"method":"personal_sign","params":["0x48656c6c6f","0x{}"]}},"chainId":"eip155:1"}}}}"#,
            yw_core::hex::encode(account.as_bytes())
        );
        let published = yw_platform::Clock::now_unix_ms(&*clock) - age_ms;
        wire(7)
            .inbox
            .lock()
            .unwrap()
            .push_back(subscription_with_id(
                irn,
                published,
                &topic,
                &Dapp::seal(&key, &text),
            ));
        pump(worker);
        recorder
            .dapp
            .lock()
            .unwrap()
            .drain(..)
            .find_map(|event| match event {
                DappEvent::Request(site) if site.origin == origin => Some(*site),
                _ => None,
            })
    };
    assert!(
        mailbox(&mut worker, 9_012, 7_001, 301_000).is_none(),
        "no window for a stale request"
    );
    assert!(answers(&wire(7), &key).contains(&(7_001, Err(8_000))));
    let site = mailbox(&mut worker, 9_013, 7_002, 200_000).unwrap();
    let now = yw_platform::Clock::now_ms(&*clock);
    assert!(
        site.deadline_ms <= now + 100_000 && site.deadline_ms > now + 98_000,
        "the deadline is the mailbox's bound, not the 10-minute default"
    );
    worker.handle(Input::Command(WcCommand::Shutdown));
}

/// A worker never told its lifetime (Windows) keeps spec/13 §4 and §8 (2026-12-11 A7-2): it is
/// connected while it has a topic, takes requests, never closes for a lock it does not hear of,
/// and holds nothing.
#[test]
fn a_worker_never_told_keeps_the_windows_rule() {
    use super::worker::{Input, WcCommand, WcEvent, Worker};
    use crate::browser::{BrowserCore, ChainEntry, VaultView, WalletView};

    let recorder = Arc::new(Recorder::default());
    let clock = Arc::new(LabClock(std::sync::atomic::AtomicU64::new(1_000)));
    let core = BrowserCore::new(
        "abcdefghijklmnopabcdefghijklmnop",
        Arc::clone(&recorder) as Arc<dyn crate::browser::DappSink>,
        Arc::clone(&clock) as Arc<dyn yw_platform::Clock>,
    );
    core.set_wallet(WalletView {
        vault: VaultView::Unlocked,
        chains: vec![ChainEntry {
            info: yw_core::evm::chain::builtin_chain(1).unwrap(),
            url: None,
        }],
        evm_chain_id: 1,
        ..WalletView::default()
    });
    let now_s = yw_platform::Clock::now_unix_ms(&*clock) / 1000;
    let key = [0x92_u8; 32];
    let origin = super::session_origin(&topic_of(&key)).unwrap();
    core.upsert_grant(
        yw_core::policy::ConnectedSite::new(
            origin,
            vec![yw_core::evm::address::Address::from_bytes([3; 20])],
            1,
            0,
        )
        .unwrap(),
    );
    let wires = Arc::new(Mutex::new(Vec::<Arc<MockWire>>::new()));
    let (mut worker, _tx, _rx) = Worker::new(
        Arc::clone(&core),
        Arc::new(WcRecorder(Arc::clone(&recorder))),
        Box::new(FreshWires(Arc::clone(&wires))),
        None,
        no_p256,
        "windows",
    );
    worker.refresh_chains();
    worker.handle(Input::Command(WcCommand::Configure(Some(
        yw_core::secret::Zeroizing::new("0123456789abcdef0123456789abcdef".to_owned()),
    ))));
    worker.handle(Input::Command(WcCommand::Load(Box::new(
        super::store::WcStore {
            client_seed: Some(yw_core::secret::Zeroizing::new([9; 32])),
            sessions: vec![test_session(&key, vec![1], now_s)],
        },
    ))));
    worker.tick();
    assert_eq!(wires.lock().unwrap().len(), 1);
    core.set_wallet(WalletView {
        vault: VaultView::Locked,
        ..WalletView::default()
    });
    clock.advance(super::worker::HOLD_MS * 2);
    worker.tick();
    let first = Arc::clone(&wires.lock().unwrap()[0]);
    assert!(
        !first.closed.load(std::sync::atomic::Ordering::Acquire),
        "locked, still connected (spec/13 §8)"
    );
    assert_eq!(wires.lock().unwrap().len(), 1);
    assert!(
        !recorder
            .wc
            .lock()
            .unwrap()
            .iter()
            .any(|event| matches!(event, WcEvent::Sending { .. }))
    );
}

#[test]
fn review2_dib_requires_complete_rows_and_declared_palette_entries() {
    let mut dib = vec![0; 48];
    dib[0] = 40;
    dib[4] = 1;
    dib[8] = 1;
    dib[12] = 1;
    dib[14] = 8;
    dib[32] = 1;
    assert!(dib_to_bgra(&dib).is_some());
    assert!(dib_to_bgra(&dib[..47]).is_none());
    dib[44] = 1;
    assert!(dib_to_bgra(&dib).is_none());
}

#[test]
fn dib_skips_true_color_palettes_and_rejects_missing_rows_before_reserve() {
    let mut dib = [0_u8; 48];
    dib[0] = 40;
    dib[4] = 1;
    dib[8] = 1;
    dib[12] = 1;
    dib[32] = 1;
    dib[44..47].copy_from_slice(&[1, 2, 3]);
    for bits in [24, 32] {
        dib[14] = bits;
        assert_eq!(dib_to_bgra(&dib).unwrap().2.as_slice(), [1, 2, 3, 255]);
        assert!(dib_to_bgra(&dib[..44]).is_none());
    }
    dib[32] = 0;
    dib[4..8].copy_from_slice(&8192_i32.to_le_bytes());
    dib[8..12].copy_from_slice(&8192_i32.to_le_bytes());
    assert!(
        super::qr_decode::dib_with_buffer(&dib[..40], |_| unreachable!("no output allocation"))
            .is_none()
    );
}
