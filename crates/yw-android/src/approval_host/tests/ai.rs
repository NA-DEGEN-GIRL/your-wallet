//! The AI explanation's panel on the Android approval window (2026-12-12 A7-5, spec/06 D21, §6,
//! spec/15 §8.5, §18 125): the behaviour half of the Android twin of yw-app's
//! `ai_never_touches_the_gate` (the source half is `source_checks`'
//! `the_android_ai_panel_never_touches_the_gate`). A site's `personal_sign` with an explanation
//! worker on a scripted in-process transport (no socket): whatever the panel shows — waiting,
//! failed with `다시 요청`, an answer — the approve button stays where it was, the critical
//! regions are the same, the arm a seen window reached is kept, a tap on the panel or its retry
//! never approves, and the approval itself still needs its own touch. Since the A7-5 review
//! (2026-12-12) also a High-risk request: its answer is held back until the acknowledgement
//! checkbox, and a failure after the window armed keeps the arm.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

use yw_core::evm::address::parse_address;
use yw_core::evm::chain::SEPOLIA;
use yw_core::policy::{BrowserOrigin, ConnectedSite, Method};
use yw_engine::approval::QueueSource;
use yw_engine::browser::envelope::{Correlation, Id16, Id32};
use yw_engine::browser::read::ReadContext;
use yw_engine::browser::{BrowserCore, DappSink, Reply, SiteKind, SiteRequest};
use yw_engine::events::{EventQueue, UiEvent};
use yw_engine::explain::config::{ModelName, parse_endpoint};
use yw_engine::explain::request::{HttpResponse, LlmTransport, TransportError};
use yw_engine::explain::{ExplainService, LlmConfig, ResponseFormatMode};
use yw_engine::wallet::app_browser::{BrowserUi, GrantWrite, SiteRows};
use yw_engine::wallet::app_evm::QueuedItem;
use yw_platform::http::{EndpointUrl, HttpError};

use super::{ACCOUNT_A, Hit, Lab, drawn_models, see_and_wait, texts};

/// The mock chain's answer (`scripts/mock-chain.mjs` `llmAnswer`).
const ANSWER: &[u8] = br#"{"id":"mock","object":"chat.completion","created":1700000000,"model":"mock-model","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{\"summary\":\"Mock explanation.\",\"actions\":[],\"unknowns\":[]}","refusal":null}}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#;

/// Each request waits for the test's reply.
struct Scripted(Receiver<Result<HttpResponse, TransportError>>);

impl LlmTransport for Scripted {
    fn post(
        &self,
        _url: &EndpointUrl,
        _headers: &[(&str, &str)],
        _body: &[u8],
        _max_response: usize,
    ) -> Result<HttpResponse, TransportError> {
        self.0
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or(Err(HttpError::Timeout))
    }
}

fn ok() -> HttpResponse {
    HttpResponse {
        status: 200,
        content_type: Some("application/json".to_owned()),
        body: ANSWER.to_vec(),
    }
}

/// The explanation worker on [`Scripted`], its results on the wallet's event queue (drained by
/// the host on Java's `events`): the sender of its replies.
fn with_llm(lab: &mut Lab) -> Sender<Result<HttpResponse, TransportError>> {
    let (tx, rx) = channel();
    let events = Arc::new(EventQueue::new(Box::new(|| {})));
    let sink_events = Arc::clone(&events);
    let config = LlmConfig::new(
        parse_endpoint("https://llm.example.test/v1/chat/completions").unwrap(),
        ModelName::parse("mock-model").unwrap(),
        None,
        ResponseFormatMode::JsonSchema,
        0,
    );
    let service = ExplainService::start_with(
        config,
        Box::new(Scripted(rx)),
        Box::new(move |done| {
            let _ = sink_events.push(UiEvent::Llm(Box::new(done)));
        }),
    )
    .unwrap();
    let wallet = lab.host.wallet_mut();
    wallet.events = Some(events);
    wallet.llm = Some(service);
    tx
}

/// Queues a site's `personal_sign` of `message` for account A (ready without a worker; as
/// yw-engine's `tests/approval_confirm.rs`).
fn ask_site(lab: &mut Lab, message: &[u8]) -> Vec<String> {
    let account = parse_address(ACCOUNT_A).unwrap();
    let origin = BrowserOrigin::parse("https://app.example").unwrap();
    let wallet = lab.host.wallet_mut();
    let mut meta = yw_engine::meta::Meta::new_in(yw_core::lang::Lang::Ko);
    meta.evm_accounts = vec![yw_engine::meta::Account {
        index: 0,
        label: "계정 1".to_owned(),
        address: account.to_lower_hex(),
        hidden: false,
    }];
    wallet.meta = Some(meta);
    let events = Arc::new(EventQueue::new(Box::new(|| {})));
    let core = BrowserCore::new(
        "abcdefghijklmnopabcdefghijklmnop",
        events as Arc<dyn DappSink>,
        Arc::clone(&wallet.clock),
    );
    core.upsert_grant(ConnectedSite::new(origin.clone(), vec![account], SEPOLIA, 0).unwrap());
    wallet.browser = Some(BrowserUi {
        core,
        reads: Arc::new(ReadContext::new(None)),
        connections: 0,
        waiters: HashMap::new(),
        broadcasts: HashMap::new(),
        sol_broadcasts: HashMap::new(),
        dapp_unlock: false,
        unlocked: true,
        locking: false,
        grant_write: GrantWrite::default(),
        site_rows: SiteRows::default(),
    });
    let request = SiteRequest {
        reply: Reply {
            conn: 1,
            correlation: Correlation {
                session_id: Id32([1; 32]),
                sequence: 1,
                activation_nonce: Id32([2; 32]),
                request_id: Id16([3; 16]),
            },
        },
        origin,
        chain_id: SEPOLIA,
        deadline_ms: u64::MAX,
        method: Method::PersonalSign,
        kind: SiteKind::PersonalSign {
            account,
            message: message.to_vec(),
        },
        compat_mode: None,
    };
    let source = QueueSource::Site {
        origin: request.origin.as_str().to_owned(),
        deadline_ms: u64::MAX,
    };
    wallet
        .evm
        .queue
        .enqueue(source, QueuedItem::Site(Box::new(request)))
        .unwrap();
    wallet.show_next_approval();
    lab.host.drain();
    texts(&lab.host.take_frames())
}

/// The open window of the site's request, ready, drawn and in front (as `Lab::opened`).
fn opened_site(lab: &mut Lab) {
    opened_site_with(lab, b"hi");
}

/// As [`opened_site`], signing `message`.
fn opened_site_with(lab: &mut Lab, message: &[u8]) {
    let asked = ask_site(lab, message);
    let shown = lab.shown().unwrap();
    assert!(
        asked.contains(&format!(r#"{{"t":"a_open","shown":{}}}"#, shown.0)),
        "{asked:?}"
    );
    lab.later(100);
    let ready = lab.ready_input(shown, 20_000);
    let frames = lab.send(&ready);
    let _ = lab.answer(frames);
    let win = lab.win;
    lab.later(5);
    let frames = lab.send(&format!(r#"{{"t":"a_present","win":{win},"e":"on"}}"#));
    let _ = lab.answer(frames);
    lab.later(10);
    let _ = lab.send(&format!(r#"{{"t":"a_life","win":{win},"e":"resume"}}"#));
    lab.later(1);
    let _ = lab.send(&format!(r#"{{"t":"a_life","win":{win},"e":"focus"}}"#));
}

/// Java's `events` until the panel shows `want` (the worker answers on its own thread); the
/// frames of every round.
fn drain_until(lab: &mut Lab, want: impl Fn(&Lab, &[String]) -> bool) -> Vec<String> {
    let mut all = Vec::new();
    for _ in 0..200 {
        lab.later(1);
        let frames = lab.send(r#"{"t":"events"}"#);
        let frames = lab.answer(frames);
        all.extend(frames.iter().cloned());
        if want(lab, &frames) {
            return all;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    unreachable!("the explanation's result never reached the window");
}

/// The shown flow's AI panel state, as the window draws it.
fn panel_state(lab: &Lab) -> Option<String> {
    let flow = lab.host.wallet().evm.approval.as_ref()?;
    let ai = flow.paint().ai?;
    Some(format!("{:?}", ai.panel.state()))
}

/// The approve button's rectangle in the window (the bar does not scroll) and the critical
/// regions of the drawn map.
fn fixed(lab: &Lab) -> (yw_engine::approval::flow::ShownId, String, String) {
    let map = lab.map();
    let approve = map
        .zones
        .iter()
        .find(|zone| zone.hit == Hit::Approve)
        .map(|zone| format!("{:?} {:?}", zone.frame, zone.rect))
        .unwrap();
    (lab.shown().unwrap(), approve, format!("{:?}", map.regions))
}

#[test]
fn the_ai_panel_never_arms_moves_the_approve_button_or_counts_as_seen() {
    let mut lab = Lab::new();
    let replies = with_llm(&mut lab);
    opened_site(&mut lab);
    let jobs = lab.key_jobs();
    assert!(lab.zone(Hit::AiBody).is_some(), "the panel is drawn");
    let requesting = fixed(&lab);
    // A failure: `다시 요청` comes into the bar above the buttons; the button stays put.
    replies.send(Err(HttpError::Os(1))).unwrap();
    drain_until(&mut lab, |lab, _| lab.zone(Hit::AiRetry).is_some());
    assert_eq!(
        fixed(&lab),
        requesting,
        "a failed explanation moves nothing"
    );
    assert_eq!(lab.host.approval().armed_since(), None, "nothing seen yet");
    // A tap on the panel and on its retry: no approval, no key job, the window stays.
    let _ = lab.tap(Hit::AiBody);
    let _ = lab.tap(Hit::AiRetry);
    assert!(lab.shown().is_some() && lab.key_jobs() == jobs);
    // Seen and past the second: armed. The retried request's answer then comes: the arm, the
    // button and the regions stay.
    see_and_wait(&mut lab);
    let armed = lab.host.approval().armed_since().expect("armed");
    let before = fixed(&lab);
    replies.send(Ok(ok())).unwrap();
    drain_until(&mut lab, |_, frames| {
        frames
            .iter()
            .any(|frame| frame.contains("a_model") && frame.contains("Mock explanation."))
    });
    assert_eq!(fixed(&lab), before, "an explanation moves nothing");
    assert_eq!(
        fixed(&lab).1,
        requesting.1,
        "the button where it was drawn first"
    );
    assert_eq!(
        lab.host.approval().armed_since(),
        Some(armed),
        "the explanation neither arms nor disarms"
    );
    assert_eq!(lab.key_jobs(), jobs, "nothing signed by the explanation");
    // The approval still needs its own touch, and it works.
    let point = lab.zone(Hit::Approve).unwrap();
    lab.later(1_100);
    for _ in 0..2 {
        let _ = lab.tick();
    }
    let down = lab.now;
    let _ = lab.touch_at(0, point, down, 0);
    lab.later(40);
    let _ = lab.touch_at(1, point, down, 0);
    assert_eq!(lab.shown(), None, "approved by its own touch");
    assert_eq!(lab.key_jobs(), jobs + 1);
    if let Some(service) = lab.host.wallet_mut().llm.take() {
        service.stop(1_000);
    }
}

/// 2026-12-12 A7-5 review (spec/06 §3.2, spec/15 §18 125 (4)): a High-risk request (P01, a
/// message that is not UTF-8): an answer that comes before the acknowledgement checkbox is held
/// back (the panel shows the held sentence, never the answer), and the checkbox's tap shows it;
/// the approve button stays where it was drawn through both. A failure that comes after the
/// window armed keeps the arm and the button.
#[test]
fn a_high_risk_panel_waits_for_the_ack_and_a_late_failure_keeps_the_arm() {
    const ANSWER_TEXT: &str = "Mock explanation.";
    let held = yw_engine::explain::panel::HELD_TEXT.get(yw_core::lang::Lang::Ko);
    let held_head: String = held.chars().take(12).collect();
    let mut lab = Lab::new();
    let replies = with_llm(&mut lab);
    opened_site_with(&mut lab, &[0xff, 0xfe, 0x00, 0x80]);
    assert!(lab.map().high, "P01 is High risk");
    assert!(lab.zone(Hit::AiBody).is_some(), "the panel is drawn");
    assert!(lab.zone(Hit::Ack).is_some(), "the checkbox is drawn");
    let requesting = fixed(&lab);
    let jobs = lab.key_jobs();
    // The answer comes before the checkbox: held back.
    replies.send(Ok(ok())).unwrap();
    let frames = drain_until(&mut lab, |lab, _| {
        panel_state(lab).is_some_and(|state| state.starts_with("Shown"))
    });
    let mut frames = frames;
    for _ in 0..3 {
        frames.extend(lab.tick());
    }
    assert!(
        !frames.iter().any(|frame| frame.contains(ANSWER_TEXT)),
        "the answer is held back before the checkbox: {frames:?}"
    );
    assert_eq!(fixed(&lab), requesting, "the held answer moves nothing");
    // The checkbox's tap: the answer is drawn, the button stays.
    let mut frames = lab.tap(Hit::Ack);
    for _ in 0..3 {
        frames.extend(lab.tick());
    }
    let models = drawn_models(&frames);
    assert!(
        models.iter().any(|frame| frame.contains(ANSWER_TEXT)),
        "the checkbox shows the answer: {models:?}"
    );
    assert!(
        !models
            .last()
            .is_some_and(|frame| frame.contains(&held_head)),
        "no held sentence after the checkbox"
    );
    assert_eq!(
        fixed(&lab).1,
        requesting.1,
        "the button where it was drawn first"
    );
    assert_eq!(
        lab.key_jobs(),
        jobs,
        "nothing signed by the explanation or the checkbox"
    );
    if let Some(service) = lab.host.wallet_mut().llm.take() {
        service.stop(1_000);
    }

    // A failure after the window armed: the arm and the button stay, `다시 요청` comes.
    let mut lab = Lab::new();
    let replies = with_llm(&mut lab);
    opened_site_with(&mut lab, &[0xff, 0xfe, 0x00, 0x80]);
    see_and_wait(&mut lab);
    let armed = lab.host.approval().armed_since().expect("armed");
    let before = fixed(&lab);
    replies.send(Err(HttpError::Timeout)).unwrap();
    let _ = drain_until(&mut lab, |lab, _| lab.zone(Hit::AiRetry).is_some());
    assert_eq!(fixed(&lab), before, "a late failure moves nothing");
    assert_eq!(
        lab.host.approval().armed_since(),
        Some(armed),
        "a late failure neither arms nor disarms"
    );
    if let Some(service) = lab.host.wallet_mut().llm.take() {
        service.stop(1_000);
    }
}
