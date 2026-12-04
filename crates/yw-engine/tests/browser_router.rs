//! spec/15 §7.6 (2026-12-05 A4-3): the Android document router `browser::router`.
//!
//! - The shared scenarios of `extension/native-host/v1-router.golden.json` (spec/05 §10.3), which
//!   `extension/tests/router-golden.test.mjs` runs against the extension's `BackgroundRouter`:
//!   constants, error codes and texts, and every spec/05 §2.8 step as the same token lists. The
//!   JS run checks the full order; this run checks the page tokens and the dispatcher tokens each
//!   in order (the two go to different places here).
//! - Envelope shapes against `v1-request.golden.json` and `v1-cancel.golden.json`.
//! - The router over the real dispatcher ([`CoreLink`]): answers, approvals and their
//!   cancellation by page cancel, deadline and navigation, origins only from `connect`, the
//!   localhost toggle, events, generations, bounds.
//! - (2026-12-05 A4-3 review) Reconnects of the same document: its token bucket carries on, its
//!   waiting requests are cancelled.

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use common::FakeClock;
use common::browser::{GOLDEN_ID, Sink, wallet};
use yw_core::policy::{BrowserOrigin, ProviderError};
use yw_engine::browser::envelope::{BrowserEvent, Correlation, Id16, Id32};
use yw_engine::browser::router::{
    CoreLink, DEFAULT_DISCONNECT_REASON, DocKey, DocumentRouter, INTERACTIVE_DEADLINE_MS,
    MAX_ACTIVE_DOCUMENTS, MAX_GLOBAL_PENDING, MAX_INBOX, MAX_PENDING_PER_DOCUMENT,
    MAX_TRACKED_TABS, NativeLink, PageOut, RATE_BURST, RATE_PER_SECOND, READ_DEADLINE_MS,
    RouterConfig, RouterInbox,
};
use yw_engine::browser::{BrowserCore, DappEvent, DappSink, Outbound, Outlet, VaultView};
use yw_engine::settings::Settings;
use yw_engine::text::{json_object, json_str};
use yw_json::{Limits, Number, Object, Value};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const GOLDEN: &[u8] = include_bytes!("../../../extension/native-host/v1-router.golden.json");
const REQUEST_GOLDEN: &[u8] =
    include_bytes!("../../../extension/native-host/v1-request.golden.json");
const CANCEL_GOLDEN: &[u8] = include_bytes!("../../../extension/native-host/v1-cancel.golden.json");
const BASE_TIME: u64 = 1_700_000_000_000;
const SITE: &str = "https://dapp.example";

fn origin(text: &str) -> TestResult<BrowserOrigin> {
    BrowserOrigin::parse(text).ok_or_else(|| "origin".into())
}

fn golden() -> TestResult<Value> {
    Ok(yw_json::parse(GOLDEN, &Limits::RESPONSE)?)
}

fn object(value: &Value) -> TestResult<&Object> {
    value.as_object().ok_or_else(|| "object".into())
}

fn field<'v>(value: &'v Value, key: &str) -> TestResult<&'v Value> {
    object(value)?
        .get(key)
        .ok_or_else(|| format!("missing {key}").into())
}

fn text<'v>(value: &'v Value, key: &str) -> TestResult<&'v str> {
    field(value, key)?
        .as_str()
        .ok_or_else(|| format!("{key} is not a string").into())
}

fn number(value: &Value, key: &str) -> TestResult<u64> {
    field(value, key)?
        .as_number()
        .and_then(Number::as_u64)
        .ok_or_else(|| format!("{key} is not a number").into())
}

fn id_hex(n: u64) -> String {
    format!("{n:032x}")
}

fn id_number(hex: &str) -> TestResult<u64> {
    Ok(u64::from_str_radix(hex, 16)?)
}

/// The test identifier source: 1, 2, 3, … as 32-byte big-endian values.
fn counting_ids() -> yw_engine::browser::router::IdSource {
    let mut next = 0_u64;
    Box::new(move || {
        next += 1;
        let mut bytes = [0_u8; 32];
        bytes[24..].copy_from_slice(&next.to_be_bytes());
        Some(bytes)
    })
}

/// A dispatcher stand-in: records every frame and logs it as a token.
#[derive(Clone, Default)]
struct FakeLink {
    frames: Arc<Mutex<Vec<Value>>>,
    tokens: Arc<Mutex<Vec<String>>>,
    down: Arc<AtomicBool>,
}

impl NativeLink for FakeLink {
    fn send(&self, frame: &[u8]) {
        let Ok(value) = yw_json::parse(frame, &Limits::REQUEST) else {
            return;
        };
        let token = (|| -> TestResult<String> {
            let id = id_number(text(&value, "requestId")?)?;
            Ok(if text(&value, "kind")? == "request" {
                let compat = field(&value, "context")
                    .ok()
                    .and_then(|context| context.as_object())
                    .and_then(|context| context.get("compatMode"))
                    .and_then(Value::as_str)
                    .map(|mode| format!(":{mode}"))
                    .unwrap_or_default();
                format!("native:request:{id}:{}{compat}", text(&value, "route")?)
            } else {
                format!("native:cancel:{id}:{}", text(&value, "reason")?)
            })
        })()
        .unwrap_or_else(|_| "native:?".to_owned());
        if let Ok(mut tokens) = self.tokens.lock() {
            tokens.push(token);
        }
        if let Ok(mut frames) = self.frames.lock() {
            frames.push(value);
        }
    }

    fn available(&self) -> bool {
        !self.down.load(Ordering::SeqCst)
    }
}

impl FakeLink {
    fn take_tokens(&self) -> Vec<String> {
        self.tokens
            .lock()
            .map(|mut tokens| std::mem::take(&mut *tokens))
            .unwrap_or_default()
    }

    fn frames(&self) -> Vec<Value> {
        self.frames
            .lock()
            .map(|frames| frames.clone())
            .unwrap_or_default()
    }

    /// The last request frame with request id `id`.
    fn request(&self, id: u64) -> TestResult<Value> {
        let wanted = id_hex(id);
        self.frames()
            .into_iter()
            .rev()
            .find(|frame| {
                text(frame, "kind").ok() == Some("request")
                    && text(frame, "requestId").ok() == Some(wanted.as_str())
            })
            .ok_or_else(|| format!("no request {id}").into())
    }
}

/// One router over a [`FakeLink`] with a manual clock.
struct Bench {
    router: DocumentRouter<FakeLink>,
    link: FakeLink,
    inbox: RouterInbox,
    clock: Arc<FakeClock>,
    nonces: HashMap<u64, String>,
    next_id: u64,
    origin: BrowserOrigin,
}

fn doc_key(doc: u64) -> DocKey {
    DocKey {
        tab: doc,
        generation: 1,
    }
}

impl Bench {
    fn new() -> TestResult<Self> {
        let link = FakeLink::default();
        let inbox = RouterInbox::new(Arc::new(|| {}));
        let clock = Arc::new(FakeClock::at(BASE_TIME));
        let router = DocumentRouter::new(
            link.clone(),
            inbox.clone(),
            RouterConfig {
                extension_id: GOLDEN_ID.to_owned(),
                clock: Arc::clone(&clock) as Arc<dyn yw_engine::flow::evm::Clock>,
                ids: counting_ids(),
            },
        )
        .ok_or("router")?;
        Ok(Self {
            router,
            link,
            inbox,
            clock,
            nonces: HashMap::new(),
            next_id: 1,
            origin: origin(SITE)?,
        })
    }

    /// The page tokens of everything the router produced since the last call.
    fn page_tokens(&mut self) -> TestResult<Vec<String>> {
        let mut tokens = Vec::new();
        for out in self.router.take_out() {
            match out {
                PageOut::Closed { doc } => tokens.push(format!("closed:{}", doc.tab)),
                PageOut::Message { doc, json } => {
                    let value = yw_json::parse(&json, &Limits::RESPONSE)?;
                    let tab = doc.tab;
                    tokens.push(match text(&value, "kind")? {
                        "activated" => {
                            self.nonces
                                .insert(tab, text(&value, "activationNonce")?.to_owned());
                            format!("activated:{tab}")
                        }
                        "response" => {
                            let id = id_number(text(&value, "id")?)?;
                            match object(&value)?.get("error") {
                                None => format!("result:{tab}:{id}"),
                                Some(error) => format!("error:{tab}:{id}:{}", error_key(error)?),
                            }
                        }
                        "event" => format!("event:{tab}:{}", text(&value, "event")?),
                        other => format!("?{other}"),
                    });
                }
            }
        }
        Ok(tokens)
    }

    fn nonce(&self, doc: u64) -> String {
        self.nonces.get(&doc).cloned().unwrap_or_default()
    }

    fn send(&mut self, doc: u64, message: &Value) {
        let origin = self.origin.clone();
        self.router
            .receive(doc_key(doc), &origin, &yw_json::to_vec(message));
    }

    fn respond(&mut self, id: u64, stale: bool) -> TestResult {
        let frame = self.link.request(id)?;
        let sequence = number(&frame, "sequence")? + if stale { 1000 } else { 0 };
        let correlation = Correlation {
            session_id: Id32::parse(text(&frame, "sessionId")?).ok_or("session")?,
            sequence,
            activation_nonce: Id32::parse(text(&frame, "activationNonce")?).ok_or("nonce")?,
            request_id: Id16::parse(text(&frame, "requestId")?).ok_or("id")?,
        };
        self.inbox.send(Outbound::Response {
            correlation,
            body: Ok(json_str("0x1")),
        });
        self.router.pump();
        Ok(())
    }

    fn session(&self) -> TestResult<Id32> {
        let first = self.link.frames().into_iter().next().ok_or("no frame")?;
        Id32::parse(text(&first, "sessionId")?).ok_or_else(|| "session".into())
    }
}

fn error_key(error: &Value) -> TestResult<String> {
    let golden = golden()?;
    let code = field(error, "code")?
        .as_number()
        .and_then(Number::as_i64)
        .ok_or("code")?;
    let message = text(error, "message")?;
    for (key, value) in object(field(&golden, "errors")?)?.iter() {
        let golden_code = field(value, "code")?
            .as_number()
            .and_then(Number::as_i64)
            .ok_or("code")?;
        if golden_code == code && text(value, "message")? == message {
            return Ok(key.to_owned());
        }
    }
    Ok(format!("?{code}/{message}"))
}

fn substitute(value: &Value, nonce: &str) -> Value {
    match value {
        Value::String(text) if text == "$nonce" => json_str(nonce),
        Value::String(text) if text == "$other" => json_str(&"f".repeat(64)),
        Value::Array(items) => {
            Value::Array(items.iter().map(|item| substitute(item, nonce)).collect())
        }
        Value::Object(members) => Object::from_pairs(
            members
                .iter()
                .map(|(key, item)| (key.to_owned(), substitute(item, nonce)))
                .collect(),
        )
        .map_or(Value::Null, Value::Object),
        other => other.clone(),
    }
}

fn request_params(step: &Value) -> TestResult<Value> {
    if let Ok(fill) = field(step, "fill") {
        let n = usize::try_from(number(fill, "n")?)?;
        return Ok(match text(fill, "kind")? {
            "string" => Value::Array(vec![json_str(&"a".repeat(n))]),
            _ => Value::Array(vec![Value::Number(Number::from_u64(0)); n]),
        });
    }
    Ok(field(step, "params")
        .cloned()
        .unwrap_or_else(|_| Value::Array(Vec::new())))
}

/// One action's tokens: (doc, id, page tokens, dispatcher tokens).
type Run = (u64, u64, Vec<String>, Vec<String>);

#[expect(clippy::too_many_lines, reason = "one arm per golden operation")]
fn run_step(bench: &mut Bench, step: &Value) -> TestResult<Vec<Run>> {
    let op = text(step, "op")?;
    let docs: Vec<u64> = match field(step, "docs") {
        Ok(range) => {
            let items = range.as_array().ok_or("docs")?;
            let from = items
                .first()
                .and_then(Value::as_number)
                .and_then(Number::as_u64)
                .ok_or("from")?;
            let to = items
                .get(1)
                .and_then(Value::as_number)
                .and_then(Number::as_u64)
                .ok_or("to")?;
            (from..=to).collect()
        }
        Err(_) => vec![number(step, "doc").unwrap_or(0)],
    };
    let mut runs = Vec::new();
    let mut finish = |bench: &mut Bench, doc: u64, id: u64| -> TestResult {
        let page = bench.page_tokens()?;
        runs.push((doc, id, page, bench.link.take_tokens()));
        Ok(())
    };
    match op {
        "connect" => {
            for doc in docs {
                let origin = bench.origin.clone();
                bench.router.connect(doc_key(doc), origin);
                finish(bench, doc, 0)?;
            }
        }
        "request" => {
            let repeat = number(step, "repeat").unwrap_or(1);
            for doc in docs {
                for _ in 0..repeat {
                    let id = if let Ok(id) = number(step, "id") {
                        id
                    } else {
                        bench.next_id += 1;
                        bench.next_id - 1
                    };
                    let mut pairs = vec![
                        ("namespace", json_str("your-wallet")),
                        ("version", Value::Number(Number::from_u64(1))),
                        ("kind", json_str("request")),
                        ("activationNonce", json_str(&bench.nonce(doc))),
                        ("id", json_str(&id_hex(id))),
                        ("method", json_str(text(step, "method")?)),
                        ("params", request_params(step)?),
                    ];
                    if let Ok(mode) = text(step, "compatMode") {
                        pairs.push(("compatMode", json_str(mode)));
                    }
                    bench.send(doc, &json_object(pairs));
                    let respond =
                        field(step, "respond").ok().and_then(Value::as_bool) == Some(true);
                    let sent = bench.link.tokens.lock().is_ok_and(|tokens| {
                        tokens
                            .last()
                            .is_some_and(|t| t.starts_with("native:request:"))
                    });
                    if respond && sent {
                        bench.respond(id, false)?;
                    }
                    finish(bench, doc, id)?;
                }
            }
        }
        "cancel" => {
            let doc = number(step, "doc")?;
            let message = json_object(vec![
                ("namespace", json_str("your-wallet")),
                ("version", Value::Number(Number::from_u64(1))),
                ("kind", json_str("cancel")),
                ("activationNonce", json_str(&bench.nonce(doc))),
                ("id", json_str(&id_hex(number(step, "id")?))),
                ("reason", json_str("page-cancel")),
            ]);
            bench.send(doc, &message);
            finish(bench, doc, number(step, "id")?)?;
        }
        "disconnect" => {
            let doc = number(step, "doc")?;
            let message = json_object(vec![
                ("namespace", json_str("your-wallet")),
                ("version", Value::Number(Number::from_u64(1))),
                ("kind", json_str("disconnect")),
                ("activationNonce", json_str(&bench.nonce(doc))),
                ("reason", json_str(text(step, "reason")?)),
            ]);
            bench.send(doc, &message);
            finish(bench, doc, 0)?;
        }
        "portClose" => {
            let doc = number(step, "doc")?;
            bench
                .router
                .disconnect(doc_key(doc), DEFAULT_DISCONNECT_REASON);
            finish(bench, doc, 0)?;
        }
        "advance" => {
            bench.clock.advance(number(step, "ms")?);
            bench.router.expire_due();
            finish(bench, 0, 0)?;
        }
        "respond" => {
            let stale = field(step, "stale").ok().and_then(Value::as_bool) == Some(true);
            bench.respond(number(step, "id")?, stale)?;
            finish(bench, 0, number(step, "id")?)?;
        }
        "event" => {
            let doc = number(step, "doc")?;
            let event = match text(step, "event")? {
                "chainChanged" => {
                    let hex = text(step, "payload")?.trim_start_matches("0x");
                    BrowserEvent::ChainChanged(u64::from_str_radix(hex, 16)?)
                }
                _ => BrowserEvent::AccountsChanged(Vec::new()),
            };
            bench.inbox.send(Outbound::Event {
                session_id: bench.session()?,
                activation_nonce: Id32::parse(&bench.nonce(doc)).ok_or("nonce")?,
                event,
            });
            bench.router.pump();
            finish(bench, doc, 0)?;
        }
        "raw" => {
            let doc = number(step, "doc")?;
            let message = substitute(field(step, "message")?, &bench.nonce(doc));
            bench.send(doc, &message);
            finish(bench, doc, 0)?;
        }
        "nativeDown" => {
            bench.link.down.store(true, Ordering::SeqCst);
            finish(bench, 0, 0)?;
        }
        "shutdown" => {
            bench.router.shutdown();
            finish(bench, 0, 0)?;
        }
        other => return Err(format!("unknown op {other}").into()),
    }
    Ok(runs)
}

#[test]
fn constants_and_errors_equal_the_golden() -> TestResult {
    let golden = golden()?;
    let constants = field(&golden, "constants")?;
    let ours: [(&str, u64); 7] = [
        ("READ_DEADLINE_MS", READ_DEADLINE_MS),
        ("INTERACTIVE_DEADLINE_MS", INTERACTIVE_DEADLINE_MS),
        ("MAX_ACTIVE_DOCUMENTS", u64::try_from(MAX_ACTIVE_DOCUMENTS)?),
        ("MAX_GLOBAL_PENDING", u64::try_from(MAX_GLOBAL_PENDING)?),
        (
            "MAX_PENDING_PER_DOCUMENT",
            u64::try_from(MAX_PENDING_PER_DOCUMENT)?,
        ),
        ("RATE_PER_SECOND", RATE_PER_SECOND),
        ("RATE_BURST", RATE_BURST),
    ];
    assert_eq!(object(constants)?.len(), ours.len());
    for (name, value) in ours {
        assert_eq!(number(constants, name)?, value, "{name}");
    }
    let errors = field(&golden, "errors")?;
    let ours = [
        ("UNSUPPORTED_METHOD", ProviderError::UnsupportedMethod),
        ("UNAVAILABLE", ProviderError::Unavailable),
        ("CONNECTION_CLOSED", ProviderError::ConnectionClosed),
        ("RATE_LIMITED", ProviderError::RateLimited),
        ("TOO_MANY_PENDING", ProviderError::TooManyPending),
        ("REQUEST_TOO_LARGE", ProviderError::RequestTooLarge),
        ("INTERNAL", ProviderError::Internal),
        ("TIMED_OUT", ProviderError::TimedOut),
        ("RESPONSE_TOO_LARGE", ProviderError::ResponseTooLarge),
    ];
    assert_eq!(object(errors)?.len(), ours.len());
    for (key, error) in ours {
        let golden = field(errors, key)?;
        let code = field(golden, "code")?.as_number().and_then(Number::as_i64);
        assert_eq!(code, Some(error.code()), "{key}");
        assert_eq!(text(golden, "message")?, error.message(), "{key}");
    }
    Ok(())
}

fn expand(template: &[String], doc: u64, id: u64) -> Vec<String> {
    template
        .iter()
        .map(|token| {
            token
                .replace("{doc}", &doc.to_string())
                .replace("{id}", &id.to_string())
        })
        .collect()
}

#[test]
fn golden_scenarios_run_as_in_the_extension() -> TestResult {
    let golden = golden()?;
    let scenarios = field(&golden, "scenarios")?.as_array().ok_or("scenarios")?;
    assert!(scenarios.len() >= 10);
    for scenario in scenarios {
        let name = text(scenario, "name")?;
        let mut bench = Bench::new()?;
        let steps = field(scenario, "steps")?.as_array().ok_or("steps")?;
        for (index, step) in steps.iter().enumerate() {
            let template: Vec<String> = field(step, "expect")
                .ok()
                .and_then(Value::as_array)
                .unwrap_or_default()
                .iter()
                .filter_map(|token| token.as_str().map(str::to_owned))
                .collect();
            for (doc, id, page, native) in run_step(&mut bench, step)? {
                let expected = expand(&template, doc, id);
                let (want_native, want_page): (Vec<String>, Vec<String>) = expected
                    .into_iter()
                    .partition(|token| token.starts_with("native:"));
                assert_eq!(page, want_page, "{name}: step {index} page");
                assert_eq!(native, want_native, "{name}: step {index} dispatcher");
            }
        }
    }
    Ok(())
}

fn keys(value: &Value) -> TestResult<Vec<String>> {
    Ok(object(value)?.keys().map(str::to_owned).collect())
}

#[test]
fn envelopes_have_the_golden_shapes() -> TestResult {
    let mut bench = Bench::new()?;
    let doc = DocKey {
        tab: 17,
        generation: 3,
    };
    assert!(bench.router.connect(doc, bench.origin.clone()));
    let nonce = bench.router.activation_of(doc).ok_or("nonce")?.hex();
    let request = json_object(vec![
        ("namespace", json_str("your-wallet")),
        ("version", Value::Number(Number::from_u64(1))),
        ("kind", json_str("request")),
        ("activationNonce", json_str(&nonce)),
        ("id", json_str(&id_hex(0x0101))),
        ("method", json_str("eth_chainId")),
        ("params", Value::Array(Vec::new())),
    ]);
    let origin = bench.origin.clone();
    bench
        .router
        .receive(doc, &origin, &yw_json::to_vec(&request));
    let frames = bench.link.frames();
    let sent = frames.first().ok_or("no request")?;
    let golden = yw_json::parse(REQUEST_GOLDEN, &Limits::REQUEST)?;
    assert_eq!(keys(sent)?, keys(&golden)?);
    assert_eq!(
        keys(field(sent, "context")?)?,
        keys(field(&golden, "context")?)?
    );
    for key in ["namespace", "role", "kind", "method", "route"] {
        assert_eq!(text(sent, key)?, text(&golden, key)?, "{key}");
    }
    assert_eq!(number(sent, "version")?, 1);
    assert_eq!(number(sent, "sequence")?, 1);
    assert_eq!(text(sent, "activationNonce")?, nonce);
    assert_eq!(
        number(sent, "deadlineUnixMs")?,
        BASE_TIME + INTERACTIVE_DEADLINE_MS
    );
    let context = field(sent, "context")?;
    assert_eq!(text(context, "browserFamily")?, "chrome");
    assert_eq!(text(context, "extensionId")?, GOLDEN_ID);
    assert_eq!(number(context, "tabId")?, 17);
    assert_eq!(number(context, "frameId")?, 0);
    assert_eq!(text(context, "documentId")?, "17:3");
    assert_eq!(text(context, "topOrigin")?, SITE);
    assert_eq!(text(context, "frameOrigin")?, SITE);
    assert_eq!(text(context, "documentLifecycle")?, "active");
    assert_ne!(text(context, "channelNonce")?, nonce);
    assert_ne!(text(sent, "sessionId")?, nonce);
    // The dispatcher parses it as Chrome's (spec/05 §6.2).
    assert!(
        yw_engine::browser::envelope::parse_inbound(&yw_json::to_vec(sent), GOLDEN_ID, false)
            .is_ok()
    );
    // The page cancels it: the v1-cancel shape.
    let cancel = json_object(vec![
        ("namespace", json_str("your-wallet")),
        ("version", Value::Number(Number::from_u64(1))),
        ("kind", json_str("cancel")),
        ("activationNonce", json_str(&nonce)),
        ("id", json_str(&id_hex(0x0101))),
        ("reason", json_str("page-cancel")),
    ]);
    bench
        .router
        .receive(doc, &origin, &yw_json::to_vec(&cancel));
    let frames = bench.link.frames();
    let sent = frames.get(1).ok_or("no cancel")?;
    let golden = yw_json::parse(CANCEL_GOLDEN, &Limits::REQUEST)?;
    assert_eq!(keys(sent)?, keys(&golden)?);
    assert_eq!(number(sent, "sequence")?, 2);
    assert_eq!(number(sent, "requestSequence")?, 1);
    assert_eq!(text(sent, "reason")?, "page-cancel");
    assert!(
        yw_engine::browser::envelope::parse_inbound(&yw_json::to_vec(sent), GOLDEN_ID, false)
            .is_ok()
    );
    Ok(())
}

fn request_message(nonce: &Id32, id: u64, method: &str, params: Value) -> Vec<u8> {
    yw_json::to_vec(&json_object(vec![
        ("namespace", json_str("your-wallet")),
        ("version", Value::Number(Number::from_u64(1))),
        ("kind", json_str("request")),
        ("activationNonce", json_str(&nonce.hex())),
        ("id", json_str(&id_hex(id))),
        ("method", json_str(method)),
        ("params", params),
    ]))
}

fn cancel_message(nonce: &Id32, id: u64) -> Vec<u8> {
    yw_json::to_vec(&json_object(vec![
        ("namespace", json_str("your-wallet")),
        ("version", Value::Number(Number::from_u64(1))),
        ("kind", json_str("cancel")),
        ("activationNonce", json_str(&nonce.hex())),
        ("id", json_str(&id_hex(id))),
        ("reason", json_str("page-cancel")),
    ]))
}

/// What the page got: `(doc, kind, id, result or error code)`.
fn page_view(out: Vec<PageOut>) -> TestResult<Vec<(DocKey, String, u64, Value)>> {
    let mut view = Vec::new();
    for item in out {
        match item {
            PageOut::Closed { doc } => view.push((doc, "closed".to_owned(), 0, Value::Null)),
            PageOut::Message { doc, json } => {
                let value = yw_json::parse(&json, &Limits::RESPONSE)?;
                let kind = text(&value, "kind")?.to_owned();
                let id = text(&value, "id").map_or(Ok(0), id_number)?;
                let body = match kind.as_str() {
                    "response" => match object(&value)?.get("error") {
                        Some(error) => field(error, "code")?.clone(),
                        None => field(&value, "result")?.clone(),
                    },
                    "event" => field(&value, "payload")?.clone(),
                    _ => Value::Null,
                };
                view.push((doc, kind, id, body));
            }
        }
    }
    Ok(view)
}

fn code(error: &ProviderError) -> Value {
    Value::Number(
        Number::from_literal(&error.code().to_string()).unwrap_or_else(|_| Number::from_u64(0)),
    )
}

/// The router over the real dispatcher.
struct Live {
    router: DocumentRouter<CoreLink>,
    core: Arc<BrowserCore>,
    sink: Arc<Sink>,
    clock: Arc<FakeClock>,
    rings: Arc<AtomicUsize>,
}

impl Live {
    fn new(settings: &Settings) -> TestResult<Self> {
        let sink = Arc::new(Sink::default());
        let clock = Arc::new(FakeClock::at(BASE_TIME));
        let core = BrowserCore::new(
            GOLDEN_ID,
            Arc::clone(&sink) as Arc<dyn DappSink>,
            Arc::clone(&clock) as Arc<dyn yw_engine::flow::evm::Clock>,
        );
        core.set_wallet(wallet(VaultView::Unlocked, settings));
        let rings = Arc::new(AtomicUsize::new(0));
        let bell_rings = Arc::clone(&rings);
        let inbox = RouterInbox::new(Arc::new(move || {
            bell_rings.fetch_add(1, Ordering::SeqCst);
        }));
        let link = CoreLink::open(Arc::clone(&core), &inbox);
        let router = DocumentRouter::new(
            link,
            inbox,
            RouterConfig {
                extension_id: GOLDEN_ID.to_owned(),
                clock: Arc::clone(&clock) as Arc<dyn yw_engine::flow::evm::Clock>,
                ids: yw_engine::browser::router::os_ids(),
            },
        )
        .ok_or("router")?;
        sink.take();
        Ok(Self {
            router,
            core,
            sink,
            clock,
            rings,
        })
    }

    fn connect(&mut self, doc: DocKey, origin: &BrowserOrigin) -> TestResult<Id32> {
        assert!(self.router.connect(doc, origin.clone()));
        self.router.take_out();
        self.router.activation_of(doc).ok_or_else(|| "nonce".into())
    }
}

#[test]
fn the_dispatcher_answers_through_the_router() -> TestResult {
    let mut live = Live::new(&Settings::default())?;
    let site = origin(SITE)?;
    let doc = DocKey {
        tab: 1,
        generation: 1,
    };
    let nonce = live.connect(doc, &site)?;
    live.router.receive(
        doc,
        &site,
        &request_message(&nonce, 1, "eth_chainId", Value::Array(Vec::new())),
    );
    let view = page_view(live.router.take_out())?;
    assert_eq!(view.len(), 1);
    let (to, kind, id, body) = &view[0];
    assert_eq!((*to, kind.as_str(), *id), (doc, "response", 1));
    assert!(body.as_str().is_some_and(|chain| chain.starts_with("0x")));
    assert!(
        live.rings.load(Ordering::SeqCst) >= 1,
        "the answer rang the bell"
    );
    assert_eq!(live.router.pending_count(), 0);
    // A second document of another tab is a separate activation.
    let other = DocKey {
        tab: 2,
        generation: 1,
    };
    let other_nonce = live.connect(other, &site)?;
    assert_ne!(other_nonce, nonce);
    // Its nonce in this document's message: dropped.
    live.router.receive(
        doc,
        &site,
        &request_message(&other_nonce, 2, "eth_chainId", Value::Array(Vec::new())),
    );
    assert!(live.router.take_out().is_empty());
    Ok(())
}

#[test]
fn origins_come_only_from_connect() -> TestResult {
    let mut live = Live::new(&Settings::default())?;
    let site = origin(SITE)?;
    let other = origin("https://other.example")?;
    let doc = DocKey {
        tab: 1,
        generation: 1,
    };
    let nonce = live.connect(doc, &site)?;
    // The relay reports another origin for this document's message: dropped, nothing reaches
    // the dispatcher.
    live.router.receive(
        doc,
        &other,
        &request_message(&nonce, 1, "eth_requestAccounts", Value::Array(Vec::new())),
    );
    assert!(live.router.take_out().is_empty());
    assert_eq!(live.router.pending_count(), 0);
    assert!(live.sink.requests().is_empty());
    // The same request with the document's origin: the connect window shows the connect origin.
    live.router.receive(
        doc,
        &site,
        &request_message(&nonce, 1, "eth_requestAccounts", Value::Array(Vec::new())),
    );
    let requests = live.sink.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].origin, site);
    assert_eq!(requests[0].reply.correlation.activation_nonce, nonce);
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one document's requests ended four ways in order"
)]
fn page_cancel_deadline_and_navigation_cancel_the_dispatcher() -> TestResult {
    let mut live = Live::new(&Settings::default())?;
    let site = origin(SITE)?;
    let cancelled = |events: Vec<DappEvent>| -> Vec<Id32> {
        events
            .into_iter()
            .flat_map(|event| match event {
                DappEvent::Cancel(key) => vec![key.activation],
                // A navigation closes the old document's connection (2026-12-05 A4-4).
                DappEvent::Closed(keys) => keys.into_iter().map(|key| key.activation).collect(),
                _ => Vec::new(),
            })
            .collect()
    };
    // Page cancel.
    let doc = DocKey {
        tab: 1,
        generation: 1,
    };
    let nonce = live.connect(doc, &site)?;
    let params = Value::Array(Vec::new());
    live.router.receive(
        doc,
        &site,
        &request_message(&nonce, 1, "eth_requestAccounts", params.clone()),
    );
    let shown = live.sink.requests();
    assert_eq!(shown.len(), 1);
    live.router.receive(doc, &site, &cancel_message(&nonce, 1));
    assert_eq!(cancelled(live.sink.take()), vec![nonce]);
    assert!(!live.core.is_pending(&shown[0].reply));
    assert!(
        live.router.take_out().is_empty(),
        "a page cancel is not answered"
    );
    // A late answer of the cancelled request goes nowhere.
    assert!(
        !live
            .core
            .respond(&shown[0].reply, Ok(Value::Array(Vec::new())))
    );
    // Deadline: 600 s for a permission request; the page gets -32603 and the window closes.
    live.router.receive(
        doc,
        &site,
        &request_message(&nonce, 2, "eth_requestAccounts", params.clone()),
    );
    let shown = live.sink.requests();
    assert_eq!(shown.len(), 1);
    live.clock.advance(INTERACTIVE_DEADLINE_MS - 1);
    live.router.expire_due();
    assert!(live.router.take_out().is_empty());
    live.clock.advance(1);
    live.router.expire_due();
    let view = page_view(live.router.take_out())?;
    assert_eq!(
        view,
        vec![(
            doc,
            "response".to_owned(),
            2,
            code(&ProviderError::TimedOut)
        )]
    );
    assert_eq!(cancelled(live.sink.take()), vec![nonce]);
    assert!(!live.core.is_pending(&shown[0].reply));
    // A read waits for a read worker (none runs here): 60 s.
    live.router.receive(
        doc,
        &site,
        &request_message(&nonce, 3, "eth_blockNumber", params.clone()),
    );
    assert_eq!(live.router.pending_of(doc), 1);
    assert_eq!(
        live.router.next_deadline(),
        Some(live.clock_now() + READ_DEADLINE_MS)
    );
    live.clock.advance(READ_DEADLINE_MS);
    live.router.expire_due();
    let view = page_view(live.router.take_out())?;
    assert_eq!(
        view,
        vec![(
            doc,
            "response".to_owned(),
            3,
            code(&ProviderError::TimedOut)
        )]
    );
    let task = live.core.try_next_read().ok_or("read task")?;
    assert!(
        !live.core.is_pending(&task.reply),
        "the deadline cancelled the read"
    );
    // Navigation: a newer generation of the tab ends the old document's requests.
    live.router.receive(
        doc,
        &site,
        &request_message(&nonce, 4, "eth_requestAccounts", params.clone()),
    );
    let shown = live.sink.requests();
    assert_eq!(shown.len(), 1);
    let next = DocKey {
        tab: 1,
        generation: 2,
    };
    let next_nonce = live.connect(next, &site)?;
    assert_eq!(cancelled(live.sink.take()), vec![nonce]);
    assert!(!live.core.is_pending(&shown[0].reply));
    assert_eq!(live.router.activation_of(doc), None);
    // The old generation cannot come back, and its messages go nowhere.
    assert!(!live.router.connect(doc, site.clone()));
    assert_eq!(
        page_view(live.router.take_out())?,
        vec![(doc, "closed".to_owned(), 0, Value::Null)]
    );
    live.router.receive(
        doc,
        &site,
        &request_message(&nonce, 5, "eth_chainId", params.clone()),
    );
    assert!(live.router.take_out().is_empty());
    // Events reach the new document only.
    live.router.receive(
        next,
        &site,
        &request_message(&next_nonce, 6, "eth_chainId", params),
    );
    live.router.take_out();
    live.core.emit(&site, &BrowserEvent::ChainChanged(1));
    live.router.pump();
    let view = page_view(live.router.take_out())?;
    assert_eq!(view.len(), 1);
    assert_eq!((view[0].0, view[0].1.as_str()), (next, "event"));
    Ok(())
}

impl Live {
    fn clock_now(&self) -> u64 {
        use yw_engine::flow::evm::Clock;
        self.clock.now_ms()
    }
}

#[test]
fn localhost_pages_follow_the_toggle_as_on_windows() -> TestResult {
    let local = origin("http://127.0.0.1:5173")?;
    let doc = DocKey {
        tab: 1,
        generation: 1,
    };
    let mut live = Live::new(&Settings::default())?;
    let nonce = live.connect(doc, &local)?;
    live.router.receive(
        doc,
        &local,
        &request_message(&nonce, 1, "eth_chainId", Value::Array(Vec::new())),
    );
    let view = page_view(live.router.take_out())?;
    assert_eq!(
        view,
        vec![(
            doc,
            "response".to_owned(),
            1,
            code(&ProviderError::Unauthorized)
        )]
    );
    let settings = Settings {
        allow_localhost_dapps: true,
        ..Settings::default()
    };
    let mut live = Live::new(&settings)?;
    let nonce = live.connect(doc, &local)?;
    live.router.receive(
        doc,
        &local,
        &request_message(&nonce, 1, "eth_chainId", Value::Array(Vec::new())),
    );
    let view = page_view(live.router.take_out())?;
    assert_eq!(view.len(), 1);
    assert!(view[0].3.as_str().is_some());
    Ok(())
}

#[test]
fn a_stopped_dispatcher_is_unavailable_and_shutdown_closes() -> TestResult {
    let mut live = Live::new(&Settings::default())?;
    let site = origin(SITE)?;
    let doc = DocKey {
        tab: 1,
        generation: 1,
    };
    let nonce = live.connect(doc, &site)?;
    live.router.receive(
        doc,
        &site,
        &request_message(&nonce, 1, "eth_requestAccounts", Value::Array(Vec::new())),
    );
    assert_eq!(live.core.connection_count(), 1);
    live.router.shutdown();
    let view = page_view(live.router.take_out())?;
    assert_eq!(
        view,
        vec![(
            doc,
            "response".to_owned(),
            1,
            code(&ProviderError::ConnectionClosed)
        )]
    );
    assert_eq!(live.core.connection_count(), 0);
    assert!(!live.router.connect(
        DocKey {
            tab: 2,
            generation: 1
        },
        site.clone()
    ));
    live.router.receive(
        doc,
        &site,
        &request_message(&nonce, 2, "eth_chainId", Value::Array(Vec::new())),
    );
    let view = page_view(live.router.take_out())?;
    assert_eq!(
        view,
        vec![
            (
                DocKey {
                    tab: 2,
                    generation: 1
                },
                "closed".to_owned(),
                0,
                Value::Null
            ),
            (
                doc,
                "response".to_owned(),
                2,
                code(&ProviderError::Unavailable)
            ),
        ]
    );
    let mut live = Live::new(&Settings::default())?;
    let nonce = live.connect(doc, &site)?;
    live.core.stop();
    live.router.receive(
        doc,
        &site,
        &request_message(&nonce, 1, "eth_chainId", Value::Array(Vec::new())),
    );
    let view = page_view(live.router.take_out())?;
    assert_eq!(
        view,
        vec![(
            doc,
            "response".to_owned(),
            1,
            code(&ProviderError::Unavailable)
        )]
    );
    Ok(())
}

#[test]
fn foreign_and_stale_dispatcher_frames_are_dropped() -> TestResult {
    let mut bench = Bench::new()?;
    let doc = doc_key(1);
    assert!(bench.router.connect(doc, bench.origin.clone()));
    let nonce = bench.router.activation_of(doc).ok_or("nonce")?;
    bench.router.take_out();
    bench.send(
        1,
        &yw_json::parse(
            &request_message(&nonce, 1, "eth_chainId", Value::Array(Vec::new())),
            &Limits::REQUEST,
        )?,
    );
    let frame = bench.link.request(1)?;
    let session = Id32::parse(text(&frame, "sessionId")?).ok_or("session")?;
    let request_id = Id16::parse(&id_hex(1)).ok_or("id")?;
    let other_session = Id32::parse(&"e".repeat(64)).ok_or("other")?;
    let send = |bench: &Bench, session_id: Id32, sequence: u64, activation_nonce: Id32| {
        bench.inbox.send(Outbound::Response {
            correlation: Correlation {
                session_id,
                sequence,
                activation_nonce,
                request_id,
            },
            body: Ok(json_str("0x1")),
        });
    };
    send(&bench, other_session, 1, nonce);
    send(&bench, session, 2, nonce);
    send(&bench, session, 1, other_session);
    bench.inbox.send(Outbound::Event {
        session_id: other_session,
        activation_nonce: nonce,
        event: BrowserEvent::ChainChanged(1),
    });
    // Events the page's validator would refuse (spec/05 §2.7, `shared.validEvent`).
    for event in [
        BrowserEvent::ChainChanged(0),
        BrowserEvent::AccountsChanged(vec![[1; 20]; 17]),
        BrowserEvent::SolAccountsChanged(vec![[1; 32]; 2]),
        BrowserEvent::BtcAccountsChanged(vec!["short".to_owned()]),
        BrowserEvent::BtcAccountsChanged(vec!["bc1q-not-alnum-xxxx".to_owned()]),
    ] {
        bench.inbox.send(Outbound::Event {
            session_id: session,
            activation_nonce: nonce,
            event,
        });
    }
    bench.router.pump();
    assert!(bench.router.take_out().is_empty());
    assert_eq!(bench.router.pending_count(), 1);
    send(&bench, session, 1, nonce);
    bench.router.pump();
    assert_eq!(bench.page_tokens()?, vec!["result:1:1".to_owned()]);
    Ok(())
}

#[test]
fn a_result_over_the_response_limits_becomes_response_too_large() -> TestResult {
    let mut bench = Bench::new()?;
    let doc = doc_key(1);
    assert!(bench.router.connect(doc, bench.origin.clone()));
    let nonce = bench.router.activation_of(doc).ok_or("nonce")?;
    bench.router.take_out();
    for id in [1, 2] {
        bench.send(
            1,
            &yw_json::parse(
                &request_message(&nonce, id, "eth_getLogs", Value::Array(Vec::new())),
                &Limits::REQUEST,
            )?,
        );
    }
    let session = bench.session()?;
    let answer = |id: u64, body: Value| -> TestResult<Outbound> {
        let frame = bench.link.request(id)?;
        Ok(Outbound::Response {
            correlation: Correlation {
                session_id: session,
                sequence: number(&frame, "sequence")?,
                activation_nonce: nonce,
                request_id: Id16::parse(&id_hex(id)).ok_or("id")?,
            },
            body: Ok(body),
        })
    };
    // 262,142 elements: over the RESPONSE items; 1 MiB of text: over the bytes.
    let many = Value::Array(vec![Value::Null; 262_142]);
    let long = json_str(&"a".repeat(1_048_576));
    bench.inbox.send(answer(1, many)?);
    bench.inbox.send(answer(2, long)?);
    bench.router.pump();
    assert_eq!(
        bench.page_tokens()?,
        vec![
            "error:1:1:RESPONSE_TOO_LARGE".to_owned(),
            "error:1:2:RESPONSE_TOO_LARGE".to_owned()
        ]
    );
    Ok(())
}

#[test]
fn generations_documents_and_tabs_stay_bounded() -> TestResult {
    let mut bench = Bench::new()?;
    let site = bench.origin.clone();
    // A tab's older generation is refused once a newer one connected; the same generation may
    // connect again (a reconnecting bridge) and gets a new nonce.
    assert!(bench.router.connect(
        DocKey {
            tab: 1,
            generation: 5
        },
        site.clone()
    ));
    let first = bench.router.activation_of(DocKey {
        tab: 1,
        generation: 5,
    });
    assert!(!bench.router.connect(
        DocKey {
            tab: 1,
            generation: 4
        },
        site.clone()
    ));
    assert!(bench.router.connect(
        DocKey {
            tab: 1,
            generation: 5
        },
        site.clone()
    ));
    assert_ne!(
        bench.router.activation_of(DocKey {
            tab: 1,
            generation: 5
        }),
        first
    );
    assert_eq!(bench.router.document_count(), 1);
    // Out-of-range keys.
    assert!(!bench.router.connect(
        DocKey {
            tab: 1 << 53,
            generation: 1
        },
        site.clone()
    ));
    assert!(!bench.router.connect(
        DocKey {
            tab: 2,
            generation: 1 << 53
        },
        site.clone()
    ));
    // Thousands of tabs: the tables stay within their bounds, and a full tab memory never
    // refuses a new tab (forgetting the tabs without a document always makes room, since
    // `MAX_ACTIVE_DOCUMENTS < MAX_TRACKED_TABS`; 2026-12-05 A4-3 review).
    const { assert!(MAX_ACTIVE_DOCUMENTS < MAX_TRACKED_TABS) };
    for tab in 10..5_000 {
        assert!(
            bench
                .router
                .connect(DocKey { tab, generation: 1 }, site.clone())
        );
        bench.router.take_out();
        assert!(bench.router.document_count() <= MAX_ACTIVE_DOCUMENTS);
    }
    assert_eq!(bench.router.document_count(), MAX_ACTIVE_DOCUMENTS);
    // Disconnecting a tab ends its documents.
    bench
        .router
        .disconnect_tab(4_999, DEFAULT_DISCONNECT_REASON);
    assert_eq!(bench.router.document_count(), MAX_ACTIVE_DOCUMENTS - 1);
    Ok(())
}

/// Sends `count` `eth_blockNumber` requests to `doc` at the current time, answering each one the
/// dispatcher got; returns (requests the dispatcher got, `RATE_LIMITED` answers).
fn burst(bench: &mut Bench, doc: DocKey, count: u64, answer: bool) -> TestResult<(u64, u64)> {
    let limited = code(&ProviderError::RateLimited);
    let (mut sent, mut refused) = (0, 0);
    for _ in 0..count {
        let nonce = bench.router.activation_of(doc).ok_or("no activation")?;
        let id = bench.next_id;
        bench.next_id += 1;
        let origin = bench.origin.clone();
        let message = request_message(&nonce, id, "eth_blockNumber", Value::Array(Vec::new()));
        bench.router.receive(doc, &origin, &message);
        let native = bench.link.take_tokens();
        if native
            .iter()
            .any(|token| token.starts_with("native:request:"))
        {
            sent += 1;
            if answer {
                bench.respond(id, false)?;
            }
        }
        for (_, kind, _, body) in page_view(bench.router.take_out())? {
            if kind == "response" && body == limited {
                refused += 1;
            }
        }
    }
    Ok((sent, refused))
}

fn disconnect_message(nonce: &Id32) -> Vec<u8> {
    yw_json::to_vec(&json_object(vec![
        ("namespace", json_str("your-wallet")),
        ("version", Value::Number(Number::from_u64(1))),
        ("kind", json_str("disconnect")),
        ("activationNonce", json_str(&nonce.hex())),
        ("reason", json_str("pagehide")),
    ]))
}

/// (2026-12-05 A4-3 review, spec/15 §7.6, §18 101 (3).) The token bucket is the document's: a
/// reconnect, a page `disconnect` + connect or a port close + connect of the same document at
/// the same instant does not refill it; only time or a newer generation does.
#[test]
fn a_reconnect_keeps_the_documents_bucket() -> TestResult {
    let mut bench = Bench::new()?;
    let site = bench.origin.clone();
    let doc = doc_key(1);
    assert!(bench.router.connect(doc, site.clone()));
    assert_eq!(burst(&mut bench, doc, 90, true)?, (RATE_BURST, 10));
    // Reconnect of the live document.
    assert!(bench.router.connect(doc, site.clone()));
    assert_eq!(burst(&mut bench, doc, 1, true)?, (0, 1));
    // The page ends its activation itself, then the bridge connects again.
    let nonce = bench.router.activation_of(doc).ok_or("nonce")?;
    bench
        .router
        .receive(doc, &site, &disconnect_message(&nonce));
    assert_eq!(bench.router.activation_of(doc), None);
    assert!(bench.router.connect(doc, site.clone()));
    assert_eq!(burst(&mut bench, doc, 1, true)?, (0, 1));
    // The port closes, then the bridge connects again.
    bench.router.disconnect(doc, DEFAULT_DISCONNECT_REASON);
    assert!(bench.router.connect(doc, site.clone()));
    assert_eq!(burst(&mut bench, doc, 1, true)?, (0, 1));
    // Time refills it: 25 ms = one token.
    bench.clock.advance(25);
    assert_eq!(burst(&mut bench, doc, 2, true)?, (1, 1));
    // Another tab has its own; a newer generation of the tab is a new document with a full one.
    assert!(bench.router.connect(doc_key(2), site.clone()));
    assert_eq!(burst(&mut bench, doc_key(2), 1, true)?, (1, 0));
    let next = DocKey {
        tab: 1,
        generation: 2,
    };
    assert!(bench.router.connect(next, site));
    assert_eq!(burst(&mut bench, next, 81, true)?, (RATE_BURST, 1));
    Ok(())
}

/// The reviewer's probe: ten rounds of connect + 90 requests on one document at one instant,
/// every other round with a page `disconnect` first, reach the dispatcher at most `RATE_BURST`
/// times (before the fix: 640).
#[test]
fn reconnect_rounds_cannot_pass_the_burst() -> TestResult {
    let mut bench = Bench::new()?;
    let site = bench.origin.clone();
    let doc = doc_key(1);
    let mut sent = 0;
    for round in 0..10 {
        if round % 2 == 1
            && let Some(nonce) = bench.router.activation_of(doc)
        {
            bench
                .router
                .receive(doc, &site, &disconnect_message(&nonce));
        }
        assert!(bench.router.connect(doc, site.clone()));
        sent += burst(&mut bench, doc, 90, false)?.0;
    }
    assert!(sent <= RATE_BURST, "{sent}");
    assert_eq!(sent, u64::try_from(MAX_PENDING_PER_DOCUMENT)?);
    Ok(())
}

/// (2026-12-05 A4-3 review, §18 101 (3).) A reconnect of the same document cancels its waiting
/// requests at the dispatcher, gives a new nonce and leaves no pending count behind; the old
/// activation's late answer is dropped.
#[test]
fn a_reconnect_of_the_same_document_cancels_its_requests() -> TestResult {
    let mut bench = Bench::new()?;
    let site = bench.origin.clone();
    let doc = doc_key(1);
    assert!(bench.router.connect(doc, site.clone()));
    let first = bench.router.activation_of(doc).ok_or("nonce")?;
    bench.router.take_out();
    let (sent, _) = burst(&mut bench, doc, 2, false)?;
    assert_eq!(sent, 2);
    assert_eq!(bench.router.pending_count(), 2);
    assert!(bench.router.connect(doc, site));
    assert_eq!(
        bench.link.take_tokens(),
        vec![
            "native:cancel:1:content-port-disconnect".to_owned(),
            "native:cancel:2:content-port-disconnect".to_owned(),
        ]
    );
    assert_eq!(bench.page_tokens()?, vec!["activated:1".to_owned()]);
    let second = bench.router.activation_of(doc).ok_or("nonce")?;
    assert_ne!(second, first);
    assert_eq!(bench.router.pending_of(doc), 0);
    assert_eq!(bench.router.pending_count(), 0);
    bench.respond(1, false)?;
    assert_eq!(bench.router.take_out(), Vec::new());
    Ok(())
}

#[test]
fn identifiers_fail_closed() -> TestResult {
    let clock = Arc::new(FakeClock::at(BASE_TIME));
    let config = |ids: yw_engine::browser::router::IdSource| RouterConfig {
        extension_id: GOLDEN_ID.to_owned(),
        clock: Arc::clone(&clock) as Arc<dyn yw_engine::flow::evm::Clock>,
        ids,
    };
    let inbox = RouterInbox::new(Arc::new(|| {}));
    assert!(
        DocumentRouter::new(
            FakeLink::default(),
            inbox.clone(),
            config(Box::new(|| None))
        )
        .is_none()
    );
    // Always the same value: the session and the install id cannot both be drawn… they can, but
    // no activation nonce differs from them.
    let mut router = DocumentRouter::new(
        FakeLink::default(),
        inbox,
        config(Box::new(|| Some([7; 32]))),
    )
    .ok_or("router")?;
    assert!(!router.connect(doc_key(1), origin(SITE)?));
    assert_eq!(router.take_out(), vec![PageOut::Closed { doc: doc_key(1) }]);
    Ok(())
}

#[test]
fn the_inbox_is_bounded_and_page_out_debug_shows_no_content() -> TestResult {
    let inbox = RouterInbox::new(Arc::new(|| {}));
    let event = || Outbound::Event {
        session_id: Id32([1; 32]),
        activation_nonce: Id32([2; 32]),
        event: BrowserEvent::ChainChanged(1),
    };
    for _ in 0..MAX_INBOX {
        assert!(inbox.send(event()));
    }
    assert!(!inbox.send(event()));
    let out = PageOut::Message {
        doc: doc_key(1),
        json: br#"{"result":"0xsecretlooking"}"#.to_vec(),
    };
    let debug = format!("{out:?}");
    assert!(!debug.contains("secretlooking"), "{debug}");
    assert!(!format!("{:?}", Bench::new()?.router).contains("dapp"));
    Ok(())
}
