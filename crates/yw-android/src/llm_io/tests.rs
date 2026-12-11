//! `llm_io` (2026-12-12 A7-5, spec/06 §9, spec/15 §12, §18 57): the explanation's request through
//! the shell's factory is exactly the engine's (frame for frame), a loopback endpoint gets no
//! transport and queues nothing, and Java's failures reach the panel as the fixed errors.

use std::time::Duration;

use yw_core::lang::Lang;
use yw_core::secret::Zeroizing;
use yw_engine::explain::config::{ApiKey, ModelName, parse_endpoint};
use yw_engine::explain::request::LLM_TIMEOUTS;
use yw_engine::explain::{ExplainError, LlmConfig, ResponseFormatMode, build_body, explain_once};
use yw_engine::wallet::app_llm::sample_input;
use yw_platform::http::{EndpointUrl, HttpsUrl};

use super::factory;
use crate::http_io::{METHOD_POST, encode_request};
use crate::io_request::{IoBroker, Op, parse_frame, status};

const ENDPOINT: &str = "https://mock.test/llm/v1/chat/completions";
/// The mock chain's answer (`scripts/mock-chain.mjs` `llmAnswer`).
const ANSWER: &[u8] = br#"{"id":"mock","object":"chat.completion","created":1700000000,"model":"mock-model","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{\"summary\":\"Mock explanation.\",\"actions\":[],\"unknowns\":[]}","refusal":null}}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#;

/// A broker for the whole test process (the factory takes a `'static` one, as the shell's).
fn broker() -> &'static IoBroker {
    Box::leak(Box::new(IoBroker::new()))
}

fn config(key: Option<&str>) -> LlmConfig {
    let endpoint = parse_endpoint(ENDPOINT).unwrap();
    let key = key.map(|key| ApiKey::parse(key, &endpoint.host).unwrap());
    LlmConfig::new(
        endpoint,
        ModelName::parse("mock-model").unwrap(),
        key,
        ResponseFormatMode::JsonSchema,
        0,
    )
}

/// An HTTP answer in the lane's layout (`http_io::decode_answer`).
fn answer(code: u16, content_type: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = code.to_le_bytes().to_vec();
    out.extend_from_slice(&u16::try_from(content_type.len()).unwrap().to_le_bytes());
    out.extend_from_slice(content_type);
    out.extend_from_slice(body);
    out
}

/// A Java stand-in on `broker`: takes one HTTP frame and answers it; the frame's body.
fn java(
    broker: &'static IoBroker,
    reply: (i32, Vec<u8>),
) -> std::thread::JoinHandle<Option<Vec<u8>>> {
    std::thread::spawn(move || {
        let frame = broker.take(Duration::from_secs(5))?;
        let (op, _, id, body) = parse_frame(&frame).unwrap();
        assert_eq!(op, Op::Http.number());
        let seen = body.to_vec();
        broker.complete(id, reply.0, Zeroizing::new(reply.1));
        Some(seen)
    })
}

/// "On = the exact request shape": the frame Java gets is `encode_request` of the engine's POST —
/// the endpoint, `Content-Type`, `Accept`, the bound key's `Authorization`, the engine's body,
/// the explanation's timeouts and its answer cap — and nothing else; the answer is the engine's
/// explanation.
#[test]
fn the_explanation_request_is_exactly_the_engines() {
    let broker = broker();
    let llm = factory(broker);
    let cfg = config(Some("test-key-1"));
    let input = sample_input(Lang::Ko).unwrap();
    let server = java(
        broker,
        (status::OK, answer(200, b"application/json", ANSWER)),
    );
    let transport = llm(cfg.endpoint()).expect("an https endpoint gets a transport");
    let (result, stats) = explain_once(transport.as_ref(), &cfg, &input);
    let seen = server.join().unwrap().expect("one request");
    let body = build_body(&cfg, &input).unwrap();
    let expected = encode_request(
        METHOD_POST,
        &LLM_TIMEOUTS,
        &HttpsUrl::parse(ENDPOINT).unwrap(),
        &[
            ("Content-Type", b"application/json"),
            ("Accept", b"application/json"),
            ("Authorization", b"Bearer test-key-1"),
        ],
        &body,
        yw_engine::explain::MAX_RESPONSE_BODY,
    )
    .unwrap();
    assert_eq!(seen, *expected, "the frame is exactly the engine's request");
    assert_eq!(stats.http, Some(200));
    assert_eq!(stats.req_bytes, body.len());
    assert!(result.is_ok(), "{result:?}");
    // A key bound to another host is not sent (spec/06 §2.1): the same request with no
    // `Authorization`.
    let endpoint = parse_endpoint(ENDPOINT).unwrap();
    let other = LlmConfig::new(
        endpoint,
        ModelName::parse("mock-model").unwrap(),
        ApiKey::parse("test-key-1", "other.test"),
        ResponseFormatMode::JsonSchema,
        0,
    );
    let server = java(
        broker,
        (status::OK, answer(200, b"application/json", ANSWER)),
    );
    let transport = llm(other.endpoint()).unwrap();
    let _ = explain_once(transport.as_ref(), &other, &input);
    let seen = server.join().unwrap().unwrap();
    let expected = encode_request(
        METHOD_POST,
        &LLM_TIMEOUTS,
        &HttpsUrl::parse(ENDPOINT).unwrap(),
        &[
            ("Content-Type", b"application/json"),
            ("Accept", b"application/json"),
        ],
        &build_body(&other, &input).unwrap(),
        yw_engine::explain::MAX_RESPONSE_BODY,
    )
    .unwrap();
    assert_eq!(seen, *expected);
    assert_eq!(broker.waiting(), 0);
}

/// D8 (spec/15 §12, §18 57): a loopback `http://` endpoint, and (2026-12-12 A7-5 review) an
/// `https://` one naming this device, gets no transport, so nothing reaches the broker.
#[test]
fn a_loopback_endpoint_gets_no_transport() {
    let broker = broker();
    let llm = factory(broker);
    for text in [
        "http://127.0.0.1:11434/v1/chat/completions",
        "http://localhost:1234/v1/chat/completions",
        "http://[::1]:8080/v1/chat/completions",
    ] {
        let endpoint = EndpointUrl::parse(text).unwrap();
        assert!(matches!(endpoint, EndpointUrl::Loopback(_)), "{text}");
        assert!(llm(&endpoint).is_none(), "{text}");
    }
    // 2026-12-12 A7-5 review: nor an `https://` endpoint whose host names this device.
    for text in [
        "https://localhost:8443/v1/chat/completions",
        "https://127.0.0.1:8443/v1/chat/completions",
        "https://[::1]:8443/v1/chat/completions",
        "https://127.1/v1/chat/completions",
    ] {
        let endpoint = EndpointUrl::parse(text).unwrap();
        assert!(matches!(endpoint, EndpointUrl::Https(_)), "{text}");
        assert!(llm(&endpoint).is_none(), "{text}");
    }
    assert_eq!(broker.waiting(), 0);
    let https = EndpointUrl::parse(ENDPOINT).unwrap();
    assert!(llm(&https).is_some());
    assert_eq!(broker.waiting(), 0, "making a transport sends nothing");
}

/// "Failure modes shown": Java's fixed failures and a broken answer end as the explanation's
/// fixed errors (the panel's words, never a URL or a key).
#[test]
fn java_failures_reach_the_panel_as_fixed_errors() {
    let broker = broker();
    let llm = factory(broker);
    let cfg = config(Some("test-key-1"));
    let input = sample_input(Lang::En).unwrap();
    for (reply, expected) in [
        ((status::HTTP_TIMEOUT, Vec::new()), ExplainError::Timeout),
        ((status::HTTP_TLS, Vec::new()), ExplainError::Tls),
        ((status::HTTP_TOO_LARGE, Vec::new()), ExplainError::TooLarge),
        ((status::HTTP_DNS, Vec::new()), ExplainError::Network),
        ((status::HTTP_NET, Vec::new()), ExplainError::Network),
        ((status::OTHER, Vec::new()), ExplainError::Network),
    ] {
        let server = java(broker, reply);
        let transport = llm(cfg.endpoint()).unwrap();
        let (result, _) = explain_once(transport.as_ref(), &cfg, &input);
        assert!(server.join().unwrap().is_some());
        assert_eq!(result.err(), Some(expected));
    }
    // An HTTP error status and a body that is not a chat completion: errors, not explanations.
    for body in [
        answer(500, b"application/json", b"{}"),
        answer(
            200,
            b"application/json",
            br#"{"jsonrpc":"2.0","id":1,"result":"0x1"}"#,
        ),
        answer(200, b"text/html", b"<html></html>"),
    ] {
        let server = java(broker, (status::OK, body));
        let transport = llm(cfg.endpoint()).unwrap();
        let (result, _) = explain_once(transport.as_ref(), &cfg, &input);
        assert!(server.join().unwrap().is_some());
        let error = result.expect_err("an error");
        for lang in [Lang::Ko, Lang::En] {
            let text = error.panel_text(lang);
            assert!(
                !text.contains("mock.test") && !text.contains("test-key"),
                "{text}"
            );
        }
    }
    assert_eq!(broker.waiting(), 0);
}
