//! The AI explanation's transport on Android (2026-12-12 A7-5, spec/06 §9, spec/15 §12, §18 57,
//! D8): the shell's `Services::llm`.
//!
//! - **HTTPS only.** An `https://` endpoint gets [`HttpIo::llm`] over the broker's HTTP lane with
//!   the explanation's own timeouts ([`LLM_TIMEOUTS`], 10 s each phase, as Windows' `WinHTTP`
//!   session), in the AI queue of its own (2026-12-12 A7-5 review: at most
//!   `crate::io_request::HTTP_LLM_POOL` request in Java's hands, behind the wallet's own, so a
//!   slow LLM never takes an approval's places; before, the wallet's queue with no cap); a
//!   loopback `http://` endpoint gets no transport (`None`: every request then fails with
//!   `ExplainError::Network` and nothing is queued), and since the A7-5 review (the same day)
//!   neither does an `https://` one whose host names this device (`local_host`: `localhost`,
//!   `127.0.0.1`, `[::1]`, a numeric `127.1`, …; before, every `https://` one got one, and a TLS
//!   check against the system CAs was all that stood in front of a local listener). Any app on a
//!   phone can listen on a loopback port. The wallet refuses such an endpoint before it gets here
//!   (`Services::loopback_ai` `false`, the fixed text `app_llm::text::HTTPS_ONLY`); this and
//!   `HttpIo`'s own refusal of a non-`Https` URL are the second and third layers.
//! - **Called only by a worker start or the connection test.** The wallet calls the factory on
//!   the `yw-llm` thread when the feature is effectively on (consent of the vault's settings
//!   snapshot, a usable endpoint and model) and on the `yw-llm-test` thread when `연결 테스트` is
//!   pressed (a fixed sample, no user data); with the feature off nothing calls it, so nothing is
//!   sent (spec/06 §9, D21).
//! - **What leaves.** The request is exactly the engine's (`explain_once`: `Content-Type`,
//!   `Accept` and, with a key bound to that host, `Authorization`; the body `build_body`) plus what
//!   Java's `HttpWorker` adds to every request (`User-Agent: YourWallet/3`,
//!   `Accept-Encoding: identity`, `Host`, `Content-Length`) — the same as Windows but for the
//!   encoding. The URL and the `Authorization` value pass through Java as a `String` (spec/15
//!   §2.4, 'AI 설명의 엔드포인트 주소와 API 키' row), as the RPC tokens do.

use std::sync::Arc;

use yw_engine::explain::config::local_host;
use yw_engine::explain::request::{LLM_TIMEOUTS, LlmTransport};
use yw_engine::services::LlmFactory;
use yw_platform::http::EndpointUrl;

use crate::http_io::HttpIo;
use crate::io_request::IoBroker;

/// The Android `Services::llm` over `broker` (module doc): an `https://` endpoint gets an
/// [`HttpIo::llm`] with [`LLM_TIMEOUTS`], a loopback one or (2026-12-12 A7-5 review) an `https://`
/// one naming this device `None`.
#[must_use]
pub fn factory(broker: &'static IoBroker) -> LlmFactory {
    Arc::new(move |endpoint: &EndpointUrl| match endpoint {
        // 2026-12-12 A7-5 review: nor an `https://` endpoint whose host names this device
        // (`local_host`: `localhost`, `127.0.0.1`, `[::1]`, …; before, every `https://` one).
        EndpointUrl::Https(url) if !local_host(url.host()) => {
            Some(Box::new(HttpIo::llm(broker, LLM_TIMEOUTS)) as Box<dyn LlmTransport>)
        }
        EndpointUrl::Https(_) | EndpointUrl::Loopback(_) => None,
    })
}

#[cfg(test)]
mod tests;
