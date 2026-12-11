//! The AI explanation's transport on Android (2026-12-12 A7-5, spec/06 §9, spec/15 §12, §18 57,
//! D8): the shell's `Services::llm`.
//!
//! - **HTTPS only.** An `https://` endpoint gets [`HttpIo`] over the broker's HTTP lane with the
//!   explanation's own timeouts ([`LLM_TIMEOUTS`], 10 s each phase, as Windows' `WinHTTP`
//!   session); a loopback `http://` endpoint gets no transport (`None`: every request then fails
//!   with `ExplainError::Network` and nothing is queued). Any app on a phone can listen on a
//!   loopback port. The wallet refuses such an endpoint before it gets here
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

use yw_engine::explain::request::{LLM_TIMEOUTS, LlmTransport};
use yw_engine::services::LlmFactory;
use yw_platform::http::EndpointUrl;

use crate::http_io::HttpIo;
use crate::io_request::IoBroker;

/// The Android `Services::llm` over `broker` (module doc): an `https://` endpoint gets an
/// [`HttpIo`] with [`LLM_TIMEOUTS`], a loopback one `None`.
#[must_use]
pub fn factory(broker: &'static IoBroker) -> LlmFactory {
    Arc::new(move |endpoint: &EndpointUrl| match endpoint {
        EndpointUrl::Https(_) => {
            Some(Box::new(HttpIo::new(broker, LLM_TIMEOUTS)) as Box<dyn LlmTransport>)
        }
        EndpointUrl::Loopback(_) => None,
    })
}

#[cfg(test)]
mod tests;
