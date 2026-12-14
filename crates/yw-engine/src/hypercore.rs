//! `HyperCore` HTTP calls on the RPC worker (spec/11 §4, §5.3): `POST {api}/info` for the token
//! list and balances, `POST {api}/exchange` for a signed action. The API base is public (no
//! secret); logs carry the network word only.

use yw_core::evm::address::Address;
use yw_core::evm::amount::{U256, parse_units};
use yw_core::hypercore::{
    HcExchangeReply, HcNetwork, HcPerpState, HcSpotBalance, HcToken, info_perp_state_body,
    info_spot_meta_body, info_spot_state_body, parse_exchange_reply, parse_perp_state,
    parse_spot_meta, parse_spot_state,
};
use yw_core::lang::Lang;
use yw_json::{Limits, Value};
use yw_platform::http::{HttpError, HttpsUrl};

use crate::logging::{self, Field};
use crate::rpc::Transport;

/// Largest `/info` response (testnet `spotMeta` is ≈ 0.45 MB with 1,677 tokens).
pub const MAX_INFO_RESPONSE: usize = 8 * 1_024 * 1_024;
/// Largest `/exchange` response.
pub const MAX_EXCHANGE_RESPONSE: usize = 64 * 1_024;
const INFO_LIMITS: Limits = Limits {
    max_bytes: MAX_INFO_RESPONSE,
    max_depth: 16,
    max_nodes: 2_000_000,
    max_items: 2_000_000,
};

/// Where to call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HcEndpoint {
    /// Network.
    pub network: HcNetwork,
    /// API base (`https://…`, no trailing `/`).
    pub api: String,
    /// The language of the error texts the worker returns (the app language when the job was
    /// made).
    pub lang: Lang,
}

/// A `HyperCore` job of the RPC worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HcRpcJob {
    /// Balances of `account` (and `spotMeta` when `meta`).
    Load {
        /// UI job.
        job: u64,
        /// Endpoint.
        endpoint: HcEndpoint,
        /// Account.
        account: Address,
        /// Also fetch `spotMeta`.
        meta: bool,
    },
    /// Post a signed action.
    Submit {
        /// Endpoint.
        endpoint: HcEndpoint,
        /// Action nonce (activity key).
        nonce: u64,
        /// The `/exchange` body.
        body: Vec<u8>,
    },
}

/// Balances of one account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HcBalances {
    /// Spot balances.
    pub spot: Vec<HcSpotBalance>,
    /// Perp summary.
    pub perp: HcPerpState,
}

/// A `HyperCore` result for the UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HcEvent {
    /// [`HcRpcJob::Load`] finished.
    Loaded {
        /// UI job.
        job: u64,
        /// Network.
        network: HcNetwork,
        /// Account.
        account: Address,
        /// `spotMeta` when asked.
        meta: Option<Result<Vec<HcToken>, String>>,
        /// Balances.
        balances: Result<HcBalances, String>,
    },
    /// [`HcRpcJob::Submit`] finished.
    Submitted {
        /// Network.
        network: HcNetwork,
        /// Action nonce.
        nonce: u64,
        /// The server answer, or why there is none (unknown outcome: the action may still
        /// have been processed).
        result: Result<HcExchangeReply, String>,
    },
}

fn failure_text(lang: Lang, error: HttpError) -> String {
    match error {
        HttpError::Timeout => text::API_TIMEOUT.get(lang).to_owned(),
        _ => text::API_UNREACHABLE.get(lang).to_owned(),
    }
}

pub(crate) fn post(
    transport: &dyn Transport,
    endpoint: &HcEndpoint,
    path: &str,
    body: &[u8],
    max_response: usize,
) -> Result<Value, String> {
    let lang = endpoint.lang;
    let url = HttpsUrl::parse(&format!("{}{path}", endpoint.api))
        .map_err(|_| text::API_BAD_URL.get(lang).to_owned())?;
    let reply = transport
        .post_json(&url, body, max_response)
        .map_err(|error| failure_text(lang, error))?;
    if reply.status != 200 {
        return Err(text::API_HTTP.fill(lang, [&reply.status.to_string()]));
    }
    yw_json::parse(&reply.body, &INFO_LIMITS).map_err(|_| shape(lang))
}

/// The malformed-answer text.
#[must_use]
pub fn shape(lang: Lang) -> String {
    text::API_SHAPE.get(lang).to_owned()
}

/// The `HyperCore` API error texts (spec/11 §8; English spec/14).
pub mod text {
    yw_core::texts! {
        API_TIMEOUT = "Hyperliquid API 응답 시간이 초과되었습니다" / "The Hyperliquid API timed out";
        API_UNREACHABLE = "Hyperliquid API에 연결할 수 없습니다" / "Cannot connect to the Hyperliquid API";
        API_BAD_URL = "Hyperliquid API 주소가 올바르지 않습니다" / "The Hyperliquid API address is invalid";
        API_HTTP(1) = "Hyperliquid API가 HTTP {0}로 응답했습니다" / "The Hyperliquid API answered HTTP {0}";
        API_SHAPE = "Hyperliquid API 응답 형식이 올바르지 않습니다" / "The Hyperliquid API answer is malformed";
    }
}

/// Runs one job.
#[must_use]
pub fn run(transport: &dyn Transport, job: HcRpcJob) -> HcEvent {
    match job {
        HcRpcJob::Load {
            job,
            endpoint,
            account,
            meta,
        } => {
            let meta = meta.then(|| {
                post(
                    transport,
                    &endpoint,
                    "/info",
                    &info_spot_meta_body(),
                    MAX_INFO_RESPONSE,
                )
                .and_then(|value| parse_spot_meta(&value).map_err(|_| shape(endpoint.lang)))
            });
            let balances = post(
                transport,
                &endpoint,
                "/info",
                &info_spot_state_body(&account),
                MAX_INFO_RESPONSE,
            )
            .and_then(|value| parse_spot_state(&value).map_err(|_| shape(endpoint.lang)))
            .and_then(|spot| {
                post(
                    transport,
                    &endpoint,
                    "/info",
                    &info_perp_state_body(&account),
                    MAX_INFO_RESPONSE,
                )
                .and_then(|value| parse_perp_state(&value).map_err(|_| shape(endpoint.lang)))
                .map(|perp| HcBalances { spot, perp })
            });
            logging::info(
                "rpc",
                "hypercore.load",
                &[
                    ("net", Field::Word(endpoint.network.as_str())),
                    (
                        "ok",
                        Field::Word(if balances.is_ok() { "yes" } else { "no" }),
                    ),
                ],
            );
            HcEvent::Loaded {
                job,
                network: endpoint.network,
                account,
                meta,
                balances,
            }
        }
        HcRpcJob::Submit {
            endpoint,
            nonce,
            body,
        } => {
            let result = post(
                transport,
                &endpoint,
                "/exchange",
                &body,
                MAX_EXCHANGE_RESPONSE,
            )
            .and_then(|value| parse_exchange_reply(&value).map_err(|_| shape(endpoint.lang)));
            logging::info(
                "rpc",
                "hypercore.submit",
                &[
                    ("net", Field::Word(endpoint.network.as_str())),
                    (
                        "result",
                        Field::Word(match &result {
                            Ok(HcExchangeReply::Ok) => "ok",
                            Ok(HcExchangeReply::Err(_)) => "err",
                            Err(_) => "unknown",
                        }),
                    ),
                ],
            );
            HcEvent::Submitted {
                network: endpoint.network,
                nonce,
                result,
            }
        }
    }
}

/// Smallest units of an API decimal (`"14.625485"`) at `decimals`, the fraction truncated.
#[must_use]
pub fn api_units(text: &str, decimals: u8) -> Option<U256> {
    if text.starts_with('-') {
        return Some(U256::ZERO);
    }
    let (integer, fraction) = text.split_once('.').unwrap_or((text, ""));
    let fraction: String = fraction.chars().take(usize::from(decimals)).collect();
    let integer = integer.trim_start_matches('0');
    let integer = if integer.is_empty() { "0" } else { integer };
    let normalized = if fraction.is_empty() {
        integer.to_owned()
    } else {
        format!("{integer}.{fraction}")
    };
    parse_units(&normalized, decimals).ok()
}

/// Smallest units at `decimals` of `total − hold` (two API decimals of one spot balance), what
/// may leave it: the difference is taken at the texts' own precision and truncated once, never
/// rounded up, and is zero when `hold` is not below `total` (spec/11 §5).
///
/// 2026-12-13 (A7-12, review F06): before, each text was truncated to `decimals` first and then
/// subtracted, so a hold with digits past `decimals` was cut and the result could exceed the
/// balance (`10.00000000 − 0.00000125` at 6 decimals gave `9.999999`, not `9.999998`). `None`
/// (nothing may leave) when either text does not read or needs more than 19 digits past
/// `decimals`; before, an unreadable hold counted as zero.
#[must_use]
pub fn api_available(total: &str, hold: &str, decimals: u8) -> Option<U256> {
    let digits = |text: &str| {
        text.split_once('.')
            .map_or(0, |(_, fraction)| fraction.len())
    };
    let extra = digits(total)
        .max(digits(hold))
        .saturating_sub(usize::from(decimals));
    let extra = u32::try_from(extra).ok().filter(|extra| *extra <= 19)?;
    let native = decimals.checked_add(u8::try_from(extra).ok()?)?;
    let total = api_units(total, native)?;
    let hold = api_units(hold, native)?;
    let left = total.checked_sub(hold).unwrap_or(U256::ZERO);
    let scale = core::num::NonZeroU64::new(10_u64.checked_pow(extra)?)?;
    let (units, _) = left.div_rem_u64(scale);
    Some(units)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use yw_core::evm::address::Address;
    use yw_core::hypercore::{HcExchangeReply, HcNetwork, TESTNET_API};
    use yw_platform::http::{HttpError, HttpsUrl};

    use super::{HcEndpoint, HcEvent, HcRpcJob, api_units, run};
    use crate::rpc::{HttpReply, Transport};

    /// Answers by request `type` (docs examples); records the paths it was asked for.
    #[derive(Default)]
    struct Fake(Mutex<Vec<String>>);

    impl Transport for Fake {
        fn post_json(
            &self,
            url: &HttpsUrl,
            body: &[u8],
            _max_response: usize,
        ) -> Result<HttpReply, HttpError> {
            self.0
                .lock()
                .map_err(|_| HttpError::InvalidUrl)?
                .push(url.path().to_owned());
            let text = String::from_utf8_lossy(body);
            let answer: &[u8] = if text.contains(r#""type":"spotMeta""#) {
                br#"{"tokens":[{"name":"USDC","szDecimals":8,"weiDecimals":8,"index":0,"tokenId":"0xeb62eee3685fc4c43992febcd9e75443","isCanonical":true,"evmContract":null,"fullName":null}],"universe":[]}"#
            } else if text.contains("spotClearinghouseState") {
                br#"{"balances":[{"coin":"USDC","token":0,"hold":"0.0","total":"14.625485","entryNtl":"0.0"}]}"#
            } else if text.contains("clearinghouseState") {
                br#"{"assetPositions":[],"marginSummary":{"accountValue":"10.5","totalMarginUsed":"0.0","totalNtlPos":"0.0","totalRawUsd":"10.5"},"withdrawable":"10.5","time":1}"#
            } else {
                br#"{"status":"err","response":"Insufficient balance for withdrawal"}"#
            };
            Ok(HttpReply {
                status: 200,
                body: answer.to_vec(),
            })
        }
    }

    #[test]
    fn load_and_submit_through_the_worker() {
        let fake = Fake::default();
        let endpoint = HcEndpoint {
            network: HcNetwork::Testnet,
            api: TESTNET_API.to_owned(),
            lang: yw_core::lang::Lang::Ko,
        };
        let event = run(
            &fake,
            HcRpcJob::Load {
                job: 7,
                endpoint: endpoint.clone(),
                account: Address::from_bytes([1; 20]),
                meta: true,
            },
        );
        let loaded = match event {
            HcEvent::Loaded {
                job: 7,
                meta: Some(Ok(tokens)),
                balances: Ok(balances),
                ..
            } => Some((tokens, balances)),
            _ => None,
        };
        let (tokens, balances) = loaded.unwrap();
        assert_eq!(tokens.len(), 1);
        assert_eq!(balances.spot[0].total, "14.625485");
        assert_eq!(balances.perp.withdrawable, "10.5");
        let event = run(
            &fake,
            HcRpcJob::Submit {
                endpoint,
                nonce: 5,
                body: b"{}".to_vec(),
            },
        );
        assert!(matches!(
            event,
            HcEvent::Submitted { nonce: 5, result: Ok(HcExchangeReply::Err(message)), .. }
                if message.contains("Insufficient")
        ));
        assert_eq!(
            fake.0.lock().unwrap().as_slice(),
            ["/info", "/info", "/info", "/exchange"]
        );
    }

    /// API decimals become smallest units with the fraction truncated at `decimals`; a negative
    /// value counts as zero and text that is not a decimal is refused.
    #[test]
    fn api_units_truncates_the_fraction() {
        let units = |text: &str, decimals: u8| api_units(text, decimals).map(|v| v.to_string());
        assert_eq!(units("14.625485", 6).as_deref(), Some("14625485"));
        assert_eq!(units("1.23456789", 2).as_deref(), Some("123"));
        assert_eq!(units("007.5", 1).as_deref(), Some("75"));
        assert_eq!(units("100", 6).as_deref(), Some("100000000"));
        assert_eq!(units("0.0", 18).as_deref(), Some("0"));
        assert_eq!(units("-1.5", 6).as_deref(), Some("0"));
        assert_eq!(units("abc", 6), None);
    }

    /// 2026-12-13 (A7-12, review F06): `total − hold` at the texts' precision, cut once: never
    /// above the balance; a hold at or above the total leaves zero; an unreadable text leaves
    /// nothing to spend.
    #[test]
    fn api_available_never_rounds_up() {
        let left = |total: &str, hold: &str, decimals: u8| {
            super::api_available(total, hold, decimals).map(|v| v.to_string())
        };
        assert_eq!(
            left("10.00000000", "0.00000125", 6).as_deref(),
            Some("9999998")
        );
        assert_eq!(left("10.0", "0.0", 6).as_deref(), Some("10000000"));
        assert_eq!(left("1.23456789", "0.0", 8).as_deref(), Some("123456789"));
        assert_eq!(left("1.5", "2", 6).as_deref(), Some("0"));
        assert_eq!(left("1.5", "-0.5", 6).as_deref(), Some("1500000"));
        assert_eq!(left("1.5", "abc", 6), None);
        assert_eq!(left("abc", "0", 6), None);
        let long = format!("1.{}", "0".repeat(30));
        assert_eq!(
            left(&long, "0", 6),
            None,
            "more than 19 digits past the action's"
        );
    }
}
