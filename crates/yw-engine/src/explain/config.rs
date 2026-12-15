//! `llm_explain` settings rules, the request configuration and the privacy notice (spec/06 §2).
//!
//! The settings object itself (`crate::settings::LlmSettings`) is plain data; this module decides
//! whether it is usable. A feature that is switched on but has an invalid endpoint or model, or
//! whose accepted notice is older than [`PRIVACY_NOTICE_VERSION`], counts as off (no request).

use yw_core::lang::Lang;
use yw_core::secret::Zeroizing;
use yw_platform::http::EndpointUrl;

use super::{ExplainError, text};
use crate::settings::LlmSettings;

/// The privacy notice version that enabling stores (§2.2). Bump it when the text changes.
pub const PRIVACY_NOTICE_VERSION: u32 = 2;
/// Longest endpoint URL (bytes).
pub const ENDPOINT_MAX_BYTES: usize = 2_048;
/// Longest model name.
pub const MODEL_MAX_BYTES: usize = 128;
/// Longest API key.
pub const API_KEY_MAX_BYTES: usize = 512;
/// Largest `max_tokens`.
pub const MAX_TOKENS_LIMIT: u16 = 4_096;
/// What the connection test and `켜기` say when the stored key is bound to another endpoint host
/// (spec/06 §2.1): the key is not sent until it is entered again for the current endpoint.
pub const KEY_REENTER_TEXT: yw_core::lang::Text = text::KEY_REENTER;
/// The host of the `OpenAI` API itself: the request never carries `max_tokens` there (its
/// reasoning models reject it with HTTP 400; spec/06 §4.1, 2026-11-11).
pub const OPENAI_HOST: &str = "api.openai.com";
/// Anthropic's `OpenAI`-compatible layer (S15 note: `json_schema` only, `reasoning_effort`
/// ignored).
pub const ANTHROPIC_HOST: &str = "api.anthropic.com";

/// `response_format` (§4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseFormatMode {
    /// `{"type":"json_schema", …}` with the strict schema (default).
    JsonSchema,
    /// `{"type":"json_object"}`.
    JsonObject,
}

impl ResponseFormatMode {
    /// Settings string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::JsonSchema => "json_schema",
            Self::JsonObject => "json_object",
        }
    }

    /// Parses the settings string.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "json_schema" => Some(Self::JsonSchema),
            "json_object" => Some(Self::JsonObject),
            _ => None,
        }
    }
}

/// `reasoning_effort` (§4.1, 2026-11-11): sent only when set (`None` in the settings = not sent).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReasoningEffort {
    /// `"low"`.
    Low,
    /// `"medium"`.
    Medium,
    /// `"high"`.
    High,
}

impl ReasoningEffort {
    /// Settings and request string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    /// Parses the settings string.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            _ => None,
        }
    }
}

/// A validated endpoint: the URL, its display host (`host[:port]`) and whether it is loopback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// URL.
    pub url: EndpointUrl,
    /// `host[:port]`, lowercase (display and log only; the path is never shown or logged).
    pub host: String,
    /// `http://127.0.0.1|localhost|[::1]`.
    pub loopback: bool,
}

impl Endpoint {
    /// The host without `:port` (`[::1]` keeps its brackets).
    #[must_use]
    pub fn host_name(&self) -> &str {
        match self.host.rsplit_once(':') {
            Some((name, port)) if !port.contains(']') => name,
            _ => &self.host,
        }
    }

    /// The `OpenAI` API itself (`api.openai.com`, any port): `max_tokens` is never sent there.
    #[must_use]
    pub fn is_openai(&self) -> bool {
        !self.loopback && self.host_name() == OPENAI_HOST
    }

    /// Anthropic's `OpenAI`-compatible layer (`api.anthropic.com`, any port).
    #[must_use]
    pub fn is_anthropic(&self) -> bool {
        !self.loopback && self.host_name() == ANTHROPIC_HOST
    }

    /// Whether the endpoint names the device it runs on (2026-12-12 A7-5 review, spec/15 §12,
    /// §18 125 (1), D8): a loopback `http://` one, or an `https://` one whose host
    /// [`local_host`] names this device. A shell without loopback AI (`Services::loopback_ai`,
    /// Android) refuses both: any app there can listen on a loopback port, and a TLS check
    /// against the system CAs would be the only thing left between it and the request.
    #[must_use]
    pub fn names_this_device(&self) -> bool {
        self.loopback || local_host(self.host_name())
    }
}

/// Whether an `https://` host (lowercase, an IPv6 literal in brackets, no port) names the device
/// it runs on (2026-12-12 A7-5 review, [`Endpoint::names_this_device`]): `localhost` or a
/// `*.localhost` name (one trailing dot allowed), an IPv4 literal in 127.0.0.0/8 or 0.0.0.0/8,
/// any other host of numeric labels only that is not a plain dotted quad (`127.1`, `2130706433`,
/// `0x7f.1`: a resolver may read it as a loopback address), or an IPv6 literal that is loopback,
/// unspecified, holds such an IPv4 address or does not parse. Fails closed. A name that only
/// resolves to a loopback address is not seen here (no lookup is made); there TLS against the
/// system CAs is the only barrier (spec/15 §2.4).
#[must_use]
pub fn local_host(host: &str) -> bool {
    fn local_v4(ip: std::net::Ipv4Addr) -> bool {
        let [first, ..] = ip.octets();
        first == 127 || first == 0
    }
    if let Some(literal) = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        return literal.parse::<std::net::Ipv6Addr>().ok().is_none_or(|ip| {
            ip.is_loopback() || ip.is_unspecified() || ip.to_ipv4().is_some_and(local_v4)
        });
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    if name == "localhost" || name.ends_with(".localhost") {
        return true;
    }
    let numeric = name.split('.').all(|label| {
        !label.is_empty()
            && (label.bytes().all(|byte| byte.is_ascii_digit())
                || label
                    .strip_prefix("0x")
                    .is_some_and(|hex| hex.bytes().all(|byte| byte.is_ascii_hexdigit())))
    });
    numeric && name.parse::<std::net::Ipv4Addr>().ok().is_none_or(local_v4)
}

/// The S15 hint for a typed endpoint draft that looks like a URL but whose path does not end in
/// `/chat/completions` (e.g. `…/v1/responses`, which answers HTTP 404). Only a hint:
/// [`parse_endpoint`] stays the rule that `저장` applies.
#[must_use]
pub fn endpoint_path_hint(text: &str) -> bool {
    let text = text.trim();
    let path = text.split(['?', '#']).next().unwrap_or(text);
    (text.starts_with("https://") || text.starts_with("http://"))
        && !path.ends_with("/chat/completions")
}

/// What the provider card says about the endpoint draft (2026-11-11). The card is drawn again
/// when this changes while typing. 2026-11-22 (spec/15 §11.4 S4d E0a): was yw-app
/// `ui::screens_llm::DraftNotes` (the wallet's endpoint edit compares them).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DraftNotes {
    /// Looks like a URL but the path does not end in `/chat/completions` (a hint, not a rule).
    pub path_hint: bool,
    /// `api.openai.com`: `max_tokens` is never sent.
    pub openai: bool,
    /// `api.anthropic.com`: `json_schema` only, `reasoning_effort` ignored.
    pub anthropic: bool,
}

impl DraftNotes {
    /// The notes of an endpoint draft.
    #[must_use]
    pub fn of(text: &str) -> Self {
        let endpoint = parse_endpoint(text.trim());
        Self {
            path_hint: endpoint_path_hint(text),
            openai: endpoint.as_ref().is_some_and(Endpoint::is_openai),
            anthropic: endpoint.as_ref().is_some_and(Endpoint::is_anthropic),
        }
    }
}

/// Validates an endpoint string (§2.1, D21): ASCII 1–2048 bytes, `https://<host>[:port]<path>` or
/// `http://(127.0.0.1|localhost|[::1])[:port]<path>`, the path ending in `/chat/completions`, no
/// userinfo, query or fragment.
#[must_use]
pub fn parse_endpoint(text: &str) -> Option<Endpoint> {
    if text.is_empty()
        || text.len() > ENDPOINT_MAX_BYTES
        || !text.is_ascii()
        || text.contains(['@', '?', '#'])
    {
        return None;
    }
    let (rest, loopback) = if let Some(rest) = text.strip_prefix("https://") {
        (rest, false)
    } else if let Some(rest) = text.strip_prefix("http://") {
        (rest, true)
    } else {
        return None;
    };
    let slash = rest.find('/')?;
    let (authority, path) = rest.split_at(slash);
    if authority.is_empty() || !path.ends_with("/chat/completions") {
        return None;
    }
    let url = EndpointUrl::parse(text).ok()?;
    let matches_kind = matches!(
        (&url, loopback),
        (EndpointUrl::Https(_), false) | (EndpointUrl::Loopback(_), true)
    );
    matches_kind.then(|| Endpoint {
        url,
        host: authority.to_ascii_lowercase(),
        loopback,
    })
}

/// `^[A-Za-z0-9._:/@+-]{1,128}$` (§2.1).
#[must_use]
pub fn valid_model(text: &str) -> bool {
    (1..=MODEL_MAX_BYTES).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:/@+-".contains(&byte))
}

/// API key: 0x21–0x7E, 1–512 bytes (§2.1).
#[must_use]
pub fn valid_api_key(text: &str) -> bool {
    (1..=API_KEY_MAX_BYTES).contains(&text.len())
        && text.bytes().all(|byte| (0x21..=0x7E).contains(&byte))
}

/// (2026-12-16: the switch used to show the saved bit even after a notice change.)
/// A saved request to enable AI counts only with consent to the current notice.
pub(crate) fn enabled_with_consent(settings: &LlmSettings) -> bool {
    settings.enabled && settings.privacy_notice_version >= u64::from(PRIVACY_NOTICE_VERSION)
}

/// Whether the settings ask for explanations and can make them (§2.1 first bullet).
#[must_use]
pub fn effectively_enabled(settings: &LlmSettings) -> bool {
    enabled_with_consent(settings)
        && parse_endpoint(&settings.endpoint).is_some()
        && valid_model(&settings.model)
}

/// The `{host}` phrase of the notice and the settings status: loopback endpoints read
/// "이 PC의 로컬 서버(host)" / "the local server on this PC (host)".
#[must_use]
pub fn host_phrase(lang: Lang, endpoint: &Endpoint) -> String {
    if endpoint.loopback {
        text::LOCAL_HOST.fill(lang, [&endpoint.host])
    } else {
        endpoint.host.clone()
    }
}

/// The privacy notice of §2.2 for `endpoint` (version [`PRIVACY_NOTICE_VERSION`]; the English
/// text is the same notice, so it has the same version).
#[must_use]
pub fn privacy_notice(lang: Lang, endpoint: &Endpoint) -> String {
    let host = host_phrase(lang, endpoint);
    [
        text::NOTICE_1.fill(lang, [&host]),
        text::NOTICE_2.get(lang).to_owned(),
        text::NOTICE_3.get(lang).to_owned(),
        text::NOTICE_4.get(lang).to_owned(),
        text::NOTICE_5.get(lang).to_owned(),
        text::NOTICE_6.get(lang).to_owned(),
        text::NOTICE_7.get(lang).to_owned(),
        text::NOTICE_8.get(lang).to_owned(),
    ]
    .join("\n")
}

/// A validated model name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelName(String);

impl ModelName {
    /// Validates.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        valid_model(text).then(|| Self(text.to_owned()))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The LLM API key (`apikeys.dpapi` entry `llm`) and the endpoint `host[:port]` it is bound to
/// (`llm:host`, spec/06 §2.1). Not a wallet secret (D10), but never shown, logged or formatted:
/// `Debug` prints `ApiKey([REDACTED])`.
pub struct ApiKey {
    key: Zeroizing<String>,
    host: String,
}

impl ApiKey {
    /// Validates and copies `text`, bound to the endpoint `host` (`host[:port]`, compared
    /// case-insensitively).
    #[must_use]
    pub fn parse(text: &str, host: &str) -> Option<Self> {
        if !valid_api_key(text) || host.is_empty() {
            return None;
        }
        let mut owned = Zeroizing::new(String::with_capacity(text.len()));
        owned.push_str(text);
        Some(Self {
            key: owned,
            host: host.to_ascii_lowercase(),
        })
    }

    /// The endpoint `host[:port]` the key is bound to.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The `Authorization` header value `Bearer <key>` in a wiping string, only for a request to
    /// the bound host (`None` for any other `host`: the key is never attached there).
    #[must_use]
    pub fn bearer_for(&self, host: &str) -> Option<Zeroizing<String>> {
        if !self.host.eq_ignore_ascii_case(host) {
            return None;
        }
        let mut value = Zeroizing::new(String::with_capacity(self.key.len().saturating_add(7)));
        value.push_str("Bearer ");
        value.push_str(&self.key);
        Some(value)
    }
}

impl core::fmt::Debug for ApiKey {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("ApiKey([REDACTED])")
    }
}

/// The stored key as `apikeys.dpapi` holds it: the key and the host it is bound to (`None`: an
/// older version's key that could not be bound yet).
#[derive(Clone, Copy)]
pub struct StoredKey<'a> {
    /// The key text.
    pub key: &'a str,
    /// The bound endpoint `host[:port]`.
    pub host: Option<&'a str>,
}

impl core::fmt::Debug for StoredKey<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("StoredKey")
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

/// Everything one request needs (§9 `LlmConfig`).
#[derive(Debug)]
pub struct LlmConfig {
    endpoint: Endpoint,
    model: ModelName,
    api_key: Option<ApiKey>,
    key_withheld: bool,
    response_format: ResponseFormatMode,
    max_tokens: u16,
    reasoning_effort: Option<ReasoningEffort>,
}

impl LlmConfig {
    /// Builds the configuration from parts. A key bound to another host than `endpoint` is
    /// dropped (never attached) and the configuration records it ([`LlmConfig::key_withheld`]).
    #[must_use]
    pub fn new(
        endpoint: Endpoint,
        model: ModelName,
        api_key: Option<ApiKey>,
        response_format: ResponseFormatMode,
        max_tokens: u16,
    ) -> Self {
        let key_withheld = api_key
            .as_ref()
            .is_some_and(|key| !key.host().eq_ignore_ascii_case(&endpoint.host));
        let api_key = api_key.filter(|_| !key_withheld);
        Self {
            endpoint,
            model,
            api_key,
            key_withheld,
            response_format,
            max_tokens,
            reasoning_effort: None,
        }
    }

    /// Sets `reasoning_effort` (`None` = not sent).
    #[must_use]
    pub const fn with_reasoning_effort(mut self, effort: Option<ReasoningEffort>) -> Self {
        self.reasoning_effort = effort;
        self
    }

    /// From the settings (the `enabled` flag and the notice are not checked here: the
    /// connection test runs before consent, §2.2). A stored key bound to another endpoint host
    /// (or to none) is not used: the configuration has no key and
    /// [`LlmConfig::key_withheld`] is set (spec/06 §2.1).
    ///
    /// # Errors
    ///
    /// [`ExplainError::NotConfigured`] when the endpoint, model or stored key is invalid.
    pub fn from_settings(
        settings: &LlmSettings,
        key: Option<StoredKey<'_>>,
    ) -> Result<Self, ExplainError> {
        let endpoint = parse_endpoint(&settings.endpoint).ok_or(ExplainError::NotConfigured)?;
        let model = ModelName::parse(&settings.model).ok_or(ExplainError::NotConfigured)?;
        let mut withheld = false;
        let api_key = match key {
            Some(stored) => {
                if !valid_api_key(stored.key) {
                    return Err(ExplainError::NotConfigured);
                }
                match stored.host {
                    Some(host) if host.eq_ignore_ascii_case(&endpoint.host) => {
                        ApiKey::parse(stored.key, host)
                    }
                    _ => {
                        withheld = true;
                        None
                    }
                }
            }
            None => None,
        };
        let response_format = ResponseFormatMode::parse(&settings.response_format)
            .unwrap_or(ResponseFormatMode::JsonSchema);
        let max_tokens = u16::try_from(settings.max_tokens)
            .ok()
            .filter(|tokens| *tokens <= MAX_TOKENS_LIMIT)
            .unwrap_or(0);
        let mut config = Self::new(endpoint, model, api_key, response_format, max_tokens)
            .with_reasoning_effort(settings.reasoning_effort);
        config.key_withheld |= withheld;
        Ok(config)
    }

    /// Whether a stored key exists but is bound to another endpoint host (or to none), so it is
    /// not sent; the connection test and `켜기` then ask for the key again
    /// ([`KEY_REENTER_TEXT`]).
    #[must_use]
    pub const fn key_withheld(&self) -> bool {
        self.key_withheld
    }

    /// The endpoint URL.
    #[must_use]
    pub const fn endpoint(&self) -> &EndpointUrl {
        &self.endpoint.url
    }

    /// The validated endpoint.
    #[must_use]
    pub const fn endpoint_info(&self) -> &Endpoint {
        &self.endpoint
    }

    /// `host[:port]`.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.endpoint.host
    }

    /// Model name.
    #[must_use]
    pub fn model(&self) -> &str {
        self.model.as_str()
    }

    /// The key, if stored and bound to this endpoint's host.
    #[must_use]
    pub const fn api_key(&self) -> Option<&ApiKey> {
        self.api_key.as_ref()
    }

    /// `response_format`.
    #[must_use]
    pub const fn response_format(&self) -> ResponseFormatMode {
        self.response_format
    }

    /// `max_tokens` as set (0 = not sent).
    #[must_use]
    pub const fn max_tokens(&self) -> u16 {
        self.max_tokens
    }

    /// The `max_tokens` the request carries: `None` when the setting is 0 or the endpoint is
    /// [`OPENAI_HOST`] (spec/06 §4.1, 2026-11-11).
    #[must_use]
    pub fn sent_max_tokens(&self) -> Option<u16> {
        (self.max_tokens > 0 && !self.endpoint.is_openai()).then_some(self.max_tokens)
    }

    /// `reasoning_effort` (`None` = not sent).
    #[must_use]
    pub const fn reasoning_effort(&self) -> Option<ReasoningEffort> {
        self.reasoning_effort
    }
}

#[cfg(test)]
mod tests {
    use yw_core::lang::Lang;

    use super::{
        LlmConfig, PRIVACY_NOTICE_VERSION, ReasoningEffort, effectively_enabled,
        endpoint_path_hint, local_host, parse_endpoint, privacy_notice, valid_api_key, valid_model,
    };
    use crate::settings::LlmSettings;

    /// 2026-12-12 A7-5 review (spec/15 §18 125 (1), D8): the endpoints that name this device,
    /// `http://` and `https://`, and the public ones that do not.
    #[test]
    fn endpoints_that_name_this_device() {
        for local in [
            "http://127.0.0.1:11434/v1/chat/completions",
            "http://localhost/v1/chat/completions",
            "http://[::1]:1234/v1/chat/completions",
            "https://localhost:8443/v1/chat/completions",
            "https://localhost./v1/chat/completions",
            "https://lab.localhost/v1/chat/completions",
            "https://127.0.0.1:8443/v1/chat/completions",
            "https://127.9.9.9/v1/chat/completions",
            "https://0.0.0.0/v1/chat/completions",
            "https://127.1/v1/chat/completions",
            "https://2130706433/v1/chat/completions",
            "https://0x7f.1/v1/chat/completions",
            "https://0x7f000001/v1/chat/completions",
            "https://[::1]:8443/v1/chat/completions",
            "https://[::]/v1/chat/completions",
            "https://[::ffff:127.0.0.1]/v1/chat/completions",
            "https://[::127.0.0.1]/v1/chat/completions",
        ] {
            let endpoint = parse_endpoint(local).expect("parses");
            assert!(endpoint.names_this_device(), "{local}");
        }
        for public in [
            "https://api.openai.com/v1/chat/completions",
            "https://mock.test/llm/v1/chat/completions",
            "https://8.8.8.8/v1/chat/completions",
            "https://10.0.2.2:8443/v1/chat/completions",
            "https://0xdead.example.com/v1/chat/completions",
            "https://localhost.example.com/v1/chat/completions",
            "https://[2001:db8::1]/v1/chat/completions",
            "https://[::ffff:8.8.8.8]/v1/chat/completions",
        ] {
            let endpoint = parse_endpoint(public).expect("parses");
            assert!(!endpoint.names_this_device(), "{public}");
        }
        assert!(
            local_host("[zz]"),
            "an IPv6 literal that does not parse fails closed"
        );
    }

    #[test]
    fn e12_endpoint_rules() {
        for bad in [
            "ftp://api.example.org/v1/chat/completions",
            "http://example.com/v1/chat/completions",
            "https://u@api.example.org/v1/chat/completions",
            "https://api.example.org/v1/chat/completions?x=1",
            "https://api.example.org/v1/chat/completions#frag",
            "https://api.example.org/v1/completions",
            "https://api.example.org",
            "http://127.0.0.2:11434/v1/chat/completions",
            "",
        ] {
            assert!(parse_endpoint(bad).is_none(), "{bad}");
        }
        let local = parse_endpoint("http://127.0.0.1:11434/v1/chat/completions").unwrap();
        assert!(local.loopback);
        assert_eq!(local.host, "127.0.0.1:11434");
        let remote = parse_endpoint("https://API.Example.org/v1/chat/completions").unwrap();
        assert!(!remote.loopback);
        assert_eq!(remote.host, "api.example.org");
        assert!(parse_endpoint("http://localhost/v1/chat/completions").is_some());
        assert!(parse_endpoint("http://[::1]:8080/chat/completions").is_some());
        // Host recognition (2026-11-11): the host name with any port, never a loopback server.
        let host = |text: &str| parse_endpoint(text).unwrap();
        assert!(host("https://API.OpenAI.com/v1/chat/completions").is_openai());
        assert!(host("https://api.openai.com:443/v1/chat/completions").is_openai());
        assert!(!host("https://api.openai.com.example.org/v1/chat/completions").is_openai());
        assert!(!host("https://openrouter.ai/api/v1/chat/completions").is_openai());
        assert!(host("https://api.anthropic.com/v1/chat/completions").is_anthropic());
        assert_eq!(
            host("http://[::1]:8080/chat/completions").host_name(),
            "[::1]"
        );
        assert_eq!(host("http://[::1]/chat/completions").host_name(), "[::1]");
        // The S15 path hint (not a rule).
        assert!(endpoint_path_hint("https://api.openai.com/v1/responses"));
        assert!(endpoint_path_hint("https://api.openai.com/v1"));
        assert!(!endpoint_path_hint(
            "https://api.openai.com/v1/chat/completions"
        ));
        assert!(!endpoint_path_hint(
            " https://h.example/v1/chat/completions?x=1 "
        ));
        assert!(!endpoint_path_hint(""));
        assert!(!endpoint_path_hint("api.openai"));
    }

    #[test]
    fn model_key_and_effective_state() {
        assert!(valid_model("gpt-4o-mini"));
        assert!(valid_model("qwen2.5:7b-instruct"));
        assert!(!valid_model("a b"));
        assert!(!valid_model(&"a".repeat(129)));
        assert!(valid_api_key("test-key-1"));
        assert!(!valid_api_key("has space"));
        assert!(!valid_api_key(""));
        let mut settings = LlmSettings {
            enabled: true,
            endpoint: "https://api.example.org/v1/chat/completions".to_owned(),
            model: "m".to_owned(),
            privacy_notice_version: u64::from(PRIVACY_NOTICE_VERSION),
            ..LlmSettings::default()
        };
        assert!(effectively_enabled(&settings));
        // Version 1 named the recovery words differently. It no longer authorizes a request.
        settings.privacy_notice_version = 1;
        assert!(!effectively_enabled(&settings));
        settings.privacy_notice_version = 0;
        assert!(!effectively_enabled(&settings));
        settings.privacy_notice_version = u64::from(PRIVACY_NOTICE_VERSION);
        settings.model.clear();
        assert!(!effectively_enabled(&settings));
        assert!(!effectively_enabled(&LlmSettings::default()));
        assert!(LlmConfig::from_settings(&LlmSettings::default(), None).is_err());
        settings.model = "m".to_owned();
        settings.reasoning_effort = Some(ReasoningEffort::Medium);
        let config = LlmConfig::from_settings(&settings, None).unwrap();
        assert_eq!(config.reasoning_effort(), Some(ReasoningEffort::Medium));
        for effort in [
            ReasoningEffort::Low,
            ReasoningEffort::Medium,
            ReasoningEffort::High,
        ] {
            assert_eq!(ReasoningEffort::parse(effort.as_str()), Some(effort));
        }
        assert_eq!(ReasoningEffort::parse("minimal"), None);
    }

    #[test]
    fn notice_names_the_host() {
        let remote = parse_endpoint("https://api.example.org/v1/chat/completions").unwrap();
        let text = privacy_notice(Lang::Ko, &remote);
        assert!(text.starts_with("AI 설명을 켜면 dApp 요청마다 다음 정보가 api.example.org(으)로"));
        assert!(text.contains("복구 단어·개인키·비밀번호·RPC 주소(토큰)는 보내지 않습니다."));
        let local = parse_endpoint("http://127.0.0.1:11434/v1/chat/completions").unwrap();
        assert!(
            privacy_notice(Lang::Ko, &local).contains("이 PC의 로컬 서버(127.0.0.1:11434)(으)로")
        );
        // spec/14: the English notice names the same host and has no Hangul.
        let english = privacy_notice(Lang::En, &local);
        assert!(english.starts_with(
            "When AI explanations are on, the following is sent to the local server on this PC (127.0.0.1:11434)"
        ));
        assert_eq!(english.lines().count(), 8);
        assert!(!yw_core::lang::has_hangul(&english));
    }
}
