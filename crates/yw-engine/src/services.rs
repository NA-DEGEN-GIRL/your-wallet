//! The platform services the application logic starts its optional network workers from
//! (spec/15 §11.2, §11.4 S4 P2; owner decision O-8): the transport of the LLM explanation
//! (spec/06 §4.1, §9) and the platform parts of the `WalletConnect` relay worker (spec/13 §4, §7),
//! plus the platform word of the relay user agent.
//!
//! [`Services`] is a bundle of factories, not an OS abstraction: nothing here opens a session or
//! a socket by itself. The LLM factory runs only when the `yw-llm` worker starts (on its thread)
//! or when the user presses the connection test (on its thread), so with the feature off no
//! worker makes a transport; only an explicit connection-test press does, with the fixed sample
//! and no user data (spec/06 §2.2, D21). The `WalletConnect` parts are asked for only when the
//! relay worker starts (after an unlock with a project id). Windows: yw-app
//! `app::windows_services` (`WinHTTP` for the LLM, `WsConnector` + `WinHTTP` + CNG P-256 for
//! `WalletConnect`, user agent word `"windows"`).
//!
//! `Debug` of [`Services`] prints which parts are present and the platform word only.
//!
//! 2026-11-20 (spec/15 §11.4 S4 P2): created. Before, `impl App` built these platform values
//! inline in `app_llm.rs` (`explain_transport::factory()`, `WinHttpTransport::new`) and
//! `app_walletconnect.rs` (`WsConnector`, `yw_win::http::Client::new`, `yw_win::cng::p256_verify`,
//! `"windows"`).
//!
//! 2026-11-28 (A3-7 review, spec/15 §8.5): also the one platform fact the approval flow needs
//! before the window exists, [`Services::seen_all`].

use core::fmt;
use std::sync::Arc;

use yw_platform::http::EndpointUrl;

use crate::explain::{LlmTransport, TransportFactory};
use crate::walletconnect::verify::{P256Verify, VerifyHttp};
use crate::walletconnect::worker::RelayConnector;

/// Creates the LLM transport for an endpoint (`None`: no transport; every request then fails
/// with `ExplainError::Network`). Reusable: the worker start and the connection test both call
/// it, each time it is needed. With the feature off no worker calls it; only an explicit
/// connection-test press does (fixed sample, no user data; spec/06 §2.2, D21).
pub type LlmFactory = Arc<dyn Fn(&EndpointUrl) -> Option<Box<dyn LlmTransport>> + Send + Sync>;

/// The platform parts of the `WalletConnect` relay worker (spec/13 §4, §7), asked for once per
/// worker start.
pub trait WcPlatform: Send {
    /// The relay socket connector (Windows: the `WinHTTP` WebSocket).
    fn connector(&self) -> Box<dyn RelayConnector>;
    /// The Verify API HTTP client (`None` when its session cannot be opened: Verify is then
    /// `Unknown`, never a block, spec/13 §7).
    fn verify_http(&self) -> Option<Box<dyn VerifyHttp + Send>>;
    /// The P-256 signature check of Verify v3 attestations (Windows: CNG).
    fn p256(&self) -> P256Verify;
    /// The relay is connected only while the app is in front and unlocked, and an approved
    /// answer goes out through the shell's short foreground service (2026-12-11 A7-2, spec/15
    /// §12.1; Android `true`). Windows keeps the default `false`: connected while there is a
    /// topic, locked or not (spec/13 §8), and nothing of the lifetime is sent.
    fn front_only(&self) -> bool {
        false
    }
}

/// What the platform gives the application logic to start its optional network workers.
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent platform facts the shell sets once (2026-12-07 A4-11: the fourth, \
              `in_app_browser`); no state machine"
)]
pub struct Services {
    /// The LLM explanation transport factory.
    pub llm: LlmFactory,
    /// The `WalletConnect` platform parts (`None`: the relay worker is never started).
    pub walletconnect: Option<Box<dyn WcPlatform>>,
    /// The last word of the relay user agent (`wc-2/rust-yourwallet-{version}/{word}`,
    /// spec/13 §4; Windows `"windows"`).
    pub ua_platform: &'static str,
    /// The platform flag `PlatformFlags::seen_all` of this shell (2026-11-28 A3-7 review,
    /// spec/15 §8.5; Android `true`, Windows `false`): its approval window is laid out from its
    /// monospace columns and reports them with `ApprovalSignal::Metrics` and the regions seen
    /// with `ApprovalSignal::Seen`. Every approval flow is then opened with the "모두 본 뒤 arm"
    /// rule on and never arms before the window's first `Metrics`
    /// (`ApprovalSession::await_display_facts`). 2026-11-28 (A3-9 review, spec/15 §8.6 (c)):
    /// and its High holds complete only at their release
    /// (`ApprovalSession::complete_holds_at_release`; the touch map judges a release by its own
    /// event times). Only narrows; not in `Debug`.
    pub seen_all: bool,
    /// Fingerprint unlock may be offered (2026-12-04 A5-4, spec/15 §6.1; Android `true`,
    /// Windows `false`): the settings card `지문 잠금 해제` and the lock screen's fingerprint
    /// button exist only then, and the wallet sends no fingerprint job otherwise (the key
    /// worker's platform decides the rest: an unmeasured device answers "unavailable"). Not in
    /// `Debug`.
    pub biometrics: bool,
    /// The localhost toggle lasts one process (2026-12-06 A4-8b, spec/15 §18 106 (9), spec/05
    /// §4.6; Android `true`, Windows `false`): the wallet starts with it off whatever
    /// `settings.json` says, and the grants of `http` (loopback) sites end when it is turned off
    /// and at every unlock while it is off — so a loopback site connected in one session is not
    /// connected in the next, when another app may hold its port. Only narrows; not in `Debug`.
    pub session_localhost: bool,
    /// The shell has the in-app browser (2026-12-07 A4-11, spec/15 §7.1, §7.4; Android `true`,
    /// Windows `false`): the browser opens only after its first-run notice was acknowledged
    /// (`Effect::OpenBrowser`, and `Effect::OpenUrl` for an explorer link, wait behind it), and
    /// the bookmarks exist. Windows opens explorer links with `explorer.exe` as before and never
    /// draws a notice or a bookmark. Not in `Debug`.
    pub in_app_browser: bool,
    /// A card signing job is one tap (2026-12-08 A6-2, spec/15 §10, spec/10 §9.2; Android
    /// `true`, Windows `false`): the card source waits for the person's card inside the job
    /// (`yubikey::CardSource::one_tap`). The card step then reads no card before the PIN (no
    /// counters read, which would be a tap of its own), its prompt says to hold the card until
    /// it is done, the approval badge says `NFC 탭 1회`, and a step whose site's request ended
    /// while its job waits for the card asks the job to stop (`KeyQueue::stop_card`). Windows
    /// is unchanged. Not in `Debug`.
    pub card_tap: bool,
    /// The NFC signing switch the shell's card source reads (2026-12-09 A6-4, spec/15 §10, §18
    /// 66, 116; Android `Some`, Windows `None`): the wallet sets it from the sealed meta's
    /// `android_card_nfc` while unlocked and clears it at every lock (`Wallet::card_nfc_sync`);
    /// with `None` nothing of NFC signing is drawn. Off by default. Not in `Debug`.
    pub card_nfc: Option<crate::yubikey::NfcSwitch>,
    /// The AI explanation may use a loopback `http://` endpoint (2026-12-12 A7-5, spec/15 §1 13,
    /// §12, §18 57, D8; Windows `true`, Android `false`: any app on a phone can listen on a
    /// loopback port). With `false` the S15 `저장` refuses a loopback endpoint (and every other
    /// invalid one) with the fixed text `app_llm::text::HTTPS_ONLY`, and one already saved (a
    /// `settings.json` written outside the app) is not used: no worker starts, the connection
    /// test sends nothing, turning the feature on is refused and the status says it is not used.
    /// Only narrows; not in `Debug`.
    pub loopback_ai: bool,
}

impl Services {
    /// A one-shot [`TransportFactory`] for `ExplainService::start` over [`Self::llm`] (called on
    /// the `yw-llm` thread when the service starts).
    #[must_use]
    pub fn llm_factory(&self) -> TransportFactory {
        let llm = Arc::clone(&self.llm);
        Box::new(move |endpoint: &EndpointUrl| llm(endpoint))
    }
}

impl fmt::Debug for Services {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Services")
            .field("walletconnect", &self.walletconnect.is_some())
            .field("ua_platform", &self.ua_platform)
            .finish_non_exhaustive()
    }
}
