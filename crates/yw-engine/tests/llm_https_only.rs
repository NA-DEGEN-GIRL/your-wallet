//! The AI explanation on a shell that takes `https://` endpoints only (2026-12-12 A7-5, spec/15
//! §1 13, §12, §18 57, D8; `Services::loopback_ai` `false`, Android): `저장` refuses a loopback
//! (or any invalid) endpoint with the fixed text, a loopback endpoint already in the settings (a
//! `settings.json` written outside the app) starts no worker, sends no connection test and cannot
//! be turned on, and the status says it is not used (since the A7-5 review, the same day: why,
//! and an `https://` endpoint naming this device the same way). With the feature off nothing calls the
//! transport factory. Windows (`loopback_ai` `true`) keeps the loopback endpoint as before. The
//! wallet alone: no window, file or network (the factory counts and gives no transport).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use yw_core::lang::Lang;
use yw_core::vault::FileKind;
use yw_engine::apikeys::ApiKeys;
use yw_engine::app_store::{AppStore, SealedRead};
use yw_engine::cmd::{Cmd, CorePress, LlmPress, Press};
use yw_engine::events::EventQueue;
use yw_engine::explain::PRIVACY_NOTICE_VERSION;
use yw_engine::form::{EditField, PressInput};
use yw_engine::screen::SettingsSection;
use yw_engine::screen::facts::{PipeStatus, PlatformFlags, ScreenFacts};
use yw_engine::screen::model::Item;
use yw_engine::services::Services;
use yw_engine::settings::Settings;
use yw_engine::testkit::WalletTestExt;
use yw_engine::wallet::app_llm::text;
use yw_engine::wallet::{AppMode, Confirm, Screen, Wallet};

const LOOPBACK: &str = "http://127.0.0.1:11434/v1/chat/completions";
const HTTPS: &str = "https://llm.example.test/v1/chat/completions";
/// 2026-12-12 A7-5 review: an `https://` endpoint whose host names this device.
const LOCAL_HTTPS: &str = "https://localhost:8443/v1/chat/completions";

struct TestClock(AtomicU64);

impl yw_platform::clock::Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }

    fn now_unix_ms(&self) -> u64 {
        1_800_000_000_000 + self.now_ms()
    }

    fn sleep_ms(&self, _ms: u64) {}
}

struct NoFiles {
    writable: bool,
}

impl AppStore for NoFiles {
    fn write_settings(&self, _json: &[u8]) -> bool {
        self.writable
    }

    fn read_sealed_keys(&self) -> SealedRead {
        SealedRead::NotFound
    }

    fn write_sealed_keys(&self, _plain: &[u8]) -> bool {
        true
    }

    fn vault_file_info(&self) -> Option<(u64, u64)> {
        None
    }

    fn prev_exists(&self, _kind: FileKind) -> bool {
        false
    }

    fn reset_candidates(&self, _include_settings: bool) -> Vec<String> {
        Vec::new()
    }
}

struct Facts;

impl ScreenFacts for Facts {
    fn local_wall_ms(&self, unix_ms: u64) -> Option<u64> {
        Some(unix_ms)
    }

    fn data_dir(&self) -> String {
        "data".to_owned()
    }

    fn rpc_json_present(&self) -> bool {
        false
    }

    fn extension_dir(&self) -> Option<String> {
        None
    }

    fn expected_extension_dir(&self) -> Option<String> {
        None
    }

    fn pipe(&self) -> PipeStatus {
        PipeStatus {
            server: false,
            error: None,
        }
    }

    fn version_text(&self, _lang: Lang) -> String {
        "test".to_owned()
    }

    fn flags(&self) -> PlatformFlags {
        PlatformFlags::WINDOWS
    }

    fn protection(&self) -> Option<yw_engine::screen::facts::DeviceProtection> {
        None
    }
}

/// An unlocked wallet with no workers on S15 `AI 설명`, its settings checked against the meta
/// snapshot (so an effectively-on feature would start its worker), with an events queue; the
/// factory counts its calls and gives no transport.
fn make(loopback_ai: bool, settings: Settings) -> (Wallet, Arc<AtomicUsize>) {
    make_with_store(loopback_ai, settings, true)
}

fn make_with_store(
    loopback_ai: bool,
    settings: Settings,
    writable: bool,
) -> (Wallet, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    let clock = Arc::new(TestClock(AtomicU64::new(1_000_000)));
    let mut wallet = Wallet::new(
        Box::new(NoFiles { writable }),
        Services {
            llm: Arc::new(move |_endpoint| {
                counted.fetch_add(1, Ordering::SeqCst);
                None
            }),
            walletconnect: None,
            ua_platform: "test",
            touch_approval: !loopback_ai,
            biometrics: false,
            session_localhost: false,
            in_app_browser: false,
            card_tap: false,
            card_nfc: None,
            loopback_ai,
        },
        true,
        settings,
        ApiKeys::default(),
        clock,
        1_000_000,
    );
    wallet.mode = AppMode::Unlocked {
        alt_passphrase: false,
    };
    wallet.events = Some(Arc::new(EventQueue::new(Box::new(|| {}))));
    wallet.set_settings_verified(true);
    press(&mut wallet, LlmPress::SectionAi);
    assert_eq!(wallet.screen, Screen::Settings(SettingsSection::Ai));
    (wallet, calls)
}

fn press(wallet: &mut Wallet, press: impl Into<Press>) {
    wallet.on_cmd(Cmd::Press {
        press: press.into(),
        input: PressInput::default(),
    });
    while wallet.next_effect().is_some() {}
}

fn edit(wallet: &mut Wallet, field: EditField, value: &str) {
    let _ = wallet.screen(&Facts);
    wallet.on_cmd(Cmd::Rendered { focus: None });
    wallet.on_cmd(Cmd::Edit {
        field,
        text: yw_core::secret::Zeroizing::new(value.to_owned()),
    });
    while wallet.next_effect().is_some() {}
}

fn message(wallet: &Wallet) -> Option<(String, bool)> {
    wallet.llm_ui.message.clone()
}

/// A settings file whose AI explanation is on with `endpoint` (as written outside the app).
fn on_with(endpoint: &str) -> Settings {
    let mut settings = Settings::default();
    settings.llm_explain.enabled = true;
    endpoint.clone_into(&mut settings.llm_explain.endpoint);
    "mock-model".clone_into(&mut settings.llm_explain.model);
    settings.llm_explain.privacy_notice_version = u64::from(PRIVACY_NOTICE_VERSION);
    settings
}

fn switch(wallet: &Wallet) -> Option<bool> {
    wallet.screen(&Facts).iter().find_map(|item| match item {
        Item::Row(row) => row
            .iter()
            .find(|ctl| ctl.sends(LlmPress::Enable(None).into()))
            .and_then(|ctl| ctl.checked),
        _ => None,
    })
}

#[test]
fn old_consent_needs_a_fresh_check_and_confirmation() {
    use yw_engine::testkit::screen::llm::text as labels;
    for lang in Lang::ALL {
        let mut old = on_with(HTTPS);
        old.language = lang;
        old.llm_explain.privacy_notice_version = 1;
        let (mut wallet, calls) = make(false, old);
        wallet.llm_reconfigure();
        assert_eq!(switch(&wallet), Some(false));
        assert!(wallet.screen(&Facts).iter().any(
            |item| matches!(item, Item::Text(line) if line == labels::STATUS_RECONFIRM.get(lang))
        ));
        press(&mut wallet, LlmPress::Enable(Some(true)));
        assert_eq!(wallet.screen, Screen::Confirm(Confirm::LlmOn));
        press(&mut wallet, LlmPress::NoticeCheck(Some(true)));
        press(&mut wallet, CorePress::ConfirmNo);
        assert_eq!(switch(&wallet), Some(false));
        press(&mut wallet, LlmPress::Enable(Some(true)));
        press(&mut wallet, CorePress::ConfirmYes);
        assert_eq!(wallet.screen, Screen::Confirm(Confirm::LlmOn));
        press(&mut wallet, LlmPress::NoticeCheck(Some(true)));
        assert_eq!(wallet.settings.llm_explain.privacy_notice_version, 1);
        assert!(!wallet.llm_running());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        press(&mut wallet, CorePress::ConfirmYes);
        assert_eq!(
            wallet.settings.llm_explain.privacy_notice_version,
            u64::from(PRIVACY_NOTICE_VERSION)
        );
        assert_eq!(switch(&wallet), Some(true));
        assert!(wallet.llm_running());
        wallet.llm_shutdown();
    }
}

#[test]
fn failed_reconfirmation_write_leaves_ai_off() {
    let mut old = on_with(HTTPS);
    old.llm_explain.privacy_notice_version = 1;
    let (mut wallet, calls) = make_with_store(true, old, false);
    press(&mut wallet, LlmPress::Enable(Some(true)));
    press(&mut wallet, LlmPress::NoticeCheck(Some(true)));
    press(&mut wallet, CorePress::ConfirmYes);
    assert_eq!(switch(&wallet), Some(false));
    assert_eq!(
        message(&wallet),
        Some((
            text::SAVE_FAILED.get(wallet.settings.language).to_owned(),
            false
        ))
    );
    assert!(!wallet.llm_running());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

/// `저장` on a shell without loopback AI: a loopback endpoint and a malformed one are refused
/// with the fixed text and nothing is saved; an `https://` one is saved. Windows saves the
/// loopback endpoint as before.
#[test]
fn save_refuses_every_endpoint_but_https() {
    let (mut wallet, calls) = make(false, Settings::default());
    let lang = wallet.settings.language;
    for endpoint in [
        LOOPBACK,
        "http://localhost:1234/v1/chat/completions",
        "http://[::1]:8080/v1/chat/completions",
        // 2026-12-12 A7-5 review: an `https://` endpoint naming this device too.
        "https://localhost:8443/v1/chat/completions",
        "https://127.0.0.1:8443/v1/chat/completions",
        "https://[::1]:8443/v1/chat/completions",
        "http://llm.example.test/v1/chat/completions",
        "ftp://llm.example.test/v1/chat/completions",
        "https://llm.example.test/v1/responses",
    ] {
        edit(&mut wallet, EditField::LlmEndpoint, endpoint);
        edit(&mut wallet, EditField::LlmModel, "mock-model");
        press(&mut wallet, LlmPress::Save);
        assert_eq!(
            message(&wallet),
            Some((text::HTTPS_ONLY.get(lang).to_owned(), false)),
            "{endpoint}"
        );
        assert_eq!(wallet.settings.llm_explain.endpoint, "", "{endpoint}");
    }
    edit(&mut wallet, EditField::LlmEndpoint, HTTPS);
    press(&mut wallet, LlmPress::Save);
    assert_eq!(
        message(&wallet),
        Some((text::SAVED.get(lang).to_owned(), true))
    );
    assert_eq!(wallet.settings.llm_explain.endpoint, HTTPS);
    assert!(!wallet.llm_running(), "saved, not turned on");
    assert_eq!(calls.load(Ordering::SeqCst), 0, "nothing sent while off");

    // Windows: unchanged.
    let (mut windows, _) = make(true, Settings::default());
    edit(&mut windows, EditField::LlmEndpoint, LOOPBACK);
    edit(&mut windows, EditField::LlmModel, "mock-model");
    press(&mut windows, LlmPress::Save);
    assert_eq!(windows.settings.llm_explain.endpoint, LOOPBACK);
    edit(
        &mut windows,
        EditField::LlmEndpoint,
        "ftp://x/chat/completions",
    );
    press(&mut windows, LlmPress::Save);
    assert_eq!(
        message(&windows),
        Some((text::BAD_ENDPOINT.get(lang).to_owned(), false))
    );
}

/// A loopback endpoint already in the settings, on and consented: no worker, the connection test
/// sends nothing, turning it on again is refused, and the status says it is not used. Windows
/// starts the worker for it as before.
#[test]
fn a_saved_loopback_endpoint_is_never_used() {
    let (mut wallet, calls) = make(false, on_with(LOOPBACK));
    let lang = wallet.settings.language;
    wallet.llm_reconfigure();
    assert!(!wallet.llm_running(), "no worker for a loopback endpoint");
    press(&mut wallet, LlmPress::Test);
    assert!(!wallet.llm_ui.test_running);
    assert_eq!(
        wallet.llm_ui.test_result,
        Some((
            text::TEST_FAILED.fill(lang, [text::HTTPS_ONLY.get(lang)]),
            false
        ))
    );
    let drawn = format!("{:?}", wallet.screen(&Facts));
    // 2026-12-12 A7-5 review: the status says why (before, `STATUS_UNUSABLE`'s "missing").
    let status = yw_engine::testkit::screen::llm::text::STATUS_LOCAL.get(lang);
    assert!(
        drawn.contains(status),
        "the status: a local address, not used"
    );
    let unusable = yw_engine::testkit::screen::llm::text::STATUS_UNUSABLE.get(lang);
    assert!(
        !drawn.contains(unusable),
        "not the missing endpoint's status"
    );
    // Off, then on again: refused before the notice.
    press(&mut wallet, LlmPress::Enable(Some(false)));
    assert!(!wallet.settings.llm_explain.enabled);
    press(&mut wallet, LlmPress::Enable(Some(true)));
    assert_eq!(
        message(&wallet),
        Some((text::HTTPS_ONLY.get(lang).to_owned(), false))
    );
    assert_eq!(wallet.screen, Screen::Settings(SettingsSection::Ai));
    assert!(!wallet.settings.llm_explain.enabled);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "the factory was never called"
    );

    // 2026-12-12 A7-5 review: an `https://` endpoint naming this device the same way.
    let (mut local, local_calls) = make(false, on_with(LOCAL_HTTPS));
    local.llm_reconfigure();
    assert!(!local.llm_running(), "no worker for https://localhost");
    press(&mut local, LlmPress::Test);
    assert!(!local.llm_ui.test_running);
    assert_eq!(local_calls.load(Ordering::SeqCst), 0);

    // Windows: the worker starts (the factory runs on its thread).
    let (mut windows, _) = make(true, on_with(LOOPBACK));
    windows.llm_reconfigure();
    assert!(windows.llm_running());
    windows.llm_shutdown();
}

/// Off = zero network: with the feature off (or on without the vault's consent check) no worker
/// starts and the factory is never called; on with an `https://` endpoint the worker starts.
#[test]
fn off_calls_no_transport() {
    let mut off = on_with(HTTPS);
    off.llm_explain.enabled = false;
    let (mut wallet, calls) = make(false, off);
    wallet.llm_reconfigure();
    assert!(!wallet.llm_running());
    let (mut unchecked, _) = make(false, on_with(HTTPS));
    unchecked.set_settings_verified(false);
    unchecked.llm_reconfigure();
    assert!(!unchecked.llm_running(), "no consent check yet");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let (mut on, _) = make(false, on_with(HTTPS));
    on.llm_reconfigure();
    assert!(on.llm_running(), "https and consented: the worker");
    on.llm_shutdown();
}
