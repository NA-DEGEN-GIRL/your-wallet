//! The wallet's half of the Android pairing inputs (2026-12-11 A7-3, spec/15 §12.2): every input
//! only prefills — a link handed in (`Cmd::Wc(WcNote::Prefill)`) is held, never sent to the relay
//! worker, until the person presses `연결`; a lock, `지우기` and the pair itself wipe it; the
//! panel's line shows its length and source, never the link; the inputs' presses only ask the
//! shell (`Effect::WcAsk`). Without the phone's platform (`front_only` off: Windows) none of it
//! happens and the panel is Windows' own. Both reply schedules of `testkit::RecordingShell`. The
//! worker is a channel the test reads: no thread, no socket, no network.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Receiver;

use yw_core::lang::Lang;
use yw_core::secret::Zeroizing;
use yw_core::vault::FileKind;
use yw_engine::apikeys::ApiKeys;
use yw_engine::app_store::{AppStore, SealedRead};
use yw_engine::cmd::{Cmd, Press, TickPart, WcNote, WcPress};
use yw_engine::form::PressInput;
use yw_engine::screen::facts::{PipeStatus, PlatformFlags, ScreenFacts, Wording};
use yw_engine::screen::model::Item;
use yw_engine::services::{Services, WcPlatform};
use yw_engine::settings::Settings;
use yw_engine::testkit::{RecordingShell, Schedule};
use yw_engine::wallet::lock::LockReason;
use yw_engine::wallet::{AppMode, Screen, Wallet};
use yw_engine::walletconnect::pairing::{PairFail, PairFrom, text};
use yw_engine::walletconnect::verify::{P256Verify, VerifyHttp};
use yw_engine::walletconnect::worker::{
    ConnectError, Input, RelayConnector, RelayLink, WcCommand, WcHandle,
};

const T0: u64 = 1_000_000;
/// The Reown documentation's example pairing link (public; its key opens nothing).
const LINK: &str = "wc:7f6e504bfad60b485450578e05678ed3e8e8c4751d3c6160be17160d63ec90f9@2?relay-protocol=irn&symKey=587d5484ce2a2a6ee3ba1962fdd7e8588e06200c46823bd18fbd67def96ad303";
const PROJECT: &str = "0123456789abcdef0123456789abcdef";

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

struct NoFiles;

impl AppStore for NoFiles {
    fn write_settings(&self, _json: &[u8]) -> bool {
        true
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

struct Platform {
    front_only: bool,
}

struct NoConnector;

impl RelayConnector for NoConnector {
    fn connect(&mut self, _url: &str) -> Result<Arc<dyn RelayLink>, ConnectError> {
        Err(ConnectError::Network)
    }
}

fn no_p256(_: &[u8; 32], _: &[u8; 32], _: &[u8; 32], _: &[u8; 64]) -> bool {
    false
}

impl WcPlatform for Platform {
    fn connector(&self) -> Box<dyn RelayConnector> {
        Box::new(NoConnector)
    }

    fn verify_http(&self) -> Option<Box<dyn VerifyHttp + Send>> {
        None
    }

    fn p256(&self) -> P256Verify {
        no_p256
    }

    fn front_only(&self) -> bool {
        self.front_only
    }
}

/// The shell facts with `flags` (no data folder, UTC).
struct Facts(PlatformFlags);

impl ScreenFacts for Facts {
    fn local_wall_ms(&self, _unix_ms: u64) -> Option<u64> {
        None
    }

    fn data_dir(&self) -> String {
        String::new()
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
        PipeStatus::default()
    }

    fn version_text(&self, _lang: Lang) -> String {
        String::new()
    }

    fn flags(&self) -> PlatformFlags {
        self.0
    }

    fn protection(&self) -> Option<yw_engine::screen::facts::DeviceProtection> {
        None
    }
}

const PHONE: PlatformFlags = PlatformFlags {
    secret_copy: false,
    secret_word_paste: false,
    rpc_json_import: false,
    browser_extension: false,
    in_app_browser: true,
    open_folders: false,
    loopback_ai: false,
    key_shortcuts: false,
    wc_phone_pairing: true,
    background_lock: true,
    log_export: true,
    device_key: true,
    other_device: true,
    wording: Wording::Android,
};

struct Run {
    wallet: Wallet,
    shell: RecordingShell,
    worker: Receiver<Input>,
    clock: Arc<TestClock>,
}

impl Run {
    /// An unlocked wallet with a Project ID on S01; the relay worker is a channel
    /// (`front_only`: Android's platform).
    fn new(front_only: bool, schedule: Schedule) -> Self {
        let clock = Arc::new(TestClock(AtomicU64::new(T0)));
        let shared: Arc<dyn yw_platform::clock::Clock> = clock.clone();
        let settings = Settings {
            walletconnect_project: PROJECT.to_owned(),
            ..Settings::default()
        };
        let mut wallet = Wallet::new(
            Box::new(NoFiles),
            Services {
                llm: Arc::new(|_endpoint| None),
                walletconnect: Some(Box::new(Platform { front_only })),
                ua_platform: "test",
                touch_approval: false,
                biometrics: false,
                session_localhost: false,
                in_app_browser: false,
                card_tap: false,
                card_nfc: None,
                loopback_ai: true,
            },
            true,
            settings,
            ApiKeys::default(),
            shared,
            T0,
        );
        wallet.mode = AppMode::Unlocked {
            alt_passphrase: false,
        };
        wallet.meta = Some(yw_engine::meta::Meta::new_in(Lang::Ko));
        wallet.screen = Screen::Main;
        let (tx, worker) = std::sync::mpsc::channel();
        wallet.wc.handle = Some(WcHandle { tx, thread: None });
        Self {
            wallet,
            shell: RecordingShell::new(schedule),
            worker,
            clock,
        }
    }

    /// `ms` later, one main-timer tick (its `Copied` part arms `연결`).
    fn after(&mut self, ms: u64) {
        let now = self.clock.0.fetch_add(ms, Ordering::SeqCst) + ms;
        self.cmd(Cmd::Tick {
            now_ms: now,
            part: TickPart::Copied,
        });
    }

    fn cmd(&mut self, cmd: Cmd) {
        self.shell
            .entry(&mut self.wallet, |wallet| wallet.on_cmd(cmd));
    }

    fn press(&mut self, press: WcPress) {
        self.cmd(Cmd::Press {
            press: Press::Wc(press),
            input: PressInput::default(),
        });
    }

    fn prefill(&mut self, from: PairFrom, link: &str) {
        self.cmd(Cmd::Wc(WcNote::Prefill {
            from,
            link: Zeroizing::new(link.to_owned()),
        }));
    }

    /// Whether the wallet sent the worker a pair since the last call.
    fn paired(&self) -> Vec<String> {
        self.worker
            .try_iter()
            .filter_map(|input| match input {
                Input::Command(WcCommand::Pair(link)) => Some(link.as_str().to_owned()),
                _ => None,
            })
            .collect()
    }

    fn asks(&mut self) -> Vec<String> {
        self.shell
            .take_log()
            .into_iter()
            .filter(|line| line.starts_with("wc-ask"))
            .collect()
    }

    fn notice(&self) -> Option<String> {
        self.wallet.wc.notice.clone()
    }
}

const SCHEDULES: [Schedule; 2] = [Schedule::Immediate, Schedule::Deferred];

#[test]
fn every_input_only_prefills_and_the_press_pairs() {
    for schedule in SCHEDULES {
        let mut run = Run::new(true, schedule);
        for from in [
            PairFrom::Paste,
            PairFrom::Typed,
            PairFrom::Browser,
            PairFrom::OtherApp,
            PairFrom::Camera,
        ] {
            run.wallet.screen = Screen::Main;
            run.prefill(from, LINK);
            assert!(run.paired().is_empty(), "{from:?}: a prefill never pairs");
            let held = run.wallet.wc.held.as_ref().unwrap();
            assert_eq!((held.from, held.link.as_str()), (from, LINK));
            assert!(matches!(run.wallet.screen, Screen::Sites), "S13 shows it");
            run.press(WcPress::Forget);
        }
        // ② says another app opened it; ③ that a page sent it.
        run.prefill(PairFrom::OtherApp, LINK);
        assert_eq!(
            run.notice().as_deref(),
            Some(text::RECEIVED_OTHER_APP.get(Lang::Ko))
        );
        run.press(WcPress::Forget);
        run.prefill(PairFrom::Browser, LINK);
        assert_eq!(
            run.notice().as_deref(),
            Some(text::RECEIVED_BROWSER.get(Lang::Ko))
        );
        // The person's press pairs with the held link, once (after its arm delay); nothing is
        // kept.
        run.after(yw_engine::walletconnect::pairing::PAIR_ARM_MS);
        run.press(WcPress::Pair);
        assert_eq!(run.paired(), [LINK]);
        assert!(run.wallet.wc.held.is_none());
        run.press(WcPress::Pair);
        assert!(run.paired().is_empty(), "nothing held, nothing typed");
    }
}

/// 2026-12-11 A7-3 review (spec/15 §12.2): `연결` is off for `PAIR_ARM_MS` after a link was
/// held, replaced or the screen came to the front: a press within it does nothing, and the panel
/// draws it off; another app's or a page's link never replaces a held one.
#[test]
fn the_press_waits_its_arm_delay_and_a_held_link_is_never_swapped_from_outside() {
    const OTHER: &str = "wc:1111111111111111111111111111111111111111111111111111111111111111@2?relay-protocol=irn&symKey=2222222222222222222222222222222222222222222222222222222222222222";
    use yw_engine::screen::model::{Act, Ctl};
    use yw_engine::walletconnect::pairing::PAIR_ARM_MS;
    let pair_enabled = |run: &Run| {
        run.wallet
            .screen(&Facts(PHONE))
            .iter()
            .any(|item| match item {
                Item::Row(ctls) => ctls.iter().any(|ctl: &Ctl| {
                    ctl.act == Act::Press(Press::Wc(WcPress::Pair)) && ctl.enabled
                }),
                _ => false,
            })
    };
    for schedule in SCHEDULES {
        let mut run = Run::new(true, schedule);
        run.prefill(PairFrom::Paste, LINK);
        assert!(!pair_enabled(&run), "drawn off at once");
        run.press(WcPress::Pair);
        run.after(PAIR_ARM_MS - 1);
        run.press(WcPress::Pair);
        assert!(
            run.paired().is_empty(),
            "a press within the delay pairs nothing"
        );
        assert!(run.wallet.wc.held.is_some());
        // Another app's link while one is held: refused, the held one stays, the arm too.
        run.prefill(PairFrom::OtherApp, OTHER);
        run.prefill(PairFrom::Browser, OTHER);
        assert_eq!(run.wallet.wc.held.as_ref().unwrap().link.as_str(), LINK);
        assert_eq!(run.notice().as_deref(), Some(text::HELD_KEPT.get(Lang::Ko)));
        run.after(1);
        assert!(pair_enabled(&run), "armed after the delay");
        // The screen back in front: the delay again.
        run.cmd(Cmd::MainHidden(true));
        run.cmd(Cmd::MainHidden(false));
        assert!(!pair_enabled(&run));
        run.press(WcPress::Pair);
        assert!(
            run.paired().is_empty(),
            "a tap that brought the wallet up pairs nothing"
        );
        run.after(PAIR_ARM_MS);
        // The person's own paste replaces it, and the delay starts over.
        run.prefill(PairFrom::Paste, OTHER);
        run.press(WcPress::Pair);
        assert!(run.paired().is_empty(), "a swap disarms");
        run.after(PAIR_ARM_MS);
        run.press(WcPress::Pair);
        assert_eq!(run.paired(), [OTHER], "the link drawn when armed");
    }
}

/// 2026-12-11 A7-3 review: another app's or a page's link moves the wallet to S13 only from S10
/// with no secret or approval window open; a form is left as it is (the notice waits on S13).
#[test]
fn an_outside_link_leaves_a_form_as_it_is() {
    for schedule in SCHEDULES {
        let mut run = Run::new(true, schedule);
        run.wallet.screen = Screen::Send;
        run.prefill(PairFrom::OtherApp, LINK);
        assert!(run.wallet.wc.held.is_some());
        assert_eq!(run.wallet.screen, Screen::Send, "not moved");
        run.press(WcPress::Forget);
        run.wallet.screen = Screen::Send;
        run.prefill(PairFrom::Paste, LINK);
        assert_eq!(
            run.wallet.screen,
            Screen::Sites,
            "the person's own input shows it"
        );
    }
}

/// 2026-12-11 A7-3 review (spec/15 §12.2 ②): the reset turns the other-app switch off on the
/// phone whatever the last report said; Windows has no switch.
#[test]
fn the_reset_turns_the_link_switch_off_whatever_was_read() {
    use yw_engine::testkit::WalletTestExt as _;
    for (front_only, links, asked) in [
        (true, Some(true), true),
        (true, None, true),
        (true, Some(false), true),
        (false, None, false),
    ] {
        let mut run = Run::new(front_only, Schedule::Immediate);
        run.wallet.wc.links = links;
        run.shell.entry(&mut run.wallet, |wallet| {
            wallet.open_reset();
            wallet.reset_phrase_changed("초기화");
        });
        run.asks();
        run.shell.entry(
            &mut run.wallet,
            yw_engine::testkit::WalletTestExt::reset_execute,
        );
        let off = run.asks().iter().any(|line| line == "wc-ask:Links(false)");
        assert_eq!(off, asked, "{front_only} {links:?}");
    }
}
#[test]
fn a_lock_and_clear_wipe_the_held_link_and_a_bad_one_is_never_held() {
    for schedule in SCHEDULES {
        let mut run = Run::new(true, schedule);
        run.prefill(PairFrom::OtherApp, LINK);
        run.shell.entry(&mut run.wallet, |wallet| {
            let present = wallet.lock_steps(LockReason::ScreenOff);
            wallet.lock_after_wait(present);
        });
        assert!(run.wallet.wc.held.is_none(), "the lock wipes it");
        // A link that comes while locked waits for the unlock (S13 is not shown then).
        run.prefill(PairFrom::OtherApp, LINK);
        assert!(run.wallet.wc.held.is_some());
        assert!(!matches!(run.wallet.screen, Screen::Sites));
        run.wallet.mode = AppMode::Unlocked {
            alt_passphrase: false,
        };
        run.press(WcPress::Forget);
        assert!(run.wallet.wc.held.is_none());
        assert_eq!(run.notice().as_deref(), Some(text::FORGOTTEN.get(Lang::Ko)));
        // Not a pairing link: refused, nothing held, no pair.
        for bad in [
            "wc:abc@2?relay-protocol=irn&symKey=00",
            "wc:7f6e504bfad60b485450578e05678ed3e8e8c4751d3c6160be17160d63ec90f9@1?bridge=x",
        ] {
            run.prefill(PairFrom::OtherApp, bad);
            assert!(run.wallet.wc.held.is_none(), "{bad}");
        }
        assert!(run.paired().is_empty());
        // An input without a link says why.
        for (from, why, said) in [
            (PairFrom::Paste, PairFail::Empty, text::PASTE_EMPTY),
            (PairFrom::Paste, PairFail::NotLink, text::PASTE_NOT_LINK),
            (PairFrom::OtherApp, PairFail::NotLink, text::NOT_LINK),
            (PairFrom::Typed, PairFail::TooLong, text::TOO_LONG),
            (PairFrom::Paste, PairFail::Refused, text::REFUSED),
            (PairFrom::Camera, PairFail::Refused, text::SCAN_FAILED),
            (
                PairFrom::Camera,
                PairFail::CameraDenied,
                text::CAMERA_DENIED,
            ),
            (PairFrom::Camera, PairFail::NoCamera, text::NO_CAMERA),
            (PairFrom::Camera, PairFail::NotFound, text::SCAN_NOT_FOUND),
        ] {
            run.cmd(Cmd::Wc(WcNote::Failed { from, why }));
            assert_eq!(run.notice().as_deref(), Some(said.get(Lang::Ko)));
        }
        assert!(run.paired().is_empty());
    }
}

#[test]
fn the_presses_only_ask_the_shell() {
    for schedule in SCHEDULES {
        let mut run = Run::new(true, schedule);
        run.asks();
        for press in [
            WcPress::Paste,
            WcPress::Scan,
            WcPress::Type,
            WcPress::LinksOn,
            WcPress::LinksOff,
        ] {
            run.press(press);
        }
        assert_eq!(
            run.asks(),
            [
                "wc-ask:Paste",
                "wc-ask:Scan",
                "wc-ask:Type",
                "wc-ask:Links(true)",
                "wc-ask:Links(false)"
            ]
        );
        assert!(run.paired().is_empty());
        run.cmd(Cmd::Wc(WcNote::Links(true)));
        assert_eq!(run.wallet.wc.links, Some(true));
    }
}

#[test]
fn the_phone_panel_never_draws_the_link() {
    let mut run = Run::new(true, Schedule::Immediate);
    run.wallet.screen = Screen::Sites;
    run.cmd(Cmd::Press {
        press: Press::Core(yw_engine::cmd::CorePress::PairingToggle),
        input: PressInput::default(),
    });
    let drawn = format!("{:?}", run.wallet.screen(&Facts(PHONE)));
    assert!(drawn.contains("Paste") && drawn.contains("Scan") && drawn.contains("Type"));
    assert!(drawn.contains("LinksOn"));
    assert!(!drawn.contains("ClipboardConnect") && !drawn.contains("WcUri"));
    assert!(!drawn.contains("FileToggle"));
    run.prefill(PairFrom::OtherApp, LINK);
    let items = run.wallet.screen(&Facts(PHONE));
    let drawn = format!("{items:?}");
    assert!(
        !drawn.contains("symKey") && !drawn.contains("587d5484"),
        "no link"
    );
    assert!(!drawn.contains("7f6e504b"), "not even the topic");
    let line = text::HELD_LINE.fill(
        Lang::Ko,
        [&LINK.len().to_string(), text::FROM_OTHER_APP.get(Lang::Ko)],
    );
    assert!(
        items
            .iter()
            .any(|item| matches!(item, Item::Field(_, value) if *value == line)),
        "{line}"
    );
    // Windows' panel is what it was: its clipboard, link edit and image file.
    let windows = format!("{:?}", run.wallet.screen(&Facts(PlatformFlags::WINDOWS)));
    assert!(windows.contains("ClipboardConnect") && windows.contains("WcUri"));
    assert!(!windows.contains("Paste") && !windows.contains("LinksOn"));
}

#[test]
fn without_the_phone_platform_nothing_of_it_happens() {
    for schedule in SCHEDULES {
        let mut run = Run::new(false, schedule);
        run.asks();
        run.prefill(PairFrom::OtherApp, LINK);
        assert!(run.wallet.wc.held.is_none());
        for press in [
            WcPress::Paste,
            WcPress::Scan,
            WcPress::Type,
            WcPress::LinksOn,
        ] {
            run.press(press);
        }
        assert!(run.asks().is_empty());
        run.cmd(Cmd::Wc(WcNote::Links(true)));
        assert_eq!(run.wallet.wc.links, None);
        assert!(run.paired().is_empty());
    }
}

/// spec/15 §12.2: after a connect approval the phone says to go back to the dApp (the wallet
/// never opens it: `redirect.native` is not read); Windows keeps its line.
#[test]
fn a_connect_on_the_phone_says_to_go_back_to_the_dapp() {
    use yw_engine::events::UiEvent;
    use yw_engine::walletconnect::worker::{ProposalEnd, WcEvent};
    for (front_only, said) in [
        (true, text::CONNECTED_GO_BACK.get(Lang::Ko)),
        (
            false,
            yw_engine::wallet::app_walletconnect::text::END_CONNECTED.get(Lang::Ko),
        ),
    ] {
        let mut run = Run::new(front_only, Schedule::Immediate);
        run.shell.entry(&mut run.wallet, |wallet| {
            wallet.worker_event(UiEvent::WalletConnect(Box::new(WcEvent::ProposalDone(
                [7; 32],
                ProposalEnd::Connected,
            ))));
        });
        assert_eq!(run.notice().as_deref(), Some(said));
    }
}

#[test]
fn local_prefill_after_lock_or_during_backup_is_discarded_with_notice() {
    for schedule in SCHEDULES {
        for backup in [true, false] {
            let mut run = Run::new(true, schedule);
            if backup {
                run.wallet.mode = AppMode::BackupPending;
            } else {
                run.shell.entry(&mut run.wallet, |wallet| {
                    let present = wallet.lock_steps(LockReason::ScreenOff);
                    wallet.lock_after_wait(present);
                });
            }
            for from in [PairFrom::Camera, PairFrom::Paste, PairFrom::Typed] {
                run.prefill(from, LINK);
                assert!(run.wallet.wc.held.is_none());
                let notice = run.notice().unwrap();
                assert!(notice.starts_with(text::NEEDS_UNLOCK.get(Lang::Ko)));
                assert_eq!(
                    notice.contains(text::PASTE_CLEARED.get(Lang::Ko)),
                    from == PairFrom::Paste
                );
                assert!(run.paired().is_empty());
            }
        }
    }
}
