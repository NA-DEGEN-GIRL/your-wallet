//! The Android shell's screen host on the gate's Windows build (2026-11-25 A2-6): a wallet with no
//! workers and no files, the frames it hands Java, and the answers it gives itself.

use std::sync::Arc;

use yw_core::vault::FileKind;
use yw_engine::apikeys::ApiKeys;
use yw_engine::app_store::{AppStore, SealedRead};
use yw_engine::cmd::{CorePress, Press};
use yw_engine::effect::{Effect, TimerId};
use yw_engine::form::EditField;
use yw_engine::screen::facts::ScreenFacts;
use yw_engine::screen::model::Act;
use yw_engine::secret::{SecretEffect, SecretKind};
use yw_engine::services::Services;
use yw_engine::settings::Settings;
use yw_engine::wallet::{AppMode, Screen, Wallet};
use yw_engine::wire::InputOutcome;

use super::{UiHost, ui_kind};
use crate::io_request::UiKind;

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

fn host() -> UiHost {
    let clock = Arc::new(crate::clock::AndroidClock::new());
    let mut wallet = Wallet::new(
        Box::new(NoFiles),
        Services {
            llm: Arc::new(|_endpoint| None),
            walletconnect: None,
            ua_platform: "android",
            touch_approval: true,
            biometrics: false,
            session_localhost: false,
            in_app_browser: false,
            card_tap: false,
            card_nfc: None,
            loopback_ai: false,
        },
        false,
        Settings::default(),
        ApiKeys::default(),
        clock,
        0,
    );
    wallet.mode = AppMode::NoVault;
    wallet.screen = Screen::FirstRun;
    UiHost::new(wallet)
}

fn texts(frames: &[Vec<u8>]) -> Vec<String> {
    frames
        .iter()
        .map(|frame| String::from_utf8(frame.clone()).unwrap())
        .collect()
}

fn slot_of(host: &UiHost, press: Press) -> u32 {
    host.wallet()
        .drawn()
        .and_then(|drawn| drawn.slots_of(Act::Press(press)).next())
        .unwrap()
}

/// The start draws the screen; a press of a drawn control draws the next screen with the next
/// revision; a stale press and bytes that are no input change nothing.
#[test]
fn a_press_draws_the_next_model() {
    let mut host = host();
    let start = texts(&host.start());
    assert_eq!(start.len(), 1);
    assert!(
        start[0].starts_with(r#"{"t":"model","rev":1,"#),
        "{}",
        start[0]
    );
    let create = slot_of(&host, Press::Core(CorePress::FirstCreate));
    let stale = format!(r#"{{"t":"press","rev":0,"slot":{create}}}"#);
    let (outcome, frames) = host.on_wire_input(stale.as_bytes()).unwrap();
    assert_eq!(outcome, InputOutcome::Stale);
    assert!(frames.is_empty());
    assert!(host.on_wire_input(b"{\"t\":\"press\"}").is_err());
    let input = format!(r#"{{"t":"press","rev":1,"slot":{create}}}"#);
    let (outcome, frames) = host.on_wire_input(input.as_bytes()).unwrap();
    assert_eq!(outcome, InputOutcome::Done);
    let frames = texts(&frames);
    assert!(
        frames
            .iter()
            .any(|frame| frame.starts_with(r#"{"t":"model","rev":2,"#)),
        "{frames:?}"
    );
    assert!(
        frames.iter().any(|frame| frame == r#"{"t":"top"}"#),
        "{frames:?}"
    );
    assert_eq!(host.wallet().screen, Screen::CreateIntro);
}

/// A secret window of no open session is refused at once; the open session's window is asked of
/// Java (2026-11-25 A2-7: before, every secret window was refused with E-SEC-001 until the secure
/// window existed; the two-phase open is `secret_host::tests`).
#[test]
fn a_secret_window_is_asked_of_java() {
    let mut host = host();
    let _ = host.start();
    let wallet = host.wallet_mut();
    wallet.emit(Effect::Secret(SecretEffect::OpenInput {
        serial: 99,
        kind: SecretKind::Unlock,
        step: None,
        topmost: false,
        lang: yw_core::lang::Lang::Ko,
    }));
    let frames = {
        host.drain();
        texts(&host.take_frames())
    };
    // The serial is no open session: the answer is ignored; the screen is drawn again as it was.
    assert_eq!(frames.len(), 1);
    assert!(
        frames[0].starts_with(r#"{"t":"model","rev":2,"#),
        "{frames:?}"
    );
    assert!(!frames[0].contains("E-SEC-001"));
    assert_eq!(host.wallet().screen, Screen::FirstRun);
    // The create flow's first step asks for the new password (W01): Java is asked for the secure
    // window (`s_open`), nothing is answered yet, no band.
    let start = slot_of(&host, Press::Core(CorePress::FirstCreate));
    let _ = host
        .on_wire_input(format!(r#"{{"t":"press","rev":2,"slot":{start}}}"#).as_bytes())
        .unwrap();
    let rev = host.wallet().drawn().map_or(0, yw_engine::wire::Drawn::rev);
    let next = slot_of(&host, Press::Core(CorePress::CreateNext));
    let (outcome, frames) = host
        .on_wire_input(format!(r#"{{"t":"press","rev":{rev},"slot":{next}}}"#).as_bytes())
        .unwrap();
    assert_eq!(outcome, InputOutcome::Done);
    let frames = texts(&frames);
    assert!(
        frames
            .iter()
            .any(|frame| frame.starts_with(r#"{"t":"s_open","serial":"#)),
        "{frames:?}"
    );
    assert!(frames.iter().all(|frame| !frame.contains("E-SEC-001")));
    assert!(host.wallet().secret_open());
}

/// A copy frame carries an id; its answer reaches the wallet with the mark the shell kept, and an
/// unknown id is dropped. A timer is Java's to run.
#[test]
fn copies_and_timers_are_frames() {
    let mut host = host();
    let _ = host.start();
    host.wallet_mut().emit(Effect::CopyText {
        text: "0x52908400098527886E0F7030069857D2E4169EE7".to_owned(),
        mark: yw_engine::cmd::CopyMark {
            anchor: Press::Core(CorePress::FirstCreate),
            address: true,
            band: None,
        },
    });
    host.wallet_mut().emit(Effect::StartTimer {
        timer: TimerId::SendCheck,
        ms: 700,
    });
    let frames = {
        host.drain();
        texts(&host.take_frames())
    };
    assert_eq!(
        frames,
        [
            r#"{"t":"copy","id":1,"text":"0x52908400098527886E0F7030069857D2E4169EE7"}"#,
            r#"{"t":"timer","id":"send_check","ms":700}"#,
        ]
    );
    let (outcome, _) = host
        .on_wire_input(br#"{"t":"copied","id":7,"ok":true}"#)
        .unwrap();
    assert_eq!(outcome, InputOutcome::Done);
    let (outcome, frames) = host
        .on_wire_input(br#"{"t":"copied","id":1,"ok":true}"#)
        .unwrap();
    assert_eq!(outcome, InputOutcome::Done);
    // The mark shows at the pressed control at once (the host draws after the answer).
    let frames = texts(&frames);
    let copied = yw_engine::screen::model::T_COPIED.ko;
    assert!(
        frames.iter().any(|frame| frame.contains(copied)),
        "{frames:?}"
    );
}

fn book_host() -> UiHost {
    let mut host = host();
    let wallet = host.wallet_mut();
    wallet.mode = AppMode::Unlocked {
        alt_passphrase: false,
    };
    wallet.screen = Screen::AddressBook;
    wallet.book.form.open = true;
    host
}

fn field_slot(host: &UiHost, field: EditField) -> u32 {
    host.wallet()
        .drawn()
        .and_then(|drawn| drawn.slots_of(Act::Field(field)).next())
        .unwrap()
}

fn send(host: &mut UiHost, input: &str) -> Vec<String> {
    let (outcome, frames) = host.on_wire_input(input.as_bytes()).unwrap();
    assert_eq!(outcome, InputOutcome::Done, "{input}");
    texts(&frames)
}

/// 2026-11-25 A2-6 review: after Java answers a render, the engine's text of every drawn plain
/// edit that differs from its model text comes back as a field write, and the field that had the
/// focus as a reveal; a field write carries the edits of its slot the engine took since the
/// answer. Java keeps no text of its own.
#[test]
fn a_render_answer_hands_back_the_edit_texts() {
    let mut host = book_host();
    let _ = host.start();
    assert!(
        send(
            &mut host,
            r#"{"t":"rendered","rev":1,"focus":null,"of":null}"#
        )
        .is_empty()
    );
    let label = field_slot(&host, EditField::BookLabel);
    let _ = send(
        &mut host,
        &format!(r#"{{"t":"edit","rev":1,"slot":{label},"text":"typed"}}"#),
    );
    // A field write of a drawn edit says how many edits of its slot were taken.
    host.wallet_mut().emit(Effect::SetField {
        field: EditField::BookLabel,
        text: "written".to_owned(),
    });
    host.drain();
    assert_eq!(
        texts(&host.take_frames()),
        [format!(
            r#"{{"t":"field","rev":1,"slot":{label},"text":"written","seen":1}}"#
        )]
    );
    // The draft moves away from what the edit shows; the same controls are drawn again.
    "draft".clone_into(&mut host.wallet_mut().book.form.label);
    host.wallet_mut().refresh();
    host.drain();
    let frames = texts(&host.take_frames());
    assert!(
        frames[0].starts_with(r#"{"t":"model","rev":2,"#),
        "{frames:?}"
    );
    let frames = send(
        &mut host,
        &format!(r#"{{"t":"rendered","rev":2,"focus":{label},"of":1}}"#),
    );
    let label = field_slot(&host, EditField::BookLabel);
    assert_eq!(
        frames,
        [
            format!(r#"{{"t":"field","rev":2,"slot":{label},"text":"written","seen":0}}"#),
            format!(r#"{{"t":"reveal","rev":2,"slot":{label}}}"#),
        ]
    );
    assert_eq!(
        host.wallet().form.text(EditField::BookLabel),
        Some("written")
    );
    let kinds: Vec<UiKind> = frames
        .iter()
        .map(|frame| ui_kind(frame.as_bytes()))
        .collect();
    assert_eq!(kinds, [UiKind::OfModel, UiKind::OfModel]);
}

/// 2026-11-29 A3-11 (spec/15 §18 86): a text typed while the next model is on its way is taken (the
/// model Java still shows), and the answer of that next model — whose text is older than what Java
/// typed and kept at the focused slot — hands back the engine's text for that slot. Before, the
/// edit of rev 1 was dropped and the field showed the model's older text: characters were lost.
#[test]
fn a_text_typed_during_a_redraw_is_not_lost() {
    let mut host = book_host();
    let _ = host.start();
    let _ = send(
        &mut host,
        r#"{"t":"rendered","rev":1,"focus":null,"of":null}"#,
    );
    let label = field_slot(&host, EditField::BookLabel);
    // A redraw is drawn (rev 2) before Java took it; Java types into rev 1 meanwhile.
    host.wallet_mut().refresh();
    host.drain();
    let frames = texts(&host.take_frames());
    assert!(
        frames[0].starts_with(r#"{"t":"model","rev":2,"#),
        "{frames:?}"
    );
    let _ = send(
        &mut host,
        &format!(r#"{{"t":"edit","rev":1,"slot":{label},"text":"0x"}}"#),
    );
    assert_eq!(host.wallet().form.text(EditField::BookLabel), Some("0x"));
    // Java draws rev 2 (its model text is older), keeps "0x" at the focused slot and answers.
    let frames = send(
        &mut host,
        &format!(r#"{{"t":"rendered","rev":2,"focus":{label},"of":1}}"#),
    );
    let label2 = field_slot(&host, EditField::BookLabel);
    assert!(
        frames.contains(&format!(
            r#"{{"t":"field","rev":2,"slot":{label2},"text":"0x","seen":0}}"#
        )),
        "{frames:?}"
    );
    assert!(
        frames.contains(&format!(r#"{{"t":"reveal","rev":2,"slot":{label2}}}"#)),
        "{frames:?}"
    );
    // Rev 1 is no longer shown: its text is dropped.
    let (outcome, _) = host
        .on_wire_input(format!(r#"{{"t":"edit","rev":1,"slot":{label},"text":"old"}}"#).as_bytes())
        .unwrap();
    assert_eq!(outcome, InputOutcome::Stale);
    assert_eq!(host.wallet().form.text(EditField::BookLabel), Some("0x"));
}

/// Every frame kind this host makes is read from its `t` member (the UI queue drops only what a
/// later model replaces).
#[test]
fn every_frame_has_its_queue_kind() {
    for (frame, kind) in [
        (r#"{"t":"model","rev":1,"items":[]}"#, UiKind::Model),
        (
            r#"{"t":"field","rev":1,"slot":0,"text":"","seen":0}"#,
            UiKind::OfModel,
        ),
        (r#"{"t":"reveal","rev":1,"slot":0}"#, UiKind::OfModel),
        (r#"{"t":"top"}"#, UiKind::Other),
        (r#"{"t":"timer","id":"send_check","ms":1}"#, UiKind::Other),
        (r#"{"t":"stop_timer","id":"send_check"}"#, UiKind::Other),
        (r#"{"t":"copy","id":1,"text":"0x"}"#, UiKind::Other),
    ] {
        assert_eq!(ui_kind(frame.as_bytes()), kind, "{frame}");
    }
}

/// A field write of the `WalletConnect` pairing link never becomes a frame (it carries the
/// pairing `symKey`; 2026-11-25 A2-6 review).
#[test]
fn the_pairing_link_is_never_written() {
    let mut host = host();
    let _ = host.start();
    host.wallet_mut().emit(Effect::SetField {
        field: EditField::WcUri,
        text: "wc:00@2?symKey=11".to_owned(),
    });
    host.drain();
    assert!(
        texts(&host.take_frames())
            .iter()
            .all(|frame| !frame.contains("symKey"))
    );
}

/// After the UI queue dropped every waiting frame: the copies Java has not answered fail (a late
/// answer is dropped), a fresh model is drawn and the timers still running are sent again; a
/// fired or stopped timer is not.
#[test]
fn a_resync_sends_the_state_again() {
    let mut host = host();
    let _ = host.start();
    host.wallet_mut().emit(Effect::CopyText {
        text: "0x52908400098527886E0F7030069857D2E4169EE7".to_owned(),
        mark: yw_engine::cmd::CopyMark {
            anchor: Press::Core(CorePress::FirstCreate),
            address: true,
            band: None,
        },
    });
    host.wallet_mut().emit(Effect::StartTimer {
        timer: TimerId::SendCheck,
        ms: 700,
    });
    host.drain();
    let _ = host.take_frames();
    let frames = texts(&host.resync());
    // 2026-11-25 A2-7 review: first the secret windows that may exist (none here).
    assert_eq!(frames[0], r#"{"t":"s_keep","wins":[]}"#, "{frames:?}");
    // 2026-11-28 A3-8: then the approval windows that may exist (none here).
    assert_eq!(frames[1], r#"{"t":"a_keep","wins":[]}"#, "{frames:?}");
    assert!(frames[2].starts_with(r#"{"t":"model","#), "{frames:?}");
    // 2026-11-25 A2-8: then the `shown` of the `front` events handled so far (none here).
    assert_eq!(
        frames[frames.len() - 2],
        r#"{"t":"timer","id":"send_check","ms":700}"#
    );
    assert_eq!(
        frames.last().map(String::as_str),
        Some(r#"{"t":"shown","n":0}"#)
    );
    let copied = yw_engine::screen::model::T_COPIED.ko;
    assert!(
        frames.iter().all(|frame| !frame.contains(copied)),
        "{frames:?}"
    );
    // The copy's late answer is dropped: no mark.
    let (_, frames) = host
        .on_wire_input(br#"{"t":"copied","id":1,"ok":true}"#)
        .unwrap();
    assert!(texts(&frames).iter().all(|frame| !frame.contains(copied)));
    // The timer fired: a later resync does not start it again.
    let _ = host
        .on_wire_input(br#"{"t":"timer","id":"send_check"}"#)
        .unwrap();
    let frames = texts(&host.resync());
    assert!(
        frames.iter().all(|frame| !frame.contains(r#""t":"timer""#)),
        "{frames:?}"
    );
}

/// 2026-12-11 A7-2 (spec/15 §12.1): the short foreground service's start and end are frames of
/// the queue's kind `Other` with the fixed words only (the channel's name and the one text, in the
/// app language, never an address, amount, origin or dApp name); a resync says its state again.
#[test]
fn the_walletconnect_service_is_a_frame_with_fixed_words() {
    let mut host = host();
    let _ = host.start();
    host.wallet_mut().emit(Effect::WcService { on: true });
    host.wallet_mut().emit(Effect::WcService { on: false });
    host.drain();
    let frames = texts(&host.take_frames());
    assert_eq!(
        frames,
        [
            r#"{"t":"wc_service","on":true,"title":"WalletConnect 응답","text":"서명 응답을 보내는 중"}"#,
            r#"{"t":"wc_service","on":false,"title":"WalletConnect 응답","text":"서명 응답을 보내는 중"}"#,
        ]
    );
    assert!(frames[1].as_bytes().starts_with(super::WC_SERVICE_END));
    assert!(!frames[0].as_bytes().starts_with(super::WC_SERVICE_END));
    assert_eq!(ui_kind(frames[0].as_bytes()), UiKind::Other);
    assert_eq!(
        super::wc_service_frame(true, yw_core::lang::Lang::En),
        br#"{"t":"wc_service","on":true,"title":"WalletConnect answers","text":"Sending the signing answer"}"#
    );
    // No service runs here: the resync says so (Java's end is idempotent).
    let frames = texts(&host.resync());
    assert!(
        frames
            .iter()
            .any(|frame| frame.as_bytes().starts_with(super::WC_SERVICE_END)),
        "{frames:?}"
    );
}

/// A clock the test moves (2026-11-25 A2-8).
#[derive(Debug, Default)]
struct ManualClock(std::sync::atomic::AtomicU64);

impl yw_platform::clock::Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn now_unix_ms(&self) -> u64 {
        1_794_873_600_000
    }

    fn sleep_ms(&self, _ms: u64) {}
}

/// An unlocked wallet on the main screen with a clock the test moves.
fn unlocked_host() -> (UiHost, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::default());
    let mut wallet = Wallet::new(
        Box::new(NoFiles),
        Services {
            llm: Arc::new(|_endpoint| None),
            walletconnect: None,
            ua_platform: "android",
            touch_approval: true,
            biometrics: false,
            session_localhost: false,
            in_app_browser: false,
            card_tap: false,
            card_nfc: None,
            loopback_ai: false,
        },
        false,
        Settings::default(),
        ApiKeys::default(),
        Arc::clone(&clock) as Arc<dyn yw_platform::clock::Clock>,
        0,
    );
    wallet.mode = AppMode::Unlocked {
        alt_passphrase: false,
    };
    wallet.screen = Screen::Main;
    let mut host = UiHost::new(wallet);
    let _ = host.start();
    (host, clock)
}

fn at(clock: &ManualClock, ms: u64) {
    clock.0.store(ms, std::sync::atomic::Ordering::SeqCst);
}

/// 2026-11-25 A2-8 (spec/15 §5.4): the screen going off locks at once.
#[test]
fn the_screen_going_off_locks() {
    let (mut host, _clock) = unlocked_host();
    let (outcome, frames) = host
        .on_wire_input(br#"{"t":"life","e":"screen_off"}"#)
        .unwrap();
    assert_eq!(
        outcome,
        InputOutcome::Life(yw_engine::wire::Life::ScreenOff)
    );
    assert_eq!(host.wallet().mode, AppMode::Locked);
    assert_eq!(host.wallet().screen, Screen::Locked);
    let frames = texts(&frames);
    assert!(
        frames
            .iter()
            .any(|frame| frame.starts_with(r#"{"t":"model","#)),
        "{frames:?}"
    );
}

/// The `WalletConnect` platform of Android for the lifetime tests (2026-12-11 A7-2): never connects.
struct FrontOnly;

struct NoRelay;

impl yw_engine::walletconnect::worker::RelayConnector for NoRelay {
    fn connect(
        &mut self,
        _url: &str,
    ) -> Result<
        Arc<dyn yw_engine::walletconnect::worker::RelayLink>,
        yw_engine::walletconnect::worker::ConnectError,
    > {
        Err(yw_engine::walletconnect::worker::ConnectError::Network)
    }
}

fn no_p256(_: &[u8; 32], _: &[u8; 32], _: &[u8; 32], _: &[u8; 64]) -> bool {
    false
}

impl yw_engine::services::WcPlatform for FrontOnly {
    fn connector(&self) -> Box<dyn yw_engine::walletconnect::worker::RelayConnector> {
        Box::new(NoRelay)
    }

    fn verify_http(&self) -> Option<Box<dyn yw_engine::walletconnect::verify::VerifyHttp + Send>> {
        None
    }

    fn p256(&self) -> yw_engine::walletconnect::verify::P256Verify {
        no_p256
    }

    fn front_only(&self) -> bool {
        true
    }
}

/// 2026-12-11 A7-2 (spec/15 §12.1): the screen going off locks before the wallet hears that the
/// app is hidden, so the relay worker is told the lock first — its 4100 answers still go over the
/// open connection — and never "away" before it (found on the `sp37` lab run: before, "away"
/// closed the connection and the lock's answers were dropped). `back` alone is "away".
#[test]
fn the_screen_off_tells_the_relay_the_lock_first() {
    use yw_engine::testkit::WalletTestExt as _;
    use yw_engine::walletconnect::worker::{Input, Lifetime, WcCommand, WcHandle};
    const OFF: &str = r#"{"t":"life","e":"screen_off"}"#;
    const BACK: &str = r#"{"t":"life","e":"back"}"#;
    let commands = |rx: &std::sync::mpsc::Receiver<Input>| -> Vec<WcCommand> {
        rx.try_iter()
            .filter_map(|input| match input {
                Input::Command(command) => Some(command),
                _ => None,
            })
            .collect()
    };
    // 2026-12-11 A7-2 review (spec/15 §18 121 (4)): also Java's `back` (the Activities'
    // `onStop`) before the screen-off broadcast, an order the platform does not fix: the relay is
    // told away, then the lock, whose answers the worker's `AWAY_GRACE_MS` still sends
    // (yw-engine `android_relay_lifetime_follows_the_front_and_the_lock`, step 7).
    for (lives, expected) in [
        (&[OFF][..], &[Lifetime::Locked][..]),
        (&[BACK][..], &[Lifetime::Away][..]),
        (&[BACK, OFF][..], &[Lifetime::Away, Lifetime::Locked][..]),
    ] {
        let (mut host, _clock) = unlocked_host();
        let wallet = host.wallet_mut();
        wallet.meta = Some(yw_engine::meta::Meta::new_in(yw_core::lang::Lang::Ko));
        wallet.services_mut().walletconnect = Some(Box::new(FrontOnly));
        let (tx, rx) = std::sync::mpsc::channel();
        wallet.wc.handle = Some(WcHandle { tx, thread: None });
        wallet.on_cmd(yw_engine::cmd::Cmd::MainHidden(false));
        assert_eq!(commands(&rx), vec![WcCommand::Lifetime(Lifetime::Front)]);
        for life in lives {
            let _ = host.on_wire_input(life.as_bytes()).unwrap();
        }
        let expected: Vec<WcCommand> = expected.iter().map(|l| WcCommand::Lifetime(*l)).collect();
        assert_eq!(commands(&rx), expected, "{lives:?}");
    }
}

/// 2026-11-25 A2-8 (spec/15 §5.4): `back` asks for the wake; a short absence does not lock; a
/// long one locks on the way back before the screen is drawn, and the frames end with a fresh
/// model and the `shown` of that `front`.
#[test]
fn the_background_lock_is_checked_before_drawing() {
    let (mut host, clock) = unlocked_host();
    // 2026-12-11 A7-4 review: an unlocked wallet's meta, so the background time is its default
    // minute (unlocked with no meta it is 0).
    host.wallet_mut().meta = Some(yw_engine::meta::Meta::default());
    at(&clock, 1_000);
    let (_, frames) = host.on_wire_input(br#"{"t":"life","e":"back"}"#).unwrap();
    assert_eq!(
        texts(&frames).last().map(String::as_str),
        Some(r#"{"t":"wake","ms":60500}"#)
    );
    assert!(host.away().is_away());
    // Back after 30 s: no lock.
    at(&clock, 31_000);
    let (_, frames) = host.on_wire_input(br#"{"t":"life","e":"front"}"#).unwrap();
    let frames = texts(&frames);
    assert_eq!(host.wallet().screen, Screen::Main);
    assert_eq!(
        frames.last().map(String::as_str),
        Some(r#"{"t":"shown","n":1}"#)
    );
    assert!(frames[frames.len() - 2].starts_with(r#"{"t":"model","#));
    // Away for the whole time (the process was frozen, no wake): locked before the model.
    at(&clock, 40_000);
    let _ = host.on_wire_input(br#"{"t":"life","e":"back"}"#).unwrap();
    at(&clock, 40_000 + 60_500);
    let (_, frames) = host.on_wire_input(br#"{"t":"life","e":"front"}"#).unwrap();
    assert_eq!(host.wallet().mode, AppMode::Locked);
    assert_eq!(host.wallet().screen, Screen::Locked);
    let frames = texts(&frames);
    assert_eq!(
        frames.last().map(String::as_str),
        Some(r#"{"t":"shown","n":2}"#)
    );
    assert!(!host.away().is_away());
}

/// 2026-11-25 A2-8 (spec/15 §5.4): the wake timer locks in the background when due and asks again
/// when early; with the time 0 the lock is due once the settle time passed.
#[test]
fn the_wake_locks_in_the_background() {
    let (mut host, clock) = unlocked_host();
    // 2026-12-11 A7-4 review: an unlocked wallet's meta, so the background time is its default
    // minute (unlocked with no meta it is 0).
    host.wallet_mut().meta = Some(yw_engine::meta::Meta::default());
    at(&clock, 0);
    let _ = host.on_wire_input(br#"{"t":"life","e":"back"}"#).unwrap();
    at(&clock, 1_000);
    let (_, frames) = host.on_wire_input(super::WAKE_INPUT).unwrap();
    assert_eq!(texts(&frames), [r#"{"t":"wake","ms":59500}"#]);
    assert!(matches!(host.wallet().mode, AppMode::Unlocked { .. }));
    at(&clock, 60_500);
    let _ = host.on_wire_input(super::WAKE_INPUT).unwrap();
    assert_eq!(host.wallet().mode, AppMode::Locked);
    // A wake when not away does nothing.
    let (_, frames) = host.on_wire_input(super::WAKE_INPUT).unwrap();
    assert!(frames.is_empty());
    // Time 0.
    let (host, clock) = unlocked_host();
    let mut host = host.with_background_ms(0);
    at(&clock, 5_000);
    let (_, frames) = host.on_wire_input(br#"{"t":"life","e":"back"}"#).unwrap();
    assert_eq!(
        texts(&frames).last().map(String::as_str),
        Some(r#"{"t":"wake","ms":500}"#)
    );
    at(&clock, 5_500);
    let _ = host.on_wire_input(super::WAKE_INPUT).unwrap();
    assert_eq!(host.wallet().mode, AppMode::Locked);
}

/// 2026-11-25 A2-8: the events input hands the workers' results to the wallet (here the key
/// worker's load: a locked vault), and the tick drains them too.
#[test]
fn the_events_input_drains_the_workers_results() {
    use yw_core::vault::VaultStatus;
    use yw_engine::events::{EventQueue, KeyOutcome, KeyResult, UiEvent};

    let mut host = host();
    let _ = host.start();
    let events = Arc::new(EventQueue::new(Box::new(|| {})));
    host.wallet_mut().events = Some(Arc::clone(&events));
    host.wallet_mut().mode = AppMode::Starting;
    host.wallet_mut().screen = Screen::Starting;
    let push = || {
        events
            .push(UiEvent::Key(Box::new(KeyResult {
                epoch: 0,
                outcome: KeyOutcome::Loaded {
                    status: VaultStatus::Locked,
                    leftover: false,
                },
            })))
            .unwrap();
    };
    push();
    let (_, frames) = host.on_wire_input(super::EVENTS_INPUT).unwrap();
    assert_eq!(host.wallet().mode, AppMode::Locked);
    assert!(
        texts(&frames)
            .iter()
            .any(|frame| frame.starts_with(r#"{"t":"model","#))
    );
    assert_eq!(super::EVENTS_FRAME, super::EVENTS_INPUT);
    assert_eq!(ui_kind(super::EVENTS_FRAME), UiKind::Other);
    // The tick drains them first.
    host.wallet_mut().mode = AppMode::Starting;
    push();
    let _ = host.on_wire_input(br#"{"t":"tick"}"#).unwrap();
    assert_eq!(host.wallet().mode, AppMode::Locked);
}

/// 2026-11-25 A2-8 (spec/04 §5.1): a press restarts the idle clock (`Cmd::Input`); with no
/// input the idle lock comes after the set minutes.
#[test]
fn a_press_restarts_the_idle_clock() {
    let (mut host, clock) = unlocked_host();
    let minutes = u64::from(host.wallet().settings.auto_lock_minutes);
    let limit = minutes * 60_000;
    at(&clock, limit - 1_000);
    let lock = slot_of(&host, Press::Core(CorePress::Lock));
    // A stale press (another revision) is still the user's input: the clock restarts.
    let stale = format!(r#"{{"t":"press","rev":0,"slot":{lock}}}"#);
    let _ = host.on_wire_input(stale.as_bytes()).unwrap();
    at(&clock, limit + 500);
    let _ = host.on_wire_input(br#"{"t":"tick"}"#).unwrap();
    assert!(matches!(host.wallet().mode, AppMode::Unlocked { .. }));
    at(&clock, 2 * limit);
    let _ = host.on_wire_input(br#"{"t":"tick"}"#).unwrap();
    assert_eq!(host.wallet().mode, AppMode::Locked);
}

/// 2026-11-27 A3-3b (spec/15 §3.2): Central Europe's offsets from 1986 to 2032 with the 2027
/// summer-time jump at 2027-03-28T01:00:00Z (`crate::tz`).
fn berlin_input() -> String {
    r#"{"t":"tz","from":504921600,"until":1956528000,"base":3600,"tr":[[1774746000,7200],[1792890000,3600],[1806195600,7200],[1824944400,3600]]}"#.to_owned()
}

fn models(frames: &[String]) -> Vec<&String> {
    frames
        .iter()
        .filter(|frame| frame.starts_with(r#"{"t":"model","#))
        .collect()
}

/// 2026-11-27 A3-3b: the locked screen's `vault.ywv` line in UTC with its suffix before any table;
/// a table draws it again in local time, on each side of the summer-time jump; the same table
/// again draws nothing; `{"t":"tz"}` and a refused table go back to UTC (the old table never
/// stays).
#[test]
fn the_offset_table_sets_the_local_time() {
    let (mut host, _clock) = unlocked_host();
    let _ = host
        .on_wire_input(br#"{"t":"life","e":"screen_off"}"#)
        .unwrap();
    assert_eq!(host.wallet().screen, Screen::Locked);
    // 2027-03-28T00:59:00Z, a minute before the jump.
    host.wallet_mut().guard.vault_file = Some((3, 1_806_195_540_000));
    let utc = texts(&host.resync());
    assert!(
        models(&utc)
            .iter()
            .any(|model| model.contains("2027-03-28 00:59 UTC")),
        "{utc:?}"
    );
    let (outcome, frames) = host.on_wire_input(berlin_input().as_bytes()).unwrap();
    assert_eq!(outcome, InputOutcome::Done);
    let frames = texts(&frames);
    let drawn = models(&frames);
    assert_eq!(drawn.len(), 1, "{frames:?}");
    assert!(drawn[0].contains("2027-03-28 01:59"), "{frames:?}");
    assert!(!drawn[0].contains("UTC"), "{frames:?}");
    // 2027-03-28T01:00:00Z, the jump itself: 03:00 local.
    host.wallet_mut().guard.vault_file = Some((3, 1_806_195_600_000));
    let after = texts(&host.resync());
    assert!(
        models(&after)
            .iter()
            .any(|model| model.contains("2027-03-28 03:00")),
        "{after:?}"
    );
    // The same table again: nothing drawn.
    let (_, frames) = host.on_wire_input(berlin_input().as_bytes()).unwrap();
    assert!(texts(&frames).is_empty(), "{:?}", texts(&frames));
    // A refused table: UTC again, drawn at once.
    let broken = berlin_input().replace("[1806195600,7200]", "[1806195600,99999]");
    let (_, frames) = host.on_wire_input(broken.as_bytes()).unwrap();
    let frames = texts(&frames);
    assert!(
        models(&frames)
            .iter()
            .any(|model| model.contains("2027-03-28 01:00 UTC")),
        "{frames:?}"
    );
    assert_eq!(host.facts().local_wall_ms(1_806_195_600_000), None);
    // A table, then Java's "no zone": UTC again.
    let _ = host.on_wire_input(berlin_input().as_bytes()).unwrap();
    assert!(host.facts().local_wall_ms(1_806_195_600_000).is_some());
    let (_, frames) = host.on_wire_input(br#"{"t":"tz"}"#).unwrap();
    assert_eq!(models(&texts(&frames)).len(), 1);
    assert_eq!(host.facts().local_wall_ms(1_806_195_600_000), None);
}

/// 2026-11-27 A3-3b: a table input is not the user's input (it does not restart the idle clock).
#[test]
fn a_table_is_not_the_users_input() {
    let (mut host, clock) = unlocked_host();
    let minutes = u64::from(host.wallet().settings.auto_lock_minutes);
    let limit = minutes * 60_000;
    at(&clock, limit - 1_000);
    let _ = host.on_wire_input(berlin_input().as_bytes()).unwrap();
    at(&clock, limit + 500);
    let _ = host.on_wire_input(br#"{"t":"tick"}"#).unwrap();
    assert_eq!(host.wallet().mode, AppMode::Locked);
}

/// A host with the in-app browser's dispatcher and document host attached (2026-12-05 A4-7), the
/// wallet locked or unlocked, the events queue ringing `ring`.
fn relay_host(locked: bool, ring: fn()) -> (UiHost, Arc<ManualClock>) {
    use std::sync::atomic::AtomicBool;

    use yw_engine::browser::router::{CoreLink, DocumentRouter, RouterConfig, RouterInbox};
    use yw_engine::wallet::app_browser::BrowserUi;

    use crate::doc_host::{self, DocHost};

    let (mut host, clock) = unlocked_host();
    if locked {
        host.wallet_mut().mode = AppMode::Locked;
        host.wallet_mut().screen = Screen::Locked;
    }
    let events = Arc::new(yw_engine::events::EventQueue::new(Box::new(ring)));
    let (rpc_tx, _rpc_rx) = std::sync::mpsc::channel();
    let browser = BrowserUi::new(
        &events,
        None,
        Arc::clone(&clock) as Arc<dyn yw_platform::clock::Clock>,
    );
    let due = Arc::new(AtomicBool::new(false));
    let inbox = RouterInbox::new(doc_host::bell(Arc::clone(&due), ring));
    let link = CoreLink::open(Arc::clone(&browser.core), &inbox);
    let router = DocumentRouter::new(
        link,
        inbox,
        RouterConfig {
            extension_id: yw_engine::browser::pinned_extension_id()
                .unwrap_or_default()
                .to_owned(),
            clock: Arc::clone(&clock) as Arc<dyn yw_platform::clock::Clock>,
            ids: yw_engine::browser::router::os_ids(),
        },
    )
    .unwrap();
    host.wallet_mut().browser_attached(browser, None);
    host.wallet_mut().workers_attached(events, rpc_tx);
    host.attach_doc(DocHost::new(router, due));
    // The dispatcher learns the wallet's state with the next refresh.
    let _ = host.on_wire_input(br#"{"t":"tick"}"#).unwrap();
    (host, clock)
}

const RELAY_SITE: &str = "https://dapp.example";
const RELAY_PORT: &str = "0123456789abcdef0123456789abcdef";

fn relay_control(kind: u8, link: u32, tab: u32, generation: u32) -> Vec<u8> {
    crate::doc_host::encode(kind, link, tab, generation, &[], &[])
}

fn relay_message(link: u32, generation: u32, origin: &str, text: &str) -> Vec<u8> {
    crate::doc_host::encode(
        crate::doc_host::KIND_MESSAGE,
        link,
        1,
        generation,
        origin.as_bytes(),
        text.as_bytes(),
    )
}

fn relay_port_open(port: &str) -> String {
    format!(r#"{{"namespace":"your-wallet","version":1,"kind":"port-open","port":"{port}"}}"#)
}

fn relay_request(nonce: &str, id: u64, method: &str) -> String {
    format!(
        r#"{{"namespace":"your-wallet","version":1,"kind":"request","activationNonce":"{nonce}","id":"{id:032x}","method":"{method}","params":[]}}"#
    )
}

/// Link `link`, tab 1, generation `generation` and its port open: the activation nonce.
fn relay_open(host: &mut UiHost, link: u32, generation: u32) -> String {
    use crate::doc_host::{KIND_GEN_UP, KIND_LINK, KIND_TAB_OPEN};

    assert!(host.on_page_input(&relay_control(KIND_LINK, link, 0, 0)));
    assert!(host.on_page_input(&relay_control(KIND_TAB_OPEN, link, 1, 0)));
    assert!(host.on_page_input(&relay_control(KIND_GEN_UP, link, 1, generation)));
    assert!(host.on_page_input(&relay_message(
        link,
        generation,
        RELAY_SITE,
        &relay_port_open(RELAY_PORT)
    )));
    let replies = host.take_page_out();
    assert_eq!(replies.len(), 1, "{replies:?}");
    let activated = String::from_utf8(replies[0].text.clone()).unwrap();
    assert!(activated.contains(r#""kind":"activated""#), "{activated}");
    activated
        .split(r#""activationNonce":""#)
        .nth(1)
        .and_then(|rest| rest.get(..64))
        .unwrap()
        .to_owned()
}

/// 2026-12-05 A4-7 (spec/15 §7.5): the relay scripted over the host, under the deferred schedule
/// (the effects' answers come after the entry). A locked wallet: a page's connect asks for the
/// unlock window; the page's next document ends its request (taken out of the queue); a replayed
/// message of the old document, another link's or the localhost toggle's refusal is never
/// answered. 2026-12-05 A4-7 review (spec/15 §18 105 (6)): the dispatcher's events reach the
/// wallet in the page input's own entry (before, only with the events input that the doorbell
/// asked for), so the navigation's cancel is in the wallet before any later input; and a second
/// `:browser` life's first tab connects (§18 105 (1)).
#[test]
fn the_relay_scripted_over_the_host() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::doc_host::{KIND_GEN_UP, KIND_LOST};

    static RINGS: AtomicUsize = AtomicUsize::new(0);
    fn ring() {
        RINGS.fetch_add(1, Ordering::SeqCst);
    }
    let (mut host, _clock) = relay_host(true, ring);
    let site = RELAY_SITE;
    let nonce = relay_open(&mut host, 1, 1);
    let request = |id: u64| relay_request(&nonce, id, "eth_requestAccounts");
    let rings = RINGS.load(Ordering::SeqCst);
    assert!(host.on_page_input(&relay_message(1, 1, site, &request(1))));
    assert!(host.take_page_out().is_empty(), "a connect waits");
    assert!(
        RINGS.load(Ordering::SeqCst) > rings,
        "the events doorbell rang"
    );
    // The request reached the wallet in the same entry, which asks for the unlock window
    // (spec/04 §2.5).
    assert_eq!(host.wallet().evm.queue.len(), 1);
    let frames = host.take_frames();
    assert!(
        texts(&frames)
            .iter()
            .any(|frame| frame.starts_with(r#"{"t":"s_open""#)),
        "{:?}",
        texts(&frames)
    );
    // The tab's next document: the request ends in the same entry (no answer to either
    // document).
    assert!(host.on_page_input(&relay_control(KIND_GEN_UP, 1, 1, 2)));
    assert_eq!(host.wallet().evm.queue.len(), 0);
    assert!(host.take_page_out().is_empty());
    // The old document's replayed request, another link's frame, an http origin with the toggle
    // off: never answered, nothing queued.
    assert!(host.on_page_input(&relay_message(1, 1, site, &request(2))));
    assert!(host.on_page_input(&relay_message(2, 2, site, &relay_port_open(RELAY_PORT))));
    assert!(host.on_page_input(&relay_message(
        1,
        2,
        "http://localhost:5173",
        &relay_port_open(RELAY_PORT)
    )));
    assert!(host.take_page_out().is_empty());
    let _ = host.on_wire_input(super::EVENTS_INPUT).unwrap();
    assert_eq!(host.wallet().evm.queue.len(), 0);
    let drops = host.doc().unwrap().drops();
    assert_eq!(
        (drops.stale_document, drops.stale_link, drops.origin),
        (1, 1, 1)
    );
    // `:browser` died and a new one links: its tab 1, generation 1, connects (the old life's tab 1
    // had reached generation 2) and its connect is queued.
    assert!(host.on_page_input(&relay_control(KIND_LOST, 1, 0, 0)));
    let nonce = relay_open(&mut host, 2, 1);
    assert!(host.on_page_input(&relay_message(
        2,
        1,
        site,
        &relay_request(&nonce, 3, "eth_requestAccounts")
    )));
    assert_eq!(host.wallet().evm.queue.len(), 1);
    // No page input is the user's input, and no frame of the host carries the page's text.
    assert!(!host.on_page_input(b"{\"t\":\"tick\"}"));
}

/// 2026-12-05 A4-7 review (spec/15 §5.4, §18 105 (2)): while only `:browser` is in front no
/// Activity of the main process ticks; a page's request after the idle time still finds the wallet
/// locked (the page input runs the idle part first), so it asks for the unlock window, never an
/// approval window of the unlocked wallet.
#[test]
fn a_page_request_after_the_idle_time_finds_the_wallet_locked() {
    fn ring() {}
    let (mut host, clock) = relay_host(false, ring);
    let nonce = relay_open(&mut host, 1, 1);
    let _ = host.take_frames();
    let idle_ms = u64::from(host.wallet().settings.auto_lock_minutes) * 60_000;
    at(&clock, idle_ms + 1_000);
    assert!(host.on_page_input(&relay_message(
        1,
        1,
        RELAY_SITE,
        &relay_request(&nonce, 1, "eth_requestAccounts")
    )));
    assert_eq!(host.wallet().mode, AppMode::Locked);
    let frames = texts(&host.take_frames());
    assert!(
        frames
            .iter()
            .any(|frame| frame.starts_with(r#"{"t":"s_open""#)),
        "{frames:?}"
    );
    assert!(
        !frames
            .iter()
            .any(|frame| frame.starts_with(r#"{"t":"a_open""#)),
        "{frames:?}"
    );
}

/// The in-app browser's settings and texts (2026-12-05 A4-8, spec/15 §7.4 `CONFIG`): one
/// `b_config` frame at the start, none while nothing changed, one after a language change and
/// after a resync; every text of the catalogue by name, in the app's language, and nothing else.
#[test]
fn the_browser_config_follows_the_toggle_and_the_language() {
    let mut host = host();
    let _ = host.start();
    let first = String::from_utf8(host.take_browser_config().unwrap()).unwrap();
    assert!(
        first.starts_with(
            r#"{"t":"b_config","localhost":false,"modes":"off,off,off","sb":true,"wipe":0,"notice":true,"texts":{"#
        ),
        "{first}"
    );
    for entry in yw_engine::browser::tab::text::ALL {
        assert!(
            first.contains(&format!("\"{}\":", entry.name)),
            "{}",
            entry.name
        );
    }
    assert!(first.contains(yw_engine::browser::tab::text::OPEN.ko));
    assert!(host.take_browser_config().is_none());
    host.wallet_mut().settings.language = yw_core::lang::Lang::En;
    let english = String::from_utf8(host.take_browser_config().unwrap()).unwrap();
    assert!(english.contains(r#""OPEN":"In-app browser""#), "{english}");
    host.wallet_mut().settings.allow_localhost_dapps = true;
    let on = String::from_utf8(host.take_browser_config().unwrap()).unwrap();
    assert!(on.contains(r#""localhost":true"#), "{on}");
    assert!(host.take_browser_config().is_none());
    // 2026-12-06 (A4-8b): the settings' modes and Safe Browsing, and one more frame per wipe.
    host.wallet_mut().settings.browser.modes = yw_engine::settings::BrowserModes::OFF
        .with(yw_engine::settings::CompatChoice::EvmRabby)
        .with(yw_engine::settings::CompatChoice::BtcXverse);
    host.wallet_mut().settings.browser.safe_browsing = false;
    let modes = String::from_utf8(host.take_browser_config().unwrap()).unwrap();
    assert!(
        modes.contains(r#""modes":"rabby,off,xverse","sb":false,"wipe":0,"#),
        "{modes}"
    );
    host.wallet_mut().on_cmd(yw_engine::cmd::Cmd::Press {
        press: yw_engine::cmd::Press::Core(yw_engine::cmd::CorePress::BrowserWipe),
        input: yw_engine::form::PressInput::default(),
    });
    let wiped = String::from_utf8(host.take_browser_config().unwrap()).unwrap();
    assert!(wiped.contains(r#""wipe":1,"#), "{wiped}");
    assert!(host.take_browser_config().is_none());
    host.forget_browser_config();
    assert!(host.take_browser_config().is_some());
    let _ = host.resync();
    assert!(host.take_browser_config().is_some());
    assert_eq!(ui_kind(on.as_bytes()), UiKind::Other);
}

/// An unlocked wallet with the in-app browser (2026-12-07 A4-11) and an empty meta.
fn browser_host() -> UiHost {
    browser_host_at().0
}

/// [`browser_host`] with its clock (2026-12-07 A4-11 review).
fn browser_host_at() -> (UiHost, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::default());
    let mut wallet = Wallet::new(
        Box::new(NoFiles),
        Services {
            llm: Arc::new(|_endpoint| None),
            walletconnect: None,
            ua_platform: "android",
            touch_approval: true,
            biometrics: false,
            session_localhost: true,
            in_app_browser: true,
            card_tap: false,
            card_nfc: None,
            loopback_ai: false,
        },
        false,
        Settings::default(),
        ApiKeys::default(),
        Arc::clone(&clock) as Arc<dyn yw_platform::clock::Clock>,
        0,
    );
    wallet.mode = AppMode::Unlocked {
        alt_passphrase: false,
    };
    wallet.screen = Screen::Main;
    wallet.meta = Some(yw_engine::meta::Meta::default());
    let mut host = UiHost::new(wallet);
    let _ = host.start();
    (host, clock)
}

fn core_press(host: &mut UiHost, press: CorePress) -> Vec<String> {
    host.wallet_mut().on_cmd(yw_engine::cmd::Cmd::Press {
        press: Press::Core(press),
        input: yw_engine::form::PressInput::default(),
    });
    host.drain();
    texts(&host.take_frames())
}

const TX: &str = "0x00000000000000000000000000000000000000000000000000000000000000aa";

/// 2026-12-07 A4-11 (spec/15 §7.1, §7.4, §18 64): the browser button and an explorer link wait
/// behind the first-run notice, which the screen draws alone; `닫기` opens nothing; `확인하고
/// 열기` opens the waiting one (`b_open`), says so in the meta and in `b_config` (`notice`), and
/// later opens go at once — an explorer link as a `b_open` with the URL of the wallet's own
/// template, answered as opened. A lock drops a waiting open.
#[test]
fn the_browser_and_explorer_links_open_behind_the_notice() {
    let mut host = browser_host();
    let config = String::from_utf8(host.take_browser_config().unwrap()).unwrap();
    assert!(config.contains(r#""notice":false"#), "{config}");
    let notice = yw_engine::testkit::screen::core::text::BROWSER_NOTICE_TITLE.ko;
    let (_, frames) = host.on_wire_input(super::BROWSER_OPEN_INPUT).unwrap();
    let frames = texts(&frames);
    assert!(
        !frames.iter().any(|f| f.starts_with(r#"{"t":"b_open""#)),
        "{frames:?}"
    );
    assert!(frames.iter().any(|f| f.contains(notice)), "{frames:?}");
    let frames = core_press(&mut host, CorePress::BrowserNoticeCancel);
    assert!(
        !frames.iter().any(|f| f.starts_with(r#"{"t":"b_open""#)),
        "{frames:?}"
    );
    assert!(!frames.iter().any(|f| f.contains(notice)), "{frames:?}");
    // An explorer link waits too; a lock drops it.
    host.wallet_mut()
        .open_explorer_tx(yw_engine::explorer::ExplorerNet::Evm(1), TX);
    host.drain();
    let frames = texts(&host.take_frames());
    assert!(
        !frames.iter().any(|f| f.starts_with(r#"{"t":"b_open""#)),
        "{frames:?}"
    );
    assert!(frames.iter().any(|f| f.contains(notice)), "{frames:?}");
    let _ = host
        .on_wire_input(br#"{"t":"life","e":"screen_off"}"#)
        .unwrap();
    assert_eq!(host.wallet().mode, AppMode::Locked);
    let frames = core_press(&mut host, CorePress::BrowserNoticeOk);
    assert!(
        !frames.iter().any(|f| f.starts_with(r#"{"t":"b_open""#)),
        "{frames:?}"
    );
    assert!(!frames.iter().any(|f| f.contains(notice)), "{frames:?}");
    assert!(
        host.take_browser_config().is_none(),
        "still not acknowledged"
    );
    // Unlocked again: the button, the notice, its OK.
    host.wallet_mut().mode = AppMode::Unlocked {
        alt_passphrase: false,
    };
    host.wallet_mut().screen = Screen::Main;
    host.wallet_mut().meta = Some(yw_engine::meta::Meta::default());
    let _ = host.on_wire_input(super::BROWSER_OPEN_INPUT).unwrap();
    let frames = core_press(&mut host, CorePress::BrowserNoticeOk);
    assert!(
        frames.iter().any(|f| f == r#"{"t":"b_open"}"#),
        "{frames:?}"
    );
    assert!(host.wallet().meta.as_ref().unwrap().browser_notice);
    let config = String::from_utf8(host.take_browser_config().unwrap()).unwrap();
    assert!(config.contains(r#""notice":true"#), "{config}");
    // Acknowledged: an explorer link opens at once, in a tab, with the template's URL.
    host.wallet_mut()
        .open_explorer_tx(yw_engine::explorer::ExplorerNet::Evm(1), TX);
    host.drain();
    let frames = texts(&host.take_frames());
    let open = frames
        .iter()
        .find(|f| f.starts_with(r#"{"t":"b_open","url":"https://"#));
    assert!(open.is_some_and(|open| open.contains(TX)), "{frames:?}");
    let _ = host.on_wire_input(super::BROWSER_OPEN_INPUT).unwrap();
    let frames = texts(&host.take_frames());
    assert!(!frames.iter().any(|f| f.contains(notice)), "{frames:?}");
}

/// 2026-12-07 A4-11 (spec/15 §7.1): `:browser`'s bookmark input is two members and a URL of
/// graphic ASCII; the wallet keeps an https URL with a valid origin in the unlocked meta only,
/// once, and opens a bookmark behind the notice in a new tab; `삭제` removes it.
#[test]
fn bookmarks_are_kept_only_in_the_unlocked_meta() {
    use super::decode_bookmark;
    assert_eq!(
        decode_bookmark(br#"{"t":"b_mark","url":"https://a.example/"}"#).as_deref(),
        Some("https://a.example/")
    );
    for bad in [
        &br#"{"t":"b_mark","url":"https://a.example/","x":1}"#[..],
        br#"{"t":"b_mark","url":""}"#,
        br#"{"t":"b_mark","url":"https://a.example/ b"}"#,
        b"{\"t\":\"b_mark\",\"url\":\"https://\\u00e4.example/\"}",
        br#"{"t":"b_mark","url":1}"#,
        br#"{"t":"b_mark"}"#,
    ] {
        assert_eq!(
            decode_bookmark(bad),
            None,
            "{}",
            String::from_utf8_lossy(bad)
        );
    }
    let long = format!(
        r#"{{"t":"b_mark","url":"https://a.example/{}"}}"#,
        "a".repeat(yw_engine::browser::bookmark::URL_MAX)
    );
    assert_eq!(decode_bookmark(long.as_bytes()), None);
    let mut host = browser_host();
    for url in [
        "http://a.example/",
        "https://user@a.example/",
        "https://A.example/",
        "https://a.example/",
        "https://a.example/",
    ] {
        let input = format!(r#"{{"t":"b_mark","url":"{url}"}}"#);
        assert!(host.on_wire_input(input.as_bytes()).is_ok());
    }
    assert!(
        host.on_wire_input(br#"{"t":"b_mark","url":"x","y":1}"#)
            .is_err()
    );
    let meta = host.wallet().meta.as_ref().unwrap();
    assert_eq!(meta.bookmarks.len(), 1);
    assert_eq!(meta.bookmarks.get(0).unwrap().url(), "https://a.example/");
    // Opened behind the notice, in a new tab.
    let _ = core_press(&mut host, CorePress::BookmarkOpen(yw_engine::cmd::Row(0)));
    let frames = core_press(&mut host, CorePress::BrowserNoticeOk);
    assert!(
        frames
            .iter()
            .any(|f| f == r#"{"t":"b_open","url":"https://a.example/"}"#),
        "{frames:?}"
    );
    let _ = core_press(&mut host, CorePress::BookmarkRemove(yw_engine::cmd::Row(0)));
    assert!(host.wallet().meta.as_ref().unwrap().bookmarks.is_empty());
    // Locked: nothing is kept.
    host.wallet_mut().mode = AppMode::Locked;
    let _ = host
        .on_wire_input(br#"{"t":"b_mark","url":"https://b.example/"}"#)
        .unwrap();
    assert!(host.wallet().meta.as_ref().unwrap().bookmarks.is_empty());
}

/// 2026-12-17 (spec/15 §7.1, §18 144): `:browser`'s visit and forget inputs are exactly two
/// members and an origin of 1–256 bytes of graphic ASCII.
#[test]
fn visit_and_forget_inputs_are_two_members_and_an_origin() {
    use super::decode_origin_input;
    assert_eq!(
        decode_origin_input(
            br#"{"t":"b_visit","origin":"https://a.example"}"#,
            "b_visit"
        )
        .as_deref(),
        Some("https://a.example")
    );
    assert_eq!(
        decode_origin_input(
            br#"{"t":"b_forget","origin":"https://a.example"}"#,
            "b_forget"
        )
        .as_deref(),
        Some("https://a.example")
    );
    for bad in [
        &br#"{"t":"b_visit","origin":"https://a.example","x":1}"#[..],
        br#"{"t":"b_visit","origin":""}"#,
        br#"{"t":"b_visit","origin":"https://a .example"}"#,
        br#"{"t":"b_visit","origin":"https://\u00e4.example"}"#,
        br#"{"t":"b_visit","origin":1}"#,
        br#"{"t":"b_visit"}"#,
        br#"{"t":"b_forget","origin":"https://a.example"}"#,
    ] {
        assert_eq!(
            decode_origin_input(bad, "b_visit"),
            None,
            "{}",
            String::from_utf8_lossy(bad)
        );
    }
    let long = format!(
        r#"{{"t":"b_visit","origin":"https://{}.example"}}"#,
        "a".repeat(yw_core::policy::MAX_ORIGIN_BYTES)
    );
    assert_eq!(decode_origin_input(long.as_bytes(), "b_visit"), None);
}

/// 2026-12-17 (spec/15 §7.1, §18 144): `:browser`'s visit and forget inputs are two members and
/// an origin of graphic ASCII; the wallet keeps an https origin of another host in the unlocked
/// meta only, newest first and once; `b_config` carries the visited origins and the bookmarks
/// while unlocked with the wallet's own passphrase and none after a lock; a suggestion's `✕`
/// takes one off and the site-data wipe all of them (not the bookmarks).
#[test]
fn visited_sites_are_recorded_suggested_and_forgotten() {
    let visit = |host: &mut UiHost, origin: &str| {
        let input = format!(r#"{{"t":"b_visit","origin":"{origin}"}}"#);
        assert!(host.on_wire_input(input.as_bytes()).is_ok(), "{origin}");
    };
    let history = |host: &UiHost| -> Vec<String> {
        host.wallet()
            .meta
            .as_ref()
            .map(|meta| {
                meta.browser_history
                    .iter()
                    .map(|visit| visit.origin().to_owned())
                    .collect()
            })
            .unwrap_or_default()
    };
    let config =
        |host: &mut UiHost| String::from_utf8(host.take_browser_config().unwrap()).unwrap();
    let mut host = browser_host();
    assert!(config(&mut host).ends_with(r#","history":[],"marks":[]}"#));
    for origin in [
        "http://a.example",
        "http://localhost:5173",
        "https://a.example/path",
        "https://localhost",
        "https://127.0.0.1:8443",
        "https://A.example",
        "https://a.example",
        "https://b.example",
        "https://a.example",
    ] {
        visit(&mut host, origin);
    }
    assert!(
        host.on_wire_input(br#"{"t":"b_visit","origin":"x","y":1}"#)
            .is_err()
    );
    assert_eq!(history(&host), ["https://a.example", "https://b.example"]);
    assert!(
        config(&mut host)
            .ends_with(r#","history":["https://a.example","https://b.example"],"marks":[]}"#)
    );
    assert!(host.take_browser_config().is_none(), "nothing changed");
    let _ = host
        .on_wire_input(br#"{"t":"b_mark","url":"https://c.example/x?y=1"}"#)
        .unwrap();
    assert!(config(&mut host).ends_with(
        r#","history":["https://a.example","https://b.example"],"marks":["https://c.example/x?y=1"]}"#
    ));
    // The address bar's `✕`.
    let _ = host
        .on_wire_input(br#"{"t":"b_forget","origin":"https://b.example"}"#)
        .unwrap();
    assert_eq!(history(&host), ["https://a.example"]);
    assert!(config(&mut host).contains(r#""history":["https://a.example"],"#));
    // The site-data wipe: the visited sites go, the bookmarks stay.
    let _ = core_press(&mut host, CorePress::BrowserWipe);
    assert!(history(&host).is_empty());
    assert!(config(&mut host).ends_with(r#","history":[],"marks":["https://c.example/x?y=1"]}"#));
    // `방문 기록 지우기`.
    visit(&mut host, "https://d.example");
    assert_eq!(history(&host), ["https://d.example"]);
    let _ = core_press(&mut host, CorePress::BrowserHistoryClear);
    assert!(history(&host).is_empty());
    // A lock: no suggestion is left in `:browser`, and nothing is recorded.
    visit(&mut host, "https://d.example");
    let _ = host.take_browser_config();
    let _ = host
        .on_wire_input(br#"{"t":"life","e":"screen_off"}"#)
        .unwrap();
    assert_eq!(host.wallet().mode, AppMode::Locked);
    assert!(config(&mut host).ends_with(r#","history":[],"marks":[]}"#));
    host.wallet_mut().meta = Some(yw_engine::meta::Meta::default());
    visit(&mut host, "https://e.example");
    assert!(history(&host).is_empty());
    // A session of another passphrase neither records nor suggests.
    host.wallet_mut().mode = AppMode::Unlocked {
        alt_passphrase: true,
    };
    visit(&mut host, "https://e.example");
    assert!(history(&host).is_empty());
    assert!(host.take_browser_config().is_none());
}

/// The key worker loaded `meta` (2026-12-07 A4-11 review).
fn meta_loaded(host: &mut UiHost, meta: yw_engine::meta::Meta) {
    use yw_engine::events::{KeyOutcome, KeyResult, MetaLoaded, UiEvent};
    use yw_engine::testkit::WalletTestExt as _;
    let epoch = host.wallet().lock_epoch();
    host.wallet_mut()
        .worker_event(UiEvent::Key(Box::new(KeyResult {
            epoch,
            outcome: KeyOutcome::Meta(Ok(MetaLoaded {
                meta: Box::new(meta),
                mismatch: false,
                prefs_reset: false,
                has_mnemonic: true,
                zec_keys: Vec::new(),
                mnemonics: Vec::new(),
            })),
        })));
    host.drain();
}

/// 2026-12-07 A4-11 review (spec/15 §7.4, §18 111 (4)): an acknowledgement given while locked
/// (no meta, as before the first unlock of a new process) is written into the meta that the
/// next unlock loads; an acknowledgement read from a meta becomes the process's, so a lock (the
/// meta gone) does not bring the notice back and `b_config` keeps `notice: true`.
#[test]
fn the_notice_acknowledgement_moves_between_the_process_and_the_meta() {
    let notice = yw_engine::testkit::screen::core::text::BROWSER_NOTICE_TITLE.ko;
    // Acknowledged while locked: the next loaded meta takes it.
    let mut host = browser_host();
    host.wallet_mut().mode = AppMode::Locked;
    host.wallet_mut().meta = None;
    let frames = texts(&host.on_wire_input(super::BROWSER_OPEN_INPUT).unwrap().1);
    assert!(frames.iter().any(|f| f.contains(notice)), "{frames:?}");
    let frames = core_press(&mut host, CorePress::BrowserNoticeOk);
    assert!(
        frames.iter().any(|f| f == r#"{"t":"b_open"}"#),
        "{frames:?}"
    );
    host.wallet_mut().mode = AppMode::Unlocked {
        alt_passphrase: false,
    };
    meta_loaded(&mut host, yw_engine::meta::Meta::default());
    assert!(host.wallet().meta.as_ref().unwrap().browser_notice);
    // Read from the meta: the process's; a lock keeps it.
    let mut host = browser_host();
    host.wallet_mut().meta = None;
    meta_loaded(
        &mut host,
        yw_engine::meta::Meta {
            browser_notice: true,
            ..yw_engine::meta::Meta::default()
        },
    );
    let _ = host
        .on_wire_input(br#"{"t":"life","e":"screen_off"}"#)
        .unwrap();
    assert_eq!(host.wallet().mode, AppMode::Locked);
    host.wallet_mut().meta = None;
    let frames = texts(&host.on_wire_input(super::BROWSER_OPEN_INPUT).unwrap().1);
    assert!(
        frames.iter().any(|f| f == r#"{"t":"b_open"}"#),
        "{frames:?}"
    );
    assert!(!frames.iter().any(|f| f.contains(notice)), "{frames:?}");
    host.forget_browser_config();
    let config = String::from_utf8(host.take_browser_config().unwrap()).unwrap();
    assert!(config.contains(r#""notice":true"#), "{config}");
}

/// 2026-12-07 A4-11 review (spec/15 §7.1): a bookmark is opened or removed only while unlocked,
/// even when the meta is still there; a bookmark that `:browser` sends after the idle time
/// finds the wallet locked and is not kept.
#[test]
fn bookmarks_are_not_opened_removed_or_kept_after_a_lock() {
    let mut host = browser_host();
    let _ = host
        .on_wire_input(br#"{"t":"b_mark","url":"https://a.example/"}"#)
        .unwrap();
    assert_eq!(host.wallet().meta.as_ref().unwrap().bookmarks.len(), 1);
    let _ = host.take_frames();
    host.wallet_mut().mode = AppMode::Locked;
    let frames = core_press(&mut host, CorePress::BookmarkOpen(yw_engine::cmd::Row(0)));
    assert!(
        !frames.iter().any(|f| f.starts_with(r#"{"t":"b_open""#)),
        "{frames:?}"
    );
    let notice = yw_engine::testkit::screen::core::text::BROWSER_NOTICE_TITLE.ko;
    assert!(!frames.iter().any(|f| f.contains(notice)), "{frames:?}");
    let _ = core_press(&mut host, CorePress::BookmarkRemove(yw_engine::cmd::Row(0)));
    assert_eq!(host.wallet().meta.as_ref().unwrap().bookmarks.len(), 1);
    // After the idle time: locked first, nothing kept.
    let (mut host, clock) = browser_host_at();
    let idle_ms = u64::from(host.wallet().settings.auto_lock_minutes) * 60_000;
    at(&clock, idle_ms + 1_000);
    let _ = host
        .on_wire_input(br#"{"t":"b_mark","url":"https://b.example/"}"#)
        .unwrap();
    assert_eq!(host.wallet().mode, AppMode::Locked);
    assert!(
        host.wallet()
            .meta
            .as_ref()
            .is_none_or(|meta| meta.bookmarks.is_empty())
    );
}

/// 2026-12-09 android-a6 phase review (spec/15 §10 'A6 단계 검토의 몫'): the `card_wait` frame
/// Java's `CardRaise` reads (the same bytes as JVM `cardRaise`). With no one-tap card job waiting
/// an entry sends none (Java starts as not waiting), and a resync sends the state again (a dropped
/// frame), before the timers and `shown`. The on/off of a real wait is the engine's
/// `Wallet::card_tap_waiting`, pinned by yw-app `the_tap_wait_is_told_to_the_shell`.
#[test]
fn the_card_wait_frame_is_sent_on_a_change_and_on_a_resync() {
    assert_eq!(
        texts(&[super::card_wait_frame(true), super::card_wait_frame(false)]),
        [
            r#"{"t":"card_wait","on":true}"#,
            r#"{"t":"card_wait","on":false}"#
        ]
    );
    let mut host = host();
    let start = texts(&host.start());
    assert!(!start.iter().any(|f| f.contains("card_wait")), "{start:?}");
    let create = slot_of(&host, Press::Core(CorePress::FirstCreate));
    let input = format!(r#"{{"t":"press","rev":1,"slot":{create}}}"#);
    let (_, frames) = host.on_wire_input(input.as_bytes()).unwrap();
    let frames = texts(&frames);
    assert!(
        !frames.iter().any(|f| f.contains("card_wait")),
        "{frames:?}"
    );
    let frames = texts(&host.resync());
    let at = frames
        .iter()
        .position(|f| f == r#"{"t":"card_wait","on":false}"#)
        .expect("the state again");
    assert_eq!(
        frames.last().map(String::as_str),
        Some(r#"{"t":"shown","n":0}"#)
    );
    assert!(at < frames.len() - 1);
    assert_eq!(
        frames.iter().filter(|f| f.contains("card_wait")).count(),
        1,
        "{frames:?}"
    );
}

/// 2026-12-11 A7-3 (spec/15 §12.2): the pairing inputs reach the wallet only as hand-over answers
/// (never `call`'s JSON) and only prefill: `붙여넣기` asks Java with `wc_paste`, the answer of its
/// id is a held link and no pair; another app's link is read with `wc_read`; `직접 입력` opens the
/// app keyboard's window, whose `확인` hands the typed link over; the switch is a frame and its
/// state an input; a lock forgets a waiting hand-over. No frame carries the link.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one walk through every pairing input"
)]
fn the_pairing_inputs_only_prefill_through_the_hand_over() {
    use yw_engine::cmd::WcPress;
    use yw_engine::walletconnect::pairing::PairFrom;
    use yw_engine::walletconnect::worker::{Input, WcCommand, WcHandle};

    use crate::io_request::{IoBroker, status};
    use crate::secret_keys::field_token;

    const LINK: &str = "wc:7f6e504bfad60b485450578e05678ed3e8e8c4751d3c6160be17160d63ec90f9@2?relay-protocol=irn&symKey=587d5484ce2a2a6ee3ba1962fdd7e8588e06200c46823bd18fbd67def96ad303";
    let utf16le = |text: &str| -> yw_core::secret::Zeroizing<Vec<u8>> {
        yw_core::secret::Zeroizing::new(text.encode_utf16().flat_map(u16::to_le_bytes).collect())
    };
    let id_in = |frame: &str| -> u64 {
        let value = yw_json::parse(frame.as_bytes(), &yw_json::Limits::REQUEST).unwrap();
        let object = value.as_object().unwrap();
        object
            .get("id")
            .unwrap()
            .as_number()
            .unwrap()
            .as_u64()
            .unwrap()
    };
    let broker: &'static IoBroker = Box::leak(Box::new(IoBroker::new()));
    let (host, clock) = unlocked_host();
    let mut host = host.with_clip(broker);
    let wallet = host.wallet_mut();
    wallet.meta = Some(yw_engine::meta::Meta::new_in(yw_core::lang::Lang::Ko));
    wallet.settings.walletconnect_project = "0123456789abcdef0123456789abcdef".to_owned();
    {
        use yw_engine::testkit::WalletTestExt as _;
        wallet.services_mut().walletconnect = Some(Box::new(FrontOnly));
    }
    let (tx, rx) = std::sync::mpsc::channel();
    wallet.wc.handle = Some(WcHandle { tx, thread: None });
    wallet.screen = Screen::Sites;
    let _ = host.resync();
    let paired = |rx: &std::sync::mpsc::Receiver<Input>| {
        rx.try_iter()
            .filter(|input| matches!(input, Input::Command(WcCommand::Pair(_))))
            .count()
    };
    let rev = |host: &UiHost| host.wallet().drawn().unwrap().rev();
    let press = |host: &mut UiHost, press: WcPress| -> Vec<String> {
        let slot = slot_of(host, Press::Wc(press));
        send(
            host,
            &format!(r#"{{"t":"press","rev":{},"slot":{slot}}}"#, rev(host)),
        )
    };
    let toggle = slot_of(&host, Press::Core(CorePress::PairingToggle));
    let revision = rev(&host);
    let _ = send(
        &mut host,
        &format!(r#"{{"t":"press","rev":{revision},"slot":{toggle}}}"#),
    );
    // The paste: a frame naming an id, the answer through `ioComplete`, then `wc_got`.
    let frames = press(&mut host, WcPress::Paste);
    let ask = frames
        .iter()
        .find(|frame| frame.starts_with(r#"{"t":"wc_paste","#))
        .unwrap()
        .clone();
    let id = id_in(&ask);
    assert!(broker.complete(id, status::OK, utf16le(LINK)));
    let frames = send(&mut host, &format!(r#"{{"t":"wc_got","id":{id}}}"#));
    let held = host.wallet().wc.held.as_ref().unwrap();
    assert_eq!((held.from, held.link.as_str()), (PairFrom::Paste, LINK));
    assert_eq!(paired(&rx), 0, "a paste only prefills");
    assert!(frames.iter().all(|frame| !frame.contains("symKey")));
    // 2026-12-11 A7-3 review: another app's link never replaces a held one (`지우기` first).
    let _ = press(&mut host, WcPress::Forget);
    // Another app's link: `wc_read`, then its answer; a repeated `wc_got` is nothing.
    let frames = send(&mut host, r#"{"t":"wc_offer","from":"app"}"#);
    let id = id_in(&frames[0]);
    assert!(frames[0].starts_with(r#"{"t":"wc_read","#));
    assert!(broker.complete(id, status::OK, utf16le(LINK)));
    let _ = send(&mut host, &format!(r#"{{"t":"wc_got","id":{id}}}"#));
    assert_eq!(
        host.wallet().wc.held.as_ref().unwrap().from,
        PairFrom::OtherApp
    );
    let _ = send(&mut host, &format!(r#"{{"t":"wc_got","id":{id}}}"#));
    assert_eq!(paired(&rx), 0);
    // `연결` is off for its arm delay (2026-12-11 A7-3 review): a press then is refused.
    let slot = slot_of(&host, Press::Wc(WcPress::Pair));
    let early = format!(r#"{{"t":"press","rev":{},"slot":{slot}}}"#, rev(&host));
    let _ = host.on_wire_input(early.as_bytes()).unwrap();
    assert_eq!(paired(&rx), 0, "no pair within the arm delay");
    // After it, the main timer arms `연결`, which pairs with it.
    let now = clock.0.load(std::sync::atomic::Ordering::SeqCst);
    at(&clock, now + yw_engine::walletconnect::pairing::PAIR_ARM_MS);
    let _ = host.on_wire_input(br#"{"t":"tick"}"#).unwrap();
    let _ = press(&mut host, WcPress::Pair);
    assert_eq!(paired(&rx), 1);
    assert!(host.wallet().wc.held.is_none());
    // The app keyboard: the window, the keys, `확인`.
    let frames = press(&mut host, WcPress::Type);
    assert!(host.cred().pairing_window());
    let open = frames
        .iter()
        .find(|frame| frame.starts_with(r#"{"t":"s_open","#))
        .unwrap();
    let serial = {
        let value = yw_json::parse(open.as_bytes(), &yw_json::Limits::REQUEST).unwrap();
        let object = value.as_object().unwrap();
        object
            .get("serial")
            .unwrap()
            .as_number()
            .unwrap()
            .as_u64()
            .unwrap()
    };
    let _ = send(
        &mut host,
        &format!(
            r#"{{"t":"s_ready","serial":{serial},"win":1,"secure":true,"sdk":"x","patch":"","adb":false,"adbw":false,"a11yn":0,"a11y":[]}}"#
        ),
    );
    for unit in LINK.encode_utf16() {
        let frames = texts(&host.on_secret_key(field_token(1, 0), i32::from(unit)));
        assert!(frames.iter().all(|frame| !frame.contains("symKey")));
    }
    assert!(
        host.wallet().wc.held.is_none(),
        "typing is not handing over"
    );
    let _ = send(
        &mut host,
        r#"{"t":"s_btn","win":1,"b":"primary","i":0,"e":"up"}"#,
    );
    let held = host.wallet().wc.held.as_ref().unwrap();
    assert_eq!((held.from, held.link.as_str()), (PairFrom::Typed, LINK));
    assert!(!host.cred().pairing_window());
    assert_eq!(paired(&rx), 0);
    // The switch: a frame out, its state in.
    let frames = press(&mut host, WcPress::LinksOn);
    assert!(
        frames
            .iter()
            .any(|frame| frame == r#"{"t":"wc_links","on":true}"#)
    );
    let _ = send(&mut host, r#"{"t":"wc_links","on":true}"#);
    assert_eq!(host.wallet().wc.links, Some(true));
    // The camera: `QR 스캔` asks for the scanner, a secure ready asks for a frame, the frame with
    // the code is the link, which only prefills; the window closes.
    let _ = press(&mut host, WcPress::Forget);
    let frames = press(&mut host, WcPress::Scan);
    let open = frames
        .iter()
        .find(|frame| frame.starts_with(r#"{"t":"q_open","#))
        .unwrap();
    let serial = {
        let value = yw_json::parse(open.as_bytes(), &yw_json::Limits::REQUEST).unwrap();
        let object = value.as_object().unwrap();
        object
            .get("serial")
            .unwrap()
            .as_number()
            .unwrap()
            .as_u64()
            .unwrap()
    };
    let frames = send(
        &mut host,
        &format!(r#"{{"t":"q_ready","serial":{serial},"win":1,"secure":true}}"#),
    );
    let id = id_in(&frames[0]);
    assert!(frames[0].starts_with(r#"{"t":"q_next","win":1,"#));
    assert!(broker.complete(
        id,
        status::OK,
        crate::qr_scan::tests::frame(LINK, 640, 480, 4)
    ));
    let frames = send(&mut host, &format!(r#"{{"t":"q_got","win":1,"id":{id}}}"#));
    assert!(frames.contains(&format!(r#"{{"t":"q_close","serial":{serial}}}"#)));
    assert!(frames.iter().all(|frame| !frame.contains("symKey")));
    let held = host.wallet().wc.held.as_ref().unwrap();
    assert_eq!((held.from, held.link.as_str()), (PairFrom::Camera, LINK));
    assert!(!host.scan().busy());
    assert_eq!(paired(&rx), 0, "a scan only prefills");
    // A lock ends a scan.
    let _ = press(&mut host, WcPress::Scan);
    assert!(host.scan().busy());
    // A lock forgets a waiting hand-over: its late answer is dropped.
    let frames = send(&mut host, r#"{"t":"wc_offer","from":"browser"}"#);
    let id = id_in(&frames[0]);
    host.lock(yw_engine::wallet::lock::LockReason::ScreenOff);
    assert!(!broker.complete(id, status::OK, utf16le(LINK)));
    assert!(host.wallet().wc.held.is_none());
    assert!(!host.scan().busy());
    assert_eq!(paired(&rx), 0);
}

/// 2026-12-11 A7-3 review (spec/15 §12.2 ②): the reset (S22) sends the frame that turns the
/// other-app link Activity off, also when the wallet never read the switch's state (the package
/// manager is the truth).
#[test]
fn the_reset_turns_the_link_activity_off() {
    use yw_engine::testkit::WalletTestExt as _;
    let (mut host, _clock) = unlocked_host();
    {
        let wallet = host.wallet_mut();
        wallet.services_mut().walletconnect = Some(Box::new(FrontOnly));
        assert_eq!(wallet.wc.links, None);
        wallet.open_reset();
        wallet.reset_phrase_changed(" 초기화 ");
        wallet.reset_execute();
    }
    host.drain();
    let frames = texts(&host.take_frames());
    assert!(
        frames
            .iter()
            .any(|frame| frame == r#"{"t":"wc_links","on":false}"#),
        "{frames:?}"
    );
}

/// 2026-12-11 A7-4 (spec/15 §5.4): the background time is the wallet's setting (the sealed meta's
/// minutes, Settings → 보안 `앱을 떠난 뒤 잠금`). With `바로` (0) a quick move between the app's own
/// windows — which Java reports as no `back` at all, or as a `back` followed by a `front` within
/// the 500 ms settle — never locks, and a real departure locks once the settle has passed; ten
/// minutes hold for ten minutes. The press changes the meta only while unlocked, and only to one
/// of the offered choices.
#[test]
fn the_background_time_is_the_setting() {
    let (mut host, clock) = browser_host_at();
    let _ = core_press(&mut host, CorePress::BackgroundLock(0));
    assert_eq!(host.wallet().meta.as_ref().unwrap().background_lock_min, 0);
    assert_eq!(host.wallet().background_lock_ms(), 0);
    // A window of the app's own over the main screen: the count never went to 0 (no input).
    // One whose report came late: back, then front within the settle time.
    at(&clock, 10_000);
    let (_, frames) = host.on_wire_input(br#"{"t":"life","e":"back"}"#).unwrap();
    assert_eq!(
        texts(&frames).last().map(String::as_str),
        Some(r#"{"t":"wake","ms":500}"#)
    );
    at(&clock, 10_400);
    let _ = host.on_wire_input(br#"{"t":"life","e":"front"}"#).unwrap();
    assert!(matches!(host.wallet().mode, AppMode::Unlocked { .. }));
    // A real departure: locked by the wake once the settle passed.
    at(&clock, 20_000);
    let _ = host.on_wire_input(br#"{"t":"life","e":"back"}"#).unwrap();
    at(&clock, 20_499);
    let (_, frames) = host.on_wire_input(super::WAKE_INPUT).unwrap();
    assert_eq!(texts(&frames), [r#"{"t":"wake","ms":1}"#]);
    assert!(matches!(host.wallet().mode, AppMode::Unlocked { .. }));
    at(&clock, 20_500);
    let _ = host.on_wire_input(super::WAKE_INPUT).unwrap();
    assert_eq!(host.wallet().mode, AppMode::Locked);
    // Locked: no meta, the press does nothing, the default minute holds.
    let _ = core_press(&mut host, CorePress::BackgroundLock(10));
    assert_eq!(host.wallet().background_lock_ms(), 60_000);
    // Ten minutes.
    let (mut host, clock) = browser_host_at();
    let _ = core_press(&mut host, CorePress::BackgroundLock(10));
    assert_eq!(host.wallet().background_lock_ms(), 600_000);
    at(&clock, 1_000);
    let _ = host.on_wire_input(br#"{"t":"life","e":"back"}"#).unwrap();
    at(&clock, 1_000 + 600_499);
    let _ = host.on_wire_input(br#"{"t":"life","e":"front"}"#).unwrap();
    assert!(matches!(host.wallet().mode, AppMode::Unlocked { .. }));
    let _ = host.on_wire_input(br#"{"t":"life","e":"back"}"#).unwrap();
    at(&clock, 1_000 + 600_499 + 600_500);
    let _ = host.on_wire_input(br#"{"t":"life","e":"front"}"#).unwrap();
    assert_eq!(host.wallet().mode, AppMode::Locked);
    // A minute that is not offered does nothing.
    let (mut host, _clock) = browser_host_at();
    let _ = core_press(&mut host, CorePress::BackgroundLock(3));
    assert_eq!(host.wallet().meta.as_ref().unwrap().background_lock_min, 1);
    // 2026-12-11 A7-4 review: unlocked with no meta (not read yet, T-META-FAILED or E-VLT-006's
    // choice) the time is the strictest, 0, whatever was set; before, the default minute.
    let (mut host, clock) = browser_host_at();
    let _ = core_press(&mut host, CorePress::BackgroundLock(10));
    host.wallet_mut().meta = None;
    assert_eq!(host.wallet().background_lock_ms(), 0);
    at(&clock, 5_000);
    let (_, frames) = host.on_wire_input(br#"{"t":"life","e":"back"}"#).unwrap();
    assert_eq!(
        texts(&frames).last().map(String::as_str),
        Some(r#"{"t":"wake","ms":500}"#)
    );
    at(&clock, 5_500);
    let _ = host.on_wire_input(super::WAKE_INPUT).unwrap();
    assert_eq!(host.wallet().mode, AppMode::Locked);
    // On its way to unlocked too (the meta is read only after the unlock).
    host.wallet_mut().mode = AppMode::BackupPending;
    assert_eq!(host.wallet().background_lock_ms(), 0);
}

/// 2026-12-11 A7-4 (spec/15 §5.1): `로그 내보내기` asks Java for the picker with the log files,
/// oldest first; the pick is written only while the wallet still waits for it, unlocked; the end
/// is the wallet's band. A lock in between lets the pick go (`log_export_drop`, nothing written).
/// While the picker is open the background time is at least a minute, so `바로` does not lock
/// before the pick comes back. Locked, the press asks nothing; an answer no export waits for is
/// dropped.
#[test]
fn the_log_export_is_written_only_while_unlocked() {
    let (mut host, clock) = browser_host_at();
    let _ = core_press(&mut host, CorePress::BackgroundLock(0));
    let frames = core_press(&mut host, CorePress::ExportLog);
    let ask = frames
        .iter()
        .find(|frame| frame.starts_with(r#"{"t":"log_export","#))
        .unwrap();
    assert!(ask.contains(r#""name":"yw-log-"#), "{ask}");
    assert!(
        ask.contains(r#""files":["yw.4.log","yw.3.log","yw.2.log","yw.1.log","yw.log"]"#),
        "{ask}"
    );
    // The picker is another app's Activity: away, but not locked after the settle.
    at(&clock, 1_000);
    let (_, frames) = host.on_wire_input(br#"{"t":"life","e":"back"}"#).unwrap();
    assert_eq!(
        texts(&frames).last().map(String::as_str),
        Some(r#"{"t":"wake","ms":60500}"#)
    );
    at(&clock, 30_000);
    let _ = host.on_wire_input(br#"{"t":"life","e":"front"}"#).unwrap();
    assert!(matches!(host.wallet().mode, AppMode::Unlocked { .. }));
    let (_, frames) = host.on_wire_input(super::LOG_PICKED_INPUT).unwrap();
    assert_eq!(texts(&frames), [r#"{"t":"log_export_write"}"#]);
    let (_, frames) = host.on_wire_input(super::LOG_SAVED_INPUT).unwrap();
    let done = yw_engine::wallet::text::EXPORT_LOG_DONE.get(yw_core::lang::Lang::Ko);
    assert_eq!(host.wallet().info.as_deref(), Some(done));
    assert!(
        texts(&frames)
            .iter()
            .any(|frame| frame.starts_with(r#"{"t":"model","#) && frame.contains(done)),
        "the band is drawn: {frames:?}"
    );
    // Answered: a second answer, and one never asked for, do nothing.
    let (_, frames) = host.on_wire_input(super::LOG_SAVED_INPUT).unwrap();
    assert!(frames.is_empty());
    let (_, frames) = host.on_wire_input(super::LOG_PICKED_INPUT).unwrap();
    assert!(frames.is_empty());
    // After the export the background time is the setting again (0).
    at(&clock, 40_000);
    let (_, frames) = host.on_wire_input(br#"{"t":"life","e":"back"}"#).unwrap();
    assert_eq!(
        texts(&frames).last().map(String::as_str),
        Some(r#"{"t":"wake","ms":500}"#)
    );
    let _ = host.on_wire_input(br#"{"t":"life","e":"front"}"#).unwrap();
    // A lock while the picker is open lets the pick go (2026-12-11 A7-4 review: at the lock, so
    // Java removes the document now or when the pick comes back; before, only when it came back),
    // and the pick's or Java's cancel that comes after it is dropped.
    let _ = core_press(&mut host, CorePress::ExportLog);
    host.lock(yw_engine::wallet::lock::LockReason::Manual);
    let frames = texts(&host.take_frames());
    assert!(
        frames
            .iter()
            .any(|frame| frame == r#"{"t":"log_export_drop"}"#),
        "{frames:?}"
    );
    let (_, frames) = host.on_wire_input(super::LOG_PICKED_INPUT).unwrap();
    assert!(frames.is_empty(), "{frames:?}");
    let (_, frames) = host.on_wire_input(super::LOG_CANCELLED_INPUT).unwrap();
    assert!(frames.is_empty(), "{frames:?}");
    // Locked: the press asks nothing.
    let frames = core_press(&mut host, CorePress::ExportLog);
    assert!(
        !frames.iter().any(|frame| frame.contains("log_export")),
        "{frames:?}"
    );
    // Unlocked again within the picker's 5 minutes: `바로` holds, the picker's minute ended with
    // the lock (2026-12-11 A7-4 review: before, it held about 60 s).
    {
        let wallet = host.wallet_mut();
        wallet.mode = AppMode::Unlocked {
            alt_passphrase: false,
        };
        wallet.meta = Some(yw_engine::meta::Meta {
            background_lock_min: 0,
            ..yw_engine::meta::Meta::default()
        });
    }
    at(&clock, 50_000);
    let (_, frames) = host.on_wire_input(br#"{"t":"life","e":"back"}"#).unwrap();
    assert_eq!(
        texts(&frames).last().map(String::as_str),
        Some(r#"{"t":"wake","ms":500}"#)
    );
    let _ = host.on_wire_input(br#"{"t":"life","e":"front"}"#).unwrap();
    // A cancelled picker says nothing; a failed one says so.
    let (mut host, _clock) = browser_host_at();
    let _ = core_press(&mut host, CorePress::ExportLog);
    let _ = host.on_wire_input(super::LOG_CANCELLED_INPUT).unwrap();
    assert!(host.wallet().banners.is_empty() && host.wallet().info.is_none());
    let _ = core_press(&mut host, CorePress::ExportLog);
    let _ = host.on_wire_input(super::LOG_FAILED_INPUT).unwrap();
    assert_eq!(host.wallet().banners.len(), 1);
}

/// 2026-12-11 A7-4 (spec/04 §1.7): the scroll memory goes to Java as `scroll` frames naming the
/// places the logic worked out (no wallet data), and a screen with no place opens at its top.
#[test]
fn the_scroll_memory_is_framed_for_java() {
    use yw_engine::screen::{EnteredAt, ScrollPlace, SettingsSection};
    let place = ScrollPlace::Settings(SettingsSection::Security);
    let frame = |at| String::from_utf8(super::scroll_entered_frame(at)).unwrap();
    assert_eq!(
        frame(EnteredAt::LeftAt(Some(place))),
        r#"{"t":"scroll","op":"back","place":"Settings(Security)"}"#
    );
    assert_eq!(frame(EnteredAt::LeftAt(None)), r#"{"t":"top"}"#);
    assert_eq!(frame(EnteredAt::Top), r#"{"t":"top"}"#);
    assert_eq!(
        frame(EnteredAt::UnderOverlay { same: true }),
        r#"{"t":"scroll","op":"under","same":true}"#
    );
    // The settings screen entered from the main screen: the main tab's place is noted.
    let (mut host, _clock) = browser_host_at();
    let frames = core_press(&mut host, CorePress::OpenSettings);
    assert!(
        frames
            .iter()
            .any(|frame| frame
                .starts_with(r#"{"t":"scroll","op":"leave","under":false,"place":"Main("#)),
        "{frames:?}"
    );
    for frame in frames
        .iter()
        .filter(|frame| frame.starts_with(r#"{"t":"scroll","#))
    {
        assert_eq!(ui_kind(frame.as_bytes()), UiKind::Other, "{frame}");
    }
}

/// 2026-12-11 A7-4 (spec/15 §1.1, §1 17): Settings → 보안 has the device's protection card
/// (information only) and the background time's choices, Settings → 기타 the export button and
/// the version with the build's commit (here none: a development build).
#[test]
fn the_android_settings_are_drawn() {
    use yw_engine::screen::SettingsSection;
    let lang = yw_core::lang::Lang::Ko;
    let (mut host, _clock) = browser_host_at();
    // The facts Java sent (kept as the newest by the bands' call, as the facts input does).
    let _ = crate::device::bands_with(
        Some(yw_engine::protection::DeviceFacts {
            sdk: 37,
            patch: yw_engine::protection::PatchDate::parse("2026-08-05"),
            adb: false,
            adb_wifi: false,
            a11y: yw_engine::protection::Accessibility::Unknown,
        }),
        yw_engine::protection::Surface::Main,
        1_794_873_600_000,
    );
    host.wallet_mut().screen = Screen::Settings(SettingsSection::Security);
    let items = format!("{:?}", host.wallet().screen(host.facts()));
    // Through the builders' own facts wrapper (the first emulator run found the card missing
    // there): the tier line is drawn.
    assert!(items.contains("(Android API "), "{items}");
    for minutes in yw_engine::meta::BACKGROUND_LOCK_CHOICES {
        assert!(
            items.contains(&format!("BackgroundLock({minutes})")),
            "{minutes}"
        );
    }
    host.wallet_mut().screen = Screen::Settings(SettingsSection::Other);
    let items = format!("{:?}", host.wallet().screen(host.facts()));
    assert!(items.contains("ExportLog"));
    assert_eq!(
        super::build_commit(),
        None,
        "a test build records no commit"
    );
    assert_eq!(
        host.facts().version_text(lang),
        yw_engine::screen::build_version_line(lang, env!("CARGO_PKG_VERSION"), None)
    );
    let version = host.facts().main_version_text(lang);
    let prefix = format!("v{} (", env!("CARGO_PKG_VERSION"));
    assert!(
        version
            .strip_prefix(&prefix)
            .and_then(|rest| rest.strip_suffix(')'))
            .is_some_and(|code| code.parse::<u32>().is_ok()),
        "{version}"
    );
    host.wallet_mut().screen = Screen::Main;
    let items = format!("{:?}", host.wallet().screen(host.facts()));
    assert!(items.contains(&version), "{items}");
    let commit = yw_engine::screen::build_version_line(lang, "0.3.0", Some("75c3136a1b2c3d4e"));
    assert!(commit.ends_with("75c3136a1b2c"), "{commit}");
    assert_eq!(
        yw_engine::screen::build_version_line(lang, "0.3.0", Some("nothex")),
        yw_engine::screen::build_version_line(lang, "0.3.0", None)
    );
}

/// 2026-12-11 A7-4b (spec/04 §2.20, spec/15 §18 124): S22 on the phone names the moved folder by
/// its name alone (before, `\reset-…` from the empty data-folder fact), the Android file names
/// and no Windows word; the done text names the folder inside the app's data and offers no undo.
#[test]
fn the_reset_screen_and_its_end_speak_of_the_phone() {
    use yw_engine::screen::facts::Wording;
    use yw_engine::screen::model::Item;
    use yw_engine::wallet_files::ResetReport;
    use yw_engine::wording;
    let (mut host, _clock) = browser_host_at();
    host.wallet_mut().screen = Screen::Reset;
    let items = host.wallet().screen(host.facts());
    assert!(wording::windows_texts(&items).is_empty());
    let shown = format!("{items:?}");
    assert!(
        items
            .iter()
            .any(|item| matches!(item, Item::Field(_, value) if value == "reset-<날짜시각(UTC)>")),
        "{shown}"
    );
    assert!(!shown.contains("\\\\reset-"), "{shown}");
    assert!(shown.contains("apikeys.ks") && !shown.contains("apikeys.dpapi"));
    assert!(!shown.contains("README-reset.txt"));
    for lang in [yw_core::lang::Lang::Ko, yw_core::lang::Lang::En] {
        let done = wording::worded(
            Wording::Android,
            yw_engine::wallet::app_reset::reset_done_text(
                lang,
                &ResetReport {
                    folder: Some("reset-20261211T091530Z".into()),
                    moved: vec!["vault.ywv".to_owned(), "meta.ywm".to_owned()],
                    settings_moved: false,
                },
            ),
        );
        assert!(done.contains("reset-20261211T091530Z"), "{done}");
        assert_eq!(wording::windows_word(&done), None, "{done}");
        assert!(
            !done.contains("복구 안내") && !done.contains("recovery guide"),
            "{done}"
        );
    }
}

/// 2026-12-11 (A7-4b review, spec/15 §18 124 (3)): with no wallet and a leftover that the reset
/// would not move unless the settings go too (a kept `apikeys.ks` the device key cannot open),
/// S01 draws the way to S22 and S22 starts with the settings box on; with no leftover it starts
/// off.
#[test]
fn a_leftover_kept_with_the_settings_opens_the_reset_with_them() {
    use yw_engine::cmd::{Cmd, ResetPress};
    use yw_engine::screen::model::{Act, Item};
    let open = |host: &mut UiHost| {
        host.wallet_mut().on_cmd(Cmd::Press {
            press: Press::Reset(ResetPress::Open),
            input: yw_engine::form::PressInput::default(),
        });
        host.drain();
        assert_eq!(host.wallet().screen, Screen::Reset);
        host.wallet().reset.include_settings
    };
    let (mut host, _clock) = browser_host_at();
    host.wallet_mut().mode = AppMode::NoVault;
    host.wallet_mut().screen = Screen::FirstRun;
    host.wallet_mut().leftover = true;
    let items = host.wallet().screen(host.facts());
    let offers = items.iter().any(|item| {
        matches!(item, Item::Row(row) if row.iter().any(|ctl| ctl.act == Act::Press(Press::Reset(ResetPress::Open))))
    });
    assert!(offers, "{items:?}");
    assert!(
        open(&mut host),
        "the store lists nothing without the settings"
    );
    let (mut host, _clock) = browser_host_at();
    host.wallet_mut().mode = AppMode::NoVault;
    host.wallet_mut().screen = Screen::FirstRun;
    assert!(!open(&mut host), "no leftover");
}

/// 2026-12-11 A7-4b (spec/04 §2.20, spec/15 §18 124): S22's hold area takes a finger on the
/// phone — a start only on the model drawn last while the area is enabled (the phrase typed),
/// an end always, and leaving the screen ends it; only 2 s held unbroken runs the reset.
/// Before, the area was drawn as text and nothing reached the wallet.
#[test]
fn the_reset_hold_takes_a_finger_and_needs_two_seconds() {
    use yw_engine::cmd::{Cmd, ResetPress};
    let (mut host, clock) = browser_host_at();
    host.wallet_mut().on_cmd(Cmd::Press {
        press: Press::Reset(ResetPress::Open),
        input: yw_engine::form::PressInput::default(),
    });
    host.drain();
    let _ = host.take_frames();
    assert_eq!(host.wallet().screen, Screen::Reset);
    let rev = |host: &UiHost| host.wallet().drawn().unwrap().rev();
    let hold = |host: &mut UiHost, rev: u64, down: bool| {
        host.on_wire_input(format!(r#"{{"t":"hold","rev":{rev},"down":{down}}}"#).as_bytes())
            .unwrap()
            .0
    };
    let tick = |host: &mut UiHost, clock: &ManualClock, ms: u64| {
        at(clock, ms);
        let _ = host.on_wire_input(br#"{"t":"tick"}"#).unwrap();
    };
    // Before the phrase: refused.
    let now = rev(&host);
    assert_eq!(hold(&mut host, now, true), InputOutcome::Refused);
    let phrase = field_slot(&host, EditField::ResetPhrase);
    let _ = send(
        &mut host,
        &format!(r#"{{"t":"edit","rev":{now},"slot":{phrase},"text":"초기화"}}"#),
    );
    let now = rev(&host);
    assert_eq!(hold(&mut host, now - 1, true), InputOutcome::Stale);
    // Let go after 1 s: nothing.
    at(&clock, 10_000);
    assert_eq!(hold(&mut host, now, true), InputOutcome::Done);
    tick(&mut host, &clock, 11_000);
    let now = rev(&host);
    assert_eq!(hold(&mut host, now, false), InputOutcome::Done);
    tick(&mut host, &clock, 13_500);
    assert_eq!(host.wallet().screen, Screen::Reset);
    // Leaving the screen ends a hold too.
    let now = rev(&host);
    assert_eq!(hold(&mut host, now, true), InputOutcome::Done);
    let _ = host.on_wire_input(br#"{"t":"life","e":"back"}"#).unwrap();
    let _ = host.on_wire_input(br#"{"t":"life","e":"front"}"#).unwrap();
    tick(&mut host, &clock, 16_000);
    assert_eq!(host.wallet().screen, Screen::Reset);
    // 2 s unbroken: the reset runs (S03 while the key worker moves the files).
    let now = rev(&host);
    assert_eq!(hold(&mut host, now, true), InputOutcome::Done);
    tick(&mut host, &clock, 17_000);
    assert_eq!(host.wallet().screen, Screen::Reset);
    tick(&mut host, &clock, 18_100);
    assert!(
        matches!(host.wallet().screen, Screen::Processing(_)),
        "{:?}",
        host.wallet().screen
    );
}

/// The key worker's load answered `outcome` (2026-12-12 A7-7).
fn load_answered(host: &mut UiHost, outcome: yw_engine::events::KeyOutcome) {
    use yw_engine::events::{KeyResult, UiEvent};
    use yw_engine::testkit::WalletTestExt as _;
    let epoch = host.wallet().lock_epoch();
    host.wallet_mut()
        .worker_event(UiEvent::Key(Box::new(KeyResult { epoch, outcome })));
    host.drain();
}

/// Whether `items` draw a control of `press`.
fn draws(items: &[yw_engine::screen::model::Item], press: Press) -> bool {
    use yw_engine::screen::model::Item;
    items.iter().any(
        |item| matches!(item, Item::Row(row) if row.iter().any(|ctl| ctl.act == Act::Press(press))),
    )
}

/// 2026-12-12 A7-7 (spec/15 §5.2, §18 127): a load the device key refused is the screen that
/// asks to open the app again (nothing offered, nothing changed) the first time; the key-lost
/// screen, whose one control is the restore through S22 with the settings, only when the key
/// worker's platform confirmed it (`crate::key_check`). Both languages, no Windows word; the
/// restore's cancel comes back to it, and a lock keeps it.
#[test]
fn the_key_lost_screen_offers_only_the_restore() {
    use yw_engine::cmd::{Cmd, ResetPress};
    use yw_engine::events::KeyOutcome;
    use yw_engine::testkit::screen::device_key::text;
    use yw_engine::wording;
    use yw_engine::workers::key::platform::DeviceKeyCheck;
    let mut host = host();
    let _ = host.start();
    host.wallet_mut().mode = AppMode::Starting;
    host.wallet_mut().screen = Screen::Starting;
    load_answered(
        &mut host,
        KeyOutcome::DeviceKey(DeviceKeyCheck::Unconfirmed),
    );
    assert_eq!(host.wallet().mode, AppMode::Starting);
    assert_eq!(host.wallet().screen, Screen::KeyLost(false));
    for lang in [yw_core::lang::Lang::Ko, yw_core::lang::Lang::En] {
        host.wallet_mut().settings.language = lang;
        let items = host.wallet().screen(host.facts());
        let shown = format!("{items:?}");
        assert!(shown.contains(text::KEY_CHECK_TEXT.get(lang)), "{shown}");
        assert!(!shown.contains(text::KEY_LOST_TITLE.get(lang)), "{shown}");
        assert!(!draws(&items, Press::Reset(ResetPress::Open)), "{shown}");
        assert!(wording::windows_texts(&items).is_empty(), "{shown}");
    }
    // S22 is refused before the confirmation.
    host.wallet_mut().on_cmd(Cmd::Press {
        press: Press::Reset(ResetPress::Open),
        input: yw_engine::form::PressInput::default(),
    });
    host.drain();
    assert_eq!(host.wallet().screen, Screen::KeyLost(false));
    load_answered(&mut host, KeyOutcome::DeviceKey(DeviceKeyCheck::Lost));
    assert_eq!(host.wallet().mode, AppMode::KeyLost);
    assert_eq!(host.wallet().screen, Screen::KeyLost(true));
    for lang in [yw_core::lang::Lang::Ko, yw_core::lang::Lang::En] {
        host.wallet_mut().settings.language = lang;
        let items = host.wallet().screen(host.facts());
        let shown = format!("{items:?}");
        for line in [
            text::KEY_LOST_TITLE,
            text::KEY_LOST_TEXT,
            text::KEY_LOST_KEPT,
            text::KEY_LOST_ASSETS,
            text::KEY_LOST_HOW,
            text::RESTORE,
        ] {
            assert!(shown.contains(line.get(lang)), "{shown}");
        }
        assert!(draws(&items, Press::Reset(ResetPress::Open)), "{shown}");
        assert!(wording::windows_texts(&items).is_empty(), "{shown}");
    }
    // A lock leaves the screen where it is (nothing to lock).
    host.wallet_mut().on_cmd(Cmd::Press {
        press: Press::Core(CorePress::Lock),
        input: yw_engine::form::PressInput::default(),
    });
    host.drain();
    assert_eq!(host.wallet().screen, Screen::KeyLost(true));
    // The restore is S22 with the settings box on; its cancel comes back.
    host.wallet_mut().on_cmd(Cmd::Press {
        press: Press::Reset(ResetPress::Open),
        input: yw_engine::form::PressInput::default(),
    });
    host.drain();
    assert_eq!(host.wallet().screen, Screen::Reset);
    assert!(host.wallet().reset.include_settings);
    host.wallet_mut().on_cmd(Cmd::Press {
        press: Press::Reset(ResetPress::Cancel),
        input: yw_engine::form::PressInput::default(),
    });
    host.drain();
    assert_eq!(host.wallet().screen, Screen::KeyLost(true));
    // A load that opens (the restore moved the files) leaves the screen.
    load_answered(
        &mut host,
        KeyOutcome::Loaded {
            status: yw_core::vault::VaultStatus::NoVault,
            leftover: false,
        },
    );
    assert_eq!(host.wallet().mode, AppMode::NoVault);
    assert_eq!(host.wallet().screen, Screen::FirstRun);
}

/// 2026-12-12 A7-7 (spec/15 §1.2, §1 18, §5.2): S01's phone notices, S02's and S04's device-key
/// lines and the settings' line, in both languages, with no Windows word.
#[test]
fn the_phone_notices_are_drawn() {
    use yw_engine::testkit::screen::device_key::text;
    use yw_engine::wording;
    let mut host = host();
    let _ = host.start();
    for lang in [yw_core::lang::Lang::Ko, yw_core::lang::Lang::En] {
        host.wallet_mut().settings.language = lang;
        for (mode, screen, lines) in [
            (
                AppMode::NoVault,
                Screen::FirstRun,
                vec![
                    text::PHONE_TITLE,
                    text::PHONE_COMPARTMENT,
                    text::PHONE_UNINSTALL,
                    text::DEVICE_KEY_LINE,
                    text::PHONE_PACKAGE,
                    text::PHONE_DEBUG,
                ],
            ),
            (
                AppMode::NoVault,
                Screen::CreateIntro,
                vec![text::DEVICE_KEY_LINE, text::BACKUP_DEVICE_KEY],
            ),
            (
                AppMode::BackupPending,
                Screen::BackupPending,
                vec![text::DEVICE_KEY_LINE, text::BACKUP_DEVICE_KEY],
            ),
            (
                AppMode::Locked,
                Screen::Settings(yw_engine::screen::SettingsSection::Security),
                vec![text::DEVICE_KEY_LINE],
            ),
        ] {
            host.wallet_mut().mode = mode;
            host.wallet_mut().screen = screen;
            let items = host.wallet().screen(host.facts());
            let shown = format!("{items:?}");
            for line in lines {
                assert!(shown.contains(line.get(lang)), "{shown}");
            }
            assert!(wording::windows_texts(&items).is_empty(), "{shown}");
        }
    }
    // The first write the device key refused says to turn the screen lock on; a kept file
    // that blocked a new key says so (A7-7 review).
    assert_eq!(
        yw_engine::testkit::screen::device_key::key_not_made_text(
            yw_core::lang::Lang::Ko,
            yw_core::error::VaultError::Storage(yw_core::error::StorageError::Io(
                crate::sealed_files::KEY_KEPT
            ))
        )
        .as_deref(),
        Some(text::KEY_KEPT.ko)
    );
    for code in [0x7977_0001, 0x7977_0002] {
        let error = yw_core::error::VaultError::Storage(yw_core::error::StorageError::Io(code));
        assert_eq!(
            yw_engine::testkit::screen::device_key::key_not_made_text(
                yw_core::lang::Lang::Ko,
                error
            )
            .as_deref(),
            Some(text::KEY_NOT_MADE.ko)
        );
    }
    for other in [0x7977_0004, 0x7977_0100, 5] {
        let error = yw_core::error::VaultError::Storage(yw_core::error::StorageError::Io(other));
        assert_eq!(
            yw_engine::testkit::screen::device_key::key_not_made_text(
                yw_core::lang::Lang::Ko,
                error
            ),
            None
        );
    }
}

/// The `다른 기기에서도 씀` press of the box drawn now, with the state `on` (2026-12-12 A7-7
/// review: the press carries the drawn account's tag).
fn other_device_press(host: &UiHost, on: Option<bool>) -> CorePress {
    use yw_engine::screen::model::Item;
    host.wallet()
        .screen(host.facts())
        .iter()
        .find_map(|item| match item {
            Item::Row(row) => row.iter().find_map(|ctl| match ctl.act {
                Act::Press(Press::Core(CorePress::OtherDevice(_, tag))) => {
                    Some(CorePress::OtherDevice(on, tag))
                }
                _ => None,
            }),
            _ => None,
        })
        .unwrap()
}

/// 2026-12-12 A7-7 (spec/15 §1.2, spec/02 §5.3): `다른 기기에서도 씀` on the EVM account card
/// marks the selected account in the meta, the send screen then shows the band, and the box
/// turned off takes it away; a meta value this build cannot read shows the band everywhere.
/// 2026-12-12 A7-7 review: a press of a box drawn for another account (the selection changed
/// since) does nothing, and the switch keeps a value this build cannot read (it says so).
#[test]
fn the_other_device_switch_marks_the_account_and_the_send_band_follows() {
    use yw_engine::testkit::screen::device_key::text;
    let (mut host, _clock) = browser_host_at();
    let mut meta = yw_engine::meta::Meta::new_in(yw_core::lang::Lang::Ko);
    meta.evm_accounts[0].address = "0x9858effd232b4033e47d90003d41ec34ecaeda94".to_owned();
    meta_loaded(&mut host, meta);
    host.wallet_mut().screen = Screen::Main;
    let band = |host: &mut UiHost| {
        host.wallet_mut().screen = Screen::Send;
        let shown = format!("{:?}", host.wallet().screen(host.facts()));
        host.wallet_mut().screen = Screen::Main;
        shown.contains(text::OTHER_DEVICE_BAND.ko)
    };
    let items = host.wallet().screen(host.facts());
    let shown = format!("{items:?}");
    assert!(shown.contains(text::OTHER_DEVICE.ko), "{shown}");
    assert!(!band(&mut host));
    // A box drawn for another account: nothing changes.
    let CorePress::OtherDevice(_, tag) = other_device_press(&host, None) else {
        unreachable!()
    };
    let _ = core_press(&mut host, CorePress::OtherDevice(Some(true), tag ^ 1));
    assert!(host.wallet().meta.as_ref().unwrap().other_device.is_empty());
    let press = other_device_press(&host, Some(true));
    let _ = core_press(&mut host, press);
    let meta = host.wallet().meta.as_ref().unwrap();
    assert!(
        meta.other_device
            .is_marked("evm:0x9858effd232b4033e47d90003d41ec34ecaeda94")
    );
    let written = String::from_utf8(meta.to_json()).unwrap();
    assert!(
        written.contains(
            r#""android_other_device":["evm:0x9858effd232b4033e47d90003d41ec34ecaeda94"]"#
        ),
        "{written}"
    );
    assert!(band(&mut host));
    // `None` turns the drawn state over: off.
    let press = other_device_press(&host, None);
    let _ = core_press(&mut host, press);
    assert!(host.wallet().meta.as_ref().unwrap().other_device.is_empty());
    assert!(!band(&mut host));
    // A value this build cannot read: the band on every send screen.
    let mut meta = host.wallet().meta.clone().unwrap();
    meta.other_device = yw_engine::meta::OtherDevice::from_meta(&yw_json::Value::Bool(true));
    meta_loaded(&mut host, meta);
    assert!(band(&mut host));
    // The switch keeps a value it cannot read, and says so.
    let press = other_device_press(&host, Some(true));
    let frames = core_press(&mut host, press);
    assert!(host.wallet().meta.as_ref().unwrap().other_device.unread());
    assert!(band(&mut host));
    assert!(
        frames
            .iter()
            .any(|frame| frame.contains(text::OTHER_DEVICE_UNREAD.ko)),
        "{frames:?}"
    );
    // Locked: the switch does nothing.
    host.wallet_mut().mode = AppMode::Locked;
    let _ = core_press(&mut host, CorePress::OtherDevice(Some(true), 0));
    assert!(host.wallet().meta.as_ref().unwrap().other_device.unread());
}

#[test]
fn review2_wallet_lock_and_resync_end_scans() {
    for resync in [false, true] {
        let (mut host, _) = unlocked_host();
        host.scan
            .ask(None, yw_core::lang::Lang::Ko, 0, &mut Vec::new());
        assert!(host.scan.busy());
        let frames = if resync {
            host.resync()
        } else {
            host.wallet_mut()
                .lock_steps(yw_engine::wallet::lock::LockReason::Manual);
            host.drain();
            host.take_frames()
        };
        assert!(!host.scan.busy());
        assert!(texts(&frames).iter().any(|f| f.contains("q_close")));
    }
}
