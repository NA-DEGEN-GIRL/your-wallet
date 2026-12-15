//! The Android secret windows on the gate's Windows build (2026-11-25 A2-7): the two-phase open,
//! the window model and its handles, the keys, the fills, the completions and the ends, through
//! the screen host as Java drives it. Test vectors only (the public BIP39 test phrase, synthetic
//! passwords).

use std::sync::Arc;

use yw_core::keyimport::{ImportChain, ImportSpec};
use yw_core::lang::Lang;
use yw_core::secret::SecretString;
use yw_core::vault::{FileKind, PasswordChange, VaultError};
use yw_engine::apikeys::ApiKeys;
use yw_engine::app_store::{AppStore, SealedRead};
use yw_engine::cmd::{CorePress, Press};
use yw_engine::events::{KeyOutcome, KeyResult, RevealWhat, UiEvent};
use yw_engine::screen::model::Act;
use yw_engine::secret::{DisplaySecret, SecretKind, text};
use yw_engine::services::Services;
use yw_engine::settings::Settings;
use yw_engine::testkit::WalletTestExt;
use yw_engine::wallet::{AppMode, PasswordAction, Purpose, Screen, Wallet};
use yw_engine::wire::InputOutcome;

use super::{FillItem, handle, parse_handle};
use crate::io_request::{IoBroker, status};
use crate::secret_keys::{TARGET_PICK, field_token};
use crate::ui_host::UiHost;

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
    host_with(None)
}

/// [`host`] with the broker of the paste ids (2026-12-04 A5-6), or none.
fn host_with(clip: Option<&'static IoBroker>) -> UiHost {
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
    let mut host = UiHost::new(wallet);
    if let Some(broker) = clip {
        host = host.with_clip(broker);
    }
    let _ = host.start();
    host
}

fn texts(frames: &[Vec<u8>]) -> Vec<String> {
    frames
        .iter()
        .map(|frame| String::from_utf8(frame.clone()).unwrap())
        .collect()
}

fn send(host: &mut UiHost, input: &str) -> Vec<String> {
    let (outcome, frames) = host.on_wire_input(input.as_bytes()).unwrap();
    assert_eq!(outcome, InputOutcome::Done, "{input}");
    texts(&frames)
}

fn press(host: &mut UiHost, press: Press) -> Vec<String> {
    let rev = host.wallet().drawn().map_or(0, yw_engine::wire::Drawn::rev);
    let slot = host
        .wallet()
        .drawn()
        .and_then(|drawn| drawn.slots_of(Act::Press(press)).next())
        .unwrap();
    send(
        host,
        &format!(r#"{{"t":"press","rev":{rev},"slot":{slot}}}"#),
    )
}

fn ready(serial: u64, win: u32, secure: bool) -> String {
    format!(
        r#"{{"t":"s_ready","serial":{serial},"win":{win},"secure":{secure},"sdk":29,"patch":"2021-01-01","adb":true,"adbw":false,"a11yn":0,"a11y":[]}}"#
    )
}

fn typed(host: &mut UiHost, win: u32, field: u8, text: &str) -> Vec<String> {
    let mut frames = Vec::new();
    for unit in text.encode_utf16() {
        frames.extend(texts(
            &host.on_secret_key(field_token(win, field), i32::from(unit)),
        ));
    }
    frames
}

fn fill(host: &UiHost, win: u32, item: FillItem) -> Option<String> {
    let handle = i64::try_from(handle(win, item)).unwrap();
    host.secret_fill(handle)
        .map(|units| String::from_utf16(&units).unwrap())
}

/// The serial of the window the last `s_open` frame asks for.
fn opened(frames: &[String]) -> u64 {
    let frame = frames
        .iter()
        .rev()
        .find(|frame| frame.starts_with(r#"{"t":"s_open","#))
        .expect("an s_open frame");
    frame
        .trim_start_matches(r#"{"t":"s_open","serial":"#)
        .trim_end_matches('}')
        .parse()
        .unwrap()
}

/// The create flow's W01: asked (no answer yet), made only by a secure ready of its serial, then
/// typed on the app keyboard. Nothing typed is in a frame; the fill gives dots unless `보기` is
/// held; a valid pair submits and the window closes.
#[test]
fn an_input_window_opens_in_two_phases() {
    let mut host = host();
    let _ = press(&mut host, Press::Core(CorePress::FirstCreate));
    let frames = press(&mut host, Press::Core(CorePress::CreateNext));
    let serial = opened(&frames);
    assert!(host.wallet().secret_unshown(serial), "no answer yet");
    assert_eq!(host.secret().asked_serial(), Some(serial));
    assert!(frames.iter().all(|frame| !frame.contains("E-SEC-001")));
    // The ready answer makes the window: its model, the session shown.
    let frames = send(&mut host, &ready(serial, 1, true));
    assert!(!host.wallet().secret_unshown(serial));
    assert_eq!(host.secret().open_window(), Some((serial, 1)));
    let model = frames
        .iter()
        .find(|frame| frame.starts_with(r#"{"t":"s_model","#))
        .unwrap();
    assert!(model.contains(r#""kind":"W01""#), "{model}");
    assert!(model.contains(r#""keys":"text""#), "{model}");
    // The debugging band of the secret surface, from the facts of this open.
    assert!(
        model.contains(&*yw_engine::protection::Band::Debugging.text(Lang::Ko)),
        "{model}"
    );
    // Typed on the app keyboard: never in a frame.
    let password = "correct horse 1x";
    let mut frames = typed(&mut host, 1, 0, password);
    // Enter moves to the second field. A key Java still names field 0 with (it has not drawn the
    // new model yet) is stale and dropped (2026-11-25 A2-7 review: before, it pressed field 0
    // back to active and was typed there).
    frames.extend(texts(&host.on_secret_key(field_token(1, 0), 0x0D)));
    assert!(
        typed(&mut host, 1, 0, "z")
            .iter()
            .all(|frame| !frame.contains("17/128"))
    );
    assert_eq!(
        fill(&host, 1, FillItem::Field(0)).map(|dots| dots.chars().count()),
        Some(16)
    );
    frames.extend(typed(&mut host, 1, 1, password));
    assert!(
        frames.iter().all(|frame| !frame.contains("horse")),
        "{frames:?}"
    );
    assert!(
        frames
            .last()
            .is_some_and(|frame| frame.contains(r#""right":"16/128""#)),
        "{frames:?}"
    );
    // The second field is the active one (Enter made it so).
    assert!(frames.last().unwrap().contains(r#""active":true,"reveal""#));
    assert_eq!(
        fill(&host, 1, FillItem::Field(1)).map(|dots| dots.chars().count()),
        Some(16)
    );
    let dots = fill(&host, 1, FillItem::Field(0)).unwrap();
    assert_eq!(dots.chars().count(), 16);
    assert!(!dots.contains('h'));
    // `보기` held: the plain text fills; released: dots again.
    let _ = send(
        &mut host,
        r#"{"t":"s_btn","win":1,"b":"reveal","i":0,"e":"down"}"#,
    );
    assert_eq!(
        fill(&host, 1, FillItem::Field(0)).as_deref(),
        Some(password)
    );
    let _ = send(
        &mut host,
        r#"{"t":"s_btn","win":1,"b":"reveal","i":0,"e":"out"}"#,
    );
    assert_ne!(
        fill(&host, 1, FillItem::Field(0)).as_deref(),
        Some(password)
    );
    // Another window's handle, a key of another window and an item it has not fill nothing.
    assert_eq!(fill(&host, 2, FillItem::Field(0)), None);
    assert_eq!(fill(&host, 1, FillItem::Shown), None);
    assert_eq!(fill(&host, 1, FillItem::Candidate(0)), None);
    assert!(typed(&mut host, 2, 0, "zz").is_empty());
    // A password window is not a plaintext one: losing the focus masks nothing.
    let _ = send(&mut host, r#"{"t":"s_focus","win":1,"on":false}"#);
    assert!(fill(&host, 1, FillItem::Field(0)).is_some());
    let _ = send(&mut host, r#"{"t":"s_focus","win":1,"on":true}"#);
    // The primary button submits: the session ends, the window closes, the wallet goes on.
    let _ = send(
        &mut host,
        r#"{"t":"s_btn","win":1,"b":"primary","i":0,"e":"down"}"#,
    );
    let frames = send(
        &mut host,
        r#"{"t":"s_btn","win":1,"b":"primary","i":0,"e":"up"}"#,
    );
    assert!(
        frames.contains(&format!(r#"{{"t":"s_close","serial":{serial}}}"#)),
        "{frames:?}"
    );
    assert!(!host.wallet().secret_open());
    assert_eq!(host.secret().open_window(), None);
    assert_eq!(fill(&host, 1, FillItem::Field(0)), None);
    assert!(frames.iter().all(|frame| !frame.contains("horse")));
}

/// A ready that did not read `FLAG_SECURE` back is refused (E-SEC-001, the window closed); a
/// ready for a serial not asked (late) only closes that window; an old window id is refused; an
/// open that never gets ready fails after the wait (E-APP-009).
#[test]
fn only_a_secure_ready_of_the_asked_serial_opens() {
    let mut host = host();
    let _ = press(&mut host, Press::Core(CorePress::FirstCreate));
    let serial = opened(&press(&mut host, Press::Core(CorePress::CreateNext)));
    // Late or unknown serial: only its window closes (by its instance, 2026-11-25 A2-7 review);
    // the asked one still waits.
    let frames = send(&mut host, &ready(serial + 9, 3, true));
    assert_eq!(
        frames,
        [format!(
            r#"{{"t":"s_close_win","serial":{},"win":3}}"#,
            serial + 9
        )]
    );
    assert_eq!(host.secret().asked_serial(), Some(serial));
    // An older window id than one seen: refused, that window closed.
    let frames = send(&mut host, &ready(serial, 2, true));
    assert_eq!(
        frames,
        [format!(
            r#"{{"t":"s_close_win","serial":{serial},"win":2}}"#
        )]
    );
    assert_eq!(host.secret().asked_serial(), Some(serial));
    // Not secure: refused, the session ends with the band.
    let frames = send(&mut host, &ready(serial, 4, false));
    assert!(frames.contains(&format!(r#"{{"t":"s_close","serial":{serial}}}"#)));
    assert!(
        frames.iter().any(|frame| frame.contains("E-SEC-001")),
        "{frames:?}"
    );
    assert!(!host.wallet().secret_open());
    assert_eq!(host.secret().open_window(), None);
    // The next open (the intro is still shown) waits; with no ready the tick fails it after the
    // wait.
    let serial = opened(&press(&mut host, Press::Core(CorePress::CreateNext)));
    host.wallet_mut().clock = Arc::new(Later(super::OPEN_WAIT_MS + 60_000));
    let frames = send(&mut host, r#"{"t":"tick"}"#);
    assert!(frames.contains(&format!(r#"{{"t":"s_close","serial":{serial}}}"#)));
    assert!(
        frames.iter().any(|frame| frame.contains("E-APP-009")),
        "{frames:?}"
    );
    assert!(!host.wallet().secret_open());
}

/// A clock that reads `0` + a fixed offset (the open's wait).
struct Later(u64);

impl yw_platform::clock::Clock for Later {
    fn now_ms(&self) -> u64 {
        self.0
    }

    fn now_unix_ms(&self) -> u64 {
        1_795_564_800_000
    }

    fn sleep_ms(&self, _ms: u64) {}
}

/// The public test phrase (spec/02 §11.4), built at run time (`privacy-scan`).
fn phrase() -> String {
    let mut phrase = "abandon ".repeat(11);
    phrase.push_str("about");
    phrase
}

fn display(host: &mut UiHost) -> u64 {
    host.wallet_mut().open_display(
        SecretKind::ShowMnemonic { create: true },
        Purpose::ShowForBackup,
        DisplaySecret {
            text: SecretString::from_zeroizing(yw_core::secret::Zeroizing::new(phrase())),
            address: Some("0x9858EfFD232B4033E47d90003D41EC34EcaEda94".to_owned()),
            passphrase_note: false,
            copy_allowed: true,
        },
    );
    host.drain();
    opened(&texts(&host.take_frames()))
}

/// W08 (N23): the secret moves only into a window whose ready read `FLAG_SECURE` back, and only
/// `secretFill` with that window's handle gets it; the model has its handle, the address and the
/// countdown, never a word; no copy button (spec/15 §9.3). An unsecure ready wipes it.
#[test]
fn a_display_window_gets_the_secret_only_when_verified() {
    let mut host = host();
    let serial = display(&mut host);
    assert_eq!(fill(&host, 5, FillItem::Shown), None, "not open yet");
    let frames = send(&mut host, &ready(serial, 5, true));
    let model = frames
        .iter()
        .find(|frame| frame.starts_with(r#"{"t":"s_model","#))
        .unwrap();
    assert!(model.contains(r#""kind":"W08""#) && model.contains(r#""keys":"none""#));
    assert!(model.contains("0x9858EfFD232B4033E47d90003D41EC34EcaEda94"));
    assert!(
        !model.contains("abandon") && !model.contains("about "),
        "{model}"
    );
    assert!(!model.contains(r#""b":"copy""#), "{model}");
    assert!(model.contains(r#""hold":true"#), "{model}");
    assert_eq!(fill(&host, 5, FillItem::Shown), Some(phrase()));
    assert_eq!(fill(&host, 4, FillItem::Shown), None);
    // The hold of `다 적었습니다`: two seconds of ticks complete it; the window closes.
    let _ = send(
        &mut host,
        r#"{"t":"s_btn","win":5,"b":"primary","i":0,"e":"down"}"#,
    );
    host.wallet_mut().clock = Arc::new(Later(60_000));
    let frames = send(&mut host, r#"{"t":"tick"}"#);
    assert!(
        frames.contains(&format!(r#"{{"t":"s_close","serial":{serial}}}"#)),
        "{frames:?}"
    );
    assert_eq!(fill(&host, 5, FillItem::Shown), None);
    // Not secure: the window is refused and the session's secret wiped; nothing ever fills.
    let mut host = self::host();
    let serial = display(&mut host);
    let frames = send(&mut host, &ready(serial, 6, false));
    assert!(frames.contains(&format!(r#"{{"t":"s_close","serial":{serial}}}"#)));
    assert!(!host.wallet().secret_open());
    assert_eq!(fill(&host, 6, FillItem::Shown), None);
    // A Java window destroyed before its ready: refused the same way.
    let mut host = self::host();
    let serial = display(&mut host);
    let _ = send(
        &mut host,
        &format!(r#"{{"t":"s_gone","serial":{serial},"win":7}}"#),
    );
    assert!(!host.wallet().secret_open());
}

/// W05 (N22): the completions of the word being typed fill only through their handles, the model
/// always carries every completion handle and never a word, and a pick by index types the rest of
/// the word and a space.
#[test]
fn completions_fill_by_handle_and_are_picked_by_index() {
    let mut host = host();
    host.wallet_mut()
        .open_input(SecretKind::Mnemonic, Purpose::ImportMnemonic, false);
    host.drain();
    let serial = opened(&texts(&host.take_frames()));
    let _ = send(&mut host, &ready(serial, 1, true));
    let frames = typed(&mut host, 1, 0, "ab");
    let model = frames.last().unwrap();
    assert!(model.contains(r#""keys":"words""#), "{model}");
    assert_eq!(
        model.matches(r#"{"h":"#).count(),
        4,
        "every completion handle"
    );
    for word in ["abandon", "ability", "\"able\"", "about", "\"ab\""] {
        assert!(!model.contains(word), "{word}: {model}");
    }
    assert_eq!(
        fill(&host, 1, FillItem::Candidate(0)).as_deref(),
        Some("abandon")
    );
    assert_eq!(
        fill(&host, 1, FillItem::Candidate(3)).as_deref(),
        Some("about")
    );
    let frames = texts(&host.on_secret_key(field_token(1, TARGET_PICK), 3));
    assert!(frames.iter().all(|frame| !frame.contains("about")));
    assert_eq!(
        fill(&host, 1, FillItem::Field(0)).as_deref(),
        Some("about ")
    );
    // After the space: no completion fills, the handles are still all there.
    assert_eq!(fill(&host, 1, FillItem::Candidate(0)), None);
    // A plaintext window: losing the focus masks it, nothing fills; back, it fills again.
    let frames = send(&mut host, r#"{"t":"s_focus","win":1,"on":false}"#);
    assert!(
        frames
            .last()
            .is_some_and(|frame| !frame.contains(r#""masked":null"#)),
        "{frames:?}"
    );
    assert_eq!(fill(&host, 1, FillItem::Field(0)), None);
    let _ = send(&mut host, r#"{"t":"s_focus","win":1,"on":true}"#);
    assert_eq!(
        fill(&host, 1, FillItem::Field(0)).as_deref(),
        Some("about ")
    );
    // Back is Esc: the window cancels and closes.
    let frames = send(&mut host, r#"{"t":"s_back","win":1}"#);
    assert!(frames.contains(&format!(r#"{{"t":"s_close","serial":{serial}}}"#)));
    assert!(!host.wallet().secret_open());
}

/// The last window model of `frames`.
fn last_model(frames: &[String]) -> &str {
    frames
        .iter()
        .rev()
        .find(|frame| frame.starts_with(r#"{"t":"s_model","#))
        .expect("a window model")
}

fn button(host: &mut UiHost, win: u32, word: &str, index: u8, edge: &str) -> Vec<String> {
    send(
        host,
        &format!(r#"{{"t":"s_btn","win":{win},"b":"{word}","i":{index},"e":"{edge}"}}"#),
    )
}

/// 2026-11-26 A2 final review (spec/15 §9.1): a `보기` lasts from its down to its up or out, over
/// every redraw in between (its own, a resync, a tick, a key of another finger): Java keeps the
/// body meanwhile and refills its boxes, so each redraw's fill must still be the plain text.
#[test]
fn a_held_reveal_lasts_until_up_or_out() {
    let mut host = host();
    let _ = press(&mut host, Press::Core(CorePress::FirstCreate));
    let serial = opened(&press(&mut host, Press::Core(CorePress::CreateNext)));
    let _ = send(&mut host, &ready(serial, 1, true));
    let _ = typed(&mut host, 1, 0, "correct horse 1x");
    for end in ["up", "out"] {
        // The down itself sends a model: the redraw that removed the button before this review.
        let frames = button(&mut host, 1, "reveal", 0, "down");
        assert!(last_model(&frames).contains(r#""reveal""#), "{frames:?}");
        let plain = fill(&host, 1, FillItem::Field(0)).unwrap();
        assert!(plain.starts_with("correct horse 1x"), "{end}");
        let _ = host.resync();
        assert_eq!(
            fill(&host, 1, FillItem::Field(0)).as_deref(),
            Some(plain.as_str())
        );
        let _ = send(&mut host, r#"{"t":"tick"}"#);
        // A second finger types: the reveal goes on, with the new character.
        let _ = typed(&mut host, 1, 0, "y");
        assert_eq!(
            fill(&host, 1, FillItem::Field(0)),
            Some(format!("{plain}y"))
        );
        let frames = button(&mut host, 1, "reveal", 0, end);
        assert!(!frames.is_empty(), "{end}");
        assert!(!fill(&host, 1, FillItem::Field(0)).unwrap().contains('h'));
    }
    // Only the field whose `보기` is held is shown.
    let _ = host.on_secret_key(field_token(1, 0), 0x0D);
    let _ = typed(&mut host, 1, 1, "second");
    let _ = button(&mut host, 1, "reveal", 1, "down");
    assert_eq!(
        fill(&host, 1, FillItem::Field(1)).as_deref(),
        Some("second")
    );
    assert!(!fill(&host, 1, FillItem::Field(0)).unwrap().contains('h'));
    // The window leaving the front ends a reveal with no edge at all.
    let _ = send(&mut host, r#"{"t":"s_focus","win":1,"on":false}"#);
    assert!(!fill(&host, 1, FillItem::Field(1)).unwrap().contains('s'));
}

/// 2026-11-28 A5-1 (spec/15 §8.2, §8.3): facts read again re-band the open window (here facts
/// that do not parse: the worst case, with the generic accessibility band — parsed facts would be
/// recorded in the process); the same again draws nothing; an obscured touch ends a held `보기`
/// and brings the overlay band, once.
#[test]
fn facts_again_and_an_obscured_touch_re_band_the_window() {
    use yw_engine::protection::{Accessibility, Band};
    let mut host = host();
    let _ = press(&mut host, Press::Core(CorePress::FirstCreate));
    let serial = opened(&press(&mut host, Press::Core(CorePress::CreateNext)));
    let frames = send(&mut host, &ready(serial, 1, true));
    let unknown = Band::Accessibility(Accessibility::Unknown)
        .text(Lang::Ko)
        .into_owned();
    assert!(
        !last_model(&frames).contains(&unknown),
        "none on at the open"
    );
    let worst = r#"{"t":"s_facts","win":1,"sdk":"x","patch":"","adb":false,"adbw":false,"a11yn":0,"a11y":[]}"#;
    let frames = send(&mut host, worst);
    assert!(last_model(&frames).contains(&unknown), "{frames:?}");
    let frames = send(&mut host, worst);
    assert!(
        frames
            .iter()
            .all(|frame| !frame.starts_with(r#"{"t":"s_model","#)),
        "{frames:?}"
    );
    // Facts of another window change nothing here.
    let frames = send(
        &mut host,
        r#"{"t":"s_facts","win":7,"sdk":"x","patch":"","adb":false,"adbw":false,"a11yn":0,"a11y":[]}"#,
    );
    assert!(frames.is_empty(), "{frames:?}");
    let _ = typed(&mut host, 1, 0, "correct horse 1x");
    let _ = button(&mut host, 1, "reveal", 0, "down");
    assert!(
        fill(&host, 1, FillItem::Field(0))
            .unwrap()
            .starts_with("correct")
    );
    let overlay = Band::Overlay.text(Lang::Ko).into_owned();
    let frames = send(&mut host, r#"{"t":"s_obscured","win":1}"#);
    let model = last_model(&frames);
    assert!(
        model.contains(&overlay) && model.contains(&unknown),
        "{model}"
    );
    assert!(
        !fill(&host, 1, FillItem::Field(0)).unwrap().contains('h'),
        "the reveal ended"
    );
    let frames = send(&mut host, r#"{"t":"s_obscured","win":1}"#);
    for frame in frames
        .iter()
        .filter(|frame| frame.starts_with(r#"{"t":"s_model","#))
    {
        assert_eq!(frame.matches(&overlay).count(), 1, "{frame}");
    }
    // The overlay band stays when the facts come again.
    let frames = send(
        &mut host,
        r#"{"t":"s_facts","win":1,"sdk":"y","patch":"","adb":false,"adbw":false,"a11yn":0,"a11y":[]}"#,
    );
    assert!(frames.is_empty(), "the same bands: {frames:?}");
    assert!(host.secret().open_window().is_some());
}

/// 2026-12-03 A3-13f (spec/15 §8.2, §18 93): from API 35 a secret window carries the cover band
/// (2026-12-03 android-a3 phase review: its own text, never the overlay band's; before, the overlay
/// band) until its trusted-presentation listener first reports it shown whole; not shown whole again
/// (a picture-in-picture window over its keyboard), the band comes back and a held `보기` ends, but
/// typing goes on; a register failure keeps the band for good; another window's report changes
/// nothing.
#[test]
fn a_secret_window_not_shown_whole_carries_the_cover_band() {
    use yw_engine::protection::Band;
    let overlay = Band::Covered.text(Lang::Ko).into_owned();
    let ignored = Band::Overlay.text(Lang::Ko).into_owned();
    let mut host = host();
    let _ = press(&mut host, Press::Core(CorePress::FirstCreate));
    let serial = opened(&press(&mut host, Press::Core(CorePress::CreateNext)));
    let frames = send(
        &mut host,
        &format!(
            r#"{{"t":"s_ready","serial":{serial},"win":1,"secure":true,"sdk":37,"patch":"2026-10-01","adb":true,"adbw":false,"a11yn":0,"a11y":[]}}"#
        ),
    );
    assert_eq!(
        last_model(&frames).matches(&overlay).count(),
        1,
        "covered until the first on"
    );
    let frames = send(&mut host, r#"{"t":"s_present","win":1,"e":"on"}"#);
    assert!(!last_model(&frames).contains(&overlay), "{frames:?}");
    let frames = send(&mut host, r#"{"t":"s_present","win":1,"e":"on"}"#);
    assert!(frames.is_empty(), "the same again: {frames:?}");
    let frames = send(&mut host, r#"{"t":"s_present","win":7,"e":"off"}"#);
    assert!(frames.is_empty(), "another window: {frames:?}");
    let _ = typed(&mut host, 1, 0, "correct horse 1x");
    let _ = button(&mut host, 1, "reveal", 0, "down");
    assert!(
        fill(&host, 1, FillItem::Field(0))
            .unwrap()
            .starts_with("correct")
    );
    let frames = send(&mut host, r#"{"t":"s_present","win":1,"e":"off"}"#);
    assert_eq!(last_model(&frames).matches(&overlay).count(), 1);
    assert!(
        !last_model(&frames).contains(&ignored),
        "not the overlay band"
    );
    assert!(
        !fill(&host, 1, FillItem::Field(0)).unwrap().contains('h'),
        "the reveal ended"
    );
    // Typing is not blocked.
    let _ = typed(&mut host, 1, 0, "y");
    let _ = button(&mut host, 1, "reveal", 0, "down");
    assert!(
        fill(&host, 1, FillItem::Field(0))
            .unwrap()
            .starts_with("correct horse 1xy")
    );
    let _ = button(&mut host, 1, "reveal", 0, "up");
    let frames = send(&mut host, r#"{"t":"s_present","win":1,"e":"on"}"#);
    assert!(!last_model(&frames).contains(&overlay), "{frames:?}");
    // An obscured touch adds the overlay band; covered again, both show, each once.
    let _ = send(&mut host, r#"{"t":"s_obscured","win":1}"#);
    let frames = send(&mut host, r#"{"t":"s_present","win":1,"e":"off"}"#);
    let model = last_model(&frames);
    assert_eq!(model.matches(&ignored).count(), 1, "{model}");
    assert_eq!(model.matches(&overlay).count(), 1, "{model}");
    let frames = send(&mut host, r#"{"t":"s_present","win":1,"e":"on"}"#);
    let model = last_model(&frames);
    assert!(
        model.contains(&ignored) && !model.contains(&overlay),
        "{model}"
    );
    let frames = send(&mut host, r#"{"t":"s_present","win":1,"e":"fail"}"#);
    assert_eq!(last_model(&frames).matches(&overlay).count(), 1);
    let frames = send(&mut host, r#"{"t":"s_present","win":1,"e":"on"}"#);
    assert!(frames.is_empty(), "covered for good: {frames:?}");
    assert!(host.secret().open_window().is_some());
}

/// 2026-11-26 A2 final review (spec/15 §9.1, §17): the restore flow W01 → W05 → W06 with the
/// public phrase and passphrase. A down and an up on W05's checkbox toggle it although the down
/// and a resync redraw the window in between; an out does not; checked, `다음` opens W06, which
/// takes the passphrase twice.
#[test]
fn a_held_checkbox_toggles_and_opens_the_passphrase_window() {
    let mut host = host();
    let _ = press(&mut host, Press::Core(CorePress::FirstImport));
    let serial = opened(&press(&mut host, Press::Core(CorePress::ImportNext)));
    let _ = send(&mut host, &ready(serial, 1, true));
    let _ = typed(&mut host, 1, 0, "abcdefghijkl");
    let _ = host.on_secret_key(field_token(1, 0), 0x0D);
    let _ = typed(&mut host, 1, 1, "abcdefghijkl");
    let _ = button(&mut host, 1, "primary", 0, "down");
    let serial = opened(&button(&mut host, 1, "primary", 0, "up"));
    let frames = send(&mut host, &ready(serial, 2, true));
    assert!(last_model(&frames).contains(r#""kind":"W05""#));
    let _ = typed(&mut host, 2, 0, &phrase());
    // Left or cancelled: no toggle.
    let _ = button(&mut host, 2, "checkbox", 0, "down");
    let _ = button(&mut host, 2, "checkbox", 0, "out");
    let checked = r#""on":true,"enabled":true"#;
    let unchecked = r#""on":false,"enabled":true"#;
    assert!(last_model(&texts(&host.resync())).contains(unchecked));
    // Held over two redraws, then up: toggled, and again back, and again on.
    for wanted in [checked, unchecked, checked] {
        let frames = button(&mut host, 2, "checkbox", 0, "down");
        assert!(!last_model(&frames).contains(wanted), "{frames:?}");
        let _ = host.resync();
        let frames = button(&mut host, 2, "checkbox", 0, "up");
        assert!(last_model(&frames).contains(wanted), "{frames:?}");
    }
    let _ = button(&mut host, 2, "primary", 0, "down");
    let frames = button(&mut host, 2, "primary", 0, "up");
    let serial = opened(&frames);
    let frames = send(&mut host, &ready(serial, 3, true));
    let model = last_model(&frames);
    assert!(
        model.contains(r#""kind":"W06""#) && model.contains(r#""keys":"text""#),
        "{model}"
    );
    let _ = typed(&mut host, 3, 0, "TREZOR");
    let _ = host.on_secret_key(field_token(3, 0), 0x0D);
    let _ = typed(&mut host, 3, 1, "TREZOR");
    // W06's `보기` too.
    let _ = button(&mut host, 3, "reveal", 1, "down");
    assert_eq!(
        fill(&host, 3, FillItem::Field(1)).as_deref(),
        Some("TREZOR")
    );
    let _ = button(&mut host, 3, "reveal", 1, "up");
    let _ = button(&mut host, 3, "primary", 0, "down");
    let frames = button(&mut host, 3, "primary", 0, "up");
    assert!(
        frames.contains(&format!(r#"{{"t":"s_close","serial":{serial}}}"#)),
        "{frames:?}"
    );
    assert!(frames.iter().all(|frame| !frame.contains("TREZOR")));
    assert!(!host.wallet().secret_open());
}

/// 2026-11-25 A2-7 review: a second Activity of the open session (a resync's `s_open` sent again
/// while the first one was starting) is closed alone, by its instance; the open window, its form
/// and its session stay. A resync names the windows that may exist (`s_keep`): the asked
/// session's, then the open one; after the session ended (its `s_close` lost to a full UI queue)
/// it names none, so Java closes the window that would stay.
#[test]
fn a_second_window_of_the_open_session_closes_alone() {
    let mut host = host();
    let _ = press(&mut host, Press::Core(CorePress::FirstCreate));
    let serial = opened(&press(&mut host, Press::Core(CorePress::CreateNext)));
    let frames = texts(&host.resync());
    assert_eq!(
        frames[0],
        format!(r#"{{"t":"s_keep","wins":[{{"serial":{serial},"win":0}}]}}"#)
    );
    assert_eq!(frames[1], format!(r#"{{"t":"s_open","serial":{serial}}}"#));
    let _ = send(&mut host, &ready(serial, 1, true));
    let _ = typed(&mut host, 1, 0, "abc");
    // The duplicate's ready: only that instance closes.
    let frames = send(&mut host, &ready(serial, 2, true));
    assert_eq!(
        frames,
        [format!(
            r#"{{"t":"s_close_win","serial":{serial},"win":2}}"#
        )]
    );
    assert_eq!(host.secret().open_window(), Some((serial, 1)));
    assert!(host.wallet().secret_open());
    assert_eq!(
        fill(&host, 1, FillItem::Field(0)).map(|dots| dots.chars().count()),
        Some(3)
    );
    assert_eq!(fill(&host, 2, FillItem::Field(0)), None);
    assert!(typed(&mut host, 2, 0, "x").is_empty());
    let frames = texts(&host.resync());
    assert_eq!(
        frames[0],
        format!(r#"{{"t":"s_keep","wins":[{{"serial":{serial},"win":1}}]}}"#)
    );
    assert!(
        frames
            .iter()
            .any(|frame| frame.starts_with(r#"{"t":"s_model","#)),
        "{frames:?}"
    );
    assert!(frames.iter().all(|frame| !frame.contains("s_open")));
    // The session ends (Back); say its `s_close` was dropped: the resync keeps no window.
    let frames = send(&mut host, r#"{"t":"s_back","win":1}"#);
    assert!(frames.contains(&format!(r#"{{"t":"s_close","serial":{serial}}}"#)));
    assert!(!host.wallet().secret_open());
    let frames = texts(&host.resync());
    assert_eq!(frames[0], r#"{"t":"s_keep","wins":[]}"#);
    assert!(
        frames
            .iter()
            .all(|frame| !frame.contains("s_model") && !frame.contains("s_open")),
        "{frames:?}"
    );
}

/// The open window destroyed by the platform: its form is wiped and the wallet told it was
/// cancelled; the handles fill nothing.
#[test]
fn a_gone_window_cancels() {
    let mut host = host();
    let _ = press(&mut host, Press::Core(CorePress::FirstCreate));
    let serial = opened(&press(&mut host, Press::Core(CorePress::CreateNext)));
    let _ = send(&mut host, &ready(serial, 3, true));
    let _ = typed(&mut host, 3, 0, "abc");
    let _ = send(
        &mut host,
        &format!(r#"{{"t":"s_gone","serial":{serial},"win":3}}"#),
    );
    assert!(!host.wallet().secret_open());
    assert_eq!(fill(&host, 3, FillItem::Field(0)), None);
    assert_eq!(host.wallet().screen, Screen::FirstRun);
}

/// Handles name a window and an item; every other value fills nothing.
#[test]
fn the_handle_table() {
    for (win, item) in [
        (1, FillItem::Field(0)),
        (9, FillItem::Field(3)),
        (crate::secret_keys::WIN_MAX, FillItem::Shown),
        (2, FillItem::Candidate(3)),
    ] {
        let value = i64::try_from(handle(win, item)).unwrap();
        assert_eq!(parse_handle(value), Some((win, item)));
    }
    assert_eq!(handle(1, FillItem::Field(2)), 0x1_0002);
    assert_eq!(handle(1, FillItem::Shown), 0x1_0100);
    assert_eq!(handle(1, FillItem::Candidate(1)), 0x1_0201);
    for bad in [
        0_i64,
        0x0_0001,
        -1,
        0x1_0040,
        0x1_0101,
        0x1_0204,
        0x1_0300,
        i64::from(crate::secret_keys::WIN_MAX + 1) << 16,
    ] {
        assert_eq!(parse_handle(bad), None, "{bad:#x}");
    }
}

// ----- 2026-11-27 A3-5 (spec/15 §9.1-§9.4): W03, W04, W07 per chain, W09 ---------------------

/// An unlocked wallet on the main screen, no workers: a submitted key job waits in the queue and
/// the test answers it with the outcome the key worker's event would carry ([`answer`]).
fn unlocked() -> UiHost {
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
    wallet.mode = AppMode::Unlocked {
        alt_passphrase: false,
    };
    wallet.screen = Screen::Main;
    let mut host = UiHost::new(wallet);
    let _ = host.start();
    host
}

/// The key worker's answer to the waiting job, as its event reaches the wallet.
fn answer(host: &mut UiHost, outcome: KeyOutcome) -> Vec<String> {
    let epoch = host.wallet().lock_epoch();
    host.wallet_mut()
        .worker_event(UiEvent::Key(Box::new(KeyResult { epoch, outcome })));
    host.drain();
    texts(&host.take_frames())
}

/// Opens the input window `kind` for `purpose` and answers its ready with window id `win`: the
/// session and the first model.
fn input_window(host: &mut UiHost, kind: SecretKind, purpose: Purpose, win: u32) -> (u64, String) {
    host.wallet_mut().open_input(kind, purpose, false);
    host.drain();
    let serial = opened(&texts(&host.take_frames()));
    let frames = send(host, &ready(serial, win, true));
    (serial, last_model(&frames).to_owned())
}

fn submit(host: &mut UiHost, win: u32) -> Vec<String> {
    let mut frames = button(host, win, "primary", 0, "down");
    frames.extend(button(host, win, "primary", 0, "up"));
    frames
}

fn screen_off(host: &mut UiHost) -> Vec<String> {
    let (_, frames) = host
        .on_wire_input(br#"{"t":"life","e":"screen_off"}"#)
        .unwrap();
    texts(&frames)
}

/// `"t":"s_close"` of `serial` is among `frames`.
fn closes(frames: &[String], serial: u64) -> bool {
    frames.contains(&format!(r#"{{"t":"s_close","serial":{serial}}}"#))
}

const PASSWORD: &str = "correct horse 1x";

/// W03 then W08 (spec/04 §2.12 `복구 단어 다시 보기`): one masked field on the text keyboard, no rule
/// lines; a wrong password empties the field with E-VLT-001 and keeps the window; the right one
/// closes W03 and opens W08 in two phases, whose words fill only by the handle of the verified
/// window, are masked while it is not in front, and are gone after the lock.
#[test]
fn w03_then_w08_shows_the_words_again() {
    let mut host = unlocked();
    let (serial, model) = input_window(
        &mut host,
        SecretKind::ConfirmPassword,
        Purpose::ConfirmPassword(PasswordAction::RevealMnemonic { then_backup: false }),
        1,
    );
    assert!(
        model.contains(r#""kind":"W03""#) && model.contains(r#""keys":"text""#),
        "{model}"
    );
    assert_eq!(model.matches(r#""masked":true"#).count(), 1, "{model}");
    assert!(model.contains(r#""checks":[]"#), "{model}");
    let _ = typed(&mut host, 1, 0, "wrong password 1");
    let frames = submit(&mut host, 1);
    assert!(
        last_model(&frames).contains(text::CHECKING.get(Lang::Ko)),
        "{frames:?}"
    );
    // A wrong password: the field is emptied, the window stays with E-VLT-001.
    let frames = answer(
        &mut host,
        KeyOutcome::Revealed(Err(VaultError::UnlockFailed)),
    );
    let model = last_model(&frames);
    assert!(
        model.contains(r#""tone":"bad""#) && model.contains("E-VLT-001"),
        "{model}"
    );
    assert_eq!(host.secret().open_window(), Some((serial, 1)));
    assert_eq!(fill(&host, 1, FillItem::Field(0)).as_deref(), Some(""));
    // The right one, past the wait the failure imposed.
    host.wallet_mut().clock = Arc::new(Later(60_000));
    let _ = typed(&mut host, 1, 0, PASSWORD);
    let _ = submit(&mut host, 1);
    let frames = answer(
        &mut host,
        KeyOutcome::Revealed(Ok((
            RevealWhat::Mnemonic,
            SecretString::from_zeroizing(yw_core::secret::Zeroizing::new(phrase())),
            None,
        ))),
    );
    assert!(closes(&frames, serial), "{frames:?}");
    assert!(frames.iter().all(|frame| !frame.contains("abandon")));
    let shown = opened(&frames);
    assert_ne!(shown, serial);
    assert_eq!(fill(&host, 2, FillItem::Shown), None, "not ready yet");
    let frames = send(&mut host, &ready(shown, 2, true));
    let model = last_model(&frames);
    assert!(
        model.contains(r#""kind":"W08""#)
            && model.contains(r#""keys":"none""#)
            && model.contains(r#""grid":true"#),
        "{model}"
    );
    assert!(
        !model.contains("abandon") && !model.contains(r#""b":"copy""#),
        "{model}"
    );
    assert_eq!(fill(&host, 2, FillItem::Shown), Some(phrase()));
    assert_eq!(
        fill(&host, 1, FillItem::Shown),
        None,
        "the closed window's id"
    );
    assert_eq!(fill(&host, 3, FillItem::Shown), None, "another instance");
    let _ = send(&mut host, r#"{"t":"s_focus","win":2,"on":false}"#);
    assert_eq!(fill(&host, 2, FillItem::Shown), None, "masked out of front");
    let _ = send(&mut host, r#"{"t":"s_focus","win":2,"on":true}"#);
    assert_eq!(fill(&host, 2, FillItem::Shown), Some(phrase()));
    // The lock closes the window and wipes its form.
    let frames = screen_off(&mut host);
    assert!(closes(&frames, shown), "{frames:?}");
    assert_eq!(host.wallet().mode, AppMode::Locked);
    assert_eq!(fill(&host, 2, FillItem::Shown), None);
    assert!(!host.wallet().secret_open());
}

/// W04: three masked fields and the two rule lines of the new password, which follow what is
/// typed without showing it; a wrong current password keeps the window (E-VLT-001, the fields
/// emptied); a landed change closes it; the lock while it is open closes and wipes it.
#[test]
fn w04_takes_three_fields_with_their_rule_lines() {
    let mut host = unlocked();
    let (serial, model) = input_window(
        &mut host,
        SecretKind::ChangePassword,
        Purpose::ChangePassword,
        1,
    );
    assert!(
        model.contains(r#""kind":"W04""#) && model.contains(r#""keys":"text""#),
        "{model}"
    );
    assert_eq!(model.matches(r#""masked":true"#).count(), 3, "{model}");
    assert!(model.contains(text::PW_RULE_EMPTY.get(Lang::Ko)), "{model}");
    assert!(model.contains(text::PW_AGAIN.get(Lang::Ko)), "{model}");
    let _ = typed(&mut host, 1, 0, PASSWORD);
    let _ = host.on_secret_key(field_token(1, 0), 0x0D);
    let frames = typed(&mut host, 1, 1, "short");
    assert!(
        last_model(&frames).contains(text::PW_RULE_SHORT.get(Lang::Ko)),
        "{frames:?}"
    );
    let _ = typed(&mut host, 1, 1, " but now long");
    let _ = host.on_secret_key(field_token(1, 1), 0x0D);
    let frames = typed(&mut host, 1, 2, "short but now lonG");
    assert!(
        last_model(&frames).contains(text::PW_DIFFERENT.get(Lang::Ko)),
        "{frames:?}"
    );
    let _ = host.on_secret_key(field_token(1, 2), 0x08);
    let frames = typed(&mut host, 1, 2, "g");
    let model = last_model(&frames);
    assert!(
        model.contains(text::PW_RULE_OK.get(Lang::Ko))
            && model.contains(text::PW_SAME.get(Lang::Ko)),
        "{model}"
    );
    assert!(model.contains(r#""right":"18/128""#), "{model}");
    assert!(
        frames
            .iter()
            .all(|frame| !frame.contains("horse") && !frame.contains("long")),
        "{frames:?}"
    );
    let _ = submit(&mut host, 1);
    let frames = answer(
        &mut host,
        KeyOutcome::PasswordChanged(Err(VaultError::UnlockFailed)),
    );
    let model = last_model(&frames);
    assert!(
        model.contains(r#""tone":"bad""#) && model.contains("E-VLT-001"),
        "{model}"
    );
    assert_eq!(host.secret().open_window(), Some((serial, 1)));
    // 2026-11-27 A3-5 review: all three fields are emptied, not only the new password.
    for field in 0..3 {
        assert_eq!(
            fill(&host, 1, FillItem::Field(field)).as_deref(),
            Some(""),
            "field {field}"
        );
    }
    let frames = answer(
        &mut host,
        KeyOutcome::PasswordChanged(Ok(PasswordChange::Complete)),
    );
    assert!(closes(&frames, serial), "{frames:?}");
    assert!(!host.wallet().secret_open());
    // Open again and lock: closed, nothing fills.
    let (serial, _) = input_window(
        &mut host,
        SecretKind::ChangePassword,
        Purpose::ChangePassword,
        2,
    );
    let _ = typed(&mut host, 2, 0, PASSWORD);
    let frames = screen_off(&mut host);
    assert!(closes(&frames, serial), "{frames:?}");
    assert_eq!(fill(&host, 2, FillItem::Field(0)), None);
}

/// Public test vectors only: the Bitcoin wiki's secret (as an EVM hex and a Zcash WIF), BIP84's
/// first WIF of the public test phrase, and RFC 8032's first seed as a Solana keypair.
const WIKI_HEX: &str = "0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d";
const WIKI_WIF: &str = "KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98617";
const BIP84_WIF: &str = "KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d";

fn rfc8032_keypair() -> String {
    let mut bytes = Vec::with_capacity(64);
    for text in [
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    ] {
        for at in (0..64).step_by(2) {
            bytes.push(u8::from_str_radix(&text[at..at + 2], 16).unwrap());
        }
    }
    yw_core::codec::base58::encode(&bytes)
}

/// W07's cases: window id, chain, purpose, keyboard, field limit, a public key vector, a unit the
/// chain's field refuses.
fn w07_cases() -> [(u32, ImportChain, Purpose, &'static str, usize, String, char); 4] {
    let btc = yw_core::btc::ScriptType::P2wpkh;
    let zec = yw_core::zec::ZecNetwork::Mainnet;
    [
        (
            1,
            ImportChain::Evm,
            Purpose::ImportKey,
            "hex",
            66,
            WIKI_HEX.to_owned(),
            'g',
        ),
        (
            2,
            ImportChain::Sol,
            Purpose::ImportChainKey(ImportSpec::Sol),
            "key",
            yw_core::keyimport::SOL_KEY_TEXT_MAX,
            rfc8032_keypair(),
            '!',
        ),
        (
            3,
            ImportChain::Btc,
            Purpose::ImportChainKey(ImportSpec::Btc(btc)),
            "base58",
            52,
            BIP84_WIF.to_owned(),
            '0',
        ),
        (
            4,
            ImportChain::Zec,
            Purpose::ImportChainKey(ImportSpec::Zec(zec)),
            "key",
            66,
            WIKI_WIF.to_owned(),
            '_',
        ),
    ]
}
/// W07 per chain (spec/15 §9.2, §9.4): the chain's keyboard, the field's capacity as its limit,
/// a plaintext field masked while the window is not in front, no paste and no copy anywhere in
/// the model, a unit outside the chain's characters refused; the key typed fills only by the
/// handle and is never in a frame; submitting waits for the job (`확인 중`), Back does nothing
/// meanwhile, and the lock closes and wipes the window even then.
#[test]
fn w07_takes_each_chains_key_on_its_own_keyboard() {
    for (win, chain, purpose, keys, limit, key, refused) in w07_cases() {
        let mut host = unlocked();
        let kind = SecretKind::PrivateKey {
            chain,
            no_words: false,
        };
        let (serial, model) = input_window(&mut host, kind, purpose, win);
        assert!(model.contains(r#""kind":"W07""#), "{model}");
        assert!(
            model.contains(&format!(r#""keys":"{keys}""#)),
            "{chain:?}: {model}"
        );
        assert!(
            model.contains(&format!(r#""cap":{limit}"#)),
            "{chain:?}: {model}"
        );
        assert!(model.contains(r#""masked":false"#), "{model}");
        for word in ["paste", "copy"] {
            assert!(!model.contains(word), "{chain:?} {word}: {model}");
        }
        // A unit the chain's field does not take: nothing typed.
        let _ = typed(&mut host, win, 0, &refused.to_string());
        assert_eq!(
            fill(&host, win, FillItem::Field(0)).as_deref(),
            Some(""),
            "{chain:?}"
        );
        let frames = typed(&mut host, win, 0, &key);
        assert!(
            frames.iter().all(|frame| !frame.contains(&key[..12])),
            "{chain:?}"
        );
        assert_eq!(
            fill(&host, win, FillItem::Field(0)).as_deref(),
            Some(key.as_str()),
            "{chain:?}"
        );
        assert!(
            last_model(&frames).contains(&format!(r#""right":"{}/{limit}""#, key.len())),
            "{chain:?}"
        );
        // Out of front: masked, nothing fills; back: it fills again.
        let _ = send(
            &mut host,
            &format!(r#"{{"t":"s_focus","win":{win},"on":false}}"#),
        );
        assert_eq!(fill(&host, win, FillItem::Field(0)), None, "{chain:?}");
        let _ = send(
            &mut host,
            &format!(r#"{{"t":"s_focus","win":{win},"on":true}}"#),
        );
        assert!(fill(&host, win, FillItem::Field(0)).is_some());
        let frames = submit(&mut host, win);
        assert!(
            last_model(&frames).contains(text::CHECKING.get(Lang::Ko)),
            "{chain:?}: {frames:?}"
        );
        assert!(host.wallet().secret_open());
        // Back does nothing while the job runs; the lock closes and wipes.
        let frames = send(&mut host, &format!(r#"{{"t":"s_back","win":{win}}}"#));
        assert!(!closes(&frames, serial), "{chain:?}");
        let frames = screen_off(&mut host);
        assert!(closes(&frames, serial), "{chain:?}: {frames:?}");
        assert_eq!(fill(&host, win, FillItem::Field(0)), None);
        assert!(!host.wallet().secret_open());
    }
}

/// W09 (N23): the key moves only into the window whose ready read `FLAG_SECURE` back, fills only
/// by its handle (no grid, no hold, no copy), is masked out of front, and the close ends the
/// session; an unsecure ready refuses the window and wipes the key.
#[test]
fn w09_shows_the_key_only_in_its_verified_window() {
    let key = || DisplaySecret {
        text: SecretString::from_zeroizing(yw_core::secret::Zeroizing::new(WIKI_HEX.to_owned())),
        address: None,
        passphrase_note: false,
        copy_allowed: true,
    };
    let mut host = unlocked();
    host.wallet_mut()
        .open_display(SecretKind::ShowKey, Purpose::ShowRevealed, key());
    host.drain();
    let serial = opened(&texts(&host.take_frames()));
    assert_eq!(fill(&host, 1, FillItem::Shown), None);
    let frames = send(&mut host, &ready(serial, 1, true));
    let model = last_model(&frames);
    assert!(
        model.contains(r#""kind":"W09""#)
            && model.contains(r#""keys":"none""#)
            && model.contains(r#""grid":false"#),
        "{model}"
    );
    for absent in [&WIKI_HEX[..12], r#""b":"copy""#, r#""hold":true"#] {
        assert!(!model.contains(absent), "{absent}: {model}");
    }
    assert_eq!(fill(&host, 1, FillItem::Shown).as_deref(), Some(WIKI_HEX));
    assert_eq!(fill(&host, 1, FillItem::Field(0)), None);
    assert_eq!(fill(&host, 2, FillItem::Shown), None);
    let _ = send(&mut host, r#"{"t":"s_focus","win":1,"on":false}"#);
    assert_eq!(fill(&host, 1, FillItem::Shown), None);
    let _ = send(&mut host, r#"{"t":"s_focus","win":1,"on":true}"#);
    // `닫기`: the session ends, the window closes, nothing fills.
    let frames = submit(&mut host, 1);
    assert!(closes(&frames, serial), "{frames:?}");
    assert_eq!(fill(&host, 1, FillItem::Shown), None);
    assert!(!host.wallet().secret_open());
    // Not secure: refused, wiped.
    host.wallet_mut()
        .open_display(SecretKind::ShowKey, Purpose::ShowRevealed, key());
    host.drain();
    let serial = opened(&texts(&host.take_frames()));
    let frames = send(&mut host, &ready(serial, 2, false));
    assert!(closes(&frames, serial));
    assert!(
        frames.iter().any(|frame| frame.contains("E-SEC-001")),
        "{frames:?}"
    );
    assert_eq!(fill(&host, 2, FillItem::Shown), None);
    assert!(!host.wallet().secret_open());
}

/// Every keyboard mode a window model names (`keys`: [`super::keys`] of each kind, and the RPC and
/// API credential windows' `url` of `cred`).
const KEY_MODES: [&str; 9] = [
    "none", "words", "letters", "hex", "base58", "key", "text", "url", "pin",
];

/// 2026-11-27 A3-5 review (spec/15 §9.2): the mode words Rust sends and Java's `KeyLayout` reads
/// are one list. `KeyLayout.rows` gives no rows for a word it does not know, and the keyboard then
/// goes away: a word renamed on one side would leave a window untypable while both sides' own
/// tests pass. So every kind's mode and `cred`'s are listed, and each listed mode but `none` is a
/// branch of `KeyLayout.rows`.
#[test]
fn every_keyboard_mode_is_a_java_layout() {
    use yw_engine::secret::CardSecretKind;
    let mut kinds = vec![
        SecretKind::SetPassword,
        SecretKind::Unlock,
        SecretKind::ConfirmPassword,
        SecretKind::ChangePassword,
        SecretKind::Mnemonic,
        SecretKind::Passphrase { confirm: false },
        SecretKind::Passphrase { confirm: true },
        SecretKind::ShowMnemonic { create: false },
        SecretKind::ShowMnemonic { create: true },
        SecretKind::ShowKey,
        SecretKind::Backup {
            positions: [1, 2, 3, 4],
        },
        SecretKind::CardPin {
            min: 6,
            max: 127,
            touches: 1,
            per_tx: false,
            serial: 0,
        },
        SecretKind::CardSecret(CardSecretKind::AdminPin),
        SecretKind::CardSecret(CardSecretKind::ManagementKey),
        SecretKind::CardSecret(CardSecretKind::PivPin),
        SecretKind::CardSecret(CardSecretKind::SetPins),
    ];
    for chain in [
        ImportChain::Evm,
        ImportChain::Sol,
        ImportChain::Btc,
        ImportChain::Zec,
    ] {
        for no_words in [false, true] {
            kinds.push(SecretKind::PrivateKey { chain, no_words });
        }
    }
    for kind in kinds {
        assert!(KEY_MODES.contains(&super::keys(kind)), "{kind:?}");
    }
    // 2026-12-09 A6-4: every card PIN window opens on the number pad, the management key on hex.
    assert_eq!(
        super::keys(SecretKind::CardPin {
            min: 6,
            max: 127,
            touches: 1,
            per_tx: false,
            serial: 0
        }),
        "pin"
    );
    for kind in [
        CardSecretKind::AdminPin,
        CardSecretKind::PivPin,
        CardSecretKind::SetPins,
        CardSecretKind::UserPin { piv: false },
        CardSecretKind::UserPin { piv: true },
    ] {
        assert_eq!(super::keys(SecretKind::CardSecret(kind)), "pin", "{kind:?}");
    }
    assert_eq!(
        super::keys(SecretKind::CardSecret(CardSecretKind::ManagementKey)),
        "hex"
    );
    let src = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let cred = std::fs::read_to_string(src.join("cred.rs")).unwrap();
    let marker = r#"("keys", text_of(""#;
    let mut cred_modes = 0;
    for (at, _) in cred.match_indices(marker) {
        let rest = &cred[at + marker.len()..];
        let mode = &rest[..rest.find('"').unwrap()];
        assert!(KEY_MODES.contains(&mode), "cred.rs: {mode}");
        cred_modes += 1;
    }
    assert_eq!(cred_modes, 1, "cred.rs names its keyboard once");
    let layout = std::fs::read_to_string(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../android/app/src/main/java/dev/yw/app/KeyLayout.java"),
    )
    .unwrap();
    for mode in KEY_MODES.iter().filter(|mode| **mode != "none") {
        assert!(
            layout.contains(&format!(r#""{mode}".equals(mode)"#)),
            "KeyLayout.rows has no {mode}"
        );
    }
}

/// The paste id of the last `s_paste` frame of window `win` of session `serial`.
fn paste_id(frames: &[String], serial: u64, win: u32) -> u64 {
    let head = format!(r#"{{"t":"s_paste","serial":{serial},"win":{win},"id":"#);
    frames
        .iter()
        .rev()
        .find_map(|frame| frame.strip_prefix(&head))
        .expect("an s_paste frame")
        .trim_end_matches('}')
        .parse()
        .unwrap()
}

fn utf16le(text: &str) -> yw_core::secret::Zeroizing<Vec<u8>> {
    yw_core::secret::Zeroizing::new(
        text.encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<u8>>(),
    )
}

fn paste(host: &mut UiHost, win: u32) -> Vec<String> {
    let mut frames = button(host, win, "paste", 0, "down");
    frames.extend(button(host, win, "paste", 0, "up"));
    frames
}

/// 2026-12-04 A5-6 (spec/15 §9.4): a password window draws `붙여넣기`; its release asks Java for
/// one paste id (`s_paste`), and the broker's answer of that id, named by `s_clip` (no text in any
/// input or frame), fills the active field once and tells that the clipboard was emptied. An
/// answer of another id or window, one after another input of the window, or none in time does
/// nothing to the field.
#[test]
fn a_paste_fills_the_active_field_once() {
    let broker: &'static IoBroker = Box::leak(Box::new(IoBroker::new()));
    let mut host = host_with(Some(broker));
    let _ = press(&mut host, Press::Core(CorePress::FirstCreate));
    let serial = opened(&press(&mut host, Press::Core(CorePress::CreateNext)));
    let frames = send(&mut host, &ready(serial, 1, true));
    let model = last_model(&frames);
    assert!(
        model.contains(r#"{"b":"paste","label":"붙여넣기","on":true"#),
        "{model}"
    );
    // The down does nothing; the up asks.
    assert!(
        button(&mut host, 1, "paste", 0, "down")
            .iter()
            .all(|frame| !frame.contains("s_paste"))
    );
    let frames = button(&mut host, 1, "paste", 0, "up");
    let id = paste_id(&frames, serial, 1);
    assert!(
        last_model(&frames).contains(r#"{"b":"paste","label":"붙여넣기","on":false"#),
        "a second press waits"
    );
    assert!(broker.complete(id, status::OK, utf16le(PASSWORD)));
    // Another window's s_clip of the id takes the answer and drops it.
    let frames = send(&mut host, &format!(r#"{{"t":"s_clip","win":2,"id":{id}}}"#));
    assert!(frames.iter().all(|frame| !frame.contains("horse")));
    assert_eq!(fill(&host, 1, FillItem::Field(0)), Some(String::new()));
    // Asked again: the right window and id fill the field.
    let id = paste_id(&paste(&mut host, 1), serial, 1);
    let _ = send(
        &mut host,
        &format!(r#"{{"t":"s_clip","win":1,"id":{}}}"#, id + 1),
    );
    assert!(broker.complete(id, status::OK, utf16le(PASSWORD)));
    let frames = send(&mut host, &format!(r#"{{"t":"s_clip","win":1,"id":{id}}}"#));
    assert!(frames.iter().all(|frame| !frame.contains("horse")));
    let model = last_model(&frames);
    assert!(
        model.contains(text::PASTE_CLEARED_PHONE.get(Lang::Ko)),
        "{model}"
    );
    assert!(model.contains(r#""right":"16/128""#), "{model}");
    assert_eq!(
        fill(&host, 1, FillItem::Field(0)).map(|dots| dots.chars().count()),
        Some(16)
    );
    // Taken once: the same s_clip again changes nothing.
    let _ = send(&mut host, &format!(r#"{{"t":"s_clip","win":1,"id":{id}}}"#));
    assert_eq!(
        fill(&host, 1, FillItem::Field(0)).map(|dots| dots.chars().count()),
        Some(16)
    );
    // A key between the press and the answer ends the paste.
    let id = paste_id(&paste(&mut host, 1), serial, 1);
    let _ = typed(&mut host, 1, 0, "z");
    assert!(
        !broker.complete(id, status::OK, utf16le("pasted")),
        "forgotten"
    );
    let _ = send(&mut host, &format!(r#"{{"t":"s_clip","win":1,"id":{id}}}"#));
    assert_eq!(
        fill(&host, 1, FillItem::Field(0)).map(|dots| dots.chars().count()),
        Some(17)
    );
    // An empty clipboard and a too long text: lines, no field change.
    let id = paste_id(&paste(&mut host, 1), serial, 1);
    assert!(broker.complete(
        id,
        status::CLIP_EMPTY,
        yw_core::secret::Zeroizing::new(Vec::new())
    ));
    let frames = send(&mut host, &format!(r#"{{"t":"s_clip","win":1,"id":{id}}}"#));
    assert!(last_model(&frames).contains(text::PASTE_EMPTY.get(Lang::Ko)));
    let id = paste_id(&paste(&mut host, 1), serial, 1);
    assert!(broker.complete(
        id,
        status::CLIP_TOO_LONG,
        yw_core::secret::Zeroizing::new(Vec::new())
    ));
    let frames = send(&mut host, &format!(r#"{{"t":"s_clip","win":1,"id":{id}}}"#));
    assert!(last_model(&frames).contains("E-INP-018"), "{frames:?}");
    assert_eq!(
        fill(&host, 1, FillItem::Field(0)).map(|dots| dots.chars().count()),
        Some(17)
    );
    // No answer in time: E-SEC-002, and a late answer is no paste.
    let id = paste_id(&paste(&mut host, 1), serial, 1);
    host.wallet_mut().clock = Arc::new(Later(30_000));
    let frames = send(&mut host, r#"{"t":"tick"}"#);
    assert!(last_model(&frames).contains("E-SEC-002"), "{frames:?}");
    assert!(!broker.complete(id, status::OK, utf16le("late")));
    assert_eq!(
        fill(&host, 1, FillItem::Field(0)).map(|dots| dots.chars().count()),
        Some(17)
    );
    assert_eq!(broker.waiting(), 0);
}

/// 2026-12-04 A5-6 (spec/15 §9.4): with no paste id to be had the press fails at once
/// (E-SEC-002); the word, key and display windows draw no `붙여넣기` and take no paste press.
#[test]
fn a_paste_only_where_offered() {
    let mut host = host();
    let _ = press(&mut host, Press::Core(CorePress::FirstCreate));
    let serial = opened(&press(&mut host, Press::Core(CorePress::CreateNext)));
    let _ = send(&mut host, &ready(serial, 1, true));
    let frames = paste(&mut host, 1);
    assert!(frames.iter().all(|frame| !frame.contains("s_paste")));
    assert!(last_model(&frames).contains("E-SEC-002"), "{frames:?}");
    // W05: the words window.
    let broker: &'static IoBroker = Box::leak(Box::new(IoBroker::new()));
    let mut host = host_with(Some(broker));
    host.wallet_mut()
        .open_input(SecretKind::Mnemonic, Purpose::ImportMnemonic, false);
    host.drain();
    let serial = opened(&texts(&host.take_frames()));
    let frames = send(&mut host, &ready(serial, 1, true));
    assert!(!last_model(&frames).contains(r#""b":"paste""#));
    let frames = paste(&mut host, 1);
    assert!(frames.iter().all(|frame| !frame.contains("s_paste")));
    assert_eq!(fill(&host, 1, FillItem::Field(0)), Some(String::new()));
    // W08: a display window.
    let serial = {
        let _ = send(&mut host, r#"{"t":"s_back","win":1}"#);
        display(&mut host)
    };
    let frames = send(&mut host, &ready(serial, 5, true));
    assert!(!last_model(&frames).contains(r#""b":"paste""#));
    assert!(
        paste(&mut host, 5)
            .iter()
            .all(|frame| !frame.contains("s_paste"))
    );
    assert_eq!(broker.waiting(), 0);
}

/// 2026-12-05 A5-6 review (spec/15 §9.4, §18 98 (1)): W12's PIV management key draws no
/// `붙여넣기` and its paste press asks Java for nothing, although the engine's form would take a
/// paste there; W12's admin PIN (a PIN) draws it.
#[test]
fn the_management_key_window_takes_no_paste() {
    use yw_engine::secret::CardSecretKind;
    use yw_engine::wallet::app_yubikey::YkPurpose;
    let broker: &'static IoBroker = Box::leak(Box::new(IoBroker::new()));
    let mut host = host_with(Some(broker));
    let (_, model) = input_window(
        &mut host,
        SecretKind::CardSecret(CardSecretKind::ManagementKey),
        Purpose::YubiKey(YkPurpose::ManagementKey),
        1,
    );
    assert!(!model.contains(r#""b":"paste""#), "{model}");
    let _ = typed(&mut host, 1, 0, "0102");
    let frames = paste(&mut host, 1);
    assert!(
        frames.iter().all(|frame| !frame.contains("s_paste")),
        "{frames:?}"
    );
    assert_eq!(broker.waiting(), 0);
    assert_eq!(
        fill(&host, 1, FillItem::Field(0)).map(|shown| shown.chars().count()),
        Some(4),
        "the field is as typed (masked)"
    );
    let mut host = host_with(Some(broker));
    let (_, model) = input_window(
        &mut host,
        SecretKind::CardSecret(CardSecretKind::AdminPin),
        Purpose::YubiKey(YkPurpose::AdminPin),
        2,
    );
    assert!(model.contains(r#""b":"paste""#), "{model}");
}

/// 2026-12-04 A5-6 (spec/15 §9.1): a screenshot's band stays until the window closes, a
/// recording's follows it; both go after every other band; nothing else of the window changes.
#[test]
fn capture_signals_band_the_secret_window() {
    use yw_engine::protection::Band;
    let mut host = host();
    let _ = press(&mut host, Press::Core(CorePress::FirstCreate));
    let serial = opened(&press(&mut host, Press::Core(CorePress::CreateNext)));
    let frames = send(&mut host, &ready(serial, 1, true));
    let captured = Band::Captured.text(Lang::Ko);
    let recorded = Band::Recorded.text(Lang::Ko);
    assert!(!last_model(&frames).contains(&*captured));
    let frames = send(&mut host, r#"{"t":"s_capture","win":1,"e":"rec_on"}"#);
    assert!(last_model(&frames).contains(&*recorded));
    let frames = send(&mut host, r#"{"t":"s_capture","win":1,"e":"shot"}"#);
    let model = last_model(&frames);
    let debugging = model.find(&*Band::Debugging.text(Lang::Ko)).unwrap();
    let shot = model.find(&*captured).unwrap();
    assert!(
        debugging < shot && shot < model.find(&*recorded).unwrap(),
        "{model}"
    );
    assert!(
        send(&mut host, r#"{"t":"s_capture","win":1,"e":"shot"}"#).is_empty(),
        "no change"
    );
    assert!(
        send(&mut host, r#"{"t":"s_capture","win":2,"e":"rec_off"}"#).is_empty(),
        "another window"
    );
    let frames = send(&mut host, r#"{"t":"s_capture","win":1,"e":"rec_off"}"#);
    let model = last_model(&frames);
    assert!(
        model.contains(&*captured) && !model.contains(&*recorded),
        "{model}"
    );
    assert!(host.wallet().secret_open());
}
