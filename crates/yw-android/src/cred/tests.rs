//! The credential windows on the gate's Windows build (2026-11-27 A3-3, spec/15 §9.2): a wallet
//! with no workers on the network settings, the frames the screen host hands Java, the keys and
//! buttons of the window, and what a press reads.

use std::sync::{Arc, Mutex};

use yw_core::lang::Lang;
use yw_core::vault::FileKind;
use yw_engine::apikeys::{ApiKeys, TemplateCred};
use yw_engine::app_store::{AppStore, SealedRead};
use yw_engine::cmd::{CorePress, Press, Row, RpcRowAction};
use yw_engine::form::{CredField, CredSource};
use yw_engine::screen::SettingsSection;
use yw_engine::screen::model::Act;
use yw_engine::secret::SecretKind;
use yw_engine::services::Services;
use yw_engine::settings::{RpcTemplate, Settings};
use yw_engine::testkit::WalletTestExt;
use yw_engine::wallet::lock::LockReason;
use yw_engine::wallet::{AppMode, Purpose, Screen, Wallet};
use yw_engine::wire::InputOutcome;

use super::{CredHost, SERIAL_BASE, dots_frame};
use crate::secret_host::{FillItem, handle};
use crate::secret_keys::field_token;
use crate::ui_host::UiHost;

/// Records the sealed-key writes (their count only).
#[derive(Clone, Default)]
struct Store(Arc<Mutex<u32>>);

impl AppStore for Store {
    fn write_settings(&self, _json: &[u8]) -> bool {
        true
    }

    fn read_sealed_keys(&self) -> SealedRead {
        SealedRead::NotFound
    }

    fn write_sealed_keys(&self, _plain: &[u8]) -> bool {
        *self.0.lock().unwrap() += 1;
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

/// A clock the test moves (2026-11-27 A3-3 review: the wallet's own idle lock).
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

/// An unlocked wallet on the network settings with `template` (no workers).
fn host(template: RpcTemplate, store: &Store) -> UiHost {
    host_with(template, store, Arc::new(crate::clock::AndroidClock::new()))
}

/// [`host`] with `clock`.
fn host_with(
    template: RpcTemplate,
    store: &Store,
    clock: Arc<dyn yw_platform::clock::Clock>,
) -> UiHost {
    let settings = Settings {
        rpc_template: template,
        ..Settings::default()
    };
    let mut wallet = Wallet::new(
        Box::new(store.clone()),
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
        settings,
        ApiKeys::default(),
        clock,
        0,
    );
    wallet.mode = AppMode::Unlocked {
        alt_passphrase: false,
    };
    wallet.screen = Screen::Settings(SettingsSection::Network);
    UiHost::new(wallet)
}

fn texts(frames: &[Vec<u8>]) -> Vec<String> {
    frames
        .iter()
        .map(|frame| String::from_utf8(frame.clone()).unwrap())
        .collect()
}

fn rev(host: &UiHost) -> u64 {
    host.wallet().drawn().unwrap().rev()
}

fn slot_of(host: &UiHost, act: Act) -> u32 {
    host.wallet()
        .drawn()
        .and_then(|drawn| drawn.slots_of(act).next())
        .unwrap()
}

/// A press or a tap of `slot` in the model drawn now.
fn send(host: &mut UiHost, kind: &str, slot: u32) -> (InputOutcome, Vec<String>) {
    let bytes = format!(r#"{{"t":"{kind}","rev":{},"slot":{slot}}}"#, rev(host));
    input(host, &bytes)
}

fn input(host: &mut UiHost, bytes: &str) -> (InputOutcome, Vec<String>) {
    let (outcome, frames) = host.on_wire_input(bytes.as_bytes()).unwrap();
    (outcome, texts(&frames))
}

/// Taps `field`'s edit and answers the window's ready: the window id `win`. The ready's device
/// facts do not parse (2026-11-27 A3-3 review): a parsed one is kept process-wide
/// (`crate::device::bands_with`), and `device::tests` must stay the only test that records.
fn open(host: &mut UiHost, field: CredField, win: u32) -> Vec<String> {
    let slot = slot_of(host, Act::Cred(field));
    let tap = format!(r#"{{"t":"cred","rev":{},"slot":{slot}}}"#, rev(host));
    let (outcome, frames) = input(host, &tap);
    assert!(
        matches!(outcome, InputOutcome::Cred { field: got, .. } if got == field),
        "{outcome:?}"
    );
    let serial = SERIAL_BASE + u64::from(win);
    assert!(
        frames
            .iter()
            .any(|frame| *frame == format!(r#"{{"t":"s_open","serial":{serial}}}"#)),
        "{frames:?}"
    );
    let ready = format!(
        r#"{{"t":"s_ready","serial":{serial},"win":{win},"secure":true,"sdk":"x","patch":"","adb":false,"adbw":false,"a11yn":0,"a11y":[]}}"#
    );
    let (_, frames) = input(host, &ready);
    assert_eq!(host.cred().open_win(), Some(win));
    frames
}

fn typed(host: &mut UiHost, win: u32, text: &str) {
    for unit in text.encode_utf16() {
        let _ = host.on_secret_key(field_token(win, 0), i32::from(unit));
    }
}

fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

/// A tap opens the field's secure window (two-phase, its own serial range); its model is the
/// secret windows' with the field's name, a handle, the `url` keyboard and no text; keys go into
/// the buffer, the main screen gets the dot count only, and the fill gives dots unless `보기` is
/// held.
#[test]
fn a_tap_opens_the_window_and_keys_fill_the_buffer() {
    let store = Store::default();
    let mut host = host(RpcTemplate::Alchemy, &store);
    let _ = host.start();
    let frames = open(&mut host, CredField::AlchemyKey, 1);
    let model = frames
        .iter()
        .find(|frame| frame.starts_with(r#"{"t":"s_model","#))
        .unwrap();
    assert!(model.contains(r#""kind":"cred""#), "{model}");
    assert!(model.contains(r#""keys":"url""#), "{model}");
    assert!(
        model.contains(&format!(
            r#""title":"{}""#,
            CredField::AlchemyKey.label(Lang::Ko)
        )),
        "{model}"
    );
    assert!(model.contains(r#""right":"0/256""#), "{model}");
    let secret = "abcdEFGH1234-_.:/xyz";
    typed(&mut host, 1, secret);
    assert_eq!(host.cred().len(CredField::AlchemyKey), secret.len());
    // No frame carries the text; the main screen's edit gets its count.
    let (_, frames) = input(
        &mut host,
        r#"{"t":"s_btn","win":1,"b":"field","i":0,"e":"down"}"#,
    );
    let all = texts(&host.take_frames()).join("\n") + &frames.join("\n");
    assert!(!all.contains(secret), "{all}");
    let slot = slot_of(&host, Act::Cred(CredField::AlchemyKey));
    let last = host.on_secret_key(field_token(1, 0), 0x08);
    let last = texts(&last);
    assert!(
        last.contains(&String::from_utf8(dots_frame(rev(&host), slot, secret.len() - 1)).unwrap()),
        "{last:?}"
    );
    assert!(
        last.iter()
            .any(|frame| frame.contains(r#""right":"19/256""#)),
        "{last:?}"
    );
    typed(&mut host, 1, "z");
    let field = i64::try_from(handle(1, FillItem::Field(0))).unwrap();
    assert_eq!(
        host.secret_fill(field).unwrap().as_slice(),
        vec![0x25CF_u16; secret.len()].as_slice()
    );
    let _ = input(
        &mut host,
        r#"{"t":"s_btn","win":1,"b":"reveal","i":0,"e":"down"}"#,
    );
    assert_eq!(
        host.secret_fill(field).unwrap().as_slice(),
        units(secret).as_slice()
    );
    // Focus lost ends the reveal; `out` too.
    let _ = input(&mut host, r#"{"t":"s_focus","win":1,"on":false}"#);
    assert_eq!(host.secret_fill(field).unwrap()[0], 0x25CF);
    let _ = input(&mut host, r#"{"t":"s_focus","win":1,"on":true}"#);
    let _ = input(
        &mut host,
        r#"{"t":"s_btn","win":1,"b":"reveal","i":0,"e":"down"}"#,
    );
    let _ = input(
        &mut host,
        r#"{"t":"s_btn","win":1,"b":"reveal","i":0,"e":"out"}"#,
    );
    assert_eq!(host.secret_fill(field).unwrap()[0], 0x25CF);
    // Another window's handle and another item fill nothing.
    assert!(
        host.secret_fill(i64::try_from(handle(2, FillItem::Field(0))).unwrap())
            .is_none()
    );
    assert!(
        host.secret_fill(i64::try_from(handle(1, FillItem::Shown)).unwrap())
            .is_none()
    );
    // `Debug` counts.
    let shown = format!("{:?}", host.cred());
    assert!(!shown.contains("abcd"), "{shown}");
    // Enter closes the window; the text stays for the press.
    let frames = texts(&host.on_secret_key(field_token(1, 0), 0x0D));
    assert!(
        frames.contains(&format!(
            r#"{{"t":"s_close","serial":{}}}"#,
            SERIAL_BASE + 1
        )),
        "{frames:?}"
    );
    assert_eq!(host.cred().open_win(), None);
    assert_eq!(host.cred().len(CredField::AlchemyKey), secret.len());
    assert_eq!(
        host.cred().units(CredField::AlchemyKey).as_slice(),
        units(secret).as_slice()
    );
}

/// 2026-11-29 A5-1 review (spec/15 §8.2, §8.3): through the screen host's routing, an obscured
/// touch of the credential window ends a held `보기` and brings the overlay band once; facts that
/// come after keep it (no new model when the bands are the same); another window's facts and
/// obscured touches change nothing. 2026-12-03 A3-13f and its android-a3 phase review: the listener's
/// reports bring the cover band (not the overlay band) while the window is not shown whole.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one window's band through its obscured touches, facts and listener reports"
)]
fn an_obscured_touch_and_later_facts_keep_the_overlay_band() {
    use yw_engine::protection::Band;
    let overlay = Band::Overlay.text(Lang::Ko).into_owned();
    // 2026-12-03 android-a3 phase review (spec/15 §8.2): not shown whole, the cover band; before,
    // the overlay band.
    let covered = Band::Covered.text(Lang::Ko).into_owned();
    let models = |frames: &[String]| -> Vec<String> {
        frames
            .iter()
            .filter(|frame| frame.starts_with(r#"{"t":"s_model","#))
            .cloned()
            .collect()
    };
    let store = Store::default();
    let mut host = host(RpcTemplate::Alchemy, &store);
    let _ = host.start();
    let frames = open(&mut host, CredField::AlchemyKey, 1);
    // 2026-12-03 A3-13f (spec/15 §8.2): facts that do not parse are watched — the band until the
    // listener's first `on`, which takes it away.
    assert!(
        models(&frames)
            .iter()
            .all(|model| model.matches(&covered).count() == 1),
        "{frames:?}"
    );
    let (_, frames) = input(&mut host, r#"{"t":"s_present","win":1,"e":"on"}"#);
    let drawn = models(&frames);
    assert!(
        !drawn.is_empty() && drawn.iter().all(|model| !model.contains(&covered)),
        "{frames:?}"
    );
    typed(&mut host, 1, "abc");
    let field = i64::try_from(handle(1, FillItem::Field(0))).unwrap();
    let _ = input(
        &mut host,
        r#"{"t":"s_btn","win":1,"b":"reveal","i":0,"e":"down"}"#,
    );
    assert_eq!(host.secret_fill(field).unwrap().as_slice(), units("abc"));
    // Not shown whole: the band, and the reveal ends; shown whole again, the band goes.
    let (_, frames) = input(&mut host, r#"{"t":"s_present","win":1,"e":"off"}"#);
    assert!(
        models(&frames)
            .iter()
            .all(|model| model.matches(&covered).count() == 1),
        "{frames:?}"
    );
    assert_eq!(
        host.secret_fill(field).unwrap().as_slice(),
        vec![0x25CF_u16; 3].as_slice(),
        "the reveal ended when covered"
    );
    let (_, frames) = input(&mut host, r#"{"t":"s_present","win":1,"e":"on"}"#);
    assert!(
        models(&frames)
            .iter()
            .all(|model| !model.contains(&covered)),
        "{frames:?}"
    );
    let _ = input(
        &mut host,
        r#"{"t":"s_btn","win":1,"b":"reveal","i":0,"e":"down"}"#,
    );
    assert_eq!(host.secret_fill(field).unwrap().as_slice(), units("abc"));
    // Another window's obscured touch, facts and listener: nothing.
    let (_, frames) = input(&mut host, r#"{"t":"s_present","win":2,"e":"off"}"#);
    assert!(models(&frames).is_empty(), "{frames:?}");
    for other in [
        r#"{"t":"s_obscured","win":2}"#,
        r#"{"t":"s_facts","win":2,"sdk":"x","patch":"","adb":true,"adbw":true,"a11yn":0,"a11y":[]}"#,
    ] {
        let (_, frames) = input(&mut host, other);
        assert!(models(&frames).is_empty(), "{other}: {frames:?}");
    }
    assert_eq!(host.secret_fill(field).unwrap().as_slice(), units("abc"));
    let (_, frames) = input(&mut host, r#"{"t":"s_obscured","win":1}"#);
    let drawn = models(&frames);
    assert!(!drawn.is_empty(), "{frames:?}");
    for model in &drawn {
        assert_eq!(model.matches(&overlay).count(), 1, "{model}");
    }
    assert_eq!(
        host.secret_fill(field).unwrap().as_slice(),
        vec![0x25CF_u16; 3].as_slice(),
        "the reveal ended"
    );
    let (_, frames) = input(&mut host, r#"{"t":"s_obscured","win":1}"#);
    for model in models(&frames) {
        assert_eq!(model.matches(&overlay).count(), 1, "{model}");
    }
    // The same bands from new facts: no new model, the band stays.
    let (_, frames) = input(
        &mut host,
        r#"{"t":"s_facts","win":1,"sdk":"y","patch":"","adb":false,"adbw":false,"a11yn":null,"a11y":[]}"#,
    );
    assert!(models(&frames).is_empty(), "{frames:?}");
    assert_eq!(host.cred().open_win(), Some(1));
    // Covered and shown whole again after an obscured touch: the overlay band stays, once, and
    // the cover band comes and goes.
    for (word, cover) in [("off", 1), ("on", 0)] {
        let (_, frames) = input(
            &mut host,
            &format!(r#"{{"t":"s_present","win":1,"e":"{word}"}}"#),
        );
        let drawn = models(&frames);
        assert!(!drawn.is_empty(), "{word}");
        for model in drawn {
            assert_eq!(model.matches(&overlay).count(), 1, "{word}: {model}");
            assert_eq!(model.matches(&covered).count(), cover, "{word}: {model}");
        }
    }
    // The window drawn again (a resync) still has it once.
    let drawn = models(&texts(&host.resync()));
    assert!(!drawn.is_empty());
    for model in &drawn {
        assert_eq!(model.matches(&overlay).count(), 1, "{model}");
    }
}

/// The press that reads the field saves it (`apikeys.ks` is written, the store's call), and the
/// handler's own `ClearCred` wipes the buffer and the dots; a press that reads no credential
/// leaves the buffer as it is.
#[test]
fn the_press_reads_the_buffer_and_clear_cred_wipes_it() {
    let store = Store::default();
    let mut host = host(RpcTemplate::Alchemy, &store);
    let _ = host.start();
    let _ = open(&mut host, CredField::AlchemyKey, 1);
    typed(&mut host, 1, "abcdefgh12345678wxyz");
    let _ = host.on_secret_key(field_token(1, 0), 0x0D);
    let _ = host.take_frames();
    // `모두 테스트` reads no credential: the text stays.
    let test_all = slot_of(&host, Act::Press(Press::Core(CorePress::TestAll)));
    let _ = send(&mut host, "press", test_all);
    assert_eq!(host.cred().len(CredField::AlchemyKey), 20);
    let save = slot_of(&host, Act::Press(Press::Core(CorePress::TemplateSave)));
    let (outcome, frames) = send(&mut host, "press", save);
    assert_eq!(outcome, InputOutcome::Done);
    assert!(matches!(
        host.wallet().apikeys.credential(RpcTemplate::Alchemy),
        Some(TemplateCred::Alchemy { .. })
    ));
    assert!(*store.0.lock().unwrap() >= 1);
    assert_eq!(host.cred().len(CredField::AlchemyKey), 0);
    assert!(!frames.join("\n").contains("abcdefgh"), "{frames:?}");
    let slot = slot_of(&host, Act::Cred(CredField::AlchemyKey));
    // The drawn edit shows no dot after the clear (the frame with 0, or a model with none after).
    assert!(
        frames
            .iter()
            .any(|frame| frame.starts_with(r#"{"t":"model","#))
            || frames.contains(&String::from_utf8(dots_frame(rev(&host), slot, 0)).unwrap()),
        "{frames:?}"
    );
}

/// A stale tap opens nothing; a press slot, a plain edit and the pairing link are no credential
/// edits; a key of another field or window is dropped; a ready of another serial, an older
/// window or one that is not secure opens nothing; no ready in 10 s closes the ask.
#[test]
fn stale_wrong_and_late_inputs_open_and_type_nothing() {
    let store = Store::default();
    let mut host = host(RpcTemplate::QuickNode, &store);
    let _ = host.start();
    let name = slot_of(&host, Act::Cred(CredField::QnName));
    let (outcome, frames) = input(
        &mut host,
        &format!(r#"{{"t":"cred","rev":0,"slot":{name}}}"#),
    );
    assert_eq!(outcome, InputOutcome::Stale);
    assert!(frames.is_empty());
    let save = slot_of(&host, Act::Press(Press::Core(CorePress::TemplateSave)));
    let (outcome, _) = send(&mut host, "cred", save);
    assert_eq!(outcome, InputOutcome::Refused);
    assert_eq!(host.cred().window_field(), None);
    // A ready that is not secure closes the window and opens nothing.
    let (_, frames) = send(&mut host, "cred", name);
    assert!(
        frames
            .iter()
            .any(|frame| frame.starts_with(r#"{"t":"s_open""#))
    );
    let serial = SERIAL_BASE + 1;
    let ready = |win: u32, secure: bool, serial: u64| {
        format!(
            r#"{{"t":"s_ready","serial":{serial},"win":{win},"secure":{secure},"sdk":"x","patch":"","adb":false,"adbw":false,"a11yn":0,"a11y":[]}}"#
        )
    };
    let (_, frames) = input(&mut host, &ready(3, false, serial));
    assert!(frames.contains(&format!(r#"{{"t":"s_close","serial":{serial}}}"#)));
    assert_eq!(host.cred().open_win(), None);
    // A late ready of that serial (another instance) only closes its window.
    let (_, frames) = input(&mut host, &ready(4, true, serial));
    assert!(frames.contains(&format!(
        r#"{{"t":"s_close_win","serial":{serial},"win":4}}"#
    )));
    assert_eq!(host.cred().open_win(), None);
    // Open properly; an older window id is refused even for the asked serial.
    let _ = send(&mut host, "cred", name);
    let serial = SERIAL_BASE + 2;
    let (_, frames) = input(&mut host, &ready(2, true, serial));
    assert!(frames.contains(&format!(
        r#"{{"t":"s_close_win","serial":{serial},"win":2}}"#
    )));
    // The ask still waits: a fresh window opens it.
    let _ = input(&mut host, &ready(5, true, serial));
    assert_eq!(host.cred().open_win(), Some(5));
    // A key of another window, and one naming field 1, are dropped; a unit outside printable
    // ASCII too.
    let _ = host.on_secret_key(field_token(6, 0), i32::from(b'a'));
    let _ = host.on_secret_key(field_token(5, 1), i32::from(b'a'));
    let _ = host.on_secret_key(field_token(5, 0), 0xAC00);
    let _ = host.on_secret_key(field_token(5, 0), 0x09);
    assert_eq!(host.cred().len(CredField::QnName), 0);
    typed(&mut host, 5, "node");
    assert_eq!(host.cred().len(CredField::QnName), 4);
    assert_eq!(host.cred().len(CredField::QnToken), 0);
    // The other field's buffer is its own: the token reads empty.
    assert!(host.cred().units(CredField::QnToken).is_empty());
    // A second tap (another field) closes this window first and asks again.
    let token = slot_of(&host, Act::Cred(CredField::QnToken));
    let (_, frames) = send(&mut host, "cred", token);
    assert!(
        frames.contains(&format!(r#"{{"t":"s_close","serial":{serial}}}"#)),
        "{frames:?}"
    );
    assert_eq!(host.cred().window_field(), Some(CredField::QnToken));
    // No ready within the wait: the ask is closed by the tick.
    let mut cred = CredHost::new();
    let mut frames = Vec::new();
    cred.ask(CredField::LlmKey, 512, Lang::En, 1_000, &mut frames);
    frames.clear();
    cred.tick(1_000 + super::OPEN_WAIT_MS - 1, &mut frames);
    assert!(frames.is_empty());
    cred.tick(1_000 + super::OPEN_WAIT_MS, &mut frames);
    assert_eq!(
        texts(&frames),
        [format!(r#"{{"t":"s_close","serial":{}}}"#, SERIAL_BASE + 1)]
    );
    assert_eq!(cred.window_field(), None);
}

/// The lock, the background, a screen that no longer draws the field and a secret window's open
/// end the window; the first three wipe the buffer too (the secret window keeps it); no tap opens
/// a credential window while a secret window is asked.
#[test]
fn lock_background_and_screen_change_wipe_the_buffers() {
    let store = Store::default();
    let mut host = host(RpcTemplate::QuickNode, &store);
    let _ = host.start();
    let _ = open(&mut host, CredField::QnName, 1);
    typed(&mut host, 1, "node");
    host.lock(LockReason::Manual);
    assert_eq!(host.cred().len(CredField::QnName), 0);
    assert_eq!(host.cred().open_win(), None);
    let frames = texts(&host.take_frames());
    assert!(frames.contains(&format!(
        r#"{{"t":"s_close","serial":{}}}"#,
        SERIAL_BASE + 1
    )));
    // The background.
    let mut host = self::host(RpcTemplate::QuickNode, &store);
    let _ = host.start();
    let _ = open(&mut host, CredField::QnToken, 1);
    typed(&mut host, 1, "token");
    let _ = input(&mut host, r#"{"t":"life","e":"back"}"#);
    assert_eq!(host.cred().len(CredField::QnToken), 0);
    assert_eq!(host.cred().open_win(), None);
    // A screen change (to `기타`): the field is not drawn any more.
    let mut host = self::host(RpcTemplate::QuickNode, &store);
    let _ = host.start();
    let _ = open(&mut host, CredField::QnName, 1);
    typed(&mut host, 1, "node");
    let _ = host.on_secret_key(field_token(1, 0), 0x0D);
    let other = slot_of(&host, Act::Press(Press::Core(CorePress::SectionOther)));
    let _ = send(&mut host, "press", other);
    assert_eq!(host.cred().len(CredField::QnName), 0);
    // Back on the network section, the edit is empty (no dots frame).
    let network = slot_of(&host, Act::Press(Press::Core(CorePress::SectionNetwork)));
    let (_, frames) = send(&mut host, "press", network);
    assert!(
        !frames
            .iter()
            .any(|frame| frame.starts_with(r#"{"t":"cred_dots""#))
    );
    // A secret window's open closes the credential window, which keeps its text.
    let _ = open(&mut host, CredField::QnName, 2);
    typed(&mut host, 2, "kept");
    // 2026-11-27 A3-3 review: a session the wallet really opened (before, an `OpenInput` of no
    // session, which the secret host refuses at once, so nothing was asked).
    host.wallet_mut()
        .open_input(SecretKind::Mnemonic, Purpose::ImportMnemonic, false);
    host.drain();
    let frames = texts(&host.take_frames());
    assert!(
        frames.contains(&format!(
            r#"{{"t":"s_close","serial":{}}}"#,
            SERIAL_BASE + 2
        )),
        "{frames:?}"
    );
    assert_eq!(host.cred().open_win(), None);
    assert_eq!(host.cred().len(CredField::QnName), 4);
    // 2026-11-27 A3-3 review: while that secret window is asked, and then open, a tap on a drawn
    // credential edit is resolved but opens no credential window.
    let refused = |host: &mut UiHost| {
        let (outcome, frames) = send(host, "cred", slot_of(host, Act::Cred(CredField::QnName)));
        assert!(
            matches!(
                outcome,
                InputOutcome::Cred {
                    field: CredField::QnName,
                    ..
                }
            ),
            "{outcome:?}"
        );
        let all = frames
            .into_iter()
            .chain(texts(&host.take_frames()))
            .collect::<Vec<_>>();
        assert!(
            !all.iter()
                .any(|frame| frame.starts_with(r#"{"t":"s_open""#)),
            "{all:?}"
        );
        assert_eq!(host.cred().window_field(), None);
    };
    let serial = host.secret().asked_serial().unwrap();
    refused(&mut host);
    let _ = input(
        &mut host,
        &format!(
            r#"{{"t":"s_ready","serial":{serial},"win":3,"secure":true,"sdk":"x","patch":"","adb":false,"adbw":false,"a11yn":0,"a11y":[]}}"#
        ),
    );
    assert!(host.secret().open_window().is_some());
    refused(&mut host);
}

/// 2026-11-27 A3-3 review (spec/15 §9.2): a model whose control list changed wipes every buffer
/// and closes the window, as Windows re-creates every masked edit empty then. `교체` on another
/// network moves the replacement field: what was typed for row 0 is gone, so row 1's `저장`
/// stores nothing; `교체` on the same row again draws the same list and keeps the text.
#[test]
fn moving_the_replacement_field_wipes_its_buffer() {
    let store = Store::default();
    let mut host = host(RpcTemplate::Manual, &store);
    let _ = host.start();
    let replace = |row: u16| {
        Act::Press(Press::Core(CorePress::RpcRow(
            Row(row),
            RpcRowAction::Replace,
        )))
    };
    let slot = slot_of(&host, replace(0));
    let _ = send(&mut host, "press", slot);
    let _ = open(&mut host, CredField::RpcReplace, 1);
    let typed_url = "https://a.example.com/secret-token";
    typed(&mut host, 1, typed_url);
    assert_eq!(host.cred().len(CredField::RpcReplace), typed_url.len());
    // The same row again: the same control list, the text stays (and so does the window).
    let slot = slot_of(&host, replace(0));
    let _ = send(&mut host, "press", slot);
    assert_eq!(host.cred().len(CredField::RpcReplace), typed_url.len());
    assert_eq!(host.cred().open_win(), Some(1));
    // Another row: the field moved, the buffer is wiped and the window closed.
    let slot = slot_of(&host, replace(1));
    let (_, frames) = send(&mut host, "press", slot);
    assert_eq!(host.cred().len(CredField::RpcReplace), 0);
    assert_eq!(host.cred().open_win(), None);
    let all = frames
        .into_iter()
        .chain(texts(&host.take_frames()))
        .collect::<Vec<_>>();
    assert!(
        all.contains(&format!(
            r#"{{"t":"s_close","serial":{}}}"#,
            SERIAL_BASE + 1
        )),
        "{all:?}"
    );
    assert!(host.cred().units(CredField::RpcReplace).is_empty());
    // Row 1's `저장` reads an empty field: nothing is stored.
    let save = slot_of(&host, Act::Press(Press::Core(CorePress::ReplaceSave)));
    let _ = send(&mut host, "press", save);
    assert_eq!(*store.0.lock().unwrap(), 0);
    assert!(
        host.wallet().url_networks().iter().all(|network| host
            .wallet()
            .apikeys
            .rpc_url(*network)
            .is_none())
    );
}

/// 2026-11-27 A3-3 review: the wallet's own locks (here the idle lock of the main timer's tick,
/// as the `잠금` press, a reset and a cancelled passphrase lock through `Wallet::lock_wallet`, not
/// `UiHost::lock`) close the credential window and wipe its buffer through the model they draw.
#[test]
fn the_wallets_own_lock_wipes_the_buffers() {
    let store = Store::default();
    let clock = Arc::new(ManualClock::default());
    let mut host = host_with(
        RpcTemplate::QuickNode,
        &store,
        Arc::clone(&clock) as Arc<dyn yw_platform::clock::Clock>,
    );
    let _ = host.start();
    let _ = open(&mut host, CredField::QnToken, 1);
    typed(&mut host, 1, "token");
    let _ = host.take_frames();
    let limit = u64::from(host.wallet().settings.auto_lock_minutes) * 60_000;
    clock
        .0
        .store(2 * limit, std::sync::atomic::Ordering::SeqCst);
    let (_, frames) = input(&mut host, r#"{"t":"tick"}"#);
    assert_eq!(host.wallet().mode, AppMode::Locked);
    assert_eq!(host.cred().open_win(), None);
    assert_eq!(host.cred().len(CredField::QnToken), 0);
    let all = frames
        .into_iter()
        .chain(texts(&host.take_frames()))
        .collect::<Vec<_>>();
    assert!(
        all.contains(&format!(
            r#"{{"t":"s_close","serial":{}}}"#,
            SERIAL_BASE + 1
        )),
        "{all:?}"
    );
}

/// The dots frame is a frame of its model (dropped with it from a full queue) and carries only a
/// count.
#[test]
fn the_dots_frame() {
    assert_eq!(
        dots_frame(3, 7, 12),
        br#"{"t":"cred_dots","rev":3,"slot":7,"n":12}"#
    );
    assert_eq!(
        crate::ui_host::ui_kind(&dots_frame(3, 7, 12)),
        crate::io_request::UiKind::OfModel
    );
    assert!(CredHost::owns_serial(SERIAL_BASE));
    assert!(!CredHost::owns_serial(SERIAL_BASE - 1));
}

/// 2026-12-04 A5-6 (spec/15 §9.1, §9.4): the credential window takes the capture signals as the
/// secret windows do (the bands after every other, a screenshot's to the end), and no paste: it
/// draws no `붙여넣기`, and a paste press or an `s_clip` changes nothing.
#[test]
fn capture_bands_and_no_paste_in_the_credential_window() {
    use yw_engine::protection::Band;
    let captured = Band::Captured.text(Lang::Ko).into_owned();
    let recorded = Band::Recorded.text(Lang::Ko).into_owned();
    let last_model = |frames: &[String]| -> Option<String> {
        frames
            .iter()
            .rev()
            .find(|frame| frame.starts_with(r#"{"t":"s_model","#))
            .cloned()
    };
    let store = Store::default();
    let mut host = host(RpcTemplate::Alchemy, &store);
    let _ = host.start();
    let frames = open(&mut host, CredField::AlchemyKey, 1);
    let model = last_model(&frames).unwrap();
    assert!(!model.contains(r#""b":"paste""#), "{model}");
    typed(&mut host, 1, "abc");
    let field = i64::try_from(handle(1, FillItem::Field(0))).unwrap();
    for input_text in [
        r#"{"t":"s_btn","win":1,"b":"paste","i":0,"e":"down"}"#,
        r#"{"t":"s_btn","win":1,"b":"paste","i":0,"e":"up"}"#,
        r#"{"t":"s_clip","win":1,"id":1}"#,
    ] {
        let (_, frames) = input(&mut host, input_text);
        assert!(
            frames.iter().all(|frame| !frame.contains("s_paste")),
            "{input_text}: {frames:?}"
        );
    }
    let _ = input(
        &mut host,
        r#"{"t":"s_btn","win":1,"b":"reveal","i":0,"e":"down"}"#,
    );
    assert_eq!(host.secret_fill(field).unwrap().as_slice(), units("abc"));
    let _ = input(
        &mut host,
        r#"{"t":"s_btn","win":1,"b":"reveal","i":0,"e":"up"}"#,
    );
    let (_, frames) = input(&mut host, r#"{"t":"s_capture","win":1,"e":"rec_on"}"#);
    let model = last_model(&frames).unwrap();
    assert_eq!(model.matches(&recorded).count(), 1, "{model}");
    let (_, frames) = input(&mut host, r#"{"t":"s_capture","win":2,"e":"shot"}"#);
    assert!(last_model(&frames).is_none(), "another window");
    let (_, frames) = input(&mut host, r#"{"t":"s_capture","win":1,"e":"shot"}"#);
    let model = last_model(&frames).unwrap();
    let shot = model.find(&captured).unwrap();
    assert!(shot < model.find(&recorded).unwrap(), "{model}");
    let (_, frames) = input(&mut host, r#"{"t":"s_capture","win":1,"e":"rec_off"}"#);
    let model = last_model(&frames).unwrap();
    assert!(
        model.contains(&captured) && !model.contains(&recorded),
        "{model}"
    );
    // Facts again keep the screenshot's band.
    let (_, frames) = input(
        &mut host,
        r#"{"t":"s_facts","win":1,"sdk":"y","patch":"","adb":false,"adbw":false,"a11yn":null,"a11y":[]}"#,
    );
    if let Some(model) = last_model(&frames) {
        assert!(model.contains(&captured), "{model}");
    }
    let drawn = texts(&host.resync());
    let model = last_model(&drawn).unwrap();
    assert_eq!(model.matches(&captured).count(), 1, "{model}");
    assert_eq!(host.cred().open_win(), Some(1));
}
