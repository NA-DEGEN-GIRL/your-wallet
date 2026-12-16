//! 2026-11-28 (A3-5b, spec/15 §18 49, spec/09 §2.1): what Android would show of every state the
//! command census starts from, and of every state one census press away from one, uses no
//! Windows word (`yw_engine::wording::windows_texts`). Each state is the census's own
//! (`s3_census::Census::state`, the same presses through `App::on_command`, the census's skipped
//! ids skipped), drawn once more with the Android flags and words (`Wallet::screen` with
//! [`AndroidFacts`]) in both languages; the texts the wallet made before (bands, notices, error
//! messages) are in the model too. S23 is left out: Android never enters it (its links are drawn
//! only with `browser_extension`). The census's own goldens do not see this pass: it reads the
//! state, and the Windows model each census observation builds is built after it.
//!
//! 2026-12-12 (A7-6, spec/14 §4, spec/15 §17 A7-6): every census press is also made once with
//! the app language English, and that state's English drawing — every text of the wire model
//! Java gets (`yw_engine::wire::model::encode_model`), not only the Windows words — shows no
//! Korean but what the state held before the press (the census builds its states in Korean:
//! their notices and names; the language card). `print_android_screen_texts` writes the
//! both-language text dump of the same pass for review.

use std::collections::BTreeSet;

use yw_core::lang::{Lang, has_hangul};
use yw_engine::screen::facts::{PipeStatus, PlatformFlags, ScreenFacts, Wording};
use yw_json::{Limits, Value};

use super::s3_census::{Base, Census, EDIT_IDS};
use super::{App, Screen};
use crate::ui::command_ids::{fixed, ranges};
use crate::ui::{screens, screens_reset, screens_walletconnect};

/// The flags the Android shell answers (yw-android `ui_host::ANDROID_FLAGS`).
const ANDROID_FLAGS: PlatformFlags = PlatformFlags {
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

/// Android's shell facts as yw-android's `AndroidFacts` answers them (no data folder, no
/// `rpc.json`, no extension, no pipe, UTC), with these flags.
struct AndroidFacts(PlatformFlags);

impl ScreenFacts for AndroidFacts {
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
        "0.3.0".to_owned()
    }

    fn flags(&self) -> PlatformFlags {
        self.0
    }

    fn protection(&self) -> Option<yw_engine::screen::facts::DeviceProtection> {
        None
    }
}

/// The census's skipped presses (`s3_census::SKIPPED`: a folder, quit, the clipboard, an image).
const SKIPPED: [u16; 7] = [
    screens::ids::EXIT,
    screens::ids::OPEN_DATA_FOLDER,
    screens::ids::OPEN_LOG_FOLDER,
    screens_reset::ids::EXT_OPEN_FOLDER,
    screens_walletconnect::ids::CLIPBOARD_QR,
    screens_walletconnect::ids::CLIPBOARD_CONNECT,
    screens_walletconnect::ids::FILE_QR,
];

/// The ids the command census presses (`s3_census::command_ids`).
fn command_ids() -> Vec<u16> {
    use crate::app::{IDCANCEL, IDOK};
    let mut ids = vec![IDOK, IDCANCEL];
    for (_, fixed) in fixed() {
        ids.extend(
            fixed
                .iter()
                .copied()
                .filter(|id| !EDIT_IDS.contains(id) && !SKIPPED.contains(id)),
        );
    }
    for range in ranges() {
        let last = range.max_rows.saturating_sub(1);
        for row in [0, last] {
            for offset in 0..range.stride {
                let row = u16::try_from(row).unwrap();
                ids.push(range.base + row * range.stride + offset);
            }
        }
    }
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// The wire model's keys whose strings are kind words, not texts (`yw_engine::wire::model`).
const KIND_KEYS: [&str; 8] = ["t", "k", "c", "f", "mark", "tone", "style", "bits"];

/// Every text of a wire model value (what Java gets and draws), the kind words left out.
fn wire_texts(value: &Value, key: &str, out: &mut Vec<String>) {
    match value {
        Value::String(text) if !KIND_KEYS.contains(&key) && !text.is_empty() => {
            out.push(text.clone());
        }
        Value::Array(values) => {
            for value in values {
                wire_texts(value, key, out);
            }
        }
        Value::Object(object) => {
            for (key, value) in object.iter() {
                wire_texts(value, key, out);
            }
        }
        _ => {}
    }
}

/// What the census pass found.
#[derive(Default)]
struct Found {
    /// Windows words Android would show (`<state> <lang>: <text>`).
    windows: Vec<String>,
    /// Korean in an English drawing that the state did not hold before the press
    /// (`<state>: <text>`).
    korean: Vec<String>,
    /// Every text Java would get: the Korean drawings of the Korean presses and the English
    /// drawings of the English presses, for the dump.
    texts: [BTreeSet<String>; 2],
}

/// The strings with Hangul under a kind key (`KIND_KEYS`) of a wire model value: texts
/// `wire_texts` would not read (2026-12-12 A7-6 review: the Korean check's control).
fn hangul_kind_words(value: &Value, key: &str, out: &mut Vec<String>) {
    match value {
        Value::String(text) if KIND_KEYS.contains(&key) && has_hangul(text) => {
            out.push(format!("{key}: {text}"));
        }
        Value::Array(values) => {
            for value in values {
                hangul_kind_words(value, key, out);
            }
        }
        Value::Object(object) => {
            for (key, value) in object.iter() {
                hangul_kind_words(value, key, out);
            }
        }
        _ => {}
    }
}

/// `app`'s state drawn for Android in `lang`: its Windows words (into `found`) and its wire model
/// as Java gets it.
fn draw_wire(app: &mut App, lang: Lang, what: &str, found: &mut Found) -> Value {
    let kept = app.wallet.settings.language;
    app.wallet.settings.language = lang;
    let items = app.wallet.screen(&AndroidFacts(ANDROID_FLAGS));
    app.wallet.settings.language = kept;
    found.windows.extend(
        yw_engine::wording::windows_texts(&items)
            .into_iter()
            .map(|text| format!("{what} {lang:?}: {text}")),
    );
    let wire = yw_engine::wire::model::encode_model(0, &items, lang);
    yw_json::parse(&wire, &Limits::RESPONSE).unwrap()
}

/// `app`'s state drawn for Android in `lang`: its Windows words (into `found`) and every text of
/// its wire model (returned).
fn draw(app: &mut App, lang: Lang, what: &str, found: &mut Found) -> Vec<String> {
    let mut texts = Vec::new();
    wire_texts(&draw_wire(app, lang, what, found), "", &mut texts);
    texts
}

/// What a state holds in Korean before any English press: what the census's build wrote
/// (notices, names; its English drawing's Korean) and `HELD_KOREAN`.
fn held_korean(app: &mut App) -> BTreeSet<String> {
    let mut held: BTreeSet<String> = HELD_KOREAN.map(str::to_owned).into();
    let mut scratch = Found::default();
    held.extend(
        draw(app, Lang::En, "", &mut scratch)
            .into_iter()
            .filter(|text| has_hangul(text)),
    );
    held
}

/// The texts of an English drawing that fault the English pass: Korean the state did not hold.
fn unheld<'a>(texts: &'a [String], held: &'a BTreeSet<String>) -> impl Iterator<Item = &'a String> {
    texts
        .iter()
        .filter(|text| has_hangul(text) && !held.contains(*text))
}

/// The census's state after a Korean press (the census's own), drawn in both languages: the
/// Windows words of both, the Korean drawing's texts for the dump.
fn visit_korean(app: &mut App, what: &str, found: &mut Found) {
    if matches!(app.wallet.screen, Screen::Extension) {
        return;
    }
    let texts = draw(app, Lang::Ko, what, found);
    found.texts[0].extend(texts);
    let _ = draw(app, Lang::En, what, found);
}

/// The state after an English press (the language set before it) drawn in English: its Windows
/// words, its texts for the dump and the Korean it shows that the state held before the press
/// (`held`: texts the census's build made in Korean, the data's names and the language card).
fn visit_english(app: &mut App, what: &str, held: &BTreeSet<String>, found: &mut Found) {
    if matches!(app.wallet.screen, Screen::Extension) {
        return;
    }
    let texts = draw(app, Lang::En, what, found);
    found
        .korean
        .extend(unheld(&texts, held).map(|text| format!("{what}: {text}")));
    found.texts[1].extend(texts);
}

/// The Korean an English drawing of the census may show without a fault: the language card's
/// words, the same in both languages, and the name of the census wallet's account, which the
/// census made in Korean (spec/14 §1: an app-made name is stored in the language of the moment
/// it is made, and is data from then on).
// Enabling received history adds an English heading with this same stored name.
const HELD_KOREAN: [&str; 4] = [
    "언어 · Language",
    "한국어",
    "계정 1",
    "▾ Received · 계정 1 · 0",
];

/// Every census state and every state one census press away, drawn for Android: the census's
/// Korean presses (both drawings) and, since 2026-12-12 (A7-6), the same presses made in English.
fn census_pass() -> Found {
    let ids = command_ids();
    let bases: Vec<Base> = Base::ALL.iter().chain(&Base::ALT).copied().collect();
    let parts: Vec<Found> = std::thread::scope(|scope| {
        let workers: Vec<_> = bases
            .iter()
            .map(|&base| {
                let ids = &ids;
                scope.spawn(move || {
                    let census = Census::new(&format!("android-{}", base.name()));
                    let mut found = Found::default();
                    let (mut app, _rx) = census.state(base);
                    visit_korean(&mut app, &base.name(), &mut found);
                    let held = held_korean(&mut app);
                    drop(app);
                    for &id in ids {
                        let (mut app, _rx) = census.state(base);
                        App::on_command(&mut app, id);
                        visit_korean(&mut app, &format!("{} {id}", base.name()), &mut found);
                        drop(app);
                        census.guard();
                        let (mut app, _rx) = census.state(base);
                        app.wallet.settings.language = Lang::En;
                        App::on_command(&mut app, id);
                        visit_english(
                            &mut app,
                            &format!("{} {id} en", base.name()),
                            &held,
                            &mut found,
                        );
                        drop(app);
                        census.guard();
                    }
                    found
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect()
    });
    let mut found = Found::default();
    for part in parts {
        found.windows.extend(part.windows);
        found.korean.extend(part.korean);
        for (all, texts) in found.texts.iter_mut().zip(part.texts) {
            all.extend(texts);
        }
    }
    found
}

#[test]
fn census_states_drawn_for_android_use_no_windows_word() {
    let found = census_pass();
    assert!(
        found.windows.is_empty(),
        "{} texts: {:#?}",
        found.windows.len(),
        found.windows
    );
    // 2026-12-12 (A7-6, spec/14 §4): a press made in English draws no Korean but what the state
    // held before it (the census builds its states in Korean).
    assert!(
        found.korean.is_empty(),
        "{} texts: {:#?}",
        found.korean.len(),
        found.korean
    );
    // The scan sees the words: the lock screen drawn with the Android flags but Windows words
    // names S07's auto-lock line.
    let census = Census::new("android-control");
    let (mut app, _rx) = census.state(Base::Locked);
    let windows = AndroidFacts(PlatformFlags {
        wording: Wording::Windows,
        ..ANDROID_FLAGS
    });
    let items = app.wallet.screen(&windows);
    assert!(!yw_engine::wording::windows_texts(&items).is_empty());
    // 2026-12-12 (A7-6 review): and the Korean check sees the texts. The same lock screen drawn in
    // Korean shows Korean the English pass would fault (`unheld`, its rule, against the English
    // drawing's `held_korean`), and no Korean of its wire model sits under a kind key, so a text
    // key `wire_texts` stopped reading (renamed to a kind key, or texts sent another way) fails
    // here instead of leaving the check above empty.
    let held = held_korean(&mut app);
    let mut scratch = Found::default();
    let korean = draw(&mut app, Lang::Ko, "", &mut scratch);
    assert!(unheld(&korean, &held).count() > 0, "{korean:#?}");
    let mut hidden = Vec::new();
    hangul_kind_words(
        &draw_wire(&mut app, Lang::Ko, "", &mut scratch),
        "",
        &mut hidden,
    );
    assert!(hidden.is_empty(), "{hidden:#?}");
    drop(app);
}

/// 2026-12-12 (A7-6, spec/14 §4, spec/15 §17 A7-6): the both-language text dump of the Android
/// screens — every text Java would get for the census's states, one file per language
/// (`ko.txt`, `en.txt`, sorted, each text once) in the folder `YW_ANDROID_TEXT_OUT`. Run on
/// request with `--ignored --exact --nocapture`; the dump is read by a person, never committed.
#[test]
#[ignore = "writes the Android text dump for review (spec/14 §4)"]
fn print_android_screen_texts() {
    let out = std::path::PathBuf::from(std::env::var("YW_ANDROID_TEXT_OUT").unwrap());
    let found = census_pass();
    for (name, texts) in ["ko.txt", "en.txt"].into_iter().zip(&found.texts) {
        let lines: Vec<String> = texts
            .iter()
            .map(|text| text.replace('\\', "\\\\").replace('\n', "\\n"))
            .collect();
        std::fs::write(out.join(name), lines.join("\n") + "\n").unwrap();
    }
    std::fs::write(
        out.join("korean-in-english.txt"),
        found.korean.join("\n") + "\n",
    )
    .unwrap();
}
