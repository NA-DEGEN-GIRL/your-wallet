//! 2026-11-28 (A3-5b, spec/15 §18 49, spec/09 §2.1): what Android would show of every state the
//! command census starts from, and of every state one census press away from one, uses no
//! Windows word (`yw_engine::wording::windows_texts`). Each state is the census's own
//! (`s3_census::Census::state`, the same presses through `App::on_command`, the census's skipped
//! ids skipped), drawn once more with the Android flags and words (`Wallet::screen` with
//! [`AndroidFacts`]) in both languages; the texts the wallet made before (bands, notices, error
//! messages) are in the model too. S23 is left out: Android never enters it (its links are drawn
//! only with `browser_extension`). The census's own goldens do not see this pass: it reads the
//! state, and the Windows model each census observation builds is built after it.

use yw_core::lang::Lang;
use yw_engine::screen::facts::{PipeStatus, PlatformFlags, ScreenFacts, Wording};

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
    seen_all: true,
    loopback_ai: false,
    key_shortcuts: false,
    wc_phone_pairing: true,
    background_lock: true,
    log_export: true,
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

/// The Windows words Android would show of `app`'s state, in both languages.
fn windows_words(app: &mut App, what: &str, found: &mut Vec<String>) {
    if matches!(app.wallet.screen, Screen::Extension) {
        return;
    }
    let kept = app.wallet.settings.language;
    for lang in [Lang::Ko, Lang::En] {
        app.wallet.settings.language = lang;
        let items = app.wallet.screen(&AndroidFacts(ANDROID_FLAGS));
        found.extend(
            yw_engine::wording::windows_texts(&items)
                .into_iter()
                .map(|text| format!("{what} {lang:?}: {text}")),
        );
    }
    app.wallet.settings.language = kept;
}

#[test]
fn census_states_drawn_for_android_use_no_windows_word() {
    let ids = command_ids();
    let bases: Vec<Base> = Base::ALL.iter().chain(&Base::ALT).copied().collect();
    let found: Vec<String> = std::thread::scope(|scope| {
        let workers: Vec<_> = bases
            .iter()
            .map(|&base| {
                let ids = &ids;
                scope.spawn(move || {
                    let census = Census::new(&format!("android-{}", base.name()));
                    let mut found = Vec::new();
                    let (mut app, _rx) = census.state(base);
                    windows_words(&mut app, &base.name(), &mut found);
                    drop(app);
                    for &id in ids {
                        let (mut app, _rx) = census.state(base);
                        App::on_command(&mut app, id);
                        windows_words(&mut app, &format!("{} {id}", base.name()), &mut found);
                        drop(app);
                        census.guard();
                    }
                    found
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().unwrap())
            .collect()
    });
    assert!(found.is_empty(), "{} texts: {found:#?}", found.len());
    // The scan sees the words: the lock screen drawn with the Android flags but Windows words
    // names S07's auto-lock line.
    let census = Census::new("android-control");
    let (app, _rx) = census.state(Base::Locked);
    let windows = AndroidFacts(PlatformFlags {
        wording: Wording::Windows,
        ..ANDROID_FLAGS
    });
    let items = app.wallet.screen(&windows);
    assert!(!yw_engine::wording::windows_texts(&items).is_empty());
    drop(app);
}
