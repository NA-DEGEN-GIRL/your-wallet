//! What a screen asks the platform shell while it is built (spec/15 §3.2, §11.3): read-only
//! facts, asked at the point the screen needs them, and the platform flags.
//!
//! 2026-11-24 (spec/15 §11.3, §11.4 S5-2): created. Until S5-3 the Windows screens still read
//! these facts themselves (local time through `yw_win::time`, the data folder, the `rpc.json`
//! probe, the extension folder, the pipe state, the version line). 2026-11-24 (S5-3): they ask
//! [`ScreenFacts`] instead, at the same points (yw-app `screen_facts::WinFacts`, `App::facts`;
//! source check `render_asks_the_shell_only_through_facts`), and the Windows-only items they
//! draw are guarded by [`PlatformFlags`]. A fact never carries a secret or an RPC URL: the
//! folders are the display strings the screens show today. Windows answers each fact when asked
//! (so the number and timing of its file probes stay those of today); Android will answer from
//! values its shell pushed before the screen is built (no upward call, spec/15 §3.2).

use crate::errors::ErrorCode;

/// The named-pipe server's state for the S10 status line (spec/04 §2.6).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PipeStatus {
    /// The pipe server runs.
    pub server: bool,
    /// Why it does not (E-PIPE-001, or E-PIPE-002 when another server holds the name); `None`
    /// reads as E-PIPE-001.
    pub error: Option<ErrorCode>,
}

/// Which platform's words a screen or secret window uses (2026-11-28 A3-5b, spec/15 §18 49 (나),
/// 주인 위임 결정(2026-11-26)). It picks **words only**: the texts that speak of the PC, Windows,
/// Chrome, a folder or the pipe (and the paste of a field that takes none on Android) are swapped
/// for their Android words by `crate::wording` where the text leaves the engine (`Wallet::screen`,
/// the secret form). Nothing reads it to decide what is drawn, offered or approved (source check
/// `wording_only_picks_words`); Windows answers [`Wording::Windows`] and its texts, pixels and
/// census are unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wording {
    /// Today's texts (Windows).
    Windows,
    /// The Android words of `crate::wording::text`.
    Android,
}

/// Platform flags (spec/15 §11.3 last item, §9.3–§9.4). A flag only **narrows** what a screen or
/// window offers: an item it guards is drawn only when the flag is set **and** every condition
/// that guards it today holds (the user's settings, the secret window's kind, its input state).
/// No flag turns anything on that Windows does not offer today, and none is read by the approval
/// gate (critic C10 of the S5 plan). [`PlatformFlags::WINDOWS`] sets every flag but
/// [`PlatformFlags::seen_all`], so Windows draws what it draws today. 2026-11-28 (A3-5b): also the
/// platform's [`Wording`], which is no flag: it picks words, never what is drawn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent platform capabilities, each a yes/no the screens test on its own"
)]
pub struct PlatformFlags {
    /// The platform can copy a displayed secret (spec/15 §9.3): the `비밀 복사 허용` setting and
    /// W08/W09 `복사` exist. Copying still needs that setting (off by default, spec/04 §4.8).
    pub secret_copy: bool,
    /// The platform can paste recovery words into W05/W07 (spec/15 §9.4); a window whose kind
    /// forbids pasting still forbids it.
    pub secret_word_paste: bool,
    /// The `rpc.json` import card exists (a Windows developer file, spec/04 §2.10).
    pub rpc_json_import: bool,
    /// The Chrome extension parts exist: S23 and its links and cards (settings, S08, S13), and the
    /// S10 status line's browser half (2026-11-28 A3-5b, spec/15 §18 49: off, the line is the RPC
    /// half only, with no E-PIPE-001; before, it was not guarded and a platform with no pipe read
    /// E-PIPE-001, the default [`PipeStatus`]; Android's browser line comes with its in-app browser,
    /// A4). 2026-11-24 (S5-3 review): before, this doc named that line too.
    pub browser_extension: bool,
    /// The in-app browser exists (2026-12-06 A4-8b, spec/15 §7; Android `true`, Windows `false`):
    /// the settings card `앱 내 브라우저` (the localhost toggle, the compatibility modes, Safe
    /// Browsing, the site-data wipe and the connected-site list). Windows keeps the extension's
    /// cards (`browser_extension`).
    pub in_app_browser: bool,
    /// The platform opens folders: the data, log and extension folder buttons, and (2026-11-28
    /// A3-5b) the data folder's path line (S09, `정보`) — a platform that opens no folder shows no
    /// folder path; before, the log buttons of T-META-FAILED and T-WAIT-STALLED were not guarded.
    pub open_folders: bool,
    /// The narrow-screen "모두 본 뒤 arm" rule (spec/15 §8.5, `seen_all`). Declared, not wired
    /// (2026-11-24 S5-2 review: plan O-9's recommended scope; the S5-2 commit left it out):
    /// nothing reads it, the approval gate included, and Windows leaves it off — whether Windows
    /// applies it is spec/15 §18 4, open, and turning it on there changes spec/04 §3.4. When it is
    /// wired it can only add a condition to approving, never remove one. 2026-11-28 (A3-7
    /// review): the screens still do not read it; the Android shell hands the same value to the
    /// wallet as `Services::seen_all` (`ANDROID_FLAGS.seen_all`), with which every approval flow
    /// opens with the rule on and unarmed until the window's first `ApprovalSignal::Metrics`
    /// (`ApprovalSession::await_display_facts`; it only narrows `can_approve`). The Android
    /// approval window that sends `Metrics` and `Seen` comes with A3-8; until then Android's
    /// approval opens fail (E-APP-009). Windows passes `false`, so this flag changes nothing
    /// there. (Before the review this said the flow took it inside `Metrics`, which no shell
    /// sent.)
    pub seen_all: bool,
    /// The platform connects the AI explanation to a local model on a loopback `http://` endpoint
    /// (D21): the `빠른 입력` buttons of Ollama and LM Studio (2026-11-28 A3-5b review, spec/15
    /// §18 49, D8 of the A3 plan: Android connects only to `https://`, since any app on a phone can
    /// listen on its loopback port; the endpoint parser's refusal there is A7-5's, spec/06 §2.1).
    pub loopback_ai: bool,
    /// The main window's keyboard shortcuts exist (Ctrl+L, Ctrl+1–4, F5, Ctrl+, …): the `정보`
    /// card's shortcut list (2026-11-28 A3-5b review, spec/15 §18 49: Android has none; the
    /// tooltips that name a key are swapped for key-free words, `crate::wording`).
    pub key_shortcuts: bool,
    /// The `WalletConnect` panel's phone pairing inputs (2026-12-11 A7-3, spec/15 §12.2; Android
    /// `true`, Windows `false`): `붙여넣기` (prefills only, never pairs at once), `QR 스캔` (the
    /// camera), `직접 입력` (the app keyboard), the received link's line with `지우기`, and the other-app link switch,
    /// instead of Windows' `클립보드에서 연결` (which pairs at once), the link edit and the image
    /// file (spec/13 §6).
    pub wc_phone_pairing: bool,
    /// The background lock time exists (2026-12-11 A7-4, spec/15 §5.4; Android `true`, Windows
    /// `false`): Settings → 보안 `앱을 떠난 뒤 잠금` (0·1·2·5·10 minutes, the sealed meta's
    /// `android_background_lock`). Windows locks on the session's own events instead (D12).
    pub background_lock: bool,
    /// The logs are exported to a place the person picks (2026-12-11 A7-4, spec/15 §5.1; Android
    /// `true`, Windows `false`): Settings → 기타 → 진단 `로그 내보내기`, where Windows opens the
    /// log folder (`open_folders`).
    pub log_export: bool,
    /// The wallet files are wrapped with a device key of this device (2026-12-12 A7-7, spec/15
    /// §5.2; Android `true`, Windows `false`): S01's card `이 폰에서 쓰기 전에`, the device-key
    /// line of S02, S04 and Settings → 보안 `기기 보호` (spec/15 §1.2, §1 18, §5.2).
    pub device_key: bool,
    /// The `다른 기기에서도 씀` switch on the chain tabs' account cards and its send band (2026-12-12
    /// A7-7, spec/15 §1.2; Android `true`, Windows `false`).
    pub other_device: bool,
    /// The platform's words (2026-11-28 A3-5b): no flag, it narrows and widens nothing
    /// ([`Wording`]).
    pub wording: Wording,
}

impl PlatformFlags {
    /// Windows: every flag set but `seen_all` (today's screens and approval window).
    pub const WINDOWS: Self = Self {
        secret_copy: true,
        secret_word_paste: true,
        rpc_json_import: true,
        browser_extension: true,
        in_app_browser: false,
        open_folders: true,
        seen_all: false,
        loopback_ai: true,
        key_shortcuts: true,
        wc_phone_pairing: false,
        background_lock: false,
        log_export: false,
        device_key: false,
        other_device: false,
        wording: Wording::Windows,
    };
}

/// The device's protection as a platform reads it (2026-12-11 A7-4, spec/15 §1.1): Settings → 보안
/// `기기 보호` shows the tier and the security patch. Information only: nothing reads it to decide
/// what is offered, signed or approved (the bands are `crate::protection::bands`, unchanged).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceProtection {
    /// No facts were read yet (shown as unknown; the bands are the worst case then).
    Unknown,
    /// The facts the shell read last.
    Known(crate::protection::DeviceFacts),
}

/// The shell facts a screen asks while it is built (spec/15 §11.3). Read-only; `&self`.
pub trait ScreenFacts {
    /// `unix_ms` as local wall-clock milliseconds (`None`: the conversion failed, the screen shows
    /// UTC with a suffix).
    fn local_wall_ms(&self, unix_ms: u64) -> Option<u64>;
    /// The wallet's data folder as the settings screen shows it.
    fn data_dir(&self) -> String;
    /// Whether the developer `rpc.json` file is there now (asked only while the network section
    /// or the done screen is drawn).
    fn rpc_json_present(&self) -> bool;
    /// The Chrome extension folder found next to the app (`None`: none found).
    fn extension_dir(&self) -> Option<String>;
    /// Where the extension folder is expected (shown when none was found; `None`: not known,
    /// nothing is shown). 2026-11-24 (S5-3): an `Option`, as the Windows answer always was (S5-2
    /// declared a `String`).
    fn expected_extension_dir(&self) -> Option<String>;
    /// The named-pipe server's state.
    fn pipe(&self) -> PipeStatus;
    /// The version line of `정보` (version and install record) in `lang`.
    fn version_text(&self, lang: yw_core::lang::Lang) -> String;
    /// The platform flags.
    fn flags(&self) -> PlatformFlags;
    /// The device's protection (2026-12-11 A7-4, spec/15 §1.1): `None` on a platform without
    /// tiers (Windows), which draws no `기기 보호` card. Required, with no default: a wrapper that
    /// forgot to pass it on would hide the card (the first A7-4 emulator run found exactly that).
    fn protection(&self) -> Option<DeviceProtection>;
}

#[cfg(test)]
mod tests {
    use super::{PipeStatus, PlatformFlags, Wording};

    #[test]
    fn windows_sets_every_flag_but_seen_all() {
        let PlatformFlags {
            secret_copy,
            secret_word_paste,
            rpc_json_import,
            browser_extension,
            in_app_browser,
            open_folders,
            seen_all,
            loopback_ai,
            key_shortcuts,
            wc_phone_pairing,
            background_lock,
            log_export,
            device_key,
            other_device,
            wording,
        } = PlatformFlags::WINDOWS;
        assert!(
            secret_copy
                && secret_word_paste
                && rpc_json_import
                && browser_extension
                && open_folders
                && loopback_ai
                && key_shortcuts
        );
        assert!(
            !in_app_browser,
            "Windows has the extension, not an in-app browser"
        );
        assert!(
            !seen_all,
            "spec/15 §18 4 is open: Windows does not apply it"
        );
        assert!(
            !wc_phone_pairing,
            "Windows keeps its clipboard, link edit and image file (spec/13 §6)"
        );
        assert!(
            !background_lock && !log_export,
            "Windows locks on its session events and opens the log folder (2026-12-11 A7-4)"
        );
        assert!(
            !device_key && !other_device,
            "Windows has no device key and no phone notices (2026-12-12 A7-7)"
        );
        assert_eq!(wording, Wording::Windows, "Windows keeps its words");
        assert_eq!(
            PipeStatus::default(),
            PipeStatus {
                server: false,
                error: None
            }
        );
    }
}
