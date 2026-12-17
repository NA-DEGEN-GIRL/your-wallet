//! The Android shell's half of the screen (spec/15 §3.2, §11.3, §18 8; 2026-11-25 A2-6): it holds
//! the [`Wallet`], hands each input `call` brings to [`Wallet::on_input`], and turns the effects
//! the wallet queued into the frames Java draws or applies (`next`, frame kind
//! [`crate::io_request::FRAME_UI`]): the screen model, a field write, a reveal, the scroll to
//! the top, a one-shot timer, a copy. The effects Java has no part in are answered here, after
//! the batch, each answer an entry of its own (the deferred schedule of spec/15 §3.2, yw-engine
//! `testkit::Schedule::Deferred`): an approval window cannot open yet (A3), a link is not opened
//! (no browser and no network in A2). 2026-11-25 A2-7: a secret window is no longer refused here:
//! its effects go to the secret host (`crate::secret_host`, the two-phase open of spec/15 §9.1),
//! whose answer (`Cmd::SecretOpened`) comes when Java's secure window is ready, and the window's
//! inputs (`crate::secret_wire`, tried before the engine's), keys (`secretKey`) and fills
//! (`secretFill`) reach it here. Before A2-7 every secret open was answered `Refused(E-SEC-001)`.
//!
//! Frames (yw-json, UTF-8): the model (yw-engine `wire::model`), and
//!
//! - `{"t":"field","rev":R,"slot":S,"text":"…","seen":N}`: a plain edit of model `R` now shows
//!   `text` (one frame per slot the field is drawn at; none when it is not drawn), unless Java has
//!   sent more than `N` edits of that slot since it drew `R` (yw-engine `Wallet::edits_seen`: the
//!   engine takes those after the write, so the edit already shows the engine's text). 2026-11-25
//!   A2-6 review: after Java answers a render, the engine's text of every drawn plain edit that
//!   differs from its model text comes as such a frame, and the field that had the focus as a
//!   `reveal` (`Wallet::take_edit_sync`): Java draws the model's texts and keeps none of its own,
//!   so what an edit shows is always the engine's form state, which a press reads; before, Java
//!   kept the focused edit's typed text by a rule of its own, which could differ;
//! - `{"t":"reveal","rev":R,"slot":S}`: scroll that control into view and focus it;
//! - `{"t":"top"}`: the screen opens at its top (a screen entry; A2 keeps no scroll memory);
//! - `{"t":"timer","id":"send_check","ms":N}`, `{"t":"stop_timer","id":"send_check"}`;
//! - `{"t":"copy","id":N,"text":"…"}`: non-secret text (an address, a hash) for the clipboard,
//!   answered with the input `{"t":"copied","id":N,"ok":B}`. The shell keeps the copy's mark by
//!   id; an id it does not know is dropped.
//!
//! No frame carries a secret (spec/15 §3.1): the model has none (a credential edit's text is never
//! in it, and the `WalletConnect` pairing link, a plain field that carries the pairing `symKey`,
//! is drawn like one, yw-engine `wire::field_on_wire`), a field write is a plain field's and never
//! that link's, a copy is `Effect::CopyText`'s non-secret text. 2026-11-25 A2-6 review: before,
//! the pairing link's text would have gone in the model and its field writes (no A2 screen draws
//! it: no network, `walletconnect: None`).
//!
//! A full UI queue (`crate::io_request::IoBroker::post_ui`) that cannot make room drops every
//! waiting frame; the poster then sends [`UiHost::resync`]: a fresh model (whose render answer
//! hands back the edit texts), the one-shot timers still running, and a failed answer for every
//! copy Java has not answered (its frame may be lost; a late answer is dropped); 2026-11-25 A2-7
//! review: first the secret windows' `s_keep` (`crate::secret_host::SecretHost::resync`), so a
//! secret window whose `s_close` was dropped closes. Platform-neutral:
//! the gate's Windows build tests it.
//!
//! 2026-11-25 A2-8 (spec/15 §5.4, §18 42 N17): the workers' events and the locks.
//!
//! - The key worker's (and the RPC worker's) results wait in the wallet's event queue; its
//!   doorbell (`crate::shell`) posts the frame `{"t":"events"}`, Java answers with the input
//!   [`EVENTS_INPUT`], and the shell hands each event to the wallet (`Wallet::worker_event`), each
//!   an entry with its drain, as Windows does on `WM_YW_EVENTS`. The main timer's tick drains
//!   them first too (Windows: first thing in the main timer).
//! - The lock is the shell's composition of the wallet's halves, `lock_steps` then
//!   `lock_after_wait` (Windows `App::lock`; never `Suspend`, so no wait between them).
//! - `life screen_off` (`ACTION_SCREEN_OFF`) locks at once (`LockReason::ScreenOff`), whatever
//!   the mode, as Windows locks on a session lock.
//! - `life back` starts the time away (`crate::away::Away`) and asks Java for the one-shot wake
//!   `{"t":"wake","ms":N}`, answered with [`WAKE_INPUT`] when it fires; a due wake locks
//!   (`LockReason::Background`), an early one asks again.
//! - `life front` checks the time away first and locks when it is due, and only then hands the
//!   event to the wallet; the frames end with a fresh model and `{"t":"shown","n":N}` (`N`: the
//!   `front` events handled). Java keeps the screen hidden from `back` until the `shown` of its own
//!   `front`, so nothing the app showed before it left is drawn before the check (spec/15 §5.4
//!   "그리기 전에 먼저 경과를 검사").
//!
//! 2026-11-27 A3-3 (spec/15 §9.2): the credential edits (`crate::cred`). A tap on one (the engine
//! resolves `{"t":"cred",…}` to `InputOutcome::Cred`) opens its secure window with the app
//! keyboard, unless a secret window of the wallet is asked or open; the window's inputs, keys and
//! fills are routed to the credential host by their serial (its own range) or window id, and the
//! rest to the secret host as before. A press hands the wallet the host as its `CredSource`
//! (`Wallet::on_input_with`). Every model this host sends is followed by the dot counts of the
//! drawn credential edits (`{"t":"cred_dots",…}`, a frame of that model) and wipes the buffers of
//! fields it no longer draws, and every buffer when its control list is not the last model's
//! (2026-11-27 A3-3 review, as Windows re-creates every masked edit then; this is also how the
//! wallet's own locks, which never reach [`UiHost::lock`], wipe them); `Effect::ClearCred`, the
//! lock and `life back` wipe them too (before
//! A3-3 `ClearCred` did nothing here: the boxes held no text). A secret window's open closes the
//! credential window first. The resync keeps both kinds of window (one `s_keep`).
//!
//! 2026-11-27 A3-3b (spec/15 §3.2): the local time. Java's offset table (`crate::tz`, the shell
//! input `{"t":"tz",…}` at the start, on every `onStart` of the main Activity and on a change of
//! the time zone) is kept in [`AndroidFacts`], which answers `local_wall_ms` from it (UTC with its
//! suffix when there is none, the input was refused, or the instant is outside it). A table that
//! differs from the one held draws the screen again; the same table draws nothing (no stale press).
//! Before A3-3b every screen showed UTC.
//!
//! 2026-11-28 A3-8 (spec/15 §8, §3.2): the approval window (`crate::approval_host`). Its effects go
//! to the host (before, an open was answered `Failed(E-APP-009)` here and the rest did nothing),
//! its facts (`crate::approval_wire`, `a_…`, tried first) to [`UiHost::approval_fact`], which
//! reads the handling uptime under the host lock and sends what the input map built, each an entry
//! with its drain; every entry ends with the host's draw (`take_frames`); the main tick fails an
//! open whose window did not get ready in 10 s; the resync adds `a_keep`. The open waits while a
//! secret or credential window is open or asked, or the app is in the background.
//!
//! 2026-12-05 A4-7 (spec/15 §7.5): the in-app browser's document host (`crate::doc_host`), over
//! the wallet's dispatcher. A page input (`crate::doc_host::PAGE_TAG`) goes to it with the
//! wallet's localhost toggle; the texts it made for the pages are taken after every entry
//! ([`UiHost::take_page_out`], which first pumps the dispatcher's answers its doorbell announced);
//! the main tick ends the page requests whose deadline passed. A page input is never the user's
//! input (D28: the idle clock runs on). The approval windows a page's request opens wait under the
//! same rule as every other (above: a secret window, the background — the started count includes
//! `:browser`'s, spec/15 §5.4).
//!
//! 2026-12-05 A4-8 (spec/15 §7.1–§7.4): the frame `{"t":"b_config",…}` ([`browser_config_frame`],
//! [`UiHost::take_browser_config`], posted by `crate::shell` after an entry's frames) after the
//! first entry, after a resync and after every entry that changed the localhost toggle or the
//! language: Java keeps it, draws the main screen's browser button from its texts
//! and sends it to `:browser` as `CONFIG` (before, `WalletService` sent fixed defaults: toggle off,
//! no text).
//!
//! 2026-12-17 (spec/15 §7.1, §18 144): `b_config` also carries the address bar's suggestions (the
//! visited sites and the bookmarks, none while locked), and `:browser`'s inputs `b_visit` (a
//! committed page's origin) and `b_forget` (a suggestion's `✕`) reach the wallet as
//! `Cmd::Browser`, after the idle part of the tick, like `b_mark`.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use yw_core::lang::Lang;
use yw_core::secret::Zeroizing;
use yw_engine::browser::router::CoreLink;
use yw_engine::cmd::{BrowserStep, Cmd, CopyMark, TickPart, WcNote};
use yw_engine::effect::{Effect, Folder, RevealTarget, TimerId, WcAsk};
use yw_engine::form::CredField;
use yw_engine::logging::{self, Field};
use yw_engine::protection::Surface;
use yw_engine::screen::facts::{DeviceProtection, PipeStatus, PlatformFlags, ScreenFacts, Wording};
use yw_engine::screen::model::Act;
use yw_engine::secret::SecretEffect;
use yw_engine::wallet::Wallet;
use yw_engine::wallet::lock::LockReason;
use yw_engine::wallet::secret_session::SecretAction;
use yw_engine::wire::{self, Input, InputOutcome, Life, WireError};
use yw_json::{Number, Object, Value};

use crate::approval_host::{ApprovalHost, Step};
use crate::away::Away;
use crate::cred::CredHost;
use crate::doc_host::{DocHost, PageReply};
use crate::io_request::{IoBroker, IoError, UiKind};
use crate::pairing::{PairInput, PairingHost};
use crate::qr_scan::ScanHost;
use crate::secret_host::{Reply, SecretHost, Shape};
use crate::secret_wire::SecretInput;
use crate::tz::TzTable;

use crate::{approval_wire, device, pairing, qr_scan, secret_keys, secret_wire, tz};

/// What the Android build offers (spec/15 §11.3, §9.3–§9.4, §8.5): no secret copy, no word paste,
/// no `rpc.json`, no Chrome extension, no folders; and
/// (2026-11-28 A3-5b, spec/15 §18 49) the Android words (`yw_engine::wording`); since the A3-5b
/// review (the same day) also no loopback AI endpoint presets (D8) and no keyboard shortcut list.
pub const ANDROID_FLAGS: PlatformFlags = PlatformFlags {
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

/// The most rounds of the approval window's draw at the end of one entry (an `AiPaint`, then the
/// layout, then what its new map's `CaptureLost` led to; 2026-11-28 A3-8).
const DRAW_ROUNDS: usize = 4;

/// The most copies waiting for their answer (older ones are forgotten: their answer is dropped).
const COPIES_MAX: usize = 16;

/// Java's answer to the frame `{"t":"events"}`: drain the workers' events (2026-11-25 A2-8).
pub const EVENTS_INPUT: &[u8] = br#"{"t":"events"}"#;

/// Java's answer to the frame `{"t":"wake","ms":N}` when it fires (2026-11-25 A2-8).
pub const WAKE_INPUT: &[u8] = br#"{"t":"wake"}"#;

/// The main screen's browser button (2026-12-07 A4-11, spec/15 §7.1, §7.4): open the in-app
/// browser, behind its first-run notice (`Cmd::Browser(BrowserStep::Open)`). Matched byte for byte.
pub const BROWSER_OPEN_INPUT: &[u8] = br#"{"t":"b_open"}"#;

/// The head of `:browser`'s bookmark input `{"t":"b_mark","url":"…"}` (2026-12-07 A4-11,
/// [`decode_bookmark`]).
const BOOKMARK_HEAD: &[u8] = br#"{"t":"b_mark","#;

/// The largest bookmark input: a URL of `yw_engine::browser::bookmark::URL_MAX` bytes, each
/// escaped at most 6 bytes (`\u00XX`), and the members.
const BOOKMARK_INPUT_MAX: usize = 6 * yw_engine::browser::bookmark::URL_MAX + 64;

/// The head of `:browser`'s visit input `{"t":"b_visit","origin":"…"}` (2026-12-17, spec/15
/// §7.1, §18 144; [`decode_origin_input`]): a committed top-level page's origin.
const VISIT_HEAD: &[u8] = br#"{"t":"b_visit","#;

/// The head of `:browser`'s forget input `{"t":"b_forget","origin":"…"}` (2026-12-17): the
/// address bar's `✕` on a suggested site.
const FORGET_HEAD: &[u8] = br#"{"t":"b_forget","#;

/// The largest visit or forget input: an origin of `MAX_ORIGIN_BYTES`, each byte escaped at most
/// 6 bytes, and the members.
const ORIGIN_INPUT_MAX: usize = 6 * yw_core::policy::MAX_ORIGIN_BYTES + 64;

/// Java's answers to the log export's frame `{"t":"log_export",…}` (2026-12-11 A7-4, spec/15
/// §5.1), matched byte for byte: the person picked a place (Java keeps it and waits for
/// `log_write` or `log_drop`), the write ended, or the picker ended with no place (or could not
/// open: the main screen was not in front).
pub const LOG_PICKED_INPUT: &[u8] = br#"{"t":"log_saved","r":"picked"}"#;
/// The export was written.
pub const LOG_SAVED_INPUT: &[u8] = br#"{"t":"log_saved","r":"ok"}"#;
/// The export could not be written, or the picker not opened.
pub const LOG_FAILED_INPUT: &[u8] = br#"{"t":"log_saved","r":"fail"}"#;
/// The picker was closed with no place.
pub const LOG_CANCELLED_INPUT: &[u8] = br#"{"t":"log_saved","r":"cancel"}"#;

/// The least background time while the log export's picker is open (2026-12-11 A7-4,
/// `UiHost::background_ms`): one minute, the default.
pub const LOG_PICK_MS: u64 = 60_000;

/// How long after the export was asked [`LOG_PICK_MS`] holds (2026-12-11 A7-4): a picker whose
/// answer never comes stops widening the background time after this.
pub const LOG_PICK_WINDOW_MS: u64 = 5 * 60_000;

/// Where a log export stands on the shell's side (2026-12-11 A7-4, [`UiHost`]'s `log_export`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LogExportState {
    /// None asked.
    Idle,
    /// The picker was asked for at `at` (the shell's clock); its answer is awaited.
    Asked {
        /// When it was asked.
        at: u64,
    },
    /// The write was let go; its end is awaited.
    Writing,
}

/// The doorbell frame of the workers' events (2026-11-25 A2-8).
pub const EVENTS_FRAME: &[u8] = br#"{"t":"events"}"#;

/// How often the main timer's tick writes the log's buffered `info` lines (Windows: the main
/// timer's `LOG_FLUSH_MS`; `warn` and above are written at once). 2026-11-25 A2-8: before, no
/// Android code flushed, so `info` lines stayed in the buffer until a `warn` line came.
pub const LOG_FLUSH_MS: u64 = 2_000;

/// The shell facts the screens ask while they are built: answered from values held here, never
/// by calling Java (spec/15 §3.2, §11.3).
#[derive(Clone, Debug, Default)]
pub struct AndroidFacts {
    /// Java's offset table (2026-11-27 A3-3b, `crate::tz`), `None` until one was taken.
    tz: Option<TzTable>,
}

impl AndroidFacts {
    /// No facts yet: UTC.
    pub const NEW: Self = Self { tz: None };
}

impl ScreenFacts for AndroidFacts {
    /// From Java's offset table (2026-11-27 A3-3b, `crate::tz`); `None` (UTC with its suffix) with
    /// no table or outside it. Before A3-3b always `None`.
    fn local_wall_ms(&self, unix_ms: u64) -> Option<u64> {
        self.tz.as_ref()?.local_wall_ms(unix_ms)
    }

    /// The data folder is the app's own (`no_backup/v3`); no screen of A2 shows it.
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
        PipeStatus {
            server: false,
            error: None,
        }
    }

    /// S10 shows the APK version name and code.
    fn main_version_text(&self, lang: Lang) -> String {
        // 2026-12-16: reuse the APK build inputs, with the existing About line as fallback.
        let gradle = include_str!("../../../android/app/build.gradle");
        let value = |key: &str| {
            gradle
                .lines()
                .find_map(|line| line.trim().strip_prefix(key))
        };
        match (value("versionName = "), value("versionCode = ")) {
            (Some(name), Some(code)) => format!("v{} ({code})", name.trim_matches('\'')),
            _ => self.version_text(lang),
        }
    }

    /// The version and the commit the library was built from (2026-12-11 A7-4, spec/15 §1 17,
    /// [`build_commit`]); before, the version only.
    fn version_text(&self, lang: Lang) -> String {
        yw_engine::screen::build_version_line(lang, env!("CARGO_PKG_VERSION"), build_commit())
    }

    fn flags(&self) -> PlatformFlags {
        ANDROID_FLAGS
    }

    /// The facts Java sent last (2026-12-11 A7-4, spec/15 §1.1; `crate::device::current`), for
    /// Settings → 보안 `기기 보호`: information only.
    fn protection(&self) -> Option<DeviceProtection> {
        Some(crate::device::current().map_or(DeviceProtection::Unknown, DeviceProtection::Known))
    }
}

/// The commit this library was built from (2026-12-11 A7-4, spec/15 §1 17): `YW_BUILD_COMMIT`,
/// which `scripts/build-android.ps1` sets to `git rev-parse HEAD` for a clean checkout only (a
/// tree with changes is no commit). `None` without it, or when it is no commit
/// (`logging::is_commit`).
#[must_use]
pub fn build_commit() -> Option<&'static str> {
    option_env!("YW_BUILD_COMMIT").filter(|commit| logging::is_commit(commit))
}

/// What the shell gives the wallet after a batch (the deferred schedule): an answer `Cmd`, or a
/// secret window's end or request (`Wallet::on_secret_action`, in-process: a submission holds
/// secrets, so it is never a `Cmd`; 2026-11-25 A2-7).
enum Answer {
    Cmd(Cmd),
    Secret(u64, SecretAction),
}

/// The wallet and what the shell keeps for it (module doc).
pub struct UiHost {
    wallet: Wallet,
    /// The secret windows (2026-11-25 A2-7).
    secret: SecretHost,
    /// The credential windows and buffers (2026-11-27 A3-3).
    cred: CredHost,
    /// The `WalletConnect` pairing inputs' hand-over (2026-12-11 A7-3, `crate::pairing`).
    pairing: PairingHost,
    /// The camera QR scanner (2026-12-11 A7-3, `crate::qr_scan`).
    scan: ScanHost,
    /// The approval window (2026-11-28 A3-8).
    approval: ApprovalHost,
    /// The handling uptime of an approval fact (2026-11-28 A3-8, spec/15 §8.6 (i)):
    /// `crate::clock::uptime_ms` (`None`), a test's clock in tests.
    uptime: Option<std::sync::Arc<dyn Fn() -> u64 + Send + Sync>>,
    facts: AndroidFacts,
    /// The marks of the copies Java has not answered yet, by frame id.
    copies: BTreeMap<u64, CopyMark>,
    /// The last copy frame id (ids count up from 1 and are never reused).
    last_copy: u64,
    /// The frames made since they were last taken ([`Self::take_frames`]).
    frames: Vec<Vec<u8>>,
    /// An answer was given since the screen was last drawn (see [`Self::drain`]).
    answered: bool,
    /// The one-shot timers Java runs (started, not yet stopped or fired), with their period:
    /// [`Self::resync`] sends them again.
    timers: Vec<(TimerId, u64)>,
    /// The time away for the background lock (2026-11-25 A2-8).
    away: Away,
    /// A test's background time before the lock (2026-11-25 A2-8; [`crate::away::BACKGROUND_LOCK_MS`]).
    /// 2026-12-11 A7-4 (spec/15 §5.4): `None` in the app, which reads the wallet's setting
    /// (`Wallet::background_lock_ms`, the sealed meta's 0–10 minutes) at each use; before, always
    /// the default minute.
    background_ms: Option<u64>,
    /// A log export the wallet asked for (2026-12-11 A7-4, spec/15 §5.1): the person's pick is
    /// awaited (`Asked`) or the write was let go (`Writing`); an answer in no such state is
    /// dropped.
    log_export: LogExportState,
    /// When the log's buffered lines were last written (2026-11-25 A2-8, [`LOG_FLUSH_MS`]).
    last_flush_ms: u64,
    /// The broker whose paste ids the secret windows' paste uses (2026-12-04 A5-6,
    /// `crate::clip`); `None` (tests that set none): every paste fails (E-SEC-002).
    clip: Option<&'static IoBroker>,
    /// The in-app browser's document host (2026-12-05 A4-7); `None` before the shell attached it.
    doc: Option<DocHost<CoreLink>>,
    /// The localhost toggle and language of the last `b_config` frame (2026-12-05 A4-8,
    /// [`browser_config_frame`]); `None`: none sent since the start or the last resync.
    browser_sent: Option<BrowserConfig>,
    /// Whether the last `card_wait` frame said a one-tap card job waits (2026-12-09 android-a6
    /// phase review, [`card_wait_frame`]); Java starts as `false`.
    card_wait_sent: bool,
}

impl core::fmt::Debug for UiHost {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("UiHost")
            .field("copies", &self.copies.len())
            .field("frames", &self.frames.len())
            .finish_non_exhaustive()
    }
}

impl UiHost {
    /// A host for `wallet`.
    #[must_use]
    pub const fn new(wallet: Wallet) -> Self {
        Self {
            wallet,
            secret: SecretHost::new(),
            cred: CredHost::new(),
            pairing: PairingHost::new(),
            scan: ScanHost::new(),
            approval: ApprovalHost::new(),
            uptime: None,
            facts: AndroidFacts::NEW,
            copies: BTreeMap::new(),
            last_copy: 0,
            frames: Vec::new(),
            answered: false,
            timers: Vec::new(),
            away: Away::NEW,
            background_ms: None,
            log_export: LogExportState::Idle,
            last_flush_ms: 0,
            clip: None,
            doc: None,
            browser_sent: None,
            card_wait_sent: false,
        }
    }

    /// Attaches the in-app browser's document host (2026-12-05 A4-7, `crate::shell`).
    pub fn attach_doc(&mut self, doc: DocHost<CoreLink>) {
        self.doc = Some(doc);
    }

    /// The document host (tests).
    #[must_use]
    pub const fn doc(&self) -> Option<&DocHost<CoreLink>> {
        self.doc.as_ref()
    }

    /// One page input (2026-12-05 A4-7, `crate::doc_host::decode`), with the localhost toggle now.
    /// `false` when it is no page input or no document host is attached (dropped).
    ///
    /// 2026-12-05 A4-7 review (spec/15 §5.4, §18 105 (2), (6)): the idle part of the main timer
    /// runs first, so a page's request after the idle time finds the wallet locked even when no
    /// tick came (while only `:browser` was in front no Activity of this process ticked); and the
    /// workers' events are drained after, so a navigation's page cancel reaches the wallet in this
    /// same entry (`Wallet::cancel_site`), before any approval fact queued behind it. The frames
    /// both made wait for [`UiHost::take_frames`]. Before, the page input only reached the
    /// dispatcher, and the cancel waited for the events input's round trip through Java.
    ///
    /// 2026-12-07 (android-a4 phase review, spec/15 §18 110): the requests a document's end
    /// cancels arrive as one `DappEvent::Closed` (`Wallet::cancel_closed`: the shown window closes
    /// last, no window of the ending document opens), and the settings' compatibility modes go to
    /// the host first, so a request's badge is never a mode the user did not choose.
    pub fn on_page_input(&mut self, bytes: &[u8]) -> bool {
        if self.doc.is_none() || crate::doc_host::decode(bytes).is_none() {
            return false;
        }
        let now_ms = self.wallet.clock.now_ms();
        self.wallet.on_cmd(Cmd::Tick {
            now_ms,
            part: TickPart::Idle,
        });
        self.drain();
        let allow_localhost = self.wallet.settings.allow_localhost_dapps;
        let modes = self.wallet.settings.browser.modes;
        let taken = self.doc.as_mut().is_some_and(|doc| {
            doc.set_compat_modes(modes);
            doc.input(bytes, allow_localhost)
        });
        self.events();
        taken
    }

    /// The texts for `:browser`'s pages made since they were last taken, after the dispatcher's
    /// waiting answers were pumped (2026-12-05 A4-7).
    pub fn take_page_out(&mut self) -> Vec<PageReply> {
        self.doc.as_mut().map_or_else(Vec::new, |doc| {
            doc.pump();
            doc.take_out()
        })
    }

    /// The same host with the broker of the paste ids (2026-12-04 A5-6; `crate::shell`'s).
    #[must_use]
    pub const fn with_clip(mut self, broker: &'static IoBroker) -> Self {
        self.clip = Some(broker);
        self
    }

    /// The same host with another background time (tests; spec/15 §5.4 allows 0–10 minutes).
    #[must_use]
    pub const fn with_background_ms(mut self, ms: u64) -> Self {
        self.background_ms = Some(ms);
        self
    }

    /// The background time before the lock now: a test's, else the wallet's setting (2026-12-11
    /// A7-4; [`crate::away::BACKGROUND_LOCK_MS`] while the wallet is locked, 0 while it may hold
    /// secrets with no meta, since the A7-4 review).
    ///
    /// While the system's document picker of a log export the person asked for in the last
    /// [`LOG_PICK_WINDOW_MS`] is open, at least [`LOG_PICK_MS`]: the picker is another app's
    /// Activity, so the app counts as in the background, and with `바로` the wallet would lock
    /// before the pick came back and the export could never be written (spec/15 §5.1, §5.4).
    /// 2026-12-11 A7-4 review: only while the wallet still waits for that export
    /// (`Wallet::log_export_waiting`: unlocked, not answered), and a lock ends the shell's state
    /// ([`Self::lock`]); before, the shell's `Asked` alone held the minute for 5 minutes, also
    /// after a lock and a new unlock, or when Java's answer never came.
    fn background_ms(&self) -> u64 {
        let set = self
            .background_ms
            .unwrap_or_else(|| self.wallet.background_lock_ms());
        match self.log_export {
            LogExportState::Asked { at }
                if self.wallet.clock.now_ms().saturating_sub(at) < LOG_PICK_WINDOW_MS
                    && self.wallet.log_export_waiting() =>
            {
                set.max(LOG_PICK_MS)
            }
            _ => set,
        }
    }

    /// The same host with another handling uptime (tests; 2026-11-28 A3-8).
    #[must_use]
    pub fn with_uptime(mut self, uptime: std::sync::Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.uptime = Some(uptime);
        self
    }

    /// The handling uptime now (`crate::clock::uptime_ms`, or the test's clock).
    fn uptime(&self) -> u64 {
        self.uptime
            .as_ref()
            .map_or_else(crate::clock::uptime_ms, |uptime| uptime())
    }

    /// The wallet.
    #[must_use]
    pub const fn wallet(&self) -> &Wallet {
        &self.wallet
    }

    /// The wallet, to change.
    pub const fn wallet_mut(&mut self) -> &mut Wallet {
        &mut self.wallet
    }

    /// The first frames: the current screen, then whatever the wallet queued before.
    pub fn start(&mut self) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        self.draw_into(&mut frames);
        self.frames.extend(frames);
        self.drain();
        self.take_frames()
    }

    /// Draws the screen into `frames` (`Wallet::draw`), then the credential edits' dot counts
    /// and the wipe of the buffers it no longer draws or of every buffer after a changed control
    /// list (2026-11-27 A3-3 and its review, `crate::cred`).
    fn draw_into(&mut self, frames: &mut Vec<Vec<u8>>) {
        frames.push(self.wallet.draw(&self.facts));
        if let Some(drawn) = self.wallet.drawn() {
            self.cred.after_draw(drawn, frames);
        }
    }

    /// The frames made since they were last taken, in order. 2026-11-28 A3-8: first the approval
    /// window's end of the entry ([`Self::flush_approval`]), so every entry ends with it.
    pub fn take_frames(&mut self) -> Vec<Vec<u8>> {
        self.flush_approval();
        self.card_wait_sync();
        // 2026-12-04 A5-6: no paste id waits in the broker that no open secret window waits for
        // (the window closed, the wallet locked, another input or the time ended it): its late
        // answer is dropped and wiped.
        if let Some(broker) = self.clip
            && self.secret.paste_waiting().is_none()
        {
            broker.forget_clip();
        }
        core::mem::take(&mut self.frames)
    }

    /// The in-app browser's settings and texts after an entry (2026-12-05 A4-8, spec/15 §7.4
    /// `CONFIG`): a `b_config` frame when the localhost toggle or the language differs from the
    /// last one taken (the first call always gives one, and so does the first after a resync).
    /// `crate::shell` posts it after each entry's frames; Java keeps it and hands it to
    /// `:browser` (`WalletService`), which makes no `WebView` before it has one.
    ///
    /// 2026-12-17 (spec/15 §7.1, §18 144): also when the address bar's suggestions
    /// (`Wallet::browser_suggestions`: the visited sites and the bookmarks, none while locked)
    /// changed, compared by [`suggestions_digest`] so an entry allocates nothing while they stay.
    pub fn take_browser_config(&mut self) -> Option<Vec<u8>> {
        let (history, marks) = self.wallet.browser_suggestions();
        let now = BrowserConfig {
            localhost: self.wallet.settings.allow_localhost_dapps,
            lang: self.wallet.settings.language,
            prefs: self.wallet.settings.browser,
            wipes: self.wallet.browser_wipes(),
            notice: self.wallet.browser_notice_acked(),
            sites: suggestions_digest(&history, &marks),
        };
        if self.browser_sent == Some(now) {
            return None;
        }
        self.browser_sent = Some(now);
        Some(browser_config_frame(&now, &history, &marks))
    }

    /// A `card_wait` frame when whether a one-tap card job waits for the card
    /// (`Wallet::card_tap_waiting`) differs from the last frame's (2026-12-09 android-a6 phase
    /// review, spec/15 §10 'A6 단계 검토의 몫'): Java puts the main screen in front of an in-app
    /// browser tab while it waits, so NFC reader mode, the USB permission window, the hold notice
    /// and `YubiKey 기다림 취소` have a wallet Activity in front (`CardFront`), and returns to the
    /// tab when the wait ends.
    fn card_wait_sync(&mut self) {
        let on = self.wallet.card_tap_waiting().is_some();
        if on != self.card_wait_sent {
            self.card_wait_sent = on;
            self.frames.push(card_wait_frame(on));
        }
    }

    /// The last `b_config` frame taken was not queued (a full UI queue): the next
    /// [`Self::take_browser_config`] gives one again.
    pub const fn forget_browser_config(&mut self) {
        self.browser_sent = None;
    }

    /// The approval window at the end of an entry (2026-11-28 A3-8, `crate::approval_host`): a
    /// window whose flow ended goes, a waiting open is asked of Java when no secret or credential
    /// window is open or asked and the app is in front (spec/15 §8.4, §5.4), and what changed is
    /// drawn (an AI body's `AiPaint` first, then the layout; a few rounds at most).
    fn flush_approval(&mut self) {
        let mut frames = Vec::new();
        let stale = self.approval.sync(&self.wallet, &mut frames);
        self.frames.extend(frames);
        for cmd in stale {
            self.answered = true;
            self.wallet.on_cmd(cmd);
            self.drain();
        }
        let mut frames = Vec::new();
        let blocked = self.secret.asked_serial().is_some()
            || self.secret.open_window().is_some()
            || !self.cred.kept().is_empty()
            || self.scan.busy()
            || self.away.is_away();
        let now_ms = self.wallet.clock.now_ms();
        self.approval.release(blocked, now_ms, &mut frames);
        self.frames.extend(frames);
        for _ in 0..DRAW_ROUNDS {
            if !self.approval.needs_draw() {
                break;
            }
            self.approval_fact(Step::Draw);
        }
    }

    /// One approval step (2026-11-28 A3-8): the host's answers and the inputs its map built go to
    /// the wallet in order, each an entry with its drain; after each, and at the end, the host notes
    /// whether the drawn bar is armed. spec/15 §8.6 (i): the handling uptime is read here, under the
    /// host lock (every `UiHost` method runs under `shell::HOST`), in the same critical section
    /// that sends what the map built with it. 2026-11-28 A3-8 review: the arm is noted with a
    /// second uptime, read after the step's frames were queued (`drawn_up`), so `armed_since` is
    /// never before the armed bar left Rust; before, the handling uptime was used, read before.
    fn approval_fact(&mut self, step: Step) {
        let now_up = self.uptime();
        let mut frames = Vec::new();
        let cmds = self.approval.fact(&self.wallet, step, now_up, &mut frames);
        self.frames.extend(frames);
        let drawn_up = self.uptime();
        for cmd in cmds {
            if matches!(cmd, Cmd::ApprovalOpened { .. }) {
                self.answered = true;
            }
            self.wallet.on_cmd(cmd);
            self.drain();
            self.approval.observe(&self.wallet, drawn_up);
        }
        self.approval.observe(&self.wallet, drawn_up);
    }

    /// The approval host (tests).
    #[must_use]
    pub const fn approval(&self) -> &ApprovalHost {
        &self.approval
    }

    /// The approval host, to change (tests: 2026-11-28 A3-8 review).
    #[cfg(test)]
    pub(crate) const fn approval_mut(&mut self) -> &mut ApprovalHost {
        &mut self.approval
    }

    /// One input from `call` (yw-engine `wire::decode_input`): handed to the wallet, then the
    /// effects it queued turned into frames, each call of the wallet an entry followed by its
    /// drain. A copy answer is resolved here; a tick sends the main timer's parts one by one
    /// (`wire::TICK_PARTS`, one clock reading), as the Windows timer does.
    ///
    /// # Errors
    ///
    /// [`WireError`] when the bytes are no input; nothing changes then.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per kind of input: the shell's, the windows', the engine's"
    )]
    pub fn on_wire_input(
        &mut self,
        bytes: &[u8],
    ) -> Result<(InputOutcome, Vec<Vec<u8>>), WireError> {
        // 2026-11-25 A2-8: the shell's own inputs, matched byte for byte: the workers' doorbell
        // and the background wake.
        if bytes == EVENTS_INPUT {
            self.events();
            return Ok((InputOutcome::Done, self.take_frames()));
        }
        if bytes == WAKE_INPUT {
            self.wake();
            return Ok((InputOutcome::Done, self.take_frames()));
        }
        // 2026-12-11 A7-4 (spec/15 §5.1): the log export's answers.
        if let Some(answer) = [
            LOG_PICKED_INPUT,
            LOG_SAVED_INPUT,
            LOG_FAILED_INPUT,
            LOG_CANCELLED_INPUT,
        ]
        .iter()
        .position(|input| bytes == *input)
        {
            self.log_export_answer(answer);
            return Ok((InputOutcome::Done, self.take_frames()));
        }
        // 2026-12-07 A4-11 (spec/15 §7.1, §7.4): the main screen's browser button (the user's
        // input) and a bookmark `:browser` sent (not the user's input in the wallet's window).
        if bytes == BROWSER_OPEN_INPUT {
            self.user_input();
            self.wallet.on_cmd(Cmd::Browser(BrowserStep::Open));
            self.drain();
            return Ok((InputOutcome::Done, self.take_frames()));
        }
        if bytes.starts_with(BOOKMARK_HEAD) {
            let url = decode_bookmark(bytes).ok_or(WireError::Shape)?;
            // 2026-12-07 A4-11 review: the idle lock first, as for a page's request
            // (`on_page_input`): a bookmark that comes after the idle time finds the wallet
            // locked and is not kept. Before, it was kept until the next tick locked.
            let now_ms = self.wallet.clock.now_ms();
            self.wallet.on_cmd(Cmd::Tick {
                now_ms,
                part: TickPart::Idle,
            });
            self.drain();
            self.wallet.on_cmd(Cmd::Browser(BrowserStep::Bookmark(url)));
            self.drain();
            return Ok((InputOutcome::Done, self.take_frames()));
        }
        // 2026-12-17 (spec/15 §7.1, §18 144): a committed page's origin and a suggestion's `✕`
        // from `:browser`, as the bookmark: the idle lock first (a visit after the idle time
        // finds the wallet locked and is not recorded), never the user's input in the wallet.
        if bytes.starts_with(VISIT_HEAD) || bytes.starts_with(FORGET_HEAD) {
            let visit = bytes.starts_with(VISIT_HEAD);
            let origin = decode_origin_input(bytes, if visit { "b_visit" } else { "b_forget" })
                .ok_or(WireError::Shape)?;
            let now_ms = self.wallet.clock.now_ms();
            self.wallet.on_cmd(Cmd::Tick {
                now_ms,
                part: TickPart::Idle,
            });
            self.drain();
            self.wallet.on_cmd(Cmd::Browser(if visit {
                BrowserStep::Visit(origin)
            } else {
                BrowserStep::Forget(origin)
            }));
            self.drain();
            return Ok((InputOutcome::Done, self.take_frames()));
        }
        // 2026-11-28 A3-8: an approval window's fact (`a_…`, which no other input begins with).
        if approval_wire::is_approval_fact(bytes) {
            let fact = approval_wire::decode(bytes).ok_or(WireError::Shape)?;
            // A touch, a key or Back is the user's input (the idle clock), as on the secret
            // windows; a ready, size, widths, focus, tick, scroll or end is not.
            if fact.is_user_input() {
                self.user_input();
            }
            self.approval_fact(Step::Fact(fact));
            return Ok((InputOutcome::Done, self.take_frames()));
        }
        // 2026-12-11 A7-3 (spec/15 §12.2): the `WalletConnect` pairing inputs (`wc_…`): an offer
        // of a link Java holds (another app's, the in-app browser's), a hand-over's answer (taken
        // from the broker, never from the input) and the link switch's state. None is the user's
        // input in the wallet's window (the paste's press already was).
        if pairing::is_pairing_input(bytes) {
            let input = pairing::decode(bytes).ok_or(WireError::Shape)?;
            self.pairing_input(input);
            return Ok((InputOutcome::Done, self.take_frames()));
        }
        // 2026-12-11 A7-3 (spec/15 §12.2 ④): the camera scanner's window (`q_…`): its ready, a
        // frame's answer (taken from the broker and decoded here) and its end.
        if qr_scan::is_scan_input(bytes) {
            let input = qr_scan::decode(bytes).ok_or(WireError::Shape)?;
            let now_ms = self.wallet.clock.now_ms();
            let mut frames = Vec::new();
            let note = self.scan.input(input, self.clip, now_ms, &mut frames);
            self.frames.extend(frames);
            if let Some(note) = note {
                self.wallet.on_cmd(Cmd::Wc(note));
                self.drain();
            }
            return Ok((InputOutcome::Done, self.take_frames()));
        }
        // 2026-11-27 A3-3b: Java's offset table (`crate::tz`); not the user's input.
        if tz::is_tz_input(bytes) {
            self.time_zone(bytes);
            return Ok((InputOutcome::Done, self.take_frames()));
        }
        // 2026-11-25 A2-7: a secret window's input (`s_…`, which no engine input begins with).
        if secret_wire::is_secret_input(bytes) {
            let input = secret_wire::decode(bytes).ok_or(WireError::Shape)?;
            // 2026-11-25 A2-8: the user's own input restarts the idle clock (`Cmd::Input`, as
            // Windows' `note_input` for every key or button of an app window); a window's ready or
            // gone is no input.
            if secret_wire::is_user_input(&input) {
                self.user_input();
            }
            let now_ms = self.wallet.clock.now_ms();
            let wall_ms = self.wallet.clock.now_unix_ms();
            let mut frames = Vec::new();
            // 2026-11-27 A3-3: a credential window's (its serial's range, or its window id).
            if self.is_cred_input(&input) {
                let changed = self.cred.take_input(
                    input,
                    |facts| device::bands_with(facts, Surface::Secret, wall_ms),
                    &mut frames,
                );
                self.frames.extend(frames);
                if changed {
                    self.cred_dots();
                }
                self.typed_link();
                return Ok((InputOutcome::Done, self.take_frames()));
            }
            // 2026-12-04 A5-6 (spec/15 §9.4): a paste's answer, taken from the broker here (never
            // from the input, which carries no text).
            if let SecretInput::Clip { win, id } = input {
                let answer = self
                    .clip
                    .map_or(Err(IoError::Timeout), |broker| broker.take_clip(id));
                self.secret.on_clip(win, id, answer, now_ms, &mut frames);
                self.frames.extend(frames);
                return Ok((InputOutcome::Done, self.take_frames()));
            }
            let mut reply = Reply::default();
            self.secret.take_input(
                &mut self.wallet,
                input,
                now_ms,
                |facts| device::bands_with(facts, Surface::Secret, wall_ms),
                &mut frames,
                &mut reply,
            );
            self.frames.extend(frames);
            self.answer(reply);
            return Ok((InputOutcome::Done, self.take_frames()));
        }
        let input = wire::decode_input(bytes)?;
        match input {
            Input::Copied { id, ok } => {
                // A copy's answer, like the answers of `drain`: the mark shows at once.
                if let Some(mark) = self.copies.remove(&id) {
                    self.answered = true;
                    self.wallet.on_cmd(Cmd::CopyDone { ok, mark });
                    self.drain();
                }
                Ok((InputOutcome::Done, self.take_frames()))
            }
            Input::Tick => {
                // 2026-11-25 A2-8: the workers' events first (Windows: first thing in the main
                // timer).
                self.events();
                // 2026-12-05 A4-7: the page requests whose deadline passed.
                if let Some(doc) = self.doc.as_mut() {
                    doc.tick();
                }
                let now_ms = self.wallet.clock.now_ms();
                for part in wire::TICK_PARTS {
                    self.wallet.on_cmd(Cmd::Tick { now_ms, part });
                    self.drain();
                }
                // 2026-11-25 A2-7: the secret window's timer (its hold, time-outs, countdown) and
                // the wait of an asked one, on the same tick.
                let mut frames = Vec::new();
                let mut reply = Reply::default();
                self.secret
                    .tick(&mut self.wallet, now_ms, &mut frames, &mut reply);
                // 2026-11-27 A3-3: and a credential window's wait.
                self.cred.tick(now_ms, &mut frames);
                // 2026-12-11 A7-3: and a pairing input's hand-over and the camera scanner.
                let pairing = self.pairing.tick(self.clip, now_ms);
                let scan = self.scan.tick(self.clip, now_ms, &mut frames);
                // 2026-11-28 A3-8: and an asked approval window's (E-APP-009 after 10 s).
                let opened = self.approval.tick(now_ms, &mut frames);
                self.frames.extend(frames);
                self.answer(reply);
                for cmd in opened {
                    self.answered = true;
                    self.wallet.on_cmd(cmd);
                    self.drain();
                }
                for note in [pairing, scan].into_iter().flatten() {
                    self.wallet.on_cmd(Cmd::Wc(note));
                    self.drain();
                }
                if now_ms.saturating_sub(self.last_flush_ms) >= LOG_FLUSH_MS {
                    self.last_flush_ms = now_ms;
                    logging::flush();
                }
                Ok((InputOutcome::Done, self.take_frames()))
            }
            Input::Life(life) => Ok((self.life(life), self.take_frames())),
            other => {
                if let Input::Timer(fired) = &other {
                    self.timers.retain(|(timer, _)| timer != fired);
                }
                // 2026-11-25 A2-8: a press or a typed text is the user's input (the idle clock).
                // 2026-11-27 A3-3: and a tap on a credential edit.
                // 2026-12-11 A7-4b: and a finger on S22's hold area.
                if matches!(
                    other,
                    Input::Press { .. }
                        | Input::Edit { .. }
                        | Input::Cred { .. }
                        | Input::Hold { down: true, .. }
                ) {
                    self.user_input();
                }
                // 2026-11-27 A3-3: a press reads the credential edits its handler uses from this
                // host's buffers (`crate::cred`).
                let outcome = self.wallet.on_input_with(other, &self.facts, &self.cred);
                self.drain();
                // A tap queued nothing: its window is asked after the drain.
                if let InputOutcome::Cred { field, limit } = outcome {
                    self.open_cred(field, limit);
                }
                self.edit_sync();
                Ok((outcome, self.take_frames()))
            }
        }
    }

    /// One `secretKey(field, codeUnit)` (2026-11-25 A2-7, `crate::secret_keys`): fed to the open
    /// secret window it names; a key of no open window does nothing. The frames it made.
    pub fn on_secret_key(&mut self, field: i32, code_unit: i32) -> Vec<Vec<u8>> {
        let Some(event) = secret_keys::decode_key(field, code_unit) else {
            return Vec::new();
        };
        // 2026-11-25 A2-8: a key of the app keyboard is the user's input (the idle clock).
        self.user_input();
        let now_ms = self.wallet.clock.now_ms();
        let mut frames = Vec::new();
        // 2026-11-27 A3-3: a key of the credential window goes into its field's buffer.
        if self.cred.open_win() == Some(event.win) {
            let changed = self.cred.take_key(event, &mut frames);
            self.frames.extend(frames);
            if changed {
                self.cred_dots();
            }
            self.typed_link();
            return self.take_frames();
        }
        let mut reply = Reply::default();
        self.secret.take_key(event, now_ms, &mut frames, &mut reply);
        self.frames.extend(frames);
        self.answer(reply);
        self.take_frames()
    }

    /// The units of a `secretFill` handle (2026-11-25 A2-7, `crate::secret_host::SecretHost::fill`),
    /// wiped when dropped; `None` fills nothing.
    #[must_use]
    pub fn secret_fill(&self, handle: i64) -> Option<Zeroizing<Vec<u16>>> {
        // 2026-11-27 A3-3: the credential window's field (its window id), else a secret window's.
        let win = crate::secret_host::parse_handle(handle).map(|(win, _)| win);
        if win.is_some() && win == self.cred.open_win() {
            return self.cred.fill(handle);
        }
        self.secret.fill(handle)
    }

    /// The credential host (tests).
    #[must_use]
    pub const fn cred(&self) -> &CredHost {
        &self.cred
    }

    /// The camera scanner (tests; 2026-12-11 A7-3).
    #[must_use]
    pub const fn scan(&self) -> &ScanHost {
        &self.scan
    }

    /// Whether a secret-window input is a credential window's (2026-11-27 A3-3): a ready or an
    /// end by its serial, the rest by its window.
    fn is_cred_input(&self, input: &SecretInput) -> bool {
        match *input {
            SecretInput::Ready { serial, .. } | SecretInput::Gone { serial, .. } => {
                CredHost::owns_serial(serial)
            }
            SecretInput::Button { win, .. }
            | SecretInput::Focus { win, .. }
            | SecretInput::Back { win }
            | SecretInput::Facts { win, .. }
            | SecretInput::Obscured { win }
            | SecretInput::Present { win, .. }
            | SecretInput::Capture { win, .. } => self.cred.open_win() == Some(win),
            // 2026-12-04 A5-6: a credential window takes no paste.
            SecretInput::Clip { .. } => false,
        }
    }

    /// A tapped credential edit (2026-11-27 A3-3): its window opens unless a secret window of the
    /// wallet is asked or open (nothing opens over a typing finger; the tap does nothing then).
    fn open_cred(&mut self, field: CredField, limit: usize) {
        if self.secret.asked_serial().is_some() || self.secret.open_window().is_some() {
            logging::info("ui", "cred.open_refused", &[]);
            return;
        }
        let now_ms = self.wallet.clock.now_ms();
        let lang = self.wallet.settings.language;
        let mut frames = Vec::new();
        self.cred.ask(field, limit, lang, now_ms, &mut frames);
        self.frames.extend(frames);
    }

    /// `직접 입력` (2026-12-11 A7-3, spec/15 §12.2): the app keyboard's window for the pairing link,
    /// on the credential windows' rules (nothing opens over a secret window).
    fn open_pairing_keys(&mut self, frames: &mut Vec<Vec<u8>>) {
        if self.secret.asked_serial().is_some() || self.secret.open_window().is_some() {
            logging::info("ui", "cred.open_refused", &[]);
            return;
        }
        let now_ms = self.wallet.clock.now_ms();
        let lang = self.wallet.settings.language;
        self.cred.ask_pairing(lang, now_ms, frames);
    }

    /// The pairing link the app keyboard's `확인` handed over (2026-12-11 A7-3): checked as a
    /// link, then to the wallet, which only prefills.
    fn typed_link(&mut self) {
        let Some(units) = self.cred.take_typed() else {
            return;
        };
        let from = yw_engine::walletconnect::pairing::PairFrom::Typed;
        let note = match yw_engine::walletconnect::pairing::link_of_units(&units) {
            Ok(link) => WcNote::Prefill { from, link },
            Err(why) => WcNote::Failed { from, why },
        };
        drop(units);
        self.wallet.on_cmd(Cmd::Wc(note));
        self.drain();
    }

    /// One pairing input (2026-12-11 A7-3, `crate::pairing`).
    fn pairing_input(&mut self, input: PairInput) {
        let note = match input {
            PairInput::Offer(from) => {
                let now_ms = self.wallet.clock.now_ms();
                let mut frames = Vec::new();
                let note = self.pairing.ask(self.clip, from, now_ms, &mut frames);
                self.frames.extend(frames);
                note
            }
            PairInput::Got(id) => self.pairing.got(self.clip, id),
            PairInput::Links(on) => Some(WcNote::Links(on)),
        };
        if let Some(note) = note {
            self.wallet.on_cmd(Cmd::Wc(note));
            self.drain();
        }
    }

    /// The dot counts of the drawn credential edits (2026-11-27 A3-3), after a field's text
    /// changed.
    fn cred_dots(&mut self) {
        let Some(drawn) = self.wallet.drawn() else {
            return;
        };
        let rev = drawn.rev();
        for field in CredField::ALL {
            for slot in drawn.slots_of(Act::Cred(field)) {
                self.frames
                    .push(crate::cred::dots_frame(rev, slot, self.cred.len(field)));
            }
        }
    }

    /// The secret host (tests).
    #[must_use]
    pub const fn secret(&self) -> &SecretHost {
        &self.secret
    }

    /// One of the start's findings (2026-11-25 A2-8; Windows `App::platform_note`): the refused
    /// `settings.json` values, whether `apikeys.ks` was readable. An entry with its drain.
    pub fn start_finding(&mut self, note: yw_engine::cmd::PlatformNote) {
        self.wallet.on_cmd(Cmd::Platform(note));
        self.drain();
    }

    /// `-DeviceTest` builds only (2026-12-11 A7-2, spec/09 §2.6): `link` (the lab's mock dApp
    /// pairing) as the link edit's text, then `연결` — what typing it and pressing would do, the
    /// only way to pair on Android before A7-3's pairing input. The frames it made.
    #[cfg(yw_device_test)]
    pub fn devtest_pair(&mut self, link: Zeroizing<String>) -> Vec<Vec<u8>> {
        self.wallet.on_cmd(Cmd::Edit {
            field: yw_engine::form::EditField::WcUri,
            text: link,
        });
        self.drain();
        self.wallet.on_cmd(Cmd::Press {
            press: yw_engine::cmd::Press::Wc(yw_engine::cmd::WcPress::Pair),
            input: yw_engine::form::PressInput::default(),
        });
        self.drain();
        self.take_frames()
    }

    /// The time away (tests).
    #[must_use]
    pub const fn away(&self) -> &Away {
        &self.away
    }

    /// The user's own input (a press, a typed text, an app-keyboard key, a secret window's
    /// button): `Cmd::Input` restarts the idle clock (spec/04 §5.1; 2026-11-25 A2-8, Windows'
    /// `App::note_input`), an entry with its drain before the input itself is handled.
    fn user_input(&mut self) {
        self.wallet.on_cmd(Cmd::Input);
        self.drain();
    }

    /// The workers' events (2026-11-25 A2-8, module doc): each one to the wallet's typed entry
    /// `Wallet::worker_event` (never a `Cmd`: a key result can hold a secret), each followed by its
    /// drain, as Windows' `App::drain_events`.
    pub fn events(&mut self) {
        let Some(events) = self.wallet.events.clone() else {
            return;
        };
        for event in events.drain() {
            self.wallet.worker_event(event);
            self.drain();
        }
    }

    /// The lock (spec/04 §5.3), the shell's composition of the wallet's two halves as Windows'
    /// `App::lock` for every reason but `Suspend` (no wait between them: Android asks for none),
    /// then the drain of what they queued (2026-11-25 A2-8).
    pub fn lock(&mut self, reason: LockReason) {
        // 2026-11-27 A3-3: the credential buffers and window go first.
        let mut frames = Vec::new();
        self.cred.clear_all(&mut frames);
        self.frames.extend(frames);
        // 2026-12-11 A7-3: and a pairing input's waiting hand-over (its late answer is dropped),
        // and the camera scanner.
        self.pairing.clear(self.clip);
        self.scan.close(self.clip, &mut self.frames);
        // 2026-12-11 A7-4 review (spec/15 §5.1, §18 123 (3)): and the log export the wallet
        // forgets: a pick held or still to come is let go (Java removes the document the picker
        // made), and the background time is the setting again (before, the shell stayed `Asked`
        // and held the picker's minute after the lock, for up to 5 minutes). A write already let
        // go runs to its end, which is dropped.
        if matches!(self.log_export, LogExportState::Asked { .. }) {
            self.frames
                .push(frame(vec![("t", text("log_export_drop"))]));
        }
        self.log_export = LogExportState::Idle;
        let vault_present = self.wallet.lock_steps(reason);
        self.wallet.lock_after_wait(vault_present);
        self.drain();
    }

    /// One answer of the log export (2026-12-11 A7-4, spec/15 §5.1; `answer` indexes
    /// [`LOG_PICKED_INPUT`], [`LOG_SAVED_INPUT`], [`LOG_FAILED_INPUT`], [`LOG_CANCELLED_INPUT`]).
    /// A pick is written only while the wallet still waits for it, unlocked
    /// (`Wallet::log_export_waiting`: a lock in between lets it go, `log_drop`); the end goes to
    /// the wallet as `PlatformNote::LogExport`. An answer in no matching state is dropped.
    fn log_export_answer(&mut self, answer: usize) {
        use yw_engine::cmd::{LogExportEnd, PlatformNote};
        let end = match (self.log_export, answer) {
            (LogExportState::Asked { .. }, 0) => {
                if self.wallet.log_export_waiting() {
                    self.log_export = LogExportState::Writing;
                    self.frames
                        .push(frame(vec![("t", text("log_export_write"))]));
                    return;
                }
                // The wallet no longer waits (a lock forgot the export): nothing to tell it.
                self.log_export = LogExportState::Idle;
                self.frames
                    .push(frame(vec![("t", text("log_export_drop"))]));
                return;
            }
            (LogExportState::Writing, 1) => LogExportEnd::Saved,
            (LogExportState::Asked { .. } | LogExportState::Writing, 2) => LogExportEnd::Failed,
            (LogExportState::Asked { .. }, 3) => LogExportEnd::Cancelled,
            _ => return,
        };
        self.log_export = LogExportState::Idle;
        self.answered = true;
        self.wallet
            .on_cmd(Cmd::Platform(PlatformNote::LogExport(end)));
        self.drain();
    }

    /// A lifetime event (2026-11-25 A2-8, module doc): `screen_off` locks; `back` starts the time
    /// away and asks for the wake; `front` checks the time away first and locks when due, then the
    /// wallet takes it, then the screen is drawn and `shown` sent.
    ///
    /// 2026-12-11 A7-2 (spec/15 §12.1): `screen_off` locks before the wallet takes it (before,
    /// after): the lock's `WalletConnect` answers (4100, and the shown request's) then reach the
    /// relay worker while its connection is still up and go out within its 2 s; taken first, the
    /// wallet's "hidden" made the worker close the connection for the background, and the lock's
    /// answers were dropped (found on the `sp37` lab run). Nothing else reads the order: the
    /// hidden mirror pauses only the unlocked wallet's polling reads.
    fn life(&mut self, life: Life) -> InputOutcome {
        let now = self.wallet.clock.now_ms();
        let delay = self.background_ms();
        let due = life == Life::Front && self.away.front(now, delay);
        if due {
            logging::info("app", "background.due", &[]);
            self.lock(LockReason::Background);
        }
        if life == Life::ScreenOff {
            self.lock(LockReason::ScreenOff);
        }
        // 2026-12-11 A7-4b (spec/04 §2.20): leaving the screen ends S22's hold, whatever Java's
        // own end said (nothing when none runs).
        if life != Life::Front {
            self.wallet.on_cmd(Cmd::HoldEnd);
            self.drain();
        }
        let outcome = self.wallet.on_input(Input::Life(life), &self.facts);
        self.drain();
        match life {
            Life::ScreenOff => logging::flush(),
            Life::Back => {
                // 2026-11-27 A3-3: the credential buffers and window are wiped in the background.
                let mut frames = Vec::new();
                self.cred.clear_all(&mut frames);
                // 2026-12-11 A7-3: and the camera scanner ends.
                self.scan.close(self.clip, &mut frames);
                self.frames.extend(frames);
                let wait = self.away.back(now, delay);
                self.frames.push(wake_frame(wait));
                // Android may end a background process without notice: the lines so far.
                logging::flush();
            }
            Life::Front => {
                let mut frames = Vec::new();
                self.draw_into(&mut frames);
                self.frames.extend(frames);
                self.drain();
                self.frames.push(self.shown_frame());
            }
        }
        outcome
    }

    /// Java's offset table (2026-11-27 A3-3b, module doc): kept when it follows every rule of
    /// `crate::tz`, else no table (one `tz.refused` line with the rule's word; the old table never
    /// stays). A change draws the screen again.
    fn time_zone(&mut self, bytes: &[u8]) {
        let table = match tz::decode(bytes) {
            Ok(table) => table,
            Err(refusal) => {
                logging::warn("ui", "tz.refused", &[("why", Field::Word(refusal.word()))]);
                None
            }
        };
        if table == self.facts.tz {
            return;
        }
        self.facts.tz = table;
        let mut frames = Vec::new();
        self.draw_into(&mut frames);
        self.frames.extend(frames);
        self.drain();
    }

    /// The shell facts (tests).
    #[must_use]
    pub const fn facts(&self) -> &AndroidFacts {
        &self.facts
    }

    /// Java's wake timer fired (2026-11-25 A2-8): the background lock when due, another wake when
    /// it is not yet, nothing when the app is not away.
    fn wake(&mut self) {
        let now = self.wallet.clock.now_ms();
        match self.away.wake(now, self.background_ms()) {
            Ok(true) => self.lock(LockReason::Background),
            Ok(false) => {}
            Err(rest) => self.frames.push(wake_frame(rest)),
        }
    }

    /// `{"t":"shown","n":N}`: the screen drawn after the `front` events handled so far.
    fn shown_frame(&self) -> Vec<u8> {
        frame(vec![
            ("t", text("shown")),
            ("n", number(self.away.fronts())),
        ])
    }

    /// Gives the wallet the secret host's answers and window actions, each an entry followed by
    /// its drain (2026-11-25 A2-7).
    fn answer(&mut self, reply: Reply) {
        // 2026-12-04 A5-6 (spec/15 §9.4): a paste press the form took gets its paste id.
        if let Some((_serial, win)) = reply.paste {
            let id = self.clip.and_then(|broker| broker.submit_clip().ok());
            let now_ms = self.wallet.clock.now_ms();
            let mut frames = Vec::new();
            self.secret.paste_asked(win, id, now_ms, &mut frames);
            self.frames.extend(frames);
        }
        if reply.opened.is_empty() && reply.actions.is_empty() {
            return;
        }
        for (serial, outcome) in reply.opened {
            self.answered = true;
            self.wallet.on_cmd(Cmd::SecretOpened { serial, outcome });
            self.drain();
        }
        for (serial, action) in reply.actions {
            self.answered = true;
            self.wallet.on_secret_action(serial, action);
            self.drain();
        }
    }

    /// The screen's state again, after the UI queue dropped every waiting frame (module doc):
    /// a failed answer for every copy Java has not answered, the secret windows that may exist
    /// (2026-11-25 A2-7 review), a fresh model, and the one-shot timers still running.
    pub fn resync(&mut self) -> Vec<Vec<u8>> {
        self.frames.clear();
        // 2026-12-05 A4-8: the browser's settings and texts again (a dropped `b_config`).
        self.browser_sent = None;
        for (_, mark) in core::mem::take(&mut self.copies) {
            self.wallet.on_cmd(Cmd::CopyDone { ok: false, mark });
            self.drain();
        }
        self.frames.clear();
        // 2026-11-25 A2-7: the asked or open secret window again. 2026-11-25 A2-7 review: first,
        // with `s_keep`, which Java closes every other secret window by (a dropped `s_close`, or
        // one the copies' answers above made and the clear dropped); before, after the timers,
        // and no frame closed a window whose `s_close` was lost.
        let now_ms = self.wallet.clock.now_ms();
        // 2026-11-27 A3-3: the credential window may stay too (one `s_keep`), and is asked or
        // drawn again after the secret ones.
        let secret = self.secret.resync(now_ms, &self.cred.kept());
        self.frames.extend(secret);
        self.frames.extend(self.cred.resync());
        // 2026-11-28 A3-8: the approval windows that may exist (`a_keep`), the asked one's
        // `a_open`; the open one's whole model comes with this resync's end (`take_frames`).
        let mut frames = Vec::new();
        self.approval.resync(&mut frames);
        self.frames.extend(frames);
        let mut frames = Vec::new();
        self.draw_into(&mut frames);
        self.frames.extend(frames);
        self.drain();
        // 2026-12-15: cancel the frame and close even a scanner whose close was lost.
        self.scan.close(self.clip, &mut self.frames);
        self.frames.push(frame(vec![("t", text("q_close_all"))]));
        // 2026-12-11 A7-2 (spec/15 §12.1): the short foreground service's state again (a dropped
        // start or end; Java's start fails quietly when the app is not in front).
        self.frames.push(wc_service_frame(
            self.wallet.wc_sending(),
            self.wallet.settings.language,
        ));
        // 2026-12-09 android-a6 phase review: the card wait again (a dropped `card_wait`).
        let on = self.wallet.card_tap_waiting().is_some();
        self.card_wait_sent = on;
        self.frames.push(card_wait_frame(on));
        for (timer, ms) in self.timers.clone() {
            self.frames.push(timer_frame(timer, ms));
        }
        // 2026-11-25 A2-8: the wake of the time away, and the `shown` of the `front` events
        // handled so far (a dropped `shown` would keep Java's screen hidden; Java takes only the
        // one of its own last `front`).
        let now = self.wallet.clock.now_ms();
        if let Some(rest) = self.away.remaining(now, self.background_ms()) {
            self.frames.push(wake_frame(rest));
        }
        self.frames.push(self.shown_frame());
        self.take_frames()
    }

    /// After Java answered a render: the field writes and the focus the engine hands back
    /// (`Wallet::take_edit_sync`, module doc).
    fn edit_sync(&mut self) {
        let Some(sync) = self.wallet.take_edit_sync() else {
            return;
        };
        for (slot, shown) in &sync.fields {
            let seen = self.wallet.edits_seen(*slot);
            self.frames.push(field_frame(sync.rev, *slot, shown, seen));
        }
        if let Some(slot) = sync.focus {
            self.frames.push(frame(vec![
                ("t", text("reveal")),
                ("rev", number(sync.rev)),
                ("slot", number(u64::from(slot))),
            ]));
        }
    }

    /// Takes every queued effect in order: a frame for each one Java applies, an answer for each
    /// one the shell answers; the answers go to the wallet after the batch, each followed by the
    /// batch it queued, until nothing is left. The frames wait for [`Self::take_frames`].
    ///
    /// An answer can change what the screen shows without queuing a redraw (a refused secret
    /// window's error band: on Windows the main window is repainted when the entry's drain ends);
    /// so when answers were given and no model was drawn after the last of them, the screen is
    /// drawn once more at the end.
    pub fn drain(&mut self) {
        let mut frames = core::mem::take(&mut self.frames);
        loop {
            let mut answers = Vec::new();
            while let Some(effect) = self.wallet.next_effect() {
                if matches!(effect, Effect::Render) {
                    self.answered = false;
                }
                self.apply(effect, &mut frames, &mut answers);
            }
            if answers.is_empty() {
                break;
            }
            self.answered = true;
            for answer in answers {
                match answer {
                    Answer::Cmd(cmd) => self.wallet.on_cmd(cmd),
                    Answer::Secret(serial, action) => self.wallet.on_secret_action(serial, action),
                }
            }
        }
        if core::mem::take(&mut self.answered) {
            self.draw_into(&mut frames);
        }
        self.frames = frames;
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one arm per effect kind (2026-12-11 A7-4: the scroll memory's five)"
    )]
    fn apply(&mut self, effect: Effect, frames: &mut Vec<Vec<u8>>, answers: &mut Vec<Answer>) {
        match effect {
            Effect::Render => self.draw_into(frames),
            // 2026-11-27 A3-3: the handler emptied a credential edit (as Windows clears it).
            Effect::ClearCred { field } => {
                self.cred.clear(field, self.wallet.drawn(), frames);
            }
            Effect::SetField { field, text } => self.field_frames(Act::Field(field), &text, frames),
            Effect::ClearField { field } => self.field_frames(Act::Field(field), "", frames),
            Effect::Reveal(target) => {
                let act = match target {
                    RevealTarget::Press(press) => Act::Press(press),
                    RevealTarget::Cred(field) => Act::Cred(field),
                };
                if let Some(drawn) = self.wallet.drawn()
                    && let Some(slot) = drawn.slots_of(act).next()
                {
                    frames.push(frame(vec![
                        ("t", text("reveal")),
                        ("rev", number(drawn.rev())),
                        ("slot", number(u64::from(slot))),
                    ]));
                }
            }
            // 2026-12-11 A7-4 (spec/04 §1.7, spec/15 §11.3): the scroll memory, kept by Java
            // (`dev.yw.app.ScrollMemory`: offsets of Java's own view, under the places the logic
            // worked out); before, every screen entry went to the top.
            Effect::ScreenEntered { at } => frames.push(scroll_entered_frame(at)),
            Effect::ScrollTop => frames.push(frame(vec![("t", text("top"))])),
            Effect::ScreenLeaving {
                overlay_opens,
                left,
            } => {
                let mut members = vec![
                    ("t", text("scroll")),
                    ("op", text("leave")),
                    ("under", Value::Bool(overlay_opens)),
                ];
                if let Some(place) = left {
                    members.push(("place", text(&scroll_place_key(place))));
                }
                frames.push(frame(members));
            }
            Effect::OverlayClosedInPlace => {
                frames.push(frame(vec![("t", text("scroll")), ("op", text("in_place"))]));
            }
            Effect::TabTop { left } => {
                let mut members = vec![("t", text("scroll")), ("op", text("tab"))];
                if let Some(place) = left {
                    members.push(("place", text(&scroll_place_key(place))));
                }
                frames.push(frame(members));
            }
            Effect::ScrollMemoryClear => {
                // 2026-12-15: lock_steps also runs inside the wallet, without UiHost::lock.
                self.pairing.clear(self.clip);
                self.scan.close(self.clip, frames);
                frames.push(frame(vec![("t", text("scroll")), ("op", text("clear"))]));
            }
            Effect::StartTimer { timer, ms } => {
                self.timers.retain(|(running, _)| *running != timer);
                self.timers.push((timer, ms));
                frames.push(timer_frame(timer, ms));
            }
            Effect::StopTimer { timer } => {
                self.timers.retain(|(running, _)| *running != timer);
                frames.push(frame(vec![
                    ("t", text("stop_timer")),
                    ("id", text(wire::timer_word(timer))),
                ]));
            }
            Effect::CopyText { text: copied, mark } => {
                self.last_copy = self.last_copy.saturating_add(1);
                let id = self.last_copy;
                while self.copies.len() >= COPIES_MAX {
                    let _ = self.copies.pop_first();
                }
                self.copies.insert(id, mark);
                frames.push(frame(vec![
                    ("t", text("copy")),
                    ("id", number(id)),
                    ("text", text(&copied)),
                ]));
            }
            // 2026-12-07 A4-11 (spec/15 §7.1, §18 64, D15): a block-explorer link opens in a new
            // in-app browser tab (`b_open` with its URL, which `:browser` checks again as a typed
            // address). The wallet emits it only for its own explorer template's URL and only
            // after the browser's first-run notice. Before (A2–A4-10), every link was refused
            // here (`Opened { ok: false }`; no browser in A2, spec/15 §18 42 N16).
            // 2026-12-07 A4-11 review: `ok: true` says the frame was queued, not that a tab
            // opened (Java answers nothing; `Screen.openBrowser` opens only over the main screen
            // and `:browser` holds at most eight tabs), so the wallet's band and log say "sent"
            // (`Wallet::on_opened`). `:browser` runs `BrowserUrl.typed` and `verdict` on it.
            Effect::OpenUrl { url, which } => {
                frames.push(browser_open_frame(Some(&url)));
                answers.push(Answer::Cmd(Cmd::Opened { ok: true, which }));
            }
            // 2026-12-07 A4-11: the browser button's open, or a bookmark's (after the notice).
            Effect::OpenBrowser { url } => frames.push(browser_open_frame(url.as_deref())),
            // 2026-12-11 A7-2 (spec/15 §12.1): the short foreground service of a `WalletConnect`
            // answer, with its fixed words in the app language.
            Effect::WcService { on } => {
                frames.push(wc_service_frame(on, self.wallet.settings.language));
            }
            // 2026-12-11 A7-3 (spec/15 §12.2): the pairing inputs the panel asked for. A paste
            // asks Java to read the clipboard (answered by the hand-over, `crate::pairing`); the
            // app keyboard's window opens like a credential edit's; the switch is Java's.
            Effect::WcAsk(WcAsk::Paste) => {
                let now_ms = self.wallet.clock.now_ms();
                if let Some(note) = self.pairing.ask(
                    self.clip,
                    yw_engine::walletconnect::pairing::PairFrom::Paste,
                    now_ms,
                    frames,
                ) {
                    answers.push(Answer::Cmd(Cmd::Wc(note)));
                }
            }
            Effect::WcAsk(WcAsk::Type) => self.open_pairing_keys(frames),
            Effect::WcAsk(WcAsk::Scan) => {
                if self.secret.asked_serial().is_some() || self.secret.open_window().is_some() {
                    logging::info("ui", "scan.open_refused", &[]);
                } else {
                    let now_ms = self.wallet.clock.now_ms();
                    let lang = self.wallet.settings.language;
                    self.scan.ask(self.clip, lang, now_ms, frames);
                }
            }
            Effect::WcAsk(WcAsk::Links(on)) => frames.push(pairing::links_frame(on)),
            Effect::OpenFolder(Folder::Extension) => answers.push(Answer::Cmd(Cmd::FolderMissing)),
            // 2026-11-28 A3-8: the approval window (`crate::approval_host`); an open is answered
            // when Java's window is ready (or fails after 10 s). Before, every open was answered
            // `Failed(E-APP-009)` here and the other approval effects did nothing.
            Effect::Approval(effect) => answers.extend(
                self.approval
                    .apply(effect, frames)
                    .into_iter()
                    .map(Answer::Cmd),
            ),
            // 2026-11-25 A2-7: the secret windows (`crate::secret_host`); before, every open was
            // answered `Refused(E-SEC-001)` here.
            Effect::Secret(effect) => self.apply_secret(effect, frames, answers),
            // Nothing on Android in A2: no folder button is drawn (`open_folders` off), no secret
            // copy is pending (2026-11-28 A3-8: the approval effects are applied above),
            // no key worker runs yet (A2-8), the main window is the app's task, the scroll
            // memory comes later (A7). (2026-11-27 A3-3: `ClearCred` is applied above.)
            // 2026-12-11 A7-4 (spec/15 §5.1): Android has no folders; the logs are exported to a
            // place the person picks (the system's document picker), the buffered lines first.
            Effect::OpenFolder(Folder::Logs) => {
                logging::flush();
                self.log_export = LogExportState::Asked {
                    at: self.wallet.clock.now_ms(),
                };
                let day = logging::format_utc(self.wallet.clock.now_unix_ms());
                frames.push(log_export_frame(day.get(..10).unwrap_or("log")));
            }
            Effect::OpenFolder(Folder::Data)
            | Effect::AwaitKeyLock { .. }
            | Effect::RaiseMain
            | Effect::ReleaseHold => {}
        }
    }

    /// A secret window's effect (2026-11-25 A2-7): an open is asked of Java (answered when its
    /// window is ready, `SecretHost::on_input`), a close and a form change go to the window; the
    /// clip clear has nothing to clear (no secret copy on Android, spec/15 §9.3).
    fn apply_secret(
        &mut self,
        effect: SecretEffect,
        frames: &mut Vec<Vec<u8>>,
        answers: &mut Vec<Answer>,
    ) {
        let now_ms = self.wallet.clock.now_ms();
        let mut reply = Reply::default();
        // 2026-11-27 A3-3: a secret window opens over no credential window (its text stays).
        if matches!(
            effect,
            SecretEffect::OpenInput { .. } | SecretEffect::OpenDisplay { .. }
        ) {
            self.scan.close(self.clip, frames);
            self.cred.close(frames);
        }
        match effect {
            SecretEffect::OpenInput {
                serial,
                kind,
                step,
                lang,
                ..
            } => self.secret.ask(
                &self.wallet,
                serial,
                kind,
                step,
                Shape::Input,
                lang,
                now_ms,
                frames,
                &mut reply,
            ),
            SecretEffect::OpenDisplay {
                serial,
                kind,
                step,
                timeout_note,
                lang,
            } => self.secret.ask(
                &self.wallet,
                serial,
                kind,
                step,
                Shape::Display(timeout_note),
                lang,
                now_ms,
                frames,
                &mut reply,
            ),
            SecretEffect::Close { serial } => self.secret.close(serial, frames),
            SecretEffect::Form { serial, op } => self.secret.form_op(serial, op, now_ms, frames),
            SecretEffect::ClearClip { .. } => {}
        }
        answers.extend(
            reply
                .opened
                .into_iter()
                .map(|(serial, outcome)| Answer::Cmd(Cmd::SecretOpened { serial, outcome })),
        );
        answers.extend(
            reply
                .actions
                .into_iter()
                .map(|(serial, action)| Answer::Secret(serial, action)),
        );
    }

    /// The field writes of `act` (a plain field) in the drawn model; none for a field that never
    /// goes on the wire (`wire::field_on_wire`).
    fn field_frames(&self, act: Act, shown: &str, frames: &mut Vec<Vec<u8>>) {
        let Some(drawn) = self.wallet.drawn() else {
            return;
        };
        if matches!(act, Act::Field(field) if !wire::field_on_wire(field)) {
            return;
        }
        for slot in drawn.slots_of(act) {
            frames.push(field_frame(
                drawn.rev(),
                slot,
                shown,
                self.wallet.edits_seen(slot),
            ));
        }
    }
}

/// What a UI frame is to the queue (`crate::io_request::UiKind`): every frame this host makes
/// starts with its `t` member, so the kind is read from that.
#[must_use]
pub fn ui_kind(frame: &[u8]) -> UiKind {
    if frame.starts_with(br#"{"t":"model","#) {
        UiKind::Model
    } else if frame.starts_with(br#"{"t":"field","#)
        || frame.starts_with(br#"{"t":"reveal","#)
        || frame.starts_with(br#"{"t":"cred_dots","#)
    {
        UiKind::OfModel
    } else {
        UiKind::Other
    }
}

fn field_frame(rev: u64, slot: u32, shown: &str, seen: u64) -> Vec<u8> {
    frame(vec![
        ("t", text("field")),
        ("rev", number(rev)),
        ("slot", number(u64::from(slot))),
        ("text", text(shown)),
        ("seen", number(seen)),
    ])
}

/// What a `b_config` frame carries (2026-12-06 A4-8b; [`browser_config_frame`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrowserConfig {
    /// The wallet's localhost toggle (one process long on Android, spec/15 §18 106 (9)).
    pub localhost: bool,
    /// The app language of the texts.
    pub lang: Lang,
    /// The compatibility modes and Safe Browsing (`Settings::browser`).
    pub prefs: yw_engine::settings::BrowserPrefs,
    /// The site-data wipes asked since the start (`Wallet::browser_wipes`): Java sends
    /// `:browser` one wipe for each new count.
    pub wipes: u32,
    /// The first-run notice was acknowledged (2026-12-07 A4-11, spec/15 §7.4;
    /// `Wallet::browser_notice_acked`): without it `:browser` opens no first tab (a browser the
    /// system restores from the recent apps closes), so no page shows before the notice.
    pub notice: bool,
    /// The address bar's suggestions as sent ([`suggestions_digest`]; 2026-12-17, spec/15 §18
    /// 144): a new frame goes when they change.
    pub sites: u64,
}

/// A 64-bit FNV-1a digest of the address bar's suggestions (2026-12-17): the visited origins
/// and the bookmark URLs, each list's entries in order and told apart. Only tells whether the
/// list changed since the last `b_config` (a digest that meets an older one by chance leaves
/// `:browser` one change behind until the next); never sent or logged.
#[must_use]
pub fn suggestions_digest(history: &[&str], marks: &[&str]) -> u64 {
    let mut digest: u64 = 0xcbf2_9ce4_8422_2325;
    let mut eat = |byte: u8| {
        digest ^= u64::from(byte);
        digest = digest.wrapping_mul(0x0000_0100_0000_01b3);
    };
    for (tag, list) in [(b'h', history), (b'b', marks)] {
        eat(tag);
        for entry in list {
            for byte in entry.bytes() {
                eat(byte);
            }
            eat(b'\n');
        }
    }
    digest
}

/// `{"t":"b_config","localhost":B,"modes":"…","sb":B,"wipe":N,"texts":{NAME:"…",…}}` (2026-12-05
/// A4-8, spec/15 §7.4 `CONFIG`): the wallet's localhost toggle, the compatibility modes and every
/// text of `yw_engine::browser::tab::text` in `lang`, by the constant's name; since 2026-12-06
/// (A4-8b) the modes are the settings' (before, always `off,off,off`), `sb` is Safe Browsing and
/// `wipe` the site-data wipe count. No page or wallet data. 2026-12-17 (spec/15 §7.1, §18 144):
/// and the address bar's suggestions, `"history":["https://…",…]` (the visited origins, newest
/// first) and `"marks":["https://…",…]` (the bookmark URLs), both empty while the wallet is locked
/// (`Wallet::browser_suggestions`); `:browser` keeps them in memory only and matches what is typed
/// against them there.
#[must_use]
pub fn browser_config_frame(config: &BrowserConfig, history: &[&str], marks: &[&str]) -> Vec<u8> {
    let lang = config.lang;
    let texts = Object::from_pairs(
        yw_engine::browser::tab::text::ALL
            .iter()
            .map(|entry| (entry.name.to_owned(), text(lang.pick(entry.ko, entry.en))))
            .collect(),
    )
    .map_or(Value::Null, Value::Object);
    frame(vec![
        ("t", text("b_config")),
        ("localhost", Value::Bool(config.localhost)),
        ("modes", text(&config.prefs.modes.words())),
        ("sb", Value::Bool(config.prefs.safe_browsing)),
        ("wipe", number(u64::from(config.wipes))),
        ("notice", Value::Bool(config.notice)),
        ("texts", texts),
        (
            "history",
            Value::Array(history.iter().copied().map(text).collect()),
        ),
        (
            "marks",
            Value::Array(marks.iter().copied().map(text).collect()),
        ),
    ])
}

/// `{"t":"card_wait","on":B}` (2026-12-09 android-a6 phase review, spec/15 §10 'A6 단계 검토의
/// 몫'): whether a one-tap card job waits for the card. No card, PIN or request data.
#[must_use]
pub fn card_wait_frame(on: bool) -> Vec<u8> {
    frame(vec![("t", text("card_wait")), ("on", Value::Bool(on))])
}

/// `{"t":"b_open"}` or `{"t":"b_open","url":"…"}` (2026-12-07 A4-11, spec/15 §7.1): Java brings
/// the in-app browser up, the URL (an explorer link or a bookmark) in a new tab.
fn browser_open_frame(url: Option<&str>) -> Vec<u8> {
    let mut members = vec![("t", text("b_open"))];
    if let Some(url) = url {
        members.push(("url", text(url)));
    }
    frame(members)
}

/// The URL of `:browser`'s bookmark input `{"t":"b_mark","url":"…"}` (2026-12-07 A4-11): exactly
/// these two members, the URL 1–`URL_MAX` bytes of graphic ASCII (the wallet checks the rest,
/// `yw_engine::browser::bookmark::check_url`); `None` for anything else.
#[must_use]
pub fn decode_bookmark(bytes: &[u8]) -> Option<String> {
    use yw_engine::browser::bookmark::URL_MAX;
    if bytes.len() > BOOKMARK_INPUT_MAX {
        return None;
    }
    let limits = yw_json::Limits {
        max_bytes: BOOKMARK_INPUT_MAX,
        max_depth: 2,
        max_nodes: 8,
        max_items: 4,
    };
    let value = yw_json::parse(bytes, &limits).ok()?;
    let object = value.as_object()?;
    if object.len() != 2 || object.get("t").and_then(Value::as_str) != Some("b_mark") {
        return None;
    }
    let url = object.get("url").and_then(Value::as_str)?;
    (!url.is_empty() && url.len() <= URL_MAX && url.bytes().all(|byte| byte.is_ascii_graphic()))
        .then(|| url.to_owned())
}

/// The origin of `:browser`'s visit or forget input `{"t":kind,"origin":"…"}` (2026-12-17,
/// spec/15 §7.1, §18 144): exactly these two members, the origin 1–`MAX_ORIGIN_BYTES` bytes of
/// graphic ASCII (the wallet checks the rest, `yw_engine::browser::history::check_origin`);
/// `None` for anything else.
#[must_use]
pub fn decode_origin_input(bytes: &[u8], kind: &str) -> Option<String> {
    use yw_core::policy::MAX_ORIGIN_BYTES;
    if bytes.len() > ORIGIN_INPUT_MAX {
        return None;
    }
    let limits = yw_json::Limits {
        max_bytes: ORIGIN_INPUT_MAX,
        max_depth: 2,
        max_nodes: 8,
        max_items: 4,
    };
    let value = yw_json::parse(bytes, &limits).ok()?;
    let object = value.as_object()?;
    if object.len() != 2 || object.get("t").and_then(Value::as_str) != Some(kind) {
        return None;
    }
    let origin = object.get("origin").and_then(Value::as_str)?;
    (!origin.is_empty()
        && origin.len() <= MAX_ORIGIN_BYTES
        && origin.bytes().all(|byte| byte.is_ascii_graphic()))
    .then(|| origin.to_owned())
}

/// `{"t":"wc_service","on":B,"title":"…","text":"…"}` (2026-12-11 A7-2, spec/15 §12.1): Java
/// starts (`on`) or ends the short foreground service `WcSendService`, whose notification channel
/// is named `title` and whose one notification says `text` — the fixed words of yw-engine
/// `walletconnect::worker::text`, never an address, amount, origin or dApp name. The words come
/// with an end too, so every frame has the same shape.
#[must_use]
pub fn wc_service_frame(on: bool, lang: Lang) -> Vec<u8> {
    use yw_engine::walletconnect::worker::text as wc_text;
    frame(vec![
        ("t", text("wc_service")),
        ("on", Value::Bool(on)),
        ("title", text(wc_text::SERVICE_CHANNEL.get(lang))),
        ("text", text(wc_text::SERVICE_TEXT.get(lang))),
    ])
}

/// The prefix of an end of the short foreground service (the `-DeviceTest` build's `wc_keep`
/// fault drops such frames, `crate::shell`; 2026-12-11 A7-2).
pub const WC_SERVICE_END: &[u8] = br#"{"t":"wc_service","on":false,"#;

/// `{"t":"wake","ms":N}`: Java's one-shot wake for the background lock (2026-11-25 A2-8).
/// `{"t":"log_export","name":"yw-log-<day>.txt","files":[…]}` (2026-12-11 A7-4, spec/15 §5.1):
/// the name the picker suggests and the log files Java copies into the picked place, oldest
/// first (`crate::log_file::export_names`, under `no_backup/v3/logs`).
fn log_export_frame(day: &str) -> Vec<u8> {
    frame(vec![
        ("t", text("log_export")),
        ("name", text(&format!("yw-log-{day}.txt"))),
        (
            "files",
            Value::Array(
                crate::log_file::export_names()
                    .iter()
                    .map(|name| text(name))
                    .collect(),
            ),
        ),
    ])
}

/// The key of a remembered scroll place in Java's memory (2026-12-11 A7-4): its name, which holds
/// no wallet data (a chain tab, a settings section, S08, S13, S14).
fn scroll_place_key(place: yw_engine::screen::ScrollPlace) -> String {
    format!("{place:?}")
}

/// Where a screen just entered opens (2026-12-11 A7-4, `Effect::ScreenEntered`, as Windows'
/// `App::screen_entered`): under a closing overlay where that screen was, on a way back where
/// its place was left, else at the top.
fn scroll_entered_frame(at: yw_engine::screen::EnteredAt) -> Vec<u8> {
    use yw_engine::screen::EnteredAt;
    match at {
        EnteredAt::UnderOverlay { same } => frame(vec![
            ("t", text("scroll")),
            ("op", text("under")),
            ("same", Value::Bool(same)),
        ]),
        EnteredAt::LeftAt(Some(place)) => frame(vec![
            ("t", text("scroll")),
            ("op", text("back")),
            ("place", text(&scroll_place_key(place))),
        ]),
        EnteredAt::LeftAt(None) | EnteredAt::Top => frame(vec![("t", text("top"))]),
    }
}

fn wake_frame(ms: u64) -> Vec<u8> {
    frame(vec![("t", text("wake")), ("ms", number(ms))])
}

fn timer_frame(timer: TimerId, ms: u64) -> Vec<u8> {
    frame(vec![
        ("t", text("timer")),
        ("id", text(wire::timer_word(timer))),
        ("ms", number(ms)),
    ])
}

/// Whether the outcome is a lifetime event the shell acts on itself (2026-11-25 A2-8: the
/// screen-off and background locks, [`UiHost`]'s module doc).
#[must_use]
pub const fn life_of(outcome: InputOutcome) -> Option<Life> {
    match outcome {
        InputOutcome::Life(life) => Some(life),
        _ => None,
    }
}

fn text(value: &str) -> Value {
    Value::String(value.to_owned())
}

fn number(value: u64) -> Value {
    Value::Number(Number::from_u64(value))
}

fn frame(members: Vec<(&str, Value)>) -> Vec<u8> {
    let object = Object::from_pairs(
        members
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
    .map_or(Value::Null, Value::Object);
    yw_json::to_vec(&object)
}

#[cfg(test)]
mod tests;

// The Android shell keeps the host behind a process-wide lock (`shell::HOST`): it must be `Send`.
const _: () = {
    const fn sendable<T: Send>() {}
    sendable::<UiHost>();
};
