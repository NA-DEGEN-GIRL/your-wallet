//! The Android shell's process state (spec/15 §3, §5; 2026-11-25 A2-4b): the one platform I/O
//! broker that `next`/`ioComplete` serve, the data folder the start input names, the log file,
//! and the memory check with `M_PURGE` around every Argon2 run.
//!
//! - [`start`] (the start input, `crate::interim::start_input`): the data folder is
//!   `<noBackupFilesDir>/v3` (spec/15 §5.1), made `0700`; the log file `v3/logs/yw.log` is
//!   installed as the process logger (spec/15 §3.3: nothing goes to logcat). The first start
//!   wins; a later one with another folder is refused.
//! - [`platform`] / [`app_store`]: the key worker's platform and the app store over the sealed
//!   files, with the device key served through [`BROKER`] (Rust never calls Java, §3.2).
//! - The Argon2 hooks [`argon2_gate`] and [`argon2_done`] (spec/15 §5.3, §18 45): the memory facts (an
//!   I/O request), `kdf_gate::gate`, and after the run `mallopt(M_PURGE)` whatever the result;
//!   2026-11-27 A3-4 (D9): [`argon2_between`], the purge and the check again between the two runs
//!   of a password change or a `.prev` recovery from `Locked` (before, A2 refused those calls).
//!   (2026-11-25 A2-8: the key worker's every Argon2-bound vault call goes through them, through
//!   the platform's `KeyPlatform::kdf_begin`; before, the A2-4b wrapper `run_argon2` served only
//!   the device round trip of `devtest`, which is gone.)
//! - 2026-11-25 A2-6: the screen host ([`ui_input`]): a `crate::ui_host::UiHost` behind a lock,
//!   made by the start input, which `call` hands every screen input; its frames go to [`BROKER`]
//!   for `next`.
//! - 2026-11-25 A2-7: the secret windows' keys and fills ([`secret_key`], [`secret_fill`]), under
//!   the same lock (Java's main thread calls them, as it calls `call`).
//! - 2026-11-25 A2-8 (spec/15 §17 A2, §5.4): the start is Windows' `main.rs` steps 5, 7 and 8 —
//!   `settings.json` and `apikeys.ks` read (their findings to the wallet as `Cmd::Platform`), the
//!   key worker (`yw-key`, on [`platform`], the shared clock, no card readers) and the RPC worker
//!   (`yw-rpc`, with no transport: A2 has no network permission, so every read fails as on a
//!   Windows PC whose HTTPS client could not start; 2026-11-26 A3-2: with the HTTPS transport
//!   `crate::http_io::HttpIo` over [`BROKER`]'s HTTP lane), the event queue whose doorbell posts the
//!   frame `{"t":"events"}`, then the language and the vault's load (`KeyJob::SetLanguage`,
//!   `KeyJob::Load`); the screen is `Starting` until the key worker answers. There is no browser
//!   bridge (A4), no `WalletConnect` (A7) and no orderly shutdown: Android ends the process, which
//!   ends the DEK with it (spec/15 §5.4). The threads are not joined.
//! - 2026-12-05 A4-7 (spec/15 §7.5): the in-app browser's bridge, as Windows' `main.rs` step 7:
//!   the dispatcher (`BrowserUi`, the wallet's), its [`READ_WORKERS`] read workers (`yw-read-N`, on
//!   their own HTTPS transport over the broker's HTTP lane) and, in place of Windows' pipe server,
//!   the document host (`crate::doc_host`) over one dispatcher connection for the process's life,
//!   whose doorbell rings the events doorbell. Its page inputs ([`page_input`]) run under the host
//!   lock; the texts it made go out after every entry ([`post_pages`], the page lane of
//!   [`BROKER`]). Before A4-7 the main process only counted the page messages (A4-6).
//! - 2026-12-11 A7-1 (spec/15 §12, spec/13 §4): the `WalletConnect` platform parts
//!   (`crate::ws_io::AndroidWcPlatform`: the relay socket over [`BROKER`]'s socket lane, the
//!   Verify client on the HTTP lane, Java's P-256 check), which the wallet asks for when it starts
//!   the relay worker (unlocked, with a project id). Before, `Services::walletconnect` was `None`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use yw_core::error::VaultError;
use yw_core::secret::Zeroizing;
use yw_core::vault::LockedSlot;
use yw_engine::browser::READ_WORKERS;
use yw_engine::browser::read::run_worker;
use yw_engine::browser::router::{CoreLink, DocumentRouter, RouterConfig, RouterInbox, os_ids};
use yw_engine::cmd::PlatformNote;
use yw_engine::errors::ErrorCode;
use yw_engine::events::{EventQueue, UiEvent};
use yw_engine::flow::evm::Limits;
use yw_engine::logging::{self, Field, LogLevel};
use yw_engine::rpc::RPC_TIMEOUTS;
use yw_engine::services::Services;
use yw_engine::settings::{self, Settings, SettingsLoad};
use yw_engine::wallet::Wallet;
use yw_engine::wallet::app_browser::BrowserUi;
use yw_engine::wire::WireError;
use yw_engine::workers::key::platform::{KdfRuns, KeyDeps};
use yw_engine::workers::key::{KeyWorker, run as run_key_worker};
use yw_engine::workers::rpc::{RpcWorker, run as run_rpc_worker};
use yw_engine::yubikey::{CardStop, NfcSwitch};
use yw_platform::clock::Clock;
use yw_platform::files::{Files, FsError};
use yw_platform::http::Transport;

use crate::android_files::AndroidFiles;
use crate::bio::AndroidBio;
use crate::card_io::{ALLOW_USB, AndroidCards};
use crate::clock::{AndroidClock, SharedClock};
use crate::device_key::{BrokerKey, FACTS_TIMEOUT, memory_facts};
use crate::doc_host::{self, DocHost};
use crate::http_io::HttpIo;
use crate::io_request::{IoBroker, UiKind};
use crate::kdf_gate;
use crate::log_file::LogFile;
use crate::sealed_files::SealedFiles;
use crate::slot::AndroidSlot;
use crate::storage::{DATA_FOLDER, DataPlatform, DataStore, KdfHooks, SETTINGS_NAME};
use crate::ui_host::{self, EVENTS_FRAME, UiHost};

/// The process's platform I/O broker.
pub(crate) static BROKER: IoBroker = IoBroker::new();

/// The Verify attestation's P-256 check on [`BROKER`] (2026-12-11 A7-1): the plain fn the
/// engine's `P256Verify` seam takes (`crate::ws_io::p256_verify`, Java's `Signature`).
pub(crate) fn p256_verify(
    x: &[u8; 32],
    y: &[u8; 32],
    digest: &[u8; 32],
    signature: &[u8; 64],
) -> bool {
    crate::ws_io::p256_verify(&BROKER, x, y, digest, signature)
}

/// The data folder, once started.
static DATA: OnceLock<PathBuf> = OnceLock::new();

/// The deadline of the app store's device-key requests (2026-11-25 A2-8, spec/15 §5.2): the store
/// runs on Java's main thread (the vault generation of the rollback check, `apikeys.ks`), so it
/// gives up well before Android's 5 s input deadline (`None`, a failed write).
pub(crate) const STORE_TIMEOUT: Duration = Duration::from_secs(3);

/// The key worker's platform on Android.
pub(crate) type AndroidPlatform = DataPlatform<AndroidFiles, BrokerKey<'static>>;

/// The app store on Android.
pub(crate) type AndroidStore = DataStore<AndroidFiles, BrokerKey<'static>>;

fn new_slot() -> Result<Box<dyn LockedSlot>, VaultError> {
    match AndroidSlot::new() {
        Ok(slot) => Ok(Box::new(slot)),
        Err(error) => {
            logging::warn(
                "vault",
                "slot.failed",
                &[("why", Field::Word(error.word()))],
            );
            Err(VaultError::OutOfMemory)
        }
    }
}

/// The key worker's platform: the sealed files, the locked slot and the Argon2 hooks.
pub(crate) fn platform() -> AndroidPlatform {
    DataPlatform::new(
        AndroidFiles,
        BrokerKey::new(&BROKER),
        new_slot,
        KdfHooks {
            gate: argon2_gate,
            done: argon2_done,
            between: argon2_between,
        },
    )
}

/// The app store of the started data folder (2026-11-25 A2-6: the screen host's wallet holds it;
/// 2026-11-25 A2-8: its device key gives up after [`STORE_TIMEOUT`]).
pub(crate) fn app_store() -> Option<AndroidStore> {
    Some(DataStore::new(
        AndroidFiles,
        BrokerKey::with_timeout(&BROKER, STORE_TIMEOUT),
        data()?,
    ))
}

/// The wall clock in Unix milliseconds (0 when it reads before 1970), for the protection bands'
/// patch age (2026-11-25 A2-5, `crate::device`).
pub(crate) fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

/// The data folder, once [`start`] succeeded.
pub(crate) fn data() -> Option<&'static Path> {
    DATA.get().map(PathBuf::as_path)
}

/// The start input: the data folder under `no_backup` (module doc). `false` when the folder
/// cannot be made or another folder was started before.
pub(crate) fn start(no_backup: &Path) -> bool {
    let folder = no_backup.join(DATA_FOLDER);
    if let Some(started) = DATA.get() {
        return *started == folder;
    }
    if AndroidFiles.ensure_dir(&folder).is_err() {
        return false;
    }
    if DATA.set(folder.clone()).is_err() {
        return DATA.get() == Some(&folder);
    }
    logging::install(
        Box::new(LogFile::open(&folder.join("logs"))),
        LogLevel::Info,
    );
    // 2026-12-11 A7-4 (spec/15 §1 17): the version and the commit the library was built from, as
    // Windows' `app.start` (before, no field).
    // 2026-12-13 A7-10 (spec/15 §18 129 (7)): and the start input's build fact.
    let mut fields = vec![
        ("version", Field::Word(env!("CARGO_PKG_VERSION"))),
        ("build", Field::Word(crate::device::build_word())),
    ];
    if let Some(commit) = crate::ui_host::build_commit() {
        fields.push(("commit", Field::Commit(commit)));
    }
    logging::info("app", "app.start", &fields);
    crate::device::log_at_start(now_unix_ms());
    // 2026-12-13 A7-9 (spec/15 §1, §18 92): Java sends the device facts before the start input;
    // below the tested level (or with no facts) no wallet file is opened and no worker started,
    // the one screen says why (`crate::device::Refusal`). Fail closed.
    let facts = crate::device::current();
    if !crate::device::supported(facts.as_ref()) {
        logging::warn(
            "app",
            "app.unsupported",
            &[(
                "sdk",
                Field::Num(u64::from(facts.map_or(0, |facts| facts.sdk))),
            )],
        );
        refuse(load_settings(&folder).settings.language);
        return true;
    }
    // 2026-12-11 A7-4b (spec/04 §2.20, spec/15 §18 124): a reset a kill interrupted is finished
    // before the wallet opens the data folder (its kept names back in `v3`; never a wallet file).
    // 2026-12-13 A7-10 (§18 129 (7)): after the floor check, so a refused device moves no file;
    // before, first of all, before the data folder and the log were made.
    finish_resets(no_backup);
    start_screen(&folder);
    true
}

/// The interrupted resets' finish and its log line (2026-12-13 A7-10: moved out of [`start`] to
/// run after its floor check).
fn finish_resets(no_backup: &Path) {
    let (finished, unfinished) = crate::reset_move::finish_resets(&AndroidFiles, no_backup);
    if finished > 0 || unfinished > 0 {
        logging::warn(
            "storage",
            "reset.finished_at_start",
            &[
                ("finished", Field::Num(u64::from(finished))),
                ("failed", Field::Num(u64::from(unfinished))),
            ],
        );
    }
}

/// The refusal of an unsupported device (2026-12-13 A7-9, `crate::device::Refusal`): its screen
/// now, and the answers of later inputs ([`ui_input`] while no host was made).
static REFUSAL: Mutex<Option<crate::device::Refusal>> = Mutex::new(None);

fn refuse(lang: yw_core::lang::Lang) {
    let refusal = crate::device::Refusal::new(lang);
    let _ = BROKER.post_ui(UiKind::Model, &refusal.model());
    if let Ok(mut slot) = REFUSAL.lock() {
        *slot = Some(refusal);
    }
    logging::flush();
}

/// `settings.json` of the data folder (spec/04 §6.2), as Windows' `load_settings`: a missing file
/// is the defaults, an unreadable one the defaults with the whole-file banner.
fn load_settings(folder: &Path) -> SettingsLoad {
    let max = u64::try_from(settings::SETTINGS_MAX_BYTES).unwrap_or(65_536);
    match AndroidFiles.read_limited_no_follow(&folder.join(SETTINGS_NAME), max) {
        Ok(bytes) => settings::load(Some(&bytes)),
        Err(FsError::NotFound) => settings::load(None),
        Err(_) => SettingsLoad {
            settings: Settings::default(),
            banners: vec![SETTINGS_NAME.to_owned()],
        },
    }
}

/// The screen host (2026-11-25 A2-6, `crate::ui_host`): made by the start input. Java sends every
/// screen input on its main thread; the lock keeps one input (and the effects it queued) whole.
static HOST: Mutex<Option<UiHost>> = Mutex::new(None);

/// A frame was lost on a worker thread (the events doorbell met a full UI queue that could not make
/// room): the next input on the main thread sends the screen's state again first (2026-11-25 A2-8).
static RESYNC_DUE: AtomicBool = AtomicBool::new(false);

/// The events doorbell (2026-11-25 A2-8; any thread, never the host's lock): the frame Java answers
/// with the events input.
fn ring_events() {
    if !BROKER.post_ui(UiKind::Other, EVENTS_FRAME) {
        RESYNC_DUE.store(true, Ordering::Release);
    }
}

/// Fingerprint unlock's platform (2026-12-04 A5-4, spec/15 §6): its prompt answers come back on
/// the key `queue` (`crate::bio`).
fn fingerprint(
    queue: Arc<yw_engine::events::KeyQueue>,
) -> Box<dyn yw_engine::workers::key::bio::BioPlatform> {
    Box::new(AndroidBio::new(
        SealedFiles::new(AndroidFiles, BrokerKey::new(&BROKER)),
        &BROKER,
        queue,
        crate::bio::boot_facts,
        crate::bio::sdk,
        crate::device::software_keys(),
    ))
}

/// The browser bridge of the started wallet (2026-12-05 A4-7, module doc): the dispatcher with
/// its read workers on the broker's HTTP, the wallet's browser half, and the document host over
/// the dispatcher's one connection (a failure to open it is a log line; the page's requests then
/// end by their deadlines in the bridge).
fn attach_browser(host: &mut UiHost, events: &Arc<EventQueue>, clock: &Arc<dyn Clock>) {
    // 2026-12-05 A4-7 review (spec/15 §18 105 (4)): the page reads' own broker queue, behind the
    // wallet's requests and at most two of Java's four HTTP places.
    let reads: Arc<dyn Transport> = Arc::new(HttpIo::pages(&BROKER, RPC_TIMEOUTS));
    let browser = BrowserUi::new(events, Some(reads), Arc::clone(clock));
    // 2026-12-05 A4-7 review (spec/05 §4.4 Android, spec/15 §18 105 (3)): a rejected approval's
    // origin gets 4001 without a window for the unlock cooldown's time (Windows sets none).
    browser
        .core
        .set_reject_cooldown(yw_engine::browser::UNLOCK_PROMPT_COOLDOWN_MS);
    start_reads(&browser);
    let doc = doc_host_on(&browser, clock);
    host.wallet_mut().browser_attached(browser, None);
    match doc {
        Some(doc) => host.attach_doc(doc),
        None => logging::warn("browser", "router.failed", &[]),
    }
}

/// Makes the wallet, its workers and the screen host on the started data folder, and posts the
/// first frames (module doc; 2026-11-25 A2-6, A2-8).
#[expect(
    clippy::too_many_lines,
    reason = "one start composition: the wallet's services are listed field by field (2026-12-08 A6-2 added `card_tap`, A6-3 the card source)"
)]
fn start_screen(folder: &Path) {
    let Some(store) = app_store() else {
        return;
    };
    // Windows `main.rs` step 5: settings.json and the sealed API keys.
    let loaded = load_settings(folder);
    logging::set_level(loaded.settings.log_level);
    let (apikeys, apikeys_unreadable) =
        yw_engine::app_store::load_sealed_keys(&store, &loaded.settings);
    let lang = loaded.settings.language;
    let clock: Arc<dyn Clock> = Arc::new(AndroidClock::new());
    let now = clock.now_ms();
    // 2026-12-09 A6-4 (spec/15 §10, §18 66, 116): the NFC signing switch the wallet keeps equal to
    // its sealed meta while unlocked, and the card source reads at each wait's start.
    let nfc = NfcSwitch::new();
    let wallet = Wallet::new(
        Box::new(store),
        Services {
            // 2026-12-12 A7-5 (spec/06 §9, spec/15 §12, §18 57, D8): the AI explanation over the
            // HTTPS lane, never a loopback endpoint (before, `None` for every endpoint: no
            // transport). The wallet calls it only for a worker start (the feature effectively
            // on) or a connection-test press.
            llm: crate::llm_io::factory(&BROKER),
            // 2026-12-11 A7-1 (spec/15 §12, spec/13 §4): the relay socket, the Verify client and
            // Java's P-256 check; the wallet starts the relay worker only unlocked with a project
            // id (before, `None`: no worker).
            walletconnect: Some(Box::new(crate::ws_io::AndroidWcPlatform::new(
                &BROKER,
                p256_verify,
            ))),
            ua_platform: "android",
            // 2026-11-28 (A3-7 review, spec/15 §8.5): every approval flow opens with the
            // "모두 본 뒤 arm" rule on and waits for the window's first display facts.
            seen_all: crate::ui_host::ANDROID_FLAGS.seen_all,
            biometrics: true,
            session_localhost: true,
            in_app_browser: true,
            // 2026-12-08 A6-3 (§18 114 (8)): the card source's own value, not a second fact.
            card_tap: crate::card_io::ONE_TAP,
            card_nfc: Some(nfc.clone()),
            // 2026-12-12 A7-5 (D8): `https://` AI endpoints only. Since the A7-5 review (the same
            // day) the screen flag's value, so the presets the screen hides and the endpoints the
            // wallet refuses are one rule (before, a second `false`; source check
            // `the_shell_takes_loopback_ai_from_the_screen_flags`).
            loopback_ai: crate::ui_host::ANDROID_FLAGS.loopback_ai,
        },
        false,
        loaded.settings,
        apikeys,
        Arc::clone(&clock),
        now,
    );
    // The host first: each finding is an entry with its drain (Windows `App::platform_note`).
    let mut host = UiHost::new(wallet).with_clip(&BROKER);
    if !loaded.banners.is_empty() {
        logging::warn(
            "app",
            "settings.invalid",
            &[("code", Field::Code(ErrorCode::App001))],
        );
        host.start_finding(PlatformNote::SettingsRefused(loaded.banners));
    }
    if apikeys_unreadable {
        logging::warn(
            "app",
            "apikeys.unreadable",
            &[("code", Field::Code(ErrorCode::Key001))],
        );
    }
    host.start_finding(PlatformNote::ApiKeys {
        readable: !apikeys_unreadable,
    });
    // Step 7: the workers.
    let events = Arc::new(EventQueue::new(Box::new(ring_events)));
    let queue = Arc::clone(&host.wallet().key_queue);
    let signal = Arc::clone(&host.wallet().lock_signal);
    let key_events = Arc::clone(&events);
    let key_clock = Arc::clone(&clock);
    let dir = folder.to_path_buf();
    let bio_queue = Arc::clone(&queue);
    // 2026-12-08 A6-3 (spec/15 §10): the YubiKey over Java's USB transport. NFC stays off until
    // A6-4's sealed switch (§18 66: NFC signing is off by default), so the wait never asks for it.
    // 2026-12-09 A6-4: a wait asks for NFC (and other readers) only while the switch is on.
    let card_stop = CardStop::new(Arc::clone(&queue));
    let key_thread = std::thread::Builder::new()
        .name("yw-key".to_owned())
        .spawn(move || {
            let deps = KeyDeps {
                platform: Box::new(platform().with_bio(fingerprint(bio_queue))),
                clock: Box::new(SharedClock(key_clock)),
                cards: Box::new(AndroidCards::new(&BROKER, card_stop, ALLOW_USB).with_nfc(nfc)),
            };
            run_key_worker(
                KeyWorker::new(&dir, deps),
                &queue,
                &|result| {
                    if key_events.push(UiEvent::Key(Box::new(result))).is_err() {
                        logging::warn("key", "E-APP-005", &[]);
                    }
                },
                &signal,
            );
        });
    let (rpc_tx, rpc_rx) = std::sync::mpsc::channel();
    let rpc_events = Arc::clone(&events);
    let rpc_clock = Arc::clone(&clock);
    let rpc_thread = std::thread::Builder::new()
        .name("yw-rpc".to_owned())
        .spawn(move || {
            // 2026-11-26 A3-2 (spec/15 §12): the HTTPS transport over the broker's HTTP lane, with
            // Windows' RPC timeouts (the total deadline is Rust's). Before, no transport: A2 had no
            // network permission (§18 42 N16), so every read failed as on a PC whose HTTPS client
            // could not start.
            let transport: Arc<dyn Transport> = Arc::new(HttpIo::new(&BROKER, RPC_TIMEOUTS));
            let worker = RpcWorker::new(
                Some(transport),
                Box::new(SharedClock(rpc_clock)),
                Limits::PRODUCTION,
            );
            run_rpc_worker(worker, &rpc_rx, &rpc_events);
        });
    if key_thread.is_err() || rpc_thread.is_err() {
        // E-APP-005's sibling on Windows is the start failure `THREADS_FAILED`; here the screen
        // stays `Starting` (no key worker answers) and the line says why.
        logging::warn("app", "threads.failed", &[]);
        return;
    }
    // 2026-12-05 A4-7: the browser bridge (module doc), before the vault's load as on Windows.
    attach_browser(&mut host, &events, &clock);
    host.wallet_mut().workers_attached(events, rpc_tx);
    // Step 8: the language, then the vault's load.
    host.wallet()
        .key(yw_engine::events::KeyJob::SetLanguage(lang));
    host.wallet().key(yw_engine::events::KeyJob::Load);
    let frames = host.start();
    post_frames(&mut host, frames);
    if let Ok(mut slot) = HOST.lock() {
        *slot = Some(host);
    }
}

/// The dispatcher's read workers (2026-12-05 A4-7; Windows `PipeHost::start`'s). They end with the
/// process (not joined).
fn start_reads(browser: &BrowserUi) {
    for index in 0..READ_WORKERS {
        let core = Arc::clone(&browser.core);
        let context = Arc::clone(&browser.reads);
        let started = std::thread::Builder::new()
            .name(format!("yw-read-{index}"))
            .spawn(move || run_worker(&core, &context));
        if started.is_err() {
            logging::warn("browser", "reads.failed", &[]);
        }
    }
}

/// The document host over one connection of `browser`'s dispatcher (2026-12-05 A4-7); `None` when
/// no identifier could be drawn.
fn doc_host_on(browser: &BrowserUi, clock: &Arc<dyn Clock>) -> Option<DocHost<CoreLink>> {
    let due = Arc::new(AtomicBool::new(false));
    let inbox = RouterInbox::new(doc_host::bell(Arc::clone(&due), ring_events));
    let link = CoreLink::open(Arc::clone(&browser.core), &inbox);
    let router = DocumentRouter::new(
        link,
        inbox,
        RouterConfig {
            extension_id: yw_engine::browser::pinned_extension_id()
                .unwrap_or_default()
                .to_owned(),
            clock: Arc::clone(clock),
            ids: os_ids(),
        },
    )?;
    Some(DocHost::new(router, due))
}

/// One page input from `call` (2026-12-05 A4-7, `crate::doc_host`): the document host takes it
/// under the host lock; the texts for the pages go out. One `page.refused` line (no bytes) for
/// an input that is no page input.
pub(crate) fn page_input(bytes: &[u8]) {
    let Ok(mut slot) = HOST.lock() else {
        return;
    };
    let Some(host) = slot.as_mut() else {
        return;
    };
    resync_if_due(host);
    if !host.on_page_input(bytes) {
        logging::warn("browser", "page.refused", &[]);
    }
    // 2026-12-05 A4-7 review: the frames of the idle check and of the events drained in the same
    // entry (`UiHost::on_page_input`: a lock, a window the page cancel closed).
    let frames = host.take_frames();
    post_frames(host, frames);
    post_pages(host);
}

/// Posts the texts the document host made for `:browser`'s pages (2026-12-05 A4-7); a full page
/// lane drops the rest with one line (their count).
fn post_pages(host: &mut UiHost) {
    let mut dropped = 0_u64;
    for reply in host.take_page_out() {
        if !BROKER.post_page(reply.link, reply.tab, reply.generation, &reply.text) {
            dropped = dropped.saturating_add(1);
        }
    }
    if dropped > 0 {
        logging::warn("browser", "page.dropped", &[("n", Field::Num(dropped))]);
    }
}

/// One screen input from `call` (2026-11-25 A2-6): handed to the host, its frames
/// posted for `next`. An input that is no input is dropped with one `wire.refused` line (its kind
/// only, never its bytes).
pub(crate) fn ui_input(bytes: &[u8]) {
    let Ok(mut slot) = HOST.lock() else {
        return;
    };
    let Some(host) = slot.as_mut() else {
        // 2026-12-13 A7-9: an unsupported device's refusal screen answers the `front` alone.
        if let Ok(mut refused) = REFUSAL.lock()
            && let Some(refusal) = refused.as_mut()
        {
            for frame in refusal.input(bytes) {
                let _ = BROKER.post_ui(ui_host::ui_kind(&frame), &frame);
            }
        }
        return;
    };
    resync_if_due(host);
    match host.on_wire_input(bytes) {
        Ok((_outcome, frames)) => post_frames(host, frames),
        Err(error) => logging::warn(
            "ui",
            "wire.refused",
            &[("why", Field::Word(wire_word(error)))],
        ),
    }
    // 2026-12-11 A7-2 (spec/09 §2.6): a `-DeviceTest` build pairs with the lab's mock dApp link of
    // the file `devtest.wcpair`, as `연결` with it typed would (no pairing input before A7-3).
    #[cfg(yw_device_test)]
    if let Some(link) = crate::devtest::wc_pair_link() {
        let frames = host.devtest_pair(link);
        post_frames(host, frames);
    }
    // 2026-12-05 A4-7: an answer the entry gave a page (an approval's end, an events input).
    post_pages(host);
}

/// One `secretKey(field, codeUnit)` (2026-11-25 A2-7): the host feeds the open secret window it
/// names (`crate::secret_keys`); its frames are posted for `next`.
pub(crate) fn secret_key(field: i32, code_unit: i32) {
    let Ok(mut slot) = HOST.lock() else {
        return;
    };
    let Some(host) = slot.as_mut() else {
        return;
    };
    resync_if_due(host);
    let frames = host.on_secret_key(field, code_unit);
    post_frames(host, frames);
    post_pages(host);
}

/// The units a `secretFill(handle, …)` writes (2026-11-25 A2-7, `crate::secret_host`), a copy
/// wiped when dropped; `None` writes nothing.
pub(crate) fn secret_fill(handle: i64) -> Option<Zeroizing<Vec<u16>>> {
    let slot = HOST.lock().ok()?;
    slot.as_ref()?.secret_fill(handle)
}

/// The app language (`settings.language`; Korean before the start, spec/14 §1), for the main
/// screen's bands the facts input answers (2026-11-25 A2-8: before, always Korean).
pub(crate) fn language() -> yw_core::lang::Lang {
    HOST.lock()
        .ok()
        .and_then(|slot| slot.as_ref().map(|host| host.wallet().settings.language))
        .unwrap_or_default()
}

/// The screen's state again when the doorbell lost a frame (2026-11-25 A2-8, [`RESYNC_DUE`]).
fn resync_if_due(host: &mut UiHost) {
    if RESYNC_DUE.swap(false, Ordering::AcqRel) {
        logging::warn("ui", "ui.resync", &[]);
        for frame in host.resync() {
            let _ = BROKER.post_ui(ui_host::ui_kind(&frame), &frame);
        }
    }
}

/// Posts `frames` for `next`, in order. When the UI queue was full and could not make room it
/// dropped every waiting frame (`IoBroker::post_ui`, 2026-11-25 A2-6 review): the rest of the
/// batch is dropped too and the host's state is sent again (`UiHost::resync`), once.
///
/// 2026-12-05 A4-8 (spec/15 §7.4 `CONFIG`): then the in-app browser's settings and texts when
/// they changed since the last ones posted, or after a resync (`UiHost::take_browser_config`).
///
/// 2026-12-07 A4-11 (spec/15 §7.4): the settings go first as well, so a `b_open` of the same entry
/// (the first-run notice just acknowledged) reaches Java after the `b_config` that says so, and
/// `:browser` never starts with the acknowledgement missing; after a resync again (nothing when
/// unchanged). Before, only after the frames.
fn post_frames(host: &mut UiHost, frames: Vec<Vec<u8>>) {
    post_browser_config(host);
    for frame in frames {
        // 2026-12-11 A7-2 (spec/09 §2.6): a `-DeviceTest` build's `wc_keep` fault drops the end
        // of the short foreground service, so Java's own three-minute end can be seen.
        #[cfg(yw_device_test)]
        if crate::devtest::keeps_service(&frame) {
            continue;
        }
        if !BROKER.post_ui(ui_host::ui_kind(&frame), &frame) {
            logging::warn("ui", "ui.resync", &[]);
            for frame in host.resync() {
                let _ = BROKER.post_ui(ui_host::ui_kind(&frame), &frame);
            }
            break;
        }
    }
    post_browser_config(host);
}

/// The in-app browser's settings and texts when they changed (`UiHost::take_browser_config`).
fn post_browser_config(host: &mut UiHost) {
    if let Some(config) = host.take_browser_config()
        && !BROKER.post_ui(ui_host::ui_kind(&config), &config)
    {
        // Not queued: sent again after the next entry.
        host.forget_browser_config();
    }
}

const fn wire_word(error: WireError) -> &'static str {
    match error {
        WireError::TooLarge => "too_large",
        WireError::Json => "json",
        WireError::Shape => "shape",
    }
}

/// Before an Argon2-bound vault call (module doc; spec/15 §5.3): the memory facts and the gate. A
/// refusal is `VaultError::OutOfMemory` (spec/04 E-VLT-007) with one `kdf.refused` line. A call
/// that runs Argon2 twice (the password change, a `.prev` recovery from `Locked`) takes the same
/// check here and the purge and the check again between its runs ([`argon2_between`]; 2026-11-27
/// A3-4, D9, spec/15 §5.3 (나): before, A2 refused it with `why=two_runs`, the margin having been
/// measured for one run only).
fn argon2_gate(runs: KdfRuns) -> Result<(), VaultError> {
    let _ = runs;
    kdf_gate::before(memory_facts(&BROKER, FACTS_TIMEOUT)).map_err(|why| {
        logging::warn("kdf", "kdf.refused", &[("why", Field::Word(why.word()))]);
        VaultError::OutOfMemory
    })
}

/// Between the two Argon2 runs of one vault call (2026-11-27 A3-4, D9, spec/15 §5.3 (나); yw-core
/// `vault::BetweenRuns`, called after the first run's memory was zeroed and freed and before the
/// vault writes anything): `mallopt(M_PURGE)`, then the memory facts and the gate again. A failed
/// purge (`purge.failed`, no facts asked) or a refusal ends the call with
/// `VaultError::OutOfMemory` (E-VLT-007) and one `kdf.refused … step=between` line; the vault has
/// written nothing and the old password still works. A `-DeviceTest` build can force the refusal
/// (`crate::devtest::refuse_between`, spec/09 §2.6).
fn argon2_between() -> Result<(), VaultError> {
    let refused = |why: &'static str| {
        logging::warn(
            "kdf",
            "kdf.refused",
            &[("why", Field::Word(why)), ("step", Field::Word("between"))],
        );
        VaultError::OutOfMemory
    };
    #[cfg(yw_device_test)]
    if crate::devtest::refuse_between() {
        return Err(refused("devtest"));
    }
    let purged = crate::purge::purge();
    if !purged {
        logging::warn("kdf", "purge.failed", &[]);
    }
    let facts = if purged {
        memory_facts(&BROKER, FACTS_TIMEOUT)
    } else {
        None
    };
    kdf_gate::between(purged, facts).map_err(|why| refused(why.word()))
}

/// Right after an Argon2-bound vault call, whatever its result: `mallopt(M_PURGE)`, one
/// `purge.failed` line when it fails (spec/15 §5.3).
fn argon2_done() {
    if !crate::purge::purge() {
        logging::warn("kdf", "purge.failed", &[]);
    }
}
