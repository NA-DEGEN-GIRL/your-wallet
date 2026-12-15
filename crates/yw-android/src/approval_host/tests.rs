//! The approval host on the gate's Windows build (2026-11-28 A3-8, spec/15 §8): a wallet with no
//! workers whose app `HyperCore` transfer is ready without one, driven through the screen host as
//! Java's approval window would drive it (facts in, frames out), on a test clock that is both the
//! wallet's and the uptime.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use yw_core::bip32::path::AccountIndex;
use yw_core::evm::address::parse_address;
use yw_core::hypercore::display::HcRecipient;
use yw_core::hypercore::{HcAction, HcNetwork, HcPayload};
use yw_core::vault::{EvmKeySource, FileKind};
use yw_engine::apikeys::ApiKeys;
use yw_engine::app_store::{AppStore, SealedRead};
use yw_engine::approval::QueueSource;
use yw_engine::approval::flow::ShownId;
use yw_engine::effect::Effect;
use yw_engine::secret::{SecretEffect, SecretKind};
use yw_engine::services::Services;
use yw_engine::settings::Settings;
use yw_engine::testkit::{FlowTestExt, RecordingShell, Schedule, WalletTestExt};
use yw_engine::wallet::app_evm::QueuedItem;
use yw_engine::wallet::app_hypercore::HcApprovalItem;
use yw_engine::wallet::lock::LockReason;
use yw_engine::wallet::{AppMode, Screen, Wallet};
use yw_json::Value;
use yw_platform::clock::Clock;

use crate::approval_input::{Frame, Hit, HitMap, Rect};
use crate::ui_host::UiHost;

// 2026-12-12 A7-5: the AI explanation's panel (spec/06 D21, spec/15 §8.5).
mod ai;

const ACCOUNT_A: &str = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";
const ACCOUNT_B: &str = "0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0";

/// The wallet's clock, moved with the uptime.
#[derive(Debug, Default)]
struct ManualClock(AtomicU64);

impl Clock for ManualClock {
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

/// An unlocked wallet with no workers on `clock` (Android: `touch_approval`).
fn wallet_on(clock: &Arc<ManualClock>) -> Wallet {
    let shared: Arc<dyn Clock> = Arc::clone(clock) as _;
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
        shared,
        clock.now_ms(),
    );
    wallet.mode = AppMode::Unlocked {
        alt_passphrase: false,
    };
    wallet.screen = Screen::Main;
    wallet
}

/// A `HyperCore` USD transfer of the app (ready without a worker); High risk (H03) when the
/// recipient looks like a known one.
fn hypercore_item(wallet: &Wallet, look_alike: bool) -> QueuedItem {
    let action = HcAction::new(
        HcNetwork::Testnet,
        wallet.clock.now_unix_ms(),
        HcPayload::UsdSend {
            destination: parse_address(ACCOUNT_B).unwrap(),
            amount: "1".to_owned(),
        },
    );
    QueuedItem::HyperCore(Box::new(HcApprovalItem {
        action,
        account: parse_address(ACCOUNT_A).unwrap(),
        signer: EvmKeySource::Derived(AccountIndex::ZERO),
        token: None,
        recipient: HcRecipient {
            notes: Vec::new(),
            look_alike,
            not_in_book: true,
        },
    }))
}

fn ask(wallet: &mut Wallet) {
    ask_item(wallet, false);
}

fn ask_item(wallet: &mut Wallet, high: bool) {
    let item = hypercore_item(wallet, high);
    wallet.evm.queue.enqueue(QueueSource::App, item).unwrap();
    wallet.show_next_approval();
}

/// The approval state a scenario ends in (names and counts only), as the engine's
/// `tests/approval_flow.rs` prints it.
fn state(wallet: &Wallet) -> String {
    format!(
        "mode={:?} screen={:?} shown={:?} unanswered={:?} queue={} kept={}",
        wallet.mode,
        wallet.screen,
        wallet
            .evm
            .approval
            .as_ref()
            .map(yw_engine::wallet::approval_flow::ApprovalFlow::shown),
        wallet.open_unanswered(),
        wallet.evm.queue.len(),
        wallet.after_open_steps().len(),
    )
}

/// The screen host and its clock, played as Java's approval window would.
struct Lab {
    host: UiHost,
    clock: Arc<ManualClock>,
    now: u64,
    win: u32,
    /// The window's width and its monospace `0`, pixels.
    width: i32,
    mono: i32,
    /// The transfer asked is High risk.
    high: bool,
}

impl Lab {
    fn new() -> Self {
        let clock = Arc::new(ManualClock::default());
        let mut lab = Self {
            host: UiHost::new(wallet_on(&clock)).with_uptime({
                let clock = Arc::clone(&clock);
                Arc::new(move || clock.now_ms())
            }),
            clock,
            now: 0,
            win: 0,
            width: 1_080,
            mono: 26,
            high: false,
        };
        lab.at(10_000);
        let _ = lab.host.start();
        lab
    }

    /// Both clocks at `ms`.
    fn at(&mut self, ms: u64) {
        self.now = ms;
        // The wallet's clock is also the uptime here (`UiHost::with_uptime`).
        self.clock.0.store(ms, Ordering::SeqCst);
    }

    fn later(&mut self, ms: u64) {
        self.at(self.now + ms);
    }

    fn send(&mut self, input: &str) -> Vec<String> {
        let (_, frames) = self.host.on_wire_input(input.as_bytes()).unwrap();
        texts(&frames)
    }

    fn wallet(&self) -> &Wallet {
        self.host.wallet()
    }

    fn shown(&self) -> Option<ShownId> {
        self.wallet()
            .evm
            .approval
            .as_ref()
            .map(yw_engine::wallet::approval_flow::ApprovalFlow::shown)
    }

    /// Queues the transfer and asks for its window; the frames of that entry.
    fn ask(&mut self) -> Vec<String> {
        let high = self.high;
        ask_item(self.host.wallet_mut(), high);
        self.host.drain();
        texts(&self.host.take_frames())
    }

    /// A ready of the next instance. Its device facts do not parse (the worst case's bands): only
    /// `device::tests` records facts in the process.
    fn ready_input(&mut self, shown: ShownId, height: i32) -> String {
        self.win += 1;
        format!(
            r#"{{"t":"a_ready","shown":{},"win":{},"w":{},"h":{height},"dens":2625,"font":1000,"mono":{},"sdk":"x","patch":"","adb":true,"adbw":true,"a11yn":0,"a11y":[]}}"#,
            shown.0, self.win, self.width, self.mono
        )
    }

    /// Answers every `a_chars` in `frames` (and the ones its answers lead to): each code point 24
    /// pixels, line height 60; the frames that came after.
    fn answer(&mut self, mut frames: Vec<String>) -> Vec<String> {
        let mut after = Vec::new();
        for _ in 0..8 {
            let asks: Vec<(u64, u64, usize)> =
                frames.iter().filter_map(|frame| chars_of(frame)).collect();
            after.extend(frames.clone());
            if asks.is_empty() {
                return after;
            }
            frames = Vec::new();
            for (win, req, count) in asks {
                let widths = vec!["24"; count].join(",");
                self.later(1);
                frames.extend(self.send(&format!(
                    r#"{{"t":"a_widths","win":{win},"req":{req},"h":60,"w":[{widths}]}}"#
                )));
            }
        }
        unreachable!("the widths never settled: {frames:?}");
    }

    /// The open window, ready and drawn, in front: the frames of the open.
    fn opened(&mut self, height: i32) -> Vec<String> {
        let asked = self.ask();
        let shown = self.shown().unwrap();
        assert!(
            asked.contains(&format!(r#"{{"t":"a_open","shown":{}}}"#, shown.0)),
            "{asked:?}"
        );
        self.later(100);
        let ready = self.ready_input(shown, height);
        let frames = self.send(&ready);
        let mut frames = self.answer(frames);
        let win = self.win;
        // 2026-12-03 A3-13f (spec/15 §8.2): facts that do not parse are watched, so the window is
        // covered until its listener's first `on` (as Java's on API 35+).
        self.later(5);
        let shown_whole = self.send(&format!(r#"{{"t":"a_present","win":{win},"e":"on"}}"#));
        frames.extend(self.answer(shown_whole));
        self.later(10);
        let _ = self.send(&format!(r#"{{"t":"a_life","win":{win},"e":"resume"}}"#));
        self.later(1);
        let _ = self.send(&format!(r#"{{"t":"a_life","win":{win},"e":"focus"}}"#));
        frames
    }

    fn map(&self) -> HitMap {
        self.host.approval().map().unwrap().clone()
    }

    fn zone(&self, hit: Hit) -> Option<(i32, i32)> {
        let map = self.map();
        map.zones.iter().find(|zone| zone.hit == hit).map(|zone| {
            let (cx, cy) = (
                i32::midpoint(zone.rect.left, zone.rect.right),
                i32::midpoint(zone.rect.top, zone.rect.bottom),
            );
            match zone.frame {
                Frame::Window => (cx, cy),
                Frame::Content => (cx + map.viewport.left, cy + map.viewport.top),
            }
        })
    }

    /// The 50 ms tick (Java answers the widths a new bar text asks for at once).
    fn tick(&mut self) -> Vec<String> {
        self.later(50);
        let (win, at) = (self.win, self.now);
        let frames = self.send(&format!(
            r#"{{"t":"a_tick","win":{win},"at":{at},"sent":{at}}}"#
        ));
        self.answer(frames)
    }

    fn touch_at(&mut self, action: i32, (x, y): (i32, i32), down: u64, flags: u32) -> Vec<String> {
        let (win, rev, at) = (self.win, self.map().rev, self.now);
        let frames = self.send(&format!(
            r#"{{"t":"a_touch","win":{win},"rev":{rev},"generic":false,"a":{action},"p":1,"s":[[{x},{y},{at}]],"down":{down},"sent":{at},"scroll":0,"flags":{flags},"src":4098,"tool":1,"focus":true}}"#
        ));
        self.answer(frames)
    }

    /// A clean tap on `hit`.
    fn tap(&mut self, hit: Hit) -> Vec<String> {
        let point = self.zone(hit).unwrap();
        self.later(5);
        let down = self.now;
        let mut frames = self.touch_at(0, point, down, 0);
        self.later(40);
        frames.extend(self.touch_at(1, point, down, 0));
        frames
    }

    fn key_jobs(&self) -> usize {
        self.wallet().key_queue.len()
    }
}

fn texts(frames: &[Vec<u8>]) -> Vec<String> {
    frames
        .iter()
        .map(|frame| String::from_utf8(frame.clone()).unwrap())
        .collect()
}

/// An `a_chars` frame's window, request and code point count.
fn chars_of(frame: &str) -> Option<(u64, u64, usize)> {
    if !frame.starts_with(r#"{"t":"a_chars","#) {
        return None;
    }
    let value = yw_json::parse(frame.as_bytes(), &yw_json::Limits::RESPONSE).ok()?;
    let object = value.as_object()?;
    Some((
        object.get("win")?.as_number()?.as_u64()?,
        object.get("req")?.as_number()?.as_u64()?,
        object.get("chars")?.as_str()?.chars().count(),
    ))
}

fn kinds(frames: &[String]) -> Vec<String> {
    frames
        .iter()
        .filter(|frame| frame.starts_with(r#"{"t":"a_"#))
        .map(|frame| {
            let value: Value =
                yw_json::parse(frame.as_bytes(), &yw_json::Limits::RESPONSE).unwrap();
            value
                .as_object()
                .and_then(|object| object.get("t"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        })
        .collect()
}

/// spec/15 §8.4 (D27, §18 76): an open waits while a secret window is asked or open and while the
/// app is in the background; nothing is answered while it waits; it is asked when they end.
#[test]
fn an_open_waits_for_a_secret_window_and_the_background() {
    let mut lab = Lab::new();
    // A secret window asked of Java.
    let serial = lab.host.wallet_mut().begin_secret(
        SecretKind::Unlock,
        yw_engine::wallet::Purpose::Unlock,
        false,
    );
    lab.host
        .wallet_mut()
        .emit(Effect::Secret(SecretEffect::OpenInput {
            serial,
            kind: SecretKind::Unlock,
            step: None,
            topmost: false,
            lang: yw_core::lang::Lang::Ko,
        }));
    lab.host.drain();
    let _ = lab.host.take_frames();
    assert!(lab.host.secret().asked_serial().is_some());
    let frames = lab.ask();
    assert!(!kinds(&frames).contains(&"a_open".to_owned()), "{frames:?}");
    // The secret window gets ready (open): the approval still waits.
    let _ = lab.send(&format!(
        r#"{{"t":"s_ready","serial":{serial},"win":1,"secure":true,"sdk":"x","patch":"","adb":true,"adbw":true,"a11yn":0,"a11y":[]}}"#
    ));
    assert_eq!(lab.host.secret().open_window(), Some((serial, 1)));
    assert!(!kinds(&frames).contains(&"a_open".to_owned()), "{frames:?}");
    let shown = lab.shown().unwrap();
    assert_eq!(lab.host.approval().state(), (Some(shown), None, None));
    assert_eq!(lab.wallet().open_unanswered(), Some(shown), "not answered");
    // Its 10 s never runs while it waits.
    lab.later(20_000);
    let frames = lab.send(r#"{"t":"tick"}"#);
    assert!(kinds(&frames).is_empty(), "{frames:?}");
    assert_eq!(lab.shown(), Some(shown));
    // The secret window ends: the open is asked.
    lab.host
        .wallet_mut()
        .emit(Effect::Secret(SecretEffect::Close { serial }));
    lab.host.drain();
    let frames = texts(&lab.host.take_frames());
    assert!(
        frames.contains(&format!(r#"{{"t":"a_open","shown":{}}}"#, shown.0)),
        "{frames:?}"
    );
    assert_eq!(lab.host.approval().state(), (None, Some(shown), None));

    // In the background: a new open waits for the front.
    let mut lab = Lab::new();
    // 2026-12-11 A7-4 review: an unlocked wallet's meta, so the background time is its default
    // minute (unlocked with no meta it is 0).
    lab.host.wallet_mut().meta = Some(yw_engine::meta::Meta::default());
    let _ = lab.send(r#"{"t":"life","e":"back"}"#);
    let frames = lab.ask();
    assert!(!kinds(&frames).contains(&"a_open".to_owned()), "{frames:?}");
    lab.later(1_000);
    let frames = lab.send(r#"{"t":"life","e":"front"}"#);
    assert!(kinds(&frames).contains(&"a_open".to_owned()), "{frames:?}");
}

/// The two-phase open: only a fresh ready of the asked window answers it (`Shown`, then the
/// display facts at once); a ready of another window or an instance not above every one seen
/// closes that instance alone; no ready in 10 s fails the open (E-APP-009, the item rejected).
#[test]
fn an_open_is_answered_only_by_its_ready() {
    let mut lab = Lab::new();
    let _ = lab.ask();
    let shown = lab.shown().unwrap();
    // A ready for another approval window: that instance closes, nothing is answered.
    lab.later(10);
    let other = lab.ready_input(ShownId(shown.0 + 1), 2_200);
    assert_eq!(lab.send(&other), [r#"{"t":"a_close_win","win":1}"#]);
    assert_eq!(lab.wallet().open_unanswered(), Some(shown));
    // A ready of an instance not above every one seen: refused too.
    lab.win = 0;
    let stale = lab.ready_input(shown, 2_200);
    assert_eq!(lab.send(&stale), [r#"{"t":"a_close_win","win":1}"#]);
    assert_eq!(lab.wallet().open_unanswered(), Some(shown));
    // The fresh one answers the open, then the first display facts (no other input before).
    let ready = lab.ready_input(shown, 2_200);
    let frames = lab.send(&ready);
    assert_eq!(lab.wallet().open_unanswered(), None, "answered");
    assert_eq!(lab.host.approval().state(), (None, None, Some((shown, 2))));
    let flow = lab.wallet().evm.approval.as_ref().unwrap();
    assert!(
        !flow.session().display_facts_pending(),
        "the display facts came with the ready"
    );
    assert!(kinds(&frames).contains(&"a_chars".to_owned()), "{frames:?}");
    // A second instance of the same window after it: closed alone, the open one stays.
    let again = lab.ready_input(shown, 2_200);
    assert_eq!(lab.send(&again), [r#"{"t":"a_close_win","win":3}"#]);
    assert_eq!(lab.host.approval().state(), (None, None, Some((shown, 2))));

    // No ready in 10 s.
    let mut lab = Lab::new();
    let _ = lab.ask();
    let shown = lab.shown().unwrap();
    lab.later(9_999);
    let _ = lab.send(r#"{"t":"tick"}"#);
    assert_eq!(lab.shown(), Some(shown));
    lab.later(1);
    let frames = lab.send(r#"{"t":"tick"}"#);
    assert!(
        frames.contains(&format!(r#"{{"t":"a_close","shown":{}}}"#, shown.0)),
        "{frames:?}"
    );
    assert_eq!(lab.shown(), None, "the open failed");
    assert_eq!(lab.wallet().evm.queue.len(), 0, "the item rejected");
    assert_eq!(lab.wallet().open_unanswered(), None);
    // Its late ready closes that instance.
    let late = lab.ready_input(shown, 2_200);
    assert_eq!(lab.send(&late), [r#"{"t":"a_close_win","win":1}"#]);
}

/// The window gone before its ready fails the open; gone after it is the close box (rejected).
#[test]
fn a_window_gone_fails_or_rejects() {
    let mut lab = Lab::new();
    let _ = lab.ask();
    let shown = lab.shown().unwrap();
    let frames = lab.send(&format!(r#"{{"t":"a_gone","shown":{},"win":1}}"#, shown.0));
    assert!(kinds(&frames).contains(&"a_close".to_owned()), "{frames:?}");
    assert_eq!(lab.shown(), None);
    assert_eq!(lab.wallet().evm.queue.len(), 0);

    let mut lab = Lab::new();
    let _ = lab.opened(20_000);
    let shown = lab.shown().unwrap();
    let jobs = lab.key_jobs();
    let win = lab.win;
    let _ = lab.send(&format!(
        r#"{{"t":"a_gone","shown":{},"win":{win}}}"#,
        shown.0
    ));
    assert_eq!(lab.shown(), None, "rejected");
    assert_eq!(lab.wallet().evm.queue.len(), 0);
    assert_eq!(lab.key_jobs(), jobs, "nothing signed");
    assert_eq!(lab.host.approval().state(), (None, None, None));
}

/// spec/15 §8.5, F-3: nothing is drawn before every width is known; the window is laid out with
/// the measured widths, every region has its lines, every text item fits the window's width (no
/// value cut), and a wrong answer is refused.
#[test]
fn the_layout_waits_for_its_widths() {
    let mut lab = Lab::new();
    let _ = lab.ask();
    let shown = lab.shown().unwrap();
    lab.later(10);
    let ready = lab.ready_input(shown, 2_200);
    let frames = lab.send(&ready);
    // Only an empty model (and an empty map: no touch acts) before the widths.
    for frame in frames
        .iter()
        .filter(|frame| frame.starts_with(r#"{"t":"a_model","#))
    {
        assert!(frame.contains(r#""items":[],"bar":[]"#), "{frame}");
    }
    assert!(
        lab.host
            .approval()
            .map()
            .is_none_or(|map| map.zones.is_empty())
    );
    // A wrong count is refused (nothing drawn).
    let (win, req, count) = frames.iter().find_map(|frame| chars_of(frame)).unwrap();
    let wrong = vec!["24"; count + 1].join(",");
    let refused = lab.send(&format!(
        r#"{{"t":"a_widths","win":{win},"req":{req},"h":60,"w":[{wrong}]}}"#
    ));
    assert!(
        !kinds(&refused).contains(&"a_model".to_owned()),
        "{refused:?}"
    );
    assert!(
        lab.host
            .approval()
            .map()
            .is_none_or(|map| map.zones.is_empty())
    );
    // The other roles answered right: the refused role is asked again (a new request) at the
    // next layout, and answered right the window is drawn.
    let others: Vec<String> = frames
        .iter()
        .filter(|frame| chars_of(frame).is_some_and(|(_, other, _)| other != req))
        .cloned()
        .collect();
    let frames = lab.answer(others);
    assert!(
        frames
            .iter()
            .filter_map(|frame| chars_of(frame))
            .any(|(_, again, _)| again > req + 4),
        "{frames:?}"
    );
    let models: Vec<&String> = frames
        .iter()
        .filter(|frame| frame.starts_with(r#"{"t":"a_model","#))
        .collect();
    assert!(!models.is_empty(), "{frames:?}");
    let map = lab.map();
    assert!(map.check());
    assert!(map.zones.iter().any(|zone| zone.hit == Hit::Approve));
    assert!(map.zones.iter().any(|zone| zone.hit == Hit::Reject));
    // `거부` bottom left, `승인` opposite (spec/15 §8.1).
    let rect = |hit| {
        map.zones
            .iter()
            .find(|zone| zone.hit == hit)
            .map(|zone| zone.rect)
            .unwrap()
    };
    let (reject, approve) = (rect(Hit::Reject), rect(Hit::Approve));
    assert!(reject.right <= approve.left && reject.top == approve.top);
    assert!(approve.bottom <= 2_200 && approve.top >= map.viewport.bottom);
    // Every text line fits: 24 px per code point from its x, inside the window.
    let model: Value = yw_json::parse(
        models[models.len() - 1].as_bytes(),
        &yw_json::Limits::RESPONSE,
    )
    .unwrap();
    let object = model.as_object().unwrap();
    for part in ["items", "bar", "top"] {
        for item in object.get(part).unwrap().as_array().unwrap() {
            let item = item.as_object().unwrap();
            if item.get("k").and_then(Value::as_str) != Some("text") {
                continue;
            }
            let x = item
                .get("x")
                .unwrap()
                .as_number()
                .unwrap()
                .as_i64()
                .unwrap();
            let line = item.get("s").unwrap().as_str().unwrap();
            let width = i64::try_from(line.chars().count()).unwrap() * 24;
            assert!(x >= 0 && x + width <= 1_080, "{part}: {line:?} at {x}");
        }
    }
}

/// A tap on `거부` rejects (nothing signed); an old revision's tap does nothing.
#[test]
fn a_tap_on_reject_rejects() {
    let mut lab = Lab::new();
    let _ = lab.opened(20_000);
    let jobs = lab.key_jobs();
    let point = lab.zone(Hit::Reject).unwrap();
    // A tap of an older revision: nothing.
    lab.later(5);
    let (win, rev, at) = (lab.win, lab.map().rev, lab.now);
    let old = rev - 1;
    for action in [0, 1] {
        let _ = lab.send(&format!(
            r#"{{"t":"a_touch","win":{win},"rev":{old},"generic":false,"a":{action},"p":1,"s":[[{},{},{at}]],"down":{at},"sent":{at},"scroll":0,"flags":0,"src":4098,"tool":1,"focus":true}}"#,
            point.0, point.1
        ));
    }
    assert!(lab.shown().is_some(), "an old revision's tap did nothing");
    let frames = lab.tap(Hit::Reject);
    assert_eq!(lab.shown(), None, "rejected");
    assert!(kinds(&frames).contains(&"a_close".to_owned()), "{frames:?}");
    assert_eq!(lab.wallet().evm.queue.len(), 0);
    assert_eq!(lab.key_jobs(), jobs, "nothing signed");
    // A later fact of that window closes it again (a lost close).
    lab.later(50);
    let at = lab.now;
    assert_eq!(
        lab.send(&format!(
            r#"{{"t":"a_tick","win":{win},"at":{at},"sent":{at}}}"#
        )),
        [format!(r#"{{"t":"a_close_win","win":{win}}}"#)]
    );
}

/// No scroll report is needed, even when content extends below the fold.
#[test]
fn a_touch_approves_only_after_arming_without_scroll() {
    let mut lab = Lab::new();
    let _ = lab.opened(20_000);
    let jobs = lab.key_jobs();
    let high = lab.map().high;
    if lab.zone(Hit::Ack).is_some() {
        let _ = lab.tap(Hit::Ack);
    }
    let started = lab.now;
    while lab.now < started + 950 {
        let _ = lab.tick();
        assert_eq!(lab.host.approval().armed_since(), None, "within the second");
    }
    for _ in 0..4 {
        let _ = lab.tick();
    }
    let armed = lab.host.approval().armed_since().unwrap();
    assert!(armed >= started + 1_000);
    // An obscured press does nothing; 2026-11-28 A5-1 (spec/15 §8.2): it also brings the overlay
    // band, a display change — a new layout, the arm starts again.
    let rev = lab.map().rev;
    lab.later(30);
    let down = lab.now;
    let point = lab.zone(Hit::Approve).unwrap();
    let frames = lab.touch_at(0, point, down, 1);
    let after = lab.answer(frames);
    assert!(
        after.iter().any(|frame| frame.contains("a_model")),
        "{after:?}"
    );
    lab.later(40);
    let _ = lab.touch_at(1, point, down, 1);
    assert!(lab.shown().is_some() && lab.key_jobs() == jobs, "obscured");
    assert!(lab.map().rev > rev, "laid out again with the overlay band");
    assert_eq!(
        lab.host.approval().armed_since(),
        None,
        "the arm starts again"
    );
    // Clean touch on the first pixel row of content.
    let viewport = lab.map().viewport;
    lab.later(5);
    let down = lab.now;
    let corner = (viewport.left + 1, viewport.top + 1);
    let _ = lab.touch_at(0, corner, down, 0);
    lab.later(40);
    let _ = lab.touch_at(1, corner, down, 0);
    if lab.zone(Hit::Ack).is_some() {
        let _ = lab.tap(Hit::Ack);
    }
    let point = lab.zone(Hit::Approve).unwrap();
    // Past the 1 s after any press, a clean one approves.
    for _ in 0..25 {
        let _ = lab.tick();
    }
    assert!(
        lab.host.approval().armed_since().is_some(),
        "armed again: {:?}",
        lab.host.approval().state()
    );
    lab.later(5);
    let down = lab.now;
    let _ = lab.touch_at(0, point, down, 0);
    if high {
        while lab.now < down + 2_050 {
            let _ = lab.tick();
        }
    }
    lab.later(40);
    let frames = lab.touch_at(1, point, down, 0);
    assert_eq!(lab.shown(), None, "approved: {frames:?}");
    assert_eq!(lab.key_jobs(), jobs + 1, "signed once");
    assert!(kinds(&frames).contains(&"a_close".to_owned()), "{frames:?}");
}

/// 2026-11-28 A5-1 (spec/15 §8.2, §8.3): the overlay band comes with the first obscured touch
/// only, and facts that give the same bands again change nothing (no new layout). Facts that
/// parse are not sent here (they would be recorded in the process; `device::tests` covers them).
#[test]
fn the_overlay_band_comes_once_and_equal_facts_change_nothing() {
    let mut lab = Lab::new();
    let _ = lab.opened(20_000);
    let win = lab.win;
    let rev = lab.map().rev;
    lab.later(1);
    let frames = lab.send(&format!(
        r#"{{"t":"a_facts","win":{win},"sdk":"x","patch":"","adb":true,"adbw":true,"a11yn":0,"a11y":[]}}"#
    ));
    assert!(
        !kinds(&frames).contains(&"a_model".to_owned()),
        "{frames:?}"
    );
    assert_eq!(lab.map().rev, rev);
    let point = lab.zone(Hit::Reject).unwrap();
    lab.later(5);
    let down = lab.now;
    let after = lab.touch_at(0, point, down, 2);
    assert!(
        after.iter().any(|frame| frame.contains("a_model")),
        "{after:?}"
    );
    let banded = lab.map().rev;
    assert!(banded > rev);
    // An obscured reject does not reject.
    lab.later(40);
    let _ = lab.touch_at(1, point, down, 2);
    assert!(lab.shown().is_some());
    // A second obscured touch lays nothing out again.
    let point = lab.zone(Hit::Reject).unwrap();
    lab.later(5);
    let down = lab.now;
    let _ = lab.touch_at(0, point, down, 1);
    assert_eq!(lab.map().rev, banded);
    lab.later(40);
    let _ = lab.touch_at(1, point, down, 1);
    assert!(lab.shown().is_some());
}

/// 2026-11-29 A5-1 review (spec/15 §8.2): the overlay band stays until the window closes — facts
/// that come after an obscured touch (as `a_facts` does on `onResume`) keep it, once, and lay
/// nothing out again; the whole model of a resync still has it once. (A host that dropped the
/// window's obscured mark on new facts failed this.)
#[test]
fn the_overlay_band_outlives_later_facts() {
    let overlay = yw_engine::protection::Band::Overlay
        .text(yw_core::lang::Lang::Ko)
        .into_owned();
    let models = |frames: &[String]| -> Vec<String> {
        frames
            .iter()
            // A drawn model (not the empty one a display change draws first).
            .filter(|frame| frame.contains(r#""t":"a_model""#) && !frame.contains(r#""top":[]"#))
            .cloned()
            .collect()
    };
    let mut lab = Lab::new();
    let opened = lab.opened(20_000);
    // 2026-12-03 A3-13f: the first models carry the band until the listener's `on` (the window
    // was not shown whole yet); the last one, after it, has none.
    assert!(
        models(&opened)
            .last()
            .is_some_and(|model| !model.contains(&overlay)),
        "no band before a touch once shown whole"
    );
    let win = lab.win;
    let point = lab.zone(Hit::Reject).unwrap();
    lab.later(5);
    let down = lab.now;
    let frames = lab.touch_at(0, point, down, 1);
    let drawn = models(&frames);
    assert!(!drawn.is_empty(), "{frames:?}");
    for model in &drawn {
        assert_eq!(model.matches(&overlay).count(), 1, "{model}");
    }
    lab.later(40);
    let _ = lab.touch_at(1, point, down, 1);
    let banded = lab.map().rev;
    for facts in [
        r#""sdk":"x","patch":"","adb":true,"adbw":true,"a11yn":0,"a11y":[]"#,
        r#""sdk":"y","patch":"2026-10-01","adb":false,"adbw":false,"a11yn":null,"a11y":[]"#,
    ] {
        lab.later(1);
        let frames = lab.send(&format!(r#"{{"t":"a_facts","win":{win},{facts}}}"#));
        assert!(
            !kinds(&frames).contains(&"a_model".to_owned()),
            "the band stays: {frames:?}"
        );
        assert_eq!(lab.map().rev, banded);
    }
    let resync = texts(&lab.host.resync());
    let frames = lab.answer(resync);
    let drawn = models(&frames);
    assert!(!drawn.is_empty(), "{frames:?}");
    for model in &drawn {
        assert_eq!(model.matches(&overlay).count(), 1, "{model}");
    }
    assert!(lab.shown().is_some());
}

/// A lock closes the window (spec/04 §3.7: rejected), and the resync names the windows that may
/// exist: the open one, then an asked one with its `a_open`, then none.
#[test]
fn a_lock_closes_and_the_resync_keeps_the_right_window() {
    let mut lab = Lab::new();
    let _ = lab.opened(20_000);
    let shown = lab.shown().unwrap();
    let win = lab.win;
    let frames = texts(&lab.host.resync());
    assert!(
        frames.contains(&format!(
            r#"{{"t":"a_keep","wins":[{{"shown":{},"win":{win}}}]}}"#,
            shown.0
        )),
        "{frames:?}"
    );
    assert!(
        kinds(&frames).contains(&"a_model".to_owned()),
        "the whole model again"
    );
    lab.host.lock(LockReason::Manual);
    let frames = texts(&lab.host.take_frames());
    assert!(
        frames.contains(&format!(r#"{{"t":"a_close","shown":{}}}"#, shown.0)),
        "{frames:?}"
    );
    assert_eq!(lab.host.approval().state(), (None, None, None));
    let frames = texts(&lab.host.resync());
    assert!(
        frames.contains(&r#"{"t":"a_keep","wins":[]}"#.to_owned()),
        "{frames:?}"
    );

    let mut lab = Lab::new();
    let _ = lab.ask();
    let shown = lab.shown().unwrap();
    let frames = texts(&lab.host.resync());
    let keep = format!(
        r#"{{"t":"a_keep","wins":[{{"shown":{},"win":0}}]}}"#,
        shown.0
    );
    let open = format!(r#"{{"t":"a_open","shown":{}}}"#, shown.0);
    let at = |frame: &String| frames.iter().position(|item| item == frame);
    assert!(at(&keep).is_some() && at(&keep) < at(&open), "{frames:?}");
}

/// spec/15 §8.4, §8.5: a display change is `Metrics` to the flow (a new view revision), the old
/// drawing is replaced by an empty one (a greater revision, no zone) until the new widths come,
/// then the window is drawn again.
#[test]
fn a_display_change_measures_again() {
    let mut lab = Lab::new();
    let _ = lab.opened(20_000);
    let before = lab.map();
    let view_rev = lab.wallet().evm.approval.as_ref().unwrap().paint().view_rev;
    let win = lab.win;
    lab.later(10);
    let frames = lab.send(&format!(
        r#"{{"t":"a_metrics","win":{win},"w":900,"h":20000,"dens":2625,"font":1300,"mono":30}}"#
    ));
    let empty = lab.map();
    assert!(
        empty.rev > before.rev && empty.zones.is_empty(),
        "{empty:?}"
    );
    assert_ne!(
        lab.wallet().evm.approval.as_ref().unwrap().paint().view_rev,
        view_rev,
        "a new view"
    );
    assert!(kinds(&frames).contains(&"a_chars".to_owned()), "{frames:?}");
    let frames = lab.answer(frames);
    assert!(kinds(&frames).contains(&"a_model".to_owned()), "{frames:?}");
    let after = lab.map();
    assert!(after.rev > empty.rev && !after.zones.is_empty());
}

/// The bar's countdown is an `a_bar` of the same revision (a model of the same revision only when
/// a new character's width came): the map, and a hold on it, stands.
#[test]
fn the_countdown_keeps_the_revision() {
    let mut lab = Lab::new();
    let _ = lab.opened(20_000);
    let rev = lab.map().rev;
    let mut bars = 0;
    for _ in 0..300 {
        let frames = lab.tick();
        for frame in frames
            .iter()
            .filter(|frame| frame.starts_with(r#"{"t":"a_model","#))
        {
            assert!(frame.contains(&format!(r#""rev":{rev},"#)), "{frame}");
        }
        bars += kinds(&frames)
            .iter()
            .filter(|kind| *kind == "a_bar")
            .count();
    }
    assert!(bars >= 2, "the seconds and the arm show in the bar");
    assert_eq!(lab.map().rev, rev);
}

/// 2026-11-30 (A3-13, spec/15 §8.5, §17 'A3-12 부분'): a new view replacing the one on the screen
/// starts at the top — an empty model goes before it even when every width is known, so Java's
/// scroll is 0 when the regions seen start over — while the countdown's bar does not. Before, the
/// new view kept the scroll and a person at the end read `끝까지 내려 보세요` with the regions not
/// seen again above.
#[test]
fn a_new_view_starts_at_the_top() {
    let mut lab = Lab::new();
    // A window tall enough for every zone (Java's scroll is not the host's to know: the empty
    // model is what puts it at the top).
    let _ = lab.opened(20_000);
    // `원본 데이터` opened and closed again: the engine makes a new view each time; the second
    // is the first view again, every width of which is known.
    let _ = lab.tap(Hit::Raw);
    let drawn = lab.map();
    let frames = lab.tap(Hit::Raw);
    assert!(
        frames.iter().all(|frame| chars_of(frame).is_none()),
        "no width was asked: {frames:?}"
    );
    let models: Vec<&String> = frames
        .iter()
        .filter(|frame| frame.starts_with(r#"{"t":"a_model","#))
        .collect();
    assert_eq!(models.len(), 2, "{frames:?}");
    assert!(models[0].contains(r#""content":0,"#) && models[0].contains(r#""items":[]"#));
    let map = lab.map();
    assert!(map.view_rev > drawn.view_rev && map.rev == drawn.rev + 2);
    assert!(models[0].contains(&format!(r#""rev":{},"#, drawn.rev + 1)));
    assert!(models[1].contains(&format!(r#""rev":{},"#, map.rev)));
    // The bar's countdown of the same view: no empty model.
    for _ in 0..30 {
        let frames = lab.tick();
        assert!(
            frames.iter().all(|frame| !frame.contains(r#""items":[]"#)),
            "{frames:?}"
        );
    }
}

/// The engine's Wallet-only scenarios (`yw-engine/tests/approval_flow.rs`) through this host give
/// the deferred schedule's outcomes: an open answered; an open and a lock in one entry make no
/// window (the open answered `Failed` after the batch); a lock closes the shown window.
#[test]
fn the_engine_scenarios_end_as_under_the_deferred_schedule() {
    // The reference: the recording shell, deferred.
    let reference = |steps: &dyn Fn(&mut Wallet, &mut RecordingShell)| {
        let clock = Arc::new(ManualClock::default());
        clock.0.store(10_000, Ordering::SeqCst);
        let mut wallet = wallet_on(&clock);
        let mut shell = RecordingShell::new(Schedule::Deferred);
        steps(&mut wallet, &mut shell);
        state(&wallet)
    };

    // An open answered.
    let mut lab = Lab::new();
    let _ = lab.opened(20_000);
    let expected = reference(&|wallet, shell| shell.entry(wallet, ask));
    assert_eq!(state(lab.wallet()), expected);

    // An open, then a lock, in one entry.
    let mut lab = Lab::new();
    ask(lab.host.wallet_mut());
    let vault_present = lab.host.wallet_mut().lock_steps(LockReason::Manual);
    lab.host.wallet_mut().lock_after_wait(vault_present);
    lab.host.drain();
    let frames = texts(&lab.host.take_frames());
    assert!(!kinds(&frames).contains(&"a_open".to_owned()), "{frames:?}");
    let expected = reference(&|wallet, shell| {
        shell.entry(wallet, |wallet| {
            ask(wallet);
            let vault_present = wallet.lock_steps(LockReason::Manual);
            wallet.lock_after_wait(vault_present);
        });
    });
    assert_eq!(state(lab.wallet()), expected);

    // A lock in a later entry.
    let mut lab = Lab::new();
    let _ = lab.opened(20_000);
    lab.host.lock(LockReason::Manual);
    let _ = lab.host.take_frames();
    let expected = reference(&|wallet, shell| {
        shell.entry(wallet, ask);
        shell.entry(wallet, |wallet| {
            let vault_present = wallet.lock_steps(LockReason::Manual);
            wallet.lock_after_wait(vault_present);
        });
    });
    assert_eq!(state(lab.wallet()), expected);
}

/// spec/15 §8.6 (i): the host reads the uptime once per step, under the host lock, in the fn that
/// sends what the map built; no frame of a window carries an `ApprovalInput`'s fields as such.
#[test]
fn no_frame_carries_a_secret_or_the_request_bytes() {
    let mut lab = Lab::new();
    let frames = lab.opened(20_000);
    for frame in &frames {
        assert!(!frame.contains("\"payload\""), "{frame}");
        assert!(!frame.contains("signature"), "{frame}");
    }
    // The model names no rectangle outside the window.
    let map = lab.map();
    for zone in &map.zones {
        if zone.frame == Frame::Window {
            assert!(zone.rect.right <= 1_080 && zone.rect.bottom <= 20_000);
        }
    }
    let _ = Rect::new(0, 0, 0, 0);
}

/// 2026-11-28 A3-8 review: a resync after the UI queue dropped the open window's `a_chars` asks
/// every missing width again with new requests, and answered, the window is drawn; an answer to a
/// request of before the resync does nothing. Before, the lost requests stayed asked and the
/// window stayed empty until its 120 s rejected it.
#[test]
fn a_resync_after_lost_widths_asks_again_and_draws() {
    let mut lab = Lab::new();
    let _ = lab.ask();
    let shown = lab.shown().unwrap();
    lab.later(10);
    let ready = lab.ready_input(shown, 20_000);
    let lost: Vec<(u64, u64, usize)> = lab
        .send(&ready)
        .iter()
        .filter_map(|frame| chars_of(frame))
        .collect();
    assert!(!lost.is_empty());
    let last_lost = lost.iter().map(|(_, req, _)| *req).max().unwrap();
    // The queue dropped them: the resync asks again.
    let frames = texts(&lab.host.resync());
    let asked: Vec<(u64, u64, usize)> = frames.iter().filter_map(|frame| chars_of(frame)).collect();
    assert!(!asked.is_empty(), "{frames:?}");
    assert!(
        asked.iter().all(|(_, req, _)| *req > last_lost),
        "{asked:?}"
    );
    // A late answer to a lost request draws nothing.
    let (win, req, count) = lost[0];
    let widths = vec!["24"; count].join(",");
    let late = lab.send(&format!(
        r#"{{"t":"a_widths","win":{win},"req":{req},"h":60,"w":[{widths}]}}"#
    ));
    assert!(
        late.iter().all(|frame| chars_of(frame).is_none())
            && !kinds(&late).contains(&"a_model".to_owned()),
        "{late:?}"
    );
    // The new ones answered: drawn.
    let frames = lab.answer(frames);
    assert!(kinds(&frames).contains(&"a_model".to_owned()), "{frames:?}");
    let map = lab.map();
    assert!(
        map.zones.iter().any(|zone| zone.hit == Hit::Approve),
        "{map:?}"
    );
    assert_eq!(
        lab.host.approval().state(),
        (None, None, Some((shown, lab.win)))
    );
}

/// 2026-11-28 A3-8 review (spec/15 §8.6 (d)): the arm counts only once the bar sent to Java was
/// laid out armed. An arm whose bar waits for widths leaves `armed_since` empty (Java still draws
/// the grey button) until those come and the armed bar goes out.
#[test]
fn an_arm_whose_bar_waits_for_widths_is_not_seen() {
    let mut lab = Lab::new();
    let _ = lab.opened(20_000);
    let started = lab.now;
    while lab.now < started + 900 {
        let _ = lab.tick();
    }
    assert_eq!(lab.host.approval().armed_since(), None);
    // Every width is needed again (as if never answered): the next bar waits for them.
    lab.host.approval_mut().forget_widths();
    let mut asked = Vec::new();
    while lab.now < started + 1_500 {
        lab.later(50);
        let (win, at) = (lab.win, lab.now);
        let frames = lab.send(&format!(
            r#"{{"t":"a_tick","win":{win},"at":{at},"sent":{at}}}"#
        ));
        assert!(
            !kinds(&frames).iter().any(|kind| kind == "a_bar"),
            "{frames:?}"
        );
        asked.extend(frames.into_iter().filter(|frame| chars_of(frame).is_some()));
        assert_eq!(lab.host.approval().armed_since(), None, "a grey button");
    }
    let now = lab.wallet().clock.now_ms();
    assert!(
        lab.wallet()
            .evm
            .approval
            .as_ref()
            .unwrap()
            .paint()
            .bar(now)
            .armed,
        "the flow is armed"
    );
    assert!(!asked.is_empty());
    let answered_at = lab.now;
    let _ = lab.answer(asked);
    let armed = lab.host.approval().armed_since().unwrap();
    assert!(armed > answered_at, "{armed} {answered_at}");
}

/// 2026-11-28 A3-8 review: the bar keeps room for the longest status it can show, so a High-risk
/// hold's seconds never grow it (the map, and so the hold, stands on every width) and the hold
/// approves. Before, the first time the status wrapped to a third line the revision rose and cut
/// the hold.
#[test]
fn a_high_risk_hold_keeps_the_revision_on_a_narrow_window() {
    for width in (280..=420).step_by(20).chain((480..=1_080).step_by(120)) {
        let mut lab = Lab::new();
        lab.high = true;
        lab.width = width;
        lab.mono = 2;
        let _ = lab.opened(20_000);
        assert!(lab.map().high, "{width}");
        let jobs = lab.key_jobs();
        let _ = lab.tap(Hit::Ack);
        for _ in 0..30 {
            let _ = lab.tick();
        }
        assert!(
            lab.host.approval().armed_since().is_some(),
            "{width}: armed"
        );
        let point = lab.zone(Hit::Approve).unwrap();
        let rev = lab.map().rev;
        lab.later(5);
        let down = lab.now;
        let _ = lab.touch_at(0, point, down, 0);
        while lab.now < down + 2_050 {
            let _ = lab.tick();
            assert_eq!(lab.map().rev, rev, "{width}: the hold moved the bar");
        }
        lab.later(40);
        let _ = lab.touch_at(1, point, down, 0);
        assert_eq!(lab.shown(), None, "{width}: approved");
        assert_eq!(lab.key_jobs(), jobs + 1, "{width}: signed once");
    }
}

/// 2026-11-28 A3-8 review (spec/15 §8.5): the window's width budget counts the code points whose
/// answers are on the way, over every role and every plan before the answers. Before, each role
/// was checked against the known widths alone (7 times 4 096 could be asked).
#[test]
fn the_width_budget_counts_what_is_on_the_way() {
    use std::collections::BTreeSet;

    use super::layout::{Missing, Role};
    use super::{CHARS_MAX, OpenWin};
    use crate::approval_wire::Metrics;

    let metrics = Metrics {
        width: 1_080,
        height: 2_200,
        density: 2_625,
        font: 1_000,
        mono: 26,
    };
    let mut open = OpenWin::new(
        ShownId(1),
        1,
        metrics,
        Vec::new(),
        crate::presentation::Presentation::Unwatched,
    );
    let many =
        |from: u32| -> BTreeSet<char> { (from..from + 3_000).filter_map(char::from_u32).collect() };
    let asked = |open: &OpenWin| -> usize { open.asks.iter().map(|ask| ask.chars.len()).sum() };
    let mut missing = Missing::default();
    missing.chars.insert(Role::Body, many(0x4E00));
    missing.chars.insert(Role::Bold, many(0x6000));
    let mut frames = Vec::new();
    open.ask(missing, &mut frames);
    assert_eq!(
        asked(&open),
        3_000,
        "one role: the other would pass the budget"
    );
    assert!(asked(&open) <= CHARS_MAX);
    // A second plan before the answers asks nothing past it either.
    let mut more = Missing::default();
    more.chars.insert(Role::Caption, many(0xAC00));
    open.ask(more, &mut frames);
    assert_eq!(asked(&open), 3_000);
}

/// 2026-11-28 A3-8 review (spec/15 §8.4, §18 76): a secret window opened after the `a_open`, or
/// the app gone to the background, holds the open again: the ready that comes meanwhile is not
/// taken (`a_close`, nothing answered, no 10 s), and the open is asked anew when it ends.
#[test]
fn a_ready_under_a_later_secret_window_or_the_background_waits_again() {
    let mut lab = Lab::new();
    let _ = lab.ask();
    let shown = lab.shown().unwrap();
    assert_eq!(lab.host.approval().state(), (None, Some(shown), None));
    // A secret window asked after the `a_open`.
    let serial = lab.host.wallet_mut().begin_secret(
        SecretKind::Unlock,
        yw_engine::wallet::Purpose::Unlock,
        false,
    );
    lab.host
        .wallet_mut()
        .emit(Effect::Secret(SecretEffect::OpenInput {
            serial,
            kind: SecretKind::Unlock,
            step: None,
            topmost: false,
            lang: yw_core::lang::Lang::Ko,
        }));
    lab.host.drain();
    let _ = lab.host.take_frames();
    // It gets ready (open) before the approval's ready comes.
    let _ = lab.send(&format!(
        r#"{{"t":"s_ready","serial":{serial},"win":1,"secure":true,"sdk":"x","patch":"","adb":true,"adbw":true,"a11yn":0,"a11y":[]}}"#
    ));
    assert_eq!(lab.host.secret().open_window(), Some((serial, 1)));
    lab.later(10);
    let ready = lab.ready_input(shown, 20_000);
    let frames = lab.send(&ready);
    assert!(
        frames.contains(&format!(r#"{{"t":"a_close","shown":{}}}"#, shown.0)),
        "{frames:?}"
    );
    assert_eq!(lab.host.approval().state(), (Some(shown), None, None));
    assert_eq!(lab.wallet().open_unanswered(), Some(shown), "not answered");
    lab.later(20_000);
    let _ = lab.send(r#"{"t":"tick"}"#);
    assert_eq!(lab.shown(), Some(shown), "no 10 s while it waits");
    // The secret window ends: asked anew, and its ready answers.
    lab.host
        .wallet_mut()
        .emit(Effect::Secret(SecretEffect::Close { serial }));
    lab.host.drain();
    let frames = texts(&lab.host.take_frames());
    assert!(
        frames.contains(&format!(r#"{{"t":"a_open","shown":{}}}"#, shown.0)),
        "{frames:?}"
    );
    let ready = lab.ready_input(shown, 20_000);
    let _ = lab.send(&ready);
    assert_eq!(lab.wallet().open_unanswered(), None, "answered");
    assert_eq!(
        lab.host.approval().state(),
        (None, None, Some((shown, lab.win)))
    );

    // The app goes to the background after the `a_open`.
    let mut lab = Lab::new();
    // 2026-12-11 A7-4 review: an unlocked wallet's meta, so the background time is its default
    // minute (unlocked with no meta it is 0).
    lab.host.wallet_mut().meta = Some(yw_engine::meta::Meta::default());
    let _ = lab.ask();
    let shown = lab.shown().unwrap();
    let _ = lab.send(r#"{"t":"life","e":"back"}"#);
    lab.later(10);
    let ready = lab.ready_input(shown, 20_000);
    let frames = lab.send(&ready);
    assert!(
        frames.contains(&format!(r#"{{"t":"a_close","shown":{}}}"#, shown.0)),
        "{frames:?}"
    );
    assert_eq!(lab.host.approval().state(), (Some(shown), None, None));
    lab.later(1_000);
    let frames = lab.send(r#"{"t":"life","e":"front"}"#);
    assert!(kinds(&frames).contains(&"a_open".to_owned()), "{frames:?}");
}

/// The approval window's trusted-presentation report (2026-12-03 A3-13f, spec/15 §8.2, §18 93).
fn present(lab: &mut Lab, word: &str) -> Vec<String> {
    let win = lab.win;
    lab.later(5);
    let frames = lab.send(&format!(r#"{{"t":"a_present","win":{win},"e":"{word}"}}"#));
    lab.answer(frames)
}

/// A press on `승인` held 2.7 s (long enough for High risk), then released.
fn hold_approve(lab: &mut Lab) -> Vec<String> {
    let point = lab.zone(Hit::Approve).unwrap();
    lab.later(5);
    let down = lab.now;
    let _ = lab.touch_at(0, point, down, 0);
    while lab.now < down + 2_700 {
        let _ = lab.tick();
    }
    lab.later(40);
    lab.touch_at(1, point, down, 0)
}

/// Ticks until an `on` after an `off` settled (2026-12-03 A3-13f review, `SETTLE_MS`): the frames
/// of the ticks that showed the window; before them the same map, every model drawn (the
/// countdown's) still with the overlay band, and no arm.
fn settle(lab: &mut Lab) -> Vec<String> {
    let overlay = overlay_text();
    let rev = lab.map().rev;
    let from = lab.now;
    while lab.now < from + crate::presentation::SETTLE_MS - 50 {
        let frames = lab.tick();
        assert!(
            drawn_models(&frames)
                .iter()
                .all(|model| model.contains(&overlay)),
            "{frames:?}"
        );
        assert_eq!(lab.map().rev, rev, "not shown before the settle");
        assert_eq!(lab.host.approval().armed_since(), None);
    }
    let mut frames = Vec::new();
    for _ in 0..3 {
        frames.extend(lab.tick());
    }
    assert!(lab.map().rev > rev, "shown after the settle");
    frames
}

/// Past the 1 s: the window arms (a checkbox ticked first when it has one).
fn ack_and_wait(lab: &mut Lab) {
    if lab.zone(Hit::Ack).is_some() {
        let _ = lab.tap(Hit::Ack);
    }
    for _ in 0..25 {
        let _ = lab.tick();
    }
}

fn overlay_text() -> String {
    yw_engine::protection::Band::Overlay
        .text(yw_core::lang::Lang::Ko)
        .into_owned()
}

/// A drawn model (not the empty one a display change draws first).
fn drawn_models(frames: &[String]) -> Vec<String> {
    frames
        .iter()
        .filter(|frame| frame.contains(r#""t":"a_model""#) && !frame.contains(r#""top":[]"#))
        .cloned()
        .collect()
}

/// 2026-12-03 A3-13f (spec/15 §8.2, §18 93): a window the listener reports not shown whole (a
/// picture-in-picture window over a part of it) is covered — the overlay band, out of the
/// foreground: no arm, no approve (a 2.7 s hold on `승인`), no reject tap, shown
/// whole again, the band goes and the arm start again; then a clean press
/// approves once.
#[test]
fn a_window_not_shown_whole_never_approves_and_arms_again_when_shown() {
    let overlay = overlay_text();
    let mut lab = Lab::new();
    let _ = lab.opened(20_000);
    let jobs = lab.key_jobs();
    ack_and_wait(&mut lab);
    assert!(
        lab.host.approval().armed_since().is_some(),
        "armed while shown whole"
    );
    let rev = lab.map().rev;
    let frames = present(&mut lab, "off");
    let drawn = drawn_models(&frames);
    assert!(
        !drawn.is_empty()
            && drawn
                .iter()
                .all(|model| model.matches(&overlay).count() == 1),
        "{frames:?}"
    );
    assert!(lab.map().rev > rev, "laid out again with the band");
    assert_eq!(lab.host.approval().armed_since(), None, "not armed");
    // Covered: the 1 s and more, a long hold and a reject tap do nothing.
    ack_and_wait(&mut lab);
    for _ in 0..20 {
        let _ = lab.tick();
    }
    assert_eq!(
        lab.host.approval().armed_since(),
        None,
        "never armed covered"
    );
    let _ = hold_approve(&mut lab);
    assert!(
        lab.shown().is_some() && lab.key_jobs() == jobs,
        "no approval"
    );
    let _ = lab.tap(Hit::Reject);
    assert!(lab.shown().is_some(), "no reject tap either");
    // The same report again changes nothing.
    let covered = lab.map().rev;
    let frames = present(&mut lab, "off");
    assert!(drawn_models(&frames).is_empty(), "{frames:?}");
    assert_eq!(lab.map().rev, covered);
    // Shown whole again: the `on` settles first (2026-12-03 A3-13f review: still covered, nothing
    // drawn again); then the band goes, and the arm delay restarts.
    let frames = present(&mut lab, "on");
    assert!(
        drawn_models(&frames)
            .iter()
            .all(|model| model.contains(&overlay)),
        "settling: {frames:?}"
    );
    assert_eq!(lab.map().rev, covered);
    let frames = settle(&mut lab);
    let drawn = drawn_models(&frames);
    assert!(
        !drawn.is_empty() && drawn.iter().all(|model| !model.contains(&overlay)),
        "{frames:?}"
    );
    assert!(lab.map().rev > covered);
    assert_eq!(lab.host.approval().armed_since(), None, "re-arming");
    ack_and_wait(&mut lab);
    assert!(lab.host.approval().armed_since().is_some(), "armed again");
    let frames = hold_approve(&mut lab);
    assert_eq!(lab.shown(), None, "approved: {frames:?}");
    assert_eq!(lab.key_jobs(), jobs + 1, "signed once");
}

/// 2026-12-03 A3-13f review (spec/15 §8.2, §18 93): after an obscured touch the overlay band
/// stays, so a later `off` and `on` change no band — each is still a display change: a new map,
/// no arm until the delay has elapsed. (Before, both kept the map,
/// the checkbox, and the window armed 1 s after the `on`.)
#[test]
fn off_and_on_after_an_obscured_touch_are_display_changes() {
    let mut lab = Lab::new();
    let _ = lab.opened(20_000);
    let jobs = lab.key_jobs();
    // An obscured tap on `거부` (it does not reject) brings the band.
    let point = lab.zone(Hit::Reject).unwrap();
    lab.later(5);
    let down = lab.now;
    let _ = lab.touch_at(0, point, down, 1);
    lab.later(40);
    let _ = lab.touch_at(1, point, down, 1);
    assert!(lab.shown().is_some());
    // A clean touch on the content's first pixel row, then past the 1 s: armed.
    let viewport = lab.map().viewport;
    let corner = (viewport.left + 1, viewport.top + 1);
    lab.later(5);
    let down = lab.now;
    let _ = lab.touch_at(0, corner, down, 0);
    lab.later(40);
    let _ = lab.touch_at(1, corner, down, 0);
    ack_and_wait(&mut lab);
    assert!(lab.host.approval().armed_since().is_some(), "armed");
    let armed_rev = lab.map().rev;
    let _ = present(&mut lab, "off");
    for _ in 0..10 {
        let _ = lab.tick();
    }
    let covered_rev = lab.map().rev;
    assert!(covered_rev > armed_rev, "off: laid out again");
    assert_eq!(lab.host.approval().armed_since(), None, "off: not armed");
    let _ = present(&mut lab, "on");
    let _ = settle(&mut lab);
    assert!(lab.map().rev > covered_rev, "on: laid out again");
    assert_eq!(lab.host.approval().armed_since(), None, "re-arming");
    ack_and_wait(&mut lab);
    assert!(lab.host.approval().armed_since().is_some(), "armed again");
    let frames = hold_approve(&mut lab);
    assert_eq!(lab.shown(), None, "approved: {frames:?}");
    assert_eq!(lab.key_jobs(), jobs + 1, "signed once");
}

/// 2026-12-03 A3-13f review (spec/15 §8.2, §18 93): the measured picture-in-picture entry on API
/// 37 — `off` at the launch, then `on` for up to 1.9 s while the system's enter overlay lies over
/// the window, then `off` — never shows the window: the `on` only settles, so nothing is drawn
/// again, nothing arms and a long hold on `승인` does nothing.
#[test]
fn a_short_on_after_an_off_never_shows_the_window() {
    let mut lab = Lab::new();
    let _ = lab.opened(20_000);
    let jobs = lab.key_jobs();
    ack_and_wait(&mut lab);
    assert!(lab.host.approval().armed_since().is_some(), "armed");
    let _ = present(&mut lab, "off");
    for _ in 0..10 {
        let _ = lab.tick();
    }
    let covered = lab.map().rev;
    let overlay = overlay_text();
    let frames = present(&mut lab, "on");
    assert!(
        drawn_models(&frames)
            .iter()
            .all(|model| model.contains(&overlay)),
        "{frames:?}"
    );
    let on_at = lab.now;
    let _ = hold_approve(&mut lab);
    assert!(
        lab.shown().is_some() && lab.key_jobs() == jobs,
        "no approval"
    );
    while lab.now < on_at + 1_900 {
        let _ = lab.tick();
    }
    assert_eq!(lab.map().rev, covered, "never shown");
    assert_eq!(lab.host.approval().armed_since(), None);
    let frames = present(&mut lab, "off");
    assert!(
        drawn_models(&frames)
            .iter()
            .all(|model| model.contains(&overlay)),
        "{frames:?}"
    );
    for _ in 0..80 {
        let _ = lab.tick();
    }
    assert_eq!(lab.map().rev, covered, "an off ends the settle");
    assert_eq!(lab.host.approval().armed_since(), None);
    // Gone for good: settles, then the arm, then one approval.
    let _ = present(&mut lab, "on");
    let _ = settle(&mut lab);
    ack_and_wait(&mut lab);
    assert!(lab.host.approval().armed_since().is_some(), "armed again");
    let _ = hold_approve(&mut lab);
    assert_eq!(lab.shown(), None);
    assert_eq!(lab.key_jobs(), jobs + 1);
}

/// 2026-12-03 A3-13f: before the listener's first `on` the window is covered from the start (a
/// picture-in-picture window open before it); the `on` lets it arm as usual.
#[test]
fn a_window_is_covered_until_its_first_on() {
    let overlay = overlay_text();
    let mut lab = Lab::new();
    let _ = lab.ask();
    let shown = lab.shown().unwrap();
    lab.later(100);
    let ready = lab.ready_input(shown, 20_000);
    let frames = lab.send(&ready);
    let frames = lab.answer(frames);
    let drawn = drawn_models(&frames);
    assert!(
        !drawn.is_empty()
            && drawn
                .iter()
                .all(|model| model.matches(&overlay).count() == 1),
        "{frames:?}"
    );
    let win = lab.win;
    for life in ["resume", "focus"] {
        lab.later(5);
        let _ = lab.send(&format!(r#"{{"t":"a_life","win":{win},"e":"{life}"}}"#));
    }
    let jobs = lab.key_jobs();
    ack_and_wait(&mut lab);
    for _ in 0..20 {
        let _ = lab.tick();
    }
    assert_eq!(lab.host.approval().armed_since(), None, "never reported");
    let _ = hold_approve(&mut lab);
    assert!(lab.shown().is_some() && lab.key_jobs() == jobs);
    let _ = present(&mut lab, "on");
    ack_and_wait(&mut lab);
    assert!(
        lab.host.approval().armed_since().is_some(),
        "armed once shown"
    );
    let _ = hold_approve(&mut lab);
    assert_eq!(lab.shown(), None);
    assert_eq!(lab.key_jobs(), jobs + 1);
}

/// 2026-12-03 A3-13f: a listener that could not be registered covers the window for good (a later
/// `on` does not show it); Back still rejects. A report of a window the host does not hold closes
/// that window and changes nothing.
#[test]
fn a_register_failure_covers_for_good_and_a_stale_report_closes_its_window() {
    let overlay = overlay_text();
    let mut lab = Lab::new();
    let _ = lab.opened(20_000);
    let jobs = lab.key_jobs();
    let win = lab.win;
    let rev = lab.map().rev;
    lab.later(5);
    let frames = lab.send(&format!(
        r#"{{"t":"a_present","win":{},"e":"on"}}"#,
        win + 1
    ));
    assert!(
        frames.contains(&format!(r#"{{"t":"a_close_win","win":{}}}"#, win + 1)),
        "{frames:?}"
    );
    assert_eq!(lab.map().rev, rev);
    let frames = present(&mut lab, "fail");
    assert!(
        drawn_models(&frames)
            .iter()
            .all(|model| model.matches(&overlay).count() == 1),
        "{frames:?}"
    );
    let failed = lab.map().rev;
    assert!(failed > rev);
    let frames = present(&mut lab, "on");
    assert!(drawn_models(&frames).is_empty(), "{frames:?}");
    assert_eq!(lab.map().rev, failed);
    ack_and_wait(&mut lab);
    assert_eq!(lab.host.approval().armed_since(), None);
    let _ = hold_approve(&mut lab);
    assert!(lab.shown().is_some() && lab.key_jobs() == jobs);
    lab.later(5);
    let _ = lab.send(&format!(r#"{{"t":"a_back","win":{win}}}"#));
    assert_eq!(lab.shown(), None, "Back rejects");
    assert_eq!(lab.key_jobs(), jobs);
}

/// 2026-12-03 A3-13f: below API 35 nothing changes (no listener, no band, the foreground as
/// before); from API 35 the window starts covered.
#[test]
fn below_api_35_a_window_is_not_watched() {
    use super::OpenWin;
    use crate::approval_input::Life;
    use crate::approval_wire::Metrics;
    use crate::presentation::Presentation;
    use yw_engine::protection::Band;

    let metrics = Metrics {
        width: 1_080,
        height: 2_200,
        density: 2_625,
        font: 1_000,
        mono: 26,
    };
    let activated = |open: &mut OpenWin| {
        let mut inputs = open.touch.life(Life::Resumed);
        inputs.extend(open.touch.life(Life::FocusGained));
        format!("{inputs:?}").contains("Activated")
    };
    let mut below = OpenWin::new(
        ShownId(1),
        1,
        metrics,
        vec![Band::TestBuild],
        Presentation::Unwatched,
    );
    assert_eq!(below.bands, [Band::TestBuild]);
    assert!(activated(&mut below));
    assert!(below.touch.foreground());
    let mut watched = OpenWin::new(
        ShownId(2),
        2,
        metrics,
        vec![Band::TestBuild],
        Presentation::Waiting,
    );
    assert_eq!(watched.bands, [Band::TestBuild, Band::Overlay]);
    assert!(!activated(&mut watched));
    assert!(!watched.touch.foreground());
    let shown = watched.touch.presentation(true);
    assert!(format!("{shown:?}").contains("Activated"), "{shown:?}");
}

/// 2026-12-04 A5-6 (spec/15 §9.1): a screenshot or recording signal brings its band (after every
/// other band) and, as every band change, is a display change: the arm starts
/// again. The same signal again changes nothing; another window's is no signal. The model names
/// the reject region (the one node an accessibility service may act on, as Back).
#[test]
fn a_capture_signal_bands_and_is_a_display_change() {
    use yw_engine::protection::Band;
    let mut lab = Lab::new();
    let frames = lab.opened(20_000);
    let model = drawn_models(&frames).pop().unwrap();
    let reject = lab
        .map()
        .zones
        .iter()
        .find(|zone| zone.hit == Hit::Reject)
        .map(|zone| zone.rect)
        .unwrap();
    assert!(
        model.contains(&format!(
            r#""reject":[{},{},{},{}]"#,
            reject.left, reject.top, reject.right, reject.bottom
        )),
        "{model}"
    );
    ack_and_wait(&mut lab);
    assert!(lab.host.approval().armed_since().is_some());
    let before = lab.map().rev;
    let win = lab.win;
    lab.later(5);
    let frames = lab.send(&format!(r#"{{"t":"a_capture","win":{win},"e":"shot"}}"#));
    let frames = lab.answer(frames);
    // A band's first sentence (the model breaks its lines).
    let first = |band: Band| {
        band.text(yw_core::lang::Lang::Ko)
            .split('.')
            .next()
            .unwrap()
            .to_owned()
    };
    let captured = first(Band::Captured);
    let model = drawn_models(&frames).pop().unwrap();
    assert!(model.contains(&captured), "{model}");
    assert!(lab.map().rev > before);
    assert_eq!(
        lab.host.approval().armed_since(),
        None,
        "the arm starts again"
    );
    let rev = lab.map().rev;
    lab.later(5);
    assert!(
        lab.send(&format!(r#"{{"t":"a_capture","win":{win},"e":"shot"}}"#))
            .is_empty()
    );
    lab.later(5);
    let other = win + 1;
    assert!(
        lab.send(&format!(
            r#"{{"t":"a_capture","win":{other},"e":"rec_on"}}"#
        ))
        .iter()
        .all(|frame| !frame.contains("a_model"))
    );
    assert_eq!(lab.map().rev, rev);
    lab.later(5);
    let frames = lab.send(&format!(r#"{{"t":"a_capture","win":{win},"e":"rec_on"}}"#));
    let model = drawn_models(&lab.answer(frames)).pop().unwrap();
    let recorded = first(Band::Recorded);
    let shot = model.find(&captured).unwrap();
    assert!(shot < model.find(&recorded).unwrap(), "{model}");
    assert!(lab.shown().is_some());
}

#[test]
fn short_windows_keep_body_space_or_refuse_to_show_approval_controls() {
    let mut cover = Lab::new();
    cover.width = 1080;
    cover.mono = 23;
    let _ = cover.opened(2200);
    let viewport = cover.map().viewport;
    assert!(viewport.bottom - viewport.top >= 3 * 60);
    assert!(2200 - viewport.bottom <= 880);
    assert!(cover.zone(Hit::Approve).is_some());
    assert!(cover.map().content_height > viewport.bottom - viewport.top);
    ack_and_wait(&mut cover);
    assert!(cover.host.approval().armed_since().is_some());

    let mut short = Lab::new();
    let frames = short.opened(900);
    assert!(short.zone(Hit::Approve).is_none(), "{frames:?}");
    assert!(
        frames
            .iter()
            .any(|line| line
                .contains(yw_engine::approval::text::UNFOLD.get(yw_core::lang::Lang::Ko)))
    );
    for _ in 0..30 {
        let _ = short.tick();
    }
    assert!(short.host.approval().armed_since().is_none());
    let jobs = short.key_jobs();
    assert_eq!(short.map().zones.len(), 1);
    let _ = short.tap(Hit::Reject);
    assert!(short.shown().is_none());
    assert_eq!(short.key_jobs(), jobs);
}

/// 2026-12-16 (§8.5): on this width `HOLD_NOW` takes one line while `ACK_FIRST`
/// takes two. Even the shorter step must not briefly expose approval controls.
#[test]
fn compact_and_unfold_stay_put_across_every_high_risk_step() {
    use super::layout::{Input, window};
    use yw_engine::approval::text;
    let mut lab = Lab::new();
    lab.high = true;
    lab.width = 840;
    lab.mono = 20;
    let _ = lab.opened(20_000);
    let paint = lab.wallet().evm.approval.as_ref().unwrap().paint();
    let mut fonts = lab.host.approval().open.as_ref().unwrap().fonts.clone();
    for (height, fits) in [(1000, false), (1100, true)] {
        let mut input = Input {
            lang: paint.lang,
            view: paint.view,
            ack_checked: true,
            ai: None,
            bar: paint.bar(lab.now),
            status: None,
            waiting: 0,
            bands: &[],
            width: lab.width,
            height,
            density: 2625,
        };
        input.bar.step = Some(text::HOLD_NOW);
        // The ticked checkbox and the unfold hint can require their own widths.
        for (role, chars) in window(&input, &fonts).1.chars {
            let widths = vec![24; chars.len()];
            fonts.insert(role, 60, &chars.into_iter().collect::<Vec<_>>(), &widths);
        }
        let (mut laid, missing) = window(&input, &fonts);
        assert!(missing.is_empty(), "{missing:?}");
        let zones = laid.zones(height);
        assert_eq!(laid.bar.has_approve(), fits, "{height} {}", laid.bar.height);
        assert!(zones.iter().any(|z| z.hit == Hit::Reject));
        if fits {
            assert_eq!(laid.bar.height, height * 2 / 5);
        } else {
            assert_eq!(zones.len(), 1);
        }
        for step in [
            Some(text::ACK_FIRST),
            Some(text::ARM_WAIT_BACKGROUND),
            Some(text::ARM_WAIT),
            Some(text::HOLD_EARLY),
            Some(text::HOLD_NOW),
            None,
        ] {
            input.bar.step = step;
            input.bar.held_ms = step.is_none().then_some(1_999);
            input.waiting = 63;
            assert!(laid.redraw_bar(&input, &fonts).is_empty());
            assert_eq!(laid.zones(height), zones);
            let (again, _) = window(&input, &fonts);
            assert_eq!(again.zones(height), zones);
        }
    }
}
