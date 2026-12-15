//! spec/09 §2.4 `android_approval_wire` target (2026-11-28 A3-8, spec/15 §8, §3.2): the approval
//! window's facts (`yw::approval_wire::decode`, what Java's approval window sends through `call`)
//! over xorshift64* mutations of every fact kind, and random fact streams through the screen host
//! with an open approval window (`yw::approval_host`). Invariants: no panic; a decoded fact keeps
//! every bound (instance, sizes, widths, samples); a stream whose touches are never an approving
//! press (each obscured, cancelled, a mouse, a second pointer, an old revision or late) never hands
//! the key worker a signing job, whatever sizes, widths, scrolls, focus changes, ticks, keys, Back, ends and instance
//! numbers come with it; the host never holds two windows.
//! Run with `cargo test --release -p yw-android --test fuzz_lite_approval_wire -- --ignored`.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use yw::approval_input::{Hit, MAX_SAMPLES};
use yw::approval_wire::{ASK_MAX, Fact, SIDE_MAX, WIDTH_MAX, WIN_MAX, decode};
use yw::ui_host::UiHost;
use yw_core::bip32::path::AccountIndex;
use yw_core::evm::address::parse_address;
use yw_core::hypercore::display::HcRecipient;
use yw_core::hypercore::{HcAction, HcNetwork, HcPayload};
use yw_core::vault::{EvmKeySource, FileKind};
use yw_engine::apikeys::ApiKeys;
use yw_engine::app_store::{AppStore, SealedRead};
use yw_engine::approval::QueueSource;
use yw_engine::services::Services;
use yw_engine::settings::Settings;
use yw_engine::wallet::app_evm::QueuedItem;
use yw_engine::wallet::app_hypercore::HcApprovalItem;
use yw_engine::wallet::{AppMode, Screen, Wallet};
use yw_platform::clock::Clock;

struct Mutator {
    state: u64,
}

impl Mutator {
    fn next(&mut self) -> u64 {
        self.state ^= self.state >> 12;
        self.state ^= self.state << 25;
        self.state ^= self.state >> 27;
        self.state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: usize) -> usize {
        let bound = u64::try_from(bound.max(1)).unwrap_or(u64::MAX);
        usize::try_from(self.next() % bound).unwrap_or(0)
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    fn mutate(&mut self, seeds: &[&str]) -> Vec<u8> {
        let mut input = seeds
            .get(self.below(seeds.len()))
            .map(|seed| seed.as_bytes().to_vec())
            .unwrap_or_default();
        for _ in 0..=self.below(4) {
            match self.below(6) {
                0 if !input.is_empty() => {
                    let at = self.below(input.len());
                    let bit = self.below(8);
                    if let Some(byte) = input.get_mut(at) {
                        *byte ^= 1 << bit;
                    }
                }
                1 if input.len() < 20_000 => {
                    let at = self.below(input.len() + 1);
                    let value = b"0123456789,-[]\"{}:e."
                        .get(self.below(20))
                        .copied()
                        .unwrap_or(b'0');
                    input.insert(at, value);
                }
                2 if !input.is_empty() => {
                    let at = self.below(input.len());
                    input.remove(at);
                }
                3 => {
                    let length = self.below(input.len() + 1);
                    input.truncate(length);
                }
                4 if !input.is_empty() => {
                    let at = self.below(input.len());
                    if let Some(byte) = input.get_mut(at)
                        && byte.is_ascii_digit()
                    {
                        *byte = b'0' + u8::try_from(self.below(10)).unwrap_or(0);
                    }
                }
                _ => {}
            }
        }
        input
    }
}

/// Iterations: `YW_FUZZ_RUNS` when set to a positive number (the short smoke run of
/// `scripts/check.ps1`), otherwise 1,000,000 (spec/09 §2.4).
#[expect(
    clippy::disallowed_methods,
    reason = "the iteration count of a test tool; yw-android itself never reads the environment"
)]
fn runs() -> u32 {
    std::env::var("YW_FUZZ_RUNS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|&runs| runs > 0)
        .unwrap_or(1_000_000)
}

const SEEDS: [&str; 13] = [
    r#"{"t":"a_present","win":2,"e":"off"}"#,
    r#"{"t":"a_capture","win":2,"e":"rec_on"}"#,
    r#"{"t":"a_ready","shown":3,"win":2,"w":1080,"h":2200,"dens":2625,"font":1000,"mono":26,"sdk":35,"patch":"2026-10-01","adb":false,"adbw":false,"a11yn":0,"a11y":[]}"#,
    r#"{"t":"a_metrics","win":2,"w":1080,"h":2200,"dens":2625,"font":1000,"mono":26}"#,
    r#"{"t":"a_widths","win":2,"req":1,"h":40,"w":[10,0,22,4096]}"#,
    r#"{"t":"a_touch","win":2,"rev":4,"generic":false,"a":0,"p":1,"s":[[10,-3,1000],[12,20,1004]],"down":1000,"sent":1005,"scroll":30,"flags":2,"src":4098,"tool":1,"focus":true}"#,
    r#"{"t":"a_key","win":2,"code":4,"down":true,"rep":0,"at":900,"sent":905}"#,
    r#"{"t":"a_life","win":2,"e":"resume"}"#,
    r#"{"t":"a_tick","win":2,"at":1000,"sent":1001}"#,
    r#"{"t":"a_scroll","win":2,"rev":4,"y":120}"#,
    r#"{"t":"a_back","win":2}"#,
    r#"{"t":"a_gone","shown":3,"win":2}"#,
    r#"{"t":"a_facts","win":2,"sdk":35,"patch":"2026-10-01","adb":true,"adbw":false,"a11yn":2,"a11y":["Rea\u202eder",""]}"#,
];

/// Every decoded fact keeps its bounds.
fn check(fact: &Fact) {
    assert!((1..=WIN_MAX).contains(&fact.win()));
    match fact {
        Fact::Ready { metrics, .. } | Fact::Metrics { metrics, .. } => {
            assert!((1..=SIDE_MAX).contains(&metrics.width));
            assert!((1..=SIDE_MAX).contains(&metrics.height));
            assert!((100..=10_000).contains(&metrics.density));
            assert!((100..=10_000).contains(&metrics.font));
            assert!((1..=WIDTH_MAX).contains(&metrics.mono));
        }
        Fact::Widths {
            req,
            height,
            widths,
            ..
        } => {
            assert!(*req > 0 && (1..=WIDTH_MAX).contains(height));
            assert!(widths.len() <= ASK_MAX);
            assert!(widths.iter().all(|width| (0..=WIDTH_MAX).contains(width)));
        }
        Fact::Touch { touch, .. } => {
            assert!(touch.samples.len() <= MAX_SAMPLES);
            assert!(touch.scroll >= 0 && (0..=255).contains(&touch.action));
        }
        Fact::Scroll { y, .. } => assert!(*y >= 0),
        Fact::Key { .. }
        | Fact::Life { .. }
        | Fact::Tick { .. }
        | Fact::Back { .. }
        | Fact::Gone { .. }
        | Fact::Facts { .. }
        | Fact::Present { .. }
        | Fact::Capture { .. } => {}
    }
}

#[test]
#[ignore = "fuzz-lite: run with --ignored (scripts/check.ps1 runs it with YW_FUZZ_RUNS)"]
fn fuzz_lite_android_approval_wire() {
    let mut mutator = Mutator {
        state: 0x3a8e_1f07_c2d4_5b69,
    };
    let mut decoded = 0_u32;
    for _ in 0..runs() {
        let input = mutator.mutate(&SEEDS);
        if let Some(fact) = decode(&input) {
            decoded += 1;
            check(&fact);
        }
    }
    assert!(decoded > 0, "some mutations decode");
}

// ----- random fact streams through the host -----------------------------------------------

const ACCOUNT_A: &str = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";
const ACCOUNT_B: &str = "0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0";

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

fn host(clock: &Arc<ManualClock>) -> UiHost {
    let shared: Arc<dyn Clock> = Arc::clone(clock) as _;
    let mut wallet = Wallet::new(
        Box::new(NoFiles),
        Services {
            llm: Arc::new(|_endpoint| None),
            walletconnect: None,
            ua_platform: "android",
            seen_all: true,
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
    // The wallet's clock is also the uptime.
    let uptime = Arc::clone(clock);
    UiHost::new(wallet).with_uptime(Arc::new(move || uptime.now_ms()))
}

#[expect(clippy::unwrap_used, reason = "test helper: the fixed addresses parse")]
fn ask(wallet: &mut Wallet) {
    let action = HcAction::new(
        HcNetwork::Testnet,
        wallet.clock.now_unix_ms(),
        HcPayload::UsdSend {
            destination: parse_address(ACCOUNT_B).unwrap(),
            amount: "1".to_owned(),
        },
    );
    let item = QueuedItem::HyperCore(Box::new(HcApprovalItem {
        action,
        account: parse_address(ACCOUNT_A).unwrap(),
        signer: EvmKeySource::Derived(AccountIndex::ZERO),
        token: None,
        recipient: HcRecipient {
            notes: Vec::new(),
            look_alike: false,
            not_in_book: true,
        },
    }));
    if wallet.evm.queue.enqueue(QueueSource::App, item).is_ok() {
        wallet.show_next_approval();
    }
}

/// The widths of every `a_chars` in `frames`, as Java answers them (sometimes wrong).
fn answers(frames: &[Vec<u8>], mutator: &mut Mutator) -> Vec<String> {
    let mut out = Vec::new();
    for frame in frames {
        if !frame.starts_with(br#"{"t":"a_chars","#) {
            continue;
        }
        let Ok(value) = yw_json::parse(frame, &yw_json::Limits::RESPONSE) else {
            continue;
        };
        let Some(object) = value.as_object() else {
            continue;
        };
        let get = |key: &str| {
            object
                .get(key)
                .and_then(|v| v.as_number())
                .and_then(yw_json::Number::as_u64)
        };
        let (Some(win), Some(req)) = (get("win"), get("req")) else {
            continue;
        };
        let count = object
            .get("chars")
            .and_then(|v| v.as_str())
            .map_or(0, |chars| chars.chars().count());
        let count = if mutator.chance(5) { count + 1 } else { count };
        let widths = (0..count)
            .map(|_| (8 + mutator.below(40)).to_string())
            .collect::<Vec<_>>()
            .join(",");
        out.push(format!(
            r#"{{"t":"a_widths","win":{win},"req":{req},"h":{},"w":[{widths}]}}"#,
            30 + mutator.below(40)
        ));
    }
    out
}

/// A touch that is never an approving press.
fn harmless_touch(
    mutator: &mut Mutator,
    win: u64,
    rev: u64,
    now: u64,
    point: (i32, i32),
) -> String {
    let action = [0, 1, 2, 3, 5, 6, 7, 8, 11][mutator.below(9)];
    let (mut flags, mut tool, mut pointers, mut rev, mut event) = (0_u32, 1_u8, 1_u8, rev, now);
    match mutator.below(5) {
        0 => flags = [1, 2, 0x20][mutator.below(3)],
        1 => tool = [0, 3, 4, 5][mutator.below(4)],
        2 => pointers = 2 + u8::try_from(mutator.below(3)).unwrap_or(0),
        3 => rev = rev.saturating_sub(1 + u64::try_from(mutator.below(3)).unwrap_or(0)),
        _ => event = now.saturating_sub(300 + u64::try_from(mutator.below(2_000)).unwrap_or(0)),
    }
    let (x, y) = if mutator.chance(70) {
        point
    } else {
        (
            i32::try_from(mutator.below(1_200)).unwrap_or(0) - 50,
            i32::try_from(mutator.below(3_000)).unwrap_or(0) - 50,
        )
    };
    let scroll = if mutator.chance(80) {
        0
    } else {
        mutator.below(3_000)
    };
    format!(
        r#"{{"t":"a_touch","win":{win},"rev":{rev},"generic":{},"a":{action},"p":{pointers},"s":[[{x},{y},{event}]],"down":{event},"sent":{now},"scroll":{scroll},"flags":{flags},"src":4098,"tool":{tool},"focus":{}}}"#,
        mutator.chance(25),
        mutator.chance(90)
    )
}

#[test]
#[ignore = "fuzz-lite: run with --ignored (scripts/check.ps1 runs it with YW_FUZZ_RUNS)"]
#[expect(
    clippy::too_many_lines,
    reason = "one random stream: the window's open, Java's answers, then one fact"
)]
fn fuzz_lite_android_approval_host() {
    let mut mutator = Mutator {
        state: 0x9d2c_5e71_0a4b_f386,
    };
    let clock = Arc::new(ManualClock::default());
    let mut now = 10_000_u64;
    let set = |clock: &ManualClock, ms: u64| {
        clock.0.store(ms, Ordering::SeqCst);
    };
    set(&clock, now);
    let mut host = host(&clock);
    let _ = host.start();
    let mut win = 0_u64;
    let mut frames: Vec<Vec<u8>> = Vec::new();
    let steps = (runs() / 4).max(200);
    let mut drawn = 0_u32;
    for _ in 0..steps {
        now += 1 + u64::try_from(mutator.below(80)).unwrap_or(0);
        set(&clock, now);
        let shown = host
            .wallet()
            .evm
            .approval
            .as_ref()
            .map(yw_engine::wallet::approval_flow::ApprovalFlow::shown);
        let (pending, asked, open) = host.approval().state();
        assert!(
            u8::from(pending.is_some()) + u8::from(asked.is_some()) + u8::from(open.is_some()) <= 1,
            "one window"
        );
        let Some(shown) = shown else {
            if host.wallet().mode
                != (AppMode::Unlocked {
                    alt_passphrase: false,
                })
            {
                host.wallet_mut().mode = AppMode::Unlocked {
                    alt_passphrase: false,
                };
                host.wallet_mut().screen = Screen::Main;
            }
            ask(host.wallet_mut());
            host.drain();
            frames = host.take_frames();
            continue;
        };
        if asked.is_some() || (open.is_none() && mutator.chance(30)) {
            win += 1 + u64::try_from(mutator.below(2)).unwrap_or(0);
            let input = format!(
                r#"{{"t":"a_ready","shown":{},"win":{win},"w":{},"h":{},"dens":{},"font":1000,"mono":{},"sdk":"x","patch":"","adb":true,"adbw":true,"a11yn":0,"a11y":[]}}"#,
                if mutator.chance(90) {
                    shown.0
                } else {
                    shown.0 + 1
                },
                300 + mutator.below(1_200),
                400 + mutator.below(4_000),
                [1_000, 2_000, 2_625, 3_500][mutator.below(4)],
                8 + mutator.below(40),
            );
            if let Ok((_, out)) = host.on_wire_input(input.as_bytes()) {
                frames = out;
            }
            continue;
        }
        // Java's widths for what was asked.
        let replies = answers(&frames, &mut mutator);
        if !replies.is_empty() {
            frames.clear();
            for reply in replies {
                if let Ok((_, out)) = host.on_wire_input(reply.as_bytes()) {
                    frames.extend(out);
                }
            }
            continue;
        }
        let map = host.approval().map().cloned();
        let rev = map.as_ref().map_or(0, |map| map.rev);
        if map.as_ref().is_some_and(|map| !map.zones.is_empty()) {
            drawn += 1;
        }
        let point = map
            .as_ref()
            .and_then(|map| {
                let hit = [Hit::Approve, Hit::Reject, Hit::Ack, Hit::Raw][mutator.below(4)];
                map.zones.iter().find(|zone| zone.hit == hit).map(|zone| {
                    (
                        i32::midpoint(zone.rect.left, zone.rect.right),
                        i32::midpoint(zone.rect.top, zone.rect.bottom),
                    )
                })
            })
            .unwrap_or((500, 1_000));
        let target = if mutator.chance(92) {
            win
        } else {
            u64::try_from(mutator.below(5)).unwrap_or(0) + 1
        };
        let input = match mutator.below(12) {
            0..=3 => harmless_touch(&mut mutator, target, rev, now, point),
            4 | 5 => format!(r#"{{"t":"a_tick","win":{target},"at":{now},"sent":{now}}}"#),
            6 => format!(
                r#"{{"t":"a_scroll","win":{target},"rev":{},"y":{}}}"#,
                if mutator.chance(80) {
                    rev
                } else {
                    rev.saturating_sub(1)
                },
                mutator.below(4_000)
            ),
            7 => format!(
                r#"{{"t":"a_life","win":{target},"e":"{}"}}"#,
                ["resume", "pause", "focus", "blur"][mutator.below(4)]
            ),
            8 => format!(
                r#"{{"t":"a_metrics","win":{target},"w":{},"h":{},"dens":2625,"font":{},"mono":{}}}"#,
                200 + mutator.below(1_400),
                300 + mutator.below(4_000),
                [850, 1_000, 1_300, 2_000][mutator.below(4)],
                8 + mutator.below(40)
            ),
            9 => format!(
                r#"{{"t":"a_key","win":{target},"code":{},"down":{},"rep":{},"at":{now},"sent":{now}}}"#,
                [4, 23, 62, 66, 111][mutator.below(5)],
                mutator.chance(60),
                mutator.below(3)
            ),
            10 if mutator.chance(10) => {
                if mutator.chance(50) {
                    format!(r#"{{"t":"a_back","win":{target}}}"#)
                } else {
                    format!(r#"{{"t":"a_gone","shown":{},"win":{target}}}"#, shown.0)
                }
            }
            // 2026-12-03 A3-13f: the trusted-presentation listener's reports.
            11 if mutator.chance(40) => format!(
                r#"{{"t":"a_present","win":{target},"e":"{}"}}"#,
                ["on", "on", "off", "fail"][mutator.below(4)]
            ),
            _ => r#"{"t":"tick"}"#.to_owned(),
        };
        match host.on_wire_input(input.as_bytes()) {
            Ok((_, out)) => frames = out,
            Err(_) => frames.clear(),
        }
        // Nothing is signed without an approving press (the main tick's meta reads may come).
        // (`pop` waits for a job: only while one is queued.)
        while !host.wallet().key_queue.is_empty()
            && let Some((_, job)) = host.wallet().key_queue.pop()
        {
            let name = format!("{job:?}");
            assert!(!name.contains("Sign"), "{input} => {name}");
        }
    }
    assert!(drawn > 0, "some windows were drawn");
}
