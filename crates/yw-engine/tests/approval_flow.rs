//! The approval flow of `yw_engine::Wallet` under both reply schedules of
//! `testkit::RecordingShell` (2026-11-23, S4d E2; plan §3.7, D-25, the S4d preflight's corrected
//! row E2 and O-5; spec/15 §3.2, §11.4 S4): `Immediate` is the Windows schedule (the effects an
//! entry queued are applied before it returns, each answer back at once), `Deferred` the Android
//! one (applied after the entry returned, the answers after the batch, each an entry of its own).
//! The wallet alone, with the recording shell's model as its shell: no yw-app, no window, no
//! file, no network, no card reader, no clipboard. The frozen goldens are not compared here: the
//! yw-app headless runners reproduce them with the Windows shell's executor under both schedules
//! (`app_approval::flow_tests::lifecycle::headless`, `app::tests::s4_secret`); these are the
//! Wallet-only scenarios that need no shell map, for Android parity, and the model's own tests.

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
use yw_engine::approval::flow::{
    ApprovalEffect, ApprovalInput, ApprovalSignal, OpenOutcome, ShownId,
};
use yw_engine::approval::interaction::{
    APPROVE_ARM_DELAY_MS, ApprovalSession, InteractionEvent, PrepareState, RegionSet,
};
use yw_engine::cmd::{Cmd, CopyMark, Press};
use yw_engine::effect::{Effect, Folder};
use yw_engine::errors::ErrorCode;
use yw_engine::form::EditField;
use yw_engine::services::Services;
use yw_engine::settings::Settings;
use yw_engine::testkit::{FlowTestExt, RecordingShell, Schedule, WalletTestExt};
use yw_engine::wallet::app_evm::QueuedItem;
use yw_engine::wallet::app_hypercore::HcApprovalItem;
use yw_engine::wallet::lock::LockReason;
use yw_engine::wallet::{AppMode, Screen, Wallet};
use yw_platform::clock::Clock as _;

/// The public test vector's account 0 (EIP-55) and a second public test-vector account.
const ACCOUNT_A: &str = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";
const ACCOUNT_B: &str = "0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0";

/// A manual test clock (monotonic ms; the wall clock a fixed base after it).
struct TestClock(AtomicU64);

impl yw_platform::clock::Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }

    fn now_unix_ms(&self) -> u64 {
        1_800_000_000_000 + self.now_ms()
    }

    fn sleep_ms(&self, _ms: u64) {}
}

/// No files: nothing is read or kept.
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

/// An unlocked wallet with no workers, on a manual clock at 1 000 000 ms.
fn wallet() -> Wallet {
    wallet_on(&Arc::new(TestClock(AtomicU64::new(1_000_000))), false)
}

/// An unlocked wallet with no workers on `clock`; `seen_all` is the shell's platform flag
/// (`Services::seen_all`: Android `true`, Windows `false`; 2026-11-28 A3-7 review).
fn wallet_on(clock: &Arc<TestClock>, seen_all: bool) -> Wallet {
    let now = clock.now_ms();
    let shared: Arc<dyn yw_platform::clock::Clock> = Arc::clone(clock) as _;
    let mut wallet = Wallet::new(
        Box::new(NoFiles),
        Services {
            llm: Arc::new(|_endpoint| None),
            walletconnect: None,
            ua_platform: "test",
            seen_all,
            biometrics: false,
            session_localhost: false,
            in_app_browser: false,
            card_tap: false,
            card_nfc: None,
            loopback_ai: true,
        },
        true,
        Settings::default(),
        ApiKeys::default(),
        shared,
        now,
    );
    wallet.mode = AppMode::Unlocked {
        alt_passphrase: false,
    };
    wallet
}

/// A `HyperCore` USD transfer of the app (its draft is built without a worker).
#[expect(clippy::unwrap_used, reason = "test helper: the fixed addresses parse")]
fn hypercore_item(wallet: &Wallet) -> QueuedItem {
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
            look_alike: false,
            not_in_book: true,
        },
    }))
}

/// Queues the item and asks for its window (the send forms' way, without a worker).
#[expect(
    clippy::unwrap_used,
    reason = "test helper: an empty queue takes the item"
)]
fn ask(wallet: &mut Wallet) {
    let item = hypercore_item(wallet);
    wallet.evm.queue.enqueue(QueueSource::App, item).unwrap();
    wallet.show_next_approval();
}

/// The approval state a scenario ends in (names and counts only).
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

/// The lock's two wallet halves for a reason other than `Suspend` (the composition `App::lock`
/// drains between them for `Suspend` only).
fn lock(wallet: &mut Wallet) {
    let vault_present = wallet.lock_steps(LockReason::Manual);
    wallet.lock_after_wait(vault_present);
}

/// The model answers every kind of effect as the Windows shell's executor answers it in the
/// headless tests (the answers and the effects that have none).
#[test]
fn the_model_answers_every_effect_kind() {
    let mut wallet = wallet();
    let mut shell = RecordingShell::new(Schedule::Immediate);
    let mark = CopyMark {
        anchor: Press::Back,
        address: false,
        band: None,
    };
    let answers = [
        (Effect::Render, None),
        // 2026-11-24 (S5-6): a field write has no answer (before, `FieldShown`).
        (
            Effect::SetField {
                field: EditField::BookLabel,
                text: "label".to_owned(),
            },
            None,
        ),
        (
            Effect::ClearField {
                field: EditField::BookLabel,
            },
            None,
        ),
        (
            Effect::CopyText {
                text: "text".to_owned(),
                mark,
            },
            Some("copy-done:true"),
        ),
        (Effect::OpenFolder(Folder::Data), None),
        (
            Effect::OpenFolder(Folder::Extension),
            Some("folder-missing"),
        ),
        (Effect::RaiseMain, None),
        (Effect::ScrollMemoryClear, None),
        (Effect::ReleaseHold, None),
        (Effect::AwaitKeyLock { before: 0, ms: 1 }, None),
        (
            Effect::Approval(ApprovalEffect::Close { shown: ShownId(9) }),
            None,
        ),
    ];
    for (effect, expected) in answers {
        let answer = shell.apply(&mut wallet, effect);
        assert_eq!(
            answer
                .as_ref()
                .map(yw_engine::testkit::answer_name)
                .as_deref(),
            expected
        );
    }
    // 2026-11-24 (S5-6): a field write is the form state when emitted (O-10) and is resolved
    // when the shell takes it from the outbox: no edit is drawn here, so the field is what it was
    // (before, the model answered `FieldShown` with the written text).
    wallet.emit(Effect::SetField {
        field: EditField::BookLabel,
        text: "label".to_owned(),
    });
    assert_eq!(wallet.form.text(EditField::BookLabel), Some("label"));
    assert!(matches!(
        wallet.next_effect(),
        Some(Effect::SetField {
            field: EditField::BookLabel,
            ..
        })
    ));
    assert_eq!(wallet.form.text(EditField::BookLabel), None);
    // An approval open for a window that is not the shown flow's makes nothing.
    let stale = shell.apply(
        &mut wallet,
        Effect::Approval(ApprovalEffect::Open {
            shown: ShownId(9),
            lang: yw_core::lang::Lang::Ko,
            connect: false,
            ai_reserved: false,
        }),
    );
    assert!(
        matches!(
            stale,
            Some(Cmd::ApprovalOpened {
                shown: ShownId(9),
                outcome: OpenOutcome::Failed(ErrorCode::App009),
                wide: false,
            })
        ),
        "{stale:?}"
    );
    // The log names effects and answers only.
    let log = shell.take_log();
    assert!(log.iter().any(|name| name == "copy:len=4"), "{log:?}");
    assert!(log.iter().all(|name| !name.contains("label")), "{log:?}");
}

/// One request shown and answered: under both schedules the window opens, its open is
/// answered `Shown` and the flow is shown; under `Immediate` the answer is back when the entry's
/// drain ends, under `Deferred` the open is still held then and answered only after the entry.
#[test]
fn an_open_is_answered_under_both_schedules() {
    let mut finals = Vec::new();
    for schedule in [Schedule::Immediate, Schedule::Deferred] {
        let mut wallet = wallet();
        let mut shell = RecordingShell::new(schedule);
        ask(&mut wallet);
        shell.drain(&mut wallet);
        match schedule {
            Schedule::Immediate => {
                assert_eq!(wallet.open_unanswered(), None, "answered inside the drain");
                assert_eq!(shell.held(), 0);
            }
            Schedule::Deferred => {
                assert!(wallet.open_unanswered().is_some(), "not answered yet");
                assert!(shell.held() > 0, "the open is held");
                assert!(
                    shell.take_log().is_empty(),
                    "nothing applied inside the entry"
                );
            }
        }
        shell.end_entry(&mut wallet);
        let log = shell.take_log();
        assert!(
            log.iter().any(|name| name.starts_with("=opened#1:Shown")),
            "{schedule:?}: {log:?}"
        );
        assert_eq!(shell.held(), 0);
        assert!(
            wallet.evm.approval.is_some(),
            "{schedule:?}: the flow is shown"
        );
        assert_eq!(wallet.open_unanswered(), None, "{schedule:?}: answered");
        finals.push(state(&wallet));
    }
    assert_eq!(finals[0], finals[1], "the same final state");
}

/// Critique A-3 under both schedules: an open and a lock in the same entry make no window — the
/// open is applied after the lock ended its flow, answered `Failed(E-APP-009)` and dropped as
/// stale; the lock's close follows. Same final state.
#[test]
fn an_open_then_a_lock_in_one_entry_makes_no_window() {
    let mut finals = Vec::new();
    for schedule in [Schedule::Immediate, Schedule::Deferred] {
        let mut wallet = wallet();
        let mut shell = RecordingShell::new(schedule);
        shell.entry(&mut wallet, |wallet| {
            ask(wallet);
            lock(wallet);
        });
        let log = shell.take_log();
        let approval: Vec<&str> = log
            .iter()
            .map(String::as_str)
            .filter(|name| name.contains("#1"))
            .collect();
        let expected: &[&str] = match schedule {
            // The answer at once, before the lock's close is applied.
            Schedule::Immediate => &["open#1", "=opened#1:Failed(App009)", "close#1"],
            // The batch (the open, the lock's close), then the answer.
            Schedule::Deferred => &["open#1", "close#1", "=opened#1:Failed(App009)"],
        };
        assert_eq!(approval, expected, "{schedule:?}");
        assert!(wallet.evm.approval.is_none());
        assert_eq!(wallet.screen, Screen::Locked);
        finals.push(state(&wallet));
    }
    assert_eq!(finals[0], finals[1], "the same final state");
}

/// Critique A-3 and spec/15 §18 14 (F14) with the answer later still: the shell has not run when
/// the lock reaches the wallet (`keep`), so the open is applied after the lock and answered
/// `Failed`; the step kept for its answer was dropped by the lock and never runs. The final state
/// is the immediate run's, where the window opened and the lock closed it.
#[test]
fn a_lock_before_the_shell_ran_drops_the_steps_kept_for_the_open() {
    use yw_engine::wallet::app_approval::AfterOpen;

    let mut immediate = wallet();
    let mut shell = RecordingShell::new(Schedule::Immediate);
    shell.entry(&mut immediate, |wallet| {
        ask(wallet);
        wallet.after_pending_open(AfterOpen::SetScreen(Screen::Sites));
    });
    shell.entry(&mut immediate, lock);

    let mut late = wallet();
    let mut shell = RecordingShell::new(Schedule::Deferred);
    shell.keep(true);
    shell.entry(&mut late, |wallet| {
        ask(wallet);
        wallet.after_pending_open(AfterOpen::SetScreen(Screen::Sites));
    });
    assert!(shell.held() > 0, "the shell has not run");
    assert_eq!(
        late.after_open_steps().len(),
        1,
        "kept for the open's answer"
    );
    shell.entry(&mut late, lock);
    assert!(
        late.after_open_steps().is_empty(),
        "the lock dropped the step"
    );
    shell.release_model(&mut late);
    let log = shell.take_log();
    assert!(
        log.iter().any(|name| name == "=opened#1:Failed(App009)"),
        "the open is answered after the lock, stale: {log:?}"
    );
    assert_eq!(late.screen, Screen::Locked, "the kept step did not run");
    assert_eq!(state(&late), state(&immediate), "the same final state");
}

/// The `Suspend` lock (spec/04 §5.3, critique A-2): on Windows the composition drains between
/// the lock's halves, so `AwaitKeyLock` is applied before the mode, the screen and `KeyJob::Load`
/// change; the deferred schedule applies nothing inside the entry, so the wait comes after them
/// (an Android shell has no such wait). The lock's clip and approval steps keep their order
/// before the wait under both schedules (2026-11-23, S4d E2 review: asserted for `Immediate`
/// too — there the composition's mid-lock drain applies all three before the second half); the
/// final state is the same.
#[test]
fn the_suspend_wait_comes_after_the_lock_under_the_deferred_schedule() {
    let mut finals = Vec::new();
    for schedule in [Schedule::Immediate, Schedule::Deferred] {
        let mut wallet = wallet();
        let mut shell = RecordingShell::new(schedule);
        shell.entry(&mut wallet, ask);
        let _ = shell.take_log();
        let vault_present = wallet.lock_steps(LockReason::Suspend);
        shell.drain(&mut wallet);
        let mut log = shell.take_log();
        let waited_before_the_mode = log.iter().any(|name| name == "wait");
        assert_eq!(
            waited_before_the_mode,
            schedule == Schedule::Immediate,
            "{schedule:?}: the wait before the second half"
        );
        assert!(matches!(wallet.mode, AppMode::Unlocked { .. }));
        wallet.lock_after_wait(vault_present);
        shell.end_entry(&mut wallet);
        log.extend(shell.take_log());
        let order: Vec<&str> = log
            .iter()
            .map(String::as_str)
            .filter(|name| ["clear-clip", "close#1", "wait"].contains(name))
            .collect();
        assert_eq!(
            order,
            ["clear-clip", "close#1", "wait"],
            "{schedule:?}: {log:?}"
        );
        assert_eq!(wallet.mode, AppMode::Locked);
        finals.push(state(&wallet));
    }
    assert_eq!(finals[0], finals[1], "the same final state");
}

/// A lock in a later entry closes the shown window under both schedules (spec/04 §3.7): the
/// flow ends, the queue is empty, the window's close is applied. Nothing here approves.
/// 2026-11-23 (S4d E2 review): this app-source item has no answer that shows its outcome, so
/// "as `Rejected`" (AGENTS.md §6) is not observed here; it is pinned under both schedules by the
/// headless golden line `lock_shortcut_while_shown ctrl-l` (the dApp request answered 4001),
/// which `run_deferred` reproduces under the deferred schedule.
#[test]
fn a_lock_closes_the_shown_window_under_both_schedules() {
    let mut finals = Vec::new();
    for schedule in [Schedule::Immediate, Schedule::Deferred] {
        let mut wallet = wallet();
        let mut shell = RecordingShell::new(schedule);
        shell.entry(&mut wallet, ask);
        assert!(wallet.evm.approval.is_some(), "{schedule:?}: shown");
        let _ = shell.take_log();
        shell.entry(&mut wallet, lock);
        let log = shell.take_log();
        assert!(
            log.iter().any(|name| name == "close#1"),
            "{schedule:?}: {log:?}"
        );
        assert!(wallet.evm.approval.is_none(), "{schedule:?}");
        assert_eq!(wallet.evm.queue.len(), 0, "{schedule:?}");
        finals.push(state(&wallet));
    }
    assert_eq!(finals[0], finals[1], "the same final state");
}

// ----- the narrow-screen rules (spec/15 §8.5; 2026-11-28 A3-7 review) ----------------------

/// Every region of a view with at most 64.
const ALL_REGIONS: RegionSet = RegionSet {
    base: 0,
    bits: u64::MAX,
};

/// The shown flow's window, its view revision and its session.
#[expect(clippy::unwrap_used, reason = "test helper: a flow is shown")]
fn shown(wallet: &Wallet) -> (ShownId, u64, &ApprovalSession) {
    let flow = wallet.evm.approval.as_ref().unwrap();
    (flow.shown(), flow.view_rev(), flow.session())
}

/// One input of window `shown` at `at`, as its own shell entry; the effects it led to.
fn send(
    wallet: &mut Wallet,
    shell: &mut RecordingShell,
    clock: &TestClock,
    at: u64,
    shown: ShownId,
    signal: ApprovalSignal,
) -> Vec<String> {
    clock.0.store(at, Ordering::SeqCst);
    shell.entry(wallet, |wallet| {
        wallet.on_cmd(Cmd::Approval(ApprovalInput {
            shown,
            foreground: true,
            signal,
        }));
    });
    shell.take_log()
}

/// A tick of window `shown` at `at` (the window in front).
fn tick(
    wallet: &mut Wallet,
    shell: &mut RecordingShell,
    clock: &TestClock,
    at: u64,
    shown: ShownId,
) {
    let _ = send(
        wallet,
        shell,
        clock,
        at,
        shown,
        ApprovalSignal::Event(InteractionEvent::Tick),
    );
}

/// Ticks the acknowledgement box of window `shown` at `at` when the content asks for it.
fn ack_if_asked(
    wallet: &mut Wallet,
    shell: &mut RecordingShell,
    clock: &TestClock,
    at: u64,
    shown: ShownId,
) {
    if self::shown(wallet).2.ack_missing() {
        let _ = send(wallet, shell, clock, at, shown, ApprovalSignal::ToggleAck);
    }
}

/// A shown request whose window was answered `Shown` and whose content is ready (an app
/// `HyperCore` transfer: ready without a worker), with a first tick in front at `at`.
fn shown_ready(
    seen_all: bool,
    schedule: Schedule,
    at: u64,
) -> (Wallet, RecordingShell, Arc<TestClock>) {
    let clock = Arc::new(TestClock(AtomicU64::new(at)));
    let mut wallet = wallet_on(&clock, seen_all);
    let mut shell = RecordingShell::new(schedule);
    shell.entry(&mut wallet, ask);
    let _ = shell.take_log();
    let (id, _, session) = shown(&wallet);
    assert!(
        matches!(session.gate.prepare, PrepareState::Ready(_)),
        "{schedule:?}: ready"
    );
    tick(&mut wallet, &mut shell, &clock, at, id);
    (wallet, shell, clock)
}

/// A `seen_all` shell (Android) under both schedules: the flow opens with the rule on and is
/// never ready to approve before its first `Metrics`, even when every region was reported seen
/// and the arm delay is long over; `Metrics` rebuilds the view (a new revision), forgets the
/// regions and restarts the delay; a `Seen` of the old revision or of another window changes
/// nothing; the `Seen` of the view drawn now completes the regions, repaints the bar and arms
/// the button only 1 s later. Same final state under both schedules.
#[test]
fn a_seen_all_shell_never_approves_before_its_first_metrics_and_seen() {
    const T0: u64 = 1_000_000;
    let mut finals = Vec::new();
    for schedule in [Schedule::Immediate, Schedule::Deferred] {
        let (mut wallet, mut shell, clock) = shown_ready(true, schedule, T0);
        let (id, rev, session) = shown(&wallet);
        assert!(session.display_facts_pending(), "{schedule:?}");
        assert!(
            session.seen_pending(),
            "{schedule:?}: the rule is on from the open"
        );
        // 2026-11-28 (A3-9 review): and a High hold completes only at its release.
        assert!(session.holds_complete_at_release(), "{schedule:?}");
        // Every region seen and the delay long over, but no display facts yet.
        let seen = ApprovalSignal::Seen {
            view_rev: rev,
            regions: ALL_REGIONS,
        };
        let log = send(&mut wallet, &mut shell, &clock, T0 + 10, id, seen);
        assert!(
            log.iter().any(|name| name == "bar#1"),
            "{schedule:?}: {log:?}"
        );
        ack_if_asked(&mut wallet, &mut shell, &clock, T0 + 20, id);
        let late = T0 + 30 * APPROVE_ARM_DELAY_MS;
        tick(&mut wallet, &mut shell, &clock, late, id);
        let (_, _, session) = shown(&wallet);
        assert!(!session.seen_pending(), "{schedule:?}");
        assert!(
            !session.approve_ready(late),
            "{schedule:?}: no display facts yet"
        );
        assert!(!session.interaction().is_armed(), "{schedule:?}");

        // The first display facts: a new view for the columns, the regions forgotten.
        let facts_at = late + 100;
        let metrics = ApprovalSignal::Metrics { mono_columns: 60 };
        let log = send(&mut wallet, &mut shell, &clock, facts_at, id, metrics);
        assert!(
            log.iter().any(|name| name == "rebuilt#1"),
            "{schedule:?}: {log:?}"
        );
        let (_, new_rev, session) = shown(&wallet);
        assert_ne!(new_rev, rev, "{schedule:?}: a new revision");
        assert!(
            !session.display_facts_pending() && session.seen_pending(),
            "{schedule:?}"
        );
        assert_eq!(
            session.gate.ready_at_ms, facts_at,
            "{schedule:?}: the delay restarted"
        );

        // A report of the old revision, then one of another window, change nothing.
        for (window, view_rev) in [(id, rev), (ShownId(id.0 + 1), new_rev)] {
            let stale = ApprovalSignal::Seen {
                view_rev,
                regions: ALL_REGIONS,
            };
            let log = send(
                &mut wallet,
                &mut shell,
                &clock,
                facts_at + 200,
                window,
                stale,
            );
            assert!(log.is_empty(), "{schedule:?}: {log:?}");
            assert!(shown(&wallet).2.seen_pending(), "{schedule:?}");
            assert_eq!(shown(&wallet).1, new_rev, "{schedule:?}");
        }

        // The report of the view drawn now: the bar changes, the button arms 1 s later.
        ack_if_asked(&mut wallet, &mut shell, &clock, facts_at + 300, id);
        let seen_at = facts_at + 400;
        let seen = ApprovalSignal::Seen {
            view_rev: new_rev,
            regions: ALL_REGIONS,
        };
        let log = send(&mut wallet, &mut shell, &clock, seen_at, id, seen);
        assert!(
            log.iter().any(|name| name == "bar#1"),
            "{schedule:?}: {log:?}"
        );
        assert_eq!(shown(&wallet).2.gate.ready_at_ms, seen_at, "{schedule:?}");
        let before = seen_at + APPROVE_ARM_DELAY_MS - 1;
        tick(&mut wallet, &mut shell, &clock, before, id);
        assert!(
            !shown(&wallet).2.approve_ready(before),
            "{schedule:?}: within the second"
        );
        let armed = seen_at + APPROVE_ARM_DELAY_MS;
        tick(&mut wallet, &mut shell, &clock, armed, id);
        assert!(shown(&wallet).2.approve_ready(armed), "{schedule:?}: armed");
        finals.push(state(&wallet));
    }
    assert_eq!(finals[0], finals[1], "the same final state");
}

/// A shell without the platform flag (Windows) under both schedules: the flow is ready to
/// approve after the delay as before, a `Metrics` or `Seen` of another window changes nothing
/// (same revision, no narrow rule, same arm delay), and a `Metrics` of the shown window below
/// 28 columns is a display change that never arms (no seen rule: it is not turned on).
#[test]
fn without_the_flag_only_the_shown_windows_metrics_narrow() {
    const T0: u64 = 1_000_000;
    let mut finals = Vec::new();
    for schedule in [Schedule::Immediate, Schedule::Deferred] {
        let (mut wallet, mut shell, clock) = shown_ready(false, schedule, T0);
        let (id, rev, session) = shown(&wallet);
        assert!(
            !session.display_facts_pending()
                && !session.seen_pending()
                && !session.holds_complete_at_release(),
            "{schedule:?}"
        );
        ack_if_asked(&mut wallet, &mut shell, &clock, T0 + 10, id);
        let ready_at = shown(&wallet).2.gate.ready_at_ms;
        let other = ShownId(id.0 + 1);
        for signal in [
            ApprovalSignal::Metrics { mono_columns: 20 },
            ApprovalSignal::Seen {
                view_rev: rev,
                regions: ALL_REGIONS,
            },
        ] {
            let log = send(&mut wallet, &mut shell, &clock, T0 + 20, other, signal);
            assert!(log.is_empty(), "{schedule:?}: {log:?}");
            let (_, same_rev, session) = shown(&wallet);
            assert_eq!(same_rev, rev, "{schedule:?}");
            assert!(
                !session.too_narrow() && !session.seen_pending(),
                "{schedule:?}"
            );
            assert_eq!(session.gate.ready_at_ms, ready_at, "{schedule:?}");
        }
        let armed = T0 + 2 * APPROVE_ARM_DELAY_MS;
        tick(&mut wallet, &mut shell, &clock, armed, id);
        assert!(
            shown(&wallet).2.approve_ready(armed),
            "{schedule:?}: as before"
        );

        let narrow_at = armed + 100;
        let metrics = ApprovalSignal::Metrics { mono_columns: 20 };
        let log = send(&mut wallet, &mut shell, &clock, narrow_at, id, metrics);
        assert!(
            log.iter().any(|name| name == "rebuilt#1"),
            "{schedule:?}: {log:?}"
        );
        let (_, narrow_rev, session) = shown(&wallet);
        assert_ne!(narrow_rev, rev, "{schedule:?}");
        assert!(
            session.too_narrow() && !session.seen_pending(),
            "{schedule:?}"
        );
        ack_if_asked(&mut wallet, &mut shell, &clock, narrow_at + 10, id);
        let late = narrow_at + 30 * APPROVE_ARM_DELAY_MS;
        tick(&mut wallet, &mut shell, &clock, late, id);
        assert!(
            !shown(&wallet).2.approve_ready(late),
            "{schedule:?}: below 28 columns"
        );
        finals.push(state(&wallet));
    }
    assert_eq!(finals[0], finals[1], "the same final state");
}

#[test]
fn review2_failed_open_advances_the_queue() {
    use yw_engine::wallet::app_approval::AfterOpen;
    let mut wallet = wallet();
    ask(&mut wallet);
    let shown = wallet.open_unanswered().unwrap();
    ask(&mut wallet);
    wallet.after_pending_open(AfterOpen::SetScreen(Screen::Sites));
    assert_ne!(wallet.screen, Screen::Sites);
    wallet.on_cmd(Cmd::ApprovalOpened {
        shown,
        outcome: OpenOutcome::Failed(ErrorCode::App009),
        wide: false,
    });
    assert_ne!(wallet.open_unanswered().unwrap(), shown);
    assert_eq!(wallet.screen, Screen::Sites);
}
