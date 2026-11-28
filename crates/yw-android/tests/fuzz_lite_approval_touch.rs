//! spec/09 §2.4 `android_approval_touch` target and the engine-driven scenarios of the Android
//! approval input map (2026-11-28 A3-9, spec/15 §8.6): `yw::approval_input::ApprovalTouch`'s
//! outputs drive a real `yw_engine` `ApprovalSession` as the wallet's flow does
//! (`ApprovalFlow::on_event`: the foreground sample, then the event; `Activated`: the arm delay
//! again, then foreground). The fuzz-lite run feeds random streams of touches (every action,
//! source, tool, flag, pointer count, revision, scroll and batch), ticks, keys, focus and
//! lifecycle facts, display facts, new layouts and stalls, with an independent oracle: the
//! session never approves without one clean `ACTION_DOWN` on `승인` (a finger or stylus on a
//! touchscreen, unobscured, one pointer, focused, fresh, at or after the host saw the gate armed)
//! followed by only clean facts of the same gesture with no gap over 250 ms, and only at a clean
//! release — for a High request one 2 s after the press by the release's own event time, from a
//! finger not lifted before then. 2026-11-28 (A3-9 review): the sessions are opened as the
//! wallet opens the Android shell's flows (`complete_holds_at_release`), the generator also makes
//! holds whose finger is lifted early while the release is still on its way (ticks in time
//! meanwhile), and a tick approval is a failure (before, the oracle let a tick handled 2 s after
//! the press approve, which a delayed release of a short tap could reach). No `ApproveActivated`,
//! `SpacePressed` or `SpaceReleased` is ever built.
//! Run with `cargo test --release -p yw-android --test fuzz_lite_approval_touch -- --ignored`.

use yw::approval_input::raw::{
    ACTION_BUTTON_PRESS, ACTION_CANCEL, ACTION_DOWN, ACTION_HOVER_MOVE, ACTION_MOVE,
    ACTION_OUTSIDE, ACTION_POINTER_DOWN, ACTION_POINTER_UP, ACTION_UP, FLAG_CANCELED,
    FLAG_WINDOW_IS_OBSCURED, FLAG_WINDOW_IS_PARTIALLY_OBSCURED, KEYCODE_BACK, KEYCODE_ENTER,
    KEYCODE_ESCAPE, KEYCODE_SPACE, SOURCE_MOUSE, SOURCE_STYLUS, SOURCE_TOUCHPAD,
    SOURCE_TOUCHSCREEN, TOOL_TYPE_FINGER, TOOL_TYPE_MOUSE, TOOL_TYPE_STYLUS,
};
use yw::approval_input::{
    ApprovalTouch, Frame, Hit, HitMap, Key, Life, MAX_AGE_MS, Rect, Sample, Stamp, Touch, Zone,
};
use yw_core::approval::{
    AccountRef, ApprovalDisplay, ApprovalId, ApprovalKind, ApprovalOrigin, ApprovalRequest,
    ChainRef, RiskLevel, RuleId, SigningPayload, SimulationBinding, Warning,
};
use yw_core::bip32::path::AccountIndex;
use yw_core::evm::address::Address;
use yw_core::evm::chain::SEPOLIA_GENESIS;
use yw_core::lang::Lang;
use yw_core::vault::EvmKeySource;
use yw_engine::approval::flow::{ApprovalInput, ApprovalSignal, ShownId};
use yw_engine::approval::interaction::{
    ApprovalGate, ApprovalSession, ConnectView, HIGH_RISK_HOLD_MS, InteractionEvent,
    InteractionStatus, PrepareState, ReadyContent,
};

const WIN: ShownId = ShownId(3);
const START: u64 = 100_000;
const APPROVE: Rect = Rect::new(500, 1_600, 1_000, 1_800);

fn request(risk: RiskLevel) -> ApprovalRequest {
    ApprovalRequest {
        id: ApprovalId([4; 16]),
        origin: ApprovalOrigin::App,
        chain: ChainRef::Evm {
            chain_id: 11_155_111,
            genesis: SEPOLIA_GENESIS,
        },
        account: AccountRef::Evm(Address::from_bytes([0x22; 20])),
        signer: yw_core::approval::Signer::Evm(EvmKeySource::Derived(AccountIndex::ZERO)),
        kind: ApprovalKind::EvmPersonalSign,
        payload: SigningPayload::EvmPersonal(b"x".to_vec()),
        display: ApprovalDisplay {
            lang: Lang::En,
            title: "test".to_owned(),
            fields: Vec::new(),
            warnings: vec![Warning {
                rule: RuleId::new(b'E', 1),
                level: risk,
                text: "warning".to_owned(),
            }],
            risk,
            ack_required: risk == RiskLevel::High,
        },
        simulation: SimulationBinding::NotApplicable,
        created_unix_ms: 0,
        expires_unix_ms: 120_000,
        digest: [0; 32],
    }
}

/// A session shown at `START`, not yet in the foreground: High (its checkbox already ticked) or
/// a Standard connect window with one account. 2026-11-28 (A3-9 review): opened as the wallet
/// opens every flow of the Android shell, so a High hold completes only at its release
/// (`complete_holds_at_release`, spec/15 §8.6 (c)).
fn session(high: bool) -> ApprovalSession {
    let prepare = if high {
        PrepareState::Ready(ReadyContent::Signing(Box::new(request(RiskLevel::High))))
    } else {
        PrepareState::Ready(ReadyContent::Connect(ConnectView { accounts: 1 }))
    };
    let mut session = ApprovalSession::new(
        ApprovalGate {
            prepare,
            ack_checked: high,
            connect_selected: 1,
            ready_at_ms: START,
            is_foreground: false,
            deadline_ms: START + 120_000,
            submitting: false,
        },
        START,
    )
    .unwrap_or_else(|_| unreachable!("a valid session"));
    session.complete_holds_at_release();
    session
}

fn map(rev: u64, high: bool) -> HitMap {
    let zone = |rect, frame, hit| Zone { rect, frame, hit };
    HitMap {
        rev,
        view_rev: rev,
        high,
        viewport: Rect::new(0, 0, 1_000, 1_500),
        content_height: 2_000,
        zones: vec![
            zone(Rect::new(0, 1_600, 500, 1_800), Frame::Window, Hit::Reject),
            zone(APPROVE, Frame::Window, Hit::Approve),
            zone(Rect::new(0, 100, 1_000, 200), Frame::Content, Hit::Ack),
            zone(
                Rect::new(0, 300, 1_000, 400),
                Frame::Content,
                Hit::Account(0),
            ),
        ],
        regions: vec![vec![Rect::new(0, 0, 1_000, 100)]],
    }
}

/// The window, its session and the host's view of the gate.
struct World {
    touch: ApprovalTouch,
    session: ApprovalSession,
    armed_since: Option<u64>,
    high: bool,
}

impl World {
    fn new(high: bool) -> Self {
        let mut touch = ApprovalTouch::new(WIN);
        let _ = touch.set_map(map(1, high));
        Self {
            touch,
            session: session(high),
            armed_since: None,
            high,
        }
    }

    /// Hands `inputs` to the session at `now` as the wallet's flow does; then the host looks at
    /// the bar (`approve_ready`). Returns the status after them.
    fn apply(&mut self, inputs: &[ApprovalInput], now: u64) -> InteractionStatus {
        for input in inputs {
            assert_eq!(input.shown, WIN);
            match input.signal {
                ApprovalSignal::Event(event) => {
                    assert!(
                        !matches!(
                            event,
                            InteractionEvent::ApproveActivated { .. }
                                | InteractionEvent::SpacePressed { .. }
                                | InteractionEvent::SpaceReleased { .. }
                        ),
                        "{event:?}"
                    );
                    self.session.set_foreground(now, input.foreground);
                    let _ = self.session.event(now, event);
                }
                ApprovalSignal::Close => {
                    self.session.set_foreground(now, input.foreground);
                    let _ = self.session.event(now, InteractionEvent::RejectActivated);
                }
                ApprovalSignal::Activated => {
                    self.session.restart_arm_delay(now);
                    self.session.set_foreground(now, true);
                }
                ApprovalSignal::Metrics { mono_columns } => {
                    self.session.display_changed(now, mono_columns, false);
                }
                ApprovalSignal::ToggleAck if self.high => {
                    let checked = !self.session.gate.ack_checked;
                    self.session.set_ack(now, checked);
                }
                _ => {}
            }
        }
        if self.session.approve_ready(now) {
            self.armed_since.get_or_insert(now);
        } else {
            self.armed_since = None;
        }
        self.session.interaction().status()
    }

    fn touch(&mut self, touch: &Touch, now: u64) -> InteractionStatus {
        let inputs = self.touch.touch(touch, self.armed_since, now);
        self.apply(&inputs, now)
    }

    fn tick(&mut self, at: u64, now: u64) -> InteractionStatus {
        let inputs = self.touch.tick(
            Stamp {
                event_ms: at,
                sent_ms: at,
            },
            now,
        );
        self.apply(&inputs, now)
    }

    fn life(&mut self, life: Life, now: u64) -> InteractionStatus {
        let inputs = self.touch.life(life);
        self.apply(&inputs, now)
    }

    /// Resumed and focused at `now`, then ticks until the host sees the gate armed.
    fn shown(&mut self, now: &mut u64) {
        let _ = self.life(Life::Resumed, *now);
        let _ = self.life(Life::FocusGained, *now);
        while self.armed_since.is_none() {
            *now += 50;
            let _ = self.tick(*now, *now);
        }
    }
}

fn finger(action: i32, x: i32, y: i32, at: u64, down: u64) -> Touch {
    Touch {
        rev: 1,
        action,
        pointers: 1,
        samples: vec![Sample { x, y, event_ms: at }],
        down_ms: down,
        sent_ms: at,
        scroll: 0,
        flags: 0,
        source: SOURCE_TOUCHSCREEN,
        tool: TOOL_TYPE_FINGER,
        focus: true,
    }
}

/// 2026-11-28 (A3-9 review): a High hold completes at its release after 2 s, never on a tick
/// (before, the tick at 2 s approved).
#[test]
fn a_clean_two_second_hold_approves_high_and_a_tap_standard() {
    let mut world = World::new(true);
    let mut now = START;
    world.shown(&mut now);
    let down = now;
    assert_eq!(
        world.touch(&finger(ACTION_DOWN, 750, 1_700, down, down), now),
        InteractionStatus::Pending
    );
    while now < down + 2_500 {
        now += 50;
        assert_eq!(world.tick(now, now), InteractionStatus::Pending, "{now}");
    }
    assert!(world.session.interaction().hold_source().is_some());
    now += 20;
    assert_eq!(
        world.touch(&finger(ACTION_UP, 750, 1_700, now, down), now),
        InteractionStatus::Approved
    );
    assert!(now >= down + HIGH_RISK_HOLD_MS);

    let mut world = World::new(false);
    let mut now = START;
    world.shown(&mut now);
    let down = now;
    let _ = world.touch(&finger(ACTION_DOWN, 750, 1_700, down, down), now);
    now += 80;
    assert_eq!(
        world.touch(&finger(ACTION_UP, 750, 1_700, now, down), now),
        InteractionStatus::Approved
    );
}

/// The A3 plan critic's case 10 through the engine: a 0.2 s tap whose release is handled 2 s
/// later (no tick between) never approves a High request; with the ticks in time, a 0.2 s tap is
/// too short.
#[test]
fn a_stalled_short_tap_never_approves_high() {
    let mut world = World::new(true);
    let mut now = START;
    world.shown(&mut now);
    let down = now;
    let _ = world.touch(&finger(ACTION_DOWN, 750, 1_700, down, down), now);
    let release = Touch {
        sent_ms: down + 2_200,
        ..finger(ACTION_UP, 750, 1_700, down + 200, down)
    };
    assert_eq!(
        world.touch(&release, down + 2_200),
        InteractionStatus::Pending
    );
    // The ticks after it go on: the hold was reset, nothing completes.
    let mut now = down + 2_200;
    for _ in 0..60 {
        now += 50;
        assert_eq!(world.tick(now, now), InteractionStatus::Pending);
    }
}

/// 2026-11-28 (A3-9 review, the reviewer's probe): a 0.2 s tap whose release reaches Rust 2 s
/// late while the window's ticks keep coming in time (an input queue delayed apart from the
/// timer) never approves a High request: no tick completes the hold, and the late release is
/// judged by its own event time. Before the review the tick at 2 s approved.
#[test]
fn a_late_release_with_live_ticks_never_approves_high() {
    let mut world = World::new(true);
    let mut now = START;
    world.shown(&mut now);
    let down = now;
    let _ = world.touch(&finger(ACTION_DOWN, 750, 1_700, down, down), now);
    while now < down + 2_000 {
        now += 50;
        assert_eq!(world.tick(now, now), InteractionStatus::Pending, "{now}");
    }
    // The release of the finger lifted at 0.2 s, sent by Java when it got it.
    let release = Touch {
        sent_ms: now,
        ..finger(ACTION_UP, 750, 1_700, down + 200, down)
    };
    assert_eq!(world.touch(&release, now), InteractionStatus::Pending);
    for _ in 0..60 {
        now += 50;
        assert_eq!(world.tick(now, now), InteractionStatus::Pending);
    }
}

/// A press made before the gate armed but handled after it never starts a hold.
#[test]
fn a_press_made_before_the_arm_never_holds() {
    let mut world = World::new(true);
    let mut now = START;
    let _ = world.life(Life::Resumed, now);
    let _ = world.life(Life::FocusGained, now);
    // The press at 0.5 s after the activation, handled at 0.6 s (the gate is not armed yet), and
    // again with the host's view stale: the press made before it is refused.
    let press = now + 500;
    now += 600;
    let _ = world.touch(&finger(ACTION_DOWN, 750, 1_700, press, press), now);
    let mut status = InteractionStatus::Pending;
    for _ in 0..80 {
        now += 50;
        status = world.tick(now, now);
    }
    assert_eq!(status, InteractionStatus::Pending);
    assert_eq!(
        world.touch(&finger(ACTION_UP, 750, 1_700, now, press), now),
        status
    );
}

// ----- fuzz-lite ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound.max(1)
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        let len = u64::try_from(items.len()).unwrap_or(1);
        let at = usize::try_from(self.below(len)).unwrap_or(0);
        items[at]
    }

    fn int(&mut self, low: i32, high: i32) -> i32 {
        let span = u64::try_from(i64::from(high) - i64::from(low) + 1).unwrap_or(1);
        let offset = i64::try_from(self.below(span)).unwrap_or(0);
        i32::try_from(i64::from(low) + offset).unwrap_or(low)
    }

    fn small(&mut self, bound: u64) -> u8 {
        u8::try_from(self.below(bound)).unwrap_or(0)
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

/// One generated fact.
#[derive(Clone, Debug)]
enum Fact {
    Touch(Touch),
    Tick(Stamp),
    Key(Key),
    Life(Life),
    Metrics(u16),
    Map(u64),
    Scrolled(u64, i32),
}

/// The oracle's clean press under way (module doc).
#[derive(Clone, Copy, Debug)]
struct Candidate {
    down: u64,
    scroll: i32,
    last_now: u64,
    last_sent: u64,
    stalled: bool,
}

/// The generator's state of the world.
struct Gen {
    now: u64,
    rev: u64,
    down: u64,
    /// A well-behaved hold under way until this time, if any.
    hold_until: Option<u64>,
    /// 2026-11-28 (A3-9 review): the hold's finger was really lifted at this time, under 2 s
    /// after its press, and its release is still on its way (delivered at `hold_until`, ticks
    /// in time meanwhile). Cleared when that release is generated.
    late_up: Option<u64>,
    /// When the finger of the latest press was really lifted, if that is known to be before its
    /// release arrived (`late_up`); cleared by the next press. No High approval may come from a
    /// press whose finger was lifted before its 2 s.
    lifted: Option<u64>,
    /// The newest touch and tick event times (real ones never go back).
    touch_at: u64,
    tick_at: u64,
}

fn approve_point(rng: &mut Rng) -> (i32, i32) {
    (rng.int(500, 999), rng.int(1_600, 1_799))
}

fn any_point(rng: &mut Rng) -> (i32, i32) {
    match rng.below(10) {
        0..=5 => approve_point(rng),
        6 => (rng.int(0, 499), rng.int(1_600, 1_799)),
        7 => (rng.int(0, 999), rng.int(0, 1_499)),
        _ => (rng.int(-50, 1_100), rng.int(-50, 2_000)),
    }
}

fn gen_action(rng: &mut Rng) -> i32 {
    match rng.below(100) {
        0..=29 => ACTION_DOWN,
        30..=54 => ACTION_MOVE,
        55..=79 => ACTION_UP,
        80..=83 => ACTION_CANCEL,
        84..=87 => ACTION_POINTER_DOWN,
        88..=90 => ACTION_POINTER_UP,
        91..=92 => ACTION_OUTSIDE,
        93..=94 => ACTION_HOVER_MOVE,
        95..=96 => ACTION_BUTTON_PRESS,
        _ => rng.int(-3, 20),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one field of the touch after another"
)]
fn gen_touch(rng: &mut Rng, state: &mut Gen) -> Touch {
    let now = state.now;
    let holding = state.hold_until.is_some();
    let noisy = !holding || rng.chance(3);
    let action = match state.hold_until {
        Some(until) if now >= until => ACTION_UP,
        Some(_) => ACTION_MOVE,
        None => gen_action(rng),
    };
    let event = if noisy && rng.chance(15) {
        match rng.below(3) {
            0 => now.saturating_sub(rng.below(3_000)),
            1 => now + 1 + rng.below(50),
            _ => now.saturating_sub(200 + rng.below(100)),
        }
    } else {
        now.saturating_sub(rng.below(30))
            .max(state.touch_at)
            .min(now)
    };
    let floor = if noisy { 0 } else { state.touch_at };
    state.touch_at = state.touch_at.max(event.min(now));
    if action == ACTION_DOWN {
        state.down = event;
        state.lifted = None;
    }
    let count = match action {
        ACTION_MOVE | ACTION_UP if noisy && rng.chance(2) => 70,
        ACTION_MOVE | ACTION_UP => 1 + rng.below(3),
        _ => 1,
    };
    let mut samples = Vec::new();
    for back in (0..count).rev() {
        let (x, y) = if holding && !(noisy && rng.chance(20)) {
            approve_point(rng)
        } else {
            any_point(rng)
        };
        samples.push(Sample {
            x,
            y,
            event_ms: event.saturating_sub(back * 5).max(floor.min(event)),
        });
    }
    let source = if !noisy || rng.chance(85) {
        SOURCE_TOUCHSCREEN
    } else {
        let random = u32::try_from(rng.below(0x40_0000)).unwrap_or(0);
        rng.pick(&[
            SOURCE_MOUSE,
            SOURCE_TOUCHPAD,
            SOURCE_STYLUS,
            SOURCE_TOUCHSCREEN | SOURCE_STYLUS,
            SOURCE_TOUCHSCREEN | SOURCE_MOUSE,
            random,
        ])
    };
    let tool = if !noisy || rng.chance(85) {
        if source == SOURCE_TOUCHSCREEN | SOURCE_STYLUS {
            TOOL_TYPE_STYLUS
        } else {
            TOOL_TYPE_FINGER
        }
    } else {
        rng.pick(&[0, TOOL_TYPE_MOUSE, 4, 5, 9])
    };
    let random_flags = u32::try_from(rng.below(0x100)).unwrap_or(0);
    Touch {
        rev: if noisy && rng.chance(8) {
            state.rev.wrapping_sub(rng.below(2))
        } else {
            state.rev
        },
        action,
        pointers: if noisy && rng.chance(8) {
            rng.small(4)
        } else {
            1
        },
        samples,
        down_ms: if action == ACTION_DOWN || !(noisy && rng.chance(5)) {
            state.down
        } else {
            rng.below(START * 2)
        },
        sent_ms: if noisy && rng.chance(5) {
            event.saturating_add(rng.below(400)).saturating_sub(100)
        } else if noisy {
            event.max(now.min(event + 3))
        } else {
            now
        },
        scroll: if noisy && rng.chance(8) {
            rng.int(-5, 700)
        } else {
            0
        },
        flags: if noisy && rng.chance(12) {
            rng.pick(&[
                FLAG_WINDOW_IS_OBSCURED,
                FLAG_WINDOW_IS_PARTIALLY_OBSCURED,
                FLAG_CANCELED,
                random_flags,
            ])
        } else {
            0
        },
        source,
        tool,
        focus: !noisy || rng.chance(95),
    }
}

fn gen_noise(rng: &mut Rng, state: &mut Gen) -> Fact {
    match rng.below(5) {
        0 => Fact::Key(Key {
            code: rng.pick(&[
                KEYCODE_ENTER,
                KEYCODE_SPACE,
                KEYCODE_ESCAPE,
                KEYCODE_BACK,
                29,
            ]),
            down: rng.chance(50),
            repeat: u32::from(rng.small(3)),
            stamp: Stamp {
                event_ms: state.now.saturating_sub(rng.below(400)),
                sent_ms: state.now,
            },
        }),
        1 => Fact::Life(rng.pick(&[
            Life::Resumed,
            Life::Paused,
            Life::FocusGained,
            Life::FocusLost,
        ])),
        2 => Fact::Metrics(u16::from(rng.small(100))),
        3 => {
            if rng.chance(50) {
                state.rev += 1;
            }
            Fact::Map(state.rev)
        }
        _ => Fact::Scrolled(state.rev, rng.int(-5, 600)),
    }
}

fn gen_fact(rng: &mut Rng, state: &mut Gen) -> Fact {
    if let Some(until) = state.hold_until {
        if state.now >= until {
            if let Some(lift) = state.late_up.take() {
                state.hold_until = None;
                // The release of a finger lifted earlier, sent by Java when it got it.
                let (x, y) = approve_point(rng);
                let event = lift.max(state.touch_at);
                state.touch_at = event;
                return Fact::Touch(Touch {
                    rev: state.rev,
                    action: ACTION_UP,
                    pointers: 1,
                    samples: vec![Sample {
                        x,
                        y,
                        event_ms: event,
                    }],
                    down_ms: state.down,
                    sent_ms: state.now,
                    scroll: 0,
                    flags: 0,
                    source: SOURCE_TOUCHSCREEN,
                    tool: TOOL_TYPE_FINGER,
                    focus: true,
                });
            }
            // The release (`gen_touch` reads the hold), then the hold is over.
            let touch = gen_touch(rng, state);
            state.hold_until = None;
            return Fact::Touch(touch);
        }
        if state.late_up.is_some() {
            // The finger is up: no touch of it comes before its release; the ticks keep coming.
            return if rng.chance(90) {
                let at = state.now.saturating_sub(rng.below(20)).max(state.tick_at);
                state.tick_at = at;
                Fact::Tick(Stamp {
                    event_ms: at,
                    sent_ms: state.now,
                })
            } else {
                gen_noise(rng, state)
            };
        }
        return if rng.chance(70) {
            let at = state.now.saturating_sub(rng.below(20)).max(state.tick_at);
            state.tick_at = at;
            Fact::Tick(Stamp {
                event_ms: at,
                sent_ms: state.now,
            })
        } else if rng.chance(3) {
            gen_noise(rng, state)
        } else {
            Fact::Touch(gen_touch(rng, state))
        };
    }
    if rng.chance(8) {
        // A well-behaved press on `승인`, to be held for 0.1–3 s; or (2026-11-28 A3-9 review)
        // lifted after 0.1–1.9 s with its release delivered 2–2.5 s after the press.
        let (x, y) = approve_point(rng);
        state.down = state.now;
        state.touch_at = state.now;
        if rng.chance(25) {
            let lift = state.now + 100 + rng.below(1_800);
            state.late_up = Some(lift);
            state.lifted = Some(lift);
            state.hold_until = Some(state.now + HIGH_RISK_HOLD_MS + rng.below(500));
        } else {
            state.late_up = None;
            state.lifted = None;
            state.hold_until = Some(state.now + 100 + rng.below(2_900));
        }
        return Fact::Touch(Touch {
            rev: state.rev,
            action: ACTION_DOWN,
            pointers: 1,
            samples: vec![Sample {
                x,
                y,
                event_ms: state.now,
            }],
            down_ms: state.now,
            sent_ms: state.now,
            scroll: 0,
            flags: 0,
            source: SOURCE_TOUCHSCREEN,
            tool: TOOL_TYPE_FINGER,
            focus: true,
        });
    }
    match rng.below(100) {
        0..=39 => {
            let bound = if rng.chance(5) { 600 } else { 30 };
            let lag = rng.below(bound);
            let at = state.now.saturating_sub(lag);
            state.tick_at = state.tick_at.max(at);
            Fact::Tick(Stamp {
                event_ms: at,
                sent_ms: state.now,
            })
        }
        40..=84 => Fact::Touch(gen_touch(rng, state)),
        _ => gen_noise(rng, state),
    }
}

/// Whether the oracle sees `touch` as a clean fact of a press on `승인` (module doc), judged
/// independently of the map and more loosely than the mapper (so that a mapper approval the
/// oracle refuses is a real finding): a touchscreen finger or stylus with no mouse bit, neither
/// obscured flag nor `FLAG_CANCELED`, one pointer, focused, the current revision, the scroll of
/// the press (`scroll`, in range), each sample on `승인` and fresh, and no time ahead of its
/// sending or handling.
fn clean_on_approve(touch: &Touch, rev: u64, foreground: bool, scroll: i32, now: u64) -> bool {
    let device = touch.source & SOURCE_TOUCHSCREEN == SOURCE_TOUCHSCREEN
        && touch.source & SOURCE_MOUSE != SOURCE_MOUSE
        && matches!(touch.tool, TOOL_TYPE_FINGER | TOOL_TYPE_STYLUS);
    let flags = FLAG_WINDOW_IS_OBSCURED | FLAG_WINDOW_IS_PARTIALLY_OBSCURED | FLAG_CANCELED;
    device
        && touch.flags & flags == 0
        && touch.pointers == 1
        && touch.focus
        && foreground
        && touch.rev == rev
        && touch.scroll == scroll
        && (0..=500).contains(&scroll)
        && touch.sent_ms <= now
        && touch.samples.iter().all(|sample| {
            APPROVE.contains(sample.x, sample.y)
                && sample.event_ms <= touch.sent_ms
                && now.saturating_sub(sample.event_ms) <= MAX_AGE_MS
        })
}

/// What the oracle keeps of the press after `fact`, handled at `now` with the host's
/// `armed_since`.
fn oracle_after(
    fact: &Fact,
    candidate: Option<Candidate>,
    oracle: &mut Oracle,
    armed_since: Option<u64>,
    now: u64,
) -> Option<Candidate> {
    match fact {
        Fact::Touch(touch) => {
            let first = touch.samples.first().map_or(0, |sample| sample.event_ms);
            let scroll = match (touch.action, candidate) {
                (ACTION_MOVE | ACTION_UP, Some(press)) => press.scroll,
                _ => touch.scroll,
            };
            let clean = clean_on_approve(touch, oracle.rev, oracle.foreground(), scroll, now);
            let flags = FLAG_WINDOW_IS_OBSCURED | FLAG_WINDOW_IS_PARTIALLY_OBSCURED;
            match touch.action {
                ACTION_DOWN => {
                    let spaced = oracle.last_down.is_none_or(|down| first >= down + 1_000);
                    let armed = armed_since.is_some_and(|since| since <= first);
                    oracle.last_down = Some(
                        oracle
                            .last_down
                            .map_or(first.min(now), |down| down.max(first.min(now))),
                    );
                    (clean && spaced && armed && touch.samples.len() == 1).then_some(Candidate {
                        down: first,
                        scroll: touch.scroll,
                        last_now: now,
                        last_sent: touch.sent_ms,
                        stalled: false,
                    })
                }
                ACTION_MOVE | ACTION_UP => candidate.filter(|_| clean),
                7..=10 | 12 => candidate.filter(|_| touch.flags & flags == 0),
                _ => None,
            }
        }
        Fact::Tick(_) | Fact::Scrolled(..) => candidate,
        Fact::Key(key) if !key.down => candidate,
        Fact::Life(_) => candidate.filter(|_| oracle.foreground()),
        Fact::Map(rev) if *rev == oracle.rev => candidate,
        Fact::Key(_) | Fact::Metrics(_) | Fact::Map(_) => None,
    }
}

/// The oracle's own view of the window.
struct Oracle {
    resumed: bool,
    focused: bool,
    rev: u64,
    last_down: Option<u64>,
}

impl Oracle {
    const fn foreground(&self) -> bool {
        self.resumed && self.focused
    }
}

/// One run of up to 160 facts on a High (`high`) or Standard session; counts its approval.
#[expect(
    clippy::too_many_lines,
    reason = "the generator, the map, the session and the oracle in one loop"
)]
fn fuzz_run(rng: &mut Rng, high: bool, approvals: &mut u32) {
    let mut world = World::new(high);
    let mut state = Gen {
        now: START,
        rev: 1,
        down: START,
        hold_until: None,
        late_up: None,
        lifted: None,
        touch_at: 0,
        tick_at: 0,
    };
    let mut oracle = Oracle {
        resumed: false,
        focused: false,
        rev: 1,
        last_down: None,
    };
    if rng.chance(90) {
        let _ = world.life(Life::Resumed, state.now);
        let _ = world.life(Life::FocusGained, state.now);
        oracle.resumed = true;
        oracle.focused = true;
    }
    let mut candidate: Option<Candidate> = None;
    for _ in 0..160 {
        // During a well-behaved hold (and while its release is on its way) the window's timer
        // keeps its time, mostly: a High hold now approves only at its release, so the run needs
        // holds that last their 2 s (2026-11-28 A3-9 review).
        state.now += if state.hold_until.is_some() && rng.chance(97) {
            10 + rng.below(40)
        } else {
            match rng.below(100) {
                0..=4 => 0,
                5..=89 => 10 + rng.below(50),
                90..=96 => 200 + rng.below(100),
                _ => 300 + rng.below(3_000),
            }
        };
        let now = state.now;
        let fact = gen_fact(rng, &mut state);
        let sent = match &fact {
            Fact::Touch(touch) => Some(touch.sent_ms),
            Fact::Tick(stamp) => Some(stamp.sent_ms),
            Fact::Key(key) => Some(key.stamp.sent_ms),
            _ => None,
        };
        // The gaps of the press under way, before the fact is handled.
        if let Some(press) = candidate.as_mut() {
            let gap = now.saturating_sub(press.last_now) > 250
                || sent.is_some_and(|sent| sent.saturating_sub(press.last_sent) > 250);
            press.stalled |= gap;
            press.last_now = now;
            if let Some(sent) = sent {
                press.last_sent = press.last_sent.max(sent);
            }
        }
        let armed_since = world.armed_since;
        let inputs = match &fact {
            Fact::Touch(touch) => world.touch.touch(touch, armed_since, now),
            Fact::Tick(stamp) => world.touch.tick(*stamp, now),
            Fact::Key(key) => world.touch.key(*key, now),
            Fact::Life(life) => {
                match life {
                    Life::Resumed => oracle.resumed = true,
                    Life::Paused => oracle.resumed = false,
                    Life::FocusGained => oracle.focused = true,
                    Life::FocusLost => oracle.focused = false,
                }
                world.touch.life(*life)
            }
            Fact::Metrics(columns) => world.touch.metrics(*columns),
            Fact::Map(rev) => world.touch.set_map(map(*rev, high)),
            Fact::Scrolled(rev, scroll) => world.touch.scrolled(*rev, *scroll),
        };
        let status = world.apply(&inputs, now);
        candidate = oracle_after(&fact, candidate, &mut oracle, armed_since, now);
        if let Fact::Map(rev) = fact {
            oracle.rev = rev;
        }
        if status == InteractionStatus::Approved {
            *approvals += 1;
            // 2026-11-28 (A3-9 review): only a release approves, High included (before, a tick
            // handled 2 s after the press could, and the oracle checked only that handling time).
            assert!(
                matches!(&fact, Fact::Touch(touch) if touch.action == ACTION_UP),
                "approved by {fact:?}"
            );
            let Fact::Touch(touch) = &fact else {
                return;
            };
            assert!(
                candidate.is_some(),
                "approved with no clean press on `승인`: {fact:?}"
            );
            let Some(press) = candidate else {
                return;
            };
            assert!(
                !press.stalled,
                "approved across a stall: {fact:?} {press:?}"
            );
            let at = touch.samples.last().map_or(0, |sample| sample.event_ms);
            assert!(
                !high || at >= press.down + HIGH_RISK_HOLD_MS,
                "a High release under 2 s: {fact:?} {press:?}"
            );
            // A finger really lifted before its 2 s, whose release was still on its way, never
            // approves High (the release that arrives is late; nothing before it completes).
            assert!(
                !high
                    || state
                        .lifted
                        .is_none_or(|lift| lift >= press.down + HIGH_RISK_HOLD_MS),
                "a High hold approved after its finger was lifted: {fact:?} {press:?} {:?}",
                state.lifted
            );
            return;
        }
        if status == InteractionStatus::Rejected {
            return;
        }
    }
}

#[test]
#[ignore = "fuzz-lite: run with --ignored (scripts/check.ps1 runs it with YW_FUZZ_RUNS)"]
fn fuzz_lite_android_approval_touch() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut approvals = [0_u32; 2];
    for run in 0..runs() {
        let high = run % 2 == 0;
        fuzz_run(&mut rng, high, &mut approvals[usize::from(high)]);
    }
    assert!(
        runs() < 1_000 || approvals.iter().all(|&count| count > 0),
        "the fuzz reached no approval: {approvals:?}"
    );
}
