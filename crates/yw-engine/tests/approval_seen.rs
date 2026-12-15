//! Width and arming regressions, spec/15 §8.5. The historical fuzz target name stays.
//! 2026-12-16: before, these tests required scrolling through all critical regions.

use core::fmt::Write as _;

use yw_core::approval::{
    AccountRef, ApprovalDisplay, ApprovalId, ApprovalKind, ApprovalOrigin, ApprovalRequest,
    ChainRef, DisplayField, FieldKey, RiskLevel, RuleId, SigningPayload, SimulationBinding,
    Warning,
};
use yw_core::bip32::path::AccountIndex;
use yw_core::evm::address::Address;
use yw_core::evm::chain::SEPOLIA_GENESIS;
use yw_core::lang::{Lang, Text};
use yw_core::vault::EvmKeySource;
use yw_engine::approval::flow::{BarSource, bar_facts};
use yw_engine::approval::interaction::{
    APPROVE_ARM_DELAY_MS, ApprovalGate, ApprovalSession, ConnectView, HIGH_RISK_HOLD_MS,
    InteractionEvent, InteractionRisk, InteractionStatus, MIN_ARM_COLUMNS, PrepareStage,
    PrepareState, ReadyContent, ack_needed, interaction_risk,
};
use yw_engine::approval::text;
use yw_engine::approval::view::{
    ApprovalView, Block, HexRows, NARROW_HEX_COLUMNS, WIDE_HEX_COLUMNS, calldata_rows,
    calldata_rows_in, signing_view, signing_view_in, view, view_in,
};
use yw_engine::errors::ErrorCode;

const PRESS: InteractionEvent = InteractionEvent::PointerPressed {
    inside: true,
    click_through: false,
    physical_down: true,
};
const RELEASE: InteractionEvent = InteractionEvent::PointerReleased {
    physical_down: false,
};
const ENTER: InteractionEvent = InteractionEvent::ApproveActivated { physical: true };

// ----- helpers -----------------------------------------------------------------------------

fn request(risk: RiskLevel, fields: Vec<DisplayField>) -> ApprovalRequest {
    ApprovalRequest {
        id: ApprovalId([9; 16]),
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
            lang: Lang::Ko,
            title: "[Sepolia 테스트넷] 시험".to_owned(),
            fields,
            warnings: if risk == RiskLevel::Info {
                Vec::new()
            } else {
                vec![Warning {
                    rule: RuleId::new(b'E', 1),
                    level: risk,
                    text: "경고".to_owned(),
                }]
            },
            risk,
            ack_required: risk == RiskLevel::High,
        },
        simulation: SimulationBinding::NotApplicable,
        created_unix_ms: 0,
        expires_unix_ms: 120_000,
        digest: [0; 32],
    }
}

fn signing(risk: RiskLevel) -> PrepareState {
    PrepareState::Ready(ReadyContent::Signing(Box::new(request(risk, Vec::new()))))
}

fn connect() -> PrepareState {
    PrepareState::Ready(ReadyContent::Connect(ConnectView { accounts: 2 }))
}

fn gate(prepare: PrepareState, now: u64) -> ApprovalGate {
    ApprovalGate {
        prepare,
        ack_checked: false,
        connect_selected: 1,
        ready_at_ms: now,
        is_foreground: true,
        deadline_ms: now + 120_000,
        submitting: false,
    }
}

fn session(prepare: PrepareState, now: u64) -> ApprovalSession {
    ApprovalSession::new(gate(prepare, now), now).unwrap_or_else(|_| unreachable!("valid session"))
}

fn bar(
    session: &ApprovalSession,
    view: &ApprovalView,
    connect: bool,
    now: u64,
) -> (Text, Option<Text>, bool) {
    let facts = bar_facts(
        &BarSource {
            lang: Lang::En,
            session,
            view,
            connect,
            early_release: false,
            status: None,
        },
        now,
    );
    (facts.label, facts.step, facts.armed)
}

/// The rows follow the columns when the shell reports them (8 bytes below 40, 32 from 80), the
/// width class otherwise (Windows: `calldata_rows`, `signing_view` and `view` are unchanged).
#[test]
fn hex_rows_follow_the_columns_or_the_width_class() {
    assert_eq!(HexRows::of(true, None), HexRows::Wide);
    assert_eq!(HexRows::of(false, None), HexRows::Normal);
    for wide in [false, true] {
        assert_eq!(
            HexRows::of(wide, Some(NARROW_HEX_COLUMNS - 1)),
            HexRows::Narrow
        );
        assert_eq!(HexRows::of(wide, Some(0)), HexRows::Narrow);
        assert_eq!(HexRows::of(wide, Some(NARROW_HEX_COLUMNS)), HexRows::Normal);
        assert_eq!(
            HexRows::of(wide, Some(WIDE_HEX_COLUMNS - 1)),
            HexRows::Normal
        );
        assert_eq!(HexRows::of(wide, Some(WIDE_HEX_COLUMNS)), HexRows::Wide);
    }
    let hex = (0..40_u8).fold(String::new(), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    });
    let value = format!("transfer(address,uint256)\n0x{hex}");
    assert_eq!(
        calldata_rows_in(&value, HexRows::Narrow),
        format!(
            "transfer(address,uint256)\n[0x0000] {}\n[0x0004] {}\n[0x000c] {}\n[0x0014] {}\n[0x001c] {}\n[0x0024] {}",
            &hex[..8],
            &hex[8..24],
            &hex[24..40],
            &hex[40..56],
            &hex[56..72],
            &hex[72..]
        )
    );
    for wide in [false, true] {
        assert_eq!(
            calldata_rows(&value, wide),
            calldata_rows_in(&value, HexRows::of(wide, None))
        );
    }
    // The rows are only presentation: the digits are all there, in order.
    let digits: String = calldata_rows_in(&value, HexRows::Narrow)
        .lines()
        .skip(1)
        .filter_map(|line| line.split(' ').nth(1))
        .collect();
    assert_eq!(digits, hex);

    let calldata = DisplayField {
        key: FieldKey::CALLDATA,
        sub_label: String::new(),
        value,
        critical: false,
        volatile: false,
    };
    let request = request(RiskLevel::Info, vec![calldata]);
    for wide in [false, true] {
        assert_eq!(
            signing_view(&request, true, wide, Vec::new(), true),
            signing_view_in(&request, true, HexRows::of(wide, None), Vec::new(), true)
        );
        let state = PrepareState::Ready(ReadyContent::Signing(Box::new(request.clone())));
        assert_eq!(
            view(Lang::Ko, &state, 0, true, wide, Vec::new(), false, None),
            view_in(
                Lang::Ko,
                &state,
                0,
                true,
                HexRows::of(wide, None),
                Vec::new(),
                false,
                None
            )
        );
    }
    let narrow = signing_view_in(&request, true, HexRows::Narrow, Vec::new(), true)
        .unwrap_or_else(|_| unreachable!("a valid display"));
    assert!(narrow.blocks.iter().any(|block| matches!(
        block,
        Block::Field { value, mono: true, .. } if value.contains("\n[0x0004] ") && value.lines().count() == 7
    )));
}

// ----- the session -------------------------------------------------------------------------

/// Windows can arm without reporting columns.
#[test]
fn without_display_facts_the_rules_are_off() {
    let mut s = session(signing(RiskLevel::Info), 0);
    assert!(!s.too_narrow());
    assert_eq!(s.gate.ready_at_ms, 0);
    assert_eq!(
        s.event(APPROVE_ARM_DELAY_MS, ENTER),
        InteractionStatus::Approved
    );
}

/// Fewer than 28 columns never arms, 28 arms again after the delay.
#[test]
fn too_few_columns_never_arm() {
    let mut s = session(signing(RiskLevel::Info), 0);
    s.display_changed(0, MIN_ARM_COLUMNS - 1);
    assert!(s.too_narrow());
    for at in [1_000, 10_000, 60_000] {
        assert_eq!(s.event(at, ENTER), InteractionStatus::Pending);
    }
    s.display_changed(61_000, MIN_ARM_COLUMNS);
    assert!(!s.too_narrow());
    assert_eq!(
        s.event(61_999, InteractionEvent::Tick),
        InteractionStatus::Pending
    );
    assert_eq!(s.event(62_000, ENTER), InteractionStatus::Approved);
}

/// Android waits for width even without a scroll requirement.
#[test]
fn nothing_arms_before_the_first_display_facts() {
    let mut s = session(signing(RiskLevel::Info), 0);
    s.await_display_facts(0);
    assert!(s.display_facts_pending() && !s.too_narrow());
    let plain = ApprovalView::default();
    for at in [1_000, 10_000, 100_000] {
        assert_eq!(
            s.event(at, InteractionEvent::Tick),
            InteractionStatus::Pending
        );
        assert!(!s.approve_ready(at) && !s.arm_waiting(at));
        assert_eq!(s.event(at, ENTER), InteractionStatus::Pending);
        assert!(!bar(&s, &plain, false, at).2);
    }
    s.display_changed(101_000, 60);
    assert!(!s.display_facts_pending());
    assert_eq!(
        s.event(101_999, InteractionEvent::Tick),
        InteractionStatus::Pending
    );
    assert_eq!(s.event(102_000, ENTER), InteractionStatus::Approved);
}

/// 2026-11-28 (A3-9 review, spec/15 §8.6 (c)): a session that completes High holds only at their
/// release approves on no tick or other event after 2 s — the release of a short tap may still be
/// on its way — but at the hold's own release once 2 s have run by the processing time; a
/// release before then, or one of another source, completes nothing. The rule survives a content
/// replacement. Without it (Windows) the tick at 2 s completes the hold, as before.
#[test]
fn a_release_rule_session_completes_a_high_hold_only_at_its_release() {
    let space_release = InteractionEvent::SpaceReleased {
        physical_down: false,
    };
    let held = |release_rule: bool| {
        let mut s = session(signing(RiskLevel::High), 0);
        if release_rule {
            s.complete_holds_at_release();
        }
        s.set_ack(0, true);
        assert_eq!(s.event(1_000, PRESS), InteractionStatus::Pending);
        assert!(s.interaction().hold_source().is_some());
        s
    };
    // Windows: the tick at 2 s completes it.
    let mut s = held(false);
    assert!(!s.holds_complete_at_release());
    assert_eq!(
        s.event(1_000 + HIGH_RISK_HOLD_MS, InteractionEvent::Tick),
        InteractionStatus::Approved
    );
    // The rule: ticks, moves inside the button and a release of another source do not complete
    // it; its own release does.
    let mut s = held(true);
    assert!(s.holds_complete_at_release());
    for at in [3_000, 3_050, 5_000, 9_000] {
        assert_eq!(
            s.event(at, InteractionEvent::Tick),
            InteractionStatus::Pending
        );
        assert_eq!(
            s.event(at, InteractionEvent::PointerMoved { inside: true }),
            InteractionStatus::Pending
        );
    }
    assert_eq!(s.event(9_100, space_release), InteractionStatus::Pending);
    assert!(s.interaction().hold_source().is_some(), "still held");
    assert_eq!(s.event(9_200, RELEASE), InteractionStatus::Approved);
    // A release before 2 s by the processing time completes nothing and ends the hold.
    let mut s = held(true);
    assert_eq!(
        s.event(1_000 + HIGH_RISK_HOLD_MS - 1, RELEASE),
        InteractionStatus::Pending
    );
    assert!(s.interaction().hold_source().is_none());
    assert_eq!(
        s.event(1_000 + 2 * HIGH_RISK_HOLD_MS, InteractionEvent::Tick),
        InteractionStatus::Pending
    );
    // Kept across a content replacement.
    let mut s = held(true);
    assert!(s.replace_content(1_500, signing(RiskLevel::High)).is_ok());
    assert!(s.holds_complete_at_release());
    s.set_ack(1_500, true);
    assert_eq!(s.event(3_000, PRESS), InteractionStatus::Pending);
    assert!(s.interaction().hold_source().is_some());
    assert_eq!(
        s.event(3_000 + HIGH_RISK_HOLD_MS, InteractionEvent::Tick),
        InteractionStatus::Pending
    );
    assert_eq!(
        s.event(3_000 + HIGH_RISK_HOLD_MS + 50, RELEASE),
        InteractionStatus::Approved
    );
}

/// The bar explains the width limit and still shows blocked content.
#[test]
fn the_bar_says_what_holds_the_button() {
    let plain = ApprovalView::default();
    let mut s = session(connect(), 0);
    s.display_changed(5_000, 60);
    assert_eq!(
        bar(&s, &plain, true, 5_500),
        (text::CONNECT, Some(text::ARM_WAIT), false)
    );
    let _ = s.event(6_000, InteractionEvent::Tick);
    assert_eq!(bar(&s, &plain, true, 6_000), (text::CONNECT, None, true));

    let high = session(signing(RiskLevel::High), 0);
    let high_view = ApprovalView {
        high: true,
        ..ApprovalView::default()
    };
    assert_eq!(
        bar(&high, &high_view, false, 2_000),
        (text::APPROVE_HOLD, Some(text::ACK_FIRST), false)
    );
    let blocked = ApprovalView {
        blocked: true,
        ..ApprovalView::default()
    };
    assert_eq!(bar(&high, &blocked, false, 2_000).0, text::CANNOT_APPROVE);

    let mut narrow = session(signing(RiskLevel::Info), 0);
    narrow.display_changed(0, 20);
    assert_eq!(
        bar(&narrow, &plain, false, 5_000),
        (text::APPROVE, Some(text::WIDEN), false)
    );

    // Preparing and failed content keep their own labels.
    for content in [
        PrepareState::Preparing(PrepareStage::Building),
        PrepareState::Failed {
            code: ErrorCode::App009,
            retryable: true,
        },
    ] {
        let mut s = session(content.clone(), 0);
        assert_eq!(
            bar(&s, &plain, false, 5_000),
            (text::APPROVE, None, false),
            "{content:?}"
        );
        s.display_changed(5_000, 20);
        assert!(s.too_narrow());
        assert_eq!(
            bar(&s, &plain, false, 6_000),
            (text::APPROVE, None, false),
            "{content:?}"
        );
    }
}

// ----- fuzz-lite (spec/09 §2.4, target `approval_seen`) -------------------------------------

/// Iterations: `YW_FUZZ_RUNS` when set to a positive number (the short smoke run of
/// `scripts/check.ps1`), otherwise 1,000,000 (spec/09 §2.4).
#[expect(
    clippy::disallowed_methods,
    reason = "the iteration count of a test tool; yw-engine itself never reads the environment"
)]
fn fuzz_runs() -> u32 {
    std::env::var("YW_FUZZ_RUNS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|&runs| runs > 0)
        .unwrap_or(1_000_000)
}

/// xorshift64* (the seed is fixed in the test).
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

    fn flag(&mut self) -> bool {
        self.next() & 1 == 1
    }
}

fn fuzz_content(rng: &mut Rng) -> PrepareState {
    match rng.below(6) {
        0 | 1 => signing(RiskLevel::Info),
        2 | 3 => signing(RiskLevel::High),
        4 => connect(),
        _ => PrepareState::Preparing(PrepareStage::Building),
    }
}

fn fuzz_event(rng: &mut Rng) -> InteractionEvent {
    match rng.below(14) {
        0..=2 => InteractionEvent::Tick,
        3 => InteractionEvent::ApproveActivated {
            physical: rng.below(4) != 0,
        },
        4 => InteractionEvent::RejectActivated,
        5 | 6 => InteractionEvent::PointerPressed {
            inside: rng.below(4) != 0,
            click_through: rng.below(4) == 0,
            physical_down: rng.below(4) != 0,
        },
        7 => InteractionEvent::PointerMoved {
            inside: rng.below(4) != 0,
        },
        8 => InteractionEvent::PointerReleased {
            physical_down: rng.below(4) == 0,
        },
        9 => InteractionEvent::SpacePressed {
            repeat: rng.below(4) == 0,
            physical_down: rng.below(4) != 0,
        },
        10 => InteractionEvent::SpaceReleased {
            physical_down: rng.below(4) == 0,
        },
        11 => match rng.below(4) {
            0 => InteractionEvent::FocusLost,
            1 => InteractionEvent::ForegroundLost,
            2 => InteractionEvent::CaptureLost,
            _ => InteractionEvent::CancelMode,
        },
        _ => InteractionEvent::OtherPress,
    }
}

/// The gate's conditions written out again (spec/04 §3.4), not through `can_approve`.
fn fuzz_gate_open(gate: &ApprovalGate, now: u64) -> bool {
    let content = match &gate.prepare {
        PrepareState::Ready(ReadyContent::Signing(request)) => {
            request.display.risk != RiskLevel::Blocked && (!ack_needed(request) || gate.ack_checked)
        }
        PrepareState::Ready(ReadyContent::Connect(_)) => (1..=16).contains(&gate.connect_selected),
        PrepareState::Preparing(_) | PrepareState::Failed { .. } => false,
    };
    content
        && now >= gate.ready_at_ms + APPROVE_ARM_DELAY_MS
        && gate.is_foreground
        && now < gate.deadline_ms
        && !gate.submitting
}

fn fuzz_risk(gate: &ApprovalGate) -> Option<InteractionRisk> {
    match &gate.prepare {
        PrepareState::Ready(ReadyContent::Signing(request)) => interaction_risk(request),
        PrepareState::Ready(ReadyContent::Connect(_)) => Some(InteractionRisk::Standard),
        PrepareState::Preparing(_) | PrepareState::Failed { .. } => None,
    }
}

/// The narrow-screen rules as the fuzz models them, apart from the session.
#[derive(Default)]
struct Model {
    measured: bool,
    narrow: bool,
    /// The session waits for its first display facts (`await_display_facts`).
    facts_pending: bool,
    measured_at: Option<u64>,
    hold: Option<(u64, Option<u64>)>,
}

impl Model {
    fn allows(&self, now: u64) -> bool {
        !self.narrow
            && !self.facts_pending
            && self
                .measured_at
                .is_none_or(|at| now >= at + APPROVE_ARM_DELAY_MS)
    }
}

/// Compare Android width and timing checks against the same Windows inputs.
struct Pair {
    on: ApprovalSession,
    off: ApprovalSession,
    model: Model,
}

impl Pair {
    fn new(prepare: &PrepareState, now: u64, foreground: bool, ack: bool) -> Self {
        let make = || {
            let mut gate = gate(prepare.clone(), now);
            gate.is_foreground = foreground;
            gate.ack_checked = ack;
            ApprovalSession::new(gate, now).unwrap_or_else(|_| unreachable!("valid session"))
        };
        Self {
            on: make(),
            off: make(),
            model: Model::default(),
        }
    }

    /// The measured session cannot arm sooner than the Windows session.
    fn assert_on_narrows(&self, now: u64) {
        assert!(self.on.gate.ready_at_ms >= self.off.gate.ready_at_ms);
        assert!(!self.on.gate.ack_checked || self.off.gate.ack_checked);
        if self.on.approve_ready(now) {
            assert!(
                fuzz_gate_open(&self.off.gate, now),
                "on ready, off gate shut"
            );
            assert!(self.model.allows(now), "ready against the rules");
        }
        assert_eq!(self.on.too_narrow(), self.model.narrow);
        assert_eq!(self.on.display_facts_pending(), self.model.facts_pending);
    }
}

/// Display changes clear a hold and the checkbox.
fn fuzz_other_step(pair: &mut Pair, rng: &mut Rng, now: u64) {
    match rng.below(6) {
        0 => {
            let foreground = rng.below(5) != 0;
            for s in [&mut pair.on, &mut pair.off] {
                s.set_foreground(now, foreground);
            }
        }
        1 => {
            let checked = rng.flag();
            for s in [&mut pair.on, &mut pair.off] {
                s.set_ack(now, checked);
            }
        }
        2 => {
            for s in [&mut pair.on, &mut pair.off] {
                s.restart_arm_delay(now);
            }
        }
        3 => {
            let content = fuzz_content(rng);
            for s in [&mut pair.on, &mut pair.off] {
                let _ = s.replace_content(now, content.clone());
            }
            pair.model.hold = None;
        }
        4 => {
            for s in [&mut pair.on, &mut pair.off] {
                let _ = s.restart_interaction(now);
            }
            pair.model.hold = None;
        }
        _ => {
            let columns = u16::try_from(20 + rng.below(80)).unwrap_or(u16::MAX);
            pair.on.display_changed(now, columns);
            pair.model.measured = true;
            pair.model.narrow = columns < MIN_ARM_COLUMNS;
            pair.model.facts_pending = false;
            pair.model.measured_at = Some(now);
            assert!(
                pair.on.interaction().hold_source().is_none(),
                "a display change kept a hold"
            );
            assert!(
                !pair.on.gate.ack_checked,
                "a display change kept the checkbox"
            );
            pair.model.hold = None;
        }
    }
}

/// Checks one event given to all three sessions. Returns the level of an approval the session
/// with the rules made.
fn fuzz_check_event(pair: &mut Pair, now: u64, event: InteractionEvent) -> Option<InteractionRisk> {
    let on_gate = pair.on.gate.clone();
    let risk = fuzz_risk(&on_gate);
    let before = pair.on.interaction().status();
    let off_before = pair.off.interaction().status();
    let hold = pair.on.interaction().hold_source();
    let spaced = pair
        .on
        .interaction()
        .last_press_ms()
        .is_none_or(|last| now >= last + APPROVE_ARM_DELAY_MS);
    let after = pair.on.event(now, event);
    let off_after = pair.off.event(now, event);
    if off_after == InteractionStatus::Rejected && off_before == InteractionStatus::Pending {
        assert_ne!(
            after,
            InteractionStatus::Pending,
            "off rejected, on did not end"
        );
    }
    if before != InteractionStatus::Pending {
        assert_eq!(after, before, "an event left a terminal status");
        return None;
    }
    if hold.is_none() && pair.on.interaction().hold_source().is_some() {
        assert!(fuzz_gate_open(&on_gate, now), "hold without the gate");
        assert!(
            pair.model.allows(now),
            "hold against the narrow-screen rules"
        );
        assert!(spaced, "hold within 1 s of a press");
        pair.model.hold = Some((now, pair.model.measured_at));
    }
    if pair.on.interaction().hold_source().is_none() && after != InteractionStatus::Approved {
        pair.model.hold = None;
    }
    if after != InteractionStatus::Approved {
        return None;
    }
    // Every approval with the rules is one the sessions without them allow at that moment:
    // their gate is open and their interaction armed by this very event.
    assert!(fuzz_gate_open(&on_gate, now), "approved without the gate");
    assert!(
        fuzz_gate_open(&pair.off.gate, now),
        "approved where off's gate is shut"
    );
    assert!(
        off_before == InteractionStatus::Approved || pair.off.interaction().is_armed(),
        "approved where off is not armed"
    );
    assert!(!pair.model.narrow, "approved below the narrowest width");
    if hold.is_some() {
        let (started, completion) = pair
            .model
            .hold
            .unwrap_or_else(|| unreachable!("a hold the fuzz did not see start"));
        assert_eq!(
            completion, pair.model.measured_at,
            "a view changed under a hold"
        );
        assert!(
            pair.model.allows(started),
            "a hold started against the rules"
        );
    } else {
        assert!(pair.model.allows(now), "approved against the rules");
    }
    match risk {
        Some(InteractionRisk::High) => assert!(hold.is_some(), "High approved without a hold"),
        Some(InteractionRisk::Standard) => {}
        None => unreachable!("approved blocked or preparing content"),
    }
    risk
}

/// Random sessions with and without a width requirement, including missing metrics.
#[test]
#[ignore = "fuzz-lite (spec/09 §2.4 fallback)"]
fn fuzz_lite_approval_seen_only_narrows() {
    let mut rng = Rng(0x5eed_5ee0_a11a_0003);
    let (mut standard, mut high) = (0_u64, 0_u64);
    for _ in 0..fuzz_runs() {
        let mut now = rng.below(5_000);
        let content = fuzz_content(&mut rng);
        let mut pair = Pair::new(&content, now, rng.below(4) != 0, rng.flag());
        // Android starts with unknown width.
        if rng.below(4) != 0 {
            pair.on.await_display_facts(now);
            pair.model.facts_pending = true;
            if rng.below(4) != 0 {
                pair.on.display_changed(now, 60);
                pair.model.measured = true;
                pair.model.measured_at = Some(now);
                pair.model.facts_pending = false;
            }
        }
        let calm = rng.flag();
        for _ in 0..64 {
            now = match rng.below(64) {
                0 => now.saturating_sub(1 + rng.below(100)),
                1..=4 => now + 1_000 + rng.below(3_000),
                5 => now + 20_000 + rng.below(110_000),
                _ => now + rng.below(400),
            };
            if rng.below(if calm { 6 } else { 3 }) == 0 {
                fuzz_other_step(&mut pair, &mut rng, now);
            } else {
                let event =
                    if calm && pair.on.interaction().hold_source().is_some() && rng.below(8) != 0 {
                        InteractionEvent::Tick
                    } else {
                        fuzz_event(&mut rng)
                    };
                // Counted only with the rule on: the approvals the rule let through.
                match fuzz_check_event(&mut pair, now, event) {
                    Some(InteractionRisk::Standard) if pair.model.measured => standard += 1,
                    Some(InteractionRisk::High) if pair.model.measured => high += 1,
                    _ => {}
                }
            }
            assert!(!pair.off.too_narrow());
            pair.assert_on_narrows(now);
        }
    }
    assert!(
        standard > 0 && high > 0,
        "approvals with the rule on: {standard} standard, {high} high"
    );
}
