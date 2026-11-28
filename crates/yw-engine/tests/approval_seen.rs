//! The narrow-screen approval rules (spec/15 §8.5; 2026-11-28 A3-7, 주인 위임 결정(2026-11-26)):
//! "모두 본 뒤 arm" (every critical region of the view drawn on screen once, then the 1 s arm
//! delay again), 8-byte raw hex rows below 40 monospace columns, and never armed below 28.
//! They are private conditions of `ApprovalSession`, off unless the shell reports its display
//! facts (Android; Windows never does), and they only narrow `can_approve`. 2026-11-28 (A3-7
//! review): a shell with the platform flag opens every session with `await_display_facts` (the
//! rule on, nothing armed before the first display facts).
//!
//! A new file, not `approval_interaction.rs`: that file and its fuzz-lite target are frozen
//! (spec/15 §18 40, `frozen-tests.txt`). `fuzz_lite_approval_seen_only_narrows` (spec/09 §2.4,
//! target `approval_seen`) drives a session with the rules and two without them through the same
//! events.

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
    PrepareState, ReadyContent, RegionSet, ack_needed, interaction_risk,
};
use yw_engine::approval::text;
use yw_engine::approval::view::{
    ApprovalView, Band, Block, HexRows, NARROW_HEX_COLUMNS, SeenRegion, Tone, WIDE_HEX_COLUMNS,
    calldata_rows, calldata_rows_in, seen_regions, signing_view, signing_view_in, view, view_in,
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

/// Every region of a view with at most 64.
const ALL: RegionSet = RegionSet {
    base: 0,
    bits: u64::MAX,
};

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

/// A session with the "모두 본 뒤 arm" rule on (60 columns) and a view of `regions` regions
/// drawn, all at `now`.
fn seen_session(prepare: PrepareState, regions: usize, now: u64) -> ApprovalSession {
    let mut s = session(prepare, now);
    s.display_changed(now, 60, true);
    s.seen_view(now, regions);
    s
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

// ----- the region list and the hex rows ----------------------------------------------------

/// The critical regions are the header, the band and every block above `자세히` but the section
/// and sub-headings; the folded details are not.
#[test]
fn seen_regions_are_the_header_band_and_blocks_above_the_details() {
    let field = |value: &str| Block::Field {
        label: "l".to_owned(),
        value: value.to_owned(),
        mono: false,
    };
    let mut view = ApprovalView {
        band: Some(Band {
            head: "h".to_owned(),
            detail: String::new(),
            retry: false,
        }),
        blocks: vec![
            Block::Summary {
                sentence: "s".to_owned(),
                address: None,
                notes: String::new(),
                title: "t".to_owned(),
                remark: None,
            },
            Block::Section("warnings"),
            Block::Warning {
                text: "w".to_owned(),
                tone: Tone::Danger,
            },
            Block::Ack,
            Block::Subheading("sub"),
            field("v"),
            Block::Muted("m".to_owned()),
            Block::RawToggle { open: true },
            field("detail"),
            field("raw"),
        ],
        ..ApprovalView::default()
    };
    assert_eq!(
        seen_regions(&view),
        [
            SeenRegion::Header,
            SeenRegion::Band,
            SeenRegion::Block(0),
            SeenRegion::Block(2),
            SeenRegion::Block(3),
            SeenRegion::Block(5),
            SeenRegion::Block(6),
        ]
    );
    view.band = None;
    view.blocks.truncate(1);
    assert_eq!(
        seen_regions(&view),
        [SeenRegion::Header, SeenRegion::Block(0)]
    );
    assert_eq!(seen_regions(&ApprovalView::default()), [SeenRegion::Header]);
}

#[test]
fn a_region_set_holds_64_regions_from_its_base() {
    let set = RegionSet {
        base: 3,
        bits: 0b101 | (1 << 63),
    };
    let members: Vec<usize> = (0..80).filter(|index| set.contains(*index)).collect();
    assert_eq!(members, [3, 5, 66]);
    let far = RegionSet {
        base: u32::MAX,
        bits: u64::MAX,
    };
    assert!(!far.contains(0) && far.contains(usize::try_from(u32::MAX).unwrap_or(0)));
    assert!(!RegionSet::default().contains(0));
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

/// Off by default (Windows): the seen calls change nothing and the session approves as before.
#[test]
fn without_display_facts_the_rules_are_off() {
    let mut s = session(signing(RiskLevel::Info), 0);
    s.seen_view(0, 5);
    assert!(!s.mark_seen(10, ALL));
    assert!(!s.seen_pending() && !s.too_narrow());
    assert_eq!(s.gate.ready_at_ms, 0);
    assert_eq!(
        s.event(APPROVE_ARM_DELAY_MS, ENTER),
        InteractionStatus::Approved
    );
}

/// With the rule on nothing arms until every region of the view drawn was reported seen, and
/// the report that completes them restarts the 1 s arm delay.
#[test]
fn the_seen_rule_arms_one_second_after_the_last_region() {
    let mut s = seen_session(signing(RiskLevel::Info), 3, 0);
    assert!(s.seen_pending());
    assert_eq!(
        s.event(5_000, InteractionEvent::Tick),
        InteractionStatus::Pending
    );
    assert!(!s.approve_ready(5_000));
    assert!(!s.mark_seen(
        5_000,
        RegionSet {
            base: 0,
            bits: 0b011
        }
    ));
    assert!(
        !s.mark_seen(
            5_000,
            RegionSet {
                base: 3,
                bits: u64::MAX
            }
        ),
        "past the view"
    );
    assert!(s.seen_pending());
    assert_eq!(
        s.event(6_000, ENTER),
        InteractionStatus::Pending,
        "a region unseen"
    );
    assert!(s.mark_seen(7_000, RegionSet { base: 2, bits: 1 }));
    assert!(!s.seen_pending());
    assert_eq!(s.gate.ready_at_ms, 7_000, "the arm delay restarted");
    assert_eq!(
        s.event(7_999, InteractionEvent::Tick),
        InteractionStatus::Pending
    );
    assert!(!s.approve_ready(7_999));
    assert_eq!(
        s.event(8_000, InteractionEvent::Tick),
        InteractionStatus::Pending
    );
    assert!(s.approve_ready(8_000));
    assert_eq!(s.event(8_001, ENTER), InteractionStatus::Approved);
}

/// A view with no region is complete at once (the delay restarts); a view with more than 64
/// regions needs a report per 64.
#[test]
fn views_with_no_region_or_more_than_64() {
    let mut s = seen_session(connect(), 0, 0);
    assert!(!s.seen_pending());
    assert_eq!(s.event(999, ENTER), InteractionStatus::Pending);
    let mut s = seen_session(connect(), 0, 0);
    assert_eq!(s.event(1_000, ENTER), InteractionStatus::Approved);

    let mut s = seen_session(connect(), 70, 0);
    assert!(!s.mark_seen(10, ALL));
    assert!(s.seen_pending());
    assert!(s.mark_seen(
        20,
        RegionSet {
            base: 64,
            bits: 0b11_1111
        }
    ));
    assert_eq!(s.event(1_020, ENTER), InteractionStatus::Approved);
}

/// A new view, a content replacement and a display change forget the regions seen; a display
/// change also clears a hold under way and the checkbox and restarts the delay. `seen_all:
/// false` never turns the rule off.
#[test]
fn a_new_view_a_replacement_or_a_display_change_starts_over() {
    let mut s = seen_session(signing(RiskLevel::High), 1, 0);
    s.set_ack(0, true);
    assert!(s.mark_seen(0, ALL));
    assert_eq!(
        s.event(1_000, InteractionEvent::Tick),
        InteractionStatus::Pending
    );
    assert_eq!(s.event(1_000, PRESS), InteractionStatus::Pending);
    assert!(s.interaction().hold_source().is_some());
    s.display_changed(1_500, 60, false);
    assert!(
        s.interaction().hold_source().is_none(),
        "the hold is cleared"
    );
    assert!(!s.gate.ack_checked, "the checkbox is cleared");
    assert_eq!(s.gate.ready_at_ms, 1_500);
    assert!(s.seen_pending(), "seen_all false does not turn it off");
    // The hold's time passes: nothing approves.
    assert_eq!(
        s.event(3_100, InteractionEvent::Tick),
        InteractionStatus::Pending
    );
    assert_eq!(s.event(3_200, RELEASE), InteractionStatus::Pending);
    s.seen_view(3_300, 1);
    s.set_ack(3_300, true);
    assert!(s.mark_seen(3_400, ALL));
    s.seen_view(3_500, 1);
    assert!(s.seen_pending(), "a new view");
    assert!(s.mark_seen(3_600, ALL));
    assert!(
        s.replace_content(3_700, signing(RiskLevel::High)).is_ok(),
        "same deadline"
    );
    assert!(s.seen_pending(), "a replaced content has no view yet");
    assert!(!s.mark_seen(3_800, ALL), "no view reported");
    s.seen_view(3_900, 1);
    s.set_ack(3_900, true);
    assert!(s.mark_seen(4_000, ALL));
    assert_eq!(s.event(5_000, PRESS), InteractionStatus::Pending);
    assert_eq!(
        s.event(5_000 + HIGH_RISK_HOLD_MS, InteractionEvent::Tick),
        InteractionStatus::Approved
    );
}

/// A hold cannot start before the regions are complete, nor in the second after.
#[test]
fn no_hold_starts_before_completion_and_its_second() {
    let mut s = seen_session(signing(RiskLevel::High), 2, 0);
    s.set_ack(0, true);
    assert_eq!(s.event(2_000, PRESS), InteractionStatus::Pending);
    assert!(s.interaction().hold_source().is_none());
    assert_eq!(s.event(2_100, RELEASE), InteractionStatus::Pending);
    assert!(s.mark_seen(3_000, ALL));
    assert_eq!(s.event(3_500, PRESS), InteractionStatus::Pending);
    assert!(s.interaction().hold_source().is_none(), "within the second");
    assert_eq!(s.event(3_600, RELEASE), InteractionStatus::Pending);
    assert_eq!(s.event(4_600, PRESS), InteractionStatus::Pending);
    assert!(s.interaction().hold_source().is_some());
    assert_eq!(
        s.event(4_600 + HIGH_RISK_HOLD_MS - 1, InteractionEvent::Tick),
        InteractionStatus::Pending
    );
    assert_eq!(
        s.event(4_600 + HIGH_RISK_HOLD_MS, InteractionEvent::Tick),
        InteractionStatus::Approved
    );
}

/// Fewer than 28 columns never arms, whatever was seen; 28 arms again after the delay.
#[test]
fn too_few_columns_never_arm() {
    let mut s = session(signing(RiskLevel::Info), 0);
    s.display_changed(0, MIN_ARM_COLUMNS - 1, false);
    assert!(s.too_narrow() && !s.seen_pending());
    for at in [1_000, 10_000, 60_000] {
        assert_eq!(s.event(at, ENTER), InteractionStatus::Pending);
    }
    s.display_changed(61_000, MIN_ARM_COLUMNS, false);
    assert!(!s.too_narrow());
    assert_eq!(
        s.event(61_999, InteractionEvent::Tick),
        InteractionStatus::Pending
    );
    assert_eq!(s.event(62_000, ENTER), InteractionStatus::Approved);
}

/// 2026-11-28 (A3-7 review): a session opened by a shell that owes its display facts has the
/// rule on at once and never arms before the first report, whatever views and regions were
/// reported seen; the bar holds the button too. After the report the rules apply as usual.
#[test]
fn nothing_arms_before_the_first_display_facts() {
    let mut s = session(signing(RiskLevel::Info), 0);
    s.await_display_facts(0);
    assert!(s.display_facts_pending() && s.seen_pending() && !s.too_narrow());
    s.seen_view(0, 1);
    assert!(s.mark_seen(0, ALL));
    assert!(!s.seen_pending());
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
    s.display_changed(101_000, 60, false);
    assert!(!s.display_facts_pending());
    assert!(
        s.seen_pending(),
        "the report forgot the regions; the rule stays on"
    );
    s.seen_view(101_000, 1);
    assert!(s.mark_seen(101_000, ALL));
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

/// The bottom bar agrees with the session: the button reads `끝까지 내려 보세요` and is not
/// armed while a region is unseen (no arm-delay line then), a too-narrow window asks to be
/// widened, and a blocked view keeps `승인할 수 없음`.
#[test]
fn the_bar_says_what_holds_the_button() {
    let plain = ApprovalView::default();
    let mut s = seen_session(connect(), 1, 0);
    assert_eq!(bar(&s, &plain, true, 5_000), (text::SEEN_ALL, None, false));
    assert!(!s.arm_waiting(5_000));
    assert!(s.mark_seen(5_000, ALL));
    assert_eq!(
        bar(&s, &plain, true, 5_500),
        (text::CONNECT, Some(text::ARM_WAIT), false)
    );
    let _ = s.event(6_000, InteractionEvent::Tick);
    assert_eq!(bar(&s, &plain, true, 6_000), (text::CONNECT, None, true));

    let mut high = seen_session(signing(RiskLevel::High), 1, 0);
    let high_view = ApprovalView {
        high: true,
        ..ApprovalView::default()
    };
    assert_eq!(
        bar(&high, &high_view, false, 2_000),
        (text::SEEN_ALL, Some(text::ACK_FIRST), false)
    );
    high.set_ack(2_000, true);
    assert_eq!(
        bar(&high, &high_view, false, 2_000),
        (text::SEEN_ALL, None, false)
    );
    let blocked = ApprovalView {
        blocked: true,
        ..ApprovalView::default()
    };
    assert_eq!(bar(&high, &blocked, false, 2_000).0, text::CANNOT_APPROVE);

    let mut narrow = session(signing(RiskLevel::Info), 0);
    narrow.display_changed(0, 20, true);
    narrow.seen_view(0, 1);
    assert!(narrow.mark_seen(0, ALL));
    assert_eq!(
        bar(&narrow, &plain, false, 5_000),
        (text::APPROVE, Some(text::WIDEN), false)
    );

    // 2026-11-28 (A3-7 review): content that cannot be approved (still building, failed) keeps
    // its own label and lines with both rules holding: no `끝까지 내려 보세요`, no widen line.
    for content in [
        PrepareState::Preparing(PrepareStage::Building),
        PrepareState::Failed {
            code: ErrorCode::App009,
            retryable: true,
        },
    ] {
        let mut s = seen_session(content.clone(), 1, 0);
        assert!(s.seen_pending());
        assert_eq!(
            bar(&s, &plain, false, 5_000),
            (text::APPROVE, None, false),
            "{content:?}"
        );
        s.display_changed(5_000, 20, true);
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
    rule_on: bool,
    narrow: bool,
    /// The session waits for its first display facts (`await_display_facts`).
    facts_pending: bool,
    /// The regions of the view reported, each seen or not.
    view: Option<Vec<bool>>,
    /// When the view's regions were all seen.
    completed: Option<u64>,
    /// A hold of the session with the rules: its start and the completion it started under.
    hold: Option<(u64, Option<u64>)>,
}

impl Model {
    fn forget(&mut self) {
        self.view = None;
        self.completed = None;
    }

    /// Whether the rules let a press at `now` start an approval: enough columns and, with the
    /// rule on, a completed view at least 1 s before.
    fn allows(&self, now: u64) -> bool {
        !self.narrow
            && !self.facts_pending
            && (!self.rule_on
                || self
                    .completed
                    .is_some_and(|at| now >= at + APPROVE_ARM_DELAY_MS))
    }
}

/// Three sessions from one gate: `on` gets the display facts and the seen reports, `off` gets
/// only the seen reports (no-ops without display facts), `twin` neither. All three get the
/// same events and session operations.
struct Trio {
    on: ApprovalSession,
    off: ApprovalSession,
    twin: ApprovalSession,
    model: Model,
}

impl Trio {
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
            twin: make(),
            model: Model::default(),
        }
    }

    /// `off` and `twin` stay the same session: the seen calls without display facts change
    /// nothing (what Windows runs).
    fn assert_off_is_twin(&self, now: u64) {
        let (off, twin) = (&self.off, &self.twin);
        assert_eq!(off.gate, twin.gate);
        assert_eq!(off.interaction().status(), twin.interaction().status());
        assert_eq!(off.interaction().is_armed(), twin.interaction().is_armed());
        assert_eq!(
            off.interaction().hold_source(),
            twin.interaction().hold_source()
        );
        assert_eq!(off.approve_ready(now), twin.approve_ready(now));
        assert_eq!(off.arm_waiting(now), twin.arm_waiting(now));
        assert!(!off.seen_pending() && !off.too_narrow());
    }

    /// The session with the rules is never ahead of the ones without: its arm delay starts no
    /// earlier, and it is ready to approve only when they are.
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
        assert_eq!(
            self.on.seen_pending(),
            self.model.rule_on && self.model.completed.is_none()
        );
        assert_eq!(self.on.too_narrow(), self.model.narrow);
        assert_eq!(self.on.display_facts_pending(), self.model.facts_pending);
    }
}

/// One random operation besides the events. A display change, a new view with the rule on
/// and the report that completes a view never leave a hold under way.
#[expect(clippy::too_many_lines, reason = "one arm per session operation")]
fn fuzz_other_step(trio: &mut Trio, rng: &mut Rng, now: u64) {
    match rng.below(10) {
        0 => {
            let foreground = rng.below(5) != 0;
            for s in [&mut trio.on, &mut trio.off, &mut trio.twin] {
                s.set_foreground(now, foreground);
            }
        }
        1 => {
            let checked = rng.flag();
            for s in [&mut trio.on, &mut trio.off, &mut trio.twin] {
                s.set_ack(now, checked);
            }
        }
        2 => {
            for s in [&mut trio.on, &mut trio.off, &mut trio.twin] {
                s.restart_arm_delay(now);
            }
        }
        3 => {
            let content = fuzz_content(rng);
            for s in [&mut trio.on, &mut trio.off, &mut trio.twin] {
                let _ = s.replace_content(now, content.clone());
            }
            if trio.model.rule_on {
                trio.model.forget();
            }
            trio.model.hold = None;
        }
        4 => {
            for s in [&mut trio.on, &mut trio.off, &mut trio.twin] {
                let _ = s.restart_interaction(now);
            }
            trio.model.hold = None;
        }
        5 => {
            let columns = u16::try_from(20 + rng.below(80)).unwrap_or(u16::MAX);
            let seen_all = rng.below(4) != 0;
            trio.on.display_changed(now, columns, seen_all);
            trio.model.rule_on |= seen_all;
            trio.model.narrow = columns < MIN_ARM_COLUMNS;
            trio.model.facts_pending = false;
            trio.model.forget();
            assert!(
                trio.on.interaction().hold_source().is_none(),
                "a display change kept a hold"
            );
            assert!(
                !trio.on.gate.ack_checked,
                "a display change kept the checkbox"
            );
            trio.model.hold = None;
        }
        6 => {
            let regions = usize::try_from(match rng.below(4) {
                0 => 0,
                1 => 1 + rng.below(8),
                2 => 60 + rng.below(10),
                _ => rng.below(130),
            })
            .unwrap_or(0);
            trio.on.seen_view(now, regions);
            trio.off.seen_view(now, regions);
            if trio.model.rule_on {
                trio.model.view = Some(vec![false; regions]);
                trio.model.completed = (regions == 0).then_some(now);
                assert!(
                    trio.on.interaction().hold_source().is_none(),
                    "a new view kept a hold"
                );
                trio.model.hold = None;
            }
        }
        _ => {
            let set = RegionSet {
                base: u32::try_from(rng.below(3) * 64 + rng.below(4)).unwrap_or(0),
                bits: if rng.flag() { u64::MAX } else { rng.next() },
            };
            let completed = trio.on.mark_seen(now, set);
            assert!(
                !trio.off.mark_seen(now, set),
                "a report without display facts"
            );
            let model = &mut trio.model;
            let mut model_completed = false;
            if model.rule_on
                && model.completed.is_none()
                && let Some(view) = model.view.as_mut()
            {
                for (index, seen) in view.iter_mut().enumerate() {
                    *seen |= set.contains(index);
                }
                if view.iter().all(|seen| *seen) {
                    model.completed = Some(now);
                    model_completed = true;
                }
            }
            assert_eq!(completed, model_completed, "the completion of {set:?}");
            if completed {
                assert!(
                    trio.on.interaction().hold_source().is_none(),
                    "a completion kept a hold"
                );
                trio.model.hold = None;
            }
        }
    }
}

/// Checks one event given to all three sessions. Returns the level of an approval the session
/// with the rules made.
fn fuzz_check_event(trio: &mut Trio, now: u64, event: InteractionEvent) -> Option<InteractionRisk> {
    let on_gate = trio.on.gate.clone();
    let risk = fuzz_risk(&on_gate);
    let before = trio.on.interaction().status();
    let off_before = trio.off.interaction().status();
    let hold = trio.on.interaction().hold_source();
    let spaced = trio
        .on
        .interaction()
        .last_press_ms()
        .is_none_or(|last| now >= last + APPROVE_ARM_DELAY_MS);
    let after = trio.on.event(now, event);
    let off_after = trio.off.event(now, event);
    assert_eq!(trio.twin.event(now, event), off_after);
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
    if hold.is_none() && trio.on.interaction().hold_source().is_some() {
        assert!(fuzz_gate_open(&on_gate, now), "hold without the gate");
        assert!(
            trio.model.allows(now),
            "hold against the narrow-screen rules"
        );
        assert!(spaced, "hold within 1 s of a press");
        trio.model.hold = Some((now, trio.model.completed));
    }
    if trio.on.interaction().hold_source().is_none() && after != InteractionStatus::Approved {
        trio.model.hold = None;
    }
    if after != InteractionStatus::Approved {
        return None;
    }
    // Every approval with the rules is one the sessions without them allow at that moment:
    // their gate is open and their interaction armed by this very event.
    assert!(fuzz_gate_open(&on_gate, now), "approved without the gate");
    assert!(
        fuzz_gate_open(&trio.off.gate, now),
        "approved where off's gate is shut"
    );
    assert!(
        off_before == InteractionStatus::Approved || trio.off.interaction().is_armed(),
        "approved where off is not armed"
    );
    assert!(!trio.model.narrow, "approved below the narrowest width");
    if hold.is_some() {
        let (started, completion) = trio
            .model
            .hold
            .unwrap_or_else(|| unreachable!("a hold the fuzz did not see start"));
        assert_eq!(
            completion, trio.model.completed,
            "a view changed under a hold"
        );
        assert!(
            trio.model.allows(started),
            "a hold started against the rules"
        );
    } else {
        assert!(trio.model.allows(now), "approved against the rules");
    }
    match risk {
        Some(InteractionRisk::High) => assert!(hold.is_some(), "High approved without a hold"),
        Some(InteractionRisk::Standard) => {}
        None => unreachable!("approved blocked or preparing content"),
    }
    risk
}

/// fuzz-lite `approval_seen` (spec/09 §2.4; 2026-11-28 A3-7): random sessions (Info, High,
/// connect, preparing) driven by random events, foreground flips, checkbox toggles, arm-delay
/// restarts, content replacements and interaction restarts, given to a session with the
/// narrow-screen rules (which also gets random display changes with 20–99 columns and the
/// platform flag, views of 0–129 regions and seen reports, and most of which open owing their
/// display facts, 2026-11-28 A3-7 review) and two without them (one of which gets the same views
/// and reports). The sessions without the rules stay identical (Windows is unchanged); the one
/// with them starts its arm delay no earlier, is ready only when they are, and every approval it
/// makes is one they allow at that moment (gate open, armed by that event) and one the rules
/// allow: never before the display facts it owes, never below 28 columns, and with the rule on
/// only after every region of the view drawn was reported, from a press (or a hold that started)
/// at least 1 s after that report, with no view change since.
#[test]
#[ignore = "fuzz-lite (spec/09 §2.4 fallback)"]
fn fuzz_lite_approval_seen_only_narrows() {
    let mut rng = Rng(0x5eed_5ee0_a11a_0003);
    let (mut standard, mut high) = (0_u64, 0_u64);
    for _ in 0..fuzz_runs() {
        let mut now = rng.below(5_000);
        let content = fuzz_content(&mut rng);
        let mut trio = Trio::new(&content, now, rng.below(4) != 0, rng.flag());
        // Most runs open as the Android host does (2026-11-28 A3-7 review): the rule on and the
        // display facts owed from the open, then mostly the first facts and a view at once.
        // Before the review the rule came on only with the first facts.
        if rng.below(4) != 0 {
            trio.on.await_display_facts(now);
            trio.model.rule_on = true;
            trio.model.facts_pending = true;
            if rng.below(4) != 0 {
                let regions = usize::try_from(rng.below(6)).unwrap_or(0);
                trio.on.display_changed(now, 60, rng.flag());
                trio.model.facts_pending = false;
                trio.on.seen_view(now, regions);
                trio.off.seen_view(now, regions);
                trio.model.view = Some(vec![false; regions]);
                trio.model.completed = (regions == 0).then_some(now);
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
                fuzz_other_step(&mut trio, &mut rng, now);
            } else {
                let event =
                    if calm && trio.on.interaction().hold_source().is_some() && rng.below(8) != 0 {
                        InteractionEvent::Tick
                    } else {
                        fuzz_event(&mut rng)
                    };
                // Counted only with the rule on: the approvals the rule let through.
                match fuzz_check_event(&mut trio, now, event) {
                    Some(InteractionRisk::Standard) if trio.model.rule_on => standard += 1,
                    Some(InteractionRisk::High) if trio.model.rule_on => high += 1,
                    _ => {}
                }
            }
            trio.assert_off_is_twin(now);
            trio.assert_on_narrows(now);
        }
    }
    assert!(
        standard > 0 && high > 0,
        "approvals with the rule on: {standard} standard, {high} high"
    );
}
