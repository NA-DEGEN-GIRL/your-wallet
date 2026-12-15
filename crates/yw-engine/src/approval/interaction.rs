//! Approval interaction state machine and approval gate (spec/04 §3.4).
//!
//! `ApprovalInteraction` is ported from `archive/spec-v2.4:crates/approval-ui/src/lib.rs:140-475`
//! (tests `:580-1006` → `tests/approval_interaction.rs`, AP-1) with the spec/04 §3.4 changes:
//! (1) the spec/03 levels map to the two interaction levels (`Info`/`Caution` → `Standard`,
//! `High` → `High`, `Blocked` → no approval at all; any non-`Ok` simulation state → `High`);
//! the stream codec and the one-shot `PRESENTED` guard are gone; (2) an `armed` flag set from
//! [`can_approve`] on every event and tick; (3) `physical_down` is filled by the window from
//! `input::is_down` (a consistency check, not a security boundary); (4) rapid-click lure
//! defence: every pointer or key press received while not armed (any mouse button, client or
//! non-client area — the window maps its Win32 messages with yw-app
//! `ui::approval_input::stray_press`), and every window (re)activation, restarts the 1 s arm
//! delay ([`ApprovalSession`]), and an approving press must start at least 1 s after the
//! previous press anywhere in the window ([`InteractionEvent::is_press`]).
//!
//! 2026-11-28 (A3-7, spec/15 §8.5, §18 60, 주인 위임 결정(2026-11-26)): the narrow-screen rules
//! are private conditions of [`ApprovalSession`], beside the gate and never in it (the frozen
//! tests build [`ApprovalGate`] as a struct literal; [`can_approve`] is unchanged): "모두 본 뒤
//! arm" (every critical region of the view drawn was on screen once; its completion restarts the
//! 1 s arm delay) and "fewer than [`MIN_ARM_COLUMNS`] monospace columns never arms". Both only
//! narrow: the session arms with `can_approve(gate) && narrow rules hold` (`armed_now`, the one
//! arming predicate of every session method, so the bottom bar and the session agree). They are
//! off until the shell reports its display facts ([`ApprovalSession::display_changed`]); Windows
//! reports none, so its approvals are unchanged. 2026-11-28 (A3-7 review): a shell whose platform
//! flag `seen_all` is set (Android) has every session opened with
//! [`ApprovalSession::await_display_facts`]: the "모두 본 뒤 arm" rule is on from the start and
//! nothing arms before the shell's first display facts (before, both rules came on only with the
//! first report, so a window that armed before it had neither).
//!
//! 2026-11-28 (A3-9 review, spec/15 §8.6 (c)): such a shell's sessions also complete a High hold
//! only at its own release ([`ApprovalSession::complete_holds_at_release`]); on Windows any event
//! after 2 s completes it, as before.

use yw_core::approval::{ApprovalRequest, RiskLevel, SimNoneReason, SimVerdict, SimulationBinding};

use crate::errors::ErrorCode;

/// Delay after content is shown (or after a restart: a press while not armed, a window
/// activation) before approval can be armed; also the minimum gap between the previous press
/// anywhere in the window and an approving press.
pub const APPROVE_ARM_DELAY_MS: u64 = 1_000;
/// Continuous hold for high-risk approval (D16; archive `HIGH_RISK_HOLD_MILLISECONDS`).
pub const HIGH_RISK_HOLD_MS: u64 = 2_000;
/// Approval window timer.
pub const APPROVAL_TICK_MS: u32 = 50;
/// A queued item with less remaining time is not shown (`TimedOut`).
pub const MIN_REMAINING_TO_SHOW_MS: u64 = 5_000;
/// Simulation wait bound.
pub const SIM_WAIT_MAX_MS: u64 = 10_000;
/// Largest interaction lifetime (the 600 s site deadline, D23).
pub const MAX_LIFETIME_MS: u64 = 600_000;
/// With fewer monospace columns than this the approval window never arms (spec/15 §8.5: a font
/// size, display size or split screen too narrow; the status line asks to widen the window or
/// use a smaller font). Only a shell that reports its columns (Android) can trip it.
pub const MIN_ARM_COLUMNS: u16 = 28;

/// The two interaction levels of the ported state machine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InteractionRisk {
    /// Click (press and release on the button) or Enter/Space.
    Standard,
    /// Checkbox (gated by [`can_approve`]) plus a continuous 2 s hold; Enter ignored.
    High,
}

/// Source currently sustaining a high-risk hold.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HoldSource {
    /// Primary pointer button over the approval control.
    Pointer,
    /// Physical Space key while the approval control owns focus.
    Space,
}

impl HoldSource {
    const fn bit(self) -> u8 {
        match self {
            Self::Pointer => 1,
            Self::Space => 2,
        }
    }
}

/// Trusted UI event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InteractionEvent {
    /// Timer update.
    Tick,
    /// Enter on the approve button. `physical`: the key was down in the message's own key state
    /// (`GetKeyState`, which a posted `WM_KEYDOWN` does not set) and the message was not injected
    /// (`GetCurrentInputMessageSource`). Only a physical Enter approves (security review L5); a
    /// synthetic one still counts as a press for the press-gap rule.
    ApproveActivated {
        /// Physical-input check passed.
        physical: bool,
    },
    /// Reject, close, Escape.
    RejectActivated,
    /// Primary pointer pressed over the approve button.
    PointerPressed {
        /// Inside the button rectangle.
        inside: bool,
        /// The press also activated a previously inactive window.
        click_through: bool,
        /// Physically down per `GetAsyncKeyState`.
        physical_down: bool,
    },
    /// Captured pointer moved.
    PointerMoved {
        /// Still inside the button.
        inside: bool,
    },
    /// Primary pointer released.
    PointerReleased {
        /// Still physically down.
        physical_down: bool,
    },
    /// Space pressed with the approve button focused.
    SpacePressed {
        /// Auto-repeat (lParam bit 30).
        repeat: bool,
        /// Physically down.
        physical_down: bool,
    },
    /// Space released.
    SpaceReleased {
        /// Still physically down.
        physical_down: bool,
    },
    /// Focus moved to another window.
    FocusLost,
    /// The window stopped being foreground.
    ForegroundLost,
    /// Unexpected capture loss.
    CaptureLost,
    /// `WM_CANCELMODE`.
    CancelMode,
    /// Any other pointer or key press in the window (another button, the panel, a scroll bar, a
    /// non-approval key, auto-repeat included): never an approval input, but it counts as the
    /// previous press for the press-gap rule and, while not armed, restarts the arm delay.
    OtherPress,
}

impl InteractionEvent {
    /// Whether this event is a pointer or key press (auto-repeat included). An approving press
    /// (`ApproveActivated`, `PointerPressed`, `SpacePressed`) must start at least
    /// [`APPROVE_ARM_DELAY_MS`] after the previous press of any kind.
    #[must_use]
    pub const fn is_press(self) -> bool {
        matches!(
            self,
            Self::ApproveActivated { .. }
                | Self::PointerPressed { .. }
                | Self::SpacePressed { .. }
                | Self::OtherPress
        )
    }
}

/// Interaction status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InteractionStatus {
    /// No decision.
    Pending,
    /// Approval requirements were satisfied.
    Approved,
    /// Rejected, expired or time went backwards.
    Rejected,
}

/// Invalid interaction parameters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InteractionError;

/// The pure, deterministic approval interaction (times are monotonic milliseconds).
#[derive(Debug)]
pub struct ApprovalInteraction {
    risk: Option<InteractionRisk>,
    deadline_ms: u64,
    last_now_ms: u64,
    status: InteractionStatus,
    active_hold: Option<(HoldSource, u64)>,
    blocked_inputs: u8,
    armed: bool,
    /// The most recent press of any kind (see [`InteractionEvent::is_press`]).
    last_press_ms: Option<u64>,
    /// A High hold completes only at its own release ([`Self::complete_holds_at_release`]).
    release_completes: bool,
}

impl ApprovalInteraction {
    /// A bounded interaction expiring `expires_after_ms` after `now_ms`. `risk = None` is the
    /// blocked level: nothing but reject is possible.
    ///
    /// # Errors
    ///
    /// Zero or overlong lifetime, or timestamp overflow.
    pub fn new(
        risk: impl Into<Option<InteractionRisk>>,
        expires_after_ms: u64,
        now_ms: u64,
    ) -> Result<Self, InteractionError> {
        if !(1..=MAX_LIFETIME_MS).contains(&expires_after_ms) {
            return Err(InteractionError);
        }
        let deadline_ms = now_ms
            .checked_add(expires_after_ms)
            .ok_or(InteractionError)?;
        Ok(Self {
            risk: risk.into(),
            deadline_ms,
            last_now_ms: now_ms,
            status: InteractionStatus::Pending,
            active_hold: None,
            blocked_inputs: 0,
            armed: true,
            last_press_ms: None,
            release_completes: false,
        })
    }

    /// A High hold completes only at its own release, never on another event (2026-11-28, A3-9
    /// review, spec/15 §8.6 (c), 주인 위임 결정(2026-11-26)): the shell whose platform flag
    /// `seen_all` is set (Android) has every session opened with it
    /// ([`ApprovalSession::complete_holds_at_release`]). Its touch map sends a release only after
    /// a press of 2 s by the release's own event times, but the release of a short tap can reach
    /// the wallet late while its ticks keep coming in time (an input queue delayed apart from the
    /// window's timer): without this, a tick handled 2 s after the press would complete the hold
    /// before the late release showed it was a 0.2 s tap. With it, the hold still needs 2 s by
    /// the processing time and the release of the same source, so it only narrows. Windows never
    /// calls it (its hold completes on the tick at 2 s, as before).
    pub const fn complete_holds_at_release(&mut self) {
        self.release_completes = true;
    }

    /// Whether `event` may complete a High hold that has run its 2 s
    /// ([`Self::complete_holds_at_release`]: only the release of the hold's own source).
    fn completes_on(&self, event: InteractionEvent) -> bool {
        // 2026-12-15: a reject or unrelated press must never finish a hold.
        match event {
            InteractionEvent::Tick => !self.release_completes,
            InteractionEvent::PointerReleased { .. } => {
                self.hold_source() == Some(HoldSource::Pointer)
            }
            InteractionEvent::SpaceReleased { .. } => self.hold_source() == Some(HoldSource::Space),
            _ => false,
        }
    }

    /// Arms or disarms approval input (spec/04 §3.4-2). Disarming clears an active hold and
    /// blocks its source until physically released.
    pub fn set_armed(&mut self, now_ms: u64, armed: bool) {
        if self.status != InteractionStatus::Pending {
            return;
        }
        if now_ms < self.last_now_ms {
            self.reject();
            return;
        }
        self.last_now_ms = now_ms;
        if !armed && let Some((source, _)) = self.active_hold {
            self.reset_source(source);
        }
        self.armed = armed;
    }

    /// Whether approval input is currently armed.
    #[must_use]
    pub const fn is_armed(&self) -> bool {
        self.armed
    }

    /// The most recent press of any kind seen by [`Self::apply`].
    #[must_use]
    pub const fn last_press_ms(&self) -> Option<u64> {
        self.last_press_ms
    }

    /// Whether a press starting at `now_ms` is far enough from the previous press anywhere in the
    /// window to be an approving press.
    #[must_use]
    pub fn press_spaced(&self, now_ms: u64) -> bool {
        self.last_press_ms
            .is_none_or(|last| now_ms.saturating_sub(last) >= APPROVE_ARM_DELAY_MS)
    }

    /// Applies one event.
    pub fn apply(&mut self, now_ms: u64, event: InteractionEvent) -> InteractionStatus {
        if self.status != InteractionStatus::Pending {
            return self.status;
        }
        if now_ms < self.last_now_ms {
            self.reject();
            return self.status;
        }
        self.last_now_ms = now_ms;
        if now_ms >= self.deadline_ms {
            self.reject();
            return self.status;
        }
        // Judged against the press before this one; then this press becomes the previous one.
        let spaced = !event.is_press() || self.press_spaced(now_ms);
        if event.is_press() {
            self.last_press_ms = Some(now_ms);
        }
        if self.resets_before_completion(event) {
            self.reset_for_event(event);
            return self.status;
        }
        // 2026-12-15: only a matching release or a Windows tick can finish a hold.
        if self.hold_completed(now_ms) && self.completes_on(event) {
            self.approve();
            return self.status;
        }
        match event {
            InteractionEvent::ApproveActivated { physical: true } => {
                if self.risk == Some(InteractionRisk::Standard) && self.armed && spaced {
                    self.approve();
                }
            }
            InteractionEvent::RejectActivated => self.reject(),
            InteractionEvent::PointerPressed {
                inside,
                click_through,
                physical_down: true,
            } => {
                if click_through || !inside {
                    self.block(HoldSource::Pointer);
                } else {
                    self.begin_hold(HoldSource::Pointer, now_ms, spaced);
                }
            }
            InteractionEvent::PointerReleased {
                physical_down: false,
            } => self.release_source(HoldSource::Pointer),
            InteractionEvent::SpacePressed {
                repeat: false,
                physical_down: true,
            } => self.begin_hold(HoldSource::Space, now_ms, spaced),
            InteractionEvent::SpaceReleased {
                physical_down: false,
            } => self.release_source(HoldSource::Space),
            InteractionEvent::Tick
            | InteractionEvent::PointerMoved { .. }
            | InteractionEvent::PointerPressed { .. }
            | InteractionEvent::PointerReleased { .. }
            | InteractionEvent::SpacePressed { .. }
            | InteractionEvent::SpaceReleased { .. }
            | InteractionEvent::FocusLost
            | InteractionEvent::ForegroundLost
            | InteractionEvent::CaptureLost
            | InteractionEvent::CancelMode
            | InteractionEvent::ApproveActivated { physical: false }
            | InteractionEvent::OtherPress => {}
        }
        self.status
    }

    /// Current status.
    #[must_use]
    pub const fn status(&self) -> InteractionStatus {
        self.status
    }

    /// Source sustaining a hold.
    #[must_use]
    pub const fn hold_source(&self) -> Option<HoldSource> {
        match self.active_hold {
            Some((source, _)) => Some(source),
            None => None,
        }
    }

    /// Whether `source` must be released before it can start again.
    #[must_use]
    pub const fn is_blocked(&self, source: HoldSource) -> bool {
        self.blocked_inputs & source.bit() != 0
    }

    /// Remaining hold time.
    #[must_use]
    pub fn hold_remaining_ms(&self, now_ms: u64) -> Option<u64> {
        self.active_hold
            .map(|(_, started)| HIGH_RISK_HOLD_MS.saturating_sub(now_ms.saturating_sub(started)))
    }

    /// Remaining lifetime.
    #[must_use]
    pub const fn lifetime_remaining_ms(&self, now_ms: u64) -> u64 {
        self.deadline_ms.saturating_sub(now_ms)
    }

    /// `spaced`: the press started at least [`APPROVE_ARM_DELAY_MS`] after the previous press.
    fn begin_hold(&mut self, source: HoldSource, now_ms: u64, spaced: bool) {
        if self.armed
            && spaced
            && self.risk.is_some()
            && self.active_hold.is_none()
            && !self.is_blocked(source)
        {
            self.active_hold = Some((source, now_ms));
        }
    }

    fn release_source(&mut self, source: HoldSource) {
        if self.risk == Some(InteractionRisk::Standard)
            && self.armed
            && self.hold_source() == Some(source)
        {
            self.approve();
            return;
        }
        self.clear_hold(source);
        self.unblock(source);
    }

    fn hold_completed(&self, now_ms: u64) -> bool {
        self.risk == Some(InteractionRisk::High)
            && self.armed
            && self
                .active_hold
                .is_some_and(|(_, started)| now_ms.saturating_sub(started) >= HIGH_RISK_HOLD_MS)
    }

    fn reset_for_event(&mut self, event: InteractionEvent) {
        match event {
            InteractionEvent::PointerMoved { inside: false } | InteractionEvent::CaptureLost => {
                self.reset_source(HoldSource::Pointer);
            }
            InteractionEvent::PointerPressed { .. } | InteractionEvent::PointerReleased { .. } => {
                self.reset_input_attempt(HoldSource::Pointer);
            }
            InteractionEvent::SpacePressed { .. } | InteractionEvent::SpaceReleased { .. } => {
                self.reset_input_attempt(HoldSource::Space);
            }
            InteractionEvent::OtherPress
            | InteractionEvent::FocusLost
            | InteractionEvent::ForegroundLost
            | InteractionEvent::CancelMode => {
                if let Some((source, _)) = self.active_hold {
                    self.reset_source(source);
                }
            }
            _ => {}
        }
    }

    fn reset_source(&mut self, source: HoldSource) {
        self.clear_hold(source);
        self.block(source);
    }

    fn reset_input_attempt(&mut self, attempted: HoldSource) {
        if let Some((active, _)) = self.active_hold {
            self.reset_source(active);
        }
        self.block(attempted);
    }

    fn clear_hold(&mut self, source: HoldSource) {
        if self.hold_source() == Some(source) {
            self.active_hold = None;
        }
    }

    const fn block(&mut self, source: HoldSource) {
        self.blocked_inputs |= source.bit();
    }

    const fn unblock(&mut self, source: HoldSource) {
        self.blocked_inputs &= !source.bit();
    }

    const fn approve(&mut self) {
        self.active_hold = None;
        self.status = InteractionStatus::Approved;
    }

    const fn reject(&mut self) {
        self.active_hold = None;
        self.status = InteractionStatus::Rejected;
    }

    fn resets_before_completion(&self, event: InteractionEvent) -> bool {
        match event {
            InteractionEvent::PointerMoved { inside: false }
            | InteractionEvent::FocusLost
            | InteractionEvent::ForegroundLost
            | InteractionEvent::CaptureLost
            | InteractionEvent::CancelMode
            | InteractionEvent::OtherPress => true,
            InteractionEvent::PointerPressed {
                inside,
                click_through,
                physical_down,
            } => !inside || click_through || !physical_down || self.hold_source().is_some(),
            InteractionEvent::PointerReleased { physical_down }
            | InteractionEvent::SpaceReleased { physical_down } => physical_down,
            InteractionEvent::SpacePressed {
                repeat,
                physical_down,
            } => {
                !physical_down
                    || (repeat && self.hold_source() != Some(HoldSource::Space))
                    || (!repeat && self.hold_source().is_some())
            }
            _ => false,
        }
    }
}

/// Simulation state of an EVM transaction approval (spec/04 §3.2.1, classification spec/03 §6.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SimState {
    /// Simulated and interpreted.
    Ok,
    /// `simulation = unsupported` (E36).
    Unsupported,
    /// No result (E01).
    NoResult,
    /// Reverted (E02).
    Reverted,
    /// Partially interpreted (E03/E04/E07–E09).
    Incomplete,
}

/// `Some` only for the three EVM transaction kinds that reached simulation.
#[must_use]
pub fn sim_state(request: &ApprovalRequest) -> Option<SimState> {
    if !request.kind.is_evm_transaction() {
        return None;
    }
    match request.simulation {
        SimulationBinding::NotApplicable
        | SimulationBinding::None {
            reason: SimNoneReason::Skipped,
        } => None,
        SimulationBinding::Simulated { verdict, .. } => Some(match verdict {
            SimVerdict::Ok => SimState::Ok,
            SimVerdict::Reverted => SimState::Reverted,
            SimVerdict::Incomplete => SimState::Incomplete,
        }),
        SimulationBinding::None {
            reason: SimNoneReason::Unsupported,
        } => Some(SimState::Unsupported),
        SimulationBinding::None { .. } => Some(SimState::NoResult),
    }
}

/// The interaction level of a request (spec/04 §3.4-1): `None` = blocked.
#[must_use]
pub fn interaction_risk(request: &ApprovalRequest) -> Option<InteractionRisk> {
    if request.display.risk == RiskLevel::Blocked {
        return None;
    }
    let unsuccessful = matches!(sim_state(request), Some(state) if state != SimState::Ok);
    Some(if request.display.risk == RiskLevel::High || unsuccessful {
        InteractionRisk::High
    } else {
        InteractionRisk::Standard
    })
}

/// D16: one checkbox when the level is high (also for inconsistent inputs, defence in depth).
#[must_use]
pub fn ack_needed(request: &ApprovalRequest) -> bool {
    request.display.ack_required
        || request.display.risk == RiskLevel::High
        || matches!(sim_state(request), Some(state) if state != SimState::Ok)
}

/// Preparation stage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrepareStage {
    /// Building the request.
    Building,
    /// `eth_simulateV1` in flight since this monotonic time.
    Simulating {
        /// Start.
        since_ms: u64,
    },
}

/// The connect window content (spec/05 §4.2; filled at M5).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectView {
    /// Accounts offered.
    pub accounts: usize,
}

/// Ready content.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReadyContent {
    /// A signing request.
    Signing(Box<ApprovalRequest>),
    /// A site connection.
    Connect(ConnectView),
}

/// Preparation state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PrepareState {
    /// Still preparing.
    Preparing(PrepareStage),
    /// Content shown.
    Ready(ReadyContent),
    /// The transaction could not be built.
    Failed {
        /// Error.
        code: ErrorCode,
        /// `다시 시도` offered.
        retryable: bool,
    },
}

/// The per-window gate (spec/04 §3.4). No AI explanation state is an input (AP-5, spec/06 E2).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApprovalGate {
    /// Preparation state.
    pub prepare: PrepareState,
    /// The single acknowledgement checkbox (D16).
    pub ack_checked: bool,
    /// Accounts selected in a connect window.
    pub connect_selected: usize,
    /// Start of the current arm delay: when Ready content was (re)shown, or later when the delay
    /// was restarted (a press while not armed, a window activation; see [`ApprovalSession`]).
    pub ready_at_ms: u64,
    /// The window is foreground.
    pub is_foreground: bool,
    /// `min(site deadline, shown + 120 s)`.
    pub deadline_ms: u64,
    /// Approval submitted, waiting for consume/re-simulation.
    pub submitting: bool,
}

/// Whether approval input may be armed now.
#[must_use]
pub fn can_approve(gate: &ApprovalGate, now_ms: u64) -> bool {
    content_ready(gate)
        && now_ms >= gate.ready_at_ms.saturating_add(APPROVE_ARM_DELAY_MS)
        && gate.is_foreground
        && now_ms < gate.deadline_ms
        && !gate.submitting
}

/// Whether everything the user decides is in place — approvable content, the acknowledgement
/// box when required — so only the window's own timing (arm delay, foreground, press spacing)
/// can still hold the button back.
fn content_ready(gate: &ApprovalGate) -> bool {
    let (content_ok, ack_required) = match &gate.prepare {
        PrepareState::Ready(ReadyContent::Signing(request)) => (
            request.display.risk != RiskLevel::Blocked,
            ack_needed(request),
        ),
        PrepareState::Ready(ReadyContent::Connect(_)) => {
            ((1..=16).contains(&gate.connect_selected), false)
        }
        PrepareState::Preparing(_) | PrepareState::Failed { .. } => (false, false),
    };
    content_ok && (!ack_required || gate.ack_checked)
}

/// A set of critical regions of the view drawn (spec/15 §8.5), as the shell reports them seen:
/// region `i` (a position in `approval::view::seen_regions`) is in the set when
/// `base <= i < base + 64` and bit `i - base` of `bits` is set. A region past the view's own
/// count is ignored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RegionSet {
    /// The first region the bits stand for.
    pub base: u32,
    /// Bit `k`: region `base + k`.
    pub bits: u64,
}

impl RegionSet {
    /// Whether region `index` is in the set.
    #[must_use]
    pub fn contains(self, index: usize) -> bool {
        usize::try_from(self.base)
            .ok()
            .and_then(|base| index.checked_sub(base))
            .and_then(|bit| u32::try_from(bit).ok())
            .and_then(|bit| self.bits.checked_shr(bit))
            .is_some_and(|word| word & 1 == 1)
    }
}

/// The "모두 본 뒤 arm" rule of a session (spec/15 §8.5): the critical regions of the view drawn
/// and the ones seen so far. Satisfied only when a view was reported and every one of its
/// regions was seen.
#[derive(Debug, Default)]
struct SeenRule {
    /// How many critical regions the view drawn has; `None` until a view is reported (after the
    /// rule was turned on, a content replacement or a display change).
    required: Option<usize>,
    /// One bit per region seen, `required` bits in all.
    seen: Vec<u64>,
}

impl SeenRule {
    /// Forgets the view and every region seen.
    fn forget(&mut self) {
        self.required = None;
        self.seen.clear();
    }

    /// A new view of `regions` critical regions, none seen yet.
    fn view(&mut self, regions: usize) {
        self.required = Some(regions);
        self.seen = vec![0; regions.div_ceil(64)];
    }

    /// Marks the regions of `set` that the view has.
    fn mark(&mut self, set: RegionSet) {
        let Some(required) = self.required else {
            return;
        };
        let Ok(base) = usize::try_from(set.base) else {
            return;
        };
        for bit in 0..64_usize {
            let Some(index) = base.checked_add(bit) else {
                break;
            };
            if index >= required || !set.contains(index) {
                continue;
            }
            if let Some(word) = self.seen.get_mut(index / 64) {
                *word |= 1_u64 << (index % 64);
            }
        }
    }

    /// Every region of the view drawn was seen.
    fn complete(&self) -> bool {
        self.required.is_some_and(|required| {
            self.seen
                .iter()
                .map(|word| usize::try_from(word.count_ones()).unwrap_or(0))
                .sum::<usize>()
                == required
        })
    }
}

/// A gate plus its interaction: the unit the approval window drives (spec/04 §3.4 "매 이벤트와
/// 50 ms 타이머마다 `set_armed(now, can_approve(..))`"). 2026-11-28 (A3-7, spec/15 §8.5): every
/// method arms with `armed_now` — [`can_approve`] and the narrow-screen rules, which are off
/// unless the shell reported its display facts.
#[derive(Debug)]
pub struct ApprovalSession {
    /// Gate.
    pub gate: ApprovalGate,
    interaction: ApprovalInteraction,
    /// The "모두 본 뒤 arm" rule: `None` (off) unless the shell asked for it
    /// ([`Self::await_display_facts`], or [`Self::display_changed`] with `seen_all`); once on, it
    /// stays on for the session.
    seen: Option<SeenRule>,
    /// The shell reported fewer than [`MIN_ARM_COLUMNS`] monospace columns: never armed.
    too_narrow: bool,
    /// The shell will report its display facts and has not yet (2026-11-28 A3-7 review,
    /// [`Self::await_display_facts`]): never armed until [`Self::display_changed`].
    facts_pending: bool,
}

impl ApprovalSession {
    fn interaction_for(
        gate: &ApprovalGate,
        now_ms: u64,
    ) -> Result<ApprovalInteraction, InteractionError> {
        let risk = match &gate.prepare {
            PrepareState::Ready(ReadyContent::Signing(request)) => interaction_risk(request),
            PrepareState::Ready(ReadyContent::Connect(_)) => Some(InteractionRisk::Standard),
            PrepareState::Preparing(_) | PrepareState::Failed { .. } => None,
        };
        let lifetime = gate
            .deadline_ms
            .saturating_sub(now_ms)
            .clamp(1, MAX_LIFETIME_MS);
        ApprovalInteraction::new(risk, lifetime, now_ms)
    }

    /// Starts a session.
    ///
    /// # Errors
    ///
    /// [`InteractionError`] for an invalid deadline.
    pub fn new(gate: ApprovalGate, now_ms: u64) -> Result<Self, InteractionError> {
        let interaction = Self::interaction_for(&gate, now_ms)?;
        Ok(Self {
            gate,
            interaction,
            seen: None,
            too_narrow: false,
            facts_pending: false,
        })
    }

    /// Whether the narrow-screen rules (spec/15 §8.5) allow arming: the display facts the shell
    /// owes reported, enough columns and, while the "모두 본 뒤 arm" rule is on, every critical
    /// region of the view drawn seen. Always true on a shell that reports no display facts
    /// (Windows).
    fn narrow_ok(&self) -> bool {
        !self.facts_pending && !self.too_narrow && self.seen.as_ref().is_none_or(SeenRule::complete)
    }

    /// The one arming predicate of the session (2026-11-28, A3-7: was `can_approve(&self.gate,
    /// ..)` at every use): the gate and the narrow-screen rules. It only narrows `can_approve`.
    fn armed_now(&self, now_ms: u64) -> bool {
        can_approve(&self.gate, now_ms) && self.narrow_ok()
    }

    /// Sets the interaction's armed flag from [`Self::armed_now`] (disarming clears a hold under
    /// way and blocks its source until it is released).
    fn rearm(&mut self, now_ms: u64) {
        let armed = self.armed_now(now_ms);
        self.interaction.set_armed(now_ms, armed);
    }

    /// Re-arms from the gate, then applies `event`. A press (any pointer or key press, see
    /// [`InteractionEvent::is_press`]) received while not armed first restarts the arm delay.
    pub fn event(&mut self, now_ms: u64, event: InteractionEvent) -> InteractionStatus {
        if event.is_press() && !self.armed_now(now_ms) {
            self.gate.ready_at_ms = self.gate.ready_at_ms.max(now_ms);
        }
        self.rearm(now_ms);
        self.interaction.apply(now_ms, event)
    }

    /// Restarts the 1 s arm delay at `now_ms` (window activation) and disarms at once.
    pub fn restart_arm_delay(&mut self, now_ms: u64) {
        self.gate.ready_at_ms = self.gate.ready_at_ms.max(now_ms);
        self.rearm(now_ms);
    }

    /// The shell's display facts changed (spec/15 §8.5, §8.4; 2026-11-28 A3-7): the window's size,
    /// density, font scale, posture or split changed, and it now has `mono_columns` monospace
    /// columns. A display change: the hold under way and the acknowledgement checkbox are
    /// cleared, the 1 s arm delay restarts and the regions seen are forgotten until the next view
    /// is reported ([`Self::seen_view`]). `seen_all` turns the "모두 본 뒤 arm" rule on (the
    /// platform flag `PlatformFlags::seen_all`); `false` never turns it off. Fewer than
    /// [`MIN_ARM_COLUMNS`] columns never arms. Only narrows; Windows never calls it.
    pub fn display_changed(&mut self, now_ms: u64, mono_columns: u16, seen_all: bool) {
        if seen_all && self.seen.is_none() {
            self.seen = Some(SeenRule::default());
        }
        if let Some(rule) = self.seen.as_mut() {
            rule.forget();
        }
        self.facts_pending = false;
        self.too_narrow = mono_columns < MIN_ARM_COLUMNS;
        self.gate.ack_checked = false;
        self.restart_arm_delay(now_ms);
    }

    /// The shell will report its display facts (2026-11-28 A3-7 review, spec/15 §8.5): called
    /// when the session is opened by a shell whose platform flag `seen_all` is set (Android,
    /// `Services::seen_all`). The "모두 본 뒤 arm" rule is on from now (any regions seen are
    /// forgotten), and the session never arms until the shell's first [`Self::display_changed`],
    /// so a window that is ready before its first report is not approvable with the 16-byte hex
    /// rows of the width class and no seen rule. Only narrows; Windows never calls it.
    pub fn await_display_facts(&mut self, now_ms: u64) {
        self.seen.get_or_insert_with(SeenRule::default).forget();
        self.facts_pending = true;
        self.rearm(now_ms);
    }

    /// A High hold of this session completes only at its own release (2026-11-28 A3-9 review,
    /// spec/15 §8.6 (c); [`ApprovalInteraction::complete_holds_at_release`]): called with
    /// [`Self::await_display_facts`] when the session is opened by a shell whose platform flag
    /// `seen_all` is set (Android); kept across content replacements and restarts. Only narrows;
    /// Windows never calls it.
    pub const fn complete_holds_at_release(&mut self) {
        self.interaction.complete_holds_at_release();
    }

    /// Whether a High hold completes only at its release ([`Self::complete_holds_at_release`]).
    #[must_use]
    pub const fn holds_complete_at_release(&self) -> bool {
        self.interaction.release_completes
    }

    /// Whether the session waits for the shell's first display facts
    /// ([`Self::await_display_facts`]). Display only.
    #[must_use]
    pub const fn display_facts_pending(&self) -> bool {
        self.facts_pending
    }

    /// The view drawn now has `regions` critical regions (`approval::view::seen_regions`;
    /// spec/15 §8.5): the regions seen of any earlier view are forgotten. A view with none is
    /// complete at once (the arm delay restarts). Does nothing while the rule is off.
    pub fn seen_view(&mut self, now_ms: u64, regions: usize) {
        let Some(rule) = self.seen.as_mut() else {
            return;
        };
        rule.view(regions);
        if rule.complete() {
            self.restart_arm_delay(now_ms);
        } else {
            self.rearm(now_ms);
        }
    }

    /// Regions of the view drawn now were on screen (spec/15 §8.5; the caller checked that the
    /// report is of the view drawn now). Returns whether this completed the view's regions: the
    /// 1 s arm delay then restarts. Does nothing while the rule is off, before a view was
    /// reported, or once the view's regions are all seen.
    pub fn mark_seen(&mut self, now_ms: u64, regions: RegionSet) -> bool {
        let Some(rule) = self.seen.as_mut() else {
            return false;
        };
        if rule.complete() {
            return false;
        }
        rule.mark(regions);
        if !rule.complete() {
            return false;
        }
        self.restart_arm_delay(now_ms);
        true
    }

    /// Whether the "모두 본 뒤 arm" rule is on and a critical region of the view drawn was not
    /// seen yet (the approve button reads `끝까지 내려 보세요`). Display only.
    #[must_use]
    pub fn seen_pending(&self) -> bool {
        self.seen.as_ref().is_some_and(|rule| !rule.complete())
    }

    /// Whether the shell reported too few columns to arm (the status line asks to widen the
    /// window or use a smaller font). Display only.
    #[must_use]
    pub const fn too_narrow(&self) -> bool {
        self.too_narrow
    }

    /// Records whether the window is foreground; a (re)activation (`false` → `true`) restarts
    /// the arm delay.
    pub fn set_foreground(&mut self, now_ms: u64, foreground: bool) {
        let activated = foreground && !self.gate.is_foreground;
        self.gate.is_foreground = foreground;
        if activated {
            self.restart_arm_delay(now_ms);
        }
    }

    /// Whether an approving press starting at `now_ms` would be accepted (the approve button's
    /// armed look): armed, the gate open, and at least 1 s since the previous press anywhere in
    /// the window, or a hold already under way.
    #[must_use]
    pub fn approve_ready(&self, now_ms: u64) -> bool {
        self.interaction.is_armed()
            && self.armed_now(now_ms)
            && (self.interaction.hold_source().is_some() || self.interaction.press_spaced(now_ms))
    }

    /// Whether the approve button is grey only because of the window's own timing — the 1 s arm
    /// delay after it came to the front, the window not being in front, or the spacing after the
    /// previous press — while the content and the acknowledgement are ready. Display only (the
    /// status line says the button will turn on); it changes no gate input. 2026-11-28 (A3-7):
    /// not while a narrow-screen rule holds the button (the bar says that instead).
    #[must_use]
    pub fn arm_waiting(&self, now_ms: u64) -> bool {
        content_ready(&self.gate)
            && now_ms < self.gate.deadline_ms
            && !self.gate.submitting
            && self.narrow_ok()
            && !self.approve_ready(now_ms)
    }

    /// Whether the shown request needs the acknowledgement box and it is unchecked (the user's
    /// next step on a high-risk window). Display only, like [`Self::arm_waiting`].
    #[must_use]
    pub fn ack_missing(&self) -> bool {
        let required = match &self.gate.prepare {
            PrepareState::Ready(ReadyContent::Signing(request)) => {
                request.display.risk != RiskLevel::Blocked && ack_needed(request)
            }
            PrepareState::Ready(ReadyContent::Connect(_))
            | PrepareState::Preparing(_)
            | PrepareState::Failed { .. } => false,
        };
        required && !self.gate.ack_checked
    }

    /// Whether a connect window shows no selected account (display only).
    #[must_use]
    pub fn connect_empty(&self) -> bool {
        matches!(
            self.gate.prepare,
            PrepareState::Ready(ReadyContent::Connect(_))
        ) && self.gate.connect_selected == 0
    }

    /// Toggles the acknowledgement checkbox.
    pub fn set_ack(&mut self, now_ms: u64, checked: bool) {
        self.gate.ack_checked = checked;
        self.rearm(now_ms);
    }

    /// Replaces the shown content (ready, re-simulation): clears any hold and the checkbox,
    /// restarts the arm delay and the interaction (same deadline). 2026-11-28 (A3-7): and, while
    /// the "모두 본 뒤 arm" rule is on, forgets the regions seen until the new view is reported.
    ///
    /// # Errors
    ///
    /// [`InteractionError`] when the deadline has passed.
    pub fn replace_content(
        &mut self,
        now_ms: u64,
        prepare: PrepareState,
    ) -> Result<(), InteractionError> {
        self.gate.prepare = prepare;
        self.gate.ack_checked = false;
        self.gate.ready_at_ms = now_ms;
        self.gate.submitting = false;
        if let Some(rule) = self.seen.as_mut() {
            rule.forget();
        }
        self.renew_interaction(now_ms)
    }

    /// Starts a fresh interaction for the same content and gate (checkbox, arm delay and
    /// `submitting` unchanged): an `Approved` status is terminal for the state machine, so once
    /// it has been acted on (a re-simulation dispatched, spec/03 §6.6) the next approval must
    /// come from new input, never from the stale status on the following tick.
    ///
    /// # Errors
    ///
    /// [`InteractionError`] when the deadline has passed.
    pub fn restart_interaction(&mut self, now_ms: u64) -> Result<(), InteractionError> {
        self.renew_interaction(now_ms)
    }

    /// A fresh interaction that still remembers the last press: the press-gap rule spans
    /// content replacement and restarts. 2026-11-28 (A3-9 review): and the release rule
    /// ([`Self::complete_holds_at_release`]).
    fn renew_interaction(&mut self, now_ms: u64) -> Result<(), InteractionError> {
        let last_press_ms = self.interaction.last_press_ms;
        let release_completes = self.interaction.release_completes;
        self.interaction = Self::interaction_for(&self.gate, now_ms)?;
        self.interaction.last_press_ms = last_press_ms;
        self.interaction.release_completes = release_completes;
        Ok(())
    }

    /// The interaction (read-only).
    #[must_use]
    pub const fn interaction(&self) -> &ApprovalInteraction {
        &self.interaction
    }
}
