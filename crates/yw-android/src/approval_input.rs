//! The Android approval window's input map (spec/15 §8.1, §8.2, §8.4, §8.6; 2026-11-28 A3-9,
//! 주인 위임 결정(2026-11-26), §18 60, 82): the one builder of every approval input of this crate.
//! Java draws the window from Rust's layout and reports raw facts only — touches (`MotionEvent`
//! fields), keys, focus and lifecycle, ticks, scroll — and [`ApprovalTouch`] turns them into
//! `yw_engine::approval::flow::ApprovalInput`s of one window, hit-testing them against the
//! window's own [`HitMap`] (Rust's layout of the revision drawn; the Windows twin is
//! `ui::approval_input`'s `panel_hit` over the painted rects). No approving fact is made in Java
//! (§18 60): a press counts only as Rust judges it here.
//!
//! What may approve (spec/15 §8.1, §8.2; table in §8.6):
//! - Only a touch: a finger or a stylus (`TOOL_TYPE_FINGER`, `TOOL_TYPE_STYLUS`) on a
//!   touchscreen source with no mouse, touchpad or relative-mouse bit. A mouse, a trackpad, an
//!   unknown tool, an eraser or a palm is an [`InteractionEvent::OtherPress`]; it may still reject
//!   (a tap on `거부`), nothing else. (2026-11-28 A5-1, spec/15 §2.2, §8.6) So is a touch with
//!   `FLAG_IS_ACCESSIBILITY_EVENT` (0x800): an accessibility service injected it
//!   (`dispatchGesture`). On the API 35 emulator such a gesture came with tool type `UNKNOWN` and
//!   this flag, so either refuses it; the flag is the second, independent reason. `ApproveActivated`, `SpacePressed` and `SpaceReleased` are
//!   never built (no key approves: an app cannot tell an injected `KeyEvent` from a real one).
//! - The press must begin as a clean `ACTION_DOWN` on `승인`: one pointer, neither obscured flag
//!   (`FLAG_WINDOW_IS_OBSCURED`, `FLAG_WINDOW_IS_PARTIALLY_OBSCURED`), the window focused (the
//!   touch's own `hasWindowFocus` and this window's resumed-and-focused state), the drawn revision
//!   current and its scroll in range, at most [`MAX_AGE_MS`] old, and made when the host had
//!   already seen the gate armed (`armed_since` ≤ its event time) and at least
//!   [`APPROVE_ARM_DELAY_MS`] after the previous press of any kind by event time. Anything else is
//!   `OtherPress` (the engine restarts the arm delay while not armed).
//! - A hold ends with `PointerReleased`; it is preceded by `CaptureLost` unless the release is as
//!   clean as the press, still on `승인`, and, for a High request, at least [`HIGH_RISK_HOLD_MS`]
//!   after the press by its own event times. A second pointer, `ACTION_CANCEL`, `FLAG_CANCELED`,
//!   an obscured sample, a key, a focus loss, a new layout or display facts break the hold
//!   (`CaptureLost`, or `ForegroundLost` for the focus); a batched `ACTION_MOVE` is judged sample
//!   by sample, so leaving `승인` and coming back inside one batch still leaves it.
//!   2026-11-28 (A3-9 review): a High hold is completed only by that release — the wallet opens
//!   every flow of this shell with `ApprovalSession::complete_holds_at_release`, so no tick or
//!   other event completes it, however long the engine's clock says it ran. The release of a
//!   short tap may reach Rust late while the window's ticks keep coming in time (an input queue
//!   delayed apart from the window's timer); before, the tick handled 2 s after the press
//!   approved before that release showed a 0.2 s tap.
//!
//! Time (spec/15 §8.6 time rules, A3 plan critic 10): every fact carries its event time and the
//! uptime Java sent it at, and the host passes the uptime it handles it at (`SystemClock`'s
//! `uptimeMillis` base, `CLOCK_MONOTONIC`). The engine judges the arm delay and the 2 s hold by
//! the time it processes an input, so a stalled main thread could otherwise turn a short tap into
//! a completed hold or count a press made before the arm: an event older than [`MAX_AGE_MS`] is
//! `OtherPress` (a press) or `CaptureLost` (a move or release); a gap of more than [`MAX_GAP_MS`]
//! between two inputs during a hold breaks it first; a time in the future of its sending, a
//! sending in the future of the handling, or a time going back is `CaptureLost` (or `OtherPress`
//! for a press). Touch, tick and key times are each checked against their own stream (an input
//! event is stamped before a tick that runs ahead of its dispatch), sent times across all; a fact
//! whose times fail moves neither (2026-11-28 A3-9 review).
//!
//! The host's `now_ms` (2026-11-28 A3-9 review, spec/15 §8.6 (i)): the uptime (`uptimeMillis`'s
//! base, the base of the event times) read after the host lock is taken, in the same critical
//! section as the `Cmd::Approval` dispatch of the inputs it returns, whose wallet clock
//! (`CLOCK_BOOTTIME` on Android) is read in that dispatch. The two clocks differ only by deep
//! sleep, which needs the screen off, and the screen going off locks the wallet (the approval is
//! rejected). A `now_ms` read before waiting for the lock would make late facts look fresh.
//!
//! Late, broken or obscured facts never act: no reject, toggle, retry or AI action comes from
//! them (they still count as presses). The layout's revision names one exact map: a repaint that
//! changes nothing of it keeps it (the bar's countdown and hold progress are not in the map), so a
//! hold is not broken by its own progress, while any other map needs a greater revision and
//! breaks any press under way (2026-11-28 A3-9 review: a map with a reused or earlier revision is
//! not kept, so no fact of an older drawing counts against it; before, "names its positions",
//! and a new view under the same revision took the old drawing's reports and taps).
//!
//! Seen regions (spec/15 §8.5): a scroll report of the current revision marks every line rect of
//! [`HitMap::regions`] wholly inside the viewport (bar and bands are outside it), while the window
//! is focused and its last touch was not obscured; a region whose every line was seen goes to the
//! engine once, as `ApprovalSignal::Seen` of the map's `view_rev`. A line taller than the viewport
//! is never seen (the layout splits regions into lines; fail closed).
//!
//! yw-app source check `android_approval_input_is_built_only_by_the_mapper` (Android's S8):
//! in this crate's production code only this file names an approving or holding event, an
//! `InteractionEvent::` or `ApprovalSignal::` path or an `ApprovalInput {` literal (there is one,
//! in `ApprovalTouch`'s private `input`). Platform-neutral (no `unsafe`): the gate's Windows build
//! tests it.
#![forbid(unsafe_code)]

use yw_engine::approval::flow::{ApprovalInput, ApprovalSignal, ShownId};
use yw_engine::approval::interaction::{
    APPROVE_ARM_DELAY_MS, HIGH_RISK_HOLD_MS, InteractionEvent, RegionSet,
};

/// The oldest a fact may be when it is handled (uptime ms between its event time and the host's
/// handling) and still act.
pub const MAX_AGE_MS: u64 = 250;
/// The longest gap between two inputs of the window during a hold (ticks come every 50 ms).
pub const MAX_GAP_MS: u64 = 250;
/// The most samples one batched touch may carry (history and the current one).
pub const MAX_SAMPLES: usize = 64;
/// Bounds of a [`HitMap`] (a map past them is refused: no touch acts).
pub const MAX_ZONES: usize = 1_024;
/// The most critical regions of a [`HitMap`].
pub const MAX_REGIONS: usize = 4_096;
/// The most line rects of all regions of a [`HitMap`].
pub const MAX_LINES: usize = 65_536;

/// The Android values Java reports unchanged (`MotionEvent`, `InputDevice`, `KeyEvent`).
pub mod raw {
    /// `MotionEvent.ACTION_DOWN` (an action is `getActionMasked()`).
    pub const ACTION_DOWN: i32 = 0;
    /// `ACTION_UP`.
    pub const ACTION_UP: i32 = 1;
    /// `ACTION_MOVE`.
    pub const ACTION_MOVE: i32 = 2;
    /// `ACTION_CANCEL`.
    pub const ACTION_CANCEL: i32 = 3;
    /// `ACTION_OUTSIDE`.
    pub const ACTION_OUTSIDE: i32 = 4;
    /// `ACTION_POINTER_DOWN`.
    pub const ACTION_POINTER_DOWN: i32 = 5;
    /// `ACTION_POINTER_UP`.
    pub const ACTION_POINTER_UP: i32 = 6;
    /// `ACTION_HOVER_MOVE`.
    pub const ACTION_HOVER_MOVE: i32 = 7;
    /// `ACTION_SCROLL` (a wheel or a touchpad scroll, not a press).
    pub const ACTION_SCROLL: i32 = 8;
    /// `ACTION_HOVER_ENTER`.
    pub const ACTION_HOVER_ENTER: i32 = 9;
    /// `ACTION_HOVER_EXIT`.
    pub const ACTION_HOVER_EXIT: i32 = 10;
    /// `ACTION_BUTTON_PRESS` (a mouse or stylus button).
    pub const ACTION_BUTTON_PRESS: i32 = 11;
    /// `ACTION_BUTTON_RELEASE`.
    pub const ACTION_BUTTON_RELEASE: i32 = 12;
    /// `MotionEvent.FLAG_WINDOW_IS_OBSCURED`.
    pub const FLAG_WINDOW_IS_OBSCURED: u32 = 0x1;
    /// `FLAG_WINDOW_IS_PARTIALLY_OBSCURED`.
    pub const FLAG_WINDOW_IS_PARTIALLY_OBSCURED: u32 = 0x2;
    /// `FLAG_CANCELED` (API 33+: the pointer's gesture was cancelled).
    pub const FLAG_CANCELED: u32 = 0x20;
    /// `FLAG_IS_ACCESSIBILITY_EVENT` (0x800): an accessibility service injected the touch
    /// (2026-11-28 A5-1; seen on every `dispatchGesture` event on the API 35 emulator).
    pub const FLAG_IS_ACCESSIBILITY_EVENT: u32 = 0x800;
    /// `InputDevice.SOURCE_TOUCHSCREEN`.
    pub const SOURCE_TOUCHSCREEN: u32 = 0x1002;
    /// `SOURCE_STYLUS`.
    pub const SOURCE_STYLUS: u32 = 0x4002;
    /// `SOURCE_MOUSE`.
    pub const SOURCE_MOUSE: u32 = 0x2002;
    /// `SOURCE_TOUCHPAD`.
    pub const SOURCE_TOUCHPAD: u32 = 0x0010_0008;
    /// `SOURCE_MOUSE_RELATIVE`.
    pub const SOURCE_MOUSE_RELATIVE: u32 = 0x0002_0004;
    /// `MotionEvent.TOOL_TYPE_UNKNOWN`.
    pub const TOOL_TYPE_UNKNOWN: u8 = 0;
    /// `TOOL_TYPE_FINGER`.
    pub const TOOL_TYPE_FINGER: u8 = 1;
    /// `TOOL_TYPE_STYLUS`.
    pub const TOOL_TYPE_STYLUS: u8 = 2;
    /// `TOOL_TYPE_MOUSE`.
    pub const TOOL_TYPE_MOUSE: u8 = 3;
    /// `TOOL_TYPE_ERASER`.
    pub const TOOL_TYPE_ERASER: u8 = 4;
    /// `TOOL_TYPE_PALM`.
    pub const TOOL_TYPE_PALM: u8 = 5;
    /// `KeyEvent.KEYCODE_BACK`.
    pub const KEYCODE_BACK: i32 = 4;
    /// `KeyEvent.KEYCODE_ENTER`.
    pub const KEYCODE_ENTER: i32 = 66;
    /// `KeyEvent.KEYCODE_SPACE`.
    pub const KEYCODE_SPACE: i32 = 62;
    /// `KeyEvent.KEYCODE_ESCAPE`.
    pub const KEYCODE_ESCAPE: i32 = 111;
}

/// `SOURCE_CLASS_POINTER`.
const CLASS_POINTER: u32 = 0x2;
/// The touchscreen bit of `SOURCE_TOUCHSCREEN` above its class.
const TOUCHSCREEN_BIT: u32 = 0x1000;
/// The source bits that are never a touch: mouse, touchpad, relative mouse.
const NOT_TOUCH_BITS: u32 = 0x2000 | 0x0010_0000 | 0x0002_0000;

/// Whether a source and tool may approve: a finger or a stylus on a touchscreen (spec/15 §8.1).
#[must_use]
pub const fn approving_device(source: u32, tool: u8) -> bool {
    source & CLASS_POINTER != 0
        && source & TOUCHSCREEN_BIT != 0
        && source & NOT_TOUCH_BITS == 0
        && matches!(tool, raw::TOOL_TYPE_FINGER | raw::TOOL_TYPE_STYLUS)
}

/// A rectangle in pixels, half-open (`left..right`, `top..bottom`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    /// Left edge (inside).
    pub left: i32,
    /// Top edge (inside).
    pub top: i32,
    /// Right edge (outside).
    pub right: i32,
    /// Bottom edge (outside).
    pub bottom: i32,
}

impl Rect {
    /// A rectangle.
    #[must_use]
    pub const fn new(left: i32, top: i32, right: i32, bottom: i32) -> Self {
        Self {
            left,
            top,
            right,
            bottom,
        }
    }

    /// Whether `(x, y)` is inside.
    #[must_use]
    pub const fn contains(self, x: i32, y: i32) -> bool {
        x >= self.left && x < self.right && y >= self.top && y < self.bottom
    }

    const fn valid(self) -> bool {
        self.left <= self.right && self.top <= self.bottom
    }

    const fn width(self) -> i32 {
        self.right.saturating_sub(self.left)
    }

    const fn height(self) -> i32 {
        self.bottom.saturating_sub(self.top)
    }
}

/// What a zone of the window is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hit {
    /// `승인`.
    Approve,
    /// `거부`.
    Reject,
    /// `시뮬레이션 다시 실행`.
    Retry,
    /// The AI panel's `다시 요청`.
    AiRetry,
    /// The acknowledgement checkbox.
    Ack,
    /// The `원본 데이터` switch.
    Raw,
    /// A connect account row: its position in the drawn list.
    Account(u16),
    /// The AI explanation's body (a tap opens or folds an inconsistent one).
    AiBody,
}

/// The coordinates a zone's rectangle is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Frame {
    /// The window (the bottom bar: it does not scroll).
    Window,
    /// The scrolled content: relative to the viewport's top left, plus the scroll.
    Content,
}

/// One touchable zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Zone {
    /// Where.
    pub rect: Rect,
    /// Its coordinates.
    pub frame: Frame,
    /// What it is.
    pub hit: Hit,
}

/// Rust's layout of one drawn revision of the window, as touches are judged against it (filled
/// by the approval host from `approval::layout`, A3-8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HitMap {
    /// The revision Java draws and sends back with each touch and scroll report; it names this
    /// exact map, and another map needs a greater one (module doc, [`ApprovalTouch::set_map`]).
    pub rev: u64,
    /// The flow's view revision the layout was made from (`ToggleAccount`, `Seen`).
    pub view_rev: u64,
    /// The request is High risk: a release needs a 2 s press by event time.
    pub high: bool,
    /// The scrolled content's visible box in window pixels (the bar and bands are outside it).
    pub viewport: Rect,
    /// The content's full height.
    pub content_height: i32,
    /// The touchable zones; the window's are found before the content's.
    pub zones: Vec<Zone>,
    /// The critical regions (`approval::view::seen_regions` order), each its line rects in
    /// content coordinates.
    pub regions: Vec<Vec<Rect>>,
}

impl HitMap {
    /// Whether the map is within its bounds and every rectangle is well formed (a region has at
    /// least one line). The mapper keeps no map that is not.
    #[must_use]
    pub fn check(&self) -> bool {
        let lines = self
            .regions
            .iter()
            .map(Vec::len)
            .fold(0_usize, usize::saturating_add);
        self.zones.len() <= MAX_ZONES
            && self.regions.len() <= MAX_REGIONS
            && lines <= MAX_LINES
            && self.viewport.valid()
            && self.content_height >= 0
            && self.zones.iter().all(|zone| zone.rect.valid())
            && self
                .regions
                .iter()
                .all(|region| !region.is_empty() && region.iter().all(|line| line.valid()))
    }

    /// The largest scroll position.
    fn max_scroll(&self) -> i32 {
        self.content_height
            .saturating_sub(self.viewport.height())
            .max(0)
    }

    /// The zone at window point `(x, y)` with the content scrolled by `scroll`.
    fn hit_at(&self, x: i32, y: i32, scroll: i32) -> Option<Hit> {
        let window = self
            .zones
            .iter()
            .find(|zone| zone.frame == Frame::Window && zone.rect.contains(x, y));
        if let Some(zone) = window {
            return Some(zone.hit);
        }
        if !self.viewport.contains(x, y) {
            return None;
        }
        let cx = x.saturating_sub(self.viewport.left);
        let cy = y.saturating_sub(self.viewport.top).saturating_add(scroll);
        self.zones
            .iter()
            .find(|zone| zone.frame == Frame::Content && zone.rect.contains(cx, cy))
            .map(|zone| zone.hit)
    }
}

/// When a fact happened and when Java sent it (uptime ms).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    /// The fact's own time (`getEventTime()`, a timer's run).
    pub event_ms: u64,
    /// Java's `uptimeMillis()` right before it sent the fact.
    pub sent_ms: u64,
}

/// One pointer position of a touch (a batched move has several, oldest first).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    /// Window x, pixels.
    pub x: i32,
    /// Window y, pixels.
    pub y: i32,
    /// `getHistoricalEventTime(i)`, or `getEventTime()` for the current one.
    pub event_ms: u64,
}

/// One `MotionEvent` as Java reports it (the primary pointer's positions).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Touch {
    /// The layout revision Java had drawn.
    pub rev: u64,
    /// Delivered by `dispatchGenericMotionEvent` instead of `onFilterTouchEventForSecurity`.
    pub generic: bool,
    /// `getActionMasked()` ([`raw`]).
    pub action: i32,
    /// `getPointerCount()`.
    pub pointers: u8,
    /// The positions, oldest first; the last is the event's own.
    pub samples: Vec<Sample>,
    /// `getDownTime()`: when the gesture's first pointer went down.
    pub down_ms: u64,
    /// Java's `uptimeMillis()` right before it sent the touch.
    pub sent_ms: u64,
    /// The content's scroll position when the touch was dispatched.
    pub scroll: i32,
    /// `getFlags()` ([`raw`]).
    pub flags: u32,
    /// `getSource()` ([`raw`]).
    pub source: u32,
    /// `getToolType(0)` ([`raw`]).
    pub tool: u8,
    /// `hasWindowFocus()` when the touch was dispatched.
    pub focus: bool,
}

/// One `KeyEvent`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Key {
    /// `getKeyCode()` ([`raw`]).
    pub code: i32,
    /// `ACTION_DOWN` (else up).
    pub down: bool,
    /// `getRepeatCount()`.
    pub repeat: u32,
    /// Its times.
    pub stamp: Stamp,
}

/// A focus or lifecycle fact of the window's Activity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Life {
    /// `onResume`.
    Resumed,
    /// `onPause`.
    Paused,
    /// `onWindowFocusChanged(true)`.
    FocusGained,
    /// `onWindowFocusChanged(false)`.
    FocusLost,
}

/// The press under way (from `ACTION_DOWN` to the end of its gesture).
#[derive(Clone, Copy, Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one independent fact of the press each"
)]
struct Press {
    /// What the press began on.
    target: Option<Hit>,
    /// Its `ACTION_DOWN` event time.
    down_ms: u64,
    /// The scroll position at its start.
    scroll: i32,
    /// A `PointerPressed` was sent: a `PointerReleased` ends it.
    pressed: bool,
    /// A `CaptureLost` (or `ForegroundLost`) was sent for it, or its hold left `승인`.
    broken: bool,
    /// A clean tap that may still act at its release.
    acts: bool,
    /// It began with an approving device.
    touch_device: bool,
}

/// The input map of one approval window (module doc). Its outputs go, in order, to the wallet as
/// `Cmd::Approval`.
#[derive(Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent facts of the window: resumed, focused, shown whole, last touch obscured"
)]
pub struct ApprovalTouch {
    shown: ShownId,
    map: Option<HitMap>,
    /// The greatest revision [`Self::set_map`] was given (a new map needs a greater one).
    top_rev: Option<u64>,
    resumed: bool,
    focused: bool,
    /// The window is shown whole (2026-12-03 A3-13f, spec/15 §8.2: the host's
    /// `crate::presentation`; true unless it says otherwise).
    presented: bool,
    press: Option<Press>,
    /// The event time of the most recent press of any kind.
    last_press_ms: Option<u64>,
    last_touch_ms: u64,
    last_tick_ms: u64,
    last_key_ms: u64,
    last_sent_ms: Option<u64>,
    last_now_ms: Option<u64>,
    /// An obscured motion has not yet been followed by an unobscured touch.
    obscured: bool,
    /// Per region of the map, per line: seen.
    seen: Vec<Vec<bool>>,
    /// Per region: already sent as seen.
    reported: Vec<bool>,
    /// What the last scroll report did (the debug log line, [`Self::seen_counts`]).
    scroll_note: ScrollNote,
}

/// What a scroll report did (2026-11-30 A3-13, spec/15 §8.5: the debug log line `approval.scroll`
/// that finds a region the user saw but the map did not count).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScrollNote {
    /// No report yet.
    None,
    /// No map is kept (none yet, or the last one was refused).
    NoMap,
    /// The report names another revision than the map's.
    OtherRev,
    /// Its scroll is outside the map's range.
    OutOfRange,
    /// The window was not resumed and focused.
    NotForeground,
    /// The last touch was obscured.
    Obscured,
    /// It counted.
    Taken,
}

impl ScrollNote {
    /// The log word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::NoMap => "no_map",
            Self::OtherRev => "other_rev",
            Self::OutOfRange => "out_of_range",
            Self::NotForeground => "not_foreground",
            Self::Obscured => "obscured",
            Self::Taken => "taken",
        }
    }
}

/// The seen state of the map kept (the debug log lines `approval.map` and `approval.scroll`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeenCounts {
    /// The map's revision.
    pub rev: u64,
    /// Its view revision.
    pub view_rev: u64,
    /// Line rects of all its regions.
    pub lines: usize,
    /// Of them, seen.
    pub lines_seen: usize,
    /// Its critical regions.
    pub regions: usize,
    /// Of them, sent as seen.
    pub regions_sent: usize,
    /// Its greatest scroll.
    pub max_scroll: i32,
    /// What the last scroll report did.
    pub note: ScrollNote,
}

impl ApprovalTouch {
    /// The map of window `shown`, with no layout yet, not resumed and not focused.
    #[must_use]
    pub const fn new(shown: ShownId) -> Self {
        Self {
            shown,
            map: None,
            top_rev: None,
            resumed: false,
            focused: false,
            presented: true,
            press: None,
            last_press_ms: None,
            last_touch_ms: 0,
            last_tick_ms: 0,
            last_key_ms: 0,
            last_sent_ms: None,
            last_now_ms: None,
            obscured: false,
            seen: Vec::new(),
            reported: Vec::new(),
            scroll_note: ScrollNote::None,
        }
    }

    /// The seen state of the map kept, `None` while none is (2026-11-30 A3-13: the debug log).
    #[must_use]
    pub fn seen_counts(&self) -> Option<SeenCounts> {
        let map = self.map.as_ref()?;
        Some(SeenCounts {
            rev: map.rev,
            view_rev: map.view_rev,
            lines: self.seen.iter().map(Vec::len).sum(),
            lines_seen: self
                .seen
                .iter()
                .map(|region| region.iter().filter(|mark| **mark).count())
                .sum(),
            regions: self.reported.len(),
            regions_sent: self.reported.iter().filter(|sent| **sent).count(),
            max_scroll: map.max_scroll(),
            note: self.scroll_note,
        })
    }

    /// What the last scroll report did.
    #[must_use]
    pub const fn scroll_note(&self) -> ScrollNote {
        self.scroll_note
    }

    /// The window.
    #[must_use]
    pub const fn shown(&self) -> ShownId {
        self.shown
    }

    /// Whether the window is resumed, has the focus and is shown whole (the gate's foreground;
    /// 2026-12-03 A3-13f, spec/15 §8.2: and shown whole — before, resumed and focused only).
    #[must_use]
    pub const fn foreground(&self) -> bool {
        self.resumed && self.focused && self.presented
    }

    /// The one `ApprovalInput` literal of this crate (module doc).
    const fn input(&self, foreground: bool, signal: ApprovalSignal) -> ApprovalInput {
        ApprovalInput {
            shown: self.shown,
            foreground,
            signal,
        }
    }

    /// An interaction event with the window's foreground sample.
    fn event(&self, out: &mut Vec<ApprovalInput>, event: InteractionEvent) {
        out.push(self.input(self.foreground(), ApprovalSignal::Event(event)));
    }

    /// A signal that takes no foreground sample (as Windows' `window_signal`).
    fn signal(&self, out: &mut Vec<ApprovalInput>, signal: ApprovalSignal) {
        out.push(self.input(false, signal));
    }

    /// A press that never approves, made at `at`.
    fn other_press(&mut self, out: &mut Vec<ApprovalInput>, at: u64) {
        self.last_press_ms = Some(self.last_press_ms.map_or(at, |last| last.max(at)));
        self.event(out, InteractionEvent::OtherPress);
    }

    /// Whether a press at `at` is at least the arm delay after the previous press.
    fn spaced(&self, at: u64) -> bool {
        self.last_press_ms
            .is_none_or(|last| at >= last && at - last >= APPROVE_ARM_DELAY_MS)
    }

    /// The press under way acts no more; a hold gets its `CaptureLost` (once).
    fn break_press(&mut self, out: &mut Vec<ApprovalInput>) {
        let lost = self.press.as_mut().is_some_and(|press| {
            press.acts = false;
            let lost = press.pressed && !press.broken;
            press.broken = true;
            lost
        });
        if lost {
            self.event(out, InteractionEvent::CaptureLost);
        }
    }

    /// Ends the press under way without acting: a hold gets `CaptureLost` (unless it had it) and
    /// its `PointerReleased`.
    fn end_press(&mut self, out: &mut Vec<ApprovalInput>) {
        self.break_press(out);
        if self.press.take().is_some_and(|press| press.pressed) {
            self.event(
                out,
                InteractionEvent::PointerReleased {
                    physical_down: false,
                },
            );
        }
    }

    /// Whether a hold is under way and unbroken.
    fn holding(&self) -> bool {
        self.press
            .is_some_and(|press| press.pressed && !press.broken)
    }

    /// A gap of more than [`MAX_GAP_MS`] since the window's previous input breaks a hold; then
    /// this input's handling time becomes the previous one, and its sent time too when its times
    /// are in order (`ok`, its stamp passed [`Self::stamp_ok`]). 2026-11-28 (A3-9 review): before,
    /// the sent time was kept even when the times failed, so one sent time far ahead (a hover
    /// would do) made every later fact "go back": nothing approved and a fresh `Back` no longer
    /// rejected for the rest of the window's life. The handling time is the host's own clock and
    /// is kept for every input.
    fn stall(&mut self, out: &mut Vec<ApprovalInput>, sent_ms: u64, now_ms: u64, ok: bool) {
        let gap = self
            .last_now_ms
            .is_some_and(|last| now_ms.saturating_sub(last) > MAX_GAP_MS)
            || self
                .last_sent_ms
                .is_some_and(|last| sent_ms.saturating_sub(last) > MAX_GAP_MS);
        if gap && self.holding() {
            self.break_press(out);
        }
        self.last_now_ms = Some(self.last_now_ms.map_or(now_ms, |last| last.max(now_ms)));
        if ok {
            self.last_sent_ms = Some(self.last_sent_ms.map_or(sent_ms, |last| last.max(sent_ms)));
        }
    }

    /// Whether `stamp` and `now_ms` are in order against the stream's previous time `last`.
    fn stamp_ok(&self, stamp: Stamp, last: u64, now_ms: u64) -> bool {
        stamp.event_ms >= last
            && stamp.event_ms <= stamp.sent_ms
            && stamp.sent_ms <= now_ms
            && self.last_sent_ms.is_none_or(|sent| stamp.sent_ms >= sent)
    }

    /// Whether a touch's times are in order (its samples among themselves and against the
    /// previous touch, its down time, its sending and the handling).
    fn touch_times_ok(&self, touch: &Touch, now_ms: u64) -> bool {
        let (Some(first), Some(last)) = (touch.samples.first(), touch.samples.last()) else {
            return false;
        };
        touch.samples.len() <= MAX_SAMPLES
            && touch
                .samples
                .windows(2)
                .all(|pair| pair[0].event_ms <= pair[1].event_ms)
            && touch.down_ms <= first.event_ms
            && first.event_ms >= self.last_touch_ms
            && self.stamp_ok(
                Stamp {
                    event_ms: last.event_ms,
                    sent_ms: touch.sent_ms,
                },
                self.last_touch_ms,
                now_ms,
            )
    }

    /// A new layout of the window (A3-8): a different map breaks a press under way and forgets
    /// the lines seen. A map past its bounds is not kept (no touch acts until the next one).
    /// 2026-11-28 (A3-9 review): a revision names one exact map — the map Java drew and sends
    /// back with each touch and scroll report. A different map is kept only with a revision
    /// greater than every one given before (refused maps included); one that reuses or goes back
    /// to an earlier revision is not kept either, so a report or a tap of an older drawing can
    /// never count against a newer view (before, a new `view_rev` or region set under the same
    /// `rev` took the old drawing's scroll reports and taps as its own).
    pub fn set_map(&mut self, map: HitMap) -> Vec<ApprovalInput> {
        let mut out = Vec::new();
        if self.map.as_ref() == Some(&map) {
            return out;
        }
        self.break_press(&mut out);
        let fresh = self.top_rev.is_none_or(|top| map.rev > top);
        self.top_rev = Some(self.top_rev.map_or(map.rev, |top| top.max(map.rev)));
        if fresh && map.check() {
            self.seen = map
                .regions
                .iter()
                .map(|region| vec![false; region.len()])
                .collect();
            self.reported = vec![false; map.regions.len()];
            self.map = Some(map);
        } else {
            self.seen.clear();
            self.reported.clear();
            self.map = None;
        }
        out
    }

    /// One touch, handled at uptime `now_ms` (read under the host lock, in the critical section
    /// that dispatches the returned inputs: module doc). `armed_since`: the uptime the host
    /// first saw this window's gate armed since it last was not (the drawn bar's `armed`), `None`
    /// while it is not.
    pub fn touch(
        &mut self,
        touch: &Touch,
        armed_since: Option<u64>,
        now_ms: u64,
    ) -> Vec<ApprovalInput> {
        let mut out = Vec::new();
        let times_ok = self.touch_times_ok(touch, now_ms);
        self.stall(&mut out, touch.sent_ms, now_ms, times_ok);
        let Some(&current) = touch.samples.last() else {
            self.break_press(&mut out);
            self.other_press(&mut out, now_ms);
            return out;
        };
        if times_ok {
            self.last_touch_ms = current.event_ms;
        }
        let obscured = touch.flags
            & (raw::FLAG_WINDOW_IS_OBSCURED | raw::FLAG_WINDOW_IS_PARTIALLY_OBSCURED)
            != 0;
        let canceled = touch.flags & raw::FLAG_CANCELED != 0;
        // 2026-12-15 (§8.6): checking only the action let generic moves clear the block.
        // Checking only the dispatch path then let a hover marked as a touch clear it.
        let touch_action = matches!(
            touch.action,
            raw::ACTION_DOWN
                | raw::ACTION_UP
                | raw::ACTION_MOVE
                | raw::ACTION_CANCEL
                | raw::ACTION_POINTER_DOWN
                | raw::ACTION_POINTER_UP
                | raw::ACTION_OUTSIDE
        );
        if obscured || (!touch.generic && touch_action) {
            self.obscured = obscured;
        }
        let facts = Facts {
            times_ok,
            current: self.map.as_ref().is_some_and(|map| {
                map.rev == touch.rev && (0..=map.max_scroll()).contains(&touch.scroll)
            }),
            device: approving_device(touch.source, touch.tool)
                && touch.flags & raw::FLAG_IS_ACCESSIBILITY_EVENT == 0,
            obscured,
            canceled,
            clean_window: !touch.generic && touch.pointers == 1 && touch.focus && self.foreground(),
        };
        let at = if times_ok { current.event_ms } else { now_ms };
        match touch.action {
            raw::ACTION_DOWN => self.down(&mut out, touch, current, facts, armed_since, now_ms),
            raw::ACTION_MOVE => self.moved(&mut out, touch, facts, now_ms),
            raw::ACTION_UP => self.up(&mut out, touch, current, facts, now_ms),
            raw::ACTION_CANCEL => {
                self.end_press(&mut out);
                self.other_press(&mut out, at);
            }
            raw::ACTION_POINTER_UP => {
                self.break_press(&mut out);
                if obscured || canceled {
                    self.other_press(&mut out, at);
                }
            }
            raw::ACTION_HOVER_MOVE
            | raw::ACTION_HOVER_ENTER
            | raw::ACTION_HOVER_EXIT
            | raw::ACTION_SCROLL
            | raw::ACTION_BUTTON_RELEASE => {
                if obscured {
                    self.break_press(&mut out);
                    self.other_press(&mut out, at);
                }
            }
            // A second pointer, a touch outside the window, a mouse or stylus button and any
            // action this map does not know.
            _ => {
                self.break_press(&mut out);
                self.other_press(&mut out, at);
            }
        }
        out
    }

    fn down(
        &mut self,
        out: &mut Vec<ApprovalInput>,
        touch: &Touch,
        current: Sample,
        facts: Facts,
        armed_since: Option<u64>,
        now_ms: u64,
    ) {
        // A press still under way lost its release: it ends first.
        self.end_press(out);
        let at = if facts.times_ok {
            current.event_ms
        } else {
            now_ms
        };
        let hit = if facts.current {
            self.map
                .as_ref()
                .and_then(|map| map.hit_at(current.x, current.y, touch.scroll))
        } else {
            None
        };
        let clean = facts.clean(current.event_ms, now_ms) && touch.samples.len() == 1;
        let pressed = clean
            && facts.device
            && hit == Some(Hit::Approve)
            && armed_since.is_some_and(|since| since <= current.event_ms && since <= now_ms)
            && self.spaced(current.event_ms);
        if pressed {
            self.last_press_ms = Some(at);
            self.event(
                out,
                InteractionEvent::PointerPressed {
                    inside: true,
                    click_through: false,
                    physical_down: true,
                },
            );
        } else {
            self.other_press(out, at);
        }
        self.press = Some(Press {
            target: hit,
            down_ms: current.event_ms,
            scroll: touch.scroll,
            pressed,
            broken: false,
            acts: clean && hit.is_some() && hit != Some(Hit::Approve),
            touch_device: facts.device,
        });
    }

    fn moved(&mut self, out: &mut Vec<ApprovalInput>, touch: &Touch, facts: Facts, now_ms: u64) {
        let at = if facts.times_ok {
            touch
                .samples
                .last()
                .map_or(now_ms, |sample| sample.event_ms)
        } else {
            now_ms
        };
        self.follow(out, touch, &touch.samples, facts, now_ms);
        if facts.obscured || facts.canceled {
            self.break_press(out);
            self.other_press(out, at);
        }
    }

    /// The press under way follows `samples` one by one: an unclean sample breaks it, and the
    /// first sample off the zone it began on ends what it may do (a hold that leaves `승인` is
    /// `PointerMoved { inside: false }`, which the engine resets and blocks until the release).
    fn follow(
        &mut self,
        out: &mut Vec<ApprovalInput>,
        touch: &Touch,
        samples: &[Sample],
        facts: Facts,
        now_ms: u64,
    ) {
        if let Some(press) = self.press {
            let steady = touch.scroll == press.scroll && facts.device == press.touch_device;
            for sample in samples {
                if !(facts.clean(sample.event_ms, now_ms) && steady) {
                    self.break_press(out);
                    break;
                }
                let hit = self
                    .map
                    .as_ref()
                    .and_then(|map| map.hit_at(sample.x, sample.y, touch.scroll));
                if hit == press.target {
                    continue;
                }
                if press.pressed && !press.broken {
                    // The hold left `승인`: the engine resets and blocks it until released.
                    self.event(out, InteractionEvent::PointerMoved { inside: false });
                }
                if let Some(press) = self.press.as_mut() {
                    press.broken = true;
                    press.acts = false;
                }
                break;
            }
        }
    }

    fn up(
        &mut self,
        out: &mut Vec<ApprovalInput>,
        touch: &Touch,
        current: Sample,
        facts: Facts,
        now_ms: u64,
    ) {
        let at = if facts.times_ok {
            current.event_ms
        } else {
            now_ms
        };
        // A batched release is judged sample by sample first (the hold may have left `승인`).
        if let Some((_, earlier)) = touch.samples.split_last() {
            self.follow(out, touch, earlier, facts, now_ms);
        }
        let hit = if facts.current {
            self.map
                .as_ref()
                .and_then(|map| map.hit_at(current.x, current.y, touch.scroll))
        } else {
            None
        };
        let clean = facts.clean(current.event_ms, now_ms);
        if let Some(press) = self.press {
            if press.pressed {
                let high = self.map.as_ref().is_none_or(|map| map.high);
                let held = current.event_ms.saturating_sub(press.down_ms) >= HIGH_RISK_HOLD_MS
                    && current.event_ms.saturating_sub(touch.down_ms) >= HIGH_RISK_HOLD_MS;
                let release = !press.broken
                    && clean
                    && facts.device
                    && touch.scroll == press.scroll
                    && hit == Some(Hit::Approve)
                    && (!high || held);
                if !release {
                    self.break_press(out);
                }
                self.press = None;
                self.event(
                    out,
                    InteractionEvent::PointerReleased {
                        physical_down: false,
                    },
                );
            } else {
                self.press = None;
                let tapped = press.acts
                    && clean
                    && facts.device == press.touch_device
                    && touch.scroll == press.scroll
                    && hit == press.target
                    && (press.touch_device || hit == Some(Hit::Reject));
                if tapped && let Some(target) = hit {
                    self.act(out, target);
                }
            }
        }
        if facts.obscured || facts.canceled {
            self.other_press(out, at);
        }
    }

    /// The action of a clean tap released on `target`.
    fn act(&self, out: &mut Vec<ApprovalInput>, target: Hit) {
        match target {
            Hit::Reject => self.event(out, InteractionEvent::RejectActivated),
            Hit::Ack => self.signal(out, ApprovalSignal::ToggleAck),
            Hit::Raw => self.signal(out, ApprovalSignal::ToggleRaw),
            Hit::Retry => self.signal(out, ApprovalSignal::Retry),
            Hit::AiRetry => self.signal(out, ApprovalSignal::AiRetry),
            Hit::AiBody => self.signal(out, ApprovalSignal::AiExpand),
            Hit::Account(index) => {
                if let Some(map) = self.map.as_ref() {
                    self.signal(
                        out,
                        ApprovalSignal::ToggleAccount {
                            index,
                            view_rev: map.view_rev,
                        },
                    );
                }
            }
            // `승인` acts only as a hold (`PointerPressed` … `PointerReleased`).
            Hit::Approve => {}
        }
    }

    /// The window's 50 ms timer ran at `stamp` and is handled at `now_ms` (as for [`Self::touch`]):
    /// `Event(Tick)` and its tail, after a `CaptureLost` when a hold was stalled or the tick is
    /// late or out of order. A tick never completes a High hold (module doc: the release does).
    pub fn tick(&mut self, stamp: Stamp, now_ms: u64) -> Vec<ApprovalInput> {
        let mut out = Vec::new();
        let ok = self.stamp_ok(stamp, self.last_tick_ms, now_ms);
        let late = now_ms.saturating_sub(stamp.event_ms) > MAX_AGE_MS;
        self.stall(&mut out, stamp.sent_ms, now_ms, ok);
        if (!ok || late) && self.holding() {
            self.break_press(&mut out);
        }
        if ok {
            self.last_tick_ms = stamp.event_ms;
        }
        self.event(&mut out, InteractionEvent::Tick);
        self.signal(&mut out, ApprovalSignal::TimerTail);
        out
    }

    /// A key: a press that never approves (it breaks a hold); `Back` or `Esc` pressed once, fresh
    /// and in order, also rejects. A release does nothing.
    pub fn key(&mut self, key: Key, now_ms: u64) -> Vec<ApprovalInput> {
        let mut out = Vec::new();
        let ok = self.stamp_ok(key.stamp, self.last_key_ms, now_ms);
        let fresh = ok && now_ms.saturating_sub(key.stamp.event_ms) <= MAX_AGE_MS;
        self.stall(&mut out, key.stamp.sent_ms, now_ms, ok);
        if ok {
            self.last_key_ms = key.stamp.event_ms;
        }
        if !key.down {
            return out;
        }
        self.break_press(&mut out);
        self.other_press(&mut out, if ok { key.stamp.event_ms } else { now_ms });
        if fresh && key.repeat == 0 && matches!(key.code, raw::KEYCODE_BACK | raw::KEYCODE_ESCAPE) {
            self.event(&mut out, InteractionEvent::RejectActivated);
        }
        out
    }

    /// A focus or lifecycle fact: losing the foreground (pause or focus loss) is
    /// `ForegroundLost` and breaks a press; getting both back is `Activated` (the arm delay starts
    /// again).
    pub fn life(&mut self, life: Life) -> Vec<ApprovalInput> {
        let mut out = Vec::new();
        let before = self.foreground();
        match life {
            Life::Resumed => self.resumed = true,
            Life::Paused => self.resumed = false,
            Life::FocusGained => self.focused = true,
            Life::FocusLost => self.focused = false,
        }
        self.foreground_change(&mut out, before);
        out
    }

    /// Whether the window is shown whole (2026-12-03 A3-13f, spec/15 §8.2, §18 93: the host's
    /// trusted-presentation state): a covered window is out of the foreground as a paused one is —
    /// `ForegroundLost` and a broken press; shown again in front is `Activated`, so the arm delay
    /// starts again.
    pub fn presentation(&mut self, presented: bool) -> Vec<ApprovalInput> {
        let mut out = Vec::new();
        let before = self.foreground();
        self.presented = presented;
        self.foreground_change(&mut out, before);
        out
    }

    fn foreground_change(&mut self, out: &mut Vec<ApprovalInput>, before: bool) {
        let after = self.foreground();
        if before && !after {
            self.break_press(out);
            self.event(out, InteractionEvent::ForegroundLost);
        } else if !before && after {
            self.signal(out, ApprovalSignal::Activated);
        }
    }

    /// The system Back (`OnBackPressedCallback`): the close box.
    pub fn back(&mut self) -> Vec<ApprovalInput> {
        self.close()
    }

    /// The window is closed by its user or ended by the system: the close box (it rejects).
    pub fn close(&mut self) -> Vec<ApprovalInput> {
        let mut out = Vec::new();
        self.break_press(&mut out);
        out.push(self.input(self.foreground(), ApprovalSignal::Close));
        out
    }

    /// The window's display facts (spec/15 §8.5): a display change, so a press under way breaks.
    pub fn metrics(&mut self, mono_columns: u16) -> Vec<ApprovalInput> {
        let mut out = Vec::new();
        self.break_press(&mut out);
        self.signal(&mut out, ApprovalSignal::Metrics { mono_columns });
        out
    }

    /// The AI body is about to paint.
    #[must_use]
    pub const fn ai_paint(&self) -> ApprovalInput {
        self.input(false, ApprovalSignal::AiPaint)
    }

    /// Java drew revision `rev` scrolled to `scroll`: the regions whose every line was then
    /// wholly in the viewport, newly complete, go out as `Seen` (module doc). Nothing while the
    /// window is not in the foreground, its last touch was obscured, or `rev` is not the map's.
    /// 2026-12-01 (A3-13 review): a refused report is kept nowhere, so nothing stale ever counts
    /// later; Java reports the same draw again once the window's focus or resume came back, or a
    /// touch cleared the obscured state (`DrawnScroll.again`, after that fact was sent). Before,
    /// Java marked such a report as made and never sent it again, so lines drawn while the report
    /// was refused stayed unseen.
    pub fn scrolled(&mut self, rev: u64, scroll: i32) -> Vec<ApprovalInput> {
        let mut out = Vec::new();
        let Some(map) = self.map.as_ref() else {
            self.scroll_note = ScrollNote::NoMap;
            return out;
        };
        let note = if map.rev != rev {
            ScrollNote::OtherRev
        } else if !(0..=map.max_scroll()).contains(&scroll) {
            ScrollNote::OutOfRange
        } else if !self.foreground() {
            ScrollNote::NotForeground
        } else if self.obscured {
            ScrollNote::Obscured
        } else {
            ScrollNote::Taken
        };
        self.scroll_note = note;
        if note != ScrollNote::Taken {
            return out;
        }
        let top = scroll;
        let bottom = scroll.saturating_add(map.viewport.height());
        let width = map.viewport.width();
        let mut complete: Vec<usize> = Vec::new();
        for (index, (region, seen)) in map.regions.iter().zip(self.seen.iter_mut()).enumerate() {
            for (line, mark) in region.iter().zip(seen.iter_mut()) {
                if line.left >= 0 && line.right <= width && line.top >= top && line.bottom <= bottom
                {
                    *mark = true;
                }
            }
            if seen.iter().all(|mark| *mark)
                && self.reported.get(index).is_some_and(|reported| !reported)
            {
                complete.push(index);
            }
        }
        let view_rev = map.view_rev;
        let mut sets: Vec<RegionSet> = Vec::new();
        for index in complete {
            if let Some(reported) = self.reported.get_mut(index) {
                *reported = true;
            }
            let base = index - index % 64;
            let (Ok(base), Ok(bit)) = (u32::try_from(base), u32::try_from(index % 64)) else {
                continue;
            };
            match sets.iter_mut().find(|set| set.base == base) {
                Some(set) => set.bits |= 1_u64 << bit,
                None => sets.push(RegionSet {
                    base,
                    bits: 1_u64 << bit,
                }),
            }
        }
        for regions in sets {
            self.signal(&mut out, ApprovalSignal::Seen { view_rev, regions });
        }
        out
    }
}

/// What a touch is apart from its position and action.
#[derive(Clone, Copy, Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one independent fact of the touch each"
)]
struct Facts {
    /// Its times are in order.
    times_ok: bool,
    /// Its revision is the map's and its scroll in range.
    current: bool,
    /// An approving device (finger or stylus on a touchscreen).
    device: bool,
    /// An obscured flag is set.
    obscured: bool,
    /// `FLAG_CANCELED` is set.
    canceled: bool,
    /// Touch dispatch, one pointer, the touch's own focus and the window's foreground.
    clean_window: bool,
}

impl Facts {
    /// Whether a sample of this touch at `event_ms`, handled at `now_ms`, may act: in order,
    /// fresh, current, unobscured, not cancelled, one pointer and focused. The device is judged
    /// apart (a mouse may reject).
    const fn clean(self, event_ms: u64, now_ms: u64) -> bool {
        self.times_ok
            && now_ms.saturating_sub(event_ms) <= MAX_AGE_MS
            && self.current
            && !self.obscured
            && !self.canceled
            && self.clean_window
    }
}

#[cfg(test)]
mod tests;
