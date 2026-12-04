//! The Android shell's approval window (spec/15 §8, §3.2; 2026-11-28 A3-8, 주인 위임
//! 결정(2026-11-26) D11, D27, §18 60·76·83): the shell's half of A01 on Android, as yw-app
//! `app_approval` (`ApprovalWin`, the `Effect::Approval` executor arm) is on Windows. The flow
//! decides (yw-engine `wallet::approval_flow`); this host applies its `Effect::Approval`s, lays the
//! window out in Rust (`layout`), hands Java what to draw (`a_model`, `a_bar`), and turns Java's
//! raw facts into approval inputs only through the input map `crate::approval_input` — the one
//! builder of them — and sends those to the wallet from [`ApprovalHost::fact`], the one place of
//! this crate that names `Cmd::Approval`.
//!
//! **Open** (spec/15 §8.4). `ApprovalEffect::Open` is not sent at once: it waits while a secret or
//! credential window is open or asked, and while the app is in the background (spec/15 §5.4: the
//! approval Activity is started only while one of the app's own Activities is in front; D27, §18
//! 76); a ready that comes while one of them holds again puts it back to waiting (2026-11-28 A3-8
//! review: both orders of §18 76). While it waits no answer is given, so the flow's preparation, its 10 s wait and the 120 s
//! display time have not started; the request's own deadline, cancel and the lock still run (a
//! `Close` drops it). Then `a_open`, and the open is answered only when Java's window reports
//! `a_ready` for it (the two-phase open of the secret windows, §9.1): `Cmd::ApprovalOpened`
//! `Shown`, then at once the window's first display facts (`Metrics`, before any other input of
//! it, spec/15 §8.5). No ready within [`OPEN_WAIT_MS`] (the main tick checks) or the window gone
//! first answers `Failed(E-APP-009)`. One live window: a new `Open` closes whatever another window
//! left; a ready whose instance is not above every instance seen, or for an approval window not
//! asked, closes that instance only (`a_close_win`), and so does any other fact of an instance
//! this host does not hold — so a window whose `a_close` was lost closes at its next tick. Every
//! entry also closes a window whose flow ended without its `Close` reaching here
//! ([`ApprovalHost::sync`]), and the resync names the windows that may exist (`a_keep`).
//!
//! **Layout** (spec/15 §8.5, D11). The window is laid out from the widths Java measured for it:
//! the host asks the code points it lacks per font role (`a_chars`, at most
//! [`crate::approval_wire::ASK_MAX`] each and [`CHARS_MAX`] per window), Java answers each once
//! (`a_widths`), and a layout with a width still missing is never drawn — a window whose view
//! changed (or whose display changed) meanwhile shows an empty model with an empty map, on which
//! no touch acts. A drawn layout's map (`HitMap`) keeps its revision while nothing touchable
//! changes (the countdown, a hold's progress and the next step are `a_bar`s of the same revision);
//! any other change is a new, greater revision (spec/15 §8.6). The bar keeps room for the longest
//! status and next step the window can show (2026-11-28 A3-8 review: before, only for the lines it
//! had grown to, so a hold's first wrapped seconds moved the buttons and cut that hold) and keeps
//! its lines once grown, so its buttons do not move under a finger while its texts change.
//!
//! **Arm time** (spec/15 §8.6 (d)). The host records the uptime it first saw the drawn bar armed
//! (`armed_since`, reset when it is not) after every input it sends and every draw: a `DOWN` made
//! before that never approves. Drawn means the last bar sent to Java was laid out armed (2026-11-28
//! A3-8 review: before, the flow's state while any drawing was up), and the uptime is read after
//! the entry's frames were queued. **Handling time** (spec/15 §8.6 (i)): the uptime is read by
//! `UiHost::approval_fact` after the host lock is taken, in the same critical section that sends
//! what [`ApprovalHost::fact`] returns.
//!
//! **Display change** (spec/15 §8.4, §8.5). `a_metrics` (size, density, font scale, posture,
//! split) is `Metrics` to the flow (hold, checkbox and regions seen reset, the arm delay restarts),
//! the tables are measured again and the old drawing is replaced by an empty one until then.
//! Pause and focus loss are `ForegroundLost`, resume with focus `Activated`; Back and the
//! window's destruction are the close box (rejected); a lock closes the window (the flow's
//! `Close`).
//!
//! **Bands** (2026-11-28 A5-1, spec/15 §8.2, §8.3). The warning bands come from the facts the
//! window read for its open (`a_ready`) and again whenever a setting behind them changed or it
//! came back to the front (`a_facts`: the debugging settings, the accessibility services); the
//! first touch with an obscured flag adds the overlay band for the rest of the window's life (the
//! input map already made it an unarmed press and cut any hold). A change of the bands moves the
//! content, so it is a display change as `a_metrics` is: the flow gets `Metrics` (hold, checkbox
//! and regions seen reset, the arm delay restarts) and the old drawing is replaced by an empty
//! one until the new layout is drawn.
//!
//! **Shown whole** (2026-12-03 A3-13f, spec/15 §8.2, §18 93). A window opened with facts of API
//! 35 or later (or facts that did not parse) is covered until Java's trusted-presentation listener
//! first reports it shown whole (`a_present` `on`); `off` covers it again and `fail` (the listener
//! could not be registered) for good (`crate::presentation`). While covered it carries the
//! overlay band and is out of the input map's foreground — as a paused window: `ForegroundLost`,
//! no arm, no approve, no region seen, and no tap acts — and shown again in front it is
//! `Activated`, so the arm delay runs again. Each change of it is a display change, whether or
//! not the bands change (2026-12-03 A3-13f review: before, only through the band, so after an
//! obscured touch, whose band stays, none). Another app's picture-in-picture window, which is neither hidden nor reported by an
//! obscured flag, is seen this way.
//!
//! Platform-neutral (no `unsafe`): the gate's Windows build tests it (`tests`).
#![forbid(unsafe_code)]

pub mod layout;

use core::fmt;

use yw_engine::approval::flow::{ApprovalEffect, OpenOutcome, ShownId};
use yw_engine::cmd::Cmd;
use yw_engine::errors::ErrorCode;
use yw_engine::explain::panel::body_lines;
use yw_engine::logging::{self, Field};
use yw_engine::protection::{Band, Surface, with_overlay};
use yw_engine::wallet::Wallet;
use yw_json::Value;

use crate::approval_input::{ApprovalTouch, Frame, Hit, HitMap, Rect, raw};
use crate::approval_wire::{
    ASK_MAX, Fact, Metrics, ModelParts, bar_frame, chars_frame, close_frame, close_win_frame,
    items_value, keep_frame, model_frame, open_frame,
};
use crate::capture::Captures;
use crate::device;
use crate::presentation::{Presentation, Report};
use layout::{AiLines, Fonts, Item, Missing, Role};

/// How long an open waits for Java's ready answer before it fails (E-APP-009).
pub const OPEN_WAIT_MS: u64 = 10_000;
/// The most code points one window learns the widths of (all roles): past it the window is
/// never laid out (fail closed: it cannot be approved; Back and the expiry still reject).
pub const CHARS_MAX: usize = 4_096;
/// How many refused width answers a window takes before it asks no more.
const REFUSALS_MAX: u8 = 3;

/// What the host is handed: one of Java's facts, or its own drawing at the end of an entry.
#[derive(Debug)]
pub enum Step {
    /// A fact of an approval window (`crate::approval_wire`).
    Fact(Fact),
    /// Draw what changed (the end of every screen entry, `UiHost::take_frames`).
    Draw,
}

/// One width request waiting for its answer.
#[derive(Clone, Debug)]
struct Ask {
    req: u64,
    role: Role,
    chars: Vec<char>,
}

/// What Java draws now.
#[derive(Clone, Debug)]
struct Sent {
    rev: u64,
    view_rev: u64,
    blank: bool,
    top: Value,
    items: Value,
    bar: Value,
    fonts_known: usize,
    /// The bar was laid out with the approve button armed (2026-11-28 A3-8 review: what
    /// `armed_since` waits for, not the flow's state alone).
    armed: bool,
}

/// The open window.
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent draw states of one window (what to lay out, what it waits for)"
)]
struct OpenWin {
    shown: ShownId,
    win: u32,
    metrics: Metrics,
    bands: Vec<Band>,
    /// A touch of this window came with an obscured flag (the overlay band stays, A5-1).
    obscured: bool,
    /// Whether the window is shown whole (2026-12-03 A3-13f, `crate::presentation`).
    presentation: Presentation,
    /// The capture signals it heard (2026-12-04 A5-6, spec/15 §9.1, `crate::capture`).
    captures: Captures,
    touch: ApprovalTouch,
    fonts: Fonts,
    asks: Vec<Ask>,
    next_req: u64,
    refusals: u8,
    /// The width budget's refusal was logged for this display (once, 2026-11-28 A3-8 review).
    refused_logged: bool,
    rev: u64,
    map: Option<HitMap>,
    /// The content (and so everything) must be laid out again.
    dirty: bool,
    /// Only the bar may have changed.
    bar_dirty: bool,
    /// Every width asked is still on its way: nothing to draw until one comes.
    waiting: bool,
    /// The drawing is of an old display: an empty one replaces it until the widths come.
    blank_due: bool,
    /// `AiPaint` was sent for the layout that follows.
    ai_painted: bool,
    reserved: (usize, usize),
    /// The last layout, for a bar-only redraw of the same view.
    laid: Option<(u64, layout::Window)>,
    sent: Option<Sent>,
    armed_since: Option<u64>,
}

impl OpenWin {
    fn new(
        shown: ShownId,
        win: u32,
        metrics: Metrics,
        bands: Vec<Band>,
        presentation: Presentation,
    ) -> Self {
        let mut touch = ApprovalTouch::new(shown);
        // Not yet resumed or focused: no input comes of it.
        let _ = touch.presentation(!presentation.covered());
        Self {
            shown,
            win,
            metrics,
            bands: with_overlay(bands, presentation.covered()),
            obscured: false,
            presentation,
            captures: Captures::NONE,
            touch,
            fonts: Fonts::new(),
            asks: Vec::new(),
            next_req: 0,
            refusals: 0,
            refused_logged: false,
            rev: 0,
            map: None,
            dirty: true,
            bar_dirty: false,
            waiting: false,
            blank_due: false,
            ai_painted: false,
            reserved: (0, 0),
            laid: None,
            sent: None,
            armed_since: None,
        }
    }

    /// A display change (`a_metrics`): measured again from nothing.
    fn redisplay(&mut self, metrics: Metrics) {
        self.metrics = metrics;
        self.fonts = Fonts::new();
        self.asks.clear();
        self.refusals = 0;
        self.refused_logged = false;
        self.reserved = (0, 0);
        self.laid = None;
        self.dirty = true;
        self.waiting = false;
        self.blank_due = true;
    }

    /// New bands (2026-11-28 A5-1, module doc): whether they differ, and then a display change —
    /// the layout is made again from an empty drawing (the caller sends the flow `Metrics`).
    fn rebanded(&mut self, bands: Vec<Band>) -> bool {
        if bands == self.bands {
            return false;
        }
        self.relaid(bands);
        true
    }

    /// `bands` and a display change whether or not they differ (2026-12-03 A3-13f review, spec/15
    /// §8.2, §18 93: each change of the window's shown-whole state is one; before, only one that
    /// changed the bands was, so after an obscured touch, whose band stays, an `off` and `on`
    /// kept the regions seen and the checkbox) — the layout is made again from an empty drawing
    /// (the caller sends the flow `Metrics`).
    fn relaid(&mut self, bands: Vec<Band>) {
        self.bands = bands;
        self.laid = None;
        self.dirty = true;
        self.blank_due = true;
    }

    /// The window's shown-whole state changed (2026-12-03 A3-13f, spec/15 §8.2): logged and laid
    /// out again whatever the bands (A3-13f review); whether it is covered now (the caller moves
    /// the input map in or out of its foreground and sends the flow `Metrics`).
    fn presented_changed(&mut self) -> bool {
        let covered = self.presentation.covered();
        logging::info(
            "approval",
            "approval.presented",
            &[("on", Field::Word(if covered { "no" } else { "yes" }))],
        );
        let bands = self
            .captures
            .bands(with_overlay(self.bands.clone(), self.overlay()));
        self.relaid(bands);
        covered
    }

    /// Whether the overlay band shows: an obscured touch came, or the window is not shown whole
    /// (2026-12-03 A3-13f; before, the obscured touch alone).
    const fn overlay(&self) -> bool {
        self.obscured || self.presentation.covered()
    }

    fn columns(&self) -> u16 {
        layout::mono_columns(self.metrics.width, self.metrics.density, self.metrics.mono)
    }

    /// Asks Java for what a layout lacked (each code point once while its answer is on the way).
    /// 2026-11-28 A3-8 review: the [`CHARS_MAX`] budget counts the code points known, those whose
    /// answers are on the way (every role, this pass's asks included) and the new ones; before, it
    /// counted the known ones alone, so several roles or two plans before the answers could learn
    /// past it. Its refusal is logged once per display, not at every redraw.
    fn ask(&mut self, missing: Missing, frames: &mut Vec<Vec<u8>>) {
        for (role, chars) in missing.chars {
            let asked: Vec<char> = self
                .asks
                .iter()
                .filter(|ask| ask.role == role)
                .flat_map(|ask| ask.chars.iter().copied())
                .collect();
            let role_asked = self.asks.iter().any(|ask| ask.role == role);
            let new: Vec<char> = chars
                .into_iter()
                .filter(|character| !asked.contains(character))
                .collect();
            if new.is_empty() && (role_asked || self.fonts.has_role(role)) {
                continue;
            }
            let in_flight = self
                .asks
                .iter()
                .map(|ask| ask.chars.len())
                .fold(0_usize, usize::saturating_add);
            if self.refusals >= REFUSALS_MAX
                || self
                    .fonts
                    .known()
                    .saturating_add(in_flight)
                    .saturating_add(new.len())
                    > CHARS_MAX
            {
                if !self.refused_logged {
                    self.refused_logged = true;
                    logging::warn("approval", "approval.chars_refused", &[]);
                }
                continue;
            }
            let mut pieces: Vec<Vec<char>> = new.chunks(ASK_MAX).map(<[char]>::to_vec).collect();
            if pieces.is_empty() {
                pieces.push(Vec::new());
            }
            for piece in pieces {
                self.next_req = self.next_req.saturating_add(1);
                frames.push(chars_frame(self.win, self.next_req, role, &piece));
                self.asks.push(Ask {
                    req: self.next_req,
                    role,
                    chars: piece,
                });
            }
        }
    }

    /// Java's answer to one width request: taken only as asked (the same count of advances).
    fn widths(&mut self, req: u64, height: i32, widths: &[i32]) {
        let Some(at) = self.asks.iter().position(|ask| ask.req == req) else {
            return;
        };
        let ask = self.asks.remove(at);
        if widths.len() != ask.chars.len() {
            self.refusals = self.refusals.saturating_add(1);
            logging::warn("approval", "approval.widths_refused", &[]);
            return;
        }
        self.fonts.insert(ask.role, height, &ask.chars, widths);
        self.dirty = true;
        self.waiting = false;
    }
}

/// What a draw asks of the input map.
enum Plan {
    Nothing,
    /// The AI body is about to paint (`AiPaint` before the panel's lines are read).
    AiPaint,
    /// A new map of the drawn revision.
    Map(HitMap),
}

/// What a window's destruction does.
enum Gone {
    Nothing,
    /// The asked window never got ready: the open fails.
    Answer(Cmd),
    /// The open window ends as the close box (its map makes the input).
    Close(Box<ApprovalTouch>),
}

/// The shell's approval window (module doc).
pub struct ApprovalHost {
    /// An open the wallet asked for that waits (module doc).
    pending: Option<ShownId>,
    /// Asked of Java (`a_open`) at this wallet time, waiting for `a_ready`.
    asked: Option<(ShownId, u64)>,
    open: Option<OpenWin>,
    /// The highest instance seen in a ready answer.
    last_win: u32,
    /// What held the open back at the end of the last entry ([`Self::release`]'s `blocked`):
    /// a ready that comes while it holds is not taken (2026-11-28 A3-8 review).
    held: bool,
}

impl fmt::Debug for ApprovalHost {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApprovalHost")
            .field("pending", &self.pending)
            .field("asked", &self.asked.map(|(shown, _)| shown))
            .field(
                "open",
                &self.open.as_ref().map(|open| (open.shown, open.win)),
            )
            .field("last_win", &self.last_win)
            .field("held", &self.held)
            .finish()
    }
}

impl Default for ApprovalHost {
    fn default() -> Self {
        Self::new()
    }
}

impl ApprovalHost {
    /// No window.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pending: None,
            asked: None,
            open: None,
            last_win: 0,
            held: false,
        }
    }

    /// The approval window waiting to be asked, asked, or open (tests and logs).
    #[must_use]
    pub fn state(&self) -> (Option<ShownId>, Option<ShownId>, Option<(ShownId, u32)>) {
        (
            self.pending,
            self.asked.map(|(shown, _)| shown),
            self.open.as_ref().map(|open| (open.shown, open.win)),
        )
    }

    /// The map the open window's touches are judged against (tests).
    #[must_use]
    pub fn map(&self) -> Option<&HitMap> {
        self.open.as_ref().and_then(|open| open.map.as_ref())
    }

    /// When the open window's drawn bar was first seen armed (tests).
    #[must_use]
    pub fn armed_since(&self) -> Option<u64> {
        self.open.as_ref().and_then(|open| open.armed_since)
    }

    /// Forgets the open window's measured widths, as if they were never answered (tests: a layout
    /// that needs widths again, 2026-11-28 A3-8 review).
    #[cfg(test)]
    pub(crate) fn forget_widths(&mut self) {
        if let Some(open) = self.open.as_mut() {
            open.fonts = Fonts::new();
        }
    }

    /// Whether a window may be asked, is asked or is open.
    #[must_use]
    pub const fn live(&self) -> bool {
        self.pending.is_some() || self.asked.is_some() || self.open.is_some()
    }

    /// Whether the open window has something to draw (and is not waiting for widths).
    #[must_use]
    pub fn needs_draw(&self) -> bool {
        self.open.as_ref().is_some_and(|open| {
            !open.waiting && (open.dirty || open.bar_dirty || open.sent.is_none())
        })
    }

    /// One `Effect::Approval` (module doc); the answers it gives (an open dropped before its
    /// window was ready is answered `Failed(E-APP-009)`, as Windows answers an open whose flow
    /// ended first: every open gets one answer, which lets the wallet stop waiting for it).
    pub fn apply(&mut self, effect: ApprovalEffect, frames: &mut Vec<Vec<u8>>) -> Vec<Cmd> {
        let mut answers = Vec::new();
        match effect {
            ApprovalEffect::Open { shown, .. } => {
                self.close_other(shown, frames, &mut answers);
                self.pending = Some(shown);
            }
            ApprovalEffect::Close { shown } => self.close(shown, frames, &mut answers),
            ApprovalEffect::Rebuilt { shown, changed } => {
                if changed {
                    self.dirty(shown, false);
                }
            }
            ApprovalEffect::RepaintBar { shown } => self.dirty(shown, true),
            ApprovalEffect::Redraw { shown }
            | ApprovalEffect::RepaintAi { shown, .. }
            | ApprovalEffect::AiToggled { shown } => self.dirty(shown, false),
        }
        answers
    }

    fn dirty(&mut self, shown: ShownId, bar_only: bool) {
        if let Some(open) = self.open.as_mut().filter(|open| open.shown == shown) {
            if bar_only {
                open.bar_dirty = true;
            } else {
                open.dirty = true;
            }
            open.waiting = false;
        }
    }

    /// Every window but `shown`'s goes (one live window).
    fn close_other(&mut self, shown: ShownId, frames: &mut Vec<Vec<u8>>, answers: &mut Vec<Cmd>) {
        for other in [
            self.pending,
            self.asked.map(|(asked, _)| asked),
            self.open.as_ref().map(|open| open.shown),
        ]
        .into_iter()
        .flatten()
        {
            if other != shown {
                self.close(other, frames, answers);
            }
        }
    }

    /// The window of `shown` goes, waiting, asked or open; an open not answered yet is answered
    /// `Failed` (stale for the flow, which ended).
    fn close(&mut self, shown: ShownId, frames: &mut Vec<Vec<u8>>, answers: &mut Vec<Cmd>) {
        if self.pending == Some(shown) {
            self.pending = None;
            answers.push(failed(shown));
        }
        if self.asked.is_some_and(|(asked, _)| asked == shown) {
            self.asked = None;
            frames.push(close_frame(shown.0));
            answers.push(failed(shown));
        }
        if self.open.take_if(|open| open.shown == shown).is_some() {
            frames.push(close_frame(shown.0));
        }
    }

    /// Closes every window whose flow is not the wallet's shown one (a flow that ended without
    /// its `Close` reaching here; module doc); the answers that gives.
    pub fn sync(&mut self, wallet: &Wallet, frames: &mut Vec<Vec<u8>>) -> Vec<Cmd> {
        let mut answers = Vec::new();
        let current = wallet
            .evm
            .approval
            .as_ref()
            .map(yw_engine::wallet::approval_flow::ApprovalFlow::shown);
        for shown in [
            self.pending,
            self.asked.map(|(asked, _)| asked),
            self.open.as_ref().map(|open| open.shown),
        ]
        .into_iter()
        .flatten()
        {
            if Some(shown) != current {
                self.close(shown, frames, &mut answers);
            }
        }
        answers
    }

    /// Asks Java for the waiting window when nothing holds it back (module doc): `blocked` is a
    /// secret or credential window open or asked, or the app in the background. It is kept for the
    /// next entry's ready (2026-11-28 A3-8 review, [`Self::ready`]).
    pub fn release(&mut self, blocked: bool, now_ms: u64, frames: &mut Vec<Vec<u8>>) {
        self.held = blocked;
        if blocked || self.asked.is_some() || self.open.is_some() {
            return;
        }
        if let Some(shown) = self.pending.take() {
            self.asked = Some((shown, now_ms));
            frames.push(open_frame(shown.0));
        }
    }

    /// The main tick: an asked window that did not get ready in [`OPEN_WAIT_MS`] fails.
    pub fn tick(&mut self, now_ms: u64, frames: &mut Vec<Vec<u8>>) -> Vec<Cmd> {
        let Some((shown, _)) = self
            .asked
            .filter(|(_, at)| now_ms.saturating_sub(*at) >= OPEN_WAIT_MS)
        else {
            return Vec::new();
        };
        self.asked = None;
        logging::warn("approval", "approval.open_timeout", &[]);
        frames.push(close_frame(shown.0));
        vec![failed(shown)]
    }

    /// The windows that may exist again, after the UI queue dropped its frames: `a_keep`, the
    /// asked window's `a_open`, and the open window's whole model at the next draw.
    /// 2026-11-28 A3-8 review: the open window's width requests are forgotten and it is laid out
    /// again, so every width still missing is asked again with new request numbers (an answer to
    /// an old one is dropped). Before, the `a_chars` the queue dropped stayed asked, were never
    /// sent again, and the window stayed empty until its 120 s rejected it.
    pub fn resync(&mut self, frames: &mut Vec<Vec<u8>>) {
        let mut kept = Vec::new();
        if let Some((shown, _)) = self.asked {
            kept.push((shown.0, 0));
        }
        if let Some(open) = self.open.as_ref() {
            kept.push((open.shown.0, open.win));
        }
        frames.push(keep_frame(&kept));
        if let Some((shown, _)) = self.asked {
            frames.push(open_frame(shown.0));
        }
        if let Some(open) = self.open.as_mut() {
            open.sent = None;
            open.asks.clear();
            open.dirty = true;
            open.waiting = false;
        }
    }

    /// Records when the open window's drawn bar was first seen armed (`armed_since`, module doc):
    /// `now_up` is an uptime read after the entry's frames were queued.
    /// 2026-11-28 A3-8 review: only while the last bar sent to Java was laid out armed (and the
    /// flow is armed still). Before, a non-blank drawing and the flow's own state sufficed, so an
    /// arm whose bar waited for new widths counted while Java still drew a grey button.
    pub fn observe(&mut self, wallet: &Wallet, now_up: u64) {
        let Some(open) = self.open.as_mut() else {
            return;
        };
        let drawn = open
            .sent
            .as_ref()
            .is_some_and(|sent| !sent.blank && sent.armed);
        let armed = drawn
            && wallet
                .evm
                .approval
                .as_ref()
                .filter(|flow| flow.shown() == open.shown)
                .is_some_and(|flow| flow.paint().bar(wallet.clock.now_ms()).armed);
        open.armed_since = if armed {
            Some(open.armed_since.unwrap_or(now_up))
        } else {
            None
        };
    }

    /// One step (module doc), handled at uptime `now_up`: the answers and approval inputs for the
    /// wallet, in order, each to be sent as its own entry with its drain. The only place of this
    /// crate that sends what the input map built (`Cmd::Approval`).
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per fact kind, the bands' display change with the touch and facts arms"
    )]
    pub fn fact(
        &mut self,
        wallet: &Wallet,
        step: Step,
        now_up: u64,
        frames: &mut Vec<Vec<u8>>,
    ) -> Vec<Cmd> {
        let mut cmds = Vec::new();
        let inputs = match step {
            Step::Draw => match self.plan(wallet, frames) {
                Plan::Nothing => Vec::new(),
                Plan::AiPaint => self
                    .open
                    .as_ref()
                    .map(|open| vec![open.touch.ai_paint()])
                    .unwrap_or_default(),
                Plan::Map(map) => self
                    .open
                    .as_mut()
                    .map(|open| {
                        let inputs = open.touch.set_map(map);
                        seen_log("approval.map", &open.touch, 0, -1);
                        inputs
                    })
                    .unwrap_or_default(),
            },
            Step::Fact(Fact::Ready {
                shown,
                win,
                metrics,
                facts,
            }) => match self.ready(wallet, shown, win, metrics, facts, frames) {
                Some(opened) => {
                    cmds.push(opened);
                    self.open
                        .as_mut()
                        .map(|open| {
                            let columns = open.columns();
                            open.touch.metrics(columns)
                        })
                        .unwrap_or_default()
                }
                None => Vec::new(),
            },
            Step::Fact(Fact::Gone { shown, win }) => match self.gone(shown, win, frames) {
                Gone::Nothing => Vec::new(),
                Gone::Answer(answer) => {
                    cmds.push(answer);
                    Vec::new()
                }
                Gone::Close(mut touch) => touch.close(),
            },
            Step::Fact(fact) => {
                let win = fact.win();
                let Some(open) = self.open.as_mut().filter(|open| open.win == win) else {
                    // A window this host does not hold (its close was lost, or it is late).
                    frames.push(close_win_frame(win));
                    return cmds;
                };
                match fact {
                    Fact::Metrics { metrics, .. } => {
                        open.redisplay(metrics);
                        let columns = open.columns();
                        open.touch.metrics(columns)
                    }
                    Fact::Widths {
                        req,
                        height,
                        widths,
                        ..
                    } => {
                        open.widths(req, height, &widths);
                        Vec::new()
                    }
                    Fact::Touch { touch, .. } => {
                        let mut inputs = open.touch.touch(&touch, open.armed_since, now_up);
                        let obscured = touch.flags
                            & (raw::FLAG_WINDOW_IS_OBSCURED
                                | raw::FLAG_WINDOW_IS_PARTIALLY_OBSCURED)
                            != 0;
                        if obscured && !open.obscured {
                            open.obscured = true;
                            logging::info("approval", "approval.obscured", &[]);
                            let bands = open.captures.bands(with_overlay(open.bands.clone(), true));
                            if open.rebanded(bands) {
                                let columns = open.columns();
                                inputs.extend(open.touch.metrics(columns));
                            }
                        }
                        inputs
                    }
                    Fact::Facts { facts, .. } => {
                        let bands = open.captures.bands(with_overlay(
                            device::bands_with(
                                facts,
                                Surface::Approval,
                                wallet.clock.now_unix_ms(),
                            ),
                            open.overlay(),
                        ));
                        if open.rebanded(bands) {
                            let columns = open.columns();
                            open.touch.metrics(columns)
                        } else {
                            Vec::new()
                        }
                    }
                    // 2026-12-03 A3-13f (spec/15 §8.2, §18 93): the trusted-presentation
                    // listener. Covered is out of the foreground (no arm, no approve, no region
                    // seen) with the overlay band; shown again, the band goes — both a display
                    // change — and `Activated` comes once it is in front, so the arm delay runs.
                    // 2026-12-03 A3-13f review: a display change even when the bands stay (an
                    // obscured touch's band): before, it was one only through `rebanded`. An `on`
                    // after an `off` only starts to settle (`crate::presentation`, `SETTLE_MS`):
                    // the window stays covered and the tick shows it once it stood.
                    Fact::Present { report, .. } => {
                        if report == Report::Fail {
                            logging::warn("approval", "approval.presentation=failed", &[]);
                        }
                        let was_settling = open.presentation.settling();
                        if open.presentation.report_settling(report, now_up) {
                            let covered = open.presented_changed();
                            let mut inputs = open.touch.presentation(!covered);
                            let columns = open.columns();
                            inputs.extend(open.touch.metrics(columns));
                            inputs
                        } else {
                            if open.presentation.settling() && !was_settling {
                                logging::info(
                                    "approval",
                                    "approval.presented",
                                    &[("on", Field::Word("settling"))],
                                );
                            }
                            Vec::new()
                        }
                    }
                    Fact::Key { key, .. } => open.touch.key(key, now_up),
                    Fact::Life { life, .. } => open.touch.life(life),
                    Fact::Tick { stamp, .. } => {
                        let mut inputs = Vec::new();
                        if open.presentation.settle(now_up) {
                            let covered = open.presented_changed();
                            inputs.extend(open.touch.presentation(!covered));
                            let columns = open.columns();
                            inputs.extend(open.touch.metrics(columns));
                        }
                        inputs.extend(open.touch.tick(stamp, now_up));
                        inputs
                    }
                    Fact::Scroll { rev, y, .. } => {
                        let inputs = open.touch.scrolled(rev, y);
                        seen_log("approval.scroll", &open.touch, inputs.len(), y);
                        inputs
                    }
                    Fact::Back { .. } => open.touch.back(),
                    // 2026-12-04 A5-6 (spec/15 §9.1): a capture signal's band, a warning only —
                    // and, as every band change, a display change (the arm delay, hold, check and
                    // regions seen start over).
                    Fact::Capture { signal, .. } => {
                        if open.captures.take(signal) {
                            logging::info("approval", "approval.capture_signal", &[]);
                            let bands = open.captures.bands(open.bands.clone());
                            if open.rebanded(bands) {
                                let columns = open.columns();
                                open.touch.metrics(columns)
                            } else {
                                Vec::new()
                            }
                        } else {
                            Vec::new()
                        }
                    }
                    Fact::Ready { .. } | Fact::Gone { .. } => Vec::new(),
                }
            }
        };
        cmds.extend(inputs.into_iter().map(Cmd::Approval));
        cmds
    }

    /// `a_ready`: the asked window's second phase (module doc), answered `Shown` with its width
    /// class; anything else closes that instance.
    /// 2026-11-28 A3-8 review (spec/15 §8.4, §18 76): a ready that comes while a secret or
    /// credential window opened after the `a_open`, or while the app went to the background, is
    /// not taken: that window closes (`a_close`) and the open waits again unanswered, to be asked
    /// anew when nothing holds it. Before, it was answered `Shown` and its 120 s ran under the
    /// other window.
    fn ready(
        &mut self,
        wallet: &Wallet,
        shown: u64,
        win: u32,
        metrics: Metrics,
        facts: Option<yw_engine::protection::DeviceFacts>,
        frames: &mut Vec<Vec<u8>>,
    ) -> Option<Cmd> {
        let fresh = win > self.last_win;
        self.last_win = self.last_win.max(win);
        let Some((asked, _)) = self
            .asked
            .filter(|(asked, _)| asked.0 == shown)
            .filter(|_| fresh)
        else {
            frames.push(close_win_frame(win));
            return None;
        };
        self.asked = None;
        if self.held {
            frames.push(close_frame(asked.0));
            self.pending = Some(asked);
            return None;
        }
        // 2026-12-03 A3-13f (spec/15 §8.2): from API 35 (or facts that did not parse) covered
        // until the listener's first `on` — the overlay band from the start.
        let presentation = Presentation::at_open(facts.as_ref());
        let bands = device::bands_with(facts, Surface::Approval, wallet.clock.now_unix_ms());
        // The wide layout of Windows (at least 640 DIP; spec/04 §3.3): what the hex rows follow
        // until the columns come, which they do right after this answer.
        let wide = i64::from(metrics.width).saturating_mul(1_000)
            / i64::from(metrics.density.max(1))
            >= 640;
        self.open = Some(OpenWin::new(asked, win, metrics, bands, presentation));
        Some(Cmd::ApprovalOpened {
            shown: asked,
            outcome: OpenOutcome::Shown {
                capture_excluded: false,
            },
            wide,
        })
    }

    fn gone(&mut self, shown: u64, win: u32, frames: &mut Vec<Vec<u8>>) -> Gone {
        if let Some((asked, _)) = self.asked.filter(|(asked, _)| asked.0 == shown) {
            self.asked = None;
            frames.push(close_frame(shown));
            return Gone::Answer(failed(asked));
        }
        match self
            .open
            .take_if(|open| open.shown.0 == shown && open.win == win)
        {
            Some(open) => Gone::Close(Box::new(open.touch)),
            None => Gone::Nothing,
        }
    }

    /// The draw (module doc): lays the open window out when something changed and hands Java the
    /// model or the bar that changed; a new map goes to the input map.
    #[expect(
        clippy::too_many_lines,
        reason = "the layout, the empty drawing while widths are missing, then the frames, in one pass"
    )]
    fn plan(&mut self, wallet: &Wallet, frames: &mut Vec<Vec<u8>>) -> Plan {
        let Some(open) = self.open.as_mut() else {
            return Plan::Nothing;
        };
        if open.waiting || !(open.dirty || open.bar_dirty || open.sent.is_none()) {
            return Plan::Nothing;
        }
        let Some(flow) = wallet
            .evm
            .approval
            .as_ref()
            .filter(|flow| flow.shown() == open.shown)
        else {
            return Plan::Nothing;
        };
        let paint = flow.paint();
        let now = wallet.clock.now_ms();
        let full = open.dirty || open.sent.is_none() || open.laid.is_none();
        if full && paint.ai.is_some() && !open.ai_painted {
            open.ai_painted = true;
            return Plan::AiPaint;
        }
        open.ai_painted = false;
        let ai = paint.ai.map(|ai| AiLines {
            lines: body_lines(&ai.panel, now, &ai.host, &ai.model),
            retry: ai.panel.retry_offered(),
        });
        let input = layout::Input {
            lang: paint.lang,
            view: paint.view,
            ack_checked: paint.ack_checked,
            ai: ai.as_ref(),
            bar: paint.bar(now),
            status: paint.status,
            waiting: wallet.evm.queue.len().saturating_sub(1),
            bands: &open.bands,
            width: open.metrics.width,
            height: open.metrics.height,
            density: open.metrics.density,
            reserved: open.reserved,
        };
        let bar_armed = input.bar.armed;
        let laid = match open.laid.take() {
            Some((view_rev, mut laid)) if !full && view_rev == paint.view_rev => {
                let (bar, missing) = layout::bar_only(&input, &open.fonts);
                laid.bar = bar;
                (laid, missing)
            }
            _ => layout::window(&input, &open.fonts),
        };
        let (laid, missing) = laid;
        if !missing.is_empty() {
            open.ask(missing, frames);
            open.waiting = true;
            let stale = open.blank_due
                || open
                    .sent
                    .as_ref()
                    .is_none_or(|sent| sent.view_rev != paint.view_rev);
            if !stale || open.sent.as_ref().is_some_and(|sent| sent.blank) {
                return Plan::Nothing;
            }
            open.blank_due = false;
            open.rev = open.rev.saturating_add(1);
            let width = open.metrics.width;
            let map = HitMap {
                rev: open.rev,
                view_rev: paint.view_rev,
                high: paint.view.high,
                viewport: Rect::new(0, 0, width, 0),
                content_height: 0,
                zones: Vec::new(),
                regions: Vec::new(),
            };
            let empty = Value::Array(Vec::new());
            frames.push(model_frame(&ModelParts {
                win: open.win,
                rev: open.rev,
                fonts: &open.fonts,
                top: &empty,
                viewport: map.viewport,
                content_height: 0,
                items: &empty,
                bar: &empty,
                reject: None,
            }));
            open.sent = Some(Sent {
                rev: open.rev,
                view_rev: paint.view_rev,
                blank: true,
                top: empty.clone(),
                items: empty.clone(),
                bar: empty,
                fonts_known: open.fonts.known(),
                armed: false,
            });
            open.map = Some(map.clone());
            return Plan::Map(map);
        }
        let (width, height) = (open.metrics.width, open.metrics.height);
        open.reserved = (
            open.reserved.0.max(laid.bar.reserved.0),
            open.reserved.1.max(laid.bar.reserved.1),
        );
        let mut map = HitMap {
            rev: open.rev,
            view_rev: paint.view_rev,
            high: paint.view.high,
            viewport: laid.viewport(width, height),
            content_height: laid.content.height,
            zones: laid.zones(height),
            regions: laid.content.regions.clone(),
        };
        let blank = open.sent.as_ref().is_none_or(|sent| sent.blank);
        // 2026-11-30 (A3-13, spec/15 §8.5, §17 'A3-12 부분'): a new view replacing one on the
        // screen starts at the top of its content, as its regions seen start over (판마다
        // 처음부터): an empty model goes first, which puts Java's scroll at the top, as it already
        // did whenever the new view needed widths. Before, a new view whose widths were all known
        // kept the scroll: a person at the end of the content saw `끝까지 내려 보세요` while the
        // regions not yet seen again were above (A3-12: four windows expired so).
        let restart = open
            .sent
            .as_ref()
            .is_some_and(|sent| !sent.blank && sent.view_rev != paint.view_rev);
        if restart {
            open.rev = open.rev.saturating_add(1);
            let empty = Value::Array(Vec::new());
            frames.push(model_frame(&ModelParts {
                win: open.win,
                rev: open.rev,
                fonts: &open.fonts,
                top: &empty,
                viewport: Rect::new(0, 0, width, 0),
                content_height: 0,
                items: &empty,
                bar: &empty,
                reject: None,
            }));
        }
        let new_map = blank || restart || open.map.as_ref() != Some(&map);
        if new_map {
            open.rev = open.rev.saturating_add(1);
            map.rev = open.rev;
        }
        let bar_top = height.saturating_sub(laid.bar.height);
        let top = items_value(&laid.top);
        let items = items_value(&laid.content.items);
        let bar = items_value(&shifted(&laid.bar.items, bar_top));
        let known = open.fonts.known();
        let whole = new_map
            || open.sent.as_ref().is_none_or(|sent| {
                sent.rev != open.rev
                    || sent.items != items
                    || sent.top != top
                    || sent.fonts_known != known
            });
        if whole {
            frames.push(model_frame(&ModelParts {
                win: open.win,
                rev: open.rev,
                fonts: &open.fonts,
                top: &top,
                viewport: map.viewport,
                content_height: map.content_height,
                items: &items,
                bar: &bar,
                reject: map
                    .zones
                    .iter()
                    .find(|zone| zone.hit == Hit::Reject && zone.frame == Frame::Window)
                    .map(|zone| zone.rect),
            }));
        } else if open.sent.as_ref().is_some_and(|sent| sent.bar != bar) {
            frames.push(bar_frame(open.win, open.rev, &bar));
        }
        open.sent = Some(Sent {
            rev: open.rev,
            view_rev: paint.view_rev,
            blank: false,
            top,
            items,
            bar,
            fonts_known: known,
            armed: bar_armed,
        });
        open.dirty = false;
        open.bar_dirty = false;
        open.blank_due = false;
        open.laid = Some((paint.view_rev, laid));
        if new_map {
            open.map = Some(map.clone());
            return Plan::Map(map);
        }
        Plan::Nothing
    }
}

/// The items moved down by `dy` (the bar's, into window coordinates).
fn shifted(items: &[Item], dy: i32) -> Vec<Item> {
    items
        .iter()
        .map(|item| match item {
            Item::Text {
                x,
                y,
                role,
                ink,
                text,
                marks,
            } => Item::Text {
                x: *x,
                y: y.saturating_add(dy),
                role: *role,
                ink: *ink,
                text: text.clone(),
                marks: marks.clone(),
            },
            Item::Shape {
                rect,
                fill,
                line,
                radius,
            } => Item::Shape {
                rect: Rect::new(
                    rect.left,
                    rect.top.saturating_add(dy),
                    rect.right,
                    rect.bottom.saturating_add(dy),
                ),
                fill: *fill,
                line: *line,
                radius: *radius,
            },
        })
        .collect()
}

/// The open of `shown` failed: no window (E-APP-009).
const fn failed(shown: ShownId) -> Cmd {
    Cmd::ApprovalOpened {
        shown,
        outcome: OpenOutcome::Failed(ErrorCode::App009),
        wide: false,
    }
}

/// The seen state of the window's map at debug level (2026-11-30 A3-13, spec/15 §8.5, §17
/// 'A3-12 부분'): its revisions, the lines and regions seen, the largest scroll and what the
/// last scroll report did (with its scroll `y`; -1 for a new map), so a region the user saw but
/// the map did not count can be found.
/// Counts and words only.
fn seen_log(event: &'static str, touch: &ApprovalTouch, signals: usize, y: i32) {
    let num = |value: usize| logging::Field::Num(u64::try_from(value).unwrap_or(u64::MAX));
    let note = ("note", logging::Field::Word(touch.scroll_note().word()));
    let Some(counts) = touch.seen_counts() else {
        logging::log(logging::LogLevel::Debug, "approval", event, &[note]);
        return;
    };
    logging::log(
        logging::LogLevel::Debug,
        "approval",
        event,
        &[
            ("rev", logging::Field::Num(counts.rev)),
            ("view_rev", logging::Field::Num(counts.view_rev)),
            ("lines", num(counts.lines)),
            ("lines_seen", num(counts.lines_seen)),
            ("regions", num(counts.regions)),
            ("regions_sent", num(counts.regions_sent)),
            (
                "max_scroll",
                logging::Field::Int(i64::from(counts.max_scroll)),
            ),
            note,
            ("signals", num(signals)),
            ("y", logging::Field::Int(i64::from(y))),
        ],
    );
}

#[cfg(test)]
mod tests;
