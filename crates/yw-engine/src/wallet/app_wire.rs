//! The wallet's half of the Android wire (spec/15 §3.2, §18 8; 2026-11-25 A2-6): the model a
//! shell draws ([`Wallet::draw`]) and the inputs resolved against it ([`Wallet::on_input`]). The
//! rules are `crate::wire`'s module doc. Windows draws through [`Wallet::screen`] and its control
//! ids, never through these.
//!
//! 2026-11-27 (spec/15 §9.2, §17 A3-3): a tapped credential edit ([`Input::Cred`]) is resolved
//! like a press and handed back to the shell ([`InputOutcome::Cred`]), and a press reads the
//! credential edits its handler uses from the shell's buffers ([`Wallet::on_input_with`],
//! `form::creds_for`); before, every press carried an empty input and a credential edit took no
//! input at all.

use yw_core::secret::Zeroizing;

use crate::cmd::{Cmd, Press};
use crate::effect::Effect;
use crate::form::{CredSource, CredUnits, NoCreds, PressInput, creds_for};
use crate::screen::facts::ScreenFacts;
use crate::screen::model::{Act, CtlKind};
use crate::wallet::{AppMode, Screen, Wallet};
use crate::wire::{self, Drawn, EditSync, Input, InputOutcome, SlotInfo};

impl Wallet {
    /// Builds the current screen ([`Wallet::screen`], which also keeps the plan of the plain
    /// edits that `Cmd::Rendered` takes), records it as the next revision and returns it on the
    /// wire (`crate::wire::model`). The shell sends it to be drawn and answers with
    /// `Input::Rendered` of that revision; inputs of any other revision are dropped from now on.
    pub fn draw(&mut self, facts: &dyn ScreenFacts) -> Vec<u8> {
        let items = self.screen(facts);
        self.wire.rev = self.wire.rev.saturating_add(1);
        let drawn = Drawn::new(self.wire.rev, items);
        // 2026-12-16 (§7.1): previously the CONFIG label alone put the button on every
        // screen. Keep visibility with this revision, outside the browser process.
        let browser = facts.flags().in_app_browser
            && matches!(self.mode, AppMode::Unlocked { .. })
            && matches!(self.screen, Screen::Main | Screen::Sites);
        let bytes =
            wire::model::encode_screen(drawn.rev(), drawn.items(), self.settings.language, browser);
        if let Some(before) = self.wire.drawn.replace(drawn) {
            self.wire.records.push_back(before);
        }
        self.prune_records();
        self.wire.seen.clear();
        self.wire.sync = None;
        bytes
    }

    /// What the drawn model's plain edits must show, once after the shell answered its render
    /// (`crate::wire` module doc, 2026-11-25 A2-6 review): every drawn plain edit whose text in the
    /// form state differs from its model text (2026-11-29 A3-11: and the one at the slot number the
    /// answer named the focus at, always), and the slot the field that had the focus is drawn
    /// at now. `None` when no render was answered since, or a newer model is drawn or queued.
    pub fn take_edit_sync(&mut self) -> Option<EditSync> {
        let (rev, focus, kept) = self.wire.sync.take()?;
        let drawn = self.current_slot(rev)?;
        let mut fields = Vec::new();
        let mut focus_slot = None;
        let mut slot = 0_u32;
        wire::for_each_ctl(drawn.items(), &mut |_, ctl| {
            let at = slot;
            slot = slot.saturating_add(1);
            let (Act::Field(field), CtlKind::Edit { .. }) = (ctl.act, ctl.kind) else {
                return;
            };
            if !wire::field_on_wire(field) {
                return;
            }
            let shown = self.form.text(field).unwrap_or("");
            // 2026-11-29 A3-11: also at the slot number where the shell kept the focus (and maybe
            // its own text), even when equal (module doc).
            if shown != ctl.text || kept == Some(at) {
                fields.push((at, Zeroizing::new(shown.to_owned())));
            }
            if focus == Some(field)
                && focus_slot.is_none()
                && drawn.slot(at).is_some_and(wire::takes_edit)
            {
                focus_slot = Some(at);
            }
        });
        Some(EditSync {
            rev,
            fields,
            focus: focus_slot,
        })
    }

    /// How many edits of `slot` of the drawn model the engine took since the shell answered its
    /// render (`crate::wire` module doc): a field write carries it, and the shell applies the
    /// write only when it sent no more edits of that slot since.
    #[must_use]
    pub fn edits_seen(&self, slot: u32) -> u64 {
        self.wire.seen.get(&slot).copied().unwrap_or(0)
    }

    /// The model [`Self::draw`] handed out last (`None`: none yet). The shell finds the slots of
    /// a field write or a reveal in it.
    #[must_use]
    pub const fn drawn(&self) -> Option<&Drawn> {
        self.wire.drawn.as_ref()
    }

    /// One input from the shell, resolved against the model drawn last (`crate::wire` module
    /// doc): a press or an edit reaches the logic as the `Cmd` of the control drawn at its slot,
    /// a render's answer as `Cmd::Rendered` with the focused field (and the edit texts to hand
    /// back, [`Self::take_edit_sync`]), a timer as `Cmd::Timer`, the lifetime events as
    /// `Cmd::MainHidden`. `facts` are the shell's, for the rebuild that checks a pressed control's
    /// item. A shell that keeps no credential text: [`Self::on_input_with`] with every drawn
    /// credential edit empty.
    pub fn on_input(&mut self, input: Input, facts: &dyn ScreenFacts) -> InputOutcome {
        self.on_input_with(input, facts, &NoCreds)
    }

    /// [`Self::on_input`] for a shell that keeps the credential edits' text (2026-11-27 A3-3,
    /// `crate::wire` module doc): a press carries, from `creds`, the fields its handler reads
    /// (`form::creds_for`) that the model drew, and a tap on a credential edit comes back as
    /// [`InputOutcome::Cred`].
    #[expect(
        clippy::too_many_lines,
        reason = "one match over the wire's input kinds (2026-12-11 A7-4b added S22's hold)"
    )]
    pub fn on_input_with(
        &mut self,
        input: Input,
        facts: &dyn ScreenFacts,
        creds: &dyn CredSource,
    ) -> InputOutcome {
        match input {
            Input::Press { rev, slot } => self.wire_press(rev, slot, facts, creds),
            Input::Cred { rev, slot } => {
                let Some(drawn) = self.current_slot(rev) else {
                    return InputOutcome::Stale;
                };
                match drawn.slot(slot).filter(|info| wire::takes_cred(info)) {
                    Some(&SlotInfo {
                        act: Act::Cred(field),
                        ..
                    }) => {
                        let drawn_limit = drawn
                            .limit(slot)
                            .and_then(|limit| usize::try_from(limit).ok())
                            .unwrap_or(usize::MAX);
                        InputOutcome::Cred {
                            field,
                            limit: drawn_limit.min(field.cap()),
                        }
                    }
                    _ => InputOutcome::Refused,
                }
            }
            Input::Edit { rev, slot, text } => {
                // 2026-11-29 A3-11 (module doc): the model the text was typed in, while the shell
                // may still show it; a queued redraw does not drop it. Before, `current_slot`.
                let Some(field) = self.typed_in(rev).map(|drawn| {
                    drawn
                        .slot(slot)
                        .filter(|info| wire::takes_edit(info))
                        .and_then(|info| match info.act {
                            Act::Field(field) => Some(field),
                            Act::Press(_) | Act::Cred(_) => None,
                        })
                }) else {
                    return InputOutcome::Stale;
                };
                let Some(field) = field else {
                    return InputOutcome::Refused;
                };
                let latest = self
                    .wire
                    .drawn
                    .as_ref()
                    .is_some_and(|drawn| drawn.rev() == rev);
                // 2026-11-29 A3-11 review (module doc): a text of an older model only for a field
                // the drawn model still draws as an edit that takes text; a screen change in
                // between (a form reset, another screen) drops it.
                if !latest
                    && !self.wire.drawn.as_ref().is_some_and(|drawn| {
                        drawn
                            .slots_of(Act::Field(field))
                            .any(|at| drawn.slot(at).is_some_and(wire::takes_edit))
                    })
                {
                    return InputOutcome::Stale;
                }
                // A field write names the edits of the drawn model's slot only.
                if latest {
                    let seen = self.wire.seen.entry(slot).or_insert(0);
                    *seen = seen.saturating_add(1);
                }
                self.on_cmd(Cmd::Edit { field, text });
                InputOutcome::Done
            }
            Input::Rendered { rev, focus } => {
                let kept = focus.map(|(_, slot)| slot);
                // The focused edit, in the model the shell showed before it drew this one
                // (2026-11-29 A3-11: also in the one before that).
                let focus = focus
                    .and_then(|(of, slot)| self.record(of)?.slot(slot))
                    .and_then(|info| match info.act {
                        Act::Field(field) => Some(field),
                        Act::Press(_) | Act::Cred(_) => None,
                    });
                // An answer of a model older than one answered already says nothing new.
                let fresh = rev >= self.wire.shown;
                if fresh && self.record(rev).is_some() {
                    self.wire.shown = rev;
                    self.prune_records();
                }
                // The answer of the model just drawn: a newer one queued makes it no answer
                // (2026-11-29 A3-11: but its focus is kept for the next answer, module doc).
                if self
                    .wire
                    .drawn
                    .as_ref()
                    .is_none_or(|drawn| drawn.rev() != rev)
                {
                    if fresh && focus.is_some() {
                        self.wire.focus_carry = focus;
                    }
                    return InputOutcome::Stale;
                }
                let focus = focus.or(self.wire.focus_carry.take());
                self.wire.focus_carry = None;
                // The shell drew this model with its model texts and counts its edits from here
                // (`crate::wire` module doc): so does the engine, and it hands the texts back.
                self.wire.seen.clear();
                self.wire.sync = Some((rev, focus, kept));
                self.on_cmd(Cmd::Rendered { focus });
                InputOutcome::Done
            }
            Input::Life(life) => {
                self.on_cmd(Cmd::MainHidden(life != wire::Life::Front));
                InputOutcome::Life(life)
            }
            // 2026-12-11 A7-4b (spec/04 §2.20, spec/15 §18 124): S22's hold area. A start only on
            // the model drawn last, while S22 draws the area enabled (the phrase typed, no reset
            // running), at the wallet's own clock (`Cmd::HoldBegin` on Windows carries the
            // shell's reading at the message); an end always (ending a hold is never unsafe).
            Input::Hold { down: false, .. } => {
                self.on_cmd(Cmd::HoldEnd);
                InputOutcome::Done
            }
            Input::Hold { rev, down: true } => {
                if self.current_slot(rev).is_none() {
                    return InputOutcome::Stale;
                }
                if self.screen != crate::wallet::Screen::Reset
                    || !self.reset.phrase_ok
                    || self.reset.running
                {
                    return InputOutcome::Refused;
                }
                let now_ms = self.clock.now_ms();
                self.on_cmd(Cmd::HoldBegin { now_ms });
                InputOutcome::Done
            }
            Input::Timer(timer) => {
                self.on_cmd(Cmd::Timer(timer));
                InputOutcome::Done
            }
            // The shell's: a copy answer (it keeps the mark), and the main timer, whose parts it sends
            // one by one, each an entry with its drain, as the Windows timer does
            // (`crate::wire::TICK_PARTS`).
            Input::Copied { .. } | Input::Tick => InputOutcome::NotMine,
        }
    }

    /// The model drawn last when it is revision `rev` and no newer one is queued (an
    /// `Effect::Render` the shell has not taken yet); `None` otherwise.
    fn current_slot(&self, rev: u64) -> Option<&Drawn> {
        let queued = self
            .outbox
            .iter()
            .any(|effect| matches!(effect, Effect::Render));
        self.wire
            .drawn
            .as_ref()
            .filter(|drawn| drawn.rev() == rev && !queued)
    }

    /// The record of model `rev`: the one drawn last or one kept before it (2026-11-29 A3-11;
    /// since the A3-11 review any of [`crate::wire::WireState`]'s `records`, before the two before
    /// it), never one drawn before the lock's cut.
    fn record(&self, rev: u64) -> Option<&Drawn> {
        if rev < self.wire.cut {
            return None;
        }
        self.wire
            .drawn
            .iter()
            .chain(self.wire.records.iter().rev())
            .find(|drawn| drawn.rev() == rev)
    }

    /// The model a plain edit's text was typed in (2026-11-29 A3-11, module doc): its record,
    /// unless the shell answered the render of a newer model since (then it no longer shows it)
    /// or a lock wiped the form state after it was drawn (2026-11-29 A3-11 review).
    fn typed_in(&self, rev: u64) -> Option<&Drawn> {
        if rev < self.wire.shown {
            return None;
        }
        self.record(rev)
    }

    /// Drops the records the shell can no longer show or type in (2026-11-29 A3-11 review,
    /// `crate::wire` module doc): those older than the newest answered render or the lock's cut,
    /// and the oldest beyond [`crate::wire::RECORDS`].
    fn prune_records(&mut self) {
        let floor = self.wire.shown.max(self.wire.cut);
        self.wire.records.retain(|drawn| drawn.rev() >= floor);
        while self.wire.records.len() > crate::wire::RECORDS {
            let _ = self.wire.records.pop_front();
        }
    }

    /// The lock wiped the form state (2026-11-29 A3-11 review, `crate::wire` module doc;
    /// `Wallet::lock_after_wait`): no text typed in a model drawn so far is taken any more, and
    /// the focus a stale answer named is forgotten. Presses keep their own rule (the model drawn
    /// last, no redraw queued).
    pub(crate) fn wire_cut(&mut self) {
        self.wire.cut = self.wire.rev.saturating_add(1);
        self.wire.focus_carry = None;
        self.prune_records();
    }

    /// `Input::Press`: the drawn control's press, if it takes one and its item is built the same
    /// now; a check box's press carries the state the click leaves it in (the drawn state turned
    /// over), and (2026-11-27 A3-3) the text of the credential edits its handler reads, from
    /// `creds` for each one the model drew, `Absent` for one it did not.
    fn wire_press(
        &mut self,
        rev: u64,
        slot: u32,
        facts: &dyn ScreenFacts,
        creds: &dyn CredSource,
    ) -> InputOutcome {
        let Some(drawn) = self.current_slot(rev) else {
            return InputOutcome::Stale;
        };
        let Some(info) = drawn
            .slot(slot)
            .filter(|info| wire::takes_press(info))
            .cloned()
        else {
            return InputOutcome::Refused;
        };
        let Act::Press(press) = info.act else {
            return InputOutcome::Refused;
        };
        // Built from the state now, never recorded (`Wallet::screen` would replace the plan the
        // shell's next `Rendered` answers), in the shell's words as it was drawn (2026-11-28 A3-5b
        // review: before, without the Android words, so a swapped item never matched).
        let mut now = crate::screen::build::Screen::new(self, facts).worded_model();
        // (2026-12-16: the button row alone stays identical when the pending txid changes.)
        let cancel = press == Press::Btc(crate::cmd::BtcPress::CancelExternal);
        let changed = cancel && {
            let line = crate::form::FormPlan::outside_line;
            line(drawn.items(), info.item).is_none_or(|id| line(&now, info.item) != Some(id))
        };
        if changed || !wire::item_unchanged(drawn, &info, &mut now) {
            if cancel {
                self.notice(
                    super::app_btc::text::CANCEL_TARGET_CHANGED
                        .get(self.settings.language)
                        .to_owned(),
                    crate::screen::Tone::Warn,
                );
            }
            self.refresh();
            return InputOutcome::Changed;
        }
        let press: Press = match info.kind {
            CtlKind::Check => press.with_check(Some(!info.checked.unwrap_or(false))),
            CtlKind::Button(_) | CtlKind::Radio { .. } | CtlKind::Edit { .. } => press,
        };
        let input = PressInput::new(
            creds_for(press)
                .iter()
                .map(|&field| {
                    let units = if drawn.slots_of(Act::Cred(field)).next().is_some() {
                        CredUnits::Units(creds.units(field))
                    } else {
                        CredUnits::Absent
                    };
                    (field, units)
                })
                .collect(),
        );
        // 2026-12-15: Android restores every checkbox until the next model,
        // not just the two book checks. Effects drain only after dispatch.
        if matches!(info.kind, CtlKind::Check) {
            self.refresh();
        }
        self.on_cmd(Cmd::Press { press, input });
        InputOutcome::Done
    }
}
