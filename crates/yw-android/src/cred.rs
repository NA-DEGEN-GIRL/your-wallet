//! The Android shell's credential windows (spec/15 §9.2, §3.2; 2026-11-27 A3-3): the seven RPC
//! and API credential edits of the main screens (`yw_engine::form::CredField`: the `QuickNode`
//! name and token, the Alchemy key, a network's replacement RPC address, S08's `QuickNode`
//! address, the custom chain's RPC address, the AI explanation's key) are typed only on the app
//! keyboard, never through the system keyboard, and their text never leaves Rust but into the
//! press that reads it.
//!
//! - **Buffers.** The text of each field is a wiped buffer here ([`CredHost`]; the engine's
//!   `secure_field::SecretField`, printable ASCII, fixed storage of the drawn edit's limit). The
//!   main screen's model has none of it: the shell sends the drawn credential edits only their
//!   unit counts (`{"t":"cred_dots","rev":R,"slot":S,"n":N}`, a frame of that model), and Java
//!   draws that many dots. A press takes the text of the fields the engine's rule names for it
//!   (`yw_engine::form::creds_for`), as a wiped copy, through [`CredSource`] — never another
//!   field's, never for another press.
//! - **Window.** A tap on a drawn credential edit (the engine resolves it like a press:
//!   `wire::Input::Cred`, the model drawn last, an enabled writable credential edit) opens a
//!   secure window for that field with the secret windows' two-phase open (spec/15 §9.1 N23,
//!   `crate::secret_host`): `s_open` with a serial of this host's own range ([`SERIAL_BASE`] and
//!   up, which no secret session of the wallet reaches), Java's `SecretActivity` sets
//!   `FLAG_SECURE`, reads it back and answers `s_ready`; only a secure ready of the asked serial
//!   with a new window id opens it, any other ready closes that window, and no ready within
//!   [`OPEN_WAIT_MS`] closes the ask. The window model is the secret windows' `s_model`: the
//!   field's name as the title, one masked field drawn only through its `secretFill` handle (dots;
//!   the plain text only while its `보기` is held and the window has the focus), its `count/limit`,
//!   `모두 지우기` and `확인`, the secret surface's bands and the keyboard `url` (the text layers
//!   and a URL/symbol layer: every printable ASCII unit). A key goes into the buffer in place
//!   (Backspace removes the last unit, Enter or `확인` or Back closes the window); a key that names
//!   another window or field is dropped. There is no paste (spec/15 §9.2, D10).
//! - **Clearing.** A buffer is wiped by `Effect::ClearCred` (the handler's own clear, as Windows
//!   empties the edit), by the lock, by the app going to the background, and by every model that
//!   no longer draws its field (a screen change: the Windows edit is gone with its screen); its
//!   window closes with it. 2026-11-27 (A3-3 review): every buffer is also wiped, and the window
//!   closed, by a model whose control list differs from the last one's (the same controls in the
//!   same order, compared as Windows compares them: [`same_controls`]), because Windows then
//!   re-creates every masked edit empty (yw-app `ui::main_window` `keeps_edit` never keeps one);
//!   before, a buffer stayed while its field was drawn, so a network's replacement address typed
//!   for one row was read by another row's `저장` or `테스트` after `교체` moved the field. A tap
//!   of another model's revision opens nothing (the engine's `Stale`) and wipes nothing: a press
//!   reads only the fields the model drawn now draws, and a model that moved or dropped a field
//!   already wiped it. While a secret window of the wallet is asked or open no credential window
//!   opens, and a secret window's open closes the credential window first (spec/15 D27's rule for
//!   the approval window: nothing opens over a typing finger).
//!
//! - **The pairing link** (2026-12-11 A7-3, spec/15 §12.2): the `WalletConnect` panel's
//!   `직접 입력` opens the same window for the pairing link ([`CredHost::ask_pairing`], the URL
//!   keyboard, at most 2 048 units). Its text is no credential edit's: `확인` (or Enter) hands it to
//!   the shell ([`CredHost::take_typed`]), which passes it to the wallet as a prefill, and any
//!   other close wipes it; it is kept only while the panel draws `직접 입력`.
//!
//! No frame, log line or `Debug` here carries a field's text (the `Debug` of [`CredHost`] counts
//! units). Platform-neutral (no `unsafe`): the gate's Windows build tests it.
#![forbid(unsafe_code)]

use core::fmt;

use yw_core::lang::Lang;
use yw_core::secret::Zeroizing;
use yw_engine::cmd::{Press, WcPress};
use yw_engine::form::{CredField, CredSource};
use yw_engine::logging;
use yw_engine::protection::{Band, DeviceFacts, with_cover};
use yw_engine::screen::model::{Act, CtlKind};
use yw_engine::secret::input::SecretButton;
use yw_engine::secret::text;
use yw_engine::secure_field::{Charset, SecretField};
use yw_engine::walletconnect::pairing::{LINK_UNITS_MAX, text as pairing_text};
use yw_engine::wire::Drawn;
use yw_json::{Number, Object, Value};

use crate::capture::Captures;
use crate::presentation::{Presentation, Report};
use crate::secret_host::{FillItem, handle, parse_handle};
use crate::secret_keys::{Control, Edge, KeyEvent, KeyTarget};
use crate::secret_wire::{self, SecretInput};

/// The first serial of a credential window (2026-11-27 A3-3): far above any secret session the
/// wallet counts (from 1, one per window), so Java's window bookkeeping, which is by serial,
/// never mixes the two.
pub const SERIAL_BASE: u64 = 1 << 40;

/// How long an open waits for Java's ready answer (as a secret window's).
pub const OPEN_WAIT_MS: u64 = crate::secret_host::OPEN_WAIT_MS;

/// The unit a masked field is drawn with (the secret windows' dot, `SecretField::render_utf16`).
const DOT: u16 = 0x25CF;

/// Backspace, Enter.
const BACKSPACE: u16 = 0x08;
const ENTER: u16 = 0x0D;

/// What a credential window types into (2026-12-11 A7-3): one of the credential edits, or the
/// `WalletConnect` pairing link (module doc).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Key {
    Field(CredField),
    Pairing,
}

impl Key {
    /// The most units the window takes.
    const fn cap(self) -> usize {
        match self {
            Self::Field(field) => field.cap(),
            Self::Pairing => LINK_UNITS_MAX,
        }
    }

    /// The window's title.
    fn label(self, lang: Lang) -> &'static str {
        match self {
            Self::Field(field) => field.label(lang),
            Self::Pairing => pairing_text::TYPE_TITLE.get(lang),
        }
    }
}

/// The window asked of Java, waiting for its ready answer.
#[derive(Clone, Copy, Debug)]
struct Asked {
    serial: u64,
    field: Key,
    lang: Lang,
    at_ms: u64,
}

/// The open window.
struct OpenWin {
    serial: u64,
    field: Key,
    win: u32,
    lang: Lang,
    bands: Vec<Band>,
    /// A touch of the window was obscured (the overlay band stays; 2026-11-28 A5-1).
    obscured: bool,
    /// Whether the window is shown whole (2026-12-03 A3-13f, `crate::presentation`).
    presentation: Presentation,
    /// The field's `보기` is held.
    revealing: bool,
    /// The window has the focus (a reveal ends when it loses it).
    focused: bool,
    /// The capture signals it heard (2026-12-04 A5-6, spec/15 §9.1, `crate::capture`).
    captures: Captures,
}

impl OpenWin {
    /// `base` with the overlay, cover and (2026-12-04 A5-6) capture bands of this window.
    fn rebands(&self, base: Vec<Band>) -> Vec<Band> {
        self.captures
            .bands(with_cover(base, self.obscured, self.presentation.covered()))
    }
}

/// One field's text.
struct Buffer {
    field: Key,
    text: SecretField,
}

/// The credential windows and buffers (module doc).
pub struct CredHost {
    buffers: Vec<Buffer>,
    asked: Option<Asked>,
    open: Option<OpenWin>,
    last_serial: u64,
    last_win: u32,
    /// The control list of the last model drawn ([`same_controls`]; `None` before the first).
    controls: Option<Vec<(Act, CtlKind)>>,
    /// The pairing link `확인` handed over, until the shell takes it (2026-12-11 A7-3).
    typed: Option<Zeroizing<Vec<u16>>>,
}

/// Fields and unit counts, the windows' serials: never a text.
impl fmt::Debug for CredHost {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CredHost")
            .field(
                "buffers",
                &self
                    .buffers
                    .iter()
                    .map(|buffer| (buffer.field, buffer.text.len()))
                    .collect::<Vec<_>>(),
            )
            .field("asked", &self.asked.map(|asked| asked.serial))
            .field(
                "open",
                &self.open.as_ref().map(|open| (open.serial, open.win)),
            )
            .field("last_serial", &self.last_serial)
            .field("last_win", &self.last_win)
            .field("controls", &self.controls.as_ref().map(Vec::len))
            .field("typed", &self.typed.as_ref().map(|units| units.len()))
            .finish()
    }
}

impl Default for CredHost {
    fn default() -> Self {
        Self::new()
    }
}

/// The text of a field for a press: a wiped copy, empty when the field holds nothing.
impl CredSource for CredHost {
    fn units(&self, field: CredField) -> Zeroizing<Vec<u16>> {
        self.buffer(Key::Field(field)).map_or_else(
            || Zeroizing::new(Vec::new()),
            |text| text.render_utf16(false),
        )
    }
}

impl CredHost {
    /// No buffer, no window.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buffers: Vec::new(),
            asked: None,
            open: None,
            last_serial: SERIAL_BASE,
            last_win: 0,
            controls: None,
            typed: None,
        }
    }

    /// Whether `serial` is a credential window's (module doc).
    #[must_use]
    pub const fn owns_serial(serial: u64) -> bool {
        serial >= SERIAL_BASE
    }

    /// The open window's id, if one is open.
    #[must_use]
    pub fn open_win(&self) -> Option<u32> {
        self.open.as_ref().map(|open| open.win)
    }

    /// The field whose window is asked or open (tests).
    #[must_use]
    pub fn window_field(&self) -> Option<CredField> {
        match self.window_key()? {
            Key::Field(field) => Some(field),
            Key::Pairing => None,
        }
    }

    /// Whether the pairing link's window is asked or open (2026-12-11 A7-3; tests).
    #[must_use]
    pub fn pairing_window(&self) -> bool {
        self.window_key() == Some(Key::Pairing)
    }

    fn window_key(&self) -> Option<Key> {
        self.open
            .as_ref()
            .map(|open| open.field)
            .or_else(|| self.asked.map(|asked| asked.field))
    }

    /// How many units `field` holds (0: none).
    #[must_use]
    pub fn len(&self, field: CredField) -> usize {
        self.buffer(Key::Field(field)).map_or(0, SecretField::len)
    }

    /// The pairing link `확인` handed over (2026-12-11 A7-3, module doc), taken once.
    pub fn take_typed(&mut self) -> Option<Zeroizing<Vec<u16>>> {
        self.typed.take()
    }

    fn buffer(&self, field: Key) -> Option<&SecretField> {
        self.buffers
            .iter()
            .find(|buffer| buffer.field == field)
            .map(|buffer| &buffer.text)
    }

    fn buffer_mut(&mut self, field: Key) -> Option<&mut SecretField> {
        self.buffers
            .iter_mut()
            .find(|buffer| buffer.field == field)
            .map(|buffer| &mut buffer.text)
    }

    /// Asks Java for the window of `field` (the first phase): closes any window this host has
    /// first, makes the field's buffer at `limit` units when it has none, and sends `s_open`.
    pub fn ask(
        &mut self,
        field: CredField,
        limit: usize,
        lang: Lang,
        now_ms: u64,
        frames: &mut Vec<Vec<u8>>,
    ) {
        self.ask_key(Key::Field(field), limit, lang, now_ms, frames);
    }

    /// Asks Java for the pairing link's window (2026-12-11 A7-3, module doc), as [`Self::ask`].
    pub fn ask_pairing(&mut self, lang: Lang, now_ms: u64, frames: &mut Vec<Vec<u8>>) {
        self.ask_key(Key::Pairing, LINK_UNITS_MAX, lang, now_ms, frames);
    }

    fn ask_key(
        &mut self,
        field: Key,
        limit: usize,
        lang: Lang,
        now_ms: u64,
        frames: &mut Vec<Vec<u8>>,
    ) {
        self.close(frames);
        if self.buffer(field).is_none() {
            let Ok(text) = SecretField::new(Charset::Printable, limit.clamp(1, field.cap())) else {
                return;
            };
            self.buffers.push(Buffer { field, text });
        }
        self.last_serial = self.last_serial.saturating_add(1);
        let serial = self.last_serial;
        self.asked = Some(Asked {
            serial,
            field,
            lang,
            at_ms: now_ms,
        });
        frames.push(secret_wire::open_frame(serial));
    }

    /// Closes the asked or open window (its text stays in the buffer; 2026-12-11 A7-3: but the
    /// pairing link's, which is wiped unless `확인` handed it over first).
    pub fn close(&mut self, frames: &mut Vec<Vec<u8>>) {
        if let Some(asked) = self.asked.take() {
            frames.push(secret_wire::close_frame(asked.serial));
        }
        if let Some(open) = self.open.take() {
            frames.push(secret_wire::close_frame(open.serial));
        }
        self.buffers.retain_mut(|buffer| {
            let keep = buffer.field != Key::Pairing;
            if !keep {
                buffer.text.clear();
            }
            keep
        });
    }

    /// Wipes every buffer and closes the window (the lock, the background).
    pub fn clear_all(&mut self, frames: &mut Vec<Vec<u8>>) {
        self.close(frames);
        for buffer in &mut self.buffers {
            buffer.text.clear();
        }
        self.buffers.clear();
        self.typed = None;
    }

    /// `Effect::ClearCred`: wipes `field`'s buffer; its open window shows the empty field, and
    /// the drawn edits of `drawn` show no dot.
    pub fn clear(&mut self, field: CredField, drawn: Option<&Drawn>, frames: &mut Vec<Vec<u8>>) {
        if let Some(text) = self.buffer_mut(Key::Field(field)) {
            text.clear();
        }
        if self
            .open
            .as_ref()
            .is_some_and(|open| open.field == Key::Field(field))
        {
            self.push_model(frames);
        }
        if let Some(drawn) = drawn {
            self.dots(drawn, field, frames, true);
        }
    }

    /// After every model the shell sends (module doc): the buffers of fields `drawn` no longer
    /// draws are wiped (and their window closes), every buffer when its control list is not the
    /// last model's (2026-11-27 A3-3 review, [`same_controls`]), and the drawn edits of a field
    /// that holds text get their dot count.
    pub fn after_draw(&mut self, drawn: &Drawn, frames: &mut Vec<Vec<u8>>) {
        let controls: Vec<(Act, CtlKind)> = (0_u32..)
            .map_while(|slot| drawn.slot(slot).map(|info| (info.act, info.kind)))
            .collect();
        let rebuilt = self
            .controls
            .as_ref()
            .is_some_and(|last| !same_controls(last, &controls));
        self.controls = Some(controls);
        // 2026-12-11 A7-3: the pairing link's window stays while the panel draws `직접 입력`.
        let shown = |field: Key| {
            !rebuilt
                && match field {
                    Key::Field(field) => drawn.slots_of(Act::Cred(field)).next().is_some(),
                    Key::Pairing => drawn
                        .slots_of(Act::Press(Press::Wc(WcPress::Type)))
                        .next()
                        .is_some(),
                }
        };
        if self.window_key().is_some_and(|field| !shown(field)) {
            self.close(frames);
        }
        self.buffers.retain_mut(|buffer| {
            let keep = shown(buffer.field);
            if !keep {
                buffer.text.clear();
            }
            keep
        });
        for field in CredField::ALL {
            self.dots(drawn, field, frames, false);
        }
    }

    /// `{"t":"cred_dots",…}` for each drawn edit of `field`: always when `zero` (a clear), else
    /// only when it holds text (a fresh model draws every credential edit empty).
    fn dots(&self, drawn: &Drawn, field: CredField, frames: &mut Vec<Vec<u8>>, zero: bool) {
        let count = self.len(field);
        if count == 0 && !zero {
            return;
        }
        for slot in drawn.slots_of(Act::Cred(field)) {
            frames.push(dots_frame(drawn.rev(), slot, count));
        }
    }

    /// One input of a credential window (`crate::secret_wire`, routed here by its serial or its
    /// window): `true` when the field's text changed (the shell then sends the main screen's dot
    /// count).
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per secret-window input kind (2026-12-03 A3-13f: and the listener's)"
    )]
    pub fn take_input(
        &mut self,
        input: SecretInput,
        bands: impl FnOnce(Option<DeviceFacts>) -> Vec<Band>,
        frames: &mut Vec<Vec<u8>>,
    ) -> bool {
        match input {
            SecretInput::Ready {
                serial,
                win,
                secure,
                facts,
            } => {
                let fresh = win > self.last_win;
                self.last_win = self.last_win.max(win);
                let Some(asked) = self
                    .asked
                    .filter(|asked| asked.serial == serial)
                    .filter(|_| fresh)
                else {
                    frames.push(secret_wire::close_win_frame(serial, win));
                    return false;
                };
                self.asked = None;
                if !secure {
                    logging::warn("secret", "cred.flag_secure=failed", &[]);
                    frames.push(secret_wire::close_frame(serial));
                    return false;
                }
                // 2026-12-03 A3-13f (spec/15 §8.2): from API 35 (or facts that did not parse) the
                // cover band until the listener's first `on` (2026-12-03 android-a3 phase review: the
                // cover band; before, the overlay band).
                let presentation = Presentation::at_open(facts.as_ref());
                self.open = Some(OpenWin {
                    serial,
                    field: asked.field,
                    win,
                    lang: asked.lang,
                    bands: with_cover(bands(facts), false, presentation.covered()),
                    obscured: false,
                    presentation,
                    revealing: false,
                    focused: true,
                    captures: Captures::NONE,
                });
                self.push_model(frames);
                false
            }
            SecretInput::Gone { serial, win } => {
                if self.asked.is_some_and(|asked| asked.serial == serial) {
                    self.asked = None;
                    frames.push(secret_wire::close_frame(serial));
                }
                if self
                    .open
                    .as_ref()
                    .is_some_and(|open| open.serial == serial && open.win == win)
                {
                    self.open = None;
                }
                false
            }
            SecretInput::Button { win, control, edge } => {
                if self.open_win() != Some(win) {
                    return false;
                }
                self.button(control, edge, frames)
            }
            SecretInput::Focus { win, on } => {
                if let Some(open) = self.open.as_mut().filter(|open| open.win == win) {
                    open.focused = on;
                    if !on {
                        open.revealing = false;
                    }
                    self.push_model(frames);
                }
                false
            }
            SecretInput::Back { win } => {
                if self.open_win() == Some(win) {
                    self.close(frames);
                }
                false
            }
            // 2026-11-28 A5-1 (spec/15 §8.2, §8.3): the window's facts again — its bands follow
            // them; an obscured touch — a held `보기` ends and the overlay band shows.
            SecretInput::Facts { win, facts } => {
                if let Some(open) = self.open.as_mut().filter(|open| open.win == win) {
                    let fresh = open.rebands(bands(facts));
                    if fresh != open.bands {
                        open.bands = fresh;
                        self.push_model(frames);
                    }
                }
                false
            }
            SecretInput::Obscured { win } => {
                if let Some(open) = self.open.as_mut().filter(|open| open.win == win) {
                    open.revealing = false;
                    if !open.obscured {
                        open.obscured = true;
                        let base = core::mem::take(&mut open.bands);
                        open.bands = open.rebands(base);
                        logging::info("secret", "cred.obscured", &[]);
                    }
                    self.push_model(frames);
                }
                false
            }
            // 2026-12-03 A3-13f (spec/15 §8.2, §18 93): the trusted-presentation listener — not
            // shown whole, the cover band (2026-12-03 android-a3 phase review; before, the overlay
            // band) and a held `보기` ends; shown whole again, the cover band goes.
            SecretInput::Present { win, report } => {
                self.present(win, report, frames);
                false
            }
            // 2026-12-04 A5-6 (spec/15 §9.1): a capture signal's band, a warning only.
            SecretInput::Capture { win, signal } => {
                if let Some(open) = self.open.as_mut().filter(|open| open.win == win)
                    && open.captures.take(signal)
                {
                    let base = core::mem::take(&mut open.bands);
                    open.bands = open.rebands(base);
                    logging::info("secret", "cred.capture_signal", &[]);
                    self.push_model(frames);
                }
                false
            }
            // A credential window takes no paste (spec/15 §9.2, §9.4): a paste answer is none of its.
            SecretInput::Clip { .. } => false,
        }
    }

    /// The window's trusted-presentation report (2026-12-03 A3-13f, spec/15 §8.2): covered, the
    /// cover band (2026-12-03 android-a3 phase review: typing is not blocked, so not the overlay
    /// band's "touches are ignored"; before, the overlay band) and a held `보기` ends; shown whole
    /// again, the cover band goes; `fail` covers it for good.
    fn present(&mut self, win: u32, report: Report, frames: &mut Vec<Vec<u8>>) {
        if report == Report::Fail {
            logging::warn("secret", "cred.presentation=failed", &[]);
        }
        if let Some(open) = self.open.as_mut().filter(|open| open.win == win)
            && open.presentation.report(report)
        {
            let covered = open.presentation.covered();
            if covered {
                open.revealing = false;
            }
            let base = core::mem::take(&mut open.bands);
            open.bands = open.rebands(base);
            self.push_model(frames);
        }
    }

    fn button(&mut self, control: Control, edge: Edge, frames: &mut Vec<Vec<u8>>) -> bool {
        let Some(open) = self.open.as_mut() else {
            return false;
        };
        let field = open.field;
        match (control, edge) {
            (Control::Button(SecretButton::Reveal(0)), Edge::Down) => {
                open.revealing = open.focused;
            }
            (Control::Button(SecretButton::Reveal(_)), Edge::Up | Edge::Out) => {
                open.revealing = false;
            }
            // 2026-12-11 A7-3: the pairing link's `확인` hands it over first (module doc).
            (Control::Button(SecretButton::Primary), Edge::Up) if field == Key::Pairing => {
                self.hand_typed();
                self.close(frames);
                return false;
            }
            (Control::Button(SecretButton::Primary | SecretButton::Cancel), Edge::Up) => {
                self.close(frames);
                return false;
            }
            (Control::Button(SecretButton::ClearAll), Edge::Up) => {
                let changed = self.buffer(field).is_some_and(|text| !text.is_empty());
                if let Some(text) = self.buffer_mut(field) {
                    text.clear();
                }
                self.push_model(frames);
                return changed;
            }
            _ => return false,
        }
        self.push_model(frames);
        false
    }

    /// One `secretKey` of the open window (`crate::secret_keys`, routed here by its window): a
    /// unit on field 0 goes into the buffer (module doc); `true` when the text changed.
    pub fn take_key(&mut self, event: KeyEvent, frames: &mut Vec<Vec<u8>>) -> bool {
        let Some(open) = self.open.as_ref().filter(|open| open.win == event.win) else {
            return false;
        };
        if event.target != KeyTarget::Field(0) {
            return false;
        }
        let field = open.field;
        let changed = match event.unit {
            ENTER => {
                if field == Key::Pairing {
                    self.hand_typed();
                }
                self.close(frames);
                return false;
            }
            BACKSPACE => self.buffer_mut(field).is_some_and(SecretField::backspace),
            0x20..=0x7E => self.buffer_mut(field).is_some_and(|text| {
                matches!(
                    text.push_unit(event.unit),
                    yw_engine::secure_field::PushResult::Accepted
                )
            }),
            _ => false,
        };
        self.push_model(frames);
        changed
    }

    /// The pairing link's text, handed over for the shell to take (2026-12-11 A7-3); an empty
    /// field hands nothing.
    fn hand_typed(&mut self) {
        let units = self
            .buffer(Key::Pairing)
            .map(|text| text.render_utf16(false))
            .filter(|units| !units.is_empty());
        if units.is_some() {
            self.typed = units;
        }
    }

    /// The main timer's tick: an asked window that never got ready closes.
    pub fn tick(&mut self, now_ms: u64, frames: &mut Vec<Vec<u8>>) {
        if let Some(asked) = self
            .asked
            .filter(|asked| now_ms.saturating_sub(asked.at_ms) >= OPEN_WAIT_MS)
        {
            self.asked = None;
            logging::warn("secret", "cred.open_timeout", &[]);
            frames.push(secret_wire::close_frame(asked.serial));
        }
    }

    /// The units of `handle` for Java's `secretFill` (the open window's field: dots, or the text
    /// while its `보기` is held), a copy wiped when dropped; `None` for any other handle.
    #[must_use]
    pub fn fill(&self, handle: i64) -> Option<Zeroizing<Vec<u16>>> {
        let (win, item) = parse_handle(handle)?;
        let open = self.open.as_ref().filter(|open| open.win == win)?;
        if item != FillItem::Field(0) {
            return None;
        }
        let text = self.buffer(open.field)?;
        if open.revealing && open.focused {
            return Some(text.render_utf16(false));
        }
        let mut dots = Zeroizing::new(Vec::with_capacity(text.len()));
        dots.resize(text.len(), DOT);
        Some(dots)
    }

    /// The windows Java may keep after a resync (`s_keep`): the asked one (any instance) and the
    /// open one.
    #[must_use]
    pub fn kept(&self) -> Vec<(u64, u32)> {
        let mut kept = Vec::new();
        if let Some(asked) = self.asked {
            kept.push((asked.serial, 0));
        }
        if let Some(open) = self.open.as_ref() {
            kept.push((open.serial, open.win));
        }
        kept
    }

    /// The asked window's open and the open window's model again (a resync).
    #[must_use]
    pub fn resync(&self) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        if let Some(asked) = self.asked {
            frames.push(secret_wire::open_frame(asked.serial));
        }
        if let Some(open) = self.open.as_ref() {
            frames.push(self.model(open));
        }
        frames
    }

    fn push_model(&self, frames: &mut Vec<Vec<u8>>) {
        if let Some(open) = self.open.as_ref() {
            frames.push(self.model(open));
        }
    }

    /// The window model `s_model` (the secret windows' members, `crate::secret_host`): texts,
    /// the field's handle and capacity, its count, never its text.
    fn model(&self, open: &OpenWin) -> Vec<u8> {
        let lang = open.lang;
        let text_of = |value: &str| Value::String(value.to_owned());
        let count = |value: usize| {
            Value::Number(Number::from_u64(u64::try_from(value).unwrap_or(u64::MAX)))
        };
        let (len, limit) = self
            .buffer(open.field)
            .map_or((0, 0), |text| (text.len(), text.limit()));
        let field = object(vec![
            ("label", text_of("")),
            (
                "h",
                Value::Number(Number::from_u64(handle(open.win, FillItem::Field(0)))),
            ),
            ("cap", count(limit)),
            ("right", text_of(&format!("{len}/{limit}"))),
            ("bad", Value::Bool(false)),
            ("masked", Value::Bool(true)),
            ("active", Value::Bool(true)),
            (
                "reveal",
                object(vec![
                    ("label", text_of(text::REVEAL.get(lang))),
                    ("on", Value::Bool(len > 0 && open.focused)),
                ]),
            ),
        ]);
        let button = |word: &str, label: &str, on: bool| {
            object(vec![
                ("b", text_of(word)),
                ("label", text_of(label)),
                ("on", Value::Bool(on)),
                ("hold", Value::Bool(false)),
                ("done", count(0)),
            ])
        };
        let frame = object(vec![
            ("t", text_of("s_model")),
            ("serial", Value::Number(Number::from_u64(open.serial))),
            ("win", Value::Number(Number::from_u64(u64::from(open.win)))),
            ("kind", text_of("cred")),
            (
                "bands",
                Value::Array(
                    open.bands
                        .iter()
                        .map(|band| text_of(&band.text(lang)))
                        .collect(),
                ),
            ),
            ("step", Value::Null),
            ("title", text_of(open.field.label(lang))),
            ("intro", Value::Array(Vec::new())),
            ("fields", Value::Array(vec![field])),
            ("words", Value::Null),
            ("cands", Value::Array(Vec::new())),
            ("checks", Value::Array(Vec::new())),
            ("checkbox", Value::Null),
            ("note", Value::Null),
            ("status", Value::Array(Vec::new())),
            ("msgs", Value::Array(Vec::new())),
            ("masked", Value::Null),
            ("shown", Value::Null),
            ("address", Value::Null),
            ("pp_note", Value::Null),
            (
                "buttons",
                Value::Array(vec![
                    button("clear", text::CLEAR_ALL.get(lang), len > 0),
                    button("primary", text::OK.get(lang), true),
                ]),
            ),
            ("keys", text_of("url")),
            ("input", Value::Bool(true)),
        ]);
        yw_json::to_vec(&frame)
    }
}

/// Whether two models draw the same control list (2026-11-27 A3-3 review): the same number of
/// controls, each doing the same thing (a check box's state set aside, `Press::same_control`) with
/// the same kind (a button's look set aside) — yw-app's `ControlSet::signature`, `(id, kind)` per
/// control with `kind_class`, on the neutral model, whose acts map one to one to the control ids.
/// A changed list re-creates every masked Windows edit empty, so it wipes every buffer here.
#[must_use]
pub fn same_controls(last: &[(Act, CtlKind)], now: &[(Act, CtlKind)]) -> bool {
    last.len() == now.len()
        && last
            .iter()
            .zip(now)
            .all(|((last_act, last_kind), (act, kind))| {
                let same_act = match (*last_act, *act) {
                    (Act::Press(was), Act::Press(is)) => was.same_control(is),
                    (was, is) => was == is,
                };
                let same_kind =
                    matches!((last_kind, kind), (CtlKind::Button(_), CtlKind::Button(_)))
                        || last_kind == kind;
                same_act && same_kind
            })
}

/// `{"t":"cred_dots","rev":R,"slot":S,"n":N}`: the credential edit at `slot` of model `rev` holds
/// `n` units (module doc).
#[must_use]
pub fn dots_frame(rev: u64, slot: u32, count: usize) -> Vec<u8> {
    yw_json::to_vec(&object(vec![
        ("t", Value::String("cred_dots".to_owned())),
        ("rev", Value::Number(Number::from_u64(rev))),
        ("slot", Value::Number(Number::from_u64(u64::from(slot)))),
        (
            "n",
            Value::Number(Number::from_u64(u64::try_from(count).unwrap_or(u64::MAX))),
        ),
    ]))
}

fn object(members: Vec<(&str, Value)>) -> Value {
    Object::from_pairs(
        members
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
    .map_or(Value::Null, Value::Object)
}

#[cfg(test)]
mod tests;
