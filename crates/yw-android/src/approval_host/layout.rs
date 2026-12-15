//! The Android approval window's layout (spec/15 §8.5, §8.6, §18 60; 2026-11-28 A3-8, 주인 위임
//! 결정(2026-11-26) D11): Rust lays the window out — the warning bands pinned at the top, the
//! scrolled content (header, simulation band, the view's blocks, the AI panel) and the bottom bar —
//! from the character widths Java measured (`a_widths`), breaking every text only with
//! `yw_engine::approval::layout` (spec/15 §8.5: the same function as Windows, never cutting a
//! value). Java draws the items, Rust judges touches against the zones. The block
//! arms follow the Windows builder (yw-app `app_approval::build_layout`) in DIP, scaled by the
//! window's density.
//!
//! Java positions nothing: a text item names its role, its top-left corner and its text, and Java
//! draws code point `i` at `x` plus the widths of the code points before it, from the font table the
//! model carries (the widths Java reported for this window). So the drawn width of every line is the
//! width Rust laid it out with, and no line can run past the edge Rust broke it for (the plan's
//! "Rust positions each character" option; no drawn-width report is needed).
//!
//! A character whose width is not known yet is counted at its role's line height and named in
//! [`Missing`]; the host asks Java for those (`a_chars`) and lays the window out again when they
//! come. A layout with anything missing is never drawn.
//!
//! Platform-neutral (no `unsafe`): the gate's Windows build tests it.

use std::collections::{BTreeMap, BTreeSet};

use yw_core::lang::{Lang, Text};
use yw_engine::approval::flow::BarFacts;
use yw_engine::approval::layout::{Break, layout};
use yw_engine::approval::text;
use yw_engine::approval::view::{ApprovalView, Block, Tone, escape_spans};
use yw_engine::explain::panel::{BODY_LINES, PANEL_TITLE, PanelLine, RETRY_LABEL};
use yw_engine::protection::Band;
use yw_engine::screen::address::{address_spans, address_with_notes, whole_address};

use crate::approval_input::{Frame, Hit, Rect, Zone};

/// A font role: Java maps each to its typeface and size (the Windows `FontRole`s of A01).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// The summary sentence and the connect window's origin (Windows `ApprovalTitle`).
    Title,
    /// A section header.
    Subtitle,
    /// Body text.
    Body,
    /// Bold body text.
    Bold,
    /// Small text.
    Caption,
    /// Monospace (addresses, hashes).
    Mono,
    /// Small monospace (calldata).
    MonoSmall,
}

impl Role {
    /// Every role, in wire order.
    pub const ALL: [Self; 7] = [
        Self::Title,
        Self::Subtitle,
        Self::Body,
        Self::Bold,
        Self::Caption,
        Self::Mono,
        Self::MonoSmall,
    ];

    /// Its word on the wire.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Title => "title",
            Self::Subtitle => "subtitle",
            Self::Body => "body",
            Self::Bold => "bold",
            Self::Caption => "caption",
            Self::Mono => "mono",
            Self::MonoSmall => "mono_small",
        }
    }
}

/// A colour of the approval window: Java maps each word to its palette (the Windows `theme`
/// colours of A01).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ink {
    /// Text.
    Text,
    /// Secondary text.
    Muted,
    /// Information text.
    InfoText,
    /// Information fill.
    InfoBg,
    /// Information accent.
    InfoAccent,
    /// A card's fill.
    Card,
    /// A card's border.
    CardBorder,
    /// High-risk fill.
    DangerBg,
    /// High-risk text.
    DangerText,
    /// High-risk accent (the mainnet badge, the 고위험 tag).
    DangerAccent,
    /// Caution fill.
    WarnBg,
    /// Caution text.
    WarnText,
    /// Caution accent.
    WarnAccent,
    /// Blocked fill.
    BlockedBg,
    /// Blocked text.
    BlockedText,
    /// The focus and link colour.
    Focus,
    /// Text on a filled control.
    PrimaryText,
    /// An escaped character's `[U+XXXX]` mark.
    Escape,
    /// The AI panel's fill.
    AiBg,
    /// The armed `승인` button.
    Primary,
    /// A button that cannot act now.
    Disabled,
    /// The window's fill.
    Bg,
}

impl Ink {
    /// Its word on the wire.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Muted => "muted",
            Self::InfoText => "info_text",
            Self::InfoBg => "info_bg",
            Self::InfoAccent => "info_accent",
            Self::Card => "card",
            Self::CardBorder => "card_border",
            Self::DangerBg => "danger_bg",
            Self::DangerText => "danger_text",
            Self::DangerAccent => "danger_accent",
            Self::WarnBg => "warn_bg",
            Self::WarnText => "warn_text",
            Self::WarnAccent => "warn_accent",
            Self::BlockedBg => "blocked_bg",
            Self::BlockedText => "blocked_text",
            Self::Focus => "focus",
            Self::PrimaryText => "primary_text",
            Self::Escape => "escape",
            Self::AiBg => "ai_bg",
            Self::Primary => "primary",
            Self::Disabled => "disabled",
            Self::Bg => "bg",
        }
    }
}

/// One thing Java draws.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    /// One line of text, its top-left corner at `(x, y)`; `marks` colour code point ranges
    /// `start..end` of it differently (escape marks, an address's ends, the urgent countdown).
    Text {
        /// Left edge.
        x: i32,
        /// Top edge.
        y: i32,
        /// Its font.
        role: Role,
        /// Its colour.
        ink: Ink,
        /// The text (never cut: one laid-out line of a value).
        text: String,
        /// Coloured code point ranges.
        marks: Vec<(u32, u32, Ink)>,
    },
    /// A rounded box.
    Shape {
        /// Where.
        rect: Rect,
        /// Fill.
        fill: Ink,
        /// Outline.
        line: Ink,
        /// Corner radius in pixels.
        radius: i32,
    },
}

/// The widths Java measured for one role of this window: the line height and each code point's
/// advance, in pixels.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Table {
    /// The role's line height.
    pub height: i32,
    /// Each known code point's advance.
    pub widths: BTreeMap<char, i32>,
}

/// The font tables of one window (cleared on every display change).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fonts {
    tables: BTreeMap<Role, Table>,
}

impl Fonts {
    /// No table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tables: BTreeMap::new(),
        }
    }

    /// Java's answer for `role`: its line height and the widths of `chars`, in order.
    pub fn insert(&mut self, role: Role, height: i32, chars: &[char], widths: &[i32]) {
        let table = self.tables.entry(role).or_default();
        table.height = height;
        for (character, width) in chars.iter().zip(widths) {
            table.widths.insert(*character, *width);
        }
    }

    /// The tables, by role.
    pub fn tables(&self) -> impl Iterator<Item = (Role, &Table)> {
        self.tables.iter().map(|(role, table)| (*role, table))
    }

    /// How many widths are known (all roles).
    #[must_use]
    pub fn known(&self) -> usize {
        self.tables.values().map(|table| table.widths.len()).sum()
    }

    /// Whether `role`'s height is known.
    #[must_use]
    pub fn has_role(&self, role: Role) -> bool {
        self.tables.contains_key(&role)
    }

    fn width(&self, role: Role, character: char) -> Option<i32> {
        self.tables.get(&role)?.widths.get(&character).copied()
    }

    fn height(&self, role: Role) -> Option<i32> {
        self.tables.get(&role).map(|table| table.height)
    }
}

/// What a layout needed that the tables did not have: per role, the code points (a role with no
/// table at all is listed, maybe with none, so its height is asked).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Missing {
    /// The code points per role.
    pub chars: BTreeMap<Role, BTreeSet<char>>,
}

impl Missing {
    /// Nothing missing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.chars.is_empty()
    }
}

/// The measuring side of one layout: the window's tables, what they lacked, and the density.
struct Pen<'a> {
    fonts: &'a Fonts,
    missing: Missing,
    /// Density × 1 000.
    density: u32,
}

/// The width of a character never seen is counted as this many line heights' worth at most
/// (a missing width makes the layout incomplete anyway: it is never drawn).
const FALLBACK_HEIGHT: i32 = 16;

impl Pen<'_> {
    fn px(&self, dip: i32) -> i32 {
        let scaled = i64::from(dip)
            .saturating_mul(i64::from(self.density))
            .saturating_add(500)
            / 1_000;
        i32::try_from(scaled).unwrap_or(i32::MAX)
    }

    fn height(&mut self, role: Role) -> i32 {
        if let Some(height) = self.fonts.height(role) {
            return height;
        }
        self.missing.chars.entry(role).or_default();
        FALLBACK_HEIGHT
    }

    fn width(&mut self, role: Role, character: char) -> i32 {
        if let Some(width) = self.fonts.width(role, character) {
            return width;
        }
        let fallback = self.height(role);
        self.missing
            .chars
            .entry(role)
            .or_default()
            .insert(character);
        fallback
    }

    /// The width of `text` in `role`.
    fn measure(&mut self, role: Role, text: &str) -> i32 {
        text.chars()
            .map(|character| self.width(role, character))
            .fold(0, i32::saturating_add)
    }

    /// `text` broken into lines of at most `max_width` (spec/04 §3.3, never cut): each line's
    /// text, width and whether an LF of the value ended it.
    fn lines(&mut self, role: Role, text: &str, max_width: i32) -> Vec<(String, i32, bool)> {
        let widths: BTreeMap<char, i32> = text
            .chars()
            .collect::<BTreeSet<char>>()
            .into_iter()
            .map(|character| (character, self.width(role, character)))
            .collect();
        let width_of = |character: char| widths.get(&character).copied().unwrap_or(0);
        layout(text, max_width, &width_of)
            .into_iter()
            .map(|line| {
                let piece = text.get(line.start..line.end).unwrap_or("").to_owned();
                let width = piece.chars().map(width_of).fold(0, i32::saturating_add);
                (piece, width, line.brk == Break::Newline)
            })
            .collect()
    }
}

/// The colour ranges of one line: its `[U+XXXX]` marks (an LF's own mark at the end of a line that
/// an LF ended is muted, as on Windows), and for a monospace address line its emphasized ends.
fn marks_of(text: &str, role: Role, lf: bool) -> Vec<(u32, u32, Ink)> {
    let index = |byte: usize| {
        u32::try_from(text.get(..byte).map_or(0, |head| head.chars().count())).unwrap_or(u32::MAX)
    };
    let mut marks = Vec::new();
    if matches!(role, Role::Mono | Role::MonoSmall)
        && let Some(spans) = address_spans(text)
    {
        let mut at = 0_u32;
        for (piece, strong) in spans {
            let count = u32::try_from(piece.chars().count()).unwrap_or(u32::MAX);
            let end = at.saturating_add(count);
            if strong {
                marks.push((at, end, Ink::Focus));
            }
            at = end;
        }
        return marks;
    }
    for (start, end) in escape_spans(text) {
        let marker = text.get(start..end).unwrap_or("");
        let ink = if lf && end == text.len() && marker == "[U+000A]" {
            Ink::Muted
        } else {
            Ink::Escape
        };
        marks.push((index(start), index(end), ink));
    }
    marks
}

/// The AI panel as drawn (spec/06 §6): its body lines, whether `다시 요청` is offered.
#[derive(Clone, Debug, Default)]
pub struct AiLines {
    /// The body lines (`yw_engine::explain::panel::body_lines`).
    pub lines: Vec<PanelLine>,
    /// `다시 요청` is offered.
    pub retry: bool,
}

/// What the window lays out.
#[derive(Debug)]
pub struct Input<'a> {
    /// The window's language.
    pub lang: Lang,
    /// The view drawn.
    pub view: &'a ApprovalView,
    /// The acknowledgement checkbox is checked.
    pub ack_checked: bool,
    /// The AI panel, when the window has one.
    pub ai: Option<&'a AiLines>,
    /// The bottom bar's facts.
    pub bar: BarFacts,
    /// The status message.
    pub status: Option<&'a str>,
    /// Requests waiting behind this one.
    pub waiting: usize,
    /// The warning bands of this open (spec/15 §8.2, §8.3).
    pub bands: &'a [Band],
    /// Window width in pixels.
    pub width: i32,
    /// Window height in pixels.
    pub height: i32,
    /// Density × 1 000.
    pub density: u32,
}

/// The content (scrolled), in content coordinates.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Content {
    /// What Java draws.
    pub items: Vec<Item>,
    /// Its full height.
    pub height: i32,
    /// Its touch zones (`Frame::Content`).
    pub zones: Vec<Zone>,
}

/// The bottom bar, in bar coordinates (`y` from its top).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bar {
    /// What Java draws.
    pub items: Vec<Item>,
    /// Its height.
    pub height: i32,
    /// Its touch zones.
    pub zones: Vec<(Rect, Hit)>,
    /// None for the fixed, reject-only unfold hint.
    space: Option<BarSpace>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BarSpace {
    status: usize,
    step: usize,
    compact_limit: Option<i32>,
}

impl Bar {
    /// The bar offers an approval target as well as rejection.
    #[must_use]
    pub fn has_approve(&self) -> bool {
        self.zones.iter().any(|(_, hit)| *hit == Hit::Approve)
    }
}

/// The whole window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Window {
    /// The warning bands, window coordinates.
    pub top: Vec<Item>,
    /// Their height.
    pub top_height: i32,
    /// The content.
    pub content: Content,
    /// The bar.
    pub bar: Bar,
    status: Option<String>,
    label: Text,
}

impl Window {
    /// A new status message (e.g. a fingerprint refusal) or button label is a layout
    /// change. Clock, queue count, step and hold progress are already accounted for.
    #[must_use]
    pub fn same_bar_layout(&self, input: &Input<'_>) -> bool {
        self.status.as_deref() == input.status && self.label == input.bar.label
    }

    /// 2026-12-16 (§8.5): repaint into the measured space. Previously a shorter
    /// step could bring approval targets back mid-gesture, or a longer one hide them.
    pub fn redraw_bar(&mut self, input: &Input<'_>, fonts: &Fonts) -> Missing {
        let Some(space) = self.bar.space else {
            return Missing::default();
        };
        let mut pen = Pen {
            fonts,
            missing: Missing::default(),
            density: input.density,
        };
        self.bar = bar(&mut pen, input, space);
        pen.missing
    }

    /// The content's visible box in window pixels: below the bands, above the bar.
    #[must_use]
    pub fn viewport(&self, width: i32, height: i32) -> Rect {
        let bottom = height.saturating_sub(self.bar.height).max(self.top_height);
        Rect::new(0, self.top_height, width, bottom)
    }

    /// Every touch zone: the bar's in window coordinates (found first), then the content's.
    #[must_use]
    pub fn zones(&self, height: i32) -> Vec<Zone> {
        let top = height.saturating_sub(self.bar.height);
        let mut zones: Vec<Zone> = self
            .bar
            .zones
            .iter()
            .map(|(rect, hit)| Zone {
                rect: Rect::new(
                    rect.left,
                    rect.top.saturating_add(top),
                    rect.right,
                    rect.bottom.saturating_add(top),
                ),
                frame: Frame::Window,
                hit: *hit,
            })
            .collect();
        if self.bar.has_approve() {
            zones.extend(self.content.zones.iter().copied());
        }
        zones
    }
}

/// Lays the window out (module doc). `Missing` names the widths it lacked; a layout with any is
/// never drawn.
#[must_use]
pub fn window(input: &Input<'_>, fonts: &Fonts) -> (Window, Missing) {
    let mut pen = Pen {
        fonts,
        missing: Missing::default(),
        density: input.density,
    };
    let (top, top_height) = bands(&mut pen, input);
    let content = content(&mut pen, input);
    let bar = fitted_bar(&mut pen, input, top_height);
    (
        Window {
            top,
            top_height,
            content,
            bar,
            status: input.status.map(str::to_owned),
            label: input.bar.label,
        },
        pen.missing,
    )
}

/// The monospace columns of a window `width` pixels wide whose `0` is `mono` pixels wide (spec/15
/// §8.5): the inside of a card, which is the narrowest place a value is drawn.
#[must_use]
pub fn mono_columns(width: i32, density: u32, mono: i32) -> u16 {
    let pen = Pen {
        fonts: &Fonts::new(),
        missing: Missing::default(),
        density,
    };
    let inner = width
        .saturating_sub(pen.px(MARGIN_DIP).saturating_mul(2))
        .saturating_sub(pen.px(CARD_PAD_DIP).saturating_mul(2));
    let columns = inner.max(0) / mono.max(1);
    u16::try_from(columns).unwrap_or(u16::MAX)
}

/// The window margin.
const MARGIN_DIP: i32 = 16;
/// A card's inner padding.
const CARD_PAD_DIP: i32 = 14;

fn bands(pen: &mut Pen<'_>, input: &Input<'_>) -> (Vec<Item>, i32) {
    let mut items = Vec::new();
    let pad = pen.px(8);
    let mut y = 0_i32;
    let inner = input
        .width
        .saturating_sub(pen.px(MARGIN_DIP).saturating_mul(2))
        .max(1);
    for band in input.bands {
        let top = y;
        let height = pen.height(Role::Bold);
        let mut lines = Vec::new();
        let mut ly = top.saturating_add(pad);
        for (line, _, _) in pen.lines(Role::Bold, &band.text(input.lang), inner) {
            lines.push(Item::Text {
                x: pen.px(MARGIN_DIP),
                y: ly,
                role: Role::Bold,
                ink: Ink::WarnText,
                text: line,
                marks: Vec::new(),
            });
            ly = ly.saturating_add(height);
        }
        y = ly.saturating_add(pad);
        items.push(Item::Shape {
            rect: Rect::new(0, top, input.width, y),
            fill: Ink::WarnBg,
            line: Ink::WarnBg,
            radius: 0,
        });
        items.extend(lines);
    }
    (items, y)
}

/// The content builder: the Windows `Builder` of A01 over the measured widths.
struct Builder<'p, 'f> {
    pen: &'p mut Pen<'f>,
    lang: Lang,
    content: Content,
    width: i32,
    y: i32,
    margin: i32,
    x: i32,
    w: i32,
    card: Option<(i32, Ink, Ink)>,
    last_gap: i32,
}

impl Builder<'_, '_> {
    fn px(&self, dip: i32) -> i32 {
        self.pen.px(dip)
    }

    fn outer_w(&self) -> i32 {
        self.width
            .saturating_sub(self.margin.saturating_mul(2))
            .max(1)
    }

    /// Lay out text line by line.
    fn text(&mut self, text: &str, role: Role, ink: Ink, x: i32, width: i32) {
        let whole = matches!(role, Role::Mono)
            .then(|| whole_address(text))
            .flatten();
        let text = whole.as_ref().map_or(text, |(address, _)| address.as_str());
        let height = self.pen.height(role);
        for (line, _, lf) in self.pen.lines(role, text, width.max(1)) {
            let marks = marks_of(&line, role, lf);
            self.content.items.push(Item::Text {
                x,
                y: self.y,
                role,
                ink,
                text: line,
                marks,
            });
            self.y = self.y.saturating_add(height);
        }
        self.last_gap = 0;
    }

    fn gap(&mut self, dip: i32) {
        let gap = self.px(dip);
        self.y = self.y.saturating_add(gap);
        self.last_gap = gap;
    }

    fn shape(&mut self, rect: Rect, fill: Ink, line: Ink, radius_dip: i32) {
        let radius = self.px(radius_dip);
        self.content.items.push(Item::Shape {
            rect,
            fill,
            line,
            radius,
        });
    }

    fn open_card(&mut self, fill: Ink, border: Ink) {
        self.close_card();
        self.card = Some((self.y, fill, border));
        let pad = self.px(CARD_PAD_DIP);
        self.x = self.margin.saturating_add(pad);
        self.w = self.outer_w().saturating_sub(pad.saturating_mul(2)).max(1);
        self.y = self.y.saturating_add(pad);
        self.last_gap = 0;
    }

    fn close_card(&mut self) {
        let Some((top, fill, border)) = self.card.take() else {
            return;
        };
        let pad = self.px(CARD_PAD_DIP);
        self.y = self.y.saturating_sub(self.last_gap).saturating_add(pad);
        let radius = self.px(8);
        // Behind what the card holds (drawn first).
        self.content.items.insert(
            0,
            Item::Shape {
                rect: Rect::new(
                    self.margin,
                    top,
                    self.margin.saturating_add(self.outer_w()),
                    self.y,
                ),
                fill,
                line: border,
                radius,
            },
        );
        self.x = self.margin;
        self.w = self.outer_w();
        self.gap(10);
    }

    /// A warning box with its level tag (Windows `boxed`).
    fn boxed(&mut self, text: &str, tone: Tone) {
        let pad = self.px(10);
        let (fill, ink, tag, tag_fill, tag_ink) = match tone {
            Tone::Danger => (
                Ink::DangerBg,
                Ink::DangerText,
                text::LEVEL_HIGH,
                Ink::DangerAccent,
                Ink::Card,
            ),
            Tone::Blocked => (
                Ink::BlockedBg,
                Ink::BlockedText,
                text::LEVEL_BLOCKED,
                Ink::Card,
                Ink::BlockedBg,
            ),
            Tone::Warn => (
                Ink::WarnBg,
                Ink::WarnText,
                text::LEVEL_CAUTION,
                Ink::WarnAccent,
                Ink::Card,
            ),
            Tone::Plain => (
                Ink::InfoBg,
                Ink::InfoText,
                text::LEVEL_INFO,
                Ink::InfoAccent,
                Ink::Card,
            ),
        };
        let top = self.y;
        let label = tag.get(self.lang);
        let tag_h = self.px(22).max(self.pen.height(Role::Bold));
        let tag_w = self
            .pen
            .measure(Role::Bold, label)
            .saturating_add(self.px(16))
            .max(self.px(44));
        let tag_x = self.x.saturating_add(pad);
        let text_x = tag_x.saturating_add(tag_w).saturating_add(self.px(10));
        let text_w = self
            .w
            .saturating_sub(pad.saturating_mul(2))
            .saturating_sub(tag_w)
            .saturating_sub(self.px(10))
            .max(1);
        let box_at = self.content.items.len();
        self.y = self.y.saturating_add(pad);
        let text_top = self.y;
        self.text(text, Role::Body, ink, text_x, text_w);
        self.y = self
            .y
            .max(text_top.saturating_add(tag_h))
            .saturating_add(pad);
        let radius = self.px(6);
        let shape = Item::Shape {
            rect: Rect::new(self.x, top, self.x.saturating_add(self.w), self.y),
            fill,
            line: fill,
            radius,
        };
        self.content.items.insert(box_at, shape);
        let tag_rect = Rect::new(
            tag_x,
            text_top,
            tag_x.saturating_add(tag_w),
            text_top.saturating_add(tag_h),
        );
        self.shape(tag_rect, tag_fill, tag_fill, 11);
        self.centered(label, Role::Bold, tag_ink, tag_rect);
        self.gap(8);
    }

    /// `label` centred in `rect` (a tag, a check mark), its lines broken to the rect's width.
    fn centered(&mut self, label: &str, role: Role, ink: Ink, rect: Rect) {
        let height = self.pen.height(role);
        let lines = self
            .pen
            .lines(role, label, rect.right.saturating_sub(rect.left).max(1));
        let count = i32::try_from(lines.len()).unwrap_or(1);
        let block = height.saturating_mul(count);
        let mut y = rect.top.saturating_add(
            rect.bottom
                .saturating_sub(rect.top)
                .saturating_sub(block)
                .max(0)
                / 2,
        );
        for (line, width, _) in lines {
            let x = rect.left.saturating_add(
                rect.right
                    .saturating_sub(rect.left)
                    .saturating_sub(width)
                    .max(0)
                    / 2,
            );
            self.content.items.push(Item::Text {
                x,
                y,
                role,
                ink,
                text: line,
                marks: Vec::new(),
            });
            y = y.saturating_add(height);
        }
    }

    /// A check box at the pen with `checked` drawn (the acknowledgement box, an account row).
    fn check_box(&mut self, checked: bool) -> i32 {
        let size = self.px(22);
        let rect = Rect::new(
            self.x,
            self.y,
            self.x.saturating_add(size),
            self.y.saturating_add(size),
        );
        let (fill, line) = if checked {
            (Ink::Focus, Ink::Focus)
        } else {
            (Ink::Card, Ink::Text)
        };
        self.shape(rect, fill, line, 3);
        if checked {
            self.centered("✓", Role::Bold, Ink::PrimaryText, rect);
        }
        size
    }

    fn zone(&mut self, rect: Rect, hit: Hit) {
        self.content.zones.push(Zone {
            rect,
            frame: Frame::Content,
            hit,
        });
    }
}

/// The header (origin, network, account, badges and the Bitcoin banner) and the simulation band
/// head the content on Android: on a phone nothing but the bands and the bar is pinned, so the
/// scroll reaches every critical region (spec/15 §8.5).
fn header(builder: &mut Builder<'_, '_>, view: &ApprovalView) {
    use yw_engine::approval::view::BtcBanner;
    let (fill, border, banner_ink) = match view.btc_banner {
        Some(BtcBanner::Mainnet) => (Ink::DangerBg, Ink::DangerAccent, Ink::DangerText),
        Some(BtcBanner::Testnet4) => (Ink::WarnBg, Ink::WarnAccent, Ink::WarnText),
        None if view.testnet => (Ink::WarnBg, Ink::WarnAccent, Ink::WarnText),
        None => (Ink::Card, Ink::CardBorder, Ink::Text),
    };
    builder.open_card(fill, border);
    let (x, w) = (builder.x, builder.w);
    if let Some(banner) = view.btc_banner {
        builder.text(banner.text(view.lang), Role::Bold, banner_ink, x, w);
        builder.gap(6);
    }
    for (label, value) in &view.header {
        builder.text(label, Role::Caption, Ink::Muted, x, w);
        let role = if whole_address(value).is_some() {
            Role::Mono
        } else {
            Role::Body
        };
        builder.text(value, role, Ink::Text, x, w);
        builder.gap(6);
    }
    // The badges: pills in rows, each its text (never cut: a long one breaks into lines).
    if !view.badges.is_empty() {
        let mut px_x = x;
        let row_gap = builder.px(6);
        let pad = builder.px(10);
        let mut row_top = builder.y;
        let mut row_bottom = builder.y;
        let height = builder.pen.height(Role::Caption);
        for badge in &view.badges {
            let (fill, line, ink) =
                if yw_engine::wallet::app_approval::is_badge(badge, text::BADGE_MAINNET) {
                    (Ink::DangerAccent, Ink::DangerAccent, Ink::Card)
                } else {
                    (Ink::Card, Ink::CardBorder, Ink::Text)
                };
            let text_w = builder.pen.measure(Role::Caption, badge);
            let pill_w = text_w.saturating_add(pad.saturating_mul(2)).min(w.max(1));
            if px_x > x && px_x.saturating_add(pill_w) > x.saturating_add(w) {
                px_x = x;
                row_top = row_bottom.saturating_add(row_gap);
            }
            let lines = builder.pen.lines(
                Role::Caption,
                badge,
                pill_w.saturating_sub(pad.saturating_mul(2)).max(1),
            );
            let count = i32::try_from(lines.len()).unwrap_or(1);
            let pill_h = height.saturating_mul(count).saturating_add(builder.px(8));
            let rect = Rect::new(
                px_x,
                row_top,
                px_x.saturating_add(pill_w),
                row_top.saturating_add(pill_h),
            );
            builder.shape(rect, fill, line, 12);
            let mut ly = row_top.saturating_add(builder.px(4));
            for (piece, _, _) in lines {
                builder.content.items.push(Item::Text {
                    x: px_x.saturating_add(pad),
                    y: ly,
                    role: Role::Caption,
                    ink,
                    text: piece,
                    marks: Vec::new(),
                });
                ly = ly.saturating_add(height);
            }
            row_bottom = row_bottom.max(rect.bottom);
            px_x = rect.right.saturating_add(builder.px(8));
        }
        builder.y = row_bottom;
        builder.last_gap = 0;
    }
    builder.close_card();
}

fn sim_band(builder: &mut Builder<'_, '_>, view: &ApprovalView) {
    let Some(band) = view.band.as_ref() else {
        return;
    };
    builder.open_card(Ink::WarnBg, Ink::WarnAccent);
    let (x, w) = (builder.x, builder.w);
    builder.text(&band.head, Role::Bold, Ink::WarnText, x, w);
    if !band.detail.is_empty() {
        builder.gap(4);
        builder.text(&band.detail, Role::Body, Ink::WarnText, x, w);
    }
    builder.close_card();
}

#[expect(
    clippy::too_many_lines,
    reason = "one arm per content block kind, as the Windows builder"
)]
fn content(pen: &mut Pen<'_>, input: &Input<'_>) -> Content {
    let view = input.view;
    let margin = pen.px(MARGIN_DIP);
    let mut builder = Builder {
        lang: view.lang,
        content: Content::default(),
        width: input.width,
        y: margin,
        margin,
        x: margin,
        w: input.width.saturating_sub(margin.saturating_mul(2)).max(1),
        card: None,
        last_gap: 0,
        pen,
    };
    header(&mut builder, view);
    sim_band(&mut builder, view);
    for block in &view.blocks {
        match block {
            Block::Summary {
                sentence,
                address,
                notes,
                title,
                remark,
            } => {
                builder.open_card(Ink::InfoBg, Ink::InfoAccent);
                let (x, w) = (builder.x, builder.w);
                builder.text(
                    text::SUMMARY.get(builder.lang),
                    Role::Caption,
                    Ink::InfoText,
                    x,
                    w,
                );
                builder.gap(2);
                builder.text(sentence, Role::Title, Ink::Text, x, w);
                if let Some(address) = address {
                    builder.gap(6);
                    builder.text(address, Role::Mono, Ink::Text, x, w);
                    if !notes.is_empty() {
                        builder.text(notes, Role::Caption, Ink::InfoText, x, w);
                    }
                }
                builder.gap(6);
                builder.text(title, Role::Caption, Ink::Muted, x, w);
                if let Some(remark) = remark {
                    builder.gap(4);
                    builder.text(remark, Role::Caption, Ink::Muted, x, w);
                }
                builder.close_card();
            }
            Block::Subheading(heading) => {
                let (x, w) = (builder.x, builder.w);
                if builder.last_gap == 0 {
                    builder.gap(4);
                }
                builder.text(heading, Role::Bold, Ink::InfoText, x, w);
                builder.gap(4);
            }
            Block::Title(title) => {
                let (x, w) = (builder.x, builder.w);
                builder.text(title, Role::Title, Ink::Text, x, w);
                builder.gap(10);
            }
            Block::Warning { text, tone } => builder.boxed(text, *tone),
            Block::Ack => {
                let top = builder.y;
                let (x, w) = (builder.x, builder.w);
                let size = builder.check_box(input.ack_checked);
                let gap = builder.px(8);
                builder.text(
                    text::ACK.get(builder.lang),
                    Role::Bold,
                    Ink::Text,
                    x.saturating_add(size).saturating_add(gap),
                    w.saturating_sub(size).saturating_sub(gap),
                );
                builder.y = builder.y.max(top.saturating_add(size));
                builder.zone(Rect::new(x, top, x.saturating_add(w), builder.y), Hit::Ack);
                builder.gap(10);
            }
            Block::Section(title) => {
                builder.open_card(Ink::Card, Ink::CardBorder);
                let (x, w) = (builder.x, builder.w);
                builder.text(title, Role::Subtitle, Ink::Text, x, w);
                builder.gap(8);
            }
            Block::Field { label, value, mono } => {
                let (x, w) = (builder.x, builder.w);
                builder.text(label, Role::Caption, Ink::Muted, x, w);
                let role = if *mono {
                    if label.starts_with("calldata") {
                        Role::MonoSmall
                    } else {
                        Role::Mono
                    }
                } else {
                    Role::Body
                };
                builder.gap(2);
                let has_address = value.split('\n').any(|line| {
                    address_with_notes(line).is_some() || (!*mono && whole_address(line).is_some())
                });
                if has_address {
                    for line in value.split('\n') {
                        if let Some((address, notes)) = address_with_notes(line) {
                            builder.text(address, Role::Mono, Ink::Text, x, w);
                            builder.text(notes, Role::Body, Ink::Text, x, w);
                            continue;
                        }
                        let line_role = if whole_address(line).is_some() {
                            Role::Mono
                        } else {
                            role
                        };
                        builder.text(line, line_role, Ink::Text, x, w);
                    }
                } else {
                    builder.text(value, role, Ink::Text, x, w);
                }
                builder.gap(10);
            }
            Block::Muted(muted) => {
                let (x, w) = (builder.x, builder.w);
                builder.text(muted, Role::Body, Ink::Muted, x, w);
                builder.gap(6);
            }
            Block::RawToggle { open } => {
                builder.close_card();
                let top = builder.y;
                let (x, w) = (builder.x, builder.w);
                let toggle = if *open {
                    text::DETAILS_OPEN
                } else {
                    text::DETAILS_CLOSED
                };
                builder.text(toggle.get(builder.lang), Role::Bold, Ink::Focus, x, w);
                // A touch target at least 44 DIP tall.
                builder.y = builder.y.max(top.saturating_add(builder.px(44)));
                builder.zone(Rect::new(x, top, x.saturating_add(w), builder.y), Hit::Raw);
                builder.gap(8);
                if *open {
                    builder.open_card(Ink::Card, Ink::CardBorder);
                }
            }
            Block::Notice(notice) => {
                builder.gap(20);
                let (x, w) = (builder.x, builder.w);
                builder.text(notice, Role::Bold, Ink::Focus, x, w);
            }
            Block::Account {
                index,
                label,
                address,
                checked,
            } => {
                let top = builder.y;
                let (x0, w0) = (builder.x, builder.w);
                let size = builder.check_box(*checked);
                let gap = builder.px(8);
                let x = x0.saturating_add(size).saturating_add(gap);
                let width = w0.saturating_sub(size).saturating_sub(gap);
                let mut lines = label.split('\n');
                builder.text(lines.next().unwrap_or(""), Role::Bold, Ink::Text, x, width);
                for detail in lines {
                    builder.text(detail, Role::Caption, Ink::Muted, x, width);
                }
                let shown = yw_core::evm::address::parse_address(address)
                    .map_or_else(|_| address.clone(), yw_core::evm::Address::to_checksum);
                builder.text(&shown, Role::Mono, Ink::Text, x, width);
                builder.y = builder.y.max(top.saturating_add(size));
                // A row whose position does not fit the input map's index takes no touch.
                if let Ok(index) = u16::try_from(*index) {
                    builder.zone(
                        Rect::new(x0, top, x0.saturating_add(w0), builder.y),
                        Hit::Account(index),
                    );
                }
                builder.gap(8);
            }
        }
    }
    builder.close_card();
    if let Some(ai) = input.ai {
        ai_panel(&mut builder, ai);
    }
    builder.content.height = builder.y.saturating_add(margin);
    builder.content
}

/// The AI explanation's panel (spec/06 §6) at the end of the content: its title and body lines in
/// a box that keeps at least [`BODY_LINES`] body lines of height (so a request's elapsed time and
/// a short answer do not move the map), the whole box a touch zone (`AiExpand`). Never a critical
/// region (the explanation never decides an approval, D21).
fn ai_panel(builder: &mut Builder<'_, '_>, ai: &AiLines) {
    let top = builder.y;
    let (x, w) = (builder.x, builder.w);
    let pad = builder.px(10);
    let at = builder.content.items.len();
    builder.y = builder.y.saturating_add(pad);
    let inner_x = x.saturating_add(pad);
    let inner_w = w.saturating_sub(pad.saturating_mul(2)).max(1);
    builder.text(
        PANEL_TITLE.get(builder.lang),
        Role::Bold,
        Ink::Text,
        inner_x,
        inner_w,
    );
    builder.gap(4);
    let body_top = builder.y;
    for line in &ai.lines {
        let (line, role, ink) = match line {
            PanelLine::Text(text) | PanelLine::Action(text) | PanelLine::Bullet(text) => {
                (text.as_str(), Role::Body, Ink::Text)
            }
            PanelLine::Heading(text) | PanelLine::Notice(text) => {
                (text.as_str(), Role::Bold, Ink::Text)
            }
            PanelLine::Footer(text) => (text.as_str(), Role::Caption, Ink::Muted),
            PanelLine::Gap => {
                builder.gap(6);
                continue;
            }
        };
        builder.text(line, role, ink, inner_x, inner_w);
    }
    let reserved = builder.pen.height(Role::Body).saturating_mul(BODY_LINES);
    builder.y = builder
        .y
        .max(body_top.saturating_add(reserved))
        .saturating_add(pad);
    let rect = Rect::new(x, top, x.saturating_add(w), builder.y);
    let radius = builder.px(6);
    builder.content.items.insert(
        at,
        Item::Shape {
            rect,
            fill: Ink::AiBg,
            line: Ink::AiBg,
            radius,
        },
    );
    builder.zone(rect, Hit::AiBody);
    builder.gap(10);
}

/// `m:ss`.
fn remaining_text(ms: u64) -> String {
    let seconds = ms / 1_000;
    format!("{}:{:02}", seconds / 60, seconds % 60)
}

/// The status message's fact only, while a next step says what to do (Windows `status_fact`).
fn status_fact(lang: Lang, message: &str, step_shown: bool) -> &str {
    if !step_shown {
        return message;
    }
    [text::SIM_CHANGED, text::SIM_RESIM_FAILED]
        .into_iter()
        .map(|fact| fact.get(lang))
        .find(|fact| message.starts_with(fact))
        .unwrap_or(message)
}

/// The bar's status line and the code points of its urgent countdown (Windows `bar_state`).
fn status_line(input: &Input<'_>) -> (String, u32) {
    let lang = input.lang;
    let facts = &input.bar;
    let mut status = String::new();
    let mut urgent = 0_u32;
    let part = |status: &mut String, text: &str| {
        if !status.is_empty() {
            status.push_str(" · ");
        }
        status.push_str(text);
    };
    if facts.countdown {
        status.push_str(&text::REMAINING.fill(lang, [&remaining_text(facts.remaining_ms)]));
        if facts.urgent {
            urgent = u32::try_from(status.chars().count()).unwrap_or(u32::MAX);
        }
    }
    if input.waiting > 0 {
        part(
            &mut status,
            &text::WAITING.fill(lang, [&input.waiting.to_string()]),
        );
    }
    if let Some(message) = input.status {
        part(
            &mut status,
            status_fact(lang, message, facts.step.is_some()),
        );
    }
    if let Some(done) = facts.held_ms {
        part(
            &mut status,
            &text::HELD.fill(
                lang,
                [
                    &(done / 1_000).to_string(),
                    &((done % 1_000) / 100).to_string(),
                ],
            ),
        );
    }
    (status, urgent)
}

/// The longest status line the window can show while its view stands (2026-11-28 A3-8 review):
/// the countdown, the most requests that can wait (63: 64 in all, spec/04 §3.6), the status
/// message whole, and on a High-risk view a hold's seconds. The bar keeps its lines.
fn widest_status(pen: &mut Pen<'_>, input: &Input<'_>) -> String {
    let lang = input.lang;
    let facts = &input.bar;
    let remaining = if facts.countdown {
        facts.remaining_ms
    } else {
        120_000
    };
    let mut parts = vec![
        text::REMAINING.fill(lang, [&remaining_text(remaining)]),
        text::WAITING.fill(lang, [&input.waiting.max(63).to_string()]),
    ];
    if let Some(message) = input.status {
        parts.push(message.to_owned());
    }
    if input.view.high {
        parts.push(text::HELD.fill(lang, ["1", "9"]));
    }
    // Ask for every digit up front, including on a proportional font.
    let digit = ('0'..='9')
        .max_by_key(|c| pen.width(Role::Caption, *c))
        .unwrap_or('0');
    parts
        .join(" · ")
        .replace(|c: char| c.is_ascii_digit(), &digit.to_string())
}

/// Every next step the bar can show (yw-engine `approval::flow` `next_step`): the bar keeps room
/// for the longest (2026-11-28 A3-8 review).
const STEPS: [Text; 7] = [
    text::WIDEN,
    text::CONNECT_PICK,
    text::ACK_FIRST,
    text::HOLD_EARLY,
    text::ARM_WAIT,
    text::ARM_WAIT_BACKGROUND,
    text::HOLD_NOW,
];

/// 2026-12-16 (spec/15 §8.5): previously hypothetical status and step lines
/// crowded out the content. Drop only spare lines, pin the buttons to the bottom,
/// and never clip a real message or offer a touch target without a usable view.
fn fitted_bar(pen: &mut Pen<'_>, input: &Input<'_>, top_height: i32) -> Bar {
    let room = input.height.saturating_sub(top_height);
    let limit = (input.height.saturating_mul(2) / 5)
        .min(room.saturating_sub(pen.height(Role::Body).saturating_mul(3)));
    let margin = pen.px(MARGIN_DIP);
    let width = input.width.saturating_sub(2 * margin).max(1);
    let widest = widest_status(pen, input);
    let status = pen.lines(Role::Caption, &widest, width).len();
    let ack = input
        .view
        .blocks
        .iter()
        .any(|block| matches!(block, Block::Ack));
    let step = STEPS
        .iter()
        .filter(|&&step| {
            !input.view.blocked
                && (ack || step != text::ACK_FIRST)
                && (input.view.high || ![text::HOLD_EARLY, text::HOLD_NOW].contains(&step))
                && (input.bar.label == text::CONNECT || step != text::CONNECT_PICK)
        })
        .map(|step| pen.lines(Role::Bold, step.get(input.lang), width).len())
        .max()
        .unwrap_or(0);
    let full = bar(
        pen,
        input,
        BarSpace {
            status: status.max(2),
            step: step.max(2),
            compact_limit: None,
        },
    );
    if full.height <= limit {
        return full;
    }
    let compact = bar(
        pen,
        input,
        BarSpace {
            status,
            step,
            compact_limit: Some(limit),
        },
    );
    if compact.height <= limit {
        return compact;
    }
    unfold_hint(pen, input, margin, width)
}

fn unfold_hint(pen: &mut Pen<'_>, input: &Input<'_>, margin: i32, width: i32) -> Bar {
    let mut hint = Bar::default();
    for (line, _, _) in pen.lines(Role::Bold, text::UNFOLD.get(input.lang), width) {
        hint.items.push(Item::Text {
            x: margin,
            y: hint.height,
            role: Role::Bold,
            ink: Ink::WarnText,
            text: line,
            marks: Vec::new(),
        });
        hint.height = hint.height.saturating_add(pen.height(Role::Bold));
    }
    // Only rejection remains touchable, even if the fixed bands consume all
    // remaining space. Keep the button at the bottom of a very short window.
    let label = text::REJECT.get(input.lang);
    let lines = pen.lines(Role::Bold, label, width.saturating_sub(pen.px(16)).max(1));
    let height = pen.px(52).max(
        pen.height(Role::Bold)
            .saturating_mul(i32::try_from(lines.len()).unwrap_or(1))
            .saturating_add(pen.px(16)),
    );
    hint.height = hint
        .height
        .saturating_add(pen.px(8))
        .saturating_add(height)
        .min(input.height.max(0));
    let rect = Rect::new(
        margin,
        hint.height.saturating_sub(height).max(0),
        margin.saturating_add(width),
        hint.height,
    );
    button(pen, &mut hint.items, rect, label, Ink::Card, Ink::Text);
    hint.zones.push((rect, Hit::Reject));
    hint
}

/// The bottom bar (spec/04 §3.2 하단, spec/15 §8.1): the retry buttons when offered, the status
/// line, the next step (bold), and the buttons, `거부` at the bottom left where the thumb lands
/// first and `승인` opposite. Both sizes keep room for every step and the widest
/// status. Only the full size adds spare lines (2026-12-16, §8.5).
#[expect(
    clippy::too_many_lines,
    reason = "the bar's rows top to bottom in one pass"
)]
fn bar(pen: &mut Pen<'_>, input: &Input<'_>, space: BarSpace) -> Bar {
    let lang = input.lang;
    let mut bar = Bar::default();
    let margin = pen.px(MARGIN_DIP);
    let gap = pen.px(12);
    let width = input.width.saturating_sub(margin.saturating_mul(2)).max(1);
    let mut y = pen.px(10);
    // The retry buttons, when offered (Windows: in the band and the AI panel).
    let retry = input.view.band.as_ref().is_some_and(|band| band.retry);
    let ai_retry = input.ai.is_some_and(|ai| ai.retry);
    if retry || ai_retry {
        let row_h = pen.px(44);
        let half = width.saturating_sub(gap) / 2;
        let mut x = margin;
        for (show, label, hit) in [
            (retry, text::RETRY_SIMULATION.get(lang), Hit::Retry),
            (ai_retry, RETRY_LABEL.get(lang), Hit::AiRetry),
        ] {
            if !show {
                continue;
            }
            let lines = pen.lines(Role::Bold, label, half.saturating_sub(pen.px(16)).max(1));
            let count = i32::try_from(lines.len()).unwrap_or(1);
            let height = row_h.max(
                pen.height(Role::Bold)
                    .saturating_mul(count)
                    .saturating_add(pen.px(12)),
            );
            let rect = Rect::new(x, y, x.saturating_add(half), y.saturating_add(height));
            button(pen, &mut bar.items, rect, label, Ink::Card, Ink::Focus);
            bar.zones.push((rect, hit));
            x = rect.right.saturating_add(gap);
        }
        let tallest = bar
            .zones
            .iter()
            .map(|(rect, _)| rect.bottom)
            .max()
            .unwrap_or(y);
        y = tallest.saturating_add(pen.px(8));
    }
    // The status line(s).
    let (status, urgent) = status_line(input);
    let status_h = pen.height(Role::Caption);
    let mut at = 0_u32;
    let status_lines = if status.is_empty() {
        Vec::new()
    } else {
        pen.lines(Role::Caption, &status, width)
    };
    let mut used_status = 0_usize;
    for (line, _, _) in status_lines {
        let count = u32::try_from(line.chars().count()).unwrap_or(u32::MAX);
        let end = at.saturating_add(count);
        let marks = if urgent > at {
            vec![(0, urgent.min(end).saturating_sub(at), Ink::WarnText)]
        } else {
            Vec::new()
        };
        bar.items.push(Item::Text {
            x: margin,
            y,
            role: Role::Caption,
            ink: Ink::Muted,
            text: line,
            marks,
        });
        // A break consumed one space between the lines.
        at = end.saturating_add(1);
        y = y.saturating_add(status_h);
        used_status = used_status.saturating_add(1);
    }
    let keep_status = space.status;
    y = y.saturating_add(
        status_h
            .saturating_mul(i32::try_from(keep_status.saturating_sub(used_status)).unwrap_or(0)),
    );
    // The next step.
    y = y.saturating_add(pen.px(4));
    let step_h = pen.height(Role::Bold);
    let mut used_step = 0_usize;
    if let Some(step) = input.bar.step {
        for (line, _, _) in pen.lines(Role::Bold, step.get(lang), width) {
            bar.items.push(Item::Text {
                x: margin,
                y,
                role: Role::Bold,
                ink: Ink::Text,
                text: line,
                marks: Vec::new(),
            });
            y = y.saturating_add(step_h);
            used_step = used_step.saturating_add(1);
        }
    }
    let keep_step = space.step;
    y = y.saturating_add(
        step_h.saturating_mul(i32::try_from(keep_step.saturating_sub(used_step)).unwrap_or(0)),
    );
    // The buttons: `거부` bottom left, `승인` bottom right.
    y = y.saturating_add(pen.px(8));
    let half = width.saturating_sub(gap) / 2;
    let label_w = half.saturating_sub(pen.px(16)).max(1);
    let approve_label = input.bar.label.get(lang);
    let reject_label = text::REJECT.get(lang);
    let lines = pen
        .lines(Role::Bold, approve_label, label_w)
        .len()
        .max(pen.lines(Role::Bold, reject_label, label_w).len());
    let count = i32::try_from(lines).unwrap_or(1);
    let button_h = pen.px(52).max(
        pen.height(Role::Bold)
            .saturating_mul(count)
            .saturating_add(pen.px(16)),
    );
    if let Some(limit) = space.compact_limit {
        y = y.max(limit.saturating_sub(button_h).saturating_sub(pen.px(12)));
    }
    let reject = Rect::new(
        margin,
        y,
        margin.saturating_add(half),
        y.saturating_add(button_h),
    );
    let approve_left = input.width.saturating_sub(margin).saturating_sub(half);
    let approve = Rect::new(
        approve_left,
        y,
        approve_left.saturating_add(half),
        y.saturating_add(button_h),
    );
    button(
        pen,
        &mut bar.items,
        reject,
        reject_label,
        Ink::Card,
        Ink::Text,
    );
    let (fill, ink) = if input.bar.armed {
        (Ink::Primary, Ink::PrimaryText)
    } else {
        (Ink::Disabled, Ink::Muted)
    };
    button(pen, &mut bar.items, approve, approve_label, fill, ink);
    if let Some(held) = input.bar.held_ms {
        // The hold's progress: a strip along the button's bottom edge.
        let span = i64::from(approve.right.saturating_sub(approve.left));
        let done = i64::try_from(held.min(2_000)).unwrap_or(2_000);
        let wide = i32::try_from(span.saturating_mul(done) / 2_000).unwrap_or(0);
        let strip = pen.px(4);
        bar.items.push(Item::Shape {
            rect: Rect::new(
                approve.left,
                approve.bottom.saturating_sub(strip),
                approve.left.saturating_add(wide),
                approve.bottom,
            ),
            fill: Ink::Focus,
            line: Ink::Focus,
            radius: 0,
        });
    }
    bar.zones.push((reject, Hit::Reject));
    bar.zones.push((approve, Hit::Approve));
    bar.height = approve.bottom.saturating_add(pen.px(12));
    bar.space = Some(space);
    bar
}

/// A button: its box and its label centred, broken to its width.
fn button(pen: &mut Pen<'_>, items: &mut Vec<Item>, rect: Rect, label: &str, fill: Ink, ink: Ink) {
    let radius = pen.px(8);
    items.push(Item::Shape {
        rect,
        fill,
        line: if fill == Ink::Card {
            Ink::CardBorder
        } else {
            fill
        },
        radius,
    });
    let height = pen.height(Role::Bold);
    let width = rect.right.saturating_sub(rect.left);
    let lines = pen.lines(Role::Bold, label, width.saturating_sub(pen.px(16)).max(1));
    let count = i32::try_from(lines.len()).unwrap_or(1);
    let mut y = rect.top.saturating_add(
        rect.bottom
            .saturating_sub(rect.top)
            .saturating_sub(height.saturating_mul(count))
            .max(0)
            / 2,
    );
    for (line, line_w, _) in lines {
        items.push(Item::Text {
            x: rect
                .left
                .saturating_add(width.saturating_sub(line_w).max(0) / 2),
            y,
            role: Role::Bold,
            ink,
            text: line,
            marks: Vec::new(),
        });
        y = y.saturating_add(height);
    }
}
