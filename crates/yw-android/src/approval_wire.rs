//! The approval window's half of the Android wire (spec/15 §3.2, §8; 2026-11-28 A3-8, 주인 위임
//! 결정(2026-11-26) D11, D27): the facts Java's approval window sends through `call` and the
//! frames the shell hands it through `next`. Every `t` of this half starts with `a_`, which no
//! input of yw-engine's `wire` or of the secret windows (`s_`) does, so the screen host tries this
//! decoder first. Nothing here approves: a fact is raw (a touch's `MotionEvent` fields, a key, a
//! focus or lifecycle change, a 50 ms tick, a scroll position, the window's size and measured
//! widths), and only the input map `crate::approval_input` turns facts into approval inputs. Java
//! can set no gate fact but the window's size and density, the widths it measured, the scroll and
//! its focus (spec/15 §8.4, §18 60). No frame carries a secret or the request's bytes: a model
//! carries the display texts the approval shows (what Windows draws on A01) and their positions.
//!
//! Facts (strict yw-json, exactly these members, at most [`FACT_MAX`] bytes; `W` is the window,
//! the Activity instance Java counts up from 1 and never reuses, at most [`WIN_MAX`]):
//!
//! - `{"t":"a_ready","shown":S,"win":W,"w":PX,"h":PX,"dens":D,"font":F,"mono":M,"sdk":N,
//!   "patch":"…","adb":B,"adbw":B,"a11yn":N,"a11y":[…]}`: the window Java started for approval
//!   window `S` is attached (the second phase of the open, spec/15 §8.4): its content size in
//!   pixels, its density and font scale × 1 000, the width of `0` in the monospace role (pixels,
//!   rounded up), and the device facts it read for this open (spec/15 §8.2; 2026-11-28 A5-1, §8.3:
//!   and the accessibility services, `crate::interim::window_facts_of`; facts that do not parse
//!   leave the worst case);
//! - `{"t":"a_facts","win":W,<the six facts members>}` (2026-11-28 A5-1, spec/15 §8.2, §8.3): the
//!   window read its facts again (a setting behind them changed, or it came back to the front);
//! - `{"t":"a_metrics","win":W,"w":PX,"h":PX,"dens":D,"font":F,"mono":M}`: its size, density, font
//!   scale or posture changed (a display change, spec/15 §8.5);
//! - `{"t":"a_widths","win":W,"req":N,"h":PX,"w":[…]}`: the answer to `a_chars` `N`: the role's
//!   line height and each asked code point's advance in pixels (rounded up), in the order asked;
//! - `{"t":"a_touch","win":W,"rev":R,"generic":B,"a":A,"p":P,"s":[[X,Y,T],…],"down":T,"sent":T,"scroll":Y,
//!   "flags":F,"src":S,"tool":K,"focus":B}`: one `MotionEvent` (`crate::approval_input::Touch`:
//!   the drawn revision, whether delivered by `dispatchGenericMotionEvent`,
//!   `getActionMasked()`, the pointer count, the batched samples with their
//!   event times oldest first, `getDownTime()`, the uptime it was sent at, the content's scroll,
//!   `getFlags()`, `getSource()`, `getToolType(0)`, `hasWindowFocus()`);
//! - `{"t":"a_key","win":W,"code":C,"down":B,"rep":N,"at":T,"sent":T}`: one `KeyEvent`;
//! - `{"t":"a_life","win":W,"e":"resume"|"pause"|"focus"|"blur"}`: `onResume`, `onPause`,
//!   `onWindowFocusChanged(true|false)` (Java sends its state right after `a_ready`, never
//!   before);
//! - `{"t":"a_tick","win":W,"at":T,"sent":T}`: the window's 50 ms timer ran;
//! - `{"t":"a_scroll","win":W,"rev":R,"y":Y}`: revision `R` is drawn scrolled to `Y` (after every
//!   model and every scroll);
//! - `{"t":"a_back","win":W}`: the system Back;
//! - `{"t":"a_present","win":W,"e":"on"|"off"|"fail"}` (2026-12-03 A3-13f, spec/15 §8.2, §18 93):
//!   the window's trusted-presentation listener (API 35+) says it is shown whole, no longer is, or
//!   could not be registered (`crate::presentation`);
//! - `{"t":"a_gone","shown":S,"win":W}`: the window is destroyed.
//! - `{"t":"a_capture","win":W,"e":"shot"|"rec_on"|"rec_off"}` (2026-12-04 A5-6, spec/15 §9.1):
//!   the system's screenshot or recording callback (`crate::capture`): a band, a warning only.
//!
//! Frames: `{"t":"a_open","shown":S}` (start the approval window for `S`),
//! `{"t":"a_close","shown":S}` (close every window of `S`), `{"t":"a_close_win","win":W}` (close
//! that instance: a ready the host did not take, or any fact of a window it does not know),
//! `{"t":"a_keep","wins":[{"shown":S,"win":W},…]}` (the resync: Java closes every approval window
//! not named; `W` 0 keeps any instance of an asked `S`), `{"t":"a_chars","win":W,"req":N,
//! "role":"…","chars":"…"}` (measure these code points of one role), the window's model
//! `a_model` and its bar `a_bar` ([`model_frame`], [`bar_frame`]). Platform-neutral: the gate's
//! Windows build tests it; Java's approval window (A3-10) pins the same bytes in its JVM tests.
#![forbid(unsafe_code)]

use yw_engine::protection::DeviceFacts;
use yw_json::{Number, Object, Value};

use crate::approval_host::layout::{Fonts, Ink, Item, Role};
use crate::approval_input::{Key, Life, MAX_SAMPLES, Rect, Sample, Stamp, Touch};
use crate::capture::Signal;
use crate::presentation::Report;

/// The longest fact read.
pub const FACT_MAX: usize = 16 * 1_024;
/// The largest window id (Java's instance count).
pub const WIN_MAX: u32 = 0x7F_FFFF;
/// The most code points one `a_chars` asks (and one `a_widths` answers).
pub const ASK_MAX: usize = 1_024;
/// The largest advance or line height taken, in pixels.
pub const WIDTH_MAX: i32 = 4_096;
/// The largest window side taken, in pixels.
pub const SIDE_MAX: i32 = 100_000;

/// How every fact of this half begins.
const HEAD: &[u8] = b"{\"t\":\"a_";

/// A window's display facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Metrics {
    /// Content width, pixels.
    pub width: i32,
    /// Content height, pixels.
    pub height: i32,
    /// Density × 1 000 (100–10 000).
    pub density: u32,
    /// Font scale × 1 000 (100–10 000).
    pub font: u32,
    /// The monospace `0`'s advance, pixels.
    pub mono: i32,
}

/// One fact of an approval window (module doc).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fact {
    /// The window started for `shown` is attached.
    Ready {
        /// The approval window it was started for (`ShownId`).
        shown: u64,
        /// The instance.
        win: u32,
        /// Its display facts.
        metrics: Metrics,
        /// The device facts read for this open (`None`: the worst case).
        facts: Option<DeviceFacts>,
    },
    /// The display facts changed.
    Metrics {
        /// The instance.
        win: u32,
        /// The new facts.
        metrics: Metrics,
    },
    /// Measured widths.
    Widths {
        /// The instance.
        win: u32,
        /// The `a_chars` answered.
        req: u64,
        /// The role's line height.
        height: i32,
        /// The advances, in the order asked.
        widths: Vec<i32>,
    },
    /// A touch.
    Touch {
        /// The instance.
        win: u32,
        /// Its fields.
        touch: Touch,
    },
    /// A key.
    Key {
        /// The instance.
        win: u32,
        /// Its fields.
        key: Key,
    },
    /// A focus or lifecycle change.
    Life {
        /// The instance.
        win: u32,
        /// What changed.
        life: Life,
    },
    /// The 50 ms timer ran.
    Tick {
        /// The instance.
        win: u32,
        /// Its times.
        stamp: Stamp,
    },
    /// A revision drawn at a scroll position.
    Scroll {
        /// The instance.
        win: u32,
        /// The revision.
        rev: u64,
        /// The scroll.
        y: i32,
    },
    /// The system Back.
    Back {
        /// The instance.
        win: u32,
    },
    /// The window is destroyed.
    Gone {
        /// The approval window it was started for.
        shown: u64,
        /// The instance.
        win: u32,
    },
    /// The window read its device facts again (2026-11-28 A5-1).
    Facts {
        /// The instance.
        win: u32,
        /// The facts (`None`: the worst case).
        facts: Option<DeviceFacts>,
    },
    /// The window's trusted-presentation listener reported (2026-12-03 A3-13f).
    Present {
        /// The instance.
        win: u32,
        /// What it said.
        report: Report,
    },
    /// A capture signal (2026-12-04 A5-6).
    Capture {
        /// The instance.
        win: u32,
        /// What the system said.
        signal: Signal,
    },
}

impl Fact {
    /// The instance the fact names.
    #[must_use]
    pub const fn win(&self) -> u32 {
        match self {
            Self::Ready { win, .. }
            | Self::Metrics { win, .. }
            | Self::Widths { win, .. }
            | Self::Touch { win, .. }
            | Self::Key { win, .. }
            | Self::Life { win, .. }
            | Self::Tick { win, .. }
            | Self::Scroll { win, .. }
            | Self::Back { win }
            | Self::Gone { win, .. }
            | Self::Facts { win, .. }
            | Self::Present { win, .. }
            | Self::Capture { win, .. } => *win,
        }
    }

    /// Whether the fact is the user's own (a touch, a key, Back) and so restarts the idle clock
    /// (spec/04 §5.1): a window's ready, size, widths, focus, tick, scroll or end is not.
    #[must_use]
    pub const fn is_user_input(&self) -> bool {
        matches!(
            self,
            Self::Touch { .. } | Self::Key { .. } | Self::Back { .. }
        )
    }
}

/// Whether `bytes` say they are an approval window's fact (they begin with `{"t":"a_`), whether
/// or not [`decode`] takes them.
#[must_use]
pub fn is_approval_fact(bytes: &[u8]) -> bool {
    bytes.starts_with(HEAD)
}

fn u64_of(object: &Object, key: &str) -> Option<u64> {
    object.get(key)?.as_number()?.as_u64()
}

fn i32_of(object: &Object, key: &str) -> Option<i32> {
    i32::try_from(object.get(key)?.as_number()?.as_i64()?).ok()
}

fn bool_of(object: &Object, key: &str) -> Option<bool> {
    object.get(key)?.as_bool()
}

fn win_of(object: &Object) -> Option<u32> {
    let win = u32::try_from(u64_of(object, "win")?).ok()?;
    (1..=WIN_MAX).contains(&win).then_some(win)
}

fn metrics_of(object: &Object) -> Option<Metrics> {
    let side = |key: &str| i32_of(object, key).filter(|value| (1..=SIDE_MAX).contains(value));
    let scale = |key: &str| {
        u64_of(object, key)
            .and_then(|value| u32::try_from(value).ok())
            .filter(|value| (100..=10_000).contains(value))
    };
    Some(Metrics {
        width: side("w")?,
        height: side("h")?,
        density: scale("dens")?,
        font: scale("font")?,
        mono: i32_of(object, "mono").filter(|value| (1..=WIDTH_MAX).contains(value))?,
    })
}

fn sample_of(value: &Value) -> Option<Sample> {
    let parts = value.as_array()?;
    let [x, y, at] = parts else {
        return None;
    };
    Some(Sample {
        x: i32::try_from(x.as_number()?.as_i64()?).ok()?,
        y: i32::try_from(y.as_number()?.as_i64()?).ok()?,
        event_ms: at.as_number()?.as_u64()?,
    })
}

fn touch_of(object: &Object) -> Option<Touch> {
    let samples = object.get("s")?.as_array()?;
    if samples.len() > MAX_SAMPLES {
        return None;
    }
    Some(Touch {
        rev: u64_of(object, "rev")?,
        generic: bool_of(object, "generic")?,
        action: i32_of(object, "a").filter(|action| (0..=255).contains(action))?,
        pointers: u8::try_from(u64_of(object, "p")?).ok()?,
        samples: samples.iter().map(sample_of).collect::<Option<Vec<_>>>()?,
        down_ms: u64_of(object, "down")?,
        sent_ms: u64_of(object, "sent")?,
        scroll: i32_of(object, "scroll").filter(|scroll| *scroll >= 0)?,
        flags: u32::try_from(u64_of(object, "flags")?).ok()?,
        source: u32::try_from(u64_of(object, "src")?).ok()?,
        tool: u8::try_from(u64_of(object, "tool")?).ok()?,
        focus: bool_of(object, "focus")?,
    })
}

/// One approval window's fact (module doc); `None` for anything else, a member too many or too
/// few, or a value out of range.
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "one strict arm per fact kind (2026-12-04 A5-6: a_capture made it 101)"
)]
pub fn decode(bytes: &[u8]) -> Option<Fact> {
    if bytes.len() > FACT_MAX || !is_approval_fact(bytes) {
        return None;
    }
    let limits = yw_json::Limits {
        max_bytes: FACT_MAX,
        max_depth: 3,
        max_nodes: 2_200,
        max_items: 2_200,
    };
    let value = yw_json::parse(bytes, &limits).ok()?;
    let object = value.as_object()?;
    let members = object.len();
    match object.get("t")?.as_str()? {
        "a_ready" if members == 14 => Some(Fact::Ready {
            shown: u64_of(object, "shown")?,
            win: win_of(object)?,
            metrics: metrics_of(object)?,
            facts: crate::interim::window_facts_of(object),
        }),
        "a_facts" if members == 8 => Some(Fact::Facts {
            win: win_of(object)?,
            facts: crate::interim::window_facts_of(object),
        }),
        "a_metrics" if members == 7 => Some(Fact::Metrics {
            win: win_of(object)?,
            metrics: metrics_of(object)?,
        }),
        "a_widths" if members == 5 => {
            let widths = object.get("w")?.as_array()?;
            if widths.len() > ASK_MAX {
                return None;
            }
            Some(Fact::Widths {
                win: win_of(object)?,
                req: u64_of(object, "req").filter(|req| *req > 0)?,
                height: i32_of(object, "h").filter(|height| (1..=WIDTH_MAX).contains(height))?,
                widths: widths
                    .iter()
                    .map(|width| {
                        i32::try_from(width.as_number()?.as_i64()?)
                            .ok()
                            .filter(|width| (0..=WIDTH_MAX).contains(width))
                    })
                    .collect::<Option<Vec<_>>>()?,
            })
        }
        "a_touch" if members == 14 => Some(Fact::Touch {
            win: win_of(object)?,
            touch: touch_of(object)?,
        }),
        "a_key" if members == 7 => Some(Fact::Key {
            win: win_of(object)?,
            key: Key {
                code: i32_of(object, "code")?,
                down: bool_of(object, "down")?,
                repeat: u32::try_from(u64_of(object, "rep")?).ok()?,
                stamp: Stamp {
                    event_ms: u64_of(object, "at")?,
                    sent_ms: u64_of(object, "sent")?,
                },
            },
        }),
        "a_life" if members == 3 => Some(Fact::Life {
            win: win_of(object)?,
            life: match object.get("e")?.as_str()? {
                "resume" => Life::Resumed,
                "pause" => Life::Paused,
                "focus" => Life::FocusGained,
                "blur" => Life::FocusLost,
                _ => return None,
            },
        }),
        "a_tick" if members == 4 => Some(Fact::Tick {
            win: win_of(object)?,
            stamp: Stamp {
                event_ms: u64_of(object, "at")?,
                sent_ms: u64_of(object, "sent")?,
            },
        }),
        "a_scroll" if members == 4 => Some(Fact::Scroll {
            win: win_of(object)?,
            rev: u64_of(object, "rev")?,
            y: i32_of(object, "y").filter(|y| *y >= 0)?,
        }),
        "a_present" if members == 3 => Some(Fact::Present {
            win: win_of(object)?,
            report: Report::of_word(object.get("e")?.as_str()?)?,
        }),
        "a_capture" if members == 3 => Some(Fact::Capture {
            win: win_of(object)?,
            signal: Signal::of_word(object.get("e")?.as_str()?)?,
        }),
        "a_back" if members == 2 => Some(Fact::Back {
            win: win_of(object)?,
        }),
        "a_gone" if members == 3 => Some(Fact::Gone {
            shown: u64_of(object, "shown")?,
            win: win_of(object)?,
        }),
        _ => None,
    }
}

fn text(value: &str) -> Value {
    Value::String(value.to_owned())
}

fn number(value: u64) -> Value {
    Value::Number(Number::from_u64(value))
}

/// A signed integer (a negative one is written with its sign).
fn int(value: i64) -> Value {
    Number::from_literal(&value.to_string()).map_or(Value::Null, Value::Number)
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

fn frame(members: Vec<(&str, Value)>) -> Vec<u8> {
    yw_json::to_vec(&object(members))
}

/// `{"t":"a_open","shown":S}`.
#[must_use]
pub fn open_frame(shown: u64) -> Vec<u8> {
    frame(vec![("t", text("a_open")), ("shown", number(shown))])
}

/// `{"t":"a_close","shown":S}`.
#[must_use]
pub fn close_frame(shown: u64) -> Vec<u8> {
    frame(vec![("t", text("a_close")), ("shown", number(shown))])
}

/// `{"t":"a_close_win","win":W}`.
#[must_use]
pub fn close_win_frame(win: u32) -> Vec<u8> {
    frame(vec![
        ("t", text("a_close_win")),
        ("win", number(u64::from(win))),
    ])
}

/// `{"t":"a_keep","wins":[{"shown":S,"win":W},…]}`.
#[must_use]
pub fn keep_frame(wins: &[(u64, u32)]) -> Vec<u8> {
    let wins = wins
        .iter()
        .map(|&(shown, win)| {
            object(vec![
                ("shown", number(shown)),
                ("win", number(u64::from(win))),
            ])
        })
        .collect();
    frame(vec![("t", text("a_keep")), ("wins", Value::Array(wins))])
}

/// `{"t":"a_chars","win":W,"req":N,"role":"…","chars":"…"}`.
#[must_use]
pub fn chars_frame(win: u32, req: u64, role: Role, chars: &[char]) -> Vec<u8> {
    let chars: String = chars.iter().collect();
    frame(vec![
        ("t", text("a_chars")),
        ("win", number(u64::from(win))),
        ("req", number(req)),
        ("role", text(role.word())),
        ("chars", text(&chars)),
    ])
}

fn rect_value(rect: Rect) -> Value {
    Value::Array(vec![
        int(i64::from(rect.left)),
        int(i64::from(rect.top)),
        int(i64::from(rect.right)),
        int(i64::from(rect.bottom)),
    ])
}

/// One item: `{"k":"text","x":X,"y":Y,"r":"role","c":"ink","s":"…","m":[[A,B,"ink"],…]}` or
/// `{"k":"box","b":[L,T,R,B],"f":"ink","l":"ink","rad":N}`.
fn item_value(item: &Item) -> Value {
    match item {
        Item::Text {
            x,
            y,
            role,
            ink,
            text: line,
            marks,
        } => object(vec![
            ("k", text("text")),
            ("x", int(i64::from(*x))),
            ("y", int(i64::from(*y))),
            ("r", text(role.word())),
            ("c", text(ink.word())),
            ("s", text(line)),
            (
                "m",
                Value::Array(
                    marks
                        .iter()
                        .map(|(start, end, ink)| {
                            Value::Array(vec![
                                number(u64::from(*start)),
                                number(u64::from(*end)),
                                text(ink.word()),
                            ])
                        })
                        .collect(),
                ),
            ),
        ]),
        Item::Shape {
            rect,
            fill,
            line,
            radius,
        } => object(vec![
            ("k", text("box")),
            ("b", rect_value(*rect)),
            ("f", text(fill.word())),
            ("l", text(line.word())),
            ("rad", int(i64::from(*radius))),
        ]),
    }
}

/// The items as a JSON array (what the host compares to know whether a part changed).
#[must_use]
pub fn items_value(items: &[Item]) -> Value {
    Value::Array(items.iter().map(item_value).collect())
}

/// The font tables: `[{"r":"role","h":H,"cp":[…],"w":[…]},…]`.
fn fonts_value(fonts: &Fonts) -> Value {
    Value::Array(
        fonts
            .tables()
            .map(|(role, table)| {
                object(vec![
                    ("r", text(role.word())),
                    ("h", int(i64::from(table.height))),
                    (
                        "cp",
                        Value::Array(
                            table
                                .widths
                                .keys()
                                .map(|character| number(u64::from(u32::from(*character))))
                                .collect(),
                        ),
                    ),
                    (
                        "w",
                        Value::Array(
                            table
                                .widths
                                .values()
                                .map(|width| int(i64::from(*width)))
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect(),
    )
}

/// What one model draws (window coordinates but `items`, which are content coordinates: from the
/// viewport's top left, scrolled).
#[derive(Debug)]
pub struct ModelParts<'a> {
    /// The window.
    pub win: u32,
    /// The revision (touches and scroll reports name it).
    pub rev: u64,
    /// The font tables Java positions every code point from.
    pub fonts: &'a Fonts,
    /// The warning bands.
    pub top: &'a Value,
    /// The content's visible box.
    pub viewport: Rect,
    /// The content's height.
    pub content_height: i32,
    /// The content.
    pub items: &'a Value,
    /// The bar.
    pub bar: &'a Value,
    /// The `거부` button's rectangle in window pixels (2026-12-04 A5-6, spec/15 §9.1): the only
    /// node a screen reader may act on (Java's `A11yNodes`); `None` while none is drawn.
    pub reject: Option<Rect>,
}

/// `{"t":"a_model","win":W,"rev":R,"fonts":[…],"top":[…],"view":[L,T,R,B],"content":H,
/// "items":[…],"bar":[…],"reject":[L,T,R,B],"focus":"reject"}`: Java draws `top` and `bar` at their window
/// coordinates and `items` inside `view` scrolled, each text's code point `i` at its `x` plus the
/// advances of the code points before it from `fonts` (module doc of
/// `crate::approval_host::layout`); the first focus is `거부` (spec/15 §8.1). An empty model (no
/// items, no bar) is a window waiting for its widths. 2026-12-04 A5-6 (spec/15 §9.1): `reject`
/// is the `거부` button's rectangle (all zero while none is drawn), the one virtual node Java
/// gives an action (a screen reader's click on it is the Back key, `a_back`).
#[must_use]
pub fn model_frame(parts: &ModelParts<'_>) -> Vec<u8> {
    frame(vec![
        ("t", text("a_model")),
        ("win", number(u64::from(parts.win))),
        ("rev", number(parts.rev)),
        ("fonts", fonts_value(parts.fonts)),
        ("top", parts.top.clone()),
        ("view", rect_value(parts.viewport)),
        ("content", int(i64::from(parts.content_height))),
        ("items", parts.items.clone()),
        ("bar", parts.bar.clone()),
        (
            "reject",
            rect_value(parts.reject.unwrap_or(Rect::new(0, 0, 0, 0))),
        ),
        ("focus", text("reject")),
    ])
}

/// `{"t":"a_bar","win":W,"rev":R,"bar":[…]}`: only the bar of revision `R` changed (the
/// countdown, a hold's progress, the next step); its texts use the model's font tables.
#[must_use]
pub fn bar_frame(win: u32, rev: u64, bar: &Value) -> Vec<u8> {
    frame(vec![
        ("t", text("a_bar")),
        ("win", number(u64::from(win))),
        ("rev", number(rev)),
        ("bar", bar.clone()),
    ])
}

/// Every ink, so that a test can pin the words Java maps.
#[must_use]
pub const fn ink_words() -> [&'static str; 22] {
    [
        Ink::Text.word(),
        Ink::Muted.word(),
        Ink::InfoText.word(),
        Ink::InfoBg.word(),
        Ink::InfoAccent.word(),
        Ink::Card.word(),
        Ink::CardBorder.word(),
        Ink::DangerBg.word(),
        Ink::DangerText.word(),
        Ink::DangerAccent.word(),
        Ink::WarnBg.word(),
        Ink::WarnText.word(),
        Ink::WarnAccent.word(),
        Ink::BlockedBg.word(),
        Ink::BlockedText.word(),
        Ink::Focus.word(),
        Ink::PrimaryText.word(),
        Ink::Escape.word(),
        Ink::AiBg.word(),
        Ink::Primary.word(),
        Ink::Disabled.word(),
        Ink::Bg.word(),
    ]
}

#[cfg(test)]
mod tests;
