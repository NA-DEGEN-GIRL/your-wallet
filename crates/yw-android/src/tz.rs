//! The local time of the Android screens (spec/15 §3.2; 2026-11-27 A3-3b): the offset table Java
//! pushes, and the answer of `ScreenFacts::local_wall_ms` from it.
//!
//! Rust never calls Java (spec/15 §3.2), so the screens cannot ask the platform for the offset of
//! an instant while they are built. Instead Java sends the shell input
//!
//! `{"t":"tz","from":F,"until":U,"base":B,"tr":[[T1,O1],[T2,O2],…]}`
//!
//! at the start, on every `onStart` of the main Activity and on `ACTION_TIMEZONE_CHANGED`: the
//! zone's offsets for the Unix seconds `F ≤ s < U` — `B` from `F`, then `Oi` from `Ti` (all
//! integers, offsets in seconds east of UTC). No text: no zone name, no abbreviation. Java builds
//! it from `java.time.zone.ZoneRules` (`dev.yw.app.TimeZones`): `F` is 1 January (UTC) forty years
//! before the current year and `U` 1 January six years after it, so the table changes only when
//! the zone or the year does; at most [`ENTRIES_MAX`] transitions (Java ends the coverage before
//! the first one it leaves out). `{"t":"tz"}` says Java could not read the zone.
//!
//! Strict (yw-json, exactly these members, at most [`INPUT_MAX`] bytes): every time in
//! `0..=`[`TIME_MAX`], `F < U`, the transitions strictly increasing and inside `F < Ti < U`,
//! every offset within ±[`OFFSET_MAX`] (Java's `ZoneOffset` range). Anything else is refused.
//!
//! The answer is never a guess: with no table, after `{"t":"tz"}`, after a refused input (it
//! replaces the table that was there: an unreadable table never leaves the old zone's offsets
//! on screen), and for an instant outside `[F, U)`, it is `None`, and the screens show UTC with
//! its suffix (yw-engine `screen::facts::ScreenFacts::local_wall_ms`). Windows answers with
//! `FileTimeToLocalFileTime`, which applies the offset in force *now* to every instant; Android
//! applies the offset of the instant itself (a summer time shown in winter keeps its summer
//! offset).
#![forbid(unsafe_code)]

/// How every table input begins (the member `t` first; Java writes the members in order).
pub const HEAD: &[u8] = br#"{"t":"tz","#;

/// The input of a zone Java could not read: no table, the screens show UTC.
pub const NONE: &[u8] = br#"{"t":"tz"}"#;

/// The most transitions a table holds.
pub const ENTRIES_MAX: usize = 256;

/// The longest table input read (the screen inputs' bound, yw-engine `wire::INPUT_MAX`).
pub const INPUT_MAX: usize = yw_engine::wire::INPUT_MAX;

/// The largest time of a table: 3000-01-01T00:00:00Z in Unix seconds.
pub const TIME_MAX: u64 = 32_503_680_000;

/// The largest offset either way, in seconds (18 hours, Java's `ZoneOffset` bound).
pub const OFFSET_MAX: i64 = 18 * 3_600;

/// The offsets of one zone over a span of time (module doc).
#[derive(Clone, PartialEq, Eq)]
pub struct TzTable {
    /// The first covered Unix second.
    from: u64,
    /// The first Unix second no longer covered.
    until: u64,
    /// The offset (seconds east of UTC) from `from` to the first transition.
    base: i32,
    /// `(start, offset)`: the offset from `start` on, strictly increasing starts.
    transitions: Vec<(u64, i32)>,
}

impl core::fmt::Debug for TzTable {
    /// Counts only: a zone's offsets say roughly where the phone is.
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("TzTable")
            .field("transitions", &self.transitions.len())
            .finish_non_exhaustive()
    }
}

/// Why a table input was refused (the word of the `tz.refused` log line).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TzRefusal {
    /// Not strict yw-json, too long, or not an object.
    Json,
    /// Other members, or a member of the wrong kind.
    Shape,
    /// A time or offset out of its range, or `from` not before `until`.
    Range,
    /// The transitions are not strictly increasing inside the coverage.
    Order,
    /// More than [`ENTRIES_MAX`] transitions.
    TooMany,
}

impl TzRefusal {
    /// The word of the log line.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Shape => "shape",
            Self::Range => "range",
            Self::Order => "order",
            Self::TooMany => "too_many",
        }
    }
}

/// Whether `input` is a table input (the shell's own, tried before the engine's wire inputs).
#[must_use]
pub fn is_tz_input(input: &[u8]) -> bool {
    input == NONE || input.starts_with(HEAD)
}

/// The table of a table input: `Ok(None)` for [`NONE`], `Ok(Some(_))` for a table that follows
/// every rule of the module doc.
///
/// # Errors
///
/// [`TzRefusal`] for anything else.
pub fn decode(input: &[u8]) -> Result<Option<TzTable>, TzRefusal> {
    if input == NONE {
        return Ok(None);
    }
    if input.len() > INPUT_MAX {
        return Err(TzRefusal::Json);
    }
    let limits = yw_json::Limits {
        max_bytes: INPUT_MAX,
        max_depth: 3,
        max_nodes: 4_096,
        max_items: 2_048,
    };
    let value = yw_json::parse(input, &limits).map_err(|_| TzRefusal::Json)?;
    let object = value.as_object().ok_or(TzRefusal::Json)?;
    if object.len() != 5 || object.get("t").and_then(yw_json::Value::as_str) != Some("tz") {
        return Err(TzRefusal::Shape);
    }
    let from = time(object.get("from"))?;
    let until = time(object.get("until"))?;
    let base = offset(object.get("base"))?;
    if from >= until {
        return Err(TzRefusal::Range);
    }
    let list = object
        .get("tr")
        .and_then(yw_json::Value::as_array)
        .ok_or(TzRefusal::Shape)?;
    if list.len() > ENTRIES_MAX {
        return Err(TzRefusal::TooMany);
    }
    let mut transitions = Vec::with_capacity(list.len());
    let mut previous = from;
    for entry in list {
        let pair = entry.as_array().ok_or(TzRefusal::Shape)?;
        let [start, shift] = pair else {
            return Err(TzRefusal::Shape);
        };
        let start = time(Some(start))?;
        let shift = offset(Some(shift))?;
        if start <= previous || start >= until {
            return Err(TzRefusal::Order);
        }
        previous = start;
        transitions.push((start, shift));
    }
    Ok(Some(TzTable {
        from,
        until,
        base,
        transitions,
    }))
}

/// A time member: an integer in `0..=TIME_MAX`.
fn time(value: Option<&yw_json::Value>) -> Result<u64, TzRefusal> {
    let number = value
        .and_then(yw_json::Value::as_number)
        .ok_or(TzRefusal::Shape)?;
    if !number.is_integer() {
        return Err(TzRefusal::Shape);
    }
    match number.as_u64() {
        Some(seconds) if seconds <= TIME_MAX => Ok(seconds),
        _ => Err(TzRefusal::Range),
    }
}

/// An offset member: an integer within ±`OFFSET_MAX`.
fn offset(value: Option<&yw_json::Value>) -> Result<i32, TzRefusal> {
    let number = value
        .and_then(yw_json::Value::as_number)
        .ok_or(TzRefusal::Shape)?;
    if !number.is_integer() {
        return Err(TzRefusal::Shape);
    }
    // 2026-11-27 (A3-3b review): a range test, never `abs()`: `i64::MIN.abs()` overflows, and
    // with `overflow-checks` and `panic = "abort"` a table offset of -9223372036854775808 ended
    // the process inside `call` instead of being refused.
    match number.as_i64() {
        Some(seconds) if (-OFFSET_MAX..=OFFSET_MAX).contains(&seconds) => {
            i32::try_from(seconds).map_err(|_| TzRefusal::Range)
        }
        _ => Err(TzRefusal::Range),
    }
}

impl TzTable {
    /// The offset in seconds east of UTC at the Unix second `seconds`; `None` outside the
    /// coverage.
    #[must_use]
    pub fn offset_at(&self, seconds: u64) -> Option<i32> {
        if seconds < self.from || seconds >= self.until {
            return None;
        }
        let after = self
            .transitions
            .partition_point(|&(start, _)| start <= seconds);
        Some(match after.checked_sub(1) {
            Some(index) => self
                .transitions
                .get(index)
                .map_or(self.base, |entry| entry.1),
            None => self.base,
        })
    }

    /// `unix_ms` as local wall-clock milliseconds (`None` outside the coverage, or when the local
    /// time would be before 1970).
    #[must_use]
    pub fn local_wall_ms(&self, unix_ms: u64) -> Option<u64> {
        let shift = self.offset_at(unix_ms / 1_000)?;
        let shift_ms = i64::from(shift).checked_mul(1_000)?;
        if shift_ms >= 0 {
            unix_ms.checked_add(shift_ms.unsigned_abs())
        } else {
            unix_ms.checked_sub(shift_ms.unsigned_abs())
        }
    }

    /// The table input of this table, as Java writes it (tests and the fuzz-lite target: a decoded
    /// table encodes back to the bytes it came from).
    #[must_use]
    pub fn to_input(&self) -> Vec<u8> {
        let list: Vec<String> = self
            .transitions
            .iter()
            .map(|(start, shift)| format!("[{start},{shift}]"))
            .collect();
        format!(
            r#"{{"t":"tz","from":{},"until":{},"base":{},"tr":[{}]}}"#,
            self.from,
            self.until,
            self.base,
            list.join(",")
        )
        .into_bytes()
    }

    /// The first covered Unix second and the first one no longer covered.
    #[must_use]
    pub const fn coverage(&self) -> (u64, u64) {
        (self.from, self.until)
    }

    /// The number of transitions (tests).
    #[must_use]
    pub fn len(&self) -> usize {
        self.transitions.len()
    }

    /// Whether the table has no transition (a fixed offset).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.transitions.is_empty()
    }
}

#[cfg(test)]
mod tests;
