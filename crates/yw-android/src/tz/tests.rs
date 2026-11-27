//! The offset table's codec and answers (2026-11-27 A3-3b, spec/15 §3.2).

use super::{ENTRIES_MAX, INPUT_MAX, NONE, TIME_MAX, TzRefusal, TzTable, decode, is_tz_input};

/// The bytes Java's `TimeZones.input` builds for a zone fixed at UTC+9 in 2026 (JVM test
/// `timeZoneInput` pins the same string).
const FIXED_2026: &str = r#"{"t":"tz","from":504921600,"until":1956528000,"base":32400,"tr":[]}"#;

/// 1986-01-01, 2032-01-01 and the 2026/2027 summer-time edges of Central Europe, in Unix seconds.
const FROM: u64 = 504_921_600;
const UNTIL: u64 = 1_956_528_000;
const SUMMER_2026: u64 = 1_774_746_000;
const WINTER_2026: u64 = 1_792_890_000;
const SUMMER_2027: u64 = 1_806_195_600;
const WINTER_2027: u64 = 1_824_944_400;

fn berlin() -> String {
    format!(
        r#"{{"t":"tz","from":{FROM},"until":{UNTIL},"base":3600,"tr":[[{SUMMER_2026},7200],[{WINTER_2026},3600],[{SUMMER_2027},7200],[{WINTER_2027},3600]]}}"#
    )
}

fn table(input: &str) -> TzTable {
    decode(input.as_bytes()).unwrap().unwrap()
}

#[test]
fn the_fixed_zone_is_the_java_bytes() {
    assert!(is_tz_input(FIXED_2026.as_bytes()));
    let table = table(FIXED_2026);
    assert!(table.is_empty());
    let noon = 1_795_780_800_000; // 2026-11-27T12:00:00Z
    assert_eq!(table.local_wall_ms(noon), Some(noon + 9 * 3_600_000));
    assert_eq!(table.offset_at(FROM), Some(32_400));
    assert_eq!(table.offset_at(UNTIL - 1), Some(32_400));
}

#[test]
fn no_table_and_no_zone() {
    assert!(is_tz_input(NONE));
    assert_eq!(decode(NONE), Ok(None));
    assert!(!is_tz_input(br#"{"t":"tick"}"#));
    assert!(!is_tz_input(br#"{"t":"tz" }"#));
    assert!(!is_tz_input(br#"{"t":"tzz"}"#));
}

/// The summer-time jump: the second before the transition has the old offset, the transition's
/// own second the new one, in both directions (the 01:59 → 03:00 and 02:59 → 02:00 local edges).
#[test]
fn a_summer_time_jump_changes_the_offset_at_its_second() {
    let table = table(&berlin());
    assert_eq!(table.len(), 4);
    assert_eq!(table.offset_at(SUMMER_2027 - 1), Some(3_600));
    assert_eq!(table.offset_at(SUMMER_2027), Some(7_200));
    assert_eq!(table.offset_at(WINTER_2027 - 1), Some(7_200));
    assert_eq!(table.offset_at(WINTER_2027), Some(3_600));
    // 00:59:59.999Z is 01:59:59.999 local; 01:00:00.000Z is 03:00:00.000 local.
    let before = SUMMER_2027 * 1_000 - 1;
    let after = SUMMER_2027 * 1_000;
    assert_eq!(table.local_wall_ms(before), Some(before + 3_600_000));
    assert_eq!(table.local_wall_ms(after), Some(after + 7_200_000));
    // Before the first transition: the base; a time in the summer of 2026 keeps its own offset.
    assert_eq!(table.offset_at(SUMMER_2026 - 1), Some(3_600));
    assert_eq!(table.offset_at(SUMMER_2026 + 86_400 * 90), Some(7_200));
    assert_eq!(table.offset_at(FROM), Some(3_600));
}

/// Outside the coverage the answer is no answer (UTC with its suffix), never a guessed offset.
#[test]
fn edge_dates() {
    let table = table(&berlin());
    assert_eq!(table.offset_at(FROM - 1), None);
    assert_eq!(table.offset_at(UNTIL), None);
    assert_eq!(table.offset_at(UNTIL - 1), Some(3_600));
    assert_eq!(table.local_wall_ms(FROM * 1_000 - 1), None);
    assert_eq!(table.local_wall_ms(UNTIL * 1_000), None);
    assert_eq!(table.local_wall_ms(u64::MAX), None);
    assert_eq!(table.local_wall_ms(0), None);
    // A west zone from 1970: the first hour would be before 1970 locally.
    let west = table_of(0, 10_000, -3_600, &[]);
    assert_eq!(west.local_wall_ms(0), None);
    assert_eq!(west.local_wall_ms(3_599_999), None);
    assert_eq!(west.local_wall_ms(3_600_000), Some(0));
    // The widest offsets and the last time.
    let east = table_of(TIME_MAX - 1, TIME_MAX, 64_800, &[]);
    assert_eq!(
        east.local_wall_ms((TIME_MAX - 1) * 1_000),
        Some((TIME_MAX - 1) * 1_000 + 64_800_000)
    );
    let far_west = table_of(FROM, UNTIL, -64_800, &[]);
    assert_eq!(
        far_west.local_wall_ms(FROM * 1_000),
        Some(FROM * 1_000 - 64_800_000)
    );
}

fn table_of(from: u64, until: u64, base: i64, transitions: &[(u64, i64)]) -> TzTable {
    table(&input_of(from, until, base, transitions))
}

fn input_of(from: u64, until: u64, base: i64, transitions: &[(u64, i64)]) -> String {
    let list: Vec<String> = transitions
        .iter()
        .map(|(start, shift)| format!("[{start},{shift}]"))
        .collect();
    format!(
        r#"{{"t":"tz","from":{from},"until":{until},"base":{base},"tr":[{}]}}"#,
        list.join(",")
    )
}

fn refused(input: &str) -> TzRefusal {
    decode(input.as_bytes()).unwrap_err()
}

#[test]
fn every_rule_refuses() {
    use TzRefusal::{Json, Order, Range, Shape, TooMany};
    // Not strict JSON, too long, not an object, duplicate members.
    assert_eq!(refused(r#"{"t":"tz","from":1"#), Json);
    assert_eq!(
        refused(r#"{"t":"tz","from":1,"from":2,"until":3,"base":0,"tr":[]}"#),
        Json
    );
    let long = format!(
        r#"{{"t":"tz","from":1,"until":2,"base":0,"tr":[]{}}}"#,
        " ".repeat(INPUT_MAX)
    );
    assert_eq!(refused(&long), Json);
    // Members.
    assert_eq!(refused(r#"{"t":"tz","from":1,"until":2,"base":0}"#), Shape);
    assert_eq!(
        refused(r#"{"t":"tz","from":1,"until":2,"base":0,"tr":[],"name":"x"}"#),
        Shape
    );
    assert_eq!(
        refused(r#"{"t":"tz","from":1,"until":2,"base":0,"zz":[]}"#),
        Shape
    );
    assert_eq!(
        refused(r#"{"t":"tz","from":"1","until":2,"base":0,"tr":[]}"#),
        Shape
    );
    assert_eq!(
        refused(r#"{"t":"tz","from":1.5,"until":2,"base":0,"tr":[]}"#),
        Shape
    );
    assert_eq!(
        refused(r#"{"t":"tz","from":1,"until":2,"base":1e3,"tr":[]}"#),
        Shape
    );
    assert_eq!(
        refused(r#"{"t":"tz","from":1,"until":2,"base":0,"tr":{}}"#),
        Shape
    );
    assert_eq!(
        refused(r#"{"t":"tz","from":1,"until":9,"base":0,"tr":[[2]]}"#),
        Shape
    );
    assert_eq!(
        refused(r#"{"t":"tz","from":1,"until":9,"base":0,"tr":[[2,0,0]]}"#),
        Shape
    );
    assert_eq!(
        refused(r#"{"t":"tz","from":1,"until":9,"base":0,"tr":[3]}"#),
        Shape
    );
    // Ranges.
    assert_eq!(refused(&input_of(2, 2, 0, &[])), Range);
    assert_eq!(refused(&input_of(3, 2, 0, &[])), Range);
    assert_eq!(refused(&input_of(1, TIME_MAX + 1, 0, &[])), Range);
    assert_eq!(
        refused(r#"{"t":"tz","from":-1,"until":2,"base":0,"tr":[]}"#),
        Range
    );
    assert_eq!(refused(&input_of(1, 2, 64_801, &[])), Range);
    assert_eq!(refused(&input_of(1, 2, -64_801, &[])), Range);
    assert_eq!(refused(&input_of(1, 9, 0, &[(2, 64_801)])), Range);
    // Order: inside the coverage, strictly increasing.
    assert_eq!(refused(&input_of(1, 9, 0, &[(1, 60)])), Order);
    assert_eq!(refused(&input_of(1, 9, 0, &[(9, 60)])), Order);
    assert_eq!(refused(&input_of(1, 9, 0, &[(4, 60), (4, 0)])), Order);
    assert_eq!(refused(&input_of(1, 9, 0, &[(5, 60), (4, 0)])), Order);
    // Count.
    let many: Vec<(u64, i64)> = (0..=u64::try_from(ENTRIES_MAX).unwrap())
        .map(|at| (10 + at, 0))
        .collect();
    assert_eq!(refused(&input_of(1, 10_000, 0, &many)), TooMany);
    let all: Vec<(u64, i64)> = (0..u64::try_from(ENTRIES_MAX).unwrap())
        .map(|at| (10 + at, 60))
        .collect();
    assert_eq!(table_of(1, 10_000, 0, &all).len(), ENTRIES_MAX);
}

/// The integer bounds of every number member are refused, never a panic (2026-11-27 A3-3b
/// review: an offset of `i64::MIN` once overflowed `abs()`, and the release build aborted).
#[test]
fn integer_bounds_refuse() {
    use TzRefusal::Range;
    for bound in [i64::MIN, i64::MAX] {
        assert_eq!(refused(&input_of(1, 2, bound, &[])), Range);
        assert_eq!(refused(&input_of(1, 9, 0, &[(2, bound)])), Range);
    }
    for bound in [
        "-9223372036854775809",
        "18446744073709551615",
        "18446744073709551616",
    ] {
        assert_eq!(
            refused(&format!(
                r#"{{"t":"tz","from":1,"until":2,"base":{bound},"tr":[]}}"#
            )),
            Range
        );
        assert_eq!(
            refused(&format!(
                r#"{{"t":"tz","from":1,"until":9,"base":0,"tr":[[2,{bound}]]}}"#
            )),
            Range
        );
    }
    for bound in [
        "-9223372036854775808",
        "9223372036854775807",
        "18446744073709551615",
    ] {
        assert_eq!(
            refused(&format!(
                r#"{{"t":"tz","from":{bound},"until":2,"base":0,"tr":[]}}"#
            )),
            Range
        );
        assert_eq!(
            refused(&format!(
                r#"{{"t":"tz","from":1,"until":9,"base":0,"tr":[[{bound},0]]}}"#
            )),
            Range
        );
    }
}

/// A table's `Debug` shows a count, never an offset.
#[test]
fn debug_shows_no_offset() {
    let shown = format!("{:?}", table(&berlin()));
    assert!(shown.contains("transitions: 4"), "{shown}");
    assert!(
        !shown.contains("3600") && !shown.contains("7200"),
        "{shown}"
    );
}
