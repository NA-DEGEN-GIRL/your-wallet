//! spec/09 §2.4 `tz_input` target (2026-11-27 A3-3b, spec/15 §3.2): the Android shell's offset
//! table input (`yw::tz::decode`, what Java's `TimeZones.input` sends through `call`) over
//! xorshift64* mutations of good tables. Invariants: no panic; a decoded table encodes to an input
//! that decodes to the same table; for any instant its local time is no answer outside the
//! coverage, and inside it differs from UTC by at most 18 hours.
//! Run with `cargo test --release -p yw-android --test fuzz_lite_tz -- --ignored`.

use std::fmt::Write as _;

use yw::tz::{NONE, OFFSET_MAX, decode, is_tz_input};

/// Integer bounds a number token may be replaced with: `i64`, `u64` and one past each, the
/// offset and time limits and one past them.
const BOUNDS: [&str; 12] = [
    "-9223372036854775808",
    "-9223372036854775809",
    "9223372036854775807",
    "9223372036854775808",
    "18446744073709551615",
    "18446744073709551616",
    "64800",
    "-64800",
    "64801",
    "-64801",
    "32503680000",
    "32503680001",
];

struct Mutator {
    state: u64,
}

impl Mutator {
    fn next(&mut self) -> u64 {
        self.state ^= self.state >> 12;
        self.state ^= self.state << 25;
        self.state ^= self.state >> 27;
        self.state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: usize) -> usize {
        let bound = u64::try_from(bound.max(1)).unwrap_or(u64::MAX);
        usize::try_from(self.next() % bound).unwrap_or(0)
    }

    fn mutate(&mut self, seeds: &[Vec<u8>]) -> Vec<u8> {
        let mut input = seeds
            .get(self.below(seeds.len()))
            .cloned()
            .unwrap_or_default();
        for _ in 0..=self.below(4) {
            match self.below(7) {
                0 if !input.is_empty() => {
                    let at = self.below(input.len());
                    let bit = self.below(8);
                    if let Some(byte) = input.get_mut(at) {
                        *byte ^= 1 << bit;
                    }
                }
                1 if input.len() < 20_000 => {
                    let at = self.below(input.len() + 1);
                    let value = b"0123456789,-[]\"e."
                        .get(self.below(17))
                        .copied()
                        .unwrap_or(b'0');
                    input.insert(at, value);
                }
                2 if !input.is_empty() => {
                    let at = self.below(input.len());
                    input.remove(at);
                }
                3 => {
                    let length = self.below(input.len() + 1);
                    input.truncate(length);
                }
                4 if !input.is_empty() => {
                    let at = self.below(input.len());
                    if let Some(byte) = input.get_mut(at)
                        && byte.is_ascii_digit()
                    {
                        *byte = b'0' + u8::try_from(self.below(10)).unwrap_or(0);
                    }
                }
                5 if !input.is_empty() => {
                    // 2026-11-27 (A3-3b review): a whole number token replaced by an integer
                    // bound, which single-character edits never reach (`i64::MIN` once overflowed
                    // the offset check).
                    let at = self.below(input.len());
                    let in_number = |byte: &u8| byte.is_ascii_digit() || *byte == b'-';
                    if input.get(at).is_some_and(in_number) {
                        let start = input
                            .get(..at)
                            .and_then(|head| head.iter().rposition(|byte| !in_number(byte)))
                            .map_or(0, |index| index + 1);
                        let end = input
                            .get(at..)
                            .and_then(|tail| tail.iter().position(|byte| !in_number(byte)))
                            .map_or(input.len(), |index| at + index);
                        let bound = BOUNDS.get(self.below(BOUNDS.len())).copied().unwrap_or("0");
                        input.splice(start..end, bound.bytes());
                    }
                }
                _ => {}
            }
        }
        input
    }
}

/// Iterations: `YW_FUZZ_RUNS` when set to a positive number (the short smoke run of
/// `scripts/check.ps1`), otherwise 1,000,000 (spec/09 §2.4).
#[expect(
    clippy::disallowed_methods,
    reason = "the iteration count of a test tool; yw-android itself never reads the environment"
)]
fn runs() -> u32 {
    std::env::var("YW_FUZZ_RUNS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|&runs| runs > 0)
        .unwrap_or(1_000_000)
}

fn seeds() -> Vec<Vec<u8>> {
    let mut many = String::from(r#"{"t":"tz","from":0,"until":32503680000,"base":-64800,"tr":["#);
    for index in 0..256_u64 {
        if index > 0 {
            many.push(',');
        }
        let shift = if index % 2 == 0 { 64_800 } else { -3_600 };
        let _ = write!(many, "[{},{shift}]", 1_000 + index * 86_400);
    }
    many.push_str("]}");
    vec![
        NONE.to_vec(),
        br#"{"t":"tz","from":504921600,"until":1956528000,"base":32400,"tr":[]}"#.to_vec(),
        br#"{"t":"tz","from":504921600,"until":1956528000,"base":3600,"tr":[[1774746000,7200],[1792890000,3600],[1806195600,7200],[1824944400,3600]]}"#.to_vec(),
        many.into_bytes(),
    ]
}

#[test]
#[ignore = "fuzz-lite (spec/09 §2.4): run with --ignored"]
fn fuzz_lite_tz_input() {
    let seeds = seeds();
    let mut mutator = Mutator {
        state: 0x7a5e_ed03_b1f2_0c4d,
    };
    let mut decoded = 0_u32;
    for _ in 0..runs() {
        let input = mutator.mutate(&seeds);
        let _ = is_tz_input(&input);
        let Ok(Some(table)) = decode(&input) else {
            continue;
        };
        decoded += 1;
        assert_eq!(
            decode(&table.to_input()),
            Ok(Some(table.clone())),
            "a decoded table encodes back"
        );
        let (from, until) = table.coverage();
        for _ in 0..4 {
            let unix_ms = match mutator.below(3) {
                0 => mutator.next(),
                1 => from
                    .saturating_mul(1_000)
                    .saturating_add(mutator.next() % 1_000_000),
                _ => until
                    .saturating_mul(1_000)
                    .saturating_sub(mutator.next() % 1_000_000),
            };
            let seconds = unix_ms / 1_000;
            let wall = table.local_wall_ms(unix_ms);
            if seconds < from || seconds >= until {
                assert_eq!(wall, None, "outside the coverage");
            }
            if let Some(wall) = wall {
                let limit = u64::try_from(OFFSET_MAX).unwrap_or(0) * 1_000;
                assert!(wall.abs_diff(unix_ms) <= limit, "within 18 hours");
            }
        }
    }
    assert!(decoded > 0, "some mutations decode");
}
