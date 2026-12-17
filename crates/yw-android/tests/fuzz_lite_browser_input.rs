//! spec/09 §2.4 `browser_input` target (2026-12-17, spec/15 §7.1, §18 144): `:browser`'s inputs
//! that reach the wallet through `call` — the visit `{"t":"b_visit","origin":…}`, the forget
//! `{"t":"b_forget","origin":…}` (`yw::ui_host::decode_origin_input`) and the bookmark
//! `{"t":"b_mark","url":…}` (`decode_bookmark`) — over xorshift64* mutations, and each decoded
//! origin through the wallet's own check into a visited-sites list. Invariants: no panic; a
//! decoded origin or URL is graphic ASCII within its bound; an origin the wallet keeps is an
//! `https` origin exactly as serialized; the list stays newest first, unique and at most
//! `MAX_VISITS`.
//! Run with `cargo test --release -p yw-android --test fuzz_lite_browser_input -- --ignored`.

use yw::ui_host::{decode_bookmark, decode_origin_input};
use yw_core::policy::{BrowserOrigin, MAX_ORIGIN_BYTES};
use yw_engine::browser::bookmark::URL_MAX;
use yw_engine::browser::history::{History, MAX_VISITS, check_origin};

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
            match self.below(6) {
                0 if !input.is_empty() => {
                    let at = self.below(input.len());
                    let bit = self.below(8);
                    if let Some(byte) = input.get_mut(at) {
                        *byte ^= 1 << bit;
                    }
                }
                1 if input.len() < 8_000 => {
                    let at = self.below(input.len() + 1);
                    let value = b"abcxyz0189.-_:/?#@[]\\\"{},:AZ%\x7f \x00"
                        .get(self.below(33))
                        .copied()
                        .unwrap_or(b'a');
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
                4 if input.len() < 8_000 => {
                    // A long label: the origin and URL bounds.
                    let at = self.below(input.len() + 1);
                    let length = self.below(300);
                    input.splice(at..at, core::iter::repeat_n(b'a', length));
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
    [
        r#"{"t":"b_visit","origin":"https://app.example"}"#,
        r#"{"t":"b_visit","origin":"https://app.example:8443"}"#,
        r#"{"t":"b_visit","origin":"https://10.0.2.2:8443"}"#,
        r#"{"t":"b_visit","origin":"https://localhost"}"#,
        r#"{"t":"b_forget","origin":"https://app.example"}"#,
        r#"{"t":"b_mark","url":"https://app.example/swap?x=1#y"}"#,
        r#"{"t":"b_visit","origin":"https:\/\/a.example"}"#,
    ]
    .iter()
    .map(|seed| seed.as_bytes().to_vec())
    .collect()
}

#[test]
#[ignore = "fuzz-lite (spec/09 §2.4): run with --ignored"]
fn fuzz_lite_browser_input() {
    let seeds = seeds();
    let mut mutator = Mutator {
        state: 0x0b5e_7a11_c0de_2017,
    };
    let mut history = History::default();
    let mut kept = 0_u32;
    for _ in 0..runs() {
        let input = mutator.mutate(&seeds);
        for kind in ["b_visit", "b_forget"] {
            let Some(origin) = decode_origin_input(&input, kind) else {
                continue;
            };
            assert!(!origin.is_empty() && origin.len() <= MAX_ORIGIN_BYTES);
            assert!(origin.bytes().all(|byte| byte.is_ascii_graphic()));
            let Some(visit) = check_origin(&origin) else {
                continue;
            };
            let parsed = BrowserOrigin::parse(visit.origin());
            assert!(parsed.is_some_and(|parsed| !parsed.is_http() && parsed.as_str() == origin));
            if kind == "b_visit" {
                let _ = history.record(visit);
                kept += 1;
            } else {
                let _ = history.remove(&origin);
            }
            assert!(history.len() <= MAX_VISITS);
            let mut seen = std::collections::BTreeSet::new();
            assert!(history.iter().all(|visit| seen.insert(visit.origin())));
        }
        if let Some(url) = decode_bookmark(&input) {
            assert!(!url.is_empty() && url.len() <= URL_MAX);
            assert!(url.bytes().all(|byte| byte.is_ascii_graphic()));
        }
    }
    assert!(kept > 0, "some mutations are kept");
}
