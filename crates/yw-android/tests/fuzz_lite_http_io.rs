//! spec/09 §2.4 `http_answer` target (2026-11-26 A3-2, spec/15 §12): the Android HTTPS
//! transport's answer decoder (`yw::http_io::decode_answer`, what Java's `HttpFrame.answer` sends
//! back through `ioComplete`) over xorshift64* mutations of good answers. Invariants: no panic; a
//! decoded answer has a status in 100–599, a printable `Content-Type` of at most 256 bytes, a body
//! within the cap, and encodes back to exactly the bytes it came from.
//! Run with `cargo test --release -p yw-android --test fuzz_lite_http_io -- --ignored`.

use yw::http_io::{ANSWER_HEADER, decode_answer};

struct Mutator {
    state: u64,
}

impl Mutator {
    fn below(&mut self, bound: usize) -> usize {
        self.state ^= self.state >> 12;
        self.state ^= self.state << 25;
        self.state ^= self.state >> 27;
        let value = self.state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        let bound = u64::try_from(bound.max(1)).unwrap_or(u64::MAX);
        usize::try_from(value % bound).unwrap_or(0)
    }

    fn mutate(&mut self, seeds: &[Vec<u8>]) -> Vec<u8> {
        let mut input = seeds
            .get(self.below(seeds.len()))
            .cloned()
            .unwrap_or_default();
        for _ in 0..=self.below(4) {
            match self.below(5) {
                0 if !input.is_empty() => {
                    let at = self.below(input.len());
                    let bit = self.below(8);
                    if let Some(byte) = input.get_mut(at) {
                        *byte ^= 1 << bit;
                    }
                }
                1 if input.len() < 4_096 => {
                    let at = self.below(input.len() + 1);
                    let value = u8::try_from(self.below(256)).unwrap_or(0);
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

fn answer(status: u16, content_type: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = status.to_le_bytes().to_vec();
    let length = u16::try_from(content_type.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(content_type);
    out.extend_from_slice(body);
    out
}

#[test]
#[ignore = "fuzz-lite: run with --ignored (scripts/check.ps1 runs it with YW_FUZZ_RUNS)"]
fn fuzz_lite_http_answer() {
    let seeds = vec![
        answer(
            200,
            b"application/json",
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x1\"}",
        ),
        answer(307, b"", b""),
        answer(404, b"text/plain", b"not found"),
        answer(
            200,
            b"text/plain",
            b"0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
        ),
        answer(599, &[b'a'; 256], &[0; 40]),
    ];
    let mut mutator = Mutator {
        state: 0x6a09_e667_f3bc_c908,
    };
    let mut decoded = 0_u32;
    for _ in 0..runs() {
        let bytes = mutator.mutate(&seeds);
        let cap = mutator.below(128);
        let Some(response) = decode_answer(&bytes, cap) else {
            continue;
        };
        decoded = decoded.saturating_add(1);
        assert!((100..=599).contains(&response.status), "{bytes:?}");
        assert!(response.body.len() <= cap, "{bytes:?}");
        let content_type = response.content_type.clone().unwrap_or_default();
        assert!(content_type.len() <= 256, "{bytes:?}");
        assert!(
            content_type
                .bytes()
                .all(|byte| (0x20..=0x7E).contains(&byte))
        );
        assert!(bytes.len() >= ANSWER_HEADER);
        assert_eq!(
            answer(response.status, content_type.as_bytes(), &response.body),
            bytes,
            "decoding is exact"
        );
    }
    assert!(runs() < 1_000 || decoded > 0, "no answer was decoded");
}
