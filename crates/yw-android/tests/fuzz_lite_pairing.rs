//! spec/09 §2.4 `pairing_input` target (2026-12-11 A7-3, spec/15 §12.2): the Android
//! `WalletConnect` pairing inputs — the hand-over answers Java sends through `ioComplete` (a paste,
//! another app's or the in-app browser's link: `yw::pairing::note_of`, which runs yw-engine
//! `walletconnect::pairing::link_of_units`), the camera frames (`yw::qr_scan::frame_of` and
//! `link_in_frame`, the QR reader on the Y plane) and the `call` inputs of both halves
//! (`pairing::decode`, `qr_scan::decode`) — over xorshift64* mutations of good inputs.
//! Invariants: no panic; a link the check gives is trimmed printable ASCII of at most 2 048 units
//! that starts like a pairing link; a decoded frame's luma is exactly its stated size within the
//! bounds; an input decodes only to its own shapes.
//! Run with `cargo test --release -p yw-android --test fuzz_lite_pairing -- --ignored`.

use yw::io_request::IoError;
use yw::pairing::{self, PairInput};
use yw::qr_scan::{self, PIXELS_MAX, SIDE_MAX, SIDE_MIN, ScanInput};
use yw_core::secret::Zeroizing;
use yw_engine::cmd::WcNote;
use yw_engine::walletconnect::pairing::{LINK_UNITS_MAX, PairFrom};

const LINK: &str = "wc:7f6e504bfad60b485450578e05678ed3e8e8c4751d3c6160be17160d63ec90f9@2?relay-protocol=irn&symKey=587d5484ce2a2a6ee3ba1962fdd7e8588e06200c46823bd18fbd67def96ad303";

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

    fn mutate(&mut self, seeds: &[Vec<u8>], alphabet: &[u8]) -> Vec<u8> {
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
                1 if input.len() < 20_000 => {
                    let at = self.below(input.len() + 1);
                    let value = alphabet
                        .get(self.below(alphabet.len()))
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
                4 if input.len() < 20_000 => {
                    // A run of one byte (a long text, a long number).
                    let at = self.below(input.len() + 1);
                    let byte = alphabet
                        .get(self.below(alphabet.len()))
                        .copied()
                        .unwrap_or(b'a');
                    let count = self.below(3_000);
                    input.splice(at..at, std::iter::repeat_n(byte, count));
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

fn utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

#[test]
#[ignore = "fuzz-lite (spec/09 §2.4): run with --ignored"]
fn fuzz_lite_pairing_inputs() {
    let answers = vec![
        utf16le(LINK),
        utf16le(&format!("  {LINK}\n")),
        utf16le("wc%3A7f6e%402"),
        utf16le("https://example.com/"),
        utf16le("wc:한"),
        Vec::new(),
    ];
    let inputs = vec![
        br#"{"t":"wc_offer","from":"app"}"#.to_vec(),
        br#"{"t":"wc_got","id":18446744073709551615}"#.to_vec(),
        br#"{"t":"wc_links","on":false}"#.to_vec(),
        br#"{"t":"q_ready","serial":2199023255553,"win":1,"secure":true}"#.to_vec(),
        br#"{"t":"q_got","win":4294967295,"id":7}"#.to_vec(),
        br#"{"t":"q_end","serial":5,"win":0,"why":"denied"}"#.to_vec(),
    ];
    let mut mutator = Mutator {
        state: 0x51c3_9d0e_77a4_b2f1,
    };
    let mut links = 0_u32;
    let mut decoded = 0_u32;
    for _ in 0..runs() {
        let answer = mutator.mutate(&answers, b"wc:%@?=&0123456789abcdef \n\t\0\xff");
        let status = if mutator.below(8) == 0 {
            Err(IoError::Status(
                i32::try_from(mutator.below(30)).unwrap_or(0),
            ))
        } else {
            Ok(Zeroizing::new(answer))
        };
        match pairing::note_of(PairFrom::Paste, status) {
            WcNote::Prefill { link, .. } => {
                links += 1;
                assert!(!link.is_empty() && link.len() <= LINK_UNITS_MAX);
                assert!(link.bytes().all(|byte| (0x21..=0x7E).contains(&byte)));
                let head = link.get(..3).unwrap_or("").to_ascii_lowercase();
                let head5 = link.get(..5).unwrap_or("").to_ascii_lowercase();
                assert!(head == "wc:" || head5 == "wc%3a", "starts like a link");
            }
            WcNote::Failed { .. } | WcNote::Links(_) => {}
        }
        let input = mutator.mutate(&inputs, b"{}[]\":,0123456789-tqw_");
        if let Some(input) = pairing::decode(&input) {
            decoded += 1;
            assert!(matches!(
                input,
                PairInput::Offer(PairFrom::OtherApp | PairFrom::Browser)
                    | PairInput::Got(_)
                    | PairInput::Links(_)
            ));
        }
        if let Some(input) = qr_scan::decode(&input) {
            decoded += 1;
            if let ScanInput::Ready { win, .. } | ScanInput::Got { win, .. } = input {
                assert!(win > 0);
            }
        }
    }
    assert!(links > 0 && decoded > 0, "some mutations pass");
}

#[test]
#[ignore = "fuzz-lite (spec/09 §2.4): run with --ignored"]
fn fuzz_lite_camera_frames() {
    // Small frames so a run is quick; the size fields are mutated across the bounds.
    let mut frame = Vec::new();
    frame.extend_from_slice(&64_u16.to_le_bytes());
    frame.extend_from_slice(&64_u16.to_le_bytes());
    frame.resize(4 + 64 * 64, 128);
    let mut wide = Vec::new();
    wide.extend_from_slice(&80_u16.to_le_bytes());
    wide.extend_from_slice(&64_u16.to_le_bytes());
    wide.resize(4 + 80 * 64, 30);
    let seeds = vec![frame, wide, vec![0xff; 8], Vec::new()];
    let mut mutator = Mutator {
        state: 0x0dd5_eed1_2345_6789,
    };
    let runs = runs() / 20 + 1;
    let mut taken = 0_u32;
    for _ in 0..runs {
        let body = mutator.mutate(&seeds, &[0, 30, 64, 128, 220, 255]);
        if let Some((width, height, luma)) = qr_scan::frame_of(&body) {
            taken += 1;
            assert!((SIDE_MIN..=SIDE_MAX).contains(&width));
            assert!((SIDE_MIN..=SIDE_MAX).contains(&height));
            assert!(width * height <= PIXELS_MAX);
            assert_eq!(luma.len(), width * height);
            assert_eq!(body.len(), 4 + width * height);
        }
        if let Some(link) = qr_scan::link_in_frame(&body) {
            assert!(link.len() <= LINK_UNITS_MAX);
        }
    }
    assert!(taken > 0, "some frames are taken");
}
