//! spec/09 §2.4 `ccid` target (2026-12-08 A6-1, spec/15 §10): the USB CCID answers a reader sends
//! for one APDU (`yw::ccid::Ccid::transmit`) over xorshift64* mutations of good answer streams
//! (time extensions, chained parts). Invariants: no panic; an answer is taken exactly when an
//! independent decoder of the same stream takes it, and then it is the same bytes, 2–258 long; a
//! truncated, padded or out-of-order answer is never data.
//! Run with `cargo test --release -p yw-android --test fuzz_lite_ccid -- --ignored`.

use std::collections::VecDeque;
use std::time::Duration;

use yw::ccid::{Bulk, Ccid, LEVEL_EXTENDED, MESSAGE_MIN};
use yw_core::secret::Zeroizing;
use yw_core::yubikey::{CardError, TransportFault};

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

    fn byte(&mut self) -> u8 {
        u8::try_from(self.next() >> 56).unwrap_or(0)
    }
}

/// One data block as a reader sends it.
fn block(seq: u8, status: u8, chain: u8, data: &[u8]) -> Vec<u8> {
    let mut message = vec![0x80];
    message.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes());
    message.extend_from_slice(&[0, seq, status, 0, chain]);
    message.extend_from_slice(data);
    message
}

/// A good answer stream for one command: the response, cut into parts, with time extensions.
fn good(mutator: &mut Mutator) -> Vec<Vec<u8>> {
    let length = 2 + mutator.below(257);
    let response: Vec<u8> = (0..length).map(|_| mutator.byte()).collect();
    let mut cuts = vec![0, length];
    for _ in 0..mutator.below(4) {
        cuts.push(mutator.below(length));
    }
    cuts.sort_unstable();
    cuts.dedup();
    let parts: Vec<&[u8]> = cuts.windows(2).map(|w| &response[w[0]..w[1]]).collect();
    let mut stream = Vec::new();
    for (index, part) in parts.iter().enumerate() {
        let seq = u8::try_from(index).unwrap_or(u8::MAX);
        for _ in 0..mutator.below(3) {
            stream.push(block(seq, 0x80, 0, &[]));
        }
        let chain = match (index == 0, index + 1 == parts.len()) {
            (true, true) => 0x00,
            (true, false) => 0x01,
            (false, true) => 0x02,
            (false, false) => 0x03,
        };
        stream.push(block(seq, 0, chain, part));
    }
    stream
}

fn mutate(mutator: &mut Mutator, stream: &mut Vec<Vec<u8>>) {
    for _ in 0..=mutator.below(3) {
        let at = mutator.below(stream.len());
        let Some(message) = stream.get_mut(at) else {
            continue;
        };
        match mutator.below(8) {
            0 if !message.is_empty() => {
                let index = mutator.below(message.len());
                message[index] ^= 1 << mutator.below(8);
            }
            1 if !message.is_empty() => {
                let index = mutator.below(message.len().min(10));
                message[index] = mutator.byte();
            }
            2 => {
                let keep = mutator.below(message.len() + 1);
                message.truncate(keep);
            }
            3 => message.push(mutator.byte()),
            4 => {
                stream.remove(at);
            }
            5 => {
                let copy = message.clone();
                stream.insert(at, copy);
            }
            6 => {
                let other = mutator.below(stream.len());
                stream.swap(at, other);
            }
            _ => {
                let index = 7 + mutator.below(3);
                if let Some(byte) = message.get_mut(index) {
                    *byte =
                        [0x00, 0x01, 0x02, 0x03, 0x10, 0x40, 0x42, 0x80, 0xC0][mutator.below(9)];
                }
            }
        }
    }
}

/// The independent decoder (the oracle).
fn reference(stream: &[Vec<u8>]) -> Option<Vec<u8>> {
    let mut seq = 0_u8;
    let mut first = true;
    let mut out = Vec::new();
    for message in stream {
        if message.len() < 10 || message.len() > 268 || message[0] != 0x80 {
            return None;
        }
        let declared = u32::from_le_bytes([message[1], message[2], message[3], message[4]]);
        if declared as usize != message.len() - 10 || message[5] != 0 || message[6] != seq {
            return None;
        }
        let status = message[7];
        let icc = status & 0x03;
        if status & 0x3C != 0 || icc == 0x03 {
            return None;
        }
        match status >> 6 {
            2 if declared == 0 => continue,
            0 if icc == 0 => {}
            _ => return None,
        }
        let last = match (first, message[9]) {
            (true, 0x00) | (false, 0x02) => true,
            (true, 0x01) | (false, 0x03) => false,
            _ => return None,
        };
        out.extend_from_slice(&message[10..]);
        if out.len() > 258 {
            return None;
        }
        if last {
            return (out.len() >= 2).then_some(out);
        }
        first = false;
        seq = seq.wrapping_add(1);
    }
    None
}

struct Script(VecDeque<Vec<u8>>);

impl Bulk for Script {
    fn exchange(
        &mut self,
        _out: &[u8],
        _timeout: Duration,
    ) -> Result<Zeroizing<Vec<u8>>, CardError> {
        self.0
            .pop_front()
            .map(Zeroizing::new)
            .ok_or(CardError::Transport(TransportFault::Io))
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

#[test]
#[ignore = "fuzz-lite (spec/09 §2.4): run with --ignored"]
fn fuzz_lite_ccid() {
    let mut mutator = Mutator {
        state: 0x6c1d_a6e1_2026_1208,
    };
    let mut taken = 0_u32;
    let mut refused = 0_u32;
    for _ in 0..runs() {
        let mut stream = good(&mut mutator);
        if mutator.below(8) != 0 {
            mutate(&mut mutator, &mut stream);
        }
        let expected = reference(&stream);
        let mut ccid = Ccid::new(
            Script(stream.into()),
            u32::try_from(MESSAGE_MIN).unwrap(),
            LEVEL_EXTENDED,
        )
        .unwrap();
        let result = ccid.transmit(&[0x00, 0xCA, 0x00, 0x6E, 0x00]);
        let agree = match (&expected, &result) {
            (Some(want), Ok(got)) => {
                assert_eq!(want, got);
                assert!((2..=258).contains(&got.len()));
                taken += 1;
                true
            }
            (None, Err(_)) => {
                refused += 1;
                true
            }
            _ => false,
        };
        assert!(
            agree,
            "the decoder and the oracle disagree: {expected:?} {result:?}"
        );
    }
    assert!(taken > 0 && refused > 0, "{taken} {refused}");
}
