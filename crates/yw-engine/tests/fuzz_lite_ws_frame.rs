//! spec/09 §2.4 `ws_frame` target (fallback; cargo-fuzz/nightly are not installed offline): the
//! server side of yw-engine `walletconnect::ws_frame::Decoder` (2026-12-11 spec/15 §12 A7-1: the
//! Android relay socket's RFC 6455 parser) over xorshift64* mutations of good server streams
//! (texts, fragments with pings between, a pong, a binary message, a close, and headers that
//! announce a length at or just past `MAX_MESSAGE_BYTES`), each pushed in random-sized reads of at
//! most `READ_MAX` bytes. Invariants: no panic; a push after the events were drained never fails,
//! so the buffer never passes `BUFFER_MAX` (2026-12-11 A7-1 review: before, a failed push counted
//! as a normal end and the reads stopped at 4 KiB); a text event is at most `MAX_MESSAGE_BYTES` and
//! a ping payload at most 125 bytes; nothing follows a close; an unmutated stream gives the same
//! events however it is split, the two of exactly `MAX_MESSAGE_BYTES` (one frame, and fragments)
//! too, and one byte more ends with `TooLarge` and no text; every client frame the encoder makes is
//! final and masked and unmasks to its payload.
//! `scripts/check.ps1` runs 20,000. Run with
//! `cargo test --release -p yw-engine --test fuzz_lite_ws_frame -- --ignored`.

use yw_engine::walletconnect::ws_frame::{
    Decoder, Event, FrameError, MAX_CONTROL_PAYLOAD, MAX_MESSAGE_BYTES, Opcode, READ_MAX, encode,
};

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

    fn mutate(&mut self, mut input: Vec<u8>) -> Vec<u8> {
        for _ in 0..=self.below(4) {
            match self.below(5) {
                0 if !input.is_empty() => {
                    let at = self.below(input.len());
                    let bit = self.below(8);
                    if let Some(byte) = input.get_mut(at) {
                        *byte ^= 1 << bit;
                    }
                }
                1 if input.len() < 8_192 => {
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
                4 if input.len() >= 2 => {
                    // A header byte set to a length marker (126/127) or a large value.
                    let at = self.below(input.len());
                    let markers = [126_u8, 127, 0x7f, 0xff, 0x80, 0x00];
                    if let Some(byte) = input.get_mut(at) {
                        *byte = markers.get(self.below(markers.len())).copied().unwrap_or(0);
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
    reason = "the iteration count of a test tool; yw-engine itself never reads the environment"
)]
fn runs() -> u32 {
    std::env::var("YW_FUZZ_RUNS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|&runs| runs > 0)
        .unwrap_or(1_000_000)
}

/// One server frame (unmasked, the shortest length form).
fn server(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![if fin { 0x80 } else { 0 } | opcode];
    if let Ok(short) = u8::try_from(payload.len())
        && short < 126
    {
        frame.push(short);
    } else if let Ok(short) = u16::try_from(payload.len()) {
        frame.push(126);
        frame.extend_from_slice(&short.to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&u64::try_from(payload.len()).unwrap_or(0).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    frame
}

fn seeds() -> Vec<Vec<u8>> {
    let relay = br#"{"id":1,"jsonrpc":"2.0","result":true}"#;
    let mut fragmented = server(false, 0x1, b"{\"id\":");
    fragmented.extend(server(true, 0x9, b"ping"));
    fragmented.extend(server(false, 0x0, b"2,\"result\""));
    fragmented.extend(server(true, 0x0, b":true}"));
    let mut mixed = server(true, 0xA, b"");
    mixed.extend(server(true, 0x2, &[0, 1, 2, 3]));
    mixed.extend(server(true, 0x1, &[b'x'; 300]));
    mixed.extend(server(true, 0x8, &1000_u16.to_be_bytes()));
    mixed.extend(server(true, 0x1, b"after the close"));
    // Headers announcing a length at and just past the message limit, with a few of its bytes
    // (the mutations move the length around the limit; the stream ends before the payload).
    let mut at_limit = header(true, 0x1, MAX_MESSAGE_BYTES);
    at_limit.extend_from_slice(&[b'z'; 64]);
    let mut past_limit = header(true, 0x1, MAX_MESSAGE_BYTES + 1);
    past_limit.extend_from_slice(&[b'z'; 64]);
    let mut continued_past = server(false, 0x1, &[b'z'; 100]);
    continued_past.extend(header(true, 0x0, MAX_MESSAGE_BYTES - 99));
    continued_past.extend_from_slice(&[b'z'; 64]);
    vec![
        server(true, 0x1, relay),
        fragmented,
        mixed,
        server(true, 0x1, &[b'y'; 70_000]),
        server(true, 0x8, b""),
        at_limit,
        past_limit,
        continued_past,
    ]
}

/// A server frame header announcing `length` (the 8-byte length form).
fn header(fin: bool, opcode: u8, length: usize) -> Vec<u8> {
    let mut frame = vec![if fin { 0x80 } else { 0 } | opcode, 127];
    frame.extend_from_slice(&u64::try_from(length).unwrap_or(0).to_be_bytes());
    frame
}

/// Whole streams of exactly the message limit, and of one byte past it (run unmutated only).
fn limit_streams() -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let whole = server(true, 0x1, &vec![b'w'; MAX_MESSAGE_BYTES]);
    let half = MAX_MESSAGE_BYTES / 2;
    let mut fragments = server(false, 0x1, &vec![b'f'; half]);
    fragments.extend(server(true, 0x9, b"between"));
    fragments.extend(server(true, 0x0, &vec![b'f'; MAX_MESSAGE_BYTES - half]));
    let over = server(true, 0x1, &vec![b'o'; MAX_MESSAGE_BYTES + 1]);
    let mut over_fragments = server(false, 0x1, &vec![b'p'; half]);
    over_fragments.extend(server(true, 0x0, &vec![b'p'; MAX_MESSAGE_BYTES + 1 - half]));
    (vec![whole, fragments], vec![over, over_fragments])
}

/// Pushes `stream` in reads of random sizes (up to `READ_MAX`, mostly small); the events, and
/// the error that ended it.
fn run(stream: &[u8], mutator: &mut Mutator) -> (Vec<Event>, Option<FrameError>) {
    let mut decoder = Decoder::new();
    let mut events = Vec::new();
    let mut rest = stream;
    while !rest.is_empty() {
        let most = if mutator.below(8) == 0 {
            READ_MAX
        } else {
            4_096
        };
        let take = (1 + mutator.below(most)).min(rest.len());
        let (chunk, after) = rest.split_at(take);
        rest = after;
        // The events were drained before this push, so the buffer holds less than one frame and
        // one more read never passes `BUFFER_MAX` (the bound of the module doc).
        assert!(decoder.push(chunk).is_ok(), "a push after the drain failed");
        loop {
            match decoder.next_event() {
                Ok(Some(event)) => {
                    match &event {
                        Event::Text(text) => assert!(text.len() <= MAX_MESSAGE_BYTES),
                        Event::Ping(payload) => assert!(payload.len() <= MAX_CONTROL_PAYLOAD),
                        Event::Pong | Event::Close(_) => {}
                    }
                    assert!(
                        !matches!(events.last(), Some(Event::Close(_))),
                        "an event after a close"
                    );
                    events.push(event);
                }
                Ok(None) => break,
                Err(error) => return (events, Some(error)),
            }
        }
    }
    (events, None)
}

#[test]
#[ignore = "fuzz-lite (spec/09 §2.4): run with --ignored"]
fn fuzz_lite_ws_frame() {
    let seeds = seeds();
    let mut mutator = Mutator {
        state: 0x5eed_0f00_d00d_cafe,
    };
    // The unmutated streams give the same events however they are split.
    // Every seed runs clean but the two whose header passes the limit.
    for (at, seed) in seeds.iter().enumerate() {
        let (first, failed) = run(seed, &mut mutator);
        let past = at + 2 >= seeds.len();
        assert_eq!(failed, past.then_some(FrameError::TooLarge), "seed {at}");
        for _ in 0..8 {
            assert_eq!(run(seed, &mut mutator), (first.clone(), failed));
        }
    }
    // The limit itself: exactly `MAX_MESSAGE_BYTES` is one text however it is read; one byte more
    // ends with `TooLarge` before its bytes, and no text.
    let (at_limit, past_limit) = limit_streams();
    for stream in &at_limit {
        for _ in 0..3 {
            let (events, failed) = run(stream, &mut mutator);
            assert_eq!(failed, None);
            let texts: Vec<usize> = events
                .iter()
                .filter_map(|event| match event {
                    Event::Text(text) => Some(text.len()),
                    _ => None,
                })
                .collect();
            assert_eq!(texts, [MAX_MESSAGE_BYTES]);
        }
    }
    for stream in &past_limit {
        let (events, failed) = run(stream, &mut mutator);
        assert_eq!(failed, Some(FrameError::TooLarge));
        assert!(!events.iter().any(|event| matches!(event, Event::Text(_))));
    }
    for round in 0..runs() {
        let seed = seeds
            .get(mutator.below(seeds.len()))
            .cloned()
            .unwrap_or_default();
        let input = mutator.mutate(seed);
        let _ = run(&input, &mut mutator);
        // Client frames: final, masked, and they unmask to their payload.
        if round % 16 == 0 {
            let length = mutator.below(300);
            let payload: Vec<u8> = (0..length)
                .map(|at| u8::try_from(at % 251).unwrap_or(0))
                .collect();
            let mask = [
                u8::try_from(mutator.below(256)).unwrap_or(0),
                u8::try_from(mutator.below(256)).unwrap_or(0),
                u8::try_from(mutator.below(256)).unwrap_or(0),
                u8::try_from(mutator.below(256)).unwrap_or(0),
            ];
            let opcode = [Opcode::Text, Opcode::Binary, Opcode::Ping, Opcode::Close]
                .get(mutator.below(4))
                .copied()
                .unwrap_or(Opcode::Text);
            match encode(opcode, &payload, mask) {
                Some(frame) => {
                    assert_eq!(frame.first().map(|byte| byte & 0xF0), Some(0x80));
                    assert_eq!(frame.get(1).map(|byte| byte & 0x80), Some(0x80));
                    let header = frame.len() - payload.len();
                    let unmasked: Vec<u8> = frame
                        .get(header..)
                        .unwrap_or_default()
                        .iter()
                        .zip(mask.iter().cycle())
                        .map(|(byte, key)| byte ^ key)
                        .collect();
                    assert_eq!(unmasked, payload);
                    assert_eq!(frame.get(header - 4..header), Some(&mask[..]));
                }
                None => assert!(
                    matches!(opcode, Opcode::Ping | Opcode::Close)
                        && payload.len() > MAX_CONTROL_PAYLOAD
                ),
            }
        }
    }
}
