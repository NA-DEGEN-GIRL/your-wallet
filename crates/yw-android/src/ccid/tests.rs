//! CCID message tests (2026-12-08 A6-1, spec/15 §10): scripted bulk answers, no reader or card.
#![expect(clippy::indexing_slicing, reason = "fixed-size test messages")]

use std::collections::VecDeque;
use std::time::Duration;

use yw_core::secret::Zeroizing;
use yw_core::yubikey::{CardError, TransportFault};

use super::{
    Bulk, Ccid, FRAME_MAX, Icc, LEVEL_EXTENDED, LEVEL_SHORT, MESSAGE_MIN, MESSAGES_MAX,
    RESPONSE_MAX,
};

/// Bulk pipes that answer from a script and record what was written.
#[derive(Default)]
struct Script {
    answers: VecDeque<Vec<u8>>,
    /// A time extension for every read once the script is empty.
    extend_forever: Option<u8>,
    outs: Vec<Vec<u8>>,
}

impl Bulk for Script {
    fn exchange(
        &mut self,
        out: &[u8],
        _timeout: Duration,
    ) -> Result<Zeroizing<Vec<u8>>, CardError> {
        self.outs.push(out.to_vec());
        if let Some(answer) = self.answers.pop_front() {
            return Ok(Zeroizing::new(answer));
        }
        match self.extend_forever {
            Some(seq) => Ok(Zeroizing::new(block(seq, 0x80, 1, 0, &[]))),
            None => Err(CardError::Transport(TransportFault::Io)),
        }
    }
}

/// `RDR_to_PC_DataBlock`.
fn block(seq: u8, status: u8, error: u8, chain: u8, data: &[u8]) -> Vec<u8> {
    let mut message = vec![0x80];
    message.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
    message.extend_from_slice(&[0, seq, status, error, chain]);
    message.extend_from_slice(data);
    message
}

/// `RDR_to_PC_SlotStatus`.
fn slot(seq: u8, status: u8, error: u8) -> Vec<u8> {
    vec![0x81, 0, 0, 0, 0, 0, seq, status, error, 0]
}

fn reader(answers: Vec<Vec<u8>>) -> Ccid<Script> {
    Ccid::new(
        Script {
            answers: answers.into(),
            ..Script::default()
        },
        u32::try_from(MESSAGE_MIN).unwrap(),
        LEVEL_EXTENDED | 0x0000_00BA,
    )
    .unwrap()
}

const OK: [u8; 2] = [0x90, 0x00];

#[test]
fn only_an_apdu_level_reader_that_carries_a_frame_is_taken() {
    let script = Script::default;
    let short = u32::try_from(MESSAGE_MIN).unwrap();
    assert!(Ccid::new(script(), short, LEVEL_SHORT).is_ok());
    assert!(Ccid::new(script(), u32::MAX, LEVEL_EXTENDED).is_ok());
    for (max, features) in [
        (short - 1, LEVEL_EXTENDED),
        (short, 0),
        (short, 0x0001_0000),
        (short, 0x0006_0000),
    ] {
        assert_eq!(
            Ccid::new(script(), max, features).map(|_| ()),
            Err(CardError::Transport(TransportFault::NoReader))
        );
    }
}

#[test]
fn a_session_power_cycles_the_card_first() {
    let mut ccid = reader(vec![slot(0, 0x01, 0)]);
    assert_eq!(ccid.slot_status(), Ok(Icc::Inactive));
    let mut ccid = reader(vec![
        slot(0, 0x00, 0),
        slot(1, 0x01, 0),
        block(2, 0x80, 1, 0, &[]),
        block(2, 0x00, 0, 0, &[0x3B, 0x8C, 0x80, 0x01]),
    ]);
    ccid.open().unwrap();
    let outs = &ccid.bulk().outs;
    let kinds: Vec<_> = outs.iter().map(|out| out.first().copied()).collect();
    assert_eq!(
        kinds,
        [Some(0x65), Some(0x63), Some(0x62), None],
        "status, power off, power on, the time extension read again"
    );
    assert_eq!(outs[2][6], 2, "the sequence counts up");
    // An empty slot.
    let mut ccid = reader(vec![slot(0, 0x42, 0xFE)]);
    assert_eq!(
        ccid.open(),
        Err(CardError::Transport(TransportFault::NoCard))
    );
    assert_eq!(
        ccid.slot_status(),
        Err(CardError::Transport(TransportFault::Io))
    );
}

#[test]
fn power_off_must_leave_the_card_unpowered() {
    let mut ccid = reader(vec![
        slot(0, 0x01, 0),
        slot(1, 0x00, 0),
        slot(2, 0x42, 0xFE),
    ]);
    assert_eq!(ccid.power_off(), Ok(()));
    assert_eq!(ccid.power_off(), Err(CardError::Malformed), "still powered");
    assert_eq!(
        ccid.power_off(),
        Ok(()),
        "the card is gone: nothing to reset"
    );
    let mut ccid = reader(vec![slot(0, 0x40, 0xE0)]);
    assert_eq!(
        ccid.power_off(),
        Err(CardError::Transport(TransportFault::Busy))
    );
}

#[test]
fn a_frame_goes_whole_and_its_answer_is_read_through_extensions_and_chains() {
    let frame = [
        0x00, 0x20, 0x00, 0x81, 0x06, b'1', b'2', b'3', b'4', b'5', b'6',
    ];
    let mut ccid = reader(vec![block(0, 0x80, 1, 0, &[]), block(0, 0x00, 0, 0, &OK)]);
    assert_eq!(ccid.transmit(&frame).unwrap(), OK);
    let outs = &ccid.bulk().outs;
    assert_eq!(outs.len(), 2);
    assert_eq!(&outs[0][..10], &[0x6F, 11, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&outs[0][10..], &frame);
    assert!(outs[1].is_empty(), "a time extension sends nothing");
    // A chained answer: 1, 3, 2, each next part asked for with level 0x10.
    let mut ccid = reader(vec![
        block(0, 0x00, 0, 0x01, &[1; 100]),
        block(1, 0x80, 1, 0, &[]),
        block(1, 0x00, 0, 0x03, &[2; 100]),
        block(2, 0x00, 0, 0x02, &[3, 0x90, 0x00]),
    ]);
    let answer = ccid.transmit(&[0, 0xCA, 0, 0x6E, 0]).unwrap();
    assert_eq!(answer.len(), 203);
    assert_eq!(&answer[200..], &[3, 0x90, 0x00]);
    let outs = &ccid.bulk().outs;
    assert_eq!(outs[1], [0x6F, 0, 0, 0, 0, 0, 1, 0, 0x10, 0]);
    assert!(outs[2].is_empty());
    assert_eq!(outs[3], [0x6F, 0, 0, 0, 0, 0, 2, 0, 0x10, 0]);
}

#[test]
fn a_frame_longer_than_short_is_never_sent() {
    let mut ccid = reader(Vec::new());
    assert_eq!(ccid.transmit(&[0; FRAME_MAX + 1]), Err(CardError::TooLarge));
    assert!(ccid.bulk().outs.is_empty());
}

/// A truncated, padded, foreign or out-of-order answer is never data (spec/15 §10).
#[test]
fn a_bad_answer_is_never_taken_as_data() {
    let frame = [0, 0xA4, 4, 0];
    let mut truncated = block(0, 0, 0, 0, &OK);
    truncated.pop();
    let mut padded = block(0, 0, 0, 0, &OK);
    padded.push(0);
    let mut header_only = block(0, 0, 0, 0, &OK);
    header_only.truncate(9);
    let cases: Vec<(&str, Vec<Vec<u8>>)> = vec![
        ("truncated", vec![truncated]),
        ("padded", vec![padded]),
        ("short header", vec![header_only]),
        ("another sequence", vec![block(1, 0, 0, 0, &OK)]),
        ("another slot", {
            let mut other = block(0, 0, 0, 0, &OK);
            other[5] = 1;
            vec![other]
        }),
        ("a slot status", vec![slot(0, 0, 0)]),
        ("reserved status bits", vec![block(0, 0x04, 0, 0, &OK)]),
        ("status 3", vec![block(0, 0xC0, 0, 0, &OK)]),
        ("icc 3", vec![block(0, 0x03, 0, 0, &OK)]),
        ("not active", vec![block(0, 0x01, 0, 0, &OK)]),
        ("no status bytes", vec![block(0, 0, 0, 0, &[0x90])]),
        ("an extension with data", vec![block(0, 0x80, 1, 0, &OK)]),
        ("a last part first", vec![block(0, 0, 0, 0x02, &OK)]),
        ("a middle part first", vec![block(0, 0, 0, 0x03, &OK)]),
        ("an empty-continue", vec![block(0, 0, 0, 0x10, &[])]),
        (
            "a whole answer inside a chain",
            vec![block(0, 0, 0, 0x01, &[1; 4]), block(1, 0, 0, 0x00, &OK)],
        ),
        (
            "a first part again",
            vec![block(0, 0, 0, 0x01, &[1; 4]), block(1, 0, 0, 0x01, &OK)],
        ),
        (
            "longer than a short response",
            vec![
                block(0, 0, 0, 0x01, &[1; 200]),
                block(1, 0, 0, 0x02, &[2; RESPONSE_MAX - 199]),
            ],
        ),
        ("longer than a message", vec![block(0, 0, 0, 0, &[0; 259])]),
    ];
    for (name, answers) in cases {
        let mut ccid = reader(answers);
        assert_eq!(ccid.transmit(&frame), Err(CardError::Malformed), "{name}");
    }
    for (name, answer, error) in [
        (
            "removed",
            block(0, 0x42, 0xFE, 0, &[]),
            CardError::CardRemoved,
        ),
        (
            "busy",
            block(0, 0x40, 0xE0, 0, &[]),
            CardError::Transport(TransportFault::Busy),
        ),
        (
            "mute",
            block(0, 0x40, 0xFE, 0, &[]),
            CardError::Transport(TransportFault::Io),
        ),
    ] {
        let mut ccid = reader(vec![answer]);
        assert_eq!(ccid.transmit(&frame), Err(error), "{name}");
    }
}

/// A reader that extends without end cannot hold the key worker (spec/15 §10).
#[test]
fn endless_time_extensions_end() {
    let mut ccid = reader(Vec::new());
    ccid.bulk().extend_forever = Some(0);
    assert_eq!(
        ccid.transmit(&[0, 0xA4, 4, 0]),
        Err(CardError::Transport(TransportFault::Io))
    );
    assert_eq!(ccid.bulk().outs.len(), MESSAGES_MAX);
}

#[test]
fn debug_names_no_bytes() {
    let mut ccid = reader(vec![block(0, 0, 0, 0, &[0x12, 0x34, 0x90, 0x00])]);
    ccid.transmit(&[0, 0x20, 0, 0x81, 2, 0x31, 0x32]).unwrap();
    let text = format!("{ccid:?}");
    assert!(text.starts_with("Ccid"), "{text}");
    assert!(!text.contains("49") && !text.contains("0x31"), "{text}");
}
