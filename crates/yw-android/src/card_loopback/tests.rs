//! Loopback tests (2026-12-08 A6-3, spec/09 §2.6): the loopback answers as Java's transports
//! would, and the probe's three card jobs end as the device run must log them, through the real
//! `AndroidCards` and a stand-in of Java's card thread that turns each card frame into one
//! loopback input. No real card (AGENTS rule 3).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use yw_core::secret::Zeroizing;
use yw_engine::events::KeyQueue;
use yw_engine::yubikey::CardStop;

use super::{CARD_TAG, Loopback, Mode, PENDING, PROBE_STEPS, SERIAL, Seen, probe, split};
use crate::card_io::{
    ALLOW_LOOPBACK, ALLOW_NFC, ALLOW_USB, AndroidCards, KIND_NFC, KIND_USB, KIND_USB_READER,
    RELEASE_RESET,
};
use crate::ccid::{Bulk, Ccid};
use crate::io_request::{IoBroker, Op, parse_frame, status};

const SELECT_OPENPGP: [u8; 11] = [
    0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2, 0x76, 0x00, 0x01, 0x24, 0x01,
];

fn code(value: i32) -> u8 {
    u8::try_from(value).unwrap()
}

fn ask(lane: &mut Loopback, op: Op, body: &[u8]) -> (u8, Vec<u8>) {
    let mut input = vec![op.number()];
    input.extend_from_slice(body);
    split(&lane.answer(&input))
}

#[test]
fn the_modes_parse_from_their_lines() {
    assert_eq!(Mode::parse(&["nfc"]), Some((Mode::Nfc(261), None)));
    assert_eq!(Mode::parse(&["nfc", "128"]), Some((Mode::Nfc(128), None)));
    assert_eq!(
        Mode::parse(&["nfc", "gone", "3"]),
        Some((Mode::Nfc(261), Some(3)))
    );
    assert_eq!(
        Mode::parse(&["usb", "gone", "5"]),
        Some((Mode::Usb, Some(5)))
    );
    assert_eq!(Mode::parse(&["reader"]), Some((Mode::Reader, None)));
    assert_eq!(Mode::parse(&["never"]), Some((Mode::Never, None)));
    assert_eq!(Mode::parse(&["none"]), Some((Mode::Unsupported, None)));
    assert_eq!(Mode::parse(&["denied"]), Some((Mode::Denied, None)));
    assert_eq!(Mode::parse(&["busy"]), Some((Mode::Busy, None)));
    for bad in [
        &["usb", "gone"][..],
        &["never", "gone", "1"],
        &["tag"],
        &[],
        &["usb", "x"],
    ] {
        assert_eq!(Mode::parse(bad), None, "{bad:?}");
    }
    assert_ne!(CARD_TAG, crate::doc_host::PAGE_TAG);
    assert_ne!(CARD_TAG, b'{');
}

#[test]
fn a_tag_answers_its_frames_and_a_reset_release_resets_it() {
    let mut lane = Loopback::new(Mode::Nfc(261), None);
    let (state, facts) = ask(&mut lane, Op::CardWait, &[ALLOW_NFC]);
    assert_eq!(state, code(status::OK));
    assert_eq!(facts, [&[KIND_NFC][..], &261_u32.to_le_bytes()].concat());
    let (state, answer) = ask(&mut lane, Op::CardNfc, &SELECT_OPENPGP);
    assert_eq!(state, code(status::OK));
    assert!(answer.ends_with(&[0x90, 0x00]));
    // A bulk message to a tag is no frame of it.
    assert_eq!(
        ask(&mut lane, Op::CardUsb, &[0x65; 10]).0,
        code(status::BAD_REQUEST)
    );
    assert_eq!(
        ask(&mut lane, Op::CardRelease, &[RELEASE_RESET]).0,
        code(status::OK)
    );
    assert_eq!(
        lane.seen(),
        &Seen {
            waits: 1,
            frames: 1,
            releases: vec![RELEASE_RESET],
            resets: 1,
        }
    );
}

/// The loopback as the bulk pipes of a USB CCID device, under the production `Ccid`.
struct LoopBulk<'l>(&'l mut Loopback);

impl Bulk for LoopBulk<'_> {
    fn exchange(
        &mut self,
        out: &[u8],
        _timeout: Duration,
    ) -> Result<Zeroizing<Vec<u8>>, yw_core::yubikey::CardError> {
        let (state, body) = ask(self.0, Op::CardUsb, out);
        assert_eq!(state, code(status::OK));
        Ok(Zeroizing::new(body))
    }
}

#[test]
fn a_usb_device_and_another_reader_speak_ccid() {
    for (mode, kind) in [(Mode::Usb, KIND_USB), (Mode::Reader, KIND_USB_READER)] {
        let mut lane = Loopback::new(mode, None);
        let (state, facts) = ask(&mut lane, Op::CardWait, &[ALLOW_USB]);
        assert_eq!(state, code(status::OK));
        assert_eq!(facts.len(), 9);
        assert_eq!(facts[0], kind);
        let max = u32::from_le_bytes(facts[1..5].try_into().unwrap());
        let features = u32::from_le_bytes(facts[5..9].try_into().unwrap());
        {
            let mut ccid = Ccid::new(LoopBulk(&mut lane), max, features).unwrap();
            ccid.open().unwrap();
            let answer = ccid.transmit(&SELECT_OPENPGP).unwrap();
            assert!(answer.ends_with(&[0x90, 0x00]));
            ccid.power_off().unwrap();
        }
        // Status, off, on, the APDU, off; each power-off resets the card.
        assert_eq!(lane.seen().frames, 5);
        assert_eq!(lane.seen().resets, 2);
    }
}

#[test]
fn the_cardless_modes_answer_their_statuses() {
    for (mode, want) in [
        (Mode::Unsupported, code(status::CARD_UNSUPPORTED)),
        (Mode::Denied, code(status::CARD_DENIED)),
        (Mode::Busy, code(status::CARD_BUSY)),
        (Mode::Never, PENDING),
    ] {
        let mut lane = Loopback::new(mode, None);
        assert_eq!(
            ask(&mut lane, Op::CardWait, &[ALLOW_USB]),
            (want, Vec::new())
        );
        assert_eq!(
            ask(&mut lane, Op::CardNfc, &SELECT_OPENPGP).0,
            code(status::BAD_REQUEST),
            "no card, no frame"
        );
    }
}

#[test]
fn a_card_that_leaves_answers_gone_until_the_next_wait() {
    let mut lane = Loopback::new(Mode::Nfc(261), Some(1));
    ask(&mut lane, Op::CardWait, &[ALLOW_NFC]);
    assert_eq!(
        ask(&mut lane, Op::CardNfc, &SELECT_OPENPGP).0,
        code(status::OK)
    );
    assert_eq!(
        ask(&mut lane, Op::CardNfc, &SELECT_OPENPGP).0,
        code(status::CARD_GONE)
    );
    assert_eq!(
        ask(&mut lane, Op::CardNfc, &SELECT_OPENPGP).0,
        code(status::CARD_GONE)
    );
    assert_eq!(
        lane.seen().resets,
        1,
        "leaving the field resets the card once"
    );
    assert_eq!(
        ask(&mut lane, Op::CardWait, &[ALLOW_NFC]).0,
        code(status::OK)
    );
}

/// A stand-in of Java's card thread over the loopback: each card frame becomes one loopback
/// input; a pending wait is asked again until Rust cancels it (`CardLane`'s loopback ports).
/// It serves until `done`, or, once `drain` is set, until the lane has nothing left for it
/// ([`Java::finish`]).
struct Java {
    lane: Arc<Mutex<Loopback>>,
    /// The wait frames it took (2026-12-10 A6-6 review): a wait Rust ends before Java took it is
    /// dropped from the queue with no cancel frame (`IoBroker::cancel_card`).
    waits: Arc<Mutex<u64>>,
    cancels: Arc<Mutex<u64>>,
    done: Arc<AtomicBool>,
    drain: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Java {
    fn start(broker: &'static IoBroker, mode: Mode, gone: Option<u64>) -> Self {
        let lane = Arc::new(Mutex::new(Loopback::new(mode, gone)));
        let waits = Arc::new(Mutex::new(0));
        let cancels = Arc::new(Mutex::new(0));
        let done = Arc::new(AtomicBool::new(false));
        let drain = Arc::new(AtomicBool::new(false));
        let thread = std::thread::spawn({
            let lane = Arc::clone(&lane);
            let waits = Arc::clone(&waits);
            let cancels = Arc::clone(&cancels);
            let done = Arc::clone(&done);
            let drain = Arc::clone(&drain);
            move || {
                let mut pending: Option<u64> = None;
                while !done.load(Ordering::SeqCst) {
                    // Read before the take: a take that finds nothing after the drain began is
                    // the end (read after it, a take that came up empty just before Rust's last
                    // cancel would end the thread with that cancel still queued).
                    let draining = drain.load(Ordering::SeqCst);
                    let Some(frame) = broker.take(Duration::from_millis(10)) else {
                        if let Some(id) = pending {
                            let answer = lane.lock().unwrap().answer(&[Op::CardWait.number()]);
                            let (state, body) = split(&answer);
                            if state != PENDING {
                                pending = None;
                                broker.complete(id, i32::from(state), Zeroizing::new(body));
                            }
                        }
                        if draining {
                            break;
                        }
                        continue;
                    };
                    let (op, _, id, body) = parse_frame(&frame).unwrap();
                    if op == Op::Cancel.number() {
                        *cancels.lock().unwrap() += 1;
                        if pending == Some(id) {
                            pending = None;
                        }
                        continue;
                    }
                    if op == Op::CardWait.number() {
                        *waits.lock().unwrap() += 1;
                    }
                    let mut input = vec![op];
                    input.extend_from_slice(body);
                    let answer = lane.lock().unwrap().answer(&input);
                    let (state, body) = split(&answer);
                    if state == PENDING {
                        pending = Some(id);
                    } else {
                        broker.complete(id, i32::from(state), Zeroizing::new(body));
                    }
                }
            }
        });
        Self {
            lane,
            waits,
            cancels,
            done,
            drain,
            thread: Some(thread),
        }
    }

    /// Ends the stand-in once it took every frame queued for it and handled each in full
    /// (2026-12-11 android-a6 phase review): call it only when Rust queues nothing more, e.g.
    /// after the probe returned. Each cancel frame is queued by `IoBroker::cancel_card` before the
    /// call returns, and only a `take` begun after the drain was set that finds nothing for
    /// 10 ms ends the thread, so the counts read after it are final: no wait taken and not yet
    /// counted, no cancel still on its way.
    fn finish(&mut self) {
        self.drain.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }
}

impl Drop for Java {
    fn drop(&mut self) {
        self.done.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// The card wait's cap in these tests (2026-12-10 A6-6 review): only [`Mode::Never`] leaves a
/// wait unanswered, so only it ends at a short cap (300 ms, its expected `no_card`); every other
/// mode answers the wait at once, and its cap only stops a broken test. Before, every mode had the
/// 300 ms cap, and under the gate's load the stand-in thread once answered `Nfc(261) gone 1`'s
/// first wait after it, so the probe logged `no_card` for `removed` (a timing race, not a lane
/// fault).
fn wait_max(mode: Mode) -> Duration {
    if mode == Mode::Never {
        Duration::from_millis(300)
    } else {
        Duration::from_mins(1)
    }
}

/// What the device run of each `devtest.card` mode must log (spec/09 §2.6 A6-3 rows): the
/// probe's words for identify, verify and change.
#[test]
fn the_probe_ends_each_mode_as_the_device_run_must_log_it() {
    assert_eq!(PROBE_STEPS, ["identify", "verify", "change"]);
    for (mode, gone, want) in [
        (Mode::Nfc(261), None, ["ok", "ok", "nfc_refused"]),
        (Mode::Usb, None, ["ok", "ok", "ok"]),
        (Mode::Reader, None, ["ok", "ok", "nfc_refused"]),
        (
            Mode::Nfc(260),
            None,
            ["no_reader", "no_reader", "no_reader"],
        ),
        (
            Mode::Unsupported,
            None,
            ["no_reader", "no_reader", "no_reader"],
        ),
        (Mode::Denied, None, ["no_card", "no_card", "no_card"]),
        (Mode::Busy, None, ["busy", "busy", "busy"]),
        (Mode::Never, None, ["no_card", "no_card", "no_card"]),
        (
            Mode::Nfc(261),
            Some(1),
            ["removed", "removed", "nfc_refused"],
        ),
        (Mode::Usb, Some(4), ["removed", "removed", "removed"]),
    ] {
        let broker: &'static IoBroker = Box::leak(Box::new(IoBroker::new()));
        let mut java = Java::start(broker, mode, gone);
        let queue = Arc::new(KeyQueue::default());
        let mut cards = AndroidCards::new(
            broker,
            CardStop::new(queue),
            ALLOW_NFC | ALLOW_USB | ALLOW_LOOPBACK,
        )
        .with_wait_max(wait_max(mode));
        let words = probe(&mut cards);
        assert_eq!(words, want, "{mode:?} gone {gone:?}");
        // The last cancel frame reaches the stand-in after the probe returned: the counts are read
        // once it has handled every frame it took (2026-12-11 android-a6 phase review; before, a
        // settle loop read the two counters one after the other while a taken wait could still be
        // uncounted or its cancel on its way).
        java.finish();
        let seen = java.lane.lock().unwrap().seen().clone();
        let cancels = *java.cancels.lock().unwrap();
        if mode == Mode::Never {
            // 2026-12-10 A6-6 review: each wait Java took is ended by Rust's cancel; a wait whose
            // 300 ms cap passed before the stand-in took it (the gate's load) leaves the queue
            // with no cancel frame. Before, exactly 3 cancels within 2 s, which load could break.
            let waits = *java.waits.lock().unwrap();
            assert!(waits <= 3, "{waits} waits");
            assert_eq!(cancels, waits, "each wait Java took ended by Rust's cancel");
            assert!(seen.releases.is_empty());
        } else {
            assert_eq!(cancels, 0);
        }
        if matches!(mode, Mode::Nfc(261) | Mode::Usb | Mode::Reader) && gone.is_none() {
            // One release per session; the PIN check's (and the USB change's) with a reset.
            assert_eq!(seen.releases.len(), 3, "{mode:?}");
            assert_eq!(seen.releases[0] & RELEASE_RESET, 0, "a read needs no reset");
            assert_ne!(seen.releases[1] & RELEASE_RESET, 0, "VERIFY is reset");
        }
    }
    let _ = SERIAL;
}

/// 2026-12-09 A6-4 (spec/15 §10, spec/09 §2.6): the `-DeviceTest` flow probe runs every S20/S21
/// card operation through the loopback over USB (the same Java stand-in as above), and over NFC
/// the enrolment is refused before any write (spec/10 §5.1).
#[test]
fn the_flow_probe_runs_every_card_operation() {
    for (mode, want) in [
        (
            Mode::Usb,
            vec![
                ("identify", "ok"),
                ("enrol", "ok"),
                ("sign_evm", "ok"),
                ("sign_sol", "ok"),
                ("sign_btc_zec", "ok"),
                ("check", "ok"),
                ("connect", "ok"),
                ("pin_change", "ok"),
                ("pin_back", "ok"),
                ("reslot", "ok"),
                ("reset", "ok"),
            ],
        ),
        (
            Mode::Nfc(261),
            vec![("identify", "ok"), ("enrol", "nfc_refused")],
        ),
    ] {
        let broker: &'static IoBroker = Box::leak(Box::new(IoBroker::new()));
        let _java = Java::start(broker, mode, None);
        let queue = Arc::new(KeyQueue::default());
        let mut cards = AndroidCards::new(
            broker,
            CardStop::new(queue),
            ALLOW_NFC | ALLOW_USB | ALLOW_LOOPBACK,
        )
        .with_wait_max(wait_max(mode));
        assert_eq!(super::flow(&mut cards), want, "{mode:?}");
    }
}
