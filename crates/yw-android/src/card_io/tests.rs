//! Card source tests (2026-12-08 A6-1, spec/15 §10): a Java stand-in serves the broker's card lane
//! with the APDU emulator `yubikey::mock::MockCard` behind a fake NFC tag and a fake CCID reader,
//! and `ToyCipher` for the management cipher. No test touches a real card (AGENTS rule 3).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use yw_core::bip32::path::AccountIndex;
use yw_core::secret::Zeroizing;
use yw_core::yubikey::mock::{MockCard, ToyCipher};
use yw_core::yubikey::openpgp::{self, OpenPgp};
use yw_core::yubikey::piv::{MgmtAlgorithm, MgmtCipher};
use yw_core::yubikey::plan::{CardSlot, KeyRole, PgpKey, PivSlot, PlannedSlot};
use yw_core::yubikey::{CardError, CardTransport, TransportFault, apdu};
use yw_engine::events::{KeyJob, KeyQueue};
use yw_engine::yubikey::{
    CardJobError, CardSource, CardStop, EnrolSecrets, MODE, check_pin, enrol_card_serial,
    sign_evm_digest, sign_sol_message, single_card,
};

use super::{
    ALLOW_NFC, ALLOW_USB, AndroidCards, BrokerCipher, CIPHER_DECRYPT, CIPHER_ENCRYPT, KIND_NFC,
    KIND_USB, KIND_USB_READER, ONE_TAP, RELEASE_RESET, RELEASE_RESET_DONE, WAIT_ANSWER_MAX,
};
use crate::io_request::{IoBroker, Op, parse_frame, status};

const SHORT: Duration = Duration::from_millis(20);
const VERIFY: u8 = 0x20;

/// How the stand-in's card shows up.
#[derive(Clone, Copy)]
enum Found {
    /// A tag with this max transceive length.
    Nfc(u32),
    /// A CCID reader: time extensions before each answer, chain part size.
    Usb { extensions: usize, part: usize },
    /// A USB CCID reader that is not Yubico's (2026-12-08 A6-3, `KIND_USB_READER`).
    Reader,
    /// Never: the wait is only ended by a cancel.
    Never,
}

/// Where the stand-in's card stops answering (2026-12-08 A6-1 review).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stall {
    /// Never.
    No,
    /// The CCID power-on is answered with time extensions without end.
    PowerOn,
    /// The first APDU frame: on USB time extensions without end, on NFC no answer at all.
    Frame,
}

/// What the stand-in saw.
#[derive(Default)]
struct Seen {
    waits: usize,
    cancels: usize,
    releases: Vec<u8>,
    frames: usize,
    ciphers: usize,
    /// The card stopped answering (2026-12-10 A6-6 review: the stall tests lock only once it
    /// has, never at a fixed time that the gate's load could put before it).
    stalled: bool,
}

/// The fake CCID reader in front of the card.
struct Reader {
    powered: bool,
    extensions: usize,
    part: usize,
    /// Answers queued for the next reads.
    queue: VecDeque<Vec<u8>>,
    /// The rest of a chained response.
    parts: VecDeque<Vec<u8>>,
    /// Truncate the answer to the first VERIFY.
    truncate_verify: bool,
    stall: Stall,
    /// The sequence number every read answers with a time extension, once stalled.
    stalling: Option<u8>,
}

fn block(seq: u8, status: u8, chain: u8, data: &[u8]) -> Vec<u8> {
    let mut message = vec![0x80];
    message.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
    message.extend_from_slice(&[0, seq, status, 0, chain]);
    message.extend_from_slice(data);
    message
}

impl Reader {
    fn exchange(&mut self, out: &[u8], card: &mut MockCard) -> Vec<u8> {
        if out.is_empty() {
            if let Some(seq) = self.stalling {
                std::thread::sleep(Duration::from_millis(5));
                return block(seq, 0x80, 0, &[]);
            }
            return self.queue.pop_front().unwrap();
        }
        let (kind, seq, level, data) = (out[0], out[6], [out[8], out[9]], &out[10..]);
        let slot = |status: u8| vec![0x81, 0, 0, 0, 0, 0, seq, status, 0, 0];
        match kind {
            0x65 => slot(u8::from(!self.powered)),
            0x63 => {
                card.warm_reset();
                self.powered = false;
                slot(1)
            }
            0x62 if self.stall == Stall::PowerOn => {
                self.stalling = Some(seq);
                block(seq, 0x80, 0, &[])
            }
            0x62 => {
                self.powered = true;
                for _ in 0..self.extensions {
                    self.queue.push_back(block(seq, 0x80, 0, &[]));
                }
                self.queue
                    .push_back(block(seq, 0, 0, &[0x3B, 0x8C, 0x80, 0x01]));
                self.queue.pop_front().unwrap()
            }
            0x6F if level == [0x10, 0] => {
                let part = self.parts.pop_front().unwrap();
                let chain = if self.parts.is_empty() { 0x02 } else { 0x03 };
                block(seq, 0, chain, &part)
            }
            0x6F if self.stall == Stall::Frame => {
                self.stalling = Some(seq);
                block(seq, 0x80, 0, &[])
            }
            0x6F => {
                let verify = data.get(1) == Some(&VERIFY);
                let response = card.transmit(data).unwrap();
                let mut parts: VecDeque<Vec<u8>> =
                    response.chunks(self.part).map(<[u8]>::to_vec).collect();
                let first = parts.pop_front().unwrap();
                let chain = u8::from(!parts.is_empty());
                self.parts = parts;
                for _ in 0..self.extensions {
                    self.queue.push_back(block(seq, 0x80, 0, &[]));
                }
                let mut answer = block(seq, 0, chain, &first);
                if verify && self.truncate_verify {
                    answer.pop();
                    self.truncate_verify = false;
                }
                self.queue.push_back(answer);
                self.queue.pop_front().unwrap()
            }
            _ => unreachable!("unknown CCID message"),
        }
    }
}

/// A Java stand-in serving the card lane until `done`, or, once `drain` is set, until the lane
/// has nothing left for it ([`Java::finish`]).
struct Java {
    seen: Arc<Mutex<Seen>>,
    done: Arc<AtomicBool>,
    drain: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Java {
    fn start(
        broker: &'static IoBroker,
        card: Arc<Mutex<MockCard>>,
        found: Found,
        truncate_verify: bool,
    ) -> Self {
        Self::start_with(broker, card, found, truncate_verify, Stall::No)
    }

    fn start_with(
        broker: &'static IoBroker,
        card: Arc<Mutex<MockCard>>,
        found: Found,
        truncate_verify: bool,
        stall: Stall,
    ) -> Self {
        let seen = Arc::new(Mutex::new(Seen::default()));
        let done = Arc::new(AtomicBool::new(false));
        let drain = Arc::new(AtomicBool::new(false));
        let thread = std::thread::spawn({
            let seen = Arc::clone(&seen);
            let done = Arc::clone(&done);
            let drain = Arc::clone(&drain);
            move || {
                let (extensions, part) = match found {
                    Found::Usb { extensions, part } => (extensions, part),
                    Found::Reader | Found::Nfc(_) | Found::Never => (0, 300),
                };
                let mut reader = Reader {
                    powered: true,
                    extensions,
                    part,
                    queue: VecDeque::new(),
                    parts: VecDeque::new(),
                    truncate_verify,
                    stall,
                    stalling: None,
                };
                while !done.load(Ordering::SeqCst) {
                    // Read before the take: a take that finds nothing after the drain began is
                    // the end (read after it, a take that came up empty just before Rust's last
                    // cancel would end the thread with that cancel still queued).
                    let draining = drain.load(Ordering::SeqCst);
                    let frame = broker.take(SHORT);
                    if frame.is_none() && draining {
                        break;
                    }
                    let Some(frame) = frame else { continue };
                    let (op, _, id, body) = parse_frame(&frame).unwrap();
                    let mut seen = seen.lock().unwrap();
                    let answer = |code: i32, body: Vec<u8>| {
                        broker.complete(id, code, Zeroizing::new(body));
                    };
                    if op == Op::Cancel.number() {
                        seen.cancels += 1;
                    } else if op == Op::CardWait.number() {
                        seen.waits += 1;
                        match found {
                            Found::Nfc(max) => {
                                let mut facts = vec![KIND_NFC];
                                facts.extend_from_slice(&max.to_le_bytes());
                                answer(status::OK, facts);
                            }
                            Found::Usb { .. } | Found::Reader => {
                                let kind = if matches!(found, Found::Reader) {
                                    KIND_USB_READER
                                } else {
                                    KIND_USB
                                };
                                let mut facts = vec![kind];
                                facts.extend_from_slice(&3_072_u32.to_le_bytes());
                                facts.extend_from_slice(&0x0004_00BA_u32.to_le_bytes());
                                answer(status::OK, facts);
                            }
                            Found::Never => {}
                        }
                    } else if op == Op::CardNfc.number() {
                        seen.frames += 1;
                        if stall == Stall::Frame {
                            seen.stalled = true;
                            continue;
                        }
                        let response = card.lock().unwrap().transmit(body).unwrap();
                        answer(status::OK, response);
                    } else if op == Op::CardUsb.number() {
                        seen.frames += 1;
                        let message = reader.exchange(body, &mut card.lock().unwrap());
                        seen.stalled |= reader.stalling.is_some();
                        answer(status::OK, message);
                    } else if op == Op::CardRelease.number() {
                        let flags = body[0];
                        seen.releases.push(flags);
                        if flags & RELEASE_RESET != 0 && flags & RELEASE_RESET_DONE == 0 {
                            card.lock().unwrap().warm_reset();
                        }
                        answer(status::OK, Vec::new());
                    } else if op == Op::CardCipher.number() {
                        seen.ciphers += 1;
                        let algorithm = MgmtAlgorithm::from_code(body[0]).unwrap();
                        let (key, block) = body[2..].split_at(algorithm.key_len());
                        let result = if body[1] == CIPHER_ENCRYPT {
                            ToyCipher.encrypt_block(algorithm, key, block)
                        } else {
                            assert_eq!(body[1], CIPHER_DECRYPT);
                            ToyCipher.decrypt_block(algorithm, key, block)
                        };
                        answer(status::OK, result.unwrap().to_vec());
                    } else {
                        unreachable!("not a card op: {op}");
                    }
                }
            }
        });
        Self {
            seen,
            done,
            drain,
            thread: Some(thread),
        }
    }

    fn seen<T>(&self, read: impl FnOnce(&Seen) -> T) -> T {
        read(&self.seen.lock().unwrap())
    }

    /// Ends the stand-in once it took every frame queued for it and handled each in full
    /// (2026-12-11 android-a6 phase review): call it only when Rust queues nothing more, e.g.
    /// after the call returned. Each cancel frame is queued by `IoBroker::cancel_card` before the
    /// call returns, and only a `take` begun after the drain was set that finds nothing for
    /// [`SHORT`] ends the thread, so the counts read after it are final: no frame taken and not yet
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

fn broker() -> &'static IoBroker {
    Box::leak(Box::new(IoBroker::new()))
}

fn source(broker: &'static IoBroker, queue: &Arc<KeyQueue>) -> AndroidCards {
    AndroidCards::new(
        broker,
        CardStop::new(Arc::clone(queue)),
        ALLOW_NFC | ALLOW_USB,
    )
}

fn seed() -> [u8; 64] {
    let phrase = format!("{} about", ["abandon"; 11].join(" "));
    *yw_core::bip39::Mnemonic::parse(&phrase)
        .unwrap()
        .to_seed(&yw_core::password::Bip39Passphrase::empty())
        .unwrap()
        .expose()
}

/// Whether another program could sign on the card now without a PIN (spec/10 §5.1).
fn other_program_signs(card: &Arc<Mutex<MockCard>>) -> bool {
    let frames = apdu::encode(&openpgp::sign(PgpKey::Sig, &[9; 32]), MODE).unwrap();
    let answer = card.lock().unwrap().transmit(&frames[0]).unwrap();
    answer.ends_with(&[0x90, 0x00])
}

/// The emulator enrolled (USB, through the broker's management cipher) and then used for the PIN
/// check and signatures over both transports; after every session nothing is left verified, and a
/// signing session writes nothing.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one scenario: enrol, then every transport in turn"
)]
fn the_mock_card_enrols_and_signs_over_both_transports() {
    let card = Arc::new(Mutex::new(MockCard::new(7_700_021)));
    let queue = Arc::new(KeyQueue::default());
    let evm = KeyRole::Evm {
        index: AccountIndex::ZERO,
        btc: None,
    };
    let sol = KeyRole::Sol {
        index: AccountIndex::ZERO,
    };
    let records = {
        let broker = broker();
        let java = Java::start(
            broker,
            Arc::clone(&card),
            Found::Usb {
                extensions: 2,
                part: 100,
            },
            false,
        );
        let mut usb = source(broker, &queue);
        let facts = single_card(&mut usb).unwrap();
        assert_eq!(facts.serial, 7_700_021);
        let enrolled = enrol_card_serial(
            &mut usb,
            facts.serial,
            &seed(),
            &[
                PlannedSlot::recommended(CardSlot::OpenPgp(PgpKey::Sig), evm),
                PlannedSlot::recommended(CardSlot::Piv(PivSlot::new(0x82).unwrap()), sol),
            ],
            &[],
            &EnrolSecrets {
                admin_pin: b"12345678",
                management_key: &yw_core::yubikey::piv::DEFAULT_MANAGEMENT_KEY,
                piv_pin: b"",
                admin_last_try: false,
                piv_last_try: false,
                overwrite: false,
            },
        )
        .unwrap();
        assert!(java.seen(|seen| seen.ciphers) >= 2, "the cipher op served");
        assert_eq!(
            java.seen(|seen| seen.releases.clone()),
            [0, RELEASE_RESET | RELEASE_RESET_DONE],
            "a read-only session leaves the card, the enrolment powers it off"
        );
        assert!(!other_program_signs(&card));
        vec![enrolled.record]
    };
    for found in [
        Found::Nfc(261),
        Found::Usb {
            extensions: 0,
            part: 300,
        },
        Found::Usb {
            extensions: 3,
            part: 64,
        },
    ] {
        let broker = broker();
        let java = Java::start(broker, Arc::clone(&card), found, false);
        let mut cards = source(broker, &queue);
        card.lock().unwrap().log.clear();
        check_pin(&mut cards, &records, evm, b"654321").unwrap_or_else(|error| {
            // The emulator's PIN is the factory one; a wrong PIN is a card answer.
            assert!(matches!(
                error,
                CardJobError::Card(CardError::WrongPin { .. })
            ));
        });
        check_pin(&mut cards, &records, evm, b"123456").unwrap();
        assert!(
            !other_program_signs(&card),
            "nothing verified after the check"
        );
        let (_, signature) = sign_evm_digest(
            &mut cards,
            &records,
            AccountIndex::ZERO,
            b"123456",
            [5; 32],
            &mut yw_core::yubikey::nonce::NonceRecord::default(),
        )
        .unwrap();
        assert_ne!(signature, [0; 64]);
        assert!(
            !other_program_signs(&card),
            "nothing verified after a signature"
        );
        let message = vec![7_u8; 1_000];
        sign_sol_message(
            &mut cards,
            &records,
            AccountIndex::ZERO,
            b"123456",
            &message,
            &mut yw_core::yubikey::nonce::NonceRecord::default(),
        )
        .unwrap();
        assert!(!card.lock().unwrap().saw_write(), "signing writes nothing");
        let releases = java.seen(|seen| seen.releases.clone());
        let reset = match found {
            Found::Nfc(_) => RELEASE_RESET,
            _ => RELEASE_RESET | RELEASE_RESET_DONE,
        };
        assert_eq!(releases, [reset; 4], "every session that verified resets");
        assert_eq!(java.seen(|seen| (seen.waits, seen.cancels)), (4, 0));
    }
    // The control: without a reset another program could sign.
    {
        let mut card_now = card.lock().unwrap();
        let mut session = OpenPgp::open(&mut *card_now, MODE).unwrap();
        session.verify(PgpKey::Sig.pw(), b"123456").unwrap();
    }
    assert!(other_program_signs(&card));
}

/// A lock while nobody taps: the wait ends within a poll, Java's wait is cancelled, nothing sent.
#[test]
fn a_lock_ends_the_wait_for_a_card() {
    let card = Arc::new(Mutex::new(MockCard::new(7_700_022)));
    let queue = Arc::new(KeyQueue::default());
    let broker = broker();
    let java = Java::start(broker, Arc::clone(&card), Found::Never, false);
    let mut cards = source(broker, &queue);
    // 2026-12-10 A6-6 review: the lock comes once Java took the wait (before, after a fixed
    // 300 ms, which the gate's load could put before Java took it: then the wait left the queue
    // with no cancel frame, `IoBroker::cancel_card`, and the count below was 0).
    let locker = std::thread::spawn({
        let queue = Arc::clone(&queue);
        let seen = Arc::clone(&java.seen);
        move || {
            let deadline = Instant::now() + Duration::from_mins(1);
            while seen.lock().unwrap().waits == 0 && Instant::now() < deadline {
                std::thread::sleep(SHORT);
            }
            queue.push(1, KeyJob::Lock);
        }
    });
    let started = Instant::now();
    let result = cards.each_card(&mut |_, _| unreachable!("no card came"));
    locker.join().unwrap();
    assert_eq!(result, Err(CardError::Transport(TransportFault::NoCard)));
    assert!(started.elapsed() < Duration::from_mins(1));
    let deadline = Instant::now() + Duration::from_mins(1);
    while java.seen(|seen| seen.cancels) == 0 && Instant::now() < deadline {
        std::thread::sleep(SHORT);
    }
    assert_eq!(
        java.seen(|seen| (seen.waits, seen.cancels, seen.frames)),
        (1, 1, 0)
    );
    // A lock already waiting: no wait is even asked.
    assert_eq!(
        cards.each_card(&mut |_, _| unreachable!("no card came")),
        Err(CardError::Transport(TransportFault::NoCard))
    );
    assert_eq!(java.seen(|seen| seen.waits), 1);
    assert!(card.lock().unwrap().log.is_empty());
}

/// 2026-12-08 A6-1 review: Java finds a card just as the wait is stopped (its answer lands after
/// the last poll and before the stop is acted on). The card Java now holds is let go — one
/// release, no reset, no cancel frame (Java's wait is over) — and nothing is sent to it.
#[test]
fn a_card_found_as_the_wait_is_stopped_is_let_go() {
    for found in [
        Found::Nfc(1_024),
        Found::Usb {
            extensions: 0,
            part: 300,
        },
    ] {
        let card = Arc::new(Mutex::new(MockCard::new(7_700_027)));
        let queue = Arc::new(KeyQueue::default());
        let broker = broker();
        let java = Java::start(broker, Arc::clone(&card), found, false);
        let cards = source(broker, &queue);
        let id = broker
            .submit_card(Op::CardWait, &[ALLOW_NFC | ALLOW_USB], WAIT_ANSWER_MAX)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        // The stand-in answers under its own lock: once it counts the wait, the answer is in.
        while java.seen(|seen| seen.waits) == 0 && Instant::now() < deadline {
            std::thread::sleep(SHORT);
        }
        queue.push(1, KeyJob::Lock);
        assert_eq!(
            cards.end_wait(id, "stop"),
            CardError::Transport(TransportFault::NoCard)
        );
        assert_eq!(
            java.seen(|seen| (seen.waits, seen.cancels, seen.releases.clone(), seen.frames)),
            (1, 0, vec![0], 0)
        );
        assert!(card.lock().unwrap().log.is_empty());
    }
}

/// 2026-12-08 A6-1 review: a lock asked for while a reader or tag holds a frame before the commit
/// line — the USB power cycle answered with time extensions without end, the first frame answered
/// so on USB or not at all on NFC — ends the session within a poll, never after the exchange's 30 s;
/// no PIN goes to the card, and the card is reset only where the power-on began.
#[test]
fn a_lock_stops_a_stalled_frame_before_the_commit() {
    for (found, stall, releases) in [
        (
            Found::Usb {
                extensions: 0,
                part: 300,
            },
            Stall::PowerOn,
            vec![RELEASE_RESET],
        ),
        (
            Found::Usb {
                extensions: 0,
                part: 300,
            },
            Stall::Frame,
            vec![0],
        ),
        (Found::Nfc(1_024), Stall::Frame, vec![0]),
    ] {
        let mut mock = MockCard::new(7_700_028);
        mock.pgp_attributes[0] = openpgp::secp256k1_attributes();
        mock.pgp_keys[0] = Some([7; 32]);
        let card = Arc::new(Mutex::new(mock));
        let queue = Arc::new(KeyQueue::default());
        let broker = broker();
        let java = Java::start_with(broker, Arc::clone(&card), found, false, stall);
        let mut cards = source(broker, &queue);
        // 2026-12-10 A6-6 review: the lock comes once the card stalled (before, after a fixed
        // 300 ms, which the gate's load could put before the session reached the stall).
        let locker = std::thread::spawn({
            let queue = Arc::clone(&queue);
            let seen = Arc::clone(&java.seen);
            move || {
                let deadline = Instant::now() + Duration::from_mins(1);
                while !seen.lock().unwrap().stalled && Instant::now() < deadline {
                    std::thread::sleep(SHORT);
                }
                queue.push(1, KeyJob::Lock);
            }
        });
        let started = Instant::now();
        let mut opened = None;
        let result = cards.each_card(&mut |transport, _| {
            opened = Some(
                OpenPgp::open(transport, MODE)
                    .and_then(|mut session| session.verify(PgpKey::Sig.pw(), b"123456")),
            );
            true
        });
        locker.join().unwrap();
        // Within a poll of the lock, never after the exchange's 30 s (2026-12-10 A6-6 review: the
        // bound counts the way to the stall too, so it is no longer 5 s under the gate's load).
        assert!(started.elapsed() < Duration::from_secs(20), "within a poll");
        if stall == Stall::PowerOn {
            assert_eq!(result, Err(CardError::Transport(TransportFault::NoCard)));
            assert_eq!(opened, None);
        } else {
            assert_eq!(result, Ok(()));
            assert_eq!(
                opened,
                Some(Err(CardError::Transport(TransportFault::NoCard)))
            );
        }
        assert!(
            card.lock()
                .unwrap()
                .log
                .iter()
                .all(|[_, ins, _, _]| *ins != VERIFY),
            "no VERIFY reached the card"
        );
        assert_eq!(java.seen(|seen| seen.releases.clone()), releases);
    }
}

/// The wait ends at its cap, and Java's wait with it.
#[test]
fn the_wait_for_a_card_ends_at_its_cap() {
    let card = Arc::new(Mutex::new(MockCard::new(7_700_023)));
    let queue = Arc::new(KeyQueue::default());
    let broker = broker();
    let mut java = Java::start(broker, card, Found::Never, false);
    let mut cards = source(broker, &queue).with_wait_max(Duration::from_millis(300));
    assert_eq!(
        cards.each_card(&mut |_, _| unreachable!("no card came")),
        Err(CardError::Transport(TransportFault::NoCard))
    );
    // 2026-12-10 A6-6 review: the wait Java took is cancelled; one the 300 ms cap ended before
    // Java took it (the gate's load) leaves the queue with no cancel frame. Before, exactly one
    // cancel within 5 s, which load could break. 2026-12-11 android-a6 phase review: the counts
    // are read once the stand-in has handled every frame it took (`Java::finish`); before, a
    // settle loop read them while a taken wait could still be uncounted or its cancel on its way.
    java.finish();
    let (waits, cancels) = java.seen(|seen| (seen.waits, seen.cancels));
    assert!(waits <= 1, "{waits} waits");
    assert_eq!(cancels, waits);
}

/// A lock after the tap and before VERIFY: the PIN never goes to the card and the card is left as
/// it was; after VERIFY a lock never stops the job (spec/10 §10).
#[test]
fn a_lock_stops_a_session_only_before_verify() {
    for found in [
        Found::Nfc(1_024),
        Found::Usb {
            extensions: 1,
            part: 300,
        },
    ] {
        let mut mock = MockCard::new(7_700_024);
        mock.pgp_attributes[0] = openpgp::secp256k1_attributes();
        mock.pgp_keys[0] = Some([7; 32]);
        let card = Arc::new(Mutex::new(mock));
        let queue = Arc::new(KeyQueue::default());
        let broker = broker();
        let java = Java::start(broker, Arc::clone(&card), found, false);
        let mut cards = source(broker, &queue);
        let mut outcome = None;
        cards
            .each_card(&mut |transport, _| {
                let mut session = OpenPgp::open(transport, MODE).unwrap();
                queue.push(1, KeyJob::Lock);
                outcome = Some(session.verify(PgpKey::Sig.pw(), b"123456"));
                true
            })
            .unwrap();
        assert_eq!(
            outcome,
            Some(Err(CardError::Transport(TransportFault::NoCard)))
        );
        assert!(
            card.lock()
                .unwrap()
                .log
                .iter()
                .all(|[_, ins, _, _]| *ins != VERIFY),
            "no VERIFY reached the card"
        );
        assert_eq!(java.seen(|seen| seen.releases.clone()), [0]);
        let _ = queue.pop();
        // Past VERIFY: the lock waits for the signature.
        let mut signed = None;
        cards
            .each_card(&mut |transport, _| {
                let mut session = OpenPgp::open(transport, MODE).unwrap();
                session.verify(PgpKey::Sig.pw(), b"123456").unwrap();
                queue.push(2, KeyJob::Lock);
                signed = Some(
                    session
                        .sign_digest(PgpKey::Sig, b"123456", &[1; 32])
                        .is_ok(),
                );
                true
            })
            .unwrap();
        assert_eq!(signed, Some(true));
        assert_eq!(java.seen(|seen| seen.releases.len()), 2);
        assert!(!other_program_signs(&card));
    }
}

/// A truncated answer to VERIFY is an error, never success, ends the session (the PIN is not
/// sent again) and the card is still reset.
#[test]
fn a_lost_verify_answer_ends_the_session_and_is_never_resent() {
    let mut mock = MockCard::new(7_700_025);
    mock.pgp_attributes[0] = openpgp::secp256k1_attributes();
    mock.pgp_keys[0] = Some([7; 32]);
    let card = Arc::new(Mutex::new(mock));
    let queue = Arc::new(KeyQueue::default());
    let broker = broker();
    let java = Java::start(
        broker,
        Arc::clone(&card),
        Found::Usb {
            extensions: 0,
            part: 300,
        },
        true,
    );
    let mut cards = source(broker, &queue);
    let mut results = Vec::new();
    cards
        .each_card(&mut |transport, _| {
            let mut session = OpenPgp::open(transport, MODE).unwrap();
            results.push(session.verify(PgpKey::Sig.pw(), b"123456"));
            results.push(session.verify(PgpKey::Sig.pw(), b"123456"));
            true
        })
        .unwrap();
    assert_eq!(
        results,
        [Err(CardError::Malformed), Err(CardError::Malformed)]
    );
    let verifies = card
        .lock()
        .unwrap()
        .log
        .iter()
        .filter(|[_, ins, _, _]| *ins == VERIFY)
        .count();
    assert_eq!(verifies, 1, "the PIN went once");
    assert_eq!(
        java.seen(|seen| seen.releases.clone()),
        [RELEASE_RESET | RELEASE_RESET_DONE]
    );
    assert!(!other_program_signs(&card));
}

/// A tag whose frames are shorter than 261 bytes is refused before any frame (spec/15 §10); a
/// wait answer of a kind not allowed is refused and the card let go.
#[test]
fn a_short_tag_or_a_card_not_asked_for_is_refused() {
    let card = Arc::new(Mutex::new(MockCard::new(7_700_026)));
    let queue = Arc::new(KeyQueue::default());
    let broker = broker();
    let java = Java::start(broker, Arc::clone(&card), Found::Nfc(253), false);
    let mut cards = source(broker, &queue);
    assert_eq!(
        cards.each_card(&mut |_, _| unreachable!("refused")),
        Err(CardError::Transport(TransportFault::NoReader))
    );
    let mut usb_only = AndroidCards::new(broker, CardStop::new(Arc::clone(&queue)), ALLOW_USB);
    assert_eq!(
        usb_only.each_card(&mut |_, _| unreachable!("refused")),
        Err(CardError::Transport(TransportFault::Io))
    );
    assert_eq!(
        java.seen(|seen| (seen.frames, seen.releases.clone())),
        (0, vec![0, 0])
    );
    assert!(card.lock().unwrap().log.is_empty());
}

/// 2026-12-08 A6-3 review (spec/15 §18 115 (1)): the app's USB-only source takes no other USB
/// CCID reader — a card on it may be reached over the air (NFC, which waits for A6-4's switch).
/// The reader is let go with no reset, no APDU (not even the CCID power cycle) goes out, and the
/// session ends `NoReader`; a source that allows NFC too takes it (as `Nfc`, the tests above).
#[test]
fn a_usb_only_source_takes_no_other_reader() {
    let card = Arc::new(Mutex::new(MockCard::new(7_700_027)));
    let queue = Arc::new(KeyQueue::default());
    let broker = broker();
    let java = Java::start(broker, Arc::clone(&card), Found::Reader, false);
    let mut usb_only = AndroidCards::new(broker, CardStop::new(Arc::clone(&queue)), ALLOW_USB);
    assert_eq!(
        usb_only.each_card(&mut |_, _| unreachable!("refused")),
        Err(CardError::Transport(TransportFault::NoReader))
    );
    assert_eq!(
        java.seen(|seen| (seen.waits, seen.frames, seen.releases.clone())),
        (1, 0, vec![0])
    );
    assert!(card.lock().unwrap().log.is_empty(), "no APDU");
    let mut both = source(broker, &queue);
    assert_eq!(both.each_card(&mut |_, _| true), Ok(()));
    assert_eq!(java.seen(|seen| seen.waits), 2);
}

/// 2026-12-09 A6-4 (spec/15 §10, §18 66, 116): the app's source takes a tag (and another reader)
/// only for a wait that starts while the NFC signing switch is on: off, a tag is let go unused
/// (`Io`, as a source without NFC) and a reader too (`NoReader`); on, both are taken.
#[test]
fn nfc_is_taken_only_while_its_switch_is_on() {
    for found in [Found::Nfc(261), Found::Reader] {
        let card = Arc::new(Mutex::new(MockCard::new(7_700_032)));
        let queue = Arc::new(KeyQueue::default());
        let broker = broker();
        let java = Java::start(broker, Arc::clone(&card), found, false);
        let switch = yw_engine::yubikey::NfcSwitch::new();
        let mut app = AndroidCards::new(broker, CardStop::new(Arc::clone(&queue)), ALLOW_USB)
            .with_nfc(switch.clone());
        let off = app.each_card(&mut |_, _| unreachable!("refused"));
        assert!(
            matches!(
                off,
                Err(CardError::Transport(
                    TransportFault::Io | TransportFault::NoReader
                ))
            ),
            "{off:?}"
        );
        assert!(card.lock().unwrap().log.is_empty(), "no APDU while off");
        switch.set(true);
        assert_eq!(app.each_card(&mut |_, _| true), Ok(()));
        let mut visited = false;
        app.each_card(&mut |transport, _| {
            visited = true;
            let mut pgp = OpenPgp::open(transport, MODE).unwrap();
            switch.set(false);
            let stopped = Err(CardError::Transport(TransportFault::NoCard));
            assert_eq!(pgp.verify(PgpKey::Sig.pw(), b"123456"), stopped);
            switch.set(true);
            assert_eq!(pgp.verify(PgpKey::Sig.pw(), b"123456"), stopped);
            true
        })
        .unwrap();
        assert!(visited);
        assert!(!card.lock().unwrap().log.iter().any(|h| h[1] == 0x20));
        switch.set(false);
        let again = app.each_card(&mut |_, _| unreachable!("refused"));
        assert!(again.is_err(), "{again:?}");
        drop(java);
    }
}

/// The cipher does one block of the four algorithms only: wrong lengths never leave Rust, a
/// wrong-length answer is refused.
#[test]
fn the_management_cipher_takes_one_exact_block() {
    let broker = broker();
    let cipher = BrokerCipher { broker };
    for (algorithm, key, block) in [
        (MgmtAlgorithm::Aes128, 15, 16),
        (MgmtAlgorithm::Aes256, 32, 32),
        (MgmtAlgorithm::TripleDes, 24, 16),
    ] {
        assert_eq!(
            cipher
                .encrypt_block(algorithm, &vec![1; key], &vec![2; block])
                .map(|_| ()),
            Err(CardError::Internal)
        );
    }
    assert!(broker.take(SHORT).is_none(), "nothing went to Java");
    let java = std::thread::spawn(move || {
        let frame = broker.take(Duration::from_secs(5)).unwrap();
        let (op, _, id, body) = parse_frame(&frame).unwrap();
        assert_eq!(op, Op::CardCipher.number());
        assert_eq!(body.len(), 2 + 16 + 16);
        assert_eq!(&body[..2], &[MgmtAlgorithm::Aes128.code(), CIPHER_DECRYPT]);
        broker.complete(id, status::OK, Zeroizing::new(vec![0; 15]));
    });
    assert_eq!(
        cipher
            .decrypt_block(MgmtAlgorithm::Aes128, &[1; 16], &[2; 16])
            .map(|_| ()),
        Err(CardError::Internal)
    );
    java.join().unwrap();
}

#[test]
fn debug_names_no_bytes() {
    let queue = Arc::new(KeyQueue::default());
    let cards = source(broker(), &queue);
    assert_eq!(
        format!("{cards:?}"),
        format!("AndroidCards {{ allow: {}, .. }}", ALLOW_NFC | ALLOW_USB)
    );
}

/// The emulator enrolled over USB through the broker (as in
/// [`the_mock_card_enrols_and_signs_over_both_transports`]), its command log cleared.
fn enrolled_card() -> (
    Arc<Mutex<MockCard>>,
    Vec<yw_core::yubikey::record::HwKeyRecord>,
) {
    let card = Arc::new(Mutex::new(MockCard::new(7_700_021)));
    let queue = Arc::new(KeyQueue::default());
    let broker = broker();
    let _java = Java::start(
        broker,
        Arc::clone(&card),
        Found::Usb {
            extensions: 0,
            part: 300,
        },
        false,
    );
    let mut usb = source(broker, &queue);
    let enrolled = enrol_card_serial(
        &mut usb,
        7_700_021,
        &seed(),
        &[
            PlannedSlot::recommended(
                CardSlot::OpenPgp(PgpKey::Sig),
                KeyRole::Evm {
                    index: AccountIndex::ZERO,
                    btc: None,
                },
            ),
            PlannedSlot::recommended(
                CardSlot::Piv(PivSlot::new(0x82).unwrap()),
                KeyRole::Sol {
                    index: AccountIndex::ZERO,
                },
            ),
        ],
        &[],
        &EnrolSecrets {
            admin_pin: b"12345678",
            management_key: &yw_core::yubikey::piv::DEFAULT_MANAGEMENT_KEY,
            piv_pin: b"",
            admin_last_try: false,
            piv_last_try: false,
            overwrite: false,
        },
    )
    .unwrap();
    card.lock().unwrap().log.clear();
    (card, vec![enrolled.record])
}

/// 2026-12-08 A6-2 review (spec/15 §10, spec/10 §5.1): on the real Android source, a tag (NFC)
/// refuses every operation that writes a secret or erases — enrolment, a new PIN, the PIV
/// management key, the PIN defaults, re-slotting, clearing — before any frame reaches the
/// broker's card lane; over USB-C the same operations reach the card. The engine's
/// `nfc_refuses_every_write_before_any_frame` proves the rule on its test double; this one proves
/// `AndroidCards` reports its link. 2026-12-08 A6-3 (spec/15 §10 A6-2 item 6, §18 114 (9)): a USB
/// CCID reader that is not Yubico's refuses them as a tag does — its CCID power cycle runs (bulk
/// messages), but no APDU reaches the card.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one scenario: the six write operations on both links"
)]
fn a_tag_refuses_every_write_before_any_frame_and_usb_reaches_the_card() {
    use yw_engine::yubikey::{LastTries, PinTarget};
    let refused = |error: &CardJobError| {
        matches!(
            error,
            CardJobError::Card(CardError::NfcRefused)
                | CardJobError::Enrol(yw_core::yubikey::enrol::EnrolError::Card(
                    CardError::NfcRefused
                ))
        )
    };
    for found in [
        Found::Nfc(261),
        Found::Usb {
            extensions: 0,
            part: 300,
        },
        Found::Reader,
    ] {
        let nfc = matches!(found, Found::Nfc(_) | Found::Reader);
        let (card, records) = enrolled_card();
        let record = &records[0];
        let queue = Arc::new(KeyQueue::default());
        let broker = broker();
        let java = Java::start(broker, Arc::clone(&card), found, false);
        let mut cards = source(broker, &queue);
        assert!(cards.one_tap(), "one wait is one card a person brings");
        let results = [
            enrol_card_serial(
                &mut cards,
                7_700_021,
                &[8; 64],
                &[PlannedSlot::recommended(
                    CardSlot::OpenPgp(PgpKey::Aut),
                    KeyRole::Evm {
                        index: AccountIndex::new(1).unwrap(),
                        btc: None,
                    },
                )],
                &records,
                &EnrolSecrets {
                    admin_pin: b"12345678",
                    management_key: b"",
                    piv_pin: b"",
                    admin_last_try: false,
                    piv_last_try: false,
                    overwrite: false,
                },
            )
            .map(drop),
            yw_engine::yubikey::change_card_pin(
                &mut cards,
                7_700_021,
                PinTarget::OpenPgpUser,
                (b"123456", b"24681357"),
                false,
            ),
            yw_engine::yubikey::protect_management_key(&mut cards, 7_700_021, (b"123456", false)),
            yw_engine::yubikey::set_pins(
                &mut cards,
                7_700_021,
                (true, true),
                (b"", b"24681357"),
                LastTries::default(),
            )
            .map(drop),
            yw_engine::yubikey::reslot_card(
                &mut cards,
                &[7; 64],
                record,
                &[],
                &[],
                (b"12345678", false),
            )
            .map(drop),
            yw_engine::yubikey::clear_card(
                &mut cards,
                record,
                yw_core::yubikey::manage::ClearPlan {
                    openpgp: None,
                    piv: Some(yw_core::yubikey::manage::ClearMethod::OurSlots),
                },
                (b"", false),
                (b"123456", false),
            )
            .map(drop),
        ];
        for (index, result) in results.into_iter().enumerate() {
            let is_refused = result.as_ref().is_err_and(refused);
            assert_eq!(is_refused, nfc, "op {index}: {result:?}");
        }
        let (waits, frames) = java.seen(|seen| (seen.waits, seen.frames));
        assert_eq!(waits, 6, "each operation waits for its card");
        if matches!(found, Found::Reader) {
            // Only the CCID power cycle (slot status, off, on) per session: no APDU.
            assert_eq!(frames, 6 * 3, "no APDU through another reader");
            assert!(
                card.lock().unwrap().log.is_empty(),
                "nothing reached the card"
            );
        } else if nfc {
            assert_eq!(frames, 0, "no frame over NFC");
            assert!(
                card.lock().unwrap().log.is_empty(),
                "nothing reached the card"
            );
        } else {
            assert!(frames > 0);
            assert!(
                !card.lock().unwrap().log.is_empty(),
                "USB-C reaches the card"
            );
        }
    }
}

/// 2026-12-08 A6-2 review (spec/15 §10, spec/10 §9.2): a card signing job on the real Android
/// source, over NFC and over USB-C, is one wait and one session: the PIN's counter is read, the
/// PIN check's VERIFY goes before the first signature (and one VERIFY right before each
/// signature), and the session ends with the reset that clears the verified state.
#[test]
fn a_card_job_is_one_wait_and_one_session_with_verify_before_the_signature() {
    const SIGN: [u8; 2] = [0x2A, 0x87];
    for found in [
        Found::Nfc(261),
        Found::Usb {
            extensions: 1,
            part: 64,
        },
    ] {
        let (card, records) = enrolled_card();
        let queue = Arc::new(KeyQueue::default());
        let broker = broker();
        let java = Java::start(broker, Arc::clone(&card), found, false);
        let mut cards = source(broker, &queue);
        for role in [
            KeyRole::Evm {
                index: AccountIndex::ZERO,
                btc: None,
            },
            KeyRole::Sol {
                index: AccountIndex::ZERO,
            },
        ] {
            card.lock().unwrap().log.clear();
            let before = java.seen(|seen| (seen.waits, seen.releases.len()));
            let made = yw_engine::yubikey::card_job(
                &mut cards,
                &records,
                role,
                (b"123456", None),
                &mut yw_core::yubikey::nonce::NonceRecord::default(),
                &mut |signer| match role {
                    KeyRole::Sol { .. } => signer.sol(b"one tap").map(drop),
                    _ => signer.evm([3; 32]).map(drop),
                },
            )
            .unwrap();
            made.unwrap();
            let after = java.seen(|seen| (seen.waits, seen.releases.len()));
            assert_eq!(
                (after.0 - before.0, after.1 - before.1),
                (1, 1),
                "one wait, one session"
            );
            let reset = match found {
                Found::Nfc(_) => RELEASE_RESET,
                _ => RELEASE_RESET | RELEASE_RESET_DONE,
            };
            assert_eq!(java.seen(|seen| *seen.releases.last().unwrap()), reset);
            let ins: Vec<u8> = card
                .lock()
                .unwrap()
                .log
                .iter()
                .map(|[_, ins, _, _]| *ins)
                .collect();
            // The PIN check's VERIFY, then one VERIFY right before the one signature (spec/15
            // §10 item 2): never a VERIFY more.
            let verifies: usize = ins.iter().map(|ins| usize::from(*ins == VERIFY)).sum();
            assert_eq!(verifies, 2, "{ins:02x?}");
            assert_eq!(ins.iter().filter(|ins| SIGN.contains(ins)).count(), 1);
            let first_verify = ins.iter().position(|ins| *ins == VERIFY).unwrap();
            let first_sign = ins.iter().position(|ins| SIGN.contains(ins)).unwrap();
            assert!(first_verify < first_sign, "{ins:02x?}");
            assert!(!other_program_signs(&card), "nothing left verified");
        }
        assert_eq!(java.seen(|seen| seen.cancels), 0);
    }
}

/// 2026-12-08 A6-3 (spec/15 §10, §18 114 (8)): the source's `one_tap` and the shell's
/// `Services::card_tap` are one value, [`ONE_TAP`]: the shell names it (this test reads the
/// shell's source; before, the shell said `true` on its own).
#[test]
fn one_tap_is_the_one_value_the_shell_reads() {
    let queue = Arc::new(KeyQueue::default());
    let cards = source(broker(), &queue);
    assert_eq!(cards.one_tap(), ONE_TAP);
    let shell = include_str!("../shell.rs");
    assert!(shell.contains("card_tap: crate::card_io::ONE_TAP,"));
    assert!(!shell.contains("card_tap: true"));
}

#[test]
fn review2_turning_nfc_off_ends_an_active_wait() {
    let card = Arc::new(Mutex::new(MockCard::new(7_700_022)));
    let broker = broker();
    let java = Java::start(broker, card, Found::Never, false);
    let switch = yw_engine::yubikey::NfcSwitch::new();
    switch.set(true);
    let mut app = AndroidCards::new(
        broker,
        CardStop::new(Arc::new(KeyQueue::default())),
        ALLOW_USB,
    )
    .with_nfc(switch.clone())
    .with_wait_max(Duration::from_mins(1));
    let seen = Arc::clone(&java.seen);
    let off = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_mins(1);
        while seen.lock().unwrap().waits == 0 && Instant::now() < deadline {
            std::thread::sleep(SHORT);
        }
        assert_ne!(seen.lock().unwrap().waits, 0);
        let flip = Instant::now();
        switch.set(false);
        flip
    });
    assert!(app.each_card(&mut |_, _| unreachable!()).is_err());
    let ended = Instant::now();
    let flip = off.join().unwrap();
    assert!(ended >= flip && ended.duration_since(flip) < Duration::from_secs(20));
}
