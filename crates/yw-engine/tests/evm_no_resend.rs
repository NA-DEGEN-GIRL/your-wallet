//! An EVM transaction the wallet decided not to re-send is never re-sent automatically (2026-12-13
//! A7-11, review findings F01 and F02; spec/03 §4.4, §5.3, §5.4-3):
//!
//! - the RPC worker: a tracking round queued before the first broadcast was refused (its journal
//!   snapshot still without the `manual_resend` flag) sends nothing, the user's `재전송` sends
//!   the bytes once again, and a `폐기` stops a round queued ahead of it ([`apply_queued_stops`]);
//!   since the A7-11 review (the same day) also: a round answered with another hash stops older
//!   rounds, a broadcast queued before a `폐기` is dropped unsent, and the worker loop [`run`]
//!   itself applies a `폐기` before the jobs queued ahead of it;
//! - the wallet: a refusal's no-resend flag rides on every journal write until a journal answer
//!   shows it committed, is written by the first read after an unlock when the refusal came while
//!   locked, keeps tracking from re-sending meanwhile, and a `폐기` stops the worker first; since
//!   the A7-11 review a tracking round's `HashMismatch` rides the same way.
//!
//! A fake transport, the wallet's jobs caught on channels and journal answers fed in by hand: no
//! key worker, file or network.

mod common;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::evm::{S2_UNIX_MS, limits};
use common::{Answer, FakeClock, FakeRpc, url};
use yw_core::evm::address::parse_address;
use yw_core::evm::chain::{SEPOLIA_GENESIS, sepolia};
use yw_core::journal::evm::{EvmRecord, FLAG_MANUAL_RESEND, Role, Transition, TxState};
use yw_core::vault::FileKind;
use yw_engine::apikeys::ApiKeys;
use yw_engine::app_store::{AppStore, SealedRead};
use yw_engine::events::{
    EventQueue, JournalView, KeyJob, KeyOutcome, KeyResult, RpcEvent, UiEvent,
};
use yw_engine::flow::evm::ChainJob;
use yw_engine::flow::evm::track::{BroadcastOutcome, TrackInput, TrackResult};
use yw_engine::network::NetworkId;
use yw_engine::services::Services;
use yw_engine::settings::Settings;
use yw_engine::testkit::WalletTestExt as _;
use yw_engine::wallet::{AppMode, Wallet};
use yw_engine::workers::rpc::{RpcJob, RpcWorker, apply_queued_stops, run};
use yw_platform::http::HttpsUrl;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SEPOLIA: u64 = 11_155_111;

/// A `Signed` Sepolia record never sent (`last_broadcast_unix_ms` 0): the EVM-V13 Besu
/// transaction (nonce 819) with its chain id moved.
fn signed_record() -> TestResult<EvmRecord> {
    let mut record = EvmRecord::new_signed(
        4,
        parse_address("0xFE3B557E8Fb62b89F4916B721be55cEb828dBd73").map_err(|_| "address")?,
        819,
        Role::Original,
        1_790_000_000_000,
        [0; 32],
        "yw-app",
        "t",
        yw_core::hex::decode(
            "02f86e048203338301284d8301d97c828ae094000000000000000000000000000000000000aaaa8402933bc980c080a00f924cb68412c8f1cfd74d9b581c71eeaf94fff6abdde3e5b02ca6b2931dcf47a07dd1c50027c3e31f8b565e25ce68a5072110f61fce5eee81b195dd51273c2f83",
        )?,
    )?;
    record.chain_id = SEPOLIA;
    Ok(record)
}

/// The answers of a node that does not know the transaction; its `latest` nonce is the
/// record's, so a round with nothing else to do re-sends. `send` answers
/// `eth_sendRawTransaction`.
fn node_answer(method: &str, send: &Answer) -> Answer {
    match method {
        "eth_chainId" => Answer::Result("\"0xaa36a7\"".to_owned()),
        "eth_getBlockByNumber" => Answer::Result(common::evm::block(&SEPOLIA_GENESIS, 0)),
        "eth_sendRawTransaction" => match send {
            Answer::Result(text) => Answer::Result(text.clone()),
            _ => Answer::Error(-32_000, None),
        },
        "eth_getTransactionByHash" | "eth_getTransactionReceipt" => {
            Answer::Result("null".to_owned())
        }
        "eth_getTransactionCount" => Answer::Result("\"0x333\"".to_owned()),
        _ => Answer::Error(-32_601, None),
    }
}

/// A node that refuses every `eth_sendRawTransaction` (JSON-RPC error) and does not know the
/// transaction.
fn refusing_node() -> Arc<FakeRpc> {
    FakeRpc::new(move |method, _| node_answer(method, &Answer::Error(-32_000, None)))
}

/// A node that answers every `eth_sendRawTransaction` with another hash (A7-11 review).
fn other_hash_node() -> Arc<FakeRpc> {
    let other = Answer::Result(format!("\"0x{}\"", "ab".repeat(32)));
    FakeRpc::new(move |method, _| node_answer(method, &other))
}

/// A refusing node whose first `eth_chainId` waits until the returned sender is used (the
/// worker is busy with its first job); the receiver hears that it is waiting.
fn held_node() -> (Arc<FakeRpc>, Sender<()>, Receiver<()>) {
    let (go, go_rx) = channel::<()>();
    let (waiting_tx, waiting) = channel::<()>();
    let gate = Mutex::new(Some((go_rx, waiting_tx)));
    let rpc = FakeRpc::new(move |method, _| {
        if method == "eth_chainId"
            && let Some((go_rx, waiting_tx)) = gate.lock().ok().and_then(|mut gate| gate.take())
        {
            let _ = waiting_tx.send(());
            let _ = go_rx.recv_timeout(Duration::from_mins(1));
        }
        node_answer(method, &Answer::Error(-32_000, None))
    });
    (rpc, go, waiting)
}

fn sepolia_job() -> ChainJob {
    let info = sepolia();
    ChainJob {
        caps: info.default_caps,
        info,
        url: url(),
    }
}

fn worker(rpc: &Arc<FakeRpc>) -> RpcWorker {
    RpcWorker::new(
        Some(rpc.shared()),
        Box::new(FakeClock::at(S2_UNIX_MS)),
        limits(),
    )
}

fn broadcast(record: &EvmRecord) -> RpcJob {
    RpcJob::Broadcast {
        chain: sepolia_job(),
        raw: record.raw.clone(),
        tx_hash: record.tx_hash,
    }
}

/// A tracking round with the journal snapshot of `record` (no flag), re-broadcast allowed.
fn stale_round(record: &EvmRecord) -> RpcJob {
    RpcJob::Track {
        chain: sepolia_job(),
        input: TrackInput {
            group: vec![record.clone()],
            drop_seen_unix_ms: None,
            now_unix_ms: S2_UNIX_MS,
            allow_rebroadcast: true,
        },
    }
}

fn outcomes(queue: &EventQueue) -> Vec<BroadcastOutcome> {
    queue
        .drain()
        .into_iter()
        .filter_map(|event| match event {
            UiEvent::Rpc(RpcEvent::Broadcast { outcome, .. }) => Some(outcome),
            _ => None,
        })
        .collect()
}

/// F02: the first broadcast and a tracking round queued while it ran (the journal answer of the
/// `Signed` record polls at once), in the worker's FIFO order. The node refuses: exactly one
/// `eth_sendRawTransaction`, although the round's snapshot has no flag and allows a re-send.
/// Without the refusal before it, the same round does send (the control).
#[test]
fn a_round_queued_before_a_refusal_never_resends_it() -> TestResult {
    let record = signed_record()?;
    let queue = EventQueue::new(Box::new(|| {}));

    let control = refusing_node();
    let mut fresh = worker(&control);
    fresh.handle(stale_round(&record), &queue);
    assert_eq!(
        control.count("eth_sendRawTransaction"),
        1,
        "the control re-sends"
    );
    let _ = queue.drain();

    let rpc = refusing_node();
    let mut worker = worker(&rpc);
    worker.handle(broadcast(&record), &queue);
    assert_eq!(
        outcomes(&queue),
        vec![BroadcastOutcome::Rejected { known: false }]
    );
    assert!(!worker.may_resend(&record.tx_hash));
    worker.handle(stale_round(&record), &queue);
    assert_eq!(rpc.count("eth_sendRawTransaction"), 1, "one send only");
    assert!(queue.drain().iter().any(|event| matches!(
        event,
        UiEvent::Rpc(RpcEvent::Tracked { result, .. }) if !result.rebroadcast
    )));

    // The user's `재전송` sends the same bytes once more; refused again, stopped again.
    worker.handle(broadcast(&record), &queue);
    assert_eq!(
        rpc.count("eth_sendRawTransaction"),
        2,
        "the user's resend goes out"
    );
    worker.handle(stale_round(&record), &queue);
    assert_eq!(rpc.count("eth_sendRawTransaction"), 2);
    assert!(!worker.may_resend(&record.tx_hash));
    Ok(())
}

/// F02: a `폐기` queued behind a tracking round of the old snapshot is applied first by the
/// worker loop, so that round sends nothing; the other jobs keep their order.
#[test]
fn a_discard_stops_a_round_queued_ahead_of_it() -> TestResult {
    let record = signed_record()?;
    let queue = EventQueue::new(Box::new(|| {}));
    let rpc = refusing_node();
    let mut worker = worker(&rpc);
    let mut queued: VecDeque<RpcJob> = VecDeque::from([
        stale_round(&record),
        RpcJob::StopResend {
            tx_hashes: vec![record.tx_hash],
        },
        RpcJob::ResetChain { chain_id: SEPOLIA },
    ]);
    apply_queued_stops(&mut worker, &mut queued, &queue);
    let names: Vec<&str> = queued.iter().map(RpcJob::name).collect();
    assert_eq!(names, ["Track", "ResetChain"]);
    assert!(!worker.may_resend(&record.tx_hash));
    while let Some(job) = queued.pop_front() {
        worker.handle(job, &queue);
    }
    assert_eq!(rpc.count("eth_sendRawTransaction"), 0);
    Ok(())
}

/// A7-11 review: a broadcast job queued before a `폐기` of the same bytes (a just-signed
/// transaction's first broadcast, or a `재전송` the person then discarded) is dropped unsent and
/// answered `Discarded`; one queued after the `폐기` keeps its place and sends.
#[test]
fn a_broadcast_queued_before_a_discard_is_dropped_unsent() -> TestResult {
    let record = signed_record()?;
    let queue = EventQueue::new(Box::new(|| {}));
    let rpc = refusing_node();
    let mut worker = worker(&rpc);
    let mut queued: VecDeque<RpcJob> = VecDeque::from([
        broadcast(&record),
        RpcJob::StopResend {
            tx_hashes: vec![record.tx_hash],
        },
    ]);
    apply_queued_stops(&mut worker, &mut queued, &queue);
    assert!(queued.is_empty());
    assert_eq!(outcomes(&queue), vec![BroadcastOutcome::Discarded]);
    assert!(!worker.may_resend(&record.tx_hash));
    assert_eq!(rpc.count("eth_sendRawTransaction"), 0);

    let mut queued: VecDeque<RpcJob> = VecDeque::from([
        RpcJob::StopResend {
            tx_hashes: vec![record.tx_hash],
        },
        broadcast(&record),
    ]);
    apply_queued_stops(&mut worker, &mut queued, &queue);
    let names: Vec<&str> = queued.iter().map(RpcJob::name).collect();
    assert_eq!(names, ["Broadcast"], "asked after the discard: kept");
    assert!(outcomes(&queue).is_empty());
    Ok(())
}

/// A7-11 review: a tracking round whose re-broadcast was answered with another hash stops the
/// bytes in the worker, so a round with an older snapshot (no `rpc_hash_mismatch` flag) sends
/// nothing more.
#[test]
fn a_round_answered_with_another_hash_stops_older_rounds() -> TestResult {
    let record = signed_record()?;
    let queue = EventQueue::new(Box::new(|| {}));
    let rpc = other_hash_node();
    let mut worker = worker(&rpc);
    worker.handle(stale_round(&record), &queue);
    assert_eq!(rpc.count("eth_sendRawTransaction"), 1);
    assert!(queue.drain().iter().any(|event| matches!(
        event,
        UiEvent::Rpc(RpcEvent::Tracked { result, .. }) if result.transitions.iter().any(
            |transition| matches!(transition, Transition::HashMismatch { .. })
        )
    )));
    assert!(!worker.may_resend(&record.tx_hash));
    worker.handle(stale_round(&record), &queue);
    assert_eq!(rpc.count("eth_sendRawTransaction"), 1, "no second send");
    Ok(())
}

/// A7-11 review: the worker loop [`run`] itself, with the worker busy while a broadcast, a
/// tracking round of the old snapshot, a `폐기` and the shutdown are queued: the `폐기` is applied
/// before both older jobs, so nothing is sent and the broadcast is answered `Discarded`. (The
/// unit tests above call [`apply_queued_stops`] directly; this pins that `run` calls it before
/// it runs the next job.)
#[test]
fn the_worker_loop_applies_a_discard_before_older_jobs() -> TestResult {
    let record = signed_record()?;
    let (rpc, go, waiting) = held_node();
    let worker = worker(&rpc);
    let queue = EventQueue::new(Box::new(|| {}));
    let (jobs, jobs_rx) = channel::<RpcJob>();
    // The busy job: a round that may not re-send, held in its chain check.
    let mut busy = stale_round(&record);
    if let RpcJob::Track { input, .. } = &mut busy {
        input.allow_rebroadcast = false;
    }
    jobs.send(busy).map_err(|_| "send")?;
    std::thread::scope(|scope| -> TestResult {
        let events = &queue;
        let loop_thread = scope.spawn(move || run(worker, &jobs_rx, events));
        waiting
            .recv_timeout(Duration::from_mins(1))
            .map_err(|_| "the worker never got busy")?;
        for job in [
            broadcast(&record),
            stale_round(&record),
            RpcJob::StopResend {
                tx_hashes: vec![record.tx_hash],
            },
            RpcJob::Shutdown,
        ] {
            jobs.send(job).map_err(|_| "send")?;
        }
        go.send(()).map_err(|_| "go")?;
        loop_thread.join().map_err(|_| "the worker loop panicked")?;
        Ok(())
    })?;
    assert_eq!(rpc.count("eth_sendRawTransaction"), 0, "nothing sent");
    assert_eq!(outcomes(&queue), vec![BroadcastOutcome::Discarded]);
    Ok(())
}

/// A manual test clock (monotonic ms).
struct TestClock(AtomicU64);

impl yw_platform::clock::Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }

    fn now_unix_ms(&self) -> u64 {
        1_800_000_000_000 + self.now_ms()
    }

    fn sleep_ms(&self, _ms: u64) {}
}

/// No files: nothing is read; every write "succeeds" and keeps nothing.
struct NoFiles;

impl AppStore for NoFiles {
    fn write_settings(&self, _json: &[u8]) -> bool {
        true
    }

    fn read_sealed_keys(&self) -> SealedRead {
        SealedRead::NotFound
    }

    fn write_sealed_keys(&self, _plain: &[u8]) -> bool {
        true
    }

    fn vault_file_info(&self) -> Option<(u64, u64)> {
        None
    }

    fn prev_exists(&self, _kind: FileKind) -> bool {
        false
    }

    fn reset_candidates(&self, _include_settings: bool) -> Vec<String> {
        Vec::new()
    }
}

/// An unlocked wallet with a Sepolia endpoint (never contacted) and its RPC jobs on a channel.
fn wallet() -> TestResult<(Wallet, Receiver<RpcJob>)> {
    let clock = Arc::new(TestClock(AtomicU64::new(1_000_000)));
    let mut apikeys = ApiKeys::default();
    apikeys.set_rpc(
        NetworkId::Eip155(SEPOLIA),
        &HttpsUrl::parse("https://rpc.example.test/").map_err(|_| "url")?,
    );
    let mut wallet = Wallet::new(
        Box::new(NoFiles),
        Services {
            llm: Arc::new(|_endpoint| None),
            walletconnect: None,
            ua_platform: "test",
            touch_approval: false,
            biometrics: false,
            session_localhost: false,
            in_app_browser: false,
            card_tap: false,
            card_nfc: None,
            loopback_ai: true,
        },
        true,
        Settings::default(),
        apikeys,
        clock,
        1_000_000,
    );
    wallet.mode = AppMode::Unlocked {
        alt_passphrase: false,
    };
    let (tx, rx) = std::sync::mpsc::channel();
    wallet.set_rpc_tx(tx);
    Ok((wallet, rx))
}

fn view(records: Vec<EvmRecord>) -> JournalView {
    JournalView {
        records,
        room: true,
        sol_room: true,
        btc_room: true,
        ..JournalView::default()
    }
}

fn journal_answer(wallet: &mut Wallet, outcome: KeyOutcome) {
    let epoch = wallet.lock_epoch();
    wallet.worker_event(UiEvent::Key(Box::new(KeyResult { epoch, outcome })));
}

fn refused(wallet: &mut Wallet, record: &EvmRecord) {
    let at_unix_ms = wallet.clock.now_unix_ms();
    wallet.worker_event(UiEvent::Rpc(RpcEvent::Broadcast {
        chain_id: SEPOLIA,
        tx_hash: record.tx_hash,
        outcome: BroadcastOutcome::Rejected { known: false },
        at_unix_ms,
    }));
}

/// The transitions of every `JournalApply` queued since the last call.
fn applied(wallet: &Wallet) -> Vec<Vec<Transition>> {
    let mut out = Vec::new();
    while !wallet.key_queue.is_empty() {
        if let Some((_, KeyJob::JournalApply { transitions, .. })) = wallet.key_queue.pop() {
            out.push(transitions);
        }
    }
    out
}

fn manual_resend_of(transitions: &[Transition], record: &EvmRecord) -> bool {
    transitions.iter().any(|transition| {
        matches!(transition, Transition::ManualResend { tx_hash, .. } if *tx_hash == record.tx_hash)
    })
}

/// The allowed re-sends of the tracking rounds queued since the last call.
fn rounds(rx: &Receiver<RpcJob>) -> Vec<bool> {
    rx.try_iter()
        .filter_map(|job| match job {
            RpcJob::Track { input, .. } => Some(input.allow_rebroadcast),
            _ => None,
        })
        .collect()
}

/// F01: a refusal's `manual_resend` rides on every journal write until a journal answer shows it
/// committed; a refusal while locked is written by the first journal read after the unlock, and
/// tracking does not re-send it meanwhile (the lock cleared the session's notes).
#[test]
fn a_refusals_flag_is_written_until_a_journal_answer_shows_it() -> TestResult {
    let (mut wallet, rx) = wallet()?;
    let record = signed_record()?;
    journal_answer(
        &mut wallet,
        KeyOutcome::Journal(Ok(view(vec![record.clone()]))),
    );
    let _ = applied(&wallet);
    let _ = rounds(&rx);

    // Refused: the flag goes to the key worker; the write failed.
    refused(&mut wallet, &record);
    let writes = applied(&wallet);
    assert!(matches!(writes.as_slice(), [one] if manual_resend_of(one, &record)));
    journal_answer(
        &mut wallet,
        KeyOutcome::Journal(Err(yw_core::error::VaultError::Storage(
            yw_core::error::StorageError::TooLarge,
        ))),
    );
    // The next write (any) carries it again.
    wallet.apply_transitions(Vec::new());
    let writes = applied(&wallet);
    assert!(matches!(writes.as_slice(), [one] if manual_resend_of(one, &record)));

    // A lock: the notes go; after the unlock the first read (still without the flag) writes it,
    // and the group's round does not re-send.
    wallet.mode = AppMode::Locked;
    wallet.evm_lock();
    wallet.mode = AppMode::Unlocked {
        alt_passphrase: false,
    };
    journal_answer(
        &mut wallet,
        KeyOutcome::Journal(Ok(view(vec![record.clone()]))),
    );
    let writes = applied(&wallet);
    assert!(matches!(writes.as_slice(), [one] if manual_resend_of(one, &record)));
    wallet.tick_tracking(wallet.clock.now_ms());
    assert_eq!(
        rounds(&rx),
        vec![false],
        "no re-send before the flag is committed"
    );

    // Committed: no later write carries it.
    let mut flagged = record.clone();
    flagged.flags |= FLAG_MANUAL_RESEND;
    journal_answer(&mut wallet, KeyOutcome::Journal(Ok(view(vec![flagged]))));
    let _ = applied(&wallet);
    wallet.apply_transitions(Vec::new());
    assert!(applied(&wallet).is_empty());
    Ok(())
}

/// F01: a refusal that comes while locked cannot be written then; the first journal read after
/// the unlock writes it.
#[test]
fn a_refusal_while_locked_is_written_after_the_unlock() -> TestResult {
    let (mut wallet, _rx) = wallet()?;
    let record = signed_record()?;
    wallet.mode = AppMode::Locked;
    refused(&mut wallet, &record);
    assert!(
        applied(&wallet).is_empty(),
        "nothing is written while locked"
    );
    wallet.mode = AppMode::Unlocked {
        alt_passphrase: false,
    };
    journal_answer(
        &mut wallet,
        KeyOutcome::Journal(Ok(view(vec![record.clone()]))),
    );
    let writes = applied(&wallet);
    assert!(matches!(writes.as_slice(), [one] if manual_resend_of(one, &record)));
    Ok(())
}

/// A7-11 review: a tracking round's re-broadcast answered with another hash (`HashMismatch`) rides
/// on every journal write until a journal answer shows it, like a broadcast's refusal, and the
/// group's rounds do not re-send meanwhile. Before, a failed write of it was lost.
#[test]
fn a_rounds_hash_mismatch_is_written_until_a_journal_answer_shows_it() -> TestResult {
    let (mut wallet, rx) = wallet()?;
    let record = signed_record()?;
    journal_answer(
        &mut wallet,
        KeyOutcome::Journal(Ok(view(vec![record.clone()]))),
    );
    let _ = applied(&wallet);
    let _ = rounds(&rx);
    let mismatch = Transition::HashMismatch {
        tx_hash: record.tx_hash,
        at_unix_ms: wallet.clock.now_unix_ms(),
    };
    wallet.worker_event(UiEvent::Rpc(RpcEvent::Tracked {
        key: record.key(),
        result: TrackResult {
            transitions: vec![mismatch.clone()],
            rebroadcast: true,
            ..TrackResult::default()
        },
    }));
    let writes = applied(&wallet);
    assert!(matches!(writes.as_slice(), [one] if one.contains(&mismatch)));
    journal_answer(
        &mut wallet,
        KeyOutcome::Journal(Err(yw_core::error::VaultError::Storage(
            yw_core::error::StorageError::TooLarge,
        ))),
    );
    wallet.apply_transitions(Vec::new());
    let writes = applied(&wallet);
    assert!(matches!(writes.as_slice(), [one] if one.contains(&mismatch)));
    wallet.tick_tracking(u64::MAX);
    assert_eq!(
        rounds(&rx),
        vec![false],
        "no re-send before it is committed"
    );
    Ok(())
}

/// A7-11 review: one write flags every `Signed` record of a hash (the A6-5 case of the same
/// bytes signed twice), so a held "not sent" is answered by the journal answer of that write.
#[test]
fn one_write_flags_every_signed_record_of_the_hash() -> TestResult {
    let first = signed_record()?;
    let mut second = signed_record()?;
    second.created_unix_ms = first.created_unix_ms + 60_000;
    let mut records = vec![first.clone(), second];
    for transition in [
        Transition::ManualResend {
            tx_hash: first.tx_hash,
            at_unix_ms: 1,
        },
        Transition::HashMismatch {
            tx_hash: first.tx_hash,
            at_unix_ms: 2,
        },
    ] {
        assert_eq!(
            yw_core::journal::evm::apply(&mut records, &transition),
            [0, 1]
        );
    }
    assert!(
        records
            .iter()
            .all(|record| record.has_flag(FLAG_MANUAL_RESEND)
                && record.has_flag(yw_core::journal::evm::FLAG_RPC_HASH_MISMATCH))
    );
    assert_eq!(
        yw_engine::wallet::app_evm::held_answer(
            &records,
            &first.tx_hash,
            BroadcastOutcome::Rejected { known: false }
        ),
        Some(BroadcastOutcome::Rejected { known: false })
    );
    Ok(())
}

/// F02: `폐기` first stops the worker's re-sends of the group's candidates, then writes the
/// discard.
#[test]
fn a_discard_stops_the_worker_before_it_writes() -> TestResult {
    let (mut wallet, rx) = wallet()?;
    let record = signed_record()?;
    journal_answer(
        &mut wallet,
        KeyOutcome::Journal(Ok(view(vec![record.clone()]))),
    );
    let _ = applied(&wallet);
    let _ = rx.try_iter().count();
    wallet.discard_group(record.key());
    let jobs: Vec<RpcJob> = rx.try_iter().collect();
    assert!(matches!(
        jobs.as_slice(),
        [RpcJob::StopResend { tx_hashes }] if tx_hashes == &vec![record.tx_hash]
    ));
    let writes = applied(&wallet);
    assert!(matches!(
        writes.as_slice(),
        [one] if matches!(one.as_slice(), [Transition::Discarded { .. }])
    ));
    assert_eq!(record.state, TxState::Signed);
    Ok(())
}

mod btc_support;
#[path = "common/cancel.rs"]
mod cancel;
#[path = "common/external_tests.rs"]
mod external_tests;
