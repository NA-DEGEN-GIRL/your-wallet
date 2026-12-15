//! EVM receipt tracking's pace (spec/03 §4.5, §5.2): the wallet alone, its RPC jobs caught on a
//! channel and the key worker's journal answers fed in by hand (no worker, file or network).
//!
//! 2026-12-10 (A6-5 review): a journal answer that changed nothing leaves the round's own
//! interval in place. Before, every journal answer polled the open groups at once, so a tracking
//! round whose transitions changed nothing (the A6-5 journal with two records of one hash) started
//! the next round right away, about every 0.4 s on the sp37 emulator.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Receiver;

use yw_core::evm::address::parse_address;
use yw_core::journal::evm::{EvmRecord, Role, Transition, TxState};
use yw_core::vault::FileKind;
use yw_engine::apikeys::ApiKeys;
use yw_engine::app_store::{AppStore, SealedRead};
use yw_engine::events::{JournalView, KeyOutcome, KeyResult, RpcEvent, UiEvent};
use yw_engine::flow::evm::track::TrackResult;
use yw_engine::network::NetworkId;
use yw_engine::services::Services;
use yw_engine::settings::Settings;
use yw_engine::testkit::WalletTestExt as _;
use yw_engine::wallet::{AppMode, Wallet};
use yw_engine::workers::rpc::RpcJob;
use yw_platform::clock::Clock as _;
use yw_platform::http::HttpsUrl;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SEPOLIA: u64 = 11_155_111;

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

/// An open (`Broadcast`) Sepolia record: the EVM-V13 Besu transaction with its chain id moved.
fn open_record() -> TestResult<EvmRecord> {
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
    record.state = TxState::Broadcast;
    Ok(record)
}

/// The tracking rounds the wallet asked for since the last call.
fn tracks(rx: &Receiver<RpcJob>) -> usize {
    rx.try_iter()
        .filter(|job| matches!(job, RpcJob::Track { .. }))
        .count()
}

fn journal_answer(wallet: &mut Wallet, view: &JournalView) {
    let epoch = wallet.lock_epoch();
    wallet.worker_event(UiEvent::Key(Box::new(KeyResult {
        epoch,
        outcome: KeyOutcome::Journal(Ok(view.clone())),
    })));
}

/// A tracking round of an open group whose transitions change nothing in the journal: the key
/// worker answers with the same view, and no new round starts before the group's poll interval;
/// a view that did change still polls at once.
#[test]
fn a_journal_answer_that_changed_nothing_keeps_the_rounds_interval() -> TestResult {
    let clock = Arc::new(TestClock(AtomicU64::new(1_000_000)));
    let mut apikeys = ApiKeys::default();
    // Never contacted: the RPC jobs only go into the channel.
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
        clock.clone(),
        1_000_000,
    );
    wallet.mode = AppMode::Unlocked {
        alt_passphrase: false,
    };
    let (tx, rx) = std::sync::mpsc::channel();
    wallet.set_rpc_tx(tx);
    let record = open_record()?;
    let key = record.key();
    let view = JournalView {
        records: vec![record.clone()],
        room: true,
        sol_room: true,
        btc_room: true,
        ..JournalView::default()
    };

    // The unlock's load: the open group is polled at once.
    journal_answer(&mut wallet, &view);
    wallet.tick_tracking(clock.now_ms());
    assert_eq!(tracks(&rx), 1, "polled at once after the load");

    // The round reports a transition that changes nothing (here a receipt of an older round
    // committed meanwhile); the worker answers with the same view.
    wallet.worker_event(UiEvent::Rpc(RpcEvent::Tracked {
        key,
        result: TrackResult {
            transitions: vec![Transition::Rebroadcast {
                tx_hash: record.tx_hash,
                at_unix_ms: wallet.clock.now_unix_ms(),
            }],
            drop_seen_unix_ms: None,
            error: None,
            invalid_receipts: 0,
            rebroadcast: false,
            chain_mismatch: None,
        },
    }));
    journal_answer(&mut wallet, &view);
    let interval = wallet
        .evm
        .tracking
        .get(&key)
        .map(|state| state.next_ms.saturating_sub(clock.now_ms()))
        .ok_or("tracked")?;
    assert!(interval >= 4_000, "the round's interval: {interval}");
    for step in [0, 400, 1_000, 3_999] {
        wallet.tick_tracking(clock.now_ms() + step);
    }
    assert_eq!(tracks(&rx), 0, "no round before the interval");
    clock.0.fetch_add(interval, Ordering::SeqCst);
    wallet.tick_tracking(clock.now_ms());
    assert_eq!(tracks(&rx), 1, "the next round at its interval");

    // A view that changed (the record now Included) polls at once, as before.
    let mut moved = view.clone();
    if let Some(first) = moved.records.first_mut() {
        first.state = TxState::Included;
    }
    wallet.worker_event(UiEvent::Rpc(RpcEvent::Tracked {
        key,
        result: TrackResult {
            transitions: Vec::new(),
            drop_seen_unix_ms: None,
            error: None,
            invalid_receipts: 0,
            rebroadcast: false,
            chain_mismatch: None,
        },
    }));
    journal_answer(&mut wallet, &moved);
    wallet.tick_tracking(clock.now_ms());
    assert_eq!(tracks(&rx), 1, "a changed view polls at once");
    Ok(())
}
