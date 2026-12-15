//! Fingerprint approval, the wallet's half (2026-12-04 A5-5, spec/15 §6.4, spec/04 §3.4 note):
//! the shell-confirm step right before the consume, under both reply schedules of
//! `testkit::RecordingShell` (`Immediate`: Windows, `Deferred`: Android). The wallet alone with
//! the recording shell's model and the key worker's answers fed in by hand: no worker, no file,
//! no Keystore, no network. The worker's own table is `workers::key::bio`'s unit tests.
//!
//! What is pinned: without the platform's fingerprint service (Windows) the consume follows the
//! approve at once, as before; with it nothing is signed before the worker's `Confirmed` (or
//! `Skip`) for the ask still waiting, for the window, digest and view it was asked for, once;
//! back returns to the approval with a fresh arm wait; blocked and unknown refuse the window and
//! every later one until the password chooses (reject still works), and write "unknown" to the
//! meta; a display change, a lock, a reject or the expiry cancels the prompt and its late answer
//! signs nothing; so does a site's page cancel or grant revoke of the shown request
//! (2026-12-05 android-a5 phase review).

mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Receiver;

use yw_core::bip32::path::AccountIndex;
use yw_core::evm::address::parse_address;
use yw_core::evm::chain::{SEPOLIA, SEPOLIA_GENESIS};
use yw_core::evm::simulate::SIM_FRESHNESS_MS;
use yw_core::hypercore::display::HcRecipient;
use yw_core::hypercore::{HcAction, HcNetwork, HcPayload};
use yw_core::lang::Lang;
use yw_core::policy::{BrowserOrigin, ConnectedSite, Method};
use yw_core::vault::{EvmKeySource, FileKind};
use yw_engine::apikeys::ApiKeys;
use yw_engine::app_store::{AppStore, SealedRead};
use yw_engine::approval::QueueSource;
use yw_engine::approval::flow::{ApprovalInput, ApprovalSignal, ShownId};
use yw_engine::approval::interaction::{
    APPROVE_ARM_DELAY_MS, HIGH_RISK_HOLD_MS, InteractionEvent, PrepareState,
};
use yw_engine::browser::envelope::{Correlation, Id16, Id32};
use yw_engine::browser::read::ReadContext;
use yw_engine::browser::{BrowserCore, DappEvent, DappSink, Reply, SiteKind, SiteRequest};
use yw_engine::cmd::Cmd;
use yw_engine::events::{
    EventQueue, JournalView, KeyJob, KeyOutcome, KeyResult, MetaLoaded, UiEvent,
};
use yw_engine::flow::evm::ChainCache;
use yw_engine::flow::evm::prepare::prepare;
use yw_engine::meta::{BioConfirm, Meta};
use yw_engine::network::NetworkId;
use yw_engine::services::Services;
use yw_engine::settings::Settings;
use yw_engine::testkit::{FlowTestExt, RecordingShell, Schedule, WalletTestExt as _};
use yw_engine::wallet::app_browser::{BrowserUi, GrantWrite, SiteRows};
use yw_engine::wallet::app_evm::{AppApproval, QueuedItem};
use yw_engine::wallet::app_hypercore::HcApprovalItem;
use yw_engine::wallet::approval_flow::ApprovalFlow;
use yw_engine::wallet::lock::LockReason;
use yw_engine::wallet::{AppMode, Wallet};
use yw_engine::workers::key::bio::{BioJob, BioOutcome, ConfirmBlock, ConfirmEnd};
use yw_engine::workers::rpc::RpcJob;
use yw_platform::clock::Clock as _;
use yw_platform::http::HttpsUrl;

const ACCOUNT_A: &str = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";
const ACCOUNT_B: &str = "0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0";
const T0: u64 = 1_000_000;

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

/// One scenario's wallet, shell and clock.
struct Run {
    wallet: Wallet,
    shell: RecordingShell,
    clock: Arc<TestClock>,
}

impl Run {
    /// An unlocked wallet with or without the fingerprint service and fingerprint approval in
    /// `state` (`None`: no meta loaded).
    fn new(biometrics: bool, state: Option<BioConfirm>, schedule: Schedule) -> Self {
        let clock = Arc::new(TestClock(AtomicU64::new(T0)));
        let shared: Arc<dyn yw_platform::clock::Clock> = Arc::clone(&clock) as _;
        // Never contacted: a preparation is answered here by the fake transport (the EVM test).
        let mut apikeys = ApiKeys::default();
        if let Ok(url) = HttpsUrl::parse("https://rpc.example.test/") {
            apikeys.set_rpc(NetworkId::Eip155(11_155_111), &url);
        }
        let mut wallet = Wallet::new(
            Box::new(NoFiles),
            Services {
                llm: Arc::new(|_endpoint| None),
                walletconnect: None,
                ua_platform: "test",
                touch_approval: false,
                biometrics,
                session_localhost: false,
                in_app_browser: false,
                card_tap: false,
                card_nfc: None,
                loopback_ai: true,
            },
            true,
            Settings::default(),
            apikeys,
            shared,
            T0,
        );
        wallet.mode = AppMode::Unlocked {
            alt_passphrase: false,
        };
        wallet.meta = state.map(|state| {
            let mut meta = Meta::new_in(Lang::Ko);
            meta.bio_confirm = state;
            meta
        });
        Self {
            wallet,
            shell: RecordingShell::new(schedule),
            clock,
        }
    }

    fn now(&self) -> u64 {
        self.clock.now_ms()
    }

    fn at(&self, ms: u64) {
        self.clock.0.store(ms, Ordering::SeqCst);
    }

    /// Queues an app `HyperCore` transfer (ready without a worker) and shows it.
    #[expect(
        clippy::unwrap_used,
        reason = "test helper: fixed addresses, an empty queue"
    )]
    fn ask(&mut self) {
        let action = HcAction::new(
            HcNetwork::Testnet,
            self.wallet.clock.now_unix_ms(),
            HcPayload::UsdSend {
                destination: parse_address(ACCOUNT_B).unwrap(),
                amount: "1".to_owned(),
            },
        );
        let item = QueuedItem::HyperCore(Box::new(HcApprovalItem {
            action,
            account: parse_address(ACCOUNT_A).unwrap(),
            signer: EvmKeySource::Derived(AccountIndex::ZERO),
            token: None,
            recipient: HcRecipient {
                notes: Vec::new(),
                look_alike: false,
                not_in_book: true,
            },
        }));
        self.wallet
            .evm
            .queue
            .enqueue(QueueSource::App, item)
            .unwrap();
        self.shell
            .entry(&mut self.wallet, Wallet::show_next_approval);
        let _ = self.shell.take_log();
        assert!(matches!(
            self.flow_session().gate.prepare,
            PrepareState::Ready(_)
        ));
    }

    /// Queues an app Sepolia send (account 0 of the public test phrase), answers its preparation
    /// with the S2 `eth_simulateV1` fixture on the fake transport, at this clock, and shows it;
    /// the RPC jobs the wallet sends after that come out of the returned channel.
    #[expect(
        clippy::unwrap_used,
        reason = "test helper: fixed addresses, a scripted chain"
    )]
    fn evm_send(&mut self) -> Receiver<RpcJob> {
        let (tx, rx) = std::sync::mpsc::channel();
        self.wallet.set_rpc_tx(tx);
        self.wallet.evm.journal = Some(JournalView {
            room: true,
            sol_room: true,
            ..JournalView::default()
        });
        let item = AppApproval {
            chain_id: 11_155_111,
            account: parse_address(ACCOUNT_A).unwrap(),
            signer: EvmKeySource::Derived(AccountIndex::ZERO),
            intent: common::evm::send_intent().unwrap(),
            replace: None,
        };
        self.shell
            .entry(&mut self.wallet, |wallet| wallet.enqueue_app(item));
        let _ = self.shell.take_log();
        let job = rx
            .try_iter()
            .find_map(|job| match job {
                RpcJob::Prepare(job) => Some(job),
                _ => None,
            })
            .unwrap();
        let transport =
            common::evm::fake(common::evm::world(11_155_111, SEPOLIA_GENESIS, Vec::new())).shared();
        let result = prepare(
            &transport,
            &mut ChainCache::default(),
            &job,
            &*self.clock,
            &|_| {},
        );
        self.shell
            .entry(&mut self.wallet, |wallet| wallet.on_prepared(result));
        let _ = self.shell.take_log();
        assert!(matches!(
            self.flow_session().gate.prepare,
            PrepareState::Ready(_)
        ));
        rx
    }

    /// Queues a site's `personal_sign` for account 0 of the public test phrase (ready without a
    /// worker) and shows it; returns the request (its reply key and origin).
    #[expect(
        clippy::unwrap_used,
        reason = "test helper: a fixed origin and address, an empty queue"
    )]
    fn ask_site(&mut self) -> SiteRequest {
        let account = parse_address(ACCOUNT_A).unwrap();
        if let Some(meta) = self.wallet.meta.as_mut() {
            meta.evm_accounts = vec![yw_engine::meta::Account {
                index: 0,
                label: "계정 1".to_owned(),
                address: account.to_lower_hex(),
                hidden: false,
            }];
        }
        let origin = BrowserOrigin::parse("https://app.example").unwrap();
        // The dispatcher with the site's grant for the account (no pipe, no connection).
        let events = Arc::new(EventQueue::new(Box::new(|| {})));
        let core = BrowserCore::new(
            "abcdefghijklmnopabcdefghijklmnop",
            events as Arc<dyn DappSink>,
            Arc::clone(&self.wallet.clock),
        );
        core.upsert_grant(ConnectedSite::new(origin.clone(), vec![account], SEPOLIA, 0).unwrap());
        self.wallet.browser = Some(BrowserUi {
            core,
            reads: Arc::new(ReadContext::new(None)),
            connections: 0,
            waiters: HashMap::new(),
            broadcasts: HashMap::new(),
            sol_broadcasts: HashMap::new(),
            dapp_unlock: false,
            unlocked: true,
            locking: false,
            grant_write: GrantWrite::default(),
            site_rows: SiteRows::default(),
        });
        let request = SiteRequest {
            reply: Reply {
                conn: 1,
                correlation: Correlation {
                    session_id: Id32([1; 32]),
                    sequence: 1,
                    activation_nonce: Id32([2; 32]),
                    request_id: Id16([3; 16]),
                },
            },
            origin,
            chain_id: SEPOLIA,
            deadline_ms: u64::MAX,
            method: Method::PersonalSign,
            kind: SiteKind::PersonalSign {
                account,
                message: b"hi".to_vec(),
            },
            compat_mode: None,
        };
        let source = QueueSource::Site {
            origin: request.origin.as_str().to_owned(),
            deadline_ms: u64::MAX,
        };
        self.wallet
            .evm
            .queue
            .enqueue(source, QueuedItem::Site(Box::new(request.clone())))
            .unwrap();
        self.shell
            .entry(&mut self.wallet, Wallet::show_next_approval);
        let _ = self.shell.take_log();
        assert!(matches!(
            self.flow_session().gate.prepare,
            PrepareState::Ready(_)
        ));
        request
    }

    #[expect(clippy::unwrap_used, reason = "test helper: a flow is shown")]
    fn flow_session(&self) -> &yw_engine::approval::interaction::ApprovalSession {
        self.wallet.evm.approval.as_ref().unwrap().session()
    }

    fn shown(&self) -> Option<ShownId> {
        self.wallet.evm.approval.as_ref().map(ApprovalFlow::shown)
    }

    fn view_rev(&self) -> Option<u64> {
        self.wallet.evm.approval.as_ref().map(FlowTestExt::view_rev)
    }

    /// One input of the shown window (or of `shown`) as its own entry.
    fn send_to(&mut self, shown: ShownId, signal: ApprovalSignal) -> Vec<String> {
        self.shell.entry(&mut self.wallet, |wallet| {
            wallet.on_cmd(Cmd::Approval(ApprovalInput {
                shown,
                foreground: true,
                signal,
            }));
        });
        self.shell.take_log()
    }

    #[expect(clippy::unwrap_used, reason = "test helper: a flow is shown")]
    fn send(&mut self, signal: ApprovalSignal) -> Vec<String> {
        let shown = self.shown().unwrap();
        self.send_to(shown, signal)
    }

    fn event(&mut self, event: InteractionEvent) -> Vec<String> {
        self.send(ApprovalSignal::Event(event))
    }

    /// The window is armed (its delay over, the box ticked when asked), then a full approve: a
    /// pointer press held for the High hold and released (enough for every level).
    fn approve(&mut self) {
        let start = self.now().max(self.flow_session().gate.ready_at_ms) + APPROVE_ARM_DELAY_MS;
        self.at(start);
        let _ = self.event(InteractionEvent::Tick);
        if self.flow_session().ack_missing() {
            let _ = self.send(ApprovalSignal::ToggleAck);
        }
        let start = start + APPROVE_ARM_DELAY_MS + 10;
        self.at(start);
        let _ = self.event(InteractionEvent::Tick);
        let _ = self.event(InteractionEvent::PointerPressed {
            inside: true,
            click_through: false,
            physical_down: true,
        });
        self.at(start + HIGH_RISK_HOLD_MS + 50);
        let _ = self.event(InteractionEvent::Tick);
        let _ = self.event(InteractionEvent::PointerReleased {
            physical_down: false,
        });
        self.shell.end_entry(&mut self.wallet);
    }

    /// The jobs queued for the key worker since the last call (by name, with the confirm asks).
    fn jobs(&self) -> Vec<KeyJob> {
        let mut out = Vec::new();
        while !self.wallet.key_queue.is_empty() {
            if let Some((_, job)) = self.wallet.key_queue.pop() {
                out.push(job);
            }
        }
        out
    }

    /// The worker answered fingerprint approval `id` with `end`, in the wallet's epoch.
    fn answer(&mut self, id: u64, end: ConfirmEnd) {
        let epoch = self.wallet.lock_epoch();
        self.shell.entry(&mut self.wallet, |wallet| {
            wallet.worker_event(UiEvent::Key(Box::new(KeyResult {
                epoch,
                outcome: KeyOutcome::Bio(BioOutcome::Confirm { id, end }),
            })));
        });
        let _ = self.shell.take_log();
    }

    fn bio(&mut self, outcome: BioOutcome) {
        let epoch = self.wallet.lock_epoch();
        self.shell.entry(&mut self.wallet, |wallet| {
            wallet.worker_event(UiEvent::Key(Box::new(KeyResult {
                epoch,
                outcome: KeyOutcome::Bio(outcome),
            })));
        });
        let _ = self.shell.take_log();
    }

    /// The key worker loaded `meta` (the unlock's meta load).
    fn bio_meta_loaded(&mut self, meta: Meta) {
        let epoch = self.wallet.lock_epoch();
        self.shell.entry(&mut self.wallet, |wallet| {
            wallet.worker_event(UiEvent::Key(Box::new(KeyResult {
                epoch,
                outcome: KeyOutcome::Meta(Ok(MetaLoaded {
                    meta: Box::new(meta),
                    mismatch: false,
                    prefs_reset: false,
                    has_mnemonic: true,
                    zec_keys: Vec::new(),
                    mnemonics: Vec::new(),
                })),
            })));
        });
        let _ = self.shell.take_log();
    }

    fn meta_state(&self) -> Option<BioConfirm> {
        self.wallet.meta.as_ref().map(|meta| meta.bio_confirm)
    }
}

fn names(jobs: &[KeyJob]) -> Vec<&'static str> {
    jobs.iter().map(KeyJob::name).collect()
}

/// The one confirm ask in `jobs`: its id, digest and state.
fn ask_of(jobs: &[KeyJob]) -> Option<(u64, [u8; 32], BioConfirm)> {
    match jobs {
        [
            KeyJob::Bio(BioJob::Confirm {
                id, digest, state, ..
            }),
        ] => Some((*id, *digest, *state)),
        _ => None,
    }
}

/// The jobs a sign queues: anything that is no fingerprint or meta job.
fn signs(jobs: &[KeyJob]) -> usize {
    jobs.iter()
        .filter(|job| !matches!(job, KeyJob::Bio(_) | KeyJob::SaveMeta { .. }))
        .count()
}

const SCHEDULES: [Schedule; 2] = [Schedule::Immediate, Schedule::Deferred];

/// Windows (no fingerprint service), whatever the meta says: the approve consumes at once and
/// asks nothing (no behaviour change).
#[test]
fn without_the_service_the_consume_follows_at_once() {
    for schedule in SCHEDULES {
        for state in [None, Some(BioConfirm::On), Some(BioConfirm::Unknown)] {
            let mut run = Run::new(false, state, schedule);
            run.ask();
            let _ = run.jobs();
            run.approve();
            let jobs = run.jobs();
            assert!(
                jobs.iter().all(|job| !matches!(job, KeyJob::Bio(_))),
                "{schedule:?} {state:?}: {:?}",
                names(&jobs)
            );
            assert_eq!(
                signs(&jobs),
                1,
                "{schedule:?} {state:?}: {:?}",
                names(&jobs)
            );
        }
    }
}

/// With the service: the approve asks the worker (the meta's state, the issued digest) and signs
/// nothing; the window stays and cannot approve again; an answer of another ask, a second answer
/// and an answer after the flow ended sign nothing; the ask's own `Confirmed` signs once. `Skip`
/// (the worker found it off) signs the same way. Same under both schedules.
#[test]
fn only_the_asks_own_answer_signs_once() {
    for schedule in SCHEDULES {
        for (state, end) in [
            (BioConfirm::On, ConfirmEnd::Confirmed),
            (BioConfirm::Never, ConfirmEnd::Skip),
            (BioConfirm::Off, ConfirmEnd::Skip),
        ] {
            let mut run = Run::new(true, Some(state), schedule);
            run.ask();
            let _ = run.jobs();
            run.approve();
            let jobs = run.jobs();
            let (id, digest, asked) = ask_of(&jobs).unwrap_or_default();
            assert_ne!(id, 0, "{schedule:?}: {:?}", names(&jobs));
            assert_eq!(asked, state);
            assert_ne!(digest, [0; 32]);
            assert!(run.shown().is_some(), "{schedule:?}: the window stays");
            assert!(run.flow_session().gate.submitting, "{schedule:?}");
            // A second approve while it waits asks nothing.
            run.approve();
            assert!(run.jobs().is_empty(), "{schedule:?}: one ask at a time");
            // Another ask's answer.
            run.answer(id + 1, ConfirmEnd::Confirmed);
            assert!(run.jobs().is_empty(), "{schedule:?}: another ask");
            run.answer(id, end);
            let jobs = run.jobs();
            assert_eq!(signs(&jobs), 1, "{schedule:?}: {:?}", names(&jobs));
            // The same answer again: nothing.
            run.answer(id, ConfirmEnd::Confirmed);
            assert_eq!(
                signs(&run.jobs()),
                0,
                "{schedule:?}: a success is used once"
            );
        }
    }
}

/// 2026-12-11 (A7-4, 주인 위임 결정(2026-11-26), spec/15 §6.4): the status names the system
/// fingerprint screen only when fingerprint approval is on and a prompt is really asked; with it
/// never turned on, off or unknown the worker only checks (and answers at once), and the window
/// says nothing of a fingerprint meanwhile. Before, every Android approval showed
/// `지문으로 확인하세요 (시스템 지문 화면)` for a moment after the press. Both schedules.
#[test]
fn the_fingerprint_status_shows_only_when_a_prompt_is_asked() {
    let wait = yw_engine::approval::text::CONFIRM_WAIT.get(Lang::Ko);
    for schedule in SCHEDULES {
        for (state, prompt) in [
            (Some(BioConfirm::On), true),
            (Some(BioConfirm::Never), false),
            (Some(BioConfirm::Off), false),
            (Some(BioConfirm::Unknown), false),
            (None, false),
        ] {
            let mut run = Run::new(true, state, schedule);
            run.ask();
            let _ = run.jobs();
            run.approve();
            assert!(
                ask_of(&run.jobs()).is_some(),
                "{schedule:?} {state:?}: the worker is asked"
            );
            let status = run
                .wallet
                .evm
                .approval
                .as_ref()
                .and_then(FlowTestExt::status)
                .map(str::to_owned);
            assert_eq!(
                status.as_deref() == Some(wait),
                prompt,
                "{schedule:?} {state:?}: {status:?}"
            );
        }
    }
}

/// A meta not loaded asks as "unknown" (the worker blocks it).
#[test]
fn no_meta_asks_as_unknown() {
    let mut run = Run::new(true, None, Schedule::Deferred);
    run.ask();
    let _ = run.jobs();
    run.approve();
    assert!(matches!(
        ask_of(&run.jobs()),
        Some((_, _, BioConfirm::Unknown))
    ));
}

/// Back (a cancel at the prompt): no sign, the approval is back with the arm delay restarted and
/// the box kept; a new approve asks again with a new number, and the old ask's late success
/// signs nothing.
#[test]
fn back_returns_to_the_approval_with_a_fresh_arm_wait() {
    for schedule in SCHEDULES {
        let mut run = Run::new(true, Some(BioConfirm::On), schedule);
        run.ask();
        let _ = run.jobs();
        run.approve();
        let (first, _, _) = ask_of(&run.jobs()).unwrap_or_default();
        let back_at = run.now() + 30;
        run.at(back_at);
        run.answer(first, ConfirmEnd::Back);
        assert!(run.jobs().is_empty(), "{schedule:?}");
        let session = run.flow_session();
        assert!(!session.gate.submitting, "{schedule:?}");
        assert_eq!(session.gate.ready_at_ms, back_at, "{schedule:?}");
        assert!(
            !session.approve_ready(back_at),
            "{schedule:?}: a fresh wait"
        );
        run.approve();
        let (second, _, _) = ask_of(&run.jobs()).unwrap_or_default();
        assert_ne!(second, first, "{schedule:?}");
        run.answer(first, ConfirmEnd::Confirmed);
        assert_eq!(signs(&run.jobs()), 0, "{schedule:?}: the old ask");
        run.answer(second, ConfirmEnd::Confirmed);
        assert_eq!(signs(&run.jobs()), 1, "{schedule:?}");
    }
}

/// Blocked (a lost key, a failure) and unknown: no sign, the window cannot approve but rejects;
/// "unknown" is written to the meta (for unknown only when the worker says the evidence is on
/// the device); every later approval of this run is refused without a prompt; only the
/// password's choice (`ConfirmSet`) lets approvals ask again. The feature never turns itself off.
#[test]
fn blocked_and_unknown_refuse_until_the_password_chooses() {
    for schedule in SCHEDULES {
        for (end, written) in [
            (ConfirmEnd::Blocked(ConfirmBlock::KeyLost), true),
            (ConfirmEnd::Blocked(ConfirmBlock::Failed), true),
            (ConfirmEnd::Blocked(ConfirmBlock::Unavailable), true),
            (ConfirmEnd::Unknown { write: true }, true),
            (ConfirmEnd::Unknown { write: false }, false),
        ] {
            let mut run = Run::new(true, Some(BioConfirm::On), schedule);
            run.ask();
            let _ = run.jobs();
            run.approve();
            let (id, _, _) = ask_of(&run.jobs()).unwrap_or_default();
            run.answer(id, end);
            let jobs = run.jobs();
            assert_eq!(signs(&jobs), 0, "{schedule:?} {end:?}");
            let saved = jobs.iter().any(|job| {
                matches!(job, KeyJob::SaveMeta { meta } if meta.bio_confirm == BioConfirm::Unknown)
            });
            assert_eq!(saved, written, "{schedule:?} {end:?}");
            let expected = if written {
                BioConfirm::Unknown
            } else {
                BioConfirm::On
            };
            assert_eq!(run.meta_state(), Some(expected), "{schedule:?} {end:?}");
            assert_ne!(
                run.meta_state(),
                Some(BioConfirm::Off),
                "never off by itself"
            );
            let now = run.now() + 10 * APPROVE_ARM_DELAY_MS;
            run.at(now);
            let _ = run.event(InteractionEvent::Tick);
            assert!(run.flow_session().gate.submitting, "{schedule:?} {end:?}");
            assert!(
                !run.flow_session().approve_ready(now),
                "{schedule:?} {end:?}"
            );
            run.approve();
            assert!(
                run.jobs().is_empty(),
                "{schedule:?} {end:?}: refused, no prompt"
            );
            // Reject still works.
            let _ = run.event(InteractionEvent::RejectActivated);
            run.shell.end_entry(&mut run.wallet);
            assert!(run.shown().is_none(), "{schedule:?} {end:?}: rejected");
            // The next approval is refused without asking.
            run.ask();
            let _ = run.jobs();
            run.approve();
            assert!(run.jobs().is_empty(), "{schedule:?} {end:?}: still blocked");
            // The password's choice (Settings: turned on again) clears it.
            run.bio(BioOutcome::ConfirmSet(Ok(true)));
            assert_eq!(run.meta_state(), Some(BioConfirm::On), "{schedule:?}");
            let _ = run.jobs();
            let _ = run.event(InteractionEvent::RejectActivated);
            run.shell.end_entry(&mut run.wallet);
            run.ask();
            let _ = run.jobs();
            run.approve();
            assert!(
                ask_of(&run.jobs()).is_some(),
                "{schedule:?} {end:?}: asks again"
            );
        }
    }
}

/// 2026-12-05 (android-a5 phase review, spec/15 §6.4): this run's block outlives a lock. A
/// blocked or unknown answer whose "unknown" never reached the meta file (the save failed, or
/// `Unknown { write: false }` wrote none), then a lock and an unlock that reload the old "on"
/// meta: the next approval is still refused without a prompt and signs nothing, until the
/// password chooses (`ConfirmSet`, on or off). Before, no test pinned that the lock keeps it.
#[test]
fn the_block_outlives_a_lock_whose_meta_still_says_on() {
    for schedule in SCHEDULES {
        for end in [
            ConfirmEnd::Blocked(ConfirmBlock::KeyLost),
            ConfirmEnd::Unknown { write: true },
            ConfirmEnd::Unknown { write: false },
        ] {
            for choice in [true, false] {
                let mut run = Run::new(true, Some(BioConfirm::On), schedule);
                run.ask();
                let _ = run.jobs();
                run.approve();
                let (id, _, _) = ask_of(&run.jobs()).unwrap_or_default();
                run.answer(id, end);
                // The meta save (if any) failed: the file still says "on".
                assert_eq!(signs(&run.jobs()), 0, "{schedule:?} {end:?}");
                run.shell.entry(&mut run.wallet, |wallet| {
                    let present = wallet.lock_steps(LockReason::Manual);
                    wallet.lock_after_wait(present);
                });
                let _ = run.shell.take_log();
                run.shell.end_entry(&mut run.wallet);
                assert!(run.shown().is_none(), "{schedule:?} {end:?}");
                let _ = run.jobs();
                // The unlock: the old meta loads again.
                run.wallet.mode = AppMode::Unlocked {
                    alt_passphrase: false,
                };
                let mut meta = Meta::new_in(Lang::Ko);
                meta.bio_confirm = BioConfirm::On;
                run.bio_meta_loaded(meta);
                assert_eq!(run.meta_state(), Some(BioConfirm::On), "{schedule:?}");
                let _ = run.jobs();
                run.ask();
                let _ = run.jobs();
                run.approve();
                let jobs = run.jobs();
                assert!(
                    jobs.is_empty(),
                    "{schedule:?} {end:?}: still refused, no prompt: {:?}",
                    names(&jobs)
                );
                assert!(run.flow_session().gate.submitting, "{schedule:?} {end:?}");
                let _ = run.event(InteractionEvent::RejectActivated);
                run.shell.end_entry(&mut run.wallet);
                assert!(run.shown().is_none(), "{schedule:?} {end:?}: rejected");
                // The password's choice clears it.
                run.bio(BioOutcome::ConfirmSet(Ok(choice)));
                let _ = run.jobs();
                run.ask();
                let _ = run.jobs();
                run.approve();
                assert!(
                    ask_of(&run.jobs()).is_some(),
                    "{schedule:?} {end:?} {choice}: asks again"
                );
            }
        }
    }
}

/// A display change (the window's display facts: a rotation, a resize) while the prompt is up
/// cancels it and returns to the approval; the late success signs nothing.
#[test]
fn a_display_change_cancels_the_prompt() {
    for schedule in SCHEDULES {
        let mut run = Run::new(true, Some(BioConfirm::On), schedule);
        run.ask();
        let _ = run.jobs();
        run.approve();
        let (id, _, _) = ask_of(&run.jobs()).unwrap_or_default();
        let rev = run.view_rev();
        let _ = run.send(ApprovalSignal::Metrics { mono_columns: 60 });
        assert_ne!(run.view_rev(), rev, "{schedule:?}: a new view");
        let jobs = run.jobs();
        assert!(
            matches!(jobs.as_slice(), [KeyJob::Bio(BioJob::ConfirmCancel { id: cancelled })] if *cancelled == id),
            "{schedule:?}: {:?}",
            names(&jobs)
        );
        assert!(!run.flow_session().gate.submitting, "{schedule:?}: back");
        run.answer(id, ConfirmEnd::Confirmed);
        assert_eq!(signs(&run.jobs()), 0, "{schedule:?}");
    }
}

/// A reject, the expiry and a lock while the prompt is up each end the flow and cancel the
/// prompt; the late success signs nothing (a lock also drops it by its epoch).
#[test]
fn a_reject_the_expiry_or_a_lock_cancels_the_prompt() {
    for schedule in SCHEDULES {
        for how in ["reject", "expiry", "lock"] {
            let mut run = Run::new(true, Some(BioConfirm::On), schedule);
            run.ask();
            let _ = run.jobs();
            run.approve();
            let (id, _, _) = ask_of(&run.jobs()).unwrap_or_default();
            match how {
                "reject" => {
                    let _ = run.event(InteractionEvent::RejectActivated);
                }
                "expiry" => {
                    run.at(run.flow_session().gate.deadline_ms + 1);
                    let _ = run.event(InteractionEvent::Tick);
                }
                _ => {
                    run.shell.entry(&mut run.wallet, |wallet| {
                        let present = wallet.lock_steps(LockReason::Manual);
                        wallet.lock_after_wait(present);
                    });
                    let _ = run.shell.take_log();
                }
            }
            run.shell.end_entry(&mut run.wallet);
            assert!(run.shown().is_none(), "{schedule:?} {how}");
            let jobs = run.jobs();
            assert!(
                jobs.iter().any(|job| matches!(
                    job,
                    KeyJob::Bio(BioJob::ConfirmCancel { id: cancelled }) if *cancelled == id
                )),
                "{schedule:?} {how}: {:?}",
                names(&jobs)
            );
            run.answer(id, ConfirmEnd::Confirmed);
            assert_eq!(signs(&run.jobs()), 0, "{schedule:?} {how}");
        }
    }
}

/// 2026-12-05 (android-a5 phase review, spec/15 §6.4): a site's own end while the prompt is up —
/// the page's cancel (4001) or the grant's revoke (S13 `연결 해제`, 4100) of the shown request —
/// closes the window through `close_approval_window`, which cancels the prompt; the late success
/// signs nothing. (The emulator rows wait for the in-app browser, spec/15 §17 'A5-5 부분'.)
#[test]
fn a_page_cancel_or_a_revoke_cancels_the_prompt() {
    for schedule in SCHEDULES {
        for how in ["cancel", "revoke"] {
            let mut run = Run::new(true, Some(BioConfirm::On), schedule);
            let request = run.ask_site();
            let _ = run.jobs();
            run.approve();
            let (id, _, _) = ask_of(&run.jobs()).unwrap_or_default();
            assert_ne!(id, 0, "{schedule:?} {how}");
            run.shell.entry(&mut run.wallet, |wallet| {
                if how == "cancel" {
                    wallet.on_dapp_event(DappEvent::Cancel(request.reply.key()));
                } else {
                    wallet.disconnect_site(&request.origin);
                }
            });
            let _ = run.shell.take_log();
            run.shell.end_entry(&mut run.wallet);
            assert!(run.shown().is_none(), "{schedule:?} {how}");
            assert!(run.wallet.evm.queue.is_empty(), "{schedule:?} {how}");
            let jobs = run.jobs();
            assert!(
                jobs.iter().any(|job| matches!(
                    job,
                    KeyJob::Bio(BioJob::ConfirmCancel { id: cancelled }) if *cancelled == id
                )),
                "{schedule:?} {how}: {:?}",
                names(&jobs)
            );
            assert_eq!(signs(&jobs), 0, "{schedule:?} {how}");
            run.answer(id, ConfirmEnd::Confirmed);
            assert_eq!(signs(&run.jobs()), 0, "{schedule:?} {how}");
        }
    }
}

/// Two requests queued: the first's ask belongs to the first window only; after it is rejected
/// the second window's approve asks anew, and the first ask's late success signs nothing for it.
#[test]
fn two_queued_requests_never_share_an_ask() {
    for schedule in SCHEDULES {
        let mut run = Run::new(true, Some(BioConfirm::On), schedule);
        run.ask();
        let first_shown = run.shown();
        // The second request waits in the queue.
        run.ask();
        assert_eq!(run.shown(), first_shown, "{schedule:?}");
        assert_eq!(
            run.wallet.evm.queue.len(),
            2,
            "{schedule:?}: the shown one and the waiting one"
        );
        let _ = run.jobs();
        run.approve();
        let (first, first_digest, _) = ask_of(&run.jobs()).unwrap_or_default();
        let _ = run.event(InteractionEvent::RejectActivated);
        run.shell.end_entry(&mut run.wallet);
        let _ = run.jobs();
        assert!(run.shown().is_some(), "{schedule:?}: the second is shown");
        assert_ne!(run.shown(), first_shown, "{schedule:?}");
        let _ = run.jobs();
        run.answer(first, ConfirmEnd::Confirmed);
        assert_eq!(signs(&run.jobs()), 0, "{schedule:?}: the first ask");
        run.approve();
        let (second, second_digest, _) = ask_of(&run.jobs()).unwrap_or_default();
        assert_ne!(second, first, "{schedule:?}");
        assert_ne!(second_digest, first_digest, "{schedule:?}");
        run.answer(second, ConfirmEnd::Confirmed);
        assert_eq!(signs(&run.jobs()), 1, "{schedule:?}");
    }
}

/// 2026-12-04 (A5-5 review): the answer counts only for the view it was asked for, by its own
/// check: a new view that did not cancel the ask (`quiet_view_change`, what a later change that
/// forgot `confirm_abandon` would do) makes the success sign nothing; the window stays.
#[test]
fn a_success_for_another_view_signs_nothing() {
    for schedule in SCHEDULES {
        let mut run = Run::new(true, Some(BioConfirm::On), schedule);
        run.ask();
        let _ = run.jobs();
        run.approve();
        let (id, _, _) = ask_of(&run.jobs()).unwrap_or_default();
        let rev = run.view_rev();
        run.wallet.quiet_view_change();
        assert_ne!(run.view_rev(), rev, "{schedule:?}: a new view");
        assert!(run.jobs().is_empty(), "{schedule:?}: no cancel was sent");
        run.answer(id, ConfirmEnd::Confirmed);
        assert_eq!(signs(&run.jobs()), 0, "{schedule:?}");
        assert!(run.shown().is_some(), "{schedule:?}");
    }
}

/// 2026-12-04 (A5-5 review, spec/03 §6.6, spec/15 §6.4): the freshness the click checked is
/// checked again when the fingerprint answers. An EVM send simulated at the start: approved a few
/// seconds later (fresh, no re-simulation, the prompt asked); a `Confirmed` within 60 s of the
/// simulation signs once, one after it signs nothing and re-simulates instead (whose same content
/// would ask a new prompt for the replaced digest).
#[test]
fn a_simulation_gone_stale_during_the_prompt_is_simulated_again() {
    for schedule in SCHEDULES {
        for (wait, stale) in [(1_000, false), (SIM_FRESHNESS_MS, true)] {
            let mut run = Run::new(true, Some(BioConfirm::On), schedule);
            let rpc = run.evm_send();
            let _ = run.jobs();
            run.approve();
            assert!(
                rpc.try_iter()
                    .all(|job| !matches!(job, RpcJob::Resimulate(_))),
                "{schedule:?}: fresh at the click"
            );
            let (id, _, _) = ask_of(&run.jobs()).unwrap_or_default();
            assert_ne!(id, 0, "{schedule:?}");
            run.at(run.now() + wait);
            run.answer(id, ConfirmEnd::Confirmed);
            let resimulated = rpc
                .try_iter()
                .filter(|job| matches!(job, RpcJob::Resimulate(_)))
                .count();
            assert_eq!(
                signs(&run.jobs()),
                usize::from(!stale),
                "{schedule:?} {wait}"
            );
            assert_eq!(resimulated, usize::from(stale), "{schedule:?} {wait}");
            assert!(run.shown().is_some() || !stale, "{schedule:?}");
        }
    }
}

#[test]
fn review2_retry_waits_for_confirmation() {
    for schedule in SCHEDULES {
        let mut run = Run::new(true, Some(BioConfirm::On), schedule);
        let rpc = run.evm_send();
        let _ = run.jobs();
        run.approve();
        assert!(ask_of(&run.jobs()).is_some());
        run.send(ApprovalSignal::Retry);
        assert!(
            rpc.try_iter()
                .all(|job| !matches!(job, RpcJob::Resimulate(_)))
        );
    }
}
