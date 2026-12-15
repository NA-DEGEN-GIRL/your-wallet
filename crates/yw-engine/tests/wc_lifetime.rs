//! The wallet's half of the `WalletConnect` relay lifetime on Android (2026-12-11 A7-2, spec/15
//! §12.1): with a `WcPlatform` whose `front_only` is set, the wallet tells the relay worker the
//! app's front, background and lock (`WcCommand::Lifetime`), the lock after its 4100 answers;
//! a consumed `WalletConnect` approval holds its answer (`WcCommand::Hold`) and starts the short
//! foreground service (`Effect::WcService`) at once, in front; the worker's `Sending { on: false }`
//! of the last hold, a lock or the worker's end ends it. Without `front_only` (Windows) nothing of
//! this is sent or emitted. Both reply schedules of `testkit::RecordingShell`. The worker is a
//! channel the test reads: no thread, no socket, no network.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Receiver;

use yw_core::evm::address::parse_address;
use yw_core::evm::chain::SEPOLIA;
use yw_core::lang::Lang;
use yw_core::policy::{BrowserOrigin, ConnectedSite, Method};
use yw_core::vault::FileKind;
use yw_engine::apikeys::ApiKeys;
use yw_engine::app_store::{AppStore, SealedRead};
use yw_engine::approval::QueueSource;
use yw_engine::approval::flow::{ApprovalInput, ApprovalSignal};
use yw_engine::approval::interaction::{
    APPROVE_ARM_DELAY_MS, HIGH_RISK_HOLD_MS, InteractionEvent, PrepareState,
};
use yw_engine::browser::envelope::{Correlation, Id16, Id32};
use yw_engine::browser::read::ReadContext;
use yw_engine::browser::{BrowserCore, DappSink, Reply, SiteKind, SiteRequest};
use yw_engine::cmd::Cmd;
use yw_engine::events::{EventQueue, UiEvent};
use yw_engine::meta::Meta;
use yw_engine::services::{Services, WcPlatform};
use yw_engine::settings::Settings;
use yw_engine::testkit::{FlowTestExt as _, RecordingShell, Schedule};
use yw_engine::wallet::app_browser::{BrowserUi, GrantWrite, SiteRows};
use yw_engine::wallet::app_evm::QueuedItem;
use yw_engine::wallet::approval_flow::ApprovalFlow;
use yw_engine::wallet::lock::LockReason;
use yw_engine::wallet::{AppMode, Wallet};
use yw_engine::walletconnect::verify::{P256Verify, VerifyHttp};
use yw_engine::walletconnect::worker::{
    ConnectError, Input, Lifetime, RelayConnector, RelayLink, SessionView, WcCommand, WcEvent,
    WcHandle,
};
use yw_engine::walletconnect::{Metadata, VerifyStatus, session_origin};
use yw_platform::clock::Clock as _;

const ACCOUNT_A: &str = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";
const T0: u64 = 1_000_000;
const TOPIC: [u8; 32] = [0x55; 32];
const REQUEST: [u8; 16] = [3; 16];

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

/// The platform parts: never asked to connect here (the worker is the test's channel).
struct Platform {
    front_only: bool,
}

struct NoConnector;

impl RelayConnector for NoConnector {
    fn connect(&mut self, _url: &str) -> Result<Arc<dyn RelayLink>, ConnectError> {
        Err(ConnectError::Network)
    }
}

fn no_p256(_: &[u8; 32], _: &[u8; 32], _: &[u8; 32], _: &[u8; 64]) -> bool {
    false
}

impl WcPlatform for Platform {
    fn connector(&self) -> Box<dyn RelayConnector> {
        Box::new(NoConnector)
    }

    fn verify_http(&self) -> Option<Box<dyn VerifyHttp + Send>> {
        None
    }

    fn p256(&self) -> P256Verify {
        no_p256
    }

    fn front_only(&self) -> bool {
        self.front_only
    }
}

struct Run {
    wallet: Wallet,
    shell: RecordingShell,
    clock: Arc<TestClock>,
    worker: Receiver<Input>,
}

impl Run {
    /// An unlocked wallet in front with a `WalletConnect` session of [`TOPIC`] and its grant; the
    /// relay worker is a channel (`front_only`: Android's platform).
    #[expect(
        clippy::unwrap_used,
        reason = "test helper: fixed origins and addresses"
    )]
    fn new(front_only: bool, schedule: Schedule) -> Self {
        let clock = Arc::new(TestClock(AtomicU64::new(T0)));
        let shared: Arc<dyn yw_platform::clock::Clock> = Arc::clone(&clock) as _;
        let mut wallet = Wallet::new(
            Box::new(NoFiles),
            Services {
                llm: Arc::new(|_endpoint| None),
                walletconnect: Some(Box::new(Platform { front_only })),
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
            ApiKeys::default(),
            shared,
            T0,
        );
        wallet.mode = AppMode::Unlocked {
            alt_passphrase: false,
        };
        let account = parse_address(ACCOUNT_A).unwrap();
        let mut meta = Meta::new_in(Lang::Ko);
        meta.evm_accounts = vec![yw_engine::meta::Account {
            index: 0,
            label: "계정 1".to_owned(),
            address: account.to_lower_hex(),
            hidden: false,
        }];
        wallet.meta = Some(meta);
        let origin = session_origin(&TOPIC).unwrap();
        let events = Arc::new(EventQueue::new(Box::new(|| {})));
        let core = BrowserCore::new(
            "abcdefghijklmnopabcdefghijklmnop",
            events as Arc<dyn DappSink>,
            Arc::clone(&wallet.clock),
        );
        core.upsert_grant(ConnectedSite::new(origin.clone(), vec![account], SEPOLIA, 0).unwrap());
        wallet.browser = Some(BrowserUi {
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
        wallet.wc.sessions = vec![SessionView {
            topic: TOPIC,
            origin,
            peer: Metadata {
                name: "Example".to_owned(),
                url: "https://app.example".to_owned(),
                ..Metadata::default()
            },
            verify: VerifyStatus::Unknown,
            accounts: vec![account],
            chains: vec![SEPOLIA],
            expiry: u64::MAX,
            created: 0,
            acknowledged: true,
        }];
        let (tx, worker) = std::sync::mpsc::channel();
        wallet.wc.handle = Some(WcHandle { tx, thread: None });
        Self {
            wallet,
            shell: RecordingShell::new(schedule),
            clock,
            worker,
        }
    }

    /// The commands the wallet sent the worker since the last call.
    fn commands(&self) -> Vec<WcCommand> {
        self.worker
            .try_iter()
            .filter_map(|input| match input {
                Input::Command(command) => Some(command),
                _ => None,
            })
            .collect()
    }

    /// The shell's log of the service effects since the last call.
    fn service(&mut self) -> Vec<String> {
        self.shell
            .take_log()
            .into_iter()
            .filter(|line| line.starts_with("wc-service"))
            .collect()
    }

    fn cmd(&mut self, cmd: Cmd) {
        self.shell
            .entry(&mut self.wallet, |wallet| wallet.on_cmd(cmd));
    }

    fn worker_says(&mut self, event: WcEvent) {
        self.shell.entry(&mut self.wallet, |wallet| {
            wallet.worker_event(UiEvent::WalletConnect(Box::new(event)));
        });
    }

    fn lock(&mut self) {
        self.shell.entry(&mut self.wallet, |wallet| {
            let present = wallet.lock_steps(LockReason::ScreenOff);
            wallet.lock_after_wait(present);
        });
    }

    /// Queues `origin`'s `personal_sign` for account A (ready without a worker), shows it and
    /// approves it the way a person does (armed, pressed, held, released).
    #[expect(
        clippy::unwrap_used,
        reason = "test helper: a fixed address, an empty queue"
    )]
    fn approve_site(&mut self, origin: BrowserOrigin, sequence: u64) {
        let account = parse_address(ACCOUNT_A).unwrap();
        if !yw_engine::walletconnect::is_session_origin(&origin)
            && let Some(browser) = self.wallet.browser.as_ref()
        {
            browser.core.upsert_grant(
                ConnectedSite::new(origin.clone(), vec![account], SEPOLIA, 0).unwrap(),
            );
        }
        let request = SiteRequest {
            reply: Reply {
                conn: 1,
                correlation: Correlation {
                    session_id: Id32([1; 32]),
                    sequence,
                    activation_nonce: Id32([2; 32]),
                    request_id: Id16(REQUEST),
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
            .enqueue(source, QueuedItem::Site(Box::new(request)))
            .unwrap();
        self.shell
            .entry(&mut self.wallet, Wallet::show_next_approval);
        let flow = self.wallet.evm.approval.as_ref().unwrap();
        assert!(matches!(
            flow.session().gate.prepare,
            PrepareState::Ready(_)
        ));
        let shown = flow.shown();
        let ready = flow.session().gate.ready_at_ms;
        let send = |run: &mut Self, signal: ApprovalSignal| {
            run.shell.entry(&mut run.wallet, |wallet| {
                wallet.on_cmd(Cmd::Approval(ApprovalInput {
                    shown,
                    foreground: true,
                    signal,
                }));
            });
        };
        let start = self.clock.now_ms().max(ready) + APPROVE_ARM_DELAY_MS;
        self.clock.0.store(start, Ordering::SeqCst);
        send(self, ApprovalSignal::Event(InteractionEvent::Tick));
        if self
            .wallet
            .evm
            .approval
            .as_ref()
            .is_some_and(|flow| flow.session().ack_missing())
        {
            send(self, ApprovalSignal::ToggleAck);
        }
        let start = start + APPROVE_ARM_DELAY_MS + 10;
        self.clock.0.store(start, Ordering::SeqCst);
        send(self, ApprovalSignal::Event(InteractionEvent::Tick));
        send(
            self,
            ApprovalSignal::Event(InteractionEvent::PointerPressed {
                inside: true,
                click_through: false,
                physical_down: true,
            }),
        );
        self.clock
            .0
            .store(start + HIGH_RISK_HOLD_MS + 50, Ordering::SeqCst);
        send(self, ApprovalSignal::Event(InteractionEvent::Tick));
        send(
            self,
            ApprovalSignal::Event(InteractionEvent::PointerReleased {
                physical_down: false,
            }),
        );
        self.shell.end_entry(&mut self.wallet);
        assert!(
            self.wallet.evm.approval.as_ref().map(ApprovalFlow::shown) != Some(shown),
            "approved and consumed"
        );
    }
}

const SCHEDULES: [Schedule; 2] = [Schedule::Immediate, Schedule::Deferred];

/// Android: the lifetime follows the app-level front and the lock; a consumed `WalletConnect`
/// approval holds its answer and starts the service in the same entry; the worker's end of the
/// last hold ends it, an older hold's end does not; a lock tells the worker after its answers and
/// ends the service.
#[test]
fn android_tells_the_worker_and_runs_the_service() {
    for schedule in SCHEDULES {
        let mut run = Run::new(true, schedule);
        run.cmd(Cmd::MainHidden(false));
        assert_eq!(run.commands(), vec![WcCommand::Lifetime(Lifetime::Front)]);
        run.cmd(Cmd::MainHidden(true));
        run.cmd(Cmd::MainHidden(true));
        run.cmd(Cmd::MainHidden(false));
        assert_eq!(
            run.commands(),
            vec![
                WcCommand::Lifetime(Lifetime::Away),
                WcCommand::Lifetime(Lifetime::Front)
            ],
            "{schedule:?}: each change once"
        );
        let _ = run.service();

        let origin = session_origin(&TOPIC).unwrap_or_else(|| unreachable!());
        run.approve_site(origin.clone(), 1);
        assert_eq!(
            run.commands(),
            vec![WcCommand::Hold {
                request: REQUEST,
                seq: 1
            }],
            "{schedule:?}"
        );
        assert_eq!(run.service(), vec!["wc-service:true"], "{schedule:?}");
        // A second approval while the service runs holds again and starts nothing new.
        run.approve_site(origin, 2);
        assert_eq!(
            run.commands(),
            vec![WcCommand::Hold {
                request: REQUEST,
                seq: 2
            }]
        );
        assert!(run.service().is_empty(), "{schedule:?}");
        // The end of the first hold is older than the second: the service stays.
        run.worker_says(WcEvent::Sending { on: false, seq: 1 });
        assert!(run.service().is_empty(), "{schedule:?}");
        run.worker_says(WcEvent::Sending { on: true, seq: 2 });
        assert!(run.service().is_empty(), "{schedule:?}");
        run.worker_says(WcEvent::Sending { on: false, seq: 2 });
        assert_eq!(run.service(), vec!["wc-service:false"], "{schedule:?}");
        assert!(!run.wallet.wc_sending());
        // A late end starts or ends nothing.
        run.worker_says(WcEvent::Sending { on: false, seq: 2 });
        assert!(run.service().is_empty());

        // A lock with the service running: the worker hears the lock, the service ends.
        run.approve_site(session_origin(&TOPIC).unwrap_or_else(|| unreachable!()), 3);
        let _ = run.commands();
        assert_eq!(run.service(), vec!["wc-service:true"]);
        run.lock();
        assert_eq!(
            run.commands(),
            vec![WcCommand::Lifetime(Lifetime::Locked)],
            "{schedule:?}"
        );
        assert_eq!(run.service(), vec!["wc-service:false"], "{schedule:?}");
        // In the background while locked: still locked.
        run.cmd(Cmd::MainHidden(true));
        assert!(run.commands().is_empty(), "{schedule:?}");
    }
}

/// Android: an approval of a site that is no `WalletConnect` session holds nothing and starts
/// no service.
#[test]
fn android_holds_only_walletconnect_answers() {
    for schedule in SCHEDULES {
        let mut run = Run::new(true, schedule);
        run.cmd(Cmd::MainHidden(false));
        let _ = run.commands();
        let _ = run.service();
        run.approve_site(
            BrowserOrigin::parse("https://app.example").unwrap_or_else(|| unreachable!()),
            1,
        );
        assert!(run.commands().is_empty(), "{schedule:?}");
        assert!(run.service().is_empty(), "{schedule:?}");
    }
}

/// Windows (`front_only` off): no lifetime, no hold, no service — the front, the approval and
/// the lock change nothing for the relay (spec/13 §8).
#[test]
fn windows_sends_no_lifetime_and_starts_no_service() {
    for schedule in SCHEDULES {
        let mut run = Run::new(false, schedule);
        run.cmd(Cmd::MainHidden(true));
        run.cmd(Cmd::MainHidden(false));
        run.approve_site(session_origin(&TOPIC).unwrap_or_else(|| unreachable!()), 1);
        run.worker_says(WcEvent::Sending { on: false, seq: 0 });
        run.lock();
        assert!(run.commands().is_empty(), "{schedule:?}");
        assert!(run.service().is_empty(), "{schedule:?}");
        assert!(!run.wallet.wc_sending());
    }
}
