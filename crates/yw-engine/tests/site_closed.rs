//! A closed connection's requests, the wallet's half (2026-12-05 A4-4 review, spec/15 §18 10,
//! spec/04 §3.7): `Wallet::cancel_closed` under both reply schedules of
//! `testkit::RecordingShell` (`Immediate`: Windows, `Deferred`: Android). The requests come
//! through the real dispatcher (`BrowserCore`, two connections), and the wallet is handed the
//! `DappEvent::Closed` the dispatcher makes for connection A while both connections stay open in
//! the dispatcher, so an answer the wallet sent to any of them would be recorded. No worker, no
//! file, no network.
//!
//! What is pinned, for every layout (the shown request's id above the waiting ones, below them,
//! the shown request on the other connection, a list of keys the queue does not hold): no
//! approval window opens for a request of the closed connection, nothing is answered (each
//! request ends `Cancelled`), the shown window closes only when it is the closed connection's,
//! and the next window, if any, is the other connection's request. The dispatcher's own order is
//! `browser_dispatch::r_d3_a_closed_connection_cancels_in_request_id_order`; each scenario ends
//! by checking that the event it fed is the one the dispatcher sends when it really closes.
//!
//! (e) (2026-12-07 android-a4 phase review, spec/15 §18 110 (1)) runs Android's path whole: the
//! document router over `CoreLink`, where a document's end is the router's `cancel` frames on the
//! one shared connection, not a closed connection.

mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use common::browser::{GOLDEN_ID, Harness, NOW_UNIX, Recorder, RequestSpec, json, request_frame};
use yw_core::evm::address::parse_address;
use yw_core::evm::chain::SEPOLIA;
use yw_core::lang::Lang;
use yw_core::policy::{BrowserOrigin, ConnectedSite};
use yw_core::vault::FileKind;
use yw_engine::apikeys::ApiKeys;
use yw_engine::app_store::{AppStore, SealedRead};
use yw_engine::browser::envelope::{Id16, Id32};
use yw_engine::browser::read::ReadContext;
use yw_engine::browser::{ConnId, DappEvent, Outbound, RequestKey, VaultView};
use yw_engine::events::{KeyJob, KeyOutcome, KeyResult, UiEvent};
use yw_engine::meta::Meta;
use yw_engine::services::Services;
use yw_engine::settings::Settings;
use yw_engine::testkit::WalletTestExt;
use yw_engine::testkit::{RecordingShell, Schedule};
use yw_engine::wallet::app_browser::{BrowserUi, GrantWrite, SiteRows};
use yw_engine::wallet::app_evm::QueuedItem;
use yw_engine::wallet::approval_flow::ApprovalFlow;
use yw_engine::wallet::{AppMode, Wallet};
use yw_engine::workers::key::bio::{BioJob, BioOutcome, BioPeek, BioUnlockEnd};

const SITE: &str = "https://app.example";
const A0: &str = "0x9858effd232b4033e47d90003d41ec34ecaeda94";
const T0: u64 = 1_000_000;
const SCHEDULES: [Schedule; 2] = [Schedule::Immediate, Schedule::Deferred];

struct TestClock(AtomicU64);

impl yw_platform::clock::Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }

    fn now_unix_ms(&self) -> u64 {
        NOW_UNIX + self.now_ms()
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

/// Which connection a request comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    /// The connection that closes.
    A,
    /// The other one, which stays.
    B,
}

/// One scenario: the dispatcher with connections A and B, an unlocked wallet on it, the shell.
struct Run {
    h: Harness,
    out_b: Recorder,
    conn_b: ConnId,
    sequence_b: u64,
    wallet: Wallet,
    shell: RecordingShell,
}

impl Run {
    fn new(schedule: Schedule) -> Self {
        Self::with_biometrics(schedule, false)
    }

    #[expect(clippy::unwrap_used, reason = "fixed origin and address")]
    fn with_biometrics(schedule: Schedule, biometrics: bool) -> Self {
        let h = Harness::with(VaultView::Unlocked, &Settings::default());
        let account = parse_address(A0).unwrap();
        let origin = BrowserOrigin::parse(SITE).unwrap();
        h.core
            .upsert_grant(ConnectedSite::new(origin, vec![account], SEPOLIA, NOW_UNIX).unwrap());
        let out_b = Recorder::default();
        let conn_b = h.core.open_connection(Box::new(out_b.clone()));
        let _ = h.sink.take();
        let clock: Arc<dyn yw_platform::clock::Clock> = Arc::new(TestClock(AtomicU64::new(T0)));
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
            ApiKeys::default(),
            clock,
            T0,
        );
        wallet.mode = AppMode::Unlocked {
            alt_passphrase: false,
        };
        let mut meta = Meta::new_in(Lang::Ko);
        meta.evm_accounts = vec![yw_engine::meta::Account {
            index: 0,
            label: "계정 1".to_owned(),
            address: account.to_lower_hex(),
            hidden: false,
        }];
        wallet.meta = Some(meta);
        wallet.browser = Some(BrowserUi {
            core: Arc::clone(&h.core),
            reads: Arc::new(ReadContext::new(None)),
            connections: 2,
            waiters: HashMap::new(),
            broadcasts: HashMap::new(),
            sol_broadcasts: HashMap::new(),
            dapp_unlock: false,
            unlocked: true,
            locking: false,
            grant_write: GrantWrite::default(),
            site_rows: SiteRows::default(),
        });
        Self {
            h,
            out_b,
            conn_b,
            sequence_b: 0,
            wallet,
            shell: RecordingShell::new(schedule),
        }
    }

    /// A `personal_sign` with request id byte `request` from `from` (document 1), handed to the
    /// wallet as its own entry; the first one is shown, the later ones wait.
    #[expect(clippy::unwrap_used, reason = "test helper: one request per frame")]
    fn ask(&mut self, from: Side, request: u8) {
        let (conn, sequence) = match from {
            Side::A => (self.h.conn, self.h.next_sequence()),
            Side::B => {
                self.sequence_b += 1;
                (self.conn_b, self.sequence_b)
            }
        };
        let frame = request_frame(&RequestSpec {
            sequence,
            request,
            document: 1,
            origin: SITE,
            method: "personal_sign",
            params: json(&format!(r#"["0x68656c6c6f","{A0}"]"#)),
            route: "signing",
            deadline: NOW_UNIX + 600_000,
        });
        self.h.core.handle_frame(conn, &frame);
        let mut requests = self.h.sink.requests();
        assert_eq!(
            requests.len(),
            1,
            "{from:?} {request}: one approval request"
        );
        let site = requests.pop().unwrap();
        self.shell.entry(&mut self.wallet, |wallet| {
            wallet.on_dapp_event(DappEvent::Request(Box::new(site)));
        });
        let _ = self.shell.take_log();
    }

    fn bio(&mut self, outcome: BioOutcome) {
        self.shell.entry(&mut self.wallet, |wallet| {
            let epoch = wallet.lock_epoch();
            wallet.worker_event(UiEvent::Key(Box::new(KeyResult {
                epoch,
                outcome: KeyOutcome::Bio(outcome),
            })));
        });
    }

    fn key(&self, from: Side, request: u8) -> RequestKey {
        let mut activation = [0_u8; 32];
        activation[31] = 1;
        RequestKey {
            conn: match from {
                Side::A => self.h.conn,
                Side::B => self.conn_b,
            },
            activation: Id32(activation),
            request: Id16([request; 16]),
        }
    }

    /// The shown request's key and window id.
    fn shown(&self) -> Option<(RequestKey, u64)> {
        let key = self
            .wallet
            .evm
            .queue
            .shown()
            .and_then(|item| match &item.payload {
                QueuedItem::Site(site) => Some(site.reply.key()),
                _ => None,
            })?;
        let id = self.wallet.evm.approval.as_ref().map(ApprovalFlow::shown)?;
        Some((key, id.0))
    }

    /// Every site request the queue holds, shown or waiting.
    fn queued(&self) -> Vec<RequestKey> {
        let shown = self.shown().map(|(key, _)| key);
        shown
            .into_iter()
            .chain(
                self.wallet
                    .evm
                    .queue
                    .waiting_payloads()
                    .filter_map(|item| match item {
                        QueuedItem::Site(site) => Some(site.reply.key()),
                        _ => None,
                    }),
            )
            .collect()
    }

    /// The `Closed` event for `keys`, in the dispatcher's order (`requestId`, then
    /// `activationNonce`), as one entry; returns the shell model's log.
    fn closed(&mut self, mut keys: Vec<RequestKey>) -> Vec<String> {
        keys.sort_unstable_by_key(|key| (key.request, key.activation));
        self.shell.entry(&mut self.wallet, |wallet| {
            wallet.on_dapp_event(DappEvent::Closed(keys));
        });
        self.shell.take_log()
    }

    /// Responses sent to either connection since the last call.
    fn responses(&self) -> usize {
        self.h
            .out
            .take()
            .into_iter()
            .chain(self.out_b.take())
            .filter(|outbound| matches!(outbound, Outbound::Response { .. }))
            .count()
    }
}

fn opens(log: &[String]) -> Vec<&String> {
    log.iter()
        .filter(|line| line.starts_with("open#"))
        .collect()
}

fn closes(log: &[String]) -> Vec<&String> {
    log.iter()
        .filter(|line| line.starts_with("close#"))
        .collect()
}

/// The shown request is the closed connection's: its window closes once, no window opens for
/// another request of that connection, and the next window is B's request. `arrivals` are the
/// request id bytes of A in arrival order (the first is shown); B's request 1 comes last.
#[expect(clippy::unwrap_used, reason = "test helper: a request is shown")]
fn shown_on_the_closed_connection(arrivals: &[u8]) {
    for schedule in SCHEDULES {
        let mut run = Run::new(schedule);
        for request in arrivals {
            run.ask(Side::A, *request);
        }
        run.ask(Side::B, 1);
        let (shown_key, shown_id) = run.shown().unwrap();
        assert_eq!(shown_key, run.key(Side::A, arrivals[0]), "{schedule:?}");
        assert_eq!(run.queued().len(), arrivals.len() + 1, "{schedule:?}");
        assert_eq!(run.responses(), 0, "{schedule:?}: nothing answered yet");
        let keys: Vec<RequestKey> = arrivals.iter().map(|r| run.key(Side::A, *r)).collect();
        let log = run.closed(keys.clone());
        assert_eq!(
            closes(&log),
            vec![&format!("close#{shown_id}")],
            "{schedule:?} {arrivals:?}: only the shown window closes, once: {log:?}"
        );
        let next = run.shown().unwrap();
        assert_eq!(
            next.0,
            run.key(Side::B, 1),
            "{schedule:?} {arrivals:?}: the next window is B's"
        );
        assert_eq!(
            opens(&log),
            vec![&format!("open#{}", next.1)],
            "{schedule:?} {arrivals:?}: one open, for B's request only: {log:?}"
        );
        assert_eq!(run.queued(), vec![run.key(Side::B, 1)], "{schedule:?}");
        assert_eq!(
            run.responses(),
            0,
            "{schedule:?} {arrivals:?}: cancelled, nothing answered"
        );
        // The event fed is the one the dispatcher sends when the connection really closes.
        run.h.core.close_connection(run.h.conn);
        let mut sorted = keys;
        sorted.sort_unstable_by_key(|key| (key.request, key.activation));
        assert_eq!(
            run.h.sink.take().first(),
            Some(&DappEvent::Closed(sorted)),
            "{schedule:?}"
        );
    }
}

/// (a) The shown request's id is above the waiting ones (it is last in the event already).
#[test]
fn closed_with_the_shown_id_above_the_waiting_ones() {
    shown_on_the_closed_connection(&[9, 3, 5]);
}

/// (b) The shown request's id is below the waiting ones: the wallet moves it to the end. Before
/// A4-4 its window closed first and request 7's opened and closed at once; with the shown key
/// not moved last, its window would stay open while its request was gone.
#[test]
fn closed_with_the_shown_id_below_the_waiting_ones() {
    shown_on_the_closed_connection(&[2, 7, 4]);
}

/// (c) The shown request is the other connection's: no window closes or opens, only the closed
/// connection's waiting requests leave the queue.
#[test]
fn closed_while_the_other_connections_request_is_shown() {
    for schedule in SCHEDULES {
        let mut run = Run::new(schedule);
        run.ask(Side::B, 4);
        run.ask(Side::A, 2);
        run.ask(Side::A, 8);
        run.ask(Side::B, 6);
        let shown = run.shown().unwrap();
        assert_eq!(shown.0, run.key(Side::B, 4), "{schedule:?}");
        let log = run.closed(vec![run.key(Side::A, 2), run.key(Side::A, 8)]);
        assert!(opens(&log).is_empty(), "{schedule:?}: {log:?}");
        assert!(closes(&log).is_empty(), "{schedule:?}: {log:?}");
        assert_eq!(run.shown(), Some(shown), "{schedule:?}: the same window");
        assert_eq!(
            run.queued(),
            vec![run.key(Side::B, 4), run.key(Side::B, 6)],
            "{schedule:?}"
        );
        assert_eq!(
            run.responses(),
            0,
            "{schedule:?}: cancelled, nothing answered"
        );
    }
}

/// A `personal_sign` page message with request id byte `request` (`Id16([request; 16])`).
fn page_sign(nonce: &Id32, request: u8) -> Vec<u8> {
    let id = format!("{request:02x}").repeat(16);
    format!(
        r#"{{"namespace":"your-wallet","version":1,"kind":"request","activationNonce":"{}","id":"{id}","method":"personal_sign","params":["0x68656c6c6f","{A0}"]}}"#,
        nonce.hex()
    )
    .into_bytes()
}

/// (e) Android (2026-12-07 android-a4 phase review, spec/15 §18 10·110 (1), §7.5): the whole
/// process shares one dispatcher connection, so a document's end is not a closed connection but
/// the document router's `cancel` for each of its waiting requests. Through the real router
/// (`CoreLink`) and dispatcher, document 1 asks twice (2 shown, 7 waiting) and document 2 once
/// (4 waiting). `both` false: document 1 navigates (`GEN_UP` → `disconnect`, `document-pagehide`);
/// `both` true: the link is lost and both tabs end (`disconnect_tabs`). Each event is fed as its
/// own entry, as `UiHost::events` drains them. Pinned: one `Closed` and no `Cancel`; only the shown
/// window closes, once; no window of an ending document opens; the next window, if any, is
/// document 2's; nothing is answered. Before the review the router's frames each became a
/// `Cancel`, and the log was `close#1, open#2, …, close#2`: request 7's window opened and closed.
#[expect(
    clippy::unwrap_used,
    reason = "test helper: fixed origin, documents and requests"
)]
fn document_end_through_the_router(both: bool) {
    use yw_engine::browser::router::{
        CoreLink, DocKey, DocumentRouter, NAVIGATED_REASON, RouterConfig, RouterInbox, os_ids,
    };
    for schedule in SCHEDULES {
        let mut run = Run::new(schedule);
        let inbox = RouterInbox::new(Arc::new(|| {}));
        let link = CoreLink::open(Arc::clone(&run.h.core), &inbox);
        let mut router = DocumentRouter::new(
            link,
            inbox,
            RouterConfig {
                extension_id: GOLDEN_ID.to_owned(),
                clock: Arc::clone(&run.h.clock) as Arc<dyn yw_engine::flow::evm::Clock>,
                ids: os_ids(),
            },
        )
        .unwrap();
        let origin = BrowserOrigin::parse(SITE).unwrap();
        let ending = DocKey {
            tab: 1,
            generation: 1,
        };
        let other = DocKey {
            tab: 2,
            generation: 1,
        };
        assert!(router.connect(ending, origin.clone()));
        assert!(router.connect(other, origin.clone()));
        let _ = router.take_out();
        let _ = run.h.sink.take();
        let mut keys = HashMap::new();
        for (doc, request) in [(ending, 2_u8), (ending, 7), (other, 4)] {
            let nonce = router.activation_of(doc).unwrap();
            router.receive(doc, &origin, &page_sign(&nonce, request));
            let mut requests = run.h.sink.requests();
            assert_eq!(requests.len(), 1, "{schedule:?} {request}");
            let site = requests.pop().unwrap();
            keys.insert(request, site.reply.key());
            run.shell.entry(&mut run.wallet, |wallet| {
                wallet.on_dapp_event(DappEvent::Request(Box::new(site)));
            });
            let _ = run.shell.take_log();
        }
        let (shown_key, shown_id) = run.shown().unwrap();
        assert_eq!(shown_key, keys[&2], "{schedule:?}");
        if both {
            router.disconnect_tabs(&[ending.tab, other.tab], NAVIGATED_REASON);
        } else {
            router.disconnect(ending, NAVIGATED_REASON);
        }
        let events = run.h.sink.take();
        let expected = if both {
            vec![keys[&2], keys[&4], keys[&7]]
        } else {
            vec![keys[&2], keys[&7]]
        };
        assert_eq!(
            events,
            vec![DappEvent::Closed(expected)],
            "{schedule:?} {both}"
        );
        let mut log = Vec::new();
        for event in events {
            run.shell
                .entry(&mut run.wallet, |wallet| wallet.on_dapp_event(event));
            log.extend(run.shell.take_log());
        }
        assert_eq!(
            closes(&log),
            vec![&format!("close#{shown_id}")],
            "{schedule:?} {both}: only the shown window closes, once: {log:?}"
        );
        if both {
            assert!(opens(&log).is_empty(), "{schedule:?}: {log:?}");
            assert_eq!(run.shown(), None, "{schedule:?}");
            assert!(run.queued().is_empty(), "{schedule:?}");
        } else {
            let next = run.shown().unwrap();
            assert_eq!(
                next.0, keys[&4],
                "{schedule:?}: the next window is document 2's"
            );
            assert_eq!(
                opens(&log),
                vec![&format!("open#{}", next.1)],
                "{schedule:?}: one open, for document 2's request only: {log:?}"
            );
            assert_eq!(run.queued(), vec![keys[&4]], "{schedule:?}");
        }
        router.pump();
        assert!(
            router.take_out().is_empty(),
            "{schedule:?} {both}: cancelled, nothing answered"
        );
    }
}

/// (e) A navigation ends one document's two requests; the other document's request is next.
#[test]
fn a_documents_end_in_the_router_opens_no_window_of_that_document() {
    document_end_through_the_router(false);
}

/// (e) A lost link ends both tabs' documents in one batch: no window opens at all.
#[test]
fn a_lost_link_in_the_router_ends_every_tab_in_one_batch() {
    document_end_through_the_router(true);
}

/// (d) Keys the queue does not hold (requests already ended in the wallet): nothing changes —
/// no window closes or opens, the queue is the same, nothing is answered.
#[test]
fn closed_with_keys_the_queue_does_not_hold() {
    for schedule in SCHEDULES {
        let mut run = Run::new(schedule);
        run.ask(Side::B, 4);
        run.ask(Side::B, 6);
        let shown = run.shown().unwrap();
        let before = run.queued();
        let log = run.closed(vec![run.key(Side::A, 5), run.key(Side::A, 1)]);
        assert!(opens(&log).is_empty(), "{schedule:?}: {log:?}");
        assert!(closes(&log).is_empty(), "{schedule:?}: {log:?}");
        assert_eq!(run.shown(), Some(shown), "{schedule:?}");
        assert_eq!(run.queued(), before, "{schedule:?}");
        assert_eq!(run.responses(), 0, "{schedule:?}");
    }
}

#[test]
fn locked_sites_share_one_fingerprint_attempt_and_fall_back_to_password() {
    for schedule in [Schedule::Immediate, Schedule::Deferred] {
        for end in [
            None,
            Some(BioUnlockEnd::Back),
            Some(BioUnlockEnd::Unavailable),
            Some(BioUnlockEnd::Blocked),
        ] {
            let mut run = Run::with_biometrics(schedule, true);
            run.wallet.mode = AppMode::Locked;
            run.ask(Side::A, 1);
            run.ask(Side::B, 2);
            let pop = |wallet: &Wallet| {
                assert!(!wallet.key_queue.is_empty());
                wallet.key_queue.pop().map(|(_, job)| job)
            };
            assert!(matches!(pop(&run.wallet), Some(KeyJob::Bio(BioJob::Peek))));
            assert!(run.wallet.key_queue.is_empty());
            run.bio(BioOutcome::Peeked {
                offer: if end.is_some() {
                    BioPeek::Ready
                } else {
                    BioPeek::Off
                },
                file: end.is_some(),
            });
            if let Some(reason) = end {
                assert!(!run.wallet.secret_open());
                assert!(matches!(
                    pop(&run.wallet),
                    Some(KeyJob::Bio(BioJob::Unlock { .. }))
                ));
                run.bio(BioOutcome::UnlockEnded(reason));
            }
            assert!(run.wallet.secret_open(), "{schedule:?}");
            assert!(run.wallet.key_queue.is_empty());
            assert_eq!(run.wallet.mode, AppMode::Locked);
        }
    }
}

#[test]
fn fingerprint_back_needs_a_live_site_after_cancel_deadline_or_disconnect() {
    for schedule in SCHEDULES {
        for end in ["cancel", "deadline", "disconnect"] {
            let mut run = Run::with_biometrics(schedule, true);
            run.wallet.mode = AppMode::Locked;
            run.ask(Side::A, 1);
            run.ask(Side::B, 2);
            run.bio(BioOutcome::Peeked {
                offer: BioPeek::Ready,
                file: true,
            });
            let a = run.key(Side::A, 1);
            let b = run.key(Side::B, 2);
            run.closed(vec![a]);
            assert_eq!(run.queued(), [b]);
            assert!(run.wallet.browser.as_ref().is_some_and(|ui| ui.dapp_unlock));
            run.shell.entry(&mut run.wallet, |wallet| match end {
                "cancel" => wallet.on_dapp_event(DappEvent::Cancel(b)),
                "deadline" => wallet.tick_approval(T0 + 600_001),
                _ => wallet.on_dapp_event(DappEvent::Closed(vec![b])),
            });
            assert!(run.queued().is_empty(), "{end}");
            run.bio(BioOutcome::UnlockEnded(BioUnlockEnd::Back));
            assert!(!run.wallet.secret_open(), "{schedule:?} {end}");
            assert!(!run.wallet.browser.as_ref().is_some_and(|ui| ui.dapp_unlock));
        }
    }
}
