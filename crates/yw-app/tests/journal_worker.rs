//! The key worker's journal path on real files (spec/03 §5.3–§5.4, spec/02 §5.4): a throwaway
//! vault in a temp folder (BIP-39 test vector `abandon … about`, never a real seed) signs an
//! approved Sepolia transfer prepared through the fake transport; the `Signed` record is on disk
//! before the summary is returned, survives a reload, follows Broadcast → Included → Finalized
//! and moves to meta `activity` after the 7-day retention.

// The shared helpers live with the engine tests (2026-11-17, spec/15 §11.4 S2 T1).
#[path = "../../yw-engine/tests/common/mod.rs"]
mod common;

use std::path::PathBuf;

use common::evm::{S2_UNIX_MS, TestResult, USER, address, fake, job, ready, send_intent, world};
use common::{Answer, FakeClock};
use yw_app::store::{FileStorage, LockedSlotBox};
use yw_core::approval::ApprovalStore;
use yw_core::codec::keccak256;
use yw_core::evm::chain::{SEPOLIA_GENESIS, sepolia};
use yw_core::evm::risk::E06;
use yw_core::evm::sign::SignError;
use yw_core::journal::evm::{Role, Transition, TxState};
use yw_core::password::VaultPassword;
use yw_core::vault::{FileKind, Vault};
use yw_engine::events::{EvmSigned, KeyOutcome, SignFailure, SignInfo, SignTicket};
use yw_engine::flow::evm::ChainCache;
use yw_engine::flow::evm::prepare::{PrepareOutcome, prepare};
use yw_engine::meta;
use yw_engine::workers::journal::JournalState;

const ABANDON: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const DAY_MS: u64 = 86_400_000;

/// Distinct temp folder per call (pid + counter: two tests in the same millisecond never share one).
static NEXT_DIR: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

fn temp_dir(tag: &str) -> TestResult<PathBuf> {
    let dir = std::env::temp_dir().join(format!(
        "yw-app-journal-{tag}-{}-{}",
        std::process::id(),
        NEXT_DIR.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    // A folder left by an earlier run whose pid was the same starts empty again.
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn vault(dir: &std::path::Path) -> TestResult<Vault> {
    let mut vault = Vault::load(Box::new(
        FileStorage::open(dir).map_err(|error| format!("{error:?}"))?,
    ))?;
    let password = VaultPassword::new(b"m4-journal-test!").map_err(|error| format!("{error:?}"))?;
    let slot = Box::new(LockedSlotBox::new().map_err(|error| format!("{error:?}"))?);
    vault.import_mnemonic(&password, ABANDON, None, slot, 1_800_000_000)?;
    Ok(vault)
}

#[test]
#[expect(clippy::too_many_lines, reason = "one end-to-end journal scenario")]
fn signed_record_is_committed_then_tracked_and_moved_to_activity() -> TestResult {
    let dir = temp_dir("signed")?;
    let mut vault = vault(&dir)?;
    // Prepare and approve (fake RPC), as the UI would.
    let rpc = fake(world(11_155_111, SEPOLIA_GENESIS, Vec::new()));
    let clock = FakeClock::at(S2_UNIX_MS);
    let job = job(sepolia(), address(USER)?, send_intent()?);
    let prepared = ready(
        prepare(
            &rpc.shared(),
            &mut ChainCache::default(),
            &job,
            &clock,
            &|_| {},
        )
        .outcome,
    )?;
    let mut store = ApprovalStore::new();
    let request = store.issue(prepared.draft.clone(), 1, S2_UNIX_MS)?;
    let approved = store.consume(request.id, request.digest, 2)?;
    let info = SignInfo {
        origin: "yw-app".to_owned(),
        label: request.display.title.clone(),
        role: Role::Original,
        now_unix_ms: S2_UNIX_MS,
    };
    let mut state = JournalState::default();
    let outcomes = state.sign(&mut vault, SignTicket(1), Box::new(approved), &info, false);
    let Some(KeyOutcome::SignedEvm(EvmSigned {
        ticket: SignTicket(1),
        result: Ok(summary),
    })) = outcomes.first()
    else {
        return Err(format!("not signed: {:?}", outcomes.first().map(|_| "other")).into());
    };
    assert_eq!((summary.chain_id, summary.nonce), (11_155_111, 5));
    assert_eq!(summary.account, address(USER)?);
    assert_eq!(summary.tx_hash, keccak256(&summary.raw));
    let raw = summary.raw.clone();
    let hash = summary.tx_hash;
    // The Signed record is already on disk: a fresh state reading the file sees it.
    let mut reloaded = JournalState::default();
    let view = reloaded.load(&vault)?;
    assert_eq!(view.records.len(), 1);
    let record = &view.records[0];
    assert_eq!(record.state, TxState::Signed);
    assert_eq!(record.tx_hash, hash);
    assert_eq!(record.raw, raw);
    assert_eq!(record.approval_digest, request.digest);
    assert_eq!(view.corrupt, 0);
    assert!(view.room);
    // Broadcast → Included, each committed.
    let at = S2_UNIX_MS + 1_000;
    for transition in [
        Transition::Broadcast {
            tx_hash: hash,
            at_unix_ms: at,
        },
        Transition::Included {
            tx_hash: hash,
            block_number: 100,
            block_hash: [0x5b; 32],
            success: true,
            at_unix_ms: at + 12_000,
        },
    ] {
        let outcomes = reloaded.apply(&mut vault, &[transition], at + 12_000, false);
        assert!(matches!(outcomes.first(), Some(KeyOutcome::Journal(Ok(_)))));
    }
    let view = JournalState::default().load(&vault)?;
    assert_eq!(view.records[0].state, TxState::Included);
    // An unknown hash changes nothing (no write).
    let outcomes = reloaded.apply(
        &mut vault,
        &[Transition::Broadcast {
            tx_hash: [0xaa; 32],
            at_unix_ms: at,
        }],
        at,
        false,
    );
    assert_eq!(outcomes.len(), 1);
    // Finalized, committed six days later: kept (retention counts from the terminal time).
    let finalized_at = at + 900_000;
    let outcomes = reloaded.apply(
        &mut vault,
        &[Transition::Finalized {
            tx_hash: hash,
            at_unix_ms: finalized_at,
        }],
        finalized_at + 6 * DAY_MS,
        false,
    );
    assert_eq!(outcomes.len(), 1);
    assert_eq!(
        JournalState::default().load(&vault)?.records[0].state,
        TxState::Finalized
    );
    // Signing the next transaction seven days after the terminal time first moves the group to
    // meta activity (meta first, then the journal, spec/03 §5.4-4).
    let next_at = finalized_at + 7 * DAY_MS;
    let rpc = fake(world(
        11_155_111,
        SEPOLIA_GENESIS,
        vec![(
            "eth_getTransactionCount",
            Answer::Result("\"0x6\"".to_owned()),
        )],
    ));
    let mut job = job;
    job.id = yw_core::approval::ApprovalId([8; 16]);
    let prepared = ready(
        prepare(
            &rpc.shared(),
            &mut ChainCache::default(),
            &job,
            &clock,
            &|_| {},
        )
        .outcome,
    )?;
    let request = store.issue(prepared.draft.clone(), 10, S2_UNIX_MS)?;
    let approved = store.consume(request.id, request.digest, 11)?;
    let mut later = JournalState::default();
    let outcomes = later.sign(
        &mut vault,
        SignTicket(2),
        Box::new(approved),
        &SignInfo {
            now_unix_ms: next_at,
            ..info
        },
        false,
    );
    assert!(
        matches!(outcomes.first(), Some(KeyOutcome::SignedEvm(EvmSigned { ticket: SignTicket(2), result: Ok(summary) })) if summary.nonce == 6)
    );
    let moved = outcomes.iter().find_map(|outcome| match outcome {
        KeyOutcome::ActivityMoved(rows) => Some(rows.len()),
        _ => None,
    });
    assert_eq!(moved, Some(1));
    let Some((_, sidecar)) = vault.open_sidecar(FileKind::Meta)? else {
        return Err("meta".into());
    };
    let document = meta::parse(sidecar.expose())
        .map_err(|_| "meta parse")?
        .meta;
    let activity = document.activity_of("eip155:11155111");
    assert_eq!(activity.len(), 1);
    assert_eq!(activity[0].status, "succeeded");
    assert_eq!(
        activity[0].tx_id,
        format!("0x{}", yw_core::hex::encode(&hash))
    );
    let view = JournalState::default().load(&vault)?;
    assert_eq!(view.records.len(), 1);
    assert_eq!(view.records[0].nonce, 6);
    assert_eq!(later.overlay().len(), 1);
    drop(vault);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

/// 2026-12-10 android-a6 phase review (spec/03 §1, §3.6): a chain re-pinned after a restart
/// counts this account's nonces from 0 again, so the old chain's finalized nonce refused every
/// new send with E06 (`NodeBehind`) until the 7-day retention moved it. `다시 고정`'s journal job
/// (`JournalState::repinned`) moves the chain's finished groups to activity at once and the next
/// send prepares; an alt-passphrase session, whose meta is never stored, keeps them.
#[test]
#[expect(clippy::too_many_lines, reason = "one re-pin scenario")]
fn a_repinned_chain_no_longer_blocks_a_send_behind_the_old_chains_nonce() -> TestResult {
    let dir = temp_dir("repin")?;
    let mut vault = vault(&dir)?;
    let rpc = fake(world(11_155_111, SEPOLIA_GENESIS, Vec::new()));
    let clock = FakeClock::at(S2_UNIX_MS);
    let mut job = job(sepolia(), address(USER)?, send_intent()?);
    let prepared = ready(
        prepare(
            &rpc.shared(),
            &mut ChainCache::default(),
            &job,
            &clock,
            &|_| {},
        )
        .outcome,
    )?;
    let mut store = ApprovalStore::new();
    let request = store.issue(prepared.draft.clone(), 1, S2_UNIX_MS)?;
    let approved = store.consume(request.id, request.digest, 2)?;
    let info = SignInfo {
        origin: "yw-app".to_owned(),
        label: request.display.title.clone(),
        role: Role::Original,
        now_unix_ms: S2_UNIX_MS,
    };
    let mut state = JournalState::default();
    let outcomes = state.sign(&mut vault, SignTicket(1), Box::new(approved), &info, false);
    let Some(KeyOutcome::SignedEvm(EvmSigned {
        result: Ok(summary),
        ..
    })) = outcomes.first()
    else {
        return Err("not signed".into());
    };
    let hash = summary.tx_hash;
    let at = S2_UNIX_MS + 1_000;
    let outcomes = state.apply(
        &mut vault,
        &[
            Transition::Broadcast {
                tx_hash: hash,
                at_unix_ms: at,
            },
            Transition::Included {
                tx_hash: hash,
                block_number: 100,
                block_hash: [0x5b; 32],
                success: true,
                at_unix_ms: at,
            },
            Transition::Finalized {
                tx_hash: hash,
                at_unix_ms: at,
            },
        ],
        at,
        false,
    );
    let Some(KeyOutcome::Journal(Ok(view))) = outcomes.first() else {
        return Err("not applied".into());
    };
    assert_eq!(view.records[0].state, TxState::Finalized);
    // The restarted chain answers nonce 5 again: refused before anything is signed.
    job.id = yw_core::approval::ApprovalId([9; 16]);
    job.records.clone_from(&view.records);
    let refused = prepare(
        &rpc.shared(),
        &mut ChainCache::default(),
        &job,
        &clock,
        &|_| {},
    )
    .outcome;
    assert!(
        matches!(&refused, PrepareOutcome::Failed(failure) if failure.rule() == E06),
        "E06 before the re-pin"
    );
    // An alt-passphrase session keeps the group (its meta is never stored).
    let outcomes = state.repinned(&mut vault, 11_155_111, true);
    assert!(
        matches!(outcomes.as_slice(), [KeyOutcome::Journal(Ok(view))] if view.records.len() == 1)
    );
    // Another chain's re-pin leaves it.
    let outcomes = state.repinned(&mut vault, 1, false);
    assert!(
        matches!(outcomes.as_slice(), [KeyOutcome::Journal(Ok(view))] if view.records.len() == 1)
    );
    // `다시 고정` of this chain: the group moves to activity, on disk too.
    let outcomes = state.repinned(&mut vault, 11_155_111, false);
    let [
        KeyOutcome::Journal(Ok(view)),
        KeyOutcome::ActivityMoved(moved),
    ] = outcomes.as_slice()
    else {
        return Err("not moved".into());
    };
    assert!(view.records.is_empty());
    assert_eq!(moved.len(), 1);
    assert!(JournalState::default().load(&vault)?.records.is_empty());
    let Some((_, sidecar)) = vault.open_sidecar(FileKind::Meta)? else {
        return Err("meta".into());
    };
    let document = meta::parse(sidecar.expose())
        .map_err(|_| "meta parse")?
        .meta;
    let activity = document.activity_of("eip155:11155111");
    assert_eq!(activity.len(), 1);
    assert_eq!(activity[0].status, "succeeded");
    // The next send prepares with nonce 5.
    job.records.clone_from(&view.records);
    let prepared = ready(
        prepare(
            &rpc.shared(),
            &mut ChainCache::default(),
            &job,
            &clock,
            &|_| {},
        )
        .outcome,
    )?;
    assert_eq!(prepared.context.tx.nonce, 5);
    drop(vault);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

/// X-17: an approval whose account is not the signer's address fails the post-sign check
/// (`PostSignVerification`, E-TX-003) and nothing reaches the journal (so nothing is sent).
#[test]
fn post_sign_verification_failure_stores_nothing() -> TestResult {
    let dir = temp_dir("x17")?;
    let mut vault = vault(&dir)?;
    let other = address("0xF278cF59F82eDcf871d630F28EcC8056f25C1cdb")?;
    let rpc = fake(world(11_155_111, SEPOLIA_GENESIS, Vec::new()));
    let clock = FakeClock::at(S2_UNIX_MS);
    // The account is another address while the key is account 0 of the vault.
    let job = job(sepolia(), other, send_intent()?);
    let prepared = ready(
        prepare(
            &rpc.shared(),
            &mut ChainCache::default(),
            &job,
            &clock,
            &|_| {},
        )
        .outcome,
    )?;
    let mut store = ApprovalStore::new();
    let request = store.issue(prepared.draft, 1, S2_UNIX_MS)?;
    let approved = store.consume(request.id, request.digest, 2)?;
    let info = SignInfo {
        origin: "yw-app".to_owned(),
        label: request.display.title.clone(),
        role: Role::Original,
        now_unix_ms: S2_UNIX_MS,
    };
    let outcomes =
        JournalState::default().sign(&mut vault, SignTicket(3), Box::new(approved), &info, false);
    assert!(matches!(
        outcomes.first(),
        Some(KeyOutcome::SignedEvm(EvmSigned {
            ticket: SignTicket(3),
            result: Err(SignFailure::Sign(SignError::PostSignVerification))
        }))
    ));
    assert_eq!(outcomes.len(), 1, "no journal view: nothing was written");
    assert!(JournalState::default().load(&vault)?.records.is_empty());
    drop(vault);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

/// spec/04 §1.2 with signing tickets: `Lock` cancels queued signing jobs and each answers its own
/// ticket (the UI matches waiters by ticket, never by queue order).
#[test]
fn lock_cancelled_signing_jobs_report_their_tickets() -> TestResult {
    use yw_engine::events::{
        KeyJob, KeyQueue, KeyResult, LockSignal, MessageSignFailure, MessageSigned,
    };
    let rpc = fake(world(11_155_111, SEPOLIA_GENESIS, Vec::new()));
    let clock = FakeClock::at(S2_UNIX_MS);
    let job = job(sepolia(), address(USER)?, send_intent()?);
    let prepared = ready(
        prepare(
            &rpc.shared(),
            &mut ChainCache::default(),
            &job,
            &clock,
            &|_| {},
        )
        .outcome,
    )?;
    let mut store = ApprovalStore::new();
    let first = store.issue(prepared.draft.clone(), 1, S2_UNIX_MS)?;
    let first = store.consume(first.id, first.digest, 2)?;
    let mut draft = prepared.draft;
    draft.id = yw_core::approval::ApprovalId([8; 16]);
    let second = store.issue(draft, 3, S2_UNIX_MS)?;
    let second = store.consume(second.id, second.digest, 4)?;
    let info = SignInfo {
        origin: "https://app.example".to_owned(),
        label: "x".to_owned(),
        role: Role::Original,
        now_unix_ms: S2_UNIX_MS,
    };
    let queue = KeyQueue::default();
    queue.push(
        1,
        KeyJob::SignEvm {
            ticket: SignTicket(11),
            approved: Box::new(first),
            info,
        },
    );
    queue.push(
        1,
        KeyJob::SignMessage {
            ticket: SignTicket(12),
            approved: Box::new(second),
            typed: false,
        },
    );
    queue.push(2, KeyJob::Lock);
    queue.push(2, KeyJob::Shutdown);
    let dir = temp_dir("lock-tickets")?;
    let results: std::sync::Mutex<Vec<KeyResult>> = std::sync::Mutex::new(Vec::new());
    yw_engine::workers::key::run(
        yw_engine::workers::key::KeyWorker::new(
            &dir,
            yw_app::store::WinKeyPlatform::deps_with_cards(Box::new(yw_engine::yubikey::NoReaders)),
        ),
        &queue,
        &|result| {
            if let Ok(mut list) = results.lock() {
                list.push(result);
            }
        },
        &LockSignal::default(),
    );
    let results = results.into_inner().map_err(|_| "poisoned")?;
    assert!(matches!(
        results.first().map(|result| &result.outcome),
        Some(KeyOutcome::SignedEvm(EvmSigned {
            ticket: SignTicket(11),
            result: Err(SignFailure::Locked)
        }))
    ));
    assert!(matches!(
        results.get(1).map(|result| &result.outcome),
        Some(KeyOutcome::SignedMessage(MessageSigned {
            ticket: SignTicket(12),
            result: Err(MessageSignFailure::Locked)
        }))
    ));
    assert!(matches!(
        results.get(2).map(|result| &result.outcome),
        Some(KeyOutcome::LockDone)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[path = "../../yw-engine/tests/btc_support/mod.rs"]
mod btc_support;
#[path = "../../yw-engine/tests/common/cancel.rs"]
mod cancel;

#[test]
fn cross_device_cancels_are_signed_and_durable_before_broadcast() -> TestResult {
    use yw_core::journal::evm::FLAG_MANUAL_RESEND;
    let dir = temp_dir("outside")?;
    let mut vault = vault(&dir)?;
    let mut state = JournalState::default();
    let mut job = cancel::evm_job()?;
    let mut last = None;
    for attempt in 1..=3 {
        let prepared = ready(cancel::prepared(&job).outcome)?;
        let tx = &prepared.context.tx;
        if let Some((tip, cap)) = last {
            assert!(tx.max_priority_fee_per_gas > tip && tx.max_fee_per_gas > cap);
        }
        last = Some((tx.max_priority_fee_per_gas, tx.max_fee_per_gas));
        let mut store = ApprovalStore::new();
        let req = store.issue(prepared.draft, 1, S2_UNIX_MS)?;
        let approved = store.consume(req.id, req.digest, 2)?;
        let info = SignInfo {
            origin: "yw-app".to_owned(),
            role: prepared.context.role,
            label: req.display.title,
            now_unix_ms: S2_UNIX_MS + attempt,
        };
        let outcomes = state.sign(
            &mut vault,
            SignTicket(attempt),
            Box::new(approved),
            &info,
            false,
        );
        let Some(KeyOutcome::SignedEvm(EvmSigned {
            result: Ok(summary),
            ..
        })) = outcomes.first()
        else {
            return Err("not signed".into());
        };
        job.records = JournalState::default().load(&vault)?.records;
        let record = job.records.last().ok_or("journal")?;
        assert_eq!(record.role, Role::ExternalCancel);
        assert_eq!(record.tx_hash, keccak256(&summary.raw));
        assert_eq!(record.approval_digest, req.digest);
        assert_eq!(record.state, TxState::Signed);
        assert!(matches!(
            cancel::prepared(&job).outcome,
            PrepareOutcome::Failed(_)
        ));
        let at = S2_UNIX_MS + attempt;
        let updates = state.apply(
            &mut vault,
            &[Transition::ManualResend {
                tx_hash: record.tx_hash,
                at_unix_ms: at,
            }],
            at,
            false,
        );
        assert!(matches!(updates.first(), Some(KeyOutcome::Journal(Ok(_)))));
        job.records = JournalState::default().load(&vault)?.records;
        assert!(job.records.iter().all(|r| r.has_flag(FLAG_MANUAL_RESEND)));
    }
    assert!(matches!(
        cancel::prepared(&job).outcome,
        PrepareOutcome::Failed(_)
    ));
    let tx_hash = job.records.last().ok_or("last candidate")?.tx_hash;
    let at_unix_ms = S2_UNIX_MS + 1_000;
    let updates = state.apply(
        &mut vault,
        &[
            Transition::Included {
                tx_hash,
                block_number: 100,
                block_hash: [0x5b; 32],
                success: true,
                at_unix_ms,
            },
            Transition::Finalized {
                tx_hash,
                at_unix_ms,
            },
        ],
        at_unix_ms,
        false,
    );
    assert!(matches!(updates.first(), Some(KeyOutcome::Journal(Ok(_)))));
    let records = JournalState::default().load(&vault)?.records;
    assert_eq!(records.len(), 3);
    for record in &records {
        assert_eq!(
            record.state,
            if record.tx_hash == tx_hash {
                TxState::Finalized
            } else {
                TxState::Replaced
            }
        );
    }
    check_btc_cancel_journal(&mut vault, &mut state)?;
    std::fs::remove_dir_all(dir)?;
    Ok(())
}

fn check_btc_cancel_journal(
    vault: &mut yw_core::vault::Vault,
    state: &mut JournalState,
) -> TestResult {
    use yw_core::approval::ApprovalId;
    use yw_core::btc::build_btc_request;
    use yw_core::lang::Lang;
    let (rig, id) = cancel::rig(false, true)?;
    let prepared = cancel::btc_prepare(&rig, id)?.map_err(|e| format!("{e:?}"))?;
    let plan = &prepared.plan;
    assert!(plan.external().ok_or("external")?.signals_rbf);
    let draft = build_btc_request(
        Lang::En,
        ApprovalId([3; 16]),
        plan,
        plan.account(),
        &prepared.facts,
    )?;
    let mut store = ApprovalStore::new();
    let req = store.issue(draft, 1, S2_UNIX_MS)?;
    let approved = store.consume(req.id, req.digest, 2)?;
    state.set_btc_meta(Some(cancel::meta()), yw_core::btc::BtcAccounts::default());
    let outcomes = state.sign_btc(
        vault,
        Box::new(approved),
        plan,
        prepared.chain.tip_height,
        S2_UNIX_MS,
        false,
    );
    let Some(KeyOutcome::SignedBtc(Ok(signed))) = outcomes.first() else {
        return Err("BTC sign".into());
    };
    let view = JournalState::default().load(vault)?;
    let record = view.btc_records.first().ok_or("BTC journal")?;
    assert_eq!(record.replaces, Some(id));
    assert_eq!(record.approval_digest, req.digest);
    assert_eq!(record.txid, signed.tx.txid);
    Ok(())
}

#[test]
fn broadcast_external_retry_raises_both_fees_and_rechecks_caps_and_nonce() -> TestResult {
    use yw_core::approval::{ApprovalId, RiskLevel};
    use yw_core::evm::amount::U256;
    let dir = temp_dir("broadcast-retry")?;
    let mut vault = vault(&dir)?;
    let mut state = JournalState::default();
    let mut job = cancel::evm_job()?;
    let first = ready(cancel::prepared(&job).outcome)?;
    let mut store = ApprovalStore::new();
    let request = store.issue(first.draft, 1, S2_UNIX_MS)?;
    let info = SignInfo {
        origin: "yw-app".to_owned(),
        role: first.context.role,
        label: request.display.title,
        now_unix_ms: S2_UNIX_MS,
    };
    let outcomes = state.sign(
        &mut vault,
        SignTicket(1),
        Box::new(store.consume(request.id, request.digest, 2)?),
        &info,
        false,
    );
    let Some(KeyOutcome::SignedEvm(EvmSigned {
        result: Ok(summary),
        ..
    })) = outcomes.first()
    else {
        return Err("initial cancel".into());
    };
    let at = S2_UNIX_MS + 1;
    state.apply(
        &mut vault,
        &[Transition::Broadcast {
            tx_hash: keccak256(&summary.raw),
            at_unix_ms: at,
        }],
        at,
        false,
    );
    job.records = JournalState::default().load(&vault)?.records;
    assert_eq!(job.records[0].state, TxState::Broadcast);
    job.id = ApprovalId([10; 16]);
    job.lang = yw_core::lang::Lang::En;
    let retry = ready(cancel::prepared(&job).outcome)?;
    let tx = &retry.context.tx;
    assert_eq!(tx.max_fee_per_gas, U256::from_u64(8_400_000_000));
    assert_eq!(tx.max_priority_fee_per_gas, U256::from_u64(400_000_000));
    let next = store.issue(retry.draft, 3, at)?;
    assert_ne!(next.digest, request.digest);
    assert_eq!(next.display.risk, RiskLevel::High);
    assert!(store.consume(next.id, request.digest, 4).is_err());
    let with_counts = |latest, pending| {
        prepare(
            &cancel::node(latest, pending).shared(),
            &mut ChainCache::default(),
            &job,
            &FakeClock::at(at),
            &|_| {},
        )
        .outcome
    };
    for (latest, pending) in [(6, 8), (5, 4)] {
        assert!(matches!(
            with_counts(latest, pending),
            PrepareOutcome::Failed(_)
        ));
    }
    let evicted = ready(with_counts(5, 5))?;
    assert_eq!(evicted.context.external_count, Some(0));
    assert!(
        evicted
            .draft
            .display
            .fields
            .iter()
            .any(|f| f.value.contains("no pending transactions"))
    );
    check_retry_limits(job)?;
    std::fs::remove_dir_all(dir)?;
    Ok(())
}

fn check_retry_limits(mut job: yw_engine::flow::evm::prepare::PrepareJob) -> TestResult {
    use yw_core::approval::RiskLevel;
    use yw_core::evm::{amount::U256, fee::L1DataFee};
    use yw_core::journal::evm::MAX_CANDIDATES;
    let mut capped = job.clone();
    capped.chain.caps.max_total_fee = U256::from_u64(8_400_000_000 * 25_200);
    assert_eq!(
        ready(cancel::prepared(&capped).outcome)?.draft.display.risk,
        RiskLevel::High
    );
    capped.chain.info.l1_data_fee = L1DataFee::OpStack;
    assert_eq!(
        ready(cancel::prepared(&capped).outcome)?.draft.display.risk,
        RiskLevel::Blocked
    );
    capped.chain.info.l1_data_fee = L1DataFee::None;
    capped.chain.caps.max_total_fee = U256::from_u64(1);
    assert_eq!(
        ready(cancel::prepared(&capped).outcome)?.draft.display.risk,
        RiskLevel::Blocked
    );
    let mut discarded = job.records[0].clone();
    discarded.state = TxState::Dropped;
    discarded.flags = yw_core::journal::evm::FLAG_USER_DISCARDED;
    job.records.resize(MAX_CANDIDATES - 1, discarded.clone());
    assert!(matches!(
        cancel::prepared(&job).outcome,
        PrepareOutcome::Ready(_)
    ));
    job.records.push(discarded);
    assert!(matches!(
        cancel::prepared(&job).outcome,
        PrepareOutcome::Failed(_)
    ));
    Ok(())
}

#[test]
fn signing_rechecks_user_freeze_but_accepts_an_auto_frozen_cancel_input() -> TestResult {
    use yw_core::approval::ApprovalId;
    use yw_core::btc::{BtcAccounts, PlanError, Txid, build_btc_request};
    use yw_engine::workers::journal::btc::BtcSignFailure;
    let (original, parent) = cancel::small_pair()?;
    let outpoint = original.inputs[0].prevout;
    let witness = Txid::from_bytes(yw_core::btc::tx::wtxid(&original));
    let entry = btc_support::Reply::Result(format!(r#"{{"wtxid":"{witness}"}}"#));
    let (rig, id) = cancel::original_rig(original, parent, entry, false);
    let prepared = cancel::btc_prepare(&rig, id)?.map_err(|e| format!("{e:?}"))?;
    let dir = temp_dir("cancel-freeze")?;
    let mut vault = vault(&dir)?;
    let mut state = JournalState::default();
    let plan = &prepared.plan;
    for (user_frozen, byte) in [(true, 1), (false, 2)] {
        let draft = build_btc_request(
            yw_core::lang::Lang::En,
            ApprovalId([byte; 16]),
            plan,
            plan.account(),
            &prepared.facts,
        )?;
        let mut store = ApprovalStore::new();
        let req = store.issue(draft, 1, S2_UNIX_MS)?;
        let approved = store.consume(req.id, req.digest, 2)?;
        let mut meta = cancel::auto_frozen(outpoint)?;
        if user_frozen {
            meta.freeze(outpoint)?;
        }
        state.set_btc_meta(Some(meta), BtcAccounts::default());
        let answer = state.sign_btc(
            &mut vault,
            Box::new(approved),
            plan,
            prepared.chain.tip_height,
            S2_UNIX_MS,
            false,
        );
        if user_frozen {
            assert!(matches!(
                answer.first(),
                Some(KeyOutcome::SignedBtc(Err(BtcSignFailure::Plan(
                    PlanError::NotBumpable
                ))))
            ));
            assert!(JournalState::default().load(&vault)?.btc_records.is_empty());
        } else {
            assert!(matches!(answer.first(), Some(KeyOutcome::SignedBtc(Ok(_)))));
        }
    }
    std::fs::remove_dir_all(dir)?;
    Ok(())
}
