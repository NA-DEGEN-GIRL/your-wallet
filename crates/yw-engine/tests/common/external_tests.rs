//! Cross-device cancellation, with both reply schedules and no real transport.
use super::{SEPOLIA, TestResult, cancel, common, view, wallet};
use common::evm::{S2_UNIX_MS, ready};
use yw_core::approval::{
    ApprovalDraft, ApprovalId, ApprovalOrigin, ApprovalStore, RiskLevel, SigningPayload,
};
use yw_core::btc::{
    FeeRate, Sats, build_btc_request,
    select::{OutsideError, bump_fee_ok},
};
use yw_core::evm::{amount::U256, chain::sepolia};
use yw_core::journal::evm::{Role, Transition, TxState, apply};
use yw_core::lang::Lang;
use yw_engine::btc::{
    Trigger,
    flow::RefreshJob,
    work::{BtcRpcEvent, BtcRpcJob, BtcWorker, PrepareError},
};
use yw_engine::flow::evm::ChainCache;
use yw_engine::flow::evm::prepare::{PrepareOutcome, prepare};
use yw_engine::flow::evm::track::{BroadcastOutcome, TrackInput, broadcast, track_group};
use yw_engine::testkit::{FlowTestExt, RecordingShell, Schedule, WalletTestExt as _};
use yw_engine::wallet::{
    app_btc::BtcApprovalItem,
    app_evm::{AppApproval, QueuedItem},
};
use yw_engine::workers::rpc::RpcJob;

fn btc() -> TestResult<Box<yw_engine::btc::work::Prepared>> {
    let (rig, id) = cancel::rig(false, false)?;
    cancel::btc_prepare(&rig, id)?.map_err(|e| format!("{e:?}").into())
}

#[test]
fn outside_nonce_is_an_app_only_exception_to_e06() -> TestResult {
    let mut job = cancel::evm_job()?;
    let external = job.replace.take();
    let PrepareOutcome::Failed(failure) = cancel::prepared(&job).outcome else {
        return Err("E06".into());
    };
    assert_eq!(failure.external_nonce, Some(5));
    job.replace = external;
    let node = cancel::node(5, 8);
    let clock = common::FakeClock::at(S2_UNIX_MS);
    let send = |j: &_| {
        prepare(
            &node.shared(),
            &mut ChainCache::default(),
            j,
            &clock,
            &|_| {},
        )
        .outcome
    };
    let prepared = ready(send(&job))?;
    let tx = &prepared.context.tx;
    assert_eq!((tx.to, tx.nonce, tx.gas_limit), (job.account, 5, 25_200));
    assert!(tx.value.is_zero() && tx.data.is_empty() && tx.access_list.is_empty());
    assert_eq!(prepared.context.external_count, Some(3));
    assert_eq!(tx.max_fee_per_gas, U256::from_u64(4_200_000_000));
    assert_eq!(tx.max_priority_fee_per_gas, U256::from_u64(200_000_000));
    assert_eq!(node.count("eth_simulateV1"), 1);
    assert!(node.params_of("eth_simulateV1")[0].contains(r#""nonce":"0x5""#));
    let mut site = job.clone();
    site.origin = ApprovalOrigin::Site(
        yw_core::policy::BrowserOrigin::parse("https://example.org").ok_or("site")?,
    );
    assert!(matches!(send(&site), PrepareOutcome::Failed(_)));
    for (latest, pending) in [(5, 5), (5, 4), (6, 8)] {
        let result = prepare(
            &cancel::node(latest, pending).shared(),
            &mut ChainCache::default(),
            &job,
            &clock,
            &|_| {},
        );
        assert!(matches!(result.outcome, PrepareOutcome::Failed(_)));
    }
    job.chain.caps.max_total_fee = U256::from_u64(1);
    assert_eq!(ready(send(&job))?.draft.display.risk, RiskLevel::Blocked);
    Ok(())
}

#[test]
fn underpriced_stops_resend_and_raises_both_fee_fields() -> TestResult {
    let job = cancel::evm_job()?;
    let result = broadcast(
        &cancel::node(5, 8).shared(),
        &common::url(),
        &sepolia(),
        &[1],
        &[2; 32],
        &common::FakeClock::at(S2_UNIX_MS),
        &job.limits,
    );
    assert_eq!(result, BroadcastOutcome::Underpriced);
    assert!(result.stops_resend());
    assert!(matches!(
        result.transition([2; 32], 1),
        Some(Transition::ManualResend { .. })
    ));
    let tx = ready(cancel::prepared(&job).outcome)?.context.tx;
    let fees = yw_core::evm::fee::fees_of(&tx, U256::ZERO);
    let higher = yw_core::evm::fee::external_fees(fees, std::slice::from_ref(&tx))?;
    assert!(
        higher.max_fee_per_gas > tx.max_fee_per_gas
            && higher.max_priority_fee_per_gas > tx.max_priority_fee_per_gas
    );
    Ok(())
}

#[test]
fn original_wins_and_other_device_reconciles() -> TestResult {
    for role in [Role::Original, Role::ExternalCancel] {
        let mut record = super::signed_record()?;
        record.role = role;
        let mut input = TrackInput {
            group: vec![record],
            drop_seen_unix_ms: None,
            now_unix_ms: S2_UNIX_MS,
            allow_rebroadcast: true,
        };
        let node = cancel::node(820, 820);
        let track =
            |input: &TrackInput| track_group(&node.shared(), &common::url(), &sepolia(), input);
        let first = track(&input);
        assert!(first.transitions.is_empty());
        input.drop_seen_unix_ms = first.drop_seen_unix_ms;
        input.now_unix_ms += 30_000;
        for t in track(&input).transitions {
            apply(&mut input.group, &t);
        }
        assert_eq!(input.group[0].state, TxState::Dropped);
        let (wallet, _) = wallet()?;
        let mut wallet = wallet;
        wallet.settings.evm_chain_id = SEPOLIA;
        wallet.settings.language = Lang::En;
        wallet.evm.journal = Some(view(input.group));
        assert!(
            wallet.activity_rows()[0]
                .status
                .contains(if role == Role::Original {
                    "Replaced elsewhere"
                } else {
                    "original"
                })
        );
        assert_eq!(node.count("eth_sendRawTransaction"), 0);
    }
    Ok(())
}

#[test]
fn bitcoin_refresh_verify_all_inputs_and_refuse_foreign_input() -> TestResult {
    let (rig, id) = cancel::rig(false, false)?;
    let mut found = None;
    let work = RefreshJob {
        account: super::btc_support::account(),
        receive_count: 1,
        change_count: 0,
        known: vec![],
        inflight_change: vec![],
        chain: super::btc_support::chain_input(),
        trigger: Trigger::User,
    };
    BtcWorker::new().handle(
        &*rig.fake,
        &*rig.clock,
        BtcRpcJob::Refresh {
            job: 1,
            target: cancel::target(&rig),
            work,
        },
        &mut |event| {
            if let BtcRpcEvent::Refreshed { result, .. } = event {
                found = Some(result);
            }
        },
    );
    let refresh = found.ok_or("no refresh")?.map_err(|e| format!("{e:?}"))?;
    assert_eq!(refresh.pending_spends, [id]);
    assert!(refresh.candidates.is_empty());
    let prepared = btc()?;
    let plan = &prepared.plan;
    assert_eq!(plan.replaces(), Some(id));
    assert_eq!(plan.inputs().len(), 2);
    assert_eq!(plan.tx().outputs.len(), 1);
    assert_eq!(plan.input_total().ok_or("total")?.get(), 300_000);
    assert_eq!(plan.amount().get() + plan.fee().get(), 300_000);
    assert!(prepared.facts.own_recipient.is_some());
    assert!(!plan.external().ok_or("proof")?.signals_rbf);
    assert_eq!(plan.bump().ok_or("replacement")?.old_fee.get(), 1_000);
    assert!(bump_fee_ok(
        Sats::new(1_000).ok_or("sats")?,
        plan.external().ok_or("proof")?.vsize,
        plan.fee(),
        u64::from(plan.planned_vsize()),
        Some(FeeRate::from_sat_per_kvb(refresh.mempool.incremental))
    ));
    let (rig, id) = cancel::rig(true, true)?;
    assert!(matches!(
        cancel::btc_prepare(&rig, id)?,
        Err(PrepareError::Outside(OutsideError::Foreign))
    ));
    Ok(())
}

#[test]
fn indexer_witness_must_match_cores_mempool_entry() -> TestResult {
    use super::btc_support::Reply;
    use yw_core::btc::tx::{txid, wtxid};
    let (mut original, parent) = cancel::btc_pair(false, true)?;
    let id = txid(&original);
    let witness = yw_core::btc::Txid::from_bytes(wtxid(&original));
    let good = Reply::Result(format!(r#"{{"wtxid":"{witness}"}}"#));
    for bad in [
        Reply::Result("{}".into()),
        Reply::RpcError(-5),
        Reply::Result(format!(r#"{{"wtxid":"{id}"}}"#)),
    ] {
        let (rig, _) = cancel::original_rig(original.clone(), parent.clone(), bad, false);
        assert!(cancel::btc_prepare(&rig, id)?.is_err());
    }
    let (rig, _) = cancel::original_rig(original.clone(), parent.clone(), good.clone(), true);
    let plan = cancel::btc_prepare(&rig, id)?
        .map_err(|e| format!("{e:?}"))?
        .plan;
    assert_eq!(
        plan.external().ok_or("proof")?.vsize,
        yw_core::btc::tx::vsize(&original)
    );
    for input in &mut original.inputs {
        input.witness.clear();
    }
    assert_eq!(txid(&original), id);
    let (rig, _) = cancel::original_rig(original, parent, good, true);
    assert!(matches!(
        cancel::btc_prepare(&rig, id)?,
        Err(PrepareError::Outside(OutsideError::Invalid))
    ));
    assert!(rig.fake.get_paths().contains(&format!("/tx/{id}/hex")));
    Ok(())
}

#[test]
fn descendant_count_and_eviction_risk_are_in_the_approval_field() -> TestResult {
    use super::btc_support::Reply;
    for (count, expected) in [
        ("", "count unknown"),
        (r#","descendantcount":1"#, "currently 0"),
        (r#","descendantcount":3"#, "currently 2"),
    ] {
        let (original, parent) = cancel::btc_pair(false, true)?;
        let witness = yw_core::btc::Txid::from_bytes(yw_core::btc::tx::wtxid(&original));
        let entry = Reply::Result(format!(r#"{{"wtxid":"{witness}"{count}}}"#));
        let (rig, id) = cancel::original_rig(original, parent, entry, false);
        let p = cancel::btc_prepare(&rig, id)?.map_err(|e| format!("{e:?}"))?;
        let draft = build_btc_request(
            Lang::En,
            ApprovalId([9; 16]),
            &p.plan,
            p.plan.account(),
            &p.facts,
        )?;
        let field = draft
            .display
            .fields
            .iter()
            .find(|f| f.key == yw_core::approval::FieldKey::BTC_REPLACES)
            .ok_or("field")?;
        assert!(field.value.contains(expected));
        assert!(field.value.contains("evicts unconfirmed descendants"));
        assert!(field.value.contains("node may refuse"));
    }
    Ok(())
}

#[test]
fn only_explicit_freezes_block_external_inputs_even_after_delisting() -> TestResult {
    use yw_core::btc::meta::FreezeReason;
    use yw_core::btc::select::OutsideSpend;
    use yw_core::btc::tx::{serialize, txid, wtxid};
    let (original, parent) = cancel::small_pair()?;
    let prove = |meta: &_| {
        let mut proof = OutsideSpend::parse(
            meta,
            txid(&original),
            &serialize(&original, true),
            wtxid(&original),
            None,
        )?;
        proof.add_parent(meta, &serialize(&parent, true))
    };
    let outpoint = original.inputs[0].prevout;
    assert_eq!(prove(&cancel::meta()), Ok(()));
    let mut meta = cancel::auto_frozen(outpoint)?;
    assert_eq!(meta.frozen_reason(&outpoint), Some(FreezeReason::Auto));
    assert_eq!(prove(&meta), Ok(()));
    meta.freeze(outpoint)?;
    assert_eq!(prove(&meta), Err(OutsideError::Frozen));
    meta.apply_refresh(&[], &[], &[], &[]);
    assert!(meta.verified().is_empty());
    assert_eq!(prove(&meta), Err(OutsideError::Frozen));
    meta.unfreeze(outpoint);
    assert_eq!(prove(&meta), Ok(()));
    Ok(())
}

#[test]
fn bip125_absolute_and_strict_rate_vectors() -> TestResult {
    use yw_core::btc::fee::{FeeChoice, FeeSource};
    use yw_core::btc::select::OutsideSpend;
    use yw_core::btc::tx::{serialize, txid, vsize, wtxid};
    // A real one-input external plan, fee 1,000 and incremental rate 1 sat/vB.
    // The 200 vB original hits the absolute floor. At 80 vB, 1,375 sats
    // would only tie the original rate for our 110 vB replacement.
    let meta = cancel::meta();
    let rate = FeeRate::from_sat_per_kvb(1000);
    for (size, expected) in [(200, 1110), (80, 1376)] {
        let (mut original, parent) = cancel::btc_pair(false, true)?;
        original.inputs.truncate(1);
        original.inputs[0].witness.clear();
        original.outputs[0].value = Sats::new(99_000).ok_or("amount")?;
        original.outputs[0].script_pubkey = vec![0x51; size - 60];
        assert_eq!(vsize(&original), u64::try_from(size)?);
        let mut proof = OutsideSpend::parse(
            &meta,
            txid(&original),
            &serialize(&original, true),
            wtxid(&original),
            None,
        )
        .map_err(|e| format!("{e:?}"))?;
        proof
            .add_parent(&meta, &serialize(&parent, true))
            .map_err(|e| format!("{e:?}"))?;
        let plan = proof.plan(
            FeeChoice {
                rate,
                source: FeeSource::Manual,
            },
            Some(rate),
            100,
            [1; 32],
        )?;
        assert_eq!(plan.planned_vsize(), 110);
        assert_eq!(plan.fee().get(), expected);
        assert_eq!(plan.amount().get(), 100_000 - expected);
        let ok = |fee| {
            bump_fee_ok(
                Sats::new(1000).unwrap(),
                vsize(&original),
                Sats::new(fee).unwrap(),
                110,
                Some(rate),
            )
        };
        assert!(!ok(expected - 1));
        assert!(ok(expected));
    }
    Ok(())
}

#[test]
fn cancellations_open_high_on_both_schedules() -> TestResult {
    for schedule in [Schedule::Immediate, Schedule::Deferred] {
        let (mut w, rx) = wallet()?;
        let mut shell = RecordingShell::new(schedule);
        w.evm.journal = Some(view(vec![]));
        let job = cancel::evm_job()?;
        w.settings.evm_chain_id = SEPOLIA;
        let mut meta = yw_engine::meta::Meta::default();
        meta.evm_accounts[0].address = job.account.to_lower_hex();
        w.meta = Some(meta);
        let key = yw_core::journal::evm::GroupKey {
            chain_id: SEPOLIA,
            account: job.account,
            nonce: 5,
        };
        let press = |wallet: &mut yw_engine::wallet::Wallet| {
            wallet.replace_group(
                key,
                yw_engine::flow::evm::prepare::ReplaceMode::External { nonce: 5 },
            );
        };
        let next = || {
            rx.try_iter().find_map(|rpc| match rpc {
                RpcJob::Prepare(job) => Some(job),
                _ => None,
            })
        };
        shell.entry(&mut w, press);
        assert!(next().is_none());
        shell.entry(&mut w, |w| {
            w.enqueue_app(AppApproval {
                chain_id: SEPOLIA,
                account: job.account,
                signer: job.signer,
                intent: job.intent,
                replace: None,
            });
        });
        let initial = next().ok_or("no initial send")?;
        shell.entry(&mut w, |w| w.on_prepared(cancel::prepared(&initial)));
        shell.entry(&mut w, |w| {
            w.finish_approval(yw_engine::approval::QueueOutcome::Rejected);
        });
        shell.entry(&mut w, press);
        let job = next().ok_or("no review after E06")?;
        shell.entry(&mut w, |w| w.on_prepared(cancel::prepared(&job)));
        let request = w
            .evm
            .approval
            .as_ref()
            .and_then(FlowTestExt::issued)
            .ok_or("EVM request")?;
        assert_eq!(request.display.risk, RiskLevel::High);
        assert!(matches!(
            request.payload,
            SigningPayload::EvmCancelExternal(_)
        ));
        let (mut w, _) = wallet()?;
        let prepared = btc()?;
        let item = BtcApprovalItem {
            network: prepared.plan.network(),
            account: *prepared.plan.account(),
            plan: prepared.plan,
            facts: prepared.facts,
            tip_height: prepared.chain.tip_height,
            look_alike: None,
        };
        w.evm
            .queue
            .enqueue(
                yw_engine::approval::QueueSource::App,
                QueuedItem::Btc(Box::new(item)),
            )
            .map_err(|_| "enqueue")?;
        shell.entry(&mut w, yw_engine::wallet::Wallet::show_next_approval);
        let request = w
            .evm
            .approval
            .as_ref()
            .and_then(FlowTestExt::issued)
            .ok_or("BTC request")?;
        assert_eq!(request.display.risk, RiskLevel::High);
        assert!(matches!(
            request.payload,
            SigningPayload::BtcCancelExternal(_)
        ));
    }
    Ok(())
}

fn push_bytes(bytes: &mut Vec<u8>, value: &[u8]) -> TestResult {
    bytes.extend_from_slice(&u32::try_from(value.len())?.to_be_bytes());
    bytes.extend_from_slice(value);
    Ok(())
}

// Spec/03 §11.4. Construct both transcripts independently of the approval store.
fn check_digest(req: &yw_core::approval::ApprovalRequest, kind: u8) -> TestResult {
    use yw_core::approval::{AccountRef, ChainRef, SimulationBinding};
    use yw_core::codec::sha256;
    let mut display = Vec::new();
    push_bytes(&mut display, b"your-wallet/v3/display")?;
    display.extend_from_slice(&1_u16.to_be_bytes());
    push_bytes(&mut display, &req.display.bytes()?)?;
    assert_eq!(sha256(&display), req.display.digest()?);

    let mut t = Vec::new();
    push_bytes(&mut t, b"your-wallet/v3/approval")?;
    t.extend_from_slice(&1_u16.to_be_bytes());
    push_bytes(&mut t, &req.id.0)?;
    t.push(kind);
    push_bytes(&mut t, b"yw-app")?;
    match (&req.chain, req.account, &req.payload) {
        (
            ChainRef::Evm { chain_id, genesis },
            AccountRef::Evm(account),
            SigningPayload::EvmCancelExternal(tx),
        ) => {
            t.push(1);
            t.extend_from_slice(&chain_id.to_be_bytes());
            push_bytes(&mut t, genesis)?;
            push_bytes(&mut t, account.as_bytes())?;
            push_bytes(&mut t, &tx.signing_preimage())?;
        }
        (
            ChainRef::Bitcoin { network, genesis },
            AccountRef::Bitcoin(key),
            SigningPayload::BtcCancelExternal(payload),
        ) => {
            t.extend_from_slice(&[3, *network]);
            push_bytes(&mut t, genesis)?;
            push_bytes(&mut t, &key)?;
            push_bytes(&mut t, payload)?;
        }
        _ => return Err("wrong chain or payload".into()),
    }
    push_bytes(&mut t, &sha256(&display))?;
    match req.simulation {
        SimulationBinding::NotApplicable if kind == 0x33 => t.push(0),
        SimulationBinding::Simulated { verdict, block } if kind == 0x15 => {
            t.extend_from_slice(&[1, verdict as u8]);
            t.extend_from_slice(&block.number.to_be_bytes());
            push_bytes(&mut t, &block.parent_hash)?;
            t.extend_from_slice(&block.timestamp.to_be_bytes());
            push_bytes(&mut t, block.base_fee.as_be_bytes())?;
            push_bytes(&mut t, &block.sim_digest)?;
        }
        _ => return Err("missing or incorrect simulation".into()),
    }
    t.extend_from_slice(&req.expires_unix_ms.to_be_bytes());
    assert_eq!(sha256(&t), req.digest);
    Ok(())
}

fn golden(draft: ApprovalDraft, tag: u8) -> TestResult<String> {
    let mut store = ApprovalStore::new();
    assert_eq!(draft.payload.kind_code(draft.kind), tag);
    let mut site = draft.clone();
    site.origin = ApprovalOrigin::Site(
        yw_core::policy::BrowserOrigin::parse("https://example.org").ok_or("site")?,
    );
    assert!(store.issue(site, 0, S2_UNIX_MS).is_err());
    let mut stripped = draft.clone();
    stripped.display.warnings.clear();
    assert!(store.issue(stripped, 0, S2_UNIX_MS).is_err());
    let request = store.issue(draft, 0, S2_UNIX_MS)?;
    check_digest(&request, tag)?;
    let _approved = store.consume(request.id, request.digest, 1)?;
    assert!(store.consume(request.id, request.digest, 2).is_err());
    Ok(format!(
        "{} {}",
        yw_core::hex::encode(&request.display.digest()?),
        yw_core::hex::encode(&request.digest)
    ))
}

#[test]
fn external_approval_goldens() -> TestResult {
    let mut rows = Vec::new();
    for lang in [Lang::Ko, Lang::En] {
        let mut job = cancel::evm_job()?;
        job.lang = lang;
        rows.push(golden(ready(cancel::prepared(&job).outcome)?.draft, 0x15)?);
        let btc = btc()?;
        let draft = build_btc_request(
            lang,
            ApprovalId([9; 16]),
            &btc.plan,
            btc.plan.account(),
            &btc.facts,
        )?;
        rows.push(golden(draft, 0x33)?);
    }
    assert_eq!(
        rows.join("\n"),
        "715575cce7f86981897c22099c2ecb9eeb5e3ba5989915170315223654ad8ca2 fef6b1461f566238541fb76636cfcaa54be32a6ee6eb5a0bd6aecd3beb9d45c7\nf57a395c10164874eca4e7c1256542a628e37de380fa3bac13cc2462718268d8 bae9bb1eb4941992733e75ed247fea727598005571bf36fe2e070b3c444ed777\n164d6c80c92648383d58f4a6eee5b8c73eee5ea2d3485040845cd8fc6b8c4436 81d3966e0f4833695fa1d7086a12df3c7d509695ccda92e3f60ee35d79b6bba9\n9fdcd95ca35746f1bae3b4d40a3e517113309263b7bf363a76fcfd5fe336fc12 87a75aff79423c36d16a0011f57683f438aa9cd53de5ac88305ce6455eb07295"
    );
    Ok(())
}

#[test]
fn dropped_activity_preserves_the_approval_title_and_reason() -> TestResult {
    use yw_engine::meta::{ActivityEntry, Meta, parse};
    for (role, expected) in [
        (Role::Original, "Replaced elsewhere"),
        (Role::ExternalCancel, "Cancellation lost"),
    ] {
        let mut r = super::signed_record()?;
        r.role = role;
        r.label = "Approval at signing".to_owned();
        r.state = TxState::Dropped;
        let rows = yw_core::journal::evm::group_activity(Lang::Ko, &[&r]).ok_or("archive")?;
        assert_eq!(rows[0].title, r.label);
        let mut meta = Meta::default();
        meta.upsert_activity("eip155:11155111", &ActivityEntry::from_row(&rows[0]));
        let (mut w, _) = wallet()?;
        w.settings.evm_chain_id = SEPOLIA;
        w.settings.language = Lang::En;
        w.meta = Some(parse(&meta.to_json()).map_err(|_| "activity parse")?.meta);
        let archived = w.activity_rows();
        assert!(archived[0].head.contains(&r.label));
        assert!(archived[0].status.contains(expected));
    }
    Ok(())
}

#[test]
fn rpc_fee_category_is_send_only_and_never_retains_the_message() {
    for (method, expected) in [("eth_sendRawTransaction", true), ("eth_call", false)] {
        let envelope = br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"PrivateMarker: REPLACEMENT FEE TOO LOW"}}"#;
        let rpc = common::FakeRpc::new(|_, _| common::Answer::Envelope(envelope.to_vec()));
        let client = yw_engine::rpc::RpcClient::new(&*rpc);
        let error = client
            .call_detailed(&common::url(), method, yw_json::Value::Array(vec![]), 2048)
            .unwrap_err();
        assert_eq!(error.underpriced, expected);
        assert!(!format!("{error:?}").contains("PrivateMarker"));
    }
    let spec = include_str!("../../../../spec/05-browser.md");
    assert!(spec.lines().any(|line| line.contains("2026-12-16")
        && line.contains("error.message")
        && line.contains("eth_sendRawTransaction")
        && line.contains("underpriced")));
    assert!(!include_str!("../../src/rpc/evm.rs").contains("is never read"));
}

#[test]
fn e06_snapshots_survive_other_prepares_and_expire_on_chain_switch() -> TestResult {
    use yw_engine::flow::evm::prepare::ReplaceMode;
    let (mut w, rx) = wallet()?;
    let mut shell = RecordingShell::new(Schedule::Immediate);
    let job = cancel::evm_job()?;
    let mut meta = yw_engine::meta::Meta::default();
    meta.evm_accounts[0].address = job.account.to_lower_hex();
    w.meta = Some(meta);
    w.settings.evm_chain_id = SEPOLIA;
    w.evm.journal = Some(view(vec![]));
    let key = yw_core::journal::evm::GroupKey {
        chain_id: SEPOLIA,
        account: job.account,
        nonce: 5,
    };
    let press = |w: &mut yw_engine::wallet::Wallet| {
        w.replace_group(key, ReplaceMode::External { nonce: 5 });
    };
    let next = || {
        rx.try_iter().find_map(|rpc| match rpc {
            RpcJob::Prepare(job) => Some(job),
            _ => None,
        })
    };
    let mut attempt = |account, pending, expected| -> TestResult {
        shell.entry(&mut w, |w| {
            w.enqueue_app(AppApproval {
                chain_id: SEPOLIA,
                account,
                signer: job.signer,
                intent: job.intent.clone(),
                replace: None,
            });
        });
        let initial = next().ok_or("initial prepare")?;
        let result = prepare(
            &cancel::node(5, pending).shared(),
            &mut ChainCache::default(),
            &initial,
            &common::FakeClock::at(S2_UNIX_MS),
            &|_| {},
        );
        assert_eq!(
            matches!(result.outcome, PrepareOutcome::Ready(_)),
            pending == 5
        );
        shell.entry(&mut w, |w| w.on_prepared(result));
        shell.entry(&mut w, |w| {
            w.finish_approval(yw_engine::approval::QueueOutcome::Rejected);
        });
        shell.entry(&mut w, press);
        assert_eq!(next().is_some(), expected);
        if expected {
            shell.entry(&mut w, |w| {
                w.finish_approval(yw_engine::approval::QueueOutcome::Rejected);
            });
        }
        Ok(())
    };
    let other = super::signed_record()?.account;
    attempt(job.account, 8, true)?;
    attempt(other, 5, true)?;
    attempt(other, 8, true)?;
    attempt(job.account, 5, false)?;
    attempt(job.account, 8, true)?;
    for id in [1, SEPOLIA] {
        let mut settings = w.settings.clone();
        settings.evm_chain_id = id;
        w.save_settings(settings, "evmChainId");
    }
    shell.entry(&mut w, press);
    assert!(next().is_none());
    Ok(())
}

#[test]
fn broadcast_cancel_button_queues_a_fresh_high_review() -> TestResult {
    use yw_engine::flow::evm::prepare::ReplaceMode;
    let (mut w, rx) = wallet()?;
    let mut shell = RecordingShell::new(Schedule::Deferred);
    let mut record = super::signed_record()?;
    record.role = Role::ExternalCancel;
    record.state = TxState::Broadcast;
    record.last_broadcast_unix_ms = S2_UNIX_MS;
    let key = record.key();
    let mut meta = yw_engine::meta::Meta::default();
    meta.evm_accounts[0].address = key.account.to_lower_hex();
    w.meta = Some(meta);
    w.settings.evm_chain_id = SEPOLIA;
    w.evm.journal = Some(view(vec![record]));
    shell.entry(&mut w, |w| {
        w.replace_group(key, ReplaceMode::External { nonce: key.nonce });
    });
    let job = rx
        .try_iter()
        .find_map(|rpc| match rpc {
            RpcJob::Prepare(job) => Some(job),
            _ => None,
        })
        .ok_or("broadcast cancel must be retryable")?;
    let result = prepare(
        &cancel::node(819, 820).shared(),
        &mut ChainCache::default(),
        &job,
        &common::FakeClock::at(S2_UNIX_MS),
        &|_| {},
    );
    shell.entry(&mut w, |w| w.on_prepared(result));
    let request = w
        .evm
        .approval
        .as_ref()
        .and_then(FlowTestExt::issued)
        .ok_or("fresh request")?;
    assert_eq!(request.display.risk, RiskLevel::High);
    assert!(
        matches!(&request.payload, SigningPayload::EvmCancelExternal(tx) if tx.nonce == 819 && tx.to == key.account)
    );
    Ok(())
}
