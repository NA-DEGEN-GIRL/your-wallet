//! Public test accounts, mock transports and deterministic transaction bytes.
use crate::btc_support::{self, Reply, Rig};
use crate::common::{
    Answer, FakeClock, FakeRpc,
    evm::{S2_UNIX_MS, TestResult, USER, address, job, send_intent, world},
    param_str,
};
use yw_core::bip32::path::BtcChain;
use yw_core::btc::{
    BtcMeta, BtcNetwork, OutPoint, Sats, Transaction, TxIn, TxOut, Txid,
    tx::{serialize, txid},
};
use yw_core::evm::{
    amount::U256,
    chain::{SEPOLIA, SEPOLIA_GENESIS, sepolia},
};
use yw_engine::btc::work::{BtcRpcEvent, BtcRpcJob, BtcTarget, BtcWorker, FeeInput, PrepareKind};
use yw_engine::flow::evm::{
    ChainCache,
    prepare::{PrepareJob, PrepareResult, ReplaceMode, ReplaceTarget, prepare},
};
use yw_engine::settings::BtcIndexer;

pub fn evm_job() -> TestResult<PrepareJob> {
    let sender = address(USER)?;
    let mut intent = send_intent()?;
    intent.to = sender;
    intent.value = U256::ZERO;
    let mut job = job(sepolia(), sender, intent);
    job.replace = Some(ReplaceTarget {
        mode: ReplaceMode::External { nonce: 5 },
        group: vec![],
    });
    Ok(job)
}

pub fn node(latest: u64, pending: u64) -> std::sync::Arc<FakeRpc> {
    let refusal = br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"replacement transaction underpriced"}}"#;
    let script = world(
        SEPOLIA,
        SEPOLIA_GENESIS,
        vec![
            ("eth_estimateGas", Answer::Result("\"0x5208\"".into())),
            ("eth_sendRawTransaction", Answer::Envelope(refusal.to_vec())),
        ],
    );
    FakeRpc::new(move |method, params| {
        if method == "eth_getTransactionCount" {
            let nonce = if param_str(params, 1) == "pending" {
                pending
            } else {
                latest
            };
            Answer::Result(format!("\"0x{nonce:x}\""))
        } else {
            script.get(method)
        }
    })
}

pub fn prepared(job: &PrepareJob) -> PrepareResult {
    prepare(
        &node(5, 8).shared(),
        &mut ChainCache::default(),
        job,
        &FakeClock::at(S2_UNIX_MS),
        &|_| {},
    )
}

pub fn meta() -> BtcMeta {
    BtcMeta::new(BtcNetwork::Testnet4, btc_support::xpub())
}

pub fn btc_pair(foreign: bool, signals: bool) -> TestResult<(Transaction, Transaction)> {
    let input = |hash, vout| TxIn {
        prevout: OutPoint { txid: hash, vout },
        sequence: if signals { 0xffff_fffd } else { u32::MAX },
        script_sig: vec![],
        witness: vec![],
    };
    let own = btc_support::account().script(BtcChain::Receive, 0)?;
    let other = vec![0x51];
    let parent = Transaction {
        version: 2,
        inputs: vec![input(Txid::from_bytes([5; 32]), 0)],
        outputs: vec![
            TxOut {
                value: Sats::new(100_000).ok_or("value")?,
                script_pubkey: own.clone(),
            },
            TxOut {
                value: Sats::new(200_000).ok_or("value")?,
                script_pubkey: if foreign { other.clone() } else { own },
            },
        ],
        lock_time: 0,
    };
    let hash = txid(&parent);
    let original = Transaction {
        version: 2,
        inputs: vec![input(hash, 0), input(hash, 1)],
        outputs: vec![TxOut {
            value: Sats::new(299_000).ok_or("value")?,
            script_pubkey: other,
        }],
        lock_time: 0,
    };
    Ok((original, parent))
}

pub fn rig(foreign: bool, signals: bool) -> TestResult<(Rig, Txid)> {
    let (original, parent) = btc_pair(foreign, signals)?;
    let id = txid(&original);
    let rig = Rig::new(BtcIndexer::Esplora, move |call| {
        let address = btc_support::ADDRESS_0_0;
        if call.method == "getrawtransaction" {
            let tx = if btc_support::first_param(call) == id.to_string() {
                &original
            } else {
                &parent
            };
            Reply::Result(format!(
                "\"{}\"",
                yw_core::hex::encode(&serialize(tx, true))
            ))
        } else if call.method == "getmempoolentry" {
            Reply::Result("{}".into())
        } else if call.path() == format!("/tx/{id}/status") {
            Reply::json(r#"{"confirmed":false}"#)
        } else if call.path() == format!("/address/{address}") {
            Reply::json(&btc_support::address_json(address, [3, 2, 3], [1, 1, 1]))
        } else if call.path() == format!("/address/{address}/utxo") {
            // Contradict the unconfirmed status in history, to exercise change exclusion.
            Reply::json(&format!(
                r#"[{{"txid":"{id}","vout":0,"value":299000,"status":{{"confirmed":true,"block_height":157717,"block_time":1700000000,"block_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}}]"#
            ))
        } else if call.path() == format!("/address/{address}/txs") {
            Reply::json(&format!(
                r#"[{{"txid":"{id}","status":{{"confirmed":false}},"vin":[{{"prevout":{{"scriptpubkey_address":"{address}","value":1}}}}],"vout":[{{"value":1}}]}}]"#
            ))
        } else {
            btc_support::healthy(call)
        }
    });
    Ok((rig, id))
}

pub fn target(rig: &Rig) -> BtcTarget {
    BtcTarget {
        endpoint: rig.endpoint.clone(),
        meta_net: BtcNetwork::Testnet4,
    }
}

pub fn btc_prepare(
    rig: &Rig,
    id: Txid,
) -> TestResult<Result<Box<yw_engine::btc::work::Prepared>, yw_engine::btc::work::PrepareError>> {
    let work = yw_engine::btc::work::PrepareJob {
        meta: meta(),
        in_flight: vec![],
        conflicts: vec![],
        kind: PrepareKind::CancelExternal(id),
        fee: FeeInput::Manual(yw_core::btc::FeeRate::from_sat_per_kvb(2_000)),
        typed_fee_override: None,
        layout_seed: [1; 32],
        chain: btc_support::chain_input(),
    };
    let mut result = None;
    BtcWorker::new().handle(
        &*rig.fake,
        &*rig.clock,
        BtcRpcJob::Prepare {
            job: 1,
            target: target(rig),
            work: Box::new(work),
        },
        &mut |event| {
            if let BtcRpcEvent::Prepared { result: answer, .. } = event {
                result = Some(answer);
            }
        },
    );
    result.ok_or_else(|| "no plan answer".into())
}
