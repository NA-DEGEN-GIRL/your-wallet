//! The RPC worker thread `yw-rpc` (spec/04 §1.2): FIFO jobs over the shared HTTPS client —
//! endpoint tests, chain checks, balances, the send-form quote, EVM preparation and
//! re-simulation, broadcast, receipt tracking and user-chain checks. It never touches the DEK.
//! URLs travel inside jobs and are never logged (D13): logs carry `net=<NetworkId>` only.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::mpsc::Receiver;

use yw_core::approval::TokenMeta;
use yw_core::evm::abi::balance_of_data;
use yw_core::evm::address::Address;
use yw_platform::http::HttpsUrl;

use crate::errors::ErrorCode;
use crate::events::{BalanceSnapshot, EventQueue, RpcEvent, UiEvent};
use crate::flow::evm::form::quote;
use crate::flow::evm::prepare::{
    ChainEvent, PrepareJob, ResimJob, SendIntent, prepare_gated, resimulate,
};
use crate::flow::evm::track::{BroadcastOutcome, TrackInput, broadcast_checked, track_group_gated};
use crate::flow::evm::user_chain::probe_chain;
use crate::flow::evm::{
    ChainCache, ChainCheck, ChainJob, Clock, Limits, MismatchKind, SharedTransport,
};
use crate::logging::{self, Field};
use crate::network::NetworkId;
use crate::rpc::evm as rpc;
use crate::rpc::{RpcClient, TestOutcome, Transport, classify, test_endpoint};
use crate::sol::flow::{PreviewJob, SolEndpoint, TrackJob};
use crate::workers::journal::fault_point;

/// An RPC job.
pub enum RpcJob {
    /// Endpoint test with an explicit URL (typed or stored).
    Test {
        /// Network.
        network: NetworkId,
        /// Display name for the message.
        name: String,
        /// URL (secret).
        url: HttpsUrl,
        /// The message's language (the app language when the test was started).
        lang: yw_core::lang::Lang,
    },
    /// Forget a chain's verification (URL or definition changed, spec/04 §1.9).
    ResetChain {
        /// Chain.
        chain_id: u64,
    },
    /// Native balances of `accounts` and token balances of `token_owner`.
    Balances {
        /// Job.
        job: u64,
        /// Chain.
        chain: ChainJob,
        /// Accounts.
        accounts: Vec<Address>,
        /// Tokens.
        tokens: Vec<Address>,
        /// Token owner (selected account).
        token_owner: Address,
    },
    /// Send-form quote.
    Quote {
        /// Job.
        job: u64,
        /// The send form's language (the cap-violation text).
        lang: yw_core::lang::Lang,
        /// Chain.
        chain: ChainJob,
        /// Sender.
        from: Address,
        /// Intent.
        intent: SendIntent,
    },
    /// `eth_getCode` of a recipient (W-ADDR-4).
    Code {
        /// Job.
        job: u64,
        /// Chain.
        chain: ChainJob,
        /// Address.
        address: Address,
    },
    /// Token metadata (S16).
    TokenMeta {
        /// Job.
        job: u64,
        /// Chain.
        chain: ChainJob,
        /// Token.
        token: Address,
    },
    /// Approval preparation.
    Prepare(Box<PrepareJob>),
    /// Re-simulation at click.
    Resimulate(Box<ResimJob>),
    /// Broadcast a journaled transaction.
    Broadcast {
        /// Chain.
        chain: ChainJob,
        /// Signed bytes.
        raw: Vec<u8>,
        /// Hash.
        tx_hash: [u8; 32],
    },
    /// One tracking round.
    Track {
        /// Chain.
        chain: ChainJob,
        /// Input.
        input: TrackInput,
    },
    /// The user's `폐기` of a nonce group (2026-12-13 A7-11, review F02, spec/03 §5.4-3): no
    /// automatic re-broadcast of these hashes may follow. The worker loop applies it as soon as
    /// it sees it in its queue ([`run`]), before any job queued earlier runs, so a tracking
    /// round or preparation queued before the `폐기` with the old journal snapshot sends nothing.
    StopResend {
        /// The group's candidate hashes.
        tx_hashes: Vec<[u8; 32]>,
    },
    /// User chain RPC check.
    Probe {
        /// Job.
        job: u64,
        /// URL to check (secret).
        url: HttpsUrl,
        /// Expected chain id.
        chain_id: u64,
        /// Pinned genesis to compare (edit), `None` when adding or re-pinning.
        pinned: Option<[u8; 32]>,
        /// Check `baseFeePerGas` (adding).
        check_base_fee: bool,
    },
    /// Typed-data facts for a dApp signature (spec/03 §8.5).
    TypedFacts {
        /// UI job id.
        job: u64,
        /// Chain.
        chain: ChainJob,
        /// Signing account.
        account: Address,
        /// The validated typed data.
        typed: Box<yw_core::evm::eip712::DecodedTypedData>,
        /// Address-book names.
        address_book: Vec<(Address, String)>,
        /// This wallet's own accounts and labels.
        own_accounts: Vec<(Address, String)>,
    },
    /// Solana balances of `accounts` (genesis checked first).
    SolBalances {
        /// Job.
        job: u64,
        /// Endpoint.
        endpoint: SolEndpoint,
        /// Accounts.
        accounts: Vec<yw_core::sol::SolAddress>,
    },
    /// Solana step-2 preview.
    SolPreview(Box<PreviewJob>),
    /// The preview of a dApp Solana transaction request (spec/07 §20.7).
    SolDappPreview(Box<crate::sol::flow::DappPreviewJob>),
    /// Solana step-5 lookup (after approval, before signing).
    SolPreSign {
        /// Job.
        job: u64,
        /// Endpoint.
        endpoint: SolEndpoint,
    },
    /// The pre-sign check of an approved dApp send (spec/07 §20.10-2): genesis, its blockhash
    /// still valid at `processed`, the lookup tables re-resolved, `lastValidBlockHeight` bound.
    SolDappPreSign {
        /// Job.
        job: u64,
        /// Endpoint of the request's cluster.
        endpoint: SolEndpoint,
        /// The approved transaction's message (parsed from the approved bytes).
        message: Box<yw_core::sol::dapp::SolTxMessage>,
    },
    /// One Solana broadcast round.
    SolTrack(Box<TrackJob>),
    /// Solana recovery scan.
    SolScan {
        /// Job.
        job: u64,
        /// Endpoint.
        endpoint: SolEndpoint,
        /// Sources and their addresses.
        keys: Vec<(yw_core::slip10::SolKeySource, yw_core::sol::SolAddress)>,
    },
    /// A Bitcoin job (spec/08).
    Btc(Box<crate::btc::work::BtcRpcJob>),
    /// A Zcash job (spec/12).
    Zec(Box<crate::zec::work::ZecRpcJob>),
    /// A `HyperCore` job (spec/11).
    HyperCore(Box<crate::hypercore::HcRpcJob>),
    /// The opt-in received history of one list (spec/04 §2.6).
    Received(Box<crate::received::ReceivedJob>),
    /// Stop.
    Shutdown,
}

impl core::fmt::Debug for RpcJob {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(self.name())
    }
}

impl RpcJob {
    /// Fixed name for logs.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Test { .. } => "Test",
            Self::ResetChain { .. } => "ResetChain",
            Self::Balances { .. } => "Balances",
            Self::Quote { .. } => "Quote",
            Self::Code { .. } => "Code",
            Self::TokenMeta { .. } => "TokenMeta",
            Self::Prepare(_) => "Prepare",
            Self::Resimulate(_) => "Resimulate",
            Self::Broadcast { .. } => "Broadcast",
            Self::Track { .. } => "Track",
            Self::StopResend { .. } => "StopResend",
            Self::Probe { .. } => "Probe",
            Self::TypedFacts { .. } => "TypedFacts",
            Self::SolBalances { .. } => "SolBalances",
            Self::SolPreview(_) => "SolPreview",
            Self::SolDappPreview(_) => "SolDappPreview",
            Self::SolPreSign { .. } => "SolPreSign",
            Self::SolDappPreSign { .. } => "SolDappPreSign",
            Self::SolTrack(_) => "SolTrack",
            Self::SolScan { .. } => "SolScan",
            Self::Btc(job) => job.name(),
            Self::Zec(job) => job.name(),
            Self::HyperCore(_) => "HyperCore",
            Self::Received(_) => "Received",
            Self::Shutdown => "Shutdown",
        }
    }
}

/// Runs one test and builds its event; logs `rpc.test net=<NetworkId> result=<code|ok>`.
#[must_use]
pub fn run_test(
    transport: &dyn Transport,
    network: NetworkId,
    name: &str,
    url: &HttpsUrl,
    lang: yw_core::lang::Lang,
) -> RpcEvent {
    let client = RpcClient::new(transport);
    let outcome = test_endpoint(&client, network, url);
    logging::info(
        "rpc",
        "rpc.test",
        &[
            ("net", Field::Net(network)),
            ("result", Field::Word(outcome.log_word())),
        ],
    );
    RpcEvent::Test {
        network,
        message: outcome.message(lang, name),
        ok: matches!(outcome, TestOutcome::Ok(_)),
    }
}

/// The transport when the HTTPS client could not be created: every call fails like a connection
/// error, so each job still answers (E-RPC-001) through its normal path.
struct Unavailable;

impl Transport for Unavailable {
    fn post_json(
        &self,
        _url: &HttpsUrl,
        _body: &[u8],
        _max_response: usize,
    ) -> Result<crate::rpc::HttpReply, yw_platform::http::HttpError> {
        Err(yw_platform::http::HttpError::Os(0))
    }
}

/// The worker's state: transport, chain verification cache, clock, limits and the Bitcoin
/// sessions.
pub struct RpcWorker {
    transport: SharedTransport,
    cache: ChainCache,
    clock: Box<dyn Clock>,
    limits: Limits,
    btc: crate::btc::work::BtcWorker,
    /// EVM hashes no automatic re-broadcast may send (2026-12-13 A7-11, review F02, spec/03
    /// §5.4-3): a broadcast of this worker refused for good ([`BroadcastOutcome::stops_resend`],
    /// added before its event is pushed), a tracking round's or reconcile's re-broadcast that
    /// got another hash or a no-resend flag (`Transition::HashMismatch`/`ManualResend` in its
    /// result, added before its event is pushed; 2026-12-13 A7-11 review: before, only a
    /// broadcast job's refusal stopped the hash, so a round with an older snapshot re-sent the
    /// bytes a round had just seen answered with another hash) or a user's `폐기`
    /// ([`RpcJob::StopResend`]). Tracking rounds and the preparation's reconcile ask it right
    /// before they send ([`crate::flow::evm::track::MaySend`]); a broadcast job of the same bytes
    /// (the first one, or the user's `재전송`) queued after every `폐기` of them takes the hash
    /// out first (one queued before a `폐기` is dropped unsent, [`apply_queued_stops`]). Kept for
    /// the worker's life, through locks: each entry stems from a person's approval or press, and
    /// the journal flag is the durable record across restarts.
    stopped: HashSet<[u8; 32]>,
}

impl core::fmt::Debug for RpcWorker {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("RpcWorker")
    }
}

fn push(events: &EventQueue, event: RpcEvent) {
    if events.push(UiEvent::Rpc(event)).is_err() {
        logging::warn("rpc", "E-APP-005", &[]);
    }
}

fn log_check(chain_id: u64, check: &ChainCheck) {
    match check {
        ChainCheck::Verified { pinned_now, .. } => logging::info(
            "rpc",
            "chain.verified",
            &[
                ("net", Field::Net(NetworkId::Eip155(chain_id))),
                (
                    "pinned",
                    Field::Word(if *pinned_now { "now" } else { "no" }),
                ),
            ],
        ),
        other => logging::warn(
            "rpc",
            "chain.check",
            &[
                ("net", Field::Net(NetworkId::Eip155(chain_id))),
                (
                    "code",
                    Field::Code(other.code().unwrap_or(ErrorCode::App009)),
                ),
            ],
        ),
    }
}

impl RpcWorker {
    /// A worker; `transport = None` (client creation failed) answers every job with E-RPC-001.
    #[must_use]
    pub fn new(transport: Option<SharedTransport>, clock: Box<dyn Clock>, limits: Limits) -> Self {
        Self {
            transport: transport.unwrap_or_else(|| std::sync::Arc::new(Unavailable)),
            cache: ChainCache::default(),
            clock,
            limits,
            btc: crate::btc::work::BtcWorker::new(),
            stopped: HashSet::new(),
        }
    }

    /// Whether an automatic re-broadcast may still send `tx_hash` (A7-11, review F02).
    #[must_use]
    pub fn may_resend(&self, tx_hash: &[u8; 32]) -> bool {
        !self.stopped.contains(tx_hash)
    }

    /// Applies a user's `폐기` ([`RpcJob::StopResend`]).
    fn stop_resend(&mut self, tx_hashes: &[[u8; 32]]) {
        self.stopped.extend(tx_hashes.iter().copied());
        logging::info(
            "rpc",
            "evm.resend_stopped",
            &[(
                "count",
                Field::Num(u64::try_from(tx_hashes.len()).unwrap_or(u64::MAX)),
            )],
        );
    }

    /// Stops every hash a round's or reconcile's `transitions` flag for no automatic re-send
    /// (`HashMismatch`, `ManualResend`; 2026-12-13 A7-11 review), before their event goes out.
    fn stop_flagged(&mut self, transitions: &[yw_core::journal::evm::Transition]) {
        use yw_core::journal::evm::Transition;
        for transition in transitions {
            if let Transition::HashMismatch { tx_hash, .. }
            | Transition::ManualResend { tx_hash, .. } = transition
            {
                self.stopped.insert(*tx_hash);
            }
        }
    }

    /// A broadcast job of `tx_hash` queued before a user's `폐기` of it (2026-12-13 A7-11
    /// review, spec/03 §5.4-3): nothing is sent and the wallet hears
    /// [`BroadcastOutcome::Discarded`].
    fn discarded_unsent(&self, chain_id: u64, tx_hash: [u8; 32], events: &EventQueue) {
        let outcome = BroadcastOutcome::Discarded;
        logging::info(
            "rpc",
            "evm.broadcast",
            &[
                ("net", Field::Net(NetworkId::Eip155(chain_id))),
                ("tx", Field::Hash(&tx_hash)),
                ("result", Field::Word(outcome.name())),
            ],
        );
        push(
            events,
            RpcEvent::Broadcast {
                chain_id,
                tx_hash,
                outcome,
                at_unix_ms: self.clock.now_unix_ms(),
            },
        );
    }

    /// Checks a chain (cached) and reports the result.
    fn ensure(
        &mut self,
        transport: &SharedTransport,
        chain: &ChainJob,
        events: &EventQueue,
    ) -> ChainCheck {
        let client = RpcClient::new(&**transport);
        let check = self.cache.ensure(
            &client,
            &chain.url,
            &chain.info,
            &*self.clock,
            self.limits.retry_delay_ms,
        );
        log_check(chain.info.chain_id, &check);
        push(
            events,
            RpcEvent::Chain {
                chain_id: chain.info.chain_id,
                check,
            },
        );
        check
    }

    /// A send-time re-check found another chain: block it here and in the UI (spec/03 §1.4
    /// `RpcMismatch` until restart or URL change).
    fn chain_mismatch(&mut self, chain_id: u64, kind: MismatchKind, events: &EventQueue) {
        let check = ChainCheck::Mismatch(kind);
        self.cache.store(chain_id, check);
        log_check(chain_id, &check);
        push(events, RpcEvent::Chain { chain_id, check });
    }

    fn balances(
        &mut self,
        transport: &SharedTransport,
        chain: &ChainJob,
        accounts: &[Address],
        tokens: &[Address],
        owner: &Address,
        events: &EventQueue,
    ) -> Result<BalanceSnapshot, ErrorCode> {
        match self.ensure(transport, chain, events) {
            ChainCheck::Verified { .. } => {}
            other => return Err(other.code().unwrap_or(ErrorCode::App009)),
        }
        let client = RpcClient::new(&**transport);
        let block = rpc::block_number(&client, &chain.url).map_err(classify)?;
        let tag = crate::rpc::canonical_quantity(block);
        let mut native = Vec::with_capacity(accounts.len());
        for account in accounts {
            let balance = rpc::balance(&client, &chain.url, account, &tag).map_err(classify)?;
            native.push((*account, balance));
        }
        let mut token_balances = Vec::with_capacity(tokens.len());
        for token in tokens {
            let value = rpc::eth_call(&client, &chain.url, token, &balance_of_data(owner), &tag)
                .ok()
                .and_then(|output| yw_core::evm::abi::decode_uint256_result(&output));
            token_balances.push((*token, value));
        }
        Ok(BalanceSnapshot {
            block,
            native,
            tokens: token_balances,
            token_owner: *owner,
        })
    }

    fn token_meta(
        &mut self,
        transport: &SharedTransport,
        chain: &ChainJob,
        token: &Address,
        events: &EventQueue,
    ) -> Result<TokenMeta, ErrorCode> {
        match self.ensure(transport, chain, events) {
            ChainCheck::Verified { .. } => {}
            other => return Err(other.code().unwrap_or(ErrorCode::App009)),
        }
        let client = RpcClient::new(&**transport);
        let decimals = rpc::eth_call(
            &client,
            &chain.url,
            token,
            &yw_core::evm::abi::SEL_DECIMALS,
            "latest",
        )
        .map_err(classify)?;
        let symbol = rpc::eth_call(
            &client,
            &chain.url,
            token,
            &yw_core::evm::abi::SEL_SYMBOL,
            "latest",
        )
        .ok()
        .and_then(|output| yw_core::evm::abi::decode_symbol(&output));
        Ok(TokenMeta {
            symbol,
            decimals: yw_core::evm::abi::decode_decimals(&decimals),
            registered: false,
        })
    }

    /// One received-history read (spec/04 §2.6): EVM after the cached chain check, Bitcoin on
    /// its session; logs `received.read chain=… net=… result=… new=n dust=n pending=n gone=n`
    /// (counts only).
    fn received(
        &mut self,
        transport: &SharedTransport,
        job: crate::received::ReceivedJob,
        events: &EventQueue,
    ) -> crate::received::ReceivedEvent {
        use crate::received::JobKind;
        let crate::received::ReceivedJob {
            job: id,
            cancelled,
            key,
            cursor,
            kind,
        } = job;
        let transport: &SharedTransport = &(std::sync::Arc::new(crate::received::WhileEnabled {
            inner: transport.clone(),
            cancelled,
        }) as SharedTransport);
        let (net, result) = match kind {
            JobKind::Evm {
                chain,
                owner,
                tokens,
                lang,
            } => {
                let net = Field::Net(NetworkId::Eip155(chain.info.chain_id));
                let result = match self.ensure(transport, &chain, events) {
                    ChainCheck::Verified { .. } => crate::received::evm::fetch(
                        &**transport,
                        &chain.url,
                        &owner,
                        &tokens,
                        &cursor,
                        chain.info.chain_id,
                        lang,
                    ),
                    other => Err(other.code().unwrap_or(ErrorCode::App009).text_in(lang)),
                };
                (net, result)
            }
            JobKind::Sol {
                endpoint,
                owner,
                lang,
            } => (
                Field::Net(sol_net(&endpoint)),
                crate::received::sol::fetch(&**transport, &endpoint, &owner, &cursor, lang),
            ),
            JobKind::Btc { target, work } => (
                Field::Net(crate::btc::network_id(target.endpoint.net)),
                self.btc
                    .received(&**transport, &*self.clock, &target, &work, &cursor),
            ),
            JobKind::Hc {
                endpoint,
                account,
                start_ms,
            } => (
                Field::Word(endpoint.network.as_str()),
                crate::received::hc::fetch(&**transport, &endpoint, &account, &cursor, start_ms),
            ),
            // The worker clock bounds the whole Zcash read (mempool scan, 2026-11-13).
            JobKind::Zec(work) => (
                Field::Net(NetworkId::Zcash(work.network)),
                crate::received::zec::fetch(&**transport, &*self.clock, &work, &cursor),
            ),
        };
        let count = |items: usize| Field::Num(u64::try_from(items).unwrap_or(u64::MAX));
        let (word, new, dust, pending, gone) = match &result {
            Ok(fetched) if fetched.unsupported.is_some() => ("unsupported", 0, 0, 0, 0),
            Ok(fetched) => (
                if fetched.limited.is_some() {
                    "limited"
                } else {
                    "ok"
                },
                fetched.found.entries.len(),
                fetched.found.dust.len(),
                fetched
                    .found
                    .entries
                    .iter()
                    .filter(|entry| entry.pending)
                    .count(),
                fetched.gone.len().saturating_add(fetched.dropped.len()),
            ),
            Err(_) => ("error", 0, 0, 0, 0),
        };
        logging::info(
            "rpc",
            "received.read",
            &[
                ("chain", Field::Word(key.chain.word())),
                ("net", net),
                ("result", Field::Word(word)),
                ("new", count(new)),
                ("dust", count(dust)),
                ("pending", count(pending)),
                ("gone", count(gone)),
            ],
        );
        crate::received::ReceivedEvent {
            job: id,
            key,
            result,
        }
    }

    /// Handles one job (pushes its events).
    #[expect(clippy::too_many_lines, reason = "one arm per job kind")]
    pub fn handle(&mut self, job: RpcJob, events: &EventQueue) {
        let transport = std::sync::Arc::clone(&self.transport);
        match job {
            RpcJob::Shutdown => {}
            RpcJob::StopResend { tx_hashes } => self.stop_resend(&tx_hashes),
            RpcJob::Btc(btc_job) => {
                self.btc
                    .handle(&*transport, &*self.clock, *btc_job, &mut |event| {
                        push(events, RpcEvent::Btc(Box::new(event)));
                    });
            }
            RpcJob::Zec(zec_job) => {
                let event = crate::zec::work::handle(&*transport, *zec_job);
                push(events, RpcEvent::Zec(Box::new(event)));
            }
            RpcJob::HyperCore(job) => {
                let event = crate::hypercore::run(&*transport, *job);
                push(events, RpcEvent::HyperCore(Box::new(event)));
            }
            RpcJob::Received(job) => {
                let event = self.received(&transport, *job, events);
                push(events, RpcEvent::Received(Box::new(event)));
            }
            RpcJob::Test {
                network,
                name,
                url,
                lang,
            } => {
                push(events, run_test(&*transport, network, &name, &url, lang));
            }
            RpcJob::ResetChain { chain_id } => self.cache.reset(chain_id),
            RpcJob::TypedFacts {
                job,
                chain,
                account,
                typed,
                address_book,
                own_accounts,
            } => {
                let (facts, check) = crate::flow::evm::prepare::typed_facts(
                    &transport,
                    &mut self.cache,
                    &chain,
                    &account,
                    &typed,
                    address_book,
                    own_accounts,
                    &*self.clock,
                    self.limits.retry_delay_ms,
                );
                log_check(chain.info.chain_id, &check);
                push(
                    events,
                    RpcEvent::Chain {
                        chain_id: chain.info.chain_id,
                        check,
                    },
                );
                push(
                    events,
                    RpcEvent::TypedFacts {
                        job,
                        facts: Box::new(facts),
                        check,
                    },
                );
            }
            RpcJob::Balances {
                job,
                chain,
                accounts,
                tokens,
                token_owner,
            } => {
                let result =
                    self.balances(&transport, &chain, &accounts, &tokens, &token_owner, events);
                push(
                    events,
                    RpcEvent::Balances {
                        job,
                        chain_id: chain.info.chain_id,
                        result,
                    },
                );
            }
            RpcJob::Quote {
                job,
                lang,
                chain,
                from,
                intent,
            } => {
                let result = quote(
                    lang,
                    &transport,
                    &mut self.cache,
                    &chain,
                    &from,
                    &intent,
                    &*self.clock,
                    self.limits.retry_delay_ms,
                );
                push(events, RpcEvent::Quote { job, result });
            }
            RpcJob::Code {
                job,
                chain,
                address,
            } => {
                let result = match self.ensure(&transport, &chain, events) {
                    ChainCheck::Verified { .. } => {
                        let client = RpcClient::new(&*transport);
                        rpc::code(&client, &chain.url, &address)
                            .map(|code| !code.is_empty())
                            .map_err(classify)
                    }
                    other => Err(other.code().unwrap_or(ErrorCode::App009)),
                };
                push(
                    events,
                    RpcEvent::Code {
                        job,
                        address,
                        result,
                    },
                );
            }
            RpcJob::TokenMeta { job, chain, token } => {
                let result = self.token_meta(&transport, &chain, &token, events);
                push(events, RpcEvent::TokenMeta { job, token, result });
            }
            RpcJob::Prepare(prepare_job) => {
                let job_id = prepare_job.job;
                let stopped = &self.stopped;
                let result = prepare_gated(
                    &transport,
                    &mut self.cache,
                    &prepare_job,
                    &*self.clock,
                    &|since_ms| {
                        push(
                            events,
                            RpcEvent::Simulating {
                                job: job_id,
                                since_ms,
                            },
                        );
                    },
                    &|tx_hash| !stopped.contains(tx_hash),
                );
                self.stop_flagged(&result.transitions);
                for ChainEvent::Checked { chain_id, check } in &result.chain_events {
                    log_check(*chain_id, check);
                    push(
                        events,
                        RpcEvent::Chain {
                            chain_id: *chain_id,
                            check: *check,
                        },
                    );
                }
                if let crate::flow::evm::prepare::PrepareOutcome::Ready(prepared) = &result.outcome
                {
                    logging::info(
                        "rpc",
                        "evm.prepared",
                        &[
                            (
                                "net",
                                Field::Net(NetworkId::Eip155(prepare_job.chain.info.chain_id)),
                            ),
                            ("gas_limit", Field::Num(prepared.context.tx.gas_limit)),
                            ("sim_gas", Field::Num(prepared.sim_gas_used.unwrap_or(0))),
                        ],
                    );
                }
                push(events, RpcEvent::Prepared(Box::new(result)));
            }
            RpcJob::Resimulate(resim_job) => {
                let result = resimulate(&transport, &mut self.cache, &resim_job, &*self.clock);
                logging::info(
                    "rpc",
                    "evm.resimulated",
                    &[(
                        "net",
                        Field::Net(NetworkId::Eip155(resim_job.chain.info.chain_id)),
                    )],
                );
                push(events, RpcEvent::Resimulated(Box::new(result)));
            }
            RpcJob::Broadcast {
                chain,
                raw,
                tx_hash,
            } => {
                // 2026-12-13 A7-11 (review F02): these bytes are sent on purpose now (the first
                // broadcast, or the user's `재전송`); a refusal stops them again below, before
                // the event goes out and before any later job runs. A broadcast job queued before
                // a `폐기` of the same bytes never gets here ([`apply_queued_stops`], A7-11
                // review), so only a job asked after every `폐기` of them clears the stop.
                self.stopped.remove(&tx_hash);
                let (outcome, check) = broadcast_checked(
                    &transport,
                    &chain.url,
                    &chain.info,
                    &raw,
                    &tx_hash,
                    &*self.clock,
                    &self.limits,
                );
                if let ChainCheck::Mismatch(kind) = check {
                    self.chain_mismatch(chain.info.chain_id, kind, events);
                }
                if outcome.stops_resend() {
                    self.stopped.insert(tx_hash);
                }
                fault_point("evm.after_send_raw");
                logging::info(
                    "rpc",
                    "evm.broadcast",
                    &[
                        ("net", Field::Net(NetworkId::Eip155(chain.info.chain_id))),
                        ("tx", Field::Hash(&tx_hash)),
                        ("result", Field::Word(outcome.name())),
                    ],
                );
                push(
                    events,
                    RpcEvent::Broadcast {
                        chain_id: chain.info.chain_id,
                        tx_hash,
                        outcome,
                        at_unix_ms: self.clock.now_unix_ms(),
                    },
                );
            }
            RpcJob::Track { chain, input } => {
                let Some(key) = input
                    .group
                    .first()
                    .map(yw_core::journal::evm::EvmRecord::key)
                else {
                    return;
                };
                let result = match self.ensure(&transport, &chain, events) {
                    ChainCheck::Verified { .. } => {
                        let stopped = &self.stopped;
                        track_group_gated(&transport, &chain.url, &chain.info, &input, &|hash| {
                            !stopped.contains(hash)
                        })
                    }
                    other => crate::flow::evm::track::TrackResult {
                        drop_seen_unix_ms: input.drop_seen_unix_ms,
                        error: Some(other.code().unwrap_or(ErrorCode::App009)),
                        ..crate::flow::evm::track::TrackResult::default()
                    },
                };
                self.stop_flagged(&result.transitions);
                if let Some(kind) = result.chain_mismatch {
                    self.chain_mismatch(chain.info.chain_id, kind, events);
                }
                if let Some(code) = result.error {
                    logging::warn(
                        "rpc",
                        "evm.track",
                        &[
                            ("net", Field::Net(NetworkId::Eip155(key.chain_id))),
                            ("code", Field::Code(code)),
                        ],
                    );
                }
                push(events, RpcEvent::Tracked { key, result });
            }
            RpcJob::SolBalances {
                job,
                endpoint,
                accounts,
            } => {
                let result = crate::sol::flow::balances(&*transport, &endpoint, &accounts);
                if let Err(code) = result {
                    logging::warn(
                        "rpc",
                        "sol.balances",
                        &[
                            ("net", Field::Net(sol_net(&endpoint))),
                            ("code", Field::Code(code)),
                        ],
                    );
                }
                push(
                    events,
                    RpcEvent::SolBalances {
                        job,
                        cluster: endpoint.cluster,
                        result,
                    },
                );
            }
            RpcJob::SolPreview(preview_job) => {
                let result = crate::sol::flow::preview(&*transport, &preview_job);
                logging::info(
                    "rpc",
                    "sol.previewed",
                    &[("net", Field::Net(sol_net(&preview_job.endpoint)))],
                );
                push(events, RpcEvent::SolPreviewed(Box::new(result)));
            }
            RpcJob::SolDappPreview(preview_job) => {
                let result =
                    crate::sol::flow::dapp_preview(&*transport, &preview_job, &*self.clock);
                logging::info(
                    "rpc",
                    "sol.dapp_previewed",
                    &[
                        ("net", Field::Net(sol_net(&preview_job.endpoint))),
                        (
                            "result",
                            Field::Word(if result.is_ok() { "ok" } else { "err" }),
                        ),
                    ],
                );
                push(
                    events,
                    RpcEvent::SolDappPreviewed(Box::new((preview_job.job, result))),
                );
            }
            RpcJob::SolPreSign { job, endpoint } => {
                let result = crate::sol::flow::pre_sign(&*transport, &endpoint);
                logging::info(
                    "rpc",
                    "sol.presign",
                    &[
                        ("net", Field::Net(sol_net(&endpoint))),
                        (
                            "result",
                            Field::Word(if result.is_ok() { "ok" } else { "err" }),
                        ),
                    ],
                );
                push(events, RpcEvent::SolPreSigned { job, result });
            }
            RpcJob::SolDappPreSign {
                job,
                endpoint,
                message,
            } => {
                let result = crate::sol::flow::pre_sign_dapp(&*transport, &endpoint, &message);
                logging::info(
                    "rpc",
                    "sol.dapp_presign",
                    &[
                        ("net", Field::Net(sol_net(&endpoint))),
                        (
                            "result",
                            Field::Word(if result.is_ok() { "ok" } else { "err" }),
                        ),
                    ],
                );
                push(events, RpcEvent::SolDappPreSigned { job, result });
            }
            RpcJob::SolTrack(track_job) => {
                let result = crate::sol::flow::track_round(&*transport, &track_job, &*self.clock);
                if result.sends > 0 {
                    fault_point("sol.after_send");
                }
                push(events, RpcEvent::SolTracked(Box::new(result)));
            }
            RpcJob::SolScan {
                job,
                endpoint,
                keys,
            } => {
                let result = crate::sol::scan::scan(&*transport, &endpoint, &keys);
                logging::info(
                    "rpc",
                    "sol.scan",
                    &[
                        ("net", Field::Net(sol_net(&endpoint))),
                        (
                            "rows",
                            Field::Num(
                                result.as_ref().map_or(0, |rows| {
                                    u64::try_from(rows.len()).unwrap_or(u64::MAX)
                                }),
                            ),
                        ),
                    ],
                );
                push(events, RpcEvent::SolScanned { job, result });
            }
            RpcJob::Probe {
                job,
                url,
                chain_id,
                pinned,
                check_base_fee,
            } => {
                let result = probe_chain(&transport, &url, chain_id, pinned, check_base_fee);
                logging::info(
                    "rpc",
                    "chain.probe",
                    &[
                        ("net", Field::Net(NetworkId::Eip155(chain_id))),
                        (
                            "result",
                            Field::Word(match &result {
                                Ok(_) => "ok",
                                Err(error) => error.code().code(),
                            }),
                        ),
                    ],
                );
                push(events, RpcEvent::Probe { job, result });
            }
        }
    }
}

fn sol_net(endpoint: &SolEndpoint) -> NetworkId {
    crate::workers::journal::sol_network(endpoint.cluster)
}

/// Takes every [`RpcJob::StopResend`] out of `queued` and applies it now (2026-12-13 A7-11,
/// review F02): a `폐기` stops the group's re-broadcasts before any job queued ahead of it runs.
/// Since the A7-11 review (the same day) a [`RpcJob::Broadcast`] of a stopped hash queued before
/// the `폐기` (the first broadcast of a just-signed transaction, or a `재전송` the user then
/// discarded) is dropped unsent and answered [`BroadcastOutcome::Discarded`] on `events`: the
/// person's later press wins. Before, that job ran after the hoisted stop, took the hash out of
/// the stop set and sent the bytes the person had discarded. A broadcast queued after the `폐기`
/// keeps its place. The other jobs keep their order. `queued` holds the job the loop took next
/// at its front ([`run`]).
pub fn apply_queued_stops(
    worker: &mut RpcWorker,
    queued: &mut VecDeque<RpcJob>,
    events: &EventQueue,
) {
    if !queued
        .iter()
        .any(|job| matches!(job, RpcJob::StopResend { .. }))
    {
        return;
    }
    // The place of the last `폐기` naming each hash.
    let mut last_stop: HashMap<[u8; 32], usize> = HashMap::new();
    for (place, job) in queued.iter().enumerate() {
        if let RpcJob::StopResend { tx_hashes } = job {
            for tx_hash in tx_hashes {
                last_stop.insert(*tx_hash, place);
            }
        }
    }
    let mut kept = VecDeque::with_capacity(queued.len());
    for (place, job) in queued.drain(..).enumerate() {
        match job {
            RpcJob::StopResend { tx_hashes } => worker.stop_resend(&tx_hashes),
            RpcJob::Broadcast { chain, tx_hash, .. }
                if last_stop.get(&tx_hash).is_some_and(|stop| *stop > place) =>
            {
                worker.discarded_unsent(chain.info.chain_id, tx_hash, events);
            }
            other => kept.push_back(other),
        }
    }
    *queued = kept;
}

/// Whether `job` is a re-simulation that a later queued one replaces: only one approval window
/// exists, so the UI takes the newest re-simulation's result and would drop the older one's
/// (a stale job must not hold the worker for up to 10 s of simulation).
#[must_use]
pub fn superseded(job: &RpcJob, queued: &VecDeque<RpcJob>) -> bool {
    matches!(job, RpcJob::Resimulate(_))
        && queued
            .iter()
            .any(|later| matches!(later, RpcJob::Resimulate(_)))
}

/// The worker loop: jobs run in FIFO order, except that a re-simulation with a newer one already
/// queued is dropped ([`superseded`]) and, since 2026-12-13 (A7-11, review F02, spec/03 §5.4-3),
/// every [`RpcJob::StopResend`] waiting in the queue is applied before the next job runs, so a
/// tracking round or preparation queued before a `폐기` cannot re-send its group, and a broadcast
/// queued before it sends nothing (the A7-11 review: the job taken next is put back at the front
/// for this, then taken again).
pub fn run(mut worker: RpcWorker, jobs: &Receiver<RpcJob>, events: &EventQueue) {
    let mut queued: VecDeque<RpcJob> = VecDeque::new();
    loop {
        if queued.is_empty() {
            match jobs.recv() {
                Ok(job) => queued.push_back(job),
                Err(_) => break,
            }
        }
        queued.extend(jobs.try_iter());
        apply_queued_stops(&mut worker, &mut queued, events);
        let Some(job) = queued.pop_front() else {
            continue;
        };
        if matches!(job, RpcJob::Shutdown) {
            break;
        }
        if superseded(&job, &queued) {
            logging::info("rpc", "evm.resim_superseded", &[]);
            continue;
        }
        worker.handle(job, events);
    }
}
