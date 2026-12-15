//! Broadcast (spec/03 §4.4) and receipt tracking / reconcile (§4.5, §5.4) of journaled
//! transactions. Signed bytes are only ever re-sent as they are: nothing here signs. The
//! configured RPC is trusted (spec.md §2.2): a verified receipt in a block (one confirmation) is
//! final, so `Included` and `Finalized` are committed in the same round; there is no
//! confirmation depth, `finalized`-tag wait or reorg re-check.

use yw_core::evm::chain::ChainInfo;
use yw_core::journal::evm::{
    DROP_CONFIRM_MS, EvmRecord, FLAG_MANUAL_RESEND, FLAG_RPC_HASH_MISMATCH,
    REBROADCAST_INTERVAL_MS, Transition, TxState, latest_candidate,
};
use yw_platform::http::HttpsUrl;

use super::{ChainCheck, Clock, Limits, MismatchKind, SharedTransport, check_chain, check_once};
use crate::errors::ErrorCode;
use crate::rpc::evm::{self as rpc, ReceiptLookup};
use crate::rpc::{RpcClient, RpcFailure, classify};

/// Result of a broadcast (spec/03 §4.4 table).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BroadcastOutcome {
    /// The RPC returned the same hash: `Broadcast`.
    Sent,
    /// A fee rejection, with no known hash. Same durable stop as Rejected.
    Underpriced,
    /// The RPC returned another hash: stays `Signed` + `rpc_hash_mismatch`, no automatic resend.
    HashMismatch,
    /// JSON-RPC error; `known` = `eth_getTransactionByHash` found it (→ `Broadcast`).
    Rejected {
        /// The node knows the transaction.
        known: bool,
    },
    /// Transport errors after the 2 s and 5 s resends; `known` as above.
    Unconfirmed {
        /// The node knows the transaction.
        known: bool,
    },
    /// `eth_chainId` or the block-0 hash no longer matches: nothing sent, manual resend only.
    ChainMismatch,
    /// The chain could not be re-checked (transport failures after the retries of spec/03
    /// §1.4): nothing sent, the record stays `Signed` and tracking re-sends it automatically.
    ChainUnverified,
    /// The user's `폐기` of these bytes came while their broadcast job still waited in the RPC
    /// worker's queue (2026-12-13 A7-11 review, spec/03 §5.4-3): nothing sent. The `폐기`'s own
    /// `Discarded` transition is the record; this one adds none.
    Discarded,
}

impl BroadcastOutcome {
    /// What a dApp is answered when whether the bytes are or will be sent cannot be told
    /// (2026-12-13 A7-11, review F01, spec/03 §4.4): the hash, as for a timed-out broadcast. A
    /// held "not sent" whose no-resend flag cannot be shown committed (a journal error, a lock)
    /// gets it: the transaction may still go out.
    pub const UNCERTAIN: Self = Self::Unconfirmed { known: false };

    /// The journal transition of this outcome: a definite refusal (unknown to the node) and a
    /// chain mismatch persist `manual_resend` so no automatic re-broadcast follows the failure
    /// the dApp was told about — not even after a restart.
    #[must_use]
    pub const fn transition(self, tx_hash: [u8; 32], at_unix_ms: u64) -> Option<Transition> {
        match self {
            Self::Sent | Self::Rejected { known: true } | Self::Unconfirmed { known: true } => {
                Some(Transition::Broadcast {
                    tx_hash,
                    at_unix_ms,
                })
            }
            Self::HashMismatch => Some(Transition::HashMismatch {
                tx_hash,
                at_unix_ms,
            }),
            Self::Underpriced | Self::Rejected { known: false } | Self::ChainMismatch => {
                Some(Transition::ManualResend {
                    tx_hash,
                    at_unix_ms,
                })
            }
            Self::Unconfirmed { known: false } | Self::ChainUnverified | Self::Discarded => None,
        }
    }

    /// Whether an automatic re-broadcast follows this outcome (§5.4-2). Only then may the dApp be
    /// given the hash of a transaction the node does not know yet; otherwise it is told the
    /// broadcast failed (spec/05 §5 `BroadcastFailed`).
    #[must_use]
    pub const fn resends_automatically(self) -> bool {
        matches!(
            self,
            Self::Unconfirmed { known: false } | Self::ChainUnverified
        )
    }

    /// Whether this outcome of a broadcast stops every automatic re-broadcast of the same bytes
    /// (2026-12-13 A7-11, review F02, spec/03 §4.4, §5.4-3): the outcomes whose dApp answer is
    /// `BroadcastFailed` and whose journal transition sets `manual_resend` or
    /// `rpc_hash_mismatch`, and (A7-11 review) [`Self::Discarded`], whose record the `폐기`
    /// drops. The RPC worker stops the hash the moment it sees one, before any later job runs.
    #[must_use]
    pub const fn stops_resend(self) -> bool {
        matches!(
            self,
            Self::HashMismatch
                | Self::Underpriced
                | Self::Rejected { known: false }
                | Self::ChainMismatch
                | Self::Discarded
        )
    }

    /// Fixed name for logs.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sent => "Sent",
            Self::Underpriced => "Underpriced",
            Self::HashMismatch => "HashMismatch",
            Self::Rejected { known: true } => "RejectedKnown",
            Self::Rejected { known: false } => "Rejected",
            Self::Unconfirmed { known: true } => "UnconfirmedKnown",
            Self::Unconfirmed { known: false } => "Unconfirmed",
            Self::ChainMismatch => "ChainMismatch",
            Self::ChainUnverified => "ChainUnverified",
            Self::Discarded => "Discarded",
        }
    }
}

const fn is_transport(failure: RpcFailure) -> bool {
    matches!(
        failure,
        RpcFailure::Http(_) | RpcFailure::Late | RpcFailure::Status(_)
    )
}

/// Sends the signed bytes (spec/03 §4.4); see [`broadcast_checked`].
#[must_use]
pub fn broadcast(
    transport: &SharedTransport,
    url: &HttpsUrl,
    chain: &ChainInfo,
    raw: &[u8],
    tx_hash: &[u8; 32],
    clock: &dyn Clock,
    limits: &Limits,
) -> BroadcastOutcome {
    broadcast_checked(transport, url, chain, raw, tx_hash, clock, limits).0
}

/// Sends the signed bytes (spec/03 §4.4) after the full chain re-check of this connection
/// (spec/03 §1.4, D14: `eth_chainId` and the block-0 hash against the genesis rule, every
/// broadcast regardless of any cached state; transport failures retried `retry_delay_ms` apart)
/// — a mismatch sends nothing (`ChainMismatch`), an unverifiable chain sends nothing
/// (`ChainUnverified`, re-sent by tracking). Then `eth_sendRawTransaction`; transport errors
/// resend the same bytes after `broadcast_retry_ms[0]` and `[1]` and then ask
/// `eth_getTransactionByHash`. Returns the outcome and the chain check made.
#[must_use]
pub fn broadcast_checked(
    transport: &SharedTransport,
    url: &HttpsUrl,
    chain: &ChainInfo,
    raw: &[u8],
    tx_hash: &[u8; 32],
    clock: &dyn Clock,
    limits: &Limits,
) -> (BroadcastOutcome, ChainCheck) {
    let client = RpcClient::new(&**transport);
    let check = check_chain(&client, url, chain, clock, limits.retry_delay_ms);
    let outcome = match check {
        ChainCheck::Verified { .. } => {
            send_raw_with_retries(&client, url, raw, tx_hash, clock, limits.broadcast_retry_ms)
        }
        ChainCheck::Mismatch(_) => BroadcastOutcome::ChainMismatch,
        ChainCheck::Unverified(_) => BroadcastOutcome::ChainUnverified,
    };
    (outcome, check)
}

fn send_raw_with_retries(
    client: &RpcClient<'_>,
    url: &HttpsUrl,
    raw: &[u8],
    tx_hash: &[u8; 32],
    clock: &dyn Clock,
    retry_ms: [u64; 2],
) -> BroadcastOutcome {
    let known = || rpc::transaction_known(client, url, tx_hash).unwrap_or(false);
    match rpc::send_raw_detailed(client, url, raw) {
        Ok(hash) if hash == *tx_hash => return BroadcastOutcome::Sent,
        Ok(_) => return BroadcastOutcome::HashMismatch,
        Err(error) if matches!(error.failure, RpcFailure::Rpc(_)) => {
            let known = known();
            return if error.underpriced && !known {
                BroadcastOutcome::Underpriced
            } else {
                BroadcastOutcome::Rejected { known }
            };
        }
        Err(_) => {}
    }
    for delay in retry_ms {
        clock.sleep_ms(delay);
        match rpc::send_raw_detailed(client, url, raw) {
            Ok(hash) if hash == *tx_hash => return BroadcastOutcome::Sent,
            Ok(_) => return BroadcastOutcome::HashMismatch,
            Err(error) if !is_transport(error.failure) => break,
            Err(_) => {}
        }
    }
    BroadcastOutcome::Unconfirmed { known: known() }
}

/// Tracking input for one nonce group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackInput {
    /// All records of the group.
    pub group: Vec<EvmRecord>,
    /// First `latest nonce > nonce` observation (in memory, §5.2 drop rule).
    pub drop_seen_unix_ms: Option<u64>,
    /// Now.
    pub now_unix_ms: u64,
    /// Re-broadcast allowed (§5.4-2; off while the user sees a manual resend choice).
    pub allow_rebroadcast: bool,
}

/// Tracking result.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrackResult {
    /// Transitions to commit.
    pub transitions: Vec<Transition>,
    /// Updated drop observation.
    pub drop_seen_unix_ms: Option<u64>,
    /// An RPC failure stopped this round (retried next round).
    pub error: Option<ErrorCode>,
    /// Receipts that failed the §4.5 checks (logged).
    pub invalid_receipts: u32,
    /// The latest candidate was re-sent.
    pub rebroadcast: bool,
    /// The chain re-check right before a re-broadcast found another chain (nothing was sent;
    /// the worker blocks the chain, spec/03 §1.4 `RpcMismatch`).
    pub chain_mismatch: Option<MismatchKind>,
}

/// Checks the receipts of the open candidates (spec/03 §4.5: hash, sender, nonce and block
/// fields verified by `rpc::receipt`). The first valid one is final at once: `Included` (which
/// replaces the other candidates of the nonce) and `Finalized` in the same commit.
fn receipts(
    client: &RpcClient<'_>,
    url: &HttpsUrl,
    open: &[&EvmRecord],
    now: u64,
    result: &mut TrackResult,
) -> Result<bool, RpcFailure> {
    for record in open {
        match rpc::receipt(client, url, &record.tx_hash, &record.account)? {
            ReceiptLookup::Valid(receipt) => {
                result.transitions.push(Transition::Included {
                    tx_hash: record.tx_hash,
                    block_number: receipt.block_number,
                    block_hash: receipt.block_hash,
                    success: receipt.success,
                    at_unix_ms: now,
                });
                result.transitions.push(Transition::Finalized {
                    tx_hash: record.tx_hash,
                    at_unix_ms: now,
                });
                return Ok(true);
            }
            ReceiptLookup::Invalid => {
                result.invalid_receipts = result.invalid_receipts.saturating_add(1);
            }
            ReceiptLookup::None => {}
        }
    }
    Ok(false)
}

/// Whether the worker still lets an automatic re-broadcast send these bytes (2026-12-13 A7-11,
/// review F02, spec/03 §5.4-3): asked right before `eth_sendRawTransaction`, after the round's
/// own checks. A round reads a snapshot of the journal taken when it was queued; a refusal the
/// worker saw since then, or a user's `폐기`, is only in the worker's stop set
/// (`workers::rpc::RpcWorker`), which this asks. `false` sends nothing this round.
pub type MaySend<'a> = &'a dyn Fn(&[u8; 32]) -> bool;

fn rebroadcast(
    client: &RpcClient<'_>,
    url: &HttpsUrl,
    chain: &ChainInfo,
    latest: &EvmRecord,
    now: u64,
    result: &mut TrackResult,
    may_send: MaySend<'_>,
) -> Result<(), RpcFailure> {
    let known = rpc::transaction_known(client, url, &latest.tx_hash)?;
    if known {
        if latest.state == TxState::Signed {
            result.transitions.push(Transition::Broadcast {
                tx_hash: latest.tx_hash,
                at_unix_ms: now,
            });
        }
        return Ok(());
    }
    if latest.has_flag(FLAG_RPC_HASH_MISMATCH)
        || latest.has_flag(FLAG_MANUAL_RESEND)
        || now.saturating_sub(latest.last_broadcast_unix_ms) < REBROADCAST_INTERVAL_MS
    {
        return Ok(());
    }
    // spec/03 §1.4, D14: chain id and genesis again on this connection right before
    // `eth_sendRawTransaction` (a transport failure ends the round; the next one retries).
    if let ChainCheck::Mismatch(kind) = check_once(client, url, chain)? {
        result.chain_mismatch = Some(kind);
        return Ok(());
    }
    // 2026-12-13 A7-11 (review F02): the worker's stop set, asked last, right before the send.
    // Before, only the snapshot's flags were read, so a round queued before a refusal (the first
    // broadcast still running) or before a `폐기` sent the bytes again.
    if !may_send(&latest.tx_hash) {
        return Ok(());
    }
    result.rebroadcast = true;
    result.transitions.push(Transition::Rebroadcast {
        tx_hash: latest.tx_hash,
        at_unix_ms: now,
    });
    match rpc::send_raw(client, url, &latest.raw) {
        Ok(hash) if hash == latest.tx_hash => {
            result.transitions.push(Transition::Broadcast {
                tx_hash: latest.tx_hash,
                at_unix_ms: now,
            });
        }
        Ok(_) => result.transitions.push(Transition::HashMismatch {
            tx_hash: latest.tx_hash,
            at_unix_ms: now,
        }),
        Err(_) => {}
    }
    Ok(())
}

fn track_inner(
    client: &RpcClient<'_>,
    url: &HttpsUrl,
    chain: &ChainInfo,
    input: &TrackInput,
    result: &mut TrackResult,
    may_send: MaySend<'_>,
) -> Result<(), RpcFailure> {
    let now = input.now_unix_ms;
    let members: Vec<&EvmRecord> = input.group.iter().collect();
    // A record left `Included` by an earlier build (which waited for the `finalized` tag): its
    // receipt was verified when it was recorded, and one confirmation is final now.
    if let Some(included) = members
        .iter()
        .find(|record| record.state == TxState::Included)
    {
        result.transitions.push(Transition::Finalized {
            tx_hash: included.tx_hash,
            at_unix_ms: now,
        });
        return Ok(());
    }
    let open: Vec<&EvmRecord> = members
        .iter()
        .copied()
        .filter(|record| matches!(record.state, TxState::Signed | TxState::Broadcast))
        .collect();
    let Some(first) = open.first() else {
        return Ok(());
    };
    let key = first.key();
    if receipts(client, url, &open, now, result)? {
        result.drop_seen_unix_ms = None;
        return Ok(());
    }
    let latest_nonce = rpc::transaction_count(client, url, &key.account, "latest")?;
    if latest_nonce > key.nonce {
        match input.drop_seen_unix_ms {
            Some(seen) if now.saturating_sub(seen) >= DROP_CONFIRM_MS => {
                result.transitions.push(Transition::Dropped {
                    key,
                    at_unix_ms: now,
                });
                result.drop_seen_unix_ms = None;
            }
            Some(seen) => result.drop_seen_unix_ms = Some(seen),
            None => result.drop_seen_unix_ms = Some(now),
        }
        return Ok(());
    }
    result.drop_seen_unix_ms = None;
    if latest_nonce == key.nonce
        && input.allow_rebroadcast
        && let Some(latest) = latest_candidate(&open)
    {
        rebroadcast(client, url, chain, latest, now, result, may_send)?;
    }
    Ok(())
}

/// One tracking round for a nonce group (spec/03 §4.5 receipts, final at one confirmation, §5.2
/// drop rule, §5.4 reconcile with the re-broadcast of the newest candidate at most once per 60 s,
/// never for `rpc_hash_mismatch` or `manual_resend`, and only after the chain re-check of
/// `chain`). Every re-broadcast is allowed by the caller ([`track_group_gated`] asks).
#[must_use]
pub fn track_group(
    transport: &SharedTransport,
    url: &HttpsUrl,
    chain: &ChainInfo,
    input: &TrackInput,
) -> TrackResult {
    track_group_gated(transport, url, chain, input, &|_| true)
}

/// [`track_group`] whose re-broadcast first asks `may_send` (2026-12-13 A7-11, review F02: the
/// RPC worker's stop set).
#[must_use]
pub fn track_group_gated(
    transport: &SharedTransport,
    url: &HttpsUrl,
    chain: &ChainInfo,
    input: &TrackInput,
    may_send: MaySend<'_>,
) -> TrackResult {
    let client = RpcClient::new(&**transport);
    let mut result = TrackResult {
        drop_seen_unix_ms: input.drop_seen_unix_ms,
        ..TrackResult::default()
    };
    if let Err(failure) = track_inner(&client, url, chain, input, &mut result, may_send) {
        result.error = Some(classify(failure));
    }
    result
}

/// Polling interval for a group (spec/03 §4.5): 4 s for the first 120 s after the last
/// broadcast, then 15 s. (A legacy `Included` record is finalized by the next round.)
#[must_use]
pub fn poll_interval_ms(group: &[EvmRecord], now_unix_ms: u64) -> u64 {
    let last = group
        .iter()
        .map(|record| record.last_broadcast_unix_ms.max(record.created_unix_ms))
        .max()
        .unwrap_or(0);
    if now_unix_ms.saturating_sub(last) <= 120_000 {
        4_000
    } else {
        15_000
    }
}
