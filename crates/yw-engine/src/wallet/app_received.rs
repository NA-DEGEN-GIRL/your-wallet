//! The opt-in received history on the UI thread (spec/04 §2.6, 2026-11-11): the switch
//! (`settings.json` `receivedHistory`, off by default), when each shown list is read, and what
//! the answers leave in memory (2026-12-16: confirmed rows also survive in sealed meta).
//!
//! A list is read only while the switch is on, the wallet is unlocked, the main screen shows
//! that chain's card (its tab; `HyperCore` only while its card is open) and the main window is
//! not hidden or minimized: at most once per [`REFRESH_MS`], at once on tab entry and on the
//! card's `새로고침`. With the switch off nothing is queued.

use std::collections::{HashMap, HashSet};

use yw_core::bip32::path::BtcChain;

use crate::cmd::{ReceivedPress, Row};
use crate::meta::Tab;
use crate::network::NetworkId;
use crate::received::{
    Cursor, Fetched, Incoming, JobKind, ListKey, MAX_DUST_KEYS, MAX_ENTRIES, PENDING_MISS_MAX,
    REFRESH_MS, ReceivedEvent, ReceivedJob, RecvChain, TokenRef,
};
use crate::wallet::{AppMode, Screen, Wallet};
use crate::workers::rpc::RpcJob;

pub(crate) const PAGE: usize = crate::screen::rows::EVM_ACTIVITY_FIRST;

#[derive(Debug, Default, PartialEq, Eq)]
enum Backfill {
    #[default]
    Ready,
    Reading,
    End,
}

/// One list (chain, network and account) in memory.
#[derive(Debug, Default)]
pub struct RecvList {
    /// Backward continuation independent of the refresh cursor.
    pub older: Option<crate::received::Back>,
    backfill: Backfill,
    /// Last completed older query, independent of head polls.
    pub progress: Option<(u64, u64, usize)>,
    pub skipped: usize,
    empty_windows: u8,
    /// Session-only fold and page of this account and network.
    pub collapsed: bool,
    pub page: usize,
    /// Listed transfers, newest first (at most [`MAX_ENTRIES`]).
    pub entries: Vec<Incoming>,
    /// Zero and dust transfers hidden so far (each counted once).
    pub dust: usize,
    dust_keys: HashSet<String>,
    /// Where the next read continues.
    pub cursor: Cursor,
    /// The job in flight.
    pub busy: Option<u64>,
    /// When the next automatic read is due (monotonic ms).
    pub next_ms: u64,
    /// A read has answered.
    pub loaded: bool,
    /// The last read's failure (fixed text).
    pub error: Option<String>,
    /// The endpoint cannot list received transfers (fixed line; no more automatic reads).
    pub unsupported: Option<&'static str>,
    /// The last read's note.
    pub note: Option<&'static str>,
    /// What this source cannot show (fixed muted line; automatic reads continue).
    pub limited: Option<&'static str>,
    /// Pending rows that went before confirming (replaced or dropped; each counted once).
    pub gone: usize,
    /// Pending rows removed without a definitive answer (neutral wording).
    pub dropped: usize,
    /// Keys counted in `gone` (`true`) or `dropped` (`false`), so a key that comes back is
    /// taken off its count again.
    gone_keys: HashMap<String, bool>,
    /// Bitcoin: the receive indices the last read answered completely.
    pub covered: Vec<u32>,
    /// Bitcoin: reads in a row that missed each pending row's status ([`Fetched::missed`]).
    misses: HashMap<String, u8>,
}

impl RecvList {
    /// Takes a read in (2026-11-13): new rows merged by key (a known row is replaced, e.g.
    /// pending → confirmed; a confirmed row never turns back into a pending one), newest first,
    /// at most [`MAX_ENTRIES`]; dust counted once per key. A pending row goes only when the
    /// read names it in [`Fetched::gone`] or [`Fetched::dropped`] (counted once per key; a key
    /// that comes back later is taken off the count). Before 2026-11-13 a Bitcoin read dropped
    /// every pending row it did not list (`full_view`), even after an address had failed.
    ///
    /// 2026-11-13 review: a pending row named in [`Fetched::missed`] on [`PENDING_MISS_MAX`]
    /// reads in a row (a listing reset the count) goes as `dropped`; an `unsupported` answer
    /// takes the pending rows and the coverage away with the section (they fed the balance
    /// card's "미확정 입금" line and hid the refresh banner before).
    pub fn apply(&mut self, fetched: Fetched) {
        // Backfill cannot change head coverage, pending checks or the automatic cursor.
        let historical = self.backfill == Backfill::Reading;
        // 2026-12-16: discard vanished shallow logs only inside a successful
        // re-read. A failed or partial scan says nothing about other blocks.
        if matches!(fetched.cursor, Cursor::Block { .. })
            && let Some((low, high)) = fetched.range
        {
            self.entries.retain(|r| {
                r.cached
                    || r.verified
                    || r.pending
                    || !r.block.is_some_and(|b| (low..=high).contains(&b))
                    || fetched.found.entries.iter().any(|new| new.key == r.key)
            });
        }
        // 2026-12-16: preserve backward progress unless a poll skipped
        // a range. Reopen even an exhausted cursor at that gap.
        if historical {
            self.progress = fetched
                .range
                .map(|(lo, hi)| (lo, hi, fetched.found.entries.len()));
            self.skipped = fetched.skipped;
            self.older = fetched.older;
            if matches!(self.older, Some(crate::received::Back::Time(_))) {
                self.empty_windows = if fetched.found.entries.is_empty() {
                    self.empty_windows.saturating_add(1)
                } else {
                    0
                };
                if self.empty_windows >= 3 {
                    self.older = None;
                }
            }
            self.backfill = if self.older.is_some() {
                Backfill::Ready
            } else {
                Backfill::End
            };
        } else {
            self.forward_boundary(fetched.older, fetched.gap);
        }
        self.loaded = true;
        self.error = None;
        self.note = fetched.note.or(fetched.unsupported.filter(|_| historical));
        if historical {
            self.merge(fetched.found);
            return;
        }
        if let Some(text) = fetched.unsupported {
            self.unsupported = Some(text);
            self.entries.retain(|entry| !entry.pending);
            self.covered.clear();
            self.misses.clear();
            self.page = self
                .page
                .min(self.confirmed_count().saturating_sub(1) / PAGE);
            return;
        }
        self.unsupported = None;
        self.limited = fetched.limited;
        self.cursor = fetched.cursor;
        self.covered = fetched.covered;
        let mut dropped = fetched.dropped;
        for key in fetched.missed {
            if !self
                .entries
                .iter()
                .any(|entry| entry.pending && entry.key == key)
            {
                continue;
            }
            let count = self.misses.entry(key.clone()).or_insert(0);
            *count = count.saturating_add(1);
            if *count >= PENDING_MISS_MAX {
                dropped.push(key);
            }
        }
        let removals = fetched
            .gone
            .into_iter()
            .map(|key| (key, true))
            .chain(dropped.into_iter().map(|key| (key, false)));
        for (key, definitive) in removals {
            self.misses.remove(&key);
            let before = self.entries.len();
            self.entries
                .retain(|entry| !(entry.pending && entry.key == key));
            if self.entries.len() == before {
                continue;
            }
            if self.gone_keys.len() < MAX_DUST_KEYS && !self.gone_keys.contains_key(&key) {
                self.gone_keys.insert(key, definitive);
                if definitive {
                    self.gone = self.gone.saturating_add(1);
                } else {
                    self.dropped = self.dropped.saturating_add(1);
                }
            }
        }
        self.merge(fetched.found);
    }

    fn forward_boundary(&mut self, older: Option<crate::received::Back>, gap: bool) {
        use crate::received::Back;
        let Some(mut boundary) = older else {
            return;
        };
        let skipped = match (&self.cursor, &mut boundary) {
            (Cursor::Block { next, .. }, Back::Block(first)) => *next < *first,
            (
                Cursor::Zec {
                    next: Some(next), ..
                },
                Back::Height(first),
            ) => *next < *first,
            (_, Back::Addresses(pages)) => {
                // Only new or disjoint heads supplied a continuation. Preserve
                // the other indices even when no longer in the current poll.
                if let Some(Back::Addresses(old)) = self.older.take() {
                    for page in old {
                        if !pages.iter().any(|p| p.index == page.index) {
                            pages.push(page);
                        }
                    }
                }
                pages.truncate(crate::received::btc::MAX_READ_ADDRESSES * 2);
                true
            }
            _ => gap,
        };
        if skipped || (self.backfill == Backfill::Ready && self.older.is_none()) {
            self.older = Some(boundary);
            self.backfill = Backfill::Ready;
        }
    }

    fn merge(&mut self, found: crate::received::Found) {
        for key in found.dust {
            if self.dust_keys.len() < MAX_DUST_KEYS && self.dust_keys.insert(key) {
                self.dust = self.dust.saturating_add(1);
            }
        }
        for mut entry in found.entries {
            // Listed again: its misses start over.
            self.misses.remove(&entry.key);
            // Back after all (another backend's mempool, or confirmed): off the count.
            match self.gone_keys.remove(&entry.key) {
                Some(true) => self.gone = self.gone.saturating_sub(1),
                Some(false) => self.dropped = self.dropped.saturating_sub(1),
                None => {}
            }
            match self.entries.iter_mut().find(|known| known.key == entry.key) {
                // A lagging or forked view never turns a confirmed row back (D32).
                Some(known) if !known.pending && entry.pending => {}
                Some(known) => {
                    if entry.pending {
                        for index in &known.via {
                            if !entry.via.contains(index) {
                                entry.via.push(*index);
                            }
                        }
                    }
                    if entry.block == known.block && entry.time_ms.is_none() {
                        entry.time_ms = known.time_ms;
                    }
                    *known = entry;
                }
                None => self.entries.push(entry),
            }
        }
        self.entries
            .sort_by_key(|entry| core::cmp::Reverse(entry.order()));
        self.entries.truncate(MAX_ENTRIES);
        self.page = self
            .page
            .min(self.confirmed_count().saturating_sub(1) / PAGE);
    }

    pub(crate) fn pending_count(&self) -> usize {
        self.entries.partition_point(|r| r.pending)
    }

    pub(crate) fn confirmed_count(&self) -> usize {
        self.entries.len().saturating_sub(self.pending_count())
    }

    fn shown_row(&self, row: usize) -> Option<&Incoming> {
        let pending = self.pending_count();
        if row < pending {
            self.entries.get(row)
        } else if self.collapsed {
            None
        } else {
            self.page_rows().get(row - pending)
        }
    }

    pub(crate) fn page_rows(&self) -> &[Incoming] {
        let start = self
            .pending_count()
            .saturating_add(self.page.saturating_mul(PAGE));
        self.entries
            .get(start..self.entries.len().min(start.saturating_add(PAGE)))
            .unwrap_or_default()
    }

    /// The sum of the pending rows' amounts (sats, zats) for the "미확정 입금" line next to the
    /// balance; `None` without pending rows. Display only: never part of a balance.
    #[must_use]
    pub fn pending_sum(&self) -> Option<u64> {
        let mut pending = self.entries.iter().filter(|entry| entry.pending).peekable();
        pending.peek()?;
        Some(
            pending
                .map(|entry| entry.amount_units)
                .fold(0, u64::saturating_add),
        )
    }

    /// Whether the list has `key` as a row or counted it as gone or dropped.
    #[must_use]
    pub fn knows(&self, key: &str) -> bool {
        self.gone_keys.contains_key(key) || self.entries.iter().any(|entry| entry.key == key)
    }

    /// The list's pending rows (what a read must resolve).
    #[must_use]
    pub fn pending_rows(&self) -> Vec<Incoming> {
        self.entries
            .iter()
            .filter(|entry| entry.pending)
            .cloned()
            .collect()
    }
}

/// The received-history state of the run.
#[derive(Debug, Default)]
pub struct ReceivedUi {
    /// Lists by key.
    pub lists: HashMap<ListKey, RecvList>,
    /// Job counter (stays monotonic across locks).
    pub(crate) job: u64,
    /// The tab of the last tick (a change reads the new tab's lists at once).
    pub(crate) last_tab: Option<Tab>,
    pub(super) dirty: bool,
    pub(super) save_after: u64,
    cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

/// A Zcash snapshot's unconfirmed outputs (`height: None`) summed per txid: those of others
/// (deposits, txid not in `own_txids`) and the sum of our own (journal) ones, our change.
#[must_use]
pub fn zec_unconfirmed(
    snapshot: &crate::zec::work::ZecSnapshot,
    own_txids: &[String],
) -> (Vec<(String, u64)>, u64) {
    let mut others: Vec<(String, u64)> = Vec::new();
    let mut own = 0_u64;
    for utxo in snapshot.utxos.iter().filter(|utxo| utxo.height.is_none()) {
        let txid = yw_core::zec::tx::txid_display(&utxo.outpoint.txid);
        if own_txids.contains(&txid) {
            own = own.saturating_add(utxo.value);
        } else if let Some(slot) = others.iter_mut().find(|(known, _)| *known == txid) {
            slot.1 = slot.1.saturating_add(utxo.value);
        } else {
            others.push((txid, utxo.value));
        }
    }
    (others, own)
}

/// When a list that had nothing to ask is looked at again (no request in between).
const RETRY_MS: u64 = 5_000;

impl Wallet {
    /// The chains whose activity cards the main screen shows now (by tab; the `HyperCore` card
    /// on the EVM tab while it is shown and open).
    #[must_use]
    pub fn received_shown(&self) -> Vec<RecvChain> {
        match self.meta.as_ref().map(|meta| meta.prefs.tab) {
            Some(Tab::Evm) if self.hc_visible() && self.hypercore.selected => vec![RecvChain::Hc],
            Some(Tab::Evm) => vec![RecvChain::Evm],
            Some(Tab::Sol) => vec![RecvChain::Sol],
            Some(Tab::Btc) => vec![RecvChain::Btc],
            Some(Tab::Zec) => vec![RecvChain::Zec],
            None => Vec::new(),
        }
    }

    /// The explorer network of `chain`'s current list (its `ListKey::network` text).
    #[must_use]
    pub(crate) fn received_explorer_net(
        &self,
        chain: RecvChain,
    ) -> Option<crate::explorer::ExplorerNet> {
        self.received_key(chain)
            .and_then(|key| crate::explorer::ExplorerNet::parse(&key.network))
    }

    /// The list `chain`'s card shows now: its network and selected account (`None` when the
    /// card has no usable account).
    #[must_use]
    pub fn received_key(&self, chain: RecvChain) -> Option<ListKey> {
        let key = |network: String, account: String| {
            Some(ListKey {
                chain,
                network,
                account,
            })
        };
        match chain {
            RecvChain::Evm => {
                let (account, ..) = self.selected_account()?;
                key(
                    NetworkId::Eip155(self.settings.evm_chain_id).to_string(),
                    account.to_lower_hex(),
                )
            }
            RecvChain::Hc => {
                if !self.hc_visible() {
                    return None;
                }
                let (account, ..) = self.selected_account()?;
                key(
                    format!("hypercore:{}", self.hc_network().as_str()),
                    account.to_lower_hex(),
                )
            }
            RecvChain::Sol => {
                let (_, _, account) = self.sol_selected()?;
                key(
                    crate::workers::journal::sol_network(self.sol_cluster()).to_string(),
                    account.to_base58(),
                )
            }
            RecvChain::Btc => {
                let ctx = self.btc_ctx();
                ctx.gate().ok()?;
                let first = ctx.btc_meta()?.address(BtcChain::Receive, 0).ok()?;
                key(
                    crate::btc::network_id(ctx.net()).to_string(),
                    first.as_str().to_owned(),
                )
            }
            RecvChain::Zec => {
                if !self.settings.zcash.enabled {
                    return None;
                }
                let account = self.zec_account()?;
                key(
                    NetworkId::Zcash(account.network).to_string(),
                    account.address(),
                )
            }
        }
    }

    /// The tokens the EVM read asks for: the token card's tokens the user did not hide.
    #[must_use]
    pub fn received_tokens(&self, chain_id: u64) -> Vec<TokenRef> {
        self.evm_token_rows(chain_id)
            .into_iter()
            .filter(|row| !self.evm_token_hidden(chain_id, &row.address))
            .map(|row| TokenRef {
                address: row.address,
                symbol: row.ticker,
                decimals: row.decimals,
            })
            .collect()
    }

    /// The chain part of a read of `chain`'s current list (`None`: no endpoint, no data yet).
    #[expect(clippy::too_many_lines, reason = "one arm per chain")]
    fn received_kind(&self, chain: RecvChain, user: bool) -> Option<JobKind> {
        match chain {
            RecvChain::Evm => {
                let chain_id = self.settings.evm_chain_id;
                let (owner, ..) = self.selected_account()?;
                Some(JobKind::Evm {
                    chain: Box::new(self.chain_job(chain_id).ok()?),
                    owner,
                    tokens: self.received_tokens(chain_id),
                    lang: self.settings.language,
                })
            }
            RecvChain::Sol => {
                let (_, _, owner) = self.sol_selected()?;
                Some(JobKind::Sol {
                    endpoint: self.sol_endpoint(self.sol_cluster()).ok()?,
                    owner,
                    lang: self.settings.language,
                })
            }
            RecvChain::Btc => {
                let pending = self.received_pending(chain);
                let rejected_before = self
                    .received_key(chain)
                    .and_then(|key| self.received.lists.get(&key))
                    .is_some_and(|list| list.cursor == Cursor::BtcRejected);
                let ctx = self.btc_ctx();
                ctx.gate().ok()?;
                let meta = ctx.btc_meta()?;
                let mut target = ctx.target().ok()?;
                target.meta_net = meta.network();
                let next = meta.receive_next();
                // 2026-11-13: the 받기 address and the newest issued one (a first deposit to a
                // new address shows before the refresh marks it used), the addresses the
                // refresh saw pending deposits on and those of the pending rows, then the
                // newest used ones. Before, only the newest 5 used addresses.
                let flagged: Vec<u32> = self
                    .btc
                    .pending_incoming_at
                    .iter()
                    .filter(|(chain, _)| *chain == BtcChain::Receive)
                    .map(|(_, index)| *index)
                    .collect();
                let via: Vec<u32> = pending
                    .iter()
                    .flat_map(|entry| entry.via.iter().copied())
                    .collect();
                let fetch = crate::received::btc::read_indices(
                    next,
                    meta.last_used_receive(),
                    meta.fixed_address() || meta.is_single(),
                    &flagged,
                    &via,
                );
                Some(JobKind::Btc {
                    target,
                    work: Box::new(crate::received::btc::BtcReceivedWork {
                        account: *meta.account(),
                        receive_count: next,
                        change_count: meta.change_next(),
                        fetch,
                        pending,
                        rejected_before,
                        chain: ctx.chain_input(),
                        trigger: if user {
                            crate::btc::Trigger::User
                        } else {
                            crate::btc::Trigger::Automatic
                        },
                        lang: ctx.lang,
                    }),
                })
            }
            RecvChain::Hc => {
                let (account, ..) = self.selected_account()?;
                let network = self.hc_network();
                Some(JobKind::Hc {
                    endpoint: crate::hypercore::HcEndpoint {
                        network,
                        api: self.settings.hypercore_api(network),
                        lang: self.settings.language,
                    },
                    account,
                    start_ms: self
                        .clock
                        .now_unix_ms()
                        .saturating_sub(crate::received::hc::FIRST_WINDOW_MS),
                })
            }
            RecvChain::Zec => {
                let account = self.zec_account()?;
                // The last chain-checked refresh of this network (its tip and outputs).
                let snapshot = self
                    .zec
                    .snapshot
                    .as_ref()
                    .filter(|(network, _)| *network == account.network)
                    .map(|(_, snapshot)| snapshot)?;
                let own_txids: Vec<String> = self
                    .zec_records()
                    .iter()
                    .map(|record| record.txid_hex().to_ascii_lowercase())
                    .collect();
                let indexer = self.settings.zcash.indexer;
                Some(JobKind::Zec(Box::new(
                    crate::received::zec::ZecReceivedWork {
                        network: account.network,
                        url: self.apikeys.rpc_url(NetworkId::Zcash(account.network))?,
                        indexer,
                        address: account.address(),
                        tip: snapshot.chain.tip,
                        script: account.script_pubkey(),
                        own_outpoints: snapshot
                            .utxos
                            .iter()
                            .map(|utxo| {
                                (
                                    yw_core::zec::tx::txid_display(&utxo.outpoint.txid),
                                    utxo.outpoint.index,
                                )
                            })
                            .collect(),
                        bb_pending: if indexer == crate::settings::ZecIndexer::BbRest {
                            zec_unconfirmed(snapshot, &own_txids).0
                        } else {
                            Vec::new()
                        },
                        own_txids,
                        pending: self.received_pending(chain),
                        confirmed: self
                            .received_key(chain)
                            .and_then(|key| self.received.lists.get(&key))
                            .map(|list| {
                                list.entries
                                    .iter()
                                    .filter(|entry| !entry.pending)
                                    .map(|entry| entry.key.clone())
                                    .collect()
                            })
                            .unwrap_or_default(),
                        user,
                        lang: self.settings.language,
                    },
                )))
            }
        }
    }

    /// The pending rows of `chain`'s current list (what the next read must resolve).
    fn received_pending(&self, chain: RecvChain) -> Vec<Incoming> {
        self.received_key(chain)
            .and_then(|key| self.received.lists.get(&key))
            .map(RecvList::pending_rows)
            .unwrap_or_default()
    }

    /// `chain`'s current list while the switch is on.
    #[must_use]
    pub(crate) fn received_list(&self, chain: RecvChain) -> Option<&RecvList> {
        if !self.settings.received_history {
            return None;
        }
        self.received_key(chain)
            .and_then(|key| self.received.lists.get(&key))
    }

    /// The pending sum of `chain`'s current list while the switch is on (`None`: off, no list or
    /// no pending row).
    #[must_use]
    pub fn received_pending_sum(&self, chain: RecvChain) -> Option<u64> {
        self.received_list(chain).and_then(RecvList::pending_sum)
    }

    fn received_assets(&self, key: &ListKey) -> Vec<String> {
        match NetworkId::parse(&key.network) {
            Some(NetworkId::Eip155(id)) => self
                .received_tokens(id)
                .iter()
                .map(|t| t.address.to_lower_hex())
                .collect(),
            Some(NetworkId::Solana(cluster)) => yw_core::sol::template::spl_entries(cluster.core())
                .map(|t| t.mint.to_base58())
                .filter(|mint| {
                    !self
                        .meta
                        .as_ref()
                        .is_some_and(|m| m.token_view.is_hidden(&key.network, mint))
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    fn received_prepare(&mut self, key: &ListKey) -> &mut RecvList {
        let tokens = if self.received.lists.contains_key(key) {
            Vec::new()
        } else {
            self.received_assets(key)
        };
        self.received
            .lists
            .entry(key.clone())
            .or_insert_with(|| RecvList {
                entries: self
                    .meta
                    .as_ref()
                    .map(|meta| {
                        meta.received_history
                            .rows(key, self.settings.language, &tokens)
                    })
                    .unwrap_or_default(),
                ..RecvList::default()
            })
    }

    /// Queues a read of `key` (its next automatic read is [`REFRESH_MS`] later either way).
    fn received_start(
        &mut self,
        chain: RecvChain,
        key: &ListKey,
        user: bool,
        now: u64,
        older: bool,
    ) {
        if !self.received.lists.contains_key(key) && !self.received_prepare(key).entries.is_empty()
        {
            // Show the sealed list even when offline or before the RPC answers.
            self.refresh();
        }
        let kind = self.received_kind(chain, user);
        let list = self.received_prepare(key);
        let cursor = if older {
            let Some(back) = list.older.clone() else {
                return;
            };
            Cursor::Older(back)
        } else {
            list.next_ms = now.saturating_add(REFRESH_MS);
            list.cursor.clone()
        };
        let Some(kind) = kind else {
            // Nothing to ask yet (no endpoint, Zcash before its first refresh): look again soon;
            // no request is made meanwhile.
            list.next_ms = now.saturating_add(RETRY_MS);
            return;
        };
        self.received.job = self.received.job.wrapping_add(1);
        let job = self.received.job;
        let sent = self.rpc(RpcJob::Received(Box::new(ReceivedJob {
            job,
            cancelled: self.received.cancelled.clone(),
            key: key.clone(),
            cursor,
            kind,
        })));
        if sent && let Some(list) = self.received.lists.get_mut(key) {
            list.busy = Some(job);
            if older {
                list.backfill = Backfill::Reading;
            }
        }
    }

    // 2026-12-16: coalesce record-only writes. Other meta saves include
    // the same pending changes. Lock/shutdown flush before the epoch changes.
    pub(super) fn received_flush(&mut self, now: u64, force: bool) {
        if self.received.dirty
            && (force || now >= self.received.save_after)
            && matches!(
                self.mode,
                AppMode::Unlocked {
                    alt_passphrase: false
                }
            )
        {
            self.save_meta();
        }
    }

    /// Main-timer part: the shown lists that are due (nothing at all while the switch is off).
    pub fn received_tick(&mut self, now: u64) {
        self.received_flush(now, false);
        if !self.settings.received_history
            || !matches!(self.mode, AppMode::Unlocked { .. })
            || self.screen != Screen::Main
            || self.main_hidden()
        {
            return;
        }
        let tab = self.meta.as_ref().map(|meta| meta.prefs.tab);
        let entered = tab != self.received.last_tab;
        self.received.last_tab = tab;
        for chain in self.received_shown() {
            let Some(key) = self.received_key(chain) else {
                continue;
            };
            let list = self.received.lists.get(&key);
            if list.is_some_and(|l| l.busy.is_some()) {
                continue;
            }
            if !entered && list.is_some_and(|l| now < l.next_ms) {
                continue;
            }
            if list.is_some_and(|l| l.unsupported.is_some()) {
                continue;
            }
            self.received_start(chain, &key, false, now, false);
        }
    }

    /// A card's `새로고침` (or the switch turned on): its list is read now (an unsupported one
    /// is tried again; Bitcoin as a user request, which runs during the 429 cooldown).
    pub(crate) fn received_now(&mut self, chain: RecvChain) {
        // Only for a card the main screen shows (S-HC's `새로고침` is not the card's).
        if !self.settings.received_history
            || !matches!(self.mode, AppMode::Unlocked { .. })
            || self.screen != Screen::Main
            || !self.received_shown().contains(&chain)
        {
            return;
        }
        let Some(key) = self.received_key(chain) else {
            return;
        };
        if let Some(list) = self.received.lists.get_mut(&key) {
            list.unsupported = None;
            if list.busy.is_some() {
                return;
            }
        }
        self.received_start(chain, &key, true, self.clock.now_ms(), false);
    }

    /// A read's answer (a stale job's is dropped).
    pub fn received_event(&mut self, event: ReceivedEvent) {
        let tokens = self.received_assets(&event.key);
        let Some(list) = self.received.lists.get_mut(&event.key) else {
            return;
        };
        if list.busy != Some(event.job) {
            return;
        }
        list.busy = None;
        match event.result {
            Ok(mut fetched) => {
                fetched
                    .found
                    .entries
                    .retain(|r| r.token.as_ref().is_none_or(|id| tokens.contains(id)));
                let removed = fetched.gone.len().saturating_add(fetched.dropped.len());
                list.apply(fetched);
                if matches!(
                    self.mode,
                    AppMode::Unlocked {
                        alt_passphrase: false
                    }
                ) && let Some(meta) = self.meta.as_mut()
                    && meta.received_history.update(&event.key, &list.entries)
                {
                    self.received.dirty = true;
                    self.received_flush(self.clock.now_ms(), false);
                }
                if removed > 0 {
                    crate::logging::info(
                        "app",
                        "received.apply",
                        &[
                            ("chain", crate::logging::Field::Word(event.key.chain.word())),
                            (
                                "gone",
                                crate::logging::Field::Num(
                                    u64::try_from(removed).unwrap_or(u64::MAX),
                                ),
                            ),
                        ],
                    );
                }
            }
            Err(text) => {
                if list.backfill == Backfill::Reading {
                    list.backfill = Backfill::Ready;
                }
                list.error = Some(text);
            }
        }
        self.refresh();
    }

    /// Lock: the lists go (the job counter stays, so a late answer matches nothing).
    pub fn received_lock(&mut self) {
        self.received
            .cancelled
            .store(true, std::sync::atomic::Ordering::Release);
        self.received = crate::wallet::app_received::ReceivedUi {
            job: self.received.job,
            ..crate::wallet::app_received::ReceivedUi::default()
        };
    }

    /// The switch, `더 보기`, `해시 복사` (2026-11-18, S3 C1: a `ReceivedPress`, the switch
    /// carrying its box's state; before, the control id and a read of the box here).
    pub(crate) fn on_received(&mut self, press: ReceivedPress) {
        match press {
            ReceivedPress::Toggle { chain, checked } => {
                let on = checked.unwrap_or(!self.settings.received_history);
                if on != self.settings.received_history {
                    let mut settings = self.settings.clone();
                    settings.received_history = on;
                    self.save_settings(settings, crate::settings::RECEIVED_HISTORY_KEY);
                    if self.settings.received_history {
                        self.received_now(chain);
                    } else {
                        self.received_flush(self.clock.now_ms(), true);
                        self.received_lock();
                    }
                    self.refresh();
                }
            }
            ReceivedPress::More(chain)
            | ReceivedPress::Previous(chain)
            | ReceivedPress::Next(chain)
            | ReceivedPress::Older(chain) => {
                if !self.settings.received_history
                    || !matches!(self.mode, AppMode::Unlocked { .. })
                    || self.screen != Screen::Main
                    || !self.received_shown().contains(&chain)
                {
                    return;
                }
                let Some(key) = self.received_key(chain) else {
                    return;
                };
                let list = self.received_prepare(&key);
                match press {
                    ReceivedPress::More(_) => list.collapsed = !list.collapsed,
                    ReceivedPress::Previous(_) => list.page = list.page.saturating_sub(1),
                    ReceivedPress::Next(_)
                        if list.page + 1 < list.confirmed_count().div_ceil(PAGE) =>
                    {
                        list.page += 1;
                    }
                    ReceivedPress::Older(_)
                        if !list.collapsed
                            && list.busy.is_none()
                            && list.older.is_some()
                            && list.entries.len() < MAX_ENTRIES =>
                    {
                        self.received_start(chain, &key, true, self.clock.now_ms(), true);
                    }
                    _ => return,
                }
                self.refresh();
            }
            ReceivedPress::CopyHash(chain, Row(row))
            | ReceivedPress::OpenExplorer(chain, Row(row)) => {
                let hash = self
                    .received_key(chain)
                    .and_then(|key| self.received.lists.get(&key))
                    .and_then(|list| list.shown_row(usize::from(row)))
                    .map(|entry| entry.hash.clone())
                    .filter(|hash| !hash.is_empty());
                // `해시 복사` (a click on the hash) or `탐색기에서 열기`.
                if let Some(hash) = hash {
                    if matches!(press, ReceivedPress::CopyHash(..)) {
                        self.copy_text(&hash);
                    } else if let Some(net) = self.received_explorer_net(chain) {
                        self.open_explorer_tx(net, &hash);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod history_tests {
    use super::*;
    use crate::received::{Back, Found};
    #[test]
    fn restore_then_refresh_and_page_past_a_gap() {
        let key = ListKey {
            chain: RecvChain::Evm,
            network: "eip155:1".into(),
            account: format!("0x{}", "ab".repeat(20)),
        };
        let row = |block: u64| Incoming {
            block: Some(block),
            verified: true,
            token: Some("contract".into()),
            key: format!("tx{block}:0"),
            hash: format!("tx{block}"),
            amount: "1".into(),
            symbol: "USDC".into(),
            ..Incoming::default()
        };
        let mut meta = crate::meta::Meta::default();
        meta.evm_accounts[0].address.clone_from(&key.account);
        meta.received_history.update(&key, &[row(1)]);
        let restored = crate::meta::parse(&meta.to_json()).unwrap().meta;
        let mut list = RecvList {
            entries: restored.received_history.rows(
                &key,
                yw_core::lang::Lang::En,
                &["contract".into()],
            ),
            ..RecvList::default()
        };
        let read = |first: u64| Fetched {
            older: Some(Back::Block(first)),
            cursor: Cursor::Block {
                next: first + 10,
                span: 10,
            },
            found: Found {
                entries: (first..first + 10).map(row).collect(),
                dust: Vec::new(),
            },
            ..Fetched::default()
        };
        list.apply(read(30));
        list.apply(read(40));
        assert_eq!(list.older, Some(Back::Block(30)));
        list.backfill = Backfill::Reading;
        list.apply(read(20));
        list.apply(read(40));
        assert_eq!(list.cursor, read(40).cursor);
        assert_eq!(list.older, Some(Back::Block(20)));
        assert_eq!(list.entries.len(), 31);
        list.page = 2;
        assert_eq!(list.page_rows().len(), 10);
        assert_eq!(list.page_rows()[0].block, Some(29));
        list.page = 3;
        assert_eq!(list.page_rows()[0].block, Some(1));
        assert!(list.page_rows()[0].cached);
    }

    #[test]
    fn empty_ranges_stop_after_three_ledger_windows_but_a_block_gap_reopens() {
        let mut list = RecvList::default();
        for end in [40, 30, 20] {
            list.backfill = Backfill::Reading;
            list.apply(Fetched {
                range: Some((end - 10, end - 1)),
                older: Some(Back::Time(end - 10)),
                ..Fetched::default()
            });
            assert_eq!(list.progress, Some((end - 10, end - 1, 0)));
            assert_eq!(list.older.is_none(), end == 20);
        }
        list.apply(Fetched {
            older: Some(Back::Time(100)),
            ..Fetched::default()
        });
        assert!(list.older.is_none());
        list.cursor = Cursor::Zec {
            next: Some(21),
            deltas: true,
            seen: vec![],
        };
        list.apply(Fetched {
            older: Some(Back::Height(100)),
            ..Fetched::default()
        });
        assert_eq!(list.older, Some(Back::Height(100)));
    }

    #[test]
    fn a_successful_rescan_removes_only_vanished_shallow_logs() {
        let mut list = RecvList {
            entries: (1..=3)
                .map(|n| Incoming {
                    key: n.to_string(),
                    block: Some(n),
                    verified: n == 2,
                    ..Incoming::default()
                })
                .collect(),
            ..RecvList::default()
        };
        list.apply(Fetched {
            range: Some((2, 3)),
            cursor: Cursor::Block { next: 4, span: 2 },
            ..Fetched::default()
        });
        assert_eq!(
            list.entries.iter().map(|r| r.block).collect::<Vec<_>>(),
            [Some(2), Some(1)]
        );
    }

    #[test]
    fn pending_is_outside_the_confirmed_page_and_gap_reopens_history() {
        let mut list = RecvList::default();
        list.apply(Fetched {
            cursor: Cursor::Block { next: 11, span: 10 },
            found: Found {
                entries: (0..13)
                    .map(|i| Incoming {
                        key: i.to_string(),
                        pending: i < 2,
                        ..Incoming::default()
                    })
                    .collect(),
                ..Found::default()
            },
            ..Fetched::default()
        });
        assert_eq!(list.page_rows().len(), PAGE);
        assert!(list.page_rows().iter().all(|r| !r.pending));
        list.page = 1;
        assert_eq!(list.page_rows().len(), 1);
        assert_eq!(list.shown_row(2), list.page_rows().first());
        list.collapsed = true;
        assert!(list.shown_row(1).unwrap().pending);
        assert!(list.shown_row(2).is_none());
        list.backfill = Backfill::End;
        list.apply(Fetched {
            cursor: Cursor::Block {
                next: 10001,
                span: 10,
            },
            older: Some(Back::Block(5001)),
            ..Fetched::default()
        });
        assert_eq!(list.older, Some(Back::Block(5001)));
    }
}
