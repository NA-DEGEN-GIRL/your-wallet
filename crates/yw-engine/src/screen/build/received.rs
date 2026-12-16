//! The received-history part of each chain's activity card (spec/04 §2.6, 2026-11-11): the
//! switch `받은 내역도 보기` (off by default, one setting for every chain) and, when on, the
//! sub-heading "받은 내역" with the address-poisoning help line, the rows (local time, "받음
//! {금액} {기호}", status, the sender — read only, grouped, never with a copy or select button,
//! with the exact address-book / own-account name or a look-alike warning tag — the hash on its
//! own line, a click copying it, with the ↗ `탐색기에서 열기` icon), and the muted count of hidden
//! dust transfers. One call per card:
//! [`Screen::received_items`].
//!
//! Unconfirmed rows (2026-11-13: Bitcoin and Zcash mempool, Solana `processed`): "미확정 · 받음
//! …", the status [`text::PENDING_STATUS`] and no sender until confirmed ([`text::PENDING_SENDER`]: a
//! look-alike payment can be replaced back to its sender for the fee only). Before, the status
//! read "상태: 대기 중 (아직 확인되지 않음)", the headline "시각 모름" and the sender was shown.
//!
//! 2026-11-24 (spec/15 §11.2, §11.4 S5-5): moved here from yw-app `ui/screens_received.rs` with the
//! bodies unchanged (`impl App` builders became `impl Screen<'_>`, yw-app paths engine paths); its
//! control ids stay there (`ui::screens_received::ids`).

use yw_core::evm::address::parse_address;
use yw_core::evm::display::format_address;
use yw_core::lang::Lang;
use yw_core::sol::SolAddress;

use super::Screen;
use crate::cmd::ReceivedPress;
use crate::received::{Incoming, RecvChain};
use crate::screen::Tone;
use crate::screen::model::{Ctl, Item};
use crate::screen::rows;

/// The received-history texts (spec/04 §2.6; English spec/14).
pub mod text {
    yw_core::texts! {
        /// The switch's label.
        RECEIVED_TOGGLE = "받은 내역 조회 켜기 (모든 체인)" / "Enable received history (all chains)";
        /// The EVM card's label while the whole `HyperCore` card is above it: that card has no
        /// switch of its own (2026-11-12).
        RECEIVED_TOGGLE_HC = "받은 내역 조회 켜기 (모든 체인 · HyperCore 포함)" / "Enable received history (all chains including HyperCore)";
        /// The help line at the top of the section (address poisoning).
        RECEIVED_HELP = "받은 내역은 참고용입니다. 여기의 주소를 복사해 보내지 마세요 — 보낼 주소는 주소록이나 상대에게 직접 받은 값을 쓰세요."
            / "The received history is for reference. Do not copy an address from here to send to — use your address book or an address you got directly from the other person.";
        /// The EVM line: native-coin deposits are not visible to standard RPC.
        EVM_NATIVE = "네이티브 코인 입금은 표시하지 않습니다 — 계정 카드의 '탐색기에서 주소 보기'로 확인하세요."
            / "Native coin deposits are not shown — check them with 'View address in explorer' on the account card.";
        /// The muted line of the hidden dust transfers.
        DUST(1) = "먼지 금액·0원 입금 {0}건은 숨겼습니다(주소 오염 대비)."
            / "{0} dust or zero-value deposits hidden (address poisoning).";
        /// The status line of an unconfirmed row (2026-11-13).
        PENDING_STATUS = "상태: 미확정 (0 확인) — 바뀌거나 취소될 수 있습니다"
            / "Status: unconfirmed (0 confirmations) — it may change or be cancelled";
        /// The sender line of an unconfirmed row (2026-11-13).
        PENDING_SENDER = "보낸 주소: 확인된 뒤 표시합니다" / "Sender: shown once confirmed";
        /// The Bitcoin and Zcash cards' line under the help line (2026-11-13).
        PENDING_HELP = "미확정 입금은 참고용입니다 — 확인(블록 1개) 전에는 잔액에 넣지 않고 보낼 때도 쓰지 않습니다."
            / "Unconfirmed deposits are for reference — until confirmed (1 block) they are not in the balance and are not spent.";
        /// The muted line of pending rows that went before confirming.
        GONE(1) = "확인되기 전에 사라진 미확정 입금 {0}건 — 다른 거래로 바뀌었거나 취소되었을 수 있습니다."
            / "{0} unconfirmed deposits disappeared before confirming — they may have been replaced or cancelled.";
        /// The muted line of pending rows removed without a definitive answer.
        DROPPED(1) = "상태를 확인할 수 없어 목록에서 뺀 미확정 입금 {0}건 — 탐색기에서 확인하세요."
            / "{0} unconfirmed deposits removed from the list because their status cannot be checked — check the explorer.";
        NAME_MINE(1) = " → 내 계정: {0}" / " → my account: {0}";
        NAME_BOOK(1) = " → 주소록: {0}" / " → address book: {0}";
        LOOK_ALIKE(1) = "주소 오염 의심 — {0}과 앞뒤가 같은 다른 주소"
            / "Possible address poisoning — a different address with the same start and end as {0}";
        WHOM_SENT = "보낸 내역의 주소" / "an address from your sent history";
        WHOM_MINE(1) = "내 계정 '{0}'" / "my account '{0}'";
        WHOM_BOOK(1) = "주소록 '{0}'" / "address book '{0}'";
        WHOM_QUOTED(1) = "'{0}'" / "'{0}'";
        WHEN_PENDING = "미확정" / "Unconfirmed";
        WHEN_BLOCK(1) = "블록 {0}" / "Block {0}";
        WHEN_UNKNOWN = "시각 모름" / "Time unknown";
        ROW(3) = "{0} · 받음 {1} {2}" / "{0} · Received {1} {2}";
        CONFIRMED_AT(1) = "상태: 확인됨 (블록 {0})" / "Status: confirmed (block {0})";
        CONFIRMED = "상태: 확인됨" / "Status: confirmed";
        SENDER(1) = "보낸 주소{0}" / "Sender{0}";
        NO_SENDER = "보낸 주소 -" / "Sender -";
        TITLE(1) = "받은 내역 · {0}" / "Received · {0}";
        NOT_LOADED = "받은 내역을 아직 불러오지 않았습니다." / "The received history is not loaded yet.";
        LOAD_FAILED(1) = "받은 내역을 불러오지 못했습니다: {0}" / "Could not load the received history: {0}";
        LOADING = "받은 내역을 불러오는 중…" / "Loading the received history…";
        EMPTY = "최근 받은 입금이 없습니다." / "No recent deposits.";
        OLDER = "이전 내역 더 불러오기" / "Load older history";
        BLOCK_RANGE(3) = "블록 {0}–{1}에서 입금 {2}건을 찾았습니다." / "Found {2} deposits in blocks {0}–{1}.";
        TIME_RANGE(3) = "{0}부터 {1}까지 입금 {2}건을 찾았습니다." / "Found {2} deposits from {0} to {1}.";
        SKIPPED(1) = "거래 정보를 가져오지 못해 서명 {0}건을 건너뛰었습니다." / "Skipped {0} signatures because transaction details were unavailable.";
        CACHED = "이전에 본 입금도 표시합니다. 최신 상태는 탐색기에서 확인하세요." / "Includes previously seen deposits. Check the explorer for their current status.";
    }
}

/// The muted line of the hidden dust transfers.
#[must_use]
pub fn dust_line(lang: Lang, count: usize) -> String {
    text::DUST.fill(lang, [&count.to_string()])
}
/// The muted line of pending rows that went before confirming.
#[must_use]
pub fn gone_line(lang: Lang, count: usize) -> String {
    text::GONE.fill(lang, [&count.to_string()])
}
/// The muted line of pending rows removed without a definitive answer.
#[must_use]
pub fn dropped_line(lang: Lang, count: usize) -> String {
    text::DROPPED.fill(lang, [&count.to_string()])
}

fn local_time(facts: &dyn crate::screen::facts::ScreenFacts, unix_ms: u64) -> String {
    let wall = facts.local_wall_ms(unix_ms);
    let text = crate::logging::format_utc(wall.unwrap_or(unix_ms));
    let short = text.get(..16).unwrap_or(&text).replace('T', " ");
    if wall.is_some() {
        short
    } else {
        format!("{short} UTC")
    }
}

/// How a sender relates to what the user knows: the exact name, or the look-alike warning.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SenderNote {
    /// `" → 주소록: {이름}"` / `" → 내 계정: {라벨}"` (exact matches only, in the app language).
    pub name: String,
    /// The warning tag when the sender imitates a known address (same ends, different middle).
    pub look_alike: Option<String>,
}

fn warning(lang: Lang, whom: &str) -> String {
    text::LOOK_ALIKE.fill(lang, [whom])
}

/// `" → 내 계정: …"` or `" → 주소록: …"`.
fn name_line(lang: Lang, mine: bool, name: &str) -> String {
    if mine {
        text::NAME_MINE.fill(lang, [name])
    } else {
        text::NAME_BOOK.fill(lang, [name])
    }
}

impl Screen<'_> {
    /// The sender lines' annotation (the family's known set, as the send forms use it).
    fn sender_note(&self, chain: RecvChain, from: &str) -> SenderNote {
        let lang = self.settings.language;
        match chain {
            RecvChain::Evm | RecvChain::Hc => {
                let Ok(address) = parse_address(from) else {
                    return SenderNote::default();
                };
                let known = self.known_addresses();
                let name = known
                    .iter()
                    .filter(|entry| entry.address == address && !entry.history)
                    .map(|entry| name_line(lang, entry.mine, &entry.name))
                    .next()
                    .unwrap_or_default();
                let look_alike = yw_core::evm::address::poisoning_look_alike(&known, &address).map(
                    |(entry, _)| {
                        warning(
                            lang,
                            &if entry.history {
                                text::WHOM_SENT.get(lang).to_owned()
                            } else if entry.mine {
                                text::WHOM_MINE.fill(lang, [&entry.name])
                            } else {
                                text::WHOM_BOOK.fill(lang, [&entry.name])
                            },
                        )
                    },
                );
                SenderNote { name, look_alike }
            }
            RecvChain::Sol => {
                use yw_core::sol::recipient::{KnownKind, is_lookalike};
                let Ok(address) = SolAddress::parse(from) else {
                    return SenderNote::default();
                };
                let known = self.sol_known();
                let own = |kind: &KnownKind| {
                    matches!(
                        kind,
                        KnownKind::Own { .. }
                            | KnownKind::OwnImported
                            | KnownKind::OwnHardware
                            | KnownKind::OwnMnemonic
                    )
                };
                let exact = known.iter().find(|entry| {
                    entry.address == address
                        && !matches!(entry.kind, KnownKind::Sent | KnownKind::History)
                });
                let name = exact.map_or_else(String::new, |entry| {
                    name_line(lang, own(&entry.kind), &entry.label)
                });
                let trusted = exact.is_some_and(|entry| {
                    own(&entry.kind) || matches!(entry.kind, KnownKind::Book { verified: true })
                });
                let look_alike = (!trusted)
                    .then(|| {
                        known
                            .iter()
                            .find(|entry| is_lookalike(&entry.address, &address))
                    })
                    .flatten()
                    .map(|entry| {
                        warning(
                            lang,
                            &match entry.kind {
                                KnownKind::Book { .. } => {
                                    text::WHOM_BOOK.fill(lang, [&entry.label])
                                }
                                KnownKind::Sent | KnownKind::History => {
                                    text::WHOM_SENT.get(lang).to_owned()
                                }
                                _ => text::WHOM_MINE.fill(lang, [&entry.label]),
                            },
                        )
                    });
                SenderNote { name, look_alike }
            }
            RecvChain::Btc => {
                use crate::wallet::app_btc::BtcKnownSource;
                let ctx = self.btc_ctx();
                let known = crate::wallet::app_btc::known_addresses_on(&ctx, ctx.net());
                let lower = from.to_ascii_lowercase();
                let name = known
                    .iter()
                    .filter(|entry| entry.address == lower)
                    .find_map(|entry| match &entry.source {
                        BtcKnownSource::Book { label, .. } => Some(name_line(lang, false, label)),
                        BtcKnownSource::Own { account } => Some(name_line(lang, true, account)),
                        BtcKnownSource::Sent => None,
                    })
                    .unwrap_or_default();
                let look_alike = crate::wallet::app_btc::btc_look_alike(&known, from)
                    .map(|(entry, _)| warning(lang, &text::WHOM_QUOTED.fill(lang, [&entry.name])));
                SenderNote { name, look_alike }
            }
            RecvChain::Zec => SenderNote::default(),
        }
    }

    /// The sender address in the chain's grouped display form (never copyable).
    fn sender_text(chain: RecvChain, from: &str) -> String {
        match chain {
            RecvChain::Evm | RecvChain::Hc => {
                parse_address(from).map_or_else(|_| from.to_owned(), |a| format_address(&a))
            }
            RecvChain::Sol => SolAddress::parse(from)
                .map_or_else(|_| from.to_owned(), |a| yw_core::sol::address::grouped(&a)),
            RecvChain::Btc | RecvChain::Zec => crate::text::grouped(from),
        }
    }

    fn received_row(&self, chain: RecvChain, row: usize, entry: &Incoming, items: &mut Vec<Item>) {
        let lang = self.settings.language;
        let when = entry.time_ms.map_or_else(
            || match entry.block {
                _ if entry.pending => text::WHEN_PENDING.get(lang).to_owned(),
                Some(block) => text::WHEN_BLOCK.fill(lang, [&block.to_string()]),
                None => text::WHEN_UNKNOWN.get(lang).to_owned(),
            },
            |unix_ms| local_time(&self.facts(), unix_ms),
        );
        items.push(Item::Text(
            text::ROW.fill(lang, [&when, &entry.amount, &entry.symbol]),
        ));
        items.push(Item::Help(match (entry.pending, entry.block) {
            (true, _) => text::PENDING_STATUS.get(lang).to_owned(),
            (false, Some(block)) if entry.time_ms.is_some() && chain != RecvChain::Sol => {
                text::CONFIRMED_AT.fill(lang, [&block.to_string()])
            }
            (false, _) => text::CONFIRMED.get(lang).to_owned(),
        }));
        match (&entry.from, entry.from_note) {
            // No sender before the first confirmation (address poisoning by replaceable 0-conf
            // payments; the confirmed row shows it with the look-alike check).
            (Some(_), _) if entry.pending => {
                items.push(Item::Help(text::PENDING_SENDER.get(lang).to_owned()));
            }
            (Some(from), _) => {
                let note = self.sender_note(chain, from);
                items.push(Item::Help(text::SENDER.fill(lang, [&note.name])));
                // Read only: no copy or select button (address poisoning).
                items.push(Item::Mono(Self::sender_text(chain, from)));
                if let Some(text) = note.look_alike {
                    items.push(Item::Pill(text, Tone::HighRisk));
                }
            }
            (None, Some(note)) => items.push(Item::Help(note.to_owned())),
            (None, None) => items.push(Item::Help(text::NO_SENDER.get(lang).to_owned())),
        }
        if entry.hash.is_empty() {
            return;
        }
        // The hash (public data) on its own line: a click copies it, `탐색기에서 열기` ↗
        // at its right end when the list's network has a transaction page (2026-11-11). The
        // sender above stays read-only.
        let hash_row = rows::row(row, rows::RECEIVED_ROWS);
        let explorer = hash_row
            .filter(|_| {
                self.received_explorer_net(chain)
                    .and_then(|net| self.explorer_tx_url(net, &entry.hash))
                    .is_some()
            })
            .map(|hash_row| {
                Ctl::icon(
                    ReceivedPress::OpenExplorer(chain, hash_row),
                    crate::screen::model::GLYPH_OPEN,
                    crate::screen::build::links::T_EXPLORER_OPEN.get(self.settings.language),
                )
            });
        crate::screen::build::links::push_hash_line(
            items,
            self.settings.language,
            hash_row.map(|hash_row| ReceivedPress::CopyHash(chain, hash_row).into()),
            &entry.hash,
            explorer.into_iter().collect(),
        );
    }

    /// The switch and, when on, the received section of `chain`'s activity card (spec/04 §2.6).
    #[expect(clippy::too_many_lines, reason = "the section top to bottom")]
    pub fn received_items(&self, chain: RecvChain, items: &mut Vec<Item>) {
        let lang = self.settings.language;
        let on = self.settings.received_history;
        items.push(Item::Rule);
        items.push(Item::Row(vec![Ctl::check(
            ReceivedPress::Toggle {
                chain,
                checked: None,
            },
            if chain == RecvChain::Hc {
                text::RECEIVED_TOGGLE_HC.get(lang)
            } else {
                text::RECEIVED_TOGGLE.get(lang)
            },
            on,
        )]));
        if !on {
            return;
        }
        let label = match chain {
            RecvChain::Evm | RecvChain::Hc => self
                .selected_account()
                .map(|(_, src, label)| self.evm_account_title(src, &label)),
            RecvChain::Sol => self
                .sol_selected()
                .map(|(id, label, _)| self.sol_title(id, &label)),
            RecvChain::Btc => Some(self.btc_active_label(&self.btc_ctx())),
            RecvChain::Zec => self.zec_account().map(|a| self.zec_source_name(a.source)),
        };
        let title = text::TITLE.fill(lang, [label.as_deref().unwrap_or("—")]);
        let list = self.received_list(chain);
        let open = list.is_none_or(|list| !list.collapsed);
        items.push(Item::Help(text::RECEIVED_HELP.get(lang).to_owned()));
        if chain == RecvChain::Evm {
            items.push(Item::Muted(text::EVM_NATIVE.get(lang).to_owned()));
        }
        if matches!(chain, RecvChain::Btc | RecvChain::Zec) {
            items.push(Item::Muted(text::PENDING_HELP.get(lang).to_owned()));
        }
        // 2026-12-16: keep the safety guidance and load warnings outside
        // the fold, even when no transfers are displayed.
        if let Some(list) = list {
            if let Some(error) = &list.error {
                items.push(Item::Banner(
                    text::LOAD_FAILED.fill(lang, [error]),
                    Tone::Warn,
                ));
            }
            if let Some((lo, hi, count)) = list.progress {
                let n = count.to_string();
                items.push(Item::Muted(if chain == RecvChain::Hc {
                    text::TIME_RANGE.fill(
                        lang,
                        [
                            &local_time(&self.facts(), lo),
                            &local_time(&self.facts(), hi),
                            &n,
                        ],
                    )
                } else {
                    text::BLOCK_RANGE.fill(lang, [&lo.to_string(), &hi.to_string(), &n])
                }));
            }
            if list.skipped > 0 {
                items.push(Item::Muted(
                    text::SKIPPED.fill(lang, [&list.skipped.to_string()]),
                ));
            }
            for (row, entry) in list.entries.iter().take(list.pending_count()).enumerate() {
                self.received_row(chain, row, entry, items);
                items.push(Item::Rule);
            }
            if list.gone > 0 {
                items.push(Item::Muted(gone_line(lang, list.gone)));
            }
            if list.dropped > 0 {
                items.push(Item::Muted(dropped_line(lang, list.dropped)));
            }
        }
        items.push(Item::Row(vec![Ctl::link(
            ReceivedPress::More(chain),
            &super::evm::heading(
                lang,
                &title,
                open,
                list.map_or(0, crate::wallet::app_received::RecvList::confirmed_count),
            ),
        )]));
        if !open {
            return;
        }
        let Some(list) = list else {
            items.push(Item::Muted(text::NOT_LOADED.get(lang).to_owned()));
            return;
        };
        if let Some(text) = list.unsupported {
            items.push(Item::Muted(text.to_owned()));
        }
        if let Some(text) = list.limited {
            items.push(Item::Muted(text.to_owned()));
        }
        if !list.loaded {
            items.push(Item::Muted(
                if list.busy.is_some() {
                    text::LOADING
                } else {
                    text::NOT_LOADED
                }
                .get(lang)
                .to_owned(),
            ));
        } else if list.entries.is_empty() {
            items.push(Item::Help(text::EMPTY.get(lang).to_owned()));
        }
        if let Some(note) = list.note {
            items.push(Item::Muted(note.to_owned()));
        }
        if list.dust > 0 {
            items.push(Item::Muted(dust_line(lang, list.dust)));
        }
        if list.page_rows().iter().any(|r| r.cached) {
            items.push(Item::Muted(text::CACHED.get(lang).to_owned()));
        }
        if list.confirmed_count() > 0 {
            items.push(super::evm::navigation(
                lang,
                list.page,
                list.confirmed_count(),
                ReceivedPress::Previous(chain).into(),
                ReceivedPress::Next(chain).into(),
            ));
        }
        for (row, entry) in list.page_rows().iter().enumerate() {
            if row > 0 {
                items.push(Item::Rule);
            }
            self.received_row(chain, list.pending_count() + row, entry, items);
        }
        if list.older.is_some()
            && list.entries.len() < crate::received::MAX_ENTRIES
            && list.unsupported.is_none()
        {
            items.push(Item::Row(vec![
                Ctl::button(ReceivedPress::Older(chain), text::OLDER.get(lang))
                    .enabled(list.busy.is_none()),
            ]));
        }
    }
}
