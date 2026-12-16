//! EVM screen contents (M4, spec/04 §2.6–§2.8, §2.10, §2.11, §2.16, §2.17): the S10 network,
//! balance, token and activity sections, S11 send, S12 receive, S14 address book, S16 token add,
//! the S15 `EVM 체인` section with fee caps, S17 chain add/edit and their confirmation texts.
//!
//! 2026-11-24 (spec/15 §11.2, §11.4 S5-5): moved here from yw-app `ui/screens_evm.rs` with the
//! bodies unchanged (`impl App` builders became `impl Screen<'_>`, yw-app paths engine paths); its
//! control ids stay there (`ui::screens_evm::ids`).

use yw_core::evm::address::{Address, parse_address};
use yw_core::evm::amount::{U256, format_amount, format_units};
use yw_core::evm::chain::{HYPEREVM_MAINNET, SEPOLIA, builtin_chain};
use yw_core::evm::display::format_address;
use yw_core::lang::Lang;

use super::Screen;
use crate::badge::Badge;
use crate::badge::custom_chain_badge;
use crate::cmd::{
    ChainRowAction, CorePress, EvmActivityAction, EvmPress, ExplorerPress, LinksPress, Row,
};
use crate::errors::ErrorCode;
use crate::flow::evm::MismatchKind;
use crate::form::{CredField, EditField};
use crate::logging::format_utc;
use crate::meta::BookChain;
use crate::network::NetworkId;
use crate::screen::Tone;
use crate::screen::facts::{PipeStatus, ScreenFacts};
use crate::screen::model::{Ctl, Item};
use crate::screen::qr::text::RECEIVE_SHARED_ADDRESS_NOTE;
use crate::screen::rows;
use crate::screen::{ActivityRowView, EvmQrKind};
use crate::token_view::RowPlace;
use crate::wallet::AppMode;
use crate::wallet::app_book::{BookTarget, PromptPlace};
use crate::wallet::app_evm::{SendAsset, hash_text};
use crate::wallet::app_tokens::EvmTokenRow;

pub mod text;

/// The S15 `EVM 체인` add note and button (spec/04 §2.11): any other L1/L2 is a user chain.
fn chain_add_row(lang: Lang, items: &mut Vec<Item>) {
    items.push(Item::Help(text::CHAIN_ADD_HELP.get(lang).to_owned()));
    items.push(Item::Row(vec![Ctl::button(
        EvmPress::ChainAdd,
        text::CHAIN_ADD.get(lang),
    )]));
}

/// `YYYY-MM-DD HH:MM` in local time (spec/04 §2.6); UTC with a suffix if the conversion fails.
fn format_local(facts: &dyn ScreenFacts, unix_ms: u64) -> String {
    let wall = facts.local_wall_ms(unix_ms);
    let text = format_utc(wall.unwrap_or(unix_ms));
    let short = text.get(..16).unwrap_or(&text).replace('T', " ");
    if wall.is_some() {
        short
    } else {
        format!("{short} UTC")
    }
}

impl Screen<'_> {
    /// The heading line of an activity row's recipient (2026-11-08, like Solana and Zcash):
    /// "받는 주소" with, display only, the address-book or own-account name. The address follows
    /// on its own copy line (2026-11-11: sent rows come only from the wallet's own signed
    /// journal, so their recipient may be copied; the received history's senders never are).
    fn recipient_items(&self, address: &Address, items: &mut Vec<Item>) {
        let lang = self.settings.language;
        let lower = address.to_lower_hex();
        let name = self
            .meta
            .as_ref()
            .and_then(|meta| {
                meta.contacts(BookChain::Evm)
                    .into_iter()
                    .find(|contact| contact.address == lower)
            })
            .map(|contact| text::TO_BOOK.fill(lang, [&contact.label]))
            .or_else(|| {
                self.account_rows()
                    .into_iter()
                    .find(|(_, _, shown, _)| shown.eq_ignore_ascii_case(&lower))
                    .map(|(pref, label, _, _)| {
                        text::TO_MINE.fill(lang, [&self.evm_pref_title(pref, &label)])
                    })
            })
            .unwrap_or_default();
        items.push(Item::Help(text::RECIPIENT.fill(lang, [&name])));
    }
}

/// The status-line text (spec/04 §2.6) in `lang`. 2026-11-21 (S4 W1): the pipe facts come from
/// the shell's `pipe` (before, from `browser`, which held them). The dispatcher and the pipe end
/// are attached together; a dispatcher with no pipe end (tests) reads E-PIPE-001, as a
/// dispatcher with no server and no recorded failure did before. 2026-11-22 (S4d E0c): moved
/// from `app_browser::status_text` (render code: it reads the shell's `PipeHost`).
/// 2026-11-24 (spec/15 §11.4 S5-3): the pipe facts are the shell's answer
/// [`ScreenFacts::pipe`] (before, the `PipeHost` itself; no `PipeHost` read as no server and no
/// recorded failure, as the default [`PipeStatus`] does).
#[must_use]
pub fn browser_status_text(
    lang: yw_core::lang::Lang,
    browser: Option<&crate::wallet::app_browser::BrowserUi>,
    pipe: PipeStatus,
) -> String {
    match (browser, pipe) {
        (Some(browser), pipe) if pipe.server => match browser.connections {
            0 => crate::wallet::app_browser::text::STATUS_NONE
                .get(lang)
                .to_owned(),
            count => {
                crate::wallet::app_browser::text::STATUS_CONNECTED.fill(lang, [&count.to_string()])
            }
        },
        (Some(_), pipe) => crate::wallet::app_browser::text::STATUS_UNAVAILABLE
            .fill(lang, [pipe.error.unwrap_or(ErrorCode::Pipe001).code()]),
        (None, _) => crate::wallet::app_browser::text::STATUS_UNAVAILABLE
            .fill(lang, [ErrorCode::Pipe001.code()]),
    }
}

impl Screen<'_> {
    /// The S10 status line (spec/04 §2.6). 2026-11-28 (A3-5b, spec/15 §18 49): its browser half
    /// only with the `browser_extension` flag (Windows: always, the line as before); without it
    /// the line is the RPC half (`RPC: …`, `RPC: 차단 …`) and nothing when that half is the band
    /// above (`None`), so Android shows no E-PIPE-001 (its browser line comes with A4).
    #[must_use]
    pub fn evm_status_line(&self) -> Option<String> {
        let chain_id = self.settings.evm_chain_id;
        let network = NetworkId::Eip155(chain_id);
        let lang = self.settings.language;
        let browser = self
            .facts()
            .flags()
            .browser_extension
            .then(|| browser_status_text(lang, self.browser.as_ref(), self.facts().pipe()));
        let rpc = if !self.apikeys.has(crate::apikeys::KeyName::Rpc(network)) {
            text::RPC_NO_ADDRESS.get(lang)
        } else if let Some(kind) = self.evm.blocked(chain_id) {
            return Some(match browser {
                Some(browser) => text::RPC_BLOCKED.fill(lang, [kind.code().code(), &browser]),
                None => text::RPC_BLOCKED_ALONE.fill(lang, [kind.code().code()]),
            });
        } else if self
            .evm
            .balances
            .get(&chain_id)
            .is_some_and(|state| state.error.is_some())
        {
            // A failed read is the band right above (`evm_balance_failure`, name and code):
            // not said again here (2026-11-12; "오류 E-RPC-003 · 인증 거부" before).
            return browser;
        } else if self.evm.chain_checks.contains_key(&chain_id) {
            text::CONNECTED.get(lang)
        } else {
            text::UNCHECKED.get(lang)
        };
        Some(match browser {
            Some(browser) => format!("RPC: {rpc}   ·   {browser}"),
            None => format!("RPC: {rpc}"),
        })
    }
}

impl Screen<'_> {
    /// The S10 network drop-down's text of a chain (2026-11-11): [`Wallet::network_label`] with
    /// `(메인넷)` after a built-in mainnet whose name does not say so (`Arbitrum One (메인넷)`;
    /// `Sepolia 테스트넷` and `Ethereum 메인넷` already do; user chains carry no such flag).
    #[must_use]
    pub fn network_choice_label(&self, chain_id: u64) -> String {
        let lang = self.settings.language;
        let name = self.network_name(NetworkId::Eip155(chain_id));
        let label = self.network_label(chain_id);
        if yw_core::evm::chain::is_builtin_mainnet(chain_id)
            && !name.contains(text::MAINNET_WORD.get(lang))
        {
            label.replacen(&name, &text::MAINNET_SUFFIX.fill(lang, [&name]), 1)
        } else {
            label
        }
    }

    /// The badge of an EVM chain (user chains: from their name).
    #[must_use]
    pub fn evm_badge(&self, chain_id: u64) -> Badge {
        Badge::evm(chain_id, &self.network_name(NetworkId::Eip155(chain_id)))
    }

    /// The blocked-chain banner and the journal banner of S10.
    pub fn evm_banners(&self, items: &mut Vec<Item>) {
        let chain_id = self.settings.evm_chain_id;
        let lang = self.settings.language;
        if let Some(kind) = self.evm.blocked(chain_id) {
            items.push(Item::Banner(kind.code().text_in(lang), Tone::Blocked));
            if matches!(kind, MismatchKind::PinnedGenesis { .. }) {
                items.push(Item::Row(vec![Ctl::primary(
                    EvmPress::RepinSettings,
                    text::REPIN_IN_SETTINGS.get(lang),
                )]));
            }
        }
        if self.evm.journal_damaged() {
            items.push(Item::Banner(
                crate::wallet::app_evm::text::JOURNAL_CORRUPT
                    .get(lang)
                    .to_owned(),
                Tone::Blocked,
            ));
        }
    }

    /// The network card's band of a failed balance read (2026-11-10, spec/04 §2.6; one line
    /// since 2026-11-12): the failure's short name and code (no URL or host, §1.9), `RPC 테스트`
    /// (its answer — the code's whole §7 text — in the same card as the three-state band of
    /// settings) and `RPC 설정`. Not for a network without an address (U17) or a blocked
    /// chain: those keep their own lines.
    pub fn evm_balance_failure(&self, items: &mut Vec<Item>) {
        let chain_id = self.settings.evm_chain_id;
        let network = NetworkId::Eip155(chain_id);
        let Some(state) = self.evm.balances.get(&chain_id) else {
            return;
        };
        let Some(code) = state.error else {
            return;
        };
        if self.evm.blocked(chain_id).is_some()
            || !self.apikeys.has(crate::apikeys::KeyName::Rpc(network))
        {
            return;
        }
        items.push(Item::Banner(
            crate::screen::build::core::balance_failure_text(self.settings.language, code),
            Tone::Danger,
        ));
        self.rpc_failure_buttons(network, CorePress::EvmRpcTest, CorePress::EvmRpcRow, items);
    }

    /// The two buttons under a network card's failure band, and the answer of its test.
    pub(crate) fn rpc_failure_buttons(
        &self,
        network: NetworkId,
        test: CorePress,
        open: CorePress,
        items: &mut Vec<Item>,
    ) {
        let testing =
            self.rpc_tests.running == Some(network) || self.rpc_tests.waiting.contains(&network);
        let lang = self.settings.language;
        items.push(Item::Row(vec![
            Ctl::button(test, text::RPC_TEST.get(lang))
                .compact()
                .enabled(!testing),
            Ctl::button(open, text::RPC_SETTINGS.get(lang)).compact(),
        ]));
        if let Some((_, message, state)) = self.rpc_messages.iter().find(|(id, ..)| *id == network)
        {
            items.push(Item::Banner(message.clone(), state.tone()));
        }
    }

    /// The account name, with its recovery phrase when the wallet has several
    /// (`계정 1  [복구 단어 2]`, 2026-11-10: two `계정 1` could not be told apart on the
    /// selected-account card, S11, S12 and in the activity).
    #[must_use]
    pub fn evm_account_title(&self, source: yw_core::vault::EvmKeySource, label: &str) -> String {
        match source {
            yw_core::vault::EvmKeySource::Derived(_) => self.mnemonic_tagged(label, None),
            yw_core::vault::EvmKeySource::Mnemonic(id, _) => {
                self.mnemonic_tagged(label, Some(*id.as_bytes()))
            }
            yw_core::vault::EvmKeySource::Raw(_) | yw_core::vault::EvmKeySource::Hardware(_) => {
                label.to_owned()
            }
        }
    }

    /// The path line of an EVM account: `{복구 단어} · m/44'/60'/0'/0/{i}` (the first phrase's
    /// accounts too while the wallet has several), `가져온 개인키` or `YubiKey · …`.
    #[must_use]
    pub fn evm_path_text(&self, source: yw_core::vault::EvmKeySource) -> String {
        match source {
            yw_core::vault::EvmKeySource::Derived(index) => match self
                .several_mnemonics()
                .then(|| self.primary_mnemonic_label())
                .flatten()
            {
                Some(name) => format!("{name} · m/44'/60'/0'/0/{}", index.get()),
                None => format!("m/44'/60'/0'/0/{}", index.get()),
            },
            yw_core::vault::EvmKeySource::Mnemonic(id, index) => format!(
                "{} · m/44'/60'/0'/0/{}",
                self.mnemonic_label(id),
                index.get()
            ),
            yw_core::vault::EvmKeySource::Raw(_) => {
                text::IMPORTED_KEY.get(self.settings.language).to_owned()
            }
            yw_core::vault::EvmKeySource::Hardware(index) => format!(
                "YubiKey · {}",
                yw_core::yubikey::plan::KeyRole::Evm { index, btc: None }
                    .path_text_in(self.settings.language)
            ),
        }
    }

    /// Balance text of an account (muted handled by the caller).
    #[must_use]
    pub fn balance_text(&self, address: &str) -> Option<String> {
        let chain_id = self.settings.evm_chain_id;
        let address = parse_address(address).ok()?;
        let balance = self.native_balance(chain_id, &address)?;
        let state = self.evm.balances.get(&chain_id)?;
        let block = state.snapshot.as_ref()?.block;
        let lang = self.settings.language;
        let mut line = text::BALANCE_AT_BLOCK.fill(
            lang,
            [&self.native_text(chain_id, &balance), &block.to_string()],
        );
        if let Some(code) = state.error {
            line.push_str(&text::REFRESH_FAILED.fill(lang, [code.code()]));
        }
        Some(line)
    }

    fn external_button(&self, items: &mut Vec<Item>) {
        if let Some(key) = self.external_target() {
            let label = if self.evm.records().iter().any(|record| {
                record.key() == key && record.role == yw_core::journal::evm::Role::ExternalCancel
            }) {
                text::RETRY_EXTERNAL
            } else {
                text::CANCEL_EXTERNAL
            };
            items.push(Item::Row(vec![Ctl::button(
                EvmPress::CancelExternal,
                label.get(self.settings.language),
            )]));
        }
    }

    /// Tokens and activity sections of S10.
    #[expect(
        clippy::too_many_lines,
        reason = "the activity rows with their lines and buttons"
    )]
    pub fn evm_main_sections(&self, items: &mut Vec<Item>) {
        let chain_id = self.settings.evm_chain_id;
        let lang = self.settings.language;
        self.external_button(items);
        self.evm_token_card(items, chain_id);
        items.push(Item::CardStart(None));
        let rows = self.activity_rows();
        if rows.is_empty()
            && self.activity_pages[usize::from(crate::received::RecvChain::Evm.slot())].is_some()
        {
            // One line (2026-11-12): the title says these are sent ones, and the switch for
            // received ones is right below.
            items.push(Item::Help(text::SENT_NONE.get(lang).to_owned()));
        }
        let mut history = History::new(
            self.activity_pages[usize::from(crate::received::RecvChain::Evm.slot())],
            rows.iter().filter(|r| r.open.is_none()).count(),
        );
        let mut shown: Vec<(usize, ActivityRowView)> = rows.into_iter().enumerate().collect();
        shown.sort_by_key(|(_, row)| row.open.is_none());
        let count = shown.len();
        let mut prompt_drawn = false;
        for (position, (index, row)) in shown.into_iter().enumerate() {
            if !history.shows(row.open.is_some(), items.len()) {
                continue;
            }
            let act = |action| EvmPress::Activity(Row(u16::try_from(index).unwrap_or(0)), action);
            // The status at the end of the first line (2026-11-12: a line of its own before).
            // 2026-11-22 (S4d E0c): the local time is formatted here, not in `activity_rows`.
            items.push(Item::Text(format!(
                "{} · {} · {}",
                format_local(&self.facts(), row.time_unix_ms),
                row.head,
                row.status
            )));
            // 2026-11-11: the recipient whole (ends emphasized) and the hash on lines of their
            // own; a click copies either (the wallet's own signed journal — the received
            // history's senders never are), the explorer and address-book actions are icons
            // at the right end of their line.
            let counterparty = row.counterparty.map(Address::to_lower_hex);
            if let Some(address) = &row.counterparty {
                let save = counterparty
                    .as_ref()
                    .filter(|lower| self.offer_save(BookChain::Evm, lower))
                    .map(|_| {
                        crate::screen::build::links::save_icon(
                            self.settings.language,
                            act(EvmActivityAction::SaveAddress),
                        )
                    });
                self.recipient_items(address, items);
                crate::screen::build::links::push_address_line(
                    items,
                    self.settings.language,
                    rows::row(index, rows::EVM_TO).map(|row| LinksPress::EvmTo(row).into()),
                    &address.to_checksum(),
                    crate::screen::address::AddressKind::Evm,
                    save.into_iter().collect(),
                );
            }
            // The chain's transaction page (2026-11-11: the templates of the S15 card "블록
            // 탐색기" — built-in, the user chain's `explorer`, or the user's override).
            crate::screen::build::links::push_hash_line(
                items,
                self.settings.language,
                Some(act(EvmActivityAction::CopyHash).into()),
                &row.hash,
                self.explorer_tx_icons(
                    NetworkId::Eip155(chain_id),
                    &row.hash,
                    Some((
                        act(EvmActivityAction::OpenExplorer).into(),
                        act(EvmActivityAction::CopyExplorerLink).into(),
                    )),
                ),
            );
            let mut buttons = Vec::new();
            if let Some(key) = row.open {
                if !self.evm.records().iter().any(|r| {
                    r.key() == key
                        && !r.is_terminal()
                        && r.role == yw_core::journal::evm::Role::ExternalCancel
                }) {
                    // Replace-by-fee has one name on every chain (Bitcoin's `수수료 올리기`).
                    buttons.push(Ctl::button(
                        act(EvmActivityAction::SpeedUp),
                        text::SPEED_UP.get(lang),
                    ));
                    buttons.push(Ctl::button(
                        act(EvmActivityAction::Cancel),
                        text::CANCEL_TX.get(lang),
                    ));
                }
                if row.manual {
                    buttons.push(Ctl::button(
                        act(EvmActivityAction::Resend),
                        text::RESEND.get(lang),
                    ));
                }
                buttons.push(Ctl::danger(
                    act(EvmActivityAction::Discard),
                    text::DISCARD.get(lang),
                ));
            }
            if !buttons.is_empty() {
                items.push(Item::Row(buttons));
            }
            if let Some(address) = &counterparty
                && !prompt_drawn
            {
                prompt_drawn =
                    self.prompt_items(PromptPlace::Activity, BookChain::Evm, address, items);
            }
            if position.saturating_add(1) < count {
                items.push(Item::Rule);
            }
        }
        history.finish(lang, text::SENT_TITLE.get(lang), items);
        self.received_items(crate::received::RecvChain::Evm, items);
        items.push(Item::CardEnd);
    }

    /// The S10 EVM "토큰" card (spec/04 §2.6): shown rows with `숨기기` (and `삭제` for user
    /// tokens), then one footer row (2026-11-12) — `토큰 추가`, `잔액 0 숨기기` with the count
    /// it hides, and `숨긴 토큰 n개 ▸` listing the hidden rows dimmed with `다시 보이기`.
    fn evm_token_card(&self, items: &mut Vec<Item>, chain_id: u64) {
        let lang = self.settings.language;
        items.push(Item::CardStart(Some(
            text::TOKENS_TITLE.get(lang).to_owned(),
        )));
        let rows = self.evm_token_rows(chain_id);
        let shown: Vec<&EvmTokenRow> = rows
            .iter()
            .filter(|row| row.place == RowPlace::Shown)
            .collect();
        let hidden: Vec<&EvmTokenRow> = rows
            .iter()
            .filter(|row| row.place == RowPlace::Hidden)
            .collect();
        let zero = rows
            .iter()
            .filter(|row| row.place == RowPlace::ZeroHidden)
            .count();
        if rows.is_empty() {
            items.push(Item::Help(text::TOKENS_NONE.get(lang).to_owned()));
        } else if shown.is_empty() && zero > 0 {
            items.push(Item::Help(
                text::ZERO_HIDDEN.fill(lang, [&zero.to_string()]),
            ));
        } else if shown.is_empty() {
            items.push(Item::Help(text::TOKENS_NONE_SHOWN.get(lang).to_owned()));
        }
        let can_send = matches!(self.mode, AppMode::Unlocked { .. })
            && self
                .apikeys
                .has(crate::apikeys::KeyName::Rpc(NetworkId::Eip155(chain_id)));
        if !can_send && !shown.is_empty() {
            items.push(self.token_send_help());
        }
        for (position, row) in shown.into_iter().enumerate() {
            if position > 0 {
                items.push(Item::Rule);
            }
            Self::evm_token_row(lang, items, row, false, can_send);
        }
        // The footer in one row (2026-11-12; four stacked lines before): the action first,
        // the count of tucked-away zero rows in the check box's label, the hidden rows' link.
        let mut footer =
            vec![Ctl::button(EvmPress::TokenOpen, text::TOKEN_ADD.get(lang)).compact()];
        if !rows.is_empty() {
            items.push(Item::Rule);
            footer.push(Ctl::check(
                EvmPress::TokenHideZero(None),
                &if zero > 0 {
                    text::HIDE_ZERO_COUNT.fill(lang, [&zero.to_string()])
                } else {
                    text::HIDE_ZERO.get(lang).to_owned()
                },
                self.evm_hide_zero(),
            ));
        }
        let open = self.evm.show_hidden_tokens && !hidden.is_empty();
        if !hidden.is_empty() {
            let count = hidden.len();
            footer.push(Ctl::link(
                EvmPress::TokenHiddenToggle,
                &if open {
                    text::HIDDEN_FOLD_COUNT
                } else {
                    text::HIDDEN_SHOW_COUNT
                }
                .fill(lang, [&count.to_string()]),
            ));
        }
        items.push(Item::Row(footer));
        if open {
            items.push(Item::Help(text::TOKEN_HIDDEN_NOTE.get(lang).to_owned()));
            for (position, row) in hidden.into_iter().enumerate() {
                if position > 0 {
                    items.push(Item::Rule);
                }
                Self::evm_token_row(lang, items, row, true, false);
            }
        }
        items.push(Item::CardEnd);
    }

    /// One token row (2026-11-11, a list a person can scan): the symbol bold with the token's
    /// name small and muted after it, the balance (amount and symbol only) right-aligned; under
    /// it the whole contract without spaces (its ends emphasized like the account card's
    /// address; a click copies it, checksum case) and, at the right end of that line, small
    /// actions — `보내기` (a visible row with a balance, like the Solana token card) and
    /// `숨기기`/`다시 보이기`; user tokens also `삭제`. Hidden rows are muted, their note ending
    /// in `숨김`.
    fn evm_token_row(
        lang: Lang,
        items: &mut Vec<Item>,
        row: &EvmTokenRow,
        hidden: bool,
        can_send: bool,
    ) {
        let balance = row.balance.map_or_else(
            || text::BALANCE_UNKNOWN.get(lang).to_owned(),
            |value| format_units(&value, row.decimals),
        );
        let note = match (row.name.is_empty(), hidden) {
            (true, false) => String::new(),
            (true, true) => text::HIDDEN.get(lang).to_owned(),
            (false, false) => row.name.clone(),
            (false, true) => text::NAME_HIDDEN.fill(lang, [&row.name]),
        };
        items.push(Item::ListRow {
            title: row.ticker.clone(),
            note,
            value: balance,
            dim: hidden,
        });
        if can_send && row.balance.is_none_or(|value| value.is_zero()) {
            let why = if row.balance.is_none() {
                super::core::text::TOKEN_REFRESH
            } else {
                super::core::text::TOKEN_ZERO
            };
            items.push(Item::Help(why.get(lang).to_owned()));
        }
        let offset = u16::try_from(row.index).ok();
        let mut buttons = Vec::new();
        if !hidden && let Some(offset) = offset.filter(|offset| *offset < rows::EVM_TOKEN_SENDS) {
            buttons.push(
                Ctl::link(EvmPress::TokenSend(Row(offset)), text::SEND.get(lang))
                    .compact()
                    .enabled(can_send && row.balance.is_some_and(|value| !value.is_zero())),
            );
        }
        let token_row = rows::row(row.index, rows::EVM_TOKEN_ROWS);
        if let Some(token_row) = token_row {
            buttons.push(
                Ctl::link(
                    EvmPress::TokenToggleHidden(token_row),
                    if hidden {
                        text::UNHIDE.get(lang)
                    } else {
                        text::HIDE.get(lang)
                    },
                )
                .compact(),
            );
        }
        if !row.registered
            && let Some(token_row) = token_row
        {
            buttons.push(
                Ctl::danger(EvmPress::TokenDelete(token_row), text::DELETE.get(lang)).compact(),
            );
        }
        crate::screen::build::links::push_address_line(
            items,
            lang,
            offset
                .filter(|offset| *offset < rows::EVM_TOKEN_COPIES)
                .map(|offset| EvmPress::TokenCopy(Row(offset)).into()),
            &row.address.to_checksum(),
            crate::screen::address::AddressKind::Evm,
            buttons,
        );
    }

    /// The explorer base URL: the user chain's, else the built-in chain's (spec/03 §1.1).
    #[must_use]
    pub fn explorer(&self, chain_id: u64) -> Option<String> {
        self.settings
            .evm_chains
            .iter()
            .find(|def| def.chain_id == chain_id)
            .and_then(|def| def.explorer.clone())
            .or_else(|| builtin_chain(chain_id).and_then(|chain| chain.explorer))
    }

    /// The S11 token radios `(visible, hidden)`: every token of the chain (zero balances
    /// included), the ones the user hid apart. Radio ids follow the `Wallet::chain_tokens` index.
    #[must_use]
    pub fn send_asset_rows(&self, chain_id: u64) -> (Vec<Ctl>, Vec<Ctl>) {
        let lang = self.settings.language;
        let asset = self.evm.send.asset;
        let mut visible = Vec::new();
        let mut hidden = Vec::new();
        for row in self.evm_token_rows(chain_id) {
            let Some(press) = rows::row(row.index.saturating_add(1), rows::EVM_SEND_ASSETS)
                .map(EvmPress::SendAsset)
            else {
                continue;
            };
            let name = if row.registered {
                row.symbol.clone()
            } else {
                text::USER_TOKEN.fill(lang, [&row.symbol])
            };
            // The holding next to the name (2026-11-08): the form shows what can be sent.
            let text = row.balance.map_or_else(
                || text::NAME_BALANCE_UNKNOWN.fill(lang, [&name]),
                |value| format!("{name} · {}", format_units(&value, row.decimals)),
            );
            let radio = Ctl::entry(press, &text, asset == SendAsset::Token(row.address));
            if row.place == RowPlace::Hidden {
                hidden.push(radio);
            } else {
                visible.push(radio);
            }
        }
        (visible, hidden)
    }

    /// S11.
    #[expect(clippy::too_many_lines, reason = "the S11 fields in order")]
    pub fn send_screen(&self, items: &mut Vec<Item>) {
        use super::core::text as reason;
        use crate::wallet::app_sol::ReviewBlocker as Block;
        let chain_id = self.settings.evm_chain_id;
        let lang = self.settings.language;
        items.push(crate::screen::build::core::back_main(lang));
        items.push(Item::Badged(
            self.evm_badge(chain_id),
            Box::new(Item::Title(
                text::SEND_TITLE.fill(lang, [&self.network_name(NetworkId::Eip155(chain_id))]),
            )),
        ));
        if chain_id == SEPOLIA {
            items.push(Item::Banner(
                text::TESTNET_BAND.get(lang).to_owned(),
                Tone::Testnet,
            ));
        } else if yw_core::evm::chain::is_builtin_mainnet(chain_id) {
            // The main tab's mainnet band on S11 too (2026-11-08; Bitcoin shows it everywhere).
            items.push(Item::Banner(
                crate::screen::build::core::T_MAINNET.get(lang).to_owned(),
                Tone::BtcMainnet,
            ));
        }
        // 2026-12-12 (A7-7, spec/15 §1.2): `다른 기기에서도 씀` (Android only).
        self.other_device_send_band(
            self.other_device_id(crate::meta::Tab::Evm).as_deref(),
            items,
        );
        self.external_button(items);
        let form = &self.evm.send;
        if let Some(record) = self.send_in_flight() {
            items.push(Item::Banner(
                text::IN_FLIGHT.get(lang).to_owned(),
                Tone::Warn,
            ));
            items.push(Item::Help(format!(
                "nonce {} · {}",
                record.nonce,
                self.record_status(&record)
            )));
            items.push(Item::Mono(hash_text(&record.tx_hash)));
        }
        if let Some((account, source, label)) = self.selected_account() {
            items.push(Item::CardStart(Some(
                text::FROM_ACCOUNT.get(lang).to_owned(),
            )));
            let balance = self
                .native_balance(chain_id, &account)
                .map_or_else(String::new, |value| {
                    text::BALANCE_SUFFIX.fill(lang, [&self.native_text(chain_id, &value)])
                });
            items.push(Item::Text(format!(
                "{}{balance}",
                self.evm_account_title(source, &label)
            )));
            items.push(Item::Mono(format_address(&account)));
            // U7: `검토` stays off while the phrase waits for its backup quiz, and while the
            // YubiKey is still on its factory PINs (spec/10 §9.3).
            self.mn_signing_banner(self.evm_backup_gate(source), items);
            self.card_pin_banner(self.evm_card_gate(source), items);
            items.push(Item::Row(vec![Ctl::link(
                CorePress::SwitchAccount,
                text::SWITCH_ACCOUNT.get(lang),
            )]));
            items.push(Item::CardEnd);
        }
        items.push(Item::CardStart(Some(
            text::RECIPIENT_CARD.get(lang).to_owned(),
        )));
        self.favorite_chip_items(BookTarget::Evm, items);
        items.push(Item::LabeledRow(
            text::RECIPIENT_FIELD.get(lang).to_owned(),
            vec![
                Ctl::edit(EditField::EvmSendTo, &form.to_text, 430, false, 64),
                Ctl::button(EvmPress::SendPick, text::PICK_FROM_BOOK.get(lang)),
            ],
        ));
        // The format hint only until the address is valid (2026-11-12); the reminder to check
        // all of it then sits under the grouped address.
        if form.recipient.is_none() {
            items.push(Item::Help(text::ADDRESS_FORMAT.get(lang).to_owned()));
        }
        if form.picker {
            self.picker_rows(items);
        }
        if let Some(code) = form.recipient_error {
            items.push(Item::Banner(code.text_in(lang), Tone::Danger));
        }
        if let Some(text) = &form.system_error {
            items.push(Item::Banner(text.clone(), Tone::Blocked));
        }
        if let Some((address, notes)) = &form.recipient {
            items.push(Item::Mono(format_address(address)));
            items.push(Item::Help(text::CHECK_WHOLE.get(lang).to_owned()));
            for note in notes {
                items.push(Item::Banner(
                    note.text_in(lang),
                    if note.needs_ack() {
                        Tone::HighRisk
                    } else if note.is_warning() {
                        Tone::Warn
                    } else {
                        Tone::Info
                    },
                ));
            }
            if form.contract == Some(true) && form.asset == SendAsset::Native {
                items.push(Item::Banner(
                    crate::flow::evm::form::AddressNote::Contract.text_in(lang),
                    Tone::Warn,
                ));
            }
            if notes
                .iter()
                .any(crate::flow::evm::form::AddressNote::needs_ack)
            {
                items.push(Item::Row(vec![Ctl::check(
                    EvmPress::SendAck(None),
                    text::ACK_WHOLE.get(lang),
                    form.ack,
                )]));
                if notes.iter().any(|note| {
                    matches!(
                        note,
                        crate::flow::evm::form::AddressNote::Book {
                            verified: false,
                            ..
                        }
                    )
                }) {
                    items.push(Item::Help(
                        crate::wallet::app_book::text::BOOK_VERIFY_HINT
                            .get(lang)
                            .to_owned(),
                    ));
                }
            }
            self.recipient_save_items(BookTarget::Evm, items);
        }
        items.push(Item::CardEnd);
        items.push(Item::CardStart(Some(text::ASSET_CARD.get(lang).to_owned())));
        let mut assets = Vec::new();
        let (native_symbol, native_decimals) = self.active_chain().map_or_else(
            || ("ETH".to_owned(), 18),
            |chain| (chain.native_symbol, chain.native_decimals),
        );
        // The native asset shows its holding like the tokens (2026-11-10).
        let native_held = self
            .selected_account()
            .and_then(|(account, ..)| self.native_balance(chain_id, &account));
        assets.push(Ctl::entry(
            EvmPress::SendAsset(Row(0)),
            &native_held.map_or_else(
                || text::NAME_BALANCE_UNKNOWN.fill(lang, [&native_symbol]),
                |value| {
                    format!(
                        "{native_symbol} · {}",
                        format_units(&value, native_decimals)
                    )
                },
            ),
            form.asset == SendAsset::Native,
        ));
        let (visible, hidden) = self.send_asset_rows(chain_id);
        assets.extend(visible);
        // 2026-12-16: the entire chooser, including the hidden-token
        // disclosure, floats. Keep the original asset indices.
        let selected = assets
            .iter()
            .chain(&hidden)
            .find(|ctl| ctl.checked == Some(true));
        items.push(Item::LabeledRow(
            text::ASSET.get(lang).to_owned(),
            vec![Ctl::picker(
                CorePress::AssetPicker,
                selected.map_or("—", |ctl| ctl.text.as_str()),
                self.panels.assets,
            )],
        ));
        if self.panels.assets {
            if !hidden.is_empty() {
                let selected = hidden.iter().any(|ctl| ctl.checked == Some(true));
                let open = self.evm.send_show_hidden || selected;
                let label = if open {
                    text::HIDDEN_FOLD.get(lang).to_owned()
                } else {
                    text::HIDDEN_SHOW_COUNT.fill(lang, [&hidden.len().to_string()])
                };
                assets.push(Ctl::link(EvmPress::SendHiddenToggle, &label).enabled(!selected));
                if open {
                    assets.extend(hidden.into_iter().map(|mut ctl| {
                        ctl.text = format!("{} · {}", text::HIDDEN_TOKENS.get(lang), ctl.text);
                        ctl
                    }));
                }
            }
            items.push(Item::Menu(assets));
        }
        if let SendAsset::Token(token) = form.asset {
            if let Some(row) = self
                .evm_token_rows(chain_id)
                .into_iter()
                .find(|row| row.address == token)
            {
                let block = self
                    .evm
                    .balances
                    .get(&chain_id)
                    .and_then(|state| state.snapshot.as_ref())
                    .map(|snapshot| text::AT_BLOCK.fill(lang, [&snapshot.block.to_string()]))
                    .unwrap_or_default();
                if !row.registered {
                    items.push(Item::Help(text::USER_TOKEN.fill(lang, [&row.symbol])));
                }
                if row.place == RowPlace::Hidden {
                    items.push(Item::Help(text::HIDDEN_TOKENS.get(lang).to_owned()));
                }
                items.push(Item::Text(row.balance.map_or_else(
                    || text::HELD_UNREAD.fill(lang, [&row.symbol]),
                    |value| {
                        text::HELD.fill(
                            lang,
                            [&format_amount(&value, row.decimals, &row.symbol), &block],
                        )
                    },
                )));
            }
            items.push(Item::Help(
                text::TOKEN_CONTRACT.fill(lang, [&token.to_checksum()]),
            ));
        }
        // The unit next to the field and a `최대` note for the chosen asset (2026-11-10).
        let (_, asset_symbol) = self.send_asset_meta();
        items.push(Item::LabeledRow(
            text::AMOUNT_FIELD.fill(lang, [&asset_symbol]),
            vec![
                Ctl::edit(EditField::EvmSendAmount, &form.amount_text, 260, false, 128),
                Ctl::button(EvmPress::SendMax, text::MAX.get(lang)),
            ],
        ));
        // Only until the amount is valid (2026-11-12).
        if form.amount.is_none() {
            items.push(Item::Help(match form.asset {
                SendAsset::Native => text::AMOUNT_HINT_NATIVE.get(lang).to_owned(),
                SendAsset::Token(_) => text::AMOUNT_HINT_TOKEN.fill(lang, [&native_symbol]),
            }));
        }
        if let Some(code) = form.amount_error {
            items.push(Item::Banner(code.text_in(lang), Tone::Danger));
            // E-INP-012 of a token send whose amount the token balance covers: the native fee is
            // what is missing (2026-11-10; the text and code stay §7's).
            if let SendAsset::Token(token) = form.asset
                && code == ErrorCode::Inp012
                && let (Some(amount), Some(held)) =
                    (form.amount, self.token_balance(chain_id, &token))
                && amount <= held
            {
                items.push(Item::Help(text::NO_FEE_ASSET.fill(lang, [&native_symbol])));
            }
        }
        if let (Some(quote), Some(chain)) = (&form.quote, self.active_chain()) {
            let line = quote.line_in(lang, &chain);
            let (summary, detail) = line
                .split_once(" (")
                .map_or((line.as_str(), None), |(head, tail)| {
                    (head, Some(tail.trim_end_matches(')')))
                });
            match form.asset {
                SendAsset::Native => items.push(Item::Text(summary.to_owned())),
                // A token send pays its fee in the native asset: what it costs and what the
                // account holds of it, side by side.
                SendAsset::Token(_) => items.push(Item::Text(text::FEE_HELD.fill(
                    lang,
                    [
                        summary,
                        &native_held.map_or_else(
                            || text::BALANCE_UNKNOWN_SHORT.get(lang).to_owned(),
                            |value| format_amount(&value, native_decimals, &native_symbol),
                        ),
                    ],
                ))),
            }
            if self.panels.fee
                && let Some(detail) = detail
            {
                items.push(Item::Help(text::FEE_DETAIL.fill(lang, [detail])));
            }
            items.push(Item::Row(vec![Ctl::link(
                CorePress::FeeDetails,
                if self.panels.fee {
                    text::FEE_DETAIL_HIDE.get(lang)
                } else {
                    text::FEE_DETAIL_SHOW.get(lang)
                },
            )]));
            if let Some(violation) = &quote.cap_violation {
                items.push(Item::Banner(violation.clone(), Tone::Blocked));
            }
            if quote.estimate_failed {
                items.push(Item::Banner(
                    text::ESTIMATE_FAILED.get(lang).to_owned(),
                    Tone::Warn,
                ));
            }
        }
        if let Some(code) = form.quote_error {
            items.push(Item::Banner(code.text_in(lang), Tone::Danger));
        }
        // What `검토`, the approval or the signature ended with, next to the button.
        if let Some(info) = &form.info {
            items.push(Item::Banner(info.clone(), Tone::Warn));
        }
        items.push(Item::CardEnd);
        self.journal_send_items(crate::wallet::app_sidecar::SendChain::Evm, items);
        let blocker = self.review_blocker();
        items.push(Item::Row(vec![
            Ctl::primary(EvmPress::SendReview, text::REVIEW.get(lang)).enabled(blocker.is_none()),
            Ctl::button(
                EvmPress::SendCancel,
                super::core::text::CLEAR_EXIT.get(lang),
            ),
        ]));
        // What `검토` waits for, or that it sends nothing yet (2026-11-12).
        // 2026-12-16: expand broad reasons only for display. The existing
        // blocker above remains the sole decision for the review button.

        let line = match blocker {
            Some(Block::Held) if self.evm.blocked(chain_id).is_some() => {
                reason::BLOCKED_NETWORK.get(lang)
            }
            Some(Block::Held) if self.mn_send_blocked(self.evm_selected_gate()) => {
                reason::BACKUP_REQUIRED.get(lang)
            }
            Some(Block::Held) if self.evm_selected_card_gate().is_some() => {
                reason::CARD_REQUIRED.get(lang)
            }
            Some(Block::Held) => {
                // (2026-12-16: a stale quote error used to hide the journal hold.)
                if let Some(why) = super::sidecar::journal_reason(
                    self.journal_hold(crate::wallet::app_sidecar::SendChain::Evm),
                    self.evm.journal.is_none() || self.evm.journal_damaged(),
                ) {
                    why.get(lang)
                } else if form
                    .quote
                    .as_ref()
                    .map_or(form.quote_error.is_some(), |q| q.cap_violation.is_some())
                {
                    reason::FEE_ERROR.get(lang)
                } else {
                    Block::Held.text_in(lang)
                }
            }
            Some(Block::InputError)
                if form.recipient_error.is_some() || form.system_error.is_some() =>
            {
                reason::ADDRESS_ERROR.get(lang)
            }
            Some(Block::InputError) => reason::AMOUNT_ERROR.get(lang),
            _ => Block::line(lang, blocker),
        };
        items.push(Item::Help(line.to_owned()));
    }

    fn picker_rows(&self, items: &mut Vec<Item>) {
        let lang = self.settings.language;
        let mut shown = 0_u16;
        for entry in self.picker_known() {
            let hex = entry.address.to_lower_hex();
            let favorite = !entry.mine
                && self
                    .meta
                    .as_ref()
                    .is_some_and(|meta| meta.is_favorite(BookChain::Evm, &hex));
            let prefix = if entry.mine {
                text::PICK_MINE
            } else if favorite {
                text::PICK_FAVORITE
            } else {
                text::PICK_BOOK
            };
            items.push(Item::Row(vec![Ctl::button(
                EvmPress::PickRecipient(Row(shown)),
                &prefix.fill(lang, [&entry.name]),
            )]));
            items.push(Item::Mono(format_address(&entry.address)));
            shown = shown.saturating_add(1);
        }
        if shown == 0 {
            items.push(Item::Help(text::PICK_NONE.get(lang).to_owned()));
        }
    }
}

impl Screen<'_> {
    /// S11 result.
    pub fn send_result_screen(&self, items: &mut Vec<Item>) {
        let lang = self.settings.language;
        items.push(Item::Title(text::RESULT_TITLE.get(lang).to_owned()));
        if let Some(sent) = self.evm.sent {
            // 2026-12-16: local signing alone used to show a green success banner.
            use super::core::text as result;
            use crate::flow::evm::track::BroadcastOutcome as Outcome;
            use yw_core::journal::evm::{
                FLAG_MANUAL_RESEND, FLAG_RPC_HASH_MISMATCH, ReceiptStatus, TxState,
            };
            let record = self
                .evm
                .records()
                .iter()
                .rev()
                .find(|rec| rec.tx_hash == sent.tx_hash && rec.chain_id == sent.chain_id);
            let status = record.map_or_else(
                || result::CHECK_STATUS.get(lang).to_owned(),
                |rec| self.record_status(rec),
            );
            // (2026-12-16: a refusal used to look final even while the signed
            // transaction could still be sent. Keep mismatches conspicuous.)
            let note = self.evm.notes.get(&sent.tx_hash);
            let (message, tone) = match record.map(|rec| rec.state) {
                Some(TxState::Signed)
                    if record.is_some_and(|rec| rec.has_flag(FLAG_RPC_HASH_MISMATCH))
                        || matches!(note, Some(Outcome::HashMismatch | Outcome::ChainMismatch)) =>
                {
                    (text::SUBMISSION_MISMATCH, Tone::Danger)
                }
                Some(TxState::Signed)
                    if record.is_some_and(|rec| rec.has_flag(FLAG_MANUAL_RESEND))
                        || matches!(
                            note,
                            Some(Outcome::Underpriced | Outcome::Rejected { known: false })
                        ) =>
                {
                    (result::CHECK_STATUS, Tone::Warn)
                }
                Some(TxState::Signed) => (result::SIGNED_CHECKING, Tone::Info),
                Some(TxState::Broadcast) => (result::SENT_WAITING, Tone::Info),
                Some(TxState::Included | TxState::Finalized) => {
                    match record.map(|rec| rec.receipt_status) {
                        Some(ReceiptStatus::Success) => (result::CONFIRMED_TX, Tone::Success),
                        Some(ReceiptStatus::Failure) => (result::EXECUTION_FAILED, Tone::Danger),
                        _ => (result::CHECK_STATUS, Tone::Warn),
                    }
                }
                _ => (result::CHECK_STATUS, Tone::Warn),
            };
            items.push(Item::Banner(message.get(lang).to_owned(), tone));
            items.push(Item::CardStart(None));
            items.push(Item::Badged(
                self.evm_badge(sent.chain_id),
                Box::new(Item::Field(
                    text::STATE.get(lang).to_owned(),
                    format!(
                        "{status} ({})",
                        self.network_name(NetworkId::Eip155(sent.chain_id))
                    ),
                )),
            ));
            items.push(Item::Field(
                text::TX_HASH.get(lang).to_owned(),
                String::new(),
            ));
            let hash = hash_text(&sent.tx_hash);
            items.push(Item::Mono(hash.clone()));
            // 2026-11-11: the transaction on the chain's explorer (no row without a page).
            let mut buttons = vec![Ctl::button(EvmPress::ResultCopy, text::COPY_ID.get(lang))];
            buttons.extend(self.explorer_tx_buttons(
                NetworkId::Eip155(sent.chain_id),
                &hash,
                Some((
                    ExplorerPress::ResultEvmOpen.into(),
                    ExplorerPress::ResultEvmCopy.into(),
                )),
            ));
            items.push(Item::Row(buttons));
            items.push(Item::CardEnd);
            self.result_save_items(BookTarget::Evm, items);
        }
        items.push(Item::Row(vec![Ctl::primary(
            CorePress::BackMain,
            text::BACK_MAIN.get(lang),
        )]));
    }

    /// S12.
    pub fn receive_screen(&self, items: &mut Vec<Item>) {
        let chain_id = self.settings.evm_chain_id;
        let lang = self.settings.language;
        items.push(crate::screen::build::core::back_main(lang));
        items.push(Item::Badged(
            self.evm_badge(chain_id),
            Box::new(Item::Title(
                text::RECEIVE_TITLE.fill(lang, [&self.network_name(NetworkId::Eip155(chain_id))]),
            )),
        ));
        if self.mode == AppMode::BackupPending {
            items.push(Item::Banner(
                text::BACKUP_PENDING.get(lang).to_owned(),
                Tone::Warn,
            ));
        }
        let Some((address, source, label)) = self.selected_account() else {
            self.accounts_loading(items);
            return;
        };
        items.push(Item::CardStart(None));
        // The account only: the screen title above names the network (2026-11-12).
        items.push(Item::Subtitle(self.evm_account_title(source, &label)));
        if chain_id == SEPOLIA {
            items.push(Item::Banner(
                text::TESTNET_ADDRESS.get(lang).to_owned(),
                Tone::Testnet,
            ));
        } else if yw_core::evm::chain::is_builtin_mainnet(chain_id) {
            items.push(Item::Banner(
                crate::screen::build::core::T_MAINNET.get(lang).to_owned(),
                Tone::BtcMainnet,
            ));
        }
        self.mn_receive_banner(self.evm_backup_gate(source), items);
        items.push(Item::Help(
            text::RECEIVE_ONLY.fill(lang, [&self.network_name(NetworkId::Eip155(chain_id))]),
        ));
        // The address on its copy line, then the QR (2026-11-12: one line of help above and
        // no button row, so the QR comes that much earlier; the other notes follow the QR).
        items.push(crate::screen::build::core::receive_address_row(
            self.settings.language,
            &format_address(&address),
            EvmPress::CopyAddress,
            Vec::new(),
        ));
        items.push(Item::Help(text::QR_HINT.get(lang).to_owned()));
        let kind = self.evm.receive_qr;
        items.push(Item::Row(vec![
            Ctl::radio(
                EvmPress::QrEip681,
                EvmQrKind::Eip681.label(self.settings.language),
                kind == EvmQrKind::Eip681,
                true,
            ),
            Ctl::radio(
                EvmPress::QrPlain,
                EvmQrKind::PlainAddress.label(self.settings.language),
                kind == EvmQrKind::PlainAddress,
                false,
            ),
        ]));
        if kind == EvmQrKind::PlainAddress {
            items.push(Item::Help(
                text::PLAIN_QR.fill(lang, [&self.network_name(NetworkId::Eip155(chain_id))]),
            ));
        }
        items.push(Item::Qr(crate::screen::evm_receive_payload(
            &address, chain_id, kind,
        )));
        items.push(Item::Help(
            RECEIVE_SHARED_ADDRESS_NOTE
                .get(self.settings.language)
                .to_owned(),
        ));
        items.push(Item::Help(self.evm_path_text(source)));
        items.push(Item::CardEnd);
    }

    /// S16.
    pub fn token_screen(&self, items: &mut Vec<Item>) {
        let chain_id = self.settings.evm_chain_id;
        let lang = self.settings.language;
        items.push(crate::screen::build::core::back_main(lang));
        items.push(Item::Title(
            text::TOKEN_TITLE.fill(lang, [&self.network_name(NetworkId::Eip155(chain_id))]),
        ));
        let form = &self.evm.token;
        if let Some(message) = &form.message {
            items.push(Item::Banner(message.clone(), Tone::Info));
        }
        items.push(Item::CardStart(None));
        items.push(Item::LabeledRow(
            text::CONTRACT_ADDRESS.get(lang).to_owned(),
            vec![
                Ctl::edit(EditField::EvmTokenAddress, &form.address, 430, false, 64),
                Ctl::button(EvmPress::TokenLookup, text::LOOKUP.get(lang)),
            ],
        ));
        items.push(Item::Help(text::TOKEN_HELP.get(lang).to_owned()));
        if let Some((token, meta)) = &form.found {
            let decimals = meta.decimals.map_or_else(
                || text::UNREADABLE.get(lang).to_owned(),
                |value| value.to_string(),
            );
            let symbol = meta
                .symbol
                .as_deref()
                .filter(|symbol| crate::text::is_symbol(symbol))
                .unwrap_or(text::SYMBOL_UNSHOWABLE.get(lang));
            items.push(Item::Rule);
            items.push(Item::Mono(format_address(token)));
            items.push(Item::Text(text::TOKEN_META.fill(lang, [&decimals, symbol])));
            items.push(Item::LabeledRow(
                text::LABEL.get(lang).to_owned(),
                vec![Ctl::edit(
                    EditField::EvmTokenLabel,
                    &form.label,
                    260,
                    false,
                    64,
                )],
            ));
            items.push(Item::Help(text::LABEL_HELP.get(lang).to_owned()));
            items.push(Item::Row(vec![Ctl::primary(
                EvmPress::TokenSave,
                text::SAVE.get(lang),
            )]));
        }
        items.push(Item::CardEnd);
    }

    /// The S15 `EVM 체인` section with fee caps.
    #[expect(
        clippy::too_many_lines,
        reason = "one card per chain row with its badge, identifiers and caps"
    )]
    pub fn chains_section(&self, items: &mut Vec<Item>) {
        let lang = self.settings.language;
        items.push(Item::CardStart(Some(
            text::CHAINS_TITLE.get(lang).to_owned(),
        )));
        items.push(Item::Help(text::CHAINS_HELP.get(lang).to_owned()));
        let mut chains = self.settings.registered_evm();
        chains.truncate(usize::from(rows::EVM_CHAIN_ROWS));
        let count = chains.len();
        for (index, chain_id) in chains.into_iter().enumerate() {
            let user = self
                .settings
                .evm_chains
                .iter()
                .find(|def| def.chain_id == chain_id);
            let info = crate::flow::evm::chain_info(&self.settings, chain_id);
            let (symbol, decimals, simulation) =
                info.as_ref().map_or((String::new(), 18, "auto"), |chain| {
                    (
                        chain.native_symbol.clone(),
                        chain.native_decimals,
                        chain.simulation.as_str(),
                    )
                });
            let state = match self.evm.chain_checks.get(&chain_id) {
                Some(crate::flow::evm::ChainCheck::Verified { .. }) => {
                    text::CONNECTED.get(lang).to_owned()
                }
                Some(crate::flow::evm::ChainCheck::Mismatch(kind)) => {
                    text::BLOCKED_CODE.fill(lang, [kind.code().code()])
                }
                _ => text::UNCHECKED.get(lang).to_owned(),
            };
            items.push(Item::Badged(
                self.evm_badge(chain_id),
                Box::new(Item::Subtitle(format!(
                    "{} (chainId {chain_id})",
                    self.network_name(NetworkId::Eip155(chain_id))
                ))),
            ));
            items.push(Item::Help(text::CHAIN_LINE.fill(
                lang,
                [
                    &symbol,
                    &decimals.to_string(),
                    simulation,
                    &state,
                    &self.endpoint_text(chain_id),
                ],
            )));
            if let Some(def) = user {
                items.push(Item::Help(custom_chain_badge(
                    self.settings.language,
                    chain_id,
                )));
                let mut ids_text = Vec::new();
                if let Some(subdomain) = &def.quicknode_subdomain {
                    ids_text.push(text::QUICKNODE_ENTRY.fill(lang, [subdomain]));
                }
                if let Some(label) = &def.alchemy_label {
                    ids_text.push(text::ALCHEMY_ENTRY.fill(lang, [label]));
                }
                if let Some(explorer) = &def.explorer {
                    ids_text.push(text::EXPLORER_ENTRY.fill(lang, [explorer]));
                }
                if !ids_text.is_empty() {
                    items.push(Item::Help(ids_text.join(" · ")));
                }
            }
            if self.show_advanced {
                let genesis = self.pinned_genesis(chain_id).map_or_else(
                    || text::PIN_ON_FIRST.get(lang).to_owned(),
                    |hash| crate::text::hash32_text(&hash),
                );
                items.push(Item::Mono(format!("genesis {genesis}")));
            }
            let chain_row = Row(u16::try_from(index).unwrap_or(0));
            let mut row = Vec::new();
            if user.is_some() {
                row.push(Ctl::button(
                    EvmPress::ChainRow(chain_row, ChainRowAction::Edit),
                    text::EDIT.get(lang),
                ));
                row.push(
                    Ctl::danger(
                        EvmPress::ChainRow(chain_row, ChainRowAction::Delete),
                        text::DELETE.get(lang),
                    )
                    .enabled(matches!(self.mode, AppMode::Unlocked { .. })),
                );
            }
            if matches!(
                self.evm.blocked(chain_id),
                Some(MismatchKind::PinnedGenesis { .. })
            ) && (user.is_some() || chain_id == HYPEREVM_MAINNET)
            {
                row.push(Ctl::primary(
                    EvmPress::ChainRow(chain_row, ChainRowAction::Repin),
                    text::REPIN.get(lang),
                ));
            }
            if !row.is_empty() {
                items.push(Item::Row(row));
            }
            if index.saturating_add(1) < count {
                items.push(Item::Rule);
            }
        }
        if let Some(repin) = &self.evm.repin
            && let Some(message) = &repin.message
        {
            items.push(Item::Banner(message.clone(), Tone::Info));
        }
        chain_add_row(lang, items);
        items.push(Item::CardEnd);
        self.hc_settings_section(items);
        if self.show_advanced {
            self.caps_section(items);
        }
        self.advanced_toggle(items);
    }

    fn caps_section(&self, items: &mut Vec<Item>) {
        let lang = self.settings.language;
        items.push(Item::CardStart(Some(text::CAPS_TITLE.get(lang).to_owned())));
        items.push(Item::Help(text::CAPS_HELP.get(lang).to_owned()));
        let selected = self.evm.caps.as_ref().map(|caps| caps.chain_id);
        let radios: Vec<Ctl> = self
            .settings
            .registered_evm()
            .into_iter()
            .take(usize::from(rows::EVM_CAPS_CHAINS))
            .enumerate()
            .map(|(index, chain_id)| {
                Ctl::radio(
                    EvmPress::CapsChain(Row(u16::try_from(index).unwrap_or(0))),
                    &self.network_name(NetworkId::Eip155(chain_id)),
                    selected == Some(chain_id),
                    index == 0,
                )
            })
            .collect();
        items.push(Item::LabeledRow(text::CHAIN.get(lang).to_owned(), radios));
        let Some(caps) = &self.evm.caps else {
            items.push(Item::Help(text::CAPS_PICK.get(lang).to_owned()));
            items.push(Item::CardEnd);
            return;
        };
        if let Some(message) = &caps.message {
            items.push(Item::Banner(message.clone(), Tone::Info));
        }
        let symbol = crate::flow::evm::chain_info(&self.settings, caps.chain_id)
            .map_or_else(String::new, |chain| chain.native_symbol);
        items.push(Item::LabeledRow(
            text::CAPS_FEE.get(lang).to_owned(),
            vec![Ctl::edit(EditField::EvmCapFee, &caps.fee, 160, false, 32)],
        ));
        items.push(Item::LabeledRow(
            text::CAPS_TIP.get(lang).to_owned(),
            vec![Ctl::edit(EditField::EvmCapTip, &caps.tip, 160, false, 32)],
        ));
        items.push(Item::LabeledRow(
            text::CAPS_TOTAL.fill(lang, [&symbol]),
            vec![Ctl::edit(
                EditField::EvmCapTotal,
                &caps.total,
                160,
                false,
                40,
            )],
        ));
        items.push(Item::Row(vec![
            Ctl::primary(EvmPress::CapsSave, text::SAVE.get(lang)),
            Ctl::button(EvmPress::CapsDefault, text::DEFAULTS.get(lang)),
        ]));
        items.push(Item::Help(text::CAPS_RANGE.get(lang).to_owned()));
        items.push(Item::CardEnd);
    }

    /// S17.
    #[expect(clippy::too_many_lines, reason = "the S17 fields in order")]
    pub fn chain_edit_screen(&self, items: &mut Vec<Item>) {
        let Some(form) = &self.evm.chain_form else {
            return;
        };
        let lang = self.settings.language;
        items.push(Item::Title(
            if form.editing.is_some() {
                text::CHAIN_EDIT_TITLE
            } else {
                text::CHAIN_ADD
            }
            .get(lang)
            .to_owned(),
        ));
        if let Some(message) = &form.message {
            items.push(Item::Banner(message.clone(), Tone::Info));
        }
        items.push(Item::CardStart(None));
        let mut chain_id = Ctl::edit(EditField::EvmChainId, &form.chain_id, 260, false, 20);
        if form.editing.is_some() {
            chain_id = chain_id.readonly();
        }
        items.push(Item::LabeledRow("chainId".to_owned(), vec![chain_id]));
        items.push(Item::Help(text::CHAIN_ID_HELP.get(lang).to_owned()));
        items.push(Item::LabeledRow(
            text::NAME.get(lang).to_owned(),
            vec![Ctl::edit(
                EditField::EvmChainName,
                &form.name,
                260,
                false,
                64,
            )],
        ));
        items.push(Item::LabeledRow(
            crate::flow::evm::user_chain::text::ITEM_SYMBOL
                .get(lang)
                .to_owned(),
            vec![Ctl::edit(
                EditField::EvmChainSymbol,
                &form.symbol,
                160,
                false,
                11,
            )],
        ));
        items.push(Item::LabeledRow(
            crate::flow::evm::user_chain::text::ITEM_DECIMALS
                .get(lang)
                .to_owned(),
            vec![Ctl::edit(
                EditField::EvmChainDecimals,
                &form.decimals,
                80,
                false,
                2,
            )],
        ));
        items.push(Item::Help(text::NATIVE_HELP.get(lang).to_owned()));
        let template = self.settings.rpc_template;
        let credential = self.apikeys.credential(template).is_some();
        let credential = if credential {
            text::CREDENTIAL_SET
        } else {
            text::CREDENTIAL_NONE
        }
        .get(lang);
        let hint = match template {
            crate::settings::RpcTemplate::QuickNode => {
                text::RPC_HINT_QUICKNODE.fill(lang, [credential])
            }
            crate::settings::RpcTemplate::Alchemy => {
                text::RPC_HINT_ALCHEMY.fill(lang, [credential])
            }
            crate::settings::RpcTemplate::Manual => text::RPC_HINT_MANUAL.get(lang).to_owned(),
        };
        items.push(Item::LabeledRow(
            text::RPC_ADDRESS.get(lang).to_owned(),
            vec![Ctl::edit(CredField::ChainRpc, "", 430, true, 2_048)],
        ));
        items.push(Item::Help(if form.editing.is_some() {
            text::RPC_KEEP.fill(lang, [&hint])
        } else {
            hint
        }));
        items.push(Item::LabeledRow(
            text::EXPLORER_OPTIONAL.get(lang).to_owned(),
            vec![Ctl::edit(
                EditField::EvmChainExplorer,
                &form.explorer,
                430,
                false,
                256,
            )],
        ));
        items.push(Item::LabeledRow(
            text::SIMULATION.get(lang).to_owned(),
            vec![
                Ctl::radio(
                    EvmPress::ChainSimAuto,
                    text::SIM_AUTO.get(lang),
                    !form.unsupported,
                    true,
                ),
                Ctl::radio(
                    EvmPress::ChainSimUnsupported,
                    text::SIM_UNSUPPORTED.get(lang),
                    form.unsupported,
                    false,
                ),
            ],
        ));
        items.push(Item::Help(text::SIM_HELP.get(lang).to_owned()));
        items.push(Item::CardEnd);
        items.push(Item::Row(vec![
            Ctl::primary(EvmPress::ChainSave, text::SAVE.get(lang)).enabled(form.pending.is_none()),
            Ctl::button(EvmPress::ChainCancel, text::CANCEL.get(lang)),
        ]));
    }

    /// T-CHAIN-PIN text.
    #[must_use]
    pub fn chain_pin_text(&self) -> String {
        let Some((valid, Some(genesis))) = self
            .evm
            .chain_form
            .as_ref()
            .and_then(|form| form.pending.clone())
        else {
            return String::new();
        };
        let lang = self.settings.language;
        let rpc = match &valid.rpc {
            crate::flow::evm::user_chain::RpcSpec::Template {
                template, entry, ..
            } => match template {
                crate::settings::RpcTemplate::QuickNode => {
                    text::QUICKNODE_ENTRY.fill(lang, [entry])
                }
                _ => text::ALCHEMY_ENTRY.fill(lang, [entry]),
            },
            crate::flow::evm::user_chain::RpcSpec::Url(url) => crate::apikeys::mask_url(url),
            crate::flow::evm::user_chain::RpcSpec::Keep => String::new(),
        };
        text::CHAIN_PIN.fill(
            lang,
            [
                &valid.chain_id.to_string(),
                &valid.name,
                &rpc,
                &crate::text::hash32_text(&genesis),
            ],
        )
    }

    /// T-CHAIN-REPIN text.
    #[must_use]
    pub fn chain_repin_text(&self) -> String {
        let Some(repin) = &self.evm.repin else {
            return String::new();
        };
        let old = self
            .pinned_genesis(repin.chain_id)
            .map_or_else(String::new, |hash| crate::text::hash32_text(&hash));
        let new = repin
            .new
            .map_or_else(String::new, |hash| crate::text::hash32_text(&hash));
        text::CHAIN_REPIN.fill(self.settings.language, [&old, &new])
    }

    /// The default label of a built-in chain (for tests and the network list).
    #[must_use]
    pub fn builtin_name(chain_id: u64) -> Option<String> {
        builtin_chain(chain_id).map(|chain| chain.name)
    }

    /// Error text for an amount.
    #[must_use]
    pub fn amount_text(value: &U256, decimals: u8) -> String {
        format_units(value, decimals)
    }

    /// The fixed E-KEY-005 text (S10 without endpoint).
    #[must_use]
    pub fn no_endpoint_text(lang: Lang) -> String {
        ErrorCode::Key005.text_in(lang)
    }
}

// 2026-12-16: the terminal list is now fully collapsible and paged. Enumerate
// before filtering so buttons always address their original journal rows.
pub(super) fn menu_page(choices: &mut Vec<Ctl>, page: usize, lang: Lang) {
    const SIZE: usize = 8;
    let pages = choices.len().div_ceil(SIZE);
    if pages <= 1 {
        return;
    }
    let at = page.min(pages - 1);
    choices.drain(..at * SIZE);
    choices.truncate(SIZE);
    choices.insert(
        0,
        Ctl::link(
            CorePress::MenuPrevious,
            &format!("{}     {} / {}", text::PREVIOUS.get(lang), at + 1, pages),
        )
        .enabled(at > 0),
    );
    choices.push(Ctl::link(CorePress::MenuNext, text::NEXT.get(lang)).enabled(at + 1 < pages));
}

pub(super) struct History {
    page: Option<usize>,
    total: usize,
    at: usize,
    header: Option<usize>,
}

pub(super) fn heading(lang: Lang, title: &str, open: bool, count: usize) -> String {
    text::HISTORY.fill(
        lang,
        [if open { "▾" } else { "▸" }, title, &count.to_string()],
    )
}

pub(super) fn navigation(
    lang: Lang,
    at: usize,
    total: usize,
    prev: crate::cmd::Press,
    next: crate::cmd::Press,
) -> Item {
    let pages = total.div_ceil(rows::EVM_ACTIVITY_FIRST).max(1);
    page_buttons(lang, at, pages, prev, next)
}

pub(super) fn page_buttons(
    lang: Lang,
    at: usize,
    pages: usize,
    prev: crate::cmd::Press,
    next: crate::cmd::Press,
) -> Item {
    Item::Row(vec![
        Ctl::link(
            prev,
            &format!("{}     {} / {}", text::PREVIOUS.get(lang), at + 1, pages),
        )
        .enabled(at > 0),
        Ctl::link(next, text::NEXT.get(lang)).enabled(at + 1 < pages),
    ])
}

impl History {
    pub(super) fn new(page: Option<usize>, total: usize) -> Self {
        let last = total.saturating_sub(1) / rows::EVM_ACTIVITY_FIRST;
        Self {
            page: page.map(|p| p.min(last)),
            total,
            at: 0,
            header: None,
        }
    }
    pub(super) fn shows(&mut self, pinned: bool, position: usize) -> bool {
        if pinned {
            return true;
        }
        self.header.get_or_insert(position);
        let row = self.at;
        self.at += 1;
        self.page == Some(row / rows::EVM_ACTIVITY_FIRST)
    }

    pub(super) fn finish(self, lang: Lang, title: &str, items: &mut Vec<Item>) {
        let pos = self.header.unwrap_or(items.len());
        items.insert(
            pos,
            Item::Row(vec![Ctl::link(
                EvmPress::ActivityMore,
                &heading(lang, title, self.page.is_some(), self.total),
            )]),
        );
        if let Some(page) = self.page
            && self.total > 0
        {
            items.insert(
                pos + 1,
                navigation(
                    lang,
                    page,
                    self.total,
                    EvmPress::ActivityPrevious.into(),
                    EvmPress::ActivityNext.into(),
                ),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn second_menu_page_keeps_row_presses() {
        use super::{CorePress, Ctl, Lang, Row};
        let mut items: Vec<_> = (0..11)
            .map(|i| Ctl::entry(CorePress::Network(Row(i)), "test", i == 9))
            .collect();
        let selected = items[9].clone();
        super::menu_page(&mut items, 1, Lang::En);
        assert_eq!(items.len(), 5);
        assert_eq!(items[2], selected);
        assert!(items[0].enabled);
        assert!(!items[4].enabled);
    }

    #[test]
    fn pending_entries_never_cost_a_history_slot() {
        for page in [None, Some(0), Some(1)] {
            let mut history = super::History::new(page, 15);
            for i in 0..15 {
                assert!(history.shows(true, 0));
                assert_eq!(history.shows(false, 0), page == Some(i / 10));
            }
        }
    }
}
