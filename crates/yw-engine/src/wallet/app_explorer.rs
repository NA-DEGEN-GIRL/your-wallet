//! Block explorer links on the UI thread (2026-11-11, spec/04 §2.6, §2.11 "블록 탐색기",
//! §2.14): the templates in use per network ([`Wallet::explorer_templates`]), the URL helpers other
//! screens call ([`Wallet::explorer_tx_url`], [`Wallet::open_explorer_tx`],
//! [`Wallet::explorer_address_url`], [`Wallet::open_explorer_address`]), the commands of the
//! `탐색기에서 열기` / `탐색기 링크 복사` / `탐색기에서 주소 보기` buttons and the S15 card's
//! edit form.
//!
//! A URL is built only from a validated template and a value of the network's character set
//! (`crate::explorer::build_url`) and opened with `%SystemRoot%\explorer.exe <url>` like a
//! folder (§2.14) — no shell API, no `cmd.exe`. The log names only the network. 2026-11-20
//! (S4 P3): the handlers emit `Effect::OpenUrl`; the effect executor starts the shell's
//! `Launcher` and answers `Cmd::Opened` ([`Wallet::on_opened`]). 2026-11-22 (S4d E0c): `Launcher`
//! and `explorer_exe` (the only code here that named `std::env`, `std::process` and `Path`)
//! moved to the shell module `crate::explorer_launcher`.

use crate::cmd::{ExplorerLinkAction, ExplorerPress, ExplorerRowAction, LinkTarget, Row};
use crate::effect::Effect;
use crate::explorer::{
    self, ExplorerNet, ExplorerOverride, LinkKind, Templates, validate_template,
};
use crate::form::EditField;
use crate::logging::{self, Field};
use crate::network::{NetworkId, SolCluster};
use crate::wallet::Wallet;

/// Explorer link texts (spec/04 §2.11, §2.14; English spec/14 §5).
pub mod text {
    yw_core::texts! {
        /// The information band when a network has no template of that kind.
        EXPLORER_NONE = "이 네트워크에는 탐색기 주소가 없습니다. 설정 → 네트워크(RPC) → 블록 탐색기에서 넣을 수 있습니다."
            / "This network has no explorer address. You can add one in Settings → Network (RPC) → Block explorer.";
        /// The band when `explorer.exe` could not be started.
        EXPLORER_FAILED = "브라우저를 열지 못했습니다. '탐색기 링크 복사'로 주소를 복사해 브라우저에 붙여넣으세요."
            / "Could not open the browser. Copy the address with 'Copy explorer link' and paste it into your browser.";
        OPENED = "브라우저에서 탐색기를 열었습니다." / "Opened the explorer in your browser.";
        OPENED_HOST(1) = "브라우저에서 {0} 페이지를 열었습니다. 주소창의 사이트 이름이 맞는지 확인하세요."
            / "Opened a {0} page in your browser. Check that the site name in the address bar is right.";
        /// The band when the link went to the in-app browser (2026-12-07 A4-11 review, spec/15
        /// §7.1; Android): the shell asked the browser to open it and does not learn whether it
        /// opened, so the band says it was sent.
        SENT = "탐색기 주소를 앱 내 브라우저로 보냈습니다. 새 탭에서 열립니다."
            / "Sent the explorer address to the in-app browser. It opens in a new tab.";
        SENT_HOST(1) = "{0} 페이지 주소를 앱 내 브라우저로 보냈습니다. 새 탭에서 열립니다. 주소창의 사이트 이름이 맞는지 확인하세요."
            / "Sent the address of a {0} page to the in-app browser. It opens in a new tab. Check that the site name in the address bar is right.";
        SAVED(1) = "{0}의 블록 탐색기 주소를 저장했습니다." / "Saved the block explorer address of {0}.";
        RESET(1) = "{0}의 블록 탐색기 주소를 기본값으로 되돌렸습니다."
            / "Reset the block explorer address of {0} to the default.";
    }
}

/// Rows of the S15 card (at most 7 + 32 + 2 + 2 + 2 + 2 = 47 networks;
/// `ui::screens_explorer::ids::ROW_SPAN` is this × `ROW_STRIDE`). 2026-11-22 (S4d E0c): a wallet
/// const that the ui ids span re-uses; before, the wallet code read `ids::ROW_SPAN / ROW_STRIDE`.
pub const EXPLORER_ROWS: u16 = 50;

/// The activity list an activity row's ↗ or 🔗 belongs to (2026-11-22, S4d E0c: before, the
/// list was named by its first control id, `ids::{SOL,BTC,ZEC}_ACTIVITY_BASE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActivityList {
    /// Solana.
    Sol,
    /// Bitcoin.
    Btc,
    /// Zcash.
    Zec,
}

/// The S15 card's state (2026-11-21, S4 W1: the launcher left for the shell, `App::launcher`).
#[derive(Debug, Default)]
pub struct ExplorerUi {
    /// The row whose `변경` form is open.
    pub editing: Option<ExplorerNet>,
    /// Its transaction template field.
    pub tx_text: String,
    /// Its address template field.
    pub address_text: String,
    /// What `저장` refused (under the form).
    pub message: Option<String>,
}

/// The app's Solana cluster of a core cluster (the send result keeps the core one).
#[must_use]
pub const fn app_cluster(cluster: yw_core::sol::SolCluster) -> SolCluster {
    match cluster {
        yw_core::sol::SolCluster::Mainnet => SolCluster::Mainnet,
        yw_core::sol::SolCluster::Devnet => SolCluster::Devnet,
    }
}

impl Wallet {
    /// A user chain's own `explorer` base (its default; spec/04 §2.17).
    fn user_chain_explorer(&self, net: ExplorerNet) -> Option<&str> {
        let ExplorerNet::Evm(chain_id) = net else {
            return None;
        };
        self.settings
            .evm_chains
            .iter()
            .find(|chain| chain.chain_id == chain_id)
            .and_then(|chain| chain.explorer.as_deref())
    }

    /// The default templates of a network (built-in, or a user chain's `explorer`).
    #[must_use]
    pub fn explorer_default_templates(&self, network: impl Into<ExplorerNet>) -> Templates {
        let net = network.into();
        explorer::defaults(net, self.user_chain_explorer(net))
    }

    /// The user's override of a network, if any.
    #[must_use]
    pub(crate) fn explorer_override(
        &self,
        network: impl Into<ExplorerNet>,
    ) -> Option<&ExplorerOverride> {
        let net = network.into();
        self.settings
            .explorers
            .iter()
            .find(|entry| entry.net == net)
    }

    /// The templates in use: the override of each kind, else the default.
    #[must_use]
    pub fn explorer_templates(&self, network: impl Into<ExplorerNet>) -> Templates {
        let net = network.into();
        explorer::effective(
            &self.explorer_default_templates(net),
            self.explorer_override(net),
        )
    }

    /// The `kind` URL of `value` on `network` (`None`: no template, or a value outside the
    /// network's character set).
    #[must_use]
    pub fn explorer_url(
        &self,
        network: impl Into<ExplorerNet>,
        kind: LinkKind,
        value: &str,
    ) -> Option<String> {
        let net = network.into();
        let templates = self.explorer_templates(net);
        explorer::build_url(templates.get(kind)?, net, kind, value)
    }

    /// The transaction page of `hash` (EVM/`HyperCore` `0x…`, Solana base58 signature,
    /// Bitcoin/Zcash display txid). `network` is a `NetworkId` or an `ExplorerNet`.
    #[must_use]
    pub fn explorer_tx_url(&self, network: impl Into<ExplorerNet>, hash: &str) -> Option<String> {
        self.explorer_url(network, LinkKind::Tx, hash)
    }

    /// The address page of `address`.
    #[must_use]
    pub(crate) fn explorer_address_url(
        &self,
        network: impl Into<ExplorerNet>,
        address: &str,
    ) -> Option<String> {
        self.explorer_url(network, LinkKind::Address, address)
    }

    /// `탐색기에서 열기` of a transaction.
    pub fn open_explorer_tx(&mut self, network: impl Into<ExplorerNet>, hash: &str) {
        self.open_explorer(network.into(), LinkKind::Tx, hash);
    }

    /// `탐색기에서 주소 보기`.
    pub fn open_explorer_address(&mut self, network: impl Into<ExplorerNet>, address: &str) {
        self.open_explorer(network.into(), LinkKind::Address, address);
    }

    /// `탐색기 링크 복사` of a transaction (the same URL `탐색기에서 열기` opens).
    pub fn copy_explorer_tx(&mut self, network: impl Into<ExplorerNet>, hash: &str) {
        if let Some(url) = self.explorer_tx_url(network, hash) {
            self.copy_text(&url);
        } else {
            self.info = Some(text::EXPLORER_NONE.get(self.settings.language).to_owned());
            self.refresh();
        }
    }

    /// 2026-11-20 (S4 P3): the launch is `Effect::OpenUrl`, applied by the shell; its result
    /// comes back as `Cmd::Opened` ([`Wallet::on_opened`]: the log and the band). Before, this
    /// called the launcher and went on with its `bool`. The host the band names is taken from
    /// the URL here and travels in the [`LinkTarget`].
    ///
    /// 2026-12-07 (A4-11, spec/15 §7.1, §7.4, §18 64): on Android (`Services::in_app_browser`)
    /// the link waits behind the in-app browser's first-run notice until it is acknowledged; it
    /// is then built again here from the template ([`Wallet::open_in_browser`]), so no kept URL
    /// is opened. The shell opens it in a new in-app browser tab. Windows is unchanged.
    pub(crate) fn open_explorer(&mut self, net: ExplorerNet, kind: LinkKind, value: &str) {
        let Some(url) = self.explorer_url(net, kind, value) else {
            self.info = Some(text::EXPLORER_NONE.get(self.settings.language).to_owned());
            self.refresh();
            return;
        };
        if !self.browser_notice_acked() {
            self.open_in_browser(crate::wallet::app_browser::BrowserOpen::Explorer {
                net,
                kind,
                value: value.to_owned(),
            });
            return;
        }
        let host = explorer::url_host(&url);
        self.emit(Effect::OpenUrl {
            url,
            which: LinkTarget::Explorer { net, host },
        });
    }

    /// `Cmd::Opened` (S4 P3): the `explorer.open` log line (the network only: never the URL,
    /// the host, the hash or the address), then the band (the host when the browser was started)
    /// and the repaint, as `open_explorer` did after its launch before.
    ///
    /// 2026-12-07 (A4-11 review, spec/15 §7.1): with the in-app browser (Android) `ok` means the
    /// link was handed to the browser (the `b_open` frame was queued), not that a tab opened —
    /// Java may still drop it (the main screen not in front, eight tabs open) and answers nothing.
    /// So the log word is `sent` and the band says it was sent ([`text::SENT_HOST`]); before
    /// (A4-11) they said `yes` and "opened". Windows is unchanged.
    pub(crate) fn on_opened(&mut self, ok: bool, which: LinkTarget) {
        let LinkTarget::Explorer { net, host } = which;
        let in_app = self.services.in_app_browser;
        let net_field = match (net.network_id(), net) {
            (Some(id), _) => Field::Net(id),
            (None, ExplorerNet::HyperCore(network)) => {
                Field::Word(ExplorerNet::hypercore_word(network))
            }
            (None, _) => Field::Word("?"),
        };
        // The network only: never the URL, the hash or the address.
        logging::info(
            "app",
            "explorer.open",
            &[
                ("net", net_field),
                (
                    "ok",
                    Field::Word(match (ok, in_app) {
                        (false, _) => "no",
                        (true, false) => "yes",
                        (true, true) => "sent",
                    }),
                ),
            ],
        );
        let lang = self.settings.language;
        self.info = Some(if ok && in_app {
            host.map_or_else(
                || text::SENT.get(lang).to_owned(),
                |host| text::SENT_HOST.fill(lang, [&host]),
            )
        } else if ok {
            host.map_or_else(
                || text::OPENED.get(lang).to_owned(),
                |host| text::OPENED_HOST.fill(lang, [&host]),
            )
        } else {
            text::EXPLORER_FAILED.get(lang).to_owned()
        });
        self.refresh();
    }

    /// The networks of the S15 card, in order: every registered EVM chain, Solana, Bitcoin and
    /// Zcash (the RPC list's order), then `HyperCore`.
    #[must_use]
    pub fn explorer_networks(&self) -> Vec<ExplorerNet> {
        let mut networks: Vec<ExplorerNet> = self
            .url_networks()
            .into_iter()
            .map(ExplorerNet::from)
            .collect();
        networks.push(ExplorerNet::HyperCore(
            yw_core::hypercore::HcNetwork::Mainnet,
        ));
        networks.push(ExplorerNet::HyperCore(
            yw_core::hypercore::HcNetwork::Testnet,
        ));
        networks.truncate(usize::from(EXPLORER_ROWS));
        networks
    }

    /// The display name of a card row.
    #[must_use]
    pub(crate) fn explorer_net_name(&self, net: ExplorerNet) -> String {
        match (net.network_id(), net) {
            (Some(id), _) => self.network_name(id),
            (None, ExplorerNet::HyperCore(network)) => format!(
                "Hyperliquid {}",
                yw_core::hypercore::text::network_label(self.settings.language, network)
            ),
            (None, _) => net.to_string(),
        }
    }

    /// `EN_CHANGE` of the card's fields: `text` is the field's text now (2026-11-18, S3 C3:
    /// from `Cmd::Edit`; before, a read of the edit by id); `false` when `field` is not one of
    /// them.
    pub(crate) fn on_explorer_edit(&mut self, field: EditField, text: &str) -> bool {
        match field {
            EditField::ExplorerTx => text.clone_into(&mut self.explorer_ui.tx_text),
            EditField::ExplorerAddress => text.clone_into(&mut self.explorer_ui.address_text),
            _ => return false,
        }
        true
    }

    fn explorer_start_edit(&mut self, net: ExplorerNet) {
        let used = self.explorer_templates(net);
        self.panels.explorers = false;
        self.explorer_ui.editing = Some(net);
        self.explorer_ui.tx_text = used.tx.unwrap_or_default();
        self.explorer_ui.address_text = used.address.unwrap_or_default();
        self.explorer_ui.message = None;
        self.refresh();
    }

    fn explorer_cancel_edit(&mut self) {
        self.explorer_ui.editing = None;
        self.explorer_ui.message = None;
        self.refresh();
    }

    /// Stores `entry` (or removes the network's override when `None`).
    fn explorer_store(&mut self, net: ExplorerNet, entry: Option<ExplorerOverride>) {
        let mut settings = self.settings.clone();
        match (
            settings.explorers.iter().position(|old| old.net == net),
            entry,
        ) {
            (Some(position), Some(entry)) => {
                if let Some(slot) = settings.explorers.get_mut(position) {
                    *slot = entry;
                }
            }
            (Some(position), None) => {
                settings.explorers.remove(position);
            }
            (None, Some(entry)) => settings.explorers.push(entry),
            (None, None) => return,
        }
        self.save_settings(settings, "explorers");
    }

    /// `저장` of the open form: each field empty = the default of its kind; a value equal to the
    /// default is not stored as an override.
    pub fn explorer_save_edit(&mut self) {
        let Some(net) = self.explorer_ui.editing else {
            return;
        };
        // The fields as they are now (EN_CHANGE keeps the texts across re-layouts; 2026-11-18,
        // S3 C3: from the form state, which equals the edits).
        for (field, kind) in [
            (EditField::ExplorerTx, LinkKind::Tx),
            (EditField::ExplorerAddress, LinkKind::Address),
        ] {
            if let Some(text) = self.form_text(field) {
                match kind {
                    LinkKind::Tx => self.explorer_ui.tx_text = text,
                    LinkKind::Address => self.explorer_ui.address_text = text,
                }
            }
        }
        let defaults = self.explorer_default_templates(net);
        let mut templates = Templates::default();
        for (kind, text) in [
            (LinkKind::Tx, self.explorer_ui.tx_text.clone()),
            (LinkKind::Address, self.explorer_ui.address_text.clone()),
        ] {
            if text.trim().is_empty() {
                continue;
            }
            let checked = match validate_template(&text, kind) {
                Ok(checked) => checked,
                Err(error) => {
                    let lang = self.settings.language;
                    self.explorer_ui.message =
                        Some(format!("{}: {}", kind.label_in(lang), error.text_in(lang)));
                    self.refresh();
                    return;
                }
            };
            if defaults.get(kind) == Some(checked.as_str()) {
                continue;
            }
            match kind {
                LinkKind::Tx => templates.tx = Some(checked),
                LinkKind::Address => templates.address = Some(checked),
            }
        }
        let entry =
            (templates != Templates::default()).then_some(ExplorerOverride { net, templates });
        self.explorer_ui.editing = None;
        self.explorer_ui.message = None;
        if entry.is_none() && self.explorer_override(net).is_none() {
            self.refresh();
            return;
        }
        self.explorer_store(net, entry);
        self.info = Some(text::SAVED.fill(self.settings.language, [&self.explorer_net_name(net)]));
        self.refresh();
    }

    /// `기본값으로` of a row.
    fn explorer_reset(&mut self, net: ExplorerNet) {
        if self.explorer_override(net).is_none() {
            return;
        }
        if self.explorer_ui.editing == Some(net) {
            self.explorer_ui.editing = None;
            self.explorer_ui.message = None;
        }
        self.explorer_store(net, None);
        self.info = Some(text::RESET.fill(self.settings.language, [&self.explorer_net_name(net)]));
        self.refresh();
    }

    /// The account cards' `탐색기에서 주소 보기`: the address the card shows.
    fn explorer_card(&mut self, press: ExplorerPress) {
        match press {
            ExplorerPress::CardEvm => {
                if let Some((address, ..)) = self.selected_account() {
                    let network = NetworkId::Eip155(self.settings.evm_chain_id);
                    self.open_explorer_address(network, &address.to_checksum());
                }
            }
            ExplorerPress::CardSol => {
                if let Some((_, _, address)) = self.sol_selected() {
                    let network = NetworkId::Solana(self.settings.solana.cluster);
                    self.open_explorer_address(network, &address.to_base58());
                }
            }
            ExplorerPress::CardBtc => {
                if let Some(address) = self.btc_card_address() {
                    let network = NetworkId::Bitcoin(self.settings.bitcoin.network);
                    self.open_explorer_address(network, &address);
                }
            }
            ExplorerPress::CardZec => {
                if let Some(account) = self.zec_account()
                    && matches!(
                        self.zec_hw_state(),
                        crate::wallet::app_zec::ZecHwState::NotHardware
                            | crate::wallet::app_zec::ZecHwState::Present
                    )
                {
                    let network = NetworkId::Zcash(self.zec_network());
                    self.open_explorer_address(network, &account.address());
                }
            }
            ExplorerPress::CardHc => {
                if let Some((address, ..)) = self.selected_account() {
                    let network = ExplorerNet::HyperCore(self.hc_network());
                    self.open_explorer_address(network, &address.to_checksum());
                }
            }
            _ => {}
        }
    }

    /// The transaction of a send result screen: `(network, hash)`.
    fn explorer_result(&self, press: ExplorerPress) -> Option<(ExplorerNet, String)> {
        match press {
            ExplorerPress::ResultEvmOpen | ExplorerPress::ResultEvmCopy => {
                self.evm.sent.map(|sent| {
                    (
                        ExplorerNet::Evm(sent.chain_id),
                        crate::wallet::app_evm::hash_text(&sent.tx_hash),
                    )
                })
            }
            ExplorerPress::ResultSolOpen | ExplorerPress::ResultSolCopy => {
                self.sol.sent.map(|(cluster, sig)| {
                    (
                        ExplorerNet::Solana(app_cluster(cluster)),
                        yw_core::codec::base58::base58_encode(&sig),
                    )
                })
            }
            ExplorerPress::ResultBtcOpen | ExplorerPress::ResultBtcCopy => {
                self.btc.result.map(|txid| {
                    (
                        ExplorerNet::Bitcoin(self.settings.bitcoin.network),
                        txid.to_display_hex(),
                    )
                })
            }
            ExplorerPress::ResultZecOpen | ExplorerPress::ResultZecCopy => {
                self.zec.sent.map(|txid| {
                    (
                        ExplorerNet::Zcash(self.zec_network()),
                        yw_core::zec::tx::txid_display(&txid),
                    )
                })
            }
            _ => None,
        }
    }

    /// The transaction of activity row `row` of the Solana, Bitcoin or Zcash list, as drawn.
    fn explorer_activity(&self, list: ActivityList, row: usize) -> Option<(ExplorerNet, String)> {
        match list {
            ActivityList::Sol => self.sol_activity_tx_ids().get(row).map(|tx_id| {
                (
                    ExplorerNet::Solana(self.settings.solana.cluster),
                    tx_id.clone(),
                )
            }),
            ActivityList::Btc => {
                let ctx = self.btc_ctx();
                self.btc.activity_rows(&ctx).get(row).map(|view| {
                    (
                        ExplorerNet::Bitcoin(self.settings.bitcoin.network),
                        view.txid.clone(),
                    )
                })
            }
            ActivityList::Zec => self
                .zec_records()
                .iter()
                .rev()
                .nth(row)
                .map(|record| (ExplorerNet::Zcash(self.zec_network()), record.txid_hex())),
        }
    }

    /// The explorer presses (2026-11-18, S3 C3: an `ExplorerPress`; before, the control id).
    pub(crate) fn on_explorer(&mut self, press: ExplorerPress) {
        match press {
            ExplorerPress::Save => self.explorer_save_edit(),
            ExplorerPress::Cancel => self.explorer_cancel_edit(),
            ExplorerPress::CardEvm
            | ExplorerPress::CardSol
            | ExplorerPress::CardBtc
            | ExplorerPress::CardZec
            | ExplorerPress::CardHc => {
                self.explorer_card(press);
            }
            ExplorerPress::ResultEvmOpen
            | ExplorerPress::ResultSolOpen
            | ExplorerPress::ResultBtcOpen
            | ExplorerPress::ResultZecOpen => {
                if let Some((net, hash)) = self.explorer_result(press) {
                    self.open_explorer_tx(net, &hash);
                }
            }
            ExplorerPress::ResultEvmCopy
            | ExplorerPress::ResultSolCopy
            | ExplorerPress::ResultBtcCopy
            | ExplorerPress::ResultZecCopy => {
                if let Some((net, hash)) = self.explorer_result(press) {
                    self.copy_explorer_tx(net, &hash);
                }
            }
            ExplorerPress::Row(Row(row), action) => {
                if let Some(net) = self.explorer_networks().get(usize::from(row)).copied() {
                    match action {
                        ExplorerRowAction::Edit => self.explorer_start_edit(net),
                        ExplorerRowAction::Reset => self.explorer_reset(net),
                    }
                }
            }
            ExplorerPress::SolActivity(row, action) => {
                self.explorer_activity_link(ActivityList::Sol, row, action);
            }
            ExplorerPress::BtcActivity(row, action) => {
                self.explorer_activity_link(ActivityList::Btc, row, action);
            }
            ExplorerPress::ZecActivity(row, action) => {
                self.explorer_activity_link(ActivityList::Zec, row, action);
            }
        }
    }

    /// ↗ or 🔗 of activity row `row` of `list`.
    fn explorer_activity_link(
        &mut self,
        list: ActivityList,
        Row(row): Row,
        action: ExplorerLinkAction,
    ) {
        if let Some((net, hash)) = self.explorer_activity(list, usize::from(row)) {
            match action {
                ExplorerLinkAction::Open => self.open_explorer_tx(net, &hash),
                ExplorerLinkAction::Copy => self.copy_explorer_tx(net, &hash),
            }
        }
    }
}
