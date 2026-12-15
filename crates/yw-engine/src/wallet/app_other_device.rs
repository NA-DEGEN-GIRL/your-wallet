//! `다른 기기에서도 씀` (2026-12-12 A7-7, spec/15 §1.2, §18 127; Android only): an account the
//! person also uses on another device (the same recovery words in the Windows app, another
//! phone) shows the band `이 계정은 다른 기기에서도 씁니다. 대기 거래를 확인하세요` on its send
//! screens. The switch is a check box on the chain tab's account card, the marks are the sealed
//! meta's optional key `android_other_device` (`crate::meta::OtherDevice`, spec/02 §5.3).
//!
//! An account's identity is its chain and the words that name it in the meta: `evm:` and the
//! lower-case address (the `HyperCore` sends of the same key share it), `sol:` and the address,
//! `btc:`, the network and the account identity's JSON (one Bitcoin account has many
//! addresses), `zec:`, the network and the public key. Nothing here reads a key or the vault.
//!
//! Windows never draws the switch (the shell flag `PlatformFlags::other_device`), never writes
//! the key, and keeps a value written by an Android build unread (the meta's unknown keys).

use crate::logging::{self, Field};
use crate::meta::Tab;
use crate::wallet::{AppMode, Wallet};

impl Wallet {
    /// The identity of the account the tab `tab` shows selected (module doc), `None` when it
    /// has none (no meta, no account of the network).
    #[must_use]
    pub(crate) fn other_device_id(&self, tab: Tab) -> Option<String> {
        match tab {
            Tab::Evm => self
                .selected_account()
                .map(|(address, _, _)| format!("evm:{}", address.to_lower_hex())),
            Tab::Sol => self
                .sol_selected()
                .map(|(_, _, address)| format!("sol:{}", address.to_base58())),
            Tab::Btc => {
                let ctx = self.btc_ctx();
                let account = yw_core::btc::meta::account_id_to_json(&ctx.active_id());
                let text = String::from_utf8(yw_json::to_vec(&account)).ok()?;
                Some(format!("btc:{}:{text}", ctx.net().settings_name()))
            }
            Tab::Zec => self.zec_account().map(|account| {
                format!(
                    "zec:{}:{}",
                    account.network.name(),
                    yw_core::hex::encode(&account.pubkey)
                )
            }),
        }
    }

    /// Whether the send screen of the account `id` shows the band (its switch is on, or the
    /// meta's value could not be read).
    #[must_use]
    pub(crate) fn other_device_band(&self, id: Option<&str>) -> bool {
        self.meta
            .as_ref()
            .is_some_and(|meta| id.is_some_and(|id| meta.other_device.shows_band(id)))
    }

    /// The tag of the account `id` that its check box's press carries (2026-12-12 A7-7 review):
    /// the first four bytes of the identity's SHA-256, plain data that names no key.
    #[must_use]
    pub(crate) fn other_device_tag(id: &str) -> u32 {
        let [a, b, c, d, ..] = yw_core::codec::sha256(id.as_bytes());
        u32::from_be_bytes([a, b, c, d])
    }

    /// Whether the switch of the account `id` is on.
    #[must_use]
    pub(crate) fn other_device_marked(&self, id: &str) -> bool {
        self.meta
            .as_ref()
            .is_some_and(|meta| meta.other_device.is_marked(id))
    }

    /// The switch on the account card of the main screen's tab, turned to `on` (`None`: the
    /// state the box was drawn with, turned over), for the account whose tag the box was drawn
    /// with only (2026-12-12 A7-7 review: a press for an account no longer selected does
    /// nothing; before, it marked whichever account was selected). Only while unlocked; saved in
    /// the meta. A value this build could not read is kept and the switch says so (A7-7 review).
    pub(crate) fn other_device_set(&mut self, on: Option<bool>, tag: u32) {
        if !matches!(self.mode, AppMode::Unlocked { .. }) {
            return;
        }
        let Some(tab) = self.meta.as_ref().map(|meta| meta.prefs.tab) else {
            return;
        };
        let Some(id) = self.other_device_id(tab) else {
            return;
        };
        if Self::other_device_tag(&id) != tag {
            logging::warn("app", "other_device.stale", &[]);
            self.refresh();
            return;
        }
        let on = on.unwrap_or_else(|| !self.other_device_marked(&id));
        let Some(meta) = self.meta.as_mut() else {
            return;
        };
        let before = meta.other_device.clone();
        if let Err(refusal) = meta.other_device.set(&id, on) {
            use crate::meta::OtherDeviceRefusal;
            use crate::screen::build::device_key::text;
            let (event, line) = match refusal {
                OtherDeviceRefusal::Full | OtherDeviceRefusal::Invalid => {
                    ("other_device.full", text::OTHER_DEVICE_FULL)
                }
                OtherDeviceRefusal::Unread => ("other_device.unread", text::OTHER_DEVICE_UNREAD),
            };
            logging::warn("app", event, &[]);
            self.banner(None, line.get(self.settings.language).to_owned());
            self.refresh();
            return;
        }
        if meta.other_device != before {
            // Explain the setting when first enabled. The disclosure can then
            // be closed without changing the mark or the send-screen warning.
            self.panels.device_help = on;
            logging::info(
                "app",
                "settings.other_device",
                &[
                    ("on", Field::Word(if on { "yes" } else { "no" })),
                    (
                        "count",
                        Field::Num(u64::try_from(meta.other_device.len()).unwrap_or(u64::MAX)),
                    ),
                ],
            );
            self.save_meta();
        }
        self.refresh();
    }
}
