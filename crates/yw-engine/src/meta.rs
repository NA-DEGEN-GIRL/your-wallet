//! The decrypted `meta.ywm` JSON (`schema = "yw-meta/3"`, spec/02 §5.3) and its `prefs` object
//! (spec/04 §6.4). yw-core only seals bytes; this module parses and writes the JSON with yw-json.
//! Duplicate keys, a missing known key or an invalid value reject the whole document (the key
//! worker reports it as `SidecarUnsupported`, E-VLT-006: the file opened with the wallet's key, so
//! a build of this app wrote it — usually a newer one), except `prefs`, which falls back to its
//! default on any error.
//! Unknown top-level keys (a newer minor version's) are kept and written back after the known keys
//! (spec/04 §6.6, spec/02 §5.3). The imported-key keys (`sol_raw_accounts`, `sol_raw_selected`)
//! are optional on read (files written before key import lack them) and always written after
//! `prefs`; `btc_accounts` (spec/08 §12.3a) is optional too and written last. Imported Bitcoin
//! keys have no list of their own: each is a single-key account in `btc_accounts`. The optional
//! `token_view` (hidden token rows, `crate::token_view`) is written only when not the default and
//! falls back to the default when invalid, like `prefs`; so do `address_book_favorites`,
//! `hw_card_names` (2026-11-15: the `YubiKey` card names) and `btc_account_view` (2026-11-15: the
//! Bitcoin accounts' names and hidden marks), which read as empty when invalid.

pub use yw_core::btc::meta::BTC_ACCOUNTS_EXT_KEY;
use yw_core::btc::meta::{BtcAccounts, BtcMeta, btc_meta_from_values, btc_meta_values};
use yw_core::lang::{Lang, Tpl};
use yw_json::{Limits, Number, Object, Value};

use crate::network::NetworkId;
use crate::text::{is_valid_label, json_object, json_object_owned, json_str, json_u64};
use crate::token_view::{TOKEN_VIEW_KEY, TokenView};

/// Schema tag.
pub const META_SCHEMA: &str = "yw-meta/3";
/// Derived EVM accounts bound.
pub const MAX_EVM_ACCOUNTS: usize = 100;
/// Imported keys bound, per chain (EVM, Solana, Bitcoin; spec/02 §5.3).
pub const MAX_RAW_ACCOUNTS: usize = 15;
/// Largest account index (`AccountIndex`, spec/02 §3.3).
pub const MAX_ACCOUNT_INDEX: u64 = 999;
/// Address-book bound (all chains together).
pub const MAX_ADDRESS_BOOK: usize = 500;
/// Connected-sites bound.
pub const MAX_SITES: usize = 256;
/// User tokens per EVM network.
pub const MAX_TOKENS_PER_NETWORK: usize = 100;
const MAX_TOKENS_TOTAL: usize = 1_000;
const MAX_ACTIVITY_PER_NETWORK: usize = 500;
const MAX_ACTIVITY_TOTAL: usize = 3_000;
// (2026-12-16: 6ff09173 rejects both extra row fields and new statuses, but keeps unknown
// top-level keys. Keep the richer status in memory, including the journal overlay, only.)
const EVM_DROP_REASONS: &str = "evm_drop_reasons";
/// Largest meta plaintext (spec/02 §5.2).
const META_MAX_BYTES: usize = 8 * 1_024 * 1_024;
/// The top-level keys of `yw-meta/3`, in write order.
const KEYS: [&str; 10] = [
    "schema",
    "evm_accounts",
    "evm_raw_accounts",
    "sol_accounts",
    "btc",
    "address_book",
    "connected_sites",
    "tokens",
    "activity",
    "prefs",
];
/// Imported-key keys added with key import: optional on read, written after `prefs`.
const OPTIONAL_KEYS: [&str; 2] = ["sol_raw_accounts", "sol_raw_selected"];

/// The optional top-level key of the non-primary BTC accounts (spec/08 §12.3a): written after
/// the required keys when there is something to store; a file without it has no such accounts.
pub const BTC_ACCOUNTS_KEY: &str = "btc_accounts";

/// The optional top-level keys of the Solana and Bitcoin dApp grants (spec/02 §5.3, spec/05
/// §4.9): written only when non-empty, kept unread (as unknown keys) by earlier versions.
pub const SOL_SITES_KEY: &str = "sol_sites";
/// See [`SOL_SITES_KEY`].
pub const BTC_SITES_KEY: &str = "btc_sites";

/// The optional top-level key of the security settings snapshot (review M1/L15,
/// `crate::settings::SecuritySnapshot`): written whenever the app has one; absent in files of
/// earlier versions, which keep it unread (as an unknown key) when they write.
pub const SECURITY_KEY: &str = "security_settings";
/// The optional top-level key of the highest `vault.ywv` generation seen with this meta
/// (review L17): a smaller generation at the next unlock means `vault.ywv` was rolled back on its
/// own. Written when non-zero.
pub const VAULT_SEEN_KEY: &str = "vault_generation_seen";
/// The optional top-level key of the last journal reset (2026-11-10, spec/04 §2.5): Unix seconds
/// of `격리하고 새로 시작` on a `journal.ywj` that did not open. A transaction the old journal
/// tracked may still confirm without a record, so for a while after it the Bitcoin send form asks
/// for a check and Solana and Zcash sends wait (the App's sidecar code). Written when non-zero.
pub const JOURNAL_RESET_KEY: &str = "journal_reset_at";

/// The optional top-level key of fingerprint unlock (2026-12-04 A5-4, spec/02 §5.3, spec/15
/// §6.2): `true` while the user has it on (Android only; `bio.ywb` and `yw.bio.v1` hold the
/// rest). Written only when `true`; any other value rejects the document like every security
/// key, so a meta that says off can never be read as on. Kept unread (as an unknown key) by
/// earlier versions.
pub const BIO_UNLOCK_KEY: &str = "android_bio_unlock";

/// The optional top-level key of fingerprint approval (2026-12-04 A5-5, spec/02 §5.3, spec/15
/// §6.4): `"on"`, `"off"` or `"unknown"` ([`BioConfirm`]); absent only while it was never on
/// (Android only; the Keystore key `yw.confirm.v1` holds the rest). Any other value rejects the
/// document like every security key. Kept unread (as an unknown key) by earlier versions.
pub const BIO_CONFIRM_KEY: &str = "android_bio_confirm";

/// The optional top-level key of the last vault rollback notice that made fingerprint approval
/// "unknown" (2026-12-04 A5-5 review, spec/02 §5.3, spec/15 §6.4 (ㄹ)): `[seen, found]`, the
/// `vault_generation_seen` and the smaller `vault.ywv` generation of that notice. The same pair at
/// a later unlock is the same incident: the switch the password chose since then stays (before,
/// every unlock of a rolled-back vault wrote "unknown" again over the user's choice). Two u64 with
/// `found < seen`; any other value rejects the document. Android only; kept unread (as an unknown
/// key) by earlier versions.
pub const BIO_CONFIRM_ROLLBACK_KEY: &str = "android_bio_confirm_rollback";

/// The optional top-level key of the `YubiKey` NFC signing switch (2026-12-09 A6-4, spec/02 §5.3,
/// spec/15 §10, §18 66, 116): `true` while the user has it on (Android only; off by default until
/// the owner's real-card check P0-17). Sealed here, not in `settings.json`, which the same-UID
/// `:browser` process could write (A3 plan critique 19). Written only when `true`; any other value
/// rejects the document like every security key, so a meta that says off can never be read as
/// on. Kept unread (as an unknown key) by earlier versions.
pub const CARD_NFC_KEY: &str = "android_card_nfc";

/// The optional top-level key of the background lock time (2026-12-11 A7-4, spec/02 §5.3, spec/15
/// §5.4): the minutes the app may stay in the background before the lock, 0–10 (0: as soon as the
/// started-Activity count stayed 0 for the 500 ms settle). Android only; written only when not
/// the default [`BACKGROUND_LOCK_DEFAULT_MIN`]. Sealed here, not in `settings.json`, which the
/// same-UID `:browser` process could write (A3 plan critique 19, as [`CARD_NFC_KEY`]). A value
/// this build cannot read (not an integer 0–10) reads as 0, the strictest time, and the document
/// is kept (2026-12-11 A7-4: a lock time is no reason to refuse the wallet's meta, and the
/// strictest reading never widens). Kept unread (as an unknown key) by earlier versions.
pub const BACKGROUND_LOCK_KEY: &str = "android_background_lock";

/// The background lock time when [`BACKGROUND_LOCK_KEY`] is absent (spec/15 §5.4: 1 minute).
pub const BACKGROUND_LOCK_DEFAULT_MIN: u8 = 1;

/// The longest background lock time (spec/15 §5.4: 10 minutes).
pub const BACKGROUND_LOCK_MAX_MIN: u8 = 10;

/// The background lock times the settings offer, in minutes (2026-12-11 A7-4, spec/15 §5.4: a
/// choice each, as the log level's; the meta reads any whole minute 0–10).
pub const BACKGROUND_LOCK_CHOICES: [u8; 5] = [0, 1, 2, 5, 10];

/// The optional top-level key of the in-app browser's bookmarks (2026-12-07 A4-11, spec/02
/// §5.3, spec/15 §7.1, §18 65): an array of at most 50 `https` URLs
/// (`crate::browser::bookmark`). Android only; written only when not empty. A value this build
/// cannot read shows no bookmark and is kept as read, written back unchanged (2026-12-07 A4-11
/// review; before, it read as none and was gone at the next save); the document is kept. Kept
/// unread (as an unknown key) by earlier versions.
pub const BROWSER_BOOKMARKS_KEY: &str = "android_browser_bookmarks";

/// The optional top-level key of the in-app browser's first-run notice (2026-12-07 A4-11,
/// spec/02 §5.3, spec/15 §7.4): `true` once the person acknowledged it. Android only; written
/// only when `true`. Any other value reads as not seen (the notice shows again; the document is
/// kept) and is written back unchanged until the notice is acknowledged (2026-12-07 A4-11
/// review; before, it was dropped at the next save). Kept unread (as an unknown key) by earlier
/// versions.
pub const BROWSER_NOTICE_KEY: &str = "android_browser_notice";

/// The optional top-level key of the in-app browser's visited sites (2026-12-17, spec/02 §5.3,
/// spec/15 §7.1, §18 144): an array of at most 100 `https` origins, newest first
/// (`crate::browser::history`), which the address bar suggests. Android only (Windows never
/// draws, changes or writes it); written only when not empty. A value this build cannot read
/// suggests nothing and is kept as read, written back unchanged, as the bookmarks' (the document
/// is kept); `방문 기록 지우기` and the site-data wipe drop it. Kept unread (as an unknown key) by
/// earlier versions.
pub const BROWSER_HISTORY_KEY: &str = "android_browser_history";

/// The optional top-level key of `다른 기기에서도 씀` (2026-12-12 A7-7, spec/02 §5.3, spec/15 §1.2,
/// §18 127): the accounts the person also uses on another device, each an account identity of
/// [`OtherDevice`] (`evm:`, `sol:`, `btc:` or `zec:` and the chain's own account words). Android
/// only (Windows never shows the switch and never writes the key); written only when not empty.
/// A value this build cannot read shows the send band on every send screen (a warning is never
/// hidden by a value it cannot read) and is kept as read and written back unchanged; the switch
/// changes nothing then (2026-12-12 A7-7 review: before, a switch replaced it with this build's
/// list); the document is kept. Kept unread (as an unknown key) by earlier versions.
pub const OTHER_DEVICE_KEY: &str = "android_other_device";

/// The optional top-level key of the last `HyperCore` action nonce this wallet issued
/// (2026-12-13 A7-12, spec/02 §5.3, spec/11 §4, review F-05): Unix ms, kept so the next nonce is
/// `max(now, last + 1)` — strictly increasing for every account, across restarts and a clock set
/// back (Hyperliquid takes each nonce once per signer). Both platforms; written only when not 0.
/// A value this build cannot read reads as 0 (the document is kept; the next action writes a
/// readable one, and a nonce used twice is refused by Hyperliquid, never run twice). Kept unread
/// (as an unknown key) by earlier versions.
pub const HC_LAST_NONCE_KEY: &str = "hypercore_last_nonce";
/// The optional top-level key of the card signature nonce record (2026-12-13 A7-13, spec/02 §5.3,
/// spec/10 §6.6; `yw_core::yubikey::nonce::NonceRecord`): per card public key, the hashed `r`
/// and digest of the last 256 card signatures and whether the key is blocked for a repeated
/// nonce. Both platforms; written only when not empty, by the key worker only (it lays its copy
/// over every meta the wallet saves). Any value this build does not write rejects the document
/// like every security key, so a meta that says blocked can never be read as not blocked. Kept
/// unread (as an unknown key) by earlier versions.
pub const HW_CARD_NONCES_KEY: &str = "hw_card_nonces";

/// The most accounts [`OTHER_DEVICE_KEY`] holds (2026-12-12 A7-7).
pub const MAX_OTHER_DEVICE: usize = 256;

/// The longest account identity of [`OTHER_DEVICE_KEY`], in bytes (2026-12-12 A7-7).
pub const OTHER_DEVICE_ID_MAX: usize = 256;

/// The prefixes of an account identity of [`OTHER_DEVICE_KEY`] (2026-12-12 A7-7).
pub const OTHER_DEVICE_PREFIXES: [&str; 4] = ["evm:", "sol:", "btc:", "zec:"];

/// `android_other_device` (2026-12-12 A7-7, spec/15 §1.2, [`OTHER_DEVICE_KEY`]): the accounts
/// marked `다른 기기에서도 씀`, whose send screens show the band
/// `이 계정은 다른 기기에서도 씁니다. 대기 거래를 확인하세요`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OtherDevice {
    /// The marked accounts' identities, in the order they were marked.
    ids: Vec<String>,
    /// A value this build cannot read, kept as read (every send screen shows the band).
    unread: Option<Value>,
}

impl OtherDevice {
    /// Whether `id` is an account identity this key may hold: a known prefix and more, graphic
    /// ASCII only, at most [`OTHER_DEVICE_ID_MAX`] bytes.
    #[must_use]
    pub fn valid_id(id: &str) -> bool {
        id.len() <= OTHER_DEVICE_ID_MAX
            && OTHER_DEVICE_PREFIXES
                .iter()
                .any(|prefix| id.len() > prefix.len() && id.starts_with(prefix))
            && id.bytes().all(|byte| byte.is_ascii_graphic())
    }

    /// The value of the file: a list of distinct valid identities, at most
    /// [`MAX_OTHER_DEVICE`]; anything else is kept unread.
    #[must_use]
    pub fn from_meta(value: &Value) -> Self {
        let read = value.as_array().and_then(|items| {
            if items.len() > MAX_OTHER_DEVICE {
                return None;
            }
            let mut ids: Vec<String> = Vec::with_capacity(items.len());
            for item in items {
                let id = item.as_str().filter(|id| Self::valid_id(id))?;
                if ids.iter().any(|seen| seen == id) {
                    return None;
                }
                ids.push(id.to_owned());
            }
            Some(ids)
        });
        read.map_or_else(
            || Self {
                ids: Vec::new(),
                unread: Some(value.clone()),
            },
            |ids| Self { ids, unread: None },
        )
    }

    /// What is written: the list when not empty, else the unread value, else nothing.
    #[must_use]
    pub fn meta_value(&self) -> Option<Value> {
        if !self.ids.is_empty() {
            return Some(Value::Array(
                self.ids.iter().map(|id| json_str(id)).collect(),
            ));
        }
        self.unread.clone()
    }

    /// Whether the switch of `id` is on.
    #[must_use]
    pub fn is_marked(&self, id: &str) -> bool {
        self.ids.iter().any(|marked| marked == id)
    }

    /// Whether the send screen of `id` shows the band: its switch is on, or the file's value
    /// could not be read (then every account's does).
    #[must_use]
    pub fn shows_band(&self, id: &str) -> bool {
        self.unread.is_some() || self.is_marked(id)
    }

    /// Whether the file's value could not be read.
    #[must_use]
    pub const fn unread(&self) -> bool {
        self.unread.is_some()
    }

    /// The number of marked accounts.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// Whether no account is marked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// Turns the switch of `id` on or off.
    ///
    /// # Errors
    ///
    /// Nothing changed: [`OtherDeviceRefusal::Unread`] while the file's value could not be read
    /// (it is kept, with the band on every account; 2026-12-12 A7-7 review: before, any change
    /// dropped it and started from this build's empty list, so the marks a newer build wrote for
    /// every other account were lost without a word), [`OtherDeviceRefusal::Invalid`] for an
    /// invalid identity, [`OtherDeviceRefusal::Full`] when the list is full.
    pub fn set(&mut self, id: &str, on: bool) -> Result<(), OtherDeviceRefusal> {
        if self.unread.is_some() {
            return Err(OtherDeviceRefusal::Unread);
        }
        if !Self::valid_id(id) {
            return Err(OtherDeviceRefusal::Invalid);
        }
        let marked = self.is_marked(id);
        if on && !marked && self.ids.len() >= MAX_OTHER_DEVICE {
            return Err(OtherDeviceRefusal::Full);
        }
        if on && !marked {
            self.ids.push(id.to_owned());
        } else if !on {
            self.ids.retain(|marked| marked != id);
        }
        Ok(())
    }
}

/// Why [`OtherDevice::set`] changed nothing (2026-12-12 A7-7 review).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OtherDeviceRefusal {
    /// The file's value could not be read (a newer build's, or damaged): kept as it is.
    Unread,
    /// Not an account identity this key may hold.
    Invalid,
    /// [`MAX_OTHER_DEVICE`] accounts are marked already.
    Full,
}

/// Fingerprint approval's switch in the meta (spec/15 §6.4: three states and "never").
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BioConfirm {
    /// No value: never turned on (the key is not written). Not "off": with `yw.confirm.v1` or
    /// `bio.ywb` present it reads as [`Self::Unknown`] (spec/15 §6.4 (ㄱ), (ㄴ)).
    #[default]
    Never,
    /// On: every approval asks for a fingerprint bound to its digest.
    On,
    /// Off, chosen with the password.
    Off,
    /// Not known (a fresh or restored meta, a rollback, a key without a value): approvals are
    /// blocked until the password chooses on or off.
    Unknown,
}

impl BioConfirm {
    /// The value written (`None`: the key is left out).
    #[must_use]
    pub const fn word(self) -> Option<&'static str> {
        match self {
            Self::Never => None,
            Self::On => Some("on"),
            Self::Off => Some("off"),
            Self::Unknown => Some("unknown"),
        }
    }
}

/// The optional top-level key of the address-book favorites (spec/02 §5.3, spec/04 §2.10):
/// `[{"chain": "evm"|"sol"|"btc", "address": string}]` naming `address_book` entries, in the
/// order they were starred. A view preference kept apart from the entries because earlier
/// versions reject an `AddressBookEntry` with an extra member (the whole meta would become
/// unreadable, E-VLT-006) but keep an unknown top-level key unread and write it back. Written
/// only when non-empty; an invalid value falls back to no favorites (like `token_view`), and
/// names of entries that no longer exist are dropped on read.
pub const BOOK_FAVORITES_KEY: &str = "address_book_favorites";

/// The optional top-level key of the `YubiKey` accounts (spec/10 §8, §13): labels, hidden flags,
/// the Solana selection and the cards still on default PINs. The truth source is vault tag 5
/// (the accounts and addresses are recomputed from it at unlock); written only when not the
/// default, kept unread (as an unknown key) by earlier versions.
pub const HW_ACCOUNTS_KEY: &str = "hw_accounts";
/// `hw_accounts` bound per chain (8 cards × 24 slots).
pub const MAX_HW_ACCOUNTS: usize = 192;
/// `hw_accounts.defaults` bound (`MAX_CARDS`).
const MAX_HW_DEFAULTS: usize = 8;
const HW_KEYS: [&str; 4] = ["evm", "sol", "sol_selected", "defaults"];

/// The optional top-level key of the `YubiKey` card names (spec/10 §8, 2026-11-15):
/// `[{"serial": u32, "name": Label}]`, at most one per enrolled card (8), serial ascending and
/// unique, no two cards with the same name, names without `#` (the serial is always shown next
/// to the name as `name (#serial)`, so a name cannot pose as another card's serial). Kept apart
/// from `hw_accounts`, which earlier versions decode strictly (an extra member would make the
/// whole meta unreadable, E-VLT-006). Written only when non-empty; an invalid value falls back to
/// no names (like `address_book_favorites`) and never rejects the document. Serials no tag-5
/// record holds are dropped at unlock (`reconcile_hardware`). Names are labels: never logged.
pub const HW_CARD_NAMES_KEY: &str = "hw_card_names";

/// The optional top-level key of the Bitcoin accounts' names and hidden marks (spec/08 §12.3d,
/// 2026-11-15): an array of `{"network": "mainnet"|"testnet4", "account": Id, "label"?: Label,
/// "hidden"?: true}`, at most one entry per account, where `Id` is an account identity in the
/// `btc_accounts.selected` forms (`{"mnemonic": …}` for an added mnemonic's account, as
/// `btc_accounts_mn.selected`). Kept apart from `btc`,
/// `btc_accounts`, `btc_accounts_ext` and `btc_accounts_mn`, which earlier versions decode
/// strictly (an extra member would make the whole meta unreadable, E-VLT-006). Written only when
/// non-empty; an invalid value falls back to no names and no hidden accounts (like
/// `hw_card_names`) and never rejects the document; entries of accounts the document no longer
/// has are dropped on read and never written. Labels are never logged (D28).
pub const BTC_ACCOUNT_VIEW_KEY: &str = "btc_account_view";
/// `btc_account_view` bound: every account of `btc_accounts` and the BIP84 account 0 of each
/// network.
const MAX_BTC_VIEW: usize = yw_core::btc::meta::MAX_BTC_ACCOUNTS + 2;

/// The banner when the meta remembers a newer `vault.ywv` generation (review L17): {0} the
/// generation the meta saw, {1} the file's. 2026-11-22 (spec/15 §11.4 S4d E0a): was yw-app
/// `ui::screens::rollback_text`, its text `ui::screens::text::ROLLBACK`.
#[must_use]
pub fn rollback_text(lang: Lang, seen: u64, found: u64) -> String {
    text::ROLLBACK.fill(lang, [&seen.to_string(), &found.to_string()])
}

/// The optional top-level key of the recovery phrases (spec/02 §5.3, 2026-11-07 "여러 복구
/// 단어"): `[{"record_id": Hex16, "label": Label, "evm": Account[]}]`, one entry per vault
/// `Bip39` record in vault order. The primary (first) mnemonic's accounts stay in
/// `evm_accounts` (its `evm` is `[]`); the others' EVM accounts `m/44'/60'/0'/0/i` live here,
/// apart from `evm_accounts` because earlier versions reject an `Account` with an extra member.
/// Not written for a wallet with one mnemonic under its default label. Strict like
/// `hw_accounts` (an invalid value rejects the document).
pub const MNEMONICS_KEY: &str = "mnemonics";
const MNEMONIC_KEYS: [&str; 3] = ["record_id", "label", "evm"];
/// The default account and recovery-phrase labels (spec/14, 2026-11-14). Labels are stored
/// data: a default label is written in the app language of the moment and never translated later
/// (the user may rename it); when numbering, the default labels of both languages count.
/// 2026-11-22 (spec/15 §11.4 S4d E0a): also `ROLLBACK`, the banner of [`super::rollback_text`]
/// (was yw-app `ui::screens::text`; wording unchanged).
pub mod text {
    yw_core::texts! {
        /// Default label of a recovery phrase: {0} its number.
        MNEMONIC_LABEL(1) = "복구 단어 {0}" / "Recovery words {0}";
        /// Default label of an imported EVM key: {0} number.
        EVM_IMPORTED_LABEL(1) = "가져온 계정 {0}" / "Imported account {0}";
        /// Default label of an imported Solana key: {0} number.
        SOL_IMPORTED_LABEL(1) = "가져온 Solana {0}" / "Imported Solana {0}";
        /// Default label of a new EVM account of any recovery phrase: {0} number.
        EVM_ACCOUNT_LABEL(1) = "계정 {0}" / "Account {0}";
        /// Default label of a new Solana account of any recovery phrase: {0} number.
        SOL_ACCOUNT_LABEL(1) = "Solana {0}" / "Solana {0}";
        /// Default label of a Bitcoin account of either network (2026-11-15, `btc_account_view`):
        /// {0} number.
        BTC_ACCOUNT_LABEL(1) = "Bitcoin {0}" / "Bitcoin {0}";
        /// The banner when the meta remembers a newer `vault.ywv` generation: {0} seen, {1} found.
        ROLLBACK(2) = "지갑 파일(vault.ywv)이 예전 사본으로 바뀌었을 수 있습니다: 이 지갑은 세대 {0}까지 저장했는데 지금 파일은 세대 {1}입니다. 직접 백업에서 되돌린 것이 아니라면 지운 계정·키가 다시 나타나거나 최근 변경이 사라졌을 수 있으니 확인하세요."
            / "The wallet file (vault.ywv) may have been replaced by an older copy: this wallet saved up to generation {0}, but the file is now generation {1}. Unless you restored it from a backup yourself, removed accounts or keys may have come back or recent changes may be lost, so check.";
    }
}

pub use text::{
    BTC_ACCOUNT_LABEL, EVM_ACCOUNT_LABEL, EVM_IMPORTED_LABEL, MNEMONIC_LABEL, SOL_ACCOUNT_LABEL,
    SOL_IMPORTED_LABEL,
};

/// The default-label prefix before 2026-11-08, `니모닉 ` (stored labels keep it; it counts as
/// default). Recognised only, never written, so it is not a catalogue text.
pub const LEGACY_MNEMONIC_LABEL_PREFIX: &str = "\u{B2C8}\u{BAA8}\u{B2C9} ";

/// `N` of a label written from the default template `label` in either language; `None` for a
/// label the user chose.
#[must_use]
pub fn label_number(label: Tpl<1>, text: &str) -> Option<usize> {
    Lang::ALL.into_iter().find_map(|lang| {
        let (prefix, suffix) = label.template(lang).split_once("{0}")?;
        text.strip_prefix(prefix)?
            .strip_suffix(suffix)?
            .parse()
            .ok()
    })
}

/// `N` of a default recovery-phrase label (`복구 단어 N`, `Recovery words N`, or `니모닉 N`
/// written by earlier versions); `None` for a label the user chose.
#[must_use]
pub fn default_mnemonic_number(label: &str) -> Option<usize> {
    label_number(MNEMONIC_LABEL, label).or_else(|| {
        label
            .strip_prefix(LEGACY_MNEMONIC_LABEL_PREFIX)?
            .parse()
            .ok()
    })
}

/// One recovery phrase of meta `mnemonics`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MnemonicEntry {
    /// The vault `Bip39` record id (the mnemonic id).
    pub record_id: [u8; 16],
    /// Label (`복구 단어 N` by default; `니모닉 N` before 2026-11-08).
    pub label: String,
    /// EVM accounts of this mnemonic (index ascending, index 0 first; empty for the primary
    /// mnemonic, whose accounts are `evm_accounts`).
    pub evm: Vec<Account>,
}

impl MnemonicEntry {
    /// The next EVM account index of this mnemonic (`None` at 100 accounts or index 999).
    #[must_use]
    pub fn next_index(&self) -> Option<u32> {
        if self.evm.len() >= MAX_EVM_ACCOUNTS {
            return None;
        }
        let next = self
            .evm
            .iter()
            .map(|account| account.index)
            .max()
            .map_or(Some(0), |max| max.checked_add(1))?;
        (u64::from(next) <= MAX_ACCOUNT_INDEX).then_some(next)
    }
}

fn parse_mnemonics(value: Option<&Value>) -> Option<Vec<MnemonicEntry>> {
    let Some(value) = value else {
        return Some(Vec::new());
    };
    let list = value.as_array()?;
    if list.len() > yw_core::vault::MAX_MNEMONICS {
        return None;
    }
    let mut out: Vec<MnemonicEntry> = Vec::with_capacity(list.len());
    for item in list {
        let object = item.as_object()?;
        if !exact_keys(object, &MNEMONIC_KEYS) {
            return None;
        }
        let record_id = parse_hex16(object.get("record_id")?.as_str()?)?;
        let label = object.get("label")?.as_str()?;
        let evm = HwAccounts::parse_list(object.get("evm")?, true)?;
        if !is_valid_label(label)
            || out.iter().any(|entry| entry.record_id == record_id)
            || evm.len() > MAX_EVM_ACCOUNTS
            || evm.first().is_some_and(|account| account.index != 0)
        {
            return None;
        }
        out.push(MnemonicEntry {
            record_id,
            label: label.to_owned(),
            evm,
        });
    }
    Some(out)
}

fn mnemonics_json(entries: &[MnemonicEntry]) -> Value {
    Value::Array(
        entries
            .iter()
            .map(|entry| {
                json_object(vec![
                    (
                        "record_id",
                        json_str(&yw_core::hex::encode(&entry.record_id)),
                    ),
                    ("label", json_str(&entry.label)),
                    (
                        "evm",
                        Value::Array(entry.evm.iter().map(account_json).collect()),
                    ),
                ])
            })
            .collect(),
    )
}

/// The optional top-level key of the Solana and Zcash accounts of added mnemonics (spec/02
/// §5.3, §8.6): `{"version": 1, "sol": [{"mnemonic": Hex16, "index", "label", "address",
/// "hidden"}], "sol_selected": null | {"mnemonic": Hex16, "index": u32}, "zec": {"mainnet"?:
/// {"mnemonic": Hex16, "a": u32, "b": u32, "pubkey": hex66}, "testnet"?: …}}`. Kept apart from
/// `sol_accounts`, `prefs`, `zcash` and `mnemonics` because earlier builds parse those strictly (an
/// extra member would make them reject the document or drop the entry). Written only when not
/// empty; strict (an invalid value rejects the document, like `hw_accounts`). Bitcoin accounts
/// of added mnemonics are `btc_accounts_mn` (spec/08 §12.3c).
pub const MNEMONIC_ACCOUNTS_KEY: &str = "mnemonic_accounts";
const MNEMONIC_ACCOUNTS_VERSION: u64 = 1;
const MN_ACCOUNTS_KEYS: [&str; 4] = ["version", "sol", "sol_selected", "zec"];
const MN_SOL_KEYS: [&str; 5] = ["mnemonic", "index", "label", "address", "hidden"];

/// meta `mnemonic_accounts` (Solana part; the Zcash part lives in `Meta::zcash` in memory).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MnemonicAccounts {
    /// Solana standard accounts `m/44'/501'/i'/0'` of added mnemonics: (mnemonic record id,
    /// account; `address` = base58 display cache), grouped by mnemonic, index ascending.
    pub sol: Vec<([u8; 16], Account)>,
    /// The selected Solana account is this one (after `hw_accounts.sol_selected`, before
    /// `sol_raw_selected` and `prefs.sol_account`).
    pub sol_selected: Option<([u8; 16], u32)>,
}

impl MnemonicAccounts {
    /// The Solana accounts of mnemonic `id`.
    pub fn sol_of(&self, id: [u8; 16]) -> impl Iterator<Item = &Account> {
        self.sol
            .iter()
            .filter(move |(mnemonic, _)| *mnemonic == id)
            .map(|(_, account)| account)
    }

    /// The next Solana index of mnemonic `id` (`None` at 100 accounts or index 999).
    #[must_use]
    pub fn next_sol_index(&self, id: [u8; 16]) -> Option<u32> {
        if self.sol_of(id).count() >= MAX_EVM_ACCOUNTS {
            return None;
        }
        let next = self
            .sol_of(id)
            .map(|account| account.index)
            .max()
            .map_or(Some(0), |max| max.checked_add(1))?;
        (u64::from(next) <= MAX_ACCOUNT_INDEX).then_some(next)
    }

    /// Adds (or replaces) account `account.index` of mnemonic `id`, keeping the order.
    pub fn upsert_sol(&mut self, id: [u8; 16], account: Account) {
        if let Some(slot) = self
            .sol
            .iter_mut()
            .find(|(mnemonic, known)| *mnemonic == id && known.index == account.index)
        {
            slot.1 = account;
        } else {
            self.sol.push((id, account));
        }
        let order: Vec<[u8; 16]> = self.sol.iter().fold(Vec::new(), |mut seen, (mnemonic, _)| {
            if !seen.contains(mnemonic) {
                seen.push(*mnemonic);
            }
            seen
        });
        self.sol.sort_by_key(|(mnemonic, known)| {
            (
                order.iter().position(|id| id == mnemonic).unwrap_or(0),
                known.index,
            )
        });
    }

    /// Drops every account of mnemonic `id` and a selection naming one.
    pub fn remove_mnemonic(&mut self, id: [u8; 16]) {
        self.sol.retain(|(mnemonic, _)| *mnemonic != id);
        if self
            .sol_selected
            .is_some_and(|(mnemonic, _)| mnemonic == id)
        {
            self.sol_selected = None;
        }
    }

    fn from_json(value: Option<&Value>, zcash: &mut crate::zec::meta::ZcashMeta) -> Option<Self> {
        let Some(value) = value else {
            return Some(Self::default());
        };
        let object = value.as_object()?;
        if !exact_keys(object, &MN_ACCOUNTS_KEYS)
            || u64_of(object.get("version")?)? != MNEMONIC_ACCOUNTS_VERSION
        {
            return None;
        }
        let mut out = Self::default();
        let list = object.get("sol")?.as_array()?;
        if list.len() > MAX_EVM_ACCOUNTS.saturating_mul(yw_core::vault::MAX_MNEMONICS) {
            return None;
        }
        for item in list {
            let entry = item.as_object()?;
            if !exact_keys(entry, &MN_SOL_KEYS) {
                return None;
            }
            let id = parse_hex16(entry.get("mnemonic")?.as_str()?)?;
            let account = parse_account(
                &json_object(vec![
                    ("index", entry.get("index")?.clone()),
                    ("label", entry.get("label")?.clone()),
                    ("address", entry.get("address")?.clone()),
                    ("hidden", entry.get("hidden")?.clone()),
                ]),
                false,
            )?;
            if id == [0; 16]
                || out
                    .sol
                    .iter()
                    .any(|(known, other)| *known == id && other.index == account.index)
            {
                return None;
            }
            out.sol.push((id, account));
        }
        out.sol_selected = match object.get("sol_selected")? {
            Value::Null => None,
            other => {
                let selected = other.as_object()?;
                if !exact_keys(selected, &["mnemonic", "index"]) {
                    return None;
                }
                let id = parse_hex16(selected.get("mnemonic")?.as_str()?)?;
                let index = u32::try_from(u64_of(selected.get("index")?)?).ok()?;
                out.sol
                    .iter()
                    .any(|(known, account)| *known == id && account.index == index)
                    .then_some((id, index))
            }
        };
        if !zcash.read_mnemonic_accounts(object.get("zec")?) {
            return None;
        }
        Some(out)
    }

    fn to_json(&self, zcash: &crate::zec::meta::ZcashMeta) -> Option<Value> {
        let zec = zcash.mnemonic_accounts_json();
        if self.sol.is_empty() && self.sol_selected.is_none() && zec.is_none() {
            return None;
        }
        Some(json_object(vec![
            ("version", json_u64(MNEMONIC_ACCOUNTS_VERSION)),
            (
                "sol",
                Value::Array(
                    self.sol
                        .iter()
                        .map(|(id, account)| {
                            json_object(vec![
                                ("mnemonic", json_str(&yw_core::hex::encode(id))),
                                ("index", json_u64(u64::from(account.index))),
                                ("label", json_str(&account.label)),
                                ("address", json_str(&account.address)),
                                ("hidden", Value::Bool(account.hidden)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "sol_selected",
                self.sol_selected.map_or(Value::Null, |(id, index)| {
                    json_object(vec![
                        ("mnemonic", json_str(&yw_core::hex::encode(&id))),
                        ("index", json_u64(u64::from(index))),
                    ])
                }),
            ),
            ("zec", zec.unwrap_or_else(|| json_object(Vec::new()))),
        ]))
    }
}

/// meta `hw_accounts` (spec/10 §8, §13).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HwAccounts {
    /// `YubiKey` EVM accounts: `index` = EVM account `i` (`m/44'/60'/0'/0/i`), `address` = display
    /// cache of the slot-map public key (index ascending).
    pub evm: Vec<Account>,
    /// `YubiKey` Solana accounts (`m/44'/501'/i'/0'` on a PIV slot; base58 cache).
    pub sol: Vec<Account>,
    /// The selected Solana account is this `YubiKey` account (before `sol_raw_selected` and
    /// `prefs.sol_account`).
    pub sol_selected: Option<u32>,
    /// Serials of the cards whose PIN, admin PIN or management key was still the default at
    /// enrolment (the "기본 PIN 사용 중" warning, spec/10 §9.3), ascending.
    pub defaults: Vec<u32>,
}

impl HwAccounts {
    fn parse_list(value: &Value, evm: bool) -> Option<Vec<Account>> {
        let list: Vec<Account> = value
            .as_array()?
            .iter()
            .map(|item| parse_account(item, evm))
            .collect::<Option<_>>()?;
        let ascending = list
            .windows(2)
            .all(|pair| pair.first().map(|a| a.index) < pair.get(1).map(|b| b.index));
        (list.len() <= MAX_HW_ACCOUNTS
            && ascending
            && list.iter().all(|account| !account.address.is_empty()))
        .then_some(list)
    }

    /// Strict decoding (absent = the default).
    fn from_json(value: Option<&Value>) -> Option<Self> {
        let Some(value) = value else {
            return Some(Self::default());
        };
        let object = value.as_object()?;
        if !exact_keys(object, &HW_KEYS) {
            return None;
        }
        let evm = Self::parse_list(object.get("evm")?, true)?;
        let sol = Self::parse_list(object.get("sol")?, false)?;
        let sol_selected = match object.get("sol_selected")? {
            Value::Null => None,
            other => {
                let index = u32::try_from(u64_of(other)?).ok()?;
                sol.iter()
                    .any(|account| account.index == index)
                    .then_some(index)?;
                Some(index)
            }
        };
        let defaults: Vec<u32> = object
            .get("defaults")?
            .as_array()?
            .iter()
            .map(|item| u32::try_from(u64_of(item)?).ok())
            .collect::<Option<_>>()?;
        let ascending = defaults.windows(2).all(|pair| pair.first() < pair.get(1));
        (defaults.len() <= MAX_HW_DEFAULTS && ascending).then_some(Self {
            evm,
            sol,
            sol_selected,
            defaults,
        })
    }

    fn to_json(&self) -> Value {
        json_object(vec![
            (
                "evm",
                Value::Array(self.evm.iter().map(account_json).collect()),
            ),
            (
                "sol",
                Value::Array(self.sol.iter().map(account_json).collect()),
            ),
            (
                "sol_selected",
                self.sol_selected
                    .map_or(Value::Null, |index| json_u64(u64::from(index))),
            ),
            (
                "defaults",
                Value::Array(
                    self.defaults
                        .iter()
                        .map(|serial| json_u64(u64::from(*serial)))
                        .collect(),
                ),
            ),
        ])
    }

    /// Nothing to store (the key is then not written).
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// meta `security_settings` and `vault_generation_seen` (review M1/L15/L17).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MetaSecurity {
    /// The security settings snapshot (`None` until the first check after an unlock creates it).
    pub snapshot: Option<crate::settings::SecuritySnapshot>,
    /// The highest `vault.ywv` generation seen (0 = none recorded).
    pub vault_generation_seen: u64,
    /// `journal_reset_at`: Unix seconds of the last journal reset (0 = none recorded).
    pub journal_reset_at: u64,
}

/// meta `sol_sites` and `btc_sites` as validated JSON values (spec/05 §4.9).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainSites {
    /// `sol_sites`.
    pub sol: Vec<Value>,
    /// `btc_sites`.
    pub btc: Vec<Value>,
    /// `walletconnect` (optional key, spec/13 §8): the relay client key and the `WalletConnect`
    /// sessions, validated by `crate::walletconnect::store`; written only when present.
    pub walletconnect: Option<Value>,
}

const LIMITS: Limits = Limits {
    max_bytes: META_MAX_BYTES,
    max_depth: 16,
    max_nodes: 1_000_000,
    max_items: 1_000_000,
};

/// A derived account (`Account`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    /// Index `i` of `m/44'/60'/0'/0/i`.
    pub index: u32,
    /// Label.
    pub label: String,
    /// Display cache: `0x` + 40 lowercase hex.
    pub address: String,
    /// Hidden from the list.
    pub hidden: bool,
}

/// The default label in `lang` for the next imported key (or account): the template `label`
/// with one more than the highest number among the existing default labels of either language
/// (`len + 1` repeated a number after a removal).
#[must_use]
pub fn next_imported_label<'a>(
    lang: Lang,
    label: Tpl<1>,
    labels: impl IntoIterator<Item = &'a str>,
) -> String {
    label.fill(lang, [&next_label_number(label, labels).to_string()])
}

/// One more than the highest `N` of the labels written from the template `label` in either
/// language (1 when there is none).
#[must_use]
pub fn next_label_number<'a>(label: Tpl<1>, labels: impl IntoIterator<Item = &'a str>) -> usize {
    labels
        .into_iter()
        .filter_map(|text| label_number(label, text))
        .max()
        .unwrap_or(0)
        .saturating_add(1)
}

/// An imported raw EVM key (`RawAccount`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawAccount {
    /// Vault record id.
    pub record_id: [u8; 16],
    /// Label.
    pub label: String,
    /// `0x` + 40 lowercase hex.
    pub address: String,
}

/// An imported Solana key (`SolRawAccount`, vault `tag 3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolRawAccount {
    /// Vault record id.
    pub record_id: [u8; 16],
    /// Label.
    pub label: String,
    /// Canonical base58 address (= public key).
    pub address: String,
}

/// Selected EVM account preference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvmAccountPref {
    /// Derived account index.
    Index(u32),
    /// Raw key record.
    Record([u8; 16]),
    /// `YubiKey` EVM account `i` (`EvmKeySource::Hardware`, meta `hw_accounts.evm`; prefs
    /// `{"hardware": i}` — an older version resets such prefs to the default).
    Hardware(u32),
    /// EVM account `i` of the added mnemonic `record_id` (`EvmKeySource::Mnemonic`, meta
    /// `mnemonics`; prefs `{"mnemonic": Hex16, "index": i}`).
    Mnemonic([u8; 16], u32),
}

/// The main-window chain tab (spec/04 §6.4 `tab`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tab {
    /// `"evm"`.
    #[default]
    Evm,
    /// `"sol"` (M7).
    Sol,
    /// `"btc"` (M8).
    Btc,
    /// `"zec"` (spec/12; earlier versions reset `prefs` to the default when they read it).
    Zec,
}

impl Tab {
    /// The meta string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Evm => "evm",
            Self::Sol => "sol",
            Self::Btc => "btc",
            Self::Zec => "zec",
        }
    }
}

/// `prefs` (spec/04 §6.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prefs {
    /// Selected EVM account.
    pub evm_account: EvmAccountPref,
    /// Selected Solana account index.
    pub sol_account: u32,
    /// Chain tab.
    pub tab: Tab,
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            evm_account: EvmAccountPref::Index(0),
            sol_account: 0,
            tab: Tab::Evm,
        }
    }
}

/// The meta document. Sections without a typed model (address book, sites, tokens, activity) are
/// kept as validated JSON values so they round-trip unchanged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meta {
    /// Derived EVM accounts (index ascending, index 0 present; empty in a key-only wallet).
    pub evm_accounts: Vec<Account>,
    /// Imported raw keys.
    pub evm_raw_accounts: Vec<RawAccount>,
    /// Imported Solana keys (0..=15).
    pub sol_raw_accounts: Vec<SolRawAccount>,
    /// The selected Solana account is this imported key (`None`: the derived `prefs.sol_account`).
    pub sol_raw_selected: Option<[u8; 16]>,
    /// Solana standard accounts `m/44'/501'/i'/0'` (M7; `address` = base58 display cache).
    pub sol_accounts: Vec<Account>,
    /// `btc` (M8, spec/08 §12.3), `None` = `null` (BTC never enabled, or reset): the BIP84
    /// account 0.
    pub btc: Option<Box<BtcMeta>>,
    /// `btc_accounts` (spec/08 §12.3a): the other BTC accounts (address types, account numbers,
    /// imported keys: one single-key account per vault tag-4 record) and the selected one. An optional top-level key: absent in files of
    /// earlier versions (= no other accounts), which keep it unread when they write.
    pub btc_accounts: BtcAccounts,
    /// Address book (validated `AddressBookEntry` values; EVM entries use `chain = "evm"` and
    /// are shared by every EVM chain).
    pub address_book: Vec<Value>,
    /// `address_book_favorites` (optional key): the starred entries, in starring order.
    pub book_favorites: Vec<(BookChain, String)>,
    /// Connected sites (M5).
    pub connected_sites: Vec<Value>,
    /// Solana and Bitcoin dApp grants (`sol_sites`/`btc_sites`, optional keys; boxed to keep
    /// the document small in key-worker messages).
    pub chain_sites: Box<ChainSites>,
    /// Tokens per network.
    pub tokens: Vec<(String, Vec<Value>)>,
    /// Activity per network.
    pub activity: Vec<(String, Vec<Value>)>,
    /// Preferences.
    pub prefs: Prefs,
    /// `security_settings` and `vault_generation_seen` (boxed to keep the document small in
    /// key-worker messages).
    pub security: Box<MetaSecurity>,
    /// `token_view` (optional key, 2026-11-03): hidden token rows and `잔액 0인 토큰 숨기기`
    /// (display only, `crate::token_view`).
    pub token_view: Box<TokenView>,
    /// `hw_accounts` (optional key, spec/10 §13): the `YubiKey` accounts' labels, hidden flags and
    /// selection (vault tag 5 is the truth source).
    pub hw_accounts: HwAccounts,
    /// `hw_card_names` (optional key, 2026-11-15): the user's names of the enrolled `YubiKey`
    /// cards as `(serial, name)`, serial ascending (vault tag 5 is the truth source).
    pub hw_card_names: Vec<(u32, String)>,
    /// `btc_account_view` (optional key, 2026-11-15): the Bitcoin accounts' stored names and
    /// hidden marks (accounts the document has only).
    pub btc_view: Vec<BtcAccountView>,
    /// `mnemonics` (optional key, 2026-11-07): the recovery phrases' labels and the added
    /// mnemonics' EVM accounts (vault `Bip39` records are the truth source).
    pub mnemonics: Vec<MnemonicEntry>,
    /// `zcash` (optional key, spec/12 §12.3): the Zcash account of each network (an account on
    /// an added mnemonic's key is written to `mnemonic_accounts.zec` instead).
    pub zcash: Box<crate::zec::meta::ZcashMeta>,
    /// `mnemonic_accounts` (optional key, 2026-11-08): the Solana accounts of added mnemonics
    /// and their selection.
    pub mnemonic_accounts: Box<MnemonicAccounts>,
    /// `android_bio_unlock` (optional key, 2026-12-04 A5-4, spec/15 §6.2): fingerprint unlock is
    /// on ([`BIO_UNLOCK_KEY`]).
    pub bio_unlock: bool,
    /// `android_bio_confirm` (optional key, 2026-12-04 A5-5, spec/15 §6.4): fingerprint approval
    /// ([`BIO_CONFIRM_KEY`]).
    pub bio_confirm: BioConfirm,
    /// `android_bio_confirm_rollback` (optional key, 2026-12-04 A5-5 review, spec/15 §6.4 (ㄹ)):
    /// the `(seen, found)` generations of the rollback notice that last made fingerprint approval
    /// "unknown" ([`BIO_CONFIRM_ROLLBACK_KEY`]).
    pub bio_confirm_rollback: Option<(u64, u64)>,
    /// `android_card_nfc` (optional key, 2026-12-09 A6-4, spec/15 §10): the `YubiKey` NFC signing
    /// switch is on ([`CARD_NFC_KEY`]).
    pub card_nfc: bool,
    /// `android_background_lock` (optional key, 2026-12-11 A7-4, spec/15 §5.4): the background
    /// lock time in minutes, 0–10 ([`BACKGROUND_LOCK_KEY`]).
    pub background_lock_min: u8,
    /// `android_browser_bookmarks` (optional key, 2026-12-07 A4-11, spec/15 §7.1): the in-app
    /// browser's bookmarks ([`BROWSER_BOOKMARKS_KEY`]; `Debug` prints the count only).
    pub bookmarks: crate::browser::bookmark::Bookmarks,
    /// `android_browser_notice` (optional key, 2026-12-07 A4-11, spec/15 §7.4): the in-app
    /// browser's first-run notice was acknowledged ([`BROWSER_NOTICE_KEY`]).
    pub browser_notice: bool,
    /// A value of `android_browser_notice` this build does not read as acknowledged, kept as
    /// read and written back while [`Self::browser_notice`] is false (2026-12-07 A4-11 review).
    pub browser_notice_unread: Option<Value>,
    /// `android_browser_history` (optional key, 2026-12-17, spec/15 §7.1, §18 144): the in-app
    /// browser's visited origins ([`BROWSER_HISTORY_KEY`]; `Debug` prints the count only).
    pub browser_history: crate::browser::history::History,
    /// `android_other_device` (optional key, 2026-12-12 A7-7, spec/15 §1.2): the accounts also
    /// used on another device ([`OTHER_DEVICE_KEY`]).
    pub other_device: OtherDevice,
    /// `hypercore_last_nonce` (optional key, 2026-12-13 A7-12, spec/11 §4): the last `HyperCore`
    /// action nonce issued ([`HC_LAST_NONCE_KEY`]; 0 when none).
    pub hc_last_nonce: u64,
    /// `hw_card_nonces` (optional key, 2026-12-13 A7-13, spec/10 §6.6): the card signature nonce
    /// record ([`HW_CARD_NONCES_KEY`]; written by the key worker only, `Debug` counts only).
    pub card_nonces: yw_core::yubikey::nonce::NonceRecord,
    /// Optional sealed display rows (spec/02 §5.3, 2026-12-16).
    pub received_history: crate::received::cache::Cache,
    /// Top-level keys this version does not know (a newer minor version's), in file order; written
    /// back after the known keys while the plaintext stays within 8 MiB (spec/04 §6.6).
    pub unknown: Vec<(String, Value)>,
}

impl Meta {
    /// The default document with account 0 named in `lang` (`계정 1` / `Account 1`).
    #[must_use]
    pub fn new_in(lang: Lang) -> Self {
        let mut document = Self::default();
        for account in &mut document.evm_accounts {
            account.label = EVM_ACCOUNT_LABEL.fill(lang, ["1"]);
        }
        document
    }
}

impl Default for Meta {
    /// The default document (account 0 named in Korean, the default language; see
    /// [`Meta::new_in`]).
    fn default() -> Self {
        Self {
            evm_accounts: vec![Account {
                index: 0,
                label: EVM_ACCOUNT_LABEL.fill(Lang::Ko, ["1"]),
                address: String::new(),
                hidden: false,
            }],
            evm_raw_accounts: Vec::new(),
            sol_raw_accounts: Vec::new(),
            sol_raw_selected: None,
            sol_accounts: Vec::new(),
            btc: None,
            btc_accounts: BtcAccounts::default(),
            address_book: Vec::new(),
            book_favorites: Vec::new(),
            connected_sites: Vec::new(),
            chain_sites: Box::default(),
            tokens: Vec::new(),
            activity: Vec::new(),
            prefs: Prefs::default(),
            security: Box::default(),
            token_view: Box::default(),
            hw_accounts: HwAccounts::default(),
            hw_card_names: Vec::new(),
            btc_view: Vec::new(),
            mnemonics: Vec::new(),
            zcash: Box::default(),
            mnemonic_accounts: Box::default(),
            bio_unlock: false,
            bio_confirm: BioConfirm::Never,
            bio_confirm_rollback: None,
            card_nfc: false,
            background_lock_min: BACKGROUND_LOCK_DEFAULT_MIN,
            bookmarks: crate::browser::bookmark::Bookmarks::default(),
            browser_notice: false,
            browser_notice_unread: None,
            browser_history: crate::browser::history::History::default(),
            other_device: OtherDevice::default(),
            hc_last_nonce: 0,
            card_nonces: yw_core::yubikey::nonce::NonceRecord::default(),
            received_history: crate::received::cache::Cache::default(),
            unknown: Vec::new(),
        }
    }
}

impl Meta {
    /// The default meta of a key-only wallet (no derived accounts, spec/02 §5.3).
    #[must_use]
    pub fn key_only() -> Self {
        Self {
            evm_accounts: Vec::new(),
            ..Self::default()
        }
    }
}

/// The meta document is invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetaError;

/// Result of parsing: the document and whether `prefs` fell back to the default.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetaParse {
    /// Document.
    pub meta: Meta,
    /// `prefs` or `token_view` was invalid and reset to its default (logged).
    pub prefs_reset: bool,
}

/// `0x` + 40 lowercase hex.
#[must_use]
pub fn is_evm_addr(text: &str) -> bool {
    text.strip_prefix("0x").is_some_and(|digits| {
        digits.len() == 40
            && digits
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn parse_hex16(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    yw_core::hex::decode_array::<16>(text).ok()
}

fn u64_of(value: &Value) -> Option<u64> {
    value.as_number().and_then(Number::as_u64)
}

fn exact_keys(object: &Object, keys: &[&str]) -> bool {
    object.len() == keys.len() && keys.iter().all(|key| object.get(key).is_some())
}

/// A canonical base58 Solana address (strict 32-byte decoder, spec/07 §5).
#[must_use]
pub fn is_sol_addr(text: &str) -> bool {
    yw_core::sol::SolAddress::parse(text).is_ok()
}

fn parse_account(value: &Value, evm: bool) -> Option<Account> {
    let object = value.as_object()?;
    if !exact_keys(object, &["index", "label", "address", "hidden"]) {
        return None;
    }
    let index = u64_of(object.get("index")?)?;
    if index > MAX_ACCOUNT_INDEX {
        return None;
    }
    let label = object.get("label")?.as_str()?;
    let address = object.get("address")?.as_str()?;
    let address_ok = if evm {
        address.is_empty() || is_evm_addr(address)
    } else {
        address.is_empty() || is_sol_addr(address)
    };
    if !is_valid_label(label) || !address_ok {
        return None;
    }
    Some(Account {
        index: u32::try_from(index).ok()?,
        label: label.to_owned(),
        address: address.to_owned(),
        hidden: object.get("hidden")?.as_bool()?,
    })
}

fn parse_raw(value: &Value) -> Option<RawAccount> {
    let object = value.as_object()?;
    if !exact_keys(object, &["record_id", "label", "address"]) {
        return None;
    }
    let label = object.get("label")?.as_str()?;
    let address = object.get("address")?.as_str()?;
    if !is_valid_label(label) || !is_evm_addr(address) {
        return None;
    }
    Some(RawAccount {
        record_id: parse_hex16(object.get("record_id")?.as_str()?)?,
        label: label.to_owned(),
        address: address.to_owned(),
    })
}

fn parse_sol_raw(value: &Value) -> Option<SolRawAccount> {
    let object = value.as_object()?;
    if !exact_keys(object, &["record_id", "label", "address"]) {
        return None;
    }
    let label = object.get("label")?.as_str()?;
    let address = object.get("address")?.as_str()?;
    if !is_valid_label(label) || !is_sol_addr(address) {
        return None;
    }
    Some(SolRawAccount {
        record_id: parse_hex16(object.get("record_id")?.as_str()?)?,
        label: label.to_owned(),
        address: address.to_owned(),
    })
}

/// The optional imported-key keys (absent in files written before key import).
type RawLists = (Vec<SolRawAccount>, Option<[u8; 16]>);

fn parse_raw_lists(object: &Object) -> Option<RawLists> {
    let sol = match object.get("sol_raw_accounts") {
        None => Vec::new(),
        Some(value) => value
            .as_array()?
            .iter()
            .map(parse_sol_raw)
            .collect::<Option<Vec<_>>>()?,
    };
    let selected = match object.get("sol_raw_selected") {
        None | Some(Value::Null) => None,
        Some(value) => Some(parse_hex16(value.as_str()?)?),
    };
    let ids_unique = |ids: Vec<[u8; 16]>| {
        ids.iter().enumerate().all(|(at, id)| {
            !ids.iter()
                .skip(at.saturating_add(1))
                .any(|other| other == id)
        })
    };
    let valid = sol.len() <= MAX_RAW_ACCOUNTS
        && ids_unique(sol.iter().map(|raw| raw.record_id).collect())
        && selected.is_none_or(|id| sol.iter().any(|raw| raw.record_id == id));
    valid.then_some((sol, selected))
}

fn valid_book_entry(value: &Value) -> bool {
    let check = || -> Option<()> {
        let object = value.as_object()?;
        exact_keys(
            object,
            &["chain", "address", "label", "verified", "added_at_unix_ms"],
        )
        .then_some(())?;
        let chain = object.get("chain")?.as_str()?;
        // `eip155:<chainId>` is read as a legacy alias of `evm` and folded into it on load
        // ([`migrate_book`]); it is never written.
        let chain = if legacy_evm_chain(chain) {
            "evm"
        } else {
            chain
        };
        matches!(chain, "evm" | "sol" | "btc").then_some(())?;
        let address = object.get("address")?.as_str()?;
        (chain != "evm" || is_evm_addr(address)).then_some(())?;
        (chain != "sol" || is_sol_addr(address)).then_some(())?;
        (!address.is_empty() && address.len() <= 128).then_some(())?;
        is_valid_label(object.get("label")?.as_str()?).then_some(())?;
        object.get("verified")?.as_bool()?;
        u64_of(object.get("added_at_unix_ms")?)?;
        Some(())
    };
    check().is_some()
}

/// A per-chain EVM `chain` value (`eip155:` + strict decimal chain id).
fn legacy_evm_chain(chain: &str) -> bool {
    chain
        .strip_prefix("eip155:")
        .and_then(crate::network::parse_decimal_u64)
        .is_some()
}

/// Folds the address book into one entry per `(family, address)` (2026-11-06): a legacy
/// per-chain EVM entry (`eip155:<id>`) becomes `chain = "evm"`, shared by every EVM chain, and
/// duplicates merge into the first one, which keeps its label and position, becomes verified
/// when any duplicate was, and keeps the earliest `added_at_unix_ms`. Returns whether anything
/// changed. Releases of `yw-meta/3` only ever wrote `evm`/`sol`/`btc`, so for their files this
/// only removes duplicates (which `add_*` never creates).
fn migrate_book(entries: &mut Vec<Value>) -> bool {
    let mut merged: Vec<Contact> = Vec::with_capacity(entries.len());
    let mut changed = false;
    for value in entries.iter() {
        let Some(object) = value.as_object() else {
            continue;
        };
        let raw_chain = object.get("chain").and_then(Value::as_str).unwrap_or("");
        let Some(chain) = BookChain::parse(raw_chain)
            .or_else(|| legacy_evm_chain(raw_chain).then_some(BookChain::Evm))
        else {
            continue;
        };
        changed |= raw_chain != chain.as_str();
        let (Some(address), Some(label), Some(verified), Some(added)) = (
            object.get("address").and_then(Value::as_str),
            object.get("label").and_then(Value::as_str),
            object.get("verified").and_then(Value::as_bool),
            object.get("added_at_unix_ms").and_then(u64_of),
        ) else {
            continue;
        };
        if let Some(first) = merged
            .iter_mut()
            .find(|known| known.chain == chain && known.address == address)
        {
            first.verified |= verified;
            first.added_at_unix_ms = first.added_at_unix_ms.min(added);
            changed = true;
            continue;
        }
        merged.push(Contact {
            chain,
            address: address.to_owned(),
            label: label.to_owned(),
            verified,
            added_at_unix_ms: added,
        });
    }
    if changed {
        *entries = merged.iter().map(Contact::to_value).collect();
    }
    changed
}

/// Whether `name` may name a `YubiKey` card (`hw_card_names`, 2026-11-15): a `Label` without `#`.
#[must_use]
pub fn is_valid_card_name(name: &str) -> bool {
    is_valid_label(name) && !name.contains('#')
}

/// `hw_card_names` of the file: `None` when the value is invalid (the caller falls back to no
/// names; the document is not rejected).
fn parse_card_names(value: &Value) -> Option<Vec<(u32, String)>> {
    let items = value.as_array()?;
    if items.len() > MAX_HW_DEFAULTS {
        return None;
    }
    let mut out: Vec<(u32, String)> = Vec::new();
    for item in items {
        let object = item.as_object()?;
        exact_keys(object, &["serial", "name"]).then_some(())?;
        let serial = u32::try_from(u64_of(object.get("serial")?)?).ok()?;
        let name = object.get("name")?.as_str()?;
        let ascending = out.last().is_none_or(|(last, _)| *last < serial);
        let unique = !out.iter().any(|(_, other)| other == name);
        (is_valid_card_name(name) && ascending && unique).then_some(())?;
        out.push((serial, name.to_owned()));
    }
    Some(out)
}

/// One entry of `btc_account_view` (spec/08 §12.3d, 2026-11-15): a Bitcoin account's stored
/// name and hidden mark. The account is `(network, account)`, the identity `btc_accounts` and its
/// sibling keys already use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtcAccountView {
    /// The account's network.
    pub network: yw_core::btc::BtcNetwork,
    /// The account's identity.
    pub account: yw_core::btc::BtcAccountId,
    /// Its name (`None`: the default `Bitcoin N`, [`Meta::btc_labels`]).
    pub label: Option<String>,
    /// Hidden from the account card and the dApp connect lists (spec/04 §2.6, spec/05 §4.9).
    pub hidden: bool,
}

/// `btc_account_view` of the file: `None` when the value is invalid (the caller falls back to no
/// entries; the document is not rejected). Entries of accounts the document does not have are
/// dropped by the caller.
fn parse_btc_view(value: &Value) -> Option<Vec<BtcAccountView>> {
    let items = value.as_array()?;
    if items.len() > MAX_BTC_VIEW {
        return None;
    }
    let mut out: Vec<BtcAccountView> = Vec::new();
    for item in items {
        let object = item.as_object()?;
        let known = ["network", "account", "label", "hidden"]
            .iter()
            .filter(|key| object.get(key).is_some())
            .count();
        (known == object.len()).then_some(())?;
        let network =
            yw_core::btc::BtcNetwork::parse_settings_name(object.get("network")?.as_str()?)?;
        let account = yw_core::btc::meta::account_id_from_json(object.get("account")?)?;
        let label = match object.get("label") {
            None => None,
            Some(value) => Some(
                value
                    .as_str()
                    .filter(|text| is_valid_label(text))?
                    .to_owned(),
            ),
        };
        let hidden = match object.get("hidden") {
            None => false,
            Some(Value::Bool(flag)) => *flag,
            Some(_) => return None,
        };
        let unique = !out
            .iter()
            .any(|view| view.network == network && view.account == account);
        unique.then_some(())?;
        out.push(BtcAccountView {
            network,
            account,
            label,
            hidden,
        });
    }
    Some(out)
}

/// `address_book_favorites` of the file: `None` when the value is invalid (the caller falls
/// back to no favorites). Duplicates and names of entries the book does not hold are dropped.
fn parse_favorites(value: &Value, book: &[Value]) -> Option<Vec<(BookChain, String)>> {
    let items = value.as_array()?;
    if items.len() > MAX_ADDRESS_BOOK {
        return None;
    }
    let held: Vec<Contact> = book.iter().filter_map(Contact::from_value).collect();
    let mut out: Vec<(BookChain, String)> = Vec::new();
    for item in items {
        let object = item.as_object()?;
        exact_keys(object, &["chain", "address"]).then_some(())?;
        let chain = BookChain::parse(object.get("chain")?.as_str()?)?;
        let address = object.get("address")?.as_str()?;
        let in_book = held
            .iter()
            .any(|entry| entry.chain == chain && entry.address == address);
        if in_book && !out.iter().any(|(c, a)| *c == chain && a == address) {
            out.push((chain, address.to_owned()));
        }
    }
    Some(out)
}

fn valid_site(value: &Value) -> bool {
    let check = || -> Option<()> {
        let object = value.as_object()?;
        exact_keys(
            object,
            &["origin", "accounts", "chain_id", "granted_at_unix_ms"],
        )
        .then_some(())?;
        let origin = object.get("origin")?.as_str()?;
        (!origin.is_empty() && origin.len() <= 256 && origin.is_ascii()).then_some(())?;
        let accounts = object.get("accounts")?.as_array()?;
        ((1..=16).contains(&accounts.len())
            && accounts
                .iter()
                .all(|account| account.as_str().is_some_and(is_evm_addr)))
        .then_some(())?;
        (u64_of(object.get("chain_id")?)? >= 1).then_some(())?;
        u64_of(object.get("granted_at_unix_ms")?)?;
        Some(())
    };
    check().is_some()
}

fn valid_token(value: &Value) -> bool {
    let check = || -> Option<()> {
        let object = value.as_object()?;
        exact_keys(object, &["address", "label", "decimals"]).then_some(())?;
        is_evm_addr(object.get("address")?.as_str()?).then_some(())?;
        is_valid_label(object.get("label")?.as_str()?).then_some(())?;
        (u64_of(object.get("decimals")?)? <= 36).then_some(())?;
        Some(())
    };
    check().is_some()
}

fn is_drop_reason(word: &str) -> bool {
    matches!(word, "replaced_elsewhere" | "cancel_lost")
}

fn valid_activity(value: &Value) -> bool {
    let check = || -> Option<()> {
        let object = value.as_object()?;
        exact_keys(
            object,
            &[
                "account",
                "tx_id",
                "title",
                "asset",
                "amount",
                "counterparty",
                "status",
                "time_unix_ms",
            ],
        )
        .then_some(())?;
        for key in ["account", "tx_id", "asset", "counterparty"] {
            (object.get(key)?.as_str()?.len() <= 128).then_some(())?;
        }
        (object.get("title")?.as_str()?.len() <= 256).then_some(())?;
        let amount = object.get("amount")?.as_str()?;
        (!amount.is_empty()
            && amount.len() <= 78
            && amount.bytes().all(|byte| byte.is_ascii_digit()))
        .then_some(())?;
        // Also read the two interim statuses written by 26f47466. The next save migrates them.
        let status = object.get("status")?.as_str()?;
        (is_drop_reason(status)
            || matches!(
                status,
                "succeeded"
                    | "failed"
                    | "dropped"
                    | "replaced"
                    | "expired"
                    | "rejected"
                    | "conflicted"
                    | "abandoned"
            ))
        .then_some(())?;
        u64_of(object.get("time_unix_ms")?)?;
        Some(())
    };
    check().is_some()
}

fn parse_network_map(
    value: &Value,
    per_network: usize,
    total: usize,
    evm_only: bool,
    valid: fn(&Value) -> bool,
) -> Option<Vec<(String, Vec<Value>)>> {
    let object = value.as_object()?;
    let mut out = Vec::new();
    let mut count = 0_usize;
    for (key, items) in object.iter() {
        let network = NetworkId::parse(key)?;
        if evm_only && !matches!(network, NetworkId::Eip155(_)) {
            return None;
        }
        let items = items.as_array()?;
        if items.is_empty() || items.len() > per_network || !items.iter().all(valid) {
            return None;
        }
        count = count.checked_add(items.len())?;
        out.push((key.to_owned(), items.to_vec()));
    }
    (count <= total).then_some(out)
}

fn parse_prefs(value: &Value, meta: &Meta) -> Option<Prefs> {
    let object = value.as_object()?;
    let mut prefs = Prefs::default();
    for (key, entry) in object.iter() {
        match key {
            "evm_account" => {
                let selector = entry.as_object()?;
                if let Some(id) = selector.get("mnemonic") {
                    let id = parse_hex16(id.as_str()?)?;
                    let index = u32::try_from(u64_of(selector.get("index")?)?).ok()?;
                    (selector.len() == 2
                        && meta.mnemonics.iter().any(|entry| {
                            entry.record_id == id
                                && entry.evm.iter().any(|account| account.index == index)
                        }))
                    .then_some(())?;
                    prefs.evm_account = EvmAccountPref::Mnemonic(id, index);
                    continue;
                }
                if selector.len() != 1 {
                    return None;
                }
                prefs.evm_account = if let Some(index) = selector.get("index") {
                    let index = u32::try_from(u64_of(index)?).ok()?;
                    // A key-only wallet has no derived account: the default `{"index": 0}` then
                    // means "the first imported account".
                    (meta.evm_accounts.is_empty()
                        || meta
                            .evm_accounts
                            .iter()
                            .any(|account| account.index == index))
                    .then_some(EvmAccountPref::Index(index))?
                } else if let Some(index) = selector.get("hardware") {
                    let index = u32::try_from(u64_of(index)?).ok()?;
                    meta.hw_accounts
                        .evm
                        .iter()
                        .any(|account| account.index == index)
                        .then_some(EvmAccountPref::Hardware(index))?
                } else {
                    let id = parse_hex16(selector.get("record_id")?.as_str()?)?;
                    meta.evm_raw_accounts
                        .iter()
                        .any(|account| account.record_id == id)
                        .then_some(EvmAccountPref::Record(id))?
                };
            }
            "sol_account" => {
                let index = u32::try_from(u64_of(entry)?).ok()?;
                (meta.sol_accounts.is_empty()
                    || meta
                        .sol_accounts
                        .iter()
                        .any(|account| account.index == index))
                .then_some(())?;
                prefs.sol_account = index;
            }
            "tab" => {
                prefs.tab = match entry.as_str()? {
                    "evm" => Tab::Evm,
                    "sol" => Tab::Sol,
                    "btc" => Tab::Btc,
                    "zec" => Tab::Zec,
                    _ => return None,
                };
            }
            _ => return None,
        }
    }
    Some(prefs)
}

/// Parses the meta plaintext.
///
/// # Errors
///
/// [`MetaError`] for any schema violation (outside `prefs`). Unknown top-level keys are not a
/// violation: they are kept in [`Meta::unknown`] (spec/04 §6.6).
#[expect(
    clippy::too_many_lines,
    reason = "every top-level key of spec/02 §5.3 in order"
)]
pub fn parse(bytes: &[u8]) -> Result<MetaParse, MetaError> {
    let root = yw_json::parse(bytes, &LIMITS).map_err(|_| MetaError)?;
    let object = root.as_object().ok_or(MetaError)?;
    if !KEYS.iter().all(|key| object.get(key).is_some())
        || object.get("schema").and_then(Value::as_str) != Some(META_SCHEMA)
    {
        return Err(MetaError);
    }
    let unknown: Vec<(String, Value)> = object
        .iter()
        .filter(|(key, _)| {
            !KEYS.contains(key)
                && !OPTIONAL_KEYS.contains(key)
                && *key != BTC_ACCOUNTS_KEY
                && *key != BTC_ACCOUNTS_EXT_KEY
                && *key != yw_core::btc::meta::BTC_ACCOUNTS_MN_KEY
                && *key != MNEMONIC_ACCOUNTS_KEY
                && *key != SOL_SITES_KEY
                && *key != BTC_SITES_KEY
                && *key != SECURITY_KEY
                && *key != VAULT_SEEN_KEY
                && *key != JOURNAL_RESET_KEY
                && *key != TOKEN_VIEW_KEY
                && *key != HW_ACCOUNTS_KEY
                && *key != MNEMONICS_KEY
                && *key != crate::walletconnect::store::META_KEY
                && *key != crate::zec::meta::ZCASH_KEY
                && *key != BOOK_FAVORITES_KEY
                && *key != HW_CARD_NAMES_KEY
                && *key != BTC_ACCOUNT_VIEW_KEY
                && *key != BIO_UNLOCK_KEY
                && *key != BIO_CONFIRM_KEY
                && *key != BIO_CONFIRM_ROLLBACK_KEY
                && *key != CARD_NFC_KEY
                && *key != BACKGROUND_LOCK_KEY
                && *key != BROWSER_BOOKMARKS_KEY
                && *key != BROWSER_NOTICE_KEY
                && *key != BROWSER_HISTORY_KEY
                && *key != OTHER_DEVICE_KEY
                && *key != HC_LAST_NONCE_KEY
                && *key != HW_CARD_NONCES_KEY
                && *key != crate::received::cache::KEY
                && *key != EVM_DROP_REASONS
        })
        .map(|(key, value)| (key.to_owned(), value.clone()))
        .collect();
    let get = |key: &str| object.get(key).ok_or(MetaError);
    let array = |key: &str| get(key)?.as_array().ok_or(MetaError);
    let evm_accounts: Vec<Account> = array("evm_accounts")?
        .iter()
        .map(|value| parse_account(value, true))
        .collect::<Option<_>>()
        .ok_or(MetaError)?;
    // Empty only in a key-only wallet (spec/02 §5.3); otherwise index 0 comes first.
    if evm_accounts.len() > MAX_EVM_ACCOUNTS
        || evm_accounts
            .first()
            .is_some_and(|account| account.index != 0)
        || evm_accounts
            .windows(2)
            .any(|pair| pair.first().map(|a| a.index) >= pair.get(1).map(|b| b.index))
    {
        return Err(MetaError);
    }
    let evm_raw_accounts: Vec<RawAccount> = array("evm_raw_accounts")?
        .iter()
        .map(parse_raw)
        .collect::<Option<_>>()
        .ok_or(MetaError)?;
    if evm_raw_accounts.len() > MAX_RAW_ACCOUNTS {
        return Err(MetaError);
    }
    let sol_accounts: Vec<Account> = array("sol_accounts")?
        .iter()
        .map(|value| parse_account(value, false))
        .collect::<Option<_>>()
        .ok_or(MetaError)?;
    if sol_accounts.len() > MAX_EVM_ACCOUNTS
        || sol_accounts
            .windows(2)
            .any(|pair| pair.first().map(|a| a.index) >= pair.get(1).map(|b| b.index))
    {
        return Err(MetaError);
    }
    // Strict BtcMeta decoding: any violation rejects the document like other keys (spec/02 §5.3).
    // spec/08 §12.3b: also the placement of the 2026-11-05/06 builds (migrated on load).
    let (btc, btc_accounts) = btc_meta_from_values(
        get("btc")?,
        object.get(BTC_ACCOUNTS_KEY),
        object.get(BTC_ACCOUNTS_EXT_KEY),
        object.get(yw_core::btc::meta::BTC_ACCOUNTS_MN_KEY),
    )
    .map_err(|_| MetaError)?;
    let btc = btc.map(Box::new);
    let mut address_book = array("address_book")?.to_vec();
    if address_book.len() > MAX_ADDRESS_BOOK || !address_book.iter().all(valid_book_entry) {
        return Err(MetaError);
    }
    // Written back at the next meta save (the in-memory book is already migrated).
    let _ = migrate_book(&mut address_book);
    let book_favorites = object
        .get(BOOK_FAVORITES_KEY)
        .and_then(|value| parse_favorites(value, &address_book))
        .unwrap_or_default();
    let connected_sites = array("connected_sites")?.to_vec();
    if connected_sites.len() > MAX_SITES || !connected_sites.iter().all(valid_site) {
        return Err(MetaError);
    }
    let chain_sites = |key: &str| -> Result<Vec<Value>, MetaError> {
        match object.get(key) {
            None => Ok(Vec::new()),
            Some(value) => {
                let items = value.as_array().ok_or(MetaError)?;
                if items.len() > MAX_SITES || !items.iter().all(|item| item.as_object().is_some()) {
                    return Err(MetaError);
                }
                Ok(items.to_vec())
            }
        }
    };
    let sol_sites = chain_sites(SOL_SITES_KEY)?;
    let btc_sites = chain_sites(BTC_SITES_KEY)?;
    let tokens = parse_network_map(
        get("tokens")?,
        MAX_TOKENS_PER_NETWORK,
        MAX_TOKENS_TOTAL,
        true,
        valid_token,
    )
    .ok_or(MetaError)?;
    let mut activity = parse_network_map(
        get("activity")?,
        MAX_ACTIVITY_PER_NETWORK,
        MAX_ACTIVITY_TOTAL,
        false,
        valid_activity,
    )
    .ok_or(MetaError)?;
    if let Some(reasons) = object.get(EVM_DROP_REASONS).and_then(Value::as_array) {
        restore_drop_reasons(&mut activity, reasons);
    }
    let (sol_raw_accounts, sol_raw_selected) = parse_raw_lists(object).ok_or(MetaError)?;
    let snapshot = match object.get(SECURITY_KEY) {
        None => None,
        Some(value) => Some(crate::settings::SecuritySnapshot::from_json(value).ok_or(MetaError)?),
    };
    let vault_generation_seen = match object.get(VAULT_SEEN_KEY) {
        None => 0,
        Some(value) => u64_of(value).ok_or(MetaError)?,
    };
    let journal_reset_at = match object.get(JOURNAL_RESET_KEY) {
        None => 0,
        Some(value) => u64_of(value).ok_or(MetaError)?,
    };
    let bio_unlock = match object.get(BIO_UNLOCK_KEY) {
        None => false,
        Some(Value::Bool(true)) => true,
        Some(_) => return Err(MetaError),
    };
    let bio_confirm = match object.get(BIO_CONFIRM_KEY) {
        None => BioConfirm::Never,
        Some(Value::String(word)) => match word.as_str() {
            "on" => BioConfirm::On,
            "off" => BioConfirm::Off,
            "unknown" => BioConfirm::Unknown,
            _ => return Err(MetaError),
        },
        Some(_) => return Err(MetaError),
    };
    let bio_confirm_rollback = match object.get(BIO_CONFIRM_ROLLBACK_KEY) {
        None => None,
        Some(Value::Array(items)) => match items.as_slice() {
            [seen, found] => match (u64_of(seen), u64_of(found)) {
                (Some(seen), Some(found)) if found < seen => Some((seen, found)),
                _ => return Err(MetaError),
            },
            _ => return Err(MetaError),
        },
        Some(_) => return Err(MetaError),
    };
    let card_nfc = match object.get(CARD_NFC_KEY) {
        None => false,
        Some(Value::Bool(true)) => true,
        Some(_) => return Err(MetaError),
    };
    // 2026-12-11 A7-4 (spec/15 §5.4): an integer 0–10, else the strictest time (key doc).
    let background_lock_min = match object.get(BACKGROUND_LOCK_KEY) {
        None => BACKGROUND_LOCK_DEFAULT_MIN,
        Some(value) => u64_of(value)
            .and_then(|minutes| u8::try_from(minutes).ok())
            .filter(|minutes| *minutes <= BACKGROUND_LOCK_MAX_MIN)
            .unwrap_or(0),
    };
    // 2026-12-07 A4-11 (spec/15 §7.1, §7.4): view preferences of the in-app browser; a value this
    // build cannot read is none (the document is kept, like `hw_card_names`). Since the A4-11
    // review (the same day) that value is also kept as read and written back unchanged.
    let bookmarks = object
        .get(BROWSER_BOOKMARKS_KEY)
        .map(crate::browser::bookmark::Bookmarks::from_meta)
        .unwrap_or_default();
    let (browser_notice, browser_notice_unread) = match object.get(BROWSER_NOTICE_KEY) {
        None => (false, None),
        Some(Value::Bool(true)) => (true, None),
        Some(other) => (false, Some(other.clone())),
    };
    // 2026-12-17 (spec/15 §7.1, §18 144): the visited sites; a value this build cannot read is
    // kept as read and written back unchanged, as the bookmarks' (the document is kept).
    let browser_history = object
        .get(BROWSER_HISTORY_KEY)
        .map(crate::browser::history::History::from_meta)
        .unwrap_or_default();
    // 2026-12-12 A7-7 (spec/15 §1.2): a value this build cannot read is kept and shows the band
    // on every send screen (the document is kept).
    let other_device = object
        .get(OTHER_DEVICE_KEY)
        .map(OtherDevice::from_meta)
        .unwrap_or_default();
    // 2026-12-13 A7-12 (spec/11 §4): a value this build cannot read is 0 (key doc).
    let hc_last_nonce = object.get(HC_LAST_NONCE_KEY).and_then(u64_of).unwrap_or(0);
    // 2026-12-13 A7-13 (spec/10 §6.6): strict, a security key.
    let card_nonces = match object.get(HW_CARD_NONCES_KEY) {
        None => yw_core::yubikey::nonce::NonceRecord::default(),
        Some(value) => yw_core::yubikey::nonce::NonceRecord::from_json(value).ok_or(MetaError)?,
    };
    // A view preference: an invalid value falls back to the default like `prefs`.
    let (token_view, token_view_reset) = match object.get(TOKEN_VIEW_KEY) {
        None => (TokenView::default(), false),
        Some(value) => {
            TokenView::from_json(value).map_or((TokenView::default(), true), |view| (view, false))
        }
    };
    let hw_accounts = HwAccounts::from_json(object.get(HW_ACCOUNTS_KEY)).ok_or(MetaError)?;
    // A view preference: an invalid value reads as no names (the document is kept).
    let hw_card_names = object
        .get(HW_CARD_NAMES_KEY)
        .and_then(parse_card_names)
        .unwrap_or_default();
    // A view preference: an invalid value reads as no names and no hidden accounts.
    let btc_view = object
        .get(BTC_ACCOUNT_VIEW_KEY)
        .and_then(parse_btc_view)
        .unwrap_or_default();
    let mnemonics = parse_mnemonics(object.get(MNEMONICS_KEY)).ok_or(MetaError)?;
    let mut zcash = crate::zec::meta::ZcashMeta::from_json(object.get(crate::zec::meta::ZCASH_KEY));
    let mnemonic_accounts =
        MnemonicAccounts::from_json(object.get(MNEMONIC_ACCOUNTS_KEY), &mut zcash)
            .ok_or(MetaError)?;
    let mut meta = Meta {
        evm_accounts,
        evm_raw_accounts,
        sol_raw_accounts,
        sol_raw_selected,
        sol_accounts,
        btc,
        btc_accounts,
        address_book,
        book_favorites,
        connected_sites,
        chain_sites: Box::new(ChainSites {
            sol: sol_sites,
            btc: btc_sites,
            walletconnect: object.get(crate::walletconnect::store::META_KEY).cloned(),
        }),
        tokens,
        activity,
        prefs: Prefs::default(),
        security: Box::new(MetaSecurity {
            snapshot,
            vault_generation_seen,
            journal_reset_at,
        }),
        token_view: Box::new(token_view),
        hw_accounts,
        hw_card_names,
        btc_view,
        mnemonics,
        zcash: Box::new(zcash),
        mnemonic_accounts: Box::new(mnemonic_accounts),
        bio_unlock,
        bio_confirm,
        bio_confirm_rollback,
        card_nfc,
        background_lock_min,
        bookmarks,
        browser_notice,
        browser_notice_unread,
        browser_history,
        other_device,
        hc_last_nonce,
        card_nonces,
        received_history: crate::received::cache::Cache::default(),
        unknown,
    };
    if let Some(value) = object.get(crate::received::cache::KEY) {
        meta.received_history = crate::received::cache::Cache::read(value, &meta);
    }
    // Names of accounts the document no longer has go (an earlier build removed the account).
    let held = meta.btc_view_held();
    meta.btc_view
        .retain(|view| held.contains(&(view.network, view.account)));
    let prefs = parse_prefs(get("prefs")?, &meta);
    let prefs_reset = prefs.is_none() || token_view_reset;
    meta.prefs = prefs.unwrap_or_default();
    Ok(MetaParse { meta, prefs_reset })
}

fn account_json(account: &Account) -> Value {
    json_object(vec![
        ("index", json_u64(u64::from(account.index))),
        ("label", json_str(&account.label)),
        ("address", json_str(&account.address)),
        ("hidden", Value::Bool(account.hidden)),
    ])
}

fn network_map_json(map: &[(String, Vec<Value>)]) -> Value {
    json_object_owned(
        map.iter()
            .map(|(key, items)| (key.clone(), Value::Array(items.clone())))
            .collect(),
    )
    .unwrap_or_else(|| json_object(Vec::new()))
}

impl Meta {
    /// Serializes in the spec/02 §5.3 key order, followed by the unknown top-level keys kept from
    /// the file (spec/04 §6.6) while the plaintext stays within 8 MiB.
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        // The disposable cache comes last, so it cannot displace even an unknown key
        // at the 8 MiB limit (2026-12-16).
        let mut tail = self.unknown.clone();
        if let Some(cache) = self.received_history.json() {
            tail.push((crate::received::cache::KEY.to_owned(), cache));
        }
        crate::settings::serialize_with_unknown(&|| self.known_members(), &tail, META_MAX_BYTES)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "every key of spec/02 §5.3 in write order"
    )]
    fn known_members(&self) -> Vec<(&'static str, Value)> {
        let evm_account = match self.prefs.evm_account {
            EvmAccountPref::Index(index) => {
                json_object(vec![("index", json_u64(u64::from(index)))])
            }
            EvmAccountPref::Record(id) => {
                json_object(vec![("record_id", json_str(&yw_core::hex::encode(&id)))])
            }
            EvmAccountPref::Hardware(index) => {
                json_object(vec![("hardware", json_u64(u64::from(index)))])
            }
            EvmAccountPref::Mnemonic(id, index) => json_object(vec![
                ("mnemonic", json_str(&yw_core::hex::encode(&id))),
                ("index", json_u64(u64::from(index))),
            ]),
        };
        // spec/08 §12.3b: `btc`/`btc_accounts` hold only what earlier builds decode.
        let btc_values = btc_meta_values(self.btc.as_deref(), &self.btc_accounts);
        let (activity, reasons) = self.activity_json();
        let mut members = vec![
            ("schema", json_str(META_SCHEMA)),
            (
                "evm_accounts",
                Value::Array(self.evm_accounts.iter().map(account_json).collect()),
            ),
            (
                "evm_raw_accounts",
                Value::Array(
                    self.evm_raw_accounts
                        .iter()
                        .map(|raw| {
                            json_object(vec![
                                ("record_id", json_str(&yw_core::hex::encode(&raw.record_id))),
                                ("label", json_str(&raw.label)),
                                ("address", json_str(&raw.address)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "sol_accounts",
                Value::Array(self.sol_accounts.iter().map(account_json).collect()),
            ),
            ("btc", btc_values.btc),
            ("address_book", Value::Array(self.address_book.clone())),
            (
                "connected_sites",
                Value::Array(self.connected_sites.clone()),
            ),
            ("tokens", network_map_json(&self.tokens)),
            ("activity", activity),
            (
                "prefs",
                json_object(vec![
                    ("evm_account", evm_account),
                    ("sol_account", json_u64(u64::from(self.prefs.sol_account))),
                    ("tab", json_str(self.prefs.tab.as_str())),
                ]),
            ),
            (
                "sol_raw_accounts",
                Value::Array(
                    self.sol_raw_accounts
                        .iter()
                        .map(|raw| {
                            json_object(vec![
                                ("record_id", json_str(&yw_core::hex::encode(&raw.record_id))),
                                ("label", json_str(&raw.label)),
                                ("address", json_str(&raw.address)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "sol_raw_selected",
                self.sol_raw_selected
                    .map_or(Value::Null, |id| json_str(&yw_core::hex::encode(&id))),
            ),
        ];
        if let Some(accounts) = btc_values.accounts {
            members.push((BTC_ACCOUNTS_KEY, accounts));
        }
        if let Some(ext) = btc_values.ext {
            members.push((BTC_ACCOUNTS_EXT_KEY, ext));
        }
        if let Some(mnemonic) = btc_values.mnemonic {
            members.push((yw_core::btc::meta::BTC_ACCOUNTS_MN_KEY, mnemonic));
        }
        if !self.chain_sites.sol.is_empty() {
            members.push((SOL_SITES_KEY, Value::Array(self.chain_sites.sol.clone())));
        }
        if !self.chain_sites.btc.is_empty() {
            members.push((BTC_SITES_KEY, Value::Array(self.chain_sites.btc.clone())));
        }
        if let Some(snapshot) = &self.security.snapshot {
            members.push((SECURITY_KEY, snapshot.to_json()));
        }
        if self.security.vault_generation_seen != 0 {
            members.push((
                VAULT_SEEN_KEY,
                json_u64(self.security.vault_generation_seen),
            ));
        }
        if self.security.journal_reset_at != 0 {
            members.push((JOURNAL_RESET_KEY, json_u64(self.security.journal_reset_at)));
        }
        if !self.token_view.is_default() {
            members.push((TOKEN_VIEW_KEY, self.token_view.to_json()));
        }
        if !self.hw_accounts.is_default() {
            members.push((HW_ACCOUNTS_KEY, self.hw_accounts.to_json()));
        }
        if !self.mnemonics.is_empty() {
            members.push((MNEMONICS_KEY, mnemonics_json(&self.mnemonics)));
        }

        if !self.zcash.is_default() {
            members.push((crate::zec::meta::ZCASH_KEY, self.zcash.to_json()));
        }
        if let Some(accounts) = self.mnemonic_accounts.to_json(&self.zcash) {
            members.push((MNEMONIC_ACCOUNTS_KEY, accounts));
        }
        if !self.book_favorites.is_empty() {
            members.push((BOOK_FAVORITES_KEY, self.favorites_json()));
        }
        if let Some(walletconnect) = &self.chain_sites.walletconnect {
            members.push((crate::walletconnect::store::META_KEY, walletconnect.clone()));
        }
        if !self.hw_card_names.is_empty() {
            members.push((HW_CARD_NAMES_KEY, self.card_names_json()));
        }
        if let Some(view) = self.btc_view_json() {
            members.push((BTC_ACCOUNT_VIEW_KEY, view));
        }
        if self.bio_unlock {
            members.push((BIO_UNLOCK_KEY, Value::Bool(true)));
        }
        if let Some(word) = self.bio_confirm.word() {
            members.push((BIO_CONFIRM_KEY, Value::String(word.to_owned())));
        }
        if let Some((seen, found)) = self.bio_confirm_rollback {
            members.push((
                BIO_CONFIRM_ROLLBACK_KEY,
                Value::Array(vec![json_u64(seen), json_u64(found)]),
            ));
        }
        if self.card_nfc {
            members.push((CARD_NFC_KEY, Value::Bool(true)));
        }
        if self.background_lock_min != BACKGROUND_LOCK_DEFAULT_MIN {
            members.push((
                BACKGROUND_LOCK_KEY,
                json_u64(u64::from(self.background_lock_min)),
            ));
        }
        if let Some(bookmarks) = self.bookmarks.meta_value() {
            members.push((BROWSER_BOOKMARKS_KEY, bookmarks));
        }
        if self.browser_notice {
            members.push((BROWSER_NOTICE_KEY, Value::Bool(true)));
        } else if let Some(unread) = &self.browser_notice_unread {
            members.push((BROWSER_NOTICE_KEY, unread.clone()));
        }
        if let Some(history) = self.browser_history.meta_value() {
            members.push((BROWSER_HISTORY_KEY, history));
        }
        if let Some(other_device) = self.other_device.meta_value() {
            members.push((OTHER_DEVICE_KEY, other_device));
        }
        if self.hc_last_nonce != 0 {
            members.push((HC_LAST_NONCE_KEY, json_u64(self.hc_last_nonce)));
        }
        if let Some(nonces) = self.card_nonces.to_json() {
            members.push((HW_CARD_NONCES_KEY, nonces));
        }
        if !reasons.is_empty() {
            members.push((EVM_DROP_REASONS, Value::Array(reasons)));
        }
        members
    }

    /// `hw_card_names`.
    fn card_names_json(&self) -> Value {
        Value::Array(
            self.hw_card_names
                .iter()
                .map(|(serial, name)| {
                    json_object(vec![
                        ("serial", json_u64(u64::from(*serial))),
                        ("name", json_str(name)),
                    ])
                })
                .collect(),
        )
    }

    /// The user's name of card `serial` (`hw_card_names`), if any.
    #[must_use]
    pub fn card_name(&self, serial: u32) -> Option<&str> {
        self.hw_card_names
            .iter()
            .find(|(known, _)| *known == serial)
            .map(|(_, name)| name.as_str())
    }

    /// Names card `serial` (`Some`) or clears its name (`None`), keeping the list serial
    /// ascending. The caller checks the name ([`is_valid_card_name`], not another card's).
    pub fn set_card_name(&mut self, serial: u32, name: Option<String>) {
        self.hw_card_names.retain(|(known, _)| *known != serial);
        if let Some(name) = name {
            self.hw_card_names.push((serial, name));
            self.hw_card_names.sort_by_key(|(known, _)| *known);
        }
    }

    /// `btc_account_view` (`None`: nothing to write): entries with a name or a hidden mark of
    /// accounts the document has, `hidden` only when set.
    fn btc_view_json(&self) -> Option<Value> {
        let held = self.btc_view_held();
        let entries: Vec<Value> = self
            .btc_view
            .iter()
            .filter(|view| {
                (view.label.is_some() || view.hidden)
                    && held.contains(&(view.network, view.account))
            })
            .map(|view| {
                let mut members = vec![
                    ("network", json_str(view.network.settings_name())),
                    (
                        "account",
                        yw_core::btc::meta::account_id_to_json(&view.account),
                    ),
                ];
                if let Some(label) = &view.label {
                    members.push(("label", json_str(label)));
                }
                if view.hidden {
                    members.push(("hidden", Value::Bool(true)));
                }
                json_object(members)
            })
            .collect();
        (!entries.is_empty()).then_some(Value::Array(entries))
    }

    /// Every Bitcoin account of the document as `(network, identity)`: the BIP84 account 0 (meta
    /// `btc`) and the accounts of `btc_accounts` (both networks).
    #[must_use]
    pub fn btc_view_held(&self) -> Vec<(yw_core::btc::BtcNetwork, yw_core::btc::BtcAccountId)> {
        self.btc
            .as_deref()
            .into_iter()
            .chain(self.btc_accounts.accounts.iter())
            .map(|meta| (meta.network(), meta.id()))
            .collect()
    }

    /// The accounts of `network` in account-card order: the BIP84 account 0, then the accounts
    /// of `btc_accounts` in list order.
    #[must_use]
    pub fn btc_order(&self, network: yw_core::btc::BtcNetwork) -> Vec<yw_core::btc::BtcAccountId> {
        self.btc
            .as_deref()
            .filter(|meta| meta.network() == network)
            .into_iter()
            .chain(self.btc_accounts.of_network(network))
            .map(BtcMeta::id)
            .collect()
    }

    /// The stored entry of account `account` of `network`.
    #[must_use]
    pub fn btc_view_of(
        &self,
        network: yw_core::btc::BtcNetwork,
        account: yw_core::btc::BtcAccountId,
    ) -> Option<&BtcAccountView> {
        self.btc_view
            .iter()
            .find(|view| view.network == network && view.account == account)
    }

    /// Changes the entry of account `account` of `network` with `change` (a missing entry starts
    /// with no name, visible, and is added).
    pub fn btc_view_update(
        &mut self,
        network: yw_core::btc::BtcNetwork,
        account: yw_core::btc::BtcAccountId,
        change: impl FnOnce(&mut BtcAccountView),
    ) {
        if let Some(view) = self
            .btc_view
            .iter_mut()
            .find(|view| view.network == network && view.account == account)
        {
            change(view);
            return;
        }
        let mut view = BtcAccountView {
            network,
            account,
            label: None,
            hidden: false,
        };
        change(&mut view);
        self.btc_view.push(view);
    }

    /// Whether account `account` of `network` is hidden.
    #[must_use]
    pub fn btc_hidden(
        &self,
        network: yw_core::btc::BtcNetwork,
        account: yw_core::btc::BtcAccountId,
    ) -> bool {
        self.btc_view_of(network, account)
            .is_some_and(|view| view.hidden)
    }

    /// The names of the accounts of `network` in account-card order (2026-11-15): the stored
    /// name, else the default `Bitcoin N` in `lang` with `N` one above the highest default number
    /// among the network's stored names and the defaults given before it in this order (two
    /// unnamed accounts never share a name). Before 2026-11-15 a Bitcoin account had no name of
    /// its own: the list showed its type and number (`네이티브 세그윗 계정 0`) or, for a one-key
    /// account, its shortened address.
    #[must_use]
    pub fn btc_labels(
        &self,
        network: yw_core::btc::BtcNetwork,
        lang: Lang,
    ) -> Vec<(yw_core::btc::BtcAccountId, String)> {
        let order = self.btc_order(network);
        let mut taken: Vec<String> = order
            .iter()
            .filter_map(|account| self.btc_view_of(network, *account)?.label.clone())
            .collect();
        order
            .into_iter()
            .map(|account| {
                let stored = self
                    .btc_view_of(network, account)
                    .and_then(|view| view.label.clone());
                let label = stored.unwrap_or_else(|| {
                    let label = next_imported_label(
                        lang,
                        BTC_ACCOUNT_LABEL,
                        taken.iter().map(String::as_str),
                    );
                    taken.push(label.clone());
                    label
                });
                (account, label)
            })
            .collect()
    }

    /// The name of account `account` of `network` ([`Meta::btc_labels`]); the first default
    /// when the document does not have the account.
    #[must_use]
    pub fn btc_label(
        &self,
        network: yw_core::btc::BtcNetwork,
        account: yw_core::btc::BtcAccountId,
        lang: Lang,
    ) -> String {
        self.btc_labels(network, lang)
            .into_iter()
            .find(|(id, _)| *id == account)
            .map_or_else(|| BTC_ACCOUNT_LABEL.fill(lang, ["1"]), |(_, label)| label)
    }

    /// Stores the default name of every Bitcoin account without one (so the name stays when
    /// accounts are added, removed or read back in another order) and drops the entries of
    /// accounts the document no longer has (2026-11-15, spec/08 §12.3d). Returns whether
    /// anything changed. Run at meta load (`LoadMeta`) and when the key worker reports changed
    /// accounts (`Wallet::btc_apply`).
    pub fn reconcile_btc_view(&mut self, lang: Lang) -> bool {
        let held = self.btc_view_held();
        let before = self.btc_view.len();
        self.btc_view
            .retain(|view| held.contains(&(view.network, view.account)));
        let mut changed = self.btc_view.len() != before;
        for network in yw_core::btc::BtcNetwork::ALL {
            for (account, label) in self.btc_labels(network, lang) {
                self.btc_view_update(network, account, |view| {
                    if view.label.is_none() {
                        view.label = Some(label);
                        changed = true;
                    }
                });
            }
        }
        changed
    }

    /// `address_book_favorites`.
    fn favorites_json(&self) -> Value {
        Value::Array(
            self.book_favorites
                .iter()
                .map(|(chain, address)| {
                    json_object(vec![
                        ("chain", json_str(chain.as_str())),
                        ("address", json_str(address)),
                    ])
                })
                .collect(),
        )
    }

    /// Every EVM account label: the first recovery phrase's, the added phrases', imported keys'
    /// and `YubiKey` accounts' (hidden ones too).
    pub fn evm_labels(&self) -> impl Iterator<Item = &str> {
        self.evm_software_labels().chain(
            self.hw_accounts
                .evm
                .iter()
                .map(|account| account.label.as_str()),
        )
    }

    /// The EVM labels of [`Meta::evm_labels`] but the `YubiKey` accounts' (a new `YubiKey`
    /// account's default label is numbered after them, 2026-11-15).
    pub fn evm_software_labels(&self) -> impl Iterator<Item = &str> {
        self.evm_accounts
            .iter()
            .chain(self.mnemonics.iter().flat_map(|entry| entry.evm.iter()))
            .map(|account| account.label.as_str())
            .chain(self.evm_raw_accounts.iter().map(|raw| raw.label.as_str()))
    }

    /// The number of a new EVM account's default label `계정 N`: one above the highest `계정 N`
    /// of every recovery phrase (2026-11-10: each phrase's first account was `계정 1`, so the
    /// same name appeared once per phrase). Stored names are never changed.
    #[must_use]
    pub fn next_evm_number(&self) -> usize {
        next_label_number(EVM_ACCOUNT_LABEL, self.evm_labels())
    }

    /// Every Solana account label (all phrases, imported keys, `YubiKey` accounts).
    pub fn sol_labels(&self) -> impl Iterator<Item = &str> {
        self.sol_software_labels().chain(
            self.hw_accounts
                .sol
                .iter()
                .map(|account| account.label.as_str()),
        )
    }

    /// The Solana labels of [`Meta::sol_labels`] but the `YubiKey` accounts' (2026-11-15, as
    /// [`Meta::evm_software_labels`]).
    pub fn sol_software_labels(&self) -> impl Iterator<Item = &str> {
        self.sol_accounts
            .iter()
            .chain(
                self.mnemonic_accounts
                    .sol
                    .iter()
                    .map(|(_, account)| account),
            )
            .map(|account| account.label.as_str())
            .chain(self.sol_raw_accounts.iter().map(|raw| raw.label.as_str()))
    }

    /// The default label of a new Solana account: `Solana N`, one above the highest of every
    /// recovery phrase (like [`Meta::next_evm_number`]; the same in both languages).
    #[must_use]
    pub fn next_sol_label(&self) -> String {
        next_imported_label(Lang::Ko, SOL_ACCOUNT_LABEL, self.sol_labels())
    }

    /// The next Solana standard index (largest + 1, or 0 for the first account), `None` at the
    /// bounds (100 accounts, index 999).
    #[must_use]
    pub fn next_sol_index(&self) -> Option<u32> {
        if self.sol_accounts.len() >= MAX_EVM_ACCOUNTS {
            return None;
        }
        let next = match self.sol_accounts.iter().map(|account| account.index).max() {
            Some(max) => max.checked_add(1)?,
            None => 0,
        };
        (u64::from(next) <= MAX_ACCOUNT_INDEX).then_some(next)
    }

    /// The next derived index for `계정 추가` (largest + 1), `None` at the bounds.
    #[must_use]
    pub fn next_index(&self) -> Option<u32> {
        if self.evm_accounts.len() >= MAX_EVM_ACCOUNTS {
            return None;
        }
        let next = self
            .evm_accounts
            .iter()
            .map(|account| account.index)
            .max()?
            .checked_add(1)?;
        (u64::from(next) <= MAX_ACCOUNT_INDEX).then_some(next)
    }
}

/// A typed `ActivityEntry` (spec/02 §5.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivityEntry {
    /// Account (EVM lowercase `0x`).
    pub account: String,
    /// `0x` + tx hash.
    pub tx_id: String,
    /// Approval title at signing time.
    pub title: String,
    /// `"native"` or the token address.
    pub asset: String,
    /// Smallest-unit decimal amount.
    pub amount: String,
    /// Recipient.
    pub counterparty: String,
    /// In memory an EVM `dropped` can carry its more specific reason here.
    pub status: String,
    /// Terminal observation time.
    pub time_unix_ms: u64,
}

impl ActivityEntry {
    /// From an EVM journal activity row (spec/03 §5.4).
    #[must_use]
    pub fn from_row(row: &yw_core::journal::evm::ActivityRow) -> Self {
        Self {
            account: row.account.clone(),
            tx_id: row.tx_id.clone(),
            title: row.title.clone(),
            asset: row.asset.clone(),
            amount: row.amount.clone(),
            counterparty: row.counterparty.clone(),
            status: row.status.as_str().to_owned(),
            time_unix_ms: row.time_unix_ms,
        }
    }

    fn to_value(&self) -> Value {
        json_object(vec![
            ("account", json_str(&self.account)),
            ("tx_id", json_str(&self.tx_id)),
            ("title", json_str(&self.title)),
            ("asset", json_str(&self.asset)),
            ("amount", json_str(&self.amount)),
            ("counterparty", json_str(&self.counterparty)),
            ("status", json_str(&self.status)),
            ("time_unix_ms", json_u64(self.time_unix_ms)),
        ])
    }

    fn from_value(value: &Value) -> Option<Self> {
        let object = value.as_object()?;
        let text = |key: &str| object.get(key).and_then(Value::as_str).map(str::to_owned);
        Some(Self {
            account: text("account")?,
            tx_id: text("tx_id")?,
            title: text("title")?,
            asset: text("asset")?,
            amount: text("amount")?,
            counterparty: text("counterparty")?,
            status: text("status")?,
            time_unix_ms: object.get("time_unix_ms").and_then(u64_of)?,
        })
    }
}

/// The address family of an `AddressBookEntry` (`chain`). One EVM entry serves every EVM chain
/// (built-in and user-added: the address is the same everywhere); one Solana entry serves
/// mainnet and devnet (the same base58 key); Bitcoin entries are one family too, but an address
/// belongs to one network (`bc1…`/`1…`/`3…` mainnet, `tb1…`/`m…`/`n…`/`2…` testnet4), so a
/// send form only offers the entries its network parses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BookChain {
    /// `evm`.
    #[default]
    Evm,
    /// `sol`.
    Sol,
    /// `btc`.
    Btc,
}

impl BookChain {
    /// Every family, in S14 order.
    pub const ALL: [Self; 3] = [Self::Evm, Self::Sol, Self::Btc];

    /// The `chain` value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Evm => "evm",
            Self::Sol => "sol",
            Self::Btc => "btc",
        }
    }

    /// Parses a canonical `chain` value.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "evm" => Some(Self::Evm),
            "sol" => Some(Self::Sol),
            "btc" => Some(Self::Btc),
            _ => None,
        }
    }
}

/// A typed `AddressBookEntry` of any family (the address in its canonical form, spec/02 §5.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contact {
    /// Family.
    pub chain: BookChain,
    /// Canonical address (EVM lowercase `0x`, SOL base58, BTC lowercase bech32 or base58check).
    pub address: String,
    /// Label.
    pub label: String,
    /// Verified out of band.
    pub verified: bool,
    /// Added (Unix ms).
    pub added_at_unix_ms: u64,
}

impl Contact {
    fn to_value(&self) -> Value {
        json_object(vec![
            ("chain", json_str(self.chain.as_str())),
            ("address", json_str(&self.address)),
            ("label", json_str(&self.label)),
            ("verified", Value::Bool(self.verified)),
            ("added_at_unix_ms", json_u64(self.added_at_unix_ms)),
        ])
    }

    fn from_value(value: &Value) -> Option<Self> {
        let object = value.as_object()?;
        Some(Self {
            chain: BookChain::parse(object.get("chain")?.as_str()?)?,
            address: object.get("address")?.as_str()?.to_owned(),
            label: object.get("label")?.as_str()?.to_owned(),
            verified: object.get("verified")?.as_bool()?,
            added_at_unix_ms: object.get("added_at_unix_ms").and_then(u64_of)?,
        })
    }
}

/// A typed EVM `AddressBookEntry`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookEntry {
    /// Lowercase `0x` address.
    pub address: String,
    /// Label.
    pub label: String,
    /// Verified out of band.
    pub verified: bool,
    /// Added (Unix ms).
    pub added_at_unix_ms: u64,
}

impl BookEntry {
    fn to_value(&self) -> Value {
        json_object(vec![
            ("chain", json_str("evm")),
            ("address", json_str(&self.address)),
            ("label", json_str(&self.label)),
            ("verified", Value::Bool(self.verified)),
            ("added_at_unix_ms", json_u64(self.added_at_unix_ms)),
        ])
    }

    fn from_value(value: &Value) -> Option<Self> {
        let object = value.as_object()?;
        if object.get("chain")?.as_str()? != "evm" {
            return None;
        }
        Some(Self {
            address: object.get("address")?.as_str()?.to_owned(),
            label: object.get("label")?.as_str()?.to_owned(),
            verified: object.get("verified")?.as_bool()?,
            added_at_unix_ms: object.get("added_at_unix_ms").and_then(u64_of)?,
        })
    }
}

/// A typed Solana `AddressBookEntry` (`chain = "sol"`, base58 address).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolBookEntry {
    /// Base58 address.
    pub address: String,
    /// Label.
    pub label: String,
    /// Verified out of band.
    pub verified: bool,
    /// Added (Unix ms).
    pub added_at_unix_ms: u64,
}

impl SolBookEntry {
    fn to_value(&self) -> Value {
        json_object(vec![
            ("chain", json_str("sol")),
            ("address", json_str(&self.address)),
            ("label", json_str(&self.label)),
            ("verified", Value::Bool(self.verified)),
            ("added_at_unix_ms", json_u64(self.added_at_unix_ms)),
        ])
    }

    fn from_value(value: &Value) -> Option<Self> {
        let object = value.as_object()?;
        if object.get("chain")?.as_str()? != "sol" {
            return None;
        }
        Some(Self {
            address: object.get("address")?.as_str()?.to_owned(),
            label: object.get("label")?.as_str()?.to_owned(),
            verified: object.get("verified")?.as_bool()?,
            added_at_unix_ms: object.get("added_at_unix_ms").and_then(u64_of)?,
        })
    }
}

/// A typed `TokenEntry`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenEntry {
    /// Lowercase `0x` contract.
    pub address: String,
    /// Label.
    pub label: String,
    /// Decimals.
    pub decimals: u8,
}

impl TokenEntry {
    fn to_value(&self) -> Value {
        json_object(vec![
            ("address", json_str(&self.address)),
            ("label", json_str(&self.label)),
            ("decimals", json_u64(u64::from(self.decimals))),
        ])
    }

    fn from_value(value: &Value) -> Option<Self> {
        let object = value.as_object()?;
        Some(Self {
            address: object.get("address")?.as_str()?.to_owned(),
            label: object.get("label")?.as_str()?.to_owned(),
            decimals: u8::try_from(object.get("decimals").and_then(u64_of)?).ok()?,
        })
    }
}

/// Address-book or token list limit reached, or a duplicate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListError {
    /// Same address already present (E-INP-016 for the book).
    Duplicate,
    /// Bound reached.
    Full,
}

fn network_items<'map>(map: &'map [(String, Vec<Value>)], network: &str) -> &'map [Value] {
    map.iter()
        .find(|(key, _)| key == network)
        .map_or(&[], |(_, items)| items.as_slice())
}

// An older app may have evicted or replaced rows while retaining the optional key. Only
// decorate a matching drop. A malformed display hint never makes the wallet unreadable.
fn restore_drop_reasons(activity: &mut [(String, Vec<Value>)], reasons: &[Value]) {
    if reasons.len() > MAX_ACTIVITY_TOTAL {
        return;
    }
    let hints: std::collections::BTreeMap<_, _> = reasons
        .iter()
        .filter_map(|value| {
            let [network, tx, time, reason] = value.as_array()? else {
                return None;
            };
            let reason = reason.as_str()?;
            is_drop_reason(reason)
                .then_some(((network.as_str()?, tx.as_str()?, u64_of(time)?), reason))
        })
        .collect();
    for (network, items) in activity {
        if !network.starts_with("eip155:") {
            continue;
        }
        for value in items {
            if let Some(mut row) = ActivityEntry::from_value(value)
                && row.status == "dropped"
                && let Some(reason) =
                    hints.get(&(network.as_str(), row.tx_id.as_str(), row.time_unix_ms))
            {
                row.status = (*reason).to_owned();
                *value = row.to_value();
            }
        }
    }
}

impl Meta {
    /// Derive the optional key from the surviving rows, so trimming or overwriting a row
    /// cannot leave its reason behind. Keep the eight-member activity schema of spec/02 §5.3.
    fn activity_json(&self) -> (Value, Vec<Value>) {
        let mut reasons = Vec::new();
        let mut networks = Vec::new();
        for (network, items) in &self.activity {
            let mut rows = items.clone();
            for value in &mut rows {
                if let Some(status) = value
                    .as_object()
                    .and_then(|o| o.get("status"))
                    .and_then(Value::as_str)
                    && is_drop_reason(status)
                    && let Some(mut row) = ActivityEntry::from_value(value)
                {
                    reasons.push(Value::Array(vec![
                        json_str(network),
                        json_str(&row.tx_id),
                        json_u64(row.time_unix_ms),
                        json_str(status),
                    ]));
                    "dropped".clone_into(&mut row.status);
                    *value = row.to_value();
                }
            }
            networks.push((network.clone(), Value::Array(rows)));
        }
        (
            json_object_owned(networks).unwrap_or_else(|| json_object(Vec::new())),
            reasons,
        )
    }

    /// Activity rows of a network (newest first as stored).
    #[must_use]
    pub fn activity_of(&self, network: &str) -> Vec<ActivityEntry> {
        network_items(&self.activity, network)
            .iter()
            .filter_map(ActivityEntry::from_value)
            .collect()
    }

    /// Adds or replaces (same `tx_id`) an activity row; keeps newest first, at most 500 per
    /// network and 3,000 overall (the oldest go first, spec/02 §5.3).
    pub fn upsert_activity(&mut self, network: &str, entry: &ActivityEntry) {
        let mut rows = self.activity_of(network);
        rows.retain(|row| row.tx_id != entry.tx_id);
        rows.push(entry.clone());
        rows.sort_by_key(|row| std::cmp::Reverse(row.time_unix_ms));
        rows.truncate(MAX_ACTIVITY_PER_NETWORK);
        let values: Vec<Value> = rows.iter().map(ActivityEntry::to_value).collect();
        match self.activity.iter_mut().find(|(key, _)| key == network) {
            Some((_, items)) => *items = values,
            None => self.activity.push((network.to_owned(), values)),
        }
        loop {
            let total: usize = self.activity.iter().map(|(_, items)| items.len()).sum();
            if total <= MAX_ACTIVITY_TOTAL {
                break;
            }
            let oldest = self
                .activity
                .iter()
                .enumerate()
                .flat_map(|(map_index, (_, items))| {
                    items.iter().enumerate().map(move |(item_index, item)| {
                        let time =
                            ActivityEntry::from_value(item).map_or(0, |row| row.time_unix_ms);
                        (time, map_index, item_index)
                    })
                })
                .min();
            let Some((_, map_index, item_index)) = oldest else {
                break;
            };
            match self.activity.get_mut(map_index) {
                Some((_, items)) if item_index < items.len() => {
                    items.remove(item_index);
                }
                _ => break,
            }
        }
        self.activity.retain(|(_, items)| !items.is_empty());
    }

    /// EVM address-book entries.
    #[must_use]
    pub fn book(&self) -> Vec<BookEntry> {
        self.address_book
            .iter()
            .filter_map(BookEntry::from_value)
            .collect()
    }

    /// Adds an EVM address-book entry.
    ///
    /// # Errors
    ///
    /// [`ListError`].
    pub fn add_book(&mut self, entry: &BookEntry) -> Result<(), ListError> {
        if self
            .book()
            .iter()
            .any(|known| known.address == entry.address)
        {
            return Err(ListError::Duplicate);
        }
        if self.address_book.len() >= MAX_ADDRESS_BOOK {
            return Err(ListError::Full);
        }
        self.address_book.push(entry.to_value());
        Ok(())
    }

    /// Replaces the EVM entry for `entry.address` (label, verified).
    pub fn update_book(&mut self, entry: &BookEntry) {
        for value in &mut self.address_book {
            if BookEntry::from_value(value).is_some_and(|known| known.address == entry.address) {
                *value = entry.to_value();
            }
        }
    }

    /// Solana address-book entries.
    #[must_use]
    pub fn sol_book(&self) -> Vec<SolBookEntry> {
        self.address_book
            .iter()
            .filter_map(SolBookEntry::from_value)
            .collect()
    }

    /// Adds a Solana address-book entry.
    ///
    /// # Errors
    ///
    /// [`ListError`].
    pub fn add_sol_book(&mut self, entry: &SolBookEntry) -> Result<(), ListError> {
        if self
            .sol_book()
            .iter()
            .any(|known| known.address == entry.address)
        {
            return Err(ListError::Duplicate);
        }
        if self.address_book.len() >= MAX_ADDRESS_BOOK {
            return Err(ListError::Full);
        }
        self.address_book.push(entry.to_value());
        Ok(())
    }

    /// Removes the Solana entry for `address`.
    pub fn remove_sol_book(&mut self, address: &str) {
        self.remove_contact(BookChain::Sol, address);
    }

    /// Removes the EVM entry for `address`.
    pub fn remove_book(&mut self, address: &str) {
        self.remove_contact(BookChain::Evm, address);
    }

    /// The entries of one family, in book order.
    #[must_use]
    pub fn contacts(&self, chain: BookChain) -> Vec<Contact> {
        self.address_book
            .iter()
            .filter_map(Contact::from_value)
            .filter(|entry| entry.chain == chain)
            .collect()
    }

    /// The entries of one family with the favorites first (in starring order), then the rest
    /// in book order.
    #[must_use]
    pub fn contacts_favorites_first(&self, chain: BookChain) -> Vec<Contact> {
        let mut entries = self.contacts(chain);
        entries.sort_by_key(|entry| {
            self.book_favorites
                .iter()
                .position(|(c, a)| *c == entry.chain && *a == entry.address)
                .unwrap_or(usize::MAX)
        });
        entries
    }

    /// The entry for `(chain, address)`.
    #[must_use]
    pub fn contact(&self, chain: BookChain, address: &str) -> Option<Contact> {
        self.contacts(chain)
            .into_iter()
            .find(|entry| entry.address == address)
    }

    /// Adds an entry.
    ///
    /// # Errors
    ///
    /// [`ListError`].
    pub fn add_contact(&mut self, entry: &Contact) -> Result<(), ListError> {
        if self.contact(entry.chain, &entry.address).is_some() {
            return Err(ListError::Duplicate);
        }
        if self.address_book.len() >= MAX_ADDRESS_BOOK {
            return Err(ListError::Full);
        }
        self.address_book.push(entry.to_value());
        Ok(())
    }

    /// Replaces the label and verified flag of the entry for `(entry.chain, entry.address)`
    /// (its `added_at_unix_ms` stays).
    pub fn update_contact(&mut self, entry: &Contact) {
        for value in &mut self.address_book {
            if let Some(known) = Contact::from_value(value)
                && known.chain == entry.chain
                && known.address == entry.address
            {
                *value = Contact {
                    label: entry.label.clone(),
                    verified: entry.verified,
                    ..known
                }
                .to_value();
            }
        }
    }

    /// Removes the entry for `(chain, address)` and its star.
    pub fn remove_contact(&mut self, chain: BookChain, address: &str) {
        self.address_book.retain(|value| {
            Contact::from_value(value)
                .is_none_or(|known| known.chain != chain || known.address != address)
        });
        self.set_favorite(chain, address, false);
    }

    /// Whether the entry is starred.
    #[must_use]
    pub fn is_favorite(&self, chain: BookChain, address: &str) -> bool {
        self.book_favorites
            .iter()
            .any(|(c, a)| *c == chain && a == address)
    }

    /// Stars or unstars an entry (only entries the book holds can be starred).
    pub fn set_favorite(&mut self, chain: BookChain, address: &str, on: bool) {
        let starred = self.is_favorite(chain, address);
        if on && !starred && self.contact(chain, address).is_some() {
            self.book_favorites.push((chain, address.to_owned()));
        } else if !on && starred {
            self.book_favorites
                .retain(|(c, a)| *c != chain || a != address);
        }
    }

    /// User tokens of a network.
    #[must_use]
    pub fn tokens_of(&self, network: &str) -> Vec<TokenEntry> {
        network_items(&self.tokens, network)
            .iter()
            .filter_map(TokenEntry::from_value)
            .collect()
    }

    /// Adds a user token (spec/04 §2.6 S16).
    ///
    /// # Errors
    ///
    /// [`ListError`] for a duplicate or the 100 / 1,000 bounds.
    pub fn add_token(&mut self, network: &str, entry: &TokenEntry) -> Result<(), ListError> {
        let current = self.tokens_of(network);
        if current.iter().any(|known| known.address == entry.address) {
            return Err(ListError::Duplicate);
        }
        let total: usize = self.tokens.iter().map(|(_, items)| items.len()).sum();
        if current.len() >= MAX_TOKENS_PER_NETWORK || total >= MAX_TOKENS_TOTAL {
            return Err(ListError::Full);
        }
        match self.tokens.iter_mut().find(|(key, _)| key == network) {
            Some((_, items)) => items.push(entry.to_value()),
            None => self
                .tokens
                .push((network.to_owned(), vec![entry.to_value()])),
        }
        Ok(())
    }

    /// Removes a user token (and its hidden mark: a token added again starts visible).
    pub fn remove_token(&mut self, network: &str, address: &str) {
        self.token_view.set_hidden(network, address, false);
        for (key, items) in &mut self.tokens {
            if key == network {
                items.retain(|value| {
                    TokenEntry::from_value(value).is_none_or(|known| known.address != address)
                });
            }
        }
        self.tokens.retain(|(_, items)| !items.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Account, BOOK_FAVORITES_KEY, BookChain, Contact, EvmAccountPref, HW_CARD_NAMES_KEY, LIMITS,
        Meta, RawAccount, SolBookEntry, SolRawAccount, Tab, parse,
    };

    // Copy of the 6ff09173 reader. In particular, neither another member nor another
    // status word is accepted. Test the serialized rows, independently of today's parser.
    fn valid_activity_6ff09173(value: &yw_json::Value) -> bool {
        use super::{exact_keys, u64_of};
        let check = || -> Option<()> {
            let object = value.as_object()?;
            exact_keys(
                object,
                &[
                    "account",
                    "tx_id",
                    "title",
                    "asset",
                    "amount",
                    "counterparty",
                    "status",
                    "time_unix_ms",
                ],
            )
            .then_some(())?;
            for key in ["account", "tx_id", "asset", "counterparty"] {
                (object.get(key)?.as_str()?.len() <= 128).then_some(())?;
            }
            (object.get("title")?.as_str()?.len() <= 256).then_some(())?;
            let amount = object.get("amount")?.as_str()?;
            (!amount.is_empty()
                && amount.len() <= 78
                && amount.bytes().all(|byte| byte.is_ascii_digit()))
            .then_some(())?;
            matches!(
                object.get("status")?.as_str()?,
                "succeeded"
                    | "failed"
                    | "dropped"
                    | "replaced"
                    | "expired"
                    | "rejected"
                    | "conflicted"
                    | "abandoned"
            )
            .then_some(())?;
            u64_of(object.get("time_unix_ms")?)?;
            Some(())
        };
        check().is_some()
    }

    #[test]
    fn evm_drop_reasons_survive_an_old_reader_and_follow_only_their_row() {
        use super::{ActivityEntry, EVM_DROP_REASONS};
        let mut meta = Meta::default();
        let mut entry = ActivityEntry {
            account: format!("0x{}", "11".repeat(20)),
            tx_id: format!("0x{}", "22".repeat(32)),
            title: "As approved".to_owned(),
            asset: "native".to_owned(),
            amount: "0".to_owned(),
            counterparty: format!("0x{}", "33".repeat(20)),
            status: String::new(),
            time_unix_ms: 15,
        };
        let networks = [
            ("eip155:1", "cancel_lost"),
            ("eip155:56", "replaced_elsewhere"),
            ("eip155:999", "dropped"),
        ];
        for (network, status) in networks {
            entry.status = status.to_owned();
            meta.upsert_activity(network, &entry);
        }
        let bytes = meta.to_json();
        let root = yw_json::parse(&bytes, &LIMITS).unwrap();
        let object = root.as_object().unwrap();
        let mut older = Meta {
            activity: super::parse_network_map(
                object.get("activity").unwrap(),
                500,
                3_000,
                false,
                valid_activity_6ff09173,
            )
            .unwrap(),
            ..Meta::default()
        };
        let reasons = object.get(EVM_DROP_REASONS).unwrap();
        assert_eq!(reasons.as_array().unwrap().len(), 2);
        // The intermediate build wrote the two reasons as statuses with no top-level key.
        let interim = String::from_utf8(older.to_json())
            .unwrap()
            .replacen("\"dropped\"", "\"cancel_lost\"", 1)
            .replacen("\"dropped\"", "\"replaced_elsewhere\"", 1);
        assert_eq!(parse(interim.as_bytes()).unwrap().meta.to_json(), bytes);

        older
            .unknown
            .push((EVM_DROP_REASONS.to_owned(), reasons.clone()));
        for (network, _) in networks {
            assert_eq!(older.activity_of(network), [entry.clone()]);
        }
        assert_eq!(older.to_json(), bytes);
        let restored = parse(&older.to_json()).unwrap().meta;
        assert_eq!(restored.activity, meta.activity);
        assert!(restored.unknown.is_empty());
        assert_eq!(restored.to_json(), bytes);

        // The old app replaces one row and re-archives another drop at a different time.
        entry.time_unix_ms += 1;
        older.upsert_activity("eip155:1", &entry);
        entry.status = "succeeded".to_owned();
        older.upsert_activity("eip155:56", &entry);
        let back = parse(&older.to_json()).unwrap().meta;
        assert_eq!(back.activity_of("eip155:1")[0].status, "dropped");
        assert_eq!(back.activity_of("eip155:56")[0].status, "succeeded");
        assert!(
            !String::from_utf8(back.to_json())
                .unwrap()
                .contains(EVM_DROP_REASONS)
        );
    }

    /// `btc_account_view` (2026-11-15, spec/08 §12.3d): default names `Bitcoin N` stored by the
    /// reconcile in account-card order, names and hidden marks round-trip under the account
    /// identity (`network`, `account`), written only when non-empty, kept by an earlier version
    /// as an unknown key, entries of gone accounts dropped on read and never written, and
    /// lenient — an invalid value reads as no entries and never rejects the document.
    #[test]
    #[expect(clippy::too_many_lines, reason = "one block per rule of the key")]
    fn btc_account_view_round_trip_reconcile_and_leniency() {
        use super::BTC_ACCOUNT_VIEW_KEY;
        use yw_core::btc::account::HwBtcKey;
        use yw_core::btc::{BtcAccountKey, BtcMeta, BtcNetwork, ScriptType};
        use yw_core::lang::Lang;
        // The generator point (public test data).
        let pubkey = yw_core::hex::decode_array::<33>(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        )
        .unwrap();
        let node = yw_core::bip32::AccountXpub {
            pubkey,
            chain_code: [7; 32],
        };
        let mut meta = Meta::default();
        assert!(!meta.reconcile_btc_view(Lang::Ko));
        assert!(
            !String::from_utf8(meta.to_json())
                .unwrap()
                .contains(BTC_ACCOUNT_VIEW_KEY)
        );
        meta.btc = Some(Box::new(BtcMeta::new(BtcNetwork::Testnet4, node)));
        let taproot = BtcAccountKey::hd(ScriptType::P2tr, 0, node).unwrap();
        let card =
            BtcAccountKey::hardware(HwBtcKey::Address(0), ScriptType::P2wpkh, pubkey).unwrap();
        let evm = BtcAccountKey::evm_shared(1, ScriptType::P2wpkh, pubkey).unwrap();
        let added = BtcAccountKey::hd(ScriptType::P2wpkh, 0, node)
            .unwrap()
            .with_mnemonic(Some(yw_core::vault::RecordId::from_bytes([4; 16])));
        for key in [taproot, card, evm, added] {
            meta.btc_accounts
                .upsert(BtcMeta::with_key(BtcNetwork::Testnet4, key))
                .unwrap();
        }
        // A mainnet account numbers on its own.
        meta.btc_accounts
            .upsert(BtcMeta::with_key(BtcNetwork::Mainnet, card))
            .unwrap();
        assert!(meta.reconcile_btc_view(Lang::Ko));
        assert!(!meta.reconcile_btc_view(Lang::Ko));
        let names: Vec<String> = meta
            .btc_labels(BtcNetwork::Testnet4, Lang::Ko)
            .into_iter()
            .map(|(_, label)| label)
            .collect();
        assert_eq!(
            names,
            [
                "Bitcoin 1",
                "Bitcoin 2",
                "Bitcoin 3",
                "Bitcoin 4",
                "Bitcoin 5"
            ]
        );
        assert_eq!(
            meta.btc_label(BtcNetwork::Mainnet, card.id(), Lang::Ko),
            "Bitcoin 1"
        );
        // A rename and a hidden mark.
        meta.btc_view_update(BtcNetwork::Testnet4, card.id(), |view| {
            view.label = Some("메인 카드".to_owned());
            view.hidden = true;
        });
        assert!(meta.btc_hidden(BtcNetwork::Testnet4, card.id()));
        assert!(!meta.btc_hidden(BtcNetwork::Mainnet, card.id()));
        let text = String::from_utf8(meta.to_json()).unwrap();
        assert!(text.contains(
            r#"{"network":"testnet4","account":{"yubikey":{"script_type":"p2wpkh","kind":"btc","index":0}},"label":"메인 카드","hidden":true}"#
        ));
        assert!(text.contains(r#"{"network":"testnet4","account":{"hd":{"script_type":"p2wpkh","account":0}},"label":"Bitcoin 1"}"#));
        assert!(text.contains(r#""account":{"mnemonic":{"id":"04040404040404040404040404040404","script_type":"p2wpkh","account":0}}"#));
        assert!(text.contains(r#""account":{"evm":{"script_type":"p2wpkh","index":1}}"#));
        let parsed = parse(text.as_bytes()).unwrap();
        // Read back the accounts come in placement order (`btc_accounts`, `btc_accounts_mn`,
        // `btc_accounts_ext`, spec/08 §12.3b); the stored names do not move with them.
        assert_eq!(parsed.meta.btc_view, meta.btc_view);
        assert_eq!(
            parsed.meta.btc_labels(BtcNetwork::Testnet4, Lang::Ko).len(),
            names.len()
        );
        for (account, label) in parsed.meta.btc_labels(BtcNetwork::Testnet4, Lang::Ko) {
            assert_eq!(
                meta.btc_label(BtcNetwork::Testnet4, account, Lang::Ko),
                label
            );
        }
        assert!(parsed.meta.unknown.is_empty());
        // An earlier version keeps the key unread and writes it back.
        let mut older = parsed.meta.clone();
        older.unknown = vec![(
            BTC_ACCOUNT_VIEW_KEY.to_owned(),
            older.btc_view_json().unwrap(),
        )];
        older.btc_view.clear();
        assert_eq!(
            parse(&older.to_json()).unwrap().meta.btc_view,
            meta.btc_view
        );
        // A gone account's entry is dropped on read and not written.
        let mut gone = meta.clone();
        gone.btc_accounts
            .remove(BtcNetwork::Testnet4, evm.id(), true)
            .unwrap();
        assert!(gone.btc_view_of(BtcNetwork::Testnet4, evm.id()).is_some());
        let reread = parse(&gone.to_json()).unwrap().meta;
        assert!(reread.btc_view_of(BtcNetwork::Testnet4, evm.id()).is_none());
        assert_eq!(reread.btc_view.len(), meta.btc_view.len() - 1);
        assert!(gone.reconcile_btc_view(Lang::Ko));
        assert_eq!(gone.btc_view, reread.btc_view);
        // Numbers continue above the highest default (no repeat after a removal).
        gone.btc_accounts
            .upsert(BtcMeta::with_key(BtcNetwork::Testnet4, evm))
            .unwrap();
        assert_eq!(
            gone.btc_label(BtcNetwork::Testnet4, evm.id(), Lang::En),
            "Bitcoin 6"
        );
        // Invalid values: no names and nothing hidden, the rest of the document stays.
        let view = String::from_utf8(yw_json::to_vec(&meta.btc_view_json().unwrap())).unwrap();
        let primary = r#"{"network":"testnet4","account":{"hd":{"script_type":"p2wpkh","account":0}},"label":"Bitcoin 1"}"#;
        for bad in [
            r#"{"network":"testnet4","account":{"hd":{"script_type":"p2wpkh","account":0}},"label":"Bitcoin 1","x":1}"#,
            r#"{"network":"regtest","account":{"hd":{"script_type":"p2wpkh","account":0}},"label":"Bitcoin 1"}"#,
            r#"{"network":"testnet4","account":{"hd":{"script_type":"p2wsh","account":0}},"label":"Bitcoin 1"}"#,
            r#"{"network":"testnet4","account":{"hd":{"script_type":"p2wpkh","account":0}},"label":" 공백"}"#,
            r#"{"network":"testnet4","account":{"hd":{"script_type":"p2wpkh","account":0}},"hidden":1}"#,
            r#"{"network":"testnet4","label":"Bitcoin 1"}"#,
            r#"{"network":"testnet4","account":{"hd":{"script_type":"p2tr","account":0}},"label":"Bitcoin 1"}"#,
        ] {
            let invalid = text.replace(primary, bad);
            assert_ne!(invalid, text, "{bad}");
            let parsed = parse(invalid.as_bytes()).unwrap();
            assert!(parsed.meta.btc_view.is_empty(), "{bad}");
            assert_eq!(
                parsed.meta.btc_accounts,
                parse(text.as_bytes()).unwrap().meta.btc_accounts,
                "{bad}"
            );
        }
        let not_array = text.replace(&view, r#"{"network":"testnet4"}"#);
        assert_ne!(not_array, text);
        assert!(
            parse(not_array.as_bytes())
                .unwrap()
                .meta
                .btc_view
                .is_empty()
        );
    }

    /// `hw_card_names` (2026-11-15, spec/10 §8): written after the known keys only when there is
    /// a name, kept by an earlier version as an unknown key, and lenient — an invalid value
    /// reads as no names and never rejects the document.
    #[test]
    fn card_names_round_trip_and_an_invalid_value_reads_as_none() {
        let mut meta = Meta::default();
        assert!(
            !String::from_utf8(meta.to_json())
                .unwrap()
                .contains(HW_CARD_NAMES_KEY)
        );
        meta.set_card_name(22_222_222, Some("백업".to_owned()));
        meta.set_card_name(11_111_111, Some("메인".to_owned()));
        assert_eq!(meta.card_name(11_111_111), Some("메인"));
        assert_eq!(meta.card_name(33_333_333), None);
        let text = String::from_utf8(meta.to_json()).unwrap();
        assert!(text.ends_with(
            r#","hw_card_names":[{"serial":11111111,"name":"메인"},{"serial":22222222,"name":"백업"}]}"#
        ));
        let parsed = parse(text.as_bytes()).unwrap();
        assert_eq!(parsed.meta, meta);
        assert!(parsed.meta.unknown.is_empty());
        assert!(!parsed.prefs_reset);
        // An earlier version keeps the key unread and writes it back.
        let mut older = parsed.meta.clone();
        older.unknown = vec![(HW_CARD_NAMES_KEY.to_owned(), older.card_names_json())];
        older.hw_card_names.clear();
        assert_eq!(
            parse(&older.to_json()).unwrap().meta.hw_card_names,
            meta.hw_card_names
        );
        // Clearing a name; the last one gone, the key is not written.
        meta.set_card_name(22_222_222, None);
        assert_eq!(meta.hw_card_names, [(11_111_111, "메인".to_owned())]);
        meta.set_card_name(11_111_111, None);
        assert!(
            !String::from_utf8(meta.to_json())
                .unwrap()
                .contains(HW_CARD_NAMES_KEY)
        );
        // Invalid values: the names fall back to none, the rest of the document stays.
        let names = r#""hw_card_names":[{"serial":11111111,"name":"메인"},{"serial":22222222,"name":"백업"}]"#;
        for bad in [
            r#""hw_card_names":[{"serial":22222222,"name":"메인"},{"serial":11111111,"name":"백업"}]"#,
            r#""hw_card_names":[{"serial":11111111,"name":"메인"},{"serial":22222222,"name":"메인"}]"#,
            r##""hw_card_names":[{"serial":11111111,"name":"#22222222"}]"##,
            r#""hw_card_names":[{"serial":11111111,"name":" 메인"}]"#,
            r#""hw_card_names":[{"serial":11111111,"name":""}]"#,
            r#""hw_card_names":[{"serial":11111111,"name":"메인","x":1}]"#,
            r#""hw_card_names":[{"serial":4294967296,"name":"메인"}]"#,
            r#""hw_card_names":{"serial":11111111}"#,
            r#""hw_card_names":[1,2,3,4,5,6,7,8,9]"#,
        ] {
            let invalid = text.replace(names, bad);
            assert_ne!(invalid, text, "{bad}");
            let parsed = parse(invalid.as_bytes()).unwrap();
            assert!(parsed.meta.hw_card_names.is_empty(), "{bad}");
            assert_eq!(parsed.meta.evm_accounts, meta.evm_accounts);
            assert!(parsed.meta.unknown.is_empty());
        }
        // Nine valid-looking entries exceed the eight cards.
        let nine: Vec<String> = (1..=9)
            .map(|serial| format!(r#"{{"serial":{serial},"name":"카드 {serial}"}}"#))
            .collect();
        let too_many = text.replace(names, &format!(r#""hw_card_names":[{}]"#, nine.join(",")));
        assert!(
            parse(too_many.as_bytes())
                .unwrap()
                .meta
                .hw_card_names
                .is_empty()
        );
    }

    /// spec/14: default labels are written in the app language; both languages (and the legacy
    /// `니모닉 N`) count as default when numbering.
    #[test]
    fn default_labels_in_both_languages() {
        use super::{EVM_ACCOUNT_LABEL, default_mnemonic_number, label_number, next_label_number};
        use yw_core::lang::{Lang, has_hangul};
        assert_eq!(Meta::default().evm_accounts[0].label, "계정 1");
        assert_eq!(Meta::new_in(Lang::Ko), Meta::default());
        let english = Meta::new_in(Lang::En);
        assert_eq!(english.evm_accounts[0].label, "Account 1");
        assert!(!has_hangul(&english.evm_accounts[0].label));
        assert_eq!(label_number(EVM_ACCOUNT_LABEL, "계정 3"), Some(3));
        assert_eq!(label_number(EVM_ACCOUNT_LABEL, "Account 4"), Some(4));
        assert_eq!(label_number(EVM_ACCOUNT_LABEL, "My account 5"), None);
        assert_eq!(
            next_label_number(EVM_ACCOUNT_LABEL, ["계정 2", "Account 6"]),
            7
        );
        assert_eq!(default_mnemonic_number("복구 단어 2"), Some(2));
        assert_eq!(default_mnemonic_number("Recovery words 3"), Some(3));
        assert_eq!(default_mnemonic_number("니모닉 4"), Some(4));
        assert_eq!(default_mnemonic_number("여행용"), None);
    }
    use yw_core::btc::{BtcAccountKey, BtcMeta, BtcNetwork, BtcPubKey, ScriptType};

    /// The BIP84 test vector key (abandon `m/84'/0'/0'/0/0`) as an imported single-key account.
    fn imported_btc() -> BtcMeta {
        let pubkey = BtcPubKey::parse(
            &yw_core::hex::decode(
                "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c",
            )
            .unwrap(),
        )
        .unwrap();
        BtcMeta::with_key(
            BtcNetwork::Mainnet,
            BtcAccountKey::single([3; 16], ScriptType::P2wpkh, pubkey).unwrap(),
        )
    }

    fn imported_meta() -> Meta {
        let mut meta = Meta::key_only();
        meta.evm_raw_accounts.push(RawAccount {
            record_id: [1; 16],
            label: "가져온 계정 1".to_owned(),
            address: "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf".to_owned(),
        });
        meta.sol_raw_accounts.push(SolRawAccount {
            record_id: [2; 16],
            label: "가져온 Solana 1".to_owned(),
            address: "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk".to_owned(),
        });
        // An imported Bitcoin key is an account of `btc_accounts` (no list of its own).
        meta.btc_accounts.upsert(imported_btc()).unwrap();
        meta.sol_raw_selected = Some([2; 16]);
        meta.prefs.tab = Tab::Sol;
        meta
    }

    /// spec/02 §8.6: the Solana, Bitcoin and Zcash accounts of an added mnemonic live only in
    /// the new top-level keys `mnemonic_accounts` and `btc_accounts_mn` (earlier builds keep them
    /// unread): `sol_accounts`, `prefs`, `btc`, `btc_accounts`, `btc_accounts_ext` and `zcash`
    /// carry nothing new, and the document round-trips.
    #[test]
    fn added_mnemonic_accounts_stay_in_new_top_level_keys() {
        use yw_core::bip32::AccountXpub;
        use yw_core::vault::RecordId;
        use yw_core::zec::{ZecAccount, ZecKeySource, ZecNetwork};
        let id = [0x5c; 16];
        let xpub = AccountXpub {
            pubkey: yw_core::hex::decode_array::<33>(
                "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c",
            )
            .unwrap(),
            chain_code: [7; 32],
        };
        let mut meta = Meta::default();
        meta.sol_accounts.push(Account {
            index: 0,
            label: "Solana 1".to_owned(),
            address: "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk".to_owned(),
            hidden: false,
        });
        meta.mnemonic_accounts.upsert_sol(
            id,
            Account {
                index: 0,
                label: "Solana 1".to_owned(),
                address: "oeYf6KAJkLYhBuR8CiGc6L4D4Xtfepr85fuDgA9kq96".to_owned(),
                hidden: false,
            },
        );
        meta.mnemonic_accounts.sol_selected = Some((id, 0));
        meta.btc = Some(Box::new(BtcMeta::new(BtcNetwork::Mainnet, xpub)));
        let added = BtcAccountKey::hd(ScriptType::P2wpkh, 0, xpub)
            .unwrap()
            .with_mnemonic(Some(RecordId::from_bytes(id)));
        meta.btc_accounts
            .upsert(BtcMeta::with_key(BtcNetwork::Mainnet, added))
            .unwrap();
        meta.btc_accounts
            .upsert(BtcMeta::with_key(
                BtcNetwork::Mainnet,
                added.with_single_address(false).with_mnemonic(None),
            ))
            .unwrap_err();
        meta.btc_accounts.selected = Some(added.id());
        meta.zcash.set(ZecAccount {
            network: ZecNetwork::Mainnet,
            source: ZecKeySource::Mnemonic {
                mnemonic: RecordId::from_bytes(id),
                account: 0,
                index: 0,
            },
            pubkey: xpub.pubkey,
        });
        let bytes = meta.to_json();
        let root = yw_json::parse(&bytes, &LIMITS).unwrap();
        let object = root.as_object().unwrap();
        let hex = yw_core::hex::encode(&id);
        for key in [
            "sol_accounts",
            "prefs",
            "btc",
            "btc_accounts",
            "btc_accounts_ext",
        ] {
            let text = object
                .get(key)
                .map(|value| String::from_utf8(yw_json::to_vec(value)).unwrap())
                .unwrap_or_default();
            assert!(!text.contains(&hex), "{key}");
        }
        assert!(object.get("zcash").is_none());
        assert!(object.get("btc_accounts").is_none());
        for key in ["mnemonic_accounts", "btc_accounts_mn"] {
            let text = String::from_utf8(yw_json::to_vec(object.get(key).unwrap())).unwrap();
            assert!(text.contains(&hex), "{key}");
        }
        assert_eq!(parse(&bytes).unwrap().meta, meta);
    }

    #[test]
    fn imported_lists_and_key_only_meta_round_trip() {
        let meta = imported_meta();
        let bytes = meta.to_json();
        let text = String::from_utf8(bytes.clone()).unwrap();
        // Written after `prefs`, never as unknown keys.
        assert!(text.contains("\"evm_accounts\":[]"));
        assert!(text.contains("\"network\":\"mainnet\",\"script_type\":\"p2wpkh\""));
        assert!(text.contains("\"imported\":{\"id\":\"03030303030303030303030303030303\""));
        assert!(!text.contains("btc_raw_accounts"));
        let prefs_at = text.find("\"prefs\"").unwrap();
        assert!(text.find("\"sol_raw_accounts\"").unwrap() > prefs_at);
        assert!(text.find("\"btc_accounts\"").unwrap() > prefs_at);
        let parsed = parse(&bytes).unwrap();
        // `{"index": 0}` without derived accounts is not a reset (key-only wallet).
        assert!(!parsed.prefs_reset);
        assert_eq!(parsed.meta, meta);
        assert!(parsed.meta.unknown.is_empty());
        assert_eq!(parsed.meta.to_json(), bytes);
        assert_eq!(
            parsed.meta.next_index(),
            None,
            "no 계정 추가 without derived accounts"
        );
        // A file written before key import (no imported keys) still parses, with empty lists.
        let old = String::from_utf8(Meta::default().to_json()).unwrap();
        let old = old
            .split(",\"sol_raw_accounts\"")
            .next()
            .unwrap()
            .to_owned()
            + "}";
        let parsed = parse(old.as_bytes()).unwrap();
        assert!(
            parsed.meta.sol_raw_accounts.is_empty() && parsed.meta.btc_accounts.accounts.is_empty()
        );
        assert_eq!(parsed.meta.sol_raw_selected, None);
        assert_eq!(parsed.meta.evm_accounts.len(), 1);
    }

    #[test]
    fn imported_lists_are_validated() {
        let text = String::from_utf8(imported_meta().to_json()).unwrap();
        for bad in [
            text.replacen("\"network\":\"mainnet\"", "\"network\":\"signet\"", 1),
            text.replacen("\"script_type\":\"p2wpkh\"", "\"script_type\":\"p2wsh\"", 1),
            text.replacen("0330d54fd0dd", "0430d54fd0dd", 1),
            text.replacen("HAgk14", "0xHAgk", 1),
            text.replacen(
                "\"sol_raw_selected\":\"02020202020202020202020202020202\"",
                "\"sol_raw_selected\":\"09090909090909090909090909090909\"",
                1,
            ),
            text.replacen(
                "\"label\":\"가져온 Solana 1\"",
                "\"label\":\"가져온 Solana 1\",\"x\":1",
                1,
            ),
        ] {
            assert!(parse(bad.as_bytes()).is_err(), "{bad}");
        }
        // A derived list that does not start at index 0 is still refused.
        let mut meta = Meta::key_only();
        meta.evm_accounts.push(Account {
            index: 1,
            label: "계정 2".to_owned(),
            address: String::new(),
            hidden: false,
        });
        assert!(parse(&meta.to_json()).is_err());
    }

    #[test]
    fn solana_accounts_tab_and_book_round_trip() {
        let mut meta = Meta::default();
        assert_eq!(meta.next_sol_index(), Some(0));
        meta.sol_accounts.push(Account {
            index: 0,
            label: "Solana 1".to_owned(),
            address: "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk".to_owned(),
            hidden: false,
        });
        meta.prefs.tab = Tab::Sol;
        meta.add_sol_book(&SolBookEntry {
            address: "Hh8QwFUA6MtVu1qAoq12ucvFHNwCcVTV7hpWjeY1Hztb".to_owned(),
            label: "친구".to_owned(),
            verified: true,
            added_at_unix_ms: 1,
        })
        .unwrap();
        assert!(
            meta.add_sol_book(&SolBookEntry {
                address: "Hh8QwFUA6MtVu1qAoq12ucvFHNwCcVTV7hpWjeY1Hztb".to_owned(),
                label: "중복".to_owned(),
                verified: false,
                added_at_unix_ms: 2,
            })
            .is_err()
        );
        let parsed = parse(&meta.to_json()).unwrap();
        assert!(!parsed.prefs_reset);
        assert_eq!(parsed.meta, meta);
        assert_eq!(parsed.meta.next_sol_index(), Some(1));
        assert_eq!(parsed.meta.sol_book().len(), 1);
        assert!(parsed.meta.book().is_empty());
        // A non-canonical or EVM-style address in sol_accounts rejects the document.
        let bad = String::from_utf8(meta.to_json())
            .unwrap()
            .replacen("HAgk14", "0xHAgk", 1);
        assert!(parse(bad.as_bytes()).is_err());
    }

    #[test]
    fn book_favorites_round_trip_and_stay_out_of_the_entries() {
        let a = "0x52908400098527886e0f7030069857d2e4169ee7";
        let b = "0x8617e340b3d01fa5f11f306f4090fd50e238070d";
        let contact = |chain, address: &str, label: &str| Contact {
            chain,
            address: address.to_owned(),
            label: label.to_owned(),
            verified: false,
            added_at_unix_ms: 7,
        };
        let mut meta = Meta::default();
        meta.add_contact(&contact(BookChain::Evm, a, "가")).unwrap();
        meta.add_contact(&contact(BookChain::Evm, b, "나")).unwrap();
        let sol = "Hh8QwFUA6MtVu1qAoq12ucvFHNwCcVTV7hpWjeY1Hztb";
        meta.add_contact(&contact(BookChain::Sol, sol, "다"))
            .unwrap();
        let btc = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        meta.add_contact(&contact(BookChain::Btc, btc, "라"))
            .unwrap();
        assert!(
            meta.add_contact(&contact(BookChain::Evm, a, "중복"))
                .is_err()
        );
        // Unknown entries cannot be starred; starring is idempotent.
        meta.set_favorite(BookChain::Sol, a, true);
        meta.set_favorite(BookChain::Evm, b, true);
        meta.set_favorite(BookChain::Evm, b, true);
        assert_eq!(meta.book_favorites, vec![(BookChain::Evm, b.to_owned())]);
        let labels: Vec<String> = meta
            .contacts_favorites_first(BookChain::Evm)
            .into_iter()
            .map(|entry| entry.label)
            .collect();
        assert_eq!(labels, ["나", "가"]);
        let text = String::from_utf8(meta.to_json()).unwrap();
        assert!(text.ends_with(
            r#","address_book_favorites":[{"chain":"evm","address":"0x8617e340b3d01fa5f11f306f4090fd50e238070d"}]}"#
        ));
        // The entries keep exactly the five members an earlier version accepts.
        let root = yw_json::parse(text.as_bytes(), &LIMITS).unwrap();
        let entries = root.as_object().unwrap().get("address_book").unwrap();
        for entry in entries.as_array().unwrap() {
            assert_eq!(entry.as_object().unwrap().len(), 5);
        }
        let parsed = parse(text.as_bytes()).unwrap();
        assert_eq!(parsed.meta, meta);
        assert!(parsed.meta.unknown.is_empty());
        // An earlier version keeps the key unread (an unknown key) and writes it back.
        let mut older = parsed.meta.clone();
        older.unknown = vec![(BOOK_FAVORITES_KEY.to_owned(), older.favorites_json())];
        older.book_favorites.clear();
        assert_eq!(
            parse(&older.to_json()).unwrap().meta.book_favorites,
            meta.book_favorites
        );
        // Deleting an entry drops its star; a stale or invalid favorites value is ignored.
        meta.remove_contact(BookChain::Evm, b);
        assert!(meta.book_favorites.is_empty());
        let stale = text.replace(
            r#""address":"0x8617e340b3d01fa5f11f306f4090fd50e238070d"}]}"#,
            r#""address":"0x1111111111111111111111111111111111111111"}]}"#,
        );
        assert!(
            parse(stale.as_bytes())
                .unwrap()
                .meta
                .book_favorites
                .is_empty()
        );
        let invalid = text.replace(
            r#""address_book_favorites":[{"chain":"evm","address""#,
            r#""address_book_favorites":[{"chain":"evm","x":1,"address""#,
        );
        let invalid = parse(invalid.as_bytes()).unwrap();
        assert!(invalid.meta.book_favorites.is_empty());
        assert_eq!(invalid.meta.contacts(BookChain::Evm).len(), 2);
    }

    #[test]
    fn per_chain_and_duplicate_entries_fold_into_one_evm_entry() {
        let a = "0x52908400098527886e0f7030069857d2e4169ee7";
        let b = "0x8617e340b3d01fa5f11f306f4090fd50e238070d";
        let entry = |chain: &str, address: &str, label: &str, verified: bool, added: u64| {
            format!(
                r#"{{"chain":"{chain}","address":"{address}","label":"{label}","verified":{verified},"added_at_unix_ms":{added}}}"#
            )
        };
        let book = [
            entry("eip155:1", a, "첫 이름", false, 50),
            entry("evm", b, "다른", false, 10),
            entry("eip155:8453", a, "둘째 이름", true, 20),
            entry("evm", a, "셋째", false, 90),
        ]
        .join(",");
        let good = String::from_utf8(Meta::default().to_json()).unwrap();
        let text = good.replacen(
            "\"address_book\":[]",
            &format!("\"address_book\":[{book}]"),
            1,
        );
        let meta = parse(text.as_bytes()).unwrap().meta;
        assert_eq!(
            meta.contacts(BookChain::Evm),
            vec![
                Contact {
                    chain: BookChain::Evm,
                    address: a.to_owned(),
                    label: "첫 이름".to_owned(),
                    verified: true,
                    added_at_unix_ms: 20,
                },
                Contact {
                    chain: BookChain::Evm,
                    address: b.to_owned(),
                    label: "다른".to_owned(),
                    verified: false,
                    added_at_unix_ms: 10,
                },
            ]
        );
        let written = String::from_utf8(meta.to_json()).unwrap();
        assert!(!written.contains("eip155:1\""));
        assert!(!written.contains("eip155:8453"));
        // A per-chain value with a non-EVM address, or an unknown family, still rejects the file.
        let bad = good.replacen(
            "\"address_book\":[]",
            &format!(
                "\"address_book\":[{}]",
                entry(
                    "eip155:1",
                    "Hh8QwFUA6MtVu1qAoq12ucvFHNwCcVTV7hpWjeY1Hztb",
                    "x",
                    false,
                    1
                )
            ),
            1,
        );
        assert!(parse(bad.as_bytes()).is_err());
        let unknown = good.replacen(
            "\"address_book\":[]",
            &format!(
                "\"address_book\":[{}]",
                entry("hypercore", a, "x", false, 1)
            ),
            1,
        );
        assert!(parse(unknown.as_bytes()).is_err());
    }

    #[test]
    fn bitcoin_meta_and_tab_round_trip_strictly() {
        let account = yw_core::bip32::AccountXpub {
            pubkey: yw_core::hex::decode_array::<33>(
                "03b88e0fbe3f646337ed93bc0c0f3b843fcf7d2589e5ec884754e6402027a890b4",
            )
            .unwrap(),
            chain_code: [7; 32],
        };
        let mut meta = Meta {
            btc: Some(Box::new(yw_core::btc::BtcMeta::new(
                yw_core::btc::BtcNetwork::Testnet4,
                account,
            ))),
            ..Meta::default()
        };
        meta.prefs.tab = Tab::Btc;
        let bytes = meta.to_json();
        let parsed = parse(&bytes).unwrap();
        assert!(!parsed.prefs_reset);
        assert_eq!(parsed.meta, meta);
        assert_eq!(parsed.meta.to_json(), bytes);
        // A strict BtcMeta violation rejects the whole document (spec/02 §5.3).
        let text = String::from_utf8(bytes).unwrap();
        for bad in [
            text.replacen("\"version\":1", "\"version\":2", 1),
            text.replacen("\"network\":\"testnet4\"", "\"network\":\"signet\"", 1),
            text.replacen("\"receive_next\":0", "\"receive_next\":0,\"extra\":1", 1),
            text.replacen("\"btc\":{", "\"btc\":[{", 1),
        ] {
            assert!(parse(bad.as_bytes()).is_err(), "{bad}");
        }
        // `null` stays `null`.
        let null = String::from_utf8(Meta::default().to_json()).unwrap();
        assert!(null.contains("\"btc\":null"));
        assert_eq!(parse(null.as_bytes()).unwrap().meta.btc, None);
    }

    /// spec/08 §12.3a: `btc_accounts` is an optional top-level key. A file without it (every
    /// earlier version) has no other accounts and is written back without it; with accounts it
    /// round-trips after the required keys, and meta `btc` keeps its version 1 bytes. An invalid
    /// `btc_accounts` rejects the document like any known key.
    #[test]
    fn btc_accounts_is_an_optional_known_key() {
        use yw_core::btc::{BtcAccountId, BtcAccountKey, BtcAccounts, BtcMeta, BtcNetwork};
        let node = yw_core::bip32::AccountXpub {
            pubkey: yw_core::hex::decode_array::<33>(
                "03b88e0fbe3f646337ed93bc0c0f3b843fcf7d2589e5ec884754e6402027a890b4",
            )
            .unwrap(),
            chain_code: [7; 32],
        };
        let primary = BtcMeta::new(BtcNetwork::Testnet4, node);
        let without = Meta {
            btc: Some(Box::new(primary.clone())),
            ..Meta::default()
        };
        let old_bytes = without.to_json();
        let old_text = String::from_utf8(old_bytes.clone()).unwrap();
        assert!(!old_text.contains(super::BTC_ACCOUNTS_KEY));
        let parsed = parse(&old_bytes).unwrap().meta;
        assert_eq!(parsed.btc_accounts, BtcAccounts::default());
        assert_eq!(parsed.to_json(), old_bytes);
        let taproot = BtcAccountKey::hd(yw_core::btc::ScriptType::P2tr, 0, node).unwrap();
        let mut with = without.clone();
        with.btc_accounts
            .upsert(BtcMeta::with_key(BtcNetwork::Testnet4, taproot))
            .unwrap();
        with.btc_accounts.selected = Some(taproot.id());
        let bytes = with.to_json();
        let text = String::from_utf8(bytes.clone()).unwrap();
        // Meta `btc` is byte-identical; `btc_accounts` follows the required keys.
        assert!(text.contains(
            &old_text
                [old_text.find("\"btc\":").unwrap()..old_text.find(",\"address_book\"").unwrap()]
        ));
        assert!(text.find("\"prefs\"").unwrap() < text.find("\"btc_accounts\"").unwrap());
        let parsed = parse(&bytes).unwrap().meta;
        assert_eq!(parsed, with);
        assert_eq!(parsed.to_json(), bytes);
        assert!(parsed.unknown.is_empty());
        assert_eq!(
            parsed.btc_accounts.selected_on(BtcNetwork::Testnet4),
            BtcAccountId::Hd {
                mnemonic: None,
                script_type: yw_core::btc::ScriptType::P2tr,
                account: 0
            }
        );
        assert!(
            parse(
                text.replacen(
                    "\"btc_accounts\":{\"version\":1",
                    "\"btc_accounts\":{\"version\":2",
                    1
                )
                .as_bytes()
            )
            .is_err()
        );
        assert!(
            parse(
                text.replacen("\"selected\":{", "\"selected\":7,\"x\":{", 1)
                    .as_bytes()
            )
            .is_err()
        );
    }

    /// spec/08 §3.5/§12.3: the address mode of an HD account. A meta written before the mode
    /// existed (no `single_address`) loads every HD account in fixed-address mode and is written
    /// back byte-identical; HD mode adds `"single_address":false` to that account only; an
    /// account on an EVM account's key round-trips in `btc_accounts`.
    #[test]
    fn btc_address_mode_and_evm_shared_accounts() {
        use yw_core::btc::{BtcAccountKey, BtcMeta, BtcNetwork, ScriptType};
        let node = yw_core::bip32::AccountXpub {
            pubkey: yw_core::hex::decode_array::<33>(
                "03b88e0fbe3f646337ed93bc0c0f3b843fcf7d2589e5ec884754e6402027a890b4",
            )
            .unwrap(),
            chain_code: [7; 32],
        };
        let taproot = BtcAccountKey::hd(ScriptType::P2tr, 0, node).unwrap();
        let mut old = Meta {
            btc: Some(Box::new(BtcMeta::new(BtcNetwork::Testnet4, node))),
            ..Meta::default()
        };
        old.btc_accounts
            .upsert(BtcMeta::with_key(BtcNetwork::Testnet4, taproot))
            .unwrap();
        let old_bytes = old.to_json();
        assert!(
            !String::from_utf8(old_bytes.clone())
                .unwrap()
                .contains("single_address")
        );
        let parsed = parse(&old_bytes).unwrap().meta;
        assert!(parsed.btc.as_deref().unwrap().fixed_address());
        assert!(
            parsed
                .btc_accounts
                .accounts
                .iter()
                .all(BtcMeta::fixed_address)
        );
        assert_eq!(parsed.to_json(), old_bytes);
        // HD mode on the taproot account only.
        let mut hd = parsed;
        assert_eq!(
            hd.btc_accounts.accounts[0].set_single_address(false),
            Ok(true)
        );
        let key = BtcAccountKey::evm_shared(2, ScriptType::P2wpkh, node.pubkey).unwrap();
        hd.btc_accounts
            .upsert(BtcMeta::with_key(BtcNetwork::Testnet4, key))
            .unwrap();
        let bytes = hd.to_json();
        let text = String::from_utf8(bytes.clone()).unwrap();
        // spec/08 §12.3b: nothing new inside `btc`/`btc_accounts` (earlier builds decode those
        // strictly); the HD-mode flag and the EVM-key account are in `btc_accounts_ext`.
        assert!(!text.contains("single_address"));
        let ext_at = text.find("\"btc_accounts_ext\":").unwrap();
        assert!(text.find("\"btc_accounts\":").unwrap() < ext_at);
        assert!(!text[..ext_at].contains("\"evm\":{\"index\""));
        assert!(text[ext_at..].contains("\"key\":{\"evm\":{\"index\":2,"));
        assert!(text[ext_at..].contains(
            "\"hd_mode\":[{\"network\":\"testnet4\",\"account\":{\"hd\":{\"script_type\":\"p2tr\""
        ));
        let back = parse(&bytes).unwrap().meta;
        assert_eq!(back, hd);
        assert!(back.unknown.is_empty());
        assert!(back.btc.as_deref().unwrap().fixed_address());
        assert!(!back.btc_accounts.accounts[0].fixed_address());
        assert!(back.btc_accounts.accounts[1].is_single());
        // The placement of the 2026-11-05/06 builds (flag and EVM key inside `btc_accounts`) is
        // read too and moved by the next write.
        let values = super::btc_meta_values(hd.btc.as_deref(), &hd.btc_accounts);
        let legacy = String::from_utf8(yw_json::to_vec(&values.accounts.unwrap())).unwrap();
        let ext = String::from_utf8(yw_json::to_vec(&values.ext.unwrap())).unwrap();
        let full = String::from_utf8(yw_json::to_vec(&hd.btc_accounts.to_json())).unwrap();
        assert!(full.contains("\"single_address\":false"));
        let old_placement = text
            .replacen(&format!(",\"btc_accounts_ext\":{ext}"), "", 1)
            .replacen(&legacy, &full, 1);
        assert!(!old_placement.contains("btc_accounts_ext"));
        let migrated = parse(old_placement.as_bytes()).unwrap().meta;
        assert_eq!(migrated, hd);
        assert_eq!(migrated.to_json(), bytes);
    }

    #[test]
    fn default_round_trips_and_has_account_zero() {
        let mut meta = Meta::default();
        meta.evm_accounts[0].address = format!("0x{}", "ab".repeat(20));
        let bytes = meta.to_json();
        let parsed = parse(&bytes).unwrap();
        assert_eq!(parsed.meta, meta);
        assert!(!parsed.prefs_reset);
        assert_eq!(parsed.meta.to_json(), bytes);
        assert_eq!(meta.next_index(), Some(1));
    }

    #[test]
    fn unknown_top_level_keys_are_kept_and_written_back() {
        // A newer minor version added two top-level keys (spec/04 §6.6 fixture).
        let good = String::from_utf8(Meta::default().to_json()).unwrap();
        let newer = good.replacen(
            "\"btc\":null",
            "\"future_notes\":{\"a\":[1,\"x\"]},\"btc\":null,\"future_flag\":true",
            1,
        );
        let parsed = parse(newer.as_bytes()).unwrap();
        assert!(!parsed.prefs_reset);
        let names: Vec<&str> = parsed
            .meta
            .unknown
            .iter()
            .map(|(k, _)| k.as_str())
            .collect();
        assert_eq!(names, ["future_notes", "future_flag"]);
        let mut meta = parsed.meta;
        meta.evm_accounts[0].label = "주 계정".to_owned();
        let written = String::from_utf8(meta.to_json()).unwrap();
        assert!(written.ends_with(",\"future_notes\":{\"a\":[1,\"x\"]},\"future_flag\":true}"));
        let again = parse(written.as_bytes()).unwrap();
        assert_eq!(again.meta, meta);
        assert_eq!(again.meta.to_json(), written.as_bytes());
        // Unknown keys never push the plaintext over 8 MiB: they are dropped instead.
        let big = Meta {
            unknown: vec![
                ("small".to_owned(), super::Value::Bool(true)),
                (
                    "huge".to_owned(),
                    super::Value::String("x".repeat(super::META_MAX_BYTES)),
                ),
                ("after".to_owned(), super::Value::Null),
            ],
            ..Meta::default()
        };
        let bytes = big.to_json();
        assert!(bytes.len() <= super::META_MAX_BYTES);
        let kept = parse(&bytes).unwrap().meta.unknown;
        assert_eq!(kept, vec![("small".to_owned(), super::Value::Bool(true))]);
    }

    #[test]
    fn missing_keys_other_schemas_and_bad_accounts_are_rejected() {
        let good = String::from_utf8(Meta::default().to_json()).unwrap();
        let missing = good.replacen("\"btc\":null,", "", 1);
        assert!(parse(missing.as_bytes()).is_err());
        let other_schema = good.replacen("yw-meta/3", "yw-meta/4", 1);
        assert!(parse(other_schema.as_bytes()).is_err());
        // Unknown keys inside typed records are still a violation (only top-level keys may grow).
        let nested = good.replacen("\"hidden\":false", "\"hidden\":false,\"extra\":1", 1);
        assert!(parse(nested.as_bytes()).is_err());
        let no_zero = good.replacen("\"index\":0", "\"index\":1", 1);
        assert!(parse(no_zero.as_bytes()).is_err());
        let bad_label = good.replacen("계정 1", " padded", 1);
        assert!(parse(bad_label.as_bytes()).is_err());
        let duplicate = good.replacen("{\"schema\"", "{\"schema\":\"x\",\"schema\"", 1);
        assert!(parse(duplicate.as_bytes()).is_err());
    }

    #[test]
    fn invalid_prefs_fall_back_without_rejecting_meta() {
        let good = String::from_utf8(Meta::default().to_json()).unwrap();
        let bad = good.replacen("\"index\":0}", "\"index\":7}", 1);
        let parsed = parse(bad.as_bytes()).unwrap();
        assert!(parsed.prefs_reset);
        assert_eq!(parsed.meta.prefs.evm_account, EvmAccountPref::Index(0));
    }

    /// `token_view` (2026-11-03): an optional key written only when not the default, after the
    /// required keys; a file without it (every earlier version) reads as "nothing hidden" and is
    /// written back byte-identical; an older app keeps it as an unknown key; an invalid value
    /// resets only the view (`prefs_reset`), never the document.
    #[test]
    fn token_view_is_an_optional_key_with_fallback() {
        const USDC: &str = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
        const MINT: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
        let old = Meta::default().to_json();
        assert!(
            !String::from_utf8(old.clone())
                .unwrap()
                .contains("token_view")
        );
        let parsed = parse(&old).unwrap();
        assert!(!parsed.prefs_reset);
        assert!(parsed.meta.token_view.is_default());
        assert_eq!(parsed.meta.to_json(), old);

        let mut meta = Meta::default();
        meta.add_token(
            "eip155:1",
            &super::TokenEntry {
                address: "0x1111111111111111111111111111111111111111".to_owned(),
                label: "SCAM".to_owned(),
                decimals: 18,
            },
        )
        .unwrap();
        assert!(meta.token_view.set_hidden("eip155:1", USDC, true));
        assert!(meta.token_view.set_hidden(
            "eip155:1",
            "0x1111111111111111111111111111111111111111",
            true
        ));
        assert!(meta.token_view.set_hidden("solana:mainnet", MINT, true));
        meta.token_view.hide_zero = true;
        let bytes = meta.to_json();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.find("\"prefs\"").unwrap() < text.find("\"token_view\"").unwrap());
        let parsed = parse(&bytes).unwrap();
        assert!(!parsed.prefs_reset);
        assert_eq!(parsed.meta, meta);
        assert!(parsed.meta.unknown.is_empty());
        assert_eq!(parsed.meta.to_json(), bytes);

        // Deleting a user token also forgets its hidden mark; registry marks stay.
        let mut removed = parsed.meta;
        removed.remove_token("eip155:1", "0x1111111111111111111111111111111111111111");
        assert!(removed.tokens_of("eip155:1").is_empty());
        assert_eq!(removed.token_view.hidden_of("eip155:1"), [USDC.to_owned()]);

        // An app that predates the key keeps it unread (as an unknown key) and writes it back.
        let older = text.replacen("\"token_view\"", "\"token_view_next\"", 1);
        let kept = parse(older.as_bytes()).unwrap().meta;
        assert!(kept.token_view.is_default());
        assert_eq!(kept.unknown.len(), 1);
        assert_eq!(kept.to_json(), older.as_bytes());

        // Invalid values reset the view only.
        for bad in [
            text.replacen("\"hide_zero\":true", "\"hide_zero\":1", 1),
            text.replacen("\"hide_zero\":true", "\"hide_zero\":true,\"x\":1", 1),
            text.replacen(USDC, &USDC.to_uppercase().replacen("0X", "0x", 1), 1),
            text.replacen("\"solana:mainnet\"", "\"bitcoin:mainnet\"", 1),
        ] {
            let parsed = parse(bad.as_bytes()).unwrap();
            assert!(parsed.prefs_reset, "{bad}");
            assert!(parsed.meta.token_view.is_default());
            assert_eq!(parsed.meta.tokens_of("eip155:1").len(), 1);
            assert!(
                !parsed
                    .meta
                    .to_json()
                    .windows(10)
                    .any(|w| w == b"token_view")
            );
        }
    }

    #[test]
    fn accounts_must_be_ascending() {
        let mut meta = Meta::default();
        meta.evm_accounts.push(Account {
            index: 0,
            label: "중복".to_owned(),
            address: String::new(),
            hidden: false,
        });
        assert!(parse(&meta.to_json()).is_err());
    }

    /// spec/10 §13: `hw_accounts` is an optional key (spec/02 §5.3 "새 최상위 키"): absent in
    /// older files (= no `YubiKey` accounts, written back byte-identical), written after the
    /// required keys only when not the default, decoded strictly (a violation rejects the
    /// document like other keys), kept unread by an app that predates it; `prefs` may select a
    /// `YubiKey` EVM account (`{"hardware": i}`), which falls back when no such account exists.
    #[test]
    fn hw_accounts_is_an_optional_strict_key() {
        use super::HwAccounts;
        let old = Meta::default().to_json();
        assert!(
            !String::from_utf8(old.clone())
                .unwrap()
                .contains("hw_accounts")
        );
        let parsed = parse(&old).unwrap();
        assert!(parsed.meta.hw_accounts.is_default());
        assert_eq!(parsed.meta.to_json(), old);

        let mut meta = Meta {
            hw_accounts: HwAccounts {
                evm: vec![
                    Account {
                        index: 0,
                        label: "YubiKey 계정 1".to_owned(),
                        address: "0x9858effd232b4033e47d90003d41ec34ecaeda94".to_owned(),
                        hidden: false,
                    },
                    Account {
                        index: 1,
                        label: "카드 2".to_owned(),
                        address: "0x6fac4d18c912343bf86fa7049364dd4e424ab9c0".to_owned(),
                        hidden: true,
                    },
                ],
                sol: vec![Account {
                    index: 0,
                    label: "YubiKey Solana 1".to_owned(),
                    address: "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk".to_owned(),
                    hidden: false,
                }],
                sol_selected: Some(0),
                defaults: vec![7_700_011, 7_700_012],
            },
            ..Meta::default()
        };
        meta.prefs.evm_account = EvmAccountPref::Hardware(1);
        let bytes = meta.to_json();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.find("\"prefs\"").unwrap() < text.find("\"hw_accounts\"").unwrap());
        assert!(text.contains("\"evm_account\":{\"hardware\":1}"));
        let parsed = parse(&bytes).unwrap();
        assert!(!parsed.prefs_reset);
        assert_eq!(parsed.meta, meta);
        assert!(parsed.meta.unknown.is_empty());
        assert_eq!(parsed.meta.to_json(), bytes);

        // An app that predates the key keeps it unread and writes it back (its `prefs` naming a
        // YubiKey account resets there — accepted, spec/10 §13).
        let older = text.replacen("\"hw_accounts\"", "\"hw_accounts_next\"", 1);
        let kept = parse(older.as_bytes()).unwrap();
        assert!(kept.meta.hw_accounts.is_default());
        assert_eq!(kept.meta.unknown.len(), 1);
        assert!(kept.prefs_reset);

        // Strict inside: each violation rejects the document.
        for bad in [
            text.replacen("\"sol_selected\":0", "\"sol_selected\":5", 1),
            text.replacen("\"sol_selected\":0", "\"sol_selected\":\"0\"", 1),
            text.replacen(
                "\"defaults\":[7700011,7700012]",
                "\"defaults\":[7700012,7700011]",
                1,
            ),
            text.replacen("\"defaults\":[7700011,7700012]", "\"defaults\":[-1]", 1),
            text.replacen(",\"defaults\":[7700011,7700012]", "", 1),
            text.replacen("\"defaults\":", "\"extra\":1,\"defaults\":", 1),
            text.replacen(
                "\"index\":1,\"label\":\"카드 2\"",
                "\"index\":0,\"label\":\"카드 2\"",
                1,
            ),
            text.replacen(
                "\"address\":\"0x6fac4d18c912343bf86fa7049364dd4e424ab9c0\"",
                "\"address\":\"\"",
                1,
            ),
            text.replacen(
                "\"address\":\"HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk\"",
                "\"address\":\"0x9858effd232b4033e47d90003d41ec34ecaeda94\"",
                1,
            ),
            text.replacen(
                "\"index\":1,\"label\":\"카드 2\"",
                "\"index\":1000,\"label\":\"카드 2\"",
                1,
            ),
        ] {
            assert!(parse(bad.as_bytes()).is_err(), "{bad}");
        }
        // `prefs` naming a YubiKey account that is not listed: only `prefs` resets.
        let unlisted = text.replacen(
            "\"evm_account\":{\"hardware\":1}",
            "\"evm_account\":{\"hardware\":4}",
            1,
        );
        let parsed = parse(unlisted.as_bytes()).unwrap();
        assert!(parsed.prefs_reset);
        assert_eq!(parsed.meta.prefs.evm_account, EvmAccountPref::Index(0));
        assert_eq!(parsed.meta.hw_accounts, meta.hw_accounts);
    }

    /// 2026-12-04 A5-4 (spec/02 §5.3, spec/15 §6.2): `android_bio_unlock` is written only when on,
    /// read back as on, and any value but `true` rejects the document (a meta that says off is
    /// never read as on); without the key it is off.
    #[test]
    fn bio_unlock_key_is_true_or_absent() {
        let off = Meta::default();
        let text = String::from_utf8(off.to_json()).unwrap();
        assert!(!text.contains(super::BIO_UNLOCK_KEY));
        assert!(!parse(text.as_bytes()).unwrap().meta.bio_unlock);
        let on = Meta {
            bio_unlock: true,
            ..Meta::default()
        };
        let text = String::from_utf8(on.to_json()).unwrap();
        assert!(text.contains("\"android_bio_unlock\":true"));
        let parsed = parse(text.as_bytes()).unwrap();
        assert!(parsed.meta.bio_unlock);
        assert!(parsed.meta.unknown.is_empty());
        for bad in ["false", "1", "\"true\"", "null", "{}"] {
            let bad = text.replacen(
                "\"android_bio_unlock\":true",
                &format!("\"android_bio_unlock\":{bad}"),
                1,
            );
            assert!(parse(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    /// 2026-12-12 A7-7 (spec/02 §5.3, spec/15 §1.2, §18 127): `android_other_device` is written
    /// only when an account is marked (a meta that never had it, Windows' always, is byte for
    /// byte as before), round-trips in order, and a value this build cannot read keeps the
    /// document, shows the band for every account and is written back unchanged, and the switch
    /// changes nothing then (A7-7 review; before, a switch replaced it); a full list and an
    /// invalid identity change nothing.
    #[test]
    fn other_device_key_is_written_only_when_marked() {
        use super::{MAX_OTHER_DEVICE, OTHER_DEVICE_KEY, OtherDevice, OtherDeviceRefusal};
        let plain = Meta::default();
        let text = String::from_utf8(plain.to_json()).unwrap();
        assert!(!text.contains(OTHER_DEVICE_KEY));
        let parsed = parse(text.as_bytes()).unwrap().meta;
        assert!(parsed.other_device.is_empty() && !parsed.other_device.unread());
        assert_eq!(parsed.to_json(), plain.to_json());
        let mut marked = Meta::default();
        assert_eq!(
            marked
                .other_device
                .set("evm:0x9858effd232b4033e47d90003d41ec34ecaeda94", true),
            Ok(())
        );
        assert_eq!(
            marked
                .other_device
                .set("sol:11111111111111111111111111111111", true),
            Ok(())
        );
        let text = String::from_utf8(marked.to_json()).unwrap();
        assert!(
            text.contains(r#""android_other_device":["evm:0x9858effd232b4033e47d90003d41ec34ecaeda94","sol:11111111111111111111111111111111"]"#),
            "{text}"
        );
        let parsed = parse(text.as_bytes()).unwrap().meta;
        assert_eq!(parsed.other_device, marked.other_device);
        assert!(parsed.unknown.is_empty());
        assert!(
            parsed
                .other_device
                .shows_band("sol:11111111111111111111111111111111")
        );
        assert!(
            !parsed
                .other_device
                .shows_band("sol:22222222222222222222222222222222")
        );
        for bad in [
            "true",
            "[1]",
            r#"["pc:x"]"#,
            r#"["evm:"]"#,
            r#"["evm:a b"]"#,
            r#"["evm:a","evm:a"]"#,
            "{}",
        ] {
            let bad_text = text.replacen(
                r#""android_other_device":["evm:0x9858effd232b4033e47d90003d41ec34ecaeda94","sol:11111111111111111111111111111111"]"#,
                &format!(r#""android_other_device":{bad}"#),
                1,
            );
            let mut parsed = parse(bad_text.as_bytes()).unwrap().meta;
            assert!(parsed.other_device.unread(), "{bad}");
            assert!(parsed.other_device.shows_band("btc:anything"), "{bad}");
            assert!(!parsed.other_device.is_marked("evm:a"), "{bad}");
            assert_eq!(parsed.to_json(), bad_text.as_bytes(), "{bad}");
            // 2026-12-12 A7-7 review: the switch changes nothing while the value is unread (the
            // value and the band on every account stay; before, it started an empty list).
            for on in [true, false] {
                assert_eq!(
                    parsed.other_device.set("evm:a", on),
                    Err(OtherDeviceRefusal::Unread),
                    "{bad}"
                );
            }
            assert!(parsed.other_device.unread());
            assert!(parsed.other_device.shows_band("btc:anything"));
            assert_eq!(parsed.to_json(), bad_text.as_bytes(), "{bad}");
        }
        let mut full = OtherDevice::default();
        for at in 0..MAX_OTHER_DEVICE {
            assert_eq!(full.set(&format!("evm:{at}"), true), Ok(()));
        }
        assert_eq!(
            full.set("evm:one-more", true),
            Err(OtherDeviceRefusal::Full)
        );
        assert_eq!(full.set("evm:0", true), Ok(()), "already marked");
        assert_eq!(full.set("evm:0", false), Ok(()));
        assert_eq!(full.set("evm:one-more", true), Ok(()));
        for invalid in ["", "evm:", "pc:abc", "evm:a b", "evm:한"] {
            assert_eq!(
                full.set(invalid, false),
                Err(OtherDeviceRefusal::Invalid),
                "{invalid}"
            );
        }
        assert!(!OtherDevice::valid_id(&format!("evm:{}", "a".repeat(253))));
        assert!(OtherDevice::valid_id(&format!("evm:{}", "a".repeat(252))));
    }

    /// 2026-12-09 A6-4 (spec/02 §5.3, spec/15 §10, §18 116): `android_card_nfc` (the `YubiKey`
    /// NFC signing switch) is written only when on, read back as on, and any value but `true`
    /// rejects the document (a meta that says off is never read as on); without the key it is off,
    /// the default.
    #[test]
    fn card_nfc_key_is_true_or_absent() {
        let off = Meta::default();
        assert!(!off.card_nfc, "off by default");
        let text = String::from_utf8(off.to_json()).unwrap();
        assert!(!text.contains(super::CARD_NFC_KEY));
        assert!(!parse(text.as_bytes()).unwrap().meta.card_nfc);
        let on = Meta {
            card_nfc: true,
            ..Meta::default()
        };
        let text = String::from_utf8(on.to_json()).unwrap();
        assert!(text.contains("\"android_card_nfc\":true"));
        let parsed = parse(text.as_bytes()).unwrap();
        assert!(parsed.meta.card_nfc);
        assert!(parsed.meta.unknown.is_empty());
        for bad in ["false", "1", "\"true\"", "null", "[]"] {
            let bad = text.replacen(
                "\"android_card_nfc\":true",
                &format!("\"android_card_nfc\":{bad}"),
                1,
            );
            assert!(parse(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    /// 2026-12-13 A7-12 (spec/02 §5.3, spec/11 §4, review F-05): `hypercore_last_nonce` is written
    /// only when not 0, read back as written, and a value this build cannot read is 0 with the
    /// document kept.
    #[test]
    fn hypercore_last_nonce_round_trips() {
        let none = Meta::default();
        let text = String::from_utf8(none.to_json()).unwrap();
        assert!(!text.contains(super::HC_LAST_NONCE_KEY));
        let set = Meta {
            hc_last_nonce: 1_800_000_000_123,
            ..Meta::default()
        };
        let text = String::from_utf8(set.to_json()).unwrap();
        assert!(text.contains("\"hypercore_last_nonce\":1800000000123"));
        let parsed = parse(text.as_bytes()).unwrap();
        assert_eq!(parsed.meta.hc_last_nonce, 1_800_000_000_123);
        assert!(parsed.meta.unknown.is_empty());
        for bad in ["-1", "1.5", "\"5\"", "true", "null", "[]"] {
            let bad = text.replacen(
                "\"hypercore_last_nonce\":1800000000123",
                &format!("\"hypercore_last_nonce\":{bad}"),
                1,
            );
            assert_eq!(
                parse(bad.as_bytes()).unwrap().meta.hc_last_nonce,
                0,
                "{bad}"
            );
        }
    }

    /// 2026-12-11 A7-4 (spec/02 §5.3, spec/15 §5.4): `android_background_lock` is written only when
    /// not the default minute, read back as written, and any value but an integer 0–10 reads as
    /// 0 (the strictest time) with the document kept.
    #[test]
    fn background_lock_key_is_minutes_or_the_strictest() {
        let default = Meta::default();
        assert_eq!(default.background_lock_min, 1, "1 minute by default");
        let text = String::from_utf8(default.to_json()).unwrap();
        assert!(!text.contains(super::BACKGROUND_LOCK_KEY));
        assert_eq!(parse(text.as_bytes()).unwrap().meta.background_lock_min, 1);
        for minutes in [0_u8, 2, 5, 10] {
            let set = Meta {
                background_lock_min: minutes,
                ..Meta::default()
            };
            let text = String::from_utf8(set.to_json()).unwrap();
            assert!(text.contains(&format!("\"android_background_lock\":{minutes}")));
            let parsed = parse(text.as_bytes()).unwrap();
            assert_eq!(parsed.meta.background_lock_min, minutes);
            assert!(parsed.meta.unknown.is_empty());
        }
        let text = String::from_utf8(
            Meta {
                background_lock_min: 5,
                ..Meta::default()
            }
            .to_json(),
        )
        .unwrap();
        for bad in ["11", "255", "-1", "1.5", "\"5\"", "true", "null", "[]"] {
            let bad = text.replacen(
                "\"android_background_lock\":5",
                &format!("\"android_background_lock\":{bad}"),
                1,
            );
            let parsed = parse(bad.as_bytes());
            assert!(parsed.is_ok(), "{bad}: the document is kept");
            assert_eq!(parsed.unwrap().meta.background_lock_min, 0, "{bad}");
        }
    }

    /// 2026-12-07 A4-11 (spec/02 §5.3, spec/15 §7.1, §7.4, §18 111): the in-app browser's two
    /// keys. A meta without them (every Windows meta) writes neither, so its bytes do not change;
    /// a meta that has them (written on Android) reads back and writes again byte for byte on
    /// any build of this version, Windows included, which never draws or changes them; a value
    /// this build cannot read is none, the rest of the document is kept; `Debug` names no URL.
    #[test]
    fn browser_keys_are_optional_and_round_trip_byte_for_byte() {
        use crate::browser::bookmark::{Bookmarks, check_url};
        let plain = Meta::default();
        let plain_text = String::from_utf8(plain.to_json()).unwrap();
        assert!(!plain_text.contains(super::BROWSER_BOOKMARKS_KEY));
        assert!(!plain_text.contains(super::BROWSER_NOTICE_KEY));
        let parsed = parse(plain_text.as_bytes()).unwrap().meta;
        assert!(parsed.bookmarks.is_empty() && !parsed.browser_notice);
        assert_eq!(parsed.to_json(), plain.to_json());
        let mut bookmarks = Bookmarks::default();
        for url in [
            "https://app.example/swap?x=1#y",
            "https://10.0.2.2:8443/test-dapp/",
        ] {
            let _ = bookmarks.add(check_url(url).unwrap());
        }
        let android = Meta {
            bookmarks,
            browser_notice: true,
            ..Meta::default()
        };
        let bytes = android.to_json();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.contains(
            "\"android_browser_bookmarks\":[\"https://app.example/swap?x=1#y\",\"https://10.0.2.2:8443/test-dapp/\"]"
        ));
        assert!(text.contains("\"android_browser_notice\":true"));
        let read = parse(&bytes).unwrap();
        assert!(!read.prefs_reset);
        assert!(read.meta.unknown.is_empty());
        assert_eq!(read.meta, android);
        assert_eq!(read.meta.to_json(), bytes);
        // A change the Windows app makes elsewhere keeps both keys as they were.
        let mut changed = read.meta.clone();
        changed.prefs.sol_account = 3;
        let changed_text = String::from_utf8(changed.to_json()).unwrap();
        assert!(changed_text.contains(
            "\"android_browser_bookmarks\":[\"https://app.example/swap?x=1#y\",\"https://10.0.2.2:8443/test-dapp/\"]"
        ));
        assert!(changed_text.contains("\"android_browser_notice\":true"));
        // A value this build cannot read: no bookmarks, not seen; the document is kept (and the
        // value too, `unreadable_browser_values_are_written_back_byte_for_byte`).
        for (pair, bad) in [
            (
                "\"android_browser_bookmarks\":[\"https://app.example/swap?x=1#y\",\"https://10.0.2.2:8443/test-dapp/\"]",
                "\"android_browser_bookmarks\":[\"http://app.example/\"]",
            ),
            (
                "\"android_browser_bookmarks\":[\"https://app.example/swap?x=1#y\",\"https://10.0.2.2:8443/test-dapp/\"]",
                "\"android_browser_bookmarks\":\"https://app.example/\"",
            ),
            (
                "\"android_browser_notice\":true",
                "\"android_browser_notice\":1",
            ),
        ] {
            let bad_text = text.replacen(pair, bad, 1);
            assert_ne!(bad_text, text);
            let meta = parse(bad_text.as_bytes()).unwrap().meta;
            assert!(meta.unknown.is_empty(), "{bad}");
            if bad.contains("bookmarks") {
                assert!(meta.bookmarks.is_empty(), "{bad}");
                assert!(meta.browser_notice);
            } else {
                assert!(!meta.browser_notice);
                assert_eq!(meta.bookmarks.len(), 2);
            }
        }
        let debug = format!("{android:?}");
        assert!(!debug.contains("app.example"), "{debug}");
        assert!(!debug.contains("10.0.2.2"), "{debug}");
    }

    /// 2026-12-07 A4-11 review (spec/02 §5.3, spec/15 §18 111 (5)): a bookmark or notice value
    /// this build cannot read (a later build's 51st bookmark or object entries, another notice
    /// value) is written back byte for byte, also after a change elsewhere, and acknowledging the
    /// notice over one writes `true` alone. Before, it read as none and was gone at the next save.
    #[test]
    fn unreadable_browser_values_are_written_back_byte_for_byte() {
        use crate::browser::bookmark::{Bookmarks, check_url};
        let mut bookmarks = Bookmarks::default();
        for url in [
            "https://app.example/swap?x=1#y",
            "https://10.0.2.2:8443/test-dapp/",
        ] {
            let _ = bookmarks.add(check_url(url).unwrap());
        }
        let android = Meta {
            bookmarks,
            browser_notice: true,
            ..Meta::default()
        };
        let bytes = android.to_json();
        let text = String::from_utf8(bytes.clone()).unwrap();
        // A value this build cannot read: no bookmarks, not seen; the document is kept, and
        // (2026-12-07 A4-11 review) so is the value: it is written back byte for byte, also after
        // a change elsewhere. Before, it read as none and was gone at the next save.
        let fifty_one = (0..=crate::browser::bookmark::MAX_BOOKMARKS)
            .map(|index| format!("\"https://site{index}.example/\""))
            .collect::<Vec<_>>()
            .join(",");
        let fifty_one = format!("\"android_browser_bookmarks\":[{fifty_one}]");
        for (pair, bad) in [
            (
                "\"android_browser_bookmarks\":[\"https://app.example/swap?x=1#y\",\"https://10.0.2.2:8443/test-dapp/\"]",
                fifty_one.as_str(),
            ),
            (
                "\"android_browser_bookmarks\":[\"https://app.example/swap?x=1#y\",\"https://10.0.2.2:8443/test-dapp/\"]",
                "\"android_browser_bookmarks\":[{\"url\":\"https://app.example/\",\"title\":\"x\"}]",
            ),
            (
                "\"android_browser_notice\":true",
                "\"android_browser_notice\":{\"seen\":1}",
            ),
        ] {
            let bad_text = text.replacen(pair, bad, 1);
            assert_ne!(bad_text, text);
            let read = parse(bad_text.as_bytes()).unwrap().meta;
            assert!(read.unknown.is_empty(), "{bad}");
            assert_eq!(read.to_json(), bad_text.as_bytes(), "{bad}");
            let mut changed = read.clone();
            changed.prefs.sol_account = 3;
            let changed_text = String::from_utf8(changed.to_json()).unwrap();
            assert!(changed_text.contains(bad), "{bad}");
            let debug = format!("{read:?}");
            assert!(!debug.contains("site0"), "{debug}");
            assert!(!debug.contains("app.example"), "{debug}");
        }
        // The notice acknowledged over a value this build could not read: `true` alone.
        let bad_text = text.replacen(
            "\"android_browser_notice\":true",
            "\"android_browser_notice\":1",
            1,
        );
        let mut read = parse(bad_text.as_bytes()).unwrap().meta;
        assert!(!read.browser_notice);
        read.browser_notice = true;
        assert_eq!(read.to_json(), bytes);
    }

    /// 2026-12-17 (spec/02 §5.3, spec/15 §7.1, §18 144): `android_browser_history`. A meta
    /// without it (every Windows meta) writes none; one that has it reads back and writes again
    /// byte for byte on any build of this version, also after a change elsewhere (Windows never
    /// draws or changes it); a value this build cannot read is kept as read and written back
    /// unchanged, the rest of the document is kept; `Debug` names no origin.
    #[test]
    fn browser_history_key_is_optional_and_round_trips_byte_for_byte() {
        use crate::browser::history::{History, MAX_VISITS, check_origin};
        let plain_text = String::from_utf8(Meta::default().to_json()).unwrap();
        assert!(!plain_text.contains(super::BROWSER_HISTORY_KEY));
        assert!(
            parse(plain_text.as_bytes())
                .unwrap()
                .meta
                .browser_history
                .is_empty()
        );
        let mut browser_history = History::default();
        for origin in ["https://10.0.2.2:8443", "https://app.example"] {
            let _ = browser_history.record(check_origin(origin).unwrap());
        }
        let android = Meta {
            browser_history,
            ..Meta::default()
        };
        let bytes = android.to_json();
        let text = String::from_utf8(bytes.clone()).unwrap();
        let pair =
            "\"android_browser_history\":[\"https://app.example\",\"https://10.0.2.2:8443\"]";
        assert!(text.contains(pair), "{text}");
        let read = parse(&bytes).unwrap();
        assert!(read.meta.unknown.is_empty());
        assert_eq!(read.meta, android);
        assert_eq!(read.meta.to_json(), bytes);
        let mut changed = read.meta.clone();
        changed.prefs.sol_account = 3;
        assert!(String::from_utf8(changed.to_json()).unwrap().contains(pair));
        let debug = format!("{android:?}");
        assert!(!debug.contains("app.example"), "{debug}");
        // Values this build cannot read: none suggested, the document and the value kept.
        let over = (0..=MAX_VISITS)
            .map(|index| format!("\"https://site{index}.example\""))
            .collect::<Vec<_>>()
            .join(",");
        let over = format!("\"android_browser_history\":[{over}]");
        for bad in [
            over.as_str(),
            "\"android_browser_history\":[\"https://app.example/path\"]",
            "\"android_browser_history\":[\"http://localhost:5173\"]",
            "\"android_browser_history\":[{\"origin\":\"https://app.example\",\"at\":1}]",
            "\"android_browser_history\":\"https://app.example\"",
        ] {
            let bad_text = text.replacen(pair, bad, 1);
            assert_ne!(bad_text, text);
            let read = parse(bad_text.as_bytes()).unwrap().meta;
            assert!(read.unknown.is_empty(), "{bad}");
            assert!(read.browser_history.is_empty() && read.browser_history.is_unread());
            assert_eq!(read.to_json(), bad_text.as_bytes(), "{bad}");
            let mut changed = read.clone();
            changed.prefs.sol_account = 3;
            assert!(String::from_utf8(changed.to_json()).unwrap().contains(bad));
            let debug = format!("{read:?}");
            assert!(
                !debug.contains("site0") && !debug.contains("app.example"),
                "{debug}"
            );
            // `방문 기록 지우기` drops it: no key at all.
            let mut cleared = read.clone();
            assert!(cleared.browser_history.clear());
            assert!(
                !String::from_utf8(cleared.to_json())
                    .unwrap()
                    .contains(super::BROWSER_HISTORY_KEY)
            );
        }
    }

    /// 2026-12-04 A5-5 (spec/02 §5.3, spec/15 §6.4): `android_bio_confirm` is `"on"`, `"off"` or
    /// `"unknown"`, absent only for "never"; each reads back; any other value rejects the document
    /// (a meta is never read as "never" or "off" by a value it cannot read).
    #[test]
    fn bio_confirm_key_is_one_of_three_words_or_absent() {
        use super::BioConfirm;
        let never = Meta::default();
        let text = String::from_utf8(never.to_json()).unwrap();
        assert!(!text.contains(super::BIO_CONFIRM_KEY));
        assert_eq!(
            parse(text.as_bytes()).unwrap().meta.bio_confirm,
            BioConfirm::Never
        );
        for (state, word) in [
            (BioConfirm::On, "on"),
            (BioConfirm::Off, "off"),
            (BioConfirm::Unknown, "unknown"),
        ] {
            let meta = Meta {
                bio_confirm: state,
                ..Meta::default()
            };
            let text = String::from_utf8(meta.to_json()).unwrap();
            let pair = format!("\"android_bio_confirm\":\"{word}\"");
            assert!(text.contains(&pair), "{text}");
            let parsed = parse(text.as_bytes()).unwrap();
            assert_eq!(parsed.meta.bio_confirm, state);
            assert!(parsed.meta.unknown.is_empty());
            for bad in [
                "true",
                "false",
                "\"ON\"",
                "\"never\"",
                "\"\"",
                "null",
                "1",
                "{}",
            ] {
                let bad = text.replacen(&pair, &format!("\"android_bio_confirm\":{bad}"), 1);
                assert!(parse(bad.as_bytes()).is_err(), "{bad}");
            }
        }
    }

    /// 2026-12-04 A5-5 review (spec/02 §5.3, spec/15 §6.4 (ㄹ)): `android_bio_confirm_rollback`
    /// is absent or `[seen, found]` with `found < seen`; it reads back; anything else rejects the
    /// document.
    #[test]
    fn bio_confirm_rollback_key_is_a_rollback_pair_or_absent() {
        let none = String::from_utf8(Meta::default().to_json()).unwrap();
        assert!(!none.contains(super::BIO_CONFIRM_ROLLBACK_KEY));
        assert_eq!(
            parse(none.as_bytes()).unwrap().meta.bio_confirm_rollback,
            None
        );
        let meta = Meta {
            bio_confirm_rollback: Some((7, 3)),
            ..Meta::default()
        };
        let text = String::from_utf8(meta.to_json()).unwrap();
        let pair = "\"android_bio_confirm_rollback\":[7,3]";
        assert!(text.contains(pair), "{text}");
        let parsed = parse(text.as_bytes()).unwrap();
        assert_eq!(parsed.meta.bio_confirm_rollback, Some((7, 3)));
        assert!(parsed.meta.unknown.is_empty());
        for bad in [
            "[3,7]",
            "[3,3]",
            "[7]",
            "[7,3,1]",
            "[]",
            "[\"7\",3]",
            "7",
            "null",
            "{}",
        ] {
            let bad = text.replacen(pair, &format!("\"android_bio_confirm_rollback\":{bad}"), 1);
            assert!(parse(bad.as_bytes()).is_err(), "{bad}");
        }
    }
}
