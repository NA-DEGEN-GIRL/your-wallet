//! The address book of every chain (S14, spec/04 §2.10) and its send-side helpers: favorites
//! (`★`, meta `address_book_favorites`), the favorite chips and `주소록에서 선택` of every send
//! form, and the inline `주소록에 저장` prompt of the send forms, the send results and the
//! activity rows.
//!
//! One EVM entry (`chain = "evm"`) serves every EVM chain, built-in or user-added, and any
//! EVM-address form (the `HyperCore` send form included) uses it through [`BookTarget::Evm`].
//! Solana entries serve mainnet and devnet (the same base58 key). Bitcoin entries are one family,
//! but a send form only offers the entries its network parses (`bc1…` vs `tb1…`).
//!
//! Saving never weakens the send checks: the send forms still run their recipient rules
//! (format, checksum, look-alike / poisoning, first-time) on whatever a chip or the picker
//! fills in — an exact unverified book entry is still compared with the other known addresses —
//! a new entry that looks like an address the user knows (book, own accounts, sent history;
//! same ends) needs `주소 전체를 직접 확인했습니다` before it is saved, and a send form showing a
//! W-ADDR-3 note does not offer to save its recipient.

use yw_core::btc::BtcNetwork;
use yw_core::evm::address::{Address, AddressError, parse_address};
use yw_core::lang::Lang;
use yw_core::sol::SolAddress;

use crate::cmd::{CorePress, LinksPress};

pub(crate) const CONTACT_PAGE: usize = 5;
use crate::cmd::Press;
use crate::cmd::{BookPress, BookRowAction, Row};
use crate::effect::Effect;
use crate::errors::ErrorCode;
use crate::form::EditField;
use crate::meta::{BookChain, Contact, ListError, MAX_ADDRESS_BOOK};
use crate::text::is_valid_label;
use crate::wallet::{Confirm, Screen, Wallet};

/// Favorite chips shown above a recipient field.
pub const FAVORITE_CHIPS: usize = 5;
/// Rows of the Bitcoin send form's book picker (`ui::screens_book::ids::BTC_PICK_SPAN` is this).
/// 2026-11-22 (S4d E0c): a wallet const that the ui ids span re-uses; before, the wallet code read
/// the ui span `ids::BTC_PICK_SPAN`.
pub const BTC_PICK_ROWS: u16 = 40;

/// Address-book texts (spec/04 §2.10, §2.15; English spec/14 §5).
pub mod text {
    yw_core::texts! {
        /// Under a W-ADDR-3 note whose recipient is itself an unverified book entry: how the
        /// user who checked the entry out of band stops the warning (spec/04 §2.15 row 6).
        BOOK_VERIFY_HINT = "이 주소록 항목을 다른 경로(전화·대면 등)로 확인했다면 주소록 → 편집에서 확인 표시를 하세요. 확인한 항목으로 보낼 때는 이 경고가 나오지 않습니다."
            / "If you checked this address-book entry another way (phone, in person, …), mark it verified in Address book → Edit. Sending to a verified entry shows no such warning.";
        /// The look-alike note of a new entry (`{0}` = one of the `WHOM_*` texts).
        LOOK_ALIKE(1) = "{0} 앞·끝 글자가 같지만 다른 주소입니다. 주소 오염 공격일 수 있으니 주소 전체를 확인한 뒤 저장하세요."
            / "Same first and last characters as {0}, but a different address. It may be an address-poisoning attack; check the whole address before saving.";
        WHOM_BOOK(1) = "주소록의 '{0}'과" / "'{0}' in your address book";
        WHOM_OWN(1) = "내 계정 '{0}'과" / "your account '{0}'";
        WHOM_SENT(1) = "보낸 내역에 있는 주소({0})와" / "an address in your sent history ({0})";
        ACK_FIRST = "주소 전체를 확인했으면 체크한 뒤 저장하세요."
            / "If you checked the whole address, tick the box, then save.";
        BOOK_FULL = "주소록은 최대 500개입니다." / "The address book holds at most 500 entries.";
    }
}

/// The address family a send form takes (and the Bitcoin network that filters its entries).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BookTarget {
    /// Any EVM-address form (every EVM chain; `HyperCore` uses the same addresses).
    Evm,
    /// Solana (mainnet and devnet).
    Sol,
    /// Bitcoin on one network.
    Btc(BtcNetwork),
}

impl BookTarget {
    /// The book family.
    #[must_use]
    pub const fn chain(self) -> BookChain {
        match self {
            Self::Evm => BookChain::Evm,
            Self::Sol => BookChain::Sol,
            Self::Btc(_) => BookChain::Btc,
        }
    }
}

/// Where the inline `주소록에 저장` prompt is drawn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PromptPlace {
    /// Under the recipient field of a send form.
    SendForm,
    /// On a send result screen.
    Result,
    /// Under the activity row of this address.
    Activity,
}

/// The S14 add/edit form.
#[derive(Clone, Debug, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent states of one form (checks, ack, open)"
)]
pub struct BookForm {
    /// Family of a new entry (fixed while editing).
    pub chain: BookChain,
    /// The edited entry's canonical address (`None`: adding).
    pub editing: Option<String>,
    /// Address text.
    pub address: String,
    /// Label text.
    pub label: String,
    /// Verified out of band.
    pub verified: bool,
    /// Starred.
    pub favorite: bool,
    /// The look-alike note of the last `추가` (the entry it resembles).
    pub look_alike: Option<String>,
    /// `주소 전체를 직접 확인했습니다` for that note.
    pub ack: bool,
    /// Error message.
    pub message: Option<String>,
    /// Opened with `＋ 주소 추가` (S14 shows the form only while it is in use).
    pub open: bool,
}

/// The inline `주소록에 저장` prompt (label only; the address is fixed).
#[derive(Clone, Debug)]
pub struct SavePrompt {
    /// Family.
    pub chain: BookChain,
    /// Canonical address.
    pub address: String,
    /// Label text.
    pub label: String,
    /// Where it is drawn.
    pub place: PromptPlace,
    /// The look-alike note (needs the check before saving).
    pub look_alike: Option<String>,
    /// `주소 전체를 직접 확인했습니다`.
    pub ack: bool,
    /// Error message.
    pub message: Option<String>,
}

/// Address-book UI state (dropped at lock).
#[derive(Clone, Debug, Default)]
pub struct BookUi {
    /// S14 form.
    pub form: BookForm,
    /// The inline save prompt.
    pub prompt: Option<SavePrompt>,
    /// Entry awaiting the delete confirmation.
    pub delete: Option<(BookChain, String)>,
    /// The Bitcoin send form's picker is open.
    pub btc_picker: bool,
    /// Last saved address (`저장했습니다` note of the prompt place).
    pub saved: Option<(BookChain, String)>,
}

/// The canonical form of an address typed for `chain`, or the error code.
///
/// # Errors
///
/// E-INP-009 (format) or E-INP-010 (EVM checksum).
pub fn canonical(chain: BookChain, text: &str) -> Result<String, ErrorCode> {
    let text = text.trim();
    match chain {
        BookChain::Evm => match parse_address(text) {
            Ok(address) => Ok(address.to_lower_hex()),
            Err(AddressError::BadChecksum) => Err(ErrorCode::Inp010),
            Err(_) => Err(ErrorCode::Inp009),
        },
        BookChain::Sol => SolAddress::parse_input(text)
            .map(SolAddress::to_base58)
            .map_err(|_| ErrorCode::Inp009),
        BookChain::Btc => BtcNetwork::ALL
            .iter()
            .find_map(|net| {
                yw_core::btc::address::parse_address(text, *net)
                    .ok()
                    .map(|kind| yw_core::btc::address::encode_address(&kind, *net))
            })
            .ok_or(ErrorCode::Inp009),
    }
}

/// The Bitcoin network of a canonical BTC address.
#[must_use]
pub fn btc_network_of(address: &str) -> Option<BtcNetwork> {
    BtcNetwork::ALL
        .iter()
        .copied()
        .find(|net| yw_core::btc::address::parse_address(address, *net).is_ok())
}

/// Whether a canonical address belongs to `target` (Bitcoin: its network).
#[must_use]
pub fn fits(target: BookTarget, address: &str) -> bool {
    match target {
        BookTarget::Btc(net) => yw_core::btc::address::parse_address(address, net).is_ok(),
        BookTarget::Evm | BookTarget::Sol => true,
    }
}

/// `0x1234…abcd` / `7xKX…sAsU`: the first and last characters of a canonical address for a
/// chip (the full address is shown when it is filled in).
#[must_use]
pub fn short_address(chain: BookChain, address: &str) -> String {
    let shown = match chain {
        BookChain::Evm => {
            parse_address(address).map_or_else(|_| address.to_owned(), Address::to_checksum)
        }
        BookChain::Sol | BookChain::Btc => address.to_owned(),
    };
    let head: usize = match chain {
        BookChain::Evm => 6,
        BookChain::Sol => 4,
        // bech32 keeps its `bc1q`/`tb1p` prefix plus three characters.
        BookChain::Btc if shown.starts_with("bc1") || shown.starts_with("tb1") => 7,
        BookChain::Btc => 5,
    };
    let chars: Vec<char> = shown.chars().collect();
    if chars.len() <= head.saturating_add(6) {
        return shown;
    }
    let start: String = chars.iter().take(head).collect();
    let end: String = chars.iter().skip(chars.len().saturating_sub(4)).collect();
    format!("{start}…{end}")
}

/// What a new book entry resembles (the wording of its note by source).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resembles {
    /// An address-book entry (its label).
    Book(String),
    /// One of the wallet's own accounts or addresses (its label).
    Own(String),
    /// A past recipient (its address).
    Sent(String),
}

/// The W-ADDR-3-style note of a new entry that looks like a known address (spec/04 §2.10).
#[must_use]
pub fn look_alike_note(lang: Lang, known: &Resembles) -> String {
    let whom = match known {
        Resembles::Book(label) => text::WHOM_BOOK.fill(lang, [label]),
        Resembles::Own(label) => text::WHOM_OWN.fill(lang, [label]),
        Resembles::Sent(address) => text::WHOM_SENT.fill(lang, [address]),
    };
    text::LOOK_ALIKE.fill(lang, [&whom])
}

impl Wallet {
    pub(crate) fn matching_contacts<'a>(&self, rows: &'a [Contact]) -> Vec<(usize, &'a Contact)> {
        let meta = self.meta.as_ref();
        let filter = self.panels.book_filter.unwrap_or(CorePress::BookAll);
        let query = self
            .form_text(EditField::BookSearch)
            .unwrap_or_default()
            .trim()
            .to_lowercase();
        rows.iter()
            .enumerate()
            .filter(|(_, entry)| {
                let family = match entry.chain {
                    BookChain::Evm => CorePress::BookEvm,
                    BookChain::Sol => CorePress::BookSol,
                    BookChain::Btc => CorePress::BookBtc,
                };
                (filter == CorePress::BookAll
                    || filter == family
                    || (filter == CorePress::BookFavorites
                        && meta.is_some_and(|m| m.is_favorite(entry.chain, &entry.address))))
                    && (entry.label.to_lowercase().contains(&query)
                        || entry.address.to_lowercase().contains(&query))
            })
            .collect()
    }

    /// The note of a new book entry `address` (canonical, of `chain`) that looks like an
    /// address the user knows — the family's whole known set, as the send forms compare it:
    /// book entries, own accounts and sent history (EVM [`Wallet::known_addresses`], Solana
    /// [`Wallet::sol_known`], Bitcoin the network's book, own and sent addresses). An exact own
    /// account or verified book entry is never a look-alike. Comparing only with the book would
    /// let a poison of a past recipient be saved silently, and the saved entry would then pass
    /// for known (spec/04 §2.10).
    #[must_use]
    pub fn book_look_alike(&self, chain: BookChain, address: &str) -> Option<String> {
        let resembles = match chain {
            BookChain::Evm => {
                let typed = parse_address(address).ok()?;
                let known = self.known_addresses();
                let (entry, _) = yw_core::evm::address::poisoning_look_alike(&known, &typed)?;
                if entry.history {
                    Resembles::Sent(entry.address.to_checksum())
                } else if entry.mine {
                    Resembles::Own(entry.name.clone())
                } else {
                    Resembles::Book(entry.name.clone())
                }
            }
            BookChain::Sol => {
                use yw_core::sol::recipient::{KnownKind, is_lookalike};
                let typed = SolAddress::parse(address).ok()?;
                let known = self.sol_known();
                let trusted = |kind: &KnownKind| {
                    !matches!(
                        kind,
                        KnownKind::Book { verified: false } | KnownKind::Sent | KnownKind::History
                    )
                };
                if known
                    .iter()
                    .any(|entry| entry.address == typed && trusted(&entry.kind))
                {
                    return None;
                }
                let entry = known
                    .iter()
                    .find(|entry| is_lookalike(&entry.address, &typed))?;
                match entry.kind {
                    KnownKind::Book { .. } => Resembles::Book(entry.label.clone()),
                    KnownKind::Sent | KnownKind::History => {
                        Resembles::Sent(entry.address.to_base58())
                    }
                    KnownKind::Own { .. }
                    | KnownKind::OwnImported
                    | KnownKind::OwnHardware
                    | KnownKind::OwnMnemonic => Resembles::Own(entry.label.clone()),
                }
            }
            BookChain::Btc => {
                use crate::wallet::app_btc::BtcKnownSource;
                let net = btc_network_of(address)?;
                let known = crate::wallet::app_btc::known_addresses_on(&self.btc_ctx(), net);
                let (entry, _) = crate::wallet::app_btc::btc_look_alike(&known, address)?;
                match &entry.source {
                    BtcKnownSource::Book { label, .. } => Resembles::Book(label.clone()),
                    BtcKnownSource::Own { account } => Resembles::Own(account.clone()),
                    BtcKnownSource::Sent => Resembles::Sent(entry.address.clone()),
                }
            }
        };
        Some(look_alike_note(self.settings.language, &resembles))
    }

    /// The send form of `target` shows a W-ADDR-3 note for its recipient (`＋ 이 주소를 주소록에
    /// 저장` is not offered then: saving a suspected poison would make it pass for known).
    #[must_use]
    pub(crate) fn send_look_alike(&self, target: BookTarget) -> bool {
        match target {
            BookTarget::Evm => self.evm.send.recipient.as_ref().is_some_and(|(_, notes)| {
                notes
                    .iter()
                    .any(crate::flow::evm::form::AddressNote::needs_ack)
            }),
            BookTarget::Sol => self
                .sol
                .send
                .check
                .as_ref()
                .is_some_and(|check| !check.lookalikes.is_empty()),
            BookTarget::Btc(_) => self.btc.send.look_alike.is_some(),
        }
    }

    /// The S14 rows in display order: each family's entries, favorites first.
    #[must_use]
    pub(crate) fn book_rows(&self) -> Vec<Contact> {
        self.meta.as_ref().map_or_else(Vec::new, |meta| {
            BookChain::ALL
                .iter()
                .flat_map(|chain| meta.contacts_favorites_first(*chain))
                .take(MAX_ADDRESS_BOOK)
                .collect()
        })
    }

    /// The entries a send form of `target` offers, favorites first.
    #[must_use]
    pub fn target_contacts(&self, target: BookTarget) -> Vec<Contact> {
        self.meta.as_ref().map_or_else(Vec::new, |meta| {
            meta.contacts_favorites_first(target.chain())
                .into_iter()
                .filter(|entry| fits(target, &entry.address))
                .collect()
        })
    }

    /// The favorite chips of a send form (at most [`FAVORITE_CHIPS`]).
    #[must_use]
    pub(crate) fn favorite_contacts(&self, target: BookTarget) -> Vec<Contact> {
        let Some(meta) = self.meta.as_ref() else {
            return Vec::new();
        };
        self.target_contacts(target)
            .into_iter()
            .filter(|entry| meta.is_favorite(entry.chain, &entry.address))
            .take(FAVORITE_CHIPS)
            .collect()
    }

    /// Whether `(chain, address)` is in the book.
    #[must_use]
    pub(crate) fn in_book(&self, chain: BookChain, address: &str) -> bool {
        self.meta
            .as_ref()
            .is_some_and(|meta| meta.contact(chain, address).is_some())
    }

    /// The send form of the current screen.
    #[must_use]
    pub fn send_target(&self) -> Option<BookTarget> {
        match self.screen {
            Screen::Send | Screen::SendResult => Some(BookTarget::Evm),
            Screen::SolSend | Screen::SolSendResult => Some(BookTarget::Sol),
            Screen::BtcSend | Screen::BtcSendResult => Some(BookTarget::Btc(self.btc_ctx().net())),
            _ => None,
        }
    }

    /// The canonical recipient a send form has accepted (parsed), if any.
    #[must_use]
    pub(crate) fn send_recipient(&self, target: BookTarget) -> Option<String> {
        match target {
            BookTarget::Evm => self
                .evm
                .send
                .recipient
                .as_ref()
                .map(|(address, _)| address.to_lower_hex()),
            BookTarget::Sol => self
                .sol
                .send
                .check
                .as_ref()
                .map(|check| check.to.to_base58()),
            BookTarget::Btc(net) => self
                .btc
                .send
                .recipient
                .map(|kind| yw_core::btc::address::encode_address(&kind, net)),
        }
    }

    /// The recipient of the send shown on a result screen.
    #[must_use]
    pub(crate) fn result_recipient(&self, target: BookTarget) -> Option<String> {
        match target {
            BookTarget::Evm => {
                let sent = self.evm.sent?;
                // The newest record of the hash (2026-12-10 A6-5 review, as the S11 result).
                let record = self
                    .evm
                    .records()
                    .iter()
                    .rev()
                    .find(|record| record.tx_hash == sent.tx_hash)?;
                let tx = record.tx()?;
                crate::flow::evm::form::tx_recipients(&tx)
                    .last()
                    .map(|address| address.to_lower_hex())
            }
            BookTarget::Sol => {
                let (_, signature) = self.sol.sent?;
                self.sol_records()
                    .iter()
                    .find(|record| record.signature() == signature)
                    .and_then(yw_core::journal::sol::SolRecord::core)
                    .map(|core| core.to.to_base58())
            }
            BookTarget::Btc(_) => {
                let txid = self.btc.result?.to_display_hex();
                let ctx = self.btc_ctx();
                self.btc
                    .activity_rows(&ctx)
                    .into_iter()
                    .find(|row| row.txid == txid)
                    .map(|row| row.counterparty)
                    .filter(|counterparty| !counterparty.is_empty())
            }
        }
    }

    /// Puts a picked address into the send form of `target` and runs its recipient checks.
    pub fn fill_recipient(&mut self, target: BookTarget, address: &str) {
        match target {
            BookTarget::Evm => {
                let text = parse_address(address)
                    .map_or_else(|_| address.to_owned(), Address::to_checksum);
                self.evm.send.to_text.clone_from(&text);
                self.evm.send.picker = false;
                // 2026-11-18 (S3 C4): the write is `Effect::SetField`, applied at once inside
                // this borrow (before, `controls.set_text`), so the edit's `EN_CHANGE` is still
                // not seen; the same for the Solana and Bitcoin forms below.
                self.emit(Effect::SetField {
                    field: EditField::EvmSendTo,
                    text,
                });
                self.validate_send(true);
            }
            BookTarget::Sol => {
                if self.sol.send.moving.is_some() {
                    return;
                }
                address.clone_into(&mut self.sol.send.to_text);
                self.sol.send.picker = false;
                self.emit(Effect::SetField {
                    field: EditField::SolSendTo,
                    text: address.to_owned(),
                });
                self.sol_validate_send();
            }
            BookTarget::Btc(_) => {
                self.book.btc_picker = false;
                self.emit(Effect::SetField {
                    field: EditField::BtcSendTo,
                    text: address.to_owned(),
                });
                // S3 C9: the Bitcoin controller takes the field (before, its control id).
                self.btc_apply_field(EditField::BtcSendTo, address);
                self.refresh();
            }
        }
    }

    /// Opens the inline `주소록에 저장` prompt for an address not in the book yet.
    pub fn open_save_prompt(&mut self, chain: BookChain, address: &str, place: PromptPlace) {
        if self.in_book(chain, address) {
            return;
        }
        let look_alike = self.book_look_alike(chain, address);
        self.book.saved = None;
        self.book.prompt = Some(SavePrompt {
            chain,
            address: address.to_owned(),
            label: String::new(),
            place,
            look_alike,
            ack: false,
            message: None,
        });
        self.refresh();
    }

    fn save_prompt(&mut self) {
        let lang = self.settings.language;
        let label = self
            .form_text(EditField::BookPromptLabel)
            .unwrap_or_default();
        let Some(prompt) = self.book.prompt.as_mut() else {
            return;
        };
        prompt.label.clone_from(&label);
        let label = label.trim().to_owned();
        if !is_valid_label(&label) {
            prompt.message = Some(ErrorCode::Inp017.text_in(lang));
            self.refresh();
            return;
        }
        if prompt.look_alike.is_some() && !prompt.ack {
            prompt.message = Some(text::ACK_FIRST.get(lang).to_owned());
            self.refresh();
            return;
        }
        let entry = Contact {
            chain: prompt.chain,
            address: prompt.address.clone(),
            label,
            verified: false,
            added_at_unix_ms: self.clock.now_unix_ms(),
        };
        let Some(meta) = self.meta.as_mut() else {
            return;
        };
        match meta.add_contact(&entry) {
            Ok(()) => {
                self.book.prompt = None;
                self.book.saved = Some((entry.chain, entry.address));
                self.save_meta();
                // The send form's notes now say "주소록: {이름}".
                match self.screen {
                    Screen::Send => self.validate_send(true),
                    Screen::SolSend => self.sol_validate_send(),
                    _ => {}
                }
            }
            Err(error) => {
                if let Some(prompt) = self.book.prompt.as_mut() {
                    prompt.message = Some(list_error_text(lang, error));
                }
            }
        }
        self.refresh();
    }

    /// `추가` / `저장` of the S14 form.
    fn save_book_form(&mut self) {
        // 2026-11-18 (S3 C4): the form state (`Wallet::form_text`); before, reads of the edits.
        let read = |app: &Self, field| app.form_text(field).unwrap_or_default();
        if self.book.form.editing.is_none() {
            self.book.form.address = read(self, EditField::BookAddress);
        }
        self.book.form.label = read(self, EditField::BookLabel);
        let form = self.book.form.clone();
        let address = match &form.editing {
            Some(address) => address.clone(),
            None => match canonical(form.chain, &form.address) {
                Ok(address) => address,
                Err(code) => {
                    self.book.form.message = Some(code.text_in(self.settings.language));
                    self.refresh();
                    return;
                }
            },
        };
        let label = form.label.trim().to_owned();
        if !is_valid_label(&label) {
            self.book.form.message = Some(ErrorCode::Inp017.text_in(self.settings.language));
            self.refresh();
            return;
        }
        let note = form
            .editing
            .is_none()
            .then(|| self.book_look_alike(form.chain, &address))
            .flatten();
        let Some(meta) = self.meta.as_mut() else {
            return;
        };
        if form.editing.is_none() {
            if meta.contact(form.chain, &address).is_some() {
                self.book.form.message = Some(ErrorCode::Inp016.text_in(self.settings.language));
                self.refresh();
                return;
            }
            // The acknowledgement is dropped whenever the address field changes, so it always
            // belongs to the address shown with this note.
            if let Some(note) = note
                && (!form.ack || form.look_alike.as_deref() != Some(note.as_str()))
            {
                self.book.form.look_alike = Some(note);
                self.book.form.ack = false;
                self.book.form.message = None;
                self.refresh();
                return;
            }
        }
        let entry = Contact {
            chain: form.chain,
            address: address.clone(),
            label,
            verified: form.verified,
            added_at_unix_ms: self.clock.now_unix_ms(),
        };
        let result = if form.editing.is_some() {
            meta.update_contact(&entry);
            Ok(())
        } else {
            meta.add_contact(&entry)
        };
        match result {
            Ok(()) => {
                meta.set_favorite(form.chain, &address, form.favorite);
                self.book.form = BookForm {
                    chain: form.chain,
                    ..BookForm::default()
                };
                // The focused edit is kept across the new row (Enter saves from it).
                // (2026-11-18, S3 C4: `Effect::ClearField`, applied here before the `refresh`
                // below — `keeps_edit` reads the edit; before, `controls.clear_text`.)
                self.emit(Effect::ClearField {
                    field: EditField::BookAddress,
                });
                self.emit(Effect::ClearField {
                    field: EditField::BookLabel,
                });
                self.save_meta();
            }
            Err(error) => {
                self.book.form.message = Some(list_error_text(self.settings.language, error));
            }
        }
        self.refresh();
    }

    fn toggle_favorite(&mut self, chain: BookChain, address: &str) {
        if let Some(meta) = self.meta.as_mut() {
            let on = !meta.is_favorite(chain, address);
            meta.set_favorite(chain, address, on);
            self.save_meta();
        }
        self.refresh();
    }

    /// `삭제` of an address-book entry confirmed (T-BOOK-DELETE).
    pub fn delete_book_entry(&mut self) {
        if let Some((chain, address)) = self.book.delete.take()
            && let Some(meta) = self.meta.as_mut()
        {
            meta.remove_contact(chain, &address);
            self.save_meta();
        }
        if self.book.form.editing.is_some() {
            self.book.form = BookForm::default();
        }
    }

    /// The canonical counterparty of an activity row (`activity` id offset `row`), per chain.
    fn activity_counterparty(&self, chain: BookChain, row: usize) -> Option<String> {
        match chain {
            BookChain::Evm => self
                .activity_rows()
                .get(row)
                .and_then(|view| view.counterparty)
                .map(Address::to_lower_hex),
            BookChain::Sol => self.sol_activity_counterparties().get(row).cloned(),
            BookChain::Btc => {
                let ctx = self.btc_ctx();
                self.btc
                    .activity_rows(&ctx)
                    .get(row)
                    .map(|view| view.counterparty.clone())
                    .filter(|counterparty| !counterparty.is_empty())
            }
        }
    }

    /// `이 주소 저장` of an activity row.
    pub fn save_activity_address(&mut self, chain: BookChain, row: usize) {
        if let Some(address) = self.activity_counterparty(chain, row) {
            self.open_save_prompt(chain, &address, PromptPlace::Activity);
        }
    }

    /// `EN_CHANGE` of an address-book edit: `text` is the field's text now (2026-11-18, S3 C4:
    /// from `Cmd::Edit`; before, a read of the edit by id); `false` when `field` is not one of
    /// them.
    pub(crate) fn on_book_edit(&mut self, field: EditField, text: &str) -> bool {
        match field {
            // Both directory searches use the form's typed value, with
            // the first page of matches shown after each change.
            EditField::BookSearch | EditField::SiteSearch => {
                if field == EditField::BookSearch {
                    self.panels.contacts_page = 0;
                } else if let Some(browser) = self.browser.as_mut() {
                    browser.site_rows.page = 0;
                }
                self.refresh();
            }
            EditField::BookAddress => {
                let text = text.to_owned();
                // A look-alike note and its acknowledgement belong to the address they were
                // shown for: an edited address is checked again at `추가`.
                let stale = text != self.book.form.address && self.book.form.look_alike.is_some();
                self.book.form.address = text;
                if stale {
                    self.book.form.look_alike = None;
                    self.book.form.ack = false;
                    self.refresh();
                }
            }
            EditField::BookLabel => text.clone_into(&mut self.book.form.label),
            EditField::BookPromptLabel => {
                if let Some(prompt) = self.book.prompt.as_mut() {
                    text.clone_into(&mut prompt.label);
                }
            }
            _ => return false,
        }
        true
    }

    /// Address-book presses (2026-11-18, S3 C4: a `BookPress`, the check boxes carrying their
    /// state; before, the control id and reads of the controls here).
    pub(crate) fn on_book(&mut self, press: BookPress) {
        match press {
            BookPress::ChainEvm | BookPress::ChainSol | BookPress::ChainBtc => {
                if self.book.form.editing.is_none() {
                    self.book.form.address =
                        self.form_text(EditField::BookAddress).unwrap_or_default();
                    self.book.form.label = self.form_text(EditField::BookLabel).unwrap_or_default();
                    self.book.form.chain = match press {
                        BookPress::ChainSol => BookChain::Sol,
                        BookPress::ChainBtc => BookChain::Btc,
                        _ => BookChain::Evm,
                    };
                    self.book.form.look_alike = None;
                    self.book.form.ack = false;
                    self.book.form.message = None;
                }
                self.refresh();
            }
            BookPress::Verified(checked) => {
                self.book.form.verified = checked.unwrap_or(false);
            }
            BookPress::Favorite(checked) => {
                self.book.form.favorite = checked.unwrap_or(false);
            }
            BookPress::FormAck(checked) => {
                self.book.form.ack = checked.unwrap_or(false);
                self.refresh();
            }
            BookPress::Save => self.save_book_form(),
            BookPress::AddOpen => {
                self.book.form.open = true;
                self.refresh();
            }
            BookPress::Cancel => {
                self.book.form = BookForm {
                    chain: self.book.form.chain,
                    ..BookForm::default()
                };
                // Esc presses this from a focused edit, which is kept. (2026-11-18, S3 C4:
                // `Effect::ClearField` before the `refresh` below; before, `controls.clear_text`.)
                self.emit(Effect::ClearField {
                    field: EditField::BookAddress,
                });
                self.emit(Effect::ClearField {
                    field: EditField::BookLabel,
                });
                self.refresh();
            }
            BookPress::PromptSave => self.save_prompt(),
            BookPress::PromptCancel => {
                self.book.prompt = None;
                self.refresh();
            }
            BookPress::PromptAck(checked) => {
                let checked = checked.unwrap_or(false);
                if let Some(prompt) = self.book.prompt.as_mut() {
                    prompt.ack = checked;
                    prompt.message = None;
                }
                self.refresh();
            }
            BookPress::SendSave => {
                if let Some(target) = self.send_target()
                    && let Some(address) = self.send_recipient(target)
                {
                    self.open_save_prompt(target.chain(), &address, PromptPlace::SendForm);
                }
            }
            BookPress::ResultSave => {
                if let Some(target) = self.send_target()
                    && let Some(address) = self.result_recipient(target)
                {
                    self.open_save_prompt(target.chain(), &address, PromptPlace::Result);
                }
            }
            BookPress::BtcPick => {
                self.book.btc_picker = !self.book.btc_picker;
                self.refresh();
            }
            BookPress::Chip(row) => self.book_chip(row),
            BookPress::BtcPickRow(row) => self.book_btc_pick(row),
            BookPress::Row(row, action) => self.on_book_row(row, action),
            BookPress::Copy(row) => self.book_copy(row),
            BookPress::SolActivitySave(Row(row)) => {
                self.save_activity_address(BookChain::Sol, usize::from(row));
            }
        }
    }

    /// A favorite chip of the send form (2026-11-18, S3 C4: the press's row; before, the id's
    /// offset in `FAV_BASE`; the same for the three below).
    fn book_chip(&mut self, Row(index): Row) {
        if let Some(target) = self.send_target()
            && let Some(entry) = self.favorite_contacts(target).get(usize::from(index))
        {
            let address = entry.address.clone();
            self.fill_recipient(target, &address);
        }
    }

    /// A row of the Bitcoin picker.
    fn book_btc_pick(&mut self, Row(index): Row) {
        if let Some(target @ BookTarget::Btc(_)) = self.send_target()
            && let Some(entry) = self.btc_picker_entries(target).get(usize::from(index))
        {
            let address = entry.address.clone();
            self.fill_recipient(target, &address);
        }
    }

    /// A button of S14 row `row` (`★`, `편집`, `삭제`).
    fn on_book_row(&mut self, Row(row): Row, action: BookRowAction) {
        let rows = self.book_rows();
        let Some(entry) = rows.get(usize::from(row)).cloned() else {
            return;
        };
        match action {
            BookRowAction::Favorite => self.toggle_favorite(entry.chain, &entry.address),
            BookRowAction::Edit => {
                let favorite = self
                    .meta
                    .as_ref()
                    .is_some_and(|meta| meta.is_favorite(entry.chain, &entry.address));
                self.book.form = BookForm {
                    chain: entry.chain,
                    editing: Some(entry.address.clone()),
                    address: entry.address.clone(),
                    label: entry.label.clone(),
                    verified: entry.verified,
                    favorite,
                    ..BookForm::default()
                };
                // 2026-11-21 (S4 W4): the form opens at the top of S14 through
                // `Effect::ScrollTop`, queued before the `refresh`'s `Render` as the write
                // came before it; before, this fn set the shell's offset (`self.scroll = 0`).
                self.emit(Effect::ScrollTop);
                self.refresh();
            }
            BookRowAction::Delete => {
                self.book.delete = Some((entry.chain, entry.address));
                self.set_screen(Screen::Confirm(Confirm::BookDelete));
            }
        }
    }

    /// An S14 row's address line: copies the entry's address.
    fn book_copy(&mut self, Row(row): Row) {
        if let Some(entry) = self.book_rows().get(usize::from(row)) {
            let text = match entry.chain {
                BookChain::Evm => yw_core::evm::address::parse_address(&entry.address).map_or_else(
                    |_| entry.address.clone(),
                    yw_core::evm::Address::to_checksum,
                ),
                BookChain::Sol | BookChain::Btc => entry.address.clone(),
            };
            self.copy_address_text(&text);
        }
    }

    /// The Bitcoin picker entries (book entries of the form's network, filtered by the text).
    #[must_use]
    pub(crate) fn btc_picker_entries(&self, target: BookTarget) -> Vec<Contact> {
        let filter = self.btc.send.to_text.trim().to_ascii_lowercase();
        self.target_contacts(target)
            .into_iter()
            .filter(|entry| {
                filter.is_empty()
                    || entry.address.to_ascii_lowercase().contains(&filter)
                    || entry.label.to_lowercase().contains(&filter)
            })
            .take(usize::from(BTC_PICK_ROWS))
            .collect()
    }
}

fn list_error_text(lang: Lang, error: ListError) -> String {
    match error {
        ListError::Duplicate => ErrorCode::Inp016.text_in(lang),
        ListError::Full => text::BOOK_FULL.get(lang).to_owned(),
    }
}

// 2026-11-23 (spec/15 §11.4 S4d E0b): moved here unchanged from `ui::screens_links` (wallet code in a
// render file): the account-link and picker handlers.

impl Wallet {
    /// Closes the open account and network drop-downs (2026-11-12: Esc, any other command, a
    /// click on the window, another screen); whether one was open. The caller lays out again.
    pub fn close_pickers(&mut self) -> bool {
        let account = self.account_menu.take().is_some();
        let network = core::mem::take(&mut self.evm.network_picker);
        let assets = core::mem::take(&mut self.panels.assets);
        let explorers = core::mem::take(&mut self.panels.explorers);
        account || network || assets || explorers
    }
}

impl Wallet {
    /// The drop-down buttons and the activity recipients (2026-11-18, S3 C1: a `LinksPress`;
    /// before, the control id). The open drop-down is kept as its button's press (2026-11-20,
    /// S4 P6; before, as its control id).
    pub(crate) fn on_links(&mut self, press: LinksPress) {
        let address = match press {
            LinksPress::PickerEvm
            | LinksPress::PickerSol
            | LinksPress::PickerBtc
            | LinksPress::PickerZec => {
                let picker = Press::Links(press);
                self.account_menu = if self.account_menu == Some(picker) {
                    None
                } else {
                    Some(picker)
                };
                // One drop-down at a time.
                self.evm.network_picker = false;
                self.refresh();
                return;
            }
            LinksPress::EvmTo(Row(row)) => self
                .activity_rows()
                .get(usize::from(row))
                .and_then(|view| view.counterparty)
                .map(yw_core::evm::address::Address::to_checksum),
            LinksPress::SolTo(Row(row)) => self
                .sol_activity_counterparties()
                .get(usize::from(row))
                .cloned(),
            LinksPress::BtcTo(Row(row)) => {
                let ctx = self.btc_ctx();
                self.btc
                    .activity_rows(&ctx)
                    .get(usize::from(row))
                    .map(|view| view.counterparty.clone())
            }
            LinksPress::ZecTo(Row(row)) => self
                .zec_activity_recipients()
                .get(usize::from(row))
                .cloned()
                .flatten(),
        };
        // The wallet's own sent transactions only (its signed journal): the received history's
        // senders have no copy id at all.
        if let Some(address) = address.filter(|address| !address.is_empty()) {
            self.copy_address_text(&address);
        }
    }
}

// 2026-11-22 (S4d E0c): `pub(crate)` so that a test of `app::tests` (this file's App-building
// tests, re-parented there) reaches its shared helper; private before.
#[cfg(test)]
mod tests {
    use super::*;

    // Shared with the `app_tests` child (2026-11-21, S4 W0).
    const EVM: &str = "0x52908400098527886e0f7030069857d2e4169ee7";

    #[test]
    fn canonical_forms_and_networks() {
        assert_eq!(
            canonical(
                BookChain::Evm,
                " 0x52908400098527886E0F7030069857D2E4169EE7 "
            )
            .unwrap(),
            EVM
        );
        assert!(canonical(BookChain::Evm, "0x52908400098527886e0F7030069857D2E4169EE7").is_err());
        assert!(canonical(BookChain::Sol, EVM).is_err());
        let main = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        assert_eq!(
            canonical(BookChain::Btc, &main.to_uppercase()).unwrap(),
            main
        );
        assert_eq!(btc_network_of(main), Some(BtcNetwork::Mainnet));
        assert!(fits(BookTarget::Btc(BtcNetwork::Mainnet), main));
        assert!(!fits(BookTarget::Btc(BtcNetwork::Testnet4), main));
        assert_eq!(short_address(BookChain::Evm, EVM), "0x5290…9EE7");
    }
}
