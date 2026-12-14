//! The key worker's `YubiKey` wizard jobs (spec/10 §7, §9.3): the mnemonic of an enrolment held
//! between the confirmation screen and the card (never on disk, wiped by [`YkJob::Discard`], the
//! wizard's end and every lock), the 24 words of a new `YubiKey` wallet with their in-memory
//! backup confirmation, the card writes of the defaults change (PIN, PUK, management key) and
//! the read-only "다시 확인", and the removal of a `YubiKey` record.

use yw_core::bip39::{BACKUP_WORDS, Mnemonic};
use yw_core::error::{KeyError, VaultError};
use yw_core::evm::address::Address;
use yw_core::password::Bip39Passphrase;
use yw_core::secret::{SecretBytes, SecretString, Zeroizing};
use yw_core::vault::{FileKind, RecordId, Vault, VaultStatus};
use yw_core::yubikey::CardError;
use yw_core::yubikey::enrol::PreviewLine;
use yw_core::yubikey::piv::ManagementState;
use yw_core::yubikey::plan::{PlanError, PlannedSlot};
use yw_core::yubikey::record::HwKeyRecord;

use super::platform::KdfRuns;
use super::{KeyWorker, ascii, now_unix, passphrase, password, reconcile_hardware};

pub mod connect;
pub mod manage;
use crate::events::{KeyOutcome, YubiKeyJobError};
use crate::logging::{self, Field};
use crate::meta::{EvmAccountPref, Meta, Tab};
use crate::yubikey::{CardFacts, CardJobError, LastTries, PinCounters, PinReport, PinTarget};
use yw_core::yubikey::plan::KeyRole;

/// Recovery words and an optional BIP39 passphrase as entered (W05, W06).
pub type EnteredWords = (Zeroizing<Vec<u8>>, Option<Zeroizing<Vec<u8>>>);

/// A wizard job of the key worker.
pub enum YkJob {
    /// Parse the entered recovery words (+ passphrase) and hold their seed — `None` keeps the
    /// seed already held — then derive the planned keys for the confirmation screen (no card).
    Preview {
        /// Recovery words and optional BIP39 passphrase (moved, wiped after parsing).
        mnemonic: Option<EnteredWords>,
        /// The plan to preview.
        slots: Vec<PlannedSlot>,
    },
    /// New `YubiKey` wallet (spec/10 §7.1-1): hold the vault password, generate 24 words and
    /// hold them; the words come back once for W08.
    Generate {
        /// Vault password (W01).
        password: Zeroizing<Vec<u8>>,
    },
    /// Four word positions of the held new mnemonic (W10).
    Challenge,
    /// The four answers of W10 (constant-time check against the held mnemonic).
    ConfirmWords {
        /// Answers in position order.
        words: [Zeroizing<Vec<u8>>; BACKUP_WORDS],
    },
    /// Enrol (or adopt) the inserted card with the held seed. For a new `YubiKey` wallet this
    /// also creates the vault (`Vault::create_with_hardware`) with the held password.
    Enrol {
        /// The card identified at the credentials step ([`YkJob::Identify`]); another card is
        /// refused before anything is written.
        serial: u32,
        /// The plan.
        slots: Vec<PlannedSlot>,
        /// `OpenPGP` admin PIN (empty without `OpenPGP` slots or when adopting).
        admin_pin: Zeroizing<Vec<u8>>,
        /// PIV management key (empty without PIV slots, when PIN-protected or when adopting).
        management_key: Zeroizing<Vec<u8>>,
        /// PIV PIN for a PIN-protected management key (otherwise empty).
        piv_pin: Zeroizing<Vec<u8>>,
        /// "가져오기 없이 등록": read the card's keys, write nothing (spec/10 §7.5).
        adopt: bool,
        /// The user confirmed spending the admin PIN's last try (spec/10 §9.1).
        admin_last_try: bool,
        /// The user confirmed spending the PIV PIN's last try (spec/10 §9.1, 2026-12-13 A7-14).
        piv_last_try: bool,
        /// The user saw the keys already in the planned slots ([`YkJob::Occupied`]) and
        /// confirmed that they are destroyed (spec/10 §7.4).
        overwrite: bool,
    },
    /// Read which planned slots of card `serial` hold a key the held words do not derive
    /// (read-only, no PIN; spec/10 §7.4) for the credentials step.
    Occupied {
        /// The card identified at the credentials step.
        serial: u32,
        /// The plan.
        slots: Vec<PlannedSlot>,
    },
    /// "다시 확인": read every recorded slot of card `serial` again (read-only).
    Check {
        /// Card.
        serial: u32,
    },
    /// Change a PIN or PUK of card `serial`.
    ChangePin {
        /// Card.
        serial: u32,
        /// Which secret.
        target: PinTarget,
        /// Current value.
        old: Zeroizing<Vec<u8>>,
        /// New value.
        new: Zeroizing<Vec<u8>>,
        /// The user confirmed spending the last try of the admin PIN, the PUK or (2026-12-14
        /// A7-14 review) the PIV PIN, whichever is changed (spec/10 §9.1).
        last_try: bool,
    },
    /// Identify the one inserted card (read-only; more than one is refused) for the
    /// confirmation and credentials steps (spec/10 §7.3).
    Identify,
    /// Read card `serial`'s PIV management key state (read-only) for the credentials step.
    ProbeManagement {
        /// Card (from [`YkJob::Identify`]).
        serial: u32,
    },
    /// Read the PIN tries left (read-only) for W11/W12 before the PIN is entered (spec/10 §9.1).
    Counters(CounterTarget),
    /// "PIV 관리 키 자동 보호" of card `serial`: a random AES-192 key made here, stored
    /// PIN-protected on the card (spec/10 §9.3), never shown.
    ProtectManagementKey {
        /// Card.
        serial: u32,
        /// The current PIV PIN.
        pin: Zeroizing<Vec<u8>>,
        /// The user confirmed spending the PIV PIN's last try (spec/10 §9.1, 2026-12-13 A7-14).
        last_try: bool,
    },
    /// "PIN 하나로 통일" of card `serial` (`crate::yubikey::set_pins`).
    SetPins {
        /// Card.
        serial: u32,
        /// The one current value of all four (empty = the factory values).
        current: Zeroizing<Vec<u8>>,
        /// The new value (8 characters).
        new: Zeroizing<Vec<u8>>,
        /// The last tries of the admin PIN, the PUK and (2026-12-14) the PIV PIN the user
        /// confirmed (spec/10 §9.1).
        last_tries: LastTries,
    },
    /// Remove a `YubiKey` record after the password (spec/10 §7.5).
    Remove {
        /// Password (W03).
        password: Zeroizing<Vec<u8>>,
        /// The record.
        id: RecordId,
    },
    /// The wizard ended: wipe the held mnemonic, seed and (new wallet) password.
    Discard,
    /// A card action of the `YubiKey` list (spec/10 §15).
    Manage(manage::ManageJob),
    /// "`YubiKey` 연결하기": read the keys of the single inserted card (no PIN, nothing written,
    /// spec/10 §7.6).
    Scan,
    /// "`YubiKey` 연결하기" from S01: hold the new wallet's password (W01) until `Connect` creates
    /// the vault (wiped by `Discard`, the wizard's end and every lock).
    HoldConnectPassword {
        /// Vault password (W01).
        password: Zeroizing<Vec<u8>>,
    },
    /// "저장" of the connect flow: scan card `serial` again, require the confirmed record, then
    /// add it (or create the `YubiKey` wallet with the held password).
    Connect {
        /// The card of the scan.
        serial: u32,
        /// What each chosen key is.
        choices: Vec<(
            yw_core::yubikey::plan::CardSlot,
            yw_core::yubikey::connect::KeyUse,
        )>,
        /// The record the user confirmed.
        expected: Box<yw_core::yubikey::record::HwKeyRecord>,
    },
    /// The optional ownership check of the connect flow (one VERIFY).
    ConnectVerify {
        /// Card.
        serial: u32,
        /// The applet: `OpenPGP` (secp256k1) or PIV (Ed25519).
        curve: yw_core::yubikey::plan::Curve,
        /// The PIN (moved, wiped with the job).
        pin: Zeroizing<Vec<u8>>,
    },
}

impl core::fmt::Debug for YkJob {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(self.name())
    }
}

impl YkJob {
    /// Static name for logs.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Preview { .. } => "YkPreview",
            Self::Generate { .. } => "YkGenerate",
            Self::Challenge => "YkChallenge",
            Self::ConfirmWords { .. } => "YkConfirmWords",
            Self::Enrol { .. } => "YkEnrol",
            Self::Occupied { .. } => "YkOccupied",
            Self::Check { .. } => "YkCheck",
            Self::ChangePin { .. } => "YkChangePin",
            Self::Identify => "YkIdentify",
            Self::ProbeManagement { .. } => "YkProbeManagement",
            Self::Counters(_) => "YkCounters",
            Self::ProtectManagementKey { .. } => "YkProtectManagementKey",
            Self::SetPins { .. } => "YkSetPins",
            Self::Remove { .. } => "YkRemove",
            Self::Discard => "YkDiscard",
            Self::Manage(job) => job.name(),
            Self::Scan => "YkScan",
            Self::HoldConnectPassword { .. } => "YkHoldConnectPassword",
            Self::Connect { .. } => "YkConnect",
            Self::ConnectVerify { .. } => "YkConnectVerify",
        }
    }
}

/// Whose PIN counters [`YkJob::Counters`] reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CounterTarget {
    /// Card `serial` (W12 of a card action).
    Card(u32),
    /// The inserted card holding this key (the W11 card step).
    Key(KeyRole),
}

/// The confirmation screen's facts (spec/10 §7.2): no card was contacted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YkPreview {
    /// Every planned slot with its path, derived public key and addresses.
    pub lines: Vec<PreviewLine>,
    /// The entered words are one of this vault's recovery phrases (spec/10 §7.1-2): with the
    /// same passphrase, or (`words_only`) with another one.
    pub same_as_vault: bool,
    /// The words are this vault's but the passphrase differs: only the passphrase keeps the
    /// card's keys apart from this PC (T-YK-SAME-WORDS).
    pub words_only: bool,
    /// The plan checks that need no card (`plan::validate_before_card`).
    pub plan: Result<(), PlanError>,
}

/// What a wizard job produced.
#[derive(Debug)]
pub enum YkOutcome {
    /// `Preview` finished.
    Preview(Result<YkPreview, YubiKeyJobError>),
    /// `Generate` finished: the new words (W08) and their EVM account-0 address.
    Words(Result<(SecretString, Address), YubiKeyJobError>),
    /// `Challenge` finished.
    Challenge(Result<[u8; BACKUP_WORDS], YubiKeyJobError>),
    /// `ConfirmWords` finished (`Ok(false)` = wrong answers: ask again with new positions).
    WordsConfirmed(Result<bool, YubiKeyJobError>),
    /// `Check` finished: one result per recorded slot.
    Checked(u32, Result<Vec<Result<(), CardError>>, CardJobError>),
    /// `ChangePin` finished.
    PinChanged(u32, PinTarget, Result<(), CardJobError>),
    /// `Occupied` of card `serial` finished.
    Occupied(
        u32,
        Result<Vec<yw_core::yubikey::enrol::Occupant>, CardJobError>,
    ),
    /// `Identify` finished.
    Identified(Result<CardFacts, CardJobError>),
    /// `ProbeManagement` finished.
    Management(Result<ManagementState, CardJobError>),
    /// `Counters` finished.
    Counters(CounterTarget, Result<PinCounters, CardJobError>),
    /// `ProtectManagementKey` finished.
    ManagementProtected(u32, Result<(), CardJobError>),
    /// `SetPins` finished.
    PinsSet(u32, Result<PinReport, CardJobError>),
    /// `Remove` finished.
    Removed(Result<RecordId, VaultError>),
    /// `Remove` was refused before the password check: the record holds the last key of an
    /// account whose transaction may still confirm (nothing removed, spec/10 §15).
    RemoveBusy(RecordId),
    /// `Discard` finished.
    Discarded,
    /// A card action finished.
    Manage(manage::ManageOutcome),
    /// `Scan` finished.
    Scanned(Result<yw_core::yubikey::connect::CardScan, CardJobError>),
    /// `ConnectVerify` finished.
    ConnectVerified(Result<(), CardJobError>),
}

/// What an enrolled card key is used for — its account — compared before and after a card
/// change (spec/10 §15).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardUse {
    /// The EVM account with this address.
    Evm(Address),
    /// A Bitcoin single-address account: network, key, address type.
    Btc(
        yw_core::btc::BtcNetwork,
        yw_core::btc::account::HwBtcKey,
        yw_core::btc::ScriptType,
    ),
    /// The Solana account of this index.
    Sol(yw_core::bip32::path::AccountIndex),
    /// The Zcash address of this network and index.
    Zec(yw_core::zec::ZecNetwork, u32),
}

/// The account uses of every slot of `records` (a key held by several cards is listed once per
/// card; only membership matters).
fn card_uses(records: &[HwKeyRecord]) -> Vec<CardUse> {
    use yw_core::btc::account::HwBtcKey;
    let mut uses = Vec::new();
    for slot in records.iter().flat_map(|record| &record.slots) {
        match slot.role {
            KeyRole::Evm { index, btc } => {
                if let Ok(address) = yw_core::yubikey::plan::evm_address(&slot.public) {
                    uses.push(CardUse::Evm(address));
                }
                if let Some(shared) = btc {
                    uses.push(CardUse::Btc(
                        shared.network,
                        HwBtcKey::Evm(index.get()),
                        shared.script,
                    ));
                }
            }
            KeyRole::Btc {
                network,
                script,
                index,
            } => uses.push(CardUse::Btc(network, HwBtcKey::Address(index), script)),
            KeyRole::Sol { index } => uses.push(CardUse::Sol(index)),
            KeyRole::Zec { network, index } => uses.push(CardUse::Zec(network, index)),
        }
    }
    uses
}

/// The recovery words of an enrolment held between the confirmation and the card.
pub(super) struct PendingEnrol {
    seed: SecretBytes<64>,
    /// The words (whatever the passphrase) are one of the vault's recovery phrases, checked
    /// when they were entered (`Vault::holds_words`).
    same_words: bool,
    /// A new `YubiKey` wallet's words (kept for the backup confirmation).
    fresh: Option<Mnemonic>,
    challenge: Option<[u8; BACKUP_WORDS]>,
    /// After a wrong W10 answer: the positions asked again (spec/04 §2.3, like the vault's).
    retry: Option<[u8; BACKUP_WORDS]>,
    /// The new words were confirmed (W10).
    confirmed: bool,
}

fn job_key(error: KeyError) -> YubiKeyJobError {
    YubiKeyJobError::Key(error)
}

/// The default meta of a new `YubiKey` wallet: no derived account, the slot map's accounts
/// (`hw_accounts`, Bitcoin `key.yubikey` accounts), the first of each selected, the tab of the
/// first key.
fn write_yubikey_meta(vault: &mut Vault, lang: yw_core::lang::Lang) -> Result<(), VaultError> {
    let mut document = Meta::key_only();
    reconcile_hardware(&mut document, vault, lang)?;
    if let Some(first) = document.hw_accounts.evm.first() {
        document.prefs.evm_account = EvmAccountPref::Hardware(first.index);
    }
    document.hw_accounts.sol_selected = document
        .hw_accounts
        .sol
        .first()
        .map(|account| account.index);
    document.btc_accounts.selected = document
        .btc_accounts
        .accounts
        .first()
        .map(yw_core::btc::BtcMeta::id);
    document.prefs.tab = if !document.hw_accounts.evm.is_empty() {
        Tab::Evm
    } else if document.btc_accounts.accounts.is_empty() {
        Tab::Sol
    } else {
        Tab::Btc
    };
    if let Err(error) = vault.save_sidecar(FileKind::Meta, &document.to_json()) {
        logging::warn(
            "key",
            "meta.write_failed",
            &[("code", Field::Code(crate::errors::vault_code(error)))],
        );
    }
    Ok(())
}

impl KeyWorker {
    /// Runs one wizard job.
    #[expect(clippy::too_many_lines, reason = "one arm per wizard job")]
    pub(super) fn yubikey_job(&mut self, job: YkJob) -> KeyOutcome {
        match job {
            YkJob::Preview { mnemonic, slots } => {
                KeyOutcome::YubiKey(YkOutcome::Preview(self.yk_preview(mnemonic, &slots)))
            }
            YkJob::Generate { password } => {
                KeyOutcome::YubiKey(YkOutcome::Words(self.yk_generate(password)))
            }
            YkJob::Challenge => KeyOutcome::YubiKey(YkOutcome::Challenge(self.yk_challenge())),
            YkJob::ConfirmWords { words } => {
                KeyOutcome::YubiKey(YkOutcome::WordsConfirmed(self.yk_confirm_words(&words)))
            }
            YkJob::Enrol {
                serial,
                slots,
                admin_pin,
                management_key,
                piv_pin,
                adopt,
                admin_last_try,
                piv_last_try,
                overwrite,
            } => KeyOutcome::YubiKeyEnrolled(self.yk_enrol(
                serial,
                &slots,
                &crate::yubikey::EnrolSecrets {
                    admin_pin: &admin_pin,
                    management_key: &management_key,
                    piv_pin: &piv_pin,
                    admin_last_try,
                    piv_last_try,
                    overwrite,
                },
                adopt,
            )),
            YkJob::Occupied { serial, slots } => {
                // The records the card job checks against (none for a new YubiKey wallet).
                let records = match (self.vault.as_ref(), self.pending_enrol.as_ref()) {
                    (Some(vault), Some(pending))
                        if pending.fresh.is_none() && vault.status() != VaultStatus::NoVault =>
                    {
                        Self::hardware_records(vault).unwrap_or_default()
                    }
                    _ => Vec::new(),
                };
                let result = match self.pending_enrol.as_ref() {
                    Some(pending) => crate::yubikey::occupied_serial(
                        self.cards.as_mut(),
                        serial,
                        pending.seed.expose(),
                        &slots,
                        &records,
                    ),
                    None => Err(CardJobError::Card(CardError::Internal)),
                };
                KeyOutcome::YubiKey(YkOutcome::Occupied(serial, result))
            }
            YkJob::Check { serial } => {
                let result = self
                    .vault
                    .as_ref()
                    .and_then(|vault| Self::hardware_records(vault).ok())
                    .and_then(|records| records.into_iter().find(|record| record.serial == serial))
                    .map_or(Err(CardJobError::Card(CardError::NotFound)), |record| {
                        crate::yubikey::check_record(self.cards.as_mut(), &record)
                    });
                KeyOutcome::YubiKey(YkOutcome::Checked(serial, result))
            }
            YkJob::ChangePin {
                serial,
                target,
                old,
                new,
                last_try,
            } => {
                let result = crate::yubikey::change_card_pin(
                    self.cards.as_mut(),
                    serial,
                    target,
                    (&old, &new),
                    last_try,
                );
                logging::info(
                    "key",
                    "yubikey.pin_change",
                    &[("ok", Field::Word(if result.is_ok() { "yes" } else { "no" }))],
                );
                KeyOutcome::YubiKey(YkOutcome::PinChanged(serial, target, result))
            }
            YkJob::Identify => KeyOutcome::YubiKey(YkOutcome::Identified(
                crate::yubikey::single_card(self.cards.as_mut()),
            )),
            YkJob::ProbeManagement { serial } => KeyOutcome::YubiKey(YkOutcome::Management(
                crate::yubikey::probe_management(self.cards.as_mut(), serial),
            )),
            YkJob::Counters(target) => {
                KeyOutcome::YubiKey(YkOutcome::Counters(target, self.yk_counters(target)))
            }
            YkJob::ProtectManagementKey {
                serial,
                pin,
                last_try,
            } => {
                let result = crate::yubikey::protect_management_key(
                    self.cards.as_mut(),
                    serial,
                    (&pin, last_try),
                );
                logging::info(
                    "key",
                    "yubikey.management_key_protect",
                    &[("ok", Field::Word(if result.is_ok() { "yes" } else { "no" }))],
                );
                KeyOutcome::YubiKey(YkOutcome::ManagementProtected(serial, result))
            }
            YkJob::SetPins {
                serial,
                current,
                new,
                last_tries,
            } => KeyOutcome::YubiKey(YkOutcome::PinsSet(
                serial,
                self.yk_set_pins(serial, (&current, &new), last_tries),
            )),
            YkJob::Remove {
                password: bytes,
                id,
            } => {
                // Whatever the UI showed: refused before the password like an imported key.
                if self.yk_keys_busy(id, None) {
                    logging::info("key", "yubikey.remove_busy", &[]);
                    return KeyOutcome::YubiKey(YkOutcome::RemoveBusy(id));
                }
                KeyOutcome::YubiKey(YkOutcome::Removed((|| {
                    let password = password(&bytes).map_err(|_| VaultError::UnlockFailed)?;
                    let _kdf = self.kdf(KdfRuns::One)?;
                    self.vault()?.remove_hardware_key(&password, id)?;
                    logging::info("key", "yubikey.removed", &[]);
                    Ok(id)
                })()))
            }
            YkJob::Discard => {
                self.yk_wipe();
                KeyOutcome::YubiKey(YkOutcome::Discarded)
            }
            YkJob::Manage(job) => KeyOutcome::YubiKey(YkOutcome::Manage(self.yubikey_manage(job))),
            YkJob::Scan => KeyOutcome::YubiKey(YkOutcome::Scanned(crate::yubikey::scan_single(
                self.cards.as_mut(),
            ))),
            YkJob::HoldConnectPassword { password } => {
                self.connect_password = Some(password);
                KeyOutcome::YubiKey(YkOutcome::Discarded)
            }
            YkJob::Connect {
                serial,
                choices,
                expected,
            } => KeyOutcome::YubiKeyEnrolled(self.yk_connect(serial, &choices, &expected)),
            YkJob::ConnectVerify { serial, curve, pin } => {
                let result =
                    crate::yubikey::verify_card_pin(self.cards.as_mut(), serial, curve, &pin);
                logging::info(
                    "key",
                    "yubikey.connect_pin",
                    &[("ok", Field::Word(if result.is_ok() { "yes" } else { "no" }))],
                );
                KeyOutcome::YubiKey(YkOutcome::ConnectVerified(result))
            }
        }
    }

    /// Whether changing the card record `id` to `after` (`None`: removed) takes away the last
    /// key of an account whose transaction may still confirm (spec/10 §15, the rule of an
    /// imported key or an added recovery phrase): tracking, fee bumps, speed-up and the abandon
    /// rule still need that account, which the next meta reconcile would drop. `false` without
    /// a vault (the job reports that itself).
    pub(super) fn yk_keys_busy(&mut self, id: RecordId, after: Option<&HwKeyRecord>) -> bool {
        let Some(vault) = self.vault.as_ref() else {
            return false;
        };
        let Ok(cards) = vault.hardware_keys() else {
            return true;
        };
        let before: Vec<HwKeyRecord> = cards.iter().map(|card| card.record.clone()).collect();
        let mut rest: Vec<HwKeyRecord> = cards
            .into_iter()
            .filter(|card| card.id != id)
            .map(|card| card.record)
            .collect();
        rest.extend(after.cloned());
        let kept = card_uses(&rest);
        let lost: Vec<CardUse> = card_uses(&before)
            .into_iter()
            .filter(|card_use| !kept.contains(card_use))
            .collect();
        !lost.is_empty()
            && self
                .journal
                .hardware_busy(vault, &lost, now_unix(&*self.clock))
    }

    /// `Counters`: the PIN tries left of card `serial` or of the inserted card holding a key.
    /// When only another card answered for a key (`WrongCard`), the one connected card's
    /// counters come back instead, so W11 can name that card (read-only: identify and the
    /// counters, nothing verified; 2026-11-10).
    fn yk_counters(&mut self, target: CounterTarget) -> Result<PinCounters, CardJobError> {
        match target {
            CounterTarget::Card(serial) => crate::yubikey::counters_of(self.cards.as_mut(), serial),
            CounterTarget::Key(role) => {
                let records = self
                    .vault
                    .as_ref()
                    .and_then(|vault| Self::hardware_records(vault).ok())
                    .ok_or(CardJobError::Card(CardError::NotFound))?;
                match crate::yubikey::counters_for_role(self.cards.as_mut(), &records, role) {
                    Err(error @ CardJobError::Card(CardError::WrongCard)) => {
                        crate::yubikey::single_card(self.cards.as_mut())
                            .map(|facts| facts.counters)
                            .map_err(|_| error)
                    }
                    other => other,
                }
            }
        }
    }

    /// Wipes everything a wizard held (also on lock).
    pub(super) fn yk_wipe(&mut self) {
        if self
            .pending_enrol
            .as_ref()
            .is_some_and(|pending| pending.fresh.is_some())
        {
            self.pending_password = None;
        }
        self.pending_enrol = None;
        self.connect_password = None;
    }

    /// `SetPins`: the card is identified with its record's applets (both when unknown).
    fn yk_set_pins(
        &mut self,
        serial: u32,
        values: (&[u8], &[u8]),
        last_tries: LastTries,
    ) -> Result<PinReport, CardJobError> {
        use yw_core::yubikey::plan::Curve;
        let applets = self
            .vault
            .as_ref()
            .and_then(|vault| Self::hardware_records(vault).ok())
            .and_then(|records| records.into_iter().find(|record| record.serial == serial))
            .map_or((true, true), |record| {
                let has = |curve| record.slots.iter().any(|slot| slot.role.curve() == curve);
                (has(Curve::Secp256k1), has(Curve::Ed25519))
            });
        let result =
            crate::yubikey::set_pins(self.cards.as_mut(), serial, applets, values, last_tries);
        logging::info(
            "key",
            "yubikey.set_pins",
            &[(
                "ok",
                Field::Word(match &result {
                    Ok(report) if report.failed.is_none() => "yes",
                    Ok(_) => "partial",
                    Err(_) => "no",
                }),
            )],
        );
        result
    }

    /// Parses entered recovery words (+ passphrase) and holds their seed for the next card job
    /// (the words themselves are wiped when this returns).
    pub(super) fn yk_hold_words(
        &mut self,
        (phrase, extra): EnteredWords,
    ) -> Result<(), YubiKeyJobError> {
        let parsed = Mnemonic::parse(ascii(&phrase).map_err(job_key)?).map_err(job_key)?;
        let passphrase = match extra.as_deref() {
            Some(bytes) => passphrase(bytes).map_err(job_key)?,
            None => Bip39Passphrase::empty(),
        };
        let seed = parsed.to_seed(&passphrase).map_err(job_key)?;
        // The same words with another passphrase are still this PC's words (spec/10 §7.1-2).
        let same_words = self.vault.as_ref().is_some_and(|vault| {
            vault.status() != VaultStatus::NoVault && vault.holds_words(&parsed).unwrap_or(false)
        });
        self.pending_enrol = Some(PendingEnrol {
            seed,
            same_words,
            fresh: None,
            challenge: None,
            retry: None,
            confirmed: false,
        });
        Ok(())
    }

    fn yk_preview(
        &mut self,
        mnemonic: Option<EnteredWords>,
        slots: &[PlannedSlot],
    ) -> Result<YkPreview, YubiKeyJobError> {
        if let Some(words) = mnemonic {
            self.yk_hold_words(words)?;
        }
        let pending = self
            .pending_enrol
            .as_ref()
            .ok_or(YubiKeyJobError::Vault(VaultError::InvalidState))?;
        let seed = pending.seed.expose();
        let lines = yw_core::yubikey::enrol::preview_seed(seed, slots)
            .map_err(|error| YubiKeyJobError::Card(CardJobError::Enrol(error)))?;
        let (fingerprint, evm0) = yw_core::yubikey::enrol::seed_identity(seed)
            .map_err(|error| YubiKeyJobError::Card(CardJobError::Enrol(error)))?;
        let same_words = pending.same_words;
        let (records, same_seed) = match self.vault.as_ref() {
            Some(vault) if vault.status() != VaultStatus::NoVault => {
                let records = Self::hardware_records(vault).map_err(YubiKeyJobError::Vault)?;
                (records, Self::vault_holds_evm0(vault, evm0))
            }
            _ => (Vec::new(), false),
        };
        Ok(YkPreview {
            lines,
            same_as_vault: same_seed || same_words,
            words_only: same_words && !same_seed,
            plan: yw_core::yubikey::plan::validate_before_card(&records, fingerprint, slots),
        })
    }

    /// Whether the held words (whatever their passphrase) are one of the vault's recovery
    /// phrases (checked when they were entered).
    pub(super) fn yk_held_same_words(&self) -> bool {
        self.pending_enrol
            .as_ref()
            .is_some_and(|pending| pending.same_words)
    }

    /// Whether account 0 (`m/44'/60'/0'/0/0`, with its own passphrase) of ANY recovery phrase of
    /// the vault — the primary one or an added one — is `evm0`: the entered words are then on
    /// this PC too (T-YK-SAME).
    fn vault_holds_evm0(vault: &Vault, evm0: Address) -> bool {
        use yw_core::bip32::path::AccountIndex;
        use yw_core::vault::EvmKeySource;
        vault.mnemonics().is_ok_and(|infos| {
            infos.iter().any(|info| {
                let source = if info.primary {
                    EvmKeySource::Derived(AccountIndex::ZERO)
                } else {
                    EvmKeySource::Mnemonic(info.id, AccountIndex::ZERO)
                };
                vault
                    .evm_address(source)
                    .is_ok_and(|address| address == evm0)
            })
        })
    }

    fn yk_generate(
        &mut self,
        password: Zeroizing<Vec<u8>>,
    ) -> Result<(SecretString, Address), YubiKeyJobError> {
        let vault = self
            .vault
            .as_ref()
            .ok_or(YubiKeyJobError::Vault(VaultError::InvalidState))?;
        if vault.status() != VaultStatus::NoVault {
            return Err(YubiKeyJobError::Vault(VaultError::InvalidState));
        }
        let mnemonic = Mnemonic::generate().map_err(job_key)?;
        let seed = mnemonic
            .to_seed(&Bip39Passphrase::empty())
            .map_err(job_key)?;
        let (_, evm0) = yw_core::yubikey::enrol::seed_identity(seed.expose())
            .map_err(|error| YubiKeyJobError::Card(CardJobError::Enrol(error)))?;
        let phrase = mnemonic.phrase().map_err(job_key)?;
        self.pending_password = Some(password);
        self.pending_enrol = Some(PendingEnrol {
            seed,
            same_words: false,
            fresh: Some(mnemonic),
            challenge: None,
            retry: None,
            confirmed: false,
        });
        logging::info("key", "yubikey.wallet_words", &[]);
        Ok((phrase, evm0))
    }

    fn yk_challenge(&mut self) -> Result<[u8; BACKUP_WORDS], YubiKeyJobError> {
        let pending = self
            .pending_enrol
            .as_mut()
            .ok_or(YubiKeyJobError::Vault(VaultError::InvalidState))?;
        let mnemonic = pending
            .fresh
            .as_ref()
            .ok_or(YubiKeyJobError::Vault(VaultError::InvalidState))?;
        let positions = match pending.retry {
            Some(positions) => positions,
            None => mnemonic.backup_positions().map_err(job_key)?,
        };
        pending.challenge = Some(positions);
        Ok(positions)
    }

    fn yk_confirm_words(
        &mut self,
        words: &[Zeroizing<Vec<u8>>; BACKUP_WORDS],
    ) -> Result<bool, YubiKeyJobError> {
        let pending = self
            .pending_enrol
            .as_mut()
            .ok_or(YubiKeyJobError::Vault(VaultError::InvalidState))?;
        let positions = pending
            .challenge
            .take()
            .ok_or(YubiKeyJobError::Vault(VaultError::ChallengeStale))?;
        let mnemonic = pending
            .fresh
            .as_ref()
            .ok_or(YubiKeyJobError::Vault(VaultError::InvalidState))?;
        let text = |index: usize| {
            words
                .get(index)
                .and_then(|word| core::str::from_utf8(word).ok())
                .unwrap_or("")
        };
        let matched = mnemonic
            .backup_words_match(positions, [text(0), text(1), text(2), text(3)])
            .map_err(job_key)?;
        pending.confirmed |= matched;
        pending.retry = (!matched).then_some(positions);
        logging::info(
            "key",
            "yubikey.wallet_backup",
            &[("ok", Field::Word(if matched { "yes" } else { "no" }))],
        );
        Ok(matched)
    }

    fn yk_enrol(
        &mut self,
        serial: u32,
        slots: &[PlannedSlot],
        secrets: &crate::yubikey::EnrolSecrets<'_>,
        adopt: bool,
    ) -> Result<(RecordId, yw_core::yubikey::enrol::Enrolled), YubiKeyJobError> {
        let pending = self
            .pending_enrol
            .as_ref()
            .ok_or(YubiKeyJobError::Vault(VaultError::InvalidState))?;
        let fresh = pending.fresh.is_some();
        if fresh && !pending.confirmed {
            return Err(YubiKeyJobError::Vault(VaultError::BackupNotConfirmed));
        }
        let vault = self
            .vault
            .as_ref()
            .ok_or(YubiKeyJobError::Vault(VaultError::InvalidState))?;
        let records = if fresh {
            Vec::new()
        } else {
            Self::hardware_records(vault).map_err(YubiKeyJobError::Vault)?
        };
        let seed = pending.seed.expose();
        let enrolled = if adopt {
            crate::yubikey::adopt_card_serial(self.cards.as_mut(), serial, seed, slots, &records)
        } else {
            crate::yubikey::enrol_card_serial(
                self.cards.as_mut(),
                serial,
                seed,
                slots,
                &records,
                secrets,
            )
        }
        .map_err(YubiKeyJobError::Card)?;
        let id = if fresh {
            let held = self
                .pending_password
                .as_ref()
                .ok_or(YubiKeyJobError::Vault(VaultError::InvalidState))?;
            let password = password(held).map_err(YubiKeyJobError::Vault)?;
            let slot = self.platform.new_slot().map_err(YubiKeyJobError::Vault)?;
            let lang = self.lang;
            let now = now_unix(&*self.clock);
            let kdf = self.kdf(KdfRuns::One).map_err(YubiKeyJobError::Vault)?;
            let vault = self.vault().map_err(YubiKeyJobError::Vault)?;
            let created = vault.create_with_hardware(&password, enrolled.record.clone(), slot, now);
            drop(kdf);
            let id = created.map_err(YubiKeyJobError::Vault)?;
            write_yubikey_meta(vault, lang).map_err(YubiKeyJobError::Vault)?;
            // The wallet exists: the password is not needed again. The words stay held for a
            // backup YubiKey until the wizard ends (`Discard`) or the wallet locks.
            self.pending_password = None;
            if let Some(pending) = self.pending_enrol.as_mut() {
                pending.fresh = None;
            }
            logging::info("key", "yubikey.wallet_created", &[]);
            id
        } else {
            let now = now_unix(&*self.clock);
            self.vault()
                .map_err(YubiKeyJobError::Vault)?
                .add_hardware_key(enrolled.record.clone(), now)
                .map_err(YubiKeyJobError::Vault)?
        };
        logging::info(
            "key",
            if adopt {
                "yubikey.adopted"
            } else {
                "yubikey.enrolled"
            },
            &[(
                "slots",
                Field::Num(u64::try_from(enrolled.record.slots.len()).unwrap_or(0)),
            )],
        );
        Ok((id, enrolled))
    }
}
