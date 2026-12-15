//! Fingerprint unlock in the key worker (spec/15 §6.1–§6.3, spec/02 §5.6; 2026-12-04 A5-4).
//!
//! The platform ([`BioPlatform`], Android only; Windows has none and nothing here runs there)
//! keeps `bio.ywb`, the Keystore key `yw.bio.v1` and the system fingerprint prompt. The worker
//! never waits for a person: [`BioPlatform::prompt`] starts a prompt and returns at once, and the
//! platform hands the answer back later as the job [`BioJob::Answer`] of the ticket it was asked
//! for (pushed onto the key queue with the epoch of the job that asked). A lock clears the
//! ticket and cancels the prompt, so a late answer finds no ticket and is dropped (its bio key
//! wiped); the vault's own lock epoch refuses a `BioDek` from before a lock as well (spec/02
//! §5.6, §7.2).
//!
//! The rules (spec/15 §6.2–§6.3):
//! - Turning it on ([`BioJob::Arm`]): the password is checked first (Argon2 once), any old file
//!   and key are deleted, a fresh bio key is made here and sent to the platform's prompt, which
//!   makes a new `yw.bio.v1` and wraps the bio key with it after a fingerprint; then
//!   `Vault::seal_bio` checks the password again (Argon2 once) and seals the DEK with the record
//!   of this password check. Any failure deletes the key and the file.
//! - Unlocking ([`BioJob::Unlock`]): the record is read before any prompt
//!   (`vault::bio::password_due_hint`); a reboot, 72 hours or a clock that went back ask for the
//!   password with no prompt. After the fingerprint, `Vault::open_bio` and
//!   `Vault::unlock_with_dek` run in this one job. A file that does not open, a stale file, a
//!   refused record, a DEK that opens nothing, an invalid or missing key: the file and the key
//!   are deleted and the password is asked. A prompt that ended ("back": cancel, error 5/10, the
//!   device locked) or was blocked (lockout and every other error) keeps them.
//! - A password unlock refreshes the record once, with the boot facts read at that check
//!   ([`KeyWorker::bio_after_password`]); a fingerprint unlock never does.
//! - Turning it off ([`BioJob::Disable`]) with the password, a password change (before the
//!   rotation starts; it is refused when the delete fails) and the reset delete the file and the
//!   key. A meta that says off while a file is there deletes them too (the wallet asks with
//!   [`BioJob::Disable`] and no password).
//!
//! Fingerprint approval (spec/15 §6.4; 2026-12-04 A5-5): the Keystore key `yw.confirm.v1`
//! (HMAC-SHA256, per-use `BIOMETRIC_STRONG`, invalidated by enrolment, unlocked device required)
//! wraps nothing. [`BioJob::Confirm`] runs right before an approval's `consume`: the meta's
//! three-state switch, the key's state and `bio.ywb` decide first ([`confirm_gate`]); only an
//! "on" with its key starts a prompt ([`BioPrompt::Confirm`]) whose success is the MAC over that
//! approval's digest computed with a fresh operation ([`BioReply::Confirmed`]). Everything else
//! that is not "off" ends blocked or unknown, never in a consume (the wallet decides what to show
//! and binds the answer to the window, digest and view it asked for). Turning it on makes a new
//! key after the password ([`BioJob::ConfirmOn`], or with [`BioJob::Arm`]'s `confirm`); turning it
//! off checks the password ([`BioJob::ConfirmOff`]), the wallet writes "off", then
//! [`BioJob::ConfirmDelete`] deletes the key (a death in between reads as "unknown").

use core::fmt;
use std::path::Path;

use yw_core::error::{StorageError, VaultError};
use yw_core::secret::Zeroizing;
use yw_core::vault::bio::{self, BioError};
pub use yw_core::vault::bio::{BioKey, BootFacts, PasswordDue, WRAPPED_KEY_LEN};
use yw_core::vault::{Vault, VaultStatus};

use super::mnemonics::MnOutcome;
use super::platform::KdfRuns;
use super::{KeyWorker, password};
use crate::events::KeyOutcome;
use crate::logging::{self, Field};
use crate::meta::BioConfirm;

/// The length of an approval digest a confirmation prompt is bound to (spec/03 §11.4).
pub const DIGEST_LEN: usize = 32;

/// The prompt's texts, from the engine's catalogue in the app language (Java holds no fixed text,
/// spec/15 §3.3). Not secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BioTexts {
    /// The prompt's title.
    pub title: String,
    /// The line under it.
    pub subtitle: String,
    /// The one negative button (`취소`).
    pub cancel: String,
}

/// What the platform can do now (spec/15 §6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BioStatus {
    /// A strong (Class 3) fingerprint is enrolled on a measured Android version and the boot
    /// identity reads; `key`: the Keystore key `yw.bio.v1` exists.
    Ready {
        /// The key exists.
        key: bool,
    },
    /// No strong fingerprint is enrolled.
    NotEnrolled,
    /// Not on this device: an unmeasured Android version, no strong sensor, no boot identity, an
    /// unanswered question (fail closed).
    Unsupported,
}

/// `bio.ywb` as read.
pub enum BioRead {
    /// No file.
    Absent,
    /// The file is no envelope of its kind (its inner bytes are not given).
    Damaged,
    /// The inner bytes (wiped on drop).
    Bytes(Zeroizing<Vec<u8>>),
}

impl fmt::Debug for BioRead {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Absent => "Absent",
            Self::Damaged => "Damaged",
            Self::Bytes(_) => "Bytes(..)",
        })
    }
}

/// A prompt the platform starts (spec/15 §6.2, §3.2).
#[derive(Debug)]
pub enum BioPrompt<'a> {
    /// Make a new `yw.bio.v1` and, after a fingerprint, wrap `key` with it (the one time the bio
    /// key goes to the platform, spec/15 §3.2).
    Seal {
        /// The fresh bio key.
        key: &'a BioKey,
        /// The prompt's texts.
        texts: &'a BioTexts,
    },
    /// After a fingerprint, unwrap `wrapped` with `yw.bio.v1`.
    Open {
        /// The wrapped bio key of `bio.ywb`.
        wrapped: &'a [u8; WRAPPED_KEY_LEN],
        /// The prompt's texts.
        texts: &'a BioTexts,
    },
    /// Fingerprint approval (2026-12-04 A5-5, spec/15 §6.4): after a fingerprint, the MAC of
    /// `digest` with a fresh `yw.confirm.v1` operation (the MAC itself is not used).
    Confirm {
        /// The approval digest the prompt is for.
        digest: &'a [u8; DIGEST_LEN],
        /// The prompt's texts.
        texts: &'a BioTexts,
    },
}

/// What the Keystore says of `yw.confirm.v1` (2026-12-04 A5-5, spec/15 §6.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmKey {
    /// No such key.
    Absent,
    /// The key is there and its operation can be set up.
    Present,
    /// The key is there but permanently invalidated (a finger added, every finger removed).
    Invalid,
    /// The Keystore did not answer (fail closed: never read as absent).
    Unknown,
    /// The key is there but its operation could not be set up while the device is locked
    /// (`setUnlockedDeviceRequired`; 2026-12-04 A5-5 review): for "on" the approval goes back
    /// (spec/15 §6.4 decided (2) (가), like `Device locked` at the prompt), never blocked; the
    /// screen-off lock then rejects it. A present key otherwise.
    Locked,
}

/// Why a fingerprint approval is blocked (spec/15 §6.4 (나); the password turns it off or makes
/// the key again).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmBlock {
    /// `yw.confirm.v1` is missing or invalidated.
    KeyLost,
    /// The prompt failed: a lockout that arrived, another error, a success that was no
    /// fingerprint or whose operation failed, a key of a refused level, no answer in time.
    Failed,
    /// The device cannot ask now (an unmeasured version, no strong fingerprint, no answer).
    Unavailable,
}

/// How a fingerprint approval ended (spec/15 §6.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmEnd {
    /// Off (or never on, with nothing of it left): the approval goes on as without it.
    Skip,
    /// A strong fingerprint and the MAC over the digest asked for.
    Confirmed,
    /// (가) back to the approval window, the arm delay again (the negative button, error 5 or
    /// 10, the device locked).
    Back,
    /// (나) blocked.
    Blocked(ConfirmBlock),
    /// The switch is not known (spec/15 §6.4 (ㄱ)–(ㄹ)): blocked like "on"; the meta gets
    /// "unknown" when `write`.
    Unknown {
        /// The evidence is on the device (a key or `bio.ywb` without a value): write it down.
        write: bool,
    },
}

/// What fingerprint approval does before any prompt (2026-12-04 A5-5, spec/15 §6.4; pure,
/// table-tested): `None` starts the prompt (on, with its key), anything else ends here. `file`:
/// `bio.ywb` exists (`None`: it could not be read).
#[must_use]
pub const fn confirm_gate(
    state: BioConfirm,
    key: ConfirmKey,
    file: Option<bool>,
) -> Option<ConfirmEnd> {
    Some(match (state, key) {
        (BioConfirm::On, ConfirmKey::Present) => return None,
        (BioConfirm::On, ConfirmKey::Absent | ConfirmKey::Invalid) => {
            ConfirmEnd::Blocked(ConfirmBlock::KeyLost)
        }
        (BioConfirm::On, ConfirmKey::Unknown) => ConfirmEnd::Blocked(ConfirmBlock::Unavailable),
        // 2026-12-04 (A5-5 review): the device locked while the status was read (an approve
        // pressed as the screen goes off): back, not blocked (before: read as unknown, which wrote
        // "unknown" and asked the password after a restart).
        (BioConfirm::On, ConfirmKey::Locked) => ConfirmEnd::Back,
        (BioConfirm::Unknown, _) => ConfirmEnd::Unknown { write: false },
        // (ㄱ) no value or "off", but the key is there.
        (
            BioConfirm::Off | BioConfirm::Never,
            ConfirmKey::Present | ConfirmKey::Invalid | ConfirmKey::Locked,
        ) => ConfirmEnd::Unknown { write: true },
        (BioConfirm::Off | BioConfirm::Never, ConfirmKey::Unknown) => {
            ConfirmEnd::Unknown { write: false }
        }
        (BioConfirm::Off, ConfirmKey::Absent) => ConfirmEnd::Skip,
        // (ㄴ) no value, but `bio.ywb` is there; all three absent is "never on".
        (BioConfirm::Never, ConfirmKey::Absent) => match file {
            Some(false) => ConfirmEnd::Skip,
            Some(true) => ConfirmEnd::Unknown { write: true },
            None => ConfirmEnd::Unknown { write: false },
        },
    })
}

/// Where the Keystore made `yw.bio.v1` (spec/15 §6.1 (3)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyLevel {
    /// A software Keystore (an emulator): only a test build takes it.
    Software,
    /// The trusted environment.
    Tee,
    /// `StrongBox`.
    StrongBox,
    /// Not known (fail closed outside a test build).
    Unknown,
}

/// A prompt's answer.
pub enum BioReply {
    /// [`BioPrompt::Seal`]: the wrapped bio key and the key's level.
    Sealed {
        /// The Keystore's `iv ‖ ct ‖ tag`.
        wrapped: [u8; WRAPPED_KEY_LEN],
        /// Where the key lives.
        level: KeyLevel,
    },
    /// [`BioPrompt::Open`]: the bio key.
    Opened(BioKey),
    /// [`BioPrompt::Confirm`]: the MAC was computed after a fingerprint (2026-12-04 A5-5); the
    /// level of `yw.confirm.v1`.
    Confirmed {
        /// Where the key lives.
        level: KeyLevel,
    },
}

impl fmt::Debug for BioReply {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sealed { level, .. } => write!(formatter, "Sealed({level:?})"),
            Self::Opened(_) => formatter.write_str("Opened(..)"),
            Self::Confirmed { level } => write!(formatter, "Confirmed({level:?})"),
        }
    }
}

/// Why a prompt gave nothing (the two branches of spec/15 §6.4 (2), plus the lost key).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BioFail {
    /// (가) back: the negative button, error 5 or 10, the device locked (-72). A lockout the
    /// app cannot see arrives so too (spec/15 §6.3).
    Back,
    /// (나) blocked: error 7 or 9 that arrived, any other error, an operation that failed after
    /// a success, a success that was not a fingerprint, no answer in time.
    Blocked,
    /// The key is invalid (a finger added or every finger removed) or missing (the PIN removed).
    KeyLost,
}

/// The fingerprint parts of a key worker's platform (Android only).
pub trait BioPlatform: Send {
    /// The boot identity and the milliseconds since boot now (`None`: unknown, so no fingerprint).
    fn boot_facts(&self) -> Option<BootFacts>;
    /// What the platform can do now.
    fn status(&self) -> BioStatus;
    /// Reads `bio.ywb` of the data folder `dir`.
    ///
    /// # Errors
    ///
    /// [`StorageError`] (a device-key failure included).
    fn read(&self, dir: &Path) -> Result<BioRead, StorageError>;
    /// Writes `bio.ywb` (`inner`, sealed by the platform) atomically.
    ///
    /// # Errors
    ///
    /// [`StorageError`].
    fn write(&self, dir: &Path, inner: &[u8]) -> Result<(), StorageError>;
    /// Deletes `bio.ywb`, then the Keystore key (each already absent is fine).
    ///
    /// # Errors
    ///
    /// [`StorageError`] when either could not be deleted.
    fn delete(&self, dir: &Path) -> Result<(), StorageError>;
    /// Starts `request` for `ticket` and returns at once (`false`: not started). Its answer comes
    /// back later as `KeyJob::Bio(BioJob::Answer)` of `ticket`, queued with `epoch`.
    fn prompt(&self, ticket: u64, epoch: u64, request: BioPrompt<'_>) -> bool;
    /// Ends the prompt of `ticket` if it is still up (its answer, if any, is dropped).
    fn cancel(&self, ticket: u64);
    /// Whether a key at `level` may be used (spec/15 §6.1 (3): the TEE or `StrongBox`; a
    /// software key only in a test build).
    fn level_ok(&self, level: KeyLevel) -> bool;
    /// What the Keystore says of `yw.confirm.v1` (2026-12-04 A5-5).
    fn confirm_key(&self) -> ConfirmKey;
    /// Makes a new `yw.confirm.v1` over any old one and returns its level.
    ///
    /// # Errors
    ///
    /// [`StorageError`] when no key was made.
    fn confirm_make(&self) -> Result<KeyLevel, StorageError>;
    /// Deletes `yw.confirm.v1` (already absent is fine).
    ///
    /// # Errors
    ///
    /// [`StorageError`] when it could not be deleted.
    fn confirm_delete(&self) -> Result<(), StorageError>;
}

/// A fingerprint job of the key worker.
pub enum BioJob {
    /// What the lock screen offers (no prompt): [`BioOutcome::Peeked`].
    Peek,
    /// Unlock with a fingerprint (`Locked` only).
    Unlock {
        /// The prompt's texts.
        texts: BioTexts,
    },
    /// Turn fingerprint unlock on: the password (W03), then the prompt.
    Arm {
        /// The wallet password.
        password: Zeroizing<Vec<u8>>,
        /// The prompt's texts.
        texts: BioTexts,
        /// Fingerprint approval is on with it by default (2026-12-04 A5-5, spec/15 §6.4): after
        /// the seal, `yw.confirm.v1` is made too ([`BioOutcome::ConfirmSet`] follows).
        confirm: bool,
    },
    /// Fingerprint approval for the approval `id` (2026-12-04 A5-5, spec/15 §6.4): the gate, then
    /// the prompt bound to `digest`; [`BioOutcome::Confirm`] or [`BioOutcome::ConfirmPrompting`].
    Confirm {
        /// The wallet's number of this ask.
        id: u64,
        /// The issued request's approval digest.
        digest: [u8; DIGEST_LEN],
        /// The meta's switch.
        state: BioConfirm,
        /// The prompt's texts.
        texts: BioTexts,
    },
    /// The ask `id` is over (its window closed, its view or digest changed): its prompt closes and
    /// its answer is dropped. Nothing for another id.
    ConfirmCancel {
        /// The wallet's number of the ask.
        id: u64,
    },
    /// Turn fingerprint approval on, or make its key again: the password (W03), then a new key.
    ConfirmOn {
        /// The wallet password.
        password: Zeroizing<Vec<u8>>,
    },
    /// Turn it off: the password only (the wallet writes "off", then asks
    /// [`Self::ConfirmDelete`]).
    ConfirmOff {
        /// The wallet password.
        password: Zeroizing<Vec<u8>>,
    },
    /// Delete `yw.confirm.v1` (after the meta says "off").
    ConfirmDelete,
    /// Turn it off: delete the file and the key; with the password when the user asked (W03),
    /// without when the meta says off and a file was left.
    Disable {
        /// The wallet password (`None`: the meta's own "off").
        password: Option<Zeroizing<Vec<u8>>>,
    },
    /// The platform's answer for `ticket` (never queued by the wallet).
    Answer {
        /// The prompt's ticket.
        ticket: u64,
        /// What it gave.
        answer: Result<BioReply, BioFail>,
    },
}

impl BioJob {
    /// Static name for logs.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Peek => "BioPeek",
            Self::Unlock { .. } => "BioUnlock",
            Self::Arm { .. } => "BioArm",
            Self::Disable { .. } => "BioDisable",
            Self::Confirm { .. } => "BioConfirm",
            Self::ConfirmCancel { .. } => "BioConfirmCancel",
            Self::ConfirmOn { .. } => "BioConfirmOn",
            Self::ConfirmOff { .. } => "BioConfirmOff",
            Self::ConfirmDelete => "BioConfirmDelete",
            Self::Answer { .. } => "BioAnswer",
        }
    }
}

impl fmt::Debug for BioJob {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

/// What the lock screen offers (spec/15 §6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BioPeek {
    /// The platform cannot (unmeasured version, no strong sensor, no boot identity).
    Unavailable,
    /// No strong fingerprint enrolled.
    NotEnrolled,
    /// Not turned on (no `bio.ywb`).
    Off,
    /// On and usable: the fingerprint button.
    Ready,
    /// On, but the password is due first (no prompt).
    Due(PasswordDue),
}

/// Why turning it on did not finish (the file and the key are gone).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BioRefusal {
    /// The password check or the vault refused (E-VLT-001 for a wrong password).
    Vault(VaultError),
    /// The platform cannot ([`BioPeek::Unavailable`] or [`BioPeek::NotEnrolled`]).
    Unavailable(BioPeek),
    /// The prompt was cancelled (nothing is on).
    Cancelled,
    /// The prompt failed, the key is not of an allowed level, or the file was not written.
    Failed,
}

/// Why a fingerprint unlock did not unlock (the password field stays, spec/15 §6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BioUnlockEnd {
    /// Back to the lock screen (cancel, error 5/10, device locked).
    Back,
    /// The prompt was blocked (lockout or another error): the password, the file is kept.
    Blocked,
    /// The password is due first (reboot, 72 hours, clock back): the file is kept.
    Due(PasswordDue),
    /// The file or the key no longer opens: both were deleted (a finger was added, every finger
    /// removed, the password changed, the file damaged).
    Dropped,
    /// Nothing to unlock with (no file, no platform), or the prompt could not start.
    Unavailable,
}

/// What a fingerprint job produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BioOutcome {
    /// [`BioJob::Peek`]: what the lock screen offers, and whether `bio.ywb` is there (`false`
    /// when the platform cannot say).
    Peeked {
        /// The offer.
        offer: BioPeek,
        /// `bio.ywb` exists.
        file: bool,
    },
    /// A prompt is up (its answer comes later).
    Prompting,
    /// Turned on, or why not.
    Enabled(Result<(), BioRefusal>),
    /// Turned off (the file and the key are gone), or why not (nothing changed).
    Disabled(Result<(), VaultError>),
    /// A fingerprint unlock ended without unlocking (an unlock is `KeyOutcome::Status`).
    UnlockEnded(BioUnlockEnd),
    /// Fingerprint approval `id` has its prompt up (2026-12-04 A5-5).
    ConfirmPrompting {
        /// The wallet's number of the ask.
        id: u64,
    },
    /// Fingerprint approval `id` ended.
    Confirm {
        /// The wallet's number of the ask.
        id: u64,
        /// How.
        end: ConfirmEnd,
    },
    /// Turning fingerprint approval on (`Ok(true)`: the key was made) or the password of turning
    /// it off (`Ok(false)`: checked), or why not (nothing changed).
    ConfirmSet(Result<bool, BioRefusal>),
    /// `yw.confirm.v1` was deleted (`false`: it could not be).
    ConfirmDeleted(bool),
    /// A password change failed after fingerprint unlock went first (its file and key deleted,
    /// or a delete that failed and refused the change): fingerprint unlock is off (2026-12-13
    /// A7-12, spec/15 §6.3, review F07). A change that succeeded says so in its own outcome.
    DroppedForPassword,
}

/// What the worker holds while a prompt is up.
pub(super) enum BioPending {
    /// Turning on: the bio key and the password for `seal_bio` (wiped on drop); `confirm`: make
    /// `yw.confirm.v1` after the seal.
    Seal {
        ticket: u64,
        key: BioKey,
        password: Zeroizing<Vec<u8>>,
        confirm: bool,
    },
    /// Unlocking.
    Open { ticket: u64 },
    /// Fingerprint approval of the wallet's ask `id`.
    Confirm { ticket: u64, id: u64 },
}

impl BioPending {
    const fn ticket(&self) -> u64 {
        match self {
            Self::Seal { ticket, .. } | Self::Open { ticket } | Self::Confirm { ticket, .. } => {
                *ticket
            }
        }
    }
}

fn one(outcome: BioOutcome) -> Vec<KeyOutcome> {
    vec![KeyOutcome::Bio(outcome)]
}

fn storage_word(error: StorageError) -> &'static str {
    crate::errors::storage_name(error)
}

/// A log word for a confirmation's end (names only, D28).
const fn confirm_word(end: ConfirmEnd) -> &'static str {
    match end {
        ConfirmEnd::Skip => "skip",
        ConfirmEnd::Confirmed => "confirmed",
        ConfirmEnd::Back => "back",
        ConfirmEnd::Blocked(ConfirmBlock::KeyLost) => "key_lost",
        ConfirmEnd::Blocked(ConfirmBlock::Failed) => "failed",
        ConfirmEnd::Blocked(ConfirmBlock::Unavailable) => "unavailable",
        ConfirmEnd::Unknown { .. } => "unknown",
    }
}

impl KeyWorker {
    /// Runs one fingerprint job (module doc).
    pub(super) fn bio_job(&mut self, job: BioJob) -> Vec<KeyOutcome> {
        match job {
            BioJob::Peek => {
                let (offer, file) = self.bio_peek();
                one(BioOutcome::Peeked { offer, file })
            }
            BioJob::Unlock { texts } => self.bio_unlock(&texts),
            BioJob::Arm {
                password,
                texts,
                confirm,
            } => self.bio_arm(password, &texts, confirm),
            BioJob::Disable { password } => one(BioOutcome::Disabled(self.bio_disable(password))),
            BioJob::Confirm {
                id,
                digest,
                state,
                texts,
            } => self.bio_confirm(id, &digest, state, &texts),
            BioJob::ConfirmCancel { id } => {
                if matches!(
                    self.bio_pending,
                    Some(BioPending::Confirm { id: pending, .. }) if pending == id
                ) {
                    self.bio_lock();
                }
                Vec::new()
            }
            BioJob::ConfirmOn { password } => {
                one(BioOutcome::ConfirmSet(self.confirm_on(&password)))
            }
            BioJob::ConfirmOff { password } => one(BioOutcome::ConfirmSet(
                self.bio_password(&password)
                    .map(|()| false)
                    .map_err(BioRefusal::Vault),
            )),
            BioJob::ConfirmDelete => {
                let deleted = self
                    .platform
                    .bio()
                    .is_none_or(|platform| platform.confirm_delete().is_ok());
                if deleted {
                    logging::info("key", "bio.confirm_deleted", &[]);
                } else {
                    logging::warn("key", "bio.confirm_delete_failed", &[]);
                }
                one(BioOutcome::ConfirmDeleted(deleted))
            }
            BioJob::Answer { ticket, answer } => self.bio_answer(ticket, answer),
        }
    }

    /// Checks the wallet password (Argon2 once, under the platform's leave).
    fn bio_password(&mut self, bytes: &[u8]) -> Result<(), VaultError> {
        let password = password(bytes).map_err(|_| VaultError::UnlockFailed)?;
        let _kdf = self.kdf(KdfRuns::One)?;
        self.vault()?.check_password(&password)
    }

    /// Ends a prompt that is up before a new one of this worker (an unlock, turning unlock on):
    /// a fingerprint approval's ask gets its "back" (its window shows the approval again; it can
    /// only be up while a window is shown, so this is a race the user cannot normally make).
    fn bio_preempt(&mut self) -> Vec<KeyOutcome> {
        let id = match &self.bio_pending {
            Some(BioPending::Confirm { id, .. }) => Some(*id),
            _ => None,
        };
        self.bio_lock();
        id.map_or_else(Vec::new, |id| {
            one(BioOutcome::Confirm {
                id,
                end: ConfirmEnd::Back,
            })
        })
    }

    /// Fingerprint approval (module doc; spec/15 §6.4).
    fn bio_confirm(
        &mut self,
        id: u64,
        digest: &[u8; DIGEST_LEN],
        state: BioConfirm,
        texts: &BioTexts,
    ) -> Vec<KeyOutcome> {
        let end = |end: ConfirmEnd| one(BioOutcome::Confirm { id, end });
        match &self.bio_pending {
            // An older ask's prompt: its window is gone or showed something else (the wallet
            // cancels it then); this ask takes the prompt.
            Some(BioPending::Confirm { .. }) => self.bio_lock(),
            // Turning unlock on is waiting for its fingerprint: this approval goes back to its
            // window (asked again after that prompt).
            Some(_) => return end(ConfirmEnd::Back),
            None => {}
        }
        let Some(platform) = self.platform.bio() else {
            return end(ConfirmEnd::Blocked(ConfirmBlock::Unavailable));
        };
        let key = platform.confirm_key();
        // `bio.ywb` matters only for "never" with no key (spec/15 §6.4 (ㄴ)).
        let file = if state == BioConfirm::Never && key == ConfirmKey::Absent {
            match platform.read(&self.dir) {
                Ok(BioRead::Absent) => Some(false),
                Ok(BioRead::Bytes(_) | BioRead::Damaged) => Some(true),
                Err(_) => None,
            }
        } else {
            None
        };
        if let Some(done) = confirm_gate(state, key, file) {
            if done == ConfirmEnd::Back {
                logging::info("key", "bio.confirm_device_locked", &[]);
            } else if done != ConfirmEnd::Skip {
                logging::warn(
                    "key",
                    "bio.confirm_refused",
                    &[("why", Field::Word(confirm_word(done)))],
                );
            }
            return end(done);
        }
        if !matches!(platform.status(), BioStatus::Ready { .. }) {
            logging::warn("key", "bio.confirm_unavailable", &[]);
            return end(ConfirmEnd::Blocked(ConfirmBlock::Unavailable));
        }
        self.bio_ticket = self.bio_ticket.wrapping_add(1).max(1);
        let ticket = self.bio_ticket;
        if !platform.prompt(ticket, self.epoch, BioPrompt::Confirm { digest, texts }) {
            return end(ConfirmEnd::Blocked(ConfirmBlock::Failed));
        }
        self.bio_pending = Some(BioPending::Confirm { ticket, id });
        one(BioOutcome::ConfirmPrompting { id })
    }

    /// Turning fingerprint approval on (or making its key again): the password, then the key.
    fn confirm_on(&mut self, bytes: &[u8]) -> Result<bool, BioRefusal> {
        self.bio_password(bytes).map_err(BioRefusal::Vault)?;
        self.confirm_make().map(|()| true)
    }

    /// A new `yw.confirm.v1` of an allowed level (a refused one is deleted again).
    fn confirm_make(&self) -> Result<(), BioRefusal> {
        let platform = self
            .platform
            .bio()
            .ok_or(BioRefusal::Unavailable(BioPeek::Unavailable))?;
        match platform.status() {
            BioStatus::Ready { .. } => {}
            BioStatus::NotEnrolled => return Err(BioRefusal::Unavailable(BioPeek::NotEnrolled)),
            BioStatus::Unsupported => return Err(BioRefusal::Unavailable(BioPeek::Unavailable)),
        }
        let level = platform.confirm_make().map_err(|error| {
            logging::warn(
                "key",
                "bio.confirm_make_failed",
                &[("error", Field::Word(storage_word(error)))],
            );
            BioRefusal::Failed
        })?;
        if !platform.level_ok(level) {
            logging::warn("key", "bio.key_level_refused", &[]);
            let _ = platform.confirm_delete();
            return Err(BioRefusal::Failed);
        }
        logging::info("key", "bio.confirm_made", &[]);
        Ok(())
    }

    /// Deletes `bio.ywb` and the key (`true` when both are gone; logged otherwise).
    fn bio_drop(&self) -> bool {
        let Some(platform) = self.platform.bio() else {
            return true;
        };
        match platform.delete(&self.dir) {
            Ok(()) => true,
            Err(error) => {
                logging::warn(
                    "key",
                    "bio.delete_failed",
                    &[("error", Field::Word(storage_word(error)))],
                );
                false
            }
        }
    }

    /// Deletes a `bio.ywb` that is no file of its kind (no envelope, no `YWB2`) with its key and
    /// says so (2026-12-04 A5-4 review: before, this drop wrote no line, so a fingerprint unlock
    /// that vanished this way left nothing to find in the log).
    fn bio_drop_damaged(&self) {
        self.bio_drop();
        logging::warn("key", "bio.file_damaged", &[]);
    }

    /// Ends a prompt that is up (a lock, a new prompt): its ticket goes, so its answer is
    /// dropped, and the platform closes it.
    pub(super) fn bio_lock(&mut self) {
        if let Some(pending) = self.bio_pending.take()
            && let Some(platform) = self.platform.bio()
        {
            platform.cancel(pending.ticket());
        }
    }

    /// What the lock screen offers and whether `bio.ywb` is there. A file that can never open
    /// again goes now, with its key: no envelope or no `bio.ywb`, a key that is gone, every
    /// strong fingerprint removed (the key is invalidated with them).
    fn bio_peek(&self) -> (BioPeek, bool) {
        let Some(platform) = self.platform.bio() else {
            return (BioPeek::Unavailable, false);
        };
        let sealed = match platform.read(&self.dir) {
            Ok(BioRead::Bytes(bytes)) => Some(bytes),
            Ok(BioRead::Absent) => None,
            Ok(BioRead::Damaged) => {
                self.bio_drop_damaged();
                None
            }
            Err(error) => {
                logging::warn(
                    "key",
                    "bio.read_failed",
                    &[("error", Field::Word(storage_word(error)))],
                );
                return (BioPeek::Unavailable, false);
            }
        };
        let status = platform.status();
        let Some(sealed) = sealed else {
            return (
                match status {
                    BioStatus::Unsupported => BioPeek::Unavailable,
                    BioStatus::NotEnrolled => BioPeek::NotEnrolled,
                    BioStatus::Ready { .. } => BioPeek::Off,
                },
                false,
            );
        };
        match status {
            BioStatus::Unsupported => return (BioPeek::Unavailable, true),
            BioStatus::NotEnrolled | BioStatus::Ready { key: false } => {
                self.bio_drop();
                logging::warn("key", "bio.key_lost", &[]);
                return (
                    if status == BioStatus::NotEnrolled {
                        BioPeek::NotEnrolled
                    } else {
                        BioPeek::Off
                    },
                    false,
                );
            }
            BioStatus::Ready { key: true } => {}
        }
        let Some(now) = platform.boot_facts() else {
            return (BioPeek::Unavailable, true);
        };
        match bio::password_due_hint(&sealed, now) {
            Ok(None) => (BioPeek::Ready, true),
            Ok(Some(due)) => (BioPeek::Due(due), true),
            // A file that is no `bio.ywb` never opens: gone now, not at the next touch.
            Err(_) => {
                self.bio_drop_damaged();
                (BioPeek::Off, false)
            }
        }
    }

    fn bio_unlock(&mut self, texts: &BioTexts) -> Vec<KeyOutcome> {
        let mut out = self.bio_preempt();
        out.extend(self.bio_unlock_start(texts));
        out
    }

    fn bio_unlock_start(&mut self, texts: &BioTexts) -> Vec<KeyOutcome> {
        if self.vault.as_ref().map(Vault::status) != Some(VaultStatus::Locked) {
            return one(BioOutcome::UnlockEnded(BioUnlockEnd::Unavailable));
        }
        match self.bio_peek().0 {
            BioPeek::Ready => {}
            BioPeek::Due(due) => return one(BioOutcome::UnlockEnded(BioUnlockEnd::Due(due))),
            _ => return one(BioOutcome::UnlockEnded(BioUnlockEnd::Unavailable)),
        }
        let Some(platform) = self.platform.bio() else {
            return one(BioOutcome::UnlockEnded(BioUnlockEnd::Unavailable));
        };
        let wrapped = match platform.read(&self.dir) {
            Ok(BioRead::Bytes(bytes)) => bio::wrapped_key(&bytes).ok(),
            _ => None,
        };
        let Some(wrapped) = wrapped else {
            return one(BioOutcome::UnlockEnded(BioUnlockEnd::Unavailable));
        };
        self.bio_ticket = self.bio_ticket.wrapping_add(1).max(1);
        let ticket = self.bio_ticket;
        let started = platform.prompt(
            ticket,
            self.epoch,
            BioPrompt::Open {
                wrapped: &wrapped,
                texts,
            },
        );
        if !started {
            return one(BioOutcome::UnlockEnded(BioUnlockEnd::Blocked));
        }
        self.bio_pending = Some(BioPending::Open { ticket });
        one(BioOutcome::Prompting)
    }

    fn bio_arm(
        &mut self,
        bytes: Zeroizing<Vec<u8>>,
        texts: &BioTexts,
        confirm: bool,
    ) -> Vec<KeyOutcome> {
        let mut out = self.bio_preempt();
        out.extend(self.bio_arm_start(bytes, texts, confirm));
        out
    }

    fn bio_arm_start(
        &mut self,
        bytes: Zeroizing<Vec<u8>>,
        texts: &BioTexts,
        confirm: bool,
    ) -> Vec<KeyOutcome> {
        let checked = (|| {
            let password = password(&bytes).map_err(|_| VaultError::UnlockFailed)?;
            let _kdf = self.kdf(KdfRuns::One)?;
            self.vault()?.check_password(&password)
        })();
        if let Err(error) = checked {
            return one(BioOutcome::Enabled(Err(BioRefusal::Vault(error))));
        }
        // Whatever was on before goes first: a new key makes an old file useless anyway.
        if !self.bio_drop() {
            return one(BioOutcome::Enabled(Err(BioRefusal::Failed)));
        }
        let Some(platform) = self.platform.bio() else {
            return one(BioOutcome::Enabled(Err(BioRefusal::Unavailable(
                BioPeek::Unavailable,
            ))));
        };
        match platform.status() {
            BioStatus::Ready { .. } if platform.boot_facts().is_some() => {}
            BioStatus::NotEnrolled => {
                return one(BioOutcome::Enabled(Err(BioRefusal::Unavailable(
                    BioPeek::NotEnrolled,
                ))));
            }
            _ => {
                return one(BioOutcome::Enabled(Err(BioRefusal::Unavailable(
                    BioPeek::Unavailable,
                ))));
            }
        }
        let Ok(key) = BioKey::generate() else {
            return one(BioOutcome::Enabled(Err(BioRefusal::Failed)));
        };
        self.bio_ticket = self.bio_ticket.wrapping_add(1).max(1);
        let ticket = self.bio_ticket;
        if !platform.prompt(ticket, self.epoch, BioPrompt::Seal { key: &key, texts }) {
            return one(BioOutcome::Enabled(Err(BioRefusal::Failed)));
        }
        self.bio_pending = Some(BioPending::Seal {
            ticket,
            key,
            password: bytes,
            confirm,
        });
        one(BioOutcome::Prompting)
    }

    fn bio_disable(&mut self, bytes: Option<Zeroizing<Vec<u8>>>) -> Result<(), VaultError> {
        if let Some(bytes) = bytes {
            let password = password(&bytes).map_err(|_| VaultError::UnlockFailed)?;
            let _kdf = self.kdf(KdfRuns::One)?;
            self.vault()?.check_password(&password)?;
        }
        // An unlock prompt goes with its file; a fingerprint approval's prompt does not need it
        // (2026-12-04 A5-5: `yw.confirm.v1` is another key).
        if !matches!(self.bio_pending, Some(BioPending::Confirm { .. })) {
            self.bio_lock();
        }
        if self.bio_drop() {
            Ok(())
        } else {
            Err(VaultError::Storage(StorageError::Io(0)))
        }
    }

    fn bio_answer(&mut self, ticket: u64, answer: Result<BioReply, BioFail>) -> Vec<KeyOutcome> {
        // A ticket the worker no longer holds (a lock, a newer prompt): dropped, the key wiped.
        if self.bio_pending.as_ref().map(BioPending::ticket) != Some(ticket) {
            return Vec::new();
        }
        match self.bio_pending.take() {
            Some(BioPending::Seal {
                key,
                password,
                confirm,
                ..
            }) => {
                let reply = match answer {
                    Ok(BioReply::Sealed { wrapped, level }) => Ok((wrapped, level)),
                    Ok(BioReply::Opened(_) | BioReply::Confirmed { .. })
                    | Err(BioFail::Blocked | BioFail::KeyLost) => Err(BioRefusal::Failed),
                    Err(BioFail::Back) => Err(BioRefusal::Cancelled),
                };
                let sealed = self.bio_seal(&key, &password, reply);
                let mut out = one(BioOutcome::Enabled(sealed));
                // Fingerprint approval comes on with it (spec/15 §6.4): its key after the seal;
                // the password was checked twice for the seal.
                if confirm && sealed.is_ok() {
                    out.push(KeyOutcome::Bio(BioOutcome::ConfirmSet(
                        self.confirm_make().map(|()| true),
                    )));
                }
                out
            }
            Some(BioPending::Open { .. }) => self.bio_open(answer),
            Some(BioPending::Confirm { id, .. }) => {
                let end = match answer {
                    Ok(BioReply::Confirmed { level }) => {
                        if self
                            .platform
                            .bio()
                            .is_some_and(|platform| platform.level_ok(level))
                        {
                            logging::info("key", "bio.confirmed", &[]);
                            ConfirmEnd::Confirmed
                        } else {
                            ConfirmEnd::Blocked(ConfirmBlock::Failed)
                        }
                    }
                    Ok(BioReply::Sealed { .. } | BioReply::Opened(_)) | Err(BioFail::Blocked) => {
                        ConfirmEnd::Blocked(ConfirmBlock::Failed)
                    }
                    Err(BioFail::KeyLost) => ConfirmEnd::Blocked(ConfirmBlock::KeyLost),
                    Err(BioFail::Back) => ConfirmEnd::Back,
                };
                if matches!(end, ConfirmEnd::Blocked(_)) {
                    logging::warn(
                        "key",
                        "bio.confirm_refused",
                        &[("why", Field::Word(confirm_word(end)))],
                    );
                }
                one(BioOutcome::Confirm { id, end })
            }
            None => Vec::new(),
        }
    }

    fn bio_seal(
        &mut self,
        key: &BioKey,
        bytes: &[u8],
        reply: Result<([u8; WRAPPED_KEY_LEN], KeyLevel), BioRefusal>,
    ) -> Result<(), BioRefusal> {
        let result = (|| {
            let (wrapped, level) = reply?;
            let platform = self
                .platform
                .bio()
                .ok_or(BioRefusal::Unavailable(BioPeek::Unavailable))?;
            if !platform.level_ok(level) {
                logging::warn("key", "bio.key_level_refused", &[]);
                return Err(BioRefusal::Failed);
            }
            // The record is of this password check: the facts are read here, right before it.
            let at = platform
                .boot_facts()
                .ok_or(BioRefusal::Unavailable(BioPeek::Unavailable))?;
            let password =
                password(bytes).map_err(|_| BioRefusal::Vault(VaultError::UnlockFailed))?;
            let sealed = {
                let _kdf = self.kdf(KdfRuns::One).map_err(BioRefusal::Vault)?;
                self.vault()
                    .map_err(BioRefusal::Vault)?
                    .seal_bio(&password, key, &wrapped, at)
                    .map_err(BioRefusal::Vault)?
            };
            let platform = self
                .platform
                .bio()
                .ok_or(BioRefusal::Unavailable(BioPeek::Unavailable))?;
            platform.write(&self.dir, &sealed).map_err(|error| {
                logging::warn(
                    "key",
                    "bio.write_failed",
                    &[("error", Field::Word(storage_word(error)))],
                );
                BioRefusal::Failed
            })
        })();
        if result.is_err() {
            self.bio_drop();
        } else {
            logging::info("key", "bio.enabled", &[]);
        }
        result
    }

    fn bio_open(&mut self, answer: Result<BioReply, BioFail>) -> Vec<KeyOutcome> {
        let key = match answer {
            Ok(BioReply::Opened(key)) => key,
            Ok(BioReply::Sealed { .. } | BioReply::Confirmed { .. }) | Err(BioFail::Blocked) => {
                return one(BioOutcome::UnlockEnded(BioUnlockEnd::Blocked));
            }
            Err(BioFail::Back) => return one(BioOutcome::UnlockEnded(BioUnlockEnd::Back)),
            Err(BioFail::KeyLost) => {
                self.bio_drop();
                logging::warn("key", "bio.key_lost", &[]);
                return one(BioOutcome::UnlockEnded(BioUnlockEnd::Dropped));
            }
        };
        let Some(platform) = self.platform.bio() else {
            return one(BioOutcome::UnlockEnded(BioUnlockEnd::Unavailable));
        };
        let (Some(now), Ok(BioRead::Bytes(sealed))) =
            (platform.boot_facts(), platform.read(&self.dir))
        else {
            return one(BioOutcome::UnlockEnded(BioUnlockEnd::Unavailable));
        };
        let slot = match self.platform.new_slot() {
            Ok(slot) => slot,
            Err(error) => return vec![KeyOutcome::Status(Err(error))],
        };
        // `open_bio` and `unlock_with_dek` in this one job: a lock queued meanwhile runs after it
        // and wipes the session; one before it took the ticket (spec/15 §6.2, §18 95 (11)).
        let Some(vault) = self.vault.as_mut() else {
            return one(BioOutcome::UnlockEnded(BioUnlockEnd::Unavailable));
        };
        let opened = vault
            .open_bio(&key, &sealed, now)
            .map_err(Some)
            .and_then(|dek| {
                vault
                    .unlock_with_dek(dek, slot)
                    .map_err(|error| match error {
                        // A DEK that opens nothing: the file is wrong for this vault.
                        VaultError::UnlockFailed => Some(BioError::Refused),
                        VaultError::InvalidState => None,
                        other => Some(BioError::Vault(other)),
                    })
            });
        drop(key);
        match opened {
            Ok(status) => {
                logging::info("key", "bio.unlock_ok", &[]);
                // Several recovery phrases with a passphrase: which one the window asks for (as
                // after a password unlock).
                let pending = match status {
                    VaultStatus::PassphraseRequired | VaultStatus::PassphraseMismatch => self
                        .vault
                        .as_ref()
                        .and_then(Vault::pending_passphrase)
                        .filter(|pending| pending.count > 1),
                    _ => None,
                };
                let mut out = Vec::with_capacity(2);
                if let Some(pending) = pending {
                    out.push(KeyOutcome::Mnemonics(MnOutcome::PassphraseFor(
                        pending.position,
                        pending.count,
                    )));
                }
                out.push(KeyOutcome::Status(Ok(status)));
                out
            }
            Err(Some(BioError::PasswordDue(due))) => {
                one(BioOutcome::UnlockEnded(BioUnlockEnd::Due(due)))
            }
            Err(Some(error)) if error.drops_file() => {
                self.bio_drop();
                logging::warn("key", "bio.file_dropped", &[]);
                one(BioOutcome::UnlockEnded(BioUnlockEnd::Dropped))
            }
            Err(Some(BioError::Vault(error))) => vec![KeyOutcome::Status(Err(error))],
            Err(_) => one(BioOutcome::UnlockEnded(BioUnlockEnd::Unavailable)),
        }
    }

    /// After a password unlock (or a `.prev` recovery) that opened a session: the record of
    /// `bio.ywb` gets the boot facts read now, at this password check, once (spec/15 §6.3,
    /// spec/02 §5.6). A file that no longer fits this vault is deleted with its key. Nothing
    /// without a platform, a session or a file.
    pub(super) fn bio_after_password(&mut self) {
        let Some(platform) = self.platform.bio() else {
            return;
        };
        if !self.vault.as_ref().is_some_and(Vault::password_session) {
            return;
        }
        let at = platform.boot_facts();
        let sealed = match platform.read(&self.dir) {
            Ok(BioRead::Bytes(bytes)) => bytes,
            Ok(BioRead::Absent) => return,
            Ok(BioRead::Damaged) => {
                self.bio_drop_damaged();
                return;
            }
            Err(error) => {
                logging::warn(
                    "key",
                    "bio.read_failed",
                    &[("error", Field::Word(storage_word(error)))],
                );
                return;
            }
        };
        let Some(at) = at else {
            // No boot identity now: the old record stays (it can only be older, never extended).
            return;
        };
        let Some(vault) = self.vault.as_mut() else {
            return;
        };
        match vault.refresh_bio(&sealed, at) {
            Ok(refreshed) => {
                if let Some(platform) = self.platform.bio()
                    && let Err(error) = platform.write(&self.dir, &refreshed)
                {
                    logging::warn(
                        "key",
                        "bio.write_failed",
                        &[("error", Field::Word(storage_word(error)))],
                    );
                }
            }
            Err(error) if error.drops_file() => {
                self.bio_drop();
                logging::warn("key", "bio.file_dropped", &[]);
            }
            Err(_) => {}
        }
    }

    /// Before a password change's rotation or a reset: the file and the key go first; `false`
    /// when they could not (the change, and since the 2026-12-04 A5-4 review the reset too, is
    /// refused then).
    pub(super) fn bio_before_rewrap(&mut self) -> bool {
        self.bio_lock();
        self.bio_drop()
    }

    /// Before a reset: [`Self::bio_before_rewrap`], then fingerprint approval's key
    /// `yw.confirm.v1` (2026-12-04 A5-5 review, spec/15 §6.4): the new wallet's meta has no
    /// value, and the old key would read as (ㄱ) "unknown" and block its first approval. A delete
    /// that fails refuses the reset like the others. A password change keeps the key (it is no
    /// key of the DEK).
    pub(super) fn bio_before_reset(&mut self) -> bool {
        if !self.bio_before_rewrap() {
            return false;
        }
        let Some(platform) = self.platform.bio() else {
            return true;
        };
        match platform.confirm_delete() {
            Ok(()) => true,
            Err(error) => {
                logging::warn(
                    "key",
                    "bio.confirm_delete_failed",
                    &[("error", Field::Word(storage_word(error)))],
                );
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use yw_core::error::{StorageError, VaultError};
    use yw_core::lang::Lang;
    use yw_core::secret::Zeroizing;
    use yw_core::vault::{LockedSlot, VaultStatus};

    use super::super::KeyWorker;
    use super::super::platform::testing::{FixedClock, MemPlatform, temp_name};
    use super::super::platform::{KeyDeps, KeyPlatform, WalletStore};
    use super::{
        BioFail, BioJob, BioOutcome, BioPeek, BioPlatform, BioPrompt, BioRead, BioRefusal,
        BioReply, BioStatus, BioTexts, BioUnlockEnd, BootFacts, ConfirmBlock, ConfirmEnd,
        ConfirmKey, KeyLevel, PasswordDue, WRAPPED_KEY_LEN, confirm_gate,
    };
    use crate::events::{KeyJob, KeyOutcome};
    use crate::meta::BioConfirm;
    use crate::wallet_files::{ResetError, ResetReport};

    const PASSWORD: &str = "bio test password";
    const WRAPPED: [u8; WRAPPED_KEY_LEN] = [7; WRAPPED_KEY_LEN];
    const HOUR_MS: u64 = 3_600_000;

    /// A started prompt as the fake saw it.
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Asked {
        /// A seal: the bio key's bytes (the fake's Keystore wraps them).
        Seal(u64, [u8; 32]),
        /// An open of these wrapped bytes.
        Open(u64, [u8; WRAPPED_KEY_LEN]),
        /// A fingerprint approval of this digest.
        Confirm(u64, [u8; 32]),
    }

    /// The fake device: `bio.ywb`, the Keystore key, the sensor, the clock.
    #[expect(
        clippy::struct_excessive_bools,
        reason = "independent fake-device switches"
    )]
    struct State {
        file: Option<Vec<u8>>,
        /// The bio key the Keystore key unwraps `WRAPPED` to (`None`: no `yw.bio.v1`).
        key: Option<[u8; 32]>,
        enrolled: bool,
        facts: Option<BootFacts>,
        asked: Vec<Asked>,
        cancelled: Vec<u64>,
        software_ok: bool,
        delete_fails: bool,
        /// `yw.confirm.v1`: `None` absent, `Some(true)` usable, `Some(false)` invalidated.
        confirm: Option<bool>,
        /// The Keystore does not answer about `yw.confirm.v1`.
        confirm_mute: bool,
        /// The level a new `yw.confirm.v1` gets.
        confirm_level: KeyLevel,
        /// Resets that moved the files; `None`: the platform refuses every reset
        /// (`KeyPlatform::resets_wallet`), which moves nothing.
        moved: Option<usize>,
    }

    #[derive(Clone)]
    struct FakeBio(Arc<Mutex<State>>);

    impl FakeBio {
        fn new() -> Self {
            Self(Arc::new(Mutex::new(State {
                file: None,
                key: None,
                enrolled: true,
                facts: Some(BootFacts {
                    boot_count: 1,
                    elapsed_ms: HOUR_MS,
                }),
                asked: Vec::new(),
                cancelled: Vec::new(),
                software_ok: true,
                delete_fails: false,
                confirm: None,
                confirm_mute: false,
                confirm_level: KeyLevel::Tee,
                moved: Some(0),
            })))
        }

        fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
            f(&mut self.0.lock().unwrap())
        }

        fn last(&self) -> Option<Asked> {
            self.with(|state| state.asked.last().cloned())
        }
    }

    impl BioPlatform for FakeBio {
        fn boot_facts(&self) -> Option<BootFacts> {
            self.with(|state| state.facts)
        }

        fn status(&self) -> BioStatus {
            self.with(|state| {
                if state.enrolled {
                    BioStatus::Ready {
                        key: state.key.is_some(),
                    }
                } else {
                    BioStatus::NotEnrolled
                }
            })
        }

        fn read(&self, _dir: &Path) -> Result<BioRead, StorageError> {
            Ok(self.with(|state| match &state.file {
                None => BioRead::Absent,
                Some(bytes) if bytes.len() != yw_core::vault::bio::FILE_LEN => BioRead::Damaged,
                Some(bytes) => BioRead::Bytes(Zeroizing::new(bytes.clone())),
            }))
        }

        fn write(&self, _dir: &Path, inner: &[u8]) -> Result<(), StorageError> {
            self.with(|state| state.file = Some(inner.to_vec()));
            Ok(())
        }

        fn delete(&self, _dir: &Path) -> Result<(), StorageError> {
            self.with(|state| {
                if state.delete_fails {
                    return Err(StorageError::Io(5));
                }
                state.file = None;
                state.key = None;
                Ok(())
            })
        }

        fn prompt(&self, ticket: u64, _epoch: u64, request: BioPrompt<'_>) -> bool {
            self.with(|state| {
                state.asked.push(match request {
                    BioPrompt::Seal { key, .. } => {
                        // The Keystore makes a new `yw.bio.v1` with the prompt.
                        state.key = Some(*key.expose());
                        Asked::Seal(ticket, *key.expose())
                    }
                    BioPrompt::Open { wrapped, .. } => Asked::Open(ticket, *wrapped),
                    BioPrompt::Confirm { digest, .. } => Asked::Confirm(ticket, *digest),
                });
            });
            true
        }

        fn cancel(&self, ticket: u64) {
            self.with(|state| state.cancelled.push(ticket));
        }

        fn level_ok(&self, level: KeyLevel) -> bool {
            match level {
                KeyLevel::Tee | KeyLevel::StrongBox => true,
                KeyLevel::Software => self.with(|state| state.software_ok),
                KeyLevel::Unknown => false,
            }
        }

        fn confirm_key(&self) -> ConfirmKey {
            self.with(|state| match (state.confirm_mute, state.confirm) {
                (true, _) => ConfirmKey::Unknown,
                (false, None) => ConfirmKey::Absent,
                (false, Some(true)) => ConfirmKey::Present,
                (false, Some(false)) => ConfirmKey::Invalid,
            })
        }

        fn confirm_make(&self) -> Result<KeyLevel, StorageError> {
            self.with(|state| {
                state.confirm = Some(true);
                Ok(state.confirm_level)
            })
        }

        fn confirm_delete(&self) -> Result<(), StorageError> {
            self.with(|state| {
                if state.delete_fails {
                    return Err(StorageError::Io(5));
                }
                state.confirm = None;
                Ok(())
            })
        }
    }

    struct BioMem(MemPlatform, FakeBio);

    impl KeyPlatform for BioMem {
        fn open_storage(&self, dir: &Path) -> Result<Box<dyn WalletStore>, StorageError> {
            self.0.open_storage(dir)
        }

        fn new_slot(&self) -> Result<Box<dyn LockedSlot>, VaultError> {
            self.0.new_slot()
        }

        fn move_wallet_files(
            &self,
            dir: &Path,
            stamp: &str,
            include_settings: bool,
            lang: Lang,
        ) -> Result<ResetReport, ResetError> {
            if !self.resets_wallet() {
                return Err(ResetError::Folder(StorageError::Io(9)));
            }
            self.1
                .with(|state| state.moved = state.moved.map(|moved| moved + 1));
            self.0.move_wallet_files(dir, stamp, include_settings, lang)
        }

        fn resets_wallet(&self) -> bool {
            self.1.with(|state| state.moved.is_some())
        }

        fn bio(&self) -> Option<&dyn BioPlatform> {
            Some(&self.1)
        }
    }

    fn bytes(text: &str) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(text.as_bytes().to_vec())
    }

    fn texts() -> BioTexts {
        BioTexts {
            title: "t".to_owned(),
            subtitle: "s".to_owned(),
            cancel: "c".to_owned(),
        }
    }

    /// The `abandon … about` wallet, unlocked with its password, on a fake fingerprint device.
    fn worker() -> (KeyWorker, FakeBio) {
        worker_on(MemPlatform::default())
    }

    fn worker_on(platform: MemPlatform) -> (KeyWorker, FakeBio) {
        let fake = FakeBio::new();
        let deps = KeyDeps {
            platform: Box::new(BioMem(platform, fake.clone())),
            clock: Box::new(FixedClock),
            cards: Box::new(crate::yubikey::NoReaders),
        };
        let mut worker = KeyWorker::new(&temp_name("bio"), deps);
        let about = format!("{} about", ["abandon"; 11].join(" "));
        worker.handle(KeyJob::Load);
        worker.handle(KeyJob::PreviewImport {
            password: Some(bytes(PASSWORD)),
            phrase: bytes(&about),
            passphrase: None,
        });
        assert!(matches!(
            worker.handle(KeyJob::CommitImport).first(),
            Some(KeyOutcome::Imported(Ok(())))
        ));
        (worker, fake)
    }

    fn bio(worker: &mut KeyWorker, job: BioJob) -> Vec<KeyOutcome> {
        worker.handle(KeyJob::Bio(job))
    }

    #[expect(
        clippy::needless_pass_by_value,
        reason = "takes a job's outcomes whole"
    )]
    fn only(out: Vec<KeyOutcome>) -> BioOutcome {
        match out.as_slice() {
            [KeyOutcome::Bio(outcome)] => *outcome,
            _ => unreachable!("{} outcomes", out.len()),
        }
    }

    fn arm(worker: &mut KeyWorker, fake: &FakeBio, level: KeyLevel) -> BioOutcome {
        let out = bio(
            worker,
            BioJob::Arm {
                password: bytes(PASSWORD),
                texts: texts(),
                confirm: false,
            },
        );
        assert_eq!(only(out), BioOutcome::Prompting);
        let Some(Asked::Seal(ticket, _)) = fake.last() else {
            unreachable!("no seal prompt");
        };
        only(bio(
            worker,
            BioJob::Answer {
                ticket,
                answer: Ok(BioReply::Sealed {
                    wrapped: WRAPPED,
                    level,
                }),
            },
        ))
    }

    /// Starts a fingerprint unlock and returns its ticket.
    fn start_unlock(worker: &mut KeyWorker, fake: &FakeBio) -> u64 {
        assert_eq!(
            only(bio(worker, BioJob::Unlock { texts: texts() })),
            BioOutcome::Prompting
        );
        let Some(Asked::Open(ticket, wrapped)) = fake.last() else {
            unreachable!("no open prompt");
        };
        assert_eq!(wrapped, WRAPPED);
        ticket
    }

    fn answer_key(worker: &mut KeyWorker, fake: &FakeBio, ticket: u64) -> Vec<KeyOutcome> {
        let key = fake.with(|state| state.key).unwrap();
        bio(
            worker,
            BioJob::Answer {
                ticket,
                answer: Ok(BioReply::Opened(
                    yw_core::vault::bio::BioKey::from_answer(&key).unwrap(),
                )),
            },
        )
    }

    fn unlocked(out: &[KeyOutcome]) -> bool {
        matches!(
            out.last(),
            Some(KeyOutcome::Status(Ok(
                VaultStatus::Unlocked { .. } | VaultStatus::BackupPending
            )))
        )
    }

    fn status(worker: &KeyWorker) -> Option<VaultStatus> {
        worker.vault.as_ref().map(yw_core::vault::Vault::status)
    }

    /// Turning it on: the password first (a wrong one starts no prompt and leaves nothing),
    /// then the prompt, the seal and the file; a fingerprint unlock opens the wallet in one job,
    /// with no password session, and the next lock screen offers it again.
    #[test]
    fn arm_then_unlock_with_a_fingerprint() {
        let (mut worker, fake) = worker();
        let wrong = bio(
            &mut worker,
            BioJob::Arm {
                password: bytes("not the password"),
                texts: texts(),
                confirm: false,
            },
        );
        assert_eq!(
            only(wrong),
            BioOutcome::Enabled(Err(BioRefusal::Vault(VaultError::UnlockFailed)))
        );
        assert!(fake.last().is_none(), "no prompt before the password");
        assert_eq!(
            arm(&mut worker, &fake, KeyLevel::Tee),
            BioOutcome::Enabled(Ok(()))
        );
        assert!(fake.with(|state| state.file.is_some()));
        worker.lock();
        assert_eq!(status(&worker), Some(VaultStatus::Locked));
        assert_eq!(
            only(bio(&mut worker, BioJob::Peek)),
            BioOutcome::Peeked {
                offer: BioPeek::Ready,
                file: true
            }
        );
        let ticket = start_unlock(&mut worker, &fake);
        let out = answer_key(&mut worker, &fake, ticket);
        assert!(unlocked(&out));
        assert!(!worker.vault.as_ref().unwrap().password_session());
        // A second answer of the same ticket finds no prompt: nothing.
        assert!(answer_key(&mut worker, &fake, ticket).is_empty());
    }

    #[test]
    fn a_failed_deferred_write_does_not_undo_a_fingerprint_unlock() {
        use super::super::platform::DEVICE_LOCKED;
        let platform = MemPlatform::default();
        let store = platform.0.clone();
        let (mut worker, fake) = worker_on(platform);
        assert_eq!(
            arm(&mut worker, &fake, KeyLevel::Tee),
            BioOutcome::Enabled(Ok(()))
        );
        let Some(KeyOutcome::Meta(Ok(loaded))) = worker.handle(KeyJob::LoadMeta).pop() else {
            unreachable!("meta");
        };
        store.refuse_next_meta(DEVICE_LOCKED);
        assert!(matches!(
            worker
                .handle(KeyJob::SaveMeta { meta: loaded.meta })
                .as_slice(),
            [KeyOutcome::MetaDeferred]
        ));
        worker.lock();
        worker.handle(KeyJob::Load);
        let ticket = start_unlock(&mut worker, &fake);
        store.refuse_next_meta(DEVICE_LOCKED);
        let out = answer_key(&mut worker, &fake, ticket);
        assert!(matches!(
            out.as_slice(),
            [
                KeyOutcome::Status(Ok(VaultStatus::Unlocked {
                    alt_passphrase: false
                })),
                KeyOutcome::MetaDeferredDropped,
            ]
        ));
        assert!(!worker.vault().unwrap().has_deferred_meta());
        assert!(matches!(
            worker.handle(KeyJob::LoadMeta).as_slice(),
            [KeyOutcome::Meta(Ok(_))]
        ));
    }

    /// A lock while the prompt is up cancels it; its late answer, even with the right key,
    /// unlocks nothing (spec/15 §6.2, the reviewer's "late success after a lock").
    #[test]
    fn a_lock_during_the_prompt_drops_its_answer() {
        let (mut worker, fake) = worker();
        assert_eq!(
            arm(&mut worker, &fake, KeyLevel::Tee),
            BioOutcome::Enabled(Ok(()))
        );
        worker.lock();
        let ticket = start_unlock(&mut worker, &fake);
        worker.lock();
        assert_eq!(fake.with(|state| state.cancelled.clone()), vec![ticket]);
        assert!(answer_key(&mut worker, &fake, ticket).is_empty());
        assert_eq!(status(&worker), Some(VaultStatus::Locked));
        // The file is kept: the next fingerprint works.
        let ticket = start_unlock(&mut worker, &fake);
        assert!(unlocked(&answer_key(&mut worker, &fake, ticket)));
    }

    /// A reboot, 72 hours and a clock that went back ask for the password before any prompt
    /// and keep the file; a password unlock then starts the record again (once).
    #[test]
    fn the_password_is_due_after_a_reboot_72_hours_or_a_clock_back() {
        let (mut worker, fake) = worker();
        assert_eq!(
            arm(&mut worker, &fake, KeyLevel::Tee),
            BioOutcome::Enabled(Ok(()))
        );
        for (facts, due) in [
            (
                BootFacts {
                    boot_count: 2,
                    elapsed_ms: HOUR_MS,
                },
                PasswordDue::Reboot,
            ),
            (
                BootFacts {
                    boot_count: 1,
                    elapsed_ms: HOUR_MS + 72 * HOUR_MS + 1,
                },
                PasswordDue::Expired,
            ),
            (
                BootFacts {
                    boot_count: 1,
                    elapsed_ms: HOUR_MS - 1,
                },
                PasswordDue::Backwards,
            ),
        ] {
            worker.lock();
            fake.with(|state| state.facts = Some(facts));
            let asked = fake.with(|state| state.asked.len());
            assert_eq!(
                only(bio(&mut worker, BioJob::Peek)),
                BioOutcome::Peeked {
                    offer: BioPeek::Due(due),
                    file: true
                }
            );
            assert_eq!(
                only(bio(&mut worker, BioJob::Unlock { texts: texts() })),
                BioOutcome::UnlockEnded(BioUnlockEnd::Due(due))
            );
            assert_eq!(fake.with(|state| state.asked.len()), asked, "no prompt");
            assert!(fake.with(|state| state.file.is_some()));
            fake.with(|state| {
                state.facts = Some(BootFacts {
                    boot_count: 1,
                    elapsed_ms: HOUR_MS,
                });
            });
        }
        // No boot identity: no fingerprint.
        fake.with(|state| state.facts = None);
        assert_eq!(
            only(bio(&mut worker, BioJob::Unlock { texts: texts() })),
            BioOutcome::UnlockEnded(BioUnlockEnd::Unavailable)
        );
        // After a reboot, the password unlock refreshes the record with that boot's facts.
        let rebooted = BootFacts {
            boot_count: 9,
            elapsed_ms: 5 * HOUR_MS,
        };
        fake.with(|state| state.facts = Some(rebooted));
        assert!(matches!(
            worker
                .handle(KeyJob::Unlock {
                    password: bytes(PASSWORD)
                })
                .as_slice(),
            [KeyOutcome::Status(Ok(_))]
        ));
        worker.lock();
        assert_eq!(
            only(bio(&mut worker, BioJob::Peek)),
            BioOutcome::Peeked {
                offer: BioPeek::Ready,
                file: true
            }
        );
        let ticket = start_unlock(&mut worker, &fake);
        assert!(unlocked(&answer_key(&mut worker, &fake, ticket)));
        // A fingerprint session refreshes nothing: 72 hours after that password check the
        // password is due, however many fingerprint unlocks came between.
        worker.lock();
        fake.with(|state| {
            state.facts = Some(BootFacts {
                boot_count: 9,
                elapsed_ms: 5 * HOUR_MS + 72 * HOUR_MS + 1,
            });
        });
        assert_eq!(
            only(bio(&mut worker, BioJob::Unlock { texts: texts() })),
            BioOutcome::UnlockEnded(BioUnlockEnd::Due(PasswordDue::Expired))
        );
    }

    /// A lost key (a finger added, every finger removed, the device PIN removed) deletes the
    /// file and the key; a prompt that ended or was blocked keeps them; every finger removed
    /// drops them at the next look.
    #[test]
    fn a_lost_key_drops_the_file_and_a_cancel_keeps_it() {
        let (mut worker, fake) = worker();
        assert_eq!(
            arm(&mut worker, &fake, KeyLevel::Tee),
            BioOutcome::Enabled(Ok(()))
        );
        worker.lock();
        for (fail, end) in [
            (BioFail::Back, BioUnlockEnd::Back),
            (BioFail::Blocked, BioUnlockEnd::Blocked),
        ] {
            let ticket = start_unlock(&mut worker, &fake);
            assert_eq!(
                only(bio(
                    &mut worker,
                    BioJob::Answer {
                        ticket,
                        answer: Err(fail),
                    }
                )),
                BioOutcome::UnlockEnded(end)
            );
            assert!(fake.with(|state| state.file.is_some() && state.key.is_some()));
        }
        let ticket = start_unlock(&mut worker, &fake);
        assert_eq!(
            only(bio(
                &mut worker,
                BioJob::Answer {
                    ticket,
                    answer: Err(BioFail::KeyLost),
                }
            )),
            BioOutcome::UnlockEnded(BioUnlockEnd::Dropped)
        );
        assert!(fake.with(|state| state.file.is_none() && state.key.is_none()));
        assert_eq!(
            only(bio(&mut worker, BioJob::Unlock { texts: texts() })),
            BioOutcome::UnlockEnded(BioUnlockEnd::Unavailable)
        );
        // On again, then every fingerprint removed: the next look drops it.
        assert!(unlocked(&worker.handle(KeyJob::Unlock {
            password: bytes(PASSWORD)
        })));
        assert_eq!(
            arm(&mut worker, &fake, KeyLevel::Tee),
            BioOutcome::Enabled(Ok(()))
        );
        fake.with(|state| state.enrolled = false);
        assert_eq!(
            only(bio(&mut worker, BioJob::Peek)),
            BioOutcome::Peeked {
                offer: BioPeek::NotEnrolled,
                file: false
            }
        );
        assert!(fake.with(|state| state.file.is_none() && state.key.is_none()));
    }

    /// A wrong key (a file of another bio key: the record does not open) and a damaged file are
    /// deleted with the key; a key of a level the platform refuses is never used.
    #[test]
    fn a_file_that_does_not_open_is_dropped_and_a_weak_key_is_refused() {
        let (mut worker, fake) = worker();
        fake.with(|state| state.software_ok = false);
        assert_eq!(
            arm(&mut worker, &fake, KeyLevel::Software),
            BioOutcome::Enabled(Err(BioRefusal::Failed))
        );
        assert!(fake.with(|state| state.file.is_none() && state.key.is_none()));
        assert_eq!(
            arm(&mut worker, &fake, KeyLevel::StrongBox),
            BioOutcome::Enabled(Ok(()))
        );
        worker.lock();
        let ticket = start_unlock(&mut worker, &fake);
        let out = bio(
            &mut worker,
            BioJob::Answer {
                ticket,
                answer: Ok(BioReply::Opened(
                    yw_core::vault::bio::BioKey::from_answer(&[3; 32]).unwrap(),
                )),
            },
        );
        assert_eq!(only(out), BioOutcome::UnlockEnded(BioUnlockEnd::Dropped));
        assert!(fake.with(|state| state.file.is_none() && state.key.is_none()));
        assert_eq!(status(&worker), Some(VaultStatus::Locked));
        fake.with(|state| state.file = Some(vec![1; 10]));
        assert_eq!(
            only(bio(&mut worker, BioJob::Peek)),
            BioOutcome::Peeked {
                offer: BioPeek::Off,
                file: false
            }
        );
        assert!(fake.with(|state| state.file.is_none()));
    }

    /// Turning it off asks for the password (a wrong one changes nothing); the meta's own "off"
    /// deletes without one; a password change deletes first and is refused when it cannot.
    #[test]
    fn disable_and_password_change_delete_the_file_and_key() {
        let (mut worker, fake) = worker();
        assert_eq!(
            arm(&mut worker, &fake, KeyLevel::Tee),
            BioOutcome::Enabled(Ok(()))
        );
        assert_eq!(
            only(bio(
                &mut worker,
                BioJob::Disable {
                    password: Some(bytes("wrong password!!"))
                }
            )),
            BioOutcome::Disabled(Err(VaultError::UnlockFailed))
        );
        assert!(fake.with(|state| state.file.is_some()));
        assert_eq!(
            only(bio(
                &mut worker,
                BioJob::Disable {
                    password: Some(bytes(PASSWORD))
                }
            )),
            BioOutcome::Disabled(Ok(()))
        );
        assert!(fake.with(|state| state.file.is_none() && state.key.is_none()));
        assert_eq!(
            arm(&mut worker, &fake, KeyLevel::Tee),
            BioOutcome::Enabled(Ok(()))
        );
        assert_eq!(
            only(bio(&mut worker, BioJob::Disable { password: None })),
            BioOutcome::Disabled(Ok(()))
        );
        assert!(fake.with(|state| state.file.is_none()));
        // The password change: a delete that fails refuses the change.
        assert_eq!(
            arm(&mut worker, &fake, KeyLevel::Tee),
            BioOutcome::Enabled(Ok(()))
        );
        fake.with(|state| state.delete_fails = true);
        let change = |worker: &mut KeyWorker| {
            worker.handle(KeyJob::ChangePassword {
                old: bytes(PASSWORD),
                new: bytes("another bio test password"),
            })
        };
        // 2026-12-13 (A7-12, review F07): and says fingerprint unlock is off (fail closed:
        // the delete may have taken part of it).
        assert!(matches!(
            change(&mut worker).as_slice(),
            [
                KeyOutcome::PasswordChanged(Err(VaultError::Storage(_))),
                KeyOutcome::Bio(BioOutcome::DroppedForPassword)
            ]
        ));
        fake.with(|state| state.delete_fails = false);
        // A wrong current password: the file and the key went first, and the answer says so
        // (before, only the change's failure, so the meta still said on).
        let wrong = worker.handle(KeyJob::ChangePassword {
            old: bytes("wrong password!!"),
            new: bytes("another bio test password"),
        });
        assert!(matches!(
            wrong.as_slice(),
            [
                KeyOutcome::PasswordChanged(Err(VaultError::UnlockFailed)),
                KeyOutcome::Bio(BioOutcome::DroppedForPassword)
            ]
        ));
        assert!(fake.with(|state| state.file.is_none() && state.key.is_none()));
        assert_eq!(
            arm(&mut worker, &fake, KeyLevel::Tee),
            BioOutcome::Enabled(Ok(()))
        );
        assert!(matches!(
            change(&mut worker).as_slice(),
            [KeyOutcome::PasswordChanged(Ok(_))]
        ));
        assert!(fake.with(|state| state.file.is_none() && state.key.is_none()));
    }

    /// 2026-12-04 (A5-4 review): the reset deletes the file and the key first and is refused,
    /// moving nothing, when it cannot; a platform that refuses every reset deletes nothing.
    #[test]
    fn a_reset_deletes_first_and_is_refused_when_it_cannot() {
        let reset = |worker: &mut KeyWorker| {
            worker.handle(KeyJob::ResetWallet {
                stamp: "20261204T000000Z".to_owned(),
                include_settings: false,
                lang: Lang::Ko,
            })
        };
        // A platform that refuses the reset: the file and the key stay.
        let (mut refused, fake) = worker();
        assert_eq!(
            arm(&mut refused, &fake, KeyLevel::Tee),
            BioOutcome::Enabled(Ok(()))
        );
        fake.with(|state| state.moved = None);
        assert!(matches!(
            reset(&mut refused).as_slice(),
            [KeyOutcome::WalletReset(Err(ResetError::Folder(
                StorageError::Io(9)
            )))]
        ));
        assert!(fake.with(|state| state.file.is_some() && state.key.is_some()));
        // Even a failed move closes the old vault. Only Load may reopen what remains.
        let unlock = || KeyJob::Unlock {
            password: bytes(PASSWORD),
        };
        assert!(matches!(
            refused.handle(unlock()).as_slice(),
            [KeyOutcome::Status(Err(VaultError::InvalidState))]
        ));
        refused.handle(KeyJob::Load);
        assert!(matches!(
            refused.handle(unlock()).as_slice(),
            [KeyOutcome::Status(Ok(VaultStatus::Unlocked { .. }))]
        ));
        // A delete that fails: refused before anything moves.
        let (mut worker, fake) = worker();
        assert_eq!(
            arm(&mut worker, &fake, KeyLevel::Tee),
            BioOutcome::Enabled(Ok(()))
        );
        fake.with(|state| state.delete_fails = true);
        assert!(matches!(
            reset(&mut worker).as_slice(),
            [KeyOutcome::WalletReset(Err(ResetError::Folder(_)))]
        ));
        assert_eq!(fake.with(|state| state.moved), Some(0));
        assert!(worker.vault.is_none());
        // It goes: the file and the key first, then the move. 2026-12-04 (A5-5 review):
        // fingerprint approval's key goes too, so the new wallet's first approval is not
        // "unknown" (a refused reset above kept it).
        fake.with(|state| {
            state.delete_fails = false;
            state.confirm = Some(true);
        });
        assert!(matches!(
            reset(&mut worker).as_slice(),
            [KeyOutcome::WalletReset(Ok(_))]
        ));
        assert!(
            fake.with(|state| state.file.is_none()
                && state.key.is_none()
                && state.confirm.is_none())
        );
        assert_eq!(fake.with(|state| state.moved), Some(1));
    }

    /// Without a platform (Windows) every job says "unavailable" and nothing runs.
    #[test]
    fn without_a_platform_nothing_is_offered() {
        let mut worker = KeyWorker::new(
            &temp_name("bio-none"),
            super::super::platform::testing::deps(),
        );
        assert_eq!(
            only(bio(&mut worker, BioJob::Peek)),
            BioOutcome::Peeked {
                offer: BioPeek::Unavailable,
                file: false
            }
        );
        assert_eq!(
            only(bio(&mut worker, BioJob::Unlock { texts: texts() })),
            BioOutcome::UnlockEnded(BioUnlockEnd::Unavailable)
        );
        // 2026-12-04 A5-5: a fingerprint approval without a platform is blocked, never skipped.
        assert_eq!(
            only(confirm(&mut worker, 1, BioConfirm::Never)),
            BioOutcome::Confirm {
                id: 1,
                end: ConfirmEnd::Blocked(ConfirmBlock::Unavailable)
            }
        );
    }

    // ----- fingerprint approval (2026-12-04 A5-5, spec/15 §6.4) -----------------------------

    const DIGEST: [u8; 32] = [0x5a; 32];

    fn confirm(worker: &mut KeyWorker, id: u64, state: BioConfirm) -> Vec<KeyOutcome> {
        bio(
            worker,
            BioJob::Confirm {
                id,
                digest: DIGEST,
                state,
                texts: texts(),
            },
        )
    }

    fn confirm_on(worker: &mut KeyWorker, password: &str) -> BioOutcome {
        only(bio(
            worker,
            BioJob::ConfirmOn {
                password: bytes(password),
            },
        ))
    }

    /// Starts an "on" confirmation and returns its prompt's ticket (the digest is the one asked).
    fn start_confirm(worker: &mut KeyWorker, fake: &FakeBio, id: u64) -> u64 {
        assert_eq!(
            only(confirm(worker, id, BioConfirm::On)),
            BioOutcome::ConfirmPrompting { id }
        );
        let Some(Asked::Confirm(ticket, digest)) = fake.last() else {
            unreachable!("no confirmation prompt");
        };
        assert_eq!(digest, DIGEST);
        ticket
    }

    fn answer(
        worker: &mut KeyWorker,
        ticket: u64,
        answer: Result<BioReply, BioFail>,
    ) -> Vec<KeyOutcome> {
        bio(worker, BioJob::Answer { ticket, answer })
    }

    /// The gate's whole table (spec/15 §6.4): only "on" with its key prompts; "off" without a
    /// key and "never" with nothing left skip; a key without a value, `bio.ywb` without a value
    /// and a Keystore that cannot answer are "unknown" (written only when the evidence is on the
    /// device); "unknown" stays unknown; "on" without a usable key is blocked; "on" with a key
    /// the locked device would not set up goes back (2026-12-04 A5-5 review). Nothing that is
    /// not "off"/"never with nothing" ever skips.
    #[test]
    fn the_confirm_gate_table() {
        use ConfirmEnd::{Blocked, Skip, Unknown};
        let states = [
            BioConfirm::Never,
            BioConfirm::On,
            BioConfirm::Off,
            BioConfirm::Unknown,
        ];
        let keys = [
            ConfirmKey::Absent,
            ConfirmKey::Present,
            ConfirmKey::Invalid,
            ConfirmKey::Unknown,
            ConfirmKey::Locked,
        ];
        for state in states {
            for key in keys {
                for file in [None, Some(false), Some(true)] {
                    let got = confirm_gate(state, key, file);
                    let want = match (state, key) {
                        (BioConfirm::On, ConfirmKey::Present) => None,
                        (BioConfirm::On, ConfirmKey::Absent | ConfirmKey::Invalid) => {
                            Some(Blocked(ConfirmBlock::KeyLost))
                        }
                        (BioConfirm::On, ConfirmKey::Unknown) => {
                            Some(Blocked(ConfirmBlock::Unavailable))
                        }
                        (BioConfirm::On, ConfirmKey::Locked) => Some(ConfirmEnd::Back),
                        (BioConfirm::Unknown, _) | (_, ConfirmKey::Unknown) => {
                            Some(Unknown { write: false })
                        }
                        (_, ConfirmKey::Present | ConfirmKey::Invalid | ConfirmKey::Locked) => {
                            Some(Unknown { write: true })
                        }
                        (BioConfirm::Off, ConfirmKey::Absent) => Some(Skip),
                        (_, ConfirmKey::Absent) => Some(match file {
                            Some(false) => Skip,
                            Some(true) => Unknown { write: true },
                            None => Unknown { write: false },
                        }),
                    };
                    assert_eq!(got, want, "{state:?} {key:?} {file:?}");
                    if got == Some(Skip) {
                        assert!(
                            state == BioConfirm::Off && key == ConfirmKey::Absent
                                || state == BioConfirm::Never
                                    && key == ConfirmKey::Absent
                                    && file == Some(false),
                            "{state:?} {key:?} {file:?} skipped"
                        );
                    }
                }
            }
        }
    }

    /// Turning it on asks the password and makes the key; an "on" approval prompts with its own
    /// digest and counts only a fingerprint whose MAC was computed with a key of an allowed level;
    /// a second answer of the same ticket does nothing; back, blocked and a lost key end so; a
    /// finger enrolled (the key invalid) blocks with no prompt and never turns it off.
    #[test]
    fn a_confirmation_counts_only_its_own_fresh_success() {
        let (mut worker, fake) = worker();
        assert_eq!(
            confirm_on(&mut worker, "not the password"),
            BioOutcome::ConfirmSet(Err(BioRefusal::Vault(VaultError::UnlockFailed)))
        );
        assert_eq!(fake.with(|state| state.confirm), None);
        assert_eq!(
            confirm_on(&mut worker, PASSWORD),
            BioOutcome::ConfirmSet(Ok(true))
        );
        assert_eq!(fake.with(|state| state.confirm), Some(true));
        let ticket = start_confirm(&mut worker, &fake, 7);
        assert_eq!(
            only(answer(
                &mut worker,
                ticket,
                Ok(BioReply::Confirmed {
                    level: KeyLevel::Tee
                })
            )),
            BioOutcome::Confirm {
                id: 7,
                end: ConfirmEnd::Confirmed
            }
        );
        // The same success again: no prompt holds that ticket.
        assert!(
            answer(
                &mut worker,
                ticket,
                Ok(BioReply::Confirmed {
                    level: KeyLevel::Tee
                })
            )
            .is_empty()
        );
        fake.with(|state| state.software_ok = false);
        for (reply, end) in [
            (Err(BioFail::Back), ConfirmEnd::Back),
            (
                Err(BioFail::Blocked),
                ConfirmEnd::Blocked(ConfirmBlock::Failed),
            ),
            (
                Err(BioFail::KeyLost),
                ConfirmEnd::Blocked(ConfirmBlock::KeyLost),
            ),
            (
                Ok(BioReply::Confirmed {
                    level: KeyLevel::Software,
                }),
                ConfirmEnd::Blocked(ConfirmBlock::Failed),
            ),
            (
                Ok(BioReply::Confirmed {
                    level: KeyLevel::Unknown,
                }),
                ConfirmEnd::Blocked(ConfirmBlock::Failed),
            ),
            (
                Ok(BioReply::Sealed {
                    wrapped: WRAPPED,
                    level: KeyLevel::Tee,
                }),
                ConfirmEnd::Blocked(ConfirmBlock::Failed),
            ),
        ] {
            let ticket = start_confirm(&mut worker, &fake, 8);
            assert_eq!(
                only(answer(&mut worker, ticket, reply)),
                BioOutcome::Confirm { id: 8, end }
            );
        }
        // A finger enrolled: the key is invalid; blocked with no prompt, the key is not deleted
        // and nothing is turned off.
        fake.with(|state| state.confirm = Some(false));
        let asked = fake.with(|state| state.asked.len());
        assert_eq!(
            only(confirm(&mut worker, 9, BioConfirm::On)),
            BioOutcome::Confirm {
                id: 9,
                end: ConfirmEnd::Blocked(ConfirmBlock::KeyLost)
            }
        );
        assert_eq!(fake.with(|state| state.asked.len()), asked);
        assert_eq!(fake.with(|state| state.confirm), Some(false));
        // The password makes the key again and the next approval prompts.
        assert_eq!(
            confirm_on(&mut worker, PASSWORD),
            BioOutcome::ConfirmSet(Ok(true))
        );
        start_confirm(&mut worker, &fake, 10);
        // A key of a refused level is not kept.
        fake.with(|state| state.confirm_level = KeyLevel::Software);
        assert_eq!(
            confirm_on(&mut worker, PASSWORD),
            BioOutcome::ConfirmSet(Err(BioRefusal::Failed))
        );
        assert_eq!(fake.with(|state| state.confirm), None);
    }

    /// The states without a prompt: "off" and "never" with nothing left skip; a key without a
    /// value (ㄱ), `bio.ywb` without a value (ㄴ) and a Keystore that cannot answer are unknown;
    /// "on" with no key is blocked; the device that cannot ask blocks an "on".
    #[test]
    fn a_confirmation_without_a_prompt() {
        let (mut worker, fake) = worker();
        let end = |worker: &mut KeyWorker, state| match only(confirm(worker, 3, state)) {
            BioOutcome::Confirm { id: 3, end } => end,
            other => unreachable!("{other:?}"),
        };
        assert_eq!(end(&mut worker, BioConfirm::Never), ConfirmEnd::Skip);
        assert_eq!(end(&mut worker, BioConfirm::Off), ConfirmEnd::Skip);
        assert_eq!(
            end(&mut worker, BioConfirm::On),
            ConfirmEnd::Blocked(ConfirmBlock::KeyLost)
        );
        assert_eq!(
            end(&mut worker, BioConfirm::Unknown),
            ConfirmEnd::Unknown { write: false }
        );
        // (ㄴ): fingerprint unlock's file without a value.
        assert_eq!(
            arm(&mut worker, &fake, KeyLevel::Tee),
            BioOutcome::Enabled(Ok(()))
        );
        assert_eq!(
            end(&mut worker, BioConfirm::Never),
            ConfirmEnd::Unknown { write: true }
        );
        assert_eq!(end(&mut worker, BioConfirm::Off), ConfirmEnd::Skip);
        // (ㄱ): the key without a value or with "off".
        fake.with(|state| state.confirm = Some(true));
        for state in [BioConfirm::Never, BioConfirm::Off] {
            assert_eq!(end(&mut worker, state), ConfirmEnd::Unknown { write: true });
        }
        // The Keystore cannot say.
        fake.with(|state| state.confirm_mute = true);
        assert_eq!(
            end(&mut worker, BioConfirm::On),
            ConfirmEnd::Blocked(ConfirmBlock::Unavailable)
        );
        assert_eq!(
            end(&mut worker, BioConfirm::Off),
            ConfirmEnd::Unknown { write: false }
        );
        fake.with(|state| state.confirm_mute = false);
        // No strong fingerprint enrolled: "on" is blocked before any prompt.
        fake.with(|state| state.enrolled = false);
        assert_eq!(
            end(&mut worker, BioConfirm::On),
            ConfirmEnd::Blocked(ConfirmBlock::Unavailable)
        );
        assert!(fake.with(|state| {
            state
                .asked
                .iter()
                .all(|asked| !matches!(asked, Asked::Confirm(..)))
        }));
    }

    /// A lock cancels the prompt and drops its late success; a cancel of the ask drops it, a
    /// cancel of another ask does not; a newer ask takes the prompt (the older one's answer is
    /// dropped); a fingerprint unlock or turning unlock on gives a pending ask its "back".
    #[test]
    fn a_lock_or_a_cancel_drops_the_confirmation() {
        let (mut worker, fake) = worker();
        assert_eq!(
            confirm_on(&mut worker, PASSWORD),
            BioOutcome::ConfirmSet(Ok(true))
        );
        let success = || {
            Ok(BioReply::Confirmed {
                level: KeyLevel::Tee,
            })
        };
        let ticket = start_confirm(&mut worker, &fake, 1);
        worker.lock();
        assert_eq!(fake.with(|state| state.cancelled.clone()), vec![ticket]);
        assert!(answer(&mut worker, ticket, success()).is_empty());
        assert!(unlocked(&worker.handle(KeyJob::Unlock {
            password: bytes(PASSWORD)
        })));
        let ticket = start_confirm(&mut worker, &fake, 2);
        assert!(bio(&mut worker, BioJob::ConfirmCancel { id: 1 }).is_empty());
        assert!(bio(&mut worker, BioJob::ConfirmCancel { id: 2 }).is_empty());
        assert!(fake.with(|state| state.cancelled.contains(&ticket)));
        assert!(answer(&mut worker, ticket, success()).is_empty());
        let older = start_confirm(&mut worker, &fake, 3);
        let newer = start_confirm(&mut worker, &fake, 4);
        assert!(answer(&mut worker, older, success()).is_empty());
        assert_eq!(
            only(answer(&mut worker, newer, success())),
            BioOutcome::Confirm {
                id: 4,
                end: ConfirmEnd::Confirmed
            }
        );
        // Turning unlock on while an ask's prompt is up: the ask goes back first.
        start_confirm(&mut worker, &fake, 5);
        let out = bio(
            &mut worker,
            BioJob::Arm {
                password: bytes(PASSWORD),
                texts: texts(),
                confirm: false,
            },
        );
        assert!(matches!(
            out.as_slice(),
            [
                KeyOutcome::Bio(BioOutcome::Confirm {
                    id: 5,
                    end: ConfirmEnd::Back
                }),
                KeyOutcome::Bio(BioOutcome::Prompting)
            ]
        ));
        // And an ask while that seal prompt is up goes back without a prompt.
        assert_eq!(
            only(confirm(&mut worker, 6, BioConfirm::On)),
            BioOutcome::Confirm {
                id: 6,
                end: ConfirmEnd::Back
            }
        );
    }

    /// Turning unlock on with `confirm` makes `yw.confirm.v1` after the seal (approval on by
    /// default); a cancelled seal makes none. Turning approval off checks the password only; the
    /// delete is its own job, after the wallet wrote "off".
    #[test]
    fn arm_with_confirm_and_turning_it_off() {
        let (mut worker, fake) = worker();
        let arm_with = |worker: &mut KeyWorker, fail: Option<BioFail>| {
            assert_eq!(
                only(bio(
                    worker,
                    BioJob::Arm {
                        password: bytes(PASSWORD),
                        texts: texts(),
                        confirm: true,
                    }
                )),
                BioOutcome::Prompting
            );
            let Some(Asked::Seal(ticket, _)) = fake.last() else {
                unreachable!("no seal prompt");
            };
            answer(
                worker,
                ticket,
                fail.map_or(
                    Ok(BioReply::Sealed {
                        wrapped: WRAPPED,
                        level: KeyLevel::Tee,
                    }),
                    Err,
                ),
            )
        };
        assert_eq!(
            only(arm_with(&mut worker, Some(BioFail::Back))),
            BioOutcome::Enabled(Err(BioRefusal::Cancelled))
        );
        assert_eq!(fake.with(|state| state.confirm), None);
        let out = arm_with(&mut worker, None);
        assert!(matches!(
            out.as_slice(),
            [
                KeyOutcome::Bio(BioOutcome::Enabled(Ok(()))),
                KeyOutcome::Bio(BioOutcome::ConfirmSet(Ok(true)))
            ]
        ));
        assert_eq!(fake.with(|state| state.confirm), Some(true));
        // 2026-12-04 (A5-5 review): a key of a refused level is no approval: unlock is on, the
        // approval's answer is a failure (the wallet writes "off" for it) and no key is left.
        fake.with(|state| {
            state.confirm = None;
            state.confirm_level = KeyLevel::Unknown;
        });
        let out = arm_with(&mut worker, None);
        assert!(matches!(
            out.as_slice(),
            [
                KeyOutcome::Bio(BioOutcome::Enabled(Ok(()))),
                KeyOutcome::Bio(BioOutcome::ConfirmSet(Err(BioRefusal::Failed)))
            ]
        ));
        assert_eq!(fake.with(|state| state.confirm), None);
        fake.with(|state| state.confirm_level = KeyLevel::Tee);
        assert_eq!(
            confirm_on(&mut worker, PASSWORD),
            BioOutcome::ConfirmSet(Ok(true))
        );
        assert_eq!(
            only(bio(
                &mut worker,
                BioJob::ConfirmOff {
                    password: bytes("wrong password!!")
                }
            )),
            BioOutcome::ConfirmSet(Err(BioRefusal::Vault(VaultError::UnlockFailed)))
        );
        assert_eq!(
            only(bio(
                &mut worker,
                BioJob::ConfirmOff {
                    password: bytes(PASSWORD)
                }
            )),
            BioOutcome::ConfirmSet(Ok(false))
        );
        // The password alone deletes nothing.
        assert_eq!(fake.with(|state| state.confirm), Some(true));
        assert_eq!(
            only(bio(&mut worker, BioJob::ConfirmDelete)),
            BioOutcome::ConfirmDeleted(true)
        );
        assert_eq!(fake.with(|state| state.confirm), None);
        // Turning unlock off leaves approval's key alone.
        assert_eq!(
            confirm_on(&mut worker, PASSWORD),
            BioOutcome::ConfirmSet(Ok(true))
        );
        assert_eq!(
            only(bio(
                &mut worker,
                BioJob::Disable {
                    password: Some(bytes(PASSWORD))
                }
            )),
            BioOutcome::Disabled(Ok(()))
        );
        assert_eq!(fake.with(|state| state.confirm), Some(true));
    }
}
