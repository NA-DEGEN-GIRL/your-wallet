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
}

impl fmt::Debug for BioReply {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sealed { level, .. } => write!(formatter, "Sealed({level:?})"),
            Self::Opened(_) => formatter.write_str("Opened(..)"),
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
    },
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
}

/// What the worker holds while a prompt is up.
pub(super) enum BioPending {
    /// Turning on: the bio key and the password for `seal_bio` (wiped on drop).
    Seal {
        ticket: u64,
        key: BioKey,
        password: Zeroizing<Vec<u8>>,
    },
    /// Unlocking.
    Open { ticket: u64 },
}

impl BioPending {
    const fn ticket(&self) -> u64 {
        match self {
            Self::Seal { ticket, .. } | Self::Open { ticket } => *ticket,
        }
    }
}

fn one(outcome: BioOutcome) -> Vec<KeyOutcome> {
    vec![KeyOutcome::Bio(outcome)]
}

fn storage_word(error: StorageError) -> &'static str {
    crate::errors::storage_name(error)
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
            BioJob::Arm { password, texts } => self.bio_arm(password, &texts),
            BioJob::Disable { password } => one(BioOutcome::Disabled(self.bio_disable(password))),
            BioJob::Answer { ticket, answer } => self.bio_answer(ticket, answer),
        }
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
        self.bio_lock();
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

    fn bio_arm(&mut self, bytes: Zeroizing<Vec<u8>>, texts: &BioTexts) -> Vec<KeyOutcome> {
        self.bio_lock();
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
        });
        one(BioOutcome::Prompting)
    }

    fn bio_disable(&mut self, bytes: Option<Zeroizing<Vec<u8>>>) -> Result<(), VaultError> {
        if let Some(bytes) = bytes {
            let password = password(&bytes).map_err(|_| VaultError::UnlockFailed)?;
            let _kdf = self.kdf(KdfRuns::One)?;
            self.vault()?.check_password(&password)?;
        }
        self.bio_lock();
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
            Some(BioPending::Seal { key, password, .. }) => {
                let reply = match answer {
                    Ok(BioReply::Sealed { wrapped, level }) => Ok((wrapped, level)),
                    Ok(BioReply::Opened(_)) | Err(BioFail::Blocked | BioFail::KeyLost) => {
                        Err(BioRefusal::Failed)
                    }
                    Err(BioFail::Back) => Err(BioRefusal::Cancelled),
                };
                one(BioOutcome::Enabled(self.bio_seal(&key, &password, reply)))
            }
            Some(BioPending::Open { .. }) => self.bio_open(answer),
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
            Ok(BioReply::Sealed { .. }) | Err(BioFail::Blocked) => {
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
        BioReply, BioStatus, BioTexts, BioUnlockEnd, BootFacts, KeyLevel, PasswordDue,
        WRAPPED_KEY_LEN,
    };
    use crate::events::{KeyJob, KeyOutcome};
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
    }

    /// The fake device: `bio.ywb`, the Keystore key, the sensor, the clock.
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
        let fake = FakeBio::new();
        let deps = KeyDeps {
            platform: Box::new(BioMem(MemPlatform::default(), fake.clone())),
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
        assert!(matches!(
            change(&mut worker).as_slice(),
            [KeyOutcome::PasswordChanged(Err(VaultError::Storage(_)))]
        ));
        fake.with(|state| state.delete_fails = false);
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
        // It goes: the file and the key first, then the move.
        fake.with(|state| state.delete_fails = false);
        assert!(matches!(
            reset(&mut worker).as_slice(),
            [KeyOutcome::WalletReset(Ok(_))]
        ));
        assert!(fake.with(|state| state.file.is_none() && state.key.is_none()));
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
    }
}
