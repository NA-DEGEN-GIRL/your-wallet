//! Fingerprint unlock, the wallet's half (spec/15 §6.1–§6.3; 2026-12-04 A5-4). Android only:
//! nothing here runs unless the shell's `Services::biometrics` is on (Windows: off), and the key
//! worker's platform decides what the device can do (`workers::key::bio`).
//!
//! - The lock screen (S07) asks the worker what it may offer (`BioJob::Peek`) each time the
//!   wallet is `Locked`; `지문으로 잠금 해제` is drawn only for [`BioPeek::Ready`], and a reboot,
//!   72 hours or a clock that went back say why the password is due instead, before any prompt.
//! - Settings → 보안 `지문 잠금 해제`: `켜기` and `끄기` each ask the password first (W03); the
//!   meta's `android_bio_unlock` follows (spec/02 §5.3). After every meta load the wallet makes
//!   the file follow the meta (off with a file: the file and key are deleted) and the meta follow
//!   a file that is gone (on without a file: off, with a notice).
//! - A password change turns it off (the worker deletes the file and key first).
//!
//! Fingerprint approval (spec/15 §6.4; 2026-12-04 A5-5): Settings → 보안 `지문 승인` with
//! `켜기`/`끄기` behind W03 (the meta's `android_bio_confirm`: on, off, unknown or absent);
//! turning unlock on turns it on too when it was never set. The approval flow asks the worker
//! right before the consume (`Wallet::consume_or_confirm`, `app_approval.rs`) and takes the
//! answer only for the window, digest and view it asked for. Blocked and unknown write "unknown"
//! (when the evidence is on the device) and keep this run's approvals blocked until the password
//! turns it on (a new key) or off; nothing ever turns it off by itself.

use yw_core::secret::Zeroizing;

use crate::approval::flow::ShownId;
use crate::cmd::CorePress;
use crate::events::KeyJob;
use crate::meta::BioConfirm;
use crate::screen::Tone;
use crate::secret::{SecretFormOp, SecretKind};
use crate::wallet::{AppMode, Purpose, Wallet};
use crate::workers::key::bio::{
    BioJob, BioOutcome, BioPeek, BioRefusal, BioTexts, BioUnlockEnd, DIGEST_LEN, PasswordDue,
};

/// What a W03 of fingerprint unlock or approval is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BioAction {
    /// `켜기`.
    Enable,
    /// `끄기`.
    Disable,
    /// Fingerprint approval `켜기` (or making its key again; 2026-12-04 A5-5).
    ConfirmOn,
    /// Fingerprint approval `끄기`.
    ConfirmOff,
}

/// A fingerprint approval asked for (2026-12-04 A5-5): its answer counts only while this window,
/// digest and view are the ones shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ConfirmAsk {
    /// The wallet's number of the ask (the worker's answer names it).
    pub(crate) id: u64,
    /// The approval window it is for.
    pub(crate) shown: ShownId,
    /// The issued request's digest.
    pub(crate) digest: [u8; DIGEST_LEN],
    /// The view drawn when it was asked.
    pub(crate) view_rev: u64,
}

/// Why the lock screen asks for the password (a line under its buttons).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BioNote {
    /// The record says the password is due.
    Due(PasswordDue),
    /// The prompt was blocked (too many tries or another error).
    Blocked,
    /// The file or the key stopped working and both were deleted.
    Dropped,
}

/// The fingerprint state the screens read.
#[derive(Debug, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent facts of the fingerprint screens (2026-12-04 A5-5)"
)]
pub struct BioUi {
    /// The worker's last answer to `BioJob::Peek` (`None`: not asked in this state).
    pub(crate) offer: Option<BioPeek>,
    /// `bio.ywb` was there at that answer.
    pub(crate) file: bool,
    /// A fingerprint unlock's prompt is up.
    pub(crate) prompting: bool,
    /// The lock screen's line.
    pub(crate) note: Option<BioNote>,
    /// The start opens W02 only after the answer, when no fingerprint is offered.
    pub(crate) unlock_after_peek: bool,
    /// One automatic attempt for the pending dApp unlock, cleared by lock.
    pub(crate) dapp_peek: bool,
    /// The W03 job sent (its answer closes W03).
    pub(crate) waiting: Option<BioAction>,
    /// The fingerprint approval waiting for the worker (2026-12-04 A5-5).
    pub(crate) confirm: Option<ConfirmAsk>,
    /// The last ask's number (kept across a lock).
    pub(crate) confirm_seq: u64,
    /// A fingerprint approval was blocked or unknown in this run: every approval stays blocked
    /// until the password turns it on or off (kept across a lock).
    pub(crate) confirm_blocked: bool,
    /// The meta was started afresh or taken from `.prev` (E-VLT-006): the next meta load writes
    /// "unknown" (spec/15 §6.4 (ㄷ); kept across a lock).
    pub(crate) meta_restart: bool,
    /// The `켜기` of fingerprint unlock sent turns approval on too (`BioJob::Arm { confirm }`):
    /// its `ConfirmSet` answers that, not a W03 of the approval card (2026-12-04 A5-5 review).
    pub(crate) arm_confirm: bool,
}

/// Fixed texts of fingerprint unlock (spec/14 §5).
pub mod text {
    yw_core::texts! {
        /// The prompt's title (unlock).
        PROMPT_UNLOCK_TITLE = "지문으로 잠금 해제" / "Unlock with fingerprint";
        /// The prompt's line (unlock).
        PROMPT_UNLOCK_SUBTITLE = "Your Wallet을 열려면 등록된 지문을 대세요."
            / "Touch the sensor with an enrolled finger to open Your Wallet.";
        /// The prompt's title (turning it on).
        PROMPT_ARM_TITLE = "지문 잠금 해제 켜기" / "Turn on fingerprint unlock";
        /// The prompt's line (turning it on).
        PROMPT_ARM_SUBTITLE = "이 기기에 등록된 지문으로 확인하세요."
            / "Confirm with a fingerprint enrolled on this device.";
        /// The prompt's one button.
        PROMPT_CANCEL = "취소" / "Cancel";
        /// The notice after turning it on.
        ENABLED = "지문 잠금 해제를 켰습니다. 기기를 다시 켠 뒤, 마지막 비밀번호 확인 뒤 72시간이 지나면, 지문을 추가하거나 지우면 다시 비밀번호가 필요합니다."
            / "Fingerprint unlock is on. The password is needed again after the device restarts, 72 hours after the last password check, and when a fingerprint is added or removed.";
        /// The notice after turning it off.
        DISABLED = "지문 잠금 해제를 껐습니다. 지문 키와 파일을 지웠습니다."
            / "Fingerprint unlock is off. Its fingerprint key and file were deleted.";
        /// The notice when turning it on was cancelled at the prompt.
        ENABLE_CANCELLED = "지문 확인을 취소해 지문 잠금 해제를 켜지 않았습니다."
            / "The fingerprint check was cancelled, so fingerprint unlock was not turned on.";
        /// The notice when turning it on failed.
        ENABLE_FAILED = "지문 잠금 해제를 켜지 못했습니다. 지문 키를 만들거나 파일을 쓰지 못했습니다. 아무것도 남기지 않았습니다."
            / "Fingerprint unlock could not be turned on: the fingerprint key or its file could not be made. Nothing was left behind.";
        /// The notice when the device cannot.
        UNAVAILABLE = "이 기기에서는 지문 잠금 해제를 쓸 수 없습니다(강한 지문 센서, 측정된 Android 버전, 부팅 식별이 필요합니다)."
            / "Fingerprint unlock is not available on this device (it needs a strong fingerprint sensor, a measured Android version and a boot identity).";
        /// The notice when no fingerprint is enrolled.
        NOT_ENROLLED = "기기 설정에 지문을 먼저 등록하세요." / "Enrol a fingerprint in the device settings first.";
        /// The notice when the file left and the meta still said on.
        TURNED_OFF = "지문 잠금 해제가 꺼졌습니다. 지문이 바뀌었거나 지문 파일이 더 이상 맞지 않습니다. 다시 쓰려면 설정 → 보안에서 켜세요."
            / "Fingerprint unlock was turned off: a fingerprint changed or its file no longer fits. To use it again, turn it on in Settings → Security.";
        /// S07's line: the device restarted.
        DUE_REBOOT = "기기를 다시 켰으므로 비밀번호가 필요합니다." / "The device restarted, so the password is needed.";
        /// S07's line: 72 hours.
        DUE_EXPIRED = "마지막 비밀번호 확인 뒤 72시간이 지나 비밀번호가 필요합니다."
            / "72 hours have passed since the last password check, so the password is needed.";
        /// S07's line: the clock went back.
        DUE_BACKWARDS = "기기 시간이 이상해 비밀번호가 필요합니다." / "The device time looks wrong, so the password is needed.";
        /// S07's line: blocked.
        BLOCKED = "지문을 지금 쓸 수 없습니다(시도가 너무 많았거나 오류). 비밀번호를 입력하세요."
            / "The fingerprint cannot be used now (too many tries or an error). Enter the password.";
        /// S07's line: the file was dropped.
        DROPPED = "지문이 바뀌었거나 지문 파일이 맞지 않아 지문 잠금 해제를 지웠습니다. 비밀번호를 입력하세요."
            / "A fingerprint changed or its file no longer fits, so fingerprint unlock was removed. Enter the password.";
        /// Fingerprint approval's prompt title (2026-12-04 A5-5, spec/15 §6.4).
        PROMPT_CONFIRM_TITLE = "지문으로 승인" / "Approve with fingerprint";
        /// Its line.
        PROMPT_CONFIRM_SUBTITLE = "승인 창에 보이는 요청을 승인하려면 등록된 지문을 대세요."
            / "Touch the sensor with an enrolled finger to approve the request shown in the approval window.";
        /// The notice after turning fingerprint approval on.
        CONFIRM_ENABLED = "지문 승인을 켰습니다. 승인할 때마다 지문을 한 번 더 확인합니다."
            / "Fingerprint approval is on. Every approval asks for a fingerprint once more.";
        /// The notice after turning it off.
        CONFIRM_DISABLED = "지문 승인을 껐습니다. 승인 키를 지웠습니다."
            / "Fingerprint approval is off. Its key was deleted.";
        /// The notice when its key could not be deleted.
        CONFIRM_DELETE_FAILED = "지문 승인은 꺼졌지만 승인 키를 지우지 못했습니다. 다음 승인은 막히므로 설정 → 보안에서 비밀번호로 다시 끄세요."
            / "Fingerprint approval is off, but its key could not be deleted. The next approval is blocked: turn it off again with the password in Settings → Security.";
        /// The notice when turning it on failed.
        CONFIRM_FAILED = "지문 승인을 켜지 못했습니다(승인 키를 만들지 못했습니다)."
            / "Fingerprint approval could not be turned on (its key could not be made).";
        /// The notice when turning unlock on could not turn approval on too.
        CONFIRM_NOT_WITH_UNLOCK = "지문 잠금 해제는 켰지만 지문 승인은 켜지 못했습니다. 설정 → 보안에서 따로 켤 수 있습니다."
            / "Fingerprint unlock is on, but fingerprint approval could not be turned on. You can turn it on in Settings → Security.";
    }
}

impl Wallet {
    /// Asks the worker what fingerprint unlock offers now (nothing without the platform flag).
    pub(crate) fn bio_ask(&mut self) {
        if !self.services.biometrics {
            return;
        }
        self.bio.prompting = false;
        self.key(KeyJob::Bio(BioJob::Peek));
    }

    /// The prompt's texts in the app language.
    fn bio_texts(&self, arm: bool) -> BioTexts {
        let lang = self.settings.language;
        let (title, subtitle) = if arm {
            (text::PROMPT_ARM_TITLE, text::PROMPT_ARM_SUBTITLE)
        } else {
            (text::PROMPT_UNLOCK_TITLE, text::PROMPT_UNLOCK_SUBTITLE)
        };
        BioTexts {
            title: title.get(lang).to_owned(),
            subtitle: subtitle.get(lang).to_owned(),
            cancel: text::PROMPT_CANCEL.get(lang).to_owned(),
        }
    }

    /// S07 `지문으로 잠금 해제`, Settings `켜기`/`끄기`.
    pub(crate) fn on_bio_press(&mut self, press: CorePress) {
        if !self.services.biometrics {
            return;
        }
        match press {
            CorePress::BioUnlock
                if self.mode == AppMode::Locked
                    && self.bio.offer == Some(BioPeek::Ready)
                    && !self.bio.prompting
                    && !self.secret_open() =>
            {
                self.bio.prompting = true;
                self.bio.note = None;
                let texts = self.bio_texts(false);
                self.key(KeyJob::Bio(BioJob::Unlock { texts }));
                self.refresh();
            }
            CorePress::BioOn
            | CorePress::BioOff
            | CorePress::BioConfirmOn
            | CorePress::BioConfirmOff
                if matches!(self.mode, AppMode::Unlocked { .. }) =>
            {
                let action = match press {
                    CorePress::BioOn => BioAction::Enable,
                    CorePress::BioOff => BioAction::Disable,
                    CorePress::BioConfirmOn => BioAction::ConfirmOn,
                    _ => BioAction::ConfirmOff,
                };
                self.open_input(SecretKind::ConfirmPassword, Purpose::Bio(action), false);
            }
            _ => {}
        }
    }

    /// W03 `확인` of `켜기`/`끄기`.
    pub(crate) fn bio_submit(&mut self, action: BioAction, password: Zeroizing<Vec<u8>>) {
        self.secret_form(SecretFormOp::Busy(true));
        self.bio.waiting = Some(action);
        let job = match action {
            BioAction::Enable => {
                // Fingerprint approval comes on with it when it was never set (spec/15 §6.4,
                // 2026-12-04 A5-5): an "off" or "unknown" the user has is left to them.
                let confirm = self
                    .meta
                    .as_ref()
                    .is_some_and(|meta| meta.bio_confirm == BioConfirm::Never);
                self.bio.arm_confirm = confirm;
                BioJob::Arm {
                    password,
                    texts: self.bio_texts(true),
                    confirm,
                }
            }
            BioAction::Disable => BioJob::Disable {
                password: Some(password),
            },
            BioAction::ConfirmOn => BioJob::ConfirmOn { password },
            BioAction::ConfirmOff => BioJob::ConfirmOff { password },
        };
        self.key(KeyJob::Bio(job));
    }

    /// Fingerprint approval's prompt texts in the approval window's language.
    pub(crate) fn bio_confirm_texts(lang: yw_core::lang::Lang) -> BioTexts {
        BioTexts {
            title: text::PROMPT_CONFIRM_TITLE.get(lang).to_owned(),
            subtitle: text::PROMPT_CONFIRM_SUBTITLE.get(lang).to_owned(),
            cancel: text::PROMPT_CANCEL.get(lang).to_owned(),
        }
    }

    /// Sets fingerprint approval's switch in the meta and saves it (only when it changes).
    pub(crate) fn bio_confirm_meta(&mut self, state: BioConfirm) {
        if let Some(meta) = self.meta.as_mut()
            && meta.bio_confirm != state
        {
            meta.bio_confirm = state;
            self.save_meta();
        }
    }

    /// A meta was loaded (2026-12-04 A5-5, spec/15 §6.4 (ㄷ)): one started afresh or taken from
    /// `.prev` by an E-VLT-006 choice gets "unknown" before anything reads it (Android only).
    pub(crate) fn bio_meta_loaded(&mut self) {
        if self.services.biometrics && core::mem::take(&mut self.bio.meta_restart) {
            self.bio_confirm_meta(BioConfirm::Unknown);
        }
    }

    /// Sets the meta's switch and saves it (only when it changes).
    fn bio_meta(&mut self, on: bool) {
        if let Some(meta) = self.meta.as_mut()
            && meta.bio_unlock != on
        {
            meta.bio_unlock = on;
            self.save_meta();
        }
    }

    /// A password change turned it off (the worker deleted the file and the key before the
    /// rotation): the meta follows in the save that comes with the change.
    pub(crate) fn bio_password_changed(&mut self) {
        if let Some(meta) = self.meta.as_mut() {
            meta.bio_unlock = false;
        }
        self.bio.file = false;
        if self.bio.offer == Some(BioPeek::Ready) {
            self.bio.offer = Some(BioPeek::Off);
        }
    }

    /// A fingerprint outcome.
    #[expect(clippy::too_many_lines, reason = "one arm per outcome")]
    pub(crate) fn on_bio_outcome(&mut self, outcome: BioOutcome, now: u64) {
        let lang = self.settings.language;
        match outcome {
            BioOutcome::Peeked { offer, file } => {
                self.bio.offer = Some(offer);
                self.bio.file = file;
                match self.mode {
                    AppMode::Locked => {
                        if let BioPeek::Due(due) = offer {
                            self.bio.note = Some(BioNote::Due(due));
                        }
                        if core::mem::take(&mut self.bio.dapp_peek)
                            && !self.bio.prompting
                            && !self.secret_open()
                            && !self.reset.running
                            && self
                                .evm
                                .queue
                                .waiting_payloads()
                                .any(super::app_browser::waits_for_unlock)
                        {
                            if offer == BioPeek::Ready {
                                self.on_bio_press(CorePress::BioUnlock);
                            } else {
                                self.open_input(SecretKind::Unlock, Purpose::Unlock, true);
                            }
                        } else if core::mem::take(&mut self.bio.unlock_after_peek)
                            && offer != BioPeek::Ready
                            && !self.secret_open()
                        {
                            self.open_input(SecretKind::Unlock, Purpose::Unlock, false);
                        }
                    }
                    AppMode::Unlocked { .. } | AppMode::BackupPending => {
                        self.bio.note = None;
                        // 2026-12-04 (A5-5, spec/15 §6.4 (ㄴ), §18 96 (5)): fingerprint
                        // approval's "no value" with `bio.ywb` there is "unknown", written
                        // before the reconcile below may delete that file (its save is queued
                        // ahead of the delete on the key worker), and the delete never undoes it.
                        if file
                            && self
                                .meta
                                .as_ref()
                                .is_some_and(|meta| meta.bio_confirm == BioConfirm::Never)
                        {
                            self.bio_confirm_meta(BioConfirm::Unknown);
                        }
                        let meta_on = self.meta.as_ref().map(|meta| meta.bio_unlock);
                        match meta_on {
                            // Off in the meta but a file is there: it goes with its key.
                            Some(false) if file => {
                                self.key(KeyJob::Bio(BioJob::Disable { password: None }));
                            }
                            // On in the meta but the file is gone (a finger changed, the key
                            // went, the file did not fit): the meta follows, and says so.
                            Some(true) if !file && offer != BioPeek::Unavailable => {
                                self.bio_meta(false);
                                self.info = Some(text::TURNED_OFF.get(lang).to_owned());
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
                self.refresh();
            }
            BioOutcome::Prompting => {
                if self.bio.waiting == Some(BioAction::Enable) {
                    // The password was right: W03 closes and the system prompt is up.
                    self.close_secret();
                }
                self.refresh();
            }
            BioOutcome::ConfirmPrompting { .. } => {}
            BioOutcome::Confirm { id, end } => self.on_confirm_end(id, end),
            BioOutcome::ConfirmSet(result) => self.on_confirm_set(result, now),
            // 2026-12-13 (A7-12, spec/15 §6.3, review F07): a failed password change took the
            // file and key too, so the meta and the screen follow, as after a change that
            // succeeded; the lock screen asks again what it can offer.
            BioOutcome::DroppedForPassword => {
                self.bio_password_changed();
                self.save_meta();
                self.bio_ask();
                self.refresh();
            }
            BioOutcome::ConfirmDeleted(deleted) => {
                if !deleted {
                    self.info = Some(text::CONFIRM_DELETE_FAILED.get(lang).to_owned());
                    self.refresh();
                }
            }
            BioOutcome::Enabled(result) => {
                let shown = self.bio.waiting.take() == Some(BioAction::Enable);
                // No `ConfirmSet` follows a refused seal.
                if result.is_err() {
                    self.bio.arm_confirm = false;
                }
                match result {
                    Ok(()) => {
                        self.close_secret();
                        self.bio_meta(true);
                        self.info = Some(text::ENABLED.get(lang).to_owned());
                        self.bio_ask();
                    }
                    Err(BioRefusal::Vault(error)) if shown && self.secret_open() => {
                        self.password_failure(error, now);
                    }
                    Err(refusal) => {
                        self.close_secret();
                        self.info = Some(
                            match refusal {
                                BioRefusal::Cancelled => text::ENABLE_CANCELLED,
                                BioRefusal::Unavailable(BioPeek::NotEnrolled) => text::NOT_ENROLLED,
                                BioRefusal::Unavailable(_) => text::UNAVAILABLE,
                                BioRefusal::Vault(_) | BioRefusal::Failed => text::ENABLE_FAILED,
                            }
                            .get(lang)
                            .to_owned(),
                        );
                        self.bio_ask();
                    }
                }
                self.refresh();
            }
            BioOutcome::Disabled(result) => {
                let asked = self.bio.waiting.take() == Some(BioAction::Disable);
                match result {
                    Ok(()) => {
                        self.bio.file = false;
                        if asked {
                            self.close_secret();
                            self.bio_meta(false);
                            self.info = Some(text::DISABLED.get(lang).to_owned());
                        }
                        self.bio_ask();
                    }
                    Err(error) if asked => self.password_failure(error, now),
                    Err(_) => {}
                }
                self.refresh();
            }
            BioOutcome::UnlockEnded(end) => {
                self.bio.prompting = false;
                let password = match end {
                    BioUnlockEnd::Back => false,
                    BioUnlockEnd::Blocked => {
                        self.bio.note = Some(BioNote::Blocked);
                        true
                    }
                    BioUnlockEnd::Due(due) => {
                        self.bio.note = Some(BioNote::Due(due));
                        self.bio.offer = Some(BioPeek::Due(due));
                        true
                    }
                    BioUnlockEnd::Dropped => {
                        self.bio.note = Some(BioNote::Dropped);
                        self.bio.offer = Some(BioPeek::Off);
                        self.bio.file = false;
                        true
                    }
                    BioUnlockEnd::Unavailable => true,
                };
                let site = self
                    .browser
                    .as_ref()
                    .is_some_and(|browser| browser.dapp_unlock);
                if (password || site)
                    && self.mode == AppMode::Locked
                    && !self.secret_open()
                    && !self.reset.running
                {
                    self.open_input(SecretKind::Unlock, Purpose::Unlock, site);
                }
                self.refresh();
            }
        }
    }

    /// `BioOutcome::ConfirmSet` (2026-12-04 A5-5): turning fingerprint approval on (the key is
    /// made, then "on" is written), the password of turning it off ("off" is written, then the key
    /// is deleted: a death in between reads as "unknown"), or the approval that came on with
    /// fingerprint unlock. Either choice clears this run's block.
    fn on_confirm_set(&mut self, result: Result<bool, BioRefusal>, now: u64) {
        let lang = self.settings.language;
        let asked = match self.bio.waiting {
            Some(action @ (BioAction::ConfirmOn | BioAction::ConfirmOff)) => {
                self.bio.waiting = None;
                Some(action)
            }
            _ => None,
        };
        let from_arm = asked.is_none() && core::mem::take(&mut self.bio.arm_confirm);
        match (asked, result) {
            (_, Ok(on)) => {
                self.bio_confirm_meta(if on { BioConfirm::On } else { BioConfirm::Off });
                if !on {
                    self.key(KeyJob::Bio(BioJob::ConfirmDelete));
                }
                self.bio.confirm_blocked = false;
                if asked.is_some() {
                    self.close_secret();
                    self.info = Some(
                        if on {
                            text::CONFIRM_ENABLED
                        } else {
                            text::CONFIRM_DISABLED
                        }
                        .get(lang)
                        .to_owned(),
                    );
                }
            }
            (Some(_), Err(BioRefusal::Vault(error))) if self.secret_open() => {
                self.password_failure(error, now);
            }
            (Some(_), Err(refusal)) => {
                self.close_secret();
                self.info = Some(
                    match refusal {
                        BioRefusal::Unavailable(BioPeek::NotEnrolled) => text::NOT_ENROLLED,
                        BioRefusal::Unavailable(_) => text::UNAVAILABLE,
                        BioRefusal::Vault(_) | BioRefusal::Failed | BioRefusal::Cancelled => {
                            text::CONFIRM_FAILED
                        }
                    }
                    .get(lang)
                    .to_owned(),
                );
            }
            // Turning unlock on could not turn approval on too. 2026-12-04 (A5-5 review, spec/15
            // §6.4, §18 97 (5)): "off" is written, so only unlock is on as the notice says (the
            // password was checked in that W03; no key is left, a refused one was deleted).
            // Before, the meta stayed "never" while `bio.ywb` now existed, which reads as (ㄴ)
            // "unknown" and blocked every approval.
            (None, Err(_)) if from_arm => {
                if self
                    .meta
                    .as_ref()
                    .is_some_and(|meta| meta.bio_confirm == BioConfirm::Never)
                {
                    self.bio_confirm_meta(BioConfirm::Off);
                }
                self.info = Some(text::CONFIRM_NOT_WITH_UNLOCK.get(lang).to_owned());
            }
            // An answer of a W03 that is gone (a lock in between): nothing changes.
            (None, Err(_)) => {}
        }
        self.refresh();
    }

    /// The lock screen's fingerprint line (`None`: nothing to say).
    pub(crate) fn bio_note_text(&self) -> Option<(String, Tone)> {
        let lang = self.settings.language;
        let note = self.bio.note?;
        Some(match note {
            BioNote::Due(PasswordDue::Reboot) => {
                (text::DUE_REBOOT.get(lang).to_owned(), Tone::Info)
            }
            BioNote::Due(PasswordDue::Expired) => {
                (text::DUE_EXPIRED.get(lang).to_owned(), Tone::Info)
            }
            BioNote::Due(PasswordDue::Backwards) => {
                (text::DUE_BACKWARDS.get(lang).to_owned(), Tone::Warn)
            }
            BioNote::Blocked => (text::BLOCKED.get(lang).to_owned(), Tone::Warn),
            BioNote::Dropped => (text::DROPPED.get(lang).to_owned(), Tone::Warn),
        })
    }
}
