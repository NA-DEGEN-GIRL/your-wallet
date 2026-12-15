//! Fingerprint unlock, the wallet's half (2026-12-04 A5-4, spec/15 §6.1–§6.3): what S07 and
//! Settings → 보안 draw and what the presses and the key worker's answers do, with the platform's
//! `Services::biometrics` on (Android) and off (Windows: nothing changes). The wallet alone, with
//! made-up shell facts and the key worker's answers fed in by hand: no worker, no file, no
//! Keystore, no network. The worker's own rules are `workers::key::bio`'s unit tests.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use yw_core::lang::Lang;
use yw_core::secret::Zeroizing;
use yw_core::vault::{FileKind, VaultStatus};
use yw_engine::apikeys::ApiKeys;
use yw_engine::app_store::{AppStore, SealedRead};
use yw_engine::cmd::{Cmd, CorePress, Press};
use yw_engine::effect::Effect;
use yw_engine::events::{KeyJob, KeyOutcome, KeyResult, MetaLoaded, SidecarMoves, UiEvent};
use yw_engine::form::PressInput;
use yw_engine::meta::{BioConfirm, Meta};
use yw_engine::screen::SettingsSection;
use yw_engine::screen::facts::{PipeStatus, PlatformFlags, ScreenFacts};
use yw_engine::secret::{SecretEffect, SecretKind, Submission};
use yw_engine::services::Services;
use yw_engine::settings::Settings;
use yw_engine::testkit::WalletTestExt as _;
use yw_engine::wallet::Purpose;
use yw_engine::wallet::app_bio::{BioAction, text};
use yw_engine::wallet::lock::LockReason;
use yw_engine::wallet::{AppMode, Screen, Wallet};
use yw_engine::workers::key::bio::{
    BioJob, BioOutcome, BioPeek, BioRefusal, BioUnlockEnd, PasswordDue,
};

/// A manual test clock.
struct TestClock(AtomicU64);

impl yw_platform::clock::Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }

    fn now_unix_ms(&self) -> u64 {
        1_800_000_000_000 + self.now_ms()
    }

    fn sleep_ms(&self, _ms: u64) {}
}

/// No files: nothing is read; every write "succeeds" and keeps nothing.
struct NoFiles;

impl AppStore for NoFiles {
    fn write_settings(&self, _json: &[u8]) -> bool {
        true
    }

    fn read_sealed_keys(&self) -> SealedRead {
        SealedRead::NotFound
    }

    fn write_sealed_keys(&self, _plain: &[u8]) -> bool {
        true
    }

    fn vault_file_info(&self) -> Option<(u64, u64)> {
        None
    }

    fn prev_exists(&self, _kind: FileKind) -> bool {
        false
    }

    fn reset_candidates(&self, _include_settings: bool) -> Vec<String> {
        Vec::new()
    }
}

/// Made-up shell facts.
struct Facts;

impl ScreenFacts for Facts {
    fn local_wall_ms(&self, unix_ms: u64) -> Option<u64> {
        Some(unix_ms)
    }

    fn data_dir(&self) -> String {
        "data".to_owned()
    }

    fn rpc_json_present(&self) -> bool {
        false
    }

    fn extension_dir(&self) -> Option<String> {
        None
    }

    fn expected_extension_dir(&self) -> Option<String> {
        None
    }

    fn pipe(&self) -> PipeStatus {
        PipeStatus {
            server: false,
            error: None,
        }
    }

    fn version_text(&self, _lang: Lang) -> String {
        "test".to_owned()
    }

    fn flags(&self) -> PlatformFlags {
        PlatformFlags::WINDOWS
    }

    fn protection(&self) -> Option<yw_engine::screen::facts::DeviceProtection> {
        None
    }
}

/// A vault file one generation old (2026-12-04 A5-5: the rollback notice's store).
struct OldVault;

impl AppStore for OldVault {
    fn write_settings(&self, _json: &[u8]) -> bool {
        true
    }

    fn read_sealed_keys(&self) -> SealedRead {
        SealedRead::NotFound
    }

    fn write_sealed_keys(&self, _plain: &[u8]) -> bool {
        true
    }

    fn vault_file_info(&self) -> Option<(u64, u64)> {
        Some((1, 0))
    }

    fn prev_exists(&self, _kind: FileKind) -> bool {
        false
    }

    fn reset_candidates(&self, _include_settings: bool) -> Vec<String> {
        Vec::new()
    }
}

/// A wallet at its start, with or without the platform's fingerprint service.
fn wallet(biometrics: bool) -> Wallet {
    wallet_on(Box::new(NoFiles), biometrics)
}

fn wallet_on(store: Box<dyn AppStore>, biometrics: bool) -> Wallet {
    let clock = Arc::new(TestClock(AtomicU64::new(1_000_000)));
    Wallet::new(
        store,
        Services {
            llm: Arc::new(|_endpoint| None),
            walletconnect: None,
            ua_platform: "test",
            touch_approval: false,
            biometrics,
            session_localhost: false,
            in_app_browser: false,
            card_tap: false,
            card_nfc: None,
            loopback_ai: true,
        },
        false,
        Settings::default(),
        ApiKeys::default(),
        clock,
        1_000_000,
    )
}

/// The key worker answered `outcome` in the wallet's epoch.
fn answer(wallet: &mut Wallet, outcome: KeyOutcome) {
    let epoch = wallet.lock_epoch();
    wallet.worker_event(UiEvent::Key(Box::new(KeyResult { epoch, outcome })));
}

fn bio(wallet: &mut Wallet, outcome: BioOutcome) {
    answer(wallet, KeyOutcome::Bio(outcome));
}

/// The jobs queued for the key worker since the last call.
fn jobs(wallet: &Wallet) -> Vec<KeyJob> {
    let mut out = Vec::new();
    // `pop` blocks on an empty queue (the worker's wait).
    while !wallet.key_queue.is_empty() {
        if let Some((_, job)) = wallet.key_queue.pop() {
            out.push(job);
        }
    }
    out
}

/// The secret windows opened since the last call (the other effects are dropped unapplied).
fn opened(wallet: &mut Wallet) -> Vec<SecretKind> {
    let mut out = Vec::new();
    while let Some(effect) = wallet.next_effect() {
        if let Effect::Secret(SecretEffect::OpenInput { kind, .. }) = effect {
            out.push(kind);
        }
    }
    out
}

/// The screen's model as text (presses by name).
fn drawn(wallet: &Wallet) -> String {
    format!("{:?}", wallet.screen(&Facts))
}

fn press(wallet: &mut Wallet, press: CorePress) {
    wallet.on_cmd(Cmd::Press {
        press: Press::Core(press),
        input: PressInput::default(),
    });
}

fn is_peek(job: &KeyJob) -> bool {
    matches!(job, KeyJob::Bio(BioJob::Peek))
}

fn loaded_locked(wallet: &mut Wallet) {
    answer(
        wallet,
        KeyOutcome::Loaded {
            status: VaultStatus::Locked,
            leftover: false,
        },
    );
}

/// Windows (no `biometrics`): the start opens W02 at once, nothing asks the worker, S07 and
/// Settings draw no fingerprint control, and the presses do nothing.
#[test]
fn without_the_platform_nothing_changes() {
    let mut wallet = wallet(false);
    loaded_locked(&mut wallet);
    assert_eq!(opened(&mut wallet), [SecretKind::Unlock]);
    assert!(
        jobs(&wallet)
            .iter()
            .all(|job| !matches!(job, KeyJob::Bio(_)))
    );
    bio(
        &mut wallet,
        BioOutcome::Peeked {
            offer: BioPeek::Ready,
            file: true,
        },
    );
    assert!(!drawn(&wallet).contains("Bio"));
    press(&mut wallet, CorePress::BioUnlock);
    assert!(jobs(&wallet).is_empty());
    wallet.mode = AppMode::Unlocked {
        alt_passphrase: false,
    };
    wallet.meta = Some(Meta::new_in(Lang::Ko));
    wallet.screen = Screen::Settings(SettingsSection::Security);
    assert!(!drawn(&wallet).contains("Bio"));
    press(&mut wallet, CorePress::BioOn);
    assert!(opened(&mut wallet).is_empty());
}

/// Android: the start waits for the offer; a ready fingerprint draws S07's button and opens no
/// W02; its press asks the worker once (a second press while the prompt is up does nothing); a
/// back keeps the button, a block opens W02 with its line.
#[test]
fn the_lock_screen_offers_the_fingerprint_only_when_ready() {
    let mut wallet = wallet(true);
    loaded_locked(&mut wallet);
    assert!(opened(&mut wallet).is_empty(), "W02 waits for the offer");
    assert!(jobs(&wallet).iter().any(is_peek));
    bio(
        &mut wallet,
        BioOutcome::Peeked {
            offer: BioPeek::Ready,
            file: true,
        },
    );
    assert!(
        opened(&mut wallet).is_empty(),
        "a fingerprint is offered: no W02"
    );
    assert!(drawn(&wallet).contains("BioUnlock"));
    press(&mut wallet, CorePress::BioUnlock);
    let asked = jobs(&wallet);
    assert!(matches!(
        asked.as_slice(),
        [KeyJob::Bio(BioJob::Unlock { .. })]
    ));
    press(&mut wallet, CorePress::BioUnlock);
    assert!(jobs(&wallet).is_empty(), "one prompt at a time");
    let shown = drawn(&wallet);
    assert!(!shown.contains("BioUnlock") && shown.contains("Unlock"));
    bio(&mut wallet, BioOutcome::UnlockEnded(BioUnlockEnd::Back));
    assert!(opened(&mut wallet).is_empty());
    assert!(drawn(&wallet).contains("BioUnlock"));
    bio(&mut wallet, BioOutcome::UnlockEnded(BioUnlockEnd::Blocked));
    assert_eq!(opened(&mut wallet), [SecretKind::Unlock]);
    assert!(drawn(&wallet).contains(text::BLOCKED.get(Lang::Ko)));
}

/// Android: a reboot, 72 hours or a clock that went back say why before any prompt: no button,
/// the line, W02 at the start; the worker's own refusal at the touch (the record said due only
/// then) does the same.
#[test]
fn a_due_password_is_said_before_any_prompt() {
    for (due, line) in [
        (PasswordDue::Reboot, text::DUE_REBOOT),
        (PasswordDue::Expired, text::DUE_EXPIRED),
        (PasswordDue::Backwards, text::DUE_BACKWARDS),
    ] {
        let mut wallet = wallet(true);
        loaded_locked(&mut wallet);
        bio(
            &mut wallet,
            BioOutcome::Peeked {
                offer: BioPeek::Due(due),
                file: true,
            },
        );
        assert_eq!(opened(&mut wallet), [SecretKind::Unlock], "{due:?}");
        let shown = drawn(&wallet);
        assert!(
            !shown.contains("BioUnlock") && shown.contains(line.get(Lang::Ko)),
            "{due:?}"
        );
        let mut wallet = self::wallet(true);
        loaded_locked(&mut wallet);
        bio(
            &mut wallet,
            BioOutcome::Peeked {
                offer: BioPeek::Ready,
                file: true,
            },
        );
        press(&mut wallet, CorePress::BioUnlock);
        bio(&mut wallet, BioOutcome::UnlockEnded(BioUnlockEnd::Due(due)));
        assert_eq!(opened(&mut wallet), [SecretKind::Unlock], "{due:?}");
        assert!(!drawn(&wallet).contains("BioUnlock"), "{due:?}");
    }
    // A file that stopped fitting (a finger added): dropped, the line, W02.
    let mut wallet = wallet(true);
    loaded_locked(&mut wallet);
    bio(
        &mut wallet,
        BioOutcome::Peeked {
            offer: BioPeek::Ready,
            file: true,
        },
    );
    press(&mut wallet, CorePress::BioUnlock);
    bio(&mut wallet, BioOutcome::UnlockEnded(BioUnlockEnd::Dropped));
    assert_eq!(opened(&mut wallet), [SecretKind::Unlock]);
    let shown = drawn(&wallet);
    assert!(!shown.contains("BioUnlock") && shown.contains(text::DROPPED.get(Lang::Ko)));
}

/// Android, unlocked: every meta load asks the worker; the file follows the meta's switch (off
/// with a file: deleted with its key, no password), and the switch a file that is gone (on
/// without a file: off, saved, with a notice); a platform that cannot say changes nothing. The
/// card's `켜기` and `끄기` each open W03 first.
#[test]
fn the_meta_and_the_file_follow_each_other() {
    let mut wallet = wallet(true);
    wallet.mode = AppMode::Unlocked {
        alt_passphrase: false,
    };
    wallet.screen = Screen::Settings(SettingsSection::Security);
    wallet.meta = Some(Meta::new_in(Lang::Ko));
    bio(
        &mut wallet,
        BioOutcome::Peeked {
            offer: BioPeek::Off,
            file: true,
        },
    );
    // 2026-12-04 (A5-5, spec/15 §6.4 (ㄴ), §18 96 (5)): fingerprint approval's "no value" with the
    // file there is "unknown", saved ahead of the delete (the same queue), and kept after it.
    let queued = jobs(&wallet);
    assert!(
        matches!(
            queued.as_slice(),
            [
                KeyJob::SaveMeta { meta },
                KeyJob::Bio(BioJob::Disable { password: None })
            ] if meta.bio_confirm == BioConfirm::Unknown
        ),
        "{queued:?}"
    );
    bio(&mut wallet, BioOutcome::Disabled(Ok(())));
    assert_eq!(
        wallet.meta.as_ref().map(|meta| meta.bio_confirm),
        Some(BioConfirm::Unknown)
    );
    let shown = drawn(&wallet);
    assert!(shown.contains("BioOn") && !shown.contains("BioOff"));
    press(&mut wallet, CorePress::BioOn);
    assert_eq!(opened(&mut wallet), [SecretKind::ConfirmPassword]);
    // On in the meta, the file gone.
    let mut wallet = self::wallet(true);
    wallet.mode = AppMode::Unlocked {
        alt_passphrase: false,
    };
    wallet.screen = Screen::Settings(SettingsSection::Security);
    let mut meta = Meta::new_in(Lang::Ko);
    meta.bio_unlock = true;
    wallet.meta = Some(meta.clone());
    let shown = drawn(&wallet);
    assert!(shown.contains("BioOff") && !shown.contains("BioOn"));
    bio(
        &mut wallet,
        BioOutcome::Peeked {
            offer: BioPeek::Unavailable,
            file: false,
        },
    );
    assert!(
        wallet.meta.as_ref().is_some_and(|meta| meta.bio_unlock),
        "cannot say: kept"
    );
    bio(
        &mut wallet,
        BioOutcome::Peeked {
            offer: BioPeek::Off,
            file: false,
        },
    );
    assert!(wallet.meta.as_ref().is_some_and(|meta| !meta.bio_unlock));
    assert_eq!(wallet.info.as_deref(), Some(text::TURNED_OFF.get(Lang::Ko)));
    assert!(
        jobs(&wallet)
            .iter()
            .any(|job| matches!(job, KeyJob::SaveMeta { .. }))
    );
    wallet.meta = Some(meta);
    press(&mut wallet, CorePress::BioOff);
    assert_eq!(opened(&mut wallet), [SecretKind::ConfirmPassword]);
}

/// 2026-12-13 (A7-12, spec/15 §6.3, review F07): a password change that failed after fingerprint
/// unlock went first turns the meta's switch off and saves it at once, as a change that
/// succeeded does (before, Settings kept showing it on until a later peek found the file gone).
#[test]
fn a_failed_password_change_turns_fingerprint_unlock_off() {
    let mut wallet = wallet(true);
    wallet.mode = AppMode::Unlocked {
        alt_passphrase: false,
    };
    wallet.screen = Screen::Settings(SettingsSection::Security);
    let mut meta = Meta::new_in(Lang::Ko);
    meta.bio_unlock = true;
    wallet.meta = Some(meta);
    assert!(drawn(&wallet).contains("BioOff"));
    answer(
        &mut wallet,
        KeyOutcome::PasswordChanged(Err(yw_core::error::VaultError::UnlockFailed)),
    );
    bio(&mut wallet, BioOutcome::DroppedForPassword);
    assert!(wallet.meta.as_ref().is_some_and(|meta| !meta.bio_unlock));
    assert!(
        jobs(&wallet)
            .iter()
            .any(|job| matches!(job, KeyJob::SaveMeta { meta } if !meta.bio_unlock))
    );
    let shown = drawn(&wallet);
    assert!(shown.contains("BioOn") && !shown.contains("BioOff"));
}

/// 2026-12-04 (A5-4 review): a fingerprint unlock, then a lock whose `Load` never answers (it
/// lost the race with the device lock): the lock screen asks again when it comes to the front
/// and draws the button for a ready answer; while hidden, or while a prompt is up, it does not
/// ask. Windows (no `biometrics`) never asks.
#[test]
fn the_lock_screen_asks_again_at_the_front() {
    let mut wallet = wallet(true);
    loaded_locked(&mut wallet);
    bio(
        &mut wallet,
        BioOutcome::Peeked {
            offer: BioPeek::Ready,
            file: true,
        },
    );
    let _ = jobs(&wallet);
    press(&mut wallet, CorePress::BioUnlock);
    assert!(matches!(
        jobs(&wallet).as_slice(),
        [KeyJob::Bio(BioJob::Unlock { .. })]
    ));
    answer(
        &mut wallet,
        KeyOutcome::Status(Ok(VaultStatus::Unlocked {
            alt_passphrase: false,
        })),
    );
    assert!(matches!(wallet.mode, AppMode::Unlocked { .. }));
    let vault_present = wallet.lock_steps(LockReason::ScreenOff);
    wallet.lock_after_wait(vault_present);
    let _ = opened(&mut wallet);
    let _ = jobs(&wallet);
    // No `Loaded` comes: the old offer went with the lock, so no button.
    assert_eq!(wallet.mode, AppMode::Locked);
    assert!(!drawn(&wallet).contains("BioUnlock"));
    wallet.on_cmd(Cmd::MainHidden(true));
    assert!(jobs(&wallet).is_empty(), "hidden: nothing asked");
    wallet.on_cmd(Cmd::MainHidden(false));
    assert!(jobs(&wallet).iter().any(is_peek), "the front asks again");
    bio(
        &mut wallet,
        BioOutcome::Peeked {
            offer: BioPeek::Ready,
            file: true,
        },
    );
    assert!(drawn(&wallet).contains("BioUnlock"));
    // A prompt that is up is not asked over.
    press(&mut wallet, CorePress::BioUnlock);
    let _ = jobs(&wallet);
    wallet.on_cmd(Cmd::MainHidden(false));
    assert!(jobs(&wallet).is_empty(), "a prompt is up");
    // Windows: never.
    let mut windows = self::wallet(false);
    loaded_locked(&mut windows);
    let _ = jobs(&windows);
    windows.on_cmd(Cmd::MainHidden(false));
    assert!(jobs(&windows).is_empty());
}

/// A fingerprint answer from before a lock is dropped like every other key result.
#[test]
fn an_answer_from_before_a_lock_is_dropped() {
    let mut wallet = wallet(true);
    loaded_locked(&mut wallet);
    let epoch = wallet.lock_epoch();
    wallet.worker_event(UiEvent::Key(Box::new(KeyResult {
        epoch: epoch.wrapping_sub(1),
        outcome: KeyOutcome::Bio(BioOutcome::Peeked {
            offer: BioPeek::Ready,
            file: true,
        }),
    })));
    assert!(!drawn(&wallet).contains("BioUnlock"));
}

/// The key worker loaded `meta`.
fn meta_loaded(wallet: &mut Wallet, meta: Meta) {
    answer(
        wallet,
        KeyOutcome::Meta(Ok(MetaLoaded {
            meta: Box::new(meta),
            mismatch: false,
            prefs_reset: false,
            has_mnemonic: true,
            zec_keys: Vec::new(),
            mnemonics: Vec::new(),
        })),
    );
}

fn unlocked(wallet: &mut Wallet) {
    wallet.mode = AppMode::Unlocked {
        alt_passphrase: false,
    };
    wallet.screen = Screen::Settings(SettingsSection::Security);
}

fn saved_confirm(jobs: &[KeyJob]) -> Vec<BioConfirm> {
    jobs.iter()
        .filter_map(|job| match job {
            KeyJob::SaveMeta { meta } => Some(meta.bio_confirm),
            _ => None,
        })
        .collect()
}

/// 2026-12-04 (A5-5, spec/15 §6.4 (ㄷ)): a meta an E-VLT-006 choice started afresh or took from
/// `.prev` makes fingerprint approval "unknown" when it loads, whatever it says, and saves it;
/// Windows changes nothing.
#[test]
fn a_restarted_meta_makes_fingerprint_approval_unknown() {
    for use_prev in [false, true] {
        for biometrics in [true, false] {
            let mut wallet = wallet(biometrics);
            unlocked(&mut wallet);
            let mut meta = Meta::new_in(Lang::Ko);
            meta.bio_confirm = BioConfirm::Off;
            wallet.meta = Some(meta.clone());
            answer(
                &mut wallet,
                KeyOutcome::SidecarResolved {
                    kind: FileKind::Meta,
                    use_prev,
                    result: Ok(SidecarMoves::default()),
                },
            );
            let _ = jobs(&wallet);
            meta_loaded(&mut wallet, meta.clone());
            let expected = if biometrics {
                BioConfirm::Unknown
            } else {
                BioConfirm::Off
            };
            assert_eq!(
                wallet.meta.as_ref().map(|meta| meta.bio_confirm),
                Some(expected),
                "{use_prev} {biometrics}"
            );
            let saved = saved_confirm(&jobs(&wallet));
            assert_eq!(
                saved.contains(&BioConfirm::Unknown),
                biometrics,
                "{saved:?}"
            );
            // The next load (no choice in between) keeps what the meta says.
            meta_loaded(&mut wallet, meta.clone());
            assert_eq!(
                wallet.meta.as_ref().map(|meta| meta.bio_confirm),
                Some(BioConfirm::Off)
            );
        }
    }
}

/// 2026-12-04 (A5-5, spec/15 §6.4 (ㄹ)): a vault rollback notice makes fingerprint approval
/// "unknown" (saved with the meta), once per incident (A5-5 review: the password's later choice
/// survives the next loads of the same notice); Windows changes nothing.
#[test]
fn a_rollback_notice_makes_fingerprint_approval_unknown() {
    for biometrics in [true, false] {
        let mut wallet = wallet_on(Box::new(OldVault), biometrics);
        unlocked(&mut wallet);
        let mut meta = Meta::new_in(Lang::Ko);
        meta.bio_confirm = BioConfirm::On;
        meta.security.vault_generation_seen = 5;
        meta_loaded(&mut wallet, meta);
        let expected = if biometrics {
            BioConfirm::Unknown
        } else {
            BioConfirm::On
        };
        assert_eq!(
            wallet.meta.as_ref().map(|meta| meta.bio_confirm),
            Some(expected),
            "{biometrics}"
        );
        if biometrics {
            assert!(saved_confirm(&jobs(&wallet)).contains(&BioConfirm::Unknown));
        } else {
            assert_eq!(
                wallet
                    .meta
                    .as_ref()
                    .and_then(|meta| meta.bio_confirm_rollback),
                None,
                "Windows writes no marker"
            );
            continue;
        }
        // 2026-12-04 (A5-5 review): once per incident. The password chose "on" since; the same
        // notice at the next loads (the meta as saved) leaves that choice.
        assert_eq!(
            wallet
                .meta
                .as_ref()
                .and_then(|meta| meta.bio_confirm_rollback),
            Some((5, 1))
        );
        bio(&mut wallet, BioOutcome::ConfirmSet(Ok(true)));
        let _ = jobs(&wallet);
        for _ in 0..2 {
            let Some(saved) = wallet.meta.clone() else {
                unreachable!("a meta");
            };
            meta_loaded(&mut wallet, saved);
            assert_eq!(
                wallet.meta.as_ref().map(|meta| meta.bio_confirm),
                Some(BioConfirm::On)
            );
            assert!(!saved_confirm(&jobs(&wallet)).contains(&BioConfirm::Unknown));
        }
        // Another incident (a newer generation seen, rolled back again) is "unknown" again.
        let Some(mut newer) = wallet.meta.clone() else {
            unreachable!("a meta");
        };
        newer.security.vault_generation_seen = 6;
        meta_loaded(&mut wallet, newer);
        assert_eq!(
            wallet.meta.as_ref().map(|meta| meta.bio_confirm),
            Some(BioConfirm::Unknown)
        );
        assert_eq!(
            wallet
                .meta
                .as_ref()
                .and_then(|meta| meta.bio_confirm_rollback),
            Some((6, 1))
        );
    }
}

/// 2026-12-04 (A5-5, spec/15 §6.4): Settings → 보안 `지문 승인`: the card's buttons by state
/// (unknown offers both, each through W03); turning it off writes "off" before the key's delete
/// (same queue), turning it on writes "on" after the key was made; a failed delete says so.
#[test]
fn the_fingerprint_approval_card_and_its_switch() {
    let mut wallet = wallet(true);
    unlocked(&mut wallet);
    for (state, on, off) in [
        (BioConfirm::Never, true, false),
        (BioConfirm::Off, true, false),
        (BioConfirm::On, false, true),
        (BioConfirm::Unknown, true, true),
    ] {
        let mut meta = Meta::new_in(Lang::Ko);
        meta.bio_confirm = state;
        wallet.meta = Some(meta);
        let shown = drawn(&wallet);
        assert_eq!(shown.contains("BioConfirmOn"), on, "{state:?}");
        assert_eq!(shown.contains("BioConfirmOff"), off, "{state:?}");
    }
    press(&mut wallet, CorePress::BioConfirmOff);
    assert_eq!(opened(&mut wallet), [SecretKind::ConfirmPassword]);
    // The worker checked the password of "off".
    bio(&mut wallet, BioOutcome::ConfirmSet(Ok(false)));
    let queued = jobs(&wallet);
    assert!(
        matches!(
            queued.as_slice(),
            [KeyJob::SaveMeta { meta }, KeyJob::Bio(BioJob::ConfirmDelete)]
                if meta.bio_confirm == BioConfirm::Off
        ),
        "{queued:?}"
    );
    bio(&mut wallet, BioOutcome::ConfirmDeleted(false));
    assert_eq!(
        wallet.info.as_deref(),
        Some(text::CONFIRM_DELETE_FAILED.get(Lang::Ko))
    );
    // The worker made the key of "on".
    bio(&mut wallet, BioOutcome::ConfirmSet(Ok(true)));
    assert_eq!(saved_confirm(&jobs(&wallet)), [BioConfirm::On]);
    // Windows draws no card.
    let mut windows = self::wallet(false);
    unlocked(&mut windows);
    windows.meta = Some(Meta::new_in(Lang::Ko));
    assert!(!drawn(&windows).contains("BioConfirm"));
    press(&mut windows, CorePress::BioConfirmOn);
    assert!(opened(&mut windows).is_empty());
}

/// 2026-12-04 (A5-5 review, spec/15 §6.4, §18 97 (5)): turning unlock on from "never" turns
/// approval on too; when its key cannot be made, "off" is written, so only unlock is on, as the
/// notice says: the reconcile that then finds `bio.ywb` reads no (ㄴ) "unknown" and the next
/// approval is not blocked. A failure no W03 waits for (its W03 gone) changes nothing.
#[test]
fn unlock_on_without_its_approval_writes_off() {
    let mut wallet = wallet(true);
    unlocked(&mut wallet);
    wallet.meta = Some(Meta::new_in(Lang::Ko));
    press(&mut wallet, CorePress::BioOn);
    assert_eq!(opened(&mut wallet), [SecretKind::ConfirmPassword]);
    wallet.on_submit(
        Purpose::Bio(BioAction::Enable),
        Submission {
            values: vec![Zeroizing::new(b"a password".to_vec())],
            checkbox: false,
        },
    );
    let queued = jobs(&wallet);
    assert!(
        queued
            .iter()
            .any(|job| matches!(job, KeyJob::Bio(BioJob::Arm { confirm: true, .. }))),
        "{queued:?}"
    );
    bio(&mut wallet, BioOutcome::Prompting);
    bio(&mut wallet, BioOutcome::Enabled(Ok(())));
    bio(&mut wallet, BioOutcome::ConfirmSet(Err(BioRefusal::Failed)));
    assert_eq!(
        wallet
            .meta
            .as_ref()
            .map(|meta| (meta.bio_unlock, meta.bio_confirm)),
        Some((true, BioConfirm::Off))
    );
    assert_eq!(
        wallet.info.as_deref(),
        Some(text::CONFIRM_NOT_WITH_UNLOCK.get(Lang::Ko))
    );
    assert!(saved_confirm(&jobs(&wallet)).contains(&BioConfirm::Off));
    bio(
        &mut wallet,
        BioOutcome::Peeked {
            offer: BioPeek::Ready,
            file: true,
        },
    );
    assert_eq!(
        wallet.meta.as_ref().map(|meta| meta.bio_confirm),
        Some(BioConfirm::Off)
    );
    assert!(!saved_confirm(&jobs(&wallet)).contains(&BioConfirm::Unknown));
    // A failure no W03 and no `켜기` waits for: nothing changes.
    if let Some(meta) = wallet.meta.as_mut() {
        meta.bio_confirm = BioConfirm::Unknown;
    }
    bio(&mut wallet, BioOutcome::ConfirmSet(Err(BioRefusal::Failed)));
    assert_eq!(
        wallet.meta.as_ref().map(|meta| meta.bio_confirm),
        Some(BioConfirm::Unknown)
    );
    assert!(saved_confirm(&jobs(&wallet)).is_empty());
}

/// 2026-12-09 A6-4 (spec/15 §10, §18 66, 116): Settings → `YubiKey` `NFC 서명` exists only with
/// the shell's switch (Android), is off by default, and its press writes the sealed meta and turns
/// the shell's switch on; a lock turns the switch off whatever the meta says, and a meta loaded
/// again turns it back on only while unlocked.
#[test]
fn the_nfc_signing_switch_follows_the_sealed_meta_while_unlocked() {
    let switch = yw_engine::yubikey::NfcSwitch::new();
    let mut wallet = wallet(true);
    wallet.services_mut().card_nfc = Some(switch.clone());
    wallet.services_mut().card_tap = true;
    unlocked(&mut wallet);
    wallet.screen = Screen::Settings(SettingsSection::YubiKey);
    // No meta yet: off, and turning it on waits for the meta.
    let shown = drawn(&wallet);
    assert!(shown.contains("CardNfcOn") && !shown.contains("CardNfcOff"));
    press(&mut wallet, CorePress::CardNfcOn);
    assert!(!switch.on());
    meta_loaded(&mut wallet, Meta::new_in(Lang::Ko));
    assert!(!switch.on(), "off by default");
    let _ = jobs(&wallet);
    let _ = opened(&mut wallet);
    // 2026-12-09 A6-4 review: `켜기` asks the password first (W03); a wrong one changes nothing,
    // and an answer no W03 waits for neither.
    press(&mut wallet, CorePress::CardNfcOn);
    assert_eq!(opened(&mut wallet), [SecretKind::ConfirmPassword]);
    assert!(!switch.on(), "not before the password");
    assert!(jobs(&wallet).is_empty());
    let submit = |wallet: &mut Wallet| {
        wallet.on_submit(
            Purpose::CardNfcOn,
            Submission {
                values: vec![Zeroizing::new(b"a password".to_vec())],
                checkbox: false,
            },
        );
        let queued = jobs(wallet);
        assert!(
            matches!(queued.as_slice(), [KeyJob::CheckPassword { .. }]),
            "{queued:?}"
        );
    };
    submit(&mut wallet);
    answer(
        &mut wallet,
        KeyOutcome::PasswordChecked(Err(yw_core::vault::VaultError::UnlockFailed)),
    );
    assert!(!switch.on(), "a wrong password");
    assert_eq!(wallet.meta.as_ref().map(|meta| meta.card_nfc), Some(false));
    assert_eq!(wallet.secret_purpose(), Some(Purpose::CardNfcOn));
    assert!(jobs(&wallet).is_empty());
    submit(&mut wallet);
    answer(&mut wallet, KeyOutcome::PasswordChecked(Ok(())));
    assert!(switch.on());
    assert_eq!(wallet.secret_purpose(), None);
    let saved = jobs(&wallet);
    assert!(
        matches!(saved.as_slice(), [KeyJob::SaveMeta { meta }] if meta.card_nfc),
        "{saved:?}"
    );
    let shown = drawn(&wallet);
    assert!(shown.contains("CardNfcOff") && !shown.contains("CardNfcOn"));
    // The lock: off, whatever the meta says; nothing drawn while locked is pressable.
    press(&mut wallet, CorePress::Lock);
    assert!(!switch.on(), "off while locked");
    press(&mut wallet, CorePress::CardNfcOff);
    assert!(!switch.on());
    // Unlocked again with the meta that says on.
    unlocked(&mut wallet);
    let mut meta = Meta::new_in(Lang::Ko);
    meta.card_nfc = true;
    meta_loaded(&mut wallet, meta);
    assert!(switch.on());
    press(&mut wallet, CorePress::CardNfcOff);
    assert!(!switch.on());
    assert_eq!(wallet.meta.as_ref().map(|meta| meta.card_nfc), Some(false));
    // A check answered after its W03 was cancelled turns nothing on.
    let _ = opened(&mut wallet);
    press(&mut wallet, CorePress::CardNfcOn);
    assert_eq!(opened(&mut wallet), [SecretKind::ConfirmPassword]);
    wallet.on_cancel(Purpose::CardNfcOn);
    answer(&mut wallet, KeyOutcome::PasswordChecked(Ok(())));
    assert!(!switch.on());
    assert_eq!(wallet.meta.as_ref().map(|meta| meta.card_nfc), Some(false));
    // Windows (no switch): nothing drawn, the presses do nothing.
    let mut windows = self::wallet(false);
    unlocked(&mut windows);
    windows.screen = Screen::Settings(SettingsSection::YubiKey);
    meta_loaded(&mut windows, Meta::new_in(Lang::Ko));
    assert!(!drawn(&windows).contains("CardNfc"));
    let _ = opened(&mut windows);
    press(&mut windows, CorePress::CardNfcOn);
    assert!(opened(&mut windows).is_empty());
    assert_eq!(windows.meta.as_ref().map(|meta| meta.card_nfc), Some(false));
}

#[test]
fn a_deferred_save_dropped_mid_session_replaces_the_retry_line_immediately() {
    let mut app = wallet(true);
    unlocked(&mut app);
    answer(&mut app, KeyOutcome::MetaDeferred);
    assert!(drawn(&app).contains("저장을 미뤘습니다"));
    answer(&mut app, KeyOutcome::MetaDeferredDropped);
    let model = drawn(&app);
    assert!(model.contains("사본을 버렸습니다"));
    assert!(!model.contains("저장을 미뤘습니다"));
    assert!(app.info.is_none());
}

#[test]
fn deferred_save_notice_survives_unlock_and_the_meta_recovery_choice() {
    for damaged in [false, true] {
        let mut app = wallet(true);
        loaded_locked(&mut app);
        answer(&mut app, KeyOutcome::MetaDeferred);
        answer(
            &mut app,
            KeyOutcome::Status(Ok(VaultStatus::Unlocked {
                alt_passphrase: false,
            })),
        );
        answer(&mut app, KeyOutcome::MetaDeferredDropped);
        assert!(jobs(&app).iter().any(|job| matches!(job, KeyJob::LoadMeta)));
        if damaged {
            answer(
                &mut app,
                KeyOutcome::Meta(Err(yw_core::vault::VaultError::SidecarCorrupt(
                    FileKind::Meta,
                ))),
            );
            assert!(matches!(
                app.screen,
                Screen::Confirm(yw_engine::wallet::Confirm::SidecarCorrupt)
            ));
        } else {
            meta_loaded(&mut app, Meta::new_in(Lang::Ko));
        }
        let model = drawn(&app);
        assert!(model.contains("사본을 버렸습니다"), "{model}");
        assert!(!model.contains("저장을 미뤘습니다"));
    }
}
