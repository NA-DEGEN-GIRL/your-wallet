//! Fingerprint unlock, the wallet's half (2026-12-04 A5-4, spec/15 §6.1–§6.3): what S07 and
//! Settings → 보안 draw and what the presses and the key worker's answers do, with the platform's
//! `Services::biometrics` on (Android) and off (Windows: nothing changes). The wallet alone, with
//! made-up shell facts and the key worker's answers fed in by hand: no worker, no file, no
//! Keystore, no network. The worker's own rules are `workers::key::bio`'s unit tests.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use yw_core::lang::Lang;
use yw_core::vault::{FileKind, VaultStatus};
use yw_engine::apikeys::ApiKeys;
use yw_engine::app_store::{AppStore, SealedRead};
use yw_engine::cmd::{Cmd, CorePress, Press};
use yw_engine::effect::Effect;
use yw_engine::events::{KeyJob, KeyOutcome, KeyResult, UiEvent};
use yw_engine::form::PressInput;
use yw_engine::meta::Meta;
use yw_engine::screen::SettingsSection;
use yw_engine::screen::facts::{PipeStatus, PlatformFlags, ScreenFacts};
use yw_engine::secret::{SecretEffect, SecretKind};
use yw_engine::services::Services;
use yw_engine::settings::Settings;
use yw_engine::testkit::WalletTestExt as _;
use yw_engine::wallet::app_bio::text;
use yw_engine::wallet::lock::LockReason;
use yw_engine::wallet::{AppMode, Screen, Wallet};
use yw_engine::workers::key::bio::{BioJob, BioOutcome, BioPeek, BioUnlockEnd, PasswordDue};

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
}

/// A wallet at its start, with or without the platform's fingerprint service.
fn wallet(biometrics: bool) -> Wallet {
    let clock = Arc::new(TestClock(AtomicU64::new(1_000_000)));
    Wallet::new(
        Box::new(NoFiles),
        Services {
            llm: Arc::new(|_endpoint| None),
            walletconnect: None,
            ua_platform: "test",
            seen_all: false,
            biometrics,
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
    assert!(matches!(
        jobs(&wallet).as_slice(),
        [KeyJob::Bio(BioJob::Disable { password: None })]
    ));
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
