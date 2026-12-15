//! Headless app-state tests: the real `App` and `KeyWorker` on a temp folder, no windows (secret
//! windows cannot open without a main window, so form submissions go straight to `on_submit`).
//! Key jobs run on this thread one at a time through `workers::key::step`, and their results
//! reach `App::on_key_result` as the UI thread would receive them.

// 2026-11-23 (S4d E1): the wallet's crate-private steps, buffers and flow state as the tests reach
// them across the crate boundary (`yw_engine::testkit`).
use std::cell::RefCell;
use std::path::PathBuf;
use yw_engine::testkit::{ScreenTestExt, WalletTestExt};

use yw_core::evm::address::{Address, parse_address};
use yw_core::evm::amount::U256;
use yw_core::secret::Zeroizing;

use super::{App, AppMode, Paths, Purpose, Screen};
use crate::ui::main_window::{Ctl, Item};
use crate::ui::screens::{RECEIVE_IDS, ids};
use yw_engine::apikeys::ApiKeys;
use yw_engine::approval::{QueueOutcome, QueueSource};
use yw_engine::events::{BalanceSnapshot, KeyOutcome, KeyResult};
use yw_engine::flow::evm::prepare::SendIntent;
use yw_engine::meta::{EvmAccountPref, Meta, RawAccount, Tab};
use yw_engine::screen::Tone;
use yw_engine::secret::Submission;
use yw_engine::settings::Settings;
use yw_engine::testkit::screen::core::{T_ACCOUNTS_BACKUP, T_ALT_PASS, T_DISCARD, T_MAINNET};
use yw_engine::wallet::app_evm::{AppApproval, BalanceState, QueuedItem};
use yw_engine::wallet::lock::{IdleTracker, LockReason};
use yw_engine::wallet::text::T_ALT_PASS_RECEIVE;
use yw_engine::wallet::{Confirm, PasswordAction};
use yw_engine::workers::key::{KeyWorker, step};

const WALLET_PW: &[u8] = b"app-state-test password";
const WRONG: &[u8] = b"not the wallet password";
const ABOUT: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "yw-app-state-{tag}-{}-{}",
        std::process::id(),
        yw_win::time::monotonic_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The key worker's deps on real files: `store::WinKeyPlatform` and `SystemClock` as in
/// `main.rs`, but no card readers (AGENTS rule 3: a test never reaches the machine's PC/SC
/// readers; the card tests swap in the emulator).
fn file_deps() -> yw_engine::workers::key::platform::KeyDeps {
    crate::store::WinKeyPlatform::deps_with_cards(Box::new(yw_engine::yubikey::NoReaders))
}

/// Seals `plaintext` as the wallet's meta sidecar as it is (e.g. the JSON an older build wrote),
/// bypassing `Meta::to_json`: a second vault session on the same files, unlocked with
/// `password`. The worker's own session reads the file again on its next meta load.
/// (2026-11-17 S2 review: replaces the key worker's `cfg(test)` hook `test_write_meta_bytes`,
/// which these App tests cannot reach once the worker moves to yw-engine; a raw meta writer is
/// not built into release, owner decision.)
fn seal_meta_bytes(dir: &std::path::Path, password: &[u8], plaintext: &[u8]) {
    use yw_core::vault::{FileKind, Vault};
    let storage = crate::store::FileStorage::open(dir).unwrap();
    let mut vault = Vault::load(Box::new(storage)).unwrap();
    let slot = crate::store::WinKeyPlatform::locked_slot().unwrap();
    let password = yw_core::password::VaultPassword::new(password).unwrap();
    vault.unlock(&password, Box::new(slot)).unwrap();
    vault.save_sidecar(FileKind::Meta, plaintext).unwrap();
}

fn app_at(dir: &std::path::Path) -> App {
    App::new(
        Paths {
            data: dir.to_path_buf(),
            logs: dir.join("logs"),
        },
        true,
        Settings::default(),
        ApiKeys::default(),
    )
}

/// The app, its key worker, and what W08 would have shown after `CreateWallet`.
struct Harness {
    app: App,
    worker: KeyWorker,
    dir: PathBuf,
    phrase: Option<String>,
    address: Option<Address>,
}

impl Harness {
    fn new(tag: &str) -> Self {
        let dir = temp_dir(tag);
        let app = app_at(&dir);
        let worker = KeyWorker::new(&dir, file_deps());
        app.key(yw_engine::events::KeyJob::Load);
        let mut harness = Self {
            app,
            worker,
            dir,
            phrase: None,
            address: None,
        };
        harness.pump();
        harness
    }

    /// Runs one queued job; its results are returned, not delivered.
    fn run_one(&mut self) -> Vec<KeyResult> {
        let Some(entry) = self.app.key_queue.pop() else {
            return Vec::new();
        };
        let results = RefCell::new(Vec::new());
        let signal = std::sync::Arc::clone(&self.app.lock_signal);
        step(
            &mut self.worker,
            &self.app.key_queue,
            entry,
            &|result| results.borrow_mut().push(result),
            &signal,
        );
        results.into_inner()
    }

    fn deliver(&mut self, results: Vec<KeyResult>) {
        for result in results {
            if let KeyOutcome::Created(Ok((phrase, address))) = &result.outcome {
                self.phrase = Some(phrase.expose().to_owned());
                self.address = Some(*address);
            }
            self.app.on_key_result(result);
        }
    }

    /// Runs every queued job (and the ones they queue) and delivers the results.
    fn pump(&mut self) {
        let mut guard = 0;
        while !self.app.key_queue.is_empty() {
            let results = self.run_one();
            self.deliver(results);
            guard += 1;
            assert!(guard < 200, "key jobs keep queueing each other");
        }
    }

    fn submit(&mut self, purpose: Purpose, values: &[&[u8]]) {
        let values = values
            .iter()
            .map(|value| Zeroizing::new(value.to_vec()))
            .collect();
        self.app.on_submit(
            purpose,
            Submission {
                values,
                checkbox: false,
            },
        );
        // 2026-11-20 (S4 P10b): one entry, as the secret window's message that submits.
        self.app.drain();
    }

    fn vault_file(&self) -> PathBuf {
        self.dir.join("vault.ywv")
    }

    /// Create → W08 (refused headless; the phrase is captured) → challenge → W10 → `Unlocked`.
    fn create_and_confirm(&mut self) {
        self.submit(Purpose::CreatePassword, &[WALLET_PW]);
        self.pump();
        assert_eq!(self.app.mode, AppMode::BackupPending);
        let phrase = self.phrase.clone().unwrap();
        let address = self.address.unwrap().to_lower_hex();
        self.app.key(yw_engine::events::KeyJob::BackupChallenge);
        self.pump();
        let challenge = self.app.challenge().unwrap();
        let words: Vec<&str> = phrase.split(' ').collect();
        let mut values: Vec<&[u8]> = challenge
            .positions
            .iter()
            .map(|position| words[usize::from(*position) - 1].as_bytes())
            .collect();
        values.push(&address.as_bytes()[address.len() - 6..]);
        self.submit(Purpose::Backup, &values);
        self.pump();
        assert_eq!(
            self.app.mode,
            AppMode::Unlocked {
                alt_passphrase: false
            }
        );
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn texts(items: &[Item]) -> Vec<String> {
    items
        .iter()
        .filter_map(|item| match item {
            Item::Title(text)
            | Item::Text(text)
            | Item::Muted(text)
            | Item::Help(text)
            | Item::Subtitle(text)
            | Item::Display(text)
            | Item::DisplayMuted(text)
            | Item::Banner(text, _)
            | Item::Pill(text, _) => Some(text.clone()),
            // A list row reads as "title · note · value" (the token card, 2026-11-11).
            Item::ListRow {
                title, note, value, ..
            } => Some(format!("{title} · {note} · {value}")),
            Item::CopyLine { value, .. } => value.value_text(),
            _ => None,
        })
        .collect()
}

fn controls(items: &[Item]) -> Vec<Ctl> {
    items
        .iter()
        .flat_map(|item| match item {
            Item::Row(ctls)
            | Item::LabeledRow(_, ctls)
            | Item::Toolbar(_, ctls)
            | Item::Menu(ctls) => ctls.clone(),
            Item::CopyLine { value, actions } => {
                let mut all = vec![value.clone()];
                all.extend(actions.iter().cloned());
                all
            }
            _ => Vec::new(),
        })
        .collect()
}

fn has_text(items: &[Item], needle: &str) -> bool {
    texts(items).iter().any(|text| text.contains(needle))
}

/// Item 1 of the review: create → backup → damage the payload → unlock → S09 stays reachable
/// through a reload, and `.prev` recovery restores the wallet.
#[test]
fn payload_damage_keeps_prev_recovery_reachable() {
    let mut h = Harness::new("payload");
    assert_eq!(h.app.mode, AppMode::NoVault);
    assert_eq!(h.app.screen, Screen::FirstRun);
    h.create_and_confirm();
    // Backup confirmation wrote generation 2, so `.prev` (generation 1) exists.
    assert!(h.dir.join("vault.ywv.prev").is_file());
    h.app.lock(LockReason::Manual);
    h.pump();
    assert_eq!(h.app.mode, AppMode::Locked);
    assert_eq!(h.app.screen, Screen::Locked);

    // One flipped payload byte: the header (and so `Vault::load`) stays valid.
    let mut bytes = std::fs::read(h.vault_file()).unwrap();
    bytes[200] ^= 1;
    std::fs::write(h.vault_file(), &bytes).unwrap();

    h.submit(Purpose::Unlock, &[WALLET_PW]);
    assert_eq!(h.app.mode, AppMode::Unlocking);
    h.pump();
    assert_eq!(
        h.app.mode,
        AppMode::Corrupt {
            prev_available: true
        }
    );
    assert_eq!(h.app.screen, Screen::Recovery);
    assert!(h.app.payload_damaged);
    assert!(
        h.app
            .banners
            .iter()
            .any(|banner| banner.code == Some(yw_engine::errors::ErrorCode::Vlt008)),
        "E-VLT-008 shown"
    );
    let items = h.app.items();
    assert!(
        controls(&items).iter().any(|ctl| ctl.id == ids::RECOVER),
        "S09 offers .prev recovery"
    );

    // A lock while on S09 reloads the vault (now `Locked`): S09 stays.
    h.app.lock(LockReason::SessionLock);
    h.pump();
    assert_eq!(h.app.screen, Screen::Recovery);
    assert!(matches!(h.app.mode, AppMode::Corrupt { .. }));

    // A wrong password: the window would stay open; the mode returns to S09.
    h.app.on_command(ids::RECOVER);
    h.submit(Purpose::ConfirmPassword(PasswordAction::Recover), &[WRONG]);
    assert_eq!(h.app.mode, AppMode::Unlocking);
    h.pump();
    assert!(matches!(h.app.mode, AppMode::Corrupt { .. }));
    assert_eq!(h.app.screen, Screen::Recovery);
    assert_eq!(std::fs::read(h.vault_file()).unwrap(), bytes);

    // The right password restores `.prev` (generation 1: backup not yet confirmed there).
    h.submit(
        Purpose::ConfirmPassword(PasswordAction::Recover),
        &[WALLET_PW],
    );
    h.pump();
    assert_eq!(h.app.mode, AppMode::BackupPending);
    assert_eq!(h.app.screen, Screen::BackupPending);
    assert!(!h.app.payload_damaged);
    assert!(
        h.app
            .info
            .as_deref()
            .is_some_and(|info| info.contains("이전 사본(.prev)으로 복구했습니다"))
    );
    let quarantined: Vec<String> = std::fs::read_dir(&h.dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("vault.ywv.corrupt-"))
        .collect();
    assert_eq!(quarantined.len(), 1, "the damaged file is kept aside");
    // The note names the exact file, so the user can restore it by hand.
    assert!(
        h.app
            .info
            .as_deref()
            .is_some_and(|info| info.contains(quarantined[0].as_str())),
        "{:?}",
        h.app.info
    );

    // The restored file unlocks normally after a restart-like reload.
    h.app.lock(LockReason::Manual);
    h.pump();
    assert_eq!(h.app.screen, Screen::Locked);
    h.submit(Purpose::Unlock, &[WALLET_PW]);
    h.pump();
    assert_eq!(h.app.mode, AppMode::BackupPending);
}

/// A damaged key section looks like a wrong password: after a failed unlock S07 offers
/// recovery, which restores `.prev` with the same password.
#[test]
fn damaged_key_section_offers_recovery_from_the_lock_screen() {
    let mut h = Harness::new("keysection");
    h.create_and_confirm();
    h.app.lock(LockReason::Manual);
    h.pump();
    let items = h.app.items();
    assert!(
        !controls(&items).iter().any(|ctl| ctl.id == ids::RECOVER),
        "no recovery offer before a failed unlock"
    );
    let mut bytes = std::fs::read(h.vault_file()).unwrap();
    bytes[100] ^= 1; // wrapped DEK
    std::fs::write(h.vault_file(), &bytes).unwrap();
    h.submit(Purpose::Unlock, &[WALLET_PW]);
    h.pump();
    assert_eq!(h.app.mode, AppMode::Locked);
    assert!(h.app.unlock_failed);
    let items = h.app.items();
    assert!(controls(&items).iter().any(|ctl| ctl.id == ids::RECOVER));

    // Cancelling the password window returns to S07 without a reload.
    h.app.on_command(ids::RECOVER);
    h.app
        .on_cancel(Purpose::ConfirmPassword(PasswordAction::Recover));
    assert_eq!(h.app.mode, AppMode::Locked);
    assert_eq!(h.app.screen, Screen::Locked);
    assert!(h.app.key_queue.is_empty());

    h.app.on_command(ids::RECOVER);
    h.submit(
        Purpose::ConfirmPassword(PasswordAction::Recover),
        &[WALLET_PW],
    );
    h.pump();
    assert_eq!(h.app.mode, AppMode::BackupPending);
    assert!(!h.app.unlock_failed);
}

/// Item 2: a lock while `CreateWallet` / `CommitImport` runs drops their results, and the
/// `Load` that survives the lock moves the UI to S07 (the vault exists).
#[test]
fn lock_during_create_or_import_reports_the_new_vault() {
    let mut h = Harness::new("lockcreate");
    h.submit(Purpose::CreatePassword, &[WALLET_PW]);
    assert!(matches!(h.app.screen, Screen::Processing(_)));
    let running = h.run_one(); // Argon2 "in progress"
    h.app.lock(LockReason::SessionLock);
    assert_eq!(h.app.screen, Screen::FirstRun);
    h.deliver(running); // the old epoch's `Created` is dropped
    assert_eq!(h.app.mode, AppMode::NoVault);
    assert!(h.phrase.is_some(), "the worker did create the vault");
    h.pump();
    assert_eq!(h.app.mode, AppMode::Locked);
    assert_eq!(h.app.screen, Screen::Locked);
    h.submit(Purpose::Unlock, &[WALLET_PW]);
    h.pump();
    assert_eq!(h.app.mode, AppMode::BackupPending);

    let mut h = Harness::new("lockimport");
    h.submit(Purpose::ImportPassword, &[WALLET_PW]);
    h.submit(Purpose::ImportMnemonic, &[ABOUT.as_bytes()]);
    h.pump();
    assert!(matches!(h.app.screen, Screen::ImportAddress(_)));
    h.app.on_command(ids::IMPORT_CORRECT);
    let running = h.run_one();
    assert!(
        running
            .iter()
            .any(|result| matches!(result.outcome, KeyOutcome::Imported(Ok(())))),
        "the import committed"
    );
    h.app.lock(LockReason::Suspend);
    h.deliver(running);
    assert_ne!(h.app.screen, Screen::Done);
    h.pump();
    assert_eq!(h.app.mode, AppMode::Locked);
    assert_eq!(h.app.screen, Screen::Locked);
    h.submit(Purpose::Unlock, &[WALLET_PW]);
    h.pump();
    assert_eq!(
        h.app.mode,
        AppMode::Unlocked {
            alt_passphrase: false
        }
    );
}

fn unlocked_app(tag: &str, alt_passphrase: bool) -> (App, PathBuf) {
    let dir = temp_dir(tag);
    (unlocked_at(&dir, alt_passphrase), dir)
}

/// [`unlocked_app`] on a folder the caller owns.
fn unlocked_at(dir: &std::path::Path, alt_passphrase: bool) -> App {
    let mut app = app_at(dir);
    app.mode = AppMode::Unlocked { alt_passphrase };
    let mut meta = Meta::default();
    if let Some(first) = meta.evm_accounts.first_mut() {
        first.address = "0x9858effd232b4033e47d90003d41ec34ecaeda94".to_owned();
    }
    meta.sol_accounts.push(yw_engine::meta::Account {
        index: 0,
        label: "Solana 1".to_owned(),
        address: yw_core::sol::SolAddress::from_bytes([7; 32]).to_base58(),
        hidden: false,
    });
    app.meta = Some(meta);
    app.screen = Screen::Main;
    app
}

#[test]
fn review_help_distinguishes_recovery_wait_check_and_fee_errors() {
    use yw_engine::events::JournalView;
    use yw_engine::testkit::screen::core::text;

    let (mut app, dir) = unlocked_app("review-reasons", false);
    app.screen = Screen::Send;
    app.evm.send.to_text = "0x52908400098527886e0f7030069857d2e4169ee7".to_owned();
    app.evm.send.amount_text = "1".to_owned();
    app.validate_send(false);
    app.evm.send.quote_error = Some(yw_engine::errors::ErrorCode::Rpc003);
    let check = |app: &App, reason: yw_core::lang::Text| {
        let items = app.items();
        assert!(has_text(&items, reason.ko), "missing {}", reason.ko);
        if reason.ko != text::JOURNAL_REQUIRED.ko {
            assert!(!has_text(&items, text::JOURNAL_REQUIRED.ko));
        }
    };
    app.sidecar.journal_closed = true;
    check(&app, text::JOURNAL_REOPEN);
    assert!(!has_text(&app.items(), text::FEE_ERROR.ko));
    app.sidecar.journal_closed = false;
    check(&app, text::JOURNAL_REQUIRED);
    app.evm.journal = Some(JournalView::default());
    check(&app, text::FEE_ERROR);
    app.meta.as_mut().unwrap().security.journal_reset_at = u64::MAX;
    app.screen = Screen::SolSend;
    check(&app, text::JOURNAL_WAIT);
    s3_census::btc_wallet(&mut app);
    app.screen = Screen::BtcSend;
    check(&app, text::JOURNAL_CHECK);
    app.sidecar.reset_ack = true;
    assert!(!has_text(&app.items(), text::JOURNAL_CHECK.ko));
    s3_census::zec_wallet(&mut app);
    app.screen = Screen::Main;
    check(&app, text::JOURNAL_WAIT);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn signed_result_warns_on_refusal_until_the_journal_advances() {
    use yw_core::journal::evm::{
        FLAG_MANUAL_RESEND, FLAG_RPC_HASH_MISMATCH, ReceiptStatus, TxState,
    };
    use yw_engine::events::JournalView;
    use yw_engine::flow::evm::track::BroadcastOutcome as Outcome;
    use yw_engine::testkit::screen::{core::text, evm::text::SUBMISSION_MISMATCH};
    use yw_engine::wallet::app_evm::SentInfo;

    let (mut app, dir) = unlocked_app("result-states", false);
    let mut rec = evm::record(0);
    let hash = rec.tx_hash;
    app.evm.sent = Some(SentInfo {
        chain_id: rec.chain_id,
        tx_hash: hash,
    });
    app.screen = Screen::SendResult;
    let check = |app: &App, label: yw_core::lang::Text, tone: Tone| {
        assert!(
            app.items()
                .iter()
                .any(|item| matches!(item, Item::Banner(line, t)
            if *t == tone && line == label.ko)),
            "missing {}",
            label.ko
        );
    };
    check(&app, text::CHECK_STATUS, Tone::Warn);
    app.evm.journal = Some(JournalView {
        records: vec![rec.clone()],
        ..JournalView::default()
    });
    check(&app, text::SIGNED_CHECKING, Tone::Info);
    for note in [Outcome::Underpriced, Outcome::Rejected { known: false }] {
        app.evm.notes.insert(hash, note);
        check(&app, text::CHECK_STATUS, Tone::Warn);
    }
    for note in [Outcome::HashMismatch, Outcome::ChainMismatch] {
        app.evm.notes.insert(hash, note);
        check(&app, SUBMISSION_MISMATCH, Tone::Danger);
    }
    app.evm.notes.clear();
    rec.flags = FLAG_RPC_HASH_MISMATCH;
    app.evm.journal.as_mut().unwrap().records = vec![rec.clone()];
    check(&app, SUBMISSION_MISMATCH, Tone::Danger);
    rec.flags = FLAG_MANUAL_RESEND;
    app.evm.journal.as_mut().unwrap().records = vec![rec.clone()];
    check(&app, text::CHECK_STATUS, Tone::Warn);
    app.evm.notes.insert(hash, Outcome::Underpriced);
    rec.state = TxState::Broadcast;
    app.evm.journal.as_mut().unwrap().records.push(rec.clone());
    check(&app, text::SENT_WAITING, Tone::Info);
    rec.state = TxState::Finalized;
    rec.receipt_status = ReceiptStatus::Success;
    app.evm.journal.as_mut().unwrap().records.push(rec.clone());
    check(&app, text::CONFIRMED_TX, Tone::Success);
    rec.receipt_status = ReceiptStatus::Failure;
    app.evm.journal.as_mut().unwrap().records.push(rec);
    check(&app, text::EXECUTION_FAILED, Tone::Danger);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn search_warns_about_disconnect_all_even_without_matches() {
    use crate::ui::screens_sites::ids::{SITES_OPEN, SITES_REVOKE_ALL};
    use yw_engine::testkit::screen::sites::text::DISCONNECT_UNFILTERED;
    let (mut app, dir) = unlocked_app("site-search", false);
    s3_census::search_lists(&mut app);
    app.on_command(SITES_OPEN);
    assert!(ctl(&app.items(), ids::SITE_SEARCH).is_some());
    for query in ["  ", "example", "no matches", ""] {
        app.controls.type_text(ids::SITE_SEARCH, query);
        app.on_edit_notify(ids::SITE_SEARCH);
        let items = app.items();
        assert_eq!(
            has_text(&items, DISCONNECT_UNFILTERED.ko),
            !query.trim().is_empty()
        );
        assert!(ctl(&items, SITES_REVOKE_ALL).is_some());
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn escape_closes_a_drawn_panel_before_leaving_its_screen() {
    use yw_engine::screen::SettingsSection;
    let _census = s3_census::Census::new("panel-escape");
    let (mut app, dir) = unlocked_app("panel-escape", false);
    for (screen, id) in [
        (Screen::Send, ids::ASSET_PICKER),
        (Screen::SolSend, ids::ASSET_PICKER),
        (Screen::Sites, ids::PAIRING_TOGGLE),
        (
            Screen::Settings(SettingsSection::Network),
            ids::EXPLORER_TOGGLE,
        ),
        (Screen::Main, ids::UTXOS_TOGGLE),
        (Screen::Main, ids::ZEC_SETTINGS),
    ] {
        if id == ids::UTXOS_TOGGLE {
            s3_census::btc_wallet(&mut app);
        } else if id == ids::ZEC_SETTINGS {
            s3_census::zec_wallet(&mut app);
        }
        app.set_screen(screen.clone());
        app.drain();
        assert!(ctl(&app.items(), id).is_some(), "{id}");
        app.on_command(id);
        assert_eq!(crate::ui::cmd_table::escape_picker(&app.items()), Some(id));
        app.on_command(super::IDCANCEL);
        assert_eq!(app.screen, screen);
        assert_eq!(crate::ui::cmd_table::escape_picker(&app.items()), None);
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// Item 3: a mistyped-passphrase session blocks every `받기` and shows T-ALT-PASS everywhere.
#[test]
fn unverified_passphrase_blocks_receive_and_shows_the_banner_everywhere() {
    let (mut app, dir) = unlocked_app("altpass", true);
    assert!(app.passphrase_unverified());
    for tab in [Tab::Evm, Tab::Sol] {
        if let Some(meta) = app.meta.as_mut() {
            meta.prefs.tab = tab;
        }
        let items = app.items();
        assert!(
            items.iter().any(
                |item| matches!(item, Item::Banner(text, Tone::HighRisk) if text == T_ALT_PASS.ko)
            ),
            "{tab:?}"
        );
        let receive: Vec<Ctl> = controls(&items)
            .into_iter()
            .filter(|ctl| RECEIVE_IDS.contains(&ctl.id))
            .collect();
        assert!(!receive.is_empty(), "{tab:?}");
        assert!(receive.iter().all(|ctl| !ctl.enabled), "{tab:?}");
    }
    for screen in [
        Screen::Settings(yw_engine::screen::SettingsSection::Security),
        Screen::Sites,
        Screen::AddressBook,
    ] {
        app.screen = screen.clone();
        assert!(has_text(&app.items(), T_ALT_PASS.ko), "{screen:?}");
    }
    app.screen = Screen::Main;
    for id in RECEIVE_IDS {
        app.on_command(id);
        assert_eq!(app.screen, Screen::Main, "{id}");
        assert_eq!(app.info.as_deref(), Some(T_ALT_PASS_RECEIVE.ko));
    }
    assert!(app.key_queue.is_empty(), "no BTC address was derived");
    for screen in [Screen::Receive, Screen::SolReceive, Screen::BtcReceive] {
        app.set_screen(screen);
        assert_eq!(app.screen, Screen::Main);
    }

    // A verified session is unaffected.
    let (mut app, other) = unlocked_app("verified", false);
    assert!(!app.passphrase_unverified());
    let items = app.items();
    assert!(!has_text(&items, T_ALT_PASS.ko));
    assert!(
        controls(&items)
            .iter()
            .filter(|ctl| RECEIVE_IDS.contains(&ctl.id))
            .all(|ctl| ctl.enabled)
    );
    app.on_command(crate::ui::screens_evm::ids::RECEIVE_OPEN);
    assert_eq!(app.screen, Screen::Receive);
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(other);
}

/// spec/02 §8.6, spec/04 §2.24: an added phrase whose backup is not confirmed — its receive
/// screens carry T-MN-RECEIVE-UNCONFIRMED until the quiz passes, and `지우기` asks for the
/// password only after its words were held to the end (W08) and `백업 없이 지우기` was typed.
#[test]
fn unconfirmed_added_phrase_receive_banner_and_guarded_removal() {
    use crate::ui::screens_mnemonics::ids as mn;
    use yw_core::vault::{MnemonicInfo, RecordId};
    use yw_engine::wallet::app_mnemonics::{MnPurpose, text as mn_text};
    let (mut app, dir) = unlocked_app("mn-unconfirmed", false);
    let id = RecordId::from_bytes([4; 16]);
    let info = |id: RecordId, primary: bool, backup_confirmed: bool| MnemonicInfo {
        id,
        created_unix: 0,
        words: 24,
        passphrase_used: false,
        backup_confirmed,
        primary,
    };
    app.mn.infos = vec![
        info(RecordId::from_bytes([1; 16]), true, true),
        info(id, false, false),
    ];
    let meta = app.meta.as_mut().unwrap();
    meta.mnemonic_accounts.upsert_sol(
        *id.as_bytes(),
        yw_engine::meta::Account {
            index: 0,
            label: "Solana 1".to_owned(),
            address: yw_core::sol::SolAddress::from_bytes([8; 32]).to_base58(),
            hidden: false,
        },
    );
    meta.mnemonic_accounts.sol_selected = Some((*id.as_bytes(), 0));
    app.screen = Screen::SolReceive;
    assert!(has_text(&app.items(), mn_text::RECEIVE_UNCONFIRMED.ko));

    app.screen = Screen::Settings(yw_engine::screen::SettingsSection::Mnemonics);
    app.on_command(mn::REMOVE_BASE + 1);
    assert_eq!(app.mn.confirm_remove, Some(id));
    let items = app.items();
    assert!(!ctl(&items, mn::REMOVE_CONFIRM).unwrap().enabled);
    assert!(!ctl(&items, mn::REMOVE_TYPED_EDIT).unwrap().enabled);
    app.on_command(mn::REMOVE_CONFIRM);
    assert!(app.mn.remove_error.is_some(), "the words were not shown");
    // W08 of these words held to the end (`단어 보기` → W03 → W08 with the 2 s hold).
    app.mn_hold_complete(MnPurpose::ShowWords(id, false));
    assert!(app.mn.remove_revealed);
    assert!(ctl(&app.items(), mn::REMOVE_CONFIRM).unwrap().enabled);
    app.mn_set_remove_typed("지우기".to_owned());
    app.on_command(mn::REMOVE_CONFIRM);
    assert!(
        app.mn.remove_error.is_some(),
        "the phrase must be typed exactly"
    );
    app.mn_set_remove_typed(mn_text::REMOVE_WORD.ko.to_owned());
    app.on_command(mn::REMOVE_CONFIRM);
    assert!(app.mn.remove_error.is_none());
    // The quiz passed: the receive banner goes.
    app.mn.infos[1].backup_confirmed = true;
    app.screen = Screen::SolReceive;
    assert!(!has_text(&app.items(), mn_text::RECEIVE_UNCONFIRMED.ko));
    let _ = std::fs::remove_dir_all(dir);
}

/// The recovery-phrase list of [`unlocked_app`]: the primary phrase (backup confirmed) and an
/// added one (`added`, backup confirmed as given), on the settings page that lists them.
fn two_phrase_app(tag: &str, added_confirmed: bool) -> (App, PathBuf, yw_core::vault::RecordId) {
    use yw_core::vault::{MnemonicInfo, RecordId};
    let (mut app, dir) = unlocked_app(tag, false);
    let added = RecordId::from_bytes([4; 16]);
    let info = |id: RecordId, primary: bool, backup_confirmed: bool| MnemonicInfo {
        id,
        created_unix: 0,
        words: 24,
        passphrase_used: false,
        backup_confirmed,
        primary,
    };
    app.mn.infos = vec![
        info(RecordId::from_bytes([1; 16]), true, true),
        info(added, false, added_confirmed),
    ];
    app.screen = Screen::Settings(yw_engine::screen::SettingsSection::Mnemonics);
    (app, dir, added)
}

/// 2026-11-18 (S3 C4–C6 review): the removal warning's typed phrase reaches the app as the
/// window sends it — `EN_CHANGE` of `REMOVE_TYPED_EDIT` → `Cmd::Edit` → `on_mn_edit`
/// (`MnRemoveTyped`), not the label edit's field — and `지우기` then asks for the password.
#[test]
fn removal_phrase_typed_in_the_edit_reaches_the_removal() {
    use crate::ui::screens_mnemonics::ids as mn;
    use yw_engine::wallet::app_mnemonics::{MnPurpose, text as mn_text};
    let (mut app, dir, id) = two_phrase_app("mn-remove-typed", false);
    app.on_command(mn::REMOVE_BASE + 1);
    assert_eq!(app.mn.confirm_remove, Some(id));
    app.mn_hold_complete(MnPurpose::ShowWords(id, false));
    let items = app.items();
    assert!(ctl(&items, mn::REMOVE_TYPED_EDIT).unwrap().enabled);
    assert!(ctl(&items, mn::REMOVE_CONFIRM).unwrap().enabled);
    // The label edit's change is not the typed phrase (the label edit has no change handler).
    app.controls.type_text(mn::RENAME_EDIT, "label text");
    app.on_edit_notify(mn::RENAME_EDIT);
    assert_eq!(app.mn.remove_typed, "");
    let serial = app.secret_serial();
    app.on_command(mn::REMOVE_CONFIRM);
    assert!(app.mn.remove_error.is_some(), "nothing typed yet");
    assert_eq!(app.secret_serial(), serial);
    let word = mn_text::REMOVE_WORD.get(app.settings.language);
    app.controls.type_text(mn::REMOVE_TYPED_EDIT, word);
    app.on_edit_notify(mn::REMOVE_TYPED_EDIT);
    assert_eq!(app.mn.remove_typed, word);
    assert!(ctl(&app.items(), mn::REMOVE_CONFIRM).unwrap().enabled);
    // `지우기` opens the password window (headless: the attempt, `create_secret`, counts).
    let serial = app.secret_serial();
    app.on_command(mn::REMOVE_CONFIRM);
    assert!(app.mn.remove_error.is_none());
    assert_eq!(app.secret_serial(), serial + 1);
    #[cfg(debug_assertions)]
    assert_eq!((app.form_mismatch.get(), app.cred_misses()), (0, 0));
    let _ = std::fs::remove_dir_all(dir);
}

/// 2026-11-18 (S3 C4–C6 review): `저장` of a phrase label (button, then Enter in the edit) reads
/// the label edit (`MnRename` through the form state), not the removal warning's typed phrase.
#[test]
fn phrase_label_saves_from_the_label_edit_by_button_and_enter() {
    use crate::ui::screens_mnemonics::ids as mn;
    let (mut app, dir, id) = two_phrase_app("mn-rename", true);
    app.on_command(mn::RENAME_BASE + 1);
    assert_eq!(app.mn.rename, Some(id));
    app.controls.type_text(mn::RENAME_EDIT, "Savings");
    app.on_edit_notify(mn::RENAME_EDIT);
    app.on_command(mn::RENAME_SAVE);
    assert_eq!(app.info, None);
    assert_eq!(app.mn.rename, None);
    assert_eq!(app.mnemonic_label(id), "Savings");
    assert_eq!(app.mn.remove_typed, "");
    // Enter in the label edit presses `저장` (`enter_primary`).
    // (2026-11-24, S5-6: typed with its `EN_CHANGE`, as the window sends it; a press no
    // longer reads the edits.)
    app.on_command(mn::RENAME_BASE + 1);
    app.controls.type_text(mn::RENAME_EDIT, "Cold");
    app.on_edit_notify(mn::RENAME_EDIT);
    let edit = ctl(&app.items(), mn::RENAME_EDIT).unwrap();
    app.enter_on(Some(&edit));
    assert_eq!(app.mn.rename, None);
    assert_eq!(app.mnemonic_label(id), "Cold");
    #[cfg(debug_assertions)]
    assert_eq!((app.form_mismatch.get(), app.cred_misses()), (0, 0));
    let _ = std::fs::remove_dir_all(dir);
}

/// Item 6 (LK-1): the idle clock pauses while an approval is shown; only input restarts it (a
/// window that closes by itself does not).
#[test]
fn idle_lock_pauses_while_an_approval_is_shown() {
    let (mut app, dir) = unlocked_app("idle", false);
    app.settings.auto_lock_minutes = 1;
    *app.idle_mut() = IdleTracker::new(0);
    let item = QueuedItem::App(Box::new(AppApproval {
        chain_id: 11_155_111,
        account: parse_address("0x9858EfFD232B4033E47d90003D41EC34EcaEda94").unwrap(),
        signer: yw_core::vault::EvmKeySource::Derived(yw_core::bip32::path::AccountIndex::ZERO),
        intent: SendIntent {
            to: parse_address("0xF278cF59F82eDcf871d630F28EcC8056f25C1cdb").unwrap(),
            value: U256::from_u64(1),
            data: Vec::new(),
            access_list: Vec::new(),
            dapp_gas: None,
            dapp_nonce: None,
        },
        replace: None,
    }));
    app.evm.queue.enqueue(QueueSource::App, item).unwrap();
    let mut finished = Vec::new();
    assert!(app.evm.queue.show_next(1_000, &mut finished).is_some());
    // Five idle minutes with the approval open: no lock.
    app.idle_tick(300_000);
    assert!(matches!(app.mode, AppMode::Unlocked { .. }));
    assert!(app.key_queue.is_empty());
    // Answered by the user at 300 s (the click is input): the count starts there.
    app.idle_mut().input(300_000);
    let _ = app.evm.queue.finish_shown(QueueOutcome::Rejected);
    app.idle_tick(300_000);
    app.idle_tick(359_000);
    assert!(matches!(app.mode, AppMode::Unlocked { .. }));
    // Another one shown at 359 s closes by itself at 600 s (expired, nobody touched it — e.g. a
    // WalletConnect dApp's request): closing does not restart the count, the wallet locks.
    let item = app.evm.queue.shown().is_none().then(|| {
        QueuedItem::App(Box::new(AppApproval {
            chain_id: 11_155_111,
            account: parse_address("0x9858EfFD232B4033E47d90003D41EC34EcaEda94").unwrap(),
            signer: yw_core::vault::EvmKeySource::Derived(yw_core::bip32::path::AccountIndex::ZERO),
            intent: SendIntent {
                to: parse_address("0xF278cF59F82eDcf871d630F28EcC8056f25C1cdb").unwrap(),
                value: U256::from_u64(1),
                data: Vec::new(),
                access_list: Vec::new(),
                dapp_gas: None,
                dapp_nonce: None,
            },
            replace: None,
        }))
    });
    app.evm
        .queue
        .enqueue(QueueSource::App, item.unwrap())
        .unwrap();
    assert!(app.evm.queue.show_next(359_000, &mut finished).is_some());
    app.idle_tick(359_500);
    app.idle_tick(600_000);
    assert!(matches!(app.mode, AppMode::Unlocked { .. }));
    let _ = app.evm.queue.finish_shown(QueueOutcome::Expired);
    app.idle_tick(600_000);
    assert_eq!(app.mode, AppMode::Locked);
    let _ = std::fs::remove_dir_all(dir);
}

/// LK-1 for a W08/W09 display window (2026-11-22, S4c W3b, spec/04 §5.1): the idle window is
/// read from the wallet's secret session — a display kind whose window the shell reported shown,
/// by its serial — not from the shell's window record (before W3b, `App::secret`). A session not
/// yet shown, or an input window's, pauses nothing; the shown display window pauses the idle
/// clock, and its end does not restart the count.
#[test]
fn idle_lock_pauses_while_a_display_window_is_shown() {
    use yw_engine::secret::SecretKind;
    const DISPLAY: u64 = 1 << 63;
    let (mut app, dir) = unlocked_app("idle-display", false);
    app.settings.auto_lock_minutes = 1;
    *app.idle_mut() = IdleTracker::new(0);
    assert_eq!(app.idle_window(), None);
    app.set_secret_session(Some(yw_engine::testkit::secret_session(
        7,
        SecretKind::Unlock,
        Purpose::Unlock,
        false,
    )));
    app.mark_secret_shown();
    assert_eq!(app.idle_window(), None, "an input window pauses nothing");
    app.set_secret_session(Some(yw_engine::testkit::secret_session(
        8,
        SecretKind::ShowKey,
        Purpose::ShowForBackup,
        false,
    )));
    assert_eq!(app.idle_window(), None, "not shown yet");
    app.mark_secret_shown();
    assert_eq!(app.idle_window(), Some(DISPLAY | 8));
    // Five idle minutes with the display window open: no lock.
    app.idle_tick(300_000);
    assert!(matches!(app.mode, AppMode::Unlocked { .. }));
    assert!(app.key_queue.is_empty());
    // It closed by itself (no input): the count is not restarted, the wallet locks.
    app.set_secret_session(None);
    app.idle_tick(300_000);
    assert_eq!(app.mode, AppMode::Locked);
    let _ = std::fs::remove_dir_all(dir);
}

/// `종료` (2026-11-22, S4c W3b, preflight critic C11, spec/04 §1.5): the press reaches the wallet
/// (last press, copy mark) and its arm does nothing more; the shell's entry `on_command` then runs
/// the shutdown composition (`App::shutdown`): `ShuttingDown`, the key worker's `Lock` (the
/// wallet's own lock for `Shutdown`, no `Load`) and then `Shutdown`. Before W3b the wallet's
/// `on_core` called `App::shutdown` itself.
#[test]
fn the_exit_press_shuts_down_through_the_shell() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use yw_engine::cmd::{Cmd, CorePress, Press};
    use yw_engine::form::PressInput;
    let (mut app, dir) = unlocked_app("exit-press", false);
    app.on_cmd(Cmd::Press {
        press: Press::Core(CorePress::Exit),
        input: PressInput::default(),
    });
    assert_eq!(app.last_press(), Press::Core(CorePress::Exit));
    assert!(
        matches!(app.mode, AppMode::Unlocked { .. }),
        "the wallet's arm does not shut down"
    );
    assert!(app.key_queue.is_empty());
    // The key worker's lock answered, as the worker would (no 5 s sleep).
    let signal = Arc::clone(&app.lock_signal);
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let ack = std::thread::spawn(move || {
        while !flag.load(Ordering::SeqCst) {
            signal.signal();
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    });
    app.on_command(crate::ui::screens::ids::EXIT);
    stop.store(true, Ordering::SeqCst);
    let _ = ack.join();
    assert_eq!(app.mode, AppMode::ShuttingDown);
    // (`pop` blocks for the next job: only as many as are queued.)
    let mut jobs = Vec::new();
    while !app.key_queue.is_empty() {
        if let Some(entry) = app.key_queue.pop() {
            jobs.push(entry.1.name());
        }
    }
    assert_eq!(jobs, ["Lock", "Shutdown"]);
    assert!(app.outbox().is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

/// Items 4, 5, 7, 8: imported-key backup texts, removal balance check, discard warning,
/// mainnet badges and the import S08 text.
#[test]
fn backup_discard_mainnet_and_done_texts() {
    let (mut app, dir) = unlocked_app("texts", false);
    // S10 `내 계정`: nothing to say while the recovery words back up every account
    // (2026-11-12); the reminder comes with an imported key (below).
    app.settings.evm_chain_id = 11_155_111;
    let items = app.items();
    assert!(!has_text(&items, T_ACCOUNTS_BACKUP.ko));
    assert!(!has_text(&items, "모든 계정은 같은 복구 단어로 복구됩니다"));
    assert!(!has_text(&items, T_MAINNET.ko), "Sepolia is a testnet");
    // Mainnet badges: Ethereum, HyperEVM, Solana mainnet; none on Solana devnet. Exactly one
    // per screen (2026-11-10: Solana mainnet's S10 drew two since 11-08), and on S10 it is the
    // network card's small tag, not a full-width band (2026-11-11).
    let mainnet_bands = |items: &[Item]| {
        assert!(
            !items
                .iter()
                .any(|item| matches!(item, Item::Banner(text, _) if text == T_MAINNET.ko)),
            "S10 draws no full-width mainnet band"
        );
        items
            .iter()
            .filter(
                |item| matches!(item, Item::Pill(text, Tone::BtcMainnet) if text == T_MAINNET.ko),
            )
            .count()
    };
    for chain in [1, 999] {
        app.settings.evm_chain_id = chain;
        assert_eq!(mainnet_bands(&app.items()), 1, "chain {chain}");
    }
    if let Some(meta) = app.meta.as_mut() {
        meta.prefs.tab = Tab::Sol;
    }
    app.settings.solana.cluster = yw_engine::network::SolCluster::Mainnet;
    assert_eq!(mainnet_bands(&app.items()), 1, "Solana mainnet");
    app.settings.solana.cluster = yw_engine::network::SolCluster::Devnet;
    assert!(!has_text(&app.items(), T_MAINNET.ko));
    if let Some(meta) = app.meta.as_mut() {
        meta.prefs.tab = Tab::Evm;
    }

    // EVM `폐기`: paying twice.
    app.set_screen(Screen::Confirm(Confirm::Discard));
    let items = app.items();
    assert!(has_text(&items, T_DISCARD.ko));
    assert!(T_DISCARD.ko.contains("두 번 지불"));

    // Imported key removal: export first, and the balance check.
    let raw = "0x6fac4d18c912343bf86fa7049364dd4e424ab9c0";
    let record = [9_u8; 16];
    if let Some(meta) = app.meta.as_mut() {
        meta.evm_raw_accounts.push(RawAccount {
            record_id: record,
            label: "가져온 계정 1".to_owned(),
            address: raw.to_owned(),
        });
        meta.prefs.evm_account = EvmAccountPref::Record(record);
    }
    app.settings.evm_chain_id = 11_155_111;
    app.screen = Screen::Main;
    assert!(
        has_text(&app.items(), T_ACCOUNTS_BACKUP.ko),
        "imported keys are not covered by the recovery words"
    );
    app.on_command(ids::REMOVE_KEY);
    assert_eq!(app.screen, Screen::Confirm(Confirm::RemoveKey));
    let items = app.items();
    assert!(has_text(&items, "개인키 보기"));
    assert!(has_text(&items, "복구 단어로 복구되지 않"));
    // 2026-11-10: an imported key is lost for good with its removal, so the unknown balance is
    // said inside the removal's own 고위험 band.
    assert!(
        items
            .iter()
            .any(|item| matches!(item, Item::Banner(text, Tone::HighRisk) if text.contains("잔액을 확인하지 못했습니다"))),
        "unknown balance warns"
    );
    let address = parse_address(raw).unwrap();
    app.evm.balances.insert(
        11_155_111,
        BalanceState {
            snapshot: Some(BalanceSnapshot {
                block: 7,
                native: vec![(address, U256::from_u64(5_000_000_000_000_000))],
                tokens: Vec::new(),
                token_owner: address,
            }),
            ..BalanceState::default()
        },
    );
    let items = app.items();
    assert!(
        items
            .iter()
            .any(|item| matches!(item, Item::Banner(text, Tone::HighRisk) if text.contains("잔액이 있습니다"))),
        "a balance is a high-risk warning"
    );
    app.on_command(ids::CONFIRM_NO);

    // S08 after an import never claims a backup check.
    app.done_imported = true;
    app.set_screen(Screen::Done);
    let items = app.items();
    assert!(!has_text(&items, "백업을 확인했습니다"));
    assert!(has_text(&items, "지갑을 가져왔습니다"));
    app.done_imported = false;
    assert!(has_text(&app.items(), "백업을 확인했습니다"));
    let _ = std::fs::remove_dir_all(dir);
}

/// D2 follow-up: a `settings.json` of a newer app version is read-only — `save_settings`
/// applies the change in memory and never rewrites the file (spec/04 §6.6).
#[test]
fn read_only_settings_are_never_written() {
    let dir = temp_dir("readonly");
    let original = br#"{"version":2,"autoLockMinutes":7,"futureKey":true}"#;
    std::fs::write(dir.join("settings.json"), original).unwrap();
    let loaded = yw_engine::settings::load(Some(original));
    assert_eq!(loaded.settings.read_only(), Some(2));
    let mut app = App::new(
        Paths {
            data: dir.clone(),
            logs: dir.join("logs"),
        },
        true,
        loaded.settings,
        ApiKeys::default(),
    );
    let mut changed = app.settings.clone();
    changed.auto_lock_minutes = 9;
    app.save_settings(changed, "autoLockMinutes");
    assert_eq!(app.settings.auto_lock_minutes, 9, "applied for this run");
    assert_eq!(std::fs::read(dir.join("settings.json")).unwrap(), original);
    assert!(app.banners.is_empty(), "no E-APP-002");

    // A current-version file is written as before.
    let current = dir.join("current");
    std::fs::create_dir_all(&current).unwrap();
    let mut app = app_at(&current);
    let mut changed = app.settings.clone();
    changed.auto_lock_minutes = 9;
    app.save_settings(changed, "autoLockMinutes");
    let written = std::fs::read(current.join("settings.json")).unwrap();
    let reread = yw_engine::settings::load(Some(&written));
    assert_eq!(reread.settings.auto_lock_minutes, 9);
    assert_eq!(reread.settings.read_only(), None);
    let _ = std::fs::remove_dir_all(dir);
}

/// D2 follow-up: S15 `QuickNode` 저장 accepts the whole dashboard URL in either field and names
/// the wrong field in E-KEY-002 (`QuickNodeField::label`).
#[test]
fn quicknode_fields_accept_a_pasted_endpoint_url() {
    use yw_engine::apikeys::QuickNodeField;
    const TOKEN: &str = "abcdef0123456789abcdef0123456789";
    let url = format!("https://My-Node.base-sepolia.quiknode.pro/{TOKEN}/");
    assert_eq!(
        yw_engine::testkit::quicknode_input(yw_core::lang::Lang::Ko, "", ""),
        Ok(None)
    );
    assert_eq!(
        yw_engine::testkit::quicknode_input(yw_core::lang::Lang::Ko, "  ", " "),
        Ok(None)
    );
    for (name, token) in [
        (url.as_str(), ""),
        ("", url.as_str()),
        (url.as_str(), url.as_str()),
        ("my-node", TOKEN),
        (url.as_str(), TOKEN),
    ] {
        let (parsed_name, parsed_token) =
            yw_engine::testkit::quicknode_input(yw_core::lang::Lang::Ko, name, token)
                .unwrap()
                .expect("both fields filled");
        assert_eq!(parsed_name, "my-node");
        assert_eq!(parsed_token.as_str(), TOKEN);
    }
    let name_error =
        yw_engine::testkit::quicknode_input(yw_core::lang::Lang::Ko, "my node", TOKEN).unwrap_err();
    assert!(
        name_error.ends_with(&format!(
            " ({}) (E-KEY-002)",
            QuickNodeField::Name.label(yw_core::lang::Lang::Ko)
        )),
        "{name_error}"
    );
    let token_error =
        yw_engine::testkit::quicknode_input(yw_core::lang::Lang::Ko, "my-node", "short")
            .unwrap_err();
    assert!(
        token_error.ends_with(&format!(
            " ({}) (E-KEY-002)",
            QuickNodeField::Token.label(yw_core::lang::Lang::Ko)
        )),
        "{token_error}"
    );
    // A URL in one field and a different token in the other is the token field's error.
    let mismatch =
        yw_engine::testkit::quicknode_input(yw_core::lang::Lang::Ko, &url, "zzzzzzzzzzzzzzzzzzzz")
            .unwrap_err();
    assert!(
        mismatch.contains(QuickNodeField::Token.label(yw_core::lang::Lang::Ko)),
        "{mismatch}"
    );
}

/// 2026-11-10 (batch 1): S08 `연결하기` takes the whole `QuickNode` address from its one
/// `ES_PASSWORD` field, empties the field, makes the template addresses without the overwrite
/// overlay (S08 has none to overwrite) and sends only the first `RpcJob::Test` — the next one goes
/// with its answer. With addresses there, settings' `저장하고 RPC 주소 만들기` still asks first.
#[test]
fn first_setup_connects_quicknode_in_one_step() {
    use yw_engine::apikeys::KeyName;
    use yw_engine::network::NetworkId;
    use yw_engine::workers::rpc::RpcJob;
    const TOKEN: &str = "abcdef0123456789abcdef0123456789";
    let tests = |rx: &std::sync::mpsc::Receiver<RpcJob>| -> Vec<NetworkId> {
        rx.try_iter()
            .filter_map(|job| match job {
                RpcJob::Test { network, .. } => Some(network),
                _ => None,
            })
            .collect()
    };
    let (mut app, dir) = unlocked_app("first-setup", false);
    let (tx, rx) = std::sync::mpsc::channel();
    app.set_rpc_tx(tx);
    app.done_imported = true;
    app.set_screen(Screen::Done);
    let items = app.items();
    assert!(ctl(&items, ids::DONE_QN_EDIT).is_some());
    assert!(ctl(&items, ids::DONE_CONTINUE).is_some());
    app.on_command(ids::DONE_CONNECT);
    assert_eq!(
        app.done_error.as_deref(),
        Some("QuickNode 주소를 붙여넣으세요.")
    );
    app.controls.type_text(
        ids::DONE_QN_EDIT,
        &format!("https://my-node.quiknode.pro/{TOKEN}/"),
    );
    app.on_command(ids::DONE_CONNECT);
    assert_eq!(app.screen, Screen::Done, "no T-RPC-GENERATE overlay");
    assert_eq!(
        app.controls.text(ids::DONE_QN_EDIT, 256),
        None,
        "the field is emptied"
    );
    let (targets, _) = app.generation_plan();
    assert!(targets.len() > 2);
    assert!(
        targets
            .iter()
            .all(|network| app.apikeys.has(KeyName::Rpc(*network)))
    );
    assert_eq!(app.done_tested, targets);
    assert_eq!(tests(&rx), [targets[0]], "one test at a time");
    // The count says how many are still being tested (none has answered yet).
    assert!(has_text(
        &app.items(),
        &format!(
            "{}개 중 0개 작동 · {}개 테스트 중",
            targets.len(),
            targets.len()
        )
    ));
    app.on_rpc_event(targets[0], "RPC 주소가 작동합니다.".to_owned(), true);
    assert_eq!(tests(&rx), [targets[1]], "the next goes with the answer");
    assert!(has_text(
        &app.items(),
        &format!("✓ {}", app.network_name(targets[0]))
    ));
    app.set_screen(Screen::Settings(
        yw_engine::screen::SettingsSection::Network,
    ));
    app.on_command(ids::GENERATE);
    assert_eq!(app.screen, Screen::Confirm(Confirm::Generate));
    let _ = std::fs::remove_dir_all(dir);
}

/// D2 follow-up: dormant `apikeys.dpapi` entries are listed in S15 and removed only through the
/// `보관 항목 삭제` confirmation (`ApiKeys::prune_dormant`, spec/04 §6.6).
#[test]
fn prune_dormant_entries_after_confirmation() {
    use crate::ui::screens::ids as core_ids;
    let dir = temp_dir("prune");
    let mut plain = yw_engine::apikeys::APIKEYS_MAGIC.to_vec();
    plain.push(1);
    let name = b"rpc:eip155:8453";
    let value = b"https://base.example.test/v1";
    plain.push(u8::try_from(name.len()).unwrap());
    plain.extend_from_slice(name);
    plain.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
    plain.extend_from_slice(value);
    let decoded = ApiKeys::decode(&plain, &|_| false).unwrap();
    assert_eq!(decoded.keys.dormant_names(), ["rpc:eip155:8453"]);
    let mut app = App::new(
        Paths {
            data: dir.clone(),
            logs: dir.join("logs"),
        },
        true,
        Settings::default(),
        decoded.keys,
    );
    app.mode = AppMode::Unlocked {
        alt_passphrase: false,
    };
    app.meta = Some(Meta::default());
    app.screen = Screen::Settings(yw_engine::screen::SettingsSection::Network);
    let items = app.items();
    assert!(has_text(&items, "보관하고 있습니다"));
    assert!(
        controls(&items)
            .iter()
            .any(|ctl| ctl.id == core_ids::PRUNE_DORMANT)
    );
    // Cancel keeps them.
    app.on_command(core_ids::PRUNE_DORMANT);
    assert_eq!(app.screen, Screen::Confirm(Confirm::PruneDormant));
    assert!(has_text(&app.items(), "rpc:eip155:8453"));
    app.on_command(core_ids::CONFIRM_NO);
    assert_eq!(app.apikeys.dormant_names().len(), 1);
    // Confirm removes and saves them.
    app.on_command(core_ids::PRUNE_DORMANT);
    app.on_command(core_ids::CONFIRM_YES);
    assert_eq!(
        app.screen,
        Screen::Settings(yw_engine::screen::SettingsSection::Network)
    );
    assert!(app.apikeys.dormant_names().is_empty());
    assert!(dir.join("apikeys.dpapi").is_file());
    let (reloaded, unreadable) = super::load_apikeys(&app.paths, &app.settings);
    assert!(!unreadable);
    assert!(reloaded.dormant_names().is_empty());
    let items = app.items();
    assert!(
        !controls(&items)
            .iter()
            .any(|ctl| ctl.id == core_ids::PRUNE_DORMANT)
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// D2 follow-up: the S12 EVM receive QR can encode the bare address (exchange apps) instead of
/// EIP-681, with the network note; the shared-address note is always shown.
#[test]
fn evm_receive_qr_toggles_to_the_plain_address() {
    use crate::ui::screens_evm::ids as evm_ids;
    use yw_engine::screen::EvmQrKind;
    use yw_engine::testkit::screen::qr_text::RECEIVE_SHARED_ADDRESS_NOTE;
    let (mut app, dir) = unlocked_app("receive-qr", false);
    let address = parse_address("0x9858effd232b4033e47d90003d41ec34ecaeda94").unwrap();
    app.set_screen(Screen::Receive);
    let qr = |items: &[Item]| {
        items.iter().find_map(|item| match item {
            Item::Qr(payload) => Some(payload.clone()),
            _ => None,
        })
    };
    let items = app.items();
    assert_eq!(app.evm.receive_qr, EvmQrKind::Eip681);
    assert_eq!(
        qr(&items),
        Some(format!("ethereum:{}@11155111", address.to_checksum()))
    );
    assert!(has_text(&items, RECEIVE_SHARED_ADDRESS_NOTE.ko));
    assert!(!has_text(&items, "네트워크 정보가 없습니다"));
    // The address is the copy line (2026-11-12): whole (§3.3), before the QR.
    assert_eq!(
        ctl(&items, evm_ids::COPY_ADDRESS).and_then(|line| line.value_text()),
        Some(address.to_checksum())
    );
    let at = |wanted: fn(&Item) -> bool| items.iter().position(wanted);
    assert!(
        at(|item| matches!(item, Item::CopyLine { .. })) < at(|item| matches!(item, Item::Qr(_)))
    );
    app.on_command(evm_ids::QR_PLAIN);
    let items = app.items();
    assert_eq!(app.evm.receive_qr, EvmQrKind::PlainAddress);
    assert_eq!(qr(&items), Some(address.to_checksum()));
    assert!(has_text(&items, "네트워크 정보가 없습니다"));
    assert!(has_text(&items, RECEIVE_SHARED_ADDRESS_NOTE.ko));
    let radios: Vec<Ctl> = controls(&items)
        .into_iter()
        .filter(|ctl| ctl.id == evm_ids::QR_EIP681 || ctl.id == evm_ids::QR_PLAIN)
        .collect();
    assert_eq!(radios.len(), 2);
    app.on_command(evm_ids::QR_EIP681);
    assert!(qr(&app.items()).is_some_and(|payload| payload.starts_with("ethereum:")));
    let _ = std::fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------- imported keys (spec/04 §2.18)

/// spec/07 §17.1 abandon `m/44'/501'/0'/0'` seed: a public test vector, imported as a keypair.
const SOL_SEED_HEX: &str = "37df573b3ac4ad5b522e064e25b63ea16bcbe79d449e81a0268d1047948bb445";
const SOL_ADDRESS: &str = "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk";
/// BIP84 test vector WIF (abandon mnemonic, `m/84'/0'/0'/0/0`) and its address.
const BIP84_WIF: &str = "KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d";
const BIP84_ADDRESS: &str = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";

fn sol_keypair_text() -> String {
    let mut pair = yw_core::hex::decode(SOL_SEED_HEX).unwrap();
    pair.extend_from_slice(&yw_core::codec::base58::base58_decode_32(SOL_ADDRESS).unwrap());
    yw_core::codec::base58::encode(&pair)
}

fn control_ids(items: &[Item]) -> Vec<u16> {
    controls(items).iter().map(|ctl| ctl.id).collect()
}

/// "개인키로 시작하기" with a Solana key: a key-only wallet (no recovery words) whose tabs hide
/// derivation, takes a Bitcoin key, survives lock/unlock straight to S10, and keeps its last key.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one key-only wallet from S01 to removal"
)]
fn key_start_creates_a_key_only_wallet() {
    use crate::ui::screens_keys::ids as key_ids;
    use yw_core::bip32::path::BtcChain;
    use yw_core::btc::ScriptType;
    use yw_core::keyimport::{ImportChain, ImportSpec};
    use yw_engine::testkit::screen::keys as keys_ui;

    let mut h = Harness::new("keystart");
    assert_eq!(h.app.screen, Screen::FirstRun);
    assert!(control_ids(&h.app.items()).contains(&key_ids::FIRST_KEY));
    h.app.on_command(key_ids::FIRST_KEY);
    assert_eq!(h.app.screen, Screen::KeyStartIntro);
    assert!(has_text(&h.app.items(), keys_ui::text::KEY_START_BACKUP.ko));
    h.app.on_command(key_ids::START_CHAIN_SOL);
    assert_eq!(h.app.keys.start.chain, ImportChain::Sol);
    // W01, then W07 with an address instead of a key: back to S18 with W07 (headless: refused).
    h.submit(Purpose::KeyStartPassword, &[WALLET_PW]);
    h.submit(Purpose::KeyStartKey, &[SOL_ADDRESS.as_bytes()]);
    h.pump();
    assert_eq!(h.app.screen, Screen::KeyStartIntro);
    assert!(
        h.app.keys.start.password_held,
        "the worker keeps the password"
    );
    // The keypair: S19 shows its address and the backup warning.
    h.submit(Purpose::KeyStartKey, &[sol_keypair_text().as_bytes()]);
    h.pump();
    let Screen::KeyStartAddress(view) = h.app.screen.clone() else {
        unreachable!("S19 expected, got {:?}", h.app.screen);
    };
    assert_eq!(view.address, SOL_ADDRESS);
    assert!(has_text(&h.app.items(), keys_ui::text::KEY_START_BACKUP.ko));
    h.app.on_command(key_ids::START_CORRECT);
    h.pump();
    assert_eq!(
        h.app.mode,
        AppMode::Unlocked {
            alt_passphrase: false
        }
    );
    assert_eq!(h.app.screen, Screen::Done);
    assert!(has_text(&h.app.items(), keys_ui::text::KEY_START_OK.ko));
    h.app.on_command(ids::DONE_CONTINUE);
    assert_eq!(h.app.screen, Screen::Main);
    assert!(h.app.key_only());
    let meta = h.app.meta.clone().unwrap();
    assert!(meta.evm_accounts.is_empty() && meta.sol_accounts.is_empty());
    assert_eq!(meta.sol_raw_accounts.len(), 1);
    assert_eq!(meta.prefs.tab, Tab::Sol);
    // Solana tab: the imported account with its badge, no derivation controls; it signs as an
    // imported key.
    h.app.on_command(ids::KEYS_TOGGLE);
    let items = h.app.items();
    // The account card's own-address line (2026-11-11: whole, no spaces).
    assert!(texts(&items).iter().any(|text| text == SOL_ADDRESS));
    // The account drop-down's button names it with its badge (2026-11-11).
    assert!(
        controls(&items)
            .iter()
            .any(|ctl| ctl.text.contains("· 가져온 키"))
    );
    let ids_now = control_ids(&items);
    assert!(!ids_now.contains(&crate::ui::screens_sol::ids::ADD_ACCOUNT));
    assert!(!ids_now.contains(&crate::ui::screens_sol::ids::SCAN_OPEN));
    assert!(ids_now.contains(&key_ids::SOL_IMPORT));
    let (source, from, _) = h.app.sol_form_sender().unwrap();
    assert_eq!(source, yw_core::slip10::SolKeySource::Imported);
    assert_eq!(from.to_base58(), SOL_ADDRESS);
    // EVM and Bitcoin tabs: "이 지갑에는 … 계정이 없습니다" with `개인키 가져오기`.
    h.app.sol_select_tab(Tab::Evm);
    let items = h.app.items();
    assert!(has_text(
        &items,
        &keys_ui::no_accounts_text(yw_core::lang::Lang::Ko, ImportChain::Evm)
    ));
    assert!(control_ids(&items).contains(&ids::IMPORT_KEY));
    assert!(!control_ids(&items).contains(&ids::ADD_ACCOUNT));
    h.app.btc_select_tab();
    let items = h.app.items();
    assert!(has_text(
        &items,
        &keys_ui::no_accounts_text(yw_core::lang::Lang::Ko, ImportChain::Btc)
    ));
    // Settings: no recovery-word reveal.
    h.app.set_screen(Screen::Settings(
        yw_engine::screen::SettingsSection::Security,
    ));
    assert!(!control_ids(&h.app.items()).contains(&ids::REVEAL_MNEMONIC));
    // A Bitcoin WIF as P2WPKH: a single-key account of the Bitcoin list (`AddImported`).
    h.app.set_screen(Screen::Main);
    h.submit(
        Purpose::ImportChainKey(ImportSpec::Btc(ScriptType::P2wpkh)),
        &[BIP84_WIF.as_bytes()],
    );
    h.pump();
    let meta = h.app.meta.clone().unwrap();
    assert_eq!(meta.btc_accounts.accounts.len(), 1);
    let account = &meta.btc_accounts.accounts[0];
    assert!(account.is_single() && account.discovery_done());
    assert_eq!(
        account.address(BtcChain::Receive, 0).unwrap().as_str(),
        BIP84_ADDRESS
    );
    assert_eq!(meta.btc_accounts.selected, Some(account.id()));
    // Bitcoin on (mainnet, the key's network): the account list shows it with the badge, the
    // selected imported account's `개인키 보기`·`삭제`, no `계정 추가`, and no placeholder.
    h.app.settings.bitcoin.enabled = true;
    let items = h.app.items();
    // The account drop-down's button names the selected account (2026-11-11).
    // 2026-11-15: the item is `label · source` (the default name `Bitcoin 1`, stored when the
    // account came; the whole address is the card above), not the shortened address.
    assert!(controls(&items).iter().any(|ctl| {
        ctl.id == crate::ui::screens_links::ids::PICKER_BTC && ctl.text == "Bitcoin 1 · 가져온 키"
    }));
    let stored = h.app.meta.as_ref().unwrap();
    assert_eq!(
        stored
            .btc_view_of(yw_core::btc::BtcNetwork::Mainnet, account.id())
            .and_then(|view| view.label.as_deref()),
        Some("Bitcoin 1")
    );
    assert!(
        controls(&items)
            .iter()
            .any(|ctl| ctl.text.starts_with("Bitcoin 1 · "))
    );
    let ids_now = control_ids(&items);
    assert!(ids_now.contains(&key_ids::BTC_REVEAL) && ids_now.contains(&key_ids::BTC_REMOVE));
    assert!(ids_now.contains(&key_ids::BTC_IMPORT));
    assert!(!ids_now.contains(&crate::ui::screens_btc::ids::ACCOUNT_ADD));
    assert!(!has_text(&items, "통합 후"));
    // Lock and unlock: straight to S10, meta and the key-only flag come back.
    h.app.lock(LockReason::Manual);
    h.pump();
    assert_eq!(h.app.mode, AppMode::Locked);
    h.submit(Purpose::Unlock, &[WALLET_PW]);
    h.pump();
    assert_eq!(
        h.app.mode,
        AppMode::Unlocked {
            alt_passphrase: false
        }
    );
    assert!(h.app.key_only());
    let meta = h.app.meta.clone().unwrap();
    assert_eq!(
        (
            meta.sol_raw_accounts.len(),
            meta.btc_accounts.accounts.len()
        ),
        (1, 1)
    );
    // Remove the Solana key (export-first overlay, then W03).
    h.app.sol_select_tab(Tab::Sol);
    h.app.on_command(key_ids::SOL_REMOVE);
    assert_eq!(h.app.screen, Screen::Confirm(Confirm::RemoveImported));
    assert!(has_text(&h.app.items(), keys_ui::text::REMOVE_IMPORTED.ko));
    let record = yw_core::vault::RecordId::from_bytes(meta.sol_raw_accounts[0].record_id);
    h.app.on_command(ids::CONFIRM_YES);
    h.submit(
        Purpose::ConfirmPassword(PasswordAction::RemoveImported(record)),
        &[WALLET_PW],
    );
    h.pump();
    assert!(h.app.meta.as_ref().unwrap().sol_raw_accounts.is_empty());
    // The Bitcoin key is the last one: it cannot be removed.
    assert!(!h.app.can_remove_imported());
    h.app.btc_select_tab();
    let items = h.app.items();
    let remove = key_ids::BTC_REMOVE;
    assert!(
        controls(&items)
            .iter()
            .any(|ctl| ctl.id == remove && !ctl.enabled)
    );
    h.app.on_command(remove);
    assert_ne!(h.app.screen, Screen::Confirm(Confirm::RemoveImported));
}

/// Imports into a mnemonic wallet: every chain tab offers `개인키 가져오기`; imported Solana
/// accounts list after the derived ones with the badge and sign as `Imported`.
#[test]
fn imports_into_a_mnemonic_wallet() {
    use crate::ui::screens_keys::ids as key_ids;
    use yw_core::keyimport::ImportSpec;

    let mut h = Harness::new("keyimport");
    h.submit(Purpose::ImportPassword, &[WALLET_PW]);
    h.submit(Purpose::ImportMnemonic, &[ABOUT.as_bytes()]);
    h.pump();
    h.app.on_command(ids::IMPORT_CORRECT);
    h.pump();
    h.app.on_command(ids::DONE_CONTINUE);
    assert!(!h.app.key_only());
    // EVM tab: 계정 추가 on the account card and 개인키 가져오기 on the wallet card.
    h.app.on_command(ids::KEYS_TOGGLE);
    let items = h.app.items();
    assert!(control_ids(&items).contains(&ids::ADD_ACCOUNT));
    assert!(control_ids(&items).contains(&ids::IMPORT_KEY));
    // Solana tab: account 0 is derived on entry; the imported key is added after it.
    h.app.sol_select_tab(Tab::Sol);
    h.pump();
    assert_eq!(h.app.meta.as_ref().unwrap().sol_accounts.len(), 1);
    // The same key as account 0 (abandon m/44'/501'/0'/0') is still a separate imported record.
    h.submit(
        Purpose::ImportChainKey(ImportSpec::Sol),
        &[sol_keypair_text().as_bytes()],
    );
    h.pump();
    let meta = h.app.meta.clone().unwrap();
    assert_eq!(meta.sol_raw_accounts.len(), 1);
    let rows = h.app.sol_account_rows();
    assert_eq!(rows.len(), 2);
    assert!(rows[1].0.is_imported());
    // Select the imported row: the form signs with `SolKeySource::Imported`.
    h.app
        .on_command(crate::ui::screens_sol::ids::ACCOUNT_BASE + 1);
    let (source, _, _) = h.app.sol_form_sender().unwrap();
    assert_eq!(source, yw_core::slip10::SolKeySource::Imported);
    let items = h.app.items();
    assert!(control_ids(&items).contains(&key_ids::SOL_REVEAL));
    assert!(control_ids(&items).contains(&key_ids::SOL_REMOVE));
    // Duplicate import: the vault refuses (E-VLT-011), meta unchanged.
    h.submit(
        Purpose::ImportChainKey(ImportSpec::Sol),
        &[sol_keypair_text().as_bytes()],
    );
    h.pump();
    assert_eq!(h.app.meta.as_ref().unwrap().sol_raw_accounts.len(), 1);
    // Reveal: the key worker returns the base58 keypair (W09 cannot open headless).
    let record = yw_core::vault::RecordId::from_bytes(
        h.app.meta.as_ref().unwrap().sol_raw_accounts[0].record_id,
    );
    h.app.key(yw_engine::events::KeyJob::Reveal {
        password: Zeroizing::new(WALLET_PW.to_vec()),
        what: yw_engine::events::RevealWhat::ImportedKey(record),
    });
    let results = h.run_one();
    assert!(results.iter().any(|result| matches!(
        &result.outcome,
        KeyOutcome::Revealed(Ok((_, text, None))) if text.expose() == sol_keypair_text()
    )));
}

/// "개인키로 시작하기" with a Bitcoin key (spec/04 §2.18, spec/08 §3.5): Bitcoin is turned on
/// with the key's network, the Bitcoin tab lists the imported account with its badge (no BIP84
/// account 0, no `계정 추가`), lock/unlock keeps it, the EVM tab says it has no account and a dApp
/// connect is refused at once with 4100 `NoEvmAccount`.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one key-only Bitcoin wallet from S01 to a dApp"
)]
fn key_start_with_a_bitcoin_key() {
    use crate::ui::screens_btc::ids as btc_ids;
    use crate::ui::screens_keys::ids as key_ids;
    use yw_core::btc::{BtcNetwork, ScriptType};
    use yw_core::keyimport::ImportChain;
    use yw_core::policy::ProviderError;
    use yw_engine::browser::envelope::{Correlation, Id16, Id32};
    use yw_engine::browser::{DappEvent, Reply, SiteKind, SiteRequest};
    use yw_engine::network::BtcNet;
    use yw_engine::testkit::screen::keys as keys_ui;
    /// BIP49 test vector key (abandon `m/49'/1'/0'/0/0`), compressed testnet WIF (public).
    const BIP49_TEST_WIF: &str = "cULrpoZGXiuC19Uhvykx7NugygA3k86b3hmdCeyvHYQZSxojGyXJ";

    let mut h = Harness::new("keystart-btc");
    h.app.on_command(key_ids::FIRST_KEY);
    h.app.on_command(key_ids::START_CHAIN_BTC);
    h.app.on_command(key_ids::script_id(ScriptType::P2tr));
    assert_eq!(h.app.keys.start.script, ScriptType::P2tr);
    let items = h.app.items();
    assert!(
        controls(&items)
            .iter()
            .any(|ctl| ctl.text == "탭루트 (bc1p…, P2TR)" && ctl.checked == Some(true))
    );
    h.submit(Purpose::KeyStartPassword, &[WALLET_PW]);
    h.submit(Purpose::KeyStartKey, &[BIP49_TEST_WIF.as_bytes()]);
    h.pump();
    let Screen::KeyStartAddress(view) = h.app.screen.clone() else {
        unreachable!("S19 expected, got {:?}", h.app.screen);
    };
    assert_eq!(view.btc, Some((ScriptType::P2tr, BtcNetwork::Testnet4)));
    assert!(view.address.starts_with("tb1p"));
    assert!(h.app.items().iter().any(|item| matches!(
        item,
        Item::Field(label, value) if label == "주소 형식" && value == "탭루트 (tb1p…, P2TR)"
    )));
    h.app.on_command(key_ids::START_CORRECT);
    h.pump();
    assert_eq!(h.app.screen, Screen::Done);
    // Bitcoin on, on the key's network.
    assert!(h.app.settings.bitcoin.enabled);
    assert_eq!(h.app.settings.bitcoin.network, BtcNet::Testnet4);
    h.app.on_command(ids::DONE_CONTINUE);
    assert_eq!(h.app.screen, Screen::Main);
    assert!(h.app.key_only());
    let meta = h.app.meta.clone().unwrap();
    assert_eq!(meta.prefs.tab, Tab::Btc);
    assert!(meta.btc.is_none());
    assert_eq!(meta.btc_accounts.accounts.len(), 1);
    let address = meta.btc_accounts.accounts[0]
        .address(yw_core::bip32::path::BtcChain::Receive, 0)
        .unwrap();
    assert_eq!(address.as_str(), view.address);
    // The Bitcoin tab (no RPC URL here: the E-KEY-005 banner) lists the imported account.
    h.app.on_command(ids::KEYS_TOGGLE);
    let items = h.app.items();
    // The account drop-down's button names the selected account (2026-11-11).
    assert!(controls(&items).iter().any(|ctl| {
        ctl.id == crate::ui::screens_links::ids::PICKER_BTC && ctl.text == "Bitcoin 1 · 가져온 키"
    }));
    let ids_now = control_ids(&items);
    assert!(!ids_now.contains(&btc_ids::ACCOUNT_ADD));
    assert!(ids_now.contains(&key_ids::BTC_REVEAL) && ids_now.contains(&key_ids::BTC_REMOVE));
    assert!(ids_now.contains(&key_ids::BTC_IMPORT));
    assert!(!has_text(&items, "통합 후"));
    // Lock and unlock: straight to S10 with the same account.
    h.app.lock(LockReason::Manual);
    h.pump();
    assert_eq!(h.app.mode, AppMode::Locked);
    h.submit(Purpose::Unlock, &[WALLET_PW]);
    h.pump();
    assert_eq!(
        h.app.mode,
        AppMode::Unlocked {
            alt_passphrase: false
        }
    );
    assert!(h.app.key_only());
    let meta = h.app.meta.clone().unwrap();
    assert_eq!(meta.btc_accounts.accounts.len(), 1);
    assert!(meta.btc.is_none());
    // The EVM tab: no account, `개인키 가져오기` offered.
    h.app.sol_select_tab(Tab::Evm);
    let items = h.app.items();
    assert!(has_text(
        &items,
        &keys_ui::no_accounts_text(yw_core::lang::Lang::Ko, ImportChain::Evm)
    ));
    assert!(control_ids(&items).contains(&ids::IMPORT_KEY));
    // A dApp connect: 4100 `NoEvmAccount` at once, never queued.
    let site = SiteRequest {
        reply: Reply {
            conn: 1,
            correlation: Correlation {
                session_id: Id32([1; 32]),
                sequence: 1,
                activation_nonce: Id32([2; 32]),
                request_id: Id16([3; 16]),
            },
        },
        origin: yw_core::policy::BrowserOrigin::parse("https://app.example").unwrap(),
        chain_id: yw_core::evm::chain::SEPOLIA,
        deadline_ms: u64::MAX,
        method: yw_core::policy::Method::RequestAccounts,
        kind: SiteKind::RequestAccounts,
        compat_mode: None,
    };
    let refusal = h.app.unlocked_refusal(&site);
    assert_eq!(refusal, Some(ProviderError::NoEvmAccount));
    assert_eq!(refusal.map(|error| error.code()), Some(4100));
    h.app.on_dapp_event(DappEvent::Request(Box::new(site)));
    assert!(h.app.evm.queue.is_empty());
}

/// Regression (adversarial PoC): imported-account labels were `len + 1`, so after a removal two
/// different keys shared one label. They are now numbered after the highest existing number, and
/// the removal overlay names the account by label AND address.
#[test]
fn imported_labels_never_collide_after_removal() {
    let mut h = Harness::new("advlabel");
    h.submit(Purpose::ImportPassword, &[WALLET_PW]);
    h.submit(Purpose::ImportMnemonic, &[ABOUT.as_bytes()]);
    h.pump();
    h.app.on_command(ids::IMPORT_CORRECT);
    h.pump();
    h.app.on_command(ids::DONE_CONTINUE);
    h.pump();
    let key = |n: u8| format!("{}{:02x}", "0".repeat(62), n);
    for n in [1_u8, 2] {
        h.submit(Purpose::ImportKey, &[key(n).as_bytes()]);
        h.pump();
    }
    let first = h.app.meta.as_ref().unwrap().evm_raw_accounts[0].record_id;
    h.app.key(yw_engine::events::KeyJob::RemoveRawKey {
        password: Zeroizing::new(WALLET_PW.to_vec()),
        id: yw_core::vault::RecordId::from_bytes(first),
    });
    h.pump();
    h.submit(Purpose::ImportKey, &[key(3).as_bytes()]);
    h.pump();
    let raws: Vec<RawAccount> = h.app.meta.as_ref().unwrap().evm_raw_accounts.clone();
    assert_eq!(raws.len(), 2);
    assert_eq!(raws[0].label, "가져온 계정 2");
    assert_eq!(raws[1].label, "가져온 계정 3");
    assert_ne!(
        raws[0].label, raws[1].label,
        "two different keys, two labels"
    );

    // The removal overlay shows the account's address next to its label.
    h.app.pending_remove = Some(yw_core::vault::RecordId::from_bytes(raws[1].record_id));
    h.app.set_screen(Screen::Confirm(Confirm::RemoveKey));
    let items = h.app.items();
    assert!(items.iter().any(|item| matches!(
        item,
        Item::Mono(text) if text.replace(' ', "").eq_ignore_ascii_case(&raws[1].address)
    )));
}

#[test]
fn next_imported_label_is_one_above_the_highest_default_number() {
    use yw_core::lang::Lang;
    use yw_engine::meta::{EVM_IMPORTED_LABEL, SOL_IMPORTED_LABEL, next_imported_label};
    assert_eq!(
        next_imported_label(Lang::Ko, EVM_IMPORTED_LABEL, []),
        "가져온 계정 1"
    );
    assert_eq!(
        next_imported_label(
            Lang::Ko,
            EVM_IMPORTED_LABEL,
            ["가져온 계정 2", "내 지갑", "가져온 계정 7"]
        ),
        "가져온 계정 8"
    );
    assert_eq!(
        next_imported_label(
            Lang::Ko,
            SOL_IMPORTED_LABEL,
            ["가져온 계정 4", "가져온 Solana 1"]
        ),
        "가져온 Solana 2"
    );
    // spec/14: written in the app language, numbered after the default labels of both.
    assert_eq!(
        next_imported_label(
            Lang::En,
            EVM_IMPORTED_LABEL,
            ["가져온 계정 2", "Imported account 5"]
        ),
        "Imported account 6"
    );
}

/// A create whose vault was saved but whose later step (the address lookup) failed: the state
/// is reloaded from disk (S07: the vault exists), never S01 "first run" over an existing vault.
#[test]
fn failed_create_after_the_vault_was_saved_reloads_instead_of_first_run() {
    let mut h = Harness::new("createfail");
    h.submit(Purpose::CreatePassword, &[WALLET_PW]);
    let results: Vec<KeyResult> = h
        .run_one()
        .into_iter()
        .map(|result| KeyResult {
            epoch: result.epoch,
            outcome: match result.outcome {
                KeyOutcome::Created(Ok(_)) => KeyOutcome::Created(Err(
                    yw_core::error::VaultError::Key(yw_core::error::KeyError::Internal),
                )),
                other => other,
            },
        })
        .collect();
    assert!(h.vault_file().exists(), "the vault was written");
    h.deliver(results);
    h.pump();
    assert_ne!(h.app.screen, Screen::FirstRun);
    assert_eq!(h.app.mode, AppMode::Locked);
    assert_eq!(h.app.screen, Screen::Locked);
}

/// A first-run import left idle (password and words held, the address preview open, no vault
/// yet) is discarded after the auto-lock time: nothing is left to commit.
#[test]
fn idle_first_run_import_is_discarded() {
    let mut h = Harness::new("firstrunidle");
    h.submit(Purpose::ImportPassword, &[WALLET_PW]);
    h.submit(Purpose::ImportMnemonic, &[ABOUT.as_bytes()]);
    h.pump();
    assert!(matches!(h.app.screen, Screen::ImportAddress(_)));
    assert_eq!(h.app.mode, AppMode::NoVault);
    let start = h.app.clock.now_ms();
    *h.app.idle_mut() = IdleTracker::new(start);
    let minutes = u64::from(h.app.settings.auto_lock_minutes);
    h.app.idle_tick(start + minutes * 60_000 - 1);
    assert!(matches!(h.app.screen, Screen::ImportAddress(_)), "not yet");
    h.app.idle_tick(start + minutes * 60_000);
    h.pump();
    assert_eq!(h.app.screen, Screen::FirstRun);
    assert!(h.app.import_held() == (false, false));
    // The key worker no longer holds the import: `맞습니다` now commits nothing.
    h.app.key(yw_engine::events::KeyJob::CommitImport);
    h.pump();
    assert!(!h.vault_file().exists());
    assert_eq!(h.app.mode, AppMode::NoVault);
}

const LLM_A: &str = "https://api.example.org/v1/chat/completions";
const LLM_B: &str = "https://other.example.net/v1/chat/completions";

/// An app whose saved AI settings use `endpoint` (no window, no worker).
fn llm_app(tag: &str, endpoint: &str) -> (App, PathBuf) {
    let dir = temp_dir(tag);
    let settings = Settings {
        llm_explain: yw_engine::settings::LlmSettings {
            endpoint: endpoint.to_owned(),
            model: "m".to_owned(),
            ..yw_engine::settings::LlmSettings::default()
        },
        ..Settings::default()
    };
    let app = App::new(
        Paths {
            data: dir.clone(),
            logs: dir.join("logs"),
        },
        true,
        settings,
        ApiKeys::default(),
    );
    (app, dir)
}

/// `저장` of the S15 form with a new endpoint draft.
fn llm_save_endpoint(app: &mut App, endpoint: &str) {
    app.llm_ui.endpoint_text = endpoint.to_owned();
    app.llm_ui.model_text = "m".to_owned();
    app.llm_save();
    assert_eq!(app.settings.llm_explain.endpoint, endpoint);
}

/// spec/06 §2.1: the key is bound to the saved endpoint's host when it is entered; after the
/// endpoint moves to another host it is not sent, the connection test and `켜기` ask for it
/// again, and entering it again binds it to the new host.
#[test]
fn llm_key_is_bound_to_the_saved_endpoint_host() {
    let (mut app, dir) = llm_app("llm-bind", LLM_A);
    app.llm_store_key("test-key-01");
    assert_eq!(app.apikeys.llm_host(), Some("api.example.org"));
    assert!(!app.llm_key_withheld());
    let (reloaded, _) = super::load_apikeys(&app.paths, &app.settings);
    assert_eq!(reloaded.llm_host(), Some("api.example.org"));
    let config = yw_engine::explain::LlmConfig::from_settings(
        &app.settings.llm_explain,
        yw_engine::wallet::app_llm::stored_llm_key(&app.apikeys),
    )
    .unwrap();
    assert!(config.api_key().is_some() && !config.key_withheld());

    // Another host: the key is never attached.
    llm_save_endpoint(&mut app, LLM_B);
    assert!(app.llm_key_withheld());
    let config = yw_engine::explain::LlmConfig::from_settings(
        &app.settings.llm_explain,
        yw_engine::wallet::app_llm::stored_llm_key(&app.apikeys),
    )
    .unwrap();
    assert!(config.api_key().is_none() && config.key_withheld());
    // A port change is a host change too.
    let mut keys = ApiKeys::default();
    keys.set_llm("k", Some("api.example.org"));
    let on_port = yw_engine::settings::LlmSettings {
        endpoint: "https://api.example.org:8443/v1/chat/completions".to_owned(),
        model: "m".to_owned(),
        ..yw_engine::settings::LlmSettings::default()
    };
    let config = yw_engine::explain::LlmConfig::from_settings(
        &on_port,
        yw_engine::wallet::app_llm::stored_llm_key(&keys),
    )
    .unwrap();
    assert!(config.key_withheld());

    // The connection test fails without sending anything.
    app.llm_test();
    let (text, ok) = app.llm_ui.test_result.clone().unwrap();
    assert!(!ok);
    assert!(text.contains("API 키를 다시 입력하세요"), "{text}");
    assert!(!app.llm_ui.test_running);
    // `켜기` after the notice is refused with the same message.
    app.llm_ui.notice_checked = true;
    app.llm_confirm_on();
    assert!(!app.settings.llm_explain.enabled);
    let (text, ok) = app.llm_ui.message.clone().unwrap();
    assert!(!ok);
    assert!(text.contains("API 키를 다시 입력하세요"), "{text}");
    app.mode = AppMode::Unlocked {
        alt_passphrase: false,
    };
    app.meta = Some(Meta::default());
    assert_eq!(
        app.screen,
        Screen::Settings(yw_engine::screen::SettingsSection::Ai)
    );
    assert!(has_text(
        &app.items(),
        "다른 엔드포인트 주소용이라 보내지 않음"
    ));

    // Entering the key again binds it to the current host; then `켜기` works.
    app.llm_store_key("test-key-02");
    assert_eq!(app.apikeys.llm_host(), Some("other.example.net"));
    assert!(!app.llm_key_withheld());
    app.llm_ui.notice_checked = true;
    app.llm_confirm_on();
    assert!(app.settings.llm_explain.enabled);
    let _ = std::fs::remove_dir_all(dir);
}

/// S15 `빠른 입력` and `추론 강도` (2026-11-11): a preset fills only the endpoint draft (Claude
/// also picks `json_schema`); `저장` applies it with the consent rule unchanged (a new host turns
/// the AI explanation off); `api.openai.com` disables the `max_tokens` field and says why; the
/// effort draft is saved with the form.
#[test]
fn llm_presets_fill_the_draft_and_the_effort_is_saved() {
    use crate::ui::screens_llm::ids;
    use yw_engine::explain::{ReasoningEffort, ResponseFormatMode};
    let (mut app, dir) = llm_app("llm-presets", LLM_A);
    app.mode = AppMode::Unlocked {
        alt_passphrase: false,
    };
    app.meta = Some(Meta::default());
    app.settings.llm_explain.enabled = true;
    app.settings.llm_explain.privacy_notice_version =
        u64::from(yw_engine::explain::PRIVACY_NOTICE_VERSION);
    app.open_llm_settings();
    app.llm_ui.format = ResponseFormatMode::JsonObject;
    assert!(app.on_llm_command(ids::PRESET_CLAUDE));
    assert_eq!(
        app.llm_ui.endpoint_text,
        "https://api.anthropic.com/v1/chat/completions"
    );
    assert_eq!(app.llm_ui.format, ResponseFormatMode::JsonSchema);
    assert!(has_text(&app.items(), "json_schema만 받습니다"));
    assert!(app.on_llm_command(ids::PRESET_OPENAI));
    assert_eq!(app.settings.llm_explain.endpoint, LLM_A, "only the draft");
    let items = app.items();
    assert!(!ctl(&items, ids::MAX_TOKENS_EDIT).unwrap().enabled);
    assert!(has_text(
        &items,
        "api.openai.com에는 max_tokens를 보내지 않습니다"
    ));
    assert!(!has_text(&items, "/chat/completions로 끝나지 않습니다"));
    app.llm_ui.endpoint_text = "https://api.openai.com/v1/responses".to_owned();
    assert!(has_text(
        &app.items(),
        "/chat/completions로 끝나지 않습니다"
    ));
    assert!(app.on_llm_command(ids::PRESET_OPENAI));
    assert!(app.on_llm_command(ids::EFFORT_MEDIUM));
    assert_eq!(app.llm_ui.effort, Some(ReasoningEffort::Medium));
    app.llm_ui.max_tokens_text = "300".to_owned();
    app.llm_save();
    let saved = &app.settings.llm_explain;
    assert_eq!(saved.endpoint, "https://api.openai.com/v1/chat/completions");
    assert_eq!(saved.reasoning_effort, Some(ReasoningEffort::Medium));
    assert_eq!(saved.max_tokens, 300, "kept for other hosts");
    assert!(!saved.enabled, "a new host needs a new consent");
    let config = yw_engine::explain::LlmConfig::from_settings(saved, None).unwrap();
    assert_eq!(config.sent_max_tokens(), None);
    assert_eq!(config.reasoning_effort(), Some(ReasoningEffort::Medium));
    // The file holds the effort as its own top-level key; `보내지 않음` removes it.
    let file = std::fs::read_to_string(dir.join("settings.json")).unwrap();
    assert!(
        file.contains(r#""llm_reasoning_effort":"medium""#),
        "{file}"
    );
    app.open_llm_settings();
    assert_eq!(app.llm_ui.effort, Some(ReasoningEffort::Medium));
    assert!(app.on_llm_command(ids::EFFORT_NONE));
    app.llm_save();
    assert_eq!(app.settings.llm_explain.reasoning_effort, None);
    let file = std::fs::read_to_string(dir.join("settings.json")).unwrap();
    assert!(!file.contains("llm_reasoning_effort"), "{file}");
    let _ = std::fs::remove_dir_all(dir);
}

/// The meta of an unlocked wallet whose settings snapshot was taken of `settings`.
fn meta_with_snapshot(settings: &Settings) -> Meta {
    Meta {
        security: Box::new(yw_engine::meta::MetaSecurity {
            snapshot: Some(yw_engine::settings::SecuritySnapshot::of(settings)),
            vault_generation_seen: 0,
            journal_reset_at: 0,
        }),
        ..Meta::default()
    }
}

/// spec/06 §2.1 compatibility: an older version's key (no `llm:host`) is not bound when
/// `apikeys.dpapi` is loaded (`settings.json` is plain text, review M1); the check after unlock
/// binds it to the host in the vault-encrypted snapshot, and that binding is written before the
/// endpoint changes.
#[test]
fn legacy_llm_key_is_bound_to_the_endpoint_saved_at_load() {
    let mut plain = yw_engine::apikeys::APIKEYS_MAGIC.to_vec();
    plain.push(1);
    let (name, value) = (b"llm".as_slice(), b"legacy-key-01".as_slice());
    plain.push(u8::try_from(name.len()).unwrap());
    plain.extend_from_slice(name);
    plain.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
    plain.extend_from_slice(value);
    let blob = yw_win::dpapi::protect(&plain, crate::app_store::APIKEYS_ENTROPY).unwrap();

    let (mut app, dir) = llm_app("llm-legacy", LLM_A);
    std::fs::write(app.paths.apikeys(), &blob).unwrap();
    let (keys, unreadable) = super::load_apikeys(&app.paths, &app.settings);
    assert!(!unreadable);
    assert_eq!(keys.llm_key(), Some("legacy-key-01"));
    assert_eq!(keys.llm_host(), None);
    app.apikeys = keys;
    assert!(app.llm_key_withheld());
    app.meta = Some(meta_with_snapshot(&app.settings));
    app.verify_settings();
    assert_eq!(app.apikeys.llm_host(), Some("api.example.org"));
    assert!(!app.llm_key_withheld());
    // The endpoint changes: the old binding is on disk first, so a restart with the new
    // endpoint does not re-bind the key to it.
    llm_save_endpoint(&mut app, LLM_B);
    assert!(app.llm_key_withheld());
    let (reloaded, _) = super::load_apikeys(&app.paths, &app.settings);
    assert_eq!(reloaded.llm_host(), Some("api.example.org"));

    // No endpoint saved at load: the key stays unbound (never sent) until the first one is.
    let (mut fresh, fresh_dir) = llm_app("llm-legacy-none", "");
    std::fs::write(fresh.paths.apikeys(), &blob).unwrap();
    let (keys, _) = super::load_apikeys(&fresh.paths, &fresh.settings);
    assert_eq!(keys.llm_host(), None);
    fresh.apikeys = keys;
    llm_save_endpoint(&mut fresh, LLM_A);
    assert_eq!(fresh.apikeys.llm_host(), Some("api.example.org"));
    assert!(!fresh.llm_key_withheld());
    let (reloaded, _) = super::load_apikeys(&fresh.paths, &fresh.settings);
    assert_eq!(reloaded.llm_host(), Some("api.example.org"));
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(fresh_dir);
}

/// Review M1: `settings.json` edited to point the AI at another host (with `enabled` and the
/// notice version forged). Before unlock no worker runs; after the check the AI is off in memory
/// and in the file, the legacy key is bound to the consented host only (never sent to the new
/// one), a banner says so, and only a new consent in the UI switches it back on.
#[test]
fn llm_endpoint_swapped_in_the_file_needs_a_new_consent() {
    let mut plain = yw_engine::apikeys::APIKEYS_MAGIC.to_vec();
    plain.push(1);
    let (name, value) = (b"llm".as_slice(), b"legacy-key-01".as_slice());
    plain.push(u8::try_from(name.len()).unwrap());
    plain.extend_from_slice(name);
    plain.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
    plain.extend_from_slice(value);
    let blob = yw_win::dpapi::protect(&plain, crate::app_store::APIKEYS_ENTROPY).unwrap();

    let (mut app, dir) = llm_app("llm-swap", LLM_B);
    let consented = Settings {
        llm_explain: yw_engine::settings::LlmSettings {
            enabled: true,
            endpoint: LLM_A.to_owned(),
            model: "m".to_owned(),
            privacy_notice_version: u64::from(yw_engine::explain::PRIVACY_NOTICE_VERSION),
            ..yw_engine::settings::LlmSettings::default()
        },
        ..Settings::default()
    };
    app.settings.llm_explain.enabled = true;
    app.settings.llm_explain.privacy_notice_version =
        u64::from(yw_engine::explain::PRIVACY_NOTICE_VERSION);
    std::fs::write(app.paths.apikeys(), &blob).unwrap();
    let (keys, _) = super::load_apikeys(&app.paths, &app.settings);
    assert_eq!(keys.llm_host(), None);
    app.apikeys = keys;
    app.events = Some(std::sync::Arc::new(yw_engine::events::EventQueue::new(
        Box::new(|| {}),
    )));
    app.llm_reconfigure();
    assert!(!app.llm_running(), "no worker before the snapshot check");

    app.meta = Some(meta_with_snapshot(&consented));
    app.verify_settings();
    assert!(!app.settings.llm_explain.enabled);
    assert!(!app.llm_running());
    let on_disk = yw_engine::settings::load(Some(&std::fs::read(app.paths.settings()).unwrap()));
    assert!(!on_disk.settings.llm_explain.enabled);
    assert_eq!(app.apikeys.llm_host(), Some("api.example.org"));
    assert!(
        app.llm_key_withheld(),
        "the key is never attached for the new host"
    );
    assert!(
        app.banners
            .iter()
            .any(|banner| banner.text == yw_engine::settings::LLM_FORCED_OFF_TEXT.ko)
    );
    // The snapshot keeps the old consent; a new key and consent for the new host in the UI
    // switch it on and move the consent.
    let snapshot = app
        .meta
        .as_ref()
        .unwrap()
        .security
        .snapshot
        .clone()
        .unwrap();
    assert_eq!(snapshot.llm.host, "api.example.org");
    app.llm_store_key("test-key-02");
    app.llm_ui.notice_checked = true;
    app.llm_confirm_on();
    assert!(app.settings.llm_explain.enabled);
    assert!(app.llm_running());
    let snapshot = app
        .meta
        .as_ref()
        .unwrap()
        .security
        .snapshot
        .clone()
        .unwrap();
    assert!(snapshot.llm_consented_to("other.example.net"));
    app.llm_shutdown();
    let _ = std::fs::remove_dir_all(dir);
}

/// What [`FakeStore`] answers and what it was asked (shared with the test).
#[derive(Default)]
struct FakeStoreState {
    settings_ok: bool,
    keys_ok: bool,
    /// What a sealed-keys read returns (`None`: no file).
    sealed: Option<Vec<u8>>,
    settings_writes: usize,
    key_writes: usize,
    key_reads: usize,
    /// The plaintext of the last successful sealed-keys write (fake keys only).
    last_keys: Option<Vec<u8>>,
}

/// An `AppStore` whose writes succeed or fail on request (no file, no DPAPI), swapped into
/// `App::store` so the callers' failure branches run (2026-11-20, S4 P1 review: `App::with_clock`
/// always builds `WinAppStore`, which a test cannot make fail on purpose).
struct FakeStore(std::sync::Arc<std::sync::Mutex<FakeStoreState>>);

impl yw_engine::app_store::AppStore for FakeStore {
    fn write_settings(&self, _json: &[u8]) -> bool {
        let mut state = self.0.lock().unwrap();
        state.settings_writes += 1;
        state.settings_ok
    }

    fn read_sealed_keys(&self) -> yw_engine::app_store::SealedRead {
        let mut state = self.0.lock().unwrap();
        state.key_reads += 1;
        state
            .sealed
            .clone()
            .map_or(yw_engine::app_store::SealedRead::NotFound, |plain| {
                yw_engine::app_store::SealedRead::Plain(Zeroizing::new(plain))
            })
    }

    fn write_sealed_keys(&self, plain: &[u8]) -> bool {
        let mut state = self.0.lock().unwrap();
        state.key_writes += 1;
        if state.keys_ok {
            state.last_keys = Some(plain.to_vec());
        }
        state.keys_ok
    }

    fn vault_file_info(&self) -> Option<(u64, u64)> {
        None
    }

    fn prev_exists(&self, _kind: yw_core::vault::FileKind) -> bool {
        false
    }

    fn reset_candidates(&self, _include_settings: bool) -> Vec<String> {
        Vec::new()
    }
}

fn fake_store(
    app: &mut App,
    state: FakeStoreState,
) -> std::sync::Arc<std::sync::Mutex<FakeStoreState>> {
    let shared = std::sync::Arc::new(std::sync::Mutex::new(state));
    app.store = Box::new(FakeStore(std::sync::Arc::clone(&shared)));
    shared
}

fn has_app002(app: &App) -> bool {
    app.banners
        .iter()
        .any(|banner| banner.code == Some(yw_engine::errors::ErrorCode::App002))
}

/// AI settings on `endpoint` with the privacy notice accepted (the consent a snapshot records).
fn consented_llm(endpoint: &str) -> Settings {
    Settings {
        llm_explain: yw_engine::settings::LlmSettings {
            enabled: true,
            endpoint: endpoint.to_owned(),
            model: "m".to_owned(),
            privacy_notice_version: u64::from(yw_engine::explain::PRIVACY_NOTICE_VERSION),
            ..yw_engine::settings::LlmSettings::default()
        },
        ..Settings::default()
    }
}

/// S4 P1 review (spec/04 §6.3, §7 E-APP-002): when sealing or writing `apikeys.dpapi` fails,
/// `save_apikeys` returns `false`, the keys in memory go back to what the store holds (an older
/// key bound again to the snapshot host after the check), and E-APP-002 shows; the caller does
/// not report the key as saved. A later successful save writes the keys in use and reads nothing.
#[test]
fn a_failed_apikeys_save_reloads_the_stored_keys_and_shows_e_app_002() {
    let (mut app, dir) = llm_app("keys-fail", LLM_A);
    let mut stored = ApiKeys::default();
    stored.set_llm("legacy-key-01", None);
    let shared = fake_store(
        &mut app,
        FakeStoreState {
            sealed: Some(stored.encode().to_vec()),
            ..FakeStoreState::default()
        },
    );
    app.meta = Some(meta_with_snapshot(&consented_llm(LLM_A)));
    app.set_settings_verified(true);

    app.llm_store_key("test-key-03");
    assert_eq!(app.apikeys.llm_key(), Some("legacy-key-01"), "reloaded");
    assert_eq!(
        app.apikeys.llm_host(),
        Some("api.example.org"),
        "the reloaded key is bound to the snapshot host"
    );
    assert!(has_app002(&app));
    {
        let state = shared.lock().unwrap();
        assert_eq!((state.key_writes, state.key_reads), (1, 1));
        assert!(state.last_keys.is_none());
    }

    app.apikeys.set_alchemy("FakeAlchemyKey_0123456789");
    assert!(!app.save_apikeys());
    assert_eq!(app.apikeys.llm_key(), Some("legacy-key-01"));
    assert!(
        app.apikeys
            .credential(yw_engine::settings::RpcTemplate::Alchemy)
            .is_none(),
        "the unsaved key is gone"
    );

    app.banners.clear();
    shared.lock().unwrap().keys_ok = true;
    app.apikeys.set_alchemy("FakeAlchemyKey_0123456789");
    assert!(app.save_apikeys());
    assert!(!has_app002(&app));
    {
        let state = shared.lock().unwrap();
        assert_eq!((state.key_writes, state.key_reads), (3, 2), "no reload");
        assert_eq!(
            state.last_keys.as_deref(),
            Some(app.apikeys.encode().as_slice())
        );
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// S4 P1 review (spec/04 §6.2, §7 E-APP-002): a failed `settings.json` write keeps the values in
/// use and shows E-APP-002, in `save_settings` and in the check after unlock
/// (`reconcile_settings`, which still applies its repair in memory: the AI goes off).
#[test]
fn a_failed_settings_write_keeps_the_values_and_shows_e_app_002() {
    let dir = temp_dir("settings-fail");
    let mut app = app_at(&dir);
    let shared = fake_store(&mut app, FakeStoreState::default());
    let before = app.settings.auto_lock_minutes;
    assert_ne!(before, 9);
    let mut changed = app.settings.clone();
    changed.auto_lock_minutes = 9;
    app.save_settings(changed.clone(), "autoLockMinutes");
    assert_eq!(app.settings.auto_lock_minutes, before, "kept");
    assert!(has_app002(&app));
    assert_eq!(shared.lock().unwrap().settings_writes, 1);

    app.banners.clear();
    shared.lock().unwrap().settings_ok = true;
    app.save_settings(changed, "autoLockMinutes");
    assert_eq!(app.settings.auto_lock_minutes, 9, "applied");
    assert!(!has_app002(&app));
    assert_eq!(shared.lock().unwrap().settings_writes, 2);
    assert!(!dir.join("settings.json").exists(), "only the store wrote");
    let _ = std::fs::remove_dir_all(dir);

    // The check after unlock: the AI is on in the file without a consent for its host, so the
    // repaired file is written, and that write fails.
    let (mut app, dir) = llm_app("reconcile-fail", LLM_B);
    let shared = fake_store(&mut app, FakeStoreState::default());
    app.settings.llm_explain.enabled = true;
    app.settings.llm_explain.privacy_notice_version =
        u64::from(yw_engine::explain::PRIVACY_NOTICE_VERSION);
    let _ = app.reconcile_settings(Some(yw_engine::settings::SecuritySnapshot::of(
        &consented_llm(LLM_A),
    )));
    assert!(!app.settings.llm_explain.enabled, "off in memory");
    assert_eq!(shared.lock().unwrap().settings_writes, 1);
    assert!(has_app002(&app));
    assert!(!app.llm_running());
    let _ = std::fs::remove_dir_all(dir);
}

/// Waits (at most 5 s) until `calls` reaches `want`.
fn wait_for_calls(calls: &std::sync::atomic::AtomicUsize, want: usize) -> usize {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let now = calls.load(std::sync::atomic::Ordering::SeqCst);
        if now >= want || std::time::Instant::now() > deadline {
            return now;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// S4 P2 (spec/06 §2.2, §9, D21): the LLM transport is made only by the injected
/// `Services::llm`, and never by a worker while the feature is off. Off, on before the check after
/// unlock, and a connection test without a usable configuration never call it; a worker start
/// calls it once (on the `yw-llm` thread) and a connection-test press once (on its own thread;
/// spec/06 §2.2 allows the test while the feature is off, with the fixed sample). The counting
/// factory returns no transport, so nothing is sent anywhere and the test answers `Network`.
/// The endpoint is loopback port 9 (2026-11-20 P2 review: was `LLM_A`, an internet host), so a
/// build that stopped using `Services` fails here without leaving the machine.
#[test]
fn the_llm_transport_comes_only_from_the_injected_services_and_never_by_a_worker_while_off() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (mut app, dir) = llm_app("llm-services", "http://127.0.0.1:9/v1/chat/completions");
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    app.services_mut().llm = Arc::new(move |_endpoint| {
        counted.fetch_add(1, Ordering::SeqCst);
        None
    });
    let events = Arc::new(yw_engine::events::EventQueue::new(Box::new(|| {})));
    let (tx, _rx) = std::sync::mpsc::channel();
    app.attach_workers(Arc::clone(&events), Vec::new(), tx);

    // Off; then on in the plain file but not yet checked after an unlock (review M1).
    app.llm_reconfigure();
    assert!(!app.llm_running());
    app.settings.llm_explain.enabled = true;
    app.settings.llm_explain.privacy_notice_version =
        u64::from(yw_engine::explain::PRIVACY_NOTICE_VERSION);
    app.llm_reconfigure();
    assert!(!app.llm_running());
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "no worker transport while off"
    );

    // On and checked: the worker starts and makes its transport once, on its thread.
    app.set_settings_verified(true);
    app.llm_reconfigure();
    assert!(app.llm_running());
    assert_eq!(wait_for_calls(&calls, 1), 1);
    app.llm_shutdown();
    assert!(!app.llm_running());

    // Off again: a connection test without a usable model sends nothing.
    app.settings.llm_explain.enabled = false;
    app.llm_reconfigure();
    assert!(!app.llm_running());
    app.settings.llm_explain.model = String::new();
    app.llm_test();
    assert!(!app.llm_ui.test_running);
    assert!(app.llm_ui.test_result.as_ref().is_some_and(|(_, ok)| !ok));
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "no transport for a refused test"
    );

    // The connection test (a press, also while the feature is off) asks the services once.
    app.settings.llm_explain.model = "m".to_owned();
    app.llm_test();
    assert!(app.llm_ui.test_running);
    assert_eq!(wait_for_calls(&calls, 2), 2);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let result = loop {
        let found = events.drain().into_iter().find_map(|event| match event {
            yw_engine::events::UiEvent::LlmTest(result) => Some(result),
            _ => None,
        });
        if let Some(result) = found {
            break result;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the test thread answers"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    assert_eq!(result, Err(yw_engine::explain::ExplainError::Network));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let _ = std::fs::remove_dir_all(dir);
}

/// Review M1 (spec/06 §9, §10 E1): AI explanation switched on in the plain settings file starts no
/// worker until the check after unlock; the first check (no snapshot yet) creates the snapshot
/// and starts it; a snapshot whose consent names another host switches it off instead.
/// 2026-11-22 (S4c W15): moved here from the integration test `llm_mock`
/// (`e1_off_means_no_worker_and_no_connection`, which keeps the loopback part): it calls the
/// wallet's `reconcile_settings` on an `App`, which only test builds of the library can do (no
/// non-test `DerefMut`). The counting services return no transport: nothing is sent anywhere.
#[test]
fn the_settings_check_starts_the_llm_worker_only_with_its_consent() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let on = |tag: &str| {
        let (mut app, dir) = llm_app(tag, "http://127.0.0.1:9/v1/chat/completions");
        app.settings.llm_explain.enabled = true;
        app.settings.llm_explain.privacy_notice_version =
            u64::from(yw_engine::explain::PRIVACY_NOTICE_VERSION);
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        app.services_mut().llm = Arc::new(move |_endpoint| {
            counted.fetch_add(1, Ordering::SeqCst);
            None
        });
        let (tx, _rx) = std::sync::mpsc::channel();
        app.attach_workers(
            Arc::new(yw_engine::events::EventQueue::new(Box::new(|| {}))),
            Vec::new(),
            tx,
        );
        (app, dir, calls)
    };
    let (mut app, dir, calls) = on("llm-check-on");
    assert!(!app.llm_running(), "not before the check");
    let snapshot = app.reconcile_settings(None);
    assert!(app.llm_running(), "started by the first check");
    assert!(snapshot.llm.enabled);
    assert_eq!(wait_for_calls(&calls, 1), 1);
    app.llm_shutdown();
    let _ = std::fs::remove_dir_all(dir);

    let (mut other, dir, calls) = on("llm-check-elsewhere");
    let mut elsewhere = snapshot;
    elsewhere.llm.host = "consented.example.org".to_owned();
    let _ = other.reconcile_settings(Some(elsewhere));
    assert!(!other.llm_running(), "no consent for this host");
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let _ = std::fs::remove_dir_all(dir);
}

/// spec/06 §10 E1 (review M1): a new `App` runs no explanation worker — off, on without the
/// privacy consent, on without a model, the defaults, and on with everything but not yet checked
/// against the vault's snapshot (no unlock yet). 2026-11-24 (spec/15 §11.4 S5-10): moved here
/// from the integration test `llm_mock` (`e1_off_means_no_worker_and_no_connection`, which keeps
/// the loopback part): it read the wallet's `llm_running` on an `App`, which only test builds of
/// the library can do now (no non-test `Deref`). The same five settings, no request. 2026-11-24
/// (S5-10 review): the endpoint is a counting loopback listener of this test, as the moved part
/// had (`llm_mock`'s counting mock endpoint): all five `App`s stay alive for 300 ms and the
/// listener must have accepted no connection (D21: zero network calls while off); before the
/// review, a closed loopback port that nothing watched.
#[test]
fn a_new_app_runs_no_llm_worker_before_its_check() {
    use std::sync::Arc;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let configured = yw_engine::settings::LlmSettings {
        enabled: false,
        endpoint: format!("http://127.0.0.1:{port}/v1/chat/completions"),
        model: "mock-model".to_owned(),
        privacy_notice_version: u64::from(yw_engine::explain::PRIVACY_NOTICE_VERSION),
        ..yw_engine::settings::LlmSettings::default()
    };
    let cases = [
        ("off", configured.clone()),
        (
            "no-consent",
            yw_engine::settings::LlmSettings {
                enabled: true,
                privacy_notice_version: 0,
                ..configured.clone()
            },
        ),
        (
            "no-model",
            yw_engine::settings::LlmSettings {
                enabled: true,
                model: String::new(),
                ..configured.clone()
            },
        ),
        ("default", yw_engine::settings::LlmSettings::default()),
        (
            "unchecked",
            yw_engine::settings::LlmSettings {
                enabled: true,
                ..configured
            },
        ),
    ];
    let mut alive = Vec::new();
    for (tag, llm) in cases {
        let dir = temp_dir(&format!("llm-e1-{tag}"));
        let mut app = App::new(
            Paths {
                data: dir.clone(),
                logs: dir.join("logs"),
            },
            true,
            Settings {
                llm_explain: llm,
                ..Settings::default()
            },
            ApiKeys::default(),
        );
        let (tx, _rx) = std::sync::mpsc::channel();
        app.attach_workers(
            Arc::new(yw_engine::events::EventQueue::new(Box::new(|| {}))),
            Vec::new(),
            tx,
        );
        assert!(!app.llm_running(), "{tag}: no worker");
        alive.push((app, dir));
    }
    std::thread::sleep(std::time::Duration::from_millis(300));
    let mut accepts = 0_usize;
    while listener.accept().is_ok() {
        accepts = accepts.saturating_add(1);
    }
    assert_eq!(accepts, 0, "no connection while off or unchecked");
    for (app, dir) in alive {
        drop(app);
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// Review L15: fee caps and auto-lock changed in the file use the snapshot values; the banner's
/// `파일 값 사용` takes the file values (and the snapshot follows), `되돌리기` rewrites the file;
/// a deleted `HyperEVM` pin is restored in memory and on disk.
#[test]
fn settings_changed_outside_the_app_banner_accept_and_restore() {
    use crate::ui::screens::ids;
    let pin = [0x99; 32];
    let written = Settings {
        evm_genesis_pins: vec![(yw_core::evm::chain::HYPEREVM_MAINNET, pin)],
        ..Settings::default()
    };
    for accept in [true, false] {
        let (mut app, dir) = llm_app(
            if accept {
                "snap-accept"
            } else {
                "snap-restore"
            },
            "",
        );
        std::fs::create_dir_all(&app.paths.data).unwrap();
        let mut file = written.clone();
        file.evm_genesis_pins.clear();
        file.auto_lock_minutes = 60;
        file.fee_caps[0].1.max_fee_per_gas_gwei = "10000".to_owned();
        app.settings = yw_engine::settings::load(Some(&file.to_json())).settings;
        app.meta = Some(meta_with_snapshot(&written));
        app.mode = AppMode::Unlocked {
            alt_passphrase: false,
        };
        app.verify_settings();
        assert_eq!(app.settings.evm_genesis_pins, written.evm_genesis_pins);
        assert_eq!(app.settings.auto_lock_minutes, 10);
        assert_eq!(app.settings.fee_caps, written.fee_caps);
        let settings_path = app.paths.settings();
        let on_disk =
            || yw_engine::settings::load(Some(&std::fs::read(&settings_path).unwrap())).settings;
        // The pin is restored on disk at once; the other values wait for the user.
        assert_eq!(on_disk().evm_genesis_pins, written.evm_genesis_pins);
        assert_eq!(on_disk().auto_lock_minutes, 60);
        assert!(app.guard.pending.is_some());
        app.set_screen(Screen::Main);
        let items = app.items();
        assert!(has_text(
            &items,
            yw_engine::settings::SETTINGS_TAMPERED_TEXT.ko
        ));
        // 2026-11-08: each difference in plain words with both values.
        assert!(has_text(&items, "자동 잠금: 지금 10분 → 파일 60분"));
        assert!(has_text(&items, "EVM 수수료 상한 — "));
        assert!(has_text(&items, "→ 10000 gwei"));
        if accept {
            // `파일 값 사용…` asks first; `취소` keeps the app values.
            app.on_command(ids::SETTINGS_ACCEPT_FILE);
            assert_eq!(app.screen, Screen::Confirm(Confirm::SettingsFile));
            assert_eq!(app.settings.auto_lock_minutes, 10);
            app.on_command(ids::CONFIRM_YES);
            assert_eq!(app.screen, Screen::Main);
            assert_eq!(app.settings.auto_lock_minutes, 60);
            let snapshot = app
                .meta
                .as_ref()
                .unwrap()
                .security
                .snapshot
                .clone()
                .unwrap();
            assert_eq!(snapshot.auto_lock_minutes, 60);
            assert_eq!(snapshot.fee_caps, {
                let mut caps = on_disk().fee_caps;
                caps.sort_by_key(|(id, _)| *id);
                caps
            });
        } else {
            app.on_command(ids::SETTINGS_RESTORE);
            assert_eq!(app.settings.auto_lock_minutes, 10);
            assert_eq!(on_disk().auto_lock_minutes, 10);
            assert_eq!(on_disk().fee_caps, written.fee_caps);
        }
        assert!(app.guard.pending.is_none());
        assert!(!has_text(
            &app.items(),
            yw_engine::settings::SETTINGS_TAMPERED_TEXT.ko
        ));
        // A second check (next unlock) finds nothing.
        app.verify_settings();
        assert!(app.guard.pending.is_none());
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// Review M1/L15: the first check without a snapshot (an upgrade) creates it from the settings
/// in use; settings saved while locked are taken over at the next check, not flagged.
#[test]
fn snapshot_created_once_and_early_saves_taken_over() {
    let (mut app, dir) = llm_app("snap-create", "");
    std::fs::create_dir_all(&app.paths.data).unwrap();
    app.meta = Some(Meta::default());
    app.verify_settings();
    let created = app
        .meta
        .as_ref()
        .unwrap()
        .security
        .snapshot
        .clone()
        .unwrap();
    assert_eq!(
        created,
        yw_engine::settings::SecuritySnapshot::of(&app.settings)
    );
    // Locked: the meta is gone; a change made now is remembered by key.
    app.meta = None;
    let mut changed = app.settings.clone();
    changed.auto_lock_minutes = 30;
    app.save_settings(changed, "autoLockMinutes");
    assert_eq!(app.settings_saved_early(), vec!["autoLockMinutes"]);
    app.meta = Some(Meta {
        security: Box::new(yw_engine::meta::MetaSecurity {
            snapshot: Some(created),
            vault_generation_seen: 0,
            journal_reset_at: 0,
        }),
        ..Meta::default()
    });
    app.verify_settings();
    assert!(app.guard.pending.is_none());
    assert_eq!(app.settings.auto_lock_minutes, 30);
    assert_eq!(
        app.meta
            .as_ref()
            .unwrap()
            .security
            .snapshot
            .as_ref()
            .unwrap()
            .auto_lock_minutes,
        30
    );
    assert!(app.settings_saved_early().is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

/// Review L17: the meta remembers the newest `vault.ywv` generation; a smaller one at the next
/// check shows the rollback banner. The generation is shown on the lock screen.
#[test]
fn vault_generation_going_backwards_is_flagged() {
    let mut h = Harness::new("rollback");
    h.create_and_confirm();
    let now = h.app.store.vault_file_info().unwrap().0;
    assert!(now >= 2);
    h.app.verify_settings();
    assert_eq!(
        h.app.meta.as_ref().unwrap().security.vault_generation_seen,
        now
    );
    assert!(h.app.settings_rollback().is_none());
    // The meta remembers a newer generation than the file: the file was rolled back.
    h.app.meta.as_mut().unwrap().security.vault_generation_seen = now + 3;
    h.app.verify_settings();
    assert_eq!(h.app.settings_rollback(), Some((now + 3, now)));
    h.app.set_screen(Screen::Main);
    assert!(has_text(
        &h.app.items(),
        &yw_engine::meta::rollback_text(yw_core::lang::Lang::Ko, now + 3, now)
    ));
    h.app.guard.vault_file = h.app.store.vault_file_info();
    h.app.set_screen(Screen::Locked);
    assert!(has_text(&h.app.items(), &format!("저장 횟수(세대) {now}")));
}

/// Two child controls with the same command id on one screen: the owner-drawn button lookup
/// (`yw_win::ui::controls::draw_item`) finds only the first, so the second is never drawn (the
/// send form's `다른 계정으로 바꾸기` link was invisible next to `← 메인으로`). Every screen of an
/// unlocked wallet, on every chain tab, has unique ids.
#[test]
fn every_screen_has_unique_control_ids() {
    use yw_engine::screen::SettingsSection;
    let (mut app, dir) = unlocked_app("unique-ids", false);
    app.settings.bitcoin.enabled = true;
    let screens = [
        Screen::Main,
        Screen::Send,
        Screen::SendResult,
        Screen::Receive,
        Screen::AddressBook,
        Screen::TokenAdd,
        Screen::ChainEdit,
        Screen::Sites,
        Screen::SolSend,
        Screen::SolSendResult,
        Screen::SolReceive,
        Screen::SolScan,
        Screen::BtcSend,
        Screen::BtcSendResult,
        Screen::BtcBump,
        Screen::BtcReceive,
        Screen::Settings(SettingsSection::Security),
        Screen::Settings(SettingsSection::Network),
        Screen::Settings(SettingsSection::Chains),
        Screen::Settings(SettingsSection::Solana),
        Screen::Settings(SettingsSection::Bitcoin),
        Screen::Settings(SettingsSection::Ai),
        Screen::Settings(SettingsSection::Other),
        Screen::Settings(SettingsSection::YubiKey),
        Screen::Done,
        Screen::Reset,
        Screen::Extension,
        Screen::HyperCore,
    ];
    let check = |app: &mut App, screens: &[Screen], pass: &str| {
        for tab in [Tab::Evm, Tab::Sol, Tab::Btc] {
            if let Some(meta) = app.meta.as_mut() {
                meta.prefs.tab = tab;
            }
            for screen in screens {
                app.screen = screen.clone();
                let ids = control_ids(&app.items());
                let mut seen = std::collections::HashSet::new();
                for id in ids {
                    assert!(seen.insert(id), "{pass} {tab:?} {screen:?}: id {id} twice");
                }
            }
        }
    };
    check(&mut app, &screens, "plain");
    // Token rows (2026-11-03): user tokens, hidden registry/user/Solana rows with both hidden
    // lists and the send form's hidden radios expanded, the zero toggle on, the delete overlay.
    {
        let meta = app.meta.as_mut().unwrap();
        for (n, label) in [(1_u8, "SCAM"), (2, "GOOD")] {
            let address = format!("0x{}", format!("{n:02x}").repeat(20));
            meta.add_token(
                "eip155:11155111",
                &yw_engine::meta::TokenEntry {
                    address: address.clone(),
                    label: label.to_owned(),
                    decimals: 18,
                },
            )
            .unwrap();
            if n == 1 {
                assert!(
                    meta.token_view
                        .set_hidden("eip155:11155111", &address, true)
                );
            }
        }
        meta.token_view.hide_zero = true;
    }
    let first = app.chain_tokens(11_155_111)[0].0;
    app.meta.as_mut().unwrap().token_view.set_hidden(
        "eip155:11155111",
        &first.to_lower_hex(),
        true,
    );
    if let Some(entry) = yw_core::sol::template::spl_entries(app.sol_cluster()).next() {
        let network = app.sol_token_network();
        app.meta
            .as_mut()
            .unwrap()
            .token_view
            .set_hidden(&network, &entry.mint.to_base58(), true);
    }
    app.evm.show_hidden_tokens = true;
    app.sol.show_hidden_tokens = true;
    app.evm.send_show_hidden = true;
    app.evm.token_delete = Some((
        11_155_111,
        parse_address("0x0202020202020202020202020202020202020202").unwrap(),
    ));
    let mut with_tokens = screens.to_vec();
    with_tokens.push(Screen::Confirm(Confirm::TokenDelete));
    check(&mut app, &with_tokens, "tokens");
    let _ = std::fs::remove_dir_all(dir);
}

/// Ctrl+1/2/3 press the chain tabs on S10 only (not on other screens, not over a secret window).
#[test]
fn tab_shortcuts_switch_chain_tabs_on_the_main_screen() {
    let (mut app, dir) = unlocked_app("tab-shortcut", false);
    let tab = |app: &App| app.meta.as_ref().map(|meta| meta.prefs.tab);
    app.tab_shortcut(2);
    assert_eq!(tab(&app), Some(Tab::Sol));
    app.tab_shortcut(1);
    assert_eq!(tab(&app), Some(Tab::Evm));
    app.tab_shortcut(9);
    assert_eq!(tab(&app), Some(Tab::Evm));
    app.screen = Screen::Sites;
    app.tab_shortcut(2);
    assert_eq!(tab(&app), Some(Tab::Evm));
    let _ = std::fs::remove_dir_all(dir);
}

/// Review 2026-11-07 F2: Ctrl+4 reaches the Zcash tab (the loop observer stopped at Ctrl+3).
#[test]
fn ctrl_4_is_the_zcash_tab() {
    use crate::shell_msg::chain_tab_key;
    assert_eq!(chain_tab_key(0x31), Some(1));
    assert_eq!(chain_tab_key(0x34), Some(4));
    assert_eq!(chain_tab_key(0x30), None);
    assert_eq!(chain_tab_key(0x35), None);
    let (mut app, dir) = unlocked_app("tab-zec", false);
    app.tab_shortcut(4);
    assert_eq!(app.meta.as_ref().map(|meta| meta.prefs.tab), Some(Tab::Zec));
    let _ = std::fs::remove_dir_all(dir);
}

/// 2-10 (2026-11-10): a chain tab opens at its top — its network band first —, also with Ctrl+3;
/// the tab it left keeps its offset for the way back.
#[test]
fn a_chain_tab_opens_at_its_top() {
    let (mut app, dir) = unlocked_app("tab-top", false);
    app.scroll = 640;
    app.tab_shortcut(3);
    assert_eq!(app.meta.as_ref().map(|meta| meta.prefs.tab), Some(Tab::Btc));
    assert_eq!(app.scroll, 0);
    assert_eq!(
        app.scroll_memory
            .get(yw_engine::screen::ScrollPlace::Main(Tab::Evm)),
        Some(640)
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// 2-1 (2026-11-10): a network chip or another account reads the balances at the next tick,
/// not up to 60 s later.
#[test]
fn chip_and_account_changes_read_balances_at_the_next_tick() {
    use yw_engine::network::NetworkId;
    use yw_engine::workers::rpc::RpcJob;
    let (mut app, dir) = unlocked_app("balances-due", false);
    let (tx, rx) = std::sync::mpsc::channel();
    app.set_rpc_tx(tx);
    let url = yw_platform::http::HttpsUrl::parse("https://rpc.example.test/").unwrap();
    for chain in app.settings.registered_evm() {
        app.apikeys.set_rpc(NetworkId::Eip155(chain), &url);
    }
    let second = parse_address("0x6fac4d18c912343bf86fa7049364dd4e424ab9c0").unwrap();
    app.meta
        .as_mut()
        .unwrap()
        .evm_accounts
        .push(yw_engine::meta::Account {
            index: 1,
            label: "계정 2".to_owned(),
            address: second.to_lower_hex(),
            hidden: false,
        });
    // `(chain, token owner)` of each balance job sent since the last look.
    let sent = |rx: &std::sync::mpsc::Receiver<RpcJob>| -> Vec<(u64, Address)> {
        rx.try_iter()
            .filter_map(|job| match job {
                RpcJob::Balances {
                    chain, token_owner, ..
                } => Some((chain.info.chain_id, token_owner)),
                _ => None,
            })
            .collect()
    };
    let now = yw_win::time::monotonic_ms();
    app.evm_tick(now);
    assert_eq!(sent(&rx).len(), 1, "S10's first read");
    app.evm_tick(now);
    assert!(sent(&rx).is_empty(), "the next one is 60 s away");
    let mainnet = app
        .settings
        .registered_evm()
        .iter()
        .position(|chain| *chain == 1)
        .unwrap();
    app.on_command(ids::NETWORK_BASE + u16::try_from(mainnet).unwrap());
    app.evm_tick(now);
    let first = parse_address("0x9858EfFD232B4033E47d90003D41EC34EcaEda94").unwrap();
    assert_eq!(sent(&rx), [(1, first)], "the chip's network at once");
    app.on_command(ids::ACCOUNT_BASE + 1);
    app.evm_tick(now);
    assert_eq!(
        sent(&rx),
        [(1, second)],
        "the selected account's tokens at once"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// 2026-11-12: a read a click made due starts right after the message (`Wallet::reads_due`), once;
/// a second early start within the same timer period is left to the tick (a held key).
#[test]
fn reads_due_starts_a_due_balance_read_without_the_tick() {
    use yw_engine::network::NetworkId;
    use yw_engine::workers::rpc::RpcJob;
    let (mut app, dir) = unlocked_app("reads-due", false);
    let (tx, rx) = std::sync::mpsc::channel();
    app.set_rpc_tx(tx);
    let url = yw_platform::http::HttpsUrl::parse("https://rpc.example.test/").unwrap();
    for chain in app.settings.registered_evm() {
        app.apikeys.set_rpc(NetworkId::Eip155(chain), &url);
    }
    let sent = |rx: &std::sync::mpsc::Receiver<RpcJob>| -> Vec<u64> {
        rx.try_iter()
            .filter_map(|job| match job {
                RpcJob::Balances { chain, .. } => Some(chain.info.chain_id),
                _ => None,
            })
            .collect()
    };
    let chip = |app: &App, chain_id: u64| -> u16 {
        let index = app
            .settings
            .registered_evm()
            .iter()
            .position(|chain| *chain == chain_id)
            .unwrap();
        ids::NETWORK_BASE + u16::try_from(index).unwrap()
    };
    let other = app
        .settings
        .registered_evm()
        .into_iter()
        .find(|chain| *chain != 1 && *chain != app.settings.evm_chain_id)
        .unwrap();
    let now = yw_win::time::monotonic_ms();
    app.evm_tick(now);
    assert_eq!(sent(&rx).len(), 1, "S10's first read");
    app.reads_due(now);
    assert!(sent(&rx).is_empty(), "nothing is due");
    app.on_command(chip(&app, 1));
    app.reads_due(now);
    assert_eq!(
        sent(&rx),
        [1],
        "the chip's network without waiting for the tick"
    );
    app.evm_tick(now);
    assert!(sent(&rx).is_empty(), "and the tick does not read it again");
    // Marked due again within the timer period: the tick's read, as before.
    app.on_command(chip(&app, other));
    app.reads_due(now.saturating_add(100));
    assert!(sent(&rx).is_empty());
    app.evm_tick(now.saturating_add(100));
    assert_eq!(sent(&rx), [other]);
    // A period later the early start is back; never while S10 is not the screen.
    let later = now.saturating_add(u64::from(yw_engine::screen::MAIN_TIMER_MS));
    app.on_command(chip(&app, 1));
    app.screen = Screen::Settings(yw_engine::screen::SettingsSection::Network);
    app.reads_due(later);
    assert!(sent(&rx).is_empty(), "the tick's guards");
    app.screen = Screen::Main;
    app.reads_due(later);
    assert_eq!(sent(&rx), [1]);
    let _ = std::fs::remove_dir_all(dir);
}

/// 2-2 (2026-11-10): token balances read for another account are unknown for the selected one
/// (its token card says "잔액 알 수 없음" and S11 "잔액 모름").
#[test]
fn token_balances_of_another_owner_are_unknown() {
    let (mut app, dir) = token_app("token-owner");
    let chain = 11_155_111;
    let token = app.chain_tokens(chain)[0].0;
    let state = |owner: &str| BalanceState {
        snapshot: Some(BalanceSnapshot {
            block: 7,
            native: Vec::new(),
            tokens: vec![(token, Some(U256::from_u64(5)))],
            token_owner: parse_address(owner).unwrap(),
        }),
        ..BalanceState::default()
    };
    app.evm
        .balances
        .insert(chain, state("0x9858EfFD232B4033E47d90003D41EC34EcaEda94"));
    assert_eq!(app.token_balance(chain, &token), Some(U256::from_u64(5)));
    app.evm
        .balances
        .insert(chain, state("0x6fac4d18c912343bf86fa7049364dd4e424ab9c0"));
    assert_eq!(app.token_balance(chain, &token), None);
    let _ = std::fs::remove_dir_all(dir);
}

/// 2-8 (2026-11-10): next to a chain the card does not work with, the `HyperCore` card is one
/// line without its band or actions; on `HyperEVM` (or unfolded) it is whole, band included.
#[test]
fn the_hypercore_card_folds_next_to_other_chains() {
    use crate::ui::screens_hypercore::ids as hc;
    use crate::ui::screens_received::ids as received;
    use yw_engine::received::RecvChain;
    use yw_engine::testkit::screen::hypercore::text::HC_MAINNET;
    use yw_engine::testkit::screen::received::text::{RECEIVED_TOGGLE, RECEIVED_TOGGLE_HC};
    // The tab's one `받은 내역도 보기` (2026-11-12): the EVM activity card's.
    let switch = |items: &[Item]| {
        assert!(ctl(items, received::toggle(RecvChain::Hc)).is_none());
        ctl(items, received::toggle(RecvChain::Evm)).map(|check| check.text)
    };
    let (mut app, dir) = unlocked_app("hc-fold", false);
    app.settings.hypercore.enabled = true;
    app.settings.hypercore.network = yw_core::hypercore::HcNetwork::Mainnet;
    app.settings.evm_chain_id = 11_155_111;
    let items = app.items();
    assert!(!has_text(&items, HC_MAINNET.ko));
    assert!(ctl(&items, hc::OPEN_SEND).is_none());
    assert!(ctl(&items, hc::EXPAND).is_some());
    assert_eq!(switch(&items).as_deref(), Some(RECEIVED_TOGGLE.ko));
    app.settings.evm_chain_id = 999;
    let items = app.items();
    assert!(has_text(&items, HC_MAINNET.ko));
    assert!(ctl(&items, hc::OPEN_SEND).is_some());
    assert!(ctl(&items, hc::COLLAPSE).is_none(), "always whole here");
    assert_eq!(switch(&items).as_deref(), Some(RECEIVED_TOGGLE_HC.ko));
    app.settings.evm_chain_id = 11_155_111;
    app.on_command(hc::EXPAND);
    let items = app.items();
    assert!(has_text(&items, HC_MAINNET.ko));
    assert!(ctl(&items, hc::OPEN_SEND).is_some());
    assert!(ctl(&items, hc::COLLAPSE).is_some());
    let _ = std::fs::remove_dir_all(dir);
}

/// Review 2026-11-07 F1: without a Project ID the `WalletConnect` card is a setup card (the ID
/// first, no disabled pairing controls; since 2026-11-12 one help and one row, no step headings);
/// with one, pairing comes first and the ID is one line behind `Project ID 바꾸기 ▸`.
#[test]
fn walletconnect_panel_asks_for_the_project_id_first() {
    use crate::ui::screens_walletconnect::ids as wc;
    let (mut app, dir) = unlocked_app("wc-panel", false);
    app.screen = Screen::Sites;
    assert!(ctl(&app.items(), wc::PROJECT_EDIT).is_none());
    app.on_command(ids::PAIRING_TOGGLE);
    let items = app.items();
    assert!(ctl(&items, wc::PROJECT_EDIT).is_some());
    assert!(ctl(&items, wc::URI_EDIT).is_none());
    assert!(ctl(&items, wc::PAIR).is_none());
    assert!(ctl(&items, wc::REOWN_COPY).is_some());
    assert!(has_text(
        &items,
        yw_engine::testkit::screen::walletconnect::text::WC_SETUP_INTRO.ko
    ));
    assert!(!has_text(&items, "단계"));
    assert!(
        !items
            .iter()
            .any(|item| matches!(item, Item::Field(label, _) if label == "릴레이"))
    );
    unique_ids(&items);
    "0123456789abcdef0123456789abcdef".clone_into(&mut app.settings.walletconnect_project);
    let items = app.items();
    assert!(ctl(&items, wc::PAIR).is_some_and(|pair| pair.enabled));
    assert!(ctl(&items, wc::PROJECT_EDIT).is_none());
    app.on_command(wc::PROJECT_TOGGLE);
    let items = app.items();
    assert!(ctl(&items, wc::PROJECT_EDIT).is_some());
    unique_ids(&items);
    app.on_command(wc::PROJECT_TOGGLE);
    assert!(ctl(&app.items(), wc::PROJECT_EDIT).is_none());
    let _ = std::fs::remove_dir_all(dir);
}

/// S3 D1 (spec/13 §6, 2026-11-18): the `WalletConnect` clipboard presses use what the shell read
/// with the press (`ClipInput`), with the notices the handlers gave when they read the clipboard
/// themselves. Headless (`on_command`, no main window) nothing is read and nothing changes; the
/// link goes to `wc_pair` (a malformed one here: no worker, no network).
#[test]
fn walletconnect_clipboard_presses_take_the_press_input() {
    use crate::ui::screens_walletconnect::ids as wc;
    use yw_engine::cmd::{Cmd, Press, WcPress};
    use yw_engine::form::{ClipInput, PressInput};
    use yw_engine::wallet::app_walletconnect::text as t;
    let (mut app, dir) = unlocked_app("wc-clip", false);
    "0123456789abcdef0123456789abcdef".clone_into(&mut app.settings.walletconnect_project);
    app.screen = Screen::Sites;
    for id in [wc::CLIPBOARD_CONNECT, wc::CLIPBOARD_QR] {
        app.on_command(id);
        assert_eq!(app.wc.notice, None);
    }
    #[cfg(debug_assertions)]
    assert_eq!(app.cred_misses(), 0);
    let press = |app: &mut App, press: WcPress, clip: ClipInput| {
        app.wc.notice = None;
        app.dispatch(Cmd::Press {
            press: Press::Wc(press),
            input: PressInput::default().with_clip(clip),
        });
        app.wc.notice.clone()
    };
    let lang = app.settings.language;
    let shown = |text: yw_core::lang::Text| Some(text.get(lang).to_owned());
    for which in [WcPress::ClipboardConnect, WcPress::ClipboardQr] {
        assert_eq!(
            press(&mut app, which, ClipInput::NoImage),
            shown(t::CLIPBOARD_NO_IMAGE)
        );
        assert_eq!(
            press(&mut app, which, ClipInput::OpenFailed),
            shown(t::CLIPBOARD_OPEN)
        );
        assert_eq!(
            press(
                &mut app,
                which,
                ClipInput::WinDib(Zeroizing::new(vec![0; 8]))
            ),
            shown(t::CLIPBOARD_FORMAT)
        );
        assert_eq!(press(&mut app, which, ClipInput::NoWindow), None);
    }
    let link = || ClipInput::Link(Zeroizing::new("  wc:not-a-link \n".to_owned()));
    let refused = yw_core::walletconnect::parse_pairing_uri("wc:not-a-link")
        .err()
        .unwrap()
        .message(lang)
        .to_owned();
    assert_eq!(
        press(&mut app, WcPress::ClipboardConnect, link()),
        Some(refused)
    );
    // `클립보드 이미지에서 QR 읽기` reads only an image; a link is never paired there.
    assert_eq!(press(&mut app, WcPress::ClipboardQr, link()), None);
    #[cfg(debug_assertions)]
    assert_eq!(app.cred_misses(), 0);
    // A press that captured no clipboard input reads nothing; debug builds count the miss.
    app.dispatch(Cmd::Press {
        press: Press::Wc(WcPress::ClipboardConnect),
        input: PressInput::default(),
    });
    assert_eq!(app.wc.notice, None);
    #[cfg(debug_assertions)]
    assert_eq!(app.cred_misses(), 1);
    let _ = std::fs::remove_dir_all(dir);
}

/// S4 P5 (spec/13 §6, 2026-11-20): `이미지 파일에서 QR 읽기` uses the image the shell read and
/// decoded with the press (`ImageInput`), with the notices the handler gave when it opened the
/// file itself: through `on_command` (path edit → `cmd_table::capture` → GDI+ → handler) for an
/// empty path, a missing file, an undecodable PNG, a picture without a code, a QR that is no
/// pairing link and a malformed `wc:` QR (refused by `wc_pair`: no worker, no network); the kept
/// path field follows the edit as before. Then each `ImageInput` handed over directly. Files only
/// in the test's own temp folder.
#[test]
fn walletconnect_file_press_takes_the_shell_image() {
    use crate::ui::screens_walletconnect::ids as wc;
    use yw_engine::cmd::{Cmd, Press, WcPress};
    use yw_engine::form::{ImageInput, PressInput};
    use yw_engine::wallet::app_walletconnect::text as t;
    let (mut app, dir) = unlocked_app("wc-file", false);
    "0123456789abcdef0123456789abcdef".clone_into(&mut app.settings.walletconnect_project);
    app.screen = Screen::Sites;
    let lang = app.settings.language;
    let shown = |text: yw_core::lang::Text| Some(text.get(lang).to_owned());
    let refused = yw_core::walletconnect::parse_pairing_uri("wc:not-a-link")
        .err()
        .unwrap()
        .message(lang)
        .to_owned();
    let write = |name: &str, bytes: &[u8]| {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path.display().to_string()
    };
    let link = write("link.bmp", &qr_bmp("wc:not-a-link"));
    let other = write("other.bmp", &qr_bmp("hello"));
    let blank = write("blank.bmp", &qr_bmp(""));
    let broken = write("broken.png", b"\x89PNG\r\n\x1a\nbroken");
    let missing = dir.join("missing.png").display().to_string();
    let quoted = format!("\"{link}\"");
    for (path, notice) in [
        ("  ", shown(t::FILE_EMPTY)),
        (missing.as_str(), shown(t::FILE_KIND)),
        (broken.as_str(), shown(t::FILE_OPEN)),
        (blank.as_str(), shown(t::QR_NOT_FOUND)),
        (other.as_str(), shown(t::QR_NOT_WC)),
        (quoted.as_str(), Some(refused.clone())),
    ] {
        app.wc.notice = None;
        // (2026-11-24, S5-6: typed with its `EN_CHANGE`, as the window sends it; a press no
        // longer reads the edits.)
        app.controls.type_text(wc::FILE_EDIT, path);
        app.on_edit_notify(wc::FILE_EDIT);
        app.on_command(wc::FILE_QR);
        assert_eq!(app.wc.notice, notice, "{path}");
        assert_eq!(app.wc.file_text, path);
    }
    #[cfg(debug_assertions)]
    assert_eq!(app.cred_misses(), 0);
    let press = |app: &mut App, image: Option<ImageInput>| {
        app.wc.notice = None;
        let input = PressInput::default();
        app.dispatch(Cmd::Press {
            press: Press::Wc(WcPress::FileQr),
            input: match image {
                Some(image) => input.with_image(image),
                None => input,
            },
        });
        app.wc.notice.clone()
    };
    assert_eq!(
        press(&mut app, Some(ImageInput::NoPath)),
        shown(t::FILE_EMPTY)
    );
    assert_eq!(
        press(&mut app, Some(ImageInput::Refused)),
        shown(t::FILE_KIND)
    );
    assert_eq!(
        press(&mut app, Some(ImageInput::Unreadable)),
        shown(t::FILE_OPEN)
    );
    let no_code = ImageInput::Pixels {
        width: 2,
        height: 2,
        pixels: Zeroizing::new(vec![255; 16]),
    };
    assert_eq!(press(&mut app, Some(no_code)), shown(t::QR_NOT_FOUND));
    #[cfg(debug_assertions)]
    assert_eq!(app.cred_misses(), 0);
    // A press that captured no image reads nothing; debug builds count the miss.
    assert_eq!(press(&mut app, None), None);
    #[cfg(debug_assertions)]
    assert_eq!(app.cred_misses(), 1);
    let _ = std::fs::remove_dir_all(dir);
}

/// A 24-bit bottom-up BMP of `text` as a QR code (ECC medium, 4 px modules, 4-module quiet zone,
/// black on white); an empty `text` gives a white picture of the same size as one for "".
fn qr_bmp(text: &str) -> Vec<u8> {
    // 2026-11-24 (S5-2): the engine's encoder (the same `qrcodegen` call, ECC Medium); yw-app no
    // longer names `qrcodegen`.
    let code = yw_engine::screen::qr::encode(text).unwrap();
    let modules = code.size() + 8;
    let width = usize::try_from(modules * 4).unwrap();
    let row = (width * 3).div_ceil(4) * 4;
    let data = row * width;
    let mut file = Vec::with_capacity(54 + data);
    file.extend_from_slice(b"BM");
    file.extend_from_slice(&u32::try_from(54 + data).unwrap().to_le_bytes());
    file.extend_from_slice(&[0; 4]);
    file.extend_from_slice(&54_u32.to_le_bytes());
    file.extend_from_slice(&40_u32.to_le_bytes());
    file.extend_from_slice(&i32::try_from(width).unwrap().to_le_bytes());
    file.extend_from_slice(&i32::try_from(width).unwrap().to_le_bytes());
    file.extend_from_slice(&1_u16.to_le_bytes());
    file.extend_from_slice(&24_u16.to_le_bytes());
    file.extend_from_slice(&[0; 24]);
    for y in (0..width).rev() {
        let my = i32::try_from(y / 4).unwrap() - 4;
        let start = file.len();
        for x in 0..width {
            let mx = i32::try_from(x / 4).unwrap() - 4;
            let dark = !text.is_empty() && code.module(mx, my);
            let value = if dark { 0 } else { 255 };
            file.extend_from_slice(&[value; 3]);
        }
        file.resize(start + row, 0);
    }
    file
}

/// Review 2026-11-07 (10-31 D3): a wallet's only account is not listed a second time with the
/// same address and balance under `내 계정`; with two accounts the drop-down (2026-11-11) names
/// them and opens to list both, the address staying the hero card's. 2026-11-12: the path too
/// is the hero card's only, and the words' first account has no `숨기기` (it cannot be hidden).
#[test]
fn single_account_row_does_not_repeat_the_hero_card() {
    let (mut app, dir) = unlocked_app("single-account", false);
    let paths = |items: &[Item]| {
        texts(items)
            .iter()
            .filter(|text| text.contains("m/44'"))
            .count()
    };
    // How often an account address is drawn (token contracts are other lines): a grouped
    // `Mono`, the account card's own-address copy line (2026-11-11).
    let shown = |items: &[Item], address: &str| {
        items
            .iter()
            .filter(|item| match item {
                Item::Mono(text) => text.replace(' ', "").eq_ignore_ascii_case(address),
                Item::CopyLine { value, .. } => value
                    .value_text()
                    .is_some_and(|text| text.eq_ignore_ascii_case(address)),
                _ => false,
            })
            .count()
    };
    let evm = "0x9858effd232b4033e47d90003d41ec34ecaeda94";
    let sol = yw_core::sol::SolAddress::from_bytes([7; 32]).to_base58();
    for (tab, address, hide) in [
        (Tab::Evm, evm, ids::HIDE),
        (Tab::Sol, sol.as_str(), crate::ui::screens_sol::ids::HIDE),
    ] {
        app.meta.as_mut().unwrap().prefs.tab = tab;
        let items = app.items();
        assert_eq!(shown(&items, address), 1, "{tab:?}: the hero card's only");
        assert_eq!(paths(&items), 1, "{tab:?}: the hero card's only");
        assert!(ctl(&items, hide).is_none(), "{tab:?}");
    }
    app.meta.as_mut().unwrap().prefs.tab = Tab::Evm;
    app.meta
        .as_mut()
        .unwrap()
        .evm_accounts
        .push(yw_engine::meta::Account {
            index: 1,
            label: "계정 2".to_owned(),
            address: "0x2222222222222222222222222222222222222222".to_owned(),
            hidden: false,
        });
    let items = app.items();
    assert_eq!(shown(&items, evm), 1, "the hero card's only");
    assert_eq!(paths(&items), 1, "the hero card's only");
    let picker = crate::ui::screens_links::ids::PICKER_EVM;
    let button = controls(&items)
        .into_iter()
        .find(|ctl| ctl.id == picker)
        .unwrap();
    assert_eq!(
        button.face,
        Some(crate::ui::main_window::Face::Entry(Some(
            crate::ui::main_window::GLYPH_DOWN
        )))
    );
    assert!(
        !controls(&items)
            .iter()
            .any(|ctl| ctl.text.contains("계정 2"))
    );
    app.on_command(picker);
    let open = controls(&app.items());
    let entries: Vec<&Ctl> = open
        .iter()
        .filter(|ctl| {
            (crate::ui::screens::ids::ACCOUNT_BASE..crate::ui::screens::ids::ACCOUNT_BASE + 2)
                .contains(&ctl.id)
        })
        .collect();
    assert_eq!(entries.len(), 2, "both accounts listed");
    assert!(entries[1].text.starts_with("계정 2"), "{}", entries[1].text);
    assert_eq!(entries[0].checked, Some(true), "the selected one marked");
    // A choice selects that account and closes the list.
    app.on_command(crate::ui::screens::ids::ACCOUNT_BASE + 1);
    assert_eq!(app.account_menu, None);
    let _ = std::fs::remove_dir_all(dir);
}

/// 2026-11-12: one drop-down is open at a time; Esc closes it before anything else; any other
/// command closes it and still runs; another screen closes it. Esc also presses a screen's own
/// `취소`, but never S20's once its new words were shown.
#[test]
fn drop_downs_close_on_escape_and_other_commands() {
    use crate::ui::screens_evm::ids::NETWORK_PICKER;
    let (mut app, dir) = unlocked_app("picker-close", false);
    let picker = crate::ui::screens_links::ids::PICKER_EVM;
    let open = |app: &App| {
        (
            app.evm.network_picker,
            app.account_menu.map(crate::ui::cmd_table::id_of),
        )
    };
    app.on_command(NETWORK_PICKER);
    assert_eq!(open(&app), (true, None));
    app.on_command(picker);
    assert_eq!(open(&app), (false, Some(picker)));
    app.on_command(NETWORK_PICKER);
    assert_eq!(open(&app), (true, None));
    // Another command closes the list and still runs.
    app.on_command(ids::RENAME);
    assert_eq!(open(&app), (false, None));
    assert!(app.rename.is_some());
    // Esc: the list first, the inline edit on the next press.
    app.on_command(picker);
    app.on_command(super::IDCANCEL);
    assert_eq!(open(&app), (false, None));
    assert!(app.rename.is_some(), "only the list closed");
    app.on_command(super::IDCANCEL);
    assert_eq!(app.rename, None);
    app.on_command(picker);
    app.set_screen(Screen::Locked);
    assert_eq!(open(&app), (false, None));
    // A screen's own `취소`.
    app.set_screen(Screen::CreateIntro);
    app.on_command(super::IDCANCEL);
    assert_eq!(app.screen, Screen::FirstRun);
    app.set_screen(Screen::YubiKeyWalletIntro);
    app.yk_words = yw_engine::wallet::app_yubikey::YkWords::Shown;
    app.on_command(super::IDCANCEL);
    assert_eq!(app.screen, Screen::YubiKeyWalletIntro, "shown words stay");
    app.yk_words = yw_engine::wallet::app_yubikey::YkWords::None;
    app.on_command(super::IDCANCEL);
    assert_eq!(app.screen, Screen::FirstRun);
    let _ = std::fs::remove_dir_all(dir);
}

/// 2026-11-12: Enter presses the focused enabled button, and in an edit the one primary action
/// of its form when that is shown enabled; a disabled button, a check box, an edit without such
/// an action and no focus stay ignored.
#[test]
fn enter_presses_the_focused_button_or_the_form_primary() {
    use crate::ui::screens_evm::ids as evm;
    let (mut app, dir) = unlocked_app("enter-key", false);
    let rename = Ctl::button(ids::RENAME, "이름 바꾸기");
    app.enter_on(None);
    app.enter_on(Some(&rename.clone().enabled(false)));
    app.enter_on(Some(&Ctl::check(ids::RENAME, "", false)));
    assert_eq!(app.rename, None);
    app.enter_on(Some(&rename));
    assert!(app.rename.is_some());
    // In the name edit: `저장`.
    // (2026-11-24, S5-6: typed with its `EN_CHANGE`, as the window sends it; a press no
    // longer reads the edits.)
    let edit = ctl(&app.items(), ids::RENAME_EDIT).unwrap();
    app.controls.type_text(ids::RENAME_EDIT, "새 이름");
    app.on_edit_notify(ids::RENAME_EDIT);
    app.enter_on(Some(&edit));
    assert_eq!(app.rename, None);
    assert_eq!(app.meta.as_ref().unwrap().evm_accounts[0].label, "새 이름");
    // The send form: `검토`, pressed only while it is enabled (an empty form's is not).
    assert_eq!(
        super::enter_primary(evm::SEND_AMOUNT_EDIT),
        Some(evm::SEND_REVIEW)
    );
    app.set_screen(Screen::Send);
    let items = app.items();
    assert_eq!(
        ctl(&items, evm::SEND_REVIEW).map(|ctl| ctl.enabled),
        Some(false)
    );
    app.enter_on(ctl(&items, evm::SEND_TO_EDIT).as_ref());
    assert_eq!(app.screen, Screen::Send);
    assert!(app.evm.queue.is_empty());
    // Two candidate buttons, a typed confirmation: no action.
    assert_eq!(super::enter_primary(ids::QN_TOKEN_EDIT), None);
    assert_eq!(
        super::enter_primary(crate::ui::screens_reset::ids::RESET_PHRASE),
        None
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// 2026-11-12: a failed balance read is said once — the network card's band (short name and
/// code, `RPC 테스트`·`RPC 설정`); the status line does not repeat the code, and the earlier
/// balance stays, dimmed, with where it is from instead of "잔액을 읽지 못했습니다".
#[test]
fn rpc_failure_is_said_once() {
    use yw_engine::errors::ErrorCode;
    use yw_engine::network::NetworkId;
    use yw_engine::testkit::screen::core::T_BALANCE_FAILED;
    let (mut app, dir) = unlocked_app("rpc-once", false);
    let chain = app.settings.evm_chain_id;
    let url = yw_platform::http::HttpsUrl::parse("https://rpc.example.test/").unwrap();
    app.apikeys.set_rpc(NetworkId::Eip155(chain), &url);
    let address = parse_address("0x9858effd232b4033e47d90003d41ec34ecaeda94").unwrap();
    app.evm.balances.insert(
        chain,
        BalanceState {
            snapshot: Some(BalanceSnapshot {
                block: 7,
                native: vec![(address, U256::from_u64(5))],
                tokens: Vec::new(),
                token_owner: address,
            }),
            error: Some(ErrorCode::Rpc003),
            ..BalanceState::default()
        },
    );
    let items = app.items();
    let said: Vec<String> = texts(&items)
        .into_iter()
        .filter(|text| text.contains("E-RPC-003") || text.contains("인증 거부"))
        .collect();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].starts_with("RPC 인증 거부 (E-RPC-003)"), "{said:?}");
    assert!(
        items
            .iter()
            .any(|item| matches!(item, Item::DisplayMuted(_)))
    );
    assert!(has_text(&items, "블록 7 기준 · 갱신 실패"));
    assert!(!has_text(&items, T_BALANCE_FAILED.ko));
    assert_eq!(ctl(&items, ids::EVM_RPC_TEST).unwrap().text, "RPC 테스트");
    assert_eq!(ctl(&items, ids::EVM_RPC_ROW).unwrap().text, "RPC 설정");
    let _ = std::fs::remove_dir_all(dir);
}

/// Review 2026-11-07 F5: a notice keeps its own tone (a pinned genesis is information, not a red
/// error band); errors stay red; `알림 닫기` clears both.
#[test]
fn notice_banners_keep_their_tone() {
    let (mut app, dir) = unlocked_app("notice-tone", false);
    app.notice("고정했습니다".to_owned(), Tone::Info);
    app.error_banner(yw_engine::errors::ErrorCode::App002);
    let tones: Vec<Tone> = app
        .items()
        .iter()
        .filter_map(|item| match item {
            Item::Banner(_, tone) => Some(*tone),
            _ => None,
        })
        .collect();
    assert!(tones.contains(&Tone::Info));
    assert!(tones.contains(&Tone::Danger));
    app.on_command(crate::ui::screens::ids::DISMISS_BANNERS);
    assert!(app.banners.is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

/// Review 2026-11-07 F6: a missing Zcash URL is the network card's status line with
/// `RPC 설정하기`, not also a red E-KEY-005 band; other Zcash errors still show as a band.
#[test]
fn zcash_missing_endpoint_is_one_line_with_the_next_step() {
    let (mut app, dir) = unlocked_app("zec-endpoint", false);
    app.meta.as_mut().unwrap().prefs.tab = Tab::Zec;
    app.settings.zcash.enabled = true;
    let missing = yw_engine::errors::ErrorCode::Key005.text_in(yw_core::lang::Lang::Ko);
    app.zec.error = Some(missing.clone());
    let items = app.items();
    assert!(!texts(&items).contains(&missing));
    assert!(ctl(&items, ids::ZEC_RPC_OPEN).is_some());
    app.zec.error = Some("진행 중인 Zcash 거래가 있어 끌 수 없습니다.".to_owned());
    assert!(has_text(&app.items(), "진행 중인 Zcash 거래가 있어"));
    let _ = std::fs::remove_dir_all(dir);
}

/// Review 2026-11-10 (usability): what `검토` ends with on the Zcash tab is said in the 보내기
/// card right above the button — the tab's own band is several cards higher, out of the
/// default window's view — and the same text is not also the top band; a codeless failure
/// band is not stacked again.
#[test]
fn zcash_review_result_is_drawn_next_to_the_button() {
    use crate::ui::screens_zec::ids as zec;
    let (mut app, dir) = unlocked_app("zec-review-line", false);
    app.meta.as_mut().unwrap().prefs.tab = Tab::Zec;
    app.settings.zcash.enabled = true;
    app.settings.zcash.network = yw_core::zec::ZecNetwork::Testnet;
    app.meta
        .as_mut()
        .unwrap()
        .zcash
        .set(yw_core::zec::ZecAccount {
            network: yw_core::zec::ZecNetwork::Testnet,
            source: yw_core::zec::ZecKeySource::DEFAULT,
            pubkey: yw_core::hex::decode_array::<33>(
                "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            )
            .unwrap(),
        });
    // No `zcash:testnet` URL: `검토`'s node check cannot start, and says so by the button.
    app.on_command(zec::SEND_REVIEW);
    let missing = yw_engine::errors::ErrorCode::Key005.text_in(yw_core::lang::Lang::Ko);
    assert_eq!(app.zec.send_error.as_deref(), Some(missing.as_str()));
    assert_eq!(app.zec.send_info, None);
    let line_above_review = |items: &[Item]| {
        let review = items
            .iter()
            .position(|item| {
                matches!(item, Item::Row(ctls) if ctls.iter().any(|ctl| ctl.id == zec::SEND_REVIEW))
            })
            .unwrap();
        items.get(review - 1).cloned()
    };
    let items = app.items();
    assert_eq!(
        line_above_review(&items),
        Some(Item::Banner(missing.clone(), Tone::Danger))
    );
    // The same text as the tab's error is drawn once, next to the button.
    let refused = "보낼 금액(ZEC)을 올바르게 입력하세요.".to_owned();
    app.zec.error = Some(refused.clone());
    app.zec.send_error = Some(refused.clone());
    let items = app.items();
    assert_eq!(
        line_above_review(&items),
        Some(Item::Banner(refused.clone(), Tone::Danger))
    );
    assert_eq!(
        texts(&items)
            .iter()
            .filter(|text| **text == refused)
            .count(),
        1
    );
    app.banner(None, "서명 실패".to_owned());
    app.banner(None, "서명 실패".to_owned());
    assert_eq!(
        app.banners
            .iter()
            .filter(|banner| banner.text == "서명 실패")
            .count(),
        1
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// Review 2026-11-07 F3, cut down 2026-11-12: under the tabs a section says only what lives
/// elsewhere — no list of its own cards.
#[test]
fn settings_sections_point_elsewhere_without_listing_their_cards() {
    use yw_engine::screen::SettingsSection;
    let (mut app, dir) = unlocked_app("settings-map", false);
    for section in [
        SettingsSection::Security,
        SettingsSection::Network,
        SettingsSection::Chains,
        SettingsSection::Solana,
        SettingsSection::Bitcoin,
        SettingsSection::Ai,
        SettingsSection::YubiKey,
        SettingsSection::Other,
    ] {
        app.screen = Screen::Settings(section);
        let items = app.items();
        assert!(!has_text(&items, "이 구역"), "{section:?}");
        if let Some(elsewhere) =
            yw_engine::testkit::screen::core::settings_elsewhere(yw_core::lang::Lang::Ko, section)
        {
            assert!(has_text(&items, elsewhere), "{section:?}");
        }
        unique_ids(&items);
    }
    let _ = std::fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------- token rows (spec/04 §2.6)

const SCAM: &str = "0x1111111111111111111111111111111111111111";
const GOOD: &str = "0x2222222222222222222222222222222222222222";

/// An unlocked wallet on Sepolia with two user tokens (`SCAM`, `GOOD`) after the registry ones.
fn token_app(tag: &str) -> (App, PathBuf) {
    let (mut app, dir) = unlocked_app(tag, false);
    let meta = app.meta.as_mut().unwrap();
    for (address, label) in [(SCAM, "SCAM"), (GOOD, "GOOD")] {
        meta.add_token(
            "eip155:11155111",
            &yw_engine::meta::TokenEntry {
                address: address.to_owned(),
                label: label.to_owned(),
                decimals: 18,
            },
        )
        .unwrap();
    }
    (app, dir)
}

/// The EVM token card's visible rows (2026-11-11 list rows): `{symbol}`, or `{symbol} ({note})`
/// for a token with a name note (`SCAM (사용자 추가)`).
fn shown_tokens(items: &[Item]) -> Vec<String> {
    items
        .iter()
        .filter_map(|item| match item {
            Item::ListRow {
                title,
                note,
                dim: false,
                ..
            } => Some(if note.is_empty() {
                title.clone()
            } else {
                format!("{title} ({note})")
            }),
            _ => None,
        })
        .collect()
}

fn ctl(items: &[Item], id: u16) -> Option<Ctl> {
    controls(items).into_iter().find(|ctl| ctl.id == id)
}

/// 2026-11-12: a copy is answered at its control for about 1.5 s — no band at the top and the
/// same controls (none is created again); the main timer takes the mark away, and so does
/// leaving the screen (S12's `주소 복사` has the account card's id).
#[test]
fn copy_is_answered_at_its_control_and_expires() {
    use crate::ui::main_window::Face;
    use crate::ui::screens_evm::ids::COPY_ADDRESS;
    use yw_engine::screen::model::T_COPIED_ADDRESS;
    use yw_engine::wallet::app_evm::Copied;
    let (mut app, dir) = unlocked_app("copied-mark", false);
    app.meta.as_mut().unwrap().prefs.tab = Tab::Evm;
    let face = |app: &App| ctl(&app.items(), COPY_ADDRESS).and_then(|ctl| ctl.face);
    let ids = |app: &App| -> Vec<u16> { controls(&app.items()).iter().map(|ctl| ctl.id).collect() };
    let plain = ids(&app);
    assert!(matches!(face(&app), Some(Face::Value(_))));
    // The press is kept for the copy it makes (headless: no clipboard, so no mark).
    app.on_command(COPY_ADDRESS);
    let anchor = crate::ui::cmd_table::press_of(COPY_ADDRESS, &app.controls).unwrap();
    assert_eq!((app.last_press(), app.copied), (anchor, None));
    let copied = Copied {
        anchor,
        until_ms: 1_000,
        address: true,
    };
    app.copied = Some(copied);
    assert!(matches!(
        face(&app),
        Some(Face::Copied(_, note)) if note == T_COPIED_ADDRESS.ko
    ));
    assert_eq!(ids(&app), plain);
    assert_eq!(app.info, None);
    assert!(!has_text(&app.items(), "알림 닫기"));
    app.copied_tick(999);
    assert_eq!(app.copied, Some(copied));
    app.copied_tick(1_000);
    assert_eq!(app.copied, None);
    assert!(matches!(face(&app), Some(Face::Value(_))));
    // Any other command takes the mark away (it may change the value behind the control).
    app.copied = Some(copied);
    app.on_command(crate::ui::screens_evm::ids::REFRESH);
    assert_eq!(app.copied, None);
    // S12: the same copy line (the grouped address), marked the same way.
    app.copied = Some(copied);
    app.set_screen(Screen::Receive);
    assert_eq!(app.copied, None);
    app.copied = Some(copied);
    assert!(matches!(
        face(&app),
        Some(Face::Copied(_, note)) if note == T_COPIED_ADDRESS.ko
    ));
    let _ = std::fs::remove_dir_all(dir);
}

/// S3 D3 (table test (7)): an id that is no press (an edit's, S22's painted hold area, one in
/// no block) only becomes the last command id and clears the copy mark, as every id did first
/// before S3; the screen, the bands and the last press stay. 2026-11-20 (S4 P6): the last command
/// id is gone (the last press is the last command), so such an id only clears the copy mark.
#[test]
fn an_id_that_is_no_press_only_clears_the_copy_mark() {
    use crate::ui::screens_evm::ids::COPY_ADDRESS;
    use yw_engine::wallet::app_evm::Copied;
    let (mut app, dir) = unlocked_app("no-press", false);
    app.on_command(COPY_ADDRESS);
    let last = app.last_press();
    let before = (
        format!("{:?}", app.items()),
        format!("{:?}", app.screen),
        app.info.clone(),
        app.banners.len(),
    );
    for id in [
        ids::RENAME_EDIT,
        ids::QN_TOKEN_EDIT,
        crate::ui::screens_reset::ids::RESET_HOLD,
        60_000,
    ] {
        assert_eq!(crate::ui::cmd_table::press_of(id, &app.controls), None);
        app.copied = Some(Copied {
            anchor: last,
            until_ms: u64::MAX,
            address: true,
        });
        app.on_command(id);
        assert_eq!(app.copied, None);
        assert_eq!(app.last_press(), last);
        let after = (
            format!("{:?}", app.items()),
            format!("{:?}", app.screen),
            app.info.clone(),
            app.banners.len(),
        );
        assert!(after == before, "{id}");
    }
    #[cfg(debug_assertions)]
    assert_eq!(app.cred_misses(), 0);
    let _ = std::fs::remove_dir_all(dir);
}

/// S3 D3: `Wallet::on_field_edit` (`App::on_field_edit` before 2026-11-22 S4c W15) routes each field by `match` to the one family handler that
/// claims it (before, the handlers were asked in turn); no field is claimed by two handlers,
/// and the fields read only at their `저장` are claimed by none.
#[test]
fn edits_route_to_the_one_handler_that_claims_them() {
    use super::Wallet;
    use yw_engine::form::EditField;
    type Handler = fn(&mut Wallet, EditField, &str) -> bool;
    let handlers: [(&str, Handler); 12] = [
        ("wc", Wallet::on_wc_edit),
        ("reset", Wallet::on_reset_edit),
        ("book", Wallet::on_book_edit),
        ("mn", Wallet::on_mn_edit),
        ("hc", Wallet::on_hc_edit),
        ("zec", Wallet::on_zec_edit),
        ("sol", Wallet::on_sol_edit),
        ("btc", Wallet::on_btc_edit),
        ("evm", Wallet::on_evm_edit),
        ("yk", Wallet::on_yk_edit),
        ("explorer", Wallet::on_explorer_edit),
        ("llm", Wallet::on_llm_edit),
    ];
    let (mut app, dir) = unlocked_app("edit-route", false);
    let mut unclaimed = Vec::new();
    for field in EditField::ALL {
        let claimed: Vec<&str> = handlers
            .iter()
            .filter(|(_, handler)| handler(&mut app, field, ""))
            .map(|(name, _)| *name)
            .collect();
        assert!(claimed.len() <= 1, "{field:?}: {claimed:?}");
        assert_eq!(
            app.on_field_edit(field, ""),
            !claimed.is_empty(),
            "{field:?}"
        );
        if claimed.is_empty() {
            unclaimed.push(field);
        }
    }
    assert_eq!(
        unclaimed,
        [
            EditField::CoreRename,
            EditField::CoreAutoLock,
            EditField::BtcRename,
            EditField::MnRename,
            EditField::SolFeeCap,
            EditField::SolCuPrice,
            EditField::SolRename,
            EditField::YkCardName,
        ]
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// 2026-11-18 (S3 B4): a copy's result (`Cmd::CopyDone`) marks the control in its `CopyMark`,
/// not the one pressed last — on Android the result may arrive after another press. A failure
/// is the E-SEC-002 band, and a later success takes that band away.
#[test]
fn a_late_copy_result_marks_the_control_of_its_mark() {
    use crate::ui::cmd_table::press_of;
    use crate::ui::screens_evm::ids::{COPY_ADDRESS, REFRESH};
    use yw_engine::cmd::{Cmd, CopyMark};
    use yw_engine::errors::ErrorCode;
    use yw_engine::wallet::app_evm::Copied;
    let (mut app, dir) = unlocked_app("copy-late", false);
    // Headless: the copy emits its effect (logged) and nothing answers it.
    app.on_command(COPY_ADDRESS);
    assert_eq!(
        Some(app.last_press()),
        press_of(COPY_ADDRESS, &app.controls)
    );
    assert_eq!(app.copied, None);
    let mark = CopyMark {
        anchor: app.last_press(),
        address: true,
        band: None,
    };
    app.on_command(REFRESH);
    assert_eq!(Some(app.last_press()), press_of(REFRESH, &app.controls));
    let failed = ErrorCode::Sec002.text_in(app.settings.language);
    app.dispatch(Cmd::CopyDone { ok: false, mark });
    assert_eq!(
        (app.copied, app.info.as_deref()),
        (None, Some(failed.as_str()))
    );
    app.dispatch(Cmd::CopyDone { ok: true, mark });
    assert!(matches!(
        app.copied,
        Some(Copied {
            anchor,
            address: true,
            ..
        }) if Some(anchor) == press_of(COPY_ADDRESS, &app.controls)
    ));
    assert_eq!(app.info, None);
    assert_eq!(Some(app.last_press()), press_of(REFRESH, &app.controls));
    let _ = std::fs::remove_dir_all(dir);
}

/// 2026-11-20 (S4 P6): the three setup-step copies (S23 `경로 복사`·`주소 복사`, the
/// `WalletConnect` panel's `주소 복사`) carry their instruction band in the copy's `CopyMark`, and
/// the result sets it (`Wallet::copy_done`) — the handlers no longer read the result right after the
/// copy (`copied.take()`). With the copy answered inside the press (the Windows executor; here the
/// test answer `TEST_COPY_ANSWER`, no clipboard), the shell-call log, the band and the mark are
/// those recorded from the code before P6 (the same test run on `ce857e6`): success → the band
/// and no mark, two layouts each; failure → E-SEC-002, one layout for S23's (the
/// `WalletConnect` press lays out at its end); unanswered (headless) → nothing changes. A result
/// that arrives after another press still sets its band and marks nothing (Android).
#[test]
fn setup_copies_answer_with_the_band_in_their_mark() {
    use crate::app_effects::TEST_COPY_ANSWER;
    use crate::ui::screens_reset::ids::{EXT_COPY_PATH, EXT_COPY_URL};
    use crate::ui::screens_walletconnect::ids::REOWN_COPY;
    use yw_engine::cmd::{Cmd, CopyBand, CopyMark, ExtPress, Press};
    use yw_engine::errors::ErrorCode;
    let (mut app, dir) = unlocked_app("copy-band", false);
    // A stand-in folder for `경로 복사` (never read: only its text is copied).
    crate::app_extension::TOUR_EXTENSION_DIR
        .with(|kept| *kept.borrow_mut() = Some(dir.join("extension")));
    let path = yw_engine::wallet::app_evm::text::PATH_COPIED.ko;
    let url = yw_engine::wallet::app_evm::text::URL_COPIED.ko;
    let reown = yw_engine::wallet::app_evm::text::REOWN_COPIED.ko;
    let failed = ErrorCode::Sec002.text_in(app.settings.language);
    let copy_path = "copy len=<path> address=false";
    let copy_url = "copy len=19 address=false";
    let copy_reown = "copy len=27 address=false";
    let cases: [(Option<bool>, u16, &[&str], &str); 9] = [
        (None, EXT_COPY_PATH, &[copy_path, "refresh"], "before"),
        (None, EXT_COPY_URL, &[copy_url, "refresh"], "before"),
        (
            None,
            REOWN_COPY,
            &[copy_reown, "refresh", "refresh"],
            "before",
        ),
        (
            Some(true),
            EXT_COPY_PATH,
            &[copy_path, "refresh", "refresh"],
            path,
        ),
        (
            Some(true),
            EXT_COPY_URL,
            &[copy_url, "refresh", "refresh"],
            url,
        ),
        (
            Some(true),
            REOWN_COPY,
            &[copy_reown, "refresh", "refresh"],
            reown,
        ),
        (Some(false), EXT_COPY_PATH, &[copy_path, "refresh"], &failed),
        (Some(false), EXT_COPY_URL, &[copy_url, "refresh"], &failed),
        (
            Some(false),
            REOWN_COPY,
            &[copy_reown, "refresh", "refresh"],
            &failed,
        ),
    ];
    for (answer, id, log, info) in cases {
        app.info = Some("before".to_owned());
        let _ = app.controls.take_shell_log();
        TEST_COPY_ANSWER.with(|kept| kept.set(answer));
        app.on_command(id);
        TEST_COPY_ANSWER.with(|kept| kept.set(None));
        assert_eq!(app.controls.take_shell_log(), log, "{answer:?} {id}");
        assert_eq!(app.info.as_deref(), Some(info), "{answer:?} {id}");
        assert_eq!(app.copied, None, "{answer:?} {id}");
    }
    // A late result: its own band, no mark at whatever was pressed since.
    let mark = CopyMark {
        anchor: Press::Ext(ExtPress::CopyUrl),
        address: false,
        band: Some(CopyBand::ExtensionsUrl),
    };
    app.on_command(crate::ui::screens_evm::ids::REFRESH);
    app.info = None;
    let _ = app.controls.take_shell_log();
    app.dispatch(Cmd::CopyDone { ok: true, mark });
    assert_eq!(app.controls.take_shell_log(), ["refresh"]);
    assert_eq!((app.info.as_deref(), app.copied), (Some(url), None));
    app.dispatch(Cmd::CopyDone { ok: false, mark });
    assert_eq!(app.controls.take_shell_log(), Vec::<String>::new());
    assert_eq!(
        (app.info.as_deref(), app.copied),
        (Some(failed.as_str()), None)
    );
    crate::app_extension::TOUR_EXTENSION_DIR.with(|kept| *kept.borrow_mut() = None);
    let _ = std::fs::remove_dir_all(dir);
}

/// 2026-11-20 (S4 P6 review): a setup step's band result that arrives after another copy's mark
/// (Android) sets its band and keeps that newer mark (the first P6 version erased it), and a late
/// `ReownAddress` band lays nothing out — it waits for the next layout, as a late mark or failure
/// does; S23's bands lay out (spec/15 §11.4 S4, spec/04 §2.6).
#[test]
fn a_late_band_result_keeps_a_newer_mark() {
    use crate::app_effects::TEST_COPY_ANSWER;
    use crate::ui::cmd_table::press_of;
    use crate::ui::screens_evm::ids::COPY_ADDRESS;
    use yw_engine::cmd::{Cmd, CopyBand, CopyMark, ExtPress, Press, WcPress};
    use yw_engine::wallet::app_evm::Copied;
    let (mut app, dir) = unlocked_app("copy-band-late", false);
    TEST_COPY_ANSWER.with(|kept| kept.set(Some(true)));
    app.on_command(COPY_ADDRESS);
    TEST_COPY_ANSWER.with(|kept| kept.set(None));
    let live = app.copied;
    assert!(matches!(
        live,
        Some(Copied {
            anchor,
            address: true,
            ..
        }) if Some(anchor) == press_of(COPY_ADDRESS, &app.controls)
    ));
    let url = yw_engine::wallet::app_evm::text::URL_COPIED.ko;
    let reown = yw_engine::wallet::app_evm::text::REOWN_COPIED.ko;
    let _ = app.controls.take_shell_log();
    app.dispatch(Cmd::CopyDone {
        ok: true,
        mark: CopyMark {
            anchor: Press::Ext(ExtPress::CopyUrl),
            address: false,
            band: Some(CopyBand::ExtensionsUrl),
        },
    });
    assert_eq!(app.controls.take_shell_log(), ["refresh"]);
    assert_eq!((app.info.as_deref(), app.copied), (Some(url), live));
    app.dispatch(Cmd::CopyDone {
        ok: true,
        mark: CopyMark {
            anchor: Press::Wc(WcPress::ReownCopy),
            address: false,
            band: Some(CopyBand::ReownAddress),
        },
    });
    assert_eq!(app.controls.take_shell_log(), Vec::<String>::new());
    assert_eq!((app.info.as_deref(), app.copied), (Some(reown), live));
    let _ = std::fs::remove_dir_all(dir);
}

/// 2026-11-20 (S4 P3): explorer links and the three folders open through `Effect::OpenUrl` and
/// `Effect::OpenFolder`. The executor starts the launcher (unit-test builds: a record, no process
/// — for folders too, which started `explorer.exe` in every build before) and answers in the same
/// borrow: `Cmd::Opened` gives the band (the page's host, or the failure), `Cmd::FolderMissing`
/// the `T_EXT_MISSING` band. A result carries its own target, so a late one names the host it was
/// opened for; a result launches nothing.
#[test]
fn links_and_folders_open_through_effects_answered_in_the_same_borrow() {
    use crate::app_extension::TOUR_EXTENSION_DIR;
    use crate::explorer_launcher::Launcher;
    use crate::ui::screens::ids::{OPEN_DATA_FOLDER, OPEN_LOG_FOLDER};
    use crate::ui::screens_reset::ids::EXT_OPEN_FOLDER;
    use yw_engine::cmd::{Cmd, LinkTarget};
    use yw_engine::explorer::ExplorerNet;
    use yw_engine::network::NetworkId;
    use yw_engine::wallet::app_explorer::text;
    use yw_engine::wallet::text::T_EXT_MISSING;
    const HASH: &str = "0x7a329aaf9f457ef8516d5a51631fe5a75e3c12d7d71b6a73a38ce42ad352de2d";
    let (mut app, dir) = unlocked_app("open-effects", false);
    let recorded = |app: &App| {
        match &app.launcher {
            Launcher::Record(opened) => Some(opened.clone()),
            Launcher::System => None,
        }
        .expect("a unit-test build never starts a process")
    };
    assert_eq!(recorded(&app), Vec::<String>::new());
    // The folders: the shell resolves the path; nothing comes back for one it opened.
    let extension = dir.join("extension");
    app.on_command(OPEN_DATA_FOLDER);
    app.on_command(OPEN_LOG_FOLDER);
    TOUR_EXTENSION_DIR.with(|slot| *slot.borrow_mut() = Some(extension.clone()));
    app.on_command(EXT_OPEN_FOLDER);
    TOUR_EXTENSION_DIR.with(|slot| *slot.borrow_mut() = None);
    assert_eq!(
        recorded(&app),
        [
            app.paths.data.display().to_string(),
            app.paths.logs.display().to_string(),
            extension.display().to_string(),
        ]
    );
    assert_eq!(app.info, None);
    // A link: the page is opened and its host named in the band, in the press's borrow.
    let url = app.explorer_tx_url(NetworkId::Eip155(1), HASH).unwrap();
    let host = yw_engine::explorer::url_host(&url).unwrap();
    app.open_explorer_tx(NetworkId::Eip155(1), HASH);
    // (2026-11-20, S4 P10b: the call is one entry; its effects apply when it drains.)
    app.drain();
    assert_eq!(recorded(&app).len(), 4);
    assert_eq!(recorded(&app).last(), Some(&url));
    let lang = app.settings.language;
    assert_eq!(
        app.info.as_deref(),
        Some(text::OPENED_HOST.fill(lang, [&host]).as_str())
    );
    // Late results (Android): each answers with what its own target says.
    app.dispatch(Cmd::Opened {
        ok: false,
        which: LinkTarget::Explorer {
            net: ExplorerNet::Evm(1),
            host: Some(host.clone()),
        },
    });
    assert_eq!(app.info.as_deref(), Some(text::EXPLORER_FAILED.get(lang)));
    app.dispatch(Cmd::Opened {
        ok: true,
        which: LinkTarget::Explorer {
            net: ExplorerNet::Evm(1),
            host: None,
        },
    });
    assert_eq!(app.info.as_deref(), Some(text::OPENED.get(lang)));
    app.dispatch(Cmd::FolderMissing);
    assert_eq!(app.info.as_deref(), Some(T_EXT_MISSING.get(lang)));
    assert_eq!(recorded(&app).len(), 4, "a result opens nothing");
    let _ = std::fs::remove_dir_all(dir);
}

/// 2026-11-18 (S3 B5): the form state follows the edits — a press reads them all first
/// (`Cmd::Form`), `EN_CHANGE` sets one (`Cmd::Edit`, cut to the field's cap) — and
/// `Wallet::form_text` gives what `controls.text` gives; the credential units captured with a press
/// are gone when it returns, and a masked edit never reaches the form state.
/// 2026-11-24 (spec/15 §11.4 S5-6): a press no longer reads the edits (`Cmd::Form` is gone): text
/// typed without its `EN_CHANGE` (which the window always sends) stays out of the form state, and
/// the shell's debug shadow read counts the difference until the `EN_CHANGE` comes.
#[test]
fn form_state_follows_the_edits_and_press_input_ends_with_the_press() {
    use crate::ui::screens::ids::{QN_TOKEN_EDIT, TPL_SAVE};
    use crate::ui::screens_llm::ids::{ENDPOINT_EDIT, MODEL_EDIT};
    use yw_engine::form::{CredField, EditField};
    let (mut app, dir) = unlocked_app("form-state", false);
    app.screen = Screen::Settings(yw_engine::screen::SettingsSection::Ai);
    assert_eq!(app.form_text(EditField::LlmModel), None);
    app.controls.type_text(MODEL_EDIT, &"m".repeat(200));
    app.on_edit_notify(MODEL_EDIT);
    let model = "m".repeat(EditField::LlmModel.cap());
    assert_eq!(
        app.form_text(EditField::LlmModel).as_deref(),
        Some(model.as_str())
    );
    // Typed without `EN_CHANGE` (the window would have sent one): before S5-6 the next press
    // read it; now nothing does, and the shadow read counts it.
    app.controls
        .type_text(ENDPOINT_EDIT, "https://llm.example.test/v1");
    assert_eq!(app.form.text(EditField::LlmEndpoint), None);
    app.controls.type_text(QN_TOKEN_EDIT, "token-shaped-0123");
    app.on_command(TPL_SAVE);
    assert_eq!(app.form_text(EditField::LlmEndpoint), None);
    #[cfg(debug_assertions)]
    {
        assert!(app.form_mismatch.get() > 0);
        assert!(
            app.controls
                .take_shell_log()
                .iter()
                .any(|line| line == "form.mismatch LlmEndpoint")
        );
        app.form_mismatch.set(0);
    }
    app.on_edit_notify(ENDPOINT_EDIT);
    assert_eq!(
        app.form_text(EditField::LlmEndpoint).as_deref(),
        Some("https://llm.example.test/v1")
    );
    assert!(app.take_press_cred(CredField::QnToken).is_empty());
    #[cfg(debug_assertions)]
    {
        // The take above had no entry outside a press: one miss, and nothing else differed
        // once the edit's `EN_CHANGE` came.
        assert_eq!((app.form_mismatch.get(), app.cred_misses()), (0, 1));
    }
    let shown = format!("{:?}", app.form);
    assert!(
        !shown.contains("example") && !shown.contains("token"),
        "{shown}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// 2026-11-18 (S3 C1–C3 review): a notified edit that does not exist (headless only) keeps a
/// converted family's draft (before C2/C3 `edit_chain` cleared it to "") and is counted, so it
/// does not pass a census silently. (S3 C4: `ClearField` has its executor arm now — it empties
/// the edit and reads it back into the form state; before C4 debug builds counted one as a
/// mismatch, which this test checked.) 2026-11-24 (spec/15 §11.4 S5-6): the clear is form state
/// when emitted (an empty text, as a field write is) and is resolved when the drain takes it: no
/// edit is drawn headless, so the field goes with the text the test typed (before, the shell read
/// the edit back, `Cmd::FieldShown`, and the field was there only from `Cmd::Form`).
#[test]
#[cfg(debug_assertions)]
fn missing_edit_notify_is_counted_and_clear_field_clears() {
    use crate::ui::screens_book::ids::ADDR_EDIT;
    use crate::ui::screens_llm::ids::MODEL_EDIT;
    use yw_engine::effect::Effect;
    use yw_engine::form::EditField;
    let (mut app, dir) = unlocked_app("form-missing-edit", false);
    app.screen = Screen::Settings(yw_engine::screen::SettingsSection::Ai);
    "draft-model".clone_into(&mut app.llm_ui.model_text);
    app.on_edit_notify(MODEL_EDIT);
    assert_eq!(app.llm_ui.model_text, "draft-model");
    assert_eq!(app.form_mismatch.get(), 1);
    let log = app.controls.take_shell_log();
    assert!(
        log.iter().any(|line| line == "form.mismatch LlmModel"),
        "{log:?}"
    );
    app.controls.type_text(ADDR_EDIT, "draft");
    app.on_edit_notify(ADDR_EDIT);
    assert_eq!(app.form.text(EditField::BookAddress), Some("draft"));
    let _ = app.controls.take_shell_log();
    app.emit(Effect::ClearField {
        field: EditField::BookAddress,
    });
    // 2026-11-20 (S4 P10b): queued until the entry drains. 2026-11-24 (S5-6): written first, as
    // an empty text (before, the field kept its text until the read-back).
    assert_eq!(app.form.text(EditField::BookAddress), Some(""));
    assert_eq!(app.outbox().len(), 1);
    app.drain();
    assert_eq!(app.form.text(EditField::BookAddress), None);
    assert_eq!(app.controls.text(ADDR_EDIT, 512), None);
    assert_eq!(app.form_mismatch.get(), 1);
    assert_eq!(
        app.controls.take_shell_log(),
        vec![format!("clear_text {ADDR_EDIT}")]
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// 2026-11-24 (spec/15 §11.4 S5-6 review, spec/04 §1.3, spec/01 §7.7): an edit's `EN_CHANGE` that
/// the main `Forward` dropped while the `App` was borrowed (noted here as the `Forward` notes it,
/// `note_dropped`; a real one needs a drawn main window, which `ControlSet::sync`'s
/// `WM_SETREDRAW` would show) is read again when the next drain has emptied the queue: the edit's
/// text goes to the wallet as `Cmd::Edit`, and the draft follows as for a notified change, with no
/// shadow-read difference. An edit that shows what the form state holds (the engine's own write,
/// whose `EN_CHANGE` always comes inside the borrow) sends nothing, nor does an edit that is gone
/// (not counted, unlike an `on_edit_notify` of one) or a masked credential edit (never read), and
/// a note is used once.
#[test]
#[cfg(debug_assertions)]
fn an_edit_change_dropped_in_a_borrow_reaches_the_wallet() {
    use crate::ui::screens_book::ids::ADDR_EDIT;
    use crate::ui::screens_llm::ids::{KEY_EDIT, MODEL_EDIT};
    use yw_engine::form::EditField;
    let dropped = |id: u16| {
        super::note_dropped(
            super::Target::Main,
            &yw_win::ui::Msg::Command {
                id,
                code: super::EN_CHANGE,
            },
        );
    };
    let (mut app, dir) = unlocked_app("form-dropped-edit", false);
    app.screen = Screen::Settings(yw_engine::screen::SettingsSection::Ai);
    "draft-model".clone_into(&mut app.llm_ui.model_text);
    // Only the main window's `EN_CHANGE` is noted: a secret window's or another code is not.
    super::note_dropped(
        super::Target::Secret(1),
        &yw_win::ui::Msg::Command {
            id: MODEL_EDIT,
            code: super::EN_CHANGE,
        },
    );
    super::note_dropped(
        super::Target::Main,
        &yw_win::ui::Msg::Command {
            id: MODEL_EDIT,
            code: 0,
        },
    );
    app.controls.type_text(MODEL_EDIT, "typed-model");
    app.controls.type_text(KEY_EDIT, "key-units");
    assert!(app.edit_changed_in_borrow().is_none(), "nothing noted");
    dropped(MODEL_EDIT);
    dropped(MODEL_EDIT);
    dropped(KEY_EDIT);
    dropped(ADDR_EDIT);
    assert_eq!(app.form.text(EditField::LlmModel), None, "not seen yet");
    app.drain();
    assert_eq!(app.form.text(EditField::LlmModel), Some("typed-model"));
    assert_eq!(app.llm_ui.model_text, "typed-model", "the draft follows");
    assert_eq!(app.form.text(EditField::BookAddress), None);
    assert_eq!(app.form_mismatch.get(), 0);
    // Used once; an edit that shows what the form state holds sends nothing.
    "kept-draft".clone_into(&mut app.llm_ui.model_text);
    app.drain();
    dropped(MODEL_EDIT);
    app.drain();
    assert_eq!(app.llm_ui.model_text, "kept-draft", "nothing sent");
    assert_eq!(app.form_mismatch.get(), 0);
    let _ = std::fs::remove_dir_all(dir);
}

/// 2026-11-20 (S4 P10b, owner decision O-10): a field write (`Effect::SetField`) is form state
/// as soon as it is emitted — cut to the field's cap, as the edit would hold it — so the logic
/// reads what it wrote before the shell applies the write; the write itself waits in the outbox
/// until the entry drains, and applying it reads the edit back into the form state as before
/// (headless, the edit keeps what the test typed). Nothing is coalesced: two writes are two
/// `set_text` lines, in order. 2026-11-24 (spec/15 §11.4 S5-6): no read-back — the engine resolves
/// each write when the drain takes it: headless no edit is drawn, so the field shows what the
/// test typed (and notified; before, the press-time `Cmd::Form` would have read it unnotified).
#[test]
fn a_field_write_is_form_state_before_the_shell_applies_it() {
    use crate::ui::screens_book::ids::ADDR_EDIT;
    use yw_engine::effect::Effect;
    use yw_engine::form::EditField;
    let (mut app, dir) = unlocked_app("form-write-first", false);
    let field = EditField::BookAddress;
    app.controls.type_text(ADDR_EDIT, "typed");
    app.on_edit_notify(ADDR_EDIT);
    let _ = app.controls.take_shell_log();
    let long = "a".repeat(field.cap() + 7);
    app.emit(Effect::SetField {
        field,
        text: "first".to_owned(),
    });
    app.emit(Effect::SetField {
        field,
        text: long.clone(),
    });
    assert_eq!(
        app.form.text(field),
        Some(&long[..field.cap()]),
        "written first, cut"
    );
    assert_eq!(app.outbox().len(), 2, "queued, not applied");
    assert_eq!(app.controls.take_shell_log(), Vec::<String>::new());
    app.drain();
    assert!(app.outbox().is_empty());
    assert_eq!(
        app.controls.take_shell_log(),
        vec![
            format!("set_text {ADDR_EDIT} len=5"),
            format!("set_text {ADDR_EDIT} len={}", field.cap() + 7),
        ]
    );
    assert_eq!(
        app.form.text(field),
        app.controls.text(ADDR_EDIT, field.cap()).as_deref(),
        "what the edit shows once applied"
    );
    assert_eq!(app.form.text(field), Some("typed"));
    let _ = std::fs::remove_dir_all(dir);
}

/// `숨기기` moves a row under `숨긴 토큰 n개 보기` (dimmed, `다시 보이기`) and persists in meta
/// `token_view`; `잔액 0인 토큰 숨기기` hides only known zero balances; registry tokens have no
/// `삭제`; hiding never removes a token from `chain_tokens` (balances, approvals, recognition).
#[test]
#[expect(clippy::too_many_lines, reason = "one walk through the card states")]
fn evm_token_rows_hide_unhide_and_zero_balance() {
    use crate::ui::screens_evm::ids::{
        TOKEN_HIDDEN_TOGGLE, TOKEN_HIDE_ZERO, TokenAction, token_row_id,
    };
    use yw_engine::token_view::RowPlace;
    let (mut app, dir) = token_app("token-hide");
    let chain = 11_155_111;
    let tokens = app.chain_tokens(chain);
    let registry = tokens.iter().filter(|(.., registered)| *registered).count();
    assert!(registry >= 2, "Sepolia registry WETH/USDC");
    assert_eq!(tokens.len(), registry + 2);
    let scam = registry;
    let items = app.items();
    assert!(shown_tokens(&items).contains(&"SCAM (사용자 추가)".to_owned()));
    for (index, (.., registered)) in tokens.iter().enumerate() {
        let hide = ctl(
            &items,
            token_row_id(TokenAction::ToggleHidden(index)).unwrap(),
        )
        .unwrap();
        assert_eq!(hide.text, "숨기기");
        // Registry tokens can only be hidden; user tokens also have `삭제`.
        let delete = ctl(&items, token_row_id(TokenAction::Delete(index)).unwrap());
        assert_eq!(delete.is_some(), !registered, "row {index}");
    }
    assert!(
        ctl(&items, TOKEN_HIDDEN_TOGGLE).is_none(),
        "nothing hidden yet"
    );
    assert_eq!(ctl(&items, TOKEN_HIDE_ZERO).unwrap().checked, Some(false));

    // Hide the scam token.
    app.on_command(token_row_id(TokenAction::ToggleHidden(scam)).unwrap());
    let meta = app.meta.as_ref().unwrap();
    assert!(meta.token_view.is_hidden("eip155:11155111", SCAM));
    let items = app.items();
    assert!(!shown_tokens(&items).contains(&"SCAM (사용자 추가)".to_owned()));
    assert_eq!(
        ctl(&items, TOKEN_HIDDEN_TOGGLE).unwrap().text,
        "숨긴 토큰 1개 보기 ▸"
    );
    assert!(
        ctl(
            &items,
            token_row_id(TokenAction::ToggleHidden(scam)).unwrap()
        )
        .is_none()
    );
    // Still known everywhere safety matters.
    assert_eq!(app.chain_tokens(chain), tokens);
    assert_eq!(app.evm_token_rows(chain)[scam].place, RowPlace::Hidden);
    // Expand: dimmed row with `다시 보이기` and `삭제`.
    app.on_command(TOKEN_HIDDEN_TOGGLE);
    let items = app.items();
    assert!(has_text(
        &items,
        "SCAM · 사용자 추가 · 숨김 · 잔액 알 수 없음"
    ));
    assert!(has_text(
        &items,
        yw_engine::testkit::screen::evm::text::TOKEN_HIDDEN_NOTE.ko
    ));
    let again = ctl(
        &items,
        token_row_id(TokenAction::ToggleHidden(scam)).unwrap(),
    )
    .unwrap();
    assert_eq!(again.text, "다시 보이기");
    assert!(ctl(&items, token_row_id(TokenAction::Delete(scam)).unwrap()).is_some());
    assert_eq!(
        ctl(&items, TOKEN_HIDDEN_TOGGLE).unwrap().text,
        "숨긴 토큰 1개 접기 ▾"
    );

    // Zero balances: registry[0] = 0, registry[1] = 5, GOOD unread.
    let address = |index: usize| tokens[index].0;
    app.evm.balances.insert(
        chain,
        BalanceState {
            snapshot: Some(BalanceSnapshot {
                block: 7,
                native: Vec::new(),
                tokens: vec![
                    (address(0), Some(U256::ZERO)),
                    (address(1), Some(U256::from_u64(5))),
                    (address(scam), Some(U256::ZERO)),
                ],
                token_owner: parse_address("0x9858EfFD232B4033E47d90003D41EC34EcaEda94").unwrap(),
            }),
            ..BalanceState::default()
        },
    );
    let zero_label = tokens[0].1.clone();
    assert!(shown_tokens(&app.items()).contains(&zero_label));
    app.on_command(TOKEN_HIDE_ZERO);
    assert!(app.meta.as_ref().unwrap().token_view.hide_zero);
    let items = app.items();
    assert!(!shown_tokens(&items).contains(&zero_label));
    assert!(shown_tokens(&items).contains(&tokens[1].1));
    assert!(
        shown_tokens(&items).contains(&"GOOD (사용자 추가)".to_owned()),
        "an unread balance never hides a row"
    );
    // The count is on the check box itself (2026-11-12; a help line under it before).
    let zero = ctl(&items, TOKEN_HIDE_ZERO).unwrap();
    assert_eq!(zero.text, "잔액 0 숨기기 (1개)");
    assert_eq!(zero.checked, Some(true));
    // An explicit hide wins over the zero rule (still listed under the hidden tokens).
    assert_eq!(app.evm_token_rows(chain)[scam].place, RowPlace::Hidden);

    // Unhide: back in the list, the hidden section collapses.
    app.on_command(token_row_id(TokenAction::ToggleHidden(scam)).unwrap());
    assert!(app.meta.as_ref().unwrap().token_view.hidden.is_empty());
    assert!(!app.evm.show_hidden_tokens);
    let items = app.items();
    assert!(ctl(&items, TOKEN_HIDDEN_TOGGLE).is_none());
    // SCAM's balance is 0 and the zero toggle is on.
    assert_eq!(app.evm_token_rows(chain)[scam].place, RowPlace::ZeroHidden);
    app.on_command(TOKEN_HIDE_ZERO);
    assert!(app.meta.as_ref().unwrap().token_view.is_default());
    assert!(shown_tokens(&app.items()).contains(&"SCAM (사용자 추가)".to_owned()));
    let _ = std::fs::remove_dir_all(dir);
}

/// The send form's asset radios leave hidden tokens out until `숨긴 토큰 n개 보기`; a selected
/// hidden token is always shown; zero-balance tokens stay; radio ids never renumber.
#[test]
fn send_picker_tucks_hidden_tokens_away() {
    use crate::ui::screens_evm::ids::{SEND_ASSET_BASE, SEND_HIDDEN_TOGGLE};
    use yw_engine::wallet::app_evm::SendAsset;
    let (mut app, dir) = token_app("token-send");
    let chain = 11_155_111;
    let tokens = app.chain_tokens(chain);
    let scam = tokens.len() - 2;
    let scam_radio = SEND_ASSET_BASE + u16::try_from(scam + 1).unwrap();
    let good_radio = scam_radio + 1;
    {
        let meta = app.meta.as_mut().unwrap();
        assert!(meta.token_view.set_hidden("eip155:11155111", SCAM, true));
        meta.token_view.hide_zero = true;
    }
    app.evm.balances.insert(
        chain,
        BalanceState {
            snapshot: Some(BalanceSnapshot {
                block: 7,
                native: Vec::new(),
                tokens: vec![(tokens[scam + 1].0, Some(U256::ZERO))],
                token_owner: parse_address("0x9858EfFD232B4033E47d90003D41EC34EcaEda94").unwrap(),
            }),
            ..BalanceState::default()
        },
    );
    app.set_screen(Screen::Send);
    assert!(ctl(&app.items(), SEND_ASSET_BASE).is_none());
    app.on_command(ids::ASSET_PICKER);
    let items = app.items();
    assert!(ctl(&items, scam_radio).is_none());
    assert!(
        ctl(&items, good_radio).is_some(),
        "zero balance is not hidden here"
    );
    assert!(ctl(&items, SEND_ASSET_BASE).is_some());
    let toggle = ctl(&items, SEND_HIDDEN_TOGGLE).unwrap();
    assert_eq!(toggle.text, "숨긴 토큰 1개 보기 ▸");
    app.on_command(SEND_HIDDEN_TOGGLE);
    let items = app.items();
    let radio = ctl(&items, scam_radio).unwrap();
    assert_eq!(radio.text, "SCAM (사용자 추가) · 잔액 모름");
    assert!(items.iter().any(|item| matches!(
        item,
        Item::LabeledRow(label, ctls) if label == "숨긴 토큰" && ctls.iter().any(|c| c.id == scam_radio)
    )));
    assert_eq!(
        ctl(&items, SEND_HIDDEN_TOGGLE).unwrap().text,
        "숨긴 토큰 접기 ▾"
    );
    // Collapsed again, but the selected hidden token stays visible (toggle disabled).
    app.on_command(SEND_HIDDEN_TOGGLE);
    app.evm.send.asset = SendAsset::Token(tokens[scam].0);
    let items = app.items();
    assert_eq!(ctl(&items, scam_radio).unwrap().checked, Some(true));
    assert!(!ctl(&items, SEND_HIDDEN_TOGGLE).unwrap().enabled);
    // The radio id maps to the same token whatever is hidden.
    assert_eq!(app.send_asset_meta(), (18, "SCAM".to_owned()));
    let _ = std::fs::remove_dir_all(dir);
}

/// A token chosen on one network is not carried into the send form of another: the form
/// outlives `← 메인으로`, and opening it again after a network change goes back to the native
/// asset with no amount (not a transfer to that address with guessed decimals).
#[test]
fn send_form_drops_a_token_of_another_network() {
    use yw_engine::wallet::app_evm::SendAsset;
    let (mut app, dir) = token_app("send-other-network");
    let tokens = app.chain_tokens(11_155_111);
    let token = tokens[tokens.len() - 2].0;
    app.evm.send.asset = SendAsset::Token(token);
    app.evm.send.amount_text = "5".to_owned();
    // The same network: the choice stays.
    app.open_send();
    assert_eq!(app.evm.send.asset, SendAsset::Token(token));
    assert_eq!(app.evm.send.amount_text, "5");
    app.settings.evm_chain_id = 1;
    app.open_send();
    assert_eq!(app.evm.send.asset, SendAsset::Native);
    assert!(app.evm.send.amount_text.is_empty());
    assert_eq!(app.evm.send.amount, None);
    let _ = std::fs::remove_dir_all(dir);
}

/// `삭제` of a user token: a confirmation with the label and the full contract, then meta
/// `tokens` without it (and without its hidden mark). Registry rows offer no `삭제`.
#[test]
fn user_token_delete_confirms_with_label_and_address() {
    use crate::ui::screens_evm::ids::{TokenAction, token_row_id};
    let (mut app, dir) = token_app("token-delete");
    let chain = 11_155_111;
    let tokens = app.chain_tokens(chain);
    let scam = tokens.len() - 2;
    app.on_command(token_row_id(TokenAction::Delete(0)).unwrap());
    assert_eq!(app.screen, Screen::Main, "registry token: no delete");
    app.on_command(token_row_id(TokenAction::ToggleHidden(scam)).unwrap());
    app.on_command(token_row_id(TokenAction::Delete(scam)).unwrap());
    assert_eq!(app.screen, Screen::Confirm(Confirm::TokenDelete));
    let items = app.items();
    assert!(has_text(
        &items,
        yw_engine::testkit::screen::core::T_TOKEN_DELETE.ko
    ));
    assert!(items.iter().any(
        |item| matches!(item, Item::Field(label, value) if label == "토큰" && value == "SCAM")
    ));
    let full = yw_core::evm::display::format_address(&tokens[scam].0);
    assert!(
        items
            .iter()
            .any(|item| matches!(item, Item::Mono(text) if *text == full))
    );
    // `취소` keeps it.
    app.on_command(ids::CONFIRM_NO);
    assert_eq!(app.evm.token_delete, None);
    assert_eq!(app.chain_tokens(chain).len(), tokens.len());
    app.on_command(token_row_id(TokenAction::Delete(scam)).unwrap());
    app.on_command(ids::CONFIRM_YES);
    assert_eq!(app.screen, Screen::Main);
    let meta = app.meta.as_ref().unwrap();
    let left: Vec<String> = meta
        .tokens_of("eip155:11155111")
        .into_iter()
        .map(|entry| entry.label)
        .collect();
    assert_eq!(left, ["GOOD"]);
    assert!(meta.token_view.is_default(), "the hidden mark went with it");
    let _ = std::fs::remove_dir_all(dir);
}

/// Activity rows of a hidden token stay (history), tagged `[숨긴 토큰]`.
#[test]
fn activity_of_hidden_tokens_stays_tagged() {
    let (mut app, dir) = token_app("token-activity");
    let meta = app.meta.as_mut().unwrap();
    meta.upsert_activity(
        "eip155:11155111",
        &yw_engine::meta::ActivityEntry {
            account: "0x9858effd232b4033e47d90003d41ec34ecaeda94".to_owned(),
            tx_id: format!("0x{}", "ab".repeat(32)),
            title: "토큰 보내기".to_owned(),
            asset: SCAM.to_owned(),
            amount: "1000000000000000000".to_owned(),
            counterparty: GOOD.to_owned(),
            status: "succeeded".to_owned(),
            time_unix_ms: 1,
        },
    );
    let head = |app: &App| app.activity_rows()[0].head.clone();
    assert!(head(&app).contains("1 SCAM") && !head(&app).contains("숨긴 토큰"));
    assert!(
        app.meta
            .as_mut()
            .unwrap()
            .token_view
            .set_hidden("eip155:11155111", SCAM, true)
    );
    assert_eq!(app.activity_rows().len(), 1);
    assert!(
        head(&app).contains("1 SCAM · [숨긴 토큰]"),
        "{}",
        head(&app)
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// Solana: the allowlist rows of the token card hide and show the same way (per cluster); the
/// send form still offers every allowlisted token.
#[test]
fn sol_token_card_hides_allowlist_rows_per_cluster() {
    use crate::ui::screens_sol::ids::{SEND_ASSET_BASE, TOKEN_HIDDEN_TOGGLE, TOKEN_HIDE_BASE};
    let (mut app, dir) = unlocked_app("token-sol", false);
    app.meta.as_mut().unwrap().prefs.tab = Tab::Sol;
    let entry = yw_core::sol::template::spl_entries(app.sol_cluster())
        .next()
        .unwrap();
    let items = app.items();
    let visible = |items: &[Item]| {
        items.iter().any(
            |item| matches!(item, Item::ListRow { title, dim: false, .. } if title == entry.symbol),
        )
    };
    assert!(visible(&items));
    // The mint's `주소 복사` sits on the row (2026-11-11 list rows).
    assert!(ctl(&items, crate::ui::screens_sol::ids::TOKEN_COPY_BASE).is_some());
    assert_eq!(ctl(&items, TOKEN_HIDE_BASE).unwrap().text, "숨기기");
    app.on_command(TOKEN_HIDE_BASE);
    let network = app.sol_token_network();
    assert!(
        app.meta
            .as_ref()
            .unwrap()
            .token_view
            .is_hidden(&network, &entry.mint.to_base58())
    );
    let items = app.items();
    assert!(!visible(&items));
    assert_eq!(
        ctl(&items, TOKEN_HIDDEN_TOGGLE).unwrap().text,
        "숨긴 토큰 1개 보기 ▸"
    );
    app.on_command(TOKEN_HIDDEN_TOGGLE);
    let items = app.items();
    assert!(has_text(
        &items,
        &format!("{} · 숨김 · 잔액 알 수 없음", entry.symbol)
    ));
    assert_eq!(ctl(&items, TOKEN_HIDE_BASE).unwrap().text, "다시 보이기");
    // Another cluster is not affected.
    assert!(!network.ends_with("devnet"));
    assert!(
        !app.meta
            .as_ref()
            .unwrap()
            .token_view
            .is_hidden("solana:devnet", &entry.mint.to_base58())
    );
    // The send form keeps every allowlisted token.
    app.set_screen(Screen::SolSend);
    assert!(ctl(&app.items(), SEND_ASSET_BASE + 1).is_none());
    app.on_command(ids::ASSET_PICKER);
    assert!(ctl(&app.items(), SEND_ASSET_BASE + 1).is_some());
    app.set_screen(Screen::Main);
    app.on_command(TOKEN_HIDE_BASE);
    assert!(app.meta.as_ref().unwrap().token_view.is_default());
    assert!(!app.sol.show_hidden_tokens);
    assert!(visible(&app.items()));
    let _ = std::fs::remove_dir_all(dir);
}

/// spec/08 §3.5: `개인키 보기` of a Bitcoin account on an EVM account's key goes through the same
/// T-REVEAL-WARN overlay and W03 as an imported key, and the key worker returns the compressed WIF
/// of `m/44'/60'/0'/0/0` for the account's network (W09 cannot open headless).
#[test]
fn evm_shared_bitcoin_key_reveal() {
    use yw_core::btc::BtcNetwork;
    /// Testnet WIF of the EVM key `m/44'/60'/0'/0/0` of `abandon … about` (public test key).
    const EVM0_TEST_WIF: &str = "cNUcMV1Uwy9xWKgNzrjKaJ5A7bPTk4Gs8KPujpMqzwkfUuBoD4Kv";

    let mut h = Harness::new("evm-shared-reveal");
    h.submit(Purpose::ImportPassword, &[WALLET_PW]);
    h.submit(Purpose::ImportMnemonic, &[ABOUT.as_bytes()]);
    h.pump();
    h.app.on_command(ids::IMPORT_CORRECT);
    h.pump();
    h.app.on_command(ids::DONE_CONTINUE);
    h.app.btc_evm_shared_reveal(0, BtcNetwork::Testnet4);
    assert_eq!(h.app.screen, Screen::Confirm(Confirm::RevealImported));
    assert_eq!(h.app.keys.btc_evm_target, Some((0, BtcNetwork::Testnet4)));
    // W03's submission (the window itself cannot open headless) queues the reveal job.
    h.submit(
        Purpose::ConfirmPassword(PasswordAction::RevealBtcEvmShared {
            evm_index: 0,
            network: BtcNetwork::Testnet4,
        }),
        &[WALLET_PW],
    );
    let results = h.run_one();
    assert!(results.iter().any(|result| matches!(
        &result.outcome,
        KeyOutcome::Revealed(Ok((_, text, None))) if text.expose() == EVM0_TEST_WIF
    )));
}

/// spec/10 §9.2, §13 at the App level (no windows): a wallet with enrolled emulator `YubiKey`s
/// lists the `YubiKey` accounts in the EVM, Solana and Bitcoin tabs (badge, slot-map addresses,
/// dApp connect lists, no "개인키 보기"); an approved EVM transfer of a `YubiKey` account opens
/// the card step (W11 `CardPin`, `Purpose::CardSign`) instead of `SignEvm`; a wrong PIN returns
/// the unused approval and asks again; the right PIN dispatches `SignEvmCard` and journals the
/// transaction; cancelling drops the approval; a software account still goes to `SignEvm`.
#[test]
#[expect(clippy::too_many_lines, reason = "one card-step scenario")]
fn yubikey_accounts_and_the_card_step() {
    use yw_core::approval::{ApprovalId, ApprovalKind, ApprovalOrigin, ApprovalStore};
    use yw_core::bip32::path::AccountIndex;
    use yw_core::evm::decode::{DecodedTx, decode_call};
    use yw_core::evm::simulate::SimResult;
    use yw_core::evm::tx::Eip1559Tx;
    use yw_core::journal::evm::Role;
    use yw_core::vault::EvmKeySource;

    use yw_engine::events::{KeyJob, SignInfo};
    use yw_engine::wallet::app_browser::SignWaiter;
    use yw_engine::wallet::app_sol::SolAccountId;

    let (worker, cards, dir, _) =
        yw_engine::testkit::yubikey_wallet(temp_dir("yk-app"), file_deps());
    let mut h = Harness {
        app: app_at(&dir),
        worker,
        dir,
        phrase: None,
        address: None,
    };
    h.app.key(KeyJob::Load);
    h.pump();
    h.submit(Purpose::Unlock, &[b"yubikey wallet password"]);
    h.pump();
    assert!(matches!(h.app.mode, AppMode::Unlocked { .. }));

    // EVM: the derived account 0, then the two YubiKey accounts (badge, path, EIP-55 address).
    let rows = h.app.account_rows();
    let hardware: Vec<(EvmAccountPref, String, String)> = rows
        .iter()
        .filter(|(pref, ..)| matches!(pref, EvmAccountPref::Hardware(_)))
        .map(|(pref, _, address, path)| (*pref, address.clone(), path.clone()))
        .collect();
    assert_eq!(
        hardware,
        [
            (
                EvmAccountPref::Hardware(0),
                "0x9858EfFD232B4033E47d90003D41EC34EcaEda94".to_owned(),
                "m/44'/60'/0'/0/0 (YubiKey)".to_owned()
            ),
            (
                EvmAccountPref::Hardware(1),
                "0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0".to_owned(),
                "m/44'/60'/0'/0/1 (YubiKey)".to_owned()
            )
        ]
    );
    let card_row = rows
        .iter()
        .position(|(pref, ..)| *pref == EvmAccountPref::Hardware(1))
        .unwrap();
    h.app
        .on_command(ids::ACCOUNT_BASE + u16::try_from(card_row).unwrap());
    h.pump();
    assert_eq!(h.app.selected_pref(), Some(EvmAccountPref::Hardware(1)));
    let (account, source, _) = h.app.selected_account().unwrap();
    assert_eq!(
        source,
        EvmKeySource::Hardware(AccountIndex::new(1).unwrap())
    );
    assert!(h.app.hardware_selected());
    h.app.set_screen(Screen::Main);
    assert!(
        controls(&h.app.items())
            .iter()
            .any(|ctl| ctl.text.contains("· YubiKey: #"))
    );
    // dApp connect lists offer it.
    assert!(
        h.app
            .own_accounts()
            .iter()
            .any(|(address, _)| *address == account)
    );
    // Solana: the PIV account, selectable.
    let sol = h.app.sol_account_rows();
    let (sol_row, (_, _, sol_address)) = sol
        .iter()
        .enumerate()
        .find(|(_, (id, ..))| *id == SolAccountId::Hardware(0))
        .unwrap();
    assert_eq!(
        sol_address.to_base58(),
        "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"
    );
    h.app.sol_select_account(sol_row);
    assert_eq!(
        h.app.sol_selected().map(|(id, ..)| id),
        Some(SolAccountId::Hardware(0))
    );
    assert!(
        h.app
            .sol_dapp_rows()
            .iter()
            .any(|row| row.source == yw_core::slip10::SolKeySource::Hardware(AccountIndex::ZERO))
    );
    // Bitcoin (mainnet): the BIP84 address key as a single-address account with the badge.
    h.app.settings.bitcoin.enabled = true;
    h.app.settings.bitcoin.network = yw_engine::network::BtcNet::Mainnet;
    assert!(
        h.app
            .btc_dapp_rows()
            .iter()
            .any(|row| row.entry.address == "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu")
    );
    if let Some(meta) = h.app.meta.as_mut() {
        meta.prefs.tab = Tab::Btc;
    }
    assert!(
        controls(&h.app.items())
            .iter()
            .any(|ctl| ctl.text.contains("· YubiKey"))
    );
    if let Some(meta) = h.app.meta.as_mut() {
        meta.prefs.tab = Tab::Evm;
    }

    // An approved Sepolia transfer of YubiKey EVM account 1.
    let chain = yw_core::evm::chain::sepolia();
    let tx = Eip1559Tx {
        chain_id: 11_155_111,
        nonce: 0,
        max_priority_fee_per_gas: U256::from_u64(1_000_000_000),
        max_fee_per_gas: U256::from_u64(2_000_000_000),
        gas_limit: 21_000,
        to: parse_address("0x9858EfFD232B4033E47d90003D41EC34EcaEda94").unwrap(),
        value: U256::from_u64(1_000),
        data: Vec::new(),
        access_list: Vec::new(),
    };
    let mut store = ApprovalStore::new();
    let mut approve = |source: EvmKeySource, from: Address| {
        let decoded = DecodedTx {
            call: decode_call(&chain, &tx.to, &tx.data),
            tx: tx.clone(),
        };
        let draft = yw_core::approval::build_evm_tx_request(
            yw_core::lang::Lang::Ko,
            ApprovalId::random().unwrap(),
            ApprovalOrigin::App,
            source,
            from,
            ApprovalKind::EvmTransaction,
            &chain,
            &decoded,
            &SimResult::skipped(),
            &yw_core::approval::ChainFacts::default(),
            Vec::new(),
            1_790_000_000_000,
        )
        .unwrap();
        let request = store.issue(draft, 0, 1_790_000_000_000).unwrap();
        store.consume(request.id, request.digest, 1).unwrap()
    };
    let info = SignInfo {
        origin: "yw-app".to_owned(),
        label: "YubiKey 보내기".to_owned(),
        role: Role::Original,
        now_unix_ms: 1_790_000_000_000,
    };
    // Runs the next queued job after checking its name.
    let run_named = |h: &mut Harness, name: &str| {
        let entry = h.app.key_queue.pop().unwrap();
        assert_eq!(entry.1.name(), name);
        let results = std::cell::RefCell::new(Vec::new());
        let signal = std::sync::Arc::clone(&h.app.lock_signal);
        step(
            &mut h.worker,
            &h.app.key_queue,
            entry,
            &|result| results.borrow_mut().push(result),
            &signal,
        );
        h.deliver(results.into_inner());
    };
    let records = |h: &Harness| {
        h.app
            .evm
            .journal
            .as_ref()
            .map_or(0, |journal| journal.records.len())
    };
    h.pump();
    let before = records(&h);

    // spec/10 §9.3: a card noted with factory PINs does not sign — no PIN window, no job, the
    // main window offers "PIN 설정".
    h.app.meta.as_mut().unwrap().hw_accounts.defaults = vec![7_700_011];
    let ticket = h.app.push_sign_waiter(SignWaiter::App);
    h.app
        .dispatch_evm_sign(ticket, approve(source, account), info.clone(), false);
    assert!(h.app.card.step.is_none());
    assert!(h.app.key_queue.is_empty());
    assert_eq!(h.app.card.pin_needed, Some(7_700_011));
    assert!(
        controls(&h.app.items())
            .iter()
            .any(|ctl| ctl.id == crate::ui::screens_yubikey::ids::PIN_NEEDED_OPEN)
    );
    h.app.meta.as_mut().unwrap().hw_accounts.defaults.clear();
    h.app.card.pin_needed = None;

    let ticket = h.app.push_sign_waiter(SignWaiter::App);
    h.app
        .dispatch_evm_sign(ticket, approve(source, account), info.clone(), false);
    // No signing job yet: the card step waits for the PIN (W11 bounds: OpenPGP PW1 6–127); only
    // the read-only PIN counters are read, shown before the PIN is entered (spec/10 §9.1).
    let id = h.app.card_waiting_id().unwrap();
    run_named(&mut h, "YkCounters");
    assert!(h.app.key_queue.is_empty());
    let step = h.app.card.step.as_ref().unwrap();
    assert_eq!(yw_engine::yubikey::pin_bounds(step.role), (6, 127));
    assert_eq!(step.touches, 1);
    assert_eq!(step.counters.and_then(|counters| counters.pw1), Some(3));
    assert_eq!(
        yw_engine::yubikey::holders(&h.app.card.records, step.role),
        [7_700_011]
    );
    // W11 names the card by its serial; once named (2026-11-15) by `name (#serial)` — the
    // first step, the holders line and the tries line.
    let lines = h.app.card_details(step);
    assert!(
        lines.contains(&"이 키를 가진 YubiKey: #7700011".to_owned()),
        "{lines:?}"
    );
    assert_eq!(h.app.card_step_card(step.role).as_deref(), Some("#7700011"));
    h.app
        .meta
        .as_mut()
        .unwrap()
        .set_card_name(7_700_011, Some("메인".to_owned()));
    let step = h.app.card.step.as_ref().unwrap();
    let lines = h.app.card_details(step);
    assert!(
        lines.contains(&"이 키를 가진 YubiKey: 메인 (#7700011)".to_owned())
            && lines.contains(&"YubiKey 메인 (#7700011) OpenPGP PIN: 남은 시도 3회".to_owned()),
        "{lines:?}"
    );
    let card = h.app.card_step_card(step.role);
    assert!(
        yw_engine::secret::form::card_pin_steps(yw_core::lang::Lang::Ko, card.as_deref())
            .starts_with("1. YubiKey 메인 (#7700011) 연결 → ")
    );
    h.app.meta.as_mut().unwrap().set_card_name(7_700_011, None);
    // The factory PIN is never sent for a signature: the step ends, nothing is queued.
    h.submit(Purpose::CardSign(id), &[b"123456"]);
    assert!(h.app.card.step.is_none());
    assert!(h.app.key_queue.is_empty());
    assert_eq!(h.app.card.pin_needed, Some(7_700_011));
    assert_eq!(records(&h), before);
    h.app.card.pin_needed = None;
    cards.lock().unwrap()[0].pw1 = b"135790".to_vec();

    let ticket = h.app.push_sign_waiter(SignWaiter::App);
    h.app
        .dispatch_evm_sign(ticket, approve(source, account), info.clone(), false);
    let id = h.app.card_waiting_id().unwrap();
    run_named(&mut h, "YkCounters");
    // Wrong PIN: the worker checks it before the approval is used; the step asks again with
    // the tries left read again after the card's 6982.
    h.submit(Purpose::CardSign(id), &[b"000000"]);
    assert!(!h.app.card_waiting(id));
    run_named(&mut h, "SignEvmCard");
    assert!(h.app.card_waiting(id), "the PIN window opens again");
    assert!(
        h.app
            .card
            .step
            .as_ref()
            .and_then(|step| step.error.clone())
            .is_some_and(|error| error.contains("PIN이 틀렸습니다. 남은 시도 2회"))
    );
    assert_eq!(records(&h), before);
    // The right PIN signs on the card and journals the transaction.
    h.submit(Purpose::CardSign(id), &[b"135790"]);
    // Another card approval while this card job runs (PIN in, waiting for the touch) is
    // refused: the running step keeps its waiter and send slot (never answered as cancelled),
    // the new approval signs nothing, opens no PIN window and releases only its own slot.
    let running = ticket;
    let refused = h.app.push_sign_waiter(SignWaiter::App);
    h.app
        .dispatch_evm_sign(refused, approve(source, account), info.clone(), false);
    assert_eq!(h.app.card.step.as_ref().map(|step| step.id), Some(id));
    assert!(h.app.card_waiting_id().is_none());
    assert!(h.app.evm.signing.contains_key(&running));
    assert!(!h.app.evm.signing.contains_key(&refused));
    assert_eq!(h.app.key_queue.len(), 1, "only the running SignEvmCard");
    run_named(&mut h, "SignEvmCard");
    h.pump();
    assert!(h.app.card.step.is_none());
    assert_eq!(records(&h), before + 1);
    // spec/10 §15: this card holds the only key of the account whose transaction may still
    // confirm, so removing its record is refused before the password; nothing is removed.
    let card_id = h.app.card.record_ids[h
        .app
        .card
        .records
        .iter()
        .position(|record| record.serial == 7_700_011)
        .unwrap()];
    h.submit(
        Purpose::ConfirmPassword(PasswordAction::RemoveHardwareKey(card_id)),
        &[b"yubikey wallet password"],
    );
    let removal = h.run_one();
    assert!(removal.iter().any(|result| matches!(
        result.outcome,
        KeyOutcome::YubiKey(yw_engine::workers::key::yubikey::YkOutcome::RemoveBusy(id))
            if id == card_id
    )));
    h.deliver(removal);
    h.pump();
    assert_eq!(h.app.card.records.len(), 2);

    // Cancelling the PIN window signs nothing and releases only this approval's send slot: an
    // other open approval keeps its own (spec/03 §3.6, D20).
    let other = (
        11_155_111,
        parse_address("0xF278cF59F82eDcf871d630F28EcC8056f25C1cdb").unwrap(),
    );
    h.app.evm.slots = vec![other, (11_155_111, account)];
    let ticket = h.app.push_sign_waiter(SignWaiter::App);
    h.app
        .dispatch_evm_sign(ticket, approve(source, account), info.clone(), false);
    let id = h.app.card_waiting_id().unwrap();
    run_named(&mut h, "YkCounters");
    h.app.on_cancel(Purpose::CardSign(id));
    assert!(h.app.card.step.is_none());
    assert!(h.app.key_queue.is_empty());
    assert_eq!(records(&h), before + 1);
    assert_eq!(h.app.evm.slots, vec![other]);
    h.app.evm.slots.clear();

    // A software account is unchanged: `SignEvm` right away, no card step.
    let derived = EvmKeySource::Derived(AccountIndex::ZERO);
    let address = parse_address("0x9858EfFD232B4033E47d90003D41EC34EcaEda94").unwrap();
    let ticket = h.app.push_sign_waiter(SignWaiter::App);
    h.app
        .dispatch_evm_sign(ticket, approve(derived, address), info, false);
    assert!(h.app.card.step.is_none());
    run_named(&mut h, "SignEvm");
    h.pump();

    // The wizard's entry point: a third card (SIG = EVM 2) enrolled through the App — the
    // accounts are reconciled from the slot map and the defaults to change are reported.
    {
        use yw_core::yubikey::plan::{CardSlot, KeyRole, PgpKey, PlannedSlot};
        *cards.lock().unwrap() = vec![yw_core::yubikey::mock::MockCard::new(7_700_013)];
        h.app
            .enrol_yubikey(yw_engine::wallet::app_card::EnrolRequest {
                phrase: Zeroizing::new(format!("{} about", ["abandon"; 11].join(" ")).into_bytes()),
                passphrase: None,
                slots: vec![PlannedSlot::recommended(
                    CardSlot::OpenPgp(PgpKey::Sig),
                    KeyRole::Evm {
                        index: AccountIndex::new(2).unwrap(),
                        btc: None,
                    },
                )],
                admin_pin: Zeroizing::new(b"12345678".to_vec()),
                management_key: Zeroizing::new(Vec::new()),
            });
        h.pump();
    }
    assert!(matches!(
        &h.app.card.enrol,
        Some(yw_engine::wallet::app_card::EnrolState::Done {
            serial: 7_700_013,
            slots: 1,
            defaults,
        }) if !defaults.is_empty()
    ));
    assert_eq!(h.app.card.records.len(), 3);
    let meta = h.app.meta.as_ref().unwrap();
    assert!(
        meta.hw_accounts
            .evm
            .iter()
            .any(|account| account.index == 2)
    );
    assert_eq!(meta.hw_accounts.defaults, [7_700_013]);
    assert!(
        h.app
            .account_rows()
            .iter()
            .any(|(pref, ..)| *pref == EvmAccountPref::Hardware(2))
    );
    let _ = std::fs::remove_dir_all(&h.dir);
}

// ------------------------------------------------- YubiKey wizard (spec/10 §7, §9.3, §13)

type Cards = std::sync::Arc<std::sync::Mutex<Vec<yw_core::yubikey::mock::MockCard>>>;

/// The non-secret values the key worker hands to W08/W10 (those windows cannot open
/// headless): captured from the results before they are delivered.
#[derive(Default)]
struct YkSeen {
    words: Option<String>,
    positions: Option<[u8; 4]>,
}

/// A harness whose key worker talks to emulated cards only.
fn card_harness(tag: &str, serial: u32) -> (Harness, Cards) {
    let dir = temp_dir(tag);
    let cards: Cards = std::sync::Arc::new(std::sync::Mutex::new(vec![
        yw_core::yubikey::mock::MockCard::new(serial),
    ]));
    let worker = KeyWorker::new(&dir, file_deps()).with_card_source(Box::new(
        yw_engine::yubikey::MockSource {
            cards: std::sync::Arc::clone(&cards),
        },
    ));
    let app = app_at(&dir);
    app.key(yw_engine::events::KeyJob::Load);
    let mut h = Harness {
        app,
        worker,
        dir,
        phrase: None,
        address: None,
    };
    h.pump();
    (h, cards)
}

/// [`Harness::pump`] that also records what the `YubiKey` windows would show.
fn yk_pump(h: &mut Harness, seen: &mut YkSeen) {
    use yw_engine::workers::key::yubikey::YkOutcome;
    let mut guard = 0;
    while !h.app.key_queue.is_empty() {
        let results = h.run_one();
        for result in &results {
            match &result.outcome {
                KeyOutcome::YubiKey(YkOutcome::Words(Ok((words, _)))) => {
                    seen.words = Some(words.expose().to_owned());
                }
                KeyOutcome::YubiKey(YkOutcome::Challenge(Ok(positions))) => {
                    seen.positions = Some(*positions);
                }
                _ => {}
            }
        }
        h.deliver(results);
        guard += 1;
        assert!(guard < 200, "key jobs keep queueing each other");
    }
}

/// `완료` (`FINISH`, `MANAGE_DONE`) of a result screen: a card left on factory PINs asks once
/// (2026-11-10), answered `나중에`.
fn finish_result(h: &mut Harness, id: u16) {
    h.app.on_command(id);
    if h.app.screen == Screen::Confirm(Confirm::YkPinLater) {
        h.app.on_command(ids::CONFIRM_YES);
    }
}

/// Every text, field value and monospace line of a screen.
fn all_text(items: &[Item]) -> Vec<String> {
    items
        .iter()
        .filter_map(|item| match item {
            Item::Title(text)
            | Item::Text(text)
            | Item::Muted(text)
            | Item::Help(text)
            | Item::Subtitle(text)
            | Item::Display(text)
            | Item::Banner(text, _)
            | Item::Field(_, text) => Some(text.clone()),
            // Addresses are drawn in 4-character groups; compare them whole.
            Item::Mono(text) => Some(text.replace(' ', "")),
            _ => None,
        })
        .collect()
}

fn unique_ids(items: &[Item]) {
    let mut seen = std::collections::HashSet::new();
    for id in control_ids(items) {
        assert!(seen.insert(id), "id {id} twice");
    }
}

fn wizard_step(h: &Harness) -> Option<yw_engine::wallet::app_yubikey::WizardStep> {
    h.app.card.wizard.as_ref().map(|wizard| wizard.step)
}

/// An unlocked wallet of `abandon … about` (imported) on Bitcoin mainnet.
fn about_wallet(h: &mut Harness) {
    h.submit(Purpose::ImportPassword, &[WALLET_PW]);
    h.submit(Purpose::ImportMnemonic, &[ABOUT.as_bytes()]);
    h.pump();
    h.app.on_command(ids::IMPORT_CORRECT);
    h.pump();
    h.app.on_command(ids::DONE_CONTINUE);
    h.pump();
    h.app.settings.bitcoin.enabled = true;
    h.app.settings.bitcoin.network = yw_engine::network::BtcNet::Mainnet;
    assert!(matches!(h.app.mode, AppMode::Unlocked { .. }));
}

/// "슬롯 구성 바꾸기" and "YubiKey 비우기" (spec/10 §15).
mod yubikey_manage;

/// The opt-in received history (spec/04 §2.6).
mod received;

/// English key, recovery-phrase, side-file and `rpc.json` screens (spec/14).
mod lang_keys;

/// One account card for EVM and Solana, sources with card names (spec/04 §2.6).
mod accounts;

/// S3 characterization (spec/15 §11.4): the command, edit and check-box census and the
/// shell-call goldens every S3 commit must reproduce.
pub(crate) mod s3_census;

/// A3-5b (spec/15 §18 49, 2026-11-28): every census state drawn for Android uses no Windows word.
mod android_words;

/// S4 F-A freeze (spec/15 §11.4 S4, 2026-11-19): the frozen approval and secret tests keep their
/// names and normalized bodies (`s4_flow/frozen-tests.txt`).
mod s4_frozen;

/// S4 P8 (spec/15 §11.4 S4, 2026-11-20): the recording secret host and the secret sessions
/// headless in the gate (`s4_secret/{secret,lock}.txt` byte-equal without a window).
pub(crate) mod s4_secret;

/// S4 P9 (spec/15 §11.4 S4, 2026-11-20): source check S5 — no handler reads an effect's result
/// after emitting it (`no_result_read_after_its_emit`). 2026-11-23 (S5-0): `pub(crate)` for its
/// crate list `production_crates`, which `card_pcsc`'s `every_engine_dependent_crate_is_scanned`
/// compares with its own.
pub(crate) mod s4_results;

/// The tests' id adapters of the families whose files move to the engine (2026-11-22, S4d E0c).
mod adapters;

// The App-building tests of the files that move to the engine at S4d E1 (2026-11-21, S4 W0,
// spec/09 §2.1). 2026-11-22 (S4d E0c): children of this module; before, each was the
// `#[cfg(test)] #[path] mod app_tests;` of its file's module, so that it kept that module's
// access (those files move to yw-engine, and these tests need `App`). The items they reach are
// `pub(crate)` now (test-only widening inside yw-app, preflight critic C12; no card step,
// `Approved` or secret-session item among them).
/// `app_book.rs` (address book).
mod book;
/// `app_browser.rs` (the dApp sites, grants and waiters).
mod browser;
/// `app_btc_commands.rs` (Bitcoin presses).
mod btc_commands;
/// `app_evm.rs` (EVM forms and chains).
mod evm;
/// `app_explorer.rs` (explorer links).
mod explorer;
/// `app_hypercore.rs` (HyperCore).
mod hypercore;
/// `app_sol.rs` (Solana).
mod sol;
/// `app_sol_commands.rs` (Solana presses).
mod sol_commands;
/// `app_walletconnect.rs` (`WalletConnect`).
mod walletconnect;

/// spec/10 §9.2 (2026-11-10): once the PIN is in, the touch prompt is the S11 form's line next to
/// `검토` (a dApp request: the header band), and it is gone once the card answered — signed or
/// failed.
#[test]
#[expect(clippy::too_many_lines, reason = "two card steps end to end")]
fn the_touch_prompt_is_gone_once_the_card_answers() {
    use yw_core::approval::{ApprovalId, ApprovalKind, ApprovalOrigin, ApprovalStore};
    use yw_core::bip32::path::AccountIndex;
    use yw_core::evm::decode::{DecodedTx, decode_call};
    use yw_core::evm::simulate::SimResult;
    use yw_core::evm::tx::Eip1559Tx;
    use yw_core::journal::evm::Role;
    use yw_core::vault::EvmKeySource;

    use yw_engine::events::{KeyJob, SignInfo};
    use yw_engine::wallet::app_browser::SignWaiter;
    use yw_engine::wallet::app_card::T_CARD_TOUCH;

    let (worker, cards, dir, _) =
        yw_engine::testkit::yubikey_wallet(temp_dir("yk-touch"), file_deps());
    let mut h = Harness {
        app: app_at(&dir),
        worker,
        dir,
        phrase: None,
        address: None,
    };
    h.app.key(KeyJob::Load);
    h.pump();
    h.submit(Purpose::Unlock, &[b"yubikey wallet password"]);
    h.pump();
    cards.lock().unwrap()[0].pw1 = b"135790".to_vec();
    let account = parse_address("0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0").unwrap();
    let source = EvmKeySource::Hardware(AccountIndex::new(1).unwrap());
    let chain = yw_core::evm::chain::sepolia();
    let tx = Eip1559Tx {
        chain_id: 11_155_111,
        nonce: 0,
        max_priority_fee_per_gas: U256::from_u64(1_000_000_000),
        max_fee_per_gas: U256::from_u64(2_000_000_000),
        gas_limit: 21_000,
        to: parse_address("0x9858EfFD232B4033E47d90003D41EC34EcaEda94").unwrap(),
        value: U256::from_u64(1_000),
        data: Vec::new(),
        access_list: Vec::new(),
    };
    let mut store = ApprovalStore::new();
    let mut approve = || {
        let decoded = DecodedTx {
            call: decode_call(&chain, &tx.to, &tx.data),
            tx: tx.clone(),
        };
        let draft = yw_core::approval::build_evm_tx_request(
            yw_core::lang::Lang::Ko,
            ApprovalId::random().unwrap(),
            ApprovalOrigin::App,
            source,
            account,
            ApprovalKind::EvmTransaction,
            &chain,
            &decoded,
            &SimResult::skipped(),
            &yw_core::approval::ChainFacts::default(),
            Vec::new(),
            1_790_000_000_000,
        )
        .unwrap();
        let request = store.issue(draft, 0, 1_790_000_000_000).unwrap();
        store.consume(request.id, request.digest, 1).unwrap()
    };
    let info = SignInfo {
        origin: "yw-app".to_owned(),
        label: "YubiKey 보내기".to_owned(),
        role: Role::Original,
        now_unix_ms: 1_790_000_000_000,
    };
    // Runs the queued jobs (the counters read, then the card job) and delivers them.
    let run_all = |h: &mut Harness| {
        while !h.app.key_queue.is_empty() {
            let Some(entry) = h.app.key_queue.pop() else {
                break;
            };
            let results = std::cell::RefCell::new(Vec::new());
            let signal = std::sync::Arc::clone(&h.app.lock_signal);
            step(
                &mut h.worker,
                &h.app.key_queue,
                entry,
                &|result| results.borrow_mut().push(result),
                &signal,
            );
            h.deliver(results.into_inner());
        }
    };
    // S11's own send: the prompt is the form's line, gone once signed.
    h.app.set_screen(Screen::Send);
    let ticket = h.app.push_sign_waiter(SignWaiter::App);
    h.app
        .dispatch_evm_sign(ticket, approve(), info.clone(), true);
    let id = h.app.card_waiting_id().unwrap();
    run_all(&mut h);
    h.submit(Purpose::CardSign(id), &[b"135790"]);
    assert_eq!(h.app.evm.send.info.as_deref(), Some(T_CARD_TOUCH));
    assert_ne!(h.app.info.as_deref(), Some(T_CARD_TOUCH));
    run_all(&mut h);
    h.pump();
    assert!(h.app.card.step.is_none());
    assert_ne!(h.app.evm.send.info.as_deref(), Some(T_CARD_TOUCH));
    assert!(h.app.card.notice.is_none());
    // Not from a form (a dApp request): the header band, gone once the card refused the PIN.
    h.app.set_screen(Screen::Main);
    let ticket = h.app.push_sign_waiter(SignWaiter::App);
    h.app.dispatch_evm_sign(ticket, approve(), info, false);
    let id = h.app.card_waiting_id().unwrap();
    run_all(&mut h);
    h.submit(Purpose::CardSign(id), &[b"000000"]);
    assert_eq!(h.app.info.as_deref(), Some(T_CARD_TOUCH));
    run_all(&mut h);
    assert!(h.app.card_waiting(id), "the PIN window opens again");
    assert_ne!(h.app.info.as_deref(), Some(T_CARD_TOUCH));
    assert!(h.app.card.notice.is_none());
}

/// spec/10 §7.1-2, §7.2, §13 at the App level: Settings → `YubiKey` → the wizard with SIG = EVM 2,
/// AUT = Bitcoin P2WPKH 0 and 2 Solana accounts from index 1 → the recovery words (this vault's:
/// the same-mnemonic warning must be acknowledged) → the confirmation with every path and its
/// address (the vault's own derivation of the same paths) → the admin PIN → the emulator card →
/// the accounts in all three tabs, "다시 확인", the PIV PIN change on the card.
#[test]
#[expect(clippy::too_many_lines, reason = "one wizard walk-through")]
fn yubikey_wizard_enrols_an_existing_wallet() {
    use crate::ui::screens_yubikey::ids as yk;
    use yw_engine::wallet::app_sol::SolAccountId;
    use yw_engine::wallet::app_yubikey::{WizardStep, YkPurpose};
    use yw_engine::yubikey::PinTarget;

    let (mut h, cards) = card_harness("yk-wizard", 8_800_001);
    let mut seen = YkSeen::default();
    about_wallet(&mut h);
    h.app.on_command(yk::SECTION_YUBIKEY);
    h.pump();
    assert_eq!(
        h.app.screen,
        Screen::Settings(yw_engine::screen::SettingsSection::YubiKey)
    );
    let items = h.app.items();
    unique_ids(&items);
    assert!(has_text(
        &items,
        yw_engine::testkit::screen::yubikey::text::YK_MNEMONIC_WALLET.ko
    ));
    h.app.on_command(yk::ENROL_START);
    assert_eq!(h.app.screen, Screen::YubiKey);
    assert_eq!(wizard_step(&h), Some(WizardStep::Plan));
    unique_ids(&h.app.items());
    // (a) SIG = EVM 2, AUT = Bitcoin P2WPKH 0 (the default), 2 Solana accounts from index 1.
    h.app
        .yk_set_text(yw_engine::form::EditField::YkSigIndex, "2".to_owned());
    h.app
        .yk_set_text(yw_engine::form::EditField::YkSolCount, "2".to_owned());
    h.app
        .yk_set_text(yw_engine::form::EditField::YkSolStart, "1".to_owned());
    // An out-of-range index is refused on the plan screen.
    h.app
        .yk_set_text(yw_engine::form::EditField::YkAutIndex, "1000".to_owned());
    h.app.on_command(yk::PLAN_NEXT);
    assert_eq!(wizard_step(&h), Some(WizardStep::Plan));
    assert!(h.app.card.wizard.as_ref().unwrap().error.is_some());
    h.app
        .yk_set_text(yw_engine::form::EditField::YkAutIndex, "0".to_owned());
    h.app.on_command(yk::PLAN_NEXT);
    assert_eq!(wizard_step(&h), Some(WizardStep::Confirm));
    // (b) W05 (headless: the submission) → the key worker derives the preview; the card is
    // only identified (read-only, spec/10 §7.3) and its serial shown.
    h.submit(Purpose::YubiKey(YkPurpose::Mnemonic), &[ABOUT.as_bytes()]);
    yk_pump(&mut h, &mut seen);
    assert!(!cards.lock().unwrap()[0].saw_write());
    assert!(
        cards.lock().unwrap()[0]
            .log
            .iter()
            .all(|header| header[1] != 0x20),
        "no PIN was sent"
    );
    assert!(
        all_text(&h.app.items())
            .iter()
            .any(|text| text == "YubiKey #8800001 (펌웨어 5.7.4) — 이 YubiKey에만 씁니다.")
    );
    let wizard = h.app.card.wizard.as_ref().unwrap();
    let preview = wizard.preview.as_ref().unwrap();
    assert!(preview.same_as_vault);
    assert_eq!(preview.plan, Ok(()));
    let items = h.app.items();
    unique_ids(&items);
    let shown = all_text(&items);
    assert!(
        shown
            .iter()
            .any(|text| text == yw_engine::testkit::T_YK_SAME)
    );
    let evm2 = yw_core::bip32::preview_evm_address(
        ABOUT,
        None,
        yw_core::bip32::path::AccountIndex::new(2).unwrap(),
    )
    .unwrap()
    .to_checksum();
    let sol = match h
        .worker
        .handle(yw_engine::events::KeyJob::SolKeys {
            purpose: yw_engine::events::SolKeysPurpose::Scan,
            sources: [1, 2]
                .map(|index| {
                    yw_core::slip10::SolKeySource::Standard(
                        yw_core::bip32::path::AccountIndex::new(index).unwrap(),
                    )
                })
                .to_vec(),
        })
        .pop()
    {
        Some(KeyOutcome::SolKeys(_, Ok(keys))) => keys
            .into_iter()
            .map(|(_, address)| address.to_base58())
            .collect::<Vec<_>>(),
        _ => unreachable!("vault Solana keys"),
    };
    for expected in [
        "m/44'/60'/0'/0/2",
        evm2.as_str(),
        "m/84'/0'/0'/0/0",
        "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
        "m/44'/501'/1'/0'",
        sol[0].as_str(),
        "m/44'/501'/2'/0'",
        sol[1].as_str(),
    ] {
        assert!(
            shown.iter().any(|text| text == expected),
            "{expected} not shown"
        );
    }
    // The same-mnemonic warning blocks `다음` until it is acknowledged.
    let next = |h: &Harness| ctl(&h.app.items(), yk::CONFIRM_NEXT).unwrap().enabled;
    assert!(!next(&h));
    h.app.on_command(yk::CONFIRM_NEXT);
    yk_pump(&mut h, &mut seen);
    assert_eq!(wizard_step(&h), Some(WizardStep::Confirm));
    h.app.on_command(yk::SAME_ACK);
    assert!(next(&h));
    h.app.on_command(yk::CONFIRM_NEXT);
    yk_pump(&mut h, &mut seen);
    assert_eq!(wizard_step(&h), Some(WizardStep::Credentials));
    unique_ids(&h.app.items());
    // (d) `가져오기` → W12 admin PIN → the card job (factory management key for PIV).
    h.app.on_command(yk::IMPORT);
    h.submit(Purpose::YubiKey(YkPurpose::AdminPin), &[b"12345678"]);
    assert_eq!(wizard_step(&h), Some(WizardStep::Running));
    yk_pump(&mut h, &mut seen);
    assert_eq!(wizard_step(&h), Some(WizardStep::Result));
    let wizard = h.app.card.wizard.as_ref().unwrap();
    let record = wizard.enrolled.as_ref().unwrap().record.clone();
    assert_eq!(record.serial, 8_800_001);
    assert_eq!(record.slots.len(), 4);
    assert!(wizard.defaults.openpgp_admin && wizard.defaults.piv_pin);
    assert_eq!(h.app.card.records, core::slice::from_ref(&record));
    // The slots checked in 2/4 are folded under '슬롯·주소 자세히 ▸' (2026-11-10).
    assert!(!all_text(&h.app.items()).contains(&evm2));
    h.app.on_command(yk::RESULT_DETAILS);
    let items = h.app.items();
    unique_ids(&items);
    assert!(all_text(&items).contains(&evm2));
    // The accounts of the three tabs.
    assert!(h.app.account_rows().iter().any(|(pref, _, address, path)| {
        *pref == EvmAccountPref::Hardware(2)
            && *address == evm2
            && path == "m/44'/60'/0'/0/2 (YubiKey)"
    }));
    let sol_rows: Vec<(SolAccountId, String)> = h
        .app
        .sol_account_rows()
        .into_iter()
        .map(|(id, _, address)| (id, address.to_base58()))
        .collect();
    assert!(sol_rows.contains(&(SolAccountId::Hardware(1), sol[0].clone())));
    assert!(sol_rows.contains(&(SolAccountId::Hardware(2), sol[1].clone())));
    assert!(
        h.app
            .btc_dapp_rows()
            .iter()
            .any(|row| row.entry.address == "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu")
    );
    // "다시 확인": the public keys are read again (read-only).
    cards.lock().unwrap()[0].log.clear();
    h.app.on_command(yk::RECHECK);
    yk_pump(&mut h, &mut seen);
    assert!(!cards.lock().unwrap()[0].saw_write());
    let check = h.app.card.wizard.as_ref().unwrap().check.clone().unwrap();
    assert_eq!(check.len(), 4);
    assert!(check.iter().all(|line| line.ends_with('✓')), "{check:?}");
    // §9.3: the PIV PIN and PUK changed on the card; a wrong current value is refused.
    h.app.on_command(yk::CHANGE_PIV_PIN);
    h.submit(
        Purpose::YubiKey(YkPurpose::ChangePin(PinTarget::PivPin)),
        &[b"999999", b"654321", b"654321"],
    );
    yk_pump(&mut h, &mut seen);
    assert_eq!(cards.lock().unwrap()[0].piv_pin, b"123456");
    h.submit(
        Purpose::YubiKey(YkPurpose::ChangePin(PinTarget::PivPin)),
        &[b"123456", b"654321", b"654321"],
    );
    h.submit(
        Purpose::YubiKey(YkPurpose::ChangePin(PinTarget::PivPuk)),
        &[b"12345678", b"87654321", b"87654321"],
    );
    yk_pump(&mut h, &mut seen);
    assert_eq!(cards.lock().unwrap()[0].piv_pin, b"654321");
    assert_eq!(cards.lock().unwrap()[0].piv_puk, b"87654321");
    assert!(!h.app.card.wizard.as_ref().unwrap().defaults.piv_pin);
    // `완료`: the key worker forgets the words.
    finish_result(&mut h, yk::FINISH);
    yk_pump(&mut h, &mut seen);
    assert!(h.app.card.wizard.is_none());
    assert_eq!(
        h.app.screen,
        Screen::Settings(yw_engine::screen::SettingsSection::YubiKey)
    );
    let outcome = h
        .worker
        .handle(yw_engine::events::KeyJob::YubiKey(
            yw_engine::workers::key::yubikey::YkJob::Preview {
                mnemonic: None,
                slots: Vec::new(),
            },
        ))
        .pop();
    assert!(matches!(
        outcome,
        Some(KeyOutcome::YubiKey(
            yw_engine::workers::key::yubikey::YkOutcome::Preview(Err(_))
        ))
    ));
    let items = h.app.items();
    unique_ids(&items);
    assert!(has_text(
        &items,
        &format!("{} (m/44'/60'/0'/0/2) — #8800001 SIG", "EVM 계정 2")
    ));
    let _ = std::fs::remove_dir_all(&h.dir);
}

/// Leaving the wizard by any path (not `취소`/`완료`: here a plain screen change) ends it and the
/// key worker wipes the held 64-byte seed.
#[test]
fn yubikey_leaving_the_wizard_wipes_the_seed() {
    use crate::ui::screens_yubikey::ids as yk;
    use yw_engine::events::KeyJob;
    use yw_engine::wallet::app_yubikey::YkPurpose;
    use yw_engine::workers::key::yubikey::{YkJob, YkOutcome};

    let (mut h, _cards) = card_harness("yk-leave", 8_800_031);
    let mut seen = YkSeen::default();
    about_wallet(&mut h);
    h.app.on_command(yk::SECTION_YUBIKEY);
    h.pump();
    h.app.on_command(yk::ENROL_START);
    h.app.on_command(yk::PLAN_NEXT);
    h.submit(Purpose::YubiKey(YkPurpose::Mnemonic), &[ABOUT.as_bytes()]);
    yk_pump(&mut h, &mut seen);
    assert!(h.app.card.wizard.as_ref().unwrap().seed_held);
    let held = |h: &mut Harness| {
        matches!(
            h.worker
                .handle(KeyJob::YubiKey(YkJob::Preview {
                    mnemonic: None,
                    slots: Vec::new(),
                }))
                .pop(),
            Some(KeyOutcome::YubiKey(YkOutcome::Preview(Ok(_))))
        )
    };
    assert!(held(&mut h));
    h.app.set_screen(Screen::Main);
    assert!(h.app.card.wizard.is_none());
    yk_pump(&mut h, &mut seen);
    assert!(!held(&mut h), "the seed is wiped");
    // Left while the card job runs: the flow stays until the result, which then ends it off
    // screen (a banner) and wipes the seed.
    h.app.on_command(yk::SECTION_YUBIKEY);
    h.pump();
    h.app.on_command(yk::ENROL_START);
    h.app.on_command(yk::PLAN_NEXT);
    h.submit(Purpose::YubiKey(YkPurpose::Mnemonic), &[ABOUT.as_bytes()]);
    yk_pump(&mut h, &mut seen);
    h.app.on_command(yk::SAME_ACK);
    h.app.on_command(yk::CONFIRM_NEXT);
    yk_pump(&mut h, &mut seen);
    h.app.on_command(yk::IMPORT);
    h.submit(Purpose::YubiKey(YkPurpose::AdminPin), &[b"12345678"]);
    assert_eq!(
        wizard_step(&h),
        Some(yw_engine::wallet::app_yubikey::WizardStep::Running)
    );
    h.app.set_screen(Screen::Main);
    assert!(
        h.app.card.wizard.is_some(),
        "a running card job keeps its flow"
    );
    yk_pump(&mut h, &mut seen);
    assert!(h.app.card.wizard.is_none());
    assert_eq!(h.app.card.records.len(), 1, "the card was enrolled");
    assert!(!held(&mut h), "the seed is wiped when the result arrives");
    let _ = std::fs::remove_dir_all(&h.dir);
}

/// spec/10 §7.4: a planned slot holding a key the words do not derive is read at the
/// credentials step (no PIN) and shown with its addresses; `가져오기` waits for the checkbox and
/// the typed `영구 삭제`, and only then overwrites that key.
#[test]
fn yubikey_import_shows_the_key_it_would_overwrite() {
    use crate::ui::screens_yubikey::ids as yk;
    use yw_core::yubikey::plan::{CardSlot, PgpKey};
    use yw_engine::wallet::app_yubikey::{WizardStep, YkPurpose};

    let (mut h, cards) = card_harness("yk-occupied", 8_800_041);
    let mut seen = YkSeen::default();
    about_wallet(&mut h);
    // Another program's secp256k1 key in AUT (the default plan puts Bitcoin 0 there).
    let foreign = [0x11; 32];
    {
        let card = &mut cards.lock().unwrap()[0];
        card.pgp_attributes[2] = yw_core::yubikey::openpgp::secp256k1_attributes();
        card.pgp_keys[2] = Some(foreign);
    }
    h.app.on_command(yk::SECTION_YUBIKEY);
    h.pump();
    h.app.on_command(yk::ENROL_START);
    h.app.on_command(yk::PLAN_NEXT);
    h.submit(Purpose::YubiKey(YkPurpose::Mnemonic), &[ABOUT.as_bytes()]);
    yk_pump(&mut h, &mut seen);
    h.app.on_command(yk::SAME_ACK);
    h.app.on_command(yk::CONFIRM_NEXT);
    yk_pump(&mut h, &mut seen);
    assert_eq!(wizard_step(&h), Some(WizardStep::Credentials));
    let occupants = h.app.card.wizard.as_ref().unwrap().occupants().to_vec();
    assert_eq!(occupants.len(), 1);
    assert_eq!(occupants[0].slot, CardSlot::OpenPgp(PgpKey::Aut));
    let foreign_evm = yw_core::yubikey::plan::evm_address(&occupants[0].public.unwrap())
        .unwrap()
        .to_checksum();
    {
        let card = &cards.lock().unwrap()[0];
        assert!(!card.saw_write() && !card.log.iter().any(|header| header[1] == 0x20));
    }
    let items = h.app.items();
    unique_ids(&items);
    assert!(has_text(&items, yw_engine::testkit::T_YK_OCCUPIED));
    assert!(all_text(&items).contains(&foreign_evm), "the key's address");
    assert!(!ctl(&items, yk::IMPORT).unwrap().enabled);
    h.app.on_command(yk::OVERWRITE_ACK);
    assert!(ctl(&h.app.items(), yk::IMPORT).unwrap().enabled);
    // The word must be typed exactly; nothing is asked or sent before.
    h.app
        .yk_set_text(yw_engine::form::EditField::YkOverwrite, "삭제".to_owned());
    h.app.on_command(yk::IMPORT);
    assert!(h.app.card.wizard.as_ref().unwrap().error.is_some());
    assert!(h.app.secret_purpose().is_none());
    h.app.yk_set_text(
        yw_engine::form::EditField::YkOverwrite,
        "영구 삭제".to_owned(),
    );
    h.app.on_command(yk::IMPORT);
    h.submit(Purpose::YubiKey(YkPurpose::AdminPin), &[b"12345678"]);
    yk_pump(&mut h, &mut seen);
    assert_eq!(wizard_step(&h), Some(WizardStep::Result));
    assert_eq!(h.app.card.records.len(), 1);
    assert_ne!(cards.lock().unwrap()[0].pgp_keys[2], Some(foreign));
    let _ = std::fs::remove_dir_all(&h.dir);
}

/// spec/10 §3.4, §3.5, §7.1-3: on a second card the same path is refused unless it is a backup
/// copy; the "백업 복사본" of the first card's plan enrols the second emulator card; the list
/// shows both holders; removing the first card's record asks the password and keeps the
/// accounts (the copy still holds them); a card with a custom management key needs it typed;
/// "PIV 관리 키 자동 보호" stores a new key PIN-protected, "8자리 하나로 통일" sets the four PINs,
/// and the next enrolment of that card asks only the PIV PIN.
#[test]
#[expect(clippy::too_many_lines, reason = "one multi-card scenario")]
fn yubikey_backup_copy_removal_and_management_key() {
    use crate::ui::screens_yubikey::ids as yk;
    use yw_core::yubikey::mock::MockCard;
    use yw_engine::wallet::app_yubikey::{WizardStep, YkPurpose};

    let (mut h, cards) = card_harness("yk-backup", 8_800_011);
    let mut seen = YkSeen::default();
    about_wallet(&mut h);
    h.app.on_command(yk::SECTION_YUBIKEY);
    h.pump();
    h.app.on_command(yk::ENROL_START);
    // Card A: SIG = EVM 0, AUT = none, no PIV.
    h.app.on_command(crate::ui::screens_yubikey::ids::pgp_id(
        yw_core::yubikey::plan::PgpKey::Aut,
        yw_engine::wallet::app_yubikey::PgpAction::Kind(
            yw_engine::wallet::app_yubikey::PgpKind::None,
        ),
    ));
    h.app
        .yk_set_text(yw_engine::form::EditField::YkSolCount, "0".to_owned());
    h.app.on_command(yk::PLAN_NEXT);
    h.submit(Purpose::YubiKey(YkPurpose::Mnemonic), &[ABOUT.as_bytes()]);
    yk_pump(&mut h, &mut seen);
    h.app.on_command(yk::SAME_ACK);
    h.app.on_command(yk::CONFIRM_NEXT);
    yk_pump(&mut h, &mut seen);
    h.app.on_command(yk::IMPORT);
    h.submit(Purpose::YubiKey(YkPurpose::AdminPin), &[b"12345678"]);
    yk_pump(&mut h, &mut seen);
    assert_eq!(h.app.card.records.len(), 1);
    // `다른 YubiKey 등록(백업)`: back to the plan with the copy of card A; first without it.
    h.app.on_command(yk::ANOTHER);
    assert_eq!(wizard_step(&h), Some(WizardStep::Plan));
    assert_eq!(
        h.app.card.wizard.as_ref().unwrap().backup_of,
        Some(8_800_011)
    );
    h.app.on_command(yk::BACKUP_TOGGLE);
    assert_eq!(h.app.card.wizard.as_ref().unwrap().backup_of, None);
    // Index 0 by default although card A holds EVM 0 (2026-11-14; the next unused index before):
    // the wizard cannot know which recovery words the next card uses.
    let wizard = h.app.card.wizard.as_ref().unwrap();
    assert_eq!(
        (
            wizard.sig.index_text.as_str(),
            wizard.aut.index_text.as_str(),
            wizard.sol_start_text.as_str()
        ),
        ("0", "0", "0")
    );
    h.app.on_command(yk::PLAN_NEXT);
    yk_pump(&mut h, &mut seen);
    // A key card A holds is shown as such and does not stop the plan (2026-11-12; refused as
    // `PathOnOtherCard` before).
    let preview = h.app.card.wizard.as_ref().unwrap().preview.clone().unwrap();
    assert_eq!(preview.plan, Ok(()));
    h.app.on_command(yk::SAME_ACK);
    // (`다음` itself stays off: the card on the reader is card A, already enrolled.)
    assert!(h.app.card.wizard.as_ref().unwrap().can_continue());
    assert!(h.app.items().iter().any(
        |item| matches!(item, Item::Field(_, value) if value.starts_with("이미 다른 YubiKey에 있음"))
    ));
    // The backup copy (the words are still held: no W05).
    h.app.on_command(yk::CONFIRM_BACK);
    h.app.on_command(yk::BACKUP_TOGGLE);
    h.app.on_command(yk::PLAN_NEXT);
    yk_pump(&mut h, &mut seen);
    assert_eq!(
        h.app
            .card
            .wizard
            .as_ref()
            .unwrap()
            .preview
            .as_ref()
            .unwrap()
            .plan,
        Ok(())
    );
    *cards.lock().unwrap() = vec![MockCard::new(8_800_012)];
    h.app.on_command(yk::SAME_ACK);
    h.app.on_command(yk::CONFIRM_NEXT);
    yk_pump(&mut h, &mut seen);
    h.app.on_command(yk::IMPORT);
    h.submit(Purpose::YubiKey(YkPurpose::AdminPin), &[b"12345678"]);
    yk_pump(&mut h, &mut seen);
    assert_eq!(h.app.card.records.len(), 2);
    let role = h.app.card.records[1].slots[0].role;
    assert_eq!(
        yw_engine::yubikey::holders(&h.app.card.records, role),
        [8_800_011, 8_800_012]
    );
    // A second copy of the same card is refused at the card (already enrolled).
    h.app.on_command(yk::ANOTHER);
    h.app.on_command(yk::PLAN_NEXT);
    yk_pump(&mut h, &mut seen);
    h.app.on_command(yk::SAME_ACK);
    h.app.on_command(yk::CONFIRM_NEXT);
    yk_pump(&mut h, &mut seen);
    h.app.on_command(yk::IMPORT);
    cards.lock().unwrap()[0].log.clear();
    h.submit(Purpose::YubiKey(YkPurpose::AdminPin), &[b"12345678"]);
    yk_pump(&mut h, &mut seen);
    let failure = h.app.card.wizard.as_ref().unwrap().failure.clone().unwrap();
    assert!(failure.contains("이미 등록되어"), "{failure}");
    assert!(
        !cards.lock().unwrap()[0].saw_write(),
        "refused before any write"
    );
    assert_eq!(h.app.card.records.len(), 2);
    h.app.on_command(yk::WIZARD_CANCEL);
    yk_pump(&mut h, &mut seen);
    let items = h.app.items();
    assert!(has_text(&items, "#8800011 SIG, #8800012 SIG(백업)"));
    // Card names (2026-11-15, spec/10 §8): `이름 바꾸기` of card B; a name with `#` and a name
    // card A already uses are refused; the header, the per-account holders and the removal
    // texts then show `name (#serial)`, and the name survives a meta save and reload.
    assert_eq!(
        super::enter_primary(yk::CARD_NAME_EDIT),
        Some(yk::CARD_NAME_SAVE)
    );
    h.app.on_command(yk::RENAME_CARD_BASE + 1);
    assert_eq!(h.app.card.rename, Some(8_800_012));
    assert!(ctl(&h.app.items(), yk::CARD_NAME_EDIT).is_some());
    assert!(
        ctl(&h.app.items(), yk::CARD_NAME_CLEAR).is_none(),
        "no name yet"
    );
    // (2026-11-24, S5-6: typed with its `EN_CHANGE`, as the window sends it; a press no
    // longer reads the edits.)
    h.app.controls.type_text(yk::CARD_NAME_EDIT, "#8800011");
    h.app.on_edit_notify(yk::CARD_NAME_EDIT);
    h.app.on_command(yk::CARD_NAME_SAVE);
    assert_eq!(
        h.app.info.as_deref(),
        Some(yw_engine::wallet::app_yubikey::text::CARD_NAME_INVALID.ko)
    );
    assert!(h.app.meta.as_ref().unwrap().hw_card_names.is_empty());
    h.app.controls.type_text(yk::CARD_NAME_EDIT, " 백업 ");
    h.app.on_edit_notify(yk::CARD_NAME_EDIT);
    h.app.on_command(yk::CARD_NAME_SAVE);
    yk_pump(&mut h, &mut seen);
    assert_eq!(h.app.card.rename, None);
    assert_eq!(h.app.card_name(8_800_012), "백업 (#8800012)");
    assert_eq!(h.app.card_name(8_800_011), "#8800011");
    h.app.on_command(yk::RENAME_CARD_BASE);
    h.app.controls.type_text(yk::CARD_NAME_EDIT, "백업");
    h.app.on_edit_notify(yk::CARD_NAME_EDIT);
    h.app.on_command(yk::CARD_NAME_SAVE);
    assert!(
        h.app
            .info
            .as_deref()
            .is_some_and(|info| info.contains("'백업'")),
        "{:?}",
        h.app.info
    );
    assert_eq!(h.app.card.rename, Some(8_800_011), "the edit stays open");
    h.app.on_command(yk::CARD_NAME_CANCEL);
    assert_eq!(h.app.card.rename, None);
    let items = h.app.items();
    assert!(has_text(&items, "#8800011 SIG, 백업 (#8800012) SIG(백업)"));
    assert!(items.iter().any(
        |item| matches!(item, Item::CardStart(Some(title)) if title == "YubiKey 백업 (#8800012)")
    ));
    // Saved to disk: the name comes back from a reload of meta.
    h.app.meta.as_mut().unwrap().hw_card_names.clear();
    h.app.request_meta();
    yk_pump(&mut h, &mut seen);
    assert_eq!(
        h.app.meta.as_ref().unwrap().card_name(8_800_012),
        Some("백업")
    );
    // Remove card A's record: overlay, W03 (a wrong password first), the copy keeps the account.
    h.app.on_command(yk::REMOVE_BASE);
    assert_eq!(h.app.screen, Screen::Confirm(Confirm::RemoveYubiKey));
    // The particle follows the name before `(#serial)` (백업 → 으로).
    assert!(has_text(
        &h.app.items(),
        "YubiKey 백업 (#8800012)으로 계속 서명"
    ));
    let id = h.app.card.record_ids[0];
    h.app.on_command(ids::CONFIRM_YES);
    h.submit(
        Purpose::ConfirmPassword(PasswordAction::RemoveHardwareKey(id)),
        &[WRONG],
    );
    yk_pump(&mut h, &mut seen);
    assert_eq!(h.app.card.records.len(), 2);
    h.submit(
        Purpose::ConfirmPassword(PasswordAction::RemoveHardwareKey(id)),
        &[WALLET_PW],
    );
    yk_pump(&mut h, &mut seen);
    assert_eq!(h.app.card.records.len(), 1);
    assert_eq!(h.app.card.records[0].serial, 8_800_012);
    assert!(
        h.app
            .account_rows()
            .iter()
            .any(|(pref, ..)| *pref == EvmAccountPref::Hardware(0))
    );
    // Card A again (record removed), now with PIV: change its management key first.
    {
        let mut inserted = cards.lock().unwrap();
        let mut card_a = MockCard::new(8_800_011);
        card_a.mgmt_key = vec![0x42; 24];
        *inserted = vec![card_a];
    }
    h.app.on_command(yk::ENROL_START);
    h.app.on_command(crate::ui::screens_yubikey::ids::pgp_id(
        yw_core::yubikey::plan::PgpKey::Sig,
        yw_engine::wallet::app_yubikey::PgpAction::Kind(
            yw_engine::wallet::app_yubikey::PgpKind::None,
        ),
    ));
    h.app.on_command(crate::ui::screens_yubikey::ids::pgp_id(
        yw_core::yubikey::plan::PgpKey::Aut,
        yw_engine::wallet::app_yubikey::PgpAction::Kind(
            yw_engine::wallet::app_yubikey::PgpKind::None,
        ),
    ));
    h.app.on_command(yk::PLAN_NEXT);
    h.submit(Purpose::YubiKey(YkPurpose::Mnemonic), &[ABOUT.as_bytes()]);
    yk_pump(&mut h, &mut seen);
    h.app.on_command(yk::SAME_ACK);
    h.app.on_command(yk::CONFIRM_NEXT);
    yk_pump(&mut h, &mut seen);
    // The probe saw a custom key; picking the factory key anyway fails: nothing is written,
    // the failure is shown.
    assert!(!h.app.card.wizard.as_ref().unwrap().default_management);
    h.app.on_command(yk::MGMT_DEFAULT);
    h.app.on_command(yk::IMPORT);
    yk_pump(&mut h, &mut seen);
    assert!(h.app.card.wizard.as_ref().unwrap().failure.is_some());
    assert_eq!(h.app.card.records.len(), 1);
    h.app.on_command(yk::RETRY);
    yk_pump(&mut h, &mut seen);
    h.app.on_command(yk::MGMT_CUSTOM);
    h.app.on_command(yk::IMPORT);
    h.submit(
        Purpose::YubiKey(YkPurpose::ManagementKey),
        &["42".repeat(24).as_bytes()],
    );
    yk_pump(&mut h, &mut seen);
    assert_eq!(h.app.card.records.len(), 2);
    // §9.3 on the result screen ("하나씩 따로"): "PIV 관리 키 자동 보호" — a random key made on
    // this PC and stored PIN-protected on the card; the user never sees or types it. A custom
    // key the wallet does not know is refused first.
    // 2026-11-10: only some secrets were seen at their factory values (the PIV PIN; the
    // management key is custom), so the card starts in "하나씩 따로", the factory ones marked.
    let items = h.app.items();
    assert!(
        ctl(&items, yk::SET_PINS).is_none(),
        "separate mode by default"
    );
    assert_eq!(
        ctl(&items, yk::CHANGE_PIV_PIN).map(|ctl| ctl.text.clone()),
        Some("PIV PIN (공장값 — 바꿔야 함)".to_owned())
    );
    assert!(ctl(&items, yk::CHANGE_MGMT).is_some());
    h.app.on_command(yk::CHANGE_MGMT);
    h.submit(Purpose::YubiKey(YkPurpose::ProtectManagement), &[b"123456"]);
    yk_pump(&mut h, &mut seen);
    assert_eq!(cards.lock().unwrap()[0].mgmt_key, [0x42; 24]);
    {
        let mut inserted = cards.lock().unwrap();
        inserted[0].mgmt_key = yw_core::yubikey::piv::DEFAULT_MANAGEMENT_KEY.to_vec();
    }
    h.app.card.wizard.as_mut().unwrap().defaults.piv_management = true;
    h.submit(Purpose::YubiKey(YkPurpose::ProtectManagement), &[b"123456"]);
    yk_pump(&mut h, &mut seen);
    {
        use yw_core::yubikey::piv::{OBJECT_PRINTED, parse_protected_key};
        let card = &cards.lock().unwrap()[0];
        assert_ne!(card.mgmt_key, yw_core::yubikey::piv::DEFAULT_MANAGEMENT_KEY);
        let stored = parse_protected_key(card.piv_object(OBJECT_PRINTED).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(stored.as_slice(), card.mgmt_key.as_slice());
    }
    assert!(!h.app.card.wizard.as_ref().unwrap().defaults.piv_management);
    // "8자리 하나로 통일" from the factory values: PIV PIN, PUK, (key already protected:
    // skipped), OpenPGP admin and user — one value everywhere.
    h.app.on_command(yk::PINS_UNIFIED);
    h.app.on_command(yk::SET_PINS);
    h.submit(
        Purpose::YubiKey(YkPurpose::SetPins),
        &[b"", b"80808080", b"80808080"],
    );
    yk_pump(&mut h, &mut seen);
    {
        let card = &cards.lock().unwrap()[0];
        for value in [&card.piv_pin, &card.piv_puk, &card.pw3, &card.pw1] {
            assert_eq!(value.as_slice(), b"80808080");
        }
    }
    let wizard = h.app.card.wizard.as_ref().unwrap();
    assert!(!wizard.defaults.piv_pin && !wizard.defaults.openpgp_admin);
    assert!(
        wizard
            .notes
            .iter()
            .any(|note| note
                .starts_with("바꾼 것: PIV PIN, PIV PUK, OpenPGP 관리자 PIN, OpenPGP PIN.")),
        "{:?}",
        wizard.notes
    );
    // The next enrolment of this card asks only the PIV PIN for the management key.
    h.app.on_command(yk::RETRY);
    yk_pump(&mut h, &mut seen);
    yk_pump(&mut h, &mut seen);
    assert!(h.app.card.wizard.as_ref().unwrap().management_protected());
    assert!(
        all_text(&h.app.items())
            .iter()
            .any(|text| text == "관리 키: PIN으로 보호됨 — PIV PIN만 입력")
    );
    let _ = std::fs::remove_dir_all(&h.dir);
}

/// spec/10 §7.1-1: the YubiKey-only wallet from the first-run screen — 24 new words (W08), the
/// in-memory four-word check (a wrong answer asks again), the wizard with the defaults, the card,
/// then `create_with_hardware`: no recovery words in the vault, one `YubiKey` record, the accounts
/// from the slot map; after a restart and unlock they are the same. A lock before the end wipes
/// the words in the key worker.
#[test]
#[expect(clippy::too_many_lines, reason = "one wallet-creation scenario")]
fn yubikey_only_wallet_from_the_first_run_screen() {
    use crate::ui::screens_yubikey::ids as yk;
    use yw_engine::wallet::app_yubikey::{WizardStep, YkPurpose};
    use yw_engine::workers::key::yubikey::{YkJob, YkOutcome};

    let (mut h, cards) = card_harness("yk-wallet", 8_800_021);
    let mut seen = YkSeen::default();
    assert_eq!(h.app.screen, Screen::FirstRun);
    let items = h.app.items();
    assert!(has_text(&items, yw_engine::testkit::T_YK_WALLET));
    // A lock in the middle wipes everything: the words are gone from the key worker.
    h.app.on_command(yk::NEW_WALLET);
    assert_eq!(h.app.screen, Screen::YubiKeyWalletIntro);
    unique_ids(&h.app.items());
    h.app.on_command(yk::NEW_WALLET_START);
    h.submit(Purpose::YubiKey(YkPurpose::NewPassword), &[WALLET_PW]);
    yk_pump(&mut h, &mut seen);
    assert!(seen.words.is_some());
    h.app.lock(LockReason::Manual);
    yk_pump(&mut h, &mut seen);
    assert!(matches!(
        h.worker
            .handle(yw_engine::events::KeyJob::YubiKey(YkJob::Challenge))
            .pop(),
        Some(KeyOutcome::YubiKey(YkOutcome::Challenge(Err(_))))
    ));
    assert_eq!(h.app.screen, Screen::FirstRun);
    // Again, to the end.
    h.app.on_command(yk::NEW_WALLET);
    h.app.on_command(yk::NEW_WALLET_START);
    h.submit(Purpose::YubiKey(YkPurpose::NewPassword), &[WALLET_PW]);
    yk_pump(&mut h, &mut seen);
    let words: Vec<String> = seen
        .words
        .clone()
        .unwrap()
        .split(' ')
        .map(str::to_owned)
        .collect();
    assert_eq!(words.len(), 24);
    // W08's 2 s hold → the challenge (W10); a wrong answer → new positions.
    h.app.yk_hold_complete(YkPurpose::ShowWords);
    yk_pump(&mut h, &mut seen);
    let answer = |positions: [u8; 4]| -> Vec<Vec<u8>> {
        positions
            .iter()
            .map(|position| words[usize::from(*position) - 1].as_bytes().to_vec())
            .collect()
    };
    let positions = seen.positions.take().unwrap();
    let mut wrong = answer(positions);
    wrong[0] = if wrong[0] == b"zoo" {
        b"zone".to_vec()
    } else {
        b"zoo".to_vec()
    };
    let refs: Vec<&[u8]> = wrong.iter().map(Vec::as_slice).collect();
    h.submit(Purpose::YubiKey(YkPurpose::Backup), &refs);
    yk_pump(&mut h, &mut seen);
    assert!(h.app.card.wizard.is_none());
    let right = answer(seen.positions.take().unwrap());
    let refs: Vec<&[u8]> = right.iter().map(Vec::as_slice).collect();
    h.submit(Purpose::YubiKey(YkPurpose::Backup), &refs);
    yk_pump(&mut h, &mut seen);
    assert_eq!(h.app.screen, Screen::YubiKey);
    assert_eq!(wizard_step(&h), Some(WizardStep::Plan));
    assert_eq!(h.app.mode, AppMode::NoVault);
    // The defaults: SIG = EVM 0, AUT = Bitcoin P2WPKH 0, Solana 0; no W05 (the words are held).
    h.app.on_command(yk::PLAN_NEXT);
    yk_pump(&mut h, &mut seen);
    let preview = h.app.card.wizard.as_ref().unwrap().preview.clone().unwrap();
    assert!(!preview.same_as_vault);
    let paths: Vec<&str> = preview
        .lines
        .iter()
        .map(|line| line.path.as_str())
        .collect();
    assert_eq!(
        paths,
        ["m/44'/60'/0'/0/0", "m/84'/0'/0'/0/0", "m/44'/501'/0'/0'"]
    );
    h.app.on_command(yk::CONFIRM_NEXT);
    yk_pump(&mut h, &mut seen);
    h.app.on_command(yk::IMPORT);
    h.submit(Purpose::YubiKey(YkPurpose::AdminPin), &[b"12345678"]);
    yk_pump(&mut h, &mut seen);
    assert!(matches!(h.app.mode, AppMode::Unlocked { .. }));
    let wizard = h.app.card.wizard.as_ref().unwrap();
    assert!(wizard.created && wizard.failure.is_none());
    assert!(!h.app.keys.has_mnemonic);
    assert_eq!(h.app.card.records.len(), 1);
    assert!(h.app.settings.bitcoin.enabled);
    let accounts = |h: &Harness| {
        let evm: Vec<String> = h
            .app
            .account_rows()
            .into_iter()
            .map(|(_, _, address, _)| address)
            .collect();
        let sol: Vec<String> = h
            .app
            .sol_account_rows()
            .into_iter()
            .map(|(_, _, address)| address.to_base58())
            .collect();
        let btc: Vec<String> = h
            .app
            .btc_dapp_rows()
            .into_iter()
            .map(|row| row.entry.address)
            .collect();
        (evm, sol, btc)
    };
    let before = accounts(&h);
    assert_eq!(before.0.len(), 1);
    assert_eq!(before.1.len(), 1);
    assert!(before.2.iter().any(|address| address.starts_with("bc1q")));
    let items = h.app.items();
    unique_ids(&items);
    assert!(has_text(&items, "YubiKey 지갑을 만들었습니다"));
    // spec/10 §9.3: the new wallet does not finish before its PIN setup (no skip).
    assert!(!ctl(&items, yk::FINISH).unwrap().enabled);
    assert!(!ctl(&items, yk::ANOTHER).unwrap().enabled);
    h.app.on_command(yk::FINISH);
    assert!(h.app.card.wizard.is_some());
    h.app.on_command(yk::SET_PINS);
    yk_pump(&mut h, &mut seen);
    h.submit(
        Purpose::YubiKey(YkPurpose::SetPins),
        &[b"", b"24681357", b"24681357"],
    );
    yk_pump(&mut h, &mut seen);
    assert!(h.app.card.wizard.as_ref().unwrap().pins_done());
    assert!(ctl(&h.app.items(), yk::FINISH).unwrap().enabled);
    h.app.on_command(yk::FINISH);
    yk_pump(&mut h, &mut seen);
    // S08 like the other first-run paths (2026-11-08), then the main screen.
    assert_eq!(h.app.screen, Screen::Done);
    assert!(has_text(&h.app.items(), "YubiKey 지갑을 만들었습니다"));
    h.app.on_command(ids::DONE_CONTINUE);
    yk_pump(&mut h, &mut seen);
    assert_eq!(h.app.screen, Screen::Main);
    // The vault has no recovery words: the worker's meta load says so.
    assert!(matches!(
        h.worker.handle(yw_engine::events::KeyJob::LoadMeta).pop(),
        Some(KeyOutcome::Meta(Ok(loaded))) if !loaded.has_mnemonic
    ));
    // Restart: a new app and worker on the same folder, unlock, the same accounts.
    h.app.lock(LockReason::Manual);
    yk_pump(&mut h, &mut seen);
    let dir = h.dir.clone();
    let worker = KeyWorker::new(&dir, file_deps()).with_card_source(Box::new(
        yw_engine::yubikey::MockSource {
            cards: std::sync::Arc::clone(&cards),
        },
    ));
    let mut again = Harness {
        app: app_at(&dir),
        worker,
        dir: dir.clone(),
        phrase: None,
        address: None,
    };
    again.app.settings.bitcoin.enabled = true;
    again.app.key(yw_engine::events::KeyJob::Load);
    again.pump();
    again.submit(Purpose::Unlock, &[WALLET_PW]);
    again.pump();
    assert!(matches!(again.app.mode, AppMode::Unlocked { .. }));
    assert_eq!(accounts(&again), before);
    assert_eq!(again.app.card.records.len(), 1);
}

/// 2026-11-10 (batch 1): the new `YubiKey` wallet's wizard `취소` after the words were shown asks
/// first (`Confirm::YkAbandon`) — nothing is discarded yet and `계속 만들기` returns to the wizard
/// with the words held —; `그만두기` discards them (`YkJob::Discard`) and S01 says the paper
/// belongs to no wallet.
#[test]
fn yubikey_new_wallet_cancel_after_the_words_asks_first() {
    use crate::ui::screens_yubikey::ids as yk;
    use yw_engine::events::KeyJob;
    use yw_engine::testkit::T_YK_WORDS_UNUSED;
    use yw_engine::wallet::app_yubikey::YkPurpose;
    use yw_engine::workers::key::yubikey::{YkJob, YkOutcome};

    let (mut h, _cards) = card_harness("yk-abandon", 8_800_041);
    let mut seen = YkSeen::default();
    h.app.on_command(yk::NEW_WALLET);
    h.app.on_command(yk::NEW_WALLET_START);
    h.submit(Purpose::YubiKey(YkPurpose::NewPassword), &[WALLET_PW]);
    yk_pump(&mut h, &mut seen);
    let words: Vec<String> = seen
        .words
        .clone()
        .unwrap()
        .split(' ')
        .map(str::to_owned)
        .collect();
    h.app.yk_hold_complete(YkPurpose::ShowWords);
    yk_pump(&mut h, &mut seen);
    let answer: Vec<Vec<u8>> = seen
        .positions
        .take()
        .unwrap()
        .iter()
        .map(|position| words[usize::from(*position) - 1].as_bytes().to_vec())
        .collect();
    let refs: Vec<&[u8]> = answer.iter().map(Vec::as_slice).collect();
    h.submit(Purpose::YubiKey(YkPurpose::Backup), &refs);
    yk_pump(&mut h, &mut seen);
    assert_eq!(h.app.screen, Screen::YubiKey);
    let held = |h: &mut Harness| {
        matches!(
            h.worker
                .handle(KeyJob::YubiKey(YkJob::Preview {
                    mnemonic: None,
                    slots: Vec::new(),
                }))
                .pop(),
            Some(KeyOutcome::YubiKey(YkOutcome::Preview(Ok(_))))
        )
    };
    h.app.on_command(yk::WIZARD_CANCEL);
    assert_eq!(h.app.screen, Screen::Confirm(Confirm::YkAbandon));
    assert!(h.app.key_queue.is_empty(), "no Discard yet");
    assert!(held(&mut h));
    h.app.on_command(ids::CONFIRM_NO);
    assert_eq!(h.app.screen, Screen::YubiKey);
    assert!(h.app.card.wizard.is_some() && held(&mut h));
    h.app.on_command(yk::WIZARD_CANCEL);
    h.app.on_command(ids::CONFIRM_YES);
    assert_eq!(h.app.screen, Screen::FirstRun);
    assert!(h.app.card.wizard.is_none());
    yk_pump(&mut h, &mut seen);
    assert!(!held(&mut h), "the words are wiped");
    assert!(has_text(&h.app.items(), T_YK_WORDS_UNUSED));
}

/// spec/10 §10 with spec/03 §11.3: the approval window's `YubiKey로 서명` badge (holders, touches)
/// is app chrome computed from the request's signer — the digested display of a `YubiKey`
/// request is the core's own and names no card; a Solana `YubiKey` recipient is `내 계정(YubiKey)`.
#[test]
fn yubikey_badge_is_chrome_and_the_solana_note() {
    use yw_core::approval::{ApprovalId, ApprovalKind, ApprovalOrigin};
    use yw_core::bip32::path::AccountIndex;
    use yw_core::vault::EvmKeySource;
    use yw_core::yubikey::plan::KeyRole;
    use yw_engine::wallet::app_card::card_badge;

    let (mut worker, _cards, dir, _) =
        yw_engine::testkit::yubikey_wallet(temp_dir("yk-badge"), file_deps());
    let Some(KeyOutcome::HardwareKeys(Ok(keys))) =
        worker.handle(yw_engine::events::KeyJob::HardwareKeys).pop()
    else {
        unreachable!("records");
    };
    let records: Vec<_> = keys.into_iter().map(|key| key.record).collect();
    let role = KeyRole::Evm {
        index: AccountIndex::ZERO,
        btc: None,
    };
    assert_eq!(
        card_badge(yw_core::lang::Lang::Ko, (&records, &[]), role, 1),
        "YubiKey로 서명 예정 · #7700011 · 터치 1회"
    );
    assert_eq!(
        card_badge(yw_core::lang::Lang::Ko, (&[], &[]), role, 3),
        "YubiKey로 서명 예정 · 터치 3회"
    );
    // A named card (2026-11-15): its name with the serial — still chrome, outside the digest.
    let names = [(7_700_011, "메인".to_owned())];
    assert_eq!(
        card_badge(yw_core::lang::Lang::Ko, (&records, &names), role, 1),
        "YubiKey로 서명 예정 · 메인 (#7700011) · 터치 1회"
    );
    assert_eq!(
        card_badge(yw_core::lang::Lang::En, (&records, &names), role, 2),
        "YubiKey required to sign · 메인 (#7700011) · 2 touch(es)"
    );
    let chain = yw_core::evm::chain::sepolia();
    let tx = yw_core::evm::tx::Eip1559Tx {
        chain_id: 11_155_111,
        nonce: 0,
        max_priority_fee_per_gas: U256::from_u64(1),
        max_fee_per_gas: U256::from_u64(2),
        gas_limit: 21_000,
        to: parse_address("0x9858EfFD232B4033E47d90003D41EC34EcaEda94").unwrap(),
        value: U256::from_u64(1),
        data: Vec::new(),
        access_list: Vec::new(),
    };
    let draft = yw_core::approval::build_evm_tx_request(
        yw_core::lang::Lang::Ko,
        ApprovalId::random().unwrap(),
        ApprovalOrigin::App,
        EvmKeySource::Hardware(AccountIndex::ZERO),
        parse_address("0x9858EfFD232B4033E47d90003D41EC34EcaEda94").unwrap(),
        ApprovalKind::EvmTransaction,
        &chain,
        &yw_core::evm::decode::DecodedTx {
            call: yw_core::evm::decode::decode_call(&chain, &tx.to, &tx.data),
            tx: tx.clone(),
        },
        &yw_core::evm::simulate::SimResult::skipped(),
        &yw_core::approval::ChainFacts::default(),
        Vec::new(),
        1_790_000_000_000,
    )
    .unwrap();
    assert_eq!(
        yw_engine::yubikey::role_of(&draft.signer, &draft.payload),
        Some(role)
    );
    assert!(
        !draft
            .display
            .fields
            .iter()
            .any(|field| field.value.contains("YubiKey"))
            && !draft.display.title.contains("YubiKey")
    );
    // The send form's recipient note of a YubiKey Solana account.
    let (mut app, other) = unlocked_app("yk-sol-note", false);
    if let Some(meta) = app.meta.as_mut() {
        meta.hw_accounts.sol.push(yw_engine::meta::Account {
            index: 0,
            label: "Solana 2".to_owned(),
            address: "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk".to_owned(),
            hidden: false,
        });
        meta.prefs.tab = Tab::Sol;
    }
    app.sol.send.to_text = "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk".to_owned();
    app.sol_validate_send();
    app.screen = Screen::SolSend;
    assert!(has_text(&app.items(), "내 계정(YubiKey): Solana 2"));
    drop(worker);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(other);
}

/// The meta an older build (2026-10-31) wrote with a new wallet: no settings snapshot, no
/// `hardware`, no token view.
fn old_build_meta(address: &str) -> String {
    format!(
        r#"{{"schema":"yw-meta/3","evm_accounts":[{{"index":0,"label":"계정 1","address":"{address}","hidden":false}}],"evm_raw_accounts":[],"sol_accounts":[],"sol_raw_accounts":[],"btc":null,"address_book":[],"connected_sites":[],"tokens":{{}},"activity":{{}},"prefs":{{"evm_account":{{"index":0}},"sol_account":0,"tab":"evm"}}}}"#
    )
}

/// 2026-11-05 field report: wallet created, `다 적었습니다` held (`backup.written_ack`), app
/// closed before the word quiz; the new build starts → S07 → unlock → `BackupPending`. S04 must
/// show at once, and its `받기` (S12) must show account 0 instead of waiting forever for a meta
/// that `BackupPending` never requested; `← 메인으로` returns to S04 (never a `Processing`
/// screen that only an `Unlocked` meta answer would leave). A wait that does not end shows
/// T-WAIT-STALLED after `WAIT_TIMEOUT_MS`.
#[test]
#[expect(clippy::too_many_lines, reason = "one field report, step by step")]
fn backup_pending_after_restart_shows_s04_and_receive() {
    use yw_engine::testkit::screen::reset::T_WAIT_STALLED;
    use yw_engine::wallet::app_reset::WAIT_TIMEOUT_MS;

    let dir = temp_dir("bp-restart");
    {
        // The first run: create, `다 적었습니다` (the challenge is asked for), quit before the quiz.
        let mut first = Harness {
            app: app_at(&dir),
            worker: KeyWorker::new(&dir, file_deps()),
            dir: temp_dir("bp-restart-unused"),
            phrase: None,
            address: None,
        };
        first.app.key(yw_engine::events::KeyJob::Load);
        first.pump();
        first.submit(Purpose::CreatePassword, &[WALLET_PW]);
        first.pump();
        assert_eq!(first.app.mode, AppMode::BackupPending);
        let address = first.address.unwrap();
        first.app.key(yw_engine::events::KeyJob::BackupChallenge);
        first.pump();
        // The older build's meta.
        seal_meta_bytes(
            &dir,
            WALLET_PW,
            old_build_meta(&address.to_lower_hex()).as_bytes(),
        );
    }

    // The new build starts on the same folder.
    let mut again = Harness {
        app: app_at(&dir),
        worker: KeyWorker::new(&dir, file_deps()),
        dir,
        phrase: None,
        address: None,
    };
    again.app.key(yw_engine::events::KeyJob::Load);
    again.pump();
    assert_eq!(again.app.screen, Screen::Locked);
    again.submit(Purpose::Unlock, &[WALLET_PW]);
    again.pump();
    assert_eq!(again.app.mode, AppMode::BackupPending);
    assert_eq!(again.app.screen, Screen::BackupPending);
    assert!(again.app.meta.is_some(), "BackupPending loads the meta");
    assert!(
        again.app.settings_verified(),
        "the settings snapshot check ran"
    );
    let items = again.app.items();
    assert!(has_text(&items, "백업 확인이 필요합니다"));
    let shown = control_ids(&items);
    for id in [
        ids::BACKUP_CHECK,
        crate::ui::screens_evm::ids::RECEIVE_OPEN,
        ids::LOCK,
        crate::ui::screens_reset::ids::RESET_OPEN,
    ] {
        assert!(shown.contains(&id), "S04 control {id}");
    }
    // S04 `받기` → S12 with account 0, no loading line.
    again
        .app
        .on_command(crate::ui::screens_evm::ids::RECEIVE_OPEN);
    again.pump();
    assert_eq!(again.app.screen, Screen::Receive);
    let items = again.app.items();
    assert!(
        !has_text(&items, "계정을 불러오는 중"),
        "{:?}",
        texts(&items)
    );
    assert!(
        items.iter().any(|item| matches!(item, Item::Qr(_))),
        "S12 shows account 0: {:?}",
        texts(&items)
    );
    // `← 메인으로` from S12: S04 again (not S10, not a Processing screen).
    again.app.on_command(ids::BACK_MAIN);
    again.pump();
    assert_eq!(again.app.screen, Screen::BackupPending);

    // The meta answer never comes (simulated): the wait times out to T-WAIT-STALLED with the
    // next steps instead of hanging; the self-heal requests a meta when none was requested.
    again.app.meta = None;
    again.app.wait = yw_engine::wallet::app_reset::WaitWatch::default();
    again.app.set_screen(Screen::Receive);
    let now = yw_win::time::monotonic_ms();
    again.app.wait_tick(now);
    assert!(
        again.app.wait.meta_since.is_some(),
        "a missing meta is requested"
    );
    assert!(has_text(&again.app.items(), "계정을 불러오는 중"));
    // The worker is "stuck": nothing answers (`pop` blocks on an empty queue).
    while !again.app.key_queue.is_empty() {
        let _ = again.app.key_queue.pop();
    }
    let since = again.app.wait.meta_since.unwrap();
    again.app.wait_tick(since + WAIT_TIMEOUT_MS);
    assert!(again.app.wait.stalled);
    let items = again.app.items();
    assert!(has_text(&items, T_WAIT_STALLED.ko));
    let shown = control_ids(&items);
    assert!(shown.contains(&crate::ui::screens_reset::ids::WAIT_RETRY));
    assert!(shown.contains(&ids::LOCK));
    // `다시 불러오기` → the meta arrives → the stall line goes.
    again
        .app
        .on_command(crate::ui::screens_reset::ids::WAIT_RETRY);
    again.pump();
    assert!(again.app.meta.is_some());
    again.app.wait_tick(since + WAIT_TIMEOUT_MS + 1);
    assert!(!again.app.wait.stalled);
    // A Processing screen that never ends also times out.
    again.app.set_screen(Screen::Processing("불러오는 중…"));
    let since = again.app.wait.since.unwrap();
    again.app.wait_tick(since + WAIT_TIMEOUT_MS);
    assert!(has_text(&again.app.items(), T_WAIT_STALLED.ko));
}

/// A failed meta load (here the reconcile write: disk full) puts no default meta in memory, so
/// no later save seals one over the real meta (labels, address book, sites, the security
/// snapshot); T-META-FAILED offers the next steps and `다시 불러오기` brings the real meta back.
#[test]
fn failed_meta_load_never_saves_a_default_over_the_real_meta() {
    use crate::ui::screens_reset::ids as reset_ids;
    use yw_core::error::{StorageError, VaultError};
    use yw_engine::testkit::screen::reset::T_META_FAILED;

    let mut h = Harness::new("meta-fail");
    h.create_and_confirm();
    h.app.meta.as_mut().unwrap().evm_accounts[0].label = "저축 계정".to_owned();
    h.app.save_meta();
    h.pump();

    let epoch = h.app.lock_epoch();
    h.app.on_key_result(KeyResult {
        epoch,
        outcome: KeyOutcome::Meta(Err(VaultError::Storage(StorageError::Io(112)))),
    });
    assert!(
        h.app.meta.is_none(),
        "no default meta stands in for the real one"
    );
    let items = h.app.items();
    assert!(has_text(&items, T_META_FAILED.ko), "{:?}", texts(&items));
    assert!(control_ids(&items).contains(&reset_ids::WAIT_RETRY));
    // A save and the main timer write nothing and do not ask again on their own.
    h.app.save_meta();
    h.app.wait_tick(yw_win::time::monotonic_ms());
    assert!(h.app.wait.meta_since.is_none(), "no automatic reload loop");
    h.pump();
    let Some(KeyOutcome::Meta(Ok(on_disk))) =
        h.worker.handle(yw_engine::events::KeyJob::LoadMeta).pop()
    else {
        unreachable!("the sealed meta still loads");
    };
    assert_eq!(on_disk.meta.evm_accounts[0].label, "저축 계정");

    h.app.on_command(reset_ids::WAIT_RETRY);
    h.pump();
    assert_eq!(
        h.app.meta.as_ref().unwrap().evm_accounts[0].label,
        "저축 계정"
    );
    assert!(h.app.wait.meta_failed.is_none());
    assert!(!has_text(&h.app.items(), T_META_FAILED.ko));
}

/// S22 `지갑 초기화` from the lock screen without the password: the files move into
/// `reset-<UTC>`, settings and API keys stay, the app is back at S01 with no T-LEFTOVER.
#[test]
fn wallet_reset_from_the_lock_screen_returns_to_first_run() {
    use crate::ui::screens_reset::ids as reset_ids;

    let mut h = Harness::new("reset");
    h.create_and_confirm();
    std::fs::write(h.dir.join("settings.json"), b"{}").unwrap();
    h.app.lock(LockReason::Manual);
    h.pump();
    assert_eq!(h.app.screen, Screen::Locked);
    // S07: the way out is one labeled row under the unlock button, not a paragraph.
    let locked = h.app.items();
    assert!(locked.iter().any(|item| matches!(
        item,
        Item::LabeledRow(label, row)
            if label == "비밀번호를 잊었나요?" && row.len() == 1 && row[0].id == reset_ids::RESET_OPEN
    )));
    assert!(!has_text(&locked, "비밀번호를 잊었거나"));
    h.app.on_command(reset_ids::RESET_OPEN);
    assert_eq!(h.app.screen, Screen::Reset);
    let items = h.app.items();
    assert!(has_text(&items, "비밀번호를 잊었어도"));
    assert!(
        items
            .iter()
            .any(|item| matches!(item, Item::Field(_, value) if value.contains("vault.ywv")))
    );
    // The hold area stays disabled until the phrase is typed; `취소` goes back to S07.
    assert!(
        items
            .iter()
            .any(|item| matches!(item, Item::Hold { enabled: false, .. }))
    );
    h.app.reset_execute();
    assert_eq!(h.app.screen, Screen::Reset, "no phrase, no reset");
    h.app.on_command(reset_ids::RESET_CANCEL);
    assert_eq!(h.app.screen, Screen::Locked);
    h.app.on_command(reset_ids::RESET_OPEN);
    h.app.reset_phrase_changed(" 초기화 ");
    assert!(
        h.app
            .items()
            .iter()
            .any(|item| matches!(item, Item::Hold { enabled: true, .. }))
    );
    // The 2 s hold, then the reset (the hold area's rectangle is not laid out headless).
    // 2026-11-21 (S4 W1): the hold is the gate's; before, the area's id was set here too.
    let start = yw_win::time::monotonic_ms();
    h.app.reset.gate.begin(start);
    h.app.reset_hold_tick(start + 1_000);
    assert_eq!(h.app.screen, Screen::Reset, "half a hold does nothing");
    h.app.reset_hold_tick(start + 2_000);
    assert!(matches!(h.app.screen, Screen::Processing(_)));
    h.pump();
    assert_eq!(h.app.mode, AppMode::NoVault);
    assert_eq!(h.app.screen, Screen::FirstRun);
    assert!(!h.app.leftover, "files in reset-* never block S01");
    assert!(h.app.info.as_deref().unwrap_or_default().contains("reset-"));
    let folders: Vec<PathBuf> = std::fs::read_dir(&h.dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("reset-"))
        })
        .collect();
    assert_eq!(folders.len(), 1);
    assert!(folders[0].join("vault.ywv").is_file() && folders[0].join("meta.ywm").is_file());
    assert!(!h.vault_file().exists());
    assert!(
        h.dir.join("settings.json").is_file(),
        "settings stay by default"
    );
    // S01 creation works again.
    assert!(control_ids(&h.app.items()).contains(&ids::FIRST_CREATE));
}

/// 2026-11-21 (S4 W1, plan §3.3, spec/04 §2.20): S22's hold area is split. The shell finds the
/// pressed area (`Placed::holds`), keeps its id (`App::reset_hold`) and takes the pointer; the
/// logic hears `Cmd::HoldBegin { now_ms }` / `Cmd::HoldEnd` and keeps only the gate, which
/// starts at the shell's time. A press beside the area, or on a disabled one, starts nothing;
/// leaving the area or releasing the button ends the hold (`Effect::ReleaseHold` clears the
/// shell's id); a hold the logic ended by a phrase change is no longer the shell's to end (no
/// second cancel). Headless: no main window, so no capture is taken or released. 2026-11-21
/// (S4 F19, owner decision, spec/04 §2.20, spec/15 §18 item 19): the phrase change itself
/// sends `Effect::ReleaseHold` (before the repaint), which clears the shell's id and lets the
/// pointer go. Before F19 it sent none, the shell's id stayed and the main window kept the
/// pointer capture (the later `Cmd::HoldEnd` found no running gate), which this test pinned as
/// W1's unchanged behaviour (W1 review). The state-replacement paths:
/// [`a_reset_hold_the_logic_ends_releases_the_pointer`].
#[test]
fn the_reset_hold_area_is_the_shells_and_its_gate_the_wallets() {
    use crate::ui::screens_reset::ids as reset_ids;
    use yw_engine::cmd::Cmd;
    use yw_engine::effect::Effect;
    use yw_win::ui::Rect;
    let (mut app, dir) = unlocked_app("reset-hold-split", false);
    app.open_reset();
    app.drain();
    let phrase = yw_engine::wallet::app_reset::RESET_PHRASE.get(app.settings.language);
    app.reset_phrase_changed(phrase);
    assert!(app.reset.phrase_ok);
    app.drain();
    let area = Rect {
        x: 10,
        y: 20,
        w: 100,
        h: 40,
    };
    app.placed.holds = vec![(reset_ids::RESET_HOLD, area, false)];
    // A disabled area, and a press beside an enabled one: nothing starts.
    app.hold_down(15, 25, 1_000);
    assert_eq!((app.reset_hold, app.reset.gate.active()), (None, false));
    app.placed.holds = vec![(reset_ids::RESET_HOLD, area, true)];
    app.hold_down(5, 25, 1_000);
    assert_eq!((app.reset_hold, app.reset.gate.active()), (None, false));
    // On it: the shell keeps the area, the logic's gate starts at the shell's time.
    app.reset.progress = 7;
    app.hold_down(15, 25, 1_000);
    assert_eq!(app.reset_hold, Some(reset_ids::RESET_HOLD));
    assert!(app.reset.gate.active());
    assert_eq!(app.reset.gate.remaining_ms(1_500), 1_500);
    assert_eq!(app.reset.progress, 0);
    app.drain();
    // Moving inside keeps it; leaving ends it (the logic's cancel, then the shell's id).
    app.hold_move(100, 50);
    assert!(app.reset.gate.active());
    app.hold_move(111, 50);
    assert!(!app.reset.gate.active());
    assert_eq!(
        app.reset_hold,
        Some(reset_ids::RESET_HOLD),
        "until the drain"
    );
    app.drain();
    assert_eq!(app.reset_hold, None, "Effect::ReleaseHold cleared it");
    // Released: `Cmd::HoldEnd`.
    app.hold_down(15, 25, 2_000);
    app.dispatch(Cmd::HoldEnd);
    assert_eq!((app.reset_hold, app.reset.gate.active()), (None, false));
    // The logic ends a hold itself (a phrase change): it lets the pointer go before the repaint
    // (F19; before, no `ReleaseHold` and the shell's id stayed), and leaving the area or
    // releasing the button afterwards sends nothing.
    app.hold_down(15, 25, 3_000);
    app.drain();
    app.reset_phrase_changed("");
    assert!(!app.reset.gate.active());
    assert_eq!(
        app.outbox().iter().collect::<Vec<_>>(),
        [&Effect::ReleaseHold, &Effect::Render],
        "the release, then the repaint"
    );
    assert_eq!(
        app.reset_hold,
        Some(reset_ids::RESET_HOLD),
        "until the drain"
    );
    app.drain();
    assert_eq!(app.reset_hold, None, "Effect::ReleaseHold cleared it");
    app.hold_move(500, 500);
    app.on_cmd(Cmd::HoldEnd);
    assert!(
        app.outbox().is_empty(),
        "no second cancel, no second ReleaseHold"
    );
    // A phrase change with no hold running releases nothing, as before.
    app.reset_phrase_changed(phrase);
    assert_eq!(app.outbox().iter().collect::<Vec<_>>(), [&Effect::Render]);
    app.drain();
    // The logic's half names no shell state (the source check
    // `converted_handlers_reach_the_main_window_only_through_effects` reads its text).
    let _ = std::fs::remove_dir_all(dir);
}

/// 2026-11-21 (S4 F19, owner decision, spec/04 §2.20, spec/15 §18 item 19): the logic ends a
/// running hold by replacing S22's state too — `취소` (`ResetPress::Cancel`, which a key can
/// press while the mouse holds the area) and `지갑 초기화…` again on S22 (`ResetPress::Open`) —
/// and each sends `Effect::ReleaseHold` first, before the screen change, so the shell clears its
/// id and lets the pointer go (before F19: no `ReleaseHold`, the id stayed, the main window kept
/// the pointer capture). A matching phrase typed again (`초기화` → ` 초기화 `) changes nothing and
/// the hold runs on; the hold's own end (the 2 s, `hold_cancel` inside the tick) still releases
/// it once, and the reset's start and end replace S22's state with no hold running, so they
/// send no second `ReleaseHold`. Headless: no capture is taken or released.
#[test]
fn a_reset_hold_the_logic_ends_releases_the_pointer() {
    use crate::ui::screens_reset::ids as reset_ids;
    use yw_engine::cmd::{Cmd, ResetPress};
    use yw_engine::effect::Effect;
    use yw_win::ui::Rect;
    let releases = |app: &App| {
        app.outbox()
            .iter()
            .filter(|effect| **effect == Effect::ReleaseHold)
            .count()
    };
    let (mut app, dir) = unlocked_app("reset-hold-ends", false);
    let area = Rect {
        x: 10,
        y: 20,
        w: 100,
        h: 40,
    };
    let phrase = yw_engine::wallet::app_reset::RESET_PHRASE.get(app.settings.language);
    let held = |app: &mut App, now: u64| {
        app.open_reset();
        app.reset_phrase_changed(phrase);
        app.drain();
        app.placed.holds = vec![(reset_ids::RESET_HOLD, area, true)];
        app.hold_down(15, 25, now);
        app.drain();
        assert_eq!(app.reset_hold, Some(reset_ids::RESET_HOLD));
        assert!(app.reset.gate.active());
    };
    // `취소` while held: the release comes first, then the screen goes back.
    held(&mut app, 1_000);
    app.on_reset(ResetPress::Cancel);
    assert_eq!(app.outbox().front(), Some(&Effect::ReleaseHold), "first");
    assert_eq!(releases(&app), 1);
    assert!(!app.reset.gate.active());
    app.drain();
    assert_eq!(app.reset_hold, None, "Effect::ReleaseHold cleared it");
    assert_ne!(app.screen, Screen::Reset);
    app.on_cmd(Cmd::HoldEnd);
    assert!(app.outbox().is_empty(), "nothing left to end");
    // `지갑 초기화…` again on S22 while held: S22 starts over, the hold ends with the old state.
    held(&mut app, 2_000);
    app.on_reset(ResetPress::Open);
    assert_eq!(app.outbox().front(), Some(&Effect::ReleaseHold), "first");
    assert_eq!(releases(&app), 1);
    assert!(!app.reset.gate.active());
    app.drain();
    assert_eq!(app.reset_hold, None);
    assert_eq!(app.screen, Screen::Reset);
    // The same phrase typed again: no change, the hold runs on and nothing is released.
    app.reset_phrase_changed(phrase);
    app.drain();
    app.hold_down(15, 25, 3_000);
    app.drain();
    app.reset_phrase_changed(&format!(" {phrase} "));
    assert!(app.outbox().is_empty(), "no change, no repaint, no release");
    assert!(app.reset.gate.active());
    // The hold's own end: the 2 s complete, one release (`hold_cancel`), and the reset's start
    // replaces S22's state with no hold left (no second release).
    app.reset_hold_tick(5_000);
    assert_eq!(releases(&app), 1, "the tick's hold_cancel only");
    assert!(app.reset.running);
    app.drain();
    assert_eq!(app.reset_hold, None);
    // The reset's end replaces S22's state with no hold running: nothing to release.
    app.on_wallet_reset(Err(crate::store::reset::ResetError::Folder(
        yw_core::error::StorageError::NotFound,
    )));
    assert_eq!(releases(&app), 0);
    app.drain();
    let _ = std::fs::remove_dir_all(dir);
}

/// A lock while the reset moves the files (Windows lock, sleep) never strands it: the wait
/// screen stays, the result of the older epoch is taken, and the app reaches S01.
#[test]
fn lock_during_wallet_reset_still_reaches_first_run() {
    let mut h = Harness::new("reset-lock");
    h.create_and_confirm();
    h.app.lock(LockReason::Manual);
    h.pump();
    h.app.open_reset();
    h.app
        .reset_phrase_changed(yw_engine::wallet::app_reset::RESET_PHRASE.ko);
    h.app.reset_execute();
    assert!(h.app.reset.running);
    h.app.lock(LockReason::SessionLock);
    assert!(matches!(h.app.screen, Screen::Processing(_)));
    h.pump();
    assert!(!h.app.reset.running);
    assert_eq!(h.app.mode, AppMode::NoVault);
    assert_eq!(h.app.screen, Screen::FirstRun);
    assert!(!h.vault_file().exists());
}

/// spec/10 §7.6 at the App level: S01 `YubiKey 연결하기 (복구 단어 없이)` → W01 → the emulator
/// card (keys put there from other words) is read without a PIN → SIG = EVM, AUT = Zcash,
/// PIV 82 = Solana → every address with "경로를 알 수 없음" → `저장` creates the `YubiKey` wallet
/// (no words, no PIN step forced) → the accounts carry the card's addresses, and the app's card
/// adapter signs for each of them through the slot map.
#[test]
#[expect(clippy::too_many_lines, reason = "one connect walk-through")]
fn yubikey_connect_without_words_from_the_first_run_screen() {
    use crate::ui::screens_yubikey::ids as yk;
    use yw_core::bip32::path::AccountIndex;
    use yw_core::yubikey::plan::{CardSlot, KeyRole, PgpKey, PivSlot, PlannedSlot, address_texts};
    use yw_engine::testkit::T_YK_UNKNOWN_PATH;
    use yw_engine::testkit::{CLEAR_WORD, LOSS_WORD, T_YK_CLEAR_FUNDS, T_YK_KEY_LOST};
    use yw_engine::wallet::app_yubikey::YkPurpose;
    use yw_engine::wallet::app_yubikey::connect::Choice;
    use yw_engine::wallet::app_yubikey::manage::{ClearStep, YkManage};

    let (mut h, cards) = card_harness("yk-connect", 8_800_061);
    let mut seen = YkSeen::default();
    // Keys from words this PC never sees, imported earlier (e.g. on another PC).
    let other = yw_core::bip39::Mnemonic::parse(
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
    )
    .unwrap()
    .to_seed(&yw_core::password::Bip39Passphrase::empty())
    .unwrap();
    let zec_role = KeyRole::Zec {
        network: yw_core::zec::ZecNetwork::Mainnet,
        index: 2,
    };
    let original = {
        let mut cards = cards.lock().unwrap();
        let plan = [
            PlannedSlot::recommended(
                CardSlot::OpenPgp(PgpKey::Sig),
                KeyRole::Evm {
                    index: AccountIndex::new(7).unwrap(),
                    btc: None,
                },
            ),
            PlannedSlot::recommended(CardSlot::OpenPgp(PgpKey::Aut), zec_role),
            PlannedSlot::recommended(
                CardSlot::Piv(PivSlot::new(0x82).unwrap()),
                KeyRole::Sol {
                    index: AccountIndex::new(4).unwrap(),
                },
            ),
        ];
        let auth = yw_core::yubikey::enrol::EnrolAuth {
            admin_pin: b"12345678",
            management_key: &yw_core::yubikey::piv::DEFAULT_MANAGEMENT_KEY,
            piv_pin: b"",
            cipher: Some(&yw_core::yubikey::mock::ToyCipher),
            challenge: [3; 16],
            overwrite: false,
        };
        let record = yw_core::yubikey::enrol::enrol_card(
            &mut cards[0],
            yw_core::yubikey::apdu::ApduMode::Short,
            other.expose(),
            &plan,
            &[],
            &auth,
        )
        .unwrap()
        .record;
        cards[0].log.clear();
        record
    };
    assert_eq!(h.app.screen, Screen::FirstRun);
    assert!(ctl(&h.app.items(), yk::CONNECT_NEW_WALLET).unwrap().enabled);
    h.app.on_command(yk::CONNECT_NEW_WALLET);
    h.submit(Purpose::YubiKey(YkPurpose::ConnectPassword), &[WALLET_PW]);
    yk_pump(&mut h, &mut seen);
    assert_eq!(h.app.screen, Screen::YubiKey);
    let items = h.app.items();
    unique_ids(&items);
    assert!(
        all_text(&items)
            .iter()
            .any(|line| line.starts_with("#8800061"))
    );
    // Defaults SIG = EVM, AUT = Bitcoin P2WPKH, PIV = Solana; AUT is the Zcash key here.
    h.app.on_command(yk::connect_choice_id(1, Choice::Zec));
    h.app.on_command(yk::CONNECT_NEXT);
    yk_pump(&mut h, &mut seen);
    let items = h.app.items();
    unique_ids(&items);
    assert!(has_text(&items, T_YK_UNKNOWN_PATH));
    let text = all_text(&items);
    for slot in &original.slots {
        for address in address_texts(slot.role, &slot.public).unwrap() {
            assert!(text.contains(&address), "{address} shown in full");
        }
    }
    assert!(text.iter().any(|line| line == "경로를 알 수 없음"));
    assert!(!text.iter().any(|line| line.starts_with("m/44'")));
    h.app.on_command(yk::CONNECT_SAVE);
    yk_pump(&mut h, &mut seen);
    assert!(matches!(h.app.mode, AppMode::Unlocked { .. }));
    assert!(!h.app.keys.has_mnemonic);
    let wizard = h.app.card.wizard.as_ref().unwrap();
    assert!(wizard.created && wizard.failure.is_none());
    assert!(
        !h.app.yk_pins_first(),
        "a connected card is not forced through PIN setup"
    );
    let records = h.app.card.records.clone();
    assert_eq!(records.len(), 1);
    assert!(records[0].slots.iter().all(|slot| !slot.path_known));
    assert!(
        !cards.lock().unwrap()[0].saw_write(),
        "connecting writes nothing"
    );
    // The accounts are the card's keys, shown without a path.
    let evm = h.app.account_rows();
    assert_eq!(evm.len(), 1);
    assert_eq!(
        evm[0].2,
        address_texts(original.slots[0].role, &original.slots[0].public).unwrap()[0]
    );
    assert!(evm[0].3.starts_with("경로를 알 수 없음"));
    assert_eq!(h.app.sol_account_rows().len(), 1);
    // The card keeps its factory PINs: `완료` asks once (2026-11-10), `나중에` goes on.
    h.app.on_command(yk::FINISH);
    assert_eq!(h.app.screen, Screen::Confirm(Confirm::YkPinLater));
    h.app.on_command(ids::CONFIRM_YES);
    yk_pump(&mut h, &mut seen);
    // S08 like the other first-run paths (2026-11-08), then the main screen.
    assert_eq!(h.app.screen, Screen::Done);
    assert!(has_text(&h.app.items(), "YubiKey를 연결했습니다"));
    h.app.on_command(ids::DONE_CONTINUE);
    yk_pump(&mut h, &mut seen);
    assert_eq!(h.app.screen, Screen::Main);

    // Signing goes through the slot map like an enrolled card (the app's card adapter).
    let mut source = yw_engine::yubikey::MockSource {
        cards: std::sync::Arc::clone(&cards),
    };
    let card_role = |role: KeyRole| {
        records[0]
            .slots
            .iter()
            .find(|slot| slot.role == role)
            .map(|slot| slot.public)
            .unwrap()
    };
    let evm_index = AccountIndex::new(900).unwrap();
    let digest = [0x5A; 32];
    let mut nonces = yw_core::yubikey::nonce::NonceRecord::default();
    let (parity, compact) = yw_engine::yubikey::sign_evm_digest(
        &mut source,
        &records,
        evm_index,
        b"123456",
        digest,
        &mut nonces,
    )
    .unwrap();
    assert_eq!(
        yw_core::evm::sign::recover_address(digest, parity, &compact),
        yw_core::yubikey::plan::evm_address(&card_role(KeyRole::Evm {
            index: evm_index,
            btc: None
        }))
        .ok()
    );
    let zec = KeyRole::Zec {
        network: yw_core::zec::ZecNetwork::Mainnet,
        index: 900,
    };
    yw_engine::yubikey::sign_btc_sighash(
        &mut source,
        &records,
        zec,
        b"123456",
        [9; 32],
        &mut nonces,
    )
    .unwrap();
    yw_engine::yubikey::sign_sol_message(
        &mut source,
        &records,
        evm_index,
        b"123456",
        b"connected",
        &mut nonces,
    )
    .unwrap();
    assert!(!cards.lock().unwrap()[0].saw_write());

    // spec/10 §15.2: clearing a key without recovery words is never called recoverable; it
    // needs T-YK-KEY-LOST's checkbox and the typed word on top of `비우기`.
    h.app.on_command(yk::SECTION_YUBIKEY);
    h.pump();
    h.app.on_command(yk::CLEAR_BASE);
    h.app.on_command(yk::CLEAR_PIV_TOGGLE);
    let items = h.app.items();
    unique_ids(&items);
    assert!(has_text(&items, T_YK_KEY_LOST));
    assert!(!has_text(&items, T_YK_CLEAR_FUNDS));
    assert!(!ctl(&items, yk::CLEAR_RUN).unwrap().enabled);
    h.app.on_command(yk::CLEAR_LOSS_ACK);
    assert!(ctl(&h.app.items(), yk::CLEAR_RUN).unwrap().enabled);
    h.app.yk_manage_set_text(
        yw_engine::form::EditField::YkClearConfirm,
        CLEAR_WORD.to_owned(),
    );
    h.app.on_command(yk::CLEAR_RUN);
    let clear_state = |h: &Harness| match h.app.card.manage.as_ref() {
        Some(YkManage::Clear(flow)) => Some((flow.step, flow.error.is_some())),
        _ => None,
    };
    assert_eq!(
        clear_state(&h),
        Some((ClearStep::Choose, true)),
        "the loss word is missing"
    );
    assert!(has_text(&h.app.items(), LOSS_WORD));
    h.app.yk_manage_set_text(
        yw_engine::form::EditField::YkClearLoss,
        LOSS_WORD.to_owned(),
    );
    h.app.on_command(yk::CLEAR_RUN);
    // Accepted: the PIV PIN window comes next (nothing is sent to the card before it).
    assert_eq!(clear_state(&h), Some((ClearStep::Choose, false)));
    assert!(!cards.lock().unwrap()[0].saw_write());
}

/// 2026-11-08: a hidden account is listed under `숨긴 계정 n개 보기 ▸`, and `다시 보이기` brings
/// it back (the hide note says where).
#[test]
fn hidden_account_comes_back_with_show_again() {
    use crate::ui::screens_hidden::ids as hidden_ids;
    use yw_engine::wallet::app_hidden::Family;
    let (mut app, dir) = unlocked_app("unhide", false);
    let meta = app.meta.as_mut().unwrap();
    meta.evm_accounts.push(yw_engine::meta::Account {
        index: 1,
        label: "저축".to_owned(),
        address: "0x000000000000000000000000000000000000dead".to_owned(),
        hidden: false,
    });
    meta.prefs.evm_account = EvmAccountPref::Index(1);
    app.on_command(ids::HIDE);
    let shown = |app: &App| {
        app.account_rows()
            .iter()
            .any(|row| row.0 == EvmAccountPref::Index(1))
    };
    assert!(!shown(&app));
    assert!(app.banners.iter().any(|banner| banner.text
        == yw_engine::wallet::app_hidden::hidden_note(yw_core::lang::Lang::Ko, "저축")));
    assert!(
        controls(&app.items())
            .iter()
            .any(|ctl| ctl.id == hidden_ids::EVM_TOGGLE)
    );
    app.on_command(hidden_ids::EVM_TOGGLE);
    assert!(
        controls(&app.items())
            .iter()
            .any(|ctl| ctl.id == hidden_ids::EVM_ROW_BASE)
    );
    app.on_command(hidden_ids::EVM_ROW_BASE);
    assert!(shown(&app));
    assert!(app.hidden_rows(Family::Evm).is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

/// Spec/04 §4.8: a clear that finds the clipboard busy is retried on every tick, says so once
/// after 5 s busy, stops after 5 minutes, and ends as soon as an attempt gets through.
#[test]
fn a_busy_secret_clipboard_clear_is_retried_noticed_once_and_bounded() {
    use super::{
        ClipRetry, ClipStep, SECRET_CLIPBOARD_NOTICE_MS, SECRET_CLIPBOARD_RETRY_MS, clip_step,
    };
    use yw_win::clipboard::ClipError;

    let busy = Err(ClipError::Busy);
    let start = 30_000;
    let mut retry = ClipRetry::default();
    assert_eq!(clip_step(&mut retry, start, busy), ClipStep::Retry(false));
    assert_eq!(
        clip_step(&mut retry, start + 250, busy),
        ClipStep::Retry(false)
    );
    let notice_at = start + SECRET_CLIPBOARD_NOTICE_MS;
    assert_eq!(
        clip_step(&mut retry, notice_at, busy),
        ClipStep::Retry(true)
    );
    assert_eq!(
        clip_step(&mut retry, notice_at + 250, busy),
        ClipStep::Retry(false)
    );
    assert!(retry.noticed);
    let end = start + SECRET_CLIPBOARD_RETRY_MS;
    assert_eq!(clip_step(&mut retry, end - 1, busy), ClipStep::Retry(false));
    assert_eq!(clip_step(&mut retry, end, busy), ClipStep::GiveUp);

    let mut retry = ClipRetry::default();
    assert_eq!(clip_step(&mut retry, 1, busy), ClipStep::Retry(false));
    assert_eq!(clip_step(&mut retry, 2, Ok(true)), ClipStep::Done(true));
    // Replaced by another copy meanwhile: nothing to clear, no more retries.
    assert_eq!(
        clip_step(&mut ClipRetry::default(), 3, Ok(false)),
        ClipStep::Done(false)
    );
}

/// The files of the data folder whose names start with `prefix`.
fn files_starting(dir: &std::path::Path, prefix: &str) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(prefix))
        .collect();
    names.sort();
    names
}

/// 2026-11-10 E-VLT-006 review (journal): a journal that does not open asks with
/// T-JOURNAL-RESET; `닫기` stops every send with one band and `선택 다시 보기`; starting over moves
/// the file and its `.prev` aside (never deleted, both named in the notice), clears the stale band,
/// and remembers the time in meta, after which Bitcoin asks for a check and Solana and Zcash wait.
#[test]
fn journal_choice_closes_without_change_and_a_reset_keeps_the_old_copy_and_guards_sends() {
    use crate::ui::screens_sidecar::ids as sidecar_ids;
    use yw_engine::wallet::app_sidecar::{JournalHold, SendChain};
    let mut h = Harness::new("journalreset");
    h.create_and_confirm();
    h.app.lock(LockReason::Manual);
    h.pump();
    std::fs::write(h.dir.join("journal.ywj"), b"not a journal").unwrap();
    std::fs::write(h.dir.join("journal.ywj.prev"), b"older copy").unwrap();
    h.submit(Purpose::Unlock, &[WALLET_PW]);
    h.pump();
    assert_eq!(h.app.screen, Screen::Confirm(Confirm::JournalCorrupt));
    let items = h.app.items();
    assert!(
        has_text(&items, "두 번 지불될 수 있습니다"),
        "T-JOURNAL-RESET"
    );
    assert!(!has_text(&items, "자산에는 영향이 없습니다"));

    // `닫기`: nothing moves; one band with the way back, on every screen; sends held.
    h.app.on_command(ids::CONFIRM_NO);
    assert_eq!(h.app.screen, Screen::Main);
    assert!(h.dir.join("journal.ywj").is_file());
    assert_eq!(
        h.app.journal_hold(SendChain::Btc),
        Some(JournalHold::Closed)
    );
    assert!(
        controls(&h.app.items())
            .iter()
            .any(|ctl| ctl.id == sidecar_ids::JOURNAL_REOPEN)
    );
    h.app.on_command(sidecar_ids::JOURNAL_REOPEN);
    assert_eq!(h.app.screen, Screen::Confirm(Confirm::JournalCorrupt));

    // Starting over: both files kept aside under the names the notice gives.
    h.app.on_command(ids::CONFIRM_YES);
    h.pump();
    assert_eq!(h.app.screen, Screen::Main);
    assert!(!h.dir.join("journal.ywj.prev").exists());
    let quarantined = files_starting(&h.dir, "journal.ywj.corrupt-");
    let prev = files_starting(&h.dir, "journal.ywj.prev.corrupt-");
    assert_eq!((quarantined.len(), prev.len()), (1, 1));
    assert_eq!(
        std::fs::read(h.dir.join(&prev[0])).unwrap(),
        b"older copy".to_vec()
    );
    let notice = h
        .app
        .banners
        .iter()
        .find(|banner| banner.text.starts_with("거래 저널을 새로 시작했습니다"))
        .map(|banner| banner.text.clone())
        .unwrap();
    assert!(notice.contains(&quarantined[0]) && notice.contains(&prev[0]));
    assert!(
        !h.app
            .banners
            .iter()
            .any(|banner| banner.code == Some(yw_engine::errors::ErrorCode::Vlt006))
    );
    assert!(h.app.evm.journal.is_some());
    assert!(h.app.meta.as_ref().unwrap().security.journal_reset_at > 0);
    assert_eq!(h.app.journal_hold(SendChain::Evm), None);
    assert!(matches!(
        h.app.journal_hold(SendChain::Sol),
        Some(JournalHold::Wait(_))
    ));
    assert!(matches!(
        h.app.journal_hold(SendChain::Zec),
        Some(JournalHold::Wait(_))
    ));
    assert_eq!(h.app.journal_hold(SendChain::Btc), Some(JournalHold::Check));
    h.app.on_command(sidecar_ids::RESET_ACK);
    assert_eq!(h.app.journal_hold(SendChain::Btc), None);

    // The time is in the sealed meta: the next session asks again.
    h.app.lock(LockReason::Manual);
    h.pump();
    h.submit(Purpose::Unlock, &[WALLET_PW]);
    h.pump();
    assert_eq!(h.app.screen, Screen::Main);
    assert_eq!(h.app.journal_hold(SendChain::Btc), Some(JournalHold::Check));
}

/// 2026-11-10 E-VLT-006 review (meta): a meta that opens with the wallet's key but that this
/// build cannot read (a newer build's) is not called damage: `닫기`·`잠금`, the destructive choices
/// only under `고급`, no default in memory and no save over it. `.prev` is read first and, when it
/// cannot be read either, nothing moves; starting over moves the file and its `.prev` aside.
#[test]
fn unreadable_meta_is_never_overwritten_and_prev_is_checked_before_anything_moves() {
    use crate::ui::screens_sidecar::ids as sidecar_ids;
    let mut h = Harness::new("metanewer");
    h.create_and_confirm();
    h.pump();
    // Two documents this build cannot read: the file and its `.prev`.
    seal_meta_bytes(&h.dir, WALLET_PW, br#"{"schema":"yw-meta/3","newer":"#);
    seal_meta_bytes(&h.dir, WALLET_PW, br#"{"schema":"yw-meta/3","newest":"#);
    let meta_file = h.dir.join("meta.ywm");
    let sealed = std::fs::read(&meta_file).unwrap();
    h.app.request_meta();
    h.pump();
    assert_eq!(h.app.screen, Screen::Confirm(Confirm::SidecarCorrupt));
    assert!(h.app.sidecar.meta_newer && h.app.meta.is_none());
    assert_eq!(
        h.app.wait.meta_failed,
        Some(yw_engine::errors::ErrorCode::Vlt006)
    );
    let shown =
        |h: &Harness| -> Vec<u16> { controls(&h.app.items()).iter().map(|ctl| ctl.id).collect() };
    assert!(shown(&h).contains(&sidecar_ids::SIDECAR_CLOSE));
    assert!(!shown(&h).contains(&ids::SIDECAR_FRESH), "only under 고급");
    // A document queued before the failed load is not sealed over the file.
    h.app.key(yw_engine::events::KeyJob::SaveMeta {
        meta: Box::new(Meta::default()),
    });
    h.pump();
    assert_eq!(std::fs::read(&meta_file).unwrap(), sealed);

    // `닫기` changes nothing; `다시 불러오기` reads the file again and asks again.
    h.app.on_command(sidecar_ids::SIDECAR_CLOSE);
    assert_eq!(h.app.screen, Screen::Main);
    assert!(has_text(&h.app.items(), "아무것도 바꾸지 않았습니다"));
    h.app.on_command(crate::ui::screens_reset::ids::WAIT_RETRY);
    h.pump();
    assert_eq!(h.app.screen, Screen::Confirm(Confirm::SidecarCorrupt));

    // `.prev` cannot be read either: nothing moves, the overlay says so.
    h.app.on_command(sidecar_ids::ADVANCED);
    assert!(shown(&h).contains(&ids::SIDECAR_PREV));
    h.app.on_command(ids::SIDECAR_PREV);
    h.pump();
    assert_eq!(h.app.screen, Screen::Confirm(Confirm::SidecarCorrupt));
    assert!(has_text(&h.app.items(), "아무 파일도 바꾸지 않았습니다"));
    assert_eq!(std::fs::read(&meta_file).unwrap(), sealed);
    assert!(files_starting(&h.dir, "meta.ywm.corrupt-").is_empty());

    // Starting over: the file and `.prev` kept aside and named; a fresh meta loads.
    h.app.on_command(ids::SIDECAR_FRESH);
    h.pump();
    assert_eq!(h.app.screen, Screen::Main);
    assert!(h.app.meta.is_some() && h.app.wait.meta_failed.is_none());
    let quarantined = files_starting(&h.dir, "meta.ywm.corrupt-");
    let prev = files_starting(&h.dir, "meta.ywm.prev.corrupt-");
    assert_eq!((quarantined.len(), prev.len()), (1, 1));
    assert_eq!(std::fs::read(h.dir.join(&quarantined[0])).unwrap(), sealed);
    assert!(h.app.banners.iter().any(|banner| {
        banner.text.starts_with("meta를 새로 시작했습니다")
            && banner.text.contains(&quarantined[0])
            && banner.text.contains(&prev[0])
    }));
}

/// Every text of the core screens' items, labels and control texts and tips included (the
/// English UI test below).
fn all_item_texts(items: &[Item]) -> Vec<String> {
    let mut out = texts(items);
    for item in items {
        match item {
            Item::LabeledRow(label, _) | Item::Toolbar(label, _) => out.push(label.clone()),
            Item::CardStart(Some(title)) => out.push(title.clone()),
            Item::Field(label, value) => {
                out.push(label.clone());
                out.push(value.clone());
            }
            Item::Steps(labels, _) => out.extend(labels.iter().cloned()),
            _ => {}
        }
    }
    for ctl in controls(items) {
        out.push(ctl.text.clone());
        out.extend(ctl.tip.clone());
    }
    out
}

/// spec/14 (2026-11-14): the core screens S01–S09, S15 (security, network, browser · info) and
/// their overlays have no Korean in English, except the language card's two fixed texts and the
/// user's data (account labels made before, folder paths).
#[test]
fn english_core_screens_have_no_korean() {
    use yw_core::lang::{Lang, has_hangul};
    let (mut app, dir) = unlocked_app("english-core", false);
    app.settings.language = Lang::En;
    app.meta = Some(Meta::new_in(Lang::En));
    let allowed = [
        yw_engine::testkit::screen::core::LANGUAGE_TITLE,
        yw_engine::testkit::screen::core::LANGUAGE_KOREAN,
    ];
    let data = app.paths.data.display().to_string();
    let check = |app: &App, name: &str| {
        for text in all_item_texts(&app.items()) {
            if allowed.contains(&text.as_str()) || text == data {
                continue;
            }
            assert!(!has_hangul(&text), "{name}: {text}");
        }
    };
    for (screen, name) in [
        (
            Screen::Settings(yw_engine::screen::SettingsSection::Security),
            "S15 security",
        ),
        (
            Screen::Settings(yw_engine::screen::SettingsSection::Network),
            "S15 network",
        ),
        (
            Screen::Settings(yw_engine::screen::SettingsSection::Other),
            "S15 other",
        ),
        (Screen::Done, "S08"),
        (Screen::Confirm(Confirm::CopyOn), "copy overlay"),
        (Screen::Confirm(Confirm::Generate), "generate overlay"),
        (
            Screen::Confirm(Confirm::DisconnectAll),
            "disconnect overlay",
        ),
        (Screen::Confirm(Confirm::TemplateDelete), "template overlay"),
    ] {
        app.screen = screen;
        check(&app, name);
    }
    app.mode = AppMode::Locked;
    for (screen, name) in [
        (Screen::FirstRun, "S01"),
        (Screen::CreateIntro, "S02"),
        (Screen::BackupPending, "S04"),
        (Screen::ImportIntro, "S05"),
        (
            Screen::ImportAddress("0x9858EfFD232B4033E47d90003D41EC34EcaEda94".to_owned()),
            "S06",
        ),
        (Screen::Locked, "S07"),
        (Screen::PassMismatch, "T-PASS-MISMATCH"),
        (Screen::Starting, "starting"),
    ] {
        app.screen = screen;
        check(&app, name);
    }
    app.mode = AppMode::Corrupt {
        prev_available: true,
    };
    app.screen = Screen::Recovery;
    check(&app, "S09");
    // The helpers the chain screens share.
    for text in [
        yw_engine::testkit::screen::core::balance_read_text(
            &app.facts(),
            Lang::En,
            Some(7),
            Some(0),
        ),
        yw_engine::testkit::screen::core::balance_stale_text(&app.facts(), Lang::En, Some(7), None),
        yw_engine::testkit::screen::core::no_endpoint_text(Lang::En, "Base"),
        yw_engine::secret::backup_retry_text(Lang::En, [1, 2, 3, 4], true),
        yw_engine::meta::rollback_text(Lang::En, 3, 2),
        yw_engine::testkit::screen::core::vault_file_text(&app.facts(), Lang::En, 3, 0),
    ] {
        assert!(!has_hangul(&text), "{text}");
    }
    // Korean stays as it was.
    assert_eq!(
        yw_engine::testkit::screen::core::balance_read_text(&app.facts(), Lang::Ko, Some(7), None),
        "블록 7 기준"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// spec/15 §11.4 S5-3 (2026-11-24): the render builders ask the shell's file facts
/// (`ScreenFacts`, yw-app `screen_facts::WinFacts`) exactly where they probed the files before,
/// so a render probes as often as before: settings → 네트워크(RPC) twice (the "found" line and the
/// import card at the bottom; once while the card is on top), S08 once (its `rpc.json` link), S23
/// the extension folder once (and where it is expected only when none was found), no other screen
/// any. The seams point both files into this test's own folder.
#[test]
fn render_probes_the_files_only_where_it_did() {
    use crate::screen_facts::ASKED;
    use yw_engine::screen::SettingsSection;
    let (mut app, dir) = unlocked_app("facts-probes", false);
    crate::app_rpc_import::TEST_RPC_JSON
        .with(|path| *path.borrow_mut() = Some(dir.join("rpc.json")));
    crate::app_extension::TOUR_EXTENSION_DIR
        .with(|path| *path.borrow_mut() = Some(dir.join("extension")));
    let asked = |app: &App| {
        ASKED.with(|asked| asked.borrow_mut().clear());
        let _ = app.items();
        ASKED.with(core::cell::RefCell::take)
    };
    let network = Screen::Settings(SettingsSection::Network);
    for present in [false, true] {
        if present {
            std::fs::write(dir.join("rpc.json"), b"{}").unwrap();
        }
        for (screen, expected) in [
            (Screen::Main, &[][..]),
            (
                network.clone(),
                &["rpc_json_present", "rpc_json_present"][..],
            ),
            (Screen::Settings(SettingsSection::Security), &[][..]),
            (Screen::Settings(SettingsSection::Other), &[][..]),
            (Screen::Done, &["rpc_json_present"][..]),
            (Screen::Extension, &["extension_dir"][..]),
            (Screen::Locked, &[][..]),
        ] {
            app.screen = screen.clone();
            assert_eq!(
                asked(&app),
                expected,
                "{screen:?}, rpc.json there: {present}"
            );
        }
        // An import just finished: its card is on top, and only it probes.
        app.rpc_import.imported = true;
        app.screen = network.clone();
        assert_eq!(
            asked(&app),
            ["rpc_json_present"],
            "card on top, rpc.json there: {present}"
        );
        app.rpc_import.imported = false;
    }
    crate::app_rpc_import::TEST_RPC_JSON.with(|path| *path.borrow_mut() = None);
    crate::app_extension::TOUR_EXTENSION_DIR.with(|path| *path.borrow_mut() = None);
    let _ = std::fs::remove_dir_all(dir);
}

/// spec/15 §11.4 S5-3 review (2026-11-24): the S10 status line's pipe half is the shell's
/// `PipeHost` as `WinFacts::pipe` maps it (spec/04 §2.6): no host reads E-PIPE-001, a host with
/// no server reads its recorded failure (E-PIPE-002) or E-PIPE-001, and never the connected
/// line. Before, only the screenshot tour reached a present host. No pipe is opened: the host
/// has no server and no thread.
#[test]
fn the_status_line_reads_the_pipe_host_through_the_facts() {
    use std::sync::Arc;
    use yw_core::lang::Lang;
    use yw_engine::errors::ErrorCode;
    use yw_engine::screen::facts::{PipeStatus, ScreenFacts};
    use yw_engine::wallet::app_browser::text::STATUS_UNAVAILABLE;
    let (mut app, dir) = unlocked_app("facts-pipe", false);
    let events = Arc::new(yw_engine::events::EventQueue::new(Box::new(|| {})));
    app.browser = Some(yw_engine::wallet::app_browser::BrowserUi {
        core: yw_engine::browser::BrowserCore::new(
            "abcdefghijklmnopabcdefghijklmnop",
            events as Arc<dyn yw_engine::browser::DappSink>,
            Arc::new(crate::system_clock::SystemClock),
        ),
        reads: Arc::new(yw_engine::browser::read::ReadContext::new(None)),
        connections: 0,
        waiters: std::collections::HashMap::new(),
        broadcasts: std::collections::HashMap::new(),
        sol_broadcasts: std::collections::HashMap::new(),
        dapp_unlock: false,
        unlocked: false,
        locking: false,
        grant_write: yw_engine::wallet::app_browser::GrantWrite::default(),
        site_rows: yw_engine::wallet::app_browser::SiteRows::default(),
    });
    let line = |app: &App| {
        yw_engine::testkit::screen::evm::browser_status_text(
            Lang::En,
            app.browser.as_ref(),
            app.facts().pipe(),
        )
    };
    assert!(app.pipe.is_none());
    assert_eq!(app.facts().pipe(), PipeStatus::default());
    assert_eq!(
        line(&app),
        STATUS_UNAVAILABLE.fill(Lang::En, ["E-PIPE-001"])
    );
    assert!(
        app.screen_view(&app.facts())
            .evm_status_line()
            .is_some_and(|line| line.contains("E-PIPE-001"))
    );
    for (error, code) in [
        (Some(ErrorCode::Pipe002), "E-PIPE-002"),
        (Some(ErrorCode::Pipe001), "E-PIPE-001"),
        (None, "E-PIPE-001"),
    ] {
        app.pipe = Some(crate::browser::server::PipeHost {
            server: None,
            error,
            threads: Vec::new(),
        });
        assert_eq!(
            app.facts().pipe(),
            PipeStatus {
                server: false,
                error
            },
            "{code}"
        );
        assert_eq!(
            line(&app),
            STATUS_UNAVAILABLE.fill(Lang::En, [code]),
            "{error:?}"
        );
        let status = app.screen_view(&app.facts()).evm_status_line();
        assert!(
            status.as_deref().is_some_and(|line| line.contains(code)),
            "{status:?}"
        );
    }
    app.pipe = None;
    let _ = std::fs::remove_dir_all(dir);
}

/// The catalogues of the core screens keep the catalogue rules (spec/14 §4): placeholders in
/// `0..N` and each used, no Hangul in English, display characters only.
#[test]
fn core_screen_catalogues_keep_their_invariants() {
    use yw_core::lang::{has_hangul, placeholders};
    for (name, entries) in [
        ("screens", yw_engine::testkit::screen::core::text::ALL),
        ("app", super::text::ALL),
        ("main_window", crate::ui::main_window::text::ALL),
        (
            "screens_links",
            yw_engine::testkit::screen::links::text::ALL,
        ),
    ] {
        for entry in entries {
            let ko = placeholders(entry.ko);
            let en = placeholders(entry.en);
            assert!(
                ko.iter().chain(&en).all(|index| *index < entry.args)
                    && (0..entry.args).all(|index| ko.contains(&index) || en.contains(&index)),
                "{name}::{}",
                entry.name
            );
            assert!(!has_hangul(entry.en), "{name}::{}", entry.name);
            for text in [entry.ko, entry.en] {
                assert!(
                    yw_core::approval::is_valid_display_text(&format!("a{text}a"), 270_000, false),
                    "{name}::{}",
                    entry.name
                );
            }
        }
    }
}

/// 2026-11-20 (S4 P4): Enter and Esc are resolved by the shell (`on_command`). The logic, given
/// `Press::Back` or `Press::Enter` on its own, only notes the press (and clears the copy mark);
/// through the shell the key presses the control it stands for, and the logic gets that control's
/// own press. The scroll memory of a screen entry is the shell's, applied through effects at the
/// old points: an overlay over a scrolled screen returns it to its offset, a way back finds the
/// offset it left, a lock forgets them. The reveal targets name the controls the ids named.
#[test]
fn keys_resolve_in_the_shell_and_the_scroll_memory_follows_screen_entries() {
    use crate::ui::cmd_table::{cred_id_of, id_of, press_of};
    use yw_engine::cmd::{Cmd, CorePress, Press, Row, RpcImportPress, RpcRowAction};
    use yw_engine::form::{CredField, PressInput};
    use yw_engine::screen::ScrollPlace;
    use yw_engine::screen::SettingsSection;
    let (mut app, dir) = unlocked_app("shell-keys", false);
    let security = Screen::Settings(SettingsSection::Security);
    // 2026-11-20 (S4 P10b): each direct call into the logic is an entry of its own here: its
    // effects are applied when it drains (`app.drain()`), as a shell entry does.
    app.set_screen(security.clone());
    app.drain();
    app.scroll = 240;
    app.set_screen(Screen::Confirm(Confirm::CopyOn));
    app.drain();
    assert_eq!(
        (app.scroll, app.scroll_memory.under_overlay),
        (0, Some(240))
    );
    // The logic alone resolves nothing.
    app.dispatch(Cmd::Press {
        press: Press::Back,
        input: PressInput::default(),
    });
    assert_eq!(app.last_press(), Press::Back);
    assert_eq!(
        crate::ui::cmd_table::id_of(app.last_press()),
        super::IDCANCEL
    );
    assert_eq!(app.screen, Screen::Confirm(Confirm::CopyOn));
    // Through the shell: the overlay's `취소`, its own press; the screen under it where it was.
    app.on_command(super::IDCANCEL);
    assert_eq!(app.last_press(), Press::Core(CorePress::ConfirmNo));
    assert_eq!(app.screen, security);
    assert_eq!((app.scroll, app.scroll_memory.under_overlay), (240, None));
    // A way back opens where the screen was left; a new screen opens at its top.
    app.set_screen(Screen::Main);
    app.drain();
    assert_eq!(app.scroll, 0);
    assert_eq!(
        app.scroll_memory
            .get(ScrollPlace::Settings(SettingsSection::Security)),
        Some(240)
    );
    app.return_to(security.clone());
    app.drain();
    assert_eq!(app.scroll, 240);
    app.set_screen(Screen::Main);
    app.set_screen(security);
    app.drain();
    assert_eq!(app.scroll, 0);
    // Enter: the logic alone does nothing; the shell presses the focused button as a click.
    app.set_screen(Screen::Main);
    app.drain();
    app.dispatch(Cmd::Press {
        press: Press::Enter,
        input: PressInput::default(),
    });
    assert_eq!(
        (app.last_press(), app.rename.is_some()),
        (Press::Enter, false)
    );
    app.enter_on(Some(&Ctl::button(ids::RENAME, "이름 바꾸기")));
    assert_eq!(Some(app.last_press()), press_of(ids::RENAME, &app.controls));
    assert!(app.rename.is_some());
    // A lock forgets every remembered offset.
    app.lock(LockReason::Manual);
    app.drain();
    assert_eq!(
        app.scroll_memory
            .get(ScrollPlace::Settings(SettingsSection::Security)),
        None
    );
    // What `Effect::Reveal` names is the control the handlers named by id before.
    assert_eq!(
        id_of(Press::RpcImport(RpcImportPress::Import)),
        ids::RPC_IMPORT
    );
    for row in [0_u16, 1, 6] {
        assert_eq!(
            id_of(Press::Core(CorePress::RpcRow(Row(row), RpcRowAction::Test))),
            ids::ROW_BASE + row * 3 + 1
        );
    }
    assert_eq!(cred_id_of(CredField::RpcReplace), ids::REPLACE_EDIT);
    // 2026-11-20 (S4 P4 review): `id_of` builds a row id with wrapping u16 math where the old
    // `open_rpc_row` used saturating math; the two differ only once `ROW_BASE + row * 3 + 1`
    // passes `u16::MAX` (rows above about 21,600), far past the RPC row range's row count
    // (`url_rows` in `ui::command_ids::ranges`), so the ids are the same for every row the range
    // holds. The rows above are a sample of that.
    let _ = std::fs::remove_dir_all(dir);
}

/// 2026-11-20 (S4 P10a): the scroll effects of a tab switch and of screen entries carry the
/// places they name (`TabTop.left`, `ScreenLeaving.left`, `ScreenEntered.at`), so applying them
/// after the handler that emitted them returned — after it changed the tab or the screen, as the
/// outbox will (P10b) — leaves the same scroll offset and memory as applying each at once. Before
/// P10a the shell read the wallet's screen, previous screen and tab when it applied them: held,
/// a tab switch filed the old tab's offset under the new tab, and a way back found the offset of
/// the screen it came from. 2026-11-20 (S4 P10a review): each scenario also pins the offset it
/// leaves, and a fourth closes an overlay onto another screen than the one it opened over (that
/// screen opens at its top and the offset noted under the overlay is dropped; before, only the
/// overlay closing back onto its own screen was run, so `EnteredAt::UnderOverlay { same }` was
/// pinned for `same == true` only). 2026-11-20 (S4 P10b): with the outbox, the run that is not
/// held is applied when the steps' entry drains (before, `emit` applied each effect at once);
/// the offsets each scenario must leave were recorded with effects applied at once (P10a), so
/// both runs still meet that order's result.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "four scenarios, each applied when its entry drains and held (2026-11-20 S4 P10b)"
)]
fn scroll_effects_carry_what_they_read() {
    use yw_engine::screen::SettingsSection;
    type Steps = fn(&mut App);
    // (setup, the steps whose effects are applied at once or held until they returned, the
    // scroll offset they leave). 2026-11-20 (S4 P10b): a setup's screen change is drained
    // before it scrolls (its own entry), so the scroll is set on the screen it entered.
    let scenarios: [(&str, Steps, Steps, i32); 4] = [
        (
            "tab",
            |app| app.scroll = 640,
            |app| {
                app.tab_shortcut(3);
                app.tab_shortcut(1);
            },
            0,
        ),
        (
            "back",
            |app| {
                app.set_screen(Screen::Settings(SettingsSection::Security));
                app.drain();
                app.scroll = 240;
            },
            |app| {
                app.set_screen(Screen::Main);
                app.return_to(Screen::Settings(SettingsSection::Security));
            },
            240,
        ),
        (
            "overlay",
            |app| {
                app.set_screen(Screen::Settings(SettingsSection::Security));
                app.drain();
                app.scroll = 240;
            },
            |app| {
                app.set_screen(Screen::Confirm(Confirm::CopyOn));
                app.set_screen(Screen::Settings(SettingsSection::Security));
            },
            240,
        ),
        (
            "overlay elsewhere",
            |app| {
                app.set_screen(Screen::Settings(SettingsSection::Security));
                app.drain();
                app.scroll = 240;
            },
            |app| {
                app.set_screen(Screen::Confirm(Confirm::CopyOn));
                app.set_screen(Screen::Main);
            },
            0,
        ),
    ];
    for (name, setup, steps, scroll) in scenarios {
        let mut seen = Vec::new();
        for held in [false, true] {
            let (mut app, dir) = unlocked_app(&format!("scroll-{name}-{held}"), false);
            setup(&mut app);
            if held {
                let effects = crate::app_effects::hold_effects(&mut app, steps);
                assert!(!effects.is_empty(), "{name}: nothing held");
                for effect in effects {
                    app.emit(effect);
                }
            } else {
                steps(&mut app);
            }
            // 2026-11-20 (S4 P10b): the outbox — the queued effects are applied when the entry
            // drains (before, `emit` applied each at once, so `false` was "at once").
            app.drain();
            seen.push(format!(
                "{name}: scroll {} memory {:?}",
                app.scroll, app.scroll_memory
            ));
            // The offset left, and the one noted under an overlay is used up when it closes.
            assert_eq!(
                (app.scroll, app.scroll_memory.under_overlay),
                (scroll, None),
                "{name}, held {held}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
        assert_eq!(
            seen[0], seen[1],
            "held effects differ from effects applied at once"
        );
    }
    // What the scenarios leave (applied at once, as before P10a).
    let (mut app, dir) = unlocked_app("scroll-check", false);
    app.scroll = 640;
    let effects = crate::app_effects::hold_effects(&mut app, |app| app.tab_shortcut(3));
    for effect in effects {
        app.emit(effect);
    }
    app.drain();
    assert_eq!(app.meta.as_ref().map(|meta| meta.prefs.tab), Some(Tab::Btc));
    assert_eq!(app.scroll, 0);
    assert_eq!(
        app.scroll_memory
            .get(yw_engine::screen::ScrollPlace::Main(Tab::Evm)),
        Some(640)
    );
    assert_eq!(
        app.scroll_memory
            .get(yw_engine::screen::ScrollPlace::Main(Tab::Btc)),
        None
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// 2026-11-21 (S4 W1): the wallet half of the S22 hold, checked with the converted handlers below
/// (the shell keeps the area and the pointer: `App::hold_down`/`hold_move` in `app.rs`).
/// 2026-11-23 (S4d E1): `reset_hold_tick` and `reset_phrase_changed` are `pub` in yw-engine (the
/// shell's hold timer and edit reach them). 2026-11-23 (S4d final review): `pub(crate)` again —
/// the shell reaches them through `Cmd::Tick` and `Cmd::Input`, and only the tests named them
/// (through `testkit::WalletTestExt` since). 2026-11-21 (S4 F19): also `replace_reset`, which
/// ends a running hold through `Effect::ReleaseHold` when it replaces S22's state (the pointer is
/// the shell's to let go).
const RESET_HOLD_LOGIC: [&str; 4] = [
    "    pub(crate) fn reset_hold_begin(&mut self, now: u64) {",
    "    pub(crate) fn reset_hold_tick(&mut self, now: u64) {",
    "    pub(crate) fn reset_phrase_changed(&mut self, text: &str) {",
    "    fn replace_reset(&mut self, state: ResetUi) {",
];

/// 2026-11-21 (S4 W3a, spec/04 §5.3): `lock` is the shell's composition of the lock's two wallet
/// halves, and the wallet's own lock composes them too; checked with the converted handlers below.
/// 2026-11-23 (S4d E0b): in the wallet half `app/wallet.rs`, the first two `pub(super)` (the
/// shell's `lock` composes them). 2026-11-23 (S4d E1): in yw-engine's `wallet/mod.rs`, the first
/// two `pub` (the shell is another crate).
const LOCK_HALVES: [&str; 3] = [
    "    pub fn lock_steps(&mut self, reason: LockReason) -> bool {",
    "    pub fn lock_after_wait(&mut self, vault_present: bool) {",
    "    pub(crate) fn lock_wallet(&mut self, reason: WalletLock) {",
];

/// The handlers [`converted_handlers_reach_the_main_window_only_through_effects`] reads (file,
/// head). 2026-11-23 (S4d E0b): a const (was a local array); the wallet fns are in the wallet
/// half `app/wallet.rs`, the shell's `lock` stays in `app.rs`. 2026-11-23 (S4d E1): the wallet
/// files are yw-engine's (`../../yw-engine/src/wallet/…`, read relative to yw-app's `src`).
const CONVERTED: [(&str, &str); 10] = [
    (
        "../../yw-engine/src/wallet/mod.rs",
        "    fn enter_screen(&mut self, screen: Screen, back: bool) {",
    ),
    (
        "../../yw-engine/src/wallet/mod.rs",
        "    fn close_overlay_in_place(&mut self, previous: Screen) {",
    ),
    (
        "../../yw-engine/src/wallet/mod.rs",
        "    fn activate(&mut self) {",
    ),
    (
        "../../yw-engine/src/wallet/mod.rs",
        "    pub(crate) fn open_rpc_row(&mut self, network: NetworkId, edit: bool) {",
    ),
    ("app.rs", "    pub fn lock(&mut self, reason: LockReason) {"),
    (
        "../../yw-engine/src/wallet/mod.rs",
        "    fn on_press(&mut self, press: Press) {",
    ),
    (
        "../../yw-engine/src/wallet/app_reset.rs",
        "    pub(crate) fn hold_cancel(&mut self) {",
    ),
    (
        "../../yw-engine/src/wallet/app_btc.rs",
        "    pub fn btc_select_tab(&mut self) {",
    ),
    (
        "../../yw-engine/src/wallet/app_sol.rs",
        "    pub fn sol_select_tab(&mut self, tab: Tab) {",
    ),
    (
        "../../yw-engine/src/wallet/app_zec.rs",
        "    pub fn zec_select_tab(&mut self) {",
    ),
];

/// 2026-11-20 (S4 P4): the handlers P4 converted reach the main window only through effects —
/// no scroll offset or memory, focus, pointer capture, foreground or reveal of their own — and
/// the logic's press dispatch (`on_press`) resolves no key and reads no focus. Only the effect
/// executor reveals a control or tops a tab. Reads yw-app's `src` only; asserts that it found
/// every fn it checks. 2026-11-20 (S4 P4 review): also the shell's half of the keys —
/// `on_command` calls `enter_key`/`escape_key` after `on_cmd(Cmd::Press …)`, and `enter_key`
/// reads the focus (before, nothing pinned that: `Press::Enter => {}` in `on_command` left every
/// gate test green). The windowed form test (`ui::tour_forms`) runs that path with a real focus.
#[test]
fn converted_handlers_reach_the_main_window_only_through_effects() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let read = |file: &str| std::fs::read_to_string(src.join(file)).unwrap();
    // The fn from its head to the first closing brace at method depth, `//` comments dropped.
    let body = |file: &str, head: &str| -> String {
        let text = read(file);
        assert_eq!(text.matches(head).count(), 1, "{file}: {head}");
        let start = text.find(head).unwrap();
        let rest = &text[start..];
        let end = rest.find("\n    }\n").expect("the end of the fn");
        rest[..end]
            .lines()
            .map(|line| line.split_once("//").map_or(line, |(code, _)| code))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let shell_names = [
        "self.scroll",
        "remember_scroll",
        "stop_scroll",
        "tab_top(",
        "reveal_id(",
        "reveal_control(",
        "focus_at(",
        "release_capture(",
        "show_main_window(",
        "set_foreground(",
        "self.main",
        "self.placed",
        "self.controls",
    ];
    let hold = RESET_HOLD_LOGIC.map(|head| ("../../yw-engine/src/wallet/app_reset.rs", head));
    let lock = LOCK_HALVES.map(|head| ("../../yw-engine/src/wallet/mod.rs", head));
    for (file, head) in CONVERTED.into_iter().chain(hold).chain(lock) {
        let code = body(file, head);
        for shell in shell_names {
            assert!(!code.contains(shell), "{file}: {head} names {shell}");
        }
    }
    let dispatch = body(
        "../../yw-engine/src/wallet/mod.rs",
        "    fn on_press(&mut self, press: Press) {",
    );
    for key in ["escape_key", "enter_key", "enter_on", "focused"] {
        assert!(!dispatch.contains(key), "on_press names {key}");
    }
    shell_resolves_the_keys(&body);
    // Only the executor reveals a control or tops a tab (definitions are `fn …(`).
    let mut callers = Vec::new();
    let mut files = 0;
    let mut stack = vec![src.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                files += 1;
                let text = std::fs::read_to_string(&path).unwrap();
                // Built at run time, so this file's own text is no call.
                for call in ["reveal_id", "tab_top"] {
                    let count = text.matches(&format!(".{call}(")).count();
                    if count > 0 {
                        let name = path.file_name().unwrap().to_string_lossy().into_owned();
                        callers.push((name, call, count));
                    }
                }
            }
        }
    }
    assert!(files > 50, "scanned {files} files");
    callers.sort_unstable();
    assert_eq!(
        callers,
        [
            ("app_effects.rs".to_owned(), "reveal_id", 1),
            ("app_effects.rs".to_owned(), "tab_top", 1),
        ]
    );
}

/// 2026-11-20 (S4 P4 review), part of
/// [`converted_handlers_reach_the_main_window_only_through_effects`] (`body` is its fn reader):
/// the shell's half — `on_command` resolves Enter and Esc right after their own press (and,
/// since 2026-11-22 S4c W3b, runs the shutdown right after the `종료` press; since S4c W15, the
/// S23 and `rpc.json` press handlers, each drained before the closed drop-down's repaint; since
/// 2026-11-24 S5-9, of those only the presses that need the shell's files),
/// `enter_key` reads the window's focus, and the resolvers press what they find through
/// `on_command`. Whitespace dropped, so only the code's shape counts.
fn shell_resolves_the_keys(body: &dyn Fn(&str, &str) -> String) {
    let squeezed = |head: &str| -> String {
        body("app.rs", head)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect()
    };
    let shell = [
        (
            "    fn on_command(&mut self, id: u16) {",
            // 2026-11-22 (S4c W3b, critic C11): and the `종료` press's shutdown, the shell's
            // composition (before, the wallet's `on_core` called it).
            // 2026-11-22 (S4c W15, critique B-5): and the shell's press handlers of S23 and the
            // `rpc.json` import (before, the wallet's family router called them), each drained
            // at once, so its effects and answers come before the closed drop-down's repaint, as
            // inside the press before W15 (2026-11-22, W15 review).
            // 2026-11-24 (spec/15 §11.4 S5-9): only the two presses that need the shell's files
            // (S23's `경로 복사`, the `rpc.json` read and delete; the rest of both families are
            // the wallet's, in the press), and the main window's steps as `Cmd::Main` (before,
            // `forget_copy_mark` and `refresh` by name).
            "self.dispatch(Cmd::Press{press,input});matchpress{Press::Enter=>self.enter_key(),\
             Press::Back=>self.escape_key(),Press::Core(CorePress::Exit)=>self.shutdown(),\
             Press::Ext(ExtPress::CopyPath)=>{self.on_ext_copy_path();self.drain();}\
             Press::RpcImport(press@(RpcImportPress::Import|RpcImportPress::DeleteConfirm),)=>\
             {self.on_rpc_import(press);self.drain();}_=>{}}\
             }else{self.wallet.on_cmd(Cmd::Main(MainStep::NotAPress));}\
             ifclosed{self.wallet.on_cmd(Cmd::Main(MainStep::Relayout));}self.drain();",
        ),
        (
            "    fn enter_key(&mut self) {",
            "letfocus=self.controls.focused().and_then(|index|self.placed.controls.get(index))\
             .map(|(ctl,_)|ctl.clone());self.enter_on(focus.as_ref());",
        ),
        (
            "    pub(crate) fn enter_on(&mut self, focus: Option<&crate::ui::main_window::Ctl>) {",
            "ifletSome(id)=self.enter_target(focus){self.on_command(id);}",
        ),
        (
            "    pub(crate) fn escape_key(&mut self) {",
            // 2026-11-22 (S4c W15): the two wallet fns are named on the wallet.
            // 2026-11-24 (spec/15 §11.4 S5-9): as two `Cmd::Main` steps.
            "matchself.escape_target(){EscTarget::Press(id)=>self.on_command(id),\
             EscTarget::ClosePickers=>{self.wallet.on_cmd(Cmd::Main(MainStep::ClosePickers));\
             self.wallet.on_cmd(Cmd::Main(MainStep::Relayout));}EscTarget::Nothing=>{}}",
        ),
    ];
    for (head, call) in shell {
        assert!(squeezed(head).contains(call), "app.rs: {head} lost {call}");
    }
}

/// 2026-11-20 (S4 P7a1, spec/04 §4.5, spec/15 §11.4 S4): the secret session behind the seam.
/// Headless (no main window) every input window is refused as before: the session ends with
/// E-SEC-001 and nothing is open. An open result counts only for the open session and only
/// once (a stale or second answer is dropped); `Refused`/`Failed` end the session with their
/// banner; a form action of another window's serial reaches no purpose; `close_secret` ends the
/// session. (2026-11-20 P7a1 review: the stale open effect (critique A-3) moved to
/// `secret_opens_make_windows_only_for_their_unshown_session`, which pins it by the seam log.)
#[test]
fn secret_sessions_follow_their_window_results() {
    use yw_engine::approval::flow::OpenOutcome;
    use yw_engine::cmd::Cmd;
    use yw_engine::secret::SecretKind;

    use yw_engine::errors::ErrorCode;
    use yw_engine::secret::form::FormAction;

    let dir = temp_dir("secret-session-seam");
    let mut app = app_at(&dir);
    let codes = |app: &App| -> Vec<Option<ErrorCode>> {
        app.banners.iter().map(|banner| banner.code).collect()
    };
    // Headless: refused as today (E-SEC-001), the serial counted, no session left.
    let before = app.secret_serial();
    app.open_input(SecretKind::Unlock, Purpose::Unlock, false);
    app.drain();
    assert_eq!(app.secret_serial(), before + 1);
    assert!(!app.secret_open());
    assert_eq!(app.secret_purpose(), None);
    assert_eq!(codes(&app), [Some(ErrorCode::Sec001)]);
    // A late answer for that ended session is dropped.
    app.dispatch(Cmd::SecretOpened {
        serial: before + 1,
        outcome: OpenOutcome::Shown {
            capture_excluded: true,
        },
    });
    assert!(!app.secret_open());
    app.banners.clear();

    // A session whose window the shell reports shown.
    let serial = app.begin_secret(SecretKind::ConfirmPassword, Purpose::ChangePassword, false);
    assert!(app.secret_open(), "a session is open from its request on");
    app.dispatch(Cmd::SecretOpened {
        serial: serial - 1,
        outcome: OpenOutcome::Failed(ErrorCode::App009),
    });
    assert_eq!(app.secret_purpose(), Some(Purpose::ChangePassword));
    app.dispatch(Cmd::SecretOpened {
        serial,
        outcome: OpenOutcome::Shown {
            capture_excluded: false,
        },
    });
    assert!(
        app.secret_session()
            .is_some_and(yw_engine::wallet::secret_session::SecretSession::shown)
    );
    // A second answer for a shown window does not end it.
    app.dispatch(Cmd::SecretOpened {
        serial,
        outcome: OpenOutcome::Refused(ErrorCode::Sec001),
    });
    assert_eq!(app.secret_purpose(), Some(Purpose::ChangePassword));
    assert!(codes(&app).is_empty());
    // A form action of another serial reaches no purpose; the open one's cancel ends it.
    app.apply_form_action(serial + 1, FormAction::Cancel);
    assert_eq!(app.secret_purpose(), Some(Purpose::ChangePassword));
    // 2026-11-22 (S4c W12, critic C12): the wallet's half drops another serial's submission
    // too (wiped where it is dropped): no key job, no form operation, the session stays.
    assert!(app.key_queue.is_empty());
    app.on_secret_action(
        serial + 1,
        yw_engine::wallet::secret_session::SecretAction::Submit(Submission {
            values: vec![
                Zeroizing::new(b"old".to_vec()),
                Zeroizing::new(b"new".to_vec()),
            ],
            checkbox: false,
        }),
    );
    assert!(app.key_queue.is_empty(), "no ChangePassword job");
    assert!(app.outbox().is_empty(), "no Busy form operation");
    assert_eq!(app.secret_purpose(), Some(Purpose::ChangePassword));
    app.apply_form_action(serial, FormAction::Cancel);
    assert!(!app.secret_open());

    // `Failed` ends the session with E-APP-009, `Refused` with its code.
    let serial = app.begin_secret(SecretKind::Unlock, Purpose::Unlock, true);
    app.dispatch(Cmd::SecretOpened {
        serial,
        outcome: OpenOutcome::Failed(ErrorCode::App009),
    });
    assert!(!app.secret_open());
    assert_eq!(codes(&app), [Some(ErrorCode::App009)]);
    let serial = app.begin_secret(SecretKind::Unlock, Purpose::Unlock, false);
    app.dispatch(Cmd::SecretOpened {
        serial,
        outcome: OpenOutcome::Refused(ErrorCode::Sec001),
    });
    assert!(!app.secret_open());
    assert_eq!(
        codes(&app),
        [Some(ErrorCode::App009), Some(ErrorCode::Sec001)]
    );
    // `close_secret` ends an open session.
    let _ = app.begin_secret(SecretKind::Unlock, Purpose::Unlock, false);
    app.close_secret();
    assert!(!app.secret_open());
    let _ = std::fs::remove_dir_all(dir);
}

/// 2026-11-20 (S4 P7a1 review, spec/04 §4.5 item 3): the shell makes a window only for the open
/// session while it is not yet shown. An open effect whose session has ended (critique A-3) or
/// whose session is already shown (a second open of it) makes nothing and is answered `Refused`,
/// which `on_secret_opened` drops. Pinned by the cfg(test) seam log, which `create_secret` writes
/// before its main-window check, so headless a window request shows as a `create:` line (the
/// answer alone cannot tell: headless every open is `Refused`). Before the review the stale
/// open was asserted by its answer only and the guard compared the serial only.
#[test]
fn secret_opens_make_windows_only_for_their_unshown_session() {
    use yw_engine::approval::flow::OpenOutcome;
    use yw_engine::cmd::Cmd;
    use yw_engine::secret::{SecretEffect, SecretKind};

    use super::secret_seam;
    use yw_engine::errors::ErrorCode;

    let dir = temp_dir("secret-open-guard");
    let mut app = app_at(&dir);
    secret_seam::stop();
    secret_seam::start_log();
    let created = || -> Vec<String> {
        secret_seam::take_log()
            .into_iter()
            .map(secret_seam::Op::name)
            .filter(|name| name.starts_with("create:"))
            .collect()
    };
    let open = |app: &mut App, serial: u64, kind: SecretKind| {
        let lang = app.settings.language;
        app.apply_secret_effect(SecretEffect::OpenInput {
            serial,
            kind,
            step: None,
            topmost: false,
            lang,
        })
    };
    let refused = |answer: Option<&Cmd>, serial: u64| {
        matches!(
            answer,
            Some(Cmd::SecretOpened {
                serial: s,
                outcome: OpenOutcome::Refused(ErrorCode::Sec001),
            }) if *s == serial
        )
    };
    // The open session's open asks for its window (headless: refused as today).
    app.open_input(SecretKind::Unlock, Purpose::Unlock, false);
    app.drain();
    assert_eq!(
        created(),
        ["create:W02"],
        "the live open asked for its window"
    );
    app.banners.clear();

    // A shown session.
    let serial = app.begin_secret(SecretKind::ConfirmPassword, Purpose::ChangePassword, false);
    app.dispatch(Cmd::SecretOpened {
        serial,
        outcome: OpenOutcome::Shown {
            capture_excluded: true,
        },
    });
    // An open effect for another serial makes nothing and its answer is dropped (A-3).
    let stale = open(&mut app, serial + 7, SecretKind::Unlock);
    assert!(refused(stale.as_ref(), serial + 7));
    assert!(created().is_empty(), "a stale open asked for a window");
    assert_eq!(app.secret_serial(), serial);
    // A second open of the shown session makes nothing either; the session stays shown.
    let again = open(&mut app, serial, SecretKind::ConfirmPassword);
    assert!(refused(again.as_ref(), serial));
    assert!(created().is_empty(), "a second open asked for a window");
    if let Some(answer) = again {
        app.dispatch(answer);
    }
    assert_eq!(app.secret_purpose(), Some(Purpose::ChangePassword));
    assert!(
        app.secret_session()
            .is_some_and(yw_engine::wallet::secret_session::SecretSession::shown)
    );
    assert!(app.banners.is_empty());
    secret_seam::stop();
    app.close_secret();
    let _ = std::fs::remove_dir_all(dir);
}

/// 2026-11-20 (S4 P7a2, spec/04 §4.5 item 3, spec/10 §9.1): the `YubiKey` and card input windows
/// open through the seam, and W12 reads its card's PIN counters only once the shell answers
/// `Shown` (the session's `AfterShown` step), exactly once: never for a refused or failed window,
/// a stale answer or a second answer. Headless (no main window) `yk_open_card_secret` is refused
/// as before: E-SEC-001 and no card read. (The windowed pin with a shown W12 is
/// `ui::tour_secrets` `yk_card_secret_counters_only_when_shown`, golden `s4_secret/secret.txt`.)
#[test]
fn w12_reads_its_card_counters_only_once_shown() {
    use yw_engine::approval::flow::OpenOutcome;
    use yw_engine::cmd::Cmd;
    use yw_engine::secret::{CardSecretKind, SecretKind};

    use yw_engine::errors::ErrorCode;
    use yw_engine::events::KeyJob;
    use yw_engine::wallet::app_yubikey::YkPurpose;
    use yw_engine::wallet::secret_session::AfterShown;
    use yw_engine::workers::key::yubikey::{CounterTarget, YkJob};

    const CARD: u32 = 7_700_011;
    let dir = temp_dir("secret-after-shown");
    let mut app = app_at(&dir);
    // The card of each queued counters read; any other key job is `None` (none is expected).
    // `KeyQueue::pop` blocks on an empty queue, so it is called only while a job is queued.
    let counter_reads = |app: &App| -> Vec<Option<u32>> {
        let mut cards = Vec::new();
        while !app.key_queue.is_empty()
            && let Some((_, job)) = app.key_queue.pop()
        {
            cards.push(match job {
                KeyJob::YubiKey(YkJob::Counters(CounterTarget::Card(card))) => Some(card),
                _ => None,
            });
        }
        cards
    };
    let purpose = Purpose::YubiKey(YkPurpose::AdminPin);
    let kind = SecretKind::CardSecret(CardSecretKind::AdminPin);

    // Headless: refused as before, no card read.
    app.yk_open_card_secret(CardSecretKind::AdminPin, YkPurpose::AdminPin, CARD);
    app.drain();
    assert!(!app.secret_open());
    assert_eq!(
        app.banners
            .iter()
            .map(|banner| banner.code)
            .collect::<Vec<_>>(),
        [Some(ErrorCode::Sec001)]
    );
    assert!(
        counter_reads(&app).is_empty(),
        "a refused W12 read the card"
    );
    app.banners.clear();

    // A session with the step: a stale answer takes nothing; `Shown` takes it once.
    let serial = app.begin_secret(kind, purpose, false);
    app.then_when_secret_shown(AfterShown::CardCounters { card: CARD });
    let shown = |serial: u64| Cmd::SecretOpened {
        serial,
        outcome: OpenOutcome::Shown {
            capture_excluded: true,
        },
    };
    app.dispatch(shown(serial - 1));
    assert!(
        counter_reads(&app).is_empty(),
        "a stale answer read the card"
    );
    app.dispatch(shown(serial));
    assert_eq!(counter_reads(&app), [Some(CARD)]);
    app.dispatch(shown(serial));
    assert!(counter_reads(&app).is_empty(), "a second answer read again");
    assert_eq!(app.secret_purpose(), Some(purpose));
    app.close_secret();

    // `Refused` and `Failed` end the session with their code and read nothing.
    for outcome in [
        OpenOutcome::Refused(ErrorCode::Sec001),
        OpenOutcome::Failed(ErrorCode::App009),
    ] {
        let serial = app.begin_secret(kind, purpose, false);
        app.then_when_secret_shown(AfterShown::CardCounters { card: CARD });
        app.dispatch(Cmd::SecretOpened { serial, outcome });
        assert!(!app.secret_open());
        assert!(counter_reads(&app).is_empty(), "{outcome:?} read the card");
    }
    // A session without the step reads nothing when shown.
    let serial = app.begin_secret(kind, purpose, false);
    app.dispatch(Cmd::SecretOpened {
        serial,
        outcome: OpenOutcome::Shown {
            capture_excluded: false,
        },
    });
    assert!(counter_reads(&app).is_empty());
    app.close_secret();
    let _ = std::fs::remove_dir_all(dir);
}

/// 2026-11-20 (S4 P7b, spec/04 §4.5 items 2–3, §5.3, critique A-2/A-3): the display windows
/// through the seam. The session holds the secret until the shell, having verified the new
/// window's capture exclusion, takes it: headless every display window is refused as before —
/// `create:W08`, `display-dropped`, E-SEC-001 and, for a new wallet's W08, S04 — and no session
/// is left to hold it. The secret moves out once, only for the open, unshown session; an ended
/// session (a lock between the request and its effect) or another serial makes no window and
/// takes nothing. W08 of a new `YubiKey` wallet marks its words shown only when `Shown`. The lock
/// clears the secret copy (`ClearClip`, at exit `:exit`) before the approval close and waits for
/// the key worker last (`AwaitKeyLock`, `Suspend` only). 2026-11-24 (spec/15 §11.4 S5-1, §18 30
/// (나), critic C1): the move is seen through the wallet's `open_display_window` with a recording
/// `DisplayHost` (no `pub` way returns the secret any more), and an unverified window's secret is
/// wiped (`display-dropped`) with nothing moved.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one scenario per seam rule, in order"
)]
fn display_secrets_move_only_into_verified_windows() {
    use std::rc::Rc;
    use std::sync::Arc;

    use yw_core::secret::SecretString;
    use yw_engine::approval::flow::OpenOutcome;
    use yw_engine::cmd::Cmd;
    use yw_engine::secret::{SecretEffect, SecretKind};

    use super::secret_seam;
    use yw_engine::errors::ErrorCode;
    use yw_engine::screen::facts::PlatformFlags;
    use yw_engine::secret::form::SecretForm;
    use yw_engine::secret::{DisplayHost, DisplayMade, DisplaySecret};
    use yw_engine::wallet::app_yubikey::{YkPurpose, YkWords};
    use yw_engine::wallet::secret_session::AfterShown;

    /// A recording display host (2026-11-24, S5-1): its windows are verified unless `refuse` is
    /// set (then made but not verified, answered `refuse`); a secret moved in is counted and wiped
    /// at once, never kept. 2026-11-24 (S5-1 review): its window logs its drop into `log`, after
    /// the secret seam's operations logged before it (`display-dropped`), so the order of the wipe
    /// and the window's destruction is seen.
    #[derive(Default)]
    struct Recording {
        made: u32,
        filled: u32,
        refuse: Option<OpenOutcome>,
        log: Rc<RefCell<Vec<String>>>,
    }

    /// A model window: dropped, it logs the seam's operations so far, then `window-dropped`.
    struct ModelWindow(Rc<RefCell<Vec<String>>>);

    impl Drop for ModelWindow {
        fn drop(&mut self) {
            let mut log = self.0.borrow_mut();
            log.extend(
                secret_seam::take_log()
                    .into_iter()
                    .map(secret_seam::Op::name),
            );
            log.push("window-dropped".to_owned());
        }
    }

    impl DisplayHost for Recording {
        type Window = ModelWindow;

        fn make(
            &mut self,
            _serial: u64,
            _kind: SecretKind,
            _lang: yw_core::lang::Lang,
        ) -> DisplayMade<ModelWindow> {
            self.made += 1;
            let window = ModelWindow(Rc::clone(&self.log));
            match self.refuse {
                Some(outcome) => DisplayMade::Unverified {
                    outcome,
                    window: Some(window),
                },
                None => DisplayMade::Verified(window),
            }
        }

        fn flags(&self) -> PlatformFlags {
            PlatformFlags::WINDOWS
        }

        /// 2026-11-24 (S5-8): the form the wallet built around the secret (before, the secret).
        fn fill_and_show(&mut self, _serial: u64, window: ModelWindow, mut form: SecretForm) {
            self.filled += 1;
            form.wipe();
            drop(form);
            self.log.borrow_mut().push("filled".to_owned());
            drop(window);
        }
    }

    /// What `host` logged, then the seam's operations logged after its last window's drop.
    fn logged(host: &Recording) -> Vec<String> {
        let mut log = std::mem::take(&mut *host.log.borrow_mut());
        log.extend(
            secret_seam::take_log()
                .into_iter()
                .map(secret_seam::Op::name),
        );
        log
    }

    let dir = temp_dir("secret-display-seam");
    let mut app = app_at(&dir);
    let display = || DisplaySecret {
        text: SecretString::from_zeroizing(Zeroizing::new("abandon about".to_owned())),
        address: None,
        passphrase_note: false,
        copy_allowed: false,
    };
    let ops = || -> Vec<String> {
        secret_seam::take_log()
            .into_iter()
            .map(secret_seam::Op::name)
            .collect()
    };
    let codes = |app: &App| -> Vec<Option<ErrorCode>> {
        app.banners.iter().map(|banner| banner.code).collect()
    };
    secret_seam::stop();
    secret_seam::start_log();

    // Headless: a new wallet's W08 is refused, its secret dropped, the wallet stays on S04.
    app.open_display(
        SecretKind::ShowMnemonic { create: true },
        Purpose::ShowForBackup,
        display(),
    );
    app.drain();
    assert_eq!(ops(), ["create:W08", "display-dropped"]);
    assert!(!app.secret_open());
    assert_eq!(codes(&app), [Some(ErrorCode::Sec001)]);
    assert_eq!(app.screen, Screen::BackupPending);
    // A revealed W09 is refused the same way but leaves the screen.
    app.banners.clear();
    app.screen = Screen::Starting;
    app.open_display(SecretKind::ShowKey, Purpose::ShowRevealed, display());
    app.drain();
    assert_eq!(ops(), ["create:W09", "display-dropped"]);
    assert_eq!(codes(&app), [Some(ErrorCode::Sec001)]);
    assert_eq!(app.screen, Screen::Starting);
    app.banners.clear();

    // The secret moves out once, only for the open session's serial. 2026-11-24 (spec/15 §11.4
    // S5-1, §18 30 (나), critic C1): through the wallet's `open_display_window` with a recording
    // `DisplayHost` of this test (its windows all verified; a secret moved in is counted and
    // wiped); before, the test took it with `WalletTestExt::take_display_secret`, a `pub` way to
    // the secret that is gone.
    let lang = app.settings.language;
    let moved = |app: &mut App, serial: u64| -> (u32, u32, OpenOutcome, Vec<String>) {
        let mut host = Recording::default();
        let outcome = app.wallet.open_display_window(
            &mut host,
            serial,
            SecretKind::ShowKey,
            None,
            None,
            lang,
        );
        (host.made, host.filled, outcome, logged(&host))
    };
    let serial = app.begin_secret(SecretKind::ShowKey, Purpose::ShowRevealed, false);
    app.hold_display_secret(display());
    let refused = OpenOutcome::Refused(ErrorCode::Sec001);
    let shown = OpenOutcome::Shown {
        capture_excluded: true,
    };
    let none = Vec::<String>::new;
    assert_eq!(
        moved(&mut app, serial + 1),
        (0, 0, refused, none()),
        "another serial"
    );
    assert_eq!(
        moved(&mut app, serial),
        (
            1,
            1,
            shown,
            vec!["filled".to_owned(), "window-dropped".to_owned()]
        )
    );
    // 2026-11-24 (S5-1 review): a verified window whose session holds no secret is dropped,
    // and nothing is wiped (`display-dropped`) or filled.
    assert_eq!(
        moved(&mut app, serial),
        (1, 0, refused, vec!["window-dropped".to_owned()]),
        "taken twice"
    );
    assert!(!app.holds_display_secret());
    // An unverified window wipes the held secret (before its window goes) and makes nothing.
    // 2026-11-24 (S5-1 review): the wipe's probe note (`display-dropped`) is logged before the
    // made window's drop (`window-dropped`); before, only the source check's exact text of
    // `open_display_window` pinned that order (every test host's window was `()`).
    app.hold_display_secret(display());
    let mut unverified = Recording {
        refuse: Some(OpenOutcome::Failed(ErrorCode::App009)),
        ..Recording::default()
    };
    assert_eq!(
        app.wallet.open_display_window(
            &mut unverified,
            serial,
            SecretKind::ShowKey,
            None,
            None,
            lang
        ),
        OpenOutcome::Failed(ErrorCode::App009)
    );
    assert_eq!((unverified.made, unverified.filled), (1, 0));
    assert!(!app.holds_display_secret(), "dropped");
    assert_eq!(logged(&unverified), ["display-dropped", "window-dropped"]);
    assert!(ops().is_empty());
    // Once shown, a held secret is never handed out again.
    app.hold_display_secret(display());
    app.dispatch(Cmd::SecretOpened {
        serial,
        outcome: OpenOutcome::Shown {
            capture_excluded: true,
        },
    });
    assert_eq!(
        moved(&mut app, serial),
        (0, 0, refused, none()),
        "a shown session"
    );
    app.close_secret();
    app.drain();
    let _ = ops();

    // An open effect of another serial makes no window and takes nothing (A-3).
    let serial = app.begin_secret(SecretKind::ShowKey, Purpose::ShowRevealed, false);
    app.hold_display_secret(display());
    let open = |serial: u64| SecretEffect::OpenDisplay {
        serial,
        kind: SecretKind::ShowKey,
        step: None,
        timeout_note: None,
        lang,
    };
    // 2026-11-21 (S4 W2 review): the guard is the composition's (`open_display_composed`, which
    // `App::drain` hands every `OpenDisplay`); before W2 it was in the executor's
    // `apply_secret_effect` arm, which this called.
    let composed = |app: &mut App, serial: u64| {
        app.open_display_composed(serial, SecretKind::ShowKey, None, None, lang)
    };
    let stale = composed(&mut app, serial + 7);
    assert!(matches!(
        stale,
        Cmd::SecretOpened {
            outcome: OpenOutcome::Refused(ErrorCode::Sec001),
            ..
        }
    ));
    assert!(ops().is_empty(), "a stale display open asked for a window");
    // The executor's own `OpenDisplay` arm is never reached (`drain` does not hand it one); were
    // it, it refuses even the open session's open and makes nothing (fail closed).
    let dead = app.apply_secret_effect(open(serial));
    assert!(matches!(
        dead,
        Some(Cmd::SecretOpened {
            outcome: OpenOutcome::Refused(ErrorCode::Sec001),
            ..
        })
    ));
    assert!(ops().is_empty(), "the executor's arm asked for a window");
    assert!(
        app.holds_display_secret(),
        "the stale open or the executor's arm took it"
    );
    assert_eq!(
        moved(&mut app, serial),
        (
            1,
            1,
            shown,
            vec!["filled".to_owned(), "window-dropped".to_owned()]
        ),
        "still there to move"
    );
    app.close_secret();
    app.drain();

    // A session that ended before its effect (a lock in the same entry) opens nothing; the lock
    // clears the secret copy before the approval close and does not wait unless suspending.
    let serial = app.begin_secret(
        SecretKind::ShowMnemonic { create: false },
        Purpose::ShowRevealed,
        false,
    );
    app.hold_display_secret(display());
    app.lock(LockReason::Manual);
    app.drain();
    assert_eq!(ops(), ["clear-clip", "approval-close:none"]);
    assert!(!app.holds_display_secret(), "the lock left the secret");
    assert_eq!(
        moved(&mut app, serial),
        (0, 0, refused, none()),
        "the lock left the session"
    );
    let late = composed(&mut app, serial);
    assert!(matches!(
        late,
        Cmd::SecretOpened {
            outcome: OpenOutcome::Refused(_),
            ..
        }
    ));
    assert!(ops().is_empty(), "an ended session asked for a window");

    // `Suspend` waits for the key worker last (signalled here; no worker runs).
    let signal = Arc::clone(&app.lock_signal);
    let signaller = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(50));
        signal.signal();
    });
    app.lock(LockReason::Suspend);
    app.drain();
    let _ = signaller.join();
    assert_eq!(
        ops(),
        ["clear-clip", "approval-close:none", "wait:lock:1500"]
    );
    // At exit the clear retries now (`:exit`).
    app.mode = AppMode::ShuttingDown;
    app.lock(LockReason::Shutdown);
    app.drain();
    assert_eq!(ops(), ["clear-clip:exit", "approval-close:none"]);
    app.mode = AppMode::Locked;

    // W08 of a new YubiKey wallet: its words count as shown only once `Shown` arrives.
    let words = Purpose::YubiKey(YkPurpose::ShowWords);
    let kind = SecretKind::ShowMnemonic { create: true };
    for (outcome, expected) in [
        (OpenOutcome::Refused(ErrorCode::Sec001), YkWords::None),
        (OpenOutcome::Failed(ErrorCode::App009), YkWords::None),
        (
            OpenOutcome::Shown {
                capture_excluded: true,
            },
            YkWords::Shown,
        ),
    ] {
        app.yk_words = YkWords::None;
        let serial = app.begin_secret(kind, words, false);
        app.then_when_secret_shown(AfterShown::YkWordsShown);
        app.dispatch(Cmd::SecretOpened {
            serial: serial - 1,
            outcome,
        });
        assert_eq!(app.yk_words, YkWords::None, "a stale answer");
        app.dispatch(Cmd::SecretOpened { serial, outcome });
        assert_eq!(app.yk_words, expected, "{outcome:?}");
        app.close_secret();
        app.drain();
    }
    // Words already further on stay there.
    app.yk_words = YkWords::OnCard;
    let serial = app.begin_secret(kind, words, false);
    app.then_when_secret_shown(AfterShown::YkWordsShown);
    app.dispatch(Cmd::SecretOpened {
        serial,
        outcome: OpenOutcome::Shown {
            capture_excluded: true,
        },
    });
    assert_eq!(app.yk_words, YkWords::OnCard);
    app.close_secret();
    app.drain();
    // A refused W08 of a new wallet leaves it on S04 only for `Refused`, not `Failed`.
    app.screen = Screen::Starting;
    let serial = app.begin_secret(kind, Purpose::ShowForBackup, false);
    app.dispatch(Cmd::SecretOpened {
        serial,
        outcome: OpenOutcome::Failed(ErrorCode::App009),
    });
    assert_eq!(app.screen, Screen::Starting);
    let serial = app.begin_secret(kind, Purpose::ShowForBackup, false);
    app.dispatch(Cmd::SecretOpened {
        serial,
        outcome: OpenOutcome::Refused(ErrorCode::Sec001),
    });
    assert_eq!(app.screen, Screen::BackupPending);
    secret_seam::stop();
    let _ = std::fs::remove_dir_all(dir);
}

/// 2026-11-21 (S4b final review, spec/04 §5.3 steps 2 and 7): a `Suspend` lock sends
/// `KeyJob::Load` only after its 1.5 s wait for the key worker's `Lock` (`AwaitKeyLock`, drained
/// inside `lock`), as before P10b: while the shell waits, only `Lock` is queued. From P10b until
/// this fix `Load` was queued behind `Lock` before the wait. Not a frozen test.
#[test]
fn suspend_sends_load_after_the_key_lock_wait() {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use yw_engine::events::KeyJob;

    let dir = temp_dir("suspend-load-order");
    let mut app = app_at(&dir);
    let queue = Arc::clone(&app.key_queue);
    let signal = Arc::clone(&app.lock_signal);
    let base = queue.len();
    // No worker runs: this thread sees the lock's `Lock` arrive, gives a `Load` sent before the
    // wait time to arrive too, notes what is queued while the lock waits, then ends the wait.
    let watcher = std::thread::spawn(move || {
        let start = Instant::now();
        while queue.len() <= base && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(1));
        }
        std::thread::sleep(Duration::from_millis(100));
        let during = queue.len();
        signal.signal();
        during
    });
    app.lock(LockReason::Suspend);
    app.drain();
    let during = watcher.join().unwrap();
    assert_eq!(during, base + 1, "only `Lock` is queued during the wait");
    assert_eq!(app.key_queue.len(), base + 2, "`Load` follows the wait");
    let mut jobs = Vec::new();
    while !app.key_queue.is_empty() {
        jobs.push(app.key_queue.pop().unwrap().1);
    }
    // `KeyJob` has no `Debug` (it carries secrets): the checks name the jobs they want.
    assert!(matches!(jobs.first(), Some(KeyJob::Lock)), "`Lock` first");
    assert!(matches!(jobs.last(), Some(KeyJob::Load)), "`Load` last");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn review2_one_tap_w12_does_not_poll_counters() {
    use yw_engine::approval::flow::OpenOutcome;
    use yw_engine::cmd::Cmd;
    use yw_engine::secret::{CardSecretKind, SecretKind};
    use yw_engine::wallet::app_yubikey::YkPurpose;
    use yw_engine::wallet::secret_session::AfterShown;
    let dir = temp_dir("one-tap-counters");
    let mut app = app_at(&dir);
    app.services_mut().card_tap = true;
    let serial = app.begin_secret(
        SecretKind::CardSecret(CardSecretKind::AdminPin),
        Purpose::YubiKey(YkPurpose::AdminPin),
        false,
    );
    app.then_when_secret_shown(AfterShown::CardCounters { card: 7_700_011 });
    app.dispatch(Cmd::SecretOpened {
        serial,
        outcome: OpenOutcome::Shown {
            capture_excluded: true,
        },
    });
    assert!(app.key_queue.is_empty());
}

#[test]
fn review2_hidden_assets_are_tagged_in_live_and_archived_activity() {
    let (mut app, dir) = token_app("token-history");
    let mut record = evm::record(0);
    let mut tx = record.tx().unwrap();
    tx.to = yw_core::evm::address::parse_address(SCAM).unwrap();
    tx.chain_id = app.settings.evm_chain_id;
    tx.data = yw_core::evm::abi::SEL_TRANSFER.to_vec();
    tx.data.resize(68, 0);
    record.chain_id = tx.chain_id;
    record.raw = tx.encode_signed(0, &[1; 32], &[2; 32]);
    app.evm.journal = Some(yw_engine::events::JournalView {
        records: vec![record],
        ..Default::default()
    });
    assert!(
        app.meta
            .as_mut()
            .unwrap()
            .token_view
            .set_hidden("eip155:11155111", SCAM, true)
    );
    assert!(app.activity_rows()[0].head.contains("숨긴 토큰"));
    app.meta.as_mut().unwrap().prefs.tab = Tab::Sol;
    let network = app.sol_token_network();
    let mint = yw_core::sol::template::spl_entries(app.sol_cluster())
        .next()
        .unwrap()
        .mint
        .to_base58();
    let meta = app.meta.as_mut().unwrap();
    meta.upsert_activity(
        &network,
        &yw_engine::meta::ActivityEntry {
            account: String::new(),
            tx_id: "test".to_owned(),
            title: "SPL".to_owned(),
            asset: mint.clone(),
            amount: "1".to_owned(),
            counterparty: String::new(),
            status: "succeeded".to_owned(),
            time_unix_ms: 1,
        },
    );
    assert!(meta.token_view.set_hidden(&network, &mint, true));
    assert!(has_text(&app.items(), "SPL · [숨긴 토큰]"));
    let _ = std::fs::remove_dir_all(dir);
}
