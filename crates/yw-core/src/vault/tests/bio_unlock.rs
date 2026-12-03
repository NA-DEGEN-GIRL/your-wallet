//! `Vault::unlock_with_dek` and `bio.ywb` at the vault level (spec/02 §4.5, §5.6, §7.2, spec/09
//! §3.12; 2026-12-04 A5-3): the DEK path gives what the password path gives in every state, runs
//! no KDF, resumes the same rotations (also after a kill at every resume write), and refuses a
//! wrong DEK, an old header, a changed file and a refresh it may not make.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use super::super::bio::{self, BioDek, BioError, BioKey, BootFacts, PasswordDue};
use super::{
    Files, KDF_TEST, MemInner, MemStorage, NEW_PASSWORD, OTHER_PASSWORD, PASSWORD,
    ROTATION_COMMITS, ROTATION_PASSPHRASE, any_sidecar, assert_old_key_opens_nothing,
    assert_rotated, assert_wallet_contents_with, created, held_dek, imported, kdf_calls, new_slot,
    payload_encodings, pw, reload, rotation_wallet, rotation_wallet_with, sidecar_text, slot,
};
use crate::entropy::ScriptedRandom;
use crate::error::{StorageError, VaultError};
use crate::password::Bip39Passphrase;
use crate::vault::format::{self, SealMaterial};
use crate::vault::{EvmKeySource, FileKind, PasswordChange, Vault, VaultStatus};

const WRAPPED: [u8; bio::WRAPPED_KEY_LEN] = [0x77; bio::WRAPPED_KEY_LEN];
const NOW: BootFacts = BootFacts {
    boot_count: 3,
    elapsed_ms: 50_000,
};

fn key() -> BioKey {
    BioKey::from_answer(&[0x31; 32]).unwrap()
}

/// `bio.ywb` for the open session (password `password`), sealed at [`NOW`].
fn seal(vault: &Vault, password: &[u8]) -> Vec<u8> {
    vault
        .seal_bio(&pw(password), &key(), &WRAPPED, NOW)
        .unwrap()
}

/// An independent copy of every file (the doubles share their state through an `Arc`).
fn fork(storage: &MemStorage) -> MemStorage {
    let copy = |files: &Files| Files {
        main: files.main.clone(),
        prev: files.prev.clone(),
        quarantined: files.quarantined.clone(),
    };
    storage.with(|inner| {
        MemStorage(Arc::new(Mutex::new(MemInner {
            vault: copy(&inner.vault),
            meta: copy(&inner.meta),
            journal: copy(&inner.journal),
            commits: inner.commits,
            params: inner.params,
            fail_commits: false,
            fail_after_write: false,
            fail_from: None,
            land_then_fail: false,
            fail_vault_load: false,
            fail_copies: false,
            copy_writes: 0,
        })))
    })
}

fn address(vault: &Vault) -> crate::evm::Address {
    vault
        .evm_address(EvmKeySource::Derived(super::index(0)))
        .unwrap()
}

fn open(vault: &Vault, sealed: &[u8]) -> BioDek {
    vault.open_bio(&key(), sealed, NOW).unwrap()
}

/// Opens `storage` once with the password and once (a copy) with `bio.ywb`, and checks both
/// reach the same state, DEK, payloads, sidecars and commit count; the DEK path derives nothing.
fn same_both_ways(
    storage: &MemStorage,
    password: &[u8],
    sealed: &[u8],
    label: &str,
) -> (Vault, Vault) {
    let other = fork(storage);
    let mut by_password = reload(storage);
    let by_password_status = by_password.unlock(&pw(password), new_slot());
    let mut by_dek = reload(&other);
    let calls = kdf_calls();
    let dek = open(&by_dek, sealed);
    let by_dek_status = by_dek.unlock_with_dek(dek, new_slot());
    assert_eq!(kdf_calls(), calls, "{label}: the DEK path runs no KDF");
    assert_eq!(by_dek_status, by_password_status, "{label}");
    assert_eq!(by_dek.status(), by_password.status(), "{label}");
    assert_eq!(held_dek(&by_dek), held_dek(&by_password), "{label}");
    assert_eq!(by_dek.vault_id(), by_password.vault_id(), "{label}");
    assert_eq!(other.commits(), storage.commits(), "{label}: same writes");
    let dek = held_dek(&by_dek);
    assert_eq!(
        payload_encodings(&other, &dek),
        payload_encodings(storage, &dek),
        "{label}: same payloads on disk"
    );
    assert_eq!(
        by_dek.pending_passphrase().map(|pending| pending.position),
        by_password
            .pending_passphrase()
            .map(|pending| pending.position),
        "{label}"
    );
    assert!(by_password.password_session(), "{label}");
    assert!(!by_dek.password_session(), "{label}");
    (by_password, by_dek)
}

#[test]
fn the_dek_path_reaches_the_same_state_in_every_unlock_state() {
    // Recovery words, unlocked.
    let (storage, vault) = imported(None);
    let sealed = seal(&vault, PASSWORD);
    drop(vault);
    let (mut a, mut b) = same_both_ways(&storage, PASSWORD, &sealed, "plain");
    assert_eq!(
        a.status(),
        VaultStatus::Unlocked {
            alt_passphrase: false
        }
    );
    assert_eq!(address(&a), address(&b));
    a.lock();
    b.lock();
    assert_eq!(b.status(), VaultStatus::Locked);
    assert!(!b.password_session());

    // A BIP39 passphrase: both stop at the passphrase, and both take the same next steps.
    let (storage, vault) = imported(Some(ROTATION_PASSPHRASE));
    let sealed = seal(&vault, PASSWORD);
    drop(vault);
    let (mut a, mut b) = same_both_ways(&storage, PASSWORD, &sealed, "passphrase");
    assert_eq!(a.status(), VaultStatus::PassphraseRequired);
    for vault in [&mut a, &mut b] {
        assert_eq!(
            vault.enter_passphrase(Bip39Passphrase::new(ROTATION_PASSPHRASE).unwrap()),
            Ok(VaultStatus::Unlocked {
                alt_passphrase: false
            })
        );
    }
    assert_eq!(address(&a), address(&b));

    // A new wallet before its backup quiz.
    let (storage, vault, _) = created();
    let sealed = seal(&vault, PASSWORD);
    drop(vault);
    let (a, b) = same_both_ways(&storage, PASSWORD, &sealed, "backup pending");
    assert_eq!(a.status(), VaultStatus::BackupPending);
    assert_eq!(address(&a), address(&b));

    // Key-only.
    let mut vault = super::key_only_with(super::evm_import(0x11));
    let sealed = seal(&vault, PASSWORD);
    let dek = held_dek(&vault);
    vault.lock();
    let calls = kdf_calls();
    let opened = open(&vault, &sealed);
    assert_eq!(
        vault.unlock_with_dek(opened, new_slot()),
        Ok(VaultStatus::Unlocked {
            alt_passphrase: false
        })
    );
    assert_eq!(kdf_calls(), calls);
    assert_eq!(held_dek(&vault), dek);
    assert_eq!(vault.raw_keys().unwrap().len(), 1);
}

#[test]
fn only_locked_and_never_without_its_file() {
    let (storage, mut vault) = imported(None);
    let sealed = seal(&vault, PASSWORD);
    // In a session: neither opens, and the slot handed in is wiped.
    assert_eq!(
        vault.open_bio(&key(), &sealed, NOW).err(),
        Some(BioError::Vault(VaultError::InvalidState))
    );
    let locked = reload(&storage);
    let dek = open(&locked, &sealed);
    let (slot, wiped) = slot();
    assert_eq!(
        vault.unlock_with_dek(dek, slot),
        Err(VaultError::InvalidState)
    );
    assert!(wiped.load(Ordering::SeqCst));
    // No vault, `Corrupt`: the password path decides (recovery is
    // password-only, spec/02 §6.3).
    let gone = fork(&storage);
    gone.set_main(FileKind::Vault, None);
    let missing = reload(&gone);
    assert_eq!(missing.status(), VaultStatus::NoVault);
    assert_eq!(
        missing.open_bio(&key(), &sealed, NOW).err(),
        Some(BioError::Vault(VaultError::InvalidState))
    );
    // Gone after the load: the storage's answer, as on the password path.
    let late = fork(&storage);
    let locked_late = reload(&late);
    late.set_main(FileKind::Vault, None);
    assert_eq!(
        locked_late.open_bio(&key(), &sealed, NOW).err(),
        Some(BioError::Vault(VaultError::Storage(StorageError::NotFound)))
    );
    let corrupt = fork(&storage);
    let mut cut = corrupt.main(FileKind::Vault).unwrap();
    cut.truncate(150);
    corrupt.set_main(FileKind::Vault, Some(cut));
    let corrupt = reload(&corrupt);
    assert!(matches!(corrupt.status(), VaultStatus::Corrupt { .. }));
    assert_eq!(
        corrupt.open_bio(&key(), &sealed, NOW).err(),
        Some(BioError::Vault(VaultError::InvalidState))
    );
    // Not yet sealed in a locked vault, and not with a wrong password.
    assert_eq!(
        locked.seal_bio(&pw(PASSWORD), &key(), &WRAPPED, NOW).err(),
        Some(VaultError::InvalidState)
    );
    assert_eq!(
        vault
            .seal_bio(&pw(OTHER_PASSWORD), &key(), &WRAPPED, NOW)
            .err(),
        Some(VaultError::UnlockFailed)
    );
}

/// The header's structure is checked as on the password path (before any key); a tampered key
/// section makes the file stale; a damaged payload is `UnlockFailed` and leaves `Locked`.
#[test]
fn header_and_payload_damage() {
    let (storage, vault) = imported(None);
    let sealed = seal(&vault, PASSWORD);
    drop(vault);
    let good = storage.main(FileKind::Vault).unwrap();
    let cases: [(usize, Result<(), BioError>, VaultError); 4] = [
        // Version, KDF parameter: the same error as the password path.
        (
            8,
            Err(BioError::Vault(VaultError::UnsupportedVersion)),
            VaultError::UnsupportedVersion,
        ),
        (
            31,
            Err(BioError::Vault(VaultError::UnsupportedParams)),
            VaultError::UnsupportedParams,
        ),
        // The KDF salt (key section): the password fails, the file is stale.
        (45, Err(BioError::Stale), VaultError::UnlockFailed),
        // The payload: corrupt by password; an unproven DEK only says "no".
        (good.len() - 1, Ok(()), VaultError::PayloadCorrupt),
    ];
    for (at, bio_result, password_error) in cases {
        // Loaded first (a damaged header loads as Corrupt), then damaged on disk.
        let bad_storage = fork(&storage);
        let mut by_password = reload(&bad_storage);
        let mut by_dek = reload(&bad_storage);
        let mut bad = good.clone();
        bad[at] ^= 1;
        bad_storage.set_main(FileKind::Vault, Some(bad));
        assert_eq!(
            by_password.unlock(&pw(PASSWORD), new_slot()).err(),
            Some(password_error),
            "{at}"
        );
        let opened = by_dek.open_bio(&key(), &sealed, NOW);
        assert_eq!(
            opened.as_ref().map(|_| ()).map_err(|e| *e),
            bio_result,
            "{at}"
        );
        if let Ok(dek) = opened {
            let (slot, wiped) = slot();
            assert_eq!(
                by_dek.unlock_with_dek(dek, slot),
                Err(VaultError::UnlockFailed)
            );
            assert!(wiped.load(Ordering::SeqCst));
            assert_eq!(
                by_dek.status(),
                VaultStatus::Locked,
                "the password path decides"
            );
        }
    }
}

/// A DEK that does not open the payload never unlocks, though its `bio.ywb` is well formed and
/// made for this key section (the payload's AEAD is the only proof of the DEK).
#[test]
fn a_wrong_dek_is_refused_by_the_payload() {
    let (storage, vault) = imported(None);
    let current = storage.main(FileKind::Vault).unwrap();
    let section = bio::key_section_hash(&current).unwrap();
    let mut wrong_dek = held_dek(&vault);
    wrong_dek[0] ^= 1;
    drop(vault);
    let mut rng = ScriptedRandom::new(&[]);
    let forged = bio::seal_with(&mut rng, &key(), &WRAPPED, &section, &wrong_dek, NOW).unwrap();
    let mut vault = reload(&storage);
    let dek = open(&vault, &forged);
    let calls = kdf_calls();
    let (slot, wiped) = slot();
    assert_eq!(
        vault.unlock_with_dek(dek, slot),
        Err(VaultError::UnlockFailed)
    );
    assert!(wiped.load(Ordering::SeqCst));
    assert_eq!(kdf_calls(), calls);
    assert_eq!(vault.status(), VaultStatus::Locked);
    assert_eq!(storage.main(FileKind::Vault), Some(current));
}

/// A password change makes every earlier `bio.ywb` stale, and a DEK taken out before the change
/// does not unlock the new file; the new session can make a new one.
#[test]
fn an_old_header_is_refused() {
    let (storage, mut vault) = rotation_wallet();
    let before = seal(&vault, PASSWORD);
    let locked = reload(&storage);
    let early = open(&locked, &before);
    assert_eq!(
        vault.change_password(&pw(PASSWORD), &pw(NEW_PASSWORD), &any_sidecar, &mut || Ok(
            ()
        )),
        Ok(PasswordChange::Complete)
    );
    let mut locked = locked;
    let (slot, wiped) = slot();
    assert_eq!(
        locked.unlock_with_dek(early, slot),
        Err(VaultError::UnlockFailed)
    );
    assert!(wiped.load(Ordering::SeqCst));
    assert_eq!(
        locked.open_bio(&key(), &before, NOW).err(),
        Some(BioError::Stale)
    );
    assert_eq!(vault.refresh_bio(&before, NOW).err(), Some(BioError::Stale));
    // The new file, after the new password.
    let after = seal(&vault, NEW_PASSWORD);
    let dek = open(&locked, &after);
    assert!(locked.unlock_with_dek(dek, new_slot()).is_ok());
    assert_eq!(held_dek(&locked), held_dek(&vault));
}

/// The 72-hour and reboot rules cannot be moved by the DEK path: a `bio.ywb` session refreshes no
/// record, a password session does — once, with the facts of its password check — and a file the
/// session's DEK did not write is refused. (2026-12-04 A5-3 review: before, a password session
/// refreshed as often as it liked, and this test refreshed to a time after its password check.)
#[test]
fn only_a_password_check_refreshes_the_record_once() {
    let (storage, mut vault) = imported(None);
    let sealed = seal(&vault, PASSWORD);
    // The import was a password check: one refresh, with its facts (here `NOW`), then none.
    let again = vault.refresh_bio(&sealed, NOW).unwrap();
    assert_eq!(&again[..172], &sealed[..172]);
    assert_eq!(
        vault.refresh_bio(&sealed, NOW).err(),
        Some(BioError::Vault(VaultError::InvalidState))
    );
    vault.lock();
    assert_eq!(
        vault.refresh_bio(&sealed, NOW).err(),
        Some(BioError::Vault(VaultError::InvalidState))
    );
    // A fingerprint session: no refresh at all.
    let dek = open(&vault, &sealed);
    vault.unlock_with_dek(dek, new_slot()).unwrap();
    assert!(!vault.password_session());
    assert_eq!(
        vault.refresh_bio(&sealed, NOW).err(),
        Some(BioError::Vault(VaultError::InvalidState))
    );
    vault.lock();
    // A later password unlock, checked at `checked`: its one refresh carries `checked`.
    let checked = BootFacts {
        boot_count: NOW.boot_count,
        elapsed_ms: NOW.elapsed_ms + 50 * 60 * 60 * 1000,
    };
    assert!(vault.unlock(&pw(PASSWORD), new_slot()).is_ok());
    assert!(vault.password_session());
    // Another wallet's file (another DEK, another key section) never refreshes, and a refused
    // refresh (nothing written) leaves the one refresh.
    let (_, other) = imported(None);
    let foreign = seal(&other, PASSWORD);
    assert_eq!(
        vault.refresh_bio(&foreign, checked).err(),
        Some(BioError::Stale)
    );
    let refreshed = vault.refresh_bio(&sealed, checked).unwrap();
    assert_eq!(&refreshed[..172], &sealed[..172]);
    let later = BootFacts {
        boot_count: NOW.boot_count,
        elapsed_ms: checked.elapsed_ms + 1,
    };
    assert_eq!(
        vault.refresh_bio(&refreshed, later).err(),
        Some(BioError::Vault(VaultError::InvalidState)),
        "no second refresh in the same session"
    );
    vault.lock();
    let expired = BootFacts {
        boot_count: NOW.boot_count,
        elapsed_ms: NOW.elapsed_ms + bio::PASSWORD_MAX_AGE_MS,
    };
    assert_eq!(
        vault.open_bio(&key(), &sealed, expired).err(),
        Some(BioError::PasswordDue(PasswordDue::Expired))
    );
    assert!(vault.open_bio(&key(), &refreshed, expired).is_ok());
    let past_checked = BootFacts {
        boot_count: NOW.boot_count,
        elapsed_ms: checked.elapsed_ms + bio::PASSWORD_MAX_AGE_MS,
    };
    assert_eq!(
        vault.open_bio(&key(), &refreshed, past_checked).err(),
        Some(BioError::PasswordDue(PasswordDue::Expired))
    );
    drop(storage);
}

/// A `BioDek` taken out before a lock does not unlock after it, also when the lock came while
/// the vault was already `Locked` (a late fingerprint result after screen off, 2026-12-04 A5-3
/// review): `InvalidState`, the slot wiped, nothing written, the file kept; a new open works.
#[test]
fn a_dek_from_before_a_lock_does_not_unlock() {
    let (storage, mut vault) = imported(None);
    let sealed = seal(&vault, PASSWORD);
    vault.lock();
    let early = open(&vault, &sealed);
    vault.lock();
    let commits = storage.commits();
    let file = storage.main(FileKind::Vault);
    let (slot, wiped) = slot();
    assert_eq!(
        vault.unlock_with_dek(early, slot),
        Err(VaultError::InvalidState)
    );
    assert!(wiped.load(Ordering::SeqCst));
    assert_eq!(vault.status(), VaultStatus::Locked);
    assert_eq!(storage.commits(), commits);
    assert_eq!(storage.main(FileKind::Vault), file);
    let fresh = open(&vault, &sealed);
    assert!(vault.unlock_with_dek(fresh, new_slot()).is_ok());
    // A password unlock and lock in between too.
    vault.lock();
    let early = open(&vault, &sealed);
    assert!(vault.unlock(&pw(PASSWORD), new_slot()).is_ok());
    vault.lock();
    assert_eq!(
        vault.unlock_with_dek(early, new_slot()),
        Err(VaultError::InvalidState)
    );
}

/// The key-section check of the DEK path on its own (spec/02 §4.5 DEK path, step 8's place;
/// 2026-12-04 A5-3 review): a `vault.ywv` whose DEK and payload are the same but whose key
/// section is not (the same DEK re-wrapped under another password and salt, as a password
/// change without rotation of an older build or a crafted re-wrap would leave) opens the payload
/// with that DEK, so only the section compare refuses a `BioDek` opened for the old section.
#[test]
fn a_rewrapped_section_with_the_same_dek_is_refused() {
    let (storage, vault) = imported(None);
    let sealed = seal(&vault, PASSWORD);
    let dek = held_dek(&vault);
    let vault_id = vault.vault_id().unwrap();
    drop(vault);
    let current = storage.main(FileKind::Vault).unwrap();
    let header = format::decode_header(&current, &KDF_TEST).unwrap();
    let payload = format::decrypt_payload(&current, &dek, &KDF_TEST).unwrap();
    let other = pw(OTHER_PASSWORD);
    let rewrapped = format::seal_create_with(
        &SealMaterial {
            password: &other,
            vault_id,
            dek: &dek,
            kdf_salt: [0x5a; 16],
            wrap_nonce: [0x5b; 24],
            payload_nonce: [0x5c; 24],
            generation: header.generation + 1,
            payload: &payload,
        },
        &KDF_TEST,
    )
    .unwrap();
    assert_ne!(
        bio::key_section_hash(&rewrapped).unwrap(),
        bio::key_section_hash(&current).unwrap()
    );
    // The payload of the re-wrapped file opens with the same DEK: no other check tells them
    // apart.
    assert!(format::decrypt_payload(&rewrapped, &dek, &KDF_TEST).is_ok());
    let mut locked = reload(&storage);
    let early = open(&locked, &sealed);
    storage.set_main(FileKind::Vault, Some(rewrapped.clone()));
    let commits = storage.commits();
    let calls = kdf_calls();
    let (slot, wiped) = slot();
    assert_eq!(
        locked.unlock_with_dek(early, slot),
        Err(VaultError::UnlockFailed)
    );
    assert!(wiped.load(Ordering::SeqCst));
    assert_eq!(locked.status(), VaultStatus::Locked);
    assert_eq!(kdf_calls(), calls);
    assert_eq!(storage.commits(), commits);
    assert_eq!(storage.main(FileKind::Vault), Some(rewrapped));
    // Against the new file the old `bio.ywb` is stale before any key is used.
    assert_eq!(
        locked.open_bio(&key(), &sealed, NOW).err(),
        Some(BioError::Stale)
    );
}

/// A password change that a kill stopped after its `Rewrap`: the DEK path (a `bio.ywb` the new
/// session made before the kill) gives what the new password gives — the unlock finishes the
/// rotation the same way, with no KDF. Before the `Rewrap` landed, the file of the old session
/// opens the old wallet like the old password.
#[test]
fn rotation_cases_match_the_password_path() {
    let setups = [
        (None, true, ROTATION_COMMITS),
        (Some(ROTATION_PASSPHRASE), true, ROTATION_COMMITS),
        (None, false, ROTATION_COMMITS - 2),
    ];
    for (passphrase, journal, commits) in setups {
        for land_then_fail in [false, true] {
            for k in 0..=commits {
                let landed = k + usize::from(land_then_fail);
                if landed > commits {
                    continue;
                }
                let label = format!(
                    "crash after {landed} (land_then_fail {land_then_fail}, passphrase {}, journal {journal})",
                    passphrase.is_some()
                );
                rotation_case(passphrase, journal, k, land_then_fail, &label);
            }
        }
    }
}

fn rotation_case(
    passphrase: Option<&str>,
    journal: bool,
    k: usize,
    land_then_fail: bool,
    label: &str,
) {
    let landed = k + usize::from(land_then_fail);
    let (storage, mut vault) = rotation_wallet_with(passphrase, journal);
    let old_dek = held_dek(&vault);
    let vault_id = vault.vault_id().unwrap();
    let base = storage.commits();
    storage.set_fail_from(Some(base + k), land_then_fail);
    let _ = vault.change_password(&pw(PASSWORD), &pw(NEW_PASSWORD), &any_sidecar, &mut || {
        Ok(())
    });
    let password: &[u8] = if landed == 0 { PASSWORD } else { NEW_PASSWORD };
    // The app deletes `bio.ywb` before the `Rewrap`; the session makes the new one after it.
    let sealed = seal(&vault, password);
    drop(vault);
    storage.set_fail_from(None, false);
    let (mut a, mut b) = same_both_ways(&storage, password, &sealed, label);
    if landed > 0 {
        assert_rotated(&storage, &a, NEW_PASSWORD, label);
        assert_old_key_opens_nothing(&storage, &vault_id, PASSWORD, &old_dek, label);
    } else {
        assert_eq!(held_dek(&b), old_dek, "{label}");
    }
    if let Some(text) = passphrase {
        for vault in [&mut a, &mut b] {
            vault
                .enter_passphrase(Bip39Passphrase::new(text).unwrap())
                .unwrap();
        }
    }
    if landed > 0 {
        assert_wallet_contents_with(&b, journal, label);
    }
    assert_eq!(
        sidecar_text(&a, FileKind::Meta, false),
        sidecar_text(&b, FileKind::Meta, false),
        "{label}"
    );
}

/// A kill at every write of the rotation resume that a DEK unlock runs: the unlock still opens
/// (a failed resume is no unlock failure), `bio.ywb` keeps opening (a `PayloadRewrite` keeps the
/// key section), and the next DEK unlock finishes the rotation; the old password and DEK open
/// nothing at the end.
#[test]
fn kill_points_in_the_resume_of_a_dek_unlock() {
    // Only the `Rewrap` landed: the resume writes the rest (7 commits).
    for land_then_fail in [false, true] {
        for k in 0..ROTATION_COMMITS - 1 {
            let label = format!("resume kill {k} (land_then_fail {land_then_fail})");
            let (storage, mut vault) = rotation_wallet();
            let old_dek = held_dek(&vault);
            let vault_id = vault.vault_id().unwrap();
            storage.set_fail_from(Some(storage.commits() + 1), false);
            assert_eq!(
                vault.change_password(&pw(PASSWORD), &pw(NEW_PASSWORD), &any_sidecar, &mut || Ok(
                    ()
                )),
                Ok(PasswordChange::PrevNotRefreshed),
                "{label}"
            );
            let sealed = seal(&vault, NEW_PASSWORD);
            drop(vault);
            storage.set_fail_from(Some(storage.commits() + k), land_then_fail);
            let mut vault = reload(&storage);
            let calls = kdf_calls();
            let dek = open(&vault, &sealed);
            assert_eq!(
                vault.unlock_with_dek(dek, new_slot()),
                Ok(VaultStatus::Unlocked {
                    alt_passphrase: false
                }),
                "{label}"
            );
            drop(vault);
            storage.set_fail_from(None, false);
            let mut vault = reload(&storage);
            let dek = open(&vault, &sealed);
            assert!(vault.unlock_with_dek(dek, new_slot()).is_ok(), "{label}");
            assert_eq!(kdf_calls(), calls, "{label}");
            assert_rotated(&storage, &vault, NEW_PASSWORD, &label);
            assert_old_key_opens_nothing(&storage, &vault_id, PASSWORD, &old_dek, &label);
            assert_wallet_contents_with(&vault, true, &label);
        }
    }
}

/// spec/09 §2.4 `bio_file`: xorshift64* (fixed seed) bit flips, inserts, deletes and truncations
/// of a real `bio.ywb`, opened against the vault it was made for. Invariants: no panic, no KDF,
/// a changed file never gives the DEK, and an unchanged one always does.
/// Run: `cargo test --release -p yw-core --lib vault::tests::bio_unlock::fuzz_lite_bio_file -- --ignored`.
#[test]
#[ignore = "manual fuzz fallback (spec/09 §2.4); run in release"]
fn fuzz_lite_bio_file() {
    const SEED: u64 = 0x5957_4232_6269_6f00;
    // `YW_FUZZ_RUNS` (the short smoke run of `scripts/check.ps1`) or 1,000,000.
    #[expect(
        clippy::disallowed_methods,
        reason = "the iteration count of a test tool; yw-core itself never reads the environment"
    )]
    let runs: u32 = std::env::var("YW_FUZZ_RUNS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|&runs| runs > 0)
        .unwrap_or(1_000_000);
    let (storage, vault) = imported(None);
    let sealed = seal(&vault, PASSWORD);
    drop(vault);
    let section = bio::key_section_hash(&storage.main(FileKind::Vault).unwrap()).unwrap();
    let mut state = SEED;
    let mut next = move |bound: usize| {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let value = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        usize::try_from(value % u64::try_from(bound.max(1)).unwrap()).unwrap()
    };
    let before = kdf_calls();
    let key = key();
    let mut opened = 0_u32;
    for _ in 0..runs {
        let mut input = sealed.clone();
        for _ in 0..=next(4) {
            match next(5) {
                0 if !input.is_empty() => {
                    let at = next(input.len());
                    input[at] ^= 1 << next(8);
                }
                1 if input.len() < 512 => {
                    let at = next(input.len() + 1);
                    input.insert(at, u8::try_from(next(256)).unwrap());
                }
                2 if !input.is_empty() => {
                    input.remove(next(input.len()));
                }
                3 => input.truncate(next(input.len() + 1)),
                _ => {}
            }
        }
        let result = bio::open(&key, &input, &section, NOW);
        assert_eq!(result.is_ok(), input == sealed);
        let _ = bio::wrapped_key(&input);
        opened += u32::from(result.is_ok());
    }
    assert_eq!(kdf_calls(), before);
    assert!(opened < runs);
}

/// Nothing secret in `Debug` (the DEK never leaves yw-core but through `unlock_with_dek`).
#[test]
fn debug_of_the_session_shows_no_key() {
    let (_, vault) = imported(None);
    let sealed = seal(&vault, PASSWORD);
    let text = format!("{vault:?}");
    assert!(!text.contains("dek") && !text.contains("password_session"));
    assert_eq!(sealed.len(), bio::FILE_LEN);
}

/// `Vault::check_password` (2026-12-04 A5-4, spec/15 §6.3): one derivation, changes nothing,
/// refuses a wrong password and needs an open session.
#[test]
fn check_password_checks_and_changes_nothing() {
    let (storage, mut vault, _) = created();
    let before = kdf_calls();
    vault.check_password(&pw(PASSWORD)).unwrap();
    assert_eq!(kdf_calls(), before + 1);
    let commits = storage.with(|inner| inner.commits);
    assert_eq!(
        vault.check_password(&pw(OTHER_PASSWORD)),
        Err(VaultError::UnlockFailed)
    );
    assert_eq!(storage.with(|inner| inner.commits), commits);
    assert!(vault.status() == VaultStatus::BackupPending);
    vault.lock();
    assert_eq!(
        vault.check_password(&pw(PASSWORD)),
        Err(VaultError::InvalidState)
    );
}
