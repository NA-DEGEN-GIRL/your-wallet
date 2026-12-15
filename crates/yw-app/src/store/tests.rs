//! V-FS (spec/09 §4.1, spec/02 §6): the real `FileStorage` on a temp folder is stopped right after
//! each commit step k (1–6) via `commit_until`; a fresh storage then classifies the folder with
//! `Vault::load`. Generation 1/2 vault bytes come from a real create → backup-confirm flow.

use std::fs;
use std::path::{Path, PathBuf};

use yw_core::error::StorageError;
use yw_core::password::VaultPassword;
use yw_core::vault::{FileKind, Vault, VaultStatus, VaultStorage, peek_generation};

use super::{FileStorage, LockedSlotBox, file_name};

/// A fresh folder per call: tests run in parallel and several call `generations()` (tag "seed")
/// within the same millisecond, so the name also carries a per-process counter.
fn temp_dir(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "yw-app-vfs-{tag}-{}-{}-{}",
        std::process::id(),
        yw_win::time::monotonic_ms(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn main_generation(dir: &Path) -> Option<u64> {
    peek_generation(
        FileKind::Vault,
        &fs::read(dir.join(file_name(FileKind::Vault))).ok()?,
    )
}

fn tmp_files(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| {
            std::path::Path::new(name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp"))
        })
        .collect()
}

/// Generation 1 (created) and generation 2 (backup confirmed) `vault.ywv` bytes.
fn generations() -> (Vec<u8>, Vec<u8>) {
    let dir = temp_dir("seed");
    let mut vault = Vault::load(Box::new(FileStorage::open(&dir).unwrap())).unwrap();
    assert_eq!(vault.status(), VaultStatus::NoVault);
    let password = VaultPassword::new(b"m3-test-password!").unwrap();
    let slot = Box::new(LockedSlotBox::new().unwrap());
    let phrase = vault.create_wallet(&password, slot, 1_800_000_000).unwrap();
    let first = fs::read(dir.join("vault.ywv")).unwrap();
    let challenge = vault.backup_challenge().unwrap();
    let words: Vec<&str> = phrase.expose().split(' ').collect();
    let picked = challenge
        .positions
        .map(|position| words[usize::from(position) - 1]);
    vault.confirm_backup(challenge.id, picked).unwrap();
    assert_eq!(
        vault.status(),
        VaultStatus::Unlocked {
            alt_passphrase: false
        }
    );
    let second = fs::read(dir.join("vault.ywv")).unwrap();
    assert_eq!(peek_generation(FileKind::Vault, &first), Some(1));
    assert_eq!(peek_generation(FileKind::Vault, &second), Some(2));
    drop(vault);
    fs::remove_dir_all(&dir).unwrap();
    (first, second)
}

#[test]
fn v_fs_interrupted_commit_classification() {
    let (first, second) = generations();
    for step in 1..=6_u8 {
        let dir = temp_dir(&format!("k{step}"));
        let mut storage = FileStorage::open(&dir).unwrap();
        storage.commit(FileKind::Vault, None, &first).unwrap();
        storage.commit_until(step);
        assert_eq!(
            storage.commit(FileKind::Vault, Some(1), &second),
            Err(StorageError::Io(0)),
            "step {step}"
        );
        drop(storage);
        let reopened = FileStorage::open(&dir).unwrap();
        assert!(tmp_files(&dir).is_empty(), "orphan .tmp after step {step}");
        let vault = Vault::load(Box::new(reopened)).unwrap();
        assert_eq!(vault.status(), VaultStatus::Locked, "step {step}");
        let expected = if step <= 3 { 1 } else { 2 };
        assert_eq!(main_generation(&dir), Some(expected), "step {step}");
        fs::remove_dir_all(&dir).unwrap();
    }

    // Main file deleted with a .prev present → MainMissing.
    let dir = temp_dir("missing");
    let mut storage = FileStorage::open(&dir).unwrap();
    storage.commit(FileKind::Vault, None, &first).unwrap();
    storage.commit(FileKind::Vault, Some(1), &second).unwrap();
    drop(storage);
    fs::remove_file(dir.join("vault.ywv")).unwrap();
    let vault = Vault::load(Box::new(FileStorage::open(&dir).unwrap())).unwrap();
    assert_eq!(vault.status(), VaultStatus::MainMissing);
    drop(vault);
    fs::remove_dir_all(&dir).unwrap();

    // Main file truncated → Corrupt { prev_available: true }; the main bytes are untouched.
    let dir = temp_dir("truncated");
    let mut storage = FileStorage::open(&dir).unwrap();
    storage.commit(FileKind::Vault, None, &first).unwrap();
    storage.commit(FileKind::Vault, Some(1), &second).unwrap();
    drop(storage);
    let truncated = &second[..second.len() / 2];
    fs::write(dir.join("vault.ywv"), truncated).unwrap();
    let vault = Vault::load(Box::new(FileStorage::open(&dir).unwrap())).unwrap();
    assert_eq!(
        vault.status(),
        VaultStatus::Corrupt {
            prev_available: true
        }
    );
    drop(vault);
    assert_eq!(fs::read(dir.join("vault.ywv")).unwrap(), truncated);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn commit_preconditions_write_nothing() {
    let dir = temp_dir("cas");
    let mut storage = FileStorage::open(&dir).unwrap();
    assert_eq!(
        storage.commit(FileKind::Meta, Some(1), b"x"),
        Err(StorageError::GenerationConflict)
    );
    assert!(fs::read_dir(&dir).unwrap().next().is_none());
    fs::write(dir.join("meta.ywm"), b"not a sidecar").unwrap();
    assert_eq!(
        storage.commit(FileKind::Meta, None, b"x"),
        Err(StorageError::AlreadyExists)
    );
    assert_eq!(
        storage.commit(FileKind::Meta, Some(1), b"x"),
        Err(StorageError::Corrupt)
    );
    assert_eq!(fs::read(dir.join("meta.ywm")).unwrap(), b"not a sidecar");
    storage.quarantine(FileKind::Meta, 1_800_000_000).unwrap();
    assert!(dir.join("meta.ywm.corrupt-1800000000").exists());
    assert!(!dir.join("meta.ywm").exists());
    fs::remove_dir_all(&dir).unwrap();
}

/// A commit that lands but reports a failure afterwards (stopped after the replace, steps 4–6:
/// e.g. the step 6 read-back fails) is success for the vault, which re-reads the main file;
/// one stopped before the replace (steps 1–3) is a failure that leaves the folder empty.
#[test]
fn landed_commit_reported_as_failure_is_success_for_the_vault() {
    let password = VaultPassword::new(b"m3-test-password!").unwrap();
    for step in 1..=6_u8 {
        let dir = temp_dir(&format!("landed{step}"));
        let mut storage = FileStorage::open(&dir).unwrap();
        storage.commit_until(step);
        let mut vault = Vault::load(Box::new(storage)).unwrap();
        let slot = Box::new(LockedSlotBox::new().unwrap());
        let created = vault.create_wallet(&password, slot, 1_800_000_000);
        if step >= 4 {
            assert!(created.is_ok(), "step {step}");
            assert_eq!(vault.status(), VaultStatus::BackupPending, "step {step}");
            assert_eq!(main_generation(&dir), Some(1), "step {step}");
        } else {
            assert_eq!(
                created.err(),
                Some(yw_core::error::VaultError::Storage(StorageError::Io(0))),
                "step {step}"
            );
            assert_eq!(vault.status(), VaultStatus::NoVault, "step {step}");
            assert_eq!(main_generation(&dir), None, "step {step}");
        }
        drop(vault);
        fs::remove_dir_all(&dir).unwrap();
    }
}

fn junction(link: &Path, target: &Path) {
    let status = std::process::Command::new("cmd")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "mklink /J failed");
}

/// Review L8: a reparse point standing for `vault.ywv`, `meta.ywm`, `journal.ywj` or a `.prev`
/// is refused on read and on commit, and a refused commit writes nothing.
#[test]
fn reparse_points_are_refused_on_read_and_commit() {
    const REPARSE: StorageError = StorageError::Io(0x0000_1126);
    let (first, second) = generations();
    let dir = temp_dir("reparse");
    let elsewhere = temp_dir("reparse-target");
    for kind in [FileKind::Vault, FileKind::Meta, FileKind::Journal] {
        let main = dir.join(file_name(kind));
        junction(&main, &elsewhere);
        let mut storage = FileStorage::open(&dir).unwrap();
        assert_eq!(storage.load(kind), Err(REPARSE), "{kind:?}");
        assert_eq!(storage.commit(kind, None, b"x"), Err(REPARSE), "{kind:?}");
        fs::remove_dir(&main).unwrap();
        let prev = dir.join(format!("{}.prev", file_name(kind)));
        junction(&prev, &elsewhere);
        assert_eq!(storage.load_prev(kind), Err(REPARSE), "{kind:?}");
        assert_eq!(storage.commit(kind, None, b"x"), Err(REPARSE), "{kind:?}");
        assert!(
            !main.exists(),
            "{kind:?}: a refused commit wrote the main file"
        );
        fs::remove_dir(&prev).unwrap();
    }
    assert!(fs::read_dir(&elsewhere).unwrap().next().is_none());
    // `.prev` recovery refuses a linked `.prev` and leaves the main file alone.
    let mut storage = FileStorage::open(&dir).unwrap();
    storage.commit(FileKind::Vault, None, &first).unwrap();
    storage.commit(FileKind::Vault, Some(1), &second).unwrap();
    drop(storage);
    let prev = dir.join("vault.ywv.prev");
    fs::remove_file(&prev).unwrap();
    junction(&prev, &elsewhere);
    let mut storage = FileStorage::open(&dir).unwrap();
    assert_eq!(storage.restore_prev(FileKind::Vault, 1), Err(REPARSE));
    assert_eq!(main_generation(&dir), Some(2));
    fs::remove_dir(&prev).unwrap();
    fs::remove_dir_all(&dir).unwrap();
    fs::remove_dir_all(&elsewhere).unwrap();
}

/// 2026-11-25 A2-4a review: a reparse point at a set-aside name or at a lone `.prev` is no copy,
/// and `replace_copy` refuses it and writes nothing (the engine test with links is
/// `yw_engine::file_storage::tests::copies_leave_out_and_refuse_links`).
#[test]
fn reparse_points_are_no_copies() {
    const REPARSE: StorageError = StorageError::Io(0x0000_1126);
    let dir = temp_dir("copies");
    let elsewhere = temp_dir("copies-target");
    let mut storage = FileStorage::open(&dir).unwrap();
    let linked = dir.join("meta.ywm.corrupt-5");
    let prev = dir.join("meta.ywm.prev");
    junction(&linked, &elsewhere);
    junction(&prev, &elsewhere);
    fs::write(dir.join("meta.ywm.corrupt-6"), b"copy").unwrap();
    assert_eq!(
        storage.copies(FileKind::Meta),
        Ok(vec!["meta.ywm.corrupt-6".to_owned()])
    );
    for name in ["meta.ywm.corrupt-5", "meta.ywm.prev"] {
        assert_eq!(
            storage.replace_copy(FileKind::Meta, name, b"new"),
            Err(REPARSE),
            "{name}"
        );
    }
    assert!(fs::read_dir(&elsewhere).unwrap().next().is_none());
    assert!(tmp_files(&dir).is_empty());
    fs::remove_dir(&linked).unwrap();
    fs::remove_dir(&prev).unwrap();
    fs::remove_dir_all(&dir).unwrap();
    fs::remove_dir_all(&elsewhere).unwrap();
}

/// spec/15 §11.4 S2 review (a): the key worker's Windows platform gives the `VirtualLock` slot
/// (D10), never a heap buffer: the slot starts a `VirtualAlloc` reservation (64 KiB
/// granularity), where a heap allocation of `SLOT_LEN` bytes practically never starts; it is zeroed and
/// writable. The platform also opens the real folder storage.
#[test]
fn win_key_platform_gives_the_locked_slot_and_the_folder_storage() {
    use yw_engine::workers::key::platform::KeyPlatform;

    let platform = super::WinKeyPlatform;
    let mut slot = platform.new_slot().unwrap();
    assert_eq!(slot.bytes().as_ptr().addr() % 65_536, 0);
    assert!(slot.bytes().iter().all(|byte| *byte == 0));
    slot.bytes_mut()[0] = 0xa5;
    assert_eq!(slot.bytes()[0], 0xa5);

    let dir = temp_dir("platform");
    fs::write(dir.join("meta.ywm.tmp"), b"orphan").unwrap();
    let storage = platform.open_storage(&dir).unwrap();
    assert!(
        !dir.join("meta.ywm.tmp").exists(),
        "orphans removed as by FileStorage::open"
    );
    assert!(!storage.any_present(FileKind::Meta));
    fs::write(dir.join("meta.ywm.prev"), b"x").unwrap();
    assert!(storage.any_present(FileKind::Meta));
    let _ = fs::remove_dir_all(&dir);
}

std::thread_local! {
    // The platform returns a trait object. Arm the next choice open on this test thread
    // before the concrete FileStorage and its commit_until method are hidden.
    pub(super) static CHOICE_STOP_AFTER: std::cell::Cell<Option<u8>> = const { std::cell::Cell::new(None) };
}

#[test]
fn explicit_choice_keeps_the_commit_fault_point() {
    use yw_engine::workers::key::platform::KeyPlatform;

    let dir = temp_dir("choice");
    let kind = FileKind::Meta;
    fs::write(dir.join("meta.ywm.restore.tmp"), b"waiting").unwrap();
    CHOICE_STOP_AFTER.set(Some(1));
    let mut storage = super::WinKeyPlatform.open_for_choice(&dir, kind).unwrap();
    assert_eq!(storage.load(kind), Ok(None));
    assert_eq!(storage.quarantine_main(kind, 1), Ok(None));
    assert_eq!(storage.commit(kind, None, b"new"), Err(StorageError::Io(0)));
    assert_eq!(storage.load(kind), Ok(None));
    let _ = fs::remove_dir_all(&dir);
}
