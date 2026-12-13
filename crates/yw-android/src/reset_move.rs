//! `지갑 초기화` (S22) on Android: the wallet files leave the data folder in one rename
//! (spec/04 §2.20, spec/15 §5.1–§5.2, §18 124; 2026-12-11 A7-4b). Before, the Android platform
//! refused every reset and moved nothing (A2-4b–A7-4).
//!
//! Windows moves the files one by one into `<data folder>\reset-<stamp>` (yw-app `store::reset`),
//! so a process ended part-way leaves the sidecars in the data folder and `vault.ywv` in the new
//! one. Android does not: [`move_wallet_files`] renames the whole data folder
//! `no_backup/v3` to `no_backup/reset-<stamp>.keep` (`.all` when the settings move too) — one
//! `rename(2)`, which moves no link target and follows nothing inside — and only then puts back
//! what a reset keeps ([`finish`]: `settings.json`, `apikeys.ks` and their `.tmp` unless they move
//! too, `logs/`, any other name) into a new `v3`, and drops the suffix. So a process killed at any
//! step leaves either the old wallet whole in `v3` or every wallet file in the moved folder, never
//! a mix; a moved folder that still has its suffix is finished at the next start
//! ([`finish_resets`], before the wallet opens the data folder; since 2026-12-13 A7-10 after the
//! shell's floor check and the log, spec/15 §18 129 (7)), which only ever moves kept names back,
//! never a wallet file, and never over a name the data folder has when it looks (the look and the
//! `rename(2)` are two steps: `android_files`' residual).
//!
//! - The wallet files ([`stays`]): `vault.ywv`, `meta.ywm`, `journal.ywj` and every name that
//!   starts with one of them and a dot (`.prev`, `.tmp`, `.corrupt-<t>`), and `bio.ywb` (and
//!   `.tmp`), which the key worker has deleted before (`bio_before_reset`; one left over would
//!   belong to the old DEK, so it never stays beside a new wallet).
//! - The device key's aliases are never deleted (D22, spec/15 §5.2; nothing here talks to the
//!   Keystore): the moved files still open with the old password on this install. The next
//!   wallet's first write makes a key only by the A3-1b rule (`sealed_files`: a usable key is
//!   used; a new one only when none is usable and `v3` holds no sealed name — a kept `apikeys.ks`
//!   is one).
//! - No `README-reset.txt`: nobody can open the app's private folder on a phone.
//! - The report names the folder by its name alone (the done text says it is inside the app's
//!   data); its full path is never on the screen.
//!
//! Platform-neutral over any [`Files`]: the gate tests every kill point in memory.
#![forbid(unsafe_code)]

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use yw_core::error::StorageError;
use yw_engine::logging::{self, Field};
use yw_engine::wallet_files::{FOLDER_PREFIX, ResetError, ResetReport};
use yw_platform::files::{Files, FsError};

use crate::storage::{APIKEYS_NAME, DATA_FOLDER, SETTINGS_NAME};

/// The families that stay in the moved folder (module doc).
const WALLET_BASES: [&str; 4] = ["vault.ywv", "meta.ywm", "journal.ywj", BIO_BASE];
/// Fingerprint unlock's file (deleted before the move; never listed as a candidate).
const BIO_BASE: &str = "bio.ywb";
/// The families that stay only when the settings move too.
const SETTINGS_BASES: [&str; 2] = [SETTINGS_NAME, APIKEYS_NAME];
/// The moved folder's suffix until its kept names are back: the settings were kept.
pub const KEEP_SUFFIX: &str = ".keep";
/// The same when the settings moved too.
pub const ALL_SUFFIX: &str = ".all";
/// `reset-<stamp>`, then `-2` … `-9` (as Windows).
const ATTEMPTS: u8 = 9;

fn in_family(name: &str, base: &str) -> bool {
    name == base
        || name
            .strip_prefix(base)
            .is_some_and(|rest| rest.starts_with('.'))
}

/// Whether `name` (an entry of the data folder) stays in the moved folder.
#[must_use]
pub fn stays(name: &str, include_settings: bool) -> bool {
    WALLET_BASES.iter().any(|base| in_family(name, base))
        || (include_settings && SETTINGS_BASES.iter().any(|base| in_family(name, base)))
}

fn stays_os(name: &OsStr, include_settings: bool) -> bool {
    name.to_str()
        .is_some_and(|name| stays(name, include_settings))
}

/// `vault.ywv` first, then by name (S22's list, as Windows).
fn sorted(mut names: Vec<String>) -> Vec<String> {
    names.sort_by(|a, b| (a != WALLET_BASES[0], a).cmp(&(b != WALLET_BASES[0], b)));
    names
}

/// What a reset would move now (S22 lists it): the names of `data` that stay, but `bio.ywb`,
/// which goes before the move. Empty when the folder cannot be listed.
#[must_use]
pub fn candidates<F: Files>(files: &F, data: &Path, include_settings: bool) -> Vec<String> {
    let Ok(names) = files.list_dir(data) else {
        return Vec::new();
    };
    sorted(
        names
            .iter()
            .filter_map(|name| name.to_str())
            .filter(|name| stays(name, include_settings) && !in_family(name, BIO_BASE))
            .map(str::to_owned)
            .collect(),
    )
}

/// The storage error of a file error (yw-engine `file_storage`'s values).
const fn storage_error(error: FsError) -> StorageError {
    match error {
        FsError::NotFound => StorageError::NotFound,
        FsError::TooLarge => StorageError::TooLarge,
        FsError::Link => StorageError::Io(0x0000_1126),
        FsError::Os(code) => StorageError::Io(code),
        FsError::Io(std::io::ErrorKind::AlreadyExists) => StorageError::Io(183),
        FsError::Io(_) => StorageError::Io(0xFFFF_FFFF),
    }
}

/// Whether anything is at `path` (a dangling link included).
fn taken<F: Files>(files: &F, path: &Path) -> bool {
    files.exists(path) || files.reject_link(path).is_err()
}

/// `reset-<stamp>` or the first free `-2` … `-9`, free with either suffix too.
fn free_name<F: Files>(files: &F, parent: &Path, stamp: &str) -> Option<String> {
    (1..=ATTEMPTS).find_map(|attempt| {
        let name = if attempt == 1 {
            format!("{FOLDER_PREFIX}{stamp}")
        } else {
            format!("{FOLDER_PREFIX}{stamp}-{attempt}")
        };
        let free = [String::new(), KEEP_SUFFIX.to_owned(), ALL_SUFFIX.to_owned()]
            .iter()
            .all(|suffix| !taken(files, &parent.join(format!("{name}{suffix}"))));
        free.then_some(name)
    })
}

const fn empty() -> ResetReport {
    ResetReport {
        folder: None,
        moved: Vec::new(),
        settings_moved: false,
    }
}

/// Moves the wallet files of the data folder `data` (`no_backup/v3`) into a new
/// `no_backup/reset-<stamp>` (see the module doc). `Ok` with no folder when nothing stays.
///
/// # Errors
///
/// [`ResetError::Folder`] when the folders are links or cannot be listed, no name is free, or the
/// rename failed; nothing moved then. Never [`ResetError::Move`]: once the rename is done every
/// wallet file has moved (a failure putting the kept names back is finished at the next start).
pub fn move_wallet_files<F: Files>(
    files: &F,
    data: &Path,
    stamp: &str,
    include_settings: bool,
) -> Result<ResetReport, ResetError> {
    let folder = |error: FsError| ResetError::Folder(storage_error(error));
    let parent = data
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or(ResetError::Folder(StorageError::NotFound))?;
    files.reject_link(parent).map_err(folder)?;
    files.reject_link(data).map_err(folder)?;
    let names = match files.list_dir(data) {
        Ok(names) => names,
        Err(FsError::NotFound) => return Ok(empty()),
        Err(error) => return Err(folder(error)),
    };
    if !names.iter().any(|name| stays_os(name, include_settings)) {
        return Ok(empty());
    }
    let name = free_name(files, parent, stamp).ok_or(ResetError::Folder(StorageError::Io(183)))?;
    let suffix = if include_settings {
        ALL_SUFFIX
    } else {
        KEEP_SUFFIX
    };
    let part = parent.join(format!("{name}{suffix}"));
    files.rename_no_replace(data, &part).map_err(folder)?;
    // Every wallet file has moved: what follows only puts back what the reset keeps.
    let _ = files.flush_dir(parent);
    // 2026-12-11 (A7-4b review): the report names the folder without its suffix even when the
    // finish failed: the next start's `finish_resets` gives it that name, so the name on the done
    // screen is the one that will exist (before, `reset-<stamp>.keep`, which never stays). The
    // files are listed where they are now. Until that start the data folder may lack a kept name
    // (`settings.json`, `apikeys.ks`, `logs/`); the warning below is the only word of it.
    let listed = match finish(files, data, &part) {
        Ok(done) => done,
        Err(error) => {
            logging::warn(
                "storage",
                "reset.keep_failed",
                &[("error", Field::Num(u64::from(fs_code(error))))],
            );
            part
        }
    };
    let moved = sorted(
        files
            .list_dir(&listed)
            .unwrap_or_default()
            .iter()
            .filter_map(|name| name.to_str())
            .filter(|name| stays(name, include_settings))
            .map(str::to_owned)
            .collect(),
    );
    let settings_moved = moved
        .iter()
        .any(|name| SETTINGS_BASES.iter().any(|base| in_family(name, base)));
    Ok(ResetReport {
        folder: Some(PathBuf::from(name)),
        moved,
        settings_moved,
    })
}

/// A file error's number for a log line (no path).
const fn fs_code(error: FsError) -> u32 {
    match error {
        FsError::NotFound => 2,
        FsError::Link => 0x1126,
        FsError::TooLarge => 0xDF,
        FsError::Os(code) => code,
        FsError::Io(_) => u32::MAX,
    }
}

/// Puts the kept names of the moved folder `part` back into the data folder `data` (a name the
/// data folder already has stays where it is: the newer one wins), then renames `part` to its name
/// without the suffix. Returns that folder.
///
/// # Errors
///
/// The first failing file operation; `part` keeps its suffix then, and the next start tries again.
pub fn finish<F: Files>(files: &F, data: &Path, part: &Path) -> Result<PathBuf, FsError> {
    let name = part
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or(FsError::NotFound)?;
    let (base, include_settings) = if let Some(base) = name.strip_suffix(ALL_SUFFIX) {
        (base, true)
    } else if let Some(base) = name.strip_suffix(KEEP_SUFFIX) {
        (base, false)
    } else {
        return Err(FsError::NotFound);
    };
    let parent = part.parent().ok_or(FsError::NotFound)?;
    files.reject_link(part)?;
    files.ensure_dir(data)?;
    let entries: Vec<OsString> = files.list_dir(part)?;
    for entry in entries {
        if stays_os(&entry, include_settings) {
            continue;
        }
        let target = data.join(&entry);
        if taken(files, &target) {
            continue;
        }
        match files.rename_no_replace(&part.join(&entry), &target) {
            Ok(()) | Err(FsError::NotFound) => {}
            Err(_) if taken(files, &target) => {}
            Err(error) => return Err(error),
        }
    }
    files.flush_dir(data)?;
    files.flush_dir(part)?;
    let done = parent.join(base);
    files.rename_no_replace(part, &done)?;
    // 2026-12-11 (A7-4b review): the folder has its name now, so a failed flush is not the
    // finish's failure (before, it returned the error and the reset reported the suffixed folder,
    // which no longer existed: no file listed). A power loss before the flush can bring the
    // suffix back; the next start finishes the folder again, which only drops it.
    let _ = files.flush_dir(parent);
    Ok(done)
}

/// At the start, before the wallet opens the data folder `no_backup/v3` (2026-12-13 A7-10: after
/// the shell's floor check, which made the folder and its `logs/`; a `logs/` left in a moved
/// folder then stays there, the data folder's being newer): finishes every moved folder of
/// `no_backup` that still has its suffix (a process ended during a reset). Returns how many were
/// finished and how many failed (they keep their suffix for the next start).
pub fn finish_resets<F: Files>(files: &F, no_backup: &Path) -> (u32, u32) {
    let Ok(names) = files.list_dir(no_backup) else {
        return (0, 0);
    };
    let data = no_backup.join(DATA_FOLDER);
    let mut counts = (0_u32, 0_u32);
    for name in names {
        let Some(text) = name.to_str() else {
            continue;
        };
        if !text.starts_with(FOLDER_PREFIX)
            || !(text.ends_with(KEEP_SUFFIX) || text.ends_with(ALL_SUFFIX))
        {
            continue;
        }
        let part = no_backup.join(&name);
        if files.reject_link(&part).is_err() {
            continue;
        }
        match finish(files, &data, &part) {
            Ok(_) => counts.0 = counts.0.saturating_add(1),
            Err(_) => counts.1 = counts.1.saturating_add(1),
        }
    }
    counts
}

#[cfg(test)]
mod tests;
