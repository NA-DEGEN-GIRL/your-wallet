//! The wallet data folder storage over the platform's [`Files`] (spec/02 §6.2, spec/15 §5.1,
//! §11.2): the `VaultStorage` of `vault.ywv`, `meta.ywm` and `journal.ywj` and the key worker's
//! [`WalletStore`].
//!
//! 2026-11-25 (spec/15 §17 A2-4a): moved here from yw-app `store::FileStorage` unchanged but for
//! the file calls, which go through [`Files`] (Windows: `yw_win::file::WinFiles`, the same
//! `yw_win::file` functions and std calls in the same order), so Android runs the same commit
//! sequence. yw-app's `store::FileStorage` wraps this type and keeps the V-FS fault point of its
//! tests ([`FileStorage::commit_with_steps`]).
//!
//! Commit sequence (spec/02 §6.2, pattern from
//! `archive/spec-v2.4:demo/sepolia-wallet/src/backend.rs:6148-6403`): (1) read and CAS-check the
//! main file, (2) previous bytes → `<name>.prev.tmp` → flush → replace to `<name>.prev`,
//! (3) new bytes → `<name>.tmp` (create-new) → flush → close, (4) replace the main file,
//! (5) flush the folder, (6) read back and compare. Orphan `*.tmp` files are removed when the
//! storage is opened.
//!
//! Links (review L8): `vault.ywv`, `meta.ywm`, `journal.ywj` and their `.prev` are never followed.
//! Reads open the file itself ([`Files::read_limited_no_follow`]) and refuse a link; a commit
//! refuses before writing anything when the folder, the main file or `.prev` is one. Folder
//! flush failures are errors (step 5 and `restore_prev`), and the folder is flushed once before
//! anything is written too, so a folder that cannot be flushed fails the commit up front.
//!
//! A failure reported after step 4 (the read-back of step 6) does not mean nothing was written:
//! the replace already happened. `Vault` re-reads the main file after every failed commit and
//! treats bytes identical to the ones it wrote as success (spec/02 §6.2), so its in-memory
//! generation never falls behind the disk.

use std::io;
use std::path::{Path, PathBuf};

use yw_core::error::StorageError;
use yw_core::vault::{FileKind, VaultStorage, peek_generation};
use yw_platform::files::{Files, FsError};

use crate::wallet_files::{file_name, is_set_aside, with_suffix};
use crate::workers::key::platform::WalletStore;

const VAULT_MAX: u64 = 65_536;
const META_MAX: u64 = 8 * 1_048_576 + 80;
const JOURNAL_MAX: u64 = 16 * 1_048_576 + 80;

const fn max_size(kind: FileKind) -> u64 {
    match kind {
        FileKind::Vault => VAULT_MAX,
        FileKind::Meta => META_MAX,
        FileKind::Journal => JOURNAL_MAX,
    }
}

/// Temporary file of [`VaultStorage::replace_copy`] (removed as an orphan on open).
const COPY_TMP: &str = ".copy.tmp";

/// The `.prev` bytes [`FileStorage::restore_prev`] puts in place of the main file, written and
/// flushed before the main file moves aside (2026-12-14 A7-16, fable F1). On open it is removed
/// while the main file is there and put in its place while it is not
/// ([`FileStorage::finish_restore`]).
const RESTORE_TMP: &str = ".restore.tmp";

/// The storage error of a file error: the values yw-app's `store` gave before 2026-11-25 (a
/// refused link is `Io(0x1126)`, an OS error keeps its code, a std I/O error its Win32 number).
const fn storage_error(error: FsError) -> StorageError {
    match error {
        FsError::NotFound => StorageError::NotFound,
        FsError::TooLarge => StorageError::TooLarge,
        FsError::Link => StorageError::Io(0x0000_1126),
        FsError::Os(code) => StorageError::Io(code),
        FsError::Io(kind) => StorageError::Io(match kind {
            io::ErrorKind::AlreadyExists => 183,
            io::ErrorKind::PermissionDenied => 5,
            _ => 0xFFFF_FFFF,
        }),
    }
}

/// The wallet data folder storage.
#[derive(Debug)]
pub struct FileStorage<F> {
    files: F,
    dir: PathBuf,
}

impl<F: Files> FileStorage<F> {
    /// Opens the folder (creating it) and removes orphan temporary files (spec/02 §6.2).
    ///
    /// # Errors
    ///
    /// [`StorageError`] if the folder cannot be created or a temporary file cannot be removed.
    pub fn open(files: F, dir: &Path) -> Result<Self, StorageError> {
        Self::open_inner(files, dir, None)
    }

    /// 2026-12-15: leave the chosen sidecar's staged copy to the explicit recovery operation.
    ///
    /// # Errors
    /// Folder and cleanup failures as for [`Self::open`].
    pub fn open_for_choice(files: F, dir: &Path, kind: FileKind) -> Result<Self, StorageError> {
        Self::open_inner(files, dir, Some(kind))
    }

    fn open_inner(files: F, dir: &Path, choice: Option<FileKind>) -> Result<Self, StorageError> {
        files.ensure_dir(dir).map_err(storage_error)?;
        let storage = Self {
            files,
            dir: dir.to_path_buf(),
        };
        for kind in [FileKind::Vault, FileKind::Meta, FileKind::Journal] {
            storage.remove_if_present(&with_suffix(dir, kind, ".tmp"))?;
            storage.remove_if_present(&with_suffix(dir, kind, ".prev.tmp"))?;
            storage.remove_if_present(&with_suffix(dir, kind, COPY_TMP))?;
            if kind == FileKind::Vault || choice != Some(kind) {
                storage.finish_restore(kind)?;
            }
        }
        Ok(storage)
    }

    /// Ends a [`Self::restore_prev`] a crash or a failed step cut short (2026-12-14 A7-16, fable
    /// F1): with the main file there, its `<name>.restore.tmp` is an unfinished copy (the main
    /// file had not moved yet) and is removed; with no main file the copy was whole and flushed
    /// before the main file moved aside, so it takes the main file's place (since the review of
    /// the same day a `<name>.restore.tmp` is only written while the main file is there,
    /// [`Self::restore_without_main`] writing through `<name>.tmp`, and a password change while it
    /// waits re-seals it, [`VaultStorage::copies`]). Before, a restore cut short after the
    /// quarantine left no main file, the next unlock read that as no file, and the fresh file's
    /// second save rotated over the good `.prev`.
    fn finish_restore(&self, kind: FileKind) -> Result<(), StorageError> {
        let staged = with_suffix(&self.dir, kind, RESTORE_TMP);
        if !self.files.exists(&staged) {
            return Ok(());
        }
        self.files.reject_link(&staged).map_err(storage_error)?;
        let main = self.path(kind);
        self.files.reject_link(&main).map_err(storage_error)?;
        if self.files.exists(&main) {
            return self.remove_if_present(&staged);
        }
        self.files.replace(&staged, &main).map_err(storage_error)?;
        self.files.flush_dir(&self.dir).map_err(storage_error)
    }

    /// Path of the main file.
    #[must_use]
    pub fn path(&self, kind: FileKind) -> PathBuf {
        with_suffix(&self.dir, kind, "")
    }

    /// Whether `<name>` or `<name>.prev` exists (leftover sidecar detection, spec/04 §2.2).
    #[must_use]
    pub fn any_present(&self, kind: FileKind) -> bool {
        self.files.exists(&self.path(kind))
            || self.files.exists(&with_suffix(&self.dir, kind, ".prev"))
    }

    fn remove_if_present(&self, path: &Path) -> Result<(), StorageError> {
        match self.files.remove_file(path) {
            Ok(()) | Err(FsError::NotFound) => Ok(()),
            Err(error) => Err(storage_error(error)),
        }
    }

    fn read(&self, path: &Path, kind: FileKind) -> Result<Option<Vec<u8>>, StorageError> {
        match self.files.read_limited_no_follow(path, max_size(kind)) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(FsError::NotFound) => Ok(None),
            Err(error) => Err(storage_error(error)),
        }
    }

    /// Replaces `<name>` with the bytes of `<name>.prev` after quarantining the main file
    /// (E-VLT-006 "이전 사본 사용" for sidecars; the key worker has opened and decoded `.prev`
    /// first). Returns the name the main file was moved to (`None`: there was none).
    ///
    /// 2026-12-14 (A7-16, fable F1, spec/02 §6.2): the copy goes to `<name>.restore.tmp` and is
    /// flushed, with the folder, before the main file moves aside, and a restore cut short after
    /// that is finished by the next [`Self::open`] ([`Self::finish_restore`]), so no crash or
    /// failed step leaves the folder with no main file and only the `.prev` (which the next unlock
    /// read as "no file", and whose fresh file's second save rotated over that `.prev`). Before,
    /// the main file moved first and the copy was written to `<name>.tmp`, an orphan the next open
    /// removed. Since the review of the same day the copy is kept when the step that failed left
    /// the main file moved (its rename landed, the folder flush after it failed), and a restore
    /// with no main file at all writes through `<name>.tmp` ([`Self::restore_without_main`]).
    ///
    /// # Errors
    ///
    /// [`StorageError`].
    pub fn restore_prev(
        &mut self,
        kind: FileKind,
        now_unix: u64,
    ) -> Result<Option<String>, StorageError> {
        let prev = self
            .read(&with_suffix(&self.dir, kind, ".prev"), kind)?
            .ok_or(StorageError::NotFound)?;
        let main = self.path(kind);
        let staged = with_suffix(&self.dir, kind, RESTORE_TMP);
        if !self.files.exists(&main) {
            return self.restore_without_main(kind, &prev);
        }
        self.remove_if_present(&staged)?;
        self.files
            .write_new_synced(&staged, &prev)
            .map_err(storage_error)?;
        let quarantined = self
            .files
            .flush_dir(&self.dir)
            .map_err(storage_error)
            .and_then(|()| self.move_main_aside(kind, now_unix));
        let quarantined = match quarantined {
            Ok(quarantined) => quarantined,
            Err(error) => {
                // Only a main file still in place did not move: then the copy must not outlive
                // this call (a later fresh start would have the next open put it back). With the
                // main file gone (its rename landed and the folder flush after it failed, review
                // of 2026-12-14) the whole, flushed copy stands for it and the next open puts it
                // in place; before, it was removed there too and only the `.prev` was left.
                if self.files.exists(&main) {
                    let _ = self.files.remove_file(&staged);
                }
                return Err(error);
            }
        };
        self.files.replace(&staged, &main).map_err(storage_error)?;
        self.files.flush_dir(&self.dir).map_err(storage_error)?;
        Ok(quarantined)
    }

    /// [`Self::restore_prev`] with no main file to move aside (2026-12-14, A7-16 review: a click
    /// repeated after a move that failed half-way): the copy goes in place through `<name>.tmp`,
    /// an orphan the next open removes, never through `<name>.restore.tmp`, which the next open
    /// would put in place even half-written. A copy still waiting is removed only once the main
    /// file is there (if that removal is cut short, the next open drops it beside its main file).
    fn restore_without_main(
        &mut self,
        kind: FileKind,
        prev: &[u8],
    ) -> Result<Option<String>, StorageError> {
        let tmp = with_suffix(&self.dir, kind, ".tmp");
        self.remove_if_present(&tmp)?;
        self.files
            .write_new_synced(&tmp, prev)
            .map_err(storage_error)?;
        if let Err(error) = self.files.replace(&tmp, &self.path(kind)) {
            let _ = self.files.remove_file(&tmp);
            return Err(storage_error(error));
        }
        self.files.flush_dir(&self.dir).map_err(storage_error)?;
        self.remove_if_present(&with_suffix(&self.dir, kind, RESTORE_TMP))?;
        Ok(None)
    }

    /// Moves the main file, when there is one, aside as `<name>.corrupt-<now_unix>` (never
    /// overwriting) and returns that name. 2026-12-14 (A7-16): a `<name>.restore.tmp` an earlier
    /// [`Self::restore_prev`] left behind is removed first, so a file set aside for a fresh start
    /// is never followed by an old copy at the next open.
    ///
    /// # Errors
    ///
    /// [`StorageError`].
    pub fn quarantine_main(
        &mut self,
        kind: FileKind,
        now_unix: u64,
    ) -> Result<Option<String>, StorageError> {
        self.remove_if_present(&with_suffix(&self.dir, kind, RESTORE_TMP))?;
        self.move_main_aside(kind, now_unix)
    }

    fn move_main_aside(
        &mut self,
        kind: FileKind,
        now_unix: u64,
    ) -> Result<Option<String>, StorageError> {
        if !self.files.exists(&self.path(kind)) {
            return Ok(None);
        }
        self.quarantine(kind, now_unix)?;
        self.files.flush_dir(&self.dir).map_err(storage_error)?;
        Ok(Some(format!("{}.corrupt-{now_unix}", file_name(kind))))
    }

    /// `격리하고 새로 시작` of a sidecar: moves `<name>.prev`, when there is one, aside as
    /// `<name>.prev.corrupt-<now_unix>` (never overwriting) and returns that name. Otherwise the
    /// fresh file's second save would rotate over it, and it may be the last readable copy.
    ///
    /// # Errors
    ///
    /// [`StorageError`].
    pub fn set_prev_aside(
        &mut self,
        kind: FileKind,
        now_unix: u64,
    ) -> Result<Option<String>, StorageError> {
        let prev = with_suffix(&self.dir, kind, ".prev");
        if !self.files.exists(&prev) {
            return Ok(None);
        }
        let name = format!("{}.prev.corrupt-{now_unix}", file_name(kind));
        self.files
            .rename_no_replace(&prev, &self.dir.join(&name))
            .map_err(storage_error)?;
        self.files.flush_dir(&self.dir).map_err(storage_error)?;
        Ok(Some(name))
    }

    /// Refuses (before anything is written) a folder, main file or `.prev` that is a link, and
    /// a folder that cannot be flushed (review L8).
    fn precheck(&self, kind: FileKind) -> Result<(), StorageError> {
        self.files.reject_link(&self.dir).map_err(storage_error)?;
        self.files
            .reject_link(&self.path(kind))
            .map_err(storage_error)?;
        self.files
            .reject_link(&with_suffix(&self.dir, kind, ".prev"))
            .map_err(storage_error)?;
        self.files.flush_dir(&self.dir).map_err(storage_error)
    }

    /// [`VaultStorage::commit`] that calls `after_step(k)` right after each step k (1–6) and
    /// stops with its error. [`VaultStorage::commit`] passes `|_| Ok(())`; yw-app's
    /// `store::FileStorage` passes its `#[cfg(test)]` V-FS fault point (spec/09 §4.1), so no
    /// fault hook is kept in a production storage.
    ///
    /// # Errors
    ///
    /// As [`VaultStorage::commit`], or the error of `after_step`.
    pub fn commit_with_steps(
        &mut self,
        kind: FileKind,
        expected_generation: Option<u64>,
        bytes: &[u8],
        mut after_step: impl FnMut(u8) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        if u64::try_from(bytes.len()).map_or(true, |len| len > max_size(kind)) {
            return Err(StorageError::TooLarge);
        }
        // 1. Read the main file and check the precondition; nothing is written on failure.
        self.precheck(kind)?;
        let current = self.load(kind)?;
        match (expected_generation, &current) {
            // 2026-12-14 (A7-16, fable F1): a restore whose last step failed in this open stands
            // for the main file until the next open puts it in place: no new file is made over it.
            (None, None)
                if self
                    .files
                    .exists(&with_suffix(&self.dir, kind, RESTORE_TMP)) =>
            {
                return Err(StorageError::AlreadyExists);
            }
            (None, None) => {}
            (None, Some(_)) => return Err(StorageError::AlreadyExists),
            (Some(_), None) => return Err(StorageError::GenerationConflict),
            (Some(expected), Some(existing)) => match peek_generation(kind, existing) {
                None => return Err(StorageError::Corrupt),
                Some(found) if found != expected => return Err(StorageError::GenerationConflict),
                Some(_) => {}
            },
        }
        after_step(1)?;
        // 2. The previous bytes become `<name>.prev`.
        if let Some(existing) = &current {
            let prev_tmp = with_suffix(&self.dir, kind, ".prev.tmp");
            self.remove_if_present(&prev_tmp)?;
            self.files
                .write_new_synced(&prev_tmp, existing)
                .map_err(storage_error)?;
            self.files
                .replace(&prev_tmp, &with_suffix(&self.dir, kind, ".prev"))
                .map_err(storage_error)?;
        }
        after_step(2)?;
        // 3. The new bytes go to `<name>.tmp` (create-new).
        let tmp = with_suffix(&self.dir, kind, ".tmp");
        self.remove_if_present(&tmp)?;
        self.files
            .write_new_synced(&tmp, bytes)
            .map_err(storage_error)?;
        after_step(3)?;
        // 4. Atomic replace.
        if let Err(error) = self.files.replace(&tmp, &self.path(kind)) {
            let _ = self.files.remove_file(&tmp);
            return Err(storage_error(error));
        }
        after_step(4)?;
        // 5. Folder flush. A failure is an error (review L8); the replace already happened, so
        //    `Vault`'s re-read (commit_landed) still follows the disk.
        self.files.flush_dir(&self.dir).map_err(storage_error)?;
        after_step(5)?;
        // 6. Read back.
        if self.load(kind)?.as_deref() != Some(bytes) {
            return Err(StorageError::Io(0xFFFF_FFFE));
        }
        after_step(6)?;
        Ok(())
    }

    /// The path of a copy named by [`VaultStorage::copies`]; any other name is refused, and so is
    /// `<name>.restore.tmp` while its main file is there (then it is no waiting copy).
    fn copy_path(&self, kind: FileKind, name: &str) -> Result<PathBuf, StorageError> {
        let lone_prev = format!("{}.prev", file_name(kind));
        let waiting = format!("{}{RESTORE_TMP}", file_name(kind));
        if kind == FileKind::Vault
            || !(is_set_aside(kind, name) || name == lone_prev || name == waiting)
        {
            return Err(StorageError::NotFound);
        }
        if name == waiting && self.files.exists(&self.path(kind)) {
            return Err(StorageError::NotFound);
        }
        Ok(self.dir.join(name))
    }
}

impl<F: Files> VaultStorage for FileStorage<F> {
    fn load(&self, kind: FileKind) -> Result<Option<Vec<u8>>, StorageError> {
        self.read(&self.path(kind), kind)
    }

    fn load_prev(&self, kind: FileKind) -> Result<Option<Vec<u8>>, StorageError> {
        self.read(&with_suffix(&self.dir, kind, ".prev"), kind)
    }

    fn commit(
        &mut self,
        kind: FileKind,
        expected_generation: Option<u64>,
        bytes: &[u8],
    ) -> Result<(), StorageError> {
        self.commit_with_steps(kind, expected_generation, bytes, |_| Ok(()))
    }

    fn quarantine(&mut self, kind: FileKind, now_unix: u64) -> Result<(), StorageError> {
        let target = with_suffix(&self.dir, kind, &format!(".corrupt-{now_unix}"));
        self.files
            .rename_no_replace(&self.path(kind), &target)
            .map_err(storage_error)
    }

    /// The set-aside `<name>.corrupt-<t>` / `<name>.prev.corrupt-<t>` files of a sidecar, and
    /// `<name>.prev` when there is no main file (2026-11-13, spec/02 §4.4 step 3). Links are left
    /// out (never followed, review L8), and so are names that are not Unicode.
    ///
    /// 2026-12-14 (A7-16 review): with no main file, also the `<name>.restore.tmp` a restore cut
    /// short left (it stands for the main file until the next open puts it in place), so a
    /// password change in the same run re-seals it too. Before, it kept the retired DEK and the
    /// next open put a main file in place that no longer opened (E-VLT-006 again).
    fn copies(&self, kind: FileKind) -> Result<Vec<String>, StorageError> {
        if kind == FileKind::Vault {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        for entry in self.files.list_dir(&self.dir).map_err(storage_error)? {
            let Some(name) = entry.to_str().map(str::to_owned) else {
                continue;
            };
            if is_set_aside(kind, &name) && self.files.reject_link(&self.dir.join(&name)).is_ok() {
                names.push(name);
            }
        }
        names.sort();
        if !self.files.exists(&self.path(kind)) {
            for suffix in [".prev", RESTORE_TMP] {
                let path = with_suffix(&self.dir, kind, suffix);
                if self.files.is_file(&path) && self.files.reject_link(&path).is_ok() {
                    names.push(format!("{}{suffix}", file_name(kind)));
                }
            }
        }
        Ok(names)
    }

    fn load_copy(&self, kind: FileKind, name: &str) -> Result<Option<Vec<u8>>, StorageError> {
        self.read(&self.copy_path(kind, name)?, kind)
    }

    fn replace_copy(
        &mut self,
        kind: FileKind,
        name: &str,
        bytes: &[u8],
    ) -> Result<(), StorageError> {
        if u64::try_from(bytes.len()).map_or(true, |len| len > max_size(kind)) {
            return Err(StorageError::TooLarge);
        }
        let target = self.copy_path(kind, name)?;
        self.files.reject_link(&self.dir).map_err(storage_error)?;
        self.files.reject_link(&target).map_err(storage_error)?;
        if !self.files.is_file(&target) {
            return Err(StorageError::NotFound);
        }
        let tmp = with_suffix(&self.dir, kind, COPY_TMP);
        self.remove_if_present(&tmp)?;
        self.files
            .write_new_synced(&tmp, bytes)
            .map_err(storage_error)?;
        if let Err(error) = self.files.replace(&tmp, &target) {
            let _ = self.files.remove_file(&tmp);
            return Err(storage_error(error));
        }
        self.files.flush_dir(&self.dir).map_err(storage_error)
    }
}

impl<F: Files> WalletStore for FileStorage<F> {
    fn any_present(&self, kind: FileKind) -> bool {
        Self::any_present(self, kind)
    }

    fn restore_prev(
        &mut self,
        kind: FileKind,
        now_unix: u64,
    ) -> Result<Option<String>, StorageError> {
        Self::restore_prev(self, kind, now_unix)
    }

    fn quarantine_main(
        &mut self,
        kind: FileKind,
        now_unix: u64,
    ) -> Result<Option<String>, StorageError> {
        Self::quarantine_main(self, kind, now_unix)
    }

    fn set_prev_aside(
        &mut self,
        kind: FileKind,
        now_unix: u64,
    ) -> Result<Option<String>, StorageError> {
        Self::set_prev_aside(self, kind, now_unix)
    }
}

/// The commit sequence on an in-memory [`Files`] that logs every call (2026-11-25, A2-4a): the
/// order of the file operations is what every platform's `Files` gets. The real-file V-FS tests
/// stay in yw-app `store` (spec/09 §4.1).
#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    use yw_core::error::StorageError;
    use yw_core::vault::{FileKind, META_MAGIC, VaultStorage, peek_generation};
    use yw_platform::files::{Files, FsError};

    use super::FileStorage;

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Entry {
        File(Vec<u8>),
        Link,
    }

    #[derive(Default)]
    struct State {
        entries: BTreeMap<PathBuf, Entry>,
        log: Vec<String>,
        /// The file name whose `replace` (as its source) or `rename` (as its source) fails once
        /// (2026-12-14 A7-16: a restore cut short).
        fail_move: Option<String>,
        /// `Some(n)`: the next `n` folder flushes pass and the one after fails once (2026-12-14,
        /// A7-16 review: the flush right after the main file moved aside).
        fail_flush: Option<u32>,
    }

    /// One in-memory folder; clones share it.
    #[derive(Clone, Default)]
    struct MemFiles(Arc<Mutex<State>>);

    fn name(path: &Path) -> String {
        path.file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned())
    }

    impl MemFiles {
        fn with<T>(&self, op: &str, paths: &[&Path], f: impl FnOnce(&mut State) -> T) -> T {
            let mut state = self.0.lock().unwrap();
            let names: Vec<String> = paths.iter().map(|path| name(path)).collect();
            state.log.push(format!("{op} {}", names.join(" -> ")));
            f(&mut state)
        }

        fn take_log(&self) -> Vec<String> {
            std::mem::take(&mut self.0.lock().unwrap().log)
        }

        fn put(&self, path: &Path, entry: Entry) {
            self.0
                .lock()
                .unwrap()
                .entries
                .insert(path.to_path_buf(), entry);
        }

        fn get(&self, path: &Path) -> Option<Entry> {
            self.0.lock().unwrap().entries.get(path).cloned()
        }

        fn names(&self) -> Vec<String> {
            self.0
                .lock()
                .unwrap()
                .entries
                .keys()
                .map(|path| name(path))
                .collect()
        }
    }

    impl Files for MemFiles {
        fn ensure_dir(&self, dir: &Path) -> Result<(), FsError> {
            self.with("ensure_dir", &[dir], |_| Ok(()))
        }

        fn reject_link(&self, path: &Path) -> Result<(), FsError> {
            self.with("reject_link", &[path], |state| {
                match state.entries.get(path) {
                    Some(Entry::Link) => Err(FsError::Link),
                    _ => Ok(()),
                }
            })
        }

        fn read_limited_no_follow(&self, path: &Path, max: u64) -> Result<Vec<u8>, FsError> {
            self.with("read", &[path], |state| match state.entries.get(path) {
                None => Err(FsError::NotFound),
                Some(Entry::Link) => Err(FsError::Link),
                Some(Entry::File(bytes)) if bytes.len() as u64 > max => Err(FsError::TooLarge),
                Some(Entry::File(bytes)) => Ok(bytes.clone()),
            })
        }

        fn write_new_synced(&self, path: &Path, bytes: &[u8]) -> Result<(), FsError> {
            self.with("write", &[path], |state| {
                if state.entries.contains_key(path) {
                    return Err(FsError::Io(std::io::ErrorKind::AlreadyExists));
                }
                state
                    .entries
                    .insert(path.to_path_buf(), Entry::File(bytes.to_vec()));
                Ok(())
            })
        }

        fn replace(&self, from: &Path, to: &Path) -> Result<(), FsError> {
            self.with("replace", &[from, to], |state| {
                if state.fail_move.as_deref() == Some(name(from).as_str()) {
                    state.fail_move = None;
                    return Err(FsError::Os(5));
                }
                let entry = state.entries.remove(from).ok_or(FsError::NotFound)?;
                state.entries.insert(to.to_path_buf(), entry);
                Ok(())
            })
        }

        fn rename_no_replace(&self, from: &Path, to: &Path) -> Result<(), FsError> {
            self.with("rename", &[from, to], |state| {
                if state.fail_move.as_deref() == Some(name(from).as_str()) {
                    state.fail_move = None;
                    return Err(FsError::Os(5));
                }
                if state.entries.contains_key(to) {
                    return Err(FsError::Os(183));
                }
                let entry = state.entries.remove(from).ok_or(FsError::NotFound)?;
                state.entries.insert(to.to_path_buf(), entry);
                Ok(())
            })
        }

        fn flush_dir(&self, dir: &Path) -> Result<(), FsError> {
            self.with("flush_dir", &[dir], |state| match state.fail_flush {
                Some(0) => {
                    state.fail_flush = None;
                    Err(FsError::Os(1117))
                }
                Some(left) => {
                    state.fail_flush = Some(left.saturating_sub(1));
                    Ok(())
                }
                None => Ok(()),
            })
        }

        fn remove_file(&self, path: &Path) -> Result<(), FsError> {
            self.with("remove", &[path], |state| {
                state
                    .entries
                    .remove(path)
                    .map(|_| ())
                    .ok_or(FsError::NotFound)
            })
        }

        fn exists(&self, path: &Path) -> bool {
            self.with("exists", &[path], |state| state.entries.contains_key(path))
        }

        /// Follows a link like `Path::is_file` (the trait's contract): an `Entry::Link` stands for
        /// a link to an ordinary file, so only `reject_link` keeps it out (2026-11-25 A2-4a review).
        fn is_file(&self, path: &Path) -> bool {
            self.with("is_file", &[path], |state| {
                matches!(state.entries.get(path), Some(Entry::File(_) | Entry::Link))
            })
        }

        fn list_dir(&self, dir: &Path) -> Result<Vec<OsString>, FsError> {
            self.with("list_dir", &[dir], |state| {
                Ok(state
                    .entries
                    .keys()
                    .filter(|path| path.parent() == Some(dir))
                    .filter_map(|path| path.file_name().map(ToOwned::to_owned))
                    .collect())
            })
        }
    }

    fn dir() -> PathBuf {
        PathBuf::from("wallet")
    }

    /// A structurally valid `meta.ywm` of `generation` (header of spec/02 §5.2 and a bare tag).
    fn meta(generation: u64) -> Vec<u8> {
        let mut bytes = META_MAGIC.to_vec();
        bytes.extend_from_slice(&3_u16.to_be_bytes());
        bytes.extend_from_slice(&64_u16.to_be_bytes());
        bytes.extend_from_slice(&[7; 16]);
        bytes.extend_from_slice(&generation.to_be_bytes());
        bytes.extend_from_slice(&[0; 24]);
        bytes.extend_from_slice(&16_u32.to_be_bytes());
        bytes.extend_from_slice(&[generation.to_le_bytes()[0]; 16]);
        assert_eq!(peek_generation(FileKind::Meta, &bytes), Some(generation));
        bytes
    }

    fn generation_of(files: &MemFiles, file: &str) -> Option<u64> {
        match files.get(&dir().join(file))? {
            Entry::File(bytes) => peek_generation(FileKind::Meta, &bytes),
            Entry::Link => None,
        }
    }

    #[test]
    fn open_and_commit_run_the_spec_02_sequence() {
        let files = MemFiles::default();
        files.put(&dir().join("meta.ywm.tmp"), Entry::File(b"orphan".to_vec()));
        let mut storage = FileStorage::open(files.clone(), &dir()).unwrap();
        let mut open = vec!["ensure_dir wallet".to_owned()];
        for base in ["vault.ywv", "meta.ywm", "journal.ywj"] {
            for suffix in [".tmp", ".prev.tmp", ".copy.tmp"] {
                open.push(format!("remove {base}{suffix}"));
            }
            open.push(format!("exists {base}.restore.tmp"));
        }
        assert_eq!(files.take_log(), open);
        assert!(files.names().is_empty(), "the orphan is gone");

        storage.commit(FileKind::Meta, None, &meta(1)).unwrap();
        assert_eq!(
            files.take_log(),
            [
                "reject_link wallet",
                "reject_link meta.ywm",
                "reject_link meta.ywm.prev",
                "flush_dir wallet",
                "read meta.ywm",
                "exists meta.ywm.restore.tmp",
                "remove meta.ywm.tmp",
                "write meta.ywm.tmp",
                "replace meta.ywm.tmp -> meta.ywm",
                "flush_dir wallet",
                "read meta.ywm",
            ]
        );
        storage.commit(FileKind::Meta, Some(1), &meta(2)).unwrap();
        assert_eq!(
            files.take_log(),
            [
                "reject_link wallet",
                "reject_link meta.ywm",
                "reject_link meta.ywm.prev",
                "flush_dir wallet",
                "read meta.ywm",
                "remove meta.ywm.prev.tmp",
                "write meta.ywm.prev.tmp",
                "replace meta.ywm.prev.tmp -> meta.ywm.prev",
                "remove meta.ywm.tmp",
                "write meta.ywm.tmp",
                "replace meta.ywm.tmp -> meta.ywm",
                "flush_dir wallet",
                "read meta.ywm",
            ]
        );
        assert_eq!(files.names(), ["meta.ywm", "meta.ywm.prev"]);
        assert_eq!(generation_of(&files, "meta.ywm"), Some(2));
        assert_eq!(generation_of(&files, "meta.ywm.prev"), Some(1));
        assert_eq!(storage.load_prev(FileKind::Meta), Ok(Some(meta(1))));
    }

    /// The V-FS classification of spec/09 §4.1 on the in-memory folder: a commit stopped right
    /// after step k leaves the old generation for k ≤ 3 and the new one from k = 4, and a reopen
    /// removes every temporary file.
    #[test]
    fn a_commit_stopped_after_each_step() {
        for step in 1..=6_u8 {
            let files = MemFiles::default();
            let mut storage = FileStorage::open(files.clone(), &dir()).unwrap();
            storage.commit(FileKind::Meta, None, &meta(1)).unwrap();
            let stopped = storage.commit_with_steps(FileKind::Meta, Some(1), &meta(2), |at| {
                if at == step {
                    Err(StorageError::Io(0))
                } else {
                    Ok(())
                }
            });
            assert_eq!(stopped, Err(StorageError::Io(0)), "step {step}");
            drop(storage);
            let reopened = FileStorage::open(files.clone(), &dir()).unwrap();
            assert!(
                files.names().iter().all(|name| !Path::new(name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp"))),
                "step {step}: {:?}",
                files.names()
            );
            let expected = if step <= 3 { 1 } else { 2 };
            assert_eq!(
                generation_of(&files, "meta.ywm"),
                Some(expected),
                "step {step}"
            );
            assert_eq!(
                generation_of(&files, "meta.ywm.prev"),
                (step >= 2).then_some(1),
                "step {step}"
            );
            assert!(reopened.any_present(FileKind::Meta));
        }
    }

    #[test]
    fn refused_commits_write_nothing() {
        const LINK: StorageError = StorageError::Io(0x0000_1126);
        let files = MemFiles::default();
        let mut storage = FileStorage::open(files.clone(), &dir()).unwrap();
        files.take_log();
        let writes = |log: &[String]| {
            log.iter()
                .filter(|line| {
                    ["write", "replace", "rename", "remove"]
                        .iter()
                        .any(|op| line.starts_with(op))
                })
                .count()
        };
        assert_eq!(
            storage.commit(FileKind::Meta, Some(1), &meta(1)),
            Err(StorageError::GenerationConflict)
        );
        files.put(
            &dir().join("meta.ywm"),
            Entry::File(b"not a sidecar".to_vec()),
        );
        assert_eq!(
            storage.commit(FileKind::Meta, None, &meta(1)),
            Err(StorageError::AlreadyExists)
        );
        assert_eq!(
            storage.commit(FileKind::Meta, Some(1), &meta(2)),
            Err(StorageError::Corrupt)
        );
        files.put(&dir().join("journal.ywj.prev"), Entry::Link);
        assert_eq!(storage.commit(FileKind::Journal, None, b"x"), Err(LINK));
        assert_eq!(storage.load_prev(FileKind::Journal), Err(LINK));
        assert_eq!(
            storage.commit(FileKind::Vault, None, &vec![0; 65_537].into_boxed_slice()),
            Err(StorageError::TooLarge)
        );
        assert_eq!(writes(&files.take_log()), 0);
        assert_eq!(files.names(), ["journal.ywj.prev", "meta.ywm"]);
    }

    #[test]
    fn sidecar_moves_and_copies() {
        let files = MemFiles::default();
        let mut storage = FileStorage::open(files.clone(), &dir()).unwrap();
        storage.commit(FileKind::Meta, None, &meta(1)).unwrap();
        storage.commit(FileKind::Meta, Some(1), &meta(2)).unwrap();
        assert_eq!(
            storage.quarantine_main(FileKind::Meta, 17),
            Ok(Some("meta.ywm.corrupt-17".to_owned()))
        );
        assert_eq!(storage.quarantine_main(FileKind::Meta, 18), Ok(None));
        // No main file: the lone `.prev` is a copy too, after the set-aside ones.
        assert_eq!(
            storage.copies(FileKind::Meta),
            Ok(vec![
                "meta.ywm.corrupt-17".to_owned(),
                "meta.ywm.prev".to_owned()
            ])
        );
        storage
            .replace_copy(FileKind::Meta, "meta.ywm.corrupt-17", &meta(3))
            .unwrap();
        assert_eq!(
            storage.load_copy(FileKind::Meta, "meta.ywm.corrupt-17"),
            Ok(Some(meta(3)))
        );
        assert_eq!(
            storage.load_copy(FileKind::Meta, "vault.ywv"),
            Err(StorageError::NotFound)
        );
        assert_eq!(
            storage.restore_prev(FileKind::Meta, 19),
            Ok(None),
            "no main file to quarantine"
        );
        assert_eq!(generation_of(&files, "meta.ywm"), Some(1));
        assert_eq!(
            storage.set_prev_aside(FileKind::Meta, 20),
            Ok(Some("meta.ywm.prev.corrupt-20".to_owned()))
        );
        assert_eq!(storage.set_prev_aside(FileKind::Meta, 21), Ok(None));
        assert_eq!(
            files.names(),
            [
                "meta.ywm",
                "meta.ywm.corrupt-17",
                "meta.ywm.prev.corrupt-20"
            ]
        );
        assert_eq!(storage.copies(FileKind::Vault), Ok(Vec::new()));
    }

    /// Links among the copies (2026-11-25 A2-4a review): a linked set-aside name and a linked lone
    /// `.prev` are no copies, and `replace_copy` refuses a linked target before it writes.
    #[test]
    fn copies_leave_out_and_refuse_links() {
        const LINK: StorageError = StorageError::Io(0x0000_1126);
        let files = MemFiles::default();
        let mut storage = FileStorage::open(files.clone(), &dir()).unwrap();
        files.put(&dir().join("meta.ywm.corrupt-5"), Entry::Link);
        files.put(&dir().join("meta.ywm.corrupt-6"), Entry::File(meta(1)));
        files.put(&dir().join("meta.ywm.prev"), Entry::Link);
        files.take_log();
        assert_eq!(
            storage.copies(FileKind::Meta),
            Ok(vec!["meta.ywm.corrupt-6".to_owned()])
        );
        for name in ["meta.ywm.corrupt-5", "meta.ywm.prev"] {
            assert_eq!(
                storage.replace_copy(FileKind::Meta, name, &meta(2)),
                Err(LINK),
                "{name}"
            );
        }
        let log = files.take_log();
        assert!(
            !log.iter()
                .any(|line| ["write", "replace", "rename", "remove"]
                    .iter()
                    .any(|op| line.starts_with(op))),
            "{log:?}"
        );
        assert_eq!(
            files.get(&dir().join("meta.ywm.corrupt-5")),
            Some(Entry::Link)
        );
        assert_eq!(files.get(&dir().join("meta.ywm.prev")), Some(Entry::Link));
        // The same lone `.prev` as an ordinary file is a copy: only the link kept it out.
        files.put(&dir().join("meta.ywm.prev"), Entry::File(meta(1)));
        assert_eq!(
            storage.copies(FileKind::Meta),
            Ok(vec![
                "meta.ywm.corrupt-6".to_owned(),
                "meta.ywm.prev".to_owned()
            ])
        );
    }

    /// A damaged `meta.ywm` (generation 2's bytes cut) over a good `.prev` (generation 1).
    fn damaged_meta() -> MemFiles {
        let files = MemFiles::default();
        files.put(&dir().join("meta.ywm"), Entry::File(b"damaged".to_vec()));
        files.put(&dir().join("meta.ywm.prev"), Entry::File(meta(1)));
        files
    }

    /// 2026-12-14 (A7-16, fable F1, spec/02 §6.2): `restore_prev` writes and flushes the copy
    /// before the main file moves aside, then puts it in place.
    #[test]
    fn restore_prev_writes_the_copy_before_the_main_file_moves() {
        let files = damaged_meta();
        let mut storage = FileStorage::open(files.clone(), &dir()).unwrap();
        files.take_log();
        assert_eq!(
            storage.restore_prev(FileKind::Meta, 7),
            Ok(Some("meta.ywm.corrupt-7".to_owned()))
        );
        assert_eq!(
            files.take_log(),
            [
                "read meta.ywm.prev",
                "exists meta.ywm",
                "remove meta.ywm.restore.tmp",
                "write meta.ywm.restore.tmp",
                "flush_dir wallet",
                "exists meta.ywm",
                "rename meta.ywm -> meta.ywm.corrupt-7",
                "flush_dir wallet",
                "replace meta.ywm.restore.tmp -> meta.ywm",
                "flush_dir wallet",
            ]
        );
        assert_eq!(
            files.names(),
            ["meta.ywm", "meta.ywm.corrupt-7", "meta.ywm.prev"]
        );
        assert_eq!(generation_of(&files, "meta.ywm"), Some(1));
        assert_eq!(
            files.get(&dir().join("meta.ywm.corrupt-7")),
            Some(Entry::File(b"damaged".to_vec()))
        );
    }

    /// 2026-12-14 (A7-16, fable F1): a restore cut short after the main file moved aside (its last
    /// replace failed, or the process ended there) leaves the whole copy; no new main file is made
    /// over it in that open, and the next open puts it in place. Before, the copy was a `.tmp`
    /// orphan the next open removed: the next unlock read no meta and the fresh file's second save
    /// rotated over the good `.prev`.
    #[test]
    fn a_restore_cut_short_is_finished_by_the_next_open() {
        let files = damaged_meta();
        let mut storage = FileStorage::open(files.clone(), &dir()).unwrap();
        files.0.lock().unwrap().fail_move = Some("meta.ywm.restore.tmp".to_owned());
        assert_eq!(
            storage.restore_prev(FileKind::Meta, 7),
            Err(StorageError::Io(5))
        );
        assert_eq!(
            files.names(),
            [
                "meta.ywm.corrupt-7",
                "meta.ywm.prev",
                "meta.ywm.restore.tmp"
            ]
        );
        assert_eq!(storage.load(FileKind::Meta), Ok(None));
        assert_eq!(
            storage.commit(FileKind::Meta, None, &meta(5)),
            Err(StorageError::AlreadyExists),
            "no new file over a restore that waits"
        );
        drop(storage);
        let reopened = FileStorage::open(files.clone(), &dir()).unwrap();
        assert_eq!(reopened.load(FileKind::Meta), Ok(Some(meta(1))));
        assert_eq!(
            files.names(),
            ["meta.ywm", "meta.ywm.corrupt-7", "meta.ywm.prev"]
        );
    }

    /// 2026-12-14 (A7-16): a copy whose main file never moved is an unfinished write: the next open
    /// removes it and leaves the main file; a move aside that fails takes the copy away at once, so
    /// a later fresh start cannot be followed by it; the fresh start removes any left copy first.
    #[test]
    fn a_copy_left_with_its_main_file_is_dropped() {
        let files = damaged_meta();
        files.put(
            &dir().join("meta.ywm.restore.tmp"),
            Entry::File(b"half".to_vec()),
        );
        let mut storage = FileStorage::open(files.clone(), &dir()).unwrap();
        assert_eq!(
            files.names(),
            ["meta.ywm", "meta.ywm.prev"],
            "removed, main file kept"
        );

        files.0.lock().unwrap().fail_move = Some("meta.ywm".to_owned());
        assert_eq!(
            storage.restore_prev(FileKind::Meta, 8),
            Err(StorageError::Io(5))
        );
        assert_eq!(files.names(), ["meta.ywm", "meta.ywm.prev"]);
        assert_eq!(
            files.get(&dir().join("meta.ywm")),
            Some(Entry::File(b"damaged".to_vec()))
        );

        files.put(&dir().join("meta.ywm.restore.tmp"), Entry::File(meta(1)));
        assert_eq!(
            storage.quarantine_main(FileKind::Meta, 9),
            Ok(Some("meta.ywm.corrupt-9".to_owned()))
        );
        assert_eq!(
            storage.set_prev_aside(FileKind::Meta, 9),
            Ok(Some("meta.ywm.prev.corrupt-9".to_owned()))
        );
        drop(storage);
        let reopened = FileStorage::open(files.clone(), &dir()).unwrap();
        assert_eq!(
            reopened.load(FileKind::Meta),
            Ok(None),
            "a fresh start stays fresh"
        );
        assert_eq!(
            files.names(),
            ["meta.ywm.corrupt-9", "meta.ywm.prev.corrupt-9"]
        );
    }

    /// 2026-12-14 (A7-16 review): the main file's rename lands and the folder flush right after it
    /// fails. The copy stands for the moved main file: it is kept (before, it was removed and only
    /// the `.prev` was left, the F1 state), no new main file is made over it, a password change in
    /// that run re-seals it (it is one of the `copies`), and the next open puts it in place.
    #[test]
    fn a_failed_flush_after_the_main_file_moved_keeps_the_copy() {
        let files = damaged_meta();
        let mut storage = FileStorage::open(files.clone(), &dir()).unwrap();
        files.take_log();
        files.0.lock().unwrap().fail_flush = Some(1);
        assert_eq!(
            storage.restore_prev(FileKind::Meta, 7),
            Err(StorageError::Io(1117))
        );
        assert_eq!(
            files.take_log(),
            [
                "read meta.ywm.prev",
                "exists meta.ywm",
                "remove meta.ywm.restore.tmp",
                "write meta.ywm.restore.tmp",
                "flush_dir wallet",
                "exists meta.ywm",
                "rename meta.ywm -> meta.ywm.corrupt-7",
                "flush_dir wallet",
                "exists meta.ywm",
            ]
        );
        assert_eq!(
            files.names(),
            [
                "meta.ywm.corrupt-7",
                "meta.ywm.prev",
                "meta.ywm.restore.tmp"
            ]
        );
        assert_eq!(
            storage.commit(FileKind::Meta, None, &meta(5)),
            Err(StorageError::AlreadyExists)
        );
        assert_eq!(
            storage.copies(FileKind::Meta),
            Ok(vec![
                "meta.ywm.corrupt-7".to_owned(),
                "meta.ywm.prev".to_owned(),
                "meta.ywm.restore.tmp".to_owned(),
            ])
        );
        assert_eq!(
            storage.load_copy(FileKind::Meta, "meta.ywm.restore.tmp"),
            Ok(Some(meta(1)))
        );
        let mut resealed = meta(1);
        resealed.push(0xAA);
        storage
            .replace_copy(FileKind::Meta, "meta.ywm.restore.tmp", &resealed)
            .unwrap();
        drop(storage);

        let mut reopened = FileStorage::open(files.clone(), &dir()).unwrap();
        assert_eq!(reopened.load(FileKind::Meta), Ok(Some(resealed.clone())));
        assert_eq!(
            files.names(),
            ["meta.ywm", "meta.ywm.corrupt-7", "meta.ywm.prev"]
        );
        // With its main file there a copy of that name is no waiting copy: never listed or written.
        files.put(
            &dir().join("meta.ywm.restore.tmp"),
            Entry::File(b"half".to_vec()),
        );
        assert_eq!(
            reopened.copies(FileKind::Meta),
            Ok(vec!["meta.ywm.corrupt-7".to_owned()])
        );
        assert_eq!(
            reopened.replace_copy(FileKind::Meta, "meta.ywm.restore.tmp", &meta(1)),
            Err(StorageError::NotFound)
        );
        assert_eq!(reopened.load(FileKind::Meta), Ok(Some(resealed)));
    }

    /// 2026-12-14 (A7-16 review): with no main file to move aside the copy goes in place through
    /// `<name>.tmp` (an orphan the next open removes), never through `<name>.restore.tmp`, which
    /// the next open would put in place even half-written; a copy still waiting is removed only
    /// after the main file is there.
    #[test]
    fn a_restore_with_no_main_file_writes_through_its_tmp() {
        let files = MemFiles::default();
        files.put(&dir().join("meta.ywm.prev"), Entry::File(meta(1)));
        let mut storage = FileStorage::open(files.clone(), &dir()).unwrap();
        files.0.lock().unwrap().fail_move = Some("meta.ywm.tmp".to_owned());
        assert_eq!(
            storage.restore_prev(FileKind::Meta, 7),
            Err(StorageError::Io(5))
        );
        assert_eq!(
            files.names(),
            ["meta.ywm.prev"],
            "nothing half-written left"
        );

        files.put(&dir().join("meta.ywm.restore.tmp"), Entry::File(meta(1)));
        let mut storage =
            FileStorage::open_for_choice(files.clone(), &dir(), FileKind::Meta).unwrap();
        files.take_log();
        assert_eq!(storage.restore_prev(FileKind::Meta, 8), Ok(None));
        assert_eq!(
            files.take_log(),
            [
                "read meta.ywm.prev",
                "exists meta.ywm",
                "remove meta.ywm.tmp",
                "write meta.ywm.tmp",
                "replace meta.ywm.tmp -> meta.ywm",
                "flush_dir wallet",
                "remove meta.ywm.restore.tmp",
            ]
        );
        assert_eq!(files.names(), ["meta.ywm", "meta.ywm.prev"]);
        assert_eq!(storage.load(FileKind::Meta), Ok(Some(meta(1))));
    }
}
