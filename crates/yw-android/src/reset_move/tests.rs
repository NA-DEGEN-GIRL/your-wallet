//! The reset's moves in memory (2026-12-11 A7-4b): names, the kept files, links, and every kill
//! point followed by a start.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use yw_core::error::StorageError;
use yw_engine::wallet_files::ResetError;
use yw_platform::files::{Files, FsError};

use super::{ALL_SUFFIX, KEEP_SUFFIX, candidates, finish_resets, move_wallet_files, stays};
use crate::sealed_files::testing::MemFiles;

const PARENT: &str = "nb";
const STAMP: &str = "20261211T091530Z";

fn data() -> PathBuf {
    Path::new(PARENT).join("v3")
}

/// The wallet files of the old wallet and their bytes.
const WALLET: [&str; 6] = [
    "vault.ywv",
    "vault.ywv.prev",
    "meta.ywm",
    "meta.ywm.corrupt-17",
    "journal.ywj",
    "journal.ywj.prev",
];
/// What the reset keeps unless the settings move too.
const SETTINGS: [&str; 3] = ["settings.json", "apikeys.ks", "apikeys.ks.tmp"];
/// What it always keeps.
const OTHER: [&str; 2] = ["logs/yw.log", "devtest.fault"];

fn filled() -> MemFiles {
    let files = MemFiles::default();
    for name in WALLET.iter().chain(&SETTINGS).chain(&OTHER) {
        files.put(&data().join(name), name.as_bytes());
    }
    // Beside the data folder: never touched.
    files.put(&Path::new(PARENT).join("other/x"), b"x");
    files
}

#[test]
fn the_names_that_stay() {
    for name in WALLET
        .iter()
        .chain(&["bio.ywb", "bio.ywb.tmp", "vault.ywv.tmp"])
    {
        assert!(stays(name, false), "{name}");
    }
    for name in [
        "vault.ywvx",
        "settings.json",
        "apikeys.ks",
        "logs",
        "reset-1",
    ] {
        assert!(!stays(name, false), "{name}");
    }
    assert!(stays("settings.json.tmp", true) && stays("apikeys.ks", true));
    let files = filled();
    files.put(&data().join("bio.ywb"), b"b");
    // S22's list: `vault.ywv` first, then by name, never `bio.ywb` (deleted before the move).
    assert_eq!(
        candidates(&files, &data(), false),
        [
            "vault.ywv",
            "journal.ywj",
            "journal.ywj.prev",
            "meta.ywm",
            "meta.ywm.corrupt-17",
            "vault.ywv.prev"
        ]
    );
    assert_eq!(candidates(&files, &data(), true).len(), 9);
    assert!(candidates(&files, Path::new("none"), true).is_empty());
}

#[test]
fn the_wallet_files_move_and_the_rest_comes_back() {
    let files = filled();
    let report = move_wallet_files(&files, &data(), STAMP, false).unwrap();
    let folder = Path::new(PARENT).join(format!("reset-{STAMP}"));
    assert_eq!(
        report.folder.as_deref(),
        Some(Path::new(&format!("reset-{STAMP}"))),
        "the name alone, never the app's path"
    );
    assert_eq!(report.moved.first().map(String::as_str), Some("vault.ywv"));
    assert_eq!(report.moved.len(), WALLET.len());
    assert!(!report.settings_moved);
    for name in WALLET {
        assert!(!files.is_file(&data().join(name)), "{name} left behind");
        assert_eq!(files.raw(&folder.join(name)).unwrap(), name.as_bytes());
    }
    for name in SETTINGS.iter().chain(&OTHER) {
        assert_eq!(files.raw(&data().join(name)).unwrap(), name.as_bytes());
        assert!(!files.exists(&folder.join(name)), "{name} kept");
    }
    assert!(files.is_file(&Path::new(PARENT).join("other/x")));
    // Nothing left with a suffix; a start finds nothing to finish.
    assert_eq!(finish_resets(&files, Path::new(PARENT)), (0, 0));

    // The same second again, the settings too: `-2`, and they stay with the wallet files.
    files.put(&data().join("vault.ywv"), b"second");
    let again = move_wallet_files(&files, &data(), STAMP, true).unwrap();
    let second = Path::new(PARENT).join(format!("reset-{STAMP}-2"));
    assert_eq!(
        again.folder.as_deref(),
        Some(Path::new(&format!("reset-{STAMP}-2")))
    );
    assert!(again.settings_moved);
    assert_eq!(again.moved.len(), 4);
    for name in SETTINGS {
        assert!(!files.exists(&data().join(name)), "{name}");
        assert!(files.is_file(&second.join(name)), "{name}");
    }
    for name in OTHER {
        assert!(files.is_file(&data().join(name)), "{name}");
    }
    assert_eq!(files.raw(&folder.join("vault.ywv")).unwrap(), b"vault.ywv");
    // Nothing that stays: no folder, nothing moved.
    let before = files.names();
    let none = move_wallet_files(&files, &data(), "20261211T091531Z", true).unwrap();
    assert_eq!(none.folder, None);
    assert_eq!(files.names(), before);
    // A missing data folder moves nothing either.
    let none = move_wallet_files(&MemFiles::default(), &data(), STAMP, false).unwrap();
    assert_eq!(none.folder, None);
}

/// A data folder (or its parent) that is a link is refused before anything moves; a taken name
/// takes the next number, and none free is refused.
#[test]
fn links_and_taken_names_are_refused() {
    #[derive(Clone)]
    struct LinkAt(MemFiles, PathBuf);

    impl Files for LinkAt {
        fn ensure_dir(&self, dir: &Path) -> Result<(), FsError> {
            self.0.ensure_dir(dir)
        }
        fn reject_link(&self, path: &Path) -> Result<(), FsError> {
            if path == self.1 {
                Err(FsError::Link)
            } else {
                self.0.reject_link(path)
            }
        }
        fn read_limited_no_follow(&self, path: &Path, max: u64) -> Result<Vec<u8>, FsError> {
            self.0.read_limited_no_follow(path, max)
        }
        fn write_new_synced(&self, path: &Path, bytes: &[u8]) -> Result<(), FsError> {
            self.0.write_new_synced(path, bytes)
        }
        fn replace(&self, from: &Path, to: &Path) -> Result<(), FsError> {
            self.0.replace(from, to)
        }
        fn rename_no_replace(&self, from: &Path, to: &Path) -> Result<(), FsError> {
            self.0.rename_no_replace(from, to)
        }
        fn flush_dir(&self, dir: &Path) -> Result<(), FsError> {
            self.0.flush_dir(dir)
        }
        fn remove_file(&self, path: &Path) -> Result<(), FsError> {
            self.0.remove_file(path)
        }
        fn exists(&self, path: &Path) -> bool {
            self.0.exists(path)
        }
        fn is_file(&self, path: &Path) -> bool {
            self.0.is_file(path)
        }
        fn list_dir(&self, dir: &Path) -> Result<Vec<OsString>, FsError> {
            self.0.list_dir(dir)
        }
    }

    for link in [data(), PathBuf::from(PARENT)] {
        let files = filled();
        let before = files.names();
        let linked = LinkAt(files.clone(), link);
        assert_eq!(
            move_wallet_files(&linked, &data(), STAMP, true),
            Err(ResetError::Folder(StorageError::Io(0x1126)))
        );
        assert_eq!(files.names(), before);
    }
    // A link (dangling or not) under the folder's name takes the next number.
    let files = filled();
    let linked = LinkAt(
        files.clone(),
        Path::new(PARENT).join(format!("reset-{STAMP}.keep")),
    );
    let report = move_wallet_files(&linked, &data(), STAMP, false).unwrap();
    assert_eq!(
        report.folder.as_deref(),
        Some(Path::new(&format!("reset-{STAMP}-2")))
    );
    // Every name taken: refused, nothing moved.
    let files = filled();
    for attempt in 1..=9 {
        let name = if attempt == 1 {
            format!("reset-{STAMP}")
        } else {
            format!("reset-{STAMP}-{attempt}")
        };
        files.put(&Path::new(PARENT).join(name).join("x"), b"x");
    }
    let before = files.names();
    assert_eq!(
        move_wallet_files(&files, &data(), STAMP, false),
        Err(ResetError::Folder(StorageError::Io(183)))
    );
    assert_eq!(files.names(), before);
}

/// Files whose every change after the first `budget` ones fails and changes nothing: a process
/// killed there (its later steps, error paths included, do nothing).
#[derive(Clone)]
struct Killed {
    files: MemFiles,
    budget: Arc<Mutex<Option<usize>>>,
    done: Arc<AtomicUsize>,
}

impl Killed {
    fn new(files: MemFiles, budget: Option<usize>) -> Self {
        Self {
            files,
            budget: Arc::new(Mutex::new(budget)),
            done: Arc::default(),
        }
    }

    fn change(&self) -> Result<(), FsError> {
        let mut budget = self.budget.lock().unwrap();
        if let Some(left) = *budget {
            if left == 0 {
                return Err(FsError::Os(9999));
            }
            *budget = Some(left - 1);
        }
        self.done.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

impl Files for Killed {
    fn ensure_dir(&self, dir: &Path) -> Result<(), FsError> {
        self.change()?;
        self.files.ensure_dir(dir)
    }
    fn reject_link(&self, path: &Path) -> Result<(), FsError> {
        self.files.reject_link(path)
    }
    fn read_limited_no_follow(&self, path: &Path, max: u64) -> Result<Vec<u8>, FsError> {
        self.files.read_limited_no_follow(path, max)
    }
    fn write_new_synced(&self, path: &Path, bytes: &[u8]) -> Result<(), FsError> {
        self.change()?;
        self.files.write_new_synced(path, bytes)
    }
    fn replace(&self, from: &Path, to: &Path) -> Result<(), FsError> {
        self.change()?;
        self.files.replace(from, to)
    }
    fn rename_no_replace(&self, from: &Path, to: &Path) -> Result<(), FsError> {
        self.change()?;
        self.files.rename_no_replace(from, to)
    }
    fn flush_dir(&self, dir: &Path) -> Result<(), FsError> {
        self.change()?;
        self.files.flush_dir(dir)
    }
    fn remove_file(&self, path: &Path) -> Result<(), FsError> {
        self.change()?;
        self.files.remove_file(path)
    }
    fn exists(&self, path: &Path) -> bool {
        self.files.exists(path)
    }
    fn is_file(&self, path: &Path) -> bool {
        self.files.is_file(path)
    }
    fn list_dir(&self, dir: &Path) -> Result<Vec<OsString>, FsError> {
        self.files.list_dir(dir)
    }
}

/// Where the old wallet's files are after a kill and the next start's finish.
#[derive(Debug, PartialEq, Eq)]
enum Found {
    /// All in the data folder: the old wallet opens.
    Old,
    /// All in one moved folder, none in the data folder.
    Moved,
}

fn found(files: &MemFiles, include_settings: bool) -> Found {
    let in_data: Vec<&str> = WALLET
        .iter()
        .copied()
        .filter(|name| files.is_file(&data().join(name)))
        .collect();
    let folders: Vec<OsString> = files
        .list_dir(Path::new(PARENT))
        .unwrap()
        .into_iter()
        .filter(|name| name.to_str().is_some_and(|name| name.starts_with("reset-")))
        .collect();
    for folder in &folders {
        let text = folder.to_str().unwrap();
        assert!(
            !text.ends_with(KEEP_SUFFIX) && !text.ends_with(ALL_SUFFIX),
            "the start finished {text}"
        );
    }
    let state = if in_data.len() == WALLET.len() {
        assert!(folders.is_empty(), "a moved folder beside the old wallet");
        Found::Old
    } else {
        assert!(in_data.is_empty(), "a mix: {in_data:?}");
        assert_eq!(folders.len(), 1, "{folders:?}");
        let folder = Path::new(PARENT).join(&folders[0]);
        for name in WALLET {
            assert_eq!(files.raw(&folder.join(name)).unwrap(), name.as_bytes());
        }
        Found::Moved
    };
    // The kept files are back in the data folder (or, moved with the settings, not there).
    for name in SETTINGS {
        let back = files.raw(&data().join(name)).is_some();
        assert_eq!(
            back,
            !(include_settings && state == Found::Moved),
            "{name} in {state:?}"
        );
    }
    for name in OTHER {
        assert_eq!(files.raw(&data().join(name)).unwrap(), name.as_bytes());
    }
    assert!(files.is_file(&Path::new(PARENT).join("other/x")));
    state
}

/// spec/15 §18 124: a process killed after any number of file changes, then started (which
/// finishes a moved folder with its suffix), leaves either the old wallet whole or every wallet
/// file in one moved folder — never a mix — and the kept files back in the data folder.
#[test]
fn a_kill_at_every_step_leaves_the_old_wallet_or_the_moved_set() {
    for include_settings in [false, true] {
        let count = Killed::new(filled(), None);
        move_wallet_files(&count, &data(), STAMP, include_settings).unwrap();
        let steps = count.done.load(Ordering::Relaxed);
        assert!(steps > 6, "{steps}");
        let mut seen = (0, 0);
        for budget in 0..=steps {
            let files = filled();
            let killed = Killed::new(files.clone(), Some(budget));
            let _ = move_wallet_files(&killed, &data(), STAMP, include_settings);
            // The next start, before the data folder is opened.
            finish_resets(&files, Path::new(PARENT));
            match found(&files, include_settings) {
                Found::Old => seen.0 += 1,
                Found::Moved => seen.1 += 1,
            }
        }
        assert!(seen.0 >= 1 && seen.1 >= 1, "{seen:?}");
    }
}

/// 2026-12-11 (A7-4b review): a finish that fails still reports the folder by the name it has
/// after the next start (never the suffixed one) and lists the files where they are; a failed
/// last flush, after the suffix was dropped, is no failure. Before, the report named
/// `reset-<stamp>.keep`, and after a failed last flush it listed no file.
#[test]
fn a_failed_finish_reports_the_name_the_folder_will_have() {
    let name = format!("reset-{STAMP}");
    let count = Killed::new(filled(), None);
    move_wallet_files(&count, &data(), STAMP, false).unwrap();
    let steps = count.done.load(Ordering::Relaxed);
    // 2: the rename and its flush done, the finish's first step (the new data folder) fails;
    // `steps - 1`: only the last change fails, the flush after the suffix was dropped.
    for budget in [2, steps - 1] {
        let files = filled();
        let failing = Killed::new(files.clone(), Some(budget));
        let report = move_wallet_files(&failing, &data(), STAMP, false).unwrap();
        assert_eq!(report.folder.as_deref(), Some(Path::new(&name)), "{budget}");
        assert_eq!(report.moved.len(), WALLET.len(), "{budget}");
        assert_eq!(report.moved.first().map(String::as_str), Some("vault.ywv"));
        assert!(!report.settings_moved);
        finish_resets(&files, Path::new(PARENT));
        assert_eq!(found(&files, false), Found::Moved);
        assert!(files.is_file(&Path::new(PARENT).join(&name).join("vault.ywv")));
    }
}

/// The start's finish puts back only kept names, never a wallet file and never over a name the
/// data folder has (a new wallet's files and settings stay as they are).
#[test]
fn the_start_never_brings_a_wallet_file_back() {
    let files = MemFiles::default();
    let part = Path::new(PARENT).join("reset-x.keep");
    for name in [
        "vault.ywv",
        "meta.ywm",
        "bio.ywb",
        "settings.json",
        "apikeys.ks",
    ] {
        files.put(&part.join(name), b"old");
    }
    files.put(&data().join("vault.ywv"), b"new");
    files.put(&data().join("apikeys.ks"), b"new");
    assert_eq!(finish_resets(&files, Path::new(PARENT)), (1, 0));
    let done = Path::new(PARENT).join("reset-x");
    assert_eq!(files.raw(&data().join("vault.ywv")).unwrap(), b"new");
    assert_eq!(files.raw(&data().join("apikeys.ks")).unwrap(), b"new");
    assert_eq!(files.raw(&data().join("settings.json")).unwrap(), b"old");
    assert!(!files.exists(&data().join("meta.ywm")) && !files.exists(&data().join("bio.ywb")));
    for name in ["vault.ywv", "meta.ywm", "bio.ywb", "apikeys.ks"] {
        assert_eq!(files.raw(&done.join(name)).unwrap(), b"old", "{name}");
    }
    // `.all`: the settings stay with the wallet files.
    let files = MemFiles::default();
    let part = Path::new(PARENT).join("reset-y.all");
    files.put(&part.join("settings.json"), b"old");
    files.put(&part.join("logs/yw.log"), b"log");
    assert_eq!(finish_resets(&files, Path::new(PARENT)), (1, 0));
    assert!(!files.exists(&data().join("settings.json")));
    assert_eq!(files.raw(&data().join("logs/yw.log")).unwrap(), b"log");
    assert!(files.is_file(&Path::new(PARENT).join("reset-y/settings.json")));
    // Other names under the parent are not reset folders.
    let files = MemFiles::default();
    files.put(&Path::new(PARENT).join("keep.keep/settings.json"), b"x");
    assert_eq!(finish_resets(&files, Path::new(PARENT)), (0, 0));
    assert!(files.is_file(&Path::new(PARENT).join("keep.keep/settings.json")));
}
