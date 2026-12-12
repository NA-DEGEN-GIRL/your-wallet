//! When a device key counts as lost (2026-12-12 A7-7, spec/15 §5.2, §18 127): the record that
//! lets a definite device-key status ("missing" or "failed") count only when it came again in a
//! fresh process, so a passing Keystore failure never leads to the key-lost screen and its
//! restore.
//!
//! - A load whose vault the device key refused with `KEY_MISSING` or `KEY_FAILED` (Java gives
//!   those for an unwrap only while the phone is unlocked; a locked phone is `DEVICE_LOCKED`,
//!   `DeviceKeys.unwrap`) is [`DeviceKeyCheck::Lost`] only when the record [`RECORD_NAME`] in the
//!   data folder holds the same status from another process ([`process_id`]); else the record is
//!   (re)written with this process's id and the answer is [`DeviceKeyCheck::Unconfirmed`].
//! - Any other error leaves the record as it is ([`DeviceKeyCheck::NotLost`]): a timeout or a
//!   locked phone between two definite answers neither confirms nor forgets.
//! - A load that opened the folder removes the record: a one-time failure is forgotten.
//! - Without a process id (the OS random source failed) or with a record that cannot be written
//!   or read as one, the answer is never `Lost` (fail closed: the restore is not offered).
//!
//! The record is a plain file of fixed words, no secret: `yw-keycheck 1 <code> <process>` (the
//! storage code as 8 hex digits, the process id as 32). It is no sealed name, so it neither
//! blocks nor makes a device key (`crate::sealed_files`), and a reset keeps it in the new data
//! folder (`crate::reset_move`), where the next load that opens removes it. Nothing here reads,
//! moves or deletes a wallet file or a key.
//! Platform-neutral: tested on the Windows gate in memory.
#![forbid(unsafe_code)]

use std::path::Path;
use std::sync::OnceLock;

use yw_core::error::{StorageError, VaultError};
use yw_engine::workers::key::platform::{DEVICE_KEY_FAILED, DEVICE_KEY_MISSING, DeviceKeyCheck};
use yw_platform::files::Files;

/// The record's file name in the data folder.
pub const RECORD_NAME: &str = "keycheck";
/// Its temporary name while it is written.
const RECORD_TMP: &str = "keycheck.tmp";
/// The record's first words.
const MAGIC: &str = "yw-keycheck 1";
/// The record's length: the magic, a space, 8 hex digits, a space, 32 hex digits, a newline.
const RECORD_LEN: usize = MAGIC.len() + 1 + 8 + 1 + 32 + 1;

/// This process's id: 16 random bytes made once (`None` when the OS random source failed).
#[must_use]
pub fn process_id() -> Option<[u8; 16]> {
    static ID: OnceLock<Option<[u8; 16]>> = OnceLock::new();
    *ID.get_or_init(|| yw_core::entropy::random_nonzero_id().ok())
}

/// The record of `code` made by `process`.
fn record(code: u32, process: [u8; 16]) -> String {
    format!("{MAGIC} {code:08x} {}\n", yw_core::hex::encode(&process))
}

/// The `(code, process)` of a record's bytes, `None` for anything else.
fn parse(bytes: &[u8]) -> Option<(u32, [u8; 16])> {
    if bytes.len() != RECORD_LEN {
        return None;
    }
    let text = core::str::from_utf8(bytes).ok()?;
    let rest = text.strip_prefix(MAGIC)?.strip_prefix(' ')?;
    let rest = rest.strip_suffix('\n')?;
    let (code, process) = rest.split_once(' ')?;
    if code.len() != 8 || !code.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let code = u32::from_str_radix(code, 16).ok()?;
    let process = yw_core::hex::decode_array::<16>(process).ok()?;
    Some((code, process))
}

/// The definite device-key status of a load's error, if it is one.
const fn definite(error: VaultError) -> Option<u32> {
    match error {
        VaultError::Storage(StorageError::Io(code @ (DEVICE_KEY_MISSING | DEVICE_KEY_FAILED))) => {
            Some(code)
        }
        _ => None,
    }
}

/// What the load of `dir` says about the device key (module doc): `failed` is its error, `None`
/// for a load that opened; `process` is this process's id.
pub fn check<F: Files>(
    files: &F,
    dir: &Path,
    process: Option<[u8; 16]>,
    failed: Option<VaultError>,
) -> DeviceKeyCheck {
    let path = dir.join(RECORD_NAME);
    let Some(error) = failed else {
        if files.exists(&path) {
            // Best effort: a record left behind only asks once more before the screen.
            let _ = files.remove_file(&path);
            let _ = files.flush_dir(dir);
        }
        return DeviceKeyCheck::NotLost;
    };
    let Some(code) = definite(error) else {
        return DeviceKeyCheck::NotLost;
    };
    let Some(process) = process else {
        return DeviceKeyCheck::Unconfirmed;
    };
    let before = files
        .read_limited_no_follow(&path, RECORD_LEN as u64)
        .ok()
        .and_then(|bytes| parse(&bytes));
    if let Some((seen, by)) = before {
        if seen == code && by != process {
            return DeviceKeyCheck::Lost;
        }
        if seen == code {
            return DeviceKeyCheck::Unconfirmed;
        }
    }
    // A new record (or another status): written whole, then put in place.
    let tmp = dir.join(RECORD_TMP);
    let _ = files.remove_file(&tmp);
    let written = files
        .write_new_synced(&tmp, record(code, process).as_bytes())
        .and_then(|()| files.replace(&tmp, &path))
        .and_then(|()| files.flush_dir(dir));
    if written.is_err() {
        let _ = files.remove_file(&tmp);
    }
    DeviceKeyCheck::Unconfirmed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sealed_files::testing::MemFiles;

    const DIR: &str = "data/v3";
    const A: Option<[u8; 16]> = Some([1; 16]);
    const B: Option<[u8; 16]> = Some([2; 16]);
    const C: Option<[u8; 16]> = Some([3; 16]);
    const MISSING: VaultError = VaultError::Storage(StorageError::Io(DEVICE_KEY_MISSING));
    const FAILED: VaultError = VaultError::Storage(StorageError::Io(DEVICE_KEY_FAILED));
    const LOCKED: VaultError = VaultError::Storage(StorageError::Io(0x7977_0004));
    const TIMEOUT: VaultError = VaultError::Storage(StorageError::Io(0x7977_0100));
    const CRYPTO: VaultError = VaultError::Storage(StorageError::Io(0x7977_0003));

    fn dir() -> &'static Path {
        Path::new(DIR)
    }

    /// spec/15 §5.2 (2026-12-12 A7-7): the same definite status in a second process is the
    /// key-lost screen; the first time, and again in the same process, it is not.
    #[test]
    fn the_same_status_in_a_fresh_process_is_lost() {
        for error in [MISSING, FAILED] {
            let files = MemFiles::default();
            assert_eq!(
                check(&files, dir(), A, Some(error)),
                DeviceKeyCheck::Unconfirmed
            );
            assert_eq!(
                check(&files, dir(), A, Some(error)),
                DeviceKeyCheck::Unconfirmed
            );
            assert_eq!(check(&files, dir(), B, Some(error)), DeviceKeyCheck::Lost);
            assert_eq!(check(&files, dir(), C, Some(error)), DeviceKeyCheck::Lost);
            assert_eq!(files.names(), [RECORD_NAME]);
        }
    }

    /// A one-time failure: the next load that opens forgets it, so a later failure asks again.
    #[test]
    fn a_load_that_opens_forgets_the_record() {
        let files = MemFiles::default();
        assert_eq!(
            check(&files, dir(), A, Some(MISSING)),
            DeviceKeyCheck::Unconfirmed
        );
        assert_eq!(check(&files, dir(), B, None), DeviceKeyCheck::NotLost);
        assert!(files.names().is_empty());
        assert_eq!(
            check(&files, dir(), C, Some(MISSING)),
            DeviceKeyCheck::Unconfirmed
        );
    }

    /// Another definite status replaces the record (the same status twice is needed); a
    /// passing error between two definite answers neither confirms nor forgets.
    #[test]
    fn only_the_same_definite_status_confirms() {
        let files = MemFiles::default();
        assert_eq!(
            check(&files, dir(), A, Some(MISSING)),
            DeviceKeyCheck::Unconfirmed
        );
        assert_eq!(
            check(&files, dir(), B, Some(FAILED)),
            DeviceKeyCheck::Unconfirmed
        );
        assert_eq!(
            check(&files, dir(), C, Some(MISSING)),
            DeviceKeyCheck::Unconfirmed
        );
        for passing in [
            LOCKED,
            TIMEOUT,
            CRYPTO,
            VaultError::Malformed,
            VaultError::OutOfMemory,
        ] {
            assert_eq!(
                check(&files, dir(), B, Some(passing)),
                DeviceKeyCheck::NotLost
            );
        }
        assert_eq!(check(&files, dir(), B, Some(MISSING)), DeviceKeyCheck::Lost);
    }

    /// Fail closed: no process id, a damaged record or one that cannot be written never gives
    /// `Lost`.
    #[test]
    fn no_process_id_or_no_record_is_never_lost() {
        let files = MemFiles::default();
        for _ in 0..3 {
            assert_eq!(
                check(&files, dir(), None, Some(MISSING)),
                DeviceKeyCheck::Unconfirmed
            );
        }
        assert!(files.names().is_empty());
        let path = dir().join(RECORD_NAME);
        for bad in [
            b"yw-keycheck 1 79770001 0101010101010101010101010101010\n".to_vec(),
            b"yw-keycheck 2 79770001 01010101010101010101010101010101\n".to_vec(),
            b"yw-keycheck 1 7977000g 01010101010101010101010101010101\n".to_vec(),
            b"yw-keycheck 1 79770001 01010101010101010101010101010101".to_vec(),
            Vec::new(),
        ] {
            files.put(&path, &bad);
            assert_eq!(
                check(&files, dir(), B, Some(MISSING)),
                DeviceKeyCheck::Unconfirmed
            );
            // Rewritten as this process's record: a third process confirms.
            assert_eq!(check(&files, dir(), C, Some(MISSING)), DeviceKeyCheck::Lost);
        }
        assert_eq!(
            files.raw(&path).unwrap(),
            b"yw-keycheck 1 79770001 02020202020202020202020202020202\n"
        );
    }

    /// The record round-trips and is the fixed length.
    #[test]
    fn the_record_is_fixed_words() {
        let text = record(DEVICE_KEY_FAILED, [0xab; 16]);
        assert_eq!(text.len(), RECORD_LEN);
        assert_eq!(
            parse(text.as_bytes()),
            Some((DEVICE_KEY_FAILED, [0xab; 16]))
        );
        assert!(process_id().is_some());
        assert_eq!(process_id(), process_id());
    }
}
