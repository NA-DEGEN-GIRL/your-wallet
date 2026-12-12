//! When a device key counts as lost (2026-12-12 A7-7, spec/15 §5.2, §18 127): the record that
//! lets a definite device-key status ("missing" or "failed") count only when it came again in a
//! fresh process **after the phone restarted**, so a passing Keystore failure never leads to
//! the key-lost screen and its restore.
//!
//! - A load whose vault the device key refused with `KEY_MISSING` or `KEY_FAILED` (Java gives
//!   those for an unwrap only while the phone is unlocked, and only for a cause that cannot pass:
//!   no alias, no key, not a secret key, a key permanently invalidated; a locked phone is
//!   `DEVICE_LOCKED`, any other Keystore failure `OTHER`, `DeviceKeys.unwrap`) is
//!   [`DeviceKeyCheck::Lost`] only when the record [`RECORD_NAME`] in the data folder holds the
//!   same status from another process ([`process_id`]) **and another boot** ([`boot_id`]); else
//!   the record is (re)written with this process's id and boot (a record of this boot from
//!   another process is kept as it is) and the answer is [`DeviceKeyCheck::Unconfirmed`].
//! - Any other error leaves the record as it is ([`DeviceKeyCheck::NotLost`]): a timeout or a
//!   locked phone between two definite answers neither confirms nor forgets.
//! - A load that opened the folder removes the record: a one-time failure is forgotten.
//! - Without a process id (the OS random source failed), without this boot's id (the kernel's
//!   `boot_id` cannot be read) or with a record that cannot be written or read as one, the
//!   answer is never `Lost` (fail closed: the restore is not offered).
//!
//! 2026-12-12 (A7-7 review): another boot is needed, not only another process. Before, a second
//! process of the same boot confirmed — and the screen that asked to open the app again sent the
//! person to make one at once, so a Keystore outage that outlasts an app restart (keystore2
//! wedged until a reboot) could show the key-lost screen and its restore, whose moved files no
//! screen of this app brings back. The screen now asks for a restart of the phone.
//!
//! The record is a plain file of fixed words, no secret: `yw-keycheck 2 <code> <process> <boot>`
//! (the storage code as 8 hex digits, the process id as 32, the boot id as 16). It is no sealed
//! name, so it neither blocks nor makes a device key (`crate::sealed_files`), and a reset keeps
//! it in the new data folder (`crate::reset_move`), where the next load that opens removes it. A
//! record of the first form `yw-keycheck 1` (the A7-7 build, no boot) is read as no record.
//! Nothing here reads, moves or deletes a wallet file or a key.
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
const MAGIC: &str = "yw-keycheck 2";
/// The record's length: the magic, a space, 8 hex digits, a space, 32 hex digits, a space, 16
/// hex digits, a newline.
const RECORD_LEN: usize = MAGIC.len() + 1 + 8 + 1 + 32 + 1 + 16 + 1;

/// This process's id: 16 random bytes made once (`None` when the OS random source failed).
#[must_use]
pub fn process_id() -> Option<[u8; 16]> {
    static ID: OnceLock<Option<[u8; 16]>> = OnceLock::new();
    *ID.get_or_init(|| yw_core::entropy::random_nonzero_id().ok())
}

/// This boot's id (2026-12-12 A7-7 review): on Android the kernel's `boot_id` as `crate::bio`
/// reads it; `None` when it cannot be read and on every other system (never "lost" then).
#[must_use]
pub fn boot_id() -> Option<u64> {
    #[cfg(target_os = "android")]
    {
        crate::bio::boot_id()
    }
    #[cfg(not(target_os = "android"))]
    {
        None
    }
}

/// The facts of one record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Record {
    code: u32,
    process: [u8; 16],
    boot: u64,
}

/// The record's text.
fn record(seen: Record) -> String {
    format!(
        "{MAGIC} {:08x} {} {:016x}\n",
        seen.code,
        yw_core::hex::encode(&seen.process),
        seen.boot
    )
}

/// The record of a record's bytes, `None` for anything else.
fn parse(bytes: &[u8]) -> Option<Record> {
    if bytes.len() != RECORD_LEN {
        return None;
    }
    let text = core::str::from_utf8(bytes).ok()?;
    let rest = text.strip_prefix(MAGIC)?.strip_prefix(' ')?;
    let rest = rest.strip_suffix('\n')?;
    let mut words = rest.split(' ');
    let (Some(code), Some(process), Some(boot), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return None;
    };
    let hex = |word: &str, len: usize| {
        word.len() == len && word.bytes().all(|byte| byte.is_ascii_hexdigit())
    };
    if !hex(code, 8) || !hex(boot, 16) {
        return None;
    }
    Some(Record {
        code: u32::from_str_radix(code, 16).ok()?,
        process: yw_core::hex::decode_array::<16>(process).ok()?,
        boot: u64::from_str_radix(boot, 16).ok()?,
    })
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
/// for a load that opened; `process` is this process's id and `boot` this boot's.
pub fn check<F: Files>(
    files: &F,
    dir: &Path,
    process: Option<[u8; 16]>,
    boot: Option<u64>,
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
    let (Some(process), Some(boot)) = (process, boot) else {
        return DeviceKeyCheck::Unconfirmed;
    };
    let before = files
        .read_limited_no_follow(&path, RECORD_LEN as u64)
        .ok()
        .and_then(|bytes| parse(&bytes));
    if let Some(seen) = before.filter(|seen| seen.code == code) {
        if seen.process != process && seen.boot != boot {
            return DeviceKeyCheck::Lost;
        }
        // This boot or this process saw it already: kept, so the boot it was first seen in
        // stays the one a later boot is compared with.
        return DeviceKeyCheck::Unconfirmed;
    }
    // A new record (or another status): written whole, then put in place.
    let tmp = dir.join(RECORD_TMP);
    let _ = files.remove_file(&tmp);
    let text = record(Record {
        code,
        process,
        boot,
    });
    let written = files
        .write_new_synced(&tmp, text.as_bytes())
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
    const BOOT1: Option<u64> = Some(0x1111);
    const BOOT2: Option<u64> = Some(0x2222);
    const BOOT3: Option<u64> = Some(0x3333);
    const MISSING: VaultError = VaultError::Storage(StorageError::Io(DEVICE_KEY_MISSING));
    const FAILED: VaultError = VaultError::Storage(StorageError::Io(DEVICE_KEY_FAILED));
    const LOCKED: VaultError = VaultError::Storage(StorageError::Io(0x7977_0004));
    const TIMEOUT: VaultError = VaultError::Storage(StorageError::Io(0x7977_0100));
    const CRYPTO: VaultError = VaultError::Storage(StorageError::Io(0x7977_0003));
    const OTHER: VaultError = VaultError::Storage(StorageError::Io(0x7977_0006));

    fn dir() -> &'static Path {
        Path::new(DIR)
    }

    /// spec/15 §5.2 (2026-12-12 A7-7, review): the same definite status in a fresh process
    /// after a restart of the phone is the key-lost screen; the first time, again in the same
    /// process, and in another process of the same boot (an app restart inside one Keystore
    /// outage), it is not.
    #[test]
    fn the_same_status_after_a_restart_is_lost() {
        for error in [MISSING, FAILED] {
            let files = MemFiles::default();
            assert_eq!(
                check(&files, dir(), A, BOOT1, Some(error)),
                DeviceKeyCheck::Unconfirmed
            );
            assert_eq!(
                check(&files, dir(), A, BOOT1, Some(error)),
                DeviceKeyCheck::Unconfirmed
            );
            // Same code, another process, too soon (the same boot): not yet.
            assert_eq!(
                check(&files, dir(), B, BOOT1, Some(error)),
                DeviceKeyCheck::Unconfirmed
            );
            assert_eq!(
                check(&files, dir(), C, BOOT1, Some(error)),
                DeviceKeyCheck::Unconfirmed
            );
            assert_eq!(
                files.raw(&dir().join(RECORD_NAME)).unwrap(),
                record(Record {
                    code: definite(error).unwrap(),
                    process: [1; 16],
                    boot: 0x1111,
                })
                .as_bytes(),
                "the first sight is kept"
            );
            assert_eq!(
                check(&files, dir(), B, BOOT2, Some(error)),
                DeviceKeyCheck::Lost
            );
            assert_eq!(
                check(&files, dir(), C, BOOT3, Some(error)),
                DeviceKeyCheck::Lost
            );
            assert_eq!(files.names(), [RECORD_NAME]);
        }
    }

    /// A one-time failure: the next load that opens forgets it, so a later failure asks again.
    #[test]
    fn a_load_that_opens_forgets_the_record() {
        let files = MemFiles::default();
        assert_eq!(
            check(&files, dir(), A, BOOT1, Some(MISSING)),
            DeviceKeyCheck::Unconfirmed
        );
        assert_eq!(
            check(&files, dir(), B, BOOT2, None),
            DeviceKeyCheck::NotLost
        );
        assert!(files.names().is_empty());
        assert_eq!(
            check(&files, dir(), C, BOOT3, Some(MISSING)),
            DeviceKeyCheck::Unconfirmed
        );
    }

    /// Another definite status replaces the record (the same status twice is needed); a
    /// passing error between two definite answers neither confirms nor forgets.
    #[test]
    fn only_the_same_definite_status_confirms() {
        let files = MemFiles::default();
        assert_eq!(
            check(&files, dir(), A, BOOT1, Some(MISSING)),
            DeviceKeyCheck::Unconfirmed
        );
        assert_eq!(
            check(&files, dir(), B, BOOT2, Some(FAILED)),
            DeviceKeyCheck::Unconfirmed
        );
        assert_eq!(
            check(&files, dir(), C, BOOT3, Some(MISSING)),
            DeviceKeyCheck::Unconfirmed
        );
        for passing in [
            LOCKED,
            TIMEOUT,
            CRYPTO,
            OTHER,
            VaultError::Malformed,
            VaultError::OutOfMemory,
        ] {
            assert_eq!(
                check(&files, dir(), B, BOOT2, Some(passing)),
                DeviceKeyCheck::NotLost
            );
        }
        assert_eq!(
            check(&files, dir(), B, BOOT2, Some(MISSING)),
            DeviceKeyCheck::Lost
        );
    }

    /// Fail closed: no process id, no boot id, a damaged record, a record of the first form or
    /// one that cannot be written never gives `Lost`.
    #[test]
    fn no_process_or_boot_id_or_no_record_is_never_lost() {
        let files = MemFiles::default();
        for (process, boot) in [(None, BOOT1), (A, None), (None, None)] {
            for _ in 0..3 {
                assert_eq!(
                    check(&files, dir(), process, boot, Some(MISSING)),
                    DeviceKeyCheck::Unconfirmed
                );
            }
        }
        assert!(files.names().is_empty());
        let path = dir().join(RECORD_NAME);
        for bad in [
            b"yw-keycheck 2 79770001 0101010101010101010101010101010 0000000000001111\n".to_vec(),
            b"yw-keycheck 2 79770001 01010101010101010101010101010101 000000000001111\n".to_vec(),
            b"yw-keycheck 2 79770001 01010101010101010101010101010101 000000000000111g\n".to_vec(),
            b"yw-keycheck 3 79770001 01010101010101010101010101010101 0000000000001111\n".to_vec(),
            b"yw-keycheck 2 7977000g 01010101010101010101010101010101 0000000000001111\n".to_vec(),
            b"yw-keycheck 2 79770001 01010101010101010101010101010101 0000000000001111".to_vec(),
            b"yw-keycheck 2 79770001 01010101010101010101010101010101  000000000001111\n".to_vec(),
            // The A7-7 build's form, which had no boot.
            b"yw-keycheck 1 79770001 01010101010101010101010101010101\n".to_vec(),
            Vec::new(),
        ] {
            files.put(&path, &bad);
            assert_eq!(
                check(&files, dir(), B, BOOT2, Some(MISSING)),
                DeviceKeyCheck::Unconfirmed
            );
            // Rewritten as this process's record: a process of a later boot confirms.
            assert_eq!(
                check(&files, dir(), C, BOOT3, Some(MISSING)),
                DeviceKeyCheck::Lost
            );
        }
        assert_eq!(
            files.raw(&path).unwrap(),
            b"yw-keycheck 2 79770001 02020202020202020202020202020202 0000000000002222\n"
        );
    }

    /// The record round-trips and is the fixed length; the ids are made once.
    #[test]
    fn the_record_is_fixed_words() {
        let seen = Record {
            code: DEVICE_KEY_FAILED,
            process: [0xab; 16],
            boot: u64::MAX,
        };
        let text = record(seen);
        assert_eq!(text.len(), RECORD_LEN);
        assert_eq!(parse(text.as_bytes()), Some(seen));
        assert!(process_id().is_some());
        assert_eq!(process_id(), process_id());
        assert_eq!(boot_id(), None, "no boot id off Android");
    }
}
