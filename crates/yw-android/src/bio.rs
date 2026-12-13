//! Fingerprint unlock's platform on Android (spec/15 §6.1–§6.3, §3.2; 2026-12-04 A5-4): yw-engine's
//! [`BioPlatform`] over the sealed files, the I/O broker and Java's `BioKeys`.
//!
//! - `bio.ywb` is a `YWK2` envelope of kind [`SealKind::Bio`] under the device key
//!   ([`SealedFiles`]), written atomically (`bio.ywb.tmp` → replace → folder sync); a file that is
//!   no envelope of its kind reads as [`BioRead::Damaged`], a device-key failure is an error.
//! - The fingerprint key `yw.bio.v1` lives in Java's Keystore (per-use authentication,
//!   `BIOMETRIC_STRONG` only, invalidated by enrolment, unlocked device required, `StrongBox` when
//!   present). Its status and delete are Keystore-lane requests ([`Op::BioStatus`],
//!   [`Op::BioDelete`]); a prompt ([`Op::BioSeal`], [`Op::BioOpen`]) is a prompt-lane request the
//!   key worker only submits: a thread of this module waits for its answer and queues it on the
//!   key queue as `BioJob::Answer` with the epoch of the job that asked, so neither the key worker
//!   nor Java's I/O thread ever waits for a person (spec/15 §3.2, correction 24). A cancel (a lock,
//!   a newer prompt) ends that wait and queues nothing.
//! - The prompt's texts come from the engine's catalogue: each at most [`TEXT_MAX`] bytes of
//!   UTF-8, `u16` little-endian length first (Java holds no fixed text, spec/15 §3.3).
//! - Only measured Android versions ([`MEASURED_SDKS`]; owner 2026-12-02, spec/15 §18 91 (1): API
//!   37) and a readable boot identity offer it: anything else is [`BioStatus::Unsupported`] (fail
//!   closed). A software Keystore key is taken only in a test build ([`crate::device::TEST_BAND`]:
//!   the emulator; since the 2026-12-13 A7-9 review also every `-DeviceTest` lab build; never the
//!   start input's build fact — 2026-12-13 A7-10 had a debuggable APK take one too, its review
//!   the same day took that back, spec/15 §18 129 (7)); a release build takes the TEE or
//!   `StrongBox` only.
//!
//! - Fingerprint approval (2026-12-04 A5-5, spec/15 §6.4): its key `yw.confirm.v1` (HMAC-SHA256,
//!   per-use authentication, `BIOMETRIC_STRONG` only, invalidated by enrolment, unlocked device
//!   required) is read, made and deleted on the Keystore lane ([`Op::ConfirmStatus`],
//!   [`Op::ConfirmMake`], [`Op::ConfirmDelete`]); its prompt ([`Op::ConfirmPrompt`]) carries
//!   the approval digest, and Java answers success only with the MAC its fresh `CryptoObject`
//!   computed after a strong fingerprint (level ‖ 32 bytes; the MAC itself is never used, its
//!   length is the proof the key worked).
//!
//! Platform-neutral but for the boot facts (`boot_facts`, Android only); the Windows gate tests
//! the rest over an in-memory `Files` and a Java stand-in.

use core::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use yw_core::error::StorageError;
use yw_core::secret::Zeroizing;
use yw_core::vault::bio::{BioKey, FILE_LEN, WRAPPED_KEY_LEN};
use yw_core::vault::envelope::SealKind;
use yw_engine::events::{KeyJob, KeyQueue};
use yw_engine::logging::{self, Field};
use yw_engine::workers::key::bio::{
    BioFail, BioJob, BioPlatform, BioPrompt, BioRead, BioReply, BioStatus, BioTexts, BootFacts,
    ConfirmKey, KeyLevel,
};
use yw_platform::files::{Files, FsError};

use crate::device_key::{KEY_TIMEOUT, MakeKey};
use crate::io_request::{IoBroker, IoError, Op, PROMPT_CANCELLED, status};
use crate::sealed_files::SealedFiles;

/// `bio.ywb` (spec/15 §5.1).
pub const BIO_NAME: &str = "bio.ywb";
/// Its temporary file.
const BIO_TMP: &str = "bio.ywb.tmp";
/// The Android versions fingerprint unlock was measured on (spec/15 §6.1; owner 2026-12-02: API
/// 37 only). Any other version is not offered.
pub const MEASURED_SDKS: [u32; 1] = [37];
/// The most bytes of one prompt text.
pub const TEXT_MAX: usize = 256;
/// How long a prompt may stay up before it is closed (blocked).
pub const PROMPT_TIMEOUT: Duration = Duration::from_mins(3);
/// The answer of [`Op::BioSeal`]: the key's level and the wrapped bio key.
const SEAL_ANSWER: usize = 1 + WRAPPED_KEY_LEN;
/// The answer of [`Op::BioOpen`]: the bio key.
const OPEN_ANSWER: usize = 32;
/// The answer of [`Op::ConfirmPrompt`] (2026-12-04 A5-5): the key's level and the MAC.
const CONFIRM_ANSWER: usize = 1 + 32;

/// The prompt's texts as the frame carries them (module doc); `None` when one is too long.
#[must_use]
pub fn encode_texts(texts: &BioTexts) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for text in [&texts.title, &texts.subtitle, &texts.cancel] {
        let bytes = text.as_bytes();
        if bytes.len() > TEXT_MAX {
            return None;
        }
        out.extend_from_slice(&u16::try_from(bytes.len()).ok()?.to_le_bytes());
        out.extend_from_slice(bytes);
    }
    Some(out)
}

/// The status answer's two bytes: the strong fingerprint (0 none enrolled, 1 ready, else not
/// usable) and the key (0 absent, 1 present, else unknown).
#[must_use]
pub fn status_of(answer: &[u8]) -> BioStatus {
    match answer {
        [1, 0] => BioStatus::Ready { key: false },
        [1, 1] => BioStatus::Ready { key: true },
        [0, _] => BioStatus::NotEnrolled,
        // Unknown, unusable, a key whose presence the Keystore could not tell: fail closed
        // (never "key: false", which would delete a file that may still work).
        _ => BioStatus::Unsupported,
    }
}

/// The answer of [`Op::ConfirmStatus`] (2026-12-04 A5-5): 0 absent, 1 present and usable, 2
/// present but invalidated (an enrolment changed, `KeyPermanentlyInvalidatedException`), 4
/// present but not set up while the device is locked (2026-12-04 A5-5 review: "back" for an "on"
/// approval, not unknown); anything else is unknown (fail closed: never "absent").
#[must_use]
pub const fn confirm_key_of(answer: &[u8]) -> ConfirmKey {
    match answer {
        [0] => ConfirmKey::Absent,
        [1] => ConfirmKey::Present,
        [2] => ConfirmKey::Invalid,
        [4] => ConfirmKey::Locked,
        _ => ConfirmKey::Unknown,
    }
}

/// A key level byte of the seal answer (`KeyInfo.getSecurityLevel()` as `BioKeys` maps it).
#[must_use]
pub const fn level_of(byte: u8) -> KeyLevel {
    match byte {
        0 => KeyLevel::Software,
        1 => KeyLevel::Tee,
        2 => KeyLevel::StrongBox,
        _ => KeyLevel::Unknown,
    }
}

/// What a prompt's answer means (`None`: cancelled here, nothing to queue).
#[must_use]
pub fn answer_of(
    op: Op,
    result: Result<Zeroizing<Vec<u8>>, IoError>,
) -> Option<Result<BioReply, BioFail>> {
    Some(match result {
        Ok(body) => match (op, body.as_slice()) {
            (Op::BioSeal, [level, wrapped @ ..]) if body.len() == SEAL_ANSWER => {
                let mut copy = [0_u8; WRAPPED_KEY_LEN];
                copy.copy_from_slice(wrapped);
                Ok(BioReply::Sealed {
                    wrapped: copy,
                    level: level_of(*level),
                })
            }
            (Op::BioOpen, key) if key.len() == OPEN_ANSWER => BioKey::from_answer(key)
                .map(BioReply::Opened)
                .ok_or(BioFail::Blocked),
            // 2026-12-04 A5-5: Java sends this only after its fresh CryptoObject's Mac computed
            // the digest's MAC after a strong fingerprint; the MAC is not used.
            (Op::ConfirmPrompt, [level, _mac @ ..]) if body.len() == CONFIRM_ANSWER => {
                Ok(BioReply::Confirmed {
                    level: level_of(*level),
                })
            }
            _ => Err(BioFail::Blocked),
        },
        Err(IoError::Status(PROMPT_CANCELLED)) => return None,
        // The key is gone or no longer opens what it wrapped (a finger added, every finger
        // removed, the device PIN removed, another key's file).
        Err(IoError::Status(status::KEY_MISSING | status::CRYPTO_FAILED)) => Err(BioFail::KeyLost),
        // Back: the negative button, error 5 or 10, the device locked.
        Err(IoError::Status(status::BIO_BACK | status::DEVICE_LOCKED)) => Err(BioFail::Back),
        // Everything else is blocked: a lockout, another error, no answer in time.
        Err(_) => Err(BioFail::Blocked),
    })
}

/// The fingerprint platform (module doc).
pub struct AndroidBio<F, D> {
    sealed: SealedFiles<F, D>,
    broker: &'static IoBroker,
    queue: Arc<KeyQueue>,
    /// The boot identity and the milliseconds since boot.
    facts: fn() -> Option<BootFacts>,
    /// The device's SDK level (`None`: not known yet).
    sdk: fn() -> Option<u32>,
    /// A software key is taken (a test build).
    software_ok: bool,
    /// The prompts up: ticket → broker id.
    prompts: Arc<Mutex<Vec<(u64, u64)>>>,
}

impl<F, D> fmt::Debug for AndroidBio<F, D> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AndroidBio")
    }
}

impl<F, D> AndroidBio<F, D>
where
    F: Files + Send,
    D: MakeKey + Send,
{
    /// The platform over `files`/`device`, `broker` and the key `queue`.
    pub fn new(
        sealed: SealedFiles<F, D>,
        broker: &'static IoBroker,
        queue: Arc<KeyQueue>,
        facts: fn() -> Option<BootFacts>,
        sdk: fn() -> Option<u32>,
        software_ok: bool,
    ) -> Self {
        Self {
            sealed,
            broker,
            queue,
            facts,
            sdk,
            software_ok,
            prompts: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn path(dir: &Path) -> PathBuf {
        dir.join(BIO_NAME)
    }

    fn storage(error: FsError) -> StorageError {
        match error {
            FsError::NotFound => StorageError::NotFound,
            FsError::TooLarge => StorageError::TooLarge,
            FsError::Link => StorageError::Io(0x0000_1126),
            FsError::Os(code) => StorageError::Io(code),
            FsError::Io(_) => StorageError::Io(0xFFFF_FFFF),
        }
    }

    fn io(error: IoError) -> StorageError {
        StorageError::Io(match error {
            IoError::Status(code) => u32::try_from(code).unwrap_or(0),
            _ => 0,
        })
    }

    fn measured(&self) -> bool {
        (self.sdk)().is_some_and(|sdk| MEASURED_SDKS.contains(&sdk))
    }
}

impl<F, D> BioPlatform for AndroidBio<F, D>
where
    F: Files + Send,
    D: MakeKey + Send,
{
    fn boot_facts(&self) -> Option<BootFacts> {
        (self.facts)()
    }

    fn status(&self) -> BioStatus {
        if !self.measured() || (self.facts)().is_none() {
            return BioStatus::Unsupported;
        }
        match self.broker.request(Op::BioStatus, 0, &[], KEY_TIMEOUT) {
            Ok(answer) => status_of(&answer),
            Err(_) => BioStatus::Unsupported,
        }
    }

    fn read(&self, dir: &Path) -> Result<BioRead, StorageError> {
        let max = u64::try_from(FILE_LEN).unwrap_or(u64::MAX);
        match self
            .sealed
            .read_sealed(&Self::path(dir), SealKind::Bio, max)
        {
            Ok(Some(bytes)) => Ok(BioRead::Bytes(bytes)),
            Ok(None) | Err(FsError::TooLarge) => Ok(BioRead::Damaged),
            Err(FsError::NotFound) => Ok(BioRead::Absent),
            Err(error) => Err(Self::storage(error)),
        }
    }

    fn write(&self, dir: &Path, inner: &[u8]) -> Result<(), StorageError> {
        let tmp = dir.join(BIO_TMP);
        match self.sealed.remove_file(&tmp) {
            Ok(()) | Err(FsError::NotFound) => {}
            Err(error) => return Err(Self::storage(error)),
        }
        self.sealed
            .write_sealed(&tmp, SealKind::Bio, inner)
            .and_then(|()| self.sealed.replace(&tmp, &Self::path(dir)))
            .and_then(|()| self.sealed.flush_dir(dir))
            .map_err(Self::storage)
    }

    fn delete(&self, dir: &Path) -> Result<(), StorageError> {
        for path in [Self::path(dir), dir.join(BIO_TMP)] {
            match self.sealed.remove_file(&path) {
                Ok(()) | Err(FsError::NotFound) => {}
                Err(error) => return Err(Self::storage(error)),
            }
        }
        self.sealed.flush_dir(dir).map_err(Self::storage)?;
        self.broker
            .request(Op::BioDelete, 0, &[], KEY_TIMEOUT)
            .map(|_| ())
            .map_err(Self::io)
    }

    fn confirm_key(&self) -> ConfirmKey {
        match self.broker.request(Op::ConfirmStatus, 0, &[], KEY_TIMEOUT) {
            Ok(answer) => confirm_key_of(&answer),
            Err(_) => ConfirmKey::Unknown,
        }
    }

    fn confirm_make(&self) -> Result<KeyLevel, StorageError> {
        match self.broker.request(Op::ConfirmMake, 0, &[], KEY_TIMEOUT) {
            Ok(answer) => match answer.as_slice() {
                [level] => Ok(level_of(*level)),
                _ => Err(StorageError::Io(0)),
            },
            Err(error) => Err(Self::io(error)),
        }
    }

    fn confirm_delete(&self) -> Result<(), StorageError> {
        self.broker
            .request(Op::ConfirmDelete, 0, &[], KEY_TIMEOUT)
            .map(|_| ())
            .map_err(Self::io)
    }

    fn prompt(&self, ticket: u64, epoch: u64, request: BioPrompt<'_>) -> bool {
        let (op, head, texts, limit) = match request {
            BioPrompt::Seal { key, texts } => (Op::BioSeal, &key.expose()[..], texts, SEAL_ANSWER),
            BioPrompt::Open { wrapped, texts } => (Op::BioOpen, &wrapped[..], texts, OPEN_ANSWER),
            BioPrompt::Confirm { digest, texts } => {
                (Op::ConfirmPrompt, &digest[..], texts, CONFIRM_ANSWER)
            }
        };
        let Some(encoded) = encode_texts(texts) else {
            return false;
        };
        let mut body = Zeroizing::new(Vec::with_capacity(head.len().saturating_add(encoded.len())));
        body.extend_from_slice(head);
        body.extend_from_slice(&encoded);
        let Ok(id) = self.broker.submit_prompt(op, &body, limit) else {
            return false;
        };
        drop(body);
        if let Ok(mut prompts) = self.prompts.lock() {
            prompts.push((ticket, id));
        }
        let broker = self.broker;
        let queue = Arc::clone(&self.queue);
        let prompts = Arc::clone(&self.prompts);
        let waiter = std::thread::Builder::new()
            .name("yw-bio".to_owned())
            .spawn(move || {
                let result = broker.wait_prompt(id, PROMPT_TIMEOUT);
                if let Ok(mut prompts) = prompts.lock() {
                    prompts.retain(|(_, other)| *other != id);
                }
                if let Some(answer) = answer_of(op, result) {
                    queue.push(epoch, KeyJob::Bio(BioJob::Answer { ticket, answer }));
                }
            });
        if waiter.is_err() {
            // 2026-12-04 (A5-4 review): no thread will take the answer, so the broker forgets the
            // prompt at once (and Java closes it if it took it) and its pair goes; before, the
            // cancelled entry kept the one prompt place for the life of the process.
            logging::warn("key", "bio.waiter_failed", &[]);
            if let Ok(mut prompts) = self.prompts.lock() {
                prompts.retain(|(_, other)| *other != id);
            }
            self.broker.forget_prompt(id);
            return false;
        }
        true
    }

    fn cancel(&self, ticket: u64) {
        let ids: Vec<u64> = self.prompts.lock().map_or_else(
            |_| Vec::new(),
            |prompts| {
                prompts
                    .iter()
                    .filter(|(other, _)| *other == ticket)
                    .map(|(_, id)| *id)
                    .collect()
            },
        );
        for id in ids {
            self.broker.cancel_prompt(id);
        }
    }

    fn level_ok(&self, level: KeyLevel) -> bool {
        let ok = match level {
            KeyLevel::Tee | KeyLevel::StrongBox => true,
            KeyLevel::Software => self.software_ok,
            KeyLevel::Unknown => false,
        };
        if !ok {
            logging::warn(
                "key",
                "bio.level",
                &[("level", Field::Word(level_word(level)))],
            );
        }
        ok
    }
}

const fn level_word(level: KeyLevel) -> &'static str {
    match level {
        KeyLevel::Software => "software",
        KeyLevel::Tee => "tee",
        KeyLevel::StrongBox => "strongbox",
        KeyLevel::Unknown => "unknown",
    }
}

/// The boot facts on Android (spec/15 §6.3, §2.4): the first 8 bytes (little-endian) of the
/// SHA-256 of the kernel's per-boot id `/proc/sys/kernel/random/boot_id` and `CLOCK_BOOTTIME`.
/// `None` when either cannot be read (no fingerprint then; fail closed).
#[cfg(target_os = "android")]
pub(crate) fn boot_facts() -> Option<BootFacts> {
    Some(BootFacts {
        boot_count: boot_id()?,
        elapsed_ms: crate::boottime::now_ms()?,
    })
}

/// This boot's identity on Android: the first 8 bytes (little-endian) of the SHA-256 of
/// `/proc/sys/kernel/random/boot_id`, `None` when it cannot be read. Also the device-key
/// record's boot (2026-12-12 A7-7 review, `crate::key_check`).
#[cfg(target_os = "android")]
pub(crate) fn boot_id() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let id = text.trim();
    if id.len() != 36
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
    {
        return None;
    }
    let hash = yw_core::codec::sha256(id.as_bytes());
    let mut first = [0_u8; 8];
    first.copy_from_slice(hash.get(..8)?);
    Some(u64::from_le_bytes(first))
}

/// The device's SDK level from the newest facts (`crate::device`).
#[cfg(target_os = "android")]
pub(crate) fn sdk() -> Option<u32> {
    crate::device::current().map(|facts| facts.sdk)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;

    use yw_core::secret::Zeroizing;
    use yw_engine::events::{KeyJob, KeyQueue};
    use yw_engine::workers::key::bio::{
        BioFail, BioJob, BioPlatform, BioPrompt, BioRead, BioReply, BioStatus, BioTexts, BootFacts,
        ConfirmKey, DIGEST_LEN, KeyLevel,
    };

    use super::{AndroidBio, answer_of, confirm_key_of, encode_texts, status_of};
    use crate::io_request::{IoBroker, IoError, Op, PROMPT_CANCELLED, parse_frame, status};
    use crate::sealed_files::SealedFiles;
    use crate::sealed_files::testing::{FakeKey, MemFiles};

    const DIR: &str = "data/v3";

    #[expect(clippy::unnecessary_wraps, reason = "the `facts` fn type")]
    fn facts() -> Option<BootFacts> {
        Some(BootFacts {
            boot_count: 4,
            elapsed_ms: 1_000,
        })
    }

    #[expect(clippy::unnecessary_wraps, reason = "the `sdk` fn type")]
    const fn api37() -> Option<u32> {
        Some(37)
    }

    #[expect(clippy::unnecessary_wraps, reason = "the `sdk` fn type")]
    const fn api36() -> Option<u32> {
        Some(36)
    }

    fn texts() -> BioTexts {
        BioTexts {
            title: "지문".to_owned(),
            subtitle: "s".to_owned(),
            cancel: "취소".to_owned(),
        }
    }

    fn platform(
        files: &MemFiles,
        sdk: fn() -> Option<u32>,
    ) -> (
        AndroidBio<MemFiles, FakeKey>,
        &'static IoBroker,
        Arc<KeyQueue>,
    ) {
        let broker: &'static IoBroker = Box::leak(Box::new(IoBroker::new()));
        let queue = Arc::new(KeyQueue::default());
        let bio = AndroidBio::new(
            SealedFiles::new(files.clone(), FakeKey::default()),
            broker,
            Arc::clone(&queue),
            facts,
            sdk,
            false,
        );
        (bio, broker, queue)
    }

    /// The texts' frame part, the status bytes, the level bytes and every prompt answer status
    /// (spec/15 §6.4 (2)): a lost key drops, back and blocked keep, a cancel queues nothing.
    #[test]
    fn the_wire_parts() {
        let encoded = encode_texts(&texts()).unwrap();
        assert_eq!(&encoded[..2], &6_u16.to_le_bytes());
        assert_eq!(encoded.len(), 2 + 6 + 2 + 1 + 2 + 6);
        let long = BioTexts {
            title: "a".repeat(super::TEXT_MAX + 1),
            ..texts()
        };
        assert!(encode_texts(&long).is_none());
        assert_eq!(status_of(&[1, 1]), BioStatus::Ready { key: true });
        assert_eq!(status_of(&[1, 0]), BioStatus::Ready { key: false });
        assert_eq!(status_of(&[0, 1]), BioStatus::NotEnrolled);
        for bad in [&[1, 2][..], &[2, 1], &[1], &[], &[1, 1, 0]] {
            assert_eq!(status_of(bad), BioStatus::Unsupported, "{bad:?}");
        }
        assert_eq!(super::level_of(0), KeyLevel::Software);
        assert_eq!(super::level_of(1), KeyLevel::Tee);
        assert_eq!(super::level_of(2), KeyLevel::StrongBox);
        assert_eq!(super::level_of(9), KeyLevel::Unknown);
        let fail = |code| answer_of(Op::BioOpen, Err(IoError::Status(code))).map(Result::err);
        assert_eq!(fail(status::KEY_MISSING), Some(Some(BioFail::KeyLost)));
        assert_eq!(fail(status::CRYPTO_FAILED), Some(Some(BioFail::KeyLost)));
        assert_eq!(fail(status::BIO_BACK), Some(Some(BioFail::Back)));
        assert_eq!(fail(status::DEVICE_LOCKED), Some(Some(BioFail::Back)));
        assert_eq!(fail(status::BIO_BLOCKED), Some(Some(BioFail::Blocked)));
        assert_eq!(fail(status::KEY_FAILED), Some(Some(BioFail::Blocked)));
        assert_eq!(fail(status::OTHER), Some(Some(BioFail::Blocked)));
        assert_eq!(fail(PROMPT_CANCELLED), None);
        assert!(matches!(
            answer_of(Op::BioOpen, Err(IoError::Timeout)),
            Some(Err(BioFail::Blocked))
        ));
        assert!(matches!(
            answer_of(Op::BioOpen, Ok(Zeroizing::new(vec![1; 31]))),
            Some(Err(BioFail::Blocked))
        ));
        assert!(matches!(
            answer_of(Op::BioOpen, Ok(Zeroizing::new(vec![1; 32]))),
            Some(Ok(BioReply::Opened(_)))
        ));
        let mut seal = vec![2_u8];
        seal.extend_from_slice(&[9; 60]);
        assert!(matches!(
            answer_of(Op::BioSeal, Ok(Zeroizing::new(seal))),
            Some(Ok(BioReply::Sealed {
                wrapped: [9, ..],
                level: KeyLevel::StrongBox
            }))
        ));
    }

    /// Fingerprint approval's wire parts (2026-12-04 A5-5, spec/15 §6.4): the key's status byte
    /// (anything but 0, 1, 2 and, since the A5-5 review, 4 (locked) is unknown, never absent), and the prompt's answer: success only as
    /// level ‖ 32-byte MAC, every status as the unlock's branches.
    #[test]
    fn the_confirm_wire_parts() {
        assert_eq!(confirm_key_of(&[0]), ConfirmKey::Absent);
        assert_eq!(confirm_key_of(&[1]), ConfirmKey::Present);
        assert_eq!(confirm_key_of(&[2]), ConfirmKey::Invalid);
        assert_eq!(confirm_key_of(&[4]), ConfirmKey::Locked);
        for bad in [&[3][..], &[5], &[], &[0, 0], &[1, 1], &[4, 4]] {
            assert_eq!(confirm_key_of(bad), ConfirmKey::Unknown, "{bad:?}");
        }
        let mut good = vec![1_u8];
        good.extend_from_slice(&[7; 32]);
        assert!(matches!(
            answer_of(Op::ConfirmPrompt, Ok(Zeroizing::new(good))),
            Some(Ok(BioReply::Confirmed {
                level: KeyLevel::Tee
            }))
        ));
        for bad in [vec![], vec![1], vec![1; 32], vec![1; 34]] {
            assert!(
                matches!(
                    answer_of(Op::ConfirmPrompt, Ok(Zeroizing::new(bad.clone()))),
                    Some(Err(BioFail::Blocked))
                ),
                "{}",
                bad.len()
            );
        }
        // An open's or a seal's answer is never a confirmation.
        let mut seal = vec![1_u8];
        seal.extend_from_slice(&[9; 32]);
        assert!(!matches!(
            answer_of(Op::BioOpen, Ok(Zeroizing::new(seal))),
            Some(Ok(BioReply::Confirmed { .. }))
        ));
        let fail = |code| answer_of(Op::ConfirmPrompt, Err(IoError::Status(code))).map(Result::err);
        assert_eq!(fail(status::KEY_MISSING), Some(Some(BioFail::KeyLost)));
        assert_eq!(fail(status::CRYPTO_FAILED), Some(Some(BioFail::KeyLost)));
        assert_eq!(fail(status::BIO_BACK), Some(Some(BioFail::Back)));
        assert_eq!(fail(status::DEVICE_LOCKED), Some(Some(BioFail::Back)));
        assert_eq!(fail(status::BIO_BLOCKED), Some(Some(BioFail::Blocked)));
        assert_eq!(fail(status::OTHER), Some(Some(BioFail::Blocked)));
        assert_eq!(fail(PROMPT_CANCELLED), None);
    }

    /// The confirm key's status, make and delete are Keystore-lane requests with no body; a Java
    /// error reads as unknown (status) or an error (make, delete); the prompt carries the digest
    /// and its texts and answers through the key queue like the others.
    #[test]
    fn the_confirm_key_and_its_prompt() {
        let files = MemFiles::default();
        let (bio, broker, queue) = platform(&files, api37);
        let java = std::thread::spawn(move || {
            let mut ops = Vec::new();
            for answer in [
                (status::OK, vec![1]),
                (status::OTHER, vec![]),
                (status::OK, vec![2]),
                (status::OK, vec![1, 2]),
                (status::OK, vec![]),
                (status::KEY_FAILED, vec![]),
            ] {
                let frame = broker.take(Duration::from_secs(5)).unwrap();
                let (op, _, id, body) = parse_frame(&frame).unwrap();
                assert!(body.is_empty());
                ops.push(op);
                broker.complete(id, answer.0, Zeroizing::new(answer.1));
            }
            ops
        });
        assert_eq!(bio.confirm_key(), ConfirmKey::Present);
        assert_eq!(bio.confirm_key(), ConfirmKey::Unknown);
        assert_eq!(bio.confirm_make().unwrap(), KeyLevel::StrongBox);
        assert!(bio.confirm_make().is_err());
        bio.confirm_delete().unwrap();
        assert!(bio.confirm_delete().is_err());
        assert_eq!(
            java.join().unwrap(),
            [
                Op::ConfirmStatus.number(),
                Op::ConfirmStatus.number(),
                Op::ConfirmMake.number(),
                Op::ConfirmMake.number(),
                Op::ConfirmDelete.number(),
                Op::ConfirmDelete.number(),
            ]
        );
        let digest = [0x5a_u8; DIGEST_LEN];
        let texts = texts();
        assert!(bio.prompt(
            3,
            9,
            BioPrompt::Confirm {
                digest: &digest,
                texts: &texts
            }
        ));
        let frame = broker.take(Duration::from_secs(5)).unwrap();
        let (op, _, id, body) = parse_frame(&frame).unwrap();
        assert_eq!(op, Op::ConfirmPrompt.number());
        assert_eq!(&body[..DIGEST_LEN], &digest[..]);
        assert_eq!(&body[DIGEST_LEN..], &encode_texts(&texts).unwrap()[..]);
        let mut answer = vec![1_u8];
        answer.extend_from_slice(&[4; 32]);
        broker.complete(id, status::OK, Zeroizing::new(answer));
        let (epoch, job) = queue.pop().unwrap();
        assert_eq!(epoch, 9);
        assert!(matches!(
            job,
            KeyJob::Bio(BioJob::Answer {
                ticket: 3,
                answer: Ok(BioReply::Confirmed {
                    level: KeyLevel::Tee
                })
            })
        ));
    }

    /// `bio.ywb` is sealed on disk (never its inner bytes), written through its temporary file,
    /// read back, read as damaged when it is no envelope, and deleted with the key (Java's delete
    /// after the file's); an unmeasured version or no boot identity offers nothing; a software key
    /// is refused outside a test build.
    #[test]
    fn the_file_the_status_and_the_delete() {
        let files = MemFiles::default();
        let dir = Path::new(DIR);
        let (bio, broker, _queue) = platform(&files, api37);
        assert!(matches!(bio.read(dir), Ok(BioRead::Absent)));
        bio.write(dir, &[5; yw_core::vault::bio::FILE_LEN]).unwrap();
        let raw = files.raw(&dir.join("bio.ywb")).unwrap();
        assert_ne!(&raw[..], &[5; yw_core::vault::bio::FILE_LEN][..]);
        assert!(files.raw(&dir.join("bio.ywb.tmp")).is_none());
        let Ok(BioRead::Bytes(read)) = bio.read(dir) else {
            unreachable!("read back");
        };
        assert_eq!(&read[..], &[5; yw_core::vault::bio::FILE_LEN][..]);
        files.put(&dir.join("bio.ywb"), b"plain");
        assert!(matches!(bio.read(dir), Ok(BioRead::Damaged)));
        // The status asks Java; the delete removes the file, then asks Java to delete the key.
        let java = std::thread::spawn(move || {
            let mut ops = Vec::new();
            for _ in 0..2 {
                let frame = broker.take(Duration::from_secs(5)).unwrap();
                let (op, _, id, body) = parse_frame(&frame).unwrap();
                assert!(body.is_empty());
                ops.push(op);
                let answer = if op == Op::BioStatus.number() {
                    vec![1, 1]
                } else {
                    Vec::new()
                };
                broker.complete(id, status::OK, Zeroizing::new(answer));
            }
            ops
        });
        assert_eq!(bio.status(), BioStatus::Ready { key: true });
        bio.delete(dir).unwrap();
        assert!(files.raw(&dir.join("bio.ywb")).is_none());
        assert_eq!(
            java.join().unwrap(),
            [Op::BioStatus.number(), Op::BioDelete.number()]
        );
        let (old, _, _) = platform(&files, api36);
        assert_eq!(old.status(), BioStatus::Unsupported);
        assert!(!bio.level_ok(KeyLevel::Software));
        assert!(!bio.level_ok(KeyLevel::Unknown));
        assert!(bio.level_ok(KeyLevel::Tee) && bio.level_ok(KeyLevel::StrongBox));
    }

    /// A prompt returns at once; its answer reaches the key queue with the asking job's epoch and
    /// ticket; a cancelled one queues nothing and Java gets a cancel frame.
    #[test]
    fn a_prompt_answers_through_the_key_queue() {
        let files = MemFiles::default();
        let (bio, broker, queue) = platform(&files, api37);
        let wrapped = [8_u8; 60];
        let texts = texts();
        assert!(bio.prompt(
            7,
            41,
            BioPrompt::Open {
                wrapped: &wrapped,
                texts: &texts
            }
        ));
        let frame = broker.take(Duration::from_secs(5)).unwrap();
        let (op, _, id, body) = parse_frame(&frame).unwrap();
        assert_eq!(op, Op::BioOpen.number());
        assert_eq!(&body[..60], &wrapped[..]);
        assert_eq!(&body[60..], &encode_texts(&texts).unwrap()[..]);
        broker.complete(id, status::OK, Zeroizing::new(vec![3; 32]));
        let (epoch, job) = queue.pop().unwrap();
        assert_eq!(epoch, 41);
        assert!(matches!(
            job,
            KeyJob::Bio(BioJob::Answer {
                ticket: 7,
                answer: Ok(BioReply::Opened(_))
            })
        ));
        // A cancel: nothing queued, Java gets op 6 for the id.
        assert!(bio.prompt(
            8,
            42,
            BioPrompt::Open {
                wrapped: &wrapped,
                texts: &texts
            }
        ));
        let frame = broker.take(Duration::from_secs(5)).unwrap();
        let id = parse_frame(&frame).unwrap().2;
        bio.cancel(8);
        let frame = broker.take(Duration::from_secs(5)).unwrap();
        assert_eq!(
            parse_frame(&frame).map(|(op, _, other, _)| (op, other)),
            Some((Op::Cancel.number(), id))
        );
        assert!(!broker.complete(id, status::OK, Zeroizing::new(vec![3; 32])));
        std::thread::sleep(Duration::from_millis(100));
        assert!(queue.is_empty());
    }
}
