//! `bio.ywb`, the fingerprint-unlock file of the Android app (spec/02 §5.6, spec/15 §6.2;
//! 2026-12-04 A5-3, D23 = spec/15 §18 72). Windows never writes or reads it.
//!
//! The platform's Keystore key `yw.bio.v1` (per-use, strong-biometric only) wraps a fresh random
//! 32-byte **bio key** ([`BioKey`]); Rust seals the DEK with that bio key, so the DEK never passes
//! through Java (spec/15 §3.2). The file also carries the last-full-password record
//! ([`BootFacts`]: boot identity and time since boot), in the clear but authenticated under a
//! key derived from the DEK, so only a holder of the DEK — a session that checked the password —
//! can write or extend it, while the shell can read it before a fingerprint to skip a prompt
//! that would only end in "password needed" ([`password_due_hint`]; 2026-12-04 A5-3 review:
//! before, the record was sealed and readable only after the touch).
//!
//! Layout (integers little-endian, `FILE_LEN` = 228 bytes; the file on disk sits inside a
//! `YWK2` envelope of kind [`super::envelope::SealKind::Bio`]):
//!
//! | offset | length | field |
//! |---:|---:|---|
//! | 0 | 4 | `"YWB2"` |
//! | 4 | 1 | version, 1 |
//! | 5 | 1 | kind, 1 (unlock) |
//! | 6 | 2 | wrapped-key length, 60 |
//! | 8 | 60 | wrapped bio key: Keystore GCM `iv(12) ‖ ct(32) ‖ tag(16)` (the platform's bytes) |
//! | 68 | 32 | `SHA-256(vault header[0..130])`, the key section it was made for |
//! | 100 | 24 | DEK nonce |
//! | 124 | 48 | XChaCha20-Poly1305(bio key, DEK nonce, DEK, AAD = `"your-wallet/v3/bio-dek"` ‖ bytes 0..124) |
//! | 172 | 24 | record nonce |
//! | 196 | 16 | record: boot identity u64 ‖ elapsed ms u64 (in the clear) |
//! | 212 | 16 | tag: XChaCha20-Poly1305(record key, record nonce, empty message, AAD = `"your-wallet/v3/bio-record"` ‖ bytes 0..212) |
//!
//! record key = HKDF-SHA256(salt = none, ikm = DEK, info = `"your-wallet/v3/bio-record"`).
//!
//! The section hash is compared with the hash of the vault file in hand before any key is used:
//! a password change (`Rewrap`) changes `header[0..130]`, so a file made before it is
//! [`BioError::Stale`] (it must still be deleted before the `Rewrap`, spec/15 §6.3: the old DEK
//! it holds still opens copies made before the change). A `PayloadRewrite` keeps the section, so
//! ordinary writes do not touch it.
#![deny(clippy::indexing_slicing)]
#![deny(clippy::arithmetic_side_effects)]

use core::fmt;

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Key, Tag, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::KEY_SECTION_END;
use crate::entropy::{OsRandom, RandomSource, random_array_with, random_secret32_with};
use crate::error::{KeyError, VaultError};

/// The magic of a `bio.ywb` (`YWB1` was the never-used first design, spec/15 §6.2).
pub const MAGIC: [u8; 4] = *b"YWB2";
/// The only version this build writes and reads.
pub const VERSION: u8 = 1;
/// The only kind: fingerprint unlock.
pub const KIND_UNLOCK: u8 = 1;
/// A wrapped bio key: Keystore GCM `iv(12) ‖ ct(32) ‖ tag(16)`.
pub const WRAPPED_KEY_LEN: usize = 60;
/// The whole file.
pub const FILE_LEN: usize = 228;
/// A full password check older than this asks for the password again (72 hours, spec/15 §6.3).
pub const PASSWORD_MAX_AGE_MS: u64 = 259_200_000;

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const HASH_AT: usize = 68;
const DEK_NONCE_AT: usize = 100;
const DEK_AT: usize = 124;
const RECORD_NONCE_AT: usize = 172;
const RECORD_AT: usize = 196;
const RECORD_LEN: usize = 16;
const RECORD_TAG_AT: usize = 212;
const DEK_AAD: &[u8] = b"your-wallet/v3/bio-dek";
const RECORD_AAD: &[u8] = b"your-wallet/v3/bio-record";
const HKDF_RECORD_INFO: &[u8] = b"your-wallet/v3/bio-record";
const INTERNAL: VaultError = VaultError::Key(KeyError::Internal);

/// The 32-byte bio key: made here when fingerprint unlock is turned on (sent once to the platform
/// to be wrapped), and the platform's unwrap answer after a fingerprint. Wiped on drop; `Debug`
/// shows nothing.
pub struct BioKey(Zeroizing<[u8; 32]>);

impl BioKey {
    /// A fresh key from the OS CSPRNG (a stuck generator is refused).
    ///
    /// # Errors
    ///
    /// [`KeyError::RandomnessUnavailable`].
    pub fn generate() -> Result<Self, KeyError> {
        Self::generate_with(&mut OsRandom)
    }

    pub(crate) fn generate_with(rng: &mut impl RandomSource) -> Result<Self, KeyError> {
        Ok(Self(random_secret32_with(rng)?))
    }

    /// The platform's unwrap answer: exactly 32 bytes, copied (the caller wipes its buffer).
    #[must_use]
    pub fn from_answer(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 32 {
            return None;
        }
        let mut key = Zeroizing::new([0_u8; 32]);
        key.copy_from_slice(bytes);
        Some(Self(key))
    }

    /// The bytes, for the platform's wrap request only (spec/15 §3.2: the bio key is the second
    /// secret a Keystore request may carry; never the DEK).
    #[must_use]
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for BioKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BioKey(..)")
    }
}

/// When a full password check happened, or now: the device's boot identity and the milliseconds
/// since that boot (Android: `Settings.Global.BOOT_COUNT` or a value adb cannot set, A5-4
/// decides, and `SystemClock.elapsedRealtime`; the shell reads them, spec/15 §6.3). Neither
/// follows the wall clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootFacts {
    /// Which boot: only compared for equality (a boot count, or 8 bytes of a hash of the
    /// kernel's per-boot id, spec/15 §6.3, 2026-12-04 A5-3 review).
    pub boot_count: u64,
    /// Milliseconds since this boot (deep sleep counted).
    pub elapsed_ms: u64,
}

/// Why the record asks for the password; the file stays (a password unlock refreshes it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordDue {
    /// Another boot since the last full password check.
    Reboot,
    /// 72 hours or more since it ([`PASSWORD_MAX_AGE_MS`]).
    Expired,
    /// The time since boot is before it (a clock that went back): never trusted.
    Backwards,
}

/// Why `bio.ywb` did not give the DEK. Every case means "use the password"; the first three also
/// mean the file is useless and goes (with its Keystore key, spec/15 §6.2). No bytes, no key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BioError {
    /// Not a `bio.ywb` this build reads (magic, version, kind, length).
    Damaged,
    /// Made for another vault key section (a password change, another wallet, a restored vault).
    Stale,
    /// The bio key does not open the DEK, or the record does not open with that DEK.
    Refused,
    /// The record asks for the password; the file is fine.
    PasswordDue(PasswordDue),
    /// The vault's own answer (state, structure, storage): as the password path would give it.
    Vault(VaultError),
}

impl BioError {
    /// Whether the file is useless and should be deleted (with its Keystore key).
    #[must_use]
    pub const fn drops_file(self) -> bool {
        matches!(self, Self::Damaged | Self::Stale | Self::Refused)
    }
}

impl fmt::Display for BioError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Damaged => formatter.write_str("fingerprint file damaged"),
            Self::Stale => formatter.write_str("fingerprint file made for another vault key"),
            Self::Refused => formatter.write_str("fingerprint file refused"),
            Self::PasswordDue(PasswordDue::Reboot) => {
                formatter.write_str("password needed after a restart")
            }
            Self::PasswordDue(PasswordDue::Expired) => {
                formatter.write_str("password needed after 72 hours")
            }
            Self::PasswordDue(PasswordDue::Backwards) => {
                formatter.write_str("password needed: the clock went back")
            }
            Self::Vault(error) => fmt::Display::fmt(error, formatter),
        }
    }
}

impl std::error::Error for BioError {}

impl From<VaultError> for BioError {
    fn from(error: VaultError) -> Self {
        Self::Vault(error)
    }
}

/// A DEK taken out of `bio.ywb` (wiped on drop, `Debug` shows nothing, not `Clone`). Only
/// [`super::Vault::open_bio`] makes one and only [`super::Vault::unlock_with_dek`] uses it: it is
/// proven only by the vault payload's AEAD open there.
pub struct BioDek {
    dek: Zeroizing<[u8; 32]>,
    section: [u8; 32],
    /// The vault's lock epoch when it was opened (2026-12-04 A5-3 review): a lock in between
    /// makes it useless (`Vault::unlock_with_dek` refuses it).
    epoch: u64,
}

impl BioDek {
    pub(crate) fn dek(&self) -> &[u8; 32] {
        &self.dek
    }

    /// The key-section hash the file was opened against.
    pub(crate) const fn section(&self) -> &[u8; 32] {
        &self.section
    }

    /// The lock epoch it was opened in.
    pub(crate) const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The same DEK, stamped with the vault's lock epoch at the open.
    pub(crate) fn stamped(mut self, epoch: u64) -> Self {
        self.epoch = epoch;
        self
    }
}

impl fmt::Debug for BioDek {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BioDek(..)")
    }
}

/// `SHA-256(header[0..130])` of vault bytes whose structure the caller checked.
pub(crate) fn key_section_hash(vault: &[u8]) -> Result<[u8; 32], VaultError> {
    let section = vault.get(..KEY_SECTION_END).ok_or(VaultError::Malformed)?;
    Ok(Sha256::digest(section).into())
}

/// Whether `record` still stands at `now`, else why the password is due.
pub(crate) fn due(record: BootFacts, now: BootFacts) -> Option<PasswordDue> {
    if now.boot_count != record.boot_count {
        return Some(PasswordDue::Reboot);
    }
    let Some(age) = now.elapsed_ms.checked_sub(record.elapsed_ms) else {
        return Some(PasswordDue::Backwards);
    };
    (age >= PASSWORD_MAX_AGE_MS).then_some(PasswordDue::Expired)
}

fn record_key(dek: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let mut key = Zeroizing::new([0_u8; 32]);
    Hkdf::<Sha256>::new(None, dek)
        .expand(HKDF_RECORD_INFO, key.as_mut())
        .map_err(|_| INTERNAL)?;
    Ok(key)
}

fn aad(label: &[u8], bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(label.len().saturating_add(bytes.len()));
    out.extend_from_slice(label);
    out.extend_from_slice(bytes);
    out
}

fn seal_in_place(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<[u8; TAG_LEN], VaultError> {
    let tag = XChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt_in_place_detached(XNonce::from_slice(nonce), aad, buffer)
        .map_err(|_| INTERNAL)?;
    let mut out = [0_u8; TAG_LEN];
    out.copy_from_slice(tag.as_slice());
    Ok(out)
}

fn open_in_place(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> bool {
    XChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt_in_place_detached(XNonce::from_slice(nonce), aad, buffer, Tag::from_slice(tag))
        .is_ok()
}

/// The parts of a file whose fixed fields this build knows.
struct Parts<'a> {
    bytes: &'a [u8],
    section: [u8; 32],
    dek_nonce: [u8; NONCE_LEN],
    sealed_dek: [u8; 32],
    dek_tag: [u8; TAG_LEN],
    record_nonce: [u8; NONCE_LEN],
    record: [u8; RECORD_LEN],
    record_tag: [u8; TAG_LEN],
}

fn array<const N: usize>(bytes: &[u8], at: usize) -> Result<[u8; N], BioError> {
    let end = at.checked_add(N).ok_or(BioError::Damaged)?;
    bytes
        .get(at..end)
        .and_then(|slice| <[u8; N]>::try_from(slice).ok())
        .ok_or(BioError::Damaged)
}

fn parts(bytes: &[u8]) -> Result<Parts<'_>, BioError> {
    if bytes.len() != FILE_LEN {
        return Err(BioError::Damaged);
    }
    let [m0, m1, m2, m3, version, kind, len_lo, len_hi] = array::<8>(bytes, 0)?;
    let length = u16::try_from(WRAPPED_KEY_LEN).map_err(|_| BioError::Damaged)?;
    if [m0, m1, m2, m3] != MAGIC
        || version != VERSION
        || kind != KIND_UNLOCK
        || u16::from_le_bytes([len_lo, len_hi]) != length
    {
        return Err(BioError::Damaged);
    }
    Ok(Parts {
        bytes,
        section: array(bytes, HASH_AT)?,
        dek_nonce: array(bytes, DEK_NONCE_AT)?,
        sealed_dek: array(bytes, DEK_AT)?,
        dek_tag: array(bytes, DEK_AT.saturating_add(32))?,
        record_nonce: array(bytes, RECORD_NONCE_AT)?,
        record: array(bytes, RECORD_AT)?,
        record_tag: array(bytes, RECORD_TAG_AT)?,
    })
}

/// The wrapped bio key of a `bio.ywb` (inner bytes) whose fixed fields this build knows: what the
/// platform unwraps after a fingerprint. Nothing secret.
///
/// # Errors
///
/// [`BioError::Damaged`].
pub fn wrapped_key(bytes: &[u8]) -> Result<[u8; WRAPPED_KEY_LEN], BioError> {
    parts(bytes)?;
    array(bytes, 8)
}

/// Whether the record of a `bio.ywb` (inner bytes) whose fixed fields this build knows asks for
/// the password at `now`, read **without** authentication (2026-12-04 A5-3 review, spec/15
/// §6.3): the shell asks it before a fingerprint prompt, so after a reboot or 72 hours it asks
/// for the password at once instead of a touch that [`super::Vault::open_bio`] would refuse.
/// Only that skip may follow it: `open_bio` checks the authenticated record and stays the
/// deciding check (a record edited to look fresh fails its tag there, `Refused`).
///
/// # Errors
///
/// [`BioError::Damaged`].
pub fn password_due_hint(bytes: &[u8], now: BootFacts) -> Result<Option<PasswordDue>, BioError> {
    Ok(due(facts(&parts(bytes)?.record), now))
}

/// The DEK, when the bio key opens it for `section` (the hash of the vault file in hand: the
/// AAD is built from it, not from the stored copy, which was compared with it before).
fn open_dek(
    key: &BioKey,
    parts: &Parts<'_>,
    section: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, BioError> {
    let mut covered = Vec::with_capacity(DEK_AT);
    covered.extend_from_slice(parts.bytes.get(..HASH_AT).ok_or(BioError::Damaged)?);
    covered.extend_from_slice(section);
    covered.extend_from_slice(&parts.dek_nonce);
    let mut dek = Zeroizing::new(parts.sealed_dek);
    if !open_in_place(
        key.expose(),
        &parts.dek_nonce,
        &aad(DEK_AAD, &covered),
        dek.as_mut(),
        &parts.dek_tag,
    ) {
        return Err(BioError::Refused);
    }
    Ok(dek)
}

/// The record's two numbers (not yet authenticated).
fn facts(record: &[u8; RECORD_LEN]) -> BootFacts {
    let [
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        e0,
        e1,
        e2,
        e3,
        e4,
        e5,
        e6,
        e7,
    ] = *record;
    BootFacts {
        boot_count: u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
        elapsed_ms: u64::from_le_bytes([e0, e1, e2, e3, e4, e5, e6, e7]),
    }
}

/// The record, when its tag opens under `dek`: proof that a holder of that DEK wrote bytes
/// 0..212 (the record itself among them).
fn open_record(dek: &[u8; 32], parts: &Parts<'_>) -> Result<BootFacts, BioError> {
    let key = record_key(dek)?;
    let covered = parts.bytes.get(..RECORD_TAG_AT).ok_or(BioError::Damaged)?;
    if !open_in_place(
        &key,
        &parts.record_nonce,
        &aad(RECORD_AAD, covered),
        &mut [],
        &parts.record_tag,
    ) {
        return Err(BioError::Refused);
    }
    Ok(facts(&parts.record))
}

/// Appends the record part (nonce, record, tag) to the first 172 bytes in `out`.
fn append_record(
    out: &mut Vec<u8>,
    dek: &[u8; 32],
    at: BootFacts,
    nonce: &[u8; NONCE_LEN],
) -> Result<(), VaultError> {
    if out.len() != RECORD_NONCE_AT {
        return Err(INTERNAL);
    }
    out.extend_from_slice(nonce);
    out.extend_from_slice(&at.boot_count.to_le_bytes());
    out.extend_from_slice(&at.elapsed_ms.to_le_bytes());
    if out.len() != RECORD_TAG_AT {
        return Err(INTERNAL);
    }
    let covered = aad(RECORD_AAD, out);
    let key = record_key(dek)?;
    let tag = seal_in_place(&key, nonce, &covered, &mut [])?;
    out.extend_from_slice(&tag);
    Ok(())
}

/// Seals `dek` for `section` with `key` and the record `at` (fresh nonces).
pub(crate) fn seal_with(
    rng: &mut impl RandomSource,
    key: &BioKey,
    wrapped: &[u8; WRAPPED_KEY_LEN],
    section: &[u8; 32],
    dek: &[u8; 32],
    at: BootFacts,
) -> Result<Vec<u8>, VaultError> {
    let dek_nonce = random_array_with::<NONCE_LEN>(rng)?;
    let record_nonce = random_array_with::<NONCE_LEN>(rng)?;
    seal_parts(key, wrapped, section, dek, at, &dek_nonce, &record_nonce)
}

fn seal_parts(
    key: &BioKey,
    wrapped: &[u8; WRAPPED_KEY_LEN],
    section: &[u8; 32],
    dek: &[u8; 32],
    at: BootFacts,
    dek_nonce: &[u8; NONCE_LEN],
    record_nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, VaultError> {
    let length = u16::try_from(WRAPPED_KEY_LEN).map_err(|_| INTERNAL)?;
    let mut out = Vec::with_capacity(FILE_LEN);
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&[VERSION, KIND_UNLOCK]);
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(wrapped);
    out.extend_from_slice(section);
    out.extend_from_slice(dek_nonce);
    let covered = aad(DEK_AAD, &out);
    let mut sealed = Zeroizing::new(*dek);
    let tag = seal_in_place(key.expose(), dek_nonce, &covered, sealed.as_mut())?;
    out.extend_from_slice(sealed.as_slice());
    out.extend_from_slice(&tag);
    append_record(&mut out, dek, at, record_nonce)?;
    // Self-check: the new bytes open to the same DEK and record (spec/02 §4.4's rule for writes).
    let parts = parts(&out).map_err(|_| INTERNAL)?;
    let reopened = open_dek(key, &parts, section).map_err(|_| INTERNAL)?;
    let record = open_record(&reopened, &parts).map_err(|_| INTERNAL)?;
    if out.len() != FILE_LEN || reopened.as_slice().ct_eq(dek).unwrap_u8() != 1 || record != at {
        return Err(INTERNAL);
    }
    Ok(out)
}

/// Opens `bytes` for the vault key section `section` at `now`: structure, then the section, then
/// the DEK under `key`, then the record under that DEK, then its age.
pub(crate) fn open(
    key: &BioKey,
    bytes: &[u8],
    section: &[u8; 32],
    now: BootFacts,
) -> Result<BioDek, BioError> {
    let parts = parts(bytes)?;
    if parts.section != *section {
        return Err(BioError::Stale);
    }
    let dek = open_dek(key, &parts, section)?;
    let record = open_record(&dek, &parts)?;
    if let Some(reason) = due(record, now) {
        return Err(BioError::PasswordDue(reason));
    }
    Ok(BioDek {
        dek,
        section: *section,
        epoch: 0,
    })
}

/// The same file with a new record `at` (a fresh record nonce), for a session that checked the
/// password and holds `dek` (once per password check, `Vault::refresh_bio`). The file must be for `section` and its record must open under `dek`
/// (so its first 172 bytes were written by a holder of that DEK); the sealed DEK is kept as is.
pub(crate) fn refresh_with(
    rng: &mut impl RandomSource,
    bytes: &[u8],
    section: &[u8; 32],
    dek: &[u8; 32],
    at: BootFacts,
) -> Result<Vec<u8>, BioError> {
    let parts = parts(bytes)?;
    if parts.section != *section {
        return Err(BioError::Stale);
    }
    open_record(dek, &parts)?;
    let nonce = random_array_with::<NONCE_LEN>(rng).map_err(VaultError::from)?;
    let mut out = Vec::with_capacity(FILE_LEN);
    out.extend_from_slice(bytes.get(..RECORD_NONCE_AT).ok_or(BioError::Damaged)?);
    append_record(&mut out, dek, at, &nonce)?;
    let reparsed = self::parts(&out).map_err(|_| BioError::Vault(INTERNAL))?;
    if open_record(dek, &reparsed).map_err(|_| BioError::Vault(INTERNAL))? != at {
        return Err(BioError::Vault(INTERNAL));
    }
    Ok(out)
}

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "test vectors index fixed offsets")]
mod tests;
