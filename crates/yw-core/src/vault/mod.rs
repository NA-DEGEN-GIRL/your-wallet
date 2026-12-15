//! vault v3 (D7, D10; spec/02 §4–§10): KEK/DEK byte format, sidecar envelopes, the storage and
//! locked-slot contracts, and the lock state machine with backup confirmation.
//!
//! Patterns ported from `archive/spec-v2.4:crates/secret-core/src/vault.rs` (header AAD, exact
//! parameter rejection, `Cursor`, record codec, backup comparison) and `storage.rs` (generation
//! CAS); the v3 layout itself is new. Since 2026-11-25 (spec/15 §5.2, A2-4b) also [`envelope`],
//! the Android device-key envelope around these files (their inner bytes unchanged), and since
//! 2026-12-04 (spec/02 §5.6, spec/15 §6.2, A5-3) [`bio`], the Android fingerprint-unlock file.
#![deny(clippy::indexing_slicing)]

use core::fmt;

pub use crate::error::{StorageError, VaultError};

pub mod bio;
pub mod envelope;
mod format;
mod session;

pub use format::{check_vault_header, peek_generation};
pub use session::{
    BetweenRuns, DeferredMeta, HardwareKey, ImportedKeys, MnemonicInfo, PasswordChange,
    PendingPassphrase, SidecarCheck, SidecarContents, Vault,
};

/// `vault.ywv` magic.
pub const VAULT_MAGIC: [u8; 8] = *b"YWVLT003";
/// Format version.
pub const VAULT_VERSION: u16 = 3;
/// Header length in bytes.
pub const VAULT_HEADER_LEN: usize = 176;
/// The DEK wrap AAD is `header[0..KEY_BLOCK_END]`.
pub const KEY_BLOCK_END: usize = 82;
/// A payload rewrite keeps `header[0..KEY_SECTION_END]` unchanged.
pub const KEY_SECTION_END: usize = 130;
/// KDF identifier: Argon2id v0x13.
pub const KDF_ID_ARGON2ID_V13: u16 = 1;

/// The `pub` [`Vault`] calls that derive the KEK with Argon2id (they reach
/// `format::derive_kek`), for yw-engine's source check that each holds the platform's memory
/// leave (spec/15 §5.3; `every_argon2_call_holds_the_platform_leave` wants every name in its own
/// table). Pinned to `session.rs` by the test `argon2_fns_are_every_pub_call_that_derives`
/// (2026-12-04 A5-3 review: before, the engine's table was kept by hand only).
#[doc(hidden)]
pub const ARGON2_FNS: [&str; 20] = [
    "add_mnemonic",
    "change_password",
    "check_password",
    "create_wallet",
    "create_with_hardware",
    "create_with_key",
    "generate_mnemonic",
    "import_mnemonic",
    "recover_from_prev",
    "remove_evm_raw_key",
    "remove_hardware_key",
    "remove_imported_key",
    "remove_mnemonic",
    "reveal_evm_private_key",
    "reveal_evm_shared_wif",
    "reveal_imported_key",
    "reveal_mnemonic",
    "reveal_mnemonic_of",
    "seal_bio",
    "unlock",
];
/// Production Argon2id parameters (256 MiB, t = 3, p = 4). Files must match exactly.
pub const KDF_V3: KdfParams = KdfParams {
    m_kib: 262_144,
    t: 3,
    p: 4,
};
/// HKDF salt for the KEK.
pub const HKDF_KEK_SALT: &[u8] = b"your-wallet/v3/kdf";
/// HKDF info for the KEK.
pub const HKDF_KEK_INFO: &[u8] = b"your-wallet/v3/kek";
/// DEK length.
pub const DEK_LEN: usize = 32;
/// Wrapped DEK length (32 + tag 16).
pub const WRAPPED_DEK_LEN: usize = 48;
/// Smallest payload ciphertext (64-byte plaintext + tag).
pub const PAYLOAD_CT_MIN: u32 = 80;
/// Largest payload ciphertext: 16 + 8 × 64 (24-word `Bip39` records, spec/02 §4.6 "여러 복구
/// 단어") + 15 × (57 + 89 + 60) imported keys plus 8 × (25 + 12 + 24 × 48) hardware key
/// references (spec/10 §8) plus the 16-byte tag is 13,146 bytes, plus 15 × 58 imported Zcash
/// keys (tag 6, spec/12 §2.3) = 14,016, plus the 33-byte `PrevDek` block while a DEK rotation is
/// unfinished (spec/02 §4.4) = 14,049; files written before key import never exceed 2,048,
/// before hardware keys 4,096.
pub const PAYLOAD_CT_MAX: u32 = 16_384;
/// Recovery phrases (`Bip39` records) in one vault (2026-11-07: several mnemonics).
pub const MAX_MNEMONICS: usize = 8;
/// At most 8 `Bip39` records plus at most 15 imported keys of each chain (`EvmRawKey`,
/// `SolKey`, `BtcKey`, `ZecKey`) and 8 hardware key references (`HwKey`).
pub const MAX_RECORDS: usize = 76;
/// Locked slot layout: `[0..32)` DEK; the first (primary) `Bip39` record's passphrase at
/// `[32]` present, `[33..35)` length (u16 BE, 0..=256), `[35..291)` bytes, `[291..320)` zero;
/// then 7 entries of 275 bytes for the other records' passphrases from `320`: `[0]` present,
/// `[1..17)` record id, `[17..19)` length, `[19..275)` bytes; `[2245..2304)` zero. The slot is
/// one `VirtualLock` page in yw-app (≤ 4,096 bytes).
pub const SLOT_LEN: usize = 2_304;
/// `meta.ywm` magic.
pub const META_MAGIC: [u8; 8] = *b"YWMETA03";
/// `journal.ywj` magic.
pub const JOURNAL_MAGIC: [u8; 8] = *b"YWJRNL03";
/// Sidecar header length.
pub const SIDECAR_HEADER_LEN: usize = 64;
/// Largest meta plaintext (8 MiB).
pub const META_MAX_PLAINTEXT: usize = 8 * 1_024 * 1_024;
/// Largest journal plaintext (16 MiB).
pub const JOURNAL_MAX_PLAINTEXT: usize = 16 * 1_024 * 1_024;

/// Argon2id parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_kib: u32,
    /// Iterations.
    pub t: u32,
    /// Lanes.
    pub p: u32,
}

/// The three persisted files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKind {
    /// `vault.ywv`.
    Vault,
    /// `meta.ywm`.
    Meta,
    /// `journal.ywj`.
    Journal,
}

/// Durable storage for the three files (spec/02 §6.2), implemented by yw-app over yw-win.
/// (2026-11-25 A2-4a: implemented by yw-engine `file_storage::FileStorage` over the platform's
/// `yw_platform::files::Files`; on Windows yw-app wraps it over `yw_win::file::WinFiles`.)
pub trait VaultStorage: Send {
    /// Reads the main file, `None` if absent.
    ///
    /// # Errors
    ///
    /// A [`StorageError`] for I/O failures.
    fn load(&self, kind: FileKind) -> Result<Option<Vec<u8>>, StorageError>;
    /// Reads `<name>.prev`, `None` if absent.
    ///
    /// # Errors
    ///
    /// A [`StorageError`] for I/O failures.
    fn load_prev(&self, kind: FileKind) -> Result<Option<Vec<u8>>, StorageError>;
    /// `expected_generation = None`: the main file must not exist. `Some(g)`: the main file's
    /// generation (per [`peek_generation`]) must be `g`. On success the previous main bytes become
    /// `<name>.prev`. On a precondition failure nothing is written.
    ///
    /// # Errors
    ///
    /// `AlreadyExists`, `Corrupt`, `GenerationConflict`, `TooLarge` or `Io`.
    fn commit(
        &mut self,
        kind: FileKind,
        expected_generation: Option<u64>,
        bytes: &[u8],
    ) -> Result<(), StorageError>;
    /// Renames the main file to `<name>.corrupt-<now_unix>` (never overwrites).
    ///
    /// # Errors
    ///
    /// A [`StorageError`] for I/O failures.
    fn quarantine(&mut self, kind: FileKind, now_unix: u64) -> Result<(), StorageError>;
    /// The other copies of a sidecar (`Meta`/`Journal`) in the folder that the app keeps for
    /// restoring by hand: the set-aside `<name>.corrupt-<t>` and `<name>.prev.corrupt-<t>`
    /// (spec/02 §6.3 E-VLT-006), and a `<name>.prev` left without a main file (since 2026-12-14,
    /// A7-16 review, also the `<name>.restore.tmp` of a restore cut short, spec/02 §6.2). A DEK
    /// rotation re-seals the ones that open under the previous DEK (spec/02 §4.4 step 3,
    /// 2026-11-13), so a copy restored after a password change still opens. The names are the
    /// storage's own; the default (a storage without such copies) has none.
    ///
    /// # Errors
    ///
    /// A [`StorageError`] when the folder cannot be listed.
    fn copies(&self, kind: FileKind) -> Result<Vec<String>, StorageError> {
        let _ = kind;
        Ok(Vec::new())
    }
    /// Reads one copy named by [`VaultStorage::copies`], `None` if it is gone.
    ///
    /// # Errors
    ///
    /// A [`StorageError`] for I/O failures (`TooLarge` above the sidecar bound).
    fn load_copy(&self, kind: FileKind, name: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let _ = (kind, name);
        Ok(None)
    }
    /// Atomically replaces one copy named by [`VaultStorage::copies`] with `bytes` (temporary
    /// file → flush → replace → folder flush; never a main file or the `.prev` of one).
    ///
    /// # Errors
    ///
    /// A [`StorageError`]; on failure the copy is either the old or the new bytes.
    fn replace_copy(
        &mut self,
        kind: FileKind,
        name: &str,
        bytes: &[u8],
    ) -> Result<(), StorageError> {
        let _ = (kind, name, bytes);
        Err(StorageError::NotFound)
    }
}

/// The single resident secret buffer (D10), backed by a `VirtualLock` page in yw-app.
///
/// Wipe contract: the [`Vault`] zeroizes the whole slot before it releases it — on
/// [`Vault::lock`], when an operation that received a slot fails, when a new session replaces
/// the old slot, and when the `Vault` itself is dropped (`Drop` locks). Implementations need
/// not wipe on their own drop (the yw-app `LockedBox` does so anyway).
pub trait LockedSlot: Send {
    /// Borrows the slot.
    fn bytes(&self) -> &[u8; SLOT_LEN];
    /// Mutably borrows the slot.
    fn bytes_mut(&mut self) -> &mut [u8; SLOT_LEN];
}

/// Externally visible vault state (spec/02 §6.3, §7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultStatus {
    /// No vault and no `.prev`: create or import.
    NoVault,
    /// A structurally valid vault exists; no secrets in memory.
    Locked,
    /// Unlocked DEK; the BIP39 passphrase must be entered.
    PassphraseRequired,
    /// The entered passphrase does not match the stored check value.
    PassphraseMismatch,
    /// Created wallet whose backup is not confirmed: no signing.
    BackupPending,
    /// Fully unlocked; `alt_passphrase` when continuing with a mismatched passphrase.
    Unlocked {
        /// The session uses a passphrase that failed the check value.
        alt_passphrase: bool,
    },
    /// The main vault is damaged (structure, or payload authentication at unlock).
    Corrupt {
        /// Whether `vault.ywv.prev` exists.
        prev_available: bool,
    },
    /// The main vault is missing but `.prev` exists.
    MainMissing,
}

/// Identifier of a payload record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RecordId([u8; 16]);

impl RecordId {
    /// Wraps raw bytes (meta `record_id`).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// Source of an EVM signing key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvmKeySource {
    /// `m/44'/60'/0'/0/i` from the primary (first) mnemonic.
    Derived(crate::bip32::path::AccountIndex),
    /// `m/44'/60'/0'/0/i` from the `Bip39` record `id` (any of the vault's mnemonics; the
    /// accounts of the second and later mnemonics use this, spec/02 §4.6). Signing needs that
    /// mnemonic's backup confirmed (`BackupNotConfirmed`).
    Mnemonic(RecordId, crate::bip32::path::AccountIndex),
    /// An imported raw private key.
    Raw(RecordId),
    /// EVM account `i` (`m/44'/60'/0'/0/i`) held on one or more `YubiKey`s (vault tag 5,
    /// spec/10): the PC has no secret for it. [`Vault::evm_address`] answers from the slot map;
    /// every vault signing path refuses it (`RecordNotFound`) — it is signed only through
    /// `evm::sign::*_card`.
    Hardware(crate::bip32::path::AccountIndex),
}

/// A secp256k1 signing key reference for the chain modules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyRef {
    /// An EVM key.
    Evm(EvmKeySource),
    /// A derived Bitcoin key `m/{purpose}'/{coin}'/{account}'/{chain}/{index}` (the account node
    /// is `coin`, spec/08 §3.1). Imported Bitcoin keys (vault tag 4) are not lent through
    /// `KeyRef`: the Bitcoin signer gets them from `btc::sign::BtcImportedKeys` together with the
    /// record's network, address type and compression (spec/02 §8.4, spec/08 §11.1).
    Btc {
        /// The mnemonic (`None`: the primary one; `Some(id)`: the `Bip39` record `id`,
        /// spec/02 §8.6).
        mnemonic: Option<RecordId>,
        /// Account node (purpose, coin type, account).
        coin: crate::bip32::path::BtcCoin,
        /// Receive or change chain.
        chain: crate::bip32::path::BtcChain,
        /// Non-hardened index.
        index: u32,
    },
    /// A derived Zcash transparent key `m/44'/{133|1}'/{account}'/0/{index}` (spec/12 §2.2).
    Zec {
        /// The mnemonic (`None`: the primary one; `Some(id)`: the `Bip39` record `id`).
        mnemonic: Option<RecordId>,
        /// Coin type `1'` (testnet) instead of `133'`.
        test: bool,
        /// BIP44 account (non-hardened input, hardened in the path).
        account: u32,
        /// Receive index (non-hardened).
        index: u32,
    },
    /// An imported Zcash transparent key (vault tag 6, spec/12 §2.3): the record of `network`
    /// whose compressed public key is `pubkey`.
    ZecImported {
        /// Network of the record.
        network: crate::zec::ZecNetwork,
        /// Compressed public key.
        pubkey: [u8; 33],
    },
}

/// Identifier of the current backup challenge.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ChallengeId([u8; 16]);

impl fmt::Debug for ChallengeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ChallengeId(..)")
    }
}

/// Four 1-based word positions, ascending and distinct.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackupChallenge {
    /// Challenge identifier for `confirm_backup`.
    pub id: ChallengeId,
    /// Word positions (1-based, ascending).
    pub positions: [u8; 4],
}

#[cfg(test)]
pub(crate) mod tests;
