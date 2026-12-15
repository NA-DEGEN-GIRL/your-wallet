//! Cross-thread queues (spec/04 §1.2–§1.3): the UI event queue with its doorbell message, and the
//! key worker's job queue where `Lock` jumps to the front and cancels everything still queued.
//! Secret buffers travel only by move inside `Zeroizing` values.

use std::collections::VecDeque;
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use yw_core::approval::{Approved, TokenMeta};
use yw_core::btc::SendPlan;
use yw_core::error::{KeyError, VaultError};
use yw_core::evm::address::Address;
use yw_core::evm::amount::U256;
use yw_core::evm::sign::SignError;
use yw_core::journal::btc::BtcRecord;
use yw_core::journal::evm::{EvmRecord, GroupKey, Role, Transition};
use yw_core::journal::sol::{SolRecord, SolTransition};
use yw_core::keyimport::{BtcKeyInfo, ImportChain, ImportPreview, ImportSpec};
use yw_core::secret::{SecretString, Zeroizing};
use yw_core::slip10::SolKeySource;
use yw_core::sol::dapp::{PreSignCheck, SolTxSignError};
use yw_core::sol::{SolAddress, SolCluster, SolSignError};
use yw_core::vault::{
    BackupChallenge, ChallengeId, EvmKeySource, FileKind, PasswordChange, RecordId, VaultStatus,
};

use crate::btc::work::BtcRpcEvent;
use crate::errors::ErrorCode;
use crate::flow::evm::ChainCheck;
use crate::flow::evm::form::Quote;
use crate::flow::evm::prepare::{PrepareResult, ResimResult};
use crate::flow::evm::track::{BroadcastOutcome, TrackResult};
use crate::flow::evm::user_chain::ProbeError;
use crate::meta::{ActivityEntry, Meta};
use crate::network::NetworkId;
use crate::sol::flow::{DappPreview, PreSignError, PreviewResult, TrackResult as SolTrackResult};
use crate::sol::scan::ScanRow;
use crate::workers::journal::btc::{
    BtcJournalDone, BtcJournalOp, BtcKeyError, BtcMetaOp, BtcMetaUpdate, BtcSignFailure,
    BtcSignedSummary,
};

/// Event queue bound.
pub const EVENT_QUEUE_CAP: usize = 4_096;

/// The secret being revealed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevealWhat {
    /// The mnemonic (W08).
    Mnemonic,
    /// An EVM private key (W09).
    PrivateKey(EvmKeySource),
    /// An imported key of any chain in its export format (W09: EVM hex, Solana base58 keypair,
    /// Bitcoin WIF).
    ImportedKey(RecordId),
    /// The WIF of a Bitcoin account on EVM account `evm_index`'s key (W09, spec/08 §3.5).
    BtcEvmShared {
        /// EVM account index.
        evm_index: u32,
        /// The account's network (the WIF version byte).
        network: yw_core::btc::BtcNetwork,
    },
}

/// An imported key just stored in the vault (public facts only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportedAccount {
    /// EVM (`tag 2`).
    Evm(RecordId, Address),
    /// Solana (`tag 3`).
    Sol(RecordId, SolAddress),
    /// Bitcoin (`tag 4`).
    Btc(RecordId, BtcKeyInfo),
    /// Zcash transparent (`tag 6`, spec/12 §2.3).
    Zec(RecordId, yw_core::keyimport::ZecKeyInfo),
}

/// A key worker job (spec/04 §1.2). Buffers are moved, never copied.
pub enum KeyJob {
    /// The app language changed (or the app started): the titles of the activity rows the
    /// journal writes from now on (spec/14 §1). No outcome.
    SetLanguage(yw_core::lang::Lang),
    /// `Vault::load` and report the status.
    Load,
    /// Create a 24-word wallet and write the default meta.
    CreateWallet {
        /// Vault password.
        password: Zeroizing<Vec<u8>>,
    },
    /// Hold the import buffers and compute account 0 without a vault.
    PreviewImport {
        /// Vault password (`None` = keep the one already held after a failed preview).
        password: Option<Zeroizing<Vec<u8>>>,
        /// Mnemonic text.
        phrase: Zeroizing<Vec<u8>>,
        /// BIP39 passphrase.
        passphrase: Option<Zeroizing<Vec<u8>>>,
    },
    /// Wipe the held mnemonic and passphrase (and the password unless `keep_password`).
    DiscardImport {
        /// Keep the password for another mnemonic attempt (`다릅니다`).
        keep_password: bool,
    },
    /// `Vault::import_mnemonic` with the held buffers, then the default meta.
    CommitImport,
    /// `Vault::unlock`.
    Unlock {
        /// Password.
        password: Zeroizing<Vec<u8>>,
    },
    /// `Vault::enter_passphrase`.
    EnterPassphrase {
        /// Passphrase.
        passphrase: Zeroizing<Vec<u8>>,
    },
    /// `Vault::retry_passphrase`.
    RetryPassphrase,
    /// `Vault::accept_mismatched_passphrase`.
    AcceptMismatch,
    /// `Vault::lock` (always first in the queue).
    Lock,
    /// `Vault::backup_challenge`.
    BackupChallenge,
    /// `Vault::confirm_backup`.
    ConfirmBackup {
        /// Challenge.
        id: ChallengeId,
        /// Four answers.
        words: [Zeroizing<Vec<u8>>; 4],
    },
    /// `reveal_mnemonic` / `reveal_evm_private_key`.
    Reveal {
        /// Password.
        password: Zeroizing<Vec<u8>>,
        /// What.
        what: RevealWhat,
    },
    /// `Vault::change_password`.
    ChangePassword {
        /// Current.
        old: Zeroizing<Vec<u8>>,
        /// New.
        new: Zeroizing<Vec<u8>>,
    },
    /// `Vault::import_evm_private_key`.
    ImportPrivateKey {
        /// 64 hex.
        hex: Zeroizing<Vec<u8>>,
    },
    /// `Vault::remove_evm_raw_key`.
    RemoveRawKey {
        /// Password.
        password: Zeroizing<Vec<u8>>,
        /// Record.
        id: RecordId,
    },
    /// `Vault::recover_from_prev`.
    RecoverFromPrev {
        /// Password.
        password: Zeroizing<Vec<u8>>,
    },
    /// `Vault::check_password` alone (2026-12-09 A6-4 review): the W03 of NFC signing's `켜기`
    /// (`Purpose::CardNfcOn`), answered by [`KeyOutcome::PasswordChecked`].
    CheckPassword {
        /// Password.
        password: Zeroizing<Vec<u8>>,
    },
    /// "개인키로 시작하기": hold the password and the key text, parse the key and report the
    /// address to confirm (no vault is written).
    PreviewKeyStart {
        /// Vault password (`None` = keep the one already held after a failed preview).
        password: Option<Zeroizing<Vec<u8>>>,
        /// Chain (and Bitcoin script type).
        spec: ImportSpec,
        /// Key text.
        key: Zeroizing<Vec<u8>>,
    },
    /// Wipe the held key text (and the password unless `keep_password`).
    DiscardKeyStart {
        /// Keep the password for another key attempt (`다릅니다`).
        keep_password: bool,
    },
    /// `Vault::create_with_key` with the held buffers, then the key-only default meta.
    CommitKeyStart,
    /// `Vault::import_key` (Solana, Bitcoin; `Unlocked` only).
    ImportKey {
        /// Chain (and Bitcoin script type).
        spec: ImportSpec,
        /// Key text.
        key: Zeroizing<Vec<u8>>,
    },
    /// `Vault::remove_imported_key` (any chain).
    RemoveImportedKey {
        /// Password.
        password: Zeroizing<Vec<u8>>,
        /// Record.
        id: RecordId,
    },
    /// Read meta (or the default), refresh the address caches.
    LoadMeta,
    /// Save meta.
    SaveMeta {
        /// The document.
        meta: Box<Meta>,
    },
    /// E-VLT-006 choice for a damaged sidecar: restore `.prev` or quarantine and start fresh.
    ResolveSidecar {
        /// File.
        kind: FileKind,
        /// `true` = use `.prev`.
        use_prev: bool,
        /// The meta it produces says fingerprint approval is "unknown" before the answer
        /// (2026-12-04 A5-5 review, spec/15 §6.4 (ㄷ); Android only, `false` on Windows).
        bio_unknown: bool,
    },
    /// Addresses for derived indices (account add).
    DeriveAddresses {
        /// Indices.
        indices: Vec<u32>,
    },
    /// Read the journal (after meta; spec/02 §5.4, spec/03 §5.4).
    LoadJournal,
    /// Sign an approved EVM transaction, verify it and commit the `Signed` record before anything
    /// is sent (spec/03 §4.2–§4.3, §5.3).
    SignEvm {
        /// Who answers the result ([`KeyOutcome::SignedEvm`] carries it back).
        ticket: SignTicket,
        /// The one-time approval (moved).
        approved: Box<Approved>,
        /// Record fields from the approval.
        info: SignInfo,
    },
    /// Sign an approved `personal_sign` or `eth_signTypedData_v4` (spec/03 §4.2, §9, §8).
    SignMessage {
        /// Who answers the result ([`KeyOutcome::SignedMessage`] carries it back).
        ticket: SignTicket,
        /// The one-time approval (moved).
        approved: Box<Approved>,
        /// `true` = typed data.
        typed: bool,
    },
    /// Sign an approved EVM transaction of a `YubiKey` account on the inserted card, then the
    /// same verification and `Signed` journal commit as [`KeyJob::SignEvm`] (spec/10 §9.2).
    SignEvmCard {
        /// Who answers the result ([`KeyOutcome::SignedEvm`]).
        ticket: SignTicket,
        /// The one-time approval (moved; signer `EvmKeySource::Hardware`).
        approved: Box<Approved>,
        /// Record fields from the approval.
        info: SignInfo,
        /// The card PIN for this one operation (wiped when the job is dropped).
        pin: Zeroizing<Vec<u8>>,
        /// The card whose PIN's last try the person confirmed by submitting again after
        /// `CardJobError::PinLastTry` (one-tap sources only, `yubikey::card_job`; 2026-12-08 A6-2
        /// review, spec/10 §9.1).
        last_try: Option<u32>,
    },
    /// [`KeyJob::SignMessage`] for a `YubiKey` account (spec/10 §9.2).
    SignMessageCard {
        /// Who answers the result ([`KeyOutcome::SignedMessage`]).
        ticket: SignTicket,
        /// The one-time approval (moved).
        approved: Box<Approved>,
        /// `true` = typed data.
        typed: bool,
        /// The card PIN for this one operation.
        pin: Zeroizing<Vec<u8>>,
        /// The card whose PIN's last try the person confirmed by submitting again after
        /// `CardJobError::PinLastTry` (one-tap sources only, `yubikey::card_job`; 2026-12-08 A6-2
        /// review, spec/10 §9.1).
        last_try: Option<u32>,
    },
    /// Enrol the inserted `YubiKey` with keys derived from a mnemonic entered once (spec/10 §7):
    /// the mnemonic, passphrase, admin PIN and management key are wiped with the job; the
    /// record (public data only) is added to the vault.
    EnrolYubiKey {
        /// Mnemonic text.
        phrase: Zeroizing<Vec<u8>>,
        /// Optional BIP39 passphrase.
        passphrase: Option<Zeroizing<Vec<u8>>>,
        /// The validated slot plan.
        slots: Vec<yw_core::yubikey::plan::PlannedSlot>,
        /// `OpenPGP` admin PIN (PW3).
        admin_pin: Zeroizing<Vec<u8>>,
        /// PIV management key bytes (empty without PIV slots).
        management_key: Zeroizing<Vec<u8>>,
    },
    /// The enrolled `YubiKey`s (vault tag 5).
    HardwareKeys,
    /// A `YubiKey` wizard job (spec/10 §7, §9.3).
    YubiKey(crate::workers::key::yubikey::YkJob),
    /// A recovery-phrase step (several mnemonics, spec/02 §8.6).
    Mnemonics(crate::workers::key::mnemonics::MnJob),
    /// A fingerprint-unlock step (spec/15 §6, Android only; 2026-12-04 A5-4).
    Bio(crate::workers::key::bio::BioJob),
    /// [`KeyJob::SignChainMessage`] for a `YubiKey` Solana or Bitcoin account (spec/10 §10):
    /// `sol::msgsign::sign_message_card` / `btc::msgsign::sign_message_card` with the card.
    SignChainMessageCard {
        /// Who answers the result ([`KeyOutcome::SignedChainMessage`]).
        ticket: SignTicket,
        /// The one-time approval (moved; payload source `Hardware`).
        approved: Box<Approved>,
        /// The card PIN for this one operation.
        pin: Zeroizing<Vec<u8>>,
        /// The card whose PIN's last try the person confirmed by submitting again after
        /// `CardJobError::PinLastTry` (one-tap sources only, `yubikey::card_job`; 2026-12-08 A6-2
        /// review, spec/10 §9.1).
        last_try: Option<u32>,
    },
    /// Sign an approved Solana or Bitcoin dApp message (spec/07 §19, spec/08 §17), or the
    /// transactions of a sign-only Solana dApp request (spec/07 §20.8).
    SignChainMessage {
        /// Who answers the result.
        ticket: SignTicket,
        /// The one-time approval (moved).
        approved: Box<Approved>,
    },
    /// Apply and commit journal transitions (§5.2).
    JournalApply {
        /// Transitions.
        transitions: Vec<Transition>,
        /// Now.
        now_unix_ms: u64,
    },
    /// `다시 고정` of an EVM chain was saved (spec/03 §1, §3.6; 2026-12-10 android-a6 phase
    /// review): the chain's fully terminal journal groups move to activity at once
    /// (`yw_core::journal::evm::take_chain`).
    JournalRepinned {
        /// The re-pinned chain.
        chain_id: u64,
    },
    /// Solana public keys (`Vault::sol_public_keys`, spec/02 §10.3).
    SolKeys {
        /// Why.
        purpose: SolKeysPurpose,
        /// Sources (≤ 128).
        sources: Vec<SolKeySource>,
    },
    /// Sign an approved SOL transfer and commit its `Pending` record before anything is sent
    /// (spec/07 §13.1 steps 6–7).
    SignSol {
        /// The one-time approval (moved).
        approved: Box<Approved>,
        /// Monotonic ms of `consume`.
        consumed_at_ms: u64,
        /// Finalized blockhash fetched after approval.
        blockhash: [u8; 32],
        /// Its `lastValidBlockHeight`.
        last_valid_block_height: u64,
        /// Wall clock (journal `signed_at_ms`).
        now_unix_ms: u64,
    },
    /// [`KeyJob::SignSol`] for a `YubiKey` Solana account (spec/10 §6.4): the same journal and
    /// intent handling, the signature from the card (`sol::sign::sign_transfer_card`).
    SignSolCard {
        /// The one-time approval (moved; intent source `SolKeySource::Hardware`).
        approved: Box<Approved>,
        /// Monotonic ms of `consume`.
        consumed_at_ms: u64,
        /// Finalized blockhash fetched after approval.
        blockhash: [u8; 32],
        /// Its `lastValidBlockHeight`.
        last_valid_block_height: u64,
        /// Wall clock (journal `signed_at_ms`).
        now_unix_ms: u64,
        /// The card PIN for this one operation.
        pin: Zeroizing<Vec<u8>>,
        /// The card whose PIN's last try the person confirmed by submitting again after
        /// `CardJobError::PinLastTry` (one-tap sources only, `yubikey::card_job`; 2026-12-08 A6-2
        /// review, spec/10 §9.1).
        last_try: Option<u32>,
    },
    /// Sign the one transaction of an approved dApp send and commit its `Pending` version 3
    /// record before anything is sent (spec/07 §20.8, §20.9): after the pre-sign RPC check.
    SignSolDapp {
        /// Who answers the result ([`KeyOutcome::SignedSolDapp`]).
        ticket: SignTicket,
        /// The one-time approval (moved).
        approved: Box<Approved>,
        /// Monotonic ms of the pre-sign answer (the 20 s signing deadline runs from it).
        consumed_at_ms: u64,
        /// Wall clock (journal `signed_at_ms`).
        now_unix_ms: u64,
        /// `lastValidBlockHeight` bound at pre-sign (`getLatestBlockhash(processed)`).
        last_valid_block_height: u64,
        /// What the pre-sign check observed (blockhash, re-resolved lookup tables).
        check: PreSignCheck,
        /// The requesting site (journal version 3 origin).
        origin: String,
    },
    /// [`KeyJob::SignSolDapp`] for a `YubiKey` Solana account (spec/10 §6.4): the same journal
    /// handling, the signature from the card (`sol::dapp::sign_send_card`, one touch).
    SignSolDappCard {
        /// Who answers the result ([`KeyOutcome::SignedSolDapp`]).
        ticket: SignTicket,
        /// The one-time approval (moved; payload source `SolKeySource::Hardware`).
        approved: Box<Approved>,
        /// Monotonic ms of the pre-sign answer.
        consumed_at_ms: u64,
        /// Wall clock (journal `signed_at_ms`).
        now_unix_ms: u64,
        /// `lastValidBlockHeight` bound at pre-sign.
        last_valid_block_height: u64,
        /// What the pre-sign check observed.
        check: PreSignCheck,
        /// The requesting site.
        origin: String,
        /// The card PIN for this one operation.
        pin: Zeroizing<Vec<u8>>,
        /// The card whose PIN's last try the person confirmed by submitting again after
        /// `CardJobError::PinLastTry` (one-tap sources only, `yubikey::card_job`; 2026-12-08 A6-2
        /// review, spec/10 §9.1).
        last_try: Option<u32>,
    },
    /// Apply a SOL broadcast-loop transition; terminal records move to activity (spec/07 §14.1).
    SolApply {
        /// Transition.
        transition: SolTransition,
        /// Wall clock.
        now_unix_ms: u64,
    },
    /// Create, change or mutate the session's `BtcMeta` and persist it before the result is
    /// reported (spec/08 §2, §3.2, §3.4, §4.7, §7.6).
    BtcMeta {
        /// The change.
        op: BtcMetaOp,
    },
    /// Sign an approved BTC plan, verify it and commit its `Signed` record before anything is
    /// sent (spec/08 §11.1).
    SignBtc {
        /// The one-time approval (moved).
        approved: Box<Approved>,
        /// The approved plan (its payload is bound by the approval).
        plan: Box<SendPlan>,
        /// Core tip of the plan (journal clean-up).
        tip_height: u32,
        /// Wall clock.
        now_unix_ms: u64,
    },
    /// [`KeyJob::SignBtc`] for a `YubiKey` Bitcoin account (spec/10 §6.3): one card signature
    /// per input with the same PIN (`btc::sign::sign_plan_card`), the same journal handling.
    SignBtcCard {
        /// The one-time approval (moved).
        approved: Box<Approved>,
        /// The approved plan.
        plan: Box<SendPlan>,
        /// Core tip of the plan (journal clean-up).
        tip_height: u32,
        /// Wall clock.
        now_unix_ms: u64,
        /// The card PIN for this one operation (every input).
        pin: Zeroizing<Vec<u8>>,
        /// The card whose PIN's last try the person confirmed by submitting again after
        /// `CardJobError::PinLastTry` (one-tap sources only, `yubikey::card_job`; 2026-12-08 A6-2
        /// review, spec/10 §9.1).
        last_try: Option<u32>,
    },
    /// Apply a BTC journal step (spec/08 §11.3, §12.1–§12.4).
    BtcJournal {
        /// The step.
        op: BtcJournalOp,
        /// Wall clock.
        now_unix_ms: u64,
    },
    /// `지갑 초기화` (spec/04 §2.20): drop the vault (no unlock needed) and move the wallet files
    /// into `<data>\reset-<stamp>\` (`store::reset`). A control job: it is queued right after
    /// the lock procedure's `Lock`/`Load` and must survive that `Lock`.
    ResetWallet {
        /// UTC `YYYYMMDDTHHMMSSZ` for the folder name.
        stamp: String,
        /// Also move `settings.json` and `apikeys.dpapi`.
        include_settings: bool,
        /// The language of `README-reset.txt` (the app language at the reset).
        lang: yw_core::lang::Lang,
    },
    /// A Zcash step (spec/12).
    Zec(Box<crate::workers::journal::zec::ZecKeyJob>),
    /// Stop the worker (after locking).
    Shutdown,
}

/// Ties a signing job to the waiter that answers its result. The UI matches results by this id,
/// never by queue order (a result can arrive for a job whose waiter is gone, and a lock cancels
/// queued jobs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SignTicket(pub u64);

/// A finished `SignEvm` job (or one cancelled by `Lock` before it ran).
#[derive(Debug, PartialEq, Eq)]
pub struct EvmSigned {
    /// The job's ticket.
    pub ticket: SignTicket,
    /// The journaled transaction or why there is none.
    pub result: Result<SignedSummary, SignFailure>,
}

/// Why a message signature was not produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageSignFailure {
    /// Signing refused.
    Sign(SignError),
    /// Cancelled by `Lock` before it ran (spec/04 §1.2).
    Locked,
    /// The `YubiKey` did not sign (spec/10 §9.2).
    Card(crate::yubikey::CardJobError),
}

/// A finished `SignMessage` job (or one cancelled by `Lock` before it ran).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MessageSigned {
    /// The job's ticket.
    pub ticket: SignTicket,
    /// The 65-byte `r ‖ s ‖ v` signature or why there is none.
    pub result: Result<[u8; 65], MessageSignFailure>,
}

/// A Solana or Bitcoin message signature, or signed Solana dApp transactions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainSignature {
    /// Ed25519 signature.
    Sol([u8; 64]),
    /// The signed wire transactions of a sign-only dApp request, in request order (spec/07
    /// §20.8: only our signature slot differs from the dApp's bytes).
    SolTxs(Vec<Vec<u8>>),
    /// Base64 Bitcoin signature and the committed hash.
    Btc(yw_core::btc::msgsign::BtcMessageSignature),
}

/// A finished `SignChainMessage` job (or one cancelled by `Lock` before it ran).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainMessageSigned {
    /// The job's ticket.
    pub ticket: SignTicket,
    /// The signature, `Err(true)` when cancelled by the lock, `Err(false)` when refused.
    pub result: Result<ChainSignature, bool>,
}

/// Journal record fields taken from the approval at signing time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInfo {
    /// `"yw-app"` or the origin.
    pub origin: String,
    /// Approval title.
    pub label: String,
    /// Role.
    pub role: Role,
    /// Wall clock.
    pub now_unix_ms: u64,
}

/// The journal as the UI sees it (no secrets: signed transactions are public once sent).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JournalView {
    /// Decoded EVM records.
    pub records: Vec<EvmRecord>,
    /// EVM entries the decoder rejected ("저널 손상": EVM sending stops).
    pub corrupt: usize,
    /// A new EVM record fits after clean-up.
    pub room: bool,
    /// Decoded SOL records (spec/07 §14.1).
    pub sol_records: Vec<SolRecord>,
    /// SOL entries the decoder rejected (SOL sending stops, bytes kept).
    pub sol_corrupt: usize,
    /// A new SOL `Pending` record fits after clean-up.
    pub sol_room: bool,
    /// Decoded BTC records (spec/08 §12.4), every network.
    pub btc_records: Vec<BtcRecord>,
    /// BTC entries the decoder rejected (BTC sending stops, bytes kept, E-VLT-006).
    pub btc_corrupt: usize,
    /// A new BTC `Signed` record fits without clean-up.
    pub btc_room: bool,
    /// Decoded ZEC records (spec/12 §12), every network.
    pub zec_records: Vec<yw_core::journal::zec::ZecRecord>,
    /// ZEC entries the decoder rejected (ZEC sending stops, bytes kept).
    pub zec_corrupt: usize,
}

/// Why Solana public keys were asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SolKeysPurpose {
    /// `계정 추가` / first Solana entry: the new standard account `index`.
    AddAccount {
        /// Index.
        index: u32,
    },
    /// The recovery scan (spec/07 §3.3).
    Scan,
    /// `계정 추가` of an added mnemonic: its new standard account `index` (spec/02 §8.6).
    AddMnemonicAccount {
        /// The mnemonic record id.
        mnemonic: [u8; 16],
        /// Index.
        index: u32,
    },
}

/// A signed and journaled SOL transfer ready to broadcast.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolSignedSummary {
    /// Cluster.
    pub cluster: SolCluster,
    /// Sender.
    pub from: SolAddress,
    /// Signature.
    pub signature: [u8; 64],
    /// Signed bytes.
    pub tx: Vec<u8>,
    /// Journal `signed_at_ms`.
    pub signed_at_ms: u64,
    /// Journal `last_valid_block_height`.
    pub last_valid_block_height: u64,
}

/// A signed and journaled dApp send ready to broadcast (spec/07 §20.8). The transaction id is
/// signature 0 (the fee payer's, `SolRecord::signature()`), which is ours only when the wallet
/// pays the fee.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolDappSignedSummary {
    /// Cluster.
    pub cluster: SolCluster,
    /// Our signing account.
    pub public: [u8; 32],
    /// Signature 0: the transaction id the dApp is answered with.
    pub tx_id: [u8; 64],
    /// Our signature (in our slot).
    pub own_signature: [u8; 64],
    /// Signed bytes.
    pub tx: Vec<u8>,
    /// Journal `signed_at_ms`.
    pub signed_at_ms: u64,
    /// Journal `last_valid_block_height`.
    pub last_valid_block_height: u64,
    /// `minContextSlot` of the dApp's options: the first send only (spec/07 §20.8).
    pub min_context_slot: Option<u64>,
    /// The journal already held a record of these exact bytes (the same transaction approved
    /// twice): nothing new was written, the dApp gets the same signature.
    pub reused: bool,
}

/// A finished `SignSolDapp` job (or one cancelled by `Lock` before it ran).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolDappSigned {
    /// The job's ticket.
    pub ticket: SignTicket,
    /// The journaled send or why there is none.
    pub result: Result<SolDappSignedSummary, SolSignFailure>,
}

/// Why a SOL signing produced nothing to send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SolSignFailure {
    /// Signing or verification refused (nothing signed or stored).
    Sign(SolSignError),
    /// A dApp send: cancelled by `Lock` before it ran (nothing signed or stored; 4001).
    Locked,
    /// A dApp send: the core signer refused (nothing signed or stored).
    DappSign(SolTxSignError),
    /// A dApp send: the `YubiKey` did not sign (nothing stored or sent).
    DappCard(crate::yubikey::CardJobError),
    /// A dApp send: the pending dApp send caps (16 per signer and cluster, 32 in the journal)
    /// or the journal's room are reached (-32002, spec/07 §20.9).
    TooManyPending,
    /// A record with the same `intent_hash` exists (`AlreadySigned`).
    AlreadySigned,
    /// No room in the journal (E-TX-005).
    JournalFull,
    /// The `Pending` record could not be committed (the signature is dropped; nothing sent).
    JournalWrite(VaultError),
    /// The `YubiKey` did not sign (spec/10 §9.2; nothing stored or sent).
    Card(crate::yubikey::CardJobError),
}

/// A signed and journaled transaction ready to broadcast.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedSummary {
    /// Chain.
    pub chain_id: u64,
    /// Account.
    pub account: Address,
    /// Nonce.
    pub nonce: u64,
    /// Signed bytes.
    pub raw: Vec<u8>,
    /// Hash.
    pub tx_hash: [u8; 32],
}

/// Why signing produced nothing to send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignFailure {
    /// Signing or post-sign verification failed (E-TX-003; nothing stored or sent).
    Sign(SignError),
    /// No room in the journal (E-TX-005).
    JournalFull,
    /// The `Signed` record could not be committed ("저널 저장 실패"; nothing sent).
    JournalWrite(VaultError),
    /// Cancelled by `Lock` before it ran (spec/04 §1.2; nothing signed or stored).
    Locked,
    /// The `YubiKey` did not sign (no card, wrong card, PIN, touch, bad signature; spec/10 §9.2;
    /// nothing stored or sent).
    Card(crate::yubikey::CardJobError),
}

impl KeyJob {
    /// Static name for logs.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::SetLanguage(_) => "SetLanguage",
            Self::Load => "Load",
            Self::CreateWallet { .. } => "CreateWallet",
            Self::PreviewImport { .. } => "PreviewImport",
            Self::DiscardImport { .. } => "DiscardImport",
            Self::CommitImport => "CommitImport",
            Self::Unlock { .. } => "Unlock",
            Self::EnterPassphrase { .. } => "EnterPassphrase",
            Self::RetryPassphrase => "RetryPassphrase",
            Self::AcceptMismatch => "AcceptMismatch",
            Self::Lock => "Lock",
            Self::BackupChallenge => "BackupChallenge",
            Self::ConfirmBackup { .. } => "ConfirmBackup",
            Self::Reveal { .. } => "Reveal",
            Self::ChangePassword { .. } => "ChangePassword",
            Self::ImportPrivateKey { .. } => "ImportPrivateKey",
            Self::RemoveRawKey { .. } => "RemoveRawKey",
            Self::RecoverFromPrev { .. } => "RecoverFromPrev",
            Self::CheckPassword { .. } => "CheckPassword",
            Self::PreviewKeyStart { .. } => "PreviewKeyStart",
            Self::DiscardKeyStart { .. } => "DiscardKeyStart",
            Self::CommitKeyStart => "CommitKeyStart",
            Self::ImportKey { .. } => "ImportKey",
            Self::RemoveImportedKey { .. } => "RemoveImportedKey",
            Self::LoadMeta => "LoadMeta",
            Self::SaveMeta { .. } => "SaveMeta",
            Self::ResolveSidecar { .. } => "ResolveSidecar",
            Self::DeriveAddresses { .. } => "DeriveAddresses",
            Self::LoadJournal => "LoadJournal",
            Self::SignEvm { .. } => "SignEvm",
            Self::SignMessage { .. } => "SignMessage",
            Self::SignChainMessage { .. } => "SignChainMessage",
            Self::SignEvmCard { .. } => "SignEvmCard",
            Self::SignMessageCard { .. } => "SignMessageCard",
            Self::EnrolYubiKey { .. } => "EnrolYubiKey",
            Self::HardwareKeys => "HardwareKeys",
            Self::YubiKey(job) => job.name(),
            Self::Mnemonics(job) => job.name(),
            Self::Bio(job) => job.name(),
            Self::SignChainMessageCard { .. } => "SignChainMessageCard",
            Self::SignSolCard { .. } => "SignSolCard",
            Self::SignSolDapp { .. } => "SignSolDapp",
            Self::SignSolDappCard { .. } => "SignSolDappCard",
            Self::SignBtcCard { .. } => "SignBtcCard",
            Self::JournalApply { .. } => "JournalApply",
            Self::JournalRepinned { .. } => "JournalRepinned",
            Self::SolKeys { .. } => "SolKeys",
            Self::SignSol { .. } => "SignSol",
            Self::SolApply { .. } => "SolApply",
            Self::BtcMeta { .. } => "BtcMeta",
            Self::SignBtc { .. } => "SignBtc",
            Self::BtcJournal { .. } => "BtcJournal",
            Self::ResetWallet { .. } => "ResetWallet",
            Self::Zec(job) => job.name(),
            Self::Shutdown => "Shutdown",
        }
    }

    /// Control jobs survive `Lock`'s cancellation. `Load` is one: the lock procedure queues it
    /// right after `Lock` (spec/04 §5.3) so the UI learns the vault status the lock left, e.g.
    /// `Locked` after a `CreateWallet`/`CommitImport` whose result the lock discarded.
    const fn is_control(&self) -> bool {
        matches!(
            self,
            Self::Lock | Self::Shutdown | Self::Load | Self::ResetWallet { .. }
        )
    }

    /// The lock screen's own jobs (W01 `Unlock`, W03 `.prev` recovery): queued after a lock
    /// whose `Lock` the worker has not reached yet (it was still busy, e.g. waiting for a
    /// `YubiKey` touch), they belong to the locked session and are not cancelled by that `Lock`.
    const fn after_lock(&self) -> bool {
        matches!(
            self,
            Self::Unlock { .. }
                | Self::RecoverFromPrev { .. }
                | Self::Bio(
                    crate::workers::key::bio::BioJob::Peek
                        | crate::workers::key::bio::BioJob::Unlock { .. }
                )
        )
    }

    /// What a job cancelled by `Lock` reports: signing jobs answer their ticket's waiter
    /// ([`SignFailure::Locked`] / [`MessageSignFailure::Locked`]), every other job
    /// [`KeyOutcome::Cancelled`]. The job (and any approval or secret it holds) is dropped here.
    #[must_use]
    pub fn cancelled_outcome(self) -> KeyOutcome {
        match self {
            Self::SignEvm { ticket, .. } | Self::SignEvmCard { ticket, .. } => {
                KeyOutcome::SignedEvm(EvmSigned {
                    ticket,
                    result: Err(SignFailure::Locked),
                })
            }
            Self::SignMessage { ticket, .. } | Self::SignMessageCard { ticket, .. } => {
                KeyOutcome::SignedMessage(MessageSigned {
                    ticket,
                    result: Err(MessageSignFailure::Locked),
                })
            }
            Self::SignChainMessage { ticket, .. } | Self::SignChainMessageCard { ticket, .. } => {
                KeyOutcome::SignedChainMessage(ChainMessageSigned {
                    ticket,
                    result: Err(true),
                })
            }
            Self::SignSolDapp { ticket, .. } | Self::SignSolDappCard { ticket, .. } => {
                KeyOutcome::SignedSolDapp(SolDappSigned {
                    ticket,
                    result: Err(SolSignFailure::Locked),
                })
            }
            // The card jobs end like their software jobs for the UI.
            Self::SignSolCard { .. } => KeyOutcome::Cancelled("SignSol", KeyJobError::Locked),
            Self::SignBtcCard { .. } => KeyOutcome::Cancelled("SignBtc", KeyJobError::Locked),
            other => KeyOutcome::Cancelled(other.name(), KeyJobError::Locked),
        }
    }
}

impl core::fmt::Debug for KeyJob {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(self.name())
    }
}

/// Why `EnrolYubiKey` failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum YubiKeyJobError {
    /// The mnemonic or passphrase is invalid.
    Key(KeyError),
    /// The vault refused (locked, record limit, duplicate serial, storage).
    Vault(VaultError),
    /// The card operation failed (spec/10 §7.4: earlier slots may be written).
    Card(crate::yubikey::CardJobError),
    /// A card change (clear, re-slot) would take away the last key of an account whose
    /// transaction may still confirm (spec/10 §15): nothing was changed on the card or in the
    /// vault.
    Busy,
}

/// A job that did not run because the wallet was locked first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyJobError {
    /// Cancelled by `Lock` (spec/04 §1.2; a yw-app error, not a yw-core one).
    Locked,
}

/// Meta after loading.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetaLoaded {
    /// The document with refreshed address caches (boxed: the largest key-worker outcome).
    pub meta: Box<Meta>,
    /// The caches had to be fixed (`MetaAddressMismatch`).
    pub mismatch: bool,
    /// `prefs` was reset.
    pub prefs_reset: bool,
    /// `false` for a key-only wallet (no recovery words, spec/02 §4.6).
    pub has_mnemonic: bool,
    /// Imported Zcash keys (vault tag 6, spec/12 §2.3): the Zcash tab lists them.
    pub zec_keys: Vec<(RecordId, yw_core::keyimport::ZecKeyInfo)>,
    /// The vault's recovery phrases (backup state, passphrase use) in vault order.
    pub mnemonics: Vec<yw_core::vault::MnemonicInfo>,
}

/// The files `KeyJob::ResolveSidecar` moved aside — never deleted — by name, so the notice can
/// say where they are and the user can put one back by hand (docs/recovery-guide.ko.md).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SidecarMoves {
    /// The file that did not open, now `<name>.corrupt-<unix s>` (`None`: there was none).
    pub quarantined: Option<String>,
    /// `격리하고 새로 시작`: `<name>.prev`, now `<name>.prev.corrupt-<unix s>`, so the new file's
    /// saves never rotate over what may be the last readable copy (`None`: there was none).
    pub prev: Option<String>,
}

/// Why `KeyJob::ResolveSidecar` did not finish.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SidecarRefusal {
    /// `.prev` was asked for and there is none: nothing moved.
    NoPrev,
    /// `.prev` does not open with this wallet's key or this build cannot read it: nothing moved.
    PrevUnreadable,
    /// A file operation failed (its code); a file may already have moved.
    Failed(ErrorCode),
}

/// What a key job produced.
pub enum KeyOutcome {
    /// Load status; `leftover` = meta/journal or their `.prev` exist without a vault.
    Loaded {
        /// Status.
        status: VaultStatus,
        /// Leftover sidecars.
        leftover: bool,
    },
    /// Wallet created: the phrase for W08 and account 0.
    Created(Result<(SecretString, Address), VaultError>),
    /// Import preview.
    Preview(Result<Address, KeyError>),
    /// Import committed.
    Imported(Result<(), VaultError>),
    /// Unlock / recovery / passphrase steps: the new status.
    Status(Result<VaultStatus, VaultError>),
    /// A load the platform's device key could not open (2026-12-12 A7-7, spec/15 §5.2):
    /// `Unconfirmed` the first time in a process, `Lost` when it came again in a fresh one
    /// (`KeyPlatform::device_key_check`; never `NotLost`, which is the load's own `Status`).
    DeviceKey(crate::workers::key::platform::DeviceKeyCheck),
    /// Lock done.
    LockDone,
    /// Backup challenge.
    Challenge(Result<BackupChallenge, VaultError>),
    /// Backup confirmation.
    BackupConfirmed(Result<(), VaultError>),
    /// Revealed mnemonic (+ account 0) or private key.
    Revealed(Result<(RevealWhat, SecretString, Option<Address>), VaultError>),
    /// A `.prev` recovery moved `vault.ywv` aside under this file name (before its `Status`).
    Quarantined(String),
    /// Password changed (`Ok` = the new password is in effect; `PrevNotRefreshed` = `.prev`
    /// could not be rewritten with it).
    PasswordChanged(Result<PasswordChange, VaultError>),
    /// Raw key imported.
    RawKeyImported(Result<(RecordId, Address), VaultError>),
    /// Raw key removed.
    RawKeyRemoved(Result<RecordId, VaultError>),
    /// [`KeyJob::CheckPassword`]'s answer (2026-12-09 A6-4 review).
    PasswordChecked(Result<(), VaultError>),
    /// "개인키로 시작하기" preview: the address to confirm.
    KeyStartPreview(Result<ImportPreview, KeyError>),
    /// "개인키로 시작하기" committed (key-only vault created and unlocked).
    KeyStartCommitted(Result<(), VaultError>),
    /// A Solana or Bitcoin key imported.
    KeyImported(Result<ImportedAccount, VaultError>),
    /// An imported key removed (its chain).
    ImportedKeyRemoved(Result<(RecordId, ImportChain), VaultError>),
    /// `삭제` refused before the password check: the imported Bitcoin key's account has an
    /// in-flight transaction (nothing removed).
    ImportedKeyBusy(RecordId),
    /// Meta loaded.
    Meta(Result<MetaLoaded, VaultError>),
    /// Meta saved.
    MetaSaved(Result<(), VaultError>),
    /// A device-locked meta write is sealed in this worker for the next unlock.
    MetaDeferred,
    /// The sealed retry failed. The normal unlock and meta load still proceed.
    MetaDeferredDropped,
    /// The E-VLT-006 choice of `kind` ran: what moved, or why nothing (or not all) did.
    SidecarResolved {
        /// `meta.ywm` or `journal.ywj`.
        kind: FileKind,
        /// `true` = `이전 사본(.prev) 사용`, `false` = `격리하고 새로 시작`.
        use_prev: bool,
        /// The files moved aside, or the refusal.
        result: Result<SidecarMoves, SidecarRefusal>,
    },
    /// Derived addresses (index, address).
    Addresses(Result<Vec<(u32, Address)>, VaultError>),
    /// Journal loaded or changed.
    Journal(Result<JournalView, VaultError>),
    /// `SignEvm` finished (or was cancelled by `Lock`), with its ticket.
    SignedEvm(EvmSigned),
    /// `SignMessage` finished (or was cancelled by `Lock`), with its ticket.
    SignedMessage(MessageSigned),
    /// A Solana or Bitcoin dApp message signature (or why there is none).
    SignedChainMessage(ChainMessageSigned),
    /// `EnrolYubiKey` finished: the new record id and the enrolment result (defaults seen).
    YubiKeyEnrolled(Result<(RecordId, yw_core::yubikey::enrol::Enrolled), YubiKeyJobError>),
    /// `HardwareKeys` finished.
    HardwareKeys(Result<Vec<yw_core::vault::HardwareKey>, VaultError>),
    /// A `YubiKey` wizard job finished.
    YubiKey(crate::workers::key::yubikey::YkOutcome),
    /// A recovery-phrase step finished.
    Mnemonics(crate::workers::key::mnemonics::MnOutcome),
    /// A fingerprint-unlock step finished (a fingerprint unlock itself is [`Self::Status`]).
    Bio(crate::workers::key::bio::BioOutcome),
    /// A card job stopped at the PIN check, before its approval was used (wrong PIN, another
    /// card, no card; spec/10 §9.2): the unused approval comes back, just before the job's
    /// failure outcome, with the reason, so the app may ask for the PIN again while the card step
    /// is still valid.
    CardUnused(Box<Approved>, crate::yubikey::CardJobError),
    /// A `SignChainMessageCard` job's card signature repeated a nonce (spec/10 §6.6; 2026-12-14
    /// A7-13 review): its result (`Err(false)`) carries no reason, so this follows it and the app
    /// says that the key is blocked.
    CardNonceRepeated,
    /// Terminal journal records moved to activity (spec/03 §5.4).
    ActivityMoved(Vec<(NetworkId, ActivityEntry)>),
    /// Solana public keys.
    SolKeys(
        SolKeysPurpose,
        Result<Vec<(SolKeySource, SolAddress)>, VaultError>,
    ),
    /// `SignSol` finished.
    SignedSol(Result<SolSignedSummary, SolSignFailure>),
    /// `SignSolDapp` finished (or was cancelled by `Lock`), with its ticket.
    SignedSolDapp(SolDappSigned),
    /// A `BtcMeta` job finished (the meta is persisted when `Ok`).
    BtcMeta(Result<BtcMetaUpdate, BtcKeyError>),
    /// `SignBtc` finished.
    SignedBtc(Result<BtcSignedSummary, BtcSignFailure>),
    /// A BTC journal step finished.
    BtcJournal(Result<BtcJournalDone, BtcKeyError>),
    /// `ResetWallet` finished: the files moved (or what moved before a failure).
    WalletReset(Result<crate::wallet_files::ResetReport, crate::wallet_files::ResetError>),
    /// A Zcash step finished (spec/12).
    Zec(Box<crate::workers::journal::zec::ZecKeyOutcome>),
    /// The job was cancelled by `Lock`.
    Cancelled(&'static str, KeyJobError),
}

impl core::fmt::Debug for KeyOutcome {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("KeyOutcome([REDACTED])")
    }
}

/// A key worker result with the lock epoch of its job (spec/04 §1.2).
#[derive(Debug)]
pub struct KeyResult {
    /// Epoch the job was queued in.
    pub epoch: u64,
    /// Outcome.
    pub outcome: KeyOutcome,
}

/// UI accepts a key result only from the current epoch (results from before a lock are dropped
/// and their buffers wiped by drop). `LockDone` is always accepted, and so is `WalletReset`: the
/// reset runs after its own lock, and another lock before its result (Windows lock, sleep) must
/// not leave the app waiting for it (spec/04 §2.20).
#[must_use]
pub fn accept_result(result: &KeyResult, current_epoch: u64) -> bool {
    matches!(
        result.outcome,
        KeyOutcome::LockDone
            // The flush was queued before the lock. Only the notice crosses epochs.
            | KeyOutcome::MetaDeferred
            | KeyOutcome::MetaDeferredDropped
            | KeyOutcome::WalletReset(_)
            | KeyOutcome::SignedEvm(_)
            | KeyOutcome::SignedMessage(_)
            | KeyOutcome::SignedChainMessage(_)
            | KeyOutcome::SignedSol(_)
            | KeyOutcome::SignedSolDapp(_)
            | KeyOutcome::SignedBtc(_)
            | KeyOutcome::Cancelled("SignEvm" | "SignMessage" | "SignSol" | "SignBtc", _)
    ) || matches!(&result.outcome, KeyOutcome::Zec(outcome) if outcome.is_signed())
        || result.epoch == current_epoch
}

/// The key worker's job queue.
#[derive(Debug, Default)]
pub struct KeyQueue {
    queue: Mutex<VecDeque<(u64, KeyJob)>>,
    ready: Condvar,
    /// The wallet asked the card signing job to stop before its PIN (2026-12-08 A6-2, spec/15
    /// §10, spec/10 §9.2): the step's site went away while a tap source waited for the card
    /// ([`Self::stop_card`]; cleared by [`Self::card_go`]).
    card_stop: core::sync::atomic::AtomicBool,
    // 2026-12-15: only the single key worker writes this scope. A delayed cancellation
    // of a signing ticket must not stop an unrelated management operation.
    pub(crate) managing_card: core::sync::atomic::AtomicBool,
}

impl KeyQueue {
    /// Queues a job; `Lock` goes to the front.
    pub fn push(&self, epoch: u64, job: KeyJob) {
        if let Ok(mut queue) = self.queue.lock() {
            if matches!(job, KeyJob::Lock) {
                queue.push_front((epoch, job));
            } else {
                queue.push_back((epoch, job));
            }
        }
        self.ready.notify_one();
    }

    /// Blocks for the next job.
    pub fn pop(&self) -> Option<(u64, KeyJob)> {
        let mut queue = self.queue.lock().ok()?;
        loop {
            if let Some(job) = queue.pop_front() {
                return Some(job);
            }
            queue = self.ready.wait(queue).ok()?;
        }
    }

    /// Removes and returns, in queue order, the meta saves (`KeyJob::SaveMeta`) queued before the
    /// `Lock` of `lock_epoch` (an epoch below it: the UI raises its epoch when it queues that
    /// `Lock`), which the worker runs before that lock's wipe; every other job stays queued
    /// (2026-11-23, S4d F22, owner decision spec/15 §18 26 (가) "저장 후 잠금", spec/04 §5.3
    /// step 2). Only the jobs queued when it is called: a save queued later, or one at the lock's
    /// epoch, is left for [`Self::cancel_pending`] as before. Before F22 the `Lock` (at the front)
    /// cancelled those saves unless the worker had taken them first. (2026-11-23, F22 review)
    /// The worker runs only the last one returned (each carries the whole document) and answers
    /// the older ones cancelled.
    pub fn take_saves_before(&self, lock_epoch: u64) -> Vec<(u64, KeyJob)> {
        let Ok(mut queue) = self.queue.lock() else {
            return Vec::new();
        };
        let mut saves = Vec::new();
        let mut kept = VecDeque::new();
        while let Some(entry) = queue.pop_front() {
            if entry.0 < lock_epoch && matches!(entry.1, KeyJob::SaveMeta { .. }) {
                saves.push(entry);
            } else {
                kept.push_back(entry);
            }
        }
        *queue = kept;
        saves
    }

    /// Removes and returns every queued non-control job (processing the `Lock` of
    /// `lock_epoch`); `Lock`, `Load`, `ResetWallet` and `Shutdown` stay queued, and so do an
    /// `Unlock` or `.prev` recovery queued after that lock (epoch `lock_epoch` or later): the
    /// user typed them on the lock screen, and cancelling them would leave W01 waiting.
    pub fn cancel_pending(&self, lock_epoch: u64) -> Vec<(u64, KeyJob)> {
        let Ok(mut queue) = self.queue.lock() else {
            return Vec::new();
        };
        let mut cancelled = Vec::new();
        let mut kept = VecDeque::new();
        while let Some(entry) = queue.pop_front() {
            if entry.1.is_control() || (entry.0 >= lock_epoch && entry.1.after_lock()) {
                kept.push_back(entry);
            } else {
                cancelled.push(entry);
            }
        }
        *queue = kept;
        cancelled
    }

    /// Whether a `Lock` or `Shutdown` waits in the queue (2026-12-08 A6-1, spec/15 §10): the
    /// worker is busy with an earlier job, so a platform card source that waits for a person (an
    /// NFC tap, a USB card) stops its wait before VERIFY and lets the lock run
    /// ([`crate::yubikey::CardStop`]). A poisoned queue answers `true` (stop: fail closed).
    #[must_use]
    pub fn lock_waiting(&self) -> bool {
        match self.queue.lock() {
            Ok(queue) => queue
                .iter()
                .any(|(_, job)| matches!(job, KeyJob::Lock | KeyJob::Shutdown)),
            Err(_) => true,
        }
    }

    /// The wallet: the running (or queued) card signing job must stop before its PIN reaches the
    /// card (2026-12-08 A6-2, spec/15 §10, spec/10 §9.2) — its dApp request ended (page gone,
    /// grant revoked). A platform card source that waits for a person reads it through
    /// [`crate::yubikey::CardStop`]: a job not yet past its first reset-needing frame (VERIFY)
    /// ends with no card (the approval comes back unused), one past it finishes. There is one
    /// card signing job at a time (spec/10 §9.2), so the flag names it.
    pub fn stop_card(&self) {
        self.card_stop
            .store(true, core::sync::atomic::Ordering::SeqCst);
    }

    /// The wallet: a new card signing job goes out, or the stopped one's result came back, or a
    /// lock cleared the card step — no stop is asked (2026-12-08 A6-2).
    pub fn card_go(&self) {
        self.card_stop
            .store(false, core::sync::atomic::Ordering::SeqCst);
    }

    /// Whether [`Self::stop_card`] was asked since the last [`Self::card_go`].
    #[must_use]
    pub fn card_stop_asked(&self) -> bool {
        !self
            .managing_card
            .load(core::sync::atomic::Ordering::SeqCst)
            && self.card_stop.load(core::sync::atomic::Ordering::SeqCst)
    }

    /// Number of queued jobs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.queue.lock().map_or(0, |queue| queue.len())
    }

    /// Whether nothing is queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Counts completed locks so the UI can wait for `LockDone` (suspend 1.5 s, shutdown 5 s).
#[derive(Debug, Default)]
pub struct LockSignal {
    done: Mutex<u64>,
    changed: Condvar,
}

impl LockSignal {
    /// Current count.
    #[must_use]
    pub fn count(&self) -> u64 {
        self.done.lock().map_or(0, |done| *done)
    }

    /// Worker: one more lock completed.
    pub fn signal(&self) {
        if let Ok(mut done) = self.done.lock() {
            *done = done.saturating_add(1);
        }
        self.changed.notify_all();
    }

    /// Waits until the count exceeds `before` or `timeout` passes; returns whether it did.
    #[must_use]
    pub fn wait_beyond(&self, before: u64, timeout: Duration) -> bool {
        let Ok(guard) = self.done.lock() else {
            return false;
        };
        self.changed
            .wait_timeout_while(guard, timeout, |done| *done <= before)
            .is_ok_and(|(done, _)| *done > before)
    }
}

/// Balances at one block (spec/04 §2.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BalanceSnapshot {
    /// Block number the values refer to.
    pub block: u64,
    /// Native balance per account.
    pub native: Vec<(Address, U256)>,
    /// Token balances of [`BalanceSnapshot::token_owner`] (`None` = lookup failed).
    pub tokens: Vec<(Address, Option<U256>)>,
    /// The account the token balances belong to (the selected account when the job was sent;
    /// another selection shows them as unknown, 2026-11-10).
    pub token_owner: Address,
}

/// An RPC worker result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RpcEvent {
    /// Endpoint `테스트` result (spec/04 §2.11.1).
    Test {
        /// Network tested.
        network: NetworkId,
        /// Fixed message (T-RPC-OK or an error text), never containing remote strings or URLs.
        message: String,
        /// Success.
        ok: bool,
    },
    /// A chain check result (spec/03 §1.4; a first-use pin is persisted by the UI).
    Chain {
        /// Chain.
        chain_id: u64,
        /// Result.
        check: ChainCheck,
    },
    /// Balances.
    Balances {
        /// Job.
        job: u64,
        /// Chain.
        chain_id: u64,
        /// Snapshot or error.
        result: Result<BalanceSnapshot, ErrorCode>,
    },
    /// Send-form fee quote.
    Quote {
        /// Job.
        job: u64,
        /// Quote or error.
        result: Result<Quote, ErrorCode>,
    },
    /// Recipient code check (W-ADDR-4).
    Code {
        /// Job.
        job: u64,
        /// Address.
        address: Address,
        /// Has code.
        result: Result<bool, ErrorCode>,
    },
    /// Token metadata (S16).
    TokenMeta {
        /// Job.
        job: u64,
        /// Token.
        token: Address,
        /// Metadata.
        result: Result<TokenMeta, ErrorCode>,
    },
    /// `eth_simulateV1` about to be sent (spec/04 §3.5 `Preparing(Simulating)`).
    Simulating {
        /// Job.
        job: u64,
        /// Monotonic start.
        since_ms: u64,
    },
    /// Preparation finished.
    Prepared(Box<PrepareResult>),
    /// Typed-data facts for a dApp signature.
    TypedFacts {
        /// Job.
        job: u64,
        /// Facts.
        facts: Box<yw_core::approval::ChainFacts>,
        /// The chain check made for them.
        check: ChainCheck,
    },
    /// Re-simulation finished.
    Resimulated(Box<ResimResult>),
    /// Broadcast finished.
    Broadcast {
        /// Chain.
        chain_id: u64,
        /// Hash.
        tx_hash: [u8; 32],
        /// Outcome.
        outcome: BroadcastOutcome,
        /// Observation time.
        at_unix_ms: u64,
    },
    /// A tracking round finished.
    Tracked {
        /// Group.
        key: GroupKey,
        /// Result.
        result: TrackResult,
    },
    /// User chain RPC check (S17, 다시 고정).
    Probe {
        /// Job.
        job: u64,
        /// Block-0 hash or error.
        result: Result<[u8; 32], ProbeError>,
    },
    /// Solana balances.
    SolBalances {
        /// Job.
        job: u64,
        /// Cluster.
        cluster: SolCluster,
        /// Balances or error.
        result: Result<Vec<crate::sol::flow::SolBalanceRow>, ErrorCode>,
    },
    /// Solana preview finished.
    SolPreviewed(Box<PreviewResult>),
    /// The preview of a dApp Solana transaction request finished (spec/07 §20.7): the job and
    /// what the RPC said, or the failure of a required call.
    SolDappPreviewed(Box<(u64, Result<DappPreview, ErrorCode>)>),
    /// Solana pre-sign lookup finished.
    SolPreSigned {
        /// Job.
        job: u64,
        /// `(blockhash, lastValidBlockHeight)` or why not.
        result: Result<([u8; 32], u64), PreSignError>,
    },
    /// The pre-sign check of an approved dApp send finished (spec/07 §20.10-2): the job and
    /// `(lastValidBlockHeight, what was observed)` or why the send stops.
    SolDappPreSigned {
        /// Job.
        job: u64,
        /// The bound `lastValidBlockHeight` and the check, or why not.
        result: Result<(u64, PreSignCheck), PreSignError>,
    },
    /// A Solana broadcast round finished.
    SolTracked(Box<SolTrackResult>),
    /// Recovery scan finished.
    SolScanned {
        /// Job.
        job: u64,
        /// Rows or error.
        result: Result<Vec<ScanRow>, ErrorCode>,
    },
    /// A Bitcoin job result (spec/08).
    Btc(Box<BtcRpcEvent>),
    /// A Zcash RPC result (spec/12).
    Zec(Box<crate::zec::work::ZecRpcEvent>),
    /// A `HyperCore` job result (spec/11).
    HyperCore(Box<crate::hypercore::HcEvent>),
    /// A received-history read (spec/04 §2.6).
    Received(Box<crate::received::ReceivedEvent>),
}

/// An event for the UI thread.
#[derive(Debug)]
pub enum UiEvent {
    /// Key worker result (boxed: meta documents make it the largest event).
    Key(Box<KeyResult>),
    /// RPC worker result.
    Rpc(RpcEvent),
    /// Browser bridge event (spec/05).
    Dapp(crate::browser::DappEvent),
    /// `yw-llm` result for an approval window (spec/06 §3.2).
    Llm(Box<crate::explain::LlmDone>),
    /// A `WalletConnect` worker event (spec/13).
    WalletConnect(Box<crate::walletconnect::worker::WcEvent>),
    /// Settings `연결 테스트` result (spec/06 §2.2).
    LlmTest(Result<(), crate::explain::ExplainError>),
}

impl crate::walletconnect::worker::WcSink for EventQueue {
    fn push(&self, event: crate::walletconnect::worker::WcEvent) {
        let _ = Self::push(self, UiEvent::WalletConnect(Box::new(event)));
    }
}

impl crate::browser::DappSink for EventQueue {
    fn push(&self, event: crate::browser::DappEvent) -> bool {
        Self::push(self, UiEvent::Dapp(event)).is_ok()
    }
}

/// The queue is full (E-APP-005).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueFull;

/// Bound of the queued browser-bridge events (a share of [`EVENT_QUEUE_CAP`], so a flood of dApp
/// traffic never crowds out worker results).
pub const DAPP_EVENT_CAP: usize = 1_024;

/// The queued events and how many of each bounded lane they hold.
#[derive(Default)]
struct Lanes {
    events: VecDeque<UiEvent>,
    /// Queued [`UiEvent::Dapp`] events (bounded by [`DAPP_EVENT_CAP`]).
    dapp: usize,
    /// Queued RPC and LLM events (bounded by [`EVENT_QUEUE_CAP`]).
    other: usize,
}

impl Lanes {
    /// Folds `event` into an equivalent queued one: the connection count and a pending chain
    /// switch of the same origin keep only their latest value; an `Unverified` chain check adds
    /// nothing to a queued check of the same chain and is replaced by a conclusive one; a
    /// connect refusal equal to a queued one adds nothing.
    fn merge(&mut self, event: &crate::browser::DappEvent) -> bool {
        use crate::browser::{DappEvent, GrantChange};
        for queued in self.events.iter_mut().rev() {
            let UiEvent::Dapp(queued) = queued else {
                continue;
            };
            match (queued, event) {
                (DappEvent::Connections(count), DappEvent::Connections(new)) => {
                    *count = *new;
                    return true;
                }
                // A page asking again while the first refusal waits adds nothing.
                (
                    DappEvent::ConnectRefused { origin, error },
                    DappEvent::ConnectRefused {
                        origin: new_origin,
                        error: new_error,
                    },
                ) if origin == new_origin && error == new_error => {
                    return true;
                }
                (
                    DappEvent::GrantChanged { origin, change },
                    DappEvent::GrantChanged {
                        origin: new_origin,
                        change: GrantChange::Chain(new_target),
                    },
                ) if origin == new_origin => {
                    // Never across another change of the same origin (a revoke stays ordered).
                    let GrantChange::Chain(target) = change else {
                        return false;
                    };
                    *target = *new_target;
                    return true;
                }
                (
                    DappEvent::ChainChecked { chain_id, check },
                    DappEvent::ChainChecked {
                        chain_id: new_chain,
                        check: new_check,
                    },
                ) if chain_id == new_chain => {
                    if matches!(new_check, ChainCheck::Unverified(_)) {
                        return true;
                    }
                    if matches!(check, ChainCheck::Unverified(_)) {
                        *check = *new_check;
                        return true;
                    }
                    // Two conclusive results stay in order (a URL change may sit between).
                    return false;
                }
                _ => {}
            }
        }
        false
    }
}

/// The UI event queue: workers push, the UI thread drains on `WM_YW_EVENTS` and on its timer.
///
/// Three lanes share one FIFO: key worker results are never refused (they are bounded by the key
/// queue and a dropped signing result would leave its dApp waiter unanswered, spec/04 §1.2),
/// browser-bridge events are merged where only the latest value matters and bounded by
/// [`DAPP_EVENT_CAP`], everything else by [`EVENT_QUEUE_CAP`].
pub struct EventQueue {
    queue: Mutex<Lanes>,
    wake: Box<dyn Fn() + Send + Sync>,
}

impl core::fmt::Debug for EventQueue {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("EventQueue")
    }
}

impl EventQueue {
    /// A queue whose doorbell is `wake` (posting `WM_YW_EVENTS`).
    #[must_use]
    pub fn new(wake: Box<dyn Fn() + Send + Sync>) -> Self {
        Self {
            queue: Mutex::new(Lanes::default()),
            wake,
        }
    }

    /// Adds an event; rings the doorbell when the queue was empty. Key results are always
    /// accepted; browser events may be merged into a queued one.
    ///
    /// # Errors
    ///
    /// [`QueueFull`] when the event's lane is at its bound ([`DAPP_EVENT_CAP`] for browser
    /// events, [`EVENT_QUEUE_CAP`] for RPC and LLM events).
    pub fn push(&self, event: UiEvent) -> Result<(), QueueFull> {
        let was_empty = {
            let mut lanes = self
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match &event {
                UiEvent::Key(_) => {}
                UiEvent::Dapp(dapp) => {
                    if lanes.merge(dapp) {
                        return Ok(());
                    }
                    if lanes.dapp >= DAPP_EVENT_CAP {
                        return Err(QueueFull);
                    }
                    lanes.dapp += 1;
                }
                UiEvent::Rpc(_)
                | UiEvent::Llm(_)
                | UiEvent::LlmTest(_)
                | UiEvent::WalletConnect(_) => {
                    if lanes.other >= EVENT_QUEUE_CAP {
                        return Err(QueueFull);
                    }
                    lanes.other += 1;
                }
            }
            let was_empty = lanes.events.is_empty();
            lanes.events.push_back(event);
            was_empty
        };
        if was_empty {
            (self.wake)();
        }
        Ok(())
    }

    /// Takes all events (UI thread only).
    #[must_use]
    pub fn drain(&self) -> Vec<UiEvent> {
        let mut lanes = self
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        lanes.dapp = 0;
        lanes.other = 0;
        lanes.events.drain(..).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{
        DAPP_EVENT_CAP, EVENT_QUEUE_CAP, EventQueue, EvmSigned, KeyJob, KeyOutcome, KeyResult,
        MessageSignFailure, MessageSigned, QueueFull, RpcEvent, SignFailure, SignTicket, UiEvent,
    };
    use crate::browser::{DappEvent, GrantChange};
    use crate::flow::evm::ChainCheck;
    use crate::rpc::RpcFailure;

    fn queue() -> (EventQueue, Arc<AtomicUsize>) {
        let rings = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&rings);
        let queue = EventQueue::new(Box::new(move || {
            counter.fetch_add(1, Ordering::Relaxed);
        }));
        (queue, rings)
    }

    fn key(ticket: u64) -> UiEvent {
        UiEvent::Key(Box::new(KeyResult {
            epoch: 1,
            outcome: KeyOutcome::SignedEvm(EvmSigned {
                ticket: SignTicket(ticket),
                result: Err(SignFailure::JournalFull),
            }),
        }))
    }

    fn rpc() -> UiEvent {
        UiEvent::Rpc(RpcEvent::Simulating {
            job: 1,
            since_ms: 0,
        })
    }

    #[test]
    fn key_results_are_never_dropped_when_the_other_lanes_are_full() {
        let (queue, rings) = queue();
        for _ in 0..EVENT_QUEUE_CAP {
            assert_eq!(queue.push(rpc()), Ok(()));
        }
        assert_eq!(queue.push(rpc()), Err(QueueFull));
        for index in 0..DAPP_EVENT_CAP {
            let origin =
                yw_core::policy::BrowserOrigin::parse(&format!("https://s{index}.example"))
                    .unwrap();
            let event = DappEvent::GrantChanged {
                origin,
                change: GrantChange::Revoked,
            };
            assert_eq!(queue.push(UiEvent::Dapp(event)), Ok(()));
        }
        assert_eq!(
            queue.push(UiEvent::Dapp(DappEvent::Cancel(
                crate::browser::RequestKey {
                    conn: 1,
                    activation: crate::browser::envelope::Id32([1; 32]),
                    request: crate::browser::envelope::Id16([1; 16]),
                }
            ))),
            Err(QueueFull)
        );
        for ticket in 0..64 {
            assert_eq!(queue.push(key(ticket)), Ok(()));
        }
        assert_eq!(rings.load(Ordering::Relaxed), 1, "doorbell only when empty");
        let drained = queue.drain();
        let tickets: Vec<u64> = drained
            .iter()
            .filter_map(|event| match event {
                UiEvent::Key(result) => match &result.outcome {
                    KeyOutcome::SignedEvm(signed) => Some(signed.ticket.0),
                    _ => None,
                },
                _ => None,
            })
            .collect();
        assert_eq!(tickets, (0..64).collect::<Vec<_>>());
        // Drained: the lanes are free again.
        assert_eq!(queue.push(rpc()), Ok(()));
    }

    #[test]
    fn dapp_events_merge_where_only_the_latest_value_matters() {
        let (queue, _) = queue();
        let site = yw_core::policy::BrowserOrigin::parse("https://app.example").unwrap();
        let other = yw_core::policy::BrowserOrigin::parse("https://other.example").unwrap();
        let switch = |origin: &yw_core::policy::BrowserOrigin, target| {
            UiEvent::Dapp(DappEvent::GrantChanged {
                origin: origin.clone(),
                change: GrantChange::Chain(target),
            })
        };
        for count in 1..=5 {
            queue
                .push(UiEvent::Dapp(DappEvent::Connections(count)))
                .unwrap();
        }
        for target in [1, 999, 11_155_111] {
            queue.push(switch(&site, target)).unwrap();
        }
        queue.push(switch(&other, 1)).unwrap();
        let unverified = ChainCheck::Unverified(RpcFailure::Late);
        let verified = ChainCheck::Verified {
            genesis: [1; 32],
            pinned_now: true,
        };
        for check in [unverified, unverified, verified, unverified] {
            queue
                .push(UiEvent::Dapp(DappEvent::ChainChecked {
                    chain_id: 999,
                    check,
                }))
                .unwrap();
        }
        let events: Vec<DappEvent> = queue
            .drain()
            .into_iter()
            .filter_map(|event| match event {
                UiEvent::Dapp(event) => Some(event),
                _ => None,
            })
            .collect();
        assert_eq!(
            events,
            vec![
                DappEvent::Connections(5),
                DappEvent::GrantChanged {
                    origin: site,
                    change: GrantChange::Chain(11_155_111)
                },
                DappEvent::GrantChanged {
                    origin: other,
                    change: GrantChange::Chain(1)
                },
                // The first-use pin is never lost to a later inconclusive check.
                DappEvent::ChainChecked {
                    chain_id: 999,
                    check: verified
                },
            ]
        );
    }

    #[test]
    fn lock_cancelled_jobs_and_signing_results_of_old_epochs() {
        assert!(matches!(
            KeyJob::LoadMeta.cancelled_outcome(),
            KeyOutcome::Cancelled("LoadMeta", super::KeyJobError::Locked)
        ));
        // Signing results (with their ticket) are accepted from any epoch so the right waiter
        // is answered (4001 for a lock-cancelled one).
        let outcome = KeyOutcome::SignedMessage(MessageSigned {
            ticket: SignTicket(7),
            result: Err(MessageSignFailure::Locked),
        });
        assert!(super::accept_result(&KeyResult { epoch: 0, outcome }, 9));
        // So is a reset's result: a lock while it moves the files must not strand it.
        let outcome = KeyOutcome::WalletReset(Ok(crate::wallet_files::ResetReport {
            folder: None,
            moved: Vec::new(),
            settings_moved: false,
        }));
        assert!(super::accept_result(&KeyResult { epoch: 1, outcome }, 2));
        // The `Lock` of epoch 2 cancels what was queued before that lock; an unlock typed on
        // the lock screen after it (the worker was still busy) and the control jobs stay.
        let password = |text: &[u8]| yw_core::secret::Zeroizing::new(text.to_vec());
        let queue = super::KeyQueue::default();
        queue.push(1, KeyJob::LoadMeta);
        queue.push(
            1,
            KeyJob::Unlock {
                password: password(b"before"),
            },
        );
        queue.push(2, KeyJob::Lock);
        queue.push(2, KeyJob::Load);
        queue.push(
            2,
            KeyJob::Unlock {
                password: password(b"after"),
            },
        );
        let cancelled: Vec<(u64, &str)> = queue
            .cancel_pending(2)
            .into_iter()
            .map(|(epoch, job)| (epoch, job.name()))
            .collect();
        assert_eq!(cancelled, [(1, "LoadMeta"), (1, "Unlock")]);
        let mut kept = Vec::new();
        while !queue.is_empty() {
            kept.extend(queue.pop().map(|(_, job)| job.name()));
        }
        assert_eq!(kept, ["Lock", "Load", "Unlock"]);
    }

    /// 2026-12-04 (A5-4 review, spec/15 §6.2): the lock screen's fingerprint jobs (`Peek`, the
    /// `지문으로 잠금 해제` press) queued at the lock's epoch or later survive that lock like a
    /// typed `Unlock`; one from before it, a prompt's answer of any epoch, turning it on or off
    /// are cancelled, and what they report carries no bio key (only a name). 2026-12-04 (A5-5):
    /// so are fingerprint approval's jobs (the lock closes every approval window).
    #[test]
    fn a_lock_keeps_only_the_lock_screens_fingerprint_jobs() {
        use crate::workers::key::bio::{BioFail, BioJob, BioKey, BioReply, BioTexts};
        let texts = || BioTexts {
            title: "t".to_owned(),
            subtitle: "s".to_owned(),
            cancel: "c".to_owned(),
        };
        let answer = || BioJob::Answer {
            ticket: 1,
            answer: Ok(BioReply::Opened(BioKey::from_answer(&[3; 32]).unwrap())),
        };
        let queue = super::KeyQueue::default();
        queue.push(1, KeyJob::Bio(BioJob::Peek));
        queue.push(1, KeyJob::Bio(BioJob::Unlock { texts: texts() }));
        queue.push(1, KeyJob::Bio(answer()));
        queue.push(2, KeyJob::Lock);
        queue.push(2, KeyJob::Bio(BioJob::Peek));
        queue.push(2, KeyJob::Bio(BioJob::Unlock { texts: texts() }));
        queue.push(2, KeyJob::Bio(answer()));
        queue.push(
            3,
            KeyJob::Bio(BioJob::Answer {
                ticket: 2,
                answer: Err(BioFail::Back),
            }),
        );
        queue.push(
            2,
            KeyJob::Bio(BioJob::Arm {
                password: yw_core::secret::Zeroizing::new(b"p".to_vec()),
                texts: texts(),
                confirm: true,
            }),
        );
        queue.push(2, KeyJob::Bio(BioJob::Disable { password: None }));
        // 2026-12-04 A5-5: a fingerprint approval's jobs belong to the session the lock ends.
        queue.push(
            2,
            KeyJob::Bio(BioJob::Confirm {
                id: 1,
                digest: [1; 32],
                state: crate::meta::BioConfirm::On,
                texts: texts(),
            }),
        );
        queue.push(2, KeyJob::Bio(BioJob::ConfirmCancel { id: 1 }));
        queue.push(
            2,
            KeyJob::Bio(BioJob::ConfirmOn {
                password: yw_core::secret::Zeroizing::new(b"p".to_vec()),
            }),
        );
        queue.push(2, KeyJob::Bio(BioJob::ConfirmDelete));
        let cancelled = queue.cancel_pending(2);
        let names: Vec<(u64, &str)> = cancelled
            .iter()
            .map(|(epoch, job)| (*epoch, job.name()))
            .collect();
        assert_eq!(
            names,
            [
                (1, "BioPeek"),
                (1, "BioUnlock"),
                (1, "BioAnswer"),
                (2, "BioAnswer"),
                (3, "BioAnswer"),
                (2, "BioArm"),
                (2, "BioDisable"),
                (2, "BioConfirm"),
                (2, "BioConfirmCancel"),
                (2, "BioConfirmOn"),
                (2, "BioConfirmDelete"),
            ]
        );
        for (_, job) in cancelled {
            let name = job.name();
            assert!(matches!(
                job.cancelled_outcome(),
                KeyOutcome::Cancelled(said, super::KeyJobError::Locked) if said == name
            ));
        }
        let mut kept = Vec::new();
        while !queue.is_empty() {
            kept.extend(queue.pop().map(|(epoch, job)| (epoch, job.name())));
        }
        assert_eq!(kept, [(2, "Lock"), (2, "BioPeek"), (2, "BioUnlock")]);
    }
}
