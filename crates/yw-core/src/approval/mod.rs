//! Approval request model, display encoding, digest and one-shot consumption (spec/03 §11, the
//! canonical definition for every chain; D27, D31).
//!
//! Ported from `archive/spec-v2.4:crates/wallet-protocol/src/approval.rs:16-22,163-189,466-541`
//! (transcript digest, constant-time one-shot consume) without registry/ruleset/RPC-observation/
//! protocol-validity bindings, and with the simulation state always bound (D15). Display rules
//! come from `archive/spec-v2.4:crates/approval-wire/src/lib.rs:231-777,1212-1300`. SOL (M7, dApp
//! transactions M7.2) and BTC (M8) variants are included.

mod display;
pub(crate) mod message;
/// The chain-message display texts (spec/14).
pub use message::text as message_text;
mod store;
mod text;

pub use display::{
    ApprovalDisplay, DISPLAY_DOMAIN, DISPLAY_MAGIC, DisplayError, DisplayField, FieldKey,
    MAX_DISPLAY_FIELDS, MAX_DISPLAY_VALUE_BYTES, MAX_DISPLAY_WARNINGS, MAX_TITLE_BYTES,
};
pub use store::{
    APPROVAL_DOMAIN, APPROVAL_TTL_MS, ApprovalError, ApprovalState, ApprovalStore, Approved,
    approval_digest,
};
pub use text::{
    Escaped, RiskLevel, RuleId, Warning, escape_edges, escape_untrusted, is_forbidden_display_char,
    is_valid_display_text,
};

pub use crate::evm::display::{build_evm_tx_request, build_personal_request, build_typed_request};
pub use crate::sol::dapp::{SolCommitment, SolSendOptions, SolTxItem, SolTxMode, SolTxPayload};

/// The `요청 출처` value of every app-initiated approval (EVM, Solana, Bitcoin, Zcash and
/// `HyperCore` sends). It is display text and therefore part of `display_bytes` and the approval
/// digest (spec/03 §11.3); English per spec/14 §2.
pub const APP_ORIGIN: crate::lang::Text = crate::lang::Tpl {
    ko: "Your Wallet 앱",
    en: "Your Wallet app",
};

use core::fmt;

use crate::btc::msgsign::BtcMessageProtocol;
use crate::btc::{BtcKeySource, BtcNetwork, BtcPubKey, ScriptType};
use crate::codec::transcript::Transcript;
use crate::error::KeyError;
use crate::evm::address::Address;
use crate::evm::amount::U256;
use crate::evm::tx::Eip1559Tx;
use crate::policy::BrowserOrigin;
use crate::slip10::SolKeySource;
use crate::sol::{SolCluster, SolTransferIntent};
use crate::vault::EvmKeySource;

/// Random approval identifier.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ApprovalId(pub [u8; 16]);

impl fmt::Debug for ApprovalId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "ApprovalId({})", crate::hex::encode(&self.0))
    }
}

impl ApprovalId {
    /// A fresh non-zero identifier from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// [`KeyError::RandomnessUnavailable`].
    pub fn random() -> Result<Self, KeyError> {
        crate::entropy::random_nonzero_id().map(Self)
    }
}

/// Request origin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApprovalOrigin {
    /// This app (wallet send, speed-up, cancel).
    App,
    /// A dApp origin.
    Site(BrowserOrigin),
}

impl ApprovalOrigin {
    /// `"yw-app"` or [`BrowserOrigin::as_str`] (digest `origin_serialized`).
    #[must_use]
    pub fn serialized(&self) -> &str {
        match self {
            Self::App => "yw-app",
            Self::Site(origin) => origin.as_str(),
        }
    }
}

/// Chain reference bound into the digest (`chain_tag` 1 = EVM, 2 = Solana, 3 = Bitcoin).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainRef {
    /// EVM chain with its verified genesis hash.
    Evm {
        /// Chain id.
        chain_id: u64,
        /// Verified genesis (§1.4).
        genesis: [u8; 32],
    },
    /// Solana cluster with its checked genesis hash (spec/07 §13.1, §15.1).
    Solana {
        /// Cluster.
        cluster: SolCluster,
        /// `getGenesisHash` value (= the cluster's pinned hash).
        genesis: [u8; 32],
    },
    /// Bitcoin network with its pinned genesis hash (spec/08 §2, §10).
    Bitcoin {
        /// Network id: 1 mainnet, 2 testnet4.
        network: u8,
        /// Genesis hash bytes in display order (the §2 hex decoded).
        genesis: [u8; 32],
    },
    /// Zcash network with its pinned genesis hash (spec/12 §2, §9; `chain_tag` 5).
    Zcash {
        /// Network id: 1 mainnet, 2 testnet.
        network: u8,
        /// Genesis hash bytes in display order.
        genesis: [u8; 32],
    },
    /// Hyperliquid `HyperCore` (spec/11): no genesis; the network and the EIP-712 chain id.
    HyperCore {
        /// [`crate::hypercore::HcNetwork::code`]: 1 mainnet, 2 testnet.
        network: u8,
        /// `signatureChainId` of the signed action.
        signature_chain_id: u64,
    },
}

/// Signing account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountRef {
    /// EVM address.
    Evm(Address),
    /// Solana sender public key.
    Sol([u8; 32]),
    /// Bitcoin account public key `m/84'/{coin}'/0'` (`BtcMeta.account_pubkey`).
    Bitcoin([u8; 33]),
    /// Zcash transparent account public key (compressed, spec/12 §9).
    Zcash([u8; 33]),
}

/// Approval kind (digest byte).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ApprovalKind {
    /// EVM transaction.
    EvmTransaction = 0x10,
    /// EVM speed-up replacement.
    EvmSpeedUp = 0x11,
    /// EVM cancel replacement.
    EvmCancel = 0x12,
    /// `personal_sign`.
    EvmPersonalSign = 0x13,
    /// `eth_signTypedData_v4`.
    EvmTypedData = 0x14,
    /// Solana transfer (spec/07 §13.1; origin is always the app).
    SolTransfer = 0x20,
    /// Bitcoin send (spec/08 §10; origin is always the app).
    BtcSend = 0x30,
    /// Bitcoin RBF fee bump (spec/08 §9).
    BtcFeeBump = 0x31,
    /// dApp Solana message signature (`sol_signMessage`, spec/07 §19; ownership proof only).
    SolMessage = 0x21,
    /// dApp Sign-In-With-Solana (`sol_signIn`, spec/07 §19.4).
    SolSignIn = 0x22,
    /// dApp Solana transactions (`sol_signTransaction`, `sol_signAllTransactions`,
    /// `sol_signAndSendTransaction`, spec/07 §20; the mode is in the payload).
    SolTransaction = 0x23,
    /// dApp Bitcoin message signature (`btc_signMessage`, spec/08 §17; ownership proof only).
    BtcMessage = 0x32,
    /// Zcash transparent send (spec/12 §9; origin is always the app).
    ZecSend = 0x50,
    /// `HyperCore 전송`: an app-built Hyperliquid user-signed action (spec/11 §6).
    HyperCoreAction = 0x40,
}

impl ApprovalKind {
    /// The digest byte.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Whether this is a Bitcoin kind.
    #[must_use]
    pub const fn is_btc(self) -> bool {
        matches!(self, Self::BtcSend | Self::BtcFeeBump)
    }

    /// Whether this is a Solana or Bitcoin dApp message kind (ownership proof, no transaction).
    #[must_use]
    pub const fn is_chain_message(self) -> bool {
        matches!(self, Self::SolMessage | Self::SolSignIn | Self::BtcMessage)
    }

    /// Whether this is a dApp Solana transaction (spec/07 §20). It is not a chain message: the
    /// sign-only answer takes the chain-message route, the send its own (§20.8).
    #[must_use]
    pub const fn is_sol_transaction(self) -> bool {
        matches!(self, Self::SolTransaction)
    }

    /// Whether this is one of the three EVM transaction kinds.
    #[must_use]
    pub const fn is_evm_transaction(self) -> bool {
        matches!(
            self,
            Self::EvmTransaction | Self::EvmSpeedUp | Self::EvmCancel
        )
    }
}

/// What will be signed (digest bytes per spec/03 §11.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SigningPayload {
    /// A type-2 transaction (`0x02 ‖ rlp(9 fields)`).
    EvmTx(Eip1559Tx),
    /// App-only cancel, with its own approval transcript tag (spec/03 §11).
    EvmCancelExternal(Eip1559Tx),
    /// App-only return of all inputs, with its own transcript tag (spec/08 §9).
    BtcCancelExternal(Vec<u8>),
    /// The full EIP-191 preimage.
    EvmPersonal(Vec<u8>),
    /// `0x19 0x01 ‖ domainSeparator ‖ hashStruct`.
    EvmTypedData([u8; 66]),
    /// A Solana transfer intent (spec/07 §13.2).
    SolTransfer(SolTransferIntent),
    /// The Bitcoin `btc_payload` bytes (spec/08 §10).
    Btc(Vec<u8>),
    /// A Solana message (signed as-is with Ed25519) and its key (spec/07 §19).
    SolMessage(Box<SolMessagePayload>),
    /// dApp Solana transactions: the exact wire bytes, our signer slots and the resolved lookup
    /// addresses, the mode and the send options (spec/07 §20.6).
    SolTx(Box<SolTxPayload>),
    /// A Bitcoin message (BIP137 or BIP322) and its key (spec/08 §17).
    BtcMessage(Box<BtcMessagePayload>),
    /// The Zcash `zec_payload` bytes (spec/12 §9).
    Zec(Vec<u8>),
    /// A `HyperCore` user-signed action (signed as its EIP-712 preimage, spec/11 §5).
    HyperCore(Box<crate::hypercore::HcAction>),
}

/// What a Solana message approval signs: the exact message bytes with the key of `source`, whose
/// public key is `public` (the approval account).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolMessagePayload {
    /// Key source (standard path or imported key).
    pub source: SolKeySource,
    /// Ed25519 public key.
    pub public: [u8; 32],
    /// Message bytes (≤ 64 KiB, never a transaction, spec/07 §19.2).
    pub message: Vec<u8>,
}

impl SolMessagePayload {
    /// Digest bytes: transcript `"your-wallet/v3/sol-message"` v1 of the source, key and bytes.
    #[must_use]
    pub fn digest_bytes(&self) -> Vec<u8> {
        let mut transcript = Transcript::default();
        let _ = transcript.push_bytes(b"your-wallet/v3/sol-message");
        transcript.push_u16(1);
        let (a, b) = self.source.params();
        transcript.push_u8(self.source.tag());
        transcript.push_u32(a);
        transcript.push_u32(b);
        // Tag 8 (an added mnemonic's account) binds its record id; other tags are unchanged.
        if let Some(id) = self.source.mnemonic() {
            let _ = transcript.push_bytes(id.as_bytes());
        }
        let _ = transcript.push_bytes(&self.public);
        let _ = transcript.push_bytes(&self.message);
        transcript.into_bytes()
    }
}

/// What a Bitcoin message approval signs (spec/08 §17).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtcMessagePayload {
    /// Network of the address.
    pub network: BtcNetwork,
    /// Key source (receive index 0 of an HD account, or an imported key).
    pub source: BtcKeySource,
    /// Public key of the address.
    pub pubkey: BtcPubKey,
    /// Address type.
    pub script_type: ScriptType,
    /// The address as encoded.
    pub address: String,
    /// BIP137 (`Ecdsa`) or BIP322.
    pub protocol: BtcMessageProtocol,
    /// Message bytes (UTF-8 text from the dApp, ≤ 64 KiB).
    pub message: Vec<u8>,
}

impl BtcMessagePayload {
    /// Digest bytes: transcript `"your-wallet/v3/btc-message"` v1 of every field.
    #[must_use]
    pub fn digest_bytes(&self) -> Vec<u8> {
        let mut transcript = Transcript::default();
        let _ = transcript.push_bytes(b"your-wallet/v3/btc-message");
        transcript.push_u16(1);
        transcript.push_u8(self.network.id());
        match self.source {
            BtcKeySource::Derived {
                mnemonic,
                script_type,
                account,
                chain,
                index,
            } => {
                // An added mnemonic's key: its own source code and record id (spec/02 §8.6);
                // the primary mnemonic's bytes are unchanged.
                transcript.push_u8(if mnemonic.is_some() { 6 } else { 1 });
                if let Some(id) = mnemonic {
                    let _ = transcript.push_bytes(id.as_bytes());
                }
                transcript.push_u8(script_type.code());
                transcript.push_u32(account);
                transcript.push_bool(matches!(chain, crate::bip32::path::BtcChain::Change));
                transcript.push_u32(index);
            }
            BtcKeySource::Imported {
                id,
                script_type,
                compressed,
            } => {
                transcript.push_u8(2);
                let _ = transcript.push_bytes(&id);
                transcript.push_u8(script_type.code());
                transcript.push_bool(compressed);
            }
            BtcKeySource::EvmShared {
                evm_index,
                script_type,
            } => {
                transcript.push_u8(3);
                transcript.push_u8(script_type.code());
                transcript.push_u32(evm_index);
            }
            BtcKeySource::Hardware { key, script_type } => {
                transcript.push_u8(key.source_code());
                transcript.push_u8(script_type.code());
                transcript.push_u32(key.index());
            }
        }
        let _ = transcript.push_bytes(self.pubkey.as_bytes());
        transcript.push_u8(self.script_type.code());
        let _ = transcript.push_str(&self.address);
        transcript.push_u8(self.protocol.code());
        let _ = transcript.push_bytes(&self.message);
        transcript.into_bytes()
    }
}

impl SigningPayload {
    /// Canonical kind byte. The two external cancels share the existing transaction
    /// dispatch families, but never an approval digest with an ordinary replacement.
    #[must_use]
    pub const fn kind_code(&self, family: ApprovalKind) -> u8 {
        match self {
            Self::EvmCancelExternal(_) => 0x15,
            Self::BtcCancelExternal(_) => 0x33,
            _ => family.code(),
        }
    }

    /// The signing-payload bytes of the digest (spec/03 §11.4 table).
    #[must_use]
    pub fn digest_bytes(&self) -> Vec<u8> {
        match self {
            Self::EvmTx(tx) | Self::EvmCancelExternal(tx) => tx.signing_preimage(),
            Self::EvmPersonal(preimage) => preimage.clone(),
            Self::EvmTypedData(preimage) => preimage.to_vec(),
            Self::SolTransfer(intent) => intent.transcript(),
            Self::Btc(payload) | Self::BtcCancelExternal(payload) | Self::Zec(payload) => {
                payload.clone()
            }
            Self::SolMessage(payload) => payload.digest_bytes(),
            Self::SolTx(payload) => payload.digest_bytes(),
            Self::BtcMessage(payload) => payload.digest_bytes(),
            Self::HyperCore(action) => action.digest_bytes(),
        }
    }
}

/// Key used to sign. Not part of the digest (§4.3-5 recovery check binds the account).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signer {
    /// An EVM key from the vault.
    Evm(EvmKeySource),
    /// The key source is in the payload (SOL intent `source`; BTC per-input paths; the signing
    /// check binds the account).
    FromPayload,
}

/// Simulation block binding (spec/03 §6.5, §11.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SimBinding {
    /// Block number.
    pub number: u64,
    /// Parent hash.
    pub parent_hash: [u8; 32],
    /// Timestamp.
    pub timestamp: u64,
    /// Base fee.
    pub base_fee: U256,
    /// `sim_digest`.
    pub sim_digest: [u8; 32],
}

/// Simulation verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SimVerdict {
    /// Success, fully interpreted.
    Ok = 0,
    /// `status 0x0` (E02).
    Reverted = 1,
    /// Interpreted with gaps (E03, E04, E07, E08, E09).
    Incomplete = 2,
}

/// Why there is no simulation result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SimNoneReason {
    /// `simulation = unsupported` (E36).
    Unsupported = 1,
    /// Transport error.
    Transport = 2,
    /// Timeout.
    Timeout = 3,
    /// HTTP/JSON-RPC 429.
    RateLimited = 4,
    /// Top-level JSON-RPC error.
    RpcError = 5,
    /// Malformed response.
    Malformed = 6,
    /// Response or log limits exceeded.
    TooLarge = 7,
    /// A blocking condition stopped preparation before step 8.
    Skipped = 8,
}

/// Simulation state bound into the approval digest (`sim_tag`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SimulationBinding {
    /// 0: messages, SOL and BTC.
    NotApplicable,
    /// 1: a simulation block exists.
    Simulated {
        /// Verdict.
        verdict: SimVerdict,
        /// Block binding.
        block: SimBinding,
    },
    /// 2: EVM transaction without a result.
    None {
        /// Reason.
        reason: SimNoneReason,
    },
}

impl SimulationBinding {
    /// The digest tag.
    #[must_use]
    pub const fn tag(&self) -> u8 {
        match self {
            Self::NotApplicable => 0,
            Self::Simulated { .. } => 1,
            Self::None { .. } => 2,
        }
    }
}

/// The display model (spec/03 §11.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalDraft {
    /// Identifier.
    pub id: ApprovalId,
    /// Origin.
    pub origin: ApprovalOrigin,
    /// Chain.
    pub chain: ChainRef,
    /// Signing account.
    pub account: AccountRef,
    /// Key source.
    pub signer: Signer,
    /// Kind.
    pub kind: ApprovalKind,
    /// Signing payload.
    pub payload: SigningPayload,
    /// Display model.
    pub display: ApprovalDisplay,
    /// Simulation binding.
    pub simulation: SimulationBinding,
}

/// An issued approval request (only [`ApprovalStore::issue`] creates one).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalRequest {
    /// Identifier.
    pub id: ApprovalId,
    /// Origin.
    pub origin: ApprovalOrigin,
    /// Chain.
    pub chain: ChainRef,
    /// Signing account.
    pub account: AccountRef,
    /// Key source.
    pub signer: Signer,
    /// Kind.
    pub kind: ApprovalKind,
    /// Signing payload.
    pub payload: SigningPayload,
    /// Display model.
    pub display: ApprovalDisplay,
    /// Simulation binding.
    pub simulation: SimulationBinding,
    /// First Ready display (wall clock, log only).
    pub created_unix_ms: u64,
    /// `created_unix_ms + 120,000` (digest/display/log only).
    pub expires_unix_ms: u64,
    /// Approval digest (spec/03 §11.4).
    pub digest: [u8; 32],
}

/// Code at an address (spec/03 §8.5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CodeKind {
    /// No code.
    #[default]
    Eoa,
    /// EIP-7702 delegation designator `0xef0100 ‖ target`.
    Delegated7702 {
        /// Delegation target.
        target: Address,
    },
    /// Contract code.
    Contract,
    /// The lookup failed (`eth_getCode` error or malformed result): treated as risky — E39 for an
    /// approval spender, T18 for a typed-data spender (spec/03 §8.5). yw-app records this instead
    /// of leaving the address unclassified.
    Unknown,
}

impl CodeKind {
    /// Classifies `eth_getCode` output.
    #[must_use]
    pub fn from_code(code: &[u8]) -> Self {
        if code.is_empty() {
            return Self::Eoa;
        }
        if let Some(target) = code.strip_prefix(&[0xef, 0x01, 0x00])
            && let Ok(target) = <[u8; 20]>::try_from(target)
        {
            return Self::Delegated7702 {
                target: Address::from_bytes(target),
            };
        }
        Self::Contract
    }
}

/// Token metadata looked up by yw-app (spec/03 §2.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenMeta {
    /// Symbol (`None` → `?`, E26).
    pub symbol: Option<String>,
    /// Decimals (`None` → raw units, E25).
    pub decimals: Option<u8>,
    /// Registry token (trusted symbol).
    pub registered: bool,
}

/// Chain facts gathered during preparation (spec/03 §3.7 steps 4 and 9).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainFacts {
    /// `eth_getCode(account)` (E17).
    pub account_code: CodeKind,
    /// Classified addresses (spenders, operators, recipients, verifying contracts).
    pub code: Vec<(Address, CodeKind)>,
    /// Token metadata.
    pub tokens: Vec<(Address, TokenMeta)>,
    /// `balanceOf(account)` per token.
    pub balances: Vec<(Address, U256)>,
    /// Address-book names (already user-entered text; escaped at display).
    pub address_book: Vec<(Address, String)>,
    /// This wallet's own EVM accounts and their labels (user-entered text; escaped at display):
    /// address rows show `[내 계정: …]` and E28 knows them like address-book entries.
    pub own_accounts: Vec<(Address, String)>,
    /// The W-ADDR-3 set (spec/04 §2.15 row 7): address-book entries with their verified flag,
    /// own accounts, then past recipients of every EVM chain. E43 compares transaction
    /// recipients with it, and a verified book entry's row shows `✓ 확인됨`. Empty: no check.
    pub known: Vec<crate::evm::address::KnownAddress>,
    /// Typed data: some lookups were skipped (the 16-lookup limit or the budget, spec/03 §8.5),
    /// shown as E27 by the typed-data rules (a transaction's step 9 adds its E27 itself).
    pub lookups_limited: bool,
    /// The OP-stack L1 data fee of the prepared transaction (spec/03 §3.4a), `None` when the
    /// chain charges none or the lookup failed (E41).
    pub l1_fee: Option<crate::evm::fee::L1FeeQuote>,
    /// The app's checks for a dApp-requested Hyperliquid transfer (spec/11 §7); `None` fails
    /// closed (high risk).
    pub hyperliquid: Option<crate::hypercore::display::HlSiteFacts>,
}

impl ChainFacts {
    /// Code kind of `address`.
    #[must_use]
    pub fn code_of(&self, address: &Address) -> Option<CodeKind> {
        self.code
            .iter()
            .find_map(|(known, kind)| (known == address).then_some(*kind))
    }

    /// Token metadata of `address`.
    #[must_use]
    pub fn token(&self, address: &Address) -> Option<&TokenMeta> {
        self.tokens
            .iter()
            .find_map(|(known, meta)| (known == address).then_some(meta))
    }

    /// Balance of `token`.
    #[must_use]
    pub fn balance(&self, token: &Address) -> Option<U256> {
        self.balances
            .iter()
            .find_map(|(known, balance)| (known == token).then_some(*balance))
    }

    /// Address-book name of `address`.
    #[must_use]
    pub fn book_name(&self, address: &Address) -> Option<&str> {
        self.address_book
            .iter()
            .find_map(|(known, name)| (known == address).then_some(name.as_str()))
    }

    /// The label of `address` when it is one of this wallet's own accounts.
    #[must_use]
    pub fn own_name(&self, address: &Address) -> Option<&str> {
        self.own_accounts
            .iter()
            .find_map(|(known, name)| (known == address).then_some(name.as_str()))
    }

    /// Whether `address` is an address-book entry the user marked verified (`✓ 확인됨`).
    #[must_use]
    pub fn book_verified(&self, address: &Address) -> bool {
        self.known.iter().any(|entry| {
            entry.address == *address && entry.verified && !entry.mine && !entry.history
        })
    }

    /// The known address `address` imitates (W-ADDR-3, E43) with the equal leading and
    /// trailing hex digits ([`crate::evm::address::poisoning_look_alike`]).
    #[must_use]
    pub fn look_alike(
        &self,
        address: &Address,
    ) -> Option<(&crate::evm::address::KnownAddress, (usize, usize))> {
        crate::evm::address::poisoning_look_alike(&self.known, address)
    }
}

#[cfg(test)]
mod tests {
    use super::CodeKind;
    use crate::evm::address::Address;

    #[test]
    fn code_classification() {
        assert_eq!(CodeKind::from_code(&[]), CodeKind::Eoa);
        let mut delegated = vec![0xef, 0x01, 0x00];
        delegated.extend_from_slice(&[0x42; 20]);
        assert_eq!(
            CodeKind::from_code(&delegated),
            CodeKind::Delegated7702 {
                target: Address::from_bytes([0x42; 20])
            }
        );
        delegated.push(0);
        assert_eq!(CodeKind::from_code(&delegated), CodeKind::Contract);
        assert_eq!(CodeKind::from_code(&[0x60, 0x80]), CodeKind::Contract);
    }
}
