//! Form state of the main screens (spec/15 §3.2, §11.3, §11.4 S3): the text of each plain edit,
//! and the credential units captured with one press.
//!
//! Plain edits ([`EditField`]) hold no wallet secret; their text lives in [`FormState`] as
//! `Zeroizing` strings anyway, because the `WalletConnect` pairing link (its `symKey`, spec/15
//! §12.2) and RPC URLs pass through them. The seven masked credential edits ([`CredField`]: RPC
//! tokens, keys and URLs, D13) are never form state: the shell reads them only when a press that
//! uses them happens and hands the units over in a [`PressInput`], wiped on drop (D28).
//!
//! 2026-11-18 (S3 B1): created. S3 mirrors the form state from the Windows edits (`Cmd::Form`
//! at every press and after every render, Windows-transitional); S5 makes it engine-owned.
//!
//! 2026-11-18 (S3 D1): a press also carries what the shell read from the clipboard for it
//! ([`ClipInput`], the `WalletConnect` panel's `클립보드에서 연결` and `클립보드 이미지에서 QR
//! 읽기`); before, the handler read the clipboard itself.
//!
//! 2026-11-20 (S4 P5): the Windows `CF_DIB` bytes ([`ClipInput::WinDib`]) are wiped on drop
//! (before, a plain `Vec`), and the `WalletConnect` panel's `이미지 파일에서 QR 읽기` carries the
//! image file the shell read and decoded with the press ([`ImageInput`]); before, the handler
//! opened and decoded the file itself.
//!
//! 2026-11-24 (spec/15 §11.3, §11.4 S5-6, S5 plan O-3/O-4): the form state is the engine's. The
//! Windows read-backs are gone (`Cmd::Form` at every press and after every render,
//! `Cmd::FieldShown` after a field write, and `FormSnapshot`): the engine knows what the plain
//! edits show from what it was told and what it drew ([`FormSync`]) — `Cmd::Edit` (a user's
//! change), the field writes it emitted (resolved when the shell takes them from the outbox:
//! a drawn edit shows the written text, an edit that is not drawn changes nothing), and every
//! drawn model: the plan of the model it built ([`FormPlan`], kept by `Wallet::screen`) is
//! compared with the one drawn before by the Windows keep rule (`common_ends` and `keeps_edit`
//! of yw-app `ui::main_window::ControlSet::sync`) when the shell answers `Effect::Render` with
//! `Cmd::Rendered { focus }`, the plain edit that had the keyboard focus. The shell's debug
//! shadow read (yw-app `App::check_form_in_step`) still compares the result with the edits at
//! the end of every drain.

use core::fmt;

use yw_core::lang::Lang;
use yw_core::secret::Zeroizing;

use crate::cmd::Press;
use crate::screen::model::{Act, Ctl, CtlKind, Item};

/// A plain (non-secret, non-credential) edit of the main screens.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EditField {
    /// The account rename edit of the core screens.
    CoreRename,
    /// Settings › 보안: auto-lock minutes.
    CoreAutoLock,
    /// Address book: address.
    BookAddress,
    /// Address book: label.
    BookLabel,
    /// Filter contacts by name or address.
    BookSearch,
    /// Filter visible grants by origin.
    SiteSearch,
    /// Address book: the `이 주소 저장` prompt's label.
    BookPromptLabel,
    /// Bitcoin send: recipient.
    BtcSendTo,
    /// Bitcoin send: amount.
    BtcSendAmount,
    /// Bitcoin send: manual fee rate.
    BtcFeeManual,
    /// Bitcoin send: typed confirmation of a high fee.
    BtcTypedFee,
    /// Bitcoin fee bump: manual fee rate.
    BtcBumpManual,
    /// Bitcoin fee bump: typed confirmation of a high fee.
    BtcBumpTyped,
    /// Bitcoin account card: name.
    BtcRename,
    /// Settings › Bitcoin: Esplora URL, mainnet.
    BtcEsploraMainnet,
    /// Settings › Bitcoin: Esplora URL, testnet4.
    BtcEsploraTestnet4,
    /// EVM send: recipient.
    EvmSendTo,
    /// EVM send: amount.
    EvmSendAmount,
    /// EVM token form: contract address.
    EvmTokenAddress,
    /// EVM token form: label.
    EvmTokenLabel,
    /// EVM chain form: chain id.
    EvmChainId,
    /// EVM chain form: name.
    EvmChainName,
    /// EVM chain form: symbol.
    EvmChainSymbol,
    /// EVM chain form: decimals.
    EvmChainDecimals,
    /// EVM chain form: explorer URL.
    EvmChainExplorer,
    /// EVM fee caps: max fee.
    EvmCapFee,
    /// EVM fee caps: max tip.
    EvmCapTip,
    /// EVM fee caps: max total.
    EvmCapTotal,
    /// S15 explorer card: transaction template.
    ExplorerTx,
    /// S15 explorer card: address template.
    ExplorerAddress,
    /// `HyperCore`: recipient.
    HcTo,
    /// `HyperCore`: amount.
    HcAmount,
    /// `HyperCore` settings: testnet API URL.
    HcApi,
    /// AI 설명: endpoint URL.
    LlmEndpoint,
    /// AI 설명: model.
    LlmModel,
    /// AI 설명: max tokens.
    LlmMaxTokens,
    /// Recovery phrases: the typed word that confirms a removal.
    MnRemoveTyped,
    /// Recovery phrases: name.
    MnRename,
    /// S22: the typed reset phrase.
    ResetPhrase,
    /// Solana send: recipient.
    SolSendTo,
    /// Solana send: amount.
    SolSendAmount,
    /// Settings › Solana: fee cap.
    SolFeeCap,
    /// Settings › Solana: compute-unit price.
    SolCuPrice,
    /// Solana account card: name.
    SolRename,
    /// `WalletConnect`: pairing link (holds the pairing `symKey`).
    WcUri,
    /// `WalletConnect`: QR image file path.
    WcFile,
    /// `WalletConnect`: project id.
    WcProject,
    /// `YubiKey` wizard: SIG account index.
    YkSigIndex,
    /// `YubiKey` wizard: AUT account index.
    YkAutIndex,
    /// `YubiKey` wizard: Solana account count.
    YkSolCount,
    /// `YubiKey` wizard: Solana first account.
    YkSolStart,
    /// `YubiKey` wizard: the typed word that confirms an overwrite.
    YkOverwrite,
    /// `YubiKey` card: name.
    YkCardName,
    /// `YubiKey` re-slot: SIG account index.
    YkReslotSigIndex,
    /// `YubiKey` re-slot: AUT account index.
    YkReslotAutIndex,
    /// `YubiKey` clear: the typed confirmation word.
    YkClearConfirm,
    /// `YubiKey` re-slot: the typed loss acknowledgement.
    YkReslotLoss,
    /// `YubiKey` clear: the typed loss acknowledgement.
    YkClearLoss,
    /// Zcash send: recipient.
    ZecSendTo,
    /// Zcash send: amount.
    ZecSendAmount,
}

impl EditField {
    /// Every plain edit.
    pub const ALL: [Self; 60] = [
        Self::CoreRename,
        Self::CoreAutoLock,
        Self::BookAddress,
        Self::BookLabel,
        Self::BookSearch,
        Self::SiteSearch,
        Self::BookPromptLabel,
        Self::BtcSendTo,
        Self::BtcSendAmount,
        Self::BtcFeeManual,
        Self::BtcTypedFee,
        Self::BtcBumpManual,
        Self::BtcBumpTyped,
        Self::BtcRename,
        Self::BtcEsploraMainnet,
        Self::BtcEsploraTestnet4,
        Self::EvmSendTo,
        Self::EvmSendAmount,
        Self::EvmTokenAddress,
        Self::EvmTokenLabel,
        Self::EvmChainId,
        Self::EvmChainName,
        Self::EvmChainSymbol,
        Self::EvmChainDecimals,
        Self::EvmChainExplorer,
        Self::EvmCapFee,
        Self::EvmCapTip,
        Self::EvmCapTotal,
        Self::ExplorerTx,
        Self::ExplorerAddress,
        Self::HcTo,
        Self::HcAmount,
        Self::HcApi,
        Self::LlmEndpoint,
        Self::LlmModel,
        Self::LlmMaxTokens,
        Self::MnRemoveTyped,
        Self::MnRename,
        Self::ResetPhrase,
        Self::SolSendTo,
        Self::SolSendAmount,
        Self::SolFeeCap,
        Self::SolCuPrice,
        Self::SolRename,
        Self::WcUri,
        Self::WcFile,
        Self::WcProject,
        Self::YkSigIndex,
        Self::YkAutIndex,
        Self::YkSolCount,
        Self::YkSolStart,
        Self::YkOverwrite,
        Self::YkCardName,
        Self::YkReslotSigIndex,
        Self::YkReslotAutIndex,
        Self::YkClearConfirm,
        Self::YkReslotLoss,
        Self::YkClearLoss,
        Self::ZecSendTo,
        Self::ZecSendAmount,
    ];

    /// Read cap in UTF-16 units: the one cap the Windows app reads the field with (2026-11-18:
    /// yw-app's read sites each pass this literal or their module's `TEXT_MAX`).
    #[must_use]
    pub const fn cap(self) -> usize {
        match self {
            Self::CoreAutoLock
            | Self::LlmMaxTokens
            | Self::YkSigIndex
            | Self::YkAutIndex
            | Self::YkSolCount
            | Self::YkSolStart => 8,
            Self::YkOverwrite
            | Self::YkReslotSigIndex
            | Self::YkReslotAutIndex
            | Self::YkClearConfirm
            | Self::YkReslotLoss
            | Self::YkClearLoss => 16,
            Self::MnRemoveTyped | Self::ResetPhrase => 32,
            Self::CoreRename
            | Self::BtcRename
            | Self::MnRename
            | Self::WcProject
            | Self::YkCardName => 64,
            Self::LlmModel => 128,
            Self::SolSendTo
            | Self::SolSendAmount
            | Self::SolFeeCap
            | Self::SolCuPrice
            | Self::SolRename => 256,
            Self::BookAddress
            | Self::BookSearch
            | Self::SiteSearch
            | Self::BookLabel
            | Self::BookPromptLabel
            | Self::BtcSendTo
            | Self::BtcSendAmount
            | Self::BtcFeeManual
            | Self::BtcTypedFee
            | Self::BtcBumpManual
            | Self::BtcBumpTyped
            | Self::BtcEsploraMainnet
            | Self::BtcEsploraTestnet4
            | Self::EvmSendTo
            | Self::EvmSendAmount
            | Self::EvmTokenAddress
            | Self::EvmTokenLabel
            | Self::EvmChainId
            | Self::EvmChainName
            | Self::EvmChainSymbol
            | Self::EvmChainDecimals
            | Self::EvmChainExplorer
            | Self::EvmCapFee
            | Self::EvmCapTip
            | Self::EvmCapTotal
            | Self::ExplorerTx
            | Self::ExplorerAddress
            | Self::HcTo
            | Self::HcAmount
            | Self::HcApi => 512,
            Self::WcFile | Self::ZecSendTo | Self::ZecSendAmount => 1_024,
            Self::WcUri | Self::LlmEndpoint => 2_048,
        }
    }

    /// `text` cut to [`cap`](Self::cap) UTF-16 units and decoded like the Windows edit read
    /// (`String::from_utf16_lossy` of the first `cap()` units: a surrogate pair split by the cut
    /// becomes U+FFFD), so a value is the same whether the shell or the logic cut it. No
    /// intermediate buffer outlives the call unwiped.
    #[must_use]
    pub fn clamp(self, text: &str) -> Zeroizing<String> {
        let cap = self.cap();
        let mut units = Zeroizing::new(Vec::with_capacity(text.len().min(cap)));
        units.extend(text.encode_utf16().take(cap));
        // A UTF-16 unit decodes to at most 3 UTF-8 bytes (U+FFFD for a lone surrogate), so the
        // string never reallocates and leaves no copy behind.
        let mut out = Zeroizing::new(String::with_capacity(units.len().saturating_mul(3)));
        out.extend(
            char::decode_utf16(units.iter().copied())
                .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER)),
        );
        out
    }
}

/// The seven masked credential edits (RPC tokens, keys and URLs; D13). Never in [`FormState`],
/// `Cmd::Edit`, [`FormSnapshot`] or an `Effect` payload (D28).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredField {
    /// Settings › 네트워크: `QuickNode` endpoint name.
    QnName,
    /// Settings › 네트워크: `QuickNode` token.
    QnToken,
    /// Settings › 네트워크: Alchemy key.
    AlchemyKey,
    /// Settings › 네트워크: a network's replacement RPC URL (`교체`).
    RpcReplace,
    /// S08 처음 설정: `QuickNode` endpoint URL.
    DoneQn,
    /// EVM chain form: RPC URL.
    ChainRpc,
    /// AI 설명: API key.
    LlmKey,
}

impl CredField {
    /// Every credential edit.
    pub const ALL: [Self; 7] = [
        Self::QnName,
        Self::QnToken,
        Self::AlchemyKey,
        Self::RpcReplace,
        Self::DoneQn,
        Self::ChainRpc,
        Self::LlmKey,
    ];

    /// Read cap in UTF-16 units (yw-app `TOKEN_MAX_UNITS` 256, `URL_MAX_UNITS` 2 048, the chain
    /// form's RPC 2 048 and the LLM key 1 024).
    #[must_use]
    pub const fn cap(self) -> usize {
        match self {
            Self::QnName | Self::QnToken | Self::AlchemyKey | Self::DoneQn => 256,
            Self::LlmKey => 1_024,
            Self::RpcReplace | Self::ChainRpc => 2_048,
        }
    }

    /// The name of the field, as its screen labels it (spec/15 §9.2; 2026-11-27 A3-3): the title
    /// of the Android credential window that types it. The screens' own catalogue entries (the
    /// `교체` field has no label of its own on its screen: the RPC address it is).
    #[must_use]
    pub fn label(self, lang: Lang) -> &'static str {
        use crate::screen::build::{core::text as core, evm::text as evm, llm::text as llm};
        match self {
            Self::QnName => core::QN_NAME.get(lang),
            Self::QnToken => core::QN_TOKEN.get(lang),
            Self::AlchemyKey => core::API_KEY.get(lang),
            Self::DoneQn => core::QUICKNODE_ADDRESS.get(lang),
            Self::RpcReplace | Self::ChainRpc => evm::RPC_ADDRESS.get(lang),
            Self::LlmKey => llm::KEY.get(lang),
        }
    }
}

/// The credential edits the handler of `press` reads (spec/15 §9.2, plan §3.4): a shell hands
/// their text in with the press (`PressInput`), and no other. 2026-11-27 (spec/15 §17 A3-3): the
/// rule is the engine's, keyed by the press (the Android shell fills a press's input from its app
/// keyboard's buffers by it); before, only yw-app `ui::cmd_table::creds_for` had it, keyed by the
/// Windows control id, which its table test now pins to this one
/// (`creds_for_is_the_engine_rule`). A network row's `테스트` and the S10 cards' `테스트` read the
/// open `교체` field only when it is that network's (the units are wiped unread otherwise).
#[must_use]
pub const fn creds_for(press: Press) -> &'static [CredField] {
    use crate::cmd::{CorePress, EvmPress, LlmPress, RpcRowAction};
    const TEMPLATE: &[CredField] = &[CredField::QnName, CredField::QnToken, CredField::AlchemyKey];
    const REPLACE: &[CredField] = &[CredField::RpcReplace];
    match press {
        Press::Core(CorePress::TemplateSave | CorePress::Generate) => TEMPLATE,
        Press::Core(
            CorePress::ReplaceSave
            | CorePress::EvmRpcTest
            | CorePress::SolRpcTest
            | CorePress::RpcRow(_, RpcRowAction::Test),
        ) => REPLACE,
        Press::Core(CorePress::DoneConnect) => &[CredField::DoneQn],
        Press::Evm(EvmPress::ChainSave) => &[CredField::ChainRpc],
        Press::Llm(LlmPress::KeySave) => &[CredField::LlmKey],
        _ => &[],
    }
}

/// Where a shell that keeps the credential edits' text itself hands it to a press (2026-11-27,
/// spec/15 §9.2, §17 A3-3: the Android app keyboard's buffers, `crate::wire`): the engine asks
/// only for the fields [`creds_for`] names for the press, and only for one drawn in the model the
/// press was made on (one not drawn is `CredUnits::Absent`, as the Windows read of a missing
/// edit).
pub trait CredSource {
    /// A copy of what credential edit `field` holds now, wiped when dropped.
    fn units(&self, field: CredField) -> Zeroizing<Vec<u16>>;
}

/// A shell that keeps no credential text (every drawn credential edit reads empty).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoCreds;

impl CredSource for NoCreds {
    fn units(&self, _field: CredField) -> Zeroizing<Vec<u16>> {
        Zeroizing::new(Vec::new())
    }
}

// 2026-11-24 (spec/15 §11.4 S5-6): `FormSnapshot`, what the plain edits showed (the
// Windows-transitional `Cmd::Form`), is gone with that read-back.

/// `{field: len, …}` of a field list.
struct Lengths<'a>(&'a [(EditField, Zeroizing<String>)]);

impl fmt::Debug for Lengths<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_map()
            .entries(self.0.iter().map(|(field, text)| (field, text.len())))
            .finish()
    }
}

/// The text of each plain edit on screen. `None` = no such edit (as the Windows read of a
/// missing control), so every caller's fallback keeps its meaning. S3: mirrored from the shell;
/// S5: owned here (Android sends only `Cmd::Edit`). 2026-11-24 (S5-6): owned here — kept by
/// [`FormSync`]; `replace` (the snapshot of `Cmd::Form`) is gone.
#[derive(Clone, Default)]
pub struct FormState {
    fields: Vec<(EditField, Zeroizing<String>)>,
}

impl FormState {
    /// Sets one field; `None` removes it.
    pub fn set(&mut self, field: EditField, text: Option<Zeroizing<String>>) {
        let at = self.fields.iter().position(|(known, _)| *known == field);
        match (at, text) {
            (Some(at), Some(text)) => {
                if let Some(slot) = self.fields.get_mut(at) {
                    slot.1 = text;
                }
            }
            (Some(at), None) => {
                self.fields.remove(at);
            }
            (None, Some(text)) => self.fields.push((field, text)),
            (None, None) => {}
        }
    }

    /// The field's text, `None` when the edit does not exist.
    #[must_use]
    pub fn text(&self, field: EditField) -> Option<&str> {
        self.fields
            .iter()
            .find(|(known, _)| *known == field)
            .map(|(_, text)| text.as_str())
    }
}

/// Field names and lengths only.
impl fmt::Debug for FormState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FormState")
            .field("fields", &Lengths(&self.fields))
            .finish()
    }
}

/// One credential field listed for a press.
pub enum CredUnits {
    /// Its edit did not exist when the press happened (reads as empty).
    Absent,
    /// The UTF-16 units it held.
    Units(Zeroizing<Vec<u16>>),
}

/// The unit count only.
impl fmt::Debug for CredUnits {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent => formatter.write_str("Absent"),
            Self::Units(units) => formatter.debug_tuple("Units").field(&units.len()).finish(),
        }
    }
}

/// What the shell read from the clipboard for a press that pairs from it (2026-11-18, S3 D1:
/// spec/13 §6; before, the `WalletConnect` handler read the clipboard itself). Read only when
/// such a press happens, never written.
pub enum ClipInput {
    /// No main window (nothing is read; the press does nothing, as before).
    NoWindow,
    /// A pairing link (`wc:`, or a wholly percent-encoded `wc%3A…`) copied as text. It holds the
    /// pairing `symKey` (spec/15 §12.2), so it is wiped with the press input. Other clipboard
    /// text never becomes a `String`: the shell checks the start on the UTF-16 units.
    Link(Zeroizing<String>),
    /// Windows `CF_DIB` bytes (a Win+Shift+S capture), parsed by
    /// `walletconnect::qr_decode::dib_to_bgra`. Windows only: Android pairs through the
    /// prefilled link and the camera reader (spec/15 §12.2), not this input. Wiped on drop
    /// (2026-11-20, S4 P5: the image may show a pairing QR, whose link holds the `symKey`; the
    /// shell moves `read_dib`'s buffer in without a copy. Before, a plain `Vec`, as `read_dib`
    /// returned it). 2026-11-20 (S4 P5 review): what stays unwiped is recorded as a later item
    /// (spec/13 §6): the QR decoder's grayscale copy of the pixels (`qr_decode::Gray`) and the
    /// decoded link text (`decode_bgra_text`'s `String` and `wc_pair`'s trimmed copy) are plain
    /// buffers, so after a QR press the image as luma and the link still sit in freed memory
    /// unwiped, as before P5. The BGRA pixels `dib_to_bgra` makes are wiped on every path.
    /// 2026-11-21 (S4 F15, spec/15 §18 item 15): that item is done: `Gray`'s luma, the decoded
    /// text and `wc_pair`'s trimmed copy are `Zeroizing`. Still plain: the decoder's inner
    /// buffers (binarised images, sampled grid, codewords, segments; spec/13 §6), and (F15
    /// review, older than F15) yw-core `parse_pairing_uri`'s copies: a plain `String` per
    /// percent-decoded query value, the `symKey` hex included, made twice per pair (`wc_pair`'s
    /// check and the worker's `pair`), and the whole link when it starts `wc%3A` (spec/15 §18
    /// item 17). 2026-11-21 (S4 F17): those parsing copies are wiped on drop too; the
    /// decoder's inner buffers stay plain.
    WinDib(Zeroizing<Vec<u8>>),
    /// The clipboard holds no image.
    NoImage,
    /// The clipboard could not be opened.
    OpenFailed,
}

/// The variant and a length only (the link is the pairing secret).
impl fmt::Debug for ClipInput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoWindow => formatter.write_str("NoWindow"),
            Self::Link(text) => formatter.debug_tuple("Link").field(&text.len()).finish(),
            Self::WinDib(bytes) => formatter.debug_tuple("WinDib").field(&bytes.len()).finish(),
            Self::NoImage => formatter.write_str("NoImage"),
            Self::OpenFailed => formatter.write_str("OpenFailed"),
        }
    }
}

/// What the shell read for the `WalletConnect` panel's `이미지 파일에서 QR 읽기` (2026-11-20, S4
/// P5: spec/13 §6; before, the handler opened and decoded the file itself): the path is the
/// panel's path field at the press (a quoted path from Explorer's `경로로 복사` is accepted).
/// Only a regular file of at most 64 MB that starts like a PNG, JPEG, BMP or GIF file is handed
/// to the platform decoder (Windows: GDI+). Read only when that press happens, never written.
pub enum ImageInput {
    /// The path field is empty (after trimming spaces and quotes).
    NoPath,
    /// Not an acceptable image file (missing, not a regular file, too large, or another
    /// signature); nothing was handed to the decoder.
    Refused,
    /// The decoder could not read the file.
    Unreadable,
    /// The decoded image: `width × height` pixels, 4 bytes each in B, G, R, A order, top row
    /// first. Wiped on drop (it may show a pairing QR). 2026-11-20 (S4 P5 review): the QR
    /// decoder's grayscale copy and the decoded link text are not wiped yet (a later item,
    /// spec/13 §6; see [`ClipInput::WinDib`]).
    Pixels {
        /// Width in pixels.
        width: usize,
        /// Height in pixels.
        height: usize,
        /// `width * height * 4` bytes.
        pixels: Zeroizing<Vec<u8>>,
    },
}

/// The variant and, for pixels, the size and byte length only.
impl fmt::Debug for ImageInput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoPath => formatter.write_str("NoPath"),
            Self::Refused => formatter.write_str("Refused"),
            Self::Unreadable => formatter.write_str("Unreadable"),
            Self::Pixels {
                width,
                height,
                pixels,
            } => formatter
                .debug_tuple("Pixels")
                .field(width)
                .field(height)
                .field(&pixels.len())
                .finish(),
        }
    }
}

/// Platform input captured with one press: the units of every credential field the press uses
/// (each listed field has an entry, `Absent` when its edit did not exist) and, for a press that
/// reads the clipboard, what it held (S3 D1), or, for the image-file press, the decoded image (S4
/// P5). No `Clone`; the credential units, a pairing link, a `WinDib` image and the decoded pixels
/// are wiped on drop (2026-11-20, S4 P5: before, a `WinDib` image was not).
#[derive(Default)]
pub struct PressInput {
    creds: Vec<(CredField, CredUnits)>,
    clip: Option<ClipInput>,
    image: Option<ImageInput>,
    /// Debug builds only (plan §2.3, §3.2a): release builds compile no checking code.
    #[cfg(debug_assertions)]
    misses: u32,
}

impl PressInput {
    /// The input of a press that uses `creds`.
    #[must_use]
    pub const fn new(creds: Vec<(CredField, CredUnits)>) -> Self {
        Self {
            creds,
            clip: None,
            image: None,
            #[cfg(debug_assertions)]
            misses: 0,
        }
    }

    /// The same input with what the clipboard held at the press (S3 D1).
    #[must_use]
    pub fn with_clip(mut self, clip: ClipInput) -> Self {
        self.clip = Some(clip);
        self
    }

    /// Moves the clipboard input out. `None` when the press captured none (a table bug, or a
    /// second take); debug builds count it in `misses`, like a credential take with no entry.
    pub fn take_clip(&mut self) -> Option<ClipInput> {
        let clip = self.clip.take();
        #[cfg(debug_assertions)]
        if clip.is_none() {
            self.misses = self.misses.saturating_add(1);
        }
        clip
    }

    /// The same input with the image file the shell read for the press (S4 P5).
    #[must_use]
    pub fn with_image(mut self, image: ImageInput) -> Self {
        self.image = Some(image);
        self
    }

    /// Moves the image input out. `None` when the press captured none (a table bug, or a second
    /// take); debug builds count it in `misses`, like [`PressInput::take_clip`].
    pub fn take_image(&mut self) -> Option<ImageInput> {
        let image = self.image.take();
        #[cfg(debug_assertions)]
        if image.is_none() {
            self.misses = self.misses.saturating_add(1);
        }
        image
    }

    /// Moves the units of `field` out: empty for `Absent` or a second take, as the Windows read
    /// of a missing edit. A field with no entry (not captured for this press: a table bug) also
    /// gives empty units; debug builds count it in `misses`.
    pub fn take(&mut self, field: CredField) -> Zeroizing<Vec<u16>> {
        let Some((_, units)) = self.creds.iter_mut().find(|(known, _)| *known == field) else {
            #[cfg(debug_assertions)]
            {
                self.misses = self.misses.saturating_add(1);
            }
            return Zeroizing::new(Vec::new());
        };
        match core::mem::replace(units, CredUnits::Absent) {
            CredUnits::Absent => Zeroizing::new(Vec::new()),
            CredUnits::Units(units) => units,
        }
    }

    /// Takes of a field with no entry so far (tests assert 0). Debug builds only.
    #[cfg(debug_assertions)]
    #[must_use]
    pub const fn misses(&self) -> u32 {
        self.misses
    }
}

/// Field names and unit counts only (the clipboard input, when there is one, its variant and
/// length; the image input its variant, size and length).
impl fmt::Debug for PressInput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut shown = formatter.debug_struct("PressInput");
        shown.field("creds", &self.creds);
        if let Some(clip) = &self.clip {
            shown.field("clip", clip);
        }
        if let Some(image) = &self.image {
            shown.field("image", image);
        }
        #[cfg(debug_assertions)]
        shown.field("misses", &self.misses);
        shown.finish()
    }
}

// ---- What the plain edits show (2026-11-24, spec/15 §11.3, §11.4 S5-6) ------------------------

/// The class of a drawn control: its kind without a button's look, as the Windows shell compares
/// controls (`ui::main_window::kind_class`: a style change keeps the control).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Button,
    Check,
    Radio { first: bool },
    Edit { password: bool, readonly: bool },
}

/// One drawn control's place in a [`FormPlan`]: what it does and its class. Two presses are the
/// same control when [`Press::same_control`] says so (their Windows control id is the same).
#[derive(Clone, Copy)]
struct Key {
    act: Act,
    class: Class,
}

impl PartialEq for Key {
    fn eq(&self, other: &Self) -> bool {
        self.class == other.class
            && match (self.act, other.act) {
                (Act::Press(one), Act::Press(two)) => Press::same_control(one, two),
                (Act::Field(one), Act::Field(two)) => one == two,
                (Act::Cred(one), Act::Cred(two)) => one == two,
                _ => false,
            }
    }
}

/// A drawn plain edit: its field, whether it is masked, its length limit and the text the model
/// gave it (`Zeroizing`: the `WalletConnect` link and RPC URLs pass through plain edits).
struct PlanEdit {
    field: EditField,
    password: bool,
    limit: Option<u32>,
    text: Zeroizing<String>,
}

/// One drawn control.
struct Slot {
    key: Key,
    /// A plain edit's model ([`Act::Field`] of an edit kind); `None` for every other control,
    /// credential edits included (their text is never in the model, nor here).
    edit: Option<PlanEdit>,
}

/// The controls of one screen model in the order a shell places them (a row's controls, a copy
/// line's value then its actions, an open drop-down's entries, the toolbar's controls, a badged
/// item's own): for each, what it does and its class, and for a plain edit its limit and model
/// text.
#[derive(Default)]
pub(crate) struct FormPlan {
    slots: Vec<Slot>,
    outside_txid: Option<yw_core::btc::Txid>,
}

impl FormPlan {
    /// The plan of `items`.
    pub(crate) fn of(items: &[Item]) -> Self {
        let mut plan = Self::default();
        for (at, item) in items.iter().enumerate() {
            // (2026-12-16: bind the native button to the txid actually printed above it.
            // Recomputing the target from wallet state did not check the displayed line.)
            if let Item::Row(controls) = item
                && controls
                    .iter()
                    .any(|ctl| ctl.sends(Press::Btc(crate::cmd::BtcPress::CancelExternal)))
            {
                plan.outside_txid = Self::outside_line(items, at);
            }
            plan.item(item);
        }
        plan
    }

    /// The txid is the separate monospace line immediately before the cancellation row.
    pub(crate) fn outside_line(items: &[Item], at: usize) -> Option<yw_core::btc::Txid> {
        let Item::Mono(id) = items.get(at.checked_sub(1)?)? else {
            return None;
        };
        yw_core::btc::Txid::from_display_hex(id).ok()
    }

    fn item(&mut self, item: &Item) {
        match item {
            Item::Row(ctls)
            | Item::LabeledRow(_, ctls)
            | Item::Toolbar(_, ctls)
            | Item::Menu(ctls) => {
                for ctl in ctls {
                    self.ctl(ctl);
                }
            }
            Item::CopyLine { value, actions } => {
                self.ctl(value);
                for ctl in actions {
                    self.ctl(ctl);
                }
            }
            Item::Badged(_, inner) => self.item(inner),
            _ => {}
        }
    }

    fn ctl(&mut self, ctl: &Ctl) {
        let class = match ctl.kind {
            CtlKind::Button(_) => Class::Button,
            CtlKind::Check => Class::Check,
            CtlKind::Radio { first } => Class::Radio { first },
            CtlKind::Edit { password, readonly } => Class::Edit { password, readonly },
        };
        let edit = match (ctl.act, class) {
            (Act::Field(field), Class::Edit { password, .. }) => Some(PlanEdit {
                field,
                password,
                limit: ctl.limit,
                text: Zeroizing::new(ctl.text.clone()),
            }),
            _ => None,
        };
        self.slots.push(Slot {
            key: Key {
                act: ctl.act,
                class,
            },
            edit,
        });
    }

    /// The first drawn edit of `field`.
    fn edit(&self, field: EditField) -> Option<&PlanEdit> {
        self.slots
            .iter()
            .filter_map(|slot| slot.edit.as_ref())
            .find(|edit| edit.field == field)
    }

    fn keys(&self) -> Vec<Key> {
        self.slots.iter().map(|slot| slot.key).collect()
    }
}

/// Counts, edit fields, model text lengths and the presence of a cancellation target only.
impl fmt::Debug for FormPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FormPlan")
            .field("controls", &self.slots.len())
            .field("outside_target", &self.outside_txid.is_some())
            .field(
                "edits",
                &self
                    .slots
                    .iter()
                    .filter_map(|slot| slot.edit.as_ref())
                    .map(|edit| (edit.field, edit.text.len()))
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// How many leading and how many trailing entries `old` and `new` have in common, as
/// `(prefix, suffix)`, never overlapping: the Windows `ui::main_window::common_ends`, which
/// decides which controls a changed list keeps.
fn common_ends<T: PartialEq>(old: &[T], new: &[T]) -> (usize, usize) {
    let prefix = old
        .iter()
        .zip(new)
        .take_while(|(was, is)| was == is)
        .count();
    let room = old.len().min(new.len()).saturating_sub(prefix);
    let suffix = old
        .iter()
        .rev()
        .zip(new.iter().rev())
        .take(room)
        .take_while(|(was, is)| was == is)
        .count();
    (prefix, suffix)
}

/// What the plain edits show, kept by the engine (2026-11-24, spec/15 §11.3, §11.4 S5-6; S5 plan
/// O-3). The wallet's form state (`Wallet::form`) is this plus the field writes still queued;
/// with the outbox empty the two are equal.
///
/// - A user's change (`Cmd::Edit`) shows at once ([`FormSync::edited`]).
/// - A field write is resolved when the shell takes it from the outbox ([`FormSync::written`]):
///   a drawn edit then shows the written text (`SetField`, cut to the field's cap as the edit
///   reads it) or nothing (`ClearField`); a write to an edit that is not drawn changes nothing,
///   but a clear removes the field (a headless test's typed text goes with it, as before).
/// - A drawn model ([`FormSync::drawn`]): `Wallet::screen` keeps the plan of the model it built
///   (`built`), and the shell's answer `Cmd::Rendered { focus }` (the plain edit that had the
///   keyboard focus before the layout) compares it with the plan drawn before, as the Windows
///   `ControlSet::sync` does: the same controls in the same order keep every edit as it is; a
///   changed list keeps the controls at its common ends ([`common_ends`]) and replaces the
///   middle; a plain edit at a kept place keeps what it shows only when it had the focus, its
///   limit is the same and the model gives it the text it gave before (`keeps_edit`); every
///   other drawn edit shows its model text (cut to the field's cap); a field no edit draws is
///   gone. A shell without a window (headless tests) answers no render, so nothing drawn changes
///   there.
/// - The lock clears it where the lock's screen drops the edits ([`FormSync::clear`], O-4).
#[derive(Default)]
pub(crate) struct FormSync {
    /// What the plain edits show.
    shown: FormState,
    /// The plan of the model drawn last.
    drawn: FormPlan,
    /// The plan of the model built last (`Wallet::screen`, a `&self` read, keeps it here),
    /// taken when the shell answers that it drew it.
    pub(crate) built: core::cell::RefCell<Option<FormPlan>>,
}

impl FormSync {
    pub(crate) const fn drawn_outside(&self) -> Option<yw_core::btc::Txid> {
        self.drawn.outside_txid
    }

    /// What the plain edits show.
    pub(crate) const fn shown(&self) -> &FormState {
        &self.shown
    }

    /// A user's change of `field` (`Cmd::Edit`, already cut to the cap).
    pub(crate) fn edited(&mut self, field: EditField, text: Zeroizing<String>) {
        self.shown.set(field, Some(text));
    }

    /// A field write taken from the outbox: `Some(text)` for `SetField`, `None` for
    /// `ClearField`. Returns what the field shows now.
    pub(crate) fn written(
        &mut self,
        field: EditField,
        text: Option<&str>,
    ) -> Option<Zeroizing<String>> {
        if self.drawn.edit(field).is_some() {
            let text = text.map_or_else(|| Zeroizing::new(String::new()), |text| field.clamp(text));
            self.shown.set(field, Some(text));
        } else if text.is_none() {
            self.shown.set(field, None);
        }
        self.shown
            .text(field)
            .map(|text| Zeroizing::new(text.to_owned()))
    }

    /// The shell drew the model built last; `focus` is the plain edit that had the keyboard focus
    /// before. `false` when no model was built since the last draw (nothing changes).
    pub(crate) fn drawn(&mut self, focus: Option<EditField>) -> bool {
        let Some(new) = self.built.get_mut().take() else {
            return false;
        };
        let old = core::mem::replace(&mut self.drawn, new);
        let (old_keys, new_keys) = (old.keys(), self.drawn.keys());
        if old_keys == new_keys {
            return true;
        }
        let (prefix, suffix) = common_ends(&old_keys, &new_keys);
        let new_tail = new_keys.len().saturating_sub(suffix);
        let old_tail = old_keys.len().saturating_sub(suffix);
        let mut shown = FormState::default();
        for (index, slot) in self.drawn.slots.iter().enumerate() {
            let Some(edit) = slot.edit.as_ref() else {
                continue;
            };
            if shown.text(edit.field).is_some() {
                continue;
            }
            let kept_at = if index < prefix {
                Some(index)
            } else if index >= new_tail {
                Some(old_tail.saturating_add(index.saturating_sub(new_tail)))
            } else {
                None
            };
            let keeps = kept_at
                .and_then(|at| old.slots.get(at))
                .and_then(|slot| slot.edit.as_ref())
                .is_some_and(|before| {
                    !before.password
                        && focus == Some(before.field)
                        && before.limit == edit.limit
                        && before.text.as_str() == edit.text.as_str()
                });
            let text = match self.shown.text(edit.field) {
                Some(live) if keeps => Zeroizing::new(live.to_owned()),
                _ => edit.field.clamp(&edit.text),
            };
            shown.set(edit.field, Some(text));
        }
        self.shown = shown;
        true
    }

    /// The lock dropped the screen with the edits (O-4): nothing is shown. The plan drawn last
    /// stays (the next render compares with it), with its model texts (`Zeroizing`), until the
    /// lock's render is answered — or, with no window or no fonts, the next drawn render
    /// (2026-11-24, S5-6 review, spec/15 §18 36 (2)): the Windows controls of the screen before
    /// stay just as long, so dropping the plan here could make the engine's keep rule differ from
    /// the window's at that render; the same texts live in the screens' drafts anyway.
    pub(crate) fn clear(&mut self) {
        self.shown = FormState::default();
    }
}

/// Field names and lengths only.
impl fmt::Debug for FormSync {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FormSync")
            .field("shown", &self.shown)
            .field("drawn", &self.drawn)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn units(text: &str) -> Zeroizing<Vec<u16>> {
        Zeroizing::new(text.encode_utf16().collect())
    }

    #[test]
    fn edit_fields_are_unique_and_capped() {
        for (at, field) in EditField::ALL.iter().enumerate() {
            assert!(
                !EditField::ALL[..at].contains(field),
                "{field:?} listed twice"
            );
            assert!(field.cap() >= 8, "{field:?}");
        }
        for (at, field) in CredField::ALL.iter().enumerate() {
            assert!(
                !CredField::ALL[..at].contains(field),
                "{field:?} listed twice"
            );
        }
    }

    /// 2026-11-27 (spec/15 §17 A3-3): the presses that read credential edits, by press (yw-app's
    /// table test `creds_for_is_the_engine_rule` pins the Windows ids to it); every field is read
    /// by some press and has a label in both languages.
    #[test]
    fn creds_for_names_the_credential_presses() {
        use crate::cmd::{CorePress, EvmPress, LlmPress, Row, RpcRowAction};
        let template = [CredField::QnName, CredField::QnToken, CredField::AlchemyKey];
        let core = |press| creds_for(Press::Core(press));
        assert_eq!(core(CorePress::TemplateSave), template);
        assert_eq!(core(CorePress::Generate), template);
        for press in [
            CorePress::ReplaceSave,
            CorePress::EvmRpcTest,
            CorePress::SolRpcTest,
            CorePress::RpcRow(Row(0), RpcRowAction::Test),
            CorePress::RpcRow(Row(52), RpcRowAction::Test),
        ] {
            assert_eq!(core(press), [CredField::RpcReplace], "{press:?}");
        }
        assert_eq!(core(CorePress::DoneConnect), [CredField::DoneQn]);
        assert_eq!(
            creds_for(Press::Evm(EvmPress::ChainSave)),
            [CredField::ChainRpc]
        );
        assert_eq!(
            creds_for(Press::Llm(LlmPress::KeySave)),
            [CredField::LlmKey]
        );
        for press in [
            Press::Core(CorePress::RpcRow(Row(0), RpcRowAction::Replace)),
            Press::Core(CorePress::RpcRow(Row(0), RpcRowAction::Delete)),
            Press::Core(CorePress::ReplaceCancel),
            Press::Core(CorePress::TemplateDelete),
            Press::Evm(EvmPress::ChainCancel),
            Press::Llm(LlmPress::KeyDelete),
            Press::Enter,
            Press::Back,
        ] {
            assert!(creds_for(press).is_empty(), "{press:?}");
        }
        for field in CredField::ALL {
            for lang in [Lang::Ko, Lang::En] {
                assert!(!field.label(lang).is_empty(), "{field:?}");
            }
        }
        // `NoCreds` reads every field empty.
        assert!(NoCreds.units(CredField::LlmKey).is_empty());
    }

    #[test]
    fn clamp_cuts_at_the_cap_like_the_window_read() {
        let long = "a".repeat(40);
        assert_eq!(EditField::ResetPhrase.clamp(&long).as_str(), "a".repeat(32));
        assert_eq!(EditField::ResetPhrase.clamp("short").as_str(), "short");
        assert_eq!(EditField::CoreAutoLock.clamp("").as_str(), "");
        // 7 ASCII units then a surrogate pair cut after its first half (cap 8).
        let split = "1234567\u{1F600}";
        let expect = String::from_utf16_lossy(&split.encode_utf16().take(8).collect::<Vec<_>>());
        assert_eq!(EditField::CoreAutoLock.clamp(split).as_str(), expect);
        assert_eq!(expect, "1234567\u{FFFD}");
        // A whole pair inside the cap stays.
        assert_eq!(
            EditField::CoreAutoLock.clamp("123456\u{1F600}").as_str(),
            "123456\u{1F600}"
        );
        // Hangul (one unit, three UTF-8 bytes each) at the cap.
        let hangul = "가".repeat(10);
        assert_eq!(
            EditField::CoreAutoLock.clamp(&hangul).as_str(),
            "가".repeat(8)
        );
    }

    #[test]
    fn form_state_knows_presence() {
        let mut state = FormState::default();
        assert_eq!(state.text(EditField::EvmSendTo), None);
        state.set(EditField::EvmSendTo, Some(Zeroizing::new(String::new())));
        assert_eq!(state.text(EditField::EvmSendTo), Some(""));
        state.set(EditField::EvmSendTo, Some(Zeroizing::new("x".to_owned())));
        assert_eq!(state.text(EditField::EvmSendTo), Some("x"));
        state.set(EditField::EvmSendTo, None);
        assert_eq!(state.text(EditField::EvmSendTo), None);
        state.set(EditField::EvmSendTo, None);
        assert_eq!(state.text(EditField::EvmSendTo), None);
        state.set(EditField::HcTo, Some(Zeroizing::new("y".to_owned())));
        state.set(EditField::SolSendTo, Some(Zeroizing::new("zz".to_owned())));
        assert_eq!(state.text(EditField::HcTo), Some("y"));
        let shown = format!("{state:?}");
        assert_eq!(shown, "FormState { fields: {HcTo: 1, SolSendTo: 2} }");
    }

    #[test]
    fn take_moves_units_out_once() {
        let mut input = PressInput::new(vec![
            (CredField::QnName, CredUnits::Units(units("name"))),
            (CredField::QnToken, CredUnits::Absent),
        ]);
        assert_eq!(
            input.take(CredField::QnName).as_slice(),
            units("name").as_slice()
        );
        assert!(input.take(CredField::QnName).is_empty());
        assert!(input.take(CredField::QnToken).is_empty());
        #[cfg(debug_assertions)]
        assert_eq!(input.misses(), 0);
        assert!(input.take(CredField::LlmKey).is_empty());
        #[cfg(debug_assertions)]
        assert_eq!(input.misses(), 1);
        assert!(PressInput::default().take(CredField::DoneQn).is_empty());
        let shown = format!("{input:?}");
        #[cfg(debug_assertions)]
        assert_eq!(
            shown,
            "PressInput { creds: [(QnName, Absent), (QnToken, Absent)], misses: 1 }"
        );
        #[cfg(not(debug_assertions))]
        assert_eq!(
            shown,
            "PressInput { creds: [(QnName, Absent), (QnToken, Absent)] }"
        );
    }

    #[test]
    fn clip_input_is_taken_once_and_prints_no_text() {
        let mut input = PressInput::default().with_clip(ClipInput::Link(Zeroizing::new(
            "wc:topic@2?symKey=ab".to_owned(),
        )));
        let shown = format!("{input:?}");
        assert!(!shown.contains("symKey"), "{shown}");
        assert!(shown.contains("clip: Link(20)"), "{shown}");
        assert!(
            matches!(input.take_clip(), Some(ClipInput::Link(text)) if text.starts_with("wc:"))
        );
        #[cfg(debug_assertions)]
        assert_eq!(input.misses(), 0);
        assert!(input.take_clip().is_none());
        #[cfg(debug_assertions)]
        assert_eq!(input.misses(), 1);
        assert_eq!(
            format!("{:?}", ClipInput::WinDib(Zeroizing::new(vec![0; 40]))),
            "WinDib(40)"
        );
        for (clip, shown) in [
            (ClipInput::NoWindow, "NoWindow"),
            (ClipInput::NoImage, "NoImage"),
            (ClipInput::OpenFailed, "OpenFailed"),
        ] {
            assert_eq!(format!("{clip:?}"), shown);
        }
    }

    /// S4 P5: the image input is taken once (a second take is a debug miss) and prints its size
    /// and length only; a press input with no image prints no `image` field.
    #[test]
    fn image_input_is_taken_once_and_prints_no_pixels() {
        let mut input = PressInput::default().with_image(ImageInput::Pixels {
            width: 3,
            height: 2,
            pixels: Zeroizing::new(vec![0x7F; 24]),
        });
        let shown = format!("{input:?}");
        assert!(shown.contains("image: Pixels(3, 2, 24)"), "{shown}");
        assert!(!shown.contains("127"), "{shown}");
        assert!(matches!(
            input.take_image(),
            Some(ImageInput::Pixels { width: 3, height: 2, pixels }) if pixels.len() == 24
        ));
        #[cfg(debug_assertions)]
        assert_eq!(input.misses(), 0);
        assert!(input.take_image().is_none());
        #[cfg(debug_assertions)]
        assert_eq!(input.misses(), 1);
        assert!(!format!("{input:?}").contains("image"));
        for (image, shown) in [
            (ImageInput::NoPath, "NoPath"),
            (ImageInput::Refused, "Refused"),
            (ImageInput::Unreadable, "Unreadable"),
        ] {
            assert_eq!(format!("{image:?}"), shown);
        }
    }

    // ---- FormSync (2026-11-24, spec/15 §11.4 S5-6) ----

    use crate::cmd::CorePress;

    const TO: EditField = EditField::EvmSendTo;
    const AMOUNT: EditField = EditField::EvmSendAmount;

    fn edit(field: EditField, text: &str) -> Ctl {
        Ctl::edit(field, text, 200, false, 512)
    }

    fn lock() -> Item {
        Item::Row(vec![Ctl::button(CorePress::Lock, "잠금")])
    }

    /// `items` built, then drawn with `focus` (what `Wallet::screen` and `Cmd::Rendered` do).
    fn draw(sync: &mut FormSync, items: &[Item], focus: Option<EditField>) -> bool {
        *sync.built.borrow_mut() = Some(FormPlan::of(items));
        sync.drawn(focus)
    }

    fn shown(sync: &FormSync, field: EditField) -> Option<&str> {
        sync.shown().text(field)
    }

    fn typed(sync: &mut FormSync, field: EditField, text: &str) {
        sync.edited(field, Zeroizing::new(text.to_owned()));
    }

    /// A first draw shows every plain edit's model text, cut to the field's cap; a field no edit
    /// draws is not there; a credential edit never is.
    #[test]
    fn a_first_draw_shows_the_model_texts() {
        let mut sync = FormSync::default();
        assert!(!sync.drawn(None), "nothing built, nothing drawn");
        let long = "x".repeat(EditField::CoreAutoLock.cap() + 4);
        let items = [
            lock(),
            Item::Row(vec![edit(TO, "to")]),
            Item::Badged(
                crate::badge::Badge::evm(1, "Ethereum"),
                Box::new(Item::Row(vec![edit(EditField::CoreAutoLock, &long)])),
            ),
            Item::Row(vec![Ctl::edit(
                CredField::QnToken,
                "secret",
                200,
                true,
                256,
            )]),
        ];
        assert!(draw(&mut sync, &items, None));
        assert_eq!(shown(&sync, TO), Some("to"));
        assert_eq!(
            shown(&sync, EditField::CoreAutoLock),
            Some("x".repeat(EditField::CoreAutoLock.cap()).as_str())
        );
        assert_eq!(shown(&sync, AMOUNT), None);
        assert_eq!(sync.shown().fields.len(), 2, "no credential edit");
    }

    /// The same controls in the same order keep every edit as it is, whatever the model says
    /// now (Windows: no rebuild, an edit's text is never set again).
    #[test]
    fn the_same_controls_keep_every_edit() {
        let mut sync = FormSync::default();
        draw(
            &mut sync,
            &[lock(), Item::Row(vec![edit(TO, "to"), edit(AMOUNT, "1")])],
            None,
        );
        typed(&mut sync, TO, "typed-to");
        typed(&mut sync, AMOUNT, "typed-1");
        draw(
            &mut sync,
            &[
                lock(),
                Item::Row(vec![edit(TO, "other"), edit(AMOUNT, "2")]),
            ],
            None,
        );
        assert_eq!(shown(&sync, TO), Some("typed-to"));
        assert_eq!(shown(&sync, AMOUNT), Some("typed-1"));
    }

    /// A changed list: an edit at a kept place keeps what was typed only when it had the focus,
    /// its limit is the same and the model gives it the text it gave before (`keeps_edit`);
    /// every other edit, and every edit in the changed middle, shows its model text; a field no
    /// edit draws any more is gone.
    #[test]
    fn a_changed_list_keeps_only_the_focused_unchanged_edit() {
        let mut sync = FormSync::default();
        let before = [lock(), Item::Row(vec![edit(TO, "to"), edit(AMOUNT, "1")])];
        draw(&mut sync, &before, None);
        typed(&mut sync, TO, "typed-to");
        typed(&mut sync, AMOUNT, "typed-1");
        // A button opened between the lock and the edits: both edits are at kept places (the
        // common end after the middle).
        let opened = Item::Row(vec![Ctl::button(CorePress::OpenSettings, "설정")]);
        draw(
            &mut sync,
            &[
                lock(),
                opened.clone(),
                Item::Row(vec![edit(TO, "to"), edit(AMOUNT, "1")]),
            ],
            Some(TO),
        );
        assert_eq!(
            shown(&sync, TO),
            Some("typed-to"),
            "focused, same model text"
        );
        assert_eq!(shown(&sync, AMOUNT), Some("1"), "not focused: re-created");
        // The focused edit with another model text is re-created from it.
        typed(&mut sync, TO, "typed-again");
        draw(&mut sync, &before, Some(TO));
        assert_eq!(shown(&sync, TO), Some("typed-again"), "same model text");
        typed(&mut sync, TO, "typed-third");
        draw(
            &mut sync,
            &[
                lock(),
                opened.clone(),
                Item::Row(vec![edit(TO, "new"), edit(AMOUNT, "1")]),
            ],
            Some(TO),
        );
        assert_eq!(
            shown(&sync, TO),
            Some("new"),
            "the model gave it another text"
        );
        // Another limit re-creates it too.
        typed(&mut sync, TO, "typed-fourth");
        draw(
            &mut sync,
            &[
                lock(),
                Item::Row(vec![
                    Ctl::edit(TO, "new", 200, false, 64),
                    edit(AMOUNT, "1"),
                ]),
            ],
            Some(TO),
        );
        assert_eq!(shown(&sync, TO), Some("new"), "another limit");
        // An edit in the changed middle shows its model text, focused or not.
        typed(&mut sync, TO, "typed-fifth");
        draw(
            &mut sync,
            &[
                Item::Row(vec![edit(TO, "new")]),
                opened,
                Item::Row(vec![edit(AMOUNT, "1")]),
            ],
            Some(TO),
        );
        assert_eq!(shown(&sync, TO), Some("new"), "moved: in the middle");
        // A field no edit draws any more is gone.
        draw(&mut sync, &[lock()], None);
        assert_eq!(
            (shown(&sync, TO), shown(&sync, AMOUNT)),
            (None, None),
            "gone"
        );
    }

    /// A field write resolves to what the edit shows after it: the written text (cut) or
    /// nothing where the edit is drawn; elsewhere a write changes nothing and a clear removes the
    /// field.
    #[test]
    fn a_field_write_shows_where_its_edit_is_drawn() {
        let mut sync = FormSync::default();
        draw(&mut sync, &[Item::Row(vec![edit(TO, "to")])], None);
        let long = "a".repeat(TO.cap() + 3);
        assert_eq!(
            sync.written(TO, Some(&long)).as_deref().map(String::as_str),
            Some(&long[..TO.cap()])
        );
        assert_eq!(
            sync.written(TO, None).as_deref().map(String::as_str),
            Some("")
        );
        // Not drawn: a write changes nothing (a headless test's typed text stays), a clear
        // removes the field.
        assert_eq!(sync.written(AMOUNT, Some("9")), None);
        typed(&mut sync, AMOUNT, "typed");
        assert_eq!(
            sync.written(AMOUNT, Some("9"))
                .as_deref()
                .map(String::as_str),
            Some("typed")
        );
        assert_eq!(sync.written(AMOUNT, None), None);
        assert_eq!(shown(&sync, AMOUNT), None);
    }

    /// The lock's clear empties what is shown and keeps the plan drawn last; the plan and the
    /// state print counts and lengths, never a model text, and a credential edit's text is in
    /// neither.
    #[test]
    fn clear_and_debug_keep_no_text() {
        let mut sync = FormSync::default();
        let items = [
            Item::Row(vec![edit(EditField::WcUri, "wc:topic@2?symKey=00")]),
            Item::Row(vec![Ctl::edit(
                CredField::LlmKey,
                "key-secret",
                200,
                true,
                1_024,
            )]),
        ];
        *sync.built.borrow_mut() = Some(FormPlan::of(&items));
        let built = format!("{:?}", sync.built.borrow());
        assert_eq!(
            built,
            "Some(FormPlan { controls: 2, outside_target: false, edits: [(WcUri, 20)] })"
        );
        assert!(sync.drawn(None));
        let printed = format!("{sync:?}");
        assert!(
            !printed.contains("symKey") && !printed.contains("secret"),
            "{printed}"
        );
        sync.clear();
        assert_eq!(shown(&sync, EditField::WcUri), None);
        // The plan stays: a write to the drawn edit still shows.
        assert!(sync.written(EditField::WcUri, Some("x")).is_some());
    }

    #[test]
    fn debug_prints_no_text() {
        let mut state = FormState::default();
        state.set(
            EditField::WcUri,
            Some(Zeroizing::new("wc:topic@2?symKey=ab".to_owned())),
        );
        let shown = format!("{state:?}");
        assert!(!shown.contains("symKey"), "{shown}");
        let input = PressInput::new(vec![(
            CredField::LlmKey,
            CredUnits::Units(units("key-secret")),
        )]);
        let shown = format!("{input:?}");
        assert!(!shown.contains("secret"), "{shown}");
        assert!(shown.contains("Units(10)"), "{shown}");
    }
}
