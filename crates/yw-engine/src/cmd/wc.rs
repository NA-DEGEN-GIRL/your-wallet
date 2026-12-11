//! Presses of the `WalletConnect` panel of S13 (`ui::screens_walletconnect` on Windows; spec/04
//! §2.9, spec/13 §6–§8).
//!
//! 2026-11-18 (S3 C2): created.
//! 2026-12-11 (A7-3, spec/15 §12.2): the Android pairing inputs `Paste`, `Scan`, `Type`, `Forget`,
//! `LinksOn`, `LinksOff` (Android only: drawn only with `PlatformFlags::wc_phone_pairing`; yw-app
//! gives them ids outside every `FIXED` list and range, and `press_of` never returns them) and the
//! note `WcNote` with which the shell hands an input's result in.

use core::fmt;

use yw_core::secret::Zeroizing;

use crate::cmd::Row;
use crate::walletconnect::pairing::{PairFail, PairFrom};

/// A press on the `WalletConnect` panel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WcPress {
    /// `연결` with the pasted `wc:` link.
    Pair,
    /// `클립보드 이미지에서 QR 읽기`.
    ClipboardQr,
    /// `클립보드에서 연결` (a copied `wc:` link, else a copied QR image).
    ClipboardConnect,
    /// `다른 방법 (이미지 파일) ▸` / `접기 ▾`.
    FileToggle,
    /// `이미지 파일에서 QR 읽기`.
    FileQr,
    /// The Reown Project ID's `저장`.
    ProjectSave,
    /// `모든 WalletConnect 세션 끊기` (asks first).
    DisconnectAll,
    /// `Project ID 바꾸기 ▸` / `접기 ▾`.
    ProjectToggle,
    /// `dashboard.reown.com 주소 복사`.
    ReownCopy,
    /// `연결 해제` of a session card (the session that card was drawn for).
    Disconnect(Row),
    /// `붙여넣기` (Android only): the shell reads the clipboard once and answers with a
    /// [`WcNote`]; the link only prefills.
    Paste,
    /// `QR 스캔` (Android only): the camera's QR scanner (spec/15 §12.2 ④); its link only
    /// prefills.
    Scan,
    /// `직접 입력` (Android only): the app keyboard's window for the link (spec/15 §9.2).
    Type,
    /// `지우기` of the held link (Android only).
    Forget,
    /// The other-app link switch's `켜기` (Android only, spec/15 §12.2 ②).
    LinksOn,
    /// The other-app link switch's `끄기` (Android only).
    LinksOff,
}

/// What a shell hands the wallet about the Android pairing inputs (`Cmd::Wc`; 2026-12-11 A7-3,
/// spec/15 §12.2). `Debug` prints a link's length only (it holds the pairing `symKey`).
pub enum WcNote {
    /// An input's link: it only prefills the panel (`Wallet::wc_prefill`).
    Prefill {
        /// Where it came from.
        from: PairFrom,
        /// The link as the input gave it (`walletconnect::pairing::link_of_units`).
        link: Zeroizing<String>,
    },
    /// An input ended without a link.
    Failed {
        /// Which input.
        from: PairFrom,
        /// Why.
        why: PairFail,
    },
    /// The other-app link switch as the platform reads it now (on or off).
    Links(bool),
}

impl fmt::Debug for WcNote {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prefill { from, link } => formatter
                .debug_struct("Prefill")
                .field("from", from)
                .field("len", &link.len())
                .finish(),
            Self::Failed { from, why } => formatter
                .debug_struct("Failed")
                .field("from", from)
                .field("why", why)
                .finish(),
            Self::Links(on) => formatter.debug_tuple("Links").field(on).finish(),
        }
    }
}
