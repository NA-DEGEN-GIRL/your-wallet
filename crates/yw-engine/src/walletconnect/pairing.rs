//! The Android pairing inputs (spec/15 §12.2, spec/13 §6; 2026-12-11 A7-3): where a pairing link
//! came from, why an input gave none, the one check every input's text passes before it reaches
//! the wallet, and the panel's Android texts.
//!
//! Every input only **prefills** the panel: the link waits in the wallet (`Wallet::wc_prefill`,
//! wiped by a lock, a pair, `지우기` and the reset) until the person presses `연결`. Nothing pairs
//! on its own, and the relay worker's 15 s cooldown and 8-proposal bound (spec/13 §5) stay as
//! they are. 2026-12-11 (A7-3 review): `연결` is off for [`PAIR_ARM_MS`] after the held link
//! changed or the main screen came to the front, and a link from another app or a page never
//! replaces a held one (`지우기` first); before, a newer link of any input replaced the held one
//! and `연결` was on at once, so a tap made for another app could pair a link it just sent. The link carries the pairing `symKey`, so it never goes on the screen wire, in the
//! screen model, a log line or a `Debug` (lengths only).
//!
//! Platform-neutral; Windows has none of these inputs (its panel keeps `클립보드에서 연결`, the
//! link edit and the image file, spec/13 §6).

use core::fmt;

use yw_core::secret::Zeroizing;

use crate::wallet::app_walletconnect::units_look_like_pairing_link;

/// The most UTF-16 units a pairing link may have (the Windows link edit's limit,
/// `EditField::WcUri`).
pub const LINK_UNITS_MAX: usize = 2_048;

/// How long `연결` stays off after the held link changed or the main screen came to the front
/// (ms; 2026-12-11 A7-3 review, spec/15 §12.2): the approval window's arm delay
/// (`approval::interaction::APPROVE_ARM_DELAY_MS`), so that a tap meant for another app or made
/// before the new link was drawn never pairs it. Armed by the main timer (`Wallet::wc_arm_tick`).
pub const PAIR_ARM_MS: u64 = 1_000;

/// Where a pairing link came from (spec/15 §12.2: ①–④ and the app keyboard).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairFrom {
    /// `붙여넣기`: the clipboard, read once at that press (Java empties it after).
    Paste,
    /// `직접 입력`: the app keyboard's window (spec/15 §9.2).
    Typed,
    /// A `wc:` link a page of the in-app browser followed after a tap (`:browser`, spec/15 §7).
    Browser,
    /// A `wc:` link another app opened (the link Activity, off until its switch is on).
    OtherApp,
    /// The camera's QR scanner (spec/15 §12.2 ④).
    Camera,
}

impl PairFrom {
    /// The word of a log line.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Paste => "paste",
            Self::Typed => "typed",
            Self::Browser => "browser",
            Self::OtherApp => "other_app",
            Self::Camera => "camera",
        }
    }
}

/// Why an input gave no link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairFail {
    /// Nothing was there (an empty clipboard, an empty field).
    Empty,
    /// Text that is not a pairing link (`wc:`), or a character no link has.
    NotLink,
    /// Longer than [`LINK_UNITS_MAX`].
    TooLong,
    /// The platform refused or the answer did not come (the screen was not in front, no answer).
    Refused,
    /// The camera permission was refused (the QR scanner).
    CameraDenied,
    /// No camera could be opened (the QR scanner).
    NoCamera,
    /// The scanner read no pairing link before its time ran out.
    NotFound,
}

impl PairFail {
    /// The word of a log line.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::NotLink => "not_link",
            Self::TooLong => "too_long",
            Self::Refused => "refused",
            Self::CameraDenied => "camera_denied",
            Self::NoCamera => "no_camera",
            Self::NotFound => "not_found",
        }
    }
}

/// A pairing link held for the panel (wiped when dropped; `Debug` prints its length only).
pub struct HeldLink {
    /// The link, trimmed.
    pub link: Zeroizing<String>,
    /// Where it came from.
    pub from: PairFrom,
}

impl fmt::Debug for HeldLink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HeldLink")
            .field("len", &self.link.len())
            .field("from", &self.from)
            .finish()
    }
}

/// The pairing link in `units` (an input's UTF-16 text), as a wiped string: ASCII white space at
/// both ends is left out; what is left must be 1 to [`LINK_UNITS_MAX`] units of printable ASCII
/// (a link is percent-encoded) that start like a pairing link (`wc:`, or the whole link
/// percent-encoded, `wc%3A`; ASCII case ignored). Nothing of `units` is copied out unless it is
/// one (another text may be a copied secret).
///
/// # Errors
///
/// [`PairFail::Empty`], [`PairFail::TooLong`] or [`PairFail::NotLink`].
pub fn link_of_units(units: &[u16]) -> Result<Zeroizing<String>, PairFail> {
    let space = |unit: &u16| matches!(*unit, 0x09 | 0x0A | 0x0C | 0x0D | 0x20);
    let start = units
        .iter()
        .position(|unit| !space(unit))
        .unwrap_or(units.len());
    let end = units
        .iter()
        .rposition(|unit| !space(unit))
        .map_or(start, |last| last.saturating_add(1));
    let Some(text) = units.get(start..end) else {
        return Err(PairFail::Empty);
    };
    if text.is_empty() {
        return Err(PairFail::Empty);
    }
    if text.len() > LINK_UNITS_MAX {
        return Err(PairFail::TooLong);
    }
    if !text.iter().all(|unit| (0x21..=0x7E).contains(unit)) || !units_look_like_pairing_link(text)
    {
        return Err(PairFail::NotLink);
    }
    let mut link = Zeroizing::new(String::with_capacity(text.len()));
    link.extend(
        text.iter()
            .filter_map(|unit| u8::try_from(*unit).ok())
            .map(char::from),
    );
    Ok(link)
}

/// The Android panel's texts (spec/15 §12.2; English spec/14).
pub mod text {
    yw_core::texts! {
        /// The two steps above the pairing inputs (no PC word, spec/15 §18 49).
        STEP_1 = "1. dApp의 WalletConnect 창에서 '링크 복사'를 누르거나 QR을 띄웁니다."
            / "1. Press 'Copy link' in the dApp's WalletConnect window, or show its QR code.";
        STEP_2 = "2. 아래 방법 하나로 연결 주소를 받은 뒤, 확인하고 '연결'을 누릅니다. 받기만 해서는 연결되지 않습니다."
            / "2. Get the link with one of the ways below, check it, then press 'Connect'. Getting it alone connects nothing.";
        PASTE = "붙여넣기" / "Paste";
        SCAN = "QR 스캔" / "Scan QR";
        TYPE = "직접 입력" / "Type it";
        FORGET = "지우기" / "Clear";
        HELD = "받은 연결 주소" / "Link received";
        HELD_NONE = "없음" / "None";
        /// The held link's line: its length and where it came from; never the link (it holds the
        /// pairing key).
        HELD_LINE(2) = "{0}자 · {1}" / "{0} characters · {1}";
        FROM_PASTE = "붙여넣기" / "pasted";
        FROM_TYPED = "직접 입력" / "typed";
        FROM_BROWSER = "앱 내 브라우저의 페이지" / "a page of the in-app browser";
        /// (2026-12-12 A7-6: the English is a lower-case phrase like its neighbours, as it ends
        /// `HELD_LINE`; before, "Another app opened it".)
        FROM_OTHER_APP = "다른 앱이 열었습니다" / "opened by another app";
        FROM_CAMERA = "QR 스캔" / "QR scan";
        /// The notice after a link was received: nothing is connected yet.
        RECEIVED = "연결 주소를 받았습니다. 연결하려면 '연결'을 누르세요. 받기만 해서는 연결되지 않습니다."
            / "Link received. Press 'Connect' to connect. Receiving it alone connects nothing.";
        /// The notice after another app opened a link (spec/15 §12.2: shown for ② only).
        RECEIVED_OTHER_APP = "다른 앱이 열었습니다. 이 연결을 직접 시작한 것이 맞을 때만 '연결'을 누르세요. 받기만 해서는 연결되지 않습니다."
            / "Another app opened it. Press 'Connect' only if you started this connection yourself. Receiving it alone connects nothing.";
        RECEIVED_BROWSER = "앱 내 브라우저의 페이지가 연결 주소를 보냈습니다. 이 연결을 직접 시작한 것이 맞을 때만 '연결'을 누르세요."
            / "A page of the in-app browser sent a link. Press 'Connect' only if you started this connection yourself.";
        FORGOTTEN = "받은 연결 주소를 지웠습니다." / "The received link was cleared.";
        /// A link from another app or a page while one is held (2026-12-11 A7-3 review): never
        /// replaces it.
        HELD_KEPT = "다른 앱이나 페이지가 새 연결 주소를 보냈지만, 이미 받은 주소가 있어 받지 않았습니다. 새 주소를 받으려면 먼저 '지우기'를 누르세요."
            / "Another app or a page sent a new link, but one is already held, so it was not taken. To take a new one, press 'Clear' first.";
        NEEDS_UNLOCK = "연결 주소를 저장하지 않았습니다. 백업 확인과 잠금 해제를 마친 뒤 다시 시도하세요."
            / "The link was discarded. Confirm your backup and unlock the wallet, then try again.";
        PASTE_EMPTY = "클립보드에 텍스트가 없습니다. dApp에서 '링크 복사'를 누른 뒤 다시 누르세요."
            / "There is no text on the clipboard. Press 'Copy link' in the dApp, then press again.";
        PASTE_NOT_LINK = "클립보드의 텍스트가 WalletConnect 연결 주소(wc:)가 아닙니다. 클립보드는 비웠습니다."
            / "The text on the clipboard is not a WalletConnect link (wc:). The clipboard was emptied.";
        PASTE_CLEARED = "클립보드는 읽은 뒤 비웠습니다." / "The clipboard was emptied after reading.";
        NOT_LINK = "받은 텍스트가 WalletConnect 연결 주소(wc:)가 아닙니다."
            / "The text received is not a WalletConnect link (wc:).";
        TOO_LONG = "연결 주소가 너무 깁니다(2,048자 넘음)."
            / "The link is too long (over 2,048 characters).";
        REFUSED = "연결 주소를 받지 못했습니다. 이 화면이 앞에 있을 때 다시 누르세요."
            / "The link could not be received. Press again while this screen is in front.";
        /// The other-app switch (spec/15 §12.2 ②, §18 68: shipped off).
        LINKS_TITLE = "다른 앱의 wc: 링크" / "wc: links from other apps";
        LINKS_HELP = "켜면 다른 앱(브라우저 등)이 wc: 링크로 이 앱을 열 수 있습니다. 어느 앱이든 그런 링크를 보낼 수 있으므로, 받은 주소는 미리 채워지기만 하고 '연결'을 눌러야 연결됩니다. 쓰지 않으면 꺼 두세요."
            / "When on, other apps (a browser, for example) can open this app with a wc: link. Any app can send such a link, so the link is only filled in, and nothing connects until you press 'Connect'. Leave it off when you do not use it.";
        LINKS_ON = "켜짐" / "On";
        LINKS_OFF = "꺼짐" / "Off";
        LINKS_UNKNOWN = "알 수 없음" / "Unknown";
        TURN_ON = "켜기" / "Turn on";
        TURN_OFF = "끄기" / "Turn off";
        /// After a connect approval on the phone (spec/15 §12.2): the wallet never opens the dApp
        /// (`redirect.native` is not followed).
        CONNECTED_GO_BACK = "연결을 승인했습니다. dApp으로 돌아가세요. 아래 WalletConnect 세션 카드에서 확인할 수 있습니다."
            / "Connection approved. Go back to the dApp. See the WalletConnect session card below.";
        /// The QR scanner's window (spec/15 §12.2 ④): its title, help and button.
        SCAN_TITLE = "WalletConnect QR 스캔" / "Scan a WalletConnect QR code";
        SCAN_HELP = "dApp의 WalletConnect QR을 비추세요. 폰을 QR과 나란히, QR이 화면을 거의 채울 만큼 가까이 드세요. 이 화면은 캡처되지 않고 카메라 영상은 저장하지 않습니다. 읽은 주소는 미리 채워지기만 합니다."
            / "Point the camera at the dApp's WalletConnect QR code. Hold the phone square to the code and close enough that it nearly fills the screen. This screen cannot be captured and no camera image is kept. The link read is only filled in.";
        SCAN_CANCEL = "취소" / "Cancel";
        CAMERA_DENIED = "카메라 권한이 없어 QR을 읽을 수 없습니다. 권한은 'QR 스캔'을 누를 때만 묻습니다. 대신 붙여넣기를 쓸 수 있습니다."
            / "Without the camera permission the QR code cannot be read. It is asked only when you press 'Scan QR'. You can paste instead.";
        NO_CAMERA = "카메라를 열 수 없습니다. 대신 붙여넣기를 쓰세요."
            / "The camera cannot be opened. Paste instead.";
        SCAN_FAILED = "QR 스캔 창을 열지 못했습니다. 다시 누르세요."
            / "The QR scanner could not be opened. Press again.";
        SCAN_NOT_FOUND = "2분 동안 WalletConnect QR을 읽지 못해 스캔을 끝냈습니다. 폰을 QR과 나란히 들고 다시 하거나 붙여넣기를 쓰세요."
            / "No WalletConnect QR code was read in 2 minutes, so the scan ended. Hold the phone square to the code and try again, or paste.";
        /// The title of the app keyboard's window for the link (spec/15 §9.2).
        TYPE_TITLE = "연결 주소 (wc:…)" / "Link (wc:…)";
    }
}

#[cfg(test)]
mod tests {
    use super::{LINK_UNITS_MAX, PairFail, link_of_units};

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn a_link_is_trimmed_ascii_that_starts_like_one() {
        let link = link_of_units(&units("  wc:abc@2?relay-protocol=irn&symKey=00\n")).unwrap();
        assert_eq!(link.as_str(), "wc:abc@2?relay-protocol=irn&symKey=00");
        assert_eq!(
            link_of_units(&units("WC%3Aabc%402")).unwrap().as_str(),
            "WC%3Aabc%402"
        );
        assert_eq!(link_of_units(&units("")), Err(PairFail::Empty));
        assert_eq!(link_of_units(&units(" \t\r\n ")), Err(PairFail::Empty));
        assert_eq!(link_of_units(&units("https://x")), Err(PairFail::NotLink));
        assert_eq!(link_of_units(&units("wc:a b")), Err(PairFail::NotLink));
        assert_eq!(link_of_units(&units("wc:한")), Err(PairFail::NotLink));
        assert_eq!(link_of_units(&units("wc:a\u{0}")), Err(PairFail::NotLink));
        assert_eq!(link_of_units(&units("wc")), Err(PairFail::NotLink));
        let long = format!("wc:{}", "a".repeat(LINK_UNITS_MAX - 3));
        assert_eq!(link_of_units(&units(&long)).unwrap().len(), LINK_UNITS_MAX);
        let longer = format!("wc:{}", "a".repeat(LINK_UNITS_MAX - 2));
        assert_eq!(link_of_units(&units(&longer)), Err(PairFail::TooLong));
        // A lone surrogate or any unit past ASCII is no link (and is never copied out).
        assert_eq!(
            link_of_units(&[0x77, 0x63, 0x3A, 0xD800]),
            Err(PairFail::NotLink)
        );
    }

    #[test]
    fn the_held_link_prints_no_text() {
        let held = super::HeldLink {
            link: link_of_units(&units("wc:topic@2?symKey=00ff")).unwrap(),
            from: super::PairFrom::OtherApp,
        };
        assert_eq!(format!("{held:?}"), "HeldLink { len: 22, from: OtherApp }");
    }
}
