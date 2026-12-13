//! The Android protection tier and the warning bands (spec/15 §1.1, §8.2, §17 A5 note;
//! 2026-11-25 A2-5). Pure decisions over the facts the platform shell reads and passes in
//! ([`DeviceFacts`]): the shell asks nothing here and this module reads no clock (the caller
//! passes the time). Windows never draws these bands (it has no tier); the Android shell draws
//! [`bands`] on every screen it builds.
//!
//! - [`Tier`]: from the API level alone (spec/15 §1.1 table): 36+ `완전`, 34–35 `기본`, 31–33
//!   `약함`, below 31 `시험용` (anything lower reads as `시험용` too). 2026-12-13 A7-9 (spec/15
//!   §1, §18 92): the APK's floor is API 36 and the Android shell opens no wallet below API 37, so
//!   the finished app only ever reads `완전`; before, the build's floor was API 29. The table is
//!   unchanged.
//! - [`Band::TestBuild`]: every screen of every build before the finished app's flip (spec/15
//!   §17; 2026-11-26: was A5, §18 51; since 2026-12-13 A7-10 the flip is A7-17, before "A7-9");
//!   the shell passes `test_build` from a build-time constant (yw-android `device::TEST_BAND`: the
//!   test-build constant or a `-DeviceTest` lab build; 2026-12-13 A7-9 turned the constant off and
//!   its review the same day back on, §18 129 (3)) or, since 2026-12-13 A7-10 (§18 129 (7)), a
//!   build Java did not say is a release (`device::test_band`: a debuggable APK keeps the band
//!   after the flip); the rule here is unchanged.
//! - [`Band::WeakDevice`]: every screen when the tier is `약함` or `시험용`, or the security patch
//!   (`Build.VERSION.SECURITY_PATCH`) is more than one year before today, or unknown (fail toward
//!   the warning: a patch string the shell could not read never hides it). It warns and never
//!   blocks (`spec.md` §2.3).
//! - [`Band::Debugging`]: the secret and approval screens while `adb_enabled` or
//!   `adb_wifi_enabled` is on (spec/15 §8.2). Those two settings change while the app runs, so the
//!   shell passes fresh facts whenever such a screen opens (A2 plan critic 25), not only at start.
//! - [`Band::Accessibility`] (2026-11-28 A5-1, spec/15 §8.3): the secret and approval screens
//!   while an accessibility service that is not part of the system image is on, naming its app
//!   (at most [`APP_NAMES_MAX`] names, each cut to [`APP_NAME_BYTES`] bytes and drawn in quotes
//!   with every character the approval display forbids escaped as `[U+XXXX]`, at most
//!   [`APP_NAME_SHOWN_MAX`] characters: the label is the other app's own text, attacker text;
//!   2026-11-29 A5-1 review: the quotes, the drawn bound and the words `설치한 앱의`). A list the
//!   shell could not read, or did not send, is the
//!   generic band ([`Accessibility::Unknown`]). An `isAccessibilityTool` declaration never exempts
//!   a service (the service makes it itself).
//! - [`Band::Overlay`] (2026-11-28 A5-1, spec/15 §8.2): `다른 앱이 화면 위에 있습니다`, which the
//!   shell's window host adds once a touch of that window came with an obscured flag
//!   ([`with_overlay`]); never from the facts. (2026-12-03 A3-13f: and the approval window's host
//!   while the window is not shown whole — its taps are ignored then too.)
//! - [`Band::Covered`] (2026-12-03 android-a3 phase review, spec/15 §8.2): a secret or credential
//!   window that the trusted-presentation listener does not report shown whole ([`with_cover`]).
//!   Its typing is not blocked — the keys beside the covering window are taken, so the overlay
//!   band's `가려진 동안의 누름은 받지 않습니다` would be false there — and a tap on the covered part
//!   never reaches it (the covering window or the system takes it; measured on API 37 with a
//!   transparent picture-in-picture window, under which the keys showed through dimmed). Before,
//!   that window showed [`Band::Overlay`].
//! - [`Band::Captured`] and [`Band::Recorded`] (2026-12-04 A5-6, spec/15 §9.1): the system told a
//!   secret, credential or approval window that the screen was captured while it was open (the
//!   screenshot callback, API 34+; the band stays until the window closes) or that a recording or
//!   share shows it now (the recording callback, API 35+; the band goes when it stops). The window
//!   host adds them ([`with_capture`]), never from the facts. They are warnings only: a capture the
//!   system does not report (an `adb` screen capture, a recording before API 35) shows no band, so
//!   no band never means no capture.
//!
//! No facts yet (`None`) reads as the worst case: the weak-device band, and the debugging and the
//! generic accessibility band where they apply.

use std::borrow::Cow;
use std::fmt;
use std::fmt::Write as _;

use yw_core::approval::is_forbidden_display_char;
use yw_core::lang::Lang;

use crate::logging::format_utc;
use crate::screen::Tone;
use crate::screen::model::Item;

/// The texts of the tier names and the bands (spec/14 §5; spec/15 §1.1, §8.2).
pub mod text {
    yw_core::texts! {
        /// Tier name, API 36+ (spec/15 §1.1).
        TIER_FULL = "완전" / "Full";
        /// Tier name, API 34–35.
        TIER_BASIC = "기본" / "Basic";
        /// Tier name, API 31–33.
        TIER_WEAK = "약함" / "Weak";
        /// Tier name, API 29–30.
        TIER_TEST = "시험용" / "Test only";
        /// The band of every build before A7-9 (spec/15 §17): no real phrase, no real funds.
        BAND_TEST_BUILD = "시험용 빌드입니다. 실제 복구 단어와 실제 자금을 쓰지 마세요"
            / "This is a test build. Do not use a real recovery phrase or real funds.";
        /// The one screen of a device below the tested level (spec/15 §1, §18 92; 2026-12-13
        /// A7-9): the Android shell opens no wallet file there (yw-android `device::Refusal`).
        UNSUPPORTED_ANDROID = "이 앱은 Android 17(API 37) 이상에서만 돌아갑니다. 이 폰에서는 지갑을 열지 않습니다"
            / "This app runs only on Android 17 (API 37) or later. It does not open the wallet on this phone.";
        /// The weak-protection band (spec/15 §1.1).
        BAND_WEAK_DEVICE = "이 기기는 보호가 약합니다(시험용으로만 쓰세요)"
            / "This device's protection is weak (use it for testing only).";
        /// The debugging band of the secret and approval screens (spec/15 §8.2).
        BAND_DEBUGGING = "USB·무선 디버깅이 켜져 있습니다. 컴퓨터가 대신 누를 수 있습니다"
            / "USB or wireless debugging is on. A computer can press buttons for you.";
        /// The accessibility band (spec/15 §8.3; 2026-11-28 A5-1): `{0}` the app names, each in
        /// quotes ([`super::AppName::shown`]). 2026-11-29 A5-1 review: the sentence says the
        /// service is an installed app's (the band names no system-image service, so a label
        /// copied from a system tool does not pass as it), and the names are quoted; before,
        /// `켜진 접근성 서비스: {0}. …` with the bare labels.
        BAND_ACCESSIBILITY(1) = "설치한 앱의 접근성 서비스가 켜져 있습니다: {0}. 이 앱은 화면을 읽고, 덮고, 대신 누를 수 있습니다"
            / "An installed app's accessibility service is on: {0}. This app can read the screen, cover it and press buttons for you.";
        /// The accessibility band when the list could not be read (spec/15 §8.3).
        BAND_ACCESSIBILITY_UNKNOWN = "켜진 접근성 서비스를 확인하지 못했습니다. 켜진 서비스는 화면을 읽고, 덮고, 대신 누를 수 있습니다"
            / "Could not check which accessibility services are on. A service that is on can read the screen, cover it and press buttons for you.";
        /// An app whose name could not be read, in the accessibility band.
        APP_NO_NAME = "이름을 읽지 못한 앱" / "an app whose name could not be read";
        /// More apps than the band names: `{0}` the names, `{1}` how many more.
        APP_MORE(2) = "{0} 외 {1}개" / "{0} and {1} more";
        /// The obscured-touch notice of the approval and secret windows (spec/15 §8.2; 2026-11-28
        /// A5-1).
        BAND_OVERLAY = "다른 앱이 화면 위에 있습니다. 가려진 동안의 누름은 받지 않습니다"
            / "Another app is on top of the screen. Touches while it covers this window are ignored.";
        /// A secret or credential window not shown whole (spec/15 §8.2; 2026-12-03 android-a3
        /// phase review): the taps on the covered part do not reach the window.
        BAND_COVERED = "다른 앱의 창이 이 창을 덮고 있을 수 있습니다. 덮인 자리의 누름은 이 창에 오지 않고 그 앱이 받을 수 있으니, 그 창을 닫고 입력하세요"
            / "Another app's window may be covering this window. Taps on the covered part do not reach this window and may go to that app, so close it before you type.";
        /// The system reported a screen capture while this window was open (spec/15 §9.1;
        /// 2026-12-04 A5-6): a warning only, never a promise that nothing else was taken.
        BAND_CAPTURED = "이 창이 열린 동안 화면이 캡처되었습니다. 직접 하지 않았다면 다른 앱이나 컴퓨터가 화면을 가져가고 있을 수 있습니다"
            / "The screen was captured while this window was open. If you did not do it, another app or a computer may be taking the screen.";
        /// The system reports that a screen recording or share shows this window (spec/15 §9.1;
        /// 2026-12-04 A5-6).
        BAND_RECORDED = "화면이 녹화되거나 공유되고 있습니다. 직접 시작하지 않았다면 이 창을 닫고 녹화를 멈추세요"
            / "The screen is being recorded or shared. If you did not start this, close this window and stop the recording.";
    }
}

/// The protection tier of the device (spec/15 §1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    /// API 36+.
    Full,
    /// API 34–35.
    Basic,
    /// API 31–33.
    Weak,
    /// API 30 and below.
    Test,
}

impl Tier {
    /// The tier of an API level (`Build.VERSION.SDK_INT`).
    #[must_use]
    pub const fn of_sdk(sdk: u32) -> Self {
        match sdk {
            36.. => Self::Full,
            34..=35 => Self::Basic,
            31..=33 => Self::Weak,
            _ => Self::Test,
        }
    }

    /// The tier's word in the log (never translated).
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Basic => "basic",
            Self::Weak => "weak",
            Self::Test => "test",
        }
    }

    /// The tier's name on the screen (settings → security, spec/15 §1.1).
    #[must_use]
    pub const fn label(self, lang: Lang) -> &'static str {
        match self {
            Self::Full => text::TIER_FULL,
            Self::Basic => text::TIER_BASIC,
            Self::Weak => text::TIER_WEAK,
            Self::Test => text::TIER_TEST,
        }
        .get(lang)
    }

    /// `약함` or `시험용`: the weak-device band applies.
    #[must_use]
    pub const fn is_weak(self) -> bool {
        matches!(self, Self::Weak | Self::Test)
    }
}

/// A security patch date, `YYYY-MM-DD` (`Build.VERSION.SECURITY_PATCH`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PatchDate {
    year: u16,
    month: u8,
    day: u8,
}

impl PatchDate {
    /// Parses exactly `YYYY-MM-DD` (year 2000–9999, month 1–12, day 1–31); anything else is
    /// `None` (the shell then passes no date, which reads as old).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
            return None;
        }
        let number = |range: core::ops::Range<usize>| -> Option<u16> {
            let part = text.get(range)?;
            if !part.bytes().all(|unit| unit.is_ascii_digit()) {
                return None;
            }
            part.parse().ok()
        };
        let year = number(0..4)?;
        let month = u8::try_from(number(5..7)?).ok()?;
        let day = u8::try_from(number(8..10)?).ok()?;
        ((2_000..=9_999).contains(&year) && (1..=12).contains(&month) && (1..=31).contains(&day))
            .then_some(Self { year, month, day })
    }

    /// The date as `YYYY-MM-DD` (2026-12-11 A7-4: Settings → 보안 `기기 보호`).
    #[must_use]
    pub fn text(self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }

    /// The UTC calendar day of `unix_ms`.
    fn of_unix_ms(unix_ms: u64) -> Option<Self> {
        Self::parse(format_utc(unix_ms).get(..10)?)
    }

    /// The day count of the date (days since 1 March of year 0, proleptic Gregorian; only
    /// differences are used). A day past the month's end (`2021-02-31`) counts on into the next
    /// month.
    fn day_number(self) -> u32 {
        // Year 2000–9999 only (`parse`), so nothing here can overflow or go below zero.
        let month = u32::from(self.month);
        let year = u32::from(self.year) - u32::from(month <= 2);
        let era = year / 400;
        let year_of_era = year - era * 400;
        let month_from_march = (month + 9) % 12;
        let day_of_year = (153 * month_from_march + 2) / 5 + u32::from(self.day) - 1;
        let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
        era * 146_097 + day_of_era
    }

    /// More than one year before `today`: `today` is after the same day one year later (a
    /// 29 February patch is old from 1 March of the next year). A `today` more than
    /// [`CLOCK_MARGIN_DAYS`] before the patch date is a clock that cannot be right and reads as
    /// old too (2026-11-25 A2-5 review; before, any clock before the patch read as not old).
    fn is_old_on(self, today: Self) -> bool {
        if today.day_number().saturating_add(CLOCK_MARGIN_DAYS) < self.day_number() {
            return true;
        }
        let year_later = Self {
            year: self.year.saturating_add(1),
            ..self
        };
        today > year_later
    }
}

/// How far the clock may be before the security patch date and still be trusted: vendors set
/// patch dates up to about two months ahead (2026-11-25 A2-5 review). A clock earlier than that
/// (reset to a firmware build date, moved back by hand) is unknown, so the patch reads as old.
const CLOCK_MARGIN_DAYS: u32 = 62;

/// What the shell read from the device (spec/15 §1.1, §8.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceFacts {
    /// `Build.VERSION.SDK_INT`.
    pub sdk: u32,
    /// `Build.VERSION.SECURITY_PATCH`, `None` when it was not exactly `YYYY-MM-DD`.
    pub patch: Option<PatchDate>,
    /// `Settings.Global` `adb_enabled`.
    pub adb: bool,
    /// `Settings.Global` `adb_wifi_enabled` (API 30+; off on API 29).
    pub adb_wifi: bool,
    /// The accessibility services that are on (2026-11-28 A5-1, spec/15 §8.3); the main screen's
    /// facts input does not carry them ([`Accessibility::Unknown`]: that screen has no such band).
    pub a11y: Accessibility,
}

impl DeviceFacts {
    /// The protection tier.
    #[must_use]
    pub const fn tier(&self) -> Tier {
        Tier::of_sdk(self.sdk)
    }

    /// The security patch is more than one year before the UTC day of `now_unix_ms`, or unknown.
    /// A clock before 2000 cannot be compared and reads as old too, and so does a clock more than
    /// 62 days before the patch date (2026-11-25 A2-5 review; before, any clock before the patch
    /// date read as not old).
    #[must_use]
    pub fn patch_is_old(&self, now_unix_ms: u64) -> bool {
        match (self.patch, PatchDate::of_unix_ms(now_unix_ms)) {
            (Some(patch), Some(today)) => patch.is_old_on(today),
            (None, _) | (_, None) => true,
        }
    }

    /// USB or wireless debugging is on.
    #[must_use]
    pub const fn debugging(&self) -> bool {
        self.adb || self.adb_wifi
    }
}

/// The most UTF-8 bytes of an app's label kept, cut at a character boundary (2026-11-28 A5-1,
/// spec/15 §8.3: 48 Latin letters or 16 Hangul syllables; small enough that the device facts
/// stay a small `Copy` value): the rest is cut and the name ends with `…`.
pub const APP_NAME_BYTES: usize = 48;

/// The most characters one name is drawn with, its escapes counted (2026-11-29 A5-1 review: an
/// escape draws one character as eight, so a label of forbidden characters made the band some
/// 770 characters long and pushed the bands under it out of a low window): a longer one is cut
/// at a whole character or escape and ends with `…`.
pub const APP_NAME_SHOWN_MAX: usize = 64;

/// The quotes each drawn name stands in (2026-11-29 A5-1 review): the label is the other app's
/// text, the quotes and the words around them the wallet's, so a label such as `없음` or one
/// shaped like the band's own sentence cannot pass as part of it. A quote character inside a
/// label is escaped ([`is_quote_like`]).
pub const APP_NAME_QUOTES: (char, char) = ('\u{201C}', '\u{201D}');

/// A double-quote-like character, escaped inside a drawn name so that a label cannot close its
/// quotes (2026-11-29 A5-1 review). Look-alikes outside this short list stay a residual: the
/// sentence and the count around the quotes are still the wallet's.
#[must_use]
pub const fn is_quote_like(character: char) -> bool {
    matches!(
        character,
        '"' | '\u{201C}'
            | '\u{201D}'
            | '\u{201E}'
            | '\u{201F}'
            | '\u{2033}'
            | '\u{2036}'
            | '\u{275D}'
            | '\u{275E}'
            | '\u{301D}'
            | '\u{301E}'
            | '\u{301F}'
            | '\u{FF02}'
    )
}

/// The most app names the accessibility band lists; more are counted (`외 N개`).
pub const APP_NAMES_MAX: usize = 3;

/// The most services counted (a sanity bound).
pub const APP_COUNT_MAX: u8 = 99;

/// An app's label as the shell read it (the other app's own text: attacker text), its first
/// [`APP_NAME_BYTES`] bytes, fixed-size so that the facts stay `Copy`. Its `Debug` prints the
/// length only. Drawn by [`AppName::shown`], which escapes every character the approval display
/// forbids (spec/03 §9.2: controls, bidi, invisible and look-alike spaces, combining marks), the
/// whitespace at both ends and the quote characters, and puts the name in quotes.
///
/// The cut is decided here only (2026-11-29 A5-1 review): Java sends whole code points until the
/// label's UTF-8 length passes [`APP_NAME_BYTES`] (one code point past what is kept), so a label
/// longer than that always arrives longer and is drawn with `…`. Before, Java cut every label to
/// 32 code points without a mark, so an ASCII label of 33 to 48 letters was drawn cut with no `…`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AppName {
    bytes: [u8; APP_NAME_BYTES],
    len: u8,
    cut: bool,
}

impl fmt::Debug for AppName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AppName")
            .field("len", &self.len)
            .field("cut", &self.cut)
            .finish_non_exhaustive()
    }
}

impl AppName {
    /// The first [`APP_NAME_BYTES`] bytes of `label` (whole characters); `None` for an empty one
    /// (no label could be read).
    #[must_use]
    pub fn from_label(label: &str) -> Option<Self> {
        let mut kept = 0_usize;
        for (at, character) in label.char_indices() {
            let end = at.saturating_add(character.len_utf8());
            if end > APP_NAME_BYTES {
                break;
            }
            kept = end;
        }
        let mut bytes = [0_u8; APP_NAME_BYTES];
        let head = label.as_bytes().get(..kept)?;
        bytes.get_mut(..kept)?.copy_from_slice(head);
        (kept > 0).then(|| Self {
            bytes,
            len: u8::try_from(kept).unwrap_or(u8::MAX),
            cut: kept < label.len(),
        })
    }

    /// The name as drawn, in [`APP_NAME_QUOTES`]: every forbidden display character, the
    /// whitespace at both ends and every quote character ([`is_quote_like`]) as `[U+XXXX]`; at most
    /// [`APP_NAME_SHOWN_MAX`] characters; then `…` when the label or the drawing was cut.
    #[must_use]
    pub fn shown(&self) -> String {
        let text = self
            .bytes
            .get(..usize::from(self.len))
            .and_then(|bytes| core::str::from_utf8(bytes).ok())
            .unwrap_or("");
        let kept: Vec<char> = text.chars().collect();
        let first = kept.iter().position(|character| !character.is_whitespace());
        let last = kept
            .iter()
            .rposition(|character| !character.is_whitespace());
        let mut out = String::with_capacity(kept.len().saturating_mul(2));
        out.push(APP_NAME_QUOTES.0);
        let mut drawn = 0_usize;
        let mut cut = self.cut;
        for (index, &character) in kept.iter().enumerate() {
            let inside = matches!((first, last), (Some(first), Some(last)) if (first..=last).contains(&index));
            let escaped =
                is_forbidden_display_char(character) || is_quote_like(character) || !inside;
            // `[U+XXXX]` is 8 characters for every BMP character, 9–10 above it.
            let width = match (escaped, u32::from(character)) {
                (false, _) => 1,
                (true, 0..=0xFFFF) => 8,
                (true, 0x1_0000..=0xF_FFFF) => 9,
                (true, _) => 10,
            };
            if drawn.saturating_add(width) > APP_NAME_SHOWN_MAX {
                cut = true;
                break;
            }
            drawn = drawn.saturating_add(width);
            if escaped {
                let _ = write!(out, "[U+{:04X}]", u32::from(character));
            } else {
                out.push(character);
            }
        }
        if cut {
            out.push('…');
        }
        out.push(APP_NAME_QUOTES.1);
        out
    }
}

/// The accessibility services that are on (2026-11-28 A5-1, spec/15 §8.3), as the shell read
/// them for one window: Java lists the enabled services whose app is not part of the system image
/// (`ApplicationInfo.FLAG_SYSTEM`); a service it could not place counts as one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accessibility {
    /// The list could not be read, or was not sent: the generic band (fail toward the warning).
    Unknown,
    /// `count` such services (at most [`APP_COUNT_MAX`]) and the first names (`None`: no label).
    Services {
        /// How many.
        count: u8,
        /// The first [`APP_NAMES_MAX`] of them, in the shell's order.
        names: [Option<AppName>; APP_NAMES_MAX],
    },
}

impl Accessibility {
    /// No such service is on.
    pub const NONE: Self = Self::Services {
        count: 0,
        names: [None; APP_NAMES_MAX],
    };

    /// From the count and the labels the shell sent (`""`: no label); `None` when the count is
    /// below the labels'.
    #[must_use]
    pub fn from_labels(count: u64, labels: &[&str]) -> Option<Self> {
        if count < u64::try_from(labels.len()).ok()? {
            return None;
        }
        let mut names = [None; APP_NAMES_MAX];
        for (slot, label) in names.iter_mut().zip(labels) {
            *slot = AppName::from_label(label);
        }
        Some(Self::Services {
            count: u8::try_from(count.min(u64::from(APP_COUNT_MAX))).ok()?,
            names,
        })
    }

    /// The band is drawn: a service is on, or the list is unknown.
    #[must_use]
    pub const fn warns(&self) -> bool {
        match self {
            Self::Unknown => true,
            Self::Services { count, .. } => *count > 0,
        }
    }

    /// The band's text (module doc).
    fn text(&self, lang: Lang) -> String {
        let Self::Services { count, names } = *self else {
            return text::BAND_ACCESSIBILITY_UNKNOWN.get(lang).to_owned();
        };
        let listed = usize::from(count).min(APP_NAMES_MAX);
        let shown: Vec<String> = names
            .iter()
            .take(listed)
            .map(|name| {
                name.as_ref()
                    .map_or_else(|| text::APP_NO_NAME.get(lang).to_owned(), AppName::shown)
            })
            .collect();
        let mut list = shown.join(", ");
        let more = usize::from(count).saturating_sub(listed);
        if more > 0 {
            list = text::APP_MORE.fill(lang, [&list, &more.to_string()]);
        }
        text::BAND_ACCESSIBILITY.fill(lang, [&list])
    }
}

/// Where the bands are drawn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Surface {
    /// The main window's screens.
    Main,
    /// A secret window (W01–W12).
    Secret,
    /// An approval window.
    Approval,
}

/// One warning band (spec/15 §1.1, §8.2, §8.3, §17).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Band {
    /// A build before A7-9.
    TestBuild,
    /// Tier `약함`/`시험용` or an old (or unknown) security patch.
    WeakDevice,
    /// USB or wireless debugging on (secret and approval screens).
    Debugging,
    /// An accessibility service outside the system image on, or the list unknown (secret and
    /// approval screens; 2026-11-28 A5-1).
    Accessibility(Accessibility),
    /// A touch of this window came with an obscured flag (added by the window host, never from
    /// the facts; 2026-11-28 A5-1).
    Overlay,
    /// A secret or credential window not shown whole (added by the window host, never from the
    /// facts; 2026-12-03 android-a3 phase review).
    Covered,
    /// The system reported a screen capture while the window was open (added by the window host;
    /// 2026-12-04 A5-6).
    Captured,
    /// The system reports a recording or share showing the window now (added by the window host;
    /// 2026-12-04 A5-6).
    Recorded,
}

impl Band {
    /// The band's text (the accessibility band names the apps, module doc). 2026-11-28 A5-1: a
    /// `Cow`; before, every text was a fixed `&'static str`.
    #[must_use]
    pub fn text(self, lang: Lang) -> Cow<'static, str> {
        match self {
            Self::TestBuild => Cow::Borrowed(text::BAND_TEST_BUILD.get(lang)),
            Self::WeakDevice => Cow::Borrowed(text::BAND_WEAK_DEVICE.get(lang)),
            Self::Debugging => Cow::Borrowed(text::BAND_DEBUGGING.get(lang)),
            Self::Accessibility(services) => Cow::Owned(services.text(lang)),
            Self::Overlay => Cow::Borrowed(text::BAND_OVERLAY.get(lang)),
            Self::Covered => Cow::Borrowed(text::BAND_COVERED.get(lang)),
            Self::Captured => Cow::Borrowed(text::BAND_CAPTURED.get(lang)),
            Self::Recorded => Cow::Borrowed(text::BAND_RECORDED.get(lang)),
        }
    }

    /// The band as a screen item: a `주의` banner that cannot be closed.
    #[must_use]
    pub fn item(self, lang: Lang) -> Item {
        Item::Banner(self.text(lang).into_owned(), Tone::Warn)
    }
}

/// `bands` with [`Band::Overlay`] once at the end when `obscured`: the bands of a window whose host
/// saw an obscured touch (2026-11-28 A5-1, spec/15 §8.2).
#[must_use]
pub fn with_overlay(mut bands: Vec<Band>, obscured: bool) -> Vec<Band> {
    bands.retain(|band| *band != Band::Overlay);
    if obscured {
        bands.push(Band::Overlay);
    }
    bands
}

/// `bands` with [`Band::Overlay`] once when `obscured` and then [`Band::Covered`] once when
/// `covered`, at the end: the bands of a secret or credential window (2026-12-03 android-a3 phase
/// review, spec/15 §8.2; before, such a window showed [`Band::Overlay`] for either).
#[must_use]
pub fn with_cover(bands: Vec<Band>, obscured: bool, covered: bool) -> Vec<Band> {
    let mut bands = with_overlay(bands, obscured);
    bands.retain(|band| *band != Band::Covered);
    if covered {
        bands.push(Band::Covered);
    }
    bands
}

/// `bands` with [`Band::Captured`] once when `captured` and then [`Band::Recorded`] once when
/// `recorded`, at the end (2026-12-04 A5-6, spec/15 §9.1): the capture signals of a secret,
/// credential or approval window, after its overlay and cover bands.
#[must_use]
pub fn with_capture(mut bands: Vec<Band>, captured: bool, recorded: bool) -> Vec<Band> {
    bands.retain(|band| !matches!(band, Band::Captured | Band::Recorded));
    if captured {
        bands.push(Band::Captured);
    }
    if recorded {
        bands.push(Band::Recorded);
    }
    bands
}

/// The bands of one surface, top first: the test-build band, the weak-device band, the debugging
/// band, then the accessibility band (module doc). `facts` `None` (not read yet) is the worst
/// case.
#[must_use]
pub fn bands(
    facts: Option<&DeviceFacts>,
    surface: Surface,
    test_build: bool,
    now_unix_ms: u64,
) -> Vec<Band> {
    let weak = facts.is_none_or(|facts| facts.tier().is_weak() || facts.patch_is_old(now_unix_ms));
    let window = matches!(surface, Surface::Secret | Surface::Approval);
    let debugging = window && facts.is_none_or(DeviceFacts::debugging);
    let accessibility = facts.map_or(Accessibility::Unknown, |facts| facts.a11y);
    let mut out = Vec::with_capacity(4);
    if test_build {
        out.push(Band::TestBuild);
    }
    if weak {
        out.push(Band::WeakDevice);
    }
    if debugging {
        out.push(Band::Debugging);
    }
    if window && accessibility.warns() {
        out.push(Band::Accessibility(accessibility));
    }
    out
}

#[cfg(test)]
mod tests {
    use yw_core::lang::{Lang, has_hangul};

    use super::{
        APP_NAME_BYTES, APP_NAME_SHOWN_MAX, Accessibility, AppName, Band, DeviceFacts, PatchDate,
        Surface, Tier, bands, text, with_capture, with_cover, with_overlay,
    };
    use crate::screen::Tone;
    use crate::screen::model::Item;

    /// 2026-11-25T00:00:00Z.
    const NOW: u64 = 1_795_564_800_000;

    fn facts(sdk: u32, patch: &str, adb: bool, adb_wifi: bool) -> DeviceFacts {
        DeviceFacts {
            sdk,
            patch: PatchDate::parse(patch),
            adb,
            adb_wifi,
            a11y: Accessibility::NONE,
        }
    }

    fn services(count: u64, labels: &[&str]) -> Accessibility {
        Accessibility::from_labels(count, labels).unwrap()
    }

    /// spec/15 §8.3 (2026-11-28 A5-1): the accessibility band on the window surfaces only, from
    /// the facts of the open; unknown (or no facts) is the generic band; none is no band.
    #[test]
    fn accessibility_band_table() {
        let with = |a11y: Accessibility| DeviceFacts {
            a11y,
            ..facts(36, "2026-10-01", false, false)
        };
        let reader = services(1, &["Reader"]);
        for surface in [Surface::Secret, Surface::Approval] {
            assert_eq!(
                bands(Some(&with(reader)), surface, false, NOW),
                [Band::Accessibility(reader)]
            );
            assert_eq!(
                bands(Some(&with(Accessibility::Unknown)), surface, false, NOW),
                [Band::Accessibility(Accessibility::Unknown)]
            );
            assert!(bands(Some(&with(Accessibility::NONE)), surface, false, NOW).is_empty());
            assert!(
                bands(None, surface, false, NOW)
                    .contains(&Band::Accessibility(Accessibility::Unknown))
            );
        }
        assert!(bands(Some(&with(reader)), Surface::Main, false, NOW).is_empty());
        assert!(
            bands(
                Some(&with(Accessibility::Unknown)),
                Surface::Main,
                false,
                NOW
            )
            .is_empty()
        );
        // After the debugging band.
        let both = DeviceFacts {
            adb: true,
            ..with(reader)
        };
        assert_eq!(
            bands(Some(&both), Surface::Approval, true, NOW),
            [
                Band::TestBuild,
                Band::Debugging,
                Band::Accessibility(reader)
            ]
        );
    }

    /// Attacker text: the label is cut and every forbidden character (and the whitespace at both
    /// ends, and every quote character) is escaped, the name in quotes (2026-11-29 A5-1 review);
    /// names are listed up to three, then counted.
    #[test]
    fn app_names_are_escaped_cut_and_counted() {
        let band = |count, labels: &[&str], lang| {
            Band::Accessibility(services(count, labels))
                .text(lang)
                .into_owned()
        };
        let ko = |list: &str| {
            format!(
                "설치한 앱의 접근성 서비스가 켜져 있습니다: {list}. 이 앱은 화면을 읽고, 덮고, 대신 누를 수 있습니다"
            )
        };
        let en = |list: &str| {
            format!(
                "An installed app's accessibility service is on: {list}. This app can read the screen, cover it and press buttons for you."
            )
        };
        assert_eq!(band(1, &["Reader"], Lang::Ko), ko("\u{201C}Reader\u{201D}"));
        assert_eq!(
            band(1, &["Rea\u{202E}der\u{200B}\n"], Lang::En),
            en("\u{201C}Rea[U+202E]der[U+200B][U+000A]\u{201D}")
        );
        assert_eq!(
            band(1, &[" Wallet "], Lang::En),
            en("\u{201C}[U+0020]Wallet[U+0020]\u{201D}")
        );
        // A label cannot close its quotes or pass as the wallet's words.
        assert_eq!(
            band(1, &["A\u{201D}, \u{201C}B"], Lang::En),
            en("\u{201C}A[U+201D], [U+201C]B\u{201D}")
        );
        assert_eq!(band(1, &["없음"], Lang::Ko), ko("\u{201C}없음\u{201D}"));
        assert_eq!(
            band(1, &["say \"hi\""], Lang::En),
            en("\u{201C}say [U+0022]hi[U+0022]\u{201D}")
        );
        // Cut at 48 bytes, marked; 48 or fewer are whole (a 40-letter label is not cut).
        let long = "x".repeat(APP_NAME_BYTES + 1);
        assert!(
            band(1, &[&long], Lang::En)
                .contains(&format!("\u{201C}{}…\u{201D}", "x".repeat(APP_NAME_BYTES)))
        );
        let forty = "x".repeat(40);
        assert!(band(1, &[&forty], Lang::En).contains(&format!("\u{201C}{forty}\u{201D}")));
        let exact = "x".repeat(APP_NAME_BYTES);
        assert!(band(1, &[&exact], Lang::En).contains(&format!("\u{201C}{exact}\u{201D}")));
        // Cut at a character boundary: 16 Hangul syllables are 48 bytes; a 17th is cut.
        let hangul = "가".repeat(17);
        assert!(
            band(1, &[&hangul], Lang::En)
                .contains(&format!("\u{201C}{}…\u{201D}", "가".repeat(16)))
        );
        // The drawing is bounded: 48 forbidden characters would draw 384; 64 are drawn (eight
        // whole escapes), then `…`.
        let controls = "\u{7}".repeat(APP_NAME_BYTES);
        let shown = AppName::from_label(&controls).unwrap().shown();
        assert_eq!(shown, format!("\u{201C}{}…\u{201D}", "[U+0007]".repeat(8)));
        assert_eq!(APP_NAME_SHOWN_MAX, 64);
        let mixed = format!("{}\u{1F600}", "x".repeat(44));
        assert_eq!(
            AppName::from_label(&mixed).unwrap().shown(),
            format!("\u{201C}{}\u{1F600}\u{201D}", "x".repeat(44)),
            "an emoji is not forbidden"
        );
        let escaped_tail = format!("{}\u{200B}", "x".repeat(40));
        assert_eq!(
            AppName::from_label(&escaped_tail).unwrap().shown(),
            format!("\u{201C}{}[U+200B]\u{201D}", "x".repeat(40))
        );
        // 48 bytes that would draw as 88: 24 letters and five whole escapes (64), then `…`; an
        // escape that would pass the bound is not drawn in part.
        let over = format!("{}{}", "x".repeat(24), "\u{200B}".repeat(8));
        assert_eq!(over.len(), APP_NAME_BYTES);
        assert_eq!(
            AppName::from_label(&over).unwrap().shown(),
            format!(
                "\u{201C}{}{}…\u{201D}",
                "x".repeat(24),
                "[U+200B]".repeat(5)
            )
        );
        assert!(
            core::mem::size_of::<DeviceFacts>() <= 200,
            "the facts stay small"
        );
        assert_eq!(
            band(2, &["", "B"], Lang::Ko),
            ko("이름을 읽지 못한 앱, \u{201C}B\u{201D}")
        );
        assert_eq!(
            band(6, &["A", "B", "C", "D"], Lang::En),
            en("\u{201C}A\u{201D}, \u{201C}B\u{201D}, \u{201C}C\u{201D} and 3 more")
        );
        // Counted services without labels sent are unnamed apps.
        assert!(band(2, &[], Lang::Ko).contains("이름을 읽지 못한 앱, 이름을 읽지 못한 앱"));
        assert_eq!(Accessibility::from_labels(1, &["A", "B"]), None);
        assert!(
            Band::Accessibility(Accessibility::Unknown)
                .text(Lang::Ko)
                .starts_with("켜진 접근성 서비스를 확인하지 못했습니다")
        );
        assert_eq!(AppName::from_label(""), None);
        assert_eq!(
            format!("{:?}", AppName::from_label("Secret").unwrap()),
            "AppName { len: 6, cut: false, .. }"
        );
    }

    #[test]
    fn the_overlay_band_goes_last_once() {
        let base = vec![Band::TestBuild, Band::Debugging];
        assert_eq!(with_overlay(base.clone(), false), base);
        let once = with_overlay(base.clone(), true);
        assert_eq!(once, [Band::TestBuild, Band::Debugging, Band::Overlay]);
        assert_eq!(with_overlay(once.clone(), true), once);
        assert_eq!(with_overlay(once, false), base);
        assert!(
            Band::Overlay
                .text(Lang::Ko)
                .starts_with("다른 앱이 화면 위에 있습니다")
        );
    }

    /// 2026-12-03 android-a3 phase review (spec/15 §8.2): a secret window's bands — the overlay
    /// band for an obscured touch, the cover band while it is not shown whole, each once, in that
    /// order at the end.
    #[test]
    fn the_cover_band_goes_after_the_overlay_band_once() {
        let base = vec![Band::TestBuild, Band::Debugging];
        assert_eq!(with_cover(base.clone(), false, false), base);
        let covered = with_cover(base.clone(), false, true);
        assert_eq!(covered, [Band::TestBuild, Band::Debugging, Band::Covered]);
        assert_eq!(with_cover(covered.clone(), false, true), covered);
        let both = with_cover(covered.clone(), true, true);
        assert_eq!(
            both,
            [
                Band::TestBuild,
                Band::Debugging,
                Band::Overlay,
                Band::Covered
            ]
        );
        assert_eq!(
            with_cover(both.clone(), true, false),
            [Band::TestBuild, Band::Debugging, Band::Overlay]
        );
        assert_eq!(with_cover(both, false, false), base);
        assert!(!Band::Covered.text(Lang::Ko).contains("받지 않습니다"));
    }

    /// 2026-12-04 A5-6 (spec/15 §9.1): the capture signals go last, each once, in that order, and
    /// their texts warn without promising anything.
    #[test]
    fn the_capture_bands_go_last_once() {
        let base = vec![Band::TestBuild, Band::Overlay];
        assert_eq!(with_capture(base.clone(), false, false), base);
        let shot = with_capture(base.clone(), true, false);
        assert_eq!(shot, [Band::TestBuild, Band::Overlay, Band::Captured]);
        assert_eq!(with_capture(shot.clone(), true, false), shot);
        let both = with_capture(shot, true, true);
        assert_eq!(
            both,
            [
                Band::TestBuild,
                Band::Overlay,
                Band::Captured,
                Band::Recorded
            ]
        );
        assert_eq!(
            with_capture(both.clone(), false, true),
            [Band::TestBuild, Band::Overlay, Band::Recorded]
        );
        assert_eq!(with_capture(both, false, false), base);
        for lang in [Lang::Ko, Lang::En] {
            for band in [Band::Captured, Band::Recorded] {
                let shown = band.text(lang);
                for promise in ["보호", "막았", "안전", "protected", "blocked", "safe"] {
                    assert!(!shown.contains(promise), "{shown}");
                }
            }
        }
    }

    #[test]
    fn the_now_constant_is_the_day_it_names() {
        assert_eq!(PatchDate::of_unix_ms(NOW), PatchDate::parse("2026-11-25"));
    }

    /// spec/15 §1.1: the tier is the API level's alone.
    #[test]
    fn tier_table() {
        for (sdk, tier) in [
            (0, Tier::Test),
            (28, Tier::Test),
            (29, Tier::Test),
            (30, Tier::Test),
            (31, Tier::Weak),
            (32, Tier::Weak),
            (33, Tier::Weak),
            (34, Tier::Basic),
            (35, Tier::Basic),
            (36, Tier::Full),
            (37, Tier::Full),
            (u32::MAX, Tier::Full),
        ] {
            assert_eq!(Tier::of_sdk(sdk), tier, "API {sdk}");
            assert_eq!(
                tier.is_weak(),
                matches!(tier, Tier::Weak | Tier::Test),
                "API {sdk}"
            );
        }
        assert_eq!(
            [Tier::Full, Tier::Basic, Tier::Weak, Tier::Test].map(Tier::word),
            ["full", "basic", "weak", "test"]
        );
        assert_eq!(Tier::Test.label(Lang::Ko), "시험용");
        assert_eq!(Tier::Full.label(Lang::En), "Full");
    }

    #[test]
    fn patch_dates_parse_exactly() {
        assert_eq!(
            PatchDate::parse("2021-01-01"),
            Some(PatchDate {
                year: 2021,
                month: 1,
                day: 1
            })
        );
        for bad in [
            "",
            "2021-1-01",
            "2021-01-1",
            "2021/01/01",
            "2021-00-01",
            "2021-13-01",
            "2021-01-00",
            "2021-01-32",
            "1999-12-31",
            "+021-01-01",
            "2021-+1-01",
            "2021-01-01 ",
            " 2021-01-01",
            "２０２１-01-01",
            "2021-01-01\0",
        ] {
            assert_eq!(PatchDate::parse(bad), None, "{bad:?}");
        }
    }

    /// "1년 넘게 지난": old from the day after the patch's first anniversary.
    #[test]
    fn a_patch_is_old_after_one_year() {
        for (patch, old) in [
            ("2025-11-25", false),
            ("2025-11-24", true),
            ("2025-11-26", false),
            ("2026-11-25", false),
            ("2027-01-01", false),
            ("2021-01-01", true),
        ] {
            assert_eq!(
                facts(36, patch, false, false).patch_is_old(NOW),
                old,
                "{patch}"
            );
        }
        // 29 February: one year later is 29 February of a common year, before 1 March.
        let leap = PatchDate::parse("2024-02-29").unwrap();
        assert!(!leap.is_old_on(PatchDate::parse("2025-02-28").unwrap()));
        assert!(leap.is_old_on(PatchDate::parse("2025-03-01").unwrap()));
        // Unknown patch reads as old, and so does a clock before 2000 or more than 62 days before
        // the patch (2026-11-25 A2-5 review: before, any clock before the patch read as not old;
        // 2020-01-01T00:00:00Z here).
        assert!(facts(36, "unknown", false, false).patch_is_old(NOW));
        assert!(facts(36, "2026-11-25", false, false).patch_is_old(0));
        assert!(facts(36, "2026-11-25", false, false).patch_is_old(1_577_836_800_000));
        // The margin: NOW (2026-11-25) is 62 days before 2027-01-26 and 63 before 2027-01-27.
        for (patch, old) in [
            ("2026-12-25", false),
            ("2027-01-25", false),
            ("2027-01-26", false),
            ("2027-01-27", true),
            ("2027-11-25", true),
            ("9999-12-31", true),
        ] {
            assert_eq!(
                facts(36, patch, false, false).patch_is_old(NOW),
                old,
                "clock before {patch}"
            );
        }
    }

    /// The day count agrees with the UTC calendar, across month, leap-day and century ends.
    #[test]
    fn day_numbers_count_days() {
        let day = |text: &str| PatchDate::parse(text).unwrap().day_number();
        for (earlier, later, days) in [
            ("2026-11-25", "2026-11-26", 1),
            ("2026-11-25", "2027-01-26", 62),
            ("2024-02-28", "2024-03-01", 2),
            ("2023-02-28", "2023-03-01", 1),
            ("2000-02-28", "2000-03-01", 2),
            ("2099-12-31", "2100-03-01", 60),
            ("2000-01-01", "2026-11-25", 9_825),
        ] {
            assert_eq!(day(later) - day(earlier), days, "{earlier} → {later}");
        }
        // The day count of NOW's day is its Unix day plus the fixed offset of 1 March year 0.
        assert_eq!(
            u64::from(day("2026-11-25")),
            NOW / 86_400_000 + 719_468,
            "Unix epoch offset"
        );
    }

    /// The band table: API × patch × adb × surface.
    #[test]
    fn band_table() {
        /// API, patch, `adb_enabled`, `adb_wifi_enabled`, surface, the bands.
        type Case = (u32, &'static str, bool, bool, Surface, &'static [Band]);
        use Band::{Debugging, TestBuild, WeakDevice};
        use Surface::{Approval, Main, Secret};
        let fresh = "2026-10-01";
        let old = "2021-01-01";
        let cases: &[Case] = &[
            // The test device of A2 (API 29, 2021 patch, USB debugging on).
            (29, old, true, false, Main, &[TestBuild, WeakDevice]),
            (
                29,
                old,
                true,
                false,
                Secret,
                &[TestBuild, WeakDevice, Debugging],
            ),
            (
                29,
                old,
                true,
                false,
                Approval,
                &[TestBuild, WeakDevice, Debugging],
            ),
            // The tier alone makes the weak band.
            (30, fresh, false, false, Main, &[TestBuild, WeakDevice]),
            (33, fresh, false, false, Secret, &[TestBuild, WeakDevice]),
            (34, fresh, false, false, Main, &[TestBuild]),
            (35, fresh, false, false, Secret, &[TestBuild]),
            (36, fresh, false, false, Approval, &[TestBuild]),
            // An old or unknown patch makes it on any tier.
            (36, old, false, false, Main, &[TestBuild, WeakDevice]),
            (36, "", false, false, Main, &[TestBuild, WeakDevice]),
            // Wireless debugging alone, and both; never on the main screens.
            (36, fresh, false, true, Secret, &[TestBuild, Debugging]),
            (36, fresh, true, true, Approval, &[TestBuild, Debugging]),
            (36, fresh, true, true, Main, &[TestBuild]),
        ];
        for &(sdk, patch, adb, adb_wifi, surface, want) in cases {
            let facts = facts(sdk, patch, adb, adb_wifi);
            assert_eq!(
                bands(Some(&facts), surface, true, NOW),
                want,
                "{facts:?} {surface:?}"
            );
            let without: Vec<Band> = want
                .iter()
                .copied()
                .filter(|band| *band != TestBuild)
                .collect();
            assert_eq!(
                bands(Some(&facts), surface, false, NOW),
                without,
                "after A7-9: {facts:?} {surface:?}"
            );
        }
    }

    #[test]
    fn no_facts_is_the_worst_case() {
        let unknown = Band::Accessibility(Accessibility::Unknown);
        assert_eq!(
            bands(None, Surface::Main, true, NOW),
            [Band::TestBuild, Band::WeakDevice]
        );
        assert_eq!(
            bands(None, Surface::Secret, false, NOW),
            [Band::WeakDevice, Band::Debugging, unknown]
        );
        assert_eq!(
            bands(None, Surface::Approval, false, NOW),
            [Band::WeakDevice, Band::Debugging, unknown]
        );
    }

    #[test]
    fn bands_are_warning_banners_in_both_languages() {
        for band in [
            Band::TestBuild,
            Band::WeakDevice,
            Band::Debugging,
            Band::Accessibility(Accessibility::Unknown),
            Band::Accessibility(services(1, &["Reader"])),
            Band::Overlay,
            Band::Covered,
            Band::Captured,
            Band::Recorded,
        ] {
            for lang in [Lang::Ko, Lang::En] {
                assert_eq!(
                    band.item(lang),
                    Item::Banner(band.text(lang).into_owned(), Tone::Warn)
                );
            }
            assert!(has_hangul(&band.text(Lang::Ko)));
            assert!(!has_hangul(&band.text(Lang::En)));
        }
        assert_eq!(
            Band::WeakDevice.text(Lang::Ko),
            "이 기기는 보호가 약합니다(시험용으로만 쓰세요)",
            "spec/15 §1.1"
        );
        assert_eq!(
            Band::Debugging.text(Lang::Ko),
            "USB·무선 디버깅이 켜져 있습니다. 컴퓨터가 대신 누를 수 있습니다",
            "spec/15 §8.2"
        );
        assert_eq!(
            Band::Overlay.text(Lang::Ko),
            "다른 앱이 화면 위에 있습니다. 가려진 동안의 누름은 받지 않습니다",
            "spec/15 §8.2"
        );
        assert_eq!(
            Band::Covered.text(Lang::Ko),
            "다른 앱의 창이 이 창을 덮고 있을 수 있습니다. 덮인 자리의 누름은 이 창에 오지 않고 그 앱이 받을 수 있으니, 그 창을 닫고 입력하세요",
            "spec/15 §8.2"
        );
        // 2026-12-13 A7-9: 16 with `UNSUPPORTED_ANDROID` (before, 15).
        assert_eq!(text::ALL.len(), 16);
    }
}
