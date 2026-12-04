//! The capture signals of the Android windows (spec/15 §9.1; 2026-12-04 A5-6): what a secret,
//! credential or approval window heard from the system's screenshot callback (API 34+,
//! `Activity.registerScreenCaptureCallback`) and screen-recording callback (API 35+,
//! `WindowManager.addScreenRecordingCallback`), and the bands it carries for them
//! (`yw_engine::protection::{Band::Captured, Band::Recorded}`).
//!
//! They are warnings only (spec/15 §9.1): nothing is blocked, nothing is wiped, and no band does
//! not mean no capture — an `adb` screen capture, a recording before API 35 or a recording the
//! system does not attribute to the window is never reported. The secret and credential windows
//! are `FLAG_SECURE`, which keeps them out of a screenshot or recording whether or not a signal
//! came; the approval window is not (it holds no secret), so its content is in the capture.
//!
//! Inputs (each window's wire): `{"t":"s_capture"|"a_capture","win":W,"e":"shot"|"rec_on"|"rec_off"}`
//! — a screenshot was taken while the window was started (the band stays until the window
//! closes), or a recording now shows the window or no longer does (the band follows it).
//! Platform-neutral (no `unsafe`): the gate's Windows build tests it; Java's `CaptureRule` sends
//! the same words (`JvmTests.captureRule`).
#![forbid(unsafe_code)]

use yw_engine::protection::{Band, with_capture};

/// One capture signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal {
    /// A screenshot was taken (`shot`).
    Shot,
    /// A recording shows the window (`rec_on`) or no longer does (`rec_off`).
    Recording(bool),
}

impl Signal {
    /// The signal of the wire word, or `None`.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        match word {
            "shot" => Some(Self::Shot),
            "rec_on" => Some(Self::Recording(true)),
            "rec_off" => Some(Self::Recording(false)),
            _ => None,
        }
    }
}

/// What one window heard (module doc): a screenshot since it opened, a recording now.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Captures {
    captured: bool,
    recorded: bool,
}

impl Captures {
    /// Nothing heard (a window just opened).
    pub const NONE: Self = Self {
        captured: false,
        recorded: false,
    };

    /// Takes `signal`; whether the bands change.
    pub fn take(&mut self, signal: Signal) -> bool {
        let before = *self;
        match signal {
            Signal::Shot => self.captured = true,
            Signal::Recording(on) => self.recorded = on,
        }
        before != *self
    }

    /// `bands` with this window's capture bands at the end.
    #[must_use]
    pub fn bands(self, bands: Vec<Band>) -> Vec<Band> {
        with_capture(bands, self.captured, self.recorded)
    }
}

#[cfg(test)]
mod tests {
    use yw_engine::protection::Band;

    use super::{Captures, Signal};

    #[test]
    fn signals_and_their_bands() {
        assert_eq!(Signal::of_word("shot"), Some(Signal::Shot));
        assert_eq!(Signal::of_word("rec_on"), Some(Signal::Recording(true)));
        assert_eq!(Signal::of_word("rec_off"), Some(Signal::Recording(false)));
        for word in ["", "Shot", "rec", "rec_on ", "off"] {
            assert_eq!(Signal::of_word(word), None, "{word}");
        }
        let mut heard = Captures::NONE;
        assert!(!heard.take(Signal::Recording(false)));
        assert_eq!(heard.bands(vec![Band::TestBuild]), [Band::TestBuild]);
        assert!(heard.take(Signal::Recording(true)));
        assert!(!heard.take(Signal::Recording(true)));
        assert!(heard.take(Signal::Shot));
        assert!(!heard.take(Signal::Shot), "a second shot changes nothing");
        assert_eq!(
            heard.bands(vec![Band::TestBuild, Band::Captured]),
            [Band::TestBuild, Band::Captured, Band::Recorded]
        );
        assert!(heard.take(Signal::Recording(false)));
        // A screenshot's band stays until the window closes.
        assert_eq!(
            heard.bands(vec![Band::TestBuild]),
            [Band::TestBuild, Band::Captured]
        );
    }
}
