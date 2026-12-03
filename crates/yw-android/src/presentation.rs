//! Whether an approval or secret window is shown whole (spec/15 §8.2, §2.4, §18 93; 2026-12-03
//! A3-13f, 주인 위임 결정(2026-12-03)). Another app's picture-in-picture window is an ordinary app
//! window: `setHideOverlayWindows` does not hide it and a touch beside it carries no obscured flag
//! (measured on API 37, A3-13e). From API 35 Java registers a trusted-presentation listener for
//! each approval and secret window (`WindowManager.registerTrustedPresentationListener`, thresholds
//! alpha 1, fraction rendered 1, 500 ms stable) and reports its answers as they change (`a_present`,
//! `s_present`: `on`, `off`, or `fail` when it could not register). This module keeps one window's
//! state:
//!
//! - a window opened with facts of API 35 or later — or with facts that did not parse (fail
//!   closed) — is [`Presentation::Waiting`] until its first `on`: covered;
//! - `on` shows it, `off` covers it again; `fail` covers it for the rest of its life (no listener
//!   is left that could say `on`);
//! - a window opened with facts below API 35 is [`Presentation::Unwatched`] and never covered by
//!   this module (no listener exists there; nothing changes below API 35, §18 92) — a report for it
//!   is ignored.
//!
//! A covered window is treated as an obscured one (the hosts): the overlay band, and for the
//! approval window no foreground (no arm, no approve, no region seen; `Activated` again only when
//! it is shown and in front, so the arm delay runs again). The system's own stability time is the
//! only debounce: a report is taken as it comes.
//!
//! Platform-neutral (no `unsafe`): the Windows gate tests it.
#![forbid(unsafe_code)]

use yw_engine::protection::DeviceFacts;

/// The first API level with the trusted-presentation listener (Android 15).
pub const WATCHED_FROM_SDK: u32 = 35;

/// One report of Java's listener (the wire word `e`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Report {
    /// The window is shown at the thresholds (`on`).
    On,
    /// It no longer is (`off`).
    Off,
    /// The listener could not be registered (`fail`).
    Fail,
}

impl Report {
    /// The report of a wire word; `None` for anything else.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        match word {
            "on" => Some(Self::On),
            "off" => Some(Self::Off),
            "fail" => Some(Self::Fail),
            _ => None,
        }
    }
}

/// One window's presentation (module doc).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presentation {
    /// Below API 35: no listener, never covered by this module.
    Unwatched,
    /// Watched, no `on` yet: covered.
    Waiting,
    /// The last report was `on`.
    Shown,
    /// The last report was `off`: covered.
    Hidden,
    /// The listener could not be registered: covered until the window closes.
    Failed,
}

impl Presentation {
    /// The state of a window opened with `facts` (the facts of its ready; `None`: they did not
    /// parse, so watched — fail closed).
    #[must_use]
    pub fn at_open(facts: Option<&DeviceFacts>) -> Self {
        match facts {
            Some(facts) if facts.sdk < WATCHED_FROM_SDK => Self::Unwatched,
            _ => Self::Waiting,
        }
    }

    /// Whether the window counts as covered (as by an obscuring window).
    #[must_use]
    pub const fn covered(self) -> bool {
        matches!(self, Self::Waiting | Self::Hidden | Self::Failed)
    }

    /// Takes `report`; whether [`Self::covered`] changed.
    pub fn report(&mut self, report: Report) -> bool {
        let before = self.covered();
        *self = match (*self, report) {
            (Self::Unwatched, _) => Self::Unwatched,
            (Self::Failed, _) | (_, Report::Fail) => Self::Failed,
            (_, Report::On) => Self::Shown,
            (_, Report::Off) => Self::Hidden,
        };
        before != self.covered()
    }
}

#[cfg(test)]
mod tests {
    use yw_engine::protection::{Accessibility, DeviceFacts, PatchDate};

    use super::{Presentation, Report, WATCHED_FROM_SDK};

    fn facts(sdk: u32) -> DeviceFacts {
        DeviceFacts {
            sdk,
            patch: PatchDate::parse("2026-10-01"),
            adb: false,
            adb_wifi: false,
            a11y: Accessibility::NONE,
        }
    }

    /// spec/15 §8.2, §18 93: watched from API 35 and when the facts did not parse; covered until
    /// the first `on`.
    #[test]
    fn a_window_is_covered_until_its_first_on() {
        assert_eq!(WATCHED_FROM_SDK, 35);
        assert_eq!(
            Presentation::at_open(Some(&facts(34))),
            Presentation::Unwatched
        );
        assert!(!Presentation::Unwatched.covered());
        for opened in [
            Presentation::at_open(Some(&facts(35))),
            Presentation::at_open(Some(&facts(37))),
            Presentation::at_open(None),
        ] {
            assert_eq!(opened, Presentation::Waiting);
            assert!(opened.covered(), "never reported: covered");
        }
        let mut state = Presentation::Waiting;
        assert!(state.report(Report::On), "shown");
        assert!(!state.covered());
        assert!(!state.report(Report::On), "the same again changes nothing");
        assert!(state.report(Report::Off), "covered again");
        assert_eq!(state, Presentation::Hidden);
        assert!(!state.report(Report::Off));
        assert!(state.report(Report::On));
        assert!(!state.covered());
    }

    /// A register failure covers the window for good; below API 35 nothing changes.
    #[test]
    fn a_failure_covers_for_good_and_below_35_nothing_changes() {
        let mut state = Presentation::Waiting;
        assert!(!state.report(Report::Fail), "covered already");
        assert_eq!(state, Presentation::Failed);
        assert!(!state.report(Report::On), "no later on shows it");
        assert!(state.covered());
        let mut shown = Presentation::Shown;
        assert!(shown.report(Report::Fail));
        assert!(shown.covered());
        let mut below = Presentation::Unwatched;
        for report in [Report::Off, Report::Fail, Report::On] {
            assert!(!below.report(report));
            assert_eq!(below, Presentation::Unwatched);
        }
    }

    #[test]
    fn the_wire_words() {
        assert_eq!(Report::of_word("on"), Some(Report::On));
        assert_eq!(Report::of_word("off"), Some(Report::Off));
        assert_eq!(Report::of_word("fail"), Some(Report::Fail));
        for other in ["", "On", "true", "1", "on "] {
            assert_eq!(Report::of_word(other), None);
        }
    }
}
