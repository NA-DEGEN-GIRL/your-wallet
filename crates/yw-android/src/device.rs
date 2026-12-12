//! The device facts of this process and the warning bands they give (spec/15 §1.1, §8.2, §17;
//! 2026-11-25 A2-5). The decisions are yw-engine's `protection`; this module keeps the last facts
//! the Java side sent (the interim facts input, `crate::interim::facts`) and the build's
//! test-build constant.
//!
//! - [`TEST_BUILD`]: every build before A7-9 was a test build (spec/15 §17, §18 51; before
//!   2026-11-26: before A5), so every screen showed the test-build band. A build-time constant,
//!   never a setting; only A7-9 changed it, together with the status line of spec/15 §17
//!   (2026-12-13 A7-9: `false`; yw-android source check
//!   `the_test_build_constant_follows_the_spec_status_line` keeps the two together). The
//!   weak-device, debugging and accessibility bands stay: they are about the phone, not the build.
//! - [`MIN_SDK`] and [`supported`] (2026-12-13 A7-9, spec/15 §1, §18 92, 주인 위임 결정
//!   (2026-11-26) of 2026-12-11): the app runs only on the API level it was tested on. The pinned
//!   SDK has no platform 37, so the APK's `minSdk` is its `targetSdk` (36) and the shell refuses at
//!   start below API 37: no facts, facts that did not parse or a lower level open no wallet file
//!   and start no worker, and the one screen says why ([`Refusal`]). Fail closed: an unknown level
//!   is refused.
//! - [`bands_with`]: the bands of a surface from the facts that came with this open, never from
//!   facts kept from before (2026-11-25 A2-5 review, A2 plan critic 25: `adb_enabled` and
//!   `adb_wifi_enabled` change while the app runs, so a secret or approval screen that forgot to
//!   send them must not show stale ones; before, `bands(surface, now)` read the newest facts of the
//!   process, from any time). No facts with the open (`None`: none sent, or a facts input that did
//!   not parse) is the worst case (`protection::bands`).
//! - Facts that came are also kept ([`current`], for what does not change while the process runs,
//!   such as the tier of the settings screen, A7); the first ones write one log line with the
//!   tier, the API level and whether the patch is old (no patch date, no setting).
//!
//! Platform-neutral (no `unsafe`): the Windows gate tests it.
#![forbid(unsafe_code)]

use std::sync::Mutex;

use yw_core::lang::Lang;
use yw_engine::logging::{self, Field};
use yw_engine::protection::{self, Band, DeviceFacts, Surface};
use yw_engine::screen::model::Item;
use yw_engine::wire::{Input, Life, decode_input, encode_model};
use yw_json::{Number, Object, Value};

/// Every build before A7-9 was a test build; the finished build is not (module doc).
pub const TEST_BUILD: bool = false;

/// The lowest API level the app runs on (module doc): Android 17, the one level it was tested on
/// (spec/15 §18 91 (1), 92).
pub const MIN_SDK: u32 = 37;

/// Whether the app may open the wallet on a device with these facts (module doc): only a level of
/// at least [`MIN_SDK`]; no facts is refused.
#[must_use]
pub fn supported(facts: Option<&DeviceFacts>) -> bool {
    facts.is_some_and(|facts| facts.sdk >= MIN_SDK)
}

/// The refusal screen of an unsupported device (module doc): one text in the app language, and
/// the `shown` answer of every `front` (Java hides the main screen from `back` until the `shown`
/// of its next `front`, spec/15 §5.4, so without it the text would be gone after the first trip to
/// the background). Every other input is dropped.
#[derive(Debug)]
pub struct Refusal {
    lang: Lang,
    fronts: u64,
}

impl Refusal {
    /// The refusal in `lang`.
    #[must_use]
    pub const fn new(lang: Lang) -> Self {
        Self { lang, fronts: 0 }
    }

    /// The screen model (revision 1, no control).
    #[must_use]
    pub fn model(&self) -> Vec<u8> {
        let items = [Item::Text(
            protection::text::UNSUPPORTED_ANDROID
                .get(self.lang)
                .to_owned(),
        )];
        encode_model(1, &items, self.lang)
    }

    /// The frames an input makes: the model and `shown` for a `front`, nothing for anything else.
    pub fn input(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        if !matches!(decode_input(bytes), Ok(Input::Life(Life::Front))) {
            return Vec::new();
        }
        self.fronts = self.fronts.saturating_add(1);
        let shown = Object::from_pairs(vec![
            ("t".to_owned(), Value::String("shown".to_owned())),
            ("n".to_owned(), Value::Number(Number::from_u64(self.fronts))),
        ])
        .map_or(Value::Null, Value::Object);
        vec![self.model(), yw_json::to_vec(&shown)]
    }
}

/// The newest facts.
static FACTS: Mutex<Option<DeviceFacts>> = Mutex::new(None);

/// Keeps `facts` as the newest; the first one is logged (module doc).
fn record(facts: DeviceFacts, now_unix_ms: u64) {
    let first = match FACTS.lock() {
        Ok(mut kept) => kept.replace(facts).is_none(),
        Err(_) => return,
    };
    if first {
        log_facts(&facts, now_unix_ms);
    }
}

fn log_facts(facts: &DeviceFacts, now_unix_ms: u64) {
    let yes_no = |yes: bool| Field::Word(if yes { "yes" } else { "no" });
    logging::info(
        "app",
        "device.facts",
        &[
            ("tier", Field::Word(facts.tier().word())),
            ("sdk", Field::Num(u64::from(facts.sdk))),
            ("old_patch", yes_no(facts.patch_is_old(now_unix_ms))),
        ],
    );
}

/// The facts line at the start (2026-12-13 A7-9): Java sends the facts before the start input,
/// whose log file is installed after them, so the first line of [`record`] went nowhere.
pub fn log_at_start(now_unix_ms: u64) {
    if let Some(facts) = current() {
        log_facts(&facts, now_unix_ms);
    }
}

/// The newest facts, if any were sent (a poisoned lock reads as none). Never for the bands: the
/// debugging settings in them may be stale (module doc).
#[must_use]
pub fn current() -> Option<DeviceFacts> {
    FACTS.lock().ok().and_then(|kept| *kept)
}

/// The bands of `surface` now, from `fresh`, the facts the shell read for this open (kept too, as
/// the newest); `None` is the worst case (module doc).
#[must_use]
pub fn bands_with(fresh: Option<DeviceFacts>, surface: Surface, now_unix_ms: u64) -> Vec<Band> {
    if let Some(facts) = fresh {
        record(facts, now_unix_ms);
    }
    protection::bands(fresh.as_ref(), surface, TEST_BUILD, now_unix_ms)
}

#[cfg(test)]
mod tests {
    use yw_engine::protection::{Accessibility, Band, DeviceFacts, PatchDate, Surface};

    use yw_core::lang::Lang;

    use super::{MIN_SDK, Refusal, TEST_BUILD, bands_with, current, supported};

    /// 2026-11-25T00:00:00Z.
    const NOW: u64 = 1_795_564_800_000;

    /// spec/15 §17: every build before A7-9 showed the test-build band; A7-9 turned it off
    /// (2026-12-13; before, `builds_before_a7_9_are_test_builds` held it on).
    #[test]
    fn the_finished_build_is_not_a_test_build() {
        const { assert!(!TEST_BUILD) };
    }

    /// 2026-12-13 A7-9 (spec/15 §18 92): only API 37 and above; no facts is refused.
    #[test]
    fn only_the_tested_level_is_supported() {
        let at = |sdk| DeviceFacts {
            sdk,
            patch: PatchDate::parse("2026-10-01"),
            adb: false,
            adb_wifi: false,
            a11y: Accessibility::NONE,
        };
        assert_eq!(MIN_SDK, 37);
        assert!(!supported(None));
        for sdk in [0, 29, 31, 34, 35, 36] {
            assert!(!supported(Some(&at(sdk))), "{sdk}");
        }
        for sdk in [37, 38, 40] {
            assert!(supported(Some(&at(sdk))), "{sdk}");
        }
    }

    /// The refusal screen: one text, `shown` for each `front` and nothing for other inputs.
    #[test]
    fn the_refusal_answers_only_the_front() {
        let mut refusal = Refusal::new(Lang::En);
        let model = String::from_utf8(refusal.model()).unwrap();
        assert!(
            model.starts_with(r#"{"t":"model","rev":1,"items":["#),
            "{model}"
        );
        assert!(model.contains("Android 17"), "{model}");
        assert!(!model.contains("slot"), "no control: {model}");
        let none: [&[u8]; 4] = [
            br#"{"t":"life","e":"back"}"#,
            br#"{"t":"tick"}"#,
            br#"{"t":"press","rev":1,"slot":0}"#,
            b"not json",
        ];
        for input in none {
            assert!(refusal.input(input).is_empty());
        }
        for n in 1..=2 {
            let frames = refusal.input(br#"{"t":"life","e":"front"}"#);
            assert_eq!(frames.len(), 2);
            assert_eq!(frames[0], refusal.model());
            assert_eq!(
                String::from_utf8(frames[1].clone()).unwrap(),
                format!(r#"{{"t":"shown","n":{n}}}"#)
            );
        }
        let korean = String::from_utf8(Refusal::new(Lang::Ko).model()).unwrap();
        assert!(korean.contains("Android 17"), "{korean}");
    }

    /// The facts of the open decide; without them the worst case, even after facts were kept
    /// (2026-11-25 A2-5 review). The only test that records, so the order inside it is the order
    /// of the process.
    #[test]
    fn only_the_facts_of_the_open_decide() {
        assert_eq!(current(), None);
        let worst = [
            Band::WeakDevice,
            Band::Debugging,
            Band::Accessibility(Accessibility::Unknown),
        ];
        assert_eq!(bands_with(None, Surface::Secret, NOW), worst);
        assert_eq!(current(), None);
        let device = DeviceFacts {
            sdk: 36,
            patch: PatchDate::parse("2026-10-01"),
            adb: true,
            adb_wifi: false,
            a11y: Accessibility::NONE,
        };
        assert_eq!(bands_with(Some(device), Surface::Main, NOW), []);
        assert_eq!(
            bands_with(Some(device), Surface::Secret, NOW),
            [Band::Debugging]
        );
        let off = DeviceFacts {
            adb: false,
            ..device
        };
        assert_eq!(bands_with(Some(off), Surface::Secret, NOW), []);
        assert_eq!(current(), Some(off));
        // Kept facts with debugging off never hide the band of an open that sent none.
        assert_eq!(bands_with(None, Surface::Secret, NOW), worst);
        assert_eq!(bands_with(None, Surface::Approval, NOW), worst);
        assert_eq!(bands_with(None, Surface::Main, NOW), [Band::WeakDevice]);
        assert_eq!(current(), Some(off), "a worst-case open keeps the facts");
        // 2026-11-28 A5-1 (spec/15 §8.3): a service on names its app on the window surfaces.
        let reader = DeviceFacts {
            a11y: Accessibility::from_labels(1, &["Reader"]).unwrap(),
            ..off
        };
        assert_eq!(
            bands_with(Some(reader), Surface::Approval, NOW),
            [Band::Accessibility(reader.a11y)]
        );
        assert_eq!(bands_with(Some(reader), Surface::Main, NOW), []);
    }
}
