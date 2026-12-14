//! The device facts of this process and the warning bands they give (spec/15 §1.1, §8.2, §17;
//! 2026-11-25 A2-5). The decisions are yw-engine's `protection`; this module keeps the last facts
//! the Java side sent (the interim facts input, `crate::interim::facts`) and the build's
//! test-build constant.
//!
//! - [`TEST_BUILD`]: every build before the finished app's flip was a test build (spec/15 §17,
//!   §18 51; before 2026-11-26: before A5), so every screen showed the test-build band. A
//!   build-time constant, never a setting; only the commit that records §18 51's conditions closed
//!   (the independent A3–A7 security review with no open finding, the open emulator rows) changes
//!   it, together with the status line of spec/15 §17 (yw-android source check
//!   `the_test_build_constant_follows_the_spec_status_line` keeps the two together). 2026-12-13
//!   A7-9 turned it off before those conditions held; the A7-9 review the same day turned it back
//!   on (§18 129 (3)); since 2026-12-13 A7-10 (§18 129 (7)) that commit is A7's last step, A7-17
//!   (before, "the last A7-9 commit"). 2026-12-14 A7-17 (§18 136): `false` — §18 51's conditions
//!   are recorded closed (A7-15's rows, §18 134; A7-16's final security review with no open
//!   finding, §18 135). The weak-device, debugging and accessibility bands stay after it: they are
//!   about the phone, not the build; a debuggable APK and a `-DeviceTest` build keep the
//!   test-build band ([`test_band`], [`TEST_BAND`]).
//! - [`TEST_BAND`] (2026-12-13 A7-9 review, §18 129 (3)): what the bands and the fingerprint
//!   platform read — [`TEST_BUILD`], and every `-DeviceTest` lab build (`--cfg yw_device_test`,
//!   which holds the mock card and the fault points) whatever [`TEST_BUILD`] says, so a lab build
//!   never looks like the finished app and its emulator keeps the software Keystore key.
//! - [`test_band`] (2026-12-13 A7-10, §18 129 (7)): a debug APK packs the same `libyw.so` as the
//!   release one, so [`TEST_BAND`] alone would leave it without a band after the flip. The start
//!   input carries the installed APK's `FLAG_DEBUGGABLE` as Java read it ([`note_build`]; the
//!   first one of the process holds, `keep_first`; the boolean becomes the fact only through
//!   `fact_of`): the band shows for [`TEST_BAND`] or any build not known to be a release (no
//!   start input yet, too; `band_rule`), so an unknown build fails to the band. The fingerprint
//!   platform's software Keystore key reads [`TEST_BAND`] alone, never the build fact (2026-12-13
//!   A7-10 review: A7-10 had it also take a build known to be debuggable, `software_keys`, which
//!   after the flip would have let a debuggable APK on a real phone hold a software key; the
//!   emulator lab's fingerprint rows use `-DeviceTest` builds after the flip). Before A7-10 the
//!   band read [`TEST_BAND`] alone too (2026-12-13 A7-9 review).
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
use std::sync::atomic::{AtomicU8, Ordering};

use yw_core::lang::Lang;
use yw_engine::logging::{self, Field};
use yw_engine::protection::{self, Band, DeviceFacts, Surface};
use yw_engine::screen::model::Item;
use yw_engine::wire::{Input, Life, decode_input, encode_model};
use yw_json::{Number, Object, Value};

/// Every build before the A7-17 flip was a test build; the finished build is not (module doc).
pub const TEST_BUILD: bool = false;

/// The test-build band and the software Keystore key: [`TEST_BUILD`] or a `-DeviceTest` lab build
/// (module doc).
pub const TEST_BAND: bool = TEST_BUILD || cfg!(yw_device_test);

/// The build fact of this process (module doc): no start input yet.
const BUILD_UNKNOWN: u8 = 0;
/// The installed APK is not debuggable.
const BUILD_RELEASE: u8 = 1;
/// The installed APK is debuggable.
const BUILD_DEBUGGABLE: u8 = 2;

/// The build fact the first start input carried (module doc).
static BUILD: AtomicU8 = AtomicU8::new(BUILD_UNKNOWN);

/// Keeps the start input's build fact (module doc); the first one of the process holds, a later
/// one changes nothing.
pub fn note_build(debuggable: bool) {
    keep_first(&BUILD, fact_of(debuggable));
}

/// The build fact of the start input's `dbg` (module doc): the one place the boolean becomes the
/// fact (2026-12-13 A7-10 review: pinned by `device::tests` and the yw-android source check
/// `the_band_rule_reads_the_build_fact`).
const fn fact_of(debuggable: bool) -> u8 {
    if debuggable {
        BUILD_DEBUGGABLE
    } else {
        BUILD_RELEASE
    }
}

/// Stores `fact` in `cell` only while it holds no fact yet: the first one holds.
fn keep_first(cell: &AtomicU8, fact: u8) {
    let _ = cell.compare_exchange(BUILD_UNKNOWN, fact, Ordering::AcqRel, Ordering::Acquire);
}

/// The build fact's log word (`unknown`, `release` or `debuggable`).
#[must_use]
pub fn build_word() -> &'static str {
    word_of(BUILD.load(Ordering::Acquire))
}

/// The log word of a build fact (2026-12-13 A7-10 review: a pure fn, tested).
const fn word_of(build: u8) -> &'static str {
    match build {
        BUILD_RELEASE => "release",
        BUILD_DEBUGGABLE => "debuggable",
        _ => "unknown",
    }
}

/// Whether the screens show the test-build band (module doc): [`TEST_BAND`], or a build not known
/// to be a release.
#[must_use]
pub fn test_band() -> bool {
    band_rule(TEST_BAND, BUILD.load(Ordering::Acquire))
}

/// The band rule (module doc) for a given `test_band` constant, so its tests also see the
/// constant off (2026-12-13 A7-10 review; before, `band_for` read [`TEST_BAND`], which is on, so
/// no test could tell a debuggable fact from a release one).
const fn band_rule(test_band: bool, build: u8) -> bool {
    test_band || build != BUILD_RELEASE
}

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
    protection::bands(fresh.as_ref(), surface, test_band(), now_unix_ms)
}

#[cfg(test)]
mod tests {
    use yw_engine::protection::{Accessibility, Band, DeviceFacts, PatchDate, Surface};

    use yw_core::lang::Lang;

    use std::sync::atomic::{AtomicU8, Ordering};

    use super::{
        BUILD_DEBUGGABLE, BUILD_RELEASE, BUILD_UNKNOWN, MIN_SDK, Refusal, TEST_BAND, TEST_BUILD,
        band_rule, bands_with, current, fact_of, keep_first, supported, test_band, word_of,
    };

    /// 2026-11-25T00:00:00Z.
    const NOW: u64 = 1_795_564_800_000;

    /// spec/15 §17, §18 51, 136: the finished build is not a test build; only a `-DeviceTest` lab
    /// build keeps `TEST_BAND` (and a debuggable APK the band, through `test_band`). 2026-12-13
    /// A7-9 had flipped it under this name before its conditions held; the A7-9 review the same
    /// day turned it back (§18 129 (3), `builds_before_the_a7_9_flip_are_test_builds`); 2026-12-14
    /// A7-17 flipped it with §18 51's conditions recorded closed.
    #[test]
    fn the_finished_build_is_not_a_test_build() {
        const { assert!(!TEST_BUILD) };
        const { assert!(!TEST_BAND || cfg!(yw_device_test)) };
    }

    /// A `-DeviceTest` lab build always shows the band (2026-12-13 A7-9 review, §18 129 (3)).
    #[test]
    fn a_lab_build_always_shows_the_band() {
        const { assert!(TEST_BAND || !cfg!(yw_device_test)) };
    }

    /// 2026-12-13 A7-10 (spec/15 §18 129 (7)): the band shows for every build not known to be a
    /// release, with the constant on or off. Since the A7-10 review through `fact_of`, so a
    /// start input's `dbg: true` shows the band once the constant is off and `dbg: false` does
    /// not (before, the rule was tested on the raw facts only and an inverted mapping passed).
    #[test]
    fn a_debuggable_or_unknown_build_keeps_the_band() {
        assert_eq!(fact_of(true), BUILD_DEBUGGABLE);
        assert_eq!(fact_of(false), BUILD_RELEASE);
        for constant in [false, true] {
            assert!(band_rule(constant, BUILD_UNKNOWN));
            assert!(band_rule(constant, fact_of(true)));
            assert_eq!(band_rule(constant, fact_of(false)), constant);
            for build in 3..=u8::MAX {
                assert!(band_rule(constant, build), "{build}");
            }
        }
        assert!(test_band() || !TEST_BAND);
        assert_eq!(word_of(fact_of(true)), "debuggable");
        assert_eq!(word_of(fact_of(false)), "release");
        assert_eq!(word_of(BUILD_UNKNOWN), "unknown");
        assert_eq!(word_of(3), "unknown");
    }

    /// The first build fact of the process holds (2026-12-13 A7-10 review), on a cell of the
    /// test's own, never the process's.
    #[test]
    fn the_first_build_fact_holds() {
        for (first, later) in [(true, false), (false, true), (true, true), (false, false)] {
            let cell = AtomicU8::new(BUILD_UNKNOWN);
            keep_first(&cell, fact_of(first));
            keep_first(&cell, fact_of(later));
            assert_eq!(
                cell.load(Ordering::Acquire),
                fact_of(first),
                "{first} {later}"
            );
        }
    }

    /// `bands` with the test-build band first when this build shows it.
    fn with_test(bands: &[Band]) -> Vec<Band> {
        let mut all = Vec::new();
        if test_band() {
            all.push(Band::TestBuild);
        }
        all.extend_from_slice(bands);
        all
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
        let worst = with_test(&[
            Band::WeakDevice,
            Band::Debugging,
            Band::Accessibility(Accessibility::Unknown),
        ]);
        assert_eq!(bands_with(None, Surface::Secret, NOW), worst);
        assert_eq!(current(), None);
        let device = DeviceFacts {
            sdk: 36,
            patch: PatchDate::parse("2026-10-01"),
            adb: true,
            adb_wifi: false,
            a11y: Accessibility::NONE,
        };
        assert_eq!(bands_with(Some(device), Surface::Main, NOW), with_test(&[]));
        assert_eq!(
            bands_with(Some(device), Surface::Secret, NOW),
            with_test(&[Band::Debugging])
        );
        let off = DeviceFacts {
            adb: false,
            ..device
        };
        assert_eq!(bands_with(Some(off), Surface::Secret, NOW), with_test(&[]));
        assert_eq!(current(), Some(off));
        // Kept facts with debugging off never hide the band of an open that sent none.
        assert_eq!(bands_with(None, Surface::Secret, NOW), worst);
        assert_eq!(bands_with(None, Surface::Approval, NOW), worst);
        assert_eq!(
            bands_with(None, Surface::Main, NOW),
            with_test(&[Band::WeakDevice])
        );
        assert_eq!(current(), Some(off), "a worst-case open keeps the facts");
        // 2026-11-28 A5-1 (spec/15 §8.3): a service on names its app on the window surfaces.
        let reader = DeviceFacts {
            a11y: Accessibility::from_labels(1, &["Reader"]).unwrap(),
            ..off
        };
        assert_eq!(
            bands_with(Some(reader), Surface::Approval, NOW),
            with_test(&[Band::Accessibility(reader.a11y)])
        );
        assert_eq!(bands_with(Some(reader), Surface::Main, NOW), with_test(&[]));
    }
}
