//! The approval window's wire half on the gate's Windows build (2026-11-28 A3-8): the facts
//! Java's approval window sends and the frames it reads, byte for byte (Java's `ApprovalWire`,
//! A3-10, pins the same bytes in its JVM tests).

use yw_engine::protection::{Accessibility, DeviceFacts, PatchDate};

use super::{
    Fact, Metrics, ModelParts, bar_frame, chars_frame, close_frame, close_win_frame, decode,
    ink_words, is_approval_fact, items_value, keep_frame, model_frame, open_frame,
};
use crate::approval_host::layout::{Fonts, Ink, Item, Role};
use crate::approval_input::{Key, Life, Rect, Sample, Stamp, Touch, raw};
use crate::capture::Signal;
use crate::presentation::Report;

const METRICS: Metrics = Metrics {
    width: 1_080,
    height: 2_200,
    density: 2_625,
    font: 1_000,
    mono: 26,
};

#[test]
#[expect(clippy::too_many_lines, reason = "one case per fact kind")]
fn the_java_facts() {
    assert_eq!(
        decode(br#"{"t":"a_ready","shown":3,"win":2,"w":1080,"h":2200,"dens":2625,"font":1000,"mono":26,"sdk":35,"patch":"2026-10-01","adb":false,"adbw":false,"a11yn":0,"a11y":[]}"#),
        Some(Fact::Ready {
            shown: 3,
            win: 2,
            metrics: METRICS,
            facts: Some(DeviceFacts {
                sdk: 35,
                patch: PatchDate::parse("2026-10-01"),
                adb: false,
                adb_wifi: false,
                a11y: Accessibility::NONE,
            }),
        })
    );
    // 2026-11-28 A5-1: the facts again, with a service on (spec/15 §8.3).
    assert_eq!(
        decode(br#"{"t":"a_facts","win":2,"sdk":35,"patch":"2026-10-01","adb":true,"adbw":false,"a11yn":1,"a11y":["Reader"]}"#),
        Some(Fact::Facts {
            win: 2,
            facts: Some(DeviceFacts {
                sdk: 35,
                patch: PatchDate::parse("2026-10-01"),
                adb: true,
                adb_wifi: false,
                a11y: Accessibility::from_labels(1, &["Reader"]).unwrap(),
            }),
        })
    );
    assert_eq!(
        decode(br#"{"t":"a_facts","win":2,"sdk":35,"patch":"2026-10-01","adb":true}"#),
        None
    );
    // Facts that do not parse leave the worst case; the ready is still taken.
    assert!(matches!(
        decode(br#"{"t":"a_ready","shown":3,"win":2,"w":1080,"h":2200,"dens":2625,"font":1000,"mono":26,"sdk":"x","patch":"","adb":true,"adbw":false,"a11yn":0,"a11y":[]}"#),
        Some(Fact::Ready { facts: None, .. })
    ));
    assert_eq!(
        decode(br#"{"t":"a_metrics","win":2,"w":1080,"h":2200,"dens":2625,"font":1000,"mono":26}"#),
        Some(Fact::Metrics {
            win: 2,
            metrics: METRICS
        })
    );
    assert_eq!(
        decode(br#"{"t":"a_widths","win":2,"req":1,"h":40,"w":[10,0,22]}"#),
        Some(Fact::Widths {
            win: 2,
            req: 1,
            height: 40,
            widths: vec![10, 0, 22],
        })
    );
    assert_eq!(
        decode(br#"{"t":"a_touch","win":2,"rev":4,"generic":false,"a":0,"p":1,"s":[[10,-3,1000],[12,20,1004]],"down":1000,"sent":1005,"scroll":30,"flags":2,"src":4098,"tool":1,"focus":true}"#),
        Some(Fact::Touch {
            win: 2,
            touch: Touch {
                rev: 4,
                generic: false,
                action: raw::ACTION_DOWN,
                pointers: 1,
                samples: vec![
                    Sample {
                        x: 10,
                        y: -3,
                        event_ms: 1_000,
                    },
                    Sample {
                        x: 12,
                        y: 20,
                        event_ms: 1_004,
                    },
                ],
                down_ms: 1_000,
                sent_ms: 1_005,
                scroll: 30,
                flags: raw::FLAG_WINDOW_IS_PARTIALLY_OBSCURED,
                source: raw::SOURCE_TOUCHSCREEN,
                tool: raw::TOOL_TYPE_FINGER,
                focus: true,
            },
        })
    );
    assert_eq!(
        decode(br#"{"t":"a_key","win":2,"code":4,"down":true,"rep":0,"at":900,"sent":905}"#),
        Some(Fact::Key {
            win: 2,
            key: Key {
                code: raw::KEYCODE_BACK,
                down: true,
                repeat: 0,
                stamp: Stamp {
                    event_ms: 900,
                    sent_ms: 905,
                },
            },
        })
    );
    for (word, life) in [
        ("resume", Life::Resumed),
        ("pause", Life::Paused),
        ("focus", Life::FocusGained),
        ("blur", Life::FocusLost),
    ] {
        let input = format!(r#"{{"t":"a_life","win":2,"e":"{word}"}}"#);
        assert_eq!(decode(input.as_bytes()), Some(Fact::Life { win: 2, life }));
    }
    assert_eq!(
        decode(br#"{"t":"a_tick","win":2,"at":1000,"sent":1001}"#),
        Some(Fact::Tick {
            win: 2,
            stamp: Stamp {
                event_ms: 1_000,
                sent_ms: 1_001,
            },
        })
    );
    assert_eq!(
        decode(br#"{"t":"a_scroll","win":2,"rev":4,"y":120}"#),
        Some(Fact::Scroll {
            win: 2,
            rev: 4,
            y: 120
        })
    );
    assert_eq!(
        decode(br#"{"t":"a_back","win":2}"#),
        Some(Fact::Back { win: 2 })
    );
    assert_eq!(
        decode(br#"{"t":"a_gone","shown":3,"win":2}"#),
        Some(Fact::Gone { shown: 3, win: 2 })
    );
    // 2026-12-03 A3-13f (spec/15 §8.2, §18 93): the trusted-presentation listener's reports.
    for (word, report) in [
        ("on", Report::On),
        ("off", Report::Off),
        ("fail", Report::Fail),
    ] {
        let input = format!(r#"{{"t":"a_present","win":2,"e":"{word}"}}"#);
        assert_eq!(
            decode(input.as_bytes()),
            Some(Fact::Present { win: 2, report })
        );
        assert!(!decode(input.as_bytes()).is_some_and(|fact| fact.is_user_input()));
    }
    // 2026-12-04 A5-6 (spec/15 §9.1): the capture signals; none is the user's own.
    for (word, signal) in [
        ("shot", Signal::Shot),
        ("rec_on", Signal::Recording(true)),
        ("rec_off", Signal::Recording(false)),
    ] {
        let input = format!(r#"{{"t":"a_capture","win":2,"e":"{word}"}}"#);
        assert_eq!(
            decode(input.as_bytes()),
            Some(Fact::Capture { win: 2, signal })
        );
        assert!(!decode(input.as_bytes()).is_some_and(|fact| fact.is_user_input()));
    }
    for bad in [
        &br#"{"t":"a_capture","win":2,"e":"rec"}"#[..],
        br#"{"t":"a_capture","win":2}"#,
        br#"{"t":"a_capture","win":0,"e":"shot"}"#,
        br#"{"t":"a_capture","win":2,"e":"shot","x":1}"#,
    ] {
        assert_eq!(decode(bad), None);
    }
    // Only a touch, a key and Back are the user's own.
    assert!(decode(br#"{"t":"a_back","win":2}"#).is_some_and(|fact| fact.is_user_input()));
    assert!(
        !decode(br#"{"t":"a_tick","win":2,"at":1000,"sent":1001}"#)
            .is_some_and(|fact| fact.is_user_input())
    );
}

#[test]
fn touch_requires_the_dispatch_path() {
    let frame = r#"{"t":"a_touch","win":2,"rev":4,"generic":true,"a":2,"p":1,"s":[[1,2,3]],"down":1,"sent":3,"scroll":0,"flags":0,"src":16777232,"tool":0,"focus":true}"#;
    assert!(matches!(
        decode(frame.as_bytes()),
        Some(Fact::Touch {
            touch: Touch { generic: true, .. },
            ..
        })
    ));
    for bad in ["", r#""generic":1,"#, r#""generic":true,"extra":0,"#] {
        assert_eq!(
            decode(frame.replace(r#""generic":true,"#, bad).as_bytes()),
            None
        );
    }
}

#[test]
fn everything_else_is_refused() {
    for bad in [
        // A member too few or too many, a value out of range or of another type.
        &br#"{"t":"a_ready","shown":3,"win":2,"w":1080,"h":2200,"dens":2625,"font":1000,"mono":26}"#[..],
        br#"{"t":"a_ready","shown":3,"win":0,"w":1080,"h":2200,"dens":2625,"font":1000,"mono":26,"sdk":35,"patch":"","adb":false,"adbw":false,"a11yn":0,"a11y":[]}"#,
        br#"{"t":"a_ready","shown":3,"win":8388608,"w":1080,"h":2200,"dens":2625,"font":1000,"mono":26,"sdk":35,"patch":"","adb":false,"adbw":false,"a11yn":0,"a11y":[]}"#,
        br#"{"t":"a_ready","shown":3,"win":2,"w":0,"h":2200,"dens":2625,"font":1000,"mono":26,"sdk":35,"patch":"","adb":false,"adbw":false,"a11yn":0,"a11y":[]}"#,
        br#"{"t":"a_ready","shown":3,"win":2,"w":1080,"h":2200,"dens":99,"font":1000,"mono":26,"sdk":35,"patch":"","adb":false,"adbw":false,"a11yn":0,"a11y":[]}"#,
        br#"{"t":"a_ready","shown":3,"win":2,"w":1080,"h":2200,"dens":2625,"font":10001,"mono":26,"sdk":35,"patch":"","adb":false,"adbw":false,"a11yn":0,"a11y":[]}"#,
        br#"{"t":"a_ready","shown":3,"win":2,"w":1080,"h":2200,"dens":2625,"font":1000,"mono":0,"sdk":35,"patch":"","adb":false,"adbw":false,"a11yn":0,"a11y":[]}"#,
        br#"{"t":"a_ready","shown":-3,"win":2,"w":1080,"h":2200,"dens":2625,"font":1000,"mono":26,"sdk":35,"patch":"","adb":false,"adbw":false,"a11yn":0,"a11y":[]}"#,
        br#"{"t":"a_metrics","win":2,"w":1080,"h":100001,"dens":2625,"font":1000,"mono":26}"#,
        br#"{"t":"a_widths","win":2,"req":0,"h":40,"w":[10]}"#,
        br#"{"t":"a_widths","win":2,"req":1,"h":0,"w":[10]}"#,
        br#"{"t":"a_widths","win":2,"req":1,"h":40,"w":[-1]}"#,
        br#"{"t":"a_widths","win":2,"req":1,"h":40,"w":[4097]}"#,
        br#"{"t":"a_widths","win":2,"req":1,"h":40,"w":[1.5]}"#,
        br#"{"t":"a_touch","win":2,"rev":4,"generic":false,"a":256,"p":1,"s":[],"down":1,"sent":1,"scroll":0,"flags":0,"src":4098,"tool":1,"focus":true}"#,
        br#"{"t":"a_touch","win":2,"rev":4,"generic":false,"a":0,"p":256,"s":[],"down":1,"sent":1,"scroll":0,"flags":0,"src":4098,"tool":1,"focus":true}"#,
        br#"{"t":"a_touch","win":2,"rev":4,"generic":false,"a":0,"p":1,"s":[[1,2]],"down":1,"sent":1,"scroll":0,"flags":0,"src":4098,"tool":1,"focus":true}"#,
        br#"{"t":"a_touch","win":2,"rev":4,"generic":false,"a":0,"p":1,"s":[[1,2,-1]],"down":1,"sent":1,"scroll":0,"flags":0,"src":4098,"tool":1,"focus":true}"#,
        br#"{"t":"a_touch","win":2,"rev":4,"generic":false,"a":0,"p":1,"s":[[1,2,3]],"down":1,"sent":1,"scroll":-1,"flags":0,"src":4098,"tool":1,"focus":true}"#,
        br#"{"t":"a_touch","win":2,"rev":4,"generic":false,"a":0,"p":1,"s":[[1,2,3]],"down":1,"sent":1,"scroll":0,"flags":0,"src":4098,"tool":256,"focus":true}"#,
        br#"{"t":"a_touch","win":2,"rev":4,"generic":false,"a":0,"p":1,"s":[[1,2,3]],"down":1,"sent":1,"scroll":0,"flags":0,"src":4098,"tool":1,"focus":1}"#,
        br#"{"t":"a_key","win":2,"code":4,"down":true,"rep":0,"at":900}"#,
        br#"{"t":"a_life","win":2,"e":"stop"}"#,
        br#"{"t":"a_tick","win":2,"at":1000}"#,
        br#"{"t":"a_scroll","win":2,"rev":4,"y":-1}"#,
        br#"{"t":"a_back","win":2,"x":1}"#,
        br#"{"t":"a_gone","win":2}"#,
        br#"{"t":"a_present","win":2,"e":"yes"}"#,
        br#"{"t":"a_present","win":2,"e":true}"#,
        br#"{"t":"a_present","win":2}"#,
        br#"{"t":"a_present","win":2,"e":"on","x":1}"#,
        br#"{"t":"a_present","win":0,"e":"on"}"#,
        br#"{"t":"a_approve","win":2}"#,
        br#"{"t":"s_back","win":2}"#,
        br#" {"t":"a_back","win":2}"#,
        b"",
    ] {
        assert_eq!(decode(bad), None, "{}", String::from_utf8_lossy(bad));
    }
    assert!(is_approval_fact(br#"{"t":"a_other"}"#));
    assert!(!is_approval_fact(br#"{"t":"s_back"}"#));
    assert!(!is_approval_fact(br#"{"t":"press"}"#));
    // Past the samples' bound and the size bound.
    let mut many =
        String::from(r#"{"t":"a_touch","win":2,"rev":4,"generic":false,"a":2,"p":1,"s":["#);
    for index in 0..65 {
        if index > 0 {
            many.push(',');
        }
        many.push_str("[1,2,3]");
    }
    many.push_str(r#"],"down":1,"sent":3,"scroll":0,"flags":0,"src":4098,"tool":1,"focus":true}"#);
    assert_eq!(decode(many.as_bytes()), None);
    let mut long = br#"{"t":"a_back","win":2,"x":""#.to_vec();
    long.resize(super::FACT_MAX, b'a');
    long.extend_from_slice(b"\"}");
    assert_eq!(decode(&long), None);
    let widths = vec!["1"; super::ASK_MAX + 1].join(",");
    let input = format!(r#"{{"t":"a_widths","win":2,"req":1,"h":40,"w":[{widths}]}}"#);
    assert_eq!(decode(input.as_bytes()), None);
}

#[test]
fn the_frames() {
    assert_eq!(open_frame(7), br#"{"t":"a_open","shown":7}"#);
    assert_eq!(close_frame(7), br#"{"t":"a_close","shown":7}"#);
    assert_eq!(close_win_frame(2), br#"{"t":"a_close_win","win":2}"#);
    assert_eq!(
        keep_frame(&[(7, 2), (8, 0)]),
        br#"{"t":"a_keep","wins":[{"shown":7,"win":2},{"shown":8,"win":0}]}"#
    );
    assert_eq!(keep_frame(&[]), br#"{"t":"a_keep","wins":[]}"#);
    assert_eq!(
        chars_frame(2, 5, Role::MonoSmall, &['0', '가', '"']),
        r#"{"t":"a_chars","win":2,"req":5,"role":"mono_small","chars":"0가\""}"#.as_bytes()
    );
    let mut fonts = Fonts::new();
    fonts.insert(Role::Body, 40, &['a', 'b'], &[10, 11]);
    let items = items_value(&[
        Item::Text {
            x: 4,
            y: -2,
            role: Role::Body,
            ink: Ink::Text,
            text: "ab".to_owned(),
            marks: vec![(0, 1, Ink::Escape)],
        },
        Item::Shape {
            rect: Rect::new(0, 1, 2, 3),
            fill: Ink::Card,
            line: Ink::CardBorder,
            radius: 5,
        },
    ]);
    let empty = items_value(&[]);
    assert_eq!(
        model_frame(&ModelParts {
            win: 2,
            rev: 3,
            fonts: &fonts,
            top: &empty,
            viewport: Rect::new(0, 10, 1080, 900),
            content_height: 1_500,
            items: &items,
            bar: &empty,
            reject: Some(Rect::new(20, 1800, 520, 1900)),
        }),
        br#"{"t":"a_model","win":2,"rev":3,"fonts":[{"r":"body","h":40,"cp":[97,98],"w":[10,11]}],"top":[],"view":[0,10,1080,900],"content":1500,"items":[{"k":"text","x":4,"y":-2,"r":"body","c":"text","s":"ab","m":[[0,1,"escape"]]},{"k":"box","b":[0,1,2,3],"f":"card","l":"card_border","rad":5}],"bar":[],"reject":[20,1800,520,1900],"focus":"reject"}"#
    );
    // 2026-12-04 A5-6: no `거부` drawn, no node (all zero).
    let blank = model_frame(&ModelParts {
        win: 2,
        rev: 4,
        fonts: &fonts,
        top: &empty,
        viewport: Rect::new(0, 0, 1080, 0),
        content_height: 0,
        items: &empty,
        bar: &empty,
        reject: None,
    });
    assert!(
        String::from_utf8(blank)
            .unwrap()
            .ends_with(r#""bar":[],"reject":[0,0,0,0],"focus":"reject"}"#)
    );
    assert_eq!(
        bar_frame(2, 3, &empty),
        br#"{"t":"a_bar","win":2,"rev":3,"bar":[]}"#
    );
    // The words Java maps (roles and inks).
    let roles: Vec<&str> = Role::ALL.iter().map(|role| role.word()).collect();
    assert_eq!(
        roles,
        [
            "title",
            "subtitle",
            "body",
            "bold",
            "caption",
            "mono",
            "mono_small"
        ]
    );
    let inks = ink_words();
    let mut unique = inks.to_vec();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), inks.len(), "every ink its own word");
}
