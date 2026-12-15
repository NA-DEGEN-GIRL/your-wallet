//! Table tests of the Android approval input map (spec/15 §8.6; 2026-11-28 A3-9): one test per
//! row of the §8.6 table and per time rule. The engine-driven scenarios and the fuzz-lite target
//! are `tests/fuzz_lite_approval_touch.rs`.

use super::raw::*;
use super::*;

const WIN: ShownId = ShownId(7);
const T: u64 = 100_000;
const ARMED: Option<u64> = Some(T - 5_000);
const VIEW_REV: u64 = 5;

const APPROVE: (i32, i32) = (750, 1_700);
const REJECT: (i32, i32) = (250, 1_700);
const RETRY: (i32, i32) = (250, 1_850);
const AI_RETRY: (i32, i32) = (750, 1_850);
const NOWHERE: (i32, i32) = (500, 1_550);
/// Window points of content zones at scroll 0.
const ACK: (i32, i32) = (500, 150);
const RAW: (i32, i32) = (500, 350);
const ACCOUNT0: (i32, i32) = (500, 550);
const ACCOUNT1: (i32, i32) = (500, 650);
const AI_BODY: (i32, i32) = (500, 850);
const CONTENT: (i32, i32) = (500, 1_200);

const PRESSED: ApprovalSignal = ApprovalSignal::Event(InteractionEvent::PointerPressed {
    inside: true,
    click_through: false,
    physical_down: true,
});
const RELEASED: ApprovalSignal = ApprovalSignal::Event(InteractionEvent::PointerReleased {
    physical_down: false,
});
const OTHER: ApprovalSignal = ApprovalSignal::Event(InteractionEvent::OtherPress);
const LOST: ApprovalSignal = ApprovalSignal::Event(InteractionEvent::CaptureLost);
const MOVED_OUT: ApprovalSignal =
    ApprovalSignal::Event(InteractionEvent::PointerMoved { inside: false });
const REJECTED: ApprovalSignal = ApprovalSignal::Event(InteractionEvent::RejectActivated);
const TICK: ApprovalSignal = ApprovalSignal::Event(InteractionEvent::Tick);

fn window(rect: Rect, hit: Hit) -> Zone {
    Zone {
        rect,
        frame: Frame::Window,
        hit,
    }
}

fn content(rect: Rect, hit: Hit) -> Zone {
    Zone {
        rect,
        frame: Frame::Content,
        hit,
    }
}

fn map(high: bool) -> HitMap {
    HitMap {
        rev: 1,
        view_rev: VIEW_REV,
        high,
        viewport: Rect::new(0, 0, 1_000, 1_500),
        content_height: 3_000,
        zones: vec![
            window(Rect::new(0, 1_600, 500, 1_800), Hit::Reject),
            window(Rect::new(500, 1_600, 1_000, 1_800), Hit::Approve),
            window(Rect::new(0, 1_800, 500, 1_900), Hit::Retry),
            window(Rect::new(500, 1_800, 1_000, 1_900), Hit::AiRetry),
            content(Rect::new(0, 100, 1_000, 200), Hit::Ack),
            content(Rect::new(0, 300, 1_000, 400), Hit::Raw),
            content(Rect::new(0, 500, 1_000, 600), Hit::Account(0)),
            content(Rect::new(0, 600, 1_000, 700), Hit::Account(1)),
            content(Rect::new(0, 800, 1_000, 900), Hit::AiBody),
        ],
        regions: vec![
            vec![Rect::new(0, 0, 1_000, 100)],
            vec![
                Rect::new(0, 1_000, 1_000, 1_100),
                Rect::new(0, 2_000, 1_000, 2_100),
            ],
        ],
    }
}

/// A window with the map, resumed and focused.
fn ready(high: bool) -> ApprovalTouch {
    let mut touch = ApprovalTouch::new(WIN);
    assert!(touch.set_map(map(high)).is_empty());
    assert!(touch.life(Life::Resumed).is_empty());
    assert_eq!(
        signals(&touch.life(Life::FocusGained)),
        [ApprovalSignal::Activated]
    );
    touch
}

/// A one-sample finger touch at `at` (also its down time and its sending).
fn finger(action: i32, (x, y): (i32, i32), at: u64) -> Touch {
    Touch {
        rev: 1,
        generic: false,
        action,
        pointers: 1,
        samples: vec![Sample { x, y, event_ms: at }],
        down_ms: at,
        sent_ms: at,
        scroll: 0,
        flags: 0,
        source: SOURCE_TOUCHSCREEN,
        tool: TOOL_TYPE_FINGER,
        focus: true,
    }
}

/// The release at `at` of a gesture that went down at `down`.
fn up(point: (i32, i32), down: u64, at: u64) -> Touch {
    Touch {
        down_ms: down,
        ..finger(ACTION_UP, point, at)
    }
}

fn moved(point: (i32, i32), down: u64, at: u64) -> Touch {
    Touch {
        down_ms: down,
        ..finger(ACTION_MOVE, point, at)
    }
}

fn signals(out: &[ApprovalInput]) -> Vec<ApprovalSignal> {
    for input in out {
        assert_eq!(input.shown, WIN);
    }
    out.iter().map(|input| input.signal).collect()
}

fn stamp(at: u64) -> Stamp {
    Stamp {
        event_ms: at,
        sent_ms: at,
    }
}

/// Handles `touch` right when it was sent.
fn feed(map: &mut ApprovalTouch, touch: &Touch) -> Vec<ApprovalSignal> {
    signals(&map.touch(touch, ARMED, touch.sent_ms))
}

#[test]
fn a_clean_touch_on_approve_holds_and_releases() {
    let mut touch = ready(false);
    let out = touch.touch(&finger(ACTION_DOWN, APPROVE, T), ARMED, T);
    assert_eq!(signals(&out), [PRESSED]);
    assert!(out[0].foreground);
    assert_eq!(feed(&mut touch, &moved(APPROVE, T, T + 40)), []);
    let out = touch.touch(&up(APPROVE, T, T + 100), ARMED, T + 100);
    assert_eq!(signals(&out), [RELEASED]);
    assert!(out[0].foreground);
}

#[test]
fn generic_motion_cannot_start_or_sustain_an_approve_hold() {
    for (generic, on_down, on_move) in [(true, OTHER, vec![]), (false, PRESSED, vec![LOST])] {
        let mut touch = ready(false);
        let down = Touch {
            generic,
            ..finger(ACTION_DOWN, APPROVE, T)
        };
        let motion = Touch {
            generic: true,
            ..moved(APPROVE, T, T + 40)
        };
        assert_eq!(feed(&mut touch, &down), [on_down]);
        assert_eq!(feed(&mut touch, &motion), on_move);
    }
}

#[test]
fn high_needs_two_seconds_by_event_time() {
    let mut touch = ready(true);
    let mut at = T;
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, at)),
        [PRESSED]
    );
    while at < T + 1_950 {
        at += 50;
        assert_eq!(
            signals(&touch.tick(stamp(at), at)),
            [TICK, ApprovalSignal::TimerTail]
        );
    }
    assert_eq!(
        feed(&mut touch, &up(APPROVE, T, T + 1_999)),
        [LOST, RELEASED]
    );

    let start = T + 4_000;
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, start)),
        [PRESSED]
    );
    let mut at = start;
    while at < start + 2_000 {
        at += 50;
        assert_eq!(
            signals(&touch.tick(stamp(at), at)),
            [TICK, ApprovalSignal::TimerTail]
        );
    }
    assert_eq!(
        feed(&mut touch, &up(APPROVE, start, start + 2_000)),
        [RELEASED]
    );
    // The gesture's own down time counts too: a down time later than the press shortens it.
    let start = T + 8_000;
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, start)),
        [PRESSED]
    );
    let mut at = start;
    while at < start + 2_000 {
        at += 50;
        let _ = touch.tick(stamp(at), at);
    }
    assert_eq!(
        feed(&mut touch, &up(APPROVE, start + 1, start + 2_000)),
        [LOST, RELEASED]
    );
}

#[test]
fn no_approving_press_before_the_arm_by_event_time() {
    for (armed, expected) in [
        (None, OTHER),
        (Some(T + 1), OTHER),
        (Some(T + 2), OTHER),
        (Some(T), PRESSED),
        (Some(T - 1), PRESSED),
    ] {
        let mut touch = ready(false);
        // Handled 1 ms later: the gate may have armed between the press and its handling.
        let out = touch.touch(&finger(ACTION_DOWN, APPROVE, T), armed, T + 1);
        assert_eq!(signals(&out), [expected], "{armed:?}");
        let expected_up: &[ApprovalSignal] = if expected == PRESSED {
            &[RELEASED]
        } else {
            &[]
        };
        assert_eq!(feed(&mut touch, &up(APPROVE, T, T + 100)), expected_up);
    }
}

#[test]
fn an_approving_press_needs_a_second_after_any_press_by_event_time() {
    for (gap, expected) in [(999, OTHER), (1_000, PRESSED)] {
        let mut touch = ready(false);
        assert_eq!(feed(&mut touch, &finger(ACTION_DOWN, CONTENT, T)), [OTHER]);
        assert_eq!(feed(&mut touch, &up(CONTENT, T, T + 50)), []);
        let mut at = T + 50;
        while at < T + gap - 50 {
            at += 50;
            let _ = touch.tick(stamp(at), at);
        }
        assert_eq!(
            feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T + gap)),
            [expected],
            "{gap}"
        );
    }
    // A key counts as a press too.
    let mut touch = ready(false);
    let key = Key {
        code: KEYCODE_ENTER,
        down: true,
        repeat: 0,
        stamp: stamp(T),
    };
    assert_eq!(signals(&touch.key(key, T)), [OTHER]);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T + 999)),
        [OTHER]
    );
}

#[test]
fn only_a_finger_or_stylus_on_a_touchscreen_approves() {
    let rows: [(u32, u8, bool); 12] = [
        (SOURCE_TOUCHSCREEN, TOOL_TYPE_FINGER, true),
        (SOURCE_TOUCHSCREEN, TOOL_TYPE_STYLUS, true),
        (SOURCE_TOUCHSCREEN | SOURCE_STYLUS, TOOL_TYPE_STYLUS, true),
        (SOURCE_STYLUS, TOOL_TYPE_STYLUS, false),
        (SOURCE_TOUCHSCREEN, TOOL_TYPE_UNKNOWN, false),
        (SOURCE_TOUCHSCREEN, TOOL_TYPE_MOUSE, false),
        (SOURCE_TOUCHSCREEN, TOOL_TYPE_ERASER, false),
        (SOURCE_TOUCHSCREEN, TOOL_TYPE_PALM, false),
        (SOURCE_MOUSE, TOOL_TYPE_MOUSE, false),
        (SOURCE_MOUSE | SOURCE_TOUCHSCREEN, TOOL_TYPE_FINGER, false),
        (SOURCE_TOUCHPAD, TOOL_TYPE_FINGER, false),
        (
            SOURCE_MOUSE_RELATIVE | SOURCE_TOUCHSCREEN,
            TOOL_TYPE_FINGER,
            false,
        ),
    ];
    for (source, tool, approves) in rows {
        assert_eq!(
            approving_device(source, tool),
            approves,
            "{source:#x} {tool}"
        );
        let mut touch = ready(false);
        let down = Touch {
            source,
            tool,
            ..finger(ACTION_DOWN, APPROVE, T)
        };
        let release = Touch {
            source,
            tool,
            ..up(APPROVE, T, T + 100)
        };
        let expected: (&[ApprovalSignal], &[ApprovalSignal]) = if approves {
            (&[PRESSED], &[RELEASED])
        } else {
            (&[OTHER], &[])
        };
        assert_eq!(feed(&mut touch, &down), expected.0, "{source:#x} {tool}");
        assert_eq!(feed(&mut touch, &release), expected.1, "{source:#x} {tool}");
    }
}

#[test]
/// 2026-11-28 A5-1 (spec/15 §2.2, §8.6): a gesture an accessibility service injected — as the API
/// 35 emulator delivers `dispatchGesture`: tool `UNKNOWN`, `FLAG_IS_ACCESSIBILITY_EVENT` — and a
/// finger touch that carries the flag alone may reject, nothing else.
fn an_injected_accessibility_gesture_may_reject_but_nothing_else() {
    let injected = |touch: Touch| Touch {
        tool: TOOL_TYPE_UNKNOWN,
        flags: raw::FLAG_IS_ACCESSIBILITY_EVENT,
        ..touch
    };
    let flagged = |touch: Touch| Touch {
        flags: raw::FLAG_IS_ACCESSIBILITY_EVENT,
        ..touch
    };
    for gesture in [injected, flagged] {
        let mut touch = ready(false);
        assert_eq!(
            feed(&mut touch, &gesture(finger(ACTION_DOWN, REJECT, T))),
            [OTHER]
        );
        assert_eq!(
            feed(&mut touch, &gesture(up(REJECT, T, T + 80))),
            [REJECTED]
        );
        for point in [ACK, ACCOUNT0, APPROVE] {
            let mut touch = ready(false);
            assert_eq!(
                feed(&mut touch, &gesture(finger(ACTION_DOWN, point, T))),
                [OTHER]
            );
            assert_eq!(
                feed(&mut touch, &gesture(up(point, T, T + 80))),
                [],
                "{point:?}"
            );
        }
    }
}

#[test]
fn a_mouse_may_reject_but_nothing_else() {
    let mouse = |touch: Touch| Touch {
        source: SOURCE_MOUSE,
        tool: TOOL_TYPE_MOUSE,
        ..touch
    };
    let mut touch = ready(false);
    assert_eq!(
        feed(&mut touch, &mouse(finger(ACTION_DOWN, REJECT, T))),
        [OTHER]
    );
    assert_eq!(feed(&mut touch, &mouse(up(REJECT, T, T + 80))), [REJECTED]);
    for point in [ACK, RAW, ACCOUNT0, RETRY, AI_RETRY, AI_BODY, APPROVE] {
        let mut touch = ready(false);
        assert_eq!(
            feed(&mut touch, &mouse(finger(ACTION_DOWN, point, T))),
            [OTHER]
        );
        assert_eq!(
            feed(&mut touch, &mouse(up(point, T, T + 80))),
            [],
            "{point:?}"
        );
    }
    // A button press and a wheel scroll.
    let mut touch = ready(false);
    assert_eq!(
        feed(&mut touch, &mouse(finger(ACTION_BUTTON_PRESS, APPROVE, T))),
        [OTHER]
    );
    assert_eq!(
        feed(
            &mut touch,
            &mouse(finger(ACTION_BUTTON_RELEASE, APPROVE, T + 1))
        ),
        []
    );
    assert_eq!(
        feed(&mut touch, &mouse(finger(ACTION_SCROLL, CONTENT, T + 2))),
        []
    );
    assert_eq!(
        feed(
            &mut touch,
            &mouse(finger(ACTION_HOVER_MOVE, APPROVE, T + 3))
        ),
        []
    );
}

#[test]
fn obscured_touches_count_as_presses_and_do_nothing() {
    for flag in [FLAG_WINDOW_IS_OBSCURED, FLAG_WINDOW_IS_PARTIALLY_OBSCURED] {
        let obscured = |touch: Touch| Touch {
            flags: flag,
            ..touch
        };
        // On `승인`.
        let mut touch = ready(false);
        assert_eq!(
            feed(&mut touch, &obscured(finger(ACTION_DOWN, APPROVE, T))),
            [OTHER]
        );
        assert_eq!(feed(&mut touch, &up(APPROVE, T, T + 80)), []);
        // On `거부`: never to the button.
        let mut touch = ready(false);
        assert_eq!(
            feed(&mut touch, &obscured(finger(ACTION_DOWN, REJECT, T))),
            [OTHER]
        );
        assert_eq!(feed(&mut touch, &up(REJECT, T, T + 80)), []);
        let mut touch = ready(false);
        assert_eq!(feed(&mut touch, &finger(ACTION_DOWN, REJECT, T)), [OTHER]);
        assert_eq!(feed(&mut touch, &obscured(up(REJECT, T, T + 80))), [OTHER]);
        // During a hold.
        let mut touch = ready(false);
        assert_eq!(
            feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
            [PRESSED]
        );
        assert_eq!(
            feed(&mut touch, &obscured(moved(APPROVE, T, T + 40))),
            [LOST, OTHER]
        );
        assert_eq!(feed(&mut touch, &up(APPROVE, T, T + 80)), [RELEASED]);
        let mut touch = ready(false);
        assert_eq!(
            feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
            [PRESSED]
        );
        assert_eq!(
            feed(&mut touch, &obscured(up(APPROVE, T, T + 80))),
            [LOST, RELEASED, OTHER]
        );
    }
}

#[test]
fn a_second_pointer_breaks_the_press() {
    let mut touch = ready(false);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    let second = Touch {
        pointers: 2,
        down_ms: T,
        ..finger(ACTION_POINTER_DOWN, APPROVE, T + 30)
    };
    assert_eq!(feed(&mut touch, &second), [LOST, OTHER]);
    let both = Touch {
        pointers: 2,
        ..moved(APPROVE, T, T + 40)
    };
    assert_eq!(feed(&mut touch, &both), []);
    let lifted = Touch {
        pointers: 2,
        down_ms: T,
        ..finger(ACTION_POINTER_UP, APPROVE, T + 50)
    };
    assert_eq!(feed(&mut touch, &lifted), []);
    assert_eq!(feed(&mut touch, &up(APPROVE, T, T + 80)), [RELEASED]);
    // A second finger on `거부` while the first is down elsewhere: no reject.
    let mut touch = ready(false);
    assert_eq!(feed(&mut touch, &finger(ACTION_DOWN, REJECT, T)), [OTHER]);
    let second = Touch {
        pointers: 2,
        down_ms: T,
        ..finger(ACTION_POINTER_DOWN, REJECT, T + 30)
    };
    assert_eq!(feed(&mut touch, &second), [OTHER]);
    assert_eq!(feed(&mut touch, &up(REJECT, T, T + 80)), []);
    // A down that reports two pointers.
    let mut touch = ready(false);
    let two = Touch {
        pointers: 2,
        ..finger(ACTION_DOWN, APPROVE, T)
    };
    assert_eq!(feed(&mut touch, &two), [OTHER]);
}

#[test]
fn cancel_and_flag_canceled_break_the_hold() {
    let mut touch = ready(false);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    let cancel = Touch {
        down_ms: T,
        ..finger(ACTION_CANCEL, APPROVE, T + 40)
    };
    assert_eq!(feed(&mut touch, &cancel), [LOST, RELEASED, OTHER]);
    assert_eq!(feed(&mut touch, &up(APPROVE, T, T + 80)), []);

    let mut touch = ready(false);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    let canceled = Touch {
        flags: FLAG_CANCELED,
        ..up(APPROVE, T, T + 80)
    };
    assert_eq!(feed(&mut touch, &canceled), [LOST, RELEASED, OTHER]);
    // A cancelled tap on `거부` does not reject.
    let mut touch = ready(false);
    assert_eq!(feed(&mut touch, &finger(ACTION_DOWN, REJECT, T)), [OTHER]);
    let canceled = Touch {
        flags: FLAG_CANCELED,
        ..up(REJECT, T, T + 80)
    };
    assert_eq!(feed(&mut touch, &canceled), [OTHER]);
    // A touch outside the window.
    let mut touch = ready(false);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    let outside = finger(ACTION_OUTSIDE, (-5, -5), T + 40);
    assert_eq!(
        feed(
            &mut touch,
            &Touch {
                down_ms: T,
                ..outside
            }
        ),
        [LOST, OTHER]
    );
    assert_eq!(feed(&mut touch, &up(APPROVE, T, T + 80)), [RELEASED]);
}

#[test]
fn keys_never_approve_and_only_back_or_escape_reject() {
    let key = |code, down, repeat, at| Key {
        code,
        down,
        repeat,
        stamp: stamp(at),
    };
    let rows: [(i32, u32, &[ApprovalSignal]); 7] = [
        (KEYCODE_ENTER, 0, &[OTHER]),
        (KEYCODE_SPACE, 0, &[OTHER]),
        (KEYCODE_ENTER, 3, &[OTHER]),
        (KEYCODE_ESCAPE, 0, &[OTHER, REJECTED]),
        (KEYCODE_BACK, 0, &[OTHER, REJECTED]),
        (KEYCODE_BACK, 1, &[OTHER]),
        (KEYCODE_ESCAPE, 2, &[OTHER]),
    ];
    for (code, repeat, expected) in rows {
        let mut touch = ready(false);
        assert_eq!(
            signals(&touch.key(key(code, true, repeat, T), T)),
            expected,
            "{code}"
        );
        assert_eq!(signals(&touch.key(key(code, false, 0, T + 10), T + 10)), []);
    }
    // A late or out-of-order Esc only counts as a press.
    let mut touch = ready(false);
    assert_eq!(
        signals(&touch.key(key(KEYCODE_ESCAPE, true, 0, T), T + 251)),
        [OTHER]
    );
    let mut touch = ready(false);
    let ahead = Key {
        stamp: Stamp {
            event_ms: T + 5,
            sent_ms: T,
        },
        ..key(KEYCODE_ESCAPE, true, 0, T)
    };
    assert_eq!(signals(&touch.key(ahead, T)), [OTHER]);
    // A key during a hold breaks it.
    let mut touch = ready(true);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    assert_eq!(
        signals(&touch.key(key(KEYCODE_SPACE, true, 0, T + 40), T + 40)),
        [LOST, OTHER]
    );
    assert_eq!(feed(&mut touch, &up(APPROVE, T, T + 80)), [RELEASED]);
}

#[test]
fn focus_and_lifecycle() {
    let mut touch = ApprovalTouch::new(WIN);
    assert!(!touch.foreground());
    assert_eq!(signals(&touch.life(Life::FocusGained)), []);
    assert_eq!(
        signals(&touch.life(Life::Resumed)),
        [ApprovalSignal::Activated]
    );
    assert!(touch.foreground());
    assert_eq!(signals(&touch.life(Life::Resumed)), []);
    let out = touch.life(Life::FocusLost);
    assert_eq!(
        signals(&out),
        [ApprovalSignal::Event(InteractionEvent::ForegroundLost)]
    );
    assert!(!out[0].foreground);
    assert_eq!(signals(&touch.life(Life::Paused)), []);
    assert_eq!(signals(&touch.life(Life::FocusGained)), []);
    let out = touch.life(Life::Resumed);
    assert_eq!(signals(&out), [ApprovalSignal::Activated]);
    assert!(!out[0].foreground, "a signal takes no sample");
    assert_eq!(
        signals(&touch.life(Life::Paused)),
        [ApprovalSignal::Event(InteractionEvent::ForegroundLost)]
    );
    // During a hold.
    let mut touch = ready(false);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    let out = touch.life(Life::FocusLost);
    assert_eq!(
        signals(&out),
        [
            LOST,
            ApprovalSignal::Event(InteractionEvent::ForegroundLost)
        ]
    );
    assert!(out.iter().all(|input| !input.foreground));
    assert_eq!(
        signals(&touch.life(Life::FocusGained)),
        [ApprovalSignal::Activated]
    );
    assert_eq!(feed(&mut touch, &up(APPROVE, T, T + 80)), [RELEASED]);
}

#[test]
fn a_touch_begun_before_the_focus_never_approves() {
    let mut touch = ApprovalTouch::new(WIN);
    let _ = touch.set_map(map(false));
    let _ = touch.life(Life::Resumed);
    assert_eq!(feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)), [OTHER]);
    assert_eq!(
        signals(&touch.life(Life::FocusGained)),
        [ApprovalSignal::Activated]
    );
    assert_eq!(feed(&mut touch, &up(APPROVE, T, T + 80)), []);
    // The touch's own focus.
    let mut touch = ready(false);
    let unfocused = Touch {
        focus: false,
        ..finger(ACTION_DOWN, APPROVE, T)
    };
    assert_eq!(feed(&mut touch, &unfocused), [OTHER]);
    let mut touch = ready(false);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    let unfocused = Touch {
        focus: false,
        ..up(APPROVE, T, T + 80)
    };
    assert_eq!(feed(&mut touch, &unfocused), [LOST, RELEASED]);
}

#[test]
fn back_and_close_are_the_close_box() {
    let mut touch = ready(false);
    let out = touch.back();
    assert_eq!(signals(&out), [ApprovalSignal::Close]);
    assert!(out[0].foreground);
    assert_eq!(signals(&touch.close()), [ApprovalSignal::Close]);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    assert_eq!(signals(&touch.close()), [LOST, ApprovalSignal::Close]);
}

#[test]
fn late_events_never_act() {
    // (b) A press older than 250 ms is `OtherPress`.
    for (late, expected) in [(250, PRESSED), (251, OTHER)] {
        let mut touch = ready(false);
        let out = touch.touch(&finger(ACTION_DOWN, APPROVE, T), ARMED, T + late);
        assert_eq!(signals(&out), [expected], "{late}");
    }
    // A late move or release is `CaptureLost`.
    let mut touch = ready(false);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    let out = touch.touch(&moved(APPROVE, T, T + 10), ARMED, T + 261);
    assert_eq!(signals(&out), [LOST]);
    assert_eq!(feed(&mut touch, &up(APPROVE, T, T + 300)), [RELEASED]);
    let mut touch = ready(false);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    let out = touch.touch(&up(APPROVE, T, T + 100), ARMED, T + 351);
    assert_eq!(signals(&out), [LOST, RELEASED]);
    // A late tap on `거부` or a toggle does not act.
    for point in [REJECT, ACK] {
        let mut touch = ready(false);
        assert_eq!(feed(&mut touch, &finger(ACTION_DOWN, point, T)), [OTHER]);
        let out = touch.touch(&up(point, T, T + 50), ARMED, T + 301);
        assert_eq!(signals(&out), [], "{point:?}");
    }
}

/// The A3 plan critic's case 10: a 0.2 s tap whose release is handled 2 s later (a stalled main
/// thread, no ticks in between) never completes a High hold.
#[test]
fn a_stalled_short_tap_breaks_before_its_release() {
    let mut touch = ready(true);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    let late = Touch {
        sent_ms: T + 2_200,
        ..up(APPROVE, T, T + 200)
    };
    assert_eq!(
        signals(&touch.touch(&late, ARMED, T + 2_200)),
        [LOST, RELEASED]
    );
    // The same tap delivered in time with every tick: the release is too short.
    let mut touch = ready(true);
    let start = T + 10_000;
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, start)),
        [PRESSED]
    );
    for at in [start + 50, start + 100, start + 150] {
        let _ = touch.tick(stamp(at), at);
    }
    assert_eq!(
        feed(&mut touch, &up(APPROVE, start, start + 200)),
        [LOST, RELEASED]
    );
}

#[test]
fn a_gap_between_inputs_breaks_a_hold() {
    // (e) By the sending times.
    let mut touch = ready(true);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    assert_eq!(
        signals(&touch.tick(stamp(T + 50), T + 50)),
        [TICK, ApprovalSignal::TimerTail]
    );
    assert_eq!(
        signals(&touch.tick(stamp(T + 301), T + 301)),
        [LOST, TICK, ApprovalSignal::TimerTail]
    );
    assert_eq!(
        signals(&touch.tick(stamp(T + 351), T + 351)),
        [TICK, ApprovalSignal::TimerTail]
    );
    assert_eq!(feed(&mut touch, &up(APPROVE, T, T + 2_400)), [RELEASED]);
    // By the handling times (the host lock): sent in time, handled late.
    let mut touch = ready(true);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    let tick = Stamp {
        event_ms: T + 50,
        sent_ms: T + 50,
    };
    assert_eq!(
        signals(&touch.tick(tick, T + 260)),
        [LOST, TICK, ApprovalSignal::TimerTail]
    );
    // A late tick by its own time.
    let mut touch = ready(true);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    let tick = Stamp {
        event_ms: T - 10,
        sent_ms: T + 240,
    };
    assert_eq!(
        signals(&touch.tick(tick, T + 245)),
        [LOST, TICK, ApprovalSignal::TimerTail]
    );
    // No hold: a gap changes nothing.
    let mut touch = ready(true);
    assert_eq!(
        signals(&touch.tick(stamp(T), T)),
        [TICK, ApprovalSignal::TimerTail]
    );
    assert_eq!(
        signals(&touch.tick(stamp(T + 5_000), T + 5_000)),
        [TICK, ApprovalSignal::TimerTail]
    );
}

#[test]
fn times_out_of_order_break_and_never_act() {
    // (h) A press in the future of its sending, a sending in the future of the handling, a down
    // time after the event: `OtherPress`.
    let ahead = Touch {
        sent_ms: T - 1,
        ..finger(ACTION_DOWN, APPROVE, T)
    };
    let future = finger(ACTION_DOWN, APPROVE, T + 1);
    let early_down = Touch {
        down_ms: T + 1,
        ..finger(ACTION_DOWN, APPROVE, T)
    };
    for (touch, now) in [(ahead, T), (future, T), (early_down, T)] {
        let mut map = ready(false);
        assert_eq!(signals(&map.touch(&touch, ARMED, now)), [OTHER]);
    }
    // A move going back during a hold: `CaptureLost`.
    let mut touch = ready(false);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    assert_eq!(feed(&mut touch, &moved(APPROVE, T, T + 50)), []);
    let back = Touch {
        sent_ms: T + 60,
        ..moved(APPROVE, T, T + 40)
    };
    assert_eq!(feed(&mut touch, &back), [LOST]);
    assert_eq!(feed(&mut touch, &up(APPROVE, T, T + 100)), [RELEASED]);
    // A sending going back.
    let mut touch = ready(false);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    let tick = Stamp {
        event_ms: T + 40,
        sent_ms: T + 50,
    };
    let _ = touch.tick(tick, T + 50);
    let back = Touch {
        sent_ms: T + 45,
        ..up(APPROVE, T, T + 45)
    };
    assert_eq!(
        signals(&touch.touch(&back, ARMED, T + 60)),
        [LOST, RELEASED]
    );
    // A tick going back.
    let mut touch = ready(true);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    let _ = touch.tick(stamp(T + 50), T + 50);
    let back = Stamp {
        event_ms: T + 40,
        sent_ms: T + 60,
    };
    assert_eq!(
        signals(&touch.tick(back, T + 60)),
        [LOST, TICK, ApprovalSignal::TimerTail]
    );
    // An input event stamped before a tick that ran ahead of its dispatch is in order.
    let mut touch = ready(false);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    let _ = touch.tick(stamp(T + 50), T + 50);
    let behind = Touch {
        sent_ms: T + 55,
        ..up(APPROVE, T, T + 48)
    };
    assert_eq!(signals(&touch.touch(&behind, ARMED, T + 55)), [RELEASED]);
}

#[test]
fn a_batched_move_is_followed_sample_by_sample() {
    let samples = |points: &[((i32, i32), u64)]| {
        points
            .iter()
            .map(|&((x, y), event_ms)| Sample { x, y, event_ms })
            .collect::<Vec<_>>()
    };
    // (f) Leaving `승인` and coming back inside one batch.
    let mut touch = ready(false);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    let batch = Touch {
        samples: samples(&[(APPROVE, T + 10), (NOWHERE, T + 20), (APPROVE, T + 30)]),
        ..moved(APPROVE, T, T + 30)
    };
    assert_eq!(feed(&mut touch, &batch), [MOVED_OUT]);
    assert_eq!(feed(&mut touch, &up(APPROVE, T, T + 60)), [RELEASED]);
    // The same in the release's own batch.
    let mut touch = ready(false);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    let release = Touch {
        samples: samples(&[(REJECT, T + 20), (APPROVE, T + 30)]),
        ..up(APPROVE, T, T + 30)
    };
    assert_eq!(feed(&mut touch, &release), [MOVED_OUT, RELEASED]);
    // A late sample in the batch.
    let mut touch = ready(false);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    let batch = Touch {
        samples: samples(&[(APPROVE, T + 10), (APPROVE, T + 240)]),
        sent_ms: T + 262,
        ..moved(APPROVE, T, T + 240)
    };
    assert_eq!(signals(&touch.touch(&batch, ARMED, T + 262)), [LOST]);
    // A batch out of order, and one past the sample bound.
    let mut touch = ready(false);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    let batch = Touch {
        samples: samples(&[(APPROVE, T + 30), (APPROVE, T + 20)]),
        ..moved(APPROVE, T, T + 30)
    };
    assert_eq!(feed(&mut touch, &batch), [LOST]);
    let mut touch = ready(false);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    let many: Vec<((i32, i32), u64)> = (0..=64).map(|n| (APPROVE, T + 1 + n / 8)).collect();
    let batch = Touch {
        samples: samples(&many),
        ..moved(APPROVE, T, T + 9)
    };
    assert_eq!(feed(&mut touch, &batch), [LOST]);
    // A batched move of a tap that leaves its zone and comes back: no toggle.
    let mut touch = ready(false);
    assert_eq!(feed(&mut touch, &finger(ACTION_DOWN, ACK, T)), [OTHER]);
    let batch = Touch {
        samples: samples(&[(RAW, T + 10), (ACK, T + 20)]),
        ..moved(ACK, T, T + 20)
    };
    assert_eq!(feed(&mut touch, &batch), []);
    assert_eq!(feed(&mut touch, &up(ACK, T, T + 50)), []);
}

/// 2026-11-28 (A3-9 review): a fact whose times fail moves no time of the window, so one sent time
/// far ahead (a hover, a tick, a key release) does not make every later fact "go back": a clean
/// tap still holds and releases, and a fresh `Back` still rejects.
#[test]
fn a_fact_with_bad_times_moves_no_time() {
    let ahead = T + 10_000_000;
    let mut touch = ready(false);
    let hover = Touch {
        sent_ms: ahead,
        ..finger(ACTION_HOVER_MOVE, CONTENT, T)
    };
    assert_eq!(signals(&touch.touch(&hover, ARMED, T)), []);
    let _ = touch.tick(
        Stamp {
            event_ms: T,
            sent_ms: ahead,
        },
        T,
    );
    let release = Key {
        code: KEYCODE_ENTER,
        down: false,
        repeat: 0,
        stamp: Stamp {
            event_ms: T,
            sent_ms: ahead,
        },
    };
    assert_eq!(signals(&touch.key(release, T)), []);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T + 10)),
        [PRESSED]
    );
    assert_eq!(feed(&mut touch, &up(APPROVE, T + 10, T + 60)), [RELEASED]);
    let back = Key {
        code: KEYCODE_BACK,
        down: true,
        repeat: 0,
        stamp: stamp(T + 100),
    };
    assert_eq!(signals(&touch.key(back, T + 100)), [OTHER, REJECTED]);
}

#[test]
fn stale_layouts_never_act() {
    // An old revision, a scroll out of range.
    for touch in [
        Touch {
            rev: 0,
            ..finger(ACTION_DOWN, APPROVE, T)
        },
        Touch {
            scroll: 1_501,
            ..finger(ACTION_DOWN, APPROVE, T)
        },
        Touch {
            scroll: -1,
            ..finger(ACTION_DOWN, APPROVE, T)
        },
    ] {
        let mut map = ready(false);
        assert_eq!(feed(&mut map, &touch), [OTHER]);
    }
    // An account toggle drawn from an old list: nothing at the release.
    let mut touch = ready(false);
    let old = |touch: Touch| Touch { rev: 0, ..touch };
    assert_eq!(
        feed(&mut touch, &old(finger(ACTION_DOWN, ACCOUNT0, T))),
        [OTHER]
    );
    assert_eq!(feed(&mut touch, &old(up(ACCOUNT0, T, T + 50))), []);
    // A new layout during a press.
    let mut touch = ready(false);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    assert_eq!(signals(&touch.set_map(map(false))), [], "the same map");
    let next = HitMap {
        rev: 2,
        ..map(false)
    };
    assert_eq!(signals(&touch.set_map(next)), [LOST]);
    assert_eq!(feed(&mut touch, &up(APPROVE, T, T + 50)), [RELEASED]);
    // A tap whose release comes after a new layout.
    let mut touch = ready(false);
    assert_eq!(feed(&mut touch, &finger(ACTION_DOWN, ACK, T)), [OTHER]);
    let next = HitMap {
        rev: 2,
        ..map(false)
    };
    assert_eq!(signals(&touch.set_map(next)), []);
    let release = Touch {
        rev: 2,
        ..up(ACK, T, T + 50)
    };
    assert_eq!(feed(&mut touch, &release), []);
}

#[test]
fn taps_act_at_their_release_in_their_zone() {
    let rows: [((i32, i32), ApprovalSignal); 8] = [
        (REJECT, REJECTED),
        (RETRY, ApprovalSignal::Retry),
        (AI_RETRY, ApprovalSignal::AiRetry),
        (ACK, ApprovalSignal::ToggleAck),
        (RAW, ApprovalSignal::ToggleRaw),
        (
            ACCOUNT0,
            ApprovalSignal::ToggleAccount {
                index: 0,
                view_rev: VIEW_REV,
            },
        ),
        (
            ACCOUNT1,
            ApprovalSignal::ToggleAccount {
                index: 1,
                view_rev: VIEW_REV,
            },
        ),
        (AI_BODY, ApprovalSignal::AiExpand),
    ];
    for (point, action) in rows {
        let mut touch = ready(false);
        assert_eq!(feed(&mut touch, &finger(ACTION_DOWN, point, T)), [OTHER]);
        assert_eq!(feed(&mut touch, &moved(point, T, T + 20)), []);
        assert_eq!(
            feed(&mut touch, &up(point, T, T + 50)),
            [action],
            "{point:?}"
        );
        // Released elsewhere.
        let mut touch = ready(false);
        assert_eq!(feed(&mut touch, &finger(ACTION_DOWN, point, T)), [OTHER]);
        assert_eq!(feed(&mut touch, &up(CONTENT, T, T + 50)), [], "{point:?}");
        // A stylus taps too.
        let mut touch = ready(false);
        let stylus = |touch: Touch| Touch {
            source: SOURCE_TOUCHSCREEN | SOURCE_STYLUS,
            tool: TOOL_TYPE_STYLUS,
            ..touch
        };
        assert_eq!(
            feed(&mut touch, &stylus(finger(ACTION_DOWN, point, T))),
            [OTHER]
        );
        assert_eq!(feed(&mut touch, &stylus(up(point, T, T + 50))), [action]);
    }
    // A scroll between the press and the release is a drag, not a tap.
    let mut touch = ready(false);
    assert_eq!(feed(&mut touch, &finger(ACTION_DOWN, ACK, T)), [OTHER]);
    let scrolled = Touch {
        scroll: 10,
        ..up((ACK.0, ACK.1 - 10), T, T + 50)
    };
    assert_eq!(feed(&mut touch, &scrolled), []);
    // The content's zones follow the scroll.
    let mut touch = ready(false);
    let down = Touch {
        scroll: 100,
        ..finger(ACTION_DOWN, (ACK.0, ACK.1 - 100), T)
    };
    assert_eq!(feed(&mut touch, &down), [OTHER]);
    let release = Touch {
        scroll: 100,
        ..up((ACK.0, ACK.1 - 100), T, T + 50)
    };
    assert_eq!(feed(&mut touch, &release), [ApprovalSignal::ToggleAck]);
}

#[test]
fn releases_and_drags_without_their_press_do_nothing() {
    let mut touch = ready(false);
    assert_eq!(feed(&mut touch, &up(APPROVE, T, T + 10)), []);
    assert_eq!(feed(&mut touch, &moved(APPROVE, T, T + 20)), []);
    // A drag from the content onto `승인`.
    let mut touch = ready(false);
    assert_eq!(feed(&mut touch, &finger(ACTION_DOWN, CONTENT, T)), [OTHER]);
    assert_eq!(feed(&mut touch, &moved(APPROVE, T, T + 30)), []);
    assert_eq!(feed(&mut touch, &up(APPROVE, T, T + 60)), []);
    // A drag from `거부` onto `승인`.
    let mut touch = ready(false);
    assert_eq!(feed(&mut touch, &finger(ACTION_DOWN, REJECT, T)), [OTHER]);
    assert_eq!(feed(&mut touch, &up(APPROVE, T, T + 60)), []);
    // A hold dragged off `승인` and released on `거부` rejects nothing.
    let mut touch = ready(false);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    assert_eq!(feed(&mut touch, &moved(REJECT, T, T + 30)), [MOVED_OUT]);
    assert_eq!(feed(&mut touch, &up(REJECT, T, T + 60)), [RELEASED]);
    // Released off `승인` without a move.
    let mut touch = ready(false);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    assert_eq!(feed(&mut touch, &up(NOWHERE, T, T + 60)), [LOST, RELEASED]);
    // Released with another scroll than its press (the fuzz-lite run's find, 2026-11-28).
    let mut touch = ready(false);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    let scrolled = Touch {
        scroll: 10,
        ..up(APPROVE, T, T + 60)
    };
    assert_eq!(feed(&mut touch, &scrolled), [LOST, RELEASED]);
}

#[test]
fn a_lost_release_ends_the_hold_at_the_next_press() {
    let mut touch = ready(false);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    let mut at = T;
    while at < T + 1_450 {
        at += 50;
        let _ = touch.tick(stamp(at), at);
    }
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T + 1_500)),
        [LOST, RELEASED, PRESSED]
    );
}

#[test]
fn display_facts_break_the_hold() {
    let mut touch = ready(true);
    assert_eq!(
        signals(&touch.metrics(40)),
        [ApprovalSignal::Metrics { mono_columns: 40 }]
    );
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    assert_eq!(
        signals(&touch.metrics(27)),
        [LOST, ApprovalSignal::Metrics { mono_columns: 27 }]
    );
    assert_eq!(feed(&mut touch, &up(APPROVE, T, T + 2_100)), [RELEASED]);
}

#[test]
fn ticks_and_the_ai_paint() {
    let mut touch = ready(false);
    let out = touch.tick(stamp(T), T);
    assert_eq!(signals(&out), [TICK, ApprovalSignal::TimerTail]);
    assert!(out[0].foreground && !out[1].foreground);
    let paint = touch.ai_paint();
    assert_eq!(paint.signal, ApprovalSignal::AiPaint);
    assert_eq!(paint.shown, WIN);
    assert!(!paint.foreground);
}

/// 2026-12-01 (A3-13 review, spec/15 §8.5): a report refused while the window is not in the
/// foreground, or after an obscured touch, is kept nowhere and counts nothing later by itself;
/// Java reports the same draw again after the focus, the resume or the unobscured touch was sent
/// (`DrawnScroll.again`), and that report counts. The A3-12 sequence: the top drawn before the
/// focus reached Rust, then a drag straight to the end.
#[test]
fn a_draw_refused_out_of_the_foreground_counts_when_reported_again() {
    let seen = |bits| ApprovalSignal::Seen {
        view_rev: VIEW_REV,
        regions: RegionSet { base: 0, bits },
    };
    let mut touch = ready(false);
    let _ = touch.life(Life::FocusLost);
    assert_eq!(signals(&touch.scrolled(1, 0)), []);
    assert_eq!(touch.scroll_note(), ScrollNote::NotForeground);
    assert_eq!(
        signals(&touch.life(Life::FocusGained)),
        [ApprovalSignal::Activated]
    );
    // Java's report of the same draw after the focus was sent.
    assert_eq!(signals(&touch.scrolled(1, 0)), [seen(0b1)]);
    assert_eq!(touch.scroll_note(), ScrollNote::Taken);
    assert_eq!(signals(&touch.scrolled(1, 600)), [seen(0b10)]);
    // The same after an obscured touch: the unobscured touch clears it, the report again counts.
    let mut touch = ready(false);
    let obscured = Touch {
        flags: FLAG_WINDOW_IS_OBSCURED,
        ..finger(ACTION_DOWN, CONTENT, T)
    };
    assert_eq!(feed(&mut touch, &obscured), [OTHER]);
    assert_eq!(signals(&touch.scrolled(1, 0)), []);
    assert_eq!(touch.scroll_note(), ScrollNote::Obscured);
    for (generic, action, source) in [
        (false, ACTION_HOVER_MOVE, SOURCE_MOUSE),
        (true, ACTION_HOVER_MOVE, SOURCE_MOUSE),
        (true, ACTION_SCROLL, SOURCE_MOUSE),
        (true, ACTION_BUTTON_RELEASE, SOURCE_MOUSE),
        (true, ACTION_MOVE, 0x0100_0010), // InputDevice.SOURCE_JOYSTICK
        (true, ACTION_MOVE, SOURCE_TOUCHSCREEN), // A split generic batch also sends moves.
    ] {
        let motion = Touch {
            generic,
            source,
            ..finger(action, CONTENT, T + 20)
        };
        feed(&mut touch, &motion);
        assert!(
            touch.scrolled(1, 0).is_empty(),
            "{generic} {action} {source:#x}"
        );
        assert_eq!(touch.scroll_note(), ScrollNote::Obscured);
    }
    assert_eq!(feed(&mut touch, &up(CONTENT, T, T + 50)), []);
    assert_eq!(signals(&touch.scrolled(1, 0)), [seen(0b1)]);
}

#[test]
fn generic_motion_can_set_the_obscured_state() {
    let mut touch = ready(false);
    let hover = Touch {
        generic: true,
        flags: FLAG_WINDOW_IS_PARTIALLY_OBSCURED,
        ..finger(ACTION_HOVER_MOVE, CONTENT, T)
    };
    assert_eq!(feed(&mut touch, &hover), [OTHER]);
    assert!(touch.scrolled(1, 0).is_empty());
    assert_eq!(touch.scroll_note(), ScrollNote::Obscured);
}

#[test]
fn regions_are_seen_line_by_line_in_the_viewport() {
    let seen = |base, bits| ApprovalSignal::Seen {
        view_rev: VIEW_REV,
        regions: RegionSet { base, bits },
    };
    let mut touch = ready(false);
    assert_eq!(signals(&touch.scrolled(1, 0)), [seen(0, 0b1)]);
    assert_eq!(signals(&touch.scrolled(1, 0)), []);
    assert_eq!(signals(&touch.scrolled(1, 599)), []);
    assert_eq!(signals(&touch.scrolled(1, 600)), [seen(0, 0b10)]);
    assert_eq!(signals(&touch.scrolled(1, 600)), []);
    // Not of an old revision, out of range, out of the foreground or after an obscured touch.
    let mut touch = ready(false);
    assert_eq!(signals(&touch.scrolled(0, 0)), []);
    assert_eq!(signals(&touch.scrolled(1, 1_501)), []);
    let _ = touch.life(Life::FocusLost);
    assert_eq!(signals(&touch.scrolled(1, 0)), []);
    let _ = touch.life(Life::FocusGained);
    let obscured = Touch {
        flags: FLAG_WINDOW_IS_PARTIALLY_OBSCURED,
        ..finger(ACTION_DOWN, CONTENT, T)
    };
    assert_eq!(feed(&mut touch, &obscured), [OTHER]);
    assert_eq!(signals(&touch.scrolled(1, 0)), []);
    assert_eq!(feed(&mut touch, &up(CONTENT, T, T + 50)), []);
    assert_eq!(signals(&touch.scrolled(1, 0)), [seen(0, 0b1)]);
    // A new layout forgets the lines seen.
    let mut touch = ready(false);
    assert_eq!(signals(&touch.scrolled(1, 0)), [seen(0, 0b1)]);
    let _ = touch.set_map(HitMap {
        rev: 2,
        ..map(false)
    });
    assert_eq!(signals(&touch.scrolled(2, 0)), [seen(0, 0b1)]);
    // A line taller than the viewport, or wider, is never seen.
    let mut touch = ready(false);
    let _ = touch.set_map(HitMap {
        rev: 2,
        regions: vec![
            vec![Rect::new(0, 0, 1_000, 1_501)],
            vec![Rect::new(0, 0, 1_001, 10)],
            vec![Rect::new(-1, 0, 10, 10)],
        ],
        ..map(false)
    });
    for scroll in [0, 1, 750, 1_500] {
        assert_eq!(signals(&touch.scrolled(2, scroll)), []);
    }
    // More than 64 regions: one report per 64.
    let mut touch = ready(false);
    let _ = touch.set_map(HitMap {
        rev: 2,
        regions: (0..70).map(|_| vec![Rect::new(0, 0, 10, 10)]).collect(),
        ..map(false)
    });
    assert_eq!(
        signals(&touch.scrolled(2, 0)),
        [seen(0, u64::MAX), seen(64, 0b11_1111)]
    );
}

/// 2026-11-28 (A3-9 review): a revision names one exact map. A different map under the same
/// revision (a new `view_rev`, new regions or zones) or under an earlier one is not kept: no
/// scroll report counts and no tap acts until a map with a greater revision comes, so nothing of
/// an older drawing counts against a newer view. A refused map's revision counts as given.
#[test]
fn a_new_map_needs_a_greater_revision() {
    let seen = |view_rev| ApprovalSignal::Seen {
        view_rev,
        regions: RegionSet { base: 0, bits: 0b1 },
    };
    // The same revision with a new view: the old drawing's report and tap do nothing.
    let mut touch = ready(false);
    let same_rev = HitMap {
        view_rev: VIEW_REV + 4,
        ..map(false)
    };
    assert_eq!(signals(&touch.set_map(same_rev)), []);
    assert_eq!(signals(&touch.scrolled(1, 0)), []);
    assert_eq!(feed(&mut touch, &finger(ACTION_DOWN, ACCOUNT0, T)), [OTHER]);
    assert_eq!(feed(&mut touch, &up(ACCOUNT0, T, T + 50)), []);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T + 2_000)),
        [OTHER]
    );
    // The same map again is no new layout either: still refused.
    assert_eq!(signals(&touch.set_map(map(false))), []);
    assert_eq!(signals(&touch.scrolled(1, 0)), []);
    // A greater revision is kept, and its own facts count.
    let next = HitMap {
        rev: 3,
        view_rev: VIEW_REV + 4,
        ..map(false)
    };
    assert_eq!(signals(&touch.set_map(next)), []);
    assert_eq!(signals(&touch.scrolled(3, 0)), [seen(VIEW_REV + 4)]);
    assert_eq!(
        feed(
            &mut touch,
            &Touch {
                rev: 3,
                ..finger(ACTION_DOWN, ACCOUNT0, T + 4_000)
            }
        ),
        [OTHER]
    );
    assert_eq!(
        feed(
            &mut touch,
            &Touch {
                rev: 3,
                ..up(ACCOUNT0, T + 4_000, T + 4_050)
            }
        ),
        [ApprovalSignal::ToggleAccount {
            index: 0,
            view_rev: VIEW_REV + 4,
        }]
    );
    // A revision that goes back (a hash of the positions, say) is refused, and breaks a hold.
    let mut touch = ready(false);
    assert_eq!(
        signals(&touch.set_map(HitMap {
            rev: 5,
            ..map(false)
        })),
        []
    );
    let at5 = |touch: Touch| Touch { rev: 5, ..touch };
    assert_eq!(
        feed(&mut touch, &at5(finger(ACTION_DOWN, APPROVE, T))),
        [PRESSED]
    );
    assert_eq!(signals(&touch.set_map(map(false))), [LOST]);
    assert_eq!(signals(&touch.scrolled(1, 0)), []);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T + 2_000)),
        [RELEASED, OTHER]
    );
    // A refused (out of bounds) map's revision counts as given.
    let mut touch = ready(false);
    let bad = HitMap {
        rev: 9,
        content_height: -1,
        ..map(false)
    };
    assert_eq!(signals(&touch.set_map(bad)), []);
    let later = HitMap {
        rev: 8,
        ..map(false)
    };
    assert_eq!(signals(&touch.set_map(later)), []);
    assert_eq!(signals(&touch.scrolled(8, 0)), []);
}

#[test]
fn a_map_past_its_bounds_is_refused() {
    let bad = [
        HitMap {
            rev: 2,
            regions: vec![Vec::new()],
            ..map(false)
        },
        HitMap {
            rev: 2,
            viewport: Rect::new(10, 0, 0, 10),
            ..map(false)
        },
        HitMap {
            rev: 2,
            content_height: -1,
            ..map(false)
        },
        HitMap {
            rev: 2,
            zones: vec![window(Rect::new(0, 0, 1, 1), Hit::Approve); MAX_ZONES + 1],
            ..map(false)
        },
        HitMap {
            rev: 2,
            zones: vec![window(Rect::new(1, 0, 0, 1), Hit::Approve)],
            ..map(false)
        },
    ];
    for map in bad {
        assert!(!map.check());
        let mut touch = ready(false);
        let _ = touch.set_map(map);
        assert_eq!(feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)), [OTHER]);
        assert_eq!(feed(&mut touch, &up(APPROVE, T, T + 50)), []);
        assert_eq!(signals(&touch.scrolled(2, 0)), []);
    }
    assert!(map(true).check());
    // No map at all.
    let mut touch = ApprovalTouch::new(WIN);
    let _ = touch.life(Life::Resumed);
    let _ = touch.life(Life::FocusGained);
    assert_eq!(feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)), [OTHER]);
    assert_eq!(signals(&touch.scrolled(1, 0)), []);
}

#[test]
fn a_touch_with_no_sample_is_a_press() {
    let mut touch = ready(false);
    assert_eq!(
        feed(&mut touch, &finger(ACTION_DOWN, APPROVE, T)),
        [PRESSED]
    );
    let empty = Touch {
        samples: Vec::new(),
        ..up(APPROVE, T, T + 50)
    };
    assert_eq!(feed(&mut touch, &empty), [LOST, OTHER]);
}
