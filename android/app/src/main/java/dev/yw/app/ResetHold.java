package dev.yw.app;

/**
 * S22's 2 s hold area on the phone (2026-12-11 A7-4b, spec/04 §2.20, spec/15 §18 124): a finger that goes down on the
 * enabled area starts the hold ({@code {"t":"hold","rev":R,"down":true}}); the window's own touch stream ends it — the
 * finger up, a cancel, a second finger, or a move out of the area drawn now — and so do a lost focus, a pause and a stop
 * ({@code "down":false}). The 2 s are counted by Rust's ticks; Rust also ends the hold when the screen is left. The
 * stream is read at the Activity ({@code MainActivity.dispatchTouchEvent}), not at the area's view: every redraw
 * replaces the views (and cancels the old view's touch), and the area's label and progress are redrawn while it is held.
 * Before, the area was drawn as text and no hold could start: the reset never ran on the phone.
 *
 * <p>Plain Java (no Android type), tested on the JVM.
 */
final class ResetHold {
    /** {@code MotionEvent.ACTION_UP}. */
    static final int UP = 1;
    /** {@code MotionEvent.ACTION_MOVE}. */
    static final int MOVE = 2;
    /** {@code MotionEvent.ACTION_CANCEL}. */
    static final int CANCEL = 3;
    /** {@code MotionEvent.ACTION_POINTER_DOWN}. */
    static final int POINTER_DOWN = 5;

    /** {@code MotionEvent.FLAG_WINDOW_IS_OBSCURED}. */
    static final int FLAG_OBSCURED = 0x1;
    /** {@code MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED}. */
    static final int FLAG_PARTIALLY_OBSCURED = 0x2;
    /** {@code MotionEvent.FLAG_IS_ACCESSIBILITY_EVENT}: an accessibility service made the touch. */
    static final int FLAG_ACCESSIBILITY = 0x800;
    /** {@code InputDevice.SOURCE_CLASS_POINTER}. */
    static final int CLASS_POINTER = 0x2;
    /** The touchscreen bit of {@code InputDevice.SOURCE_TOUCHSCREEN} above its class. */
    static final int TOUCHSCREEN_BIT = 0x1000;
    /** The source bits that are never a touch: mouse, touchpad, relative mouse. */
    static final int NOT_TOUCH_BITS = 0x2000 | 0x0010_0000 | 0x0002_0000;
    /** {@code MotionEvent.TOOL_TYPE_FINGER}. */
    static final int TOOL_FINGER = 1;
    /** {@code MotionEvent.TOOL_TYPE_STYLUS}. */
    static final int TOOL_STYLUS = 2;

    private boolean held;

    /**
     * Whether a press may start the hold (2026-12-11, A7-4b review, spec/15 §18 124 (7)): a finger or a stylus on a
     * touchscreen, with no other window over this one and not made by an accessibility service — the filter yw-android
     * {@code approval_input} puts on {@code 승인} (§8.6). The reset makes the device copy of the wallet unreachable
     * (§2.4), so a hold that another app's accessibility gesture or a hidden overlay could give is refused. Defence in
     * depth only: whether an injected gesture carries the flag is not a platform boundary (§8.6). Before, every
     * {@code ACTION_DOWN} started it.
     */
    static boolean startsOn(int flags, int source, int tool) {
        return (flags & (FLAG_OBSCURED | FLAG_PARTIALLY_OBSCURED | FLAG_ACCESSIBILITY)) == 0
                && (source & CLASS_POINTER) != 0
                && (source & TOUCHSCREEN_BIT) != 0
                && (source & NOT_TOUCH_BITS) == 0
                && (tool == TOOL_FINGER || tool == TOOL_STYLUS);
    }

    /**
     * A press went down on the enabled area of model {@code rev} ({@code flags}, {@code source}, {@code tool}: the
     * event's flags, source and first pointer's tool type): the input to send, or null when {@link #startsOn} refuses it.
     */
    byte[] down(long rev, int flags, int source, int tool) {
        if (!startsOn(flags, source, tool)) {
            return null;
        }
        held = true;
        return UiWire.hold(rev, true);
    }

    /**
     * One event of the window's touch stream ({@code action}: the masked action; {@code inside}: the pointer is inside the
     * area drawn now, false when none is drawn): the end's input when it ends a hold, else null.
     */
    byte[] event(long rev, int action, boolean inside) {
        if (!held) {
            return null;
        }
        boolean ends = action == UP || action == CANCEL || action == POINTER_DOWN || (action == MOVE && !inside);
        return ends ? end(rev) : null;
    }

    /** The window lost its focus, paused or stopped: the end's input when a hold runs, else null. */
    byte[] end(long rev) {
        if (!held) {
            return null;
        }
        held = false;
        return UiWire.hold(rev, false);
    }

    boolean held() {
        return held;
    }
}
