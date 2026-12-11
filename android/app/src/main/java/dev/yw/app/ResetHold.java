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

    private boolean held;

    /** A finger went down on the enabled area of model {@code rev}: the input to send. */
    byte[] down(long rev) {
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
