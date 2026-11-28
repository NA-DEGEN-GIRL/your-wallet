package dev.yw.app;

/**
 * The secret windows' rule for a touch another window covered (spec/15 §8.2; 2026-11-28 A5-1), pure so the JVM tests
 * reach it. A MotionEvent with FLAG_WINDOW_IS_OBSCURED or FLAG_WINDOW_IS_PARTIALLY_OBSCURED never reaches a key, button
 * or field: the views get one ACTION_CANCEL instead (so a held button or key ends) and nothing more of that gesture,
 * and Rust is told once per gesture ({@code s_obscured}: it cuts any hold and shows the overlay band). A gesture that was
 * clean so far is cut at its first obscured event. filterTouchesWhenObscured stays off (it drops the event silently and
 * passes partly obscured ones). The approval window sends every touch with its raw flags and Rust judges them there.
 */
final class Obscured {
    /** MotionEvent.FLAG_WINDOW_IS_OBSCURED. */
    static final int FLAG_OBSCURED = 0x1;
    /** MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED. */
    static final int FLAG_PARTIALLY_OBSCURED = 0x2;
    /** MotionEvent.ACTION_DOWN. */
    static final int ACTION_DOWN = 0;

    /** What one event does. */
    enum Step {
        /** To the views as it is. */
        PASS,
        /** The first obscured event of the gesture: cancel the views, tell Rust, swallow it. */
        CANCEL,
        /** Swallowed (the rest of a gesture that was obscured). */
        DROP
    }

    private boolean dropping;

    /** The step of an event with {@code actionMasked} and {@code flags}. */
    Step step(int actionMasked, int flags) {
        if (actionMasked == ACTION_DOWN) {
            dropping = false;
        }
        if ((flags & (FLAG_OBSCURED | FLAG_PARTIALLY_OBSCURED)) != 0) {
            if (dropping) {
                return Step.DROP;
            }
            dropping = true;
            return Step.CANCEL;
        }
        return dropping ? Step.DROP : Step.PASS;
    }
}
