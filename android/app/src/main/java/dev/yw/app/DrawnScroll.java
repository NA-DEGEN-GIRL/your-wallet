package dev.yw.app;

/**
 * What the approval window reports as on the screen ({@code a_scroll}, spec/15 §8.5; 2026-11-30 A3-13): exactly the
 * revision and the scroll of its last draw, once per change. Before, the report posted after a draw read the live
 * scroll, which a touch handled between that draw and the report could already have moved, so Rust could count a line
 * seen one frame before it was drawn. Revision 0 (nothing drawn, or behind the main screen's gate) is never reported.
 * Free of android.* so that the JVM runner tests it.
 *
 * <p>2026-12-01 (A3-13 review, spec/15 §8.5): Rust counts no region from a report that arrives while the window is not
 * resumed and focused, or after a touch with an obscured flag, and keeps no refused report. Before, such a report was
 * still marked as made, and nothing reported the same draw again: an approval drawn at scroll 0 before its focus reached
 * Rust and then dragged straight to the end never counted its first lines (the window stayed at {@code 끝까지 내려
 * 보세요}). Now the window asks for the draw again ({@link #again}) when it gets its focus or resume back and when a touch
 * clears the obscured state ({@link #touched}); the report is of a draw made after that fact was sent, never a stale one.
 */
final class DrawnScroll {
    /** {@code MotionEvent.FLAG_WINDOW_IS_OBSCURED | FLAG_WINDOW_IS_PARTIALLY_OBSCURED}, as Rust reads them. */
    static final int OBSCURED_FLAGS = 0x1 | 0x2;

    private long drawnRev;
    private int drawnScroll;
    private long reportedRev = -1;
    private int reportedScroll = -1;
    /** The last touch sent had an obscured flag (Rust's own state, mirrored). */
    private boolean obscured;

    /** A draw of revision {@code rev} (0: none) at {@code scroll}: whether a report is due. */
    boolean drew(long rev, int scroll) {
        drawnRev = rev;
        drawnScroll = rev == 0 ? 0 : scroll;
        return drawnRev != reportedRev || drawnScroll != reportedScroll;
    }

    /** Nothing is on the screen any more (the gate hid it): revision 0 until the next draw. */
    void hidden() {
        drawnRev = 0;
        drawnScroll = 0;
    }

    /** The report due now, {revision, scroll} of the last draw, or null (nothing new, or nothing drawn). */
    long[] take() {
        if (drawnRev == reportedRev && drawnScroll == reportedScroll) {
            return null;
        }
        reportedRev = drawnRev;
        reportedScroll = drawnScroll;
        return drawnRev > 0 ? new long[] {drawnRev, drawnScroll} : null;
    }

    /**
     * The next draw is reported even when its revision and scroll are the ones last reported: the window got its focus
     * or resume back, or a touch cleared the obscured state, so Rust may now count what it refused.
     */
    void again() {
        reportedRev = -1;
        reportedScroll = -1;
    }

    /** A touch with {@code flags} was sent to Rust: whether it cleared the obscured state (then {@link #again}). */
    boolean touched(int flags) {
        boolean now = (flags & OBSCURED_FLAGS) != 0;
        boolean cleared = obscured && !now;
        obscured = now;
        if (cleared) {
            again();
        }
        return cleared;
    }

    /** The revision on the screen now (0: none). */
    long rev() {
        return drawnRev;
    }
}
