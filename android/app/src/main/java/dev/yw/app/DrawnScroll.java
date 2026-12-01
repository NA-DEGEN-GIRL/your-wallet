package dev.yw.app;

/**
 * What the approval window reports as on the screen ({@code a_scroll}, spec/15 §8.5; 2026-11-30 A3-13): exactly the
 * revision and the scroll of its last draw, once per change. Before, the report posted after a draw read the live
 * scroll, which a touch handled between that draw and the report could already have moved, so Rust could count a line
 * seen one frame before it was drawn. Revision 0 (nothing drawn, or behind the main screen's gate) is never reported.
 * Free of android.* so that the JVM runner tests it.
 */
final class DrawnScroll {
    private long drawnRev;
    private int drawnScroll;
    private long reportedRev = -1;
    private int reportedScroll = -1;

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

    /** The revision on the screen now (0: none). */
    long rev() {
        return drawnRev;
    }
}
