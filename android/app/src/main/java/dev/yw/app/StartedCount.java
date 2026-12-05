package dev.yw.app;

/**
 * The app's started-Activity count (spec/15 §5.4; 2026-12-05 A4-6, §18 103): the main process's Activities, counted
 * here one by one, and the in-app browser's in {@code :browser}, which that process sends as an absolute number over
 * the relay link ({@link RelayFrame#COUNT}). The app is in the front while either is above 0 and goes to the background
 * when both are 0: browsing is not leaving the app, so the background lock (§5.4, 1 min) does not run while the user
 * reads a page — but nothing {@code :browser} sends is an input either, so the idle clock (spec/04 §5) still runs
 * (D28: no WebView input reaches Rust). When the link dies, the browser's count is 0 ({@link #browser}(0)): a dead
 * {@code :browser} holds the app in the front no longer. Before A4-6 this was {@code SecretWindows.started/stopped},
 * the main process only. Platform-neutral: tested by the JVM runner.
 */
final class StartedCount {
    /** No change of the app's place. */
    static final int NONE = 0;
    /** The app came to the front: send {@code life front}. */
    static final int FRONT = 1;
    /** The app went to the background: send {@code life back}. */
    static final int BACK = -1;

    private int main;
    private int browser;

    /** A main-process Activity started. */
    int mainStarted() {
        boolean before = front();
        main++;
        return change(before);
    }

    /** A main-process Activity stopped (never below 0). */
    int mainStopped() {
        if (main == 0) {
            return NONE;
        }
        boolean before = front();
        main--;
        return change(before);
    }

    /** {@code :browser}'s count now (0 when its link is gone; a value outside 0..COUNT_MAX is never passed). */
    int browser(int count) {
        boolean before = front();
        browser = Math.max(0, Math.min(count, RelayFrame.COUNT_MAX));
        return change(before);
    }

    boolean front() {
        return main > 0 || browser > 0;
    }

    int browserCount() {
        return browser;
    }

    /**
     * Whether only {@code :browser} is in front (2026-12-05 A4-7 review, spec/15 §5.4, §18 105 (2)): no Activity of the
     * main process is started, so none sends the main timer's tick, and {@link Screen} sends it itself.
     */
    boolean browserOnly() {
        return main == 0 && browser > 0;
    }

    private int change(boolean before) {
        boolean now = front();
        return before == now ? NONE : now ? FRONT : BACK;
    }
}
