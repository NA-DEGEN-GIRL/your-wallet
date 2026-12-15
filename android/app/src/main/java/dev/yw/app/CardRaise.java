package dev.yw.app;

/**
 * The main screen in front for a YubiKey wait asked from the in-app browser (spec/15 §10 'A6 단계 검토의 몫'; 2026-12-09
 * android-a6 phase review, 주인 위임 결정(2026-11-26)). A dApp request of a page in {@code :browser} goes through the
 * approval window and then W11, each in a task of its own (A4-7); when the PIN is submitted W11 closes and the tab is
 * in front again. No wallet Activity is resumed then ({@link CardFront}), so NFC reader mode would never turn on, the
 * USB permission window would never be asked, a tap would fall through to the system's NDEF dispatch (the YubiKey's
 * OTP URL in a browser, which {@code FLAG_READER_SKIP_NDEF_CHECK} is there to stop), and the hold notice and
 * {@code YubiKey 기다림 취소} would sit on a main screen nobody sees: the step ended unsigned at its 120 s bound.
 *
 * <p>So while Rust says a one-tap job waits for the card ({@code card_wait} on), the first moment only {@code :browser}
 * is in front ({@link StartedCount#browserOnly}: no main-process Activity started, the closing W11 stopped) the main
 * screen is raised, once per wait ({@link #RAISE}). When the wait ends ({@code card_wait} off) the tab comes back
 * ({@link #RETURN}) only if this wait raised the main screen and no secret or approval window is live or starting (a
 * refused PIN reopens W11 over the main screen in the same batch; the tab must not cover it). Nothing here is a
 * secret, and the decision never starts a window of its own. Free of android.* so that the JVM runner tests it.
 */
final class CardRaise {
    /** Nothing to do. */
    static final int NONE = 0;
    /** Bring the main screen in front (Screen.raiseMain). */
    static final int RAISE = 1;
    /** Bring the in-app browser's tab back over the main screen (Screen.openBrowser(null)). */
    static final int RETURN = 2;

    private boolean waiting;
    private boolean raised;

    /** During the wait, swallow external keyboard input (including OTP Enter) before any control sees it. */
    static boolean blocksKey(boolean external, boolean keyboard, boolean back) {
        return external && keyboard && !back;
    }

    /** The same Rust wait that controls automatic foregrounding. */
    boolean waiting() {
        return waiting;
    }

    /**
     * Rust's {@code card_wait} frame: {@code on}, with whether only {@code :browser} is in front now and whether a
     * secret or approval window is live, starting or pending.
     */
    int wait(boolean on, boolean browserOnly, boolean windowsBusy) {
        if (on) {
            if (!waiting) {
                waiting = true;
                raised = false;
            }
            return placed(browserOnly);
        }
        boolean back = waiting && raised && !windowsBusy;
        waiting = false;
        raised = false;
        return back ? RETURN : NONE;
    }

    /** The app's started Activities changed (a main-process Activity stopped, or {@code :browser}'s count). */
    int placed(boolean browserOnly) {
        if (waiting && !raised && browserOnly) {
            raised = true;
            return RAISE;
        }
        return NONE;
    }
}
