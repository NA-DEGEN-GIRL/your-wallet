package dev.yw.app;

import java.util.function.Predicate;

/**
 * The app's Activity a secret or approval window may be started from (spec/15 §8.4, §9.1; 2026-11-28 A3-10 review):
 * the one started last, unless it stopped or is finishing. Free of android.* so that the JVM runner tests it.
 *
 * <p>A window Rust closes and the next one it opens in the same entry arrive as two frames applied back to back
 * ({@code a_close} then {@code a_open}, {@code s_close} then {@code a_open}, {@code a_close} then {@code s_open}): the
 * window that just called {@code finish()} is still the one started last, because the Activity below it has not run
 * {@code onStart} yet. Android starts an Activity asked from a finishing one in a new task (with the window's own
 * affinity, excluded from the recent apps), where Home and the launcher icon would not bring it back. So a finishing
 * Activity is never the one to start from: the open waits as the pending one and the next {@code onStart} (the Activity
 * below coming back) takes it. Before this review Screen started from it.
 */
final class StartFrom<A> {
    private A top;

    /** An Activity of the app started: it is in front now. */
    void started(A activity) {
        top = activity;
    }

    /** An Activity of the app stopped, or (Rust closed it) called {@code finish()}: it is no longer one to start from. */
    void gone(A activity) {
        if (top == activity) {
            top = null;
        }
    }

    /** The Activity to start a window from now, or null: none started, or the one in front is finishing. */
    A from(Predicate<A> finishing) {
        A activity = top;
        return activity == null || finishing.test(activity) ? null : activity;
    }
}
