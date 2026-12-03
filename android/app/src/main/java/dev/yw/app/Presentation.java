package dev.yw.app;

/**
 * What one window's trusted-presentation listener says, as Rust reads it (spec/15 §8.2, §18 93; 2026-12-03 A3-13f,
 * 주인 위임 결정(2026-12-03)): pure, so the JVM tests reach it. From API 35 each approval and secret window registers a
 * listener ({@link PresentationWatch}) with the thresholds below; this class turns its callbacks into the wire words
 * Rust takes ({@code a_present}, {@code s_present}: {@code on}, {@code off}, {@code fail}), each only when it changes,
 * nothing after a failure (no listener is left) and nothing after the window stopped it (a callback already posted to
 * the main thread when the window closed). Rust decides what a word does (yw-android presentation): a window opened on
 * API 35+ is covered until its first {@code on}; Java never decides that a window is shown.
 */
final class Presentation {
    /** The first API level with WindowManager.registerTrustedPresentationListener. */
    static final int SDK = 35;
    /** The window's alpha must be whole. */
    static final float MIN_ALPHA = 1f;
    /** Every pixel of the window must be drawn: another window over any part of it (a PiP window) is not. */
    static final float MIN_FRACTION = 1f;
    /** How long the window must stay so before {@code on} (the system's debounce). */
    static final int STABLE_MS = 500;

    static final String ON = "on";
    static final String OFF = "off";
    static final String FAIL = "fail";

    private Boolean last;
    private boolean failed;
    private boolean stopped;

    /** The listener reported {@code shown}: the word to send, or null when nothing changed. */
    String reported(boolean shown) {
        if (failed || stopped || (last != null && last == shown)) {
            return null;
        }
        last = shown;
        return shown ? ON : OFF;
    }

    /** The listener could not be registered: {@code fail} once (null after a stop or a failure). */
    String failed() {
        if (failed || stopped) {
            return null;
        }
        failed = true;
        return FAIL;
    }

    /** The window closed: no word after this. */
    void stop() {
        stopped = true;
    }
}
