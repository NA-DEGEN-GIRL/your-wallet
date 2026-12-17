package dev.yw.app;

import android.app.Activity;

/**
 * The wallet Activity in front for the YubiKey (spec/15 §10; 2026-12-08 A6-3): the main screen and the secret
 * windows report their resume and pause. NFC reader mode lives on this Activity only while it is resumed
 * ({@link NfcReader}), and the USB permission window is asked for only while one is ({@link UsbCcid}): no tag is
 * read and no system window is raised from the background. A USB device the person already permitted is opened and
 * used whenever a card wait runs, in front or not (2026-12-08 A6-3 review: before, this said no card is read from the
 * background). The approval window does not take part (a card job runs after it closed). Written on the main thread;
 * {@link #inFront} is read on the card thread.
 */
final class CardFront {
    /** Volatile: the card thread reads it (2026-12-08 A6-3 review; before, a plain field). */
    private static volatile Activity resumed;

    private CardFront() {}

    /** The Activity resumed (main thread). */
    static void resumed(Activity activity) {
        resumed = activity;
        NfcReader.front(activity);
    }

    /** The Activity paused (main thread, before {@code super.onPause}); another one's pause leaves the current one. */
    static void paused(Activity activity) {
        if (resumed == activity) {
            resumed = null;
            NfcReader.front(null);
        }
    }

    /**
     * Whether a wallet Activity is in front (any thread). One that is finishing is not (2026-12-17, Fold field report: a
     * W11 Rust closed after its PIN stays resumed for a moment, and the USB permission window asked from it then lay
     * under the main screen {@link CardRaise} brought up; before, any resumed one counted).
     */
    static boolean inFront() {
        Activity activity = resumed;
        return activity != null && !activity.isFinishing();
    }
}
