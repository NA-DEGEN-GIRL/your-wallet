package dev.yw.app;

import android.app.Activity;

/**
 * The wallet Activity in front for the YubiKey (spec/15 §10; 2026-12-08 A6-3): the main screen and the secret
 * windows report their resume and pause. NFC reader mode lives on this Activity only while it is resumed
 * ({@link NfcReader}), and the USB permission window is asked for only while one is ({@link UsbCcid}): no card is read
 * and no system window is raised from the background. The approval window does not take part (a card job runs after
 * it closed). Main thread only.
 */
final class CardFront {
    private static Activity resumed;

    private CardFront() {}

    /** The Activity resumed (main thread). */
    static void resumed(Activity activity) {
        resumed = activity;
        NfcReader.front(activity);
    }

    /** The Activity paused (main thread); another one's pause leaves the current one. */
    static void paused(Activity activity) {
        if (resumed == activity) {
            resumed = null;
            NfcReader.front(null);
        }
    }

    /** Whether a wallet Activity is in front (any thread: a racy read is only a later ask). */
    static boolean inFront() {
        return resumed != null;
    }
}
