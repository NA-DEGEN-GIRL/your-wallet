package dev.yw.app;

/**
 * What one window's screenshot and screen-recording callbacks say, as Rust reads it (spec/15 §9.1; 2026-12-04 A5-6),
 * pure so the JVM tests reach it: the wire words of {@code s_capture} and {@code a_capture} (yw-android capture). A
 * screenshot is {@code shot} every time; a recording is {@code rec_on} or {@code rec_off} only when it changed; nothing
 * after the window stopped the rule (a callback already posted when it closed). The words only bring a warning band:
 * nothing is blocked or wiped, and no word does not mean no capture ({@link CaptureWatch}).
 */
final class CaptureRule {
    static final String SHOT = "shot";
    static final String REC_ON = "rec_on";
    static final String REC_OFF = "rec_off";

    private Boolean recording;
    private boolean stopped;

    /** A screenshot was taken: {@code shot}, or null after a stop. */
    String shot() {
        return stopped ? null : SHOT;
    }

    /** The recording callback said {@code visible}: the word, or null when nothing changed. */
    String recording(boolean visible) {
        if (stopped || (recording != null && recording == visible)) {
            return null;
        }
        recording = visible;
        return visible ? REC_ON : REC_OFF;
    }

    /** The window closed: no word after this. */
    void stop() {
        stopped = true;
    }
}
