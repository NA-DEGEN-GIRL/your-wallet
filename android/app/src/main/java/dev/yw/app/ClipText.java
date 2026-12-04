package dev.yw.app;

import java.util.Arrays;

/**
 * A paste's text as Rust takes it (spec/15 §9.4, §3.2; 2026-12-04 A5-6, 주인 위임 결정(2026-11-26)), pure so the JVM
 * tests reach it. The clipboard's text becomes UTF-16LE bytes that {@link Native#ioComplete} hands to the paste id
 * Rust asked for ({@code s_paste}); it never goes through {@link Native#call} or any JSON. The caller fills the bytes
 * with zeros right after the answer. An empty text is {@link IoFrame#CLIP_EMPTY}, one longer than
 * {@link #UNITS_MAX} UTF-16 units is {@link IoFrame#CLIP_TOO_LONG} (Rust checks both again).
 */
final class ClipText {
    /** The most UTF-16 units a paste carries (yw-android clip::PASTE_UNITS_MAX). */
    static final int UNITS_MAX = 4_096;

    private ClipText() {}

    /** The answer status of {@code text}: OK, or empty, or too long. */
    static int status(CharSequence text) {
        if (text == null || text.length() == 0) {
            return IoFrame.CLIP_EMPTY;
        }
        return text.length() > UNITS_MAX ? IoFrame.CLIP_TOO_LONG : IoFrame.OK;
    }

    /** {@code text} as UTF-16LE bytes (only for a status OK text; the caller wipes them). */
    static byte[] utf16le(CharSequence text) {
        int length = text.length();
        byte[] out = new byte[length * 2];
        for (int at = 0; at < length; at++) {
            char unit = text.charAt(at);
            out[at * 2] = (byte) unit;
            out[at * 2 + 1] = (byte) (unit >>> 8);
        }
        return out;
    }

    /** Fills {@code bytes} with zeros (null: nothing). */
    static void wipe(byte[] bytes) {
        if (bytes != null) {
            Arrays.fill(bytes, (byte) 0);
        }
    }
}
