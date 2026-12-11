package dev.yw.app;

/**
 * A WalletConnect pairing link Java holds for Rust (spec/15 §12.2, §3.2; 2026-12-11 A7-3, 주인 위임 결정(2026-11-26)),
 * pure so the JVM tests reach it. A {@code wc:} link another app opened ({@link LinkActivity}, off until its switch is
 * on) or a page of the in-app browser followed after a tap ({@code :browser} relays it, {@link RelayFrame#WC_LINK})
 * is held here once; Rust is told only that one is there ({@code wc_offer}, no text) and asks for it by a hand-over id
 * ({@code wc_read}), which {@link #take} answers through {@code Native.ioComplete} as UTF-16LE bytes — the link holds
 * the pairing {@code symKey}, so it never goes through {@code Native.call}. Only prefill follows: the person presses
 * {@code 연결} on the wallet's screen.
 *
 * <p>{@link #shape} keeps out anything that is not a {@code wc:} link of at most {@link #UNITS_MAX} printable ASCII
 * units (Rust checks it again, and parses it as a pairing link); a newer offer replaces the held one, and one not taken
 * within {@link #HOLD_MS} is wiped. The text arrived as a {@code String} (the intent's data, WebView's URL) that no code
 * can wipe: the residual of spec/15 §2.4. Thread-safe (the main thread and the relay's binder threads).
 */
final class PairLink {
    /** The most UTF-16 units a link may have (yw-engine {@code walletconnect::pairing::LINK_UNITS_MAX}). */
    static final int UNITS_MAX = 2_048;
    /** How long a held link waits for Rust's {@code wc_read} before it is wiped (ms, an uptime clock). */
    static final long HOLD_MS = 10_000;
    /**
     * The shortest time between two links of one source that the main process takes (ms): {@code :browser}'s relay and,
     * since the 2026-12-11 A7-3 review, {@link LinkActivity}'s hand-overs (before, other apps had no limit).
     */
    static final long LINK_GAP_MS = 1_000;
    /** The {@code from} words of {@code wc_offer}. */
    static final String FROM_APP = "app";
    static final String FROM_BROWSER = "browser";

    private PairLink() {}

    /** Whether {@code text} can be held: 1 to {@link #UNITS_MAX} units of printable ASCII that start with {@code wc:}. */
    static boolean shape(CharSequence text) {
        if (text == null || text.length() < 4 || text.length() > UNITS_MAX) {
            return false;
        }
        for (int at = 0; at < text.length(); at++) {
            char unit = text.charAt(at);
            if (unit < 0x21 || unit > 0x7E) {
                return false;
            }
        }
        return Character.toLowerCase(text.charAt(0)) == 'w'
                && Character.toLowerCase(text.charAt(1)) == 'c'
                && text.charAt(2) == ':';
    }

    /** The bytes of {@code ascii} as UTF-16 units (no {@code String}; the caller wipes them); null for null. */
    static char[] units(byte[] ascii) {
        if (ascii == null) {
            return null;
        }
        char[] units = new char[ascii.length];
        for (int at = 0; at < ascii.length; at++) {
            units[at] = (char) (ascii[at] & 0xFF);
        }
        return units;
    }

    /** Fills {@code units} with zeros (null: nothing). */
    static void wipe(char[] units) {
        if (units != null) {
            java.util.Arrays.fill(units, '\0');
        }
    }

    /** Whether a link of one source arriving at {@code nowMs} is taken when its source's last was taken at {@code lastMs}. */
    static boolean linkDue(long lastMs, long nowMs) {
        return lastMs < 0 || (nowMs >= lastMs && nowMs - lastMs >= LINK_GAP_MS);
    }

    /** The one held link. */
    static final class Inbox {
        private byte[] held;
        private long heldAt;

        /** Holds {@code text} (of {@link #shape}) at {@code nowMs}, wiping a held one; false when it has no shape. */
        synchronized boolean offer(CharSequence text, long nowMs) {
            if (!shape(text)) {
                return false;
            }
            ClipText.wipe(held);
            held = ClipText.utf16le(text);
            heldAt = nowMs;
            return true;
        }

        /**
         * The held link as UTF-16LE bytes, taken once (the caller wipes them after the answer); null when none is held
         * or it waited {@link #HOLD_MS} or more (then it is wiped).
         */
        synchronized byte[] take(long nowMs) {
            byte[] out = held;
            held = null;
            if (out != null && (nowMs < heldAt || nowMs - heldAt >= HOLD_MS)) {
                ClipText.wipe(out);
                return null;
            }
            return out;
        }

        /** Wipes a held link (a timer, the main process's end of a link). */
        synchronized void wipe() {
            ClipText.wipe(held);
            held = null;
        }

        /** Whether a link is held (tests). */
        synchronized boolean holds() {
            return held != null;
        }
    }
}
