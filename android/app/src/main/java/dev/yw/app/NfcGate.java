package dev.yw.app;

/**
 * When NFC reader mode is on (spec/15 §10; 2026-12-08 A6-3), platform-neutral and JVM-tested. Reader mode
 * ({@code FLAG_READER_SKIP_NDEF_CHECK}: the YubiKey's OTP NDEF never opens a browser) is on only while a wallet
 * Activity is in front and a card step needs the tap: a wait that takes NFC runs, a tag found by it is held, or for
 * {@link #LINGER_MS} after that tag was let go (so a YubiKey still on the phone is not read by the system's NFC
 * dispatch, whose NDEF URL would open a browser). A tag is taken only while a wait runs and none is held: outside a
 * card step reader mode is off (or lingers and ignores every tag). In the background reader mode is never on
 * ({@link NfcReader} turns it off as the Activity pauses).
 *
 * <p>2026-12-08 A6-3 review: the found tag lives here, under the gate's lock ({@link #offer}, {@link #take}). It is
 * kept only while a wait takes tags, and dropped when a wait starts or ends and when the Activity leaves the front;
 * {@link #take} asks the gate again and marks the tag held in the same step. Before, the tag was kept beside the gate
 * after an unlocked check, so a tag found as a wait ended could be served to the next wait without its own tap, and
 * one found just before a pause was still connected.
 *
 * @param <T> the tag ({@code android.nfc.Tag}; any object in the JVM tests)
 */
final class NfcGate<T> {
    static final long LINGER_MS = 3_000;

    private int waiting;
    private boolean held;
    private boolean front;
    private long lingerUntil = Long.MIN_VALUE;
    private T found;

    synchronized void front(boolean front) {
        this.front = front;
        if (!front) {
            found = null;
        }
    }

    synchronized void waiting(boolean on) {
        waiting = Math.max(0, waiting + (on ? 1 : -1));
        found = null;
    }

    synchronized void held(boolean on, long now) {
        if (held && !on) {
            lingerUntil = now + LINGER_MS;
        }
        held = on;
    }

    /** Whether reader mode should be on now. */
    synchronized boolean wanted(long now) {
        return front && (waiting > 0 || held || now < lingerUntil);
    }

    /** Whether a discovered tag is taken (a wait runs, no tag is held, a wallet Activity is in front). */
    synchronized boolean takesTag() {
        return front && waiting > 0 && !held;
    }

    /** A discovered tag: kept for the running wait only when one takes it now; whether it was kept. */
    synchronized boolean offer(T tag) {
        if (!takesTag()) {
            return false;
        }
        found = tag;
        return true;
    }

    /**
     * The kept tag for the running wait, now held (the caller lets it go with {@code held(false, now)}), or null when
     * there is none or the gate no longer takes tags.
     */
    synchronized T take() {
        T tag = found;
        found = null;
        if (tag == null || !takesTag()) {
            return null;
        }
        held = true;
        return tag;
    }

    /** When the linger ends (to look again then), or Long.MIN_VALUE. */
    synchronized long lingerUntil() {
        return lingerUntil;
    }
}
