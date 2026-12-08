package dev.yw.app;

/**
 * When NFC reader mode is on (spec/15 §10; 2026-12-08 A6-3), platform-neutral and JVM-tested. Reader mode
 * ({@code FLAG_READER_SKIP_NDEF_CHECK}: the YubiKey's OTP NDEF never opens a browser) is on only while a wallet
 * Activity is in front and a card step needs the tap: a wait that takes NFC runs, a tag found by it is held, or for
 * {@link #LINGER_MS} after that tag was let go (so a YubiKey still on the phone is not read by the system's NFC
 * dispatch, whose NDEF URL would open a browser). A tag is taken only while a wait runs and none is held: outside a
 * card step reader mode is off (or lingers and ignores every tag). In the background reader mode is never on (the
 * system also turns it off when the Activity pauses).
 */
final class NfcGate {
    static final long LINGER_MS = 3_000;

    private int waiting;
    private boolean held;
    private boolean front;
    private long lingerUntil = Long.MIN_VALUE;

    synchronized void front(boolean front) {
        this.front = front;
    }

    synchronized void waiting(boolean on) {
        waiting = Math.max(0, waiting + (on ? 1 : -1));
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

    /** When the linger ends (to look again then), or Long.MIN_VALUE. */
    synchronized long lingerUntil() {
        return lingerUntil;
    }
}
