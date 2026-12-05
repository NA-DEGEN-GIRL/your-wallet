package dev.yw.app;

/**
 * One in-app browser tab's bound on the page messages it relays (spec/15 §7.4, §18 103 (8); 2026-12-05 A4-6 review):
 * a token bucket of messages ({@link #PER_SECOND} a second, {@link #BURST} at once — the extension background's rate,
 * spec/05) and one of bytes ({@link #BYTES_PER_SECOND} a second, {@link #BYTES_BURST} at once). A message past either is
 * dropped with no answer (the page's request ends at its deadline), before it is sent: a page cannot stream large
 * messages into the main process faster than this, which keeps the main process's Binder space and its waiting copies
 * ({@link RelayBudget}) from filling with one page's traffic. Not thread-safe (the tab's main thread); tested by the JVM
 * runner.
 */
final class PageRate {
    static final int PER_SECOND = 40;
    static final int BURST = 80;
    static final long BYTES_PER_SECOND = 4L * 1024 * 1024;
    static final long BYTES_BURST = 8L * 1024 * 1024;

    private double messages = BURST;
    private double bytes = BYTES_BURST;
    private long at;
    private boolean begun;

    /** Whether a message of {@code length} bytes may be relayed at {@code now} (ms, monotonic); takes it if so. */
    boolean take(int length, long now) {
        if (!begun) {
            begun = true;
            at = now;
        }
        long elapsed = Math.max(0, now - at);
        at = Math.max(at, now);
        messages = Math.min(BURST, messages + elapsed * (double) PER_SECOND / 1_000);
        bytes = Math.min(BYTES_BURST, bytes + elapsed * (double) BYTES_PER_SECOND / 1_000);
        if (messages < 1 || bytes < length) {
            return false;
        }
        messages -= 1;
        bytes -= length;
        return true;
    }
}
