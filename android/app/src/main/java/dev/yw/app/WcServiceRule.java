package dev.yw.app;

/**
 * Whether the short foreground service of a WalletConnect answer may run (2026-12-11 A7-2, spec/15 §12.1): a start
 * (Rust's {@code wc_service} with {@code on}, sent only while the app is in front, at the press that approved a
 * WalletConnect request) wants it for at most {@link #CAP_MS}; Rust's end, the three minutes, or the system's own
 * short-service time-out end it. A service whose start the system delivers after its end only meets the
 * startForeground contract and stops at once. Every start is numbered, so the cap of an earlier start never ends a
 * later one. Free of android.* so that the JVM runner tests it.
 */
final class WcServiceRule {
    /** The longest the service runs after a start (the shortService budget; Rust holds the answer as long). */
    static final long CAP_MS = 180_000L;

    private long starts;
    private boolean wanted;
    private long startedAt;

    /** A start at uptime {@code now}: its number, which its cap names. */
    long start(long now) {
        starts++;
        wanted = true;
        startedAt = now;
        return starts;
    }

    /**
     * A start at uptime {@code now} while the service {@code running} (2026-12-11 A7-2 review): a start that comes
     * while a running service is still wanted (Rust's resync sends its state again) is a repeat — 0, and the first
     * start's number, time and cap stay, so repeated starts never push the three minutes on; otherwise
     * {@link #start(long)}.
     */
    long start(long now, boolean running) {
        if (running && keep(now)) {
            return 0;
        }
        return start(now);
    }

    /** Rust's end, the system's time-out, or a start the system refused. */
    void end() {
        wanted = false;
    }

    /** The cap of start {@code number} fired: whether it ended the service (no later start came). */
    boolean capped(long number) {
        if (number != starts || !wanted) {
            return false;
        }
        wanted = false;
        return true;
    }

    /** Whether the service may keep running at uptime {@code now}. */
    boolean keep(long now) {
        return wanted && now >= startedAt && now - startedAt < CAP_MS;
    }
}
