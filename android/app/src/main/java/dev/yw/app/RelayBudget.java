package dev.yw.app;

import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * The main process's bound on page messages between its Binder threads and its main thread (spec/15 §7.4, §18 103 (8);
 * 2026-12-05 A4-6 review). A {@code MESSAGE} frame is up to 1 MiB, copied out of the transaction (or its shared region)
 * into a new array and posted to the main thread; a text above 64 KiB travels as a file descriptor, so oneway Binder
 * flow control does not hold it back. While the main thread is busy, an ordinary page in an honest {@code :browser}
 * could otherwise pile those copies up in the DEK process's heap until it is killed.
 *
 * <p>So a Binder thread {@link #reserve}s, before it reads a message, one of {@link #FRAMES_MAX} places and
 * {@link RelayFrame#MESSAGE_MAX} bytes of {@link #BYTES_MAX}; when either is used up the message is dropped unread and
 * counted (the page's request ends at its deadline). After the read the reservation shrinks to the text's length
 * ({@link #fit}); the main thread {@link #release}s it when it has handled the frame. Reserving the most first keeps the
 * bound exact however many Binder threads read at once. Thread-safe; tested by the JVM runner.
 */
final class RelayBudget {
    /** Messages read and not yet handled by the main thread. */
    static final int FRAMES_MAX = 64;
    /** Their bytes (each reserved at {@link RelayFrame#MESSAGE_MAX} until it is read). */
    static final long BYTES_MAX = 8L * 1024 * 1024;

    private final AtomicInteger frames = new AtomicInteger();
    private final AtomicLong bytes = new AtomicLong();
    private final AtomicInteger refused = new AtomicInteger();

    /** Before a message is read: false (and counted) when the bound is used up — drop it unread. */
    boolean reserve() {
        if (frames.incrementAndGet() > FRAMES_MAX) {
            frames.decrementAndGet();
            refused.incrementAndGet();
            return false;
        }
        if (bytes.addAndGet(RelayFrame.MESSAGE_MAX) > BYTES_MAX) {
            bytes.addAndGet(-RelayFrame.MESSAGE_MAX);
            frames.decrementAndGet();
            refused.incrementAndGet();
            return false;
        }
        return true;
    }

    /** After the read: the reservation becomes the text's {@code length} (0 for a frame that was not read whole). */
    void fit(int length) {
        bytes.addAndGet((long) Math.max(0, Math.min(length, RelayFrame.MESSAGE_MAX)) - RelayFrame.MESSAGE_MAX);
    }

    /** The main thread handled a message of {@code length} (as passed to {@link #fit}). */
    void release(int length) {
        bytes.addAndGet(-(long) Math.max(0, Math.min(length, RelayFrame.MESSAGE_MAX)));
        frames.decrementAndGet();
    }

    int frames() {
        return frames.get();
    }

    long bytes() {
        return bytes.get();
    }

    int refused() {
        return refused.get();
    }
}
