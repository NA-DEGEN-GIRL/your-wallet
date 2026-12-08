package dev.yw.app;

import java.util.Arrays;
import java.util.concurrent.LinkedBlockingQueue;

/**
 * The YubiKey card thread (spec/15 §10, §3.2; 2026-12-08 A6-1): every card-lane op (15-19) runs here, never on the
 * I/O thread, so a card wait (a person who has not tapped yet) or a slow card exchange never delays a Keystore write.
 * One thread, the ops one by one in Rust's order (Rust has at most one card request waiting); a full queue answers
 * {@link IoFrame#CARD_BUSY}. A cancel (op 6) drops the queued request of its id (Rust has forgotten it).
 *
 * <p>A cancel of the request running here must end it (2026-12-08 A6-1 review, spec/15 §3.2, §10, §18 113 (7)):
 * Rust cancels a wait for a card when a lock waits or its 120 s pass, and a frame before the first one that needs a
 * reset when a lock waits, and has forgotten the id by then. A6-1 runs only the management cipher here (one block,
 * at most 5 s), so nothing is cut short yet; A6-3, whose wait blocks in {@link #serve}, ends a cancelled running
 * wait or exchange at once (reader mode off, the USB request closed), answers nothing, and lets go a card it took
 * for that id; a cancel for a wait already answered OK lets that card go too (no reset: Rust sent nothing to it).
 * Until then a running wait would hold this one thread, and every later card op behind it, until a tap or Java's
 * own end. A6-3 adds the JVM test of a cancelled running wait.
 *
 * <p>A6-1 serves the management cipher ({@link CardCipher}); the wait, the NFC and USB exchanges and the release answer
 * {@link IoFrame#CARD_UNSUPPORTED} until A6-3 adds the transports (IsoDep reader mode, UsbManager bulk pipes). Every
 * frame (an APDU may carry a PIN or a key, the cipher frame carries the management key) and every answer is zeroed
 * after use.
 */
final class CardWorker implements Runnable {
    /** The most card requests waiting here. */
    private static final int QUEUE_MAX = 4;

    private static final LinkedBlockingQueue<byte[]> QUEUE = new LinkedBlockingQueue<>(QUEUE_MAX);
    private static Thread thread;

    private CardWorker() {}

    /** Takes a valid card frame (the I/O thread); this class owns it from here. */
    static void submit(long id, byte[] frame) {
        start();
        if (!QUEUE.offer(frame)) {
            Arrays.fill(frame, (byte) 0);
            Native.ioComplete(id, IoFrame.CARD_BUSY, null);
        }
    }

    /** Drops the queued request of id (a cancel frame). A request already running ends by its own answer. */
    static void cancel(long id) {
        for (byte[] frame : QUEUE.toArray(new byte[0][])) {
            if (IoFrame.id(frame) == id && QUEUE.remove(frame)) {
                Arrays.fill(frame, (byte) 0);
            }
        }
    }

    /**
     * Starts the card thread once. The field is set only after {@link Thread#start} returned (2026-12-08 A6-1
     * review): before, a start that threw left a thread that never ran in it, and every later card frame was queued
     * for nobody until its Rust deadline; now the next submit tries again.
     */
    private static synchronized void start() {
        if (thread == null) {
            Thread started = new Thread(new CardWorker(), "card");
            started.setDaemon(true);
            started.start();
            thread = started;
        }
    }

    @Override
    public void run() {
        while (true) {
            byte[] frame;
            try {
                frame = QUEUE.take();
            } catch (InterruptedException interrupted) {
                continue;
            }
            serve(frame);
        }
    }

    private static void serve(byte[] frame) {
        long id = IoFrame.id(frame);
        int status = IoFrame.CARD_UNSUPPORTED;
        byte[] body = null;
        try {
            if (IoFrame.op(frame) == IoFrame.OP_CARD_CIPHER) {
                body = CardCipher.run(frame);
                status = body == null ? IoFrame.OTHER : IoFrame.OK;
            }
        } catch (Throwable error) {
            status = IoFrame.OTHER;
            body = null;
        } finally {
            Arrays.fill(frame, (byte) 0);
        }
        try {
            Native.ioComplete(id, status, body);
        } finally {
            if (body != null) {
                Arrays.fill(body, (byte) 0);
            }
        }
    }
}
