package dev.yw.app;

import java.util.Arrays;
import java.util.ArrayDeque;

/**
 * The card thread's rules (spec/15 §10, §3.2; 2026-12-08 A6-3), platform-neutral and JVM-tested: one thread serves the
 * card-lane ops (15-19) one by one in Rust's order; the transports are behind {@link Ports} (Android: NFC reader mode
 * and USB CCID, {@link CardWorker}; a -DeviceTest APK: the loopback, {@link CardLoop}); the answers go to a
 * {@link Sink} (Android: {@code Native.ioComplete}).
 *
 * <p>The card a wait found is held here until Rust lets it go (op 18) or a later wait replaces it (then it is let go
 * with a reset: Rust has forgotten it, and a reset is never wrong). An exchange with no card held answers
 * {@link IoFrame#CARD_GONE}; an exchange of the other transport's op {@link IoFrame#BAD_REQUEST}. A card that left
 * (the tag out of the field, the USB device unplugged) is let go and answers {@link IoFrame#CARD_GONE}.
 *
 * <p>A cancel (op 6, spec/15 §18 113 (7)): a queued request of its id is dropped (zeroed, no answer); the running one is
 * aborted at once ({@link Abort}: a wait stops polling, an NFC frame's tag is closed, a USB read is cancelled) and gets
 * no answer — a card a wait found for it in the same moment is let go (no reset: nothing was sent to it); and a
 * cancel of a wait already answered OK lets that card go (Rust dropped the answer; spec/15 §3.2). Every frame and every
 * answer body is zeroed after use.
 */
final class CardLane implements Runnable {
    /** The most card requests waiting here (Rust has at most one, yw-android io_request CARD_QUEUE_MAX). */
    static final int QUEUE_MAX = 4;

    /** The answer of a request. */
    interface Sink {
        void complete(long id, int status, byte[] body);
    }

    /** A transport's failure: a card-lane status ({@link IoFrame#CARD_GONE}, ..., or {@link IoFrame#OTHER}). */
    static final class Fault extends Exception {
        private static final long serialVersionUID = 1L;
        final int status;

        Fault(int status) {
            super(null, null, false, false);
            this.status = status;
        }
    }

    /**
     * The running request's abort, set by a cancel of its id. A transport polls it ({@link #pause}) and may hang a hook
     * on it that ends a blocking platform call from the cancelling thread ({@link #onSet}).
     */
    static final class Abort {
        private boolean set;
        private Runnable hook;

        synchronized boolean isSet() {
            return set;
        }

        /** Sets it; the hook to run (outside any lock), or null. */
        synchronized Runnable trip() {
            if (set) {
                return null;
            }
            set = true;
            notifyAll();
            Runnable run = hook;
            hook = null;
            return run;
        }

        /** Sets it and runs its hook. */
        void set() {
            Runnable run = trip();
            if (run != null) {
                run.run();
            }
        }

        /** Hangs hook (null: none); when already set, runs it at once. */
        void onSet(Runnable hook) {
            boolean now;
            synchronized (this) {
                now = set;
                this.hook = now ? null : hook;
            }
            if (now && hook != null) {
                hook.run();
            }
        }

        /** Waits up to ms or until set; whether it is set. */
        synchronized boolean pause(long ms) {
            long end = System.nanoTime() + ms * 1_000_000L;
            while (!set) {
                long left = (end - System.nanoTime()) / 1_000_000L;
                if (left <= 0) {
                    break;
                }
                try {
                    wait(left);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
            return set;
        }
    }

    /** A card a transport found. */
    interface Link {
        /** {@link IoFrame#KIND_NFC}, {@link IoFrame#KIND_USB} or {@link IoFrame#KIND_USB_READER}. */
        int kind();

        /** The wait's answer body: kind ‖ facts (yw-android card_io). A fresh array. */
        byte[] facts();

        /** One NFC frame or USB bulk message (an empty one: read again); the answer, a fresh array. */
        byte[] exchange(byte[] body, Abort abort) throws Fault;

        /**
         * Lets the card go with the release flags ({@link IoFrame#RELEASE_RESET}, ...). Never throws. False when a part
         * of it failed (a USB power-off or interface release; 2026-12-08 A6-3 review): the release then answers
         * {@link IoFrame#OTHER}, which Rust logs ({@code card.release_failed}), and the card is let go all the same.
         */
        boolean release(int flags);
    }

    /** The transports. */
    interface Ports {
        /** Waits for a card of the allow bits until abort: the card, or null when aborted. */
        Link await(int allow, Abort abort) throws Fault;
    }

    private final Ports ports;
    private final Sink sink;
    private final ArrayDeque<byte[]> queue = new ArrayDeque<>(QUEUE_MAX);
    private final Object lock = new Object();
    /** Under lock: the request running, its abort, the wait whose card is held, a release a cancel asked for. */
    private long runningId = -1;
    private Abort runningAbort;
    private long heldBy = -1;
    private long releaseFor = -1;
    /** The card held (the card thread only). */
    private Link held;
    private Thread thread;

    private final java.util.function.LongConsumer beforeServe;

    CardLane(Ports ports, Sink sink) {
        this(ports, sink, id -> {});
    }

    // JVM tests pause here after the running abort is visible and before any transport call.
    CardLane(Ports ports, Sink sink, java.util.function.LongConsumer beforeServe) {
        this.beforeServe = beforeServe;
        this.ports = ports;
        this.sink = sink;
    }

    /** Takes a valid card frame; this lane owns it from here. */
    void submit(long id, byte[] frame) {
        start();
        synchronized (lock) {
            if (queue.size() < QUEUE_MAX) {
                queue.addLast(frame);
                lock.notifyAll();
                return;
            }
        }
        Arrays.fill(frame, (byte) 0);
        sink.complete(id, IoFrame.CARD_BUSY, null);
    }

    /** A cancel frame of id (class doc). Never answered. */
    void cancel(long id) {
        Runnable hook = null;
        synchronized (lock) {
            queue.removeIf(frame -> {
                if (IoFrame.id(frame) != id) {
                    return false;
                }
                Arrays.fill(frame, (byte) 0);
                return true;
            });
            if (runningId == id && runningAbort != null) {
                hook = runningAbort.trip();
            } else if (heldBy == id) {
                releaseFor = id;
                lock.notifyAll();
            }
        }
        if (hook != null) {
            hook.run();
        }
    }

    /**
     * Starts the card thread once. The field is set only after {@link Thread#start} returned (2026-12-08 A6-1 review):
     * a start that threw is tried again by the next submit.
     */
    synchronized void start() {
        if (thread == null) {
            Thread started = new Thread(this, "card");
            started.setDaemon(true);
            started.start();
            thread = started;
        }
    }

    @Override
    public void run() {
        while (true) {
            byte[] frame;
            Abort abort = new Abort();
            synchronized (lock) {
                while (queue.isEmpty() && releaseFor == -1) {
                    try {
                        lock.wait();
                    } catch (InterruptedException interrupted) {
                        // Recheck both conditions under the lock.
                    }
                }
                // 2026-12-15: a cancel must always see either the queued frame or its abort.
                frame = queue.pollFirst();
                if (frame != null) {
                    runningId = IoFrame.id(frame);
                    runningAbort = abort;
                }
            }
            releaseIfAsked();
            if (frame != null) {
                beforeServe.accept(IoFrame.id(frame));
                serve(frame, abort);
            }
        }
    }

    private void releaseIfAsked() {
        boolean release;
        synchronized (lock) {
            release = releaseFor != -1 && releaseFor == heldBy;
            releaseFor = -1;
        }
        if (release) {
            letGo(0);
        }
    }

    /** Lets the held card go with flags (no card: nothing); false when the release reported a failed part. */
    private boolean letGo(int flags) {
        Link link = held;
        held = null;
        synchronized (lock) {
            heldBy = -1;
        }
        if (link != null) {
            try {
                return link.release(flags);
            } catch (Throwable failed) {
                // A release never fails the lane; the platform's own end follows.
                return false;
            }
        }
        return true;
    }

    private void serve(byte[] frame, Abort abort) {
        long id = IoFrame.id(frame);
        int op = IoFrame.op(frame);
        int status = IoFrame.OTHER;
        byte[] body = null;
        Link found = null;
        try {
            switch (op) {
                case IoFrame.OP_CARD_WAIT:
                    if (held != null) {
                        // Rust forgot the card it held: a reset is never wrong.
                        letGo(IoFrame.RELEASE_RESET);
                    }
                    found = ports.await(frame[IoFrame.HEADER] & 0xff, abort);
                    if (found != null) {
                        body = found.facts();
                        status = IoFrame.OK;
                    }
                    break;
                case IoFrame.OP_CARD_NFC:
                case IoFrame.OP_CARD_USB:
                    status = exchange(op, frame, abort);
                    if (status == IoFrame.OK) {
                        body = lastAnswer;
                    }
                    lastAnswer = null;
                    break;
                case IoFrame.OP_CARD_RELEASE:
                    status = letGo(frame[IoFrame.HEADER] & 0xff) ? IoFrame.OK : IoFrame.OTHER;
                    break;
                case IoFrame.OP_CARD_CIPHER:
                    // 2026-12-09 A6-4 (spec/15 §10): a session on the -DeviceTest loopback asks the
                    // loopback's emulator, whose management-key check is its own toy cipher; every
                    // other session asks the platform's provider (the loopback's cipher probe too).
                    Link session = held;
                    body = session instanceof CardLoop.Loop
                            ? ((CardLoop.Loop) session).cipher(frame)
                            : CardCipher.run(frame);
                    status = body == null ? IoFrame.OTHER : IoFrame.OK;
                    break;
                default:
                    status = IoFrame.BAD_REQUEST;
                    break;
            }
        } catch (Fault fault) {
            status = fault.status;
        } catch (Throwable error) {
            status = IoFrame.OTHER;
            zero(body);
            body = null;
        } finally {
            Arrays.fill(frame, (byte) 0);
        }
        boolean aborted;
        synchronized (lock) {
            aborted = abort.isSet();
            runningId = -1;
            runningAbort = null;
            if (!aborted && found != null && status == IoFrame.OK) {
                heldBy = id;
            }
        }
        if (aborted) {
            // The request was cancelled: Rust has forgotten it. A card found for it is let go (nothing was sent).
            if (found != null) {
                try {
                    found.release(0);
                } catch (Throwable ignored) {
                    // As letGo.
                }
            }
            zero(body);
            return;
        }
        if (found != null && status == IoFrame.OK) {
            held = found;
        }
        try {
            sink.complete(id, status, body);
        } finally {
            zero(body);
        }
    }

    /** The answer of the last exchange (the card thread only). */
    private byte[] lastAnswer;

    private int exchange(int op, byte[] frame, Abort abort) throws Fault {
        Link link = held;
        if (link == null) {
            return IoFrame.CARD_GONE;
        }
        boolean nfc = link.kind() == IoFrame.KIND_NFC;
        if (nfc != (op == IoFrame.OP_CARD_NFC)) {
            return IoFrame.BAD_REQUEST;
        }
        byte[] in = Arrays.copyOfRange(frame, IoFrame.HEADER, frame.length);
        try {
            // 2026-12-15: previously a cancelled USB frame could still start bulk OUT.
            if (abort.isSet()) {
                throw new Fault(IoFrame.OTHER);
            }
            lastAnswer = link.exchange(in, abort);
            return IoFrame.OK;
        } catch (Fault fault) {
            if (fault.status == IoFrame.CARD_GONE) {
                letGo(0);
            }
            throw fault;
        } finally {
            Arrays.fill(in, (byte) 0);
        }
    }

    private static void zero(byte[] bytes) {
        if (bytes != null) {
            Arrays.fill(bytes, (byte) 0);
        }
    }
}
