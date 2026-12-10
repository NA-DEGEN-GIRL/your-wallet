package dev.yw.app;

import android.content.Context;
import java.util.Arrays;

/**
 * The I/O thread (spec/15 §3.2, §18 42 N9; 2026-11-25 A2-4b): it waits on {@link Native#next} for a platform I/O
 * request, serves it ({@link DeviceKeys}) and answers with {@link Native#ioComplete}. Rust never calls Java: a
 * Rust thread that needs the Keystore or the memory facts queues a request and blocks until this thread answers or
 * its deadline passes (then the request fails closed and a late answer is dropped by Rust).
 *
 * <p>The request frame is zeroed right after it was served (the wrap request carries the plain file key), and so
 * is the answer body after ioComplete returns (the unwrap answer is the plain file key). A frame this build cannot
 * read gets no answer here unless it has an id (BAD_REQUEST); Rust's deadline ends it either way.
 *
 * <p>2026-11-25 A2-6: {@code next} also hands out the UI frames of the screen (UiWire); this thread passes each to the
 * main thread ({@link Screen#post}). They carry no secret.
 *
 * <p>2026-11-26 A3-2: HTTP requests (op 5) are handed to {@link HttpWorker}'s pool and cancels (op 6) to its
 * disconnect; this thread only serves the Keystore ops and the memory facts. Rust hands out at most four HTTP frames at
 * a time (yw-android io_request HTTP_POOL), the pool's size.
 *
 * <p>2026-12-04 A5-4 (spec/15 §6.1-§6.3): a fingerprint prompt (ops 9, 10) is handed to {@link BioKeys}, which owns the
 * frame from here and answers when the person acted; this thread never waits for a person (correction 24). A cancel
 * (op 6) also closes the prompt of its id. The fingerprint status and the key's delete (ops 7, 8) are served here.
 *
 * <p>2026-12-04 A5-5 (spec/15 §6.4): fingerprint approval's prompt (op 14) goes to {@link BioKeys} the same way; its
 * key's status, make and delete (ops 11-13) are served here.
 *
 * <p>2026-12-08 A6-1 (spec/15 §10): a YubiKey card op (15-19) goes to {@link CardWorker}'s own thread, which owns
 * the frame from here; a card wait (a person who has not tapped yet) never holds this thread. A cancel (op 6) also
 * drops a card request of its id still queued there (2026-12-08 A6-3: and ends one running there, CardLane).
 *
 * <p>2026-12-11 A7-1 (spec/15 §12): a WalletConnect relay socket op (20-23) goes to {@link WsWorker}, which owns the
 * frame from here and runs it on the connection's own threads; a cancel (op 6) also closes the connection of its id.
 * The Verify attestation's P-256 check (op 24, {@link EcVerify}) is served here: no network, no person.
 *
 * <p>2026-12-05 A4-7 (spec/15 §7.5): a page text ({@link PageWire#FRAME_PAGE}) goes to the relay link
 * ({@link WalletService#reply}), which sends it to {@code :browser} on the main thread.
 */
final class IoLoop implements Runnable {
    /** How long one next call waits. */
    private static final long WAIT_MS = 2_000;

    private final Context context;

    private IoLoop(Context context) {
        this.context = context;
    }

    /** Starts the I/O thread once for this process. */
    static void start(Context context) {
        Thread thread = new Thread(new IoLoop(context.getApplicationContext()), "io");
        thread.setDaemon(true);
        thread.start();
    }

    @Override
    public void run() {
        while (true) {
            byte[] frame = Native.next(WAIT_MS);
            if (frame != null) {
                serve(frame);
            }
        }
    }

    private void serve(byte[] frame) {
        if (frame.length > 0 && (frame[0] & 0xff) == UiWire.FRAME_UI) {
            // 2026-11-25 A2-6: a UI frame goes to the main thread (Screen).
            Screen.post(frame);
            return;
        }
        if (frame.length > 0 && (frame[0] & 0xff) == PageWire.FRAME_PAGE) {
            // 2026-12-05 A4-7: a text for a page of :browser goes to the relay link (WalletService). Not a secret.
            WalletService.reply(frame);
            return;
        }
        if (frame.length < IoFrame.HEADER || (frame[0] & 0xff) != IoFrame.FRAME_IO) {
            Arrays.fill(frame, (byte) 0);
            return;
        }
        long id = IoFrame.id(frame);
        // 2026-11-26 A3-2 (spec/15 §12): an HTTP request goes to the HTTP pool, which owns the frame from here (it
        // answers and zeroes it); a cancel disconnects one and gets no answer. Neither runs on this thread, so a slow
        // server never delays a Keystore op. 2026-11-27 A3-2 review: nothing thrown there ends this thread (an error
        // while starting a pool thread, or HttpWorker's class failing to load): the request is answered OTHER, so Rust
        // gives its pool place back, and a cancel is dropped (the request ends with its own timeouts).
        if (IoFrame.valid(frame) && IoFrame.op(frame) == IoFrame.OP_HTTP) {
            try {
                HttpWorker.submit(id, frame);
            } catch (Throwable notRun) {
                Arrays.fill(frame, (byte) 0);
                Native.ioComplete(id, IoFrame.OTHER, null);
            }
            return;
        }
        if (IoFrame.valid(frame)
                && (IoFrame.op(frame) == IoFrame.OP_BIO_SEAL || IoFrame.op(frame) == IoFrame.OP_BIO_OPEN
                        || IoFrame.op(frame) == IoFrame.OP_CONFIRM)) {
            try {
                BioKeys.start(context, frame);
            } catch (Throwable notRun) {
                Arrays.fill(frame, (byte) 0);
                Native.ioComplete(id, IoFrame.BIO_BLOCKED, null);
            }
            return;
        }
        if (IoFrame.valid(frame) && IoFrame.isCard(IoFrame.op(frame))) {
            // 2026-12-08 A6-1: the card lane, off this thread.
            try {
                CardWorker.submit(context, id, frame);
            } catch (Throwable notRun) {
                Arrays.fill(frame, (byte) 0);
                Native.ioComplete(id, IoFrame.OTHER, null);
            }
            return;
        }
        if (IoFrame.valid(frame) && IoFrame.isSocket(IoFrame.op(frame))) {
            // 2026-12-11 A7-1: the relay socket, off this thread.
            try {
                WsWorker.submit(id, frame);
            } catch (Throwable notRun) {
                Arrays.fill(frame, (byte) 0);
                Native.ioComplete(id, IoFrame.OTHER, null);
            }
            return;
        }
        if (IoFrame.valid(frame) && IoFrame.op(frame) == IoFrame.OP_CANCEL) {
            Arrays.fill(frame, (byte) 0);
            try {
                WsWorker.cancel(id);
            } catch (Throwable ignored) {
                // Nothing to report: Rust has already forgotten the request.
            }
            try {
                CardWorker.cancel(id);
            } catch (Throwable ignored) {
                // Nothing to report: Rust has already forgotten the request.
            }
            try {
                HttpWorker.cancel(id);
            } catch (Throwable ignored) {
                // Nothing to report (above).
            }
            try {
                BioKeys.cancel(id);
            } catch (Throwable ignored) {
                // Nothing to report: Rust has already ended the prompt's wait.
            }
            return;
        }
        DeviceKeys.Answer answer;
        try {
            if (!IoFrame.valid(frame)) {
                answer = DeviceKeys.Answer.of(IoFrame.BAD_REQUEST);
            } else if (IoFrame.op(frame) == IoFrame.OP_WRAP) {
                answer = DeviceKeys.wrap(context, frame);
            } else if (IoFrame.op(frame) == IoFrame.OP_UNWRAP) {
                answer = DeviceKeys.unwrap(context, frame);
            } else if (IoFrame.makesKey(frame)) {
                answer = DeviceKeys.make(context, frame);
            } else if (IoFrame.op(frame) == IoFrame.OP_MEMORY) {
                answer = DeviceKeys.memory(context);
            } else if (IoFrame.op(frame) == IoFrame.OP_BIO_STATUS) {
                answer = BioKeys.status(context);
            } else if (IoFrame.op(frame) == IoFrame.OP_BIO_DELETE) {
                answer = BioKeys.delete();
            } else if (IoFrame.op(frame) == IoFrame.OP_CONFIRM_STATUS) {
                answer = BioKeys.confirmStatus(context);
            } else if (IoFrame.op(frame) == IoFrame.OP_CONFIRM_MAKE) {
                answer = BioKeys.confirmMake();
            } else if (IoFrame.op(frame) == IoFrame.OP_CONFIRM_DELETE) {
                answer = BioKeys.confirmDelete();
            } else if (IoFrame.op(frame) == IoFrame.OP_P256) {
                // 2026-12-11 A7-1: the Verify attestation's ES256 check (one byte, 1 = valid).
                answer = DeviceKeys.Answer.ok(EcVerify.answer(frame));
            } else {
                answer = DeviceKeys.Answer.of(IoFrame.BAD_REQUEST);
            }
        } catch (Throwable error) {
            answer = DeviceKeys.Answer.of(IoFrame.OTHER);
        } finally {
            Arrays.fill(frame, (byte) 0);
        }
        try {
            Native.ioComplete(id, answer.status, answer.body);
        } finally {
            if (answer.body != null) {
                Arrays.fill(answer.body, (byte) 0);
            }
        }
    }
}
