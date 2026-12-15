package dev.yw.app;

import android.content.Context;
import android.content.pm.ApplicationInfo;

/**
 * The YubiKey card thread (spec/15 §10, §3.2; 2026-12-08 A6-1): every card-lane op (15-19) runs here, never on the
 * I/O thread, so a card wait (a person who has not tapped yet) or a slow card exchange never delays a Keystore write.
 * The thread's rules are {@link CardLane} (one thread, the ops one by one in Rust's order, a full queue answers
 * {@link IoFrame#CARD_BUSY}, a cancel drops a queued request, aborts the running one with no answer and lets go a card
 * found for it or for an answered wait; every frame and answer zeroed).
 *
 * <p>2026-12-08 A6-3: the transports ({@link Ports}). A wait polls every {@link #POLL_MS} for an NFC tag
 * ({@link NfcReader}: reader mode only while the wait runs and a wallet Activity is in front) and a USB CCID device
 * ({@link UsbCcid}); neither transport on this phone (no NFC or NFC off, no USB host) answers
 * {@link IoFrame#CARD_UNSUPPORTED}. A wait that asks for the -DeviceTest loopback ({@link IoFrame#ALLOW_LOOPBACK},
 * set only by the -DeviceTest Rust build) is served by {@link CardLoop} over {@code Native.call} — only in a
 * debuggable APK; a release APK answers it {@link IoFrame#BAD_REQUEST}. Before A6-3 only the management cipher
 * ({@link CardCipher}) was served and every other card op answered {@link IoFrame#CARD_UNSUPPORTED}; a cancel only
 * dropped a queued request, and a running one ended by its own answer.
 */
final class CardWorker {
    /** How often a wait looks for a card. */
    static final long POLL_MS = 250;

    private static CardLane lane;

    private CardWorker() {}

    private static synchronized CardLane lane(Context context) {
        if (lane == null) {
            lane = new CardLane(new Ports(context.getApplicationContext()), Native::ioComplete);
        }
        return lane;
    }

    /** Takes a valid card frame (the I/O thread); the lane owns it from here. */
    static void submit(Context context, long id, byte[] frame) {
        lane(context).submit(id, frame);
    }

    /** A cancel frame of id (the I/O thread). Nothing before the first card frame. */
    static void cancel(long id) {
        CardLane current;
        synchronized (CardWorker.class) {
            current = lane;
        }
        if (current != null) {
            current.cancel(id);
        }
    }

    /** NFC and USB, or the -DeviceTest loopback (class doc). */
    private static final class Ports implements CardLane.Ports {
        private final Context context;
        private final boolean debuggable;
        private final CardLoop loop = new CardLoop(Native::call);

        Ports(Context context) {
            this.context = context;
            this.debuggable = (context.getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
        }

        @Override
        public CardLane.Link await(int allow, CardLane.Abort abort) throws CardLane.Fault {
            if ((allow & IoFrame.ALLOW_LOOPBACK) != 0) {
                if (!debuggable) {
                    throw new CardLane.Fault(IoFrame.BAD_REQUEST);
                }
                return loop.await(allow, abort);
            }
            boolean nfc = (allow & IoFrame.ALLOW_NFC) != 0 && NfcReader.available(context);
            boolean usb = (allow & IoFrame.ALLOW_USB) != 0 && UsbCcid.available(context);
            if (!nfc && !usb) {
                throw new CardLane.Fault(IoFrame.CARD_UNSUPPORTED);
            }
            if (nfc) {
                NfcReader.waiting(true);
            }
            try {
                // 2026-12-15: bound reader mode even if no cancellation reaches this process.
                long started = System.nanoTime();
                while (!abort.isSet() && System.nanoTime() - started < 120_000_000_000L) {
                    if (nfc) {
                        CardLane.Link tag = NfcReader.take();
                        if (tag != null) {
                            return tag;
                        }
                    }
                    if (usb) {
                        // Another CCID reader may reach the card over the air: only with NFC (2026-12-08 A6-3 review).
                        CardLane.Link device = UsbCcid.poll(context, abort, (allow & IoFrame.ALLOW_NFC) != 0);
                        if (device != null) {
                            return device;
                        }
                    }
                    abort.pause(POLL_MS);
                }
                return null;
            } finally {
                if (nfc) {
                    NfcReader.waiting(false);
                }
                if (usb) {
                    UsbCcid.endWait();
                }
            }
        }
    }
}
