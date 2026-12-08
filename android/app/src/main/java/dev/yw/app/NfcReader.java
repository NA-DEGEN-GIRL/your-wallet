package dev.yw.app;

import android.app.Activity;
import android.content.Context;
import android.content.pm.PackageManager;
import android.nfc.NfcAdapter;
import android.nfc.Tag;
import android.nfc.TagLostException;
import android.nfc.tech.IsoDep;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import java.io.IOException;

/**
 * The YubiKey over NFC (spec/15 §10; 2026-12-08 A6-3): reader mode with {@code FLAG_READER_NFC_A | NFC_B |
 * SKIP_NDEF_CHECK} on the wallet Activity in front, only while {@link NfcGate} wants it (a card step's wait, its tag,
 * a short linger); the tag {@code IsoDep}, connected on the card thread, {@code setTimeout} 5 s, every
 * {@code transceive} on the card thread. A tag discovered while no wait takes it is ignored (never connected). A
 * cancel closes the tag, which ends a running {@code transceive}; a lost tag is {@link IoFrame#CARD_GONE}. A release
 * with a reset (the session sent a frame that needs one, spec/10 §5.1) closes the tag and turns reader mode off and
 * on again, which stops the field for a moment (not measured on a phone: an owner check, spec/09 §2.6). The facts carry
 * the tag's max transceive length; Rust refuses one below 261.
 *
 * <p>No intent filter and no exported component: a card intent another app sends never reaches the wallet; reader
 * mode delivers tags only to this process's callback, and only while an Activity of it is resumed.
 *
 * <p>2026-12-08 A6-3 review: the Activity's pause turns reader mode off ({@link #front} with null runs while it is
 * still resumed, {@link CardFront#paused} before {@code super.onPause}). Before, the pause only forgot the Activity,
 * but the system keeps an Activity's reader-mode callback across a pause and sets it again at every resume, so a
 * wallet Activity paused during a wait came back with reader mode on while no wait ran (tags to the wallet's
 * callback, ignored; the system's NDEF dispatch and card emulation off) until a later wait ended on it. The found tag
 * is kept and taken in {@link NfcGate} under its lock.
 */
final class NfcReader {
    /** {@code IsoDep.setTimeout}: about 5 s (a touch is not asked over NFC; spec/15 §10). */
    static final int TIMEOUT_MS = 5_000;
    private static final int FLAGS = NfcAdapter.FLAG_READER_NFC_A | NfcAdapter.FLAG_READER_NFC_B
            | NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK;

    private static final NfcGate<Tag> GATE = new NfcGate<>();
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    /** Main thread only: the Activity in front and the one reader mode is on. */
    private static Activity front;
    private static Activity enabledOn;

    private NfcReader() {}

    /** Whether this phone can read a tag now (NFC present and on). */
    static boolean available(Context context) {
        if (!context.getPackageManager().hasSystemFeature(PackageManager.FEATURE_NFC)) {
            return false;
        }
        NfcAdapter adapter = NfcAdapter.getDefaultAdapter(context);
        return adapter != null && adapter.isEnabled();
    }

    /** The Activity in front changed (main thread, {@link CardFront}). */
    static void front(Activity activity) {
        front = activity;
        GATE.front(activity != null);
        if (activity == null) {
            // Off while the pausing Activity is still resumed: the system would set it again at its next resume
            // (class doc).
            try {
                disable();
            } catch (RuntimeException refused) {
                enabledOn = null;
            }
        }
        apply();
    }

    /** A wait that takes NFC starts or ends (card thread). */
    static void waiting(boolean on) {
        GATE.waiting(on);
        MAIN.post(NfcReader::apply);
    }

    /** The tag a running wait may take, connected, or null (card thread). */
    static CardLane.Link take() {
        Tag tag = GATE.take();
        if (tag == null) {
            return null;
        }
        IsoDep iso = IsoDep.get(tag);
        if (iso == null) {
            GATE.held(false, SystemClock.uptimeMillis());
            return null;
        }
        try {
            iso.connect();
            iso.setTimeout(TIMEOUT_MS);
            int max = iso.getMaxTransceiveLength();
            return new Link(iso, max);
        } catch (IOException | RuntimeException lost) {
            close(iso);
            GATE.held(false, SystemClock.uptimeMillis());
            return null;
        }
    }

    /** Reader mode on or off as the gate wants (main thread). */
    private static void apply() {
        long now = SystemClock.uptimeMillis();
        boolean wanted = GATE.wanted(now) && front != null;
        try {
            if (wanted && enabledOn != front) {
                disable();
                NfcAdapter adapter = NfcAdapter.getDefaultAdapter(front);
                if (adapter != null) {
                    adapter.enableReaderMode(front, NfcReader::discovered, FLAGS, null);
                    enabledOn = front;
                }
            } else if (!wanted) {
                disable();
            }
        } catch (RuntimeException refused) {
            // An Activity no longer resumed, NFC turned off: reader mode stays off.
            enabledOn = null;
        }
        long linger = GATE.lingerUntil();
        if (wanted && linger > now) {
            MAIN.postAtTime(NfcReader::apply, linger + 1);
        }
    }

    private static void disable() {
        if (enabledOn != null) {
            Activity was = enabledOn;
            enabledOn = null;
            NfcAdapter adapter = NfcAdapter.getDefaultAdapter(was);
            if (adapter != null) {
                adapter.disableReaderMode(was);
            }
        }
    }

    /** Reader mode off and on again (main thread): the field stops for a moment, a tag in it is reset. */
    private static void cycle() {
        disable();
        apply();
    }

    /** Reader mode's callback (a binder thread): a tag is kept only for a wait that takes it. */
    private static void discovered(Tag tag) {
        GATE.offer(tag);
    }

    private static void close(IsoDep iso) {
        try {
            iso.close();
        } catch (IOException | RuntimeException ignored) {
            // Already gone.
        }
    }

    /** A connected tag. */
    private static final class Link implements CardLane.Link {
        private final IsoDep iso;
        private final int max;

        Link(IsoDep iso, int max) {
            this.iso = iso;
            this.max = max;
        }

        @Override
        public int kind() {
            return IoFrame.KIND_NFC;
        }

        @Override
        public byte[] facts() {
            return CcidDescriptor.nfcFacts(max);
        }

        @Override
        public byte[] exchange(byte[] body, CardLane.Abort abort) throws CardLane.Fault {
            abort.onSet(() -> close(iso));
            try {
                byte[] answer = iso.transceive(body);
                if (answer == null) {
                    throw new CardLane.Fault(IoFrame.OTHER);
                }
                return answer;
            } catch (TagLostException lost) {
                throw new CardLane.Fault(IoFrame.CARD_GONE);
            } catch (IOException | RuntimeException failed) {
                throw new CardLane.Fault(iso.isConnected() ? IoFrame.OTHER : IoFrame.CARD_GONE);
            } finally {
                abort.onSet(null);
            }
        }

        @Override
        public boolean release(int flags) {
            close(iso);
            GATE.held(false, SystemClock.uptimeMillis());
            boolean reset = (flags & IoFrame.RELEASE_RESET) != 0 && (flags & IoFrame.RELEASE_RESET_DONE) == 0;
            MAIN.post(reset ? NfcReader::cycle : NfcReader::apply);
            return true;
        }
    }
}
