package dev.yw.app;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;

/**
 * The platform I/O request frames that {@link Native#next} hands out and the answers {@link Native#ioComplete}
 * takes (spec/15 §3.2, §18 42 N9; 2026-11-25 A2-4b). The same layout as yw-android io_request (its Rust tests pin
 * the same bytes): 0x01 (an I/O request) ‖ op ‖ kind ‖ id (8, little-endian) ‖ body.
 *
 * <p>The wrap request's body is the plain 32-byte file key (the one exception to "no secret in next", §3.2): the
 * reader never copies it out of the frame, and the I/O thread fills the frame with zeros right after use.
 *
 * <p>Platform-neutral: tested by the JVM runner (§18 42 N15).
 */
final class IoFrame {
    /** The first byte of an I/O request frame. */
    static final int FRAME_IO = 0x01;
    /** Frame kind, op, kind, id. */
    static final int HEADER = 11;

    static final int OP_WRAP = 1;
    static final int OP_UNWRAP = 2;
    static final int OP_MEMORY = 3;
    /**
     * Make a new device key under a new alias number (kind 0, no body): the only op that makes one; a wrap and an
     * unwrap never do (spec/15 §5.2; 2026-11-25 A2-4b review, before a wrap made a missing key). 2026-11-26 A3-1b
     * (D22): always a new number, never over an alias; before, "when there is none" under the one alias.
     */
    static final int OP_CREATE = 4;
    /**
     * One HTTPS request (kind 0, body: {@link HttpFrame}), run on {@link HttpWorker}'s pool, never on the I/O thread
     * (spec/15 §12; 2026-11-26 A3-2).
     */
    static final int OP_HTTP = 5;
    /**
     * Disconnect the HTTP request of this id (kind 0, no body, no answer; Rust's deadline passed). 2026-12-04 A5-4:
     * also closes the fingerprint prompt of this id (a lock, Rust's deadline).
     */
    static final int OP_CANCEL = 6;
    /** The fingerprint facts (2026-12-04 A5-4; kind 0, no body; answer: two bytes, {@link BioKeys#status}). */
    static final int OP_BIO_STATUS = 7;
    /** Delete yw.bio.v1 (kind 0, no body, no answer body). */
    static final int OP_BIO_DELETE = 8;
    /** A new yw.bio.v1 and, after a fingerprint, the wrap of the bio key (body: key ‖ texts, {@link BioFrame}). */
    static final int OP_BIO_SEAL = 9;
    /** After a fingerprint, the unwrap of the bio key (body: wrapped ‖ texts). */
    static final int OP_BIO_OPEN = 10;
    /**
     * Fingerprint approval's key yw.confirm.v1 (2026-12-04 A5-5, spec/15 §6.4; kind 0, no body; answer: one byte,
     * {@link BioKeys#confirmStatus}).
     */
    static final int OP_CONFIRM_STATUS = 11;
    /** A new yw.confirm.v1 over any old one (kind 0, no body; answer: its level byte). */
    static final int OP_CONFIRM_MAKE = 12;
    /** Delete yw.confirm.v1 (kind 0, no body, no answer body). */
    static final int OP_CONFIRM_DELETE = 13;
    /** After a fingerprint, the MAC of the approval digest with yw.confirm.v1 (body: digest ‖ texts, {@link BioFrame}). */
    static final int OP_CONFIRM = 14;
    /**
     * The YubiKey card lane (2026-12-08 A6-1, spec/15 §10; yw-android card_io), run on {@link CardWorker}, never on
     * the I/O thread. Wait for a card (body: one byte, the transports allowed: 1 NFC, 2 USB; answer: kind ‖ max (4) ‖
     * for USB features (4)); ended by a cancel frame.
     */
    static final int OP_CARD_WAIT = 15;
    /** One APDU frame to the NFC tag (body: the frame, 4-261 bytes; answer: data ‖ SW, at most 258 bytes). */
    static final int OP_CARD_NFC = 16;
    /** One USB CCID exchange (body: the bulk-OUT message, empty or 10-271 bytes; answer: one bulk-IN message). */
    static final int OP_CARD_USB = 17;
    /** Let the card go (body: one byte, 1 reset it, 2 Rust reset it already; no answer body). */
    static final int OP_CARD_RELEASE = 18;
    /** One management-key cipher block ({@link CardCipher}). */
    static final int OP_CARD_CIPHER = 19;
    /**
     * The WalletConnect relay socket (2026-12-11 A7-1, spec/15 §12; yw-android ws_io), run by {@link WsWorker}, never
     * on the I/O thread. Open: TLS with the host name checked, the upgrade and its check (body: {@link WsHandshake};
     * answer: the HTTP status, 2 bytes). The connection is named by this request's id.
     */
    static final int OP_WS_OPEN = 20;
    /** Bytes that came in (body: connection (8) ‖ most (4) ‖ wait ms (4); answer: 0 to most bytes). */
    static final int OP_WS_READ = 21;
    /** Bytes to send (body: connection (8) ‖ bytes; no answer body). */
    static final int OP_WS_WRITE = 22;
    /** Close a connection (body: connection (8); no answer body). */
    static final int OP_WS_CLOSE = 23;
    /** The Verify attestation's P-256 check, on the I/O thread ({@link EcVerify}; answer: one byte). */
    static final int OP_P256 = 24;
    /** The largest socket write: a frame of 4 MiB and its header (yw-engine ws_frame). */
    static final int WS_WRITE_MAX = 4 * 1_048_576 + 14;
    /** One read of the relay socket ({@link WsWorker}): a read asks for at least this many bytes. */
    static final int WS_CHUNK = 16_384;
    /** The longest APDU frame (yw-android ccid FRAME_MAX). */
    static final int CARD_FRAME_MAX = 261;
    /** The CCID message header. */
    static final int CCID_HEADER = 10;
    /** The wait's body bits (yw-android card_io ALLOW_*): NFC, USB, and the -DeviceTest loopback (2026-12-08 A6-3). */
    static final int ALLOW_NFC = 0x01;
    static final int ALLOW_USB = 0x02;
    static final int ALLOW_LOOPBACK = 0x80;
    /** The wait answer's kinds (yw-android card_io KIND_*; 2026-12-08 A6-3: 3, a USB CCID reader not Yubico's). */
    static final int KIND_NFC = 1;
    static final int KIND_USB = 2;
    static final int KIND_USB_READER = 3;
    /** The release body bits (yw-android card_io RELEASE_*). */
    static final int RELEASE_RESET = 0x01;
    static final int RELEASE_RESET_DONE = 0x02;
    /** The approval digest of {@link #OP_CONFIRM} (2026-12-04 A5-5). */
    static final int DIGEST_LEN = 32;

    /** A file key. */
    static final int KEY_LEN = 32;
    /** A wrapped file key: GCM iv (12) ‖ ct (32) ‖ tag (16). */
    static final int WRAPPED_LEN = 60;
    /** The GCM IV made by the Keystore. */
    static final int IV_LEN = 12;
    /** The memory facts answer. */
    static final int FACTS_LEN = 25;

    // Answer statuses: the same numbers as yw-android io_request::status.
    static final int OK = 0;
    static final int KEY_MISSING = 1;
    static final int KEY_FAILED = 2;
    static final int CRYPTO_FAILED = 3;
    static final int DEVICE_LOCKED = 4;
    static final int BAD_REQUEST = 5;
    static final int OTHER = 6;
    // 2026-11-26 A3-2: the HTTP statuses (HttpFrame.statusOf), the same numbers as Rust's.
    static final int HTTP_TIMEOUT = 7;
    static final int HTTP_TLS = 8;
    static final int HTTP_TOO_LARGE = 9;
    static final int HTTP_DNS = 10;
    static final int HTTP_NET = 11;
    static final int HTTP_CANCELED = 12;
    // 2026-12-04 A5-4: a fingerprint prompt ended without a fingerprint (may be tried again), or was blocked.
    static final int BIO_BACK = 13;
    static final int BIO_BLOCKED = 14;
    // 2026-12-04 A5-6 (spec/15 §9.4): a paste's answer — the clipboard holds no text, its text is too long, or the
    // window could not read it (not ready, closed, not in front or not secure: nothing was read).
    static final int CLIP_EMPTY = 15;
    static final int CLIP_TOO_LONG = 16;
    static final int CLIP_REFUSED = 17;
    // 2026-12-08 A6-1 (spec/15 §10): the card lane — the card left, another app holds it, the person refused the USB
    // permission, this phone cannot (or this build does not serve the op yet).
    static final int CARD_GONE = 18;
    static final int CARD_BUSY = 19;
    static final int CARD_DENIED = 20;
    static final int CARD_UNSUPPORTED = 21;
    // 2026-12-11 A7-1 (spec/15 §12): the relay socket — a 101 that failed a check (or a broken header block), and a
    // connection that is closed.
    static final int WS_HANDSHAKE = 22;
    static final int WS_CLOSED = 23;

    /**
     * The Keystore aliases of the device keys are this prefix and a number: yw.device.v1, v2, ... (spec/15 §5.2,
     * §18 71 D22; 2026-11-26 A3-1b: before, the one alias yw.device.v1, which a false "missing" followed by a new
     * key would have overwritten). A new key always takes a new number, a wrap uses the newest, an unwrap tries
     * every present one newest first, and nothing deletes one (only uninstalling the app does).
     */
    static final String ALIAS_PREFIX = "yw.device.v";
    /** The largest alias number this build reads or makes (a larger one is not ours; past it no key is made). */
    static final int ALIAS_MAX = 9999;

    private IoFrame() {}

    /** The alias of device key number (1..ALIAS_MAX). */
    static String alias(int number) {
        return ALIAS_PREFIX + number;
    }

    /**
     * The number of a device-key alias: the prefix and 1..ALIAS_MAX in decimal without a leading zero; 0 for any
     * other name (not a device key: never used, never made over).
     */
    static int aliasNumber(String name) {
        if (name == null || !name.startsWith(ALIAS_PREFIX)) {
            return 0;
        }
        int length = name.length() - ALIAS_PREFIX.length();
        if (length < 1 || length > 4 || name.charAt(ALIAS_PREFIX.length()) == '0') {
            return 0;
        }
        int number = 0;
        for (int at = ALIAS_PREFIX.length(); at < name.length(); at++) {
            char digit = name.charAt(at);
            if (digit < '0' || digit > '9') {
                return 0;
            }
            number = number * 10 + (digit - '0');
        }
        return number;
    }

    /** The device-key numbers among names, newest (largest) first, each once; other names are left out. */
    static int[] newestFirst(Iterable<String> names) {
        java.util.TreeSet<Integer> numbers = new java.util.TreeSet<>(java.util.Collections.reverseOrder());
        for (String name : names) {
            int number = aliasNumber(name);
            if (number != 0) {
                numbers.add(number);
            }
        }
        int[] out = new int[numbers.size()];
        int at = 0;
        for (int number : numbers) {
            out[at++] = number;
        }
        return out;
    }

    /**
     * The number a new device key takes: one above both the newest alias present and mark, the highest number this
     * install ever made (so a listing that misses an alias still never names it again); 0 when that would pass
     * ALIAS_MAX or mark is out of range (no key is made, fail closed).
     */
    static int nextNumber(int[] newestFirst, int mark) {
        if (mark < 0 || mark > ALIAS_MAX) {
            return 0;
        }
        int newest = newestFirst.length == 0 ? 0 : newestFirst[0];
        int next = Math.max(newest, mark) + 1;
        return next > ALIAS_MAX ? 0 : next;
    }

    /**
     * The mark to store after a listing found the aliases newestFirst: the newest number when it is above mark, else
     * 0 (keep mark; a mark out of range is kept too, so {@link #nextNumber} still makes no key). 2026-11-26 (A3-1b
     * review): a key made before the mark existed (an A2 install's yw.device.v1) is marked the first time a wrap or an
     * unwrap lists it, so a later listing that misses it never names it again; before, only a key this build made was.
     */
    static int raisedMark(int[] newestFirst, int mark) {
        if (mark < 0 || mark > ALIAS_MAX || newestFirst.length == 0) {
            return 0;
        }
        int newest = newestFirst[0];
        return newest > mark && newest <= ALIAS_MAX ? newest : 0;
    }

    /** One unwrap with the key of an alias number: OK or a failure status. */
    interface Trial {
        int attempt(int number);
    }

    /**
     * Tries the aliases newest first until one answers OK. No alias at all is KEY_MISSING; when every one failed, the
     * answer is the failure that says most about the right key ({@link #worse}): a locked device or an unknown error
     * (the right key may be that one, try again later) before an unusable key, a key gone since the listing, and last
     * a refused GCM tag (none of the present keys wrapped it).
     */
    static int tryNewestFirst(int[] newestFirst, Trial trial) {
        int status = KEY_MISSING;
        boolean tried = false;
        for (int number : newestFirst) {
            int answer = trial.attempt(number);
            if (answer == OK) {
                return OK;
            }
            status = tried ? worse(status, answer) : answer;
            tried = true;
        }
        return status;
    }

    /**
     * An unwrap's answer given what the phone's lock says (2026-12-12 A7-7, spec/15 §5.2): KEY_MISSING and KEY_FAILED
     * stand only while the phone is unlocked (they may lead to the key-lost screen); while it is locked, or its state is
     * unknown, they are DEVICE_LOCKED. Every other answer is unchanged.
     */
    static int definiteWhileUnlocked(int status, boolean locked) {
        return locked && (status == KEY_MISSING || status == KEY_FAILED) ? DEVICE_LOCKED : status;
    }

    /** How deep {@link #keystoreFailure} follows a cause chain (a chain may loop). */
    static final int CAUSE_DEPTH = 8;

    /**
     * The status of a Keystore call that threw error (opening the store, listing the aliases, reading a key, a cipher's
     * init): KEY_FAILED only when an exception of type definite is error or one of its first {@link #CAUSE_DEPTH} causes
     * (the key is permanently invalidated: it never comes back), else OTHER, a passing failure (2026-12-12 A7-7 review,
     * spec/15 §5.2, §18 127 (3)): a keystore2 restart or hang (a binder error) or a busy backend, which the framework
     * wraps in KeyStoreException or UnrecoverableKeyException, may pass, and the key-lost screen counts only answers that
     * cannot pass. Before, every such Throwable was KEY_FAILED.
     */
    static int keystoreFailure(Throwable error, Class<? extends Throwable> definite) {
        Throwable at = error;
        for (int depth = 0; at != null && depth < CAUSE_DEPTH; depth++) {
            if (definite.isInstance(at)) {
                return KEY_FAILED;
            }
            at = at.getCause();
        }
        return OTHER;
    }

    /** The more telling of two unwrap failures (see {@link #tryNewestFirst}). */
    static int worse(int first, int second) {
        return rank(second) > rank(first) ? second : first;
    }

    private static int rank(int status) {
        switch (status) {
            case DEVICE_LOCKED:
                return 5;
            case OTHER:
                return 4;
            case KEY_FAILED:
                return 3;
            case KEY_MISSING:
                return 2;
            case CRYPTO_FAILED:
                return 1;
            default:
                return 0;
        }
    }

    /** Whether frame is an I/O request this build reads: the frame kind, a known op and that op's body length. */
    static boolean valid(byte[] frame) {
        if (frame == null || frame.length < HEADER || (frame[0] & 0xff) != FRAME_IO) {
            return false;
        }
        int body = frame.length - HEADER;
        switch (op(frame)) {
            case OP_WRAP:
                return body == KEY_LEN && aad(kind(frame)) != null;
            case OP_UNWRAP:
                return body == WRAPPED_LEN && aad(kind(frame)) != null;
            case OP_MEMORY:
                return body == 0;
            case OP_CREATE:
                return body == 0 && kind(frame) == 0;
            case OP_HTTP:
                // HttpFrame.request reads the body itself (2026-11-26 A3-2).
                return body > 0 && kind(frame) == 0;
            case OP_CANCEL:
            case OP_BIO_STATUS:
            case OP_BIO_DELETE:
            case OP_CONFIRM_STATUS:
            case OP_CONFIRM_MAKE:
            case OP_CONFIRM_DELETE:
                return body == 0 && kind(frame) == 0;
            case OP_BIO_SEAL:
            case OP_BIO_OPEN:
            case OP_CONFIRM:
                return BioFrame.texts(frame) != null;
            // 2026-12-08 A6-1: the card lane.
            case OP_CARD_WAIT:
                // 2026-12-08 A6-3: also the loopback bit, with at least one transport (CardWorker serves it only in a
                // debuggable APK).
                return body == 1 && kind(frame) == 0
                        && (frame[HEADER] & 0xff & ~(ALLOW_NFC | ALLOW_USB | ALLOW_LOOPBACK)) == 0
                        && (frame[HEADER] & (ALLOW_NFC | ALLOW_USB)) != 0;
            case OP_CARD_NFC:
                return body >= 4 && body <= CARD_FRAME_MAX && kind(frame) == 0;
            case OP_CARD_USB:
                return (body == 0 || (body >= CCID_HEADER && body <= CCID_HEADER + CARD_FRAME_MAX))
                        && kind(frame) == 0;
            case OP_CARD_RELEASE:
                return body == 1 && kind(frame) == 0 && (frame[HEADER] & ~0x03) == 0;
            case OP_CARD_CIPHER:
                return CardCipher.valid(frame);
            // 2026-12-11 A7-1: the relay socket and the P-256 check.
            case OP_WS_OPEN:
                return kind(frame) == 0 && WsHandshake.open(frame) != null;
            case OP_WS_READ: {
                if (body != 16 || kind(frame) != 0) {
                    return false;
                }
                ByteBuffer in = ByteBuffer.wrap(frame, HEADER + 8, 8).order(ByteOrder.LITTLE_ENDIAN);
                int most = in.getInt();
                int waitMs = in.getInt();
                return most >= WS_CHUNK && most <= 1_048_576 && waitMs >= 0 && waitMs <= 10_000;
            }
            case OP_WS_WRITE:
                return body > 8 && body <= 8 + WS_WRITE_MAX && kind(frame) == 0;
            case OP_WS_CLOSE:
                return body == 8 && kind(frame) == 0;
            case OP_P256:
                return body == EcVerify.BODY && kind(frame) == 0;
            default:
                return false;
        }
    }

    /** Whether op is a relay socket op (2026-12-11 A7-1), served by {@link WsWorker}. */
    static boolean isSocket(int op) {
        return op >= OP_WS_OPEN && op <= OP_WS_CLOSE;
    }

    /** Whether op is a card-lane op (2026-12-08 A6-1), served by {@link CardWorker}. */
    static boolean isCard(int op) {
        return op >= OP_CARD_WAIT && op <= OP_CARD_CIPHER;
    }

    /** Whether frame is the one request that may make the device key: a valid create frame. */
    static boolean makesKey(byte[] frame) {
        return valid(frame) && op(frame) == OP_CREATE;
    }

    static int op(byte[] frame) {
        return frame[1] & 0xff;
    }

    static int kind(byte[] frame) {
        return frame[2] & 0xff;
    }

    /** The request id; only for a frame of at least HEADER bytes. */
    static long id(byte[] frame) {
        return ByteBuffer.wrap(frame, 3, 8).order(ByteOrder.LITTLE_ENDIAN).getLong();
    }

    /**
     * The AAD of the device-key wrap for a kind number: the kind's string (yw-core vault::envelope::SealKind), a fresh
     * array; null for an unknown kind.
     */
    static byte[] aad(int kind) {
        switch (kind) {
            case 1:
                return ascii("vault");
            case 2:
                return ascii("meta");
            case 3:
                return ascii("journal");
            case 4:
                return ascii("apikeys");
            case 5:
                // 2026-12-04 A5-4: bio.ywb.
                return ascii("bio");
            default:
                return null;
        }
    }

    /** The memory facts answer (yw-android kdf_gate::parse): totalMem ‖ availMem ‖ threshold ‖ flags. */
    static byte[] memoryFacts(long total, long avail, long threshold, boolean lowMemory, boolean lowRamDevice) {
        int flags = (lowMemory ? 1 : 0) | (lowRamDevice ? 2 : 0);
        return ByteBuffer.allocate(FACTS_LEN)
                .order(ByteOrder.LITTLE_ENDIAN)
                .putLong(total)
                .putLong(avail)
                .putLong(threshold)
                .put((byte) flags)
                .array();
    }

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }
}
