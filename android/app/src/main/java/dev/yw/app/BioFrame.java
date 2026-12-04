package dev.yw.app;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

/**
 * The fingerprint prompt frames' parts that {@link BioKeys} reads and answers (spec/15 §3.2, §6.1-§6.3; 2026-12-04
 * A5-4): the same layout as yw-android bio (its Rust tests pin the same bytes). A seal frame's body is the 32-byte bio
 * key and the texts, an open frame's the 60 wrapped bytes and the texts; the texts are the prompt's title, subtitle
 * and negative button, each a u16 little-endian length (at most {@link #TEXT_MAX}) and strict UTF-8.
 *
 * <p>Platform-neutral: tested by the JVM runner. The number maps take the Android constants as plain ints.
 */
final class BioFrame {
    /** The most bytes of one prompt text (yw-android bio TEXT_MAX). */
    static final int TEXT_MAX = 256;

    // BiometricManager.canAuthenticate answers.
    private static final int BIOMETRIC_SUCCESS = 0;
    private static final int BIOMETRIC_ERROR_NONE_ENROLLED = 11;

    // BiometricPrompt error codes that end a prompt without blocking it.
    private static final int ERROR_CANCELED = 5;
    private static final int ERROR_USER_CANCELED = 10;
    private static final int ERROR_NEGATIVE_BUTTON = 13;

    private BioFrame() {}

    /**
     * The length of the head before the texts: the key of a seal, the wrapped key of an open, the approval digest of a
     * confirm (2026-12-04 A5-5), -1 for another op.
     */
    static int head(int op) {
        if (op == IoFrame.OP_BIO_SEAL) {
            return IoFrame.KEY_LEN;
        }
        if (op == IoFrame.OP_BIO_OPEN) {
            return IoFrame.WRAPPED_LEN;
        }
        if (op == IoFrame.OP_CONFIRM) {
            // 2026-12-04 A5-5: fingerprint approval's digest.
            return IoFrame.DIGEST_LEN;
        }
        return -1;
    }

    /** The three texts of a prompt frame, or null when the frame is not a prompt frame this build reads exactly. */
    static String[] texts(byte[] frame) {
        if (frame == null || frame.length < IoFrame.HEADER || (frame[0] & 0xff) != IoFrame.FRAME_IO
                || IoFrame.kind(frame) != 0) {
            return null;
        }
        int at = head(IoFrame.op(frame));
        if (at < 0) {
            return null;
        }
        at += IoFrame.HEADER;
        String[] out = new String[3];
        for (int index = 0; index < out.length; index++) {
            if (at + 2 > frame.length) {
                return null;
            }
            int length = (frame[at] & 0xff) | ((frame[at + 1] & 0xff) << 8);
            at += 2;
            if (length > TEXT_MAX || at + length > frame.length) {
                return null;
            }
            try {
                out[index] = StandardCharsets.UTF_8.newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT)
                        .decode(ByteBuffer.wrap(frame, at, length))
                        .toString();
            } catch (CharacterCodingException bad) {
                return null;
            }
            at += length;
        }
        return at == frame.length ? out : null;
    }

    /** The status answer's first byte for a canAuthenticate(BIOMETRIC_STRONG) answer: 1 ready, 0 none enrolled, 2. */
    static int authState(int canAuthenticate) {
        switch (canAuthenticate) {
            case BIOMETRIC_SUCCESS:
                return 1;
            case BIOMETRIC_ERROR_NONE_ENROLLED:
                return 0;
            default:
                return 2;
        }
    }

    /** The answer status of a prompt error: back for a cancel, blocked for a lockout and everything else. */
    static int errorStatus(int code) {
        switch (code) {
            case ERROR_CANCELED:
            case ERROR_USER_CANCELED:
            case ERROR_NEGATIVE_BUTTON:
                return IoFrame.BIO_BACK;
            default:
                return IoFrame.BIO_BLOCKED;
        }
    }

    /**
     * The answer status of a key or cipher step that threw (not a lost or invalidated key, which is KEY_MISSING, nor a
     * GCM refusal, CRYPTO_FAILED): DEVICE_LOCKED while the device is locked (yw.bio.v1 needs an unlocked device; Rust
     * reads it as "back", spec/15 §6.2 — S07 keeps its button), else KEY_FAILED for setting up a seal and BIO_BLOCKED
     * otherwise (2026-12-04 A5-4 review: before, a locked device was blocked too, so a screen turned off before the
     * prompt was drawn gave the "too many tries" line and W02).
     */
    static int failure(boolean deviceLocked, boolean sealSetup) {
        if (deviceLocked) {
            return IoFrame.DEVICE_LOCKED;
        }
        return sealSetup ? IoFrame.KEY_FAILED : IoFrame.BIO_BLOCKED;
    }

    /**
     * Fingerprint approval's key status byte (2026-12-04 A5-5, spec/15 §6.4): 0 absent, 1 present and usable, 2
     * permanently invalidated (an enrolment changed), 4 present but not set up while the device is locked (2026-12-04
     * A5-5 review: Rust reads it as "back" for an "on" approval, never as absent), 3 when the Keystore could not tell
     * otherwise (Rust reads it as unknown and blocks; never "absent").
     */
    static int confirmState(boolean present, boolean invalidated, boolean failed, boolean locked) {
        if (failed) {
            return present && locked ? 4 : 3;
        }
        if (!present) {
            return 0;
        }
        return invalidated ? 2 : 1;
    }

    /**
     * Fingerprint approval's answer body after a success (2026-12-04 A5-5): level ‖ the 32-byte MAC the CryptoObject's
     * Mac computed, or null when the MAC is not 32 bytes (Rust then reads no confirmation).
     */
    static byte[] confirmAnswer(int level, byte[] mac) {
        if (mac == null || mac.length != IoFrame.DIGEST_LEN) {
            return null;
        }
        byte[] out = new byte[1 + IoFrame.DIGEST_LEN];
        out[0] = (byte) level;
        System.arraycopy(mac, 0, out, 1, IoFrame.DIGEST_LEN);
        return out;
    }

    /** The level byte for KeyInfo.getSecurityLevel(): 0 software, 1 TEE, 2 StrongBox, 3 for an unknown level. */
    static int levelByte(int securityLevel) {
        return securityLevel >= 0 && securityLevel <= 2 ? securityLevel : 3;
    }
}
