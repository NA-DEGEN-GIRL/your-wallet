package dev.yw.app;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/**
 * One block of the YubiKey PIV management-key authentication (spec/15 §10, spec/10 §5.3; 2026-12-08 A6-1): the
 * card-lane op 19 (yw-android card_io BrokerCipher). Body: algorithm (the PIV code: 0x03 3DES, 0x08 AES-128,
 * 0x0A AES-192, 0x0C AES-256) ‖ direction (1 encrypt, 2 decrypt) ‖ key ‖ block, each length exact for the algorithm;
 * the answer is the one block. ECB with no padding over exactly one block, never anything else: a frame of another
 * shape is not run.
 *
 * <p>The key is a card-write permission (not a wallet secret): the copy this class makes is zeroed after use, the
 * caller zeroes the frame and the answer; the copy inside {@link SecretKeySpec} and the provider cannot be wiped (the
 * residual of spec/15 §2.4).
 *
 * <p>Platform-neutral: tested by the JVM runner (CardTests, the CNG vectors of yw-win).
 */
final class CardCipher {
    static final int ENCRYPT = 1;
    static final int DECRYPT = 2;

    private CardCipher() {}

    /** The key length of a PIV algorithm code, 0 for another code. */
    static int keyLen(int code) {
        switch (code) {
            case 0x03:
            case 0x0A:
                return 24;
            case 0x08:
                return 16;
            case 0x0C:
                return 32;
            default:
                return 0;
        }
    }

    /** The block length of a PIV algorithm code, 0 for another code. */
    static int blockLen(int code) {
        switch (code) {
            case 0x03:
                return 8;
            case 0x08:
            case 0x0A:
            case 0x0C:
                return 16;
            default:
                return 0;
        }
    }

    /** Whether frame is a cipher request of exactly one block (kind 0). */
    static boolean valid(byte[] frame) {
        if (frame == null || frame.length < IoFrame.HEADER + 2 || IoFrame.kind(frame) != 0) {
            return false;
        }
        int code = frame[IoFrame.HEADER] & 0xff;
        int direction = frame[IoFrame.HEADER + 1] & 0xff;
        int key = keyLen(code);
        return key != 0
                && (direction == ENCRYPT || direction == DECRYPT)
                && frame.length == IoFrame.HEADER + 2 + key + blockLen(code);
    }

    /** The block of a valid frame, or null (an invalid frame, or the provider refused). */
    static byte[] run(byte[] frame) {
        if (!valid(frame)) {
            return null;
        }
        int code = frame[IoFrame.HEADER] & 0xff;
        int direction = frame[IoFrame.HEADER + 1] & 0xff;
        int keyAt = IoFrame.HEADER + 2;
        int key = keyLen(code);
        int block = blockLen(code);
        byte[] keyBytes = Arrays.copyOfRange(frame, keyAt, keyAt + key);
        try {
            Cipher cipher = Cipher.getInstance(code == 0x03 ? "DESede/ECB/NoPadding" : "AES/ECB/NoPadding");
            cipher.init(direction == ENCRYPT ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE,
                    new SecretKeySpec(keyBytes, code == 0x03 ? "DESede" : "AES"));
            byte[] out = cipher.doFinal(frame, keyAt + key, block);
            if (out == null || out.length != block) {
                if (out != null) {
                    Arrays.fill(out, (byte) 0);
                }
                return null;
            }
            return out;
        } catch (GeneralSecurityException | RuntimeException refused) {
            return null;
        } finally {
            Arrays.fill(keyBytes, (byte) 0);
        }
    }
}
