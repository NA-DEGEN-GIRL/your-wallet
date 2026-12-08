package dev.yw.app;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

/**
 * The JVM tests of the YubiKey card lane's Java half (spec/15 §10; 2026-12-08 A6-1): the op and status numbers of
 * yw-android io_request, the frames IoFrame takes, and the management cipher against the vectors yw-win's CNG tests
 * use (FIPS-197 C.1-C.3, the 3DES example). Run from {@link JvmTests}.
 */
final class CardTests {
    private CardTests() {}

    private static void check(boolean condition, String what) {
        JvmTests.check(condition, what);
    }

    private static byte[] hex(String text) {
        byte[] out = new byte[text.length() / 2];
        for (int at = 0; at < out.length; at++) {
            out[at] = (byte) Integer.parseInt(text.substring(at * 2, at * 2 + 2), 16);
        }
        return out;
    }

    private static byte[] frame(int op, int kind, long id, byte[] body) {
        return ByteBuffer.allocate(IoFrame.HEADER + body.length)
                .order(ByteOrder.LITTLE_ENDIAN)
                .put((byte) IoFrame.FRAME_IO)
                .put((byte) op)
                .put((byte) kind)
                .putLong(id)
                .put(body)
                .array();
    }

    private static byte[] cipherFrame(int code, int direction, byte[] key, byte[] block) {
        byte[] body = new byte[2 + key.length + block.length];
        body[0] = (byte) code;
        body[1] = (byte) direction;
        System.arraycopy(key, 0, body, 2, key.length);
        System.arraycopy(block, 0, body, 2 + key.length, block.length);
        return frame(IoFrame.OP_CARD_CIPHER, 0, 7, body);
    }

    /** yw-android io_request Op::Card* and status::CARD_*. */
    static void constants() {
        check(IoFrame.OP_CARD_WAIT == 15 && IoFrame.OP_CARD_NFC == 16 && IoFrame.OP_CARD_USB == 17
                && IoFrame.OP_CARD_RELEASE == 18 && IoFrame.OP_CARD_CIPHER == 19, "card ops");
        check(IoFrame.CARD_GONE == 18 && IoFrame.CARD_BUSY == 19 && IoFrame.CARD_DENIED == 20
                && IoFrame.CARD_UNSUPPORTED == 21, "card statuses");
        // 2026-12-08 A6-3: yw-android card_io ALLOW_*, KIND_*, RELEASE_* and card_loopback CARD_TAG, PENDING.
        check(IoFrame.ALLOW_NFC == 1 && IoFrame.ALLOW_USB == 2 && IoFrame.ALLOW_LOOPBACK == 0x80, "allow bits");
        check(IoFrame.KIND_NFC == 1 && IoFrame.KIND_USB == 2 && IoFrame.KIND_USB_READER == 3, "kinds");
        check(IoFrame.RELEASE_RESET == 1 && IoFrame.RELEASE_RESET_DONE == 2, "release bits");
        check(CardLoop.TAG == 0xC7 && CardLoop.PENDING == 0xFF, "loopback bytes");
        for (int op = 0; op < 32; op++) {
            check(IoFrame.isCard(op) == (op >= 15 && op <= 19), "card op " + op);
        }
    }

    /** The card frames IoFrame takes, each length exact. */
    static void frames() {
        check(IoFrame.valid(frame(IoFrame.OP_CARD_WAIT, 0, 1, new byte[] {3})), "wait");
        check(IoFrame.valid(frame(IoFrame.OP_CARD_WAIT, 0, 1, new byte[] {1})), "wait nfc");
        check(!IoFrame.valid(frame(IoFrame.OP_CARD_WAIT, 0, 1, new byte[] {0})), "wait for nothing");
        check(!IoFrame.valid(frame(IoFrame.OP_CARD_WAIT, 0, 1, new byte[] {4})), "wait unknown");
        // 2026-12-08 A6-3: the -DeviceTest loopback bit, only with a transport.
        check(IoFrame.valid(frame(IoFrame.OP_CARD_WAIT, 0, 1, new byte[] {(byte) 0x83})), "wait loopback");
        check(!IoFrame.valid(frame(IoFrame.OP_CARD_WAIT, 0, 1, new byte[] {(byte) 0x80})), "loopback alone");
        check(!IoFrame.valid(frame(IoFrame.OP_CARD_WAIT, 0, 1, new byte[] {0x41})), "wait bit 6");
        check(!IoFrame.valid(frame(IoFrame.OP_CARD_WAIT, 1, 1, new byte[] {1})), "wait kind");
        check(!IoFrame.valid(frame(IoFrame.OP_CARD_WAIT, 0, 1, new byte[] {1, 1})), "wait long");
        check(IoFrame.valid(frame(IoFrame.OP_CARD_NFC, 0, 1, new byte[4])), "nfc short");
        check(IoFrame.valid(frame(IoFrame.OP_CARD_NFC, 0, 1, new byte[261])), "nfc 261");
        check(!IoFrame.valid(frame(IoFrame.OP_CARD_NFC, 0, 1, new byte[262])), "nfc 262");
        check(!IoFrame.valid(frame(IoFrame.OP_CARD_NFC, 0, 1, new byte[3])), "nfc 3");
        check(IoFrame.valid(frame(IoFrame.OP_CARD_USB, 0, 1, new byte[0])), "usb read");
        check(IoFrame.valid(frame(IoFrame.OP_CARD_USB, 0, 1, new byte[271])), "usb 271");
        check(!IoFrame.valid(frame(IoFrame.OP_CARD_USB, 0, 1, new byte[272])), "usb 272");
        check(!IoFrame.valid(frame(IoFrame.OP_CARD_USB, 0, 1, new byte[9])), "usb 9");
        check(IoFrame.valid(frame(IoFrame.OP_CARD_RELEASE, 0, 1, new byte[] {3})), "release");
        check(!IoFrame.valid(frame(IoFrame.OP_CARD_RELEASE, 0, 1, new byte[] {4})), "release unknown");
        check(!IoFrame.valid(frame(IoFrame.OP_CARD_RELEASE, 0, 1, new byte[0])), "release empty");
        check(IoFrame.valid(cipherFrame(0x08, 1, new byte[16], new byte[16])), "aes-128");
        check(IoFrame.valid(cipherFrame(0x0A, 2, new byte[24], new byte[16])), "aes-192");
        check(IoFrame.valid(cipherFrame(0x0C, 1, new byte[32], new byte[16])), "aes-256");
        check(IoFrame.valid(cipherFrame(0x03, 2, new byte[24], new byte[8])), "3des");
        check(!IoFrame.valid(cipherFrame(0x08, 1, new byte[16], new byte[32])), "two blocks");
        check(!IoFrame.valid(cipherFrame(0x03, 1, new byte[16], new byte[8])), "2-key 3des");
        check(!IoFrame.valid(cipherFrame(0x0C, 1, new byte[24], new byte[16])), "aes-256 short key");
        check(!IoFrame.valid(cipherFrame(0x08, 3, new byte[16], new byte[16])), "direction");
        check(!IoFrame.valid(cipherFrame(0x07, 1, new byte[16], new byte[16])), "algorithm");
        check(CardCipher.run(cipherFrame(0x08, 1, new byte[16], new byte[15])) == null, "never run");
    }

    /** The CNG vectors of yw-win cng.rs: AES ECB one block both ways, and 3DES. */
    static void cipher() {
        byte[] plain = hex("00112233445566778899aabbccddeeff");
        String[][] aes = {
            {"08", "000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"},
            {"0a", "000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"},
            {"0c", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "8ea2b7ca516745bfeafc49904b496089"},
        };
        for (String[] vector : aes) {
            int code = Integer.parseInt(vector[0], 16);
            byte[] key = hex(vector[1]);
            byte[] encrypted = CardCipher.run(cipherFrame(code, CardCipher.ENCRYPT, key, plain));
            check(Arrays.equals(encrypted, hex(vector[2])), "aes encrypt " + vector[0]);
            byte[] decrypted = CardCipher.run(cipherFrame(code, CardCipher.DECRYPT, key, hex(vector[2])));
            check(Arrays.equals(decrypted, plain), "aes decrypt " + vector[0]);
        }
        byte[] key = hex("0123456789abcdef23456789abcdef01456789abcdef0123");
        byte[] block = hex("5468652071756663");
        byte[] encrypted = CardCipher.run(cipherFrame(0x03, CardCipher.ENCRYPT, key, block));
        check(Arrays.equals(encrypted, hex("a826fd8ce53b855f")), "3des encrypt");
        check(Arrays.equals(CardCipher.run(cipherFrame(0x03, CardCipher.DECRYPT, key, encrypted)), block),
                "3des decrypt");
        // 2026-12-08 A6-1 review: the YubiKey's factory management key (firmware before 5.7, yw-core
        // piv::DEFAULT_MANAGEMENT_KEY) is 3DES with K1 = K2 = K3, so EDE is single DES under 0102030405060708; a
        // provider that refuses or changes such a key would break every card on its default key. The answers are
        // single DES's, from two other implementations (Windows CNG through .NET DES and OpenSSL des-ede3), not
        // from this provider. On Android itself this runs first at A6-3's sp37 run (spec/15 §18 113 (6)).
        byte[] factory = hex("010203040506070801020304050607080102030405060708");
        String[][] des = {{"5468652071756663", "bd0b28a8d82c0d93"}, {"0000000000000000", "b073dc3fb209536d"}};
        for (String[] vector : des) {
            byte[] out = CardCipher.run(cipherFrame(0x03, CardCipher.ENCRYPT, factory, hex(vector[0])));
            check(Arrays.equals(out, hex(vector[1])), "3des factory key encrypt " + vector[0]);
            check(Arrays.equals(CardCipher.run(cipherFrame(0x03, CardCipher.DECRYPT, factory, hex(vector[1]))),
                    hex(vector[0])), "3des factory key decrypt " + vector[0]);
        }
        // The frame is left to the caller (CardWorker zeroes it); the answer is a fresh array.
        byte[] frame = cipherFrame(0x08, CardCipher.ENCRYPT, hex(aes[0][1]), plain);
        byte[] copy = frame.clone();
        byte[] answer = CardCipher.run(frame);
        check(Arrays.equals(frame, copy), "the frame is not changed");
        Arrays.fill(answer, (byte) 0);
        check(Arrays.equals(CardCipher.run(frame), hex(aes[0][2])), "a fresh answer each time");
    }
}
