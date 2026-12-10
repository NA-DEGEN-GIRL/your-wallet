package dev.yw.app;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;

/**
 * The JVM tests of the WalletConnect relay socket's Java half (spec/15 §12, spec/13 §4, §7; 2026-12-11 A7-1): the op and
 * status numbers of yw-android io_request, the open request yw-android ws_io pins (PINNED_OPEN), the upgrade answer's
 * check (RFC 6455 §1.3's sample key, every refusal), the header block's bound, and the P-256 check with the RFC 6979
 * A.2.5 vector and a fresh JVM key. Run from {@link JvmTests}.
 */
final class SocketTests {
    private SocketTests() {}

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

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    private static byte[] frame(int op, long id, byte[] body) {
        return ByteBuffer.allocate(IoFrame.HEADER + body.length)
                .order(ByteOrder.LITTLE_ENDIAN)
                .put((byte) IoFrame.FRAME_IO)
                .put((byte) op)
                .put((byte) 0)
                .putLong(id)
                .put(body)
                .array();
    }

    /** yw-android ws_io tests PINNED_OPEN and the request bytes it is followed by. */
    static final String PINNED_OPEN = "01983a0000fb20096d6f636b2e74657374186447686c49484e68625842735a5342756232356a5a513d3dba00";
    static final String REQUEST = "GET /ws/echo HTTP/1.1\r\nHost: mock.test:8443\r\nUpgrade: websocket\r\n"
            + "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            + "Sec-WebSocket-Version: 13\r\nUser-Agent: YourWallet/3\r\n\r\n";
    static final String KEY = "dGhlIHNhbXBsZSBub25jZQ==";

    private static byte[] openBody() {
        byte[] head = hex(PINNED_OPEN);
        byte[] request = ascii(REQUEST);
        byte[] body = Arrays.copyOf(head, head.length + request.length);
        System.arraycopy(request, 0, body, head.length, request.length);
        return body;
    }

    /** yw-android io_request Op::Ws*, Op::P256 and status::WS_*. */
    static void constants() {
        check(IoFrame.OP_WS_OPEN == 20 && IoFrame.OP_WS_READ == 21 && IoFrame.OP_WS_WRITE == 22
                && IoFrame.OP_WS_CLOSE == 23 && IoFrame.OP_P256 == 24, "socket ops");
        check(IoFrame.WS_HANDSHAKE == 22 && IoFrame.WS_CLOSED == 23, "socket statuses");
        check(WsHandshake.HEADER_MAX == 16_384 && WsHandshake.VERSION == 1 && EcVerify.BODY == 160, "lengths");
        for (int op = 0; op < 32; op++) {
            check(IoFrame.isSocket(op) == (op >= 20 && op <= 23), "socket op " + op);
        }
    }

    /** The open request as Rust writes it, and every shape it refuses. */
    static void openFrames() {
        byte[] frame = frame(IoFrame.OP_WS_OPEN, 9, openBody());
        check(IoFrame.valid(frame), "pinned open valid");
        WsHandshake.Open open = WsHandshake.open(frame);
        check(open != null && open.connectMs == 15_000 && open.port == 8443 && open.host.equals("mock.test")
                && open.key.equals(KEY) && open.requestLength == REQUEST.length()
                && new String(frame, open.requestOffset, open.requestLength, StandardCharsets.US_ASCII).equals(REQUEST),
                "pinned open read");
        // Each byte cut, a wrong version, an IP-literal host, a key that is not 16 bytes, a request length that
        // does not end the body, a request that is not a GET of a path.
        for (int cut = 0; cut < frame.length; cut++) {
            check(WsHandshake.open(Arrays.copyOf(frame, cut)) == null, "cut " + cut);
        }
        byte[] wrong = frame.clone();
        wrong[IoFrame.HEADER] = 2;
        check(WsHandshake.open(wrong) == null, "version");
        check(!WsHandshake.dnsName("10.0.2.2") && !WsHandshake.dnsName("[::1]") && !WsHandshake.dnsName("Mock.test")
                && !WsHandshake.dnsName(".mock.test") && WsHandshake.dnsName("relay.walletconnect.org"), "host names");
        // 2026-12-11 A7-1 review: inet_aton forms with a letter in them are addresses too.
        check(!WsHandshake.dnsName("0x7f.1") && !WsHandshake.dnsName("1.0x7f") && !WsHandshake.dnsName("0x7f.0.0.1")
                && !WsHandshake.dnsName("0x7f000001") && !WsHandshake.dnsName("mock.test.")
                && WsHandshake.dnsName("mock.test") && WsHandshake.dnsName("localhost")
                && WsHandshake.dnsName("a1.xn--p1ai"), "inet_aton host forms");
        byte[] key = frame.clone();
        key[IoFrame.HEADER + 1 + 4 + 2 + 1 + 9 + 1 + 22] = 'A';
        check(WsHandshake.open(key) == null, "key not canonical base64 of 16 bytes");
        byte[] longer = Arrays.copyOf(frame, frame.length + 1);
        check(WsHandshake.open(longer) == null, "trailing byte");
        byte[] post = frame.clone();
        post[frame.length - REQUEST.length()] = 'P';
        check(WsHandshake.open(post) == null, "not a GET");
        check(!IoFrame.valid(frame(IoFrame.OP_WS_CLOSE, 1, new byte[7])), "close body");
        check(IoFrame.valid(frame(IoFrame.OP_WS_CLOSE, 1, new byte[8])), "close");
        check(!IoFrame.valid(frame(IoFrame.OP_WS_WRITE, 1, new byte[8])), "empty write");
        check(IoFrame.valid(frame(IoFrame.OP_WS_WRITE, 1, new byte[9])), "write");
        byte[] read = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN).putLong(1).putInt(65_536).putInt(1_000)
                .array();
        check(IoFrame.valid(frame(IoFrame.OP_WS_READ, 1, read)), "read");
        byte[] small = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN).putLong(1).putInt(100).putInt(1_000)
                .array();
        check(!IoFrame.valid(frame(IoFrame.OP_WS_READ, 1, small)), "read below one chunk");
        check(IoFrame.valid(frame(IoFrame.OP_P256, 1, new byte[160])), "p256");
        check(!IoFrame.valid(frame(IoFrame.OP_P256, 1, new byte[159])), "p256 length");
    }

    private static int answer(String block) {
        return WsHandshake.check(block.getBytes(StandardCharsets.ISO_8859_1), KEY);
    }

    /** RFC 6455 §1.3: the sample key's accept; the answer's checks. */
    static void upgradeAnswers() {
        check(WsHandshake.expectedAccept(KEY).equals("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="), "RFC 6455 sample accept");
        String good = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                + "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
        check(answer(good) == 101, "good");
        check(answer("HTTP/1.1 101\r\nupgrade: WebSocket\r\nconnection: keep-alive, upgrade\r\n"
                + "sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n") == 101, "names and tokens ignore case");
        check(answer(good.replace("s3pPLMBi", "s3pPLMBj")) == WsHandshake.REFUSED, "wrong accept");
        check(answer(good.replace("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n", ""))
                == WsHandshake.REFUSED, "no accept");
        check(answer(good.replace("\r\n\r\n", "\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"))
                == WsHandshake.REFUSED, "two accepts");
        check(answer(good.replace("Upgrade: websocket", "Upgrade: h2c")) == WsHandshake.REFUSED, "wrong upgrade");
        check(answer(good.replace("Connection: Upgrade", "Connection: close")) == WsHandshake.REFUSED, "no upgrade token");
        check(answer(good.replace("\r\n\r\n", "\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n"))
                == WsHandshake.REFUSED, "an extension");
        check(answer(good.replace("\r\n\r\n", "\r\nSec-WebSocket-Protocol: irn\r\n\r\n")) == WsHandshake.REFUSED,
                "a subprotocol");
        check(answer(good.replace("\r\nConnection", "\r\n Connection")) == WsHandshake.REFUSED, "folded line");
        check(answer(good.replace("Upgrade: websocket", "Upgrade: webésocket")) == WsHandshake.REFUSED, "non-ASCII");
        check(answer(good.replace("HTTP/1.1 101", "HTTP/1.0 101")) == WsHandshake.REFUSED, "HTTP/1.0");
        check(answer(good.replace("\r\n\r\n", "\r\n")) == WsHandshake.REFUSED, "no blank line");
        check(answer("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n") == 401, "401 is the server's status");
        check(answer("HTTP/1.1 403\r\n\r\n") == 403, "403");
        check(answer("HTTP/1.1 4x1 No\r\n\r\n") == WsHandshake.REFUSED, "status digits");
        check(answer("HTTP/1.1 999 No\r\n\r\n") == WsHandshake.REFUSED, "status range");
        check(Arrays.equals(WsHandshake.answer(101), new byte[] {101, 0})
                && Arrays.equals(WsHandshake.answer(401), new byte[] {(byte) 0x91, 1}), "answer bytes");
    }

    /** The header block is read up to its blank line only, and never past 16 KiB. */
    static void headerBlock() {
        byte[] stream = ascii("HTTP/1.1 101\r\nUpgrade: websocket\r\n\r\n\u0081\u0002hi");
        ByteArrayInputStream in = new ByteArrayInputStream(stream);
        try {
            byte[] block = WsHandshake.readHeader(in);
            check(block.length == stream.length - 4, "block ends at the blank line");
            check(in.available() == 4, "the frame's bytes stay in the stream");
        } catch (IOException failure) {
            check(false, "good block");
        }
        byte[] big = new byte[WsHandshake.HEADER_MAX + 10];
        Arrays.fill(big, (byte) 'a');
        boolean refused = false;
        try {
            WsHandshake.readHeader(new ByteArrayInputStream(big));
        } catch (WsHandshake.Refused tooLong) {
            refused = true;
        } catch (IOException other) {
            refused = false;
        }
        check(refused, "16 KiB bound");
        boolean ended = false;
        try {
            WsHandshake.readHeader(new ByteArrayInputStream(ascii("HTTP/1.1 101\r\n")));
        } catch (WsHandshake.Refused wrong) {
            ended = false;
        } catch (IOException eof) {
            ended = true;
        }
        check(ended, "end of stream");
    }

    private static byte[] p256Frame(byte[] x, byte[] y, byte[] digest, byte[] r, byte[] s) {
        byte[] body = new byte[160];
        System.arraycopy(x, 0, body, 0, 32);
        System.arraycopy(y, 0, body, 32, 32);
        System.arraycopy(digest, 0, body, 64, 32);
        System.arraycopy(r, 0, body, 96, 32);
        System.arraycopy(s, 0, body, 128, 32);
        return frame(IoFrame.OP_P256, 3, body);
    }

    private static byte[] fixed32(BigInteger value) {
        byte[] raw = value.toByteArray();
        byte[] out = new byte[32];
        int copy = Math.min(raw.length, 32);
        System.arraycopy(raw, raw.length - copy, out, 32 - copy, copy);
        return out;
    }

    /** RFC 6979 A.2.5 (P-256, SHA-256, "sample") and a fresh JVM key; every refusal answers 0. */
    static void p256() {
        byte[] x = hex("60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6");
        byte[] y = hex("7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299");
        byte[] r = hex("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716");
        byte[] s = hex("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8");
        byte[] digest;
        try {
            digest = MessageDigest.getInstance("SHA-256").digest(ascii("sample"));
        } catch (java.security.NoSuchAlgorithmException missing) {
            check(false, "SHA-256");
            return;
        }
        check(Arrays.equals(EcVerify.answer(p256Frame(x, y, digest, r, s)), new byte[] {1}), "RFC 6979 vector");
        byte[] flipped = digest.clone();
        flipped[0] ^= 1;
        check(Arrays.equals(EcVerify.answer(p256Frame(x, y, flipped, r, s)), new byte[] {0}), "another digest");
        byte[] offCurve = y.clone();
        offCurve[31] ^= 1;
        check(Arrays.equals(EcVerify.answer(p256Frame(x, offCurve, digest, r, s)), new byte[] {0}), "off the curve");
        check(Arrays.equals(EcVerify.answer(p256Frame(x, y, digest, new byte[32], s)), new byte[] {0}), "r zero");
        byte[] n = hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
        check(Arrays.equals(EcVerify.answer(p256Frame(x, y, digest, r, n)), new byte[] {0}), "s = n");
        check(Arrays.equals(EcVerify.answer(Arrays.copyOf(p256Frame(x, y, digest, r, s), 170)), new byte[] {0}),
                "length");
        // A fresh key: the platform's SHA256withECDSA signature, as r ‖ s, checks against its digest.
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair pair = generator.generateKeyPair();
            ECPublicKey key = (ECPublicKey) pair.getPublic();
            Signature sign = Signature.getInstance("SHA256withECDSA");
            sign.initSign(pair.getPrivate());
            byte[] message = ascii("eyJhbGciOiJFUzI1NiJ9.eyJpZCI6IngifQ");
            sign.update(message);
            byte[] der = sign.sign();
            int rLength = der[3];
            BigInteger fr = new BigInteger(1, Arrays.copyOfRange(der, 4, 4 + rLength));
            BigInteger fs = new BigInteger(1, Arrays.copyOfRange(der, 6 + rLength, der.length));
            byte[] fresh = MessageDigest.getInstance("SHA-256").digest(message);
            check(EcVerify.verify(fixed32(key.getW().getAffineX()), fixed32(key.getW().getAffineY()), fresh,
                    fixed32(fr), fixed32(fs)), "fresh key");
            check(Arrays.equals(EcVerify.der(fr, fs), der), "DER as the platform writes it");
        } catch (java.security.GeneralSecurityException failure) {
            check(false, "JVM P-256");
        }
    }
}
