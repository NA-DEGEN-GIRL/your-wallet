package dev.yw.app;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;

/**
 * The WalletConnect Verify attestation's ES256 check (spec/13 §7, spec/15 §12; 2026-12-11 A7-1): op 24, served on the
 * I/O thread (no network, no person). The body is x ‖ y ‖ the SHA-256 digest of the JWT's signing input ‖ r ‖ s (32
 * bytes each, yw-android ws_io p256_verify); the answer is one byte, 1 only when the platform's {@code NONEwithECDSA}
 * (the digest is given, not hashed again) accepted the signature for that P-256 public key. The point must be on the
 * curve and r, s in [1, n-1], checked here first; anything else, a failure of the platform included, answers 0 (Verify
 * then says unknown, never verified: fail closed). The same check as yw-win's CNG {@code p256_verify}.
 *
 * <p>Platform-neutral: tested by the JVM runner (JvmTests.ecVerify) with the RFC 6979 A.2.5 vector.
 */
final class EcVerify {
    /** The body: x, y, digest, r, s. */
    static final int BODY = 160;

    private static final BigInteger P = new BigInteger(
            "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16);
    private static final BigInteger A = P.subtract(BigInteger.valueOf(3));
    private static final BigInteger B = new BigInteger(
            "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16);
    private static final BigInteger N = new BigInteger(
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16);

    private EcVerify() {}

    /** The answer of a P-256 frame (body {@link #BODY} bytes after the I/O header): {1} or {0}. */
    static byte[] answer(byte[] frame) {
        if (frame == null || frame.length != IoFrame.HEADER + BODY) {
            return new byte[] {0};
        }
        int at = IoFrame.HEADER;
        boolean valid = verify(part(frame, at), part(frame, at + 32), part(frame, at + 64), part(frame, at + 96),
                part(frame, at + 128));
        return new byte[] {(byte) (valid ? 1 : 0)};
    }

    private static byte[] part(byte[] frame, int offset) {
        byte[] out = new byte[32];
        System.arraycopy(frame, offset, out, 0, 32);
        return out;
    }

    /** Whether (r, s) signs digest for the P-256 point (x, y) (class doc); false on any failure. */
    static boolean verify(byte[] x, byte[] y, byte[] digest, byte[] r, byte[] s) {
        try {
            BigInteger px = new BigInteger(1, x);
            BigInteger py = new BigInteger(1, y);
            BigInteger pr = new BigInteger(1, r);
            BigInteger ps = new BigInteger(1, s);
            if (px.compareTo(P) >= 0 || py.compareTo(P) >= 0 || !onCurve(px, py)) {
                return false;
            }
            if (pr.signum() <= 0 || ps.signum() <= 0 || pr.compareTo(N) >= 0 || ps.compareTo(N) >= 0) {
                return false;
            }
            AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
            parameters.init(new ECGenParameterSpec("secp256r1"));
            ECParameterSpec spec = parameters.getParameterSpec(ECParameterSpec.class);
            PublicKey key = KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(new ECPoint(px, py), spec));
            Signature check = Signature.getInstance("NONEwithECDSA");
            check.initVerify(key);
            check.update(digest);
            return check.verify(der(pr, ps));
        } catch (Throwable failure) {
            return false;
        }
    }

    private static boolean onCurve(BigInteger x, BigInteger y) {
        BigInteger left = y.multiply(y).mod(P);
        BigInteger right = x.multiply(x).multiply(x).add(A.multiply(x)).add(B).mod(P);
        return left.equals(right);
    }

    /** The DER SEQUENCE of two INTEGERs (each below 2^256, so every length fits one byte). */
    static byte[] der(BigInteger r, BigInteger s) {
        byte[] rb = r.toByteArray();
        byte[] sb = s.toByteArray();
        int length = 2 + rb.length + 2 + sb.length;
        byte[] out = new byte[2 + length];
        int at = 0;
        out[at++] = 0x30;
        out[at++] = (byte) length;
        out[at++] = 0x02;
        out[at++] = (byte) rb.length;
        System.arraycopy(rb, 0, out, at, rb.length);
        at += rb.length;
        out[at++] = 0x02;
        out[at++] = (byte) sb.length;
        System.arraycopy(sb, 0, out, at, sb.length);
        return out;
    }
}
