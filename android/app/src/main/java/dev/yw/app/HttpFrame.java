package dev.yw.app;

import java.io.IOException;
import java.io.InputStream;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateException;
import java.util.Arrays;
import javax.net.ssl.SSLException;

/**
 * The HTTPS request and answer layouts of the platform I/O broker's HTTP lane (spec/15 §12, §3.2; 2026-11-26 A3-2),
 * the same bytes as yw-android http_io (its Rust tests and JvmTests.httpFrames pin them). The request is the body of
 * an op-5 I/O frame (little-endian): version 1 ‖ method (1 GET, 2 POST) ‖ connect ms (4) ‖ read ms (4) ‖ response cap
 * (4) ‖ URL length (2) ‖ URL (https only) ‖ header count (1) ‖ per header: name length (1) ‖ name ‖ value length (2) ‖
 * value ‖ body length (4) ‖ body. The answer: status (2) ‖ Content-Type length (2) ‖ Content-Type ‖ body.
 *
 * <p>Everything Rust already checked is checked again here (a request this build cannot read is BAD_REQUEST, never a
 * best effort): the URL is printable ASCII starting with https://, no header is one Java or the stack owns (Rust's
 * RESERVED_HEADERS), the lengths are exact. The body is not copied: the worker writes it from the frame, which it
 * zeroes after use. The URL and the header values become Strings (the URL can hold an RPC token): spec/15 §2.4 lists
 * that residual.
 *
 * <p>Java exceptions become a fixed status ({@link #statusOf}); their text, class name and stack go nowhere (§3.3).
 *
 * <p>Platform-neutral: tested by the JVM runner (§18 42 N15).
 */
final class HttpFrame {
    static final int VERSION = 1;
    static final int GET = 1;
    static final int POST = 2;
    static final int MAX_HEADERS = 16;
    /** yw-platform http limits. */
    static final int MAX_URL = 2048;
    static final int MAX_REQUEST_BODY = 1_048_576;
    static final int MAX_RESPONSE_CAP = 16 * 1_048_576;
    static final int MAX_HEADER_VALUE = 4096;
    static final int MAX_CONTENT_TYPE = 256;
    /** What Java adds to every request (yw-win sends the same agent; the stack would send the device's model). */
    static final String USER_AGENT = "YourWallet/3";
    /** No transparent compression: the cap is on the bytes that arrive. */
    static final String ACCEPT_ENCODING = "identity";

    /** Header names the caller may not set (lower case; also every "proxy-" name). The same list as Rust's. */
    static final String[] RESERVED = {
        "host", "content-length", "transfer-encoding", "connection", "keep-alive", "upgrade", "te", "trailer",
        "expect", "cookie", "cookie2", "origin", "referer", "user-agent", "accept-encoding", "proxy-authorization",
        "proxy-connection",
    };

    private HttpFrame() {}

    /** One request read from a frame. The body stays in the frame: [bodyOffset, bodyOffset + bodyLength). */
    static final class Request {
        final boolean post;
        final int connectMs;
        final int readMs;
        final int cap;
        final String url;
        final String[] names;
        final String[] values;
        final int bodyOffset;
        final int bodyLength;

        private Request(boolean post, int connectMs, int readMs, int cap, String url, String[] names, String[] values,
                int bodyOffset, int bodyLength) {
            this.post = post;
            this.connectMs = connectMs;
            this.readMs = readMs;
            this.cap = cap;
            this.url = url;
            this.names = names;
            this.values = values;
            this.bodyOffset = bodyOffset;
            this.bodyLength = bodyLength;
        }
    }

    /** A response body over its request's cap. */
    static final class TooLarge extends IOException {
        TooLarge() {
            super("too large");
        }
    }

    private static int u16(byte[] frame, int at) {
        return (frame[at] & 0xff) | (frame[at + 1] & 0xff) << 8;
    }

    private static long u32(byte[] frame, int at) {
        return (frame[at] & 0xffL) | (frame[at + 1] & 0xffL) << 8 | (frame[at + 2] & 0xffL) << 16
                | (frame[at + 3] & 0xffL) << 24;
    }

    private static boolean printable(byte[] frame, int at, int length) {
        for (int i = at; i < at + length; i++) {
            int unit = frame[i] & 0xff;
            if (unit < 0x20 || unit > 0x7e) {
                return false;
            }
        }
        return true;
    }

    static boolean reserved(String name) {
        String lower = name.toLowerCase(java.util.Locale.ROOT);
        if (lower.startsWith("proxy-")) {
            return true;
        }
        for (String one : RESERVED) {
            if (one.equals(lower)) {
                return true;
            }
        }
        return false;
    }

    private static boolean validName(byte[] frame, int at, int length) {
        if (length < 1 || length > 64) {
            return false;
        }
        for (int i = at; i < at + length; i++) {
            int unit = frame[i] & 0xff;
            boolean ok = (unit >= 'a' && unit <= 'z') || (unit >= 'A' && unit <= 'Z') || (unit >= '0' && unit <= '9')
                    || unit == '-';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    /** The request of an op-5 frame (its body starts at IoFrame.HEADER), or null when it breaks the layout. */
    static Request request(byte[] frame) {
        if (frame == null || frame.length < IoFrame.HEADER + 2) {
            return null;
        }
        int at = IoFrame.HEADER;
        try {
            if ((frame[at] & 0xff) != VERSION) {
                return null;
            }
            int method = frame[at + 1] & 0xff;
            if (method != GET && method != POST) {
                return null;
            }
            long connect = u32(frame, at + 2);
            long read = u32(frame, at + 6);
            long cap = u32(frame, at + 10);
            if (connect < 1 || connect > Integer.MAX_VALUE || read < 1 || read > Integer.MAX_VALUE
                    || cap > MAX_RESPONSE_CAP) {
                return null;
            }
            int urlLength = u16(frame, at + 14);
            at += 16;
            if (urlLength < 9 || urlLength > MAX_URL || !printable(frame, at, urlLength)) {
                return null;
            }
            String url = new String(frame, at, urlLength, StandardCharsets.US_ASCII);
            if (!url.startsWith("https://")) {
                return null;
            }
            at += urlLength;
            int count = frame[at] & 0xff;
            at += 1;
            if (count > MAX_HEADERS) {
                return null;
            }
            String[] names = new String[count];
            String[] values = new String[count];
            for (int i = 0; i < count; i++) {
                int nameLength = frame[at] & 0xff;
                if (!validName(frame, at + 1, nameLength)) {
                    return null;
                }
                names[i] = new String(frame, at + 1, nameLength, StandardCharsets.US_ASCII);
                if (reserved(names[i])) {
                    return null;
                }
                at += 1 + nameLength;
                int valueLength = u16(frame, at);
                if (valueLength > MAX_HEADER_VALUE || !printable(frame, at + 2, valueLength)) {
                    return null;
                }
                values[i] = new String(frame, at + 2, valueLength, StandardCharsets.US_ASCII);
                at += 2 + valueLength;
            }
            long bodyLength = u32(frame, at);
            at += 4;
            if (bodyLength > MAX_REQUEST_BODY || at + bodyLength != frame.length
                    || (method == GET && bodyLength != 0)) {
                return null;
            }
            return new Request(method == POST, (int) connect, (int) read, (int) cap, url, names, values, at,
                    (int) bodyLength);
        } catch (ArrayIndexOutOfBoundsException shortFrame) {
            return null;
        }
    }

    /** The answer bytes: status, the Content-Type when it is printable ASCII of at most 256 bytes, body[0, length). */
    static byte[] answer(int status, String contentType, byte[] body, int length) {
        byte[] type = new byte[0];
        if (contentType != null) {
            byte[] ascii = contentType.getBytes(StandardCharsets.US_ASCII);
            boolean ok = ascii.length <= MAX_CONTENT_TYPE && contentType.length() == ascii.length;
            for (int i = 0; ok && i < ascii.length; i++) {
                ok = ascii[i] >= 0x20 && ascii[i] <= 0x7e && contentType.charAt(i) < 0x80;
            }
            if (ok) {
                type = ascii;
            }
        }
        byte[] out = new byte[4 + type.length + length];
        out[0] = (byte) status;
        out[1] = (byte) (status >>> 8);
        out[2] = (byte) type.length;
        out[3] = (byte) (type.length >>> 8);
        System.arraycopy(type, 0, out, 4, type.length);
        if (length > 0) {
            System.arraycopy(body, 0, out, 4 + type.length, length);
        }
        return out;
    }

    /** A body read up to its cap: bytes[0, length). */
    static final class Body {
        byte[] bytes;
        int length;
    }

    /**
     * Reads in to its end, keeping at most cap bytes; a longer body is {@link TooLarge}. Every buffer it outgrows is
     * zeroed, and so is the last one when it throws. A null stream is an empty body.
     */
    static Body readCapped(InputStream in, int cap) throws IOException {
        Body body = new Body();
        body.bytes = new byte[Math.min(Math.max(cap, 0) + 1, 8192)];
        if (in == null) {
            return body;
        }
        try {
            while (true) {
                if (body.length == body.bytes.length) {
                    if (body.length > cap) {
                        throw new TooLarge();
                    }
                    int grown = (int) Math.min((long) cap + 1, (long) body.bytes.length * 2);
                    byte[] next = Arrays.copyOf(body.bytes, grown);
                    Arrays.fill(body.bytes, (byte) 0);
                    body.bytes = next;
                }
                int read = in.read(body.bytes, body.length, body.bytes.length - body.length);
                if (read < 0) {
                    break;
                }
                body.length += read;
                if (body.length > cap) {
                    throw new TooLarge();
                }
            }
        } catch (IOException | RuntimeException failure) {
            Arrays.fill(body.bytes, (byte) 0);
            throw failure;
        }
        return body;
    }

    /**
     * The fixed status of a failed request (spec/15 §3.3: kind only, no text). Cancelled wins (the request was
     * disconnected on purpose); then the response cap, a timeout, an unresolved name, anything about TLS anywhere in
     * the cause chain (the handshake, the certificate, the host name, certificate transparency), any other I/O error,
     * and anything else.
     */
    static int statusOf(Throwable failure, boolean cancelled) {
        if (cancelled) {
            return IoFrame.HTTP_CANCELED;
        }
        if (failure instanceof TooLarge) {
            return IoFrame.HTTP_TOO_LARGE;
        }
        if (failure instanceof SocketTimeoutException) {
            return IoFrame.HTTP_TIMEOUT;
        }
        if (failure instanceof UnknownHostException) {
            return IoFrame.HTTP_DNS;
        }
        Throwable cause = failure;
        for (int depth = 0; cause != null && depth < 8; depth++) {
            if (cause instanceof SSLException || cause instanceof CertificateException) {
                return IoFrame.HTTP_TLS;
            }
            cause = cause.getCause();
        }
        if (failure instanceof IOException) {
            return IoFrame.HTTP_NET;
        }
        return IoFrame.OTHER;
    }
}
