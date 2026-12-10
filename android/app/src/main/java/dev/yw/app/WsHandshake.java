package dev.yw.app;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.Locale;

/**
 * The relay socket's open request and the check of the server's upgrade answer (spec/15 §12, spec/13 §4; 2026-12-11
 * A7-1). The layout is yw-android ws_io's encode_open (little-endian): version (1) ‖ connect ms (4) ‖ port (2) ‖ host
 * length (1) ‖ host ‖ key length (1) ‖ key ‖ request length (2) ‖ request. Rust wrote the whole HTTP request (its
 * target holds the relay's auth token and project id): {@link WsWorker} writes those bytes to the TLS stream as they
 * are and zeroes them; they never become a String here. The host is the one String (the socket, SNI and the host
 * name check need it).
 *
 * <p>The answer passes only as RFC 6455 §4.1 says a client must check it: the status line {@code HTTP/1.1 101}, an
 * {@code Upgrade} of exactly {@code websocket}, a {@code Connection} naming {@code upgrade}, one
 * {@code Sec-WebSocket-Accept} equal to base64(SHA-1(key ‖ GUID)), and neither {@code Sec-WebSocket-Extensions} nor
 * {@code Sec-WebSocket-Protocol} (the client asked for none). The header block is at most {@link #HEADER_MAX} bytes of
 * printable ASCII lines (a folded line, a bare CR or LF, or a byte outside it is refused). Any other status is the
 * server's refusal (401 or 403: the relay refused the project id or the auth token).
 *
 * <p>Platform-neutral: tested by the JVM runner (JvmTests.wsFrames), against the bytes yw-android's tests pin.
 */
final class WsHandshake {
    /** The open request's version byte (yw-android ws_io OPEN_VERSION). */
    static final int VERSION = 1;
    /** The most header bytes read (yw-android ws_io HANDSHAKE_MAX, WinHTTP's 16 KiB). */
    static final int HEADER_MAX = 16_384;
    /** Any check of a 101 answer failed. */
    static final int REFUSED = -1;
    /** RFC 6455 §1.3. */
    static final String GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    /** The longest host name. */
    static final int HOST_MAX = 253;

    private WsHandshake() {}

    /** One open request (the request bytes stay in the frame, which the caller zeroes). */
    static final class Open {
        final int connectMs;
        final int port;
        final String host;
        final String key;
        final int requestOffset;
        final int requestLength;

        private Open(int connectMs, int port, String host, String key, int requestOffset, int requestLength) {
            this.connectMs = connectMs;
            this.port = port;
            this.host = host;
            this.key = key;
            this.requestOffset = requestOffset;
            this.requestLength = requestLength;
        }
    }

    /** The open request in frame's body, or null when any part breaks the layout or its rules. */
    static Open open(byte[] frame) {
        if (frame == null || frame.length < IoFrame.HEADER + 11) {
            return null;
        }
        ByteBuffer in = ByteBuffer.wrap(frame, IoFrame.HEADER, frame.length - IoFrame.HEADER)
                .order(ByteOrder.LITTLE_ENDIAN);
        try {
            if ((in.get() & 0xff) != VERSION) {
                return null;
            }
            int connectMs = in.getInt();
            int port = in.getShort() & 0xffff;
            int hostLength = in.get() & 0xff;
            if (connectMs < 1 || connectMs > 60_000 || port == 0 || hostLength == 0 || hostLength > in.remaining()) {
                return null;
            }
            byte[] hostBytes = new byte[hostLength];
            in.get(hostBytes);
            String host = new String(hostBytes, StandardCharsets.US_ASCII);
            if (!dnsName(host)) {
                return null;
            }
            int keyLength = in.get() & 0xff;
            if (keyLength != 24 || keyLength > in.remaining()) {
                return null;
            }
            byte[] keyBytes = new byte[keyLength];
            in.get(keyBytes);
            String key = new String(keyBytes, StandardCharsets.US_ASCII);
            byte[] nonce;
            try {
                nonce = Base64.getDecoder().decode(key);
            } catch (IllegalArgumentException notBase64) {
                return null;
            }
            if (nonce.length != 16 || !Base64.getEncoder().encodeToString(nonce).equals(key)) {
                return null;
            }
            int requestLength = in.getShort() & 0xffff;
            if (requestLength == 0 || requestLength != in.remaining() || !requestLine(frame, in.position())) {
                return null;
            }
            return new Open(connectMs, port, host, key, in.position(), requestLength);
        } catch (java.nio.BufferUnderflowException short_) {
            return null;
        }
    }

    /**
     * A host name the socket opens: lowercase letters, digits, dots and hyphens, the last label starting
     * with a letter, so no IP literal (2026-12-11 A7-1 review: before, one letter anywhere was enough, and
     * an inet_aton form such as "0x7f.1" or "1.0x7f", which the resolver dials as an address, passed;
     * every part of such a form is a number, so none starts with a letter).
     */
    static boolean dnsName(String host) {
        if (host.isEmpty() || host.length() > HOST_MAX || host.startsWith(".") || host.endsWith(".")) {
            return false;
        }
        for (int at = 0; at < host.length(); at++) {
            char c = host.charAt(at);
            if (!(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '.' && c != '-') {
                return false;
            }
        }
        char lastStart = host.charAt(host.lastIndexOf('.') + 1);
        return lastStart >= 'a' && lastStart <= 'z';
    }

    /** Whether the request bytes at offset start with "GET /" (Rust's upgrade request). */
    private static boolean requestLine(byte[] frame, int offset) {
        byte[] start = "GET /".getBytes(StandardCharsets.US_ASCII);
        if (frame.length - offset < start.length) {
            return false;
        }
        for (int at = 0; at < start.length; at++) {
            if (frame[offset + at] != start[at]) {
                return false;
            }
        }
        return true;
    }

    /** base64(SHA-1(key ‖ GUID)): the Sec-WebSocket-Accept a server must send for key. */
    static String expectedAccept(String key) {
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            byte[] digest = sha1.digest((key + GUID).getBytes(StandardCharsets.US_ASCII));
            return Base64.getEncoder().encodeToString(digest);
        } catch (java.security.NoSuchAlgorithmException missing) {
            // Never matches a server's value: the check refuses (fail closed).
            return "";
        }
    }

    /** Thrown for a header block that breaks the rules or passes {@link #HEADER_MAX}. */
    static final class Refused extends IOException {
        private static final long serialVersionUID = 1L;

        Refused() {
            super("handshake");
        }
    }

    /**
     * Reads the answer's header block from in up to and with its blank line, byte by byte (the bytes after it stay in
     * in: a server may send frames right after its answer).
     */
    static byte[] readHeader(InputStream in) throws IOException {
        byte[] block = new byte[HEADER_MAX];
        int length = 0;
        while (true) {
            int next = in.read();
            if (next < 0) {
                throw new java.io.EOFException("handshake");
            }
            if (length == HEADER_MAX) {
                throw new Refused();
            }
            block[length++] = (byte) next;
            if (length >= 4 && block[length - 4] == '\r' && block[length - 3] == '\n' && block[length - 2] == '\r'
                    && block[length - 1] == '\n') {
                return Arrays.copyOf(block, length);
            }
        }
    }

    /**
     * The answer's status when it is not 101, 101 when the upgrade passed every check, {@link #REFUSED} otherwise
     * (class doc). block is a whole header block ({@link #readHeader}).
     */
    static int check(byte[] block, String key) {
        String text = new String(block, StandardCharsets.ISO_8859_1);
        if (!text.endsWith("\r\n\r\n")) {
            return REFUSED;
        }
        String[] lines = text.substring(0, text.length() - 4).split("\r\n", -1);
        for (String line : lines) {
            for (int at = 0; at < line.length(); at++) {
                char c = line.charAt(at);
                if ((c < 0x20 && c != '\t') || c > 0x7e) {
                    return REFUSED;
                }
            }
        }
        String status = lines[0];
        if (status.length() < 12 || !status.startsWith("HTTP/1.1 ") || (status.length() > 12 && status.charAt(12) != ' ')) {
            return REFUSED;
        }
        int code = 0;
        for (int at = 9; at < 12; at++) {
            char digit = status.charAt(at);
            if (digit < '0' || digit > '9') {
                return REFUSED;
            }
            code = code * 10 + (digit - '0');
        }
        if (code < 100 || code > 599) {
            return REFUSED;
        }
        if (code != 101) {
            return code;
        }
        String upgrade = null;
        String accept = null;
        boolean connectionUpgrade = false;
        for (int at = 1; at < lines.length; at++) {
            String line = lines[at];
            if (line.isEmpty() || line.charAt(0) == ' ' || line.charAt(0) == '\t') {
                return REFUSED;
            }
            int colon = line.indexOf(':');
            if (colon <= 0) {
                return REFUSED;
            }
            String name = line.substring(0, colon).toLowerCase(Locale.ROOT);
            String value = line.substring(colon + 1).trim();
            switch (name) {
                case "upgrade":
                    if (upgrade != null) {
                        return REFUSED;
                    }
                    upgrade = value;
                    break;
                case "connection":
                    for (String token : value.split(",", -1)) {
                        if (token.trim().equalsIgnoreCase("upgrade")) {
                            connectionUpgrade = true;
                        }
                    }
                    break;
                case "sec-websocket-accept":
                    if (accept != null) {
                        return REFUSED;
                    }
                    accept = value;
                    break;
                case "sec-websocket-extensions":
                case "sec-websocket-protocol":
                    return REFUSED;
                default:
                    break;
            }
        }
        String expected = expectedAccept(key);
        if (upgrade == null || !upgrade.equalsIgnoreCase("websocket") || !connectionUpgrade || accept == null
                || expected.isEmpty() || !MessageDigest.isEqual(
                        accept.getBytes(StandardCharsets.US_ASCII), expected.getBytes(StandardCharsets.US_ASCII))) {
            return REFUSED;
        }
        return 101;
    }

    /** The open's answer body: the status, 2 bytes little-endian. */
    static byte[] answer(int status) {
        return new byte[] {(byte) status, (byte) (status >>> 8)};
    }
}
