package dev.yw.app;

import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * The few page texts {@code :browser} reads or writes itself (spec/15 §7.4, §7.6, spec/05 §2.6 Android rows;
 * 2026-12-05 A4-6, §18 103). {@code :browser} relays page messages without reading them, like yw-host; it reads only
 * what it must answer on its own, with no main process to ask:
 *
 * <ul>
 *   <li>the port of a document ({@code port-open}, {@code port-close}, exact keys and a 32-hex port, as the bridge
 *       writes them), so that when the link to the main process dies it can close that port — the bridge then ends
 *       the page's pending requests with 4900 "Wallet connection closed.", what a lost native host gives (spec/05
 *       §2.7), and nothing is retried;
 *   <li>the {@code id} and {@code activationNonce} of a request too large to relay, so that it can answer it in place
 *       with -32600 "Request too large." (§7.6) on the document's current port. A message it cannot read so is dropped
 *       with no answer.
 * </ul>
 *
 * <p>Nothing here is a boundary: the page chooses every byte of what the bridge sends (spec/15 §7.2 '페이지의
 * world'), so what it can make {@code :browser} write with these is an answer to itself on its own port. The origin is
 * never read from a text. Platform-neutral: tested by the JVM runner.
 */
final class PageText {
    /** The longest port text read (the bridge's {@code port-open} is about 100 bytes). */
    static final int PORT_TEXT_MAX = 256;

    private static final String NAMESPACE = "your-wallet";

    private PageText() {}

    /** The port of a {@code port-open} text (exact keys, 32 lowercase hex), or null. */
    static String opened(String text) {
        return port(text, "port-open");
    }

    /** The port of a {@code port-close} text, or null. */
    static String closed(String text) {
        return port(text, "port-close");
    }

    private static String port(String text, String kind) {
        if (text == null || text.length() > PORT_TEXT_MAX) {
            return null;
        }
        Object value = Json.parse(text.getBytes(StandardCharsets.UTF_8));
        if (!(value instanceof Map) || ((Map<?, ?>) value).size() != 4) {
            return null;
        }
        String port = Json.string(value, "port");
        return NAMESPACE.equals(Json.string(value, "namespace"))
                        && Json.number(value, "version", -1) == 1
                        && kind.equals(Json.string(value, "kind"))
                        && hex(port, 32)
                ? port
                : null;
    }

    /** The bridge's {@code port-closed} for {@code port}. */
    static String portClosed(String port) {
        return "{\"namespace\":\"your-wallet\",\"version\":1,\"kind\":\"port-closed\",\"port\":\"" + port + "\"}";
    }

    /**
     * The in-place answer to a request too large to relay, on {@code port}: a {@code port-message} holding the response
     * -32600 "Request too large." to the request's {@code id} under its {@code activationNonce}; null when {@code text}
     * is not a JSON object whose top level holds {@code "kind":"request"}, a 32-hex {@code id} and a 64-hex
     * {@code activationNonce} (each once), or when there is no port.
     */
    static String tooLarge(String port, String text) {
        if (!hex(port, 32)) {
            return null;
        }
        Scan scan = new Scan(text);
        if (!scan.object() || !"request".equals(scan.kind) || !hex(scan.id, 32) || !hex(scan.nonce, 64)) {
            return null;
        }
        return "{\"namespace\":\"your-wallet\",\"version\":1,\"kind\":\"port-message\",\"port\":\"" + port
                + "\",\"message\":{\"namespace\":\"your-wallet\",\"version\":1,\"kind\":\"response\",\"activationNonce\":\""
                + scan.nonce + "\",\"id\":\"" + scan.id
                + "\",\"error\":{\"code\":-32600,\"message\":\"Request too large.\"}}}";
    }

    static boolean hex(String value, int length) {
        if (value == null || value.length() != length) {
            return false;
        }
        for (int i = 0; i < length; i++) {
            char c = value.charAt(i);
            if (!(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f')) {
                return false;
            }
        }
        return true;
    }

    /**
     * One linear pass over a JSON object's top level: the plain-string values of {@code kind}, {@code id} and
     * {@code activationNonce} (a key written with an escape is another key); every other value is skipped by its
     * brackets and strings without being built. Anything that is not well-formed at the top level, a repeated key of
     * the three, or text after the object fails. Bounded by the text: no recursion, no copy but the three short values.
     */
    private static final class Scan {
        private final String text;
        private int at;
        String kind;
        String id;
        String nonce;

        Scan(String text) {
            this.text = text == null ? "" : text;
        }

        boolean object() {
            space();
            if (!take('{')) {
                return false;
            }
            space();
            if (take('}')) {
                return end();
            }
            while (true) {
                space();
                String key = plainString();
                if (key == null) {
                    return false;
                }
                space();
                if (!take(':')) {
                    return false;
                }
                space();
                boolean ours = key.equals("kind") || key.equals("id") || key.equals("activationNonce");
                if (ours && peek() == '"') {
                    String value = plainString();
                    if (value == null || !keep(key, value)) {
                        return false;
                    }
                } else if (!skipValue()) {
                    return false;
                }
                space();
                if (take('}')) {
                    return end();
                }
                if (!take(',')) {
                    return false;
                }
            }
        }

        private boolean keep(String key, String value) {
            switch (key) {
                case "kind":
                    if (kind != null) {
                        return false;
                    }
                    kind = value;
                    return true;
                case "id":
                    if (id != null) {
                        return false;
                    }
                    id = value;
                    return true;
                default:
                    if (nonce != null) {
                        return false;
                    }
                    nonce = value;
                    return true;
            }
        }

        private boolean end() {
            space();
            return at == text.length();
        }

        /** A string with no escape (null for one with an escape, which is then not one of the three keys or values). */
        private String plainString() {
            if (!take('"')) {
                return null;
            }
            int start = at;
            while (at < text.length()) {
                char c = text.charAt(at);
                if (c == '"') {
                    String value = text.substring(start, at);
                    at++;
                    return value;
                }
                if (c == '\\' || c < 0x20) {
                    return skipRestOfString() ? "\\" : null;
                }
                at++;
            }
            return null;
        }

        /** The rest of a string that held an escape; true when it closed. */
        private boolean skipRestOfString() {
            while (at < text.length()) {
                char c = text.charAt(at);
                if (c == '\\') {
                    at += 2;
                    continue;
                }
                if (c < 0x20) {
                    return false;
                }
                at++;
                if (c == '"') {
                    return true;
                }
            }
            return false;
        }

        /** Any value: a string, or brackets matched over strings, or a bare word or number up to a delimiter. */
        private boolean skipValue() {
            char c = peek();
            if (c == '"') {
                return plainString() != null;
            }
            if (c == '{' || c == '[') {
                int depth = 0;
                while (at < text.length()) {
                    char d = text.charAt(at);
                    if (d == '"') {
                        if (plainString() == null) {
                            return false;
                        }
                        continue;
                    }
                    at++;
                    if (d == '{' || d == '[') {
                        depth++;
                    } else if (d == '}' || d == ']') {
                        depth--;
                        if (depth == 0) {
                            return true;
                        }
                        if (depth < 0) {
                            return false;
                        }
                    }
                }
                return false;
            }
            int start = at;
            while (at < text.length()) {
                char d = text.charAt(at);
                if (d == ',' || d == '}' || d == ' ' || d == '\t' || d == '\n' || d == '\r') {
                    break;
                }
                at++;
            }
            return at > start;
        }

        private void space() {
            while (at < text.length()) {
                char c = text.charAt(at);
                if (c != ' ' && c != '\t' && c != '\n' && c != '\r') {
                    return;
                }
                at++;
            }
        }

        private char peek() {
            return at < text.length() ? text.charAt(at) : 0;
        }

        private boolean take(char c) {
            if (peek() == c) {
                at++;
                return true;
            }
            return false;
        }
    }
}
