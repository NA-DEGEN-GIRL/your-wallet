package dev.yw.app;

import java.net.IDN;
import java.util.Locale;

/**
 * Which addresses the in-app browser opens, and what its address bar shows (spec/15 §7.1, §7.3; 2026-12-05 A4-8).
 *
 * <ul>
 *   <li>A top-level navigation — typed, followed, a redirect, a new window's — opens only {@code https://} with a host
 *       ({@link OriginRule#https}'s form of its origin), or {@code http://localhost} / {@code http://127.0.0.1} (any
 *       port) while the localhost toggle is on (D22; [05] §4.7 refuses IPv6 literals). {@code about:blank} is let
 *       through (a new window starts there) and has no origin. Anything else — {@code intent:}, {@code file:},
 *       {@code content:}, {@code javascript:}, {@code data:}, {@code blob:}, another scheme, other http, a user name in
 *       the address, an address that does not parse — is refused. ({@code wc:} too until the pairing screen, A7.)
 *   <li>A typed address with no scheme gets {@code https://}; its host goes to ASCII ({@code xn--}, IDN); whitespace,
 *       a control character or a user name refuses it.
 *   <li>The address bar shows the document's origin only ({@code scheme://host[:port]}, ASCII, the host lowercased),
 *       in full, or "no origin" for any other URL — never a path, a title or other page text.
 *   <li>A download comes only from an {@code https://} origin of the same form and is at most {@link #DOWNLOAD_MAX}.
 * </ul>
 *
 * Platform-neutral: tested by the JVM runner.
 */
final class BrowserUrl {
    /** Opened. */
    static final int OPEN = 0;
    /** Refused: another scheme, no host, a user name, other http. */
    static final int REFUSED = 1;
    /** Refused: a loopback http address while the localhost toggle is off. */
    static final int REFUSED_LOCALHOST = 2;
    /** {@code about:blank}: let through, no origin. */
    static final int BLANK = 3;
    /** A typed address's length at most. */
    static final int TYPED_MAX = 2048;
    /** A download's size at most (256 MiB). */
    static final long DOWNLOAD_MAX = 256L * 1024 * 1024;
    static final String BLANK_URL = "about:blank";

    private BrowserUrl() {}

    /** What the browser does with a top-level navigation to {@code url} (above). */
    static int verdict(String url, boolean localhost) {
        if (url == null) {
            return REFUSED;
        }
        if (BLANK_URL.equals(url)) {
            return BLANK;
        }
        String origin = OriginRule.of(url);
        if (origin == null) {
            return REFUSED;
        }
        if (OriginRule.https(origin)) {
            return OPEN;
        }
        if (OriginRule.loopback(origin)) {
            return localhost ? OPEN : REFUSED_LOCALHOST;
        }
        return REFUSED;
    }

    /**
     * The URL to open for a typed address, or null when it is refused outright (empty, too long, whitespace or a
     * control character, a user name, a host that does not go to ASCII). The result still goes through
     * {@link #verdict}.
     */
    static String typed(String input) {
        if (input == null) {
            return null;
        }
        String text = input.trim();
        if (text.isEmpty() || text.length() > TYPED_MAX) {
            return null;
        }
        for (int index = 0; index < text.length(); index++) {
            char unit = text.charAt(index);
            if (unit <= 0x20 || unit == 0x7F || Character.isWhitespace(unit) || BrowserTexts.forbidden(unit)) {
                return null;
            }
        }
        int marker = text.indexOf("://");
        if (marker >= 0 && !scheme(text.substring(0, marker))) {
            // "://" later in the address (a query), not after a scheme.
            marker = -1;
        }
        if (marker < 0) {
            int colon = text.indexOf(':');
            int slash = text.indexOf('/');
            if (colon > 0 && (slash < 0 || colon < slash) && scheme(text.substring(0, colon))
                    && !portFollows(text, colon)) {
                // Another scheme (javascript:, intent:, data: …): as typed, for the verdict to refuse.
                return text;
            }
            text = "https://" + text;
            marker = "https".length();
        }
        String scheme = text.substring(0, marker).toLowerCase(Locale.ROOT);
        int start = marker + 3;
        int end = start;
        while (end < text.length() && "/?#".indexOf(text.charAt(end)) < 0) {
            end++;
        }
        String authority = text.substring(start, end);
        if (authority.isEmpty() || authority.indexOf('@') >= 0 || authority.indexOf('\\') >= 0) {
            return null;
        }
        if (authority.startsWith("[")) {
            return scheme + "://" + authority + text.substring(end);
        }
        int colon = authority.lastIndexOf(':');
        String host = colon < 0 ? authority : authority.substring(0, colon);
        String port = colon < 0 ? "" : authority.substring(colon);
        String ascii;
        try {
            ascii = IDN.toASCII(host, 0).toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException bad) {
            return null;
        }
        if (ascii.isEmpty()) {
            return null;
        }
        return scheme + "://" + ascii + port + text.substring(end);
    }

    /** RFC 3986's scheme form. */
    private static boolean scheme(String text) {
        if (text.isEmpty() || !Character.isLetter(text.charAt(0)) || text.charAt(0) > 'z') {
            return false;
        }
        for (int index = 0; index < text.length(); index++) {
            char unit = text.charAt(index);
            boolean ok = (unit >= 'a' && unit <= 'z') || (unit >= 'A' && unit <= 'Z') || (unit >= '0' && unit <= '9')
                    || unit == '+' || unit == '.' || unit == '-';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    /** Whether the colon at {@code colon} starts a port ({@code host:5173}, {@code host:8443/path}). */
    private static boolean portFollows(String text, int colon) {
        int index = colon + 1;
        int digits = 0;
        while (index < text.length() && text.charAt(index) >= '0' && text.charAt(index) <= '9') {
            index++;
            digits++;
        }
        return digits > 0 && (index == text.length() || "/?#".indexOf(text.charAt(index)) >= 0);
    }

    /** The origin the address bar shows for the document at {@code url}, or null ("no origin"). */
    static String shown(String url) {
        String origin = OriginRule.of(url);
        if (origin == null || origin.length() > RelayFrame.ORIGIN_MAX) {
            return null;
        }
        return OriginRule.https(origin) || OriginRule.loopback(origin) ? origin : null;
    }

    /** The host's start and end in a shown origin ({@code {start, end}}). */
    static int[] hostSpan(String origin) {
        int start = origin.indexOf("://") + 3;
        int end = origin.indexOf(':', start);
        return new int[] {start, end < 0 ? origin.length() : end};
    }

    /** Whether a download from {@code url} of {@code length} bytes (-1: not known) is offered at all. */
    static boolean download(String url, long length) {
        String origin = OriginRule.of(url);
        return origin != null && OriginRule.https(origin) && length <= DOWNLOAD_MAX;
    }
}
