package dev.yw.app;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;

/**
 * {@code :browser}'s origin rule (spec/15 §7.2 A4-1 (3), 'エンジンの判定'; 2026-12-05 A4-6, §18 103): which WebView
 * sourceOrigin may reach the main process at all. The first thing {@code :browser} does with a page message is to drop
 * it, with no answer of any kind, unless it came from the top frame and this rule accepts its origin. The engine checks
 * the origin again (spec/05 §4.7, yw-core {@code BrowserOrigin::parse}, with the toggle); this rule is that one for
 * https and narrower for loopback:
 *
 * <ul>
 *   <li>{@code https://} + host [+ {@code :} port]: labels of {@code [a-z0-9_-]} (1–63 each) joined by dots, at most
 *       253 in all, no final dot, no capital; port 1–65535 without a leading zero and never 443; at most 256 bytes.
 *   <li>{@code http://localhost} or {@code http://127.0.0.1} [+ port]: only while the localhost toggle is on and only
 *       the one loopback origin the app itself opened in that tab (scheme, host and port the same; no port = 80) — a
 *       page cannot send the tab to another loopback port and be answered there (§18 57).
 *   <li>anything else ({@code null}, other http, IPv6, a path, userinfo): refused.
 * </ul>
 *
 * Platform-neutral: tested by the JVM runner.
 */
final class OriginRule {
    private OriginRule() {}

    /** Whether a message from {@code origin} may be relayed (above). */
    static boolean accept(String origin, boolean localhostToggle, String openedLoopback) {
        if (https(origin)) {
            return true;
        }
        return localhostToggle && openedLoopback != null && openedLoopback.equals(origin) && loopback(origin);
    }

    /** spec/05 §4.7's https form. */
    static boolean https(String origin) {
        if (origin == null || origin.length() > RelayFrame.ORIGIN_MAX || !origin.startsWith("https://")) {
            return false;
        }
        String rest = origin.substring("https://".length());
        int colon = rest.indexOf(':');
        String host = colon < 0 ? rest : rest.substring(0, colon);
        if (colon >= 0 && !port(rest.substring(colon + 1), "443")) {
            return false;
        }
        return host(host);
    }

    /** spec/05 §4.7's loopback form: http, localhost or 127.0.0.1, an optional port that is not 80. */
    static boolean loopback(String origin) {
        if (origin == null || !origin.startsWith("http://")) {
            return false;
        }
        String rest = origin.substring("http://".length());
        int colon = rest.indexOf(':');
        String host = colon < 0 ? rest : rest.substring(0, colon);
        if (!host.equals("localhost") && !host.equals("127.0.0.1")) {
            return false;
        }
        return colon < 0 || port(rest.substring(colon + 1), "80");
    }

    /**
     * The loopback origin of a URL the app itself opens in a tab ({@code http://localhost[:port]/…},
     * {@code http://127.0.0.1[:port]/…}, the host lowercased, the default port dropped), or null for any other URL.
     */
    static String openedLoopback(String url) {
        if (url == null) {
            return null;
        }
        URI uri;
        try {
            uri = authorityOf(url);
        } catch (URISyntaxException bad) {
            return null;
        }
        if (!"http".equalsIgnoreCase(uri.getScheme()) || uri.getRawUserInfo() != null || uri.getHost() == null) {
            return null;
        }
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        int port = uri.getPort();
        if (port == 80) {
            port = -1;
        }
        String origin = "http://" + host + (port < 0 ? "" : ":" + port);
        return loopback(origin) ? origin : null;
    }

    /**
     * The origin of a URL in WebView's sourceOrigin form ({@code scheme://host[:port]}, scheme and host lowercased, the
     * scheme's default port dropped), or null when the URL has none of that form (another scheme, no host, userinfo, a
     * URL that does not parse). Used to compare the URL a navigation started with a generation's origin
     * ({@link DocGenerations#pageStarted}; null compares equal to nothing) and by {@link BrowserUrl}'s verdict, shown
     * origin and download rules, which then apply {@link #https} or {@link #loopback}. A host with {@code _}, which
     * {@code java.net.URI} leaves without a host, is read from the authority by hand (2026-12-06 A4-8 review).
     */
    static String of(String url) {
        if (url == null) {
            return null;
        }
        URI uri;
        try {
            uri = authorityOf(url);
        } catch (URISyntaxException bad) {
            return null;
        }
        String scheme = uri.getScheme() == null ? null : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!"https".equals(scheme) && !"http".equals(scheme)) {
            return null;
        }
        if (uri.getRawUserInfo() != null) {
            return null;
        }
        String host = uri.getHost();
        int port = uri.getPort();
        if (host == null) {
            // 2026-12-06 A4-8 review: java.net.URI has no host for a label with "_" (its authority is "registry
            // based"), which spec/05 §4.7 and https() accept and WebView opens; such an authority is read here by hand.
            String authority = uri.getRawAuthority();
            int colon = authority == null ? -1 : authority.lastIndexOf(':');
            host = authority == null ? null : colon < 0 ? authority : authority.substring(0, colon);
            port = colon < 0 ? -1 : registryPort(authority.substring(colon + 1));
            if (!registryHost(host) || (colon >= 0 && port < 0)) {
                return null;
            }
        }
        if (("https".equals(scheme) && port == 443) || ("http".equals(scheme) && port == 80)) {
            port = -1;
        }
        return scheme + "://" + host.toLowerCase(Locale.ROOT) + (port < 0 ? "" : ":" + port);
    }

    // 2026-12-15: WebView accepts suffixes outside java.net.URI's grammar. Only the
    // scheme and authority determine the origin. Keep strict parsing of that prefix.
    private static URI authorityOf(String url) throws URISyntaxException {
        int start = url.indexOf("://");
        if (start < 1) {
            throw new URISyntaxException("", "missing authority");
        }
        int end = start + 3;
        while (end < url.length() && "/?#".indexOf(url.charAt(end)) < 0) {
            end++;
        }
        return new URI(url.substring(0, end));
    }

    /** A hand-read authority's host: letters, digits, {@code .}, {@code -} and {@code _} only (no user info, no IPv6). */
    private static boolean registryHost(String host) {
        if (host == null || host.isEmpty()) {
            return false;
        }
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.'
                    || c == '-' || c == '_';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    /** A hand-read authority's port (1–5 digits, at most 65535), or -1. */
    private static int registryPort(String digits) {
        if (digits.isEmpty() || digits.length() > 5) {
            return -1;
        }
        for (int i = 0; i < digits.length(); i++) {
            if (digits.charAt(i) < '0' || digits.charAt(i) > '9') {
                return -1;
            }
        }
        int value = Integer.parseInt(digits);
        return value <= 65_535 ? value : -1;
    }

    private static boolean port(String digits, String refused) {
        if (digits.isEmpty() || digits.length() > 5 || digits.charAt(0) == '0' || digits.equals(refused)) {
            return false;
        }
        for (int i = 0; i < digits.length(); i++) {
            char c = digits.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        int value = Integer.parseInt(digits);
        return value >= 1 && value <= 65_535;
    }

    private static boolean host(String host) {
        if (host.isEmpty() || host.length() > 253 || host.endsWith(".")) {
            return false;
        }
        int label = 0;
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            if (c == '.') {
                if (label == 0) {
                    return false;
                }
                label = 0;
                continue;
            }
            if (!(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-' && c != '_') {
                return false;
            }
            label++;
            if (label > 63) {
                return false;
            }
        }
        return label > 0;
    }
}
