package dev.yw.app;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * The address bar's suggestions of the in-app browser (spec/15 §7.1, §18 144; 2026-12-17): the sites the person opened
 * before (their origins, newest first, from the wallet's sealed record) and the bookmarks. Rust sends both in
 * {@code b_config} while the wallet is unlocked and none after a lock; the main process passes them in CONFIG; {@code
 * :browser} keeps them in memory only and matches what is typed against them here, on its own side: the typed text
 * never leaves {@code :browser}.
 *
 * <p>CONFIG form: lines of printable ASCII joined by a line feed, each a kind letter — {@link #HISTORY} or
 * {@link #MARK} — then an {@code https://} address: a visited origin of at most {@link RelayFrame#ORIGIN_MAX} bytes or a
 * bookmark of at most {@link RelayFrame#BOOKMARK_MAX}; at most {@link #HISTORY_MAX} and {@link #MARKS_MAX} of them.
 * Nothing else reads.
 *
 * <p>And which origin a committed page records ({@link #visitOrigin}): the address bar's shown origin when it is
 * {@code https} (Rust checks it again and refuses a host that names this device).
 *
 * <p>Platform-neutral: tested by the JVM runner.
 */
final class BrowserSuggest {
    /** A visited origin's line. */
    static final char HISTORY = 'h';
    /** A bookmark's line. */
    static final char MARK = 'b';
    /** Visited origins at most (yw-engine {@code browser::history::MAX_VISITS}). */
    static final int HISTORY_MAX = 100;
    /** Bookmarks at most (yw-engine {@code browser::bookmark::MAX_BOOKMARKS}). */
    static final int MARKS_MAX = 50;
    /** The CONFIG bytes at most: every line at its longest. */
    static final int SITES_MAX =
            HISTORY_MAX * (RelayFrame.ORIGIN_MAX + 2) + MARKS_MAX * (RelayFrame.BOOKMARK_MAX + 2);
    /** Rows shown under the address bar at most. */
    static final int SHOWN_MAX = 6;
    /**
     * How long a tab's committed origin must stay before it is recorded (a redirect chain records only where it ended;
     * a page cannot fill the list by bouncing through origins faster than this).
     */
    static final long VISIT_SETTLE_MS = 1_500;
    /** No suggestion. */
    static final BrowserSuggest NONE = new BrowserSuggest(Collections.<Entry>emptyList());

    private static final String HTTPS = "https://";

    /** One suggestion: a visited origin or a bookmark, its address and host. */
    static final class Entry {
        final boolean history;
        final String text;
        final String host;

        Entry(boolean history, String text) {
            this.history = history;
            this.text = text;
            this.host = hostOf(text);
        }
    }

    private final List<Entry> entries;

    private BrowserSuggest(List<Entry> entries) {
        this.entries = entries;
    }

    /**
     * The CONFIG bytes of {@code b_config}'s {@code history} and {@code marks} arrays, or null when either is not an
     * array of addresses of the form above (the main process then sends none: the browser works without suggestions).
     * A missing member is an empty list.
     */
    static byte[] encode(Object history, Object marks) {
        StringBuilder out = new StringBuilder();
        if (!append(out, history, HISTORY, HISTORY_MAX) || !append(out, marks, MARK, MARKS_MAX)) {
            return null;
        }
        byte[] bytes = out.toString().getBytes(StandardCharsets.US_ASCII);
        return bytes.length <= SITES_MAX && parse(bytes) != null ? bytes : null;
    }

    private static boolean append(StringBuilder out, Object list, char kind, int max) {
        if (list == null) {
            return true;
        }
        if (!(list instanceof List) || ((List<?>) list).size() > max) {
            return false;
        }
        for (Object item : (List<?>) list) {
            if (!(item instanceof String) || !address((String) item, kind)) {
                return false;
            }
            if (out.length() > 0) {
                out.append('\n');
            }
            out.append(kind).append((String) item);
        }
        return true;
    }

    /** The suggestions of CONFIG bytes, or null when they do not read (empty bytes: none). */
    static BrowserSuggest parse(byte[] bytes) {
        if (bytes == null || bytes.length > SITES_MAX) {
            return null;
        }
        if (bytes.length == 0) {
            return NONE;
        }
        for (byte b : bytes) {
            if (b != '\n' && (b < 0x21 || b > 0x7e)) {
                return null;
            }
        }
        List<Entry> entries = new ArrayList<>();
        int history = 0;
        int marks = 0;
        for (String line : new String(bytes, StandardCharsets.US_ASCII).split("\n", -1)) {
            if (line.isEmpty()) {
                return null;
            }
            char kind = line.charAt(0);
            String text = line.substring(1);
            if ((kind != HISTORY && kind != MARK) || !address(text, kind)) {
                return null;
            }
            if (kind == HISTORY ? ++history > HISTORY_MAX : ++marks > MARKS_MAX) {
                return null;
            }
            entries.add(new Entry(kind == HISTORY, text));
        }
        return new BrowserSuggest(Collections.unmodifiableList(entries));
    }

    private static boolean address(String text, char kind) {
        int max = kind == HISTORY ? RelayFrame.ORIGIN_MAX : RelayFrame.BOOKMARK_MAX;
        if (text.length() <= HTTPS.length() || text.length() > max || !text.startsWith(HTTPS)) {
            return false;
        }
        for (int index = 0; index < text.length(); index++) {
            char unit = text.charAt(index);
            if (unit < 0x21 || unit > 0x7e || unit == '\\') {
                return false;
            }
        }
        return kind != HISTORY || OriginRule.https(text);
    }

    /** The host of an {@code https://} address (up to its port, path, query or fragment). */
    static String hostOf(String text) {
        String rest = text.startsWith(HTTPS) ? text.substring(HTTPS.length()) : text;
        int end = 0;
        while (end < rest.length() && ":/?#".indexOf(rest.charAt(end)) < 0) {
            end++;
        }
        return rest.substring(0, end);
    }

    /** Every suggestion, the visited origins first (newest first), then the bookmarks. */
    List<Entry> all() {
        return entries;
    }

    boolean empty() {
        return entries.isEmpty();
    }

    /**
     * What the address edit suggests for {@code typed}, at most {@link #SHOWN_MAX}: with nothing typed, the newest
     * visited origins; else the addresses that begin with it (its {@code https://} and a host's {@code www.} not
     * counted), then those whose host holds it; never the address exactly as typed. Each address once.
     */
    List<Entry> match(String typed) {
        String query = typed == null ? "" : typed.trim().toLowerCase(Locale.ROOT);
        if (query.startsWith(HTTPS)) {
            query = query.substring(HTTPS.length());
        } else if (query.startsWith("http://")) {
            query = query.substring("http://".length());
        }
        List<Entry> shown = new ArrayList<>();
        if (query.isEmpty()) {
            for (Entry entry : entries) {
                if (entry.history && shown.size() < SHOWN_MAX) {
                    shown.add(entry);
                }
            }
            return shown;
        }
        List<Entry> inside = new ArrayList<>();
        List<String> seen = new ArrayList<>();
        boolean path = query.indexOf('/') >= 0 || query.indexOf('?') >= 0 || query.indexOf('#') >= 0;
        for (Entry entry : entries) {
            String rest = entry.text.substring(HTTPS.length());
            String lower = rest.toLowerCase(Locale.ROOT);
            if (lower.equals(query) || seen.contains(entry.text)) {
                continue;
            }
            boolean begins = lower.startsWith(query) || (lower.startsWith("www.") && lower.startsWith(query, 4));
            if (begins) {
                seen.add(entry.text);
                shown.add(entry);
            } else if (!path && entry.host.contains(query)) {
                seen.add(entry.text);
                inside.add(entry);
            }
        }
        shown.addAll(inside);
        return shown.size() > SHOWN_MAX ? new ArrayList<>(shown.subList(0, SHOWN_MAX)) : shown;
    }

    /** These suggestions without the visited origin {@code origin} (its {@code ✕}, before the wallet answers). */
    BrowserSuggest without(String origin) {
        List<Entry> kept = new ArrayList<>();
        for (Entry entry : entries) {
            if (!(entry.history && entry.text.equals(origin))) {
                kept.add(entry);
            }
        }
        return kept.size() == entries.size() ? this : new BrowserSuggest(Collections.unmodifiableList(kept));
    }

    /** The origin a tab's committed document records, or null: its shown origin when that is {@code https}. */
    static String visitOrigin(String url) {
        String origin = BrowserUrl.shown(url);
        return origin != null && OriginRule.https(origin) ? origin : null;
    }

    /** The bytes of a VISIT or FORGET frame for {@code origin}, or null when it is not one. */
    static byte[] originBytes(String origin) {
        if (origin == null || !address(origin, HISTORY)) {
            return null;
        }
        return origin.getBytes(StandardCharsets.US_ASCII);
    }
}
