package dev.yw.app;

import java.util.IdentityHashMap;
import java.util.Map;

/**
 * The documents of one in-app browser tab, as {@code :browser} numbers them (spec/15 §7.5; 2026-12-05 A4-6, §18 103).
 * WebView gives a page message its document only as the reply proxy object: the same object for every message of one
 * document, a new one for the next (A4-1 spike (5)). So a proxy seen for the first time is a new document: it gets the
 * next generation, and the one that was current is ended ({@link RelayFrame#CANCEL}: its pending requests end as a page
 * cancel). A proxy of an ended generation is never current again: its messages are dropped, with no answer.
 *
 * <p>{@code onPageStarted} of the top frame ends the current generation too, so that the old page's requests end when
 * the navigation starts and not only at the new page's first message — unless the current generation is younger than
 * {@link #RACE_MS} and its origin (the sourceOrigin of the message that opened it) is the origin of the URL the
 * navigation started: the new document's first message and {@code onPageStarted} reach the main thread in either order,
 * and a young generation of that origin may be the new page's own. A young generation of another origin can only be
 * the old document's, so it ends whatever its age (2026-12-05 A4-6 review: before, any generation younger than
 * {@link #RACE_MS} stayed, so a page could send a request and leave for another site within 1 s and keep its request,
 * and in A4-7 its approval window, open over the next site). A renderer gone ends it the same way ({@link #end}).
 *
 * <p>The tab keeps every proxy it has seen (a document's proxy is a small Java object; identity is the only way to know
 * it again) up to {@link #PROXIES_MAX}; past that the tab drops every new document's messages (the browser closes and
 * reopens the tab to go on). Platform-neutral: tested by the JVM runner.
 */
final class DocGenerations {
    /** How young a generation may be and still not be ended by {@code onPageStarted} (ms). */
    static final long RACE_MS = 1_000;
    /** The proxies one tab remembers. */
    static final int PROXIES_MAX = 1_024;

    /** What one page message does: end {@link #cancel} (0: none), open {@link #up} (0: none), relay in {@link #relay}. */
    static final class Step {
        final int cancel;
        final int up;
        /** The generation to relay the message under, or 0: drop it. */
        final int relay;

        Step(int cancel, int up, int relay) {
            this.cancel = cancel;
            this.up = up;
            this.relay = relay;
        }
    }

    private static final Step DROP = new Step(0, 0, 0);

    private final Map<Object, Integer> seen = new IdentityHashMap<>();
    private int last;
    private int current;
    private long openedAt;
    private String openedBy;

    /** A page message from the document of {@code proxy}, sent from {@code origin}, at {@code now} (ms, monotonic). */
    Step message(Object proxy, String origin, long now) {
        if (proxy == null) {
            return DROP;
        }
        Integer known = seen.get(proxy);
        if (known != null) {
            return known == current ? new Step(0, 0, current) : DROP;
        }
        if (seen.size() >= PROXIES_MAX) {
            return DROP;
        }
        int ended = current;
        last++;
        current = last;
        openedAt = now;
        openedBy = origin;
        seen.put(proxy, current);
        return new Step(ended, current, current);
    }

    /**
     * The top frame started a navigation to a URL of {@code origin} ({@link OriginRule#of}; null when it has none) at
     * {@code now}: the generation it ends (0: none).
     */
    int pageStarted(String origin, long now) {
        if (current == 0) {
            return 0;
        }
        if (now - openedAt < RACE_MS && origin != null && origin.equals(openedBy)) {
            return 0;
        }
        return end();
    }

    /** The current generation ends now (renderer gone, tab closed): the one ended (0: none). */
    int end() {
        int ended = current;
        current = 0;
        openedBy = null;
        return ended;
    }

    /** The open generation (0: none). */
    int current() {
        return current;
    }
}
