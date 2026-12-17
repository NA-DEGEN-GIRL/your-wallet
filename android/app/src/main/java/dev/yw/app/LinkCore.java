package dev.yw.app;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * {@code :browser}'s relay link as a state machine (spec/15 §7.4, §5.4; 2026-12-05 A4-6, §18 103): when to say HELLO,
 * what the link announces, and what a lost link does. {@link BrowserLink} is its Android end (the binders, the main
 * thread's timer); this class has no Android type and is tested by the JVM runner. Main thread only.
 *
 * <p>The link is up after a HELLO the main process answered. It announces the started count, then every open tab and
 * its open generation; while it is up, the tabs' frames go out on it. A link goes down when the main process dies (its
 * binder's death, the service's disconnection) and also — A4-6 review — when a control frame ({@code COUNT},
 * {@code TAB_OPEN}, {@code TAB_CLOSE}, {@code GEN_UP}, {@code CANCEL}) could not be sent: a oneway send fails when the
 * main process's async binder space is full or the process is frozen, and a lost control frame would leave the main
 * process with a stale count (a lost {@code COUNT 0} keeps the app in the front, so the background lock never arms) or
 * a stale tab (every later message dropped for the wrong generation). So a failed control frame is a lost link: each
 * document's port is closed ({@link Tab#linkLost}, 4900), and the link is made again by a new HELLO, which the main
 * process takes as a new link (it first ends the old one: count 0, its tabs and generations gone) and which announces
 * everything again. A refused or failed HELLO is tried again the same way. A failed page message only drops that message
 * (the page's request ends at its deadline).
 *
 * <p>A new try waits {@link #delay} (250 ms, doubled each failed try, at most {@link #RETRY_MAX_MS}) and goes on while
 * the service is bound; an Activity's {@code onStart} tries at once with the wait reset. Nothing a page sends makes a
 * try: only a failed frame of the browser's own, the timer and the user's {@code onStart}.
 */
final class LinkCore {
    /** A tab as the link sees it. */
    interface Tab {
        /** The link to the main process is lost: close the document's port. */
        void linkLost();

        /** The open generation, 0 for none (announced again after a relink). */
        int generation();
    }

    /** The Android end: the bound service's binders and the main thread's timer. */
    interface Wire {
        /** HELLO on the bound service; true when the main process answered with a session (the link is up). */
        boolean hello();

        /** Sends one frame oneway on the link; false when it was not sent. */
        boolean send(RelayFrame frame);

        /** Forgets the link (its session and death watch); the main process learns of it at the next HELLO. */
        void drop();

        /** Calls {@link LinkCore#retry} after {@code delayMs} (at most one is pending: {@link LinkCore} asks once). */
        void later(long delayMs);
    }

    /** The tabs one {@code :browser} keeps open (the main process keeps more). */
    static final int TABS_MAX = 16;
    /** The first wait before a new HELLO (ms). */
    static final long RETRY_FIRST_MS = 250;
    /** The longest wait between two HELLOs (ms). */
    static final long RETRY_MAX_MS = 8_000;

    private final Wire wire;
    private final Map<Integer, Tab> tabs = new LinkedHashMap<>();
    private boolean bound;
    private boolean linked;
    private boolean waiting;
    private int tries;
    private int nextTab;
    private int started;
    // Counters for a debuggable build's dump.
    int links;
    int losses;
    int sent;
    int failed;
    int refusedHellos;
    int relinks;

    LinkCore(Wire wire) {
        this.wire = wire;
    }

    /** The wait before try {@code tries} (0-based): 250 ms doubled each time, at most {@link #RETRY_MAX_MS}. */
    static long delay(int tries) {
        long wait = RETRY_FIRST_MS;
        for (int i = 0; i < tries && wait < RETRY_MAX_MS; i++) {
            wait *= 2;
        }
        return Math.min(wait, RETRY_MAX_MS);
    }

    boolean linked() {
        return linked;
    }

    int started() {
        return started;
    }

    int tabs() {
        return tabs.size();
    }

    /** The service is connected (a new service binder): the link is made with it. */
    void connected() {
        bound = true;
        tries = 0;
        lose();
        link();
    }

    /** The service is disconnected (the main process died) or unbound: no link, no try until it connects again. */
    void disconnected() {
        bound = false;
        lose();
    }

    /** The main process's binder died: no link; the service's next connection makes it again. */
    void died() {
        lose();
    }

    /** The timer {@link Wire#later} asked for. */
    void retry() {
        waiting = false;
        link();
    }

    /** A new tab's id (0: too many tabs). */
    int open(Tab tab) {
        if (tabs.size() >= TABS_MAX) {
            return 0;
        }
        int id = ++nextTab;
        tabs.put(id, tab);
        control(RelayFrame.tab(RelayFrame.TAB_OPEN, id));
        return id;
    }

    void close(int id) {
        if (tabs.remove(id) != null) {
            control(RelayFrame.tab(RelayFrame.TAB_CLOSE, id));
        }
    }

    /** {@code GEN_UP} or {@code CANCEL} for a tab's generation. */
    void generation(int kind, int tab, int gen) {
        control(RelayFrame.generation(kind, tab, gen));
    }

    /** Relays a page message; false when the link is down or the send failed (the message is dropped). */
    boolean message(int tab, int gen, byte[] origin, byte[] text) {
        if (!linked) {
            return false;
        }
        if (wire.send(RelayFrame.message(tab, gen, origin, text))) {
            sent++;
            return true;
        }
        failed++;
        return false;
    }

    /**
     * Sends a bookmark (2026-12-07 A4-11, spec/15 §7.1): the tab's committed https address; false when the link is
     * down, the address does not fit a {@link RelayFrame#BOOKMARK} or the send failed (nothing is sent again).
     */
    boolean bookmark(byte[] url) {
        if (!linked || !RelayFrame.bookmarkShape(url)) {
            return false;
        }
        if (wire.send(RelayFrame.bookmark(url))) {
            sent++;
            return true;
        }
        failed++;
        return false;
    }

    /**
     * Sends a visited site (2026-12-17, spec/15 §7.1, §18 144: {@link RelayFrame#VISIT}) or a suggestion's {@code ✕}
     * ({@link RelayFrame#FORGET}): an https origin; false when the link is down, the origin does not fit or the send
     * failed (nothing is sent again).
     */
    boolean site(int kind, byte[] origin) {
        if (!linked || (kind != RelayFrame.VISIT && kind != RelayFrame.FORGET) || !RelayFrame.originShape(origin)) {
            return false;
        }
        if (wire.send(kind == RelayFrame.VISIT ? RelayFrame.visit(origin) : RelayFrame.forget(origin))) {
            sent++;
            return true;
        }
        failed++;
        return false;
    }

    /** Sends a WalletConnect pairing link (2026-12-11 A7-3, spec/15 §12.2 ③); false when it did not go. */
    boolean pairing(byte[] link) {
        if (!linked || !RelayFrame.wcLinkShape(link)) {
            return false;
        }
        if (wire.send(RelayFrame.wcLink(link))) {
            sent++;
            return true;
        }
        failed++;
        return false;
    }

    /** An Activity of {@code :browser} started (the user): the count, and a link try at once if there is none. */
    void activityStarted() {
        started++;
        if (linked) {
            control(count());
        } else if (bound) {
            tries = 0;
            link();
        }
    }

    /** An Activity of {@code :browser} stopped. */
    void activityStopped() {
        if (started > 0) {
            started--;
        }
        control(count());
    }

    private RelayFrame count() {
        return RelayFrame.count(Math.min(started, RelayFrame.COUNT_MAX));
    }

    private void link() {
        if (!bound || linked) {
            return;
        }
        if (!wire.hello()) {
            refusedHellos++;
            later();
            return;
        }
        linked = true;
        tries = 0;
        links++;
        if (!control(count())) {
            return;
        }
        for (Map.Entry<Integer, Tab> tab : new ArrayList<>(tabs.entrySet())) {
            if (!control(RelayFrame.tab(RelayFrame.TAB_OPEN, tab.getKey()))) {
                return;
            }
            int gen = tab.getValue().generation();
            if (gen > 0 && !control(RelayFrame.generation(RelayFrame.GEN_UP, tab.getKey(), gen))) {
                return;
            }
        }
    }

    /** A control frame: sent while linked; a failed send is a lost link (above). Nothing is sent while down. */
    private boolean control(RelayFrame frame) {
        if (!linked) {
            return false;
        }
        if (wire.send(frame)) {
            sent++;
            return true;
        }
        failed++;
        relinks++;
        lose();
        later();
        return false;
    }

    private void later() {
        if (waiting || !bound) {
            return;
        }
        waiting = true;
        wire.later(delay(tries));
        if (tries < Integer.MAX_VALUE) {
            tries++;
        }
    }

    private void lose() {
        if (!linked) {
            return;
        }
        linked = false;
        wire.drop();
        losses++;
        for (Tab tab : new ArrayList<>(tabs.values())) {
            tab.linkLost();
        }
    }
}
