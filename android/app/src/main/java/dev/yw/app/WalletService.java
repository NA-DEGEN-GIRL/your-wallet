package dev.yw.app;

import android.app.Service;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.os.Binder;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.Parcel;
import android.os.SystemClock;
import java.io.FileDescriptor;
import java.io.PrintWriter;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicIntegerArray;
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.CRC32;

/**
 * The main process's end of the relay link with the in-app browser (spec/15 §7.4, §5.4; 2026-12-05 A4-6, §18 103). A
 * bound service, not exported, with no intent filter: only {@code :browser} binds it (with BIND_AUTO_CREATE, so a
 * killed main process starts again for it). Its binder is a plain {@link Binder} that takes one call, HELLO: from this
 * app's uid, synchronous (so that Binder gives the caller's pid), from the process the system names
 * {@code <package>:browser}, holding {@code :browser}'s own binder and nothing else. HELLO's answer is a new session
 * binder; every later frame is a oneway call to the session binder of the last HELLO (a oneway call has no caller pid,
 * so the session binder, which only that {@code :browser} holds, is what ties the frames to it) and is read with
 * {@link RelayParcel}'s bounded primitive reads. The frame then goes to the main thread whole.
 *
 * <p>The browser's started count goes to {@link Screen#browserCount}; when {@code :browser}'s binder dies the count is 0
 * (a dead process holds the app in the front no longer) and every tab and generation it had is ended. The main
 * process sends {@code :browser} the CONFIG of Rust's last {@code b_config} (the localhost toggle, the compatibility
 * modes, the browser's texts in the app's language) on HELLO and again on every change; before the first one it sends
 * none, and {@code :browser} draws and opens nothing (2026-12-05 A4-8; before, A4-6 sent its defaults — toggle off,
 * modes off, no texts — on HELLO). A page message waits for the main thread only within {@link RelayBudget} (A4-6 review): past it, it is dropped
 * unread on the Binder thread.
 *
 * <p>2026-12-05 A4-7 (spec/15 §7.5): every frame the link takes goes on to Rust's document host as a page input
 * ({@link PageWire}, through {@link Screen#send}) with the link's number, and so do the link's start and end; Rust's
 * texts for the pages come back from {@link Native#next} ({@link IoLoop}, {@link #reply}) and go to {@code :browser}
 * as REPLY only while their link is the current one (a text for a {@code :browser} that died is dropped). Before, the
 * page messages were counted and dropped here (A4-6).
 *
 * <p>Nothing here writes to the log (D28, §7.3). A debuggable build answers {@code dumpsys activity service} with the
 * link's counters (frame counts, the last message's length and CRC-32, drops), never an origin or a text.
 */
public final class WalletService extends Service {
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static final Relay RELAY = new Relay();
    /** The tabs the main process keeps for {@code :browser} (its own limit is lower). */
    private static final int TABS_MAX = 64;

    private final Binder binder = new Link();

    @Override
    public IBinder onBind(Intent intent) {
        return binder;
    }

    @Override
    public boolean onUnbind(Intent intent) {
        return false;
    }

    /**
     * Rust's settings and texts for {@code :browser} (2026-12-05 A4-8, the main thread; {@link Screen}'s
     * {@code b_config}): kept for every later HELLO and sent to the current link at once.
     */
    static void config(RelayFrame frame) {
        RELAY.config(frame);
    }

    /**
     * A page text from {@link Native#next} (2026-12-05 A4-7; the I/O thread): to the main thread, then to
     * {@code :browser} if its link is still the current one.
     */
    static void reply(byte[] frame) {
        PageWire.Reply reply = PageWire.reply(frame);
        if (reply != null) {
            MAIN.post(() -> RELAY.reply(reply));
        }
    }

    @Override
    protected void dump(FileDescriptor fd, PrintWriter writer, String[] args) {
        if ((getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) == 0) {
            return;
        }
        RELAY.dump(writer);
    }

    /** The service binder: HELLO only. Runs on a Binder thread. */
    private final class Link extends Binder {
        @Override
        protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) {
            if (code != RelayFrame.HELLO || reply == null || !RelayParcel.admittedHello(flags)) {
                RELAY.refused(Relay.REFUSED_CALL);
                return false;
            }
            int pid = Binder.getCallingPid();
            IBinder browser = RelayParcel.readHello(data);
            if (browser == null
                    || !RelayParcel.processIs(WalletService.this, pid, getPackageName() + ProcessRule.BROWSER_SUFFIX)) {
                RELAY.refused(Relay.REFUSED_HELLO);
                return false;
            }
            // 2026-12-15: reserve before publishing a session. Rejected calls queue no work.
            if (!RELAY.budget.reserveSmall()) {
                // 2026-12-15: count this in both over_budget and refused_hello.
                RELAY.refused(Relay.REFUSED_HELLO);
                return false;
            }
            Session session = new Session();
            RELAY.session.set(session);
            if (!MAIN.post(() -> {
                try {
                    RELAY.hello(session, browser);
                } finally {
                    RELAY.budget.releaseSmall();
                }
            })) {
                RELAY.session.compareAndSet(session, null);
                RELAY.budget.releaseSmall();
                return false;
            }
            reply.writeStrongBinder(session);
            return true;
        }
    }

    /** One link's session binder: the frames of the {@code :browser} that HELLO named. Runs on a Binder thread. */
    private static final class Session extends Binder {
        @Override
        protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) {
            if (!RelayParcel.admitted(flags) || !RelayFrame.toMain(code) || RELAY.session.get() != this) {
                RELAY.refused(Relay.REFUSED_FRAME);
                return false;
            }
            // 2026-12-07 A4-11 review (spec/15 §7.1, §18 111 (6)): at most one bookmark a second, decided here before
            // the parcel is read; the rest are dropped (counted) — :browser cannot flood the wallet's list and screen.
            if (code == RelayFrame.BOOKMARK && !RELAY.takeBookmark()) {
                return true;
            }
            // 2026-12-11 A7-3 (spec/15 §12.2 ③): at most one pairing link a second, the same way.
            if (code == RelayFrame.WC_LINK && !RELAY.takePairing()) {
                return true;
            }
            // 2026-12-17 (spec/15 §7.1, §18 144): a visited site and a suggestion's ✕, each at most one a quarter
            // second, the same way.
            if ((code == RelayFrame.VISIT || code == RelayFrame.FORGET) && !RELAY.takeSite(code)) {
                return true;
            }
            if (code != RelayFrame.MESSAGE) {
                // 2026-12-13 A7-14 (spec/15 §7.4, §18 133): every kind within the budget too, read only after its
                // place was taken and given back when the main thread handled it; before, these were posted unbounded.
                // 2026-12-14 (A7-14 review): places of their own, so page messages cannot crowd them out.
                if (!RELAY.budget.reserveSmall()) {
                    return true;
                }
                RelayFrame frame = RelayParcel.read(code, data);
                MAIN.post(() -> {
                    try {
                        RELAY.frame(this, code, frame);
                    } finally {
                        RELAY.budget.releaseSmall();
                    }
                });
                return true;
            }
            // A page message: read only within the budget, released when the main thread has handled it.
            if (!RELAY.budget.reserve()) {
                return true;
            }
            RelayFrame frame = RelayParcel.read(code, data);
            int length = frame == null ? 0 : frame.text.length;
            RELAY.budget.fit(length);
            MAIN.post(() -> {
                try {
                    RELAY.frame(this, code, frame);
                } finally {
                    RELAY.budget.release(length);
                }
            });
            return true;
        }
    }

    /**
     * The link's state, on the main thread only (but {@link #session}: the last HELLO's session binder, set on the
     * Binder thread that answered it and cleared when that {@code :browser} died — only if it is still that one, by
     * compare-and-set, so a newer HELLO's session is never cleared by an older link's end, A4-6 review; and
     * {@link #budget}, thread-safe).
     */
    private static final class Relay {
        static final int REFUSED_CALL = 0;
        static final int REFUSED_HELLO = 1;
        static final int REFUSED_FRAME = 2;

        final AtomicReference<Binder> session = new AtomicReference<>();
        final RelayBudget budget = new RelayBudget();
        /** When the last bookmark frame was taken (uptime ms, -1: none; 2026-12-07 A4-11 review). Binder threads. */
        private final AtomicLong lastBookmark = new AtomicLong(-1);
        /** Bookmark frames dropped for coming within {@link RelayFrame#BOOKMARK_GAP_MS} of the last. */
        private final AtomicInteger bookmarksDropped = new AtomicInteger();
        private Binder linked;
        private IBinder browser;
        private IBinder.DeathRecipient death;
        private final Map<Integer, Integer> tabs = new HashMap<>();
        private final int[] frames = new int[RelayFrame.FORGET + 1];
        private final AtomicIntegerArray refused = new AtomicIntegerArray(3);
        private int dropped;
        private int links;
        private int deaths;
        private int lastLength = -1;
        private long lastCrc;
        private int count;
        private int replies;
        private int repliesDropped;
        /** The CONFIG of Rust's last {@code b_config} (2026-12-05 A4-8), or null. */
        private RelayFrame config;
        private int configs;
        private int configsFailed;

        void hello(Binder from, IBinder binder) {
            if (session.get() != from) {
                return;
            }
            if (browser != null) {
                lost();
            }
            IBinder.DeathRecipient recipient = () -> MAIN.post(() -> {
                if (browser == binder) {
                    lost();
                }
            });
            try {
                binder.linkToDeath(recipient, 0);
            } catch (android.os.RemoteException dead) {
                session.compareAndSet(from, null);
                deaths++;
                return;
            }
            browser = binder;
            linked = from;
            death = recipient;
            links++;
            // 2026-12-05 A4-7: Rust's document host starts this link (every tab of an older one ended).
            Screen.send(PageWire.link(links));
            // 2026-12-05 A4-8: Rust's last settings and texts (Screen's b_config); none yet, none sent — :browser draws
            // and opens nothing until they come (config). Before (A4-6), the defaults: toggle off, modes off, no text.
            if (config != null) {
                // 2026-12-06 A4-8b: a waiting wipe goes once (the kept copy loses FLAG_WIPE once delivered).
                config = RelayFrame.keptAfter(config, RelayParcel.send(binder, config));
            }
        }

        /** Rust's settings and texts for {@code :browser} (2026-12-05 A4-8): kept and sent to the current link. */
        void config(RelayFrame frame) {
            configs++;
            // 2026-12-06 A4-8b (spec/15 §7.3): a wipe goes with the next CONFIG that reaches :browser — this one, or,
            // when it is not delivered now, the next one or the next HELLO's (the kept copy keeps FLAG_WIPE); once
            // delivered it is not sent again (a new :browser life does not wipe twice). Since the A4-8b review the
            // flag only makes it run now: WipeMarker, made by Screen before this call, keeps it past this process and
            // past a :browser that died or refused the CONFIG; the two rules are RelayFrame's (JVM tested).
            RelayFrame out = RelayFrame.carryWipe(frame, config);
            boolean sent = browser != null && RelayParcel.send(browser, out);
            if (browser != null && !sent) {
                configsFailed++;
            }
            config = RelayFrame.keptAfter(out, sent);
        }

        void refused(int why) {
            refused.incrementAndGet(why);
        }

        /** When the last pairing link was taken (uptime ms, -1: none; 2026-12-11 A7-3). Binder threads. */
        private final AtomicLong lastPairing = new AtomicLong(-1);

        /** Whether a pairing-link frame arriving now is taken ({@link PairLink#linkDue}); a Binder thread's call. */
        boolean takePairing() {
            long now = SystemClock.uptimeMillis();
            long last = lastPairing.get();
            return PairLink.linkDue(last, now) && lastPairing.compareAndSet(last, now);
        }

        /** When the last visit and forget frames were taken (uptime ms, -1: none; 2026-12-17). Binder threads. */
        private final AtomicLong lastVisit = new AtomicLong(-1);
        private final AtomicLong lastForget = new AtomicLong(-1);
        /** Visit and forget frames dropped for coming within {@link RelayFrame#VISIT_GAP_MS} of the last. */
        private final AtomicInteger sitesDropped = new AtomicInteger();

        /** Whether a visit or forget frame arriving now is taken ({@link RelayFrame#visitDue}); a Binder thread's call. */
        boolean takeSite(int code) {
            AtomicLong last = code == RelayFrame.VISIT ? lastVisit : lastForget;
            long now = SystemClock.uptimeMillis();
            long before = last.get();
            if (RelayFrame.visitDue(before, now) && last.compareAndSet(before, now)) {
                return true;
            }
            sitesDropped.incrementAndGet();
            return false;
        }

        /** Whether a bookmark frame arriving now is taken ({@link RelayFrame#bookmarkDue}); a Binder thread's call. */
        boolean takeBookmark() {
            long now = SystemClock.uptimeMillis();
            long last = lastBookmark.get();
            if (RelayFrame.bookmarkDue(last, now) && lastBookmark.compareAndSet(last, now)) {
                return true;
            }
            bookmarksDropped.incrementAndGet();
            return false;
        }

        void frame(Binder from, int kind, RelayFrame frame) {
            if (from != linked || session.get() != from || browser == null) {
                refused(REFUSED_FRAME);
                return;
            }
            if (frame == null) {
                dropped++;
                return;
            }
            frames[kind]++;
            switch (kind) {
                case RelayFrame.COUNT:
                    count = frame.count;
                    Screen.browserCount(frame.count);
                    break;
                // 2026-12-05 A4-7: each frame the link takes goes on to Rust's document host with the link's number
                // (PageWire), which checks it again; before, the messages were only counted here.
                case RelayFrame.TAB_OPEN:
                    if (tabs.size() < TABS_MAX || tabs.containsKey(frame.tab)) {
                        tabs.putIfAbsent(frame.tab, 0);
                        Screen.send(PageWire.control(kind, links, frame.tab, 0));
                    } else {
                        dropped++;
                    }
                    break;
                case RelayFrame.TAB_CLOSE:
                    tabs.remove(frame.tab);
                    Screen.send(PageWire.control(kind, links, frame.tab, 0));
                    break;
                case RelayFrame.GEN_UP:
                    if (tabs.containsKey(frame.tab) && frame.gen > tabs.get(frame.tab)) {
                        tabs.put(frame.tab, frame.gen);
                        Screen.send(PageWire.control(kind, links, frame.tab, frame.gen));
                    } else {
                        dropped++;
                    }
                    break;
                case RelayFrame.CANCEL:
                    Screen.send(PageWire.control(kind, links, frame.tab, frame.gen));
                    break;
                case RelayFrame.MESSAGE: {
                    Integer gen = tabs.get(frame.tab);
                    if (gen == null || gen != frame.gen) {
                        dropped++;
                        break;
                    }
                    CRC32 crc = new CRC32();
                    crc.update(frame.text);
                    lastLength = frame.text.length;
                    lastCrc = crc.getValue();
                    Screen.send(PageWire.message(links, frame.tab, frame.gen, frame.origin, frame.text));
                    break;
                }
                // 2026-12-07 A4-11 (spec/15 §7.1): a bookmark of the user's tab goes to Rust, which checks it by the
                // address bar's rules and keeps it only in the unlocked meta; Java keeps nothing of it.
                case RelayFrame.BOOKMARK:
                    Screen.send(UiWire.bookmark(frame.text));
                    break;
                // 2026-12-17 (spec/15 §7.1, §18 144): a visited site's origin and a suggestion's ✕ go to Rust, which
                // checks the origin again and changes its sealed record only while unlocked; Java keeps nothing.
                case RelayFrame.VISIT:
                    Screen.send(UiWire.visit(frame.text));
                    break;
                case RelayFrame.FORGET:
                    Screen.send(UiWire.forget(frame.text));
                    break;
                // 2026-12-11 A7-3 (spec/15 §12.2 ③): a pairing link a page followed after a tap. Held for Rust's read
                // (PairLink), never sent through call; the frame's copy is wiped. Rust only prefills.
                case RelayFrame.WC_LINK: {
                    char[] units = PairLink.units(frame.text);
                    try {
                        Screen.offerPairing(java.nio.CharBuffer.wrap(units), PairLink.FROM_BROWSER);
                    } finally {
                        PairLink.wipe(units);
                        ClipText.wipe(frame.text);
                    }
                    break;
                }
                default:
                    break;
            }
        }

        /**
         * A page text of Rust's document host (2026-12-05 A4-7): sent to {@code :browser} only when its link is the
         * current one; otherwise dropped (counted).
         */
        void reply(PageWire.Reply reply) {
            if (reply.link != links || browser == null
                    || !RelayParcel.send(browser, RelayFrame.reply(reply.tab, reply.gen, reply.text))) {
                repliesDropped++;
                return;
            }
            replies++;
        }

        /**
         * {@code :browser} is gone: its count is 0, its tabs and generations end (2026-12-05 A4-7: Rust's document host
         * ends their requests, as a lost native host's on Windows).
         */
        private void lost() {
            if (browser != null) {
                Screen.send(PageWire.lost(links));
            }
            if (browser != null && death != null) {
                browser.unlinkToDeath(death, 0);
            }
            if (linked != null) {
                session.compareAndSet(linked, null);
            }
            browser = null;
            linked = null;
            death = null;
            tabs.clear();
            count = 0;
            deaths++;
            Screen.browserCount(0);
        }

        void dump(PrintWriter writer) {
            writer.println("relay links=" + links + " deaths=" + deaths + " linked=" + (browser != null)
                    + " count=" + count + " tabs=" + tabs.size());
            writer.println("relay frames count=" + frames[RelayFrame.COUNT] + " tab_open=" + frames[RelayFrame.TAB_OPEN]
                    + " tab_close=" + frames[RelayFrame.TAB_CLOSE] + " gen_up=" + frames[RelayFrame.GEN_UP]
                    + " cancel=" + frames[RelayFrame.CANCEL] + " message=" + frames[RelayFrame.MESSAGE]
                    + " bookmark=" + frames[RelayFrame.BOOKMARK] + " bookmark_dropped=" + bookmarksDropped.get()
                    + " visit=" + frames[RelayFrame.VISIT] + " forget=" + frames[RelayFrame.FORGET]
                    + " site_dropped=" + sitesDropped.get()
                    + " dropped=" + dropped + " refused_call=" + refused.get(REFUSED_CALL) + " refused_hello="
                    + refused.get(REFUSED_HELLO) + " refused_frame=" + refused.get(REFUSED_FRAME) + " over_budget="
                    + budget.refused() + " waiting=" + budget.frames() + " bad_regions=" + RelayParcel.badRegions());
            writer.println("relay last_message length=" + lastLength + " crc32=" + Long.toHexString(lastCrc));
            writer.println("relay replies sent=" + replies + " dropped=" + repliesDropped);
            writer.println("relay config known=" + (config != null) + " localhost="
                    + (config != null && (config.flags & RelayFrame.FLAG_LOCALHOST) != 0) + " taken=" + configs
                    + " failed=" + configsFailed);
            for (Map.Entry<Integer, Integer> tab : tabs.entrySet()) {
                writer.println("relay tab " + tab.getKey() + " gen=" + tab.getValue());
            }
        }
    }
}
