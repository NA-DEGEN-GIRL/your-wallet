package dev.yw.app;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.Binder;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.Parcel;
import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * {@code :browser}'s end of the relay link (spec/15 §7.4, §5.4; 2026-12-05 A4-6, §18 103): the Android end of
 * {@link LinkCore}, which decides when to say HELLO, what the link announces and what a lost link does. One per process,
 * on the main thread. It binds {@link WalletService} (BIND_AUTO_CREATE: a killed main process starts again for it),
 * sends HELLO (synchronous) with a new binder of its own and gets the session binder back; the frames go to the session.
 *
 * <p>When the main process dies, or a control frame cannot be sent (A4-6 review), every document's port is closed
 * ({@link Tab#linkLost}: the page's pending requests end with 4900, what a lost native host gives, spec/05 §2.7) and no
 * page message is resent; a page that asks again while the link is down gets its port closed at once. A refused or
 * failed HELLO and a failed control frame are tried again by a new HELLO after {@link LinkCore#delay} (A4-6 review:
 * before, a refused HELLO was not tried again while the service stayed connected, and a failed control frame was only
 * counted); a new link announces the count, the tabs and their open generations, so their next {@code port-open}
 * reaches the main process.
 *
 * <p>Its own binder — a new one per link, which only the main process got (in HELLO) — takes only CONFIG and REPLY,
 * from this app's uid, oneway, and only while it is the current link's. Until the first CONFIG no tab makes its
 * WebView: {@code :browser} has no setting of its own (the localhost toggle, the compatibility modes and the texts come
 * from the main process).
 *
 * <p>2026-12-05 A4-8 (spec/15 §7.1-§7.4): CONFIG carries the browser's texts ({@link BrowserTexts}); a CONFIG whose
 * texts do not read is refused (counted), and each CONFIG taken is told to the listening browser Activities, which
 * draw their frame in its language and apply its toggle. Before, the tabs were told ({@code Tab.configured}) and the
 * texts were not read (A4-6 sent none).
 */
final class BrowserLink implements LinkCore.Wire {
    /** A tab as the link sees it ({@link BrowserActivity}). */
    interface Tab extends LinkCore.Tab {
        /** A text for the document of {@code gen}. */
        void reply(int gen, String text);
    }

    /** The tabs one {@code :browser} keeps open (the main process keeps more). */
    static final int TABS_MAX = LinkCore.TABS_MAX;

    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static BrowserLink instance;

    private final Context app;
    private final LinkCore core = new LinkCore(this);
    private final Map<Integer, Tab> tabs = new LinkedHashMap<>();
    private final Runnable retry = this::retry;
    /** The service binder of the connection (null while disconnected). */
    private IBinder connected;
    /** The service binder of the link (its death is the main process's). */
    private IBinder service;
    /** The session binder HELLO answered with: where the frames go. */
    private IBinder session;
    /** This link's own binder (the main process's frames to any other are refused). */
    private volatile Own own;
    private IBinder.DeathRecipient death;
    private boolean bound;
    private boolean configured;
    /** The first-run notice was acknowledged (2026-12-07 A4-11, {@link RelayFrame#FLAG_NOTICE}). */
    private boolean noticed;
    private boolean localhost;
    private String modes = "off,off,off";
    /** WebView Safe Browsing (2026-12-06 A4-8b, §7.3): on until a CONFIG says otherwise. */
    private boolean safeBrowsing = true;
    /** Site-data wipes done (a debuggable build's dump). */
    private int wipes;
    /** Wipes after which {@link WipeMarker}'s file could not be removed (2026-12-06 A4-8b review; the dump). */
    private int wipeMarksKept;
    private BrowserTexts texts = BrowserTexts.NONE;
    /**
     * The address bar's suggestions of the last CONFIG (2026-12-17, spec/15 §18 144): in memory only, none after a lost
     * link.
     */
    private BrowserSuggest suggestions = BrowserSuggest.NONE;
    /** Told on every CONFIG taken (the browser Activities, 2026-12-05 A4-8). */
    private final List<Runnable> listeners = new ArrayList<>();
    // Counters for a debuggable build's dump (never an origin or a text).
    private int refused;
    private int replies;

    private BrowserLink(Context app) {
        this.app = app;
    }

    static BrowserLink get(Context context) {
        if (instance == null) {
            instance = new BrowserLink(context.getApplicationContext());
        }
        return instance;
    }

    private final ServiceConnection connection = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName name, IBinder binder) {
            if (connected == binder) {
                return;
            }
            connected = binder;
            core.connected();
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            connected = null;
            core.disconnected();
        }

        @Override
        public void onBindingDied(ComponentName name) {
            // The binding itself is gone (not only the process): bind again once; nothing sent before is sent again.
            connected = null;
            core.disconnected();
            app.unbindService(this);
            bound = false;
            bind();
        }
    };

    /** Binds the service (once). */
    void bind() {
        if (bound) {
            return;
        }
        Intent intent = new Intent(app, WalletService.class);
        bound = app.bindService(intent, connection, Context.BIND_AUTO_CREATE);
    }

    boolean linked() {
        return core.linked();
    }

    boolean configured() {
        return configured;
    }

    boolean localhost() {
        return localhost;
    }

    boolean safeBrowsing() {
        return safeBrowsing;
    }

    String modes() {
        return modes;
    }

    /** The texts of the last CONFIG (2026-12-05 A4-8). */
    BrowserTexts texts() {
        return texts;
    }

    /** The open tabs of this process (2026-12-05 A4-8: the UI's limit of 8 is over every browser Activity). */
    int tabCount() {
        return tabs.size();
    }

    void listen(Runnable listener) {
        if (!listeners.contains(listener)) {
            listeners.add(listener);
        }
    }

    void unlisten(Runnable listener) {
        listeners.remove(listener);
    }

    /** A new tab's id (0: too many tabs). */
    int open(Tab tab) {
        int id = core.open(tab);
        if (id != 0) {
            tabs.put(id, tab);
        }
        return id;
    }

    void close(int id) {
        tabs.remove(id);
        core.close(id);
    }

    void generation(int kind, int tab, int gen) {
        core.generation(kind, tab, gen);
    }

    /** Relays a page message; false when the link is down or the send failed (the message is dropped). */
    boolean message(int tab, int gen, byte[] origin, byte[] text) {
        return core.message(tab, gen, origin, text);
    }

    /** Sends a bookmark to the wallet (2026-12-07 A4-11); false when it did not go. */
    boolean bookmark(byte[] url) {
        return core.bookmark(url);
    }

    /** The address bar's suggestions of the last CONFIG (2026-12-17). */
    BrowserSuggest suggestions() {
        return suggestions;
    }

    /**
     * The address bar's {@code ✕} was sent for {@code origin} (2026-12-17): its row goes at once; the wallet's next
     * CONFIG says what it kept.
     */
    void forgotten(String origin) {
        suggestions = suggestions.without(origin);
    }

    /** Sends a visited site's origin to the wallet (2026-12-17, spec/15 §7.1); false when it did not go. */
    boolean visit(byte[] origin) {
        return core.site(RelayFrame.VISIT, origin);
    }

    /** Sends a suggestion's {@code ✕} to the wallet (2026-12-17); false when it did not go. */
    boolean forget(byte[] origin) {
        return core.site(RelayFrame.FORGET, origin);
    }

    /** Sends a WalletConnect pairing link to the wallet (2026-12-11 A7-3); false when it did not go. */
    boolean pairing(byte[] link) {
        return core.pairing(link);
    }

    /** The last CONFIG says the first-run notice was acknowledged (2026-12-07 A4-11, spec/15 §7.4). */
    boolean noticed() {
        return noticed;
    }

    /** An Activity of {@code :browser} started. */
    void started() {
        core.activityStarted();
    }

    /** An Activity of {@code :browser} stopped. */
    void stopped() {
        core.activityStopped();
    }

    private void retry() {
        core.retry();
    }

    @Override
    public boolean hello() {
        IBinder binder = connected;
        if (binder == null) {
            return false;
        }
        IBinder.DeathRecipient recipient = () -> MAIN.post(() -> {
            if (service == binder) {
                core.died();
            }
        });
        try {
            binder.linkToDeath(recipient, 0);
        } catch (android.os.RemoteException dead) {
            return false;
        }
        Own mine = new Own();
        own = mine;
        IBinder answered = RelayParcel.hello(binder, mine);
        if (answered == null) {
            // Refused or failed: no link (fail closed); LinkCore tries again later.
            binder.unlinkToDeath(recipient, 0);
            own = null;
            return false;
        }
        service = binder;
        session = answered;
        death = recipient;
        return true;
    }

    @Override
    public boolean send(RelayFrame frame) {
        return session != null && RelayParcel.send(session, frame);
    }

    @Override
    public void drop() {
        if (service != null && death != null) {
            service.unlinkToDeath(death, 0);
        }
        service = null;
        session = null;
        own = null;
        death = null;
        // 2026-12-07 A4-11 review (spec/15 §7.4, §18 111 (2)): the acknowledgement was the lost link's main process's;
        // a browser Activity made from now on waits for the next link's CONFIG (a new main process that is still locked
        // says no). The open tabs stay: they were opened after the acknowledgement. Before, the stale yes was kept.
        noticed = false;
        // 2026-12-17 (spec/15 §18 144): the lost main process's suggestions go too; the next link's CONFIG says.
        suggestions = BrowserSuggest.NONE;
    }

    @Override
    public void later(long delayMs) {
        MAIN.removeCallbacks(retry);
        MAIN.postDelayed(retry, delayMs);
    }

    private void apply(RelayFrame frame) {
        if (frame.kind == RelayFrame.CONFIG) {
            // 2026-12-05 A4-8: a CONFIG whose texts do not read is not taken (the browser draws nothing of its own).
            BrowserTexts read = BrowserTexts.parse(frame.texts);
            if (read == null) {
                refused++;
                return;
            }
            // 2026-12-06 A4-8b (§7.3): the wipe first, before any listener makes or redraws a tab. Since the A4-8b
            // review also while WipeMarker's file is there (a wipe asked while no :browser took it — the main process
            // may have died since — or one whose CONFIG an earlier :browser got but did not apply); the file goes
            // only after the wipe ran, so a wipe cut short runs again at the next CONFIG.
            File state = app.getDir(WipeMarker.FOLDER, Context.MODE_PRIVATE);
            if ((frame.flags & RelayFrame.FLAG_WIPE) != 0 || WipeMarker.pending(state)) {
                BrowserSiteData.wipe(app);
                wipes++;
                if (!WipeMarker.clear(state)) {
                    wipeMarksKept++;
                }
            }
            configured = true;
            noticed = (frame.flags & RelayFrame.FLAG_NOTICE) != 0;
            localhost = (frame.flags & RelayFrame.FLAG_LOCALHOST) != 0;
            safeBrowsing = (frame.flags & RelayFrame.FLAG_SAFE_BROWSING) != 0;
            modes = new String(frame.modes, StandardCharsets.US_ASCII);
            texts = read;
            // 2026-12-17 (spec/15 §7.1, §18 144): RelayFrame read them already; none when they do not read.
            BrowserSuggest sites = BrowserSuggest.parse(frame.sites);
            suggestions = sites == null ? BrowserSuggest.NONE : sites;
            for (Runnable listener : new ArrayList<>(listeners)) {
                listener.run();
            }
            return;
        }
        Tab tab = tabs.get(frame.tab);
        if (tab != null) {
            replies++;
            tab.reply(frame.gen, new String(frame.text, StandardCharsets.UTF_8));
        }
    }

    void dump(PrintWriter writer) {
        writer.println("link linked=" + linked() + " configured=" + configured + " links=" + core.links + " losses="
                + core.losses + " started=" + core.started() + " tabs=" + core.tabs());
        writer.println("link sent=" + core.sent + " failed=" + core.failed + " relinks=" + core.relinks
                + " refused_hellos=" + core.refusedHellos + " refused=" + refused + " replies=" + replies
                + " wipes=" + wipes + " wipe_marks_kept=" + wipeMarksKept + " safe_browsing=" + safeBrowsing);
    }

    /** {@code :browser}'s binder: CONFIG and REPLY from the main process. Runs on a Binder thread. */
    private final class Own extends Binder {
        @Override
        protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) {
            if (!RelayParcel.admitted(flags) || !RelayFrame.toBrowser(code) || own != this) {
                MAIN.post(() -> refused++);
                return false;
            }
            RelayFrame frame = RelayParcel.read(code, data);
            if (frame == null) {
                MAIN.post(() -> refused++);
                return true;
            }
            MAIN.post(() -> {
                if (own == this) {
                    apply(frame);
                }
            });
            return true;
        }
    }
}
