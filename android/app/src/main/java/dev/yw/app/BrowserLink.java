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
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * {@code :browser}'s end of the relay link (spec/15 §7.4, §5.4; 2026-12-05 A4-6, §18 103). One per process, on the
 * main thread. It binds {@link WalletService} (BIND_AUTO_CREATE: a killed main process starts again for it), sends
 * HELLO (synchronous) with a new binder of its own and gets the session binder back, then sends the started count and
 * every open tab and generation to the session; it sends the tabs' frames while the link is up and nothing while it is
 * down.
 *
 * <p>When the main process dies, every document's port is closed ({@link Tab#linkLost}: the page's pending requests end
 * with 4900, what a lost native host gives, spec/05 §2.7) and nothing is retried; a page that asks again while the link
 * is down gets its port closed at once. When the service is back, the link is made again and announces the tabs and
 * their open generations, so their next {@code port-open} reaches the new main process.
 *
 * <p>Its own binder — a new one per link, which only the main process got (in HELLO) — takes only CONFIG and REPLY,
 * from this app's uid, oneway, and only while it is the current link's. Until the first CONFIG no tab makes its
 * WebView: {@code :browser} has no setting of its own (the localhost toggle, the compatibility modes and the texts come
 * from the main process).
 */
final class BrowserLink {
    /** A tab as the link sees it ({@link BrowserActivity}). */
    interface Tab {
        /** The link to the main process died: close the document's port. */
        void linkLost();

        /** The open generation, 0 for none (announced again after a relink). */
        int generation();

        /** A text for the document of {@code gen}. */
        void reply(int gen, String text);

        /** The first CONFIG came (or a later one). */
        void configured();
    }

    /** The tabs one {@code :browser} keeps open (the main process keeps more). */
    static final int TABS_MAX = 16;

    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static BrowserLink instance;

    private final Context app;
    private final Map<Integer, Tab> tabs = new LinkedHashMap<>();
    /** The service binder of the link (its death is the main process's). */
    private IBinder service;
    /** The session binder HELLO answered with: where the frames go. */
    private IBinder session;
    /** This link's own binder (the main process's frames to any other are refused). */
    private volatile Own own;
    private IBinder.DeathRecipient death;
    private boolean bound;
    private int nextTab;
    private int started;
    private boolean configured;
    private boolean localhost;
    private String modes = "off,off,off";
    // Counters for a debuggable build's dump (never an origin or a text).
    private int links;
    private int losses;
    private int sent;
    private int failed;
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
            linked(binder);
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            lost();
        }

        @Override
        public void onBindingDied(ComponentName name) {
            // The binding itself is gone (not only the process): bind again once; nothing sent before is sent again.
            lost();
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
        return session != null;
    }

    boolean configured() {
        return configured;
    }

    boolean localhost() {
        return localhost;
    }

    String modes() {
        return modes;
    }

    /** A new tab's id (0: too many tabs). */
    int open(Tab tab) {
        if (tabs.size() >= TABS_MAX) {
            return 0;
        }
        int id = ++nextTab;
        tabs.put(id, tab);
        send(RelayFrame.tab(RelayFrame.TAB_OPEN, id));
        return id;
    }

    void close(int id) {
        if (tabs.remove(id) != null) {
            send(RelayFrame.tab(RelayFrame.TAB_CLOSE, id));
        }
    }

    void generation(int kind, int tab, int gen) {
        send(RelayFrame.generation(kind, tab, gen));
    }

    /** Relays a page message; false when the link is down or the send failed (the message is dropped). */
    boolean message(int tab, int gen, byte[] origin, byte[] text) {
        return send(RelayFrame.message(tab, gen, origin, text));
    }

    /** An Activity of {@code :browser} started. */
    void started() {
        started++;
        send(RelayFrame.count(Math.min(started, RelayFrame.COUNT_MAX)));
    }

    /** An Activity of {@code :browser} stopped. */
    void stopped() {
        if (started > 0) {
            started--;
        }
        send(RelayFrame.count(Math.min(started, RelayFrame.COUNT_MAX)));
    }

    private boolean send(RelayFrame frame) {
        if (session == null) {
            return false;
        }
        if (RelayParcel.send(session, frame)) {
            sent++;
            return true;
        }
        failed++;
        return false;
    }

    private void linked(IBinder binder) {
        if (service == binder) {
            return;
        }
        if (service != null) {
            lost();
        }
        IBinder.DeathRecipient recipient = () -> MAIN.post(() -> {
            if (service == binder) {
                lost();
            }
        });
        try {
            binder.linkToDeath(recipient, 0);
        } catch (android.os.RemoteException dead) {
            return;
        }
        Own mine = new Own();
        own = mine;
        IBinder answered = RelayParcel.hello(binder, mine);
        if (answered == null) {
            // Refused: no link (fail closed); the next connection of the service tries again, nothing is resent.
            binder.unlinkToDeath(recipient, 0);
            own = null;
            failed++;
            return;
        }
        service = binder;
        session = answered;
        death = recipient;
        links++;
        send(RelayFrame.count(Math.min(started, RelayFrame.COUNT_MAX)));
        for (Map.Entry<Integer, Tab> tab : tabs.entrySet()) {
            send(RelayFrame.tab(RelayFrame.TAB_OPEN, tab.getKey()));
            int gen = tab.getValue().generation();
            if (gen > 0) {
                send(RelayFrame.generation(RelayFrame.GEN_UP, tab.getKey(), gen));
            }
        }
    }

    private void lost() {
        if (service == null) {
            return;
        }
        if (death != null) {
            service.unlinkToDeath(death, 0);
        }
        service = null;
        session = null;
        own = null;
        death = null;
        losses++;
        for (Tab tab : new ArrayList<>(tabs.values())) {
            tab.linkLost();
        }
    }

    private void apply(RelayFrame frame) {
        if (frame.kind == RelayFrame.CONFIG) {
            configured = true;
            localhost = (frame.flags & RelayFrame.FLAG_LOCALHOST) != 0;
            modes = new String(frame.modes, StandardCharsets.US_ASCII);
            List<Tab> all = new ArrayList<>(tabs.values());
            for (Tab tab : all) {
                tab.configured();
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
        writer.println("link linked=" + linked() + " configured=" + configured + " links=" + links + " losses=" + losses
                + " started=" + started + " tabs=" + tabs.size());
        writer.println("link sent=" + sent + " failed=" + failed + " refused=" + refused + " replies=" + replies);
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
