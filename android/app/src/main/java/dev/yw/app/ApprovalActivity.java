package dev.yw.app;

import android.app.Activity;
import android.content.res.Configuration;
import android.graphics.Insets;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.view.Choreographer;
import android.view.DisplayCutout;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.View;
import android.view.WindowInsets;
import android.widget.FrameLayout;

/**
 * The approval window A01 on Android (spec/15 §8, §8.4, §8.6, §5.4; 2026-11-28 A3-10, 주인 위임 결정(2026-11-26) D11,
 * D27): its own Activity, not exported, excluded from the recent apps, with an affinity of its own, never recreated on a
 * configuration change (it handles them all), and — as on Windows — without FLAG_SECURE (it holds no secret; the recents
 * screenshot is off from API 33). It draws only Rust's model ({@link ApprovalView}) and sends only raw facts
 * ({@link ApprovalWire}); Rust (yw-android approval_host, approval_input) lays it out, judges every touch against its own
 * map and talks to the flow. No Dialog, Toast or PopupWindow, and no text of its own (spec/15 §3.3).
 *
 * <p><b>Open</b> (§8.4, the two phases of the secret windows): Rust's {@code a_open} starts this Activity from the app's
 * Activity in front ({@link Screen}); once its view is laid out it answers {@code a_ready} with its approval window,
 * its instance id (counted up, never reused), its size, density, font scale, the monospace {@code 0} and the device
 * facts read for this open, then its resume and focus state. A window the system restored (after a process death), one
 * of an approval window Rust closed already and one with no approval window finish before they send anything.
 *
 * <p><b>Facts</b> (§8.6): the root reports whether a MotionEvent came from {@code dispatchGenericMotionEvent}
 * or {@code onFilterTouchEventForSecurity}. It skips unobscured hover moves and sends each other event with its
 * raw flags (the obscured flags are never filtered here: {@code filterTouchesWhenObscured} stays off, §8.2), source, tool,
 * pointer count, every batched sample with its event time, the down time, the time it is sent, this window's focus, the
 * revision drawn and the scroll before the view moves it. Keys, Back (the dispatcher from API 33), focus and lifecycle
 * changes, size and font changes ({@code a_metrics}: the drawing is dropped until Rust's new model), the scroll of
 * each drawing, and the window's own 50 ms tick (a Choreographer frame callback, so it runs after the input of its
 * frame) are sent as they happen. While it covers the main Activity it also sends the main timer's tick.
 *
 * <p><b>Close</b>: Rust closes it ({@code a_close}, {@code a_close_win}, {@code a_keep}); a window destroyed otherwise
 * sends {@code a_gone} (the close box: rejected). It finishes into the task that started it, so the screen that asked
 * comes back.
 *
 * <p>2026-11-28 A3-10 review: the Bold text setting and the grammatical gender are configuration changes it handles
 * too (manifest; before, either recreated it, which rejected the approval); paints are made anew only when density,
 * font scale, locale or font weight changed, and then {@code a_metrics} always goes; a bar alone keeps a fling going;
 * the window follows the main screen's gate (§5.4, {@link #setScreenShown}); Screen never starts a window from this one
 * once Rust closed it.
 *
 * <p>2026-11-28 A5-1 (spec/15 §8.2, §8.3): from API 31 the window hides every other app's overlay window while it is up
 * (setHideOverlayWindows, the HIDE_OVERLAY_WINDOWS permission); a touch another window covered still goes to Rust with
 * its flags (Rust makes it an unarmed press, cuts a hold and shows the overlay band). The facts of the ready carry the
 * accessibility services that are on; the window watches the settings behind them and sends {@code a_facts} when one
 * changes and when it resumes ({@link DeviceFacts.Watch}), so the bands follow a service that starts while it is open.
 *
 * <p>2026-12-03 A3-13f (spec/15 §8.2, §18 93): from API 35 the window also registers a trusted-presentation listener
 * right after its ready ({@link PresentationWatch}: alpha 1, every pixel drawn, 500 ms stable) and sends
 * {@code a_present} when it changes. Rust keeps a window of API 35+ covered — the overlay band, out of the foreground,
 * so nothing arms or approves — until the first {@code on}, again after an {@code off} (another app's picture-in-picture
 * window over a part of it, which no obscured flag reports), and for good after {@code fail}.
 *
 * <p>2026-12-04 A5-6 (spec/15 §9.1, §8.3): from its ready on, while it is started, the window's screenshot (API 34+)
 * and recording (API 35+) callbacks send {@code a_capture} ({@link CaptureWatch}); Rust adds a warning band (a display
 * change). The window is not FLAG_SECURE, so its content is in a screenshot or recording either way. A screen reader
 * gets its text lines as nodes, and only {@code 거부}'s node acts (Back; {@link ApprovalView}).
 */
public final class ApprovalActivity extends Activity implements SecretWindows.Win {
    /** The intent extra: the approval window's ShownId. */
    static final String EXTRA_SHOWN = "dev.yw.app.shown";

    /** The last instance id handed out in this process (never reused). */
    private static int lastWin;

    private final Handler main = new Handler(Looper.getMainLooper());
    private final Runnable mainTick = this::mainTick;
    private final Choreographer.FrameCallback tick = new Choreographer.FrameCallback() {
        @Override
        public void doFrame(long frameTimeNanos) {
            if (!ticking) {
                return;
            }
            long at = SystemClock.uptimeMillis();
            send(ApprovalWire.tick(win, at, SystemClock.uptimeMillis()));
            if (ticking) {
                Choreographer.getInstance().postFrameCallbackDelayed(this, ApprovalWire.TICK_MS);
            }
        }
    };
    private long shown = -1;
    private int win;
    private boolean readySent;
    private boolean closedByRust;
    private boolean resumed;
    private boolean ticking;
    private Root root;
    private ApprovalView view;
    /** The display facts sent last: width, height, density, font scale, monospace 0. */
    private int[] sentMetrics;
    /** What the paints were made for: density, font scale, locales, font weight (2026-11-28 A3-10 review). */
    private String paintsFor;
    /** The facts members sent last (2026-11-28 A5-1): sent again only when they changed. */
    private String sentFacts;
    private final DeviceFacts.Watch watch = new DeviceFacts.Watch(this::factsChanged);
    /** 2026-12-03 A3-13f (spec/15 §8.2, §18 93): whether the window is shown whole (API 35+). */
    private final PresentationWatch presentation = new PresentationWatch();
    /** 2026-12-04 A5-6 (spec/15 §9.1): the screenshot and recording callbacks while the window is started. */
    private final CaptureWatch capture = new CaptureWatch();

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(null);
        shown = getIntent().getLongExtra(EXTRA_SHOWN, -1);
        // A restored window (after a process death Android recreates the top one with its old intent; an a_open never
        // does), one of an approval window Rust closed and one with no window finish here, before anything is sent.
        if (!Screen.approvalAdmits(shown, state != null) || lastWin >= ApprovalWire.WIN_MAX) {
            closedByRust = true;
            finish();
            return;
        }
        win = ++lastWin;
        if (Build.VERSION.SDK_INT >= 31) {
            // spec/15 §8.2 (2026-11-28 A5-1): no other app's overlay window while this one is up.
            getWindow().setHideOverlayWindows(true);
        }
        if (Build.VERSION.SDK_INT >= 33) {
            setRecentsScreenshotEnabled(false);
            getOnBackInvokedDispatcher()
                    .registerOnBackInvokedCallback(
                            android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT, this::back);
        }
        if (getActionBar() != null) {
            getActionBar().hide();
        }
        root = new Root(this);
        root.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        if (Build.VERSION.SDK_INT >= 34) {
            // spec/15 §8.3: a service that is no accessibility tool reads nothing of the window.
            root.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES);
        }
        view = new ApprovalView(this, new ApprovalView.Sink() {
            @Override
            public void scrolled(long rev, int y) {
                send(ApprovalWire.scroll(win, rev, y));
            }

            @Override
            public void sized() {
                metricsChanged();
            }

            @Override
            public void reject() {
                back(); // 2026-12-04 A5-6 (spec/15 §8.3): the 거부 node's click is Back, nothing else
            }
        });
        root.addView(view, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));
        paintsFor = paintsKey(getResources().getConfiguration());
        // 2026-11-28 A3-10 review: behind the main screen's gate when made before Rust's time-away check (FrontGate).
        view.setShown(!Screen.screenHidden());
        setContentView(root);
        Screen.approvalCreated(this);
        watch.start(this);
    }

    /**
     * A setting behind the facts changed, or the window resumed (2026-11-28 A5-1): the facts again, when they differ
     * from the ones sent last.
     */
    private void factsChanged() {
        if (!readySent || closedByRust) {
            return;
        }
        String now = DeviceFacts.windowMembers(this);
        if (!now.equals(sentFacts)) {
            sentFacts = now;
            send(ApprovalWire.facts(win, now));
        }
    }

    /** Everything the role paints depend on (2026-11-28 A3-10 review). */
    private static String paintsKey(Configuration config) {
        return config.densityDpi + "|" + config.fontScale + "|" + config.getLocales().toLanguageTags() + "|"
                + ApprovalView.weightAdjustment(config);
    }

    /**
     * The main screen's gate (2026-11-28 A3-10 review, spec/15 §5.4): hidden from {@code life back} until Rust's
     * {@code shown} of the next {@code front} ({@link ApprovalView#setShown}).
     */
    void setScreenShown(boolean on) {
        if (view != null) {
            view.setShown(on);
        }
    }

    private void send(byte[] input) {
        if (readySent && !closedByRust) {
            Screen.send(input);
        }
    }

    /** The display facts now: width, height, density × 1 000, font scale × 1 000, monospace 0. */
    private int[] metricsNow() {
        return new int[] {
            ApprovalWire.side(view.getWidth()),
            ApprovalWire.side(view.getHeight()),
            ApprovalWire.scale(getResources().getDisplayMetrics().density),
            ApprovalWire.scale(getResources().getConfiguration().fontScale),
            view.mono()
        };
    }

    /**
     * The view was laid out or its size, density or font scale changed: the first time {@code a_ready} (and the resume
     * and focus state), afterwards {@code a_metrics} when anything changed, and the drawing is dropped until Rust's model
     * for the new display (its widths were measured for the old one). With {@code repainted} (the paints were made
     * anew: a locale or font weight change, which none of the five facts shows) {@code a_metrics} goes even when the
     * facts are the same, so Rust measures every width again (2026-11-28 A3-10 review: before, a locale change drew the
     * old layout with the new paints).
     */
    private void metricsChanged() {
        metricsChanged(false);
    }

    private void metricsChanged(boolean repainted) {
        if (closedByRust || view.getWidth() <= 0 || view.getHeight() <= 0) {
            return;
        }
        int[] now = metricsNow();
        if (!readySent) {
            readySent = true;
            sentMetrics = now;
            sentFacts = DeviceFacts.windowMembers(this);
            Screen.send(ApprovalWire.ready(shown, win, now[0], now[1], now[2], now[3], now[4], sentFacts));
            if (resumed) {
                send(ApprovalWire.life(win, "resume"));
            }
            if (hasWindowFocus()) {
                send(ApprovalWire.life(win, "focus"));
            }
            // 2026-12-03 A3-13f (spec/15 §8.2): from API 35 Rust keeps the window covered until this listener
            // first says it is shown whole; a listener that cannot be registered says "fail" (covered for good).
            presentation.start(this, word -> send(ApprovalWire.present(win, word)));
            watchCaptures();
            ticking = true;
            Choreographer.getInstance().postFrameCallbackDelayed(tick, ApprovalWire.TICK_MS);
            return;
        }
        if (!repainted && java.util.Arrays.equals(now, sentMetrics)) {
            return;
        }
        sentMetrics = now;
        view.setModel(null);
        send(ApprovalWire.metrics(win, now[0], now[1], now[2], now[3], now[4]));
    }

    /** The capture callbacks, from the ready on, while the window is started (2026-12-04 A5-6). */
    private void watchCaptures() {
        capture.start(this, word -> send(ApprovalWire.capture(win, word)));
    }

    @Override
    protected void onStart() {
        super.onStart();
        Screen.started(this);
        main.postDelayed(mainTick, UiWire.TICK_MS);
        if (readySent && !closedByRust) {
            watchCaptures();
        }
    }

    @Override
    protected void onStop() {
        capture.stop();
        main.removeCallbacks(mainTick);
        Screen.stopped(this);
        super.onStop();
    }

    /** The main timer runs while this window covers the main one (the approval's expiry, an open's wait). */
    private void mainTick() {
        Screen.send(UiWire.tick());
        main.postDelayed(mainTick, UiWire.TICK_MS);
    }

    @Override
    protected void onResume() {
        super.onResume();
        resumed = true;
        send(ApprovalWire.life(win, "resume"));
        if (view != null) {
            view.reportAgain(); // 2026-12-01 A3-13 review: a draw refused before the resume reached Rust counts now
        }
        factsChanged();
    }

    @Override
    protected void onPause() {
        resumed = false;
        send(ApprovalWire.life(win, "pause"));
        super.onPause();
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        send(ApprovalWire.life(win, hasFocus ? "focus" : "blur"));
        if (hasFocus && view != null) {
            view.reportAgain(); // 2026-12-01 A3-13 review: as onResume
        }
    }

    /** Every key goes to Rust as it is (no key approves, spec/15 §8.1); Back and the volume keys also do their usual. */
    @Override
    public boolean dispatchKeyEvent(KeyEvent event) {
        if (event.getAction() == KeyEvent.ACTION_DOWN || event.getAction() == KeyEvent.ACTION_UP) {
            long at = event.getEventTime();
            send(ApprovalWire.key(win, event.getKeyCode(), event.getAction() == KeyEvent.ACTION_DOWN,
                    event.getRepeatCount(), at, SystemClock.uptimeMillis()));
        }
        switch (event.getKeyCode()) {
            case KeyEvent.KEYCODE_BACK:
            case KeyEvent.KEYCODE_VOLUME_UP:
            case KeyEvent.KEYCODE_VOLUME_DOWN:
            case KeyEvent.KEYCODE_VOLUME_MUTE:
                return super.dispatchKeyEvent(event);
            default:
                return true;
        }
    }

    private void back() {
        send(ApprovalWire.back(win));
    }

    @Override
    public void onBackPressed() {
        // Rust decides: the close box (rejected).
        back();
    }

    @Override
    public void onConfigurationChanged(Configuration config) {
        super.onConfigurationChanged(config);
        if (view == null) {
            return; // finished in onCreate (not admitted), no views
        }
        // 2026-11-28 A3-10 review: the paints are made anew only when what they depend on changed, and then the
        // drawing is dropped and every width measured again (a rotation keeps them; its size change comes later).
        String key = paintsKey(config);
        boolean repaint = !key.equals(paintsFor);
        if (repaint) {
            paintsFor = key;
            view.paints();
        }
        metricsChanged(repaint);
        view.invalidate();
    }

    @Override
    protected void onDestroy() {
        watch.stop(this);
        presentation.stop();
        capture.end();
        capture.stop();
        ticking = false;
        Choreographer.getInstance().removeFrameCallback(tick);
        main.removeCallbacks(mainTick);
        if (view != null) {
            Screen.approvalDestroyed(this);
            if (!closedByRust && shown >= 0) {
                Screen.send(ApprovalWire.gone(shown, win));
            }
        }
        super.onDestroy();
    }

    /** The approval window this one was opened for (the registry's session). */
    @Override
    public long serial() {
        return shown;
    }

    /** This window's instance id. */
    @Override
    public int win() {
        return win;
    }

    /** Rust closed the window ({@code a_close}, {@code a_close_win} or a resync's {@code a_keep}). */
    @Override
    public void closeFromRust() {
        closedByRust = true;
        presentation.stop();
        capture.end();
        ticking = false;
        Choreographer.getInstance().removeFrameCallback(tick);
        finish();
        // 2026-11-28 A3-10 review: the next window is not started from this one (Screen, StartFrom).
        Screen.finishing(this);
    }

    /** {@code a_chars}: the asked code points' advances and the role's line height, answered with {@code a_widths}. */
    void measure(Object frame) {
        String role = Json.string(frame, "role");
        long req = Json.number(frame, "req", -1);
        int[] points = ApprovalWire.asked(frame);
        int height = role == null ? -1 : view.lineHeight(role);
        if (closedByRust || Json.number(frame, "win", -1) != win || req <= 0 || points == null || height < 0) {
            return; // nothing answered: Rust draws nothing until it has every width (fail closed)
        }
        int[] widths = new int[points.length];
        for (int at = 0; at < points.length; at++) {
            widths[at] = view.advance(role, points[at]);
        }
        send(ApprovalWire.widths(win, req, height, widths));
    }

    /** {@code a_model}: drawn when it is this window's and reads; anything else draws nothing (fail closed). */
    void applyModel(Object frame) {
        if (closedByRust || Json.number(frame, "win", -1) != win) {
            return;
        }
        view.setModel(ApprovalModel.parse(frame));
    }

    /** {@code a_bar}: the bar of the model drawn; a bar that does not fit it drops the drawing (fail closed). */
    void applyBar(Object frame) {
        ApprovalModel model = view.model();
        if (closedByRust || Json.number(frame, "win", -1) != win || model == null) {
            return;
        }
        // 2026-11-28 A3-10 review: a bar alone, so a fling goes on (ApprovalView#setBar).
        view.setBar(model.withBar(frame));
    }

    /** One touch, as Rust reads it (class doc); coordinates in the view's pixels. */
    private void touch(MotionEvent event, boolean generic) {
        if (!readySent || closedByRust || event.getPointerCount() <= 0) {
            return;
        }
        float dx = view.getLeft();
        float dy = view.getTop();
        int history = event.getHistorySize();
        long[][] samples = new long[history + 1][];
        for (int at = 0; at < history; at++) {
            samples[at] = new long[] {
                Math.round(event.getHistoricalX(0, at) - dx),
                Math.round(event.getHistoricalY(0, at) - dy),
                event.getHistoricalEventTime(at)
            };
        }
        samples[history] = new long[] {
            Math.round(event.getX(0) - dx), Math.round(event.getY(0) - dy), event.getEventTime()
        };
        long sent = SystemClock.uptimeMillis();
        for (byte[] fact : ApprovalWire.touches(win, view.drawnRev(), generic, event.getActionMasked(),
                Math.min(255, event.getPointerCount()), samples, event.getDownTime(), sent, view.scrollY0(),
                event.getFlags(), event.getSource(), Math.min(255, Math.max(0, event.getToolType(0))),
                hasWindowFocus())) {
            send(fact);
        }
        // 2026-12-15: mirror Rust's block even for an obscured hover. Only touch clears it.
        if (!generic || (event.getFlags() & DrawnScroll.OBSCURED_FLAGS) != 0) {
            view.touched(event.getFlags());
        }
    }

    /**
     * The window's root: keeps the view clear of the system bars and the display cutout, and hands every touch to
     * Rust first ({@code onFilterTouchEventForSecurity} with the raw flags; it filters nothing, so the view still
     * scrolls).
     */
    private final class Root extends FrameLayout {
        Root(android.content.Context context) {
            super(context);
            setOnApplyWindowInsetsListener((self, insets) -> {
                int[] edges = edges(insets);
                self.setPadding(edges[0], edges[1], edges[2], edges[3]);
                return insets;
            });
        }

        // 2026-12-15: forward generic actions with the original obscuration flags.
        @Override
        public boolean dispatchGenericMotionEvent(MotionEvent event) {
            if (event.getActionMasked() != MotionEvent.ACTION_HOVER_MOVE
                    || (event.getFlags() & DrawnScroll.OBSCURED_FLAGS) != 0) {
                touch(event, true);
            }
            return super.dispatchGenericMotionEvent(event);
        }

        @Override
        public boolean onFilterTouchEventForSecurity(MotionEvent event) {
            touch(event, false);
            return true;
        }
    }

    /** The system bars and the cutout, each edge the larger. */
    private static int[] edges(WindowInsets insets) {
        if (Build.VERSION.SDK_INT >= 30) {
            Insets bars = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
            return new int[] {bars.left, bars.top, bars.right, bars.bottom};
        }
        int[] edges = {
            insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
            insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom()
        };
        DisplayCutout cutout = insets.getDisplayCutout();
        if (cutout != null) {
            edges[0] = Math.max(edges[0], cutout.getSafeInsetLeft());
            edges[1] = Math.max(edges[1], cutout.getSafeInsetTop());
            edges[2] = Math.max(edges[2], cutout.getSafeInsetRight());
            edges[3] = Math.max(edges[3], cutout.getSafeInsetBottom());
        }
        return edges;
    }
}
