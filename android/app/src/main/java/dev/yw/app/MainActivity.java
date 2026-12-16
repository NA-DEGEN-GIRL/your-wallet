package dev.yw.app;

import android.app.Activity;
import android.content.res.Configuration;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.InputDevice;
import android.view.KeyEvent;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/**
 * The main Activity (spec/15 §3.1). 2026-11-24 A2-3: it shows the one status line Rust answers (Wire), as the device
 * smoke of the skeleton; the screen model and its renderer replace it in A2-6. Java holds no fixed text (§3.3).
 *
 * <p>2026-11-25 A2-5: above the status line, the warning bands that cannot be closed (spec/15 §1.1, §17): on every
 * onStart the device facts are sent again (debugging can be switched while the app is in the background) and the
 * bands Rust answers are drawn, top first. Their texts come from Rust's catalogues; Java has only their colours.
 *
 * <p>2026-11-25 A2-6: below the bands, the screen Rust builds (spec/15 §11.3): each model frame is drawn by
 * {@link ScreenView} and answered with the rendered input; a press or a typed text goes back as an input naming the
 * model's revision and the control's slot (spec/15 §18 8). While the Activity is in front it sends the main timer's
 * tick every {@link UiWire#TICK_MS} (and, until the 2026-11-25 A2-7 review, the lifetime events front and back). The
 * status line is gone (the model replaces it).
 *
 * <p>2026-11-25 A2-7: a secret window (SecretActivity) is started from here (Screen.started); while it covers this
 * Activity, it sends the main timer's tick itself.
 *
 * <p>2026-11-25 A2-7 review: the lifetime events front and back are no longer this Activity's: {@link Screen} sends
 * them by the app's started-Activity count (spec/15 §5.4), so a secret window covering this one is not the app going to
 * the background (before, this onStop sent {@code life back} and each onStart {@code life front}).
 *
 * <p>2026-11-27 A3-3b (spec/15 §3.2): each onStart sends the local time's offset table again ({@link TimeZones}), so a
 * zone changed while the app was away, or a new year, reaches the screens; Rust draws again only a changed table.
 *
 * <p>2026-12-05 A4-8 (spec/15 §7.1): between the bands and the screen, the in-app browser's button (its label is Rust's,
 * {@link Screen}'s {@code b_config}; hidden with the screen behind the background gate). Since 2026-12-16 the
 * current model must also ask for the button (unlocked S10 or S13). Before, the label alone was enough.
 */
public final class MainActivity extends Activity {
    private final Handler main = new Handler(Looper.getMainLooper());
    private final Runnable tick = this::tick;
    private LinearLayout bands;
    private ScrollView scroll;
    private ScreenView screen;
    private Button browser;
    private boolean browserRequested;
    private String label;
    private boolean shownNow = true;
    private boolean resumed;
    /** The offset the scroll memory asked for, applied again after the next model's draw (2026-12-11 A7-4), or -1. */
    private int pendingScroll = -1;
    /** The request code of the log export's picker (2026-12-11 A7-4). */
    private static final int REQUEST_LOG = 7;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        int padding = dp(16);
        // 2026-11-25 A2-6: from API 35 a target-36 app is drawn edge to edge, and the platform action bar and the status
        // bar covered the warning bands (seen on the API 35 emulator; the API 29 test device draws below them). The
        // bar goes (its only text is the app label; every screen has its own title) and the root keeps clear of the
        // system bars, so the bands are always the first thing in sight.
        if (getActionBar() != null) {
            getActionBar().hide();
        }
        // 2026-11-25 A2-8 (spec/15 §9.1 "API 33+ 모든 Activity", §5.4): no recents screenshot of the main screen either,
        // so the screen from before the app left is not shown in recents or while it returns (API 33+; below, the
        // platform keeps one, a residual).
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            setRecentsScreenshotEnabled(false);
        }
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setFitsSystemWindows(true);
        bands = new LinearLayout(this);
        bands.setOrientation(LinearLayout.VERTICAL);
        root.addView(bands);
        // 2026-12-05 A4-8 (spec/15 §7.1): the in-app browser's button, labelled by Rust's b_config (no text until then:
        // hidden); it starts :browser's Activity with no address (an empty tab). 2026-12-06 A4-9 review (spec/15 §18
        // 108 (4)): FLAG_ACTIVITY_REORDER_TO_FRONT, so a browser already in this task below the main screen (another app
        // started MainActivity on top of it) is brought back (its onNewIntent ignores an intent with no address) instead
        // of a second BrowserActivity whose start left the first one's tabs stopped; before, a plain start.
        // 2026-12-07 A4-11 (spec/15 §7.4): the button asks Rust (UiWire.browserOpen), which shows the first-run notice
        // until it is acknowledged and then sends the frame b_open (Screen.openBrowser starts the browser as above);
        // before, the button started it itself.
        browser = new Button(this);
        browser.setAllCaps(false);
        browser.setVisibility(android.view.View.GONE);
        browser.setOnClickListener(view -> Screen.send(UiWire.browserOpen()));
        LinearLayout.LayoutParams place = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        place.setMargins(padding, padding / 2, padding, 0);
        root.addView(browser, place);
        scroll = new ScrollView(this);
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(padding, padding, padding, padding);
        scroll.addView(content);
        root.addView(scroll, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));
        screen = new ScreenView(this, content, new ScreenView.Sink() {
            @Override
            public void press(long rev, long slot) {
                Screen.send(UiWire.press(rev, slot));
            }

            @Override
            public boolean edit(long rev, long slot, String text) {
                byte[] input = UiWire.edit(rev, slot, text);
                Screen.send(input);
                return input != null;
            }

            @Override
            public void cred(long rev, long slot) {
                // 2026-11-27 A3-3: Rust opens the field's secure window (spec/15 §9.2).
                Screen.send(UiWire.cred(rev, slot));
            }

            @Override
            public void hold(byte[] input) {
                // 2026-12-11 A7-4b: S22's hold area (ResetHold).
                Screen.send(input);
            }
        });
        setContentView(root);
    }

    @Override
    protected void onStart() {
        super.onStart();
        refreshBands();
        Screen.send(TimeZones.input());
        Screen.started(this);
        Screen.attach(this);
        // 2026-12-11 A7-3 (spec/15 §12.2): the other-app link switch as the package manager has it.
        Screen.reportLinks();
        main.postDelayed(tick, UiWire.TICK_MS);
    }

    /** 2026-12-08 A6-3 (spec/15 §10): NFC reader mode and the USB permission window only while in front. */
    @Override
    protected void onResume() {
        super.onResume();
        CardFront.resumed(this);
        resumed = true;
        screen.menuFront(shownNow);
    }

    @Override
    protected void onPause() {
        // 2026-12-11 A7-4b: a running S22 hold ends (ResetHold).
        screen.endHold();
        resumed = false;
        screen.menuFront(false);
        CardFront.paused(this);
        super.onPause();
    }

    /** 2026-12-11 A7-4b (ResetHold): the window's touch stream ends a running S22 hold before the views see it. */
    @Override
    public boolean dispatchTouchEvent(android.view.MotionEvent event) {
        screen.touch(event);
        return super.dispatchTouchEvent(event);
    }

    /** 2026-12-11 A7-4b (ResetHold): a lost focus ends a running S22 hold. */
    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (!hasFocus) {
            screen.endHold();
        }
    }

    @Override
    protected void onStop() {
        main.removeCallbacks(tick);
        Screen.detach(this);
        Screen.stopped(this);
        super.onStop();
    }

    private void tick() {
        Screen.send(UiWire.tick());
        main.postDelayed(tick, UiWire.TICK_MS);
    }

    /** Draws a model frame and answers it (the focused plain edit of the screen shown before). */
    void drawModel(Object model) {
        long before = screen.rev();
        long focus = screen.draw(model);
        browserRequested = Boolean.TRUE.equals(Json.bool(model, "browser"));
        browserLabel(label);
        Screen.send(UiWire.rendered(screen.rev(), focus, before));
        // 2026-12-11 A7-4 (spec/04 §1.7): the remembered offset once the new content is laid out.
        if (pendingScroll >= 0) {
            int target = pendingScroll;
            pendingScroll = -1;
            scroll.post(() -> scroll.scrollTo(0, target));
        }
        // 2026-11-25 A2 device run (spec/15 §8.2, spec/14): the bands are asked again with every model, so that they
        // follow a language change at once and fresh facts (before, only at onStart: after switching to English the
        // main screen kept its Korean bands until the app was started again).
        refreshBands();
    }

    /**
     * Shows or hides the screen's content (2026-11-25 A2-8, spec/15 §5.4, {@link FrontGate}): hidden from the moment the
     * app goes to the background until Rust has checked the time away on the way back; the warning bands stay.
     */
    void setScreenShown(boolean on) {
        scroll.setVisibility(on ? android.view.View.VISIBLE : android.view.View.INVISIBLE);
        shownNow = on;
        screen.menuFront(on && resumed);
        browserLabel(label);
    }

    /**
     * The browser button's label (2026-12-05 A4-8, Rust's {@code b_config}); null hides it, and so does the background
     * gate ({@link #setScreenShown}).
     */
    void browserLabel(String text) {
        label = text;
        boolean on = UiWire.showBrowserButton(browserRequested, shownNow, text);
        browser.setText(on ? text : "");
        browser.setVisibility(on ? android.view.View.VISIBLE : android.view.View.GONE);
    }

    // 2026-12-16 (§10): configChanges keeps the Activity alive across a fold or HID attach.
    // Redraw locally, without another rendered answer or a new edit revision.
    @Override
    public void onConfigurationChanged(Configuration config) {
        super.onConfigurationChanged(config);
        screen.endHold();
        int padding = dp(16);
        scroll.getChildAt(0).setPadding(padding, padding, padding, padding);
        LinearLayout.LayoutParams place = (LinearLayout.LayoutParams) browser.getLayoutParams();
        place.setMargins(padding, padding / 2, padding, 0);
        browser.setLayoutParams(place);
        Screen.relayout(this);
    }

    void relayout(Object model) {
        screen.relayout(model);
        refreshBands();
    }

    // 2026-12-16 (§10): SOURCE_KEYBOARD alone also matches the phone's own volume buttons.
    @Override
    public boolean dispatchKeyEvent(KeyEvent event) {
        if (Screen.cardWaiting()) {
            InputDevice device = event.getDevice();
            if (CardRaise.blocksKey(device != null && device.isExternal() && !device.isVirtual(),
                    event.isFromSource(InputDevice.SOURCE_KEYBOARD), event.getKeyCode() == KeyEvent.KEYCODE_BACK)) {
                return true;
            }
        }
        return super.dispatchKeyEvent(event);
    }

    void showCardWait() {
        pendingScroll = -1;
        scroll.post(() -> scroll.scrollTo(0, 0));
    }

    /** A field, reveal or top frame. */
    void applyFrame(Object frame) {
        if ("top".equals(Json.string(frame, "t"))) {
            pendingScroll = -1;
        }
        screen.apply(frame, scroll);
    }

    /**
     * A scroll memory frame (2026-12-11 A7-4, {@link ScrollMemory}): noted at this view's offset; an offset to show goes
     * now and again after the next model is drawn (the frame comes before the model of the screen it opens).
     */
    void applyScroll(Object frame) {
        int target = Screen.SCROLLS.apply(frame, scroll.getScrollY());
        if (target != ScrollMemory.KEEP) {
            pendingScroll = target;
            scroll.post(() -> scroll.scrollTo(0, target));
        }
    }

    /**
     * Opens the system's document picker for the log export (2026-12-11 A7-4, spec/15 §5.1), with {@code name} as the
     * suggested name; false when it cannot open.
     */
    boolean pickLogPlace(String name) {
        android.content.Intent intent = new android.content.Intent(android.content.Intent.ACTION_CREATE_DOCUMENT)
                .addCategory(android.content.Intent.CATEGORY_OPENABLE)
                .setType("text/plain")
                .putExtra(android.content.Intent.EXTRA_TITLE, name);
        try {
            startActivityForResult(intent, REQUEST_LOG);
            return true;
        } catch (RuntimeException failed) {
            return false;
        }
    }

    @Override
    protected void onActivityResult(int request, int result, android.content.Intent data) {
        super.onActivityResult(request, result, data);
        if (request == REQUEST_LOG) {
            Screen.logPicked(result == RESULT_OK && data != null ? data.getData() : null);
        }
    }

    private void refreshBands() {
        drawBands(App.loaded() ? Wire.bands(Native.call(DeviceFacts.input(this))) : null);
        if (Screen.cardWaiting()) {
            showCardWait();
        }
    }

    private void drawBands(String[] texts) {
        bands.removeAllViews();
        int padding = dp(12);
        if (texts == null) {
            // No answer Java can draw (2026-11-25 A2-5 review): the screen is never shown as if there were no warning.
            // Java holds no text, so an empty band in the warning colours stands for the missing ones; before, no band
            // was drawn at all, not even the test-build band.
            TextView band = new TextView(this);
            band.setBackgroundColor(getColor(R.color.band_background));
            band.setMinHeight(dp(48));
            band.setPadding(padding, padding, padding, padding);
            bands.addView(band);
            return;
        }
        for (String text : texts) {
            TextView band = new TextView(this);
            band.setText(text);
            band.setTextColor(getColor(R.color.band_text));
            band.setBackgroundColor(getColor(R.color.band_background));
            band.setPadding(padding, padding, padding, padding);
            bands.addView(band);
        }
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }
}
