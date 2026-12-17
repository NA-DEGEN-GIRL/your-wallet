package dev.yw.app;

import android.app.Activity;
import android.app.Application;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.res.Configuration;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.InputType;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.style.ForegroundColorSpan;
import android.text.style.StyleSpan;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.inputmethod.EditorInfo;
import android.webkit.JsPromptResult;
import android.webkit.JsResult;
import android.webkit.URLUtil;
import android.webkit.WebView;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import androidx.webkit.WebViewCompat;
import androidx.webkit.WebViewFeature;
import java.io.ByteArrayOutputStream;
import java.io.FileDescriptor;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The in-app browser (spec/15 §7.1-§7.6; 2026-12-05 A4-8, before a single tab, A4-6, §18 103). It runs only in
 * {@code :browser} ({@code android:process}), which never loads libyw.so (App, {@link ProcessRule}) and whose WebView
 * data folder has the suffix {@code browser}; the main process turns WebView off. Not exported: the main screen's button
 * starts it (with no address) and a later step may start it with the extra {@code url} (a new tab).
 *
 * <p>The frame (2026-12-05 A4-8, spec/15 §7.1, §7.3, §7.4): above the page area, outside it, the address bar — the shown
 * document's origin in full ({@link BrowserUrl#shown}: {@code scheme://host[:port]}, ASCII, the host in bold, left to
 * right, wrapped and never cut; "no origin" for {@code about:blank} and the like; never a path, a title or other page
 * text; the shown document is the committed one, {@link BrowserTab#url}, 2026-12-06 A4-8 review) — and the buttons
 * back, forward, reload, the tab list ({@code n/8}, over every browser Activity) and a new tab; below them a line for
 * the browser's own notes. Tapping the address opens an edit (the system keyboard, no personalized learning) holding
 * the shown origin, whose address goes through {@link BrowserUrl#typed} and {@link BrowserUrl#verdict}. Up to
 * {@link TabList#MAX} tabs over every
 * browser Activity; {@code window.open} (with a user gesture) is a new tab ({@link BrowserTab}). In the page area, over
 * the page: the tab list, the page dialogs ({@code alert}, {@code confirm}, {@code prompt}, {@code beforeunload}: the
 * asking page's origin, a line that this is a web page's text and not a wallet window, and the page's text cleaned by
 * {@link BrowserTexts#clean}; one at a time, only for the tab shown — any other is cancelled) and the download question
 * (the tab's page origin and the file's, the cleaned name and size; saving goes to a place the user picks in the
 * system's save dialog,
 * {@link BrowserDownload}; the file is never opened). Every text of the frame is the main process's ({@link
 * BrowserTexts}, CONFIG): until the first CONFIG nothing is drawn and no WebView is made.
 *
 * <p>A WebView without document-start scripts, message listeners or a renderer of its own ({@link #supported}) gets no
 * tab: the "update WebView" screen and its close button (fail closed, §7.4 '기능 확인').
 *
 * <p>2026-12-17 (spec/15 §7.1, §18 144): while the address edit is open, the sites the person opened before and the
 * bookmarks that match what is typed ({@link BrowserSuggest}, the wallet's list from CONFIG, matched here: the typed
 * text never leaves {@code :browser}) float under the address bar, over the page, each a 48 dp row named by its address;
 * choosing one opens it as a typed address, and a visited site's {@code ✕} asks the wallet to take it off. A tab's
 * committed https origin goes to the wallet once it stayed {@link BrowserSuggest#VISIT_SETTLE_MS} (each origin once in a
 * row per tab); the wallet keeps it only while unlocked. {@code :browser} writes none of it anywhere.
 *
 * <p>Nothing is written to the log. A debuggable build turns on WebView's remote debugging (the emulator tests drive
 * pages through it, spec/09 §2.6) and answers {@code dumpsys activity} with the tabs' counters; a release build does
 * neither (its WebView debugging is set off).
 */
public final class BrowserActivity extends Activity implements BrowserTab.Host {
    /** The URL extra a tab is started with (a new tab; none: an empty tab with its address edit). */
    static final String EXTRA_URL = "url";
    /** The page bridge asset and the token its compatibility modes replace (scripts/android-bridge.mjs). */
    private static final String BRIDGE_ASSET = "yw-bridge.js";
    private static final String MODES_TOKEN = "__YW_COMPAT_MODES__";
    private static final int BRIDGE_MAX = 4 * 1024 * 1024;
    private static final int REQUEST_SAVE = 1;
    private static final long NOTE_MS = 10_000;
    private static final long GO_REPEAT_MS = 500;
    /** A page dialog's text at most (UTF-16 units, then an ellipsis). */
    private static final int DIALOG_TEXT_MAX = 2_000;
    private static final int PROMPT_VALUE_MAX = 500;
    private static final int INK = 0xFF1B1B1B;
    private static final int INK_SOFT = 0xFF5F5F5F;
    private static final int FRAME = 0xFFF1F3F4;
    private static final int CARD = 0xFFFFFFFF;
    private static final int SHADE = 0xB0000000;

    private final Handler main = new Handler(Looper.getMainLooper());
    private final Runnable configured = this::configured;
    private final Runnable hideNote = this::hideNote;
    /**
     * How long a browser whose link's CONFIG does not (yet) say the first-run notice was acknowledged waits for one
     * that does before it closes (2026-12-07 A4-11, spec/15 §7.4, §18 111 (2)): the wallet sends that CONFIG before it
     * starts this Activity, but the CONFIG reaches an already linked {@code :browser} over the relay binder while the
     * start goes through the system, so the Activity can be created first (seen on the API 37 emulator).
     */
    private static final long NOTICE_WAIT_MS = 5_000;
    private final Runnable noNotice = this::finish;
    private boolean noticeWait;
    private BrowserLink link;
    private BrowserTexts texts = BrowserTexts.NONE;
    private boolean debuggable;
    private boolean supported;
    private boolean opened;
    private String pendingUrl;
    private final TabList<BrowserTab> tabs = new TabList<>();
    private String bridgeModes;
    private String bridge;

    private LinearLayout root;
    private TextView address;
    private LinearLayout editRow;
    private EditText edit;
    private Button go;
    private Button back;
    private Button forward;
    private Button reload;
    private Button tabList;
    /** Sends the tab's address to the wallet's bookmarks (2026-12-07 A4-11, spec/15 §7.1). */
    private Button bookmark;
    private Button wallet;
    private TextView note;
    private FrameLayout page;
    /** What covers the page now (a dialog, the tab list, the download question), or null. */
    private View overlay;
    private boolean tabListShown;
    private JsResult dialogResult;
    private int dialogKind;
    private BrowserTab dialogTab;
    private String downloadUrl;
    /** The shown origin of the page the tab showed when the download was asked (its cookies' only origin). */
    private String downloadPage;
    private String downloadAgent;
    private boolean downloading;
    // Counters for a debuggable build's dump.
    private int dialogsShown;
    private int dialogsCancelled;
    private int downloadsAsked;
    private int downloadsRefused;
    private int downloadsDone;
    private int downloadsFailed;
    private int tabsRefused;
    private int notes;
    private String lastNote = "-";
    private long lastGo;
    /** The address edit's suggestions over the page (2026-12-17), made on first use. */
    private ScrollView suggestBox;
    private LinearLayout suggestRows;
    /** Per tab, the origin last sent as a visit, and the visit waiting to settle (2026-12-17). */
    private final Map<BrowserTab, String> visitSent = new HashMap<>();
    private final Map<BrowserTab, Runnable> visitWait = new HashMap<>();
    private int visitsSent;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        if (!ProcessRule.isBrowserProcess(Application.getProcessName(), getPackageName()) || App.loaded()) {
            finish();
            return;
        }
        debuggable = (getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
        // §7.3: WebView debugging only in a debuggable build (set off in every other).
        WebView.setWebContentsDebuggingEnabled(debuggable);
        supported = supported();
        pendingUrl = getIntent().getStringExtra(EXTRA_URL);
        if (getActionBar() != null) {
            getActionBar().hide();
        }
        root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setFitsSystemWindows(true);
        root.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        setContentView(root);
        if (Build.VERSION.SDK_INT >= 33) {
            getOnBackInvokedDispatcher()
                    .registerOnBackInvokedCallback(
                            android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT, () -> back(true));
        }
        link = BrowserLink.get(this);
        link.listen(configured);
        link.bind();
        // 2026-12-07 A4-11 review (§18 111 (2)): the wait for the notice's CONFIG starts here, so a browser that never
        // gets a usable CONFIG (no link, texts that do not read) closes too; before, it started with the first CONFIG
        // that had texts and such a browser stayed an empty window. The "update WebView" screen does not close.
        if (supported) {
            noticeWait = true;
            main.postDelayed(noNotice, NOTICE_WAIT_MS);
        }
        if (link.configured()) {
            configured();
        }
    }

    /**
     * §7.4 '기능 확인': the three features the tab needs, and WebView's renderer in a process of its own; a query that
     * throws is an absent feature (A4-1 review: some constants of 1.18.0 throw when asked; these three never did).
     */
    private static boolean supported() {
        try {
            return WebViewFeature.isFeatureSupported(WebViewFeature.DOCUMENT_START_SCRIPT)
                    && WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)
                    && WebViewFeature.isFeatureSupported(WebViewFeature.MULTI_PROCESS)
                    && WebViewCompat.isMultiProcessEnabled();
        } catch (RuntimeException absent) {
            return false;
        }
    }

    /** A CONFIG was taken: the frame in its language, its toggle; the first one opens the first tab. */
    private void configured() {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        BrowserTexts now = link.texts();
        if (now.empty()) {
            return;
        }
        texts = now;
        if (!supported) {
            oldWebView();
            return;
        }
        // 2026-12-07 A4-11 (spec/15 §7.4, §18 111 (2)): no frame and no first tab before the wallet's first-run
        // notice was acknowledged (RelayFrame FLAG_NOTICE): nothing to press, no page. The wallet starts this
        // Activity only after the notice and sends the CONFIG that says so first; that CONFIG may come right after
        // this Activity was made, so it waits NOTICE_WAIT_MS for it (each CONFIG comes here again) and then closes —
        // a browser the system brings back from the recent apps, or any other start before the notice, shows nothing.
        // (Before this fix, the same day: finish() at once, which closed the browser the notice's own button opened
        // whenever :browser was already linked.)
        if (!opened && !link.noticed()) {
            if (!noticeWait) {
                noticeWait = true;
                main.postDelayed(noNotice, NOTICE_WAIT_MS);
            }
            return;
        }
        main.removeCallbacks(noNotice);
        if (address == null) {
            buildFrame();
        }
        label();
        // 2026-12-17: a CONFIG may bring new suggestions (none after a lock).
        suggest();
        for (BrowserTab tab : tabs.all()) {
            tab.toggleChanged();
        }
        if (!opened) {
            opened = true;
            String url = pendingUrl;
            pendingUrl = null;
            BrowserTab tab = addTab();
            if (tab == null) {
                finish();
                return;
            }
            if (url == null || !openSent(tab, url)) {
                editAddress();
            }
        }
        redraw();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        String url = intent.getStringExtra(EXTRA_URL);
        if (url != null && !opened && supported) {
            // 2026-12-07 A4-11: a browser still waiting for its first CONFIG (or the notice's) opens this address as
            // its first tab when it opens; before, the address was dropped.
            pendingUrl = url;
            return;
        }
        if (url == null || !opened || !supported) {
            return;
        }
        // 2026-12-07 A4-11 review: the address bar's own check first, before a tab is made for it.
        if (BrowserUrl.typed(url) == null) {
            showNote("REFUSED");
            return;
        }
        BrowserTab tab = addTab();
        if (tab != null) {
            openSent(tab, url);
        }
        redraw();
    }

    /**
     * Opens an address the wallet sent (an explorer link, a bookmark; {@link #EXTRA_URL}) in {@code tab} as a typed one
     * (2026-12-07 A4-11 review, spec/15 §7.1): {@link BrowserUrl#typed} (length, no whitespace, control or bidi
     * character, no user name, an ASCII host) and then the tab's {@link BrowserUrl#verdict}; false when either refuses.
     * Before, only the verdict ran on it.
     */
    private boolean openSent(BrowserTab tab, String url) {
        String typed = BrowserUrl.typed(url);
        if (typed == null) {
            showNote("REFUSED");
            return false;
        }
        return tab.openTyped(typed);
    }

    /** The "update WebView" screen (§7.4 '기능 확인'): no tab, no WebView. */
    private void oldWebView() {
        root.removeAllViews();
        int padding = dp(24);
        LinearLayout screen = new LinearLayout(this);
        screen.setOrientation(LinearLayout.VERTICAL);
        screen.setPadding(padding, padding, padding, padding);
        TextView title = text(texts.get("OLD_WEBVIEW_TITLE"), 22, INK);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        screen.addView(title);
        TextView body = text(texts.get("OLD_WEBVIEW_BODY"), 16, INK);
        body.setPadding(0, dp(16), 0, dp(16));
        screen.addView(body);
        Button close = button(texts.get("CLOSE"));
        close.setOnClickListener(view -> finish());
        screen.addView(close);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(screen);
        root.addView(scroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
    }

    private void buildFrame() {
        int padding = dp(8);
        LinearLayout frame = new LinearLayout(this);
        frame.setOrientation(LinearLayout.VERTICAL);
        frame.setBackgroundColor(FRAME);
        frame.setPadding(padding, padding, padding, padding / 2);
        address = text("", 16, INK);
        address.setSingleLine(false);
        address.setHorizontallyScrolling(false);
        address.setEllipsize(null);
        address.setTextDirection(View.TEXT_DIRECTION_LTR);
        address.setTextAlignment(View.TEXT_ALIGNMENT_VIEW_START);
        address.setPadding(padding, padding, padding, padding);
        address.setBackground(box(CARD, 0xFF9AA0A6));
        address.setOnClickListener(view -> editAddress());
        frame.addView(address);
        editRow = new LinearLayout(this);
        editRow.setOrientation(LinearLayout.HORIZONTAL);
        edit = new EditText(this);
        edit.setSingleLine(true);
        edit.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        edit.setImeOptions(EditorInfo.IME_ACTION_GO | EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        edit.setTextDirection(View.TEXT_DIRECTION_LTR);
        edit.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        // The keyboard's Go, or a hardware Enter: its down opens, and its up is taken too (left to the edit, the up
        // moved the focus to the next button, which took the next Enter).
        edit.setOnEditorActionListener((view, action, event) -> {
            boolean enter = action == EditorInfo.IME_NULL && event != null
                    && event.getKeyCode() == android.view.KeyEvent.KEYCODE_ENTER;
            if (enter) {
                if (event.getAction() == android.view.KeyEvent.ACTION_DOWN) {
                    go();
                }
                return true;
            }
            if (action == EditorInfo.IME_ACTION_GO) {
                go();
                return true;
            }
            return false;
        });
        // 2026-12-17 (spec/15 §7.1, §18 144): the suggestions follow what is typed.
        edit.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence text, int start, int count, int after) {}

            @Override
            public void onTextChanged(CharSequence text, int start, int before, int count) {}

            @Override
            public void afterTextChanged(Editable text) {
                suggest();
            }
        });
        editRow.addView(edit, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        go = button("");
        go.setOnClickListener(view -> go());
        editRow.addView(go);
        editRow.setVisibility(View.GONE);
        frame.addView(editRow);
        LinearLayout buttons = new LinearLayout(this);
        buttons.setOrientation(LinearLayout.HORIZONTAL);
        // 2026-12-16 (§7.1): seven equal text buttons used to wrap on a 360dp screen.
        // Keep the whole origin above them and the one new-tab action in the tab list.
        back = navButton(buttons, true);
        back.setOnClickListener(view -> back(false));
        forward = navButton(buttons, true);
        forward.setOnClickListener(view -> {
            BrowserTab tab = tabs.current();
            if (tab != null) {
                dismissOverlay();
                tab.forward();
            }
        });
        reload = navButton(buttons, true);
        reload.setOnClickListener(view -> {
            BrowserTab tab = tabs.current();
            if (tab != null) {
                dismissOverlay();
                tab.reload();
            }
        });
        tabList = navButton(buttons, false);
        tabList.setOnClickListener(view -> showTabList());
        bookmark = navButton(buttons, true);
        bookmark.setOnClickListener(view -> bookmark());
        // 2026-12-16 (§7.1): keep this Activity and its tabs in the same task.
        wallet = navButton(buttons, false);
        wallet.setOnClickListener(view -> startActivity(new Intent(this, MainActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_REORDER_TO_FRONT)));
        frame.addView(buttons);
        note = text("", 14, INK);
        note.setPadding(padding, padding / 2, padding, padding / 2);
        note.setVisibility(View.GONE);
        frame.addView(note);
        root.addView(frame, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        page = new FrameLayout(this);
        page.setBackgroundColor(CARD);
        root.addView(page, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
    }

    private Button navButton(LinearLayout row, boolean icon) {
        Button button = button("");
        button.setMaxLines(1);
        button.setAutoSizeTextTypeUniformWithConfiguration(11, icon ? 24 : 15, 1,
                android.util.TypedValue.COMPLEX_UNIT_SP);
        button.setMinWidth(0);
        button.setMinimumWidth(0);
        button.setMinHeight(dp(48));
        button.setPadding(dp(2), 0, dp(2), 0);
        // Four icons take 192dp. At 360dp the count and Wallet each have 76dp after frame padding.
        row.addView(button, new LinearLayout.LayoutParams(icon ? dp(48) : 0, dp(48), icon ? 0f : 1f));
        return button;
    }

    private void navIcon(Button button, String key) {
        button.setText(texts.get(key + "_ICON"));
        button.setContentDescription(texts.get(key));
        button.setTooltipText(texts.get(key));
    }

    /** The frame's texts in the language of the last CONFIG. */
    private void label() {
        edit.setHint(texts.get("ADDRESS_HINT"));
        go.setText(texts.get("GO"));
        navIcon(back, "BACK");
        navIcon(forward, "FORWARD");
        navIcon(reload, "RELOAD");
        tabList.setTooltipText(texts.get("TAB_LIST"));
        navIcon(bookmark, "BOOKMARK");
        wallet.setText(texts.get("WALLET"));
    }

    /**
     * The bookmark button (2026-12-07 A4-11, spec/15 §7.1): the current tab's committed https address goes to the wallet
     * (RelayFrame BOOKMARK), which keeps it in its locked data; {@code :browser} keeps nothing. The wallet's screen says
     * whether it was added.
     */
    private void bookmark() {
        BrowserTab tab = tabs.current();
        byte[] url = tab == null ? null : BrowserUrl.bookmark(tab.url());
        if (url == null) {
            showNote("BOOKMARK_NONE");
            return;
        }
        showNote(link.bookmark(url) ? "BOOKMARK_SENT" : "BOOKMARK_FAILED");
    }

    /** The address bar, the buttons' states and the tab count for the tab shown. */
    private void redraw() {
        if (address == null) {
            return;
        }
        BrowserTab tab = tabs.current();
        address.setText(addressLine(tab));
        updateBack();
        forward.setEnabled(tab != null && tab.canGoForward());
        reload.setEnabled(tab != null && tab.url() != null);
        // 2026-12-06 A4-8 review: the count over every browser Activity (the link's), as addTab enforces it; before,
        // this Activity's own, so a second Activity showed "4/8" and an enabled button while 8 were open.
        String count = Integer.toString(openTabs());
        String limit = Integer.toString(TabList.MAX);
        tabList.setText(texts.fill("TAB_COUNT", count, limit));
        tabList.setContentDescription(texts.fill("TABS", count, limit));
        bookmark.setEnabled(tab != null && BrowserUrl.bookmark(tab.url()) != null);
    }

    /** The tabs open in {@code :browser} (every Activity's; at least this one's). */
    private int openTabs() {
        return Math.max(tabs.size(), link.tabCount());
    }

    private boolean canAddTab() {
        return !tabs.full() && openTabs() < TabList.MAX;
    }

    /** The shown document's origin with its host in bold, or the browser's own words (never page text). */
    private CharSequence addressLine(BrowserTab tab) {
        String url = tab == null ? null : tab.url();
        if (url == null || url.isEmpty()) {
            return texts.get("EMPTY_TAB");
        }
        String origin = BrowserUrl.shown(url);
        if (origin == null) {
            return texts.get("NO_ORIGIN");
        }
        int[] host = BrowserUrl.hostSpan(origin);
        SpannableStringBuilder line = new SpannableStringBuilder(origin);
        line.setSpan(new ForegroundColorSpan(INK_SOFT), 0, host[0], Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        line.setSpan(new StyleSpan(Typeface.BOLD), host[0], host[1], Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        if (host[1] < origin.length()) {
            line.setSpan(new ForegroundColorSpan(INK_SOFT), host[1], origin.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        }
        return line;
    }

    /** The label of a tab in the tab list: its origin or the browser's own words. */
    private String tabLabel(BrowserTab tab) {
        String url = tab.url();
        if (url == null || url.isEmpty()) {
            return texts.get("EMPTY_TAB");
        }
        String origin = BrowserUrl.shown(url);
        return origin == null ? texts.get("NO_ORIGIN") : origin;
    }

    private void editAddress() {
        if (edit == null) {
            return;
        }
        dismissOverlay();
        BrowserTab tab = tabs.current();
        // 2026-12-06 A4-8 review: the shown origin only, as the address line (before, the committed document's whole
        // URL, whose path, query and fragment the page chooses, in the frame's place).
        String origin = tab == null ? null : BrowserUrl.shown(tab.url());
        edit.setText(origin == null ? "" : origin);
        address.setVisibility(View.GONE);
        editRow.setVisibility(View.VISIBLE);
        updateBack();
        edit.requestFocus();
        edit.selectAll();
        suggest();
        android.view.inputmethod.InputMethodManager keyboard = getSystemService(
                android.view.inputmethod.InputMethodManager.class);
        if (keyboard != null) {
            keyboard.showSoftInput(edit, 0);
        }
    }

    // 2026-12-15: the toolbar can dismiss a layer or navigate, never close a tab.
    private void updateBack() {
        BrowserTab tab = tabs.current();
        back.setEnabled(overlay != null || editing() || (tab != null && tab.canGoBack()));
    }

    private boolean editing() {
        return editRow != null && editRow.getVisibility() == View.VISIBLE;
    }

    private void stopEditing() {
        if (!editing()) {
            return;
        }
        android.view.inputmethod.InputMethodManager keyboard = getSystemService(
                android.view.inputmethod.InputMethodManager.class);
        if (keyboard != null) {
            keyboard.hideSoftInputFromWindow(edit.getWindowToken(), 0);
        }
        edit.setText("");
        hideSuggestions();
        editRow.setVisibility(View.GONE);
        address.setVisibility(View.VISIBLE);
        updateBack();
    }

    /**
     * The suggestions for what the address edit holds (2026-12-17, spec/15 §7.1, §18 144), floating under the address
     * bar over the page; none while the edit is closed or nothing matches. Every row is the address itself (its
     * accessibility name too); a bookmark's has the bookmark sign, a visited site's its {@code ✕}.
     */
    private void suggest() {
        if (page == null || edit == null) {
            return;
        }
        List<BrowserSuggest.Entry> rows = editing() ? link.suggestions().match(edit.getText().toString()) : null;
        if (rows == null || rows.isEmpty() || texts.empty()) {
            hideSuggestions();
            return;
        }
        if (suggestBox == null) {
            suggestRows = new LinearLayout(this);
            suggestRows.setOrientation(LinearLayout.VERTICAL);
            suggestRows.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
            suggestBox = new ScrollView(this);
            suggestBox.setBackground(box(CARD, INK_SOFT));
            suggestBox.setElevation(dp(6));
            suggestBox.addView(suggestRows);
        }
        suggestRows.removeAllViews();
        for (BrowserSuggest.Entry entry : rows) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setMinimumHeight(dp(48));
            if (!entry.history) {
                TextView mark = text(texts.get("BOOKMARK_ICON"), 16, INK_SOFT);
                mark.setContentDescription(texts.get("BOOKMARK"));
                mark.setPadding(dp(12), 0, 0, 0);
                row.addView(mark);
            }
            TextView label = text(entry.text, 15, INK);
            label.setTextDirection(View.TEXT_DIRECTION_LTR);
            label.setMinHeight(dp(48));
            label.setGravity(Gravity.CENTER_VERTICAL);
            label.setPadding(dp(12), dp(4), dp(8), dp(4));
            label.setContentDescription(entry.text);
            label.setOnClickListener(view -> openSuggested(entry.text));
            row.addView(label, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            if (entry.history) {
                Button remove = button(texts.get("HISTORY_REMOVE_ICON"));
                remove.setMinWidth(0);
                remove.setMinimumWidth(0);
                remove.setPadding(0, 0, 0, 0);
                String name = texts.fill("HISTORY_REMOVE", entry.text);
                remove.setContentDescription(name);
                remove.setTooltipText(name);
                remove.setOnClickListener(view -> forgetSuggested(entry.text));
                row.addView(remove, new LinearLayout.LayoutParams(dp(48), dp(48)));
            }
            suggestRows.addView(row);
        }
        if (suggestBox.getParent() == null) {
            FrameLayout.LayoutParams place = new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.TOP);
            int margin = dp(4);
            place.setMargins(margin, 0, margin, margin);
            page.addView(suggestBox, place);
        } else {
            suggestBox.bringToFront();
        }
    }

    private void hideSuggestions() {
        if (suggestBox != null && suggestBox.getParent() != null) {
            page.removeView(suggestBox);
        }
    }

    /** A suggestion chosen: opened as a typed address ({@link #go}'s checks). */
    private void openSuggested(String text) {
        edit.setText(text);
        edit.setSelection(edit.length());
        go();
    }

    /** A visited site's {@code ✕}: sent to the wallet, its row gone at once (the next CONFIG says what was kept). */
    private void forgetSuggested(String origin) {
        byte[] bytes = BrowserSuggest.originBytes(origin);
        if (bytes == null || !link.forget(bytes)) {
            showNote("HISTORY_FORGET_FAILED");
            return;
        }
        link.forgotten(origin);
        // A visit of this origin may be sent again.
        visitSent.values().removeIf(origin::equals);
        suggest();
    }

    private void go() {
        // One Enter, one go: with the system keyboard shown, a hardware Enter reached the edit both as the key and as
        // the keyboard's Go (seen on API 37), which opened the address twice.
        long now = android.os.SystemClock.uptimeMillis();
        if (now - lastGo < GO_REPEAT_MS) {
            return;
        }
        lastGo = now;
        String url = BrowserUrl.typed(edit.getText().toString());
        if (url == null) {
            showNote("REFUSED");
            return;
        }
        BrowserTab tab = tabs.current();
        if (tab == null) {
            tab = addTab();
            if (tab == null) {
                return;
            }
        }
        if (tab.openTyped(url)) {
            stopEditing();
        }
        redraw();
    }

    /** A new tab shown, or null (8 tabs open: noted). */
    private BrowserTab addTab() {
        if (!canAddTab()) {
            tabsRefused++;
            showNote("TABS_FULL");
            return null;
        }
        BrowserTab tab = BrowserTab.open(this, this);
        if (tab == null) {
            tabsRefused++;
            showNote("TABS_FULL");
            return null;
        }
        BrowserTab before = tabs.current();
        tabs.add(tab);
        show(before, tab);
        return tab;
    }

    /** Shows {@code tab} in the page area in place of {@code before}. */
    private void show(BrowserTab before, BrowserTab tab) {
        if (before == tab && page.indexOfChild(tab.view()) >= 0) {
            // The same tab stays (another one closed): the count and the buttons still change.
            redraw();
            return;
        }
        dismissOverlay();
        stopEditing();
        if (before != null) {
            before.pause();
            if (before.view() != null) {
                page.removeView(before.view());
            }
        }
        if (tab != null && tab.view() != null) {
            if (tab.view().getParent() instanceof ViewGroup) {
                ((ViewGroup) tab.view().getParent()).removeView(tab.view());
            }
            page.addView(tab.view(), 0, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.MATCH_PARENT));
            tab.resume();
        }
        redraw();
    }

    private void select(BrowserTab tab) {
        BrowserTab before = tabs.current();
        if (tabs.select(tab)) {
            show(before, tab);
        }
    }

    private void closeTab(BrowserTab tab) {
        if (dialogTab == tab) {
            dismissOverlay();
        }
        BrowserTab before = tabs.current();
        if (tab.view() != null) {
            page.removeView(tab.view());
        }
        forgetVisits(tab);
        BrowserTab next = tabs.remove(tab);
        tab.close();
        if (next == null) {
            finish();
            return;
        }
        show(before == tab ? null : before, next);
    }

    /**
     * The tab list over the page; pressed again, it closes. Over a page dialog or the download question it replaces
     * them (cancelled), so a page that asks again and again never keeps the user from closing its tab.
     */
    private void showTabList() {
        if (overlay != null && tabListShown) {
            dismissOverlay();
            return;
        }
        dismissOverlay();
        stopEditing();
        LinearLayout card = card();
        TextView title = text(texts.get("TAB_LIST"), 18, INK);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        card.addView(title);
        for (BrowserTab tab : tabs.all()) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            TextView label = text(tabLabel(tab), 15, INK);
            label.setTextDirection(View.TEXT_DIRECTION_LTR);
            if (tab == tabs.current()) {
                label.setTypeface(Typeface.DEFAULT_BOLD);
            }
            label.setPadding(0, dp(10), dp(8), dp(10));
            label.setOnClickListener(view -> select(tab));
            row.addView(label, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            Button close = button(texts.get("CLOSE_TAB"));
            close.setOnClickListener(view -> {
                dismissOverlay();
                closeTab(tab);
                if (!isFinishing()) {
                    showTabList();
                }
            });
            row.addView(close);
            card.addView(row);
        }
        Button add = button(texts.get("NEW_TAB"));
        add.setEnabled(canAddTab());
        add.setOnClickListener(view -> {
            dismissOverlay();
            if (addTab() != null) {
                editAddress();
            }
            redraw();
        });
        card.addView(add);
        showOverlay(card);
        tabListShown = true;
    }

    @Override
    public boolean dialog(BrowserTab tab, int kind, String at, String message, String value, JsResult result) {
        if (tab != tabs.current() || overlay != null || isFinishing() || texts.empty()) {
            dialogsCancelled++;
            return false;
        }
        stopEditing();
        LinearLayout card = card();
        if (kind == BrowserTab.LEAVE) {
            TextView title = text(texts.get("LEAVE_TITLE"), 18, INK);
            title.setTypeface(Typeface.DEFAULT_BOLD);
            card.addView(title);
        }
        // 2026-12-06 A4-8 review: a leave question names the page being left, the tab's committed document. WebView's
        // url for onJsBeforeUnload is the visible one — for a typed address, the pending address (seen on sp37: the
        // question said the typed origin's page asked); alert, confirm and prompt get the asking frame's own URL.
        String origin = BrowserUrl.shown(kind == BrowserTab.LEAVE ? tab.url() : at);
        TextView from = text(texts.fill("DIALOG_FROM", origin == null ? texts.get("NO_ORIGIN") : origin), 15, INK);
        from.setTypeface(Typeface.DEFAULT_BOLD);
        from.setTextDirection(View.TEXT_DIRECTION_LTR);
        card.addView(from);
        TextView warning = text(texts.get("DIALOG_NOTE"), 13, INK_SOFT);
        warning.setPadding(0, dp(4), 0, dp(8));
        card.addView(warning);
        if (kind != BrowserTab.LEAVE) {
            TextView body = text(BrowserTexts.clean(message, DIALOG_TEXT_MAX, true), 15, INK);
            body.setTextDirection(View.TEXT_DIRECTION_LTR);
            body.setBackground(box(FRAME, FRAME));
            body.setPadding(dp(8), dp(8), dp(8), dp(8));
            body.setMaxLines(10);
            body.setVerticalScrollBarEnabled(true);
            body.setMovementMethod(new android.text.method.ScrollingMovementMethod());
            card.addView(body);
        }
        EditText input = null;
        if (kind == BrowserTab.PROMPT) {
            input = new EditText(this);
            input.setSingleLine(true);
            input.setInputType(InputType.TYPE_CLASS_TEXT);
            input.setImeOptions(EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
            input.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
            input.setText(BrowserTexts.clean(value, PROMPT_VALUE_MAX, false));
            card.addView(input);
        }
        LinearLayout buttons = new LinearLayout(this);
        buttons.setOrientation(LinearLayout.HORIZONTAL);
        buttons.setGravity(Gravity.END);
        EditText typed = input;
        if (kind == BrowserTab.CONFIRM || kind == BrowserTab.PROMPT) {
            Button cancel = button(texts.get("CANCEL"));
            cancel.setOnClickListener(view -> answerDialog(false, null));
            buttons.addView(cancel);
        }
        if (kind == BrowserTab.LEAVE) {
            Button stay = button(texts.get("STAY"));
            stay.setOnClickListener(view -> answerDialog(false, null));
            buttons.addView(stay);
            Button leave = button(texts.get("LEAVE"));
            leave.setOnClickListener(view -> answerDialog(true, null));
            buttons.addView(leave);
        } else {
            Button ok = button(texts.get("OK"));
            ok.setOnClickListener(view -> answerDialog(true, typed == null ? null : typed.getText().toString()));
            buttons.addView(ok);
        }
        card.addView(buttons);
        dialogResult = result;
        dialogKind = kind;
        dialogTab = tab;
        dialogsShown++;
        showOverlay(card);
        return true;
    }

    private void answerDialog(boolean confirm, String typed) {
        JsResult result = dialogResult;
        dialogResult = null;
        dialogTab = null;
        if (result != null) {
            if (confirm && dialogKind == BrowserTab.PROMPT && result instanceof JsPromptResult) {
                ((JsPromptResult) result).confirm(typed == null ? "" : typed);
            } else if (confirm) {
                result.confirm();
            } else {
                result.cancel();
            }
        }
        removeOverlay();
        // 2026-12-06 A4-8 review: a leave question answered "stay" ends a load that never commits; the frame is drawn
        // again from the committed document.
        redraw();
    }

    @Override
    public void download(BrowserTab tab, String url, String userAgent, String disposition, String mime, long length) {
        // 2026-12-06 A4-8 review: a load that turned out to be a download never commits; the frame is drawn again from
        // the committed document (a typed address that downloads leaves the old page's origin in the address line).
        redraw();
        if (downloading || overlay != null || tab != tabs.current()) {
            showNote("DOWNLOAD_BUSY");
            return;
        }
        if (!BrowserUrl.download(url, length)) {
            downloadsRefused++;
            showNote("DOWNLOAD_REFUSED");
            return;
        }
        stopEditing();
        String name = BrowserTexts.fileName(URLUtil.guessFileName(url, disposition, null), "download");
        LinearLayout card = card();
        TextView title = text(texts.get("DOWNLOAD_TITLE"), 18, INK);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        card.addView(title);
        // 2026-12-06 A4-8 review: the page the tab shows and the file's address, each with its own line; before, the
        // file's origin alone under "offered by", so a page could offer a file from a trusted-looking host unnamed.
        String[] origins = BrowserUrl.downloadOrigins(tab.url(), url);
        String noOrigin = texts.get("NO_ORIGIN");
        TextView from = text(texts.fill("DOWNLOAD_FROM", origins[0] == null ? noOrigin : origins[0]), 15, INK);
        from.setTextDirection(View.TEXT_DIRECTION_LTR);
        card.addView(from);
        TextView file = text(texts.fill("DOWNLOAD_FILE", origins[1] == null ? noOrigin : origins[1]), 15, INK);
        file.setTextDirection(View.TEXT_DIRECTION_LTR);
        card.addView(file);
        String pageOrigin = origins[0];
        card.addView(text(texts.fill("DOWNLOAD_NAME", name), 15, INK));
        card.addView(text(length >= 0 ? texts.fill("DOWNLOAD_SIZE", Long.toString(length))
                : texts.get("DOWNLOAD_SIZE_UNKNOWN"), 15, INK));
        TextView warning = text(texts.get("DOWNLOAD_NOTE"), 13, INK_SOFT);
        warning.setPadding(0, dp(8), 0, dp(8));
        card.addView(warning);
        LinearLayout buttons = new LinearLayout(this);
        buttons.setOrientation(LinearLayout.HORIZONTAL);
        buttons.setGravity(Gravity.END);
        Button cancel = button(texts.get("CANCEL"));
        cancel.setOnClickListener(view -> dismissOverlay());
        buttons.addView(cancel);
        Button save = button(texts.get("DOWNLOAD_SAVE"));
        save.setOnClickListener(view -> save(url, pageOrigin, userAgent, name));
        buttons.addView(save);
        card.addView(buttons);
        downloadsAsked++;
        showOverlay(card);
    }

    /** The system's save dialog: the user picks the place; the type is never the page's (no APK, no viewer). */
    private void save(String url, String pageOrigin, String userAgent, String name) {
        removeOverlay();
        Intent pick = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        pick.addCategory(Intent.CATEGORY_OPENABLE);
        pick.setType("application/octet-stream");
        pick.putExtra(Intent.EXTRA_TITLE, name);
        try {
            startActivityForResult(pick, REQUEST_SAVE);
            downloadUrl = url;
            downloadPage = pageOrigin;
            downloadAgent = userAgent;
        } catch (ActivityNotFoundException none) {
            downloadsFailed++;
            showNote("DOWNLOAD_FAILED");
        }
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request != REQUEST_SAVE) {
            return;
        }
        String url = downloadUrl;
        String page = downloadPage;
        String agent = downloadAgent;
        downloadUrl = null;
        downloadPage = null;
        downloadAgent = null;
        Uri target = data == null ? null : data.getData();
        if (result != RESULT_OK || target == null || url == null || downloading) {
            return;
        }
        downloading = true;
        showNote("DOWNLOAD_BUSY");
        new BrowserDownload(getContentResolver(), url, page, agent, target, ok -> {
            downloading = false;
            if (ok) {
                downloadsDone++;
            } else {
                downloadsFailed++;
            }
            if (!isDestroyed()) {
                showNote(ok ? "DOWNLOAD_DONE" : "DOWNLOAD_FAILED");
            }
        }).start();
    }

    private LinearLayout card() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        int padding = dp(16);
        card.setPadding(padding, padding, padding, padding);
        card.setBackground(box(CARD, INK));
        card.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        return card;
    }

    /** Covers the page area (never the frame above it) with {@code card} on a shade that takes every touch. */
    private void showOverlay(View card) {
        removeOverlay();
        FrameLayout shade = new FrameLayout(this);
        shade.setBackgroundColor(SHADE);
        shade.setClickable(true);
        shade.setFocusable(true);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(card);
        FrameLayout.LayoutParams place = new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.TOP);
        int margin = dp(12);
        place.setMargins(margin, margin, margin, margin);
        shade.addView(scroll, place);
        page.addView(shade, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        overlay = shade;
        updateBack();
    }

    private void removeOverlay() {
        if (overlay != null) {
            page.removeView(overlay);
            overlay = null;
            updateBack();
        }
        tabListShown = false;
    }

    /** Closes what covers the page; a page dialog's answer is cancel (a leave question: stay). */
    private void dismissOverlay() {
        if (dialogResult != null) {
            answerDialog(false, null);
            return;
        }
        removeOverlay();
    }

    private void hideNote() {
        if (note != null) {
            note.setVisibility(View.GONE);
        }
    }

    /** Shows the browser's own note {@code name} (a catalogue name, never page text) for {@link #NOTE_MS}. */
    private void showNote(String name) {
        String text = texts.get(name);
        if (note == null || text.isEmpty()) {
            return;
        }
        lastNote = name;
        notes++;
        note.setText(text);
        note.setVisibility(View.VISIBLE);
        main.removeCallbacks(hideNote);
        main.postDelayed(hideNote, NOTE_MS);
    }

    // BrowserTab.Host

    @Override
    public BrowserLink link() {
        return link;
    }

    @Override
    public String bridge() {
        String modes = link.modes();
        if (bridge == null || !modes.equals(bridgeModes)) {
            bridge = readBridge(modes);
            bridgeModes = modes;
        }
        return bridge;
    }

    private String readBridge(String modes) {
        try (InputStream in = getAssets().open(BRIDGE_ASSET)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[16 * 1024];
            int n;
            while ((n = in.read(buffer)) > 0) {
                if (out.size() + n > BRIDGE_MAX) {
                    return null;
                }
                out.write(buffer, 0, n);
            }
            String script = out.toString(StandardCharsets.UTF_8.name());
            return script.contains(MODES_TOKEN) ? script.replace(MODES_TOKEN, modes) : null;
        } catch (IOException missing) {
            return null;
        }
    }

    @Override
    public boolean debuggable() {
        return debuggable;
    }

    @Override
    public void changed(BrowserTab tab) {
        if (tab == tabs.current()) {
            redraw();
        }
    }

    /**
     * A tab committed a document (2026-12-17, spec/15 §7.1, §18 144): its https origin goes to the wallet's visited
     * sites once it stayed {@link BrowserSuggest#VISIT_SETTLE_MS} and was not the last one this tab sent.
     */
    @Override
    public void visited(BrowserTab tab) {
        Runnable waiting = visitWait.remove(tab);
        if (waiting != null) {
            main.removeCallbacks(waiting);
        }
        String origin = BrowserSuggest.visitOrigin(tab.url());
        if (origin == null || origin.equals(visitSent.get(tab))) {
            return;
        }
        Runnable send = () -> {
            visitWait.remove(tab);
            if (tab.closed() || isDestroyed() || !origin.equals(BrowserSuggest.visitOrigin(tab.url()))) {
                return;
            }
            byte[] bytes = BrowserSuggest.originBytes(origin);
            if (bytes != null && link.visit(bytes)) {
                visitSent.put(tab, origin);
                visitsSent++;
            }
        };
        visitWait.put(tab, send);
        main.postDelayed(send, BrowserSuggest.VISIT_SETTLE_MS);
    }

    private void forgetVisits(BrowserTab tab) {
        Runnable waiting = visitWait.remove(tab);
        if (waiting != null) {
            main.removeCallbacks(waiting);
        }
        visitSent.remove(tab);
    }

    @Override
    public void remade(BrowserTab tab) {
        if (tab != tabs.current()) {
            return;
        }
        if (dialogTab == tab) {
            dismissOverlay();
        }
        for (int index = page.getChildCount() - 1; index >= 0; index--) {
            if (page.getChildAt(index) instanceof WebView) {
                page.removeViewAt(index);
            }
        }
        if (tab.view() != null) {
            page.addView(tab.view(), 0, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.MATCH_PARENT));
        }
        redraw();
    }

    @Override
    public void refused(BrowserTab tab, int verdict) {
        showNote(verdict == BrowserUrl.REFUSED_LOCALHOST ? "REFUSED_LOCALHOST" : "REFUSED");
        changed(tab);
    }

    /**
     * A page's tapped {@code wc:} link (2026-12-11 A7-3, spec/15 §12.2 ③): sent to the wallet over the relay link
     * ({@link RelayFrame#WC_LINK}), which only prefills its WalletConnect panel; the note says to check it on the wallet's
     * screen and press {@code 연결} there. The browser stays in front (2026-12-11 A7-3 lab: a start of the main screen from
     * here only brought the browser's own task back). Only the shown tab's.
     */
    @Override
    public void pairing(BrowserTab tab, String link) {
        if (tab != tabs.current() || !PairLink.shape(link)) {
            showNote("REFUSED");
            return;
        }
        byte[] ascii = link.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        boolean sent = this.link.pairing(ascii);
        ClipText.wipe(ascii);
        showNote(sent ? "WC_SENT" : "WC_FAILED");
    }

    @Override
    public BrowserTab window(BrowserTab opener) {
        if (opener != tabs.current()) {
            return null;
        }
        return addTab();
    }

    @Override
    public void closeWindow(BrowserTab tab) {
        if (!tab.closed()) {
            closeTab(tab);
        }
    }

    private void back(boolean system) {
        if (overlay != null) {
            dismissOverlay();
            return;
        }
        if (editing()) {
            stopEditing();
            return;
        }
        BrowserTab tab = tabs.current();
        if (tab != null && tab.canGoBack()) {
            tab.back();
            return;
        }
        if (!system) {
            updateBack();
            return;
        }
        if (tab != null && tabs.size() > 1) {
            closeTab(tab);
            return;
        }
        finish();
    }

    @Override
    public void onBackPressed() {
        back(true);
    }

    @Override
    protected void onStart() {
        super.onStart();
        if (link != null) {
            link.started();
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        BrowserTab tab = tabs.current();
        if (tab != null) {
            tab.resume();
        }
    }

    @Override
    protected void onPause() {
        BrowserTab tab = tabs.current();
        if (tab != null) {
            tab.pause();
        }
        super.onPause();
    }

    @Override
    protected void onStop() {
        if (link != null) {
            link.stopped();
        }
        super.onStop();
    }

    @Override
    protected void onDestroy() {
        main.removeCallbacks(hideNote);
        main.removeCallbacks(noNotice);
        if (dialogResult != null) {
            JsResult result = dialogResult;
            dialogResult = null;
            result.cancel();
        }
        if (link != null) {
            link.unlisten(configured);
        }
        for (Runnable waiting : visitWait.values()) {
            main.removeCallbacks(waiting);
        }
        visitWait.clear();
        visitSent.clear();
        for (BrowserTab tab : tabs.all()) {
            tabs.remove(tab);
            tab.close();
        }
        super.onDestroy();
    }

    @Override
    public void onConfigurationChanged(Configuration config) {
        super.onConfigurationChanged(config);
    }

    @Override
    public void dump(String prefix, FileDescriptor fd, PrintWriter writer, String[] args) {
        if (!debuggable) {
            return;
        }
        BrowserTab current = tabs.current();
        writer.println("browser tabs=" + tabs.size() + " current=" + (current == null ? 0 : tabs.all().indexOf(current) + 1)
                + " supported=" + supported + " configured=" + (texts != BrowserTexts.NONE) + " overlay="
                + (overlay != null) + " dialog=" + (dialogResult != null ? dialogKind : -1) + " editing=" + editing()
                + " note=" + (note != null && note.getVisibility() == View.VISIBLE));
        writer.println("browser dialogs shown=" + dialogsShown + " cancelled=" + dialogsCancelled + " downloads asked="
                + downloadsAsked + " refused=" + downloadsRefused + " done=" + downloadsDone + " failed=" + downloadsFailed
                + " busy=" + downloading + " tabs_refused=" + tabsRefused + " notes=" + notes + " last_note=" + lastNote
                + " visits_sent=" + visitsSent + " suggestions=" + (link == null ? 0 : link.suggestions().all().size()));
        for (BrowserTab tab : tabs.all()) {
            tab.dump(writer);
        }
        if (link != null) {
            link.dump(writer);
        }
    }

    private TextView text(String value, int size, int color) {
        TextView view = new TextView(this);
        view.setText(value);
        view.setTextSize(size);
        view.setTextColor(color);
        return view;
    }

    private Button button(String label) {
        Button button = new Button(this);
        button.setText(label);
        button.setAllCaps(false);
        return button;
    }

    private GradientDrawable box(int fill, int stroke) {
        GradientDrawable box = new GradientDrawable();
        box.setColor(fill);
        box.setStroke(dp(1), stroke);
        box.setCornerRadius(dp(6));
        return box;
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }
}
