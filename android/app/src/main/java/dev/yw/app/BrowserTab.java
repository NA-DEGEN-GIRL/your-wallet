package dev.yw.app;

import android.content.Context;
import android.graphics.Bitmap;
import android.net.Uri;
import android.net.http.SslError;
import android.os.Message;
import android.os.SystemClock;
import android.view.View;
import android.webkit.ConsoleMessage;
import android.webkit.GeolocationPermissions;
import android.webkit.JsPromptResult;
import android.webkit.JsResult;
import android.webkit.PermissionRequest;
import android.webkit.RenderProcessGoneDetail;
import android.webkit.SslErrorHandler;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import androidx.webkit.JavaScriptReplyProxy;
import androidx.webkit.WebMessageCompat;
import androidx.webkit.WebViewCompat;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Set;
import java.util.zip.CRC32;

/**
 * One in-app browser tab: its WebView, the relay of its page messages and its document generations (spec/15 §7.1-§7.6;
 * 2026-12-05 A4-8, before A4-8 the body of {@link BrowserActivity}, A4-6, §18 103). The Activity draws the frame around
 * it (address bar, buttons, tab list, page dialogs, the download question) through {@link Host}.
 *
 * <p>The WebView gets, before its first load and once (A4-1 decision (1)), the page bridge as a document-start script
 * and the listener {@code __yourWalletAndroid}, both for every origin ({@code "*"}); a new window's WebView gets them in
 * {@code onCreateWindow} before it is handed over. A page message is first dropped, with no answer of any kind, unless
 * it comes from the top frame, its WebView sourceOrigin passes {@link OriginRule} (with the localhost toggle and the
 * loopback origin the app opened in this tab), it is a string, and its document's generation is open
 * ({@link DocGenerations}); then a message larger than {@link RelayFrame#MESSAGE_MAX} bytes is answered in place with
 * -32600 (§7.6) and not relayed; a text that is not valid UTF-16 is dropped; a message past the tab's {@link PageRate}
 * is dropped; every other one goes to the main process as a MESSAGE with its tab, generation and sourceOrigin.
 *
 * <p>Navigation (2026-12-05 A4-8, {@link BrowserUrl}): a top-level navigation that is not https (or loopback http with
 * the toggle on, or {@code about:blank}) is cancelled in {@code shouldOverrideUrlLoading}, and again in
 * {@code onPageStarted} (a navigation that did not ask: the page is replaced by {@code about:blank}). Settings: JavaScript
 * and DOM storage on; file and content access, file URLs' cross access, geolocation off; mixed content never; windows
 * only by a user gesture and only as a new tab; WebView debugging only in a debuggable build. Permissions, geolocation,
 * file choosers and fullscreen are refused; {@code alert}, {@code confirm}, {@code prompt} and {@code beforeunload} go to
 * the Activity, which draws them inside the page area with the origin; a download goes to the Activity, which asks.
 */
final class BrowserTab implements BrowserLink.Tab {
    /** The Activity around the tab. */
    interface Host {
        BrowserLink link();

        /** The page bridge with the modes of the last CONFIG, or null (no tab then). */
        String bridge();

        boolean debuggable();

        /** The tab's address, history or loading changed. */
        void changed(BrowserTab tab);

        /**
         * The tab committed a top-level document ({@link #url} changed; 2026-12-17, spec/15 §7.1, §18 144): its https
         * origin may go to the wallet's visited sites.
         */
        void visited(BrowserTab tab);

        /** The tab's WebView was made again (its renderer ended). */
        void remade(BrowserTab tab);

        /** A navigation was refused ({@link BrowserUrl#verdict}). */
        void refused(BrowserTab tab, int verdict);

        /**
         * The page followed a {@code wc:} link after a tap (2026-12-11 A7-3, spec/15 §12.2 ③): the navigation was
         * cancelled; the link goes to the wallet, which only prefills its WalletConnect panel.
         */
        void pairing(BrowserTab tab, String link);

        /** A new window: a new tab with its WebView made, or null (8 tabs). */
        BrowserTab window(BrowserTab opener);

        /** The page closed its window. */
        void closeWindow(BrowserTab tab);

        /**
         * A page dialog: {@code kind} is {@link #ALERT}, {@link #CONFIRM}, {@link #PROMPT} or {@link #LEAVE}; false when
         * it cannot be shown now (the result is then cancelled here).
         */
        boolean dialog(BrowserTab tab, int kind, String at, String message, String value, JsResult result);

        void download(BrowserTab tab, String url, String userAgent, String disposition, String mime, long length);
    }

    static final int ALERT = 0;
    static final int CONFIRM = 1;
    static final int PROMPT = 2;
    static final int LEAVE = 3;

    /** The listener object's name in the page (bridge.js {@code LISTENER_NAME}). */
    static final String LISTENER = "__yourWalletAndroid";
    /** A text this many UTF-16 units long is too large to read even for the in-place answer: dropped. */
    private static final int SCAN_MAX = 16 * RelayFrame.MESSAGE_MAX;
    private static final Set<String> EVERY_ORIGIN = Collections.singleton("*");

    private final Context context;
    private final Host host;
    private final BrowserLink link;
    /** The link's id of the tab (0 before it is open). */
    private int id;
    private WebView web;
    /** The loopback origin the app opened in this tab (A4-1 review), or null. */
    private String openedLoopback;
    /**
     * The URL of the last document that committed in this tab's main frame (2026-12-06 A4-8 review: what the address
     * line, the tab list and the download question show), or null before the first. Never {@code WebView.getUrl()},
     * which is Chromium's visible URL: for a load the browser started it is the pending one, before it commits and
     * even when it never does (a page's {@code beforeunload} answered "stay", a download, a 204, a refused redirect).
     */
    private String committed;
    private final DocGenerations gens = new DocGenerations();
    private final PageRate rate = new PageRate();
    private JavaScriptReplyProxy proxy;
    private String port;
    private boolean closed;
    // Counters for a debuggable build's dump (never an origin or a text).
    private int relayed;
    private int dropped;
    private int tooLarge;
    private int rateLimited;
    private int answered;
    private int portsClosed;
    private int renderersGone;
    private int refusedNavigations;
    private int lastLength = -1;
    private long lastCrc;

    private BrowserTab(Context context, Host host) {
        this.context = context;
        this.host = host;
        this.link = host.link();
    }

    /** A new tab with its WebView made, or null (the link refused a tab, or the WebView could not be made). */
    static BrowserTab open(Context context, Host host) {
        BrowserTab tab = new BrowserTab(context, host);
        tab.id = host.link().open(tab);
        if (tab.id == 0) {
            return null;
        }
        if (!tab.make()) {
            tab.close();
            return null;
        }
        return tab;
    }

    WebView view() {
        return web;
    }

    private boolean make() {
        String bridge = host.bridge();
        if (bridge == null) {
            return false;
        }
        WebView.setWebContentsDebuggingEnabled(host.debuggable());
        WebView view = new WebView(context);
        WebSettings settings = view.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        disallowFileUrls(settings);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        settings.setGeolocationEnabled(false);
        settings.setJavaScriptCanOpenWindowsAutomatically(false);
        // 2026-12-05 A4-8 (§7.3): window.open is a new tab (onCreateWindow); before, no windows (A4-6).
        settings.setSupportMultipleWindows(true);
        settings.setMediaPlaybackRequiresUserGesture(true);
        // 2026-12-06 A4-8b (§7.3): Safe Browsing as the settings say (on by default; the CONFIG decides).
        settings.setSafeBrowsingEnabled(link.safeBrowsing());
        view.setWebViewClient(new Client());
        view.setWebChromeClient(new Chrome());
        view.setDownloadListener(this::download);
        // A4-1 decision (1): both before the first load, once per WebView, for every origin.
        WebViewCompat.addDocumentStartJavaScript(view, bridge, EVERY_ORIGIN);
        WebViewCompat.addWebMessageListener(view, LISTENER, EVERY_ORIGIN, this::onPage);
        view.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        web = view;
        return true;
    }

    @SuppressWarnings("deprecation")
    private static void disallowFileUrls(WebSettings settings) {
        settings.setAllowFileAccessFromFileURLs(false);
        settings.setAllowUniversalAccessFromFileURLs(false);
    }

    /**
     * Opens {@code url}, which the app itself chose (the address bar, the Activity's start): the loopback origin this
     * tab may be answered on is that URL's (or none); false when the verdict refuses it (told to the Activity).
     */
    boolean openTyped(String url) {
        int verdict = BrowserUrl.verdict(url, link.localhost());
        if (verdict != BrowserUrl.OPEN) {
            refusedNavigations++;
            host.refused(this, verdict);
            return false;
        }
        if (web == null) {
            return false;
        }
        openedLoopback = OriginRule.openedLoopback(url);
        web.loadUrl(url);
        return true;
    }

    /** The localhost toggle went off: the loopback origin is forgotten and a loopback page leaves (§7.2 A4-1 review). */
    void toggleChanged() {
        // 2026-12-06 A4-8b (§7.3): Safe Browsing follows the setting in every open tab at once.
        if (web != null) {
            web.getSettings().setSafeBrowsingEnabled(link.safeBrowsing());
        }
        if (link.localhost()) {
            return;
        }
        openedLoopback = null;
        // 2026-12-06 A4-8 review: the committed document and the pending one (either may be the loopback page).
        if (web != null && (BrowserUrl.verdict(committed, false) == BrowserUrl.REFUSED_LOCALHOST
                || BrowserUrl.verdict(web.getUrl(), false) == BrowserUrl.REFUSED_LOCALHOST)) {
            web.stopLoading();
            web.loadUrl(BrowserUrl.BLANK_URL);
            host.refused(this, BrowserUrl.REFUSED_LOCALHOST);
        }
    }

    /**
     * The URL of the committed document ({@link #committed}), or null: the source of the address line, the tab list and
     * the download question (2026-12-06 A4-8 review; before, {@code WebView.getUrl()}, which showed a typed address
     * before it committed and kept it over the old page when it never did).
     */
    String url() {
        return web == null ? null : committed;
    }

    /** A new window's tab shows the opener's empty document: "no origin" until its first commit. */
    private void windowOpened() {
        committed = BrowserUrl.BLANK_URL;
    }

    boolean canGoBack() {
        return web != null && web.canGoBack();
    }

    boolean canGoForward() {
        return web != null && web.canGoForward();
    }

    void back() {
        if (canGoBack()) {
            web.goBack();
        }
    }

    void forward() {
        if (canGoForward()) {
            web.goForward();
        }
    }

    void reload() {
        if (web != null && committed != null) {
            web.reload();
        }
    }

    void pause() {
        if (web != null) {
            web.onPause();
        }
    }

    void resume() {
        if (web != null) {
            web.onResume();
        }
    }

    boolean closed() {
        return closed;
    }

    /** Ends the tab: its generation, its link entry and its WebView (§7.2 A4-1 (7): the WebView goes whole). */
    void close() {
        if (closed) {
            return;
        }
        closed = true;
        if (id != 0) {
            ended(gens.end());
            link.close(id);
        }
        if (web != null) {
            WebView gone = web;
            web = null;
            gone.stopLoading();
            gone.destroy();
        }
    }

    private void onPage(WebView view, WebMessageCompat message, Uri sourceOrigin, boolean isMainFrame,
            JavaScriptReplyProxy from) {
        if (view != web || closed || !isMainFrame) {
            dropped++;
            return;
        }
        String origin = sourceOrigin == null ? null : sourceOrigin.toString();
        if (!OriginRule.accept(origin, link.localhost(), openedLoopback)
                || message.getType() != WebMessageCompat.TYPE_STRING) {
            dropped++;
            return;
        }
        String text = message.getData();
        if (text == null) {
            dropped++;
            return;
        }
        long now = SystemClock.elapsedRealtime();
        DocGenerations.Step step = gens.message(from, origin, now);
        if (step.relay == 0) {
            dropped++;
            return;
        }
        if (step.cancel > 0) {
            link.generation(RelayFrame.CANCEL, id, step.cancel);
        }
        if (step.up > 0) {
            link.generation(RelayFrame.GEN_UP, id, step.up);
            proxy = from;
            port = null;
        }
        byte[] bytes = text.length() > RelayFrame.MESSAGE_MAX ? null : RelayFrame.encode(text);
        if (text.length() > RelayFrame.MESSAGE_MAX || (bytes != null && bytes.length > RelayFrame.MESSAGE_MAX)) {
            String answer = text.length() > SCAN_MAX ? null : PageText.tooLarge(port, text);
            if (answer != null) {
                from.postMessage(answer);
                answered++;
            }
            tooLarge++;
            return;
        }
        if (bytes == null) {
            dropped++;
            return;
        }
        if (!rate.take(bytes.length, now)) {
            rateLimited++;
            return;
        }
        String opened = PageText.opened(text);
        if (opened != null) {
            if (!link.linked()) {
                // The main process is gone: the port closes at once (4900), nothing waits for a link.
                from.postMessage(PageText.portClosed(opened));
                portsClosed++;
                return;
            }
            port = opened;
        } else if (port != null && port.equals(PageText.closed(text))) {
            port = null;
        }
        if (link.message(id, step.relay, origin.getBytes(StandardCharsets.US_ASCII), bytes)) {
            relayed++;
            CRC32 crc = new CRC32();
            crc.update(bytes);
            lastLength = bytes.length;
            lastCrc = crc.getValue();
        } else {
            dropped++;
        }
    }

    @Override
    public int generation() {
        return gens.current();
    }

    @Override
    public void linkLost() {
        if (proxy != null && port != null && gens.current() > 0) {
            proxy.postMessage(PageText.portClosed(port));
            portsClosed++;
        }
        port = null;
    }

    @Override
    public void reply(int gen, String text) {
        if (!closed && gen == gens.current() && proxy != null) {
            proxy.postMessage(text);
        }
    }

    private void ended(int gen) {
        if (gen > 0) {
            link.generation(RelayFrame.CANCEL, id, gen);
        }
        proxy = null;
        port = null;
    }

    private void download(String url, String userAgent, String disposition, String mime, long length) {
        if (!closed) {
            host.download(this, url, userAgent, disposition, mime, length);
        }
    }

    /** A debuggable build's counters (never an origin or a text). */
    void dump(PrintWriter writer) {
        writer.println("tab " + id + " gen=" + gens.current() + " port=" + (port != null) + " relayed=" + relayed
                + " dropped=" + dropped + " too_large=" + tooLarge + " answered=" + answered + " ports_closed=" + portsClosed
                + " renderers_gone=" + renderersGone + " rate_limited=" + rateLimited + " refused_navigations="
                + refusedNavigations + " opened_loopback=" + (openedLoopback != null));
        writer.println("tab last_message length=" + lastLength + " crc32=" + Long.toHexString(lastCrc));
    }

    /** A navigation of the top frame that the verdict refuses: cancelled, told to the Activity. */
    private boolean refuse(String url) {
        int verdict = BrowserUrl.verdict(url, link.localhost());
        if (verdict == BrowserUrl.OPEN || verdict == BrowserUrl.BLANK) {
            return false;
        }
        refusedNavigations++;
        host.refused(this, verdict);
        return true;
    }

    private final class Client extends WebViewClient {
        @Override
        public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
            if (view != web) {
                return true;
            }
            if (!request.isForMainFrame()) {
                // A frame's navigation: WebView opens only web schemes in a frame (an app link or intent never).
                String scheme = request.getUrl().getScheme();
                return !"https".equals(scheme) && !"http".equals(scheme) && !"about".equals(scheme);
            }
            // 2026-12-11 A7-3 (spec/15 §12.2 ③): a top-frame wc: navigation with the page's user activation goes to
            // the wallet as a prefill; never opened, and one with no activation is refused as before. 2026-12-11 A7-3
            // review: hasGesture() is Chromium's transient activation, not a tap on a wc: link — a script of the page
            // (a click handler, a timer within the activation's few seconds) or a cross-origin frame navigating the top
            // after a tap passes too, and WebResourceRequest names no initiator to tell them apart. So the wallet only
            // holds it, never over a link already held, and arms 연결 only after its delay (spec/15 §2.4).
            if ("wc".equals(request.getUrl().getScheme()) && request.hasGesture()) {
                host.pairing(BrowserTab.this, request.getUrl().toString());
                return true;
            }
            return refuse(request.getUrl().toString());
        }

        @Override
        public void onPageStarted(WebView view, String started, Bitmap favicon) {
            if (view != web) {
                return;
            }
            int gen = gens.pageStarted(OriginRule.of(started), SystemClock.elapsedRealtime());
            if (gen > 0) {
                ended(gen);
            }
            // 2026-12-05 A4-8: the second check — a navigation that never asked shouldOverrideUrlLoading (a page's
            // own data: or blob: top level, a scheme the first check missed) is stopped and replaced.
            if (refuse(started)) {
                view.stopLoading();
                view.loadUrl(BrowserUrl.BLANK_URL);
            }
            host.changed(BrowserTab.this);
        }

        @Override
        public void onPageCommitVisible(WebView view, String url) {
            if (view == web) {
                host.changed(BrowserTab.this);
            }
        }

        @Override
        public void onPageFinished(WebView view, String url) {
            if (view == web) {
                host.changed(BrowserTab.this);
            }
        }

        /**
         * A navigation of the main frame committed (a new document, a history entry of the same one, an error page):
         * the one place {@link #committed} is set (2026-12-06 A4-8 review). WebView calls it only for a commit of the
         * primary main frame; a load that ends without one (stopped, a download, a 204, refused) never reaches it.
         */
        @Override
        public void doUpdateVisitedHistory(WebView view, String url, boolean reload) {
            if (view == web) {
                committed = url;
                host.changed(BrowserTab.this);
                host.visited(BrowserTab.this);
            }
        }

        @Override
        public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
            handler.cancel();
        }

        @Override
        public boolean onRenderProcessGone(WebView view, RenderProcessGoneDetail detail) {
            if (view != web) {
                return true;
            }
            // §7.5: the document is gone with its renderer; the next one is a new generation in a new WebView.
            renderersGone++;
            ended(gens.end());
            web = null;
            committed = null;
            view.destroy();
            if (!make()) {
                host.closeWindow(BrowserTab.this);
                return true;
            }
            host.remade(BrowserTab.this);
            return true;
        }
    }

    private final class Chrome extends WebChromeClient {
        // 2026-12-06 A4-10 (spec/15 §7.4, §18 109 (6)): every console message of a page (its own console calls and
        // WebView's reports, e.g. a CSP refusal naming the framed URL) is consumed here, so WebView never writes it to
        // logcat with the page's URLs or text; before, the lab's logcat held such lines under the tag chromium.
        @Override
        public boolean onConsoleMessage(ConsoleMessage message) {
            return true;
        }

        @Override
        public void onPermissionRequest(PermissionRequest request) {
            request.deny();
        }

        @Override
        public void onGeolocationPermissionsShowPrompt(String origin, GeolocationPermissions.Callback callback) {
            callback.invoke(origin, false, false);
        }

        @Override
        public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> files, FileChooserParams params) {
            // §7.3: refused; the page's input gets no file.
            files.onReceiveValue(null);
            return true;
        }

        @Override
        public void onShowCustomView(View view, CustomViewCallback callback) {
            // §7.4: no fullscreen; the page stays inside the browser's frame.
            callback.onCustomViewHidden();
        }

        @Override
        public boolean onCreateWindow(WebView view, boolean isDialog, boolean isUserGesture, Message resultMsg) {
            if (view != web || closed || !isUserGesture) {
                return false;
            }
            BrowserTab opened = host.window(BrowserTab.this);
            if (opened == null || opened.web == null) {
                return false;
            }
            // A4-1 decision (1): the new WebView has its registrations (make) before it is handed over.
            opened.windowOpened();
            WebView.WebViewTransport transport = (WebView.WebViewTransport) resultMsg.obj;
            transport.setWebView(opened.web);
            resultMsg.sendToTarget();
            return true;
        }

        @Override
        public void onCloseWindow(WebView window) {
            if (window == web) {
                host.closeWindow(BrowserTab.this);
            }
        }

        @Override
        public boolean onJsAlert(WebView view, String at, String message, JsResult result) {
            return dialog(view, ALERT, at, message, null, result);
        }

        @Override
        public boolean onJsConfirm(WebView view, String at, String message, JsResult result) {
            return dialog(view, CONFIRM, at, message, null, result);
        }

        @Override
        public boolean onJsPrompt(WebView view, String at, String message, String value, JsPromptResult result) {
            return dialog(view, PROMPT, at, message, value, result);
        }

        @Override
        public boolean onJsBeforeUnload(WebView view, String at, String message, JsResult result) {
            return dialog(view, LEAVE, at, message, null, result);
        }

        private boolean dialog(WebView view, int kind, String at, String message, String value, JsResult result) {
            if (view != web || closed || !host.dialog(BrowserTab.this, kind, at, message, value, result)) {
                // Not shown: a page dialog is cancelled (a leave question leaves).
                if (kind == LEAVE) {
                    result.confirm();
                } else {
                    result.cancel();
                }
            }
            return true;
        }
    }
}
