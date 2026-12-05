package dev.yw.app;

import android.app.Activity;
import android.app.Application;
import android.content.pm.ApplicationInfo;
import android.content.res.Configuration;
import android.graphics.Bitmap;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.SystemClock;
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
import android.net.http.SslError;
import androidx.webkit.JavaScriptReplyProxy;
import androidx.webkit.WebMessageCompat;
import androidx.webkit.WebViewCompat;
import androidx.webkit.WebViewFeature;
import java.io.ByteArrayOutputStream;
import java.io.FileDescriptor;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Set;
import java.util.zip.CRC32;

/**
 * One in-app browser tab (spec/15 §7.1-§7.6; 2026-12-05 A4-6, §18 103). It runs only in {@code :browser}
 * ({@code android:process}), which never loads libyw.so (App, {@link ProcessRule}) and whose WebView data folder has
 * the suffix {@code browser}; the main process turns WebView off. Not exported: the main process starts it (A4-8).
 *
 * <p>The WebView gets, before its first load and once (A4-1 decision (1)), the page bridge as a document-start script
 * and the listener {@code __yourWalletAndroid}, both for every origin ({@code "*"}): what may talk is decided here per
 * message, then again by the engine. A page message is first dropped, with no answer of any kind, unless it comes from
 * the top frame, its WebView sourceOrigin passes {@link OriginRule} (with the localhost toggle and the loopback origin
 * this tab opened), it is a string, and its document's generation is open ({@link DocGenerations}); then a message
 * larger than {@link RelayFrame#MESSAGE_MAX} bytes is answered in place with -32600 (§7.6, {@link PageText#tooLarge})
 * and not relayed; a text that is not valid UTF-16 is dropped; a message past the tab's {@link PageRate} is dropped (A4-6
 * review); every other one goes to the main process as a MESSAGE with its tab, generation and sourceOrigin. {@code :browser} reads only the port of {@code port-open}/{@code
 * port-close} ({@link PageText}), to close it when the link dies.
 *
 * <p>A navigation of the top frame ({@code onPageStarted}) ends the generation (CANCEL), a new document's first message
 * opens the next (GEN_UP); a renderer gone ends it too and the WebView is made again, empty. In A4-6 the tab has no
 * address bar or controls (A4-8): it opens the {@code url} it was started with (https, or http on loopback with the
 * toggle on), blocks every other scheme, refuses permissions, file choosers, dialogs and new windows.
 *
 * <p>Nothing is written to the log. A debuggable build turns on WebView's remote debugging (the emulator tests drive
 * pages through it, spec/09 §2.6) and answers {@code dumpsys activity} with the tab's counters; a release build does
 * neither.
 */
public final class BrowserActivity extends Activity implements BrowserLink.Tab {
    /** The URL extra the main process starts a tab with (A4-8). */
    static final String EXTRA_URL = "url";
    /** The listener object's name in the page (bridge.js {@code LISTENER_NAME}). */
    static final String LISTENER = "__yourWalletAndroid";
    /** The page bridge asset and the token its compatibility modes replace (scripts/android-bridge.mjs). */
    private static final String BRIDGE_ASSET = "yw-bridge.js";
    private static final String MODES_TOKEN = "__YW_COMPAT_MODES__";
    private static final int BRIDGE_MAX = 4 * 1024 * 1024;
    /** A text this many UTF-16 units long is too large to read even for the in-place answer: dropped. */
    private static final int SCAN_MAX = 16 * RelayFrame.MESSAGE_MAX;
    private static final Set<String> EVERY_ORIGIN = Collections.singleton("*");

    private BrowserLink link;
    private WebView web;
    private int tab;
    private String url;
    private String openedLoopback;
    private final DocGenerations gens = new DocGenerations();
    private final PageRate rate = new PageRate();
    private JavaScriptReplyProxy proxy;
    private String port;
    private boolean debuggable;
    // Counters for a debuggable build's dump (never an origin or a text).
    private int relayed;
    private int dropped;
    private int tooLarge;
    private int rateLimited;
    private int answered;
    private int portsClosed;
    private int renderersGone;
    private int lastLength = -1;
    private long lastCrc;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        if (!ProcessRule.isBrowserProcess(Application.getProcessName(), getPackageName()) || App.loaded()) {
            finish();
            return;
        }
        if (!supported()) {
            // §7.1: no browser without these (A4-8 shows why); nothing loads.
            finish();
            return;
        }
        String asked = getIntent().getStringExtra(EXTRA_URL);
        Uri parsed = asked == null ? null : Uri.parse(asked);
        openedLoopback = OriginRule.openedLoopback(asked);
        if (parsed == null || (!"https".equals(parsed.getScheme()) && openedLoopback == null)) {
            finish();
            return;
        }
        url = asked;
        debuggable = (getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
        if (Build.VERSION.SDK_INT >= 33) {
            getOnBackInvokedDispatcher()
                    .registerOnBackInvokedCallback(
                            android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT, this::back);
        }
        link = BrowserLink.get(this);
        tab = link.open(this);
        if (tab == 0) {
            finish();
            return;
        }
        link.bind();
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

    /** Makes the WebView once the main process's settings came (CONFIG). */
    @Override
    public void configured() {
        if (web != null || isFinishing() || tab == 0) {
            return;
        }
        if (openedLoopback != null && !link.localhost()) {
            // The localhost toggle is off: a loopback page is not opened at all (fail closed).
            finish();
            return;
        }
        web = makeWebView();
        if (web == null) {
            finish();
            return;
        }
        setContentView(web);
        web.loadUrl(url);
    }

    private WebView makeWebView() {
        String bridge = bridge(link.modes());
        if (bridge == null) {
            return null;
        }
        if (debuggable) {
            WebView.setWebContentsDebuggingEnabled(true);
        }
        WebView view = new WebView(this);
        WebSettings settings = view.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        settings.setGeolocationEnabled(false);
        settings.setJavaScriptCanOpenWindowsAutomatically(false);
        settings.setSupportMultipleWindows(false);
        view.setWebViewClient(new Client());
        view.setWebChromeClient(new Chrome());
        // A4-1 decision (1): both before the first load, once per WebView, for every origin.
        WebViewCompat.addDocumentStartJavaScript(view, bridge, EVERY_ORIGIN);
        WebViewCompat.addWebMessageListener(view, LISTENER, EVERY_ORIGIN, this::onPage);
        return view;
    }

    private String bridge(String modes) {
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

    private void onPage(WebView view, WebMessageCompat message, Uri sourceOrigin, boolean isMainFrame,
            JavaScriptReplyProxy from) {
        if (view != web || !isMainFrame) {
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
            link.generation(RelayFrame.CANCEL, tab, step.cancel);
        }
        if (step.up > 0) {
            link.generation(RelayFrame.GEN_UP, tab, step.up);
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
        if (link.message(tab, step.relay, origin.getBytes(StandardCharsets.US_ASCII), bytes)) {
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
        if (gen == gens.current() && proxy != null) {
            proxy.postMessage(text);
        }
    }

    private void ended(int gen) {
        if (gen > 0) {
            link.generation(RelayFrame.CANCEL, tab, gen);
        }
        proxy = null;
        port = null;
    }

    private void back() {
        if (web != null && web.canGoBack()) {
            web.goBack();
        } else {
            finish();
        }
    }

    @Override
    public void onBackPressed() {
        back();
    }

    @Override
    protected void onStart() {
        super.onStart();
        if (link != null && tab != 0) {
            link.started();
        }
    }

    @Override
    protected void onStop() {
        if (link != null && tab != 0) {
            link.stopped();
        }
        super.onStop();
    }

    @Override
    protected void onDestroy() {
        if (link != null && tab != 0) {
            ended(gens.end());
            link.close(tab);
            tab = 0;
        }
        if (web != null) {
            web.destroy();
            web = null;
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
        writer.println("tab " + tab + " gen=" + gens.current() + " port=" + (port != null) + " relayed=" + relayed
                + " dropped=" + dropped + " too_large=" + tooLarge + " answered=" + answered + " ports_closed=" + portsClosed
                + " renderers_gone=" + renderersGone + " rate_limited=" + rateLimited);
        writer.println("tab last_message length=" + lastLength + " crc32=" + Long.toHexString(lastCrc));
        if (link != null) {
            link.dump(writer);
        }
    }

    private final class Client extends WebViewClient {
        @Override
        public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
            String scheme = request.getUrl().getScheme();
            return !"https".equals(scheme) && !"http".equals(scheme);
        }

        @Override
        public void onPageStarted(WebView view, String started, Bitmap favicon) {
            if (view == web) {
                int gen = gens.pageStarted(OriginRule.of(started), SystemClock.elapsedRealtime());
                if (gen > 0) {
                    ended(gen);
                }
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
            view.destroy();
            WebView fresh = makeWebView();
            if (fresh == null) {
                finish();
                return true;
            }
            web = fresh;
            setContentView(fresh);
            return true;
        }
    }

    private static final class Chrome extends WebChromeClient {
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
            return false;
        }

        @Override
        public boolean onJsAlert(WebView view, String at, String message, JsResult result) {
            result.cancel();
            return true;
        }

        @Override
        public boolean onJsConfirm(WebView view, String at, String message, JsResult result) {
            result.cancel();
            return true;
        }

        @Override
        public boolean onJsPrompt(WebView view, String at, String message, String value, JsPromptResult result) {
            result.cancel();
            return true;
        }

        @Override
        public boolean onJsBeforeUnload(WebView view, String at, String message, JsResult result) {
            result.confirm();
            return true;
        }
    }
}
