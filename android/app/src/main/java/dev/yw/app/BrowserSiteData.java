package dev.yw.app;

import android.content.Context;
import android.webkit.CookieManager;
import android.webkit.WebStorage;
import android.webkit.WebView;
import android.webkit.WebViewDatabase;

/**
 * The in-app browser's site-data wipe (2026-12-06 A4-8b, spec/15 §7.3): runs in {@code :browser} on its main thread
 * when a CONFIG carries {@link RelayFrame#FLAG_WIPE}. It goes only through WebView's own APIs — cookies, page
 * storage (local and session storage, IndexedDB, Cache Storage, service workers' data: {@link WebStorage}), the HTTP
 * cache, form and HTTP-auth data — so it touches nothing but WebView's data folder of this process; the wallet's
 * files (spec/15 §5.1) are never named. Open pages keep what they hold in memory until they load again.
 */
final class BrowserSiteData {
    private BrowserSiteData() {}

    @SuppressWarnings("deprecation")
    static void wipe(Context app) {
        CookieManager cookies = CookieManager.getInstance();
        cookies.removeAllCookies(null);
        cookies.flush();
        WebStorage.getInstance().deleteAllData();
        WebViewDatabase database = WebViewDatabase.getInstance(app);
        database.clearHttpAuthUsernamePassword();
        database.clearFormData();
        // The HTTP cache is WebView's, shared by every WebView of the process: one throwaway view clears it.
        WebView view = new WebView(app);
        view.clearCache(true);
        view.destroy();
    }
}
