package dev.yw.app;

import android.content.ContentResolver;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.provider.DocumentsContract;
import android.webkit.CookieManager;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.net.URLConnection;
import javax.net.ssl.HttpsURLConnection;

/**
 * One download of the in-app browser into the place the user picked (spec/15 §7.3; 2026-12-05 A4-8), on a thread of its
 * own in {@code :browser}. Only {@code https://} (every redirect too, at most {@link #REDIRECTS_MAX}, each checked by
 * {@link BrowserUrl#download}), at most {@link BrowserUrl#DOWNLOAD_MAX} bytes (the announced length and what arrives),
 * with the tab's cookies for that URL (WebView's own store in {@code :browser}) only while every hop so far is the
 * origin of the page the tab showed when it asked ({@link BrowserUrl#downloadCookies}; 2026-12-06 A4-8 review: before,
 * every hop got every cookie the store held for it, so a page could make {@code :browser} send another site's
 * {@code SameSite=Strict} cookies) and WebView's user agent; the system's
 * trust store and the app's network security config, as every connection of the app. The bytes go into the document
 * the system's save dialog made ({@code ACTION_CREATE_DOCUMENT}); a failed download deletes that document. The file is
 * never opened, by any app (no view intent, no notification, no MIME type from the page: the document's type is
 * {@code application/octet-stream}). Nothing is logged.
 */
final class BrowserDownload implements Runnable {
    /** The answer: true when the whole file was written. */
    interface Done {
        void done(boolean ok);
    }

    static final int REDIRECTS_MAX = 5;
    private static final int TIMEOUT_MS = 20_000;
    /** The whole download's time at most. */
    private static final long DEADLINE_MS = 10L * 60 * 1000;
    private static final Handler MAIN = new Handler(Looper.getMainLooper());

    private final ContentResolver resolver;
    private final String url;
    private final String pageOrigin;
    private final String userAgent;
    private final Uri target;
    private final Done done;

    BrowserDownload(ContentResolver resolver, String url, String pageOrigin, String userAgent, Uri target, Done done) {
        this.resolver = resolver;
        this.url = url;
        this.pageOrigin = pageOrigin;
        this.userAgent = userAgent;
        this.target = target;
        this.done = done;
    }

    void start() {
        Thread thread = new Thread(this, "yw-download");
        thread.setDaemon(true);
        thread.start();
    }

    @Override
    public void run() {
        boolean ok = false;
        try {
            ok = fetch();
        } catch (IOException | RuntimeException failed) {
            ok = false;
        }
        if (!ok) {
            try {
                DocumentsContract.deleteDocument(resolver, target);
            } catch (Exception left) {
                // The provider keeps an empty or partial document; it is never opened.
            }
        }
        boolean result = ok;
        MAIN.post(() -> done.done(result));
    }

    private boolean fetch() throws IOException {
        String next = url;
        boolean cookies = true;
        for (int hop = 0; hop <= REDIRECTS_MAX; hop++) {
            if (!BrowserUrl.download(next, -1)) {
                return false;
            }
            URLConnection opened = new URL(next).openConnection();
            if (!(opened instanceof HttpsURLConnection)) {
                return false;
            }
            HttpsURLConnection connection = (HttpsURLConnection) opened;
            try {
                connection.setInstanceFollowRedirects(false);
                connection.setConnectTimeout(TIMEOUT_MS);
                connection.setReadTimeout(TIMEOUT_MS);
                connection.setUseCaches(false);
                if (userAgent != null && !userAgent.isEmpty()) {
                    connection.setRequestProperty("User-Agent", userAgent);
                }
                // Once a hop leaves the page's origin, no later hop gets cookies (even back on it).
                cookies = cookies && BrowserUrl.downloadCookies(pageOrigin, next);
                String sent = cookies ? CookieManager.getInstance().getCookie(next) : null;
                if (sent != null && !sent.isEmpty()) {
                    connection.setRequestProperty("Cookie", sent);
                }
                int status = connection.getResponseCode();
                if (status >= 300 && status < 400) {
                    String location = connection.getHeaderField("Location");
                    if (location == null) {
                        return false;
                    }
                    next = URI.create(next).resolve(location).toString();
                    continue;
                }
                if (status != HttpURLConnection.HTTP_OK) {
                    return false;
                }
                long length = connection.getContentLengthLong();
                if (length > BrowserUrl.DOWNLOAD_MAX) {
                    return false;
                }
                return copy(connection.getInputStream());
            } finally {
                connection.disconnect();
            }
        }
        return false;
    }

    private boolean copy(InputStream in) throws IOException {
        try (InputStream source = in; OutputStream out = resolver.openOutputStream(target, "wt")) {
            if (out == null) {
                return false;
            }
            byte[] buffer = new byte[64 * 1024];
            long total = 0;
            long deadline = android.os.SystemClock.elapsedRealtime() + DEADLINE_MS;
            int n;
            while ((n = source.read(buffer)) > 0) {
                total += n;
                if (total > BrowserUrl.DOWNLOAD_MAX || android.os.SystemClock.elapsedRealtime() > deadline) {
                    return false;
                }
                out.write(buffer, 0, n);
            }
            out.flush();
            return true;
        }
    }
}
