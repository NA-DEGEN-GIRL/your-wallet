package dev.yw.app;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.CookieHandler;
import java.net.InetAddress;
import java.net.ResponseCache;
import java.net.Socket;
import java.net.URL;
import java.net.URLConnection;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * The HTTPS requests of the platform I/O broker's HTTP lane (spec/15 §12, §3.2; 2026-11-26 A3-2). Rust queues a request
 * (yw-android http_io), the I/O thread ({@link IoLoop}) hands it here, a pool thread runs it on HttpsURLConnection and
 * answers with {@link Native#ioComplete}; Rust never calls Java.
 *
 * <ul>
 *   <li>A bounded pool of four threads apart from the I/O thread, so a slow server never delays a Keystore op. Rust
 *       hands out at most four requests at a time; a fifth here is answered OTHER at once (never queued without
 *       bound).
 *   <li>The same client settings as yw-win's WinHTTP client: redirects off (a 3xx is the answer), no cache, no cookie
 *       handler, no Origin or Referer (the stack adds none), TLS 1.2 or 1.3 only ({@link Tls12}), the network security
 *       config's trust (system CAs only, certificate transparency on API 36+) and the default host name check, both
 *       untouched. User-Agent is YourWallet/3 (the stack's own would name the phone's model and build) and
 *       Accept-Encoding identity (no transparent gzip; the cap is on the bytes that arrive). A POST uses fixed-length
 *       streaming, which also keeps the stack from sending it twice on a broken connection.
 *   <li>The response body is read up to the request's cap (a declared or actual longer one is HTTP_TOO_LARGE).
 *   <li>The total deadline is Rust's: when it passes, Rust sends a cancel and {@link #cancel} disconnects the
 *       connection (the answer is late by then, and Rust drops and wipes it). Java's own connect and read timeouts
 *       come with the request; name resolution has none of its own here.
 *   <li>A failure is a fixed status ({@link HttpFrame#statusOf}); no exception text, class name, URL or host goes
 *       anywhere (§3.3). Nothing is logged.
 *   <li>The request frame (it can hold an RPC token in its URL) and the answer are zeroed after use. The URL and
 *       header values are Strings while the request runs (§2.4's residual).
 * </ul>
 */
final class HttpWorker {
    /** The pool's size: yw-android io_request HTTP_POOL. */
    static final int POOL = 4;

    private static final ThreadPoolExecutor EXECUTOR = new ThreadPoolExecutor(POOL, POOL, 30, TimeUnit.SECONDS,
            new ArrayBlockingQueue<>(POOL), runnable -> {
                Thread thread = new Thread(runnable, "http");
                thread.setDaemon(true);
                return thread;
            });

    /** Ids handed here and not answered yet. */
    private static final Set<Long> HELD = ConcurrentHashMap.newKeySet();
    /** Held ids Rust cancelled. */
    private static final Set<Long> CANCELLED = ConcurrentHashMap.newKeySet();
    /** The connection of each running id. */
    private static final ConcurrentHashMap<Long, HttpsURLConnection> CONNECTIONS = new ConcurrentHashMap<>();

    static {
        EXECUTOR.allowCoreThreadTimeOut(true);
        // No process-wide cookie store or response cache for HttpURLConnection (none is installed by default; this
        // makes it so whatever ran before).
        CookieHandler.setDefault(null);
        ResponseCache.setDefault(null);
    }

    private HttpWorker() {}

    /** Runs the request of frame (op 5) on the pool; this class zeroes the frame and answers. */
    static void submit(long id, byte[] frame) {
        HELD.add(id);
        try {
            EXECUTOR.execute(() -> run(id, frame));
        } catch (RejectedExecutionException full) {
            HELD.remove(id);
            Arrays.fill(frame, (byte) 0);
            Native.ioComplete(id, IoFrame.OTHER, null);
        }
    }

    /** Rust's deadline for id passed: disconnect it if it still runs (op 6). */
    static void cancel(long id) {
        if (!HELD.contains(id)) {
            return;
        }
        CANCELLED.add(id);
        HttpsURLConnection connection = CONNECTIONS.get(id);
        if (connection != null) {
            disconnect(connection);
        }
        if (!HELD.contains(id)) {
            CANCELLED.remove(id);
        }
    }

    private static void disconnect(HttpsURLConnection connection) {
        try {
            connection.disconnect();
        } catch (Throwable ignored) {
            // Nothing to report: the request ends with its own failure.
        }
    }

    private static void run(long id, byte[] frame) {
        int status;
        byte[] answer = null;
        HttpsURLConnection connection = null;
        HttpFrame.Body body = null;
        try {
            HttpFrame.Request request = HttpFrame.request(frame);
            URL url = request == null ? null : new URL(request.url);
            if (url == null || !"https".equals(url.getProtocol()) || url.getUserInfo() != null
                    || url.getRef() != null || url.getHost().isEmpty()) {
                status = IoFrame.BAD_REQUEST;
            } else {
                URLConnection opened = url.openConnection();
                if (!(opened instanceof HttpsURLConnection)) {
                    status = IoFrame.BAD_REQUEST;
                } else {
                    connection = (HttpsURLConnection) opened;
                    CONNECTIONS.put(id, connection);
                    if (CANCELLED.contains(id)) {
                        throw new java.io.InterruptedIOException("cancelled");
                    }
                    configure(connection, request);
                    if (request.post) {
                        connection.setDoOutput(true);
                        connection.setFixedLengthStreamingMode(request.bodyLength);
                        try (OutputStream out = connection.getOutputStream()) {
                            out.write(frame, request.bodyOffset, request.bodyLength);
                        }
                    }
                    int code = connection.getResponseCode();
                    if (code < 100 || code > 599) {
                        throw new java.net.ProtocolException("status");
                    }
                    if (connection.getContentLengthLong() > request.cap) {
                        throw new HttpFrame.TooLarge();
                    }
                    try (InputStream in = code >= 400 ? connection.getErrorStream() : connection.getInputStream()) {
                        body = HttpFrame.readCapped(in, request.cap);
                    }
                    answer = HttpFrame.answer(code, connection.getContentType(), body.bytes, body.length);
                    status = IoFrame.OK;
                }
            }
        } catch (Throwable failure) {
            status = HttpFrame.statusOf(failure, CANCELLED.contains(id));
        } finally {
            Arrays.fill(frame, (byte) 0);
            if (body != null) {
                Arrays.fill(body.bytes, (byte) 0);
            }
        }
        if (CANCELLED.contains(id)) {
            status = IoFrame.HTTP_CANCELED;
        }
        if (connection != null && status != IoFrame.OK) {
            disconnect(connection);
        }
        CONNECTIONS.remove(id);
        try {
            Native.ioComplete(id, status, status == IoFrame.OK ? answer : null);
        } finally {
            if (answer != null) {
                Arrays.fill(answer, (byte) 0);
            }
            HELD.remove(id);
            CANCELLED.remove(id);
        }
    }

    private static void configure(HttpsURLConnection connection, HttpFrame.Request request) throws Exception {
        connection.setSSLSocketFactory(Tls12.FACTORY);
        connection.setInstanceFollowRedirects(false);
        connection.setUseCaches(false);
        connection.setAllowUserInteraction(false);
        connection.setConnectTimeout(request.connectMs);
        connection.setReadTimeout(request.readMs);
        connection.setRequestMethod(request.post ? "POST" : "GET");
        connection.setRequestProperty("User-Agent", HttpFrame.USER_AGENT);
        connection.setRequestProperty("Accept-Encoding", HttpFrame.ACCEPT_ENCODING);
        for (int i = 0; i < request.names.length; i++) {
            connection.setRequestProperty(request.names[i], request.values[i]);
        }
    }

    /**
     * The default TLS socket factory (the network security config's trust and certificate transparency) with every
     * socket limited to TLS 1.3 and 1.2; a socket that offers neither fails (spec/01 §7.4: TLS 1.2+). The stack's own
     * protocol choice only narrows what is enabled.
     */
    static final class Tls12 extends SSLSocketFactory {
        static final Tls12 FACTORY = new Tls12(HttpsURLConnection.getDefaultSSLSocketFactory());
        private static final String[] WANTED = {"TLSv1.3", "TLSv1.2"};

        private final SSLSocketFactory base;

        private Tls12(SSLSocketFactory base) {
            this.base = base;
        }

        private static Socket limit(Socket socket) throws java.io.IOException {
            if (!(socket instanceof SSLSocket)) {
                return socket;
            }
            SSLSocket tls = (SSLSocket) socket;
            List<String> supported = Arrays.asList(tls.getSupportedProtocols());
            List<String> enabled = new ArrayList<>();
            for (String wanted : WANTED) {
                if (supported.contains(wanted)) {
                    enabled.add(wanted);
                }
            }
            if (enabled.isEmpty()) {
                tls.close();
                throw new SSLException("no TLS 1.2");
            }
            tls.setEnabledProtocols(enabled.toArray(new String[0]));
            return tls;
        }

        @Override
        public String[] getDefaultCipherSuites() {
            return base.getDefaultCipherSuites();
        }

        @Override
        public String[] getSupportedCipherSuites() {
            return base.getSupportedCipherSuites();
        }

        @Override
        public Socket createSocket() throws java.io.IOException {
            return limit(base.createSocket());
        }

        @Override
        public Socket createSocket(Socket socket, String host, int port, boolean autoClose) throws java.io.IOException {
            return limit(base.createSocket(socket, host, port, autoClose));
        }

        @Override
        public Socket createSocket(String host, int port) throws java.io.IOException {
            return limit(base.createSocket(host, port));
        }

        @Override
        public Socket createSocket(String host, int port, InetAddress local, int localPort) throws java.io.IOException {
            return limit(base.createSocket(host, port, local, localPort));
        }

        @Override
        public Socket createSocket(InetAddress host, int port) throws java.io.IOException {
            return limit(base.createSocket(host, port));
        }

        @Override
        public Socket createSocket(InetAddress host, int port, InetAddress local, int localPort)
                throws java.io.IOException {
            return limit(base.createSocket(host, port, local, localPort));
        }
    }
}
