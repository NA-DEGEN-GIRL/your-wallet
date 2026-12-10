package dev.yw.app;

import java.io.BufferedInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSocket;

/**
 * The WalletConnect relay socket (spec/15 §12, spec/13 §4; 2026-12-11 A7-1): the socket lane's ops 20-23 run here,
 * never on the I/O thread. Rust never calls Java: yw-android ws_io queues an op and waits; this class answers with
 * {@link Native#ioComplete}.
 *
 * <ul>
 *   <li><b>Open (op 20)</b>, on a thread of its own: TCP to the host and port with Rust's connect timeout, then TLS on
 *       it with the platform default socket factory (the network security config's trust: system CAs only,
 *       certificate transparency on API 36+), TLS 1.3 or 1.2 only ({@link HttpWorker.Tls12}), SNI set and <b>the host
 *       name checked</b>: {@code setEndpointIdentificationAlgorithm("HTTPS")} in the handshake (a plain SSLSocket
 *       checks no host name) and the default host name verifier again on the session after it; either refusal is
 *       {@link IoFrame#HTTP_TLS}. Then Rust's upgrade request bytes as they are (zeroed after), and the answer's header
 *       block, read and checked by {@link WsHandshake} with the same timeout. The answer to Rust is the status: 101
 *       only after every check passed ({@link WsHandshake#REFUSED} is {@link IoFrame#WS_HANDSHAKE}); for any other
 *       status, or any failure, the socket is closed. The connection is named by the open's id.
 *   <li><b>Bytes</b>: after the upgrade the open thread reads the socket into at most {@link #CHUNKS} chunks of
 *       {@link #CHUNK} bytes (it stops reading while they are full: TCP holds the rest); a read (op 21) is answered
 *       with the chunks that fit its maximum as soon as there is one, with nothing after its wait, or with
 *       {@link IoFrame#WS_CLOSED} once the stream ended or the socket is closed; a write (op 22) sends its bytes on a
 *       writer thread. Rust frames, masks, pings and closes (yw-engine ws_frame); Java never looks inside a frame.
 *   <li><b>Close (op 23)</b>, a cancel of any of the connection's ids (Rust's deadline passed), a failed write, or
 *       {@link #IDLE_MS} with no read (Rust stopped reading) close the TCP socket at once (no TLS close_notify, which
 *       could block); every waiting read and write is answered {@link IoFrame#WS_CLOSED}. At most {@link #CONN_MAX}
 *       connections, opening or open; another open is answered OTHER. A closed connection counts until its open
 *       thread returned (2026-12-11 A7-1 review: before, it stopped counting at its close, and an open thread stuck
 *       in a name lookup, which nothing can interrupt, could be left behind by every new open).
 *   <li>Nothing is logged; a failure is a fixed status ({@link HttpFrame#statusOf}), never an exception's text. The
 *       request bytes (the relay's auth token and project id) are written from the frame and zeroed; they never become
 *       a String. The host is a String. Every chunk is zeroed after it was handed to Rust.
 * </ul>
 */
final class WsWorker {
    /** The most connections, opening or open (an old one may still close while a new one opens). */
    static final int CONN_MAX = 2;
    /** One read of the socket. */
    static final int CHUNK = IoFrame.WS_CHUNK;
    /** The most chunks held for Rust (256 KiB). */
    static final int CHUNKS = 16;
    /** A connection with no read for this long is closed (Rust reads about once a second while it lives). */
    static final long IDLE_MS = 60_000;

    private static final Object LOCK = new Object();
    /** The connections by their open's id (guarded by LOCK). */
    private static final Map<Long, Conn> CONNS = new HashMap<>();
    /** The connections whose open thread has not returned, closed ones too: what {@link #CONN_MAX} counts (LOCK). */
    private static final Set<Conn> LIVE = new HashSet<>();
    /** The end of the stream in {@link Conn#chunks}. */
    private static final byte[] END = new byte[0];

    private WsWorker() {}

    private static void answer(long id, int status, byte[] body) {
        try {
            Native.ioComplete(id, status, status == IoFrame.OK ? body : null);
        } finally {
            if (body != null) {
                Arrays.fill(body, (byte) 0);
            }
        }
    }

    private static long connectionOf(byte[] frame) {
        return ByteBuffer.wrap(frame, IoFrame.HEADER, 8).order(ByteOrder.LITTLE_ENDIAN).getLong();
    }

    private static Conn find(long connection) {
        synchronized (LOCK) {
            return CONNS.get(connection);
        }
    }

    private static Thread daemon(Runnable run, String name) {
        Thread thread = new Thread(run, name);
        thread.setDaemon(true);
        return thread;
    }

    /** A valid socket frame (ops 20-23) from the I/O thread; this class zeroes it and answers. */
    static void submit(long id, byte[] frame) {
        switch (IoFrame.op(frame)) {
            case IoFrame.OP_WS_OPEN:
                open(id, frame);
                return;
            case IoFrame.OP_WS_READ: {
                ByteBuffer body = ByteBuffer.wrap(frame, IoFrame.HEADER, 16).order(ByteOrder.LITTLE_ENDIAN);
                long connection = body.getLong();
                int max = body.getInt();
                int waitMs = body.getInt();
                Arrays.fill(frame, (byte) 0);
                Conn conn = find(connection);
                if (conn == null || !conn.read(id, max, waitMs)) {
                    answer(id, IoFrame.WS_CLOSED, null);
                }
                return;
            }
            case IoFrame.OP_WS_WRITE: {
                Conn conn = find(connectionOf(frame));
                if (conn == null || !conn.write(id, frame)) {
                    Arrays.fill(frame, (byte) 0);
                    answer(id, IoFrame.WS_CLOSED, null);
                }
                return;
            }
            case IoFrame.OP_WS_CLOSE: {
                Conn conn = find(connectionOf(frame));
                Arrays.fill(frame, (byte) 0);
                if (conn != null) {
                    conn.close();
                }
                answer(id, IoFrame.OK, null);
                return;
            }
            default:
                Arrays.fill(frame, (byte) 0);
                answer(id, IoFrame.BAD_REQUEST, null);
        }
    }

    /** Rust's deadline for id passed (op 6): the connection it belongs to is closed (fail closed). */
    static void cancel(long id) {
        List<Conn> hit = new ArrayList<>();
        synchronized (LOCK) {
            for (Conn conn : CONNS.values()) {
                if (conn.openId == id || conn.held.contains(id)) {
                    hit.add(conn);
                }
            }
        }
        for (Conn conn : hit) {
            conn.close();
        }
    }

    private static void open(long id, byte[] frame) {
        Conn conn;
        synchronized (LOCK) {
            if (LIVE.size() >= CONN_MAX) {
                conn = null;
            } else {
                conn = new Conn(id);
                CONNS.put(id, conn);
                LIVE.add(conn);
            }
        }
        if (conn == null) {
            Arrays.fill(frame, (byte) 0);
            answer(id, IoFrame.OTHER, null);
            return;
        }
        Conn opening = conn;
        try {
            daemon(() -> {
                try {
                    opening.run(frame);
                } finally {
                    synchronized (LOCK) {
                        LIVE.remove(opening);
                    }
                }
            }, "ws-open").start();
        } catch (Throwable notRun) {
            Arrays.fill(frame, (byte) 0);
            opening.close();
            synchronized (LOCK) {
                LIVE.remove(opening);
            }
            answer(id, IoFrame.OTHER, null);
        }
    }

    /** One read request. */
    private static final class Read {
        final long id;
        final int max;
        final int waitMs;

        Read(long id, int max, int waitMs) {
            this.id = id;
            this.max = max;
            this.waitMs = waitMs;
        }
    }

    /** One write request (the frame holds the bytes after the connection number). */
    private static final class Write {
        final long id;
        final byte[] frame;

        Write(long id, byte[] frame) {
            this.id = id;
            this.frame = frame;
        }
    }

    private static final Read STOP_READ = new Read(-1, 0, 0);
    private static final Write STOP_WRITE = new Write(-1, null);

    /** One connection (class doc). */
    private static final class Conn {
        final long openId;
        final Set<Long> held = ConcurrentHashMap.newKeySet();
        /**
         * At most {@link #CHUNKS} data chunks, then {@link #END} only when a place is free: {@link #ended} says the
         * end either way (2026-12-11 A7-1 review: before, CHUNKS + 1 places all open to data, so 17 chunks could be
         * held and the end marker could be lost).
         */
        final ArrayBlockingQueue<byte[]> chunks = new ArrayBlockingQueue<>(CHUNKS);
        final ArrayBlockingQueue<Read> reads = new ArrayBlockingQueue<>(4);
        final ArrayBlockingQueue<Write> writes = new ArrayBlockingQueue<>(4);
        volatile boolean closed;
        volatile boolean ended;
        volatile Socket raw;
        OutputStream out;

        Conn(long openId) {
            this.openId = openId;
        }

        /** The open, then the socket's reader (class doc). */
        void run(byte[] frame) {
            WsHandshake.Open open = WsHandshake.open(frame);
            if (open == null) {
                Arrays.fill(frame, (byte) 0);
                close();
                answer(openId, IoFrame.BAD_REQUEST, null);
                return;
            }
            InputStream in;
            int status;
            try {
                Socket socket = new Socket();
                raw = socket;
                if (closed) {
                    throw new java.io.InterruptedIOException("closed");
                }
                socket.connect(new InetSocketAddress(open.host, open.port), open.connectMs);
                socket.setSoTimeout(open.connectMs);
                socket.setTcpNoDelay(true);
                SSLSocket tls = (SSLSocket) HttpWorker.Tls12.FACTORY.createSocket(socket, open.host, open.port, true);
                SSLParameters parameters = tls.getSSLParameters();
                parameters.setEndpointIdentificationAlgorithm("HTTPS");
                parameters.setServerNames(Collections.singletonList(new SNIHostName(open.host)));
                tls.setSSLParameters(parameters);
                tls.startHandshake();
                if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(open.host, tls.getSession())) {
                    throw new SSLPeerUnverifiedException("host");
                }
                out = tls.getOutputStream();
                out.write(frame, open.requestOffset, open.requestLength);
                out.flush();
                Arrays.fill(frame, (byte) 0);
                in = new BufferedInputStream(tls.getInputStream(), CHUNK);
                byte[] header = WsHandshake.readHeader(in);
                status = WsHandshake.check(header, open.key);
                Arrays.fill(header, (byte) 0);
                if (status == 101) {
                    socket.setSoTimeout(0);
                }
            } catch (WsHandshake.Refused refused) {
                in = null;
                status = WsHandshake.REFUSED;
            } catch (Throwable failure) {
                Arrays.fill(frame, (byte) 0);
                close();
                answer(openId, HttpFrame.statusOf(failure, false), null);
                return;
            }
            if (status != 101 || closed) {
                close();
                answer(openId, status == WsHandshake.REFUSED ? IoFrame.WS_HANDSHAKE
                        : closed && status == 101 ? IoFrame.WS_CLOSED : IoFrame.OK, WsHandshake.answer(status));
                return;
            }
            try {
                daemon(this::answerReads, "ws-read").start();
                daemon(this::writeAll, "ws-write").start();
            } catch (Throwable notRun) {
                close();
                answer(openId, IoFrame.OTHER, null);
                return;
            }
            answer(openId, IoFrame.OK, WsHandshake.answer(101));
            readSocket(in);
        }

        /** The socket's bytes into chunks until the stream ends or the socket is closed. */
        private void readSocket(InputStream in) {
            try {
                while (!closed) {
                    byte[] buffer = new byte[CHUNK];
                    int length = in.read(buffer);
                    if (length < 0) {
                        break;
                    }
                    byte[] chunk = Arrays.copyOf(buffer, length);
                    Arrays.fill(buffer, (byte) 0);
                    while (!closed && !chunks.offer(chunk, 1, TimeUnit.SECONDS)) {
                        // Full: Rust reads about once a second; TCP holds the rest meanwhile.
                    }
                }
            } catch (Throwable broken) {
                // The stream ended badly or the socket was closed: the reads say WS_CLOSED from now on.
            }
            ended = true;
            // Wakes a waiting read; when the chunks fill every place, `ended` alone says the end.
            chunks.offer(END);
        }

        boolean read(long id, int max, int waitMs) {
            if (closed) {
                return false;
            }
            held.add(id);
            if (!reads.offer(new Read(id, max, waitMs))) {
                held.remove(id);
                return false;
            }
            return true;
        }

        boolean write(long id, byte[] frame) {
            if (closed) {
                return false;
            }
            held.add(id);
            if (!writes.offer(new Write(id, frame))) {
                held.remove(id);
                return false;
            }
            return true;
        }

        /** Answers the reads (class doc); closes the connection when none came for {@link #IDLE_MS}. */
        private void answerReads() {
            try {
                while (true) {
                    Read read = reads.poll(IDLE_MS, TimeUnit.MILLISECONDS);
                    if (read == null) {
                        if (closed) {
                            break;
                        }
                        close();
                        continue;
                    }
                    if (read == STOP_READ) {
                        break;
                    }
                    if (closed || (ended && chunks.isEmpty())) {
                        done(read.id, IoFrame.WS_CLOSED, null);
                        continue;
                    }
                    byte[] first = chunks.poll(read.waitMs, TimeUnit.MILLISECONDS);
                    if (first == null) {
                        done(read.id, closed || ended ? IoFrame.WS_CLOSED : IoFrame.OK, new byte[0]);
                        continue;
                    }
                    if (first == END) {
                        chunks.offer(END);
                        done(read.id, IoFrame.WS_CLOSED, null);
                        continue;
                    }
                    List<byte[]> parts = new ArrayList<>();
                    parts.add(first);
                    int total = first.length;
                    while (true) {
                        byte[] more = chunks.peek();
                        if (more == null || more == END || total + more.length > read.max) {
                            break;
                        }
                        parts.add(chunks.poll());
                        total += more.length;
                    }
                    byte[] bytes = new byte[total];
                    int at = 0;
                    for (byte[] part : parts) {
                        System.arraycopy(part, 0, bytes, at, part.length);
                        at += part.length;
                        Arrays.fill(part, (byte) 0);
                    }
                    done(read.id, IoFrame.OK, bytes);
                }
            } catch (Throwable ended_) {
                close();
            }
            for (Read left; (left = reads.poll()) != null; ) {
                if (left != STOP_READ) {
                    done(left.id, IoFrame.WS_CLOSED, null);
                }
            }
            for (byte[] chunk; (chunk = chunks.poll()) != null; ) {
                Arrays.fill(chunk, (byte) 0);
            }
        }

        /** Sends the writes in order; a failed one closes the connection. */
        private void writeAll() {
            try {
                while (true) {
                    Write write = writes.poll(1, TimeUnit.SECONDS);
                    if (write == null) {
                        if (closed) {
                            break;
                        }
                        continue;
                    }
                    if (write == STOP_WRITE) {
                        break;
                    }
                    int status;
                    if (closed) {
                        status = IoFrame.WS_CLOSED;
                    } else {
                        try {
                            out.write(write.frame, IoFrame.HEADER + 8, write.frame.length - IoFrame.HEADER - 8);
                            out.flush();
                            status = IoFrame.OK;
                        } catch (Throwable failed) {
                            status = IoFrame.HTTP_NET;
                            close();
                        }
                    }
                    Arrays.fill(write.frame, (byte) 0);
                    done(write.id, status, null);
                }
            } catch (Throwable ended_) {
                close();
            }
            for (Write left; (left = writes.poll()) != null; ) {
                if (left != STOP_WRITE) {
                    Arrays.fill(left.frame, (byte) 0);
                    done(left.id, IoFrame.WS_CLOSED, null);
                }
            }
        }

        /** Answers a read or a write and lets go of its id (a cancel finds it until then). */
        private void done(long id, int status, byte[] body) {
            try {
                answer(id, status, body);
            } finally {
                held.remove(id);
            }
        }

        /** Closes the TCP socket at once and wakes the threads (class doc). Idempotent. */
        void close() {
            synchronized (LOCK) {
                CONNS.remove(openId);
            }
            if (closed) {
                return;
            }
            closed = true;
            Socket socket = raw;
            if (socket != null) {
                try {
                    socket.close();
                } catch (Throwable ignored) {
                    // Nothing to report: the socket is gone either way.
                }
            }
            reads.offer(STOP_READ);
            writes.offer(STOP_WRITE);
        }
    }
}
