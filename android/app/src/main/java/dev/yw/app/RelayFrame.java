package dev.yw.app;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

/**
 * The typed frames between the in-app browser's process {@code :browser} and the main process (spec/15 §7.4, §7.6,
 * §5.4; 2026-12-05 A4-6, §18 103). Each frame is one oneway Binder transaction whose code is the frame's kind; its
 * body is a fixed sequence of primitive values read with bounds, never a {@code Parcelable}, {@code Bundle} or a class
 * name (the main process holds the DEK and reads only ints and byte arrays here). The Android end ({@code
 * BrowserLink}, {@code WalletService}) gives this class a {@link Reader} or {@link Writer} over the transaction's
 * Parcel; the JVM tests give it arrays. Platform-neutral: tested by the JVM runner.
 *
 * <p>{@code :browser} → main: {@link #COUNT} (its started Activities, an absolute number), {@link #TAB_OPEN},
 * {@link #TAB_CLOSE}, {@link #GEN_UP} (a new document of a tab: its first message), {@link #CANCEL} (a document's
 * generation ended without a new one yet: the page's pending requests end as a page cancel), {@link #MESSAGE} (a page
 * message that {@code :browser} accepted: tab, generation, WebView's sourceOrigin and the text). The link's first
 * frame, HELLO, carries {@code :browser}'s own binder and is read by the service itself. Main → {@code :browser}:
 * {@link #CONFIG} (the localhost toggle, the compatibility modes and the texts the browser draws: main pushes them,
 * {@code :browser} holds no text of its own) and {@link #REPLY} (a text for one document).
 *
 * <p>2026-12-17 (spec/15 §7.1, §18 144): {@code :browser} → main also {@link #VISIT} (the origin of a tab's committed
 * page, for the wallet's visited sites) and {@link #FORGET} (the address bar's {@code ✕} on a suggested site); CONFIG
 * also carries the address bar's suggestions ({@link #sites}, {@link BrowserSuggest}'s form, in a text's form: inline
 * up to {@link #INLINE_MAX}, shared above).
 *
 * <p>A text larger than {@link #INLINE_MAX} goes in a read-only {@code SharedMemory} region (the Binder buffer is about
 * 1 MB for the whole process, and one oneway call failed at 0.5 MB, P0-9 F9-4): its size must be the stated length
 * exactly, and the reader copies it once — what is read after the copy is the copy, so a later change of the region
 * changes nothing. A text of at most {@link #INLINE_MAX} bytes is always inline, a larger one always shared: one form
 * per size.
 */
final class RelayFrame {
    /** The service binder's frames from {@code :browser} (Binder transaction codes, FIRST_CALL_TRANSACTION = 1). */
    static final int HELLO = 1;
    static final int COUNT = 2;
    static final int TAB_OPEN = 3;
    static final int TAB_CLOSE = 4;
    static final int GEN_UP = 5;
    static final int CANCEL = 6;
    static final int MESSAGE = 7;
    /**
     * A bookmark (2026-12-07 A4-11, spec/15 §7.1): the committed https address of a tab, printable ASCII of at most
     * {@link #BOOKMARK_MAX} bytes, for the wallet's sealed bookmarks (Rust checks it again by the address bar's rules).
     */
    static final int BOOKMARK = 8;
    /**
     * A WalletConnect pairing link a page of the tab followed after a tap (2026-12-11 A7-3, spec/15 §12.2 ③): a
     * {@code wc:} link of printable ASCII of at most {@link PairLink#UNITS_MAX} bytes. The main process holds it for Rust
     * ({@link PairLink}), which only prefills the panel with it.
     */
    static final int WC_LINK = 9;
    /**
     * A visited site (2026-12-17, spec/15 §7.1, §18 144): the {@code https} origin of a tab's committed top-level page,
     * printable ASCII of at most {@link #ORIGIN_MAX} bytes; Rust checks it again and keeps it only while unlocked.
     */
    static final int VISIT = 10;
    /** The address bar's {@code ✕} on a suggested visited site (2026-12-17): its origin, as {@link #VISIT}'s. */
    static final int FORGET = 11;
    /** {@code :browser}'s binder's frames from the main process. */
    static final int CONFIG = 21;
    static final int REPLY = 22;

    /** A text's form: inline in the transaction, or in a shared memory region. */
    static final int INLINE = 0;
    static final int SHARED = 1;
    /** The largest inline text (far below the process's Binder buffer, so several frames can be in flight). */
    static final int INLINE_MAX = 64 * 1024;
    /**
     * The largest page message (spec/05 §2.9 REQUEST_LIMITS maxBytes, UTF-8): {@code :browser} answers a larger one in
     * place with -32600 (§7.6) and never relays it.
     */
    static final int MESSAGE_MAX = 1_048_576;
    /** The largest text for a page: a response of at most RESPONSE maxBytes in its port wrapper. */
    static final int REPLY_MAX = MESSAGE_MAX + 4096;
    /** The longest sourceOrigin (spec/05 §4.7: 256 B, ASCII). */
    static final int ORIGIN_MAX = 256;
    /** The compatibility modes' words ({@code <EVM>,<Solana>,<Bitcoin>}, spec/05 §2.12 Android). */
    static final int MODES_MAX = 64;
    /** The browser's texts (UTF-8, from the main process's catalogues; A4-8 fills them). */
    static final int TEXTS_MAX = 64 * 1024;
    /** The longest bookmark address (yw-engine {@code browser::bookmark::URL_MAX}). */
    static final int BOOKMARK_MAX = 2048;
    /**
     * The shortest time between two {@link #BOOKMARK} frames the main process takes (2026-12-07 A4-11 review, spec/15
     * §18 111 (6)): a person presses the button; anything faster is dropped before it is read.
     */
    static final long BOOKMARK_GAP_MS = 1_000;
    /**
     * The shortest time between two {@link #VISIT} frames, and between two {@link #FORGET} frames, the main process
     * takes (2026-12-17): {@code :browser} sends a tab's origin only after it stayed {@link
     * BrowserSuggest#VISIT_SETTLE_MS}; anything faster is dropped before it is read.
     */
    static final long VISIT_GAP_MS = 250;
    /** The most started browser Activities a count may name. */
    static final int COUNT_MAX = 64;
    /** {@link #CONFIG} flag: the localhost toggle (spec/05 §4.6) is on. */
    static final int FLAG_LOCALHOST = 1;
    /** {@link #CONFIG} flag: WebView Safe Browsing is on (spec/15 §7.3; 2026-12-06 A4-8b). */
    static final int FLAG_SAFE_BROWSING = 2;
    /**
     * {@link #CONFIG} flag: clear the browser's site data before anything else of this CONFIG (spec/15 §7.3;
     * 2026-12-06 A4-8b). The main process sets it on one CONFIG per new wipe count of Rust's {@code b_config}.
     */
    static final int FLAG_WIPE = 4;
    /**
     * {@link #CONFIG} flag: the in-app browser's first-run notice was acknowledged in the wallet (spec/15 §7.4;
     * 2026-12-07 A4-11). Without it {@code :browser} opens no first tab: a browser Activity the system brings back
     * from the recent apps closes, so no page shows before the notice.
     */
    static final int FLAG_NOTICE = 8;
    /** Every {@link #CONFIG} flag; any other bit refuses the frame. */
    static final int CONFIG_FLAGS = FLAG_LOCALHOST | FLAG_SAFE_BROWSING | FLAG_WIPE | FLAG_NOTICE;

    /** The primitive reads of one transaction. A failed read sets the reader bad; the frame is then refused. */
    interface Reader {
        /** The next int (bad when none is left). */
        int i32();

        /** The next inline byte array, which must be exactly {@code length} bytes (null and bad otherwise). */
        byte[] inline(int length);

        /** The next shared region, exactly {@code length} bytes, copied once (null and bad otherwise). */
        byte[] shared(int length);

        /** Whether every value was read and none failed. */
        boolean clean();
    }

    /** The primitive writes of one transaction. */
    interface Writer {
        void i32(int value);

        void inline(byte[] bytes);

        /** Writes {@code bytes} as a read-only shared region (false when it could not be made). */
        boolean shared(byte[] bytes);
    }

    final int kind;
    final int tab;
    final int gen;
    final int count;
    final int flags;
    /** {@link #MESSAGE}: WebView's sourceOrigin, printable ASCII. */
    final byte[] origin;
    /** {@link #MESSAGE}, {@link #REPLY}: the text, strict UTF-8. */
    final byte[] text;
    /** {@link #CONFIG}: the compatibility modes, lowercase ASCII words and commas. */
    final byte[] modes;
    /** {@link #CONFIG}: the browser's texts, strict UTF-8. */
    final byte[] texts;
    /** {@link #CONFIG}: the address bar's suggestions ({@link BrowserSuggest}'s form; empty: none; 2026-12-17). */
    final byte[] sites;

    private RelayFrame(int kind, int tab, int gen, int count, int flags, byte[] origin, byte[] text, byte[] modes,
            byte[] texts, byte[] sites) {
        this.kind = kind;
        this.tab = tab;
        this.gen = gen;
        this.count = count;
        this.flags = flags;
        this.origin = origin;
        this.text = text;
        this.modes = modes;
        this.texts = texts;
        this.sites = sites;
    }

    static RelayFrame count(int count) {
        return new RelayFrame(COUNT, 0, 0, count, 0, null, null, null, null, null);
    }

    static RelayFrame tab(int kind, int tab) {
        return new RelayFrame(kind, tab, 0, 0, 0, null, null, null, null, null);
    }

    static RelayFrame generation(int kind, int tab, int gen) {
        return new RelayFrame(kind, tab, gen, 0, 0, null, null, null, null, null);
    }

    static RelayFrame message(int tab, int gen, byte[] origin, byte[] text) {
        return new RelayFrame(MESSAGE, tab, gen, 0, 0, origin, text, null, null, null);
    }

    static RelayFrame reply(int tab, int gen, byte[] text) {
        return new RelayFrame(REPLY, tab, gen, 0, 0, null, text, null, null, null);
    }

    /** A bookmark: {@code url} in {@link #text} (2026-12-07 A4-11). */
    static RelayFrame bookmark(byte[] url) {
        return new RelayFrame(BOOKMARK, 0, 0, 0, 0, null, url, null, null, null);
    }

    /**
     * Whether a {@link #BOOKMARK} frame at {@code nowMs} is taken when the last one was taken at {@code lastMs} (-1:
     * none): {@link #BOOKMARK_GAP_MS} or more after it (an uptime clock; a clock that went back takes none).
     */
    static boolean bookmarkDue(long lastMs, long nowMs) {
        return lastMs < 0 || (nowMs >= lastMs && nowMs - lastMs >= BOOKMARK_GAP_MS);
    }

    /** Whether {@code url} can go in a {@link #BOOKMARK}: 1 to {@link #BOOKMARK_MAX} bytes of printable ASCII. */
    static boolean bookmarkShape(byte[] url) {
        return url != null && url.length >= 1 && url.length <= BOOKMARK_MAX && printableAscii(url);
    }

    /** A pairing link: {@code link} in {@link #text} (2026-12-11 A7-3). */
    static RelayFrame wcLink(byte[] link) {
        return new RelayFrame(WC_LINK, 0, 0, 0, 0, null, link, null, null, null);
    }

    /** Whether {@code link} can go in a {@link #WC_LINK}: a {@code wc:} link of {@link PairLink#shape}'s form. */
    static boolean wcLinkShape(byte[] link) {
        if (link == null || link.length > PairLink.UNITS_MAX || !printableAscii(link)) {
            return false;
        }
        char[] units = PairLink.units(link);
        boolean shape = PairLink.shape(java.nio.CharBuffer.wrap(units));
        PairLink.wipe(units);
        return shape;
    }

    static RelayFrame config(int flags, byte[] modes, byte[] texts) {
        return config(flags, modes, texts, new byte[0]);
    }

    /** A CONFIG with the address bar's suggestions {@code sites} (2026-12-17; {@link BrowserSuggest}'s form). */
    static RelayFrame config(int flags, byte[] modes, byte[] texts, byte[] sites) {
        return new RelayFrame(CONFIG, 0, 0, 0, flags, null, null, modes, texts, sites);
    }

    /** This CONFIG with {@code set} flags (2026-12-06 A4-8b: {@link #FLAG_WIPE} on one, off on the kept copy). */
    RelayFrame withFlags(int set) {
        return config(set, modes, texts, sites);
    }

    /** A visited site (2026-12-17): {@code origin} in {@link #text}. */
    static RelayFrame visit(byte[] origin) {
        return new RelayFrame(VISIT, 0, 0, 0, 0, null, origin, null, null, null);
    }

    /** The address bar's {@code ✕} on a visited site (2026-12-17): {@code origin} in {@link #text}. */
    static RelayFrame forget(byte[] origin) {
        return new RelayFrame(FORGET, 0, 0, 0, 0, null, origin, null, null, null);
    }

    /**
     * Whether a {@link #VISIT} or {@link #FORGET} frame at {@code nowMs} is taken when the last of its kind was taken at
     * {@code lastMs} (-1: none): {@link #VISIT_GAP_MS} or more after it (an uptime clock; a clock that went back takes
     * none).
     */
    static boolean visitDue(long lastMs, long nowMs) {
        return lastMs < 0 || (nowMs >= lastMs && nowMs - lastMs >= VISIT_GAP_MS);
    }

    /** Whether {@code origin} can go in a {@link #VISIT} or {@link #FORGET}: an https origin's printable ASCII. */
    static boolean originShape(byte[] origin) {
        return origin != null && origin.length > "https://".length() && origin.length <= ORIGIN_MAX
                && printableAscii(origin)
                && BrowserSuggest.originBytes(new String(origin, StandardCharsets.US_ASCII)) != null;
    }

    /**
     * The CONFIG the main process sends for Rust's newest {@code frame} while {@code kept} is the one it kept before,
     * or null (2026-12-06 A4-8b review: was inline in {@code WalletService.Relay.config}): a wipe that was not
     * delivered yet stays on.
     */
    static RelayFrame carryWipe(RelayFrame frame, RelayFrame kept) {
        boolean wipe = (frame.flags & FLAG_WIPE) != 0 || (kept != null && (kept.flags & FLAG_WIPE) != 0);
        return frame.withFlags(wipe ? frame.flags | FLAG_WIPE : frame.flags & ~FLAG_WIPE);
    }

    /**
     * What the main process keeps of the CONFIG {@code out} after one send (2026-12-06 A4-8b review): without
     * {@link #FLAG_WIPE} once delivered (a new {@code :browser} life does not get it again — {@link WipeMarker}
     * covers a delivered CONFIG that {@code :browser} did not apply), unchanged when not.
     */
    static RelayFrame keptAfter(RelayFrame out, boolean delivered) {
        return delivered ? out.withFlags(out.flags & ~FLAG_WIPE) : out;
    }

    /** Whether {@code kind} is a frame {@code :browser} sends to the main process (HELLO is the service's own). */
    static boolean toMain(int kind) {
        return kind >= COUNT && kind <= FORGET;
    }

    /** Whether {@code kind} is a frame the main process sends to {@code :browser}. */
    static boolean toBrowser(int kind) {
        return kind == CONFIG || kind == REPLY;
    }

    /**
     * Reads the body of a frame of {@code kind}; null when the kind is unknown, a value is out of its bounds, a text is
     * not strict UTF-8, a value is missing or more data follows (the frame is then dropped whole).
     */
    static RelayFrame read(int kind, Reader in) {
        RelayFrame frame = body(kind, in);
        return frame != null && in.clean() ? frame : null;
    }

    private static RelayFrame body(int kind, Reader in) {
        switch (kind) {
            case COUNT: {
                int count = in.i32();
                return count >= 0 && count <= COUNT_MAX ? count(count) : null;
            }
            case TAB_OPEN:
            case TAB_CLOSE: {
                int tab = in.i32();
                return tab > 0 ? tab(kind, tab) : null;
            }
            case GEN_UP:
            case CANCEL: {
                int tab = in.i32();
                int gen = in.i32();
                return tab > 0 && gen > 0 ? generation(kind, tab, gen) : null;
            }
            case MESSAGE: {
                int tab = in.i32();
                int gen = in.i32();
                if (tab <= 0 || gen <= 0) {
                    return null;
                }
                int originLength = in.i32();
                if (originLength < 1 || originLength > ORIGIN_MAX) {
                    return null;
                }
                byte[] origin = in.inline(originLength);
                if (origin == null || !printableAscii(origin)) {
                    return null;
                }
                byte[] text = text(in, MESSAGE_MAX);
                return text == null ? null : message(tab, gen, origin, text);
            }
            case REPLY: {
                int tab = in.i32();
                int gen = in.i32();
                if (tab <= 0 || gen <= 0) {
                    return null;
                }
                byte[] text = text(in, REPLY_MAX);
                return text == null ? null : reply(tab, gen, text);
            }
            case BOOKMARK: {
                int length = in.i32();
                if (length < 1 || length > BOOKMARK_MAX) {
                    return null;
                }
                byte[] url = in.inline(length);
                return bookmarkShape(url) ? bookmark(url) : null;
            }
            case WC_LINK: {
                int length = in.i32();
                if (length < 4 || length > PairLink.UNITS_MAX) {
                    return null;
                }
                byte[] link = in.inline(length);
                if (wcLinkShape(link)) {
                    return wcLink(link);
                }
                ClipText.wipe(link);
                return null;
            }
            case VISIT:
            case FORGET: {
                int length = in.i32();
                if (length < 1 || length > ORIGIN_MAX) {
                    return null;
                }
                byte[] origin = in.inline(length);
                if (!originShape(origin)) {
                    return null;
                }
                return kind == VISIT ? visit(origin) : forget(origin);
            }
            case CONFIG: {
                int flags = in.i32();
                if ((flags & ~CONFIG_FLAGS) != 0) {
                    return null;
                }
                int modesLength = in.i32();
                if (modesLength < 0 || modesLength > MODES_MAX) {
                    return null;
                }
                byte[] modes = in.inline(modesLength);
                if (modes == null || !modeWords(modes)) {
                    return null;
                }
                int textsLength = in.i32();
                if (textsLength < 0 || textsLength > TEXTS_MAX) {
                    return null;
                }
                byte[] texts = in.inline(textsLength);
                if (texts == null || !utf8(texts)) {
                    return null;
                }
                // 2026-12-17: the address bar's suggestions, in a text's form.
                byte[] sites = text(in, BrowserSuggest.SITES_MAX);
                return sites != null && BrowserSuggest.parse(sites) != null ? config(flags, modes, texts, sites) : null;
            }
            default:
                return null;
        }
    }

    /** A text: its form, its length (one form per size) and its bytes, strict UTF-8. */
    private static byte[] text(Reader in, int max) {
        int form = in.i32();
        int length = in.i32();
        byte[] bytes;
        if (form == INLINE && length >= 0 && length <= INLINE_MAX) {
            bytes = in.inline(length);
        } else if (form == SHARED && length > INLINE_MAX && length <= max) {
            bytes = in.shared(length);
        } else {
            return null;
        }
        return bytes != null && utf8(bytes) ? bytes : null;
    }

    /** Writes the body of this frame (its kind is the transaction code); false when a shared region failed. */
    boolean write(Writer out) {
        switch (kind) {
            case COUNT:
                out.i32(count);
                return true;
            case TAB_OPEN:
            case TAB_CLOSE:
                out.i32(tab);
                return true;
            case GEN_UP:
            case CANCEL:
                out.i32(tab);
                out.i32(gen);
                return true;
            case MESSAGE:
                out.i32(tab);
                out.i32(gen);
                out.i32(origin.length);
                out.inline(origin);
                return writeText(out, text);
            case REPLY:
                out.i32(tab);
                out.i32(gen);
                return writeText(out, text);
            case BOOKMARK:
            case WC_LINK:
            case VISIT:
            case FORGET:
                out.i32(text.length);
                out.inline(text);
                return true;
            case CONFIG:
                out.i32(flags);
                out.i32(modes.length);
                out.inline(modes);
                out.i32(texts.length);
                out.inline(texts);
                return writeText(out, sites);
            default:
                return false;
        }
    }

    private static boolean writeText(Writer out, byte[] text) {
        if (text.length <= INLINE_MAX) {
            out.i32(INLINE);
            out.i32(text.length);
            out.inline(text);
            return true;
        }
        out.i32(SHARED);
        out.i32(text.length);
        return out.shared(text);
    }

    static boolean printableAscii(byte[] bytes) {
        for (byte b : bytes) {
            if (b < 0x21 || b > 0x7e) {
                return false;
            }
        }
        return true;
    }

    /** Lowercase ASCII words joined by commas, or nothing. */
    static boolean modeWords(byte[] bytes) {
        for (byte b : bytes) {
            if (!(b >= 'a' && b <= 'z') && b != ',') {
                return false;
            }
        }
        return true;
    }

    /** Strict UTF-8 (no malformed or unpaired surrogate sequence). */
    static boolean utf8(byte[] bytes) {
        try {
            StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes));
            return true;
        } catch (CharacterCodingException bad) {
            return false;
        }
    }

    /**
     * A page text as strict UTF-8, or null when it holds an unpaired surrogate (a page can hand the listener object any
     * string; the bridge's JSON.stringify writes none). The caller first refuses a text of more than its byte limit in
     * UTF-16 units (each unit is at least one UTF-8 byte), so this never encodes more than about three times the limit.
     */
    static byte[] encode(String text) {
        try {
            ByteBuffer buffer = StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(text));
            byte[] bytes = new byte[buffer.remaining()];
            buffer.get(bytes);
            return bytes;
        } catch (CharacterCodingException bad) {
            return null;
        }
    }
}
