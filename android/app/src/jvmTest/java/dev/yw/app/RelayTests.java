package dev.yw.app;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * The JVM tests of the in-app browser's relay (spec/15 §7.4-§7.6, §5.4; 2026-12-05 A4-6): the frame codec, the page
 * texts {@code :browser} reads, the origin rule, the generations and the started count. Run from {@link JvmTests}.
 */
final class RelayTests {
    private RelayTests() {}

    private static void check(boolean condition, String what) {
        JvmTests.check(condition, what);
    }

    /** A Parcel stand-in: what a Writer wrote, read back by the Reader in the same order and form. */
    static final class Tape implements RelayFrame.Reader, RelayFrame.Writer {
        final List<Object[]> items = new ArrayList<>();
        private int at;
        private boolean bad;
        boolean sharedOk = true;

        @Override
        public void i32(int value) {
            items.add(new Object[] {"i", value});
        }

        @Override
        public void inline(byte[] bytes) {
            items.add(new Object[] {"b", bytes.clone()});
        }

        @Override
        public boolean shared(byte[] bytes) {
            items.add(new Object[] {"s", bytes.clone()});
            return sharedOk;
        }

        private Object[] next(String tag) {
            if (bad || at >= items.size() || !items.get(at)[0].equals(tag)) {
                bad = true;
                return null;
            }
            return items.get(at++);
        }

        @Override
        public int i32() {
            Object[] item = next("i");
            return item == null ? -1 : (Integer) item[1];
        }

        @Override
        public byte[] inline(int length) {
            Object[] item = next("b");
            if (item == null || ((byte[]) item[1]).length != length) {
                bad = true;
                return null;
            }
            return ((byte[]) item[1]).clone();
        }

        @Override
        public byte[] shared(int length) {
            Object[] item = next("s");
            if (item == null || ((byte[]) item[1]).length != length) {
                bad = true;
                return null;
            }
            return ((byte[]) item[1]).clone();
        }

        @Override
        public boolean clean() {
            return !bad && at == items.size();
        }

        Tape again() {
            Tape copy = new Tape();
            copy.items.addAll(items);
            return copy;
        }

        String forms() {
            StringBuilder out = new StringBuilder();
            for (Object[] item : items) {
                out.append(item[0]);
            }
            return out.toString();
        }
    }

    private static RelayFrame roundTrip(RelayFrame frame) {
        Tape tape = new Tape();
        check(frame.write(tape), "written");
        return RelayFrame.read(frame.kind, tape);
    }

    private static byte[] text(int length, char fill) {
        byte[] bytes = new byte[length];
        Arrays.fill(bytes, (byte) fill);
        return bytes;
    }

    private static Tape tape(Object... items) {
        Tape tape = new Tape();
        for (Object item : items) {
            if (item instanceof Integer) {
                tape.i32((Integer) item);
            } else if (item instanceof byte[]) {
                tape.inline((byte[]) item);
            } else {
                tape.shared((byte[]) ((Object[]) item)[0]);
            }
        }
        return tape;
    }

    private static Object[] sharedItem(byte[] bytes) {
        return new Object[] {bytes};
    }

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    /** Every frame round-trips, and the reader gives back what was written. */
    static void codecRoundTrip() {
        RelayFrame count = roundTrip(RelayFrame.count(3));
        check(count != null && count.kind == RelayFrame.COUNT && count.count == 3, "count");
        check(roundTrip(RelayFrame.count(0)).count == 0, "count 0");
        RelayFrame open = roundTrip(RelayFrame.tab(RelayFrame.TAB_OPEN, 7));
        check(open != null && open.tab == 7, "tab open");
        check(roundTrip(RelayFrame.tab(RelayFrame.TAB_CLOSE, 7)).kind == RelayFrame.TAB_CLOSE, "tab close");
        RelayFrame up = roundTrip(RelayFrame.generation(RelayFrame.GEN_UP, 7, 2));
        check(up != null && up.tab == 7 && up.gen == 2, "gen up");
        check(roundTrip(RelayFrame.generation(RelayFrame.CANCEL, 7, 2)).kind == RelayFrame.CANCEL, "cancel");
        byte[] origin = ascii("https://example.com");
        byte[] small = "{\"a\":\"é\"}".getBytes(StandardCharsets.UTF_8);
        RelayFrame message = roundTrip(RelayFrame.message(7, 2, origin, small));
        check(message != null && Arrays.equals(message.origin, origin) && Arrays.equals(message.text, small), "message");
        byte[] big = text(600_000, 'x');
        RelayFrame shared = roundTrip(RelayFrame.message(7, 2, origin, big));
        check(shared != null && Arrays.equals(shared.text, big), "a shared message");
        RelayFrame reply = roundTrip(RelayFrame.reply(7, 2, small));
        check(reply != null && Arrays.equals(reply.text, small), "reply");
        RelayFrame config = roundTrip(RelayFrame.config(RelayFrame.FLAG_LOCALHOST, ascii("off,metamask,off"),
                "{\"x\":\"€\"}".getBytes(StandardCharsets.UTF_8)));
        check(config != null && config.flags == 1 && new String(config.modes, StandardCharsets.US_ASCII)
                .equals("off,metamask,off"), "config");
        check(roundTrip(RelayFrame.config(0, new byte[0], new byte[0])) != null, "an empty config");
        // 2026-12-06 A4-8b: Safe Browsing and the wipe are CONFIG flags; any other bit refuses the frame.
        // 2026-12-07 A4-11: 8 is the first-run notice's acknowledgement (before, the first unknown bit).
        RelayFrame flagged = roundTrip(RelayFrame.config(RelayFrame.CONFIG_FLAGS, ascii("off,off,off"), new byte[0]));
        check(flagged != null && flagged.flags == 15, "every CONFIG flag");
        check(roundTrip(RelayFrame.config(16, ascii("off,off,off"), new byte[0])) == null, "an unknown flag");
        // 2026-12-07 A4-11: a bookmark, :browser to main.
        RelayFrame bookmark = roundTrip(RelayFrame.bookmark(ascii("https://example.com/a?b#c")));
        check(bookmark != null && bookmark.kind == RelayFrame.BOOKMARK
                && "https://example.com/a?b#c".equals(new String(bookmark.text, StandardCharsets.US_ASCII)), "bookmark");
        check(RelayFrame.toMain(RelayFrame.BOOKMARK), "a bookmark goes to main");
        check(RelayFrame.toMain(RelayFrame.MESSAGE) && !RelayFrame.toMain(RelayFrame.REPLY)
                && !RelayFrame.toMain(RelayFrame.HELLO) && !RelayFrame.toMain(RelayFrame.CONFIG), "to main");
        check(RelayFrame.toBrowser(RelayFrame.REPLY) && RelayFrame.toBrowser(RelayFrame.CONFIG)
                && !RelayFrame.toBrowser(RelayFrame.MESSAGE), "to the browser");
    }

    /**
     * 2026-12-17 (spec/15 §7.1, §18 144): VISIT and FORGET carry an https origin's printable ASCII, go to main only and
     * are dropped whole outside their bounds; a CONFIG's suggestions round-trip inline and shared, and a CONFIG whose
     * suggestions do not read is dropped whole.
     */
    static void siteFrames() {
        RelayFrame visit = roundTrip(RelayFrame.visit(ascii("https://app.example:8443")));
        check(visit != null && visit.kind == RelayFrame.VISIT
                && "https://app.example:8443".equals(new String(visit.text, StandardCharsets.US_ASCII)), "visit");
        RelayFrame forget = roundTrip(RelayFrame.forget(ascii("https://app.example")));
        check(forget != null && forget.kind == RelayFrame.FORGET, "forget");
        check(RelayFrame.toMain(RelayFrame.VISIT) && RelayFrame.toMain(RelayFrame.FORGET)
                && !RelayFrame.toBrowser(RelayFrame.VISIT) && !RelayFrame.toMain(12), "to main only");
        for (String bad : new String[] {"https://", "http://localhost:5173", "https://a.example/", "https://a.example?x",
                "https://A.example", "https://a.example:443"}) {
            byte[] bytes = ascii(bad);
            check(RelayFrame.read(RelayFrame.VISIT, tape(bytes.length, bytes)) == null, "refused: " + bad);
        }
        byte[] good = ascii("https://a.example");
        check(RelayFrame.read(RelayFrame.VISIT, tape(good.length + 1, good)) == null, "a length that is not the bytes'");
        check(RelayFrame.read(RelayFrame.FORGET, tape(good.length, good, 1)) == null, "data after the origin");
        byte[] long1 = text(RelayFrame.ORIGIN_MAX + 1, 'a');
        check(RelayFrame.read(RelayFrame.VISIT, tape(long1.length, long1)) == null, "longer than ORIGIN_MAX");
        // A CONFIG's suggestions: inline, and shared above INLINE_MAX.
        byte[] small = ascii("hhttps://a.example\nbhttps://b.example/x");
        RelayFrame config = roundTrip(RelayFrame.config(0, ascii("off,off,off"), ascii("{}"), small));
        check(config != null && Arrays.equals(config.sites, small), "inline suggestions");
        check(Arrays.equals(config.withFlags(RelayFrame.FLAG_WIPE).sites, small), "withFlags keeps them");
        StringBuilder big = new StringBuilder();
        for (int index = 0; index < BrowserSuggest.MARKS_MAX; index++) {
            big.append(index == 0 ? "" : "\n").append("bhttps://m").append(index).append(".example/");
            while (big.length() % 2000 != 0) {
                big.append('a');
            }
        }
        byte[] large = ascii(big.toString());
        check(large.length > RelayFrame.INLINE_MAX && large.length <= BrowserSuggest.SITES_MAX, "a large list");
        Tape tape = new Tape();
        check(RelayFrame.config(0, ascii("off,off,off"), ascii("{}"), large).write(tape), "written");
        check(tape.forms().endsWith("iis"), "shared above INLINE_MAX");
        RelayFrame shared = RelayFrame.read(RelayFrame.CONFIG, tape);
        check(shared != null && Arrays.equals(shared.sites, large), "shared suggestions");
        byte[] bad = ascii("xhttps://a.example");
        check(RelayFrame.read(RelayFrame.CONFIG, tape(0, 3, ascii("off"), 2, ascii("{}"), RelayFrame.INLINE,
                bad.length, bad)) == null, "suggestions that do not read");
        check(RelayFrame.read(RelayFrame.CONFIG, tape(0, 3, ascii("off"), 2, ascii("{}"))) == null,
                "a CONFIG without its suggestions");
    }

    /**
     * 2026-12-11 A7-3 (spec/15 §12.2): a pairing link's shape, the held link (once, wiped, newest only, gone after
     * HOLD_MS), the browser's rate, the inputs Rust decodes (no link in any) and the WC_LINK frame.
     */
    static void pairing() {
        String link = "wc:7f6e504bfad60b485450578e05678ed3e8e8c4751d3c6160be17160d63ec90f9@2?relay-protocol=irn"
                + "&symKey=587d5484ce2a2a6ee3ba1962fdd7e8588e06200c46823bd18fbd67def96ad303";
        check(PairLink.UNITS_MAX == 2_048, "yw-engine walletconnect::pairing::LINK_UNITS_MAX");
        check(PairLink.shape(link) && PairLink.shape("WC:a") && PairLink.shape("wc:" + "a".repeat(2_045)), "links");
        String[] refused = {
            null, "", "wc:", "wc", "https://example.com/", "wc:a b", "wc:é", "wc:a\u0000", " wc:a",
            "wc:" + "a".repeat(2_046), "wcx:a", "intent://x",
        };
        for (String text : refused) {
            check(!PairLink.shape(text), "refused: " + (text == null ? "null" : text.length()));
        }
        PairLink.Inbox inbox = new PairLink.Inbox();
        check(!inbox.offer("https://x", 0) && !inbox.holds(), "no shape, nothing held");
        check(inbox.offer("wc:old", 0) && inbox.offer(link, 10) && inbox.holds(), "the newer one replaces it");
        byte[] taken = inbox.take(10 + PairLink.HOLD_MS - 1);
        check(Arrays.equals(taken, ClipText.utf16le(link)), "taken as UTF-16LE");
        check(inbox.take(20) == null && !inbox.holds(), "taken once");
        inbox.offer(link, 100);
        check(inbox.take(100 + PairLink.HOLD_MS) == null, "gone after HOLD_MS");
        inbox.offer(link, 100);
        check(inbox.take(99) == null, "a clock that went back takes nothing");
        inbox.offer(link, 100);
        inbox.wipe();
        check(!inbox.holds() && inbox.take(100) == null, "wiped");
        check(PairLink.linkDue(-1, 0) && !PairLink.linkDue(0, 999) && PairLink.linkDue(0, 1_000)
                && !PairLink.linkDue(5, 4), "one link a second per source");
        char[] units = PairLink.units(ascii("wc:a"));
        check(new String(units).equals("wc:a"), "units");
        PairLink.wipe(units);
        check(Arrays.equals(units, new char[4]), "units wiped");
        check("{\"t\":\"wc_offer\",\"from\":\"app\"}".equals(new String(UiWire.wcOffer("app"), StandardCharsets.UTF_8))
                && "{\"t\":\"wc_offer\",\"from\":\"browser\"}".equals(new String(UiWire.wcOffer("browser"),
                        StandardCharsets.UTF_8))
                && UiWire.wcOffer("paste") == null && UiWire.wcOffer(null) == null, "wc_offer");
        check("{\"t\":\"wc_got\",\"id\":7}".equals(new String(UiWire.wcGot(7), StandardCharsets.UTF_8)), "wc_got");
        check("{\"t\":\"wc_links\",\"on\":true}".equals(new String(UiWire.wcLinks(true), StandardCharsets.UTF_8)),
                "wc_links");
        RelayFrame sent = roundTrip(RelayFrame.wcLink(ascii(link)));
        check(sent != null && sent.kind == RelayFrame.WC_LINK && link.equals(new String(sent.text,
                StandardCharsets.US_ASCII)), "WC_LINK round trip");
        check(RelayFrame.toMain(RelayFrame.WC_LINK) && !RelayFrame.toBrowser(RelayFrame.WC_LINK), ":browser to main");
        byte[] https = ascii("https://example.com/");
        check(RelayFrame.read(RelayFrame.WC_LINK, tape(https.length, https)) == null, "WC_LINK: no link");
        byte[] longer = ascii("wc:" + "a".repeat(2_046));
        check(RelayFrame.read(RelayFrame.WC_LINK, tape(longer.length, longer)) == null, "WC_LINK: too long");
        byte[] spaced = ascii("wc:a b");
        check(RelayFrame.read(RelayFrame.WC_LINK, tape(spaced.length, spaced)) == null, "WC_LINK: a space");
        check(!RelayFrame.wcLinkShape(null) && RelayFrame.wcLinkShape(ascii("wc:a")), "WC_LINK shape");
    }

    /**
     * 2026-12-11 A7-3 (spec/15 §12.2 ④): the scanner's frame size choice, the Y plane copied by rowStride and
     * pixelStride after its little-endian size, the bounds, and the scanner inputs Rust decodes (no pixel in any).
     */
    static void qrFrames() {
        check(QrFrame.continuousFocus(new int[] {4, 3}, 3, 4) == 3, "video wins regardless of order");
        check(QrFrame.continuousFocus(new int[] {4, 1}, 3, 4) == 4, "continuous picture fallback");
        check(QrFrame.continuousFocus(new int[] {1}, 3, 4) == -1, "no continuous mode");
        check(QrFrame.continuousFocus(null, 3, 4) == -1, "no mode list");
        int[] widths = {1920, 1280, 1280, 640, 4000};
        int[] heights = {1080, 720, 960, 480, 3000};
        check(QrFrame.pick(widths, heights, 1080, 2400, 90) == 1, "portrait cover, prefer HD");
        check(QrFrame.pick(widths, heights, 2400, 1080, 180) == 1, "landscape cover");
        check(QrFrame.pick(widths, heights, 1800, 2400, 270) == 2, "portrait 4:3");
        check(QrFrame.pick(widths, heights, 2400, 1800, 0) == 2, "landscape 4:3");
        check(QrFrame.pick(new int[] {320}, new int[] {240}, 400, 300, 0) == 0, "small fallback");
        check(QrFrame.pick(new int[] {4000, 32}, new int[] {3000, 32}, 400, 300, 0) == -1, "bounds");
        check(java.util.Arrays.equals(QrFrame.fit(1280, 720, 1080, 2400, 90), new int[] {1080, 1920}), "letterbox");
        check(java.util.Arrays.equals(QrFrame.fit(1280, 720, 2400, 1080, 0), new int[] {1920, 1080}), "pillarbox");
        // A 64 x 64 plane with 160-byte rows and a 2-byte pixel stride.
        byte[] plane = new byte[160 * 63 + 2 * 63 + 1];
        for (int row = 0; row < 64; row++) {
            for (int x = 0; x < 64; x++) {
                int at = row * 160 + x * 2;
                if (at < plane.length) {
                    plane[at] = (byte) (row + x);
                }
            }
        }
        byte[] frame = QrFrame.copy(java.nio.ByteBuffer.wrap(plane), 64, 64, 160, 2);
        check(frame != null && frame.length == 4 + 64 * 64 && frame[0] == 64 && frame[1] == 0 && frame[2] == 64
                && frame[3] == 0, "size first, little-endian");
        boolean same = true;
        for (int row = 0; row < 64 && frame != null; row++) {
            for (int x = 0; x < 64; x++) {
                same &= frame[4 + row * 64 + x] == (byte) (row + x);
            }
        }
        check(same, "every luma byte by its strides");
        byte[] packed = new byte[64 * 64];
        Arrays.fill(packed, (byte) 7);
        java.nio.ByteBuffer moved = java.nio.ByteBuffer.wrap(packed);
        moved.position(100);
        check(QrFrame.copy(null, 64, 64, 64, 1) == null, "no plane");
        check(QrFrame.copy(moved, 64, 64, -40_000_000, 35_000_000) == null, "overflowed row size");
        byte[] dense = QrFrame.copy(moved, 64, 64, 64, 1);
        check(dense != null && dense[4] == 7 && dense[4 + 64 * 64 - 1] == 7 && moved.position() == 100,
                "pixel stride 1, the plane's position kept");
        check(QrFrame.copy(java.nio.ByteBuffer.wrap(new byte[64 * 64 - 1]), 64, 64, 64, 1) == null, "a short plane");
        check(QrFrame.copy(java.nio.ByteBuffer.wrap(new byte[63 * 64]), 63, 64, 63, 1) == null, "a side below 64");
        check(QrFrame.copy(java.nio.ByteBuffer.wrap(new byte[64 * 64]), 64, 64, 32, 1) == null, "a row stride too small");
        check("{\"t\":\"q_ready\",\"serial\":2199023255553,\"win\":1,\"secure\":true}".equals(
                new String(UiWire.scanReady(2199023255553L, 1, true), StandardCharsets.UTF_8)), "q_ready");
        check("{\"t\":\"q_got\",\"win\":1,\"id\":9}".equals(new String(UiWire.scanGot(1, 9), StandardCharsets.UTF_8)),
                "q_got");
        check("{\"t\":\"q_end\",\"serial\":5,\"win\":0,\"why\":\"denied\"}".equals(
                new String(UiWire.scanEnd(5, 0, "denied"), StandardCharsets.UTF_8)) && UiWire.scanEnd(5, 0, "x") == null,
                "q_end");
        // 2026-12-11 A7-3 review: a camera open the scanner ended before its device came (취소, Back or a lock within
        // the open's flight) closes that device when it comes and only then ends its thread.
        QrFrame.OpenState early = new QrFrame.OpenState();
        check(!early.cancel() && !early.live() && !early.threadDone(), "ended in flight: the thread waits");
        check(!early.opened() && early.threadDone(), "the late device is closed at once, then the thread ends");
        QrFrame.OpenState running = new QrFrame.OpenState();
        check(running.opened() && running.live() && !running.threadDone(), "opened and kept");
        check(running.cancel() && running.threadDone() && !running.live(), "ended: the device closes, the thread ends");
        QrFrame.OpenState failed = new QrFrame.OpenState();
        failed.failed();
        check(!failed.threadDone() && !failed.cancel() && failed.threadDone(), "a failed open ends with the scanner");
        QrFrame.OpenState erred = new QrFrame.OpenState();
        check(!erred.cancel(), "ended in flight");
        erred.failed();
        check(erred.threadDone(), "an error after the end: the thread ends");
    }

    /** One form per size: up to INLINE_MAX inline, above it shared, and each limit exactly. */
    static void codecForms() {
        byte[] origin = ascii("https://example.com");
        Tape inline = new Tape();
        RelayFrame.message(1, 1, origin, text(RelayFrame.INLINE_MAX, 'a')).write(inline);
        check(inline.forms().equals("iiibiib"), "INLINE_MAX is inline: " + inline.forms());
        Tape shared = new Tape();
        RelayFrame.message(1, 1, origin, text(RelayFrame.INLINE_MAX + 1, 'a')).write(shared);
        check(shared.forms().equals("iiibiis"), "INLINE_MAX + 1 is shared: " + shared.forms());
        // A small text sent shared, a large one inline: refused.
        check(RelayFrame.read(RelayFrame.MESSAGE, tape(1, 1, 19, origin, RelayFrame.SHARED, 3,
                sharedItem(ascii("abc")))) == null, "a small text in shared memory");
        byte[] large = text(RelayFrame.INLINE_MAX + 1, 'a');
        check(RelayFrame.read(RelayFrame.MESSAGE, tape(1, 1, 19, origin, RelayFrame.INLINE, large.length, large))
                == null, "a large text inline");
        byte[] max = text(RelayFrame.MESSAGE_MAX, 'a');
        check(RelayFrame.read(RelayFrame.MESSAGE, tape(1, 1, 19, origin, RelayFrame.SHARED, max.length,
                sharedItem(max))) != null, "MESSAGE_MAX");
        byte[] over = text(RelayFrame.MESSAGE_MAX + 1, 'a');
        check(RelayFrame.read(RelayFrame.MESSAGE, tape(1, 1, 19, origin, RelayFrame.SHARED, over.length,
                sharedItem(over))) == null, "MESSAGE_MAX + 1");
        byte[] replyMax = text(RelayFrame.REPLY_MAX, 'a');
        check(RelayFrame.read(RelayFrame.REPLY, tape(1, 1, RelayFrame.SHARED, replyMax.length, sharedItem(replyMax)))
                != null, "REPLY_MAX");
        // The stated length and the region's size differ: refused (the reader asks for exactly the stated length).
        check(RelayFrame.read(RelayFrame.MESSAGE, tape(1, 1, 19, origin, RelayFrame.SHARED, large.length + 1,
                sharedItem(large))) == null, "a region of another size");
        check(RelayFrame.read(RelayFrame.MESSAGE, tape(1, 1, 19, origin, 2, 3, ascii("abc"))) == null, "a third form");
        Tape failing = new Tape();
        failing.sharedOk = false;
        check(!RelayFrame.message(1, 1, origin, large).write(failing), "a failed region fails the write");
    }

    /** Every bound: a frame outside one is dropped whole. */
    static void codecBounds() {
        byte[] origin = ascii("https://example.com");
        check(RelayFrame.read(RelayFrame.COUNT, tape(-1)) == null, "count -1");
        check(RelayFrame.read(RelayFrame.COUNT, tape(RelayFrame.COUNT_MAX)) != null, "count max");
        check(RelayFrame.read(RelayFrame.COUNT, tape(RelayFrame.COUNT_MAX + 1)) == null, "count above max");
        check(RelayFrame.read(RelayFrame.TAB_OPEN, tape(0)) == null, "tab 0");
        check(RelayFrame.read(RelayFrame.GEN_UP, tape(1, 0)) == null, "gen 0");
        check(RelayFrame.read(RelayFrame.CANCEL, tape(1)) == null, "a missing value");
        check(RelayFrame.read(RelayFrame.COUNT, tape(1, 2)) == null, "data after the frame");
        check(RelayFrame.read(RelayFrame.HELLO, tape(1)) == null && RelayFrame.read(99, tape(1)) == null,
                "a kind the codec does not read");
        check(RelayFrame.read(RelayFrame.MESSAGE, tape(1, 1, 0, new byte[0], RelayFrame.INLINE, 0, new byte[0]))
                == null, "no origin");
        byte[] long257 = text(RelayFrame.ORIGIN_MAX + 1, 'a');
        check(RelayFrame.read(RelayFrame.MESSAGE, tape(1, 1, long257.length, long257, RelayFrame.INLINE, 0,
                new byte[0])) == null, "an origin of 257 bytes");
        byte[] spaced = ascii("https://a b");
        check(RelayFrame.read(RelayFrame.MESSAGE, tape(1, 1, spaced.length, spaced, RelayFrame.INLINE, 0, new byte[0]))
                == null, "an origin with a space");
        check(RelayFrame.read(RelayFrame.MESSAGE, tape(1, 1, 19, ascii("https://example.co"), RelayFrame.INLINE, 0,
                new byte[0])) == null, "an origin of another length than stated");
        byte[] bad = {(byte) 0xff};
        check(RelayFrame.read(RelayFrame.MESSAGE, tape(1, 1, 19, origin, RelayFrame.INLINE, 1, bad)) == null,
                "not UTF-8");
        byte[] surrogate = {(byte) 0xed, (byte) 0xa0, (byte) 0x80};
        check(RelayFrame.read(RelayFrame.MESSAGE, tape(1, 1, 19, origin, RelayFrame.INLINE, 3, surrogate)) == null,
                "an encoded surrogate");
        // 2026-12-06 A4-8b: 2 is Safe Browsing and 4 the wipe now; the first unknown bit is 8 (before, 2 was).
        // 2026-12-07 A4-11: 8 is the notice's acknowledgement; the first unknown bit is 16.
        check(RelayFrame.read(RelayFrame.CONFIG, tape(16, 0, new byte[0], 0, new byte[0])) == null, "an unknown flag");
        // 2026-12-07 A4-11: a bookmark is 1 to BOOKMARK_MAX bytes of printable ASCII, its length as stated.
        byte[] longest = text(RelayFrame.BOOKMARK_MAX, 'a');
        check(RelayFrame.read(RelayFrame.BOOKMARK, tape(longest.length, longest)) != null, "BOOKMARK_MAX");
        byte[] longer = text(RelayFrame.BOOKMARK_MAX + 1, 'a');
        check(RelayFrame.read(RelayFrame.BOOKMARK, tape(longer.length, longer)) == null, "BOOKMARK_MAX + 1");
        check(RelayFrame.read(RelayFrame.BOOKMARK, tape(0, new byte[0])) == null, "an empty bookmark");
        check(RelayFrame.read(RelayFrame.BOOKMARK, tape(spaced.length, spaced)) == null, "a bookmark with a space");
        check(RelayFrame.read(RelayFrame.BOOKMARK, tape(1, bad)) == null, "a bookmark byte above ASCII");
        check(RelayFrame.read(RelayFrame.BOOKMARK, tape(3, ascii("abc"), 1)) == null, "data after the bookmark");
        byte[] upper = ascii("OFF");
        check(RelayFrame.read(RelayFrame.CONFIG, tape(0, 3, upper, 0, new byte[0])) == null, "a capital mode");
        byte[] modes = text(RelayFrame.MODES_MAX + 1, 'a');
        check(RelayFrame.read(RelayFrame.CONFIG, tape(0, modes.length, modes, 0, new byte[0])) == null, "modes too long");
        check(RelayFrame.read(RelayFrame.CONFIG, tape(0, 0, new byte[0], 1, bad)) == null, "texts not UTF-8");
        check(Arrays.equals(RelayFrame.encode("é"), new byte[] {(byte) 0xc3, (byte) 0xa9}), "encode");
        check(RelayFrame.encode("a\ud800b") == null && RelayFrame.encode("\udc00") == null, "an unpaired surrogate");
        check(RelayFrame.encode("\ud83d\ude00").length == 4, "a pair");
    }

    private static final String PORT = "0123456789abcdef0123456789abcdef";
    private static final String NONCE = PORT + PORT;

    /** The port texts and the in-place answer (§7.6). */
    static void pageTexts() {
        String open = "{\"namespace\":\"your-wallet\",\"version\":1,\"kind\":\"port-open\",\"port\":\"" + PORT + "\"}";
        check(PORT.equals(PageText.opened(open)), "port-open");
        check(PageText.closed(open) == null, "not a close");
        check(PORT.equals(PageText.closed(open.replace("port-open", "port-close"))), "port-close");
        check(PageText.opened(open.replace("}", ",\"x\":1}")) == null, "an extra key");
        check(PageText.opened(open.replace("\"version\":1", "\"version\":2")) == null, "another version");
        check(PageText.opened(open.replace(PORT, PORT.toUpperCase())) == null, "capital hex");
        check(PageText.opened(open.replace(PORT, PORT + "0")) == null, "33 hex");
        check(PageText.opened(open + " ".repeat(PageText.PORT_TEXT_MAX)) == null, "too long");
        check(PageText.opened("{") == null && PageText.opened(null) == null, "not JSON");
        Object closed = Json.parse(PageText.portClosed(PORT).getBytes(StandardCharsets.UTF_8));
        check(closed instanceof Map && ((Map<?, ?>) closed).size() == 4 && "port-closed".equals(Json.string(closed, "kind"))
                && PORT.equals(Json.string(closed, "port")), "port-closed");

        String request = "{\"namespace\":\"your-wallet\",\"version\":1,\"kind\":\"request\",\"id\":\"" + PORT
                + "\",\"activationNonce\":\"" + NONCE + "\",\"method\":\"personal_sign\",\"params\":[\""
                + "x".repeat(2000) + "\",{\"id\":\"ffffffffffffffffffffffffffffffff\",\"kind\":\"nested\"}]}";
        String answer = PageText.tooLarge(PORT, request);
        check(answer != null, "an answer");
        Object parsed = Json.parse(answer.getBytes(StandardCharsets.UTF_8));
        check("port-message".equals(Json.string(parsed, "kind")) && PORT.equals(Json.string(parsed, "port")),
                "on the port");
        Object response = ((Map<?, ?>) parsed).get("message");
        check("response".equals(Json.string(response, "kind")) && PORT.equals(Json.string(response, "id"))
                && NONCE.equals(Json.string(response, "activationNonce")), "to the request");
        Object error = ((Map<?, ?>) response).get("error");
        check(Json.number(error, "code", 0) == -32600 && "Request too large.".equals(Json.string(error, "message")),
                "-32600");
        check(PageText.tooLarge(null, request) == null, "no port: no answer");
        check(PageText.tooLarge(PORT, request.replace("\"kind\":\"request\"", "\"kind\":\"event\"")) == null,
                "not a request");
        check(PageText.tooLarge(PORT, request.replace(",\"activationNonce\":\"" + NONCE + "\"", "")) == null,
                "no nonce");
        check(PageText.tooLarge(PORT, request.replace("{\"namespace\"", "{\"id\":\"" + PORT + "\",\"namespace\"")) == null,
                "a repeated id");
        check(PageText.tooLarge(PORT, request.replace("\"id\":", "\"\\u0069d\":")) == null, "an escaped key is another");
        check(PageText.tooLarge(PORT, request + "x") == null, "text after the object");
        check(PageText.tooLarge(PORT, request.substring(0, request.length() - 1)) == null, "an open object");
        check(PageText.tooLarge(PORT, "[" + request + "]") == null, "not an object");
        check(PageText.tooLarge(PORT, "") == null && PageText.tooLarge(PORT, null) == null, "empty");
        check(PageText.tooLarge(PORT, request.replace(PORT + "\",\"activationNonce", "zz\",\"activationNonce")) == null,
                "an id that is not 32 hex");
        String escaped = request.replace("\"x", "\"\\\"x");
        check(PageText.tooLarge(PORT, escaped) != null, "an escaped quote inside a skipped string");
        // Linear in the text: a large request is read once.
        String huge = request.replace("x".repeat(2000), "x".repeat(4 * RelayFrame.MESSAGE_MAX));
        check(PageText.tooLarge(PORT, huge) != null, "a huge request");
        check(PageText.hex(PORT, 32) && !PageText.hex(PORT, 31) && !PageText.hex(null, 32), "hex");
    }

    /** spec/05 §4.7 for https, the loopback origin this tab opened for http, with the toggle. */
    static void originRule() {
        String[] accepted = {"https://example.com", "https://a.b-c_d.example", "https://example.com:8443",
            "https://xn--9n2bp8q.example", "https://localhost", "https://10.0.2.2:18443", "https://a:1",
            "https://a:65535"};
        for (String origin : accepted) {
            check(OriginRule.accept(origin, false, null), "accepted " + origin);
        }
        String[] refused = {null, "null", "", "http://example.com", "https://Example.com", "https://example.com.",
            "https://example.com:443", "https://example.com:0", "https://example.com:65536", "https://example.com:080",
            "https://example.com:", "https://[::1]", "https://user@example.com", "https://example.com/",
            "https://a..b", "https://.a", "https://" + "a".repeat(64) + ".com", "https://ex ample.com",
            "file://", "content://x", "https://" + "a.".repeat(127) + "a", "data:text/html,x"};
        for (String origin : refused) {
            check(!OriginRule.accept(origin, true, null), "refused " + origin);
        }
        // Loopback: the toggle on and the origin this tab opened, nothing else.
        String opened = OriginRule.openedLoopback("http://127.0.0.1:5173/index.html");
        check("http://127.0.0.1:5173".equals(opened), "opened " + opened);
        check(OriginRule.accept("http://127.0.0.1:5173", true, opened), "the opened loopback origin");
        check(!OriginRule.accept("http://127.0.0.1:5173", false, opened), "with the toggle off");
        check(!OriginRule.accept("http://127.0.0.1:5174", true, opened), "another loopback port");
        check(!OriginRule.accept("http://localhost:5173", true, opened), "another loopback host");
        check(!OriginRule.accept("http://127.0.0.1:5173", true, null), "a tab that opened no loopback page");
        check("http://localhost".equals(OriginRule.openedLoopback("http://LOCALHOST:80/")), "default port dropped");
        check(OriginRule.accept("http://localhost", true, "http://localhost"), "no port");
        check(OriginRule.openedLoopback("http://[::1]:5173/") == null, "IPv6 loopback");
        check(OriginRule.openedLoopback("https://127.0.0.1/") == null, "https is not the loopback form");
        check(OriginRule.openedLoopback("http://example.com/") == null, "not loopback");
        check(OriginRule.openedLoopback("http://u@127.0.0.1/") == null, "userinfo");
        check(OriginRule.openedLoopback("http://127.0.0.1:0/") == null, "port 0");
        check(OriginRule.openedLoopback("not a url") == null && OriginRule.openedLoopback(null) == null, "no URL");
        check(!OriginRule.loopback("http://127.0.0.1:80"), "port 80 is written without");
    }

    /** Front when either process has a started Activity, back when neither; the link's death is 0. */
    static void startedCount() {
        StartedCount count = new StartedCount();
        check(count.mainStarted() == StartedCount.FRONT, "main starts: front");
        // A secret window covers the main one: its onStart comes before the main one's onStop.
        check(count.mainStarted() == StartedCount.NONE, "secret starts");
        check(count.mainStopped() == StartedCount.NONE, "main stops: not the background");
        check(count.mainStarted() == StartedCount.NONE && count.mainStopped() == StartedCount.NONE, "back to main");
        // The browser opens over the main Activity: :browser's count comes, then main stops.
        check(count.browser(1) == StartedCount.NONE, "browser starts");
        // 2026-12-05 A4-7 review (spec/15 §18 105 (2)): Screen ticks only while no main Activity does.
        check(!count.browserOnly(), "the main Activity still ticks");
        check(count.mainStopped() == StartedCount.NONE, "main stops while the browser is up: not the background");
        check(count.front(), "browsing is the front");
        check(count.browserOnly(), "only the browser is up: Screen ticks");
        check(count.browser(0) == StartedCount.BACK, "home from the browser: back");
        check(!count.browserOnly(), "in the background nothing ticks");
        check(count.browser(1) == StartedCount.FRONT, "back to the browser: front");
        check(count.browser(0) == StartedCount.BACK, "the link died: back");
        check(count.mainStopped() == StartedCount.NONE, "no count below zero");
        check(count.browser(RelayFrame.COUNT_MAX + 5) == StartedCount.FRONT && count.browserCount() == RelayFrame.COUNT_MAX,
                "capped");
        check(count.browser(-3) == StartedCount.BACK && count.browserCount() == 0, "never below zero");
        check(count.mainStarted() == StartedCount.FRONT, "front again");
    }

    /** A new proxy is a new generation; an ended one never comes back; onPageStarted with the race window. */
    static void generations() {
        DocGenerations gens = new DocGenerations();
        Object a = new Object();
        Object b = new Object();
        Object c = new Object();
        DocGenerations.Step first = gens.message(a, "https://a.example", 0);
        check(first.cancel == 0 && first.up == 1 && first.relay == 1, "the first document");
        DocGenerations.Step again = gens.message(a, "https://a.example", 10);
        check(again.cancel == 0 && again.up == 0 && again.relay == 1, "the same document");
        // A navigation after the race window ends it at onPageStarted.
        check(gens.pageStarted("https://b.example", 5_000) == 1 && gens.current() == 0, "page started ends it");
        check(gens.message(a, "https://a.example", 5_001).relay == 0, "the ended document's late message is dropped");
        DocGenerations.Step second = gens.message(b, "https://b.example", 5_100);
        check(second.cancel == 0 && second.up == 2 && second.relay == 2, "the next document");
        // The new document's message came before its onPageStarted: within RACE_MS the generation stays.
        DocGenerations.Step third = gens.message(c, "https://c.example", 9_000);
        check(third.cancel == 2 && third.up == 3 && third.relay == 3, "a new proxy ends the current one at once");
        check(gens.pageStarted("https://c.example", 9_000 + DocGenerations.RACE_MS - 1) == 0 && gens.current() == 3,
                "inside the race window, the same origin");
        check(gens.pageStarted("https://c.example", 9_000 + DocGenerations.RACE_MS) == 3, "after it");
        check(gens.message(b, "https://b.example", 20_000).relay == 0
                && gens.message(c, "https://c.example", 20_000).relay == 0, "ended stay ended");
        check(gens.pageStarted("https://c.example", 30_000) == 0, "nothing open: nothing ended");
        check(gens.message(null, "https://a.example", 0).relay == 0, "no proxy");
        Object d = new Object();
        gens.message(d, "https://a.example", 40_000);
        check(gens.end() == 4 && gens.end() == 0 && gens.message(d, "https://a.example", 40_001).relay == 0,
                "a renderer gone ends it");
        // A4-6 review: a young generation of another origin than the navigation's is the old document's: it ends.
        Object e = new Object();
        check(gens.message(e, "https://evil.example", 50_000).up == 5, "a request, then a navigation away");
        check(gens.pageStarted("https://good.example", 50_100) == 5 && gens.current() == 0, "another origin: ended young");
        check(gens.message(e, "https://evil.example", 50_200).relay == 0, "and stays ended");
        Object f = new Object();
        gens.message(f, "https://a.example", 60_000);
        check(gens.pageStarted(null, 60_001) == 6, "a URL with no origin ends it");
        Object g = new Object();
        gens.message(g, "https://a.example:8443", 70_000);
        check(gens.pageStarted("https://a.example", 70_001) == 7, "another port is another origin");
        // The tab's memory of proxies is bounded: past it a new document is dropped.
        DocGenerations full = new DocGenerations();
        for (int i = 0; i < DocGenerations.PROXIES_MAX; i++) {
            check(full.message(new Object(), "https://a.example", i).relay == i + 1, "proxy " + i);
        }
        check(full.message(new Object(), "https://a.example", 0).relay == 0, "past PROXIES_MAX");
    }

    /** A stand-in for the main process: its relay's count, as WalletService keeps it, and the app's place. */
    static final class FakeMain implements LinkCore.Wire {
        final StartedCount count = new StartedCount();
        final List<String> places = new ArrayList<>();
        final List<Long> waits = new ArrayList<>();
        int refuseHellos;
        /** The next send that fails: a frame kind and, for COUNT, its value (-1: any). */
        int failKind = -1;
        int failCount = -1;
        boolean linked;
        int dropped;
        int helloes;

        private void place(int change) {
            if (change != StartedCount.NONE) {
                places.add(change == StartedCount.FRONT ? "front" : "back");
            }
        }

        @Override
        public boolean hello() {
            helloes++;
            if (refuseHellos > 0) {
                refuseHellos--;
                return false;
            }
            // WalletService.Relay.hello: a new link first ends the one it had (count 0).
            place(count.browser(0));
            linked = true;
            return true;
        }

        @Override
        public boolean send(RelayFrame frame) {
            check(linked, "nothing is sent on a dropped link");
            if (frame.kind == failKind && (failCount < 0 || frame.count == failCount)) {
                failKind = -1;
                return false;
            }
            if (frame.kind == RelayFrame.COUNT) {
                place(count.browser(frame.count));
            }
            return true;
        }

        @Override
        public void drop() {
            linked = false;
            dropped++;
        }

        @Override
        public void later(long delayMs) {
            waits.add(delayMs);
        }
    }

    static final class FakeTab implements LinkCore.Tab {
        int lost;
        int gen;

        @Override
        public void linkLost() {
            lost++;
        }

        @Override
        public int generation() {
            return gen;
        }
    }

    /**
     * A4-6 review: a control frame that cannot be sent is a lost link, made again by a new HELLO that re-announces the
     * count; so a lost COUNT 0 still takes the main process to the background. A refused HELLO is tried again.
     */
    static void linkCore() {
        FakeMain main = new FakeMain();
        LinkCore core = new LinkCore(main);
        main.count.mainStarted();
        FakeTab tab = new FakeTab();
        check(core.open(tab) == 1, "a tab before the link");
        core.connected();
        check(core.linked() && main.helloes == 1, "linked at the connection");
        core.activityStarted();
        main.count.mainStopped();
        check(main.count.front(), "browsing is the front");
        tab.gen = 3;
        // Home: the COUNT 0 send fails.
        main.failKind = RelayFrame.COUNT;
        main.failCount = 0;
        core.activityStopped();
        check(!core.linked() && main.dropped == 1 && tab.lost == 1, "a failed COUNT is a lost link: ports closed");
        check(main.waits.size() == 1 && main.waits.get(0) == LinkCore.RETRY_FIRST_MS, "a new HELLO is due");
        check(main.count.front(), "the main process has not heard yet");
        core.retry();
        check(core.linked() && main.helloes == 2, "linked again");
        check(!main.count.front() && main.places.get(main.places.size() - 1).equals("back"),
                "the new HELLO ends the old count: the main process reaches the background");
        check(core.relinks == 1 && core.failed == 1, "counted");
        // The browser comes back: the count rises again on the new link.
        core.activityStarted();
        check(main.count.front(), "front again");
        // A failed TAB_CLOSE or GEN_UP is a lost link too, and the HELLO after it announces the tab and its generation.
        main.failKind = RelayFrame.GEN_UP;
        main.failCount = -1;
        core.generation(RelayFrame.GEN_UP, 1, 4);
        check(!core.linked() && tab.lost == 2, "a failed GEN_UP");
        core.retry();
        check(core.linked(), "relinked");
        // While down, a page message is dropped, never queued; a failed one does not relink.
        main.failKind = RelayFrame.MESSAGE;
        check(!core.message(1, 4, new byte[] {'o'}, new byte[] {'x'}) && core.linked(), "a failed message is dropped");
        check(core.message(1, 4, new byte[] {'o'}, new byte[] {'x'}), "the next one goes");
        // A refused HELLO is tried again, waiting longer each time, at most RETRY_MAX_MS.
        main.failKind = RelayFrame.CANCEL;
        core.generation(RelayFrame.CANCEL, 1, 4);
        check(!core.linked(), "down");
        main.refuseHellos = 9;
        main.waits.clear();
        for (int i = 0; i < 9; i++) {
            core.retry();
            check(!core.linked(), "refused " + i);
        }
        check(core.refusedHellos == 9, "refusals counted");
        check(main.waits.get(0) == 500 && main.waits.get(1) == 1_000 && main.waits.get(4) == LinkCore.RETRY_MAX_MS
                && main.waits.get(8) == LinkCore.RETRY_MAX_MS, "backoff " + main.waits);
        core.retry();
        check(core.linked() && main.count.front(), "linked at last, the count announced");
        // The user's onStart tries at once while down; a disconnected service tries nothing.
        main.failKind = RelayFrame.COUNT;
        main.failCount = -1;
        core.activityStopped();
        check(!core.linked(), "down again");
        main.refuseHellos = 1;
        core.activityStarted();
        check(!core.linked() && main.helloes > 0, "onStart tried");
        core.activityStarted();
        check(core.linked(), "onStart tries again at once");
        core.disconnected();
        int waits = main.waits.size();
        int hellos = main.helloes;
        core.retry();
        core.activityStarted();
        check(!core.linked() && main.helloes == hellos && main.waits.size() == waits, "no try while disconnected");
        core.connected();
        check(core.linked(), "the next connection links");
        core.close(1);
        check(core.tabs() == 0, "closed");
        LinkCore full = new LinkCore(new FakeMain());
        for (int i = 0; i < LinkCore.TABS_MAX; i++) {
            check(full.open(new FakeTab()) == i + 1, "tab " + i);
        }
        check(full.open(new FakeTab()) == 0, "past TABS_MAX");
        check(LinkCore.delay(0) == 250 && LinkCore.delay(5) == 8_000 && LinkCore.delay(Integer.MAX_VALUE) == 8_000,
                "delay");
    }

    /** The main process reads a page message only within its budget, exactly, and gives it back when handled. */
    static void relayBudget() {
        RelayBudget budget = new RelayBudget();
        int fit = (int) (RelayBudget.BYTES_MAX / RelayFrame.MESSAGE_MAX);
        for (int i = 0; i < fit; i++) {
            check(budget.reserve(), "reserve " + i);
        }
        check(!budget.reserve() && budget.refused() == 1, "the bytes are used up while the reads are open");
        for (int i = 0; i < fit; i++) {
            budget.fit(10);
        }
        check(budget.bytes() == 10L * fit, "shrunk to the texts");
        for (int i = fit; i < RelayBudget.FRAMES_MAX; i++) {
            check(budget.reserve(), "small " + i);
            budget.fit(10);
        }
        check(!budget.reserve() && budget.refused() == 2, "the places are used up");
        check(budget.frames() == RelayBudget.FRAMES_MAX, "exactly FRAMES_MAX waiting");
        for (int i = 0; i < RelayBudget.FRAMES_MAX; i++) {
            budget.release(10);
        }
        check(budget.frames() == 0 && budget.bytes() == 0, "all given back");
        check(budget.reserve(), "room again");
        budget.fit(RelayFrame.MESSAGE_MAX);
        budget.release(RelayFrame.MESSAGE_MAX);
        check(budget.reserve(), "a frame that was not read");
        budget.fit(0);
        budget.release(0);
        check(budget.frames() == 0 && budget.bytes() == 0, "nothing left over");
        // 2026-12-13 A7-14: the other frame kinds are bounded too; 2026-12-14 (A7-14 review) by places of their own,
        // so messages that fill their bound never crowd out a generation change, a tab's close or a cancel.
        for (int i = 0; i < RelayBudget.FRAMES_MAX; i++) {
            check(budget.reserve(), "message " + i);
            budget.fit(10);
        }
        check(!budget.reserve() && budget.refused() == 3, "the messages' places are used up");
        for (int i = 0; i < RelayBudget.SMALL_FRAMES_MAX; i++) {
            check(budget.reserveSmall(), "other kind " + i + " beside a full message bound");
        }
        check(!budget.reserveSmall() && budget.refused() == 4, "none is taken past its own places");
        check(budget.frames() == RelayBudget.FRAMES_MAX && budget.small() == RelayBudget.SMALL_FRAMES_MAX, "apart");
        budget.releaseSmall();
        check(budget.reserveSmall() && !budget.reserve(), "a place of its own kind again once one was handled");
        for (int i = 0; i < RelayBudget.FRAMES_MAX; i++) {
            budget.release(10);
        }
        for (int i = 0; i < RelayBudget.SMALL_FRAMES_MAX; i++) {
            budget.releaseSmall();
        }
        check(budget.frames() == 0 && budget.bytes() == 0 && budget.small() == 0, "all kinds given back");
    }

    /** A tab relays at most 80 messages at once and 40 a second, and 8 MiB at once and 4 MiB a second. */
    static void pageRate() {
        PageRate rate = new PageRate();
        for (int i = 0; i < PageRate.BURST; i++) {
            check(rate.take(10, 1_000), "burst " + i);
        }
        check(!rate.take(10, 1_000), "past the burst");
        check(rate.take(10, 1_025) && !rate.take(10, 1_025), "one more every 25 ms");
        check(!rate.take(10, 900), "time going back gives nothing");
        PageRate big = new PageRate();
        for (int i = 0; i < 8; i++) {
            check(big.take(RelayFrame.MESSAGE_MAX, 0), "MiB " + i);
        }
        check(!big.take(RelayFrame.MESSAGE_MAX, 0), "past 8 MiB");
        check(!big.take(RelayFrame.MESSAGE_MAX, 200) && big.take(RelayFrame.MESSAGE_MAX, 300), "4 MiB a second");
        check(big.take(0, 300), "an empty text needs only a message");
    }

    /** The origin of a navigation's URL, in sourceOrigin's form. */
    static void originOf() {
        check("https://example.com".equals(OriginRule.of("https://Example.COM/path?q#f")), "https");
        check("https://example.com".equals(OriginRule.of("https://example.com/a[b]#one#two")), "WebView suffix");
        check("http://localhost".equals(OriginRule.openedLoopback("http://localhost/a[b]")), "loopback suffix");
        check(BrowserUrl.verdict("http://localhost/a[b]", false) == BrowserUrl.REFUSED_LOCALHOST,
                "unload a loopback page even with a WebView suffix");
        check(OriginRule.of("https://a b.example/path") == null, "bad authority");
        check("https://example.com".equals(OriginRule.of("https://example.com:443/")), "default port");
        check("https://example.com:8443".equals(OriginRule.of("https://example.com:8443/")), "port");
        check("http://127.0.0.1:5173".equals(OriginRule.of("http://127.0.0.1:5173/x")), "http");
        check("http://localhost".equals(OriginRule.of("HTTP://localhost:80")), "http default port");
        // 2026-12-06 A4-8 review: java.net.URI has no host for a label with _; read by hand.
        check("https://a_b.example.com".equals(OriginRule.of("https://A_B.example.com/p")), "a host with _");
        check("https://a_b.example.com:8443".equals(OriginRule.of("https://a_b.example.com:8443/")), "with a port");
        check("https://a_b.example.com".equals(OriginRule.of("https://a_b.example.com:443/")), "its default port");
        String[] none = {null, "", "about:blank", "data:text/html,x", "file:///x", "https://u@example.com/",
            "https:///x", "not a url", "javascript:alert(1)", "https://u@a_b.example.com/", "https://a_b.example.com:/",
            "https://a_b.example.com:123456/", "https://a_b.ex!ample.com/", "https://a_b.example.com:80x/"};
        for (String url : none) {
            check(OriginRule.of(url) == null, "no origin " + url);
        }
    }

    static void browserProcess() {
        check(ProcessRule.isBrowserProcess("dev.yw.app:browser", "dev.yw.app"), ":browser");
        check(!ProcessRule.isBrowserProcess("dev.yw.app", "dev.yw.app"), "main");
        check(!ProcessRule.isBrowserProcess("dev.yw.app:browser2", "dev.yw.app"), "another process");
        check(!ProcessRule.isBrowserProcess(":browser", ""), "no package name");
        check(!ProcessRule.isBrowserProcess(null, "dev.yw.app"), "no process name");
    }

    /**
     * 2026-12-05 A4-7: the page inputs are the bytes Rust's {@code doc_host::decode} reads (the same pinned arrays as
     * its test {@code the_java_bytes_are_read}), and a page text is read only whole and with a tab and generation.
     */
    static void pageWire() {
        byte[] gen = PageWire.control(RelayFrame.GEN_UP, 1, 2, 3);
        check(Arrays.equals(gen, new byte[] {(byte) 0xB7, 5, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0, 0}), "gen_up bytes");
        byte[] message = PageWire.message(1, 2, 3, "https://a.example".getBytes(StandardCharsets.US_ASCII),
                "{}".getBytes(StandardCharsets.UTF_8));
        byte[] head = {(byte) 0xB7, 7, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 17, 0};
        check(Arrays.equals(Arrays.copyOf(message, head.length), head), "message header");
        check(new String(message, head.length, message.length - head.length, StandardCharsets.US_ASCII)
                .equals("https://a.example{}"), "message body");
        check(Arrays.equals(PageWire.link(4), new byte[] {(byte) 0xB7, 1, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}),
                "link bytes");
        check(PageWire.lost(4)[1] == 2, "lost kind");
        byte[] frame = {3, 4, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, '{', '}'};
        PageWire.Reply reply = PageWire.reply(frame);
        check(reply != null && reply.link == 4 && reply.tab == 2 && reply.gen == 3
                && new String(reply.text, StandardCharsets.UTF_8).equals("{}"), "page text read");
        check(PageWire.reply(Arrays.copyOf(frame, PageWire.REPLY_HEADER - 1)) == null, "short page text");
        byte[] other = frame.clone();
        other[0] = 2;
        check(PageWire.reply(other) == null, "a UI frame is no page text");
        byte[] noTab = frame.clone();
        noTab[5] = 0;
        check(PageWire.reply(noTab) == null, "tab 0");
        byte[] negative = frame.clone();
        negative[12] = (byte) 0x80;
        check(PageWire.reply(negative) == null, "a negative generation");
    }
}
