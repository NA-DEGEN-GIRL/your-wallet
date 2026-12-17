package dev.yw.app;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

/**
 * The screen half of the wire (spec/15 §3.2, §18 8; 2026-11-25 A2-6): the UI frames Rust hands out through
 * {@link Native#next} and the inputs Java sends back through {@link Native#call}. Rust decides what each input means:
 * a press names only the revision of the model it was drawn from and the control's slot, never what the control does
 * (Rust drops a press of another revision and resolves the slot to the press it drew). Java holds no fixed text: every
 * word it draws comes in a frame.
 *
 * <p>Frames ({@code 0x02} then yw-json): the model {@code {"t":"model","rev":R,"items":[…]}} (yw-engine
 * wire::model), {@code field} (with {@code seen}, 2026-11-25 A2-6 review: {@link #fieldApplies}), {@code reveal},
 * {@code top}, {@code timer}, {@code stop_timer} and {@code copy} (yw-android ui_host). Inputs: {@code press}, {@code edit}, {@code rendered}, {@code life}, {@code tick},
 * {@code timer} and {@code copied} (yw-engine wire::decode_input).
 *
 * <p>2026-11-25 A2-8: the shell's frames {@code events}, {@code wake} and {@code shown} and its inputs {@code events} and
 * {@code wake} (yw-android ui_host; spec/15 §5.4).
 *
 * <p>2026-11-27 A3-3 (spec/15 §9.2): the input {@code cred} (a credential edit was tapped) and the frame {@code cred_dots}
 * (how many units a drawn credential edit holds: a count, never its text; yw-android cred).
 *
 * <p>Platform-neutral: tested by the JVM runner; Rust's tests pin the same bytes.
 */
final class UiWire {
    /** The first byte of a UI frame (yw-android io_request::FRAME_UI). */
    static final int FRAME_UI = 0x02;

    /** The main timer's period (yw-engine screen::MAIN_TIMER_MS). */
    static final long TICK_MS = 250;

    /** The longest input Rust reads (yw-engine wire::INPUT_MAX). */
    static final int INPUT_MAX = 16_384;

    private UiWire() {}

    /** The frame of a {@code next} answer that is a UI frame, parsed; null for any other or an unreadable one. */
    static Object frame(byte[] bytes) {
        if (bytes == null || bytes.length < 2 || (bytes[0] & 0xff) != FRAME_UI) {
            return null;
        }
        Object frame = Json.parse(Arrays.copyOfRange(bytes, 1, bytes.length));
        return Json.string(frame, "t") == null ? null : frame;
    }

    /**
     * Whether a field frame applies to the model drawn now ({@code rev}) whose slot has had {@code sent} edits sent since
     * it was drawn: the frame must be of that model and Rust must have taken exactly those edits ({@code seen}); with
     * more sent since, the edit already shows a newer text than the frame's, which Rust takes after it (2026-11-25 A2-6
     * review).
     */
    static boolean fieldApplies(Object frame, long rev, long sent) {
        return Json.number(frame, "rev", -2) == rev && Json.number(frame, "seen", -1) == sent;
    }

    /** {@code {"t":"press","rev":R,"slot":S}}. */
    static byte[] press(long rev, long slot) {
        return utf8("{\"t\":\"press\",\"rev\":" + rev + ",\"slot\":" + slot + "}");
    }

    /** {@code {"t":"edit","rev":R,"slot":S,"text":"…"}}; null when it would be longer than Rust reads. */
    static byte[] edit(long rev, long slot, String text) {
        byte[] input = utf8("{\"t\":\"edit\",\"rev\":" + rev + ",\"slot\":" + slot + ",\"text\":" + Json.quote(text) + "}");
        return input.length <= INPUT_MAX ? input : null;
    }

    /**
     * {@code {"t":"rendered","rev":R,"focus":S,"of":P}}: model R is drawn; the plain edit that had the focus before was
     * slot S of model P. A negative focus or revision is none ({@code "focus":null,"of":null}).
     */
    static byte[] rendered(long rev, long focus, long of) {
        String named = focus < 0 || of < 0 ? "null,\"of\":null" : focus + ",\"of\":" + of;
        return utf8("{\"t\":\"rendered\",\"rev\":" + rev + ",\"focus\":" + named + "}");
    }

    /** {@code {"t":"hold","rev":R,"down":B}}: S22's hold area pressed or ended (2026-12-11 A7-4b, {@link ResetHold}). */
    static byte[] hold(long rev, boolean down) {
        return utf8("{\"t\":\"hold\",\"rev\":" + rev + ",\"down\":" + down + "}");
    }

    /**
     * The shape of a drawn plain edit (2026-11-29 A3-11, ScreenView class doc): its limit and whether it is a password
     * edit; the focus moves to the edit drawn at the same slot on a redraw only when the shapes are equal.
     */
    static long editShape(long limit, boolean password) {
        return Math.max(0, Math.min(limit, 1L << 40)) * 2 + (password ? 1 : 0);
    }

    /** The most texts {@link #noteShown} keeps for one edit (2026-11-29 A3-11 review, ScreenView class doc). */
    static final int SHOWN_MAX = 256;

    /**
     * Notes a text an edit sent (2026-11-29 A3-11 review): appended to the texts the edit showed; past
     * {@link #SHOWN_MAX} the list is emptied, so the edit keeps nothing on the next redraw (the model decides).
     */
    static void noteShown(List<String> shown, String text) {
        if (shown.isEmpty()) {
            return;
        }
        if (shown.size() >= SHOWN_MAX) {
            shown.clear();
            return;
        }
        shown.add(text);
    }

    /**
     * Whether a redrawn focused edit keeps the text Java typed (2026-11-29 A3-11 review, ScreenView class doc): only
     * when the edit still shows the text it sent last ({@code typed} is the last of {@code shown}, after at least one
     * sent text) and the new model draws a text the edit showed before it (its model text or a text sent earlier) —
     * the model was then built before Rust took Java's newer text. Any other model text (a field Rust cleared or set,
     * another field at that slot) is drawn as it is and Rust's field frame decides. Before the review the edit kept its
     * text whenever the model drew any other text.
     */
    static boolean keepsTyped(List<String> shown, String typed, String drawn) {
        if (shown == null || typed == null || drawn == null || shown.size() < 2) {
            return false;
        }
        int last = shown.size() - 1;
        if (!typed.equals(shown.get(last)) || typed.equals(drawn)) {
            return false;
        }
        return shown.subList(0, last).contains(drawn);
    }

    /** {@code {"t":"life","e":"front"|"back"|"screen_off"}}. */
    static byte[] life(String event) {
        return utf8("{\"t\":\"life\",\"e\":" + Json.quote(event) + "}");
    }

    /** {@code {"t":"tick"}}. */
    static byte[] tick() {
        return utf8("{\"t\":\"tick\"}");
    }

    /** {@code {"t":"timer","id":"…"}}. */
    static byte[] timer(String id) {
        return utf8("{\"t\":\"timer\",\"id\":" + Json.quote(id) + "}");
    }

    /** Model, foreground check and CONFIG can arrive in any order (2026-12-16, §7.1). */
    static boolean showBrowserButton(boolean requested, boolean shown, String label) {
        return requested && shown && label != null && !label.isEmpty();
    }

    /**
     * {@code {"t":"b_open"}}: the main screen's browser button (2026-12-07 A4-11, spec/15 §7.1, §7.4). Rust opens the
     * browser with the frame {@code b_open}, after its first-run notice; before, the button started it itself.
     */
    static byte[] browserOpen() {
        return utf8("{\"t\":\"b_open\"}");
    }

    /**
     * {@code {"t":"b_mark","url":"…"}}: a bookmark {@code :browser} sent (2026-12-07 A4-11), or null when {@code url}
     * is not 1 to {@link RelayFrame#BOOKMARK_MAX} bytes of printable ASCII.
     */
    static byte[] bookmark(byte[] url) {
        if (!RelayFrame.bookmarkShape(url)) {
            return null;
        }
        return utf8("{\"t\":\"b_mark\",\"url\":" + Json.quote(new String(url, StandardCharsets.US_ASCII)) + "}");
    }

    /**
     * {@code {"t":"b_visit","origin":"…"}}: a visited site {@code :browser} sent (2026-12-17, spec/15 §7.1, §18 144),
     * or null when {@code origin} is not an https origin's printable ASCII ({@link RelayFrame#originShape}).
     */
    static byte[] visit(byte[] origin) {
        return siteInput("b_visit", origin);
    }

    /** {@code {"t":"b_forget","origin":"…"}}: the address bar's {@code ✕} on a visited site (2026-12-17), or null. */
    static byte[] forget(byte[] origin) {
        return siteInput("b_forget", origin);
    }

    private static byte[] siteInput(String kind, byte[] origin) {
        if (!RelayFrame.originShape(origin)) {
            return null;
        }
        return utf8("{\"t\":\"" + kind + "\",\"origin\":"
                + Json.quote(new String(origin, StandardCharsets.US_ASCII)) + "}");
    }

    /**
     * {@code {"t":"wc_offer","from":"app"|"browser"}} (2026-12-11 A7-3, yw-android pairing): Java holds a pairing link
     * ({@link PairLink}); the link itself is never in it. Null for any other {@code from}.
     */
    static byte[] wcOffer(String from) {
        if (!PairLink.FROM_APP.equals(from) && !PairLink.FROM_BROWSER.equals(from)) {
            return null;
        }
        return utf8("{\"t\":\"wc_offer\",\"from\":\"" + from + "\"}");
    }

    /** {@code {"t":"wc_got","id":N}} (2026-12-11 A7-3): the hand-over id {@code id} was answered with ioComplete. */
    static byte[] wcGot(long id) {
        return utf8("{\"t\":\"wc_got\",\"id\":" + id + "}");
    }

    /** {@code {"t":"wc_links","on":B}} (2026-12-11 A7-3): the other-app link Activity's state. */
    static byte[] wcLinks(boolean on) {
        return utf8("{\"t\":\"wc_links\",\"on\":" + on + "}");
    }

    /**
     * {@code {"t":"q_ready","serial":S,"win":W,"secure":B}} (2026-12-11 A7-3, yw-android qr_scan): the QR scanner of
     * scan {@code serial} (instance {@code win}) is attached and read its FLAG_SECURE back.
     */
    static byte[] scanReady(long serial, int win, boolean secure) {
        return utf8("{\"t\":\"q_ready\",\"serial\":" + serial + ",\"win\":" + win + ",\"secure\":" + secure + "}");
    }

    /** {@code {"t":"q_got","win":W,"id":N}} (2026-12-11 A7-3): the frame id was answered with ioComplete. */
    static byte[] scanGot(int win, long id) {
        return utf8("{\"t\":\"q_got\",\"win\":" + win + ",\"id\":" + id + "}");
    }

    /**
     * {@code {"t":"q_end","serial":S,"win":W,"why":"…"}} (2026-12-11 A7-3): the scan ended here ({@code cancel},
     * {@code denied}, {@code no_camera}, {@code failed}, {@code gone}); null for another word.
     */
    static byte[] scanEnd(long serial, int win, String why) {
        if (!"cancel".equals(why) && !"denied".equals(why) && !"no_camera".equals(why) && !"failed".equals(why)
                && !"gone".equals(why)) {
            return null;
        }
        return utf8("{\"t\":\"q_end\",\"serial\":" + serial + ",\"win\":" + win + ",\"why\":\"" + why + "\"}");
    }

    /** {@code {"t":"events"}}: the answer to the workers' doorbell frame (2026-11-25 A2-8; yw-android ui_host). */
    static byte[] events() {
        return utf8("{\"t\":\"events\"}");
    }

    /** {@code {"t":"wake"}}: the background wake fired (2026-11-25 A2-8; yw-android ui_host). */
    static byte[] wake() {
        return utf8("{\"t\":\"wake\"}");
    }

    /** {@code {"t":"cred","rev":R,"slot":S}}: a credential edit was tapped (2026-11-27 A3-3). */
    static byte[] cred(long rev, long slot) {
        return utf8("{\"t\":\"cred\",\"rev\":" + rev + ",\"slot\":" + slot + "}");
    }

    /** The most dots a credential edit's box shows (a longer text shows this many and an ellipsis). */
    static final int DOTS_MAX = 32;

    /** The text of a credential edit's box that holds {@code count} units: dots only (2026-11-27 A3-3). */
    static String dots(long count) {
        if (count <= 0) {
            return "";
        }
        StringBuilder dots = new StringBuilder();
        for (long at = 0; at < Math.min(count, DOTS_MAX); at++) {
            dots.append('●');
        }
        if (count > DOTS_MAX) {
            dots.append('…');
        }
        return dots.toString();
    }

    /** A piece of a CopyLine, with the emphasis chosen by Rust. */
    interface CopySpan {
        void append(String text, boolean bold);
    }

    /** 2026-12-16 (§11.3): keep the value whole on both faces, including line
     * breaks and the pasted-address reminder that accompanies the check mark. */
    static void copySpans(Object face, CopySpan out) {
        boolean first = true;
        for (Object line : Json.list(face, "lines")) {
            if (!first) {
                out.append("\n", false);
            }
            first = false;
            if (line instanceof List<?> spans) {
                for (Object span : spans) {
                    if (span instanceof List<?> pair && pair.size() == 2 && pair.get(0) instanceof String piece) {
                        out.append(piece, Boolean.TRUE.equals(pair.get(1)));
                    }
                }
            }
        }
        if ("copied".equals(Json.string(face, "f"))) {
            out.append(" ✓\n", false);
            out.append(Json.string(face, "note"), false);
        } else {
            out.append(" ⧉", false);
        }
    }

    /** {@code {"t":"copied","id":N,"ok":B}}. */
    static byte[] copied(long id, boolean ok) {
        return utf8("{\"t\":\"copied\",\"id\":" + id + ",\"ok\":" + ok + "}");
    }

    /** The QR modules of a {@code qr} item: row-major, most significant bit first; null when they do not fit. */
    static boolean[] qrModules(long size, String bits) {
        if (size <= 0 || size > 177 || bits == null || bits.length() != (size * size + 7) / 8 * 2) {
            return null;
        }
        for (int index = 0; index < bits.length(); index++) {
            if (Character.digit(bits.charAt(index), 16) < 0) {
                return null;
            }
        }
        int count = (int) (size * size);
        boolean[] dark = new boolean[count];
        for (int index = 0; index < count; index++) {
            int digit = Character.digit(bits.charAt(index / 4), 16);
            if (digit < 0) {
                return null;
            }
            dark[index] = ((digit >> (3 - index % 4)) & 1) == 1;
        }
        return dark;
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }
}
