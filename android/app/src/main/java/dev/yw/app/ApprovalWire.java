package dev.yw.app;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * The approval window's half of the wire (spec/15 §3.2, §8; 2026-11-28 A3-10, 주인 위임 결정(2026-11-26) D11): the raw
 * facts {@link ApprovalActivity} sends through {@link Native#call} and the frame members it reads. Rust (yw-android
 * approval_wire) decodes the same bytes; its tests and JvmTests.approvalFacts pin them. Nothing here approves: a fact
 * is a MotionEvent's fields, a key, a focus or lifecycle change, a 50 ms tick, a scroll position, the window's size and
 * the widths it measured. Only Rust's input map (approval_input) turns facts into approval inputs, against Rust's own
 * layout (spec/15 §8.6, §18 60).
 *
 * <ul>
 *   <li>{@code a_ready}: the window started for approval window {@code shown} is laid out (the second phase of the
 *       open), with its size, density and font scale × 1 000, the monospace {@code 0}'s advance and the device facts
 *       read for this open (§8.2);
 *   <li>{@code a_metrics}: its size, density, font scale or posture changed (a display change, §8.5);
 *   <li>{@code a_widths}: the answer to an {@code a_chars} (each asked code point's advance and the role's line height);
 *   <li>{@code a_touch}: one MotionEvent (its batched samples oldest first; more than {@link #SAMPLES_MAX} are sent as
 *       several facts in order, {@link #touches});
 *   <li>{@code a_key}, {@code a_life}, {@code a_tick}, {@code a_scroll}, {@code a_back}, {@code a_gone}.
 * </ul>
 *
 * <p>Frames ({@code a_open}, {@code a_close}, {@code a_close_win}, {@code a_keep}, {@code a_chars}, {@code a_model},
 * {@code a_bar}) are read by {@link Screen}, {@link #kept} and {@link ApprovalModel}.
 *
 * <p>Platform-neutral: tested by the JVM runner.
 */
final class ApprovalWire {
    /** The largest window id (yw-android approval_wire::WIN_MAX). */
    static final int WIN_MAX = 0x7F_FFFF;

    /** The most samples one touch fact carries (yw-android approval_input::MAX_SAMPLES). */
    static final int SAMPLES_MAX = 64;

    /** The most code points one {@code a_chars} asks (yw-android approval_wire::ASK_MAX). */
    static final int ASK_MAX = 1_024;

    /** The largest advance or line height Rust takes, in pixels (yw-android approval_wire::WIDTH_MAX). */
    static final int WIDTH_MAX = 4_096;

    /** The largest window side Rust takes, in pixels (yw-android approval_wire::SIDE_MAX). */
    static final int SIDE_MAX = 100_000;

    /** The window's own timer (spec/15 §8.6: 50 ms ticks). */
    static final long TICK_MS = 50;

    /** {@code MotionEvent.ACTION_MOVE}: the action of the leading facts a long batch is split into. */
    static final int ACTION_MOVE = 2;

    private ApprovalWire() {}

    /** A density or font scale as Rust takes it: × 1 000, rounded, kept in 100..10 000. */
    static int scale(float value) {
        long scaled = Math.round((double) value * 1_000);
        return (int) Math.max(100, Math.min(10_000, scaled));
    }

    /** A side in pixels as Rust takes it: 1..SIDE_MAX. */
    static int side(int value) {
        return Math.max(1, Math.min(SIDE_MAX, value));
    }

    /** An advance or a line height as Rust takes it (rounded up): {@code min}..WIDTH_MAX. */
    static int width(double value, int min) {
        if (Double.isNaN(value)) {
            return min;
        }
        double up = Math.ceil(value);
        return (int) Math.max(min, Math.min(WIDTH_MAX, up));
    }

    /**
     * {@code {"t":"a_ready","shown":S,"win":W,"w":PX,"h":PX,"dens":D,"font":F,"mono":M,<facts members>}}; facts as
     * Wire.factsMembers.
     */
    static byte[] ready(long shown, int win, int w, int h, int dens, int font, int mono, String factsMembers) {
        return utf8("{\"t\":\"a_ready\",\"shown\":" + shown + ",\"win\":" + win + ",\"w\":" + w + ",\"h\":" + h
                + ",\"dens\":" + dens + ",\"font\":" + font + ",\"mono\":" + mono + "," + factsMembers + "}");
    }

    /**
     * {@code {"t":"a_present","win":W,"e":"on"|"off"|"fail"}} (2026-12-03 A3-13f, spec/15 §8.2): the window's
     * trusted-presentation listener ({@link Presentation}).
     */
    static byte[] present(int win, String word) {
        return utf8("{\"t\":\"a_present\",\"win\":" + win + ",\"e\":\"" + word + "\"}");
    }

    /**
     * {@code {"t":"a_capture","win":W,"e":"shot"|"rec_on"|"rec_off"}} (2026-12-04 A5-6, spec/15 §9.1): the window's
     * screenshot or recording callback ({@link CaptureRule}); Rust adds a warning band, as a display change.
     */
    static byte[] capture(int win, String word) {
        return utf8("{\"t\":\"a_capture\",\"win\":" + win + ",\"e\":\"" + word + "\"}");
    }

    /** {@code {"t":"a_metrics","win":W,"w":PX,"h":PX,"dens":D,"font":F,"mono":M}}. */
    static byte[] metrics(int win, int w, int h, int dens, int font, int mono) {
        return utf8("{\"t\":\"a_metrics\",\"win\":" + win + ",\"w\":" + w + ",\"h\":" + h + ",\"dens\":" + dens
                + ",\"font\":" + font + ",\"mono\":" + mono + "}");
    }

    /** {@code {"t":"a_widths","win":W,"req":N,"h":PX,"w":[…]}}. */
    static byte[] widths(int win, long req, int height, int[] widths) {
        StringBuilder out = new StringBuilder("{\"t\":\"a_widths\",\"win\":").append(win).append(",\"req\":").append(req)
                .append(",\"h\":").append(height).append(",\"w\":[");
        for (int at = 0; at < widths.length; at++) {
            if (at > 0) {
                out.append(',');
            }
            out.append(widths[at]);
        }
        return utf8(out.append("]}").toString());
    }

    /**
     * {@code {"t":"a_touch","win":W,"rev":R,"generic":B,"a":A,"p":P,"s":[[X,Y,T],…],"down":T,"sent":T,"scroll":Y,"flags":F,
     * "src":S,"tool":K,"focus":B}}: one MotionEvent with at most {@link #SAMPLES_MAX} samples (each {x, y, time}).
     */
    static byte[] touch(int win, long rev, boolean generic, int action, int pointers, long[][] samples, long down,
            long sent, int scroll, int flags, int source, int tool, boolean focus) {
        StringBuilder out = new StringBuilder("{\"t\":\"a_touch\",\"win\":").append(win).append(",\"rev\":").append(rev)
                .append(",\"generic\":").append(generic)
                .append(",\"a\":").append(action).append(",\"p\":").append(pointers).append(",\"s\":[");
        for (int at = 0; at < samples.length; at++) {
            if (at > 0) {
                out.append(',');
            }
            out.append('[').append(samples[at][0]).append(',').append(samples[at][1]).append(',').append(samples[at][2])
                    .append(']');
        }
        out.append("],\"down\":").append(down).append(",\"sent\":").append(sent).append(",\"scroll\":")
                .append(Math.max(0, scroll)).append(",\"flags\":").append(flags & 0xffffffffL).append(",\"src\":")
                .append(source & 0xffffffffL).append(",\"tool\":").append(tool).append(",\"focus\":").append(focus)
                .append('}');
        return utf8(out.toString());
    }

    /**
     * One MotionEvent as touch facts: one fact, or, when it carries more than {@link #SAMPLES_MAX} samples (a long
     * batch of a move), the oldest samples first as {@code ACTION_MOVE} facts of at most {@link #SAMPLES_MAX} each and
     * then the event's own action with the newest ones. Rust judges batched samples one by one in order (spec/15 §8.6
     * (f)), so the split loses none of them: before Rust refused a fact past the bound, and a dropped batch could hide
     * a finger leaving {@code 승인}.
     */
    static List<byte[]> touches(int win, long rev, boolean generic, int action, int pointers, long[][] samples, long down,
            long sent, int scroll, int flags, int source, int tool, boolean focus) {
        List<byte[]> out = new ArrayList<>();
        int at = 0;
        while (samples.length - at > SAMPLES_MAX) {
            long[][] part = new long[SAMPLES_MAX][];
            System.arraycopy(samples, at, part, 0, SAMPLES_MAX);
            out.add(touch(win, rev, generic, ACTION_MOVE, pointers, part, down, sent, scroll, flags, source, tool, focus));
            at += SAMPLES_MAX;
        }
        long[][] last = new long[samples.length - at][];
        System.arraycopy(samples, at, last, 0, last.length);
        out.add(touch(win, rev, generic, action, pointers, last, down, sent, scroll, flags, source, tool, focus));
        return out;
    }

    /** {@code {"t":"a_key","win":W,"code":C,"down":B,"rep":N,"at":T,"sent":T}}. */
    static byte[] key(int win, int code, boolean down, int repeat, long at, long sent) {
        return utf8("{\"t\":\"a_key\",\"win\":" + win + ",\"code\":" + code + ",\"down\":" + down + ",\"rep\":"
                + Math.max(0, repeat) + ",\"at\":" + at + ",\"sent\":" + sent + "}");
    }

    /** {@code {"t":"a_life","win":W,"e":"resume"|"pause"|"focus"|"blur"}}. */
    static byte[] life(int win, String event) {
        return utf8("{\"t\":\"a_life\",\"win\":" + win + ",\"e\":" + Json.quote(event) + "}");
    }

    /** {@code {"t":"a_tick","win":W,"at":T,"sent":T}}. */
    static byte[] tick(int win, long at, long sent) {
        return utf8("{\"t\":\"a_tick\",\"win\":" + win + ",\"at\":" + at + ",\"sent\":" + sent + "}");
    }

    /** {@code {"t":"a_scroll","win":W,"rev":R,"y":Y}}. */
    static byte[] scroll(int win, long rev, int y) {
        return utf8("{\"t\":\"a_scroll\",\"win\":" + win + ",\"rev\":" + rev + ",\"y\":" + Math.max(0, y) + "}");
    }

    /** {@code {"t":"a_back","win":W}}. */
    static byte[] back(int win) {
        return utf8("{\"t\":\"a_back\",\"win\":" + win + "}");
    }

    /**
     * {@code {"t":"a_facts","win":W,<facts members>}} (2026-11-28 A5-1, spec/15 §8.2, §8.3): the window read its facts
     * again; members as DeviceFacts.windowMembers.
     */
    static byte[] facts(int win, String factsMembers) {
        return utf8("{\"t\":\"a_facts\",\"win\":" + win + "," + factsMembers + "}");
    }

    /** {@code {"t":"a_gone","shown":S,"win":W}}. */
    static byte[] gone(long shown, int win) {
        return utf8("{\"t\":\"a_gone\",\"shown\":" + shown + ",\"win\":" + win + "}");
    }

    /**
     * The windows a frame {@code {"t":"a_keep","wins":[{"shown":S,"win":W},…]}} keeps, each {shown, win} with win 0 for
     * every window of an asked {@code S}; an entry that does not read keeps nothing (the windows it might have named
     * close: fail closed), as SecretWire.kept.
     */
    static List<long[]> kept(Object frame) {
        List<long[]> kept = new ArrayList<>();
        for (Object entry : Json.list(frame, "wins")) {
            long shown = Json.number(entry, "shown", -1);
            long win = Json.number(entry, "win", -1);
            if (shown >= 0 && win >= 0 && win <= WIN_MAX) {
                kept.add(new long[] {shown, win});
            }
        }
        return kept;
    }

    /** The code points of an {@code a_chars} frame's {@code chars}, or null when there are more than {@link #ASK_MAX}. */
    static int[] asked(Object frame) {
        String chars = Json.string(frame, "chars");
        if (chars == null) {
            return null;
        }
        int[] points = chars.codePoints().toArray();
        return points.length <= ASK_MAX ? points : null;
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }
}
