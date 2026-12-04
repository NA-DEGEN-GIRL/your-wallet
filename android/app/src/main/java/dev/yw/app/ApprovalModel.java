package dev.yw.app;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * One approval window model as Java draws it (spec/15 §8.5, §3.2; 2026-11-28 A3-10, 주인 위임 결정(2026-11-26) D11):
 * Rust's {@code a_model} read strictly, with every code point's position resolved from the font tables the model
 * carries (the widths this window reported for it), so Java positions nothing of its own. A text item names its role,
 * its top-left corner and its text; code point {@code i} is drawn at {@code x} plus the advances of the code points
 * before it, so the drawn width of every line is the width Rust broke it for (yw-android approval_host::layout).
 *
 * <p>Fail closed: a model with an unknown role or ink, a code point its role's table lacks, a mark outside its text, a
 * first focus other than {@code 거부}, or any member of another shape is not read at all ({@link #parse} returns null);
 * the window then draws nothing and reports revision 0, which names no map Rust holds, so no touch acts on a drawing
 * Java could not show as Rust laid it out.
 *
 * <p>Coordinates: {@code top} and {@code bar} items are window pixels (the window being the approval view), content
 * items are relative to the viewport's top left and scrolled ({@link #view}, {@link #content}).
 *
 * <p>2026-12-04 A5-6 (spec/15 §8.3): the model also names the {@code 거부} button's region ({@link #reject}, window
 * pixels; all zero: none), the one screen-reader node that may act ({@link A11yNodes#approval}); before, 10 members.
 *
 * <p>Platform-neutral: tested by the JVM runner.
 */
final class ApprovalModel {
    /** The font roles Rust names (yw-android approval_host::layout::Role::word). */
    static final List<String> ROLES = Collections.unmodifiableList(java.util.Arrays.asList(
            "title", "subtitle", "body", "bold", "caption", "mono", "mono_small"));

    /** The most items one part of a model may hold. */
    static final int ITEMS_MAX = 20_000;

    /** The most code points of all texts of one model. */
    static final int POINTS_MAX = 200_000;

    /**
     * The colours of the inks Rust names (yw-android approval_host::layout::Ink::word), as A01 draws them on Windows
     * (yw-app ui::theme: BG, CARD, TEXT, MUTED, INFO_*, DANGER_*, WARN_*, BLOCKED_*, FOCUS, ESCAPE_TEXT, AI_PANEL_BG,
     * PRIMARY_*, DISABLED_BG). Java holds no text, only these colours.
     */
    private static final Map<String, Integer> INKS = new HashMap<>();

    static {
        INKS.put("text", 0xff1f1f1f);
        INKS.put("muted", 0xff5f6368);
        INKS.put("info_text", 0xff0f4c81);
        INKS.put("info_bg", 0xffe8f1fb);
        INKS.put("info_accent", 0xff0f6cbd);
        INKS.put("card", 0xffffffff);
        INKS.put("card_border", 0xffe1e4e8);
        INKS.put("danger_bg", 0xfffde7e9);
        INKS.put("danger_text", 0xffa4262c);
        INKS.put("danger_accent", 0xffc42b1c);
        INKS.put("warn_bg", 0xfffff4ce);
        INKS.put("warn_text", 0xff7a5c00);
        INKS.put("warn_accent", 0xffc19c00);
        INKS.put("blocked_bg", 0xffa4262c);
        INKS.put("blocked_text", 0xffffffff);
        INKS.put("focus", 0xff0f6cbd);
        INKS.put("primary_text", 0xffffffff);
        INKS.put("escape", 0xffa4262c);
        INKS.put("ai_bg", 0xfff3f0fa);
        INKS.put("primary", 0xff0f6cbd);
        INKS.put("disabled", 0xfff2f2f2);
        INKS.put("bg", 0xfff3f4f6);
    }

    /** The colour of ink {@code word}, or null for a word Rust does not write. */
    static Integer color(String word) {
        return word == null ? null : INKS.get(word);
    }

    /** The ink words Java knows (tests). */
    static List<String> inkWords() {
        List<String> words = new ArrayList<>(INKS.keySet());
        Collections.sort(words);
        return words;
    }

    /** One thing to draw. */
    static final class Item {
        /** A text line (else a box). */
        final boolean text;
        /** A text's role, or null. */
        final String role;
        /** A text's top edge. */
        final int y;
        /** A text's code points. */
        final int[] points;
        /** Each code point's left edge. */
        final int[] xs;
        /** Each code point's colour. */
        final int[] colors;
        /** A box: left, top, right, bottom. */
        final int[] box;
        /** A box's fill and outline colours. */
        final int fill;
        final int line;
        /** A box's corner radius in pixels. */
        final int radius;

        private Item(String role, int y, int[] points, int[] xs, int[] colors) {
            this.text = true;
            this.role = role;
            this.y = y;
            this.points = points;
            this.xs = xs;
            this.colors = colors;
            this.box = null;
            this.fill = 0;
            this.line = 0;
            this.radius = 0;
        }

        private Item(int[] box, int fill, int line, int radius) {
            this.text = false;
            this.role = null;
            this.y = 0;
            this.points = null;
            this.xs = null;
            this.colors = null;
            this.box = box;
            this.fill = fill;
            this.line = line;
            this.radius = radius;
        }
    }

    /** The window the model is for. */
    final long win;
    /** Its revision (touches and scroll reports name it). */
    final long rev;
    /** The font tables: role → code point → advance, and role → line height. */
    private final Map<String, Map<Integer, Integer>> widths;
    private final Map<String, Integer> heights;
    /** The warning bands (window pixels). */
    final List<Item> top;
    /** The content's visible box: left, top, right, bottom (window pixels). */
    final int[] view;
    /** The content's full height. */
    final int content;
    /** The content (viewport pixels, scrolled). */
    final List<Item> items;
    /** The bottom bar (window pixels). */
    final List<Item> bar;
    /** The {@code 거부} button's region (window pixels), or null (2026-12-04 A5-6). */
    final int[] reject;

    private ApprovalModel(long win, long rev, Map<String, Map<Integer, Integer>> widths, Map<String, Integer> heights,
            List<Item> top, int[] view, int content, List<Item> items, List<Item> bar, int[] reject) {
        this.win = win;
        this.rev = rev;
        this.widths = widths;
        this.heights = heights;
        this.top = top;
        this.view = view;
        this.content = content;
        this.items = items;
        this.bar = bar;
        this.reject = reject;
    }

    /** Whether nothing is drawn but the background (a window waiting for its widths). */
    boolean blank() {
        return items.isEmpty() && bar.isEmpty() && top.isEmpty();
    }

    /** The largest scroll position. */
    int maxScroll() {
        return Math.max(0, content - (view[3] - view[1]));
    }

    /**
     * The right edge of text {@code item} (its last code point's left edge and advance); a box's right edge (2026-12-04
     * A5-6, the screen-reader nodes).
     */
    int right(Item item) {
        if (!item.text) {
            return item.box[2];
        }
        if (item.points.length == 0) {
            return item.xs.length == 0 ? 0 : item.xs[0];
        }
        int last = item.points.length - 1;
        Map<Integer, Integer> table = widths.get(item.role);
        Integer advance = table == null ? null : table.get(item.points[last]);
        return item.xs[last] + (advance == null ? 0 : advance);
    }

    /** The line height of {@code role} in this model's tables, or 0. */
    int height(String role) {
        Integer height = heights.get(role);
        return height == null ? 0 : height;
    }

    /**
     * {@code {"t":"a_model","win":W,"rev":R,"fonts":[…],"top":[…],"view":[L,T,R,B],"content":H,"items":[…],"bar":[…],
     * "reject":[L,T,R,B],"focus":"reject"}} read strictly, or null (class doc).
     */
    static ApprovalModel parse(Object frame) {
        if (!(frame instanceof Map) || ((Map<?, ?>) frame).size() != 11 || !"a_model".equals(Json.string(frame, "t"))
                || !"reject".equals(Json.string(frame, "focus"))) {
            return null;
        }
        long win = Json.number(frame, "win", -1);
        long rev = Json.number(frame, "rev", -1);
        long content = Json.number(frame, "content", -1);
        int[] view = rect(Json.get(frame, "view"));
        int[] reject = rect(Json.get(frame, "reject"));
        if (win <= 0 || win > ApprovalWire.WIN_MAX || rev <= 0 || content < 0 || content > COORD_MAX
                || view == null || reject == null) {
            return null;
        }
        if (reject[0] == reject[2] || reject[1] == reject[3]) {
            reject = null; // no 거부 drawn (a blank model)
        }
        Map<String, Map<Integer, Integer>> widths = new HashMap<>();
        Map<String, Integer> heights = new HashMap<>();
        if (!fonts(Json.get(frame, "fonts"), widths, heights)) {
            return null;
        }
        int[] budget = {POINTS_MAX};
        List<Item> top = items(Json.get(frame, "top"), widths, budget);
        List<Item> items = items(Json.get(frame, "items"), widths, budget);
        List<Item> bar = items(Json.get(frame, "bar"), widths, budget);
        if (top == null || items == null || bar == null) {
            return null;
        }
        return new ApprovalModel(win, rev, widths, heights, top, view, (int) content, items, bar, reject);
    }

    /**
     * This model with the bar of {@code {"t":"a_bar","win":W,"rev":R,"bar":[…]}} (its texts use this model's tables),
     * or null when the frame is of another window or revision or does not read (the window then draws nothing: fail
     * closed).
     */
    ApprovalModel withBar(Object frame) {
        if (!(frame instanceof Map) || ((Map<?, ?>) frame).size() != 4 || !"a_bar".equals(Json.string(frame, "t"))
                || Json.number(frame, "win", -1) != win || Json.number(frame, "rev", -1) != rev) {
            return null;
        }
        List<Item> next = items(Json.get(frame, "bar"), widths, new int[] {POINTS_MAX});
        return next == null ? null
                : new ApprovalModel(win, rev, widths, heights, top, view, content, items, next, reject);
    }

    private static boolean fonts(Object value, Map<String, Map<Integer, Integer>> widths, Map<String, Integer> heights) {
        if (!(value instanceof List)) {
            return false;
        }
        for (Object table : (List<?>) value) {
            if (!(table instanceof Map) || ((Map<?, ?>) table).size() != 4) {
                return false;
            }
            String role = Json.string(table, "r");
            long height = Json.number(table, "h", -1);
            Object points = Json.get(table, "cp");
            Object advances = Json.get(table, "w");
            if (!ROLES.contains(role) || widths.containsKey(role) || height < 1 || height > ApprovalWire.WIDTH_MAX
                    || !(points instanceof List) || !(advances instanceof List)
                    || ((List<?>) points).size() != ((List<?>) advances).size()) {
                return false;
            }
            Map<Integer, Integer> table2 = new HashMap<>();
            for (int at = 0; at < ((List<?>) points).size(); at++) {
                Object point = ((List<?>) points).get(at);
                Object advance = ((List<?>) advances).get(at);
                if (!(point instanceof Long) || !(advance instanceof Long)) {
                    return false;
                }
                long cp = (Long) point;
                long width = (Long) advance;
                if (cp < 0 || cp > Character.MAX_CODE_POINT || width < 0 || width > ApprovalWire.WIDTH_MAX) {
                    return false;
                }
                table2.put((int) cp, (int) width);
            }
            widths.put(role, table2);
            heights.put(role, (int) height);
        }
        return true;
    }

    private static List<Item> items(Object value, Map<String, Map<Integer, Integer>> widths, int[] budget) {
        if (!(value instanceof List) || ((List<?>) value).size() > ITEMS_MAX) {
            return null;
        }
        List<Item> out = new ArrayList<>();
        for (Object item : (List<?>) value) {
            Item read = item(item, widths, budget);
            if (read == null) {
                return null;
            }
            out.add(read);
        }
        return Collections.unmodifiableList(out);
    }

    private static Item item(Object value, Map<String, Map<Integer, Integer>> widths, int[] budget) {
        if (!(value instanceof Map)) {
            return null;
        }
        String kind = Json.string(value, "k");
        int members = ((Map<?, ?>) value).size();
        if ("box".equals(kind) && members == 5) {
            int[] box = rect(Json.get(value, "b"));
            Integer fill = color(Json.string(value, "f"));
            Integer line = color(Json.string(value, "l"));
            long radius = Json.number(value, "rad", -1);
            if (box == null || fill == null || line == null || radius < 0 || radius > ApprovalWire.WIDTH_MAX) {
                return null;
            }
            return new Item(box, fill, line, (int) radius);
        }
        if (!"text".equals(kind) || members != 7) {
            return null;
        }
        String role = Json.string(value, "r");
        Integer ink = color(Json.string(value, "c"));
        String text = Json.string(value, "s");
        Object marks = Json.get(value, "m");
        Map<Integer, Integer> table = widths.get(role);
        long x = Json.number(value, "x", Long.MIN_VALUE);
        long y = Json.number(value, "y", Long.MIN_VALUE);
        if (table == null || ink == null || text == null || !(marks instanceof List) || !fits(x) || !fits(y)) {
            return null;
        }
        int[] points = text.codePoints().toArray();
        budget[0] -= points.length;
        if (budget[0] < 0) {
            return null;
        }
        int[] xs = new int[points.length];
        int[] colors = new int[points.length];
        long at = x;
        for (int index = 0; index < points.length; index++) {
            Integer advance = table.get(points[index]);
            if (advance == null || !fits(at)) {
                return null;
            }
            xs[index] = (int) at;
            colors[index] = ink;
            at += advance;
        }
        for (Object mark : (List<?>) marks) {
            if (!(mark instanceof List) || ((List<?>) mark).size() != 3) {
                return null;
            }
            List<?> parts = (List<?>) mark;
            Integer color = parts.get(2) instanceof String ? color((String) parts.get(2)) : null;
            if (!(parts.get(0) instanceof Long) || !(parts.get(1) instanceof Long) || color == null) {
                return null;
            }
            long start = (Long) parts.get(0);
            long end = (Long) parts.get(1);
            if (start < 0 || start > end || end > points.length) {
                return null;
            }
            for (long index = start; index < end; index++) {
                colors[(int) index] = color;
            }
        }
        return new Item(role, (int) y, points, xs, colors);
    }

    /** A coordinate Java can draw at (a long content can be far taller than the window). */
    private static boolean fits(long value) {
        return value >= -COORD_MAX && value <= COORD_MAX;
    }

    /** The largest coordinate taken. */
    static final long COORD_MAX = 1L << 28;

    /** {@code [L,T,R,B]} with left ≤ right and top ≤ bottom, or null. */
    private static int[] rect(Object value) {
        if (!(value instanceof List) || ((List<?>) value).size() != 4) {
            return null;
        }
        int[] rect = new int[4];
        for (int at = 0; at < 4; at++) {
            Object part = ((List<?>) value).get(at);
            if (!(part instanceof Long) || !fits((Long) part)) {
                return null;
            }
            rect[at] = (int) (long) (Long) part;
        }
        return rect[0] <= rect[2] && rect[1] <= rect[3] ? rect : null;
    }
}
