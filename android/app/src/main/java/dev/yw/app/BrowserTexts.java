package dev.yw.app;

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The in-app browser's texts (spec/15 §7.1-§7.4, §7.4 '중계의 구현' CONFIG; 2026-12-05 A4-8). {@code :browser} holds no
 * text of its own: the main process gets Rust's catalogue {@code yw_engine::browser::tab::text} in the app's language
 * (the UI frame {@code b_config}) and sends it in CONFIG as one JSON object of name → text; {@code :browser} reads it
 * here. A missing name reads as the empty text (never a fixed Java text). A template's {@code {0}}, {@code {1}} are
 * filled in one pass: a filled value is never read again as a template.
 *
 * <p>And the cleaning of page text the browser draws in its own frame (a page dialog's message, a download's file
 * name): every character yw-core's {@code is_forbidden_display_char} names (controls, bidi and invisible characters,
 * look-alike spaces, combining marks; spec/03 §9.2) and a lone surrogate becomes {@code [U+XXXX]}; a line feed stays
 * where it may; the text is cut at a bound with an ellipsis.
 *
 * <p>Platform-neutral: tested by the JVM runner.
 */
final class BrowserTexts {
    /** Names at most. */
    static final int NAMES_MAX = 128;
    /** A name's length at most ({@code [A-Z0-9_]}). */
    static final int NAME_MAX = 64;
    /** A text's length at most (UTF-16 units). */
    static final int TEXT_MAX = 4096;
    /** No texts (before the first CONFIG, or a CONFIG whose texts did not read). */
    static final BrowserTexts NONE = new BrowserTexts(Collections.<String, String>emptyMap());

    private final Map<String, String> texts;

    private BrowserTexts(Map<String, String> texts) {
        this.texts = texts;
    }

    /**
     * The CONFIG bytes of {@code b_config}'s {@code texts} member (a JSON object of name → text), or null when it is not
     * such an object within the bounds or its bytes would be more than {@link RelayFrame#TEXTS_MAX}.
     */
    static byte[] encode(Object texts) {
        Map<String, String> checked = checked(texts);
        if (checked == null || checked.isEmpty()) {
            return null;
        }
        StringBuilder out = new StringBuilder();
        out.append('{');
        boolean first = true;
        for (Map.Entry<String, String> entry : checked.entrySet()) {
            if (!first) {
                out.append(',');
            }
            first = false;
            out.append(Json.quote(entry.getKey())).append(':').append(Json.quote(entry.getValue()));
        }
        out.append('}');
        byte[] bytes = out.toString().getBytes(StandardCharsets.UTF_8);
        return bytes.length <= RelayFrame.TEXTS_MAX ? bytes : null;
    }

    /**
     * The CONFIG for {@code :browser} of Rust's UI frame {@code b_config} ({@code localhost}, {@code modes},
     * {@code texts}; since 2026-12-06 A4-8b {@code sb}), or null when any member is missing or out of its bounds (then nothing is sent: fail closed).
     */
    static RelayFrame configFrame(Object frame) {
        Boolean localhost = Json.bool(frame, "localhost");
        String modes = Json.string(frame, "modes");
        if (localhost == null || modes == null) {
            return null;
        }
        byte[] modeBytes = modes.getBytes(StandardCharsets.UTF_8);
        if (modeBytes.length > RelayFrame.MODES_MAX || !RelayFrame.modeWords(modeBytes)) {
            return null;
        }
        byte[] texts = encode(Json.get(frame, "texts"));
        if (texts == null) {
            return null;
        }
        // 2026-12-06 A4-8b: Safe Browsing (spec/15 §7.3); a missing or odd value is on (the safer side).
        Boolean safeBrowsing = Json.bool(frame, "sb");
        // 2026-12-07 A4-11 (spec/15 §7.4): the first-run notice's acknowledgement; a missing or odd value is not
        // acknowledged (the safer side: no first tab).
        Boolean notice = Json.bool(frame, "notice");
        int flags = (localhost ? RelayFrame.FLAG_LOCALHOST : 0)
                | (safeBrowsing == null || safeBrowsing ? RelayFrame.FLAG_SAFE_BROWSING : 0)
                | (notice != null && notice ? RelayFrame.FLAG_NOTICE : 0);
        // 2026-12-17 (spec/15 §7.1, §18 144): the address bar's suggestions; ones that do not read are none (the
        // browser works without them).
        byte[] sites = BrowserSuggest.encode(Json.get(frame, "history"), Json.get(frame, "marks"));
        return RelayFrame.config(flags, modeBytes, texts, sites == null ? new byte[0] : sites);
    }

    /**
     * The site-data wipe count of a {@code b_config} (2026-12-06 A4-8b, spec/15 §7.3), or -1 when missing or not a
     * whole number from 0 to 2^31-1 (then no wipe is sent).
     */
    static long wipeCount(Object frame) {
        long count = Json.number(frame, "wipe", -1);
        return count >= 0 && count <= Integer.MAX_VALUE ? count : -1;
    }

    /** The texts of a CONFIG, or null when they are not a JSON object of name → text within the bounds, or none. */
    static BrowserTexts parse(byte[] bytes) {
        if (bytes == null || bytes.length == 0 || bytes.length > RelayFrame.TEXTS_MAX) {
            return null;
        }
        Map<String, String> checked = checked(Json.parse(bytes));
        return checked == null || checked.isEmpty() ? null : new BrowserTexts(Collections.unmodifiableMap(checked));
    }

    private static Map<String, String> checked(Object value) {
        if (!(value instanceof Map)) {
            return null;
        }
        Map<?, ?> map = (Map<?, ?>) value;
        if (map.size() > NAMES_MAX) {
            return null;
        }
        Map<String, String> out = new LinkedHashMap<>();
        for (Map.Entry<?, ?> entry : map.entrySet()) {
            if (!(entry.getKey() instanceof String) || !(entry.getValue() instanceof String)) {
                return null;
            }
            String name = (String) entry.getKey();
            String text = (String) entry.getValue();
            if (!name(name) || text.length() > TEXT_MAX) {
                return null;
            }
            out.put(name, text);
        }
        return out;
    }

    private static boolean name(String name) {
        if (name.isEmpty() || name.length() > NAME_MAX) {
            return false;
        }
        for (int index = 0; index < name.length(); index++) {
            char unit = name.charAt(index);
            if (!(unit >= 'A' && unit <= 'Z') && !(unit >= '0' && unit <= '9') && unit != '_') {
                return false;
            }
        }
        return true;
    }

    boolean empty() {
        return texts.isEmpty();
    }

    /** The text of {@code name}, or the empty text. */
    String get(String name) {
        String text = texts.get(name);
        return text == null ? "" : text;
    }

    /** The template {@code name} with {@code {0}}, {@code {1}} filled, in one pass. */
    String fill(String name, String... values) {
        return fillTemplate(get(name), values);
    }

    /** Fills {@code {0}}, {@code {1}} … in one pass; a placeholder with no value stays as it is. */
    static String fillTemplate(String template, String... values) {
        StringBuilder out = new StringBuilder(template.length() + 32);
        int index = 0;
        while (index < template.length()) {
            char unit = template.charAt(index);
            if (unit == '{' && index + 2 < template.length() && template.charAt(index + 2) == '}') {
                int which = template.charAt(index + 1) - '0';
                if (which >= 0 && which <= 9 && which < values.length) {
                    out.append(values[which]);
                    index += 3;
                    continue;
                }
            }
            out.append(unit);
            index++;
        }
        return out.toString();
    }

    /**
     * Page text as the browser's frame draws it: forbidden characters and lone surrogates as {@code [U+XXXX]}, a line
     * feed kept only when {@code lines} (else escaped too), cut after {@code max} units with an ellipsis.
     */
    static String clean(String text, int max, boolean lines) {
        if (text == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(Math.min(text.length(), max) + 16);
        int index = 0;
        while (index < text.length()) {
            if (out.length() >= max) {
                out.append('…');
                break;
            }
            char unit = text.charAt(index);
            int point;
            int width;
            if (Character.isHighSurrogate(unit) && index + 1 < text.length()
                    && Character.isLowSurrogate(text.charAt(index + 1))) {
                point = Character.toCodePoint(unit, text.charAt(index + 1));
                width = 2;
            } else {
                point = unit;
                width = 1;
            }
            if (Character.isSurrogate(unit) && width == 1) {
                escape(out, point);
            } else if (point == '\n' && lines) {
                out.append('\n');
            } else if (forbidden(point)) {
                escape(out, point);
            } else {
                out.appendCodePoint(point);
            }
            index += width;
        }
        return out.toString();
    }

    /** A download's file name for the save dialog: {@link #clean} on one line, no path separator, never empty. */
    static String fileName(String name, String fallback) {
        String cleaned = clean(name, 120, false).replace('/', '_').replace('\\', '_').replace(':', '_').trim();
        while (cleaned.startsWith(".")) {
            cleaned = cleaned.substring(1);
        }
        return cleaned.isEmpty() ? fallback : cleaned;
    }

    private static void escape(StringBuilder out, int point) {
        String hex = Integer.toHexString(point).toUpperCase(java.util.Locale.ROOT);
        out.append("[U+");
        for (int pad = hex.length(); pad < 4; pad++) {
            out.append('0');
        }
        out.append(hex).append(']');
    }

    /** yw-core {@code is_forbidden_display_char} (2026-12-05 A4-8: the same set; Rust's {@code is_control} is Cc). */
    static boolean forbidden(int point) {
        return point <= 0x1F
                || (point >= 0x7F && point <= 0x9F)
                || point == 0x00A0
                || point == 0x00AD
                || (point >= 0x0300 && point <= 0x036F)
                || point == 0x061C
                || point == 0x115F
                || point == 0x1160
                || point == 0x1680
                || (point >= 0x17B4 && point <= 0x17B5)
                || (point >= 0x180B && point <= 0x180F)
                || (point >= 0x1AB0 && point <= 0x1AFF)
                || (point >= 0x1DC0 && point <= 0x1DFF)
                || (point >= 0x2000 && point <= 0x200F)
                || (point >= 0x2028 && point <= 0x202F)
                || (point >= 0x205F && point <= 0x206F)
                || (point >= 0x20D0 && point <= 0x20FF)
                || point == 0x2800
                || point == 0x3000
                || point == 0x3164
                || (point >= 0xFE00 && point <= 0xFE0F)
                || (point >= 0xFE20 && point <= 0xFE2F)
                || point == 0xFEFF
                || point == 0xFFA0
                || (point >= 0xFFF9 && point <= 0xFFFC)
                || (point >= 0x1BCA0 && point <= 0x1BCA3)
                || (point >= 0x1D173 && point <= 0x1D17A)
                || (point >= 0xE0000 && point <= 0xE0FFF);
    }
}
