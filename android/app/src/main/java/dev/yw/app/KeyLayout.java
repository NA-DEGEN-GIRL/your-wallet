package dev.yw.app;

import java.util.Arrays;

/**
 * The app keyboard's fixed layout (spec/15 §9.2; 2026-11-25 A2-7): every secret field is typed here, never through
 * the system keyboard. The layout is fixed (not shuffled), and every key sends exactly one UTF-16 unit through
 * {@link Native#secretKey}, which Rust (yw-android secret_keys) hands to the engine's form: 0x08 Backspace, 0x0D
 * Enter, 0x20-0x7E a character. The layer keys only change the layer here; they send nothing.
 *
 * <p>Modes (the window model's {@code keys}): {@code text} (passwords, passphrases, keys: four layers that together
 * hold every printable ASCII character), {@code words} (W05: a-z and space), {@code letters} (W10: a-z), {@code none}.
 * 2026-11-27 A3-3 (spec/15 §9.2): and {@code url} (the RPC and API credential windows): the letters with {@code /} and
 * {@code .} at hand, and a URL layer first behind {@link #URLS} (the digits and every character of a URL besides the
 * letters: {@code :/.-_~?=&%#@+!$*,;'()[]}), whose shift leads on to the text mode's two symbol layers, so that every
 * printable ASCII character can be typed there too.
 *
 * <p>2026-11-27 A3-5 (spec/15 §9.2, §9.4): the private-key window W07 takes a keyboard per chain, each holding exactly
 * the characters its field keeps, after the charset's lowercasing (2026-11-27 A3-5 review: the engine's
 * {@code PrivateKeyHex} also takes {@code A}-{@code F} and keeps them lowercase, so the hex keyboard has only
 * {@code a}-{@code f}; before, this said "admits"), and the engine's charset still decides every unit:
 * {@code hex} (EVM: the digits,
 * {@code a}-{@code f} and the {@code x} of a {@code 0x} prefix, one layer), {@code base58} (Bitcoin WIF: the Base58
 * alphabet, no {@code 0 O I l}, digits always on top, the letters in a lower and an upper layer) and {@code key}
 * (Solana and Zcash, whose field takes Base58, hex, WIF or a JSON byte array: the digits always on top, every letter
 * in a lower and an upper layer, and {@code [ , ]} with space). No paste key in any of them (§9.4).
 *
 * <p>2026-12-09 A6-4 (spec/15 §9.2, §10): {@code pin} (W11 and W12's PINs and PUKs): it opens on a number pad
 * ({@link #PIN}, {@link #first}); {@link #LETTERS} leads to the text mode's letters, whose bottom row has
 * {@link #DIGITS} back to the pad, and the pad's {@link #SYMBOLS} to the text mode's symbol layers, so every printable
 * ASCII character can still be typed (a PIN may hold any, spec/10 §9.1).
 *
 * <p>Labels are the characters themselves or symbols (no word to translate, spec/15 §3.3). Platform-neutral: the
 * JVM runner checks the layout (JvmTests.keyLayout).
 */
final class KeyLayout {
    /** Shift: lower ↔ upper letters; in the symbol layers, the second symbol layer and back. */
    static final int SHIFT = -1;

    /** To the symbol layer. */
    static final int SYMBOLS = -2;

    /** Back to the letters. */
    static final int LETTERS = -3;

    /** To the URL layer (the {@code url} mode's letters; 2026-11-27 A3-3). */
    static final int URLS = -4;

    /** Back to the number pad (the {@code pin} mode; 2026-12-09 A6-4). */
    static final int DIGITS = -5;

    static final int BACKSPACE = 0x08;
    static final int ENTER = 0x0D;
    static final int SPACE = 0x20;

    /** The layers of the text mode. */
    static final int LOWER = 0;
    static final int UPPER = 1;
    static final int SYMBOL = 2;
    static final int MORE = 3;
    /** The URL layer of the {@code url} mode (2026-11-27 A3-3). */
    static final int URL = 4;
    /** The number pad of the {@code pin} mode, its first layer (2026-12-09 A6-4). */
    static final int PIN = 5;

    private KeyLayout() {}

    private static int[] chars(String text) {
        int[] codes = new int[text.length()];
        for (int at = 0; at < text.length(); at++) {
            codes[at] = text.charAt(at);
        }
        return codes;
    }

    private static int[] with(int first, String middle, int last) {
        int[] inner = chars(middle);
        int[] codes = new int[inner.length + 2];
        codes[0] = first;
        System.arraycopy(inner, 0, codes, 1, inner.length);
        codes[codes.length - 1] = last;
        return codes;
    }

    private static int[] ending(String keys, int last) {
        int[] row = Arrays.copyOf(chars(keys), keys.length() + 1);
        row[keys.length()] = last;
        return row;
    }

    /** The layer a keyboard of {@code mode} opens on (2026-12-09 A6-4: the number pad for {@code pin}). */
    static int first(String mode) {
        return "pin".equals(mode) ? PIN : LOWER;
    }

    /** The rows of {@code mode} in {@code layer} (a fresh array), top first; an empty array for none. */
    static int[][] rows(String mode, int layer) {
        if ("pin".equals(mode)) {
            if (layer == PIN) {
                return new int[][] {
                    chars("123"),
                    chars("456"),
                    chars("789"),
                    new int[] {LETTERS, '0', BACKSPACE},
                    new int[] {SYMBOLS, ENTER}
                };
            }
            int[][] text = rows("text", layer);
            if (layer == LOWER || layer == UPPER) {
                text[text.length - 1] = new int[] {DIGITS, SPACE, ENTER};
            }
            return text;
        }
        // 2026-12-16 (§9.2): Space used to squeeze the third row into twelve units.
        // Keep all three modes within ten and put Enter beside other keys, away from Delete.
        if ("words".equals(mode)) {
            return new int[][] {
                chars("qwertyuiop"), chars("asdfghjkl"), ending("zxcvbnm", BACKSPACE), new int[] {SPACE, ENTER}
            };
        }
        if ("letters".equals(mode)) {
            return new int[][] {chars("qwertyuiop"), chars("asdfghjkl"), with(BACKSPACE, "zxcvbnm", ENTER)};
        }
        if ("hex".equals(mode)) {
            return new int[][] {chars("1234567890"), with(BACKSPACE, "abcdefx", ENTER)};
        }
        boolean upper = layer == UPPER;
        if ("base58".equals(mode)) {
            return new int[][] {
                ending("123456789", BACKSPACE),
                chars(upper ? "QWERTYUP" : "qwertyuiop"),
                chars(upper ? "ASDFGHJKL" : "asdfghjk"),
                with(SHIFT, upper ? "ZXCVBNM" : "zxcvbnm", ENTER)
            };
        }
        if ("key".equals(mode)) {
            return new int[][] {
                chars("1234567890"),
                chars(upper ? "QWERTYUIOP" : "qwertyuiop"),
                chars(upper ? "ASDFGHJKL" : "asdfghjkl"),
                with(SHIFT, upper ? "ZXCVBNM" : "zxcvbnm", BACKSPACE),
                new int[] {'[', ',', SPACE, ']', ENTER}
            };
        }
        boolean url = "url".equals(mode);
        if (!"text".equals(mode) && !url) {
            return new int[0][];
        }
        if (url && layer == URL) {
            return new int[][] {
                chars("1234567890"),
                chars(":/.-_~?=&%"),
                with(SHIFT, "@#+!$*,;", BACKSPACE),
                new int[] {LETTERS, '\'', '(', ')', '[', ']', ENTER}
            };
        }
        if (url && (layer == LOWER || layer == UPPER)) {
            return new int[][] {
                chars(layer == UPPER ? "QWERTYUIOP" : "qwertyuiop"),
                chars(layer == UPPER ? "ASDFGHJKL" : "asdfghjkl"),
                with(SHIFT, layer == UPPER ? "ZXCVBNM" : "zxcvbnm", BACKSPACE),
                new int[] {URLS, '/', SPACE, '.', ENTER}
            };
        }
        switch (layer) {
            case UPPER:
                return new int[][] {
                    chars("QWERTYUIOP"),
                    chars("ASDFGHJKL"),
                    with(SHIFT, "ZXCVBNM", BACKSPACE),
                    new int[] {SYMBOLS, SPACE, ENTER}
                };
            case SYMBOL:
                return new int[][] {
                    chars("1234567890"),
                    chars("@#$%&-+()/"),
                    with(SHIFT, "*\"':;!?", BACKSPACE),
                    new int[] {LETTERS, ',', SPACE, '.', ENTER}
                };
            case MORE:
                return new int[][] {
                    chars("1234567890"),
                    chars("[]{}<>^_="),
                    with(SHIFT, "\\|~`", BACKSPACE),
                    new int[] {LETTERS, ',', SPACE, '.', ENTER}
                };
            default:
                return new int[][] {
                    chars("qwertyuiop"),
                    chars("asdfghjkl"),
                    with(SHIFT, "zxcvbnm", BACKSPACE),
                    new int[] {SYMBOLS, SPACE, ENTER}
                };
        }
    }

    /** The layer after pressing {@code code} in {@code layer} (a character key keeps the layer). */
    static int next(int layer, int code) {
        switch (code) {
            case SHIFT:
                if (layer == LOWER) {
                    return UPPER;
                }
                if (layer == UPPER) {
                    return LOWER;
                }
                return layer == SYMBOL ? MORE : SYMBOL;
            case SYMBOLS:
                return SYMBOL;
            case URLS:
                return URL;
            case DIGITS:
                return PIN;
            case LETTERS:
                return LOWER;
            default:
                return layer;
        }
    }

    /** Whether {@code code} is sent to Rust (a unit), not a layer key. */
    static boolean sends(int code) {
        return code >= 0;
    }

    /** The label drawn on a key: the character, or a symbol for the special keys. */
    static String label(int code, int layer) {
        switch (code) {
            case SHIFT:
                return layer == SYMBOL || layer == URL ? "#+=" : layer == MORE ? "123" : "⇧";
            case SYMBOLS:
                return layer == PIN ? "#+=" : "123";
            case URLS:
            case DIGITS:
                return "123";
            case LETTERS:
                return "abc";
            case BACKSPACE:
                return "⌫";
            case ENTER:
                return "⏎";
            case SPACE:
                return "␣";
            default:
                return String.valueOf((char) code);
        }
    }

    /** The height of a key row in dp when there is room. */
    static final int KEY_DP = 52;

    /** The lowest a key row gets in dp while the content still has any height. */
    static final int KEY_MIN_DP = 30;

    /** The height in dp the content above the keyboard keeps while the rows can still get lower. */
    static final int CONTENT_MIN_DP = 112;

    /** The keyboard's own padding in dp (half above the first row, half under the last one). */
    static final int PAD_DP = 8;

    /**
     * The height in px of each of {@code rows} key rows, when the window has {@code room} px for the content and the
     * keyboard together (2026-11-26 A2 final review, spec/15 §9.1: the bands are outside of it and never give way).
     * Full height when the content keeps {@link #CONTENT_MIN_DP}; else lower, down to {@link #KEY_MIN_DP}; then the
     * content gives way, and at last the keyboard takes what there is.
     */
    static float keyHeight(int room, int rows, float density) {
        if (rows <= 0) {
            return KEY_DP * density;
        }
        float all = Math.max(0, room - PAD_DP * density);
        float shared = (all - CONTENT_MIN_DP * density) / rows;
        float height = Math.max(KEY_MIN_DP * density, Math.min(KEY_DP * density, shared));
        return Math.min(height, all / rows);
    }

    /** How many key widths a key takes (space is wide). */
    static int span(int code) {
        return code == SPACE ? 4 : 1;
    }
}
