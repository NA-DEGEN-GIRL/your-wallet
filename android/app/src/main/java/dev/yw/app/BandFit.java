package dev.yw.app;

/**
 * The text size of a secret window's warning bands (spec/15 §9.1; 2026-11-26 A3-0b). The bands never give way to the
 * content, the completions or the keyboard; but in a window that is lower than the bands themselves (a split screen with
 * the largest font) the last band was cut off at the window's end. There, and only there, the bands' text and padding
 * are drawn smaller, in steps, until every band is whole. A window that cannot hold them even at the lowest step cuts
 * them from the bottom and shows nothing else: neither the content nor the keyboard has any height there
 * ({@link KeyLayout#keyHeight}).
 *
 * <p>Platform-neutral: tested by the JVM runner (JvmTests.bandFit).
 */
final class BandFit {
    /** The user's font size. */
    static final int FULL = 100;

    /** How much smaller each step is, in percent of {@link #FULL}. */
    static final int STEP = 10;

    /** The lowest step. */
    static final int LOWEST = 40;

    /** The lowest height of the text in dp while it is made smaller (a smaller user font stays as it is). */
    static final int TEXT_MIN_DP = 9;

    /** The height in px of all bands at a step. */
    interface Bands {
        int height(int percent);
    }

    private BandFit() {}

    /**
     * The first step, from {@link #FULL} down, whose bands fit in {@code room} px, else {@link #LOWEST}. The last call of
     * {@code bands} is the step returned.
     */
    static int percent(int room, Bands bands) {
        int percent = FULL;
        while (bands.height(percent) > room && percent > LOWEST) {
            percent -= STEP;
        }
        return percent;
    }

    /** The text size in px at {@code percent} of {@code full} px. */
    static float textSize(float full, int percent, float density) {
        return Math.max(full * percent / FULL, Math.min(full, TEXT_MIN_DP * density));
    }
}
