package dev.yw.app;

/** S10 and other main-window rows (2026-12-16, spec/15 §11.3). All widths are measured pixels. */
final class ButtonRows {
    private ButtonRows() {}

    // 2026-12-16: a paused or gated screen keeps only the current
    // model's request. User dismissal and replacement retire it.
    static final class PopupState {
        private long revision = -1;
        private boolean front;

        void request(long drawn) { revision = drawn; }
        void clear() { revision = -1; }
        void front(boolean visible) { front = visible; }
        boolean wants(long drawn) { return front && drawn >= 0 && drawn == revision; }
    }

    // 2026-12-16: a menu follows its picker (a network pill can intervene).
    // Geometry in viewport pixels. Use the larger side for a scrolling menu.
    static int[] popup(int height, int top, int bottom, int wanted) {
        int above = Math.max(0, Math.min(top, height));
        int below = Math.max(0, height - Math.max(0, bottom));
        if (below >= wanted || below >= above) {
            return new int[] {height - below, Math.min(below, wanted)};
        }
        int size = Math.min(above, wanted);
        return new int[] {above - size, size};
    }

    private static boolean button(String item, Object ctl) {
        return ("row".equals(item) || "lrow".equals(item)) && "button".equals(Json.string(ctl, "c"));
    }

    /** 2026-12-16: previously only secondary buttons could pair. Pickers, links,
     * tabs and non-buttons (in particular hold/progress items) still end a run. */
    static boolean plain(String item, Object ctl) {
        String label = Json.string(ctl, "text");
        String style = Json.string(ctl, "style");
        return button(item, ctl)
                && ("secondary".equals(style) || "primary".equals(style) || "danger".equals(style))
                && Json.get(ctl, "face") == null && Json.get(ctl, "badge") == null
                && label != null && !label.isEmpty() && label.indexOf('\n') < 0 && label.indexOf('\r') < 0;
    }

    static boolean tab(String item, Object ctl) {
        String style = Json.string(ctl, "style");
        return button(item, ctl) && ("tab_on".equals(style) || "tab_off".equals(style));
    }

    /** 2026-12-16: previously one line per tab. For up to four, try a single line
     * at the measured widths (including badge and minimum). Otherwise wrap labels
     * inside a two- or three-column grid. Keep the last row on the same grid. */
    static int[] tabWidths(int width, int gap, int minimum, int[] wanted) {
        int count = wanted.length;
        int spare = width - (count - 1) * gap;
        for (int size : wanted) {
            spare -= size;
        }
        if (count <= 4 && spare >= 0) {
            int[] widths = wanted.clone();
            for (int i = 0; i < count; i++) {
                int share = spare / (count - i);
                widths[i] += share;
                spare -= share;
            }
            return widths;
        }
        int columns = Math.min(count, count <= 4 ? 2 : 3);
        while (columns > 1 && width < columns * minimum + (columns - 1) * gap) {
            columns--;
        }
        int[] widths = new int[columns];
        java.util.Arrays.fill(widths, (width - (columns - 1) * gap) / columns);
        return widths;
    }

    /** Consume only the first button on a miss, so the next two can still share a line. */
    static int columns(int width, int gap, int[] wanted, int first) {
        if (first + 1 >= wanted.length || width <= gap) {
            return 1;
        }
        int half = (width - gap) / 2;
        return wanted[first] <= half && wanted[first + 1] <= half ? 2 : 1;
    }
}
