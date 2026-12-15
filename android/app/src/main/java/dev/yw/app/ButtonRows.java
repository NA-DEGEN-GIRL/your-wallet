package dev.yw.app;

/** S10 and other main-window rows (2026-12-16, spec/15 §11.3). All widths are measured pixels. */
final class ButtonRows {
    private ButtonRows() {}

    /** A run ends at every other control, including a picker (secondary with an entry face). */
    static boolean plain(String item, Object ctl) {
        String label = Json.string(ctl, "text");
        return ("row".equals(item) || "lrow".equals(item))
                && "button".equals(Json.string(ctl, "c"))
                && "secondary".equals(Json.string(ctl, "style"))
                && Json.get(ctl, "face") == null && Json.get(ctl, "badge") == null
                && label != null && !label.isEmpty() && label.indexOf('\n') < 0 && label.indexOf('\r') < 0;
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
