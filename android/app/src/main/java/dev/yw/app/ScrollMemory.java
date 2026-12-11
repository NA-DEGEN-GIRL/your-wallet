package dev.yw.app;

import java.util.HashMap;
import java.util.Map;

/**
 * The main screen's scroll memory (2026-12-11 A7-4, spec/04 §1.7, spec/15 §11.3): where each remembered screen was left,
 * for the ways back to it, and where the screen under a confirmation overlay was, as Windows' {@code app_scroll}. Rust's
 * logic works out the places ({@code yw_engine::screen::ScrollPlace}) and sends them in the frame {@code scroll}
 * ({@code yw-android ui_host}); the offsets are this view's own, in pixels, kept for this process only and emptied by a
 * lock (op {@code clear}). Nothing here is wallet data: a place is the name of a chain tab, a settings section, S08,
 * S13 or S14. Before, every screen entry went to the top. Platform-neutral (JVM tested).
 */
final class ScrollMemory {
    /** No change of the view. */
    static final int KEEP = -1;
    /** The most places kept (Rust has about 20). */
    static final int MAX_PLACES = 64;
    /** The longest place name taken. */
    static final int MAX_PLACE = 64;

    private final Map<String, Integer> places = new HashMap<>();
    /** The offset of the screen a confirmation overlay opened over, or -1. */
    private int underOverlay = -1;

    /**
     * One {@code scroll} frame at the view's offset {@code current} (-1: no view, nothing is noted): the offset to show
     * once the next model is drawn, or {@link #KEEP}.
     */
    int apply(Object frame, int current) {
        String op = Json.string(frame, "op");
        String place = Json.string(frame, "place");
        if (place != null && (place.isEmpty() || place.length() > MAX_PLACE)) {
            place = null;
        }
        if (op == null) {
            return KEEP;
        }
        switch (op) {
            case "leave":
                if (current >= 0 && Boolean.TRUE.equals(Json.bool(frame, "under"))) {
                    underOverlay = current;
                }
                note(place, current);
                return KEEP;
            case "under": {
                int under = underOverlay;
                underOverlay = -1;
                return Boolean.TRUE.equals(Json.bool(frame, "same")) && under >= 0 ? under : 0;
            }
            case "back": {
                Integer left = place == null ? null : places.get(place);
                return left == null ? 0 : left;
            }
            case "in_place": {
                int under = underOverlay;
                underOverlay = -1;
                return under >= 0 ? under : KEEP;
            }
            case "tab":
                note(place, current);
                return 0;
            case "clear":
                places.clear();
                underOverlay = -1;
                return KEEP;
            default:
                return KEEP;
        }
    }

    private void note(String place, int current) {
        if (place == null || current < 0) {
            return;
        }
        if (places.size() >= MAX_PLACES && !places.containsKey(place)) {
            return;
        }
        places.put(place, current);
    }
}
