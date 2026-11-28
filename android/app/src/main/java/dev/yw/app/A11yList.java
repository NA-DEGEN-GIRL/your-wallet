package dev.yw.app;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Function;

/**
 * The accessibility facts of a secret or approval window (spec/15 §8.3; 2026-11-28 A5-1), pure so the JVM tests reach
 * it: which enabled services count and what their apps are called. Java only reads; Rust decides the band and escapes the
 * names (yw-engine protection).
 *
 * <p>A service counts unless its app is known to be part of the system image (ApplicationInfo.FLAG_SYSTEM; an updated
 * system app is still one). Its isAccessibilityTool declaration is never read: the service makes it itself. Two sources
 * are joined: the services AccessibilityManager lists as enabled, and the components the secure setting
 * enabled_accessibility_services names — a component only the setting names (the manager did not list it: not visible to
 * this app, or not bound yet) is looked up; one that cannot be looked up counts, with no name. A setting part that is no
 * component counts too (fail toward the warning).
 */
final class A11yList {
    /** One enabled service as Java read it. */
    static final class Entry {
        /** Its component, flattened ("pkg/pkg.Class"); null when unknown. */
        final String component;
        /** Its app is part of the system image; null when unknown (counts). */
        final Boolean system;
        /** Its app's label; null or "" when none could be read. */
        final String label;

        Entry(String component, Boolean system, String label) {
            this.component = component;
            this.system = system;
            this.label = label;
        }
    }

    private A11yList() {}

    /**
     * A component of the setting in its long form ("pkg/.Cls" is "pkg/pkg.Cls", as ComponentName.unflattenFromString
     * reads it); null for a part that is no component.
     */
    static String normalize(String part) {
        if (part == null) {
            return null;
        }
        String text = part.trim();
        int slash = text.indexOf('/');
        if (slash <= 0 || slash == text.length() - 1 || text.indexOf('/', slash + 1) >= 0) {
            return null;
        }
        String pkg = text.substring(0, slash);
        String cls = text.substring(slash + 1);
        return pkg + "/" + (cls.startsWith(".") ? pkg + cls : cls);
    }

    /**
     * The two accessibility members (Wire.a11yMembers) from the manager's {@code listed} entries (null: it gave no list,
     * so unknown) and the raw {@code setting}; {@code lookup} reads the app of a component only the setting names (null:
     * it could not be read).
     */
    static String members(List<Entry> listed, String setting, Function<String, Entry> lookup) {
        if (listed == null) {
            return Wire.a11yMembers(0, null);
        }
        Set<String> seen = new HashSet<>();
        List<String> labels = new ArrayList<>();
        int count = 0;
        for (Entry entry : listed) {
            if (entry.component != null) {
                seen.add(entry.component);
            }
            if (Boolean.TRUE.equals(entry.system)) {
                continue;
            }
            count++;
            labels.add(entry.label == null ? "" : entry.label);
        }
        if (setting != null) {
            for (String part : setting.split(":")) {
                if (part.trim().isEmpty()) {
                    continue;
                }
                String component = normalize(part);
                if (component != null && !seen.add(component)) {
                    continue;
                }
                Entry entry = component == null ? null : lookup.apply(component);
                if (entry != null && Boolean.TRUE.equals(entry.system)) {
                    continue;
                }
                count++;
                labels.add(entry == null || entry.label == null ? "" : entry.label);
            }
        }
        return Wire.a11yMembers(count, labels);
    }
}
