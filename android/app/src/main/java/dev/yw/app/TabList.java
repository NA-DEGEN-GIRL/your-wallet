package dev.yw.app;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * The in-app browser's open tabs in order and the one shown (spec/15 §7.1; 2026-12-05 A4-8): at most {@link #MAX}. A
 * new tab is shown; when the shown tab closes, the one after it is shown (or, for the last, the one before).
 *
 * <p>Platform-neutral: tested by the JVM runner.
 */
final class TabList<T> {
    /** Tabs at most (spec/15 §7.1). */
    static final int MAX = 8;

    private final List<T> tabs = new ArrayList<>();
    private T current;

    boolean full() {
        return tabs.size() >= MAX;
    }

    int size() {
        return tabs.size();
    }

    /** Adds {@code tab} and shows it; false when {@link #full}. */
    boolean add(T tab) {
        if (full() || tabs.contains(tab)) {
            return false;
        }
        tabs.add(tab);
        current = tab;
        return true;
    }

    T current() {
        return current;
    }

    /** Shows {@code tab}; false when it is not open. */
    boolean select(T tab) {
        if (!tabs.contains(tab)) {
            return false;
        }
        current = tab;
        return true;
    }

    /** Removes {@code tab}; returns the tab shown now (null when none is left). */
    T remove(T tab) {
        int index = tabs.indexOf(tab);
        if (index < 0) {
            return current;
        }
        tabs.remove(index);
        if (tab.equals(current)) {
            current = tabs.isEmpty() ? null : tabs.get(Math.min(index, tabs.size() - 1));
        }
        return current;
    }

    List<T> all() {
        return Collections.unmodifiableList(new ArrayList<>(tabs));
    }
}
