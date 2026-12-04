package dev.yw.app;

import android.graphics.Rect;
import android.os.Build;
import android.os.Bundle;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewParent;
import android.view.accessibility.AccessibilityEvent;
import android.view.accessibility.AccessibilityManager;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.accessibility.AccessibilityNodeProvider;
import java.util.List;

/**
 * The screen-reader tree of one hand-drawn view (spec/15 §8.3, §9.1; 2026-12-04 A5-6): the view's nodes as
 * {@link A11yNodes} makes them, handed out as virtual children with their label and region and nothing else. A node's
 * only actions are the screen reader's focus pair, and a click on the one node that acts ({@link A11yNodes#acts}, the
 * approval window's {@code 거부}); {@link #performAction} refuses every other action on every node and on the view
 * itself. Hover events (touch exploration) move the focus over the nodes. A view with no source (a secret window below
 * API 34, where its nodes would reach every accessibility service, not only the tools) has none.
 *
 * <p>2026-12-05 A5-6 review (spec/15 §8.3, §18 98 (6)): a quiet view (the app keyboard) tells no change of its nodes
 * ({@link #changed}) unless touch exploration is on or one of its nodes holds the screen reader's focus
 * ({@link A11yNodes#announces}) — before, every layer switch (shift, digits, symbols) sent a content-change event while
 * any service was on, so a service that declares itself a tool (falsely too) learned the layer pattern of what was typed.
 * The keyboard also hands out its nodes only while touch exploration is on ({@link #exploring}).
 */
final class VirtualNodes extends AccessibilityNodeProvider {
    /** Where the nodes come from and where the one click goes. */
    interface Source {
        /** The nodes now (view pixels). */
        List<A11yNodes.Node> nodes();

        /** The click on node {@code id}, which {@link A11yNodes#acts} let through. */
        void act(int id);
    }

    private static final int NONE = Integer.MIN_VALUE;

    private final View host;
    private final Source source;
    /** Whether a change is told only while touch exploration is on or a node holds the focus (class doc). */
    private final boolean quiet;
    private int focused = NONE;
    private int hovered = NONE;

    VirtualNodes(View host, Source source) {
        this(host, source, false);
    }

    VirtualNodes(View host, Source source, boolean quiet) {
        this.host = host;
        this.source = source;
        this.quiet = quiet;
    }

    /** Whether an accessibility service is on and touch exploration with it (a screen reader's hover). */
    static boolean exploring(android.content.Context context) {
        AccessibilityManager manager = context.getSystemService(AccessibilityManager.class);
        return manager != null && manager.isEnabled() && manager.isTouchExplorationEnabled();
    }

    @Override
    @SuppressWarnings("deprecation") // obtain and setBoundsInParent: the forms API 29 has too
    public AccessibilityNodeInfo createAccessibilityNodeInfo(int id) {
        List<A11yNodes.Node> nodes = source.nodes();
        if (id == View.NO_ID) {
            AccessibilityNodeInfo info = AccessibilityNodeInfo.obtain(host);
            host.onInitializeAccessibilityNodeInfo(info);
            for (A11yNodes.Node node : nodes) {
                info.addChild(host, node.id);
            }
            return info;
        }
        A11yNodes.Node node = A11yNodes.find(nodes, id);
        if (node == null) {
            return null;
        }
        AccessibilityNodeInfo info = AccessibilityNodeInfo.obtain(host, id);
        info.setPackageName(host.getContext().getPackageName());
        info.setClassName(node.acts ? "android.widget.Button" : "android.widget.TextView");
        info.setParent(host);
        info.setSource(host, id);
        Rect bounds = new Rect(node.left, node.top, node.right, node.bottom);
        info.setBoundsInParent(bounds);
        int[] origin = new int[2];
        host.getLocationOnScreen(origin);
        bounds.offset(origin[0], origin[1]);
        info.setBoundsInScreen(bounds);
        info.setVisibleToUser(true);
        info.setEnabled(true);
        info.setImportantForAccessibility(true);
        if (node.acts) {
            info.setContentDescription(node.label);
            info.setClickable(true);
            info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_CLICK);
        } else {
            info.setText(node.label);
        }
        if (Build.VERSION.SDK_INT >= 34) {
            sensitive(info);
        }
        info.setAccessibilityFocused(focused == id);
        info.addAction(focused == id ? AccessibilityNodeInfo.AccessibilityAction.ACTION_CLEAR_ACCESSIBILITY_FOCUS
                : AccessibilityNodeInfo.AccessibilityAction.ACTION_ACCESSIBILITY_FOCUS);
        return info;
    }

    @Override
    public boolean performAction(int id, int action, Bundle arguments) {
        List<A11yNodes.Node> nodes = source.nodes();
        if (id == View.NO_ID) {
            return false; // the view itself does nothing for a service
        }
        A11yNodes.Node node = A11yNodes.find(nodes, id);
        if (node == null) {
            return false;
        }
        switch (action) {
            case AccessibilityNodeInfo.ACTION_ACCESSIBILITY_FOCUS:
                if (focused != id) {
                    int before = focused;
                    focused = id;
                    if (before != NONE) {
                        send(before, AccessibilityEvent.TYPE_VIEW_ACCESSIBILITY_FOCUS_CLEARED);
                    }
                    send(id, AccessibilityEvent.TYPE_VIEW_ACCESSIBILITY_FOCUSED);
                    host.invalidate();
                }
                return true;
            case AccessibilityNodeInfo.ACTION_CLEAR_ACCESSIBILITY_FOCUS:
                if (focused == id) {
                    focused = NONE;
                    send(id, AccessibilityEvent.TYPE_VIEW_ACCESSIBILITY_FOCUS_CLEARED);
                    host.invalidate();
                }
                return true;
            default:
                // 2026-12-04 A5-6 (spec/15 §8.3): only 거부's click acts; approve, the acknowledgement, an account, a key
                // or a completion never do, whatever a service sends.
                if (A11yNodes.acts(nodes, id, action)) {
                    source.act(id);
                    send(id, AccessibilityEvent.TYPE_VIEW_CLICKED);
                    return true;
                }
                return false;
        }
    }

    /** A hover event of the view (touch exploration): the node under it is entered; whether one was. */
    boolean hover(MotionEvent event) {
        if (!exploring(host.getContext())) {
            return false;
        }
        int now = NONE;
        if (event.getActionMasked() != MotionEvent.ACTION_HOVER_EXIT) {
            A11yNodes.Node node = A11yNodes.at(source.nodes(), Math.round(event.getX()), Math.round(event.getY()));
            now = node == null ? NONE : node.id;
        }
        if (now != hovered) {
            int before = hovered;
            hovered = now;
            if (now != NONE) {
                send(now, AccessibilityEvent.TYPE_VIEW_HOVER_ENTER);
            }
            if (before != NONE) {
                send(before, AccessibilityEvent.TYPE_VIEW_HOVER_EXIT);
            }
        }
        return now != NONE;
    }

    /** The nodes changed (a new model, a scroll, a layer): the screen reader reads them again. */
    void changed() {
        if (!enabled()) {
            return;
        }
        if (focused != NONE && A11yNodes.find(source.nodes(), focused) == null) {
            focused = NONE;
        }
        if (!A11yNodes.announces(quiet, exploring(host.getContext()), focused != NONE)) {
            return;
        }
        ViewParent parent = host.getParent();
        if (parent == null) {
            return;
        }
        AccessibilityEvent event = event(AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED);
        if (Build.VERSION.SDK_INT >= 34) {
            sensitive(event);
        }
        event.setContentChangeTypes(AccessibilityEvent.CONTENT_CHANGE_TYPE_SUBTREE);
        event.setSource(host);
        parent.requestSendAccessibilityEvent(host, event);
    }

    private boolean enabled() {
        AccessibilityManager manager = host.getContext().getSystemService(AccessibilityManager.class);
        return manager != null && manager.isEnabled();
    }

    private void send(int id, int type) {
        ViewParent parent = host.getParent();
        if (parent == null || !enabled()) {
            return;
        }
        A11yNodes.Node node = A11yNodes.find(source.nodes(), id);
        AccessibilityEvent event = event(type);
        event.setPackageName(host.getContext().getPackageName());
        event.setSource(host, id);
        if (Build.VERSION.SDK_INT >= 34) {
            sensitive(event);
        }
        if (node != null) {
            event.setClassName(node.acts ? "android.widget.Button" : "android.widget.TextView");
            event.getText().add(node.label);
        }
        parent.requestSendAccessibilityEvent(host, event);
    }

    /**
     * A node of a data-sensitive window is marked so itself (API 34+): the platform then hands it and its events only to
     * services that are accessibility tools, as it does for the window's own views (2026-12-04 A5-6, spec/15 §8.3).
     */
    @android.annotation.TargetApi(34)
    private void sensitive(AccessibilityNodeInfo info) {
        if (host.isAccessibilityDataSensitive()) {
            info.setAccessibilityDataSensitive(true);
        }
    }

    @android.annotation.TargetApi(34)
    private void sensitive(AccessibilityEvent event) {
        if (host.isAccessibilityDataSensitive()) {
            event.setAccessibilityDataSensitive(true);
        }
    }

    @SuppressWarnings("deprecation")
    private static AccessibilityEvent event(int type) {
        return Build.VERSION.SDK_INT >= 30 ? new AccessibilityEvent(type) : AccessibilityEvent.obtain(type);
    }
}
