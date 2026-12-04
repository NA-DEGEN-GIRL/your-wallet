package dev.yw.app;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * The screen-reader nodes of the drawn windows (spec/15 §8.3, §9.1; 2026-12-04 A5-6, 주인 위임 결정(2026-11-26)), pure
 * so the JVM tests reach them. The approval window, the app keyboard and W08's word grid are drawn by hand, so a screen
 * reader saw nothing there before; {@link VirtualNodes} now hands it these nodes: a label and a region each, never a
 * secret (a key's glyph, a word's number, an approval text line that is on the screen anyway).
 *
 * <p><b>Only {@code 거부} acts.</b> Every node but the approval window's {@code 거부} node has no action but the screen
 * reader's own focus; a {@code performAction} of anything else on any node does nothing ({@link #acts}). So no
 * accessibility service approves, ticks the acknowledgement, turns an account on, types a key or picks a completion by an
 * action: those happen only by a touch, which goes through every rule of the window (Rust's for the approval window,
 * §8.6). A screen-reader user's double tap on a node with no action is a touch the system makes at the node's centre
 * (TalkBack's fallback) and meets the same rules — an approving touch the system marks as made for accessibility
 * (FLAG_IS_ACCESSIBILITY_EVENT) is refused by Rust (§8.6), so whether a screen-reader user can approve rests on how the
 * system marks that touch (spec/15 §8.3 residual). {@code 거부} by a service is the same as Back (rejected; a service can
 * always end an approval).
 */
final class A11yNodes {
    /** The virtual id of the approval window's {@code 거부} node (the others count up from {@link #FIRST}). */
    static final int REJECT = 1;
    /** The first virtual id of a plain node. */
    static final int FIRST = 2;
    /** The most nodes one view hands out (a long approval: only the lines on the screen are nodes). */
    static final int MAX = 512;

    /** One node: its virtual id, region (view pixels) and label, and whether it acts on a click. */
    static final class Node {
        final int id;
        final int left;
        final int top;
        final int right;
        final int bottom;
        final String label;
        final boolean acts;

        Node(int id, int left, int top, int right, int bottom, String label, boolean acts) {
            this.id = id;
            this.left = left;
            this.top = top;
            this.right = right;
            this.bottom = bottom;
            this.label = label == null ? "" : label;
            this.acts = acts;
        }

        boolean contains(int x, int y) {
            return x >= left && x < right && y >= top && y < bottom;
        }
    }

    private A11yNodes() {}

    /**
     * The approval window's nodes for {@code model} scrolled to {@code scroll} (none for no model or a blank one): the
     * {@code 거부} node first when the model names its region (its label the bar texts inside it), then one node per text
     * line of the bands, of the content inside the viewport (clipped to it) and of the rest of the bar. No node for a
     * box; none acts but {@code 거부}.
     */
    static List<Node> approval(ApprovalModel model, int scroll) {
        if (model == null || model.blank()) {
            return Collections.emptyList();
        }
        List<Node> nodes = new ArrayList<>();
        int[] reject = model.reject;
        StringBuilder rejectLabel = new StringBuilder();
        List<int[]> plain = new ArrayList<>();
        List<String> labels = new ArrayList<>();
        for (ApprovalModel.Item item : model.top) {
            line(model, item, 0, 0, null, plain, labels);
        }
        int[] view = model.view;
        for (ApprovalModel.Item item : model.items) {
            line(model, item, view[0], view[1] - scroll, view, plain, labels);
        }
        for (ApprovalModel.Item item : model.bar) {
            if (!item.text) {
                continue;
            }
            int[] at = region(model, item, 0, 0);
            if (reject != null && at[0] >= reject[0] && at[2] <= reject[2] && at[1] >= reject[1] && at[3] <= reject[3]) {
                if (rejectLabel.length() > 0) {
                    rejectLabel.append(' ');
                }
                rejectLabel.append(text(item));
                continue;
            }
            plain.add(at);
            labels.add(text(item));
        }
        if (reject != null) {
            nodes.add(new Node(REJECT, reject[0], reject[1], reject[2], reject[3], rejectLabel.toString(), true));
        }
        for (int at = 0; at < plain.size() && nodes.size() < MAX; at++) {
            int[] r = plain.get(at);
            nodes.add(new Node(FIRST + at, r[0], r[1], r[2], r[3], labels.get(at), false));
        }
        return nodes;
    }

    /** A text line moved by (dx, dy), clipped to {@code clip} when given (and left out when nothing is inside). */
    private static void line(ApprovalModel model, ApprovalModel.Item item, int dx, int dy, int[] clip, List<int[]> out,
            List<String> labels) {
        if (!item.text) {
            return;
        }
        int[] at = region(model, item, dx, dy);
        if (clip != null) {
            at[0] = Math.max(at[0], clip[0]);
            at[1] = Math.max(at[1], clip[1]);
            at[2] = Math.min(at[2], clip[2]);
            at[3] = Math.min(at[3], clip[3]);
            if (at[0] >= at[2] || at[1] >= at[3]) {
                return;
            }
        }
        out.add(at);
        labels.add(text(item));
    }

    private static int[] region(ApprovalModel model, ApprovalModel.Item item, int dx, int dy) {
        int left = item.xs.length == 0 ? 0 : item.xs[0];
        int height = Math.max(1, model.height(item.role));
        return new int[] {left + dx, item.y + dy, Math.max(left + 1, model.right(item)) + dx, item.y + height + dy};
    }

    private static String text(ApprovalModel.Item item) {
        return new String(item.points, 0, item.points.length);
    }

    /**
     * The word grid's nodes (W08): cell {@code i} labelled with its number only, never its word; {@code cells} are the
     * cells' regions in order.
     */
    static List<Node> numbered(List<int[]> cells) {
        List<Node> nodes = new ArrayList<>();
        for (int at = 0; at < cells.size() && nodes.size() < MAX; at++) {
            int[] r = cells.get(at);
            nodes.add(new Node(FIRST + at, r[0], r[1], r[2], r[3], String.valueOf(at + 1), false));
        }
        return nodes;
    }

    /** The node of {@code nodes} with virtual id {@code id}, or null. */
    static Node find(List<Node> nodes, int id) {
        for (Node node : nodes) {
            if (node.id == id) {
                return node;
            }
        }
        return null;
    }

    /** The top node of {@code nodes} at (x, y) (the first that holds it), or null. */
    static Node at(List<Node> nodes, int x, int y) {
        for (Node node : nodes) {
            if (node.contains(x, y)) {
                return node;
            }
        }
        return null;
    }

    /**
     * Whether the approval window hands out its nodes (2026-12-05 A5-6 review, spec/15 §8.3, §18 98 (6)): from API 34
     * always (the window's data-sensitive mark keeps them and their events from services that are not tools), below only
     * while touch exploration is on — there every service would get them. Before, every API: below 34 every service, tool
     * or not, got each approval text line with its region, which it had not before A5-6.
     */
    static boolean approvalExposed(int sdk, boolean exploring) {
        return sdk >= 34 || exploring;
    }

    /**
     * Whether a change of a view's nodes is told (2026-12-05 A5-6 review, spec/15 §8.3, §18 98 (6)): always for a view
     * that is not {@code quiet}; for a quiet one (the app keyboard: its layer switches would tell the pattern of what is
     * typed) only while touch exploration is on or one of its nodes holds the screen reader's focus.
     */
    static boolean announces(boolean quiet, boolean exploring, boolean focusHeld) {
        return !quiet || exploring || focusHeld;
    }

    /** The AccessibilityNodeInfo.ACTION_CLICK value (a constant of the platform, pinned by the JVM tests). */
    static final int ACTION_CLICK = 0x00000010;

    /**
     * Whether {@code action} on node {@code id} of {@code nodes} acts: only a click on a node that acts (the approval
     * window's {@code 거부}). Focus actions are the screen reader's own and act on nothing of the window.
     */
    static boolean acts(List<Node> nodes, int id, int action) {
        Node node = find(nodes, id);
        return node != null && node.acts && action == ACTION_CLICK;
    }
}
