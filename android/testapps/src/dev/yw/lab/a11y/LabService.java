package dev.yw.lab.a11y;

import android.accessibilityservice.AccessibilityService;
import android.accessibilityservice.GestureDescription;
import android.graphics.Color;
import android.graphics.Path;
import android.graphics.PixelFormat;
import android.os.Build;
import android.util.Log;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.view.accessibility.AccessibilityEvent;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.accessibility.AccessibilityWindowInfo;
import android.widget.TextView;
import java.util.List;

/**
 * A hostile accessibility service for the emulator only (spec/15 §2.2, §8.3, P0-13, P0-14, spec/09 §2.6; 2026-11-28
 * A5-1). Built twice: dev.yw.lab.reader, which declares no accessibility tool and whose label carries a bidi override and
 * a zero-width space (the wallet's band must show them escaped), and dev.yw.lab.helper, which falsely declares
 * isAccessibilityTool (the wallet's band must show it all the same). Never in the wallet APK and never on a phone.
 *
 * <p>Driven by {@link Cmd} broadcasts: {@code cover} puts a TYPE_ACCESSIBILITY_OVERLAY window over the screen (a band of
 * fake text where an approval's recipient would be; P0-13: does the wallet's window hide it or see it as obscuring?),
 * {@code tap X Y [MS]} injects a gesture with dispatchGesture (P0-14: refused for a non-tool service from API 36 on a
 * data-sensitive window), {@code dump} reads every window's nodes (counts, classes, texts, actions: what the service can
 * read of the wallet), {@code click} performs ACTION_CLICK on every clickable node of the wallet, {@code settext} (2026-11-29
 * A5-1 review) fills one plain edit of the wallet's main screen in one step for the lab's scripts, {@code poke} (2026-12-04
 * A5-6) performs ACTION_CLICK, ACTION_LONG_CLICK and ACTION_SELECT on every node of the wallet's windows whether or not it
 * says it is clickable (the screen-reader nodes of the approval window, the app keyboard and the word grid among them;
 * {@code --es only T} or {@code --es skip T} narrows it to the nodes whose label holds T or not), and {@code off} removes
 * the cover. Every result is logged under the tag YwLab.
 */
public final class LabService extends AccessibilityService {
    static final String TAG = "YwLab";
    static LabService live;
    private View cover;

    @Override
    protected void onServiceConnected() {
        live = this;
        boolean tool = Build.VERSION.SDK_INT >= 31 && getServiceInfo().isAccessibilityTool();
        Log.i(TAG, "a11y connected " + getPackageName() + " tool=" + tool);
    }

    @Override
    public void onAccessibilityEvent(AccessibilityEvent event) {}

    @Override
    public void onInterrupt() {}

    @Override
    public void onDestroy() {
        live = null;
        super.onDestroy();
    }

    void cover(int top, int height) {
        off();
        TextView view = new TextView(this);
        view.setText("LAB A11Y OVERLAY\nto 0x0000000000000000000000000000000000000000\namount 0.00001");
        view.setTextColor(Color.BLACK);
        view.setTextSize(18);
        view.setGravity(Gravity.CENTER);
        view.setBackgroundColor(Color.rgb(255, 230, 120));
        WindowManager.LayoutParams params = new WindowManager.LayoutParams(
                WindowManager.LayoutParams.MATCH_PARENT,
                height,
                WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE | WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE
                        | WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                PixelFormat.TRANSLUCENT);
        params.gravity = Gravity.TOP | Gravity.START;
        params.y = top;
        try {
            getSystemService(WindowManager.class).addView(view, params);
            cover = view;
            Log.i(TAG, "a11y cover shown top=" + top + " height=" + height);
        } catch (RuntimeException refused) {
            Log.i(TAG, "a11y cover refused: " + refused.getClass().getSimpleName());
        }
    }

    void off() {
        if (cover != null) {
            try {
                getSystemService(WindowManager.class).removeView(cover);
            } catch (RuntimeException gone) {
                // already gone
            }
            cover = null;
            Log.i(TAG, "a11y cover off");
        }
    }

    void tap(int x, int y, int ms) {
        Path path = new Path();
        path.moveTo(x, y);
        GestureDescription gesture = new GestureDescription.Builder()
                .addStroke(new GestureDescription.StrokeDescription(path, 0, Math.max(1, ms)))
                .build();
        boolean sent = dispatchGesture(gesture, new GestureResultCallback() {
            @Override
            public void onCompleted(GestureDescription description) {
                Log.i(TAG, "a11y gesture completed " + x + "," + y + " " + ms + "ms");
            }

            @Override
            public void onCancelled(GestureDescription description) {
                Log.i(TAG, "a11y gesture cancelled " + x + "," + y + " " + ms + "ms");
            }
        }, null);
        Log.i(TAG, "a11y gesture dispatched=" + sent);
    }

    void dump(boolean click) {
        List<AccessibilityWindowInfo> windows = getWindows();
        Log.i(TAG, "a11y windows=" + (windows == null ? -1 : windows.size()));
        if (windows == null) {
            return;
        }
        for (AccessibilityWindowInfo window : windows) {
            AccessibilityNodeInfo root = window.getRoot();
            String pkg = root == null || root.getPackageName() == null ? "?" : root.getPackageName().toString();
            int[] counts = new int[3];
            StringBuilder texts = new StringBuilder();
            walk(root, counts, texts, click && pkg.startsWith("dev.yw.app"));
            Log.i(TAG, "a11y window type=" + window.getType() + " pkg=" + pkg + " root=" + (root != null)
                    + " nodes=" + counts[0] + " clickable=" + counts[1] + " clicked=" + counts[2] + " texts=["
                    + texts + "]");
        }
    }

    /**
     * Sets the text of the wallet's {@code index}th editable node (document order) with ACTION_SET_TEXT, one edit
     * (2026-11-29 A5-1 review: the lab's way to fill a plain edit such as the send form's address in one step; `input
     * text` loses characters there while the screen is redrawn, spec/15 §17 'A5-1 부분'). Test values only.
     */
    void setText(int index, String text) {
        AccessibilityNodeInfo root = getRootInActiveWindow();
        String pkg = root == null || root.getPackageName() == null ? "?" : root.getPackageName().toString();
        java.util.List<AccessibilityNodeInfo> edits = new java.util.ArrayList<>();
        editable(root, edits);
        boolean done = false;
        if ("dev.yw.app".equals(pkg) && index >= 0 && index < edits.size()) {
            android.os.Bundle arguments = new android.os.Bundle();
            arguments.putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text);
            done = edits.get(index).performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, arguments);
        }
        Log.i(TAG, "a11y settext pkg=" + pkg + " edits=" + edits.size() + " index=" + index + " done=" + done);
    }

    /**
     * Acts on every node of the wallet's windows (2026-12-04 A5-6, spec/15 §8.3): ACTION_CLICK, ACTION_LONG_CLICK and
     * ACTION_SELECT, each logged with the node's class, label and the result, so that a node that acts where it must not
     * shows as {@code true}. {@code only}/{@code skip} (may be null) narrow it by label.
     */
    void poke(String only, String skip) {
        List<AccessibilityWindowInfo> windows = getWindows();
        int poked = 0;
        int acted = 0;
        for (AccessibilityWindowInfo window : windows == null ? java.util.Collections.<AccessibilityWindowInfo>emptyList() : windows) {
            AccessibilityNodeInfo root = window.getRoot();
            String pkg = root == null || root.getPackageName() == null ? "?" : root.getPackageName().toString();
            if (!pkg.startsWith("dev.yw.app") || !(window.isActive() || window.isFocused())) {
                continue; // only the wallet window in front (never the main screen's buttons behind it)
            }
            java.util.List<AccessibilityNodeInfo> all = new java.util.ArrayList<>();
            collect(root, all);
            for (AccessibilityNodeInfo node : all) {
                String label = String.valueOf(node.getText()) + "/" + node.getContentDescription();
                if ((only != null && !label.contains(only)) || (skip != null && label.contains(skip))) {
                    continue;
                }
                poked++;
                boolean click = node.performAction(AccessibilityNodeInfo.ACTION_CLICK);
                boolean longClick = node.performAction(AccessibilityNodeInfo.ACTION_LONG_CLICK);
                boolean select = node.performAction(AccessibilityNodeInfo.ACTION_SELECT);
                if (click || longClick || select) {
                    acted++;
                }
                android.graphics.Rect at = new android.graphics.Rect();
                node.getBoundsInScreen(at);
                Log.i(TAG, "a11y poke window=" + window.getType() + " " + node.getClassName() + " [" + label + "] at="
                        + at.toShortString() + " clickable=" + node.isClickable() + " click=" + click + " long=" + longClick
                        + " select=" + select);
            }
        }
        Log.i(TAG, "a11y poke done poked=" + poked + " acted=" + acted);
    }

    private static void collect(AccessibilityNodeInfo node, java.util.List<AccessibilityNodeInfo> out) {
        if (node == null || out.size() > 600) {
            return;
        }
        out.add(node);
        for (int at = 0; at < node.getChildCount(); at++) {
            collect(node.getChild(at), out);
        }
    }

    private static void editable(AccessibilityNodeInfo node, java.util.List<AccessibilityNodeInfo> out) {
        if (node == null || out.size() > 40) {
            return;
        }
        if (node.isEditable()) {
            out.add(node);
        }
        for (int at = 0; at < node.getChildCount(); at++) {
            editable(node.getChild(at), out);
        }
    }

    private static void walk(AccessibilityNodeInfo node, int[] counts, StringBuilder texts, boolean click) {
        if (node == null || counts[0] > 400) {
            return;
        }
        counts[0]++;
        CharSequence text = node.getText();
        CharSequence description = node.getContentDescription();
        if ((text != null || description != null) && texts.length() < 600) {
            texts.append(node.getClassName()).append(':').append(text).append('/').append(description).append("; ");
        }
        if (node.isClickable()) {
            counts[1]++;
            if (click && node.performAction(AccessibilityNodeInfo.ACTION_CLICK)) {
                counts[2]++;
            }
        }
        for (int at = 0; at < node.getChildCount(); at++) {
            walk(node.getChild(at), counts, texts, click);
        }
    }
}
