package dev.yw.app;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.text.Editable;
import android.text.InputFilter;
import android.text.InputType;
import android.text.Layout;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.TextWatcher;
import android.text.style.StyleSpan;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.PopupWindow;
import android.widget.RadioButton;
import android.widget.ScrollView;
import android.widget.Space;
import android.widget.TextView;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Draws one screen model (yw-engine wire::model, spec/15 §11.3; 2026-11-25 A2-6) as Android Views in a narrow, vertical
 * layout. Rust decides everything a screen says and does; this class only lays it out: every text comes from the
 * model, a control knows only its slot, and a press or a typed text goes back as an input naming the model's revision
 * and that slot (UiWire). Item kinds are drawn plainly; the colours follow the item's tone or style.
 *
 * <p>A credential edit ({@code "c":"cred"}) is drawn as a box that takes no text: credentials are typed only on the
 * app keyboard of their secure window (spec/15 §9.2), never through the system keyboard. 2026-11-27 A3-3: a tap on an
 * enabled one sends {@code {"t":"cred","rev":R,"slot":S}} (Rust opens the window) and the box shows as many dots as
 * Rust's {@code cred_dots} frame of the drawn model says the field holds ({@link UiWire#dots}); before, the box was
 * always empty and took no tap. The pairing link (drawn the same way) refuses the tap in Rust. Plain edits use
 * the system keyboard with suggestions, personalised learning and autofill off (2026-11-25 A2-6 review: the learning
 * flag added; it is a request to the keyboard, not a guarantee, spec/15 §9.2).
 *
 * <p>What a plain edit shows is Rust's (2026-11-25 A2-6 review; yw-engine wire module doc): a model is drawn with its
 * own texts and nothing typed is kept here; Rust answers the rendered input with a field frame for every edit whose
 * text differs (the Windows keep rule, decided by the engine) and a reveal for the edit that keeps the focus. A field
 * frame names how many edits of its slot Rust had taken since the render ({@code seen}); when more were sent since,
 * the frame is older than what the edit shows and is not applied (Rust takes those edits after it). Before the
 * review this class kept the focused edit's typed text by a rule of its own (same slot, limit and model text), which
 * could differ from the engine's form state that a press reads. A check box or radio shows its drawn state until the
 * next model: a click sends the press and puts the box back.
 *
 * <p>The keyboard focus stays on a redraw (2026-11-29 A3-11, spec/15 §3.2, §18 86): when the edit that had the focus
 * is drawn again at the same slot with the same limit and kind (and so very likely the same field), the new edit takes
 * the focus at once, so keys typed before Rust's reveal arrives are not lost; Rust's reveal still decides (it moves the
 * focus when the field is drawn elsewhere). When the old edit shows the text this class last sent for it and the new
 * model draws a text that edit showed before (its model text or a text sent earlier; 2026-11-29 A3-11 review: before,
 * any other text, {@link UiWire#keepsTyped}), the model was built before Rust took that text: the new edit keeps it
 * (not sent again), so keys typed before Rust's field frame arrives go on from it; Rust always answers that render
 * with a field frame for that slot (yw-engine wire module doc), which then applies by the rule above. Left (spec/15
 * §18 86 (3)): a model text the edit showed before can also be a deliberate one (a field Rust emptied, another field
 * of the same shape at that slot that starts empty); until Rust's field frame arrives the edit then shows the old text,
 * and a key typed in that time sends the old text with it, which Rust takes as that field's text.
 * Before, the focus was left to the reveal alone, and two redraws in a row (an RPC answer, a tick) lost it: keys typed
 * then had nowhere to go (spec/15 §17 'A5-1 부분').
 */
final class ScreenView {
    /** What a drawn control sends. */
    interface Sink {
        void press(long rev, long slot);

        /** Sends a typed text; false when it could not be sent (too long for Rust to read). */
        boolean edit(long rev, long slot, String text);

        /** A credential edit was tapped (2026-11-27 A3-3). */
        void cred(long rev, long slot);

        /** S22's hold area pressed or ended (2026-12-11 A7-4b, {@link ResetHold}): the input to send. */
        void hold(byte[] input);
    }

    private static final int INK = 0xff1f2328;
    private static final int MUTED = 0xff59636e;
    private static final int LINK = 0xff0969da;
    private static final int CARD = 0xfff6f8fa;
    private static final int RULE = 0xffd0d7de;

    private final Context context;
    private final LinearLayout root;
    private final Sink sink;
    private long rev = -1;
    /** Each drawn plain edit by slot. */
    private final Map<Long, EditText> edits = new HashMap<>();
    /** Each drawn plain edit's limit and kind by slot (2026-11-29 A3-11: the focus kept on a redraw, class doc). */
    private final Map<Long, Long> shapes = new HashMap<>();
    /** The edits sent per slot since the model was drawn (a field frame's {@code seen} is compared with it). */
    private final Map<Long, Long> sent = new HashMap<>();
    /**
     * The texts each plain edit showed per slot since its model was drawn: its model text, then each text sent, the last
     * being the one sent last (2026-11-29 A3-11: the focused edit's kept text; since the A3-11 review the whole list,
     * {@link UiWire#keepsTyped}; before, the last sent text only). At most {@link UiWire#SHOWN_MAX} entries; past that
     * the list is emptied and the edit keeps nothing on a redraw.
     */
    private final Map<Long, List<String>> shownTexts = new HashMap<>();
    private final Map<Long, View> controls = new HashMap<>();
    /** Each drawn credential edit by slot (2026-11-27 A3-3: its dots). */
    private final Map<Long, TextView> creds = new HashMap<>();
    /** S22's hold (2026-12-11 A7-4b) and the area drawn now (null: none, or drawn disabled). */
    private final ResetHold hold = new ResetHold();
    private View holdArea;
    /**
     * The held area's place on the screen (left, top, right, bottom) as last laid out: a redraw replaces the area every
     * tick, and the new one has no place until its layout pass, so a move is judged against the last known place (the
     * first emulator run ended every hold at the first move after a redraw).
     */
    private int[] holdPlace;
    private boolean writing;
    private PopupWindow popup;
    private long picker = -1;

    // A replaced revision or a hidden screen must not leave a second window
    // behind. Only user dismissal (Back or outside) presses the selector.
    private final ButtonRows.PopupState menuState = new ButtonRows.PopupState();
    private Runnable showMenu;

    void menuFront(boolean front) {
        menuState.front(front);
        if (!front) {
            hideMenu();
        } else if (menuState.wants(rev) && showMenu != null) {
            showMenu.run();
        }
    }

    private void hideMenu() {
        if (popup != null) {
            popup.setOnDismissListener(null);
            popup.dismiss();
            // Keep the same revision and already-built controls for resume.
        }
    }

    private void menu(Object item) {
        long slot = picker;
        View anchor = controls.get(slot);
        if (anchor == null) {
            return;
        }
        long drawn = rev;
        ScrollView list = new ScrollView(context);
        list.setBackgroundColor(CARD);
        list.setPadding(dp(6), dp(4), dp(6), dp(4));
        list.addView(stack(item));
        PopupWindow window = new PopupWindow(list, 1, 1, true);
        window.setBackgroundDrawable(new android.graphics.drawable.ColorDrawable(CARD));
        window.setOutsideTouchable(true);
        window.setElevation(dp(8));
        popup = window;
        menuState.request(drawn);
        showMenu = () -> anchor.post(() -> {
            if (popup != window || !menuState.wants(drawn) || window.isShowing()
                    || drawn != rev || !anchor.isShown() || !anchor.isAttachedToWindow()) {
                return;
            }
            View viewport = (View) root.getParent();
            int[] offset = new int[2];
            int[] at = new int[2];
            viewport.getLocationInWindow(offset);
            anchor.getLocationInWindow(at);
            int width = Math.min(dp(480), viewport.getWidth() - dp(16));
            if (width <= 0) {
                return;
            }
            list.measure(View.MeasureSpec.makeMeasureSpec(width, View.MeasureSpec.EXACTLY),
                    View.MeasureSpec.makeMeasureSpec(viewport.getHeight(), View.MeasureSpec.AT_MOST));
            int top = at[1] - offset[1];
            int[] box = ButtonRows.popup(viewport.getHeight(), top, top + anchor.getHeight(), list.getMeasuredHeight());
            if (box[1] <= 0) {
                return;
            }
            window.setWidth(width);
            window.setHeight(box[1]);
            window.setOnDismissListener(() -> {
                if (popup == window && drawn == rev) {
                    popup = null;
                    menuState.clear();
                    showMenu = null;
                    sink.press(drawn, slot);
                }
            });
            int x = Math.max(offset[0], Math.min(at[0], offset[0] + viewport.getWidth() - width));
            window.showAtLocation(root, Gravity.TOP | Gravity.LEFT, x, offset[1] + box[0]);
        });
        if (menuState.wants(drawn)) {
            showMenu.run();
        }
    }

    ScreenView(Context context, LinearLayout root, Sink sink) {
        this.context = context;
        this.root = root;
        this.sink = sink;
    }

    /** The revision drawn (-1: none). */
    long rev() {
        return rev;
    }

    /**
     * Draws {@code model} in place of the screen drawn before, each edit with the model's text, and returns the slot of
     * the plain edit that had the focus before (-1: none), which the rendered answer names. Rust answers with the texts
     * and the focus (class doc).
     */
    long draw(Object model) {
        return draw(model, null);
    }

    // 2026-12-16 (§10): replay only this revision. A field frame or a user edit may have
    // changed any slot since the model arrived. Keep those texts, history and sent counts.
    void relayout(Object model) {
        if (rev >= 0 && Json.number(model, "rev", -1) == rev) {
            draw(model, new HashMap<>(edits));
        }
    }

    private long draw(Object model, Map<Long, EditText> current) {
        long focus = -1;
        for (Map.Entry<Long, EditText> entry : edits.entrySet()) {
            if (entry.getValue().hasFocus()) {
                focus = entry.getKey();
            }
        }
        Long focusShape = shapes.get(focus);
        EditText focused = edits.get(focus);
        String typed = focused == null ? null : focused.getText().toString();
        int start = focused == null ? -1 : focused.getSelectionStart();
        int end = focused == null ? -1 : focused.getSelectionEnd();
        List<String> history = shownTexts.get(focus);
        hideMenu();
        popup = null;
        showMenu = null;
        menuState.clear();
        picker = -1;
        rev = Json.number(model, "rev", -1);
        edits.clear();
        shapes.clear();
        if (current == null) {
            sent.clear();
            shownTexts.clear();
        }
        controls.clear();
        creds.clear();
        holdArea = null;
        root.removeAllViews();
        Deque<LinearLayout> cards = new ArrayDeque<>();
        cards.push(root);
        for (Object item : Json.list(model, "items")) {
            String kind = Json.string(item, "k");
            if ("card".equals(kind)) {
                LinearLayout card = column();
                GradientDrawable shape = new GradientDrawable();
                shape.setColor(CARD);
                shape.setStroke(dp(1), RULE);
                shape.setCornerRadius(dp(8));
                card.setBackground(shape);
                card.setPadding(dp(12), dp(8), dp(12), dp(8));
                String title = Json.string(item, "title");
                if (title != null) {
                    card.addView(text(title, 17, true, INK));
                }
                cards.peek().addView(card, spaced());
                cards.push(card);
            } else if ("end".equals(kind)) {
                if (cards.size() > 1) {
                    cards.pop();
                }
            } else {
                View view = item(item);
                if (view != null) {
                    cards.peek().addView(view, spaced());
                }
            }
        }
        if (current != null) {
            for (Map.Entry<Long, EditText> entry : current.entrySet()) {
                EditText target = edits.get(entry.getKey());
                if (target != null) {
                    write(target, entry.getValue().getText().toString());
                }
            }
        }
        EditText again = edits.get(focus);
        if (again != null && focusShape != null && focusShape.equals(shapes.get(focus)) && again.isEnabled()) {
            if (UiWire.keepsTyped(history, typed, again.getText().toString())) {
                write(again, typed);
                // Still this class's own text: a second redraw built before Rust took it keeps it too.
                shownTexts.put(focus, history);
            }
            again.requestFocus();
            // 2026-12-15: keep a selection only on the same unchanged edit.
            if (start >= 0 && end >= 0 && typed != null && typed.contentEquals(again.getText())) {
                again.setSelection(Math.min(start, again.length()), Math.min(end, again.length()));
            } else {
                again.setSelection(again.length());
            }
        }
        return focus;
    }

    /** A field, reveal or top frame of the model drawn now; one of another revision is dropped. */
    void apply(Object frame, android.widget.ScrollView scroll) {
        String kind = Json.string(frame, "t");
        if ("top".equals(kind)) {
            scroll.scrollTo(0, 0);
            return;
        }
        if (Json.number(frame, "rev", -2) != rev) {
            return;
        }
        long slot = Json.number(frame, "slot", -1);
        if ("cred_dots".equals(kind)) {
            TextView box = creds.get(slot);
            if (box != null) {
                box.setText(UiWire.dots(Json.number(frame, "n", 0)));
            }
        } else if ("field".equals(kind)) {
            EditText edit = edits.get(slot);
            String text = Json.string(frame, "text");
            if (edit != null && text != null && UiWire.fieldApplies(frame, rev, sent.getOrDefault(slot, 0L))) {
                write(edit, text);
            }
        } else if ("reveal".equals(kind)) {
            View view = controls.get(slot);
            if (view != null && creds.containsKey(slot)) {
                // 2026-11-27 (A3-3 review): a credential box takes no focus (no system keyboard comes to it), so it is
                // only scrolled into view, after its model's layout; the user taps it to open its window (before, the
                // focus request failed and the box stayed wherever it was).
                scroll.post(() -> {
                    if (view.isAttachedToWindow()) {
                        scroll.scrollToDescendant(view);
                    }
                });
            } else if (view != null) {
                // 2026-11-29 (A3-11): requestFocus alone tells each parent, the scroll view included, which of its own
                // children holds the focus, and the scroll view brings it into view; the scroll after the layout covers
                // a view that had the focus already. Before, scroll.requestChildFocus(view, view) named the edit as the
                // scroll view's own child, which it is not: the focus chain broke and the focus was gone right after
                // every reveal, so keys typed next went nowhere (spec/15 §17 'A5-1 부분', §18 86).
                // 2026-12-15: keep an existing selection, but start a newly focused edit at the end.
                boolean hadFocus = view.hasFocus();
                if (view.requestFocus() && !hadFocus && view instanceof EditText edit) {
                    edit.setSelection(edit.length());
                }
                scroll.post(() -> {
                    if (view.isAttachedToWindow()) {
                        scroll.scrollToDescendant(view);
                    }
                });
            }
        }
    }

    /**
     * One event of the window's touch stream, before the views see it (2026-12-11 A7-4b, {@link ResetHold}): ends a hold
     * when the finger lifts, a second one comes, the stream is cancelled or the finger leaves the area drawn now.
     */
    void touch(android.view.MotionEvent event) {
        if (!hold.held()) {
            return;
        }
        int[] now = placeOf(holdArea);
        if (now != null) {
            holdPlace = now;
        }
        int[] place = holdPlace;
        float x = event.getRawX();
        float y = event.getRawY();
        boolean inside = place == null || (x >= place[0] && x < place[2] && y >= place[1] && y < place[3]);
        byte[] input = hold.event(rev, event.getActionMasked(), inside);
        if (input != null) {
            holdPlace = null;
            sink.hold(input);
        }
    }

    /** A laid-out view's place on the screen (left, top, right, bottom); null when it has none yet. */
    private static int[] placeOf(View view) {
        if (view == null || !view.isAttachedToWindow() || view.getWidth() <= 0 || view.getHeight() <= 0) {
            return null;
        }
        int[] at = new int[2];
        view.getLocationOnScreen(at);
        return new int[] {at[0], at[1], at[0] + view.getWidth(), at[1] + view.getHeight()};
    }

    /** The window lost its focus, paused or stopped: a running hold ends (2026-12-11 A7-4b). */
    void endHold() {
        byte[] input = hold.end(rev);
        holdPlace = null;
        if (input != null) {
            sink.hold(input);
        }
    }

    private void write(EditText view, String text) {
        if (text.contentEquals(view.getText())) {
            return;
        }
        writing = true;
        try {
            view.setText(text);
            if (view.hasFocus()) {
                view.setSelection(view.length());
            }
        } finally {
            writing = false;
        }
    }

    private int dp(int value) {
        return Math.round(value * context.getResources().getDisplayMetrics().density);
    }

    private LinearLayout column() {
        LinearLayout column = new LinearLayout(context);
        column.setOrientation(LinearLayout.VERTICAL);
        return column;
    }

    private LinearLayout.LayoutParams spaced() {
        LinearLayout.LayoutParams params =
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        params.topMargin = dp(4);
        return params;
    }

    private TextView text(String value, int sp, boolean bold, int color) {
        TextView view = new TextView(context);
        view.setText(value == null ? "" : value);
        view.setTextSize(sp);
        view.setTextColor(color);
        if (bold) {
            view.setTypeface(Typeface.DEFAULT_BOLD);
        }
        return view;
    }

    private View item(Object item) {
        String kind = Json.string(item, "k");
        if (kind == null) {
            return null;
        }
        switch (kind) {
            case "title":
                return text(Json.string(item, "text"), 22, true, INK);
            case "text":
                return text(Json.string(item, "text"), 15, false, INK);
            case "muted":
                return text(Json.string(item, "text"), 14, false, MUTED);
            case "help":
                return text(Json.string(item, "text"), 13, false, MUTED);
            case "subtitle":
                return text(Json.string(item, "text"), 17, true, INK);
            case "display":
                return text(Json.string(item, "text"), 28, true, INK);
            case "display_muted":
                return text(Json.string(item, "text"), 28, true, MUTED);
            case "mono": {
                TextView view = text(Json.string(item, "text"), 14, false, INK);
                view.setTypeface(Typeface.MONOSPACE);
                return view;
            }
            case "copy": {
                LinearLayout line = column();
                View value = control(Json.get(item, "value"));
                if (value != null) {
                    line.addView(value);
                }
                // 2026-12-16 (§11.3): previously even an empty action list added a scroll row.
                List<?> actions = Json.list(item, "actions");
                if (!actions.isEmpty()) {
                    line.addView(row(actions));
                }
                return line;
            }
            case "list": {
                // 2026-12-16 (§11.3): the note used to compete for the amount's space.
                LinearLayout line = column();
                TextView title = text(Json.string(item, "title"), 15, true, INK);
                TextView value = text(Json.string(item, "value"), 15, true, INK);
                value.setGravity(Gravity.END);
                LinearLayout pair = new LinearLayout(context) {
                    @Override
                    protected void onMeasure(int widthSpec, int heightSpec) {
                        // Leave a short symbol at its natural width. If both sides are
                        // long, reserve at least a third for the title and let both wrap.
                        int room = Math.max(0, MeasureSpec.getSize(widthSpec) - dp(8));
                        int name = (int) Math.ceil(Layout.getDesiredWidth(title.getText(), title.getPaint()));
                        int limit = room - Math.min(name, room / 3);
                        if (value.getMaxWidth() != limit) {
                            value.setMaxWidth(limit);
                        }
                        super.onMeasure(widthSpec, heightSpec);
                    }
                };
                pair.setOrientation(LinearLayout.HORIZONTAL);
                LinearLayout.LayoutParams start = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
                start.setMarginEnd(dp(8));
                pair.addView(title, start);
                pair.addView(value);
                line.addView(pair);
                String note = Json.string(item, "note");
                if (note != null && !note.isEmpty()) {
                    line.addView(text(note, 13, false, MUTED));
                }
                if (Boolean.TRUE.equals(Json.bool(item, "dim"))) {
                    line.setAlpha(0.5f);
                }
                return line;
            }
            case "pill": {
                TextView view = text(Json.string(item, "text"), 12, true, Tones.ink(Json.string(item, "tone")));
                view.setBackground(rounded(Tones.background(Json.string(item, "tone"))));
                view.setPadding(dp(8), dp(2), dp(8), dp(2));
                LinearLayout wrap = new LinearLayout(context);
                wrap.addView(view);
                return wrap;
            }
            case "menu":
                menu(item);
                return null;
            case "field": {
                LinearLayout field = column();
                field.addView(text(Json.string(item, "label"), 13, false, MUTED));
                field.addView(text(Json.string(item, "value"), 15, false, INK));
                return field;
            }
            case "banner": {
                String tone = Json.string(item, "tone");
                String tag = Json.string(item, "tag");
                TextView view = text((tag == null ? "" : tag + " · ") + Json.string(item, "text"), 14, false,
                        Tones.ink(tone));
                view.setBackground(rounded(Tones.background(tone)));
                view.setPadding(dp(12), dp(8), dp(12), dp(8));
                return view;
            }
            case "gap": {
                Space space = new Space(context);
                space.setMinimumHeight(dp((int) Math.min(200, Json.number(item, "dip", 0))));
                return space;
            }
            case "row":
                return stack(item);
            case "lrow": {
                LinearLayout field = column();
                field.addView(text(Json.string(item, "label"), 13, false, MUTED));
                field.addView(stack(item));
                return field;
            }
            case "rule": {
                View rule = new View(context);
                rule.setBackgroundColor(RULE);
                rule.setMinimumHeight(dp(1));
                return rule;
            }
            case "qr":
                return qr(Json.number(item, "size", 0), Json.string(item, "bits"));
            case "steps": {
                LinearLayout steps = column();
                long current = Json.number(item, "current", 0);
                long number = 1;
                for (Object label : Json.list(item, "labels")) {
                    boolean reached = number <= current;
                    steps.addView(text((reached ? "● " : "○ ") + label, 13, number == current, reached ? INK : MUTED));
                    number++;
                }
                return steps;
            }
            case "bar": {
                LinearLayout bar = column();
                bar.addView(text(Json.string(item, "title"), 17, true, INK));
                bar.addView(pairs(Json.list(item, "ctls")));
                return bar;
            }
            case "badged": {
                LinearLayout line = new LinearLayout(context);
                line.setOrientation(LinearLayout.HORIZONTAL);
                line.setGravity(Gravity.CENTER_VERTICAL);
                line.addView(badge(Json.get(item, "badge")));
                View inner = item(Json.get(item, "item"));
                if (inner != null) {
                    line.addView(inner);
                }
                return line;
            }
            case "hold": {
                // 2026-12-11 A7-4b (spec/04 §2.20, ResetHold): the area takes a finger while it is on; its label and a
                // bar of the hold's progress (0–1000). Before, the label only, disabled: no hold could start. Only a touch
                // starts it (no click or accessibility action does).
                boolean on = Boolean.TRUE.equals(Json.bool(item, "on"));
                LinearLayout area = column();
                area.setPadding(dp(12), dp(10), dp(12), dp(10));
                area.setBackground(rounded(on ? 0xffcf222e : RULE));
                TextView label = text(Json.string(item, "label"), 15, true, on ? Color.WHITE : MUTED);
                label.setGravity(Gravity.CENTER);
                area.addView(label);
                long progress = Math.max(0, Math.min(1000, Json.number(item, "progress", 0)));
                View bar = new View(context);
                bar.setBackgroundColor(on ? Color.WHITE : MUTED);
                LinearLayout.LayoutParams barPlace = new LinearLayout.LayoutParams(0, dp(4));
                barPlace.weight = progress;
                LinearLayout track = new LinearLayout(context);
                track.setOrientation(LinearLayout.HORIZONTAL);
                track.addView(bar, barPlace);
                Space rest = new Space(context);
                LinearLayout.LayoutParams restPlace = new LinearLayout.LayoutParams(0, dp(4));
                restPlace.weight = 1000 - progress;
                track.addView(rest, restPlace);
                area.addView(track, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(4)));
                if (on) {
                    holdArea = area;
                    area.setOnTouchListener((view, event) -> {
                        if (event.getActionMasked() == android.view.MotionEvent.ACTION_DOWN && !hold.held()) {
                            // 2026-12-11 (A7-4b review): only a clean touch starts it (ResetHold.startsOn).
                            byte[] input = hold.down(rev, event.getFlags(), event.getSource(), event.getToolType(0));
                            if (input != null) {
                                view.getParent().requestDisallowInterceptTouchEvent(true);
                                holdPlace = placeOf(view);
                                sink.hold(input);
                            }
                        }
                        return true;
                    });
                }
                return area;
            }
            default:
                return null;
        }
    }

    private GradientDrawable rounded(int color) {
        GradientDrawable shape = new GradientDrawable();
        shape.setColor(color);
        shape.setCornerRadius(dp(6));
        return shape;
    }

    /** 2026-12-16: previously only secondary buttons shared a line. Keep tabs
     * separate from button pairs and never group across a field or item boundary. */
    private LinearLayout stack(Object item) {
        LinearLayout stack = column();
        String kind = Json.string(item, "k");
        ButtonRun run = null;
        for (Object ctl : Json.list(item, "ctls")) {
            View view = control(ctl);
            if ("menu".equals(kind)) {
                View target = controls.get(Json.number(ctl, "s", -1));
                if (target != null) {
                    target.setMinimumHeight(dp(48));
                    target.setMinimumWidth(dp(48));
                    target.setSelected("entry_on".equals(Json.string(ctl, "style")));
                }
            }
            boolean tab = ButtonRows.tab(kind, ctl);
            if (view instanceof Button && (tab || ButtonRows.plain(kind, ctl))) {
                if (run == null || run.tabs != tab) {
                    run = new ButtonRun(context, tab);
                    stack.addView(run, spaced());
                }
                run.addView(view);
            } else {
                run = null;
                if (view != null) {
                    stack.addView(view, spaced());
                }
            }
        }
        return stack;
    }

    /** The parent's width already excludes card padding. Measure the styled buttons themselves
     * (including font scale, padding and minimum width) on each size change. No reparenting on
     * reflow: keyboard and accessibility traversal follow the original child order. */
    private final class ButtonRun extends ViewGroup {
        private final boolean tabs;
        private int[] tops;
        private int[] starts;

        ButtonRun(Context context, boolean tabs) {
            super(context);
            this.tabs = tabs;
        }

        @Override
        protected void onMeasure(int widthSpec, int heightSpec) {
            int gap = dp(4);
            int count = getChildCount();
            int[] wanted = new int[count];
            tops = new int[count];
            starts = new int[count];
            int natural = 0;
            int free = MeasureSpec.makeMeasureSpec(0, MeasureSpec.UNSPECIFIED);
            for (int i = 0; i < count; i++) {
                View child = getChildAt(i);
                child.measure(free, free);
                wanted[i] = Math.max(dp(48), child.getMeasuredWidth());
                natural = Math.max(natural, wanted[i]);
            }
            int width = resolveSize(natural, widthSpec);
            int[] grid = tabs ? ButtonRows.tabWidths(width, gap, dp(48), wanted) : null;
            int height = 0;
            for (int i = 0; i < count; ) {
                int columns = tabs ? grid.length : ButtonRows.columns(width, gap, wanted, i);
                int line = 0;
                int x = 0;
                if (i > 0) {
                    height += gap;
                }
                int first = i;
                for (int col = 0; col < columns && i < count; col++, i++) {
                    int cell = tabs ? grid[col] : (width - gap * (columns - 1)) / columns;
                    View child = getChildAt(i);
                    child.measure(MeasureSpec.makeMeasureSpec(cell, MeasureSpec.EXACTLY), free);
                    starts[i] = x;
                    tops[i] = height;
                    line = Math.max(line, child.getMeasuredHeight());
                    x += cell + gap;
                }
                // A wrapped label sets the height of its whole row, including hit areas.
                for (int at = first; at < i; at++) {
                    View child = getChildAt(at);
                    if (child.getMeasuredHeight() < line) {
                        child.measure(MeasureSpec.makeMeasureSpec(child.getMeasuredWidth(), MeasureSpec.EXACTLY),
                                MeasureSpec.makeMeasureSpec(line, MeasureSpec.EXACTLY));
                    }
                }
                height += line;
            }
            setMeasuredDimension(width, resolveSize(height, heightSpec));
        }

        @Override
        protected void onLayout(boolean changed, int left, int top, int right, int bottom) {
            boolean rtl = getLayoutDirection() == LAYOUT_DIRECTION_RTL;
            for (int i = 0; i < getChildCount(); i++) {
                View child = getChildAt(i);
                int width = child.getMeasuredWidth();
                int x = rtl ? right - left - width - starts[i] : starts[i];
                child.layout(x, tops[i], x + width, tops[i] + child.getMeasuredHeight());
            }
        }
    }

    /**
     * A toolbar's controls two to a line at equal widths, a label wrapping inside its button (2026-12-12 A7-6, spec/15
     * §17 A7-6: before, one scrolled line, on which the English main screen's last button, Lock, began off the screen
     * and its Korean one was cut at the edge).
     */
    private LinearLayout pairs(List<?> ctls) {
        LinearLayout pairs = column();
        LinearLayout line = null;
        for (Object ctl : ctls) {
            View view = control(ctl);
            if (view == null) {
                continue;
            }
            if (line == null || line.getChildCount() == 2) {
                line = new LinearLayout(context);
                line.setOrientation(LinearLayout.HORIZONTAL);
                pairs.addView(line, spaced());
            }
            line.addView(view, half());
        }
        if (line != null && line.getChildCount() == 1) {
            line.addView(new Space(context), half());
        }
        return pairs;
    }

    private LinearLayout.LayoutParams half() {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        params.leftMargin = dp(2);
        params.rightMargin = dp(2);
        return params;
    }

    /** Small controls side by side, scrolled when they do not fit. */
    private View row(List<?> ctls) {
        LinearLayout line = new LinearLayout(context);
        line.setOrientation(LinearLayout.HORIZONTAL);
        for (Object ctl : ctls) {
            View view = control(ctl);
            if (view != null) {
                line.addView(view);
            }
        }
        HorizontalScrollView scroll = new HorizontalScrollView(context);
        scroll.addView(line);
        return scroll;
    }

    private String badgeGlyph(Object badge) {
        String mark = Json.string(badge, "mark");
        if ("letter".equals(mark)) {
            String letter = Json.string(badge, "ch");
            return letter == null ? "" : letter;
        }
        return Tones.markGlyph(mark);
    }

    private TextView badge(Object badge) {
        TextView view = text(badgeGlyph(badge), 12, true, (int) (0xff000000L | Json.number(badge, "ink", 0xffffff)));
        GradientDrawable disc = new GradientDrawable();
        disc.setShape(GradientDrawable.OVAL);
        disc.setColor((int) (0xff000000L | Json.number(badge, "color", 0x888888)));
        view.setBackground(disc);
        view.setGravity(Gravity.CENTER);
        view.setMinWidth(dp(22));
        view.setMinHeight(dp(22));
        if (Boolean.TRUE.equals(Json.bool(badge, "testnet"))) {
            view.setAlpha(0.6f);
        }
        return view;
    }

    /** 2026-12-16 (§11.3): a tab used to have a separate, untappable badge View.
     * Include it in the actual button's measurement, hit area and accessible node. */
    private GradientDrawable tabBadge(Object badge) {
        String glyph = badgeGlyph(badge);
        Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        paint.setTypeface(Typeface.DEFAULT_BOLD);
        paint.setTextSize(dp(12));
        paint.setTextAlign(Paint.Align.CENTER);
        paint.setColor((int) (0xff000000L | Json.number(badge, "ink", 0xffffff)));
        GradientDrawable disc = new GradientDrawable() {
            @Override
            public void draw(Canvas canvas) {
                super.draw(canvas);
                paint.setAlpha(getAlpha());
                canvas.drawText(glyph, getBounds().exactCenterX(),
                        getBounds().exactCenterY() - (paint.ascent() + paint.descent()) / 2, paint);
            }
        };
        disc.setShape(GradientDrawable.OVAL);
        disc.setColor((int) (0xff000000L | Json.number(badge, "color", 0x888888)));
        disc.setBounds(0, 0, dp(22), dp(22));
        if (Boolean.TRUE.equals(Json.bool(badge, "testnet"))) {
            disc.setAlpha(153);
        }
        return disc;
    }

    private CharSequence faceText(Object ctl) {
        Object face = Json.get(ctl, "face");
        String label = Json.string(ctl, "text");
        String kind = Json.string(face, "f");
        if (kind == null) {
            return label == null ? "" : label;
        }
        switch (kind) {
            case "glyph":
                return Json.string(face, "glyph");
            case "entry": {
                String glyph = Json.string(face, "glyph");
                return label + (glyph == null ? "" : "  " + glyph);
            }
            case "value":
            case "copied": {
                SpannableStringBuilder out = new SpannableStringBuilder();
                UiWire.copySpans(face, (piece, bold) -> {
                    int start = out.length();
                    out.append(piece);
                    if (bold && out.length() > start) {
                        out.setSpan(new StyleSpan(Typeface.BOLD), start, out.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
                    }
                });
                return out;
            }
            default:
                return label == null ? "" : label;
        }
    }

    private View control(Object ctl) {
        long slot = Json.number(ctl, "s", -1);
        String kind = Json.string(ctl, "c");
        if (slot < 0 || kind == null) {
            return null;
        }
        boolean on = Boolean.TRUE.equals(Json.bool(ctl, "on"));
        long drawnRev = rev;
        View view;
        switch (kind) {
            case "button": {
                String style = Json.string(ctl, "style");
                TextView button;
                if ("link".equals(style)) {
                    button = text("", 15, false, LINK);
                    button.setTextColor(Tones.buttonInk(LINK));
                    button.setPadding(dp(4), dp(8), dp(4), dp(8));
                } else {
                    Button plain = new Button(context);
                    plain.setAllCaps(false);
                    plain.setMinHeight(dp(48));
                    Tones.styleButton(plain, style);
                    button = plain;
                }
                CharSequence face = faceText(ctl);
                String tip = Json.string(ctl, "tip");
                button.setText(face);
                if (tip != null) {
                    button.setContentDescription(tip);
                    button.setTooltipText(tip);
                } else if (Json.get(Json.get(ctl, "face"), "f") != null) {
                    button.setContentDescription(Json.string(ctl, "text"));
                }
                if (Boolean.TRUE.equals(Json.bool(ctl, "compact"))) {
                    button.setTextSize(13);
                }
                String faceKind = Json.string(Json.get(ctl, "face"), "f");
                if ("entry".equals(faceKind) && "secondary".equals(style)) {
                    picker = slot;
                }
                if ("value".equals(faceKind) || "copied".equals(faceKind)) {
                    // 2026-12-16 (§11.3): retain Rust's bold edges and the copy mark
                    // on a monospace face. Never insert hyphens into a wrapped value.
                    button.setTypeface(Typeface.MONOSPACE);
                    button.setHyphenationFrequency(Layout.HYPHENATION_FREQUENCY_NONE);
                    button.setTextDirection(View.TEXT_DIRECTION_LTR);
                    button.setMinHeight(dp(48));
                } else if ("glyph".equals(faceKind)) {
                    button.setGravity(Gravity.CENTER);
                    button.setMinWidth(dp(48));
                    button.setMinHeight(dp(48));
                    button.setTextSize(18);
                }
                Object badge = Json.get(ctl, "badge");
                if ("tab_on".equals(style) || "tab_off".equals(style)) {
                    button.setSelected("tab_on".equals(style));
                    button.setText(face.toString().trim());
                    button.setMinWidth(dp(48));
                    button.setMinimumWidth(dp(48));
                    button.setPadding(dp(6), dp(6), dp(6), dp(6));
                    button.setSingleLine(false);
                    button.setEllipsize(null);
                    if (badge instanceof Map) {
                        button.setCompoundDrawablesRelative(tabBadge(badge), null, null, null);
                        button.setCompoundDrawablePadding(dp(4));
                    }
                } else if (badge instanceof Map) {
                    LinearLayout line = new LinearLayout(context);
                    line.setOrientation(LinearLayout.HORIZONTAL);
                    line.setGravity(Gravity.CENTER_VERTICAL);
                    line.addView(badge(badge));
                    line.addView(button);
                    button.setOnClickListener(clicked -> sink.press(drawnRev, slot));
                    button.setEnabled(on);
                    controls.put(slot, button);
                    return line;
                }
                button.setOnClickListener(clicked -> sink.press(drawnRev, slot));
                view = button;
                break;
            }
            case "check": {
                CheckBox box = new CheckBox(context);
                boolean drawn = Boolean.TRUE.equals(Json.bool(ctl, "checked"));
                box.setText(Json.string(ctl, "text"));
                box.setChecked(drawn);
                // The click turned the box over; it shows the drawn state until Rust's next model (class doc).
                box.setOnClickListener(clicked -> {
                    box.setChecked(drawn);
                    sink.press(drawnRev, slot);
                });
                view = box;
                break;
            }
            case "radio": {
                RadioButton radio = new RadioButton(context);
                boolean drawn = Boolean.TRUE.equals(Json.bool(ctl, "checked"));
                radio.setText(Json.string(ctl, "text"));
                radio.setChecked(drawn);
                radio.setOnClickListener(clicked -> {
                    radio.setChecked(drawn);
                    sink.press(drawnRev, slot);
                });
                view = radio;
                break;
            }
            case "edit": {
                EditText edit = new EditText(context);
                String modelText = Json.string(ctl, "text");
                long limit = Json.number(ctl, "limit", 0);
                int type = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS;
                if (Boolean.TRUE.equals(Json.bool(ctl, "password"))) {
                    type |= InputType.TYPE_TEXT_VARIATION_PASSWORD;
                }
                edit.setInputType(type);
                edit.setImeOptions(EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
                edit.setSingleLine(true);
                edit.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
                if (limit > 0) {
                    edit.setFilters(new InputFilter[] {new InputFilter.LengthFilter((int) Math.min(limit, 4096))});
                }
                write(edit, modelText == null ? "" : modelText);
                if (Boolean.TRUE.equals(Json.bool(ctl, "readonly"))) {
                    edit.setKeyListener(null);
                    edit.setFocusable(false);
                } else {
                    edit.addTextChangedListener(new TextWatcher() {
                        @Override
                        public void beforeTextChanged(CharSequence text, int start, int count, int after) {}

                        @Override
                        public void onTextChanged(CharSequence text, int start, int before, int count) {}

                        @Override
                        public void afterTextChanged(Editable text) {
                            String now = text.toString();
                            if (!writing && drawnRev == rev && sink.edit(drawnRev, slot, now)) {
                                sent.put(slot, sent.getOrDefault(slot, 0L) + 1);
                                List<String> shown = shownTexts.get(slot);
                                if (shown != null) {
                                    UiWire.noteShown(shown, now);
                                }
                            }
                        }
                    });
                }
                edits.put(slot, edit);
                if (!Boolean.TRUE.equals(Json.bool(ctl, "readonly"))) {
                    shapes.put(slot, UiWire.editShape(limit, Boolean.TRUE.equals(Json.bool(ctl, "password"))));
                    List<String> shown = new ArrayList<>();
                    shown.add(edit.getText().toString());
                    shownTexts.putIfAbsent(slot, shown);
                }
                view = edit;
                break;
            }
            case "cred": {
                // 2026-12-16 (§9.2): the once blank box shows a hint behind the dots.
                // Still a TextView, with only Rust's counts and no system keyboard.
                TextView box = new TextView(context);
                GradientDrawable shape = new GradientDrawable();
                shape.setStroke(dp(1), RULE);
                shape.setCornerRadius(dp(4));
                box.setBackground(shape);
                box.setMinHeight(dp(48));
                box.setPadding(dp(8), dp(8), dp(8), dp(8));
                box.setTextColor(INK);
                box.setHintTextColor(MUTED);
                box.setHint(Json.string(ctl, "hint"));
                box.setFocusable(false);
                box.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
                box.setOnClickListener(clicked -> sink.cred(drawnRev, slot));
                creds.put(slot, box);
                view = box;
                break;
            }
            default:
                return null;
        }
        view.setEnabled(on);
        controls.put(slot, view);
        return view;
    }

    private View qr(long size, String bits) {
        boolean[] dark = UiWire.qrModules(size, bits);
        if (dark == null) {
            return null;
        }
        int modules = (int) size;
        View view = new View(context) {
            private final Paint ink = new Paint();

            @Override
            protected void onDraw(Canvas canvas) {
                canvas.drawColor(Color.WHITE);
                ink.setColor(Color.BLACK);
                float cell = (float) Math.min(getWidth(), getHeight()) / (modules + 8);
                for (int y = 0; y < modules; y++) {
                    for (int x = 0; x < modules; x++) {
                        if (dark[y * modules + x]) {
                            float left = (x + 4) * cell;
                            float top = (y + 4) * cell;
                            canvas.drawRect(left, top, left + cell, top + cell, ink);
                        }
                    }
                }
            }
        };
        int side = dp(240);
        LinearLayout wrap = new LinearLayout(context);
        wrap.setGravity(Gravity.CENTER_HORIZONTAL);
        wrap.addView(view, new LinearLayout.LayoutParams(side, side));
        return wrap;
    }
}
