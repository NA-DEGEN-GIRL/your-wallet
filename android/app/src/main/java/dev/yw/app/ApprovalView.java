package dev.yw.app;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.util.DisplayMetrics;
import android.util.TypedValue;
import android.view.InputDevice;
import android.view.MotionEvent;
import android.view.VelocityTracker;
import android.view.View;
import android.view.ViewConfiguration;
import android.widget.OverScroller;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The approval window's one view (spec/15 §8, §8.5, §8.6; 2026-11-28 A3-10, 주인 위임 결정(2026-11-26) D11): it draws
 * Rust's {@link ApprovalModel} and nothing else — the warning bands pinned at the top, the content scrolled inside the
 * model's viewport, the bar at the bottom — and measures the widths Rust asks for. It has no button and is neither
 * clickable nor focusable (no service can click it, spec/15 §8.3, A3 plan critic 11); every touch reaches Rust as a raw
 * fact from {@link ApprovalActivity}'s root before it gets here, and this view only scrolls the content for a drag (or a
 * fling, or a wheel) that began inside the viewport. Rust decides what any touch means.
 *
 * <p>2026-12-04 A5-6 (spec/15 §8.3): a screen reader gets the drawn text lines as virtual nodes ({@link VirtualNodes},
 * {@link A11yNodes#approval}); the only node that acts is {@code 거부}, whose click is Back (rejected). {@code 승인}, the
 * acknowledgement and the account toggles are text nodes with no action. Before, the view had no node at all.
 * 2026-12-05 A5-6 review (spec/15 §18 98 (6)): below API 34, where the window has no data-sensitive mark and every
 * service would get the lines, the nodes are handed out only while touch exploration is on
 * ({@link A11yNodes#approvalExposed}).
 *
 * <p>Each code point is drawn alone at the position the model gives it, with the role's paint whose advances this view
 * reported ({@link #advance}), so a line is as wide as Rust laid it out. The revision {@link #drawnRev} is the one last
 * drawn (0 before any, and while no model is held: no map Rust holds has revision 0), and touches carry it; after every
 * draw whose revision or scroll changed, {@code a_scroll} reports what that draw put on the screen ({@link DrawnScroll}).
 */
final class ApprovalView extends View {
    /** What the view tells its window. */
    interface Sink {
        /** Revision {@code rev} is drawn scrolled to {@code y}. */
        void scrolled(long rev, int y);

        /** The view's size changed (or it was laid out the first time). */
        void sized();

        /** A screen reader's click on the {@code 거부} node (2026-12-04 A5-6): Back. */
        void reject();
    }

    /** The text sizes of the roles in sp (the Windows A01 roles, a little larger for a phone). */
    private static final Map<String, float[]> SIZES = new HashMap<>();

    static {
        // {size sp, bold (1) or not (0), monospace (1) or not (0)}
        SIZES.put("title", new float[] {18, 1, 0});
        SIZES.put("subtitle", new float[] {16, 1, 0});
        SIZES.put("body", new float[] {15, 0, 0});
        SIZES.put("bold", new float[] {15, 1, 0});
        SIZES.put("caption", new float[] {13, 0, 0});
        SIZES.put("mono", new float[] {14, 0, 1});
        SIZES.put("mono_small", new float[] {12, 0, 1});
    }

    private final Sink sink;
    private final Map<String, Paint> paints = new HashMap<>();
    private final Map<String, Paint.FontMetricsInt> metrics = new HashMap<>();
    private final Paint fill = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final RectF box = new RectF();
    private final char[] unit = new char[2];
    private final OverScroller scroller;
    private final int touchSlop;
    private final int flingMin;
    private final int flingMax;
    private VelocityTracker velocity;
    private ApprovalModel model;
    /** The main screen's gate (2026-11-28 A3-10 review, {@link #setShown}). */
    private boolean shown = true;
    private int scroll;
    /** The revision and scroll of the last draw, reported once each (2026-11-30 A3-13, {@link DrawnScroll}). */
    private final DrawnScroll drawnScroll = new DrawnScroll();
    private boolean dragging;
    private boolean inViewport;
    private float downY;
    private float lastY;
    private final Runnable report = this::report;
    /** The screen-reader nodes (2026-12-04 A5-6). */
    private final VirtualNodes nodes;

    ApprovalView(Context context, Sink sink) {
        super(context);
        this.sink = sink;
        setClickable(false);
        setFocusable(false);
        setLongClickable(false);
        setWillNotDraw(false);
        scroller = new OverScroller(context);
        ViewConfiguration config = ViewConfiguration.get(context);
        touchSlop = config.getScaledTouchSlop();
        flingMin = config.getScaledMinimumFlingVelocity();
        flingMax = config.getScaledMaximumFlingVelocity();
        fill.setStyle(Paint.Style.FILL);
        paints();
        nodes = new VirtualNodes(this, new VirtualNodes.Source() {
            @Override
            public List<A11yNodes.Node> nodes() {
                // 2026-12-05 A5-6 review: below API 34 (no data-sensitive mark) only while touch exploration is on.
                boolean exploring = VirtualNodes.exploring(getContext());
                if (!A11yNodes.approvalExposed(android.os.Build.VERSION.SDK_INT, exploring)) {
                    return java.util.Collections.emptyList();
                }
                return A11yNodes.approval(shown ? model : null, scroll);
            }

            @Override
            public void act(int id) {
                if (id == A11yNodes.REJECT) {
                    sink.reject();
                }
            }
        });
        setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_YES);
    }

    @Override
    public android.view.accessibility.AccessibilityNodeProvider getAccessibilityNodeProvider() {
        return nodes;
    }

    @Override
    public boolean dispatchHoverEvent(MotionEvent event) {
        return nodes.hover(event) || super.dispatchHoverEvent(event);
    }

    /**
     * The role paints at the current density, font scale, locale and font weight (again after such a change; the
     * window then drops its drawing and sends {@code a_metrics}, so every width is measured anew with these paints).
     * 2026-11-28 A3-10 review: and with the Bold text setting (API 31+ {@code fontWeightAdjustment}) added to each
     * role's weight, as the system's own text views do; before, the setting recreated the window.
     */
    void paints() {
        DisplayMetrics display = getResources().getDisplayMetrics();
        int adjust = weightAdjustment(getResources().getConfiguration());
        paints.clear();
        metrics.clear();
        for (Map.Entry<String, float[]> role : SIZES.entrySet()) {
            float[] size = role.getValue();
            Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
            paint.setTextSize(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, size[0], display));
            Typeface face = size[2] > 0 ? Typeface.MONOSPACE : Typeface.DEFAULT;
            if (adjust == 0) {
                paint.setTypeface(size[1] > 0 ? Typeface.create(face, Typeface.BOLD) : face);
            } else {
                int weight = Math.max(1, Math.min(1000, (size[1] > 0 ? 700 : 400) + adjust));
                paint.setTypeface(Typeface.create(face, weight, false));
            }
            paints.put(role.getKey(), paint);
            metrics.put(role.getKey(), paint.getFontMetricsInt());
        }
    }

    /** The Bold text setting's weight adjustment (0: none, or below API 31). */
    static int weightAdjustment(android.content.res.Configuration config) {
        if (android.os.Build.VERSION.SDK_INT < 31) {
            return 0;
        }
        int adjust = config.fontWeightAdjustment;
        return adjust == android.content.res.Configuration.FONT_WEIGHT_ADJUSTMENT_UNDEFINED ? 0 : adjust;
    }

    /** The advance of code point {@code point} in {@code role}, rounded up as Rust takes it; -1 for an unknown role. */
    int advance(String role, int point) {
        Paint paint = paints.get(role);
        if (paint == null) {
            return -1;
        }
        int count = Character.toChars(point, unit, 0);
        return ApprovalWire.width(paint.measureText(unit, 0, count), 0);
    }

    /** The line height of {@code role} (its font's top to bottom); -1 for an unknown role. */
    int lineHeight(String role) {
        Paint.FontMetricsInt font = metrics.get(role);
        return font == null ? -1 : ApprovalWire.width(font.bottom - font.top, 1);
    }

    /** The monospace {@code 0}'s advance (a_ready, a_metrics). */
    int mono() {
        return Math.max(1, advance("mono", '0'));
    }

    /** Draws {@code next} from now on (null: nothing). */
    void setModel(ApprovalModel next) {
        model = next;
        scroller.forceFinished(true);
        scroll = next == null ? 0 : Math.min(scroll, next.maxScroll());
        invalidate();
        nodes.changed();
    }

    /**
     * Draws {@code next}, the model held with another bar of the same revision ({@code a_bar}: the countdown, hold
     * progress), from now on: the layout and the content are the same, so a fling in progress goes on (2026-11-28
     * A3-10 review: before, every bar went through {@link #setModel}, which stopped a fling once a second). Null (a bar
     * that does not read) drops the drawing as {@link #setModel} does.
     */
    void setBar(ApprovalModel next) {
        if (next == null || model == null || next.rev != model.rev || next.items != model.items) {
            setModel(next);
            return;
        }
        model = next;
        invalidate();
        nodes.changed();
    }

    /**
     * Whether the main screen's gate lets the window be seen (2026-11-28 A3-10 review, spec/15 §5.4, {@link FrontGate}):
     * from {@code life back} until Rust's {@code shown} of the next {@code front} only the background is drawn, and the
     * revision on the screen is 0 (no map Rust holds), so neither the request drawn before leaving is seen nor a touch
     * acts before the time-away check. Before, the window drew its last model on the way back until Rust's close came.
     */
    void setShown(boolean on) {
        if (shown == on) {
            return;
        }
        shown = on;
        if (!on) {
            drawnScroll.hidden();
            scroller.forceFinished(true);
        }
        invalidate();
        nodes.changed();
    }

    /** The model held now, or null. */
    ApprovalModel model() {
        return model;
    }

    /**
     * The draw is reported again (2026-12-01 A3-13 review, {@link DrawnScroll#again}): called after the window's focus
     * or resume came back was sent, so the next draw's report reaches Rust after it and counts what is on the screen.
     */
    void reportAgain() {
        drawnScroll.again();
        invalidate();
    }

    /** A touch with {@code flags} was sent: when it cleared the obscured state, the draw is reported again. */
    void touched(int flags) {
        if (drawnScroll.touched(flags)) {
            invalidate();
        }
    }

    /** The revision on the screen now (0: none; touches name it). */
    long drawnRev() {
        return drawnScroll.rev();
    }

    /** The content's scroll now (touches carry it). */
    int scrollY0() {
        return scroll;
    }

    @Override
    protected void onSizeChanged(int width, int height, int oldWidth, int oldHeight) {
        super.onSizeChanged(width, height, oldWidth, oldHeight);
        sink.sized();
    }

    @Override
    protected void onDraw(Canvas canvas) {
        Integer bg = ApprovalModel.color("bg");
        canvas.drawColor(bg == null ? 0xffffffff : bg);
        ApprovalModel drawn = shown ? model : null;
        if (drawn != null) {
            draw(canvas, drawn, drawn.top, 0, 0, Integer.MIN_VALUE, Integer.MAX_VALUE);
            int[] view = drawn.view;
            canvas.save();
            canvas.clipRect(view[0], view[1], view[2], view[3]);
            // 2026-11-28 A3-10 review: only the items inside the viewport (a long calldata is many lines).
            draw(canvas, drawn, drawn.items, view[0], view[1] - scroll, scroll, scroll + (view[3] - view[1]));
            canvas.restore();
            draw(canvas, drawn, drawn.bar, 0, 0, Integer.MIN_VALUE, Integer.MAX_VALUE);
        }
        // 2026-11-30 A3-13: the scroll this draw used, not the field when the report runs (a touch may move it first).
        if (drawnScroll.drew(drawn == null ? 0 : drawn.rev, scroll)) {
            removeCallbacks(report);
            post(report);
        }
    }

    private void report() {
        long[] due = drawnScroll.take();
        if (due != null) {
            sink.scrolled(due[0], (int) due[1]);
        }
    }

    /**
     * Draws {@code items} moved by ({@code dx}, {@code dy}), skipping those wholly outside [{@code from}, {@code to})
     * in their own coordinates (2026-11-28 A3-10 review: every content item was drawn, code point by code point, at
     * every scroll step, fling frame and bar; the clip discarded only the pixels). A text line spans its role's line
     * height (the larger of the model's and this paint's) below its top.
     */
    private void draw(Canvas canvas, ApprovalModel drawn, List<ApprovalModel.Item> items, int dx, int dy, int from,
            int to) {
        for (ApprovalModel.Item item : items) {
            if (!item.text) {
                int[] b = item.box;
                if (b[3] < from || b[1] > to) {
                    continue;
                }
                box.set(b[0] + dx, b[1] + dy, b[2] + dx, b[3] + dy);
                fill.setStyle(Paint.Style.FILL);
                fill.setColor(item.fill);
                canvas.drawRoundRect(box, item.radius, item.radius, fill);
                if (item.line != item.fill) {
                    fill.setStyle(Paint.Style.STROKE);
                    fill.setStrokeWidth(1);
                    fill.setColor(item.line);
                    canvas.drawRoundRect(box, item.radius, item.radius, fill);
                }
                continue;
            }
            Paint paint = paints.get(item.role);
            Paint.FontMetricsInt font = metrics.get(item.role);
            if (paint == null || font == null) {
                continue;
            }
            int height = Math.max(drawn.height(item.role), font.bottom - font.top);
            if ((long) item.y + height < from || item.y > to) {
                continue;
            }
            float baseline = item.y + dy - font.top;
            for (int at = 0; at < item.points.length; at++) {
                paint.setColor(item.colors[at]);
                int count = Character.toChars(item.points[at], unit, 0);
                canvas.drawText(unit, 0, count, item.xs[at] + dx, baseline, paint);
            }
        }
    }

    private boolean insideViewport(float x, float y) {
        ApprovalModel drawn = shown ? model : null; // 2026-11-28 A3-10 review: nothing scrolls behind the gate
        if (drawn == null) {
            return false;
        }
        int[] view = drawn.view;
        return x >= view[0] && x < view[2] && y >= view[1] && y < view[3];
    }

    private void scrollTo0(int y) {
        ApprovalModel drawn = model;
        int next = drawn == null ? 0 : Math.max(0, Math.min(drawn.maxScroll(), y));
        if (next != scroll) {
            scroll = next;
            invalidate();
            nodes.changed();
        }
    }

    /**
     * Scrolls the content for a drag that began inside the viewport (and flings it). Rust has already been sent the
     * touch with the scroll before this one moved it (ApprovalActivity's root); nothing here acts on the approval.
     */
    @Override
    public boolean onTouchEvent(MotionEvent event) {
        if (velocity == null) {
            velocity = VelocityTracker.obtain();
        }
        float y = event.getY(0);
        switch (event.getActionMasked()) {
            case MotionEvent.ACTION_DOWN:
                scroller.forceFinished(true);
                velocity.clear();
                velocity.addMovement(event);
                inViewport = insideViewport(event.getX(0), y);
                dragging = false;
                downY = y;
                lastY = y;
                break;
            case MotionEvent.ACTION_MOVE:
                velocity.addMovement(event);
                if (inViewport && !dragging && Math.abs(y - downY) > touchSlop) {
                    dragging = true;
                }
                if (dragging) {
                    scrollTo0(scroll + Math.round(lastY - y));
                }
                lastY = y;
                break;
            case MotionEvent.ACTION_UP:
                velocity.addMovement(event);
                if (dragging) {
                    velocity.computeCurrentVelocity(1000, flingMax);
                    float speed = velocity.getYVelocity(event.getPointerId(0));
                    ApprovalModel drawn = model;
                    if (drawn != null && Math.abs(speed) > flingMin) {
                        scroller.fling(0, scroll, 0, Math.round(-speed), 0, 0, 0, drawn.maxScroll());
                        postInvalidateOnAnimation();
                    }
                }
                dragging = false;
                inViewport = false;
                break;
            case MotionEvent.ACTION_CANCEL:
                dragging = false;
                inViewport = false;
                break;
            default:
                break;
        }
        return true;
    }

    @Override
    public void computeScroll() {
        if (scroller.computeScrollOffset()) {
            scrollTo0(scroller.getCurrY());
            postInvalidateOnAnimation();
        }
    }

    /** A mouse wheel or a touchpad scroll moves the content (never an approval input: spec/15 §8.6 table). */
    @Override
    public boolean onGenericMotionEvent(MotionEvent event) {
        if (event.getActionMasked() == MotionEvent.ACTION_SCROLL
                && (event.getSource() & InputDevice.SOURCE_CLASS_POINTER) != 0
                && insideViewport(event.getX(), event.getY())) {
            float step = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, 64, getResources().getDisplayMetrics());
            scrollTo0(scroll - Math.round(event.getAxisValue(MotionEvent.AXIS_VSCROLL) * step));
            return true;
        }
        return super.onGenericMotionEvent(event);
    }

    @Override
    protected void onDetachedFromWindow() {
        removeCallbacks(report);
        if (velocity != null) {
            velocity.recycle();
            velocity = null;
        }
        super.onDetachedFromWindow();
    }
}
