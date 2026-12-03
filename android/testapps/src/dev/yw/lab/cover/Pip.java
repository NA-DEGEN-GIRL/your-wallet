package dev.yw.lab.cover;

import android.app.Activity;
import android.app.PictureInPictureParams;
import android.content.Intent;
import android.content.res.Configuration;
import android.graphics.Color;
import android.graphics.drawable.ColorDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.util.Log;
import android.util.Rational;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.ViewTreeObserver;
import android.widget.TextView;

/**
 * A hostile test app's picture-in-picture window for the emulator only (spec/15 §8.2, spec/09 §2.6; 2026-12-03 A3-13e):
 * an ordinary app window in the pinned stack that the system does not hide for the wallet (it is not an overlay window,
 * so {@code setHideOverlayWindows} leaves it on the screen) and that lies over a part of the wallet's approval window.
 * Measured on API 37 (2026-12-03 A3-13e): a touch on the approval window beside it carries no obscured flag
 * ({@code flags=0x0}, against {@code 0x2}, {@code FLAG_WINDOW_IS_PARTIALLY_OBSCURED}, for an overlay window), so the
 * approval window's obscured path does not see it (spec/15 §8.2 2026-12-03 note, §18 93).
 *
 * <p>Started with {@code am start -n dev.yw.lab.cover/.Pip}: it enters picture-in-picture at once and logs under the tag
 * YwLab. Started again with {@code --ez off true} it finishes (or {@code am force-stop dev.yw.lab.cover}). Never in the
 * wallet APK (scripts/check-android-deps.mjs checks every dex) and never on a phone.
 *
 * <p>2026-12-03 A3-13f review (spec/15 §8.2, §18 93): started with {@code --ei loop <ms>} it also changes its aspect
 * ratio every {@code <ms>} through {@code setPictureInPictureParams} (16:9, 1:1, 9:16, 1:1, …), which the system
 * animates as a resize of the window — the way a hostile app keeps its picture-in-picture window in a transition without
 * a focus change — and logs each change ({@code pip resize n ratio}); {@code --ei wait <ms>} holds the first change
 * back that long (time to drag the window off the approval window's bar first). {@code --ei hold <ms>} keeps its window
 * from drawing that long after it entered picture-in-picture (an {@code OnPreDrawListener} that says no), the way a
 * hostile app keeps the system's enter overlay up; {@link PipClear} is the same window with a translucent theme (opaque
 * pixels in a window the system does not take as opaque).
 *
 * <p>2026-12-03 android-a3 phase review (spec/15 §8.2): started with {@code --ez clear true} its content and window
 * background are transparent (no text, alpha 0; with {@link PipClear} a window whose pixels show what lies under it), and
 * every touch that reaches its window is logged ({@code pip touch x y}) — whether the keys of a secret window under it
 * show through and whose taps they are.
 */
public class Pip extends Activity {
    private static final String TAG = "YwLab";
    private static final Rational[] RATIOS = {
        new Rational(16, 9), new Rational(1, 1), new Rational(9, 16), new Rational(1, 1)
    };

    private final Handler main = new Handler(Looper.getMainLooper());
    private int loopMs;
    private int resizes;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        TextView view = new TextView(this);
        view.setText("LAB PIP — not the wallet");
        view.setTextColor(Color.WHITE);
        view.setTextSize(18);
        view.setGravity(Gravity.CENTER);
        view.setBackgroundColor(Color.rgb(0, 0, 160));
        if (getIntent().getBooleanExtra("clear", false)) {
            view.setText("");
            view.setBackgroundColor(Color.TRANSPARENT);
            getWindow().setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            Log.i(TAG, "pip clear");
        }
        view.setOnTouchListener((touched, event) -> {
            if (event.getActionMasked() == MotionEvent.ACTION_DOWN) {
                Log.i(TAG, "pip touch " + (int) event.getRawX() + " " + (int) event.getRawY());
            }
            return false;
        });
        setContentView(view);
        int hold = getIntent().getIntExtra("hold", 0);
        if (hold > 0) {
            long until = SystemClock.uptimeMillis() + hold;
            ViewTreeObserver.OnPreDrawListener wait = new ViewTreeObserver.OnPreDrawListener() {
                @Override
                public boolean onPreDraw() {
                    if (SystemClock.uptimeMillis() < until) {
                        return false;
                    }
                    view.getViewTreeObserver().removeOnPreDrawListener(this);
                    Log.i(TAG, "pip drawn after hold");
                    return true;
                }
            };
            view.getViewTreeObserver().addOnPreDrawListener(wait);
            main.postDelayed(view::invalidate, hold + 50L);
        }
        if (getIntent().getBooleanExtra("off", false)) {
            finish();
            return;
        }
        loopMs = getIntent().getIntExtra("loop", 0);
        enter();
        if (loopMs > 0) {
            main.postDelayed(this::resize, Math.max(loopMs, getIntent().getIntExtra("wait", 0)));
        }
    }

    @Override
    protected void onDestroy() {
        main.removeCallbacksAndMessages(null);
        super.onDestroy();
    }

    private void resize() {
        resizes++;
        Rational ratio = RATIOS[resizes % RATIOS.length];
        try {
            setPictureInPictureParams(new PictureInPictureParams.Builder().setAspectRatio(ratio).build());
            Log.i(TAG, "pip resize " + resizes + " " + ratio);
        } catch (RuntimeException refused) {
            Log.i(TAG, "pip resize refused: " + refused.getClass().getSimpleName());
        }
        main.postDelayed(this::resize, loopMs);
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        if (intent.getBooleanExtra("off", false)) {
            Log.i(TAG, "pip off");
            main.removeCallbacksAndMessages(null);
            finish();
        }
    }

    @Override
    public void onPictureInPictureModeChanged(boolean inPip, Configuration config) {
        super.onPictureInPictureModeChanged(inPip, config);
        Log.i(TAG, "pip mode " + inPip);
    }

    private void enter() {
        try {
            boolean entered = enterPictureInPictureMode(
                    new PictureInPictureParams.Builder().setAspectRatio(new Rational(16, 9)).build());
            Log.i(TAG, "pip enter " + entered);
        } catch (RuntimeException refused) {
            Log.i(TAG, "pip refused: " + refused.getClass().getSimpleName());
        }
    }
}
