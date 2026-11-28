package dev.yw.lab.cover;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.PixelFormat;
import android.util.Log;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.widget.TextView;
import android.widget.Toast;

/**
 * A hostile test app for the emulator only (spec/15 §8.2, spec/09 §2.6; 2026-11-28 A5-1): an ordinary overlay app with
 * SYSTEM_ALERT_WINDOW (granted on the emulator with appops) that puts windows over the wallet's approval and secret
 * windows. Never in the wallet APK (scripts/check-android-deps.mjs checks every dex) and never on a phone.
 *
 * <p>Driven by an explicit broadcast: {@code am broadcast -f 32 -n dev.yw.lab.cover/.Cover --es mode M [--ei alpha A]}
 * with M one of {@code full} (the whole screen, translucent, touches pass through it), {@code opaque} (the same, fully
 * opaque), {@code bar} (the lowest 35 % of the screen, where the approval bar is), {@code bubble} (a small touchable chat
 * head in a corner), {@code toast} (a text toast), {@code off}. Every step is logged under the tag YwLab.
 */
public final class Cover extends BroadcastReceiver {
    private static final String TAG = "YwLab";
    private static View shown;

    @Override
    public void onReceive(Context context, Intent intent) {
        Context app = context.getApplicationContext();
        String mode = intent.getStringExtra("mode");
        int alpha = intent.getIntExtra("alpha", 50);
        WindowManager windows = app.getSystemService(WindowManager.class);
        remove(windows);
        if (mode == null || "off".equals(mode)) {
            Log.i(TAG, "cover off");
            return;
        }
        if ("toast".equals(mode)) {
            Toast.makeText(app, "LAB TOAST over the approval", Toast.LENGTH_LONG).show();
            Log.i(TAG, "cover toast shown");
            return;
        }
        TextView view = new TextView(app);
        view.setText("LAB OVERLAY " + mode + " — not the wallet");
        view.setTextColor(Color.WHITE);
        view.setTextSize(22);
        view.setGravity(Gravity.CENTER);
        boolean bubble = "bubble".equals(mode);
        boolean opaque = "opaque".equals(mode);
        view.setBackgroundColor(bubble ? Color.rgb(0, 120, 0) : Color.rgb(160, 0, 0));
        int flags = WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE | WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN;
        if (!bubble) {
            flags |= WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE;
        }
        int width = WindowManager.LayoutParams.MATCH_PARENT;
        int height = WindowManager.LayoutParams.MATCH_PARENT;
        int gravity = Gravity.TOP | Gravity.START;
        int screen = app.getResources().getDisplayMetrics().heightPixels;
        float density = app.getResources().getDisplayMetrics().density;
        if ("bar".equals(mode)) {
            height = screen * 35 / 100;
            gravity = Gravity.BOTTOM | Gravity.START;
        } else if (bubble) {
            width = Math.round(72 * density);
            height = Math.round(72 * density);
            gravity = Gravity.TOP | Gravity.END;
        }
        WindowManager.LayoutParams params = new WindowManager.LayoutParams(
                width, height, WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY, flags, PixelFormat.TRANSLUCENT);
        params.gravity = gravity;
        params.alpha = opaque || bubble ? 1f : Math.max(0, Math.min(100, alpha)) / 100f;
        params.y = bubble ? Math.round(160 * density) : 0;
        try {
            windows.addView(view, params);
            shown = view;
            Log.i(TAG, "cover " + mode + " shown alpha=" + params.alpha + " " + width + "x" + height);
        } catch (RuntimeException refused) {
            Log.i(TAG, "cover " + mode + " refused: " + refused.getClass().getSimpleName());
        }
    }

    private static void remove(WindowManager windows) {
        if (shown != null) {
            try {
                windows.removeView(shown);
            } catch (RuntimeException gone) {
                // already gone
            }
            shown = null;
        }
    }
}
