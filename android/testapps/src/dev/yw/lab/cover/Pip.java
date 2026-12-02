package dev.yw.lab.cover;

import android.app.Activity;
import android.app.PictureInPictureParams;
import android.content.Intent;
import android.content.res.Configuration;
import android.graphics.Color;
import android.os.Bundle;
import android.util.Log;
import android.util.Rational;
import android.view.Gravity;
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
 */
public final class Pip extends Activity {
    private static final String TAG = "YwLab";

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        TextView view = new TextView(this);
        view.setText("LAB PIP — not the wallet");
        view.setTextColor(Color.WHITE);
        view.setTextSize(18);
        view.setGravity(Gravity.CENTER);
        view.setBackgroundColor(Color.rgb(0, 0, 160));
        setContentView(view);
        if (getIntent().getBooleanExtra("off", false)) {
            finish();
            return;
        }
        enter();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        if (intent.getBooleanExtra("off", false)) {
            Log.i(TAG, "pip off");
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
