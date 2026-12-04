package dev.yw.lab.probe;

import android.app.Activity;
import android.content.Intent;
import android.media.projection.MediaProjectionManager;
import android.os.Bundle;
import android.util.Log;

/**
 * Asks for a screen capture (emulator only; spec/15 §9.1, P0-15 emulator half; 2026-12-04 A5-6) and hands the grant to
 * {@link Recorder}: {@code am start -n dev.yw.lab.probe/.Project}, then the system's own consent dialog.
 */
public final class Project extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        MediaProjectionManager manager = getSystemService(MediaProjectionManager.class);
        startActivityForResult(manager.createScreenCaptureIntent(), 1);
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        Log.i(Probe.TAG, "projection result=" + result + " data=" + (data != null));
        if (result == RESULT_OK && data != null) {
            Intent start = new Intent(this, Recorder.class).putExtra("code", result).putExtra("data", data);
            startForegroundService(start);
        }
        finish();
    }
}
