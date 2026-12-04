package dev.yw.lab.probe;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

/**
 * The recorder's commands (emulator only; 2026-12-04 A5-6): {@code am broadcast -f 32 -n dev.yw.lab.probe/.Snap --es name
 * N} saves a frame, {@code --ez stop true} ends the recording.
 */
public final class Snap extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        Recorder recorder = Recorder.live;
        if (recorder == null) {
            Log.i(Probe.TAG, "projection not running");
        } else if (intent.getBooleanExtra("stop", false)) {
            recorder.end();
        } else {
            recorder.snap(intent.getStringExtra("name") == null ? "frame" : intent.getStringExtra("name"));
        }
    }
}
