package dev.yw.lab.probe;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.os.Bundle;
import android.util.Log;

/**
 * The clipboard as a foreground app sees it (emulator only; spec/15 §9.4; 2026-12-04 A5-6): {@code am start -n
 * dev.yw.lab.probe/.Clip [--es set T]} puts the test text T on the clipboard, or logs whether the clipboard holds text and
 * how long it is (never the text). Only a focused app may read the clipboard, so it reads once it has the focus.
 */
public final class Clip extends Activity {
    @Override
    public void onWindowFocusChanged(boolean focus) {
        super.onWindowFocusChanged(focus);
        if (!focus) {
            return;
        }
        ClipboardManager clipboard = getSystemService(ClipboardManager.class);
        String set = getIntent().getStringExtra("set");
        if (set != null) {
            clipboard.setPrimaryClip(ClipData.newPlainText("lab", set));
            Log.i(Probe.TAG, "clip set length=" + set.length());
        } else {
            ClipData clip = clipboard.getPrimaryClip();
            CharSequence text = clip == null || clip.getItemCount() == 0 ? null : clip.getItemAt(0).getText();
            Log.i(Probe.TAG, "clip has=" + clipboard.hasPrimaryClip() + " text=" + (text != null) + " length="
                    + (text == null ? 0 : text.length()));
        }
        finish();
    }
}
