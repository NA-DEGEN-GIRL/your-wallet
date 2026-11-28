package dev.yw.lab.a11y;

import android.app.Activity;
import android.os.Bundle;
import android.os.SystemClock;
import android.util.Log;
import android.view.MotionEvent;
import android.view.View;

/**
 * What a touch looks like when it arrives (emulator only, 2026-11-28 A5-1, spec/15 §2.2): every MotionEvent this screen
 * gets is logged under YwLab with its action, source, tool type, flags, device and times, so that a gesture the service
 * injects (dispatchGesture) can be compared with an adb tap and a finger on the same screen.
 */
public final class TouchProbe extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        View view = new View(this);
        view.setBackgroundColor(0xff202060);
        setContentView(view);
    }

    @Override
    public boolean dispatchTouchEvent(MotionEvent event) {
        Log.i(LabService.TAG, "probe action=" + event.getActionMasked() + " source=0x" + Integer.toHexString(event.getSource())
                + " tool=" + event.getToolType(0) + " flags=0x" + Integer.toHexString(event.getFlags()) + " device="
                + event.getDeviceId() + " held=" + (event.getEventTime() - event.getDownTime()) + " late="
                + (SystemClock.uptimeMillis() - event.getEventTime()) + " pointers=" + event.getPointerCount());
        return true;
    }
}
