package dev.yw.app;

import android.annotation.TargetApi;
import android.app.Activity;
import android.os.Build;
import android.view.WindowManager;
import java.util.function.Consumer;

/**
 * One secret, credential or approval window's capture callbacks (spec/15 §9.1; 2026-12-04 A5-6, 주인 위임
 * 결정(2026-11-26)): from API 34 Activity.registerScreenCaptureCallback (a screenshot taken while the window is
 * started; the DETECT_SCREEN_CAPTURE permission), from API 35 WindowManager.addScreenRecordingCallback (the app's
 * windows are or are no longer in a recording, the initial state included; DETECT_SCREEN_RECORDING). Each is registered
 * while the window is started ({@link #start} in onStart, {@link #stop} in onStop) and turned into the wire words of
 * {@link CaptureRule}. They are warnings only: the system reports only what it attributes to the app (no adb screen
 * capture, no recording before API 35), and a window that is FLAG_SECURE is kept out of the capture whether or not a
 * callback came. A registration that throws registers nothing and sends nothing (the band is a warning, never a
 * guarantee; spec/15 §9.1).
 */
final class CaptureWatch {
    /** Where the words go (the window's own send, which drops them once Rust closed it). */
    interface Sink {
        void word(String word);
    }

    private final CaptureRule rule = new CaptureRule();
    private Activity activity;
    private Object shotCallback;
    private Consumer<Integer> recordCallback;

    /** Registers the callbacks for {@code window} (API 34+ / 35+; once per start). */
    void start(Activity window, Sink sink) {
        if (activity != null) {
            return;
        }
        activity = window;
        if (Build.VERSION.SDK_INT >= 34) {
            try {
                registerShot(window, sink);
            } catch (RuntimeException refused) {
                shotCallback = null;
            }
        }
        if (Build.VERSION.SDK_INT >= 35) {
            try {
                registerRecording(window, sink);
            } catch (RuntimeException refused) {
                recordCallback = null;
            }
        }
    }

    @TargetApi(34)
    private void registerShot(Activity window, Sink sink) {
        Activity.ScreenCaptureCallback callback = () -> {
            String word = rule.shot();
            if (word != null) {
                sink.word(word);
            }
        };
        window.registerScreenCaptureCallback(window.getMainExecutor(), callback);
        shotCallback = callback;
    }

    @TargetApi(35)
    private void registerRecording(Activity window, Sink sink) {
        WindowManager windows = window.getSystemService(WindowManager.class);
        if (windows == null) {
            return;
        }
        Consumer<Integer> callback = state -> {
            String word = rule.recording(state != null && state == WindowManager.SCREEN_RECORDING_STATE_VISIBLE);
            if (word != null) {
                sink.word(word);
            }
        };
        int initial = windows.addScreenRecordingCallback(window.getMainExecutor(), callback);
        recordCallback = callback;
        String word = rule.recording(initial == WindowManager.SCREEN_RECORDING_STATE_VISIBLE);
        if (word != null) {
            sink.word(word);
        }
    }

    /** The window stopped: the callbacks go (they are registered again on the next start). */
    void stop() {
        Activity window = activity;
        activity = null;
        if (window == null) {
            return;
        }
        if (Build.VERSION.SDK_INT >= 34 && shotCallback != null) {
            unregisterShot(window);
        }
        if (Build.VERSION.SDK_INT >= 35 && recordCallback != null) {
            unregisterRecording(window);
        }
        shotCallback = null;
        recordCallback = null;
    }

    /** The window closed: no word after this. */
    void end() {
        rule.stop();
    }

    @TargetApi(34)
    private void unregisterShot(Activity window) {
        try {
            window.unregisterScreenCaptureCallback((Activity.ScreenCaptureCallback) shotCallback);
        } catch (RuntimeException ignored) {
            // already gone
        }
    }

    @TargetApi(35)
    private void unregisterRecording(Activity window) {
        try {
            WindowManager windows = window.getSystemService(WindowManager.class);
            if (windows != null) {
                windows.removeScreenRecordingCallback(recordCallback);
            }
        } catch (RuntimeException ignored) {
            // already gone
        }
    }
}
