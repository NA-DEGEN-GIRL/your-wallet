package dev.yw.app;

import android.annotation.TargetApi;
import android.app.Activity;
import android.os.Build;
import android.os.IBinder;
import android.view.WindowManager;
import android.window.TrustedPresentationThresholds;
import java.util.function.Consumer;

/**
 * One approval or secret window's trusted-presentation listener (spec/15 §8.2, §18 93; 2026-12-03 A3-13f, 주인 위임
 * 결정(2026-12-03)). Another app's picture-in-picture window is no overlay window: setHideOverlayWindows leaves it on the
 * screen and a touch beside it carries no obscured flag (measured on API 37, A3-13e). From API 35 the window registers
 * WindowManager.registerTrustedPresentationListener with the thresholds of {@link Presentation} (alpha 1, every pixel
 * drawn, 500 ms stable), so any other window over any part of it is reported, and hands each change to its sink as the
 * wire word ({@link Presentation}). A registration that throws (or a window with no token) reports {@code fail} once:
 * Rust then keeps the window covered (fail closed). Below API 35 nothing is registered and nothing is sent; Rust does
 * not watch such a window. The window stops it when it closes; a callback already posted then sends nothing.
 */
final class PresentationWatch {
    /** Where the words go (the window's own send, which drops them once Rust closed it). */
    interface Sink {
        void word(String word);
    }

    private final Presentation state = new Presentation();
    private WindowManager manager;
    private Consumer<Boolean> listener;
    private boolean started;

    /** Registers the listener for {@code activity}'s window (once; API 35+ only). */
    void start(Activity activity, Sink sink) {
        if (Build.VERSION.SDK_INT < Presentation.SDK || started) {
            return;
        }
        started = true;
        try {
            register(activity, sink);
        } catch (RuntimeException failed) {
            listener = null;
            manager = null;
            String word = state.failed();
            if (word != null) {
                sink.word(word);
            }
        }
    }

    @TargetApi(35)
    private void register(Activity activity, Sink sink) {
        IBinder token = activity.getWindow().getDecorView().getWindowToken();
        WindowManager windows = activity.getSystemService(WindowManager.class);
        if (token == null || windows == null) {
            throw new IllegalStateException("no window");
        }
        Consumer<Boolean> callback = shown -> {
            String word = state.reported(Boolean.TRUE.equals(shown));
            if (word != null) {
                sink.word(word);
            }
        };
        windows.registerTrustedPresentationListener(token,
                new TrustedPresentationThresholds(Presentation.MIN_ALPHA, Presentation.MIN_FRACTION,
                        Presentation.STABLE_MS),
                activity.getMainExecutor(), callback);
        manager = windows;
        listener = callback;
    }

    /** The window closes: no word after this, and the listener goes. */
    void stop() {
        state.stop();
        if (Build.VERSION.SDK_INT >= Presentation.SDK && listener != null) {
            unregister();
        }
        listener = null;
        manager = null;
    }

    @TargetApi(35)
    private void unregister() {
        try {
            manager.unregisterTrustedPresentationListener(listener);
        } catch (RuntimeException ignored) {
            // The window is gone already; nothing more is sent (the state is stopped).
        }
    }
}
