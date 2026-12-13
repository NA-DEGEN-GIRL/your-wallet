package dev.yw.app;

import android.app.Application;
import android.content.pm.ApplicationInfo;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.webkit.WebView;

/**
 * The application (spec/15 §3.2-§3.3; 2026-11-24 A2-3). Before anything else it replaces the default
 * uncaught-exception handler, then loads libyw.so in the main process only (§18 1): JNI_OnLoad first makes the
 * process non-dumpable (prctl), then registers the native methods. A failed load is fatal and never caught (§3.2):
 * the app does not go on without the wallet library.
 *
 * <p>2026-11-25 A2-4b: in onCreate the main process starts the I/O thread ({@link IoLoop}, the Keystore device key
 * and the memory facts that Rust requests, §3.2) and then sends the start input with the no-backup folder (§5.1),
 * where Rust keeps the data folder v3 and its log file.
 *
 * <p>2026-11-25 A2-5: then the device facts (DeviceFacts, spec/15 §1.1, §8.2), so that Rust logs the protection tier
 * once at start; the main Activity sends them again on every onStart. (2026-12-13 A7-9: the facts go first, before the
 * start input: Rust refuses to open the wallet below API 37 or without facts, spec/15 §18 92.)
 *
 * <p>2026-11-25 A2-6: the screen state keeps the application context (the clipboard of a copy) before the I/O thread
 * starts handing it frames; the start input makes Rust post the first screen model.
 *
 * <p>2026-11-25 A2-8 (spec/15 §5.4): the screen-off lock. The main process registers for {@code ACTION_SCREEN_OFF}
 * (a protected system broadcast that only the system sends; it can only be registered at run time, and from API 33
 * the receiver is marked not exported) and sends {@code life screen_off}, on which Rust locks at once.
 *
 * <p>2026-11-27 A3-3b (spec/15 §3.2): after the facts, the local time's offset table ({@link TimeZones}); the same
 * receiver takes {@code ACTION_TIMEZONE_CHANGED} (also a protected system broadcast) and sends the table of the
 * broadcast's zone, so the screens follow a change of the time zone at once.
 *
 * <p>2026-12-05 A4-6 (spec/15 §7.4): the in-app browser's process {@code :browser} sets its WebView data folder suffix
 * and loads nothing else; every other process turns WebView off first ({@code WebView.disableWebView}: a WebView made
 * in the main process throws, the runtime check that the DEK process never hosts WebView code).
 */
public final class App extends Application {
    private static volatile boolean loaded;

    @Override
    protected void attachBaseContext(Context base) {
        Thread.setDefaultUncaughtExceptionHandler(new UncaughtGuard());
        super.attachBaseContext(base);
        String process = Application.getProcessName();
        if (ProcessRule.isBrowserProcess(process, getPackageName())) {
            // 2026-12-05 A4-6 (§7.4): the in-app browser's own WebView data folder (app_webview_browser); never libyw.so.
            WebView.setDataDirectorySuffix("browser");
            return;
        }
        // 2026-12-05 A4-6 (§7.4): every other process, the main one first, can never make a WebView (it throws).
        WebView.disableWebView();
        if (ProcessRule.isMainProcess(process, getPackageName())) {
            System.loadLibrary("yw");
            loaded = true;
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        if (loaded) {
            Screen.init(this);
            IoLoop.start(this);
            // 2026-12-13 A7-9 (spec/15 §1, §18 92): the device facts before the start input, so that Rust decides on
            // the API level before it opens any wallet file (below the tested level it opens none; no facts is the
            // same). Before, the facts came right after the start.
            Native.call(DeviceFacts.input(this));
            // 2026-12-13 A7-10 (spec/15 §18 129 (7)): the installed APK's debuggable flag rides with the start input, so
            // that Rust keeps the test-build band of a debug build after the finished app's flip (it packs the same
            // libyw.so as the release build).
            boolean debuggable = (getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
            byte[] start = Wire.start(getNoBackupFilesDir().getAbsolutePath(), debuggable);
            if (start != null) {
                Native.call(start);
            }
            Native.call(TimeZones.input());
            BroadcastReceiver screenOff = new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    if (Intent.ACTION_SCREEN_OFF.equals(intent.getAction())) {
                        Screen.send(UiWire.life("screen_off"));
                    } else if (Intent.ACTION_TIMEZONE_CHANGED.equals(intent.getAction())) {
                        // The new zone's id is the extra "time-zone" (Intent.EXTRA_TIMEZONE, public from API 30, sent
                        // before it too); without one, the default zone.
                        Screen.send(TimeZones.input(intent.getStringExtra("time-zone")));
                    }
                }
            };
            IntentFilter filter = new IntentFilter(Intent.ACTION_SCREEN_OFF);
            filter.addAction(Intent.ACTION_TIMEZONE_CHANGED);
            if (android.os.Build.VERSION.SDK_INT >= 33) {
                registerReceiver(screenOff, filter, Context.RECEIVER_NOT_EXPORTED);
            } else {
                registerReceiver(screenOff, filter);
            }
        }
    }

    /** Whether this process loaded libyw.so (and so registered the native methods). */
    static boolean loaded() {
        return loaded;
    }
}
