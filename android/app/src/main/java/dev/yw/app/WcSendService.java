package dev.yw.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.SystemClock;

/**
 * The short foreground service of a WalletConnect answer (2026-12-11 A7-2, spec/15 §12.1, §18 121). When the person
 * approves a WalletConnect request the app is in front, so Rust's frame {@code wc_service} with {@code on} starts this
 * service then: it keeps the process running (not frozen, network kept) while that one answer goes out over the relay,
 * even if the person leaves the app meanwhile. Rust's end (the relay worker holds no answer any more, a lock, the
 * worker's end), {@link WcServiceRule#CAP_MS} or the system's short-service time-out stops it. It takes no request
 * and holds nothing: the relay connection and its rules are Rust's.
 *
 * <p>API 34+: type {@code shortService} (the manifest's, and the start's); API 29–33: an untyped foreground service with
 * the same three-minute cap. Its one notification says only Rust's fixed words (the channel's name and the text; never
 * an address, amount, origin or dApp name). The app never asks for POST_NOTIFICATIONS, so on API 33+ the notification
 * may not be shown in the shade; the service runs anyway. Not exported (no other app can start, bind or stop it); a
 * start the system refuses (the app no longer in front) is dropped, and the answer then waits for the front (Rust).
 */
public final class WcSendService extends Service {
    private static final String EXTRA_TITLE = "dev.yw.app.wc.title";
    private static final String EXTRA_TEXT = "dev.yw.app.wc.text";
    /** The notification channel's id (not shown; its name is Rust's). */
    private static final String CHANNEL = "yw.wc.answer";
    private static final int NOTIFICATION = 1;
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    /** The token of the cap's callback. */
    private static final Object CAP = new Object();
    private static final WcServiceRule RULE = new WcServiceRule();
    /** The service while it runs (main thread only). */
    private static WcSendService running;

    /**
     * Rust's start (main thread): the service runs for at most three minutes. 2026-12-11 A7-2 review: a start while
     * the service runs and is still wanted (a resync) changes nothing — before, each one renumbered the rule and posted a
     * fresh cap, so repeated resyncs pushed Java's three minutes on; and a start the system refuses also stops a
     * service an earlier start left running (before, that one ran on with no Java cap).
     */
    static void start(Context context, String title, String text) {
        if (context == null || title.isEmpty() || text.isEmpty()) {
            return;
        }
        long number = RULE.start(SystemClock.uptimeMillis(), running != null);
        if (number == 0) {
            return;
        }
        MAIN.removeCallbacksAndMessages(CAP);
        MAIN.postAtTime(() -> {
            if (RULE.capped(number)) {
                stopRunning();
            }
        }, CAP, SystemClock.uptimeMillis() + WcServiceRule.CAP_MS);
        Intent intent = new Intent(context, WcSendService.class).putExtra(EXTRA_TITLE, title).putExtra(EXTRA_TEXT, text);
        try {
            context.startForegroundService(intent);
        } catch (RuntimeException refused) {
            // Not in front any more (ForegroundServiceStartNotAllowedException), or refused otherwise: no service.
            RULE.end();
            MAIN.removeCallbacksAndMessages(CAP);
            stopRunning();
        }
    }

    /** Rust's end (main thread). Idempotent. */
    static void end() {
        RULE.end();
        MAIN.removeCallbacksAndMessages(CAP);
        stopRunning();
    }

    private static void stopRunning() {
        WcSendService service = running;
        if (service != null) {
            service.stopNow();
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String title = intent == null ? null : intent.getStringExtra(EXTRA_TITLE);
        String text = intent == null ? null : intent.getStringExtra(EXTRA_TEXT);
        if (title == null || text == null || title.isEmpty() || text.isEmpty()) {
            stopSelf();
            return START_NOT_STICKY;
        }
        NotificationManager manager = getSystemService(NotificationManager.class);
        if (manager != null) {
            manager.createNotificationChannel(new NotificationChannel(CHANNEL, title, NotificationManager.IMPORTANCE_LOW));
        }
        Notification notification = new Notification.Builder(this, CHANNEL)
                .setSmallIcon(R.drawable.ic_launcher_foreground)
                .setContentText(text)
                .setOngoing(true)
                .setLocalOnly(true)
                .setShowWhen(false)
                .setCategory(Notification.CATEGORY_SERVICE)
                .build();
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(NOTIFICATION, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SHORT_SERVICE);
            } else {
                startForeground(NOTIFICATION, notification);
            }
        } catch (RuntimeException refused) {
            RULE.end();
            stopSelf();
            return START_NOT_STICKY;
        }
        running = this;
        // An end (or the cap) that came before the system delivered this start: stop at once.
        if (!RULE.keep(SystemClock.uptimeMillis())) {
            stopNow();
        }
        return START_NOT_STICKY;
    }

    /** API 34: the system's short-service time-out; the service must stop now. */
    @Override
    public void onTimeout(int startId) {
        RULE.end();
        stopNow();
    }

    /** API 35+: the same for any time-limited type. */
    @Override
    public void onTimeout(int startId, int fgsType) {
        RULE.end();
        stopNow();
    }

    private void stopNow() {
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    @Override
    public void onDestroy() {
        if (running == this) {
            running = null;
        }
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
