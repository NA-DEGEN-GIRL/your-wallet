package dev.yw.lab.probe;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.graphics.Bitmap;
import android.graphics.PixelFormat;
import android.hardware.display.DisplayManager;
import android.hardware.display.VirtualDisplay;
import android.media.Image;
import android.media.ImageReader;
import android.media.projection.MediaProjection;
import android.media.projection.MediaProjectionManager;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.util.DisplayMetrics;
import android.util.Log;
import java.nio.ByteBuffer;

/**
 * The MediaProjection recorder (emulator only; 2026-12-04 A5-6): a foreground service that mirrors the screen into an
 * ImageReader while it runs; {@link Snap} {@code --es name N} saves the newest frame as N.png in the app's files folder and
 * logs how much of it is lit; {@code --ez stop true} ends the projection.
 */
public final class Recorder extends Service {
    static Recorder live;
    private MediaProjection projection;
    private VirtualDisplay display;
    private ImageReader reader;

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int id) {
        NotificationManager notes = getSystemService(NotificationManager.class);
        notes.createNotificationChannel(new NotificationChannel("lab", "Lab", NotificationManager.IMPORTANCE_LOW));
        Notification note = new Notification.Builder(this, "lab").setContentTitle("Lab recorder")
                .setSmallIcon(android.R.drawable.ic_media_play).build();
        startForeground(1, note, ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION);
        Intent data = intent.getParcelableExtra("data", Intent.class);
        MediaProjectionManager manager = getSystemService(MediaProjectionManager.class);
        projection = manager.getMediaProjection(intent.getIntExtra("code", 0), data);
        if (projection == null) {
            Log.i(Probe.TAG, "projection none");
            stopSelf();
            return START_NOT_STICKY;
        }
        Handler main = new Handler(Looper.getMainLooper());
        projection.registerCallback(new MediaProjection.Callback() {
            @Override
            public void onStop() {
                Log.i(Probe.TAG, "projection stopped");
            }
        }, main);
        DisplayMetrics metrics = getResources().getDisplayMetrics();
        reader = ImageReader.newInstance(metrics.widthPixels, metrics.heightPixels, PixelFormat.RGBA_8888, 2);
        display = projection.createVirtualDisplay("lab", metrics.widthPixels, metrics.heightPixels, metrics.densityDpi,
                DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR, reader.getSurface(), null, main);
        live = this;
        Log.i(Probe.TAG, "projection recording " + metrics.widthPixels + "x" + metrics.heightPixels);
        return START_NOT_STICKY;
    }

    void snap(String name) {
        Image image = reader == null ? null : reader.acquireLatestImage();
        if (image == null) {
            Log.i(Probe.TAG, "projection snap " + name + " no new frame");
            return;
        }
        try {
            Image.Plane plane = image.getPlanes()[0];
            ByteBuffer buffer = plane.getBuffer();
            int pixelStride = plane.getPixelStride();
            int rowStride = plane.getRowStride();
            Bitmap bitmap = Bitmap.createBitmap(rowStride / pixelStride, image.getHeight(), Bitmap.Config.ARGB_8888);
            bitmap.copyPixelsFromBuffer(buffer);
            Bitmap frame = Bitmap.createBitmap(bitmap, 0, 0, image.getWidth(), image.getHeight());
            Log.i(Probe.TAG, "projection snap " + name + " " + Probe.lit(frame) + " saved="
                    + Probe.save(frame, getExternalFilesDir(null), name));
        } finally {
            image.close();
        }
    }

    void end() {
        if (display != null) {
            display.release();
        }
        if (projection != null) {
            projection.stop();
        }
        live = null;
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
        Log.i(Probe.TAG, "projection ended");
    }
}
