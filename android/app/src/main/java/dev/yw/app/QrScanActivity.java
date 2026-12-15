package dev.yw.app;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.ImageFormat;
import android.hardware.camera2.CameraAccessException;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.media.Image;
import android.media.ImageReader;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Looper;
import android.util.Size;
import android.view.Gravity;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * The WalletConnect QR scanner (spec/15 §12.2 ④, §9.1, §3.2; 2026-12-11 A7-3, 주인 위임 결정(2026-11-26)): a camera
 * preview and nothing else. The pairing link a QR code holds carries the pairing {@code symKey}, so the window is a
 * secret window's kind: FLAG_SECURE before any content and on the preview surface ({@link SurfaceView#setSecure}), no
 * recents screenshot (API 33+), overlays hidden (API 31+), not exported, out of the recent apps, its own task affinity.
 * It asks for the CAMERA permission only here, when the person pressed {@code QR 스캔}.
 *
 * <p>Rust drives it (yw-android {@code qr_scan}): the window answers {@code q_ready} with FLAG_SECURE read back; Rust
 * then asks one frame at a time ({@code q_next} with a hand-over id), which the camera thread answers with the next
 * frame's Y plane ({@link QrFrame#copy}) through {@code Native.ioComplete}, zeroed right after, and {@code q_got} (no
 * pixel in it). Rust decodes; a pairing link closes the window ({@code q_close}) and only prefills the panel. The
 * person's {@code 취소} or Back, a refused permission, no camera or a camera error end it ({@code q_end}). Frames are
 * answered only while FLAG_SECURE reads back. The texts are Rust's (the intent's extras, fixed words).
 */
public final class QrScanActivity extends Activity {
    static final String EXTRA_SERIAL = "dev.yw.app.extra.SCAN_SERIAL";
    static final String EXTRA_TITLE = "dev.yw.app.extra.SCAN_TITLE";
    static final String EXTRA_HELP = "dev.yw.app.extra.SCAN_HELP";
    static final String EXTRA_CANCEL = "dev.yw.app.extra.SCAN_CANCEL";
    private static final int PERMISSION_REQUEST = 7;
    /** Instance numbers, counted up from 1 and never reused in the process. */
    private static final AtomicInteger NEXT_WIN = new AtomicInteger();

    private final Handler main = new Handler(Looper.getMainLooper());
    private final Runnable tick = this::tick;
    /** The frame id Rust asked for and Java has not answered (-1: none); the camera thread takes it. */
    private final AtomicLong asked = new AtomicLong(-1);
    private long serial = -1;
    private int win;
    private boolean readySent;
    // Read by the camera thread's frames too (2026-12-11 A7-3 review: volatile).
    private volatile boolean ended;
    private volatile boolean closedByRust;
    private FrameLayout root;
    private SurfaceView preview;
    private Size previewSize;
    private CameraCharacteristics previewCamera;
    private boolean surfaceReady;
    /** The camera open in flight or running, or null (main thread; 2026-12-11 A7-3 review, {@link Open}). */
    private Open open;

    @Override
    protected void onCreate(Bundle state) {
        // FLAG_SECURE before any content (spec/15 §9.1).
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);
        super.onCreate(null);
        Intent intent = getIntent();
        serial = intent == null ? -1 : intent.getLongExtra(EXTRA_SERIAL, -1);
        // A window the system restored (after a process kill) or one Rust did not ask for is not shown.
        if (state != null || serial < 0 || !Screen.scanAdmits(this, serial)) {
            serial = -1;
            finish();
            return;
        }
        win = NEXT_WIN.incrementAndGet();
        if (Build.VERSION.SDK_INT >= 33) {
            setRecentsScreenshotEnabled(false);
            getOnBackInvokedDispatcher().registerOnBackInvokedCallback(
                    android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT, () -> end("cancel"));
        }
        if (Build.VERSION.SDK_INT >= 31) {
            getWindow().setHideOverlayWindows(true);
        }
        // 2026-12-13 A7-15 (spec/15 §12.2 ④): no action bar, and the words kept clear of the system bars, as in the secret
        // windows. Before, the action bar (the app's name) and the status bar covered the title and all but the last line of
        // the help, seen on the sp37 emulator.
        if (getActionBar() != null) {
            getActionBar().hide();
        }
        root = new FrameLayout(this);
        // Camera2 transforms the surface buffer. The view needs its displayed aspect,
        // including after a fold or a rotation handled by this Activity.
        root.addOnLayoutChangeListener((v, l, t, r, b, oldL, oldT, oldR, oldB) -> fitPreview());
        root.setFitsSystemWindows(true);
        root.setBackgroundColor(Color.BLACK);
        preview = new SurfaceView(this);
        preview.setSecure(true);
        root.addView(preview, new FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT));
        LinearLayout words = new LinearLayout(this);
        words.setOrientation(LinearLayout.VERTICAL);
        words.setBackgroundColor(0xCC000000);
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        words.setPadding(pad, pad, pad, pad);
        TextView title = new TextView(this);
        title.setText(text(intent, EXTRA_TITLE));
        title.setTextColor(Color.WHITE);
        title.setTextSize(20);
        TextView help = new TextView(this);
        help.setText(text(intent, EXTRA_HELP));
        help.setTextColor(Color.WHITE);
        words.addView(title);
        words.addView(help);
        root.addView(words, new FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT, Gravity.TOP));
        Button cancel = new Button(this);
        cancel.setText(text(intent, EXTRA_CANCEL));
        cancel.setOnClickListener(view -> end("cancel"));
        FrameLayout.LayoutParams bottom = new FrameLayout.LayoutParams(FrameLayout.LayoutParams.WRAP_CONTENT,
                FrameLayout.LayoutParams.WRAP_CONTENT, Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL);
        bottom.bottomMargin = pad * 2;
        root.addView(cancel, bottom);
        root.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        root.setImportantForContentCapture(View.IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS);
        setContentView(root);
        preview.getHolder().addCallback(new SurfaceHolder.Callback() {
            @Override
            public void surfaceCreated(SurfaceHolder holder) {
                surfaceReady = true;
                openCamera();
            }

            @Override
            public void surfaceChanged(SurfaceHolder holder, int format, int width, int height) {}

            @Override
            public void surfaceDestroyed(SurfaceHolder holder) {
                surfaceReady = false;
                closeCamera();
            }
        });
        Screen.scanCreated(this);
    }

    private static String text(Intent intent, String key) {
        String value = intent.getStringExtra(key);
        return value == null ? "" : value;
    }

    /** Whether this window's FLAG_SECURE is set, read back now. */
    private boolean secure() {
        return (getWindow().getAttributes().flags & WindowManager.LayoutParams.FLAG_SECURE) != 0;
    }

    @Override
    public void onAttachedToWindow() {
        super.onAttachedToWindow();
        if (serial < 0 || readySent) {
            return;
        }
        readySent = true;
        boolean secure = secure();
        Screen.send(UiWire.scanReady(serial, win, secure));
        if (!secure) {
            finish();
        }
    }

    @Override
    protected void onStart() {
        super.onStart();
        Screen.started(this);
        main.postDelayed(tick, UiWire.TICK_MS);
        if (serial >= 0 && checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[] {Manifest.permission.CAMERA}, PERMISSION_REQUEST);
        } else {
            openCamera();
        }
    }

    @Override
    protected void onStop() {
        main.removeCallbacks(tick);
        closeCamera();
        Screen.stopped(this);
        super.onStop();
    }

    /** The main timer runs while the scanner covers the main screen (the scan's time, a frame asked again). */
    private void tick() {
        Screen.send(UiWire.tick());
        main.postDelayed(tick, UiWire.TICK_MS);
    }

    @Override
    public void onRequestPermissionsResult(int request, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(request, permissions, results);
        if (request != PERMISSION_REQUEST) {
            return;
        }
        if (results.length == 1 && results[0] == PackageManager.PERMISSION_GRANTED) {
            openCamera();
        } else {
            end("denied");
        }
    }

    @Override
    public void onBackPressed() {
        end("cancel");
    }

    /** Rust asked for the next frame under the hand-over id {@code id} (q_next). */
    void ask(long id) {
        if (id >= 0 && !closedByRust && !ended) {
            asked.set(id);
        }
    }

    /** Rust closed the scan (q_close): the window finishes and says nothing more. */
    void closeFromRust() {
        closedByRust = true;
        finish();
    }

    long serial() {
        return serial;
    }

    int win() {
        return win;
    }

    /** The scan ended here: {@code why} to Rust once, then the window finishes. */
    private void end(String why) {
        if (!ended && !closedByRust && serial >= 0) {
            ended = true;
            Screen.send(UiWire.scanEnd(serial, readySent ? win : 0, why));
        }
        finish();
    }

    private void openCamera() {
        if (!surfaceReady || open != null || ended || closedByRust || serial < 0
                || checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            return;
        }
        CameraManager manager = getSystemService(CameraManager.class);
        Open made = null;
        HandlerThread thread = null;
        ImageReader reader = null;
        try {
            String id = backCamera(manager);
            if (id == null) {
                end("no_camera");
                return;
            }
            CameraCharacteristics camera = manager.getCameraCharacteristics(id);
            StreamConfigurationMap map = camera.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
            Size[] sizes = map == null ? null : map.getOutputSizes(ImageFormat.YUV_420_888);
            Size[] previews = map == null ? null : map.getOutputSizes(SurfaceHolder.class);
            if (sizes == null || sizes.length == 0 || previews == null) {
                end("no_camera");
                return;
            }
            int[] widths = new int[sizes.length];
            int[] heights = new int[sizes.length];
            List<Size> supported = Arrays.asList(previews);
            for (int index = 0; index < sizes.length; index++) {
                if (supported.contains(sizes[index])) {
                    widths[index] = sizes[index].getWidth();
                    heights[index] = sizes[index].getHeight();
                }
            }
            int rotation = rotation(camera);
            int viewW = root.getWidth() - root.getPaddingLeft() - root.getPaddingRight();
            int viewH = root.getHeight() - root.getPaddingTop() - root.getPaddingBottom();
            int pick = QrFrame.pick(widths, heights, viewW, viewH, rotation);
            if (pick < 0) {
                end("no_camera");
                return;
            }
            Size size = sizes[pick];
            thread = new HandlerThread("yw-scan");
            thread.start();
            Handler handler = new Handler(thread.getLooper());
            reader = ImageReader.newInstance(size.getWidth(), size.getHeight(), ImageFormat.YUV_420_888, 2);
            reader.setOnImageAvailableListener(this::frame, handler);
            made = new Open(thread, handler, reader);
            open = made;
            previewSize = size;
            previewCamera = camera;
            fitPreview();
            preview.getHolder().setFixedSize(size.getWidth(), size.getHeight());
            Open mine = made;
            manager.openCamera(id, new CameraDevice.StateCallback() {
                @Override
                public void onOpened(CameraDevice opened) {
                    if (mine.opened(opened)) {
                        startSession(mine, opened, camera);
                    }
                }

                @Override
                public void onDisconnected(CameraDevice gone) {
                    if (mine.lost(gone)) {
                        main.post(() -> end("failed"));
                    }
                }

                @Override
                public void onError(CameraDevice failed, int error) {
                    if (mine.lost(failed)) {
                        main.post(() -> end("failed"));
                    }
                }
            }, handler);
        } catch (CameraAccessException | RuntimeException failed) {
            if (made != null) {
                // No answer comes for an open that threw: it is ended here, its thread with it.
                made.lost(null);
                if (open == made) {
                    open = null;
                }
                made.cancel();
            } else if (thread != null) {
                // 2026-12-15: creation failed before Open took ownership.
                try {
                    if (reader != null) {
                        reader.close();
                    }
                } finally {
                    thread.quitSafely();
                }
            }
            end("failed");
        }
    }

    /** The back camera, else the first one; null with none. */
    private static String backCamera(CameraManager manager) throws CameraAccessException {
        if (manager == null) {
            return null;
        }
        String[] ids = manager.getCameraIdList();
        for (String id : ids) {
            Integer facing = manager.getCameraCharacteristics(id).get(CameraCharacteristics.LENS_FACING);
            if (facing != null && facing == CameraCharacteristics.LENS_FACING_BACK) {
                return id;
            }
        }
        return ids.length > 0 ? ids[0] : null;
    }

    private void fitPreview() {
        if (previewSize == null || preview.getDisplay() == null) {
            return;
        }
        int[] fit = QrFrame.fit(previewSize.getWidth(), previewSize.getHeight(),
                root.getWidth() - root.getPaddingLeft() - root.getPaddingRight(),
                root.getHeight() - root.getPaddingTop() - root.getPaddingBottom(), rotation(previewCamera));
        FrameLayout.LayoutParams place = (FrameLayout.LayoutParams) preview.getLayoutParams();
        if (fit[0] != place.width || fit[1] != place.height) {
            preview.setLayoutParams(new FrameLayout.LayoutParams(fit[0], fit[1], Gravity.CENTER));
        }
    }

    private int rotation(CameraCharacteristics camera) {
        Integer sensor = camera.get(CameraCharacteristics.SENSOR_ORIENTATION);
        return ((sensor == null ? 0 : sensor) - preview.getDisplay().getRotation() * 90 + 360) % 360;
    }

    @SuppressWarnings("deprecation")
    private void startSession(Open mine, CameraDevice opened, CameraCharacteristics camera) {
        try {
            List<android.view.Surface> surfaces = Arrays.asList(preview.getHolder().getSurface(),
                    mine.reader.getSurface());
            opened.createCaptureSession(surfaces, new CameraCaptureSession.StateCallback() {
                @Override
                public void onConfigured(CameraCaptureSession configured) {
                    if (!mine.session(configured)) {
                        return;
                    }
                    try {
                        CaptureRequest.Builder request = opened.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
                        for (android.view.Surface surface : surfaces) {
                            request.addTarget(surface);
                        }
                        int[] modes = camera.get(CameraCharacteristics.CONTROL_AF_AVAILABLE_MODES);
                        if (modes != null) {
                            for (int mode : modes) {
                                if (mode == CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_VIDEO) {
                                    request.set(CaptureRequest.CONTROL_AF_MODE, mode);
                                    break;
                                }
                            }
                        }
                        if (Build.VERSION.SDK_INT >= 30) {
                            android.util.Range<Float> zoom = camera.get(CameraCharacteristics.CONTROL_ZOOM_RATIO_RANGE);
                            if (zoom != null && zoom.getUpper() >= 1.5f) {
                                request.set(CaptureRequest.CONTROL_ZOOM_RATIO, zoom.clamp(1.75f));
                            }
                        }
                        configured.setRepeatingRequest(request.build(), null, mine.handler);
                    } catch (CameraAccessException | RuntimeException failed) {
                        if (mine.live()) {
                            main.post(() -> end("failed"));
                        }
                    }
                }

                @Override
                public void onConfigureFailed(CameraCaptureSession failed) {
                    if (mine.live()) {
                        main.post(() -> end("failed"));
                    }
                }
            }, mine.handler);
        } catch (CameraAccessException | RuntimeException failed) {
            if (mine.live()) {
                main.post(() -> end("failed"));
            }
        }
    }

    /**
     * A camera frame (the camera thread): answers the frame id Rust asked for, if any, with its Y plane, zeroed right
     * after; every other frame is only closed. Never while FLAG_SECURE does not read back.
     */
    private void frame(ImageReader source) {
        Image image;
        try {
            image = source.acquireLatestImage();
        } catch (RuntimeException failed) {
            return;
        }
        if (image == null) {
            return;
        }
        byte[] body = null;
        try {
            long id = asked.get();
            if (id < 0 || closedByRust || ended || !secure() || !asked.compareAndSet(id, -1)) {
                return;
            }
            Image.Plane luma = image.getPlanes()[0];
            body = QrFrame.copy(luma.getBuffer(), image.getWidth(), image.getHeight(), luma.getRowStride(),
                    luma.getPixelStride());
            try {
                Native.ioComplete(id, body == null ? IoFrame.OTHER : IoFrame.OK, body);
            } finally {
                ClipText.wipe(body);
            }
            Screen.send(UiWire.scanGot(win, id));
        } catch (RuntimeException failed) {
            ClipText.wipe(body);
        } finally {
            image.close();
        }
    }

    /** Ends the camera open, if any (main thread): what it holds is closed now, a device still to open when it opens. */
    private void closeCamera() {
        previewSize = null;
        previewCamera = null;
        Open closing = open;
        open = null;
        if (closing != null) {
            closing.cancel();
        }
    }

    /**
     * One camera open (2026-12-11 A7-3 review, {@link QrFrame.OpenState}): its thread, reader, device and session, under
     * its own lock (the main thread ends it, the camera thread's callbacks answer it). Before, the scanner's fields held
     * only the device, which an end during the open's flight lost.
     */
    private static final class Open {
        final QrFrame.OpenState state = new QrFrame.OpenState();
        final HandlerThread thread;
        final Handler handler;
        final ImageReader reader;
        private CameraDevice device;
        private CameraCaptureSession session;

        Open(HandlerThread thread, Handler handler, ImageReader reader) {
            this.thread = thread;
            this.handler = handler;
            this.reader = reader;
        }

        /** The device opened: true to start the session; false when the open was ended first (the device closed). */
        synchronized boolean opened(CameraDevice opened) {
            if (!state.opened()) {
                opened.close();
                endThread();
                return false;
            }
            device = opened;
            return true;
        }

        /** The device failed or went (closed here): true when the scanner still wants it (the scan ends). */
        synchronized boolean lost(CameraDevice gone) {
            boolean live = state.live();
            state.failed();
            if (gone != null) {
                gone.close();
            }
            if (device == gone) {
                device = null;
            }
            endThread();
            return live;
        }

        /** The session is configured: kept, or closed when the open was ended first. */
        synchronized boolean session(CameraCaptureSession configured) {
            if (!state.live()) {
                configured.close();
                return false;
            }
            session = configured;
            return true;
        }

        synchronized boolean live() {
            return state.live();
        }

        /** The scanner ends this open: the session, the device and the reader close now. */
        synchronized void cancel() {
            boolean closeDevice = state.cancel();
            CameraCaptureSession closing = session;
            session = null;
            if (closing != null) {
                try {
                    closing.close();
                } catch (RuntimeException ignored) {
                    // Closing anyway.
                }
            }
            CameraDevice opened = device;
            device = null;
            if (closeDevice && opened != null) {
                opened.close();
            }
            reader.close();
            endThread();
        }

        /** The thread ends once the open is ended and no answer is still to come. */
        private void endThread() {
            if (state.threadDone()) {
                thread.quitSafely();
            }
        }
    }

    @Override
    protected void onDestroy() {
        closeCamera();
        Screen.scanDestroyed(this);
        if (!closedByRust && !ended && serial >= 0) {
            ended = true;
            Screen.send(UiWire.scanEnd(serial, readySent ? win : 0, "gone"));
        }
        super.onDestroy();
    }
}
