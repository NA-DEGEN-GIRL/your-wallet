package dev.yw.app;

import java.nio.ByteBuffer;

/**
 * The QR scanner's frame as Rust takes it (spec/15 §12.2 ④, §3.2; 2026-12-11 A7-3, 주인 위임 결정(2026-11-26)), pure so
 * the JVM tests reach it: the Y plane of a Camera2 {@code YUV_420_888} image copied row by row by its {@code rowStride}
 * (and {@code pixelStride}) into width (u16 LE) ‖ height (u16 LE) ‖ {@code width × height} luma bytes, which
 * {@code Native.ioComplete} hands to the frame id Rust asked for ({@code q_next}); the caller zeroes it right after. The
 * camera's own buffers belong to the system (they are reused and never wiped by the app: the residual of spec/15
 * §2.4). Also the frame size the scanner asks the camera for ({@link #pick}).
 */
final class QrFrame {
    /** The smallest and largest frame side and the most pixels Rust takes (yw-android {@code qr_scan}). */
    static final int SIDE_MIN = 64;
    static final int SIDE_MAX = 1_920;
    static final int PIXELS_MAX = 1_920 * 1_080;
    /** Prefer HD to Full HD, then use an in-bounds fallback. */
    static final int HD = 1_280 * 720;

    private QrFrame() {}

    /** 2026-12-16 (§12.2): video first, then picture. Leave the template alone if neither is advertised. */
    static int continuousFocus(int[] modes, int video, int picture) {
        int fallback = -1;
        if (modes != null) {
            for (int mode : modes) {
                if (mode == video) {
                    return video;
                }
                if (mode == picture) {
                    fallback = picture;
                }
            }
        }
        return fallback;
    }

    /**
     * One camera open's life (2026-12-11 A7-3 review), pure so the JVM tests reach it: {@code CameraManager.openCamera}
     * answers later, on the open's own thread, so the scanner may end the open before its device exists. The open is
     * then cancelled: a device that opens after it is closed at once, and the open's thread ends only when no answer is
     * still to come (else the late {@code onOpened} would reach a dead thread and the device would stay open — the
     * camera busy and its indicator on — until the garbage collector). Before, the scanner kept only the device, so an
     * end while the open was in flight quit the thread and lost it. The open's thread only.
     */
    static final class OpenState {
        private boolean pending = true;
        private boolean cancelled;
        private boolean holding;

        /** The device opened: true to keep it (start the session), false to close it at once (cancelled). */
        boolean opened() {
            pending = false;
            holding = !cancelled;
            return holding;
        }

        /** The open failed or its device went (error, disconnected; the caller closes it). */
        void failed() {
            pending = false;
            holding = false;
        }

        /** The scanner ends this open: true when a held device is to be closed now. */
        boolean cancel() {
            cancelled = true;
            boolean close = holding;
            holding = false;
            return close;
        }

        /** Whether the open's thread may end now: cancelled and no answer still to come. */
        boolean threadDone() {
            return cancelled && !pending;
        }

        /** Whether the scanner still wants this open (its callbacks act only then). */
        boolean live() {
            return !cancelled;
        }
    }

    /** 2026-12-16 (§12.2): the previous pixel-only choice ignored the rotated preview. */
    static int pick(int[] widths, int[] heights, int viewW, int viewH, int rotation) {
        if (viewW <= 0 || viewH <= 0) {
            return -1;
        }
        boolean swap = rotation % 180 != 0;
        int best = -1;
        double bestScore = Double.POSITIVE_INFINITY;
        for (int i = 0; i < Math.min(widths.length, heights.length); i++) {
            int w = widths[i];
            int h = heights[i];
            long pixels = (long) w * h;
            if (w < SIDE_MIN || h < SIDE_MIN || w > SIDE_MAX || h > SIDE_MAX || pixels > PIXELS_MAX) {
                continue;
            }
            double x = (double) (swap ? h : w) * viewH;
            double y = (double) (swap ? w : h) * viewW;
            // Fraction of the view left empty. Break ties toward 720p to limit frame cost.
            double score = 1 - Math.min(x, y) / Math.max(x, y) + (pixels < HD ? 1 : 0);
            if (score < bestScore || (score == bestScore
                    && Math.abs(pixels - HD) < Math.abs((long) widths[best] * heights[best] - HD))) {
                best = i;
                bestScore = score;
            }
        }
        return best;
    }

    /** Fit the sensor image inside the available preview, without cropping. */
    static int[] fit(int w, int h, int viewW, int viewH, int rotation) {
        int width = rotation % 180 == 0 ? w : h;
        int height = rotation % 180 == 0 ? h : w;
        double scale = Math.min((double) viewW / width, (double) viewH / height);
        return new int[] {Math.max(1, (int) Math.round(width * scale)),
                Math.max(1, (int) Math.round(height * scale))};
    }

    /**
     * The frame of a Y plane: {@code width × height} luma read from {@code plane} at {@code rowStride} bytes a row and
     * {@code pixelStride} bytes a pixel, after its 4-byte size; null when a size is out of bounds or the plane is too
     * short. The plane's position is not kept.
     */
    static byte[] copy(ByteBuffer plane, int width, int height, int rowStride, int pixelStride) {
        if (width < SIDE_MIN || height < SIDE_MIN || width > SIDE_MAX || height > SIDE_MAX
                || (long) width * height > PIXELS_MAX || pixelStride < 1 || plane == null
                || rowStride < (long) (width - 1) * pixelStride + 1) {
            return null;
        }
        long last = (long) (height - 1) * rowStride + (long) (width - 1) * pixelStride;
        if (last >= plane.limit()) {
            return null;
        }
        byte[] out = new byte[4 + width * height];
        out[0] = (byte) width;
        out[1] = (byte) (width >>> 8);
        out[2] = (byte) height;
        out[3] = (byte) (height >>> 8);
        ByteBuffer view = plane.duplicate();
        for (int row = 0; row < height; row++) {
            int at = row * rowStride;
            if (pixelStride == 1) {
                view.position(at);
                view.get(out, 4 + row * width, width);
            } else {
                for (int x = 0; x < width; x++) {
                    out[4 + row * width + x] = view.get(at + x * pixelStride);
                }
            }
        }
        return out;
    }
}
