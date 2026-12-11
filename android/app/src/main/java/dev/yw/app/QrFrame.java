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
    /** The preferred frame: the largest of at most this many pixels (1280 × 720), at least {@link #GOOD_MIN}. */
    static final int PREFERRED_MAX = 1_280 * 720;
    static final int GOOD_MIN = 640 * 480;

    private QrFrame() {}

    /**
     * The index of the size to ask for among {@code widths}/{@code heights} (the camera's {@code YUV_420_888} sizes):
     * the largest within {@link #PREFERRED_MAX} pixels and both sides in bounds; with none of at least {@link #GOOD_MIN}
     * pixels there, the smallest in bounds above it; -1 when no size is in bounds.
     */
    static int pick(int[] widths, int[] heights) {
        int best = -1;
        long bestPixels = -1;
        int above = -1;
        long abovePixels = Long.MAX_VALUE;
        for (int index = 0; index < Math.min(widths.length, heights.length); index++) {
            int w = widths[index];
            int h = heights[index];
            if (w < SIDE_MIN || h < SIDE_MIN || w > SIDE_MAX || h > SIDE_MAX || (long) w * h > PIXELS_MAX) {
                continue;
            }
            long pixels = (long) w * h;
            if (pixels <= PREFERRED_MAX && pixels > bestPixels) {
                best = index;
                bestPixels = pixels;
            }
            if (pixels > PREFERRED_MAX && pixels < abovePixels) {
                above = index;
                abovePixels = pixels;
            }
        }
        if (best >= 0 && (bestPixels >= GOOD_MIN || above < 0)) {
            return best;
        }
        return above >= 0 ? above : best;
    }

    /**
     * The frame of a Y plane: {@code width × height} luma read from {@code plane} at {@code rowStride} bytes a row and
     * {@code pixelStride} bytes a pixel, after its 4-byte size; null when a size is out of bounds or the plane is too
     * short. The plane's position is not kept.
     */
    static byte[] copy(ByteBuffer plane, int width, int height, int rowStride, int pixelStride) {
        if (width < SIDE_MIN || height < SIDE_MIN || width > SIDE_MAX || height > SIDE_MAX
                || (long) width * height > PIXELS_MAX || pixelStride < 1 || rowStride < (width - 1) * pixelStride + 1) {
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
