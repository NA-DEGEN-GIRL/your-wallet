package dev.yw.lab.probe;

import android.app.assist.AssistStructure;
import android.graphics.Bitmap;
import android.graphics.Color;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;

/** The probes' shared helpers (emulator only; 2026-12-04 A5-6): structure walks and pixel counts, logged as YwLab. */
final class Probe {
    static final String TAG = "YwLab";

    private Probe() {}

    /** Every window of {@code structure}: its title, node count and the texts, hints and descriptions it holds. */
    static String structure(AssistStructure structure) {
        if (structure == null) {
            return "structure=null";
        }
        StringBuilder out = new StringBuilder("windows=" + structure.getWindowNodeCount());
        for (int at = 0; at < structure.getWindowNodeCount(); at++) {
            AssistStructure.WindowNode window = structure.getWindowNodeAt(at);
            int[] count = new int[1];
            StringBuilder texts = new StringBuilder();
            walk(window.getRootViewNode(), count, texts);
            out.append(" | window ").append(at).append(" title=").append(window.getTitle()).append(" nodes=")
                    .append(count[0]).append(" texts=[").append(texts).append(']');
        }
        return out.toString();
    }

    private static void walk(AssistStructure.ViewNode node, int[] count, StringBuilder texts) {
        if (node == null || count[0] > 800) {
            return;
        }
        count[0]++;
        CharSequence text = node.getText();
        CharSequence description = node.getContentDescription();
        String hint = node.getHint();
        CharSequence value = node.getAutofillValue() != null && node.getAutofillValue().isText()
                ? node.getAutofillValue().getTextValue() : null;
        if ((text != null || description != null || hint != null || value != null) && texts.length() < 3000) {
            texts.append(node.getClassName()).append(':').append(text).append('/').append(description).append('/')
                    .append(hint).append('/').append(value).append("; ");
        }
        for (int at = 0; at < node.getChildCount(); at++) {
            walk(node.getChildAt(at), count, texts);
        }
    }

    /** "lit L of N" for every 16th pixel of {@code bitmap} (lit: R+G+B over 30), or "null". */
    static String lit(Bitmap bitmap) {
        if (bitmap == null) {
            return "bitmap=null";
        }
        int lit = 0;
        int all = 0;
        for (int y = 0; y < bitmap.getHeight(); y += 16) {
            for (int x = 0; x < bitmap.getWidth(); x += 16) {
                int pixel = bitmap.getPixel(x, y);
                all++;
                if (Color.red(pixel) + Color.green(pixel) + Color.blue(pixel) > 30) {
                    lit++;
                }
            }
        }
        return bitmap.getWidth() + "x" + bitmap.getHeight() + " lit " + lit + " of " + all;
    }

    /** Saves {@code bitmap} as {@code dir/name.png}; the path or the failure. */
    static String save(Bitmap bitmap, File dir, String name) {
        if (bitmap == null || dir == null) {
            return "not saved";
        }
        File file = new File(dir, name + ".png");
        try (FileOutputStream out = new FileOutputStream(file)) {
            bitmap.compress(Bitmap.CompressFormat.PNG, 100, out);
            return file.getPath();
        } catch (IOException failed) {
            return "save failed " + failed.getClass().getSimpleName();
        }
    }
}
