package dev.yw.app;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.List;

/**
 * The log export (2026-12-11 A7-4, spec/15 §5.1): Rust names the log files in its frame {@code log_export}, oldest first
 * ({@code yw-android log_file::export_names}), and this copies them, as they are on disk, one after another into the
 * one document the person picked in the system's picker ({@code ACTION_CREATE_DOCUMENT}). The lines are what the log
 * file holds (spec/04 §8, D28: no secret, URL, host or path); nothing is added or read beyond them. Java copies only
 * after Rust's {@code log_export_write} (the wallet still unlocked and waiting). Platform-neutral (JVM tested).
 */
final class LogExport {
    /** The most bytes copied (the rotation keeps five files of 1 MiB; a little room for the last line). */
    static final long MAX_BYTES = 6L * 1024 * 1024;
    /** The longest file or suggested document name taken. */
    static final int MAX_NAME = 64;

    private LogExport() {}

    /** A plain file name: letters, digits, '.', '-', '_', 1–64 characters, no '..' (never a path). */
    static boolean plainName(String name) {
        if (name == null || name.isEmpty() || name.length() > MAX_NAME || name.contains("..")) {
            return false;
        }
        for (int at = 0; at < name.length(); at++) {
            char c = name.charAt(at);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.'
                    || c == '-' || c == '_';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    /** The frame's file names when every one is plain and there are at most 8, else null. */
    static List<String> files(Object frame) {
        List<?> listed = Json.list(frame, "files");
        if (listed.isEmpty() || listed.size() > 8) {
            return null;
        }
        List<String> names = new ArrayList<>();
        for (Object name : listed) {
            if (!(name instanceof String) || !plainName((String) name)) {
                return null;
            }
            names.add((String) name);
        }
        return names;
    }

    /**
     * Copies {@code names} in {@code folder} that exist, in order, into {@code out}, at most {@link #MAX_BYTES}; the bytes
     * copied. A missing file is skipped.
     */
    static long copy(File folder, List<String> names, OutputStream out) throws IOException {
        long total = 0;
        byte[] buffer = new byte[16 * 1024];
        for (String name : names) {
            File file = new File(folder, name);
            if (!plainName(name) || !file.isFile()) {
                continue;
            }
            try (InputStream in = new FileInputStream(file)) {
                int read;
                while (total < MAX_BYTES && (read = in.read(buffer, 0, (int) Math.min(buffer.length, MAX_BYTES - total))) > 0) {
                    out.write(buffer, 0, read);
                    total += read;
                }
            }
        }
        out.flush();
        return total;
    }

    /** The answer {@code {"t":"log_saved","r":"<word>"}} (picked, ok, fail, cancel). */
    static byte[] answer(String word) {
        return ("{\"t\":\"log_saved\",\"r\":\"" + word + "\"}").getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }
}
