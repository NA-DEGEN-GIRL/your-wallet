package dev.yw.app;

import java.io.File;
import java.io.IOException;

/**
 * The in-app browser's waiting site-data wipe as a file (2026-12-06 A4-8b review, spec/15 §7.3, §18 107 (4)): the
 * main process makes it when Rust's wipe count grows, before the CONFIG with {@link RelayFrame#FLAG_WIPE} goes, and
 * {@code :browser} wipes at every CONFIG it takes while the file is there and removes it only after the wipe ran. So
 * a wipe asked while {@code :browser} is closed still runs after the main process died, and one whose CONFIG was
 * delivered to a {@code :browser} that died or refused it runs at that browser's next CONFIG — always before a tab
 * (no tab is made before the first CONFIG). The file is empty and lives in its own folder {@link #FOLDER}
 * ({@code Context.getDir}), apart from the wallet's files (§5.1) and WebView's data folder. Platform-neutral (JVM
 * tested): a folder is passed in.
 */
final class WipeMarker {
    /** The folder name for {@code Context.getDir} ({@code app_browser_state}). */
    static final String FOLDER = "browser_state";
    static final String NAME = "wipe.pending";

    private WipeMarker() {}

    /** Marks a wipe as waiting; false when the file could not be made (the CONFIG flag still goes). */
    static boolean set(File folder) {
        File marker = new File(folder, NAME);
        try {
            return marker.createNewFile() || marker.exists();
        } catch (IOException | SecurityException failed) {
            return false;
        }
    }

    /** Whether a wipe waits; anything by that name counts (the safer side: one wipe too many). */
    static boolean pending(File folder) {
        try {
            return new File(folder, NAME).exists();
        } catch (SecurityException failed) {
            return true;
        }
    }

    /** After a wipe ran: the mark goes; false when it is still there (then the next CONFIG wipes again). */
    static boolean clear(File folder) {
        File marker = new File(folder, NAME);
        try {
            return marker.delete() || !marker.exists();
        } catch (SecurityException failed) {
            return false;
        }
    }
}
