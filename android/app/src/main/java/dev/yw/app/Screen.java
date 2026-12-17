package dev.yw.app;

import android.app.Activity;
import android.app.ActivityManager;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The screen's process state on the main thread (spec/15 §3.2; 2026-11-25 A2-6): the model Rust handed out last, the
 * Activity that draws it, the one-shot timers Rust asked for and the copies. The I/O thread hands each UI frame here
 * ({@link #post}); everything else runs on the main thread. Rust never calls Java: what Rust wants done arrives as a
 * frame, and Java's answers go back as inputs through {@link Native#call}.
 *
 * <p>2026-11-25 A2-7: and the secret windows (spec/15 §9.1): {@code s_open} starts a {@link SecretActivity} for a
 * secret session from the Activity in front (or, with none in front, as soon as one starts), {@code s_close} closes
 * the window of that session (and one still starting for it closes itself at once), {@code s_model} goes to the
 * secret window that draws now, which draws it only when it is its own.
 *
 * <p>2026-11-25 A2-7 review: the secret windows are kept in {@link SecretWindows}, every live one: {@code s_close}
 * closes every window of its session, {@code s_close_win} one window, {@code s_keep} (Rust's resync) every window not
 * named, a model goes to the window it names, and a session whose window exists or is starting is not started again.
 * The lifetime events go by the app's started-Activity count (spec/15 §5.4): {@code life front} when the first Activity
 * starts, {@code life back} when the last one stops; a secret window covering the main one is not the background.
 * Before, Screen kept only the last secret window made, and MainActivity sent the events on its own onStart/onStop.
 *
 * <p>2026-11-25 A2-8 (spec/15 §5.4): the frames {@code events} (the workers' doorbell: answered with the events
 * input), {@code wake} (a one-shot timer for the background lock, answered with the wake input when it fires; it runs
 * while the process is not frozen) and {@code shown} ({@link FrontGate}: the main screen's content is hidden from
 * {@code life back} until Rust's {@code shown} of the next {@code front}, so nothing drawn before the time-away check is
 * seen).
 *
 * <p>2026-11-27 A3-3 (spec/15 §9.2): the {@code cred_dots} frames of the model drawn now are kept with it and applied
 * again when an Activity attaches: they come while the credential window covers the main Activity (which does not draw
 * then), and the main Activity draws the kept model again when it comes back.
 *
 * <p>2026-11-28 A3-10 (spec/15 §8.4): the approval windows ({@link ApprovalActivity}), kept by the same rules as the
 * secret windows in a second {@link SecretWindows}: {@code a_open} starts one from the Activity in front (or as soon as
 * one starts), {@code a_close} closes every window of its approval window, {@code a_close_win} one instance,
 * {@code a_keep} every window not named, and {@code a_chars}, {@code a_model}, {@code a_bar} go to the instance they
 * name.
 *
 * <p>2026-11-28 A3-10 review (spec/15 §8.4, §5.4): a window is never started from an Activity that is finishing
 * ({@link StartFrom}; Rust's close of one window and open of the next come as two frames in a row, and an Activity
 * started from a finishing one goes into a new task the launcher does not bring back): the open waits for the next
 * {@code onStart}. An {@code a_open} is authoritative ({@link SecretWindows#reopen}: Rust asks again under the same
 * {@code ShownId} after a held ready, §18 76). And the approval windows follow the main screen's gate: from
 * {@code life back} until Rust's {@code shown} of the next {@code front} they draw only their background
 * ({@link ApprovalActivity#setScreenShown}), so the request drawn before leaving is not seen before the time-away
 * check.
 *
 * <p>2026-12-05 A4-6 (spec/15 §5.4, §7.4): the started count is {@link StartedCount}, the main process's Activities and
 * {@code :browser}'s count from the relay link ({@link #browserCount}; 0 when the link died): the app is in the
 * background only when neither has a started Activity. Before, {@link SecretWindows} counted the main process's only.
 *
 * <p>2026-12-05 A4-7 (spec/15 §7.4, §7.5, §18 99 (2)): a secret or approval window that a page's request asked for while
 * only {@code :browser} is in front (no started Activity of the main process to start it from) is started from the
 * application context in a task of its own ({@code FLAG_ACTIVITY_NEW_TASK}; the window's own {@code taskAffinity}), which
 * Android allows while the app has a visible window ({@code BAL_ALLOW_VISIBLE_WINDOW}, the A4-1 spike); when it finishes,
 * the tab is in front again. A start Android blocks returns without an error, so a window is open only on its ready
 * (§8.4). And a window waiting for a starter is started when {@code :browser}'s count goes above 0. Before, such a window
 * waited for the main process's next {@code onStart}. Such a window is in its own task, which the launcher does not bring
 * back (it brings the app's task, the tab on top): when the app comes to the front again ({@code life front}), every live
 * secret and approval window's task is moved to the front ({@link #bringBack}; {@code ActivityManager.AppTask}, the app's
 * own tasks, no permission), so Home and the launcher icon bring back the window and, after it, the screen that asked.
 *
 * <p>2026-12-05 A4-7 review (spec/15 §5.4, §18 105 (2)): while only {@code :browser} is in front no Activity of this
 * process sends the main timer's tick, so this class sends it ({@link #browserTick}, every {@link UiWire#TICK_MS}): the
 * idle lock, the page requests' deadlines and an asked window's wait run while the user browses. Before, they waited for
 * the next Activity of the main process (an idle lock then closed the approval window it had just opened).
 *
 * <p>2026-12-05 A4-8 (spec/15 §7.1-§7.4): the frame {@code b_config} (Rust's localhost toggle, compatibility modes and
 * the browser's texts, sent again on a change and after a resync) goes to {@link WalletService#config} as the CONFIG
 * for {@code :browser}, and its {@code OPEN} text labels the main screen's browser button.
 *
 * <p>2026-12-09 android-a6 phase review (spec/15 §10 'A6 단계 검토의 몫'): the frame {@code card_wait} (Rust: a one-tap
 * YubiKey job waits for the card). While it is on and only {@code :browser} is in front, the main screen is raised once
 * ({@link CardRaise}, {@link #raiseMain}), so a wallet Activity is in front for the card ({@link CardFront}: NFC reader
 * mode, the USB permission window) and the person sees the hold notice and {@code YubiKey 기다림 취소}; when it ends the
 * tab comes back. Before, a card wait asked from the in-app browser ran with the tab in front and could not read a tap.
 */
final class Screen {
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static final Map<String, Runnable> TIMERS = new HashMap<>();
    /** The secret windows (2026-11-25 A2-7 review; the started count was here too until 2026-12-05 A4-6, {@link #COUNT}). */
    private static final SecretWindows<SecretActivity> WINDOWS = new SecretWindows<>();
    /** The approval windows, by the same rules (2026-11-28 A3-10). */
    private static final SecretWindows<ApprovalActivity> APPROVALS = new SecretWindows<>();
    /** The main screen's background gate (2026-11-25 A2-8). */
    private static final FrontGate GATE = new FrontGate();
    /** The app's started Activities, the main process's and {@code :browser}'s (2026-12-05 A4-6, spec/15 §5.4). */
    private static final StartedCount COUNT = new StartedCount();
    /** The background wake (2026-11-25 A2-8). */
    private static final Runnable WAKE = () -> send(UiWire.wake());
    /** The main timer's tick while only {@code :browser} is in front (2026-12-05 A4-7 review). */
    private static final Runnable BROWSER_TICK = Screen::browserTickFired;
    private static boolean browserTicking;
    private static Context app;
    private static Object model;
    /** The main screen's browser button label of Rust's last {@code b_config} (2026-12-05 A4-8), or null. */
    private static String browserLabel;
    /** The last site-data wipe count sent to {@code :browser} (2026-12-06 A4-8b; main thread). */
    private static long wipesSent;
    /** The dot counts of {@link #model}'s credential edits by slot (2026-11-27 A3-3). */
    private static final Map<Long, Object> DOTS = new HashMap<>();
    private static MainActivity shown;
    /**
     * The started Activity that can start a secret or approval window (2026-11-25 A2-7; 2026-11-28 A3-10 review: not a
     * finishing one, {@link StartFrom}).
     */
    private static final StartFrom<Activity> TOP = new StartFrom<>();
    /** The main screen in front for a YubiKey wait asked from the in-app browser (2026-12-09 android-a6 phase review). */
    private static final CardRaise CARD = new CardRaise();

    static boolean cardWaiting() {
        return CARD.waiting();
    }
    /**
     * The pairing link another app or {@code :browser} handed over, until Rust reads it (2026-12-11 A7-3, spec/15
     * §12.2; {@link PairLink}).
     */
    private static final PairLink.Inbox PAIRS = new PairLink.Inbox();
    /** The main screen's scroll memory (2026-12-11 A7-4, spec/04 §1.7; main thread). */
    static final ScrollMemory SCROLLS = new ScrollMemory();
    /** The log files of the export Rust asked for, until the pick comes back (2026-12-11 A7-4, spec/15 §5.1), or null. */
    private static List<String> exportFiles;
    /** The document the person picked for the export, until Rust lets the write go, or null. */
    private static android.net.Uri exportPlace;
    /** Wipes a link Rust has not read in time. */
    private static final Runnable PAIRS_WIPE = PAIRS::wipe;
    /** The QR scanner that is open (2026-12-11 A7-3, spec/15 §12.2 ④), or null; main thread. */
    private static QrScanActivity scanner;
    /** The scan Rust asked for and no window of it started yet (-1: none), with its texts. */
    private static long scanAsked = -1;
    private static Object scanTexts;
    /** When another app's pairing link was last taken (uptime ms, -1: never; 2026-12-11 A7-3 review). */
    private static long lastAppLink = -1;

    private Screen() {}

    /** Keeps the application context (the clipboard). */
    static void init(Context context) {
        app = context.getApplicationContext();
    }

    /** A frame from {@link Native#next} (any thread): a UI frame goes to the main thread, anything else is dropped. */
    static void post(byte[] bytes) {
        Object frame = UiWire.frame(bytes);
        if (frame != null) {
            MAIN.post(() -> apply(frame));
        }
    }

    /** Sends one input to Rust (main thread). */
    static void send(byte[] input) {
        if (input != null && App.loaded()) {
            Native.call(input);
        }
    }

    /**
     * An Activity of the app started (2026-11-25 A2-7): a secret window waiting for one is started from it. The first
     * started Activity sends {@code life front} (2026-11-25 A2-7 review, spec/15 §5.4).
     */
    static void started(Activity activity) {
        TOP.started(activity);
        place(COUNT.mainStarted());
        long serial = WINDOWS.takePending();
        if (serial >= 0) {
            launch(serial);
        }
        long approval = APPROVALS.takePending();
        if (approval >= 0) {
            launchApproval(approval);
        }
        // 2026-12-11 A7-3: a QR scanner Rust asked for while no Activity was in front.
        launchScan();
        browserTick();
    }

    /**
     * An Activity of the app stopped; when none is started any more the app is in the background: {@code life back}
     * (2026-11-25 A2-7 review: a secret window covering the main Activity is not; before, MainActivity's onStop sent it).
     */
    static void stopped(Activity activity) {
        TOP.gone(activity);
        place(COUNT.mainStopped());
        browserTick();
        // 2026-12-09 android-a6 phase review: the closing W11 stopped and only :browser is in front.
        card(CARD.placed(COUNT.browserOnly(), UsbCcid.asking()));
    }

    /**
     * {@code :browser}'s started count (2026-12-05 A4-6, spec/15 §5.4): an absolute number from the relay link, 0 when
     * the link died. Main thread ({@link WalletService}). Browsing keeps the app in the front, never resets the idle
     * clock: no input is sent.
     */
    static void browserCount(int count) {
        place(COUNT.browser(count));
        // 2026-12-05 A4-7: a window waiting for a starter, now that :browser is in front.
        if (count > 0) {
            long serial = WINDOWS.takePending();
            if (serial >= 0) {
                launch(serial);
            }
            long approval = APPROVALS.takePending();
            if (approval >= 0) {
                launchApproval(approval);
            }
        }
        browserTick();
        // 2026-12-09 android-a6 phase review: the tab came back in front of a closing W11.
        card(CARD.placed(COUNT.browserOnly(), UsbCcid.asking()));
    }

    /**
     * What {@link CardRaise} decided (2026-12-09 android-a6 phase review, class doc): raise the main screen, or bring
     * the tab back from the main screen in front ({@link #openBrowser} starts nothing from any other Activity).
     */
    private static void card(int action) {
        if (action == CardRaise.RAISE) {
            raiseMain();
        } else if (action == CardRaise.RETURN) {
            openBrowser(null);
        }
    }

    /**
     * Brings the main screen in front of the in-app browser's tab (2026-12-09 android-a6 phase review): from the
     * application context while only {@code :browser} is in front, which Android allows while the app has a visible
     * window (as A4-7's windows, {@code BAL_ALLOW_VISIBLE_WINDOW}); {@code FLAG_ACTIVITY_REORDER_TO_FRONT} moves the
     * main screen of the app's task above the tab (no second main screen). Any failure leaves the tab in front (the
     * wait then ends by its bound or the person's stop, as before).
     */
    private static void raiseMain() {
        if (app == null) {
            return;
        }
        try {
            app.startActivity(new Intent(app, MainActivity.class)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_REORDER_TO_FRONT));
        } catch (RuntimeException ignored) {
            // The tab stays in front (doc).
        }
    }

    /** Whether a secret or approval window is live, starting or waiting to start (2026-12-09 android-a6 phase review). */
    private static boolean windowsBusy() {
        return WINDOWS.busy() || APPROVALS.busy();
    }

    /**
     * Starts or stops the main timer's tick of this class (2026-12-05 A4-7 review, class doc): it runs exactly while
     * {@link StartedCount#browserOnly}; an Activity of the main process that starts sends its own.
     */
    private static void browserTick() {
        boolean wanted = COUNT.browserOnly();
        if (wanted && !browserTicking) {
            browserTicking = true;
            MAIN.postDelayed(BROWSER_TICK, UiWire.TICK_MS);
        } else if (!wanted && browserTicking) {
            browserTicking = false;
            MAIN.removeCallbacks(BROWSER_TICK);
        }
    }

    private static void browserTickFired() {
        if (!COUNT.browserOnly()) {
            browserTicking = false;
            return;
        }
        send(UiWire.tick());
        MAIN.postDelayed(BROWSER_TICK, UiWire.TICK_MS);
    }

    /**
     * The Activity to start a window from (2026-11-28 A3-10 review: never a finishing one), or, with none of the main
     * process started but {@code :browser}'s count above 0, the application context (2026-12-05 A4-7, class doc); null
     * when the app is not in front (the open waits).
     */
    private static Context starter() {
        Activity from = TOP.from(Activity::isFinishing);
        if (from != null) {
            return from;
        }
        return COUNT.browserCount() > 0 ? app : null;
    }

    /**
     * Moves the task of every live approval window, then of every live secret window, to the front (2026-12-05 A4-7, class
     * doc): a window started from the application context is in a task of its own that the launcher does not bring back.
     * A window in the app's task is moved with it (no change). Nothing is started: a window that is gone stays gone, and a
     * window Rust closed is finishing and is not moved. Any failure leaves the window where it is (its request then ends
     * by its own deadline, as before).
     */
    private static void bringBack() {
        if (app == null) {
            return;
        }
        try {
            ActivityManager manager = app.getSystemService(ActivityManager.class);
            if (manager == null) {
                return;
            }
            List<Activity> windows = new ArrayList<>(APPROVALS.liveWindows());
            windows.addAll(WINDOWS.liveWindows());
            for (Activity window : windows) {
                if (window.isFinishing()) {
                    continue;
                }
                int task = window.getTaskId();
                for (ActivityManager.AppTask appTask : manager.getAppTasks()) {
                    if (appTask.getTaskInfo().taskId == task) {
                        appTask.moveToFront();
                    }
                }
            }
        } catch (RuntimeException ignored) {
            // The window stays where it is (doc).
        }
    }

    /**
     * Starts the in-app browser from the main screen (2026-12-07 A4-11): {@code url} (null: none) in a new tab.
     * {@code FLAG_ACTIVITY_REORDER_TO_FRONT} as the button did before (2026-12-06 A4-9 review, spec/15 §18 108 (4)): a
     * browser already in this task is brought back and takes the address in {@code onNewIntent}. Only from a main screen
     * that is started and not finishing; otherwise nothing opens (the person presses again).
     */
    /**
     * The picker of the log export ended (2026-12-11 A7-4): {@code place} is the document picked, null when it was closed
     * with none. A pick no export waits for (the process was started again meanwhile, or Rust let the export go) is
     * removed and answered {@code cancel}, which Rust drops when it waits for none (2026-12-11 A7-4 review: before, no
     * answer, and Rust could stay waiting for one).
     */
    static void logPicked(android.net.Uri place) {
        if (exportFiles == null) {
            removeDocument(place);
            send(LogExport.answer("cancel"));
            return;
        }
        if (place == null) {
            exportFiles = null;
            send(LogExport.answer("cancel"));
            return;
        }
        exportPlace = place;
        send(LogExport.answer("picked"));
    }

    /** Copies the log files into the picked document off the main thread, then answers on it. */
    private static void writeLog() {
        List<String> files = exportFiles;
        android.net.Uri place = exportPlace;
        exportFiles = null;
        exportPlace = null;
        if (files == null || place == null || app == null) {
            send(LogExport.answer("fail"));
            return;
        }
        java.io.File folder = new java.io.File(new java.io.File(app.getNoBackupFilesDir(), "v3"), "logs");
        android.content.ContentResolver resolver = app.getContentResolver();
        new Thread(() -> {
            boolean ok;
            try (java.io.OutputStream out = resolver.openOutputStream(place, "wt")) {
                ok = out != null;
                if (ok) {
                    LogExport.copy(folder, files, out);
                }
            } catch (java.io.IOException | RuntimeException failed) {
                ok = false;
            }
            if (!ok) {
                deleteQuietly(resolver, place);
            }
            boolean saved = ok;
            MAIN.post(() -> send(LogExport.answer(saved ? "ok" : "fail")));
        }, "yw-log-export").start();
    }

    /** Removes a document the picker made that will not be written (off the main thread), if it can. */
    private static void removeDocument(android.net.Uri place) {
        if (place == null || app == null) {
            return;
        }
        android.content.ContentResolver resolver = app.getContentResolver();
        new Thread(() -> deleteQuietly(resolver, place), "yw-log-export").start();
    }

    private static void deleteQuietly(android.content.ContentResolver resolver, android.net.Uri place) {
        try {
            android.provider.DocumentsContract.deleteDocument(resolver, place);
        } catch (java.io.FileNotFoundException | RuntimeException failed) {
            // Left as the picker made it (empty); nothing of the log is in it.
        }
    }

    private static void openBrowser(String url) {
        Activity from = TOP.from(Activity::isFinishing);
        if (!(from instanceof MainActivity)) {
            return;
        }
        Intent intent = new Intent(from, BrowserActivity.class).addFlags(Intent.FLAG_ACTIVITY_REORDER_TO_FRONT);
        if (url != null) {
            intent.putExtra(BrowserActivity.EXTRA_URL, url);
        }
        from.startActivity(intent);
    }

    /** {@code window}'s intent from {@code start}: in a task of its own when {@code start} is no Activity. */
    private static Intent intent(Context start, Class<? extends Activity> window) {
        Intent intent = new Intent(start, window);
        if (!(start instanceof Activity)) {
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        }
        return intent;
    }

    /** The app came to the front or went to the background ({@link StartedCount}). */
    private static void place(int change) {
        if (change == StartedCount.FRONT) {
            GATE.front();
            send(UiWire.life("front"));
            // 2026-12-05 A4-7: a window in a task of its own comes back with the app (class doc).
            bringBack();
        } else if (change == StartedCount.BACK) {
            // 2026-11-25 A2-8: hidden until the time-away check of the next front (FrontGate).
            GATE.back();
            if (shown != null) {
                shown.setScreenShown(false);
            }
            // 2026-11-28 A3-10 review: the approval windows too.
            for (ApprovalActivity window : APPROVALS.liveWindows()) {
                window.setScreenShown(false);
            }
            send(UiWire.life("back"));
        }
    }

    /**
     * A secret or approval window Rust closed called {@code finish()} (2026-11-28 A3-10 review): it is no window to
     * start the next one from, even before it stops ({@link StartFrom}).
     */
    static void finishing(Activity activity) {
        TOP.gone(activity);
    }

    /** Whether the main screen's gate hides the content now (2026-11-28 A3-10 review: an approval window made now). */
    static boolean screenHidden() {
        return GATE.hidden();
    }

    /** A secret window was made. */
    static void secretCreated(SecretActivity activity) {
        WINDOWS.created(activity);
    }

    /** A secret window is destroyed. */
    static void secretDestroyed(SecretActivity activity) {
        WINDOWS.destroyed(activity);
    }

    /**
     * Whether a secret window being made for {@code serial} may live ({@link SecretWindows#admits}): not one the system
     * restored, and not one of a session Rust closed already (a window starting for it closes itself). 2026-11-27 A3-5
     * review: was {@code wasClosed}, which a restored window passed.
     */
    static boolean admits(long serial, boolean restored) {
        return WINDOWS.admits(serial, restored);
    }

    /** An approval window was made (2026-11-28 A3-10). */
    static void approvalCreated(ApprovalActivity activity) {
        APPROVALS.created(activity);
    }

    /** An approval window is destroyed (2026-11-28 A3-10). */
    static void approvalDestroyed(ApprovalActivity activity) {
        APPROVALS.destroyed(activity);
    }

    /**
     * Whether an approval window being made for {@code shown} may live (2026-11-28 A3-10, as {@link #admits}): not one
     * the system restored, not one of an approval window Rust closed already, not one with no approval window.
     */
    static boolean approvalAdmits(long shown, boolean restored) {
        return APPROVALS.admits(shown, restored);
    }

    /**
     * Starts the approval window of {@code shown} (2026-11-28 A3-10, spec/15 §8.4) from the app's Activity in front,
     * unless one of it exists or is starting; with none in front, as soon as one starts (Rust asks only while one is,
     * spec/15 §5.4). Without FLAG_ACTIVITY_NEW_TASK it opens in the task of the Activity that started it (its own
     * taskAffinity applies only to a new task), so finishing it returns to the screen that asked. 2026-11-28 A3-10
     * review: never from a finishing Activity ({@link StartFrom}); the open then waits for the next start.
     */
    private static void launchApproval(long shown) {
        Context start = starter();
        if (APPROVALS.launch(shown, start != null)) {
            start.startActivity(intent(start, ApprovalActivity.class).putExtra(ApprovalActivity.EXTRA_SHOWN, shown));
        }
    }

    /**
     * Starts the secret window of {@code serial}, unless one of it exists or is starting (2026-11-25 A2-7 review);
     * never from a finishing Activity (2026-11-28 A3-10 review).
     */
    private static void launch(long serial) {
        Context start = starter();
        if (WINDOWS.launch(serial, start != null)) {
            start.startActivity(intent(start, SecretActivity.class).putExtra(SecretActivity.EXTRA_SERIAL, serial));
        }
    }

    /** The Activity in front draws from now on; it gets the last model at once. */
    static void attach(MainActivity activity) {
        shown = activity;
        activity.setScreenShown(!GATE.hidden());
        activity.browserLabel(browserLabel);
        if (model != null) {
            activity.drawModel(model);
            for (Object dots : DOTS.values()) {
                activity.applyFrame(dots);
            }
        }
    }

    /** The same attached model, including credential dots, after the display changed (2026-12-16, §10). */
    static void relayout(MainActivity activity) {
        if (shown == activity && model != null) {
            activity.relayout(model);
            for (Object dots : DOTS.values()) {
                activity.applyFrame(dots);
            }
        }
    }

    /** The Activity stopped drawing. */
    static void detach(MainActivity activity) {
        if (shown == activity) {
            shown = null;
        }
    }

    private static void apply(Object frame) {
        String kind = Json.string(frame, "t");
        switch (kind) {
            case "model":
                model = frame;
                DOTS.clear();
                if (shown != null) {
                    shown.drawModel(frame);
                }
                break;
            case "cred_dots":
                if (model != null && Json.number(frame, "rev", -2) == Json.number(model, "rev", -1)) {
                    DOTS.put(Json.number(frame, "slot", -1), frame);
                }
                if (shown != null) {
                    shown.applyFrame(frame);
                }
                break;
            case "field":
            case "reveal":
            case "top":
                if (shown != null) {
                    shown.applyFrame(frame);
                }
                break;
            // 2026-12-11 A7-4 (spec/04 §1.7): the scroll memory of a screen entry ({@link ScrollMemory}); with no main
            // screen drawing, only its forgetting applies.
            case "scroll":
                if (shown != null) {
                    shown.applyScroll(frame);
                } else {
                    SCROLLS.apply(frame, -1);
                }
                break;
            // 2026-12-11 A7-4 (spec/15 §5.1): the log export. The picker opens only over the main screen in front; the
            // copy waits for Rust's log_export_write (the wallet still unlocked and waiting for it).
            case "log_export": {
                List<String> files = LogExport.files(frame);
                String name = Json.string(frame, "name");
                exportFiles = null;
                // 2026-12-11 A7-4 review: a document picked for an earlier ask (a second press) is removed, as a drop
                // does; before, it stayed empty in the person's folder.
                removeDocument(exportPlace);
                exportPlace = null;
                if (files != null && LogExport.plainName(name) && shown != null && shown.pickLogPlace(name)) {
                    exportFiles = files;
                } else {
                    send(LogExport.answer("fail"));
                }
                break;
            }
            case "log_export_write":
                writeLog();
                break;
            case "log_export_drop":
                // The wallet locked before the pick came back: nothing is written, and the empty document the picker
                // made is removed (2026-12-11 A7-4 emulator run: before, a 0-byte file stayed in Downloads).
                exportFiles = null;
                removeDocument(exportPlace);
                exportPlace = null;
                break;
            case "timer":
                startTimer(Json.string(frame, "id"), Json.number(frame, "ms", -1));
                break;
            case "stop_timer":
                stopTimer(Json.string(frame, "id"));
                break;
            case "copy":
                copy(Json.number(frame, "id", -1), Json.string(frame, "text"));
                break;
            case "events":
                send(UiWire.events());
                break;
            case "b_config": {
                // 2026-12-05 A4-8 (spec/15 §7.4): the in-app browser's toggle, modes and texts, for :browser (CONFIG)
                // and for the main screen's browser button; a frame out of its bounds is not taken.
                RelayFrame config = BrowserTexts.configFrame(frame);
                if (config != null) {
                    // 2026-12-06 A4-8b (spec/15 §7.3): one CONFIG with FLAG_WIPE per new wipe count (the count and
                    // this field both start at 0 with the main process).
                    long wipes = BrowserTexts.wipeCount(frame);
                    if (wipes > wipesSent) {
                        wipesSent = wipes;
                        // 2026-12-06 A4-8b review: the marker first, so the wipe outlives this process and a :browser
                        // that died or refused the CONFIG (it goes only after :browser's wipe ran); before, memory only.
                        if (app != null) {
                            WipeMarker.set(app.getDir(WipeMarker.FOLDER, Context.MODE_PRIVATE));
                        }
                        config = config.withFlags(config.flags | RelayFrame.FLAG_WIPE);
                    }
                    browserLabel = Json.string(Json.get(frame, "texts"), "OPEN");
                    WalletService.config(config);
                    if (shown != null) {
                        shown.browserLabel(browserLabel);
                    }
                }
                break;
            }
            case "card_wait": {
                // 2026-12-09 android-a6 phase review (class doc): a one-tap YubiKey job waits for the card, or ended.
                Boolean on = Json.bool(frame, "on");
                if (on != null) {
                    card(CARD.wait(on, COUNT.browserOnly(), windowsBusy(), UsbCcid.asking()));
                    if (on && shown != null) {
                        shown.showCardWait();
                    }
                }
                break;
            }
            case "wc_service": {
                // 2026-12-11 A7-2 (spec/15 §12.1): Rust starts the short foreground service of a WalletConnect answer
                // at the approval's press (the app is in front), and ends it; the words are Rust's fixed texts.
                Boolean on = Json.bool(frame, "on");
                String title = Json.string(frame, "title");
                String text = Json.string(frame, "text");
                if (Boolean.TRUE.equals(on) && title != null && text != null) {
                    WcSendService.start(app, title, text);
                } else if (Boolean.FALSE.equals(on)) {
                    WcSendService.end();
                }
                break;
            }
            case "b_open":
                // 2026-12-07 A4-11 (spec/15 §7.1, §7.4): Rust opens the in-app browser (after its first-run notice):
                // the browser button's, or an explorer link or a bookmark in a new tab (its address, which the tab
                // checks again as a typed address).
                openBrowser(Json.string(frame, "url"));
                break;
            case "wake": {
                long ms = Json.number(frame, "ms", -1);
                MAIN.removeCallbacks(WAKE);
                if (ms >= 0) {
                    MAIN.postDelayed(WAKE, ms);
                }
                break;
            }
            case "shown":
                if (GATE.shown(Json.number(frame, "n", -1))) {
                    if (shown != null) {
                        shown.setScreenShown(true);
                    }
                    // 2026-11-28 A3-10 review: the approval windows follow the same gate.
                    for (ApprovalActivity window : APPROVALS.liveWindows()) {
                        window.setScreenShown(true);
                    }
                }
                break;
            case "s_open":
                launch(Json.number(frame, "serial", -1));
                break;
            case "s_close":
                WINDOWS.close(Json.number(frame, "serial", -1));
                break;
            case "s_close_win":
                WINDOWS.closeWin(Json.number(frame, "serial", -1), Json.number(frame, "win", -1));
                break;
            case "s_keep":
                WINDOWS.keep(SecretWire.kept(frame));
                break;
            // 2026-12-04 A5-6 (spec/15 §9.4): read the clipboard for a paste id, only in the window Rust names; any
            // other answer is refused at once (no clipboard read).
            case "s_paste": {
                long id = Json.number(frame, "id", -1);
                SecretActivity window =
                        WINDOWS.find(Json.number(frame, "serial", -1), Json.number(frame, "win", -1));
                if (window != null) {
                    window.paste(id);
                } else if (id >= 0) {
                    Native.ioComplete(id, IoFrame.CLIP_REFUSED, null);
                }
                break;
            }
            // 2026-12-11 A7-3 (spec/15 §12.2): the WalletConnect pairing inputs (yw-android pairing). Each answers a
            // hand-over id with Native.ioComplete and then names the id in wc_got: the link never goes through call.
            case "wc_paste":
                pastePairing(Json.number(frame, "id", -1));
                break;
            case "wc_read":
                readPairing(Json.number(frame, "id", -1));
                break;
            case "wc_links": {
                Boolean on = Json.bool(frame, "on");
                if (on != null) {
                    setLinks(on);
                }
                break;
            }
            // 2026-12-11 A7-3 (spec/15 §12.2 ④): the QR scanner (yw-android qr_scan): open, a frame asked, closed.
            case "q_open":
                scanAsked = Json.number(frame, "serial", -1);
                scanTexts = frame;
                launchScan();
                break;
            case "q_next": {
                QrScanActivity open = scanner;
                if (open != null && open.win() == Json.number(frame, "win", -1)) {
                    open.ask(Json.number(frame, "id", -1));
                } else {
                    long id = Json.number(frame, "id", -1);
                    if (id >= 0) {
                        Native.ioComplete(id, IoFrame.OTHER, null);
                    }
                }
                break;
            }
            case "q_close_all":
                // 2026-12-15: also revoke admission between startActivity and onCreate.
                scanStarting = -1;
                scanAsked = -1;
                scanTexts = null;
                if (scanner != null) {
                    scanner.closeFromRust();
                }
                break;
            case "q_close": {
                long closed = Json.number(frame, "serial", -1);
                if (scanStarting == closed) {
                    scanStarting = -1;
                }
                if (scanAsked == closed) {
                    scanAsked = -1;
                    scanTexts = null;
                }
                QrScanActivity open = scanner;
                if (open != null && open.serial() == closed) {
                    open.closeFromRust();
                }
                break;
            }
            // 2026-11-28 A3-10 (spec/15 §8.4): the approval windows' frames (yw-android approval_wire).
            case "a_open": {
                // 2026-11-28 A3-10 review: authoritative, also for a ShownId closed after a held ready (§18 76).
                long asked = Json.number(frame, "shown", -1);
                APPROVALS.reopen(asked);
                launchApproval(asked);
                break;
            }
            case "a_close":
                APPROVALS.close(Json.number(frame, "shown", -1));
                break;
            case "a_close_win": {
                ApprovalActivity window = APPROVALS.findWin(Json.number(frame, "win", -1));
                if (window != null) {
                    window.closeFromRust();
                }
                break;
            }
            case "a_keep":
                APPROVALS.keep(ApprovalWire.kept(frame));
                break;
            case "a_chars":
            case "a_model":
            case "a_bar": {
                ApprovalActivity window = APPROVALS.findWin(Json.number(frame, "win", -1));
                if (window != null) {
                    if ("a_chars".equals(kind)) {
                        window.measure(frame);
                    } else if ("a_model".equals(kind)) {
                        window.applyModel(frame);
                    } else {
                        window.applyBar(frame);
                    }
                }
                break;
            }
            case "s_model": {
                SecretActivity window =
                        WINDOWS.find(Json.number(frame, "serial", -1), Json.number(frame, "win", -1));
                if (window != null) {
                    window.applyModel(frame);
                }
                break;
            }
            default:
                break;
        }
    }

    private static void startTimer(String id, long ms) {
        if (id == null || ms < 0) {
            return;
        }
        stopTimer(id);
        Runnable fire = () -> {
            TIMERS.remove(id);
            send(UiWire.timer(id));
        };
        TIMERS.put(id, fire);
        MAIN.postDelayed(fire, ms);
    }

    private static void stopTimer(String id) {
        Runnable fire = id == null ? null : TIMERS.remove(id);
        if (fire != null) {
            MAIN.removeCallbacks(fire);
        }
    }

    /**
     * Starts the QR scanner Rust asked for (2026-12-11 A7-3) from the app's Activity in front; with none in front, as
     * soon as one starts. Its texts are Rust's fixed words.
     */
    private static void launchScan() {
        Context start = starter();
        Object texts = scanTexts;
        if (scanAsked < 0 || start == null || texts == null) {
            return;
        }
        long serial = scanAsked;
        scanAsked = -1;
        scanTexts = null;
        start.startActivity(intent(start, QrScanActivity.class)
                .putExtra(QrScanActivity.EXTRA_SERIAL, serial)
                .putExtra(QrScanActivity.EXTRA_TITLE, Json.string(texts, "title"))
                .putExtra(QrScanActivity.EXTRA_HELP, Json.string(texts, "help"))
                .putExtra(QrScanActivity.EXTRA_CANCEL, Json.string(texts, "cancel")));
        scanStarting = serial;
    }

    /** The serial of the scanner window started and not yet created (-1: none). */
    private static long scanStarting = -1;

    /** Whether a scanner window of {@code serial} may show: the one just started, and only one at a time. */
    static boolean scanAdmits(QrScanActivity window, long serial) {
        if (serial < 0 || serial != scanStarting || scanner != null) {
            return false;
        }
        scanStarting = -1;
        return true;
    }

    static void scanCreated(QrScanActivity window) {
        scanner = window;
    }

    static void scanDestroyed(QrScanActivity window) {
        if (scanner == window) {
            scanner = null;
        }
    }

    /**
     * A pairing link another app ({@link LinkActivity}) or {@code :browser} ({@link WalletService}) handed over
     * (2026-12-11 A7-3, spec/15 §12.2): held once in {@link #PAIRS}, and Rust told only that one is there; any thread.
     * A text of no link's shape is dropped.
     *
     * <p>2026-12-11 A7-3 review: another app's link is taken at most once a second ({@link PairLink#linkDue}, as
     * {@code :browser}'s; before, no limit), and the answer says whether {@link LinkActivity} may bring the main screen
     * up — only for a link taken while no secret, approval or scanner window is live or starting (it would cover the
     * person's flow; Rust shows the link on S13 when they come back). Main thread for another app's link.
     *
     * @return whether the caller may raise the main screen (another app's link only)
     */
    static boolean offerPairing(CharSequence text, String from) {
        long now = SystemClock.uptimeMillis();
        boolean app = PairLink.FROM_APP.equals(from);
        if (app && !PairLink.linkDue(lastAppLink, now)) {
            return false;
        }
        if (!PAIRS.offer(text, now)) {
            return false;
        }
        if (app) {
            lastAppLink = now;
        }
        MAIN.removeCallbacks(PAIRS_WIPE);
        MAIN.postDelayed(PAIRS_WIPE, PairLink.HOLD_MS);
        send(UiWire.wcOffer(from));
        return app && !windowsBusy() && scanner == null && scanStarting < 0 && scanAsked < 0;
    }

    /**
     * {@code wc_read}: the held link answers the hand-over id {@code id} (UTF-16LE, its bytes zeroed after), or an empty
     * answer when none is held any more.
     */
    private static void readPairing(long id) {
        if (id < 0) {
            return;
        }
        byte[] body = PAIRS.take(SystemClock.uptimeMillis());
        try {
            Native.ioComplete(id, body == null ? IoFrame.CLIP_EMPTY : IoFrame.OK, body);
        } finally {
            ClipText.wipe(body);
        }
        send(UiWire.wcGot(id));
    }

    /**
     * {@code wc_paste} (2026-12-11 A7-3, spec/15 §12.2 ①): the main screen's {@code 붙여넣기} — read the clipboard once,
     * only while the main screen is in front with the focus, empty it whatever it held, and answer the hand-over id
     * {@code id} with the text (UTF-16LE, at most {@link ClipText#UNITS_MAX} units, zeroed after). Rust keeps only a
     * {@code wc:} link, as a prefill.
     */
    private static void pastePairing(long id) {
        if (id < 0) {
            return;
        }
        ClipboardManager clipboard = app == null ? null : app.getSystemService(ClipboardManager.class);
        if (shown == null || !shown.hasWindowFocus() || clipboard == null) {
            Native.ioComplete(id, IoFrame.CLIP_REFUSED, null);
            send(UiWire.wcGot(id));
            return;
        }
        int status;
        byte[] body = null;
        try {
            ClipData clip = clipboard.getPrimaryClip();
            CharSequence text = clip != null && clip.getItemCount() > 0 ? clip.getItemAt(0).getText() : null;
            status = ClipText.status(text);
            if (status == IoFrame.OK) {
                body = ClipText.utf16le(text);
            }
            if (text != null && text.length() > 0) {
                clipboard.clearPrimaryClip();
            }
        } catch (RuntimeException refused) {
            status = IoFrame.CLIP_REFUSED;
            ClipText.wipe(body);
            body = null;
        }
        try {
            Native.ioComplete(id, status, status == IoFrame.OK ? body : null);
        } finally {
            ClipText.wipe(body);
        }
        send(UiWire.wcGot(id));
    }

    /**
     * {@code wc_links} (2026-12-11 A7-3, spec/15 §12.2 ②, §18 68): turns {@link LinkActivity} on or off (shipped off,
     * {@code android:enabled="false"}), then reports its state.
     */
    private static void setLinks(boolean on) {
        if (app == null) {
            return;
        }
        try {
            app.getPackageManager().setComponentEnabledSetting(new ComponentName(app, LinkActivity.class),
                    on ? PackageManager.COMPONENT_ENABLED_STATE_ENABLED : PackageManager.COMPONENT_ENABLED_STATE_DISABLED,
                    PackageManager.DONT_KILL_APP);
        } catch (RuntimeException refused) {
            // The state reported below says what it is.
        }
        reportLinks();
    }

    /**
     * Sends {@link LinkActivity}'s state as the package manager reports it ({@code wc_links}); the manifest's default is
     * off. Each start of the main screen and each switch.
     */
    static void reportLinks() {
        if (app == null) {
            return;
        }
        boolean on;
        try {
            on = app.getPackageManager().getComponentEnabledSetting(new ComponentName(app, LinkActivity.class))
                    == PackageManager.COMPONENT_ENABLED_STATE_ENABLED;
        } catch (RuntimeException unknown) {
            return;
        }
        send(UiWire.wcLinks(on));
    }

    /** Non-secret text only (an address, a hash: Rust's CopyText); the label is empty (Java holds no text). */
    private static void copy(long id, String text) {
        if (id < 0 || text == null) {
            return;
        }
        boolean ok = false;
        try {
            ClipboardManager clipboard = app == null ? null : app.getSystemService(ClipboardManager.class);
            if (clipboard != null) {
                clipboard.setPrimaryClip(ClipData.newPlainText("", text));
                ok = true;
            }
        } catch (RuntimeException refused) {
            ok = false;
        }
        send(UiWire.copied(id, ok));
    }
}
