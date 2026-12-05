package dev.yw.app;

/**
 * Which process loads libyw.so (spec/15 §3.2, §7.4; §18 1): only the app's main process, whose name is exactly the
 * package name. The in-app browser runs in ":browser" (A4) and never loads the wallet library, so the DEK never lives
 * in the process that hosts WebView code. Platform-neutral: tested by the JVM runner (§18 42 N15).
 *
 * <p>2026-12-05 A4-6 (§7.4): and which process may make a WebView — only ":browser" (exactly the package name and
 * {@link #BROWSER_SUFFIX}); every other process, the main one first, turns WebView off before anything can load it
 * ({@code WebView.disableWebView}, a runtime check: a WebView made there throws).
 */
final class ProcessRule {
    /** The in-app browser's process name after the package name (the manifest's {@code android:process}). */
    static final String BROWSER_SUFFIX = ":browser";

    private ProcessRule() {}

    static boolean isMainProcess(String processName, String packageName) {
        return processName != null
                && packageName != null
                && !packageName.isEmpty()
                && processName.equals(packageName);
    }

    /** Whether this is the in-app browser's process, the only one that may make a WebView (2026-12-05 A4-6). */
    static boolean isBrowserProcess(String processName, String packageName) {
        return processName != null
                && packageName != null
                && !packageName.isEmpty()
                && processName.equals(packageName + BROWSER_SUFFIX);
    }
}
