package dev.yw.app;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.content.ComponentName;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.content.pm.ServiceInfo;
import android.database.ContentObserver;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.view.accessibility.AccessibilityManager;
import java.util.ArrayList;
import java.util.List;

/**
 * The device facts behind the protection tier and the warning bands (spec/15 §1.1, §8.2; 2026-11-25 A2-5): the API
 * level, the security patch date and whether USB or wireless debugging is on. Java only reads them; Rust decides the
 * tier and the bands (yw-engine protection) and answers the bands' texts. adb_enabled and adb_wifi_enabled change
 * while the app runs, so the facts are read and sent again each time a screen that shows bands comes up.
 *
 * <p>A setting that cannot be read counts as on: the debugging band then shows (fail toward the warning).
 * adb_wifi_enabled exists from API 30; on API 29 a missing one reads as off.
 *
 * <p>2026-11-25 A2-5 review: the raw string is read (Settings.Global.getString) and judged by Wire.settingOn, so a
 * missing value, a non-integer one and a failed provider (null) all read as on. Before, getInt(…, 0) read all three as
 * off, and the catch below was nearly dead.
 *
 * <p>2026-11-28 A5-1 (spec/15 §8.2, §8.3): a secret or approval window's facts also carry the accessibility services
 * that are on ({@link #windowMembers}, {@link A11yList}): the list AccessibilityManager gives and the secure setting
 * enabled_accessibility_services, the apps' labels read through the manifest's one {@code <queries>} entry (the
 * AccessibilityService action; no QUERY_ALL_PACKAGES), anything unreadable reading as unknown (the generic band). A
 * window watches the settings behind its facts ({@link Watch}: the accessibility services and switch, adb_enabled,
 * adb_wifi_enabled) and sends them again when one changes and when it comes back to the front, so a service that starts
 * while the window is open shows in its band.
 */
final class DeviceFacts {
    /** The first API level with adb_wifi_enabled (Android 11). */
    private static final int ADB_WIFI_SINCE = 30;

    private DeviceFacts() {}

    /** The facts input for Native.call (Wire.facts). */
    static byte[] input(Context context) {
        int sdk = Build.VERSION.SDK_INT;
        return Wire.facts(
                sdk,
                Build.VERSION.SECURITY_PATCH,
                setting(context, Settings.Global.ADB_ENABLED, false),
                setting(context, "adb_wifi_enabled", sdk < ADB_WIFI_SINCE));
    }

    /**
     * The facts members read now, for a secret or approval window's ready and facts inputs (2026-11-25 A2-7, spec/15
     * §8.2: each window reads them again when it opens, so a stale value never hides the debugging band; 2026-11-28
     * A5-1, §8.3: with the accessibility members).
     */
    static String windowMembers(Context context) {
        int sdk = Build.VERSION.SDK_INT;
        return Wire.factsMembers(
                        sdk,
                        Build.VERSION.SECURITY_PATCH,
                        setting(context, Settings.Global.ADB_ENABLED, false),
                        setting(context, "adb_wifi_enabled", sdk < ADB_WIFI_SINCE))
                + "," + a11yMembers(context);
    }

    private static boolean setting(Context context, String name, boolean absentMeansOff) {
        try {
            return Wire.settingOn(Settings.Global.getString(context.getContentResolver(), name), absentMeansOff);
        } catch (RuntimeException unreadable) {
            return true;
        }
    }

    /** The accessibility members (class doc); anything unreadable is unknown. */
    private static String a11yMembers(Context context) {
        try {
            AccessibilityManager manager = context.getSystemService(AccessibilityManager.class);
            PackageManager packages = context.getPackageManager();
            if (manager == null || packages == null) {
                return Wire.a11yMembers(0, null);
            }
            List<AccessibilityServiceInfo> enabled =
                    manager.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK);
            if (enabled == null) {
                return Wire.a11yMembers(0, null);
            }
            List<A11yList.Entry> listed = new ArrayList<>();
            for (AccessibilityServiceInfo info : enabled) {
                ResolveInfo resolve = info.getResolveInfo();
                ServiceInfo service = resolve == null ? null : resolve.serviceInfo;
                if (service == null) {
                    listed.add(new A11yList.Entry(null, null, null));
                    continue;
                }
                String component = new ComponentName(service.packageName, service.name).flattenToString();
                listed.add(entry(component, service.applicationInfo, packages));
            }
            String setting = Settings.Secure.getString(
                    context.getContentResolver(), Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
            return A11yList.members(listed, setting, component -> lookup(component, packages));
        } catch (RuntimeException unreadable) {
            return Wire.a11yMembers(0, null);
        }
    }

    private static A11yList.Entry lookup(String component, PackageManager packages) {
        ComponentName name = ComponentName.unflattenFromString(component);
        if (name == null) {
            return null;
        }
        try {
            return entry(component, packages.getApplicationInfo(name.getPackageName(), 0), packages);
        } catch (PackageManager.NameNotFoundException | RuntimeException hidden) {
            return null;
        }
    }

    private static A11yList.Entry entry(String component, ApplicationInfo app, PackageManager packages) {
        if (app == null) {
            return new A11yList.Entry(component, null, null);
        }
        String label;
        try {
            CharSequence text = app.loadLabel(packages);
            label = text == null ? null : text.toString();
        } catch (RuntimeException unreadable) {
            label = null;
        }
        return new A11yList.Entry(component, (app.flags & ApplicationInfo.FLAG_SYSTEM) != 0, label);
    }

    /**
     * Watches the settings behind a window's facts (class doc) on the main thread; {@code changed} runs after any of
     * them changed. Registered from the window's onCreate, unregistered in its onDestroy.
     */
    static final class Watch extends ContentObserver {
        private final Runnable changed;
        private boolean registered;

        Watch(Runnable changed) {
            super(new Handler(Looper.getMainLooper()));
            this.changed = changed;
        }

        void start(Context context) {
            Uri[] uris = {
                Settings.Secure.getUriFor(Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES),
                Settings.Secure.getUriFor(Settings.Secure.ACCESSIBILITY_ENABLED),
                Settings.Global.getUriFor(Settings.Global.ADB_ENABLED),
                Settings.Global.getUriFor("adb_wifi_enabled")
            };
            for (Uri uri : uris) {
                try {
                    context.getContentResolver().registerContentObserver(uri, false, this);
                    registered = true;
                } catch (RuntimeException unwatchable) {
                    // The window still reads the facts when it comes back to the front.
                }
            }
        }

        void stop(Context context) {
            if (registered) {
                registered = false;
                context.getContentResolver().unregisterContentObserver(this);
            }
        }

        @Override
        public void onChange(boolean selfChange) {
            changed.run();
        }
    }
}
