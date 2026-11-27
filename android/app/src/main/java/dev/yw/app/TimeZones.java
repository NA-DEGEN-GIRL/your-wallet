package dev.yw.app;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.zone.ZoneOffsetTransition;
import java.time.zone.ZoneRules;

/**
 * The local time's offset table (spec/15 §3.2; 2026-11-27 A3-3b). Rust never calls Java, so the screens cannot ask
 * the platform for an instant's offset while Rust builds them: Java pushes the zone's offsets as numbers and Rust
 * answers the local time from them (yw-android tz). No text goes: no zone name, no abbreviation.
 *
 * <p>{@code {"t":"tz","from":F,"until":U,"base":B,"tr":[[T1,O1],…]}}: the offsets for the Unix seconds {@code F <= s <
 * U}, {@code B} from {@code F}, then {@code Oi} from {@code Ti} (seconds east of UTC). {@code F} is 1 January (UTC)
 * forty years before the current year and {@code U} 1 January six years after it, so the table changes only with the
 * zone or the year (Rust draws the screen again only for a changed table). At most {@link #ENTRIES_MAX} transitions:
 * when there would be more, the coverage ends at the first one left out. A zone that cannot be read sends
 * {@code {"t":"tz"}} (Rust then shows UTC with its suffix, never the old zone).
 *
 * <p>Sent after the start input, on every onStart of the main Activity and on {@code ACTION_TIMEZONE_CHANGED} (with the
 * broadcast's own zone id, since the process's default zone may not have been updated yet when it arrives).
 * Platform-neutral: tested by the JVM runner; Rust's tests pin the same bytes.
 */
final class TimeZones {
    /** The most transitions Rust takes (yw-android tz::ENTRIES_MAX). */
    static final int ENTRIES_MAX = 256;

    /** Years covered before and after the current one. */
    static final int YEARS_BEFORE = 40;
    static final int YEARS_AFTER = 6;

    private TimeZones() {}

    /** The table of the process's default zone now; {@code {"t":"tz"}} when it cannot be read. */
    static byte[] input() {
        return input(null);
    }

    /**
     * The table of the zone {@code id} (the broadcast's extra), or of the default zone when it is null or not a zone
     * id; {@code {"t":"tz"}} when no zone can be read.
     */
    static byte[] input(String id) {
        try {
            ZoneId zone = null;
            if (id != null) {
                try {
                    zone = ZoneId.of(id);
                } catch (RuntimeException notAZone) {
                    zone = null;
                }
            }
            if (zone == null) {
                zone = ZoneId.systemDefault();
            }
            return input(zone.getRules(), Instant.now().getEpochSecond());
        } catch (RuntimeException unreadable) {
            return none();
        }
    }

    /** {@code {"t":"tz"}}: no zone. */
    static byte[] none() {
        return "{\"t\":\"tz\"}".getBytes(StandardCharsets.UTF_8);
    }

    /** The table of {@code rules} for the Unix second {@code now} (class doc). */
    static byte[] input(ZoneRules rules, long now) {
        int year = Instant.ofEpochSecond(now).atZone(ZoneOffset.UTC).getYear();
        // Never before 1970 (Rust refuses negative times; a clock set far back still gets a table).
        long from = Math.max(0, LocalDate.of(year - YEARS_BEFORE, 1, 1).atStartOfDay().toEpochSecond(ZoneOffset.UTC));
        long until = LocalDate.of(year + YEARS_AFTER, 1, 1).atStartOfDay().toEpochSecond(ZoneOffset.UTC);
        int base = rules.getOffset(Instant.ofEpochSecond(from)).getTotalSeconds();
        StringBuilder list = new StringBuilder();
        int count = 0;
        ZoneOffsetTransition next = rules.nextTransition(Instant.ofEpochSecond(from));
        while (next != null && next.getInstant().getEpochSecond() < until) {
            long at = next.getInstant().getEpochSecond();
            if (count == ENTRIES_MAX) {
                until = at;
                break;
            }
            if (count > 0) {
                list.append(',');
            }
            list.append('[').append(at).append(',').append(next.getOffsetAfter().getTotalSeconds()).append(']');
            count++;
            next = rules.nextTransition(next.getInstant());
        }
        String frame = "{\"t\":\"tz\",\"from\":" + from + ",\"until\":" + until + ",\"base\":" + base + ",\"tr\":["
                + list + "]}";
        return frame.getBytes(StandardCharsets.UTF_8);
    }
}
