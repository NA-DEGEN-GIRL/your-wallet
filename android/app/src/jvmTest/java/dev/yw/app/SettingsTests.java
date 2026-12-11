package dev.yw.app;

import static dev.yw.app.JvmTests.check;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.List;

/**
 * The JVM tests of the settings' Java half (2026-12-11 A7-4, spec/15 §5.1, spec/04 §1.7): the scroll memory as Windows'
 * {@code app_scroll} keeps it, and the log export's names and copy.
 */
final class SettingsTests {
    private SettingsTests() {}

    private static Object frame(String json) {
        return Json.parse(json.getBytes(StandardCharsets.UTF_8));
    }

    /** Where a screen opens: its place on a way back, the screen under an overlay, the top otherwise; a lock forgets. */
    static void scrollMemory() {
        ScrollMemory memory = new ScrollMemory();
        String settings = "\"place\":\"Settings(Security)\"";
        check(memory.apply(frame("{\"t\":\"scroll\",\"op\":\"back\"," + settings + "}"), 0) == 0, "nothing noted: top");
        check(memory.apply(frame("{\"t\":\"scroll\",\"op\":\"leave\",\"under\":false," + settings + "}"), 840)
                == ScrollMemory.KEEP, "leave keeps the view");
        check(memory.apply(frame("{\"t\":\"scroll\",\"op\":\"back\"," + settings + "}"), 0) == 840, "back where left");
        check(memory.apply(frame("{\"t\":\"scroll\",\"op\":\"back\",\"place\":\"Sites\"}"), 0) == 0, "another place: top");
        // An overlay over a screen: where it was when the overlay closes onto it, once.
        check(memory.apply(frame("{\"t\":\"scroll\",\"op\":\"leave\",\"under\":true}"), 300) == ScrollMemory.KEEP, "o");
        check(memory.apply(frame("{\"t\":\"scroll\",\"op\":\"under\",\"same\":true}"), 0) == 300, "under, same");
        check(memory.apply(frame("{\"t\":\"scroll\",\"op\":\"under\",\"same\":true}"), 0) == 0, "used up");
        memory.apply(frame("{\"t\":\"scroll\",\"op\":\"leave\",\"under\":true}"), 120);
        check(memory.apply(frame("{\"t\":\"scroll\",\"op\":\"under\",\"same\":false}"), 0) == 0, "another screen: top");
        memory.apply(frame("{\"t\":\"scroll\",\"op\":\"leave\",\"under\":true}"), 90);
        check(memory.apply(frame("{\"t\":\"scroll\",\"op\":\"in_place\"}"), 0) == 90, "closed in place");
        check(memory.apply(frame("{\"t\":\"scroll\",\"op\":\"in_place\"}"), 0) == ScrollMemory.KEEP, "nothing noted");
        // A tab change notes the tab left and opens the new one at its top.
        check(memory.apply(frame("{\"t\":\"scroll\",\"op\":\"tab\",\"place\":\"Main(Evm)\"}"), 55) == 0, "tab: top");
        check(memory.apply(frame("{\"t\":\"scroll\",\"op\":\"back\",\"place\":\"Main(Evm)\"}"), 0) == 55, "tab noted");
        // No view: nothing is noted.
        memory.apply(frame("{\"t\":\"scroll\",\"op\":\"leave\",\"under\":false,\"place\":\"Done\"}"), -1);
        check(memory.apply(frame("{\"t\":\"scroll\",\"op\":\"back\",\"place\":\"Done\"}"), 0) == 0, "no view");
        // The lock forgets every place.
        memory.apply(frame("{\"t\":\"scroll\",\"op\":\"clear\"}"), -1);
        check(memory.apply(frame("{\"t\":\"scroll\",\"op\":\"back\"," + settings + "}"), 0) == 0, "cleared");
        check(memory.apply(frame("{\"t\":\"scroll\",\"op\":\"nope\"}"), 10) == ScrollMemory.KEEP, "unknown op");
        StringBuilder long_ = new StringBuilder();
        for (int at = 0; at <= ScrollMemory.MAX_PLACE; at++) {
            long_.append('a');
        }
        memory.apply(frame("{\"t\":\"scroll\",\"op\":\"leave\",\"under\":false,\"place\":\"" + long_ + "\"}"), 7);
        check(memory.apply(frame("{\"t\":\"scroll\",\"op\":\"back\",\"place\":\"" + long_ + "\"}"), 0) == 0, "too long");
    }

    /** Names are plain file names only; the frame's list is taken whole or not at all; the copy is in order, capped. */
    static void logExport() {
        check(LogExport.plainName("yw.log") && LogExport.plainName("yw-log-2026-12-11.txt"), "plain");
        for (String bad : new String[] {null, "", "../yw.log", "a/b", "a\\b", "yw..log", "a b", "\uB85C\uADF8",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}) {
            check(!LogExport.plainName(bad), "not plain: " + bad);
        }
        check(LogExport.files(frame("{\"t\":\"log_export\",\"files\":[\"yw.1.log\",\"yw.log\"]}"))
                .equals(Arrays.asList("yw.1.log", "yw.log")), "the list");
        check(LogExport.files(frame("{\"t\":\"log_export\",\"files\":[\"yw.log\",\"../x\"]}")) == null, "one bad: none");
        check(LogExport.files(frame("{\"t\":\"log_export\",\"files\":[]}")) == null, "empty: none");
        check(LogExport.files(frame("{\"t\":\"log_export\",\"files\":[1]}")) == null, "not a string: none");
        try {
            File folder = Files.createTempDirectory("yw-log-export").toFile();
            write(new File(folder, "yw.1.log"), "old\n");
            write(new File(folder, "yw.log"), "new\n");
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            List<String> names = Arrays.asList("yw.2.log", "yw.1.log", "yw.log");
            long copied = LogExport.copy(folder, names, out);
            check(copied == 8 && "old\nnew\n".equals(out.toString(StandardCharsets.UTF_8.name())), "in order, missing skipped");
            for (File file : folder.listFiles()) {
                file.delete();
            }
            folder.delete();
        } catch (IOException failed) {
            throw new AssertionError("temp files: " + failed);
        }
        check(new String(LogExport.answer("picked"), StandardCharsets.UTF_8).equals("{\"t\":\"log_saved\",\"r\":\"picked\"}"),
                "the answer Rust matches");
    }

    private static void write(File file, String text) throws IOException {
        try (FileOutputStream out = new FileOutputStream(file)) {
            out.write(text.getBytes(StandardCharsets.UTF_8));
        }
    }
}
