package dev.yw.app;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * The JVM unit tests of the platform-neutral Java classes, with no test library (spec/15 §18 42 N15): the Gradle task
 * jvmTest runs this main, which exits non-zero when a test fails or none ran. Each test is one method listed in main.
 */
public final class JvmTests {
    private static int passed;
    private static int failed;

    private JvmTests() {}

    public static void main(String[] args) {
        run("main process is exactly the package name", JvmTests::mainProcess);
        run("interim inputs are the bytes Rust matches", JvmTests::interimInputs);
        run("interim inputs are fresh copies", JvmTests::freshCopies);
        run("status line accepts printable ASCII only", JvmTests::statusLine);
        run("start input is the bytes Rust parses", JvmTests::startInput);
        run("I/O frames are read as Rust writes them", JvmTests::ioFrames);
        run("I/O statuses and kind strings are Rust's", JvmTests::ioConstants);
        run("fingerprint prompt frames are the bytes Rust writes, read strictly", JvmTests::bioFrames);
        run("fingerprint approval frames and answers are the bytes Rust writes and reads", JvmTests::confirmFrames);
        run("HTTP requests and answers are the bytes Rust writes and reads", JvmTests::httpFrames);
        run("memory facts are the bytes Rust parses", JvmTests::memoryFacts);
        run("only the create request may make the device key", JvmTests::createFrame);
        run("device-key aliases are numbered, newest first and never named again", JvmTests::deviceAliases);
        run("an unwrap tries every alias and reports the most telling failure", JvmTests::aliasTrials);
        run("facts input is the bytes Rust parses", JvmTests::factsInput);
        run("bands answer is strict UTF-8 lines", JvmTests::bandsAnswer);
        run("an unreadable debugging setting reads as on", JvmTests::settingOn);
        run("JSON is read strictly", JvmTests::jsonStrict);
        run("the pinned model frame is read as Rust writes it", JvmTests::modelFrame);
        run("screen inputs are the bytes Rust decodes", JvmTests::screenInputs);
        run("a field frame applies only to the edits Rust has seen", JvmTests::fieldFrames);
        run("the focus moves on a redraw only to an edit of the same shape", JvmTests::editShapes);
        run("a redrawn edit keeps Java's text only over a text it showed before", JvmTests::keptTexts);
        run("only adjacent plain buttons in one control row can pair", JvmTests::plainButtons);
        run("both measured buttons must fit half the row after spacing", JvmTests::buttonWidths);
        run("tab grids use measured widths and keep touch targets", JvmTests::tabWidths);
        run("copy faces keep the full value, emphasis, mark and reminder", JvmTests::copySpans);
        run("only the requested, labelled foreground shortcut is visible", JvmTests::browserButton);
        run("QR modules are read from their hex", JvmTests::qrModules);
        run("secret window inputs are the bytes Rust decodes", JvmTests::secretInputs);
        run("the app keyboard types every printable ASCII unit", JvmTests::keyLayout);
        run("the URL keyboard types every printable ASCII unit, a URL's on one layer", JvmTests::urlLayout);
        run("the private-key keyboards type exactly their field's characters", JvmTests::keyModes);
        run("the PIN keyboard opens on digits and types every printable ASCII unit", JvmTests::pinLayout);
        run("a credential tap and dots are the bytes Rust decodes and a count", JvmTests::credWire);
        run("the offset table is the bytes Rust decodes, capped and in order", JvmTests::timeZoneInput);
        run("secret windows close by session, by window and by resync", JvmTests::secretWindows);
        run("a held button takes its label from the model", JvmTests::heldButtonLabel);
        run("a button a finger is on is not rebuilt", JvmTests::heldButtons);
        run("what a touch of a button sends", JvmTests::heldButtonEdges);
        run("two thumbs lose no key", JvmTests::keyTracker);
        run("the keyboard gives way before the bands", JvmTests::keyHeight);
        run("the bands get smaller only in a window lower than they are", JvmTests::bandFit);
        run("the app is in the background only with no Activity started, in either process", RelayTests::startedCount);
        run("the main screen shows only after the check of its own front", JvmTests::frontGate);
        run("the WalletConnect service runs from a start until its end or three minutes", JvmTests::wcServiceRule);
        run("approval window facts are the bytes Rust decodes", JvmTests::approvalFacts);
        run("a long batch of samples is split in order, none lost", JvmTests::approvalTouchSplit);
        run("the pinned approval model is read and positioned as Rust lays it out", JvmTests::approvalModel);
        run("an approval model Java cannot draw as laid out is not read", JvmTests::approvalModelRefused);
        run("an approval bar replaces only the bar of its own revision", JvmTests::approvalBar);
        run("every approval ink Rust writes has a colour", JvmTests::approvalInks);
        run("approval windows close by approval window, by instance and by resync", JvmTests::approvalWindows);
        run("a window closed and the next opened in one batch waits for the next start", JvmTests::startFromFinishing);
        run("accessibility labels are cut, escaped and kept valid", JvmTests::a11yLabels);
        run("the enabled services that count, and their names", JvmTests::a11yList);
        run("an obscured touch cancels its gesture once", JvmTests::obscuredRule);
        run("a window's presentation words change only on a change, never after a failure or a stop",
                JvmTests::presentationRule);
        // 2026-12-04 A5-6 (spec/15 §9.4, §9.1, §8.3).
        run("paste, clipboard and capture inputs are the bytes Rust decodes", JvmTests::pasteWire);
        run("a paste's text is UTF-16LE, empty and too long are statuses, and it is wiped", JvmTests::clipText);
        run("capture words: a screenshot each time, a recording only on a change, nothing after a stop",
                JvmTests::captureRule);
        run("screen-reader nodes: only reject acts, no word or approval action, lines clipped to the screen",
                JvmTests::a11yNodes);
        // 2026-12-05 A4-6 (spec/15 §7.4-§7.6, §5.4): the in-app browser's relay.
        run("relay frames round-trip", RelayTests::codecRoundTrip);
        run("relay texts: inline up to INLINE_MAX, shared above, each limit exact", RelayTests::codecForms);
        run("relay frames outside a bound are dropped whole", RelayTests::codecBounds);
        run("page texts: ports and the in-place -32600", RelayTests::pageTexts);
        run("origin rule: https per spec/05 4.7, loopback only as opened and with the toggle", RelayTests::originRule);
        run("documents: a new proxy is a new generation, an ended one never returns", RelayTests::generations);
        run(":browser is exactly the package name and :browser", RelayTests::browserProcess);
        run("relay link: a failed control frame or HELLO relinks, a lost COUNT 0 still reaches the background",
                RelayTests::linkCore);
        run("relay budget: page messages wait for the main thread within 64 and 8 MiB", RelayTests::relayBudget);
        run("page rate: 40 messages and 4 MiB a second per tab", RelayTests::pageRate);
        run("origin of a navigation's URL", RelayTests::originOf);
        run("page inputs and texts are the bytes Rust reads and writes", RelayTests::pageWire);
        // 2026-12-05 A4-8 (spec/15 §7.1-§7.4): the in-app browser's frame.
        run("browser texts: b_config to CONFIG to :browser, bounds refused, one-pass fill", BrowserTests::config);
        run("page text in the browser's frame is escaped as yw-core escapes it", BrowserTests::clean);
        run("navigations: https, loopback only with the toggle, every other scheme refused", BrowserTests::verdicts);
        run("typed addresses: https added, IDN to ASCII, whitespace and user names refused", BrowserTests::typed);
        run("the address bar shows the origin only, in full, or no origin", BrowserTests::shown);
        run("downloads: https only, at most 256 MiB", BrowserTests::downloads);
        run("eight tabs at most, the shown tab moves on", BrowserTests::tabList);
        // 2026-12-06 A4-8b review (spec/15 §7.3): the site-data wipe is kept until delivered and marked until done.
        run("site-data wipe: kept until delivered, marked until :browser wiped", BrowserTests::wipe);
        // 2026-12-07 A4-11 (spec/15 §7.1, §7.4): the bookmark frame and input, and the notice's CONFIG flag.
        run("bookmarks: https only, printable ASCII, at most 2048 bytes; the notice flag", BrowserTests::bookmarks);
        // 2026-12-17 (spec/15 §7.1, §18 144): the address bar's suggestions and the visited-site frames.
        run("suggestions: history and marks to CONFIG and back, matched locally, bounded", BrowserTests::suggestions);
        run("visit and forget frames: an https origin, bounded, to main only", RelayTests::siteFrames);
        // 2026-12-11 A7-3 (spec/15 §12.2): the WalletConnect pairing inputs' Java half.
        run("pairing links: wc: only, held once, wiped, no link in any input", RelayTests::pairing);
        run("QR frames: the camera size, the Y plane by its strides, the scanner inputs", RelayTests::qrFrames);
        // 2026-12-08 A6-1 (spec/15 §10): the YubiKey card lane's Java half.
        run("card ops and statuses are Rust's", CardTests::constants);
        run("card frames are taken only in their exact shapes", CardTests::frames);
        run("the management cipher is one ECB block, the CNG vectors", CardTests::cipher);
        // 2026-12-08 A6-3 (spec/15 §10, §18 113 (7)).
        run("the card thread answers each request in its shape", CardLaneTests::served);
        run("a card that leaves is gone and let go", CardLaneTests::gone);
        run("a cancelled running wait ends at once with no answer", CardLaneTests::cancelled);
        run("a full card queue answers busy", CardLaneTests::busy);
        run("the loopback ports speak the loopback's bytes", CardLaneTests::loop);
        run("CCID descriptors and the Yubico kind", CardLaneTests::descriptorsFound);
        run("reader mode only in front during a card step", CardLaneTests::gate);
        run("a card wait from the in-app browser raises the main screen once and returns", CardLaneTests::raise);
        // 2026-12-11 A7-1 (spec/15 §12, spec/13 §4, §7): the WalletConnect relay socket and the Verify P-256 check.
        run("socket ops and statuses are Rust's", SocketTests::constants);
        run("the open request is the bytes Rust writes, read strictly", SocketTests::openFrames);
        run("the upgrade answer passes only with the right accept, upgrade and no extension", SocketTests::upgradeAnswers);
        run("the header block ends at its blank line and never passes 16 KiB", SocketTests::headerBlock);
        run("P-256: the RFC 6979 vector and a fresh key pass, every other input is 0", SocketTests::p256);
        // 2026-12-11 A7-4 (spec/15 §5.1, spec/04 §1.7): the settings' Java half.
        run("scroll memory: back where left, under an overlay once, a tab at its top, a lock forgets",
                SettingsTests::scrollMemory);
        run("log export: plain names only, the list whole or none, copied in order", SettingsTests::logExport);
        System.out.println("jvmTest: " + passed + " passed, " + failed + " failed");
        if (failed != 0 || passed == 0) {
            System.exit(1);
        }
    }

    private interface Body {
        void run();
    }

    private static void run(String name, Body body) {
        try {
            body.run();
            passed++;
        } catch (AssertionError failure) {
            failed++;
            System.out.println("FAIL " + name + ": " + failure.getMessage());
        }
    }

    static void check(boolean condition, String what) {
        if (!condition) {
            throw new AssertionError(what);
        }
    }

    private static void copySpans() {
        for (String kind : new String[] {"value", "copied"}) {
            Object face = Json.parse(utf8("{\"f\":\"" + kind + "\",\"note\":\"Check after pasting\","
                    + "\"lines\":[[[\"head\",true],[\"middle\",false]],[[\"tail\",true]]]}"));
            StringBuilder full = new StringBuilder();
            StringBuilder strong = new StringBuilder();
            UiWire.copySpans(face, (text, bold) -> {
                full.append(text);
                if (bold) {
                    strong.append(text);
                }
            });
            String mark = kind.equals("value") ? " ⧉" : " ✓\nCheck after pasting";
            check(("headmiddle\ntail" + mark).contentEquals(full), kind + " value and mark");
            check("headtail".contentEquals(strong), kind + " emphasis");
        }
    }

    private static void browserButton() {
        check(UiWire.showBrowserButton(true, true, "Open"), "labelled and visible");
        check(!UiWire.showBrowserButton(false, true, "Open"), "another model");
        check(!UiWire.showBrowserButton(true, false, "Open"), "waiting for foreground check");
        check(!UiWire.showBrowserButton(true, true, null), "no CONFIG");
        check(!UiWire.showBrowserButton(true, true, ""), "missing label");
    }

    private static void plainButtons() {
        ButtonRows.PopupState popup = new ButtonRows.PopupState();
        popup.request(3);
        check(!popup.wants(3), "no menu behind the gate");
        popup.front(true);
        check(popup.wants(3), "resume");
        popup.front(false);
        check(!popup.wants(3), "pause");
        popup.request(4);
        popup.front(true);
        check(!popup.wants(3) && popup.wants(4), "resume only the latest menu");
        popup.clear();
        popup.front(false);
        popup.front(true);
        check(!popup.wants(4), "dismissal survives resume");
        check(Arrays.equals(ButtonRows.popup(800, 100, 148, 300), new int[] {148, 300}), "below");
        check(Arrays.equals(ButtonRows.popup(800, 700, 748, 300), new int[] {400, 300}), "above");
        check(Arrays.equals(ButtonRows.popup(320, 120, 168, 600), new int[] {168, 152}), "scroll on fold");
        check(Arrays.equals(ButtonRows.popup(400, -60, -12, 300), new int[] {0, 300}), "offscreen");

        var ctl = new java.util.HashMap<String, Object>();
        ctl.put("c", "button");
        ctl.put("text", "Rename");
        ctl.put("style", "secondary");
        ctl.put("compact", true);
        check(ButtonRows.plain("row", ctl), "compact button");
        ctl.put("compact", false);
        check(ButtonRows.plain("lrow", ctl), "regular button in a labelled row");
        for (String item : new String[] {"menu", "bar", "copy", "hold", "badged"}) {
            check(!ButtonRows.plain(item, ctl), item);
        }
        for (String key : new String[] {"face", "badge"}) {
            ctl.put(key, java.util.Map.of());
            check(!ButtonRows.plain("row", ctl), key);
            ctl.remove(key);
        }
        for (String kind : new String[] {"check", "radio", "edit", "cred", "hold", "progress"}) {
            ctl.put("c", kind);
            check(!ButtonRows.plain("row", ctl), kind);
        }
        ctl.put("c", "button");
        for (String style : new String[] {"primary", "danger", "secondary"}) {
            ctl.put("style", style);
            check(ButtonRows.plain("row", ctl) && !ButtonRows.tab("row", ctl), style);
            check(!ButtonRows.plain("hold", ctl) && !ButtonRows.plain("progress", ctl), "hold and progress");
        }
        for (String style : new String[] {"link", "tab_on", "tab_off", "entry", "entry_on"}) {
            ctl.put("style", style);
            check(!ButtonRows.plain("row", ctl), style);
        }
        for (String style : new String[] {"tab_on", "tab_off"}) {
            ctl.put("style", style);
            ctl.put("badge", java.util.Map.of("mark", "hexagon"));
            check(ButtonRows.tab("row", ctl) && ButtonRows.tab("lrow", ctl), style);
            check(!ButtonRows.tab("menu", ctl) && !ButtonRows.tab("bar", ctl), "only rows");
            ctl.remove("badge");
        }
        ctl.put("style", "secondary");
        ctl.put("text", "two\nlines");
        check(!ButtonRows.plain("row", ctl), "explicit line break");
    }

    private static void tabWidths() {
        int[] chains = {70, 90, 92, 86};
        check(Arrays.equals(ButtonRows.tabWidths(350, 4, 48, chains), chains), "exact fit with badges");
        check(Arrays.equals(ButtonRows.tabWidths(349, 4, 48, chains), new int[] {172, 172}), "one pixel short");
        check(Arrays.equals(ButtonRows.tabWidths(390, 4, 48, chains), new int[] {80, 100, 102, 96}), "unfolded");
        check(Arrays.equals(ButtonRows.tabWidths(304, 4, 48, new int[] {170, 175}), new int[] {150, 150}),
                "long network names wrap inside two targets");
        for (int count : new int[] {5, 8, 9}) {
            int[] settings = new int[count];
            Arrays.fill(settings, 115);
            check(Arrays.equals(ButtonRows.tabWidths(328, 4, 48, settings), new int[] {106, 106, 106}), "settings");
            check(ButtonRows.tabWidths(152, 4, 48, settings).length == 3, "three minimum targets");
            check(ButtonRows.tabWidths(151, 4, 48, settings).length == 2, "too narrow for three");
            check(ButtonRows.tabWidths(99, 4, 48, settings).length == 1, "too narrow for two");
        }
    }

    private static void buttonWidths() {
        int[] wanted = {110, 100, 100, 90};
        check(ButtonRows.columns(204, 4, wanted, 0) == 1, "first too wide");
        check(ButtonRows.columns(204, 4, wanted, 1) == 2, "next two exact fit");
        check(ButtonRows.columns(204, 4, wanted, 3) == 1, "odd last takes full width");
        check(ButtonRows.columns(203, 4, wanted, 1) == 1, "one pixel short");
        check(ButtonRows.columns(205, 4, new int[] {80, 101}, 0) == 1, "second cannot borrow the first's space");
        check(ButtonRows.columns(224, 4, wanted, 0) == 2, "wider window");
        check(ButtonRows.columns(0, 4, wanted, 0) == 1, "no width");
    }

    /** 2026-11-25 A2 device run: W08's held button is relabelled from each model, never rebuilt. */
    private static void heldButtonLabel() {
        Object held = Json.parse(utf8("{\"t\":\"s_model\",\"serial\":3,\"win\":1,\"buttons\":["
                + "{\"b\":\"cancel\",\"label\":\"Cancel\",\"on\":true,\"hold\":false,\"done\":0},"
                + "{\"b\":\"primary\",\"label\":\"1.5 s\",\"on\":true,\"hold\":true,\"done\":500}]}"));
        check("1.5 s".equals(SecretWire.buttonLabel(held, "primary")), "label of the held button");
        check("Cancel".equals(SecretWire.buttonLabel(held, "cancel")), "label of another button");
        check(SecretWire.buttonLabel(held, "reveal") == null && SecretWire.buttonLabel(held, null) == null, "no button");
        check(SecretWire.buttonLabel(Json.parse(utf8("{\"t\":\"s_model\"}")), "primary") == null, "no row");
    }

    /** A secret window's two redrawn parts, as SecretActivity draws them: a part is rebuilt from a model or kept. */
    private static final class FakeWindow {
        final HeldButtons held = new HeldButtons();
        /** The checkbox and two reveals. */
        Object[] body = new Object[0];
        /** Cancel and primary. */
        Object[] row = new Object[0];

        FakeWindow() {
            model();
        }

        void model() {
            if (held.rebuilds(HeldButtons.BODY)) {
                body = new Object[] {new Object(), new Object(), new Object()};
            }
            if (held.rebuilds(HeldButtons.ROW)) {
                row = new Object[] {new Object(), new Object()};
            }
        }

        /** A finger down on {@code button}, whose rectangle is (100, 200)-(300, 250); Rust answers with a model. */
        void down(Object button, int place) {
            check(HeldButtons.DOWN.equals(held.down(button, place, true, 100, 200, 200, 50)), "down");
            model();
        }
    }

    /**
     * 2026-11-26 A2 final review (spec/15 §9.1): the part that holds the button under a finger is kept while models come
     * (the one that answers the down among them), until the last finger on it is gone; the other part is rebuilt.
     */
    private static void heldButtons() {
        // Body: the checkbox and each reveal.
        for (int at = 0; at < 3; at++) {
            FakeWindow window = new FakeWindow();
            Object button = window.body[at];
            Object primary = window.row[1];
            window.down(button, HeldButtons.BODY);
            window.model();
            check(window.body[at] == button, "kept " + at);
            check(window.row[1] != primary, "the row is rebuilt");
            check(HeldButtons.UP.equals(window.held.up(button, 200, 225)), "up " + at);
            window.model();
            check(window.body[at] != button, "rebuilt after up " + at);
        }
        // Row: W08's hold (its body's countdown goes on).
        FakeWindow window = new FakeWindow();
        Object primary = window.row[1];
        Object checkbox = window.body[0];
        window.down(primary, HeldButtons.ROW);
        window.model();
        check(window.row[1] == primary && window.body[0] != checkbox, "the row is kept, the body rebuilt");
        check(HeldButtons.OUT.equals(window.held.cancelled(primary)), "cancel");
        window.model();
        check(window.row[1] != primary, "rebuilt after a cancel");
        // A second finger: the part stays until both are gone.
        window = new FakeWindow();
        Object reveal = window.body[1];
        checkbox = window.body[0];
        window.down(reveal, HeldButtons.BODY);
        window.down(checkbox, HeldButtons.BODY);
        check(HeldButtons.UP.equals(window.held.up(checkbox, 200, 225)), "second finger up");
        window.model();
        check(window.body[1] == reveal, "the first finger is still on its reveal");
        check(HeldButtons.OUT.equals(window.held.moved(reveal, 200, 300)), "the first finger leaves");
        window.model();
        check(window.body[1] != reveal, "rebuilt");
        // Fingers in both parts.
        window = new FakeWindow();
        reveal = window.body[2];
        window.down(reveal, HeldButtons.BODY);
        primary = window.row[0];
        window.down(primary, HeldButtons.ROW);
        window.model();
        check(window.body[2] == reveal && window.row[0] == primary, "both kept");
        window.held.clear();
        window.model();
        check(window.body[2] != reveal && window.row[0] != primary, "hidden: nothing is held");
    }

    /** The edges of a touch: up on the button, out once when the finger left or was cancelled, nothing when disabled. */
    private static void heldButtonEdges() {
        HeldButtons held = new HeldButtons();
        Object button = new Object();
        check(held.down(button, HeldButtons.BODY, false, 100, 200, 200, 50) == null, "disabled");
        check(held.up(button, 200, 225) == null && held.rebuilds(HeldButtons.BODY), "a disabled touch sends nothing");
        // The rectangle is the one at the down; its edges belong to it.
        for (float[] at : new float[][] {{100, 200}, {300, 250}, {200, 225}}) {
            held.down(button, HeldButtons.BODY, true, 100, 200, 200, 50);
            check(held.moved(button, at[0], at[1]) == null && !held.rebuilds(HeldButtons.BODY), "on it");
            check(HeldButtons.UP.equals(held.up(button, at[0], at[1])), "up on it");
        }
        for (float[] at : new float[][] {{99, 225}, {301, 225}, {200, 199}, {200, 251}}) {
            held.down(button, HeldButtons.BODY, true, 100, 200, 200, 50);
            check(HeldButtons.OUT.equals(held.up(button, at[0], at[1])), "up beside it");
            held.down(button, HeldButtons.BODY, true, 100, 200, 200, 50);
            check(HeldButtons.OUT.equals(held.moved(button, at[0], at[1])), "left");
            check(held.moved(button, 200, 225) == null, "coming back is nothing");
            check(held.up(button, 200, 225) == null && held.cancelled(button) == null, "out is sent once");
        }
        held.down(button, HeldButtons.ROW, true, 0, 0, 10, 10);
        check(HeldButtons.OUT.equals(held.cancelled(button)) && held.cancelled(button) == null, "cancelled once");
        check(held.up(new Object(), 0, 0) == null && held.moved(new Object(), 0, 0) == null, "another button");
    }

    /** 2026-11-26 A2 final review (spec/15 §9.2): rollover typing, pointer by pointer. */
    private static void keyTracker() {
        KeyTracker keys = new KeyTracker();
        // One finger: typed on its own key only.
        keys.down(0, 0, 3, 'r');
        check(keys.isDown(0, 3) && !keys.isDown(0, 2), "down");
        check(keys.up(0, 0, 3) == 'r' && keys.up(0, 0, 3) == KeyTracker.NONE, "typed once");
        keys.down(0, 0, 3, 'r');
        check(keys.up(0, 0, 4) == KeyTracker.NONE && !keys.isDown(0, 3), "released elsewhere");
        keys.down(0, 0, 3, 'r');
        check(keys.up(0, -1, -1) == KeyTracker.NONE, "released on no key");
        // Rollover: the second finger goes down before the first is up; either may go up first.
        keys.down(0, 0, 0, 'q');
        check(Arrays.equals(keys.rollover(), new int[] {'q'}), "the first key is typed at the second's down");
        keys.down(1, 1, 8, 'l');
        check(keys.up(0, 0, 0) == KeyTracker.NONE, "the first finger's up types nothing more");
        check(keys.up(1, 1, 8) == 'l', "the second key at its own up");
        keys.down(0, 0, 0, 'q');
        keys.rollover();
        keys.down(1, 1, 8, 'l');
        check(keys.up(1, 1, 8) == 'l' && keys.up(0, 0, 0) == KeyTracker.NONE, "the second finger up first");
        // A third finger, and a pointer id used again.
        keys.down(0, 0, 0, 'q');
        keys.rollover();
        keys.down(1, 0, 1, 'w');
        check(Arrays.equals(keys.rollover(), new int[] {'w'}), "only what is not typed yet");
        keys.down(2, 0, 2, 'e');
        keys.down(2, 0, 4, 't');
        check(keys.rollover().length == 1 && keys.rollover().length == 0, "one key per finger, once");
        keys.down(0, 0, 0, 'q');
        keys.clear();
        check(keys.up(0, 0, 0) == KeyTracker.NONE && keys.rollover().length == 0, "cancelled");
    }

    /** 2026-11-26 A2 final review (spec/15 §9.1): the rows get lower, then the content gives way; never the bands. */
    private static void keyHeight() {
        check(KeyLayout.keyHeight(Integer.MAX_VALUE, 4, 2f) == 104f, "full");
        check(KeyLayout.keyHeight(800, 4, 2f) == 104f, "full with a small content");
        // 560 px = 280 dp, 8 dp of them the padding: the content keeps 112 dp, the rows share 160 dp.
        check(KeyLayout.keyHeight(560, 4, 2f) == 80f, "shared");
        check(KeyLayout.keyHeight(300, 4, 2f) == 60f, "lowest");
        check(KeyLayout.keyHeight(200, 4, 2f) == 46f, "what there is");
        check(KeyLayout.keyHeight(0, 4, 2f) == 0f, "none");
        check(KeyLayout.keyHeight(100, 0, 2f) == 104f, "no rows");
        for (int room = 0; room < 2000; room += 7) {
            float height = KeyLayout.keyHeight(room, 4, 2.625f);
            check(height >= 0 && height <= 52 * 2.625f, "bounds at " + room);
            check(height * 4 + 8 * 2.625f <= Math.max(room, 8 * 2.625f) + 0.01f, "fits at " + room);
        }
    }

    /** 2026-11-26 A3-0b: the bands' step (spec/15 §9.1). */
    private static void bandFit() {
        int[] asked = new int[1];
        BandFit.Bands bands = percent -> {
            asked[0] = percent;
            return 7 * percent;
        };
        check(BandFit.percent(10000, bands) == 100 && asked[0] == 100, "room");
        check(BandFit.percent(700, bands) == 100, "exactly");
        check(BandFit.percent(699, bands) == 90 && asked[0] == 90, "one px short");
        check(BandFit.percent(350, bands) == 50 && BandFit.percent(349, bands) == 40, "half");
        check(BandFit.percent(280, bands) == 40 && asked[0] == 40, "lowest");
        check(BandFit.percent(0, bands) == 40 && asked[0] == 40, "never below the lowest");
        for (int room = 280; room < 1000; room++) {
            int percent = BandFit.percent(room, bands);
            check(7 * percent <= room && asked[0] == percent, "fits at " + room);
            check(percent == 100 || 7 * (percent + BandFit.STEP) > room, "no smaller than needed at " + room);
        }
        check(BandFit.textSize(64f, 100, 2f) == 64f && BandFit.textSize(64f, 50, 2f) == 32f, "scaled");
        check(BandFit.textSize(28f, 40, 2f) == 18f, "not below 9 dp");
        check(BandFit.textSize(16f, 40, 2f) == 16f, "a smaller font stays");
    }

    /** 2026-11-25 A2-7: the same bytes as yw-android secret_wire's and secret_keys' tests. */
    private static void secretInputs() {
        check(SecretWire.field(1, 0) == 0x100, "field token");
        check(SecretWire.field(7, 2) == 0x702, "field token 2");
        check(SecretWire.field(5, SecretWire.TARGET_PICK) == 0x540, "pick token");
        check(SecretWire.field(0, 0) == -1 && SecretWire.field(SecretWire.WIN_MAX + 1, 0) == -1, "no window");
        check(SecretWire.field(1, 256) == -1 && SecretWire.field(1, -1) == -1, "no target");
        check(SecretWire.field(SecretWire.WIN_MAX, 0x3f) == 0x7fffff3f, "largest token");
        check(Arrays.equals(
                        SecretWire.ready(4, 2, true, Wire.factsMembers(29, "2021-01-01", true, false) + "," + Wire.a11yMembers(0, java.util.List.of())),
                        utf8("{\"t\":\"s_ready\",\"serial\":4,\"win\":2,\"secure\":true,\"sdk\":29,\"patch\":\"2021-01-01\","
                                + "\"adb\":true,\"adbw\":false,\"a11yn\":0,\"a11y\":[]}")),
                "ready");
        // 2026-11-28 A5-1: the facts again and an obscured touch (secret_wire::tests::the_java_inputs).
        check(text(SecretWire.facts(2, Wire.factsMembers(36, "2026-10-01", false, false) + ","
                                + Wire.a11yMembers(2, java.util.List.of("Rea\u202eder", ""))))
                        .equals("{\"t\":\"s_facts\",\"win\":2,\"sdk\":36,\"patch\":\"2026-10-01\",\"adb\":false,"
                                + "\"adbw\":false,\"a11yn\":2,\"a11y\":[\"Rea\\u202eder\",\"\"]}"),
                "facts again");
        check(Arrays.equals(SecretWire.obscured(2), utf8("{\"t\":\"s_obscured\",\"win\":2}")), "obscured");
        // 2026-12-03 A3-13f: the trusted-presentation listener (secret_wire::tests::the_java_inputs).
        check(Arrays.equals(SecretWire.present(2, Presentation.ON), utf8("{\"t\":\"s_present\",\"win\":2,\"e\":\"on\"}")),
                "present on");
        check(Arrays.equals(SecretWire.present(2, Presentation.OFF), utf8("{\"t\":\"s_present\",\"win\":2,\"e\":\"off\"}")),
                "present off");
        check(Arrays.equals(SecretWire.present(2, Presentation.FAIL),
                utf8("{\"t\":\"s_present\",\"win\":2,\"e\":\"fail\"}")), "present fail");
        check(Arrays.equals(
                        SecretWire.button(2, "reveal", 1, "down"),
                        utf8("{\"t\":\"s_btn\",\"win\":2,\"b\":\"reveal\",\"i\":1,\"e\":\"down\"}")),
                "button");
        check(Arrays.equals(SecretWire.focus(2, false), utf8("{\"t\":\"s_focus\",\"win\":2,\"on\":false}")), "focus");
        check(Arrays.equals(SecretWire.back(2), utf8("{\"t\":\"s_back\",\"win\":2}")), "back");
        check(Arrays.equals(SecretWire.gone(4, 2), utf8("{\"t\":\"s_gone\",\"serial\":4,\"win\":2}")), "gone");
        // The facts input still has its own bytes (Wire.facts over the same members).
        check(Arrays.equals(
                        Wire.facts(29, "2021-01-01", true, false),
                        ascii("{\"t\":\"facts\",\"sdk\":29,\"patch\":\"2021-01-01\",\"adb\":true,\"adbw\":false}")),
                "facts");
    }

    /** 2026-11-28 A5-1 (spec/15 §8.3): Wire.a11yMembers and its label rules. */
    private static void a11yLabels() {
        check(Wire.a11yMembers(0, java.util.List.of()).equals("\"a11yn\":0,\"a11y\":[]"), "none");
        check(Wire.a11yMembers(0, null).equals("\"a11yn\":null,\"a11y\":[]"), "unreadable");
        check(Wire.a11yMembers(1, java.util.List.of("a", "b")).equals("\"a11yn\":null,\"a11y\":[]"), "count below");
        check(Wire.a11yMembers(6, java.util.List.of("A", "B", "C", "D", "E", "F"))
                .equals("\"a11yn\":6,\"a11y\":[\"A\",\"B\",\"C\",\"D\"]"), "four labels");
        check(Wire.a11yMembers(500, java.util.List.of()).equals("\"a11yn\":99,\"a11y\":[]"), "count capped");
        // Quotes, backslashes, controls and non-ASCII as \\u escapes; ASCII as it is.
        check(Wire.escapeLabel("a\"b\\c\n\u202e\u00e9").equals("a\\u0022b\\u005cc\\u000a\\u202e\\u00e9"), "escapes");
        // A pair stays a pair; a lone surrogate becomes U+FFFD.
        check(Wire.escapeLabel("\ud83d\ude00").equals("\\ud83d\\ude00"), "pair");
        check(Wire.escapeLabel("x\ud83d").equals("x\\ufffd"), "lone high");
        check(Wire.escapeLabel("\ude00y").equals("\\ufffdy"), "lone low");
        // 2026-11-29 A5-1 review: whole code points until the UTF-8 length passes 48 bytes (one past what Rust keeps, so
        // Rust sees the cut and draws "\u2026"; yw-android interim::tests::a_label_rust_must_cut_arrives_longer has the same
        // labels); before, 32 code points, so a 40-letter label lost 8 letters with no mark.
        String long40 = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN";
        check(Wire.escapeLabel(long40).equals(long40), "40 letters whole");
        String x48 = "x".repeat(48);
        check(Wire.escapeLabel(x48).equals(x48), "48 letters whole");
        check(Wire.escapeLabel("x".repeat(60)).equals("x".repeat(49)), "one letter past 48 bytes");
        check(Wire.escapeLabel("\uac00".repeat(20)).equals("\\uac00".repeat(17)), "17th syllable passes 48 bytes");
        StringBuilder pairs = new StringBuilder();
        for (int at = 0; at < 40; at++) {
            pairs.append("\ud83d\ude00");
        }
        check(Wire.escapeLabel(pairs.toString()).length() == 13 * 12, "13 pairs: 52 bytes");
        check(Wire.escapeLabel("\u0007".repeat(60)).equals("\\u0007".repeat(49)), "controls: 49 bytes");
        check(Wire.escapeLabel(null).isEmpty(), "null");
    }

    /** 2026-11-28 A5-1 (spec/15 §8.3): A11yList joins the manager's list and the setting. */
    private static void a11yList() {
        check("p.q/p.q.S".equals(A11yList.normalize("p.q/.S")), "short form");
        check("p/x.S".equals(A11yList.normalize(" p/x.S ")), "long form");
        check(A11yList.normalize("nothing") == null && A11yList.normalize("/x") == null
                && A11yList.normalize("p/") == null && A11yList.normalize("a/b/c") == null, "not components");
        java.util.function.Function<String, A11yList.Entry> none = component -> null;
        check(A11yList.members(null, "p/.S", none).equals("\"a11yn\":null,\"a11y\":[]"), "no list");
        check(A11yList.members(java.util.List.of(), null, none).equals("\"a11yn\":0,\"a11y\":[]"), "nothing on");
        A11yList.Entry talkback = new A11yList.Entry("sys/sys.T", true, "TalkBack");
        A11yList.Entry reader = new A11yList.Entry("evil/evil.R", false, "Reader");
        // A system service does not count; a user one does, named (its tool declaration is never read).
        check(A11yList.members(java.util.List.of(talkback, reader), "sys/.T:evil/.R", none)
                .equals("\"a11yn\":1,\"a11y\":[\"Reader\"]"), "system skipped");
        // Unknown system flag counts; no label is "".
        check(A11yList.members(java.util.List.of(new A11yList.Entry(null, null, null)), "", none)
                .equals("\"a11yn\":1,\"a11y\":[\"\"]"), "unknown counts");
        // A component only the setting names: looked up; unreadable counts unnamed; a system one does not count.
        check(A11yList.members(java.util.List.of(), "hidden/.H", none).equals("\"a11yn\":1,\"a11y\":[\"\"]"), "hidden");
        check(A11yList.members(java.util.List.of(), "sys/.T", component -> talkback)
                .equals("\"a11yn\":0,\"a11y\":[]"), "hidden system");
        check(A11yList.members(java.util.List.of(), "evil/.R", component -> reader)
                .equals("\"a11yn\":1,\"a11y\":[\"Reader\"]"), "hidden user");
        // A setting part that is no component counts (fail toward the warning); empty parts do not.
        check(A11yList.members(java.util.List.of(), "garbage::", none).equals("\"a11yn\":1,\"a11y\":[\"\"]"), "garbage");
    }

    /** 2026-11-28 A5-1 (spec/15 §8.2): Obscured, the secret windows' rule. */
    private static void obscuredRule() {
        Obscured rule = new Obscured();
        int move = 2;
        int up = 1;
        check(rule.step(Obscured.ACTION_DOWN, 0) == Obscured.Step.PASS, "clean down");
        check(rule.step(move, 0) == Obscured.Step.PASS, "clean move");
        check(rule.step(move, Obscured.FLAG_PARTIALLY_OBSCURED) == Obscured.Step.CANCEL, "cut mid-gesture");
        check(rule.step(move, 0) == Obscured.Step.DROP, "rest dropped");
        check(rule.step(up, Obscured.FLAG_OBSCURED) == Obscured.Step.DROP, "cancelled once");
        check(rule.step(Obscured.ACTION_DOWN, Obscured.FLAG_OBSCURED) == Obscured.Step.CANCEL, "obscured down");
        check(rule.step(up, 0) == Obscured.Step.DROP, "its up dropped");
        check(rule.step(Obscured.ACTION_DOWN, 0) == Obscured.Step.PASS, "next gesture clean");
        check(rule.step(up, 0x4) == Obscured.Step.PASS, "other flags pass");
    }

    /**
     * 2026-12-03 A3-13f (spec/15 §8.2, §18 93): Presentation, the trusted-presentation listener's words. Never reported
     * sends nothing (Rust keeps an API 35+ window covered until "on"); each change once; a failure once and nothing
     * after it; nothing after the window stopped it (a callback already posted when it closed).
     */
    private static void presentationRule() {
        check(Presentation.SDK == 35 && Presentation.MIN_ALPHA == 1f && Presentation.MIN_FRACTION == 1f
                && Presentation.STABLE_MS == 500, "thresholds");
        Presentation shown = new Presentation();
        check("off".equals(shown.reported(false)), "covered first");
        check(shown.reported(false) == null, "the same again");
        check("on".equals(shown.reported(true)), "shown");
        check(shown.reported(true) == null, "the same again");
        check("off".equals(shown.reported(false)), "covered again");
        check("fail".equals(shown.failed()), "failed");
        check(shown.failed() == null && shown.reported(true) == null, "nothing after a failure");
        Presentation first = new Presentation();
        check("on".equals(first.reported(true)), "first on");
        first.stop();
        check(first.reported(false) == null && first.failed() == null, "nothing after a stop");
        Presentation never = new Presentation();
        never.stop();
        check(never.reported(true) == null, "a late callback of a closed window");
    }

    /** A secret window as the registry sees it (no Activity). */
    private static final class FakeWin implements SecretWindows.Win {
        final long serial;
        final int win;
        boolean closed;

        FakeWin(long serial, int win) {
            this.serial = serial;
            this.win = win;
        }

        @Override
        public long serial() {
            return serial;
        }

        @Override
        public int win() {
            return win;
        }

        @Override
        public void closeFromRust() {
            closed = true;
        }
    }

    /**
     * 2026-11-25 A2-7 review (spec/15 §9.1): every live window is kept; a session with a window live or starting is not
     * started again; s_close closes all of a session's windows, s_close_win one, s_keep every window it does not name,
     * and a model goes to the window it names.
     */
    private static void secretWindows() {
        SecretWindows<FakeWin> windows = new SecretWindows<>();
        // Asked with no started Activity: pending, started later once.
        check(!windows.launch(4, false) && windows.takePending() == 4 && windows.takePending() == -1, "pending");
        check(windows.launch(4, true), "first launch");
        check(!windows.launch(4, true), "starting: not again");
        FakeWin first = new FakeWin(4, 1);
        windows.created(first);
        check(!windows.launch(4, true), "live: not again");
        // A duplicate (made before this fix could stop it): s_close_win closes it alone; the first one keeps its models.
        FakeWin duplicate = new FakeWin(4, 2);
        windows.created(duplicate);
        windows.closeWin(4, 2);
        check(duplicate.closed && !first.closed, "close_win closes that window only");
        windows.destroyed(duplicate);
        check(windows.find(4, 1) == first && windows.find(4, 2) == null && windows.find(5, 1) == null, "find");
        // s_close: every window of the session; a window still starting for it closes itself.
        FakeWin other = new FakeWin(4, 3);
        windows.created(other);
        windows.close(4);
        check(first.closed && other.closed && windows.wasClosed(4), "close closes every window of the session");
        check(!windows.launch(4, true), "a closed session is not started");
        windows.destroyed(first);
        windows.destroyed(other);
        check(windows.liveCount() == 0, "none live");
        // s_keep (a resync after a lost s_close): every window not named closes; win 0 keeps a session's windows.
        FakeWin stale = new FakeWin(7, 4);
        FakeWin open = new FakeWin(8, 5);
        FakeWin twin = new FakeWin(8, 6);
        windows.created(stale);
        windows.created(open);
        windows.created(twin);
        check(windows.launch(9, true), "asked 9");
        windows.keep(java.util.List.of(new long[] {8, 5}));
        check(stale.closed && windows.wasClosed(7), "an unnamed session closes");
        check(!open.closed && twin.closed && !windows.wasClosed(8), "a duplicate of a named session closes alone");
        check(windows.wasClosed(9), "an unnamed starting session closes itself when made");
        FakeWin asked = new FakeWin(10, 7);
        windows.created(asked);
        windows.keep(java.util.List.of(new long[] {10, 0}));
        check(!asked.closed && open.closed, "win 0 keeps the asked session's windows");
        windows.keep(java.util.List.of());
        check(asked.closed, "an empty keep closes every window");
        // The frame Rust's secret_wire::keep_frame writes.
        Object frame = Json.parse(utf8("{\"t\":\"s_keep\",\"wins\":[{\"serial\":8,\"win\":5},{\"serial\":10,\"win\":0}]}"));
        java.util.List<long[]> kept = SecretWire.kept(frame);
        check(kept.size() == 2 && kept.get(0)[0] == 8 && kept.get(0)[1] == 5 && kept.get(1)[1] == 0, "kept");
        check(SecretWire.kept(Json.parse(utf8("{\"t\":\"s_keep\",\"wins\":[{\"serial\":-1,\"win\":0}]}"))).isEmpty(),
                "an unreadable entry keeps nothing");
        // 2026-11-27 A3-5 review (spec/15 §9.1): a window made for an asked session lives; one the system restored after
        // a process kill does not, even when its old serial is the one the new process asks for (both count from 1).
        SecretWindows<FakeWin> fresh = new SecretWindows<>();
        check(fresh.launch(1, true) && fresh.admits(1, false), "an asked window lives");
        check(!fresh.admits(1, true), "a restored window with the asked serial does not");
        check(!fresh.admits(2, true), "nor one with a serial nobody asked for");
        check(!fresh.admits(-1, false), "nor one without a serial");
        fresh.close(1);
        check(!fresh.admits(1, false), "nor one of a closed session");
    }

    /** 2026-12-11 A7-2 (spec/15 §12.1): the short foreground service of a WalletConnect answer. */
    private static void wcServiceRule() {
        WcServiceRule rule = new WcServiceRule();
        check(!rule.keep(0), "nothing runs before a start");
        long first = rule.start(1_000);
        check(rule.keep(1_000) && rule.keep(1_000 + WcServiceRule.CAP_MS - 1), "runs for three minutes");
        check(!rule.keep(1_000 + WcServiceRule.CAP_MS), "never past three minutes");
        check(!rule.keep(999), "nor before its start");
        rule.end();
        check(!rule.keep(1_001), "Rust's end ends it");
        check(!rule.capped(first), "an ended start's cap ends nothing more");
        long second = rule.start(5_000);
        check(!rule.capped(first), "an earlier start's cap never ends a later one");
        check(rule.keep(5_001), "the later start runs");
        check(rule.capped(second), "its own cap ends it");
        check(!rule.keep(5_002), "ended by its cap");
        rule.start(9_000);
        rule.end();
        rule.end();
        check(!rule.keep(9_001), "an end is idempotent");
        check(WcServiceRule.CAP_MS == 180_000L, "three minutes");
        // 2026-12-11 A7-2 review: a repeated start (a resync) while the service runs keeps the first start's cap.
        WcServiceRule repeat = new WcServiceRule();
        long once = repeat.start(10_000, false);
        check(once != 0, "a first start is numbered");
        check(repeat.start(100_000, true) == 0, "a start while it runs and is wanted is a repeat");
        check(!repeat.keep(10_000 + WcServiceRule.CAP_MS), "the repeat did not push the three minutes on");
        check(repeat.capped(once), "the first start's cap still ends it");
        check(repeat.start(200_000, true) != 0, "once ended, a start while the old one stops is a new start");
        repeat.end();
        check(repeat.start(300_000, false) != 0, "with nothing running, every start is new");
    }

    /** 2026-11-25 A2-8 (spec/15 §5.4): hidden from back until Rust's shown of the last front; an older one does not show. */
    private static void frontGate() {
        FrontGate gate = new FrontGate();
        check(!gate.hidden(), "shown at start");
        check(gate.front() == 1 && gate.shown(1), "first front");
        gate.back();
        check(gate.hidden(), "hidden from back");
        check(!gate.shown(1), "a resync's shown of the earlier front");
        check(gate.front() == 2, "second front");
        check(!gate.shown(1) && gate.hidden(), "still the earlier one");
        check(gate.shown(2) && !gate.hidden(), "its own front");
        check(gate.shown(1), "an old one later changes nothing");
    }

    /** 2026-11-25 A2-7 (spec/15 §9.2): the four text layers hold exactly printable ASCII; words and letters a-z. */
    private static void keyLayout() {
        java.util.Set<Integer> text = new java.util.TreeSet<>();
        for (int layer = KeyLayout.LOWER; layer <= KeyLayout.MORE; layer++) {
            for (int[] row : KeyLayout.rows("text", layer)) {
                for (int code : row) {
                    if (KeyLayout.sends(code)) {
                        text.add(code);
                    } else {
                        check(code == KeyLayout.SHIFT || code == KeyLayout.SYMBOLS || code == KeyLayout.LETTERS, "layer key");
                    }
                    check(!KeyLayout.label(code, layer).isEmpty(), "label");
                }
            }
        }
        java.util.Set<Integer> expected = new java.util.TreeSet<>();
        for (int unit = 0x20; unit <= 0x7e; unit++) {
            expected.add(unit);
        }
        expected.add(KeyLayout.BACKSPACE);
        expected.add(KeyLayout.ENTER);
        check(text.equals(expected), "text layers: " + text);
        java.util.Set<Integer> words = new java.util.TreeSet<>();
        for (int[] row : KeyLayout.rows("words", 0)) {
            for (int code : row) {
                words.add(code);
            }
        }
        java.util.Set<Integer> letters = new java.util.TreeSet<>();
        for (int[] row : KeyLayout.rows("letters", 0)) {
            for (int code : row) {
                letters.add(code);
            }
        }
        java.util.Set<Integer> az = new java.util.TreeSet<>();
        for (int unit = 'a'; unit <= 'z'; unit++) {
            az.add(unit);
        }
        az.add(KeyLayout.BACKSPACE);
        az.add(KeyLayout.ENTER);
        check(letters.equals(az), "letters: " + letters);
        az.add(KeyLayout.SPACE);
        check(words.equals(az), "words: " + words);
        int[][] rows = KeyLayout.rows("words", 0);
        check(rows.length == 4 && Arrays.equals(rows[2], new int[] {
                'z', 'x', 'c', 'v', 'b', 'n', 'm', KeyLayout.BACKSPACE}), "centred third row");
        check(Arrays.equals(rows[3], new int[] {KeyLayout.SPACE, KeyLayout.ENTER}), "space and enter");
        check(KeyLayout.rows("none", 0).length == 0 && KeyLayout.rows(null, 0).length == 0, "none");
        check(KeyLayout.next(KeyLayout.LOWER, KeyLayout.SHIFT) == KeyLayout.UPPER, "shift");
        check(KeyLayout.next(KeyLayout.UPPER, KeyLayout.SHIFT) == KeyLayout.LOWER, "shift back");
        check(KeyLayout.next(KeyLayout.LOWER, KeyLayout.SYMBOLS) == KeyLayout.SYMBOL, "symbols");
        check(KeyLayout.next(KeyLayout.SYMBOL, KeyLayout.SHIFT) == KeyLayout.MORE, "more");
        check(KeyLayout.next(KeyLayout.MORE, KeyLayout.SHIFT) == KeyLayout.SYMBOL, "more back");
        check(KeyLayout.next(KeyLayout.MORE, KeyLayout.LETTERS) == KeyLayout.LOWER, "letters");
        check(KeyLayout.next(KeyLayout.UPPER, 'A') == KeyLayout.UPPER, "a key keeps the layer");
        // Labels are characters or symbols: no Hangul, no letters beyond the keyboard's own glyphs.
        for (int code = 0x20; code <= 0x7e; code++) {
            check(KeyLayout.label(code, 0).length() == 1, "label of " + code);
        }
    }

    /**
     * 2026-11-27 A3-3 (spec/15 §9.2): the {@code url} mode's layers reached from its letters hold every printable ASCII
     * unit; its URL layer (one key from the letters) holds the digits and every non-letter character of a URL (RFC 3986
     * unreserved, reserved and {@code %}); the text mode is unchanged.
     */
    private static void urlLayout() {
        java.util.Set<Integer> all = new java.util.TreeSet<>();
        java.util.Set<Integer> seen = new java.util.TreeSet<>();
        java.util.ArrayDeque<Integer> todo = new java.util.ArrayDeque<>();
        todo.add(KeyLayout.LOWER);
        while (!todo.isEmpty()) {
            int layer = todo.poll();
            if (!seen.add(layer)) {
                continue;
            }
            for (int[] row : KeyLayout.rows("url", layer)) {
                for (int code : row) {
                    check(!KeyLayout.label(code, layer).isEmpty(), "label");
                    if (KeyLayout.sends(code)) {
                        all.add(code);
                    } else {
                        todo.add(KeyLayout.next(layer, code));
                    }
                }
            }
        }
        java.util.Set<Integer> expected = new java.util.TreeSet<>();
        for (int unit = 0x20; unit <= 0x7e; unit++) {
            expected.add(unit);
        }
        expected.add(KeyLayout.BACKSPACE);
        expected.add(KeyLayout.ENTER);
        check(all.equals(expected), "url layers: " + all);
        check(KeyLayout.next(KeyLayout.LOWER, KeyLayout.URLS) == KeyLayout.URL, "to the URL layer");
        check(KeyLayout.next(KeyLayout.URL, KeyLayout.SHIFT) == KeyLayout.SYMBOL, "URL shift");
        check(KeyLayout.next(KeyLayout.URL, KeyLayout.LETTERS) == KeyLayout.LOWER, "URL letters");
        java.util.Set<Integer> url = new java.util.TreeSet<>();
        for (int[] row : KeyLayout.rows("url", KeyLayout.URL)) {
            for (int code : row) {
                url.add(code);
            }
        }
        for (char wanted : "0123456789-._~:/?#[]@!$&'()*+,;=%".toCharArray()) {
            check(url.contains((int) wanted), "URL layer has " + wanted);
        }
        boolean hasUrls = false;
        for (int[] row : KeyLayout.rows("url", KeyLayout.LOWER)) {
            for (int code : row) {
                hasUrls |= code == KeyLayout.URLS;
            }
        }
        check(hasUrls, "the letters lead to the URL layer");
        for (int[] row : KeyLayout.rows("text", KeyLayout.LOWER)) {
            for (int code : row) {
                check(code != KeyLayout.URLS, "the text mode has no URL key");
            }
        }
        check(KeyLayout.rows("text", KeyLayout.URL).length == 4, "text mode's default layer for an unknown one");
    }

    /** Every unit sent from the layers of {@code mode} reached from its first layer. */
    private static java.util.Set<Integer> reachable(String mode) {
        java.util.Set<Integer> all = new java.util.TreeSet<>();
        java.util.Set<Integer> seen = new java.util.TreeSet<>();
        java.util.ArrayDeque<Integer> todo = new java.util.ArrayDeque<>();
        todo.add(KeyLayout.LOWER);
        while (!todo.isEmpty()) {
            int layer = todo.poll();
            if (!seen.add(layer)) {
                continue;
            }
            for (int[] row : KeyLayout.rows(mode, layer)) {
                for (int code : row) {
                    check(!KeyLayout.label(code, layer).isEmpty(), "label");
                    if (KeyLayout.sends(code)) {
                        all.add(code);
                    } else {
                        check(code == KeyLayout.SHIFT, mode + ": only shift changes the layer");
                        todo.add(KeyLayout.next(layer, code));
                    }
                }
            }
        }
        return all;
    }

    private static java.util.Set<Integer> units(String chars) {
        java.util.Set<Integer> set = new java.util.TreeSet<>();
        for (char unit : chars.toCharArray()) {
            set.add((int) unit);
        }
        set.add(KeyLayout.BACKSPACE);
        set.add(KeyLayout.ENTER);
        return set;
    }

    /** 2026-12-09 A6-4 (spec/15 §9.2, §10): the card PIN windows' keyboard. */
    private static void pinLayout() {
        check(KeyLayout.first("pin") == KeyLayout.PIN, "opens on the pad");
        check(KeyLayout.first("text") == KeyLayout.LOWER, "others unchanged");
        int[][] pad = KeyLayout.rows("pin", KeyLayout.PIN);
        check(Arrays.equals(pad[0], new int[] {'1', '2', '3'}), "pad top row");
        java.util.Set<Integer> all = new java.util.TreeSet<>();
        java.util.Set<Integer> seen = new java.util.TreeSet<>();
        java.util.ArrayDeque<Integer> todo = new java.util.ArrayDeque<>();
        todo.add(KeyLayout.first("pin"));
        while (!todo.isEmpty()) {
            int layer = todo.poll();
            if (!seen.add(layer)) {
                continue;
            }
            for (int[] row : KeyLayout.rows("pin", layer)) {
                for (int code : row) {
                    check(!KeyLayout.label(code, layer).isEmpty(), "label");
                    if (KeyLayout.sends(code)) {
                        all.add(code);
                    } else {
                        todo.add(KeyLayout.next(layer, code));
                    }
                }
            }
        }
        java.util.Set<Integer> expected = new java.util.TreeSet<>();
        for (int unit = 0x20; unit <= 0x7e; unit++) {
            expected.add(unit);
        }
        expected.add(KeyLayout.BACKSPACE);
        expected.add(KeyLayout.ENTER);
        check(all.equals(expected), "pin: " + all);
        check(seen.contains(KeyLayout.PIN) && seen.contains(KeyLayout.LOWER), "pad and letters reachable");
        // The pad is reachable back from the letters.
        boolean back = false;
        for (int[] row : KeyLayout.rows("pin", KeyLayout.LOWER)) {
            for (int code : row) {
                back |= code == KeyLayout.DIGITS;
            }
        }
        check(back, "letters lead back to the pad");
    }

    /**
     * 2026-11-27 A3-5 (spec/15 §9.2): the private-key keyboards hold exactly the characters their field keeps (the
     * engine's charsets {@code PrivateKeyHex}, {@code Base58}, {@code KeyText}; after the lowercasing of
     * {@code PrivateKeyHex}, which also takes {@code A}-{@code F}) with Backspace and Enter, and nothing else.
     */
    private static void keyModes() {
        check(reachable("hex").equals(units("0123456789abcdefx")), "hex: " + reachable("hex"));
        check(Arrays.deepEquals(KeyLayout.rows("hex", KeyLayout.LOWER), KeyLayout.rows("hex", KeyLayout.UPPER)),
                "hex has one layer");
        for (String mode : new String[] {"words", "hex", "base58"}) {
            for (int layer : new int[] {KeyLayout.LOWER, KeyLayout.UPPER}) {
                int[][] rows = KeyLayout.rows(mode, layer);
                for (int[] row : rows) {
                    check(row.length > 1 && Arrays.stream(row).map(KeyLayout::span).sum() <= 10, mode + " row");
                }
                int[] last = rows[rows.length - 1];
                check(last[last.length - 1] == KeyLayout.ENTER, mode + " enter");
            }
        }
        String base58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        check(reachable("base58").equals(units(base58)), "base58: " + reachable("base58"));
        StringBuilder key = new StringBuilder(" [],");
        for (char unit = '0'; unit <= '9'; unit++) {
            key.append(unit);
        }
        for (char unit = 'a'; unit <= 'z'; unit++) {
            key.append(unit).append(Character.toUpperCase(unit));
        }
        check(reachable("key").equals(units(key.toString())), "key: " + reachable("key"));
        // The digits stay on top in both letter layers.
        for (String mode : new String[] {"base58", "key"}) {
            check(Arrays.equals(KeyLayout.rows(mode, KeyLayout.LOWER)[0], KeyLayout.rows(mode, KeyLayout.UPPER)[0]),
                    mode + " digits on both layers");
        }
        // The other modes are unchanged.
        check(reachable("words").equals(units(" abcdefghijklmnopqrstuvwxyz")), "words");
    }

    /** 2026-11-27 A3-3 (spec/15 §9.2): the tap's bytes (yw-engine wire tests decode them) and the box's dots. */
    private static void credWire() {
        check(Arrays.equals(UiWire.cred(3, 7), utf8("{\"t\":\"cred\",\"rev\":3,\"slot\":7}")), "cred");
        check(UiWire.dots(0).isEmpty() && UiWire.dots(-1).isEmpty(), "none");
        check(UiWire.dots(3).equals("●●●"), "three");
        String many = UiWire.dots(1_000);
        check(many.length() == UiWire.DOTS_MAX + 1 && many.endsWith("…"), "capped");
        for (char dot : many.substring(0, UiWire.DOTS_MAX).toCharArray()) {
            check(dot == '●', "dots only");
        }
    }

    /**
     * 2026-11-27 A3-3b (spec/15 §3.2): the offset table (yw-android tz). A fixed zone is the string Rust's
     * tz::tests pins; Central Europe has the 2027 summer-time jump; a zone with more transitions than Rust takes ends its
     * coverage at the first one left out.
     */
    private static void timeZoneInput() {
        long now = 1_795_737_600L; // 2026-11-27T00:00:00Z
        check(Arrays.equals(TimeZones.input(java.time.ZoneOffset.ofHours(9).getRules(), now),
                utf8("{\"t\":\"tz\",\"from\":504921600,\"until\":1956528000,\"base\":32400,\"tr\":[]}")), "fixed");
        check(Arrays.equals(TimeZones.none(), utf8("{\"t\":\"tz\"}")), "none");
        byte[] berlin = TimeZones.input(java.time.ZoneId.of("Europe/Berlin").getRules(), now);
        String text = new String(berlin, StandardCharsets.UTF_8);
        check(text.startsWith("{\"t\":\"tz\",\"from\":504921600,\"until\":1956528000,\"base\":3600,\"tr\":["), text);
        check(text.contains("[1806195600,7200],[1824944400,3600]"), "the 2027 jump");
        checkTable(Json.parse(berlin), 2);
        // A year later the window moves by a year.
        check(new String(TimeZones.input(java.time.ZoneOffset.UTC.getRules(), now + 366L * 86_400), StandardCharsets.UTF_8)
                .startsWith("{\"t\":\"tz\",\"from\":536457600,\"until\":1988150400,"), "next year");
        // 300 transitions, one a week from 2000: 256 taken, the coverage ends at the 257th.
        java.util.List<java.time.zone.ZoneOffsetTransition> list = new java.util.ArrayList<>();
        java.time.ZoneOffset one = java.time.ZoneOffset.ofHours(1);
        java.time.ZoneOffset two = java.time.ZoneOffset.ofHours(2);
        java.time.LocalDateTime at = java.time.LocalDateTime.of(2000, 1, 3, 1, 0);
        for (int index = 0; index < 300; index++) {
            boolean up = index % 2 == 0;
            list.add(java.time.zone.ZoneOffsetTransition.of(at, up ? one : two, up ? two : one));
            at = at.plusWeeks(1);
        }
        java.time.zone.ZoneRules many = java.time.zone.ZoneRules.of(one, one, java.util.Collections.emptyList(), list,
                java.util.Collections.emptyList());
        Object capped = Json.parse(TimeZones.input(many, now));
        checkTable(capped, TimeZones.ENTRIES_MAX);
        check(Json.list(capped, "tr").size() == TimeZones.ENTRIES_MAX, "256 taken");
        check(Json.number(capped, "until", -1) == list.get(TimeZones.ENTRIES_MAX).getInstant().getEpochSecond(), "ends");
    }

    /** The table rules Rust checks (yw-android tz::decode): members, ranges and strictly increasing transitions. */
    private static void checkTable(Object table, int atLeast) {
        check(table instanceof java.util.Map && ((java.util.Map<?, ?>) table).size() == 5, "five members");
        long from = Json.number(table, "from", -1);
        long until = Json.number(table, "until", -1);
        check(from >= 0 && from < until && until <= 32_503_680_000L, "coverage");
        check(Math.abs(Json.number(table, "base", Long.MAX_VALUE)) <= 64_800, "base");
        java.util.List<?> transitions = Json.list(table, "tr");
        check(transitions.size() >= atLeast && transitions.size() <= TimeZones.ENTRIES_MAX, "count");
        long last = from;
        for (Object entry : transitions) {
            java.util.List<?> pair = (java.util.List<?>) entry;
            check(pair.size() == 2, "pair");
            long start = (Long) pair.get(0);
            check(start > last && start < until, "order");
            check(Math.abs((Long) pair.get(1)) <= 64_800, "offset");
            last = start;
        }
    }

    private static void mainProcess() {
        check(ProcessRule.isMainProcess("dev.yw.app", "dev.yw.app"), "main");
        check(!ProcessRule.isMainProcess("dev.yw.app:browser", "dev.yw.app"), ":browser");
        check(!ProcessRule.isMainProcess("dev.yw.ap", "dev.yw.app"), "prefix");
        check(!ProcessRule.isMainProcess(null, "dev.yw.app"), "no process name");
        check(!ProcessRule.isMainProcess("dev.yw.app", null), "no package name");
        check(!ProcessRule.isMainProcess("", ""), "empty");
    }

    private static void interimInputs() {
        // The same bytes as yw-android interim::STATUS and interim::JAVA_UNCAUGHT (their Rust tests pin them too).
        check(Arrays.equals(Wire.statusRequest(), ascii("{\"t\":\"status\"}")), "status");
        check(Arrays.equals(Wire.javaUncaught(), ascii("{\"t\":\"java_uncaught\"}")), "java_uncaught");
    }

    private static void freshCopies() {
        byte[] first = Wire.statusRequest();
        first[0] = 0;
        check(Wire.statusRequest()[0] == '{', "statusRequest is a fresh array");
        byte[] event = Wire.javaUncaught();
        event[0] = 0;
        check(Wire.javaUncaught()[0] == '{', "javaUncaught is a fresh array");
    }

    private static void statusLine() {
        check("yw 0.3.0 arm64-v8a".equals(Wire.statusLine(ascii("yw 0.3.0 arm64-v8a"))), "plain line");
        check(Wire.statusLine(null) == null, "null");
        check(Wire.statusLine(new byte[0]) == null, "empty");
        byte[] longest = new byte[Wire.STATUS_MAX];
        Arrays.fill(longest, (byte) 'a');
        check(Wire.statusLine(longest) != null, "STATUS_MAX bytes");
        check(Wire.statusLine(Arrays.copyOf(longest, Wire.STATUS_MAX + 1)) == null, "too long");
        check(Wire.statusLine(new byte[] {'a', 0x0a}) == null, "control byte");
        check(Wire.statusLine(new byte[] {'a', 0x7f}) == null, "DEL");
        check(Wire.statusLine(new byte[] {'a', (byte) 0xc3, (byte) 0xa9}) == null, "non-ASCII");
    }

    private static void startInput() {
        // yw-android interim::tests::the_start_input pins the same bytes.
        // 2026-12-13 A7-10: with the build fact dbg.
        check(Arrays.equals(Wire.start("/data/user/0/dev.yw.app/no_backup", false),
                ascii("{\"t\":\"start\",\"dir\":\"/data/user/0/dev.yw.app/no_backup\",\"dbg\":false}")),
                "device folder");
        check(Arrays.equals(Wire.start("/data/user/0/dev.yw.app/no_backup", true),
                ascii("{\"t\":\"start\",\"dir\":\"/data/user/0/dev.yw.app/no_backup\",\"dbg\":true}")),
                "debuggable");
        String[] bad = {null, "", "relative/x", "/a/../b", "/a/./b", "/a b", "/a\\b", "/a\"b", "/é", "/a\u0000b"};
        for (String dir : bad) {
            check(Wire.start(dir, false) == null, "refused: " + (dir == null ? "null" : dir.length()));
        }
        StringBuilder longest = new StringBuilder("/");
        while (longest.length() < Wire.START_MAX) {
            longest.append('a');
        }
        check(Wire.start(longest.toString(), false) == null, "over START_MAX");
    }

    private static void ioFrames() {
        // yw-android io_request::tests::the_frame_layout: an unwrap request, id 1, kind 3.
        byte[] head = {0x01, 0x02, 0x03, 0x01, 0, 0, 0, 0, 0, 0, 0};
        check(IoFrame.op(head) == IoFrame.OP_UNWRAP, "op");
        check(IoFrame.kind(head) == 3, "kind");
        check(IoFrame.id(head) == 1L, "id");
        byte[] unwrap = Arrays.copyOf(head, IoFrame.HEADER + IoFrame.WRAPPED_LEN);
        check(IoFrame.valid(unwrap), "unwrap with 60 bytes");
        check(!IoFrame.valid(Arrays.copyOf(head, IoFrame.HEADER + IoFrame.KEY_LEN)), "unwrap with 32 bytes");
        byte[] wrap = Arrays.copyOf(head, IoFrame.HEADER + IoFrame.KEY_LEN);
        wrap[1] = IoFrame.OP_WRAP;
        check(IoFrame.valid(wrap), "wrap with 32 bytes");
        wrap[2] = 9;
        check(!IoFrame.valid(wrap), "unknown kind");
        byte[] memory = Arrays.copyOf(head, IoFrame.HEADER);
        memory[1] = IoFrame.OP_MEMORY;
        memory[2] = 0;
        check(IoFrame.valid(memory), "memory without body");
        memory[0] = 0x02;
        check(!IoFrame.valid(memory), "another frame kind");
        check(!IoFrame.valid(new byte[IoFrame.HEADER - 1]), "short");
        check(!IoFrame.valid(null), "null");
        byte[] big = {0x01, 0x03, 0, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff,
            (byte) 0xff, 0x7f};
        check(IoFrame.id(big) == Long.MAX_VALUE, "little-endian id");
    }

    /** The pinned request of yw-android http_io::tests::PINNED_REQUEST (2026-11-26 A3-2). */
    private static final String PINNED_HTTP = "0102" + "88130000" + "10270000" + "00100000" + "1700"
            + "68747470733a2f2f6d6f636b2e746573742f65766d2f31" + "01" + "06" + "416363657074" + "1000"
            + "6170706c69636174696f6e2f6a736f6e" + "02000000" + "7b7d";

    private static byte[] fromHex(String text) {
        byte[] out = new byte[text.length() / 2];
        for (int at = 0; at < out.length; at++) {
            out[at] = (byte) Integer.parseInt(text.substring(2 * at, 2 * at + 2), 16);
        }
        return out;
    }

    private static byte[] httpFrame(byte[] body) {
        byte[] frame = new byte[IoFrame.HEADER + body.length];
        frame[0] = 0x01;
        frame[1] = (byte) IoFrame.OP_HTTP;
        frame[3] = 0x09;
        System.arraycopy(body, 0, frame, IoFrame.HEADER, body.length);
        return frame;
    }

    /** 2026-11-26 A3-2: the HTTP lane's request and answer layouts, its header rules, the body cap and the statuses. */
    private static void httpFrames() {
        byte[] frame = httpFrame(fromHex(PINNED_HTTP));
        check(IoFrame.valid(frame) && IoFrame.op(frame) == 5 && IoFrame.id(frame) == 9, "an op-5 frame");
        HttpFrame.Request request = HttpFrame.request(frame);
        check(request != null && request.post, "a POST");
        check(request.connectMs == 5000 && request.readMs == 10000 && request.cap == 4096, "timeouts and cap");
        check("https://mock.test/evm/1".equals(request.url), "URL");
        check(request.names.length == 1 && "Accept".equals(request.names[0])
                && "application/json".equals(request.values[0]), "header");
        check(request.bodyLength == 2 && frame[request.bodyOffset] == '{'
                && request.bodyOffset + 2 == frame.length, "the body stays in the frame");
        // Every byte changed or cut breaks the layout or is read the same (never past the frame).
        for (int cut = IoFrame.HEADER; cut < frame.length; cut++) {
            check(HttpFrame.request(Arrays.copyOf(frame, cut)) == null, "cut at " + cut);
        }
        byte[] longer = Arrays.copyOf(frame, frame.length + 1);
        check(HttpFrame.request(longer) == null, "a byte after the body");
        byte[] http = frame.clone();
        http[IoFrame.HEADER + 16 + 4] = ':';   // "https" -> "http:"
        check(HttpFrame.request(http) == null, "not https");
        byte[] version = frame.clone();
        version[IoFrame.HEADER] = 2;
        check(HttpFrame.request(version) == null, "another version");
        byte[] get = frame.clone();
        get[IoFrame.HEADER + 1] = HttpFrame.GET;
        check(HttpFrame.request(get) == null, "a GET with a body");
        byte[] cookie = frame.clone();
        System.arraycopy(ascii("Cookie"), 0, cookie, IoFrame.HEADER + 16 + 23 + 2, 6);
        check(HttpFrame.request(cookie) == null, "a reserved header");
        for (String name : new String[] {"Host", "user-agent", "ORIGIN", "Referer", "Accept-Encoding", "Cookie2",
            "Proxy-X", "Content-Length", "Transfer-Encoding", "Connection", "TE", "Upgrade"}) {
            check(HttpFrame.reserved(name), name);
        }
        check(!HttpFrame.reserved("Accept") && !HttpFrame.reserved("Authorization")
                && !HttpFrame.reserved("Content-Type"), "allowed headers");
        // 2026-11-27 A3-2 review: the exact list, as yw-android http_io::tests::PINNED_RESERVED (before: the count).
        check(String.join(",", HttpFrame.RESERVED).equals("host,content-length,transfer-encoding,connection,"
                + "keep-alive,upgrade,te,trailer,expect,cookie,cookie2,origin,referer,user-agent,accept-encoding,"
                + "proxy-authorization,proxy-connection"), "Rust's RESERVED_HEADERS, in order");
        // The answer: status 200, "application/json", "[1]" (yw-android http_io::tests::answer).
        byte[] answer = HttpFrame.answer(200, "application/json", ascii("[1]xx"), 3);
        check(Arrays.equals(answer, fromHex("c8001000" + "6170706c69636174696f6e2f6a736f6e" + "5b315d")), "answer");
        check(Arrays.equals(HttpFrame.answer(307, null, null, 0), fromHex("33010000")), "no type, no body");
        check(Arrays.equals(HttpFrame.answer(200, "téxt", new byte[0], 0), fromHex("c8000000")),
                "a type that is not ASCII is left out");
        StringBuilder longType = new StringBuilder();
        for (int i = 0; i < 257; i++) {
            longType.append('a');
        }
        check(HttpFrame.answer(200, longType.toString(), new byte[0], 0).length == 4, "a long type is left out");
        // The body cap.
        try {
            HttpFrame.Body body = HttpFrame.readCapped(new java.io.ByteArrayInputStream(new byte[20_000]), 20_000);
            check(body.length == 20_000, "exactly the cap");
            check(HttpFrame.readCapped(null, 10).length == 0, "no stream");
            HttpFrame.readCapped(new java.io.ByteArrayInputStream(new byte[20_001]), 20_000);
            check(false, "one byte over the cap");
        } catch (HttpFrame.TooLarge expected) {
            check(true, "too large");
        } catch (java.io.IOException other) {
            check(false, "read");
        }
        // Fixed statuses, the same numbers as Rust's io_request::status.
        check(IoFrame.HTTP_TIMEOUT == 7 && IoFrame.HTTP_TLS == 8 && IoFrame.HTTP_TOO_LARGE == 9
                && IoFrame.HTTP_DNS == 10 && IoFrame.HTTP_NET == 11 && IoFrame.HTTP_CANCELED == 12
                && IoFrame.OP_CANCEL == 6, "numbers");
        check(HttpFrame.statusOf(new java.net.SocketTimeoutException("x"), false) == IoFrame.HTTP_TIMEOUT, "timeout");
        check(HttpFrame.statusOf(new java.net.UnknownHostException("x"), false) == IoFrame.HTTP_DNS, "dns");
        check(HttpFrame.statusOf(new javax.net.ssl.SSLPeerUnverifiedException("x"), false) == IoFrame.HTTP_TLS,
                "host name");
        check(HttpFrame.statusOf(new java.io.IOException(new java.security.cert.CertificateException("x")), false)
                == IoFrame.HTTP_TLS, "a certificate deep in the chain");
        check(HttpFrame.statusOf(new java.net.ConnectException("x"), false) == IoFrame.HTTP_NET, "refused");
        check(HttpFrame.statusOf(new HttpFrame.TooLarge(), false) == IoFrame.HTTP_TOO_LARGE, "too large");
        check(HttpFrame.statusOf(new IllegalStateException("x"), false) == IoFrame.OTHER, "other");
        check(HttpFrame.statusOf(new java.net.SocketTimeoutException("x"), true) == IoFrame.HTTP_CANCELED,
                "cancelled first");
        byte[] cancel = {0x01, 0x06, 0x00, 0x09, 0, 0, 0, 0, 0, 0, 0};
        check(IoFrame.valid(cancel), "a cancel frame");
        check(!IoFrame.valid(Arrays.copyOf(cancel, IoFrame.HEADER + 1)), "a cancel with a body");
        check(!IoFrame.valid(Arrays.copyOf(frame, IoFrame.HEADER)), "an HTTP frame without a body");
    }

    private static void ioConstants() {
        // yw-android io_request::status and yw-core vault::envelope::SealKind.
        int[] statuses = {IoFrame.OK, IoFrame.KEY_MISSING, IoFrame.KEY_FAILED, IoFrame.CRYPTO_FAILED,
            IoFrame.DEVICE_LOCKED, IoFrame.BAD_REQUEST, IoFrame.OTHER};
        for (int at = 0; at < statuses.length; at++) {
            check(statuses[at] == at, "status " + at);
        }
        String[] kinds = {null, "vault", "meta", "journal", "apikeys", "bio", null};
        for (int kind = 0; kind < kinds.length; kind++) {
            byte[] aad = IoFrame.aad(kind);
            check(kinds[kind] == null ? aad == null : Arrays.equals(aad, ascii(kinds[kind])), "kind " + kind);
        }
        byte[] first = IoFrame.aad(1);
        first[0] = 0;
        check(IoFrame.aad(1)[0] == 'v', "aad is a fresh array");
        check(IoFrame.HEADER == 11 && IoFrame.WRAPPED_LEN == 60 && IoFrame.KEY_LEN == 32, "lengths");
        // 2026-12-04 A5-6: yw-android io_request::status::CLIP_*.
        check(IoFrame.CLIP_EMPTY == 15 && IoFrame.CLIP_TOO_LONG == 16 && IoFrame.CLIP_REFUSED == 17, "paste statuses");
    }

    /** yw-android secret_wire::tests and approval_wire::tests (2026-12-04 A5-6). */
    private static void pasteWire() {
        check(text(SecretWire.clip(2, 77)).equals("{\"t\":\"s_clip\",\"win\":2,\"id\":77}"), "s_clip");
        for (String word : new String[] {CaptureRule.SHOT, CaptureRule.REC_ON, CaptureRule.REC_OFF}) {
            check(text(SecretWire.capture(2, word)).equals("{\"t\":\"s_capture\",\"win\":2,\"e\":\"" + word + "\"}"),
                    "s_capture " + word);
            check(text(ApprovalWire.capture(2, word)).equals("{\"t\":\"a_capture\",\"win\":2,\"e\":\"" + word + "\"}"),
                    "a_capture " + word);
        }
        check(CaptureRule.SHOT.equals("shot") && CaptureRule.REC_ON.equals("rec_on") && CaptureRule.REC_OFF.equals("rec_off"),
                "words");
        Object paste = Json.parse(utf8("{\"t\":\"s_paste\",\"serial\":3,\"win\":2,\"id\":77}"));
        check(Json.number(paste, "serial", -1) == 3 && Json.number(paste, "win", -1) == 2
                && Json.number(paste, "id", -1) == 77, "s_paste as Rust writes it");
    }

    private static void clipText() {
        check(ClipText.UNITS_MAX == 4_096, "yw-android clip::PASTE_UNITS_MAX");
        check(ClipText.status(null) == IoFrame.CLIP_EMPTY && ClipText.status("") == IoFrame.CLIP_EMPTY, "empty");
        check(ClipText.status("x".repeat(4_096)) == IoFrame.OK, "4 096 units");
        check(ClipText.status("x".repeat(4_097)) == IoFrame.CLIP_TOO_LONG, "4 097 units");
        byte[] bytes = ClipText.utf16le("a\uac00\ud83d\ude00");
        check(Arrays.equals(bytes, new byte[] {0x61, 0, 0x00, (byte) 0xac, 0x3d, (byte) 0xd8, 0x00, (byte) 0xde}),
                "UTF-16LE, surrogates as they are");
        ClipText.wipe(bytes);
        check(Arrays.equals(bytes, new byte[8]), "wiped");
        ClipText.wipe(null);
    }

    private static void captureRule() {
        CaptureRule rule = new CaptureRule();
        check(CaptureRule.SHOT.equals(rule.shot()) && CaptureRule.SHOT.equals(rule.shot()), "every screenshot");
        check(rule.recording(false).equals(CaptureRule.REC_OFF), "the first state is sent");
        check(rule.recording(false) == null, "same state: nothing");
        check(CaptureRule.REC_ON.equals(rule.recording(true)) && rule.recording(true) == null, "on once");
        check(CaptureRule.REC_OFF.equals(rule.recording(false)), "off");
        rule.stop();
        check(rule.shot() == null && rule.recording(true) == null, "nothing after a stop");
    }

    private static void a11yNodes() {
        // Bands, two content lines (one scrolled out), a bar with reject inside its region and approve outside it.
        String frame = "{\"t\":\"a_model\",\"win\":2,\"rev\":3,\"fonts\":[{\"r\":\"body\",\"h\":40,"
                + "\"cp\":[97,98,44144,48512,49849,51064],\"w\":[10,11,20,20,20,20]}],"
                + "\"top\":[{\"k\":\"text\",\"x\":0,\"y\":0,\"r\":\"body\",\"c\":\"warn_text\",\"s\":\"ab\",\"m\":[]}],"
                + "\"view\":[0,100,1000,500],\"content\":2000,"
                + "\"items\":[{\"k\":\"text\",\"x\":5,\"y\":10,\"r\":\"body\",\"c\":\"text\",\"s\":\"ba\",\"m\":[]},"
                + "{\"k\":\"box\",\"b\":[0,0,10,10],\"f\":\"card\",\"l\":\"card\",\"rad\":0},"
                + "{\"k\":\"text\",\"x\":5,\"y\":1500,\"r\":\"body\",\"c\":\"text\",\"s\":\"aa\",\"m\":[]}],"
                + "\"bar\":[{\"k\":\"text\",\"x\":30,\"y\":620,\"r\":\"body\",\"c\":\"text\",\"s\":\"\uac70\ubd80\",\"m\":[]},"
                + "{\"k\":\"text\",\"x\":600,\"y\":620,\"r\":\"body\",\"c\":\"text\",\"s\":\"\uc2b9\uc778\",\"m\":[]}],"
                + "\"reject\":[20,600,500,700],\"focus\":\"reject\"}";
        ApprovalModel model = ApprovalModel.parse(Json.parse(utf8(frame)));
        check(model != null, "read");
        java.util.List<A11yNodes.Node> nodes = A11yNodes.approval(model, 0);
        check(nodes.size() == 4, "reject, the band, the visible line, approve: " + nodes.size());
        A11yNodes.Node reject = nodes.get(0);
        check(reject.id == A11yNodes.REJECT && reject.acts && "\uac70\ubd80".equals(reject.label)
                && reject.left == 20 && reject.top == 600 && reject.right == 500 && reject.bottom == 700, "reject first");
        check("ab".equals(nodes.get(1).label) && !nodes.get(1).acts, "the band");
        A11yNodes.Node line = nodes.get(2);
        check("ba".equals(line.label) && line.left == 5 && line.top == 110 && line.right == 26 && line.bottom == 150,
                "a content line in window pixels");
        A11yNodes.Node approve = nodes.get(3);
        check("\uc2b9\uc778".equals(approve.label) && !approve.acts, "approve is a text, no action");
        for (A11yNodes.Node node : nodes) {
            for (int action : new int[] {A11yNodes.ACTION_CLICK, 0x20, 0x40, 0x80, 0x1000, 0x2000, 0x200000}) {
                boolean acts = A11yNodes.acts(nodes, node.id, action);
                check(acts == (node.id == A11yNodes.REJECT && action == A11yNodes.ACTION_CLICK),
                        "only reject's click acts: " + node.label + " " + action);
            }
        }
        check(!A11yNodes.acts(nodes, 999, A11yNodes.ACTION_CLICK), "an unknown node");
        check(A11yNodes.at(nodes, 25, 650) == reject && A11yNodes.at(nodes, 7, 120) == line, "hit test");
        // Scrolled: the first line leaves, the second is clipped to the viewport.
        java.util.List<A11yNodes.Node> scrolled = A11yNodes.approval(model, 1420);
        check(scrolled.size() == 4 && "aa".equals(scrolled.get(2).label) && scrolled.get(2).top == 180, "scrolled");
        check(A11yNodes.approval(null, 0).isEmpty(), "no model, no node");
        ApprovalModel blank = ApprovalModel.parse(Json.parse(utf8(frame.replace("[20,600,500,700]", "[0,0,0,0]"))));
        check(blank != null && A11yNodes.approval(blank, 0).stream().noneMatch(node -> node.acts),
                "no reject region: nothing acts");
        check(A11yNodes.ACTION_CLICK == 16, "AccessibilityNodeInfo.ACTION_CLICK");
        java.util.List<A11yNodes.Node> cells = A11yNodes.numbered(java.util.Arrays.asList(
                new int[] {0, 0, 10, 10}, new int[] {10, 0, 20, 10}));
        check(cells.size() == 2 && "1".equals(cells.get(0).label) && "2".equals(cells.get(1).label)
                && !cells.get(0).acts && !A11yNodes.acts(cells, cells.get(0).id, A11yNodes.ACTION_CLICK),
                "word cells: numbers only, no action");
        // 2026-12-05 A5-6 review (spec/15 §18 98 (6)): approval nodes below API 34 only to touch exploration; the
        // keyboard's changes only to touch exploration or a held focus.
        check(A11yNodes.approvalExposed(34, false) && A11yNodes.approvalExposed(37, false)
                && A11yNodes.approvalExposed(29, true) && A11yNodes.approvalExposed(33, true)
                && !A11yNodes.approvalExposed(29, false) && !A11yNodes.approvalExposed(33, false),
                "approval nodes below API 34 only while touch exploration is on");
        check(A11yNodes.announces(false, false, false) && A11yNodes.announces(true, true, false)
                && A11yNodes.announces(true, false, true) && !A11yNodes.announces(true, false, false),
                "a quiet view tells a change only to a screen reader at work");
    }

    /** yw-android bio::tests::the_wire_parts and io_request (2026-12-04 A5-4): ops 7-10, statuses 13 and 14, texts. */
    private static void bioFrames() {
        check(IoFrame.OP_BIO_STATUS == 7 && IoFrame.OP_BIO_DELETE == 8 && IoFrame.OP_BIO_SEAL == 9
                && IoFrame.OP_BIO_OPEN == 10, "op numbers");
        check(IoFrame.BIO_BACK == 13 && IoFrame.BIO_BLOCKED == 14 && IoFrame.HTTP_CANCELED == 12, "statuses");
        byte[] status = {0x01, 0x07, 0x00, 0x05, 0, 0, 0, 0, 0, 0, 0};
        check(IoFrame.valid(status), "status request");
        byte[] statusBody = Arrays.copyOf(status, IoFrame.HEADER + 1);
        check(!IoFrame.valid(statusBody), "status with a body");
        byte[] delete = status.clone();
        delete[1] = 8;
        check(IoFrame.valid(delete), "delete request");
        delete[2] = 5;
        check(!IoFrame.valid(delete), "delete with a kind");
        // An open: the 60 wrapped bytes, then two Hangul syllables (6 bytes), "s", two more (6 bytes), each u16 LE length first.
        byte[] texts = {6, 0, (byte) 0xec, (byte) 0xa7, (byte) 0x80, (byte) 0xeb, (byte) 0xac, (byte) 0xb8, 1, 0, 's',
            6, 0, (byte) 0xec, (byte) 0xb7, (byte) 0xa8, (byte) 0xec, (byte) 0x86, (byte) 0x8c};
        byte[] open = new byte[IoFrame.HEADER + IoFrame.WRAPPED_LEN + texts.length];
        open[0] = 0x01;
        open[1] = 10;
        open[3] = 9;
        System.arraycopy(texts, 0, open, IoFrame.HEADER + IoFrame.WRAPPED_LEN, texts.length);
        String[] read = BioFrame.texts(open);
        check(read != null && read[0].equals("\uc9c0\ubb38") && read[1].equals("s") && read[2].equals("\ucde8\uc18c"),
                "open texts");
        check(IoFrame.valid(open) && IoFrame.id(open) == 9, "open request");
        byte[] seal = new byte[IoFrame.HEADER + IoFrame.KEY_LEN + texts.length];
        seal[0] = 0x01;
        seal[1] = 9;
        System.arraycopy(texts, 0, seal, IoFrame.HEADER + IoFrame.KEY_LEN, texts.length);
        check(IoFrame.valid(seal) && BioFrame.texts(seal) != null, "seal request");
        check(!IoFrame.valid(Arrays.copyOf(open, open.length - 1)), "a short text");
        check(!IoFrame.valid(Arrays.copyOf(open, open.length + 1)), "a byte after the texts");
        byte[] kind = open.clone();
        kind[2] = 1;
        check(!IoFrame.valid(kind), "a prompt with a kind");
        byte[] bad = open.clone();
        bad[IoFrame.HEADER + IoFrame.WRAPPED_LEN + 2] = (byte) 0xff;
        check(!IoFrame.valid(bad), "a text that is no UTF-8");
        byte[] wrongHead = open.clone();
        wrongHead[1] = 9;
        check(!IoFrame.valid(wrongHead), "an open's body read as a seal");
        byte[] longText = new byte[IoFrame.HEADER + IoFrame.KEY_LEN + 2 + 257 + 2 + 2];
        longText[0] = 0x01;
        longText[1] = 9;
        longText[IoFrame.HEADER + IoFrame.KEY_LEN] = 1;
        longText[IoFrame.HEADER + IoFrame.KEY_LEN + 1] = 1;
        Arrays.fill(longText, IoFrame.HEADER + IoFrame.KEY_LEN + 2, IoFrame.HEADER + IoFrame.KEY_LEN + 2 + 257, (byte) 'a');
        check(BioFrame.texts(longText) == null, "a text over TEXT_MAX");
        check(BioFrame.authState(0) == 1 && BioFrame.authState(11) == 0 && BioFrame.authState(12) == 2
                && BioFrame.authState(1) == 2 && BioFrame.authState(15) == 2, "canAuthenticate");
        check(BioFrame.errorStatus(5) == IoFrame.BIO_BACK && BioFrame.errorStatus(10) == IoFrame.BIO_BACK
                && BioFrame.errorStatus(13) == IoFrame.BIO_BACK, "back");
        for (int code : new int[] {1, 2, 3, 4, 7, 8, 9, 11, 12, 14, 15}) {
            check(BioFrame.errorStatus(code) == IoFrame.BIO_BLOCKED, "blocked " + code);
        }
        // 2026-12-04 A5-4 review: a setup that failed on a locked device is "back" (DEVICE_LOCKED), else as before.
        check(BioFrame.failure(true, true) == IoFrame.DEVICE_LOCKED && BioFrame.failure(true, false) == IoFrame.DEVICE_LOCKED
                && BioFrame.failure(false, true) == IoFrame.KEY_FAILED
                && BioFrame.failure(false, false) == IoFrame.BIO_BLOCKED, "setup failures");
        check(BioFrame.levelByte(0) == 0 && BioFrame.levelByte(1) == 1 && BioFrame.levelByte(2) == 2
                && BioFrame.levelByte(-1) == 3 && BioFrame.levelByte(-2) == 3 && BioFrame.levelByte(3) == 3, "levels");
    }

    /** 2026-12-04 A5-5 (spec/15 §6.4): yw-android bio::tests::the_confirm_wire_parts and io_request's op numbers. */
    private static void confirmFrames() {
        check(IoFrame.OP_CONFIRM_STATUS == 11 && IoFrame.OP_CONFIRM_MAKE == 12 && IoFrame.OP_CONFIRM_DELETE == 13
                && IoFrame.OP_CONFIRM == 14 && IoFrame.DIGEST_LEN == 32, "op numbers");
        for (int op : new int[] {11, 12, 13}) {
            byte[] plain = {0x01, (byte) op, 0x00, 0x05, 0, 0, 0, 0, 0, 0, 0};
            check(IoFrame.valid(plain), "op " + op);
            check(!IoFrame.valid(Arrays.copyOf(plain, IoFrame.HEADER + 1)), "op " + op + " with a body");
            byte[] kind = plain.clone();
            kind[2] = 1;
            check(!IoFrame.valid(kind), "op " + op + " with a kind");
        }
        byte[] texts = {1, 0, 't', 1, 0, 's', 1, 0, 'c'};
        byte[] confirm = new byte[IoFrame.HEADER + IoFrame.DIGEST_LEN + texts.length];
        confirm[0] = 0x01;
        confirm[1] = 14;
        confirm[3] = 3;
        Arrays.fill(confirm, IoFrame.HEADER, IoFrame.HEADER + IoFrame.DIGEST_LEN, (byte) 0x5a);
        System.arraycopy(texts, 0, confirm, IoFrame.HEADER + IoFrame.DIGEST_LEN, texts.length);
        String[] read = BioFrame.texts(confirm);
        check(read != null && read[0].equals("t") && read[1].equals("s") && read[2].equals("c"), "confirm texts");
        check(IoFrame.valid(confirm) && IoFrame.id(confirm) == 3, "confirm request");
        byte[] asOpen = confirm.clone();
        asOpen[1] = 10;
        check(!IoFrame.valid(asOpen), "a confirm's body read as an open");
        check(!IoFrame.valid(Arrays.copyOf(confirm, confirm.length - 1)), "a short confirm");
        check(BioFrame.confirmState(false, false, false, false) == 0
                && BioFrame.confirmState(true, false, false, false) == 1
                && BioFrame.confirmState(true, true, false, false) == 2
                && BioFrame.confirmState(true, false, true, false) == 3
                && BioFrame.confirmState(false, false, true, false) == 3, "confirm states");
        // 2026-12-04 A5-5 review: a present key the locked device would not set up is 4 ("back" in Rust), only for a
        // failure of a present key; a lock alone changes nothing.
        check(BioFrame.confirmState(true, false, true, true) == 4 && BioFrame.confirmState(false, false, true, true) == 3
                && BioFrame.confirmState(true, false, false, true) == 1
                && BioFrame.confirmState(true, true, false, true) == 2, "confirm state while locked");
        byte[] mac = new byte[32];
        Arrays.fill(mac, (byte) 7);
        byte[] answer = BioFrame.confirmAnswer(1, mac);
        check(answer != null && answer.length == 33 && answer[0] == 1 && answer[32] == 7, "confirm answer");
        check(BioFrame.confirmAnswer(1, null) == null && BioFrame.confirmAnswer(1, new byte[31]) == null
                && BioFrame.confirmAnswer(1, new byte[33]) == null, "no answer without a 32-byte MAC");
    }

    private static void createFrame() {
        // yw-android device_key::tests::make_key_is_its_own_op: op 4, kind 0, no body (2026-11-25 A2-4b review).
        byte[] create = {0x01, 0x04, 0x00, 0x07, 0, 0, 0, 0, 0, 0, 0};
        check(IoFrame.OP_CREATE == 4, "op number");
        check(IoFrame.valid(create) && IoFrame.makesKey(create), "create request");
        byte[] withKind = create.clone();
        withKind[2] = 1;
        check(!IoFrame.valid(withKind) && !IoFrame.makesKey(withKind), "create with a kind");
        check(!IoFrame.makesKey(Arrays.copyOf(create, IoFrame.HEADER + 1)), "create with a body");
        byte[] wrap = Arrays.copyOf(create, IoFrame.HEADER + IoFrame.KEY_LEN);
        wrap[1] = IoFrame.OP_WRAP;
        wrap[2] = 1;
        check(IoFrame.valid(wrap) && !IoFrame.makesKey(wrap), "a wrap never makes the key");
        byte[] unwrap = Arrays.copyOf(create, IoFrame.HEADER + IoFrame.WRAPPED_LEN);
        unwrap[1] = IoFrame.OP_UNWRAP;
        unwrap[2] = 1;
        check(IoFrame.valid(unwrap) && !IoFrame.makesKey(unwrap), "an unwrap never makes the key");
        byte[] memory = Arrays.copyOf(create, IoFrame.HEADER);
        memory[1] = IoFrame.OP_MEMORY;
        check(IoFrame.valid(memory) && !IoFrame.makesKey(memory), "memory");
        create[0] = 0x02;
        check(!IoFrame.makesKey(create), "another frame kind");
        check(!IoFrame.makesKey(null), "null");
    }

    private static void deviceAliases() {
        // spec/15 §5.2, §18 71 (D22; 2026-11-26 A3-1b): yw.device.v1, v2, ...
        check(IoFrame.alias(1).equals("yw.device.v1") && IoFrame.alias(12).equals("yw.device.v12"), "names");
        check(IoFrame.aliasNumber("yw.device.v1") == 1 && IoFrame.aliasNumber("yw.device.v9999") == 9999, "numbers");
        // Damaged or foreign names are not device keys: never used, never made over.
        String[] foreign = {null, "", "yw.device.v", "yw.device.v0", "yw.device.v01", "yw.device.v10000",
            "yw.device.v1x", "yw.device.v-1", "yw.device.v+1", "yw.device.v 1", "yw.device.v1 ", "yw.bio.v1",
            "yw.confirm.v1", "YW.DEVICE.V1", "xyw.device.v1", "yw.device.v\u0661"};
        for (String name : foreign) {
            check(IoFrame.aliasNumber(name) == 0, "not a device key: " + name);
        }
        // Two aliases (and others): newest first, each once.
        int[] two = IoFrame.newestFirst(Arrays.asList("yw.bio.v1", "yw.device.v1", "yw.device.v2", "yw.device.v01"));
        check(Arrays.equals(two, new int[] {2, 1}), "two aliases, newest first");
        check(Arrays.equals(IoFrame.newestFirst(Arrays.asList("yw.device.v10", "yw.device.v9", "yw.device.v10")),
            new int[] {10, 9}), "numeric order, once");
        // Lost: no alias at all.
        check(IoFrame.newestFirst(Arrays.asList("yw.bio.v1")).length == 0, "no device key");
        // A new key is always one above the newest alias and the highest number this install made.
        check(IoFrame.nextNumber(new int[0], 0) == 1, "first key");
        check(IoFrame.nextNumber(two, 0) == 3, "above the newest");
        check(IoFrame.nextNumber(new int[] {1}, 2) == 3, "a v2 left out of the listing is never named again");
        check(IoFrame.nextNumber(new int[0], 4) == 5, "a listing that misses every alias still takes a new number");
        check(IoFrame.nextNumber(new int[] {7}, 3) == 8, "the newest alias wins over a lower mark");
        check(IoFrame.nextNumber(new int[] {IoFrame.ALIAS_MAX}, 0) == 0, "no number past the largest");
        check(IoFrame.nextNumber(new int[0], IoFrame.ALIAS_MAX) == 0, "mark at the largest");
        check(IoFrame.nextNumber(new int[0], -1) == 0 && IoFrame.nextNumber(new int[0], IoFrame.ALIAS_MAX + 1) == 0,
            "a mark out of range makes no key");
        // 2026-11-26 A3-1b review: a listing raises the mark to the newest alias (an A2 install's v1 had none).
        check(IoFrame.raisedMark(new int[] {1}, 0) == 1, "an A2 install's v1 is marked");
        check(IoFrame.nextNumber(new int[0], IoFrame.raisedMark(new int[] {1}, 0)) == 2,
            "once marked, a listing that misses v1 never names it again");
        check(IoFrame.raisedMark(two, 1) == 2 && IoFrame.raisedMark(two, 0) == 2, "raised to the newest");
        check(IoFrame.raisedMark(two, 2) == 0 && IoFrame.raisedMark(two, 5) == 0, "never lowered, no needless write");
        check(IoFrame.raisedMark(new int[0], 0) == 0, "nothing listed, nothing written");
        check(IoFrame.raisedMark(two, -1) == 0 && IoFrame.raisedMark(two, IoFrame.ALIAS_MAX + 1) == 0,
            "a mark out of range is kept (no key is made)");
    }

    private static void aliasTrials() {
        java.util.List<Integer> tried = new java.util.ArrayList<>();
        // The file was wrapped by v1: v2 refuses the tag, v1 opens it.
        int status = IoFrame.tryNewestFirst(new int[] {2, 1}, number -> {
            tried.add(number);
            return number == 1 ? IoFrame.OK : IoFrame.CRYPTO_FAILED;
        });
        check(status == IoFrame.OK && tried.equals(Arrays.asList(2, 1)), "newest first until one opens it");
        tried.clear();
        status = IoFrame.tryNewestFirst(new int[] {2, 1}, number -> {
            tried.add(number);
            return IoFrame.OK;
        });
        check(status == IoFrame.OK && tried.equals(Arrays.asList(2)), "the newest alone when it opens it");
        check(IoFrame.tryNewestFirst(new int[0], number -> IoFrame.OK) == IoFrame.KEY_MISSING, "no alias: missing");
        // When every key fails: the failure that says most about the right key.
        int[][] cases = {
            {IoFrame.CRYPTO_FAILED, IoFrame.CRYPTO_FAILED, IoFrame.CRYPTO_FAILED},
            {IoFrame.CRYPTO_FAILED, IoFrame.KEY_FAILED, IoFrame.KEY_FAILED},
            {IoFrame.KEY_FAILED, IoFrame.CRYPTO_FAILED, IoFrame.KEY_FAILED},
            {IoFrame.KEY_MISSING, IoFrame.CRYPTO_FAILED, IoFrame.KEY_MISSING},
            {IoFrame.KEY_FAILED, IoFrame.KEY_MISSING, IoFrame.KEY_FAILED},
            {IoFrame.CRYPTO_FAILED, IoFrame.DEVICE_LOCKED, IoFrame.DEVICE_LOCKED},
            {IoFrame.DEVICE_LOCKED, IoFrame.OTHER, IoFrame.DEVICE_LOCKED},
            {IoFrame.KEY_FAILED, IoFrame.OTHER, IoFrame.OTHER},
        };
        for (int[] row : cases) {
            int got = IoFrame.tryNewestFirst(new int[] {2, 1}, number -> number == 2 ? row[0] : row[1]);
            check(got == row[2], "v2 " + row[0] + ", v1 " + row[1] + " -> " + got);
        }
        check(IoFrame.tryNewestFirst(new int[] {1}, number -> IoFrame.KEY_FAILED) == IoFrame.KEY_FAILED, "one lost key");
        // 2026-12-12 A7-7 (spec/15 §5.2): a definite unwrap answer only with the phone unlocked.
        check(IoFrame.definiteWhileUnlocked(IoFrame.KEY_MISSING, true) == IoFrame.DEVICE_LOCKED, "missing, locked");
        check(IoFrame.definiteWhileUnlocked(IoFrame.KEY_FAILED, true) == IoFrame.DEVICE_LOCKED, "failed, locked");
        check(IoFrame.definiteWhileUnlocked(IoFrame.KEY_MISSING, false) == IoFrame.KEY_MISSING, "missing, unlocked");
        check(IoFrame.definiteWhileUnlocked(IoFrame.KEY_FAILED, false) == IoFrame.KEY_FAILED, "failed, unlocked");
        for (int other : new int[] {IoFrame.OK, IoFrame.CRYPTO_FAILED, IoFrame.DEVICE_LOCKED, IoFrame.OTHER}) {
            check(IoFrame.definiteWhileUnlocked(other, true) == other, "unchanged " + other);
        }
        // 2026-12-12 A7-7 review (spec/15 §5.2): a Keystore call's failure is KEY_FAILED only for the definite type,
        // itself or among the first eight causes; anything else (a binder error, a busy backend) is OTHER.
        Class<IllegalStateException> definite = IllegalStateException.class;
        check(IoFrame.keystoreFailure(new IllegalStateException("x"), definite) == IoFrame.KEY_FAILED, "definite");
        check(IoFrame.keystoreFailure(new RuntimeException(new java.io.IOException(new IllegalStateException("x"))), definite)
                == IoFrame.KEY_FAILED, "definite as a cause");
        check(IoFrame.keystoreFailure(new RuntimeException("binder"), definite) == IoFrame.OTHER, "passing");
        check(IoFrame.keystoreFailure(new RuntimeException(new java.io.IOException("busy")), definite) == IoFrame.OTHER,
                "passing chain");
        Throwable deep = new IllegalStateException("x");
        for (int depth = 0; depth < IoFrame.CAUSE_DEPTH; depth++) {
            deep = new RuntimeException(deep);
        }
        check(IoFrame.keystoreFailure(deep, definite) == IoFrame.OTHER, "too deep");
        RuntimeException first = new RuntimeException("a");
        RuntimeException second = new RuntimeException("b", first);
        first.initCause(second);
        check(IoFrame.keystoreFailure(second, definite) == IoFrame.OTHER, "a loop ends");
    }

    private static void memoryFacts() {
        // yw-android kdf_gate::tests::the_answer_bytes.
        long gib = 1L << 30;
        byte[] facts = IoFrame.memoryFacts(3 * gib, gib, 200L << 20, false, true);
        check(facts.length == IoFrame.FACTS_LEN, "length");
        check(facts[0] == 0 && facts[3] == (byte) 0xc0, "total little-endian");
        check(facts[24] == 2, "isLowRamDevice is bit 1");
        check(IoFrame.memoryFacts(0, 0, 0, true, false)[24] == 1, "lowMemory is bit 0");
    }

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    private static void factsInput() {
        // The same bytes as yw-android interim's the_facts_input test.
        check(
                Arrays.equals(
                        Wire.facts(29, "2021-01-01", true, false),
                        ascii("{\"t\":\"facts\",\"sdk\":29,\"patch\":\"2021-01-01\",\"adb\":true,\"adbw\":false}")),
                "test device");
        check(
                Arrays.equals(
                        Wire.facts(36, "", false, true),
                        ascii("{\"t\":\"facts\",\"sdk\":36,\"patch\":\"\",\"adb\":false,\"adbw\":true}")),
                "no patch");
        for (String bad : new String[] {null, "", "2021-1-01", "2021/01/01", "2021-01-01 ", "x\"}", "2021-01-0a"}) {
            String sent = new String(Wire.facts(31, bad, false, false), StandardCharsets.US_ASCII);
            check(sent.contains("\"patch\":\"\""), "patch sent as empty: " + bad);
        }
        check(new String(Wire.facts(-1, "", false, false), StandardCharsets.US_ASCII).contains("\"sdk\":0,"), "negative");
        check(
                new String(Wire.facts(Wire.SDK_MAX + 1, "", false, false), StandardCharsets.US_ASCII)
                        .contains("\"sdk\":0,"),
                "too large");
        check(
                new String(Wire.facts(Wire.SDK_MAX, "", false, false), StandardCharsets.US_ASCII)
                        .contains("\"sdk\":" + Wire.SDK_MAX + ","),
                "largest");
    }

    private static void bandsAnswer() {
        String first = "\uC2DC\uD5D8\uC6A9 \uBE4C\uB4DC";
        String second = "This device's protection is weak (use it for testing only).";
        String[] two = Wire.bands((first + "\n" + second).getBytes(StandardCharsets.UTF_8));
        check(two != null && two.length == 2 && two[0].equals(first) && two[1].equals(second), "two lines");
        check(Wire.bands(new byte[0]).length == 0, "no band");
        check(Wire.bands(null) == null, "null");
        check(Wire.bands(new byte[] {(byte) 0xC3}) == null, "cut UTF-8");
        check(Wire.bands(new byte[] {(byte) 0xED, (byte) 0xA0, (byte) 0x80}) == null, "surrogate");
        check(Wire.bands(ascii("a\n")) == null, "empty last line");
        check(Wire.bands(ascii("a\n\nb")) == null, "empty line");
        check(Wire.bands(ascii("a\rb")) == null, "control");
        check(Wire.bands(ascii("a\tb")) == null, "tab");
        check(Wire.bands(new byte[] {'a', 0x7f}) == null, "delete");
        byte[] longest = new byte[Wire.BANDS_MAX];
        Arrays.fill(longest, (byte) 'a');
        check(Wire.bands(longest) != null, "longest");
        check(Wire.bands(Arrays.copyOf(longest, Wire.BANDS_MAX + 1)) == null, "too long");
    }

    private static void settingOn() {
        // 2026-11-25 A2-5 review: missing or malformed is on, except a missing adb_wifi_enabled before API 30.
        String[] raws = {null, "", "x", "0", "1", "2", "-1", " 1", "0x1", "99999999999"};
        boolean[] on = {true, true, true, false, true, true, true, true, true, true};
        boolean[] onWhenAbsentIsOff = {false, true, true, false, true, true, true, true, true, true};
        for (int at = 0; at < raws.length; at++) {
            String name = raws[at] == null ? "null" : "\"" + raws[at] + "\"";
            check(Wire.settingOn(raws[at], false) == on[at], "setting " + name);
            check(Wire.settingOn(raws[at], true) == onWhenAbsentIsOff[at], "setting before API 30 " + name);
        }
    }

    private static void jsonStrict() {
        // 2026-11-25 A2-6: the reader of the UI frames.
        Object value = Json.parse(utf8("{\"a\":[1,-2,true,false,null],\"b\":\"x\\u00e9\\n\\\"\"}"));
        check(Json.list(value, "a").size() == 5, "array");
        check(Long.valueOf(-2).equals(Json.list(value, "a").get(1)), "negative");
        check(Json.list(value, "a").get(4) == Json.NULL, "null");
        check("x\u00e9\n\"".equals(Json.string(value, "b")), "escapes");
        check(Json.parse(utf8("{\"a\":1,\"a\":2}")) == null, "duplicate key");
        check(Json.parse(utf8("1.5")) == null, "fraction");
        check(Json.parse(utf8("1e3")) == null, "exponent");
        check(Json.parse(utf8("01")) == null, "leading zero");
        check(Json.parse(utf8("{} x")) == null, "trailing");
        check(Json.parse(utf8("\"a\nb\"")) == null, "raw control");
        check(Json.parse(new byte[] {'"', (byte) 0xC3, '"'}) == null, "cut UTF-8");
        check(Json.parse(utf8("[".repeat(33) + "]".repeat(33))) == null, "too deep");
        check(Json.parse(utf8("[".repeat(32) + "]".repeat(32))) != null, "deep enough");
        check(Json.parse(utf8("99999999999999999999")) == null, "too large");
        check("\"a\\\"b\\\\c\\u0001\"".equals(Json.quote("a\"b\\c\u0001")), "quote");
        // 2026-12-13 A7-14 (spec/15 §18 133): escapes as strict as yw-json.
        check(Json.parse(utf8("\"\\u\u0660\u0660\u0664\u0661\"")) == null, "non-ASCII hex digits");
        check(Json.parse(utf8("\"\\u004G\"")) == null, "not a hex digit");
        check(Json.parse(utf8("\"\\u12\"")) == null, "three digits");
        check(Json.parse(utf8("\"\\uD800\"")) == null, "lone high surrogate");
        check(Json.parse(utf8("\"\\uDC00\"")) == null, "lone low surrogate");
        check(Json.parse(utf8("\"\\uD800\\u0041\"")) == null, "high surrogate, then no low one");
        check(Json.parse(utf8("\"\\uD800x\"")) == null, "high surrogate, then text");
        check(Json.parse(utf8("\"\\uDBFF\\uDBFF\"")) == null, "two high surrogates");
        check("\uD83D\uDE00".equals(Json.parse(utf8("\"\\ud83d\\uDE00\""))), "a pair, either case");
        check("A\u00e9".equals(Json.parse(utf8("\"\\u0041\\u00E9\""))), "plain escapes");
    }

    /** The same string as yw-engine tests/wire.rs MODEL_FRAME (Rust pins its bytes, Java reads them). */
    private static final String MODEL_FRAME = "{\"t\":\"model\",\"rev\":7,\"items\":[{\"k\":\"title\",\"text\":\"Hi\"},"
            + "{\"k\":\"banner\",\"text\":\"état \\\"x\\\"\",\"tone\":\"warn\",\"tag\":\"Caution\"},"
            + "{\"k\":\"row\",\"ctls\":[{\"s\":0,\"c\":\"button\",\"style\":\"primary\",\"text\":\"Go\",\"on\":true,"
            + "\"checked\":null,\"first\":null,\"password\":null,\"readonly\":null,\"limit\":null,\"badge\":null,"
            + "\"compact\":false,\"face\":null,\"tip\":null},{\"s\":1,\"c\":\"check\",\"style\":null,\"text\":\"C\","
            + "\"on\":false,\"checked\":true,\"first\":null,\"password\":null,\"readonly\":null,\"limit\":null,"
            + "\"badge\":null,\"compact\":false,\"face\":null,\"tip\":null}]},{\"k\":\"lrow\",\"label\":\"N\","
            + "\"ctls\":[{\"s\":2,\"c\":\"edit\",\"style\":null,\"text\":\"a\",\"on\":true,\"checked\":null,"
            + "\"first\":null,\"password\":false,\"readonly\":false,\"limit\":32,\"badge\":null,"
            + "\"compact\":false,\"face\":null,\"tip\":null}]}]}";

    private static void modelFrame() {
        byte[] json = utf8(MODEL_FRAME);
        byte[] framed = new byte[json.length + 1];
        framed[0] = (byte) UiWire.FRAME_UI;
        System.arraycopy(json, 0, framed, 1, json.length);
        Object frame = UiWire.frame(framed);
        check("model".equals(Json.string(frame, "t")), "kind");
        check(Json.number(frame, "rev", -1) == 7, "rev");
        java.util.List<?> items = Json.list(frame, "items");
        check(items.size() == 4, "items");
        check("état \"x\"".equals(Json.string(items.get(1), "text")), "banner text");
        check("Caution".equals(Json.string(items.get(1), "tag")), "banner tag");
        Object box = Json.list(items.get(2), "ctls").get(1);
        check(Json.number(box, "s", -1) == 1, "slot 1");
        check(Boolean.FALSE.equals(Json.bool(box, "on")) && Boolean.TRUE.equals(Json.bool(box, "checked")), "check");
        Object edit = Json.list(items.get(3), "ctls").get(0);
        check(Json.number(edit, "s", -1) == 2 && Json.number(edit, "limit", -1) == 32, "edit");
        check(UiWire.frame(json) == null, "untagged");
        check(UiWire.frame(new byte[] {(byte) UiWire.FRAME_UI, '{'}) == null, "cut");
    }

    private static void fieldFrames() {
        // 2026-11-25 A2-6 review: the shape yw-android ui_host writes (its test a_render_answer_hands_back_the_edit_texts).
        byte[] json = utf8("{\"t\":\"field\",\"rev\":2,\"slot\":3,\"text\":\"written\",\"seen\":1}");
        byte[] framed = new byte[json.length + 1];
        framed[0] = (byte) UiWire.FRAME_UI;
        System.arraycopy(json, 0, framed, 1, json.length);
        Object frame = UiWire.frame(framed);
        check("written".equals(Json.string(frame, "text")), "text");
        check(UiWire.fieldApplies(frame, 2, 1), "applies");
        check(!UiWire.fieldApplies(frame, 2, 2), "an edit sent since");
        check(!UiWire.fieldApplies(frame, 2, 0), "seen more than sent");
        check(!UiWire.fieldApplies(frame, 3, 1), "another model");
        Object unseen = Json.parse(utf8("{\"t\":\"field\",\"rev\":2,\"slot\":3,\"text\":\"x\"}"));
        check(!UiWire.fieldApplies(unseen, 2, 0), "no seen member");
    }

    /** 2026-11-29 A3-11 (ScreenView class doc): an edit's shape is its limit and kind; any difference is another shape. */
    private static void editShapes() {
        check(UiWire.editShape(32, false) == UiWire.editShape(32, false), "same");
        check(UiWire.editShape(32, false) != UiWire.editShape(32, true), "password");
        check(UiWire.editShape(32, false) != UiWire.editShape(33, false), "limit");
        check(UiWire.editShape(0, true) != UiWire.editShape(0, false), "no limit, kind");
        check(UiWire.editShape(-5, false) == UiWire.editShape(0, false), "a negative limit is none");
        check(UiWire.editShape(Long.MAX_VALUE, true) == UiWire.editShape(1L << 40, true), "capped, no overflow");
    }

    /**
     * 2026-11-29 A3-11 review (ScreenView class doc): a redrawn edit keeps Java's text only when the model draws a text
     * the edit showed before and Java's text is the one it sent last; any other model text is drawn as it is.
     */
    private static void keptTexts() {
        java.util.List<String> shown = new java.util.ArrayList<>(Arrays.asList("", "a", "ab"));
        check(UiWire.keepsTyped(shown, "ab", ""), "the model text before any key");
        check(UiWire.keepsTyped(shown, "ab", "a"), "a text sent earlier");
        check(!UiWire.keepsTyped(shown, "ab", "ab"), "the same text: nothing to keep");
        check(!UiWire.keepsTyped(shown, "ab", "0x12"), "another text: the model's");
        check(!UiWire.keepsTyped(shown, "abc", "a"), "not the text sent last");
        check(!UiWire.keepsTyped(Arrays.asList(""), "", "x"), "nothing sent");
        check(!UiWire.keepsTyped(null, "ab", "a"), "no list");
        // A deleted unit: the model still draws the longer text sent before it.
        java.util.List<String> deleted = new java.util.ArrayList<>(Arrays.asList("", "a", "ab", "a"));
        check(UiWire.keepsTyped(deleted, "a", "ab"), "a deletion is kept too");
        java.util.List<String> full = new java.util.ArrayList<>(Arrays.asList("m"));
        for (int i = 1; i < UiWire.SHOWN_MAX; i++) {
            UiWire.noteShown(full, "t" + i);
        }
        check(full.size() == UiWire.SHOWN_MAX, "filled");
        UiWire.noteShown(full, "over");
        check(full.isEmpty(), "past the bound: emptied");
        UiWire.noteShown(full, "next");
        check(full.isEmpty() && !UiWire.keepsTyped(full, "next", "m"), "stays empty, keeps nothing");
    }

    private static void screenInputs() {
        // The same strings the Rust tests decode (yw-engine wire::tests, tests/fuzz_lite_android_input.rs seeds).
        check(Arrays.equals(UiWire.press(3, 7), utf8("{\"t\":\"press\",\"rev\":3,\"slot\":7}")), "press");
        check(Arrays.equals(UiWire.edit(2, 1, "a\"b"), utf8("{\"t\":\"edit\",\"rev\":2,\"slot\":1,\"text\":\"a\\\"b\"}")), "edit");
        check(UiWire.edit(1, 1, "a".repeat(UiWire.INPUT_MAX)) == null, "edit too long");
        check(Arrays.equals(UiWire.rendered(9, -1, 8), utf8("{\"t\":\"rendered\",\"rev\":9,\"focus\":null,\"of\":null}")),
                "rendered none");
        check(Arrays.equals(UiWire.rendered(9, 4, 8), utf8("{\"t\":\"rendered\",\"rev\":9,\"focus\":4,\"of\":8}")), "rendered");
        check(Arrays.equals(UiWire.life("back"), utf8("{\"t\":\"life\",\"e\":\"back\"}")), "life");
        check(Arrays.equals(UiWire.tick(), utf8("{\"t\":\"tick\"}")), "tick");
        check(Arrays.equals(UiWire.timer("send_check"), utf8("{\"t\":\"timer\",\"id\":\"send_check\"}")), "timer");
        check(Arrays.equals(UiWire.copied(5, true), utf8("{\"t\":\"copied\",\"id\":5,\"ok\":true}")), "copied");
        check(UiWire.TICK_MS == 250, "tick period");
        // 2026-11-25 A2-8: the shell's inputs (yw-android ui_host EVENTS_INPUT, WAKE_INPUT).
        check(Arrays.equals(UiWire.events(), utf8("{\"t\":\"events\"}")), "events");
        check(Arrays.equals(UiWire.wake(), utf8("{\"t\":\"wake\"}")), "wake");
        check(Arrays.equals(UiWire.life("screen_off"), utf8("{\"t\":\"life\",\"e\":\"screen_off\"}")), "screen off");
        // 2026-12-11 A7-4b: S22's hold area (yw-engine wire::tests decodes the same strings).
        check(Arrays.equals(UiWire.hold(4, true), utf8("{\"t\":\"hold\",\"rev\":4,\"down\":true}")), "hold down");
        check(Arrays.equals(UiWire.hold(4, false), utf8("{\"t\":\"hold\",\"rev\":4,\"down\":false}")), "hold up");
        ResetHold hold = new ResetHold();
        check(hold.event(4, ResetHold.UP, true) == null && hold.end(4) == null, "nothing ends with no hold");
        // 2026-12-11 (A7-4b review): only a clean finger or stylus on a touchscreen starts it.
        int screen = 0x1002;
        int finger = ResetHold.TOOL_FINGER;
        for (int flag : new int[] {ResetHold.FLAG_OBSCURED, ResetHold.FLAG_PARTIALLY_OBSCURED,
                ResetHold.FLAG_ACCESSIBILITY}) {
            check(hold.down(4, flag, screen, finger) == null && !hold.held(), "flag " + flag);
        }
        for (int tool : new int[] {0, 3, 4, 5}) {
            check(hold.down(4, 0, screen, tool) == null && !hold.held(), "tool " + tool);
        }
        for (int source : new int[] {0x2002, 0x0010_0008, 0x0002_0004, 0x101, 0}) {
            check(hold.down(4, 0, source, finger) == null && !hold.held(), "source " + source);
        }
        check(ResetHold.startsOn(0, screen, ResetHold.TOOL_STYLUS), "a stylus");
        check(Arrays.equals(hold.down(4, 0, screen, finger), UiWire.hold(4, true)) && hold.held(), "down starts");
        check(hold.event(4, ResetHold.MOVE, true) == null && hold.held(), "a move inside keeps it");
        check(Arrays.equals(hold.event(5, ResetHold.MOVE, false), UiWire.hold(5, false)) && !hold.held(), "out ends");
        for (int ends : new int[] {ResetHold.UP, ResetHold.CANCEL, ResetHold.POINTER_DOWN}) {
            hold.down(6, 0, screen, finger);
            check(Arrays.equals(hold.event(6, ends, true), UiWire.hold(6, false)) && !hold.held(), "ends " + ends);
            check(hold.event(6, ends, true) == null, "once " + ends);
        }
        hold.down(7, 0, screen, finger);
        check(Arrays.equals(hold.end(7), UiWire.hold(7, false)) && hold.end(7) == null, "focus loss ends once");
        // A configuration change after a progress redraw ends the hold on the current revision.
        hold.down(8, 0, screen, finger);
        check(Arrays.equals(hold.end(9), utf8("{\"t\":\"hold\",\"rev\":9,\"down\":false}")), "configuration ends hold");
        check(!hold.held() && hold.end(9) == null && hold.event(9, ResetHold.UP, true) == null, "one release");
    }

    private static void qrModules() {
        // 3 x 3 modules: 101 010 101 -> 1010 1010 1(000 0000) -> "aa80".
        boolean[] dark = UiWire.qrModules(3, "aa80");
        check(dark != null && dark.length == 9, "size");
        boolean[] want = {true, false, true, false, true, false, true, false, true};
        check(Arrays.equals(dark, want), "modules");
        check(UiWire.qrModules(3, "aa8") == null, "short");
        check(UiWire.qrModules(3, "aa8z") == null, "not hex");
        check(UiWire.qrModules(0, "") == null, "empty");
    }

    /** 2026-11-28 A3-10: the facts of yw-android approval_wire::tests::the_java_facts, byte for byte. */
    private static void approvalFacts() {
        check(text(ApprovalWire.ready(3, 2, 1080, 2200, 2625, 1000, 26, Wire.factsMembers(35, "2026-10-01", false, false)
                        + "," + Wire.a11yMembers(0, java.util.List.of())))
                .equals("{\"t\":\"a_ready\",\"shown\":3,\"win\":2,\"w\":1080,\"h\":2200,\"dens\":2625,\"font\":1000,\"mono\":26,"
                        + "\"sdk\":35,\"patch\":\"2026-10-01\",\"adb\":false,\"adbw\":false,\"a11yn\":0,\"a11y\":[]}"), "ready");
        check(text(ApprovalWire.facts(2, Wire.factsMembers(35, "2026-10-01", true, false) + ","
                                + Wire.a11yMembers(1, java.util.List.of("Reader"))))
                        .equals("{\"t\":\"a_facts\",\"win\":2,\"sdk\":35,\"patch\":\"2026-10-01\",\"adb\":true,"
                                + "\"adbw\":false,\"a11yn\":1,\"a11y\":[\"Reader\"]}"),
                "facts again");
        check(text(ApprovalWire.metrics(2, 1080, 2200, 2625, 1000, 26))
                .equals("{\"t\":\"a_metrics\",\"win\":2,\"w\":1080,\"h\":2200,\"dens\":2625,\"font\":1000,\"mono\":26}"), "metrics");
        // 2026-12-03 A3-13f (approval_wire::tests::the_java_facts).
        check(text(ApprovalWire.present(2, Presentation.ON)).equals("{\"t\":\"a_present\",\"win\":2,\"e\":\"on\"}"), "on");
        check(text(ApprovalWire.present(2, Presentation.OFF)).equals("{\"t\":\"a_present\",\"win\":2,\"e\":\"off\"}"),
                "off");
        check(text(ApprovalWire.present(2, Presentation.FAIL)).equals("{\"t\":\"a_present\",\"win\":2,\"e\":\"fail\"}"),
                "fail");
        check(text(ApprovalWire.widths(2, 1, 40, new int[] {10, 0, 22}))
                .equals("{\"t\":\"a_widths\",\"win\":2,\"req\":1,\"h\":40,\"w\":[10,0,22]}"), "widths");
        check(text(ApprovalWire.widths(2, 3, 40, new int[0])).equals("{\"t\":\"a_widths\",\"win\":2,\"req\":3,\"h\":40,\"w\":[]}"),
                "a height-only answer");
        check(text(ApprovalWire.touch(2, 4, false, 0, 1, new long[][] {{10, -3, 1000}, {12, 20, 1004}},
                1000, 1005, 30, 2, 4098, 1, true))
                .equals("{\"t\":\"a_touch\",\"win\":2,\"rev\":4,\"generic\":false,\"a\":0,\"p\":1,\"s\":[[10,-3,1000],[12,20,1004]],\"down\":1000,"
                        + "\"sent\":1005,\"scroll\":30,\"flags\":2,\"src\":4098,\"tool\":1,\"focus\":true}"), "touch");
        // Flags and sources are unsigned on the wire (a high bit set in Java's int is not a negative number).
        check(text(ApprovalWire.touch(2, 4, false, 2, 1, new long[][] {{0, 0, 1}}, 1, 1, 0, 0x80000000, 0x1002, 1, false))
                .contains("\"flags\":2147483648,\"src\":4098"), "unsigned flags");
        check(text(ApprovalWire.key(2, 4, true, 0, 900, 905))
                .equals("{\"t\":\"a_key\",\"win\":2,\"code\":4,\"down\":true,\"rep\":0,\"at\":900,\"sent\":905}"), "key");
        for (String event : new String[] {"resume", "pause", "focus", "blur"}) {
            check(text(ApprovalWire.life(2, event)).equals("{\"t\":\"a_life\",\"win\":2,\"e\":\"" + event + "\"}"), "life " + event);
        }
        check(text(ApprovalWire.tick(2, 1000, 1001)).equals("{\"t\":\"a_tick\",\"win\":2,\"at\":1000,\"sent\":1001}"), "tick");
        check(text(ApprovalWire.back(2)).equals("{\"t\":\"a_back\",\"win\":2}"), "back");
        check(text(ApprovalWire.gone(3, 2)).equals("{\"t\":\"a_gone\",\"shown\":3,\"win\":2}"), "gone");
        // Display facts as Rust takes them.
        check(ApprovalWire.scale(2.625f) == 2625 && ApprovalWire.scale(0.01f) == 100 && ApprovalWire.scale(40f) == 10_000,
                "scale");
        check(ApprovalWire.width(10.2, 0) == 11 && ApprovalWire.width(-3, 0) == 0 && ApprovalWire.width(9e9, 1) == 4096
                && ApprovalWire.width(Double.NaN, 1) == 1, "widths are rounded up and bounded");
        check(ApprovalWire.side(0) == 1 && ApprovalWire.side(200_000) == 100_000, "sides are bounded");
        // The frames' members: a_chars code points (one per Unicode scalar, as Rust's chars) and a_keep.
        int[] asked = ApprovalWire.asked(Json.parse(utf8("{\"t\":\"a_chars\",\"win\":2,\"req\":5,\"role\":\"mono_small\","
                + "\"chars\":\"0\uAC00\\\"\uD83D\uDE00\"}")));
        check(asked != null && asked.length == 4 && asked[1] == 0xAC00 && asked[3] == 0x1F600, "asked code points");
        StringBuilder many = new StringBuilder();
        for (int at = 0; at <= ApprovalWire.ASK_MAX; at++) {
            many.append('a');
        }
        check(ApprovalWire.asked(Json.parse(utf8("{\"chars\":\"" + many + "\"}"))) == null, "past the ask bound");
        java.util.List<long[]> kept = ApprovalWire.kept(
                Json.parse(utf8("{\"t\":\"a_keep\",\"wins\":[{\"shown\":7,\"win\":2},{\"shown\":8,\"win\":0}]}")));
        check(kept.size() == 2 && kept.get(0)[0] == 7 && kept.get(0)[1] == 2 && kept.get(1)[0] == 8 && kept.get(1)[1] == 0,
                "kept");
        check(ApprovalWire.kept(Json.parse(utf8("{\"t\":\"a_keep\",\"wins\":[{\"shown\":7,\"win\":-1}]}"))).isEmpty(),
                "an unreadable entry keeps nothing");
    }

    /** 2026-11-28 A3-10 (spec/15 §8.6 (f)): Rust refuses a fact past 64 samples, so a long batch goes as several. */
    private static void approvalTouchSplit() {
        long[][] samples = new long[150][];
        for (int at = 0; at < samples.length; at++) {
            samples[at] = new long[] {at, at, 1000 + at};
        }
        java.util.List<byte[]> facts = ApprovalWire.touches(2, 4, false, 1, 1, samples, 900, 1200, 0, 0, 4098, 1, true);
        check(facts.size() == 3, "three facts");
        Object first = Json.parse(facts.get(0));
        Object last = Json.parse(facts.get(2));
        check(Json.number(first, "a", -1) == 2 && Json.list(first, "s").size() == 64, "the oldest 64 as a move");
        check(Json.number(Json.parse(facts.get(1)), "a", -1) == 2 && Json.list(Json.parse(facts.get(1)), "s").size() == 64,
                "the next 64 as a move");
        check(Json.number(last, "a", -1) == 1 && Json.list(last, "s").size() == 22, "the event's own action with the rest");
        long expected = 1000;
        for (byte[] fact : facts) {
            check(Boolean.FALSE.equals(Json.bool(Json.parse(fact), "generic")), "touch dispatch on every part");
            for (Object sample : Json.list(Json.parse(fact), "s")) {
                check(((Long) ((java.util.List<?>) sample).get(2)) == expected, "in order, none lost");
                expected++;
            }
        }
        check(expected == 1150, "every sample sent");
        for (byte[] fact : ApprovalWire.touches(2, 4, true, 8, 1, samples, 900, 1200, 0, 0, 0x2002, 3, true)) {
            check(Boolean.TRUE.equals(Json.bool(Json.parse(fact), "generic")), "generic dispatch even on split moves");
        }
        check(ApprovalWire.touches(2, 4, false, 0, 1, new long[][] {{1, 2, 3}}, 3, 3, 0, 0, 4098, 1, true).size() == 1,
                "one fact");
        // 2026-11-28 A3-10 review: the bounds (a `>=` in the split loop passed the 150 case): {samples, facts, last's}.
        int[][] bounds = {{1, 1, 1}, {64, 1, 64}, {65, 2, 1}, {128, 2, 64}, {129, 3, 1}};
        for (int[] bound : bounds) {
            long[][] some = new long[bound[0]][];
            for (int at = 0; at < some.length; at++) {
                some[at] = new long[] {at, at, 1000 + at};
            }
            java.util.List<byte[]> split = ApprovalWire.touches(2, 4, false, 1, 1, some, 900, 1200, 0, 0, 4098, 1, true);
            check(split.size() == bound[1], bound[0] + " samples: " + bound[1] + " facts");
            int sent = 0;
            for (int at = 0; at < split.size(); at++) {
                Object fact = Json.parse(split.get(at));
                int count = Json.list(fact, "s").size();
                boolean ending = at == split.size() - 1;
                check(count > 0 && count <= ApprovalWire.SAMPLES_MAX, bound[0] + " samples: every fact has 1 to 64");
                check(Json.number(fact, "a", -1) == (ending ? 1 : 2), bound[0] + " samples: moves, then the event's action");
                check(!ending || count == bound[2], bound[0] + " samples: the last fact's count");
                sent += count;
            }
            check(sent == bound[0], bound[0] + " samples: none lost");
        }
    }

    /** The model of yw-android approval_wire::tests::the_frames. */
    private static final String APPROVAL_MODEL = "{\"t\":\"a_model\",\"win\":2,\"rev\":3,\"fonts\":[{\"r\":\"body\",\"h\":40,"
            + "\"cp\":[97,98],\"w\":[10,11]}],\"top\":[],\"view\":[0,10,1080,900],\"content\":1500,\"items\":[{\"k\":\"text\",\"x\":4,"
            + "\"y\":-2,\"r\":\"body\",\"c\":\"text\",\"s\":\"ab\",\"m\":[[0,1,\"escape\"]]},{\"k\":\"box\",\"b\":[0,1,2,3],\"f\":\"card\","
            + "\"l\":\"card_border\",\"rad\":5}],\"bar\":[],\"reject\":[20,1800,520,1900],\"focus\":\"reject\"}";

    private static void approvalModel() {
        ApprovalModel model = ApprovalModel.parse(Json.parse(utf8(APPROVAL_MODEL)));
        check(model != null && model.win == 2 && model.rev == 3 && model.content == 1500, "read");
        check(java.util.Arrays.equals(model.view, new int[] {0, 10, 1080, 900}) && model.maxScroll() == 610, "viewport");
        check(model.height("body") == 40 && model.height("mono") == 0, "line heights");
        ApprovalModel.Item text = model.items.get(0);
        check(text.text && "body".equals(text.role) && text.y == -2, "a text item");
        check(java.util.Arrays.equals(text.xs, new int[] {4, 14}), "code point i at x plus the advances before it");
        check(text.colors[0] == ApprovalModel.color("escape") && text.colors[1] == ApprovalModel.color("text"), "marks");
        ApprovalModel.Item box = model.items.get(1);
        check(!box.text && java.util.Arrays.equals(box.box, new int[] {0, 1, 2, 3}) && box.radius == 5
                && box.fill == ApprovalModel.color("card") && box.line == ApprovalModel.color("card_border"), "a box");
        check(!model.blank(), "not blank");
        check(java.util.Arrays.equals(model.reject, new int[] {20, 1800, 520, 1900}), "the reject region (2026-12-04 A5-6)");
        check(model.right(text) == 25 && model.right(box) == 2, "a text's right edge is its last advance's");
        ApprovalModel blank = ApprovalModel.parse(Json.parse(utf8("{\"t\":\"a_model\",\"win\":2,\"rev\":4,\"fonts\":[],\"top\":[],"
                + "\"view\":[0,0,1080,0],\"content\":0,\"items\":[],\"bar\":[],\"reject\":[0,0,0,0],\"focus\":\"reject\"}")));
        check(blank != null && blank.blank() && blank.maxScroll() == 0, "the empty model of a window waiting for widths");
        check(blank.reject == null, "no reject region in a blank model");
    }

    private static void approvalModelRefused() {
        String[][] edits = {
            {"\"focus\":\"reject\"", "\"focus\":\"approve\""},
            {"\"r\":\"body\",\"c\"", "\"r\":\"huge\",\"c\""},
            {"\"c\":\"text\"", "\"c\":\"pink\""},
            {"\"s\":\"ab\"", "\"s\":\"abc\""},
            {"[[0,1,\"escape\"]]", "[[0,3,\"escape\"]]"},
            {"[[0,1,\"escape\"]]", "[[1,0,\"escape\"]]"},
            {"\"rev\":3", "\"rev\":0"},
            {"\"win\":2", "\"win\":0"},
            {"[0,10,1080,900]", "[0,900,1080,10]"},
            {"\"content\":1500", "\"content\":-1"},
            {"\"w\":[10,11]", "\"w\":[10]"},
            {"\"w\":[10,11]", "\"w\":[10,4097]"},
            {"\"h\":40", "\"h\":0"},
            {"\"rad\":5", "\"rad\":5,\"x\":1"},
            {"\"k\":\"box\"", "\"k\":\"image\""},
            {",\"focus\":\"reject\"", ""},
            // 2026-12-04 A5-6: the reject region is required and read strictly.
            {",\"reject\":[20,1800,520,1900]", ""},
            {"[20,1800,520,1900]", "[520,1800,20,1900]"},
            {"[20,1800,520,1900]", "[20,1800,520]"},
            {"[20,1800,520,1900]", "null"},
        };
        for (String[] edit : edits) {
            String frame = APPROVAL_MODEL.replace(edit[0], edit[1]);
            check(!frame.equals(APPROVAL_MODEL), "the edit applies: " + edit[1]);
            check(ApprovalModel.parse(Json.parse(utf8(frame))) == null, "refused: " + edit[1]);
        }
        String twice = APPROVAL_MODEL.replace("\"fonts\":[{\"r\":\"body\",\"h\":40,\"cp\":[97,98],\"w\":[10,11]}]",
                "\"fonts\":[{\"r\":\"body\",\"h\":40,\"cp\":[97,98],\"w\":[10,11]},{\"r\":\"body\",\"h\":40,\"cp\":[],\"w\":[]}]");
        check(ApprovalModel.parse(Json.parse(utf8(twice))) == null, "a role's table twice");
        check(ApprovalModel.parse(Json.parse(utf8("{\"t\":\"a_bar\",\"win\":2,\"rev\":3,\"bar\":[]}"))) == null, "not a model");
    }

    private static void approvalBar() {
        ApprovalModel model = ApprovalModel.parse(Json.parse(utf8(APPROVAL_MODEL)));
        ApprovalModel next = model.withBar(Json.parse(utf8("{\"t\":\"a_bar\",\"win\":2,\"rev\":3,\"bar\":[{\"k\":\"text\",\"x\":0,"
                + "\"y\":0,\"r\":\"body\",\"c\":\"muted\",\"s\":\"ba\",\"m\":[]}]}")));
        check(next != null && next.bar.size() == 1 && next.items == model.items && next.rev == 3
                && next.reject == model.reject, "same revision: the bar");
        check(java.util.Arrays.equals(next.bar.get(0).xs, new int[] {0, 11}), "positioned from the model's tables");
        check(model.withBar(Json.parse(utf8("{\"t\":\"a_bar\",\"win\":2,\"rev\":4,\"bar\":[]}"))) == null, "another revision");
        check(model.withBar(Json.parse(utf8("{\"t\":\"a_bar\",\"win\":3,\"rev\":3,\"bar\":[]}"))) == null, "another window");
        check(model.withBar(Json.parse(utf8("{\"t\":\"a_bar\",\"win\":2,\"rev\":3,\"bar\":[{\"k\":\"text\",\"x\":0,\"y\":0,"
                + "\"r\":\"body\",\"c\":\"muted\",\"s\":\"z\",\"m\":[]}]}"))) == null, "a code point with no width");
    }

    /** The words of yw-android approval_wire::ink_words and approval_host::layout::Role::ALL. */
    private static void approvalInks() {
        String[] rust = {"text", "muted", "info_text", "info_bg", "info_accent", "card", "card_border", "danger_bg",
            "danger_text", "danger_accent", "warn_bg", "warn_text", "warn_accent", "blocked_bg", "blocked_text", "focus",
            "primary_text", "escape", "ai_bg", "primary", "disabled", "bg"};
        for (String word : rust) {
            check(ApprovalModel.color(word) != null, "ink " + word);
        }
        check(ApprovalModel.inkWords().size() == rust.length, "no other ink");
        check(ApprovalModel.color("pink") == null && ApprovalModel.color(null) == null, "unknown inks");
        check(ApprovalModel.ROLES.equals(java.util.Arrays.asList("title", "subtitle", "body", "bold", "caption", "mono",
                "mono_small")), "roles");
    }

    /** 2026-11-28 A3-10 (spec/15 §8.4): the approval windows in a SecretWindows, a_close_win by instance alone. */
    private static void approvalWindows() {
        SecretWindows<FakeWin> windows = new SecretWindows<>();
        check(windows.launch(7, true) && windows.admits(7, false), "an asked approval window lives");
        check(!windows.admits(7, true), "a restored one does not");
        FakeWin first = new FakeWin(7, 1);
        windows.created(first);
        check(!windows.launch(7, true), "not started twice");
        check(windows.findWin(1) == first && windows.findWin(2) == null, "found by instance alone");
        FakeWin late = new FakeWin(7, 2);
        windows.created(late);
        FakeWin found = windows.findWin(2);
        if (found != null) {
            found.closeFromRust();
        }
        check(late.closed && !first.closed, "a_close_win closes that instance only");
        windows.destroyed(late);
        windows.close(7);
        check(first.closed && !windows.admits(7, false), "a_close closes the approval window's every instance");
        windows.destroyed(first);
        // 2026-11-28 A3-10 review (spec/15 §18 76): a held ready is closed, then the same ShownId asked again.
        windows.reopen(7);
        check(windows.launch(7, true) && windows.admits(7, false), "a_open after a_close of the same ShownId starts it");
        FakeWin again = new FakeWin(7, 3);
        windows.created(again);
        check(windows.findWin(3) == again && !windows.launch(7, true), "the new window lives, not started twice");
        check(!windows.admits(7, true), "a restored one still does not");
    }

    /**
     * 2026-11-28 A3-10 review (spec/15 §8.4): a close and an open in one batch; the window that called finish() is
     * no Activity to start from, so the open waits for the next onStart (the screen below coming back).
     */
    private static void startFromFinishing() {
        StartFrom<FakeWin> top = new StartFrom<>();
        SecretWindows<FakeWin> windows = new SecretWindows<>();
        java.util.function.Predicate<FakeWin> finishing = window -> window.closed;
        FakeWin main = new FakeWin(0, 0);
        top.started(main);
        check(top.from(finishing) == main, "the main screen in front");
        check(windows.launch(7, top.from(finishing) != null), "the first approval starts from it");
        FakeWin first = new FakeWin(7, 1);
        windows.created(first);
        top.started(first);
        // a_close 7, then a_open 8, applied back to back: first has called finish() but not stopped yet.
        windows.close(7);
        check(first.closed && top.from(finishing) == null, "a finishing window is none to start from");
        check(!windows.launch(8, top.from(finishing) != null), "the open waits");
        top.gone(first);
        check(top.from(finishing) == null, "and stays waiting once it is gone");
        top.started(main);
        check(windows.takePending() == 8 && windows.launch(8, top.from(finishing) != null),
                "the next start takes it, from the screen that asked");
        top.gone(first);
        check(top.from(finishing) == main, "a late stop of the closed window does not clear the one in front");
    }

    private static String text(byte[] bytes) {
        return new String(bytes, StandardCharsets.UTF_8);
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }
}
