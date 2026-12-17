package dev.yw.app;

import static dev.yw.app.JvmTests.check;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** The in-app browser's pure rules (spec/15 §7.1-§7.4; 2026-12-05 A4-8). */
final class BrowserTests {
    private BrowserTests() {}

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    /** b_config → CONFIG → :browser's texts, and every frame out of its bounds refused. */
    static void config() {
        Object frame = Json.parse(utf8("{\"t\":\"b_config\",\"localhost\":true,\"modes\":\"off,off,off\","
                + "\"texts\":{\"OPEN\":\"In-app browser\",\"TABS\":\"Tabs {0}/{1}\",\"TAB_COUNT\":\"{0}/{1}\","
                + "\"BACK_ICON\":\"‹\",\"BACK\":\"Back\",\"DIALOG_FROM\":\"From {0}\"}}"));
        RelayFrame config = BrowserTexts.configFrame(frame);
        check(config != null && config.kind == RelayFrame.CONFIG, "a CONFIG");
        check(config.flags == (RelayFrame.FLAG_LOCALHOST | RelayFrame.FLAG_SAFE_BROWSING), "the toggle (sb missing: on)");
        check("off,off,off".equals(new String(config.modes, StandardCharsets.US_ASCII)), "the modes");
        BrowserTexts texts = BrowserTexts.parse(config.texts);
        check(texts != null && "In-app browser".equals(texts.get("OPEN")), "a text by name");
        check("".equals(texts.get("MISSING")), "a missing name is the empty text");
        check("Tabs 3/8".equals(texts.fill("TABS", "3", "8")), "a template filled");
        check("3/8".equals(texts.fill("TAB_COUNT", "3", "8")), "compact count");
        check("‹".equals(texts.get("BACK_ICON")) && "Back".equals(texts.get("BACK")), "icon and name");
        check("From {1}x".equals(BrowserTexts.fillTemplate("From {0}", "{1}x")), "one pass: a value is not read again");
        check("{2}".equals(BrowserTexts.fillTemplate("{2}", "a")), "a placeholder with no value stays");
        Object off = Json.parse(utf8("{\"t\":\"b_config\",\"localhost\":false,\"modes\":\"\",\"texts\":{\"OK\":\"OK\"}}"));
        check(BrowserTexts.configFrame(off) != null && BrowserTexts.configFrame(off).flags == RelayFrame.FLAG_SAFE_BROWSING,
                "the toggle off");
        // 2026-12-06 A4-8b: Safe Browsing off only by a JSON false; the wipe count read apart (no flag from Rust).
        Object sbOff = Json.parse(utf8("{\"localhost\":false,\"modes\":\"rabby,phantom,xverse\",\"sb\":false,\"wipe\":3,"
                + "\"texts\":{\"OK\":\"OK\"}}"));
        RelayFrame noSb = BrowserTexts.configFrame(sbOff);
        check(noSb != null && noSb.flags == 0, "Safe Browsing off");
        check(BrowserTexts.wipeCount(sbOff) == 3 && BrowserTexts.wipeCount(off) == -1, "the wipe count");
        check(BrowserTexts.wipeCount(Json.parse(utf8("{\"wipe\":-1}"))) == -1
                && BrowserTexts.wipeCount(Json.parse(utf8("{\"wipe\":\"1\"}"))) == -1, "an odd wipe count");
        RelayFrame wiped = noSb.withFlags(noSb.flags | RelayFrame.FLAG_WIPE);
        check(wiped.flags == RelayFrame.FLAG_WIPE && wiped.texts == noSb.texts && wiped.modes == noSb.modes,
                "withFlags keeps the rest");
        String[] refused = {
            "{\"modes\":\"off\",\"texts\":{\"OK\":\"OK\"}}",
            "{\"localhost\":1,\"modes\":\"off\",\"texts\":{\"OK\":\"OK\"}}",
            "{\"localhost\":true,\"modes\":\"Off\",\"texts\":{\"OK\":\"OK\"}}",
            "{\"localhost\":true,\"modes\":\"off\"}",
            "{\"localhost\":true,\"modes\":\"off\",\"texts\":{}}",
            "{\"localhost\":true,\"modes\":\"off\",\"texts\":{\"ok\":\"OK\"}}",
            "{\"localhost\":true,\"modes\":\"off\",\"texts\":{\"OK\":1}}",
            "{\"localhost\":true,\"modes\":\"off\",\"texts\":[\"OK\"]}",
        };
        for (String json : refused) {
            check(BrowserTexts.configFrame(Json.parse(utf8(json))) == null, "refused: " + json);
        }
        StringBuilder many = new StringBuilder("{\"localhost\":true,\"modes\":\"off\",\"texts\":{");
        for (int index = 0; index <= BrowserTexts.NAMES_MAX; index++) {
            many.append(index == 0 ? "" : ",").append("\"N").append(index).append("\":\"x\"");
        }
        check(BrowserTexts.configFrame(Json.parse(utf8(many.append("}}").toString()))) == null, "too many names");
        StringBuilder large = new StringBuilder();
        for (int index = 0; index < 20; index++) {
            large.append(index == 0 ? "" : ",").append("\"N").append(index).append("\":\"");
            for (int unit = 0; unit < BrowserTexts.TEXT_MAX; unit++) {
                large.append('x');
            }
            large.append('"');
        }
        check(BrowserTexts.configFrame(Json.parse(utf8("{\"localhost\":true,\"modes\":\"off\",\"texts\":{" + large
                + "}}"))) == null, "more than TEXTS_MAX bytes");
        check(BrowserTexts.parse(utf8("{\"OK\":\"OK\"")) == null && BrowserTexts.parse(new byte[0]) == null,
                "texts that do not read");
        check(BrowserTexts.parse(utf8("{\"OK\":\"\\\"q\\\"\\n\"}")).get("OK").equals("\"q\"\n"), "escapes round-trip");
    }

    /** Page text drawn by the browser: what yw-core escapes is escaped, lone surrogates too, cut with an ellipsis. */
    static void clean() {
        check("a[U+202E]b".equals(BrowserTexts.clean("a\u202Eb", 100, true)), "bidi override");
        check("[U+200B][U+FEFF][U+0000][U+0009]".equals(BrowserTexts.clean("\u200B\uFEFF\u0000\t", 100, true)),
                "zero-width, BOM, NUL, TAB");
        check("x\ny".equals(BrowserTexts.clean("x\ny", 100, true)), "a line feed kept in a dialog");
        check("x[U+000A]y".equals(BrowserTexts.clean("x\ny", 100, false)), "and escaped on one line");
        check("[U+D800]a".equals(BrowserTexts.clean("\uD800a", 100, true)), "a lone surrogate");
        check("\uD83D\uDE00".equals(BrowserTexts.clean("\uD83D\uDE00", 100, true)), "a pair stays");
        check("[U+E0041]".equals(BrowserTexts.clean(new String(Character.toChars(0xE0041)), 100, true)), "a tag");
        check("[U+0336]".equals(BrowserTexts.clean("\u0336", 100, true)), "a combining overlay");
        check("abc\u2026".equals(BrowserTexts.clean("abcdef", 3, true)), "cut");
        check("".equals(BrowserTexts.clean(null, 3, true)), "null");
        check("\uD55C\uAD6D\uC5B4 ok".equals(BrowserTexts.clean("\uD55C\uAD6D\uC5B4 ok", 100, true)), "plain text stays");
        check("report[U+202E]fdp.apk".equals(BrowserTexts.fileName("report\u202Efdp.apk", "download")),
                "a file name's bidi override");
        check("a_b_c".equals(BrowserTexts.fileName("a/b\\c", "download")), "no path");
        check("download".equals(BrowserTexts.fileName("...", "download")), "never empty or hidden");
        check("x".equals(BrowserTexts.fileName("..x", "download")), "no leading dot");
    }

    /** Which navigations open (spec/15 §7.1). */
    static void verdicts() {
        String[] open = {
            "https://example.com/", "https://EXAMPLE.com/a?b#c", "https://a.example.com:8443/", "https://xn--bcher-kva.example/",
            "https://example.com:443/x", "https://a_b.example.com/", "https://_dmarc.example.com:8443/x",
        };
        for (String url : open) {
            check(BrowserUrl.verdict(url, false) == BrowserUrl.OPEN, "open: " + url);
        }
        String[] loopback = {"http://localhost:5173/", "http://127.0.0.1:5173/x", "http://localhost/"};
        for (String url : loopback) {
            check(BrowserUrl.verdict(url, true) == BrowserUrl.OPEN, "loopback with the toggle: " + url);
            check(BrowserUrl.verdict(url, false) == BrowserUrl.REFUSED_LOCALHOST, "loopback without: " + url);
        }
        String[] refused = {
            null, "", "intent://scan/#Intent;scheme=zxing;end", "file:///sdcard/x.html", "content://x/y",
            "javascript:alert(1)", "data:text/html,<b>x</b>", "blob:https://example.com/0f0f", "wc:abc@2?relay-protocol=irn",
            "http://example.com/", "http://[::1]:5173/", "http://10.0.2.2:5173/", "https://user@example.com/",
            "https://user:pw@example.com/", "https://[::1]/", "ftp://example.com/", "chrome://version",
            "about:srcdoc", "https:///x", "https://exa mple.com/", "market://details?id=x", "https://example.com:0/",
            "https://a_b.example.com:/", "https://a_b.example.com:99999/", "https://a_b.example.com:8a/",
            "https://a_b.ex!ample.com/", "https://u@a_b.example.com/", "https://A_B.example.com./",
        };
        for (String url : refused) {
            int verdict = BrowserUrl.verdict(url, true);
            check(verdict == BrowserUrl.REFUSED, "refused: " + url + " -> " + verdict);
        }
        check(BrowserUrl.verdict("about:blank", false) == BrowserUrl.BLANK, "about:blank goes through");
    }

    /** A typed address (spec/15 §7.1). */
    static void typed() {
        check("https://example.com".equals(BrowserUrl.typed("example.com")), "https added");
        check("https://example.com/a?u=https://x".equals(BrowserUrl.typed("example.com/a?u=https://x")),
                "a :// later is not a scheme");
        check("https://example.com:8443/x".equals(BrowserUrl.typed(" example.com:8443/x ")), "a port, trimmed");
        check("http://localhost:5173/".equals(BrowserUrl.typed("http://localhost:5173/")), "loopback as typed");
        check("https://example.com".equals(BrowserUrl.typed("HTTPS://Example.COM")), "lowercased");
        check("https://xn--bcher-kva.example/x".equals(BrowserUrl.typed("b\u00FCcher.example/x")), "IDN to ASCII");
        check("https://foo_bar.example.com".equals(BrowserUrl.typed("foo_bar.example.com"))
                && BrowserUrl.verdict(BrowserUrl.typed("foo_bar.example.com"), false) == BrowserUrl.OPEN,
                "a typed host with _ opens (2026-12-06 A4-8 review)");
        check(BrowserUrl.typed("javascript:alert(1)") != null
                && BrowserUrl.verdict(BrowserUrl.typed("javascript:alert(1)"), true) == BrowserUrl.REFUSED,
                "another scheme stays itself and is refused");
        check(BrowserUrl.verdict(BrowserUrl.typed("intent:#Intent;end"), true) == BrowserUrl.REFUSED, "intent");
        check(BrowserUrl.verdict(BrowserUrl.typed("data:text/html,x"), true) == BrowserUrl.REFUSED, "data");
        String[] none = {
            null, "", "   ", "exa mple.com", "example.com/\u202E", "user@example.com", "https://u:p@example.com/",
            "https://", "a\tb",
        };
        for (String text : none) {
            check(BrowserUrl.typed(text) == null, "refused outright: " + text);
        }
        StringBuilder longest = new StringBuilder("example.com/");
        while (longest.length() <= BrowserUrl.TYPED_MAX) {
            longest.append('a');
        }
        check(BrowserUrl.typed(longest.toString()) == null, "too long");
    }

    /** The address bar: the origin only, ASCII, in full; no origin for anything else (spec/15 §7.1, §7.4). */
    static void shown() {
        check("https://example.com".equals(BrowserUrl.shown("https://example.com/path?q=1#x")), "the origin only");
        check("https://a.example.com:8443".equals(BrowserUrl.shown("https://A.example.com:8443/")), "a port kept");
        check("https://example.com".equals(BrowserUrl.shown("https://example.com:443/")), "the default port dropped");
        check("http://localhost:5173".equals(BrowserUrl.shown("http://localhost:5173/")), "loopback");
        check("https://xn--80ak6aa92e.com".equals(BrowserUrl.shown("https://xn--80ak6aa92e.com/")), "punycode stays");
        check("https://a_b.example.com".equals(BrowserUrl.shown("https://A_B.example.com/x")), "a host with _");
        check("https://a_b.example.com:8443".equals(BrowserUrl.shown("https://a_b.example.com:8443/")),
                "a host with _ and a port");
        check(BrowserUrl.shown("about:blank") == null, "about:blank: no origin");
        check(BrowserUrl.shown("data:text/html,x") == null && BrowserUrl.shown("blob:https://example.com/1") == null
                && BrowserUrl.shown(null) == null && BrowserUrl.shown("http://example.com/") == null
                && BrowserUrl.shown("https://user@example.com/") == null, "no origin for anything else");
        StringBuilder host = new StringBuilder();
        for (int label = 0; label < 3; label++) {
            for (int unit = 0; unit < 63; unit++) {
                host.append('a');
            }
            host.append('.');
        }
        host.append("example.com");
        String origin = BrowserUrl.shown("https://" + host + "/");
        check(origin != null && origin.equals("https://" + host), "a long host in full");
        int[] span = BrowserUrl.hostSpan("https://example.com:8443");
        check(span[0] == 8 && span[1] == 19, "the host's span");
        int[] whole = BrowserUrl.hostSpan("https://example.com");
        check(whole[0] == 8 && whole[1] == 19, "the host's span with no port");
    }

    /** Downloads: https only, at most 256 MiB (spec/15 §7.3). */
    static void downloads() {
        check(BrowserUrl.download("https://example.com/f.bin", 10), "https");
        check(BrowserUrl.download("https://example.com/f.bin", -1), "unknown length (checked while copying)");
        check(BrowserUrl.download("https://example.com/f.bin", BrowserUrl.DOWNLOAD_MAX), "at the bound");
        check(!BrowserUrl.download("https://example.com/f.bin", BrowserUrl.DOWNLOAD_MAX + 1), "over the bound");
        check(!BrowserUrl.download("http://localhost:5173/f.bin", 10), "not loopback http");
        check(!BrowserUrl.download("http://example.com/f.bin", 10), "not http");
        check(!BrowserUrl.download("data:application/octet-stream;base64,AA==", 1), "not data");
        check(!BrowserUrl.download("blob:https://example.com/0", 1), "not blob");
        check(!BrowserUrl.download(null, 1), "not null");
        // 2026-12-06 A4-8 review: the question names the tab's page and the file's address, which may differ.
        String[] two = BrowserUrl.downloadOrigins("https://evil.example/x?y", "https://github.com/a/b/releases/f.apk");
        check("https://evil.example".equals(two[0]) && "https://github.com".equals(two[1]), "page and file differ");
        String[] same = BrowserUrl.downloadOrigins("https://example.com/", "https://example.com/f.bin");
        check(same[0].equals(same[1]), "page and file the same");
        String[] none = BrowserUrl.downloadOrigins(null, "https://example.com/f.bin");
        check(none[0] == null && "https://example.com".equals(none[1]), "an empty tab: no page origin");
        check(BrowserUrl.downloadOrigins("about:blank", "https://example.com/f")[0] == null, "a blank page");
        // Cookies only for the page's own origin.
        check(BrowserUrl.downloadCookies("https://example.com", "https://example.com/f.bin"), "same origin: cookies");
        check(!BrowserUrl.downloadCookies("https://evil.example", "https://example.com/f.bin"), "another origin: none");
        check(!BrowserUrl.downloadCookies("https://example.com", "https://cdn.example.com/f"), "another host: none");
        check(!BrowserUrl.downloadCookies("https://example.com", "https://example.com:8443/f"), "another port: none");
        check(!BrowserUrl.downloadCookies(null, "https://example.com/f") && !BrowserUrl.downloadCookies(
                "http://localhost:5173", "http://localhost:5173/f"), "no page or not https: none");
    }

    /** Eight tabs at most; the shown one moves on as tabs close. */
    static void tabList() {
        TabList<String> tabs = new TabList<>();
        List<String> names = new ArrayList<>();
        for (int index = 0; index < TabList.MAX; index++) {
            names.add("t" + index);
            check(tabs.add("t" + index), "add " + index);
            check(("t" + index).equals(tabs.current()), "a new tab is shown");
        }
        check(tabs.full() && !tabs.add("t8") && tabs.size() == TabList.MAX, "a ninth is refused");
        check(!tabs.add("t3"), "a tab once");
        check(tabs.select("t2") && "t2".equals(tabs.current()), "select");
        check(!tabs.select("x"), "not open");
        check("t3".equals(tabs.remove("t2")), "the next is shown");
        check("t3".equals(tabs.remove("t5")), "closing another keeps the shown");
        check(tabs.select("t7") && "t6".equals(tabs.remove("t7")), "the last closes: the one before");
        for (String name : names) {
            tabs.remove(name);
        }
        check(tabs.current() == null && tabs.size() == 0, "none left");
    }

    /**
     * The site-data wipe (2026-12-06 A4-8b review, spec/15 §7.3, §18 107 (4)): the main process keeps FLAG_WIPE on its
     * CONFIG until one send delivered it — no link, a failed send, then the HELLO's — and the marker file stays until
     * {@code :browser}'s wipe ran.
     */
    static void wipe() {
        byte[] modes = "off,off,off".getBytes(StandardCharsets.US_ASCII);
        RelayFrame plain = RelayFrame.config(RelayFrame.FLAG_SAFE_BROWSING, modes, new byte[0]);
        RelayFrame asked = plain.withFlags(plain.flags | RelayFrame.FLAG_WIPE);
        // No link: nothing sent, the kept copy keeps the wipe.
        RelayFrame out = RelayFrame.carryWipe(asked, null);
        RelayFrame kept = RelayFrame.keptAfter(out, false);
        check((kept.flags & RelayFrame.FLAG_WIPE) != 0, "kept with no link");
        // Rust's next b_config (no new count) while it waits: the wipe rides along; the send fails, still kept.
        out = RelayFrame.carryWipe(plain, kept);
        check((out.flags & RelayFrame.FLAG_WIPE) != 0 && (out.flags & RelayFrame.FLAG_SAFE_BROWSING) != 0,
                "carried on a newer CONFIG, its other flags kept");
        kept = RelayFrame.keptAfter(out, false);
        check((kept.flags & RelayFrame.FLAG_WIPE) != 0, "kept after a failed send");
        // The HELLO's send delivers it: the kept copy loses it, so a later link and CONFIG do not wipe again.
        kept = RelayFrame.keptAfter(kept, true);
        check(kept.flags == RelayFrame.FLAG_SAFE_BROWSING, "dropped once delivered");
        check((RelayFrame.carryWipe(plain, kept).flags & RelayFrame.FLAG_WIPE) == 0, "not sent twice");
        check((RelayFrame.carryWipe(plain, null).flags & RelayFrame.FLAG_WIPE) == 0, "no wipe asked, none sent");
        // A wipe asked while linked goes with that CONFIG and is not kept.
        check((RelayFrame.keptAfter(RelayFrame.carryWipe(asked, kept), true).flags & RelayFrame.FLAG_WIPE) == 0,
                "a wipe delivered at once is not kept");
        java.io.File folder;
        try {
            folder = java.nio.file.Files.createTempDirectory("yw-wipe").toFile();
        } catch (java.io.IOException failed) {
            throw new AssertionError("a temp folder", failed);
        }
        try {
            check(!WipeMarker.pending(folder), "none at first");
            check(WipeMarker.set(folder) && WipeMarker.pending(folder), "marked");
            check(WipeMarker.set(folder) && WipeMarker.pending(folder), "marked twice: still one mark");
            check(WipeMarker.clear(folder) && !WipeMarker.pending(folder), "cleared after the wipe");
            check(WipeMarker.clear(folder), "clearing nothing is fine");
            java.io.File missing = new java.io.File(folder, "gone");
            check(!WipeMarker.set(missing) && !WipeMarker.pending(missing), "a missing folder: not marked");
        } finally {
            new java.io.File(folder, WipeMarker.NAME).delete();
            folder.delete();
        }
    }

    /**
     * 2026-12-07 A4-11 (spec/15 §7.1, §7.4): a bookmark leaves :browser only for a committed https address the bar shows,
     * of printable ASCII and at most BOOKMARK_MAX characters, and goes to Rust as exactly {@code b_mark}; b_config's
     * {@code notice} is the CONFIG flag only for a JSON true.
     */
    static void bookmarks() {
        check("https://example.com/a?b#c".equals(new String(BrowserUrl.bookmark("https://example.com/a?b#c"),
                StandardCharsets.US_ASCII)), "an https address");
        String[] refused = {
            null, "", "http://example.com/", "http://127.0.0.1:5173/", "about:blank", "data:text/html,x",
            "https://example.com/a b", "https://example.com/é", "javascript:alert(1)", "https://example.com\\x",
        };
        for (String url : refused) {
            check(BrowserUrl.bookmark(url) == null, "refused: " + url);
        }
        StringBuilder longest = new StringBuilder("https://example.com/");
        while (longest.length() < RelayFrame.BOOKMARK_MAX) {
            longest.append('a');
        }
        check(BrowserUrl.bookmark(longest.toString()) != null, "BOOKMARK_MAX");
        check(BrowserUrl.bookmark(longest.append('a').toString()) == null, "BOOKMARK_MAX + 1");
        check("{\"t\":\"b_mark\",\"url\":\"https://example.com/\\\"x\"}".equals(new String(
                UiWire.bookmark(utf8("https://example.com/\"x")), StandardCharsets.UTF_8)), "b_mark quoted");
        check(UiWire.bookmark(utf8("https://example.com/ x")) == null && UiWire.bookmark(new byte[0]) == null
                && UiWire.bookmark(null) == null, "b_mark refused");
        check("{\"t\":\"b_open\"}".equals(new String(UiWire.browserOpen(), StandardCharsets.UTF_8)), "b_open");
        String texts = ",\"modes\":\"off,off,off\",\"texts\":{\"OK\":\"OK\"}}";
        RelayFrame acked = BrowserTexts.configFrame(Json.parse(utf8("{\"localhost\":false,\"notice\":true" + texts)));
        check(acked != null && (acked.flags & RelayFrame.FLAG_NOTICE) != 0, "the notice acknowledged");
        for (String notice : new String[] {"false", "1", "\"true\"", "null"}) {
            RelayFrame not = BrowserTexts.configFrame(Json.parse(utf8("{\"localhost\":false,\"notice\":" + notice
                    + texts)));
            check(not != null && (not.flags & RelayFrame.FLAG_NOTICE) == 0, "not acknowledged: " + notice);
        }
        RelayFrame missing = BrowserTexts.configFrame(Json.parse(utf8("{\"localhost\":false" + texts)));
        check(missing != null && (missing.flags & RelayFrame.FLAG_NOTICE) == 0, "a missing notice is not acknowledged");
        // 2026-12-07 A4-11 review: an address the wallet sends goes through the address bar's check unchanged (the
        // wallet's explorer URLs and bookmarks are already in its form); one it refuses is not opened.
        for (String sent : new String[] {
            "https://etherscan.io/tx/0x00000000000000000000000000000000000000000000000000000000000000aa",
            "https://sepolia.etherscan.io/address/0x9858EfFD232B4033E47d90003D41EC34EcaEda94",
            "https://example.com/a?b#c", longest.substring(0, RelayFrame.BOOKMARK_MAX),
        }) {
            check(sent.equals(BrowserUrl.typed(sent)), "sent unchanged: " + sent.length());
        }
        for (String bad : new String[] {"https://example.com/a b", "https://example.com/‮", "https://u@example.com/"}) {
            check(BrowserUrl.typed(bad) == null, "sent refused: " + bad.length());
        }
        // 2026-12-07 A4-11 review: at most one bookmark frame a second reaches the wallet.
        check(RelayFrame.bookmarkDue(-1, 0) && RelayFrame.bookmarkDue(-1, 5), "the first bookmark");
        check(!RelayFrame.bookmarkDue(1_000, 1_999) && RelayFrame.bookmarkDue(1_000, 2_000), "one a second");
        check(!RelayFrame.bookmarkDue(5_000, 4_000), "a clock that went back");
    }

    /**
     * 2026-12-17 (spec/15 §7.1, §18 144): the address bar's suggestions — b_config's history and marks to CONFIG bytes
     * and back, their bounds, the matching (local, prefix first, never the typed address itself, at most SHOWN_MAX), a
     * visited site's removal, which origin a committed page records, and the visit and forget inputs Rust decodes.
     */
    static void suggestions() {
        String texts = ",\"modes\":\"off,off,off\",\"texts\":{\"OK\":\"OK\"}";
        RelayFrame config = BrowserTexts.configFrame(Json.parse(utf8("{\"localhost\":false" + texts
                + ",\"history\":[\"https://app.uniswap.org\",\"https://www.example.com:8443\",\"https://swap.example\"],"
                + "\"marks\":[\"https://app.uniswap.org/swap?x=1\",\"https://docs.example/a\"]}")));
        check(config != null, "a CONFIG with suggestions");
        BrowserSuggest sites = BrowserSuggest.parse(config.sites);
        check(sites != null && sites.all().size() == 5, "five suggestions");
        check(sites.all().get(0).history && "https://app.uniswap.org".equals(sites.all().get(0).text)
                && "app.uniswap.org".equals(sites.all().get(0).host), "the newest visited site first, its host");
        check(!sites.all().get(3).history && "docs.example".equals(sites.all().get(4).host), "the bookmarks after");
        // Nothing typed: the newest visited sites only.
        List<BrowserSuggest.Entry> empty = sites.match("  ");
        check(empty.size() == 3 && empty.get(0).history && empty.get(2).history, "nothing typed");
        // A prefix first (www. and the scheme not counted), then a host that holds it; never the address as typed.
        List<BrowserSuggest.Entry> app = sites.match("APP");
        check(app.size() == 2 && "https://app.uniswap.org".equals(app.get(0).text)
                && "https://app.uniswap.org/swap?x=1".equals(app.get(1).text), "a prefix, the bookmark too");
        check(sites.match("example").size() == 3, "inside a host");
        List<BrowserSuggest.Entry> swap = sites.match("swap");
        check(swap.size() == 3 && "https://swap.example".equals(swap.get(0).text)
                && "https://app.uniswap.org".equals(swap.get(1).text), "a prefix before the hosts holding it");
        check("https://www.example.com:8443".equals(sites.match("https://exam").get(0).text), "www. and the scheme");
        check(sites.match("app.uniswap.org").size() == 1
                && "https://app.uniswap.org/swap?x=1".equals(sites.match("app.uniswap.org").get(0).text),
                "not the address exactly as typed");
        check(sites.match("uniswap.org/sw").size() == 0, "a path is matched from the start only");
        check(sites.match("nothing").isEmpty(), "no match");
        // A visited site's ✕ takes only that one off.
        BrowserSuggest less = sites.without("https://swap.example");
        check(less.all().size() == 4 && sites.all().size() == 5, "without one");
        check(sites.without("https://app.uniswap.org/swap?x=1") == sites, "a bookmark is not taken off here");
        StringBuilder many = new StringBuilder("[");
        for (int index = 0; index < 20; index++) {
            many.append(index == 0 ? "" : ",").append("\"https://s").append(index).append(".example\"");
        }
        BrowserSuggest twenty = BrowserSuggest.parse(BrowserTexts.configFrame(Json.parse(utf8("{\"localhost\":false"
                + texts + ",\"history\":" + many + "]}"))).sites);
        check(twenty.match("s").size() == BrowserSuggest.SHOWN_MAX, "at most SHOWN_MAX rows");
        check(twenty.match("").size() == BrowserSuggest.SHOWN_MAX, "at most SHOWN_MAX recent");
        // Missing members: none; members that do not read: none, the CONFIG still goes.
        RelayFrame none = BrowserTexts.configFrame(Json.parse(utf8("{\"localhost\":false" + texts + "}")));
        check(none != null && none.sites.length == 0 && BrowserSuggest.parse(none.sites).empty(), "no suggestions");
        String[] odd = {
            "\"history\":[\"http://localhost:5173\"]", "\"history\":[\"https://a.example/path\"]",
            "\"history\":[\"https://a.example:443\"]", "\"history\":[1]", "\"history\":\"https://a.example\"",
            "\"marks\":[\"http://a.example/\"]", "\"marks\":[\"https://a.example/ x\"]", "\"history\":[\"https://é.example\"]",
        };
        for (String member : odd) {
            RelayFrame frame = BrowserTexts.configFrame(Json.parse(utf8("{\"localhost\":false" + texts + "," + member
                    + "}")));
            check(frame != null && frame.sites.length == 0, "none for: " + member);
        }
        StringBuilder over = new StringBuilder("[");
        for (int index = 0; index <= BrowserSuggest.HISTORY_MAX; index++) {
            over.append(index == 0 ? "" : ",").append("\"https://s").append(index).append(".example\"");
        }
        check(BrowserTexts.configFrame(Json.parse(utf8("{\"localhost\":false" + texts + ",\"history\":" + over
                + "]}"))).sites.length == 0, "more than HISTORY_MAX");
        for (String bytes : new String[] {"x", "hhttps://a.example\n", "\nhhttps://a.example", "h", "bhttps://a.example/\r",
                "hhttps://a.example\nhhttps://b.example/x"}) {
            check(BrowserSuggest.parse(utf8(bytes)) == null, "CONFIG bytes refused: " + bytes.length());
        }
        // Which origin a committed page records.
        check("https://app.example".equals(BrowserSuggest.visitOrigin("https://app.example/a?b#c")), "an https page");
        check("https://app.example:8443".equals(BrowserSuggest.visitOrigin("https://app.example:8443/")), "its port");
        for (String url : new String[] {null, "about:blank", "http://localhost:5173/", "http://127.0.0.1/", "data:,x",
                "https://u@app.example/"}) {
            check(BrowserSuggest.visitOrigin(url) == null, "not recorded: " + url);
        }
        // The inputs Rust decodes, and the main process's rate.
        check("{\"t\":\"b_visit\",\"origin\":\"https://app.example\"}".equals(new String(
                UiWire.visit(utf8("https://app.example")), StandardCharsets.UTF_8)), "b_visit");
        check("{\"t\":\"b_forget\",\"origin\":\"https://app.example:8443\"}".equals(new String(
                UiWire.forget(utf8("https://app.example:8443")), StandardCharsets.UTF_8)), "b_forget");
        for (String bad : new String[] {"", "https://", "http://localhost", "https://a.example/", "https://a b.example",
                "https://A.example"}) {
            check(UiWire.visit(utf8(bad)) == null && UiWire.forget(utf8(bad)) == null, "refused input: " + bad);
        }
        check(UiWire.visit(null) == null, "no origin");
        check(RelayFrame.visitDue(-1, 0) && !RelayFrame.visitDue(1_000, 1_249) && RelayFrame.visitDue(1_000, 1_250),
                "four a second");
        check(!RelayFrame.visitDue(5_000, 4_000), "a clock that went back");
    }
}
