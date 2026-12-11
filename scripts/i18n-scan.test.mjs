import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

import {
  androidXmlViolations, cataloguePaths, check, javaTextHelpers, javaTextViolations, stringLiterals, violations,
} from "./i18n-scan.mjs";

const root = join(fileURLToPath(new URL(".", import.meta.url)), "..");

test("Hangul literals outside the catalogues are found; comments, catalogues and tests are not", () => {
  const source = [
    "// 주석은 보지 않는다",
    "/* 블록 \"주석\" */",
    "const A: &str = \"보이는 문구\";",
    "crate::texts! {",
    "    B = \"카탈로그\" / \"catalogue\";",
    "}",
    "const C: Text = Tpl { ko: \"한국어 쪽\", en: \"English side\" };",
    "let d = r#\"원시 \"문자열\"\"#;",
    "let e = 'x';",
    "#[cfg(test)]",
    "mod tests {",
    "    const F: &str = \"시험\";",
    "}",
  ].join("\n");
  const found = violations(source, true).map(({ value }) => value);
  assert.deepEqual(found, ["보이는 문구", "원시 \"문자열\""]);
});

test("every #[cfg(test)] item is skipped, wherever it is and however it is declared", () => {
  const source = [
    "#[cfg(test)]",
    "pub(crate) mod tests;",
    "const A: &str = \"선언 뒤의 문구\";",
    "    #[cfg(test)]",
    "    const B: &str = \"시험 전용 {;\";",
    "#[cfg(test)]",
    "pub(crate) mod helpers {",
    "    fn f() { let _ = \"시험 }\"; }",
    "}",
    "const C: &str = \"끝의 문구\";",
  ].join("\n");
  const found = violations(source, true).map(({ value }) => value);
  assert.deepEqual(found, ["선언 뒤의 문구", "끝의 문구"]);
});

test("JavaScript strings of every quote kind are literals", () => {
  const values = stringLiterals("const a = \"하나\"; const b = '둘'; const c = `셋`; // 넷", false)
    .map(({ value }) => value);
  assert.deepEqual(values, ["하나", "둘", "셋"]);
});

test("the yw-engine module tree is scanned under its own crate name (spec/15 §11.4 S2)", () => {
  const paths = cataloguePaths(root, "yw_engine", "crates/yw-engine/src/lib.rs");
  for (const path of ["yw_engine::errors::text", "yw_engine::approval::labels", "yw_engine::approval::text"]) {
    assert.ok(paths.includes(path), path);
  }
  assert.ok(!cataloguePaths(root, "yw_app", "crates/yw-app/src/lib.rs").includes("yw_app::errors::text"));
});

test("Java has no catalogue: every Hangul literal is a violation (spec/15 §3.3 N24)", () => {
  const java = [
    "// 주석은 보지 않는다",
    "final class A {",
    "    static final String B = \"보이는 문구\";",
    "    static final char C = '나';",
    "    static final String D = \"plain\";",
    "}",
  ].join("\n");
  assert.deepEqual(violations(java, false).map(({ value }) => value), ["보이는 문구", "나"]);
});

test("Android XML: Hangul only in values-ko/strings.xml, a manifest label only a string resource (spec/15 §3.3 N24)", () => {
  const manifest = (label) => `<manifest>\n    <application\n        android:label="${label}">\n    </application>\n</manifest>\n`;
  const at = "android/app/src/main/AndroidManifest.xml";
  assert.deepEqual(androidXmlViolations(at, manifest("@string/app_name")), []);
  assert.deepEqual(androidXmlViolations(at, manifest("지갑")), [
    { count: 2, first: "android:label=\"지갑\">" },
    { count: 1, first: "android:label=\"지갑\" is not a string resource" },
  ]);
  assert.deepEqual(androidXmlViolations(at, manifest("Your Wallet")),
    [{ count: 1, first: "android:label=\"Your Wallet\" is not a string resource" }]);
  assert.deepEqual(androidXmlViolations(at, "<manifest>\n<!-- 주석 -->\n</manifest>\n"), [{ count: 2, first: "<!-- 주석 -->" }]);
  const strings = "<resources>\n    <string name=\"app_name\">내 지갑</string>\n</resources>\n";
  assert.deepEqual(androidXmlViolations("android/app/src/main/res/values-ko/strings.xml", strings), []);
  assert.deepEqual(androidXmlViolations("android/app/src/main/res/values/strings.xml", strings),
    [{ count: 3, first: "<string name=\"app_name\">내 지갑</string>" }]);
  assert.deepEqual(androidXmlViolations("android/app/src/debug/res/values-ko/strings.xml", strings),
    [{ count: 3, first: "<string name=\"app_name\">내 지갑</string>" }]);
});

test("the wallet's Java passes no literal word to a text call (2026-12-12 A7-6, spec/14 §1)", () => {
  const java = [
    "final class A {",
    "    void f(boolean on, String title) {",
    "        go.setText(texts.get(\"GO\"));",
    "        edit.setText(\"\");",
    "        canvas.drawText((at + 1) + \".\", x, y, paint);",
    "        // shown.setText(\"Comment\");",
    "        String json = \"setText(\\\"no\\\")\";",
    "        box.setContentDescription(Json.string(ctl, \"text\"));",
    "        ok.setText(\"OK\");",
    "        state.setTitle(on ? \"On\" : title);",
    "        Toast.makeText(this, \"Saved\", 0).show();",
    "        new NotificationChannel(CHANNEL, \"Answers\", 2);",
    "        prompt.setNegativeButton(\"취소\", main, null);",
    "    }",
    "}",
  ].join("\n");
  assert.deepEqual(javaTextViolations(java).map(({ value }) => value), [
    "setText(… \"OK\" …)",
    "setTitle(… \"On\" …)",
    "makeText(… \"Saved\" …)",
    "NotificationChannel(… \"Answers\" …)",
    "setNegativeButton(… \"취소\" …)",
  ]);
});

test("a word wrapped in a string call, or passed to an unlisted setter or a wallet text helper, is caught (2026-12-12 A7-6 review)", () => {
  const java = [
    "final class B {",
    "    private TextView text(String value, int sp, boolean bold, int color) {",
    "        TextView view = new TextView(context);",
    "        view.setText(value == null ? \"\" : value);",
    "        return view;",
    "    }",
    "    private Button button(String label, String word, int index) {",
    "        Button button = new Button(this);",
    "        button.setText(label);",
    "        button.setTag(word);",
    "        return button;",
    "    }",
    "    private View row(String title) {",
    "        return text(title, 15, true, INK);",
    "    }",
    "    void f(int n, String x, StringBuilder out) {",
    "        bar.addView(text(\"Lock now\", 17, true, INK));",
    "        bar.addView(button(Json.string(item, \"label\"), \"checkbox\", 0));",
    "        bar.addView(button(\"Back\", \"back\", 0));",
    "        bar.addView(row(\"Recovery\"));",
    "        lock.setText(String.format(\"Lock %d\", n));",
    "        count.setText(String.format(Locale.ROOT, \"%d\\n\", n));",
    "        lock.setText(TextUtils.concat(\"Lock\", x));",
    "        lock.setText(Html.fromHtml(\"<b>Lock</b>\", 0));",
    "        lock.setText(new StringBuilder(\"Lock\").append(x));",
    "        log.append(\"Lock\");",
    "        pref.setSummary(\"Lock\");",
    "        notice.addAction(0, \"Lock\", pi);",
    "        style.setBigContentTitle(\"Lock\").bigText(\"Locked\");",
    "        search.setQueryHint(\"Lock\");",
    "        out.append(\"[U+\").append(x);",
    "        new StringBuilder().append(\"key\").append(x);",
    "    }",
    "}",
  ].join("\n");
  assert.deepEqual(javaTextViolations(java).map(({ value }) => value), [
    "text(… \"Lock now\" …)",
    "button(… \"Back\" …)",
    "row(… \"Recovery\" …)",
    "setText(… \"Lock %d\" …)",
    "setText(… \"Lock\" …)",
    "setText(… \"<b>Lock</b>\" …)",
    "setText(… \"Lock\" …)",
    "append(… \"Lock\" …)",
    "setSummary(… \"Lock\" …)",
    "addAction(… \"Lock\" …)",
    "setBigContentTitle(… \"Lock\" …)",
    "bigText(… \"Locked\" …)",
    "setQueryHint(… \"Lock\" …)",
  ]);
});

test("the real ScreenView's text helper is a text call: a word passed to it fails the scan (2026-12-12 A7-6 review)", () => {
  const directory = join(root, "android/app/src/main/java/dev/yw/app");
  const names = readdirSync(directory).filter((name) => name.endsWith(".java"));
  const sources = new Map(names.map((name) => [name, readFileSync(join(directory, name), "utf8")]));
  const helpers = javaTextHelpers([...sources.values()]);
  for (const name of ["ScreenView.java", "SecretActivity.java", "BrowserActivity.java"]) {
    assert.deepEqual(javaTextViolations(sources.get(name), helpers), [], name);
  }
  const screen = sources.get("ScreenView.java");
  const at = screen.indexOf("private TextView text(String value");
  assert.ok(at > 0);
  const probe = `${screen.slice(0, at)}void probe() { bar.addView(text("Lock now", 17, true, INK)); }\n    ${screen.slice(at)}`;
  assert.deepEqual(javaTextViolations(probe, helpers).map(({ value }) => value), ["text(… \"Lock now\" …)"]);
  for (const name of ["SecretActivity.java", "BrowserActivity.java"]) {
    const source = sources.get(name);
    const button = source.indexOf("private Button button(String label");
    assert.ok(button > 0, name);
    const probed = `${source.slice(0, button)}void probe() { button("Lock"${name === "SecretActivity.java" ? ", \"x\", 0, 0, true" : ""}); }\n    ${source.slice(button)}`;
    assert.deepEqual(javaTextViolations(probed, helpers).map(({ value }) => value), ["button(… \"Lock\" …)"], name);
  }
});

test("Android XML holds no text but app_name; the lab apps only no Hangul (2026-12-12 A7-6, spec/14 §1)", () => {
  assert.deepEqual(androidXmlViolations("android/app/src/main/res/layout/a.xml",
    "<TextView android:text=\"Hi\" android:contentDescription=\"@string/x\" />\n"), [
    { count: 1, first: "android:text=\"Hi\" is a fixed text" },
    { count: 1, first: "android:contentDescription=\"@string/x\" is a fixed text" },
  ]);
  const strings = "<resources>\n<string name=\"app_name\">Your Wallet</string>\n<string name=\"ok\">OK</string>\n"
    + "<string-array name=\"modes\"></string-array>\n<plurals name=\"n\"></plurals>\n</resources>\n";
  assert.deepEqual(androidXmlViolations("android/app/src/main/res/values/strings.xml", strings), [
    { count: 1, first: "<string name=\"ok\"> is a text resource other than app_name" },
    { count: 1, first: "<string-array name=\"modes\"> is a text resource other than app_name" },
    { count: 1, first: "<plurals name=\"n\"> is a text resource other than app_name" },
  ]);
  // 2026-12-12 A7-6 review: a typed item resource and the other text attributes count too.
  const typed = "<resources>\n<item name=\"x\" type=\"string\">Lock</item>\n<item name=\"w\" type=\"dimen\">4dp</item>\n"
    + "<plurals name=\"p\"><item quantity=\"one\">a</item></plurals>\n</resources>\n";
  assert.deepEqual(androidXmlViolations("android/app/src/main/res/values/x.xml", typed), [
    { count: 1, first: "<item name=\"x\" type=\"string\"> is a text resource other than app_name" },
    { count: 1, first: "<plurals name=\"p\"> is a text resource other than app_name" },
  ]);
  assert.deepEqual(androidXmlViolations("android/app/src/main/res/xml/p.xml",
    "<SwitchPreference android:summaryOn=\"On\" android:summaryOff=\"Off\" app:queryHint=\"Find\"\n"
    + "  android:entries=\"@array/e\" android:prompt=\"Pick\" android:layout_width=\"match_parent\" />\n"), [
    { count: 1, first: "android:summaryOn=\"On\" is a fixed text" },
    { count: 1, first: "android:summaryOff=\"Off\" is a fixed text" },
    { count: 1, first: "app:queryHint=\"Find\" is a fixed text" },
    { count: 1, first: "android:entries=\"@array/e\" is a fixed text" },
    { count: 1, first: "android:prompt=\"Pick\" is a fixed text" },
  ]);
  assert.deepEqual(androidXmlViolations("android/testapps/reader/AndroidManifest.xml",
    "<application android:label=\"Lab Rea&#x202E;der\">\n"), []);
  assert.deepEqual(androidXmlViolations("android/testapps/reader/AndroidManifest.xml",
    "<application android:label=\"실험\">\n"), [{ count: 2, first: "<application android:label=\"실험\">" }]);
});

test("the repository has no Hangul literal outside catalogues except the allowlisted files", () => {
  assert.deepEqual(check(root), []);
});
