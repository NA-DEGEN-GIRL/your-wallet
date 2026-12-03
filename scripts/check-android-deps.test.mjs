import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { deflateRawSync } from "node:zlib";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

import {
  PERMISSIONS, QUERIES_ACTIONS, TEST_APP_CLASS, WINDOW_ACTIVITIES, checkApk, checkManifest, checkNetworkConfig, checkRuntime, configFiles, readExpected, resolvedRuntime,
  zipEntries,
} from "./check-android-deps.mjs";

const root = join(fileURLToPath(new URL(".", import.meta.url)), "..");

const header = [
  "",
  "------------------------------------------------------------",
  "Project ':app'",
  "------------------------------------------------------------",
  "",
];

function report(...lines) {
  return [...header, "releaseRuntimeClasspath - Resolved configuration for runtime for variant: release", ...lines, "",
    "A web-based, searchable dependency report is available by adding the --scan option."].join("\n");
}

test("an empty closure matches an empty list (A2, spec/15 §4.2)", () => {
  assert.deepEqual(checkRuntime(report("No dependencies"), "# comment only\n\n"), []);
  assert.deepEqual(readExpected(readFileSync(join(root, "android/runtime-deps.txt"), "utf8")), []);
});

test("the resolved closure must equal the list line by line", () => {
  const tree = report(
    "+--- androidx.webkit:webkit:1.18.0",
    "|    +--- androidx.annotation:annotation:1.8.1",
    "|    |    \\--- androidx.annotation:annotation-jvm:1.8.1",
    "|    |         \\--- org.jetbrains.kotlin:kotlin-stdlib:1.7.10 -> 1.9.0",
    "|    \\--- androidx.core:core:1.1.0 (*)",
    "\\--- androidx.collection:collection:1.0.0 (c)",
  );
  assert.deepEqual(resolvedRuntime(tree).coordinates, [
    "androidx.annotation:annotation-jvm:1.8.1",
    "androidx.annotation:annotation:1.8.1",
    "androidx.core:core:1.1.0",
    "androidx.webkit:webkit:1.18.0",
    "org.jetbrains.kotlin:kotlin-stdlib:1.9.0",
  ]);
  const list = "androidx.annotation:annotation-jvm:1.8.1\nandroidx.annotation:annotation:1.8.1\nandroidx.core:core:1.1.0\n"
    + "androidx.webkit:webkit:1.18.0\norg.jetbrains.kotlin:kotlin-stdlib:1.9.0\n";
  assert.deepEqual(checkRuntime(tree, list), []);
  // A new artifact, a changed version, a missing one: each is a failure.
  assert.deepEqual(checkRuntime(tree, list.replace("1.9.0", "1.7.10")), [
    "not in runtime-deps.txt: org.jetbrains.kotlin:kotlin-stdlib:1.9.0",
    "in runtime-deps.txt but not resolved: org.jetbrains.kotlin:kotlin-stdlib:1.7.10",
  ]);
  assert.deepEqual(checkRuntime(report("No dependencies"), "a:b:1\n"), ["in runtime-deps.txt but not resolved: a:b:1"]);
  assert.deepEqual(checkRuntime(tree, `${list}androidx.core:core:1.1.0\n`), ["runtime-deps.txt lists a coordinate twice"]);
});

test("a report without the section, an unresolved or unreadable entry fails", () => {
  assert.deepEqual(checkRuntime(header.join("\n"), ""), ["no releaseRuntimeClasspath section in the report"]);
  assert.deepEqual(checkRuntime(report("+--- a:b:1 FAILED"), ""), ["not resolved: a:b:1 FAILED"]);
  assert.deepEqual(checkRuntime(report("\\--- a:b:1 (n)"), ""), ["not resolved: a:b:1 (n)"]);
  assert.deepEqual(checkRuntime(report("\\--- project :lib"), ""), ["unreadable coordinate: project :lib"]);
  assert.deepEqual(checkRuntime(report("something else"), ""), ["unexpected report line: something else"]);
});

/** A zip of stored entries; each entry's data starts at `align` bytes when given (padding in the extra field). */
function zip(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const { name, data = Buffer.alloc(4), method = 0, align = 0 } of entries) {
    const nameBytes = Buffer.from(name, "utf8");
    let extra = 0;
    if (align > 0) {
      extra = (align - ((offset + 30 + nameBytes.length) % align)) % align;
    }
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x0403_4b50, 0);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBytes.length, 26);
    local.writeUInt16LE(extra, 28);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x0201_4b50, 0);
    central.writeUInt16LE(method, 10);
    central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(nameBytes.length, 28);
    central.writeUInt32LE(offset, 42);
    locals.push(local, nameBytes, Buffer.alloc(extra), data);
    centrals.push(central, nameBytes);
    offset += 30 + nameBytes.length + extra + data.length;
  }
  const directory = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x0605_4b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(directory.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, directory, end]);
}

/** A zip with the two network security config files of a debug APK (2026-11-26 A3-2) and `entries`. */
function apk(entries) {
  return zip([...entries, { name: "res/xml/network_security_config.xml" }, { name: "res/xml-v36/network_security_config.xml" }]);
}

test("the APK holds libyw.so stored and 16 KB aligned for exactly the built ABIs", () => {
  const entries = [
    { name: "AndroidManifest.xml" },
    { name: "lib/arm64-v8a/libyw.so", align: 16_384 },
    { name: "classes.dex" },
    { name: "lib/x86_64/libyw.so", align: 16_384 },
  ];
  assert.deepEqual(zipEntries(zip(entries)).map(({ name }) => name), [
    "AndroidManifest.xml", "lib/arm64-v8a/libyw.so", "classes.dex", "lib/x86_64/libyw.so",
  ]);
  const good = apk(entries);
  assert.deepEqual(checkApk(good, ["arm64-v8a", "x86_64"]), []);
  assert.deepEqual(checkApk(good, ["arm64-v8a"]), ["unexpected native library: lib/x86_64/libyw.so"]);
  const misaligned = apk([{ name: "x" }, { name: "lib/arm64-v8a/libyw.so", align: 4 }]);
  assert.match(checkApk(misaligned, ["arm64-v8a"]).join("\n"), /is not 16 KB aligned/u);
  const compressed = apk([{ name: "lib/arm64-v8a/libyw.so", method: 8, align: 16_384 }]);
  assert.deepEqual(checkApk(compressed, ["arm64-v8a"]), ["lib/arm64-v8a/libyw.so is compressed (method 8)"]);
  assert.deepEqual(checkApk(apk([{ name: "a" }]), ["arm64-v8a"]), ["missing lib/arm64-v8a/libyw.so"]);
  const extra = apk([{ name: "lib/arm64-v8a/libyw.so", align: 16_384 }, { name: "lib/arm64-v8a/libother.so", align: 16_384 }]);
  assert.deepEqual(checkApk(extra, ["arm64-v8a"]), ["unexpected native library: lib/arm64-v8a/libother.so"]);
});

test("the APK carries no repository revision and no Kotlin runtime (spec/15 §4.2, §4.3)", () => {
  const base = { name: "lib/arm64-v8a/libyw.so", align: 16_384 };
  assert.deepEqual(checkApk(apk([base, { name: "META-INF/version-control-info.textproto" }]), ["arm64-v8a"]),
    ["META-INF/version-control-info.textproto present"]);
  assert.deepEqual(checkApk(apk([base, { name: "kotlin/kotlin.kotlin_builtins" }]), ["arm64-v8a"]),
    ["Kotlin runtime entry: kotlin/kotlin.kotlin_builtins"]);
  assert.deepEqual(checkApk(apk([base, { name: "META-INF/x.kotlin_module" }]), ["arm64-v8a"]),
    ["Kotlin runtime entry: META-INF/x.kotlin_module"]);
  assert.throws(() => zipEntries(Buffer.from("not a zip")), /not a zip file/u);
});

test("no dex names a class of the hostile test apps (2026-11-28 A5-1, spec/15 §8.2, §8.3)", () => {
  const base = { name: "lib/arm64-v8a/libyw.so", align: 16_384 };
  const clean = Buffer.from("dex\n035\0Ldev/yw/app/MainActivity;\0", "latin1");
  const dirty = Buffer.from(`dex\n035\0${TEST_APP_CLASS}cover/Cover;\0`, "latin1");
  assert.deepEqual(checkApk(apk([base, { name: "classes.dex", data: clean }]), ["arm64-v8a"]), []);
  assert.deepEqual(checkApk(apk([base, { name: "classes2.dex", data: dirty }]), ["arm64-v8a"]),
    [`classes2.dex names a class of the hostile test apps (${TEST_APP_CLASS})`]);
  // Deflated dexes are read too.
  const deflated = deflateRawSync(dirty);
  assert.deepEqual(checkApk(apk([base, { name: "classes.dex", data: deflated, method: 8 }]), ["arm64-v8a"]),
    [`classes.dex names a class of the hostile test apps (${TEST_APP_CLASS})`]);
});

test("the APK has no place for a test CA (2026-11-26 A3-2, spec/15 §12)", () => {
  const base = { name: "lib/arm64-v8a/libyw.so", align: 16_384 };
  for (const name of ["res/raw/yw_test_ca.pem", "res/raw-v24/x", "assets/ca.crt", "res/x.der", "a.cer", "k.p12", "t.bks", "res/Ab.pem"]) {
    assert.ok(checkApk(apk([base, { name }]), ["arm64-v8a"]).length >= 1, name);
  }
});

/** `aapt2 dump resources` of the release APK (2026-11-26 A3-2: release shortens the paths). */
const RESOURCES = [
  "Binary APK",
  "Package name=dev.yw.app id=7f",
  "  type xml id=05 entryCount=2",
  "    resource 0x7f050000 xml/data_extraction_rules",
  "      () (file) res/4j.xml type=XML",
  "    resource 0x7f050001 xml/network_security_config",
  "      () (file) res/8G.xml type=XML",
  "      (v36) (file) res/wP.xml type=XML",
].join("\n");

test("the network security config files are found by the resource table, not by name (2026-11-26 A3-2)", () => {
  assert.deepEqual(configFiles(RESOURCES, manifest()), { base: "res/8G.xml", v36: "res/wP.xml", problems: [] });
  const debugNames = RESOURCES.replace("res/8G.xml", "res/xml/network_security_config.xml").replace("res/wP.xml", "res/xml-v36/network_security_config.xml");
  assert.deepEqual(configFiles(debugNames, manifest()).problems, []);
  assert.deepEqual(configFiles(RESOURCES.replace(/.*\(v36\).*\n?/u, ""), manifest()).problems,
    ["network security config files for (), expected the default and v36"]);
  const extra = RESOURCES.replace("      (v36)", "      (debug) (file) res/x.xml type=XML\n      (v36)");
  assert.deepEqual(configFiles(extra, manifest()).problems, ["network security config files for (,debug,v36), expected the default and v36"]);
  assert.deepEqual(configFiles(`${RESOURCES}\n  type raw id=06 entryCount=1\n    resource 0x7f060000 raw/ca\n      () (file) res/Zz.pem type=XML`, manifest()).problems,
    ["a raw resource type"]);
  assert.deepEqual(configFiles(RESOURCES, manifest().replace("=@0x7f050001", "=@0x7f050000")).problems,
    ["networkSecurityConfig is not xml/network_security_config"]);
  assert.deepEqual(configFiles(RESOURCES, manifest().replace(/.*networkSecurityConfig.*\n/u, "")).problems,
    ["the manifest names no networkSecurityConfig resource"]);
});

/** The compiled config as `aapt2 dump xmltree` prints it (2026-11-26 A3-2: the real dump of the debug APK). */
function networkConfig({ v36 = false, extraBase = [], extraConfig = [], domains = ["localhost", "127.0.0.1"], anchors = ["system"] } = {}) {
  const trust = (indent) => [
    `${indent}E: trust-anchors (line=10)`,
    ...anchors.map((src) => `${indent}    E: certificates (line=11)\n${indent}      A: src="${src}" (Raw: "${src}")`),
  ];
  return [
    "E: network-security-config (line=8)",
    "    E: base-config (line=9)",
    "      A: cleartextTrafficPermitted=false",
    ...(v36 ? ["        E: certificateTransparency (line=6)", "          A: enabled=true"] : []),
    ...trust("        "),
    ...extraBase,
    "    E: domain-config (line=14)",
    "      A: cleartextTrafficPermitted=true",
    ...domains.flatMap((domain) => ["        E: domain (line=15)", "          A: includeSubdomains=false", `            T: '${domain}'`]),
    ...trust("        "),
    ...extraConfig,
  ].join("\n");
}

test("the network security configs: system CAs only, cleartext only for localhost, CT on API 36 (spec/15 §12, §18 56)", () => {
  assert.deepEqual(checkNetworkConfig(networkConfig(), false), []);
  assert.deepEqual(checkNetworkConfig(networkConfig({ v36: true }), true), []);
  assert.deepEqual(checkNetworkConfig(networkConfig(), true), ["base-config does not turn certificate transparency on"]);
  assert.deepEqual(checkNetworkConfig(networkConfig({ v36: true }), false), ["certificateTransparency outside res/xml-v36"]);
  const debug = ["    E: debug-overrides (line=20)", "        E: trust-anchors (line=21)", "            E: certificates (line=22)",
    "              A: src=@0x7f0e0000"];
  assert.deepEqual(checkNetworkConfig(networkConfig({ extraConfig: debug }), false), [
    "debug-overrides present", "certificates src=@0x7f0e0000", "config children base-config,debug-overrides,domain-config, expected base-config and domain-config",
  ]);
  assert.deepEqual(checkNetworkConfig(networkConfig({ anchors: ["system", "user"] }), false), [
    "certificates src=user", "certificates src=user", "base-config: trust anchors other than exactly the system CAs",
    "domain-config: trust anchors other than exactly the system CAs",
  ]);
  assert.deepEqual(checkNetworkConfig(networkConfig({ domains: ["localhost", "127.0.0.1", "10.0.2.2"] }), false),
    ["cleartext domains localhost,127.0.0.1,10.0.2.2, expected exactly localhost and 127.0.0.1"]);
  assert.deepEqual(checkNetworkConfig(networkConfig().replace("cleartextTrafficPermitted=false", "cleartextTrafficPermitted=true"), false),
    ["base-config allows cleartext"]);
  assert.deepEqual(checkNetworkConfig(networkConfig().replace(/includeSubdomains=false/u, "includeSubdomains=true"), false),
    ["a cleartext domain includes subdomains"]);
  const pins = ["        E: pin-set (line=12)", "            E: pin (line=13)"];
  assert.deepEqual(checkNetworkConfig(networkConfig({ extraBase: pins }), false), [
    "pin-set present", "pin present", "base-config holds pin-set",
  ]);
  assert.deepEqual(checkNetworkConfig("E: other (line=1)", false), ["not one network-security-config element"]);
});

const NS = "http://schemas.android.com/apk/res/android";
const usesPermission = (name) => [
  "      E: uses-permission (line=5)",
  `        A: ${NS}:name(0x01010003)="${name}" (Raw: "${name}")`,
];
const windowActivity = (name, { recents = "true", affinity = `${name.toLowerCase()}.task` } = {}) => [
  "          E: activity (line=44)",
  `            A: ${NS}:name(0x01010003)="${name}" (Raw: "${name}")`,
  `            A: ${NS}:exported(0x01010010)=false`,
  ...(recents === null ? [] : [`            A: ${NS}:excludeFromRecents(0x01010017)=${recents}`]),
  ...(affinity === null ? [] : [`            A: ${NS}:taskAffinity(0x01010012)="${affinity}" (Raw: "${affinity}")`]),
];
const WINDOWS = [...windowActivity("dev.yw.app.SecretActivity"), ...windowActivity("dev.yw.app.ApprovalActivity")];
const QUERIES = [
  "      E: queries (line=8)",
  "          E: intent (line=9)",
  "              E: action (line=10)",
  `                A: ${NS}:name(0x01010003)="android.accessibilityservice.AccessibilityService" (Raw: "android.accessibilityservice.AccessibilityService")`,
];
function manifest({ application = [], components = null, extra = [], debuggable = null, permissions = PERMISSIONS, windows = WINDOWS, queries = QUERIES } = {}) {
  const lines = [
    `N: android=${NS} (line=2)`,
    "  E: manifest (line=2)",
    `    A: ${NS}:versionCode(0x0101021b)=1`,
    "    A: package=\"dev.yw.app\" (Raw: \"dev.yw.app\")",
    ...permissions.flatMap(usesPermission),
    ...queries,
    ...extra,
    "      E: uses-sdk (line=12)",
    `        A: ${NS}:minSdkVersion(0x0101020c)=29`,
    `        A: ${NS}:targetSdkVersion(0x01010270)=36`,
    "      E: application (line=16)",
    `        A: ${NS}:name(0x01010003)="dev.yw.app.App" (Raw: "dev.yw.app.App")`,
    ...(debuggable === null ? [] : [`        A: ${NS}:debuggable(0x0101000f)=${debuggable}`]),
    `        A: ${NS}:allowBackup(0x01010280)=false`,
    `        A: ${NS}:extractNativeLibs(0x010104ea)=false`,
    `        A: ${NS}:fullBackupContent(0x010104eb)=false`,
    `        A: ${NS}:usesCleartextTraffic(0x010104ec)=false`,
    `        A: ${NS}:allowAudioPlaybackCapture(0x01010605)=false`,
    `        A: ${NS}:hasFragileUserData(0x0101059a)=false`,
    `        A: ${NS}:dataExtractionRules(0x0101063e)=@0x7f050000`,
    `        A: ${NS}:networkSecurityConfig(0x01010527)=@0x7f050001`,
    ...application,
    "          E: meta-data (line=30)",
    `            A: ${NS}:name(0x01010003)="android.webkit.WebView.MetricsOptOut" (Raw: "android.webkit.WebView.MetricsOptOut")`,
    `            A: ${NS}:value(0x01010024)=true`,
    ...windows,
    ...(components ?? [
      "          E: activity (line=34)",
      `            A: ${NS}:name(0x01010003)="dev.yw.app.MainActivity" (Raw: "dev.yw.app.MainActivity")`,
      `            A: ${NS}:exported(0x01010010)=true`,
      "              E: intent-filter (line=37)",
      "                  E: action (line=38)",
      `                    A: ${NS}:name(0x01010003)="android.intent.action.MAIN" (Raw: "android.intent.action.MAIN")`,
      "                  E: category (line=40)",
      `                    A: ${NS}:name(0x01010003)="android.intent.category.LAUNCHER" (Raw: "android.intent.category.LAUNCHER")`,
    ]),
  ];
  return lines.join("\n");
}

test("the manifest passes: INTERNET only, no backup, only the launcher exported", () => {
  assert.deepEqual(checkManifest(manifest(), "release"), []);
  assert.deepEqual(checkManifest(manifest({ debuggable: "true" }), "debug"), []);
  assert.deepEqual(checkManifest(manifest({ debuggable: "true" }), "release"), ["release build is debuggable"]);
});

test("the permission list is exact: INTERNET, HIDE_OVERLAY_WINDOWS and USE_BIOMETRIC once and nothing else (2026-11-26 A3-2, 2026-11-28 A5-1, 2026-12-04 A5-4)", () => {
  assert.deepEqual(PERMISSIONS, ["android.permission.INTERNET", "android.permission.HIDE_OVERLAY_WINDOWS", "android.permission.USE_BIOMETRIC"]);
  assert.deepEqual(checkManifest(manifest({ permissions: ["android.permission.HIDE_OVERLAY_WINDOWS", "android.permission.USE_BIOMETRIC"] }), "release"),
    ["permission android.permission.INTERNET is not requested"]);
  assert.deepEqual(checkManifest(manifest({ permissions: ["android.permission.INTERNET", "android.permission.USE_BIOMETRIC"] }), "release"),
    ["permission android.permission.HIDE_OVERLAY_WINDOWS is not requested"]);
  assert.deepEqual(checkManifest(manifest({ permissions: ["android.permission.INTERNET", "android.permission.HIDE_OVERLAY_WINDOWS"] }), "release"),
    ["permission android.permission.USE_BIOMETRIC is not requested"]);
  assert.deepEqual(checkManifest(manifest({ permissions: [...PERMISSIONS, "android.permission.INTERNET"] }), "release"),
    ["uses-permission android.permission.INTERNET"]);
  for (const name of ["android.permission.ACCESS_NETWORK_STATE", "android.permission.POST_NOTIFICATIONS", "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.QUERY_ALL_PACKAGES", "android.permission.WAKE_LOCK", "android.permission.CAMERA", "android.permission.USE_FINGERPRINT"]) {
    assert.deepEqual(checkManifest(manifest({ extra: usesPermission(name) }), "release"), [`uses-permission ${name}`]);
  }
  const sdk23 = ["      E: uses-permission-sdk-23 (line=6)", `        A: ${NS}:name(0x01010003)="android.permission.INTERNET" (Raw: "android.permission.INTERNET")`];
  assert.deepEqual(checkManifest(manifest({ permissions: ["android.permission.HIDE_OVERLAY_WINDOWS", "android.permission.USE_BIOMETRIC"], extra: sdk23 }), "release"),
    ["uses-permission-sdk-23 android.permission.INTERNET", "permission android.permission.INTERNET is not requested"]);
});

test("queries name only the accessibility service intent (2026-11-28 A5-1, spec/15 §8.3)", () => {
  assert.deepEqual(QUERIES_ACTIONS, ["android.accessibilityservice.AccessibilityService"]);
  assert.deepEqual(checkManifest(manifest({ queries: [] }), "release"), []);
  const pkg = ["      E: queries (line=8)", "          E: package (line=9)", `            A: ${NS}:name(0x01010003)="com.x" (Raw: "com.x")`];
  assert.deepEqual(checkManifest(manifest({ queries: pkg }), "release"), ["queries element other than the accessibility service intent: package com.x"]);
  const view = QUERIES.map((line) => line.replaceAll("android.accessibilityservice.AccessibilityService", "android.intent.action.VIEW"));
  assert.deepEqual(checkManifest(manifest({ queries: view }), "release"),
    ["queries element other than the accessibility service intent: intent android.intent.action.VIEW"]);
  const data = [...QUERIES, "              E: data (line=11)"];
  assert.deepEqual(checkManifest(manifest({ queries: data }), "release"),
    ["queries element other than the accessibility service intent: intent android.accessibilityservice.AccessibilityService"]);
  assert.deepEqual(checkManifest(manifest({ queries: [...QUERIES, ...QUERIES] }), "release"), ["2 queries elements, expected at most one"]);
  const own = ["      E: permission (line=6)", `        A: ${NS}:name(0x01010003)="dev.yw.app.X" (Raw: "dev.yw.app.X")`];
  assert.deepEqual(checkManifest(manifest({ extra: own }), "release"), ["permission dev.yw.app.X"]);
  const noConfig = manifest().replace(/.*networkSecurityConfig.*\n/u, "");
  assert.deepEqual(checkManifest(noConfig, "release"), ["application has no networkSecurityConfig"]);
});

test("backups, cleartext and the application class are checked (spec/15 §5.1)", () => {
  const text = manifest().replace("allowBackup(0x01010280)=false", "allowBackup(0x01010280)=true")
    .replace(/.*dataExtractionRules.*\n/u, "");
  assert.deepEqual(checkManifest(text, "release"), ["application allowBackup is not false", "application has no dataExtractionRules"]);
});

test("a second exported component, or one without exported=\"false\", fails", () => {
  const service = (exported) => [
    "          E: service (line=50)",
    `            A: ${NS}:name(0x01010003)="dev.yw.app.Relay" (Raw: "dev.yw.app.Relay")`,
    ...(exported === null ? [] : [`            A: ${NS}:exported(0x01010010)=${exported}`]),
  ];
  const launcher = manifest().split("\n").slice(-8);
  const base = manifest({ components: [] }).split("\n");
  const build = (extraComponents) => [...base, ...launcher, ...extraComponents].join("\n");
  assert.deepEqual(checkManifest(build(service("false")), "release"), []);
  assert.deepEqual(checkManifest(build(service("true")), "release"), [
    "exported component other than the launcher: service dev.yw.app.Relay",
    "2 exported components, expected only the launcher",
  ]);
  assert.deepEqual(checkManifest(build(service(null)), "release"), ["service dev.yw.app.Relay does not set exported=\"false\""]);
  assert.deepEqual(checkManifest(manifest({ components: [] }), "release"), ["0 exported components, expected only the launcher"]);
});

test("the window Activities are there once, out of the recent apps, with an affinity of their own (2026-11-28 A3-10, spec/15 §8.4)", () => {
  const secret = windowActivity("dev.yw.app.SecretActivity");
  const approval = (options) => windowActivity("dev.yw.app.ApprovalActivity", options);
  assert.deepEqual(checkManifest(manifest({ windows: [...secret, ...approval()] }), "release"), []);
  assert.deepEqual(checkManifest(manifest({ windows: secret }), "release"),
    ["dev.yw.app.ApprovalActivity is in the manifest 0 times, expected once"]);
  assert.deepEqual(checkManifest(manifest({ windows: [...secret, ...approval(), ...approval()] }), "release"),
    ["dev.yw.app.ApprovalActivity is in the manifest 2 times, expected once"]);
  assert.deepEqual(checkManifest(manifest({ windows: [...secret, ...approval({ recents: "false" })] }), "release"),
    ["dev.yw.app.ApprovalActivity is not excluded from the recent apps"]);
  assert.deepEqual(checkManifest(manifest({ windows: [...secret, ...approval({ recents: null })] }), "release"),
    ["dev.yw.app.ApprovalActivity is not excluded from the recent apps"]);
  assert.deepEqual(checkManifest(manifest({ windows: [...secret, ...approval({ affinity: null })] }), "release"),
    ["dev.yw.app.ApprovalActivity has no task affinity of its own"]);
  assert.deepEqual(checkManifest(manifest({ windows: [...secret, ...approval({ affinity: "dev.yw.app" })] }), "release"),
    ["dev.yw.app.ApprovalActivity has no task affinity of its own"]);
  assert.deepEqual(WINDOW_ACTIVITIES, ["dev.yw.app.SecretActivity", "dev.yw.app.ApprovalActivity"]);
});

test("extractNativeLibs, the WebView metrics opt-out and testOnly are checked (D28, spec/15 §13 5)", () => {
  const extract = (value) => manifest().replace("extractNativeLibs(0x010104ea)=false", `extractNativeLibs(0x010104ea)=${value}`);
  assert.deepEqual(checkManifest(extract("true"), "release"), ["application extractNativeLibs is not false"]);
  const noExtract = manifest().replace(/.*extractNativeLibs.*\n/u, "");
  assert.deepEqual(checkManifest(noExtract, "debug"), ["application extractNativeLibs is not false"]);
  const optOut = (value) => manifest().replace("value(0x01010024)=true", `value(0x01010024)=${value}`);
  assert.deepEqual(checkManifest(optOut("false"), "release"), ["WebView MetricsOptOut is not true"]);
  const noOptOut = manifest().replace(/.*E: meta-data.*\n.*MetricsOptOut.*\n.*value\(0x01010024\).*\n/u, "");
  assert.deepEqual(checkManifest(noOptOut, "release"), ["WebView MetricsOptOut is not true"]);
  const testOnly = manifest({ application: [`        A: ${NS}:testOnly(0x01010272)=true`] });
  assert.deepEqual(checkManifest(testOnly, "debug"), ["application is testOnly"]);
  const testOnlyFalse = manifest({ application: [`        A: ${NS}:testOnly(0x01010272)=false`] });
  assert.deepEqual(checkManifest(testOnlyFalse, "debug"), ["application is testOnly"]);
});

test("spec/15 §4.3 lists every trusted fingerprint of the verification metadata, once (N7, A2-3 review)", () => {
  const metadata = readFileSync(join(root, "android/gradle/verification-metadata.xml"), "utf8");
  const trusted = new Set([
    ...[...metadata.matchAll(/<trusted-key id="([0-9A-F]{40})"/gu)].map((match) => match[1]),
    ...[...metadata.matchAll(/<pgp value="([0-9A-F]{40})"/gu)].map((match) => match[1]),
  ]);
  assert.equal(metadata.match(/<trusted-key id="[^"]*"/gu)?.length, 25);
  assert.equal(metadata.match(/<pgp value="[^"]*"/gu)?.length, 7);
  assert.equal(trusted.size, 31);
  // Every trust is exact: no regex and no group-wide trust (spec/15 §4.3).
  assert.doesNotMatch(metadata, /regex="true"/u);
  for (const match of metadata.matchAll(/<trusting ([^>]*)\/>/gu)) assert.match(match[1], /group="[^"]+" name="[^"]+" version="[^"]+"/u);
  assert.match(metadata, /<key-servers enabled="false"\/>/u);
  const spec = readFileSync(join(root, "spec/15-android.md"), "utf8");
  const section = spec.slice(spec.indexOf("### 4.3 공급망"), spec.indexOf("### 4.4 도구와 출처"));
  const rows = [...section.matchAll(/^\| \d+ \| `([0-9A-F]{40})` \|/gmu)].map((match) => match[1]);
  assert.equal(rows.length, new Set(rows).size, "a fingerprint is listed twice");
  assert.deepEqual([...rows].sort(), [...trusted].sort());
});
