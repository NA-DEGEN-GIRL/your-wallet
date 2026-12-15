import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { deflateRawSync } from "node:zlib";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

import {
  APP_COMPONENT_FACTORY, COMPONENT_LIST, FEATURES, FOREGROUND_SERVICES, KOTLIN_TYPE, PERMISSIONS, QUERIES_ACTIONS, SIGNING_BLOCK_MAGIC, TEST_APP_CLASS, WINDOW_ACTIVITIES, checkApk, checkDex, checkManifest,
  checkNetworkConfig, checkRuntime, checkSignedSame, checkUnsigned, configFiles, dexTables, hasSigningBlock, readExpected, resolvedRuntime, versionCodeProblem, zipEntries,
} from "./check-android-deps.mjs";
import { ASSET_ENTRY, assembleBridge } from "./android-bridge.mjs";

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
});

test("runtime-deps.txt is exactly androidx.webkit 1.18.0 and its Kotlin-free closure (2026-12-05 A4-2, spec/15 §4.2, §18 47·54)", () => {
  // Before A4-2 the list was empty (A2, §18 42 N8). Changing it is adding a dependency (AGENTS.md rule 1).
  const listed = readExpected(readFileSync(join(root, "android/runtime-deps.txt"), "utf8"));
  assert.deepEqual(listed, [
    "androidx.annotation:annotation-experimental:1.3.0",
    "androidx.annotation:annotation-jvm:1.8.1",
    "androidx.annotation:annotation:1.8.1",
    "androidx.arch.core:core-common:2.0.0",
    "androidx.collection:collection:1.0.0",
    "androidx.core:core:1.1.0",
    "androidx.lifecycle:lifecycle-common:2.0.0",
    "androidx.lifecycle:lifecycle-runtime:2.0.0",
    "androidx.versionedparcelable:versionedparcelable:1.1.0",
    "androidx.webkit:webkit:1.18.0",
    "org.jspecify:jspecify:1.0.0",
  ]);
  // One direct dependency; the Kotlin runtime stays out of every runtime classpath; the R8 rules that drop the Keep
  // annotation class (and with it the last Kotlin names of the release dex) stay.
  const gradle = readFileSync(join(root, "android/app/build.gradle"), "utf8");
  assert.equal(gradle.match(/^\s*(implementation|api|runtimeOnly|compileOnly|annotationProcessor)\b.*$/gmu)?.join("\n"),
    "    implementation 'androidx.webkit:webkit:1.18.0'");
  assert.match(gradle, /configurations\.matching \{ it\.name\.endsWith\('RuntimeClasspath'\) \}\.configureEach \{\s+exclude group: 'org\.jetbrains\.kotlin'\s+\}/u);
  assert.match(gradle, /ignoreFrom 'androidx\.annotation:annotation-jvm'/u);
  const rules = readFileSync(join(root, "android/app/proguard-rules.pro"), "utf8").replace(/^#.*$/gmu, "");
  assert.match(rules, /-keep @androidx\.annotation\.Keep class \* \{\*;\}/u);
  assert.doesNotMatch(rules, /@interface androidx\.annotation\.Keep/u);
  // Every listed artifact is pinned by the verification metadata (an exact trust or a sha256 component).
  const metadata = readFileSync(join(root, "android/gradle/verification-metadata.xml"), "utf8");
  for (const coordinate of listed) {
    const [group, name, version] = coordinate.split(":");
    const exact = `group="${group}" name="${name}" version="${version}"`;
    assert.ok(metadata.includes(`<trusting ${exact}/>`) || metadata.includes(`<component ${exact}>`), coordinate);
  }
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

const BRIDGE = assembleBridge().bytes;

/**
 * A zip with the two network security config files of a debug APK (2026-11-26 A3-2) and `entries`, and the page bridge
 * asset unless `entries` hold one or `bridge` is false (2026-12-05 A4-5 review: checkApk always compares it).
 */
function apk(entries, { bridge = true } = {}) {
  const asset = bridge && !entries.some(({ name }) => name === ASSET_ENTRY) ? [{ name: ASSET_ENTRY, data: BRIDGE }] : [];
  return zip([...entries, ...asset, { name: "res/xml/network_security_config.xml" }, { name: "res/xml-v36/network_security_config.xml" }]);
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

test("the page bridge asset is the one script, once, byte-equal to a fresh assembly (2026-12-05 A4-5, spec/15 §7.2, §13)", () => {
  const base = { name: "lib/arm64-v8a/libyw.so", align: 16_384 };
  const bridge = BRIDGE;
  const asset = { name: ASSET_ENTRY, data: bridge };
  assert.deepEqual(checkApk(apk([base, asset]), ["arm64-v8a"], bridge), []);
  // Stored or deflated, the same bytes.
  assert.deepEqual(checkApk(apk([base, { ...asset, data: deflateRawSync(bridge), method: 8 }]), ["arm64-v8a"], bridge), []);
  assert.deepEqual(checkApk(apk([base], { bridge: false }), ["arm64-v8a"], bridge),
    [`${ASSET_ENTRY} is present 0 times (exactly once expected)`]);
  assert.deepEqual(checkApk(apk([base, asset, asset]), ["arm64-v8a"], bridge),
    [`${ASSET_ENTRY} is present 2 times (exactly once expected)`]);
  const edited = Buffer.concat([bridge, Buffer.from("\n", "utf8")]);
  assert.deepEqual(checkApk(apk([base, { ...asset, data: edited }]), ["arm64-v8a"], bridge),
    [`${ASSET_ENTRY} differs from scripts/android-bridge.mjs's assembly of the current sources (a stale or edited copy)`]);
  // assets/ holds the one asset and nothing else, whatever the file (2026-12-05 A4-5 review: a text, wasm or ts file
  // there was not refused before).
  for (const name of ["assets/shared.js", "assets/page.html", "assets/x.mjs", "assets/img.svg", "assets/YW-BRIDGE.JS", "assets/page.txt",
    "assets/x.wasm", "assets/a.ts", "assets/sub/yw-bridge.js", "assets/dexopt/baseline.prof"]) {
    assert.deepEqual(checkApk(apk([base, asset, { name }]), ["arm64-v8a"], bridge), [`unexpected asset: ${name}`], name);
  }
  // No script or page file outside assets/ either (the audit's list: jsx, ts and the rest too).
  for (const name of ["lib/y.cjs", "res/x/a.jsx", "a.ts", "META-INF/b.tsx", "c.wasm", "res/d.htm", "e.XHTML", "yw-bridge.js"]) {
    assert.deepEqual(checkApk(apk([base, asset, { name }]), ["arm64-v8a"], bridge), [`unexpected script or page file: ${name}`], name);
  }
  // Without a bridge argument, checkApk assembles the asset itself: a caller cannot skip the comparison.
  assert.deepEqual(checkApk(apk([base, asset]), ["arm64-v8a"]), []);
  assert.deepEqual(checkApk(apk([base], { bridge: false }), ["arm64-v8a"]), [`${ASSET_ENTRY} is present 0 times (exactly once expected)`]);
  assert.equal(checkApk(apk([base, { ...asset, data: edited }]), ["arm64-v8a"]).length, 1);
});

test("the apk command compares the packaged bridge (2026-12-05 A4-5 review: the CLI, not only the function)", () => {
  const dir = mkdtempSync(join(tmpdir(), "yw-apk-check-"));
  try {
    const base = { name: "lib/arm64-v8a/libyw.so", align: 16_384 };
    const run = (entries, options) => {
      const file = join(dir, "x.apk");
      writeFileSync(file, apk(entries, options));
      return spawnSync(process.execPath, [join(root, "scripts", "check-android-deps.mjs"), "apk", file, "arm64-v8a"], { encoding: "utf8" });
    };
    const good = run([base]);
    assert.equal(good.status, 0, good.stderr);
    assert.match(good.stdout, /check-android-deps apk: OK/u);
    const missing = run([base], { bridge: false });
    assert.equal(missing.status, 1);
    assert.match(missing.stderr, /assets\/yw-bridge\.js is present 0 times/u);
    const stale = run([base, { name: ASSET_ENTRY, data: Buffer.concat([BRIDGE, Buffer.from("// stale\n", "utf8")]) }]);
    assert.equal(stale.status, 1);
    assert.match(stale.stderr, /assets\/yw-bridge\.js differs/u);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

/**
 * A minimal dex (2026-12-05 A4-2): `strings` (sorted or not; the reader does not care), `types` naming strings by
 * descriptor, `classes` naming types by descriptor; the header, string_ids, type_ids, class_defs and the string data.
 */
function dex({ strings = [], types = [], classes = [], version = "039" } = {}) {
  const all = [...new Set([...strings, ...types, ...classes])];
  const typeList = [...new Set([...types, ...classes])];
  const header = 0x70;
  const stringIds = header;
  const typeIds = stringIds + all.length * 4;
  const classDefs = typeIds + typeList.length * 4;
  let dataAt = classDefs + classes.length * 32;
  const out = Buffer.alloc(dataAt + all.reduce((sum, text) => sum + Buffer.byteLength(text) + 6, 0));
  out.write(`dex\n${version}\0`, 0, "latin1");
  out.writeUInt32LE(all.length, 0x38);
  out.writeUInt32LE(all.length ? stringIds : 0, 0x3c);
  out.writeUInt32LE(typeList.length, 0x40);
  out.writeUInt32LE(typeList.length ? typeIds : 0, 0x44);
  out.writeUInt32LE(classes.length, 0x60);
  out.writeUInt32LE(classes.length ? classDefs : 0, 0x64);
  all.forEach((text, index) => {
    out.writeUInt32LE(dataAt, stringIds + index * 4);
    const bytes = Buffer.from(text, "utf8");
    out[dataAt] = text.length; // uleb128 of the UTF-16 length (short strings: one byte)
    bytes.copy(out, dataAt + 1);
    dataAt += bytes.length + 2;
  });
  typeList.forEach((descriptor, index) => out.writeUInt32LE(all.indexOf(descriptor), typeIds + index * 4));
  classes.forEach((descriptor, index) => out.writeUInt32LE(typeList.indexOf(descriptor), classDefs + index * 32));
  return out.subarray(0, dataAt);
}

test("the dex reader reads the string, type and class tables and refuses what it does not know (2026-12-05 A4-2)", () => {
  const bytes = dex({ strings: ["hello"], types: ["Ljava/lang/Object;"], classes: ["Ldev/yw/app/App;"] });
  assert.deepEqual(dexTables(bytes), {
    strings: ["hello", "Ljava/lang/Object;", "Ldev/yw/app/App;"],
    types: ["Ljava/lang/Object;", "Ldev/yw/app/App;"],
    defined: ["Ldev/yw/app/App;"],
  });
  assert.throws(() => dexTables(Buffer.from("dex\n039\0")), /not a dex file/u);
  assert.throws(() => dexTables(dex({ version: "041" })), /dex version 041 is not read/u);
  // 2026-12-05 A4-2 review: 040 is refused too (fail closed), as the spec now says.
  assert.throws(() => dexTables(dex({ version: "040" })), /dex version 040 is not read/u);
  const broken = Buffer.from(bytes);
  broken.writeUInt32LE(0xffff_fff0, 0x3c);
  assert.throws(() => dexTables(broken), /a table past the end/u);
});

test("no dex defines a Kotlin class and the release dex names none (2026-12-05 A4-2, spec/15 §4.2, §18 47·54·99 (5))", () => {
  const base = { name: "lib/arm64-v8a/libyw.so", align: 16_384 };
  const clean = dex({ types: ["Landroid/app/Activity;"], classes: ["Ldev/yw/app/MainActivity;", "Landroidx/webkit/WebViewCompat;"] });
  const annotated = dex({ types: [`${KOTLIN_TYPE}Metadata;`, `${KOTLIN_TYPE}annotation/Retention;`], classes: ["La;"] });
  const defining = dex({ classes: [`${KOTLIN_TYPE}Unit;`] });
  const reflective = dex({ strings: ["kotlin.Unit"], classes: ["La;"] });
  const signature = dex({ strings: [`Ljava/util/List<${KOTLIN_TYPE}Unit;>;`], classes: ["La;"] });
  const check = (entries, variant) => checkDex(apk([base, ...entries]), variant);
  assert.deepEqual(check([{ name: "classes.dex", data: clean }], "release"), { problems: [], dexes: 1, classes: 2 });
  // Debug (no R8) keeps the annotation library's Kotlin annotations: allowed there, never in release.
  assert.deepEqual(check([{ name: "classes.dex", data: clean }, { name: "classes2.dex", data: annotated }], "debug").problems, []);
  assert.deepEqual(check([{ name: "classes2.dex", data: annotated, method: 8 }].map((entry) => ({ ...entry, data: deflateRawSync(entry.data) })), "release").problems,
    [`classes2.dex names ${KOTLIN_TYPE}Metadata;`, `classes2.dex names ${KOTLIN_TYPE}annotation/Retention;`]);
  for (const variant of ["debug", "release"]) {
    assert.ok(check([{ name: "classes3.dex", data: defining }], variant).problems.includes(`classes3.dex defines ${KOTLIN_TYPE}Unit;`));
  }
  assert.deepEqual(check([{ name: "classes.dex", data: reflective }], "release").problems, ["classes.dex holds the Kotlin class name kotlin.Unit"]);
  assert.deepEqual(check([{ name: "classes.dex", data: signature }], "release").problems, [`classes.dex names Ljava/util/List<${KOTLIN_TYPE}Unit;>;`]);
  // Code only in classes*.dex; every dex readable; at least one read.
  assert.deepEqual(check([{ name: "classes.dex", data: clean }, { name: "assets/x.dex", data: clean }], "debug").problems,
    ["dex outside classes*.dex: assets/x.dex"]);
  assert.deepEqual(check([{ name: "classes.dex", data: Buffer.from("dex\n041\0") }], "debug").problems,
    ["classes.dex: not a dex file", "no classes.dex read"]);
  assert.deepEqual(check([], "release").problems, ["no classes.dex read"]);
});

test("the APK has no place for a test CA (2026-11-26 A3-2, spec/15 §12)", () => {
  const base = { name: "lib/arm64-v8a/libyw.so", align: 16_384 };
  for (const name of ["res/raw/yw_test_ca.pem", "res/raw-v24/x", "assets/ca.crt", "res/x.der", "a.cer", "k.p12", "t.bks", "res/Ab.pem"]) {
    assert.ok(checkApk(apk([base, { name }]), ["arm64-v8a"]).length >= 1, name);
  }
});

/** `aapt2 dump resources` of the release APK (2026-11-26 A3-2: release shortens the paths; 2026-12-13 A7-9: one file). */
const RESOURCES = [
  "Binary APK",
  "Package name=dev.yw.app id=7f",
  "  type xml id=05 entryCount=2",
  "    resource 0x7f050000 xml/data_extraction_rules",
  "      () (file) res/4j.xml type=XML",
  "    resource 0x7f050001 xml/network_security_config",
  "      () (file) res/8G.xml type=XML",
].join("\n");

test("the network security config file is found by the resource table, not by name (2026-11-26 A3-2; one file since 2026-12-13 A7-9)", () => {
  assert.deepEqual(configFiles(RESOURCES, manifest()), { file: "res/8G.xml", problems: [] });
  const debugNames = RESOURCES.replace("res/8G.xml", "res/xml/network_security_config.xml");
  assert.deepEqual(configFiles(debugNames, manifest()).problems, []);
  assert.deepEqual(configFiles(RESOURCES.replace(/.*res\/8G.*\n?/u, ""), manifest()).problems,
    ["network security config files for (), expected the default only"]);
  const v36 = `${RESOURCES}\n      (v36) (file) res/wP.xml type=XML`;
  assert.deepEqual(configFiles(v36, manifest()).problems, ["network security config files for (,v36), expected the default only"]);
  const extra = `${RESOURCES}\n      (debug) (file) res/x.xml type=XML`;
  assert.deepEqual(configFiles(extra, manifest()).problems, ["network security config files for (,debug), expected the default only"]);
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
const WINDOWS = [...windowActivity("dev.yw.app.SecretActivity"), ...windowActivity("dev.yw.app.ApprovalActivity"),
  ...windowActivity("dev.yw.app.QrScanActivity")];
const browserActivity = (process = ":browser") => [
  "          E: activity (line=60)",
  `            A: ${NS}:name(0x01010003)="dev.yw.app.BrowserActivity" (Raw: "dev.yw.app.BrowserActivity")`,
  `            A: ${NS}:exported(0x01010010)=false`,
  ...(process === null ? [] : [`            A: ${NS}:process(0x01010011)="${process}" (Raw: "${process}")`]),
];
const walletService = ({ exported = "false", process = null, filter = false } = {}) => [
  "          E: service (line=66)",
  `            A: ${NS}:name(0x01010003)="dev.yw.app.WalletService" (Raw: "dev.yw.app.WalletService")`,
  ...(exported === null ? [] : [`            A: ${NS}:exported(0x01010010)=${exported}`]),
  ...(process === null ? [] : [`            A: ${NS}:process(0x01010011)="${process}" (Raw: "${process}")`]),
  ...(filter ? ["              E: intent-filter (line=69)", "                  E: action (line=70)",
    `                    A: ${NS}:name(0x01010003)="dev.yw.app.RELAY" (Raw: "dev.yw.app.RELAY")`] : []),
];
const wcSendService = ({ type = "(type 0x11)0x800", exported = "false" } = {}) => [
  "          E: service (line=72)",
  `            A: ${NS}:name(0x01010003)="dev.yw.app.WcSendService" (Raw: "dev.yw.app.WcSendService")`,
  `            A: ${NS}:exported(0x01010010)=${exported}`,
  ...(type === null ? [] : [`            A: ${NS}:foregroundServiceType(0x01010599)=${type}`]),
];
/** The other-app wc: link Activity (2026-12-11 A7-3, spec/15 §12.2 ②): exported, shipped off, one exact filter. */
const linkActivity = ({ enabled = "false", affinity = "", recents = "true", history = "true", filter = null } = {}) => [
  "          E: activity (line=78)",
  `            A: ${NS}:name(0x01010003)="dev.yw.app.LinkActivity" (Raw: "dev.yw.app.LinkActivity")`,
  `            A: ${NS}:exported(0x01010010)=true`,
  ...(enabled === null ? [] : [`            A: ${NS}:enabled(0x0101000e)=${enabled}`]),
  ...(recents === null ? [] : [`            A: ${NS}:excludeFromRecents(0x01010017)=${recents}`]),
  ...(history === null ? [] : [`            A: ${NS}:noHistory(0x0101022d)=${history}`]),
  ...(affinity === null ? [] : [`            A: ${NS}:taskAffinity(0x01010012)="${affinity}" (Raw: "${affinity}")`]),
  ...(filter ?? [
    "              E: intent-filter (line=84)",
    "                  E: action (line=85)",
    `                    A: ${NS}:name(0x01010003)="android.intent.action.VIEW" (Raw: "android.intent.action.VIEW")`,
    "                  E: category (line=86)",
    `                    A: ${NS}:name(0x01010003)="android.intent.category.DEFAULT" (Raw: "android.intent.category.DEFAULT")`,
    "                  E: category (line=87)",
    `                    A: ${NS}:name(0x01010003)="android.intent.category.BROWSABLE" (Raw: "android.intent.category.BROWSABLE")`,
    "                  E: data (line=88)",
    `                    A: ${NS}:scheme(0x01010027)="wc" (Raw: "wc")`,
  ]),
];
const OTHERS = [...browserActivity(), ...walletService(), ...wcSendService(), ...linkActivity()];
const QUERIES = [
  "      E: queries (line=8)",
  "          E: intent (line=9)",
  "              E: action (line=10)",
  `                A: ${NS}:name(0x01010003)="android.accessibilityservice.AccessibilityService" (Raw: "android.accessibilityservice.AccessibilityService")`,
];
const usesFeature = (name, required = "false") => [
  "      E: uses-feature (line=7)",
  `        A: ${NS}:name(0x01010003)="${name}" (Raw: "${name}")`,
  ...(required === null ? [] : [`        A: ${NS}:required(0x0101028e)=${required}`]),
];
function manifest({ versionCode = "2026121301", minSdk = "36", application = [], components = null, extra = [], debuggable = null, permissions = PERMISSIONS, windows = WINDOWS, queries = QUERIES, others = OTHERS, features = FEATURES.flatMap((name) => usesFeature(name)) } = {}) {
  const lines = [
    `N: android=${NS} (line=2)`,
    "  E: manifest (line=2)",
    `    A: ${NS}:versionCode(0x0101021b)=${versionCode}`,
    "    A: package=\"dev.yw.app\" (Raw: \"dev.yw.app\")",
    ...permissions.flatMap(usesPermission),
    ...features,
    ...queries,
    ...extra,
    "      E: uses-sdk (line=12)",
    `        A: ${NS}:minSdkVersion(0x0101020c)=${minSdk}`,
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
    ...others,
    ...(components ?? [
      "          E: activity (line=34)",
      `            A: ${NS}:name(0x01010003)="dev.yw.app.MainActivity" (Raw: "dev.yw.app.MainActivity")`,
      `            A: ${NS}:configChanges(0x0101001f)=0xdb0`,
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

test("the manifest passes with the exact permissions, no backup and the two exported activities", () => {
  assert.deepEqual(checkManifest(manifest(), "release"), []);
  assert.deepEqual(checkManifest(manifest({ debuggable: "true" }), "debug"), []);
  assert.deepEqual(checkManifest(manifest({ debuggable: "true" }), "release"), ["release build is debuggable"]);
});

test("the floor and the versionCode rule (2026-12-13 A7-9, spec/15 §14.2, §18 92)", () => {
  assert.deepEqual(checkManifest(manifest({ minSdk: "29" }), "release"), ["minSdkVersion is not 36"]);
  assert.deepEqual(checkManifest(manifest({ minSdk: "37" }), "release"), ["minSdkVersion is not 36"]);
  const later = new Date(Date.UTC(2030, 0, 1));
  for (const good of ["2026121301", "2026121302", "2027010101", "2028022999"]) assert.equal(versionCodeProblem(good, later), null, good);
  // 2026-12-13 A7-9 review (spec/15 §14.2): not after the build day (plus one for time zones), not above 2100000000.
  const day = new Date(Date.UTC(2026, 11, 13, 23, 30));
  for (const good of ["2026121301", "2026121399", "2026121401"]) assert.equal(versionCodeProblem(good, day), null, good);
  for (const late of ["2026121501", "2027010101", "2062121301"]) assert.match(versionCodeProblem(late, day), /dated after the build day/, late);
  const far = new Date(Date.UTC(2200, 0, 1));
  for (const high of ["2100010101", "2150010101", "9999123199"]) assert.match(versionCodeProblem(high, far), /above 2100000000/, high);
  assert.equal(versionCodeProblem("2099123199", far), null);
  const bad = {
    "1": "is not YYYYMMDDnn", "202612130": "is not YYYYMMDDnn", "20261213010": "is not YYYYMMDDnn", "": "is not YYYYMMDDnn",
    "2026121300": "has build 00", "2026123201": "real date", "2027022901": "real date", "2026130101": "real date",
    "2026121201": "before the first release", "1999010101": "before the first release",
  };
  for (const [code, why] of Object.entries(bad)) assert.match(versionCodeProblem(code), new RegExp(why), code);
  assert.match(versionCodeProblem(undefined), /is not YYYYMMDDnn/);
  assert.deepEqual(checkManifest(manifest({ versionCode: "1" }), "release"), ["versionCode 1 is not YYYYMMDDnn"]);
  const gradle = readFileSync(fileURLToPath(new URL("../android/app/build.gradle", import.meta.url)), "utf8");
  const code = /^\s*versionCode = (\d+)$/mu.exec(gradle);
  assert.ok(code !== null, "build.gradle's versionCode");
  assert.equal(versionCodeProblem(code[1]), null, "build.gradle's versionCode follows the rule");
});

test("the permission list is exact: INTERNET, HIDE_OVERLAY_WINDOWS, USE_BIOMETRIC, DETECT_SCREEN_CAPTURE, DETECT_SCREEN_RECORDING, NFC, FOREGROUND_SERVICE and CAMERA once and nothing else (2026-11-26 A3-2, 2026-11-28 A5-1, 2026-12-04 A5-4, A5-6, 2026-12-08 A6-3, 2026-12-11 A7-2, A7-3)", () => {
  assert.deepEqual(PERMISSIONS, ["android.permission.INTERNET", "android.permission.HIDE_OVERLAY_WINDOWS", "android.permission.USE_BIOMETRIC", "android.permission.DETECT_SCREEN_CAPTURE", "android.permission.DETECT_SCREEN_RECORDING", "android.permission.NFC", "android.permission.FOREGROUND_SERVICE", "android.permission.CAMERA"]);
  for (const missing of PERMISSIONS) {
    assert.deepEqual(checkManifest(manifest({ permissions: PERMISSIONS.filter((name) => name !== missing) }), "release"),
      [`permission ${missing} is not requested`]);
  }
  assert.deepEqual(checkManifest(manifest({ permissions: [...PERMISSIONS, "android.permission.INTERNET"] }), "release"),
    ["uses-permission android.permission.INTERNET"]);
  for (const name of ["android.permission.ACCESS_NETWORK_STATE", "android.permission.POST_NOTIFICATIONS", "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.QUERY_ALL_PACKAGES", "android.permission.WAKE_LOCK", "android.permission.RECORD_AUDIO", "android.permission.USE_FINGERPRINT",
    "android.permission.READ_CLIPBOARD_IN_BACKGROUND", "android.permission.CAPTURE_VIDEO_OUTPUT"]) {
    assert.deepEqual(checkManifest(manifest({ extra: usesPermission(name) }), "release"), [`uses-permission ${name}`]);
  }
  const sdk23 = ["      E: uses-permission-sdk-23 (line=6)", `        A: ${NS}:name(0x01010003)="android.permission.INTERNET" (Raw: "android.permission.INTERNET")`];
  assert.deepEqual(checkManifest(manifest({ permissions: PERMISSIONS.filter((name) => name !== "android.permission.INTERNET"), extra: sdk23 }), "release"),
    ["uses-permission-sdk-23 android.permission.INTERNET", "permission android.permission.INTERNET is not requested"]);
});

test("the features are exactly nfc, usb.host and camera.any, each once and not required (2026-12-08 A6-3, spec/15 §10; 2026-12-11 A7-3, §12.2)", () => {
  assert.deepEqual(FEATURES, ["android.hardware.nfc", "android.hardware.usb.host", "android.hardware.camera.any"]);
  assert.deepEqual(checkManifest(manifest({ features: usesFeature("android.hardware.nfc") }), "release"),
    ["uses-feature android.hardware.usb.host is missing", "uses-feature android.hardware.camera.any is missing"]);
  const camera = usesFeature("android.hardware.camera.any");
  assert.deepEqual(checkManifest(manifest({ features: [...usesFeature("android.hardware.nfc", "true"), ...usesFeature("android.hardware.usb.host"), ...camera] }), "release"),
    ["uses-feature android.hardware.nfc is required"]);
  assert.deepEqual(checkManifest(manifest({ features: [...usesFeature("android.hardware.nfc", null), ...usesFeature("android.hardware.usb.host"), ...camera] }), "release"),
    ["uses-feature android.hardware.nfc is required"]);
  assert.deepEqual(checkManifest(manifest({ features: [...usesFeature("android.hardware.nfc"), ...usesFeature("android.hardware.usb.host"), ...usesFeature("android.hardware.camera.any", "true")] }), "release"),
    ["uses-feature android.hardware.camera.any is required"]);
  assert.deepEqual(checkManifest(manifest({ features: [...FEATURES.flatMap((name) => usesFeature(name)), ...usesFeature("android.hardware.camera")] }), "release"),
    ["uses-feature android.hardware.camera"]);
  assert.deepEqual(checkManifest(manifest({ features: [...FEATURES.flatMap((name) => usesFeature(name)), ...usesFeature("android.hardware.nfc")] }), "release"),
    ["uses-feature android.hardware.nfc"]);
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
  const lines = manifest().split("\n");
  const launcher = lines.slice(lines.lastIndexOf("          E: activity (line=34)"));
  assert.deepEqual(checkManifest(manifest().replace("=0xdb0", "=0xd80"), "release"),
    ["MainActivity must handle keyboard and screen configuration changes"]);
  const base = manifest({ components: [], others: [] }).split("\n");
  const build = (others) => [...base, ...others, ...launcher].join("\n");
  assert.deepEqual(checkManifest(build(OTHERS), "release"), []);
  assert.deepEqual(checkManifest(build([...browserActivity(), ...walletService({ exported: "true" }), ...wcSendService(), ...linkActivity()]), "release"), [
    "exported component other than the launcher: service dev.yw.app.WalletService",
    "3 exported components, expected only the launcher and the wc: link Activity",
  ]);
  assert.deepEqual(checkManifest(build([...browserActivity(), ...walletService({ exported: null }), ...wcSendService(), ...linkActivity()]), "release"),
    ["service dev.yw.app.WalletService does not set exported=\"false\""]);
  assert.deepEqual(checkManifest(manifest({ components: [] }), "release"), [
    "1 exported components, expected only the launcher and the wc: link Activity",
    "activity dev.yw.app.MainActivity is in the manifest 0 times, expected once",
  ]);
});

test("the one foreground service is WcSendService, shortService only, not exported (2026-12-11 A7-2, spec/15 §12.1)", () => {
  assert.deepEqual([...FOREGROUND_SERVICES], [["dev.yw.app.WcSendService", 0x800]]);
  for (const type of ["(type 0x11)0x800", "0x800", "2048"]) {
    assert.deepEqual(checkManifest(manifest({ others: [...browserActivity(), ...walletService(), ...wcSendService({ type }), ...linkActivity()] }), "release"), []);
  }
  const others = (type) => [...browserActivity(), ...walletService(), ...wcSendService({ type }), ...linkActivity()];
  assert.deepEqual(checkManifest(manifest({ others: others(null) }), "release"),
    ["service dev.yw.app.WcSendService foreground service type is missing, expected shortService"]);
  for (const type of ["(type 0x11)0x1", "(type 0x11)0x801", "(type 0x11)0x40000000"]) {
    assert.deepEqual(checkManifest(manifest({ others: others(type) }), "release"),
      [`service dev.yw.app.WcSendService foreground service type is ${type}, expected shortService`]);
  }
  const typed = [...walletService(), `            A: ${NS}:foregroundServiceType(0x01010599)=(type 0x11)0x800`];
  assert.deepEqual(checkManifest(manifest({ others: [...browserActivity(), ...typed, ...wcSendService(), ...linkActivity()] }), "release"),
    ["service dev.yw.app.WalletService declares a foreground service type"]);
  assert.deepEqual(checkManifest(manifest({ others: [...browserActivity(), ...walletService(), ...wcSendService({ exported: "true" }), ...linkActivity()] }), "release"), [
    "exported component other than the launcher: service dev.yw.app.WcSendService",
    "3 exported components, expected only the launcher and the wc: link Activity",
  ]);
  assert.deepEqual(checkManifest(manifest({ others: [...browserActivity(), ...walletService(), ...linkActivity()] }), "release"),
    ["service dev.yw.app.WcSendService is in the manifest 0 times, expected once"]);
});
test("the component list is exact, each in its process, and only the launcher and disabled link activity have intent filters (2026-12-05 A4-6, spec/15 §7.4)", () => {
  assert.deepEqual(COMPONENT_LIST.map(([kind, name, process]) => `${kind} ${name} ${process ?? "main"}`), [
    "activity dev.yw.app.MainActivity main", "activity dev.yw.app.SecretActivity main", "activity dev.yw.app.ApprovalActivity main",
    "activity dev.yw.app.QrScanActivity main",
    "activity dev.yw.app.BrowserActivity :browser", "service dev.yw.app.WalletService main", "service dev.yw.app.WcSendService main",
  ].toSpliced(1, 0, "activity dev.yw.app.LinkActivity main"));
  const relay = [
    "          E: service (line=50)",
    `            A: ${NS}:name(0x01010003)="dev.yw.app.Relay" (Raw: "dev.yw.app.Relay")`,
    `            A: ${NS}:exported(0x01010010)=false`,
  ];
  assert.deepEqual(checkManifest(manifest({ others: [...OTHERS, ...relay] }), "release"), ["service dev.yw.app.Relay is not in the component list"]);
  const provider = relay.map((line) => line.replace("E: service", "E: provider").replaceAll("dev.yw.app.Relay", "androidx.startup.InitializationProvider"));
  assert.deepEqual(checkManifest(manifest({ others: [...OTHERS, ...provider] }), "release"),
    ["provider androidx.startup.InitializationProvider is not in the component list"]);
  assert.deepEqual(checkManifest(manifest({ others: [...walletService(), ...wcSendService(), ...linkActivity()] }), "release"),
    ["activity dev.yw.app.BrowserActivity is in the manifest 0 times, expected once"]);
  assert.deepEqual(checkManifest(manifest({ others: [...OTHERS, ...walletService()] }), "release"),
    ["service dev.yw.app.WalletService is in the manifest 2 times, expected once"]);
  assert.deepEqual(checkManifest(manifest({ others: [...browserActivity(null), ...walletService(), ...wcSendService(), ...linkActivity()] }), "release"),
    ["activity dev.yw.app.BrowserActivity runs in process (main), expected :browser"]);
  assert.deepEqual(checkManifest(manifest({ others: [...browserActivity(":web"), ...walletService(), ...wcSendService(), ...linkActivity()] }), "release"),
    ["activity dev.yw.app.BrowserActivity runs in process :web, expected :browser"]);
  assert.deepEqual(checkManifest(manifest({ others: [...browserActivity(), ...walletService({ process: ":browser" }), ...wcSendService(), ...linkActivity()] }), "release"),
    ["service dev.yw.app.WalletService runs in process :browser, expected (main)"]);
  assert.deepEqual(checkManifest(manifest({ others: [...browserActivity(), ...walletService({ filter: true }), ...wcSendService(), ...linkActivity()] }), "release"),
    ["service dev.yw.app.WalletService has an intent filter"]);
  const inProcess = manifest().replace("A: " + NS + ":name(0x01010003)=\"dev.yw.app.App\" (Raw: \"dev.yw.app.App\")",
    "A: " + NS + ":name(0x01010003)=\"dev.yw.app.App\" (Raw: \"dev.yw.app.App\")\n        A: " + NS + ":process(0x01010011)=\":x\" (Raw: \":x\")");
  assert.deepEqual(checkManifest(inProcess, "release"), ["application sets a process"]);
});

test("the wc: link Activity is exported but shipped off, with exactly its one filter (2026-12-11 A7-3, spec/15 §12.2)", () => {
  const others = (options) => [...browserActivity(), ...walletService(), ...wcSendService(), ...linkActivity(options)];
  assert.deepEqual(checkManifest(manifest({ others: others() }), "release"), []);
  assert.deepEqual(checkManifest(manifest({ others: others({ enabled: "true" }) }), "release"),
    ['dev.yw.app.LinkActivity enabled is not "false"']);
  assert.deepEqual(checkManifest(manifest({ others: others({ enabled: null }) }), "release"),
    ['dev.yw.app.LinkActivity enabled is not "false"']);
  assert.deepEqual(checkManifest(manifest({ others: others({ affinity: "dev.yw.app" }) }), "release"),
    ['dev.yw.app.LinkActivity taskAffinity is not ""']);
  assert.deepEqual(checkManifest(manifest({ others: others({ recents: null, history: "false" }) }), "release"),
    ['dev.yw.app.LinkActivity excludeFromRecents is not "true"', 'dev.yw.app.LinkActivity noHistory is not "true"']);
  const filter = linkActivity().slice(7);
  const host = [...filter, `                    A: ${NS}:host(0x01010028)="x" (Raw: "x")`];
  assert.deepEqual(checkManifest(manifest({ others: others({ filter: host }) }), "release"),
    ["dev.yw.app.LinkActivity filter data is not only the scheme wc"]);
  const https = filter.map((line) => line.replace('"wc" (Raw: "wc")', '"https" (Raw: "https")'));
  assert.deepEqual(checkManifest(manifest({ others: others({ filter: https }) }), "release"),
    ["dev.yw.app.LinkActivity filter data is not only the scheme wc"]);
  const send = filter.map((line) => line.replaceAll("android.intent.action.VIEW", "android.intent.action.SEND"));
  assert.deepEqual(checkManifest(manifest({ others: others({ filter: send }) }), "release"),
    ["dev.yw.app.LinkActivity filter actions android.intent.action.SEND"]);
  const notBrowsable = filter.filter((line, index) => index !== 5 && index !== 6);
  assert.deepEqual(checkManifest(manifest({ others: others({ filter: notBrowsable }) }), "release"),
    ["dev.yw.app.LinkActivity filter categories android.intent.category.DEFAULT"]);
  assert.deepEqual(checkManifest(manifest({ others: others({ filter: [...filter, ...filter] }) }), "release"),
    ["dev.yw.app.LinkActivity has 2 intent filters and 0 other children, expected one filter"]);
  const mime = [...filter.slice(0, 7), "                  E: data (line=89)", `                    A: ${NS}:mimeType(0x01010026)="text/plain" (Raw: "text/plain")`, ...filter.slice(7)];
  assert.deepEqual(checkManifest(manifest({ others: others({ filter: mime }) }), "release"),
    ["dev.yw.app.LinkActivity filter data is not only the scheme wc"]);
});

test("the window Activities are there once, out of the recent apps, with an affinity of their own (2026-11-28 A3-10, spec/15 §8.4)", () => {
  const secret = [...windowActivity("dev.yw.app.SecretActivity"), ...windowActivity("dev.yw.app.QrScanActivity")];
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
  assert.deepEqual(WINDOW_ACTIVITIES, ["dev.yw.app.SecretActivity", "dev.yw.app.ApprovalActivity", "dev.yw.app.QrScanActivity"]);
  // 2026-12-11 A7-3 (spec/15 §12.2 ④): the QR scanner is a window Activity too.
  const scanner = (options) => windowActivity("dev.yw.app.QrScanActivity", options);
  const others = [...windowActivity("dev.yw.app.SecretActivity"), ...approval()];
  assert.deepEqual(checkManifest(manifest({ windows: others }), "release"),
    ["dev.yw.app.QrScanActivity is in the manifest 0 times, expected once"]);
  assert.deepEqual(checkManifest(manifest({ windows: [...others, ...scanner({ recents: "false" })] }), "release"),
    ["dev.yw.app.QrScanActivity is not excluded from the recent apps"]);
  assert.deepEqual(checkManifest(manifest({ windows: [...others, ...scanner({ affinity: "dev.yw.app" })] }), "release"),
    ["dev.yw.app.QrScanActivity has no task affinity of its own"]);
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
  // 2026-12-05 A4-2: androidx.core's component factory, or none; never another one.
  const factory = (name) => manifest({ application: [`        A: ${NS}:appComponentFactory(0x0101057a)="${name}" (Raw: "${name}")`] });
  assert.deepEqual(checkManifest(factory(APP_COMPONENT_FACTORY), "release"), []);
  assert.deepEqual(checkManifest(factory("dev.evil.Factory"), "release"), ["application appComponentFactory is dev.evil.Factory"]);
});

test("spec/15 §4.3 lists every trusted fingerprint of the verification metadata, once (N7, A2-3 review)", () => {
  const metadata = readFileSync(join(root, "android/gradle/verification-metadata.xml"), "utf8");
  const trusted = new Set([
    ...[...metadata.matchAll(/<trusted-key id="([0-9A-F]{40})"/gu)].map((match) => match[1]),
    ...[...metadata.matchAll(/<pgp value="([0-9A-F]{40})"/gu)].map((match) => match[1]),
  ]);
  // 2026-12-05 A4-2: 26 module trusts and 32 fingerprints (before, 25 and 31): androidx.annotation 1.8.1's Google subkey.
  assert.equal(metadata.match(/<trusted-key id="[^"]*"/gu)?.length, 26);
  assert.equal(metadata.match(/<pgp value="[^"]*"/gu)?.length, 7);
  assert.equal(trusted.size, 32);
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

/**
 * A zip for the signing comparison (2026-12-12 A7-8): each entry's name, data, method, CRC and uncompressed size as given;
 * `pad` bytes of local extra field before every entry's data (what re-alignment changes); `block`, when given, a fake
 * APK Signing Block (size fields, its bytes, the magic) between the entries and the central directory.
 */
function zipSigned(entries, { block = null, pad = 0 } = {}) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const { name, data = Buffer.from("abcd"), method = 0, crc = 0x1234_5678, size = data.length } of entries) {
    const nameBytes = Buffer.from(name, "utf8");
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x0403_4b50, 0);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(size, 22);
    local.writeUInt16LE(nameBytes.length, 26);
    local.writeUInt16LE(pad, 28);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x0201_4b50, 0);
    central.writeUInt16LE(method, 10);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(size, 24);
    central.writeUInt16LE(nameBytes.length, 28);
    central.writeUInt32LE(offset, 42);
    locals.push(local, nameBytes, Buffer.alloc(pad), data);
    centrals.push(central, nameBytes);
    offset += 30 + nameBytes.length + pad + data.length;
  }
  const signing = block === null ? Buffer.alloc(0) : Buffer.concat([Buffer.alloc(8, 1), Buffer.from(block), Buffer.alloc(8, 1), Buffer.from(SIGNING_BLOCK_MAGIC, "latin1")]);
  const directory = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x0605_4b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(directory.length, 12);
  end.writeUInt32LE(offset + signing.length, 16);
  return Buffer.concat([...locals, signing, directory, end]);
}

const SIGNED_ENTRIES = [
  { name: "AndroidManifest.xml", data: Buffer.from("manifest"), method: 8, crc: 1, size: 40 },
  { name: "classes.dex", data: Buffer.from("dex-bytes"), method: 8, crc: 2, size: 90 },
  { name: "lib/arm64-v8a/libyw.so", data: Buffer.from("elf-bytes"), crc: 3 },
  { name: "resources.arsc", data: Buffer.from("arsc"), crc: 4 },
];

test("an unsigned APK has no signing block and no v1 signature file (2026-12-12 A7-8, spec/15 §13, §14.2)", () => {
  assert.deepEqual(checkUnsigned(zipSigned(SIGNED_ENTRIES)), []);
  assert.equal(hasSigningBlock(zipSigned(SIGNED_ENTRIES)), false);
  assert.equal(hasSigningBlock(zipSigned(SIGNED_ENTRIES, { block: "sig" })), true);
  assert.deepEqual(checkUnsigned(zipSigned(SIGNED_ENTRIES, { block: "sig" })), ["has an APK Signing Block (already signed)"]);
  for (const name of ["META-INF/MANIFEST.MF", "META-INF/CERT.SF", "META-INF/CERT.RSA", "META-INF/X.DSA", "META-INF/x.ec"]) {
    assert.deepEqual(checkUnsigned(zipSigned([...SIGNED_ENTRIES, { name }])), [`has a v1 signature file: ${name}`]);
  }
  // Other META-INF files (service lists, version files) are not signatures.
  assert.deepEqual(checkUnsigned(zipSigned([...SIGNED_ENTRIES, { name: "META-INF/services/x" }, { name: "META-INF/a/CERT.RSA" }])), []);
  assert.throws(() => checkUnsigned(Buffer.from("not a zip")), /not a zip file/u);
});

test("signing changes only the signing block and the records around the bytes (2026-12-12 A7-8, spec/15 §13)", () => {
  const unsigned = zipSigned(SIGNED_ENTRIES);
  assert.deepEqual(checkSignedSame(unsigned, zipSigned(SIGNED_ENTRIES, { block: "sig", pad: 3 })), []);
  const signed = (entries, options = {}) => zipSigned(entries, { block: "sig", ...options });
  const change = (index, patch) => SIGNED_ENTRIES.map((entry, at) => (at === index ? { ...entry, ...patch } : entry));
  assert.deepEqual(checkSignedSame(unsigned, zipSigned(SIGNED_ENTRIES)), ["output: no APK Signing Block"]);
  assert.deepEqual(checkSignedSame(signed(SIGNED_ENTRIES), signed(SIGNED_ENTRIES)), ["input: has an APK Signing Block (already signed)"]);
  assert.deepEqual(checkSignedSame(unsigned, signed(change(1, { data: Buffer.from("dex-bytez") }))), ["classes.dex: stored bytes changed"]);
  assert.deepEqual(checkSignedSame(unsigned, signed(change(1, { crc: 9 }))), ["classes.dex: crc changed"]);
  assert.deepEqual(checkSignedSame(unsigned, signed(change(0, { method: 0 }))), ["AndroidManifest.xml: method changed"]);
  assert.deepEqual(checkSignedSame(unsigned, signed(change(0, { size: 41 }))), ["AndroidManifest.xml: size changed"]);
  assert.deepEqual(checkSignedSame(unsigned, signed(change(3, { data: Buffer.from("arsc!") }))), [
    "resources.arsc: compressedSize changed", "resources.arsc: size changed", "resources.arsc: stored bytes changed",
  ]);
  assert.deepEqual(checkSignedSame(unsigned, signed([SIGNED_ENTRIES[1], SIGNED_ENTRIES[0], SIGNED_ENTRIES[2], SIGNED_ENTRIES[3]])), [
    "entry 0: AndroidManifest.xml before, classes.dex after", "entry 1: classes.dex before, AndroidManifest.xml after",
  ]);
  assert.deepEqual(checkSignedSame(unsigned, signed([...SIGNED_ENTRIES, { name: "META-INF/CERT.RSA" }])), [
    "output: has a v1 signature file: META-INF/CERT.RSA", "entry count 4 before, 5 after",
  ]);
  assert.deepEqual(checkSignedSame(unsigned, signed(SIGNED_ENTRIES.slice(0, 3))), ["entry count 4 before, 3 after"]);
});

test("the unsigned and signed commands (2026-12-12 A7-8: what build-android.ps1 and sign-android.ps1 run)", () => {
  const dir = mkdtempSync(join(tmpdir(), "yw-sign-check-"));
  try {
    const before = join(dir, "u.apk");
    const after = join(dir, "s.apk");
    const run = (...args) => spawnSync(process.execPath, [join(root, "scripts", "check-android-deps.mjs"), ...args], { encoding: "utf8" });
    writeFileSync(before, zipSigned(SIGNED_ENTRIES));
    writeFileSync(after, zipSigned(SIGNED_ENTRIES, { block: "sig", pad: 2 }));
    const unsigned = run("unsigned", before);
    assert.equal(unsigned.status, 0, unsigned.stderr);
    assert.match(unsigned.stdout, /check-android-deps unsigned: OK/u);
    assert.equal(run("unsigned", after).status, 1);
    const same = run("signed", before, after);
    assert.equal(same.status, 0, same.stderr);
    assert.match(same.stdout, /check-android-deps signed: OK/u);
    writeFileSync(after, zipSigned([...SIGNED_ENTRIES.slice(0, 3), { ...SIGNED_ENTRIES[3], data: Buffer.from("ARSC") }], { block: "sig" }));
    const changed = run("signed", before, after);
    assert.equal(changed.status, 1);
    assert.match(changed.stderr, /resources\.arsc: stored bytes changed/u);
    assert.equal(run("signed", before).status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("only optional Android checks can skip a missing prerequisite", () => {
  const script = readFileSync(join(root, "scripts/build-android.ps1"), "utf8");
  const skip = script.match(/function Skip-Build[^]*?\n\}/u)[0];
  assert.match(skip, /if \(\$Require -or -not \$Check\) \{ Stop-Build/u);
});

const androidSource = (name) => readFileSync(join(root, "android/app/src/main/java/dev/yw/app", name + ".java"), "utf8");

test("Android forwards generic motion and shares Back and edit selection handling", () => {
  const approval = androidSource("ApprovalActivity");
  assert.match(approval, /dispatchGenericMotionEvent[^]*?!= MotionEvent\.ACTION_HOVER_MOVE\s*\|\| \(event\.getFlags\(\) & \(MotionEvent\.FLAG_WINDOW_IS_OBSCURED \| MotionEvent\.FLAG_WINDOW_IS_PARTIALLY_OBSCURED\)\) != 0\) \{\s*touch\(event, true\)/u);
  const main = androidSource("MainActivity");
  assert.match(main, /dispatchKeyEvent[^]*?Screen\.cardWaiting\(\)[^]*?SOURCE_KEYBOARD[^]*?return true;/u);
  assert.match(approval, /onFilterTouchEventForSecurity\(MotionEvent event\) \{\s*touch\(event, false\)/u);
  const browser = androidSource("BrowserActivity");
  assert.ok(browser.includes("back.setOnClickListener(view -> back(false))"));
  assert.ok(browser.includes("back.setEnabled(overlay != null || editing() || (tab != null && tab.canGoBack()))"));
  assert.match(browser, /void back\(boolean system\)[^]*?if \(!system\) \{\s*updateBack\(\);\s*return;\s*\}[^]*?closeTab\(tab\)[^]*?onBackPressed\(\) \{\s*back\(true\);/u);
  for (const change of ["overlay = shade;", "overlay = null;", "editRow.setVisibility(View.VISIBLE);", "address.setVisibility(View.VISIBLE);"]) {
    assert.ok(browser.includes(change + "\n        updateBack();") || browser.includes(change + "\n            updateBack();"));
  }
  const screen = androidSource("ScreenView");
  assert.ok(screen.includes("focused.getSelectionStart()") && screen.includes("focused.getSelectionEnd()"));
  assert.match(screen, /boolean hadFocus = view\.hasFocus\(\);\s*if \(view\.requestFocus\(\) && !hadFocus && view instanceof EditText edit\) \{\s*edit\.setSelection\(edit\.length\(\)\);/u);
});

test("Binder refusals stay off MAIN and HELLO takes a bounded slot", () => {
  const service = androidSource("WalletService");
  assert.equal(service.includes("MAIN.post(() -> RELAY.refused"), false);
  assert.match(service, /if \(!RELAY\.budget\.reserveSmall\(\)\) \{[^{}]*RELAY\.refused\(Relay\.REFUSED_HELLO\);\s*return false;/u);
  assert.ok(service.includes("RELAY.budget.reserveSmall()") && service.indexOf("RELAY.budget.reserveSmall()") < service.indexOf("new Session()"));
});

test("only lock_steps emits the scroll clear that ends pairing and scanner admission", () => {
  const src = join(root, "crates/yw-engine/src");
  const emitters = [];
  for (const path of readdirSync(src, { recursive: true })) {
    if (!path.endsWith(".rs")) continue;
    const code = readFileSync(join(src, path), "utf8").replace(/^\s*\/\/.*$/gmu, "");
    for (const hit of code.matchAll(/\.emit\(\s*Effect::ScrollMemoryClear\b/gu)) {
      emitters.push([path, [...code.slice(0, hit.index).matchAll(/\bfn\s+(\w+)/gu)].at(-1)?.[1]]);
    }
  }
  assert.deepEqual(emitters, [[join("wallet", "mod.rs"), "lock_steps"]]);
  const screen = androidSource("Screen");
  assert.match(screen, /case "q_close_all":[^]*?scanStarting = -1;\s*scanAsked = -1;/u);
  assert.match(screen, /case "q_close":[^]*?if \(scanStarting == closed\) \{\s*scanStarting = -1;/u);
});

test("the wire queues a redraw for every checkbox before dispatch", () => {
  const wire = readFileSync(join(root, "crates/yw-engine/src/wallet/app_wire.rs"), "utf8");
  assert.match(wire, /if matches!\(info\.kind, CtlKind::Check\) \{\s*self\.refresh\(\);\s*\}\s*self\.on_cmd\(Cmd::Press/u);
});

test("owned URL fields and both WinHTTP URL arguments use wiped storage", () => {
  const http = readFileSync(join(root, "crates/yw-platform/src/http.rs"), "utf8");
  assert.match(http, /impl Drop for Parts[^]*?\[&mut self\.text, &mut self\.host, &mut self\.path\][^]*?bytes\.fill\(0\)/u);
  const ws = readFileSync(join(root, "crates/yw-win/src/ws.rs"), "utf8");
  assert.ok(ws.includes("url_wide(connect_host(url.host()))?") && ws.includes("url_wide(url.path())?"));
});
