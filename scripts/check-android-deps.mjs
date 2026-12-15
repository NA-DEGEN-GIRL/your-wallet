#!/usr/bin/env node
// scripts/check-android-deps.mjs — Android 빌드 결과 검사([15] §4.2, §5.1, §12, §13; 2026-11-24 A2-3).
// scripts/build-android.ps1이 부른다(게이트 android 단계, 종료 33).
//   node scripts/check-android-deps.mjs runtime <gradle dependencies 출력> <android/runtime-deps.txt>
//     Gradle이 해석한 releaseRuntimeClasspath(R8 축소 전 그래프)가 목록과 한 줄씩 같아야 한다. 목록 밖 아티팩트, 버전 차이,
//     빠진 항목, 해석 못 한 항목은 실패다(§4.2: 목록을 바꾸는 것은 의존성 추가와 같다).
//   node scripts/check-android-deps.mjs apk <정렬한 APK> <abi[,abi]>
//     lib/<abi>/libyw.so가 정확히 그 ABI들에 하나씩, 압축 없이(stored) 데이터 오프셋이 16 384의 배수(§13 5); 다른 .so 없음;
//     META-INF/version-control-info.textproto(빌드 PC 저장소의 판, §4.3) 없음; Kotlin 런타임의 흔적(kotlin/, *.kotlin_module) 없음;
//     (2026-11-28 A5-1) 어느 classes*.dex에도 시험용 적대 앱(android/testapps, 패키지 dev.yw.lab)의 클래스 이름이 없음.
//     (2026-12-05 A4-5, [15] §7.2·§13) 페이지 브리지 자산 assets/yw-bridge.js가 정확히 하나이고 지금의 extension/src와
//     android/bridge/bridge.js로 새로 만든 것(scripts/android-bridge.mjs)과 바이트까지 같음; assets/에는 그것 하나뿐, assets/ 밖에도
//     다른 스크립트·페이지(SCRIPT_FILE: .js .mjs .cjs .jsx .ts .tsx .mts .cts .wasm .html .htm .xhtml .svg) 없음(2026-12-05 A4-5 검토).
//   node scripts/check-android-deps.mjs dex <정렬한 APK> <release|debug>  (2026-12-05 A4-2, [15] §4.2, §18 47·54·99 (5))
//     dex를 직접 읽는다(문자열·형·클래스 표; Windows의 dexdump는 APK 안의 dex를 열지 못했다). classes*.dex 밖의 dex, 읽지
//     못하는 dex(모르는 판 포함)는 실패; 어느 변형이든 Lkotlin/ 클래스를 정의하면 실패; release는 Lkotlin/을 담은 문자열
//     (형 — 곧 코드·주석·Signature의 참조)과 "kotlin."으로 시작하는 문자열(리플렉션 이름)이 하나라도 있으면 실패.
//   node scripts/check-android-deps.mjs manifest <aapt2 dump xmltree 출력> <release|debug>
//     권한 요청이 정확히 PERMISSIONS(2026-11-26 A3-2: INTERNET 하나; 전에는 하나도 없었다, §12, §18 42 N16; 2026-11-28 A5-1:
//     HIDE_OVERLAY_WINDOWS를 더해 둘, §8.2; 2026-12-04 A5-4: USE_BIOMETRIC, §6.1; 2026-12-04 A5-6: DETECT_SCREEN_CAPTURE·
//     DETECT_SCREEN_RECORDING, §9.1; 2026-12-08 A6-3: NFC, §10; 2026-12-11 A7-2: FOREGROUND_SERVICE, §12.1; 2026-12-11 A7-3: CAMERA, §12.2 ④)이고 각각 한 번; <queries>는 접근성 서비스 동작 하나의 intent만(2026-11-28 A5-1, §8.3:
//     띠에 앱 이름을 쓰려고; package·provider·다른 동작은 실패) — QUERY_ALL_PACKAGES는 권한 목록이 막는다;
//     networkSecurityConfig가 있다; 백업·기기 이전 끔(§5.1); 모든 구성 요소는 exported="false"이고 런처 Activity 하나만
//     true(§13); release는 debuggable이 아니다. 창 Activity(비밀·승인, 2026-11-28 A3-10, §8.4·§9.1)는 하나씩 있고
//     최근 앱에서 빠지며 앱과 다른 작업 친화성을 가진다. (2026-12-05 A4-2) appComponentFactory는 없거나 androidx.core의
//     CoreComponentFactory뿐이다. (2026-12-11 A7-2, §12.1) foregroundServiceType은 WcSendService에만 있고 정확히
//     shortService(0x800)다 — 다른 유형(위치·카메라·데이터 동기화 등)이나 다른 구성 요소의 전경 서비스는 실패.
//     (2026-12-11 A7-3, §12.2 ②, §18 68) 내보낸 구성 요소가 하나 더 있다: LinkActivity — enabled="false"로 배포하고,
//     최근 앱에서 빠지며, 작업 친화성이 없고(""), noHistory이며, 필터는 정확히 하나(VIEW, DEFAULT·BROWSABLE, data는
//     scheme "wc" 하나뿐 — 호스트·경로·MIME 없음)다. 다른 필터·속성·켜진 채 배포는 실패.
//   node scripts/check-android-deps.mjs nscfiles <aapt2 dump resources 출력> <매니페스트 xmltree>  (2026-11-26 A3-2)
//     매니페스트의 networkSecurityConfig가 가리키는 xml/network_security_config의 파일 하나를 찍는다 — release는
//     리소스 경로를 줄이므로(res/8G.xml 꼴) 이름이 아니라 리소스 표로 찾는다. raw 리소스 형식이 있으면 실패.
//     (2026-12-13 A7-9, [15] §18 129: 파일은 하나다 — minSdk 36이라 v36의 규칙(인증서 투명성)이 모든 기기의 것이다.
//     전에는 둘(기본, v36)이었다.)
//   node scripts/check-android-deps.mjs nsc <xmltree>  (2026-11-26 A3-2, §12, §18 56)
//     평문 금지·시스템 CA만인 base-config와 정확히 localhost·127.0.0.1의 평문 예외 하나; debug-overrides·핀·시스템이 아닌
//     신뢰 앵커(사용자·시험 CA)는 없다; 인증서 투명성을 켠다(2026-12-13 전에는 v36 파일만). apk 검사는 raw 리소스 폴더·인증서·
//     키 파일이 없음을 본다.
//   node scripts/check-android-deps.mjs unsigned <APK>  (2026-12-12 A7-8, [15] §13·§14.2)
//     서명 전이어야 한다: APK Signing Block이 없고 META-INF의 v1 서명 파일(MANIFEST.MF, *.SF·*.RSA·*.DSA·*.EC)이 없다.
//   node scripts/check-android-deps.mjs signed <서명 전 APK> <서명한 APK>  (2026-12-12 A7-8, [15] §13 '돈 파일과 넘기는 파일')
//     입력은 서명 전, 출력은 APK Signing Block이 있고 v1 서명 파일이 없으며, zip 항목이 같은 순서로 이름·압축 방식·CRC·크기·
//     저장된 바이트까지 같다 — 둘은 서명 블록과 바이트 둘레의 zip 기록(정렬 덧붙임, 오프셋)만 다르다. build-android.ps1의
//     -SignKey(시험 키)와 sign-android.ps1(주인의 키)이 서명 뒤에 부르고, 다르면 결과를 지우고 멈춘다.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { inflateRawSync } from "node:zlib";
import { ASSET_ENTRY, SCRIPT_FILE, assembleBridge } from "./android-bridge.mjs";

/** The coordinates `group:name:version` of the expected-list file (comments and blank lines skipped). */
export function readExpected(text) {
  return text
    .split(/\r?\n/u)
    .map((line) => line.trim())
    .filter((line) => line !== "" && !line.startsWith("#"));
}

/**
 * The resolved coordinates of the `releaseRuntimeClasspath` section of a `gradle dependencies` report, or problems.
 * A requested version replaced by conflict resolution (`a:b:1 -> 2`) counts as the resolved one; constraints `(c)`
 * are not artifacts; `(n)` (not resolved) and `FAILED` are problems.
 */
export function resolvedRuntime(report) {
  const lines = report.split(/\r?\n/u);
  const start = lines.findIndex((line) => /^releaseRuntimeClasspath\b/u.test(line));
  if (start === -1) return { coordinates: [], problems: ["no releaseRuntimeClasspath section in the report"] };
  const coordinates = new Set();
  const problems = [];
  for (const line of lines.slice(start + 1)) {
    if (line.trim() === "") break;
    if (line.trim() === "No dependencies") continue;
    const match = /^[|\s]*[+\\]--- (.+)$/u.exec(line);
    if (match === null) {
      problems.push(`unexpected report line: ${line.trim()}`);
      continue;
    }
    let entry = match[1].trim();
    if (/\(c\)$/u.test(entry)) continue;
    if (/\((n|FAILED)\)$|\bFAILED$/u.test(entry)) {
      problems.push(`not resolved: ${entry}`);
      continue;
    }
    entry = entry.replace(/ \(\*\)$/u, "");
    const parts = /^([^:\s]+):([^:\s]+)(?::([^\s]+))?(?: -> ([^\s]+))?$/u.exec(entry);
    if (parts === null) {
      problems.push(`unreadable coordinate: ${entry}`);
      continue;
    }
    const version = parts[4] ?? parts[3];
    if (version === undefined) {
      problems.push(`no version: ${entry}`);
      continue;
    }
    coordinates.add(`${parts[1]}:${parts[2]}:${version}`);
  }
  return { coordinates: [...coordinates].sort(), problems };
}

export function checkRuntime(report, expectedText) {
  const { coordinates, problems } = resolvedRuntime(report);
  const expected = readExpected(expectedText);
  const resolved = new Set(coordinates);
  const listed = new Set(expected);
  for (const coordinate of coordinates) {
    if (!listed.has(coordinate)) problems.push(`not in runtime-deps.txt: ${coordinate}`);
  }
  for (const coordinate of expected) {
    if (!resolved.has(coordinate)) problems.push(`in runtime-deps.txt but not resolved: ${coordinate}`);
  }
  if (new Set(expected).size !== expected.length) problems.push("runtime-deps.txt lists a coordinate twice");
  return problems;
}

/** The central-directory entries of a zip: { name, method, dataOffset }. */
export function zipEntries(bytes) {
  const buffer = Buffer.from(bytes);
  let end = -1;
  for (let at = buffer.length - 22; at >= Math.max(0, buffer.length - 65_557); at -= 1) {
    if (buffer.readUInt32LE(at) === 0x0605_4b50) {
      end = at;
      break;
    }
  }
  if (end === -1) throw new Error("not a zip file (no end of central directory)");
  const count = buffer.readUInt16LE(end + 10);
  let at = buffer.readUInt32LE(end + 16);
  const entries = [];
  for (let index = 0; index < count; index += 1) {
    if (buffer.readUInt32LE(at) !== 0x0201_4b50) throw new Error("broken central directory");
    const method = buffer.readUInt16LE(at + 10);
    const nameLength = buffer.readUInt16LE(at + 28);
    const extraLength = buffer.readUInt16LE(at + 30);
    const commentLength = buffer.readUInt16LE(at + 32);
    const local = buffer.readUInt32LE(at + 42);
    const name = buffer.toString("utf8", at + 46, at + 46 + nameLength);
    if (buffer.readUInt32LE(local) !== 0x0403_4b50) throw new Error(`broken local header: ${name}`);
    const dataOffset = local + 30 + buffer.readUInt16LE(local + 26) + buffer.readUInt16LE(local + 28);
    const compressedSize = buffer.readUInt32LE(at + 20);
    // 2026-12-12 A7-8: the CRC and the uncompressed size too, for the signing comparison (checkSignedSame).
    const crc = buffer.readUInt32LE(at + 16);
    const size = buffer.readUInt32LE(at + 24);
    if (dataOffset + compressedSize > buffer.length) throw new Error(`entry past the end: ${name}`);
    entries.push({ name, method, dataOffset, compressedSize, crc, size });
    at += 46 + nameLength + extraLength + commentLength;
  }
  return entries;
}

/**
 * The package of the hostile test apps (2026-11-28 A5-1, spec/15 §8.2, §8.3, android/testapps): never in the wallet APK,
 * so no dex of it may name a class of theirs.
 */
export const TEST_APP_CLASS = "Ldev/yw/lab/";

/** The bytes of one zip entry (stored or deflated). */
function entryBytes(buffer, entry) {
  const data = buffer.subarray(entry.dataOffset, entry.dataOffset + entry.compressedSize);
  if (entry.method === 0) return data;
  if (entry.method === 8) return inflateRawSync(data);
  throw new Error(`${entry.name}: unknown compression method ${entry.method}`);
}

/** The magic at the end of an APK Signing Block, right before the central directory (v2/v3 signatures). */
export const SIGNING_BLOCK_MAGIC = "APK Sig Block 42";

/** A v1 (JAR) signature file: the manifest or a signature or signature block file under META-INF/. */
export const V1_SIGNATURE_FILE = /^META-INF\/(?:MANIFEST\.MF|[^/]+\.(?:SF|RSA|DSA|EC))$/iu;

/** Whether the zip holds an APK Signing Block (the 16 bytes before the central directory are its magic). */
export function hasSigningBlock(bytes) {
  const buffer = Buffer.from(bytes);
  let end = -1;
  for (let at = buffer.length - 22; at >= Math.max(0, buffer.length - 65_557); at -= 1) {
    if (buffer.readUInt32LE(at) === 0x0605_4b50) {
      end = at;
      break;
    }
  }
  if (end === -1) throw new Error("not a zip file (no end of central directory)");
  const directory = buffer.readUInt32LE(end + 16);
  return directory >= 16 && buffer.toString("latin1", directory - 16, directory) === SIGNING_BLOCK_MAGIC;
}

/**
 * Problems of an APK that must be unsigned (2026-12-12 A7-8, spec/15 §13, §14.2): no APK Signing Block and no v1
 * signature file — what build-android.ps1 aligns and records, and what sign-android.ps1 accepts.
 */
export function checkUnsigned(bytes) {
  const problems = [];
  if (hasSigningBlock(bytes)) problems.push("has an APK Signing Block (already signed)");
  for (const { name } of zipEntries(bytes)) {
    if (V1_SIGNATURE_FILE.test(name)) problems.push(`has a v1 signature file: ${name}`);
  }
  return problems;
}

/**
 * Problems of a signed APK against the unsigned one it was made from (2026-12-12 A7-8, spec/15 §13 "돈 파일과 넘기는
 * 파일은 서명이 다르다", §14.2): the input is unsigned; the output has an APK Signing Block, no v1 signature file, and
 * the same entries in the same order with the same name, compression method, CRC, sizes and stored bytes — so the two
 * files differ only in the signing block and the zip records around the bytes (alignment padding, offsets).
 */
export function checkSignedSame(unsignedBytes, signedBytes) {
  const problems = checkUnsigned(unsignedBytes).map((problem) => `input: ${problem}`);
  if (!hasSigningBlock(signedBytes)) problems.push("output: no APK Signing Block");
  const before = zipEntries(unsignedBytes);
  const after = zipEntries(signedBytes);
  for (const { name } of after) {
    if (V1_SIGNATURE_FILE.test(name)) problems.push(`output: has a v1 signature file: ${name}`);
  }
  if (before.length !== after.length) problems.push(`entry count ${before.length} before, ${after.length} after`);
  const unsigned = Buffer.from(unsignedBytes);
  const signed = Buffer.from(signedBytes);
  for (let index = 0; index < Math.min(before.length, after.length); index += 1) {
    const a = before[index];
    const b = after[index];
    if (a.name !== b.name) {
      problems.push(`entry ${index}: ${a.name} before, ${b.name} after`);
      continue;
    }
    for (const field of ["method", "crc", "compressedSize", "size"]) {
      if (a[field] !== b[field]) problems.push(`${a.name}: ${field} changed`);
    }
    const bytesBefore = unsigned.subarray(a.dataOffset, a.dataOffset + a.compressedSize);
    const bytesAfter = signed.subarray(b.dataOffset, b.dataOffset + b.compressedSize);
    if (!bytesBefore.equals(bytesAfter)) problems.push(`${a.name}: stored bytes changed`);
  }
  return problems;
}

/**
 * Problems of an aligned APK. `bridge` is the page bridge asset made now from the sources (scripts/android-bridge.mjs,
 * by default a fresh assembly, so no caller can skip the comparison; 2026-12-05 A4-5 review — before, it was optional
 * and only the CLI passed it): the APK must hold exactly that asset, assets/ nothing else, and no other script or page
 * file anywhere (2026-12-05 A4-5, spec/15 §7.2, §13).
 */
export function checkApk(bytes, abis, bridge = assembleBridge().bytes) {
  const problems = [];
  const entries = zipEntries(bytes);
  const buffer = Buffer.from(bytes);
  for (const { name } of entries) {
    if (name.startsWith("assets/") && name !== ASSET_ENTRY) problems.push(`unexpected asset: ${name}`);
    else if (SCRIPT_FILE.test(name) && name !== ASSET_ENTRY) problems.push(`unexpected script or page file: ${name}`);
  }
  const assets = entries.filter(({ name }) => name === ASSET_ENTRY);
  if (assets.length !== 1) {
    problems.push(`${ASSET_ENTRY} is present ${assets.length} times (exactly once expected)`);
  } else if (Buffer.compare(entryBytes(buffer, assets[0]), Buffer.from(bridge)) !== 0) {
    problems.push(`${ASSET_ENTRY} differs from scripts/android-bridge.mjs's assembly of the current sources (a stale or edited copy)`);
  }
  for (const entry of entries.filter(({ name }) => /^classes\d*\.dex$/u.test(name))) {
    if (entryBytes(buffer, entry).includes(Buffer.from(TEST_APP_CLASS, "ascii"))) {
      problems.push(`${entry.name} names a class of the hostile test apps (${TEST_APP_CLASS})`);
    }
  }
  const expected = new Set(abis.map((abi) => `lib/${abi}/libyw.so`));
  const libraries = entries.filter(({ name }) => name.endsWith(".so"));
  for (const { name, method, dataOffset } of libraries) {
    if (!expected.has(name)) problems.push(`unexpected native library: ${name}`);
    if (method !== 0) problems.push(`${name} is compressed (method ${method})`);
    if (dataOffset % 16_384 !== 0) problems.push(`${name} data offset ${dataOffset} is not 16 KB aligned`);
  }
  for (const name of expected) {
    if (!libraries.some((entry) => entry.name === name)) problems.push(`missing ${name}`);
  }
  // 2026-11-26 A3-2 (spec/15 §12, §18 56): no file a test CA could be in (a raw resource directory, a certificate or key
  // store anywhere; release builds shorten resource paths, so the resource table is checked too: configFiles).
  for (const { name } of entries) {
    if (/^res\/raw[^/]*\//u.test(name)) problems.push(`raw resource: ${name}`);
    if (/\.(pem|crt|cer|der|p7b|p12|pfx|bks|jks|keystore)$/iu.test(name)) problems.push(`certificate or key file: ${name}`);
    if (name === "META-INF/version-control-info.textproto") problems.push(`${name} present`);
    if (name.startsWith("kotlin/") || name.endsWith(".kotlin_module") || name.endsWith(".kotlin_builtins")) {
      problems.push(`Kotlin runtime entry: ${name}`);
    }
  }
  return problems;
}

/**
 * The Kotlin runtime's type descriptor prefix (2026-12-05 A4-2, spec/15 §4.2, §18 47 (나)·54·99 (5)): org.jetbrains.kotlin
 * is excluded from every runtime classpath, so no dex may define such a class, and the release dex may not name one at all
 * (no code reference and, since A4-2's R8 rule, no annotation reference either).
 */
export const KOTLIN_TYPE = "Lkotlin/";
/**
 * The dex versions the reader knows (2026-12-05 A4-2): 040 and later are refused (041 and later are containers of
 * several dexes; 040 is not read either, fail closed). (2026-12-05 A4-2 review: the comment said only 041 and later.)
 */
const DEX_VERSIONS = new Set(["035", "037", "038", "039"]);

function uleb128(buffer, at) {
  let value = 0;
  let shift = 0;
  for (let index = 0; index < 5; index += 1) {
    const byte = buffer[at + index];
    if (byte === undefined) throw new Error("string data past the end");
    value += (byte & 0x7f) * 2 ** shift;
    if ((byte & 0x80) === 0) return { value, next: at + index + 1 };
    shift += 7;
  }
  throw new Error("uleb128 longer than 5 bytes");
}

/**
 * The string, type and class tables of one dex file (2026-12-05 A4-2): `{ strings, types, defined }` — every string of
 * string_ids, every type descriptor of type_ids and the descriptor of every class_def. Throws on a malformed or unknown
 * dex (the caller counts that as a failure: fail closed).
 */
export function dexTables(bytes) {
  const buffer = Buffer.from(bytes);
  if (buffer.length < 0x70 || buffer.toString("latin1", 0, 4) !== "dex\n" || buffer[7] !== 0) throw new Error("not a dex file");
  const version = buffer.toString("latin1", 4, 7);
  if (!DEX_VERSIONS.has(version)) throw new Error(`dex version ${version} is not read`);
  const table = (sizeAt, entry) => {
    const size = buffer.readUInt32LE(sizeAt);
    const offset = buffer.readUInt32LE(sizeAt + 4);
    if (size > 0 && (offset < 0x70 || offset + size * entry > buffer.length)) throw new Error("a table past the end");
    return { size, offset };
  };
  const stringIds = table(0x38, 4);
  const typeIds = table(0x40, 4);
  const classDefs = table(0x60, 32);
  const strings = [];
  for (let index = 0; index < stringIds.size; index += 1) {
    const dataAt = buffer.readUInt32LE(stringIds.offset + index * 4);
    if (dataAt >= buffer.length) throw new Error("a string past the end");
    const { next } = uleb128(buffer, dataAt);
    const end = buffer.indexOf(0, next);
    if (end === -1) throw new Error("an unterminated string");
    strings.push(buffer.toString("utf8", next, end));
  }
  const types = [];
  for (let index = 0; index < typeIds.size; index += 1) {
    const descriptor = strings[buffer.readUInt32LE(typeIds.offset + index * 4)];
    if (descriptor === undefined) throw new Error("a type names no string");
    types.push(descriptor);
  }
  const defined = [];
  for (let index = 0; index < classDefs.size; index += 1) {
    const descriptor = types[buffer.readUInt32LE(classDefs.offset + index * 32)];
    if (descriptor === undefined) throw new Error("a class names no type");
    defined.push(descriptor);
  }
  return { strings, types, defined };
}

/**
 * The dex check of one aligned APK (2026-12-05 A4-2, spec/15 §4.2, §18 47 (나)·54·99 (5)): code is only in
 * classes*.dex (any other .dex fails); every dex is read (an unreadable one fails); no dex defines a Kotlin class
 * (debug and release); the release dexes hold no string with `Lkotlin/` at all — no type, so no code reference, no
 * annotation, no Signature — and no Kotlin class name for reflection (`kotlin.` at a string's start). Returns
 * `{ problems, dexes, classes }`.
 */
export function checkDex(bytes, variant) {
  const problems = [];
  const buffer = Buffer.from(bytes);
  let dexes = 0;
  let classes = 0;
  for (const entry of zipEntries(buffer)) {
    if (!entry.name.endsWith(".dex")) continue;
    if (!/^classes\d*\.dex$/u.test(entry.name)) {
      problems.push(`dex outside classes*.dex: ${entry.name}`);
      continue;
    }
    let tables;
    try {
      tables = dexTables(entryBytes(buffer, entry));
    } catch (error) {
      problems.push(`${entry.name}: ${error.message}`);
      continue;
    }
    dexes += 1;
    classes += tables.defined.length;
    for (const descriptor of tables.defined) {
      if (descriptor.startsWith(KOTLIN_TYPE)) problems.push(`${entry.name} defines ${descriptor}`);
    }
    if (variant !== "release") continue;
    for (const text of tables.strings) {
      if (text.includes(KOTLIN_TYPE)) problems.push(`${entry.name} names ${text}`);
      else if (text.startsWith("kotlin.")) problems.push(`${entry.name} holds the Kotlin class name ${text}`);
    }
  }
  if (dexes === 0) problems.push("no classes.dex read");
  return { problems, dexes, classes };
}

/** The element tree of an `aapt2 dump xmltree` text: { name, attributes: Map, children, line }. */
export function manifestTree(text) {
  const root = { name: "#root", attributes: new Map(), children: [], indent: -1 };
  const stack = [root];
  for (const raw of text.split(/\r?\n/u)) {
    const match = /^(\s*)([NEAT]): (.*)$/u.exec(raw);
    if (match === null) continue;
    const indent = match[1].length;
    if (match[2] === "N") continue;
    if (match[2] === "T") {
      // 2026-11-26 A3-2: an element's text (a network security config's domain), 'quoted'.
      while (stack.length > 1 && stack.at(-1).indent >= indent) stack.pop();
      stack.at(-1).text = match[3].replace(/^'(.*)'$/u, "$1");
      continue;
    }
    if (match[2] === "E") {
      const element = { name: match[3].replace(/ \(line=\d+\)$/u, ""), attributes: new Map(), children: [], indent };
      while (stack.length > 1 && stack.at(-1).indent >= indent) stack.pop();
      stack.at(-1).children.push(element);
      stack.push(element);
    } else {
      const attribute = /^(?:[^:]*:[^:]*:)?(?:http:\/\/schemas\.android\.com\/apk\/res\/android:)?([\w-]+)(?:\(0x[0-9a-f]+\))?=(.*)$/u.exec(match[3]);
      if (attribute === null) continue;
      let value = attribute[2].replace(/ \(Raw: .*\)$/u, "");
      if (value.startsWith("\"") && value.endsWith("\"")) value = value.slice(1, -1);
      while (stack.length > 1 && stack.at(-1).indent >= indent) stack.pop();
      stack.at(-1).attributes.set(attribute[1], value);
    }
  }
  return root;
}

function walk(element, visit) {
  visit(element);
  for (const child of element.children) walk(child, visit);
}

const COMPONENTS = new Set(["activity", "activity-alias", "service", "receiver", "provider"]);
const PERMISSION_ELEMENTS = new Set(["uses-permission", "uses-permission-sdk-23", "permission", "permission-group", "permission-tree"]);
/**
 * The exact permissions the app requests, each once with uses-permission (2026-11-26 A3-2: INTERNET, the first; before,
 * none). Each later step that needs one adds it here in its own commit (A5-1 HIDE_OVERLAY_WINDOWS — added 2026-11-28 —,
 * A5-4 USE_BIOMETRIC — added 2026-12-04 —, A5-6 DETECT_SCREEN_CAPTURE and DETECT_SCREEN_RECORDING — added 2026-12-04, the
 * normal permissions of the screenshot (API 34) and recording (API 35) callbacks, spec/15 §9.1 —, A6-3 NFC — added
 * 2026-12-08, the YubiKey's reader mode, spec/15 §10 —, A7-2 FOREGROUND_SERVICE — added 2026-12-11, the short foreground
 * service of a WalletConnect answer, spec/15 §12.1 —, A7-3 CAMERA — added 2026-12-11, asked at run time only by the
 * QR scanner, spec/15 §12.2 ④; spec/15 §12, §18 56).
 */
export const PERMISSIONS = ["android.permission.INTERNET", "android.permission.HIDE_OVERLAY_WINDOWS", "android.permission.USE_BIOMETRIC", "android.permission.DETECT_SCREEN_CAPTURE", "android.permission.DETECT_SCREEN_RECORDING", "android.permission.NFC", "android.permission.FOREGROUND_SERVICE", "android.permission.CAMERA"];
/**
 * The exact hardware features the manifest names (2026-12-08 A6-3, spec/15 §10): NFC and the USB host, each once and
 * never required (a phone without them installs the wallet; it then says it cannot reach the YubiKey). No other
 * uses-feature element. 2026-12-11 A7-3: and any camera (the QR scanner; without one the wallet says so and pastes).
 */
export const FEATURES = ["android.hardware.nfc", "android.hardware.usb.host", "android.hardware.camera.any"];
/** The one intent action a <queries> element may name (2026-11-28 A5-1, spec/15 §8.3: the accessibility services' labels). */
export const QUERIES_ACTIONS = ["android.accessibilityservice.AccessibilityService"];
/**
 * The window Activities (2026-11-28 A3-10, spec/15 §8.4, §9.1): each is in the manifest once, not exported (above),
 * excluded from the recent apps and with a task affinity of its own (never the app's), so no other app's task can take
 * it in and it leaves no task of its own in the recent apps.
 */
export const WINDOW_ACTIVITIES = ["dev.yw.app.SecretActivity", "dev.yw.app.ApprovalActivity", "dev.yw.app.QrScanActivity"];
/**
 * The exact component list (2026-12-05 A4-6, spec/15 §7.4): each one once, in this process (null: the main process, no
 * android:process attribute), and no other component — none may come with a library. The in-app browser BrowserActivity
 * runs in ":browser" (no libyw.so there); the relay service WalletService stays in the main process. Only the launcher
 * has an intent filter (a service with one could be reached by an implicit intent's resolution).
 */
export const COMPONENT_LIST = [
  ["activity", "dev.yw.app.MainActivity", null],
  ["activity", "dev.yw.app.LinkActivity", null],
  ["activity", "dev.yw.app.SecretActivity", null],
  ["activity", "dev.yw.app.ApprovalActivity", null],
  ["activity", "dev.yw.app.QrScanActivity", null],
  ["activity", "dev.yw.app.BrowserActivity", ":browser"],
  ["service", "dev.yw.app.WalletService", null],
  ["service", "dev.yw.app.WcSendService", null],
];
/**
 * The one foreground service and its one type (2026-12-11 A7-2, spec/15 §12.1): WcSendService, `shortService` (0x800;
 * API 34+, no type permission). No other component declares a foreground service type, and this one no other type.
 */
export const FOREGROUND_SERVICES = new Map([["dev.yw.app.WcSendService", 0x800]]);

/**
 * The other-app `wc:` link Activity (2026-12-11 A7-3, spec/15 §12.2 ②, §18 68): the one exported component besides the
 * launcher. It ships off (`enabled="false"`; only the app's own switch turns it on), is excluded from the recent apps,
 * has no task affinity (`""`) and no history, and has exactly one intent filter — the VIEW action, the DEFAULT and
 * BROWSABLE categories, and one data element naming only the scheme `wc`.
 */
export const LINK_ACTIVITY = "dev.yw.app.LinkActivity";

/** The problems of the link Activity's attributes and its one intent filter (empty: as {@link LINK_ACTIVITY} says). */
function linkActivityProblems(element) {
  const problems = [];
  const expect = { exported: "true", enabled: "false", excludeFromRecents: "true", noHistory: "true", taskAffinity: "" };
  for (const [key, value] of Object.entries(expect)) {
    if (element.attributes.get(key) !== value) problems.push(`${LINK_ACTIVITY} ${key} is not "${value}"`);
  }
  const filters = element.children.filter((child) => child.name === "intent-filter");
  const others = element.children.filter((child) => child.name !== "intent-filter");
  if (others.length !== 0 || filters.length !== 1) {
    problems.push(`${LINK_ACTIVITY} has ${filters.length} intent filters and ${others.length} other children, expected one filter`);
    return problems;
  }
  const names = (kind) => filters[0].children.filter((child) => child.name === kind).map((child) => child.attributes.get("name"));
  const actions = names("action");
  const categories = names("category").sort();
  const data = filters[0].children.filter((child) => child.name === "data");
  const rest = filters[0].children.filter((child) => !["action", "category", "data"].includes(child.name));
  if (actions.length !== 1 || actions[0] !== "android.intent.action.VIEW") problems.push(`${LINK_ACTIVITY} filter actions ${actions}`);
  if (categories.join(",") !== "android.intent.category.BROWSABLE,android.intent.category.DEFAULT") {
    problems.push(`${LINK_ACTIVITY} filter categories ${categories}`);
  }
  if (data.length !== 1 || data[0].attributes.size !== 1 || data[0].attributes.get("scheme") !== "wc" || data[0].children.length !== 0) {
    problems.push(`${LINK_ACTIVITY} filter data is not only the scheme wc`);
  }
  if (rest.length !== 0 || filters[0].attributes.size !== 0) problems.push(`${LINK_ACTIVITY} filter has other parts`);
  return problems;
}

/** A flags attribute as `aapt2 dump xmltree` prints it (`(type 0x11)0x800`, `0x800`, `2048`), or NaN. */
function flagsValue(text) {
  const match = /(0x[0-9a-f]+|\d+)$/u.exec(text);
  return match === null ? Number.NaN : Number(match[1]);
}
/** The one component factory a library may merge in (2026-12-05 A4-2: androidx.core 1.1.0's, spec/15 §4.2). */
export const APP_COMPONENT_FACTORY = "androidx.core.app.CoreComponentFactory";

function isLauncher(element) {
  let main = false;
  let launcher = false;
  for (const filter of element.children.filter((child) => child.name === "intent-filter")) {
    for (const child of filter.children) {
      if (child.name === "action" && child.attributes.get("name") === "android.intent.action.MAIN") main = true;
      if (child.name === "category" && child.attributes.get("name") === "android.intent.category.LAUNCHER") launcher = true;
    }
  }
  return main && launcher;
}

/**
 * The versionCode rule (2026-12-13 A7-9, spec/15 §14.2): `YYYYMMDDnn` — the build day (a real calendar date from
 * 2026-12-13 on, the first release) and the build of that day, 01–99. Every update needs a greater code (Android refuses a
 * lower one), and the day first makes that hold for builds made in order. `null` when it holds, else the problem.
 * 2026-12-13 A7-9 review (spec/15 §14.2, §18 129 (2)): the day may not be later than `now`'s UTC day plus one (time
 * zones), and the code may not pass 2100000000 (Play's ceiling, below Android's int): a mistyped future day, once
 * installed, makes every correctly dated update a downgrade, and the only way out deletes the wallet files. Before, any
 * real day from 2026-12-13 on passed.
 */
export function versionCodeProblem(text, now = new Date()) {
  const match = /^(\d{4})(\d{2})(\d{2})(\d{2})$/u.exec(text ?? "");
  if (match === null) return `versionCode ${text} is not YYYYMMDDnn`;
  const [year, month, day, build] = match.slice(1).map(Number);
  const date = new Date(Date.UTC(year, month - 1, day));
  const real = date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day;
  if (!real) return `versionCode ${text} does not start with a real date`;
  if (build < 1) return `versionCode ${text} has build 00 (the first of a day is 01)`;
  if (Number(text) < 2026121301) return `versionCode ${text} is before the first release's 2026121301`;
  if (Number(text) > 2100000000) return `versionCode ${text} is above 2100000000`;
  const tomorrow = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1);
  if (date.getTime() > tomorrow) return `versionCode ${text} is dated after the build day`;
  return null;
}

export function checkManifest(text, variant) {
  const problems = [];
  const root = manifestTree(text);
  const manifest = root.children.find((child) => child.name === "manifest");
  if (manifest === undefined) return ["no manifest element"];
  if (manifest.attributes.get("package") !== "dev.yw.app") problems.push("package is not dev.yw.app");
  // 2026-12-13 A7-9 (spec/15 §1, §18 92): minSdk = targetSdk = 36 (the pinned SDK has no platform 37; the shell refuses
  // below API 37 at start). Before, minSdk 29. And the versionCode rule YYYYMMDDnn (§14.2).
  const sdk = manifest.children.find((child) => child.name === "uses-sdk");
  if (sdk?.attributes.get("minSdkVersion") !== "36") problems.push("minSdkVersion is not 36");
  if (sdk?.attributes.get("targetSdkVersion") !== "36") problems.push("targetSdkVersion is not 36");
  const versionProblem = versionCodeProblem(manifest.attributes.get("versionCode"));
  if (versionProblem !== null) problems.push(versionProblem);
  const application = manifest.children.find((child) => child.name === "application");
  if (application === undefined) return [...problems, "no application element"];
  const expected = {
    name: "dev.yw.app.App",
    allowBackup: "false",
    fullBackupContent: "false",
    hasFragileUserData: "false",
    usesCleartextTraffic: "false",
    allowAudioPlaybackCapture: "false",
    extractNativeLibs: "false",
  };
  for (const [key, value] of Object.entries(expected)) {
    if (application.attributes.get(key) !== value) problems.push(`application ${key} is not ${value}`);
  }
  if (!application.attributes.has("dataExtractionRules")) problems.push("application has no dataExtractionRules");
  if (!application.attributes.has("networkSecurityConfig")) problems.push("application has no networkSecurityConfig");
  if (application.attributes.has("testOnly")) problems.push("application is testOnly");
  // 2026-12-05 A4-2 (spec/15 §4.2): androidx.core 1.1.0's manifest merges this factory in (it instantiates every component
  // as the platform's does, unwrapping only its own CompatWrapped); no other factory may come with a library.
  const factory = application.attributes.get("appComponentFactory");
  if (factory !== undefined && factory !== APP_COMPONENT_FACTORY) problems.push(`application appComponentFactory is ${factory}`);
  const debuggable = application.attributes.get("debuggable");
  if (variant === "release" && debuggable !== undefined && debuggable !== "false") problems.push("release build is debuggable");
  let exported = 0;
  const components = [];
  if (application.attributes.has("process")) problems.push("application sets a process");
  const requested = [];
  const windows = [];
  const queries = manifest.children.filter((child) => child.name === "queries");
  if (queries.length > 1) problems.push(`${queries.length} queries elements, expected at most one`);
  for (const query of queries) {
    for (const child of query.children) {
      const actions = child.children.filter((grand) => grand.name === "action");
      const others = child.children.filter((grand) => grand.name !== "action");
      const name = actions[0]?.attributes.get("name") ?? child.attributes.get("name") ?? "";
      if (child.name !== "intent" || actions.length !== 1 || others.length !== 0 || !QUERIES_ACTIONS.includes(name)) {
        problems.push(`queries element other than the accessibility service intent: ${child.name} ${name}`.trim());
      }
    }
  }
  const features = [];
  walk(manifest, (element) => {
    if (element.name === "uses-feature") {
      const name = element.attributes.get("name") ?? element.attributes.get("glEsVersion") ?? "";
      if (!FEATURES.includes(name) || features.includes(name)) problems.push(`uses-feature ${name}`.trim());
      else if (element.attributes.get("required") !== "false") problems.push(`uses-feature ${name} is required`);
      features.push(name);
    }
    if (PERMISSION_ELEMENTS.has(element.name)) {
      const name = element.attributes.get("name") ?? "";
      if (element.name === "uses-permission" && PERMISSIONS.includes(name) && !requested.includes(name)) requested.push(name);
      else problems.push(`${element.name} ${name}`.trim());
    }
    if (!COMPONENTS.has(element.name)) return;
    const name = element.attributes.get("name") ?? "?";
    components.push([element.name, name]);
    const listed = COMPONENT_LIST.find(([kind, listedName]) => kind === element.name && listedName === name);
    if (listed === undefined) {
      problems.push(`${element.name} ${name} is not in the component list`);
    } else if ((element.attributes.get("process") ?? null) !== listed[2]) {
      problems.push(`${element.name} ${name} runs in process ${element.attributes.get("process") ?? "(main)"}, expected ${listed[2] ?? "(main)"}`);
    }
    if (element.name === "activity" && name === LINK_ACTIVITY) problems.push(...linkActivityProblems(element));
    else if (name !== "dev.yw.app.MainActivity" && element.children.some((child) => child.name === "intent-filter")) {
      problems.push(`${element.name} ${name} has an intent filter`);
    }
    const serviceType = element.attributes.get("foregroundServiceType");
    if (serviceType !== undefined || FOREGROUND_SERVICES.has(name)) {
      const expected = element.name === "service" ? FOREGROUND_SERVICES.get(name) : undefined;
      if (expected === undefined) problems.push(`${element.name} ${name} declares a foreground service type`);
      else if (flagsValue(serviceType ?? "") !== expected) problems.push(`${element.name} ${name} foreground service type is ${serviceType ?? "missing"}, expected shortService`);
    }
    // 2026-12-16 (§10): 접힘과 USB 키보드 연결로 카드 대기 화면이 다시 만들어지지 않는다.
    if (name === "dev.yw.app.MainActivity") {
      const changes = flagsValue(element.attributes.get("configChanges") ?? "");
      const required = 0x10 | 0x20 | 0x80 | 0x100 | 0x400 | 0x800;
      if ((changes & required) !== required) problems.push("MainActivity must handle keyboard and screen configuration changes");
    }
    if (element.name === "activity" && WINDOW_ACTIVITIES.includes(name)) {
      windows.push(name);
      if (element.attributes.get("excludeFromRecents") !== "true") problems.push(`${name} is not excluded from the recent apps`);
      const affinity = element.attributes.get("taskAffinity") ?? "";
      if (affinity === "" || affinity === "dev.yw.app") problems.push(`${name} has no task affinity of its own`);
    }
    const value = element.attributes.get("exported");
    if (value === "true") {
      exported += 1;
      const launcher = element.name === "activity" && name === "dev.yw.app.MainActivity" && isLauncher(element);
      if (!launcher && !(element.name === "activity" && name === LINK_ACTIVITY)) {
        problems.push(`exported component other than the launcher: ${element.name} ${name}`);
      }
    } else if (value !== "false") {
      problems.push(`${element.name} ${name} does not set exported="false"`);
    }
  });
  if (exported !== 2) problems.push(`${exported} exported components, expected only the launcher and the wc: link Activity`);
  for (const name of WINDOW_ACTIVITIES) {
    const count = windows.filter((seen) => seen === name).length;
    if (count !== 1) problems.push(`${name} is in the manifest ${count} times, expected once`);
  }
  for (const [kind, name] of COMPONENT_LIST) {
    if (WINDOW_ACTIVITIES.includes(name)) continue; // counted above
    const count = components.filter(([seenKind, seenName]) => seenKind === kind && seenName === name).length;
    if (count !== 1) problems.push(`${kind} ${name} is in the manifest ${count} times, expected once`);
  }
  for (const name of PERMISSIONS) {
    if (!requested.includes(name)) problems.push(`permission ${name} is not requested`);
  }
  for (const name of FEATURES) {
    if (!features.includes(name)) problems.push(`uses-feature ${name} is missing`);
  }
  const optOut = application.children.find(
    (child) => child.name === "meta-data" && child.attributes.get("name") === "android.webkit.WebView.MetricsOptOut",
  );
  if (optOut?.attributes.get("value") !== "true") problems.push("WebView MetricsOptOut is not true");
  return problems;
}

const CLEARTEXT_DOMAINS = ["localhost", "127.0.0.1"];

/**
 * The files of the app's network security config (2026-11-26 A3-2): from `aapt2 dump resources` (release builds shorten
 * resource paths, e.g. `res/8G.xml`) and the manifest's `networkSecurityConfig` reference. The resource must be
 * `xml/network_security_config` with exactly two files, the default one and `(v36)`; the table must hold no `raw`
 * resource (where a test CA would be). Returns `{ base, v36, problems }`.
 */
export function configFiles(resources, manifestText) {
  const problems = [];
  const manifest = manifestTree(manifestText).children.find((child) => child.name === "manifest");
  const application = manifest?.children.find((child) => child.name === "application");
  const reference = /^@0x([0-9a-f]{8})$/u.exec(application?.attributes.get("networkSecurityConfig") ?? "");
  if (reference === null) return { file: null, problems: ["the manifest names no networkSecurityConfig resource"] };
  const lines = resources.split(/\r?\n/u);
  if (lines.some((line) => /^\s+type raw\b/u.test(line))) problems.push("a raw resource type");
  const start = lines.findIndex((line) => line.trim() === `resource 0x${reference[1]} xml/network_security_config`);
  if (start === -1) return { file: null, problems: [...problems, "networkSecurityConfig is not xml/network_security_config"] };
  const files = {};
  for (const line of lines.slice(start + 1)) {
    const match = /^\s+\(([^)]*)\) \(file\) (\S+) type=XML$/u.exec(line);
    if (match === null) break;
    files[match[1]] = match[2];
  }
  // 2026-12-13 A7-9 (spec/15 §18 129): one file, the default configuration's (minSdk 36: AAPT folds res/xml-v36 into it;
  // the repository has res/xml only). Before, the default and v36.
  const configs = Object.keys(files).sort().join(",");
  if (Object.keys(files).length !== 1 || files[""] === undefined) {
    problems.push(`network security config files for (${configs}), expected the default only`);
  }
  return { file: files[""] ?? null, problems };
}

function trustsSystemOnly(element, where, problems) {
  const anchors = element.children.filter((child) => child.name === "trust-anchors");
  if (anchors.length !== 1) {
    problems.push(`${where}: ${anchors.length} trust-anchors, expected one`);
    return;
  }
  const certificates = anchors[0].children;
  if (certificates.length !== 1 || certificates[0].name !== "certificates" || certificates[0].attributes.get("src") !== "system") {
    problems.push(`${where}: trust anchors other than exactly the system CAs`);
  }
}

/**
 * One compiled network security config (`aapt2 dump xmltree` text; spec/15 §12, §18 56; 2026-11-26 A3-2): a base-config
 * without cleartext that trusts the system CAs only, one domain-config with cleartext for exactly localhost and 127.0.0.1
 * (no subdomains; the WebView's toggle) that trusts the system CAs only, and nothing else: no debug-overrides, no pins, no
 * other certificate source (a user or test CA), in every variant. The API 36 file (`v36`) also turns certificate
 * transparency on in the base-config; the other must not name it (older parsers never see it there). 2026-12-13 A7-9 (spec/15
 * §18 129): there is one file (minSdk 36) and the CLI checks it with `v36` true: transparency on.
 */
export function checkNetworkConfig(text, v36) {
  const problems = [];
  const root = manifestTree(text);
  const config = root.children.find((child) => child.name === "network-security-config");
  if (root.children.length !== 1 || config === undefined) return ["not one network-security-config element"];
  walk(config, (element) => {
    if (["debug-overrides", "pin-set", "pin"].includes(element.name)) problems.push(`${element.name} present`);
    if (element.name === "certificates" && element.attributes.get("src") !== "system") {
      problems.push(`certificates src=${element.attributes.get("src") ?? "?"}`);
    }
    if (element.attributes.has("overridePins")) problems.push(`${element.name} overridePins`);
  });
  const names = config.children.map((child) => child.name).sort().join(",");
  if (names !== "base-config,domain-config") problems.push(`config children ${names}, expected base-config and domain-config`);
  const base = config.children.find((child) => child.name === "base-config");
  if (base !== undefined) {
    if (base.attributes.get("cleartextTrafficPermitted") !== "false") problems.push("base-config allows cleartext");
    trustsSystemOnly(base, "base-config", problems);
    const transparency = base.children.filter((child) => child.name === "certificateTransparency");
    if (v36 && (transparency.length !== 1 || transparency[0].attributes.get("enabled") !== "true")) {
      problems.push("base-config does not turn certificate transparency on");
    }
    if (!v36 && transparency.length !== 0) problems.push("certificateTransparency outside res/xml-v36");
    const other = base.children.filter((child) => !["trust-anchors", "certificateTransparency"].includes(child.name));
    if (other.length > 0) problems.push(`base-config holds ${other.map((child) => child.name).join(", ")}`);
  }
  const domain = config.children.find((child) => child.name === "domain-config");
  if (domain !== undefined) {
    if (domain.attributes.get("cleartextTrafficPermitted") !== "true") problems.push("domain-config is not the cleartext exception");
    const domains = domain.children.filter((child) => child.name === "domain");
    const listed = domains.map((child) => child.text ?? "");
    if (listed.join(",") !== CLEARTEXT_DOMAINS.join(",")) problems.push(`cleartext domains ${listed.join(",")}, expected exactly localhost and 127.0.0.1`);
    if (domains.some((child) => child.attributes.get("includeSubdomains") !== "false")) problems.push("a cleartext domain includes subdomains");
    trustsSystemOnly(domain, "domain-config", problems);
    const other = domain.children.filter((child) => !["domain", "trust-anchors"].includes(child.name));
    if (other.length > 0) problems.push(`domain-config holds ${other.map((child) => child.name).join(", ")}`);
  }
  return problems;
}

function main(argv) {
  const [mode, ...rest] = argv;
  let problems;
  if (mode === "nscfiles" && rest.length === 2) {
    // Prints the one file for build-android.ps1 to dump (2026-12-13 A7-9; before, two).
    const found = configFiles(readFileSync(rest[0], "utf8"), readFileSync(rest[1], "utf8"));
    problems = found.problems;
    if (problems.length === 0) {
      process.stdout.write(`${found.file}\n`);
      return 0;
    }
  } else if (mode === "nsc" && rest.length === 1) {
    // 2026-12-13 A7-9: one file, certificate transparency on (before, the default without it and v36 with it).
    problems = checkNetworkConfig(readFileSync(rest[0], "utf8"), true);
  } else if (mode === "runtime" && rest.length === 2) {
    problems = checkRuntime(readFileSync(rest[0], "utf8"), readFileSync(rest[1], "utf8"));
  } else if (mode === "apk" && rest.length === 2) {
    problems = checkApk(readFileSync(rest[0]), rest[1].split(",").filter((abi) => abi !== ""));
  } else if (mode === "dex" && rest.length === 2 && ["release", "debug"].includes(rest[1])) {
    const found = checkDex(readFileSync(rest[0]), rest[1]);
    problems = found.problems;
    if (problems.length === 0) {
      process.stdout.write(`check-android-deps dex: OK (${rest[1]}: ${found.dexes} dex, ${found.classes} classes, no ${KOTLIN_TYPE} class${rest[1] === "release" ? ", no Kotlin name" : ""})\n`);
      return 0;
    }
  } else if (mode === "manifest" && rest.length === 2 && ["release", "debug"].includes(rest[1])) {
    problems = checkManifest(readFileSync(rest[0], "utf8"), rest[1]);
  } else if (mode === "unsigned" && rest.length === 1) {
    problems = checkUnsigned(readFileSync(rest[0]));
  } else if (mode === "signed" && rest.length === 2) {
    problems = checkSignedSame(readFileSync(rest[0]), readFileSync(rest[1]));
  } else {
    process.stderr.write("usage: check-android-deps.mjs runtime <report> <list> | apk <apk> <abis> | dex <apk> <release|debug> | manifest <tree> <release|debug> | nscfiles <resources> <manifest tree> | nsc <tree> | unsigned <apk> | signed <unsigned apk> <signed apk>\n");
    return 2;
  }
  if (problems.length > 0) {
    process.stderr.write(`check-android-deps ${mode}: FAIL\n${problems.map((problem) => `- ${problem}`).join("\n")}\n`);
    return 1;
  }
  process.stdout.write(`check-android-deps ${mode}: OK\n`);
  return 0;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
