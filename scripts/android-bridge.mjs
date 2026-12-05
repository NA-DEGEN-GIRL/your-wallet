#!/usr/bin/env node
// scripts/android-bridge.mjs — Android 앱 내 브라우저의 페이지 브리지 자산을 만든다([15] §7.2·§13, [05] §2.6; 2026-12-05 A4-5).
// android/bridge/bridge.js의 `// @yw-include <경로>` 줄 셋을 그 확장 파일(extension/src/shared.js, content-core.js,
// provider-main.js)의 바이트 그대로 바꾼 것 하나(IIFE 하나)가 APK 자산 assets/yw-bridge.js다. 확장 파일의 두 번째 사본은 커밋하지
// 않는다: 자산은 빌드 폴더(android/app/build/bridgeAssets)에만 생기고, scripts/audit-extension.mjs가 android/ 안의 다른 사본을 막는다.
//   node scripts/android-bridge.mjs build <출력 파일>   자산을 쓰고, 다시 읽어 새로 만든 것과 바이트까지 같은지 본다(scripts/build-android.ps1).
//   node scripts/android-bridge.mjs check <파일>        파일이 지금의 extension/src와 bridge.js로 새로 만든 것과 같은지 본다.
// 실패하는 경우: include 줄이 정확히 그 셋이 그 순서로 한 번씩이 아님, 원본이 UTF-8이 아니거나 BOM·CR이 있음, 결과에 원본이 정확히 한 번씩
// 들어 있지 않음, 호환 모드 자리표시가 정확히 한 번이 아님. scripts/check-android-deps.mjs apk가 APK 안의 자산을 같은 함수로 대조한다.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const BRIDGE_SOURCE = "android/bridge/bridge.js";
export const INCLUDES = Object.freeze(["extension/src/shared.js", "extension/src/content-core.js", "extension/src/provider-main.js"]);
/** The asset's path in the APK. */
export const ASSET_ENTRY = "assets/yw-bridge.js";
/** The one token :browser replaces at registration (spec/15 §7.2, three compatibility-mode words). */
export const COMPAT_TOKEN = "__YW_COMPAT_MODES__";
/** The jsObjectName of the app's addWebMessageListener object. */
export const LISTENER_NAME = "__yourWalletAndroid";
/**
 * Script and page files (2026-12-05 A4-5 review: one list for scripts/audit-extension.mjs under android/ and for
 * scripts/check-android-deps.mjs apk outside assets/, where assets/ itself holds the one asset only).
 */
export const SCRIPT_FILE = /\.(?:js|mjs|cjs|jsx|ts|tsx|mts|cts|wasm|html?|xhtml|svg)$/iu;

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const INCLUDE_LINE = /^[ \t]*\/\/ @yw-include ([^\s]+)[ \t]*$/u;

export class BridgeAssemblyError extends Error {
  constructor(message) {
    super(message);
    this.name = "BridgeAssemblyError";
  }
}

function fail(message) {
  throw new BridgeAssemblyError(message);
}

function count(text, needle) {
  let found = 0;
  for (let at = text.indexOf(needle); at !== -1; at = text.indexOf(needle, at + needle.length)) found += 1;
  return found;
}

function readSource(root, relativePath) {
  const bytes = readFileSync(path.join(root, ...relativePath.split("/")));
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) fail(`${relativePath} starts with a BOM`);
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch (_error) {
    fail(`${relativePath} is not UTF-8`);
  }
  if (text.includes("\r")) fail(`${relativePath} has a CR (LF only, .gitattributes)`);
  if (!text.endsWith("\n")) fail(`${relativePath} does not end with a newline`);
  return text;
}

/**
 * The asset text from bridge.js and the three extension files under `root` (the repository by default), and the
 * sources it was made from. Each include line is replaced by the file's text exactly; nothing else changes.
 */
export function assembleBridge(root = REPO_ROOT) {
  const bridge = readSource(root, BRIDGE_SOURCE);
  const lines = bridge.split("\n");
  const found = [];
  const sources = new Map();
  const output = lines.map((line, index) => {
    if (!line.includes("@yw-include")) return line;
    const match = INCLUDE_LINE.exec(line);
    if (match === null) fail(`${BRIDGE_SOURCE}:${index + 1} is not an include line`);
    found.push(match[1]);
    const text = readSource(root, match[1]);
    sources.set(match[1], text);
    // The file's own final newline is the line break of the replaced line.
    return text.slice(0, -1);
  });
  if (found.join("\n") !== INCLUDES.join("\n")) {
    fail(`${BRIDGE_SOURCE} includes ${found.join(", ") || "nothing"}; expected ${INCLUDES.join(", ")} in that order, once each`);
  }
  const text = output.join("\n");
  for (const [relativePath, source] of sources) {
    if (count(text, source) !== 1) fail(`the asset does not hold ${relativePath} exactly once`);
    if (source.includes(COMPAT_TOKEN)) fail(`${relativePath} contains ${COMPAT_TOKEN}`);
  }
  if (count(text, COMPAT_TOKEN) !== 1) fail(`the asset must hold ${COMPAT_TOKEN} exactly once`);
  if (text.includes("@yw-include")) fail("an include line is left in the asset");
  return { text, bytes: Buffer.from(text, "utf8"), sources };
}

/** Problems if `bytes` is not exactly the asset made now from `root`. */
export function checkAsset(bytes, root = REPO_ROOT) {
  const expected = assembleBridge(root).bytes;
  if (Buffer.compare(Buffer.from(bytes), expected) === 0) return [];
  return [`${ASSET_ENTRY} differs from the assembly of ${BRIDGE_SOURCE} and ${INCLUDES.join(", ")} (a stale or edited copy)`];
}

function main(argv) {
  const [mode, file, ...rest] = argv;
  if (!["build", "check"].includes(mode) || !file || rest.length > 0) {
    process.stderr.write("usage: android-bridge.mjs build <out> | check <file>\n");
    return 2;
  }
  try {
    if (mode === "build") {
      const { bytes } = assembleBridge();
      mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
      writeFileSync(file, bytes);
    }
    const problems = checkAsset(readFileSync(file));
    if (problems.length > 0) {
      process.stderr.write(`android-bridge ${mode}: FAIL\n${problems.map((problem) => `- ${problem}`).join("\n")}\n`);
      return 1;
    }
    process.stdout.write(`android-bridge ${mode}: OK (${readFileSync(file).length} bytes)\n`);
    return 0;
  } catch (error) {
    process.stderr.write(`android-bridge ${mode}: FAIL\n- ${error instanceof BridgeAssemblyError ? error.message : "unexpected failure"}\n`);
    return 1;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
