#!/usr/bin/env node
// spec/14 §4 (2026-11-14): 부분 번역 방지 검사. 비시험 코드(crates/yw-core/src, crates/yw-app/src,
// extension/src)의 한글 문자열 리터럴은 문구 카탈로그(`texts!`·`rules!` 블록, `ko:` 필드) 안에만
// 있어야 한다. 아직 옮기지 않은 파일은 scripts/i18n-allowlist.txt에 적고(3단계에서 비운다),
// 목록에 있는데 더는 한글 리터럴이 없는 파일도 실패로 본다(목록이 줄어들기만 하게).
// 주석, #[cfg(test)] 항목(모듈·선언·단일 항목), tests 파일은 보지 않는다.
// (2026-12-12 A7-6, spec/14 §1·§4) Android: Java 쪽은 고정 문구를 갖지 않는다 — 지갑의 Java가 글 호출(setText·drawText·
// 알림·프롬프트 …)에 글자 있는 리터럴을 바로 넘기면 위반, 리소스의 글은 app_name 하나뿐, 페이지 다리 자산의 원본
// android/bridge와 실험실 앱 android/testapps에도 한글이 없다.

import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

const HANGUL = /[ᄀ-ᇿ㄰-㆏ꥠ-꥿가-힯ힰ-퟿]/u;
// yw-platform/src since 2026-11-17 (spec/15 §11.4 S1): shared non-Windows code must not grow fixed Korean text.
// yw-engine/src since 2026-11-17 (spec/15 §11.4 S2): the modules moved out of yw-app.
// yw-android/src and the Android app's Java since 2026-11-24 (spec/15 §3.3 N24, A2-3): the Java side holds no fixed text
// at all (no catalogue there), so any Hangul literal in a .java file is a violation; Android resources may hold Hangul
// only in res/values-ko/strings.xml (the manifest label, the one exception; spec/14 §1). (2026-11-25 A2-3 review: every
// .xml under android/app/src is checked, the manifest included, and a manifest label must name a string resource;
// before, only res/ was checked, so a Hangul or literal android:label in AndroidManifest.xml passed.)
// (2026-12-12 A7-6, spec/14 §1·§4, spec/15 §3.3: the page bridge asset's source android/bridge (fixed English like
// extension/src; the asset itself is assembled from it and extension/src by scripts/android-bridge.mjs) and the emulator
// lab apps android/testapps (no Hangul at all: they are English lab tools, never in the wallet APK — check-android-deps.mjs
// apk — so their literal labels, the bidi one included, are not the wallet's label rule's business) are scanned too; the
// wallet's Java passes no literal word to a text call (javaTextViolations), its resources hold no text but app_name
// (androidXmlViolations).)
const ROOTS = ["crates/yw-core/src", "crates/yw-platform/src", "crates/yw-engine/src", "crates/yw-app/src", "crates/yw-android/src",
  "extension/src", "android/app/src", "android/bridge", "android/testapps"];
const ANDROID_LABEL_KO = "android/app/src/main/res/values-ko/strings.xml";
const ANDROID_MAIN_JAVA = "android/app/src/main/java/";
const ANDROID_TESTAPPS = "android/testapps/";
// The Java and Android calls whose arguments a person sees (views, prompts, notifications, toasts, accessibility, the
// canvas). A literal with a letter directly among their arguments (not inside a nested call such as texts.get("GO"))
// is a fixed text of the Java side.
const JAVA_TEXT_CALLS = ["setText", "setHint", "setTitle", "setSubtitle", "setDescription", "setNegativeButton",
  "setNegativeButtonText", "setPositiveButton", "setNeutralButton", "setMessage", "setContentTitle", "setContentText",
  "setSubText", "setTicker", "setContentDescription", "setTooltipText", "setStateDescription", "setPaneTitle",
  "setAccessibilityPaneTitle", "setError", "setLabel", "setPrompt", "makeText", "drawText", "NotificationChannel"];
const LETTER = /\p{L}/u;
const CATALOGUE_MACROS = ["texts!", "rules!"];
// The language card shows the first two in both languages (spec/14 §1); the last two are font
// measurement probes, never shown.
const ALLOWED_LITERALS = new Set(["언어 · Language", "한국어", "가Ay", "가"]);

function isTestFile(path) {
  const name = path.split(/[\\/]/u).pop();
  return name === "tests.rs" || /^tests_.*\.rs$/u.test(name) || /_tests\.rs$/u.test(name)
    || path.split(/[\\/]/u).includes("tests");
}

function walk(directory, out) {
  for (const name of readdirSync(directory)) {
    const path = join(directory, name);
    if (statSync(path).isDirectory()) {
      walk(path, out);
    } else if (/\.(rs|js|mjs|java|xml)$/u.test(name)) {
      out.push(path);
    }
  }
}

// String literals ({ start, end, value }) and comment spans ([start, end)) of Rust or JavaScript
// source.
function lex(text, rust) {
  const literals = [];
  const comments = [];
  let index = 0;
  while (index < text.length) {
    const character = text[index];
    const next = text[index + 1];
    if (character === "/" && next === "/") {
      const end = text.indexOf("\n", index);
      const stop = end === -1 ? text.length : end;
      comments.push([index, stop]);
      index = stop;
    } else if (character === "/" && next === "*") {
      const end = text.indexOf("*/", index + 2);
      const stop = end === -1 ? text.length : end + 2;
      comments.push([index, stop]);
      index = stop;
    } else if (rust && character === "r" && (next === "\"" || next === "#") && !/[\w]/u.test(text[index - 1] ?? "")) {
      let hashes = 0;
      let cursor = index + 1;
      while (text[cursor] === "#") {
        hashes += 1;
        cursor += 1;
      }
      if (text[cursor] !== "\"") {
        index += 1;
        continue;
      }
      const close = "\"" + "#".repeat(hashes);
      const end = text.indexOf(close, cursor + 1);
      const stop = end === -1 ? text.length : end;
      index = Math.min(text.length, stop + close.length);
      literals.push({ start: cursor - hashes - 1, end: index, value: text.slice(cursor + 1, stop) });
    } else if (character === "\"" || (!rust && (character === "'" || character === "`"))) {
      let cursor = index + 1;
      let value = "";
      while (cursor < text.length && text[cursor] !== character) {
        if (text[cursor] === "\\") {
          value += text.slice(cursor, cursor + 2);
          cursor += 2;
        } else {
          value += text[cursor];
          cursor += 1;
        }
      }
      const start = index;
      index = Math.min(text.length, cursor + 1);
      literals.push({ start, end: index, value });
    } else if (rust && character === "'") {
      // A char literal ('x', '\n', '\u{..}') or a lifetime.
      const match = /^'(?:\\u\{[0-9a-fA-F]+\}|\\.|[^\\'])'/u.exec(text.slice(index, index + 12));
      index += match === null ? 1 : match[0].length;
    } else {
      index += 1;
    }
  }
  return { literals, comments };
}

// String literals of Rust or JavaScript source with their offsets; comments are skipped.
export function stringLiterals(text, rust) {
  return lex(text, rust).literals;
}

function blank(text) {
  return text.replace(/[^\n]/gu, " ");
}

// Rust source with its literals and comments blanked (same offsets and lines).
function maskRust(text) {
  const { literals, comments } = lex(text, true);
  const spans = [...literals.map(({ start, end }) => [start, end]), ...comments].sort((x, y) => x[0] - y[0]);
  let masked = "";
  let at = 0;
  for (const [begin, end] of spans) {
    if (begin >= at) {
      masked += text.slice(at, begin) + blank(text.slice(begin, end));
      at = end;
    }
  }
  return masked + text.slice(at);
}

// The source with every `#[cfg(test)]` item blanked out: a test module block, a `mod tests;`
// declaration or a single test-only item, at any indentation and visibility. Braces and
// semicolons inside literals and comments do not count. (2026-11-14: before, everything after
// the first top-level `#[cfg(test)] mod` was skipped, which hid the rest of a file whose test
// module is declared near the top, and missed `pub(crate) mod tests`.)
function withoutTestItems(text) {
  const masked = maskRust(text);
  const attribute = /^[ \t]*#\[cfg\(test\)\]/gmu;
  let out = "";
  let kept = 0;
  for (let match = attribute.exec(masked); match !== null; match = attribute.exec(masked)) {
    let depth = 0;
    let cursor = match.index + match[0].length;
    for (; cursor < masked.length; cursor += 1) {
      const character = masked[cursor];
      if (character === "{" || character === "[" || character === "(") {
        depth += 1;
      } else if (character === "]" || character === ")") {
        depth -= 1;
      } else if (character === "}") {
        depth -= 1;
        if (depth === 0) {
          break;
        }
      } else if (character === ";" && depth === 0) {
        break;
      }
    }
    out += text.slice(kept, match.index) + blank(text.slice(match.index, cursor + 1));
    kept = Math.min(text.length, cursor + 1);
    attribute.lastIndex = kept;
  }
  return out + text.slice(kept);
}

// [start, end) offsets of every `texts! { … }` / `rules! { … }` block.
function catalogueSpans(text) {
  const spans = [];
  for (const macro of CATALOGUE_MACROS) {
    let from = 0;
    for (;;) {
      const at = text.indexOf(`${macro} {`, from);
      if (at === -1) {
        break;
      }
      let depth = 0;
      let cursor = text.indexOf("{", at);
      for (; cursor < text.length; cursor += 1) {
        if (text[cursor] === "{") {
          depth += 1;
        } else if (text[cursor] === "}") {
          depth -= 1;
          if (depth === 0) {
            break;
          }
        }
      }
      spans.push([at, cursor]);
      from = cursor;
    }
  }
  return spans;
}

// Hangul literals outside catalogues (`ko:` struct fields count as catalogue entries).
export function violations(text, rust) {
  const source = rust ? withoutTestItems(text) : text;
  const spans = catalogueSpans(source);
  return stringLiterals(source, rust).filter(({ start, value }) => {
    if (!HANGUL.test(value) || ALLOWED_LITERALS.has(value)) {
      return false;
    }
    if (spans.some(([begin, end]) => start > begin && start < end)) {
      return false;
    }
    const before = source.slice(Math.max(0, start - 16), start);
    return !/\bko:\s*$/u.test(before);
  });
}

// 2026-12-12 (A7-6, spec/14 §1, spec/15 §3.3 N24): the literals with a letter passed directly to a text call of the
// wallet's Java (JAVA_TEXT_CALLS): `setText("OK")`, `drawText("abc", …)` or `setTitle(on ? "On" : t)` are fixed texts;
// `setText(texts.get("GO"))` (a catalogue key inside a nested call), `setText("")` and `drawText(n + ".", …)` are not.
// Comments are skipped. What this cannot see — a word kept in a constant and passed by name — is left to review; the
// keyboard's key marks (`KeyLayout.label`: the character itself, ⇧ ⌫ ⏎ ␣, 123 abc #+=) are returned, never passed.
export function javaTextViolations(text) {
  const { literals, comments } = lex(text, false);
  const skipped = (at) => comments.some(([begin, end]) => at >= begin && at < end)
    || literals.some(({ start, end }) => at > start && at < end);
  const out = [];
  const call = new RegExp(`\\b(${JAVA_TEXT_CALLS.join("|")})\\s*\\(`, "gu");
  for (let match = call.exec(text); match !== null; match = call.exec(text)) {
    if (skipped(match.index)) {
      continue;
    }
    const open = match.index + match[0].length - 1;
    // The argument list's end and the literals at depth 1 (not inside a nested call or bracket).
    let depth = 0;
    let cursor = open;
    const direct = [];
    for (; cursor < text.length; cursor += 1) {
      const literal = literals.find(({ start }) => start === cursor);
      if (literal !== undefined) {
        if (depth === 1) {
          direct.push(literal);
        }
        cursor = literal.end - 1;
        continue;
      }
      const character = text[cursor];
      if (character === "(" || character === "[" || character === "{") {
        depth += 1;
      } else if (character === ")" || character === "]" || character === "}") {
        depth -= 1;
        if (depth === 0) {
          break;
        }
      }
    }
    for (const literal of direct) {
      if (LETTER.test(literal.value)) {
        out.push({ value: `${match[1]}(… "${literal.value}" …)` });
      }
    }
  }
  return out;
}

// Problems of one Android XML file (repository-relative `rel`): Hangul anywhere but the Korean label resource, and an
// android:label that is not a string resource (spec/15 §3.3 N24, spec/14 §1). (2026-12-12 A7-6: also any other string
// resource than app_name, any plurals or string-array, and any text attribute — android:text, hint, title, summary,
// description, contentDescription, tooltipText, subtitle — of the wallet's XML; the lab apps' XML only for Hangul.)
export function androidXmlViolations(rel, text) {
  const out = [];
  if (rel !== ANDROID_LABEL_KO && HANGUL.test(text)) {
    const line = text.split("\n").find((candidate) => HANGUL.test(candidate)) ?? "";
    out.push({ count: [...text].filter((character) => HANGUL.test(character)).length, first: line.trim() });
  }
  if (rel.startsWith(ANDROID_TESTAPPS)) {
    return out;
  }
  for (const match of text.matchAll(/android:label\s*=\s*"([^"]*)"/gu)) {
    if (!/^@string\/\w+$/u.test(match[1])) {
      out.push({ count: 1, first: `android:label="${match[1]}" is not a string resource` });
    }
  }
  const attribute = /android:(text|hint|title|summary|description|contentDescription|tooltipText|subtitle)\s*=\s*"([^"]*)"/gu;
  for (const match of text.matchAll(attribute)) {
    out.push({ count: 1, first: `android:${match[1]}="${match[2]}" is a fixed text` });
  }
  for (const match of text.matchAll(/<(string-array|plurals|string)(?=[\s>/])([^>]*)>/gu)) {
    const name = /\bname\s*=\s*"([^"]*)"/u.exec(match[2])?.[1] ?? "";
    if (match[1] !== "string" || name !== "app_name") {
      out.push({ count: 1, first: `<${match[1]} name="${name}"> is a text resource other than app_name` });
    }
  }
  return out;
}

export function scan(repositoryRoot) {
  const files = [];
  for (const root of ROOTS) {
    walk(join(repositoryRoot, root), files);
  }
  const offending = [];
  for (const path of files) {
    const rel = relative(repositoryRoot, path).split(sep).join("/");
    if (isTestFile(rel) || rel.endsWith(".test.mjs")) {
      continue;
    }
    if (rel.endsWith(".xml")) {
      if (rel.startsWith("android/app/src/") || rel.startsWith(ANDROID_TESTAPPS)) {
        for (const found of androidXmlViolations(rel, readFileSync(path, "utf8"))) {
          offending.push({ path: rel, ...found });
        }
      }
      continue;
    }
    const text = readFileSync(path, "utf8");
    const found = violations(text, rel.endsWith(".rs"));
    if (rel.startsWith(ANDROID_MAIN_JAVA) && rel.endsWith(".java")) {
      found.push(...javaTextViolations(text));
    }
    if (found.length > 0) {
      offending.push({ path: rel, count: found.length, first: found[0].value });
    }
  }
  return offending;
}

// spec/14 §4 (2026-11-14): every `texts!` block outside test code is listed, by its module path,
// in its crate's catalogue registry, so `tests/lang_spec.rs` compares it with the spec tables.
const REGISTRIES = [
  { crate: "yw_core", lib: "crates/yw-core/src/lib.rs", registry: "crates/yw-core/src/lang.rs" },
  { crate: "yw_engine", lib: "crates/yw-engine/src/lib.rs", registry: "crates/yw-engine/src/catalogues.rs" },
  { crate: "yw_app", lib: "crates/yw-app/src/lib.rs", registry: "crates/yw-app/src/catalogues.rs" },
];

// The source files of a crate's module tree from its lib.rs: [{ file, path: ["yw_app", …] }],
// following `mod name;` and `#[path = "…"] mod name;`; modules declared `#[cfg(test)]` and their
// children are left out.
function moduleFiles(repositoryRoot, crate, lib) {
  const out = [];
  const visit = (file, path) => {
    out.push({ file, path });
    const masked = withoutTestItems(readFileSync(join(repositoryRoot, file), "utf8"));
    const source = readFileSync(join(repositoryRoot, file), "utf8");
    const directory = file.split("/").slice(0, -1).join("/");
    const stem = file.split("/").pop().replace(/\.rs$/u, "");
    const own = ["lib", "main", "mod"].includes(stem) ? directory : `${directory}/${stem}`;
    const declaration = /^[ \t]*(?:pub(?:\([\w:]+\))?\s+)?mod\s+(\w+)\s*;/gmu;
    for (let match = declaration.exec(masked); match !== null; match = declaration.exec(masked)) {
      const before = source.slice(0, match.index).split("\n").slice(-4).join("\n");
      const attribute = /#\[path\s*=\s*"([^"]+)"\]\s*$/u.exec(before);
      const name = match[1];
      const candidates = attribute === null
        ? [`${own}/${name}.rs`, `${own}/${name}/mod.rs`]
        : [`${directory}/${attribute[1]}`];
      const found = candidates.find((candidate) => {
        try {
          return statSync(join(repositoryRoot, candidate)).isFile();
        } catch {
          return false;
        }
      });
      if (found !== undefined) {
        visit(found, [...path, name]);
      }
    }
  };
  visit(lib, [crate]);
  return out;
}

// [start, end) offsets and names of the inline `mod name { … }` blocks of masked source.
function inlineModules(masked) {
  const modules = [];
  const opening = /(?:pub(?:\([\w:]+\))?\s+)?mod\s+(\w+)\s*\{/gu;
  for (let match = opening.exec(masked); match !== null; match = opening.exec(masked)) {
    let depth = 0;
    let cursor = match.index + match[0].length - 1;
    for (; cursor < masked.length; cursor += 1) {
      if (masked[cursor] === "{") {
        depth += 1;
      } else if (masked[cursor] === "}") {
        depth -= 1;
        if (depth === 0) {
          break;
        }
      }
    }
    modules.push({ start: match.index, end: cursor, name: match[1] });
  }
  return modules;
}

// The module paths of every non-test `texts!` block of a crate.
export function cataloguePaths(repositoryRoot, crate, lib) {
  const paths = [];
  for (const { file, path } of moduleFiles(repositoryRoot, crate, lib)) {
    const masked = withoutTestItems(readFileSync(join(repositoryRoot, file), "utf8"));
    const modules = inlineModules(masked);
    const invocation = /\btexts!\s*\{/gu;
    for (let match = invocation.exec(masked); match !== null; match = invocation.exec(masked)) {
      const inner = modules
        .filter(({ start, end }) => start < match.index && match.index < end)
        .sort((a, b) => a.start - b.start)
        .map(({ name }) => name);
      paths.push([...path, ...inner].join("::"));
    }
  }
  return paths;
}

export function registryProblems(repositoryRoot) {
  const problems = [];
  for (const { crate, lib, registry } of REGISTRIES) {
    const listed = new Set(
      [...readFileSync(join(repositoryRoot, registry), "utf8").matchAll(/"((?:yw_core|yw_engine|yw_app)::[\w:]+)",/gu)]
        .map((match) => match[1]),
    );
    const found = new Set(cataloguePaths(repositoryRoot, crate, lib));
    for (const path of found) {
      if (!listed.has(path)) {
        problems.push(`${path}: texts! 카탈로그가 ${registry}에 없습니다`);
      }
    }
    for (const path of listed) {
      if (!found.has(path)) {
        problems.push(`${path}: ${registry}에 있지만 그런 texts! 카탈로그가 없습니다`);
      }
    }
  }
  return problems;
}

export function readAllowlist(repositoryRoot) {
  return readFileSync(join(repositoryRoot, "scripts/i18n-allowlist.txt"), "utf8")
    .split(/\r?\n/u)
    .map((line) => line.trim())
    .filter((line) => line !== "" && !line.startsWith("#"));
}

export function check(repositoryRoot) {
  const allow = new Set(readAllowlist(repositoryRoot));
  const offending = scan(repositoryRoot);
  const problems = [];
  for (const { path, count, first } of offending) {
    if (!allow.has(path)) {
      problems.push(`${path}: 카탈로그 밖 문구(한글 리터럴, Java 고정 문구, 리소스 문구) ${count}개 (예: "${first.slice(0, 40)}")`);
    }
  }
  const found = new Set(offending.map(({ path }) => path));
  for (const path of allow) {
    if (!found.has(path)) {
      problems.push(`${path}: 한글 리터럴이 없습니다 — scripts/i18n-allowlist.txt에서 지우세요`);
    }
  }
  problems.push(...registryProblems(repositoryRoot));
  return problems;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const root = join(fileURLToPath(new URL(".", import.meta.url)), "..");
  if (process.argv.includes("--list")) {
    for (const { path, count } of scan(root)) {
      process.stdout.write(`${path}\t${count}\n`);
    }
  } else {
    const problems = check(root);
    if (problems.length > 0) {
      process.stderr.write(`${problems.join("\n")}\n`);
      process.exitCode = 1;
    } else {
      process.stdout.write("i18n-scan: OK\n");
    }
  }
}
