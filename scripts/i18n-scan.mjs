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
// canvas). A literal with a letter directly among their arguments (not inside a nested call such as texts.get("GO"),
// but inside a TRANSPARENT_CALLS one) is a fixed text of the Java side. (2026-12-12 A7-6 review: also append (but a
// StringBuilder's or StringBuffer's), setSummary, addAction, setBigContentTitle, bigText, setQueryHint and the other
// shown-text setters below; before, those passed.)
const JAVA_TEXT_CALLS = ["setText", "setHint", "setTitle", "setSubtitle", "setDescription", "setNegativeButton",
  "setNegativeButtonText", "setPositiveButton", "setNeutralButton", "setMessage", "setContentTitle", "setContentText",
  "setSubText", "setTicker", "setContentDescription", "setTooltipText", "setStateDescription", "setPaneTitle",
  "setAccessibilityPaneTitle", "setError", "setLabel", "setPrompt", "makeText", "drawText", "NotificationChannel",
  "append", "setSummary", "setSummaryText", "addAction", "setBigContentTitle", "bigText", "setQueryHint", "setButton",
  "setTextOn", "setTextOff", "setShortLabel", "setLongLabel", "setDisabledMessage", "announceForAccessibility",
  "TaskDescription", "setRoleDescription", "setHintText"];
// 2026-12-12 (A7-6 review): calls that only pass their arguments' words on, so a literal inside them counts as passed
// directly: setText(String.format("Lock %d", n)), TextUtils.concat("Lock", x), Html.fromHtml("<b>Lock</b>"),
// new StringBuilder("Lock"), "x".concat("Lock"), … (before, any nested call hid its literals).
const TRANSPARENT_CALLS = new Set(["format", "formatted", "valueOf", "copyValueOf", "concat", "join", "fromHtml",
  "StringBuilder", "StringBuffer", "String", "SpannableString", "SpannedString", "SpannableStringBuilder", "append",
  "insert", "toString", "trim", "strip", "toUpperCase", "toLowerCase", "repeat"]);
// A shown-text helper's parameter: a String or CharSequence (javaTextHelpers).
const JAVA_TEXT_TYPES = new Set(["String", "CharSequence", "String...", "CharSequence..."]);
const JAVA_NOT_A_TYPE = new Set(["new", "return", "else", "throw", "case", "yield", "assert"]);
const JAVA_NOT_A_NAME = new Set(["if", "for", "while", "switch", "catch", "synchronized", "try", "do", "return", "new",
  "super", "this", "else"]);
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

// Java source with its literals and comments blanked (same offsets), and its literals by start offset.
function maskJava(text) {
  const { literals, comments } = lex(text, false);
  const spans = [...literals.map(({ start, end }) => [start, end]), ...comments].sort((x, y) => x[0] - y[0]);
  let masked = "";
  let at = 0;
  for (const [begin, end] of spans) {
    if (begin >= at) {
      masked += text.slice(at, begin) + blank(text.slice(begin, end));
      at = end;
    }
  }
  return { masked: masked + text.slice(at), literalAt: new Map(literals.map((literal) => [literal.start, literal])) };
}

// The identifier right before `at` (spaces skipped), or "".
function nameBefore(masked, at) {
  return /([\w$]+)\s*$/u.exec(masked.slice(Math.max(0, at - 96), at))?.[1] ?? "";
}

// The arguments of the call whose `(` is at `open`: per argument the literals and identifiers passed directly, i.e.
// not inside a nested call, bracket or block other than a TRANSPARENT_CALLS call; and the offset of the closing `)`.
function callArgs(masked, literalAt, open) {
  const args = [{ literals: [], names: [] }];
  const stack = [];
  let cursor = open + 1;
  for (; cursor < masked.length; cursor += 1) {
    const literal = literalAt.get(cursor);
    if (literal !== undefined) {
      if (stack.every(Boolean)) {
        args[args.length - 1].literals.push(literal);
      }
      cursor = literal.end - 1;
      continue;
    }
    const character = masked[cursor];
    if (character === "(" || character === "[" || character === "{") {
      stack.push(character === "(" && TRANSPARENT_CALLS.has(nameBefore(masked, cursor)));
    } else if (character === ")" || character === "]" || character === "}") {
      if (stack.length === 0) {
        break;
      }
      stack.pop();
    } else if (character === "," && stack.length === 0) {
      args.push({ literals: [], names: [] });
    } else if (/[A-Za-z_$]/u.test(character) && !/[\w$]/u.test(masked[cursor - 1] ?? "")) {
      const name = /^[\w$]+/u.exec(masked.slice(cursor, cursor + 128))[0];
      const before = /(\S)\s*$/u.exec(masked.slice(Math.max(0, cursor - 32), cursor))?.[1] ?? "";
      if (before !== "." && stack.every(Boolean)) {
        args[args.length - 1].names.push(name);
      }
      cursor += name.length - 1;
    }
  }
  return { args, close: cursor };
}

// Whether the `append` named at `at` is a StringBuilder's or StringBuffer's (its receiver chain starts at such a
// variable or a `new StringBuilder(…)`), which builds a string for code, not a shown text.
function builderAppend(masked, at) {
  let cursor = at - 1;
  const skip = () => {
    while (cursor >= 0 && /\s/u.test(masked[cursor])) {
      cursor -= 1;
    }
  };
  skip();
  if (masked[cursor] !== ".") {
    return false;
  }
  for (;;) {
    cursor -= 1;
    skip();
    if (masked[cursor] === ")") {
      let depth = 0;
      for (; cursor >= 0; cursor -= 1) {
        if (masked[cursor] === ")") {
          depth += 1;
        } else if (masked[cursor] === "(") {
          depth -= 1;
          if (depth === 0) {
            break;
          }
        }
      }
      cursor -= 1;
      skip();
    }
    const name = /([\w$]+)$/u.exec(masked.slice(Math.max(0, cursor - 95), cursor + 1))?.[1] ?? "";
    if (name === "") {
      return false;
    }
    cursor -= name.length;
    skip();
    if (masked[cursor] === ".") {
      continue;
    }
    if (/^(StringBuilder|StringBuffer)$/u.test(name)) {
      return true;
    }
    return new RegExp(`\\b(StringBuilder|StringBuffer)\\s+${name.replace(/\$/gu, "\\$")}\\b`, "u").test(masked);
  }
}

// The calls of masked Java source that show their argument words: [{ name, at, open, positions }], positions null for
// every argument (JAVA_TEXT_CALLS) or the shown-text parameters of a wallet helper (javaTextHelpers).
function textCalls(masked, helpers) {
  const out = [];
  const call = /\b([A-Za-z_$][\w$]*)\s*\(/gu;
  for (let match = call.exec(masked); match !== null; match = call.exec(masked)) {
    const name = match[1];
    const open = match.index + match[0].length - 1;
    if (JAVA_TEXT_CALLS.includes(name)) {
      if (name !== "append" || !builderAppend(masked, match.index)) {
        out.push({ name, at: match.index, open, positions: null });
      }
    } else if (helpers.has(name)) {
      out.push({ name, at: match.index, open, positions: helpers.get(name) });
    }
  }
  return out;
}

// The methods declared in masked Java source with their String/CharSequence parameters and body span.
function javaMethods(masked) {
  const out = [];
  const head = /(?:^|[;{}])\s*(?:@[\w$.]+(?:\([^)]*\))?\s+)*(?:(?:public|private|protected|static|final|synchronized|abstract|native|default)\s+)*(?:<[^;{}()]*?>\s+)?([\w$.]+(?:<[^;{}()]*?>)?(?:\[\])*)\s+([\w$]+)\s*\(/gu;
  for (let match = head.exec(masked); match !== null; match = head.exec(masked)) {
    const [, type, name] = match;
    const open = match.index + match[0].length - 1;
    head.lastIndex = open;
    if (JAVA_NOT_A_TYPE.has(type) || JAVA_NOT_A_NAME.has(name)) {
      continue;
    }
    let depth = 0;
    let close = open;
    for (; close < masked.length; close += 1) {
      if (masked[close] === "(") {
        depth += 1;
      } else if (masked[close] === ")") {
        depth -= 1;
        if (depth === 0) {
          break;
        }
      }
    }
    const after = /^\s*(?:throws\s+[\w$.,\s]+?)?\s*\{/u.exec(masked.slice(close + 1, close + 256));
    if (after === null) {
      continue;
    }
    const bodyStart = close + after[0].length;
    let bodyEnd = bodyStart;
    for (depth = 0; bodyEnd < masked.length; bodyEnd += 1) {
      if (masked[bodyEnd] === "{") {
        depth += 1;
      } else if (masked[bodyEnd] === "}") {
        depth -= 1;
        if (depth === 0) {
          break;
        }
      }
    }
    const params = [];
    let part = "";
    depth = 0;
    for (const character of `${masked.slice(open + 1, close)},`) {
      if (character === "<") {
        depth += 1;
      } else if (character === ">") {
        depth -= 1;
      }
      if (character === "," && depth === 0) {
        params.push(part.replace(/@[\w$.]+(?:\([^)]*\))?|\bfinal\b/gu, "").trim());
        part = "";
      } else {
        part += character;
      }
    }
    const shown = [];
    params.forEach((param, index) => {
      const parts = /^(.+?)\s+([\w$]+)$/u.exec(param);
      if (parts !== null && JAVA_TEXT_TYPES.has(parts[1].replace(/\s+/gu, ""))) {
        shown.push([index, parts[2]]);
      }
    });
    out.push({ name, shown, bodyStart, bodyEnd });
  }
  return out;
}

// 2026-12-12 (A7-6 review, spec/14 §4): the wallet's own shown-text helpers (ScreenView.text, SecretActivity.button,
// BrowserActivity.text …): name → the argument positions whose String or CharSequence parameter the helper passes
// directly to a text call (JAVA_TEXT_CALLS or another such helper), found over all the given sources to a fixed point.
// Before, only the framework setters were checked, so text("Lock now", …) passed.
export function javaTextHelpers(sources) {
  const files = sources.map((text) => {
    const { masked, literalAt } = maskJava(text);
    return { masked, literalAt, methods: javaMethods(masked) };
  });
  const helpers = new Map();
  for (let changed = true; changed;) {
    changed = false;
    for (const { masked, literalAt, methods } of files) {
      const calls = textCalls(masked, helpers);
      for (const { name, shown, bodyStart, bodyEnd } of methods) {
        for (const [index, param] of shown) {
          if (helpers.get(name)?.has(index)) {
            continue;
          }
          const reaches = calls.some(({ at, open, positions }) => at > bodyStart && at < bodyEnd
            && callArgs(masked, literalAt, open).args.some(({ names }, position) =>
              (positions === null || positions.has(position)) && names.includes(param)));
          if (reaches) {
            helpers.set(name, new Set([...(helpers.get(name) ?? []), index]));
            changed = true;
          }
        }
      }
    }
  }
  return helpers;
}

// A literal's words: its escapes (\n, \u00e9) and format specifiers (%d, %1$s) are no words.
function hasWord(value) {
  return LETTER.test(value.replace(/\\(?:u+[0-9a-fA-F]{4}|.)/gu, " ")
    .replace(/%(?:\d+\$)?[-#+ 0,(<]*\d*(?:\.\d+)?[a-zA-Z%]/gu, " "));
}

// 2026-12-12 (A7-6, spec/14 §1, spec/15 §3.3 N24): the literals with a letter passed directly to a text call of the
// wallet's Java (JAVA_TEXT_CALLS, and the wallet's own shown-text helpers `helpers`, by default those of `text` itself):
// `setText("OK")`, `drawText("abc", …)`, `setTitle(on ? "On" : t)`, `setText(String.format("Lock %d", n))` or
// `text("Lock", 17, true, INK)` are fixed texts; `setText(texts.get("GO"))` (a catalogue key inside a nested call),
// `setText("")`, `drawText(n + ".", …)` and `button(label, "checkbox", …)` (a word key, not the shown parameter) are
// not. Comments are skipped. What this cannot see — a word kept in a variable or constant and passed by name, or
// carried on through a field, an Intent extra or a collection — is left to review; the keyboard's key marks
// (`KeyLayout.label`: the character itself, ⇧ ⌫ ⏎ ␣, 123 abc #+=) are returned, never passed.
export function javaTextViolations(text, helpers = javaTextHelpers([text])) {
  const { masked, literalAt } = maskJava(text);
  const out = [];
  for (const { name, open, positions } of textCalls(masked, helpers)) {
    callArgs(masked, literalAt, open).args.forEach(({ literals }, position) => {
      if (positions !== null && !positions.has(position)) {
        return;
      }
      for (const literal of literals) {
        if (hasWord(literal.value)) {
          out.push({ value: `${name}(… "${literal.value}" …)` });
        }
      }
    });
  }
  return out;
}

// Problems of one Android XML file (repository-relative `rel`): Hangul anywhere but the Korean label resource, and an
// android:label that is not a string resource (spec/15 §3.3 N24, spec/14 §1). (2026-12-12 A7-6: also any other string
// resource than app_name, any plurals or string-array, and any text attribute — android:text, hint, title, summary,
// description, contentDescription, tooltipText, subtitle — of the wallet's XML; the lab apps' XML only for Hangul.
// 2026-12-12 A7-6 review: also an `<item type="string|plurals|array|string-array">` resource and an `<array>`, and every
// text attribute of XML_TEXT_ATTRIBUTES in the android: or app: namespace; before, `<item type="string">` and
// android:entries, summaryOn/summaryOff, queryHint, prompt … passed.)
const XML_TEXT_ATTRIBUTES = ["text", "hint", "title", "titleCondensed", "summary", "summaryOn", "summaryOff",
  "description", "contentDescription", "tooltipText", "subtitle", "entries", "queryHint", "prompt", "textOn", "textOff",
  "dialogTitle", "dialogMessage", "positiveButtonText", "negativeButtonText", "stateDescription",
  "accessibilityPaneTitle", "error", "shortcutShortLabel", "shortcutLongLabel", "shortcutDisabledMessage",
  "roleDescription", "settingsActivityLabel"];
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
  const attribute = new RegExp(`\\b(android|app):(${XML_TEXT_ATTRIBUTES.join("|")})\\s*=\\s*"([^"]*)"`, "gu");
  for (const match of text.matchAll(attribute)) {
    out.push({ count: 1, first: `${match[1]}:${match[2]}="${match[3]}" is a fixed text` });
  }
  for (const match of text.matchAll(/<(string-array|plurals|string|array|item)(?=[\s>/])([^>]*)>/gu)) {
    const name = /\bname\s*=\s*"([^"]*)"/u.exec(match[2])?.[1] ?? "";
    const type = /\btype\s*=\s*"([^"]*)"/u.exec(match[2])?.[1] ?? "";
    if (match[1] === "item" && !/^(string|plurals|array|string-array)$/u.test(type)) {
      continue;
    }
    if (match[1] !== "string" || name !== "app_name") {
      const typed = match[1] === "item" ? ` type="${type}"` : "";
      out.push({ count: 1, first: `<${match[1]} name="${name}"${typed}> is a text resource other than app_name` });
    }
  }
  return out;
}

export function scan(repositoryRoot) {
  const files = [];
  for (const root of ROOTS) {
    walk(join(repositoryRoot, root), files);
  }
  const wallet = (rel) => rel.startsWith(ANDROID_MAIN_JAVA) && rel.endsWith(".java");
  // The wallet's shown-text helpers over all its Java, so a helper of one class called from another counts too.
  const helpers = javaTextHelpers(files.map((path) => relative(repositoryRoot, path).split(sep).join("/")).filter(wallet)
    .map((rel) => readFileSync(join(repositoryRoot, rel), "utf8")));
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
    if (wallet(rel)) {
      found.push(...javaTextViolations(text, helpers));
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
