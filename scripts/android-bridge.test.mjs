// scripts/android-bridge.test.mjs — the Android page bridge asset (spec/15 §7.2, §13; spec/05 §2.6 Android rows;
// 2026-12-05 A4-5). The assembly (one IIFE, the extension files byte for byte, one compatibility-mode token) and the
// assembled asset run in a VM "page" with a fake app listener object (WebView's addWebMessageListener object): the
// top-frame and page-URL guards, the port protocol, the compatibility modes, what reaches the app, and what a page
// that tampers with its own world can and cannot change.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import vm from "node:vm";

import {
  ASSET_ENTRY, BRIDGE_SOURCE, BridgeAssemblyError, COMPAT_TOKEN, INCLUDES, LISTENER_NAME, assembleBridge, checkAsset,
} from "./android-bridge.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
await import("../extension/src/shared.js");
const shared = globalThis.__YOUR_WALLET_SHARED__;

const ASSET = assembleBridge().text;
const ORIGIN = "https://dapp.example";
const ACCOUNT = `0x${"5a".repeat(20)}`;
const ACTIVATION = "ab".repeat(32);
const PORT_KEYS = ["namespace", "version", "kind", "port"];

// ---------------------------------------------------------------------------------------------------------------
// Assembly

test("the asset is bridge.js with each include line replaced by the extension file, byte for byte", () => {
  const { text, sources } = assembleBridge();
  const bridge = readFileSync(path.join(ROOT, BRIDGE_SOURCE), "utf8");
  let expected = bridge;
  for (const include of INCLUDES) {
    const source = readFileSync(path.join(ROOT, include), "utf8");
    assert.equal(sources.get(include), source);
    expected = expected.replace(new RegExp(`^[ \\t]*// @yw-include ${include.replaceAll(".", "\\.")}[ \\t]*\\n`, "mu"), source);
  }
  assert.equal(text, expected);
  assert.equal(text.split(COMPAT_TOKEN).length, 2, "the compatibility-mode token exactly once");
  assert.equal(text.includes("@yw-include"), false);
  // One script that compiles, and one IIFE: the last statement closes the bridge's own function.
  assert.doesNotThrow(() => new vm.Script(text));
  assert.match(text, /^\/\/ [^\n]*\n(?:\/\/[^\n]*\n)*\(function startYourWalletAndroidPage\(pageRoot\) \{\n/u);
  assert.ok(text.endsWith("}(globalThis));\n"));
  assert.equal(ASSET_ENTRY, "assets/yw-bridge.js");
  assert.deepEqual(checkAsset(Buffer.from(text, "utf8")), []);
  assert.equal(checkAsset(Buffer.from(`${text}\n`, "utf8")).length, 1);
  assert.equal(checkAsset(Buffer.from(text.replace("use strict", "use strict "), "utf8")).length, 1);
});

/** A copy of the four sources in a temp folder, `edit`ed, assembled there. */
function assembleEdited(edit) {
  const dir = mkdtempSync(path.join(tmpdir(), "yw-bridge-"));
  try {
    for (const file of [BRIDGE_SOURCE, ...INCLUDES, "extension/src/content.js"]) {
      mkdirSync(path.join(dir, path.dirname(file)), { recursive: true });
      writeFileSync(path.join(dir, file), readFileSync(path.join(ROOT, file)));
    }
    const files = {
      read: (file) => readFileSync(path.join(dir, file)),
      write: (file, bytes) => writeFileSync(path.join(dir, file), bytes),
    };
    edit(files);
    return assembleBridge(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function editText(files, file, change) {
  files.write(file, change(files.read(file).toString("utf8")));
}

test("the assembly fails on anything but the three includes, in order, once each, from clean sources", () => {
  assert.doesNotThrow(() => assembleEdited(() => {}));
  // The include line of `file` as bridge.js has it (its own indentation).
  const bridge = readFileSync(path.join(ROOT, BRIDGE_SOURCE), "utf8");
  const include = (file) => bridge.split("\n").find((line) => line.endsWith(`// @yw-include ${file}`));
  const indented = (file) => `    // @yw-include ${file}`;
  const cases = [
    ["a missing include", (f) => editText(f, BRIDGE_SOURCE, (t) => t.replace(`${include(INCLUDES[2])}\n`, "")), /expected/u],
    ["a duplicate include", (f) => editText(f, BRIDGE_SOURCE, (t) => t.replace(include(INCLUDES[1]),
      `${include(INCLUDES[1])}\n${include(INCLUDES[1])}`)), /expected/u],
    ["includes out of order", (f) => editText(f, BRIDGE_SOURCE, (t) => t.replace(`${include(INCLUDES[0])}\n${include(INCLUDES[1])}`,
      `${include(INCLUDES[1])}\n${include(INCLUDES[0])}`)), /expected/u],
    ["another extension file", (f) => editText(f, BRIDGE_SOURCE, (t) => t.replace(include(INCLUDES[1]),
      `${include(INCLUDES[1])}\n${indented("extension/src/content.js")}`)), /expected/u],
    ["a malformed include line", (f) => editText(f, BRIDGE_SOURCE, (t) => t.replace("(function startYourWalletAndroidPage",
      "// see @yw-include below\n(function startYourWalletAndroidPage")), /is not an include line/u],
    ["a second token", (f) => editText(f, BRIDGE_SOURCE, (t) => t.replace("const COMPAT_MODES",
      `const again = "${COMPAT_TOKEN}";\n  const COMPAT_MODES`)), /exactly once/u],
    ["no token", (f) => editText(f, BRIDGE_SOURCE, (t) => t.replace(`"${COMPAT_TOKEN}"`, `"off,off,off"`)), /exactly once/u],
    ["a token in a source", (f) => editText(f, INCLUDES[2], (t) => `// ${COMPAT_TOKEN}\n${t}`), /contains/u],
    ["a CR in a source", (f) => editText(f, INCLUDES[0], (t) => t.replace("\n", "\r\n")), /has a CR/u],
    ["a BOM", (f) => f.write(INCLUDES[1], Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), f.read(INCLUDES[1])])), /BOM/u],
    ["no final newline", (f) => editText(f, INCLUDES[2], (t) => t.slice(0, -1)), /newline/u],
    ["not UTF-8", (f) => f.write(INCLUDES[0], Buffer.concat([f.read(INCLUDES[0]), Buffer.from([0xff, 0x0a])])), /not UTF-8/u],
    // A source that already holds another source's text: the asset would not hold that one exactly once.
    ["a source twice", (f) => f.write(INCLUDES[2], Buffer.concat([f.read(INCLUDES[0]), f.read(INCLUDES[2])])), /exactly once/u],
  ];
  for (const [name, edit, pattern] of cases) {
    assert.throws(() => assembleEdited(edit), (error) => error instanceof BridgeAssemblyError && pattern.test(error.message), name);
  }
});

// ---------------------------------------------------------------------------------------------------------------
// The asset in a page

class TestEvent {
  constructor(type, init = {}) {
    this.type = type;
    this.detail = init.detail;
    this.immediatePropagationStopped = false;
  }

  stopImmediatePropagation() {
    this.immediatePropagationStopped = true;
  }
}

const settle = async (turns = 8) => {
  for (let turn = 0; turn < turns; turn += 1) {
    await new Promise((resolve) => setImmediate(resolve));
  }
};

let seed = 7;
let clock = 1_700_000_000_000;

/**
 * One document. `app` is the fake listener object WebView injects (`listener: false` = none); its `sent` are the
 * strings the page posted to the app, `send(value)` is the app's `replyProxy.postMessage` back.
 */
function page({ href = `${ORIGIN}/login`, top = true, modes = null, listener = true, configurable = true, before = null } = {}) {
  const windowListeners = new Map();
  const documentListeners = new Map();
  const dispatched = [];
  const url = new URL(href);
  const app = { sent: [], listeners: [] };
  // This document's own timers, run by `tick` (no shared mock clock between documents or tests).
  const timers = new Map();
  let timerId = 0;
  let elapsed = 0;
  const global = {
    Event: TestEvent,
    CustomEvent: TestEvent,
    // Per document, so a page that replaces Date.now changes only its own.
    Date: class TestDate extends Date {
      static now() {
        return clock;
      }
    },
    TextEncoder,
    URL,
    setTimeout: (callback, milliseconds) => {
      timers.set(++timerId, { at: elapsed + milliseconds, callback });
      return timerId;
    },
    clearTimeout: (handle) => timers.delete(handle),
    crypto: {
      getRandomValues(bytes) {
        for (let index = 0; index < bytes.length; index += 1) {
          seed = (Math.imul(seed, 1_103_515_245) + 12_345) >>> 0;
          bytes[index] = seed >>> 24;
        }
        return bytes;
      },
    },
    location: { href: url.href, origin: url.origin, protocol: url.protocol, hostname: url.hostname },
    document: {
      addEventListener(type, callback, options) {
        documentListeners.set(type, [...(documentListeners.get(type) ?? []), { callback, options }]);
      },
    },
  };
  global.addEventListener = (type, callback, options) => {
    const capture = options === true || options?.capture === true;
    windowListeners.set(type, [...(windowListeners.get(type) ?? []), { callback, capture }]);
  };
  global.dispatchEvent = (event) => {
    dispatched.push(event);
    const current = windowListeners.get(event.type) ?? [];
    for (const entry of [...current.filter((item) => item.capture), ...current.filter((item) => !item.capture)]) {
      entry.callback.call(global, event);
      if (event.immediatePropagationStopped) {
        break;
      }
    }
    return true;
  };
  // window.postMessage: delivered later, as a `message` event of this window, the data cloned into the page realm
  // (the browser's structured clone: the page realm's own JSON.parse, taken before any page script can replace it).
  // `posted` records every window post with its target origin; `doc.misroute` (set by a test) delivers the posts made
  // while it is set as if another window (`source`) or another origin (`origin`) had sent them.
  const posted = [];
  const doc = { misroute: null };
  global.postMessage = (message, targetOrigin) => {
    posted.push({ message, targetOrigin });
    assert.equal(targetOrigin, url.origin);
    const json = JSON.stringify(message);
    const misroute = doc.misroute;
    setImmediate(() => {
      const event = new TestEvent("message");
      event.source = misroute?.source ?? pageGlobal;
      event.origin = misroute?.origin ?? url.origin;
      event.data = cloneIntoPage(json);
      global.dispatchEvent(event);
    });
  };
  const context = vm.createContext(global);
  const cloneIntoPage = vm.runInContext("JSON.parse", context);
  const pageGlobal = vm.runInContext("globalThis", context);
  context.top = top ? context : {};
  if (listener) {
    const object = {
      postMessage(text) {
        // WebView's JS object takes a string (or an ArrayBuffer, which the bridge never sends).
        assert.equal(typeof text, "string");
        app.sent.push(text);
      },
      addEventListener(type, callback) {
        assert.equal(type, "message");
        app.listeners.push(callback);
      },
    };
    Object.defineProperty(context, LISTENER_NAME, { value: object, configurable, enumerable: true, writable: true });
  }
  if (before !== null) {
    vm.runInContext(before, context);
  }
  const source = modes === null ? ASSET : ASSET.replace(COMPAT_TOKEN, modes);
  vm.runInContext(source, context, { filename: ASSET_ENTRY });
  return Object.assign(doc, {
    context,
    posted,
    app,
    dispatched,
    windowListeners,
    documentListeners,
    messages: () => app.sent.map((text) => JSON.parse(text)),
    send(value) {
      const data = typeof value === "string" ? value : JSON.stringify(value);
      for (const callback of app.listeners) {
        callback({ data });
      }
    },
    run: (code) => vm.runInContext(code, context),
    tick(milliseconds) {
      elapsed += milliseconds;
      for (const [id, timer] of [...timers].sort((a, b) => a[1].at - b[1].at)) {
        if (timer.at <= elapsed && timers.delete(id)) {
          timer.callback();
        }
      }
    },
  });
}

const header = { namespace: "your-wallet", version: 1 };
const wrap = (port, message) => ({ ...header, kind: "port-message", port, message });

/** Answers the last `port-open` with `activated`; returns the port id. */
function activate(doc, activationNonce = ACTIVATION) {
  const open = doc.messages().filter((message) => message.kind === "port-open").at(-1);
  doc.send(wrap(open.port, { ...header, kind: "activated", activationNonce }));
  return open.port;
}

function request(doc, method, params) {
  const result = doc.context.ethereum.request(doc.run(`(${JSON.stringify(params === undefined ? { method } : { method, params })})`));
  result.catch(() => {});
  return result;
}

const lastRequest = (doc) => doc.messages().filter((message) => message.kind === "request").at(-1);

test("an https top document gets the provider; the page sees no bridge global and no listener object", async () => {
  const doc = page();
  await settle();
  assert.equal(typeof doc.context.ethereum, "object");
  for (const name of ["__YOUR_WALLET_SHARED__", "__YOUR_WALLET_CONTENT_CORE__", LISTENER_NAME]) {
    assert.equal(Object.hasOwn(doc.context, name), false, name);
    assert.equal(doc.run(`typeof ${name}`), "undefined", name);
  }
  // Nothing goes to the app until the page asks for something.
  assert.deepEqual(doc.app.sent, []);
  assert.equal(doc.app.listeners.length, 1);
  // EIP-6963 announced, under the wallet's own name (all compatibility modes off).
  const announced = doc.dispatched.filter((event) => event.type === "eip6963:announceProvider");
  assert.equal(announced.length, 1);
  assert.equal(announced[0].detail.info.name, "Your Wallet (EVM)");
  // The bridge's own listeners are capture listeners.
  assert.equal(doc.windowListeners.get("message").some((entry) => entry.capture), true);
  assert.equal(doc.windowListeners.get("pagehide").every((entry) => entry.capture), true);
  // 2026-12-05 A4-7 (spec/15 §18 104 (8)): no document listener at all; before, a capture `freeze` listener.
  assert.equal(doc.documentListeners.size, 0);
});

test("eth_requestAccounts end to end: port-open, activated, the request, the response", async () => {
  const doc = page();
  await settle();
  const accounts = request(doc, "eth_requestAccounts");
  await settle();
  const [open] = doc.messages();
  assert.deepEqual(Object.keys(open), PORT_KEYS);
  assert.equal(open.kind, "port-open");
  assert.match(open.port, /^[0-9a-f]{32}$/u);
  const port = activate(doc);
  await settle();
  const sent = lastRequest(doc);
  // Exactly the extension's content → background request: no origin, tab, frame or URL from the page world.
  assert.deepEqual(Object.keys(sent), ["namespace", "version", "kind", "activationNonce", "id", "method", "params"]);
  const parsed = shared.parseContentMessage(sent, ACTIVATION);
  assert.equal(parsed.method, "eth_requestAccounts");
  assert.equal(parsed.compatMode, "off");
  doc.send(wrap(port, { ...header, kind: "response", activationNonce: ACTIVATION, id: sent.id, result: [ACCOUNT] }));
  await settle();
  assert.equal(JSON.stringify(await accounts), JSON.stringify([ACCOUNT]));
  assert.equal(doc.context.ethereum.selectedAddress, ACCOUNT);
});

test("the compatibility modes come only from the registration token; any other form is off", async () => {
  const doc = page({ modes: "metamask,phantom,unisat" });
  await settle();
  assert.equal(doc.context.ethereum.isMetaMask, true);
  void request(doc, "eth_chainId");
  await settle();
  activate(doc);
  await settle();
  assert.equal(lastRequest(doc).compatMode, "metamask");

  for (const modes of [null, "metamask,phantom", "metamask,phantom,unisat,", "MetaMask,off,off", " metamask,off,off", ""]) {
    const off = page({ modes });
    await settle();
    assert.equal(off.context.ethereum.isMetaMask, false, String(modes));
    assert.equal(off.dispatched.find((event) => event.type === "eip6963:announceProvider").detail.info.name, "Your Wallet (EVM)");
    void request(off, "eth_chainId");
    await settle();
    activate(off);
    await settle();
    assert.equal(Object.hasOwn(lastRequest(off), "compatMode"), false, String(modes));
  }
});

test("a frame, an unsupported page or a missing listener object installs nothing", async () => {
  const pages = [
    { top: false },
    { top: false, href: "http://localhost:5173/" },
    { href: "http://dapp.example/" },
    { href: "http://192.168.0.10/" },
    { href: "https://[::1]/" },
    { href: "https://user:pw@dapp.example/" },
    { href: "https://bad_host!.example/".replace("!", "%21") },
    { href: "data:text/html,x" },
    { href: "file:///sdcard/x.html" },
    { href: "https://dapp.example:0/" },
    { listener: false },
  ];
  for (const options of pages) {
    const doc = page(options);
    await settle();
    const label = JSON.stringify(options);
    assert.equal(doc.context.ethereum, undefined, label);
    assert.equal(doc.windowListeners.size, 0, label);
    assert.equal(doc.documentListeners.size, 0, label);
    assert.equal(doc.dispatched.length, 0, label);
    assert.deepEqual(doc.app.sent, [], label);
    assert.equal(doc.app.listeners.length, 0, label);
    for (const name of ["__YOUR_WALLET_SHARED__", "__YOUR_WALLET_CONTENT_CORE__"]) {
      assert.equal(Object.hasOwn(doc.context, name), false, label);
    }
    // 2026-12-05 A4-5 review: the listener object is gone there too (before, a frame and an unsupported page kept it), so
    // such a document has no channel at all; :browser still drops what a frame or a refused origin sends.
    assert.equal(Object.hasOwn(doc.context, LISTENER_NAME), false, label);
    assert.equal(doc.run(`typeof ${LISTENER_NAME}`), "undefined", label);
  }
  // A listener object WebView made non-configurable stays (nothing else is installed).
  for (const options of [{ top: false, configurable: false }, { href: "http://dapp.example/", configurable: false }]) {
    const doc = page(options);
    assert.equal(doc.context.ethereum, undefined);
    assert.equal(Object.hasOwn(doc.context, LISTENER_NAME), true);
  }
  // http on a loopback name installs, as in the extension (spec/05 §2.4; the localhost toggle is :browser's).
  for (const href of ["http://localhost:5173/", "http://127.0.0.1:5173/"]) {
    assert.equal(typeof page({ href }).context.ethereum, "object", href);
  }
  // A listener object that is not one.
  for (const value of ["null", "1", "({ postMessage() {} })", "({ addEventListener() {} })"]) {
    const doc = page({ listener: false, before: `globalThis.${LISTENER_NAME} = ${value};` });
    assert.equal(doc.context.ethereum, undefined, value);
    assert.equal(Object.hasOwn(doc.context, LISTENER_NAME), false, value);
  }
});

test("a listener object the page cannot delete: the bridge still installs", async () => {
  const doc = page({ configurable: false });
  await settle();
  assert.equal(typeof doc.context.ethereum, "object");
  assert.equal(Object.hasOwn(doc.context, LISTENER_NAME), true);
});

test("the asset run again in the same document installs nothing more", async () => {
  const doc = page();
  await settle();
  const ethereum = doc.context.ethereum;
  const listeners = doc.windowListeners.get("message").length;
  doc.run(ASSET);
  await settle();
  assert.equal(doc.context.ethereum, ethereum);
  assert.equal(doc.windowListeners.get("message").length, listeners);
  assert.equal(doc.app.listeners.length, 1);
});

test("the app's answers count only for the current port, in exactly the wrapped form", async () => {
  const doc = page();
  await settle();
  const first = request(doc, "eth_chainId");
  await settle();
  const open = doc.messages()[0];
  const stale = "1f".repeat(16);
  // Not for this port, not a string, not JSON, extra keys, wrong namespace: all dropped (still CONNECTING).
  for (const value of [
    wrap(stale, { ...header, kind: "activated", activationNonce: ACTIVATION }),
    { ...wrap(open.port, { ...header, kind: "activated", activationNonce: ACTIVATION }), origin: ORIGIN },
    { ...wrap(open.port, { ...header, kind: "activated", activationNonce: ACTIVATION }), namespace: "other" },
    { ...wrap(open.port, { ...header, kind: "activated", activationNonce: ACTIVATION }), version: 2 },
    { ...header, kind: "activated", activationNonce: ACTIVATION },
    "{not json",
    `[${JSON.stringify(wrap(open.port, { ...header, kind: "activated", activationNonce: ACTIVATION }))}]`,
  ]) {
    doc.send(value);
  }
  for (const callback of doc.app.listeners) {
    callback({ data: { ...wrap(open.port, { ...header, kind: "activated", activationNonce: ACTIVATION }) } });
  }
  await settle();
  assert.equal(doc.messages().filter((message) => message.kind === "request").length, 0);
  // A port-closed of another port changes nothing either.
  doc.send({ ...header, kind: "port-closed", port: stale });
  await settle();
  activate(doc);
  await settle();
  assert.equal(doc.messages().filter((message) => message.kind === "request").length, 1);

  // The app closes the port: the pending request fails 4900 and the next request opens a new port.
  doc.send({ ...header, kind: "port-closed", port: open.port });
  await assert.rejects(first, (error) => error.code === 4900);
  // A late answer of the closed port is dropped.
  doc.send(wrap(open.port, { ...header, kind: "activated", activationNonce: ACTIVATION }));
  clock += 1_000;
  const second = request(doc, "eth_chainId");
  await settle();
  const opens = doc.messages().filter((message) => message.kind === "port-open");
  assert.equal(opens.length, 2);
  assert.notEqual(opens[1].port, open.port);
  // The closed port's answers do not reach the new one.
  doc.send(wrap(open.port, { ...header, kind: "activated", activationNonce: ACTIVATION }));
  await settle();
  assert.equal(doc.messages().filter((message) => message.kind === "request").length, 1);
  activate(doc, "cd".repeat(32));
  await settle();
  const sent = lastRequest(doc);
  assert.equal(sent.activationNonce, "cd".repeat(32));
  doc.send(wrap(opens[1].port, { ...header, kind: "response", activationNonce: "cd".repeat(32), id: sent.id, result: "0x1" }));
  assert.equal(await second, "0x1");
});

test("a connect the app never answers times out after 5 s and closes its port", async () => {
  const doc = page();
  await settle();
  const pending = request(doc, "eth_chainId");
  await settle();
  const open = doc.messages()[0];
  doc.tick(4_999);
  assert.equal(doc.messages().length, 1);
  doc.tick(1);
  await assert.rejects(pending, (error) => error.code === 4900);
  const close = doc.messages().at(-1);
  assert.deepEqual(close, { ...header, kind: "port-close", port: open.port });
  // Its late `activated` reaches nothing.
  doc.send(wrap(open.port, { ...header, kind: "activated", activationNonce: ACTIVATION }));
  await settle();
  assert.equal(doc.messages().length, 2);
});

test("over-limit, unknown and Bitcoin-off requests are answered in the page and never reach the app", async () => {
  const doc = page();
  await settle();
  const huge = request(doc, "eth_call", [{ data: `0x${"00".repeat(600_000)}` }, "latest"]);
  const unknown = request(doc, "eth_sign", ["0x00", "0x00"]);
  const bitcoin = request(doc, "btc_requestAccounts");
  await settle();
  await assert.rejects(huge, (error) => error.code === -32600);
  await assert.rejects(unknown, (error) => error.code === 4200);
  await assert.rejects(bitcoin, (error) => error.code === 4200);
  assert.deepEqual(doc.app.sent, []);
});

// 2026-12-05 A4-7 (spec/15 §7.5, §18 104 (8)): was "only the browser's own pagehide or freeze closes the port"; a frozen
// page (WebView freezes a hidden one after 60 s, as behind every approval window) keeps its port and its requests.
test("the page's lifecycle: only the browser's own pagehide closes the port; a freeze does not", async () => {
  const doc = page();
  await settle();
  const pending = request(doc, "eth_chainId");
  let settled = false;
  pending.then(() => { settled = true; }, () => { settled = true; });
  await settle();
  const port = activate(doc);
  await settle();
  const before = doc.app.sent.length;
  doc.run(`dispatchEvent(new Event("pagehide"))`);
  await settle();
  assert.equal(doc.app.sent.length, before);
  assert.equal(settled, false);
  assert.equal(doc.documentListeners.size, 0);
  doc.run(`{ const event = new Event("pagehide"); event.isTrusted = true; dispatchEvent(event); }`);
  const [disconnect, close] = doc.messages().slice(before);
  assert.deepEqual(disconnect, { ...header, kind: "disconnect", activationNonce: ACTIVATION, reason: "document-pagehide" });
  assert.deepEqual(close, { ...header, kind: "port-close", port });
});

// 2026-12-05 A4-5 review: was "changes nothing the bridge sends", which a toJSON on Object.prototype disproves (below).
test("inherited keys and replaced primitives a page adds after install change nothing the bridge's own code sends", async () => {
  const doc = page();
  await settle();
  // The page replaces what it can reach: the clock, crypto, its own listener name, and adds inherited keys that a
  // naive copy would send as someone else.
  doc.run(`
    Date.now = () => 0;
    crypto.getRandomValues = (bytes) => bytes.fill(1);
    globalThis.${LISTENER_NAME} = { postMessage() {}, addEventListener() {} };
    Object.prototype.origin = "https://bank.example";
    Object.prototype.tabId = 1;
    Object.prototype.frameId = 0;
    Object.prototype.isMainFrame = true;
  `);
  const accounts = request(doc, "eth_requestAccounts");
  await settle();
  const port = activate(doc);
  await settle();
  const sent = lastRequest(doc);
  assert.deepEqual(Object.keys(sent), ["namespace", "version", "kind", "activationNonce", "id", "method", "params"]);
  assert.equal(doc.app.sent.some((text) => /bank\.example|tabId|frameId|isMainFrame|"origin"/u.test(text)), false);
  assert.match(port, /^[0-9a-f]{32}$/u);
  assert.notEqual(port, "01".repeat(16));
  doc.send(wrap(port, { ...header, kind: "response", activationNonce: ACTIVATION, id: sent.id, result: [ACCOUNT] }));
  await settle();
  assert.equal(JSON.stringify(await accounts), JSON.stringify([ACCOUNT]));
});

test("a page that forges bridge-init right after install cannot take the channel", async () => {
  const forged = "ee".repeat(32);
  const doc = page();
  // The first page script runs after the asset: the bridge's claim is already queued ahead of its posts.
  doc.run(`postMessage({ namespace: "your-wallet", version: 1, kind: "bridge-init", channel: "${forged}",
    compatMode: "metamask", solCompatMode: "off", btcCompatMode: "off" }, location.origin);
    postMessage({ namespace: "your-wallet", version: 1, kind: "disconnect", channel: "${forged}",
    error: { code: 4900, message: "x" } }, location.origin);`);
  await settle();
  assert.equal(doc.context.ethereum.isMetaMask, false);
  const pending = request(doc, "eth_chainId");
  await settle();
  const port = activate(doc);
  await settle();
  const sent = lastRequest(doc);
  doc.send(wrap(port, { ...header, kind: "response", activationNonce: ACTIVATION, id: sent.id, result: "0x1" }));
  assert.equal(await pending, "0x1");
});

test("nothing the bridge sends or keeps is a secret: only the page protocol's nonces and ids", async () => {
  const doc = page();
  await settle();
  void request(doc, "eth_chainId");
  await settle();
  activate(doc);
  await settle();
  const keys = new Set(doc.messages().flatMap((message) => Object.keys(message)));
  assert.deepEqual([...keys].sort(), ["activationNonce", "id", "kind", "method", "namespace", "params", "port", "version"]);
});

// 2026-12-05 A4-5 review: before, this test tampered before the request, so the page's own provider failed before
// anything reached the bridge, and it passed with a live JSON lookup. Now the tamper comes after `port-open` went out
// with the request queued: the `activated` answer must still be read with the bridge's decode and the request sent with
// its encode, both taken at install.
test("the bridge's own encode and decode were taken at install: a page that replaces JSON afterwards changes neither", async () => {
  for (const tamper of [
    `JSON.stringify = () => '{"origin":"https://bank.example"}';`,
    `JSON.parse = () => ({ kind: "activated", origin: "https://bank.example" });`,
    `JSON.stringify = (value) => '{"namespace":"your-wallet","version":1,"kind":"port-open","port":"' + "2".repeat(32) + '"}';`,
  ]) {
    const doc = page();
    await settle();
    void request(doc, "eth_requestAccounts");
    await settle();
    assert.deepEqual(doc.messages().map((message) => message.kind), ["port-open"], tamper);
    doc.run(tamper);
    activate(doc);
    await settle();
    assert.equal(doc.app.sent.length, 2, tamper);
    const sent = JSON.parse(doc.app.sent[1]);
    assert.deepEqual(Object.keys(sent), ["namespace", "version", "kind", "activationNonce", "id", "method", "params"], tamper);
    assert.equal(sent.kind, "request", tamper);
    assert.equal(sent.method, "eth_requestAccounts", tamper);
    assert.equal(sent.activationNonce, ACTIVATION, tamper);
  }
});

test("the bridge's clock was taken at install: a page that replaces Date.now cannot skip the 250 ms reconnect wait", async () => {
  const doc = page();
  await settle();
  const first = request(doc, "eth_chainId");
  await settle();
  const [open] = doc.messages();
  doc.send({ ...header, kind: "port-closed", port: open.port });
  await assert.rejects(first, (error) => error.code === 4900);
  // A clock far ahead would make the bridge reconnect at once if it read the page's Date.now.
  doc.run("Date.now = () => 9e15;");
  void request(doc, "eth_chainId");
  await settle();
  const opens = () => doc.messages().filter((message) => message.kind === "port-open").length;
  assert.equal(opens(), 1);
  doc.tick(249);
  assert.equal(opens(), 1);
  doc.tick(1);
  assert.equal(opens(), 2);
});

// 2026-12-05 A4-5 review: the bridge's encode is JSON.stringify, which asks a value's toJSON through its prototype
// chain, so a page that adds Object.prototype.toJSON chooses the whole text of every bridge message: keys, kind and port
// alike. This test documents it. An `origin` key in such a text means nothing: :browser takes the origin from WebView's
// sourceOrigin and isMainFrame only, doc_host reads port-open and port-close by their exact key set with a 32-hex port
// and drops anything else (A4-7, spec/15 §18 102 (9)), and the router reads every other message by its exact key set
// (spec/15 §7.6).
test("a toJSON the page puts on Object.prototype chooses the text the bridge sends; the filters are the app's", async () => {
  const doc = page();
  await settle();
  void request(doc, "eth_chainId");
  await settle();
  assert.deepEqual(doc.messages().map((message) => message.kind), ["port-open"]);
  const forged = { namespace: "your-wallet", version: 1, kind: "port-open", port: "2".repeat(32), origin: "https://bank.example" };
  doc.run(`Object.prototype.toJSON = () => (${JSON.stringify(forged)});`);
  // The connect times out: the bridge's own `port-close` goes out as the page's text.
  doc.tick(5_000);
  assert.equal(doc.app.sent.length, 2);
  assert.deepEqual(JSON.parse(doc.app.sent[1]), forged);
});

test("page messages from another window or another origin never reach the bridge; its claim names this origin", async () => {
  const doc = page();
  await settle();
  const claims = doc.posted.filter(({ message }) => message.kind === "bridge-claim");
  assert.equal(claims.length, 1);
  assert.equal(claims[0].targetOrigin, ORIGIN);
  assert.equal(doc.posted.every(({ targetOrigin }) => targetOrigin === ORIGIN), true);
  // A well-formed request with the right channel nonce (the provider's own), delivered as if another window (a frame,
  // an opener) or another origin had posted it: nothing reaches the app and the page gets no answer.
  for (const misroute of [{ source: {} }, { origin: "https://evil.example" }, { origin: "null" }, { source: {}, origin: "https://evil.example" }]) {
    const other = page();
    await settle();
    other.misroute = misroute;
    let answered = false;
    request(other, "eth_requestAccounts").then(() => { answered = true; }, () => { answered = true; });
    await settle();
    other.misroute = null;
    const label = JSON.stringify(misroute);
    assert.deepEqual(other.app.sent, [], label);
    assert.equal(answered, false, label);
    // The same request from this window and origin does go through.
    void request(other, "eth_chainId");
    await settle();
    assert.deepEqual(other.messages().map((message) => message.kind), ["port-open"], label);
  }
});
