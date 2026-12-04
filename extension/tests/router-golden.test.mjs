// spec/05 §2.8, §10.3 and spec/15 §7.6 (2026-12-05 A4-3): the background router's constants,
// error texts and behaviour scenarios in native-host/v1-router.golden.json. The Android document
// router (yw-engine `browser::router`) runs the same scenarios in
// crates/yw-engine/tests/browser_router.rs, so the two routers cannot drift apart.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

import "../src/shared.js";
import "../src/background-core.js";

const shared = globalThis.__YOUR_WALLET_SHARED__;
const core = globalThis.__YOUR_WALLET_BACKGROUND_CORE__;
const golden = JSON.parse(await readFile(new URL("../native-host/v1-router.golden.json", import.meta.url), "utf8"));
const BASE_TIME = 1_700_000_000_000;
const EXTENSION_ID = "abcdefghijklmnopabcdefghijklmnop";

const idHex = (n) => n.toString(16).padStart(32, "0");
const idNumber = (hex) => Number.parseInt(hex, 16);

function errorKey(error) {
  for (const [key, value] of Object.entries(golden.errors)) {
    if (value.code === error.code && value.message === error.message) return key;
  }
  return `?${error.code}/${error.message}`;
}

// One router with scripted time, a native side that records every frame and a token log in
// call order.
function harness() {
  let now = BASE_TIME;
  let fallback = 1;
  let down = false;
  let receiveNative = null;
  let inSequence = 0;
  let nextId = 1;
  const timers = [];
  const log = [];
  const docs = new Map();
  const sentRequests = new Map();
  const router = new core.BackgroundRouter({
    profileInstallId: "a".repeat(64),
    extensionId: EXTENSION_ID,
    randomHex: () => (fallback++).toString(16).padStart(64, "0"),
    now: () => now,
    setTimer: (callback, milliseconds) => {
      const timer = { callback, due: now + milliseconds, order: timers.length, active: true };
      timers.push(timer);
      return timer;
    },
    clearTimer: (timer) => {
      timer.active = false;
    },
    nativeFactory: ({ onMessage }) => {
      if (down) throw new Error("native host unavailable");
      receiveNative = onMessage;
      return {
        send: (message) => {
          if (message.kind === "request") {
            sentRequests.set(idNumber(message.requestId), message);
            const compat = message.context.compatMode === undefined ? "" : `:${message.context.compatMode}`;
            log.push(`native:request:${idNumber(message.requestId)}:${message.route}${compat}`);
          } else {
            log.push(`native:cancel:${idNumber(message.requestId)}:${message.reason}`);
          }
        },
        disconnect: () => {}
      };
    }
  });

  const deliver = (doc) => (message) => {
    if (message.kind === "activated") {
      docs.get(doc).nonce = message.activationNonce;
      log.push(`activated:${doc}`);
    } else if (message.kind === "response") {
      log.push(Object.hasOwn(message, "result")
        ? `result:${doc}:${idNumber(message.id)}`
        : `error:${doc}:${idNumber(message.id)}:${errorKey(message.error)}`);
    } else if (message.kind === "event") {
      log.push(`event:${doc}:${message.event}`);
    } else {
      log.push(`?${message.kind}`);
    }
  };

  const connect = (doc) => {
    const entry = { nonce: null, handle: null };
    docs.set(doc, entry);
    entry.handle = router.attachContent({
      sender: {
        tab: { id: doc, incognito: false },
        frameId: 0,
        documentId: `document-${doc}`,
        documentLifecycle: "active",
        origin: "https://dapp.example",
        url: "https://dapp.example/"
      },
      postMessage: deliver(doc),
      disconnect: () => log.push(`closed:${doc}`)
    });
    if (entry.handle === null) log.push(`closed:${doc}`);
  };

  const send = (doc, message) => {
    const entry = docs.get(doc);
    if (entry && entry.handle) entry.handle.receive(message);
  };

  const nativeMessage = (body) => {
    inSequence += 1;
    const sessionId = [...sentRequests.values()][0].sessionId;
    receiveNative({ namespace: "your-wallet", version: 1, role: "native-host", sessionId, sequence: inSequence, ...body });
  };

  const respond = (id, stale = false) => {
    const request = sentRequests.get(id);
    nativeMessage({
      kind: "response",
      requestSequence: request.sequence + (stale ? 1000 : 0),
      activationNonce: request.activationNonce,
      requestId: request.requestId,
      result: "0x1"
    });
  };

  const params = (step) => {
    if (step.fill?.kind === "string") return ["a".repeat(step.fill.n)];
    if (step.fill?.kind === "array") return new Array(step.fill.n).fill(0);
    return step.params ?? [];
  };

  const request = (step, doc, id) => {
    const message = {
      namespace: "your-wallet",
      version: 1,
      kind: "request",
      activationNonce: docs.get(doc)?.nonce,
      id: idHex(id),
      method: step.method,
      params: params(step)
    };
    if (step.compatMode !== undefined) message.compatMode = step.compatMode;
    send(doc, message);
    if (step.respond && sentRequests.has(id) && log.at(-1)?.startsWith("native:request:")) respond(id);
  };

  const substitute = (value, doc) => {
    if (value === "$nonce") return docs.get(doc).nonce;
    if (value === "$other") return "f".repeat(64);
    if (Array.isArray(value)) return value.map((item) => substitute(item, doc));
    if (value !== null && typeof value === "object") {
      return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, substitute(item, doc)]));
    }
    return value;
  };

  const advance = (milliseconds) => {
    now += milliseconds;
    for (;;) {
      const due = timers.filter((timer) => timer.active && timer.due <= now)
        .sort((a, b) => a.due - b.due || a.order - b.order)[0];
      if (due === undefined) break;
      due.active = false;
      due.callback();
    }
  };

  // Runs one step; returns one token list per repetition (doc ranges times `repeat`).
  const run = (step) => {
    const results = [];
    const record = (doc, id, action) => {
      const from = log.length;
      action();
      results.push({ doc, id, tokens: log.slice(from) });
    };
    const range = step.docs ? Array.from({ length: step.docs[1] - step.docs[0] + 1 }, (_, i) => step.docs[0] + i) : [step.doc];
    switch (step.op) {
      case "connect":
        for (const doc of range) record(doc, null, () => connect(doc));
        break;
      case "request":
        for (const doc of range) {
          for (let i = 0; i < (step.repeat ?? 1); i += 1) {
            const id = step.id ?? nextId++;
            record(doc, id, () => request(step, doc, id));
          }
        }
        break;
      case "cancel":
        record(step.doc, step.id, () => send(step.doc, {
          namespace: "your-wallet", version: 1, kind: "cancel", activationNonce: docs.get(step.doc).nonce,
          id: idHex(step.id), reason: "page-cancel"
        }));
        break;
      case "disconnect":
        record(step.doc, null, () => send(step.doc, {
          namespace: "your-wallet", version: 1, kind: "disconnect", activationNonce: docs.get(step.doc).nonce,
          reason: step.reason
        }));
        break;
      case "portClose":
        record(step.doc, null, () => docs.get(step.doc).handle.disconnect());
        break;
      case "advance":
        record(null, null, () => advance(step.ms));
        break;
      case "respond":
        record(null, step.id, () => respond(step.id, step.stale === true));
        break;
      case "event":
        record(step.doc, null, () => nativeMessage({
          kind: "event", activationNonce: docs.get(step.doc).nonce, event: step.event, payload: step.payload
        }));
        break;
      case "raw":
        record(step.doc, null, () => send(step.doc, substitute(step.message, step.doc)));
        break;
      case "nativeDown":
        record(null, null, () => { down = true; });
        break;
      case "shutdown":
        record(null, null, () => router.closeNative());
        break;
      default:
        throw new Error(`unknown op ${step.op}`);
    }
    return results;
  };
  return { run };
}

const expand = (template, doc, id) => template.map((token) => token.replaceAll("{doc}", String(doc)).replaceAll("{id}", String(id)));

test("R1 router constants and error texts equal v1-router.golden.json", () => {
  for (const [name, value] of Object.entries(golden.constants)) {
    assert.equal(core[name], value, name);
  }
  for (const [key, value] of Object.entries(golden.errors)) {
    assert.deepEqual({ ...shared.ERRORS[key] }, value, key);
  }
  assert.deepEqual(Object.keys(shared.ERRORS).filter((key) => !(key in golden.errors)), ["EXTENSION_RELOADED"]);
});

for (const scenario of golden.scenarios) {
  test(`R2 ${scenario.name}`, () => {
    const h = harness();
    for (const [index, step] of scenario.steps.entries()) {
      for (const { doc, id, tokens } of h.run(step)) {
        assert.deepEqual(tokens, expand(step.expect ?? [], doc, id), `step ${index} (${step.op})`);
      }
    }
  });
}
