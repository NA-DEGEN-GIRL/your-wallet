// The Android in-app browser's page bridge (spec/15 §7.2, spec/05 §2.6 Android rows; 2026-12-05 A4-5).
//
// This file is never shipped as it stands. scripts/android-bridge.mjs replaces each of the three include lines
// below with the exact bytes of that extension file (the build fails if a copy differs, and
// scripts/check-android-deps.mjs apk compares the APK asset with a fresh assembly); the result, one IIFE, is the APK
// asset assets/yw-bridge.js. :browser registers it with addDocumentStartJavaScript under the rule `*` (spec/15 §7.2
// A4-1 (1)) after replacing the one compatibility-mode token below, so it runs in every frame of every document,
// before any script of that document.
//
// It replaces the extension's content.js: the same ContentBridge (content-core.js) and the same page protocol to the
// same provider-main.js, but in the page's own JS world (WebView has no isolated world, spec/15 §7.4), so nothing here
// is a boundary and nothing here is secret: the page can read the channel and activation nonces and call the app's
// listener object itself. The boundary is :browser and the engine: the origin is WebView's sourceOrigin, never anything
// this script sends. The bridge's own code adds no origin, tab or frame, but the page can still make it send any string
// (JSON.stringify asks a toJSON the page put on Object.prototype, 2026-12-05 A4-5 review), so :browser, doc_host and the
// router are the filters: each reads every message by its exact key set.
(function startYourWalletAndroidPage(pageRoot) {
  "use strict";

  // The jsObjectName :browser gives addWebMessageListener.
  const LISTENER_NAME = "__yourWalletAndroid";

  // Where the bridge does not install, the listener object is taken off the global too (2026-12-05 A4-5 review): no bridge
  // code holds it there, so a frame or an unsupported page is left with no channel at all. Defence in depth only: what a
  // frame or such a page sends is dropped by :browser anyway (isMainFrame false or a refused sourceOrigin, spec/15 §7.2
  // A4-1 (3)). A listener object that is not configurable stays, as below.
  function dropListener() {
    try {
      delete pageRoot[LISTENER_NAME];
    } catch (_error) {
      // Not configurable on this WebView.
    }
  }

  // Top frame only (spec/15 §7.4, spec/05 §2.4): a frame installs nothing, not even a listener (WebView injects the
  // listener object into every frame under the rule `*`).
  if (pageRoot.top !== pageRoot) {
    dropListener();
    return;
  }

  // :browser replaces this token, the only one in the asset, when it registers the script: three words joined by ",",
  // the EVM, Solana and Bitcoin compatibility modes of spec/05 §2.12–§2.13, fixed for that WebView's life (a mode change
  // applies to tabs opened after it). Anything else, the token itself included, is `off` for all three.
  const COMPAT_MODES = "__YW_COMPAT_MODES__";

  const listener = pageRoot[LISTENER_NAME];
  if (listener === null || typeof listener !== "object"
    || typeof listener.postMessage !== "function" || typeof listener.addEventListener !== "function") {
    dropListener();
    return;
  }

  // Captured now, before any script of this document runs; a page that later replaces these changes only what its own
  // provider and bridge do, which it could do by calling the listener object itself. (JSON.stringify still asks the
  // values' toJSON, which the page can add to Object.prototype: the page chooses the text, never its origin.)
  const postToApp = listener.postMessage.bind(listener);
  const listenToApp = listener.addEventListener.bind(listener);
  const postToWindow = pageRoot.postMessage.bind(pageRoot);
  const listenToWindow = pageRoot.addEventListener.bind(pageRoot);
  const setTimer = pageRoot.setTimeout.bind(pageRoot);
  const clearTimer = pageRoot.clearTimeout.bind(pageRoot);
  const getRandomValues = pageRoot.crypto.getRandomValues.bind(pageRoot.crypto);
  const encode = JSON.stringify;
  const decode = JSON.parse;
  const now = Date.now;

  // shared.js and content-core.js install into this object, not into the page's global, so the page finds neither
  // `__YOUR_WALLET_SHARED__` nor `__YOUR_WALLET_CONTENT_CORE__` (hygiene, not a boundary).
  const sealed = Object.create(null);
  sealed.crypto = Object.freeze({ getRandomValues });
  (function sealedBridgeWorld(globalThis) {
    // @yw-include extension/src/shared.js
    // @yw-include extension/src/content-core.js
  }(sealed));
  const shared = sealed.__YOUR_WALLET_SHARED__;
  const contentCore = sealed.__YOUR_WALLET_CONTENT_CORE__;
  // spec/05 §2.4 as in the extension: https, or http on localhost / 127.0.0.1 whatever the localhost toggle says (the
  // script cannot know the toggle, spec/15 §7.2 A4-1 (2), (4)). A convenience only: the page's location can differ from
  // its sourceOrigin (a CSP sandbox document), and :browser and the engine decide.
  if (!shared || !contentCore || !shared.isSupportedPageUrl(pageRoot.location.href)) {
    dropListener();
    return;
  }
  // The page cannot reach the listener object through the global any more (hygiene: what it could send is what this
  // bridge sends, and :browser and the router check every message anyway). Not configurable: the page keeps a reference.
  dropListener();

  const targetOrigin = pageRoot.location.origin;
  const header = () => ({ namespace: shared.NAMESPACE, version: shared.PROTOCOL_VERSION });

  // spec/05 §2.6 Android rows: a port is a numbered conversation over the one listener object. `port-open` asks the app
  // to connect this document (its answer is `activated` or `port-closed`), `port-close` ends it; the app wraps each
  // router message for the page as `port-message` with the port it belongs to, so an answer to an earlier port (a late
  // `activated` after the 5 s connect timeout, an eviction) never reaches a later one.
  let current = null;

  function sendToApp(message) {
    postToApp(encode(message));
  }

  function connectPort() {
    const port = { id: shared.randomHex(16), open: true, onMessage: null, onDisconnect: null };
    // Throws if the listener object is gone: ContentBridge then enters DEAD.
    sendToApp({ ...header(), kind: "port-open", port: port.id });
    current = port;
    return Object.freeze({
      postMessage(message) {
        if (!port.open) {
          throw new Error("Your Wallet port is closed.");
        }
        sendToApp(message);
      },
      disconnect() {
        if (!port.open) {
          return;
        }
        port.open = false;
        if (current === port) {
          current = null;
        }
        sendToApp({ ...header(), kind: "port-close", port: port.id });
      },
      onMessage(callback) {
        port.onMessage = callback;
      },
      onDisconnect(callback) {
        port.onDisconnect = callback;
      }
    });
  }

  listenToApp("message", (event) => {
    const data = event.data;
    const port = current;
    if (typeof data !== "string" || port === null) {
      return;
    }
    let value;
    try {
      value = decode(data);
    } catch (_error) {
      return;
    }
    if (!shared.isPlainObject(value) || value.namespace !== shared.NAMESPACE
      || value.version !== shared.PROTOCOL_VERSION || value.port !== port.id) {
      return;
    }
    if (value.kind === "port-message"
      && shared.hasExactKeys(value, ["namespace", "version", "kind", "port", "message"])) {
      if (typeof port.onMessage === "function") {
        port.onMessage(value.message);
      }
      return;
    }
    if (value.kind === "port-closed" && shared.hasExactKeys(value, ["namespace", "version", "kind", "port"])) {
      port.open = false;
      current = null;
      if (typeof port.onDisconnect === "function") {
        port.onDisconnect();
      }
    }
  });

  const words = COMPAT_MODES.split(",");
  const modes = words.length === 3
    ? {
      evm: shared.normalizeCompatMode(words[0]),
      sol: shared.normalizeSolCompatMode(words[1]),
      btc: shared.normalizeBtcCompatMode(words[2])
    }
    : { evm: "off", sol: "off", btc: "off" };

  // spec/05 §2.5: the channel is claimed synchronously, before any page script can post; `bridge-init` follows at once
  // (the modes are a constant here, no storage read).
  const channelNonce = shared.randomHex(32);
  try {
    postToWindow(contentCore.bridgeClaim(channelNonce), targetOrigin);
  } catch (_error) {
    // The page is tearing down; `bridge-init` below still opens the bridge if it survives.
  }

  const bridge = new contentCore.ContentBridge({
    channelNonce,
    compatMode: modes.evm,
    solCompatMode: modes.sol,
    btcCompatMode: modes.btc,
    connectPort,
    postToPage: (message) => postToWindow(message, targetOrigin),
    // No extension context can be invalidated here; a listener object that throws makes connectPort throw (DEAD).
    isContextValid: () => true,
    setTimer,
    clearTimer,
    now: () => now()
  });

  // Capture phase, registered before any page script: at the window target capture listeners run first, in
  // registration order, so a page listener cannot stop these from running.
  listenToWindow("message", (event) => {
    if (event.source !== pageRoot || event.origin !== targetOrigin) {
      return;
    }
    bridge.receivePage(event.data);
  }, true);
  // Only the browser's own lifecycle events count (a page can dispatch synthetic ones). The app ends the document's
  // requests on its own when the generation changes (spec/15 §7.5); this is the extension's courtesy `disconnect`.
  listenToWindow("pagehide", (event) => {
    if (event.isTrusted === true) {
      bridge.closeForDocument("document-pagehide");
    }
  }, true);
  // 2026-12-05 A4-7 (spec/15 §7.5, §18 104 (8)): `freeze` no longer closes the port here. WebView freezes a hidden page
  // 60 s after it was hidden (measured on sp37), and on Android the page is hidden by every approval and unlock window
  // the app shows for it, so the extension's rule ended every request whose approval took longer than a minute (4900).
  // A frozen document is still the same document: its answers wait in its own proxy until it resumes, and every real
  // end of it (navigation, a closed tab, a gone renderer, a lost link) still ends its requests in the app. Before
  // A4-7 a trusted `freeze` closed the port like `pagehide` (reason `document-freeze`).

  bridge.announce();

  // @yw-include extension/src/provider-main.js
}(globalThis));
