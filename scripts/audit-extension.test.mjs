import assert from "node:assert/strict";
import { cp, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { auditAndroidBridge, auditExtensionRoot } from "./audit-extension.mjs";
import { crc32 } from "./lib/png.mjs";

const repositoryExtension = path.resolve("extension");

async function withExtensionCopy(callback) {
  const temporaryRoot = await mkdtemp(path.join(os.tmpdir(), "your-wallet-extension-audit-"));
  const extensionRoot = path.join(temporaryRoot, "extension");
  try {
    await cp(repositoryExtension, extensionRoot, { recursive: true, filter: (source) => !source.includes(`${path.sep}tests${path.sep}`) && !source.endsWith(`${path.sep}package.json`) && !source.includes(`${path.sep}native-host${path.sep}`) && !source.includes(`${path.sep}test-dapp${path.sep}`) });
    return await callback(extensionRoot);
  } finally {
    await rm(temporaryRoot, { force: true, recursive: true });
  }
}

test("the repository extension passes the release static audit", async () => {
  const result = await auditExtensionRoot(repositoryExtension);
  assert.deepEqual(result.packagedFiles, [
    "manifest.json",
    "popup/popup.css",
    "popup/popup.html",
    "src/background-core.js",
    "src/background.js",
    "src/content-core.js",
    "src/content.js",
    "src/popup-core.js",
    "src/popup.js",
    "src/provider-main.js",
    "src/shared.js",
    "icons/icon-128.png",
    "icons/icon-16.png",
    "icons/icon-32.png",
    "icons/icon-48.png",
  ]);
  const expectedId = (await readFile(path.join(repositoryExtension, "extension-id.txt"), "utf8")).trim();
  assert.match(expectedId, /^[a-p]{32}$/u);
  assert.equal(result.extensionId, expectedId);
});

async function withManifest(mutate, expected) {
  return withExtensionCopy(async (extensionRoot) => {
    const manifestPath = path.join(extensionRoot, "manifest.json");
    const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
    mutate(manifest);
    await writeFile(manifestPath, JSON.stringify(manifest), "utf8");
    await assert.rejects(auditExtensionRoot(extensionRoot), expected);
  });
}

test("the manifest top-level keys are exactly the twelve spec/05 §2.2 keys", async () => {
  await withManifest((manifest) => {
    delete manifest.key;
  }, /extension manifest members must be exactly/u);
  await withManifest((manifest) => {
    delete manifest.icons;
  }, /extension manifest members must be exactly/u);
  await withManifest((manifest) => {
    delete manifest.action;
  }, /extension manifest members must be exactly/u);
  await withManifest((manifest) => {
    manifest.optional_host_permissions = ["https://*/*"];
  }, /extension manifest members must be exactly/u);
  await withManifest((manifest) => {
    manifest.host_permissions = ["https://*/*"];
  }, /extension manifest members must be exactly/u);
  await withManifest((manifest) => {
    manifest.externally_connectable = { matches: ["https://*/*"] };
  }, /extension manifest members must be exactly/u);
});

test("the extension name is exactly Your Wallet", () => withManifest((manifest) => {
  manifest.name = "Your Wallet (dev)";
}, /extension name must be exactly/u));

test("content-script matches are exactly the three spec/05 §2.2 patterns", async () => {
  await withManifest((manifest) => {
    manifest.content_scripts[0].matches = ["https://*/*"];
  }, /MAIN content script\.matches/u);
  await withManifest((manifest) => {
    manifest.content_scripts[1].matches = ["https://*/*", "http://localhost/*", "http://127.0.0.1/*", "http://*/*"];
  }, /ISOLATED content script\.matches/u);
  await withManifest((manifest) => {
    manifest.content_scripts[1].matches = ["http://localhost/*", "https://*/*", "http://127.0.0.1/*"];
  }, /ISOLATED content script\.matches/u);
});

test("a non-canonical manifest key fails closed", () => withManifest((manifest) => {
  manifest.key = `${manifest.key.slice(0, -4)}====`;
}, /extension key/u));

test("unexpected permissions fail closed", async () => withExtensionCopy(async (extensionRoot) => {
  const manifestPath = path.join(extensionRoot, "manifest.json");
  const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  manifest.permissions.push("tabs");
  await writeFile(manifestPath, JSON.stringify(manifest), "utf8");
  await assert.rejects(auditExtensionRoot(extensionRoot), /extension permissions/u);
}));

test("dynamic code execution fails closed", async () => withExtensionCopy(async (extensionRoot) => {
  const sourcePath = path.join(extensionRoot, "src", "background-core.js");
  await writeFile(sourcePath, `${await readFile(sourcePath, "utf8")}\neval("unsafe");\n`, "utf8");
  await assert.rejects(auditExtensionRoot(extensionRoot), /forbidden eval/u);
}));

test("remote module references fail closed", async () => withExtensionCopy(async (extensionRoot) => {
  const sourcePath = path.join(extensionRoot, "src", "background.js");
  await writeFile(sourcePath, `${await readFile(sourcePath, "utf8")}\nimport "https://example.invalid/code.js";\n`, "utf8");
  await assert.rejects(auditExtensionRoot(extensionRoot), /remote URL/u);
}));

test("SVG data URIs fail closed", async () => withExtensionCopy(async (extensionRoot) => {
  const sourcePath = path.join(extensionRoot, "src", "provider-main.js");
  await writeFile(
    sourcePath,
    `${await readFile(sourcePath, "utf8")}\nconst unsafeIcon = "data:image/svg+xml;base64,PHN2Zy8+";\n`,
    "utf8"
  );
  await assert.rejects(auditExtensionRoot(extensionRoot), /SVG data URI/u);
}));

test("unreferenced executable source fails closed", async () => withExtensionCopy(async (extensionRoot) => {
  await writeFile(path.join(extensionRoot, "src", "surprise.js"), "export const surprise = true;\n", "utf8");
  await assert.rejects(auditExtensionRoot(extensionRoot), /unreferenced executable source/u);
}));

test("the action popup contract is exactly popup/popup.html titled Your Wallet", async () => {
  await withManifest((manifest) => {
    manifest.action.default_popup = "src/popup.html";
  }, /extension action popup contract changed/u);
  await withManifest((manifest) => {
    manifest.action.default_title = "MetaMask";
  }, /extension action popup contract changed/u);
  await withManifest((manifest) => {
    delete manifest.action.default_icon;
  }, /extension action members must be exactly/u);
  await withManifest((manifest) => {
    manifest.action.default_state = "enabled";
  }, /extension action members must be exactly/u);
});

test("icons and action.default_icon map exactly 16/32/48/128 to icons/icon-<size>.png", async () => {
  await withManifest((manifest) => {
    manifest.action.default_icon = "icons/icon-16.png";
  }, /extension action\.default_icon must be an object/u);
  await withManifest((manifest) => {
    delete manifest.icons["128"];
  }, /extension icons members must be exactly/u);
  await withManifest((manifest) => {
    manifest.icons["64"] = "icons/icon-64.png";
  }, /extension icons members must be exactly/u);
  await withManifest((manifest) => {
    manifest.icons["16"] = "icons/icon-32.png";
  }, /extension icons must map 16 to icons\/icon-16\.png/u);
  await withManifest((manifest) => {
    manifest.action.default_icon["32"] = "popup/icon.png";
  }, /extension action\.default_icon must map 32/u);
});

async function withIconFile(name, mutate, expected) {
  return withExtensionCopy(async (extensionRoot) => {
    const filePath = path.join(extensionRoot, "icons", name);
    await writeFile(filePath, await mutate(await readFile(filePath), extensionRoot));
    await assert.rejects(auditExtensionRoot(extensionRoot), expected);
  });
}

test("icon files are exactly four plain RGBA PNGs of the declared sizes", async () => {
  await withExtensionCopy(async (extensionRoot) => {
    await writeFile(path.join(extensionRoot, "icons", "icon-64.png"), await readFile(path.join(extensionRoot, "icons", "icon-48.png")));
    await assert.rejects(auditExtensionRoot(extensionRoot), /extension\/icons files/u);
  });
  await withExtensionCopy(async (extensionRoot) => {
    await rm(path.join(extensionRoot, "icons", "icon-48.png"));
    await assert.rejects(auditExtensionRoot(extensionRoot), /extension\/icons files/u);
  });
  await withIconFile("icon-16.png", (_bytes, root) => readFile(path.join(root, "icons", "icon-32.png")), /icons\/icon-16\.png must be 16x16/u);
  await withIconFile("icon-16.png", () => Buffer.from("<svg xmlns='http://www.w3.org/2000/svg'/>"), /icons\/icon-16\.png is not a valid PNG/u);
  await withIconFile("icon-32.png", (bytes) => {
    // Signature (8) + IHDR chunk (25) + IDAT length and type (8): the first IDAT data byte.
    const corrupt = Buffer.from(bytes);
    corrupt[41] ^= 0xff;
    return corrupt;
  }, /icons\/icon-32\.png is not a valid PNG: PNG chunk \w+ CRC mismatch/u);
  // A text chunk (metadata) inserted after IHDR, with a correct CRC.
  await withIconFile("icon-48.png", (bytes) => {
    const data = Buffer.from("Comment\0hello", "latin1");
    const chunk = Buffer.alloc(12 + data.length);
    chunk.writeUInt32BE(data.length, 0);
    chunk.write("tEXt", 4, "latin1");
    data.copy(chunk, 8);
    chunk.writeUInt32BE(crc32(chunk.subarray(4, 8 + data.length)), 8 + data.length);
    return Buffer.concat([bytes.subarray(0, 33), chunk, bytes.subarray(33)]);
  }, /icons\/icon-48\.png may contain only IHDR, IDAT and IEND chunks/u);
});

async function withPopupFile(name, mutate, expected) {
  return withExtensionCopy(async (extensionRoot) => {
    const filePath = path.join(extensionRoot, "popup", name);
    await writeFile(filePath, mutate(await readFile(filePath, "utf8")), "utf8");
    await assert.rejects(auditExtensionRoot(extensionRoot), expected);
  });
}

test("popup HTML with inline or remote code fails closed", async () => {
  const swap = (from, to) => (source) => {
    assert.ok(source.includes(from), from);
    return source.replace(from, to);
  };
  await withPopupFile("popup.html", swap("</body>", "<script>alert(1)</script></body>"), /popup\.html script must be exactly|inline script/u);
  await withPopupFile("popup.html", swap('<script type="module" src="../src/popup.js"></script>', '<script type="module" src="../src/popup.js">void 0;</script>'), /inline script/u);
  await withPopupFile("popup.html", swap('src="../src/popup.js"', 'src="https://cdn.example/popup.js"'), /URL with a scheme/u);
  await withPopupFile("popup.html", swap('src="../src/popup.js"', 'src="//cdn.example/popup.js"'), /protocol-relative URL/u);
  await withPopupFile("popup.html", swap('<h1 id="title">', '<h1 id="title" onclick="x()">'), /inline event handler/u);
  await withPopupFile("popup.html", swap('<h1 id="title">', '<h1 id="title" style="color:red">'), /inline style attribute/u);
  await withPopupFile("popup.html", swap("</body>", '<iframe src="frame.html"></iframe></body>'), /embedding or navigation element/u);
  await withPopupFile("popup.html", swap('href="popup.css"', 'href="other.css"'), /local stylesheet popup\.css/u);
  await withPopupFile("popup.html", (source) => source.replace(/\s*<script type="module" src="\.\.\/src\/[a-z-]+\.js"><\/script>/gu, ""), /must load its module script/u);
  await withPopupFile("popup.css", (source) => `${source}\nbody { background: url(x.png); }\n`, /url\(\) reference/u);
  await withPopupFile("popup.css", (source) => `@import "x.css";\n${source}`, /@import/u);
});

test("unexpected popup files and unreferenced popup scripts fail closed", async () => {
  await withExtensionCopy(async (extensionRoot) => {
    await writeFile(path.join(extensionRoot, "popup", "extra.html"), "<!doctype html>\n", "utf8");
    await assert.rejects(auditExtensionRoot(extensionRoot), /extension\/popup files/u);
  });
  // A popup page that stops loading popup.js leaves popup.js and popup-core.js unreferenced.
  await withPopupFile("popup.html", (source) => source.replace("../src/popup.js", "../src/shared.js"), /unreferenced executable source/u);
});

// spec/15 §7.2, §13 (2026-12-05 A4-5): the Android page bridge audit.
async function withBridgeRepo(callback) {
  const repoRoot = await mkdtemp(path.join(os.tmpdir(), "your-wallet-bridge-audit-"));
  try {
    for (const file of ["android/bridge/bridge.js", "extension/src/shared.js", "extension/src/content-core.js", "extension/src/provider-main.js"]) {
      await cp(path.resolve(file), path.join(repoRoot, file));
    }
    await cp(path.resolve("android/app/build.gradle"), path.join(repoRoot, "android/app/build.gradle"));
    return await callback(repoRoot);
  } finally {
    await rm(repoRoot, { force: true, recursive: true });
  }
}

async function put(repoRoot, file, text) {
  await mkdir(path.dirname(path.join(repoRoot, file)), { recursive: true });
  await writeFile(path.join(repoRoot, file), text);
}

test("the repository's Android page bridge passes its static audit", async () => {
  const bytes = await auditAndroidBridge(path.resolve("."));
  assert.ok(bytes > 100_000 && bytes <= 192 * 1024);
  await withBridgeRepo(async (repoRoot) => assert.equal(await auditAndroidBridge(repoRoot), bytes));
});

test("the Android bridge source and asset fail closed on forbidden code", async () => {
  for (const [line, reason] of [
    ["eval(\"1\");", /eval/u],
    ["Function(\"return 1\")();", /Function constructor/u],
    ["import(\"./x.js\");", /dynamic import/u],
    ["pageRoot.fetch;", /direct network API/u],
    ["pageRoot.document.body.innerHTML = \"\";", /HTML injection sink/u],
    ["const where = \"https://example.com\";", /remote URL/u],
    ["pageRoot.setTimeout(\"x\", 1);", /string-based timer/u],
  ]) {
    await withBridgeRepo(async (repoRoot) => {
      const file = path.join(repoRoot, "android/bridge/bridge.js");
      const source = await readFile(file, "utf8");
      await writeFile(file, source.replace("  bridge.announce();\n", `  bridge.announce();\n  ${line}\n`));
      await assert.rejects(auditAndroidBridge(repoRoot), (error) => reason.test(error.message) && /android\/bridge\/bridge\.js/u.test(error.message), line);
    });
  }
  // An extension file that would put forbidden code into the asset.
  await withBridgeRepo(async (repoRoot) => {
    const file = path.join(repoRoot, "extension/src/content-core.js");
    await writeFile(file, `${await readFile(file, "utf8")}// see https://example.com\n`);
    await assert.rejects(auditAndroidBridge(repoRoot), /assets\/yw-bridge\.js contains forbidden remote URL/u);
  });
  // A bridge that does not assemble.
  await withBridgeRepo(async (repoRoot) => {
    const file = path.join(repoRoot, "android/bridge/bridge.js");
    await writeFile(file, (await readFile(file, "utf8")).replace("// @yw-include extension/src/content-core.js", ""));
    await assert.rejects(auditAndroidBridge(repoRoot), /does not assemble/u);
  });
});

test("no other script or page file, and no copy of an extension file, under android/", async () => {
  for (const file of ["android/app/src/main/assets/yw-bridge.js", "android/app/src/main/assets/page.html", "android/bridge/extra.mjs",
    "android/app/src/main/res/raw/x.svg"]) {
    await withBridgeRepo(async (repoRoot) => {
      await put(repoRoot, file, "\n");
      await assert.rejects(auditAndroidBridge(repoRoot), /the page bridge is the only script under android/u, file);
    });
  }
  await withBridgeRepo(async (repoRoot) => {
    await put(repoRoot, "android/app/src/main/res/raw/copy.txt", await readFile(path.resolve("extension/src/shared.js")));
    await assert.rejects(auditAndroidBridge(repoRoot), /holds a copy of an extension file \(installYourWalletShared\)/u);
  });
  // Build outputs are not sources: the assembled asset lives in android/app/build/bridgeAssets.
  await withBridgeRepo(async (repoRoot) => {
    await put(repoRoot, "android/app/build/bridgeAssets/yw-bridge.js", await readFile(path.resolve("extension/src/shared.js")));
    assert.ok(await auditAndroidBridge(repoRoot) > 0);
  });
});

// 2026-12-05 A4-5 review: the parts of the bridge audit no test broke before.
test("the bridge audit refuses an oversized asset, a renamed install function and a symbolic link under android/", async () => {
  await withBridgeRepo(async (repoRoot) => {
    const file = path.join(repoRoot, "android/bridge/bridge.js");
    const source = await readFile(file, "utf8");
    await writeFile(file, source.replace("  bridge.announce();\n", `  bridge.announce();\n  // ${"x".repeat(80 * 1024)}\n`));
    await assert.rejects(auditAndroidBridge(repoRoot), /exceeds 192 KiB/u);
  });
  await withBridgeRepo(async (repoRoot) => {
    const file = path.join(repoRoot, "extension/src/content-core.js");
    await writeFile(file, (await readFile(file, "utf8")).replaceAll("installYourWalletContentCore", "installContentCoreRenamed"));
    await assert.rejects(auditAndroidBridge(repoRoot), /content-core\.js no longer names installYourWalletContentCore/u);
  });
  await withBridgeRepo(async (repoRoot) => {
    await mkdir(path.join(repoRoot, "elsewhere"), { recursive: true });
    await mkdir(path.join(repoRoot, "android/app/src"), { recursive: true });
    // A junction needs no privilege on Windows; elsewhere a directory symbolic link.
    await symlink(path.join(repoRoot, "elsewhere"), path.join(repoRoot, "android/app/src/linked"), process.platform === "win32" ? "junction" : "dir");
    await assert.rejects(auditAndroidBridge(repoRoot), /android\/app\/src\/linked is a symbolic link/u);
  });
});

test("only Gradle's own output folders are skipped, and a copy is found by its lines too", async () => {
  // A folder named build (or .gradle, .cxx, .idea) anywhere else is audited like any other.
  for (const file of ["android/app/src/debug/assets/build/x.js", "android/bridge/build/x.js", "android/testapps/probe/.gradle/x.js",
    "android/app/src/main/.cxx/x.html", "android/.idea/x.ts", "android/app/src/main/assets/x.wasm", "android/app/src/main/assets/x.tsx"]) {
    await withBridgeRepo(async (repoRoot) => {
      await put(repoRoot, file, "\n");
      await assert.rejects(auditAndroidBridge(repoRoot), /the page bridge is the only script under android/u, file);
    });
  }
  // A copy under a nested build folder, or with its install function renamed, in a file that is not a script.
  await withBridgeRepo(async (repoRoot) => {
    await put(repoRoot, "android/app/src/debug/assets/build/copy.txt", await readFile(path.resolve("extension/src/shared.js")));
    await assert.rejects(auditAndroidBridge(repoRoot), /holds a copy of an extension file \(installYourWalletShared\)/u);
  });
  for (const [include, name] of [["extension/src/shared.js", "installYourWalletShared"],
    ["extension/src/content-core.js", "installYourWalletContentCore"], ["extension/src/provider-main.js", "installYourWalletProvider"]]) {
    await withBridgeRepo(async (repoRoot) => {
      const renamed = (await readFile(path.resolve(include), "utf8")).replaceAll(name, "installSomethingElse");
      await put(repoRoot, "android/app/src/main/res/values/copy.txt", renamed);
      await assert.rejects(auditAndroidBridge(repoRoot), new RegExp(`holds a copy of ${include.replaceAll(".", "\\.")} \\(one of its lines\\)`, "u"), include);
    });
    // A part of the file is enough (a quarter from its middle).
    await withBridgeRepo(async (repoRoot) => {
      const text = await readFile(path.resolve(include), "utf8");
      await put(repoRoot, "android/app/proguard-copy.txt", text.slice(Math.floor(text.length * 0.4), Math.floor(text.length * 0.65)));
      await assert.rejects(auditAndroidBridge(repoRoot), /holds a copy of .* \(one of its lines\)/u, include);
    });
  }
  // The exact output folders stay skipped.
  for (const folder of ["android/build", "android/app/build", "android/.gradle", "android/.kotlin"]) {
    await withBridgeRepo(async (repoRoot) => {
      await put(repoRoot, `${folder}/x/yw-bridge.js`, await readFile(path.resolve("extension/src/shared.js")));
      assert.ok(await auditAndroidBridge(repoRoot) > 0, folder);
    });
  }
});

test("the gate's audit-ext step audits the Android bridge (--repo-root .)", async () => {
  const check = await readFile(path.resolve("scripts/check.ps1"), "utf8");
  const lines = check.split(/\r?\n/u).filter((line) => line.startsWith("Invoke-Step \"audit-ext\""));
  assert.equal(lines.length, 1);
  assert.match(lines[0], /^Invoke-Step "audit-ext" 28 "node" @\("scripts\/audit-extension\.mjs", "check", "--extension-root", "extension", "--repo-root", "\."\)/u);
});
