// scripts/mock-chain.test.mjs — the local mock chain server and the emulator lab's source rules (spec/09 §2.6, spec/15 §18 56).
import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { request as httpsRequest } from "node:https";
import { connect as tlsConnect } from "node:tls";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { base58Decode, base58Encode, blake2b, hex, keccak256, onCurve, rlpDecode, rlpEncode, segwitScript, sha256, wcOpen, wcSeal, wcSessionKey, x25519Pair } from "./lib/mock-crypto.mjs";
import {
  ALL_HOSTS, APP_HOST, BIND, BTC, ECRECOVER, LAB_FILE, LAB_PAGE, TEST_DAPP_FILES, BTC_FUNDED, EVM_GENESIS, FIXED_HOSTS, GUEST, LEAF_HOSTS, MOCK_HOST, SOL_GENESIS, UNTRUSTED_HOST, WRONG_HOST, ZEC,
  REFUSED_PROJECT, RELAY_HOSTS, relayAccept, relayFrame, relayReader,
  EVM_DEPOSIT_BLOCK, EVM_DEPOSIT_SENDER, SOL_T22_MINT, SPL_MINTS, TOKEN_2022_PROGRAM, TOKEN_PROGRAM, associatedTokenAddress, solDepositSignature, createMock, decodeBtc, ecrecover, decodeZec, fundingTx, listText, parseArguments, solBlockhash, solMessageBlockhash, solMessageFee, startMock,
} from "./mock-chain.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
const read = (file) => readFile(path.join(root, file), "utf8");

// A self-signed P-256 certificate made for one run (no certificate or key is ever in the repository).
function certificate(names) {
  const der = (tag, ...parts) => {
    const body = Buffer.concat(parts);
    const size = body.length < 128 ? [body.length] : body.length < 256 ? [0x81, body.length] : [0x82, body.length >> 8, body.length & 255];
    return Buffer.concat([Buffer.from([tag, ...size]), body]);
  };
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const ecdsa = der(0x30, Buffer.from("06082a8648ce3d040302", "hex"));
  const name = der(0x30, der(0x31, der(0x30, Buffer.from("0603550403", "hex"), der(0x0c, Buffer.from("mock")))));
  const time = (years) => der(0x17, Buffer.from(`${new Date(Date.now() + years * 3.15e10 - 8.64e7).toISOString().replace(/[-:T]/gu, "").slice(2, 14)}Z`));
  const san = der(0x30, ...names.map((item) => (net.isIPv4(item) ? der(0x87, Buffer.from(item.split(".").map(Number))) : der(0x82, Buffer.from(item)))));
  const extensions = der(0xa3, der(0x30, der(0x30, Buffer.from("0603551d11", "hex"), der(0x04, san)),
    der(0x30, Buffer.from("0603551d13", "hex"), der(0x04, der(0x30, Buffer.from("0101ff", "hex"))))));
  const body = der(0x30, der(0xa0, Buffer.from("020102", "hex")), der(0x02, Buffer.concat([Buffer.from([1]), randomBytes(8)])), ecdsa, name,
    der(0x30, time(0), time(1)), name, publicKey.export({ type: "spki", format: "der" }), extensions);
  const full = der(0x30, body, ecdsa, der(0x03, Buffer.from([0]), sign("sha256", body, privateKey)));
  return { key: privateKey.export({ type: "pkcs8", format: "pem" }), cert: [["-----BEGIN", "CERTIFICATE-----"].join(" "), ...full.toString("base64").match(/.{1,64}/gu), ["-----END", "CERTIFICATE-----"].join(" "), ""].join("\n") };
}
const leaf = certificate([...LEAF_HOSTS, GUEST]);
const untrusted = certificate([UNTRUSTED_HOST]);

async function withServer(run, options = {}) {
  const started = await startMock({ tls: { leaf, untrusted }, ...options });
  try { await run(started); } finally { started.server.closeAllConnections(); await new Promise((done) => started.server.close(done)); }
}
function ask(port, { host = MOCK_HOST, method = "POST", target = "/", body, headers = {}, ca = leaf.cert } = {}) {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body);
    const request = httpsRequest({
      host: BIND, port, servername: host, ca, method, path: target, agent: false,
      headers: { host: `${host}:${port}`, ...(data === undefined ? {} : { "content-type": "application/json", "content-length": Buffer.byteLength(data) }), ...headers },
    }, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("error", reject);
      response.on("end", () => resolve({ status: response.statusCode, headers: response.headers, text: Buffer.concat(chunks).toString("utf8") }));
    });
    request.on("error", reject);
    request.end(data);
  });
}
let id = 100;
async function rpc(port, target, method, params = [], extra = {}) {
  id += 1;
  const answer = await ask(port, { target, body: { jsonrpc: "2.0", id, method, params }, ...extra });
  assert.equal(answer.status, 200);
  assert.equal(answer.headers["content-type"], "application/json");
  const value = JSON.parse(answer.text);
  assert.equal(value.jsonrpc, "2.0");
  assert.equal(value.id, id);
  return value;
}
const result = async (...args) => { const value = await rpc(...args); assert.ok(!value.error, JSON.stringify(value.error)); return value.result; };

// --- The mock cannot reach anything ---------------------------------------------------------------------------------

test("the mock's sources have no way to make a connection and no other bind address", async () => {
  const allowed = new Set(["node:fs", "node:https", "node:path", "node:tls", "node:url", "node:crypto", "./lib/mock-crypto.mjs", "../../extension/test-dapp/keccak.js"]);
  const named = {
    "node:fs": ["appendFileSync", "readFileSync", "realpathSync"], "node:https": ["createServer"], "node:tls": ["createSecureContext"],
    "node:url": ["fileURLToPath"], "node:path": ["path"],
    // 2026-12-11 A7-2: the mock dApp's WalletConnect crypto (key agreement, HKDF, ChaCha20-Poly1305): computation only.
    "node:crypto": ["createHash", "createCipheriv", "createDecipheriv", "createPublicKey", "diffieHellman", "generateKeyPairSync", "hkdfSync", "randomBytes"],
  };
  for (const file of ["scripts/mock-chain.mjs", "scripts/lib/mock-crypto.mjs", "extension/test-dapp/keccak.js"]) {
    const source = await read(file);
    const imports = [...source.matchAll(/^(?:import|export)\s+([^;]*?)\s+from\s+"([^"]+)";/gmsu)];
    assert.equal(imports.length, (source.match(/^\s*import\b|\bfrom\s+"/gmu) ?? []).filter((text) => text.startsWith("from")).length, file);
    for (const [, names, from] of imports) {
      assert.ok(allowed.has(from), `${file}: ${from}`);
      if (!named[from]) continue;
      const list = names.replace(/[{}]/gu, "").split(",").map((name) => name.trim()).filter(Boolean);
      for (const name of list) assert.ok(named[from].includes(name), `${file}: ${name} from ${from}`);
    }
    const code = source.replace(/^\s*\/\/.*$/gmu, "");
    for (const banned of [/\bfetch\b/u, /\bimport\s*\(/u, /\brequire\b/u, /\bgetBuiltinModule\b/u, /\bbinding\b/u, /\bWebSocket\b/u, /\bEventSource\b/u, /\beval\b/u, /\bFunction\s*\(/u,
      /\bcreateConnection\b/u, /\bconnect\s*\(/u, /\brequest\s*\(/u, /\b0\.0\.0\.0\b/u, /"::"/u, /process\.(?:env|binding)/u, /createRequire/u]) {
      assert.doesNotMatch(code, banned, `${file}: ${banned}`);
    }
  }
  const server = (await read("scripts/mock-chain.mjs")).replace(/^\s*\/\/.*$/gmu, "");
  assert.equal(server.match(/\.listen\(/gu).length, 1);
  assert.match(server, /\.listen\(\{ host: BIND, port, exclusive: true \}/u);
  assert.equal(BIND, "127.0.0.1");
});

test("the server listens on 127.0.0.1 only: no other address of this PC answers", async () => {
  await withServer(async ({ server, port }) => {
    assert.deepEqual([server.address().address, server.address().family], ["127.0.0.1", "IPv4"]);
    const others = Object.values(os.networkInterfaces()).flat().filter((entry) => entry.address !== "127.0.0.1" && !entry.address.startsWith("fe80")).map((entry) => entry.address);
    for (const host of [...others, "::1"]) {
      const opened = await new Promise((resolve) => {
        const socket = net.connect({ host, port });
        const end = (value) => { socket.destroy(); resolve(value); };
        socket.setTimeout(1_500, () => end(false));
        socket.once("connect", () => end(true));
        socket.once("error", () => end(false));
      });
      assert.equal(opened, false, host);
    }
  });
});

test("the server is no proxy: foreign hosts, absolute targets and CONNECT get nothing", async () => {
  await withServer(async ({ port }) => {
    for (const host of ["example.com", "mock.test.example.com", "api.hyperliquid.xyz.example.com", "10.0.2.3", "x"]) {
      assert.equal((await ask(port, { host: MOCK_HOST, headers: { host }, target: "/evm/1", body: {} })).status, 421, host);
    }
    for (const target of ["https://example.com/", "http://127.0.0.1:1/", "//example.com/evm/1"]) assert.equal((await ask(port, { method: "GET", target })).status, 421, target);
    const tunnel = await new Promise((resolve) => {
      const request = httpsRequest({ host: BIND, port, servername: MOCK_HOST, ca: leaf.cert, method: "CONNECT", path: "example.com:443", agent: false });
      request.once("connect", () => resolve("tunnel"));
      request.once("response", (response) => resolve(response.statusCode));
      request.once("error", () => resolve("closed"));
      request.end();
    });
    assert.equal(tunnel, "closed");
  });
});

test("certificates: the leaf names the fixed hosts, the wrong name and the untrusted CA are refused", async () => {
  await withServer(async ({ port }) => {
    for (const host of [MOCK_HOST, APP_HOST, ...FIXED_HOSTS]) assert.ok((await ask(port, { host, method: "GET" })).status < 600, host);
    await assert.rejects(ask(port, { host: WRONG_HOST, method: "GET" }), { code: "ERR_TLS_CERT_ALTNAME_INVALID" });
    await assert.rejects(ask(port, { host: UNTRUSTED_HOST, method: "GET" }), /self-signed|unable to verify/u);
    assert.equal((await ask(port, { host: UNTRUSTED_HOST, method: "GET", ca: untrusted.cert })).status, 200);
  });
});

test("the command line: no address option, nothing inside the repository", async () => {
  assert.deepEqual(parseArguments(["--tls", "x", "--port", "18444"]), { port: 18_444, tls: "x" });
  for (const bad of [["--host", "0.0.0.0"], ["--bind", "::"], ["--port", "80"], ["--port", "99999"], ["--port"], ["--list", "keys"], ["--forward", "x"]]) assert.throws(() => parseArguments(bad), bad.join(" "));
  const run = (...args) => { try { execFileSync(process.execPath, [path.join(root, "scripts/mock-chain.mjs"), ...args], { stdio: "pipe" }); return ""; } catch (error) { return error.stderr.toString("utf8"); } };
  assert.match(run("--tls", path.join(root, "scripts")), /outside the repository/u);
  const temp = await mkdtemp(path.join(os.tmpdir(), "mock-chain-"));
  try { assert.match(run("--tls", temp, "--record", path.join(root, "requests.jsonl")), /outside the repository/u); } finally { await rm(temp, { recursive: true, force: true }); }
  assert.match(run(), /--tls/u);
});

test("the host list: every fixed host of the app is mapped to the PC's loopback alias", async () => {
  const hosts = listText("hosts").split("\n");
  for (const name of ALL_HOSTS) assert.ok(hosts.includes(`${GUEST} ${name}`), name);
  assert.ok(hosts.every((line) => line.startsWith(`${GUEST} `) || line === "127.0.0.1 localhost" || line === "::1 ip6-localhost"));
  assert.ok(!listText("san").includes(WRONG_HOST) && !listText("san").includes(UNTRUSTED_HOST) && listText("san").endsWith(`ip:${GUEST}`));
  assert.equal(listText("untrusted-san"), `dns:${UNTRUSTED_HOST}`);
  // The live hosts in the sources: HyperCore's two, the Esplora default, the relay and Verify.
  const live = [["crates/yw-core/src/hypercore/mod.rs", /https:\/\/(api\.hyperliquid[a-z-]*\.xyz)/gu], ["crates/yw-core/src/btc/mod.rs", /https:\/\/(mempool\.space)/gu]];
  for (const [file, pattern] of live) {
    const found = [...(await read(file)).matchAll(pattern)].map((match) => match[1]);
    assert.ok(found.length > 0, file);
    for (const name of found) assert.ok(FIXED_HOSTS.includes(name), name);
  }
});

// --- Constants and codecs --------------------------------------------------------------------------------------------

test("the chain constants are yw-core's", async () => {
  const chain = await read("crates/yw-core/src/evm/chain.rs");
  const fixed = [...EVM_GENESIS.values()].filter(Boolean);
  assert.deepEqual([...chain.matchAll(/_GENESIS: \[u8; 32\] =\s*hex32\("([0-9a-f]{64})"\)/gu)].map((match) => match[1]).sort(), [...fixed].sort());
  for (const [number, genesis] of EVM_GENESIS) assert.match(chain, new RegExp(`pub const [A-Z_]+: u64 = ${String(number).replace(/\B(?=(\d{3})+$)/gu, "_?")};`, "u"), `${number} ${genesis}`);
  const rpcSource = await read("crates/yw-engine/src/rpc/mod.rs");
  for (const hash of Object.values(SOL_GENESIS)) assert.ok(rpcSource.includes(hash));
  const btc = await read("crates/yw-core/src/btc/network.rs");
  for (const { genesis } of Object.values(BTC)) assert.ok(btc.includes(genesis));
  const zec = await read("crates/yw-core/src/zec/network.rs");
  for (const { genesis } of Object.values(ZEC)) assert.ok(zec.includes(genesis));
  const upgrades = await read("crates/yw-core/src/zec/upgrade.rs");
  const heights = (name) => [...upgrades.matchAll(new RegExp(`${name}: Some\\(([\\d_]+)\\)`, "gu"))].map((match) => Number(match[1].replaceAll("_", "")));
  assert.deepEqual(heights("mainnet"), ZEC.mainnet.upgrades);
  assert.deepEqual(heights("testnet"), ZEC.testnet.upgrades);
  for (const { height, upgrades: list } of Object.values(ZEC)) assert.ok(height > list.at(-1));
});

const BESU = "02f86e048203338301284d8301d97c828ae094000000000000000000000000000000000000aaaa8402933bc980c080a00f924cb68412c8f1cfd74d9b581c71eeaf94fff6abdde3e5b02ca6b2931dcf47a07dd1c50027c3e31f8b565e25ce68a5072110f61fce5eee81b195dd51273c2f83";

test("hashes and codecs match published vectors", () => {
  for (const size of [0, 1, 127, 128, 129, 1_000]) assert.equal(hex(blake2b(Buffer.alloc(size, 7), 64)), createHash("blake2b512").update(Buffer.alloc(size, 7)).digest("hex"));
  assert.equal(hex(blake2b("", 32, "ZTxIdSaplingHash")), "6f2fc8f98feafd94e74a0df4bed74391ee0b5a69945e4ced8ca8a095206f00ae");   // ZIP 244
  assert.equal(hex(segwitScript("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")), "0014751e76e8199196d454941c45d1b3a323f1433bd6");   // BIP173
  assert.throws(() => segwitScript("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"));
  assert.equal(base58Encode(base58Decode(SOL_GENESIS.mainnet)), SOL_GENESIS.mainnet);
  assert.equal(base58Decode("11111111111111111111111111111111").length, 32);
  const fields = rlpDecode(Buffer.from(BESU, "hex").subarray(1));
  assert.equal(hex(rlpEncode(fields)), BESU.slice(2));
  for (const bad of ["", "c1", "83aabb", "b8", "c281", "8001"]) assert.throws(() => rlpDecode(Buffer.from(bad, "hex")), bad);
});

// --- Chains ------------------------------------------------------------------------------------------------------------

test("EVM: identity, fees, simulation, send, receipt and replacement", async () => {
  await withServer(async ({ port, state }) => {
    for (const [chain, genesis] of EVM_GENESIS) {
      assert.equal(await result(port, `/evm/${chain}`, "eth_chainId"), `0x${chain.toString(16)}`);
      const block = await result(port, `/evm/${chain}`, "eth_getBlockByNumber", ["0x0", false]);
      assert.match(block.hash, genesis ? new RegExp(`^0x${genesis}$`, "u") : /^0x[0-9a-f]{64}$/u);
    }
    const me = "0xfe3b557e8fb62b89f4916b721be55ceb828dbd73";
    const to = "0x000000000000000000000000000000000000aaaa";
    const history = await result(port, "/evm/1", "eth_feeHistory", ["0xa", "latest", [50]]);
    assert.deepEqual([history.baseFeePerGas.length, history.gasUsedRatio.length, history.reward.length, history.reward[0].length], [11, 10, 10, 1]);
    const simulated = await result(port, "/evm/1", "eth_simulateV1", [{ blockStateCalls: [{ calls: [{ from: me, to, value: "0x5", input: "0x" }] }], traceTransfers: true }, "latest"]);
    assert.equal(simulated.length, 1);
    assert.equal(simulated[0].calls.length, 1);
    assert.equal(simulated[0].calls[0].status, "0x1");
    assert.deepEqual(simulated[0].calls[0].logs.map((log) => [log.address, log.topics.length, log.data]), [[`0x${"ee".repeat(20)}`, 3, `0x${"5".padStart(64, "0")}`]]);
    assert.equal(await result(port, "/evm/1", "eth_getCode", [to, "latest"]), "0x");
    assert.equal(await result(port, "/evm/1", "eth_call", [{ to, input: `0x70a08231${"0".repeat(64)}` }, "latest"]), `0x${5_000_000_000n.toString(16).padStart(64, "0")}`);
    assert.equal(await result(port, "/evm/1", "eth_getCode", [to, "latest"]), "0x6080");
    assert.equal((await rpc(port, "/evm/1", "debug_traceCall")).error.code, -32601);
    // 2026-11-28 A3-10: the same chain without simulation; any other path below a chain is not served.
    assert.equal((await rpc(port, "/evm/1/nosim", "eth_simulateV1", [{ blockStateCalls: [{ calls: [{ from: me, to, value: "0x5", input: "0x" }] }] }, "latest"])).error.code, -32601);
    assert.equal(await result(port, "/evm/1/nosim", "eth_chainId"), "0x1");
    // 2026-12-02 A3-13c: the same chain with another block 0 (the lab's re-pin row); block 1 and the chainId unchanged.
    const regenesis = await result(port, "/evm/31337/regenesis", "eth_getBlockByNumber", ["0x0", false]);
    const pinned = await result(port, "/evm/31337", "eth_getBlockByNumber", ["0x0", false]);
    assert.match(regenesis.hash, /^0x[0-9a-f]{64}$/u);
    assert.notEqual(regenesis.hash, pinned.hash);
    assert.equal(await result(port, "/evm/31337/regenesis", "eth_chainId"), await result(port, "/evm/31337", "eth_chainId"));
    assert.equal((await result(port, "/evm/31337/regenesis", "eth_getBlockByNumber", ["0x1", false])).hash,
      (await result(port, "/evm/31337", "eth_getBlockByNumber", ["0x1", false])).hash);
    // `/control/regenesis`: the plain path of a chain with no fixed genesis answers the other block 0; a built-in one does not.
    assert.equal((await ask(port, { target: "/control/regenesis", body: { on: 1 } })).status, 404);
    assert.equal((await ask(port, { target: "/control/regenesis", body: { on: true } })).status, 200);
    assert.equal((await result(port, "/evm/31337", "eth_getBlockByNumber", ["0x0", false])).hash, regenesis.hash);
    assert.match((await result(port, "/evm/1", "eth_getBlockByNumber", ["0x0", false])).hash, new RegExp(`^0x${EVM_GENESIS.get(1)}$`, "u"));
    await ask(port, { target: "/control/regenesis", body: { on: false } });
    assert.equal((await result(port, "/evm/31337", "eth_getBlockByNumber", ["0x0", false])).hash, pinned.hash);
    assert.equal((await ask(port, { target: "/evm/1/other", body: {} })).status, 404);
    // Besu's published type 2 vector (chain 4, nonce 819): recorded, answered with its hash and never sent anywhere.
    assert.equal((await rpc(port, "/evm/1", "eth_sendRawTransaction", [`0x${BESU}`])).error.code, -32000);
    const hash = await result(port, "/evm/4", "eth_sendRawTransaction", [`0x${BESU}`]);
    assert.equal(hash, "0x2e564c87eb4b40e7f469b2eec5aa5d18b0b46a24e8bf0919439cfb0e8fcae446");
    assert.equal(hash, `0x${hex(keccak256(Buffer.from(BESU, "hex")))}`);
    assert.equal((await rpc(port, "/evm/4", "eth_sendRawTransaction", [`0x${BESU}`])).error.message, "already known");
    assert.deepEqual(state.sends.map(({ kind, network, id: sent, raw }) => [kind, network, sent, raw]), [["evm", 4, hash, `0x${BESU}`]]);
    assert.equal(await result(port, "/evm/4", "eth_getTransactionCount", [me, "pending"]), "0x334");
    assert.equal(await result(port, "/evm/4", "eth_getTransactionCount", [me, "latest"]), "0x0");
    assert.equal(await result(port, "/evm/4", "eth_getTransactionReceipt", [hash]), null);
    assert.equal((await ask(port, { target: "/control/confirm", body: { ms: 0 } })).status, 200);
    const receipt = await result(port, "/evm/4", "eth_getTransactionReceipt", [hash]);
    assert.deepEqual([receipt.transactionHash, receipt.from, receipt.to, receipt.status], [hash, me, to, "0x1"]);
    assert.match(receipt.blockHash, /^0x[0-9a-f]{64}$/u);
    assert.equal(await result(port, "/evm/4", "eth_getTransactionCount", [me, "latest"]), "0x334");
    for (const bad of ["0x02", "0x01c0", "0x", "zz"]) assert.ok((await rpc(port, "/evm/4", "eth_sendRawTransaction", [bad])).error, bad);
  }, { confirmMs: 600_000 });
});

test("Solana: identity, blockhash, simulation, send and status", async () => {
  await withServer(async ({ port, state }) => {
    const owner = base58Encode(Buffer.alloc(32, 9));
    assert.equal(await result(port, "/sol/mainnet", "getGenesisHash"), SOL_GENESIS.mainnet);
    assert.equal(await result(port, "/sol/devnet", "getGenesisHash"), SOL_GENESIS.devnet);
    assert.equal((await result(port, "/sol/devnet", "getAccountInfo", [owner, {}])).value, null);
    assert.equal((await result(port, "/sol/devnet", "getBalance", [owner, {}])).value, 5_000_000_000);
    assert.equal((await result(port, "/sol/devnet", "getAccountInfo", [owner, {}])).value.owner, "1".repeat(32));
    const latest = await result(port, "/sol/devnet", "getLatestBlockhash", [{}]);
    assert.equal(base58Decode(latest.value.blockhash).length, 32);
    assert.deepEqual((await result(port, "/sol/devnet", "simulateTransaction", ["", { accounts: { addresses: [owner, "1".repeat(32)] } }])).value.accounts.map((entry) => entry !== null), [true, false]);
    const raw = solTx(3, latest.value.blockhash);
    const signature = await result(port, "/sol/devnet", "sendTransaction", [raw, { encoding: "base64" }]);
    assert.deepEqual(base58Decode(signature), Buffer.alloc(64, 3));
    // 2026-11-30 A3-12 review: the same bytes again are the same send, counted in `posts`; a transaction that does not parse,
    // or names a blockhash this cluster never issued (another cluster's, made up), is refused as a node does.
    assert.equal(await result(port, "/sol/devnet", "sendTransaction", [raw, { encoding: "base64" }]), signature);
    assert.deepEqual(state.sends.map(({ posts }) => posts), [2]);
    const garbage = Buffer.concat([Buffer.from([1]), Buffer.alloc(64, 4), Buffer.from([1, 2, 3])]).toString("base64");
    assert.equal((await rpc(port, "/sol/devnet", "sendTransaction", [garbage, {}])).error.code, -32602);
    const mainnet = (await result(port, "/sol/mainnet", "getLatestBlockhash", [{}])).value.blockhash;
    for (const foreign of [mainnet, base58Encode(Buffer.alloc(32, 5))]) {
      const refused = await rpc(port, "/sol/devnet", "sendTransaction", [solTx(5, foreign), { encoding: "base64" }]);
      assert.deepEqual([refused.error.code, refused.error.data.err], [-32002, "BlockhashNotFound"]);
    }
    const status = async () => (await result(port, "/sol/devnet", "getSignatureStatuses", [[signature, owner], {}])).value.map((entry) => entry?.confirmationStatus ?? null);
    assert.deepEqual(await status(), ["processed", null]);
    state.confirmMs = 0;
    assert.deepEqual(await status(), ["finalized", null]);
    assert.ok((await rpc(port, "/sol/devnet", "sendTransaction", ["AA==", {}])).error);
    assert.equal(state.sends.length, 1);
  }, { confirmMs: 600_000 });
});

// A version 2 transaction that spends `txid:0` to `script` (the witness is not checked by the mock).
function spend(txid, value, script) {
  const outpoint = Buffer.concat([Buffer.from(txid, "hex").reverse(), Buffer.alloc(4)]);
  const amount = Buffer.alloc(8);
  amount.writeBigUInt64LE(value);
  return hex(Buffer.concat([Buffer.from("020000000001" + "01", "hex"), outpoint, Buffer.from("00fdffffff01", "hex"), amount, Buffer.from([script.length]), script,
    Buffer.from("0201aa01bb", "hex"), Buffer.alloc(4)]));
}

test("Bitcoin: Core, Blockbook and Esplora agree; a send is recorded and spends the coin", async () => {
  await withServer(async ({ port, state }) => {
    for (const [name, info] of Object.entries(BTC)) {
      const address = BTC_FUNDED.find((funded) => funded.startsWith(name === "mainnet" ? "bc1" : "tb1"));
      const core = `/btc/${name}`;
      const esplora = async (tail, options = {}) => ask(port, { host: "mempool.space", method: "GET", target: `${name === "mainnet" ? "" : "/testnet4"}/api${tail}`, ...options });
      assert.equal(await result(port, core, "getblockhash", [0]), info.genesis);
      const chain = await result(port, core, "getblockchaininfo");
      assert.deepEqual([chain.chain, chain.initialblockdownload, chain.headers - chain.blocks], [info.chain, false, 0]);
      assert.match((await ask(port, { target: core, body: { jsonrpc: "2.0", id: 1, method: "estimatesmartfee", params: [6, "economical"] } })).text, /"feerate":0\.00002000,/u);
      assert.deepEqual([(await esplora("/block-height/0")).text, (await esplora("/block-height/0")).headers["content-type"]], [info.genesis, "text/plain"]);
      const raw = fundingTx(address);
      const { txid } = decodeBtc(raw);
      assert.equal((await esplora(`/tx/${txid}/hex`)).text, raw);
      assert.equal(await result(port, core, "getrawtransaction", [txid, false]), raw);
      const utxo = JSON.parse((await esplora(`/address/${address}/utxo`)).text);
      assert.deepEqual(utxo.map((entry) => [entry.txid, entry.vout, entry.value, entry.status.confirmed]), [[txid, 0, 1_000_000, true]]);
      const bb = JSON.parse((await ask(port, { method: "GET", target: `${core}/api/v2/utxo/${address}?confirmed=true` })).text);
      assert.deepEqual(bb.map((entry) => [entry.txid, entry.value, entry.confirmations > 0]), [[txid, "1000000", true]]);
      assert.deepEqual(await result(port, core, "bb_getUTXOs", [address, { confirmed: true }]), bb);
      const summary = JSON.parse((await esplora(`/address/${address}`)).text);
      assert.deepEqual([summary.chain_stats.funded_txo_count, summary.chain_stats.spent_txo_count, summary.chain_stats.tx_count, summary.mempool_stats.tx_count], [1, 0, 1, 0]);
      const empty = name === "mainnet" ? "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4" : "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
      assert.equal(JSON.parse((await esplora(`/address/${empty}`)).text).chain_stats.tx_count, 0);
      assert.equal((await esplora(`/address/${name === "mainnet" ? BTC_FUNDED[1] : BTC_FUNDED[0]}/utxo`)).status, 400);
      const signed = spend(txid, 990_000n, segwitScript(empty));
      const decoded = decodeBtc(signed);
      const accept = (await ask(port, { target: core, body: { jsonrpc: "2.0", id: 1, method: "testmempoolaccept", params: [[signed], 0.1] } })).text;
      assert.match(accept, /"allowed":true,"vsize":\d+,"fees":\{"base":0\.00010000\}/u);
      assert.equal(await result(port, core, "sendrawtransaction", [signed, 0.1, 0]), decoded.txid);
      assert.equal(state.sends.at(-1).raw, signed);
      assert.equal((await rpc(port, core, "sendrawtransaction", [signed, 0.1, 0])).error.code, -27);
      assert.equal(await result(port, core, "gettxout", [txid, 0, true]), null);
      assert.ok(await result(port, core, "getmempoolentry", [decoded.txid]));
      assert.deepEqual(JSON.parse((await esplora(`/tx/${decoded.txid}/status`)).text), { confirmed: false });
      assert.deepEqual(JSON.parse((await esplora(`/address/${address}/utxo`)).text), []);
      assert.equal(JSON.parse((await esplora(`/address/${empty}/utxo`)).text)[0].value, 990_000);
      // A replacement through Esplora's POST, then mined.
      const replaced = spend(txid, 980_000n, segwitScript(empty));
      const posted = await esplora("/tx", { method: "POST", body: replaced });
      assert.deepEqual([posted.status, posted.headers["content-type"], posted.text], [200, "text/plain", decodeBtc(replaced).txid]);
      assert.equal((await esplora(`/tx/${decoded.txid}/status`)).status, 404);
      state.confirmMs = 0;
      assert.equal(JSON.parse((await esplora(`/tx/${decodeBtc(replaced).txid}/status`)).text).confirmed, true);
      assert.equal((await rpc(port, core, "sendrawtransaction", [signed, 0.1, 0])).error.code, -25);
      assert.equal((await esplora("/tx", { method: "POST", body: "zz" })).status, 400);
      state.confirmMs = 600_000;
    }
  }, { confirmMs: 600_000 });
});

test("EVM: the lab's simextra adds an outgoing transfer to every simulation (2026-12-01 A3-13b)", async () => {
  await withServer(async ({ port }) => {
    const call = { from: `0x${"11".repeat(20)}`, to: `0x${"22".repeat(20)}`, value: "0x1", input: "0x" };
    const logs = async () => (await result(port, "/evm/11155111", "eth_simulateV1", [{ blockStateCalls: [{ calls: [call] }] }, "latest"]))[0].calls[0].logs;
    assert.equal((await logs()).length, 1);
    assert.equal((await ask(port, { target: "/control/simextra", body: { on: "yes" } })).status, 404);
    assert.equal((await ask(port, { target: "/control/simextra", body: { on: true } })).status, 200);
    const changed = await logs();
    assert.deepEqual([changed.length, changed[1].address, changed[1].topics[1], changed[1].logIndex], [2, `0x${"ab".repeat(20)}`, `0x${"11".repeat(20).padStart(64, "0")}`, "0x1"]);
    await ask(port, { target: "/control/simextra", body: { on: false } });
    assert.equal((await logs()).length, 1);
  });
});

test("Solana: the lab holds the clock, so a blockhash stays valid (2026-12-01 A3-13b)", async () => {
  await withServer(async ({ port, state }) => {
    const freeze = async (on) => JSON.parse((await ask(port, { target: "/control/solfreeze", body: { on } })).text);
    assert.equal((await ask(port, { target: "/control/solfreeze", body: { on: 1 } })).status, 404);
    const { value: { blockhash } } = await result(port, "/sol/devnet", "getLatestBlockhash", [{ commitment: "confirmed" }]);
    assert.deepEqual(await freeze(true), { held: true });
    const held = await result(port, "/sol/devnet", "getBlockHeight");
    state.started -= 120_000;   // two minutes pass while the clock is held
    state.solHeldAt -= 120_000;
    assert.equal(await result(port, "/sol/devnet", "getBlockHeight"), held);
    assert.equal((await result(port, "/sol/devnet", "isBlockhashValid", [blockhash])).value, true);
    assert.deepEqual(await freeze(false), { held: false });
    assert.ok(Math.abs(await result(port, "/sol/devnet", "getBlockHeight") - held) <= 3);
    state.started -= 120_000;   // and two more once released: the blockhash expires
    assert.equal((await result(port, "/sol/devnet", "isBlockhashValid", [blockhash])).value, false);
  });
});

test("Bitcoin: the lab adds a second funding coin on one network only (2026-12-01 A3-13b)", async () => {
  await withServer(async ({ port }) => {
    const address = BTC_FUNDED[1];
    const utxos = async (net, owner) => JSON.parse((await ask(port, { host: "mempool.space", method: "GET", target: `${net === "mainnet" ? "" : "/testnet4"}/api/address/${owner}/utxo` })).text);
    assert.equal((await utxos("testnet4", address)).length, 1);
    for (const body of [{ network: "regtest", sats: 1 }, { network: "testnet4", sats: 0 }, { network: "testnet4" }]) assert.equal((await ask(port, { target: "/control/btcfund", body })).status, 404);
    const { txids } = JSON.parse((await ask(port, { target: "/control/btcfund", body: { network: "testnet4", sats: 400_000 } })).text);
    assert.equal(txids.length, 1);
    const coins = await utxos("testnet4", address);
    assert.deepEqual(coins.map((coin) => [coin.value, coin.status.confirmed]).sort(), [[1_000_000, true], [400_000, true]].sort());
    assert.ok(coins.some((coin) => coin.txid === txids[0]));
    assert.equal((await utxos("mainnet", BTC_FUNDED[0])).length, 1);
    assert.equal(await result(port, "/btc/testnet4", "getrawtransaction", [txids[0], false]), fundingTx(address, 400_000n, " extra 1"));
    // Another address of the wallet (a Taproot account's, BIP350 vector) gets a coin and its Esplora views.
    const taproot = "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c";
    assert.equal((await ask(port, { target: "/control/btcfund", body: { network: "testnet4", sats: 300_000, address: "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu" } })).status, 404);
    await ask(port, { target: "/control/btcfund", body: { network: "testnet4", sats: 300_000, address: taproot } });
    assert.deepEqual((await utxos("testnet4", taproot)).map((coin) => coin.value), [300_000]);
    const txs = JSON.parse((await ask(port, { host: "mempool.space", method: "GET", target: `/testnet4/api/address/${taproot}/txs` })).text);
    assert.equal(txs[0].vout[0].scriptpubkey_address, taproot);
  });
});

// 2026-11-29 A3-12: the allowlisted SPL mints and the wallet's own token accounts, derived as yw-core does.
test("Solana: SPL mints and associated token accounts", async () => {
  const template = await read("crates/yw-core/src/sol/template.rs");
  for (const list of Object.values(SPL_MINTS)) for (const { mint } of list) assert.ok(template.includes(`// ${mint}`), mint);
  // yw-core sol/pda.rs usdc_ata_of_the_abandon_account.
  assert.equal(associatedTokenAddress("HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk", "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"), "5N3f1tj9v1vc5TUZ8S7mCAnVmjVKrfnzXWhxLaxyZAgt");
  assert.equal(associatedTokenAddress("Hh8QwFUA6MtVu1qAoq12ucvFHNwCcVTV7hpWjeY1Hztb", "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"), "8X8ts1CnpZmtqApE2rREA97xEJuSRcomPGVcMFdS2cgY");
  assert.equal(onCurve(base58Decode(TOKEN_PROGRAM)), true);
  assert.equal(onCurve(base58Decode("ComputeBudget111111111111111111111111111111")), false);
  await withServer(async ({ port }) => {
    const owner = "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk";
    const mint = SPL_MINTS.devnet[0].mint;
    const ata = associatedTokenAddress(owner, mint);
    const info = async (address) => (await result(port, "/sol/devnet", "getAccountInfo", [address, { encoding: "base64" }])).value;
    assert.equal(await info(ata), null);
    await result(port, "/sol/devnet", "getBalance", [owner]);
    const mintAccount = await info(mint);
    const mintBytes = Buffer.from(mintAccount.data[0], "base64");
    assert.deepEqual([mintAccount.owner, mintBytes.length, mintBytes[44], mintBytes[45]], [TOKEN_PROGRAM, 82, 6, 1]);
    const token = await info(ata);
    const tokenBytes = Buffer.from(token.data[0], "base64");
    assert.deepEqual([token.owner, tokenBytes.length, base58Encode(tokenBytes.subarray(0, 32)), base58Encode(tokenBytes.subarray(32, 64)), tokenBytes.readBigUInt64LE(64), tokenBytes[108]],
      [TOKEN_PROGRAM, 165, mint, owner, 25_000_000n, 1]);
    assert.equal((await result(port, "/sol/devnet", "getAccountInfo", [ata, { dataSlice: { offset: 0, length: 0 } }])).value.data[0], "");
    // The recipient's account is missing: the send creates it. A mainnet mint is not a devnet account.
    assert.equal(await info(associatedTokenAddress("Hh8QwFUA6MtVu1qAoq12ucvFHNwCcVTV7hpWjeY1Hztb", mint)), null);
    assert.equal(await info(SPL_MINTS.mainnet[0].mint), null);
    const many = (await result(port, "/sol/devnet", "getMultipleAccounts", [[owner, ata, mint, "1".repeat(32)], { encoding: "base64" }])).value;
    assert.deepEqual(many.map((entry) => entry?.owner ?? null), ["1".repeat(32), TOKEN_PROGRAM, TOKEN_PROGRAM, null]);
  });
});

test("deposits for the received history and a Token-2022 account (2026-12-01 A3-13b)", async () => {
  await withServer(async ({ port }) => {
    // EVM: a Transfer log of each listed token to the filter's recipient, only when the deposit block is in the range.
    const owner = `0x${"00".repeat(12)}9858effd232b4033e47d90003d41ec34ecaeda94`;
    const token = "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238";
    const filter = (from, to) => [{ fromBlock: `0x${from.toString(16)}`, toBlock: `0x${to.toString(16)}`, address: [token], topics: ["0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef", null, owner] }];
    const [log] = await result(port, "/evm/11155111", "eth_getLogs", filter(EVM_DEPOSIT_BLOCK - 10, EVM_DEPOSIT_BLOCK + 10));
    assert.deepEqual([log.address, log.topics[1], log.topics[2], BigInt(log.data), Number(log.blockNumber), log.removed],
      [token.toLowerCase(), `0x${EVM_DEPOSIT_SENDER.slice(2).padStart(64, "0")}`, owner, 1_500_000n, EVM_DEPOSIT_BLOCK, false]);
    assert.deepEqual(await result(port, "/evm/11155111", "eth_getLogs", filter(EVM_DEPOSIT_BLOCK + 1, EVM_DEPOSIT_BLOCK + 10)), []);
    assert.deepEqual(await result(port, "/evm/11155111", "eth_getLogs", [{ ...filter(0, 1e9)[0], topics: [] }]), []);
    // Solana: one incoming 0.25 SOL for a funded address (its balance was asked), none for another.
    const wallet = "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk";
    assert.deepEqual(await result(port, "/sol/devnet", "getSignaturesForAddress", [wallet, { limit: 20 }]), []);
    await result(port, "/sol/devnet", "getBalance", [wallet]);
    const [entry] = await result(port, "/sol/devnet", "getSignaturesForAddress", [wallet, { limit: 20 }]);
    assert.equal(entry.signature, solDepositSignature("devnet", wallet));
    assert.equal(base58Decode(entry.signature).length, 64);
    const tx = await result(port, "/sol/devnet", "getTransaction", [entry.signature, { encoding: "jsonParsed", maxSupportedTransactionVersion: 0 }]);
    const keys = tx.transaction.message.accountKeys;
    assert.deepEqual([keys[1].pubkey, keys[1].signer, keys[0].signer, tx.meta.postBalances[1] - tx.meta.preBalances[1]], [wallet, false, true, 250_000_000]);
    assert.equal(await result(port, "/sol/devnet", "getTransaction", ["1".repeat(64), {}]), null);
    // Token-2022: a mint owned by the Token-2022 program on every cluster.
    for (const cluster of ["mainnet", "devnet"]) {
      const account = (await result(port, `/sol/${cluster}`, "getAccountInfo", [SOL_T22_MINT, { encoding: "base64" }])).value;
      assert.deepEqual([account.owner, Buffer.from(account.data[0], "base64").length], [TOKEN_2022_PROGRAM, 82]);
    }
    assert.equal(base58Decode(SOL_T22_MINT).length, 32);
  });
});

// A legacy transaction (one signature) whose message names `blockhash`.
const solTx = (seed, blockhash) => Buffer.concat([Buffer.from([1]), Buffer.alloc(64, seed), Buffer.from([1, 0, 1, 2]), Buffer.alloc(64, 7), base58Decode(blockhash), Buffer.from([0])]).toString("base64");

test("Solana: a blockhash expires after 150 heights; drop never lands; a held send is never answered", async () => {
  await withServer(async ({ port, state }) => {
    const latest = (await result(port, "/sol/devnet", "getLatestBlockhash", [{}])).value;
    assert.equal(latest.lastValidBlockHeight - (await result(port, "/sol/devnet", "getBlockHeight")), 150);
    assert.equal(solBlockhash(Buffer.from(solTx(4, latest.blockhash), "base64")), latest.blockhash);
    assert.equal((await result(port, "/sol/devnet", "isBlockhashValid", [latest.blockhash, {}])).value, true);
    assert.equal((await result(port, "/sol/devnet", "isBlockhashValid", ["1".repeat(32), {}])).value, false);
    // Dropped: answered and recorded, never a status.
    const dropped = await result(port, "/sol/devnet/drop", "sendTransaction", [solTx(5, latest.blockhash), { encoding: "base64" }]);
    state.confirmMs = 0;
    assert.deepEqual((await result(port, "/sol/devnet", "getSignatureStatuses", [[dropped], {}])).value, [null]);
    // Expired: 150 heights later (60 s of the mock's clock) the blockhash is no longer valid and a send naming it is refused.
    state.started -= 61_000;
    assert.equal((await result(port, "/sol/devnet", "isBlockhashValid", [latest.blockhash, {}])).value, false);
    const late = await rpc(port, "/sol/devnet", "sendTransaction", [solTx(6, latest.blockhash), { encoding: "base64" }]);
    assert.deepEqual([late.error.code, late.error.message], [-32002, "Transaction simulation failed: Blockhash not found"]);
    assert.equal(state.sends.length, 1);
    // The fee of a message: 5,000 per signature plus ceil(limit × price / 10^6) (the wallet's own formula, spec/07 §11).
    const budget = base58Decode("ComputeBudget111111111111111111111111111111");
    const limit = Buffer.from([2, 0x58, 0x02, 0, 0]);
    const price = Buffer.from([3, 0xe8, 0x03, 0, 0, 0, 0, 0, 0]);
    const current = (await result(port, "/sol/devnet", "getLatestBlockhash", [{}])).value.blockhash;
    const messageWith = (blockhash) => Buffer.concat([Buffer.from([1, 0, 1, 2]), Buffer.alloc(32, 9), budget, base58Decode(blockhash), Buffer.from([2, 1, 0, limit.length]), limit, Buffer.from([1, 0, price.length]), price]);
    const message = messageWith(current);
    assert.equal(solMessageBlockhash(message), current);
    assert.equal(solMessageFee(message), 5_001);
    assert.equal((await result(port, "/sol/devnet", "getFeeForMessage", [message.toString("base64"), {}])).value, 5_001);
    assert.equal(solMessageFee(Buffer.from([1, 0])), null);
    // 2026-11-30 A3-12 review: `null` for a message that does not parse or whose blockhash expired or was never issued
    // (spec/07 §10: the wallet retries once with a new blockhash, then FeeQueryFailed); before, 5,000 and any blockhash.
    for (const refused of [Buffer.from([1, 0]), messageWith(latest.blockhash), messageWith(base58Encode(Buffer.alloc(32, 6)))]) {
      assert.equal((await result(port, "/sol/devnet", "getFeeForMessage", [refused.toString("base64"), {}])).value, null);
    }
    // Held: recorded once, never answered; the other methods of the path are answered.
    const fresh = (await result(port, "/sol/devnet/hangsend", "getLatestBlockhash", [{}])).value.blockhash;
    const outcome = await new Promise((resolve) => {
      const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "sendTransaction", params: [solTx(8, fresh), { encoding: "base64" }] });
      const request = httpsRequest({
        host: BIND, port, servername: MOCK_HOST, ca: leaf.cert, method: "POST", path: "/sol/devnet/hangsend", agent: false,
        headers: { host: `${MOCK_HOST}:${port}`, "content-type": "application/json", "content-length": Buffer.byteLength(body) },
      }, () => resolve("answered"));
      request.on("error", () => resolve("closed"));
      request.setTimeout(700, () => { request.destroy(); });
      request.end(body);
    });
    assert.equal(outcome, "closed");
    assert.deepEqual(state.sends.map(({ kind, id: sent }) => [kind, sent]), [["sol", dropped], ["sol", base58Encode(Buffer.alloc(64, 8))]]);
    assert.equal((await ask(port, { target: "/sol/devnet/other", body: { jsonrpc: "2.0", id: 1, method: "getHealth", params: [] } })).status, 404);
  });
});

// 2026-11-29 A3-12: `/btc/<network>/minfee` refuses every send for the mempool's minimum fee (nothing is recorded).
test("Bitcoin: the minfee path refuses a send that the plain path takes", async () => {
  await withServer(async ({ port, state }) => {
    const address = BTC_FUNDED[1];
    const { txid } = decodeBtc(fundingTx(address));
    const raw = spend(txid, 999_000n, segwitScript(address));
    const [checked] = await result(port, "/btc/testnet4/minfee", "testmempoolaccept", [[raw]]);
    assert.deepEqual([checked.allowed, checked["reject-reason"]], [false, "mempool min fee not met"]);
    const refused = await rpc(port, "/btc/testnet4/minfee", "sendrawtransaction", [raw]);
    assert.deepEqual([refused.error.code, refused.error.message], [-26, "mempool min fee not met"]);
    assert.equal(state.sends.length, 0);
    // 2026-12-01 A3-13b: the refused bytes are kept once, apart from the sends.
    assert.deepEqual(state.refused.map((entry) => [entry.kind, entry.network, entry.id, entry.raw]), [["btc", "testnet4", decodeBtc(raw).txid, raw]]);
    assert.equal((await result(port, "/btc/testnet4/minfee", "getblockhash", [0])), BTC.testnet4.genesis);
    assert.equal((await result(port, "/btc/testnet4", "testmempoolaccept", [[raw]]))[0].allowed, true);
    assert.equal(await result(port, "/btc/testnet4", "sendrawtransaction", [raw]), decodeBtc(raw).txid);
    assert.equal(state.sends.length, 1);
    assert.equal((await ask(port, { target: "/btc/testnet4/other", body: { jsonrpc: "2.0", id: 1, method: "getblockcount", params: [] } })).status, 404);
  });
});

test("Zcash: identity, upgrades, coins and the ZIP 244 txid of a send", async () => {
  await withServer(async ({ port, state }) => {
    for (const [name, info] of Object.entries(ZEC)) {
      assert.equal(await result(port, `/zec/${name}`, "getblockhash", [0]), info.genesis);
      const chain = await result(port, `/zec/${name}`, "getblockchaininfo");
      assert.deepEqual([chain.chain, chain.consensus.nextblock, Object.keys(chain.upgrades).length], [info.chain, "42e13092", 7]);
    }
    const address = "t1UYsZVJkLPeMjxEtACvSxfWuNmddpWfxzs";   // secret 1 (spec/12 §6)
    const [coin] = await result(port, "/zec/mainnet", "getaddressutxos", [{ addresses: [address] }]);
    assert.deepEqual([coin.address, coin.outputIndex, coin.script], [address, 0, "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac"]);
    const book = JSON.parse((await ask(port, { method: "GET", target: `/zec/mainnet/api/v2/utxo/${address}` })).text);
    assert.deepEqual(book.map((entry) => [entry.txid, entry.vout, entry.value]), [[coin.txid, 0, String(coin.satoshis)]]);
    const header = Buffer.from("050000800a27a726d90a19770000000040e20100", "hex");
    const outpoint = Buffer.concat([Buffer.from(coin.txid, "hex").reverse(), Buffer.alloc(4)]);
    const output = Buffer.concat([Buffer.from("00e1f50500000000", "hex"), Buffer.from([25]), Buffer.from(coin.script, "hex")]);
    const raw = hex(Buffer.concat([header, Buffer.from([1]), outpoint, Buffer.from("0151ffffffff", "hex"), Buffer.from([1]), output, Buffer.from("000000", "hex")]));
    const digest = (persona, ...parts) => blake2b(Buffer.concat(parts), 32, persona);
    const expected = digest(Buffer.concat([Buffer.from("ZcashTxHash_"), Buffer.from("d90a1977", "hex")]), digest("ZTxIdHeadersHash", header),
      digest("ZTxIdTranspaHash", digest("ZTxIdPrevoutHash", outpoint), digest("ZTxIdSequencHash", Buffer.from("ffffffff", "hex")), digest("ZTxIdOutputsHash", output)),
      digest("ZTxIdSaplingHash"), digest("ZTxIdOrchardHash"));
    assert.equal(decodeZec(raw).txid, hex(Buffer.from(expected).reverse()));
    const txid = await result(port, "/zec/mainnet", "sendrawtransaction", [raw]);
    assert.equal(txid, decodeZec(raw).txid);
    assert.deepEqual(await result(port, "/zec/mainnet", "getaddressutxos", [{ addresses: [address] }]), []);
    assert.equal((await rpc(port, "/zec/mainnet", "sendrawtransaction", [raw])).error.code, -27);
    assert.deepEqual(await result(port, "/zec/mainnet", "getrawmempool"), [txid]);
    assert.equal((await result(port, "/zec/mainnet", "getrawtransaction", [txid, 1])).height, undefined);
    state.confirmMs = 0;
    assert.ok((await result(port, "/zec/mainnet", "getrawtransaction", [txid, 1])).height > ZEC.mainnet.height - 1);
    // 2026-12-01 A3-13b: the mined output to the same address is its coin now (a second send spends it), and the deltas list
    // the funding coin and that output.
    const [change] = await result(port, "/zec/mainnet", "getaddressutxos", [{ addresses: [address] }]);
    assert.deepEqual([change.txid, change.outputIndex, change.satoshis, change.script], [txid, 0, 100_000_000, coin.script]);
    const deltas = await result(port, "/zec/mainnet", "getaddressdeltas", [{ addresses: [address], start: 1, end: 10_000_000 }]);
    // 2026-12-02 A3-13b review: and the send's spend of the funding coin as a negative row (before, no negative row).
    assert.deepEqual(deltas.map((row) => [row.txid, row.index, row.satoshis]), [[coin.txid, 0, coin.satoshis], [txid, 0, 100_000_000], [txid, 0, -coin.satoshis]]);
    assert.deepEqual(await result(port, "/zec/mainnet", "getaddressdeltas", [{ addresses: [address], start: ZEC.mainnet.height - 10, end: 10_000_000 }]).then((rows) => rows.map((row) => row.txid)), [txid, txid]);
    const second = hex(Buffer.concat([header, Buffer.from([1]), Buffer.concat([Buffer.from(txid, "hex").reverse(), Buffer.alloc(4)]), Buffer.from("0151ffffffff", "hex"), Buffer.from([1]), output, Buffer.from("000000", "hex")]));
    assert.equal(await result(port, "/zec/mainnet", "sendrawtransaction", [second]), decodeZec(second).txid);
    assert.equal((await rpc(port, "/zec/mainnet", "getrawtransaction", ["00".repeat(32), 1])).error.code, -5);
    for (const bad of ["", "00", raw.slice(0, -2), `${raw}00`]) assert.ok((await rpc(port, "/zec/mainnet", "sendrawtransaction", [bad])).error, bad.length);
    assert.equal(state.sends.length, 2);
  }, { confirmMs: 600_000 });
});

// 2026-12-02 A3-13b review: the wallet's own sends carry a negative delta (so the received history skips them, spec/12 §4.1),
// a change coin keeps its own output index on both indexes, and a mined height is fixed once and lies above every tip already
// reported (an incremental window does not return it again).
test("Zcash: own sends have a negative delta, change keeps its index, a mined height is fixed", async () => {
  await withServer(async ({ port, state }) => {
    const address = "t1UYsZVJkLPeMjxEtACvSxfWuNmddpWfxzs";   // secret 1 (spec/12 §6)
    const [coin] = await result(port, "/zec/mainnet", "getaddressutxos", [{ addresses: [address] }]);
    const header = Buffer.from("050000800a27a726d90a19770000000040e20100", "hex");
    const out = (zats, script) => {
      const value = Buffer.alloc(8);
      value.writeBigUInt64LE(zats);
      return Buffer.concat([value, Buffer.from([25]), Buffer.from(script, "hex")]);
    };
    const other = `76a914${"11".repeat(20)}88ac`;
    const input = Buffer.concat([Buffer.from(coin.txid, "hex").reverse(), Buffer.alloc(4), Buffer.from("0151ffffffff", "hex")]);
    const raw = hex(Buffer.concat([header, Buffer.from([1]), input, Buffer.from([2]), out(30_000_000n, other), out(169_990_000n, coin.script), Buffer.from("000000", "hex")]));
    const before = (await result(port, "/zec/mainnet", "getblockchaininfo")).blocks;
    const txid = await result(port, "/zec/mainnet", "sendrawtransaction", [raw]);
    state.confirmMs = 0;
    const [change] = await result(port, "/zec/mainnet", "getaddressutxos", [{ addresses: [address] }]);
    assert.deepEqual([change.txid, change.outputIndex, change.satoshis], [txid, 1, 169_990_000]);
    assert.ok(change.height > before, "mined above the tip reported before");
    const book = JSON.parse((await ask(port, { method: "GET", target: `/zec/mainnet/api/v2/utxo/${address}` })).text);
    assert.deepEqual(book.map((entry) => [entry.txid, entry.vout, entry.value]), [[txid, 1, "169990000"]]);
    const deltas = await result(port, "/zec/mainnet", "getaddressdeltas", [{ addresses: [address], start: 1, end: 10_000_000 }]);
    assert.deepEqual(deltas.filter((row) => row.txid === txid).map((row) => [row.index, row.satoshis]), [[1, 169_990_000], [0, -coin.satoshis]]);
    // As the wallet's derive does: a txid with a negative delta is not incoming, so only the funding coin is a deposit.
    const incoming = [...new Set(deltas.map((row) => row.txid))].filter((id) => deltas.every((row) => row.txid !== id || row.satoshis > 0));
    assert.deepEqual(incoming, [coin.txid]);
    // A send to oneself spending the change: one negative row for the change, one positive row for the output.
    const self = hex(Buffer.concat([header, Buffer.from([1]), Buffer.concat([Buffer.from(txid, "hex").reverse(), Buffer.from([1, 0, 0, 0]), Buffer.from("0151ffffffff", "hex")]), Buffer.from([1]), out(169_980_000n, coin.script), Buffer.from("000000", "hex")]));
    const selfId = await result(port, "/zec/mainnet", "sendrawtransaction", [self]);
    const tip = (await result(port, "/zec/mainnet", "getblockchaininfo")).blocks;
    const rows = await result(port, "/zec/mainnet", "getaddressdeltas", [{ addresses: [address], start: 1, end: tip }]);
    assert.deepEqual(rows.filter((row) => row.txid === selfId).map((row) => [row.index, row.satoshis]), [[0, 169_980_000], [0, -169_990_000]]);
    // Heights stay put: the same rows on a second read, nothing new after the tip, and the confirmations follow the tip.
    assert.deepEqual(await result(port, "/zec/mainnet", "getaddressdeltas", [{ addresses: [address], start: 1, end: tip }]), rows);
    assert.deepEqual(await result(port, "/zec/mainnet", "getaddressdeltas", [{ addresses: [address], start: tip + 1, end: 10_000_000 }]), []);
    const status = await result(port, "/zec/mainnet", "getrawtransaction", [txid, 1]);
    assert.equal(status.height, change.height);
    assert.equal(status.confirmations, tip - change.height + 1);
  }, { confirmMs: 600_000 });
});

test("HyperCore, the LLM shape and the not yet mocked hosts", async () => {
  await withServer(async ({ port, state }) => {
    for (const host of ["api.hyperliquid.xyz", "api.hyperliquid-testnet.xyz"]) {
      const info = async (body) => JSON.parse((await ask(port, { host, target: "/info", body })).text);
      const meta = await info({ type: "spotMeta" });
      for (const token of meta.tokens) assert.match(token.tokenId, /^0x[0-9a-f]{32}$/u);
      assert.equal((await info({ type: "spotClearinghouseState", user: "0x" })).balances[0].total, "250.5");
      assert.equal((await info({ type: "clearinghouseState", user: "0x" })).withdrawable, "100.5");
      const ledger = await info({ type: "userNonFundingLedgerUpdates", user: "0xAB" });
      assert.deepEqual(ledger.map(({ delta }) => [delta.type, delta.usdc, delta.destination ?? null]), [["deposit", "25.0", null], ["internalTransfer", "3.5", "0xab"]]);
      assert.deepEqual(await info({ type: "userNonFundingLedgerUpdates", user: "0xab", startTime: ledger[1].time + 1 }), []);
      assert.equal((await ask(port, { host, target: "/info", body: { type: "allMids" } })).status, 422);
      assert.deepEqual(JSON.parse((await ask(port, { host, target: "/exchange", body: { action: {}, nonce: 7 } })).text), { status: "ok", response: { type: "default" } });
    }
    assert.deepEqual(state.sends.map(({ kind, network, id: nonce }) => [kind, network, nonce]), [["hc", "api.hyperliquid.xyz", 7], ["hc", "api.hyperliquid-testnet.xyz", 7]]);
    const answer = await ask(port, { target: "/llm/v1/chat/completions", body: { model: "m", messages: [] }, headers: { authorization: ["Bearer", "x"].join(" "), "user-agent": "lab-agent/9" } });
    const choice = JSON.parse(answer.text).choices[0];
    assert.deepEqual([choice.finish_reason, Object.keys(JSON.parse(choice.message.content))], ["stop", ["summary", "actions", "unknowns"]]);
    // The record has header names only.
    const entry = state.requests.at(-1);
    assert.ok(entry.headers.includes("authorization"));
    assert.ok(!JSON.stringify(state.requests).includes("Bearer"));
    assert.ok(entry.headers.includes("user-agent") && !JSON.stringify(state.requests).includes("lab-agent"));
    for (const host of FIXED_HOSTS.filter((name) => name.includes("walletconnect"))) assert.equal((await ask(port, { host, method: "GET" })).status, 501, host);
  });
});

test("the lab page and file: GET /lab/page and /lab/file only (2026-12-05 A4-6, 2026-12-06 A4-8 review)", async () => {
  await withServer(async ({ port, state }) => {
    const page = await ask(port, { method: "GET", target: "/lab/page" });
    assert.deepEqual([page.status, page.headers["content-type"], page.text], [200, "text/html; charset=utf-8", LAB_PAGE]);
    assert.equal((await ask(port, { method: "GET", host: APP_HOST, target: "/lab/page" })).status, 200);
    assert.equal((await ask(port, { method: "POST", target: "/lab/page", body: {} })).status, 404);
    assert.equal((await ask(port, { method: "GET", target: "/lab/other" })).status, 404);
    // 2026-12-06 A4-8 review: the attachment.
    const file = await ask(port, { method: "GET", host: APP_HOST, target: "/lab/file" });
    assert.deepEqual([file.status, file.headers["content-type"], file.headers["content-disposition"], file.text],
      [200, "application/octet-stream", "attachment; filename=\"lab.bin\"", LAB_FILE]);
    assert.equal((await ask(port, { method: "POST", target: "/lab/file", body: {} })).status, 404);
    assert.equal((await ask(port, { method: "GET", target: "/lab/page/x" })).status, 404);
    // 2026-12-11 A7-3: the pairing-link pages answer only after a pairing.
    assert.equal((await ask(port, { method: "GET", target: "/lab/wc" })).status, 404);
    assert.equal((await ask(port, { method: "GET", target: "/lab/wcauto" })).status, 404);
    assert.equal(state.sends.length, 0);
  });
});

test("the test-dapp's https copy: the repository's bytes, a fixed table, GET only (2026-12-06 A4-9)", async () => {
  await withServer(async ({ port, state }) => {
    const index = await ask(port, { method: "GET", host: APP_HOST, target: "/test-dapp/" });
    assert.deepEqual([index.status, index.headers["content-type"], index.headers["cache-control"], index.headers["x-content-type-options"]],
      [200, "text/html; charset=utf-8", "no-store", "nosniff"]);
    assert.equal(index.text, await read("extension/test-dapp/index.html"));
    for (const name of ["index.html", "app.js", "sol.js", "keccak.js"]) {
      const file = await ask(port, { method: "GET", target: `/test-dapp/${name}` });
      assert.equal(file.status, 200, name);
      assert.equal(file.text, await read(`extension/test-dapp/${name}`), name);
      assert.equal(file.headers["content-type"], TEST_DAPP_FILES.get(name), name);
    }
    for (const target of ["/test-dapp", "/test-dapp/serve.mjs", "/test-dapp/app.js/", "/test-dapp/../mock-chain.mjs", "/test-dapp/%2e%2e/scripts/mock-chain.mjs",
      "/test-dapp/x/app.js", "/test-dapp/APP.JS", "/test-dapp//app.js"]) {
      assert.equal((await ask(port, { method: "GET", target })).status, 404, target);
    }
    assert.equal((await ask(port, { method: "POST", target: "/test-dapp/app.js", body: {} })).status, 404);
    assert.equal(state.sends.length, 0);
  });
});

test("the ecrecover precompile answers eth_call to address 1 (2026-12-06 A4-9)", async () => {
  // A signature made here with a throwaway key: the precompile gives back its address.
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "secp256k1" });
  const point = publicKey.export({ format: "jwk" });
  const raw = Buffer.concat([Buffer.from(point.x, "base64url"), Buffer.from(point.y, "base64url")]);
  const address = `0x${hex(keccak256(raw).subarray(12))}`;
  // Node's ECDSA signs the SHA-256 of what it is given: that hash is the digest the precompile reads.
  const message = Buffer.from("hello");
  const digest = createHash("sha256").update(message).digest();
  const der = sign("sha256", message, { key: privateKey, dsaEncoding: "ieee-p1363" });
  const r = der.subarray(0, 32);
  let s = BigInt(`0x${hex(der.subarray(32))}`);
  const n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  if (s > n / 2n) s = n - s;
  const word = (value) => value.toString(16).padStart(64, "0");
  const inputs = [27n, 28n].map((v) => `0x${hex(digest)}${word(v)}${hex(r)}${word(s)}`);
  const answers = inputs.map((input) => ecrecover(input));
  assert.ok(answers.includes(`0x${address.slice(2).padStart(64, "0")}`), JSON.stringify({ answers, address }));
  assert.equal(ecrecover(`0x${hex(digest)}${word(29n)}${hex(r)}${word(s)}`), "0x");
  assert.equal(ecrecover("0x1234"), "0x");
  await withServer(async ({ port }) => {
    const answer = await rpc(port, "/evm/11155111", "eth_call", [{ to: ECRECOVER, input: inputs[0] }, "latest"]);
    assert.equal(answer.result, answers[0]);
    // Address 1 is no token afterwards.
    assert.equal((await rpc(port, "/evm/11155111", "eth_getCode", [ECRECOVER, "latest"])).result, "0x");
  });
});

// 2026-12-11 A7-1 (spec/15 §12, spec/13 §4): the relay. A raw TLS client makes the upgrade, so the mock's answer is seen byte by byte.
const upgraded = new Set();
function upgrade(port, { host = RELAY_HOSTS[0], hostHeader = host, target = "/?auth=jwt&projectId=0123456789abcdef&ua=wc-2", key = randomBytes(16).toString("base64"), headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    const socket = tlsConnect({ host: BIND, port, servername: host, ca: leaf.cert }, () => {
      upgraded.add(socket);
      const lines = [`GET ${target} HTTP/1.1`, `host: ${hostHeader}`, "upgrade: websocket", "connection: Upgrade", `sec-websocket-key: ${key}`, "sec-websocket-version: 13",
        ...Object.entries(headers).map(([name, value]) => `${name}: ${value}`)];
      socket.write(`${lines.join("\r\n")}\r\n\r\n`);
    });
    let buffer = Buffer.alloc(0);
    const onData = (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      const end = buffer.indexOf("\r\n\r\n");
      if (end < 0) return;
      socket.off("data", onData);
      const head = buffer.subarray(0, end).toString("latin1").split("\r\n");
      const fields = Object.fromEntries(head.slice(1).map((line) => [line.slice(0, line.indexOf(":")).toLowerCase(), line.slice(line.indexOf(":") + 1).trim()]));
      const read = relayReader(false);
      const frames = [];
      const waiters = [];
      let failure = null;
      const settle = () => {
        while (waiters.length > 0 && frames.length > 0) waiters.shift().done(frames.shift());
        if (failure !== null) while (waiters.length > 0) waiters.shift().fail(failure);
      };
      const take = (more) => { try { frames.push(...read(more)); } catch (error) { failure = error; } settle(); };
      socket.on("data", take);
      socket.on("end", () => { while (waiters.length > 0) waiters.shift().done(null); });
      const next = () => new Promise((done, fail) => { waiters.push({ done, fail }); settle(); });
      take(buffer.subarray(end + 4));
      resolve({ status: Number(head[0].split(" ")[1]), fields, key, socket, next, send: (opcode, text) => socket.write(relayFrame(opcode, Buffer.from(text), { mask: [9, 8, 7, 6] })) });
    };
    socket.on("data", onData);
    socket.on("error", reject);
  });
}

test("the relay: upgrade, irn calls, ping, close; a refused project, bad requests and the lab kinds (2026-12-11 A7-1)", async () => {
  await withServer(async ({ port, state }) => {
    const relay = await upgrade(port);
    assert.equal(relay.status, 101);
    assert.equal(relay.fields["sec-websocket-accept"], relayAccept(relay.key));
    assert.equal(relayAccept("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    assert.equal(relay.fields["sec-websocket-extensions"], undefined);
    relay.send(0x1, JSON.stringify({ id: 5, jsonrpc: "2.0", method: "irn_subscribe", params: { topic: "00".repeat(32) } }));
    const subscribed = await relay.next();
    assert.equal(subscribed.opcode, 0x1);
    assert.equal(JSON.parse(subscribed.payload.toString("utf8")).id, 5);
    assert.equal(typeof JSON.parse(subscribed.payload.toString("utf8")).result, "string");
    relay.send(0x1, JSON.stringify({ id: 6, jsonrpc: "2.0", method: "irn_publish", params: {} }));
    assert.equal(JSON.parse((await relay.next()).payload.toString("utf8")).result, true);
    relay.send(0x1, JSON.stringify({ id: 7, jsonrpc: "2.0", method: "irn_other", params: {} }));
    assert.equal(JSON.parse((await relay.next()).payload.toString("utf8")).error.code, -32601);
    relay.send(0x9, "p");
    assert.deepEqual(await relay.next(), { fin: true, opcode: 0xa, payload: Buffer.from("p") });
    relay.socket.write(relayFrame(0x8, Buffer.from([0x03, 0xe8]), { mask: [1, 1, 1, 1] }));
    assert.deepEqual(await relay.next(), { fin: true, opcode: 0x8, payload: Buffer.from([0x03, 0xe8]) });
    // The project id the mock refuses: 401 (spec/13 §4's 5-minute retry).
    const refused = await upgrade(port, { target: `/?auth=jwt&projectId=${REFUSED_PROJECT}&ua=wc-2` });
    assert.equal(refused.status, 401);
    // Bad requests: no key, a wrong version, another path, a host that is not ours.
    assert.equal((await upgrade(port, { key: "short" })).status, 400);
    assert.equal((await upgrade(port, { target: "/other" })).status, 400);
    assert.equal((await upgrade(port, { hostHeader: "example.com" })).status, 421);
    // The lab kinds.
    const echo = await upgrade(port, { host: MOCK_HOST, target: "/ws/echo" });
    echo.send(0x1, "x".repeat(70_000));
    assert.equal((await echo.next()).payload.length, 70_000);
    const fragments = await upgrade(port, { host: MOCK_HOST, target: "/ws/fragments" });
    const got = [await fragments.next(), await fragments.next(), await fragments.next(), await fragments.next()];
    assert.deepEqual(got.map((frame) => [frame.fin, frame.opcode, frame.payload.toString("utf8")]),
      [[false, 0x1, "frag"], [true, 0x9, "between"], [false, 0x0, "men"], [true, 0x0, "ted"]]);
    const bad = await upgrade(port, { host: MOCK_HOST, target: "/ws/badaccept" });
    assert.equal(bad.status, 101);
    assert.notEqual(bad.fields["sec-websocket-accept"], relayAccept(bad.key));
    const extension = await upgrade(port, { host: MOCK_HOST, target: "/ws/extension" });
    assert.equal(extension.fields["sec-websocket-extensions"], "permessage-deflate");
    const oversize = await upgrade(port, { host: MOCK_HOST, target: "/ws/oversize" });
    await assert.rejects(oversize.next(), /size/u);
    // An unmasked client frame is refused with 1002.
    const strict = await upgrade(port, { host: MOCK_HOST, target: "/ws/echo" });
    strict.socket.write(relayFrame(0x1, Buffer.from("plain")));
    assert.deepEqual(await strict.next(), { fin: true, opcode: 0x8, payload: Buffer.from([0x03, 0xea]) });
    for (const socket of upgraded) socket.destroy();
    upgraded.clear();
    // The record names paths and counts, never the query (the auth token and the project id) or a message.
    const record = JSON.stringify({ requests: state.requests, relay: state.relay });
    assert.ok(!record.includes("0123456789abcdef") && !record.includes(REFUSED_PROJECT) && !record.includes("irn_subscribe") && !record.includes("jwt"), record);
    assert.ok(state.relay.some((line) => line.kind === "relay" && line.event === "text" && line.bytes > 0));
    assert.ok(state.relay.some((line) => line.kind === "relay" && line.event === "unauthorized"));
  });
});

// 2026-12-11 A7-2 (spec/15 §12.1, spec/13 §3–§5): the relay's mailbox and mock dApp, played against by a wallet written here.
test("the mock dApp: a pairing, its proposal kept until acknowledged, the session key, a request and its answer (2026-12-11 A7-2)", async () => {
  await withServer(async ({ port, state }) => {
    const paired = await ask(port, { target: "/control/wcpair", body: {} });
    const { uri } = JSON.parse(paired.text);
    const match = /^wc:([0-9a-f]{64})@2\?relay-protocol=irn&symKey=([0-9a-f]{64})&expiryTimestamp=\d+$/u.exec(uri);
    assert.ok(match, uri);
    const [, pairingTopic, symHex] = match;
    const symKey = Buffer.from(symHex, "hex");
    const json = (frame) => JSON.parse(frame.payload.toString("utf8"));
    let id = 10;
    const call = (relay, method, params) => relay.send(0x1, JSON.stringify({ id: ++id, jsonrpc: "2.0", method, params }));
    // A first connection subscribes and gets the proposal, but does not acknowledge it: the next subscribe gets it again.
    const first = await upgrade(port);
    call(first, "irn_subscribe", { topic: pairingTopic });
    assert.equal(json(await first.next()).result.length, 64);
    const kept = json(await first.next());
    assert.equal(kept.method, "irn_subscription");
    first.socket.destroy();
    const relay = await upgrade(port);
    call(relay, "irn_subscribe", { topic: pairingTopic });
    await relay.next();
    const again = json(await relay.next());
    assert.equal(again.id, kept.id, "not acknowledged: delivered again");
    relay.send(0x1, JSON.stringify({ id: again.id, jsonrpc: "2.0", result: true }));
    const proposal = JSON.parse(wcOpen(symKey, again.params.data.message));
    assert.equal(proposal.method, "wc_sessionPropose");
    // The wallet's approval: its public key gives both sides the same session key.
    const wallet = x25519Pair();
    const dappPublic = Buffer.from(proposal.params.proposer.publicKey, "hex");
    const sessionKey = wcSessionKey(wallet.privateKey, dappPublic);
    const sessionTopic = hex(sha256(sessionKey));
    // As the wallet does: the settle on the session topic first (kept until the approval names that topic), then the answer.
    const account = "0x9858effd232b4033e47d90003d41ec34ecaeda94";
    call(relay, "irn_subscribe", { topic: sessionTopic });
    await relay.next();
    call(relay, "irn_publish", { topic: sessionTopic, tag: 1102, ttl: 300,
      message: wcSeal(sessionKey, JSON.stringify({ id: 77, jsonrpc: "2.0", method: "wc_sessionSettle", params: { namespaces: { eip155: { accounts: [`eip155:1:${account}`] } } } })) });
    await relay.next();
    call(relay, "irn_publish", { topic: pairingTopic, tag: 1101, ttl: 300,
      message: wcSeal(symKey, JSON.stringify({ id: proposal.id, jsonrpc: "2.0", result: { relay: { protocol: "irn" }, responderPublicKey: hex(wallet.publicRaw) } })) });
    await relay.next();
    const settled = json(await relay.next());
    assert.deepEqual(JSON.parse(wcOpen(sessionKey, settled.params.data.message)), { id: 77, jsonrpc: "2.0", result: true });
    relay.send(0x1, JSON.stringify({ id: settled.id, jsonrpc: "2.0", result: true }));
    // A request on the session, and the wallet's answer.
    const asked = JSON.parse((await ask(port, { target: "/control/wcrequest", body: {} })).text);
    const delivered = json(await relay.next());
    const request = JSON.parse(wcOpen(sessionKey, delivered.params.data.message));
    assert.deepEqual([request.id, request.method, request.params.chainId, request.params.request.method, request.params.request.params[1]],
      [asked.id, "wc_sessionRequest", "eip155:1", "personal_sign", account]);
    call(relay, "irn_publish", { topic: sessionTopic, tag: 1109, ttl: 300,
      message: wcSeal(sessionKey, JSON.stringify({ id: asked.id, jsonrpc: "2.0", error: { code: 4100, message: "Unauthorized" } })) });
    await relay.next();
    await new Promise((done) => setTimeout(done, 50));
    assert.deepEqual(state.wc.log.map((line) => line.event), ["paired", "acked", "approved", "settled", "acked", "request", "answer"]);
    assert.deepEqual(state.wc.log.at(-1), { dapp: 1, event: "answer", id: asked.id, ok: false, code: 4100 });
    // Without an approved session there is no request; the record never holds a key, topic or account.
    const second = JSON.parse((await ask(port, { target: "/control/wcpair", body: {} })).text);
    // 2026-12-11 A7-3 (spec/15 §12.2 ③): the lab pages carry the newest pairing link, to tap or followed on load.
    const page = await ask(port, { method: "GET", target: "/lab/wc" });
    assert.equal(page.status, 200);
    assert.ok(page.text.includes(`href="${second.uri}"`), page.text);
    const auto = await ask(port, { method: "GET", target: "/lab/wcauto" });
    assert.ok(auto.text.includes(`location.href = ${JSON.stringify(second.uri)}`), auto.text);
    assert.equal((await ask(port, { method: "POST", target: "/lab/wc", body: {} })).status, 404);
    const record = JSON.stringify(state.wc.log);
    for (const secret of [symHex, pairingTopic, sessionTopic, account.slice(2), hex(sessionKey)]) assert.ok(!record.includes(secret), secret);
    relay.socket.destroy();
  });
});

test("faults for the transport tests", async () => {
  await withServer(async ({ port, state }) => {
    const call = (kind) => ask(port, { target: `/fault/${kind}`, body: { jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] } });
    const redirect = await call("redirect");
    assert.deepEqual([redirect.status, redirect.headers.location], [307, `https://${MOCK_HOST}/evm/1`]);
    assert.equal((await call("status/503")).status, 503);
    assert.equal((await call("close")).status, 200);
    await assert.rejects(call("short"), /aborted|ECONNRESET/u);
    assert.equal((await call("oversize")).text.length, 20 * 1_048_576);
    assert.equal((await call("nothing")).status, 404);
    await assert.rejects(call("drop"), /socket hang up|ECONNRESET/u);
    const headers = (extra) => ask(port, { target: "/fault/headers", headers: { "user-agent": "YourWallet/3", "accept-encoding": "identity", ...extra } });
    assert.equal((await headers({})).status, 200);
    assert.equal((await headers({ "user-agent": "Dalvik/2.1.0" })).status, 418);
    assert.equal((await headers({ "accept-encoding": "gzip" })).status, 418);
    assert.equal((await headers({ cookie: "a=b" })).status, 418);
    assert.equal((await headers({ referer: "https://x.example.com/" })).status, 418);
    assert.equal((await headers({ origin: "https://x.example.com" })).status, 418);
    // 2026-11-27 A3-2 review: `declared` names 20 MiB, sends 64 KiB and waits for the client to close.
    const declared = await new Promise((resolve, reject) => {
      const request = httpsRequest({
        host: BIND, port, servername: MOCK_HOST, ca: leaf.cert, method: "GET", path: "/fault/declared", agent: false,
        headers: { host: `${MOCK_HOST}:${port}` },
      }, (response) => {
        let bytes = 0;
        response.on("error", () => {});
        response.on("data", (chunk) => {
          bytes += chunk.length;
          if (bytes >= 65_536) { request.destroy(); resolve({ status: response.statusCode, length: response.headers["content-length"], bytes }); }
        });
      });
      request.on("error", reject);
      request.end();
    });
    assert.deepEqual(declared, { status: 200, length: String(20 * 1_048_576), bytes: 65_536 });
    assert.equal(state.requests.length, 14);
    assert.equal((await ask(port, { target: "/evm/1", body: " ".repeat(1_048_577) }).catch(() => ({ status: 413 }))).status, 413);
    assert.equal((await ask(port, { target: "/evm/1", body: "{" })).status, 400);
    assert.equal((await ask(port, { target: "/evm/0", body: {} })).status, 404);
  });
});

// 2026-11-29 A3-11: a held send is taken once (recorded, the nonce follows it) and never answered; the client gives up.
test("a held send is recorded once and never answered", async () => {
  await withServer(async ({ port, state }) => {
    const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_sendRawTransaction", params: [`0x${BESU}`] });
    const outcome = await new Promise((resolve) => {
      const request = httpsRequest({
        host: BIND, port, servername: MOCK_HOST, ca: leaf.cert, method: "POST", path: "/evm/4/hangsend", agent: false,
        headers: { host: `${MOCK_HOST}:${port}`, "content-type": "application/json", "content-length": Buffer.byteLength(body) },
      }, () => resolve("answered"));
      request.on("error", () => resolve("closed"));
      request.setTimeout(700, () => { request.destroy(); });
      request.end(body);
    });
    assert.equal(outcome, "closed");
    assert.deepEqual(state.sends.map(({ kind, network, id: sent }) => [kind, network, sent]),
      [["evm", 4, "0x2e564c87eb4b40e7f469b2eec5aa5d18b0b46a24e8bf0919439cfb0e8fcae446"]]);
    assert.equal(state.requests.filter((entry) => entry.path === "/evm/4/hangsend").length, 1);
    // Every other method of the same path is answered.
    assert.equal(await result(port, "/evm/4/hangsend", "eth_chainId"), "0x4");
    assert.equal(await result(port, "/evm/4/hangsend", "eth_getTransactionCount", ["0xfe3b557e8fb62b89f4916b721be55ceb828dbd73", "pending"]), "0x334");
    assert.equal(state.sends.length, 1);
    // 2026-11-29 A3-11 review: a batch that holds a send is held too (recorded, never answered); before, it was answered.
    const batch = JSON.stringify([
      { jsonrpc: "2.0", id: 2, method: "eth_chainId", params: [] },
      { jsonrpc: "2.0", id: 3, method: "eth_sendRawTransaction", params: [`0x${BESU}`] },
    ]);
    const batched = await new Promise((resolve) => {
      const request = httpsRequest({
        host: BIND, port, servername: MOCK_HOST, ca: leaf.cert, method: "POST", path: "/evm/4/hangsend", agent: false,
        headers: { host: `${MOCK_HOST}:${port}`, "content-type": "application/json", "content-length": Buffer.byteLength(batch) },
      }, () => resolve("answered"));
      request.on("error", () => resolve("closed"));
      request.setTimeout(700, () => { request.destroy(); });
      request.end(batch);
    });
    assert.equal(batched, "closed");
    // The same bytes again: taken as the send already known, not a second one (counted in `posts`, 2026-11-30 A3-12 review).
    assert.equal(state.sends.length, 1);
    assert.equal(state.sends[0].posts, 2);
    assert.equal(state.requests.filter((entry) => entry.path === "/evm/4/hangsend").length, 4);
  });
});

// 2026-11-30 A3-12 review: `blackhole` holds a send like `hangsend` but never records it, so the chain never learns it.
test("a blackholed send is held, never recorded and unknown to the chain", async () => {
  await withServer(async ({ port, state }) => {
    const held = (target, method, params) => new Promise((resolve) => {
      const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method, params });
      const request = httpsRequest({
        host: BIND, port, servername: MOCK_HOST, ca: leaf.cert, method: "POST", path: target, agent: false,
        headers: { host: `${MOCK_HOST}:${port}`, "content-type": "application/json", "content-length": Buffer.byteLength(body) },
      }, () => resolve("answered"));
      request.on("error", () => resolve("closed"));
      request.setTimeout(700, () => { request.destroy(); });
      request.end(body);
    });
    assert.equal(await held("/evm/4/blackhole", "eth_sendRawTransaction", [`0x${BESU}`]), "closed");
    assert.equal(await result(port, "/evm/4/blackhole", "eth_getTransactionByHash", ["0x2e564c87eb4b40e7f469b2eec5aa5d18b0b46a24e8bf0919439cfb0e8fcae446"]), null);
    assert.equal(await result(port, "/evm/4/blackhole", "eth_getTransactionCount", ["0xfe3b557e8fb62b89f4916b721be55ceb828dbd73", "pending"]), "0x0");
    const blockhash = (await result(port, "/sol/devnet/blackhole", "getLatestBlockhash", [{}])).value.blockhash;
    assert.equal(await held("/sol/devnet/blackhole", "sendTransaction", [solTx(9, blockhash), { encoding: "base64" }]), "closed");
    assert.deepEqual((await result(port, "/sol/devnet/blackhole", "getSignatureStatuses", [[base58Encode(Buffer.alloc(64, 9))], {}])).value, [null]);
    assert.equal(await held("/btc/testnet4/blackhole", "sendrawtransaction", ["00"]), "closed");
    assert.ok(await result(port, "/btc/testnet4/blackhole", "getblockcount") > 0);
    assert.deepEqual(state.sends, []);
    assert.equal(state.requests.filter((entry) => entry.path.endsWith("/blackhole")).length, 8);
  });
});

// 2026-12-07 A4-12: `slowread` answers every read the same as the plain path, only `slowReadMs` late (7 s by default,
// under the app's 10 s receive limit); a client that gave up first gets nothing.
// 2026-12-08 A4-12 review: the closed client is checked on the server's side — a send in it is never taken (no
// `state.sends` entry, no recorded send line) after the held time passed; before, only the client's own close was seen,
// which holds whatever the server does. A send the late answer takes is recorded like any other.
test("a slow read is the plain chain's answer, held slowReadMs (2026-12-07 A4-12)", async () => {
  const recorded = [];
  await withServer(async ({ port, state }) => {
    assert.equal(createMock().state.slowReadMs, 7_000);
    const plain = Date.now();
    assert.equal(await result(port, "/evm/11155111", "eth_chainId"), "0xaa36a7");
    assert.ok(Date.now() - plain < 300);
    for (const [method, expected] of [["eth_chainId", /^0xaa36a7$/u], ["eth_blockNumber", /^0x[0-9a-f]+$/u]]) {
      const started = Date.now();
      assert.match(await result(port, "/evm/11155111/slowread", method), expected);
      const took = Date.now() - started;
      assert.ok(took >= 380 && took < 1_500, `${method} took ${took} ms`);
    }
    const outcome = await new Promise((resolve) => {
      const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_sendRawTransaction", params: [`0x${BESU}`] });
      const request = httpsRequest({
        host: BIND, port, servername: MOCK_HOST, ca: leaf.cert, method: "POST", path: "/evm/4/slowread", agent: false,
        headers: { host: `${MOCK_HOST}:${port}`, "content-type": "application/json", "content-length": Buffer.byteLength(body) },
      }, () => resolve("answered"));
      request.on("error", () => resolve("closed"));
      request.setTimeout(100, () => { request.destroy(); });
      request.end(body);
    });
    assert.equal(outcome, "closed");
    await new Promise((done) => { setTimeout(done, 700); });
    assert.deepEqual(state.sends, []);
    assert.deepEqual(recorded.filter((line) => line.send !== undefined), []);
    // The same send on an open connection: answered late with its hash, taken once and recorded.
    const started = Date.now();
    const hash = await result(port, "/evm/4/slowread", "eth_sendRawTransaction", [`0x${BESU}`]);
    assert.ok(Date.now() - started >= 380);
    assert.equal(hash, `0x${hex(keccak256(Buffer.from(BESU, "hex")))}`);
    assert.deepEqual(state.sends.map(({ kind, network, id: sent }) => [kind, network, sent]), [["evm", 4, hash]]);
    const sendLines = recorded.filter((line) => line.send !== undefined);
    assert.deepEqual(sendLines.map(({ send, network, id: sent }) => [send, network, sent]), [["evm", 4, hash]]);
    assert.equal(sendLines[0].n, state.requests.at(-1).n);
    assert.equal(state.requests.filter((entry) => entry.path === "/evm/11155111/slowread").length, 2);
    assert.equal(state.requests.filter((entry) => entry.path === "/evm/4/slowread").length, 2);
  }, { slowReadMs: 400, record: (line) => recorded.push(line) });
});

test("requests never change another network's or another server's state", () => {
  const [first, second] = [createMock(), createMock()];
  first.state.sends.push(1);
  assert.deepEqual(second.state.sends, []);
});

// --- scripts/android-lab.ps1 (source rules; the device side is run on the emulators, spec/09 §2.6) -------------------------

test("the lab script uses the SDK's adb with the one-device server, a private port and emulator serials only", async () => {
  const script = await read("scripts/android-lab.ps1");
  assert.ok(script.startsWith("﻿"));
  const code = script.replace(/<#[\s\S]*?#>/gu, "").split(/\r?\n/u).filter((line) => !/^\s*#/u.test(line)).join("\n");
  for (const needed of [/--one-device', 'none', 'start-server/u, /ADB_MDNS\s*=\s*"0"/u, /ADB_MDNS_AUTO_CONNECT\s*=\s*"0"/u, /ADB_USB\s*=\s*"0"/u]) assert.match(code, needed);
  // 2026-12-14 A7-15 (spec/09 §2.6): the default adb server (5037) is never stopped, started or restarted (another session
  // uses a phone through it): no adb command names its port, and its device list is read with the wire protocol only.
  assert.doesNotMatch(code, /'-P'|-P\s+5037|ANDROID_ADB_SERVER_PORT\s*=\s*"5037"/u);
  assert.match(code, /Get-AdbServerDevices 5037/u);
  // Every adb start goes through Invoke-Adb (serial checked) or the two server commands.
  assert.equal((code.match(/&\s+\$AdbExe/gu) ?? []).length, 1, "one adb call site");
  assert.doesNotMatch(code, /\badb\s+(?:connect|pair|mdns|tcpip|usb)\b|'(?:connect|pair|mdns|tcpip|usb|disconnect)'/u);
  assert.doesNotMatch(code, /tailscale|-d\s+shell|--licenses|sdkmanager/iu);
  assert.doesNotMatch(code, /[A-Za-z]:\\Users\\/u);
  // No key or certificate text in the repository.
  for (const file of ["scripts/android-lab.ps1", "scripts/android-lab/LabProbe.java", "scripts/mock-chain.mjs", "scripts/mock-chain.test.mjs"]) {
    assert.doesNotMatch(await read(file), new RegExp(["BEGIN", "(?:[A-Z]+ )*(?:PRIVATE KEY|CERTIFICATE)"].join(" "), "u"), file);
  }
  const port = /\$ServerPort\s*=\s*(\d+)/u.exec(code);
  const scan = /ADB_LOCAL_TRANSPORT_MAX_PORT\s*=\s*"(\d+)"/u.exec(code);
  assert.ok(Number(port[1]) > 5_585 && Number(port[1]) !== 5_037, "the server port is outside adb's emulator scan");
  // 2026-12-14 A7-15 (spec/09 §2.6): the lab's server scans no emulator port (an end below 5555), so no other emulator is seen
  // by it, and the lab emulator's console and adb ports lie above the default server's scan (5554-5585), so the default
  // server does not see it. Before (2026-12-12 A7-6), the scan ended at the lab emulator's adb port 5581, inside that range.
  const emulator = /\$EmulatorPort\s*=\s*(\d+)/u.exec(code);
  assert.ok(Number(scan[1]) < 5_555, "the lab's server scans no emulator port");
  assert.ok(Number(emulator[1]) > 5_585 && Number(emulator[1]) % 2 === 0, "the lab emulator is outside the default server's scan");
  // The app is started only right after the cut-off proof.
  const start = code.indexOf("'am', 'start'");
  assert.ok(start > 0 && code.lastIndexOf("Assert-CutOff", start) > code.lastIndexOf("\nfunction ", start), "am start only after Assert-CutOff in the same function");
  assert.equal(code.match(/'am', 'start/gu).length, 1);
});

// 2026-11-26 A3-1 review: an adb command could reboot the emulator (rules, hosts and CA gone, the app kept) or start the app in a
// way the start pattern does not know (input tap, a pushed script, cmd shortcut). Every command is now checked before and after.
test("the lab's adb action refuses a reboot and checks the cut-off around every command", async () => {
  const code = (await read("scripts/android-lab.ps1")).split(/\r?\n/u).filter((line) => !/^\s*#/u.test(line)).join("\n");
  const body = (name) => {
    const start = code.indexOf(`\nfunction ${name}`);
    assert.ok(start > 0, name);
    return code.slice(start, code.indexOf("\n}", start) + 2);
  };
  const adb = body("Invoke-LabAdb");
  const order = ["Test-LabAdbArgs $AdbArgs", 'Test-CutOffState "before"', "Invoke-Adb $AdbArgs", 'Test-CutOffState "after"', "Stop-LabAll"].map((part) => adb.indexOf(part));
  assert.ok(order.every((at, i) => at > 0 && (i === 0 || at > order[i - 1])), `order ${order}`);
  assert.equal((code.match(/Invoke-Adb \$AdbArgs/gu) ?? []).length, 1, "the adb action's command is sent in one place");
  // The cheap check ties the rules to a full proof of this boot: the stamp is cleared first, written only after a pass, and cleared on stop.
  const proof = body("Assert-CutOff");
  assert.ok(proof.indexOf("Remove-Item -LiteralPath $ProofFile") < proof.indexOf("Get-CutOffProblems") && proof.indexOf("Get-CutOffProblems") < proof.indexOf("WriteAllText($ProofFile"));
  assert.match(body("Test-CutOffState"), /Get-CutOffStateProblems[\s\S]*Get-BootId/u);
  assert.match(body("Stop-LabAll"), /Remove-Item -LiteralPath \$ProofFile/u);
  assert.match(body("Get-ExpectedRules"), /getprop sys\.powerctl; getprop sys\.shutdown\.requested" = @\(\)/u);
  if (process.platform !== "win32") return;
  const cases = [
    [true, "shell", "echo hi"], [true, "shell", "input tap 1 2"], [true, "install", "-r", "x.apk"], [true, "uninstall", "dev.yw.app"],
    [true, "reverse", "tcp:5173", "tcp:5173"], [true, "reverse", "--list"], [true, "reverse", "--remove-all"], [true, "emu", "finger", "touch", "1"],
    [false], [false, "reboot"], [false, "root"], [false, "shell", "reboot"], [false, "exec-out", "reboot -p"], [false, "shell", "setprop sys.powerctl reboot"],
    [false, "shell", "svc power reboot"], [false, "reverse", "tcp:5173", "tcp:8080"], [false, "reverse", "tcp:8080", "tcp:8080"],
    [false, "emu", "avd", "snapshot", "load", "x"], [false, "emu", "kill"], [false, "connect", "127.0.0.1:5555"], [false, "forward", "tcp:1", "tcp:2"],
    // 2026-12-05 A4-6: forward only to a WebView remote-debugging socket, PC → emulator.
    [true, "forward", "tcp:9333", "localabstract:webview_devtools_remote_6250"], [true, "forward", "--list"], [true, "forward", "--remove-all"],
    [false, "forward", "tcp:9333", "localabstract:chrome_devtools_remote"], [false, "forward", "tcp:9333", "tcp:5555"],
    [false, "forward", "tcp:9333", "localabstract:webview_devtools_remote_6250", "x"], [false, "forward", "tcp:93", "localabstract:webview_devtools_remote_1"],
    [false, "forward", "--remove", "tcp:9333"], [false, "forward", "tcp:9333", "localfilesystem:/data/x"],
  ];
  const temp = await mkdtemp(path.join(os.tmpdir(), "yw-lab-"));
  try {
    const shell = path.join(process.env.SystemRoot ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
    const script = ". $env:YW_LAB_SCRIPT lib -ToolRoot $env:YW_LAB_TOOLS; foreach ($case in (ConvertFrom-Json $env:YW_LAB_CASES)) { [string](Test-LabAdbArgs @($case | Select-Object -Skip 1)) }";
    const out = execFileSync(shell, ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script], {
      encoding: "utf8", env: { ...process.env, YW_LAB_SCRIPT: path.join(root, "scripts", "android-lab.ps1"), YW_LAB_TOOLS: temp, YW_LAB_CASES: JSON.stringify(cases) },
    }).split(/\r?\n/u).filter((line) => line !== "");
    assert.deepEqual(out, cases.map(([expected]) => (expected ? "True" : "False")), JSON.stringify(cases.map((one, i) => [one.slice(1).join(" "), out[i]])));
  } finally { await rm(temp, { recursive: true, force: true }); }
});

// 2026-12-14 A7-15 (spec/09 §2.6): the lab reads the default adb server's device list over adb's wire protocol only (here a fake
// server on a free port), never with the adb program (which would start a server), and finds its own emulator there by the
// console serial or the loopback adb port; an answer it cannot read, or no server, is "not read" (the lab then stops its emulator).
test("the lab reads an adb server's device list over the wire and finds its own emulator in it", async () => {
  if (process.platform !== "win32") return;
  const answers = ["emulator-5554\tdevice\n", "emulator-5600\tdevice\nPHONE1\tunauthorized\n", "127.0.0.1:5601\toffline\n", "", null];
  const requests = [];
  let next = 0;
  const server = net.createServer((socket) => {
    socket.on("error", () => {});
    socket.once("data", (data) => {
      requests.push(data.toString("latin1"));
      const body = answers[next++];
      socket.end(body === null ? "FAIL0004nope" : `OKAY${body.length.toString(16).padStart(4, "0")}${body}`);
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const closed = await new Promise((resolve) => { const probe = net.createServer(); probe.listen(0, "127.0.0.1", () => { const free = probe.address().port; probe.close(() => resolve(free)); }); });
  const temp = await mkdtemp(path.join(os.tmpdir(), "yw-lab-"));
  try {
    const shell = path.join(process.env.SystemRoot ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
    const script = ". $env:YW_LAB_SCRIPT lib -ToolRoot $env:YW_LAB_TOOLS; foreach ($port in @($env:YW_LAB_PORT) * 5 + @($env:YW_LAB_CLOSED)) { $seen = Get-AdbServerDevices ([int]$port); \"$($seen.Ok)|$(Test-LabSerialListed $seen.Lines)|$(@($seen.Lines).Count)\" }";
    const { stdout } = await promisify(execFile)(shell, ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script], {
      encoding: "utf8", env: { ...process.env, YW_LAB_SCRIPT: path.join(root, "scripts", "android-lab.ps1"), YW_LAB_TOOLS: temp, YW_LAB_PORT: String(port), YW_LAB_CLOSED: String(closed) },
    });
    assert.deepEqual(stdout.split(/\r?\n/u).filter((line) => line !== ""), ["True|False|1", "True|True|2", "True|True|1", "True|False|0", "False|False|0", "False|False|0"]);
    assert.deepEqual(requests, Array(5).fill("000chost:devices"));
  } finally {
    server.close();
    await rm(temp, { recursive: true, force: true });
  }
});
