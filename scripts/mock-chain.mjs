// scripts/mock-chain.mjs — Android 에뮬레이터 시험의 로컬 모의 체인 서버(spec/09 §2.6, spec/15 §12·§18 56; 2026-11-26 A3-1).
// 실행: node scripts/mock-chain.mjs --tls <도구 폴더의 lab> [--port 18443] [--record <저장소 밖 파일>]
//       node scripts/mock-chain.mjs --list hosts | san | untrusted-san   (실험실 스크립트 android-lab.ps1이 읽는 이름 목록)
// - PC의 127.0.0.1에만 열고(주소를 고르는 옵션이 없다) 에뮬레이터는 10.0.2.2로 온다. Node 내장 모듈만 쓴다.
// - 나가는 연결이 없다: 이 파일은 요청을 만들거나 넘기는 API를 하나도 들여오지 않는다(mock-chain.test.mjs가 소스를 확인).
//   보내기 끝점은 거래를 기억하고 txid를 답할 뿐이고, 어떤 거래도 어디에도 전달되지 않는다.
// - 값은 공개 시험 벡터와 가짜 값뿐이다. 인증서·키는 저장소에 두지 않는다(--tls는 저장소 밖만). 기록에는 머리글의 이름만 남고 값은 하나도 남지 않는다(2026-11-26 A3-1 검토: 전에는 User-Agent의 값도 남았다).
import { appendFileSync, readFileSync, realpathSync } from "node:fs";
import { createServer } from "node:https";
import path from "node:path";
import { createSecureContext } from "node:tls";
import { fileURLToPath } from "node:url";
import {
  base58CheckDecode, base58Decode, base58Encode, blake2b, findProgramAddress, hex, keccak256, recoverAddress, rlpDecode, rlpEncode, segwitScript,
  randomKey, sha1, sha256, sha256d, wcOpen, wcSeal, wcSessionKey, x25519Pair,
} from "./lib/mock-crypto.mjs";

export const BIND = "127.0.0.1";
export const GUEST = "10.0.2.2";
export const DEFAULT_PORT = 18443;
const MAX_BODY = 1_048_576;
const CONFIRM_MS = 4_000;
// 2026-12-07 A4-12 (spec/09 §2.6, spec/15 §7.6): `/evm/<chain>/slowread` holds every answer this long — well under the
// app's 10 s per-call deadline (yw-engine `CALL_DEADLINE_MS`, which on the lab emulator also counts its own slow I/O: 9.5 s
// was a timeout there), so each read of the in-app browser keeps one of its read workers for about 7 s and a document's
// queued reads reach the 60 s read deadline.
const SLOW_READ_MS = 7_000;

// The leaf certificate's names. `wrong.mock.test` is served with this leaf but is not in it; `untrusted.mock.test` gets a
// leaf of a CA that is in no store. The fixed hosts are the live hosts the app knows by itself (spec/04 §6.1, spec/08 §4,
// spec/13): in the lab they must be the mock, never the Internet.
export const MOCK_HOST = "mock.test";
export const APP_HOST = "app.mock.test";
export const WRONG_HOST = "wrong.mock.test";
export const UNTRUSTED_HOST = "untrusted.mock.test";
export const FIXED_HOSTS = [
  "api.hyperliquid.xyz", "api.hyperliquid-testnet.xyz", "mempool.space",
  "relay.walletconnect.org", "relay.walletconnect.com", "verify.walletconnect.org", "verify.walletconnect.com",
];
export const LEAF_HOSTS = [MOCK_HOST, APP_HOST, ...FIXED_HOSTS];
export const ALL_HOSTS = [...LEAF_HOSTS, WRONG_HOST, UNTRUSTED_HOST];

// Public chain constants (the same as yw-core evm/chain.rs, btc/network.rs, zec/network.rs and rpc/mod.rs; the test compares them).
export const EVM_GENESIS = new Map([
  [1, "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"],
  [11155111, "25a5cc106eea7138acab33231d7160d69cb777ee0c2c553fcddf5138993e6dd9"],
  [42161, "7ee576b35482195fc49205cec9af72ce14f003b9ae69f6ba0faef4514be8b442"],
  [8453, "f712aa9241cc24369b143cf6dce85f0902a9731e70d66818a3a5845b296c73dd"],
  [56, "0d21840abff46b96c84b2ac9e10e4f5cdaeb5693cb665db62a2f3b02d2d57b5b"],
  [4663, "aad15f3d702aaea00caf3e9bb56395efe9127bc3b31b24921abf1eee3409305c"],
  [999, null],
]);
export const SOL_GENESIS = { mainnet: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d", devnet: "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG" };
export const BTC = {
  mainnet: { chain: "main", genesis: "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f", height: 975_000 },
  testnet4: { chain: "testnet4", genesis: "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043", height: 120_000 },
};
export const ZEC = {
  mainnet: { chain: "main", genesis: "00040fe8ec8471911baa1db1266ea15dd06b4a8a5c453883c000b031973dce08", height: 3_700_000, upgrades: [1_687_104, 2_726_400, 3_146_400, 3_364_600, 3_428_143, 3_543_405, 3_685_000] },
  testnet: { chain: "test", genesis: "05a60a92d99d85997cce3b87616c089f6124d7342af37106edc76126334a2c38", height: 4_750_000, upgrades: [1_842_420, 2_976_000, 3_536_500, 4_052_000, 4_134_000, 4_465_026, 4_726_000] },
};
// 2026-12-17: NU8 (`42e13092`, ZIP 280) added with the wallet's table; before, NU7 was the newest and the tips 3,600,000 / 4,500,000.
const ZEC_BRANCHES = ["c2d6d0b4", "c8e71055", "4dec4df0", "5437f330", "37a5165b", "77190ad9", "42e13092"];
// The first receive address of the public test mnemonic (BIP84 vector and its testnet twin): the only Bitcoin addresses with
// coins, so that a gap-limit scan ends.
export const BTC_FUNDED = ["bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", "tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl"];
const BTC_VALUE = 1_000_000n;
const ZEC_VALUE = 200_000_000n;
const TOPIC_TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const TOPIC_APPROVAL = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925";
const NATIVE_LOG = `0x${"ee".repeat(20)}`;
const SYSTEM_PROGRAM = "11111111111111111111111111111111";
const ETHER = 10n ** 18n;

const quantity = (value) => `0x${BigInt(value).toString(16)}`;
const word = (value) => BigInt(value).toString(16).padStart(64, "0");
const pad = (address) => `0x${address.slice(2).toLowerCase().padStart(64, "0")}`;
const number = (bytes) => (bytes.length === 0 ? 0n : BigInt(`0x${hex(bytes)}`));
const reversed = (bytes) => hex(Buffer.from(bytes).reverse());
const evmHash = (...parts) => `0x${hex(keccak256(parts.join(":")))}`;

class RpcError extends Error {
  constructor(code, message, data) { super(message); this.code = code; this.data = data; }
}
const unknownMethod = () => new RpcError(-32601, "the method does not exist");

function freshState(options) {
  return {
    started: Date.now(), confirmMs: options.confirmMs ?? CONFIRM_MS, slowReadMs: options.slowReadMs ?? SLOW_READ_MS, requests: [], sends: [],
    evm: new Map(), sol: new Map(), btc: new Map(), zec: new Map(), hc: [], solHeldAt: null, solHeldMs: 0, refused: [], simExtra: false, regenesis: false,
    relay: [], wc: { conns: new Set(), mailbox: [], nextMsg: 1, dapps: [], log: [], unknown: [] },
  };
}
const bucket = (map, key, make) => { if (!map.has(key)) map.set(key, make()); return map.get(key); };
const confirmed = (state, entry) => Date.now() - entry.at >= state.confirmMs;
const elapsed = (state) => Math.floor((Date.now() - state.started) / 1_000);
// 2026-12-01 A3-13b: the lab can hold Solana's clock (`/control/solfreeze`): while held, the slot and the block height stand
// still, so a blockhash stays valid across an app restart (spec/07 §10, the restart that re-sends the same signature); when
// released the clock goes on from where it stood. Solana only; before, a blockhash always expired 60 s after it was issued.
const solElapsed = (state) => {
  const held = state.solHeldMs + (state.solHeldAt === null ? 0 : Date.now() - state.solHeldAt);
  return Math.floor((Date.now() - state.started - held) / 1_000);
};
// 2026-11-30 A3-12 review: `posts` counts how often the same bytes reached the chain's send method (the first post and every
// repeat the chain took as already known), so a lab row can tell a second signature apart from a repeat of the same bytes.
// Before, a repeat was not counted anywhere but in the request log.
function remember(state, kind, network, id, raw) {
  const entry = { kind, network, id, raw, at: Date.now(), posts: 1 };
  state.sends.push(entry);
  return entry;
}

// --- EVM -----------------------------------------------------------------------------------------------------------
function decodeEvm(raw, chain) {
  const bytes = Buffer.from(raw.replace(/^0x/u, ""), "hex");
  if (bytes[0] !== 2) throw new RpcError(-32000, "transaction type not supported");
  const fields = rlpDecode(bytes.subarray(1));
  if (!Array.isArray(fields) || fields.length !== 12) throw new RpcError(-32000, "rlp: wrong field count");
  if (number(fields[0]) !== BigInt(chain)) throw new RpcError(-32000, "invalid chain id for signer");
  const digest = keccak256(Buffer.concat([Buffer.from([2]), rlpEncode(fields.slice(0, 9))]));
  return {
    hash: `0x${hex(keccak256(bytes))}`, from: recoverAddress(digest, Number(number(fields[9])), number(fields[10]), number(fields[11])),
    nonce: number(fields[1]), tip: number(fields[2]), maxFee: number(fields[3]), gas: number(fields[4]),
    to: `0x${hex(fields[5])}`, value: number(fields[6]), input: `0x${hex(fields[7])}`,
  };
}
function evmCallResult(call) {
  const input = call.input ?? call.data ?? "0x";
  const text = (value) => `0x${word(32)}${word(value.length)}${hex(Buffer.from(value)).padEnd(64, "0")}`;
  switch (input.slice(0, 10)) {
    case "0x70a08231": return `0x${word(5_000_000_000n)}`;            // balanceOf
    case "0x313ce567": return `0x${word(6)}`;                         // decimals
    case "0x95d89b41": return text("MOCK");                           // symbol
    case "0x06fdde03": return text("Mock Token");                     // name
    case "0xdd62ed3e": return `0x${word(0)}`;                         // allowance
    case "0x49948e0e": return `0x${word(10n ** 12n)}`;                // OP-stack getL1Fee
    default: return "0x";
  }
}
// 2026-12-06 A4-9: the ecrecover precompile (address 1): hash ‖ v ‖ r ‖ s → the 32-byte address word, or empty for a bad
// signature, as a node answers.
export const ECRECOVER = "0x0000000000000000000000000000000000000001";
export function ecrecover(input) {
  const bytes = Buffer.from(String(input ?? "0x").replace(/^0x/u, ""), "hex");
  if (bytes.length !== 128) return "0x";
  const big = (from) => BigInt(`0x${hex(bytes.subarray(from, from + 32))}`);
  const v = big(32);
  if (v !== 27n && v !== 28n) return "0x";
  try { return `0x${recoverAddress(bytes.subarray(0, 32), Number(v - 27n), big(64), big(96)).slice(2).padStart(64, "0")}`; } catch { return "0x"; }
}
const isContractCall = (call) => (call.input ?? call.data ?? "0x").length > 2;
function simulatedLogs(call) {
  const input = call.input ?? "0x";
  const logs = [];
  if (BigInt(call.value ?? "0x0") > 0n) logs.push({ address: NATIVE_LOG, topics: [TOPIC_TRANSFER, pad(call.from), pad(call.to)], data: `0x${word(call.value)}` });
  if (/^0xa9059cbb[0-9a-f]{128}$/u.test(input)) logs.push({ address: call.to, topics: [TOPIC_TRANSFER, pad(call.from), `0x${input.slice(10, 74)}`], data: `0x${input.slice(74)}` });
  if (/^0x095ea7b3[0-9a-f]{128}$/u.test(input)) logs.push({ address: call.to, topics: [TOPIC_APPROVAL, pad(call.from), `0x${input.slice(10, 74)}`], data: `0x${input.slice(74)}` });
  return logs;
}
// 2026-12-01 A3-13b: one incoming token transfer per (chain, recipient, token) for the received history (spec/04 §2.6): an
// `eth_getLogs` filter for `Transfer` to a recipient (topics[2]) from the listed tokens answers a 1.5-unit (6 decimals) log of
// each listed token at block 19,999,900 when that block is in the range. The sender is a made-up address. Before, every
// `eth_getLogs` answered [] and no deposit could be seen.
export const EVM_DEPOSIT_BLOCK = 19_999_900;
export const EVM_DEPOSIT_SENDER = `0x${"5e".repeat(20)}`;
function evmDeposits(chain, filter) {
  const recipient = filter?.topics?.[2];
  if (filter?.topics?.[0] !== TOPIC_TRANSFER || typeof recipient !== "string") return [];
  const tokens = Array.isArray(filter.address) ? filter.address : [filter.address];
  const from = Number(filter.fromBlock ?? 0);
  const to = Number(filter.toBlock ?? Number.MAX_SAFE_INTEGER);
  if (EVM_DEPOSIT_BLOCK < from || EVM_DEPOSIT_BLOCK > to) return [];
  return tokens.filter((token) => typeof token === "string").map((token, index) => ({
    address: token.toLowerCase(), topics: [TOPIC_TRANSFER, pad(EVM_DEPOSIT_SENDER), recipient.toLowerCase()], data: `0x${word(1_500_000)}`,
    blockNumber: quantity(EVM_DEPOSIT_BLOCK), blockHash: evmHash("block", chain, EVM_DEPOSIT_BLOCK),
    transactionHash: evmHash("deposit", chain, recipient.toLowerCase(), token.toLowerCase()), transactionIndex: quantity(index), logIndex: quantity(index), removed: false,
  }));
}

function evm(state, chain, method, params, variant = "") {
  const ledger = bucket(state.evm, chain, () => ({ txs: new Map(), tokens: new Set() }));
  const height = 20_000_000 + Math.floor(elapsed(state) / 12);
  const baseFee = 10n ** 9n;
  // 2026-12-02 A3-13c: `/evm/<chain>/regenesis` is the same chain whose block 0 has another hash (a restarted chain, or an
  // RPC pointing elsewhere with the same chainId): saving such an RPC for a pinned chain is refused (E-CHN-008). While the
  // lab has `/control/regenesis` on, every chain the mock has no fixed genesis for (a user chain) answers so on its plain
  // path too (a chain that restarted under its pinned RPC), so the app asks for the re-pin (spec/03 §1, T-CHAIN-REPIN).
  const genesis = variant === "regenesis" || (state.regenesis && !EVM_GENESIS.has(chain)) ? evmHash("regenesis", chain) : `0x${EVM_GENESIS.get(chain) ?? evmHash("genesis", chain).slice(2)}`;
  const blockHash = (at) => (at === 0 ? genesis : evmHash("block", chain, at));
  const heightOf = (entry) => height - Math.floor((Date.now() - entry.at - state.confirmMs) / 12_000);
  // The nonce of a sender: the highest of its remembered transactions plus one ("latest": confirmed ones only).
  const count = (address, tag) => [...ledger.txs.values()].reduce((next, { tx, entry }) => (
    tx.from === address.toLowerCase() && (tag === "pending" || confirmed(state, entry)) && tx.nonce >= next ? tx.nonce + 1n : next), 0n);
  const known = (hash) => ledger.txs.get(String(hash).toLowerCase());
  switch (method) {
    case "eth_chainId": return quantity(chain);
    case "net_version": return String(chain);
    case "eth_blockNumber": return quantity(height);
    case "eth_gasPrice": return quantity(2n * baseFee);
    case "eth_maxPriorityFeePerGas": return quantity(baseFee);
    case "eth_getBalance": return quantity(10n * ETHER);
    case "eth_getTransactionCount": return quantity(count(params[0], params[1]));
    // An address that was asked a token question (eth_call) is a contract, any other address an EOA.
    case "eth_getCode": return ledger.tokens.has(String(params[0]).toLowerCase()) ? "0x6080" : "0x";
    case "eth_getLogs": return evmDeposits(chain, params[0]);
    case "eth_call": {
      // 2026-12-06 A4-9: the ecrecover precompile, which the test-dapp asks to check its own signatures (spec/09 §5.7).
      if (String(params[0]?.to).toLowerCase() === ECRECOVER) return ecrecover(params[0].input ?? params[0].data);
      const result = evmCallResult(params[0]);
      if (result !== "0x") ledger.tokens.add(String(params[0].to).toLowerCase());
      return result;
    }
    case "eth_estimateGas": return quantity(isContractCall(params[0]) ? 65_000 : 21_000);
    case "eth_feeHistory": {
      const blocks = Math.min(Number(params[0]), 1_024);
      return {
        oldestBlock: quantity(height - blocks + 1), baseFeePerGas: Array(blocks + 1).fill(quantity(baseFee)),
        gasUsedRatio: Array(blocks).fill(0.5), reward: Array(blocks).fill((params[2] ?? []).map(() => quantity(baseFee))),
      };
    }
    case "eth_getBlockByNumber": {
      const at = /^0x[0-9a-f]+$/u.test(params[0]) ? Number(params[0]) : params[0] === "earliest" ? 0 : height;
      if (at > height) return null;
      return {
        number: quantity(at), hash: blockHash(at), parentHash: at === 0 ? `0x${"00".repeat(32)}` : blockHash(at - 1),
        timestamp: quantity(Math.floor(Date.now() / 1_000) - 12 * (height - at)), baseFeePerGas: quantity(baseFee),
        gasLimit: quantity(60_000_000), gasUsed: quantity(30_000_000), transactions: [],
      };
    }
    case "eth_simulateV1": {
      const call = params[0]?.blockStateCalls?.[0]?.calls?.[0];
      if (!call) throw new RpcError(-32602, "invalid params");
      const gasUsed = quantity(isContractCall(call) ? 50_000 : 21_000);
      // 2026-12-01 A3-13b: while the lab has `/control/simextra` on, every simulation also shows an outgoing transfer of a
      // made-up token, so a re-simulation (spec/03 §6.6, after 60 s) gets other content than the first one.
      const extra = state.simExtra ? [{ address: `0x${"ab".repeat(20)}`, topics: [TOPIC_TRANSFER, pad(call.from ?? EVM_DEPOSIT_SENDER), pad(EVM_DEPOSIT_SENDER)], data: `0x${word(7_000_000)}` }] : [];
      const logs = [...simulatedLogs(call), ...extra].map((log, index) => ({ ...log, logIndex: quantity(index), removed: false }));
      return [{
        number: quantity(height + 1), hash: blockHash(height + 1), parentHash: blockHash(height),
        timestamp: quantity(Math.floor(Date.now() / 1_000)), baseFeePerGas: quantity(baseFee), gasLimit: quantity(60_000_000), gasUsed,
        calls: [{ status: "0x1", returnData: isContractCall(call) ? `0x${word(1)}` : "0x", gasUsed, maxUsedGas: gasUsed, logs }],
      }];
    }
    case "eth_sendRawTransaction": {
      const tx = decodeEvm(params[0], chain);
      if (ledger.txs.has(tx.hash)) { ledger.txs.get(tx.hash).entry.posts += 1; throw new RpcError(-32000, "already known"); }
      if (tx.nonce < count(tx.from, "latest")) throw new RpcError(-32000, "nonce too low");
      const rival = [...ledger.txs].find(([, other]) => other.tx.from === tx.from && other.tx.nonce === tx.nonce);
      if (rival) {
        if (tx.maxFee < (rival[1].tx.maxFee * 11n) / 10n) throw new RpcError(-32000, "replacement transaction underpriced");
        ledger.txs.delete(rival[0]);
      }
      ledger.txs.set(tx.hash, { tx, entry: remember(state, "evm", chain, tx.hash, params[0]) });
      return tx.hash;
    }
    case "eth_getTransactionByHash": {
      const found = known(params[0]);
      return found ? { hash: found.tx.hash, from: found.tx.from, to: found.tx.to, nonce: quantity(found.tx.nonce), value: quantity(found.tx.value), input: found.tx.input, type: "0x2", blockNumber: null, blockHash: null } : null;
    }
    case "eth_getTransactionReceipt": {
      const found = known(params[0]);
      if (!found || !confirmed(state, found.entry)) return null;
      const at = heightOf(found.entry);
      return {
        transactionHash: found.tx.hash, from: found.tx.from, to: found.tx.to, status: "0x1", blockNumber: quantity(at), blockHash: blockHash(at),
        gasUsed: quantity(found.tx.input.length > 2 ? 50_000 : 21_000), effectiveGasPrice: quantity(2n * baseFee), logs: [], type: "0x2",
      };
    }
    default: throw unknownMethod();
  }
}

// --- Solana --------------------------------------------------------------------------------------------------------
// 2026-11-29 A3-12: the allowlisted SPL mints (yw-core sol/template.rs; the test compares them) and, for every address whose
// balance was asked, its associated token account of each mint (derived as yw-core sol/pda.rs) holding 25 tokens; any other
// token account is missing, so a send to a new address creates the recipient's ATA. The blockhash is a new one at every
// height and is valid for 150 heights (lastValidBlockHeight); a send whose message names a blockhash the mock issued and
// that expired is refused ("Blockhash not found"), as a node does. Before, one fixed blockhash never expired and no token
// account existed.
// `/sol/<cluster>/drop`: the send is recorded and answered but never lands (no status), so its blockhash expires (about
// 60 s) and the app proves the expiry. `/sol/<cluster>/hangsend`: the send is recorded and never answered (as EVM's).
export const SPL_MINTS = {
  mainnet: [{ mint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", decimals: 6 }, { mint: "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB", decimals: 6 }],
  devnet: [{ mint: "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU", decimals: 6 }],
};
export const TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
// 2026-12-01 A3-13b: a Token-2022 mint on every cluster (a made-up address), so that a send to an address owned by Token-2022
// shows the block RecipientIsTokenAccount (spec/07 §8) on the emulator; the wallet never sends Token-2022 tokens itself.
export const TOKEN_2022_PROGRAM = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
export const SOL_T22_MINT = base58Encode(sha256("mock token-2022 mint"));
// 2026-12-01 A3-13b: one incoming 0.25 SOL transfer per funded address for the received history (spec/07 §12.3), from a
// made-up sender; before, `getSignaturesForAddress` answered [] and no deposit could be seen.
const SOL_DEPOSIT_SENDER = base58Encode(sha256("mock sol deposit sender"));
const SOL_DEPOSIT_SLOT = 299_000_000;
export const solDepositSignature = (cluster, owner) => base58Encode(Buffer.concat([sha256(`mock sol deposit ${cluster} ${owner}`), sha256(`mock sol deposit 2 ${cluster} ${owner}`)]));
export const ATA_PROGRAM = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
const SPL_AMOUNT = 25_000_000n;
const noneOption = () => Buffer.alloc(36);
/** The associated token account of `owner` for `mint` (classic Token program). */
export function associatedTokenAddress(owner, mint) {
  return base58Encode(findProgramAddress([base58Decode(owner), base58Decode(TOKEN_PROGRAM), base58Decode(mint)], base58Decode(ATA_PROGRAM))[0]);
}
// The 82-byte mint layout: authority, supply, decimals, initialized, no freeze authority.
const mintData = (decimals) => Buffer.concat([Buffer.from([1, 0, 0, 0]), sha256("mock mint authority"), le64(10n ** 15n), Buffer.from([decimals, 1]), noneOption()]);
// The 165-byte token account layout: mint, owner, amount, no delegate, initialized, not native, nothing delegated, no close authority.
const tokenAccountData = (mint, owner) => Buffer.concat([
  base58Decode(mint), base58Decode(owner), le64(SPL_AMOUNT), noneOption(), Buffer.from([1]), Buffer.alloc(12), Buffer.alloc(8), noneOption(),
]);
/** The recent blockhash of a legacy or v0 transaction (`null` when the bytes are not one). */
export function solBlockhash(bytes) {
  const signatures = bytes[0];
  if (signatures === undefined || signatures >= 0x80) return null;
  return solMessageBlockhash(bytes.subarray(1 + 64 * signatures));
}
/** The recent blockhash of a legacy or v0 message (`null` when the bytes are not one). */
export function solMessageBlockhash(message) {
  let at = 0;
  if (message[at] === undefined) return null;
  if (message[at] & 0x80) at += 1;
  at += 3;
  const keys = message[at];
  if (keys === undefined || keys >= 0x80) return null;
  at += 1 + 32 * keys;
  if (at + 32 > message.length) return null;
  return base58Encode(message.subarray(at, at + 32));
}
const COMPUTE_BUDGET = "ComputeBudget111111111111111111111111111111";
/**
 * The fee of a legacy or v0 message as a node computes it (2026-11-29 A3-12): 5,000 lamports per signature plus the
 * priority fee ceil(unit limit × unit price / 10^6) of its ComputeBudget instructions (limit 200,000 per other instruction
 * when none is set). Before, a fixed 5,000, which disagreed with the wallet's own fee by the priority fee, so a max send
 * (where the wallet checks the two are equal, spec/07 §11) was blocked. `null` when the bytes are not a message.
 */
export function solMessageFee(message) {
  let at = 0;
  const byte = () => { if (at >= message.length) throw new Error("short"); return message[at++]; };
  const compact = () => { const value = byte(); if (value >= 0x80) throw new Error("long"); return value; };
  try {
    if (message[0] & 0x80) at += 1;
    const signatures = byte();
    byte(); byte();
    const keys = Array.from({ length: compact() }, () => { const key = base58Encode(message.subarray(at, at + 32)); at += 32; return key; });
    at += 32;
    if (at > message.length) return null;
    let limit = null;
    let price = 0n;
    let others = 0;
    for (let count = compact(), index = 0; index < count; index += 1) {
      const program = keys[byte()];
      const accounts = compact();
      at += accounts;
      const size = compact();
      const data = message.subarray(at, at + size);
      at += size;
      if (program !== COMPUTE_BUDGET) others += 1;
      else if (data[0] === 2 && data.length >= 5) limit = BigInt(data.readUInt32LE(1));
      else if (data[0] === 3 && data.length >= 9) price = data.readBigUInt64LE(1);
    }
    const units = limit ?? BigInt(Math.min(1_400_000, 200_000 * others));
    return 5_000 * signatures + Number((units * price + 999_999n) / 1_000_000n);
  } catch { return null; }
}
function solana(state, cluster, method, params, variant = "") {
  const ledger = bucket(state.sol, cluster, () => ({ txs: new Map(), funded: new Set(), hashes: new Map() }));
  const slot = 300_000_000 + Math.floor(solElapsed(state) * 2.5);
  const height = slot - 20_000_000;
  const context = (value) => ({ context: { apiVersion: "2.0.0", slot }, value });
  // A blockhash this cluster's `getLatestBlockhash` issued and that has not expired.
  const valid = (blockhash) => blockhash !== null && (ledger.hashes.get(blockhash) ?? -1) >= height;
  const tokenAccounts = () => {
    const map = new Map();
    for (const { mint, decimals } of SPL_MINTS[cluster]) {
      map.set(mint, { lamports: 1_461_600, owner: TOKEN_PROGRAM, data: mintData(decimals) });
      for (const owner of ledger.funded) map.set(associatedTokenAddress(owner, mint), { lamports: 2_039_280, owner: TOKEN_PROGRAM, data: tokenAccountData(mint, owner) });
    }
    map.set(SOL_T22_MINT, { lamports: 1_461_600, owner: TOKEN_2022_PROGRAM, data: mintData(6) });
    return map;
  };
  const account = (address, config, tokens) => {
    if (ledger.funded.has(address)) return { data: ["", "base64"], executable: false, lamports: 5_000_000_000, owner: SYSTEM_PROGRAM, rentEpoch: 0, space: 0 };
    const token = tokens.get(address);
    if (!token) return null;
    const from = config?.dataSlice?.offset ?? 0;
    const data = config?.dataSlice ? token.data.subarray(from, from + (config.dataSlice.length ?? 0)) : token.data;
    return { data: [data.toString("base64"), "base64"], executable: false, lamports: token.lamports, owner: token.owner, rentEpoch: 0, space: token.data.length };
  };
  switch (method) {
    case "getGenesisHash": return SOL_GENESIS[cluster];
    case "getHealth": return "ok";
    case "getSlot": return slot;
    case "getBlockHeight": return height;
    case "getEpochInfo": return { absoluteSlot: slot, blockHeight: height, epoch: 700, slotIndex: 1, slotsInEpoch: 432_000 };
    // An address whose balance was asked is the wallet's own and has coins; any other address is empty (a new account).
    case "getBalance": ledger.funded.add(params[0]); return context(5_000_000_000);
    case "getAccountInfo": return context(account(params[0], params[1], tokenAccounts()));
    case "getMultipleAccounts": { const tokens = tokenAccounts(); return context(params[0].map((address) => account(address, params[1], tokens))); }
    case "getMinimumBalanceForRentExemption": return (128 + params[0]) * 6_960;
    case "getRecentPrioritizationFees": return [{ slot: slot - 1, prioritizationFee: 1_000 }, { slot, prioritizationFee: 1_000 }];
    case "getLatestBlockhash": {
      const blockhash = base58Encode(sha256(`mock blockhash ${cluster} ${height}`));
      ledger.hashes.set(blockhash, height + 150);
      return context({ blockhash, lastValidBlockHeight: height + 150 });
    }
    case "isBlockhashValid": return context(valid(params[0]));
    // 2026-11-30 A3-12 review: `null` for a message that does not parse or whose blockhash this mock did not issue or that
    // expired, as a node answers (the wallet's one retry with a new blockhash, then FeeQueryFailed, spec/07 §10). Before, an
    // unparseable message got 5,000 and any blockhash was taken.
    case "getFeeForMessage": {
      const message = Buffer.from(String(params[0]), "base64");
      const fee = solMessageFee(message);
      return context(fee !== null && valid(solMessageBlockhash(message)) ? fee : null);
    }
    // The accounts are returned as they are before the transaction (a node returns them as after it): the app's own sends ask
    // for none (only `err` and `unitsConsumed`, spec/07 §15.2), but a dApp simulation's balance changes (spec/07 §20.7) cannot
    // be checked against this mock until it applies the transaction (2026-11-30 A3-12 review; spec/15 §17 'A3-12 부분').
    case "simulateTransaction": {
      const tokens = tokenAccounts();
      return context({ err: null, logs: [], unitsConsumed: 450, accounts: params[1]?.accounts ? params[1].accounts.addresses.map((address) => account(address, undefined, tokens)) : null, returnData: null });
    }
    case "getSignaturesForAddress": {
      if (!ledger.funded.has(params[0])) return [];
      const blockTime = Math.floor(state.started / 1_000) - 3_600;
      return [{ signature: solDepositSignature(cluster, params[0]), slot: SOL_DEPOSIT_SLOT, err: null, memo: null, blockTime, confirmationStatus: "finalized" }];
    }
    case "getTransaction": {
      const owner = [...ledger.funded].find((address) => solDepositSignature(cluster, address) === params[0]);
      if (!owner) return null;
      const key = (pubkey, signer, writable) => ({ pubkey, signer, writable, source: "transaction" });
      return {
        slot: SOL_DEPOSIT_SLOT, blockTime: Math.floor(state.started / 1_000) - 3_600, version: "legacy",
        meta: { err: null, fee: 5_000, preBalances: [10_000_000_000, 4_750_000_000, 1], postBalances: [9_749_995_000, 5_000_000_000, 1], preTokenBalances: [], postTokenBalances: [], logMessages: [] },
        transaction: { signatures: [params[0]], message: { accountKeys: [key(SOL_DEPOSIT_SENDER, true, true), key(owner, false, true), key(SYSTEM_PROGRAM, false, false)], instructions: [] } },
      };
    }
    case "sendTransaction": {
      const bytes = Buffer.from(params[0], "base64");
      if (bytes.length < 66 || bytes[0] < 1) throw new RpcError(-32602, "failed to deserialize transaction");
      const signature = base58Encode(bytes.subarray(1, 65));
      const blockhash = solBlockhash(bytes);
      if (blockhash === null) throw new RpcError(-32602, "failed to deserialize transaction");
      // 2026-11-30 A3-12 review: a blockhash this mock never issued on this cluster (another cluster's, made up) is refused
      // like an expired one, as a node does; before, only an issued and expired one was refused and an unknown one landed.
      if (!valid(blockhash)) {
        throw new RpcError(-32002, "Transaction simulation failed: Blockhash not found", { err: "BlockhashNotFound", logs: [] });
      }
      const known = ledger.txs.get(signature);
      if (known) known.entry.posts += 1;
      else ledger.txs.set(signature, { slot, dropped: variant === "drop", entry: remember(state, "sol", cluster, signature, params[0]) });
      return signature;
    }
    case "getSignatureStatuses": return context(params[0].map((signature) => {
      const found = ledger.txs.get(signature);
      if (!found || found.dropped) return null;
      const done = confirmed(state, found.entry);
      return { slot: found.slot, confirmations: done ? null : 0, err: null, confirmationStatus: done ? "finalized" : "processed", status: { Ok: null } };
    }));
    default: throw unknownMethod();
  }
}

// --- Bitcoin (Core JSON-RPC, Blockbook REST and JSON-RPC, Esplora) ---------------------------------------------------
const varint = (value) => {
  if (value < 0xfd) return Buffer.from([value]);
  const out = Buffer.alloc(3);
  out[0] = 0xfd;
  out.writeUInt16LE(value, 1);
  return out;
};
const le32 = (value) => { const out = Buffer.alloc(4); out.writeUInt32LE(value); return out; };
const le64 = (value) => { const out = Buffer.alloc(8); out.writeBigUInt64LE(value); return out; };
function reader(bytes) {
  let at = 0;
  const take = (size) => {
    if (at + size > bytes.length) throw new RpcError(-22, "TX decode failed");
    at += size;
    return bytes.subarray(at - size, at);
  };
  const compact = () => {
    const head = take(1)[0];
    if (head < 0xfd) return head;
    if (head === 0xfd) return take(2).readUInt16LE();
    if (head === 0xfe) return take(4).readUInt32LE();
    throw new RpcError(-22, "TX decode failed");
  };
  return { take, compact, left: () => bytes.length - at };
}
/** Inputs, outputs, txid, wtxid and vsize of a raw Bitcoin transaction. */
export function decodeBtc(raw) {
  const bytes = Buffer.from(raw, "hex");
  const read = reader(bytes);
  const version = read.take(4);
  const segwit = bytes[4] === 0 && bytes[5] === 1;
  if (segwit) read.take(2);
  const inputs = Array.from({ length: read.compact() }, () => {
    const outpoint = read.take(36);
    const script = read.take(read.compact());
    return { outpoint, script, sequence: read.take(4), witness: [] };
  });
  const outputs = Array.from({ length: read.compact() }, () => ({ value: read.take(8).readBigUInt64LE(), script: read.take(read.compact()) }));
  if (segwit) for (const input of inputs) input.witness = Array.from({ length: read.compact() }, () => read.take(read.compact()));
  const lock = read.take(4);
  if (read.left() !== 0) throw new RpcError(-22, "TX decode failed");
  const base = Buffer.concat([
    version, varint(inputs.length), ...inputs.flatMap((input) => [input.outpoint, varint(input.script.length), input.script, input.sequence]),
    varint(outputs.length), ...outputs.flatMap((output) => [le64(output.value), varint(output.script.length), output.script]), lock,
  ]);
  return {
    inputs, outputs, txid: reversed(sha256d(base)), wtxid: reversed(sha256d(bytes)), vsize: Math.ceil((base.length * 3 + bytes.length) / 4),
    prevouts: inputs.map(({ outpoint }) => ({ txid: reversed(outpoint.subarray(0, 32)), vout: outpoint.readUInt32LE(32) })),
  };
}
/** The deterministic funding transaction of a funded address (a real, parseable transaction whose txid is its hash). */
// 2026-12-01 A3-13b: `salt` and `value` make further funding coins (the lab's `/control/btcfund`), so that a send after a public
// rejection has another coin it could have used instead (spec/08 §12.1, the forced input); the first coin is unchanged.
export function fundingTx(address, value = BTC_VALUE, salt = "") {
  const script = segwitScript(address);
  return hex(Buffer.concat([
    le32(2), varint(1), sha256(`mock funding ${address}${salt}`), le32(0), varint(1), Buffer.from([0x51]), le32(0xffffffff),
    varint(1), le64(value), varint(script.length), script, le32(0),
  ]));
}
const btcText = (sats) => { const text = sats.toString().padStart(9, "0"); return `${text.slice(0, -8)}.${text.slice(-8)}`; };
// JSON numbers with exactly eight decimals, as Core writes amounts (JSON.stringify cannot).
class Literal { constructor(text) { this.text = text; } }
const amount = (sats) => new Literal(btcText(sats));
function bitcoin(state, net) {
  const info = BTC[net];
  const ledger = bucket(state.btc, net, () => {
    const txs = new Map();
    for (const address of BTC_FUNDED.filter((funded) => funded.startsWith(net === "mainnet" ? "bc1" : "tb1"))) {
      const raw = fundingTx(address);
      const tx = decodeBtc(raw);
      txs.set(tx.txid, { raw, tx, entry: null, height: info.height - 100 });
    }
    return { txs };
  });
  const height = info.height + Math.floor(elapsed(state) / 600);
  const live = () => [...ledger.txs.values()];
  const spent = (txid, vout) => live().some(({ tx }) => tx.prevouts.some((prevout) => prevout.txid === txid && prevout.vout === vout));
  const heightOf = (found) => (found.entry === null ? found.height : confirmed(state, found.entry) ? height : null);
  const blockHash = (at) => (at === 0 ? info.genesis : hex(sha256(`mock ${net} block ${at}`)));
  const blockTime = (at) => Math.floor(Date.now() / 1_000) - 600 * (height - at) - 60;
  const status = (found) => {
    const at = heightOf(found);
    return at === null ? { confirmed: false } : { confirmed: true, block_height: at, block_hash: blockHash(at), block_time: blockTime(at) };
  };
  const scriptOf = (address) => hex(segwitScript(address));
  const ownOutputs = (address) => live().flatMap((found) => found.tx.outputs.map((output, vout) => ({ found, output, vout })))
    .filter(({ output }) => hex(output.script) === scriptOf(address));
  const addressOf = (script) => BTC_FUNDED.concat(ledger.extraAddresses ?? []).find((address) => scriptOf(address) === script);
  const prevout = ({ txid, vout }) => ledger.txs.get(txid)?.tx.outputs[vout];
  const touching = (address) => live().filter(({ tx }) => tx.outputs.some((output) => hex(output.script) === scriptOf(address))
    || tx.prevouts.some((outpoint) => { const output = prevout(outpoint); return output && hex(output.script) === scriptOf(address); }));
  const checkAddress = (address) => {
    try {
      if (!address.startsWith(net === "mainnet" ? "bc1" : "tb1")) throw new Error("network");
      segwitScript(address);
      return true;
    } catch { return false; }
  };
  const accept = (raw) => {
    const tx = decodeBtc(raw);
    let reason = null;
    if (ledger.txs.has(tx.txid)) reason = "txn-already-in-mempool";
    else if (tx.prevouts.some((outpoint) => !prevout(outpoint))) reason = "missing-inputs";
    const total = tx.prevouts.reduce((sum, outpoint) => sum + (prevout(outpoint)?.value ?? 0n), 0n);
    return { tx, reason, fee: total - tx.outputs.reduce((sum, output) => sum + output.value, 0n) };
  };
  const send = (raw, variant = "") => {
    const { tx, reason } = accept(raw);
    // 2026-12-01 A3-13b: the refused bytes are kept apart from the sends (`refused` in `/control/log`), so the lab can check
    // that the next send spends one of their inputs (spec/08 §12.1, a public rejection); the chain never learns them.
    if (variant === "minfee" && reason === null) {
      if (!state.refused.some((entry) => entry.id === tx.txid)) state.refused.push({ kind: "btc", network: net, id: tx.txid, raw, at: Date.now() });
      throw new RpcError(-26, "mempool min fee not met");
    }
    if (reason === "missing-inputs") throw new RpcError(-25, "bad-txns-inputs-missingorspent");
    if (reason !== null) {
      const known = ledger.txs.get(tx.txid)?.entry;
      if (known) known.posts += 1;
      throw new RpcError(-27, "txn-already-in-mempool");
    }
    for (const [id, other] of ledger.txs) {
      const conflict = other.entry !== null && other.tx.prevouts.some((a) => tx.prevouts.some((b) => a.txid === b.txid && a.vout === b.vout));
      if (!conflict) continue;
      if (confirmed(state, other.entry)) throw new RpcError(-25, "bad-txns-inputs-missingorspent");
      ledger.txs.delete(id);   // BIP125 replacement; the fee rule is not checked here
    }
    ledger.txs.set(tx.txid, { raw, tx, entry: remember(state, "btc", net, tx.txid, raw), height: null });
    return tx.txid;
  };
  const utxos = (address) => ownOutputs(address).filter(({ found, vout }) => !spent(found.tx.txid, vout));
  // One more mined funding coin of `value` for each funded address of this network, or for `to` (an address of the wallet's
  // other accounts, e.g. a Taproot one, read off its screen) (2026-12-01 A3-13b).
  const fund = (value, to = null) => (to === null ? BTC_FUNDED.filter((funded) => funded.startsWith(net === "mainnet" ? "bc1" : "tb1")) : [to]).map((address) => {
    if (!checkAddress(address)) throw new Error("address");
    ledger.extra = (ledger.extra ?? 0) + 1;
    if (!BTC_FUNDED.includes(address)) ledger.extraAddresses = [...new Set([...(ledger.extraAddresses ?? []), address])];
    const raw = fundingTx(address, value, ` extra ${ledger.extra}`);
    const tx = decodeBtc(raw);
    ledger.txs.set(tx.txid, { raw, tx, entry: null, height: info.height - 100 });
    return tx.txid;
  });
  return { info, ledger, height, spent, heightOf, blockHash, blockTime, status, ownOutputs, addressOf, prevout, touching, checkAddress, accept, send, utxos, fund };
}
function bbUtxos(chain, address) {
  return chain.utxos(address).map(({ found, output, vout }) => {
    const at = chain.heightOf(found);
    return { txid: found.tx.txid, vout, value: output.value.toString(), confirmations: at === null ? 0 : chain.height - at + 1, ...(at === null ? {} : { height: at }) };
  });
}
function bbTx(chain, found) {
  const at = chain.heightOf(found);
  const side = (output, n) => {
    const address = chain.addressOf(hex(output.script));
    return { n, value: output.value.toString(), isAddress: address !== undefined, ...(address ? { addresses: [address] } : {}) };
  };
  return {
    txid: found.tx.txid, version: 2, hex: found.raw, confirmations: at === null ? 0 : chain.height - at + 1, blockHeight: at ?? -1, blockTime: at === null ? 0 : chain.blockTime(at),
    vin: found.tx.prevouts.map((outpoint, n) => { const output = chain.prevout(outpoint); return output ? { ...outpoint, ...side(output, n) } : { n, coinbase: "51" }; }),
    vout: found.tx.outputs.map(side),
  };
}
function bbAddress(chain, address, details) {
  const own = chain.utxos(address);
  const sum = (mined) => own.filter(({ found }) => (chain.heightOf(found) !== null) === mined).reduce((total, { output }) => total + output.value, 0n).toString();
  const txs = chain.touching(address);
  const pending = txs.filter((found) => chain.heightOf(found) === null).length;
  return {
    address, balance: sum(true), unconfirmedBalance: sum(false), unconfirmedTxs: pending, txs: txs.length - pending,
    ...(details === "txs" ? { page: 1, totalPages: 1, itemsOnPage: 50, transactions: txs.map((found) => bbTx(chain, found)) } : {}),
  };
}
function bitcoinRpc(state, net, method, params, variant = "") {
  const chain = bitcoin(state, net);
  const tx = (txid) => {
    const found = chain.ledger.txs.get(txid);
    if (!found) throw new RpcError(-5, "No such mempool or blockchain transaction");
    return found;
  };
  switch (method) {
    case "getblockhash": return chain.blockHash(params[0]);
    case "getblockchaininfo": return {
      chain: chain.info.chain, blocks: chain.height, headers: chain.height, bestblockhash: chain.blockHash(chain.height),
      initialblockdownload: false, mediantime: Math.floor(Date.now() / 1_000) - 3_600, verificationprogress: 1, pruned: false,
    };
    case "getblockcount": return chain.height;
    case "getrawtransaction": return tx(params[0]).raw;
    case "estimatesmartfee": return { feerate: amount(2_000n), blocks: params[0] };
    case "getmempoolinfo": return { loaded: true, mempoolminfee: amount(1_000n), minrelaytxfee: amount(1_000n), incrementalrelayfee: amount(1_000n) };
    case "testmempoolaccept": {
      const { tx: decoded, reason, fee } = chain.accept(params[0][0]);
      const head = { txid: decoded.txid, wtxid: decoded.wtxid };
      const refused = reason ?? (variant === "minfee" ? "mempool min fee not met" : null);
      if (reason === null && variant === "minfee" && !state.refused.some((entry) => entry.id === decoded.txid)) {
        state.refused.push({ kind: "btc", network: net, id: decoded.txid, raw: params[0][0], at: Date.now() });
      }
      return [refused === null ? { ...head, allowed: true, vsize: decoded.vsize, fees: { base: amount(fee) } } : { ...head, allowed: false, "reject-reason": refused }];
    }
    case "sendrawtransaction": return chain.send(params[0], variant);
    case "gettxout": {
      const found = chain.ledger.txs.get(params[0]);
      const output = found?.tx.outputs[params[1]];
      if (!output || chain.spent(params[0], params[1])) return null;
      const at = chain.heightOf(found);
      return { bestblock: chain.blockHash(chain.height), confirmations: at === null ? 0 : chain.height - at + 1, value: amount(output.value), scriptPubKey: { hex: hex(output.script) }, coinbase: false };
    }
    case "getmempoolentry": {
      const found = chain.ledger.txs.get(params[0]);
      if (!found || chain.heightOf(found) !== null) throw new RpcError(-5, "Transaction not in mempool");
      return { vsize: found.tx.vsize };
    }
    case "bb_getUTXOs": return bbUtxos(chain, params[0]);
    case "bb_getAddress": return bbAddress(chain, params[0], params[1]?.details);
    case "bb_getTx": return bbTx(chain, tx(params[0]));
    case "bb_getBlockHash": return { blockHash: chain.blockHash(Number(params[0])) };
    default: throw unknownMethod();
  }
}
/** Blockbook REST (`/api/v2/…`) and Esplora paths; `[status, type, body]`. */
function bitcoinGet(state, net, kind, parts, query) {
  const chain = bitcoin(state, net);
  const json = (value) => [200, "application/json", value];
  const text = (value) => [200, "text/plain", String(value)];
  const missing = [404, "text/plain", "Transaction not found"];
  const bad = [400, "text/plain", "Invalid address"];
  if (parts[0] === "address" || parts[0] === "utxo") if (!chain.checkAddress(parts[1] ?? "")) return bad;
  const found = parts[0] === "tx" ? chain.ledger.txs.get(parts[1]) : undefined;
  if (kind === "blockbook") {
    if (parts[0] === "utxo") return json(bbUtxos(chain, parts[1]));
    if (parts[0] === "address") return json(bbAddress(chain, parts[1], query.get("details")));
    if (parts[0] === "tx") return found ? json(bbTx(chain, found)) : [400, "application/json", { error: "Transaction not found" }];
    if (parts[0] === "block-index") return json({ blockHash: chain.blockHash(Number(parts[1])) });
    return missing;
  }
  const route = parts.join("/");
  if (route === "block-height/0") return text(chain.blockHash(0));
  if (route === "blocks/tip/height") return text(chain.height);
  if (parts[0] === "tx") {
    if (!found) return missing;
    if (parts[2] === "status") return json(chain.status(found));
    if (parts[2] === "hex") return text(found.raw);
  }
  if (parts[0] !== "address") return missing;
  const address = parts[1];
  if (parts[2] === "utxo") return json(chain.utxos(address).map(({ found: at, output, vout }) => ({ txid: at.tx.txid, vout, value: Number(output.value), status: chain.status(at) })));
  if (parts[2] === "txs") {
    return json(chain.touching(address).map((at) => ({
      txid: at.tx.txid, version: 2, locktime: 0, status: chain.status(at), fee: 0, size: at.raw.length / 2, weight: at.tx.vsize * 4,
      vin: at.tx.prevouts.map((outpoint) => {
        const output = chain.prevout(outpoint);
        const script = output && hex(output.script);
        return { ...outpoint, is_coinbase: !output, prevout: output ? { scriptpubkey: script, scriptpubkey_address: chain.addressOf(script), value: Number(output.value) } : null };
      }),
      vout: at.tx.outputs.map((output) => ({ scriptpubkey: hex(output.script), scriptpubkey_address: chain.addressOf(hex(output.script)), value: Number(output.value) })),
    })));
  }
  const stats = (mined) => {
    const txs = chain.touching(address).filter((at) => (chain.heightOf(at) !== null) === mined);
    const funded = chain.ownOutputs(address).filter(({ found: at }) => txs.includes(at));
    const spentOnes = chain.ownOutputs(address).filter(({ found: at, vout }) => txs.some(({ tx }) => tx.prevouts.some((p) => p.txid === at.tx.txid && p.vout === vout)));
    const sum = (list) => Number(list.reduce((total, { output }) => total + output.value, 0n));
    return { funded_txo_count: funded.length, funded_txo_sum: sum(funded), spent_txo_count: spentOnes.length, spent_txo_sum: sum(spentOnes), tx_count: txs.length };
  };
  return json({ address, chain_stats: stats(true), mempool_stats: stats(false) });
}

// --- Zcash (transparent, v5) -----------------------------------------------------------------------------------------
/** Prevouts and the ZIP 244 txid of a v5 transaction with transparent parts only. */
export function decodeZec(raw) {
  const bytes = Buffer.from(raw, "hex");
  const read = reader(bytes);
  const header = read.take(20);
  if (header.readUInt32LE(0) !== 0x80000005 || header.readUInt32LE(4) !== 0x26a7270a) throw new RpcError(-22, "TX decode failed");
  const inputs = Array.from({ length: read.compact() }, () => {
    const outpoint = read.take(36);
    read.take(read.compact());
    return { outpoint, sequence: read.take(4) };
  });
  const parsed = [];
  const outputs = Array.from({ length: read.compact() }, () => {
    const value = read.take(8);
    const script = read.take(read.compact());
    parsed.push({ value: value.readBigUInt64LE(0), script: hex(script) });
    return Buffer.concat([value, varint(script.length), script]);
  });
  if (hex(read.take(3)) !== "000000" || read.left() !== 0) throw new RpcError(-22, "TX decode failed");
  const transparent = blake2b(Buffer.concat([
    blake2b(Buffer.concat(inputs.map(({ outpoint }) => outpoint)), 32, "ZTxIdPrevoutHash"),
    blake2b(Buffer.concat(inputs.map(({ sequence }) => sequence)), 32, "ZTxIdSequencHash"),
    blake2b(Buffer.concat(outputs), 32, "ZTxIdOutputsHash"),
  ]), 32, "ZTxIdTranspaHash");
  const txid = blake2b(Buffer.concat([
    blake2b(header, 32, "ZTxIdHeadersHash"), transparent, blake2b("", 32, "ZTxIdSaplingHash"), blake2b("", 32, "ZTxIdOrchardHash"),
  ]), 32, Buffer.concat([Buffer.from("ZcashTxHash_"), header.subarray(8, 12)]));
  return { txid: reversed(txid), prevouts: inputs.map(({ outpoint }) => `${reversed(outpoint.subarray(0, 32))}:${outpoint.readUInt32LE(32)}`), outputs: parsed };
}
// 2026-12-01 A3-13b: a mined output of a remembered transaction that pays the address (a send's change, a send to oneself) is
// a coin of that address too, so a second send spends the first one's change (spec/15 §17 'A3-13 부분'). Before, only the
// funding coin existed and a second send found nothing to spend.
// 2026-12-02 A3-13b review: a remembered transaction gets its block height once, when it is first seen confirmed, in a block
// above every tip already reported, and the tip never falls below it; before, its outputs were reported at "tip - 1" on every
// call, so its confirmations stayed at 1 and an incremental `getaddressdeltas` window (start = last tip + 1) returned it again
// on every read.
const zecTimeHeight = (state, net) => ZEC[net].height + Math.floor(elapsed(state) / 25);
function zecLedger(state, net) {
  const ledger = bucket(state.zec, net, () => ({ txs: new Map(), reported: 0, top: 0 }));
  for (const found of ledger.txs.values()) {
    if (found.height === null && confirmed(state, found.entry)) {
      found.height = Math.max(zecTimeHeight(state, net), ledger.reported + 1);
      ledger.top = Math.max(ledger.top, found.height);
    }
  }
  return ledger;
}
/** The tip, remembered as reported (a transaction mined later goes in a block above it). */
function zecTip(state, net, ledger) {
  const tip = Math.max(zecTimeHeight(state, net), ledger.top);
  ledger.reported = Math.max(ledger.reported, tip);
  return tip;
}
const zecFunding = (net, address) => hex(sha256(`mock zcash ${net} ${address}`));
function zecSpent(ledger, txid, index) {
  return [...ledger.txs.values()].some(({ tx }) => tx.prevouts.includes(`${txid}:${index}`));
}
function zecScript(address) {
  const body = base58CheckDecode(address);
  if (body.length !== 22) throw new RpcError(-5, "Invalid address");
  return `76a914${hex(body.subarray(2))}88ac`;
}
/** Every coin the address ever had, spent or not: its funding coin and the mined outputs of remembered transactions that pay it. */
function zecOutputs(ledger, net, address, script) {
  const outputs = [{ txid: zecFunding(net, address), index: 0, value: ZEC_VALUE, height: ZEC[net].height - 1_000 }];
  for (const { tx, height } of ledger.txs.values()) {
    if (height === null) continue;   // the indexes list mined outputs only
    tx.outputs.forEach((output, index) => {
      if (output.script === script) outputs.push({ txid: tx.txid, index, value: output.value, height });
    });
  }
  return outputs;
}
function zcashUtxos(state, net, address) {
  const ledger = zecLedger(state, net);
  const script = zecScript(address);
  // Every address has one funding coin (the wallet has one address per account: no gap scan) until a remembered transaction spends it.
  return zecOutputs(ledger, net, address, script)
    .filter(({ txid, index }) => !zecSpent(ledger, txid, index))
    .map(({ txid, index, value, height }) => ({ address, txid, outputIndex: index, script, satoshis: Number(value), height }));
}
// The address's history as insight `getaddressdeltas` rows: its funding coin (2026-12-01 A3-13b: the received history has
// one deposit to show; before, there were none), every mined output of a remembered transaction that pays it and (2026-12-02
// A3-13b review) a negative row for every input of a mined remembered transaction that spends one of its coins, as a real
// insight node lists the spend; before, there was no negative row, so the wallet's own sends (their change, a send to
// oneself) read as deposits (spec/12 §4.1: a transaction with a negative delta is never incoming).
function zcashDeltas(state, net, query) {
  const ledger = zecLedger(state, net);
  const rows = [];
  for (const address of query?.addresses ?? []) {
    const script = zecScript(address);
    const outputs = zecOutputs(ledger, net, address, script);
    for (const { txid, index, value, height } of outputs) rows.push({ address, txid, index, satoshis: Number(value), height });
    for (const { tx, height } of ledger.txs.values()) {
      if (height === null) continue;
      tx.prevouts.forEach((prevout, index) => {
        const coin = outputs.find((output) => `${output.txid}:${output.index}` === prevout);
        if (coin) rows.push({ address, txid: tx.txid, index, satoshis: -Number(coin.value), height });
      });
    }
  }
  const start = Number(query?.start ?? 0);
  const end = Number(query?.end ?? Number.MAX_SAFE_INTEGER);
  return rows.filter(({ height }) => height >= start && height <= end).sort((a, b) => a.height - b.height);
}
function zcash(state, net, method, params) {
  const info = ZEC[net];
  const ledger = zecLedger(state, net);
  const height = zecTip(state, net, ledger);
  switch (method) {
    case "getblockhash": return params[0] === 0 ? info.genesis : hex(sha256(`mock zcash ${net} block ${params[0]}`));
    case "getblockchaininfo": return {
      chain: info.chain, blocks: height, headers: height, consensus: { chaintip: ZEC_BRANCHES.at(-1), nextblock: ZEC_BRANCHES.at(-1) },
      upgrades: Object.fromEntries(ZEC_BRANCHES.map((branch, index) => [branch, { name: `NU${index}`, activationheight: info.upgrades[index], status: "active" }])),
    };
    case "getaddressutxos": return params[0].addresses.flatMap((address) => zcashUtxos(state, net, address));
    case "getaddressdeltas": return zcashDeltas(state, net, params[0]);
    case "getrawmempool": return [...ledger.txs.values()].filter(({ entry }) => !confirmed(state, entry)).map(({ tx }) => tx.txid);
    case "gettxout": {
      const spent = [...ledger.txs.values()].some(({ tx }) => tx.prevouts.includes(`${params[0]}:${params[1]}`));
      return spent ? null : { confirmations: 1_000, value: 2, coinbase: false };
    }
    case "getrawtransaction": {
      const found = ledger.txs.get(params[0]);
      if (!found) throw new RpcError(-5, "No such mempool or main chain transaction");
      return { txid: params[0], hex: found.raw, vin: [], vout: [], ...(found.height === null ? {} : { height: found.height, confirmations: height - found.height + 1 }) };
    }
    case "sendrawtransaction": {
      const tx = decodeZec(params[0]);
      if (ledger.txs.has(tx.txid)) throw new RpcError(-27, "transaction already in block chain");
      if ([...ledger.txs.values()].some((other) => other.tx.prevouts.some((prevout) => tx.prevouts.includes(prevout)))) throw new RpcError(-26, "txn-mempool-conflict");
      ledger.txs.set(tx.txid, { raw: params[0], tx, entry: remember(state, "zec", net, tx.txid, params[0]), height: null });
      return tx.txid;
    }
    default: throw unknownMethod();
  }
}

// --- HyperCore, LLM ------------------------------------------------------------------------------------------------
const HC_TOKENS = [
  { name: "USDC", szDecimals: 8, weiDecimals: 8, index: 0, tokenId: "0x6d1e7cde53ba9467b783cb7c530ce054", isCanonical: true, evmContract: null, fullName: null },
  { name: "HYPE", szDecimals: 2, weiDecimals: 8, index: 150, tokenId: "0x0d01dc56dcaaca66ad901c959b4011ec", isCanonical: false, evmContract: { address: `0x${"00".repeat(20)}`, evm_extra_wei_decimals: 10 }, fullName: "Hyperliquid" },
];
// 2026-12-01 A3-13b: two incoming entries for the received history (spec/04 §2.6, spec/11): a bridge deposit of 25 USDC and a
// `usdSend` of 3.5 USDC from a made-up address, at fixed times an hour and half an hour before the mock started; before, the
// ledger was empty.
const HC_SENDER = `0x${"7c".repeat(20)}`;
function hypercoreLedger(body, started) {
  const user = typeof body.user === "string" ? body.user.toLowerCase() : "";
  const entries = [
    { time: started - 3_600_000, hash: evmHash("hc deposit", user), delta: { type: "deposit", usdc: "25.0" } },
    { time: started - 1_800_000, hash: evmHash("hc send", user), delta: { type: "internalTransfer", usdc: "3.5", user: HC_SENDER, destination: user, fee: "0.0" } },
  ];
  return entries.filter(({ time }) => time >= Number(body.startTime ?? 0));
}
function hypercoreInfo(body, started = Date.now()) {
  switch (body.type) {
    case "spotMeta": return { tokens: HC_TOKENS, universe: [] };
    case "spotClearinghouseState": return { balances: [{ coin: "USDC", token: 0, hold: "0.0", total: "250.5", entryNtl: "0.0" }, { coin: "HYPE", token: 150, hold: "0.0", total: "12.25", entryNtl: "0.0" }] };
    case "clearinghouseState": return { assetPositions: [], marginSummary: { accountValue: "100.5", totalMarginUsed: "0.0", totalNtlPos: "0.0", totalRawUsd: "100.5" }, withdrawable: "100.5", time: Date.now() };
    case "userNonFundingLedgerUpdates": return hypercoreLedger(body, started);
    default: return null;
  }
}
const LLM_CONTENT = JSON.stringify({ summary: "Mock explanation.", actions: [], unknowns: [] });
const llmAnswer = (body) => ({
  id: "mock", object: "chat.completion", created: 1_700_000_000, model: typeof body.model === "string" ? body.model : "mock",
  choices: [{ index: 0, finish_reason: "stop", message: { role: "assistant", content: LLM_CONTENT, refusal: null } }],
  usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 },
});

// --- HTTP ----------------------------------------------------------------------------------------------------------
/** `JSON.stringify` with [`Literal`] numbers written as they are. */
function encode(value) {
  if (value instanceof Literal) return value.text;
  if (Array.isArray(value)) return `[${value.map(encode).join(",")}]`;
  if (value !== null && typeof value === "object") {
    return `{${Object.entries(value).filter(([, item]) => item !== undefined).map(([key, item]) => `${JSON.stringify(key)}:${encode(item)}`).join(",")}}`;
  }
  return JSON.stringify(value);
}
function rpcAnswer(call, request) {
  const id = request?.id ?? null;
  try {
    if (typeof request?.method !== "string" || !Array.isArray(request.params ?? [])) throw new RpcError(-32600, "invalid request");
    return { jsonrpc: "2.0", id, result: call(request.method, request.params ?? []) };
  } catch (error) {
    if (error instanceof RpcError) return { jsonrpc: "2.0", id, error: { code: error.code, message: error.message, ...(error.data === undefined ? {} : { data: error.data }) } };
    return { jsonrpc: "2.0", id, error: { code: -32602, message: "invalid params" } };
  }
}
const FAULT_SLOW_MS = 120_000;
// The paths whose send is held and never answered: `hangsend` records it, `blackhole` does not (2026-11-30 A3-12 review).
const HELD_PATHS = ["hangsend", "blackhole"];
/** Broken answers for the transport tests (A3-2): every body is fixed and nothing is read from the request. */
function fault(response, kind, argument, headers = {}) {
  const body = Buffer.from('{"jsonrpc":"2.0","id":1,"result":"0x1"}');
  if (kind === "status") { response.writeHead(Math.min(599, Math.max(200, Number(argument) || 500)), { "content-type": "application/json" }); response.end(body); return; }
  if (kind === "redirect") { response.writeHead(307, { location: `https://${MOCK_HOST}/evm/1`, "content-length": 0 }); response.end(); return; }
  if (kind === "oversize") {
    response.writeHead(200, { "content-type": "application/json" });
    const chunk = Buffer.alloc(65_536, 0x20);
    let left = 320;   // 20 MiB: over every cap of the app
    const write = () => { while (left > 0) { left -= 1; if (!response.write(chunk)) { response.once("drain", write); return; } } response.end(); };
    response.on("error", () => { left = 0; });
    write();
    return;
  }
  if (kind === "slow") {
    response.writeHead(200, { "content-type": "application/json", "content-length": body.length });
    let at = 0;
    const timer = setInterval(() => { if (at >= body.length) { clearInterval(timer); response.end(); } else { response.write(body.subarray(at, at + 1)); at += 1; } }, FAULT_SLOW_MS / body.length);
    timer.unref();
    response.on("close", () => clearInterval(timer));
    return;
  }
  // 2026-11-27 A3-2 review: a declared length over every cap of the app (20 MiB), 64 KiB of it, then nothing until the
  // client closes (or 120 s): a client that refuses the answer by its declared length must still close the stream.
  if (kind === "declared") {
    response.writeHead(200, { "content-type": "application/json", "content-length": 20 * 1_048_576 });
    response.write(Buffer.alloc(65_536, 0x20));
    const timer = setTimeout(() => response.destroy(), FAULT_SLOW_MS);
    timer.unref();
    response.on("close", () => clearTimeout(timer));
    return;
  }
  if (kind === "stall") { const timer = setTimeout(() => response.destroy(), FAULT_SLOW_MS); timer.unref(); response.on("close", () => clearTimeout(timer)); return; }
  if (kind === "close") { response.writeHead(200, { "content-type": "application/json", "content-length": body.length, connection: "close" }); response.end(body, () => response.socket?.destroy()); return; }
  if (kind === "short") { response.writeHead(200, { "content-type": "application/json", "content-length": body.length * 2 }); response.write(body, () => response.socket?.destroy()); return; }
  // 2026-11-26 A3-2: the request (and its body) was read; the connection closes with no answer. A client that sends the
  // request again on a new connection would show a second request in the record.
  if (kind === "drop") { response.socket?.destroy(); return; }
  // 2026-11-26 A3-2: the client's headers as spec/15 §12 sets them — 200 when the agent is exactly YourWallet/3, the
  // encoding identity and no cookie, Origin or Referer came; 418 otherwise. Nothing of the request is echoed or kept.
  if (kind === "headers") {
    const ok = headers["user-agent"] === "YourWallet/3" && headers["accept-encoding"] === "identity"
      && !("cookie" in headers) && !("origin" in headers) && !("referer" in headers);
    response.writeHead(ok ? 200 : 418, { "content-type": "application/json" }); response.end(body); return;
  }
  response.writeHead(404); response.end();
}
async function readBody(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > MAX_BODY) return null;
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}
/** The lab's empty page (`GET /lab/page`, any of our names). */
export const LAB_PAGE = "<!doctype html><html><head><meta charset=\"utf-8\"><title>lab</title></head><body><p>lab page</p></body></html>";
/** The lab's page with the newest pairing link to tap (`GET /lab/wc`; 2026-12-11 A7-3). */
export function labWcPage(link) {
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>lab wc</title></head><body><a id="wc" href="${link}" style="display:block;padding:48px;font-size:32px">WalletConnect</a></body></html>`;
}
/** The lab's page that goes to the newest pairing link by itself, with no tap (`GET /lab/wcauto`; 2026-12-11 A7-3). */
export function labWcAutoPage(link) {
  return `<!doctype html><html><head><meta charset="utf-8"><title>lab wc auto</title></head><body><p>auto</p><script>location.href = ${JSON.stringify(link)};</script></body></html>`;
}
/** The lab's attachment (`GET /lab/file`, any of our names; 2026-12-06 A4-8 review). */
export const LAB_FILE = "lab file\n";
/**
 * 2026-12-06 A4-9 (spec/09 §2.6, §5.7): the test-dapp's https copy, `GET /test-dapp/` and its scripts on any of our names —
 * the bytes of the repository's `extension/test-dapp/` read anew for every answer, so the page itself stays unchanged (its own server
 * `serve.mjs` is not served). A fixed table: no other name, no path below it, no listing.
 */
export const TEST_DAPP_FILES = new Map([
  ["index.html", "text/html; charset=utf-8"], ["app.js", "text/javascript; charset=utf-8"],
  ["sol.js", "text/javascript; charset=utf-8"], ["keccak.js", "text/javascript; charset=utf-8"],
]);
const TEST_DAPP_DIR = fileURLToPath(new URL("../extension/test-dapp/", import.meta.url));

/** The request handler and its state; `options.record(line)` gets one JSON-able entry per request. */
export function createMock(options = {}) {
  const state = freshState(options);
  const names = new Set([...ALL_HOSTS, GUEST, BIND, "localhost"]);
  async function handle(request, response) {
    const host = String(request.headers.host ?? "").toLowerCase().replace(/:\d+$/u, "");
    const target = String(request.url ?? "");
    const send = (status, type, value) => {
      const body = Buffer.from(typeof value === "string" ? value : encode(value));
      response.writeHead(status, { "content-type": type, "content-length": body.length, "x-mock": "1" });
      response.end(body);
    };
    // Only a plain origin-form request for one of our own names: never a proxy for anything else.
    if (!names.has(host) || !target.startsWith("/") || target.startsWith("//")) { send(421, "text/plain", "not served"); return; }
    const url = new URL(target, `https://${host}`);
    const parts = url.pathname.split("/").filter((part) => part !== "");
    const body = await readBody(request);
    if (body === null) { response.writeHead(413, { connection: "close" }); response.end(); return; }
    let json;
    try { json = body.length === 0 ? undefined : JSON.parse(body.toString("utf8")); } catch { json = undefined; }
    const entry = {
      n: state.requests.length + 1, host, http: request.method, path: url.pathname, bytes: body.length,
      rpc: typeof json?.method === "string" ? json.method : typeof json?.type === "string" ? json.type : undefined,
      headers: Object.keys(request.headers).sort(),
    };
    if (parts[0] !== "control") { state.requests.push(entry); options.record?.(entry); }
    const before = state.sends.length;
    const rpc = (call) => {
      if (request.method !== "POST" || json === undefined) { send(400, "text/plain", "bad request"); return; }
      send(200, "application/json", Array.isArray(json) ? json.map((one) => rpcAnswer(call, one)) : rpcAnswer(call, json));
    };
    const btc = (net, kind, rest) => {
      if (request.method === "POST" && kind === "esplora" && rest.join("/") === "tx") {
        try { send(200, "text/plain", bitcoin(state, net).send(body.toString("utf8").trim())); } catch { send(400, "text/plain", "sendrawtransaction RPC error"); }
      } else if (request.method === "GET") send(...bitcoinGet(state, net, kind, rest, url.searchParams));
      else send(400, "text/plain", "bad request");
    };
    const route = () => {
      if (parts[0] === "fault") { fault(response, parts[1], parts[2], request.headers); return; }
      // 2026-12-05 A4-6 (spec/09 §2.6): an empty https page for the in-app browser's lab rows; the page bridge is the app's,
      // and what the rows make the page send they type through WebView's remote debugging (debug builds only).
      if (parts[0] === "lab") {
        // 2026-12-06 A4-8 review: `GET /lab/file` is a small attachment (a download that never commits a document: a
        // typed address that downloads, a page that offers a file from another of our names).
        if (request.method === "GET" && parts.length === 2 && parts[1] === "page") send(200, "text/html; charset=utf-8", LAB_PAGE);
        else if (request.method === "GET" && parts.length === 2 && parts[1] === "file") {
          const body = Buffer.from(LAB_FILE, "utf8");
          response.writeHead(200, { "content-type": "application/octet-stream", "content-disposition": "attachment; filename=\"lab.bin\"", "content-length": body.length, "x-mock": "1" });
          response.end(body);
        } else if (request.method === "GET" && parts.length === 2 && (parts[1] === "wc" || parts[1] === "wcauto")) {
          // 2026-12-11 A7-3 (spec/15 §12.2 ③): the newest mock dApp's pairing link on a page — a link to tap (`/lab/wc`)
          // or a navigation the page makes by itself on load, with no tap (`/lab/wcauto`); 404 before any pairing.
          const link = wcLink(state);
          if (link === null) send(404, "text/plain", "no pairing");
          else send(200, "text/html; charset=utf-8", parts[1] === "wc" ? labWcPage(link) : labWcAutoPage(link));
        } else send(404, "text/plain", "not found");
        return;
      }
      if (parts[0] === "test-dapp") {
        const prefix = "/test-dapp/";
        const name = url.pathname === prefix ? "index.html" : url.pathname.slice(prefix.length);
        const type = url.pathname.startsWith(prefix) ? TEST_DAPP_FILES.get(name) : undefined;
        if (request.method !== "GET" || type === undefined) { send(404, "text/plain", "not found"); return; }
        const file = readFileSync(path.join(TEST_DAPP_DIR, name));
        response.writeHead(200, { "content-type": type, "content-length": file.length, "cache-control": "no-store", "x-content-type-options": "nosniff", "x-mock": "1" });
        response.end(file);
        return;
      }
      if (host.startsWith("api.hyperliquid")) {
        if (request.method !== "POST" || json === undefined) { send(422, "text/plain", "bad request"); return; }
        if (url.pathname === "/info") { const answer = hypercoreInfo(json, state.started); if (answer === null) send(422, "text/plain", "unknown type"); else send(200, "application/json", answer); return; }
        if (url.pathname === "/exchange") { state.hc.push(json); remember(state, "hc", host, json.nonce, body.toString("utf8")); send(200, "application/json", { status: "ok", response: { type: "default" } }); return; }
        send(404, "text/plain", "not found"); return;
      }
      if (host === "mempool.space") {
        const net = parts[0] === "testnet4" ? "testnet4" : "mainnet";
        const rest = net === "testnet4" ? parts.slice(1) : parts;
        if (rest[0] === "api") btc(net, "esplora", rest.slice(1)); else send(404, "text/plain", "not found");
        return;
      }
      if (FIXED_HOSTS.includes(host)) { send(501, "text/plain", "not implemented in the mock"); return; }
      const [root, network, ...rest] = parts;
      // 2026-11-28 A3-10: `/evm/<chain>/nosim` is the same chain without `eth_simulateV1` (-32601), so the app shows a High
      // request (E01, spec/03 §10.2) — the approval window's checkbox and 2 s hold on the emulator.
      // 2026-11-29 A3-11: `/evm/<chain>/hangsend` is the same chain whose `eth_sendRawTransaction` is taken (recorded,
      // the nonce follows it, a receipt comes after the confirm time) but never answered: the connection is held until the
      // client closes it (or 120 s). The app's post then times out (spec/03 §5.3: result unknown, tracked) after the mock saw
      // exactly one request, and a kill "during the post" (spec/09 §2.6) ends the app while the request is in flight.
      // 2026-11-29 A3-11 review: a batch that holds a send is held the same (each send in it recorded, nothing answered);
      // before, a batch fell through to the normal handler and its send was answered at once, so a timeout run could pass
      // with no timeout at all.
      // 2026-11-29 A3-12: Solana's `sendTransaction` and Bitcoin Core's `sendrawtransaction` are held the same under
      // `/sol/<cluster>/hangsend` and `/btc/<network>/hangsend`.
      // 2026-11-30 A3-12 review: `/<evm|sol|btc>/<network>/blackhole` holds a send the same but never records it, so the
      // chain never knows the transaction (`eth_getTransactionByHash` null, no status, no mempool entry) and a timed-out send
      // stays "unknown" (spec/03 §5.3) for the lab to see before and after a restart; `hangsend` records it, so its unknown
      // result was resolved at the next tracking round.
      const chainOf = { evm: (method, params) => evm(state, Number(network), method, params), sol: (method, params) => solana(state, network, method, params),
        btc: (method, params) => bitcoinRpc(state, network, method, params) };
      const sendMethod = { evm: "eth_sendRawTransaction", sol: "sendTransaction", btc: "sendrawtransaction" }[root];
      const held = sendMethod === undefined ? [] : Array.isArray(json)
        ? json.filter((one) => one?.method === sendMethod)
        : (json?.method === sendMethod ? [json] : []);
      const knownNetwork = root === "evm" ? /^[1-9]\d{0,9}$/u.test(network ?? "") : root === "sol" ? Object.hasOwn(SOL_GENESIS, network ?? "") : root === "btc" && Object.hasOwn(BTC, network ?? "");
      if (knownNetwork && rest.length === 1 && HELD_PATHS.includes(rest[0]) && request.method === "POST" && held.length > 0) {
        if (rest[0] === "hangsend") {
          for (const one of held) {
            try { chainOf[root](one.method, one.params ?? []); } catch { /* an invalid send is held the same */ }
          }
        }
        const timer = setTimeout(() => response.destroy(), FAULT_SLOW_MS);
        timer.unref();
        response.on("close", () => clearTimeout(timer));
        return;
      }
      // 2026-12-07 A4-12: `/evm/<chain>/slowread` is the same chain whose every answer comes `slowReadMs` (7 s) late; the
      // answer is computed when it is sent, and a client that closed first gets nothing (its request is never run, so a send
      // in it is never taken).
      // 2026-12-08 A4-12 review: a send the late answer takes goes to `options.record` too; before, the record loop after
      // `route()` ran before the timer, so such a send was in `/control/log` but never in the recorded log.
      if (root === "evm" && /^[1-9]\d{0,9}$/u.test(network ?? "") && (rest.length === 0 || (rest.length === 1 && ["nosim", "regenesis", "slowread", ...HELD_PATHS].includes(rest[0])))) {
        const answer = () => rpc((method, params) => {
          if (rest[0] === "nosim" && method === "eth_simulateV1") throw unknownMethod();
          return evm(state, Number(network), method, params, rest[0] === "regenesis" ? "regenesis" : "");
        });
        if (rest[0] === "slowread") {
          const timer = setTimeout(() => {
            if (response.destroyed || response.headersSent) return;
            const at = state.sends.length;
            answer();
            for (const sent of state.sends.slice(at)) options.record?.({ n: entry.n, send: sent.kind, network: sent.network, id: sent.id });
          }, state.slowReadMs);
          response.on("close", () => clearTimeout(timer));
        } else answer();
      }
      else if (root === "sol" && Object.hasOwn(SOL_GENESIS, network ?? "") && (rest.length === 0 || (rest.length === 1 && ["drop", ...HELD_PATHS].includes(rest[0])))) {
        rpc((method, params) => solana(state, network, method, params, rest[0] ?? ""));
      } else if (root === "btc" && Object.hasOwn(BTC, network ?? "")) {
        if (rest[0] === "api" && rest[1] === "v2") btc(network, "blockbook", rest.slice(2));
        else if (rest.length === 0 || (rest.length === 1 && ["minfee", ...HELD_PATHS].includes(rest[0]))) rpc((method, params) => bitcoinRpc(state, network, method, params, rest[0] ?? ""));
        else send(404, "text/plain", "not found");
      } else if (root === "esplora" && Object.hasOwn(BTC, network ?? "")) btc(network, "esplora", rest);
      else if (root === "zec" && Object.hasOwn(ZEC, network ?? "")) {
        if (rest.join("/").startsWith("api/v2/utxo/")) {
          try {
            // 2026-12-02 A3-13b review: `vout` is the coin's own output index (a change coin is at 1) and `confirmations` follow
            // the tip; before, every coin was `vout: 0` with 1,000 confirmations, which named the wrong outpoint for a change coin.
            const coins = zcashUtxos(state, network, rest[3] ?? "");
            const tip = zecTip(state, network, zecLedger(state, network));
            send(200, "application/json", coins.map((utxo) => ({ txid: utxo.txid, vout: utxo.outputIndex, value: String(utxo.satoshis), height: utxo.height, confirmations: tip - utxo.height + 1 })));
          } catch { send(400, "application/json", { error: "invalid address" }); }
        } else rpc((method, params) => zcash(state, network, method, params));
      } else if (url.pathname === "/llm/v1/chat/completions" && request.method === "POST" && json !== undefined) send(200, "application/json", llmAnswer(json));
      else if (url.pathname === "/control/log" && request.method === "GET") send(200, "application/json", { requests: state.requests, sends: state.sends, refused: state.refused, relay: state.relay, wc: state.wc.log });
      // 2026-12-11 A7-2 (spec/15 §12.1, spec/09 §2.6): the mock dApp of the relay — a new pairing (its link, which holds the
      // pairing key, is in this answer only, never in a record), and a session request on the newest approved session.
      else if (url.pathname === "/control/wcpair" && request.method === "POST") send(200, "application/json", wcPair(state));
      else if (url.pathname === "/control/wcrequest" && request.method === "POST") {
        const id = wcRequest(state, json?.method === "eth_sendTransaction" ? "eth_sendTransaction" : "personal_sign", typeof json?.chain === "string" ? json.chain : null);
        if (id === null) send(409, "application/json", { error: "no approved session" });
        else send(200, "application/json", { id });
      }
      else if (url.pathname === "/control/confirm" && request.method === "POST" && Number.isSafeInteger(json?.ms) && json.ms >= 0) { state.confirmMs = json.ms; send(200, "application/json", { ok: true }); }
      else if (url.pathname === "/control/regenesis" && request.method === "POST" && typeof json?.on === "boolean") { state.regenesis = json.on; send(200, "application/json", { on: state.regenesis }); }
      else if (url.pathname === "/control/simextra" && request.method === "POST" && typeof json?.on === "boolean") { state.simExtra = json.on; send(200, "application/json", { on: state.simExtra }); }
      else if (url.pathname === "/control/solfreeze" && request.method === "POST" && typeof json?.on === "boolean") {
        if (json.on && state.solHeldAt === null) state.solHeldAt = Date.now();
        if (!json.on && state.solHeldAt !== null) { state.solHeldMs += Date.now() - state.solHeldAt; state.solHeldAt = null; }
        send(200, "application/json", { held: state.solHeldAt !== null });
      }
      else if (url.pathname === "/control/btcfund" && request.method === "POST" && Object.hasOwn(BTC, json?.network ?? "") && Number.isSafeInteger(json?.sats) && json.sats > 0
        && (json.address === undefined || (typeof json.address === "string" && bitcoin(state, json.network).checkAddress(json.address)))) {
        send(200, "application/json", { txids: bitcoin(state, json.network).fund(BigInt(json.sats), json.address ?? null) });
      }
      else if (url.pathname === "/") send(200, "text/plain", "mock");
      else send(404, "text/plain", "not found");
    };
    route();
    for (const sent of state.sends.slice(before)) options.record?.({ n: entry.n, send: sent.kind, network: sent.network, id: sent.id });
  }
  const listener = (request, response) => {
    handle(request, response).catch(() => { if (!response.headersSent) response.writeHead(500); response.end(); });
  };
  return { state, listener, upgrade: (request, socket, head) => relayUpgrade(state, options, names, request, socket, head) };
}
// --- The WalletConnect relay (2026-12-11 A7-1, spec/15 §12, spec/13 §4, spec/09 §2.6) ------------------------------------
// The relay hosts answer an upgrade of `/` (RFC 6455 §4.2) and then a minimal `irn_*` JSON-RPC: `irn_subscribe` → a fixed
// subscription id, `irn_publish`/`irn_unsubscribe`/`irn_batchSubscribe` → true, an answer to our `irn_subscription` is taken,
// anything else -32601. The project id `REFUSED_PROJECT` is refused with 401 (the app's 5-minute retry, spec/13 §4). For the
// transport's own rows `mock.test` answers `/ws/<kind>`: `echo` (a text comes back), `fragments` (a text in three fragments with
// a ping between, then echo), `oversize` (a text frame announcing 4 MiB + 1 byte), `masked` (a masked frame from the server),
// `dead` (the upgrade, then nothing at all: no pong), `badaccept` (a 101 with a wrong accept) and `extension` (a 101 naming an
// extension). Client frames must be masked and at most 4 MiB (else the mock closes with 1002/1009). The record (`relay` in
// `/control/log` and `--record`) holds the path, the kind and counts, never the query (the auth token and the project id) or a
// message. Header names are written in lower case (HTTP's names are case-blind).
export const RELAY_HOSTS = ["relay.walletconnect.org", "relay.walletconnect.com"];
export const RELAY_KINDS = ["echo", "fragments", "oversize", "masked", "dead", "badaccept", "extension"];
export const REFUSED_PROJECT = "0000000000000000000000000000dead";
export const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const RELAY_MESSAGE_MAX = 4 * 1_048_576;
export const relayAccept = (key) => sha1(Buffer.from(key + WS_GUID, "ascii")).toString("base64");

/** One server frame (unmasked unless `mask` is given). */
export function relayFrame(opcode, payload = Buffer.alloc(0), { fin = true, mask = null, length = payload.length } = {}) {
  const head = [(fin ? 0x80 : 0) | opcode];
  const masked = mask === null ? 0 : 0x80;
  if (length < 126) head.push(masked | length);
  else if (length < 65_536) head.push(masked | 126, length >> 8, length & 255);
  else { head.push(masked | 127); const big = Buffer.alloc(8); big.writeBigUInt64BE(BigInt(length)); head.push(...big); }
  const body = mask === null ? Buffer.from(payload) : Buffer.from(payload.map((byte, at) => byte ^ mask[at % 4]));
  return Buffer.concat([Buffer.from(head), ...(mask === null ? [] : [Buffer.from(mask)]), body]);
}

/** Reads frames from a byte stream; `masked` says whether frames must be masked (a server reading a client) or not. */
export function relayReader(masked) {
  let buffer = Buffer.alloc(0);
  return (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    const frames = [];
    while (buffer.length >= 2) {
      const first = buffer[0];
      const second = buffer[1];
      if (((second & 0x80) !== 0) !== masked) throw Object.assign(new Error("mask"), { code: 1002 });
      let length = second & 0x7f;
      let at = 2;
      if (length === 126) { if (buffer.length < 4) break; length = buffer.readUInt16BE(2); at = 4; }
      else if (length === 127) { if (buffer.length < 10) break; const big = buffer.readBigUInt64BE(2); if (big > BigInt(RELAY_MESSAGE_MAX)) throw Object.assign(new Error("size"), { code: 1009 }); length = Number(big); at = 10; }
      if (length > RELAY_MESSAGE_MAX) throw Object.assign(new Error("size"), { code: 1009 });
      const key = masked ? buffer.subarray(at, at + 4) : null;
      if (masked) at += 4;
      if (buffer.length < at + length) break;
      const raw = buffer.subarray(at, at + length);
      const payload = key === null ? Buffer.from(raw) : Buffer.from(raw.map((byte, index) => byte ^ key[index % 4]));
      frames.push({ fin: (first & 0x80) !== 0, opcode: first & 0x0f, payload });
      buffer = buffer.subarray(at + length);
    }
    return frames;
  };
}

// 2026-12-11 A7-2 (spec/15 §12.1, spec/13 §4–§5, spec/09 §2.6): the relay keeps a mailbox and a mock dApp. A message for a topic
// is delivered to every open connection that subscribed to it (`irn_subscription`) and stays in the mailbox until a connection
// acknowledges it (an answer `{"id":<its id>,"result":true}`), so one not acknowledged comes again at the next subscribe — as the
// real relay keeps a message for its TTL. `/control/wcpair` makes a pairing of the mock dApp (an X25519 pair, a random topic and
// symKey) whose `wc_sessionPropose` (EVM chains 1 and Sepolia, optional; `personal_sign` and `eth_sendTransaction`) waits in the
// mailbox; the wallet's answer on the pairing topic (1101) gives the session key (spec/13 §3), its settle (1102) the accounts and an
// acknowledgement (1103); `/control/wcrequest` posts a `wc_sessionRequest` (1108, 5-minute `expiryTimestamp`) on the newest
// approved session; each answer (1109) is recorded. The record (`wc` in `/control/log`) holds event names, the dApp's number,
// request ids and error codes only — never a key, a topic, a message, an account or a result value.
const WC_SUBSCRIPTION = "5f5f6d6f636b5f73756273637269707469696f6e5f5f5f5f5f5f5f5f5f5f5f5f";
const WC_MAILBOX_MAX = 256;
const WC_DAPPS_MAX = 16;

function wcNote(state, line) {
  if (state.wc.log.length < 4_096) state.wc.log.push(line);
}

function wcDeliver(conn, item) {
  conn.send(JSON.stringify({ id: item.msg, jsonrpc: "2.0", method: "irn_subscription",
    params: { id: WC_SUBSCRIPTION, data: { topic: item.topic, message: item.message, attestation: null, publishedAt: item.published, tag: item.tag } } }));
}

/** The mock dApp posts `value` on `topic` under `key` with `tag`: into the mailbox, and to every connection subscribed to it. */
function wcPost(state, topic, key, value, tag) {
  // 2026-12-11 A7-2 review: `publishedAt` is the time of the post, as the real relay's (before, the time of each delivery).
  const item = { msg: state.wc.nextMsg++, topic, message: wcSeal(key, JSON.stringify(value)), tag, published: Date.now() };
  if (state.wc.mailbox.length >= WC_MAILBOX_MAX) state.wc.mailbox.shift();
  state.wc.mailbox.push(item);
  for (const conn of state.wc.conns) if (conn.subs.has(topic)) wcDeliver(conn, item);
}

const wcId = (state) => Date.now() * 1_000 + (state.wc.nextMsg % 1_000);

/** A new pairing of the mock dApp: its `wc:` link (for the lab to type into the wallet) and its number. */
function wcPair(state) {
  if (state.wc.dapps.length >= WC_DAPPS_MAX) state.wc.dapps.shift();
  const pair = x25519Pair();
  const n = (state.wc.dapps.at(-1)?.n ?? 0) + 1;
  const dapp = { n, symKey: randomKey(), pairingTopic: hex(randomKey()), ...pair, sessionKey: null, sessionTopic: null, accounts: [], expiry: 0 };
  state.wc.dapps.push(dapp);
  const now = Math.floor(Date.now() / 1_000);
  const chains = ["eip155:1", "eip155:11155111"];
  wcPost(state, dapp.pairingTopic, dapp.symKey, {
    id: wcId(state), jsonrpc: "2.0", method: "wc_sessionPropose",
    params: {
      relays: [{ protocol: "irn" }],
      proposer: { publicKey: hex(dapp.publicRaw), metadata: { name: "Lab dApp", description: "lab", url: "https://dapp.mock.test", icons: [] } },
      requiredNamespaces: {},
      optionalNamespaces: { eip155: { chains, methods: ["personal_sign", "eth_sendTransaction"], events: ["chainChanged", "accountsChanged"] } },
      expiryTimestamp: now + 300,
    },
  }, 1100);
  wcNote(state, { dapp: n, event: "paired" });
  dapp.expiry = now + 3_600;
  return { n, uri: wcLink(state) };
}

/** The newest mock dApp's pairing link, or null (2026-12-11 A7-3: also the lab pages' link). */
function wcLink(state) {
  const dapp = state.wc.dapps.at(-1);
  return dapp === undefined ? null : `wc:${dapp.pairingTopic}@2?relay-protocol=irn&symKey=${hex(dapp.symKey)}&expiryTimestamp=${dapp.expiry}`;
}

/** A session request on the newest approved session (on `chain`, a CAIP-2 name, when given): its id, or null. */
function wcRequest(state, method, chain) {
  const dapp = [...state.wc.dapps].reverse().find((entry) => entry.sessionKey !== null && entry.accounts.length > 0);
  if (dapp === undefined) return null;
  const account = chain === null ? dapp.accounts[0] : dapp.accounts.find((entry) => entry.startsWith(`${chain}:`));
  if (account === undefined) return null;
  const [namespace, reference, address] = account.split(":");
  const id = wcId(state);
  const params = method === "personal_sign"
    ? [`0x${Buffer.from("lab request", "utf8").toString("hex")}`, address]
    : [{ from: address, to: address, value: "0x0" }];
  wcPost(state, dapp.sessionTopic, dapp.sessionKey, {
    id, jsonrpc: "2.0", method: "wc_sessionRequest",
    params: { request: { method, params, expiryTimestamp: Math.floor(Date.now() / 1_000) + 300 }, chainId: `${namespace}:${reference}` },
  }, 1108);
  wcNote(state, { dapp: dapp.n, event: "request", id });
  return id;
}

/**
 * What the wallet published, as the mock dApp reads it. The wallet sends its settle (1102, on the session topic) before its answer
 * on the pairing topic (1101) that names that topic, so a message for a topic no dApp knows yet is kept (at most 64) and read again
 * once an approval names its topic.
 */
function wcPublished(state, params) {
  const topic = String(params?.topic ?? "");
  if (!state.wc.dapps.some((dapp) => topic === dapp.pairingTopic || topic === dapp.sessionTopic)) {
    if (state.wc.unknown.length >= 64) state.wc.unknown.shift();
    state.wc.unknown.push(params);
    return;
  }
  wcRead(state, params);
  for (const dapp of state.wc.dapps) {
    if (dapp.sessionTopic === null) continue;
    const kept = state.wc.unknown.filter((item) => String(item?.topic ?? "") === dapp.sessionTopic);
    state.wc.unknown = state.wc.unknown.filter((item) => String(item?.topic ?? "") !== dapp.sessionTopic);
    for (const item of kept) wcRead(state, item);
  }
}

function wcRead(state, params) {
  const topic = String(params?.topic ?? "");
  const tag = Number(params?.tag);
  for (const dapp of state.wc.dapps) {
    const key = topic === dapp.pairingTopic ? dapp.symKey : topic === dapp.sessionTopic ? dapp.sessionKey : null;
    if (key === null) continue;
    let value;
    try { value = JSON.parse(wcOpen(key, params?.message) ?? "null"); } catch { value = null; }
    if (value === null || typeof value !== "object") { wcNote(state, { dapp: dapp.n, event: "unreadable", tag }); return; }
    if (topic === dapp.pairingTopic && tag === 1101 && typeof value.result?.responderPublicKey === "string") {
      dapp.sessionKey = wcSessionKey(dapp.privateKey, Buffer.from(value.result.responderPublicKey, "hex"));
      dapp.sessionTopic = hex(sha256(dapp.sessionKey));
      wcNote(state, { dapp: dapp.n, event: "approved" });
    } else if (topic === dapp.pairingTopic && tag === 1120) {
      wcNote(state, { dapp: dapp.n, event: "rejected", code: value.error?.code ?? null });
    } else if (value.method === "wc_sessionSettle") {
      const accounts = value.params?.namespaces?.eip155?.accounts;
      dapp.accounts = Array.isArray(accounts) ? accounts.filter((account) => typeof account === "string") : [];
      wcPost(state, dapp.sessionTopic, dapp.sessionKey, { id: value.id, jsonrpc: "2.0", result: true }, 1103);
      wcNote(state, { dapp: dapp.n, event: "settled", accounts: dapp.accounts.length });
    } else if (value.method === undefined && tag === 1109) {
      wcNote(state, { dapp: dapp.n, event: "answer", id: value.id, ok: Object.hasOwn(value, "result"), code: value.error?.code ?? null });
    } else {
      wcNote(state, { dapp: dapp.n, event: typeof value.method === "string" ? value.method : "other", tag });
    }
    return;
  }
}

/** One relay call of connection `conn`: its answer (sent at once), then the mailbox's messages for a new subscription. */
function relayCall(state, conn, text) {
  let call;
  try { call = JSON.parse(text); } catch { return; }
  if (typeof call !== "object" || call === null || call.jsonrpc !== "2.0") return;
  if (call.method === undefined) {
    // An acknowledgement of one of our irn_subscription messages: it leaves the mailbox.
    if (call.result === true) {
      const at = state.wc.mailbox.findIndex((item) => item.msg === call.id);
      if (at >= 0) { state.wc.mailbox.splice(at, 1); wcNote(state, { event: "acked" }); }
    }
    return;
  }
  const ok = (result) => conn.send(JSON.stringify({ id: call.id, jsonrpc: "2.0", result }));
  switch (call.method) {
    case "irn_subscribe": {
      const topic = String(call.params?.topic ?? "");
      ok(WC_SUBSCRIPTION);
      if (/^[0-9a-f]{64}$/u.test(topic)) {
        conn.subs.add(topic);
        for (const item of state.wc.mailbox) if (item.topic === topic) wcDeliver(conn, item);
      }
      return;
    }
    case "irn_unsubscribe": conn.subs.delete(String(call.params?.topic ?? "")); ok(true); return;
    case "irn_publish": ok(true); wcPublished(state, call.params); return;
    case "irn_batchSubscribe": ok(true); return;
    default: conn.send(JSON.stringify({ id: call.id, jsonrpc: "2.0", error: { code: -32601, message: "Method not found" } }));
  }
}

function relayUpgrade(state, options, names, request, socket, head) {
  const host = String(request.headers.host ?? "").toLowerCase().replace(/:\d+$/u, "");
  const target = String(request.url ?? "");
  const refuse = (status) => {
    socket.end(`HTTP/1.1 ${status}\r\nconnection: close\r\ncontent-length: 0\r\n\r\n`);
    setTimeout(() => socket.destroy(), 1_000).unref();
  };
  if (!names.has(host) || !target.startsWith("/") || target.startsWith("//")) { refuse("421 Misdirected Request"); return; }
  const url = new URL(target, `https://${host}`);
  const parts = url.pathname.split("/").filter((part) => part !== "");
  const kind = RELAY_HOSTS.includes(host) && url.pathname === "/" ? "relay"
    : host === MOCK_HOST && parts.length === 2 && parts[0] === "ws" && RELAY_KINDS.includes(parts[1]) ? parts[1] : null;
  const key = String(request.headers["sec-websocket-key"] ?? "");
  const tokens = String(request.headers.connection ?? "").toLowerCase().split(",").map((token) => token.trim());
  const valid = request.method === "GET" && String(request.headers.upgrade ?? "").toLowerCase() === "websocket" && tokens.includes("upgrade")
    && request.headers["sec-websocket-version"] === "13" && Buffer.from(key, "base64").length === 16 && Buffer.from(key, "base64").toString("base64") === key;
  const entry = { n: state.requests.length + 1, host, http: request.method, path: url.pathname, upgrade: kind ?? "none", headers: Object.keys(request.headers).sort() };
  state.requests.push(entry);
  options.record?.(entry);
  const note = (event, bytes = 0) => { const line = { n: entry.n, kind: kind ?? "none", event, bytes }; state.relay.push(line); options.record?.({ relay: line }); };
  if (kind === null || !valid) { note("refused"); refuse("400 Bad Request"); return; }
  if (kind === "relay" && url.searchParams.get("projectId") === REFUSED_PROJECT) { note("unauthorized"); refuse("401 Unauthorized"); return; }
  const accept = kind === "badaccept" ? relayAccept(`${key}x`) : relayAccept(key);
  const extension = kind === "extension" ? "sec-websocket-extensions: permessage-deflate\r\n" : "";
  socket.setNoDelay(true);
  socket.write(`HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: ${accept}\r\n${extension}\r\n`);
  note("open");
  socket.on("error", () => socket.destroy());
  socket.on("close", () => note("gone"));
  if (kind === "badaccept" || kind === "extension") return;   // the client must refuse and close
  const send = (frame) => { if (!socket.destroyed) socket.write(frame); };
  const close = (code) => { const body = Buffer.alloc(2); body.writeUInt16BE(code); send(relayFrame(0x8, body)); socket.end(); };
  if (kind === "fragments") {
    send(relayFrame(0x1, Buffer.from("frag"), { fin: false }));
    send(relayFrame(0x9, Buffer.from("between")));
    send(relayFrame(0x0, Buffer.from("men"), { fin: false }));
    send(relayFrame(0x0, Buffer.from("ted"), { fin: true }));
  } else if (kind === "oversize") {
    send(relayFrame(0x1, Buffer.alloc(1_024, 0x61), { length: RELAY_MESSAGE_MAX + 1 }));
  } else if (kind === "masked") {
    send(relayFrame(0x1, Buffer.from("masked"), { mask: [1, 2, 3, 4] }));
  }
  if (kind === "dead") { socket.on("data", () => {}); return; }   // no pong, no answer, no close
  // 2026-12-11 A7-2: a relay connection's subscriptions, for the mailbox (`relayCall`).
  const conn = { subs: new Set(), send: (text) => send(relayFrame(0x1, Buffer.from(text, "utf8"))) };
  if (kind === "relay") {
    state.wc.conns.add(conn);
    socket.on("close", () => state.wc.conns.delete(conn));
  }
  const read = relayReader(true);
  let message = [];
  let messageBytes = 0;
  const take = (chunk) => {
    let frames;
    try { frames = read(chunk); } catch (error) { note("refused_frame"); close(error.code); return; }
    for (const frame of frames) {
      if (frame.opcode === 0x8) { note("close"); send(relayFrame(0x8, frame.payload.subarray(0, 2))); socket.end(); return; }
      if (frame.opcode === 0x9) { send(relayFrame(0xa, frame.payload)); continue; }
      if (frame.opcode === 0xa) continue;
      message.push(frame.payload);
      messageBytes += frame.payload.length;
      if (messageBytes > RELAY_MESSAGE_MAX) { note("refused_frame"); close(1009); return; }
      if (!frame.fin) continue;
      const text = Buffer.concat(message).toString("utf8");
      message = [];
      messageBytes = 0;
      note("text", Buffer.byteLength(text));
      if (kind === "relay") relayCall(state, conn, text);
      else send(relayFrame(0x1, Buffer.from(text, "utf8")));
    }
  };
  if (head.length > 0) take(head);
  socket.on("data", take);
}

/** Starts the TLS server on 127.0.0.1 (the only address); `tls.leaf`/`tls.untrusted` are `{ pfx, passphrase }` or `{ key, cert }`. */
export function startMock({ tls, port = 0, ...options }) {
  const mock = createMock(options);
  const other = createSecureContext(tls.untrusted ?? tls.leaf);
  const server = createServer({
    ...tls.leaf, minVersion: "TLSv1.2", ALPNProtocols: ["http/1.1"],
    SNICallback: (name, done) => done(null, name === UNTRUSTED_HOST ? other : undefined),
  }, mock.listener);
  server.on("connect", (_request, socket) => socket.destroy());   // CONNECT (a proxy request) is closed
  // 2026-12-11 A7-1: an upgrade goes to the relay (`relayUpgrade`); before, every protocol upgrade was closed.
  server.on("upgrade", mock.upgrade);
  server.on("clientError", (_error, socket) => socket.destroy());
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen({ host: BIND, port, exclusive: true }, () => resolve({ server, port: server.address().port, ...mock }));
  });
}

function outsideRepo(target, what) {
  const root = realpathSync(fileURLToPath(new URL("../", import.meta.url)));
  let real = path.resolve(target);
  try { real = realpathSync(real); } catch { real = path.join(realpathSync(path.dirname(real)), path.basename(real)); }
  const relative = path.relative(root, real);
  if (relative === "" || (relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative))) {
    throw new Error(`${what} must be outside the repository`);
  }
  return real;
}
export function parseArguments(argv) {
  const out = { port: DEFAULT_PORT };
  for (let index = 0; index < argv.length; index += 2) {
    const [name, value] = [argv[index], argv[index + 1]];
    if (value === undefined) throw new Error(`no value for ${name}`);
    if (name === "--list" && ["hosts", "san", "untrusted-san"].includes(value)) out.list = value;
    else if (name === "--tls") out.tls = value;
    else if (name === "--record") out.record = value;
    else if (name === "--port" && /^[1-9]\d{3,4}$/u.test(value) && Number(value) <= 65_535) out.port = Number(value);
    else throw new Error(`unknown argument ${name}`);
  }
  return out;
}
export function listText(kind) {
  if (kind === "hosts") return ["127.0.0.1 localhost", "::1 ip6-localhost", ...ALL_HOSTS.map((name) => `${GUEST} ${name}`)].join("\n");
  const names = kind === "san" ? LEAF_HOSTS : [UNTRUSTED_HOST];
  return [...names.map((name) => `dns:${name}`), ...(kind === "san" ? [`ip:${GUEST}`] : [])].join(",");
}
async function main() {
  const options = parseArguments(process.argv.slice(2));
  if (options.list) { process.stdout.write(`${listText(options.list)}\n`); return; }
  if (!options.tls) throw new Error("--tls <folder> is required");
  const folder = outsideRepo(options.tls, "--tls");
  const record = options.record ? outsideRepo(options.record, "--record") : null;
  const passphrase = readFileSync(path.join(folder, "pass.txt"), "utf8").trim();
  const store = (name) => ({ pfx: readFileSync(path.join(folder, name)), passphrase });
  const { port } = await startMock({
    tls: { leaf: store("leaf.p12"), untrusted: store("untrusted.p12") }, port: options.port,
    record: record === null ? undefined : (line) => appendFileSync(record, `${JSON.stringify(line)}\n`),
  });
  process.stdout.write(`mock-chain: ${BIND}:${port}\n`);
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error) => { process.stderr.write(`mock-chain: ${error.message}\n`); process.exitCode = 1; });
}
