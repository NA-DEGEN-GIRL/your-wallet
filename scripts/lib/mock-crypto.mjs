// scripts/lib/mock-crypto.mjs — 로컬 모의 체인 서버(scripts/mock-chain.mjs, spec/09 §2.6)의 해시·코덱. 시험 전용이다: 상수 시간이
// 아니고 비밀 값을 받지 않는다(서명도 키도 없다 — 앱이 보낸 공개 시험 거래를 읽어 노드가 돌려줄 txid와 보낸 주소를 계산할 뿐).
// Node 내장 모듈에 없는 것만 있다: Keccak-256(test-dapp의 것), 개인화 BLAKE2b, secp256k1 공개키 복구, base58·bech32 읽기, RLP.
import { createCipheriv, createDecipheriv, createHash, createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync, randomBytes } from "node:crypto";
import { keccak256 } from "../../extension/test-dapp/keccak.js";

export { keccak256 };
export const sha256 = (bytes) => createHash("sha256").update(bytes).digest();
export const sha256d = (bytes) => sha256(sha256(bytes));
// 2026-12-11 A7-1: the relay's upgrade answer (RFC 6455 §1.3, base64(SHA-1(key ‖ GUID))).
export const sha1 = (bytes) => createHash("sha1").update(bytes).digest();
export const hex = (bytes) => Buffer.from(bytes).toString("hex");

// --- BLAKE2b (RFC 7693) with a 16-byte personalisation (ZIP 244) --------------------------------------------------
const M64 = (1n << 64n) - 1n;
const IV = [0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n];
const SIGMA = ["0123456789abcdef", "ea489fd61c02b753", "b8c052fdae367194", "7931dcbe265a40f8", "905724afe1bc683d",
  "2c6a0b834d75fe19", "c51fed4a0763928b", "db7ec13950f4862a", "6fe9b308c2d714a5", "a2847615fb9e3cd0"]
  .map((row) => [...row].map((digit) => Number.parseInt(digit, 16)));
const rotr = (value, by) => ((value >> BigInt(by)) | (value << BigInt(64 - by))) & M64;

export function blake2b(input, size = 32, persona = "") {
  const bytes = Buffer.from(input);
  const tag = Buffer.alloc(16);
  (typeof persona === "string" ? Buffer.from(persona, "latin1") : Buffer.from(persona)).copy(tag);
  const h = [...IV];
  h[0] ^= 0x01010000n ^ BigInt(size);
  h[6] ^= tag.readBigUInt64LE(0);
  h[7] ^= tag.readBigUInt64LE(8);
  const blocks = Math.max(1, Math.ceil(bytes.length / 128));
  for (let index = 0; index < blocks; index += 1) {
    const block = Buffer.alloc(128);
    bytes.copy(block, 0, index * 128, Math.min(bytes.length, (index + 1) * 128));
    const m = Array.from({ length: 16 }, (_, word) => block.readBigUInt64LE(word * 8));
    const last = index === blocks - 1;
    const v = [...h, ...IV];
    v[12] ^= BigInt(last ? bytes.length : (index + 1) * 128);
    if (last) v[14] ^= M64;
    const mix = (a, b, c, d, x, y) => {
      v[a] = (v[a] + v[b] + x) & M64; v[d] = rotr(v[d] ^ v[a], 32);
      v[c] = (v[c] + v[d]) & M64; v[b] = rotr(v[b] ^ v[c], 24);
      v[a] = (v[a] + v[b] + y) & M64; v[d] = rotr(v[d] ^ v[a], 16);
      v[c] = (v[c] + v[d]) & M64; v[b] = rotr(v[b] ^ v[c], 63);
    };
    for (let round = 0; round < 12; round += 1) {
      const s = SIGMA[round % 10];
      mix(0, 4, 8, 12, m[s[0]], m[s[1]]); mix(1, 5, 9, 13, m[s[2]], m[s[3]]);
      mix(2, 6, 10, 14, m[s[4]], m[s[5]]); mix(3, 7, 11, 15, m[s[6]], m[s[7]]);
      mix(0, 5, 10, 15, m[s[8]], m[s[9]]); mix(1, 6, 11, 12, m[s[10]], m[s[11]]);
      mix(2, 7, 8, 13, m[s[12]], m[s[13]]); mix(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (let word = 0; word < 8; word += 1) h[word] ^= v[word] ^ v[word + 8];
  }
  const out = Buffer.alloc(64);
  h.forEach((word, at) => out.writeBigUInt64LE(word, at * 8));
  return out.subarray(0, size);
}

// --- secp256k1 public key recovery (the sender of a raw EVM transaction) ------------------------------------------
const P = 2n ** 256n - 2n ** 32n - 977n;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const G = [0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n];
const mod = (value, by) => ((value % by) + by) % by;
function inverse(value, by) {
  let [r0, r1, t0, t1] = [by, mod(value, by), 0n, 1n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [t0, t1] = [t1, t0 - q * t1];
  }
  if (r0 !== 1n) throw new Error("no inverse");
  return mod(t0, by);
}
function power(base, exponent) {
  let out = 1n;
  for (let b = mod(base, P), e = exponent; e > 0n; e >>= 1n, b = (b * b) % P) if (e & 1n) out = (out * b) % P;
  return out;
}
function add(a, b) {
  if (a === null) return b;
  if (b === null) return a;
  if (a[0] === b[0] && mod(a[1] + b[1], P) === 0n) return null;
  const slope = a[0] === b[0]
    ? mod(3n * a[0] * a[0] * inverse(2n * a[1], P), P)
    : mod((b[1] - a[1]) * inverse(b[0] - a[0], P), P);
  const x = mod(slope * slope - a[0] - b[0], P);
  return [x, mod(slope * (a[0] - x) - a[1], P)];
}
function multiply(point, by) {
  let out = null;
  for (let p = point, k = mod(by, N); k > 0n; k >>= 1n, p = add(p, p)) if (k & 1n) out = add(out, p);
  return out;
}
/** The EVM address (0x…, lowercase) that signed `digest`; throws on an invalid signature. */
export function recoverAddress(digest, parity, r, s) {
  if (r <= 0n || r >= N || s <= 0n || s >= N || (parity !== 0 && parity !== 1)) throw new Error("bad signature");
  const square = mod(r * r * r + 7n, P);
  let y = power(square, (P + 1n) / 4n);
  if ((y * y) % P !== square) throw new Error("bad signature");
  if (Number(y & 1n) !== parity) y = P - y;
  const z = BigInt(`0x${hex(digest)}`);
  const back = inverse(r, N);
  const key = add(multiply([r, y], s * back), multiply(G, -z * back));
  if (key === null) throw new Error("bad signature");
  const raw = Buffer.from(key.map((part) => part.toString(16).padStart(64, "0")).join(""), "hex");
  return `0x${hex(keccak256(raw).subarray(12))}`;
}

// --- RLP, base58, bech32 ------------------------------------------------------------------------------------------
export function rlpDecode(bytes) {
  const read = (at) => {
    const head = bytes[at];
    if (head === undefined) throw new Error("short rlp");
    if (head < 0x80) return [bytes.subarray(at, at + 1), at + 1];
    const list = head >= 0xc0;
    const tag = head - (list ? 0xc0 : 0x80);
    let length = tag;
    let start = at + 1;
    if (tag > 55) {
      start += tag - 55;
      if (start > bytes.length) throw new Error("short rlp");
      length = Number(`0x${hex(bytes.subarray(at + 1, start))}`);
    }
    const end = start + length;
    if (!Number.isSafeInteger(end) || end > bytes.length) throw new Error("short rlp");
    if (!list) return [bytes.subarray(start, end), end];
    const items = [];
    for (let next = start; next < end;) {
      const [item, after] = read(next);
      if (after > end) throw new Error("short rlp");
      items.push(item);
      next = after;
    }
    return [items, end];
  };
  const [value, end] = read(0);
  if (end !== bytes.length) throw new Error("trailing rlp");
  return value;
}
function rlpHead(length, base) {
  if (length < 56) return Buffer.from([base + length]);
  const text = length.toString(16);
  const size = Buffer.from(text.length % 2 === 0 ? text : `0${text}`, "hex");
  return Buffer.concat([Buffer.from([base + 55 + size.length]), size]);
}
export function rlpEncode(value) {
  if (Array.isArray(value)) {
    const body = Buffer.concat(value.map(rlpEncode));
    return Buffer.concat([rlpHead(body.length, 0xc0), body]);
  }
  return value.length === 1 && value[0] < 0x80 ? Buffer.from(value) : Buffer.concat([rlpHead(value.length, 0x80), value]);
}
const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
export function base58Encode(bytes) {
  let value = bytes.length === 0 ? 0n : BigInt(`0x${hex(bytes)}`);
  let out = "";
  for (; value > 0n; value /= 58n) out = BASE58[Number(value % 58n)] + out;
  for (const byte of bytes) {
    if (byte !== 0) break;
    out = `1${out}`;
  }
  return out;
}
export function base58Decode(text) {
  let value = 0n;
  for (const symbol of text) {
    const digit = BASE58.indexOf(symbol);
    if (digit < 0) throw new Error("bad base58");
    value = value * 58n + BigInt(digit);
  }
  const body = value === 0n ? "" : value.toString(16);
  const zeros = text.length - text.replace(/^1+/u, "").length;
  return Buffer.concat([Buffer.alloc(zeros), Buffer.from(body.length % 2 === 0 ? body : `0${body}`, "hex")]);
}
export function base58CheckDecode(text) {
  const raw = base58Decode(text);
  if (raw.length < 5 || !sha256d(raw.subarray(0, -4)).subarray(0, 4).equals(raw.subarray(-4))) throw new Error("bad base58check");
  return raw.subarray(0, -4);
}
const BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
/** The scriptPubKey of a SegWit address (BIP173/BIP350; the checksum is checked). */
export function segwitScript(address) {
  const text = address.toLowerCase();
  const at = text.lastIndexOf("1");
  const data = [...text.slice(at + 1)].map((symbol) => BECH32.indexOf(symbol));
  if (at < 1 || data.length < 8 || data.includes(-1)) throw new Error("bad bech32");
  const prefix = [...text.slice(0, at)].map((symbol) => symbol.charCodeAt(0));
  let checksum = 1;
  for (const value of [...prefix.map((code) => code >> 5), 0, ...prefix.map((code) => code & 31), ...data]) {
    const top = checksum >>> 25;
    checksum = ((checksum & 0x1ffffff) << 5) ^ value;
    [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3].forEach((part, bit) => {
      if ((top >>> bit) & 1) checksum ^= part;
    });
  }
  const version = data[0];
  if ((checksum >>> 0) !== (version === 0 ? 1 : 0x2bc830a3)) throw new Error("bad bech32");
  const program = [];
  let buffer = 0;
  let bits = 0;
  for (const value of data.slice(1, -6)) {
    buffer = ((buffer << 5) | value) & 0xfff;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      program.push((buffer >>> bits) & 0xff);
    }
  }
  return Buffer.from([version === 0 ? 0 : 0x50 + version, program.length, ...program]);
}

// --- Solana program-derived addresses (2026-11-29 A3-12: the SPL token accounts of the mock) ------------------------
const ED_P = (1n << 255n) - 19n;
const edPow = (base, exponent) => {
  let result = 1n;
  let value = ((base % ED_P) + ED_P) % ED_P;
  for (let e = exponent; e > 0n; e >>= 1n) {
    if (e & 1n) result = (result * value) % ED_P;
    value = (value * value) % ED_P;
  }
  return result;
};
const ED_D = (((-121665n * edPow(121666n, ED_P - 2n)) % ED_P) + ED_P) % ED_P;
/** `CompressedEdwardsY::decompress().is_some()` (curve25519-dalek, as Solana's `bytes_are_curve_point`): x² = (y²−1)/(d·y²+1) has a root. */
export function onCurve(bytes) {
  const y = BigInt(`0x${hex(Buffer.from(bytes).reverse())}`) & ((1n << 255n) - 1n);
  const yy = (y * y) % ED_P;
  const ratio = (((yy - 1n + ED_P) % ED_P) * edPow((ED_D * yy + 1n) % ED_P, ED_P - 2n)) % ED_P;
  return ratio === 0n || edPow(ratio, (ED_P - 1n) / 2n) === 1n;
}
/** `find_program_address(seeds, program)`: the first bump from 255 down whose hash is off the curve. */
export function findProgramAddress(seeds, program) {
  for (let bump = 255; bump >= 0; bump -= 1) {
    const hash = sha256(Buffer.concat([...seeds.map((seed) => Buffer.from(seed)), Buffer.from([bump]), Buffer.from(program), Buffer.from("ProgramDerivedAddress")]));
    if (!onCurve(hash)) return [hash, bump];
  }
  throw new Error("no program address");
}

// --- WalletConnect's dApp side for the lab's mock relay (2026-12-11 A7-2, spec/13 §3, spec/09 §2.6) -------------------------
// X25519 + HKDF-SHA256 (no salt, empty info) → the session key, its topic SHA-256(key); envelopes of type 0: 0x00 ‖ 12-byte
// nonce ‖ ChaCha20-Poly1305(key, nonce, text), base64. Pure computation, no connection.
const X25519_SPKI = Buffer.from("302a300506032b656e032100", "hex");
/** A fresh 32-byte key (a pairing's symKey, a topic). */
export const randomKey = () => randomBytes(32);
/** A fresh X25519 pair: the private key object and the raw 32-byte public key. */
export function x25519Pair() {
  const { publicKey, privateKey } = generateKeyPairSync("x25519");
  return { privateKey, publicRaw: publicKey.export({ format: "der", type: "spki" }).subarray(X25519_SPKI.length) };
}
/** The session key of a WalletConnect pairing: HKDF-SHA256 of X25519(ours, theirs), 32 bytes. */
export function wcSessionKey(privateKey, peerRaw) {
  const publicKey = createPublicKey({ key: Buffer.concat([X25519_SPKI, Buffer.from(peerRaw)]), format: "der", type: "spki" });
  return Buffer.from(hkdfSync("sha256", diffieHellman({ privateKey, publicKey }), Buffer.alloc(0), Buffer.alloc(0), 32));
}
/** A type-0 envelope of `text` under `key`. */
export function wcSeal(key, text) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
  const sealed = Buffer.concat([cipher.update(text, "utf8"), cipher.final(), cipher.getAuthTag()]);
  return Buffer.concat([Buffer.from([0]), nonce, sealed]).toString("base64");
}
/** The text of a type-0 envelope under `key`, or null (another type, too short, or it does not open). */
export function wcOpen(key, message) {
  const raw = Buffer.from(String(message), "base64");
  if (raw.length < 1 + 12 + 16 || raw[0] !== 0) return null;
  const decipher = createDecipheriv("chacha20-poly1305", key, raw.subarray(1, 13), { authTagLength: 16 });
  decipher.setAuthTag(raw.subarray(raw.length - 16));
  try {
    return Buffer.concat([decipher.update(raw.subarray(13, raw.length - 16)), decipher.final()]).toString("utf8");
  } catch {
    return null;
  }
}
