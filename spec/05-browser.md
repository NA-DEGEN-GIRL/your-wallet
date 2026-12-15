# 브라우저 연동

상위 문서: [spec.md](../spec.md)

관련 문서: [01](01-repo-build.md)(크레이트·yw-json·yw-win·검사), [02](02-core-keys-vault.md)(meta 형식), [03](03-evm.md)(EVM 검증·서명·시뮬레이션·SIWE), [04](04-app-ui.md)(창·설정·파일 위치), [09](09-testing.md)(판정 기준).

이 문서는 D3, D14(dApp 쪽 체인 규칙), D15–D16(dApp 응답 부분), D22–D24, D25·D27·D38(Solana dApp 연결·메시지·거래 서명의 와이어와 페이지 API), D30(잠김 동작)을 구현 수준으로 정한다. 확장 코드는 `extension/`을 제자리에서 고친다(v3 시작 때 main과 `archive/spec-v2.4`의 `extension/`은 같았고, 지금은 많이 바뀌었다). 이식 출처는 `archive/spec-v2.4:<path>:<lines>`로 적는다.

---

## 1. 개요와 신뢰 경계
```
page ──window.ethereum / EIP-6963──▶ provider-main.js (MAIN world)
     ──window.postMessage(channel)──▶ content.js (ISOLATED)
     ──runtime port "your-wallet-content-v1"──▶ background.js (MV3 service worker)
     ──connectNative("com.your_wallet.native")──▶ yw-host.exe   (stdio, 4B LE 길이 + JSON)
     ──\\.\pipe\YourWallet.v3.<SID>──▶ yw-app.exe                (같은 프레이밍)
```

| 구성 | 신뢰 | 하는 일 | 하지 않는 일 |
|---|---|---|---|
| 페이지·dApp | 적대적 | 요청 | — |
| `provider-main.js` | 페이지와 같은 world. 신뢰하지 않음 | EIP-1193/6963 API, 요청 id·타이머 | 정책·메서드 판단 |
| `content.js` | 확장(ISOLATED) | 메서드 허용 목록·크기 검사, 재연결 | 권한 판단 |
| `background.js` | 확장 | `port.sender`에서 origin 도출, 한도·기한·취소, native 연결 | 계정·권한 저장 |
| `yw-host.exe` | 비밀 없는 중계 | 길이 검사, pipe 중계, yw-app 실행(`browserAutoLaunch`, §7.4) | 메시지 해석(예외: §7.6) |
| `yw-app.exe` | 정본 | 봉투·파라미터·권한 검증, 승인 창, RPC, 서명 | — |

규칙:

- 확장과 yw-host는 **신뢰하지 않는 중계**다. yw-app은 확장이 계산한 `route`, origin 형식, 파라미터를 반드시 다시 검증한다. 확장 쪽 검사는 조기 거부와 자원 보호용이다.
- origin은 background가 Chrome의 `port.sender`에서 도출한 값만 쓴다. 페이지가 보낸 값은 쓰지 않는다. 같은 사용자 권한의 프로세스가 stdin·pipe를 위조하는 경우는 spec.md §2.2 비목표다.
- 연결·서명 승인은 yw-app 네이티브 창에서만 한다. 승인 창 내용은 yw-app이 payload에서 직접 만든다([03](03-evm.md), [04](04-app-ui.md)).
- 페이지 브리지(window.postMessage, 채널 nonce)는 같은 페이지의 다른 스크립트가 읽고 위조할 수 있다. 보안 경계로 보지 않는다.
- 로그(D28): 메서드 이름, route, 오류 코드, 소요 시간, 연결 번호만 기록한다. origin, 파라미터, 결과, 주소는 기록하지 않는다.

---

## 2. 확장 변경
### 2.1 파일별 변경 요약
| 파일 | 변경 |
|---|---|
| `manifest.json` | §2.2 내용으로 교체(이름, 버전 0.3.0, `key`, localhost 매치, 호환 모드 팝업 `action`) |
| `popup/popup.html`, `popup/popup.css`, `src/popup.js`, `src/popup-core.js` | 신규. 호환 모드 액션 팝업(§2.12) |
| `icons/icon-16.png`, `icon-32.png`, `icon-48.png`, `icon-128.png` | 신규. 앱 아이콘([04] §1.7)과 같은 도안, `scripts/make-icons.mjs`가 만든다(§2.2). 손으로 고치지 않는다 |
| `extension-id.txt` | 신규. 32자 a–p ID + LF. `scripts/extension-key.mjs generate`가 만든다(§2.3) |
| `package.json` | `version` → `0.3.0`. 스크립트는 `"test": "node --test tests/*.test.mjs"` 유지 |
| `src/shared.js` | 메서드 표 단일 정본(§3.1), `REQUEST_LIMITS`/`RESPONSE_LIMITS`·`checkJson`(§2.9), `isSupportedPageUrl`, 새 메시지 파서(§2.6), 호환 모드 값(`COMPAT_MODES`, `normalizeCompatMode`, §2.12). 수명 상한 제거 |
| `src/provider-main.js` | 메서드 목록 삭제, EventEmitter API, `window.ethereum` 정책, rdns, 브리지 재사용, 시간 초과 시 cancel, 레거시 API `send`·`sendAsync`(§2.5), 호환 모드(§2.12) |
| `src/content-core.js`, `src/content.js` | IDLE/CONNECTING/ACTIVE/DEAD 상태 기계로 재작성, 지연 연결·재연결, cancel 전달(§2.7), 시작 시 호환 모드 읽기(§2.12) |
| `src/background-core.js` | 수명 상한 제거, 토큰 버킷, 기한 타이머, cancel, native 재연결 backoff, native 끊김 시 문서 유지(§2.8), `context.compatMode`·팝업 상태(§2.12) |
| `src/background.js` | `fatal` 메시지 삭제. 외부 연결 리스너 등록 금지(§2.8). 팝업 포트 응답(§2.12) |
| `native-host/*.golden.json` | §10.3 목록으로 갱신·추가 |
| `native-host/validate-manifest.mjs` | 이름 변경 `validateNativeManifest`, CLI 추가, cmd 메타문자 거부(§9.3) |
| `native-host/README.md` | §9 절차 요약으로 교체 |
| `native-host/com.your_wallet.native.json.template` | `description`만 `"Your Wallet native messaging host"`로 변경. 테스트 픽스처로만 유지 |
| `tests/*` | §10.1 |

### 2.2 manifest.json (최종)
`key` 값만 생성 결과로 채운다. 그 밖의 내용은 아래와 같아야 한다(값 비교, 키 순서 무관, 테스트 M1). `action`은 호환 모드 팝업(§2.12)이다. `icons`(확장 관리 페이지·권한 창)와 `action.default_icon`(툴바)은 같은 네 파일이며, 앱 아이콘([04] §1.7)과 같은 도안의 8비트 RGBA PNG(보조 청크 없음)를 `scripts/make-icons.mjs`가 만들고 check.ps1 icons 단계가 커밋본과 같은지 확인한다. 아이콘을 더해도 `key`(확장 ID `nnpjlobjgbanccjddghlpaafpohfkeph`)는 바뀌지 않는다.

```json
{
  "manifest_version": 3,
  "name": "Your Wallet",
  "version": "0.3.0",
  "description": "Connects web pages to the local Your Wallet app.",
  "icons": { "16": "icons/icon-16.png", "32": "icons/icon-32.png", "48": "icons/icon-48.png", "128": "icons/icon-128.png" },
  "minimum_chrome_version": "120",
  "incognito": "not_allowed",
  "key": "<base64 DER SubjectPublicKeyInfo, RSA-2048, 392 chars>",
  "permissions": ["nativeMessaging", "storage"],
  "background": { "service_worker": "src/background.js", "type": "module" },
  "action": {
    "default_title": "Your Wallet",
    "default_popup": "popup/popup.html",
    "default_icon": { "16": "icons/icon-16.png", "32": "icons/icon-32.png", "48": "icons/icon-48.png", "128": "icons/icon-128.png" }
  },
  "content_scripts": [
    {
      "matches": ["https://*/*", "http://localhost/*", "http://127.0.0.1/*"],
      "js": ["src/provider-main.js"],
      "run_at": "document_start",
      "all_frames": false,
      "world": "MAIN"
    },
    {
      "matches": ["https://*/*", "http://localhost/*", "http://127.0.0.1/*"],
      "js": ["src/shared.js", "src/content-core.js", "src/content.js"],
      "run_at": "document_start",
      "all_frames": false,
      "world": "ISOLATED"
    }
  ]
}
```

- `host_permissions`, `optional_host_permissions`, `optional_permissions`, `externally_connectable`, `web_accessible_resources`, `content_security_policy`는 두지 않는다. 호환 모드(§2.12)도 `scripting`·호스트 권한 없이 동작한다.
- localhost 매치는 항상 주입한다. 허용 여부는 yw-app 설정 토글이 정한다(§4.6). 포트 없는 패턴이 모든 포트에 매치되는지는 §11-1에서 확인한다.
- `storage`(`chrome.storage.local`)는 네 키에만 쓴다: `profileInstallIdV1`(64 hex, background, `archive/spec-v2.4:extension/src/background.js:72-84` 유지), `compatMode`(`"off"`·`"metamask"`·`"rabby"`, §2.12), `solCompatMode`(`"off"`·`"phantom"`)·`btcCompatMode`(`"off"`·`"unisat"`·`"xverse"`, §2.13). 모드 키는 팝업이 쓰고 content script가 읽는다.

### 2.3 manifest 키와 확장 ID
절차(M5 첫 작업, 1회):

1. `manifest.json`을 §2.2 내용(`"key"` 줄 제외)으로 바꾼 뒤 `node scripts/extension-key.mjs generate` 실행. RSA-2048 키쌍을 만들고 공개키 DER(SPKI)의 base64를 `manifest.json`의 `"incognito"` 다음 위치에 `"key"`로 넣고, ID를 `extension/extension-id.txt`에 쓴다. 개인키는 저장하지 않는다(CRX를 만들지 않으므로 쓸 곳이 없다).
2. 두 파일을 커밋한다. 이후 `generate`는 `key`가 이미 있으면 실패한다(`--force`로만 교체).
3. `chrome://extensions`에 표시된 ID가 `extension-id.txt`와 같은지 확인한다.

ID 규칙(Chrome): `id = map(hex(SHA-256(DER))[0..32])`, `map`은 16진 숫자 `0–9a–f`를 `a–p`로 바꾼다.

```js
// scripts/extension-key.mjs — Node 22+, 의존성 0
import { createHash, generateKeyPairSync } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const MANIFEST = new URL("../extension/manifest.json", import.meta.url);
const ID_FILE = new URL("../extension/extension-id.txt", import.meta.url);

export function extensionIdFromKey(base64Key) {
  const der = Buffer.from(base64Key, "base64");
  if (der.length < 64 || der.toString("base64") !== base64Key) throw new Error("invalid key");
  const hex = createHash("sha256").update(der).digest("hex").slice(0, 32);
  return Array.from(hex, (c) => String.fromCharCode(0x61 + Number.parseInt(c, 16))).join("");
}

function main(command, flag) {
  const manifest = JSON.parse(readFileSync(MANIFEST, "utf8"));
  if (command === "generate") {
    if (Object.hasOwn(manifest, "key") && flag !== "--force") throw new Error("manifest already has key");
    const { publicKey } = generateKeyPairSync("rsa", {
      modulusLength: 2048, publicKeyEncoding: { type: "spki", format: "der" } });
    const key = publicKey.toString("base64");
    const out = {};
    for (const [k, v] of Object.entries(manifest)) {
      if (k === "key") continue;
      out[k] = v;
      if (k === "incognito") out.key = key;
    }
    writeFileSync(MANIFEST, `${JSON.stringify(out, null, 2)}\n`);
    writeFileSync(ID_FILE, `${extensionIdFromKey(key)}\n`);
  } else if (command === "id") {
    process.stdout.write(`${extensionIdFromKey(manifest.key)}\n`);
  } else if (command === "check") {
    const expected = readFileSync(ID_FILE, "utf8").trim();
    if (!/^[a-p]{32}$/u.test(expected) || extensionIdFromKey(manifest.key) !== expected) throw new Error("id mismatch");
  } else throw new Error("usage: extension-key.mjs generate [--force] | id | check");
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try { main(process.argv[2], process.argv[3]); } catch (e) { console.error(String(e.message)); process.exit(1); }
}
```

Rust 쪽 고정값: yw-host와 yw-app은 같은 파일을 컴파일 시점에 포함한다.

```rust
// crates/yw-host/src/lib.rs (테스트가 쓰므로 lib에 둔다; 앱 쪽 고정값은 yw-engine의 crates/yw-engine/src/browser/mod.rs에
// 컴파일되고 yw-app은 그것을 다시 내보낸다, 상대 경로만 다름 — 2026-11-17 S2 E3 전에는 yw-app의
// crates/yw-app/src/browser/mod.rs에 있었다, 깊이가 같아 경로 문자열은 그대로)
const EXTENSION_ID_FILE: &str = include_str!("../../../extension/extension-id.txt");
fn pinned_extension_id() -> Option<&'static str> {
    let id = EXTENSION_ID_FILE.trim_end();
    (id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))).then_some(id)
}
// pinned origin = format!("chrome-extension://{id}/")
```

### 2.4 지원 페이지 규칙
같은 규칙을 네 곳에서 적용한다: `provider-main.js`(자체 사본), `shared.js isSupportedPageUrl`, background `deriveSenderContext`, yw-core `policy::BrowserOrigin::parse`(§4.7). JS 세 곳은 URL 파서가 정규화한 origin에 §4.7 문법을 그대로 건다 — https host는 `[a-z0-9_-]{1,63}` 라벨만(끝 점·빈 라벨·그 밖 문자 거부), host ≤ 253, origin ≤ 256바이트, 포트 0 거부(보안 검토 L6: 이전에는 JS가 받아들이고 앱이 매 요청 -32600으로 끊던 `https://example.com.`·`:0`·긴 host가 있었다). 공유 벡터 `extension/native-host/v1-origins.golden.json`(페이지 URL·직렬화 origin·수용 여부)을 네 곳의 테스트(S3·B7·P1·yw-core `r_origin_rule_matches_the_shared_golden`)가 함께 쓴다.

| 조건 | 결과 |
|---|---|
| 최상위 프레임이 아님(`window.top !== window`, `sender.frameId !== 0`) | 주입·연결 안 함 |
| `https:`이고 origin이 §4.7을 만족 | 지원 |
| `http:`이고 `hostname`이 정확히 `localhost` 또는 `127.0.0.1`(포트 무관) | 확장은 지원. yw-app은 토글이 꺼져 있으면 4100(§4.6) |
| 그 밖(`http:` 다른 호스트, `file:`, `data:`, IPv6 리터럴, §4.7 밖 https host·포트 0 등) | 주입·연결 안 함 |
| URL에 userinfo, `origin === "null"`, `sender.origin`이 없거나 URL origin과 불일치(Chrome 80부터 항상 있고 manifest 최소 버전은 120이므로 없으면 거부, 보안 검토 S7), incognito, `documentLifecycle !== "active"` | background가 연결 거부(`archive/spec-v2.4:extension/src/background-core.js:526-568` 규칙 유지, 프로토콜 조건만 위 표로 교체) |

### 2.5 provider-main.js
상수: `REQUEST_TIMEOUT_MS = 605_000`(background 최장 기한 600 s + 5 s. provider에는 메서드 표가 없으므로 최댓값 하나만 쓴다, §6.4), `MAX_PENDING = 64`, `BRIDGE_WAIT_MS = 10_000`, `MAX_MESSAGE_BYTES = 1_048_576`. 삭제: `allowedMethods`, `MAX_REQUESTS`, `MAX_LISTENERS_PER_EVENT`, `window.yourWallet`, `yourWallet#initialized`.

**전역 등록**

- EIP-6963: 모드가 정해지는 순간(§2.12: 첫 유효 `bridge-init`, 또는 로드 후 `MODE_WAIT_MS = 10_000` 동안 없으면 `off`) 한 번, 그 뒤 `eip6963:requestProvider` 이벤트마다 항상 `eip6963:announceProvider`를 보낸다. 모드가 정해지기 전에 받은 `requestProvider`는 그 첫 알림으로 답한다(보통 document_start 뒤 수 ms). `info = Object.freeze({ uuid: <페이지마다 UUIDv4>, name: "Your Wallet (EVM)", icon: <앱 아이콘 96×96 PNG data URI, `scripts/make-icons.mjs`가 이 줄을 쓴다>, rdns: "io.github.na-degen-girl.yourwallet" })`(2026-11-11 전 name은 `"Your Wallet"`)(기본 모드, 호환 모드의 이름·rdns는 §2.12). 재귀 방지(`archive/spec-v2.4:extension/src/provider-main.js:111-126`) 유지.
- `window.ethereum`(로드 시, 모드와 무관): `!("ethereum" in window)`일 때만 `Object.defineProperty(window, "ethereum", { value: provider, configurable: true, enumerable: true, writable: true })` 후 `window.dispatchEvent(new Event("ethereum#initialized"))`. 이미 있으면 건드리지 않는다. 예외는 삼킨다. 기본 모드는 이것으로 끝이고, 호환 모드는 모드가 정해질 때 §2.12 규칙으로 차지한다.

**provider 객체**: 확장 가능한(extensible) 일반 객체. 아래 멤버는 `writable:false, configurable:false`로 정의한다. 객체를 freeze하지 않는다(레거시 dApp의 속성 대입이 strict mode에서 실패하지 않도록).

| 멤버 | 동작 |
|---|---|
| `isYourWallet` | `true` |
| `isMetaMask` (getter) | 현재 모드가 `metamask`·`rabby`면 `true`, 아니면(`off`, 모드 확정 전) `false` |
| `isRabby` (getter) | 현재 모드가 `rabby`면 `true`, 아니면 `false` |
| `_metamask` (getter) | 호환 모드에서 `Object.freeze({ isUnlocked })`, 기본 모드에서 `undefined`(§2.12). `requestBatch` 없음 |
| `chainId` (getter) | 마지막으로 알게 된 chainId 문자열 또는 `null` |
| `selectedAddress` (getter) | 마지막 계정 목록의 첫 항목 또는 `null` |
| `isConnected()` | 채널 확보 && DEAD 아님 |
| `request(args)` | 아래 |
| `enable()` | `request({ method: "eth_requestAccounts" })`(레거시 API, 아래) |
| `send(…)` / `sendAsync(payload, cb)` | 레거시 API(아래) |
| `on(e, fn)` / `addListener(e, fn)` | 등록, `provider` 반환. `fn`이 함수가 아니면 `TypeError`. 알 수 없는 이벤트 이름은 아무것도 하지 않고 `provider` 반환 |
| `once(e, fn)` | 1회 호출 후 제거. `off(e, fn)`으로 원래 `fn`을 넘겨도 제거된다 |
| `off(e, fn)` / `removeListener(e, fn)` | 제거, `provider` 반환 |
| `removeAllListeners(e?)` | `e` 생략 시 전체 제거 |
| `listenerCount(e)` | 수 반환 |

이벤트(이 다섯 이름만 지원, 리스너 수 상한 없음, 리스너 예외는 삼킴):

| 이벤트 | 발생 조건 | 인자 |
|---|---|---|
| `connect` | 연결 구간에서 chainId를 처음 알게 될 때(eth_chainId 결과 또는 `chainChanged`) 1회 | `{ chainId }` |
| `disconnect` | DEAD(확장 재로드)일 때만. 일시적 연결 끊김에는 보내지 않는다 | `ProviderRpcError(4900, "Wallet extension was reloaded.")` |
| `accountsChanged` | native 이벤트 | `string[]`(소문자 주소) |
| `chainChanged` | native 이벤트 | `"0x…"` |
| `message` | 보내지 않음(`eth_subscribe` 미지원). 등록은 허용 | — |

**request(args)**

1. `args`가 일반 객체가 아니거나 `typeof args.method !== "string"`이거나 `method`가 `^[A-Za-z0-9_]{1,96}$`가 아니면 4200 "Unsupported method.". `args`의 다른 키(`id`, `jsonrpc` 등)는 무시한다.
2. `params` 생략 → `[]`. 배열·일반 객체가 아니면 -32602 "Invalid params.".
3. 메서드 허용 여부는 판단하지 않는다(content가 shared.js 표로 판단).
4. 채널이 없으면 최대 `BRIDGE_WAIT_MS` 기다린다. 그래도 없으면 4900 "Wallet connection closed.". DEAD면 4900 "Wallet extension was reloaded.".
5. pending ≥ 64 → -32005 "Too many pending requests.". `JSON.stringify` 실패 또는 UTF-8 크기 > 1 MiB → -32600 "Request too large.".
6. `id = 16바이트 무작위 hex`로 page request(§2.6) 전송, `REQUEST_TIMEOUT_MS` 타이머 시작. 시간 초과 시 -32603 "Request timed out."으로 거부하고 page `cancel`을 보낸다.
7. 결과 수신 시 `eth_accounts`/`eth_requestAccounts` 결과로 `selectedAddress`, `eth_chainId` 결과로 `chainId`를 갱신한다.

**레거시 API**(`enable`·`send`·`sendAsync`, `request` 이전 MetaMask API만 쓰는 오래된 dApp용): 모든 모드(모드 확정 전 포함)에 같은 멤버로 둔다. 표시 방식(§2.12)과 무관한 EIP-1193 레거시 표면이고, 멤버는 non-configurable이라 모드에 따라 넣고 뺄 수 없다. 각 shim은 위 `request`만 부르므로 메서드 표·권한·크기·pending·rate 한도·오류 코드(§5)가 `request`와 정확히 같다. 새 권한이나 다른 전달 경로는 없다.

| 호출 | 동작 |
|---|---|
| `enable()` | `request({ method: "eth_requestAccounts" })` |
| `send(method: string, params?)` | `request({ method, params })`를 그대로 반환(결과값으로 resolve, `request` 오류로 reject). `params`가 배열·일반 객체가 아니면 -32602 |
| `send(payload, callback)`(`callback`이 함수) | `sendAsync(payload, callback)`, 반환 `undefined` |
| `send(payload)`(그 밖) | 동기 응답 `{ id: payload.id, jsonrpc: "2.0", result }`. I/O 없이 provider가 이미 아는 값만 쓴다: `eth_accounts` → `selectedAddress`가 있으면 `[selectedAddress]`(새 배열), 없으면 `[]`. `eth_coinbase` → `selectedAddress`(없으면 `null`). `net_version` → 캐시된 `chainId`의 10진 문자열(없으면 `null`). 그 밖 메서드(`eth_uninstallFilter` 포함, 필터 미지원)는 `Error`(코드 없음. 호출 방식 오류라 §5 응답이 아니다)를 던지고 아무것도 보내지 않는다 |
| `sendAsync(payload, callback)` | `request({ method: payload.method, params: payload.params })`. 성공 `callback(null, { id, jsonrpc: "2.0", result })`, 실패 `callback(error, { id, jsonrpc: "2.0", error: { code, message, data? } })`. `error`는 `request`가 거부한 `ProviderRpcError`, `data`는 있을 때만, 그 밖 예외는 `{ code: -32603, message: "Internal error." }`. `id`는 그대로(없으면 `undefined`), `payload`의 다른 키(`jsonrpc` 등)는 무시 |
| `sendAsync([payload, …], callback)`(배치) | 원소를 모두 먼저 검사한 뒤 각각 `request`로 보내고, 모두 끝나면 `callback(null, [응답, …])` 1회(payload 순서, 원소 오류는 그 응답의 `error`). 빈 배열 → `callback(null, [])`. 배치 전용 한도는 없다(pending 64 등 `request` 한도가 원소마다 적용) |

- 검사: `callback`이 함수가 아니거나, `payload`(배치 원소 포함)가 배열이 아닌 객체가 아니거나 `typeof payload.method !== "string"`이면 아무것도 보내기 전에 `TypeError`를 동기로 던진다. method 형식·params 형식 오류는 `request` 규칙(4200·-32602)대로 콜백의 오류 응답이 된다.
- 콜백: 항상 호출이 반환된 뒤(비동기) 정확히 1회 부른다. 콜백이 던진 예외는 provider가 잡아 로드 시 잡아 둔 `window.reportError`로 알리고(콘솔에 미처리 오류로 보임) 그 밖에는 무시한다. provider 상태·다른 요청·리스너에 영향이 없다.

**브리지**: 시작 시 page `bridge-request`를 보낸다. 채널은 두 단계로 정해진다.

1. **채널 선점(`bridge-claim`)**: content는 document_start에 저장소를 읽기 **전에** 동기로 `bridge-claim`(채널만, §2.6)을 보낸다. provider는 채널이 없을 때 정확한 키 집합·64 hex인 첫 `bridge-claim`의 값을 채널로 잡는다. 이 단계로는 브리지가 열리지 않는다(`isConnected()` 거짓, 요청은 아래 `bridge-init`을 기다린다).
2. **브리지 열기(`bridge-init`)**: 정확한 키 집합(§2.6, `compatMode` 포함)이고 `compatMode`가 세 값 중 하나일 때만 유효하다. 브리지가 아직 열리지 않았고 채널이 없거나 **잡힌 채널과 같을 때만** 받아들여 브리지를 열고(요청 대기 해제) 모드(아직 정해지지 않았다면)를 정한다. 열린 뒤에는 같은 채널이든 다른 채널이든 다시 받아도 무시한다(채널·모드가 바뀌지 않는다). 다른 채널 값의 `bridge-claim`·`bridge-init`은 언제나 무시한다.

선점 근거(보안 검토 M4): 같은 창의 `postMessage`는 보낸 순서대로 전달되고, ISOLATED content script는 document_start에 **어떤 페이지 스크립트보다 먼저** 실행되므로 content의 `bridge-claim`이 페이지가 보낼 수 있는 어떤 메시지보다 먼저 provider에 도착한다. 그래서 페이지가 위조한 `bridge-init`·`bridge-claim`은 채널이 이미 잡혀 무시되고, 브리지가 열린 뒤에는 채널을 바꾸는 규칙이 없으므로 "요청이 없을 때(pending 0) 새 `bridge-init`으로 갈아타기" 같은 재수용도 두지 않는다 — 그 규칙은 페이지가 유휴 시점마다 채널을 다시 가로챌 수 있게 하기 때문이다. 남는 한계: (a) 채널 값은 비밀이 아니다(페이지도 `bridge-claim`·`bridge-init`을 관찰한다). 페이지는 그 채널로 자기 provider에 응답·이벤트·`disconnect`를 위조하거나 content보다 먼저 `bridge-init`을 보내 자기 페이지의 모드만 바꿀 수 있다 — 자기 자신을 속이는 것뿐이며 yw-app에 가는 origin·모드는 content·background가 정한다(§1: 브리지는 보안 경계가 아니다). (b) 같은 페이지에 document_start MAIN world 스크립트를 넣는 **다른 확장**은 content보다 먼저 보낼 수 있다(그 확장은 페이지를 이미 마음대로 바꿀 수 있어 범위 밖). (c) `bridge-claim`이 전달되지 않으면(주입 실패) 첫 유효 `bridge-init`이 채널을 정하는 이전 규칙으로 돌아간다. 수신 메시지는 `event.source === window && event.origin === location.origin`인 것만 본다.

### 2.6 확장 내부 메시지 (정확한 키 집합, 모든 메시지에 `namespace:"your-wallet"`, `version:1`)
| 방향 | kind | 나머지 키 |
|---|---|---|
| page→content | `bridge-request` | (없음) |
| page→content | `request` | `channel`, `id`(32 hex), `method`, `params` |
| page→content | `cancel` | `channel`, `id` |
| content→page | `bridge-claim` | `channel`(64 hex). document_start에 동기로 1회(§2.5) |
| content→page | `bridge-init` | `channel`(64 hex), `compatMode`(`"off"`\|`"metamask"`\|`"rabby"`, §2.12), `solCompatMode`(`"off"`\|`"phantom"`), `btcCompatMode`(`"off"`\|`"unisat"`\|`"xverse"`, §2.13) |
| content→page | `response` | `channel`, `id`, `result` \| `error` |
| content→page | `event` | `channel`, `event`, `payload` |
| content→page | `disconnect` | `channel`, `error` (DEAD 진입 시 1회) |
| content→bg | `request` | `activationNonce`, `id`, `method`, `params`, 선택 `compatMode`(메서드 계열의 모드: EVM `"metamask"`\|`"rabby"`, `sol_*` `"phantom"`, `btc_*` `"unisat"`\|`"xverse"`. 그 계열이 기본 모드면 키 없음. `"off"`·다른 계열 값은 형식 오류, §2.13) |
| content→bg | `cancel` | `activationNonce`, `id`, `reason`(`^[A-Za-z0-9_-]{1,128}$`) |
| content→bg | `disconnect` | `activationNonce`, `reason` |
| bg→content | `activated` | `activationNonce`(64 hex) |
| bg→content | `response` | `activationNonce`, `id`, `result` \| `error` |
| bg→content | `event` | `activationNonce`, `event`, `payload` |

삭제: bg→content `disconnect`, `fatal`. background가 문서를 끊을 때는 port를 닫는다.

**Android 페이지 브리지의 포트 메시지**(2026-12-05 A4-5, [15] §7.2·§18 102, 주인 위임 결정(2026-11-26)): Android의 앱 내 브라우저에는 확장의 content port(`chrome.runtime.connect`)가 없다. 브리지(`android/bridge/bridge.js`, [15] §7.2)는 WebView의 `addWebMessageListener` 객체 `__yourWalletAndroid` 하나로 앱과 말하고, 그 위에 번호 붙은 포트를 둔다. 모든 메시지는 JSON 글(`JSON.stringify`)이고 정확한 키 집합이며 `namespace:"your-wallet"`, `version:1`을 가진다. 위 표의 content→bg 세 메시지(`request`·`cancel`·`disconnect`)는 그대로 보낸다(포트를 감싸지 않음); 앱은 그 메시지를 지금 포트의 것으로 읽는다.

| 방향 | kind | 나머지 키 |
|---|---|---|
| 브리지→앱 | `port-open` | `port`(32 hex, 브리지가 `crypto.getRandomValues`로 만듦). content의 `chrome.runtime.connect`와 같은 때(첫 요청) |
| 브리지→앱 | `port-close` | `port`. content의 `port.disconnect()`와 같은 때(연결 시간 초과, `pagehide`·`freeze`, 다시 연결) |
| 앱→브리지 | `port-message` | `port`, `message`(위 표의 bg→content 메시지 하나) |
| 앱→브리지 | `port-closed` | `port`. background가 port를 닫는 것과 같음 |

앱은 `port-open`마다 `activated`(감싼 것) 또는 `port-closed` 하나로 답한다. 브리지는 지금 포트의 번호가 아닌 앱 메시지, 글이 아니거나 JSON이 아니거나 키가 다른 메시지를 버린다 — 그래서 연결 시간 초과(5 s) 뒤의 늦은 `activated`나 앞 포트의 닫힘이 새 포트에 닿지 않는다. 포트 번호·`channelNonce`·`activationNonce`는 페이지가 볼 수 있으며 비밀이 아니다([15] §7.5). 출처·탭·프레임은 브리지가 보내지 않는다: 앱은 그것을 WebView의 `sourceOrigin`·`isMainFrame`과 그 문서의 프록시에서만 얻는다([15] §7.2). 앱의 처리(`doc_host`)는 A4-7이다. (2026-12-05 A4-7, [15] §7.5·§18 104) `doc_host`는 `port-open`·`port-close`를 정확한 키와 32 hex 포트로만 읽고, 라우터의 답·이벤트를 그 문서의 지금 세대·지금 포트에만 `port-message`로 감싸 보낸다; 포트가 열리기 전의 메시지는 버린다. 브리지는 `freeze`에 포트를 닫지 않는다(위 표의 `port-close` 줄과 §2.7의 `freeze` 줄은 확장의 것) — WebView는 승인 창 뒤에 숨은 페이지를 60초 뒤 얼리기 때문이다; `pagehide`는 그대로 닫는다. (2026-12-05 A4-5 검토) 브리지의 `JSON.stringify`는 페이지가 `Object.prototype`에 더한 `toJSON`을 부르므로 페이지는 브리지가 보내는 글 전체(키·`kind`·`port`)를 고를 수 있다 — 위 모양은 브리지 코드가 만드는 것이지 앱이 믿을 것이 아니다: `doc_host`는 `port-open`·`port-close`를 정확한 키 집합과 `^[0-9a-f]{32}$`의 `port`로만 읽고 그 밖은 답 없이 버리며([15] §18 102 (9)), 나머지는 라우터가 정확한 키로 읽는다.

팝업 포트 `your-wallet-popup-v1`(§2.12): popup이 연결하면 bg가 `{ namespace, version: 1, kind: "status", native: "connected"|"checking"|"unavailable"|"unknown" }`(정확한 키) 하나를 보낸다. popup은 아무것도 보내지 않는다.

`error` 형식(모든 구간 공통): `{ code: 안전 정수, message: 1–512 UTF-16 단위, data?: JSON }`, 정확한 키 집합.

### 2.7 content 상태 기계
상수: `MAX_PENDING = 64`, `CONNECT_TIMEOUT_MS = 5_000`, `MIN_RECONNECT_INTERVAL_MS = 250`, `MODE_READ_TIMEOUT_MS = 3_000`. 채널 nonce는 문서 수명 동안 하나(`randomHex(32)`)다. content는 document_start에 먼저 그 nonce로 `bridge-claim`을 동기로 보내고(§2.5), `chrome.storage.local.get(["compatMode", "solCompatMode", "btcCompatMode"])`로 세 계열의 모드를 한 번에 읽고(§2.12·§2.13, 실패·3 s 초과는 셋 다 `off`, 키마다 형식 오류는 그 계열만 `off`) 그 즉시 bridge를 만들어 `bridge-init`을 보내며, 이후 `bridge-request` 수신마다 다시 보낸다. 모드는 문서 수명 동안 고정이다. port는 **첫 요청 때** 연다(모든 https 페이지에서 service worker와 yw-app을 깨우지 않기 위해).

| 상태 | 사건 | 동작 → 다음 상태 |
|---|---|---|
| 모든 상태 | page `request`가 형식 오류 | 무시 |
| 모든 상태 | `shared.methodRoute(method) === null` | 4200 응답(연결하지 않음) |
| 모든 상태 | 메시지가 `REQUEST_LIMITS` 초과 | -32600 "Request too large." |
| 모든 상태 | pending ≥ 64 | -32005 "Too many pending requests." |
| 모든 상태 | 같은 id가 pending 중 | 무시(응답 없음) |
| IDLE | 유효 요청 | 큐에 넣고 port 열기(직전 열기 후 250 ms 미만이면 지연), 5 s 타이머 → CONNECTING. `chrome.runtime.connect`가 예외 → DEAD |
| CONNECTING | 유효 요청 | 큐에 넣음 |
| CONNECTING | `activated` | nonce 저장, 큐를 순서대로 전송, 타이머 해제 → ACTIVE |
| CONNECTING | 5 s 경과 | port 닫기, 큐 전부 4900 "Wallet connection closed." → IDLE |
| ACTIVE | 유효 요청 | 전송 |
| ACTIVE | bg `response`/`event` | 형식·`RESPONSE_LIMITS` 검사 후 페이지로 전달. 이벤트 이름은 `accountsChanged`·`chainChanged`·`solAccountsChanged`·`btcAccountsChanged`만(payload 형식은 §2.8 native 수신과 같은 `shared.validEvent`, §4.8·§4.9) |
| CONNECTING/ACTIVE | port `onDisconnect` | pending·큐 전부 4900 "Wallet connection closed." → IDLE. 단 `chrome.runtime?.id === undefined`면 DEAD |
| CONNECTING/ACTIVE | page `cancel` | 큐에 있으면 제거. 전송했으면 bg `cancel`(reason `page-cancel`) 후 pending에서 제거. 페이지에 응답하지 않음 |
| CONNECTING/ACTIVE | 브라우저의 `pagehide` 또는 `freeze`(`event.isTrusted === true`만; 페이지가 `dispatchEvent`로 만든 이벤트는 무시) | bg `disconnect`(reason `document-pagehide`/`document-freeze`), port 닫기, pending 4900 "Wallet connection closed." → IDLE |
| DEAD | 진입 | pending 전부 4900 "Wallet extension was reloaded.", page `disconnect` 1회 |
| DEAD | 요청 | 4900 "Wallet extension was reloaded." |

- 리스너는 `{ once: true }` 없이 등록한다. `beforeunload`에는 반응하지 않는다(사용자가 취소할 수 있다). bfcache 복원 후 다음 요청이 다시 연결한다.
- `content-core.js`의 `ContentBridge`는 Chrome API 없이 테스트할 수 있게 어댑터를 받는다: `new ContentBridge({ channelNonce, compatMode = "off", solCompatMode = "off", btcCompatMode = "off", connectPort, postToPage, isContextValid, setTimer, clearTimer, now })`. `connectPort()`는 `{ postMessage, disconnect, onMessage(fn), onDisconnect(fn) }`를 돌려준다. 모드 읽기는 `loadCompatModes({ readStorage, setTimer, clearTimer })`(세 키, 거부하지 않는 Promise; 한 키용 `loadCompatMode`도 남아 있다)다.

### 2.8 background router
상수(`background-core.js`): `CONTENT_PORT_NAME = "your-wallet-content-v1"`, `NATIVE_HOST_NAME = "com.your_wallet.native"`, `READ_DEADLINE_MS = 60_000`(route `read`), `INTERACTIVE_DEADLINE_MS = 600_000`(route `permission`·`signing`, 잠금 해제·검토 포함, D23), `MAX_ACTIVE_DOCUMENTS = 128`, `MAX_GLOBAL_PENDING = 512`, `MAX_PENDING_PER_DOCUMENT = 64`, `RATE_PER_SECOND = 40`(문서별 토큰 버킷 충전), `RATE_BURST = 80`(용량·초기값), `NATIVE_BACKOFF_BASE_MS = 1_000`, `NATIVE_BACKOFF_MAX_MS = 30_000`, `NATIVE_QUICK_UNAVAILABLE_MS = 5_000`. 삭제: `MAX_NATIVE_CONNECTION_ATTEMPTS`, `seenIds`, `respondedIds`, `shared.MAX_REQUESTS_PER_ACTIVATION`.

**activation**: content port 하나 = activation 하나(`activationNonce`, `channelNonce`는 `randomHex(32)`, 기존 `issuePortNonce` 유지). `MAX_ACTIVE_DOCUMENTS`에 도달하면 pending이 0인 activation 중 마지막 사용이 가장 오래된 것의 port를 닫는다. 그런 것이 없으면 새 port를 즉시 닫는다.

**content 요청 처리 순서**

1. 형식 오류 → 무시(activation 유지). `id`가 이미 pending → 무시.
2. `shared.methodRoute` → `null`이면 4200.
3. 토큰 버킷 부족 → -32005 "Rate limit exceeded.". pending 한도 → -32005 "Too many pending requests.".
4. backoff 중(`now < nativeRetryAt`) → 4900 "Wallet is unavailable.".
5. native 연결이 없으면 연다(`connectNative` 예외 → 4900 "Wallet is unavailable." + backoff 갱신).
6. §6.1 request 봉투 생성. content 요청에 `compatMode`가 있으면 그 요청의 `context`에만 `compatMode`를 더한다(activation의 context는 바꾸지 않는다, §2.12). `checkJson(envelope, REQUEST_LIMITS)` 실패 → -32600 "Request too large.".
7. 전송 후 pending 등록, route 기한(`READ_DEADLINE_MS` 또는 `INTERACTIVE_DEADLINE_MS`)으로 `setTimeout` 시작. 만료 시 content에 -32603 "Request timed out." 응답, native `cancel`(reason `deadline`).

**cancel/disconnect**: content `cancel` → pending이면 타이머 해제, 제거, native `cancel`(reason `page-cancel`). content `disconnect` 또는 port 끊김 → 그 activation의 pending 모두 native `cancel`(reason은 받은 값, 없으면 `content-port-disconnect`) 후 activation 삭제.

**native 수신**: `checkJson(msg, RESPONSE_LIMITS)`, 정확한 키 집합(§6.1), `sessionId` 일치, `sequence === last + 1`. 위반 또는 알 수 없는 `kind`, 이벤트 이름이 `accountsChanged`·`chainChanged`·`solAccountsChanged`·`btcAccountsChanged`가 아님, payload 형식(`accountsChanged`: `^0x[0-9a-f]{40}$` 문자열 0–16개 배열(grant 계정 한도, §4.1), `chainChanged`: `^0x[1-9a-f][0-9a-f]*$`, `solAccountsChanged`: base58 32–44자 0–1개, `btcAccountsChanged`: `^[A-Za-z0-9]{14,90}$` 0–2개)이 틀림 → native 연결만 끊는다(`dropNativeConnection`). response는 `(activationNonce, requestId)`로 pending을 찾고 `requestSequence`가 같을 때만 전달한다. 없으면 버린다.

**native 연결 끊김**(port `onDisconnect`, drop 포함): 모든 pending에 4900 "Wallet connection closed." 응답, 타이머 해제. **activation은 유지한다**(기존 `cancelAllPending`이 문서를 죽이던 버그 수정). 다음 요청이 새로 연결한다. 연결마다 새 `sessionId = randomHex(32)`, 송신 `sequence`는 0부터 다시 센다.

**backoff**: 연결마다 `healthy = false`로 시작하고, 4900이 아닌 response 또는 event를 하나라도 받으면 `true`. 끊길 때 `healthy`면 `failures = 0`, 아니면 `failures += 1`과 `nativeRetryAt = now + min(NATIVE_BACKOFF_BASE_MS × 2^(failures−1), NATIVE_BACKOFF_MAX_MS)`. 단, 연결을 연 지 `NATIVE_QUICK_UNAVAILABLE_MS` 안에 4900 response를 받은 연결(`quickUnavailable`: yw-host가 앱을 못 찾고 실행도 하지 않은 경우, `browserAutoLaunch` 꺼짐)이 `healthy` 없이 끊기면 `failures`를 0으로 되돌린 뒤 센다 — 항상 `failures = 1`, 다음 시도는 1 s 뒤다(2026-11-12; 이전에는 이 경우도 30 s까지 늘어, 앱을 켠 뒤에도 최대 30 s 동안 로컬 4900이 나갔다). 답 없이 죽는 host·`connectNative` 예외·10 s 기한(§7.4) 뒤의 4900은 그대로 지수 backoff다(yw-app 반복 실행 억제). `NATIVE_QUICK_UNAVAILABLE_MS`는 yw-host의 연결 기한 10 s(§7.4)보다 작아야 한다.

**background.js**: router 초기화(`profileInstallId` 로드) 실패 시 그 port를 닫는다(content는 일시 끊김으로 처리). `chrome.runtime.onConnectExternal`, `onMessageExternal`, `onMessage`는 등록하지 않는다(팝업도 `onConnect`의 이름 있는 port를 쓴다, §2.12). `onSuspend`에서 native 연결만 닫는다.

**Android 문서 라우터**(2026-12-05 A4-3, [15] §7.6·§18 101, 주인 위임 결정(2026-11-26)): Android의 앱 내 브라우저에는 확장이 없으므로 이 router의 일을 주 프로세스의 yw-engine `browser::router::DocumentRouter`가 맡는다(Windows는 위 확장 router 그대로). 같은 상수·오류 코드·문구·처리 순서(위 1–7)이고, 다른 점은 이것뿐이다: activation은 content port가 아니라 문서 (탭, 세대)마다 하나이고 출처는 메시지가 아니라 `connect`에 준 WebView의 `sourceOrigin`이다(받은 메시지의 출처가 그와 다르면 버림); 토큰 버킷은 activation이 아니라 문서의 것이라 같은 문서의 다시 연결(페이지의 `disconnect` 뒤 포함)은 버킷을 채우지 않는다(2026-12-05 A4-3 검토: 브리지가 페이지의 world에서 돌아 페이지가 다시 연결할 수 있으므로; 새 세대는 새 버킷); 같은 탭의 새 세대는 옛 세대의 pending을 모두 native `cancel`(reason `document-pagehide`)로 끝내고 옛 세대는 다시 연결되지 않는다; 봉투 `context`는 `browserFamily` `"chrome"`·고정 확장 ID·`documentId` `"<탭>:<세대>"`라 디스패처의 봉투 파서(§6.2)는 바뀌지 않는다; native 연결은 끊김·backoff가 없는 같은 프로세스의 디스패처라 4900 "Wallet is unavailable."은 디스패처가 멈췄을 때와 router를 닫은 뒤뿐이고, 닫을 때 pending은 위 'native 연결 끊김'처럼 4900 "Wallet connection closed."로 끝난다; `REQUEST_LIMITS`를 넘거나 키가 틀린 페이지 메시지에는 답하지 않는다(그 -32600 답은 보내기 전에 한도를 보는 브리지의 `content-core.js`와 바이트 상한의 `:browser`의 몫, [15] §7.6·§18 101 (6)); 결과가 `RESPONSE` 한도를 넘으면 라우터가 -32603 "Response too large."로 바꾼다(Windows에서는 디스패처의 `encode_response`가 하는 일; 2026-12-05 A4-3 검토로 적음). 두 router는 공유 골든 `v1-router.golden.json`(§10.3)의 같은 시나리오를 돈다(JS R1·R2, Rust R-RT).

### 2.9 JSON 한도 (JS와 Rust가 정확히 같아야 함)
| 프로필 | 적용 구간 | maxBytes | maxDepth | maxNodes | maxItems |
|---|---|---|---|---|---|
| `REQUEST` | page→content, content→bg, bg→native, yw-app 수신 프레임 | 1,048,576 | 32 | 8,192 | 4,096 |
| `RESPONSE` | yw-app 송신 결과, native→bg, bg→content | 1,048,576 | 32 | 262,144 | 262,144 |

`RESPONSE`가 큰 이유: `eth_getLogs`·`eth_getBlockByNumber(…, true)` 결과는 1 MiB 안에서 노드가 수만 개다. 크기 상한(1 MiB)이 실제 비용 상한이다.

요청별 상한(JSON 한도와 별개, 2026-11-12 Solana dApp 거래, D38): `sol_signAllTransactions`는 거래 ≤ 32건, 거래 하나는 ≤ 1,232 B(= 16진수 2,464자), 거래당 최상위 명령 ≤ 64개다(§3.6, [07] §20.11). 32건 × 2,464자 ≈ 79 KiB라 위 JSON 한도는 바뀌지 않는다. 넘으면 -32602.

정의(`archive/spec-v2.4:crates/native-host/src/lib.rs:84-91,253-405`의 집계 방식과 같다):

- **depth**: 스칼라 0, 컨테이너는 1 + 자식 최댓값. 루트 객체만 있으면 1. `depth > maxDepth`면 거부.
- **nodes**: 모든 값(루트 포함)의 수 + 모든 객체 키의 수(문서 전체 합계).
- **items**: 모든 배열 원소 수 + 모든 객체 멤버 수(문서 전체 합계).
- **bytes**: JS는 `JSON.stringify` 결과의 UTF-8 길이, Rust는 프레임 길이.
- 문자열·키는 올바른 UTF-16(JS `isWellFormed()`)/UTF-8이어야 한다. 숫자는 유한해야 한다. 일반 객체(`Object.prototype` 또는 `null` 프로토타입)만 허용. Rust는 중복 키를 거부한다.

```js
// shared.js
function checkJson(value, limits) {
  let nodes = 0, items = 0;
  const walk = (v, depth) => {
    if (++nodes > limits.maxNodes) return false;
    if (v === null || typeof v === "boolean") return true;
    if (typeof v === "number") return Number.isFinite(v);
    if (typeof v === "string") return v.isWellFormed();
    if (depth + 1 > limits.maxDepth) return false;
    if (Array.isArray(v)) {
      for (const e of v) if (++items > limits.maxItems || !walk(e, depth + 1)) return false;
      return true;
    }
    if (!isPlainObject(v)) return false;
    for (const k of Object.keys(v)) {
      if (++items > limits.maxItems || ++nodes > limits.maxNodes || !k.isWellFormed()
        || !walk(v[k], depth + 1)) return false;
    }
    return true;
  };
  if (!walk(value, 0)) return false;
  let text;
  try { text = JSON.stringify(value); } catch { return false; }
  return typeof text === "string" && new TextEncoder().encode(text).byteLength <= limits.maxBytes;
}
```

yw-json은 같은 정의의 `yw_json::Limits { max_bytes, max_depth, max_nodes, max_items }`를 파서 인자로 받아야 한다([01](01-repo-build.md)). 경계 사례는 공유 골든 `v1-limits.golden.json`(§10.3)으로 양쪽에서 검사한다.

### 2.10 버그 대응표
| 버그(`s_extension` 감사) | 위치 | 수정 | 회귀 테스트 |
|---|---|---|---|
| service worker 재시작·native 종료 후 provider 영구 사망 | `archive/spec-v2.4:extension/src/content.js:11,70-74`, `provider-main.js:232-244,312-325`, `background-core.js:420-445` | 지연 연결·재연결(§2.7), 같은 채널 재사용(§2.5), native 끊김 시 activation 유지(§2.8) | §10.1 C1–C4, B6 |
| 수명 4,096 상한 | `shared.js:11`, `provider-main.js:11,143-149`, `content-core.js:58-62`, `background-core.js:19,131-136,224-226`, `crates/native-host/src/wire.rs:32,536-538` | 삭제. pending 상한 + 토큰 버킷 + backoff | B1, B2, R-D1 |
| 요청 하나의 오류가 문서·스트림 전체를 끊음 | `background-core.js:89-142,269-289`, `content-core.js:54-61`, `background.js:46-58`, `wire.rs:355-359,532-554,686,826` | 요청 단위 오류(§5). native 쪽 오류는 native 연결만 끊음 | B3, B4, R-D2 |
| 취소 미전파·기한 타이머 없음 | `provider-main.js:166-183`, `background-core.js:315-322`, `wire.rs:562-564` | page `cancel`, bg 기한 타이머 + native `cancel`, yw-app 비동기 디스패처(§8.4) | P5, B5, R-D3 |
| JS(깊이 64, 10,000)와 Rust(32, 8,192, 4,096) 한도 불일치 | `shared.js:77-96`, `provider-main.js:386-402`, `native-host/src/lib.rs:84-91` | §2.9 단일 정의 + 공유 골든 | S2, R-J1 |
| `window.ethereum` 비구성 가능·덮어쓰기 경쟁 | `provider-main.js:80-105,335-352` | §2.5 등록 규칙 | P1, P2 |
| EventEmitter API 부족, 미지원 이벤트에서 throw, `connect` 미발생 | `provider-main.js:186-197` | §2.5 멤버 표 | P3, P4 |
| rdns `com.yourwallet`(소유하지 않은 도메인) | `provider-main.js:99` | `io.github.na-degen-girl.yourwallet` | P1 |
| 메서드 목록 3중 사본 | `shared.js:15-44`, `provider-main.js:19-48`, `crates/broker/src/lib.rs:50-225` | provider 사본 삭제. JS 정본 `shared.js`, Rust 정본 `yw_core::policy::Method`, 둘 다 `v1-methods.golden.json`과 비교 | S1, R-M1 |
| manifest `key` 없음(ID가 폴더 경로에 따라 바뀜) | `manifest.json:1-42` | §2.2–2.3 | M1, M2 |
| native 이벤트 인코더 없음 | `wire.rs` 전체 | yw-app `encode_event`(§6.5) | R-E2 |

### 2.11 audit-extension.mjs
spec.md §6에 따라 유지한다. 이동·정리는 [01](01-repo-build.md) §4.4가 M0에 한다: `release-manifest.mjs` 의존은 `scripts/lib/strict-json.mjs`(`parseStrictJson`·`decodeUtf8`)로 옮기고 `canonicalEncode`·evidence(해시 출력) 모드는 삭제, CLI는 `check`만. M5에서 같은 커밋으로 바꿀 점: manifest 최상위 키 허용 집합에 `key` 추가, `name` 정확히 `"Your Wallet"`, 두 content script의 `matches`를 §2.2의 세 패턴으로 고정, 통과 시 확장 ID 출력([01] §4.4). 금지 패턴 검사(eval, `Function`, 동적 `import()`, `fetch`, `innerHTML`, URL 리터럴 등)는 그대로 둔다.

호환 모드(§2.12)에서 더한 점: 최상위 키는 정확히 §2.2의 12개(`action`·`icons` 포함). `action`은 정확히 `{ default_title: "Your Wallet", default_popup: "popup/popup.html", default_icon }`. 아이콘에서 더한 점: `icons`와 `action.default_icon`은 둘 다 정확히 `{"16","32","48","128"} → icons/icon-<크기>.png`, `icons/` 폴더는 정확히 그 네 일반 파일(하위 폴더·링크·다른 파일 금지), 각 파일은 64 KiB 이하, PNG 서명·청크 길이·CRC가 맞고 IHDR = 그 크기의 정사각형·8비트 RGBA·비인터레이스, 청크는 IHDR·IDAT·IEND만(텍스트·메타데이터 청크 금지). 아이콘 바이트도 패키지 1 MiB 상한에 센다. `popup/` 폴더는 정확히 `popup.html`·`popup.css` 두 일반 파일. `popup.html`: `<script type="module" src="../src/<이름>.js"></script>` 형태만(내용 없는 것), 인라인 이벤트 처리기·`style` 속성·`<style>`·`iframe`/`object`/`embed`/`base`/`form`/`img` 등 삽입·이동 요소·`meta http-equiv`·scheme 있는 URL·`javascript:`/`data:` 등 scheme·protocol-relative URL 금지, `<link rel="stylesheet" href="popup.css">` 하나만. `popup.css`: `url(`·`@import`·`expression(`·scheme 있는 URL 금지. 팝업 script와 그 정적 import는 `src/`의 다른 파일과 같은 금지 패턴·"참조되지 않은 소스 금지" 검사를 받는다. 패키지 목록은 `manifest.json`, `popup/*`, `src/*`, `icons/*` 순서(폴더 안은 서수 정렬, `install.ps1`과 같음).

(2026-12-05 A4-5, [15] §7.2·§13·§18 102) **Android 페이지 브리지**: `check --extension-root extension --repo-root .`(게이트의 `audit-ext`)는 확장 다음에 Android 페이지 브리지를 본다 — `android/bridge/bridge.js`와 그것으로 만든 자산(`scripts/android-bridge.mjs`: bridge.js의 include 줄 셋을 `shared.js`·`content-core.js`·`provider-main.js`의 바이트로 바꾼 IIFE 하나, APK의 `assets/yw-bridge.js`) 둘 다에 위의 금지 패턴(eval, `Function`, 동적·정적 import, `fetch` 등 네트워크 API, `innerHTML` 등, 문자열 타이머, URL 리터럴)을 적용하고, 자산이 192 KiB 이하이며 세 파일의 설치 함수 이름을 모두 가짐을 본다. `android/`(빌드 출력·Gradle 폴더 제외) 안에서 `bridge.js` 말고 다른 스크립트·페이지 파일(`.js .mjs .cjs .jsx .ts .html .htm .xhtml .svg`)이 있거나, 어떤 파일이 확장 파일의 설치 함수 이름(두 번째 사본의 표시)을 가지면 실패한다. 링크는 실패다. (2026-12-05 A4-5 검토, [15] §18 102 (11)) 건너뛰는 것은 정확한 경로 `android/build`·`android/app/build`·`android/.gradle`·`android/.kotlin`뿐이다(전에는 어느 깊이든 이름이 `build`·`.gradle`·`.cxx`·`.idea`인 폴더라, 예컨대 `android/app/src/debug/assets/build/`의 사본이 빠져나갔다); 스크립트·페이지 목록은 APK 검사와 같은 `SCRIPT_FILE`(위에 `.tsx .mts .cts .wasm`을 더함)이고; 사본은 설치 함수 이름 말고도 각 확장 파일의 견본 줄(세 파일에 한 번만 나오는 60자 이상의 줄, 파일마다 고르게 24개까지; 8개 아래면 감사 실패) 하나로도 찾는다 — 감싸는 함수 이름을 바꾼 사본이나 일부만 옮긴 사본도 실패다. 게이트의 단계 줄이 `--repo-root .`을 넘기는지는 `audit-extension.test.mjs`가 `scripts/check.ps1`을 읽어 고정한다.

### 2.12 호환 모드 (D22: MetaMask·Rabby처럼 보이기)

(2026-12-15: 팝업 캐시는 저장에 성공한 모드만 기록한다. 실패하면 해당 선택을 마지막 저장값으로 돌리고, 저장값을 모르면 꺼짐으로 돌린다. 전에는 다른 모드 저장 때 실패한 값도 캐시에 들어갔다.)
목적: MetaMask(또는 Rabby)만 지원하는 dApp에서도 연결·SIWE 로그인·서명이 Your Wallet으로 오게 한다. 모드는 표시 방식만 바꾼다. 메서드 표·권한·승인 창·origin 도출·비밀 경계(§1)와 레거시 API(`enable`·`send`·`sendAsync`, §2.5)는 모드와 무관하게 같다.

| 모드(`compatMode`) | 팝업 표시 | `isMetaMask` | `isRabby` | `_metamask` | EIP-6963 `info.name` / `rdns` | `window.ethereum` | 다른 확장 알림 가로채기 |
|---|---|---|---|---|---|---|---|
| `off`(기본) | 기본 (Your Wallet EVM) | `false` | `false` | `undefined` | `Your Wallet (EVM)` / `io.github.na-degen-girl.yourwallet` | 없을 때만 등록(§2.5) | 안 함 |
| `metamask` | MetaMask처럼 보이기 | `true` | `false` | `{ isUnlocked }` | `MetaMask` / `io.metamask` | 차지(아래) | `io.metamask`·`io.metamask.flask`·`io.rabby` |
| `rabby` | Rabby처럼 보이기 | `true` | `true` | `{ isUnlocked }` | `Rabby Wallet` / `io.rabby` | 차지(아래) | 같음 |

**저장과 전달**

- 팝업이 `chrome.storage.local`의 `compatMode`에 `"off"`·`"metamask"`·`"rabby"` 중 하나를 쓴다. 그 밖의 값·없음은 `off`.
- ISOLATED content script가 document_start에 그 키를 한 번 읽고(`MODE_READ_TIMEOUT_MS = 3_000`, 실패·초과는 `off`) `bridge-init`의 `compatMode`로 MAIN world에 넘긴다. 새 권한은 없다(`storage`는 이미 있음). MAIN world 동기 전달에는 `scripting` + 호스트 권한(동적 content script 등록)이 필요하므로 쓰지 않는다. 그 대가로 document_start 뒤 저장소 응답까지(보통 수 ms) **임시 구간**이 생긴다(아래 한계).
- 모드는 문서마다 한 번 정해진다: 첫 유효 `bridge-init`, 또는 로드 후 `MODE_WAIT_MS = 10_000` 동안 없으면 `off`. 이후 바뀌지 않는다. 팝업에서 바꾼 모드는 **다음 페이지 로드부터** 적용된다.
- 페이지는 `bridge-init`을 위조해 자기 페이지의 provider 표시만 바꿀 수 있다(§1: 브리지는 보안 경계가 아니다). yw-app에 가는 표시는 content가 저장소에서 읽은 값만 쓴다(content→bg `request`의 `compatMode`, page→content 메시지에는 모드가 없다).
- content→bg `request`에 `compatMode`(호환 모드일 때만) → background가 그 요청의 native `context.compatMode`(§6.1)로 옮긴다. yw-app은 엄격히 검사하고(값은 `"metamask"`·`"rabby"`만, 그 밖은 그 요청만 -32600) 연결 창·승인 창에 배지 `호환 모드: MetaMask`·`호환 모드: Rabby`를 더한다(§4.2). origin은 언제나 `port.sender`에서 도출한 실제 사이트 origin이다.

**`window.ethereum` 우선권(호환 모드)**: 모드가 정해질 때 접근자 속성으로 차지한다.

```js
Object.defineProperty(window, "ethereum", { get: () => provider, set: (_ignored) => {}, configurable: true, enumerable: true });
```

- getter는 항상 우리 provider를 돌려준다. setter는 받아서 무시한다: 다른 확장의 `window.ethereum = x`(MetaMask 방식)는 strict mode에서도 예외 없이 효과가 없다.
- `configurable: true`를 유지한다. `configurable: false`로 잠그면 뒤에 `Object.defineProperty(window, "ethereum", …)`를 부르는 다른 지갑 스크립트가 TypeError로 죽는다(다른 확장 기능 파손). 대신 다른 스크립트의 configurable 재정의는 성공하므로, 검문점(모드 확정, `eip6963:requestProvider`, `DOMContentLoaded`, `load`)마다 우리 접근자가 아니면 다시 차지한다(유한 횟수, 반복 타이머 없음). 소유자가 바뀌면 `ethereum#initialized`를 다시 보낸다.
- 우리보다 먼저 다른 지갑이 넣은 값: configurable(일반 대입으로 만든 속성 포함)이면 그대로 재정의한다. non-configurable이면 대입(`window.ethereum = provider`)만 시도한다. 대입을 캐시하는 setter(Rabby 방식)면 우리 provider가 보이고, 쓰기 불가면 그 지갑이 남는다(예외 없음, EIP-6963 알림은 그대로).
- 기본 모드: §2.5 규칙 그대로(없을 때만, 일반 데이터 속성). 차지·재차지·가로채기를 하지 않는다.

**EIP-6963**: 한 페이지에는 한 신원만 알린다. 호환 모드에서는 기본 신원("Your Wallet (EVM)") 알림을 **보내지 않고** 표의 호환 신원만 알린다(중복 목록·dApp이 엉뚱한 쪽을 고르는 일 방지). `uuid`는 페이지마다 하나(모드와 무관), 아이콘은 우리 PNG(다른 회사 로고를 복사하지 않는다).

**가로채기**: provider-main.js가 document_start에 `window.addEventListener("eip6963:announceProvider", intercept, true)`(capture)를 등록한다. window 대상 이벤트에서 capture 리스너는 페이지의 일반 리스너보다 먼저 실행되고, 페이지 스크립트는 우리보다 늦게 등록한다. 호환 모드로 확정된 뒤 `event.detail`이 우리 detail이 아니고 `detail.info.rdns`(소문자 비교)가 `io.metamask`·`io.metamask.flask`·`io.rabby`이면 `stopImmediatePropagation()`. 다른 rdns(`io.coinbase.wallet` 등)는 통과한다. `detail` getter가 예외를 던지면 통과시킨다. 기본 모드와 모드 확정 전에는 아무것도 막지 않는다.

**`_metamask.isUnlocked()`**: `eth_accounts`를 보내 결과가 비어 있지 않으면 `true`(이 origin이 연결되어 있고 yw-app이 잠금 해제 상태), 비었거나 오류면 `false`. 거부하지 않는다. `requestBatch` 등 다른 `_metamask` 멤버는 없다.

**`metamask_getProviderState`**(호환 모드만, 2026-11-11): 와이어 메서드가 아니다. provider가 페이지 안에서 `eth_accounts`·`eth_chainId`·`net_version` 세 요청으로 `{ accounts, chainId, isUnlocked, networkVersion }`을 만든다(`isUnlocked`는 `_metamask.isUnlocked()`와 같은 뜻, `extensionId` 없음, 세 요청 중 하나의 오류는 그대로 거부). 기본 모드에서는 다른 메서드처럼 content가 4200으로 답한다. `wallet_requestPermissions`·`wallet_getPermissions`·`wallet_revokePermissions`는 원래 허용 목록(§3.1)에 있어 EIP-2255 형태로 답한다.

**MetaMask Connect(2026-11-11, Uniswap에서 "MetaMask를 눌러도 아무 일 없음")**: wagmi `metaMask()` 커넥터(현재 `@metamask/connect-evm` = MetaMask Connect, Uniswap `apps/web/src/connection/wagmiConfig.ts`가 씀)는 `window.ethereum`을 쓰지 않는다. 연결 때 EIP-6963 알림 중 rdns가 `io.metamask`·`io.metamask.mobile`·`io.metamask.flask`인 것이 300 ms 안에 오면 "확장 설치됨"으로 보고(`connect-multichain` `hasExtension()`), MetaMask **자체 content script**와 `window.postMessage`(`{ target: "metamask-contentscript", data: { name: "metamask-multichain-provider", data: <JSON-RPC> } }`, CAIP-25 `wallet_getSession`→`wallet_createSession`)로, 페이지에 `chrome.runtime.connect`가 있으면 MetaMask 확장 ID로 `externally_connectable` 연결(ID는 `metamask_getProviderState`의 `extensionId`로 알아냄)로 직접 통신한다. MetaMask 모드의 `io.metamask` 알림이 이 판정을 참으로 만들지만 그 통로에는 아무도 답하지 않아 60 s(ID 탐지는 10 s) 뒤에야 실패했다. 우리 요청은 하나도 yw-app에 가지 않는다. 대응: MetaMask 모드이고 이 페이지에 **실제 MetaMask 알림이 없었을 때만**(우리가 가로챈 알림도 기억한다) provider가 그 substream의 요청(`id`가 정수 또는 1–128자 문자열, `event.source === window`·같은 origin)에 즉시 `{ target: "metamask-inpage", data: { name: "metamask-multichain-provider", data: { jsonrpc: "2.0", id, error: { code: 4200, message } } } }`로 답하고 콘솔 경고를 1회 남긴다(message: "Your Wallet's MetaMask look-alike mode cannot answer MetaMask Connect, which talks to the MetaMask extension directly. Choose the default or Rabby mode in the Your Wallet extension popup and reload this page."). 그래서 dApp은 바로 오류를 보인다. 아무것도 wallet으로 보내지 않고 다른 substream(`metamask-provider`)·알림은 답하지 않는다. CAIP-25 Multichain API를 흉내 내지 않는 이유: MetaMask 확장의 비공개 통로이고 `externally_connectable` 경로는 확장 ID가 필요해 흉내 낼 수 없다. 그런 dApp(Uniswap 등)은 EIP-6963 지갑 목록을 함께 보이므로 **기본 또는 Rabby 모드**로 연결한다(Rabby 모드는 Uniswap에서 동작 확인). 팝업 EVM 카드에 MetaMask 모드일 때만 안내 한 줄(`metamask-note`)을 보인다.

**한계(최선 노력, 팝업 경고 문구로 알림)**

- 임시 구간(모드 확정 전 수 ms)에 실행된 페이지 코드는 기본 플래그(`isMetaMask: false`)를 보고, 그 사이 실제 MetaMask가 보낸 알림은 막히지 않는다. 대부분의 dApp은 번들 로드 뒤(또는 버튼 클릭 때) 지갑을 찾고, EIP-6963 목록은 계속 듣기 때문에 영향이 적다.
- 실제 MetaMask·Rabby가 `window.ethereum`을 non-configurable·쓰기 불가로 만들면 되찾을 수 없다. 다른 확장이 EIP-6963 이외의 경로(예: MetaMask SDK의 확장 통신, `window.ethereum.providers` 배열)로 자신을 알리면 막지 않는다.
- 그래서 팝업 경고(실제 확장을 끄라는 권고): "호환 모드를 쓸 때는 실제 MetaMask·Rabby 확장을 꺼 두세요. 켜져 있으면 dApp이 그 지갑에 연결될 수 있습니다."

**팝업**(`popup/popup.html` + `src/popup.js` 모듈 + `src/popup-core.js`, 한국어·영어(2026-11-14, 그 전에는 한국어만), 원격 자원·인라인 script 없음, 텍스트는 `textContent`만)

- 언어(2026-11-14, [14](14-language.md) §1): 머리글 오른쪽에 토글 `한국어 | English`(두 단추 `lang-ko`·`lang-en`, `aria-pressed`로 지금 언어 표시, 묶음 `aria-label` `언어 · Language`). 두 낱말과 묶음 이름은 언어와 관계없이 같은 글자라 지금 언어를 못 읽는 사용자도 찾을 수 있다. 누르면 곧바로 모든 문구(제목·카드·모드 이름과 설명·경고·안내·상태 알약과 설명·그 자리에 떠 있던 저장 결과 줄)를 그 언어로 다시 그리고 `<html lang>`을 바꾼 뒤 `chrome.storage.local`의 `yourWalletLanguage`에 `"ko"`·`"en"`을 쓴다(`shared.js` `LANGUAGE_STORAGE_KEY`, `normalizeLanguage`: 그 밖 값·없음은 `ko`). 앱의 `settings.json` `language`와는 별개다(확장은 비밀이 없고 앱 설정을 읽을 통로가 없다). background·content는 이 키를 읽지 않는다: 페이지·dApp에 보이는 문구(§2.5 오류, §2.13 shim 문구, §5)는 언어와 관계없이 영어다. 쓰기에 실패하면 EVM 카드 저장 결과 줄에 `saveFailed`를 보이고 이 팝업은 고른 언어로 남는다. 문구 카탈로그는 `popup-core.js`의 `{ ko, en }` 짝(`TEXT_SOURCE`·`MODE_SOURCE`·`SOL_MODE_SOURCE`·`BTC_MODE_SOURCE`·`STATUS_SOURCE`)이고, 내보내는 `TEXT`·`MODE_OPTIONS`·`SOL_MODE_OPTIONS`·`BTC_MODE_OPTIONS`·`STATUS_VIEWS`는 `{ ko, en }` 언어별 표다(`texts(lang)`·`groupOptions(kind, lang)`·`statusView(status, lang)`·`modeOption(mode, lang)`). 영어 문구는 아래 표, 한국어는 이 절의 다른 곳에 적은 그대로다.

| 키 | English |
|---|---|
| `statusHeading` | Your Wallet app connection |
| `statusLoading` | Checking… |
| `statusStale` | This is the last known status. Checking again now… |
| 상태 `connected`·`checking`·`unavailable`·`unknown` | Connected · Checking · Not connected · Unknown |
| 상태 설명 `connected` | The Your Wallet app answered the last request. |
| 상태 설명 `checking` | Connected to the Your Wallet app and waiting for its answer. |
| 상태 설명 `unavailable` | Could not connect to the Your Wallet app. Check that the app is running and that the native host is registered. |
| 상태 설명 `unknown` | No dApp request yet (normal right after installing). Press “Connect wallet” on a site and this changes to Connected. Reload tabs opened before the install. |
| `modeHeading` | Wallet shown to EVM (Ethereum etc.) dApps |
| EVM 모드 `off`·`metamask`·`rabby` | Default (Your Wallet EVM) · Look like MetaMask · Look like Rabby |
| EVM 모드 설명 | dApps see it as Your Wallet (EVM); other wallet extensions are left alone. · For MetaMask-only dApps; approvals still appear in the Your Wallet app. · For Rabby-only dApps; approvals still appear in the Your Wallet app. |
| `applyNote` | Mode changes apply from the next page load (reload open dApp tabs). |
| `saved` · `saveFailed` · `loadFailed` | Saved. It applies from the next page load. · Could not save. Close the popup and open it again. · Could not read the saved modes, so the default modes are shown. |
| `warning` | When you use a compatibility mode, turn off the real MetaMask and Rabby extensions. If they are on, dApps may connect to them instead. |
| `metamaskConnectNote` | This mode cannot connect to dApps such as Uniswap that talk to the MetaMask extension directly through MetaMask Connect. On those dApps, use Default or Look like Rabby. |
| `chainNote` | Bitcoin supports connecting and message signing only. Solana also signs and sends transactions. |
| `solHeading` · `btcHeading` | Wallet shown to Solana dApps · Wallet shown to Bitcoin dApps |
| Solana 모드 `off`·`phantom` | Default (Your Wallet Solana) · Look like Phantom |
| Solana 모드 설명 | Listed as Your Wallet (Solana) in the wallet lists of Solana dApps. · For Phantom-only dApps; the icon stays the Your Wallet icon. |
| Bitcoin 모드 `off`·`unisat`·`xverse` | Off · Look like UniSat · Look like Xverse |
| Bitcoin 모드 설명 | No Bitcoin wallet is shown to dApps. · Connect and sign messages in dApps that use UniSat (window.unisat). · Connect and sign messages in sats-connect (Xverse) dApps. |
| `solWarning` | When you use Look like Phantom, turn off the real Phantom extension. The Solana wallet list (Wallet Standard) cannot hide the real Phantom, so both wallets may appear. |
| `btcWarning` | When you use Look like UniSat or Xverse, turn off the real UniSat and Xverse extensions. If they are on, dApps may connect to them instead. |


- yw-app 연결 상태(제목 "Your Wallet 앱 연결 상태", 사용자 문구에는 `yw-app` 대신 "Your Wallet 앱"을 쓴다): popup이 `chrome.runtime.connect({ name: "your-wallet-popup-v1" })`로 묻고 background가 상태 하나를 답한다(§2.6). 봉투 v1에는 ping이 없으므로 background가 **마지막으로 관찰한** 상태다: `connected`(native 열림 + yw-app 응답 받음) "연결됨", `checking`(열림, 응답 전) "확인 중", `unavailable`(마지막 연결 실패·backoff) "연결 안 됨", `unknown`(관찰 없음: worker 재시작 직후, 요청이 없었음, 2 s 무응답) "확인 불가" — 설명은 "아직 dApp 요청이 없었습니다(설치 직후 정상). 사이트에서 “지갑 연결”을 누르면 연결됨으로 바뀝니다. 설치 전에 연 탭은 새로고침하세요."(2026-11-11 짧은 팝업에서 2026-11-10 문구 "아직 이 Chrome에서 Your Wallet 앱과 주고받은 요청이 없습니다…"를 줄였다; 이전 "아직 확인한 기록이 없습니다…"는 설치 직후 무엇을 하라는지 말하지 않았다. 팝업은 여전히 native를 열지 않는다). 상태 조회는 router를 만들지 않고 native를 열지 않는다(열면 yw-app이 자동 실행된다). background는 `port.sender.id === chrome.runtime.id`, `sender.tab` 없음, `sender.url === chrome.runtime.getURL("popup/popup.html")`일 때만 답하고 그 밖은 port를 닫는다.
- 모드 선택: 고를 수 있는 라디오 카드 3개("기본 (Your Wallet EVM)", "MetaMask처럼 보이기", "Rabby처럼 보이기"; 고른 모드가 하는 일은 그 줄 아래 캡션에 쉬운 말로 한 줄, 아래 "짧은 팝업"), 저장 결과, "모드 변경은 다음 페이지 로드부터 적용됩니다(열린 dApp 탭은 새로고침).", 위 경고. 순서는 연결 상태 카드 → EVM 카드(제목 "EVM (이더리움 등) dApp에 보이는 지갑", 앱의 체인 탭 이름과 같다) → 공통 안내(§2.13, 카드 밖 한 줄) → Solana 카드 → Bitcoin 카드. 계열마다(EVM·Solana·Bitcoin) 저장 결과 줄은 그 카드 안에(`mode-saved`·`sol-saved`·`btc-saved`), 실제 확장을 끄라는 경고는 그 계열의 모드가 `off`가 아닐 때만 보인다(`popup-core.warningShown`; `off`에서는 실제 확장과 겹칠 일이 없어 경고를 숨긴다 — 늘 세 개가 떠 있으면 정작 켰을 때 눈에 띄지 않는다). 라디오를 바꾸면 그 자리에서 경고를 보이거나 숨긴다.
- 즉시 표시(2026-11-11, "팝업이 늦게 뜬다"): 팝업은 native를 열지 않으므로 기다림은 (a) `chrome.storage.local.get` 왕복 — 그 전에는 모드 카드가 없어 팝업이 작게 열렸다가 커졌다 — 과 (b) background 상태 답 — MV3 service worker는 30 s 쉬면 멈추므로 다시 시작(모듈 3개 평가)한 뒤 답하고, 답이 없으면 `STATUS_TIMEOUT_MS = 2_000` 뒤 "확인 불가" — 였다. 이제 popup.js는 첫 `await` 전에(페이지 load 전, 즉 팝업이 열리기 전에) 지난번 모드와 마지막으로 **background가 보고한** 상태를 팝업 페이지 자신의 `localStorage`(`yourWalletPopupModesV1` = `{ evm, sol, btc }` 정확한 키·각 계열의 유효 값, `yourWalletPopupStatusV1` = 상태 단어 4개 중 하나, 2026-11-14부터 `yourWalletPopupLanguageV1` = `"ko"`·`"en"`, 그 밖은 무시)로 그 언어로 그리고, 상태 설명은 "지난번에 확인한 상태입니다. 지금 다시 확인하는 중…"으로 둔다. 그 뒤 저장소와 background 답으로 제자리 갱신한다(사용자가 그 사이 바꾼 계열은 덮어쓰지 않는다, 시간 초과·port 닫힘은 기억하지 않는다). 확장 origin 전용 저장소이고 페이지·content script는 읽을 수 없으며 비밀은 없다(모드 이름·상태 단어·언어 코드). 정본은 여전히 `chrome.storage.local`이다(content가 읽는 곳; 언어는 팝업만 읽는다): 저장소의 언어가 캐시와 다르면 그 사이 토글을 누르지 않은 한 저장소 언어로 다시 그린다.
- 짧은 팝업(2026-11-11, 두 번째 수정): 측정한 문서 높이가 1,149 px(팝업 최대 600 px)였다. 모드 카드를 한 줄에 나란히(`grid-auto-flow: column`) 두고 카드 안의 설명은 숨기며, 고른 모드의 한 줄 설명만 그 줄 아래 캡션(`mode-explain`·`sol-explain`·`btc-explain`)에 보인다(카드 구조 `label.mode` > 라디오 + 이름·설명은 그대로). 폭 360 px, 카드 여백·간격을 줄이고 안내 문구(`applyNote`·`chainNote`·상태 `unknown` 설명)를 줄여 약 700 px가 됐다. `popup.html`은 `shared.js`·`popup-core.js`·`popup.js` 세 모듈 스크립트를 나란히 적어 동시에 받는다(popup.js의 `import`와 같은 모듈 인스턴스; 이전에는 popup.js를 받은 뒤에야 나머지 둘을 받았다). 감사 규칙(모듈 스크립트만, 인라인 없음)은 그대로다.
- 모양: 데스크톱 앱([04](04-app-ui.md))과 같은 라이트 테마 하나(다크 변형 없음). 배경 `#F3F4F6`, 카드 `#FFFFFF`·테두리 1px `#E1E4E8`·모서리 8px, 글자 `#1F1F1F`, 보조 글자 `#5F6368`, 강조(선택 카드 테두리·라디오) `#0F6CBD`, 글꼴 `"Malgun Gothic", "Segoe UI", system-ui`(영어 `<html lang="en">`이면 `"Segoe UI", "Malgun Gothic"` 순서, 2026-11-15 — [14] §2)(본문 13px, 설명 12px, 제목 굵게 16px), 간격 4/8/12/16px. 상단에 앱 이름 머리글, 연결 상태는 색 알약(`connected` 성공 `#DFF6DD`/`#0E700E`, `unavailable` 고위험 `#FDE7E9`/`#A4262C`, 그 밖 정보 `#E8F1FB`/`#0F4C81`), 경고는 주의 색(`#FFF4CE`/`#7A5C00`). 원격 글꼴·이미지 없음(§2.11 검사).

**Android**(2026-12-05 A4-5, [15] §7.2·§18 102, 주인 위임 결정(2026-11-26)): 저장소 읽기(`chrome.storage.local`)가 없다. `:browser`가 브리지를 등록할 때 자산의 자리표시 `__YW_COMPAT_MODES__`(자산에 정확히 한 번)를 세 계열의 모드 낱말 `<EVM>,<Solana>,<Bitcoin>`(예: `metamask,off,off`)로 바꾸고, 브리지는 그 값을 `normalizeCompatMode`·`normalizeSolCompatMode`·`normalizeBtcCompatMode`로 읽는다 — 낱말이 셋이 아니거나 바뀌지 않은 자리표시면 셋 다 `off`. 그래서 `bridge-init`은 저장소 응답을 기다리지 않고 `bridge-claim` 바로 뒤에 간다. 등록은 WebView마다 한 번이고 바꾸지 않으므로([15] §7.2 A4-1 (1)) 모드는 그 WebView가 사는 동안 정해져 있다: 바꾼 모드는 그 뒤에 연 탭부터 적용된다(확장의 '다음 페이지 로드부터'보다 늦다). 모드를 고르는 화면은 브라우저 설정이다([15] §7.2). (2026-12-06 A4-8b, 주인 위임 결정(2026-11-26)) 그 화면은 설정 → 연결·기타 → 브라우저·정보의 카드 `앱 내 브라우저`(Android만, `PlatformFlags::in_app_browser`)의 계열마다 라디오이고, 값은 `settings.json` `browserModes`([04] §6.1)에 두며 주 프로세스가 `b_config`의 `modes`로 `:browser`에 보낸다([15] §7.4); 바꾼 모드는 그 뒤에 새로 만든 탭(WebView)부터다. (2026-12-07 android-a4 단계 검토, [15] §7.2·§18 110 (2), 주인 위임 결정(2026-11-26)) 위의 'yw-app에 가는 표시는 content가 저장소에서 읽은 값만 쓴다'는 Android에서 브리지만으로는 서지 않는다: 브리지는 페이지와 같은 world에서 돌아 페이지가 요청의 `compatMode`를 고를 수 있다. 그래서 주 프로세스의 문서 호스트가 그 값을 지금 설정(`browserModes`)의 그 계열 모드와 같을 때만 디스패처의 `context.compatMode`로 옮기고, 다르면 값만 버린다(요청은 배지 없이 그대로; -32600으로 거부하지 않는다 — 모드를 바꾸기 전에 연 탭의 요청). 배지는 그러므로 사용자가 고른 모드만 보인다.

### 2.13 Solana·Bitcoin dApp 연결 (D22·D25·D26·D27·D38: Solana 거래 서명, Bitcoin 소유 증명 전용)
목적: Solana dApp에서는 연결, 메시지 서명(Sign-In-With-Solana 포함), **사이트가 만든 거래의 서명·전송**(2026-11-12, D38, [07] §20)을 하게 한다. Bitcoin dApp에서는 **지갑 소유 증명**(연결 + 메시지 서명)만 하게 한다. PSBT 서명과 Bitcoin dApp발 전송은 없다. Bitcoin 거래 메서드는 dApp이 지갑을 찾는 데 꼭 필요한 곳에만 두고 **항상** 4200 + 고정 문구 `This wallet supports only message signing (proof of ownership) on Bitcoin.`(2026-11-14: 이전에는 한국어 `이 지갑은 Bitcoin에서 메시지 서명(소유 증명)만 지원합니다`, §5)로 거부한다(페이지 쪽에서 즉시, 와이어로 보내지 않는다. 와이어에도 그런 메서드는 없다 — §3.2 `rejected`). Solana 거래는 와이어 메서드 `sol_signTransaction`·`sol_signAllTransactions`·`sol_signAndSendTransaction`(§3.6)으로 간다. 2026-11-12 전에는 Solana 거래 메서드도 페이지에서 4200 `이 지갑은 Solana에서 메시지 서명(소유 증명)만 지원합니다`였다.

**저장과 전달**: 팝업이 `chrome.storage.local`의 `solCompatMode`(`"off"`·`"phantom"`)와 `btcCompatMode`(`"off"`·`"unisat"`·`"xverse"`)를 쓴다(EVM `compatMode`와 별개, 그 밖 값·없음은 `off`). content는 document_start에 세 키를 한 번에 읽고(`MODE_READ_TIMEOUT_MS`, 실패는 셋 다 `off`) `bridge-init`의 `solCompatMode`·`btcCompatMode`로 넘긴다. content→bg `request`의 `compatMode`는 **메서드 계열의** 모드다: `eth_*` 등은 `metamask`·`rabby`, `sol_*`는 `phantom`, `btc_*`는 `unisat`·`xverse`(그 계열이 `off`면 키 없음). 다른 계열의 모드가 붙은 content 메시지는 형식 오류, yw-app은 -32600(§6.1).

| 계열·모드 | 페이지에 보이는 것 |
|---|---|
| Solana `off`(기본) | Wallet Standard 지갑 하나(이름 `Your Wallet (Solana)`, 2026-11-11 전 `Your Wallet`)만 등록. `window.phantom`·`window.solana` 없음. 이름을 EVM 알림(지금 `Your Wallet (EVM)`, 2026-11-11 전 `Your Wallet`)과 다르게 둔 이유: 여러 체인 dApp은 같은 이름의 EVM·Solana 지갑을 한 항목으로 합친다 — Uniswap은 소문자로 바꾸고 끝의 " wallet"을 떼어 비교하고(`apps/web/src/connection/connectors/multiplatform.ts` `normalizeWalletName`, `accounts/provider.tsx` `deduplicationId`), 합친 항목을 누르면 EVM 연결 뒤 Solana 연결을 이어 한다(`services/multiplatformConnectionService.ts`, EVM이 거절·이미 연결 등으로 `connected: false`여도 Solana로 넘어감). 그래서 "Your Wallet"이 Solana 연결 창으로 이어졌다. 이제 "Your Wallet (EVM)"(2026-11-11 전 "Your Wallet")과 "Your Wallet (Solana)"는 따로 보인다 |
| Solana `phantom` | Wallet Standard 지갑 이름 `Phantom`(아이콘은 우리 PNG, Phantom 로고를 쓰지 않는다) + `window.phantom.solana`(접근자로 차지·재차지, `window.ethereum` 호환 모드와 같은 규칙 §2.12) + `window.solana`(없을 때만 데이터 속성) |
| Bitcoin `off`(기본) | **아무것도 주입하지 않는다**(Bitcoin dApp 지원은 호환 모드에서만). content의 `ContentBridge`도 이 문서의 `btc_*` 요청을 와이어로 보내지 않고 즉시 4200 `Unsupported method.`로 답한다(페이지가 채널 메시지를 직접 만들어도 같다). Solana `off`는 `Your Wallet (Solana)` 지갑을 등록하므로 `sol_*`는 그대로 보낸다 |
| Bitcoin `unisat` | `window.unisat`(접근자로 차지·재차지) |
| Bitcoin `xverse` | `window.XverseProviders.BitcoinProvider`(차지·재차지) + `window.BitcoinProvider`(없을 때만) + `window.btc_providers`(WBIP004) 항목 `{ id: "XverseProviders.BitcoinProvider", name: "Xverse Wallet", icon: <우리 PNG>, methods }`(같은 id 항목이 있으면 교체) |

Wallet Standard에는 숨기기가 없다: 실제 Phantom이 켜져 있으면 `Phantom` 이름 지갑이 둘 보일 수 있다. 팝업 경고: `Phantom처럼 보이기를 쓸 때는 실제 Phantom 확장을 꺼 두세요. Solana 지갑 목록(Wallet Standard)에서는 실제 Phantom을 숨길 수 없어 두 지갑이 함께 보일 수 있습니다.` Bitcoin: `UniSat·Xverse처럼 보이기를 쓸 때는 실제 UniSat·Xverse 확장을 꺼 두세요. 켜져 있으면 dApp이 그 지갑에 연결될 수 있습니다.` 공통 안내(2026-11-12, `popup-core.js` `chainNote`): `Bitcoin은 연결과 메시지 서명만 됩니다. Solana는 거래 서명·전송도 됩니다.` 그 전에는 `이 지갑은 Solana·Bitcoin에서 연결과 메시지 서명(소유 증명)만 지원합니다. 거래 서명과 전송은 할 수 없습니다.`였다.

**Wallet Standard 지갑**(`provider-main.js`, 모드가 정해질 때 등록): `wallet-standard:register-wallet` 이벤트(`detail` = `({ register }) => register(wallet)`)를 한 번 보내고, `wallet-standard:app-ready`에는 그때마다 `detail.register(wallet)`로 답한다(모드 확정 전에 온 것은 확정 때 답한다, 최대 16개). `wallet = { version: "1.0.0", name, icon, chains: ["solana:mainnet","solana:devnet"], features, accounts }`(동결, `name`·`accounts`는 getter). 계정 `{ address, publicKey(32바이트 사본), chains, features: ["solana:signMessage","solana:signIn","solana:signTransaction","solana:signAndSendTransaction"] }`(`solana:signAndSendTransaction`은 2026-11-12).

| feature | 동작 |
|---|---|
| `standard:connect` `{ silent? }` | `sol_connect`(`silent` → `onlyIfTrusted`). silent 실패는 `{ accounts: [] }`, 그 밖 실패는 거부 |
| `standard:disconnect` | `sol_disconnect` 후 계정 비움 |
| `standard:events` `on("change", fn)` | 계정 변화마다 `fn({ accounts })`, 해제 함수 반환 |
| `solana:signMessage` `(...inputs)` | 입력마다 `account`가 현재 계정이어야 함(아니면 4100, 와이어 없음) → `sol_signMessage` → `{ signedMessage, signature(64B), signatureType: "ed25519" }` |
| `solana:signIn` `(...inputs)` | 연결 전이면 먼저 `sol_connect`(창) → `sol_signIn` → `{ account, signedMessage(앱이 만든 바이트), signature, signatureType }` |
| `solana:signTransaction` v1.0.0 `supportedTransactionVersions: ["legacy", 0]` | `signTransaction(...inputs)`(2026-11-12, 전에는 항상 4200). 입력 0개 → `[]`, 33개 이상 → -32602(와이어 없음). 입력마다 `account`가 현재 계정이어야 하고(아니면 4100, 와이어 없음), `chain`은 없거나(`undefined`·`null` 포함) `solana:mainnet`·`solana:devnet`이며 입력끼리 섞이면 -32602, `transaction`은 `Uint8Array`(≤ 1,232 B, 서명 배치 `shortvec(n ≥ 1) ‖ 64n ‖ 메시지`가 맞아야 함, 아니면 -32602), `options`는 무시한다(와이어에 넣지 않는다). 1개 → `sol_signTransaction`, N개 → `sol_signAllTransactions` 한 번(창 하나·승인 하나). 결과 `[{ signedTransaction: Uint8Array }]`(입력 순서). 앱 응답은 provider가 다시 확인한다: 길이·서명 배치가 같고, 서명 영역 밖 바이트가 같고, 바뀐 바이트가 모두 64바이트 슬롯 **하나** 안에 있어야 한다. 아니면 -32603 |
| `solana:signAndSendTransaction` v1.0.0 `supportedTransactionVersions: ["legacy", 0]` | 2026-11-12 신규. 입력 검증은 `signTransaction`과 같고 모든 입력을 먼저 검증한 뒤 **순서대로 하나씩** `sol_signAndSendTransaction`을 보낸다(여러 건 와이어 메서드는 없다). `options`는 아는 키만 읽는다: `skipPreflight`(boolean, 아니면 -32602), `preflightCommitment`(별칭 `recent→processed`, `single`·`singleGossip→confirmed`, `root`·`max→finalized`, 모르는 값은 버림), `minContextSlot`(0 이상 안전 정수, 아니면 -32602). `undefined`·`null`은 없는 것으로 보고, `maxRetries`·`commitment`·`mode`를 포함한 그 밖 키는 무시한다. 결과 `[{ signature: Uint8Array(64) }]`(서명 0번 = 거래 ID). 모든 전송은 입력을 검증한 그 계정의 `publicKey`로 보낸다: 앞 전송의 창이 열린 동안 계정이 바뀌거나 끊기면 다음 거래는 보내지 않고 4100이다(다른 키로 같은 바이트를 보내지 않는다). 중간 입력이 실패하면(이 4100 포함) 이미 보낸 거래의 서명을 `data: { signatures: [base58…] }`에 담아 그 오류로 거부한다 |

**Phantom shim** `window.phantom.solana`(멤버는 쓰기·재구성 불가): `isPhantom: true`, `publicKey`(getter, PublicKey 유사 객체 `{ toBase58, toString, toJSON, toBytes, toBuffer, equals }` 또는 `null`), `isConnected`, `connect({ onlyIfTrusted }?)` → `{ publicKey }`(`onlyIfTrusted`이고 연결 안 됨 → 4001, 창 없음), `disconnect()`, `signMessage(Uint8Array, display?)` → `{ signature, publicKey }`(연결 전 4100, `display`는 무시 — 표시는 앱이 정한다), `signIn(input?)` → `{ address: PublicKey, signedMessage, signature }`, `request({ method: "connect"|"disconnect"|"signMessage"|"signIn", params })`, 이벤트 `on`/`addListener`/`off`/`removeListener`/`removeAllListeners`(`connect`·`disconnect`·`accountChanged`). 거래(2026-11-12, 전에는 모두 4200): `signTransaction(tx)` → 페이지의 거래 클래스 인스턴스(`tx.constructor.deserialize`·`.from`으로 다시 만든다, 못 하면 -32603). `tx`가 `Uint8Array`류면 바이트 그대로, 아니면 `version`이 있으면 `tx.serialize()`, 없으면(legacy) `tx.serialize({ requireAllSignatures: false, verifySignatures: false })`(던지면 -32602, 와이어 없음). provider는 `addSignature`를 부르지 않는다. getter는 모두 `try` 안에서 읽는다. `signAllTransactions(txs)` → 같은 방식으로 승인 하나(`sol_signAllTransactions`). `signAndSendTransaction(tx, opts?)` → `{ signature: base58, publicKey: base58 }`(옵션은 Wallet Standard와 같은 규칙). `signAndSendAllTransactions(txs, opts?)` → 순서대로 하나씩, 모두 시작할 때의 계정으로, `{ signatures: [base58…], publicKey }`(중간 실패·계정 변경 4100은 `data.signatures`). 연결 전이면 4100(와이어 없음). `request({ method, params })`는 `connect`·`disconnect`·`signMessage`·`signIn`에 더해 `signTransaction`·`signAllTransactions`·`signAndSendTransaction`·`signAndSendAllTransactions`(`params.transaction(s)`)를 받는다. **폐기된 `message` 형식**(`params: { message: base58 }`, `signAllTransactions`는 `params: { messages: [base58…] }`, 전송은 `params.options`도)도 받는다: provider가 base58을 풀어(≤ 1,232 B) 필요 서명 수 `required` = `msg[0]`(v0이면 `msg[1]`, ≤ 127, 아니면 -32602)로 `shortvec(required) ‖ 64·required 0바이트 ‖ message`를 만들어 같은 와이어 메서드를 부른다. 결과는 `signTransaction` → `{ publicKey, signature: base58(우리 서명) }`, `signAllTransactions` → `{ publicKey, signatures }`, `signAndSendTransaction` → `{ publicKey, signature: base58(서명 0번) }`. 그 밖 `request` 메서드 → 4200(중립 문구).

**UniSat shim** `window.unisat`: `requestAccounts()` → `btc_requestAccounts [{ purposes: ["any"] }]` → 주소 배열, `getAccounts()`, `getNetwork()`(`"livenet"`·`"testnet"`), `getChain()`(`{ enum: "BITCOIN_MAINNET"|"BITCOIN_TESTNET4", name, network }`), `switchNetwork(n)`·`switchChain(c)`(현재 설정과 같을 때만 성공, 아니면 4200 `The Bitcoin network can only be changed in the Your Wallet app settings.` — 2026-11-14: 이전에는 한국어 `Bitcoin 네트워크는 Your Wallet 앱 설정에서만 바꿀 수 있습니다`, §5), `getPublicKey()`, `signMessage(msg: string, type = "ecdsa"|"bip322-simple")` → base64 서명, `on`/`removeListener`(`accountsChanged`·`networkChanged`). `signPsbt`·`signPsbts`·`pushPsbt`·`pushTx`·`sendBitcoin`·`sendInscription`·`inscribeTransfer`·`sendRunes`·`getBalance`·`getInscriptions` → 4200.

**Xverse shim**(sats-connect `request(method, params)`, 2026-10-31 `secretkeylabs/sats-connect-core` 소스로 형태 확인): 결과는 JSON-RPC 2.0 객체 `{ jsonrpc: "2.0", id: <문자열>, result }` 또는 `{ jsonrpc, id, error: { code, message } }`. `getInfo` → `{ version: "1.0.0", methods, supports: [] }`. `getAccounts { purposes }`·`wallet_connect { addresses? }`(기본 `["payment","ordinals"]`) → `btc_requestAccounts`(목적은 `payment`·`ordinals`만 남기고 `stacks` 등은 버림, 남는 것이 없으면 -32602) → 주소 객체 `{ address, publicKey, purpose, addressType, walletType: "software" }`(P2TR은 x-only 64 hex). `wallet_connect`·`wallet_getAccount`는 `{ id: "your-wallet", addresses, walletType, network }`, `wallet_getNetwork` → `{ bitcoin: { name: "Mainnet"|"Testnet4" }, stacks, spark }`, `wallet_disconnect`·`wallet_renouncePermissions` → `btc_disconnect`. `signMessage { address, message, protocol?: "ECDSA"|"BIP322" }` → `{ signature, messageHash, address, protocol }`. 그 밖(`signPsbt`·`sendTransfer`·`runes_*`·`ord_*` 등) → 오류 -32001(`METHOD_NOT_SUPPORTED`) + 위 문구. 오류 코드 변환: 4001 → -32000(`USER_REJECTION`), 4100 → -32002(`ACCESS_DENIED`), 4200 → -32001, -32602·-32600 그대로, 그 밖 -32603. `addListener(eventName, cb)`와 `addListener({ eventName, cb })` 모두 해제 함수 반환(`accountChange`·`networkChange`·`disconnect`). JWT 기반 구 API(`connect(jwt)`·`signMessage(jwt)` 등)는 거부.

**이벤트**: yw-app이 `solAccountsChanged`(payload: base58 공개키 0–1개)와 `btcAccountsChanged`(주소 0–2개)를 보낸다(§4.9, §6.1). shim은 이것으로 계정을 갱신한다: 빈 배열이면 Phantom `disconnect`, Wallet Standard `change { accounts: [] }`, UniSat `accountsChanged([])`, Xverse `disconnect`.

---

## 3. 메서드 허용 목록
- **기본 모드 이름에 체인 표시**(2026-11-11, 사용자 요청): 기본 모드의 EIP-6963 이름은 `Your Wallet (EVM)`, Wallet Standard 이름은 `Your Wallet (Solana)`다 — EVM·Solana를 함께 지원하는 dApp 목록에서 어느 쪽인지 바로 보인다. rdns·아이콘은 그대로. 팝업의 기본 모드 이름은 "기본 (Your Wallet EVM)"·"기본 (Your Wallet Solana)".
### 3.1 허용 메서드 (40개 = 아래 27개 + §3.6의 Solana·Bitcoin 13개, 정본: JS `shared.js METHOD_ROUTE`, Rust `yw_core::policy::Method`)
`route`는 봉투 v1의 `"permission" | "read" | "signing"`이다. `permission`은 RPC 없이 yw-app이 답하는 메서드를 뜻한다.

| 메서드 | route | 연결 필요 | 동작 | 결과 |
|---|---|---|---|---|
| `eth_requestAccounts` | permission | — | §4.2 연결 흐름. 이미 연결·잠금 해제 상태면 창 없이 반환 | 계정 배열 |
| `eth_accounts` | permission | — | 연결·잠금 해제 상태면 grant 계정, 아니면 `[]` | 계정 배열 |
| `eth_chainId` | permission | — | origin 체인(§4.3) | 정규 hex(`0x` + 앞자리 0 없는 소문자, 예 `"0x1"`·`"0xaa36a7"`·`"0x3e7"`) |
| `net_version` | permission | — | origin 체인 10진 | 10진 문자열(예 `"1"`·`"11155111"`·`"999"`) |
| `wallet_switchEthereumChain` | permission | — | 등록된 EVM 체인(§4.3: 내장 7개 + 사용자 추가)이면 origin 체인 변경(창 없음). 미등록 4902, `RpcMismatch`로 차단된 체인 4901 | `null` |
| `wallet_requestPermissions` | permission | — | 연결 여부와 무관하게 연결 창을 띄움(계정 재선택) | EIP-2255 권한 배열 |
| `wallet_getPermissions` | permission | — | 연결·잠금 해제면 권한 1개, 아니면 `[]` | 권한 배열 |
| `wallet_revokePermissions` | permission | — | grant 삭제(§4.5) | `null` |
| `web3_clientVersion` | permission | — | 정적 | `"YourWallet/" + CARGO_PKG_VERSION`(yw-app) |
| `eth_blockNumber` `eth_call` `eth_estimateGas` `eth_feeHistory` `eth_gasPrice` `eth_maxPriorityFeePerGas` `eth_getBalance` `eth_getBlockByHash` `eth_getBlockByNumber` `eth_getCode` `eth_getLogs` `eth_getStorageAt` `eth_getTransactionByHash` `eth_getTransactionCount` `eth_getTransactionReceipt` | read | 아니오 | §3.5 RPC 전달 | RPC 결과 |
| `eth_sendTransaction` | signing | 예(`from`이 grant 계정) | [03](03-evm.md) 검증·시뮬레이션·승인·서명·브로드캐스트. 시뮬레이션 실패·미지원은 승인 창 경고만 바꾸고 응답 코드는 바꾸지 않는다(D15–D16, §5) | tx hash(소문자 0x+64) |
| `personal_sign` | signing | 예 | [03](03-evm.md) D18 표시·승인 | 서명 0x+130 hex(`r‖s‖v`, `v ∈ {0x1b,0x1c}`) |
| `eth_signTypedData_v4` | signing | 예 | [03](03-evm.md) D17 표시·승인 | 서명(같은 형식) |

EIP-2255 권한 객체: `{ "invoker": "<origin>", "parentCapability": "eth_accounts", "caveats": [{ "type": "restrictReturnedAccounts", "value": [<계정>…] }], "date": <granted_at_unix_ms> }`.

### 3.2 명시적 거부 (4200 "Unsupported method.")
허용 표에 없는 모든 메서드는 4200이다. 아래는 골든 파일의 `rejected` 목록으로 양쪽 테스트가 "허용 표에 없음"을 확인한다:

`btc_signPsbt`, `btc_sendBitcoin`, `btc_pushTx`, `btc_sendTransfer`(Bitcoin은 메시지 서명만, §3.6; Solana 거래 메서드 세 개는 2026-11-12에 §3.6 허용으로 옮겼다), `eth_sign`, `eth_signTransaction`, `eth_sendRawTransaction`, `eth_signTypedData`, `eth_signTypedData_v1`, `eth_signTypedData_v3`, `wallet_addEthereumChain`, `wallet_watchAsset`, `wallet_getCapabilities`, `wallet_sendCalls`, `wallet_getCallsStatus`, `wallet_showCallsStatus`, `wallet_registerOnboarding`, `wallet_scanQRCode`, `eth_subscribe`, `eth_unsubscribe`, `eth_newFilter`, `eth_newBlockFilter`, `eth_newPendingTransactionFilter`, `eth_getFilterChanges`, `eth_getFilterLogs`, `eth_uninstallFilter`, `eth_coinbase`, `eth_getEncryptionPublicKey`, `eth_decrypt`, `personal_ecRecover`, `personal_unlockAccount`, `personal_sendTransaction`, `eth_getProof`, `debug_traceCall`, `eth_simulateV1`.

`eth_coinbase`는 계정 노출 경로를 줄이기 위해 지원하지 않는다. `wallet_addEthereumChain`은 D14에 따라 params와 무관하게(이미 등록된 체인이어도) 4200이다. 체인 추가는 yw-app 설정([04](04-app-ui.md) §6.1 `evmChains`)에서만 한다. dApp이 4902를 받은 뒤 이어 부르는 `wallet_addEthereumChain`도 4200이며 레지스트리는 바뀌지 않는다.

### 3.3 공통 값 규칙 (yw-engine `browser/params.rs`(2026-11-17 S2 E3 전 yw-app), `archive/spec-v2.4:crates/broker/src/params.rs:186-240`을 고쳐 이식)
| 값 | 허용 | 정규화(RPC 전달·내부 표현) | 거부 |
|---|---|---|---|
| address | `0x` + 40 hex. 전부 소문자, 전부 대문자, 또는 EIP-55 체크섬이 맞는 대소문자 혼합 | 20바이트, 출력은 소문자 | `0X` 접두사, 길이 오류, 혼합 대소문자 체크섬 불일치 |
| quantity | `0x` + 1–64 hex, 대소문자 무관, 앞자리 0 허용 | 앞자리 0 제거 소문자(`"0x0"` 포함) | `"0x"`, `0X` 접두사, 65자리 이상, JSON 숫자(call·tx 객체의 `chainId`만 예외, 아래), 음수 |
| u64 quantity | quantity이면서 값 ≤ 2^64−1 | 동일 | 초과 |
| data | `0x` + 짝수 길이 hex, 대소문자 무관, `"0x"` 허용 | 소문자 바이트 | 홀수 길이 |
| hash32 | `0x` + 64 hex, 대소문자 무관 | 소문자 | 그 밖 |
| block tag | `latest` `earliest` `pending` `safe` `finalized` 또는 u64 quantity | 동일 | 그 밖 |
| block ref(EIP-1898) | block tag, `{ "blockNumber": q }`, `{ "blockHash": h }`, `{ "blockHash": h, "requireCanonical": bool }` (정확한 키) | 동일 구조 | 그 밖 |

EIP-55 판정과 주소 파싱은 yw-core 함수를 쓴다(이름은 [03](03-evm.md)이 정한다). 모든 파라미터 오류는 -32602 "Invalid params."다. 단, `eth_sendTransaction`은 창 없이 거부할 때 깨진 규칙을 밝힌다(§5 `InvalidTxParams`, 2026-11-11: dApp 콘솔에 `Invalid params: gas exceeds 16777216.` 같은 고정 문구, 앱 로그 `request.error`에 `rule=gas_cap` 같은 단어. 요청의 값은 어느 쪽에도 넣지 않는다).

**call 객체**(read용): 키는 `from to gas gasLimit gasPrice maxFeePerGas maxPriorityFeePerGas value data input nonce type chainId accessList`의 부분집합. 모두 선택이고 `to`는 `null`·생략 가능(배포 추정). `gasLimit`은 `gas`의 별칭이다(2026-11-11, ethers v5 이름·MetaMask와 같음): 둘 다 있으면 값이 같아야 하고, 전달은 `gas`로만 한다. `chainId`는 u64 quantity 또는 JSON 정수(ethers v5 `chainId: number`를 Uniswap이 그대로 보냄)이고 전달은 quantity다. `data`와 `input`이 둘 다 있으면 바이트가 같아야 하며 하나(`input`)로 합친다. `data` ≤ 131,072 B. `accessList`는 ≤ 256 항목, 각 `{ address, storageKeys: hash32[] ≤ 256 }`(정확한 키). 그 밖 키(`authorizationList`, `blobVersionedHashes`, `blobs` 등)는 거부.

**tx 객체**(`eth_sendTransaction`): 키·값 의미의 정본은 [03](03-evm.md) §3.2다. 요약: call 객체 규칙에 더해 `from` 필수이고 grant 계정이어야 한다(아니면 4100). `to` 필수·non-null(D19). `type`은 생략·`0x0`·`0x2`만(앞자리 0 `0x00`·`0x02` 포함). `gas`(또는 `gasLimit`) ≤ 16,777,216(D20). `chainId`가 있으면 origin 체인과 같아야 한다. `gasPrice`·`maxFeePerGas`·`maxPriorityFeePerGas`는 quantity 형식만 검사하고 값은 버린다(조합 규칙 없음, [03] §3.2, D20). `nonce` 의미 검사와 가스 한도 계산은 [03]이 한다.

### 3.4 메서드별 파라미터
| 메서드 | params(배열, 정확한 길이) | 추가 규칙 |
|---|---|---|
| `eth_requestAccounts` `eth_accounts` `eth_chainId` `net_version` `wallet_getPermissions` `web3_clientVersion` `eth_blockNumber` `eth_gasPrice` `eth_maxPriorityFeePerGas` | `[]` | — |
| `wallet_switchEthereumChain` | `[{ "chainId": u64q }]` | 정확한 키(형식 위반 -32602). 형식이 맞으면 §4.3 판정: 미등록(0 포함) → 4902, `RpcMismatch` → 4901 |
| `wallet_requestPermissions` `wallet_revokePermissions` | `[{ "eth_accounts": {} }]` | 정확한 키, 값은 빈 객체 |
| `eth_getBalance` `eth_getCode` `eth_getTransactionCount` | `[address]` 또는 `[address, blockRef]` | 생략 시 `"latest"` |
| `eth_getStorageAt` | `[address, slot]` 또는 `[address, slot, blockRef]` | slot은 quantity(1–64 hex, 앞자리 0 허용) |
| `eth_call` `eth_estimateGas` | `[call]` 또는 `[call, blockRef]` | 3번째 인자(state override) 거부 |
| `eth_feeHistory` | `[count, newest]` 또는 `[count, newest, percentiles]` | count는 u64q 또는 JSON 정수, 1–1024. newest는 block tag. percentiles ≤ 100개, 0–100 실수, 엄격 증가 |
| `eth_getBlockByHash` | `[hash32, bool]` | — |
| `eth_getBlockByNumber` | `[blockTag, bool]` | 1898 객체 불가 |
| `eth_getTransactionByHash` `eth_getTransactionReceipt` | `[hash32]` | — |
| `eth_getLogs` | `[filter]` | 아래 |
| `eth_sendTransaction` | `[tx]` | §3.3 |
| `personal_sign` | `[message, address]` 또는 `[message, address, password]` | message가 `^0x([0-9a-fA-F]{2})*$`면 hex 바이트, 아니면 문자열의 UTF-8 바이트. ≤ 65,536 B. address는 grant 계정(아니면 4100). 순서가 뒤바뀐 `[address, message]`는 거부(-32602). message 자리가 주소 모양(`0x` + 40 hex, 대소문자 무관)이면 순서를 구분할 수 없으므로 뒤바뀐 것으로 보고 거부한다(보안 검토 L11: `[A0, A1]`이 A0의 20바이트를 A1로 서명하는 일이 없다). 19·21바이트 hex는 해당 없음. 세 번째 원소(web3.js `personal.sign`의 password 자리, 2026-11-10)는 `null`·문자열·객체일 때 읽지도 남기지도 않고 무시한다(MetaMask와 같음). 그 밖의 타입이나 네 번째 원소는 -32602 |
| `eth_signTypedData_v4` | `[address, typedData]` | typedData는 JSON 문자열(≤ 131,072 B, `REQUEST_LIMITS`로 엄격 파싱, 객체여야 함) 또는 객체. 최상위 키는 정확히 `types primaryType domain message`. 정규 직렬화 ≤ 131,072 B. address는 grant 계정. domain·스키마 규칙(D17)은 [03](03-evm.md) |

`eth_getLogs` filter: 키는 `fromBlock toBlock blockHash address topics`의 부분집합. `blockHash`가 있으면 `fromBlock`·`toBlock` 금지. `fromBlock`·`toBlock`은 u64 quantity 또는 `latest` `safe` `finalized`(생략은 `latest`). `pending`은 거부하고, `earliest`도 거부한다(`blockHash` 없이 `fromBlock: "earliest"`로 0번 블록부터 훑는 경로 차단). 모두 -32602. `address`는 주소 하나 또는 1–32개 배열. `topics`는 ≤ 4개, 각 항목은 `null`, hash32, 또는 hash32 1–32개 배열. 결과 크기는 §3.5가 제한한다.

범위 규칙(`MAX_LOGS_BLOCK_RANGE = 10,000`, `blockHash`가 없을 때, 위반은 -32602):

| 경계 | 검사 | 시점 |
|---|---|---|
| 둘 다 숫자 | `from ≤ to`이고 `to − from ≤ 10,000` | §6.2 9단계(파라미터 검증) |
| 둘 다 태그(생략 포함) | 범위 0으로 보고 통과. `eth_blockNumber` 조회 없음 | 〃 |
| 한쪽만 태그 | 태그를 B로 바꾼 뒤 `to.saturating_sub(from) ≤ 10,000`. 캐시가 최대 12 s 늦을 수 있으므로 `from ≤ to`는 검사하지 않는다(B보다 큰 숫자 `fromBlock`은 RPC가 처리) | read 워커가 전달 직전(reader 스레드는 RPC를 기다리지 않는다, §8.4) |

- B = origin 체인의 캐시된 `eth_blockNumber` 값. 캐시는 체인별 `(값, 수신 시각 time::monotonic_ms)`이고 그 체인으로 성공한 `eth_blockNumber` 응답(지갑 자체 조회와 dApp read 전달 모두)으로 갱신한다. 캐시가 없거나 `LOGS_BLOCK_CACHE_MS = 12,000`보다 오래되면 같은 엔드포인트로 `eth_blockNumber`를 먼저 호출한다(실패·형식 오류는 §3.5와 같이 4901).
- `latest`·`safe`·`finalized`는 모두 B로 본다. `safe`·`finalized`의 실제 값은 B 이하이므로 `fromBlock`에 쓰이면 범위를 작게 잡는다(정상 상태 차이는 수십 블록, 결과 크기는 §3.5 상한이 막는다).
- 범위 검사에 통과하면 원 params를 태그 그대로 전달한다(태그를 숫자로 바꿔 보내면 `safe`·`finalized`의 의미가 바뀐다).

이식 메모: `archive/spec-v2.4:crates/broker/src/params.rs:105-671`의 스키마를 기준으로 하고 `:186-240,415-663`의 버그 8개를 고친다(EIP-55, 대문자·앞자리 0 quantity, `to` 없는 read, personal_sign UTF-8, typedData 객체, EIP-1898, `data`=`input` 허용, 한쪽만 있는 getLogs 범위). `wallet_addEthereumChain`·`wallet_watchAsset`·`wallet_getCapabilities` 스키마는 버린다.

### 3.5 read 전달
- origin 체인(§4.3, 내장·사용자 체인 공통)의 RPC 엔드포인트([03] §1.4 `endpoint(chain)` = 그 체인의 `apikeys.dpapi` `rpc:eip155:<chainId>` URL. 공급자 템플릿은 설정 저장 때 이 URL을 만들 뿐이고 다른 URL로 대체하지 않는다. D13–D14, spec.md §4.3, [04] §6.3)로 정규화한 params를 그대로 보낸다. 다른 체인의 엔드포인트로 대신 보내지 않는다. RPC 클라이언트(WinHTTP, 시간 제한, 응답 바이트 상한)는 [03](03-evm.md)/[04](04-app-ui.md)의 것을 쓴다. 동시 실행 4개(§8.4).
- 성공: `result`를 yw-json으로 파싱한 값 그대로 반환. `checkJson` 기준 `RESPONSE_LIMITS`를 넘거나 직렬화 크기 > 1,044,480 B(1 MiB − 4 KiB)면 -32603 "Response too large.".
- RPC 엔드포인트 없음(`endpoint(chain)` 없음: 그 체인의 `rpc:eip155:<chainId>` URL이 저장되지 않음), 체인 상태 `RpcMismatch`·`Unverified`([03] §1.4), 연결·TLS·시간 초과·HTTP 비-2xx(429 제외)·JSON 오류 → 4901 "Chain RPC is unavailable.". HTTP 429 → -32005 "Rate limit exceeded.".
- 상위 JSON-RPC `error` 전달(revert 데이터를 dApp이 해석하도록): code가 `3`, −32099…−32000, −32600…−32603이면 유지하고 그 밖은 −32603. message는 0x20–0x7E 문자 1–256자면 유지, 아니면 `"RPC error."`. data는 `^0x([0-9a-fA-F]{2})*$`이고 ≤ 131,074자인 문자열이면 소문자로 유지, 아니면 생략. 이 문자열은 dApp에만 가고 yw-app 화면에는 표시하지 않는다.

### 3.6 Solana·Bitcoin 메서드 (Solana 연결·메시지·거래 서명, Bitcoin 연결·메시지 서명, D25–D27·D38)
13개. Bitcoin 거래·PSBT 메서드는 없다(§3.2 `rejected`의 `btc_signPsbt`·`btc_sendBitcoin`·`btc_pushTx`·`btc_sendTransfer`, 페이지 shim은 §2.13대로 4200). Solana 거래 메서드 세 개(2026-11-12)는 `signing` route다. 여러 거래를 보내는 와이어 메서드(`sol_signAndSendAllTransactions`)는 없다(provider의 순차 반복, §2.13). 이름은 `^[A-Za-z0-9_]{1,96}$`.

| 메서드 | route | params(정확한 키) | 동작 | 결과 |
|---|---|---|---|---|
| `sol_connect` | permission | `[]` 또는 `[{ "onlyIfTrusted"?: bool }]` | 연결·잠금 해제면 창 없이 반환. `onlyIfTrusted`이고 미연결 → 4001(창 없음). 그 밖은 연결 창(Solana 계정 1개 선택, §4.9) | `{ "publicKey": base58 }` |
| `sol_disconnect` | permission | `[]` | 잠금 해제면 Solana grant 삭제 + `solAccountsChanged([])`. 잠김(`Locked`·`Starting`)이면 (origin, 계열)을 메모리에 기억했다가 잠금 해제 때 grant를 읽은 직후·계정 이벤트 전에 지우고 meta에 쓴다(§4.9) | `null` |
| `sol_accounts` | permission | `[]` | 연결·잠금 해제면 `[base58]`, 아니면 `[]` | 배열 |
| `sol_signMessage` | signing | `[{ "publicKey": base58, "message": hex }]`(≤ 65,536 B) | grant 계정이어야 함(4100). 승인 창([07] §19) | `{ "publicKey", "signature": hex(64B) }` |
| `sol_signIn` | signing | `[{ "publicKey": base58, "input": SolanaSignInInput }]` | `input` 키는 `domain address statement uri version chainId nonce issuedAt expirationTime notBefore requestId resources`의 부분집합(그 밖 키, 예 `useOffchainMessage` → -32602), 문자열 ≤ 1,024 B·제어 문자 없음, `resources` ≤ 32개. 빈 문자열은 없는 것으로 본다. 디스패처가 빠진 `domain`(origin의 `host[:port]`)·`address`(계정)를 채우고 [07] §19.4의 텍스트를 만든다(≤ 64 KiB) | `{ "publicKey", "signature", "signedMessage": hex }` |
| `sol_signTransaction` | signing | `[{ "publicKey": base58, "transaction": hex, "chain"?: "solana:mainnet"\|"solana:devnet" }]` | grant 계정이어야 함(4100). 엔드포인트가 없으면 4901. `transaction`은 소문자로 바꾼 16진수 ≤ 2,464자이고 [07] §20.2 파서를 통과하며 `publicKey`가 서명자 슬롯 하나에 있어야 한다(아니면 -32602). `chain`이 있으면 settings 클러스터와 같아야 한다(-32602; grant가 있는 origin에만 바로 답하고, 없으면 4100 — 클러스터를 알려 주지 않는다). 요청은 `chain`(없으면 도착 때의 클러스터)에 묶여(`SiteKind::SolTx.cluster`) 기다리는 동안 클러스터가 바뀌면 preflight에서 -32602, 미리보기 중이면 창이 E-RPC-006으로 실패한다(2026-11-13). 승인 창([07] §20, 서명만) | `{ "publicKey", "signedTransaction": hex }` |
| `sol_signAllTransactions` | signing | `[{ "publicKey", "transactions": [hex] (1..=32), "chain"? }]` | `sol_signTransaction`과 같은 규칙을 거래마다. 창 하나·승인 하나 | `{ "publicKey", "signedTransactions": [hex] }`(같은 순서·개수) |
| `sol_signAndSendTransaction` | signing | `[{ "publicKey", "transaction": hex, "chain"?, "options"?: { "skipPreflight"?: bool, "preflightCommitment"?: "processed"\|"confirmed"\|"finalized", "minContextSlot"?: u64 } }]` | `sol_signTransaction` 규칙에 더해: 우리 것이 아닌 필요 서명 슬롯이 모두 0이 아니고, durable nonce 거래가 아니어야 한다(-32602). `options`는 정확한 키(위 세 개의 부분집합), `minContextSlot`은 JSON 정수 ≤ 2^53−1. (클러스터, 서명 계정)의 Pending dApp 기록이 16건이거나 저널 전체 Pending dApp 기록이 32건이면 -32002. 승인 창([07] §20, 서명 후 전송) → 저널 → 첫 전송 라운드 뒤 응답 | `{ "publicKey", "signature": hex(64B) }`(서명 0번 = 거래 ID) |
| `btc_requestAccounts` | permission | `[{ "purposes": [...] }]` — `payment`·`ordinals` 1–2개(중복 없음) 또는 `["any"]`(UniSat) | 잠금 해제 grant가 요청 목적을 모두 갖고 있으면 창 없이 반환(요청 목적만). 그 밖은 연결 창(목적마다 주소 1개, §4.9) | `[{ "address", "publicKey": hex, "purpose", "addressType": "p2pkh"|"p2sh"|"p2wpkh"|"p2tr" }]` |
| `btc_getAccounts` | permission | `[]` | 잠금 해제 grant(설정 네트워크와 같은 네트워크)의 주소, 아니면 `[]` | 같은 형식 |
| `btc_disconnect` | permission | `[]` | `sol_disconnect`와 같은 규칙(`btcAccountsChanged([])`) | `null` |
| `btc_getNetwork` | permission | `[]` | settings Bitcoin 네트워크 | `"mainnet"` 또는 `"testnet4"` |
| `btc_signMessage` | signing | `[{ "address", "message": UTF-8 문자열 ≤ 65,536 B, "protocol"?: "ecdsa"|"bip322" }]` | grant 주소여야 함(4100). bech32·bech32m 주소(`bc1`·`tb1`·`bcrt1`)는 소문자로 바꿔 대조한다(BIP173이 전체 대문자를 허용, 대소문자 섞임은 -32602), base58은 그대로(보안 검토 L13). `protocol` 생략 = 주소 형식 기본값(P2TR → `bip322`, 그 밖 `ecdsa`). 주소 형식이 그 방식을 못 쓰면(P2TR+ECDSA, P2PKH+BIP322) -32602. 승인 창([08] §17) | `{ "address", "signature": base64, "messageHash": hex, "protocol" }` |

`context.compatMode`가 메서드 계열과 맞지 않으면 -32600(§2.13). 잠김·`BackupPending`·`PassphraseUnverified`·vault 없음 규칙은 EVM 연결·서명과 같다(§4.2, §4.4). settings에서 Bitcoin이 꺼져 있으면(`bitcoin.enabled = false`, `WalletView::btc_enabled`) `btc_getNetwork`·`btc_disconnect` 밖의 `btc_*`는 vault 상태와 관계없이 창 없이 4100 `BtcDisabled`이다(큐에 들어간 뒤 꺼졌으면 꺼낼 때 같은 답; 2026-11-10 전에는 `NoBtcAccount`여서 사용자가 스위치 대신 없는 계정을 찾았다). 지갑이 있으면(잠금 해제·잠김) `btc_requestAccounts`(연결 버튼, 조용한 계정 읽기 아님)는 디스패처가 `DappEvent::ConnectRefused`로 앱에도 알려, 앱이 "설정 → Bitcoin에서 켜세요" 알림 한 줄을 띄운다(§4.9 연결 거부 알림).

---

## 4. 권한 모델
### 4.1 grant 레코드 (meta.ywm `connected_sites`, 스키마 정본은 [02](02-core-keys-vault.md) §5.3, D31)
```rust
pub struct ConnectedSite {
    pub origin: BrowserOrigin,       // §4.7, ≤ 256 B ASCII
    pub accounts: Vec<[u8; 20]>,     // 1..=16, 순서 = 반환 순서, 첫 항목 = 선택 계정
    pub chain_id: u64,               // 등록된 EVM 체인 ID(§4.3, D14)
    pub granted_at_unix_ms: u64,     // unix ms
}
// 한도: connected_sites 0..=256개([02] §5.3), origin당 1개. 키는 origin뿐(Chrome 프로필·profileInstallId와 무관)
```

- 한도 정본은 [02] §5.3이다: grant 0..=256개, grant당 계정 1..=16개. 연결 창은 17개 이상을 고를 수 없고(§4.2), `accountsChanged` payload도 최대 16개다(§2.8). grant가 256개인 상태에서 새 origin이 연결을 요청하면 창을 띄우지 않고 4100(연결된 사이트 화면에서 해제한 뒤 다시 요청).
- 계정 주소는 연결된 origin에만 노출한다. 연결되지 않은 origin이 계정을 요구하는 메서드를 부르면 4100이다. 연결 안 된 계정을 지정한 경우도 같은 4100이다(계정 존재 여부를 구분해 알려주지 않는다).
- 지갑(vault)이 없으면 계정 관련 메서드는 4100, `eth_accounts`는 `[]`다.
- 계정을 지갑에서 숨기거나 지우면([04](04-app-ui.md)) 모든 grant에서 빼고, 빈 grant는 삭제한다. 가져온 EVM 키나 추가한 복구 단어를 지울 때 그 주소가 숨기지 않은 다른 계정(파생·다른 복구 단어·YubiKey·가져온 키 — 그 계정의 개인키를 가져온 경우, [02] §8.4)으로 남아 있으면 그 주소는 grant에 남긴다(Solana·Bitcoin의 "아직 계정인 키" 규칙과 같음, 2026-11-10). meta를 읽을 때(`LoadMeta`, 잠금 해제 포함)도 계정 정리 뒤 지갑에 없는 계정을 grant에서 뺀다(§4.9, 2026-11-10). 그 계정을 서명 계정으로 하는 dApp 서명 요청(`eth_sendTransaction`·`personal_sign`·`eth_signTypedData_v4`)은 대기 중이든 표시 중이든 `Revoked`(4100)로 끝나고 표시 중인 창은 닫힌다(체인 삭제 §4.3과 같은 방식, 보안 검토 L4(b)).

### 4.2 연결 흐름 (`eth_requestAccounts`, `wallet_requestPermissions`)
1. 같은 origin의 연결 창이 이미 대기·표시 중 → -32002 "Request already pending.".
2. 잠겨 있으면 잠금 해제 창([04](04-app-ui.md)). 닫거나 실패 → 4001. vault가 `BackupPending`([02] §7.1)이면 → 4100(signing도 같음, §8.4). 확인되지 않은 passphrase로 연 세션([02] §7.5)이면 → 4100 `PassphraseUnverified`(이유를 담은 메시지, §5; signing도 같음). 지갑에 EVM 계정이 하나도 없으면(복구 단어 없이 Solana·Bitcoin 개인키로 시작한 지갑, [02] §8.5, [04] §2.18) 연결 창을 열지 않고 → 4100 `NoEvmAccount`(이유를 담은 메시지, §5). 키 전용 지갑의 연결 창은 가져온 EVM 계정만 보인다.
3. `eth_requestAccounts`이고 이미 연결 → grant 계정 반환(창 없음). 연결되지 않은 origin이고 grant가 이미 256개 → 4100(창 없음, §4.1).
4. "사이트 연결" 창(승인 큐 순서대로, §8.4):
   - 제목 `사이트 연결`, origin 전체(scheme://host[:port]) 크게 표시. `http` origin이면 `로컬 개발 사이트(http)` 표시. 호스트에 `xn--` 라벨이 있으면 `국제화 도메인(punycode)` 경고. 요청 `context.compatMode`가 있으면 배지 `호환 모드: MetaMask` 또는 `호환 모드: Rabby`(§2.12, 서명 승인 창도 같은 배지). origin은 바뀌지 않는다.
   - 안내: `이 사이트는 선택한 계정의 주소, 잔액, 거래 기록을 볼 수 있습니다. 서명과 전송은 매번 따로 승인합니다.`
   - EVM 계정 목록: 체크박스 + 라벨 + 전체 주소(EIP-55 표기). 기본 선택: 기존 grant가 있으면 그 계정, 없으면 메인 화면에서 지금 고른 EVM 계정(목록에 없으면 첫 계정; 2026-11-08 — 이전에는 언제나 계정 0). 백업 확인 전 복구 단어의 계정([02] §8.6: 받기만 되고 vault가 서명을 거부, E-VLT-009)은 라벨 뒤에 `[{복구 단어 라벨} 백업 확인 전 — 받기만, 서명 불가]`를 붙이고, 서명할 수 있는 다른 계정이 있으면 새 사이트의 기본 선택이 되지 않는다(메인 화면에서 골랐어도 그 대신 서명할 수 있는 첫 계정; 2026-11-10, Solana·Bitcoin 연결 창도 같은 표시·기본 선택 규칙). 체크하면 연결은 된다. 목록 아래 흐린 줄 "사이트가 기본으로 쓰는 계정: {라벨} (체크한 계정 중 목록의 첫 계정)"(반환 순서의 첫 계정, 표시 전용).
   - **행 모양과 이름(2026-11-10)**: 각 행은 라벨(그 뒤에 서명 불가 태그), 흐린 둘째 줄 `{출처 · 경로}`(`Wallet::account_rows` 넷째 칸 — "복구 단어 2 · m/44'/60'/0'/0/0", "가져온 개인키", "m/44'/60'/0'/0/1 (YubiKey)"), 전체 주소 순이고 Solana·Bitcoin 연결 창도 같은 꼴이다(둘째 줄은 경로). 복구 단어가 둘 이상이면(`Wallet::mnemonic_tagged`와 같은 조건) 복구 단어 계정의 표시 이름은 "{라벨} ({복구 단어 라벨})"(`Wallet::mnemonic_named`, 괄호 — 승인 창의 `[내 계정: …]` 안에서 대괄호가 겹치지 않게)이며, 같은 이름을 연결 창, 연결된 사이트 화면(S13)의 카드, WalletConnect 세션 카드, "사이트가 기본으로 쓰는 계정" 줄, 승인 창 `ChainFacts::own_accounts`(머리와 주소 주석의 `[내 계정: …]`)에 쓴다. 표시 이름만 바뀌고 주소 비교·grant는 그대로다. 공장 기본 PIN 카드의 YubiKey 계정([10] §9.3)은 행에 `[YubiKey #{n} PIN 설정 전 — 서명 불가]`를 붙이고 백업 확인 전 계정처럼 새 사이트의 기본 선택에서 뺀다.
   - 현재 origin 체인 이름 표시. 창을 그릴 때마다 origin 체인을 다시 읽는다(창 없는 `wallet_switchEthereumChain`이 그 사이 바꿀 수 있다, 보안 검토 L4(c)).
   - 버튼 `거부`, `연결`(선택 0개 또는 16개 초과면 비활성, [02] §5.3). 창 닫기 = 거부.
5. `연결` → 먼저 다시 검사한다: origin 체인이 창에 그려진 값과 다르면 승인하지 않고 새 체인으로 다시 그린 뒤 1 s 무장 지연부터 다시 시작한다(새 클릭 필요). 그 창은 새 상호작용으로 시작하므로 `거부`·Esc·창 표시 후 120 s 만료가 그대로 듣는다(2026-11-19 S4 F2, 주인 결정 O-5. 전에는 상호작용이 종결 `Approved`로 남아 새 클릭·`거부`·Esc·창의 120 s 만료가 듣지 않았고, 닫기 상자와 주 타이머의 큐 만료만 창을 끝냈다 — [04] §3.6 L-2). 고른 계정 중 창이 열린 사이 숨기거나 지운 계정이 있으면 4100 `Unauthorized`(Solana·Bitcoin 연결의 같은 경우와 같다, 보안 검토 L4(a)). 통과하면 grant 저장(meta 원자적 쓰기), origin 체인 = 창에 보인 origin 체인. 결과 반환 후 그 origin의 모든 문서에 `accountsChanged`. `거부` → 4001. 창 표시 후 120 s(D23) → 창 닫고 4001 "Request expired.". 요청 기한(§6.4) 만료 → 창 닫고 -32603 "Request timed out.". 확장 cancel·연결 끊김 → 창 닫고 응답 없음.

### 4.3 체인 상태
- **등록된 EVM 체인**(D14): 내장 7개(Ethereum mainnet(1)·Sepolia(11155111)·HyperEVM(999)·Arbitrum One(42161)·Base(8453)·BNB Smart Chain(56)·Robinhood Chain(4663), D14·[03] §1.1)와 `settings.json` `evmChains`의 사용자 추가 체인([04](04-app-ui.md) §6.1, 정의·추가 시 검증은 [03](03-evm.md) §1). yw-app은 settings를 읽거나 바꿀 때 메모리 레지스트리를 갱신하고, dApp 요청은 이 레지스트리로 판정한다(평문 설정이므로 잠김과 무관, D30). 이후 규칙은 내장·사용자 체인을 구분하지 않는다.
- **차단 체인**: [03] §1.4 체인 상태가 `RpcMismatch`(`eth_chainId` 또는 블록 0 해시가 고정값과 다름)인 체인. `Unverified`, 아직 확인 전, 엔드포인트 없음은 차단이 아니다(전환은 성공하고 그 체인의 read가 §3.5대로 4901). 상태가 초기화되면([03] §1.4: 앱 재시작, 그 체인 RPC URL 변경) 차단도 풀린다.
- origin마다 활성 체인 하나. 메모리 캐시 `chain_cache: HashMap<BrowserOrigin, u64>`(최대 512, LRU)가 앱 실행 중 정본이다. 가득 차서 밀어낼 때 문서 표(§4.8)에 문서가 남아 있는 origin(그 체인을 안내받은 살아 있는 페이지)은 밀어내지 않는다(밀려나면 다음 요청에서 체인이 알림 없이 바뀐다).
- 캐시에 없는 origin의 체인은 `settings.json`의 EVM 활성 체인 `evmChainId`(D30, 기본값은 [04](04-app-ui.md) §6.1)이며, 처음 쓰는 순간 그 값을 캐시에 넣는다(이후 앱에서 활성 체인을 바꿔도 그 origin의 체인은 그대로이므로 알리지 않은 체인 변경이 없다). 연결 안 된 origin의 체인은 디스크에 저장하지 않는다(앱 재시작 시 초기화).
- `wallet_switchEthereumChain`: 대상이 등록된 체인이고 차단 체인이 아니면 캐시를 바꾸고, 연결되어 있고 잠금 해제 상태면 grant `chain_id`도 저장한다(응답·이벤트는 즉시, meta 쓰기는 2 s에 한 번으로 모아 마지막 값만 쓴다. 전환을 반복하는 페이지가 vault 쓰기를 연달아 일으키지 못한다. 그 사이 잠기면 캐시 값이 해제 병합에서 저장된다). 값이 바뀌었으면 그 origin 문서에 `chainChanged`(같은 체인이면 `null`만, 이벤트 없음). 미등록 → 4902, 차단 → 4901이고 둘 다 캐시·grant·이벤트 변화 없음. 판정은 메모리 레지스트리·체인 상태만 쓰고 RPC를 호출하지 않는다(§8.4 즉시). 승인 창은 띄우지 않는다(서명 창마다 체인을 크게 표시하므로).
- 사용자 체인 삭제([04](04-app-ui.md)): 레지스트리에서 빼는 순간 그 체인을 가진 캐시 항목을 삭제 후의 `evmChainId`로 바꾸고 해당 origin에 `chainChanged`. 잠금 해제 상태면 같은 grant `chain_id`도 저장한다. 그 체인으로 승인 전(큐·창)인 signing 요청은 창을 닫고 4901, 진행 중인 read는 그대로 끝난다.
- 잠금 해제 시: 각 grant에 대해 캐시에 항목이 있으면 grant `chain_id`를 캐시 값으로 저장하고, 없으면 캐시를 grant 값으로 채운다. grant `chain_id`가 레지스트리에 없으면(잠긴 동안 삭제) `evmChainId`로 바꿔 저장한다. 달라진 origin에는 `chainChanged`.
- `chainChanged`는 origin 체인이 실제로 바뀔 때마다(전환, 사용자 체인 삭제, 잠금 해제 병합) 보내며 대상이 사용자 체인이어도 같다. payload는 §3.1 `eth_chainId`와 같은 정규 hex다.
- read·서명은 요청 시점의 origin 체인을 쓴다. 승인 창이 열린 뒤 체인이 바뀌어도 그 요청은 시작 시점 체인으로 처리한다.

### 4.4 잠금 상태 동작
meta가 암호화되어 있으므로(D7) 잠긴 동안 grant를 알 수 없다.

| 메서드 | 잠김 |
|---|---|
| `eth_accounts`, `wallet_getPermissions` | `[]` |
| `eth_chainId`, `net_version`, read | 캐시 체인(없으면 `evmChainId`, §4.3) |
| `wallet_switchEthereumChain` | 캐시만 변경(4902·4901 판정은 §4.3과 같음). grant는 해제 시 병합 |
| `eth_requestAccounts`, `wallet_requestPermissions`, signing | 잠금 해제 창 → 해제 후 정상 처리(요청 기한 600 s에 해제 시간 포함, D23). 여러 요청이 기다리면 해제 창은 하나만 띄우고 결과를 공유한다. 거부 → 모두 4001 |
| `wallet_revokePermissions` | 창 없이 즉시 `null`. 디스패처가 (origin, EVM)을 기억했다가(§4.9 `sol_disconnect`와 같은 목록·한도) 잠금 해제 때 meta grant를 읽은 직후·`accountsChanged` 전에 그 grant를 지우고 meta를 쓴다(2026-11-10: 연결 해제에 잠금 해제 창을 띄우면 `나중에`로 닫았을 때 연결이 남고 다음 잠금 해제가 계정을 다시 보냈다. wagmi는 Disconnect마다 이 메서드를 보낸다). 확인되지 않은 passphrase 세션은 grant를 읽지 않으므로 다음 잠금 해제까지 기억한다 |

(2026-11-26 A3-1b, F-1, [15] §5.2·§18 80, 주인 위임 결정(2026-11-26)) 잠금은 그 세션이 가졌다가 잠글 때는 없는 grant도 기억한다(A3-1b 검토부터 잠금 자신의 기록에, 아래 문단; 그 전에는 같은 목록·같은 한도에 넣었다) — 잠금 해제 때 meta에서 읽었거나 그 뒤 더한 (origin, 가족) 가운데 잠글 때 디스패처에 없는 것: 사이트의 `wallet_revokePermissions`·`sol_disconnect`·`btc_disconnect`, S13의 연결 해제, 계정 숨기기·키 지우기로 통째로 사라진 grant. 까닭: 잠금은 그 해제를 담은 meta를 소거 전에 쓰지만([04] §5.3 2단계) Android에서는 그 저장이 거절될 수 있다(화면이 꺼지며 잠긴 폰에서는 기기 키를 쓸 수 없다, [15] §5.2의 실측). 그러면 디스크의 meta에 grant가 남는데, 다음 잠금 해제가 meta를 읽은 직후·`accountsChanged` 전에 그것을 지우고 meta를 다시 쓴다. 저장이 됐으면 지울 것이 없고 쓰지도 않는다. 같은 세션에서 해제했다가 다시 연결한 사이트는 잠글 때 grant가 있으므로 넣지 않는다. 잠금 해제의 병합이 지운 grant도 그 세션의 것으로 세어, 그 쓰기마저 실패하면 다음 잠금이 다시 기억한다. **잔여**: 목록은 메모리에만 있어 프로세스가 끝나면 사라진다 — 잠긴 채 프로세스가 끝나면(Android는 백그라운드 앱을 자주 끝낸다) 그 해제는 잃고 사이트는 다음 잠금 해제에서 계정을 다시 받는다. Windows에서 저장 전에 프로세스가 죽을 때와 같은 급이고 Android에서 더 잦다. A3-1b부터 그 검토까지는 grant 안의 계정 하나만 빠진 경우(그 계정을 숨김)는 넣지 않아, 그 meta 저장이 거절되면 숨김과 함께 그 계정이 grant에 돌아왔다(아래 문단에서 고침). 세션의 grant 목록도 같은 한도이고 넘치면 가장 오래된 것부터 버린다(그것을 더하는 것은 meta 읽기와 승인된 연결뿐이다). 전에는 잠긴 동안 받은 해제만 기억했다.

(2026-11-26 A3-1b 검토, F-1, [15] §5.2·§18 80, 주인 위임 결정(2026-11-26)) **잠금의 기록**(`BrowserCore::lock_wallet`의 `lock_record`): 잠금은 (1) 그 세션이 가졌다가 잠글 때 없는 (origin, 가족)과 (2) 잠글 때 가진 grant를 값 그대로, 잠긴 동안 페이지가 보낸 해제의 목록과 **따로** 메모리에 적고, 이 기록은 줄이지 않는다(크기는 grant 한도와 세션 목록의 한도로 묶인다). 까닭: 잠긴 동안에는 grant를 읽지 않아 어느 origin이든 승인 없이 해제를 보내 그 목록에 더할 수 있고, 그 목록은 넘치면 가장 오래된 것을 버리므로, 같은 목록이면 다른 origin 약 342개(가족 셋, 1024개)의 해제가 잠금이 적은 것을 밀어내 해제된 사이트가 같은 프로세스의 다음 잠금 해제에서 계정을 다시 받을 수 있었다(A3-1b의 처음 구현). 다음 잠금 해제는 meta를 읽은 직후·이벤트 전에 (1)을 지우고, meta의 grant가 (2)와 다르면 (2)로 되돌린 뒤 meta를 쓴다 — 같은 세션에서 다시 연결해 다른 계정을 고른 grant, 계정 숨김으로 좁아진 grant, 체인이 바뀐 grant의 저장이 거절돼도 사이트는 잠글 때의 grant만 받는다(전에는 meta의 옛 grant가 돌아와 사용자가 바꾸기 전의 계정을 받았다). (2)에 있고 meta에 없는 grant는 더하지 않는다(그 연결의 저장이 실패했으면 사이트가 다시 연결한다). 저장이 됐으면 meta가 기록과 같아 지우거나 되돌릴 것이 없고 쓰지도 않는다. 기록은 Solana·Bitcoin 병합이 가져가 비우고, grant를 읽지 않는 세션(확인되지 않은 passphrase)의 잠금은 모르는 것을 그대로 둔다. 잔여는 위와 같다(메모리에만 있어 프로세스가 끝나면 잃는다). (2026-12-16: 주인 위임 결정(2026-11-23), [02] §5.3) 전에는 거절된 저장과 함께 숨김을 잃어도 grant는 좁은 채였다. 이제 기기 잠금으로 미룬 저장은 같은 프로세스의 다음 일반 잠금 해제에서 재시도가 성공하면 숨김까지 다시 쓴다. 이 기록은 그대로 둔다. 시험: `a_session_grant_revoked_stays_revoked_however_many_pages_disconnect`, `a_grant_changed_in_the_session_comes_back_as_the_lock_held_it`, `chain_grants_of_the_session_come_back_as_the_lock_held_them`.

잠금 시 연결된 origin의 문서에 `accountsChanged([])`, 해제 시 `accountsChanged(grant.accounts)`를 보낸다. 잠금 순간 진행 중이던 승인 창은 닫고 4001로 응답한다. 디스패처는 잠금 절차가 시작되는 순간 잠긴 상태가 된다(절전 잠금의 `LockDone` 대기 1.5 s 동안에도 `eth_accounts`가 계정을 돌려주지 않는다).

(2026-12-16: [15] §6.2) 대기 중인 마지막 브라우저 요청이 취소되거나 기한을 넘기거나 연결이 끊기면 사이트용 잠금 해제 표시와 지문 가능 여부 확인 대기를 지운다. 전에는 뒤늦은 지문 취소가 빈 요청의 비밀번호 창을 열었다. 다른 사이트가 기다리는 동안에는 하나의 해제 절차를 계속 공유한다.

dApp 요청으로 띄운 잠금 해제 창을 `나중에`로 닫으면 `UNLOCK_PROMPT_COOLDOWN_MS`(30 s) 동안, 잠글 때 연결되어 있지 않던 origin(메모리에만 두고 해제 시 지움; 잠긴 채 시작했으면 모든 origin)의 잠금 해제를 기다릴 요청은 창을 다시 띄우지 않고 즉시 4001이다. 연결되어 있던 origin의 요청은 그대로 창을 띄운다.

(2026-12-05 A4-7 검토, [15] §18 105 (3), 주인 위임 결정(2026-11-26)) **Android의 거부 쿨다운**: Android에서는 페이지의 요청이 띄운 승인·잠금 해제 창이 화면 전체를 덮고, 거부 뒤 탭이 앞에 오는 순간 페이지가 다시 요청하면 새 창이 곧바로 탭을 덮어 사용자가 탭(닫기·뒤로)에 닿지 못한다(Windows에서는 창이 브라우저 옆에 있어 탭을 닫을 수 있다). 그래서 Android 셸은 디스패처에 거부 쿨다운을 켠다(`BrowserCore::set_reject_cooldown`, `UNLOCK_PROMPT_COOLDOWN_MS`와 같은 30 s): 승인 계열 요청이 4001로 끝나면(사용자의 거부·닫기, 잠금 해제 창의 `나중에`, 잠금이 닫은 창) 그 origin의 다음 승인 계열 요청은 **연결 여부와 잠김 여부에 상관없이** 30 s 동안 창 없이 즉시 4001이다. read·다른 origin은 그대로이고, 사용자의 잠금 해제가 모든 거부 쿨다운을 끝낸다(위의 해제 창 쿨다운처럼). 대가: 실수로 거부한 사이트는 30 s 동안 다시 요청할 수 없다(페이지는 보통의 4001을 받는다). 이미 큐에 있던 그 origin의 요청(최대 16개)은 하나씩 보이므로 그만큼은 거부해야 한다. Windows는 이 쿨다운을 켜지 않는다(동작 불변).

### 4.5 연결 해제

(2026-12-15: Bitcoin 서명 응답 직전에 현재 연결 화면 정보에서 사용 여부와 허가 네트워크도 확인한다. 끄거나 네트워크를 바꾸면 즉시 갱신하고 카드 대기를 재검사한다. 전에는 주소만 맞으면 이전 허가로 답할 수 있었다.)
(2026-12-15: 끄기와 네트워크 변경 확인에서 설정 저장·화면 갱신을 거쳐 대기 중인 W11 및 뒤늦은 서명에 각각 4100이 돌아가는지 검증한다. 전에는 시험에서 연결 화면 정보를 직접 바꿨다.)
- `wallet_revokePermissions` 또는 yw-app 화면의 연결된 사이트 목록에서 해제([04](04-app-ui.md)) → grant 삭제·저장, 그 origin 문서에 `accountsChanged([])`. 대기 중인 그 origin의 signing 요청은 4100. 잠김 중의 `wallet_revokePermissions`는 §4.4(창 없이 기억, 잠금 해제 때 적용). (2026-11-21, [15] §11.4 S4c F16, 주인 결정 [15] §18 16) 디스패처가 알린 해제의 meta 쓰기가 승인 창 열기의 답을 기다리는 동안(`AfterOpen::WriteGrantsThenRefresh`, [04] §5.3) 잠그면 잠금이 먼저 그 쓰기를 하므로, 해제는 저장되고 다음 잠금 해제에서 돌아오지 않는다(전에는 잠금이 그 쓰기를 버려 meta의 grant가 돌아왔다; 진입마다 비우는 Windows 셸에서는 답이 같은 진입에 와서 일어나지 않았다). EVM·솔라나·비트코인 해제 모두 같다(F16 검토 시험 `a_lock_keeps_a_solana_or_bitcoin_revoke_whose_write_waits_for_an_open`). (2026-11-21 F16 검토) 종료는 그 쓰기를 하지 않는다: 종료 모드가 먼저 서므로 잠금의 쓰기가 건너뛰어진다([04] §5.3, [15] §18 21, 열림). (2026-11-22, [15] §11.4 S4d F21, 주인 결정 [15] §18 21) 위 문장은 F21 전의 동작이다: 이제 종료는 종료 모드를 두기 전에 기다리는 해제와 모아 둔 체인 바꾸기를 쓴다([04] §1.5·§5.3). 그 meta 저장이 키 작업자의 잠금(`KeyJob::Lock`, 큐 맨 앞)에 취소될 수 있는 것은 잠금의 쓰기와 같다([15] §18 26, 열림). 시험 `a_shutdown_writes_a_coalesced_chain_switch_first`, `a_shutdown_keeps_a_revoke_whose_write_waits_for_an_open`. (2026-11-23, [15] §11.4 S4d F22, 주인 결정(2026-11-23): (가) 저장 후 잠금, [15] §18 26 닫힘) 이제 그 `Lock`은 소거 전에 그 저장을 먼저 쓰므로, 잠금·종료 앞의 연결 해제와 모아 둔 체인 바꾸기는 디스크에 남는다([04] §5.3 2단계).
- **승인 뒤 응답 전(2026-11-13)**: "대기 중"에는 이미 승인되어 응답을 기다리는 요청도 든다(dApp에게는 아직 끝나지 않은 요청이다). 전에는 큐의 대기·표시 항목만 `Revoked`로 끝냈고, 승인된 뒤 YubiKey PIN을 기다리던 요청은 그대로 남아 PIN을 넣으면 해제된 사이트에 서명·거래 해시가 갔다(Solana dApp 거래만 응답 직전에 다시 확인했다, [07] §20.8).
  - **응답 직전 재확인**: 모든 dApp 서명 응답(EVM `personal_sign`·`eth_signTypedData_v4`, `sol_signMessage`·`sol_signIn`, `sol_signTransaction`·`sol_signAllTransactions`, `btc_signMessage`)은 보내기 직전에 그 origin의 grant가 아직 서명 계정·키·주소를 가리키는지 본다. 아니면 서명을 버리고 4100 `Unauthorized`(로그 `site.grant_gone`, Solana 거래는 `sol_tx.grant_gone`). 잠금으로 grant를 치운 동안에도 서명은 나가지 않는다(4100). 거래 해시(`eth_sendTransaction`)와 Solana 전송 서명은 잠금 해제 중에만 재확인한다: 이미 저널에 쓴 거래는 그대로 전송되고 활동에 보이며, 해제된 사이트만 해시 대신 4100을 받는다([07] §20.8과 같다; 잠긴 동안은 grant가 없으므로 확인하지 않고 답한다, [07] §20.10-5). 해제의 원인은 무엇이든 같다: S13 `연결 해제`·`모든 사이트 연결 해제`, dApp 자신의 `wallet_revokePermissions`·`sol_disconnect`·`btc_disconnect`, WalletConnect 세션 종료(세션 origin의 grant, [13]), 계정 숨기기·삭제(§4.1, §4.9).
  - **응답과 그 확인은 효과가 아니다**(2026-11-23 [15](15-android.md) §11.4 S4 끝, 계획 비평 A-16): 위 재확인과 그것이 지키는 응답(`respond`)은 한 함수 안에 있고 그 사이에 효과를 내지 않는다. dApp 응답·RPC 작업·키 작업은 효과(`Effect`)가 아니라 그 자리에서 바로 보내므로 효과 대기열([04](04-app-ui.md) §1.3)이 그것을 논리와 다른 순서로 놓을 수 없다. 원천 검사 S10 `answers_and_jobs_are_never_effects`(yw-app `app/tests/s4_results.rs`, 2026-11-20 S4 P10b부터; 저널 결과와 그 `RpcJob::Broadcast`도 같다, [03](03-evm.md) §4.3).
  - **PIN을 기다리는 카드 단계**: 승인 뒤 YubiKey PIN을 기다리는 단계([10] §9.2)의 요청은 그 grant가 없어지면(위 원인 모두) 바로 끝난다: W11을 닫고, 승인을 버리고(아무것도 서명하지 않음, PIN은 카드로 가지 않음), 송신 슬롯을 풀고, dApp에 4100, 앱 머리 띠에 "사이트 연결이 해제되어 YubiKey 서명을 취소했습니다. 아무것도 서명하지 않았습니다.". 페이지가 사라져 디스패처가 요청을 지우면(확장 cancel·연결 끊김, §8.4) 같은 방식으로 4001(응답은 갈 곳이 없다)과 "사이트의 요청이 끝나(페이지를 닫았거나 이동함) YubiKey 서명을 취소했습니다. 아무것도 서명하지 않았습니다.". PIN 제출 때와 틀린 PIN 뒤 W11을 다시 열기 전에도 같은 검사를 한다(카드가 PIN을 확인하던 짧은 사이의 해제). PIN을 이미 넣어 카드 작업이 도는 단계는 끝내지 않는다(이미 카드로 보낸 APDU는 끝까지 간다, [10] §10). 그 결과는 위 재확인을 거친다(`Wallet::card_site_check`).
- yw-app 화면은 grant의 계정 목록 변경을 제공할 수 있다(선택). 변경 시 `accountsChanged`.

### 4.6 localhost 토글
`settings.json`의 `allowLocalhostDapps`(bool, 기본 `false`, 정의는 [04](04-app-ui.md)). `false`이면 `http://localhost[:port]`·`http://127.0.0.1[:port]` origin의 모든 요청에 4100이고 그 origin 문서에 이벤트(§4.8)도 보내지 않는다. 값 변경은 다음 요청·이벤트부터 적용한다. 기존 grant는 지우지 않는다.
- **Android**(2026-12-06 A4-8b, [15] §18 106 (9)·§18 105 (5), 주인 위임 결정(2026-11-26)): 폰에서는 어느 앱이든 권한 없이 루프백 포트를 열 수 있으므로 토글과 그 허가를 한 프로세스에 묶는다(`Services::session_localhost`). (1) 앱이 시작할 때 토글은 `settings.json`의 값과 관계없이 꺼짐이다(파일의 값은 읽지 않는다 — 같은 UID의 `:browser`가 파일을 고쳐도 켜지지 않는다); 켜려면 그 프로세스에서 설정 카드 `앱 내 브라우저`의 확인을 다시 거친다. (2) 토글을 끄면 `http`(루프백) origin의 grant가 세 계열 모두 S13의 `연결 해제`처럼 끝난다(`accountsChanged([])`·`solAccountsChanged([])`·`btcAccountsChanged([])`, 그 origin의 대기 서명 요청 4100). (3) 토글이 꺼진 동안의 잠금 해제마다 남은 루프백 grant를 같은 방법으로 끝낸다 — 앞 프로세스에서 연결한 루프백 사이트(그 프로세스가 끝나 지우지 못한 것)와 잠긴 동안 끈 것. https grant는 그대로다. Windows는 위의 문단 그대로다(기존 grant를 지우지 않음).

### 4.7 Origin 형식 (yw-core `policy::BrowserOrigin::parse`, [01](01-repo-build.md) §2.2)
- 길이 ≤ 256 B, ASCII.
- `https://` + host [+ `:` port]. host는 `[a-z0-9_-]` 라벨을 `.`으로 이은 것(각 1–63자, 전체 ≤ 253, 끝 점 금지, 대문자 금지). port는 1–65535, 앞자리 0 금지, `443` 금지(브라우저 origin은 기본 포트를 생략한다).
- `http://localhost` 또는 `http://127.0.0.1` [+ `:` port], port ≠ 80.
- `[`(IPv6), userinfo, 경로가 있으면 거부.
- (2026-12-13 A7-14, [15] §18 133 (2)) host의 마지막 라벨이 `invalid`(RFC 6761이 풀리지 않게 남겨 둔 이름)이면 거부한다: 지갑의 WalletConnect 합성 출처(`<토픽 앞 32자>.<뒤 32자>.walletconnect.invalid`, [13] §5)를 페이지·pipe·Android 페이지 브리지가 내밀 수 없다. 지갑 자신의 기록(meta의 EVM grant)과 합성 출처만 `BrowserOrigin::parse_record`로 읽는다(Solana·Bitcoin grant는 WalletConnect에 없으므로 `parse`). 확장의 `isSupportedPageUrl`·`isSupportedPage`도 같고 `v1-origins.golden.json`이 묶는다. 전에는 받아들였다(그런 주소에 브라우저가 믿는 인증서가 있어야 하지만, 이름만으로 막는다).
- SIWE 도메인 비교([03](03-evm.md) D18)와 승인 창 표시는 이 값을 쓴다.

### 4.8 이벤트 전달
- yw-app은 연결마다 문서 표 `activationNonce → (origin, connection_id)`를 둔다(전체 최대 512, LRU). 요청을 받을 때마다 갱신하고, 연결이 닫히면 그 연결의 항목을 지운다. 가득 차면 pending 요청이 있는 문서는 밀어내지 않고, 이미 `MAX_DOCUMENTS_PER_ORIGIN`(64)개를 가진 origin의 새 문서는 그 origin의 가장 오래된 문서를 밀어낸다(activation을 계속 새로 만드는 페이지가 다른 사이트 문서의 이벤트를 끊지 못한다).
- 이벤트는 origin이 같은 모든 항목으로 보낸다(§6.1 event 봉투). 요청을 한 번도 보내지 않은 문서는 이벤트를 받지 않는다.

| 원인 | 이벤트 |
|---|---|
| 연결 창 `연결`, grant 계정 변경 | `accountsChanged(accounts)` |
| 해제, 잠금 | `accountsChanged([])` |
| 잠금 해제 | `accountsChanged(accounts)` + 필요 시 `chainChanged` |
| origin 체인 변경(`wallet_switchEthereumChain`, 사용자 체인 삭제, §4.3) | `chainChanged("0x…")`(사용자 체인 포함) |

### 4.9 Solana·Bitcoin grant (meta `sol_sites`·`btc_sites`, [02] §5.3)
- EVM `connected_sites`와 **별개**다. origin마다 Solana grant 1개(`SolGrant { origin, public: [u8;32], granted_at_unix_ms }`), Bitcoin grant 1개(`BtcGrant { origin, network, addresses: 1–2 × { purpose, address, pubkey, script_type }, granted_at_unix_ms }`). 각 0..=256개. 키는 선택 최상위 키로 비어 있지 않을 때만 쓰고, 이전 버전은 모르는 키로 보존한다([04] §6.6).
- 연결 창은 계정을 **하나** 고른다(라디오). Solana: 숨기지 않은 표준 경로 계정과 가져온 키. Bitcoin: settings 네트워크의 숨기지 않은 계정마다(2026-11-15부터 Bitcoin 계정도 숨길 수 있다, [08] §3.6) **안정 주소**(받기 주소 0번, 가져온 키는 그 주소) 하나 — `payment`는 P2WPKH·P2SH-P2WPKH, `ordinals`는 P2TR, `any`(UniSat)는 모든 형식. 고를 계정이 없으면 창 없이 4100 `NoSolAccount`/`NoBtcAccount`(§5). 기본 선택은 기존 grant의 계정, 없으면 각 그룹 첫 계정. Bitcoin은 그룹마다 settings 네트워크 grant의 그 목적 주소, 없으면 grant의 다른 주소 중 그 그룹에 있는 것(UniSat `any` grant에 `payment`를 다시 요청한 경우), 그것도 없으면 그룹 첫 계정이다. 복구 단어 지갑의 Solana 계정 0은 세션 meta와 함께 파생되므로([07] §3.1), 파생이 끝나기 전에 온 `sol_connect`(잠김 중 큐에 들어간 것 포함)는 `NoSolAccount`로 끝나지 않고 승인 큐가 그 결과를 기다린 뒤 창을 연다(`Wallet::sol_connect_waits_for_account`). 파생이 실패했거나 파생할 것이 없으면 그대로 `NoSolAccount`이고 빈 연결 창은 열지 않는다.
- 잠그면 grant를 잊고 해당 origin 문서에 `solAccountsChanged([])`·`btcAccountsChanged([])`, 잠금 해제 때 meta에서 다시 읽어 계정을 보낸다. 설정 네트워크와 다른 네트워크의 Bitcoin grant는 아무것도 노출하지 않는다(주소 0개).
- **쓸 수 있는 grant만 센다**: 디스패처는 UI가 넘긴 지금의 계정 목록(`WalletView::sol_accounts` = 숨기지 않은 Solana 계정·가져온 키, `btc_accounts` = settings 네트워크의 숨기지 않은 계정의 안정 주소, 잠금 해제 중에만 채움)으로 grant를 거른다. Solana grant는 그 키가 목록에 있어야, Bitcoin grant는 Bitcoin이 켜져 있고 settings 네트워크이며 **모든** 주소가 목록에 있어야 쓴다. 쓸 수 없는 grant는 meta에 남지만 즉시 답(`sol_accounts`·`sol_connect`·`btc_getAccounts`·`btc_requestAccounts`)·서명 허가·잠금 해제 이벤트에서 없는 것으로 본다(연결 요청은 창을 연다). 큐에서 꺼낸 `sol_connect`도 grant 계정이 지금 목록에 있을 때만 창 없이 답한다. 큐에서 꺼낸 `btc_requestAccounts`도 쓸 수 있는 grant가 요청한 목적을 모두 가지면 잠금 해제 중의 디스패처처럼 창 없이 그 목적의 주소로 답한다(2026-11-10: 전에는 잠김 중 들어온 재연결이 해제 뒤 전체 연결 창을 열었고, 첫 계정이 미리 골라져 한 번 클릭으로 연결 주소가 바뀌었다).
- **계정이 사라지면 grant도 지운다**: Solana 계정 숨기기·가져온 Solana 키 삭제는 그 키를 가진 grant를, 가져온 Bitcoin 키 삭제(meta `btc_accounts`에서 계정이 빠짐)와 Bitcoin 계정 숨기기(2026-11-15, meta `btc_account_view`의 `hidden`)는 그 안정 주소를 가진 grant를 **통째로**(목적 하나만 남기지 않는다, 네트워크 무관) 지운다. 그 주소를 숨기지 않은 다른 계정이 가지면 남긴다(숨긴 계정은 grant를 지키지 않는다, `Wallet::btc_addresses_removed_from_sites`). 해당 origin에 `solAccountsChanged([])`·`btcAccountsChanged([])`, meta 쓰기, 그 계열의 대기 서명 항목 `Revoked`. 같은 키를 다시 가져와도 연결은 돌아오지 않는다. 세션이 이것을 하지 못했어도(지우는 중 잠금, meta를 읽지 못한 세션) 다음 meta 읽기(`LoadMeta`, 잠금 해제 포함 — 디스패처가 grant를 읽기 전)가 같은 규칙으로 정리해 저장한다(2026-11-10, `grants::prune_grants`): 계정 정리 뒤 지갑에 없는 EVM 주소는 grant에서 빠지고(빈 grant는 삭제), 지갑에 없는 Solana 키나 Bitcoin 안정 주소를 가진 grant는 통째로 지운다. 숨긴 계정은 지갑에 있는 것으로 본다. Bitcoin 안정 주소는 모든 네트워크의 계정과 네트워크마다 BIP84 계정 0(meta `btc`는 설정 네트워크 것만 가지므로 vault에서 계산)이며, 계산하지 못하면 Bitcoin grant는 그대로 둔다. 확인되지 않은 passphrase 세션(meta를 쓰지 않음)과 이 버전이 모르는 meta 최상위 키가 있을 때(더 새 버전의 계정일 수 있음)는 하지 않는다. 잠금 해제 중의 다시 읽기는 디스패처가 grant를 이미 들고 있으므로, YubiKey 기록 삭제·카드 비우기·슬롯 구성 바꾸기 뒤의 meta 다시 읽기에서 사라진 YubiKey 계정(EVM 주소·Solana 키·카드 Bitcoin 계정의 안정 주소)은 UI가 디스패처 grant에서도 위 규칙으로 뺀다(2026-11-10, `Wallet::hardware_accounts_reloaded`: 이벤트·meta 쓰기·대기 서명 `Revoked`. 숨기지 않은 다른 계정 — 백업 카드, 같은 키의 파생·가져온 계정 — 이 가진 주소·키는 남김). 전에는 디스패처가 지운 계정으로 `eth_accounts`에 계속 답하고 다음 grant 쓰기에서 meta에 되살렸으며, 같은 카드를 다시 등록하면 Solana·Bitcoin grant도 다시 쓸 수 있게 되었다.
- 연결 창 승인 때 고른 계정·주소를 지금 목록과 다시 대조한다(창이 열린 사이 Bitcoin 네트워크가 바뀌었거나 계정이 숨겨졌으면 4100 `Unauthorized`, grant 없음). Bitcoin이 꺼졌으면 4100 `BtcDisabled`.
- **연결 거부 알림(2026-11-10)**: 연결 요청(`eth_requestAccounts`·`wallet_requestPermissions`·`sol_connect`·`btc_requestAccounts`)이 사용자가 앱에서 고칠 수 있는 이유로 창 없이 거부되면(`BtcDisabled`, `NoBtcAccount`, `NoSolAccount`, `NoEvmAccount`, `TooManySites`) 앱에 알림(주의 띠) 한 줄을 띄운다: 사이트 origin, 이유, 할 일(설정 → Bitcoin에서 켜기, 없는 주소 형식 — `ordinals`는 "오디널스용 Taproot(P2TR) 주소", `payment`는 "결제용 SegWit(P2WPKH·P2SH-P2WPKH) 주소" — 의 계정 추가, Solana 계정 추가·개인키 가져오기, EVM 개인키 가져오기, 사이트 하나 해제). 같은 글의 알림이 이미 있으면 더하지 않는다(페이지가 다시 요청해도 늘지 않음). 서명 요청의 거부는 알리지 않는다.
- **256개 한도**: 계열마다 grant ≤ 256(meta `sol_sites`·`btc_sites` 검증 한도). 새 origin의 연결은 잠금 해제 중 디스패처에서, 잠김 중 큐에 들어간 것은 꺼낼 때, 승인 때 한 번 더 4100 `TooManySites`로 거부하고 grant를 쓰지 않는다(이미 grant가 있는 origin은 교체).
- 서명 요청은 grant의 계정·주소만(4100). 큐에서 꺼낼 때 그 계정이 지갑에서 사라졌으면 `Revoked`(4100).
- **백업 확인 전 복구 단어의 계정(2026-11-10)**: 서명 요청(EVM `eth_sendTransaction`·`personal_sign`·`eth_signTypedData_v4`, `sol_signMessage`·`sol_signIn`·`sol_signTransaction`·`sol_signAllTransactions`·`sol_signAndSendTransaction`, `btc_signMessage`)의 서명 키가 백업 확인 전 복구 단어의 것이면(추가한 복구 단어, 또는 키 전용·YubiKey 지갑의 나중 첫 복구 단어 — [02] §8.6, `Wallet::mn_unconfirmed`) 큐에서 꺼낼 때 창을 열지 않고 4100 `BackupUnconfirmed`(§5)로 끝내고, 앱에 주의 알림 한 줄("{origin}의 서명 요청을 거부했습니다: '{라벨}'의 백업 확인 전이라 … 설정 → 복구 단어에서 '백업 확인'을 마치세요.", 같은 글은 한 번; WalletConnect 세션이면 {origin}은 내부 `….walletconnect.invalid` 주소가 아니라 dApp이 주장한 주소 라벨 — 세션이 이미 없으면 `WalletConnect dApp`, 연결 거부 알림과 같은 규칙, [13] §7, 2026-11-10)을 띄운다. 전에는 승인 뒤 vault가 E-VLT-009로 거부해 페이지는 -32603만 받고 앱에는 아무것도 없었다. 확인 문항을 통과한 순간부터는 정상 처리한다. EVM 메시지 서명이 그 밖의 이유로 vault·서명 단계에서 실패해도 앱에 이유 띠를 보인다(거래의 실패 띠와 같다).
- **공장 기본 PIN의 YubiKey 키(2026-11-10)**: 같은 서명 요청의 키가 `hw_accounts.defaults`에 있는 카드의 YubiKey 키면(카드 단계가 승인 뒤에야 거부할 것, [10] §9.3 `Wallet::card_on_defaults`) 큐에서 꺼낼 때 창 없이 4100 `Unauthorized`로 거절하고 앱에 알림 한 줄 "{사이트}의 서명 요청을 거부했습니다: YubiKey #{n}의 PIN이 아직 공장 기본값이라 서명하지 않았습니다 — 설정 → YubiKey → PIN 설정"(같은 문구는 한 번만). PIN을 설정하면(카드가 defaults에서 빠지면) 정상 처리한다. 카드 단계의 검사는 마지막 방어선으로 그대로다.
- **새 사이트의 기본 선택(2026-11-10)**: Solana·Bitcoin 연결 창도 EVM처럼 그 탭에서 고른 계정(Bitcoin은 그 계정의 안정 주소, 목적이 받는 형식일 때)을 기본으로 고른다. 기존 grant가 있으면 그 계정, 서명할 수 없는 계정(백업 확인 전·공장 기본 PIN)은 서명할 수 있는 다른 계정이 있으면 기본이 아니다.
- 해제: `sol_disconnect`·`btc_disconnect`, 연결된 사이트 화면([04] §2.9)의 `연결 해제`. 그 계열의 대기 서명 항목만 `Revoked`. 잠김 중 해제는 디스패처가 (origin, 계열)을 메모리에 기억해(중복 없이 최대 1,024개, 넘치면 가장 오래된 것부터 버림) 잠금 해제 때 meta grant를 읽은 직후·계정 이벤트 전에 적용하고 meta를 쓴다. grant를 읽고 잠금 해제 상태가 되기 전 순간에 온 해제는 읽힌 grant에 바로 적용한다.

---

## 5. 오류 코드

(2026-12-16: 전에는 지갑의 전송 RPC가 오류 문구를 읽지 않았다.) `eth_sendRawTransaction`의 `error.message`만 ASCII 대소문자를 무시하고 `underpriced`, `replacement fee too low`, `fee too low to replace`, `replacement transaction fee too low` 포함 여부로 분류한다([03] §4.4·§4.7). 고정된 수수료 거절 여부만 남기고 원문을 저장·표시·기록하거나 사이트에 보내지 않는다. 해시 조회와 저널 커밋 뒤의 `BroadcastFailed` 규칙은 같다. 이 분류는 읽기 프록시의 오류 전달 규칙과 별개다.
메시지는 아래 문자열과 정확히 같아야 한다(D31: 다른 문서와 다르면 이 표가 정본). yw-app이 만든 오류에는 `data`를 넣지 않는다(§3.5 상위 RPC 전달만 예외). Rust 타입은 `yw_core::policy::ProviderError`다([01](01-repo-build.md) §2.2).

| code | Rust `ProviderError` | message | 발생 |
|---|---|---|---|
| 4001 | `UserRejected` | `User rejected the request.` | 승인·연결·잠금 해제 창 거부·닫기(D16 차단 창 포함), 잠금으로 창 닫힘, 잠금 해제 창 쿨다운(§4.4), Android의 거부 쿨다운(§4.4, 2026-12-05) |
| 4001 | `Expired` | `Request expired.` | 승인·연결 창 표시 후 120 s 만료(D23, [03] §11.5) |
| 4100 | `Unauthorized` | `Unauthorized.` | 미연결 origin의 계정 요구 메서드, grant에 없는 계정, localhost 토글 꺼짐, vault 없음, vault가 `BackupPending`(백업 미확인)인 동안의 signing·연결 요청과 `wallet_revokePermissions`(vault 없음도 같다 — grant가 로드되지 않아 지울 것이 없고 잠금 해제로 이어지지도 않는다; `sol_disconnect`·`btc_disconnect`는 이때 지울 grant가 없어 `null`로 답하고 아무것도 기억하지 않는다, 보안 검토 L14), 대기 중 연결 해제(§4.5; 승인 뒤 응답 전 — YubiKey PIN 대기, 서명·전송 결과 — 포함, 2026-11-13), grant 256개 상태에서 새 origin 연결(§4.1) |
| 4100 | `PassphraseUnverified` | `Unauthorized: the wallet was opened with an unverified passphrase, so connecting and signing are disabled. Lock the wallet and unlock it with the correct passphrase.` | 확인값과 맞지 않는 BIP39 passphrase로 연 세션(`Unlocked { alt_passphrase: true }`, `Wallet::passphrase_unverified()`, [02] §7.5)의 연결·signing 요청(디스패처 상태 `VaultView::PassphraseUnverified`, 잠김 중 큐에 들어갔다가 이 세션으로 풀린 요청은 [04] §3.1 `PassphraseUnverified`). 읽기 메서드는 계속 동작하고 grant는 없다(`eth_accounts` `[]`, `wallet_revokePermissions` `null`) |
| 4100 | `NoEvmAccount` | `Unauthorized: this wallet has no EVM account. Import an EVM private key in the Your Wallet app first.` | EVM 계정(파생·가져온 키)이 하나도 없는 지갑(키 전용 지갑, [02] §8.5)의 연결 요청(§4.2). 앱에서 EVM 개인키를 가져오면 연결할 수 있다 |
| 4100 | `NoSolAccount` | `Unauthorized: this wallet has no Solana account. Add or import one in the Your Wallet app first.` | Solana 계정이 하나도 없는 지갑의 `sol_connect`(§4.9) |
| 4100 | `NoBtcAccount` | `Unauthorized: this wallet has no Bitcoin account of the requested type on the selected network (payment: native or nested SegWit, P2WPKH or P2SH-P2WPKH; ordinals: Taproot, P2TR). Add one in the Your Wallet app first.` | 요청 목적에 맞는 Bitcoin 계정이 settings 네트워크에 없음(`btc_requestAccounts`, §4.9) |
| 4100 | `BtcDisabled` | `Unauthorized: Bitcoin is turned off in the Your Wallet app. Turn it on in the app's settings first.` | settings에서 Bitcoin이 꺼짐(`btc_getNetwork`·`btc_disconnect` 밖의 `btc_*`, §3.6, 2026-11-10 `NoBtcAccount`에서 분리) |
| 4100 | `BackupUnconfirmed` | `Unauthorized: the recovery phrase of this account is not backed up yet, so it can receive but not sign. Confirm its backup in the Your Wallet app first.` | 서명 키가 백업 확인 전 복구 단어의 것인 서명 요청(창 없이, §4.9, 2026-11-10) |
| 4100 | `TooManySites` | `Unauthorized: too many sites are connected on this chain (256). Disconnect one in the Your Wallet app first.` | Solana·Bitcoin grant가 이미 256개인 계열에 새 origin 연결(§4.9) |
| 4200 | `UnsupportedMethod` | `Unsupported method.` | 허용 표 밖(`wallet_addEthereumChain` 포함, D14·§3.2), method 형식 오류 |
| 4900 | `Unavailable` | `Wallet is unavailable.` | yw-host가 yw-app에 연결 실패(§7.6, `browserAutoLaunch` 꺼짐 포함), 확장 backoff 중, `connectNative` 실패 |
| 4900 | `ConnectionClosed` | `Wallet connection closed.` | content port·native 연결이 끊길 때 진행 중인 요청, yw-app 종료 |
| 4900 | `ExtensionReloaded` | `Wallet extension was reloaded.` | 확장 컨텍스트 무효(DEAD) |
| 4901 | `ChainUnavailable` | `Chain RPC is unavailable.` | RPC 엔드포인트 없음(§3.5 `endpoint(chain)` 없음), RPC 전송 실패(§3.4 `eth_getLogs` 태그 해석용 `eth_blockNumber` 포함), 체인 RPC 불일치·미확인(`RpcMismatch`·`Unverified`, [03] §1.4), `wallet_switchEthereumChain` 대상이 차단 체인(`RpcMismatch`, §4.3), 승인 전 signing 요청의 사용자 체인이 삭제됨(§4.3) |
| 4902 | `UnrecognizedChain` | `Unrecognized chain.` | `wallet_switchEthereumChain` 대상이 등록된 EVM 체인(D14: 내장 7개 + 사용자 추가, §4.3)이 아님 |
| -32002 | `RequestPending` | `Request already pending.` | 같은 origin 연결 창 대기 중 |
| -32002 | `TransactionPending` | `Transaction already pending.` | D20 송신 슬롯 사용 중(같은 (체인, 계정), [03] §3.6) |
| -32005 | `RateLimited` | `Rate limit exceeded.` | 토큰 버킷 부족, RPC HTTP 429 |
| -32005 | `TooManyPending` | `Too many pending requests.` | pending 한도 |
| -32600 | `InvalidRequest` | `Invalid request.` | 봉투 형식·순번·route 불일치 |
| -32600 | `RequestTooLarge` | `Request too large.` | 크기·JSON 한도 초과 |
| -32602 | `InvalidParams` | `Invalid params.` | §3.3–3.4, [03](03-evm.md)의 사전 정책 거부(D17 chainId 불일치, D19, nonce 불일치 등). `eth_sendTransaction`의 형식·키·D17·D19·D20 거부는 아래 `InvalidTxParams` |
| -32602 | `InvalidTxParams(TxRule)` | `Invalid params: …`(규칙별 고정 문구, 아래) | `eth_sendTransaction`을 창 없이 거부하는 §3.3–3.4·[03] §3.2 규칙, tx `chainId` ≠ origin 체인, dApp `nonce` 불일치(2026-11-11) |
| -32603 | `Internal` | `Internal error.` | 그 밖의 내부 오류 |
| -32603 | `TimedOut` | `Request timed out.` | 기한 만료(확장·yw-app) |
| -32603 | `ResponseTooLarge` | `Response too large.` | §3.5 |
| -32603 | `BroadcastFailed` | `Transaction broadcast failed.` | 서명 후 RPC가 확정적으로 거부, 다른 해시 반환, 전송 직전 체인 재확인 불일치(판정은 [03](03-evm.md) §4.4). 자동 재전송이 이어지지 않는 경우만이다: 결과가 불확실(시간 초과)하거나 체인 재확인이 전송 오류로 끝나 자동 재전송이 이어지면 tx hash를 반환한다. (2026-12-13 A7-11) 이 답은 그 레코드의 `manual_resend`/`rpc_hash_mismatch`가 저널에 커밋된 것을 지갑이 본 뒤에만 나간다; 커밋을 보일 수 없으면(저널 오류, 잠금, 잠금 중의 결과) tx hash를 반환한다 — 그 거래는 아직 나갈 수 있다([03] §4.4). 전에는 쓰기 전에 답했다. (2026-12-14 A7-11 검토) 첫 전송이 RPC 작업자의 줄에서 기다리는 동안 사용자가 그 그룹을 `폐기`해 보내지 않은 거래도, 저널이 레코드를 `Dropped`로 보이면 이 답이다([03] §5.4-3) |
| 그대로 | `Upstream { code, message, data }` | §3.5 정화 규칙 | read의 상위 JSON-RPC 오류 |

`InvalidTxParams` 문구(정본 `yw_core::policy::TxRule::message`, 모두 `Invalid params: `로 시작하는 ASCII ≤ 256자, 요청의 값은 넣지 않음, 2026-11-11): `expected exactly one transaction object.` · `unsupported key "<k>".`(k가 바이너리에 든 알려진 키 `UnsupportedTxKey`일 때만: `authorizationList` `blobVersionedHashes` `blobs` `maxFeePerBlobGas` `sidecars` `commitments` `proofs` `kzg` `customData` `ccipReadEnabled` 등) · `unsupported transaction key.`(그 밖 키, 이름을 되풀이하지 않음) · `"<field>" is not a hex quantity.`/`is not hex bytes.`/`is not a valid address (…).`/`is not a valid access list (…).` · `"from" is required.` · `"to" is required.` · `"to" must not be null (contract deployment is not supported).` · `transaction type is not supported (only 0 and 2).` · `gas exceeds 16777216.` · `"gas" and "gasLimit" differ.` · `"data" and "input" differ.` · `transaction data exceeds 131072 bytes.` · `chainId does not match the site's network.` · `nonce does not match the account's next nonce.`([03] §3.7 단계 4, 준비 중 창을 닫을 때) 앱 로그 `request.error`에는 같은 규칙의 단어(`rule=key_authorizationList`, `rule=gas_cap`, `rule=chain_id` 등)를 더한다.

`eth_sendTransaction`의 dApp 응답(D15–D16, 상황별 매핑은 [03](03-evm.md) §11.6): 시뮬레이션 결과(성공·revert·RPC 오류·시간 초과·응답 이상·`simulation = unsupported`)는 승인 창의 경고와 고위험 확인에만 영향을 주고 **어떤 오류 코드로도 바꾸지 않는다**. 결과는 승인 → tx hash(브로드캐스트 결과가 불확실해도 hash), 확정적 브로드캐스트 거부 → -32603 `BroadcastFailed`, 거부·창 닫기·잠금(D16 차단 창 포함) → 4001, 창 표시 후 120 s → 4001 `Request expired.`, 요청 기한 → -32603 `Request timed out.`, 창 없는 사전 거부(§3.3–3.4, [03] §11.6) → -32602·4100·-32002 중 하나, 승인 전 사용자 체인 삭제 → 4901(§4.3)이다.

Solana dApp 거래(§3.6, D38, [07] §20)의 응답. **새 `ProviderError` 변형은 없다**(위 표 그대로, R-ERR 표 24개 유지):

- -32602 `InvalidParams`: 바이트 형식 오류(16진수·길이·[07] §20.2 파서), 버전 `0x81` 이상, `publicKey`가 서명자가 아님, `chain` ≠ settings 클러스터, durable nonce 거래의 전송, 전송인데 다른 필요 서명이 빠짐, 최상위 명령 64개 초과, 거래 32건 초과, `options` 형식 오류.
- 4100 `Unauthorized`: grant 없음·다른 계정, 대기 중 연결 해제(`Revoked`), 서명한 바이트·전송 서명을 돌려주기 직전의 grant 재확인 실패(바이트는 버린다; 전송은 이미 저널에 있으므로 계속 전송되고 활동에 보인다). 백업 확인 전 키는 `BackupUnconfirmed`(§4.9).
- 4901 `ChainUnavailable`: Solana 엔드포인트 없음(preflight, 창 없음).
- -32002 `TransactionPending`: (클러스터, 서명 계정)의 Pending dApp 전송 기록이 이미 16건이거나 저널 전체(모든 클러스터·서명 계정)가 이미 32건(D20 예외 상한; 나머지 32자리는 지갑 앱 보내기 몫, [07] §14.1), 또는 서명 직전 저널 자리 검사가 `Full`.
- -32603 `BroadcastFailed`: 서명 직전 블록해시 만료, 조회 테이블이 바뀜(`TablesChanged`), 서명 직전 확인의 RPC 이상값·제네시스 불일치(아무것도 서명하지 않음), 첫 라운드의 결정적 preflight 오류([07] §15.3 1–6·9; 그 전에 이상값이 없고, 2026-12-14(A7-12 검토)부터 그 바이트의 앞선 보내기가 네트워크에 있을 수 없을 때 — 이 루프의 앞선 보내기가 받아들여졌거나 답이 불분명했거나 앞선 실행의 기록이면 거래 id — , 재전송 멈춤을 먼저 세우고 실행 내내 지킨다; 그 라운드가 거래를 착지·체인 위 실패로 찾으면 언제나 거래 id), 첫 라운드 전 만료. 일시 오류(시간 초과·`BlockhashNotFound`·상태 조회 실패)와, 2026-12-13(A7-12, 검토 F03, 주인 위임 결정(2026-11-26))부터 첫 라운드의 RPC 이상값(다른 서명)·제네시스 불일치는 결과를 모르는 것으로 보고 서명을 돌려주며 재전송을 이어 간다(그 전에는 -32603이면서 기록은 계속 보내져, 실패를 들은 거래가 착지할 수 있었다). 실패 응답과 재전송이 함께 있지 않다는 규칙은 [07] §20.8.
- -32603 `Internal`: 서명·저널 쓰기 실패, 앱 응답이 provider 확인(§2.13: 서명 슬롯 하나만 바뀜)을 통과하지 못함.
- 4001 `UserRejected`·`Expired`: 거부, 120 s 만료, 잠금(서명 전 대기 포함), 미리보기 실패(제네시스 불일치 E-RPC-006·RPC 전송 오류: 요청을 만들지 않은 승인 창 `Failed`, [04] §3.5)를 닫음 — EVM 준비 실패 창과 같다([03] §11.6 "차단 창 닫음"). 미리보기 실패는 X01 경고가 아니다([07] §20.7). 잠금 때 이미 저널에 기록된 전송은 4001이 아니라 그 서명으로 답한다([07] §20.8).

페이지 shim이 와이어 없이 던지는 고정 문구(§2.13, `provider-main.js`; `ProviderError` 변형이 아니다). 다른 dApp 오류처럼 영어 하나이고 팝업 언어와 무관하다(2026-11-14: 이전에는 한국어 `이 지갑은 Bitcoin에서 메시지 서명(소유 증명)만 지원합니다`·`Bitcoin 네트워크는 Your Wallet 앱 설정에서만 바꿀 수 있습니다`였다):

| code | 상수 | message | 발생 |
|---|---|---|---|
| 4200 (Xverse -32001) | `BTC_TX_UNSUPPORTED` | `This wallet supports only message signing (proof of ownership) on Bitcoin.` | UniSat·Xverse shim의 Bitcoin 거래·PSBT·잔액 메서드(§2.13) |
| 4200 | `BTC_NETWORK_FIXED` | `The Bitcoin network can only be changed in the Your Wallet app settings.` | UniSat `switchNetwork`·`switchChain`이 현재 설정과 다른 네트워크를 요청 |

---

## 6. Native messaging 봉투 v1 (D23)
### 6.1 형식 (정확한 키 집합, 모르는 키는 오류)
공통 타입: `id64` = `^[0-9a-f]{64}$`(32바이트)이고 전부 0이 아님, `id32` = `^[0-9a-f]{32}$`(16바이트)이고 전부 0이 아님, `safe` = 정수 1..=2^53−1. yw-app은 정수 필드에서 JSON 숫자 어휘가 부호·지수 없는 정수이거나 소수부가 정확히 `.0`인 것만 받는다(`yw_json::Number::as_u64_allow_dot_zero`, [01] §2.3, §11-4). 봉투 밖(`params` 등)의 정수는 `as_u64` 규칙이다.

**request** (extension → app) — `extension/native-host/v1-request.golden.json`(변경 없음)

| 키 | 규칙 |
|---|---|
| `namespace` `version` `role` `kind` | `"your-wallet"`, `1`, `"extension"`, `"request"` |
| `sessionId` | id64. native 연결마다 새 값 |
| `sequence` | safe. 같은 세션 안에서 request·cancel에 걸쳐 1부터 +1 |
| `deadlineUnixMs` | safe. 발행 시각 + route 기한(`read` 60,000, `permission`·`signing` 600,000; D23, §6.4) |
| `profileInstallId` | id64. 형식만 검사 |
| `activationNonce` | id64 |
| `requestId` | id32 |
| `method` | 문자열 1–96 |
| `params` | 배열 또는 객체 |
| `route` | `"permission"` \| `"read"` \| `"signing"` |
| `context` | 객체, 아래 9개 키 + 선택 키 1개 |

`context`: `browserFamily` = `"chrome"`, `extensionId` = 고정 ID, `tabId` = 0..=2^53−1 정수, `frameId` = `0`, `documentId` = `^[A-Za-z0-9._:-]{1,256}$`, `topOrigin` = §4.7 `BrowserOrigin`, `frameOrigin` = `topOrigin`과 같음, `documentLifecycle` = `"active"`, `channelNonce` = id64. 선택 `compatMode` = 문자열 `"metamask"`·`"rabby"`(EVM 메서드), `"phantom"`(`sol_*`), `"unisat"`·`"xverse"`(`btc_*`)(§2.12–§2.13, 표시 전용, 계열이 다르면 -32600). 기본 모드는 키가 없다. `"off"`·대소문자 다른 값·문자열이 아닌 값은 그 요청만 -32600이다. 이 선택 키는 v1 호환 확장이므로 `version`은 1 그대로이고 골든 `v1-request.golden.json`(키 없음)도 그대로다.

**cancel** (extension → app) — 신규 골든 `v1-cancel.golden.json`

```json
{"namespace":"your-wallet","version":1,"role":"extension","kind":"cancel",
 "sessionId":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","sequence":2,
 "activationNonce":"000000000000000000000000000000000000000000000000000000000000000c",
 "requestId":"01010101010101010101010101010101","requestSequence":1,"reason":"deadline"}
```

규칙: `1 ≤ requestSequence < sequence`, `reason` = `^[A-Za-z0-9_-]{1,128}$`. cancel에는 응답하지 않는다.

**response** (app → extension) — `v1-response-result.golden.json`(신규), `v1-unavailable-response.golden.json`(메시지 변경)

```json
{"namespace":"your-wallet","version":1,"role":"native-host","kind":"response",
 "sessionId":"bbbb…(64)","sequence":1,"requestSequence":1,
 "activationNonce":"0000…000c","requestId":"0101…01","result":"0xaa36a7"}
```

오류 응답은 `result` 대신 `"error":{"code":4900,"message":"Wallet is unavailable."}`. `role`은 v1 호환을 위해 yw-app이 보내도 `"native-host"`다. 신규 골든의 `sessionId`·`activationNonce`·`requestId`는 `v1-request.golden.json`과 같은 값이다.

**event** (app → extension) — `v1-event.golden.json`(신규)

```json
{"namespace":"your-wallet","version":1,"role":"native-host","kind":"event",
 "sessionId":"bbbb…(64)","sequence":2,"activationNonce":"0000…000c",
 "event":"chainChanged","payload":"0x1"}
```

`event` ∈ {`accountsChanged`, `chainChanged`, `solAccountsChanged`, `btcAccountsChanged`}(뒤의 둘은 §4.9: base58 공개키 0–1개, 주소 0–2개). `sessionId`는 그 연결에서 마지막으로 받은 request의 값이다.

### 6.2 yw-app 수신 처리 순서
1. 프레임을 UTF-8 + `REQUEST_LIMITS`로 파싱. 실패 → 로그 후 버림(상관 정보가 없으므로 응답 불가. 확장 기한이 처리). 연결은 유지한다.
2. 봉투 파싱. 실패했지만 `sessionId`·`sequence`·`activationNonce`·`requestId`가 형식대로 있으면 -32600 "Invalid request.", 아니면 버림. `kind`가 `"cancel"`인 프레임의 형식 오류는 상관 필드가 있어도 버린다(cancel에는 응답하지 않는다, §6.1).
3. 순번: `sequence`가 이 연결에서 받은 최대값보다 커야 한다. 아니면 -32600(request) 또는 버림(cancel).
4. `context` 검사. `extensionId` 불일치·origin 형식 오류 → -32600. http origin이고 토글 꺼짐 → 4100.
5. 문서 표 갱신(§4.8).
6. `Method::parse(method)` 없음 → 4200. `method.route() != route` → -32600.
7. 기한: `deadline = min(deadlineUnixMs, received + route 기한)`(§8.4 `READ_DEADLINE_MS`·`INTERACTIVE_DEADLINE_MS`). 이미 지남 → -32603 "Request timed out.".
8. 토큰 버킷·pending 한도(§8.4) → -32005.
9. 파라미터 검증(§3.3–3.4) → -32602 또는 4100.
10. route별 실행(§8.4). 결과·오류는 정확히 한 번 응답한다. cancel·연결 종료로 취소된 요청에는 응답하지 않는다.

### 6.3 순번·세션 규칙
| 방향 | 송신자 규칙 | 수신자 검사 | 위반 시 |
|---|---|---|---|
| extension → app | 세션마다 1부터 +1(request·cancel 공통) | 엄격 증가(빈틈 허용) | 그 요청만 -32600 |
| app → extension | 연결마다 1부터 +1(response·event 공통, writer 스레드가 쓰는 순간 부여) | 정확히 +1 | 확장이 native 연결만 끊음 |

- `requestSequence`는 원 요청의 `sequence`다. 확장은 `(activationNonce, requestId, requestSequence)`가 모두 맞을 때만 응답을 전달한다.
- 상태 단위는 pipe 연결이다. yw-host 프로세스 하나가 Chrome native port 하나(= `sessionId` 하나)를 맡으므로, yw-app은 연결의 첫 request가 가진 `sessionId`를 그 연결의 세션으로 묶고 다른 `sessionId`의 request는 -32600(cancel은 버림)으로 거부하며 그때 순번도 올리지 않는다(보안 검토 INFO: 이전 세션 봉투를 살아 있는 연결에 섞거나 재생할 수 없다). 새 연결의 첫 봉투로 재생하는 것은 막지 못한다 — pipe에 붙을 수 있는 같은 사용자 프로세스가 전제이고(§8.1) 서명 대상은 같은 창의 승인이 필요하다.

### 6.4 기한
D23: 요청 기한은 읽기 60 s, 연결·서명 600 s(잠금 해제·승인 대기·검토 포함). route 단위로 적용한다: `read` → 60 s, `permission`·`signing` → 600 s(창 없는 `permission` 메서드는 즉시 응답하므로 값이 의미 없다).

| 위치 | 값 | 만료 동작 |
|---|---|---|
| provider | 605 s(전 메서드) | -32603 "Request timed out." + page `cancel` |
| background | route 기한(`deadlineUnixMs`와 같은 값) | content에 -32603, native `cancel`(reason `deadline`) |
| yw-app | `min(deadlineUnixMs, 수신 + route 기한)` | 대기 큐에서 제거·창 닫기, -32603 응답(확장은 이미 응답했으면 버림) |
| 승인·연결 창 | 표시 후 120 s(D23, [03] §11.5, [04] §3.5) | 창 닫기, 4001 "Request expired." |

### 6.5 Rust 타입 (yw-engine `browser/envelope.rs`(2026-11-17 S2 E3 전 yw-app), `archive/spec-v2.4:crates/native-host/src/wire.rs:832-1038`의 serde 타입을 yw-json으로 바꿔 이식)
메서드 표·route·origin·오류 코드는 yw-core `policy`에, 봉투·디스패처·params는 yw-engine `browser/`에 둔다([01](01-repo-build.md) §2.2·§2.3b, D31). (2026-11-17 S2 E3: 그 전에는 yw-app `browser/`였다. named pipe 서버 `browser/server.rs`는 yw-app에 남고, yw-app `browser`는 엔진 부분을 다시 내보낸다.)

```rust
// yw-core src/policy (플랫폼 독립, 시간·I/O 없음)
pub enum Route { Permission, Read, Signing }
pub enum Method { /* §3.1·§3.6의 40개 */ }
impl Method { pub const ALL: [Method; 40]; pub fn parse(s: &str) -> Option<Method>;
              pub fn as_str(self) -> &'static str; pub fn route(self) -> Route; }
pub struct BrowserOrigin(/* §4.7 정규 문자열 */);
impl BrowserOrigin { pub fn parse(s: &str) -> Option<Self>; pub fn is_http(&self) -> bool /* §4.6 토글 */; pub fn as_str(&self) -> &str; }
pub enum ProviderError { /* §5의 변형 */ }
impl ProviderError { pub fn code(&self) -> i64; pub fn message(&self) -> &str; }

// yw-engine src/browser/envelope.rs (2026-11-17 S2 E3 전 yw-app)
use yw_core::policy::{BrowserOrigin, ProviderError, Route};
pub const NAMESPACE: &str = "your-wallet";
pub const PROTOCOL_VERSION: u64 = 1;
pub struct Id32(pub [u8; 32]);   // 와이어: id64(64 hex)
pub struct Id16(pub [u8; 16]);   // 와이어: id32(32 hex)
pub enum CompatMode { MetaMask, Rabby, Phantom, Unisat, Xverse }   // parse/as_str/label, family() = 메서드 계열 (§2.12–§2.13)
pub struct BrowserContext { pub tab_id: u64, pub document_id: String, pub origin: BrowserOrigin, pub channel_nonce: Id32,
    pub compat_mode: Option<CompatMode> }      // SiteRequest.compat_mode로 승인 큐에 전달, 배지 ui::approval_view::compat_mode_badge
pub struct Correlation { pub session_id: Id32, pub sequence: u64, pub activation_nonce: Id32, pub request_id: Id16 }
pub struct RequestEnvelope {
    pub correlation: Correlation, pub deadline_unix_ms: u64, pub profile_install_id: Id32,
    pub method: String, pub params: yw_json::Value, pub route: Route, pub context: BrowserContext,
}
pub struct CancelEnvelope { pub session_id: Id32, pub sequence: u64, pub activation_nonce: Id32,
    pub request_id: Id16, pub request_sequence: u64, pub reason: String }
pub enum Inbound { Request(Box<RequestEnvelope>), Cancel(CancelEnvelope) }
pub enum EnvelopeError { Uncorrelated, Invalid(Correlation), LocalhostDisabled(Correlation) }
pub enum BrowserEvent { AccountsChanged(Vec<[u8; 20]>) /* 0..=16, §4.1 */, ChainChanged(u64),
    SolAccountsChanged(Vec<[u8; 32]>) /* 0..=1 */, BtcAccountsChanged(Vec<String>) /* 0..=2, §4.9 */ }

pub fn parse_inbound(frame: &[u8], pinned_extension_id: &str, allow_localhost: bool)
    -> Result<Inbound, EnvelopeError>;
pub fn encode_response(c: &Correlation, out_sequence: u64,
    body: Result<&yw_json::Value, &ProviderError>) -> Vec<u8>;   // ≤ 1 MiB 보장, 넘으면 ResponseTooLarge로 대체
pub fn encode_event(session_id: &Id32, out_sequence: u64, activation_nonce: &Id32,
    event: &BrowserEvent) -> Vec<u8>;
```

인코더는 골든 파일과 같은 키 순서로 쓴다. 테스트는 파싱한 값의 동등성으로 비교한다.

---

## 7. yw-host.exe
의존성: `yw-json`, `yw-win`만(D4). `#![forbid(unsafe_code)]`. 콘솔 서브시스템(기본). 크기 목표 300줄 안팎.

### 7.1 실행 인자
- Chrome은 `yw-host.exe chrome-extension://<id>/ --parent-window=0`처럼 실행한다(cmd.exe 경유 또는 직접, Chrome이 고른다). `std::env::args_os()`로 읽는다.
- `args[1]`이 `pinned_extension_id()`로 만든 `chrome-extension://<id>/`와 바이트 단위로 같아야 한다. 다르거나 없거나 ID 파일이 형식 오류면 아무것도 쓰지 않고 종료 코드 2.
- `args[2..]`는 무시한다(8개 초과면 종료 코드 2). 부모 프로세스는 검사하지 않는다.

### 7.2 stdio
- `GetStdHandle(STD_INPUT_HANDLE / STD_OUTPUT_HANDLE)` + `ReadFile`/`WriteFile`를 감싼 yw-win `StdIn: Read`, `StdOut: Write`를 쓴다(CRT 텍스트 모드·Rust std 콘솔 처리·`LineWriter` 버퍼링을 피한다). `_setmode`는 쓰지 않는다.
- `ReadFile`이 0바이트 성공 또는 `ERROR_BROKEN_PIPE` → EOF.
- stdout에는 프레임 외 아무것도 쓰지 않는다. 진단은 stderr 한 줄(형식: `yw-host: <code-word>`), 메시지 내용 없음.

### 7.3 프레이밍 (`yw_json::frame`, 양방향·pipe 공통)
`archive/spec-v2.4:crates/native-host/src/lib.rs:149-203`을 바이트 단위 API로 이식한다(JSON 파싱 분리, 길이는 LE로 고정).

```rust
pub const MAX_FRAME_BYTES: usize = 1_048_576;
pub enum FrameError { Truncated, Oversized, Allocation, Io }
/// 깨끗한 EOF(길이 첫 바이트 전) → Ok(None). 길이 0 또는 > max → Oversized(할당 전).
pub fn read_frame(r: &mut impl std::io::Read, max: usize) -> Result<Option<Vec<u8>>, FrameError>;
/// u32 LE 길이 + payload, 그다음 flush. payload가 비었거나 > max → Oversized.
pub fn write_frame(w: &mut impl std::io::Write, payload: &[u8], max: usize) -> Result<(), FrameError>;
```

- Chrome→host는 Chrome 기준 64 MiB까지 가능하지만 상한은 1 MiB다(확장이 1 MiB로 제한). 초과는 프레이밍 손상으로 보고 종료 코드 4.
- host→Chrome은 Chrome 상한(1 MB)과 같은 1,048,576 B다. 초과 → 종료 코드 5.

### 7.4 pipe 연결과 yw-app 실행
```
name = "\\\\.\\pipe\\YourWallet.v3." + yw_win::current_user_sid_string()?   // 예: S-1-5-21-…-1001
deadline = start + 10 s; spawned = false
loop:
  match yw_win::pipe::connect_client(&name):            // CreateFileW GENERIC_READ|GENERIC_WRITE, OPEN_EXISTING,
                                                         // FILE_FLAG_OVERLAPPED|SECURITY_SQOS_PRESENT|SECURITY_IDENTIFICATION
    Ok(p)              → break
    Err(NotFound)      → if !spawned {
                           if !auto_launch_enabled() → UNAVAILABLE(§7.6) 즉시(spawn·10 s 대기 없음)
                           spawn_app(); spawned = true }
                         sleep 100 ms
    Err(Busy)          → WaitNamedPipeW(name, min(500 ms, 남은 시간))
    Err(Other)         → sleep 100 ms
  if now ≥ deadline → UNAVAILABLE(§7.6)
hello 교환(§8.2, 2 s) 실패 → UNAVAILABLE
```

`auto_launch_enabled()`(D24, 첫 `NotFound`에서 1회):

- debug 빌드에서 `YW_TEST_NO_SPAWN=1`이면 `false`(§10.1).
- 경로: `LOCALAPPDATA`(절대 경로가 아니면 `true` 반환) + `\YourWallet\v3\settings.json`. debug 빌드에서만 `YW_TEST_DATA_DIR`이 있으면 `<그 값>\settings.json`.
- `yw_win::file::read_limited(path, 65_536)` → `yw_json::parse(&bytes, &Limits::REQUEST)`. 루트가 객체이고 `version == 1`이고 최상위 `browserAutoLaunch`가 bool이면 그 값. 그 밖(파일 없음·읽기 오류·크기 초과·파싱 오류·키 없음·bool 아님)은 `true`([04](04-app-ui.md) §6.1·§6.2의 기본값 규칙과 같음). 다른 키는 보지 않는다.

`spawn_app()`: `std::env::current_exe()`의 폴더 + `yw-app.exe`를 `yw_win::spawn_detached(&exe, &["--background"])`로 실행한다(`bInheritHandles = FALSE`, `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB`, `ERROR_ACCESS_DENIED`면 breakaway 없이 1회 재시도, [01] §7.6, §11-3). 핸들을 상속하지 않아야 Chrome이 stdin EOF를 정상적으로 본다. 실패해도 연결 재시도는 계속한다(10 s 뒤 UNAVAILABLE).

### 7.5 중계와 종료
- 스레드 R(stdin 리더): 시작 직후부터 `read_frame(stdin)`을 반복해 용량 64 프레임의 `sync_channel`에 넣는다(가득 차면 블록 = Chrome 쪽 backpressure). EOF → 종료 코드 0.
- 연결 성공 후 메인 스레드: 채널의 프레임을 꺼낼 때마다 `AllowSetForegroundWindow(app_pid)`(실패 무시, `app_pid = GetNamedPipeServerProcessId`, §8.1의 서버 프로세스 검증을 통과한 pid만 — 검증 전이나 실패한 pid에는 부르지 않는다)를 호출하고 바이트 그대로 pipe에 `write_frame`. 승인 창이 앞으로 나오게 하기 위함이다(§11-2).
- 스레드 W(pipe 리더): `read_frame(pipe)` → `write_frame(stdout)` 바이트 그대로. pipe EOF → 종료 코드 0.
- 내용은 해석하지 않는다(spec.md §4.1). 예외는 §7.6 UNAVAILABLE 모드의 `version`·`kind`·상관 필드 4개와 §7.4 `settings.json`의 `version`·`browserAutoLaunch`뿐이다.
- 종료: yw-host `main.rs`에 단 하나의 `fn terminate(code: u8) -> ! { std::process::exit(i32::from(code)) }`를 두고 `#[expect(clippy::exit, reason = "stdin/pipe 리더 스레드가 메인이 블록된 I/O 중에 프로세스를 끝내야 함")]`를 붙인다([01] §3.1 `exit = "deny"`). 다른 곳에서는 exit를 쓰지 않는다(`lib.rs` 함수는 종료 코드를 돌려주고 `main.rs`의 스레드 본문이 `terminate`를 부른다).

### 7.6 UNAVAILABLE 모드
yw-app에 연결하지 못했을 때만 쓴다. 채널의 프레임을 `recv_timeout`으로 꺼내며, 이 모드를 **시작한 지 1 s**가 지나면 종료 코드 3(2026-11-12: 이전에는 "1 s 동안 새 프레임이 없으면"이라, 1초에 한 번 넘게 요청하는 페이지가 있으면 앱을 다시 찾지 않는 호스트가 계속 살아 4900만 답했다. 끝나야 확장이 새 호스트를 띄워 다시 연결을 시도한다 — §2.8 backoff).

- 프레임을 yw-json `REQUEST_LIMITS`로 파싱한다. 루트 객체에서 `version`, `kind`와 상관 필드 4개만 읽는다(spec.md §4.1): `version == 1`이고 `kind == "request"`이고 `sessionId`(id64), `sequence`(safe), `activationNonce`(id64), `requestId`(id32)가 형식대로이면 아래를 쓴다(정수는 §6.1과 같이 `as_u64_allow_dot_zero`). 다른 키는 보지 않는다. 그 밖(cancel, `version` 불일치, 형식 오류)은 버린다.
- `sequence`는 이 프로세스의 송신 카운터(1부터)다. 이 모드에서는 yw-host가 유일한 송신자다.

```json
{"namespace":"your-wallet","version":1,"role":"native-host","kind":"response",
 "sessionId":"<req>","sequence":<n>,"requestSequence":<req.sequence>,
 "activationNonce":"<req>","requestId":"<req>",
 "error":{"code":4900,"message":"Wallet is unavailable."}}
```

### 7.7 종료 코드
| 코드 | 의미 |
|---|---|
| 0 | stdin EOF 또는 pipe EOF |
| 2 | 인자·확장 ID 오류 |
| 3 | yw-app 연결 실패 후 4900 응답 완료 |
| 4 | Chrome 쪽 프레이밍 오류(크기 초과·절단) |
| 5 | yw-app 쪽 프레이밍 오류 |
| 6 | 그 밖 I/O 오류 |

### 7.8 yw-win이 제공할 API (unsafe는 yw-win 안에만, [01](01-repo-build.md))
```rust
pub fn current_user_sid_string() -> Result<String, WinError>;           // OpenProcessToken + TokenUser + ConvertSidToStringSidW
pub struct StdIn; pub struct StdOut;                                    // Read / Write, GetStdHandle + ReadFile/WriteFile
pub mod pipe {
    pub enum ConnectError { NotFound, Busy, Other(u32) }
    pub fn connect_client(name: &str) -> Result<Duplex, ConnectError>;
    pub fn wait(name: &str, timeout_ms: u32) -> bool;                  // WaitNamedPipeW
    pub struct Duplex;                                                  // overlapped 핸들
    impl Duplex { pub fn split(self) -> (PipeReader, PipeWriter); pub fn server_pid(&self) -> Option<u32>; pub fn client_pid(&self) -> Option<u32>; }
    // PipeReader: Read + Send, PipeWriter: Write + Send. 각 연산은 자기 OVERLAPPED·이벤트로 완료까지 대기한다.
    pub struct Server; // §8.1
}
pub fn spawn_detached(exe: &std::path::Path, args: &[&str]) -> Result<(), WinError>;
pub fn allow_set_foreground_window(pid: u32) -> bool;
```

같은 pipe 핸들에서 동기 `ReadFile`이 대기 중이면 다른 스레드의 동기 `WriteFile`도 막히므로(동기 파일 객체 직렬화) pipe는 양쪽 모두 `FILE_FLAG_OVERLAPPED`로 열고 읽기·쓰기를 각자의 OVERLAPPED로 수행한다. Chrome의 stdin·stdout은 서로 다른 핸들이므로 동기 I/O로 충분하다.

---

## 8. Pipe 프로토콜 (yw-host ↔ yw-app)
### 8.1 이름·보안·인스턴스 (D24)
| 항목 | 값 |
|---|---|
| 이름 | `\\.\pipe\YourWallet.v3.<현재 사용자 SID 문자열>` |
| 보안 | SDDL `O:<SID>D:P(A;;GA;;;<SID>)` → `ConvertStringSecurityDescriptorToSecurityDescriptorW` → `SECURITY_ATTRIBUTES` |
| open mode | `PIPE_ACCESS_DUPLEX \| FILE_FLAG_OVERLAPPED`, **첫 인스턴스만** `\| FILE_FLAG_FIRST_PIPE_INSTANCE` |
| pipe mode | `PIPE_TYPE_BYTE \| PIPE_READMODE_BYTE \| PIPE_WAIT \| PIPE_REJECT_REMOTE_CLIENTS` |
| nMaxInstances | 4(Chrome 프로필마다 연결 1개) |
| 버퍼 | 입출력 각 65,536 B |
| nDefaultTimeOut | 1,000 ms |
| 프레이밍 | §7.3과 같음(4 B LE 길이 + UTF-8 JSON, ≤ 1 MiB) |

- yw-app은 시작하자마자(vault 잠금 해제 전, 프로세스 시작 2 s 안) 첫 인스턴스를 만든다. 두 번째 yw-app은 그 전에 단일 인스턴스 뮤텍스에서 걸러진다([04] §1.1: 사용자 SID + Medium 무결성 레이블 경계의 사설 네임스페이스 `YourWalletV3\app.<세션 ID>`, Low 무결성 프로세스나 다른 사용자는 만들 수도 열 수도 없다; 기존 창 활성화는 그 창의 프로세스가 같은 실행 파일·Medium 이상일 때만, `--background`면 조용히 종료 코드 0). 그래서 뮤텍스를 쥔 뒤의 `ERROR_ACCESS_DENIED`(`AlreadyExists`)는 다른 yw-app이 아니라 이름 점유다(아래).
- 수락 루프: 대기 인스턴스 하나에 `ConnectNamedPipe`(overlapped, `ERROR_PIPE_CONNECTED`도 성공). 연결되면 활성 연결 수 < 4일 때 다음 대기 인스턴스를 만든다. 4개가 모두 연결 중이면 하나가 닫힐 때까지 만들지 않는다(그동안 클라이언트는 `ERROR_PIPE_BUSY`).
- (2026-12-13 A7-14, [15] §18 133 (3)) 뒤 인스턴스(우리 인스턴스가 모두 닫혔다 다시 만드는 것 포함)는 첫 인스턴스와 소유자·DACL뿐 아니라 필수 레이블(SACL의 `SYSTEM_MANDATORY_LABEL`, `LABEL_SECURITY_INFORMATION`)까지 같아야 하고, 레이블은 없거나(= Medium) Medium 이상이어야 한다(첫 인스턴스도). 아니면 그 인스턴스를 닫고 `AlreadyExists`(E-PIPE-002)다. 전에는 소유자·DACL만 비교해, 그 사이 같은 사용자의 Low 무결성 프로세스가 같은 SDDL로 이름을 만들면 Low 레이블 파이프에 합류했다(그 뒤 Low 클라이언트도 열 수 있음).
- 클라이언트 PID(`GetNamedPipeClientProcessId`)는 로그에만 쓴다. 같은 사용자 프로세스의 접속은 막지 않는다(§2.2).
- 이름 점유(yw-app 쪽): 단일 인스턴스 뮤텍스([04] §1.1, 사설 네임스페이스)를 쥔 yw-app의 첫 인스턴스 생성이 `AlreadyExists`(`ERROR_ACCESS_DENIED`)면 다른 프로그램이 이 사용자의 고정 이름을 먼저 만든 것이다(Low 무결성 프로세스도 같은 사용자라면 이 이름의 파이프를 만들 수 있다). 로그 `pipe`/`server.squatted`(E-PIPE-002)와 배너 "다른 프로그램이 지갑 연결 채널을 점유하고 있습니다…"(E-PIPE-002), 상태 줄 `브라우저: 사용 불가 E-PIPE-002`. 브라우저 연동 없이 계속한다.
- 서버 검증(yw-host 쪽, H1 위협 = 같은 사용자의 Low 무결성 프로세스가 이름을 선점): 연결 뒤 hello를 보내기 **전에** 순서대로 확인하고 하나라도 실패하면 연결을 버리고 UNAVAILABLE(요청마다 4900, 종료 3)로 간다. 서버는 hello를 한 바이트도 받지 못한다.
  1. pipe 소유자: 클라이언트 핸들의 `owner_sid()`(`GetSecurityInfo(OWNER)`) == 현재 사용자 SID(다른 사용자의 선점).
  2. 서버 pid: `GetNamedPipeServerProcessId`(실패 → 거부).
  3. 서버 프로세스(`yw_win::security::verify_process`): `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` → `OpenProcessToken(TOKEN_QUERY)` → `GetTokenInformation(TokenIntegrityLevel)`의 RID ≥ `0x2000`(Medium; Low·Untrusted 거부, 열거나 읽지 못하면 거부) → `QueryFullProcessImageNameW(PROCESS_NAME_WIN32)`가 `<yw-host.exe의 폴더>\yw-app.exe`와 같은 파일(양쪽 `std::fs::canonicalize` 후 유니코드 대문자화 비교, 해석 실패 → 거부). debug 빌드에서만 `YW_TEST_APP_IMAGE`가 기대 이미지 경로를 대신한다(§10.1 H1의 가짜 서버 = node.exe).
  검증된 pid만 §7.5의 `AllowSetForegroundWindow`에 쓴다. pid 재사용은 연결이 살아 있는 동안 서버 프로세스가 pipe 핸들을 쥐고 있으므로 일어나지 않는다.
- 이식 참고: `archive/spec-v2.4:crates/platform-windows/src/broker_channel.rs:505-558`(SDDL), `:889-918`(`create_server`). 이름 생성 방식(무작위)은 쓰지 않는다.

### 8.2 hello
연결 직후 yw-host가 먼저 보낸다. 둘 다 정확한 키 집합.

```json
{"kind":"hello","protocol":1,"hostVersion":"0.3.0","extensionOrigin":"chrome-extension://<id>/","pid":1234}
{"kind":"hello-ack","protocol":1,"appVersion":"0.3.0"}
{"kind":"hello-reject","reason":"protocol"}
```

- `hostVersion`·`appVersion`: 각 크레이트의 `CARGO_PKG_VERSION`(1–32자, 로그용, 일치를 요구하지 않음). `pid`: u32 > 0, 로그용.
- yw-app 검사: `protocol == 1`, `extensionOrigin` == 고정 origin. 실패 → `hello-reject`(`reason` ∈ `"protocol"`, `"origin"`) 후 연결 종료.
- 시간 제한: yw-app은 연결 후 2 s 안에 hello가 없으면 닫는다. yw-host는 hello 후 2 s 안에 `hello-ack`가 없거나 reject면 UNAVAILABLE.
- 이후 모든 프레임은 §6 봉투이며 양방향 모두 바이트 그대로 지나간다. 제어 메시지는 더 없다.

### 8.3 연결 구조 (yw-app)
연결마다 스레드 2개:

- **reader**: `read_frame` → §6.2 처리 → 디스패처로 넘김. 프레이밍 오류(길이 0·초과·절단)나 EOF면 연결을 닫는다(그 연결만).
- **writer**: `mpsc::Receiver<Outbound>`에서 꺼내 송신 `sequence`를 붙여 인코딩하고 `write_frame`. 연결이 닫히면 그 연결의 pending(큐·창 포함)을 모두 응답 없이 취소한다(2026-12-05 A4-4, [15] §18 10: 승인류는 요청 번호 순의 이벤트 하나로 UI에 넘기고, 앱은 대기 중인 것을 먼저, 표시 중인 것을 마지막에 취소한다 — [04] §3.7; 전에는 요청마다 해시 맵 순서).

### 8.4 디스패처 동시성과 한도 (yw-app)
```rust
pub const READ_DEADLINE_MS: u64 = 60_000;        pub const INTERACTIVE_DEADLINE_MS: u64 = 600_000; // §6.4, D23
pub const HELLO_TIMEOUT_MS: u64 = 2_000;
pub const RATE_PER_DOCUMENT: u32 = 20;           pub const RATE_BURST: u32 = 40;          // 토큰/초, 용량·초기값
pub const MAX_READS_PER_DOCUMENT: usize = 64;    pub const MAX_READS_GLOBAL: usize = 256; // 대기+실행
pub const MAX_READS_PER_UNCONNECTED_ORIGIN: usize = 64;                                  // 미연결 origin의 모든 문서 합
pub const READ_WORKERS: usize = 4;               pub const PIPE_INSTANCES: u32 = 4;
pub const MAX_APPROVALS_PER_ORIGIN: usize = 16;  pub const MAX_APPROVALS_GLOBAL: usize = 64;
pub const MAX_DOCUMENTS: usize = 512;            pub const MAX_RESULT_BYTES: usize = 1_044_480;
pub const MAX_DOCUMENTS_PER_ORIGIN: usize = 64;                                          // §4.8 밀어내기
pub const MAX_LOGS_BLOCK_RANGE: u64 = 10_000;    pub const LOGS_BLOCK_CACHE_MS: u64 = 12_000; // §3.4 eth_getLogs
pub const UNLOCK_PROMPT_COOLDOWN_MS: u64 = 30_000;                                       // §4.4 해제 창 쿨다운
```

| 분류 | 대상 | 처리 |
|---|---|---|
| 즉시 | `eth_accounts`, `eth_chainId`, `net_version`, `wallet_getPermissions`, `web3_clientVersion`, `wallet_switchEthereumChain`, 창이 필요 없는 `eth_requestAccounts`, `wallet_revokePermissions`(잠김 중이면 기억만, §4.4) | reader 스레드에서 메모리 상태(체인 캐시·레지스트리·체인 상태 포함, RPC 없음)로 응답(meta 쓰기는 저장 스레드에 위임) |
| read | route `read` | 작업 큐 → 워커 4개. 문서당 64, 연결되지 않은 origin(잠금 해제 상태의 grant 없음)은 모든 문서 합쳐 64(한 사이트가 전체 슬롯을 차지하지 못한다), 전체 256. 한쪽만 태그인 `eth_getLogs` 범위 검사(§3.4)는 워커가 전달 직전에 한다 |
| 승인 | signing, 창이 필요한 연결 요청, 잠금 해제를 기다리는 요청 | 전역 FIFO 승인 큐 → GUI 스레드([04](04-app-ui.md)). 창은 한 번에 하나. origin당 16, 전체 64 |

- 토큰 버킷은 문서(`activationNonce`)마다 모든 요청에 적용한다(cancel 제외).
- reader 스레드는 승인·RPC를 기다리지 않는다. 승인 창이 열려 있어도 read와 cancel은 계속 처리된다.
- signing 요청은 도착 시 grant를 검사한다(잠김이면 해제 후 검사). 미연결 또는 vault `BackupPending` → 4100([04] §3.1 `NotReady`). 연결 창이 대기 중인 origin의 signing 요청은 4100 없이 큐에서 기다리고, 창이 표시될 때 grant를 다시 검사한다(연결되지 않았거나 그 계정이 아니면 4100).
- 승인 요청의 입장 검사는 디스패처 잠금 안에서 값싼 검사만 한다(vault·grant·대기 중인 연결 창·§4.4 쿨다운·한도·`eth_sendTransaction`의 `chainId`). `eth_signTypedData_v4`의 origin 체인 검증([03] §8.1 T01·T02 → -32602)은 잠금 해제 상태에서만, 잠금을 놓은 뒤 하고, 잠긴 동안에는 하지 않고 큐에 넣는다(해제 후 승인 흐름이 같은 검증을 한다).
- 응답은 pending 표의 `(activationNonce, requestId)`와 `sequence`가 모두 맞을 때만 보내고, 그때 그 요청의 승인 기록도 지운다(같은 id를 다시 쓰는 새 요청의 기록은 늦은 응답이 지우지 않는다).
- cancel: 큐에 있으면 제거, 창이 열려 있으면 창을 닫는다(거부와 같은 내부 처리, 응답 없음). read 실행 중이면 결과를 버린다.
- 서명·브로드캐스트가 끝난 뒤 연결이 사라졌으면 결과만 버린다(트랜잭션 처리는 [03](03-evm.md) 저널을 따른다).

---

## 9. 등록 (D1 `install.cmd`, Web Store 없음)
native host 등록은 소스 설치 스크립트 `scripts/install.ps1`(루트 `install.cmd`, [01](01-repo-build.md) §9.2)이 한다: 그 PC에서 빌드한 `yw-app.exe`·`yw-host.exe`와 확장 런타임 파일 사본, native host manifest를 설치 폴더(기본 `%LOCALAPPDATA%\Programs\YourWallet\`)에 두고 HKCU에 등록한다. 개발 중에도 같은 스크립트를 쓴다(exe를 다시 빌드했으면 `install.cmd`를 다시 실행). 별도 개발용 등록 스크립트는 없다.

### 9.1 manifest와 HKCU 등록 (`scripts/install.ps1`)
Windows PowerShell 5.1과 PowerShell 7 모두에서 동작한다. 관리자 권한 불필요(HKCU만). 설치에 Node가 필요 없도록 ID 계산과 manifest 검증을 PowerShell로 재구현한다(§9.3과의 일치는 [01] §9.4 시험).

1. `extension/manifest.json`의 `key`로 계산한 ID(§2.3, `extension/extension-id.txt`와 같은 값)가 스크립트의 고정값과 다르면 중단.
2. 설치 폴더를 절대 경로로 정규화. `"`, `%`, `&`, `^`, `|`, `<`, `>`, `!`, 제어 문자가 있으면 중단(cmd.exe 경유 실행 대비, §11-5).
3. 설치 폴더에 `yw-host.exe`·`yw-app.exe`를 복사한다. 파일이 잠겨 있으면 yw-app·Chrome을 닫아 달라고 묻는다(강제 종료 없음).
4. `<설치 폴더>\com.your_wallet.native.json`을 쓴다. `[ordered]` 해시테이블(`allowed_origins = @("chrome-extension://<id>/")`) → `ConvertTo-Json -InputObject $m -Depth 3` → UTF-8 BOM 없음.

```json
{
  "name": "com.your_wallet.native",
  "description": "Your Wallet native messaging host",
  "path": "C:\Users\<user>\AppData\Local\Programs\YourWallet\yw-host.exe",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://<id>/"]
}
```

5. 쓴 파일을 §9.3과 같은 규칙으로 검증한다. 실패 → 중단.
6. `New-Item -Path 'HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.your_wallet.native' -Value <manifest 절대 경로> -Force | Out-Null`(기본값 설정). 다시 읽어 같은지 확인. 다른 값이 있었으면 이전 값을 출력하고 바꾼다(`-NoNativeHost`면 등록하지 않음).
7. 출력: 확장 로드 방법(§9.4), 업그레이드면 확장 카드 새로고침.

yw-host는 자기와 같은 폴더의 yw-app을 실행하므로 yw-app은 등록한 host 옆의 사본(`<설치 폴더>\yw-app.exe`, 시작 메뉴 바로가기)으로 실행하는 것을 기본으로 한다. 다른 위치(예: `target\release`)에서 실행 중이어도 단일 인스턴스 규칙으로 하나만 남는다.

### 9.2 등록 해제 (`scripts/uninstall.ps1`)
루트 `uninstall.cmd`([01] §9.3). HKCU 키는 기본값이 그 설치의 manifest를 가리킬 때만 지우고(다른 등록은 남기고 출력), manifest와 설치 기록의 프로그램 파일을 지운다. vault·설정(`%LOCALAPPDATA%\YourWallet\v3\`)은 `-RemoveWalletData`와 확인 문구 없이는 건드리지 않는다.

### 9.3 `extension/native-host/validate-manifest.mjs`
- export 이름 `validateReleaseNativeManifest` → `validateNativeManifest`. 기존 검사(`archive/spec-v2.4:extension/native-host/validate-manifest.mjs:23-62`) 유지 + 추가: `path`의 마지막 구성 요소가 정확히 `yw-host.exe`(대소문자 무시), `path`에 `%`·`&`·`^`·`!`가 없음.
- CLI: `node validate-manifest.mjs <file> [--expect-id <id>]`. UTF-8(BOM 있으면 오류)로 읽고 `JSON.parse` → 검증 → 성공 시 `OK <id>` 출력·종료 코드 0, 실패 시 `INVALID` 출력·종료 코드 1. `--expect-id`가 있으면 ID 일치도 요구.

### 9.4 확장 로드
1. `chrome://extensions` → 개발자 모드 켜기 → "압축해제된 확장 프로그램을 로드합니다" → `<설치 폴더>\extension` 선택(`install.cmd`가 경로를 클립보드에 넣는다). 확장 소스를 고치며 시험할 때는 저장소의 `extension\`을 로드해도 된다(같은 `key` → 같은 ID, 등록은 확장 경로와 무관).
2. 표시된 ID가 `extension/extension-id.txt`(`nnpjlobjgbanccjddghlpaafpohfkeph`)와 같은지 확인.
3. `install.cmd` 실행(순서는 1과 바꿔도 됨). 다시 설치했거나 확장 소스를 고친 뒤에는 확장 카드의 새로고침 버튼을 누르고 열린 탭을 새로고침한다(MV3는 기존 탭에 다시 주입하지 않으며, 옛 content script는 DEAD 상태가 된다).
4. Chrome 시작 시 "개발자 모드 확장 프로그램" 경고가 뜰 수 있다. Web Store·CRX 패키징은 하지 않는다.

---

## 10. 테스트
### 10.1 JS (`node --test`, 확장 폴더에서 `npm test`)
| ID | 파일 | 내용 |
|---|---|---|
| S1 | `tests/shared.test.mjs`(신규) | `METHOD_ROUTE`가 `v1-methods.golden.json`의 permission/read/signing과 정확히 같고 `rejected`는 하나도 없음 |
| S2 | 〃 | `v1-limits.golden.json` 모든 사례에서 `checkJson` 결과 일치, 고립 surrogate 문자열·키 거부 |
| S3 | 〃 | `isSupportedPageUrl`: https 허용, `http://localhost:5173`·`http://127.0.0.1` 허용, `http://example.com`·`http://[::1]`·`file:` 거부. `v1-origins.golden.json` 전 사례(끝 점·포트 0·빈 라벨·64자 라벨·257바이트 origin·`$`·`!`·`~` host 거부, 248바이트 host·IDN·IPv4 허용)가 S3·B7(background)·P1(provider 사본)·yw-core와 같은 결과 |
| P1 | `tests/provider-main.test.mjs`(갱신) | `ethereum` 없으면 `configurable:true` 등록 + `ethereum#initialized`, 있으면 그대로(기존 159-181 유지), announce는 항상(모드 확정 후. 그 전 `requestProvider`는 확정 시 1회로 답함, `bridge-init` 없으면 10 s 뒤 기본 신원), rdns 값, `window.yourWallet` 없음 |
| P2 | 〃 | provider 객체가 확장 가능하고 내장 멤버(`isRabby`·`_metamask`·`send`·`sendAsync` 포함)는 덮어쓸 수 없음, 열거 멤버 집합이 §2.5 표와 정확히 같음 |
| P3 | 〃 | `on/addListener/once/off/removeListener/removeAllListeners/listenerCount`, 알 수 없는 이벤트 등록이 throw하지 않음, 리스너 예외 격리 |
| P4 | 〃 | `connect`는 chainId를 처음 알 때 1회. 일시적 끊김(content 4900 응답)에 `disconnect` 없음. page `disconnect` 수신 시 `disconnect` 1회 |
| P5 | 〃 | 605 s 시간 초과(`mock.timers`)에 -32603 + page `cancel` 전송, 604 s에는 아직 대기 |
| P6 | 〃 | 같은 채널 `bridge-init` 재수신 허용, 다른 채널 무시, 채널 없을 때 10 s 대기 후 4900. `bridge-claim`(보안 검토 M4): 형식 오류 무시, 먼저 잡힌 채널이 이김 — 다른 채널의 `bridge-claim`·`bridge-init`(모드 포함) 무시, 잡힌 뒤 `bridge-init` 전에는 미연결이고 요청은 대기, 잡힌 채널의 `bridge-init`이 열고 저장 모드를 정함, 열린 뒤 위조 claim·init·다른 채널 응답은 채널·모드를 바꾸지 않음 |
| P7 | 〃 (§2.12) | 모드 전달: `compatMode` 없음·`"MetaMask"`·`"on"`·`""`·숫자·null·추가 키인 `bridge-init` 무시(채널·모드 없음), 첫 유효 값이 문서 모드, 이후 다른 모드 무시, 10 s 기본값 확정 뒤 늦은 `bridge-init`은 채널만 |
| P8 | 〃 | 모드별 플래그(`isMetaMask`·`isRabby`·`_metamask`, 확정 전에는 기본값)와 EIP-6963 `name`·`rdns`, 우리 PNG 아이콘, 페이지 uuid 하나, 호환 모드에서 "Your Wallet" 알림 없음(신원 1개) |
| P9 | 〃 | `window.ethereum` 우선권: 임시 구간에 MetaMask가 대입 → 확정 시 되찾음 + `ethereum#initialized`; 확정 뒤 대입(strict 포함)은 예외 없이 무시; configurable 재정의는 예외 없이 성공하고 `requestProvider`·`DOMContentLoaded`·`load`에서 되찾음; 우리보다 먼저 있던 MetaMask(일반 대입) → 우리 것(두 호환 모드); non-configurable 캐시 setter(Rabby 방식) → setter로 들어감; non-configurable 쓰기 불가 → 그대로·예외 없음·알림은 감; 기본 모드는 종전 규칙 |
| P10 | 〃 | EIP-6963 가로채기: 호환 모드에서 남의 `io.metamask`·`io.metamask.flask`·`io.rabby`(대소문자 무관) 알림은 페이지 일반·capture 리스너 모두 못 받고 `io.coinbase.wallet`·`app.phantom`·우리 rdns·`io.metamask.evil` 등은 받음, 이상한·적대적 `detail`은 예외 없이 통과; 기본 모드와 모드 확정 전에는 아무것도 막지 않음 |
| P11 | 〃 | `_metamask.isUnlocked()`: `eth_accounts` `[]`→false, `[주소]`→true, 오류·배열 아님→false, DEAD→false(거부 없음); 기본 모드에는 `_metamask` 없음 |
| P12 | 〃 (§2.5 레거시 API) | `enable` → `eth_requestAccounts`; `send(method, params)`가 결과로 resolve·`request` 오류로 reject(4200·-32602 그대로); `sendAsync`·`send(payload, cb)`의 성공·오류 응답 형식(`id` 그대로·없으면 `undefined`, `data`는 있을 때만), 즉시 실패도 반환 뒤 콜백 1회; 배치: payload 순서, 원소별 오류, 빈 배열, 형식 오류 원소가 하나라도 있으면 아무것도 보내지 않고 TypeError, 65개 배치의 마지막 원소 -32005; 동기 `send(payload)`: `eth_accounts`·`eth_coinbase`·`net_version`만 캐시에서(전송 0), 그 밖(`eth_uninstallFilter` 포함)은 코드 없는 `Error`; 잘못된 payload·callback → TypeError(전송 0); 던지는 콜백은 `reportError`로 1회 보고(없으면 무시)되고 이후 요청 정상; 세 모드와 모드 확정 전 모두 같은 non-writable 멤버 |
| C1 | `tests/content.test.mjs`(신규, `ContentBridge` 어댑터 사용) | 첫 요청 전에는 port를 열지 않음. IDLE→CONNECTING→ACTIVE, 큐 순서 유지 |
| C2 | 〃 | port 끊김 → pending 4900, IDLE. 다음 요청이 재연결해 성공 |
| C3 | 〃 | `isContextValid() === false` → DEAD, page `disconnect` 1회, 이후 4900 "Wallet extension was reloaded." |
| C4 | 〃 | `pagehide` 후 IDLE(DEAD 아님), 5 s 연결 시간 초과, 250 ms 재연결 간격, 미허용 메서드(`wallet_addEthereumChain` 포함)는 연결 없이 4200 |
| C6 | 〃 (§2.13) | `btcCompatMode = "off"`: `btc_requestAccounts`·`btc_getAccounts`·`btc_getNetwork`·`btc_signMessage`·`btc_disconnect`는 연결 없이 4200; `solCompatMode = "off"`의 `sol_connect`·`sol_signTransaction`은 그대로 전달(`compatMode` 없음), `phantom`이면 `compatMode: "phantom"`으로 전달; `unisat`·`xverse`는 `btc_*` 전달 |
| C5 | 〃 (§2.12) | `bridge-init`에 문서 모드, content→bg `request`에 호환 모드일 때만 `compatMode`(background 파서가 그대로 수락), 페이지 요청의 `compatMode` 키는 거부, 잘못된 모드로 `ContentBridge` 생성 시 TypeError; `loadCompatMode`: 유효 값 그대로, 없음·대소문자 다름·숫자·null·객체 아님 → `off`, 거부·예외 → `off`, 응답 없음 → 3 s에 `off`·늦은 응답 무시 |
| E1 | `tests/compat-delivery.test.mjs`(신규) | 실제 `provider-main.js`(MAIN)와 `shared.js`·`content-core.js`·`content.js`(ISOLATED)를 두 VM world + 공유 postMessage로 실행: `chrome.storage.local.get("compatMode")` = metamask → 저장소 응답 전에는 기본 플래그·알림 없음 → 응답 후 MetaMask 알림 1개·`isMetaMask` true → `window.ethereum.request(eth_requestAccounts)` → content port 요청 `compatMode` → `BackgroundRouter` native 봉투 `context.compatMode = "metamask"`, `topOrigin` = sender origin, 10개 키 → 응답이 페이지까지 돌아옴 |
| E2 | 〃 | 저장소 거부·`"MetaMask"` 값·예외 → 기본 신원, port 요청·봉투 context에 `compatMode` 없음(9개 키) |
| E4 | 〃 (§2.5, 보안 검토 M4) | 두 스크립트 로드 직후 저장소 응답 전에 페이지가 자기 채널로 `bridge-init`·`bridge-claim`·`disconnect`를 보냄 → 미연결 유지, 요청 대기 → 저장소 응답 뒤 content 채널·저장 모드(metamask)로 열림, 요청이 content port와 native 봉투까지 가고 응답이 페이지로 돌아옴 |
| B1 | `tests/extension.test.mjs`(갱신) | 한 activation에서 요청 5,000개 순차 성공(가짜 `now()`를 요청마다 25 ms 진행, 수명 상한 회귀). `MAX_NATIVE_CONNECTION_ATTEMPTS` 테스트(433)는 "재연결 횟수 무제한 + backoff 간격"으로 반전 |
| B2 | 〃 | 토큰 버킷: 81번째 즉시 요청 -32005, 1 s 뒤 회복 |
| B3 | 〃 | 중복 pending id는 무시되고 activation 유지(261, 515 반전). 형식 오류 메시지가 activation을 끊지 않음 |
| B4 | 〃 | native 프레임 오류·순번 건너뜀·`accountsChanged` 주소 17개 → native만 끊기고 pending 4900, activation 유지, 다음 요청이 새 세션으로 재연결. 주소 16개는 전달 |
| B5 | 〃 | 기한 타이머: `eth_blockNumber` 60 s·`personal_sign`·`sol_signAndSendTransaction` 600 s(봉투 `deadlineUnixMs`도 같은 값) → content에 -32603, native `cancel`이 `v1-cancel.golden.json` 형태 |
| B6 | 〃 | native 끊김 후 backoff: 답 없이 끊기거나 `NATIVE_QUICK_UNAVAILABLE_MS` 뒤에 4900만 답한 연결 반복 시 1 s, 2 s, 4 s… 30 s 상한, 그동안 로컬 4900 "Wallet is unavailable."; 그 시간 안에 4900을 답하고 끊긴 연결은 몇 번이든 1 s 뒤 재연결(지수 구간 뒤에도 1 s로 복귀), `nativeStatus()`는 `unavailable` |
| B7 | 〃 | `deriveSenderContext`: §2.4 표 전부 |
| B8 | 〃 (§2.12) | content `compatMode` → 그 요청 봉투 `context.compatMode`만(activation context 불변, 기본 모드 9개 키), `"off"`·모르는 값·null·숫자는 무시(형식 오류); `nativeStatus()`: 처음 `unknown` → 요청 중 `checking` → 응답 `connected` → 정상 연결 종료 `unknown` → 4900만 받고 끊김 `unavailable`, 상태 조회가 native를 열지 않음; `popupStatusMessage` 형식; `isPopupSender`: 팝업 페이지만 허용, 탭·다른 확장·다른 페이지·웹 페이지 거부 |
| S4 | `tests/shared.test.mjs` | `COMPAT_MODES`·`normalizeCompatMode`·`POPUP_PORT_NAME`, content→bg `compatMode` 선택 키 규칙, page `request`의 `compatMode` 거부 |
| S10 | 〃 (2026-11-14) | `LANGUAGE_STORAGE_KEY = "yourWalletLanguage"`, `LANGUAGES = ["ko","en"]`, `normalizeLanguage`는 `"ko"`·`"en"`만 그대로, 대소문자 다름·`en-US`·빈 값·숫자·null·객체 → `ko` |
| PO1 | `tests/popup.test.mjs`(신규) | 모드 라벨 3개·카드 설명 3개·경고 문구·"다음 페이지 로드부터 적용" 문구·상태 제목 정확히, 사용자 문구에 `yw-app` 없음, 상태 표시(`연결됨`·`확인 중`·`연결 안 됨`·`확인 불가`, 모르는 값 → `확인 불가`)와 tone(`ok`·`neutral`·`bad`·`neutral`), 상태 메시지 정확한 키, 저장 값 |
| PO2 | 〃 | `popup.html`: `lang="ko"`(첫 값, `popup.js`가 언어대로 바꾼다), 머리글의 언어 토글(`lang-ko`·`lang-en` 단추, 2026-11-14), module script 세 개(`../src/shared.js`·`../src/popup-core.js`·`../src/popup.js`, 이 순서, 2026-11-11 — 전에는 `../src/popup.js` 하나), 인라인 코드·스타일·원격 URL 없음, `popup.js`가 쓰는 id가 모두 있음. `popup.css`: 라이트 전용(`prefers-color-scheme`·`@font-face` 없음), §2.12 모양의 토큰 값, ok → 성공·bad → 고위험·경고 → 주의 색 |
| PO3 | 〃 | 가짜 DOM·`chrome`으로 `popup.js` 실행: 모드마다 카드(`label.mode` > 라디오 + 이름·한 줄 설명), 저장된 모드 선택 표시, 계열 경고는 모드가 `off`가 아닐 때만 보임(Bitcoin `off` → 숨김, `xverse` 선택 → 보임·`btc-saved`에 저장 문구), MetaMask 선택 시 `chrome.storage.local.set({ compatMode: "metamask" })`·저장 문구, 팝업 port `your-wallet-popup-v1`의 `connected` → "연결됨" 후 port 닫음 |
| PO4 | 〃 (2026-11-11; 2026-11-14부터 PO1–PO4는 한국어 표 `.ko`를 본다) | 저장소·background가 답하기 전(모듈 평가 직후)에 `localStorage`의 지난 모드·상태로 카드 선택·경고·`metamask-note`·상태 알약("지난번에 확인한…")이 그려짐, 그 사이 사용자가 바꾼 계열은 늦은 저장소 값이 덮지 않음, 저장소 값으로 다른 계열 갱신·캐시 갱신, 실제 상태 답이 오면 바꾸고 기억; 캐시 파서는 키·값이 틀리면 무시 |
| PO5 | 〃 (2026-11-14) | 팝업 문구 키마다(`TEXT` 16개, 상태 4개의 이름·설명, 세 계열 모드의 이름·설명) 한국어·영어가 모두 있고 키·값 순서가 같음, 영어에 한글(`[\u1100-\u11FF\u3130-\u318F\uAC00-\uD7AF]`) 없음, 모드 설명은 언어마다 한 줄(80자 미만), `texts`·`statusView`·`modeOption`은 `en` 밖이면 한국어, `languageUpdate`는 `"ko"`·`"en"`만 `{ yourWalletLanguage }`, 캐시 파서 `parseCachedLanguage` |
| PO6 | 〃 (2026-11-14) | 가짜 DOM으로 `popup.js`: 캐시 언어(영어)로 첫 그림(`<html lang>`·`aria-pressed`·제목·모드 이름·상태 알약), 저장소 언어(한국어)가 오면 다시 그림·캐시 갱신, 토글 `lang-en` 클릭 → 곧바로 경고·저장 결과 줄·상태·모드 이름이 영어(라디오 선택 유지), `chrome.storage.local.set({ yourWalletLanguage: "en" })`과 캐시, 다시 `lang-ko` |
| S9 | `tests/shared.test.mjs` (2026-11-12) | `sol_signTransaction`·`sol_signAllTransactions`·`sol_signAndSendTransaction`의 route는 `"signing"`, 계열 `sol`. `sol_signAndSendAllTransactions`와 `btc_signPsbt` 등 Bitcoin 거래 메서드는 `null`(허용 표 밖). S1 개수: 허용 40, `rejected` 35 |
| P13 | `tests/provider-main.test.mjs` (Wallet Standard 거래, 2026-11-12 재작성) | features에 `solana:signTransaction`·`solana:signAndSendTransaction`, 둘 다 `["legacy", 0]`; 입력 1개의 정확한 와이어 JSON, 입력 3개 → `sol_signAllTransactions` 한 번; 입력의 `options`·`chain: undefined` 키 허용; 다른 계정 → 4100·전송 0; 잘못된·섞인 `chain` → -32602; 33개·1,233 B·서명 수 0 → 로컬 -32602; 메시지 바이트·길이를 바꾸거나 슬롯 두 개를 바꾼 앱 응답 → -32603; 전송 옵션 정규화(`{preflightCommitment:"singleGossip", skipPreflight:true, maxRetries:undefined, mode:"parallel", foo:1}` → `{preflightCommitment:"confirmed", skipPreflight:true}`), `minContextSlot:-1` → -32602; signAndSend 입력 2개는 순서대로 전송, 두 번째 실패 → 첫 서명을 `data.signatures`에 담아 거부; 첫 전송 응답 전 `solAccountsChanged`(다른 키·`[]`) → 두 번째 전송 없이 4100 + `data.signatures` |
| P14 | 〃 (Phantom 거래, 2026-11-12 재작성) | 가짜 `Tx`·`VTx` 페이지 클래스(`vm.runInContext`): `signTransaction`이 페이지 클래스 인스턴스를 돌려주고 legacy serialize 옵션이 기록됨; signAll은 요청 하나; signAndSend는 base58 `{signature, publicKey}`; signAndSendAll 두 건 사이 계정 변경 → 두 번째 전송 없이 4100 + `data.signatures`; serialize가 던지면 -32602·전송 0; 미연결 → 4100; `request({method:"signTransaction", params:{transaction}})`; `params.message`(bs58)는 0 슬롯 n개로 감싸 `{publicKey, signature}`를 돌려줌. M01 짝: 거래 모양 바이트의 `signMessage`는 `sol_signMessage`만 보낸다 |
| P17 | `tests/provider-main.test.mjs` (2026-11-11) | MetaMask 모드: `metamask-multichain-provider` 요청(정수·문자열 id)에 즉시 4200 답(정확한 모양, `targetOrigin`), wire 요청 0, 콘솔 경고 1회; 알림·`metamask-provider` substream·이상한 id·다른 origin·`metamask-inpage` 대상은 무시; Rabby·기본 모드와 실제 MetaMask 알림(모드 확정 전·후)이 있는 페이지는 답하지 않음 |
| P18 | 〃 | 호환 모드의 `metamask_getProviderState` = `eth_accounts`·`eth_chainId`·`net_version` 세 요청으로 `{ accounts, chainId, isUnlocked, networkVersion }`, 오류는 그대로 거부; 기본 모드는 와이어로 그대로 |
| N1 | `tests/native-contract.test.mjs`(갱신) | request·cancel 골든과 바이트-필드 일치, response·event·unavailable 골든을 받아 올바르게 전달, `validateNativeManifest` + 템플릿은 항상 무효 |
| R1 | `tests/router-golden.test.mjs`(2026-12-05 A4-3) | `v1-router.golden.json`의 `constants`가 `background-core.js`의 같은 이름 export와, `errors`가 `shared.ERRORS`와 같음(`EXTENSION_RELOADED`만 골든 밖) |
| R2 | 〃 | 골든의 시나리오마다 가짜 native·가짜 시계(만료 시각, 같으면 만든 순서)로 `BackgroundRouter`를 돌려 페이지·native 토큰 목록이 호출 순서까지 기대값과 같음 |
| AB1 | `scripts/android-bridge.test.mjs`(2026-12-05 A4-5, [15] §7.2) | 자산이 bridge.js의 include 줄을 세 확장 파일의 바이트로 바꾼 것과 같음, 자리표시 한 번, 한 스크립트로 컴파일; include 빠짐·겹침·순서·다른 파일·이상한 include 줄·자리표시 둘·없음·원본 안의 자리표시·CR·BOM·끝 줄바꿈 없음·UTF-8 아님·원본 두 번 → 실패; `checkAsset`이 바뀐 사본을 잡음. 가짜 리스너 객체 VM 페이지: https 최상위에 provider, 페이지에 `__YOUR_WALLET_SHARED__`·`__YOUR_WALLET_CONTENT_CORE__`·리스너 객체 없음, 브리지의 리스너는 capture; `eth_requestAccounts`의 `port-open` → `activated` → `request`(정확한 7키, 출처·탭·프레임 없음) → 응답; 자리표시의 모드와 그 밖 모양은 `off`; iframe·`http://dapp.example`·IP·`[::1]`·사용자 정보·`data:`·`file:`·포트 0·리스너 객체 없음·가짜 객체 → 아무것도 설치 안 함, 리스너 객체도 지움(2026-12-05 A4-5 검토; 지울 수 없으면 둠), 루프백 http는 설치; 지울 수 없는 리스너 객체에도 설치; 두 번 돌아도 하나; 지금 포트가 아닌·글 아닌·JSON 아닌·키 다른 앱 메시지 버림, `port-closed` → 4900과 새 포트, 닫힌 포트의 늦은 답 버림; 5 s 연결 시간 초과에 `port-close`; 한도 넘음 -32600·모르는 메서드·Bitcoin off 4200은 앱에 아무것도 안 감; 신뢰 안 된 `pagehide`·`freeze` 무시, 진짜는 `disconnect`+`port-close`; 설치 뒤 `Date.now`·`crypto`·리스너 이름 변조와 `Object.prototype`에 더한 상속 키(`origin`·`tabId`·`isMainFrame`)는 브리지 코드가 보내는 것을 바꾸지 않음; 설치 직후의 가짜 `bridge-init`이 채널을 못 빼앗음. (2026-12-05 A4-5 검토; 전에는 'JSON 변조에도 앱에 가는 것은 브리지의 모양과 키뿐'이라 적었으나 그 시험은 provider가 브리지 앞에서 실패해 아무것도 보지 않았고, 그 주장은 틀렸다) `port-open`이 나간 뒤 `JSON.stringify`·`parse`를 바꿔도 `activated`는 브리지의 `decode`로 읽히고 줄 선 요청은 브리지의 `encode`로 정확한 7키로 감; `Date.now`를 바꿔도 다시 연결은 250 ms를 기다림; 페이지가 `Object.prototype.toJSON`을 더하면 브리지가 보내는 글 전체를 페이지가 고름(문서로 둔 시험 — 거르는 것은 `:browser`·`doc_host`·라우터, [15] §18 102 (9)); 맞는 채널 nonce의 요청이라도 다른 창(`event.source`)이나 다른 출처(`event.origin`)에서 오면 앱에 아무것도 안 가고 답도 없음, `bridge-claim`은 `location.origin`을 대상으로 보냄 |
| M1 | `tests/manifest.test.mjs`(신규) | `JSON.parse`한 manifest에서 `key`를 뺀 값이 §2.2 객체(`action` 포함)와 deep-equal(키 순서 무관, `action.default_icon`·`icons` 포함), `extensionIdFromKey(manifest.key)` == `extension-id.txt`, 호스트 권한·선택 권한·CSP 키 없음 |
| M2 | 〃 | 가짜 `chrome`으로 `background.js`를 로드했을 때 `onConnectExternal`·`onMessageExternal`·`onMessage` 등록 0회. 팝업 port: router 전 `unknown`(native 0회), 응답 받은 뒤 `connected`, 탭 sender·다른 페이지는 port 닫힘·메시지 없음 |
| H1 | `tests/yw-host-process.test.mjs`(신규, `native-host-process.test.mjs` 대체) | `target/debug/yw-host.exe`(`CARGO_TARGET_DIR`가 있으면 그 아래 `debug/yw-host.exe`, [09] §2.2)가 없으면 `process.env.YW_CHECK === "1"`이면 실패, 아니면 skip([01] §4.1). yw-host 프로세스마다 `LOCALAPPDATA`는 빈 임시 폴더다. Node `net.createServer().listen(<테스트 pipe>)`로 가짜 yw-app을 만들고 yw-host를 실행(중계·hello-reject 사례는 `YW_TEST_NO_SPAWN=1`): hello 형식, 바이트 그대로 양방향 중계, 잘못된 origin 인자 → 종료 2·출력 없음, 서버 없음(`YW_TEST_NO_SPAWN=1`) → 4900 응답 후 종료 3, 서버 없음 + `YW_TEST_DATA_DIR`의 settings.json `{"version":1,"browserAutoLaunch":false}`(`YW_TEST_NO_SPAWN` 없음) → 8 s 안에(§7.4 연결 기한 10 s보다 짧게) 4900·종료 3. 가짜 서버는 node.exe이므로 서버 프로세스 검증(§8.1)의 기대 이미지를 `YW_TEST_APP_IMAGE` = `process.execPath`로 준다. 기대 이미지가 다른 파일(`yw-host.exe`)이면 서버는 연결만 되고 hello를 한 바이트도 받지 못하며 yw-host는 4900·종료 3(impostor 사례). pipe 소유자 검사(yw-host는 hello 전에 서버 pipe의 소유자가 현재 사용자인지 `GetSecurityInfo` OWNER로 확인하고, 아니면 UNAVAILABLE·요청마다 4900)는 Node 서버로 다른 소유자를 만들 수 없으므로 `crates/yw-host/tests/owner.rs`(기대 SID 주입: 일치 → 중계, 불일치 → 4900; 서버 프로세스 검사 주입: 거부 → hello 없음, 검사가 받는 pid = 서버 pid; 실제 검사: 테스트 프로세스는 자기 실행 파일로 통과, cmd.exe·없는 파일·없는 pid로 거부)와 yw-win `tests/pipe.rs`(나중 인스턴스의 소유자·DACL 불일치 → `AlreadyExists`)가 맡는다 |

H1을 위해 yw-host는 **debug 빌드에서만**(`cfg!(debug_assertions)`) 환경 변수 `YW_TEST_PIPE_NAME`(pipe 전체 이름 대체), `YW_TEST_NO_SPAWN=1`(yw-app 실행 생략, `browserAutoLaunch` false와 같음), `YW_TEST_DATA_DIR`(settings.json 폴더 대체, §7.4), `YW_TEST_APP_IMAGE`(서버 프로세스의 기대 이미지 대체, §8.1)를 읽는다. release 빌드는 무시한다. yw-app도 **debug 빌드에서만** `YW_TEST_PIPE_NAME`(`\.pipe`로 시작할 때)을 pipe 이름으로 쓴다(M5 headless E2E: 버리는 `LOCALAPPDATA` + 테스트 pipe로 실제 yw-host ↔ yw-app 중계 확인).

### 10.2 Rust
| ID | 크레이트 | 내용 |
|---|---|---|
| R-F1 | yw-json `frame` | `archive/spec-v2.4:crates/native-host/src/lib.rs:444-572`에서 이식: 왕복, 깨끗한 EOF → None, 길이 0·1,048,577 → Oversized(할당 전, 페이로드 읽지 않음), 절단 길이·페이로드, LE 고정(`02 00 00 00 7b 7d` → `{}`) |
| R-J1 | yw-json | `v1-limits.golden.json` 전 사례, 중복 키·후행 데이터·비객체 루트 거부, 정수 접근자([01] §2.3, §6.1 `.0` 허용 규칙): `1.0`은 `as_u64_allow_dot_zero` 통과·`as_u64` 거부, `1e0`·`1.00`·`-1`은 둘 다 거부, `18446744073709551616`은 둘 다 `None` |
| R-H1 | yw-host | 인자: 정확한 origin만 통과, 끝 `/` 누락·대문자·다른 ID 거부 |
| R-H2 | yw-host | UNAVAILABLE 응답기: 골든 request → `v1-unavailable-response.golden.json`(sequence 1), cancel·`version` 2·형식 오류 → 출력 없음 |
| R-H3 | yw-host | 메모리 스트림으로 중계 바이트 동일성, 1 MiB 초과 시 종료 코드 4/5 |
| R-H4 | yw-host | `auto_launch_enabled`(§7.4)와 연결 루프(가짜 connect·spawn·시계 주입): settings.json `{"version":1,"browserAutoLaunch":false}` → spawn 0회, 대기 없이 UNAVAILABLE(골든 request → 4900, 종료 3). 파일 없음·깨진 JSON·`version` 2·키 없음·`"false"` 문자열·65,537 B 파일 → spawn 1회 후 10 s에 UNAVAILABLE |
| R-P1 | yw-host·yw-app | hello/hello-ack/hello-reject 인코딩·파싱(골든 `pipe-hello.golden.json`, `pipe-hello-ack.golden.json`) |
| R-P2 | yw-app(Windows) | 테스트 이름으로 pipe 서버 생성 → `GetSecurityInfo`로 DACL이 사용자 SID ACE 1개뿐인지, 두 번째 프로세스의 첫 인스턴스 생성이 `ERROR_ACCESS_DENIED`인지, 5번째 클라이언트가 `ERROR_PIPE_BUSY`인지 |
| R-E1 | yw-app `envelope` | request·cancel 골든 → 기대 구조체. `archive/spec-v2.4:crates/native-host/src/wire.rs:1118-1143,1195-1255`(모르는 키·폭·리터럴·route, cancel 순번) 이식 |
| R-E2 | yw-app `envelope` | `encode_response`·`encode_event`가 골든과 값 동일, 1 MiB 초과 결과 → -32603 "Response too large." |
| R-E3 | yw-app `envelope`·디스패처 (§2.12) | 골든 context에 `compatMode` `"metamask"`·`"rabby"` → `Some`, 골든(키 없음) → `None`; `"off"`·`"MetaMask"`·`"RABBY"`·`""`·끝 공백·null·숫자·bool·배열·객체 → 그 요청만 -32600; `compatMode` + 추가 키, `compatMode` + 필수 키 누락 → -32600; 연결 요청이 승인 큐에 실제 origin과 `compat_mode`로 들어감, 잘못된 모드 뒤에도 연결 유지; 배지 문구 `호환 모드: MetaMask`·`호환 모드: Rabby` |
| R-M1 | yw-core `policy` | `Method::ALL`·route가 `v1-methods.golden.json`과 같고 `rejected`는 `Method::parse`가 `None` |
| R-V1 | yw-app `params` | `archive/spec-v2.4:crates/broker/src/params.rs:673-829` 이식 + 반전·추가: EIP-55 체크섬 주소 허용·틀린 체크섬 거부, 대문자·앞자리 0 quantity 정규화, `to` 없는 `eth_call`, personal_sign UTF-8·hex, typedData 객체·문자열, EIP-1898 객체, `data`=`input` 허용·불일치 거부, getLogs 범위 규칙(§3.4, B = 20,000을 인자로 주입): 숫자 쌍 `to − from` 10,000 통과·10,001 거부·`from > to` 거부, `fromBlock` B−10,000 + `toBlock` `latest` 통과·B−10,001 거부, `fromBlock` 0x0 + `safe` 거부, `fromBlock` B+1 + `latest` 통과, 둘 다 태그·둘 다 생략 통과, `fromBlock`·`toBlock`의 `earliest`·`pending` → -32602 |
| R-ERR | yw-core `policy`·yw-app | `ProviderError` 전 변형의 code·message가 §5 표와 일치(yw-core), `BrowserOrigin::parse`가 §4.7 규칙(yw-core), 상위 RPC 오류 정화 규칙(yw-app) |
| R-D1 | yw-app 디스패처 | 같은 문서 요청 10,000개 처리(가짜 시계 50 ms 간격, 수명 상한 없음), 같은 시각 41번째 요청 -32005 |
| R-D2 | 〃 | JSON 파싱 불가 프레임·봉투 오류·순번 역행 뒤에도 연결 유지, 다음 요청 정상 응답(D23) |
| R-D3 | 〃 | 끝나지 않는 가짜 승인이 열린 동안 read 응답 완료, cancel이 창을 닫고 응답 없음, 요청 기한 만료 -32603(read 60 s, signing 600 s), 창 표시 후 120 s → 4001 "Request expired.". 가짜 시뮬레이션 실패(RPC 오류·revert·`simulation = unsupported`)에서도 `eth_sendTransaction`은 가짜 승인 → tx hash, 가짜 거부 → 4001(시뮬레이션 기인 오류 코드 없음, §5) |
| R-D4 | 〃 | origin당 승인 17번째·전체 65번째 → -32005, 연결 창 중복 → -32002 |
| R-D5 | 〃 | `eth_getLogs` 태그 해석(§3.4, 가짜 RPC·시계): 캐시 12 s 이내면 `eth_blockNumber` 호출 0회, 12,001 ms 경과 또는 캐시 없음이면 1회 후 범위 검사, 둘 다 태그면 0회, `eth_blockNumber` 실패 → 4901, 전달된 params의 태그가 그대로임, 검사는 read 워커에서 실행(reader 스레드는 블록되지 않음) |
| R-RT | yw-engine `browser::router`(2026-12-05 A4-3, `tests/browser_router.rs`, `tests/fuzz_lite_router.rs`) | `v1-router.golden.json`의 상수·오류(`ProviderError`)와 모든 시나리오(페이지 토큰과 디스패처 토큰을 각각 순서대로); 보낸 봉투·cancel의 키 집합이 `v1-request`·`v1-cancel` 골든과 같고 디스패처 파서(§6.2)가 받음; 실제 `BrowserCore` 위에서 결과 도착, 승인 요청의 출처는 `connect`의 것, 페이지 취소·기한(read 60 s, 승인 600 s)·새 세대가 디스패처를 취소하고 늦은 답은 버려짐, 다른 출처·다른 nonce·다른 세션·순번 다른 답·형식이 틀린 이벤트는 버림, 결과가 `RESPONSE` 한도 초과 → -32603 "Response too large.", 루프백 토글, 디스패처 멈춤 4900·닫기 4900 "Wallet connection closed."; 세대·문서·탭·받은 편지함 상한(가득 찬 탭 기억이 새 탭을 거부하지 않음), 난수 실패는 닫힌 쪽, `PageOut`의 `Debug`에 내용 없음; (2026-12-05 A4-3 검토) 같은 문서의 다시 연결·페이지 `disconnect` 뒤 연결·포트 닫힘 뒤 연결이 버킷을 채우지 않음(열 번 돌려도 디스패처에 ≤ 80), 새 세대는 새 버킷, 같은 문서의 다시 연결은 대기 요청을 `content-port-disconnect`로 취소하고 새 nonce·pending 0, 옛 activation의 늦은 답은 버림; fuzz-lite `router`([09] §2.4) |
| R-G1 | yw-app 권한 | grant 생성·해제·잠금·해제 시 이벤트 순서와 대상 문서, 잠김 동작 표(§4.4), 체인 캐시 병합 규칙(§4.3). 캐시에 없는 origin: `evmChainId` = 1이면 잠김·해제 모두 `eth_chainId` `"0x1"`, 그 뒤 `evmChainId`를 11155111로 바꿔도 같은 origin은 `"0x1"`·`chainChanged` 없음, 새 origin은 `"0xaa36a7"`. `BackupPending`에서 `eth_requestAccounts`·`personal_sign` → 4100. 확인되지 않은 passphrase 세션(`VaultView::PassphraseUnverified`)에서 연결·서명 5종 → 4100 `PassphraseUnverified`(창 없음), `eth_accounts` `[]`·`eth_chainId`·읽기는 정상. 한도(§4.1): 계정 16개 선택 → `연결` 활성·grant 저장·`accountsChanged` 16개, 17개 선택 → `연결` 비활성(grant 검증 함수도 17개 거부). grant 256개 → 기존 origin 재연결은 정상, 새 origin은 창 없이 4100 |
| R-SOLTX | 디스패처·preflight (2026-11-12, yw-engine `tests/browser_chain_dispatch.rs`(2026-11-17 S2 T1 전 yw-app)·yw-app `app_chain_sites.rs`·`app_browser.rs`; 2026-11-21 S4 W0부터 `App`을 만드는 그 시험은 `src/app/tests/chain_sites.rs`·`browser.rs`, 각 파일의 `#[path]` 자식) | Solana 거래 3종: grant 없음 → 4100, grant → `SiteKind::SolTx`가 바이트·모드·batch·옵션과 함께 큐에 들어감, 다른 origin → 4100, params·`chain` 불일치 → -32602, 호환 모드 계열 규칙. preflight: `Revoked`, 백업·카드 게이트, 엔드포인트 없음 4901, Pending (클러스터, 계정) 16건·전체 32건 -32002. 미리보기 실패(제네시스 불일치·전송 오류) → 승인 창 `Failed`, 닫으면 4001(X01 없음). 응답: `chain_answer_value` 한 건·여러 건, `ChainAnswer::SolTx` 대기자의 `browser_sign_cancelled` → 4001, 응답 전 grant 해제 → 4100·바이트 없음, 전송 대기자는 첫 라운드·preflight 오류·만료·**잠금(서명으로 답함)**에 한 번 답함. Bitcoin 거래 메서드는 계속 4200(`btc_transaction_methods_are_unsupported`) |
| R-G2 | yw-app 체인(§4.3, 가짜 레지스트리·체인 상태·RPC) | 사용자 체인(예 OP Mainnet 10 — Base 8453은 2026-11-06부터 내장) 등록 후 `wallet_switchEthereumChain` `0xa` → `null`, 그 origin 문서에만 `chainChanged("0xa")`, `eth_chainId` `"0xa"`·`net_version` `"10"`, 연결·해제 상태면 grant `chain_id` 10 저장, 같은 체인 재전환은 이벤트 없음. 내장 999 → `"0x3e7"`. 전환 후 read는 그 체인 엔드포인트(`rpc:eip155:<chainId>` URL)로만 전달. 차단 체인(`RpcMismatch`) 전환 → 4901, 캐시·grant·이벤트 불변, 상태 초기화 후 같은 전환 성공. `Unverified`·엔드포인트 없음 체인(`rpc:eip155:<chainId>` URL 없음, 템플릿 자격 정보만 있어도 같음)은 전환 성공 후 read 4901이고 RPC 호출 0회. 미등록 `0x89`·`0x0` → 4902. `wallet_addEthereumChain`(미등록·등록 chainId params 모두) → 4200(§6.2 6단계), 레지스트리 불변, 이어서 미등록 chainId 전환은 여전히 4902. 잠김: 전환은 캐시만 바꾸고 해제 시 grant 병합·`chainChanged`. 사용자 체인 삭제 → 그 체인 origin에 `chainChanged(evmChainId)`, 승인 전 signing 4901, 잠긴 동안 삭제된 grant 체인은 해제 시 `evmChainId`로 교체. 전환 판정 중 RPC 호출 0회 |

### 10.3 공유 골든 (`extension/native-host/`)
| 파일 | 상태 | 사용 |
|---|---|---|
| `v1-request.golden.json` | 유지 | N1, R-E1 |
| `v1-cancel.golden.json` | 신규(§6.1) | N1, B5, R-E1 |
| `v1-response-result.golden.json` | 신규(§6.1) | N1, R-E2 |
| `v1-unavailable-response.golden.json` | 메시지를 `"Wallet is unavailable."`로 변경 | N1, R-H2 |
| `v1-event.golden.json` | 신규(§6.1) | N1, R-E2 |
| `v1-methods.golden.json` | `{ "permission": [16개], "read": [15개], "signing": [9개], "rejected": [§3.2의 35개] }`, 각 배열은 §3.1·§3.6·§3.2 순서(Solana 거래 3개는 2026-11-12 `rejected`에서 `signing`의 `sol_signIn` 뒤로) | S1, R-M1 |
| `v1-limits.golden.json` | 신규(아래) | S2, R-J1 |
| `v1-router.golden.json` | 신규(2026-12-05 A4-3, 아래) | R1, R2, R-RT |
| `pipe-hello.golden.json`, `pipe-hello-ack.golden.json` | 신규(§8.2, ID 자리에 `abcdefghijklmnopabcdefghijklmnop`) | R-P1 |

`v1-router.golden.json`(2026-12-05 A4-3, [15] §7.6): `{ "constants": {§2.8의 기한·문서·pending·토큰 버킷 상수 7개}, "errors": {`shared.ERRORS`의 키: {code, message}, `EXTENSION_RELOADED` 뺀 9개}, "scenarios": [ { "name", "steps": [ { "op", …, "expect": [토큰] } ] } ] }`. 문서 N은 탭 N(Rust는 세대 1), 출처는 `https://dapp.example`, 요청 id는 정수 N의 32자리 hex, 시각은 1,700,000,000,000 ms에서 시작한다. `op`: `connect`(`doc` 또는 `docs` [처음, 끝]), `request`(`method`, `params` 또는 `fill` {`kind` `string`·`array`, `n`}, `id`, `compatMode`, `repeat`, `respond`, `docs`), `cancel`, `disconnect`(`reason`), `portClose`, `advance`(`ms`, 만료된 기한을 시각, 같으면 만든 순서로 실행), `respond`(`id`, `stale`: 순번 +1000), `event`, `raw`(`message`; `$nonce`는 그 문서의 nonce, `$other`는 `f`×64), `nativeDown`, `shutdown`. 토큰: `activated:N`, `closed:N`, `native:request:ID:ROUTE[:COMPAT]`, `native:cancel:ID:REASON`, `result:N:ID`, `error:N:ID:KEY`(`errors`의 키), `event:N:NAME`; 템플릿의 `{doc}`·`{id}`는 그 반복의 값이다. 시나리오는 JS 부동소수 버킷과 Rust 정수 버킷이 정확히 같은 값에서만 비교되도록 짰다(25 ms = 토큰 1개, 24 ms < 1개).

`v1-limits.golden.json`: `{ "limits": { "request": {...}, "response": {...} }, "cases": [ { "profile", "shape", "n", "ok" } ] }`. 각 구현이 `shape`·`n`으로 값을 만든다.

| shape | 만드는 값 | 사례(profile request) |
|---|---|---|
| `depth` | `{"v": X}`, n=1이면 X=`null`, n≥2이면 X는 배열 n−1개를 중첩한 값(`[]`, `[[]]`, …) → depth n | n=32 ok, n=33 거부 |
| `array` | `{"v":[0,…]}` 원소 n개 → items n+1, nodes n+3 | n=4095 ok, n=4096 거부 |
| `object` | 루트가 키 `k0…k(n−1)`, 값 `0`인 평면 객체 → items n, nodes 2n+1 | n=4095 ok, n=4096 거부(nodes 8193) |
| `bytes` | `{"v":"a"×(n−8)}` → 직렬화 n바이트 | n=1,048,576 ok, n=1,048,577 거부 |

response 프로필 사례: `array` n=262,141 ok, n=262,142 거부(nodes 262,145. 직렬화 약 512 KiB라 bytes 한도에 먼저 걸리지 않음), `depth` n=32 ok·33 거부, `bytes`는 request와 같다.

### 10.4 수동 E2E (M5, 판정 정본은 [09](09-testing.md))
1. Sepolia dApp에서 EIP-6963 목록에 "Your Wallet (EVM)" 표시, 연결 창(origin·계정 선택), `eth_accounts`. yw-app이 꺼진 상태의 첫 요청이 10 s 안에 응답(자동 실행). `browserAutoLaunch` 끔 → yw-app 실행 없이 4900 "Wallet is unavailable."(D24).
2. 읽기, `wallet_switchEthereumChain`(Sepolia↔mainnet↔HyperEVM, yw-app 설정에서 추가한 사용자 체인으로 전환 후 읽기가 그 체인 RPC로 감, 미등록 4902 → 이어서 dApp의 `wallet_addEthereumChain` 4200, `RpcMismatch` 상태 체인 4901), 다른 탭 `chainChanged`(사용자 체인 포함).
3. ETH·ERC-20 송금(시뮬레이션 실패·미지원이면 고위험 경고 + 확인 후 승인 가능, dApp은 tx hash를 받고 시뮬레이션 기인 오류 코드는 없음), `personal_sign`, SIWE(도메인 불일치 거부), `eth_signTypedData_v4`(Permit2 포함).
4. 키를 지운 사본 폴더(다른 ID)로 로드한 확장의 `connectNative` 거부.
5. 오류 요청(잘못된 params, 4200, 2 MiB 요청) 뒤 같은 탭의 다음 요청 성공. 승인 창이 열린 동안 다른 탭 읽기 응답(2026-12-06 A4-9, [15] §18 108 (3): Android의 앱 내 브라우저에서는 창이 브라우저를 덮는 동안 WebView 145가 탭의 메시지를 쥐었다가 창이 닫힌 뒤 건넸으므로 그 읽기는 창이 닫힌 뒤 응답했다; 보이지 않는 탭도 다시 보일 때. 2026-12-06 A4-9 검토: 이것은 본 WebView의 동작이지 앱이 강제하는 규칙이 아니어서, WebView가 멈추지 않는 페이지는 그동안에도 물을 수 있다), 탭을 닫으면 창 닫힘. 승인 창 120 s 방치 → 4001 "Request expired."(D23). 대기열에서 600 s 초과 → -32603 "Request timed out.".
6. `chrome://serviceworker-internals`에서 worker 중지 후 새로고침 없이 다음 요청 성공. 잠금·해제·연결 해제 시 `accountsChanged`. localhost 토글 꺼짐 → 4100.
7. `chrome://flags#launch-windows-native-hosts-directly` 켬·끔 각각에서 1–2 반복.
8. 호환 모드(§2.12): 팝업 상태·모드 저장, 모드마다 test-dapp C01–C05와 실제 MetaMask 전용 Sepolia dApp(연결·SIWE), 실제 MetaMask·Rabby를 끈 상태와 켠 상태 각각. 판정 절차는 [09](09-testing.md) §5.6 M5-15–M5-20.
9. Solana dApp 거래(2026-11-12, D38, 판정 정본 [09](09-testing.md) M7-10 이후): devnet에서 wallet-adapter 데모(legacy·v0), v0+ALT 스왑(skipPreflight 포함), test-dapp의 다른 수수료 지불자 부분 서명, signAll ×3, signAndSend 착지와 활동 표시, durable nonce 서명만, YubiKey signTransaction(3회 터치)·signAndSend, Phantom 모드 사이트(`message` 형식 포함), 전송 중 잠금(서명 응답, 잠금 해제 뒤 재개), `signMessage`로 보낸 거래 바이트 → M01 차단.

---

## 11. 구현 시 확인
| # | 확인할 것 | 방법 | 실패 시 대안 |
|---|---|---|---|
| 1 | `http://localhost/*` 패턴이 모든 포트에 매치되는가 | `http://localhost:5173` 페이지에서 `window.ethereum` 존재 확인 | 두 content script에 `http://localhost:*/*`, `http://127.0.0.1:*/*` 추가(그래도 안 되면 자주 쓰는 포트를 명시) |
| 2 | yw-host의 `AllowSetForegroundWindow`로 승인 창이 앞으로 오는가(직접 실행·cmd 경유 각각) | E2E 3 | [04](04-app-ui.md)의 `FlashWindowEx` 작업 표시줄 알림만 사용 |
| 3 | yw-host가 실행한 yw-app이 yw-host 종료 후에도 살아 있는가(Chrome job 객체) | Chrome 종료 후 작업 관리자 확인(M5) | `CREATE_BREAKAWAY_FROM_JOB` 실패 시 플래그 없이 실행(§7.4). 그래도 같이 죽으면 D24에 따라 자동 실행을 끈다: `browserAutoLaunch` 기본값을 `false`로 바꾸고([04] §6.1과 §7.4 `auto_launch_enabled`의 기본값 함께) 사용자가 yw-app을 먼저 수동 실행. 기본값은 이미 저장된 `true`에 닿지 않으므로 S15에서 끄거나 저장값도 바꾼다([09] M5-13) |
| 4 | Chrome이 2^31 이상 정수(`deadlineUnixMs`)를 정수 어휘로 넘기는가 | 첫 request 프레임 로그(디버그 빌드에서 바이트 덤프) | 이미 `.0` 허용 규칙으로 대비됨. 다른 형태(지수 표기 등)가 보이면 §6.1 규칙에 추가 |
| 5 | cmd.exe 경유 실행 시 사용자 이름에 공백·비ASCII가 있는 경로가 동작하는가 | 해당 경로로 `install.cmd -InstallDir <경로>` 후 E2E 1 | 사용자 프로필 아래의 단순 경로(예: `-InstallDir "%USERPROFILE%\Apps\YourWallet"`) 사용. 프로필 경로 자체가 문제면 설치 프로그램이 새로 만드는 다른 폴더(현재 사용자·SYSTEM·Administrators만 쓰기, [01] §9.2 6) |
| 6 | MV3 worker가 native 포트 연결 중 유지되고, idle 종료 후 content 재연결이 worker를 깨우는가 | E2E 6 | 없음(§2.7 설계가 두 경우를 모두 처리) |

---

## 미결 사항
없음. 이전 항목(yw-host의 상관 필드 읽기, 자동 실행 끄기, 요청 기한)은 spec.md §4.1, D24, D23으로 결정되어 본문(§7.4, §7.6, §6.4)에 반영했다. 구현 중 확인할 항목과 실패 시 대안은 §11.

[01]: 01-repo-build.md
[02]: 02-core-keys-vault.md
[03]: 03-evm.md
[04]: 04-app-ui.md
[09]: 09-testing.md
