# 키·니모닉·vault

상위 문서: [spec.md](../spec.md)

- 범위: yw-core의 엔트로피, BIP39, BIP32, SLIP-0010, vault v3·사이드카 바이트 형식, 비밀번호 규칙, 잠금 상태 기계, 메모리 처리, 생성·가져오기·백업 확인, 비밀 표시.
- 마일스톤: M1(이 문서 전체, 단 journal 컨테이너 코덱·`JournalError`는 M4, SLIP-0010·`SolKeySource`는 M7, BTC 경로 사용·CKDpub(`AccountXpub`)은 M8). 판정 기준은 [09](09-testing.md) §5.2.
- 이 문서의 모든 코드는 `yw-core`(unsafe·OS 호출 금지, `getrandom` 예외)에 있다. 파일 입출력과 VirtualLock은 yw-app이 yw-win으로 수행하고, 이 문서는 그 계약(trait)만 정한다.

## 0. 모듈과 공통 규칙

모듈 이름과 배치는 [01](01-repo-build.md) §2.2(D31)를 따른다.

| 모듈 | 내용 |
|---|---|
| `yw_core::entropy` | `RandomSource`(crate 내부 trait), `OsRandom`, `secp_context`; [01] §2.2의 `random_nonzero_id`·`random_below`와 검사한 추출 `fill_checked`·`random_secret`·`random_bytes`·`looks_stuck`(2026-12-13 A7-13, §1.1; 그 전에는 검사 없는 `fill_random`)은 이 trait 위의 함수(오류는 `KeyError::RandomnessUnavailable`) |
| `yw_core::bip39` (`src/bip39/mod.rs` + `english.txt`) | 단어 목록, `Mnemonic`, `WordCount`, 시드 |
| `yw_core::bip32` | `Bip32Path`, `XPriv`, CKDpriv, `AccountXpub`·`derive_public_child`(CKDpub, §3.1, M8), `preview_evm_address`(§10.3); `bip32::path`(`AccountIndex`, 체인별 경로 생성기), `bip32::xkey`(xprv/xpub 문자열, §3.4) |
| `yw_core::slip10` | `Slip10Path`, Ed25519 파생, `SolKeySource`(§3.5) (M7) |
| `yw_core::password` | `VaultPassword`, `Bip39Passphrase` (D8) |
| `yw_core::codec::base58` | base58·base58check (D6; [07](07-solana.md)·[08](08-bitcoin.md)과 공유, M1에서 먼저 구현하므로 [01] §2.2 `codec`은 M1부터 있다) |
| `yw_core::codec::wif` | Bitcoin WIF 디코드·인코드(§8.4) |
| `yw_core::keyimport` | 가져온 개인키의 형식 파서(`ImportKey::parse`), 주소 미리보기(`ImportPreview`). Bitcoin 키의 주소 형식은 계정과 같은 `btc::ScriptType`이고 출력·주소도 같은 코드(`btc::account::kind_for_key`, BIP86 tweak `btc::taproot`)로 계산한다(§8.4, [08] §3.5) |
| `yw_core::vault` | KDF, v3 헤더·payload 코덱, 사이드카, `VaultStorage`, `LockedSlot`, `Vault` 상태 기계, 백업 확인 |
| `yw_core::journal` (M4) | journal 평문 컨테이너 코덱(§5.4), `JournalError`(§10.2). 체인별 레코드 본문은 EVM `journal::evm`([03](03-evm.md) §5.1), SOL [07] §14.1, BTC [08] §12.4, ZEC `journal::zec`([12](12-zcash.md) §12.1) |

공통 규칙(반드시):

- 비밀 타입(`Mnemonic`, `Bip39Passphrase`, `VaultPassword`, `XPriv`, `XKeyParts`, DEK·KEK·시드 버퍼)은 `Clone`·`Copy`·`Display`를 구현하지 않고, `Debug`는 `"<타입명>([REDACTED])"`만 출력한다.
- 비밀 버퍼는 `zeroize::Zeroizing`에 담고, 크기가 정해진 값은 고정 배열(`[u8; N]`)을 쓴다. 가변 버퍼는 `with_capacity`로 최종 크기를 먼저 잡아 재할당으로 사본이 남지 않게 한다.
- `secp256k1::SecretKey`는 `Copy`이므로 사용 직후 `non_secure_erase()`를 호출한다(아카이브 `EphemeralSecpSecret` 패턴, §12).
- 비밀 바이트 비교는 `subtle::ConstantTimeEq`, 여러 항목은 모두 비교한 뒤 한 번에 판정한다.
- 길이·카운터 연산은 `checked_*`만 쓴다. `panic`·`unwrap`·`expect` 금지(lint, [01](01-repo-build.md) §3.1).
- 오류 값에 비밀을 담지 않는다. 로그에는 오류 변형 이름만 남긴다(D28).

## 1. 엔트로피

### 1.1 난수원

```rust
// yw_core::entropy
pub(crate) trait RandomSource {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), KeyError>;
}
pub(crate) struct OsRandom;
impl RandomSource for OsRandom {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), KeyError> {
        getrandom::fill(out).map_err(|_| KeyError::RandomnessUnavailable)
            .and_then(|()| OS_GUARD.admit(out))   // 2026-12-13 A7-13: 연속 추출 검사(아래), 실패하면 out을 지운다
    }
}
```

- `getrandom = "=0.3.3"`, `default-features = false`. rustc 1.95.0에서 Windows 백엔드는 `bcryptprimitives.dll!ProcessPrng`(raw-dylib)이다. `getrandom_backend` cfg, `windows_legacy`, 다른 난수 크레이트는 금지([01](01-repo-build.md) §3.5·§4.2 검사 스크립트가 차단).
- **fail-closed:** `fill` 오류는 즉시 `KeyError::RandomnessUnavailable`로 해당 작업 전체를 중단한다. 같은 작업 안에서 재시도하지 않고, 시간·카운터·사용자 입력·RDRAND 등 대체 난수원을 절대 쓰지 않는다. 디스크에는 아무것도 쓰지 않은 상태로 끝난다.
- **고착 검사:** 32바이트 비밀(니모닉 엔트로피, DEK)은 32바이트가 모두 같은 값이면 `RandomnessUnavailable`. salt(16바이트)·nonce(24바이트)도 같은 검사를 한다(모든 바이트가 같으면 `RandomnessUnavailable`, 그 작업은 아무것도 쓰지 않고 실패; 세션 중 난수원이 고착되어 같은 DEK로 같은 XChaCha20 nonce를 다시 쓰는 일을 막는다, 2026-11-01 검토 L16). 16바이트 식별자(`vault_id`, `record_id`, 백업 challenge id)는 0이 아니어야 하며, 0이면 최대 4회까지 다시 뽑고 그래도 0이면 `RandomnessUnavailable`(아카이브 `fill_random_nonzero`).
- **검사한 추출만 (2026-12-13 A7-13, 주인 위임 결정(2026-11-26), RNG 검토 F-01·F-02):** 모든 크레이트의 키·nonce·IV·salt·challenge·식별자는 `yw_core::entropy`의 검사한 도우미로만 뽑는다 — 공개 `fill_checked(&mut [u8])`·`random_secret::<N>()`(비밀, `Zeroizing`)·`random_bytes::<N>()`(비밀 아님), crate 안의 `*_with`(`random_secret32_with`·`random_array_with`·`fill_checked_with`, secp256k1 컨텍스트 seed 포함). 그 전에는 공개 `fill_random`이 OS 바이트를 그대로 주어 `YWK2` 봉투(§5.5)의 파일 키·nonce, WalletConnect X25519 키·Ed25519 relay seed·IV·JWT `sub`, YubiKey PIV 관리 키·관리 키 인증 challenge, 브라우저 라우터 식별자, Bitcoin 배치 seed, BIP340 보조 난수가 검사 없이 쓰였다(`fill_random`은 없어졌다). 규칙:
  - **한 번의 추출(`looks_stuck`):** 8바이트 이상이면 모든 바이트가 같을 때(0 포함), 16바이트 이상이면 어느 두 8바이트 블록이 같을 때도 고착으로 보고 `RandomnessUnavailable`(정직한 난수원에서 2^-56 미만). 그보다 짧은 추출(WebSocket 마스크 4바이트, `random_below`의 4바이트 표본)은 판정하지 않는다. 거부된 추출은 지운다. 32바이트 비밀·salt·nonce의 기존 "모두 같음" 검사는 이 규칙으로 넓어졌다(2026-12-13 전에는 모두 같을 때만; 한 바이트만 다른 `[5a…5a 5b]`도 이제 고착이다).
  - **연속 추출(`RepeatGuard`):** OS 추출(`OsRandom::fill`) 중 12바이트 이상은 앞의 OS 추출과 **처음 12바이트가 같으면** 거부한다(살아 있는 프로세스에서 연속한 두 추출 사이에 상태가 움직이지 않는 난수원이 같은 키·nonce를 두 곳에 주는 일). 프로세스 전역에 지문 64비트(`SHA-256("yw.rng.repeat.v1\0" ‖ 처음 12바이트)`의 앞 8바이트) 하나만 두고 바이트 자체는 두지 않는다. VM·프로세스 스냅샷을 되살리면 이 지문도 함께 되살아나므로 그 반복은 잡지 못한다(2026-12-14 A7-13 검토: 전에는 '되감긴 난수원'도 잡는다고 적었다).
  - 소스 검사(yw-app `card_pcsc::tests::every_random_draw_is_checked`): `crates/` 아래 모든 `.rs`(시험 코드 포함, 주석 제외)에서 `getrandom::`은 `yw-core/src/entropy/mod.rs`만, `RandomSource` 채우기(`rng.fill(`·`OsRandom.fill(`)는 yw-core `entropy` 폴더만, `BCryptGenRandom(`은 yw-win의 클립보드 표식(`clipboard::random_nonce`, yw-win은 yw-core에 의존하지 않으므로 같은 고착 규칙 — 모두 같음·두 8바이트 반쪽이 같음 — 을 스스로 적용)만 쓰고, `fill_random(`·`ProcessPrng`·`RtlGenRandom`·`getentropy`·`/dev/urandom`·libc `getrandom`은 어디에도 없다.
- `RandomSource` 주입은 `pub(crate)` 함수(`*_with_rng`)로만 한다. 공개 API는 항상 `OsRandom`을 쓴다. 테스트 전용 구현(`ScriptedRandom`, `FailingRandom`)은 `#[cfg(test)]`에만 두고, 주입용 cargo feature는 만들지 않는다.

### 1.2 난수 사용처

니모닉 엔트로피 32(생성 경로의 **첫 번째** 추출, 테스트가 확인), DEK 32, `vault_id`·`record_id`·`ChallengeId` 16(0 금지), `kdf_salt` 16, `wrap_nonce`·`payload_nonce`·사이드카 `nonce` 24(쓰기마다 새로), secp256k1 컨텍스트 seed 32(§1.3), 백업 단어 위치 u32×n(거부 표본추출, §8.3). 2026-12-13(A7-13)부터 §1.1의 검사한 추출로 뽑는 그 밖의 것: `YWK2` 파일 키 32·nonce 24(§5.5), WalletConnect X25519 키 32·relay seed 32·IV 12·JWT `sub` 32, PIV 관리 키(알고리즘 길이)·관리 키 인증 challenge 16, 브라우저 라우터 식별자 32, Bitcoin 배치 seed 32, BIP340 보조 난수 32, Android WebSocket 키 16·마스크 4, 클립보드 표식 16(yw-win).

### 1.3 secp256k1 컨텍스트

```rust
pub(crate) fn secp_context(rng: &mut impl RandomSource)
    -> Result<secp256k1::Secp256k1<secp256k1::All>, KeyError>
{
    let mut ctx = secp256k1::Secp256k1::new();
    let mut seed = Zeroizing::new([0_u8; 32]);
    rng.fill(seed.as_mut())?;
    ctx.seeded_randomize(&seed);
    Ok(ctx)
}
```

- `secp256k1 = "=0.31.1"`, features `["alloc", "recovery"]`만. `rand`·`global-context` 기능이 없으므로 자동 무작위화가 없고, 위 함수가 유일한 생성 경로다.
- 컨텍스트는 키 파생·서명 작업마다 새로 만들고 작업이 끝나면 버린다. 전역·static 컨텍스트 금지.

## 2. BIP39 (자체 구현, D6·D8·D9)

### 2.1 단어 목록

- 파일: `crates/yw-core/src/bip39/english.txt`([01] §1.4가 M0에 만들고 §4.3 privacy-scan이 읽는다). bitcoin/bips `bip-0039/english.txt`를 바이트 그대로 복사한다: 2048줄, 각 줄 LF 종료(마지막 줄 포함), 13,116바이트, 첫 단어 `abandon`, 마지막 `zoo`.
- 내장: `src/bip39/mod.rs`의 `include_str!("english.txt")`. 최초 사용 시 `std::sync::OnceLock`(값은 `&'static str` 2048개 배열, 스택 32 KiB를 피해 `Box`)으로 `'\n'` 분할한다. 분할 결과가 2048개가 아니면 `KeyError::Internal`(패닉 금지).
- 무결성 테스트: 파일 SHA-256 = `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`(조사 단계에서 bip39-2.2.0 내장 목록으로 계산). **확인함(2026-10-27):** bitcoin/bips `bip-0039/english.txt`(커밋 `ce1862a`)의 SHA-256이 이 값과 같아 테스트에 고정했다. 다르면 공식 파일을 따르고 이 문서를 고친다. 이 테스트는 내장 데이터가 공식 목록과 같은지 보는 것이며 §2.3 금지 대상(문서·소스 해시 고정)이 아니다.
- 구조 테스트: 엄격한 오름차순(바이트 비교), 중복 없음, 각 단어 3–8자 `[a-z]`, 앞 4글자가 모두 다름.
- 단어→색인은 이진 탐색이다(타이밍 부채널은 §2.2 비목표).

### 2.2 상수와 타입

```rust
// yw_core::bip39
pub const BIP39_PBKDF2_ROUNDS: u32 = 2_048;
pub const BIP39_SALT_PREFIX: &[u8] = b"mnemonic";
pub const MAX_MNEMONIC_INPUT_BYTES: usize = 256;   // 24단어 최대 215바이트
pub const MAX_PASSPHRASE_BYTES: usize = 256;
pub fn is_word(word: &str) -> bool;   // 목록에 정확히 있는 단어(이진 탐색). [04] §4.2 단어별 검사(E-INP-004)용

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WordCount { W12, W15, W18, W21, W24 }      // 엔트로피 16/20/24/28/32바이트

pub struct Mnemonic { entropy: Zeroizing<[u8; 32]>, len: u8 }  // len ∈ {16,20,24,28,32}, 나머지 0
impl Mnemonic {
    pub(crate) fn generate_with_rng(rng: &mut impl RandomSource) -> Result<Self, KeyError>; // 항상 32바이트
    pub fn from_entropy(entropy: &[u8]) -> Result<Self, KeyError>;
    pub fn parse(phrase: &str) -> Result<Self, KeyError>;
    pub fn word_count(&self) -> WordCount;
    pub fn phrase(&self) -> Result<SecretString, KeyError>; // 단어를 0x20 하나로 연결(용량을 미리 계산, `Debug` 가림). 내부 실패는 `Internal` — 빈·부분 문장을 돌려주지 않는다(다른 seed가 되므로)
    pub(crate) fn word_at(&self, position: u8) -> Result<&'static str, KeyError>; // 1-based
    pub(crate) fn entropy(&self) -> &[u8];
    pub fn to_seed(&self, passphrase: &Bip39Passphrase) -> Result<SecretBytes<64>, KeyError>; // `phrase()` 오류를 그대로 전달
}

// yw_core::password
pub struct Bip39Passphrase(Zeroizing<Vec<u8>>);         // 0..=256바이트, 각 0x20..=0x7E
impl Bip39Passphrase {
    pub fn new(input: &str) -> Result<Self, KeyError>;
    pub fn empty() -> Self;
    pub fn is_empty(&self) -> bool;
}
```

### 2.3 엔트로피 ↔ 니모닉

- ENT ∈ {128,160,192,224,256}비트, CS = ENT/32, 체크섬 = `SHA-256(entropy)`의 앞 CS비트. `entropy ‖ CS`를 11비트씩 잘라 단어 색인으로 쓴다(MSB 우선). 단어 수 = (ENT+CS)/11.
- `from_entropy`: 길이가 16/20/24/28/32가 아니면 `InvalidEntropyLength`.
- 생성(D9): 새 지갑은 `generate_with_rng`로 32바이트만 만든다. 12–21단어 생성 API는 없다.

### 2.4 엄격 파싱 (`Mnemonic::parse`)

순서대로 검사하고 처음 실패에서 반환한다. 중간 버퍼(색인, 비트열)는 `Zeroizing`.

| # | 검사 | 실패 |
|---|---|---|
| 1 | `phrase.len() <= 256` | `MnemonicFormat` |
| 2 | 모든 바이트가 `a-z` 또는 `0x20` | `MnemonicFormat` |
| 3 | 첫·마지막 바이트가 공백 아님, 연속 공백 없음 | `MnemonicFormat` |
| 4 | 단어 수 ∈ {12,15,18,21,24} | `MnemonicWordCount` |
| 5 | 각 단어가 목록에 있음 | `MnemonicUnknownWord { position }`(1-based, 첫 번째만) |
| 6 | 체크섬 일치 | `MnemonicChecksum` |

- 탭, 대문자, 선후행 공백, NBSP, 전각 문자, 줄바꿈은 모두 거부한다. 코어는 정규화하지 않는다. UI는 단어별 입력 칸을 소문자 ASCII로만 받아 단일 공백으로 연결해 넘긴다([04](04-app-ui.md) §2.4·§4.2).

### 2.5 시드

```
seed[64] = PBKDF2-HMAC-SHA512(P = phrase() 바이트, S = b"mnemonic" ‖ passphrase 바이트, c = 2048, dkLen = 64)
```

- `pbkdf2::pbkdf2_hmac::<sha2::Sha512>`를 쓴다. P는 항상 `phrase()`의 정규형(단일 공백)이다.
- **NFKD를 하지 않는 이유:** BIP39는 니모닉과 passphrase에 NFKD를 요구한다. 그런데 영어 단어 목록과 passphrase가 모두 출력 가능한 ASCII(0x20–0x7E)로 제한되고(D8), 이 범위의 문자는 정준·호환 분해가 없어 NFKD 결과가 입력과 같다. 따라서 표준과 같은 시드가 나오고 `unicode-normalization`이 필요 없다. 비ASCII passphrase는 `PassphraseInvalidChar`로 거부한다(§2.2 비목표).
- passphrase는 앞뒤 공백을 포함해 입력 그대로 쓴다. UI는 trim하지 않는다.
- `Bip39Passphrase::new`: 257바이트 이상 `PassphraseTooLong`, 0x20–0x7E 밖 바이트 `PassphraseInvalidChar`.

## 3. BIP32·경로·SLIP-0010

### 3.1 BIP32 (secp256k1)

```rust
// yw_core::bip32
pub const HARDENED: u32 = 0x8000_0000;
pub const MAX_PATH_DEPTH: usize = 10;
pub const BIP32_ROOT_KEY: &[u8] = b"Bitcoin seed";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bip32Path { components: Vec<u32> }   // 길이 0..=10, bit31 = hardened
impl core::str::FromStr for Bip32Path { type Err = KeyError; /* §3.2 */ }
impl core::fmt::Display for Bip32Path { /* "m/44'/60'/0'/0/0" */ }

pub(crate) struct XPriv {
    key: Zeroizing<[u8; 32]>, chain_code: Zeroizing<[u8; 32]>,
    depth: u8, child_number: u32,
}
impl XPriv {
    pub(crate) fn from_seed(seed: &[u8]) -> Result<Self, KeyError>;                 // 16..=64바이트
    pub(crate) fn derive_child(&self, ctx: &Secp256k1<All>, i: u32) -> Result<Self, KeyError>;
    pub(crate) fn derive_path(&self, ctx: &Secp256k1<All>, p: &Bip32Path) -> Result<Self, KeyError>;
    pub(crate) fn secret_key(&self) -> Result<SecretKey, KeyError>;                 // 호출자가 erase
    pub(crate) fn public_key(&self, ctx: &Secp256k1<All>) -> Result<PublicKey, KeyError>;
}
```

알고리즘:

- 마스터: `I = HMAC-SHA512(key = "Bitcoin seed", data = seed)`. `IL`이 0이거나 ≥ n이면 `DerivationFailed`. `k = IL`, `c = IR`. seed 길이가 16–64가 아니면 `InvalidEntropyLength`.
- CKDpriv(`k_par`, `c_par`, `i`):
  - `i ≥ 2^31`: `data = 0x00 ‖ ser256(k_par) ‖ ser32(i)`. `ser256`은 선행 0을 포함한 정확히 32바이트다(벡터 3·4가 이 버그를 잡는다).
  - `i < 2^31`: `data = serP(K_par)`(압축 33바이트) `‖ ser32(i)`.
  - `I = HMAC-SHA512(c_par, data)`. `Scalar::from_be_bytes(IL)` 실패(IL ≥ n)면 `DerivationFailed`. `k_i = SecretKey::add_tweak(k_par, IL)`이 실패(결과 0)하면 `DerivationFailed`. `c_i = IR`.
- **무효 자식 건너뛰기를 하지 않는다.** BIP32는 다음 i로 넘어가라고 하지만, 우리는 오류를 반환한다. 확률은 경로당 2^-127 미만이고, 해당 계정 색인은 "이 경로에서 키를 파생할 수 없음" 오류로 쓸 수 없게 된다. vault·meta는 요청 색인만 저장하며 "실제 색인" 필드가 없다(아카이브 `actual_path`, `DerivationExhausted` 삭제).
- `I`, `IL`, `data`, 중간 `SecretKey`·`Scalar`는 사용 직후 소거(`Zeroizing`, `non_secure_erase`).

공개 파생(CKDpub, M8: BTC 주소 발급, [08](08-bitcoin.md) §3.1):

```rust
// yw_core::bip32
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountXpub { pub pubkey: [u8; 33], pub chain_code: [u8; 32] }   // 공개 정보(비밀 타입 아님), pubkey는 압축형
pub fn derive_public_child(parent: &AccountXpub, index: u32 /* 비강화만 */) -> Result<AccountXpub, KeyError>;
```

- `index ≥ 2^31` → `InvalidPath`(강화 자식은 개인키가 필요하다). `parent.pubkey`가 유효한 압축 점(접두 02/03, 곡선 위)이 아니면 `DerivationFailed`.
- `I = HMAC-SHA512(key = chain_code, data = pubkey ‖ ser32(index))`. `Scalar::from_be_bytes(IL)` 실패(IL ≥ n)면 `DerivationFailed`. `K_i = PublicKey::add_exp_tweak(K_par, IL)`(= point(IL) + K_par)이 실패(무한원점)하면 `DerivationFailed`. `c_i = IR`. CKDpriv와 같이 다음 색인으로 건너뛰지 않는다.
- 컨텍스트는 `secp_context(&mut OsRandom)`(§1.3, 유일한 생성 경로)로 만들고 호출이 끝나면 버린다. 따라서 `RandomnessUnavailable`도 나올 수 있다.
- 계정 노드 m/84'/{coin}'/0'의 `AccountXpub`는 강화 파생이라 `Vault::btc_account_xpub`(§10.3)만 만든다. 그 아래 `/{chain}/{index}`는 이 함수로 공개 파생한다(`chain` ∈ {0, 1}, [08] §3.1).

### 3.2 경로 파서

문법: `"m"` 또는 `"m/" comp ("/" comp)*`, `comp = ("0" | [1-9][0-9]*) "'"?`, 값 < 2^31, 깊이 ≤ 10.

| 허용 | 거부 |
|---|---|
| `m`, `m/0`, `m/44'/60'/0'/0/0`, `m/2147483647'` | `M/0`, `m/`, `m//0`, `m/0/`, `m/00`, `m/01`, `m/0h`, `m/0H`, `m/ 0`, `m/2147483648`, `m/-1`, 깊이 11 |

### 3.3 체인별 경로 (D29)

| 체인 | 경로 | 색인 범위 | 타입 | 사용 시점 |
|---|---|---|---|---|
| EVM (모든 EVM 체인 공통) | `m/44'/60'/0'/0/i` | `i` 0..=999 | `Bip32Path` | M1 |
| Solana | `m/44'/501'/i'/0'` (`SolKeySource::Standard`; 복구 스캔용 비표준 출처는 §3.5) | `i` 0..=999 | `Slip10Path` | M7 |
| Bitcoin mainnet | `m/{44\|49\|84\|86}'/0'/a'/c/i`(기본 계정 `m/84'/0'/0'`, D29) | `a` 0..=99(형식별 계정, [08] §3.5), `c` ∈ {0 수신, 1 잔돈}, `i` < 2^31(정책은 [08](08-bitcoin.md) §3) | `Bip32Path` | M8 |
| Bitcoin testnet4 | `m/{44\|49\|84\|86}'/1'/a'/c/i` | 같음. 지갑마다 네트워크 하나(D26) | `Bip32Path` | M8 |
| Zcash | `m/44'/{133\|1}'/a'/0/i`(기본 `m/44'/133'/0'/0/0`, testnet coin 1') | `a`·`i` < 2^31 | `Bip32Path` | D36 ([12] §2.2) |

```rust
// yw_core::bip32::path
pub const MAX_ACCOUNT_INDEX: u32 = 999;
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AccountIndex(u32);
impl AccountIndex { pub const fn new(i: u32) -> Result<Self, KeyError>; pub const fn get(self) -> u32; }
pub enum BtcPurpose { Bip44, Bip49, Bip84, Bip86 }   // 44 P2PKH, 49 P2SH-P2WPKH, 84 P2WPKH, 86 P2TR
pub struct BtcCoin { test: bool, purpose: BtcPurpose, account: u32 }   // 계정 노드 m/{purpose}'/{0|1}'/{account}'(D29)
impl BtcCoin { pub const fn new(test: bool, purpose: BtcPurpose, account: u32) -> Result<Self, KeyError>;  // account ≥ 2^31 → InvalidPath
               pub const Mainnet: Self; pub const Test: Self; }   // BIP84 계정 0(이전 enum 이름 유지)
pub enum BtcChain { Receive, Change }         // 0 / 1
pub fn evm_path(i: AccountIndex) -> Bip32Path;
pub fn btc_path(coin: BtcCoin, chain: BtcChain, index: u32) -> Result<Bip32Path, KeyError>; // index ≥ 2^31 → InvalidPath
pub fn btc_account_path(coin: BtcCoin) -> Bip32Path;     // m/{purpose}'/{0|1}'/{account}' (M8)
pub fn zec_path(test: bool, account: u32, index: u32) -> Result<Bip32Path, KeyError>;  // m/44'/{133|1}'/a'/0/i (D36)
pub fn sol_path(i: AccountIndex) -> Slip10Path;      // M7(`slip10`과 함께 추가)
```

- `AccountIndex::new`는 999 초과를 `InvalidAccountIndex`로 거부한다. 코어가 상한을 강제하므로 meta에도 그 밖의 색인이 들어올 수 없다.
- EVM 주소 = `keccak256(uncompressed_pubkey[1..65])[12..32]`. 주소 타입·EIP-55 표기는 `yw_core::evm::Address`([03](03-evm.md) §2.1–2.2).

### 3.4 확장 키 문자열 (`bip32::xkey`, M1, KAT·테스트용)

제품 기능이 아니다(xprv/xpub 가져오기·내보내기 없음, [08] §1.2). BIP32 벡터 1–5를 단위 테스트(`src/bip32/tests.rs`, [09] §3.3)에서 전체 문자열로 판정하기 위한 공개 API다.

```rust
pub enum XKeyVersion { Xprv, Xpub, Tprv, Tpub }   // 0488ADE4, 0488B21E, 04358394, 043587CF
pub struct XKeyParts {                             // 비밀 타입(§0): Clone·Display 없음, Debug 가림
    pub version: XKeyVersion, pub depth: u8, pub parent_fingerprint: [u8; 4], pub child_number: u32,
    pub chain_code: [u8; 32], pub key: Zeroizing<[u8; 33]>,   // 개인: 0x00 ‖ k, 공개: 압축 공개키
}
pub fn fingerprint(pubkey: &[u8; 33]) -> [u8; 4];           // RIPEMD160(SHA256(pubkey))[0..4]
pub fn derive_xkey(seed: &[u8], path: &Bip32Path, version: XKeyVersion) -> Result<XKeyParts, KeyError>;
pub fn encode_xkey(p: &XKeyParts) -> Zeroizing<String>;
pub fn decode_xkey(s: &str) -> Result<XKeyParts, KeyError>; // 실패는 모두 InvalidExtendedKey
```

- 직렬화: `version(4) ‖ depth(1) ‖ parent_fingerprint(4) ‖ child_number(4, BE) ‖ chain_code(32) ‖ key(33)` = 78바이트, base58check(체크섬 = SHA-256d 앞 4바이트, `codec::base58`).
- `derive_xkey`: §3.1로 파생한다. depth = 경로 길이, child_number = 마지막 성분(`m`이면 0), parent_fingerprint = `fingerprint(부모 압축 공개키)`(`m`이면 0). 공개 버전이면 key = 압축 공개키. HASH160은 `sha2` + `ripemd =0.1.3`(D5, M0부터 허용 목록).
- `decode_xkey` 거부: 체크섬 오류, 길이 ≠ 78, 버전이 위 4개가 아님, 개인 버전인데 키 첫 바이트 ≠ 0x00 또는 키 ∉ [1, n−1], 공개 버전인데 접두 ∉ {02,03} 또는 곡선 밖 점, depth = 0인데 parent_fingerprint ≠ 0 또는 child_number ≠ 0.

### 3.5 SLIP-0010 Ed25519 (M7, D25)

```rust
pub struct Slip10Path { components: Vec<u32> }   // 모든 성분 hardened, 깊이 1..=10
impl core::str::FromStr for Slip10Path { type Err = KeyError; } // 모든 성분에 ' 필수, 없으면 InvalidPath
pub(crate) fn slip10_ed25519(seed: &[u8; 64], path: &Slip10Path) -> Zeroizing<[u8; 32]>;
```

- 마스터: `I = HMAC-SHA512(key = "ed25519 seed", data = seed)`, `k = IL`, `c = IR`.
- 자식(`i ≥ 2^31`만): `I = HMAC-SHA512(key = c, data = 0x00 ‖ k ‖ ser32(i))`, `k = IL`, `c = IR`. 비강화 색인은 절대 강화로 승격하지 않고 파서 단계에서 거부한다.
- 결과 `k`는 RFC 8032 비밀 seed다. `ed25519_dalek::SigningKey::from_bytes(&k)`에만 넣고 스칼라로 직접 쓰지 않는다([07](07-solana.md) §3.1).
- `Slip10Path`와 `Bip32Path`는 서로 다른 타입이다. secp256k1 파생은 `Bip32Path`만, Ed25519 파생은 `Slip10Path`만 받는다.

Solana 키 출처(Ed25519 seed를 얻는 유일한 입력, [07] §3.2가 태그·지갑 호환·스캔 정책을 정한다):

```rust
// yw_core::slip10 (M7; [07]의 sol 모듈은 이 타입을 그대로 쓰고 다시 정의하지 않는다)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SolKeySource {
    Standard(AccountIndex),                     // m/44'/501'/i'/0'  (D25·D29, 새 계정은 이것만)
    Bip44Account(AccountIndex),                 // m/44'/501'/i'
    Bip44Root,                                  // m/44'/501'
    RawSeed,                                    // 파생 없음: bip39 seed[0..32]
    SolletLegacy { wallet: u32, account: u32 }, // MAY: secp256k1 BIP32 m/501'/w'/0/a, 32바이트 개인키를 Ed25519 seed로 사용
}
```

| 출처 | 32바이트 Ed25519 seed `k` (seed = §2.5의 64바이트 BIP39 시드) |
|---|---|
| `Standard(i)` | `slip10_ed25519(seed, sol_path(i))` |
| `Bip44Account(i)` | `slip10_ed25519(seed, m/44'/501'/i')` |
| `Bip44Root` | `slip10_ed25519(seed, m/44'/501')` |
| `RawSeed` | `seed[0..32]`를 `Zeroizing<[u8; 32]>`에 복사 |
| `SolletLegacy { wallet, account }` | `XPriv::from_seed(seed)` → `derive_path(m/501'/wallet'/0/account)`(§3.1 CKDpriv, 건너뛰기 없음)의 32바이트 개인키. `wallet ≥ 2^31` 또는 `account ≥ 2^31`이면 `InvalidPath`. 중간 `SecretKey`는 `non_secure_erase` |
| `Imported` (태그 6) | BIP39 시드를 쓰지 않는다: vault `SolKey` record(`tag 3`)의 시드. 공개키로 찾으므로 `with_imported_ed25519_seed(public, f)`(§10.3)로만 얻고, `with_ed25519_seed(Imported)`·`sol_public_keys`는 `InvalidPath` |

- 이 계산은 `Vault::with_ed25519_seed`·`Vault::sol_public_keys`(§10.3) 안에서만 한다. 공개 API로 seed를 돌려주는 함수는 없다.
- `SolletLegacy`는 선택(MAY)이다. 구현 여부·확인 벡터 조건은 [07] §3.2를 따르고, 구현하지 않으면 이 변형은 `InvalidPath`를 돌려준다.

## 4. vault v3 파일 형식 (D7)

이전 형식(v1 `YWRVLT01`, 데모 v2 `YWSPV002`)은 읽지 않는다. 다른 magic은 `Malformed`이며, 사용자는 니모닉으로 다시 가져온다.

### 4.1 상수

```rust
pub const VAULT_MAGIC: [u8; 8] = *b"YWVLT003";
pub const VAULT_VERSION: u16 = 3;
pub const VAULT_HEADER_LEN: usize = 176;
pub const KEY_BLOCK_END: usize = 82;         // wrap AAD = header[0..82]
pub const KEY_SECTION_END: usize = 130;      // payload 재작성 시 그대로 두는 범위
pub const KDF_ID_ARGON2ID_V13: u16 = 1;
pub const KDF_V3: KdfParams = KdfParams { m_kib: 262_144, t: 3, p: 4 };  // 256 MiB
pub const HKDF_KEK_SALT: &[u8] = b"your-wallet/v3/kdf";
pub const HKDF_KEK_INFO: &[u8] = b"your-wallet/v3/kek";
pub const DEK_LEN: usize = 32;
pub const WRAPPED_DEK_LEN: usize = 48;       // 32 + tag 16
pub const PAYLOAD_CT_MIN: u32 = 80;          // 최소 평문 64 + tag 16
pub const PAYLOAD_CT_MAX: u32 = 16_384;      // 최대 평문 13,130 + ZecKey 15 × 58 = 14,000(§4.6) + tag 16 = 14,016이 들어간다
pub const MAX_MNEMONICS: usize = 8;          // Bip39 record 상한(2026-11-07, §8.6)
pub const MAX_RECORDS: usize = 76;           // Bip39 0–8개 + EvmRawKey·SolKey·BtcKey·ZecKey 각 최대 15개 + HwKey 0–8개
```

### 4.2 헤더 (176바이트, 모든 정수 big-endian)

| 오프셋 | 길이 | 필드 | 값·규칙 |
|---:|---:|---|---|
| 0 | 8 | `magic` | `"YWVLT003"` |
| 8 | 2 | `version` | 3 |
| 10 | 2 | `header_len` | 176 |
| 12 | 16 | `vault_id` | 생성 시 난수, 0 아님, 수명 동안 불변 |
| 28 | 2 | `kdf_id` | 1 = Argon2id v0x13 |
| 30 | 4 | `m_kib` | 262144 |
| 34 | 4 | `t` | 3 |
| 38 | 4 | `p` | 4 |
| 42 | 16 | `kdf_salt` | 난수 |
| 58 | 24 | `wrap_nonce` | 난수 |
| 82 | 48 | `wrapped_dek` | DEK 32 + tag 16 |
| 130 | 8 | `generation` | ≥ 1, 쓰기마다 +1 |
| 138 | 24 | `payload_nonce` | 쓰기마다 난수 |
| 162 | 4 | `payload_ct_len` | 평문 길이 + 16, [80, 16384] |
| 166 | 4 | `flags` | 0 |
| 170 | 6 | `reserved` | 0 |
| 176 | `payload_ct_len` | `payload_ct` | |

파일 길이는 정확히 `176 + payload_ct_len`이어야 한다.

`generation`과 `payload_nonce`를 `wrapped_dek` 뒤에 두는 이유: wrap AAD는 `wrapped_dek` 앞의 바이트 전체다. `generation`이 그 안에 있으면 payload만 바꾸는 쓰기에도 DEK를 다시 감싸야 하고, 그러려면 KEK(=비밀번호 Argon2)가 필요해 D10(메모리 상주 비밀은 DEK·passphrase뿐, KEK 없음)과 "payload 재작성에 Argon2 없음" 규칙을 둘 다 지킬 수 없다.

### 4.3 키 계층

```
pw_kek  = Argon2id(v0x13, password = VaultPassword 바이트, salt = kdf_salt,
                   m = 262144 KiB, t = 3, p = 4, secret 없음, ad 없음, out = 32)
KEK     = HKDF-SHA256(salt = "your-wallet/v3/kdf", ikm = pw_kek, info = "your-wallet/v3/kek", L = 32)
DEK     = 난수 32바이트 (생성 시, 그리고 비밀번호를 바꿀 때마다 새로; 2026-11-13 전에는 비밀번호 변경에도 유지)
wrapped_dek = XChaCha20-Poly1305(key = KEK, nonce = wrap_nonce, pt = DEK, aad = header[0..82])
payload_ct  = XChaCha20-Poly1305(key = DEK, nonce = payload_nonce, pt = payload 평문, aad = header[0..176])
```

- Argon2: `argon2 = "=0.5.3"`, `default-features = false`, features `["zeroize"]`(`alloc` 금지). `Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(m, t, p, Some(32)))` + `hash_password_into_with_memory(pwd, salt, &mut out, &mut blocks)`.
- `blocks: Vec<argon2::Block>`는 호출자 소유다. `Vec::try_reserve_exact(params.block_count())` 실패 시 `VaultError::OutOfMemory`(할당 실패로 abort하지 않게). 계산 직후 모든 `Block`에 `zeroize()`를 호출하고 해제한다. argon2는 이 메모리를 지우지 않는다.
- `pw_kek`, KEK는 `Zeroizing<[u8; 32]>`이며 wrap/unwrap 직후 소거한다. 메모리에 남기지 않는다.
- AEAD: `chacha20poly1305 = "=0.10.1"`, features `["alloc"]`(`getrandom` 금지), `XChaCha20Poly1305`. 복호화는 `Zeroizing<Vec<u8>>` 사본에 `decrypt_in_place`로 한다.
- 256 MiB Argon2 메모리는 VirtualLock할 수 없어 페이징될 수 있다. 디스크 도난 시 pagefile 노출은 BitLocker 권고(spec §2.4)로 완화한다.

### 4.4 쓰기 종류

| 종류 | 사용처 | 새로 뽑는 값 | Argon2 | 그대로 두는 값 |
|---|---|---|---|---|
| `Create` | 생성·가져오기 | `vault_id`, DEK, `kdf_salt`, `wrap_nonce`, `payload_nonce`; `generation = 1` | 1회 | — |
| `PayloadRewrite` | 백업 확인, raw key 추가·삭제, `.prev` 복구 | `payload_nonce`; `generation + 1` | 0회 | `header[0..130]`(키 구간 전체) |
| `Rewrap` | 비밀번호 변경 | DEK(2026-11-13부터), `kdf_salt`, `wrap_nonce`, `wrapped_dek`, `payload_nonce`; `generation + 1` | 새 비밀번호 1회 | `vault_id`, payload 평문(+ 이전 DEK `PrevDek`, §4.6) |

- **비밀번호 변경은 DEK를 회전한다(2026-11-13, 항상 켜짐, 2026-11-01 검토 L1).** 2026-11-13 전에는 DEK를 그대로 두고 다시 감싸기만 했다(`Rewrap` + `PayloadRewrite` 2회 커밋). 그래서 이전 파일 사본과 이전 비밀번호를 함께 가진 사람이 DEK를 얻어 그 뒤의 `vault.ywv`·`meta.ywm`·`journal.ywj`까지 풀 수 있었다. 사이드카 키(§5.1)가 DEK에서 나오고 세 파일이 따로 커밋되므로(§6.2), 중단에 안전하게 바꾸려고 payload에 이전 DEK 블록(`PrevDek`, tag 7, §4.6)을 둔다.
- **규칙:** 이전 비밀번호로 열리는 파일에는 새 DEK가 절대 들어가지 않는다. 이전 DEK는 새 비밀번호로만 열리는 파일 안에만 잠시 둔다.
- **`change_password(old, new, readable, between)` 순서**(키 작업자 호출 하나, Argon2는 이전과 같이 2회: 이전 비밀번호 확인 + 새 KEK):
  0. `require_public`, 이전 비밀번호 확인(§9). **두 유도 사이(2026-11-27 A3-4, D9, [15] §5.3 (나)):** 확인이 성공한 바로 뒤, 아래의 어느 것보다 먼저(끝나지 않은 회전 이어 하기, 사이드카 검사, 새 KEK 유도, 모든 쓰기) 네 번째 인자 `between`(`BetweenRuns` = `&mut dyn FnMut() -> Result<(), VaultError>`)을 한 번 부른다. 그때 첫 유도의 Argon2 메모리는 이미 0으로 지워 놓였다. 이음새는 아무것도 받지 않으며(비밀번호·키·파일 없음) 계속(`Ok`)이나 그 오류로 끝내기만 할 수 있다 — 유도를 건너뛰거나 되풀이하거나 순서를 바꿀 수 없다. 오류면 **아무것도 쓰지 않고** 그 오류이며 이전 비밀번호·DEK가 그대로다(끝나지 않은 회전도 이어 하지 않은 채 남고 다음 잠금 해제가 마친다). 틀린 이전 비밀번호면 이음새를 부르지 않는다. Windows는 늘 `Ok`인 이음새를 넘기므로 순서·바이트·커밋·매개변수가 전과 같다; Android는 할당기를 비우고(`M_PURGE`) 메모리를 다시 본다([15] §5.3). (전에는 인자가 셋이었고 두 유도 사이에 아무것도 부르지 않았다.) 끝나지 않은 이전 회전이 있으면 먼저 마친다(`PrevDek`은 하나뿐). meta·journal 본 파일을 지금 DEK로 연다. 하나라도 열리지 않으면(`SidecarCorrupt`·`SidecarVaultMismatch`) **아무것도 쓰지 않고** 그 오류다: 회전하면 그 파일의 읽히는 이전 DEK `.prev`(E-VLT-006 (a))까지 아무도 모르는 키 뒤에 남는다. 열리지만 호출자의 검사 `readable(kind, 평문)`(세 번째 인자 `SidecarCheck`; yw-app: meta 해석·journal 디코드, 키 작업자의 `sidecar_readable`)이 거부하면(이 빌드가 읽지 못하는 새 버전 형식) 역시 **아무것도 쓰지 않고** `SidecarUnsupported(kind)`다(2026-11-13 검토): 3이 그 본 파일을 두 번 커밋해 이 빌드가 읽을 수 있는 이전 `.prev`(E-VLT-006 `이전 사본(.prev) 사용`, 앱은 선택이 열려 있는 동안 그 위에 저장하지 않는다)를 밀어낸다. 사용자는 앱을 업데이트하거나 E-VLT-006 선택을 먼저 끝낸다. 파일이 없는 것은 괜찮다.
  1. 새 DEK = `random_secret32_with`(고착 검사), 이전 DEK와 같으면 `RandomnessUnavailable`. **V1:** 새 비밀번호·새 DEK로 `Rewrap`, payload = 지금 payload + `PrevDek(이전 DEK)`, `generation + 1`, 자체 검사. 실패하면 오류이고 이전 비밀번호가 그대로 유효하다. 반영되면 슬롯의 DEK(바이트 `[0..32)`만, passphrase 칸은 그대로)를 새 DEK로 바꾼다. 이때부터 새 비밀번호가 유효하다.
  2. **V2:** `PayloadRewrite`(`PrevDek` 유지) — `vault.ywv.prev`도 새 비밀번호·새 DEK + `PrevDek`이 된다. V2가 반영되기 전에는 사이드카를 건드리지 않는다: 그 전에 `.prev` 복구를 하면 이전 DEK뿐인 vault가 돌아오는데, 그 vault는 새 DEK 사이드카를 열지 못한다.
  3. **사이드카:** meta·journal마다 평문을 해석하지 않는 바이트로 옮긴다(이 빌드가 읽지 못하는 새 버전 파일도 바이트 그대로). 본 파일이 이전 DEK면 새 DEK로 두 번 커밋(CAS, `generation + 2`)해 `<name>.prev`도 새 DEK가 되게 한다(두 사본 모두 지금 내용; 그 전 세대 `.prev` 내용은 일반 저장 두 번과 같이 밀려난다). 본 파일이 이미 새 DEK이고 `.prev`가 아니면 한 번, 둘 다 새 DEK이거나 `.prev`가 없으면 0번. 본 파일이 없으면 건너뛴다(본 파일 없이 남은 `.prev`는 아래 사본과 같이 다룬다). 어느 키로도 열리지 않는 파일은 `SidecarCorrupt`이고 그 파일의 저장을 막는 기존 흐름(§6.3)을 따르며 `PrevDek`은 남는다.
     - **옮겨 둔 사본(2026-11-13 검토):** 그다음 앱이 손으로 되돌리도록 남긴 사본 — E-VLT-006 (b)의 `<name>.corrupt-<t>`·`<name>.prev.corrupt-<t>`, (a)가 옮긴 `<name>.corrupt-<t>`, 본 파일 없는 `<name>.prev`, (2026-12-14 A7-16 검토) 본 파일 없이 기다리는 (a)의 `<name>.restore.tmp`(`VaultStorage::copies`, §6.2) — 중 이전 DEK로 열리는 것을 같은 generation·같은 평문(바이트 그대로)으로 새 DEK로 다시 봉인한다(`replace_copy`, 임시 파일 → flush → 교체 → 폴더 flush). 이미 새 DEK로 열리거나 어느 키로도 열리지 않는 사본(손상, 다른 vault, 크기 초과)은 그대로 둔다 — 지갑이 가진 어느 키로도 읽히지 않는 것은 마찬가지다. 쓰기가 실패하면 회전이 남는다. 이렇게 하지 않으면 `PrevDek`을 지운 뒤 그런 사본은 지갑의 어느 키로도 열리지 않아, 안내서대로 되돌려도 늘 E-VLT-006이 된다(새 버전 형식 meta·journal, 마지막으로 읽히던 `journal.ywj.prev.corrupt-<t>` 포함).
  4. **V3·V4:** `PrevDek` 없이 `PayloadRewrite` 두 번 — 본 파일과 `vault.ywv.prev` 모두 이전 DEK를 담지 않는다. 사이드카 둘이 모두 끝난 뒤에만 `PrevDek`을 지운다.
  - 커밋은 사이드카가 둘 다 있으면 8회, meta만 있으면 6회(`vault_generation_seen`은 변경마다 4 오른다; 옮겨 둔 사본의 교체는 커밋이 아니다), Argon2 외 비용은 XChaCha20(meta ≤ 8 MiB, journal ≤ 16 MiB)과 원자적 커밋 몇 번이다. YubiKey record(tag 5)는 공개 데이터라 payload와 함께 다시 암호화될 뿐 카드 I/O·PIN과 무관하다. API 키는 DPAPI라 무관하다.
- **결과:** V1이 반영된 뒤에는 비밀번호 변경이 **성공**이다(이전 비밀번호는 이미 `vault.ywv`를 열지 못하므로 "실패"라고 알리면 틀린 안내가 된다). 1–4가 다 반영되면 `Ok(PasswordChange::Complete)`. V1 뒤의 어느 단계(2–4)가 실패하면 `Ok(PasswordChange::PrevNotRefreshed)`: 새 비밀번호·새 DEK가 유효하지만 `vault.ywv.prev`가 아직 이전 비밀번호 파일이거나 meta·journal이 아직 이전 DEK다. 그 파일들에는 바꾸기 전 내용만 있다. `Rewrap` 자체가 실패하면(실패 보고 뒤 다시 읽은 본 파일이 방금 쓴 바이트가 아니면) 오류이고 이전 비밀번호가 그대로 유효하다. UI는 두 `Ok` 모두 "새 비밀번호가 적용됨"으로 알린다([04] §2.13).
- **확인할 수 없는 `Rewrap`(2026-11-13 검토):** V1 쓰기가 실패를 보고했고 본 파일을 다시 읽는 것도 실패하면 반영 여부를 모른다. 이때는 `Ok(PasswordChange::Unconfirmed)`이고 세션을 **잠근다**(`lock`: 슬롯 소거, `Locked`). 어느 DEK로도 추측해 봉인하지 않기 위해서다 — 이전 DEK로 봉인한 사이드카는 변경이 반영됐다면 이전 비밀번호와 이전 사본으로 읽히고(규칙 위반), 새 DEK로 봉인한 것은 반영되지 않았다면 열리지 않는다. 다음 잠금 해제가 디스크를 다시 읽는다: 새 비밀번호로 열리면 변경이 반영된 것이고 그 잠금 해제가 회전을 마친다. 아니면 이전 비밀번호가 유효하다. UI는 지갑을 잠그고 "새 비밀번호로 먼저, 안 열리면 예전 비밀번호로"를 알린다([04] §2.13).
- **이어 하기(중단 뒤):** payload에 `PrevDek`이 있으면 잠금 해제(`unlock`·`recover_from_prev`, passphrase 입력 전 포함) 직후 2–4를 이어 한다. 비밀번호가 필요 없다(KDF 없음). 2는 `vault.ywv.prev`가 지금 DEK로 열리고 같은 `PrevDek`을 담을 때 건너뛴다. 실패해도 잠금 해제는 성공이고 회전은 남는다. 회전이 남은 동안: (i) `open_sidecar`·`open_sidecar_prev`는 지금 DEK로 열리지 않는 파일을 `PrevDek`으로 한 번 더 연다. (ii) `save_sidecar`는 먼저 이어 하기를 시도한다. 2가 아직 반영되지 않았으면(`vault.ywv.prev`가 이전 비밀번호 파일일 수 있음) 그 오류로 저장을 거부한다 — 새 DEK로 봉인한 사이드카가 이전 비밀번호 vault와 짝지어지지 않게. 2가 끝난 뒤의 실패(예: 다른 사이드카 손상)는 저장을 막지 않는다. (iii) 다른 vault 쓰기(`PayloadRewrite`)는 `PrevDek`을 그대로 옮기며, 반영되면 2와 같은 효과다. V3와 V4 사이에 중단되면 `PrevDek`은 `vault.ywv.prev`에만 남고(새 비밀번호 파일), 다음 잠금 해제가 한 번 더 다시 써서 지운다. (2026-12-04 A5-3, [15] §6.2) 지문 잠금 해제의 `unlock_with_dek`(§4.5, §5.6)도 같은 `finish_open`으로 같은 이어 하기를 한다 — 2–4의 어느 단계도 비밀번호를 쓰지 않으므로 그 길에서 비밀번호를 받을 단계가 지금은 없다. 앞으로 비밀번호가 필요한 단계를 더하는 변경은 그 단계를 `unlock_with_dek`에서 하지 않고 '비밀번호 필요'로 끝내야 한다(그 경우 지갑은 잠금 해제되지 않은 채 비밀번호 화면으로 간다).
- **`bio.ywb`와 `Rewrap`(2026-12-04 A5-3, [15] §6.3):** 비밀번호 변경의 1(`Rewrap`) 전에 Android 셸이 `bio.ywb`와 그 Keystore 키를 지운다(초기화도 같다, [15] §6.3) — 그 파일은 이전 DEK를 담고, 이전 DEK는 바꾸기 전 사본을 연다. 코어는 파일을 지우지 않는다(파일 이름을 모른다). 지우기가 빠져도 `bio.ywb`는 `header[0..130]`의 SHA-256에 묶여 있으므로(§5.6) `Rewrap`이 반영된 뒤의 `vault.ywv`로는 `Stale`이고 DEK를 내지 않는다 — 지우기가 막는 것은 파일 사본과 이전 사본의 짝이다.
- **잠금 길의 저장(2026-11-23, [15] §18 26·32 — 주인 결정(2026-11-23): (가) 확인):** 키 작업자의 `Lock`은 그보다 앞서 큐에 든 마지막 `SaveMeta`를 소거 전에 쓴다([04] §5.3). 그 저장의 `save_sidecar`도 먼저 `continue_rotation`을 부르므로, 회전이 남아 있으면 잠금 직전에 2–4를 마치고 그만큼 소거가 늦어진다. 회전을 마치는 쪽이 이전 비밀번호로 열리는 파일에 새 DEK를 남기지 않으므로 그대로 둔다(코드 그대로).
- **회전 중 `.prev` 복구:** V2 전이면 `vault.ywv.prev`는 이전 비밀번호로만 열리고 그 vault는 손대지 않은 이전 DEK 사이드카와 맞는다. V2 뒤면 새 비밀번호로 열리고 `PrevDek`이 있어 복구 뒤 회전이 끝난다.
- **남는 한계:** 바꾸기 전에 만든 사본(사용자 백업, Windows 파일 기록·섀도 복사본·클라우드 동기화, `vault.ywv.corrupt-*`, V2 전의 `vault.ywv.prev`)은 지갑이 지우거나 다시 쓸 수 없다. 그 사본은 이전 비밀번호로 계속 열리고 그 시점의 내용(니모닉·개인키 포함)을 모두 드러낸다 — 회전으로 바뀌지 않는다. 회전이 막는 것은 **바꾼 뒤에 더하거나 고친 내용**(새로 만들거나 가져온 니모닉·키, meta·journal의 새 내용)이다. 이전 비밀번호가 약했다면 그런 사본은 나중에라도 오프라인 추측(Argon2 비용만큼)으로 풀릴 수 있다. 그래서 이전 비밀번호와 사본이 함께 샜을 수 있으면 사본을 지우고 자산을 새로 만든 별도 지갑(새 복구 단어)으로 옮기는 것이 대처다. yw-app은 이것을 비밀번호 변경 창(W04)·설정 → 보안 → 비밀번호(`T_PASSWORD_OLD_COPIES`)·변경 완료 문구에 적고, `docs/recovery-guide.ko.md`가 대처를 안내한다. 2026-11-13 전 버전에서 바꾼 비밀번호는 DEK를 바꾸지 않았으므로 지금 한 번 더 바꿔야 그 뒤의 내용이 보호된다(`T_PASSWORD_OLD_COPIES`).
  - 바꾸기 전 vault 사본(`vault.ywv.corrupt-*`, 사용자 백업)을 회전 뒤에 `vault.ywv`로 되돌리면 이전 비밀번호·이전 DEK로 열리지만, 새 DEK로 다시 봉인된 meta·journal(과 옮겨 둔 사본)은 그 vault로 열리지 않는다(E-VLT-006). 그 vault와 같은 때의 사이드카 사본을 함께 되돌리거나 E-VLT-006에서 고른다. 지갑 폴더 밖에 따로 복사해 둔 meta·journal 사본도 회전 뒤의 vault로는 열리지 않는다(앱은 폴더 안의 사본만 다시 봉인한다).
- 모든 쓰기는 커밋 전에 자체 검사를 한다: 새 바이트를 §4.5 순서로 디코드하고, DEK로 payload를 복호화해 원래 평문과 같은지 비교한다. `Create`·`Rewrap`은 손에 있는 KEK로 `wrapped_dek`를 풀어 DEK와 같은지도 비교한다(추가 Argon2 없음).

### 4.5 디코드 순서

1–7은 구조 검사이며 Argon2를 실행하지 않는다.

| # | 검사 | 오류 |
|---|---|---|
| 1 | 길이 ≥ 176, `magic` 일치 | `Malformed` |
| 2 | `version == 3` | `UnsupportedVersion` |
| 3 | `header_len == 176` | `Malformed` |
| 4 | `vault_id ≠ 0`, `generation ≥ 1` | `Malformed` |
| 5 | `kdf_id == 1` 이고 `(m_kib, t, p) == KDF_V3` 정확히 일치 | `UnsupportedParams` |
| 6 | `payload_ct_len` ∈ [80, 16384], 파일 길이 = 176 + `payload_ct_len` | `Malformed` |
| 7 | `flags == 0`, `reserved` 전부 0 | `Malformed` |
| 8 | Argon2 → KEK → `wrapped_dek` 복호화 | `UnlockFailed`(비밀번호 오류와 키 구간 변조를 구분하지 않음) |
| 9 | DEK로 payload 복호화(AEAD 인증) | `PayloadCorrupt` |
| 10 | 인증된 평문 디코드(§4.6) | `UnsupportedPayload` |

- 9와 10을 나누는 이유: 인증에 성공한 평문은 DEK를 가진 앱(이 앱의 어떤 버전)이 쓴 것이다. 그런 평문이 디코드되지 않으면 손상이 아니라 **이 빌드가 모르는 형식**(새 버전이 더한 tag 등)이다. `UnsupportedPayload`는 상태를 `Locked`로 두고 `.prev` 복구를 제안하지 않으며(`Corrupt`가 아님), `recover_from_prev`도 본 파일이 `UnsupportedPayload`면 거부한다 — `.prev`로 되돌리면 새 버전이 추가한 record가 사라지기 때문이다. UI는 E-VLT-014 "새 버전 앱이 저장한 지갑입니다. 앱을 업데이트하세요"를 보인다([04] §7).
- **DEK 경로(2026-12-04 A5-3, `unlock_with_dek`, §5.6):** 1–7은 같은 코드(`decode_header`)와 같은 오류다. 8 대신 `vault.ywv`의 `header[0..130]` SHA-256이 `bio.ywb`를 연 구간과 같은지 본다(다르면 `UnlockFailed`; KDF 없음). 9·10은 비밀번호 경로와 같은 함수(`open_payload`)이고, 9의 AEAD가 DEK의 **유일한 증명**이다. 다만 9의 실패는 `PayloadCorrupt`가 아니라 `UnlockFailed`이고 상태는 `Locked`로 남는다: 비밀번호 경로의 8은 KEK로 DEK를 증명한 뒤라 9의 실패가 손상이지만, 증명되지 않은 DEK로는 손상과 틀린 키를 가를 수 없다. 그 판단(`Corrupt`와 `.prev` 복구 제안)은 비밀번호 경로가 한다. 10(`UnsupportedPayload`)은 같다.
- 파라미터는 "이상"이 아니라 **정확히 일치**해야 한다. 더 약한·더 강한 값 모두 거부한다.
- 테스트 빌드에서만 `pub(crate)` 내부 함수가 `&KdfParams`를 받는다. `#[cfg(test)] const KDF_TEST: KdfParams = KdfParams { m_kib: 64, t: 1, p: 1 }`. 공개 API는 항상 `KDF_V3`로 인코드·디코드하므로 `KDF_TEST` 파일은 제품에서 `UnsupportedParams`다(아카이브 데모 `vault_v2.rs`의 축소 파라미터 패턴).

### 4.6 payload 평문 코덱

```
off len
0   8   payload_magic   "YWPAY003"
8   2   record_count    u16, 1..=76 (`MAX_RECORDS`)
10  6   reserved        0
16  …   records         record_count개, 정확히 끝까지 소비(남는 바이트 금지)
```

```
Bip39 (tag 1, 32 + L 바이트)            EvmRawKey (tag 2, 57바이트)
len field                                len field
1   tag = 1                              1   tag = 2
16  record_id (0 아님)                   16  record_id (0 아님)
8   created_unix u64 (yw-app이 넘긴 값)  8   created_unix u64
1   entropy_len L ∈ {16,20,24,28,32}     32  key (1 ≤ key < n)
L   entropy
1   flags: bit0 = passphrase_used, 나머지 0
1   backup_state: 0 = Pending, 1 = Confirmed
4   passphrase_check: passphrase_used이면 SHA-256(addr0)[0..4], 아니면 00000000
```

```
SolKey (tag 3, 89바이트)                 BtcKey (tag 4, 60바이트)
len field                                len field
1   tag = 3                              1   tag = 4
16  record_id (0 아님)                   16  record_id (0 아님)
8   created_unix u64                     8   created_unix u64
32  seed (RFC 8032 비밀 시드)            32  secret (1 ≤ k < n)
32  public = Ed25519(seed) 공개키        1   flags: bit0 = compressed, 나머지 0
                                         1   network: 1 = mainnet, 2 = testnet4 (`BtcNetwork::id`)
                                         1   script: 1 = P2PKH, 2 = P2SH-P2WPKH, 3 = P2WPKH, 4 = P2TR
```

- 순서 고정: 태그 오름차순 — `Bip39`들(0–8개, 맨 앞, 첫 record가 주 니모닉, D37) → `EvmRawKey`들 → `SolKey`들 → `BtcKey`들 → `HwKey`들(tag 5, 0–8개) → `ZecKey`들(tag 6). 같은 태그는 이어서 반복할 수 있다. 각 가져온 키 태그(2·3·4·6)는 0–15개(체인별 상한, §8.4). `record_count ≥ 1`이므로 `Bip39`가 없으면 가져온 키나 `HwKey`가 최소 1개 있다.
- **키 전용 vault**(복구 단어 없음, §8.5): `Bip39` record가 없는 payload. 잠금 해제하면 곧바로 `Unlocked { alt: false }`(passphrase·백업 확인 없음). 파생(`evm_addresses`의 인덱스, `btc_account_xpub`, `sol_public_keys`의 파생 출처), `reveal_mnemonic`, passphrase는 `NoMnemonic`이다.
- `SolKey`: 디코드 때 `public`을 `seed`에서 다시 계산해 같아야 한다. 같은 `public` 두 개는 거부. `BtcKey`: `secret` 범위, `flags` 예약 비트 0, `network` ∈ {1,2}, `script` ∈ {1..4}, 압축하지 않은 키(bit0 = 0)는 `script = 1`(P2PKH)만. (`secret`, compressed, `network`, `script`)가 모두 같은 두 record는 거부(같은 secret을 다른 형식으로 쓰는 것은 다른 계정이라 허용).
- 호환: `tag 1`·`tag 2`의 바이트 배치와 의미는 바뀌지 않았다(골든 G1–G5 그대로). 이 버전은 이전 버전이 쓴 vault를 그대로 연다. 이전 버전의 앱은 `tag 3`·`tag 4` record, `Bip39` 없는 payload, 2,048바이트를 넘는 `payload_ct_len`을 모르므로 그런 vault를 `PayloadCorrupt`(또는 구조 단계 `Malformed`)로 본다([04] §6.6: 되돌린 뒤 `.prev` 복구를 하지 말고 새 버전을 다시 설치한다). 이 버전부터는 인증된 payload의 디코드 실패가 `UnsupportedPayload`(§4.5 단계 10)라 같은 상황에서 `.prev` 복구를 제안하지 않는다.
- **형식 확장 규칙(앞으로의 버전):** payload에는 별도 형식 버전 바이트가 없고, 호환은 **tag 집합**으로 정한다. 새 record 종류는 새 tag 번호(5 이상)로만 더하고, 기존 tag의 바이트 배치·의미는 바꾸지 않는다. 그러면 이 버전은 새 tag를 만나 `UnsupportedPayload`(업데이트 안내, `.prev` 제안 없음)로 멈추고, 파일은 그대로 남는다. 기존 tag의 의미를 바꿔야 하면 `VAULT_VERSION`을 올린다(`UnsupportedVersion`). 새 tag를 더하는 변경은 이 경로(`UnsupportedPayload` → E-VLT-014)를 시험에 넣는다(§11.6).
- `addr0` = 그 passphrase로 파생한 EVM 계정 0(`m/44'/60'/0'/0/0`)의 20바이트 주소. 다른 passphrase도 유효한 다른 지갑을 열기 때문에 BIP39 자체로는 오타를 알 수 없다. 4바이트 확인값은 잠금 해제 때 오타를 잡는다(놓칠 확률 2^-32). 확인값은 암호화된 payload 안에 있어 vault 비밀번호 없이는 passphrase 추측에 쓸 수 없다(비밀번호를 가진 공격자는 어차피 체인 위 주소로 같은 추측을 할 수 있다).
- 디코드 거부(`UnsupportedPayload`, 인증된 평문이므로 손상이 아니다 — §4.5 단계 10): magic 불일치, `record_count` 범위 밖, reserved ≠ 0, 알 수 없는 tag, 순서 위반, `record_id` 0 또는 (모든 tag를 통틀어) 중복, `entropy_len` 오류, flags 예약 비트, `passphrase_used = 0`인데 확인값 ≠ 0, `backup_state` ∉ {0,1}, `backup_state = 0`이면서 `passphrase_used = 1`(생성 지갑은 passphrase를 쓰지 않음, §8.1), raw key 범위 밖, 같은 raw key 중복, 체인별 16번째 가져온 키, `SolKey` 공개키 불일치·중복, `BtcKey` 값 규칙 위반·중복, 남는 바이트.
- 최대 크기: 16 + 8 × 64(`Bip39`, 24단어) + 15 × (57 + 89 + 60) + 8 × 1,189(`HwKey`) + 15 × 58(`ZecKey`) = 14,000바이트 평문, DEK 회전 중이면 `PrevDek` 블록 33바이트를 더해 14,033바이트(`PAYLOAD_CT_MAX` 16,384 안; tag 1–4만 있던 판은 3,170).
- **`PrevDek` 블록(tag 7, 2026-11-13, §4.4):** 비밀번호 변경의 DEK 회전 동안에만 있는 33바이트 `tag = 7` 1 ‖ 이전 DEK 32. record가 아니다: `record_id`가 없고 `record_count`에 세지 않으며, 마지막 record 뒤 payload 맨 끝에 0개 또는 1개만 둔다. 디코드 거부(`UnsupportedPayload`): 7이 아닌 tag, 32바이트보다 짧음, 두 번째 블록이나 그 뒤의 남는 바이트, 32바이트가 모두 같은 값, 그리고 인증 뒤 지금 DEK와 같은 값(`decrypt_payload`). record 자리(`record_count` 안)의 tag 7은 모르는 tag다. 이전 빌드는 record 뒤의 남는 바이트로 보고 `UnsupportedPayload`(E-VLT-014, `.prev` 제안 없음, 파일 보존)로 멈춘다 — 회전이 끝나 블록이 없는 파일은 바이트 배치가 이전과 같아 이전 빌드도 연다.
- **tag 5 `HwKey`(2026-11-04, D33):** YubiKey 하나의 슬롯 표(일련번호·펌웨어·마스터 지문·슬롯별 역할·경로 인덱스·정책·공개키, 비밀 없음), 0–8개, tag 4 뒤. 바이트 배치와 검사 규칙은 [10](10-yubikey.md) §8. 이에 따라 `MAX_RECORDS` = 54, `PAYLOAD_CT_MAX` = 16,384(최대 평문 3,170 + 8 × 1,189 = 12,682바이트). tag 5만 있는 payload는 니모닉 없는 **YubiKey 지갑**이다(§8.5와 같이 `has_mnemonic() = false`).
  - **경로를 모르는 슬롯(2026-11-07, [10] §7.6 "YubiKey 연결하기"):** 슬롯 항목의 예약 3바이트 중 첫 바이트가 flags가 되었다(`01` = 경로 모름). 그런 슬롯의 역할 인덱스는 900–999 대역(계정 번호일 뿐 경로가 아님), 모든 슬롯이 그런 record의 마스터 지문은 `00000000`이고 "한 니모닉" 규칙에서 빠진다. 경로를 아는 슬롯만 있는 record는 바이트가 그대로이고, flags가 있는 record는 이전 버전이 예약 바이트 ≠ 0으로 `UnsupportedPayload`로 멈춘다(손상으로 보지 않음).
- **tag 6 `ZecKey`(2026-11-07, [12] §2.3):** 가져온 Zcash 일반(transparent) 개인키, 0–15개, tag 5 뒤. 58바이트: `tag = 6` 1 ‖ `record_id` 16 ‖ `created_unix` 8 ‖ `secret` 32(1 ≤ k < n) ‖ `network` 1(1 = mainnet, 2 = testnet, `ZecNetwork::id`). 공개키는 늘 압축(주소 하나, P2PKH). 디코드 거부: secret 범위 밖, network ∉ {1,2}, (secret, network)가 같은 두 record, 16번째. 이에 따라 `MAX_RECORDS` = 76(8 + 15 × 4 + 8), 최대 평문 13,130 + 15 × 58 = 14,000바이트(`PAYLOAD_CT_MAX` 그대로). 이전 버전은 tag 6을 모르는 tag로 보고 `UnsupportedPayload`(E-VLT-014)로 멈춘다. `import_key`는 tag 5 슬롯의 secp256k1 공개키(어떤 역할이든)와 주 니모닉의 표준 Zcash 키(`m/44'/{133|1}'/0'/0/0`)와 같은 키를 `DuplicateKey`로 거부한다. `reveal_imported_key`는 압축 WIF(`0x80`/`0xEF`), 서명 키는 `KeyRef::ZecImported { network, pubkey }`.
- **`Bip39` 여러 개(2026-11-07, D37, §8.6):** `tag 1` record는 0–8개이고 맨 앞에 모인다(순서 규칙은 "태그 오름차순, 같은 태그 반복 허용"). 각 record의 바이트 배치·검사 규칙은 위 그대로다. **첫 record가 주 니모닉**이다: `EvmKeySource::Derived`·`KeyRef::Btc { mnemonic: None }`·`KeyRef::Zec { mnemonic: None }`·`SolKeySource` 파생(태그 1–5), `evm_addresses`, `btc_account_xpub`, `zec_public_key`, `reveal_mnemonic`, `backup_challenge`가 이것을 쓴다. 다른 record는 record id로 가리킨다(`EvmKeySource::Mnemonic(id, i)`, `evm_addresses_of`, 2026-11-08부터 `SolKeySource::Mnemonic(id, i)`, `KeyRef::Btc { mnemonic: Some(id) }`·`btc_account_xpub_of`, `KeyRef::Zec { mnemonic: Some(id) }`·`zec_public_key_of`, §8.6). 9번째 `tag 1`은 거부(`UnsupportedPayload`). 같은 엔트로피의 record 두 개는 디코드에서 거부하지 않는다(passphrase가 다르면 다른 지갑이고 passphrase는 vault에 없다; 같은 시드의 추가는 `add_mnemonic`이 거부한다). 최대 평문: 16 + 8 × 64 + 15 × (57 + 89 + 60) + 8 × 1,189 = 13,130바이트(`PAYLOAD_CT_MAX` 16,384 안, 상한 변경 없음). **이전 빌드 호환(확인함):** 2026-11-07 전 빌드의 디코더는 같은 태그 반복을 `tag != 1`일 때만 허용하므로(`format.rs` 순서 검사) 두 번째 `tag 1`에서 `UnsupportedPayload`(E-VLT-014, `.prev` 제안 없음, 파일 보존)로 멈춘다 — `PayloadCorrupt`가 아니다. 니모닉이 하나인 vault(추가한 니모닉을 모두 지운 vault 포함)는 바이트가 이전과 같아 이전 빌드도 그대로 연다(골든 G1 그대로).
- 인코더는 `Zeroizing<Vec<u8>>`에 정확한 길이를 먼저 계산해 할당한다.

## 5. DEK 하위 키와 사이드카 파일

### 5.1 하위 키

```
meta_key    = HKDF-SHA256(salt = 없음(RFC 5869 기본 0), ikm = DEK, info = "your-wallet/v3/meta",    L = 32)
journal_key = HKDF-SHA256(salt = 없음,                   ikm = DEK, info = "your-wallet/v3/journal", L = 32)
```

하위 키는 사용할 때마다 계산하고 즉시 소거한다. DEK가 바뀌면(비밀번호 변경, §4.4) 하위 키도 바뀌므로 회전이 meta·journal과 각 `.prev`를 새 DEK로 다시 봉인한다. 회전이 끝나기 전에는 `open_sidecar`·`open_sidecar_prev`가 지금 DEK로 열리지 않는 파일을 payload의 `PrevDek`으로 한 번 더 열어 본다(`vault_id`는 같아야 한다).

### 5.2 사이드카 형식 (`meta.ywm`, `journal.ywj`)

| 오프셋 | 길이 | 필드 | 값 |
|---:|---:|---|---|
| 0 | 8 | `magic` | `"YWMETA03"` 또는 `"YWJRNL03"` |
| 8 | 2 | `version` | 3 |
| 10 | 2 | `header_len` | 64 |
| 12 | 16 | `vault_id` | vault 헤더의 `vault_id`와 같아야 함 |
| 28 | 8 | `generation` | ≥ 1, 파일별 독립, 쓰기마다 +1 |
| 36 | 24 | `nonce` | 쓰기마다 난수 |
| 60 | 4 | `ct_len` | 평문 + 16; meta ≤ 8 MiB + 16, journal ≤ 16 MiB + 16 (yw-win `atomic_write` 상한 64 MiB 안, [01] §7.2) |
| 64 | `ct_len` | `ct` | XChaCha20-Poly1305(하위 키, nonce, 평문, aad = header[0..64]) |

- 디코드 오류: 구조 위반은 `SidecarCorrupt(kind)`, `vault_id` 불일치는 `SidecarVaultMismatch(kind)`, AEAD 실패는 `SidecarCorrupt(kind)`. AEAD까지 통과했는데 평문을 이 빌드가 읽지 못하면(meta JSON 거부, journal 프레이밍 오류) yw-app이 `SidecarUnsupported(kind)`로 본다: 이 지갑의 키로 봉인됐으니 이 앱의 어떤 빌드(대개 새 버전)가 쓴 파일이고 손상이 아니다(§6.3, 2026-11-10).
- 평문: meta는 yw-json 직렬화기 출력(UTF-8, 공백 없음, §5.3 순서의 키), journal은 §5.4 이진 형식이다. `vault`는 바이트만 봉인·개봉한다(`open_sidecar`/`save_sidecar`). meta JSON 변환은 yw-app이 yw-json으로 하고, journal 컨테이너 코덱은 yw-core `journal`이 둔다. yw-core 자체는 EIP-712 입력용으로 yw-json에 의존한다(D5, [03] §0·§8).

### 5.3 meta JSON (`schema = "yw-meta/3"`)

(2026-12-16: 주인 위임 결정(2026-11-23), [15] §5.2) **화면이 꺼질 때 미룬 저장.** 전에는 기기 잠금이 meta 저장과 겹치면 권한 철회 외의 변경이 사라질 수 있었다. 키 작업자는 정상 세션의 `SaveMeta`에서 기기 키가 `DEVICE_LOCKED`를 답한 경우에만 최종 문서 전체(이름·숨김·`android_other_device`, 저널 반영분과 카드 nonce 기록 포함)를 현재 DEK의 meta 키와 새 nonce로 봉해 한 벌만 메모리에 둔다. 평문·DEK는 잠금 너머 보관하지 않으며 파일·스키마 추가가 없다. 앱 프로세스가 끝나면 이 사본도 없어진다.
다음 일반 잠금 해제(비밀번호 또는 지문)가 UI에 전달되기 전, meta를 읽어 해석하고 지갑 ID·키·세대를 대조한다. 같은 내용이 이미 그 세대로 저장됐으면 끝낸다. 아니면 원래 세대가 그대로인 경우에만 통상 저장 절차(회전 완료, 새 nonce, 세대 대조, 기기 키 감쌈)로 다시 쓴 뒤 `LoadMeta`를 진행한다. 다른 passphrase 세션에서는 쓰지 않는다. 기존 권한 철회 병합은 그대로다.

(2026-12-16: 검토 반영) 전에는 재시도가 실패하면 다시 잠그고 사본을 남겨, 손상된 meta의 E-VLT-006 선택까지 막았다. 이제 재시도 전에 사본을 꺼내 한 번만 쓰고 성공·실패 모두 버퍼를 0으로 지운다. 인증 실패·세대 충돌·해석 불가·읽기 또는 쓰기 실패 때 기존 파일을 강제로 덮지 않는다. 고정 사건 `meta.deferred_dropped`만 기록하고 잠금 해제 결과를 그대로 보내며 사본을 버렸다는 안내를 보인다. 원본이 손상됐으면 이어지는 `LoadMeta`가 §6.3대로 선택을 받는다. 저장 연기와 폐기 안내는 잠금 전 작업의 결과여도 받는다.

(2026-12-16: 검토 반영) 잠금 직후 `Load`에는 봉한 사본만 넘긴다. 비밀번호 변경의 첫 커밋이 확인되면 DEK 교체 전에 지운다. 커밋 여부가 불명확하면 지우고 기존대로 잠근다. 일반 저장 외에 저널의 활동 이동(EVM·Solana·Bitcoin 등), 카드 nonce 기록, 지문 승인 상태, 계정 대조, YubiKey 등록, 키 회전 등 어떤 경로로든 meta 커밋이 성립하면 그 즉시 지운다. 저널만 쓴 경우에는 유지한다. E-VLT-006에서 meta 처리 방법을 적용했을 때와 지갑 초기화로 vault를 버릴 때도 지운다([04] §2.20).

(2026-12-16: 3차 검토) 전에는 키 작업자 내부의 meta 커밋이 사본을 지워도 잠금을 풀면 다시 저장한다는 안내가 남았다. 이제 잠금 해제 중 재개한 DEK 회전부터 작업 끝의 카드 nonce 저장까지, 내부 커밋으로 사본을 버리면 재시도 실패 때와 같이 `meta.deferred_dropped`를 한 번 기록하고 원래 작업 결과에 `MetaDeferredDropped`를 덧붙인다. 화면은 재시도 안내를 지우고 폐기 경고를 보인다. 재시도가 성공하거나 더 새 `SaveMeta`로 문서 전체를 저장한 경우에는 경고하지 않는다.

최상위 객체. 중복 키와 필수 키 10개(`schema`, `evm_accounts`, `evm_raw_accounts`, `sol_accounts`, `btc`, `address_book`, `connected_sites`, `tokens`, `activity`, `prefs`)의 누락은 거부한다. 나머지 키는 모두 선택 키다: 아래 표의 선택 키와, 다른 문서가 정한 `btc_accounts_ext`·`btc_accounts_mn`([08] §12.3b·§12.3c), `hw_accounts`([10](10-yubikey.md) §8), `zcash`([12](12-zcash.md) §12.3), `walletconnect`([13](13-walletconnect.md) §8). 아래 표에 없는 **최상위** 키는 같은 `schema`의 새 부 버전이 더한 키로 보고 보존해 다음 쓰기에서 알려진 키 뒤에 그대로 쓴다([04](04-app-ui.md) §6.6). 레코드·객체 안의 알 수 없는 키는 거부한다(`prefs`는 기본값으로 되돌림, [04] §6.4). 정수는 JSON 정수(소수·지수 금지), 64비트 금액은 10진 문자열(각 체인 문서).

| 키 | 타입 | 규칙 |
|---|---|---|
| `schema` | string | `"yw-meta/3"` |
| `evm_accounts` | `Account[]` | 0..=100개, `index` 오름차순·중복 금지, 비어 있지 않으면 첫 항목이 `index` 0. 빈 배열은 키 전용 지갑(§8.5)뿐이다(니모닉 지갑의 빈 배열은 잠금 해제 때 계정 0으로 고친다) |
| `evm_raw_accounts` | `RawAccount[]` | 0..=15개, vault의 `EvmRawKey` record와 1:1 |
| `sol_accounts` | `Account[]` | 0..=100개(M7 전에는 `[]`) |
| `btc` | `BtcMeta` | null | BTC를 켜기 전(M8 전 포함) `null`. BIP84 계정 0(버전 1). 필드는 [08](08-bitcoin.md) §12.3 이름 그대로, 바이트 배열은 소문자 hex 문자열, 없음은 `null` |
| `btc_accounts` (선택) | object | 이 키만 없어도 된다(없음 = 다른 BTC 계정 없음, 기본값이면 쓰지 않음). 다른 BTC 계정(주소 형식·계정 번호·가져온 키, 두 네트워크)과 선택: [08](08-bitcoin.md) §12.3a. 있으면 알려진 키로 엄격 검증. EVM·YubiKey 키 계정과 HD 모드 표시는 2026-11-07부터 선택 최상위 키 `btc_accounts_ext`([08] §12.3b; 객체 안 `single_address`·`btc_accounts` 안 `key.evm`·`key.yubikey`는 읽기만, 이행) |\| null | BTC를 켜기 전(M8 전 포함) `null`. 필드는 [08](08-bitcoin.md) §12.3 이름 그대로, 바이트 배열은 소문자 hex 문자열, 없음은 `null` |
| `address_book` | `AddressBookEntry[]` | 0..=500개, (`chain`, `address`) 중복 금지. `chain`은 체인 **계열**이다: EVM 항목은 모두 `"evm"` 하나로 내장·사용자 추가 EVM 체인 전부에서 같이 쓴다(아래 2026-11-06 이전 규칙) |
| `address_book_favorites` (선택, 2026-11-06) | `BookFavorite[]` | 주소록 ★ 즐겨찾기([04] §2.10). 0..=500개, 별을 붙인 순서, `address_book`에 있는 (`chain`, `address`)만. 비어 있으면 쓰지 않는다(이전 버전은 모르는 최상위 키로 보존하고 다시 쓴다). 형식이 틀리면 문서를 거부하지 않고 즐겨찾기 없음으로 읽는다(표시 전용, `token_view`와 같음). 읽을 때 주소록에 없는 항목·중복은 버린다(이전 버전이 지운 항목의 별) |
| `hw_card_names` (선택, 2026-11-15) | `CardName[]` | YubiKey 카드 이름([10](10-yubikey.md) §8, [04] §2.19). 0..=8개(`MAX_CARDS`), `serial` 오름차순·중복 금지, 두 카드가 같은 `name`을 쓰지 않는다, `name`은 `Label`이고 `#`을 쓰지 않는다(늘 `name (#serial)`로 보이므로 이름이 다른 카드의 일련번호처럼 보이지 않게). 비어 있으면 쓰지 않는다(이전 버전은 모르는 최상위 키로 보존하고 다시 쓴다). 이전 빌드가 멤버를 엄격하게 검사하는 `hw_accounts` 안에 두지 않는다(멤버를 더하면 meta 전체를 E-VLT-006으로 거부). 형식이 틀리면 문서를 거부하지 않고 이름 없음으로 읽는다(표시 전용, `address_book_favorites`와 같음). 잠금 해제 때 vault tag 5 record에 없는 일련번호의 항목은 버린다(`reconcile_hardware`). 이름은 라벨이라 로그에 쓰지 않는다(D28). 승인 창에서는 머리 배지(digest 밖, [10] §10)에만 쓰고 표시 필드·digest에는 넣지 않는다 |
| `btc_account_view` (선택, 2026-11-15) | `BtcAccountView[]` | Bitcoin 계정의 이름과 숨김([08] §12.3d, [04] §2.6). 항목 `{"network": "mainnet"\|"testnet4", "account": 계정 식별자, "label"?: Label, "hidden"?: true}` — 계정 식별자는 이미 쓰는 `btc_accounts.selected` 형식(`hd`·`imported`·`evm`·`yubikey`, 추가한 니모닉의 계정은 `btc_accounts_mn.selected`의 `mnemonic`), 계정마다 하나, 66개 이하(`MAX_BTC_ACCOUNTS` + 네트워크마다 기본 계정). 이름이나 숨김이 있는 항목만, 비어 있으면 쓰지 않는다(이전 버전은 모르는 최상위 키로 보존하고 다시 쓴다). 이전 빌드가 엄격하게 읽는 `btc`·`btc_accounts`·`btc_accounts_ext`·`btc_accounts_mn` 안에 두지 않는다(멤버를 더하면 meta 전체를 E-VLT-006으로 거부). 형식이 틀리면(모르는/빠진 키, 모르는 네트워크·식별자, `Label`이 아닌 이름, bool이 아닌 `hidden`, 같은 계정 두 번) 문서를 거부하지 않고 항목 없음으로 읽는다(`hw_card_names`와 같음). 문서에 없는 계정의 항목은 읽을 때 버리고 쓰지 않는다. 잠금 해제(`LoadMeta`)와 key worker가 계정 변경을 알릴 때 이름 없는 계정에 그때의 기본 이름 `Bitcoin N`(그 네트워크의 기본 이름 중 가장 큰 N + 1)을 저장한다(계정이 더해지거나 지워지거나 다른 순서로 읽혀도 이름이 그대로). 이름은 라벨이라 로그에 쓰지 않는다(D28). 승인 표시·digest에는 쓰지 않는다 |
| `connected_sites` | `ConnectedSite[]` | 0..=256개, `origin` 중복 금지([05](05-browser.md) §4.1) |
| `sol_sites`·`btc_sites` (선택, 2026-10-31) | object[] | Solana·Bitcoin dApp 연결([05] §4.9). 각 0..=256개의 객체 배열, 비어 있으면 쓰지 않는다(이전 버전은 모르는 키로 보존). 항목: `sol_sites` `{ origin, public_key: base58, granted_at_unix_ms }`, `btc_sites` `{ origin, network: 1|2, addresses: [{ purpose: "payment"|"ordinals"|"any", address, public_key: hex, script_type }], granted_at_unix_ms }`. 쓸 수 없는 항목은 읽을 때 건너뛴다 |
| `tokens` | object: `NetworkId` → `TokenEntry[]` | `eip155:*` 키만(SOL 토큰은 고정 허용 목록, D25), 네트워크당 0..=100개·전체 0..=1,000개(어느 쪽이든 상한이면 S16 저장 거부), `address` 중복 금지, 빈 배열 키는 쓰지 않음 |
| `activity` | object: `NetworkId` → `ActivityEntry[]` | 네트워크당 최신순 0..=500개·전체 0..=3,000개, 넘으면 네트워크 상한은 그 네트워크에서, 전체 상한은 모든 네트워크를 통틀어 `time_unix_ms`가 가장 오래된 항목부터 삭제, `tx_id` 중복 금지(같은 `tx_id`는 덮어씀), 빈 배열 키는 쓰지 않음 |
| `prefs` | object | 개인정보성 UI 상태(선택 계정·탭; 네트워크 선택은 settings.json, D30), [04](04-app-ui.md) §6.4. `evm_account` `{"index": 0}`은 `evm_accounts`가 비어 있으면 "첫 가져온 계정"을 뜻한다 |
| `sol_raw_accounts` | `SolRawAccount[]` | **선택 키**(가져오기 전 파일에는 없음, 없으면 `[]`). 0..=15개, vault `SolKey` record와 1:1, `record_id` 중복 금지 |
| `sol_raw_selected` | Hex16 \| null | **선택 키**. 선택한 Solana 계정이 가져온 키면 그 `record_id`(`sol_raw_accounts`에 있어야 함), 아니면 `null`(`prefs.sol_account`의 파생 계정) |
| `security_settings` (선택, 2026-11-01) | object | 평문 `settings.json`의 보안 관련 값을 앱이 마지막으로 쓴 그대로 둔 스냅샷([04](04-app-ui.md) §6.7). 없으면 잠금 해제 뒤 첫 검사가 만든다. 있으면 아래 형식으로 엄격 검증(위반은 문서 거부) |
| `token_view` (선택, 2026-11-03) | `TokenView` | S10 토큰 카드의 행 숨김([04] §2.6, 표시 전용). 기본값(숨김 없음·`hide_zero` false)이면 쓰지 않는다(이전 버전은 모르는 키로 보존). `hidden`의 키는 `eip155:*`(값 = `EvmAddr`, 레지스트리·사용자 토큰 모두)·`solana:*`(값 = 허용 목록 mint base58)만, 네트워크당 1..=200개(빈 배열 키는 쓰지 않음)·전체 0..=2,000개, 같은 네트워크 안 중복 금지. 사용자 토큰을 `tokens`에서 지우면 그 항목도 지운다. 형식이 틀리면 문서를 거부하지 않고 `prefs`처럼 기본값으로 되돌리고 로그(`meta.prefs_reset`)를 남긴다: 승인·위험 판단·토큰 인식은 이 키를 읽지 않는다 |
| `mnemonics` (선택, 2026-11-07) | `MnemonicEntry[]` | 지갑의 복구 단어(§8.6): vault `Bip39` record마다 하나, vault 순서, 0..=8개, `record_id` 중복 금지. 주 니모닉의 `evm`은 `[]`이다(그 계정은 `evm_accounts`). 추가한 니모닉의 EVM 계정은 여기에만 있다 — 이전 버전은 `Account`의 모르는 멤버를 보면 문서를 거부하므로 `evm_accounts`에 출처 멤버를 더하지 않는다. 니모닉이 하나이고 라벨이 기본값(`니모닉 1`)이면 쓰지 않는다. 형식이 틀리면 문서 거부(`hw_accounts`와 같음). 잠금 해제 때 vault와 맞춘다: 없는 니모닉은 기본 라벨 `복구 단어 N`(2026-11-08; 이전 `니모닉 N` — 하나만 남았을 때 지우는 "기본 라벨" 판정은 두 표기를 모두 받는다)과 계정 0으로 더하고, 주소 캐시를 `evm_addresses_of`로 다시 계산하며, 지운 니모닉의 항목과 그 계정을 가리키는 선택은 버린다(선택은 `{"index": 0}`). `prefs.evm_account`의 `{"mnemonic": Hex16, "index": i}`가 추가한 니모닉의 계정을 고른다(이전 버전은 prefs를 기본값으로 되돌린다; 어차피 그런 vault를 열지 못한다) |
| `mnemonic_accounts` (선택, 2026-11-08) | object | 추가한 니모닉(§8.6)의 Solana·Zcash 계정: `{"version": 1, "sol": MnSolAccount[0..=800], "sol_selected": null \| {"mnemonic": Hex16, "index": u32}, "zec": {"mainnet"?: MnZec, "testnet"?: MnZec}}`. 니모닉마다 `index` 중복 금지, `sol_selected`는 `sol`에 있는 계정만. Solana 선택 우선순위는 `hw_accounts.sol_selected` → 이것 → `sol_raw_selected` → `prefs.sol_account`. Zcash 항목은 그 네트워크의 `zcash` 항목보다 우선한다([12] §12.3). 비어 있으면 쓰지 않는다. 형식이 틀리면 문서 거부(`hw_accounts`와 같음). 이전 빌드가 엄격하게 읽는 `sol_accounts`·`prefs`·`zcash`·`mnemonics`(멤버 정확히 3개)에 새 멤버·값을 넣지 않으려고 따로 둔다. 잠금 해제 때 vault와 맞춘다: 없는 니모닉의 항목·선택은 버리고(Zcash 계정은 표준 경로로 다시 만든다), 지갑이 Solana를 쓰면(`sol_accounts`가 있음) 새 니모닉에 Solana 계정 0을 더하고, 주소 캐시를 `sol_public_keys`(태그 8)로 다시 계산한다. Bitcoin 계정은 `btc_accounts_mn`([08] §12.3c) |
| `btc_accounts_mn` (선택, 2026-11-08) | object | 추가한 니모닉의 Bitcoin HD 계정·선택·HD 모드([08] §12.3c). 엄격 |
| `vault_generation_seen` (선택, 2026-11-01) | u64 | 이 meta와 함께 본 가장 큰 `vault.ywv` `generation`. 0이면 쓰지 않는다. 잠금 해제 때 본 파일의 generation이 이보다 작으면 경고 배너([04] §6.7) |
| `journal_reset_at` (선택, 2026-11-10) | u64 | 열리지 않던 `journal.ywj`를 `격리하고 새로 시작`한 마지막 시각(Unix 초). 0이면 쓰지 않는다. 그 전에 보낸 거래가 기록 없이 확정될 수 있어 Bitcoin 보내기 폼은 30일 동안 확인 체크를, Solana는 3분·Zcash는 2시간 기다림을 둔다([04] §2.5). 이전 빌드는 모르는 최상위 키로 보존한다 |
| `android_bio_unlock` (선택, 2026-12-04 A5-4) | `true` | Android의 지문 잠금 해제가 켜짐([15](15-android.md) §6.1–§6.3, §18 96). 값은 `true` 하나이고 꺼짐은 키가 없는 것이다(쓰지 않음); `false`·다른 형은 meta 오류다(닫힌 쪽). 평문 `settings.json`이 아니라 봉인된 meta에 둬 같은 UID의 다른 프로세스가 고칠 수 없다. Windows는 쓰지 않는다(늘 없음, 바이트 그대로). 켤 때 `bio.ywb`를 쓴 뒤, 끌 때·비밀번호 변경 때 파일과 키를 지운 뒤 바뀌고, 엔진은 meta를 읽을 때마다 파일과 맞춘다([15] §6.2) |
| `android_bio_confirm` (선택, 2026-12-04 A5-5) | 문자열 `"on"`·`"off"`·`"unknown"` | Android의 지문 승인([15] §6.4, §18 97). 세 상태 켬·끔·모름이고, 키가 없는 것은 '한 번도 켜지 않음'이지 끔이 아니다; 다른 값·형은 meta 오류다(닫힌 쪽). 모름은 켬처럼 승인을 막는다. 켤 때 `yw.confirm.v1`을 만든 뒤 `"on"`, 끌 때 `"off"`를 쓴 뒤 키를 지운다. `"unknown"`은 엔진이 쓴다: 값이 없거나 `"off"`인데 키가 있을 때, 값이 없는데 `bio.ywb`가 있을 때(그 파일을 맞추기가 지우기 전에), E-VLT-006의 meta 선택 뒤(§6.3; 2026-12-04 A5-5 검토부터 키 작업자가 그 선택의 작업 안에서 씀), 되감기 알림(§5.4) 때(같은 알림에는 한 번, 아래 키), 확인이 막혔을 때. 지문 잠금 해제를 켤 때 지문 승인의 키를 만들지 못하면 `"off"`(2026-12-04 A5-5 검토). Windows는 쓰지 않는다(늘 없음, 바이트 그대로) |
| `android_bio_confirm_rollback` (선택, 2026-12-04 A5-5 검토) | `[u64, u64]` | 지문 승인을 '모름'으로 만든 마지막 되감기 알림(§5.4)의 `[vault_generation_seen, 찾은 generation]`([15] §6.4 (ㄹ), §18 97 (13)). 두 수이고 둘째가 첫째보다 작아야 한다; 다른 값·형은 meta 오류다(닫힌 쪽). 같은 쌍의 다음 잠금 해제는 '모름'을 다시 쓰지 않아 그 뒤 비밀번호가 고른 값이 남고, 다른 쌍이면 다시 '모름'과 이 키를 쓴다. Windows는 쓰지 않는다(늘 없음, 바이트 그대로); 이전 버전은 모르는 최상위 키로 보존한다 |
| `android_card_nfc` (선택, 2026-12-09 A6-4) | `true` | Android의 NFC 서명 스위치([15] §10 'A6-4의 몫', §18 66·116): 있으면 켬, 없으면 끔(기본값). `true`만 쓰고 끄면 키를 뺀다; 다른 값·형은 meta 오류다(닫힌 쪽). 봉인된 meta에 두어(`settings.json`이 아님) 데이터 폴더의 다른 파일을 고쳐 켤 수 없다. 지갑은 잠금 해제된 동안만 이 값을 셸의 스위치(`Services::card_nfc`)에 옮기고 잠금마다 끈다. `true`는 W03의 비밀번호 확인 뒤에만 쓴다(2026-12-09 A6-4 검토, [15] §18 116 (1); 끄기는 묻지 않음). Windows는 쓰지 않는다(늘 없음, 바이트 그대로); 이전 버전은 모르는 최상위 키로 보존한다 |
| `android_background_lock` (선택, 2026-12-11 A7-4) | `number` | Android의 백그라운드 잠금 시간(분, [15] §5.4, §18 123 (1)): 0–10의 정수, 0은 500 ms 안정 뒤 곧바로. 없으면 기본 1분이고 1이면 쓰지 않는다. 설정은 `바로`·1·2·5·10을 고르게 하지만 0–10의 어느 분이든 읽는다; 그 밖의 값·형은 가장 엄격한 0으로 읽고 문서는 거부하지 않는다(잠금을 늦추는 쪽으로는 결코 읽지 않는다). 봉인된 meta에 두어(`settings.json`이 아님) 같은 UID의 `:browser`가 고쳐 잠금을 늦출 수 없다. 잠금이 풀린 동안만 바꾼다. (2026-12-11 A7-4 검토) meta가 없는데 지갑이 비밀을 쥘 수 있는 동안(잠금 해제 뒤 meta를 아직 읽지 못함, T-META-FAILED, E-VLT-006의 선택)은 가장 엄격한 0이고, 기본 1분은 잠겨 있을 때뿐이다(전에는 그때도 1분). Windows는 쓰지 않으며 이전 판은 모르는 키로 보존한다. |
| `android_browser_bookmarks` (선택, 2026-12-07 A4-11) | `string[]` | Android 앱 내 브라우저의 북마크([15](15-android.md) §7.1, §18 65·111). 0..=50개(`MAX_BOOKMARKS`), 중복 없음, 넣은 순서. 각 항목은 `https://` URL 하나다: 1..=2048바이트(`URL_MAX`), 백슬래시 없는 그래픽 ASCII, 권한부는 주소 줄과 같은 출처 규칙(`BrowserOrigin::parse`: 사용자 이름·잘못된 호스트·잘못된 포트는 거부). 제목은 두지 않는다(페이지가 정한 글이 지갑 화면에 오지 않게). 비어 있으면 쓰지 않는다. 무엇을 방문하는지는 사생활이라 평문 `settings.json`이 아니라 봉인된 meta에 둔다. 표시 전용이라 형식이 틀리면 문서를 거부하지 않고 북마크 없음으로 읽는다(`hw_card_names`와 같다). (2026-12-07 A4-11 검토) 이 빌드가 읽지 못하는 값(뒤 빌드의 더 큰 한도나 다른 항목 모양, 손상된 값)은 읽은 그대로 들고 있다가 같은 자리에 바꾸지 않고 다시 쓴다(`Bookmarks::from_meta`·`meta_value`) — 그동안 목록은 보이지 않고(`BOOKMARKS_UNREADABLE`) 새 북마크는 넣지 않는다(`AddOutcome::Unreadable`, 로그 `result=unreadable`); 시험 `meta::tests::unreadable_browser_values_are_written_back_byte_for_byte`(51개, 객체 항목). 그 전에는 다음 저장 때 사라졌다. Windows는 쓰지 않는다(늘 없음). Android가 쓴 meta를 Windows가 열고 다른 것을 바꿔 다시 써도 이 키는 바이트 그대로 남는다(이 빌드는 읽고 같은 모양으로 쓰고, 이전 빌드는 모르는 최상위 키로 보존한다; 시험 `meta::tests::browser_keys_are_optional_and_round_trip_byte_for_byte`). `Debug`는 개수만, 로그에는 결과 낱말만(URL·호스트 없음) |
| `android_browser_notice` (선택, 2026-12-07 A4-11) | `true` | Android 앱 내 브라우저의 첫 실행 안내를 확인함([15] §7.4, §18 111). 값은 `true` 하나이고 확인 전은 키가 없는 것이다(쓰지 않음). 다른 값·형은 확인하지 않음으로 읽는다(안내가 다시 뜰 뿐이라 문서는 거부하지 않는다). (2026-12-07 A4-11 검토) 그런 값은 읽은 그대로(`Meta::browser_notice_unread`) 확인할 때까지 바꾸지 않고 다시 쓰고, 확인하면 `true`로 바뀐다; 그 전에는 다음 저장 때 사라졌다. Windows는 쓰지 않으며 바이트 그대로 남는다(위 시험) |
| `android_browser_history` (선택, 2026-12-17) | `string[]` | Android 앱 내 브라우저의 방문 기록: 주소창이 제안하는 사이트([15](15-android.md) §7.1, §18 144). 0..=100개(`browser::history::MAX_VISITS`), 중복 없음, **최근 것부터**(다시 방문하면 맨 앞으로). 각 항목은 출처 하나(`https://host[:port]`, 경로·질의·조각 없음)다: `BrowserOrigin::parse`가 받고 직렬화가 그대로인 `https` 출처이며(대문자·`:443`·사용자 이름·IPv6 리터럴 없음) 이 기기를 가리키는 호스트(`localhost`, `*.localhost`, 127/8·0/8, 숫자 줄임꼴; `explain::config::local_host`)는 받지 않는다. `http`는 받지 않는다(localhost 토글은 한 프로세스만 간다). 경로와 제목은 두지 않는다(어느 사이트를 열었는지만, 무엇을 읽었는지는 두지 않는다). 비어 있으면 쓰지 않는다. 북마크처럼 사생활이라 봉인된 meta에만 둔다. 표시 전용이라 형식이 틀려도 문서를 거부하지 않는다: 이 빌드가 읽지 못하는 값(뒤 빌드의 더 큰 한도나 다른 항목 모양, 손상된 값)은 읽은 그대로 들고 있다가 바꾸지 않고 다시 쓰며(`History::from_meta`·`meta_value`), 그동안 제안하지 않고 새 방문을 넣지 않는다(`RecordOutcome::Unreadable`); `방문 기록 지우기`와 사이트 데이터 지우기만 그 값을 지운다. 잠금 해제된 동안(지갑 자신의 passphrase; 다른 passphrase 세션은 기록하지도 보이지도 않는다)만 바뀌고, 봉인은 묶어서 한다(방문 하나가 목록을 바꾸면 마지막 meta 저장 뒤 60초가 지났을 때 곧바로, 아니면 주 타이머가 60초 뒤에, 또는 잠금·종료 때; `HISTORY_SAVE_MS`) — 하나 지우기와 모두 지우기는 곧바로. 프로세스가 잠금 없이 끝나면 아직 봉인하지 않은 방문(최대 60초 몫)은 남지 않는다. Windows는 쓰지 않으며(늘 없음) Android가 쓴 키는 Windows가 다른 것을 바꿔 다시 써도 바이트 그대로 남는다(이 빌드는 읽고 같은 모양으로 쓰고, 이전 빌드는 모르는 최상위 키로 보존한다; 시험 `meta::tests::browser_history_key_is_optional_and_round_trips_byte_for_byte`). `Debug`는 개수만, 로그에는 출처·호스트가 없다(`browser.visit_refused`, `browser.visit_forgotten`, `browser.history_cleared`는 낱말만) |
| `android_other_device` (선택, 2026-12-12 A7-7) | `string[]` | Android의 계정 설정 `다른 기기에서도 씀`([15](15-android.md) §1.2, §18 127): 켠 계정의 식별자, 켠 순서. 식별자는 체인 접두사(`evm:`·`sol:`·`btc:`·`zec:`)와 그 체인이 meta에서 계정을 부르는 말이다 — `evm:` 소문자 주소(같은 키의 HyperCore 보내기도 이것), `sol:` base58 주소, `btc:<망>:` 계정 식별자의 JSON(`btc_account_view`의 `account`와 같은 값; Bitcoin 계정은 주소가 여럿이다), `zec:<망>:` 공개키 hex. 0..=256개(`MAX_OTHER_DEVICE`), 각 1..=256바이트(`OTHER_DEVICE_ID_MAX`), 그래픽 ASCII, 중복 없음. 하나도 켜지 않았으면 쓰지 않는다 — 그래서 Windows의 meta(늘 없음)는 바이트 그대로다. 이 빌드가 읽지 못하는 값은 문서를 거부하지 않고 읽은 그대로 들고 있다가 바꾸지 않고 다시 쓰며(`OtherDevice::from_meta`·`meta_value`), 그동안 **모든 계정**의 보내기 화면에 띠를 보인다(경고는 읽지 못한 값으로 숨겨지지 않는다); (2026-12-12 A7-7 검토) 그동안 스위치는 아무것도 바꾸지 않고 값을 그대로 두며 그렇다고 알린다(`OtherDeviceRefusal::Unread`) — 전에는 스위치를 바꾸면 이 빌드가 읽은 목록(빈 목록)에서 다시 시작해, 더 새 빌드가 적은 다른 계정의 표시가 말없이 사라졌다. 계정을 지워도 그 식별자는 남는다(띠를 더 보일 뿐). 시험 `meta::tests::other_device_key_is_written_only_when_marked`. Windows는 스위치를 그리지 않고 쓰지 않으며(`PlatformFlags::other_device`), Android가 쓴 값은 이전 빌드가 모르는 최상위 키로 보존한다 |
| `received_history` (선택) | 배열 | (2026-12-16: 주인 결정(2026-12-16). 전에는 잠그면 사라졌다.) 받은 내역의 확정 표시 행만 같은 meta에 봉인한다. 주인 위임 결정(2026-11-23)에 따라 바깥 배열은 최근 변경 목록부터 `[체인, 네트워크, 계정, 행배열]`이다. 체인은 `RecvChain::word()`, 네트워크는 탐색기 네트워크 키, 계정은 주소(Bitcoin은 받기 0번)다. 행은 `[식별자, 거래ID, 시각ms, 높이, 금액, 기호, 보낸주소, 토큰주소]`다. 시각·높이는 u64 또는 null, 나머지는 문자열(주소가 없으면 null)이다. 식별자는 거래ID에 로그 번호·mint·원장 사건 등 중복 구분에 필요한 부분만 붙인다. 목록마다 최신 500건, 합계 3,000건으로 제한하고 넘으면 뒤에서 버린다. 빈 캐시는 생략한다. (2026-12-16: 주인 위임 결정(2026-11-23). 전에는 미확정 표시만 아니면 저장하고 기호만 남겼으며 못 읽는 값은 다음 저장 때 잃었다. 토큰주소는 EVM 계약의 소문자 주소 또는 SPL mint이며 해당 없으면 null이다. 표시할 때 현재 카드·허용 목록과 숨김을 적용한다. meta를 읽을 때 남아 있는 계정의 목록만 남긴다. 행 하나라도 형식을 읽을 수 없으면 값 전체를 표시·갱신하지 않고 그대로 되쓴다. EVM은 [04] §2.6의 깊이에서 다시 관측한 행, Solana는 [07] §12.3의 finalized 행만 봉인한다. 전에는 답마다 썼다. 내역만 바뀌면 60초 사이에 한 번까지 쓰고 다른 meta 저장에도 반영한다. 끄기·잠금·종료 때 남은 변경은 기존 meta 저장 경로로 먼저 넘긴다.) 예전 판은 모르는 최상위 키로 값 전체를 그대로 되쓴다. 본문 버전·키·봉인 절차는 그대로다. 미확정 행, 조회 위치, RPC 주소, 계정 이름, 키 자료는 저장하지 않는다. |
| `hypercore_last_nonce` (선택, 2026-12-13 A7-12) | `number` | 이 지갑이 마지막으로 낸 HyperCore 작업 nonce(Unix ms, [11](11-hypercore.md) §4, 검토 F-05): 다음 nonce는 `max(벽시계 ms, 이 값과 이 실행의 마지막 nonce 중 큰 것 + 1)`이라 재시작·시계 되돌림 뒤에도 같은 nonce를 두 번 서명하지 않는다. 검토할 때 쓴다. 두 플랫폼 모두, 0이면 쓰지 않는다. 읽을 수 없는 값은 0으로 읽고 문서는 거부하지 않는다(다음 작업이 읽을 수 있는 값을 쓴다; 같은 nonce는 Hyperliquid가 서명자별로 한 번만 받아 두 번째는 거부된다). 이전 버전은 알 수 없는 키로 그대로 보존한다. |
| `hw_card_nonces` (선택, 2026-12-13 A7-13) | `CardNonces[]` | YubiKey 카드 서명의 nonce 기록([10](10-yubikey.md) §6.6, 주인 위임 결정(2026-11-26), RNG 검토 F-06). 두 플랫폼. 항목 `{"key": hex(16), "seen": hex(n × 32), "blocked"?: true}` — `key`는 카드 공개키의 SHA-256 태그(`yw.card.nonce.key.v1`), `seen`은 받아들인 서명마다 `H(r) ‖ H(digest)`(각 16바이트, 오래된 것부터, n ≤ 256), `blocked`는 반복된 nonce를 본 키에만 `true`로 쓴다. 가장 오래 안 쓴 키부터, 막히지 않은 키 64개 이하(막힌 키는 버리지 않는다), 같은 `key` 두 번 금지. 비어 있으면 쓰지 않는다(그래서 카드 서명이 없는 지갑의 meta는 바이트 그대로다). **키 작업자만 쓴다**: 잠금 해제 때 읽고, 기록을 바꾼 작업 뒤 meta를 읽어 이 키만 바꿔 쓰며, 지갑이 보내는 모든 `SaveMeta`에 자기 사본을 덮어쓴다(UI의 사본은 쓰이지 않는다; 그 잠금 해제의 meta를 읽기 전이면 봉인된 값을 다시 읽어 싣고, 읽지 못하면 저장을 거부한다). 막힌 키가 막히지 않은 것으로 읽히는 일이 없도록 이 빌드가 쓰지 않는 값(모르는 멤버, `false`, 길이·hex·개수 위반, 빈 배열)은 **문서 전체를 거부**한다(보안 키, `android_card_nfc`와 같음). 이전 버전은 모르는 최상위 키로 보존하고 다시 쓴다 |
| `evm_drop_reasons` (선택) | `[NetworkId, tx_id, time_unix_ms, 사유][]` | [03] §5.4의 EVM `dropped` 행에 붙는 표시용 사유. 1..=3,000개, 없으면 쓰지 않음. 네트워크·거래 해시·종결 관측 시각이 모두 일치해야 함 |

```
Account          = { "index": u32(0..=999), "label": Label, "address": string, "hidden": bool }
RawAccount       = { "record_id": Hex16, "label": Label, "address": EvmAddr }
SolRawAccount    = { "record_id": Hex16, "label": Label, "address": string(정규 base58) }
AddressBookEntry = { "chain": "evm"|"sol"|"btc", "address": string, "label": Label,
                     "verified": bool, "added_at_unix_ms": u64 }     // 정확히 이 5개 멤버
BookFavorite     = { "chain": "evm"|"sol"|"btc", "address": string }  // address_book 항목을 가리킴
CardName         = { "serial": u32, "name": Label }                    // 정확히 이 2개 멤버, name에 '#' 없음
MnemonicEntry    = { "record_id": Hex16, "label": Label, "evm": Account[0..=100] }  // 정확히 이 3개 멤버, evm은 index 오름차순·첫 항목 index 0
MnSolAccount     = { "mnemonic": Hex16(0 아님), "index": u32(0..=999), "label": Label, "address": string(정규 base58 또는 ""), "hidden": bool }
MnZec            = { "mnemonic": Hex16(0 아님), "a": u32(0..=999), "b": u32(0..=999), "pubkey": hex66(02|03) }  // ZecKeySource 코드 5
ConnectedSite    = { "origin": string, "accounts": EvmAddr[1..=16], "chain_id": u64(≥ 1, EVM chainId),
                     "granted_at_unix_ms": u64 }
TokenEntry       = { "address": EvmAddr, "label": Label, "decimals": u8(0..=36, [03] §2.5) }
TokenView        = { "hidden": { NetworkId: string[1..=200] }, "hide_zero": bool }
ActivityEntry    = { "account": string, "tx_id": string, "title": string, "asset": string, "amount": string,
                     "counterparty": string, "status": ActivityStatus, "time_unix_ms": u64 }
ActivityStatus   = "succeeded" | "failed" | "dropped" | "replaced" | "expired" | "rejected" | "conflicted" | "abandoned"
Label    = UTF-8 문자열 1..=32 스칼라. C0·C1 제어문자, U+200B–U+200F, U+202A–U+202E, U+2066–U+2069, U+FEFF 금지,
           선후행 공백 금지
EvmAddr  = "0x" + 소문자 hex 40자 (표시용 EIP-55는 UI가 만든다)
Hex16    = 소문자 hex 32자
SecuritySettings = { "version": 1,
                     "llm": { "enabled": bool, "host": string(≤ 300 ASCII, 소문자 host[:port] 또는 ""),
                              "privacy_notice_version": u64 },
                     "genesisPins": { "eip155:<id>": Hash32 },     // HyperEVM 핀 + 사용자 체인 genesisHash
                     "feeCaps": { "eip155:<id>": { "maxFeePerGasGwei": Dec, "maxPriorityFeePerGasGwei": Dec,
                                                    "maxTotalFee": Dec } },
                     "autoLockMinutes": u8(1..=60),
                     "bitcoin": { "indexer": "esplora"|"bb-rpc"|"bb-rest",
                                  "esploraMainnet": EsploraBaseUrl, "esploraTestnet4": EsploraBaseUrl } }
Hash32   = "0x" + 소문자 hex 64자;  Dec = 숫자와 "." 1..=40자
NetworkId = "eip155:" ChainIdDec | "solana:mainnet" | "solana:devnet"
          | "bitcoin:mainnet" | "bitcoin:testnet4" | "zcash:mainnet" | "zcash:testnet"   (SOL·BTC·ZEC 값의 쓰임은 해당 체인 문서가 정의)
ChainIdDec = u64 값 1..=2^64−1의 10진 표기, 앞자리 0 없음 (예 "eip155:1", "eip155:11155111", "eip155:999")
```

- (2026-12-16: 서명 당시 제목을 보존하려고 사유를 새 상태로 저장했으나, 이전 빌드 `6ff09173`의 `valid_activity`는 상태 추가와 행 멤버 추가를 모두 문서 전체 오류로 처리한다. E-VLT-006을 피하려고 기존 8개 멤버와 상태를 유지한다.) 다른 거래가 nonce를 썼을 때도 `status`는 `dropped`다. 최상위 `evm_drop_reasons`에 일반 거래 교체는 `replaced_elsewhere`, 외부 취소 실패는 `cancel_lost`로 기록한다. 사용자 폐기와 사유 없는 옛 행에는 기록하지 않는다. 이전 빌드는 이 키를 모르는 최상위 키로 보존한다(§5.2 용량 한도 내). 읽을 때 배열 형식·개수 위반은 키를, 형식이 틀리거나 대응 행이 없는 항목은 그 항목을 무시한다. 같은 행에 유효한 사유가 여럿이면 마지막 것을 쓴다. 저장할 때 남은 행에서만 키를 다시 만든다. 중간 빌드 `26f47466`이 두 사유를 직접 `status`로 쓴 행도 읽고 다음 저장 때 이 형식으로 옮긴다.
- EVM 네트워크는 고정 목록이 아니다. 등록된 EVM 체인(D14: 내장 7개 1·11155111·999·42161·8453·56·4663 + `settings.json`에 정의된 사용자 추가 체인, [04](04-app-ui.md) §6.1)마다 `eip155:<chainId>` 하나다. 등록 가능한 chainId 범위·추가 시 검증은 [03](03-evm.md) §1이 정한다.
- meta 검증은 `eip155:*` 키와 `ConnectedSite.chain_id`의 **형식만** 본다. 레지스트리(평문 settings, 잠긴 동안에도 바뀜)에 없는 chainId도 유효하다. 따라서 사용자 체인을 지워도 meta가 무효가 되지 않는다: `tokens`·`activity`의 그 네트워크 항목은 그대로 보존하고(화면은 등록된 체인만 보이며 같은 chainId를 다시 추가하면 다시 보인다, 전체 상한에는 포함), `connected_sites`의 미등록 `chain_id`는 [05](05-browser.md) §4.3 잠금 해제 규칙이 활성 체인으로 바꾼다.
- 체인 수가 정해져 있지 않으므로 `tokens`·`activity`는 네트워크당 상한과 함께 전체 상한을 둔다. 최악 크기(`ActivityEntry` ≤ 약 1 KiB × 3,000, `TokenEntry` ≤ 약 210바이트 × 1,000)가 meta 평문 8 MiB(§5.2) 안에 든다.

- `address`(계정 목록)는 표시용 캐시다. 받기 주소·QR 표시와 서명은 항상 vault에서 다시 파생한 값을 쓴다. 잠금 해제 직후 yw-app은 `evm_addresses`(§10.3)로 캐시를 다시 계산하고, 다르면 캐시를 고쳐 쓰고 로그에 `MetaAddressMismatch`를 남긴다.
- `address_book`의 `address`는 체인별 정규형(EVM 소문자, SOL base58, BTC 소문자 bech32 또는 base58check)이다. `verified`는 사용자가 다른 경로로 확인했다고 표시한 값이다.
- 주소록 계열(2026-11-06): EVM 항목은 `chain = "evm"` 하나로 **모든 EVM 체인**(내장 7개와 사용자 추가 체인, HyperCore처럼 EVM 주소를 쓰는 화면 포함)이 같이 쓴다 — 주소가 어느 EVM 체인에서나 같기 때문이다. Solana 항목(`"sol"`)은 mainnet·devnet이 같이 쓴다(같은 base58 공개키). Bitcoin 항목(`"btc"`)은 계열 하나지만 mainnet(`bc1…`·`1…`·`3…`)과 testnet4(`tb1…`·`m…`·`n…`·`2…`) 주소가 달라, 보내기 화면은 그 네트워크가 파싱하는 항목만 보인다(값을 나누지 않아 이전 버전과 호환).
- 주소록 이전 규칙(읽을 때, 2026-11-06): `chain`이 `"eip155:<chainId>"`(체인별 EVM 값, 정식 10진 chainId)이고 주소가 `EvmAddr`인 항목은 `"evm"`의 옛 표기로 받아 `"evm"`으로 바꾸고, 같은 (`chain`, `address`)가 여럿이면 **첫 항목**에 합친다: 첫 항목의 라벨·위치를 남기고, 하나라도 `verified`면 `verified = true`, `added_at_unix_ms`는 가장 이른 값. 합친 결과는 다음 meta 저장 때 쓴다. `yw-meta/3` 출시본은 `"evm"|"sol"|"btc"`만 썼으므로 실제 파일에서는 중복 정리만 일어난다. 이 앱은 `"eip155:*"`를 **쓰지 않는다**.
- 이전 버전 호환(확인함, `meta.rs` `valid_book_entry`): 이전 버전은 `AddressBookEntry`의 멤버가 정확히 5개이고 `chain`이 `"evm"|"sol"|"btc"`가 아니면 **meta 문서 전체를 거부**한다(E-VLT-006, `.prev` 복구 화면). 그래서 즐겨찾기를 항목 멤버로 넣지 않고 새 최상위 키 `address_book_favorites`에 두며, 새 `chain` 값(예 체인별 EVM 값, `"btc-testnet4"`)도 쓰지 않는다. 새 계열이 필요하면 `address_book`이 아닌 새 최상위 키로 더한다.
- `ConnectedSite`의 의미와 `origin` 형식(≤ 256바이트 ASCII)은 [05](05-browser.md) §4.1·§4.7이다. 이 절의 상한이 정본이다(D31): `connected_sites` 0..=256개, `accounts` 1..=16개. `accounts`는 dApp에 돌려주는 순서이고 첫 항목이 선택 계정이다. 16개 상한이므로 연결 창([05] §4.2)은 17개 이상 선택하면 `연결`을 비활성화하고, `accountsChanged` payload도 최대 16개다. `granted_at_unix_ms`는 연결을 승인한 시각(Unix ms)이다.
- `tokens`: 레지스트리 토큰([03] §1.2)은 넣지 않는다. 사용자가 S16([04] §2.6)에서 확인한 라벨만 저장한다.
- `activity`: 이 지갑이 보낸 종결 거래만, 체인 문서가 종결 저널 레코드를 정리할 때 만든다. `account`·`counterparty`는 체인별 정규형(위 `address_book`과 같음, 받는 주소가 없으면 `""`; BTC는 `BtcAccountId::activity_tag()`(기본 계정 `""` — 이전과 같음, HD `p2tr/0` 꼴, 가져온 키 `imported/<id hex>` 등, [08] §12.3)), `tx_id`는 EVM `0x`+소문자 hex 64, SOL base58 서명, BTC 소문자 hex txid(표시 순서). `title`은 서명 당시 승인 제목(≤ 256바이트, [03] §11.1·[07] §13.3·[08] §10), `asset`은 `"native"` 또는 토큰(EVM `EvmAddr`, SOL mint base58), `amount`는 최소 단위 10진 문자열(≤ 78자, 없으면 `"0"`), `time_unix_ms`는 종결 관측 시각. 상태: EVM `Finalized`(영수증 성공 `succeeded`, 실패 `failed`)·`Dropped`·`Replaced`, SOL `Landed`→`succeeded`·`FailedOnChain`→`failed`·`Expired`→`expired`, BTC `Confirmed`→`succeeded`·`Rejected`·`Replaced`·`Conflicted`·`Abandoned`(나머지는 같은 이름의 소문자). 화면은 표시 전용이다([04] §2.6).
- `ActivityEntry`는 모든 체인이 쓰는 유일한 스키마다. 체인 문서는 필드 대응만 정하고 별도 activity 스키마를 두지 않는다: EVM [03] §5.4; SOL [07] §14.1(`account` = 보낸 주소 from, `tx_id` = base58 서명, `asset` = `"native"`(SOL) 또는 mint base58, `amount` = lamports 또는 토큰 원시 단위, `counterparty` = 받는 주소 to; Solana dApp 전송(레코드 버전 3, 2026-11-12)은 `account` = 서명 계정, `tx_id` = base58(서명 0번), `title` = `[Solana {cluster}] 사이트 거래 · {origin}`, `asset` = `"native"`, `amount` = `"0"`, `counterparty` = `""`); BTC [08] §12.3.
- meta가 없고 `.prev`도 없으면(첫 실행, 또는 사용자가 지움) 기본 meta(`evm_accounts = [{index 0, label "계정 1"}]`, 나머지 빈 값)로 시작한다. 키 전용 지갑의 기본 meta는 `evm_accounts = []`이고 가져온 키를 해당 목록에 넣는다(라벨 "가져온 계정 n"·"가져온 Solana n"; Bitcoin 키는 `btc_accounts`의 가져온 키 계정으로, 선택된 채).
- 두 선택 키(`sol_raw_accounts`·`sol_raw_selected`)는 [04] §6.6의 "새 최상위 키" 규칙으로 더했다: 이 버전은 없으면 빈 값으로 읽고 항상 `prefs` 뒤에 쓴다. 이전 버전은 모르는 최상위 키로 보존한다. 가져온 Bitcoin 키(`BtcKey` record)는 따로 목록이 없고 선택 최상위 키 `btc_accounts`([08] §12.3a)의 가져온 키 계정(`BtcAccountKey::Single { id = record_id, script_type, pubkey }`, 그 키의 network)과 1:1이다. 잠금 해제 때 yw-app은 `imported_keys`(§10.3)로 가져온 키 목록의 주소 캐시를 다시 계산하고 vault에 없는 항목은 지우며 vault에만 있는 항목은 기본 라벨로 더한다; Bitcoin은 계정이 없는 `BtcKey` record에 계정을 더하고, record가 없거나 키·형식·network가 다른 가져온 키 계정을 지운다(`MetaAddressMismatch` 로그). 그래서 meta 쓰기가 vault 쓰기 뒤에 실패해도, 또는 계정 목록 없이 `BtcKey`만 있는 vault여도 다음 잠금 해제에서 맞춰진다. EVM 키 Bitcoin 계정(`BtcAccountKey::EvmShared { evm_index, script_type, pubkey }`, [08] §3.5)은 vault record가 아니라 이 맞춤의 대상이 아니다(`is_imported()`는 `Single`만): 공개키는 추가할 때 `evm_public_key`로 받아 캐시하고, 서명할 때 vault가 빌려 주는 EVM 키의 공개키와 같지 않으면 `KeyMismatch`로 멈춘다. HD 계정의 주소 방식(기본 고정 주소)의 HD 모드 표시와 EVM·YubiKey 키 Bitcoin 계정은 2026-11-07부터 선택 최상위 키 `btc_accounts_ext`([08] §12.3b)에 쓴다: 이전 앱 버전은 `btc`·`btc_accounts` 안의 모르는 멤버(`single_address`, `key.evm`, `key.yubikey`)를 보면 meta 문서를 거부하기 때문이다. 2026-11-05/06 빌드가 쓴 이전 배치는 읽고 다음 저장에서 옮긴다([04] §6.6).

### 5.4 journal 평문 (이진, `yw_core::journal`, M4)과 롤백

```
off len
0   8   magic        "YWJPL003"
8   2   entry_count  u16 BE, 0..=256
10  6   reserved     0
16  …   entries      entry_count개, 정확히 끝까지 소비(남는 바이트 금지)

entry = kind u8 ‖ body_len u32 BE (1..=1_048_576) ‖ body
kind  = 0x01 EVM ([03](03-evm.md) §5.1, body[0] = record_kind 0x01이어야 함)
      | 0x02 SOL ([07](07-solana.md) §14.1) | 0x03 BTC ([08](08-bitcoin.md) §12.4)
      | 0x04 ZEC ([12](12-zcash.md) §12.1) | 0x05–0xFF 나중 빌드의 체인(보존만, 아래)
```

- 이 이진 컨테이너가 정본이다. `kind`가 유일한 체인 판별자이고(0x01 EVM, 0x02 SOL, 0x03 BTC, 0x04 ZEC), `body`는 체인 문서가 정한 이진 바이트 그대로다(JSON·hex 문자열로 감싸지 않는다). 본문 바이트 배치·상태 기계·종결 정의·정리 순서는 체인 문서가 정한다. entry 순서는 추가 순서이며 의미가 없다. 파일이 없으면 entry 0개다.
- **프레이밍 오류**(magic, `entry_count` 범위, reserved ≠ 0, `kind` 0, `body_len` 범위 밖·남은 길이 초과, 남는 바이트) → `VaultError::SidecarCorrupt(Journal)`(파일이 AEAD로 열렸으면 yw-app은 `SidecarUnsupported(Journal)`, §5.2), §6.3 선택 대화상자.
- **모르는 kind**(0x05–0xFF, 2026-11-10): 나중 빌드가 더한 체인의 entry다. 바이트 그대로 보존하고(개수·용량 상한에는 들어간다) 어느 체인도 읽거나 정리하거나 지우지 않으며 다른 체인은 정상 동작한다(`EntryKind::Unknown`). 그래서 **새 kind는 새 체인에만** 쓴다: 기존 체인의 새 형식은 그 kind의 `record_version`으로만 더한다(이전 빌드에서는 본문 오류 — 그 체인의 보내기만 멈춤, 아래). 그 전 빌드는 모르는 kind를 프레이밍 오류로 봐서 새 kind 하나가 저널 전체(모든 체인의 진행 중 기록)를 열 수 없게 만들었다.
- **본문 오류**: 프레이밍은 맞는데 체인 디코더가 본문을 거부하면 그 체인의 보내기만 끄고 "저널 손상"(E-VLT-006, [04] §2.6)을 표시한다([03] §5.1 규칙을 모든 체인에 적용). 자동 삭제하지 않고 다른 entry를 고쳐 쓸 때도 그 본문을 바이트 그대로 보존한다. 다른 체인은 정상 동작한다.
- **개수 상한**: 전체 ≤ 256. SOL ≤ 64([07] §14.2 `SOL_JOURNAL_MAX_RECORDS`), BTC 종결 항목 ≤ 64(진행 중 BTC 항목은 지우지 않음), ZEC ≤ 80(`ZEC_JOURNAL_MAX_RECORDS`, [12] §12.1), EVM은 나머지. EVM 몫은 등록된 EVM 체인 수와 무관하게 모든 체인이 함께 쓴다(체인은 본문 `chain_id`, [03](03-evm.md) §5.1). 컨테이너·본문 검증은 체인 레지스트리를 보지 않으므로 미등록 chainId의 레코드도 유효하다.
- **용량 상한**: 평문 ≤ 16 MiB(16,777,216바이트, §5.2). 체인별 최대 본문: EVM 131,761(172 + 255 + 2 + 256 + 4 + 131,072), SOL 1,629(레코드 버전 3 dApp 전송: 고정 헤더 89 + 니모닉 id 16 + 공개키 32 + 서명자 슬롯 1 + 플래그 1 + origin 길이 2 + origin 256 + 트랜잭션 1,232, 2026-11-12; 버전 2는 1,337, 버전 1은 1,321, [07] §14.1), ZEC 32,919(머리 135 + 니모닉 id 16 + 32,768; 버전 1은 32,903, [12](12-zcash.md) §12.1), BTC 37,940(238 + 18 + 16 + 49 × 100 + 32,768; 레코드 버전 1은 37,906, 버전 2는 37,924, [08] §12.4). 니모닉 id 16바이트는 추가한 니모닉 계정의 기록에만 있다(§8.6).
- **추가 전 검사(서명 전)**: 새 레코드(EVM `Signed` 원본·SpeedUp·Cancel, SOL `Pending`, BTC `Signed`)를 만들 서명 전에 `entry_count + 1 ≤ 256`·체인 상한과 `현재 평문 길이 + 5 + 그 체인 최대 본문 ≤ 16 MiB`를 본다. 넘으면 종결 레코드를 체인 문서의 정리 순서대로(오래된 것부터, activity로 옮긴 뒤) 지우며 다시 보고, 그래도 넘으면 `journal::JournalError::Full`(§10.2)로 차단한다: 서명·전송 없음, 문구 "거래 저널 공간이 부족합니다"(앱의 E-TX-005는 2026-11-10부터 다음 행동 "진행 중인 거래가 확정되거나 폐기되면 공간이 생깁니다."를 덧붙인다, [04] §7 오류 표; EVM은 [03] §5.4의 E06 거부와 같은 경로).

**롤백은 막지 않는다(알아챌 수 있게만 한다).** vault·meta·journal을 이전 세대 파일로 바꿔치기하는 것은 거부하지 않는다. 파일 쓰기 권한이 있는 공격자는 §2.2 비목표(PC 장악)이고, 사용자가 직접 예전 사본을 복원하는 경우도 정상 동작으로 본다. `generation`은 동시 쓰기 충돌(CAS)과 `.prev` 구분에 쓰고, 다음 두 가지로 되감기를 보이게 한다(2026-11-01 검토 L17): (1) 잠금 화면과 설정 → 보안에 `vault.ywv`의 `generation`과 마지막 저장 시각을 표시한다. (2) meta의 `vault_generation_seen`(§5.3, AEAD로 보호)이 본 파일의 generation보다 크면 잠금 해제 뒤 배너로 알린다. `vault.ywv`만 되돌린 경우는 이렇게 드러나고, vault·meta를 같은 백업에서 함께 되돌린 경우는 드러나지 않는다(서로 맞는 옛 상태라 구분할 근거가 없다).

### 5.5 Android 기기 키 봉투 `YWK2` (`yw_core::vault::envelope`, 2026-11-25 A2-4b)

Android판은 `vault.ywv`·`meta.ywm`·`journal.ywj`·`apikeys.ks`를 디스크에 쓸 때 쓰기마다의 봉투로 한 번 더 감싼다([15](15-android.md) §5.2, §18 44). **이 문서의 안쪽 형식(§4–§5.4)은 바이트 그대로다**: 봉투를 열면 나오는 것이 위 형식의 바이트이고, Windows판은 봉투를 쓰지 않는다. 봉투는 yw-core `vault::envelope`(`seal`, `open`, `looks_sealed`, 플랫폼의 `DeviceKey` 트레이트)이고, 그것을 쓰는 저장 계층은 yw-android `sealed_files`다.

| 오프셋 | 길이 | 필드 (정수는 little-endian) |
|---:|---:|---|
| 0 | 4 | `"YWK2"` |
| 4 | 1 | 판, 1 |
| 5 | 1 | 종류 번호: `vault` 1, `meta` 2, `journal` 3, `apikeys` 4, `bio` 5(2026-12-04 A5-3, §5.6) |
| 6 | 2 | 감싼 키 길이, 60 |
| 8 | 60 | 감싼 32바이트 파일 키: Keystore AES-256-GCM `iv(12) ‖ ct(32) ‖ tag(16)`, AAD = 종류 문자열 |
| 68 | 24 | XChaCha20-Poly1305 nonce (CSPRNG) |
| 92 | n + 16 | XChaCha20-Poly1305(파일 키, nonce, 안쪽 바이트, AAD = 종류 문자열 ‖ 바이트 0..92) |

- 종류 문자열은 ASCII `vault`·`meta`·`journal`·`apikeys`·`bio`(2026-12-04 A5-3)이고 두 층의 AAD 앞부분이다. 파일 키와 nonce는 쓰기마다 OS CSPRNG에서 새로 뽑고(§1.1, 실패하면 쓰지 않음), 파일 키는 감싼 직후·푼 직후 지운다. 2026-12-13(A7-13, RNG 검토 F-01)부터 둘 다 §1.1의 검사한 추출(`random_secret32_with`·`random_array_with::<24>`)이다: 고착된 추출이면 기기 키가 아무것도 감싸지 않고 봉투도 파일도 없다(`EnvelopeError::Random`; 시험 `a_stuck_source_gives_no_envelope`). 그 전에는 `rng.fill` 두 번이라 성공을 알리며 고착된 난수원이 예측 가능한 파일 키와 매번 같은 키·nonce를 줄 수 있었다(특히 바깥 봉투만 지키는 `apikeys.ks`).
- 모르는 머리(마법·판·다른 종류 번호·길이)나 XChaCha 태그 실패는 "손상"(`EnvelopeError::Damaged`)이다. 기기 키가 감싸거나 풀지 못한 것(키 없음, 쓸 수 없는 키, GCM 태그 거부, 잠긴 기기, 답 없음)은 "기기 오류"(`EnvelopeError::Device(code)`)이며 손상으로 보지 않는다. 머리를 먼저 보므로 손상된 머리에는 기기 키를 부르지 않는다.
- 저장 계층에서(yw-android `sealed_files`, [15] §5.2): 손상된 봉투는 빈 바이트로 읽힌다 — 어떤 안쪽 형식도 빈 파일을 받지 않으므로(§4.5 헤더 디코드, §5.2 구조 위반 = `SidecarCorrupt`) 이 문서의 손상 처리(§6.3, E-VLT-006)가 그대로 걸린다. 봉투가 없는 안쪽 파일(평문 vault 등)도 손상된 봉투다: 안쪽 바이트로 읽히지 않는다. 기기 오류는 저장 오류 `StorageError::Io(0x7977_00ss)`(ss = Java의 상태, [15] §3.2)이고 격리·`.prev` 선택으로 가지 않는다.
- 기기 키 만들기(2026-11-25 A2-4b 검토, [15] §5.2): 감싸기도 풀기도 키를 만들지 않는다(없으면 둘 다 "키 없음" `0x7977_0001`). 저장 계층의 쓰기가 "키 없음"을 받고 그 폴더에 봉인 이름의 파일(`vault.ywv`·`meta.ywm`·`journal.ywj`·`apikeys.ks`, 그 뒤에 `.`가 붙은 이름 포함)이 하나도 없을 때만 키를 만들고 다시 감싼다. 봉인 파일이 있으면 그 쓰기는 "키 없음"으로 실패하고 아무것도 쓰지 않는다 — 잃은 키를 새 키가 조용히 대신하지 않는다. (2026-11-26 A3-1b, [15] §5.2·§18 71·80, 주인 위임 결정(2026-11-26)) Keystore 별칭은 `yw.device.v1`, `v2`, …이다: 새 키는 언제나 새 번호이고 있는 별칭에 덮어쓰지 않으며, 감싸기는 가장 새 별칭, 풀기는 있는 별칭을 새것부터 모두 해 본다(감싼 키에 별칭 번호는 없고 GCM 태그가 맞는 키를 가린다 — 이 절의 형식은 그대로다). 그래서 쓰기가 "쓸 수 없는 키"(`0x7977_0002`, 예: 무효가 된 키)를 받아도 그 폴더에 봉인 파일이 없으면 새 키를 만든다 — 옛 별칭은 남아 옛 파일을 잃지 않는다(전에는 "키 없음"만 키를 만들어, 무효가 된 키 뒤에는 이 설치에서 지갑을 다시 만들 수 없었다). 봉인 파일이 있으면 두 경우 모두 실패하고 아무것도 쓰지 않는다.
- 잔여(2026-11-25 A2-4b 검토, [15] §5.2): 감싼 키 자리(바이트 8–67)의 손상은 Keystore GCM이 거부하므로 기기 오류("암호 거부" `0x7977_0003`)이지 손상이 아니다 — 그 파일은 §6.3의 손상 처리(격리, `.prev`)로 가지 않는다. 이 절의 시험(`header_and_payload_changes_are_damage_wrapped_key_changes_are_device_errors`)의 가짜 기기 키도 자기가 만들지 않은 감싼 키를 거부한다.
- 시험 벡터(yw-core `vault::envelope::tests::vector`; 2026-11-25 Node `chacha20-poly1305`와 손으로 쓴 HChaCha20으로 따로 계산해 같음): 파일 키 `00 01 … 1f`, nonce `20 21 … 37`, 종류 `meta`, 감싼 키는 시험용 가짜(바이트 0–11 `0x11`, 12–43 = 파일 키 XOR `0x5a` XOR 2, 44–59 `0x11`), 안쪽 바이트 `"yw"` → 머리 `59 57 4b 32 01 02 3c 00 ‖ 감싼 키 ‖ nonce`, 뒤 18바이트 `642e4c214f75473637a98cb97ae6862d15f5`.

### 5.6 Android 지문 잠금 해제 파일 `bio.ywb` (`yw_core::vault::bio`, 2026-12-04 A5-3)

[15] §6.2·§18 72(D23)의 형식이다. Windows판은 쓰지도 읽지도 않는다. Keystore 키 `yw.bio.v1`(사용마다 강한 생체 인증)이 켤 때마다 새로 뽑은 무작위 32바이트 **bio 키**를 감싸고, Rust가 그 bio 키로 DEK를 봉인한다 — Java를 지나는 비밀은 bio 키뿐이고 DEK는 지나지 않는다([15] §3.2). 디스크의 `bio.ywb`는 이 안쪽 바이트를 §5.5의 `YWK2` 봉투(종류 5 `bio`)로 한 번 더 감싼 것이다.

| 오프셋 | 길이 | 필드 (정수는 little-endian) |
|---:|---:|---|
| 0 | 4 | `"YWB2"` (`YWB1`은 쓰인 적 없는 전의 안, [15] §6.2) |
| 4 | 1 | 판, 1 |
| 5 | 1 | 종류, 1(잠금 해제) |
| 6 | 2 | 감싼 키 길이, 60 |
| 8 | 60 | 감싼 bio 키: Keystore AES-256-GCM `iv(12) ‖ ct(32) ‖ tag(16)`(플랫폼의 바이트) |
| 68 | 32 | 만든 때의 `vault.ywv` `header[0..130]`(키 구간, §4.1)의 SHA-256 |
| 100 | 24 | DEK nonce (CSPRNG) |
| 124 | 48 | XChaCha20-Poly1305(bio 키, DEK nonce, DEK, AAD = `"your-wallet/v3/bio-dek"` ‖ 바이트 0..124) |
| 172 | 24 | 기록 nonce (CSPRNG) |
| 196 | 16 | 기록: 부팅 식별 u64 ‖ 부팅 뒤 경과 ms u64 (평문, 2026-12-04 A5-3 검토) |
| 212 | 16 | 태그: XChaCha20-Poly1305(기록 키, 기록 nonce, 빈 메시지, AAD = `"your-wallet/v3/bio-record"` ‖ 바이트 0..212) |

- 길이는 정확히 228바이트다. 기록 키 = HKDF-SHA256(salt 없음, IKM = DEK, info = `"your-wallet/v3/bio-record"`). 두 AAD는 판·종류·감싼 키·구간 해시를 모두 덮는다 — 계획(D23)의 "AAD = 판·종류·`header[0..130]` SHA-256"보다 넓다. (2026-12-04 A5-3 검토, [15] §18 95 (9)) 기록은 평문이고 태그가 그것을 인증한다(기록 nonce와 기록 자체가 AAD 안에 있다) — 처음에는 바이트 196..228이 기록의 암호문(16)과 태그(16)였다. 길이는 같다.
- **마지막 비밀번호 기록**(마지막으로 비밀번호를 확인한 때, [15] §6.3): 부팅 식별과 부팅 뒤 경과 시간(Android `Settings.Global.BOOT_COUNT` 또는 adb가 바꿀 수 없는 부팅마다의 값 — A5-4가 정한다, [15] §6.3 — 과 `SystemClock.elapsedRealtime`; 벽시계를 따르지 않음; 부팅 식별은 같은지만 본다, 필드 이름은 `boot_count`). 지금의 값과 비교해 부팅 횟수가 다르면 `Reboot`, 경과가 기록보다 작으면(시계가 되돌아감) `Backwards`, 차이가 72시간(259,200,000 ms) **이상**이면 `Expired` — 셋 모두 '비밀번호 필요'(`BioError::PasswordDue`)이고 파일은 남는다(비밀번호 잠금 해제가 기록을 새로 쓴다). 기록 키가 DEK에서 나오므로 기록을 쓰거나 늘리는 것은 DEK를 가진 쪽뿐이고, 코어는 그것을 **비밀번호로 연 세션**에만 허락한다(아래 `refresh_bio`) — 지문으로 연 세션은 72시간과 재부팅 규칙을 옮기지 못한다. 기록 부분만 다른 파일의 것으로 바꿔 끼우면 AAD(바이트 0..212)가 맞지 않는다.
- **미리 보기**(`vault::bio::password_due_hint(안쪽 바이트, 지금)`, 2026-12-04 A5-3 검토, [15] §18 95 (9)): 고정 필드를 확인한 뒤 평문 기록만으로 위의 나이 규칙을 **인증 없이** 답한다. 셸은 지문 프롬프트를 띄우기 전에 묻고, '비밀번호 필요'이면 프롬프트 없이 비밀번호를 받는다(재부팅·72시간 뒤에 손가락을 대게 한 다음 거부하지 않게). 이 답으로 할 수 있는 것은 프롬프트를 건너뛰는 것뿐이다: 결정은 `open_bio`의 인증된 기록이 하고, 새것처럼 고친 기록은 태그에서 `Refused`다(파일을 지움).
- **여는 순서**(`Vault::open_bio(key, 안쪽 바이트, 지금)`, `Locked`에서만, KDF 없음): `vault.ywv`를 읽어 §4.5 1–7(같은 오류) → 길이·마법·판·종류·감싼 키 길이(다르면 `Damaged`) → 저장된 구간 해시 = 지금 파일의 해시(다르면 `Stale`; 키를 쓰기 전) → bio 키로 DEK를 연다(AAD의 해시는 지금 파일의 것; 실패 `Refused`) → 그 DEK의 기록 키로 기록의 태그를 확인한다(실패 `Refused`) → 기록의 나이(위). 결과 `BioDek`(DEK, 구간 해시와 그때의 잠금 세대, `Zeroizing`, `Debug`는 `BioDek(..)`, `Clone` 없음, crate 밖에서 만들거나 읽을 수 없음)은 증명되지 않은 DEK다 — `unlock_with_dek`(§4.5 DEK 경로)의 payload AEAD만 그것을 증명한다. `Damaged`·`Stale`·`Refused`(`BioError::drops_file`)는 그 파일이 쓸모없다는 뜻이고, 셸은 파일과 키를 지우고 비밀번호를 받는다([15] §6.2). `unlock_with_dek`가 `UnlockFailed`이면 파일이 다른 DEK를 담은 것이라 같다.
- **만들기**(`Vault::seal_bio(password, key, wrapped, at)`, `BackupPending`·`Unlocked`): 켤 때 비밀번호를 다시 받아 확인하고(§9의 `verify_password`, Argon2 1회 — 지문 세션은 파일을 만들 수 없다) 지금 `vault.ywv`의 구간과 슬롯의 DEK로 새 nonce 둘을 뽑아 봉인한 뒤, 만든 바이트를 다시 열어 같은 DEK·기록인지 자체 검사한다(§4.4의 쓰기 규칙). bio 키는 `BioKey::generate`(OS CSPRNG, 고착 검사)가 만들고, 플랫폼 감싸기 요청에 실을 때만 `expose`로 읽는다(`Debug`는 `BioKey(..)`, drop 때 지움).
- **기록 새로 쓰기**(`Vault::refresh_bio(&mut self, 안쪽 바이트, 확인한 때)`): 비밀번호로 연 세션(만들기·가져오기·`unlock`·`recover_from_prev`; `password_session()`)에서만, 그 비밀번호 확인 한 번에 **한 번**. `확인한 때`는 셸이 그 비밀번호를 확인할 때 읽은 `BootFacts`이고 엔진은 잠금 해제 바로 뒤에 새로 쓴다. 파일이 지금 구간의 것이고 그 기록이 세션의 DEK로 열려야 하며(그래서 바이트 0..172도 그 DEK를 가진 쪽이 쓴 것이다), 바이트 0..172는 그대로 두고 새 기록 nonce로 기록만 다시 쓴다. 지문으로 연 세션·잠긴 상태·이미 새로 쓴 세션은 `InvalidState`. 실패한 새로 쓰기(아무것도 쓰지 않음)는 다시 할 수 있다. (2026-12-04 A5-3 검토, [15] §18 95 (10): 전에는 '지금'을 넘겨 비밀번호 세션 동안 몇 번이든 새로 쓸 수 있었다 — 입력마다 자동 잠금이 미뤄지므로 긴 세션이 72시간의 시작을 비밀번호 확인 뒤로 옮길 수 있었다. 코어는 `확인한 때`가 맞는지는 모른다: 그 값은 엔진의 몫이고 A5-4가 시험한다.)
- **지우기:** 코어는 파일을 쓰지도 지우지도 않는다(안쪽 바이트만 만들고 연다). 비밀번호 변경의 `Rewrap` 전과 초기화 전에 셸이 지운다(§4.4, [15] §6.3); 빠져도 `Rewrap` 뒤에는 `Stale`이다. `PayloadRewrite`(백업 확인·키 추가 등)는 구간을 바꾸지 않으므로 파일은 계속 맞는다.
- **잠금 세대**(2026-12-04 A5-3 검토, [15] §18 95 (11)): `Vault::lock`은 부를 때마다(`Locked`에서도) 잠금 세대를 하나 올리고, `open_bio`는 `BioDek`에 그때의 세대를 적으며, `unlock_with_dek`는 세대가 다르면 `InvalidState`(슬롯 소거, 쓰기 없음, 파일은 둠)다 — 지문 결과가 잠금 요청(화면 꺼짐·백그라운드·사용자 잠금) 뒤에 와도 열지 않는다. 엔진은 그 위에 둘을 잠금이 취소하는 같은 작업에서 부른다([15] §6.2).
- 시험 벡터(`vault::bio::tests::vector`; 2026-12-04 Node `chacha20-poly1305`, 손으로 쓴 HChaCha20(draft-irtf-cfrg-xchacha §2.2.1로 확인), `hkdfSync`로 따로 계산해 같음; 2026-12-04 A5-3 검토: 평문 기록으로 다시 계산했고 DEK 부분은 같다): bio 키 `00 01 … 1f`, 감싼 키 `77`×60, 구간 해시 `a0 a1 … bf`, DEK `40 41 … 5f`, DEK nonce `20 21 … 37`, 기록 nonce `60 61 … 77`, 기록 (7, 123456789) → 머리 `59 57 42 32 01 01 3c 00`, 봉인한 DEK(바이트 124..172) `5d180f883f7252cc70f71af6040a4f9e6d04836f8bc650e2b93806725364b45de5fbb9fb593f584d4bd23aa903e64d97`, 기록과 태그(196..228) `070000000000000015cd5b0700000000eb64ba1e3a0e3dc73b459ffe3bad8340`, 파일 SHA-256 `7c4b7f8bbe27d188b8fa0d28cfe63b06c86cfe1861e28df723b2a2e6a49bb37c`.

## 6. 파일 쓰기와 손상 처리

### 6.1 파일

`%LOCALAPPDATA%\YourWallet\v3\`(spec §4.3)의 `<name>` ∈ {`vault.ywv`, `meta.ywm`, `journal.ywj`}마다 본 파일, 직전 세대 정확히 하나(`<name>.prev`), 쓰기 중 임시 파일(`<name>.tmp`, `<name>.prev.tmp`, 사본 교체용 `<name>.copy.tmp`, (2026-12-14 A7-16) `.prev` 되돌리기용 `<name>.restore.tmp`, §6.2), 격리된 손상 파일(`<name>.corrupt-<unix초>`, 삭제하지 않음), meta·journal의 E-VLT-006 (b)가 옮긴 `<name>.prev.corrupt-<unix초>`를 둔다.

### 6.2 저장소 계약

(2026-12-15: E-VLT-006에서 명시적으로 고른 파일의 복구 임시본 처리는 선택한 연산에 맡긴다. 전에는 재시도 직전에 자동 복구하여 같은 파일을 다시 격리할 수 있었다. 시작 시 자동 복구는 유지한다.)
(2026-12-15: 본 파일 없이 복구 임시본이 남은 두 선택을 키 작업자에서 검증하고 Windows의 선택용 열기도 V-FS 중단 지점을 거친다. 전에는 메모리 시험이 보통 열기와 선택을 구별하지 않았고 Windows 선택 경로는 시험용 래퍼를 건너뛰었다.)

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKind { Vault, Meta, Journal }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageError { NotFound, AlreadyExists, GenerationConflict, Corrupt, TooLarge, Io(u32) }

pub trait VaultStorage: Send {
    fn load(&self, kind: FileKind) -> Result<Option<Vec<u8>>, StorageError>;
    fn load_prev(&self, kind: FileKind) -> Result<Option<Vec<u8>>, StorageError>;
    /// expected_generation = None: 본 파일이 없어야 한다. Some(g): 본 파일 generation == g.
    fn commit(&mut self, kind: FileKind, expected_generation: Option<u64>, bytes: &[u8])
        -> Result<(), StorageError>;
    /// 본 파일을 `<name>.corrupt-<now_unix>`로 이름 변경(덮어쓰기 금지).
    fn quarantine(&mut self, kind: FileKind, now_unix: u64) -> Result<(), StorageError>;
    /// (2026-11-13) meta·journal의 옮겨 둔 사본 이름: `<name>.corrupt-<t>`, `<name>.prev.corrupt-<t>`,
    /// 본 파일이 없을 때의 `<name>.prev`와 (2026-12-14) `<name>.restore.tmp`(§6.2). 재분석 지점은 뺀다.
    /// 기본 구현은 빈 목록(§4.4 3).
    fn copies(&self, kind: FileKind) -> Result<Vec<String>, StorageError> { Ok(Vec::new()) }
    fn load_copy(&self, kind: FileKind, name: &str) -> Result<Option<Vec<u8>>, StorageError> { Ok(None) }
    /// `copies`가 준 이름만: 임시 파일(`<name>.copy.tmp`) → flush → MoveFileExW 교체 → 폴더 flush.
    fn replace_copy(&mut self, kind: FileKind, name: &str, bytes: &[u8]) -> Result<(), StorageError>;
}
/// 구조 검사(§4.5 1–7, §5.2)를 통과하면 generation, 아니면 None.
pub fn peek_generation(kind: FileKind, bytes: &[u8]) -> Option<u64>;
/// vault.ywv의 §4.5 1–7(KDF 없음): generation 또는 그 단계의 오류(`Malformed`·`UnsupportedVersion`·`UnsupportedParams`).
pub fn check_vault_header(bytes: &[u8]) -> Result<u64, VaultError>;
```

yw-app이 yw-win 파일 함수로 구현한다(출처: 데모 원자적 쓰기, §12). (2026-11-25 [15](15-android.md) §17 A2-4a: 아래 절차는 yw-engine `file_storage::FileStorage`가 yw-platform `files::Files` 위에서 하고, Windows는 `Files`를 yw-win `WinFiles`(같은 파일 함수)로, Android는 yw-android로 구현한다 — 절차와 오류 값은 그대로다. 그 전에는 yw-app `store`가 직접 했다.) `commit` 절차(반드시):

1. 본 파일을 읽는다. `None`이면 본 파일이 없어야 한다(있으면 `AlreadyExists`). `Some(g)`이면 `peek_generation == Some(g)`여야 한다. 해석 불가면 `Corrupt`, 다르면 `GenerationConflict`. **이 경우 아무것도 쓰지 않는다.**
2. 본 파일이 있으면 그 바이트를 `<name>.prev.tmp`에 쓰고 → `FlushFileBuffers` → `MoveFileExW(<name>.prev.tmp, <name>.prev, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`.
3. 새 바이트를 `<name>.tmp`에 `CREATE_NEW`로 쓰고 → `FlushFileBuffers` → 닫기.
4. `MoveFileExW(<name>.tmp, <name>, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`.
5. 부모 디렉터리 flush(데모 `DurableParentDirectory`). 실패는 오류다(1 전에도 한 번 flush해 보고 실패하면 아무것도 쓰지 않는다; 4 뒤의 실패는 아래 "반영됐지만 실패로 보고된 커밋" 규칙을 따른다).
6. 본 파일을 다시 읽어 바이트가 같지 않으면 `Io`. 호출자는 메모리 상태(generation 등)를 커밋 성공 후에만 갱신한다.

- **반영됐지만 실패로 보고된 커밋:** 4 뒤의 실패(예: 6의 다시 읽기 오류)는 이미 본 파일이 바뀐 상태다. `Vault`는 `commit` 오류마다 본 파일을 다시 읽어 방금 쓴 바이트와 같으면 성공으로 본다(쓰기마다 새 난수 nonce라 같은 바이트는 이 커밋에서만 나온다). 그래서 메모리의 generation·vault 바이트가 디스크보다 뒤처져 다음 CAS가 영구히 실패하는 일이 없다(생성·가져오기·`PayloadRewrite`·`Rewrap`·복구·사이드카 모두).

- 2와 4 사이에 중단되면 `.prev`와 본 파일이 같은 세대다(허용). 4 전에 중단되면 본 파일은 이전 세대 그대로다.
- 시작 시 `*.tmp` 고아 파일은 지운다. 이동 전 임시 파일은 커밋된 적 없는 내용이므로 유일한 사본이 아니다.
- **`.prev` 되돌리기의 순서(2026-12-14 A7-16, 주인 위임 결정(2026-11-26), [15] §18 135, fable F1):** E-VLT-006 (a)(§6.3)의 되돌리기는 `.prev` 바이트를 먼저 `<name>.restore.tmp`에 `CREATE_NEW`로 쓰고 → flush → 폴더 flush한 **뒤에** 본 파일을 `<name>.corrupt-<t>`로 옮기고(→ 폴더 flush) `<name>.restore.tmp`를 본 파일 자리로 교체한다(→ 폴더 flush). 한 단계가 실패하면 본 파일이 아직 제자리에 있을 때만(옮기지 못했을 때만) 그 사본을 곧바로 지우고, 본 파일이 이미 옮겨졌으면(이름 바꾸기는 됐고 그 뒤의 폴더 flush가 실패) 사본을 남긴다 — 그 사본이 본 파일을 대신하고 다음 열기가 자리로 옮긴다(2026-12-14 A7-16 검토: 전에는 이 경우에도 지워 본 파일 없이 `.prev`만 남았다). 되돌리기를 시작할 때 본 파일이 이미 없으면(옮기기가 반쯤 실패한 뒤 다시 누름) `<name>.restore.tmp`를 쓰지 않고 보통 커밋처럼 `<name>.tmp`(다음 열기가 고아로 지움) → flush → 본 파일 자리로 교체 → 폴더 flush 한 뒤에 기다리던 `<name>.restore.tmp`를 지운다; 그래서 `<name>.restore.tmp`는 본 파일이 있을 때만 쓰이고, 본 파일 없이 남은 것은 늘 온전하다(같은 검토: 전에는 반쯤 쓴 사본이 다음 열기에 본 파일이 될 수 있었다). 본 파일 없이 기다리는 `<name>.restore.tmp`는 `VaultStorage::copies`에 들어가 그 사이의 비밀번호 변경이 새 DEK로 다시 봉인한다(§4.4 3; 같은 검토: 전에는 이전 DEK로 남아 다음 열기가 열리지 않는 본 파일을 놓아 E-VLT-006이 다시 났다). 저장소를 열 때(`*.tmp` 고아 정리와 함께) `<name>.restore.tmp`가 있으면: 본 파일이 있으면 끝나지 않은 사본이라 지우고, 없으면 본 파일이 옮겨진 뒤의 온전한 사본이라 본 파일 자리로 옮긴다. 그 열기 안에서는 본 파일 없음 + `<name>.restore.tmp`인 동안 새 본 파일을 만드는 커밋(`expected = None`)을 `AlreadyExists`로 거부하고, `격리하고 새로 시작`의 격리는 남은 `<name>.restore.tmp`를 먼저 지운다. 전에는 본 파일을 먼저 옮기고 사본을 `<name>.tmp`에 썼다 — 그 사이의 중단이나 실패는 본 파일 없이 `.prev`만 남겼고(`.tmp`는 다음 열기가 고아로 지움), 다음 잠금 해제는 그것을 "파일 없음"(기본값)으로 읽어 새 파일의 두 번째 커밋(단계 2)이 그 좋은 `.prev`를 덮었다(진행 중인 거래의 저널을 잃을 수 있었다).
- 임시 파일은 같은 디렉터리(같은 볼륨)에 만든다. 파일 ACL은 `%LOCALAPPDATA%` 상속(현재 사용자)을 그대로 쓴다.
- **재분석 지점(심볼릭 링크·정션) 거부(2026-11-01 검토 L8):** 폴더, 본 파일, `<name>.prev`가 재분석 지점이면 `load`·`load_prev`는 링크를 따라가지 않고 오류 `Io(0x1126)`(yw-app이 재분석 지점 거부에 쓰는 고정 코드)를 돌려주고, `commit`은 1에서 아무것도 쓰지 않고 실패한다. 읽기는 `FILE_FLAG_OPEN_REPARSE_POINT`로 연 핸들의 속성을 확인한 뒤 읽는다(확인과 읽기 사이 틈 없음). 데이터 폴더의 ACL 검사([04] §1.4-3)는 재분석 지점의 대상을 보지 않으므로 이 거부가 폴더 DACL 보장을 그 파일들에 잇는다.

### 6.3 시작 시 분류 (`Vault::load`)

(2026-12-15: 금고 본파일이 크기 상한을 넘으면 손상으로 분류한다. .prev를 인증한 뒤 본파일을 격리하고 복구한다. 전에는 TooLarge로 복구까지 막혔다. 다른 입출력 오류는 그대로 실패한다.)

| 디스크 상태 | `VaultStatus` | 허용 동작 |
|---|---|---|
| `vault.ywv` 구조 정상 | `Locked` | 잠금 해제 |
| `vault.ywv` 구조 손상(§4.5 1–7 실패: `Malformed`·`UnsupportedVersion`·`UnsupportedParams`) | `Corrupt { prev_available }` | `.prev`로 복구, 또는 앱 종료 |
| `vault.ywv` 없음, `.prev` 있음 | `MainMissing` | `.prev`로 복구 |
| 둘 다 없음(`.tmp`만 있거나 아무것도 없음) | `NoVault` | 생성·가져오기 |

- **손상 파일은 절대 덮어쓰지 않는다.** 생성·가져오기는 `NoVault`에서만 가능하다. 다른 지갑으로 바꾸려면 사용자가 폴더의 파일을 직접 옮긴다(앱은 폴더 경로만 보여준다, [04](04-app-ui.md) §2.2·§2.14).
- `recover_from_prev(password)`: `.prev`를 잠금 해제한다. 성공하면 본 파일이 있을 경우 `quarantine` → `.prev` 내용을 `PayloadRewrite`(generation = prev.generation + 1)로 `commit(Vault, None, …)` → `Unlocked`/`BackupPending`. 본 파일에 있던 더 새로운 변경(예: 추가한 raw key)은 잃는다고 UI가 알린다. 격리한 파일 이름(`vault.ywv.corrupt-<now_unix>`, `quarantined_at()`)을 UI가 그대로 보여 주어 사용자가 직접 되돌릴 수 있게 한다([04] §2.15, `docs/recovery-guide.ko.md`).
- payload 인증 실패(`PayloadCorrupt`)는 잠금 해제 시점에 드러난다. 이때도 본 파일은 그대로 두고 `.prev` 복구를 제안한다. 헤더는 정상이라 다시 `load`하면 `Locked`가 되므로, yw-app은 이 상태를 기억해 S09(복구 화면)를 유지한다([04] §2.5).
- **`Locked`에서의 복구(사용자의 명시적 요청):** 키 구간(`header[0..130]`)이 손상되면 `unlock`은 비밀번호 오류와 구분할 수 없는 `UnlockFailed`만 낸다(§7.4). 그래서 `recover_from_prev`는 `Locked`에서도 받는다. 이때는 먼저 본 파일을 같은 비밀번호로 연다: 열리면 **아무것도 복구하지 않고** `unlock`과 똑같이 세션을 연다. 본 파일이 열리지 않을 때(`UnlockFailed`·`PayloadCorrupt`·구조 오류·없음)만 `.prev`를 같은 비밀번호로 열어 위 절차로 복구한다. 틀린 비밀번호는 두 파일 모두 실패해 `UnlockFailed`이고 어떤 파일도 바뀌지 않는다(Argon2 최대 2회). (2026-11-27 A3-4, D9, [15] §5.3 (나)) 이 경우 두 유도 사이에서 네 번째 인자 `between`(`BetweenRuns`, §4.4 0단계와 같은 이음새)을 한 번 부른다: 본 파일이 열리지 않은 뒤, `.prev`를 읽고 유도하고 격리·복구하기 전이다(본 파일이 유도 전에 실패한 경우 — 없음·구조 오류 — 에도 부른다: 검사가 하나 더일 뿐 덜하지 않다). 오류면 슬롯을 지우고 그 오류로 끝나며 파일과 `Locked`는 그대로다. 본 파일이 열리면(유도 하나) 부르지 않고, `Corrupt`·`MainMissing`에서(`.prev` 유도 하나)도 부르지 않는다. Windows는 늘 `Ok`인 이음새를 넘긴다(전에는 인자가 셋이었다).
- meta·journal: 열리지 않으면(구조 손상, `SidecarCorrupt`·`SidecarVaultMismatch`) 해당 파일 쓰기를 멈추고 사용자에게 (a) `.prev` 사용, (b) 격리 후 새로 시작, (c) 닫기(아무것도 바꾸지 않음) 중 하나를 고르게 한다(E-VLT-006, [04] §2.5). (a)는 `.prev`가 있을 때만 보이고, `Vault::open_sidecar_prev`로 이 지갑의 키로 열어 이 빌드가 읽을 수 있을 때만 본 파일을 `<name>.corrupt-<now_unix>`로 옮긴 뒤 되돌린다(아니면 아무것도 옮기지 않는다; 2026-12-14부터 사본을 먼저 쓰는 §6.2의 순서로). (b)는 본 파일과 `<name>.prev`(→ `<name>.prev.corrupt-<now_unix>`)를 함께 옮긴다: `.prev`를 두면 새 파일의 두 번째 커밋(§6.2 단계 2)이 마지막으로 읽히던 사본을 덮는다. 옮긴 이름은 UI가 보여 준다. 옮긴 사본은 그 뒤의 비밀번호 변경이 새 DEK로 다시 봉인하므로(§4.4 3) 변경 뒤에도 손으로 되돌릴 수 있다. journal 새로 시작은 T-JOURNAL-RESET(확정 전 거래가 기록 없이 확정될 수 있음, 두 번 지불 위험) 경고 후에만 한다. 이 지갑의 키로 열리지만 이 빌드가 읽지 못하는 파일(`SidecarUnsupported`, 대개 새 버전이 쓴 것)은 손상이 아니다: 앱 업데이트를 안내하고 (a)·(b)는 `고급` 아래에만 둔다. 읽지 못한 meta가 있는 동안 키 작업자는 `SaveMeta`를 거부한다(`Vault`는 열리지 않은 파일만 거부하므로). 파일이 없는 것은 손상이 아니다(§5.3 기본값, journal은 entry 0개).

## 7. 잠금 상태 기계

### 7.1 상태

| 상태 | 메모리의 비밀 | 가능한 것 |
|---|---|---|
| `NoVault` | 없음 | 생성, 가져오기, 개인키로 시작(§8.5) |
| `Locked` | 없음 | 잠금 해제 |
| `PassphraseRequired` | DEK | passphrase 입력, 잠금 |
| `PassphraseMismatch` | DEK, 입력한 passphrase | 다시 입력, 확인 후 계속, 잠금 |
| `BackupPending` | DEK | 받기 주소 표시, 니모닉 표시(비밀번호 재입력), 백업 확인, 비밀번호 변경(`change_password`, §4.4). **서명·개인키 표시·raw key 가져오기 불가** |
| `Unlocked { alt_passphrase }` | DEK, (`passphrase_used`이면) passphrase | 모든 기능 |
| `Corrupt`, `MainMissing` | 없음 | `.prev` 복구 |

### 7.2 전이

| 현재 | 호출 | 조건 | 다음 |
|---|---|---|---|
| `NoVault` | `create_wallet` | 비밀번호 규칙 통과, 커밋 성공 | `BackupPending` |
| `NoVault` | `import_mnemonic` | 커밋 성공 | `Unlocked { alt: false }` |
| `NoVault` | `create_with_key` | 커밋 성공 | `Unlocked { alt: false }` (키 전용 vault) |
| `Locked` | `unlock` | 성공 | `Bip39` 없음(키 전용) → `Unlocked { alt: false }`; `passphrase_used = 1` → `PassphraseRequired`; 아니면 주 니모닉 `backup = 0`이고 그것이 vault의 유일한 record(만든 지갑) → `BackupPending`, 그 밖 → `Unlocked { alt: false }`(2026-11-10: 키 전용·YubiKey vault가 나중에 만든 첫 니모닉은 그 키만 백업 확인을 기다린다, §8.6) |
| `Locked` | `unlock` | 실패 | `Locked` (`UnlockFailed` 등) |
| `Locked` | `unlock` | `PayloadCorrupt`(§6.3) | `Corrupt { prev_available }` (본 파일은 그대로, `.prev` 복구 제안) |
| `Locked` | `unlock_with_dek`(2026-12-04 A5-3, §4.5 DEK 경로·§5.6) | 성공 | `unlock`과 같은 규칙(같은 이어 하기 포함), 다만 비밀번호로 연 세션이 아님(`refresh_bio` 불가) |
| `Locked` | `unlock_with_dek` | 실패(구간 불일치·payload가 열리지 않음은 `UnlockFailed`; 2026-12-04 A5-3 검토: `open_bio` 뒤 `lock`이 있었으면 `InvalidState`) | `Locked` (`Corrupt`로 가지 않음; `Corrupt`·`MainMissing`·`.prev` 복구는 비밀번호로만) |
| `PassphraseRequired` | `enter_passphrase` | 확인값 일치 | `Unlocked { alt: false }` |
| `PassphraseRequired` | `enter_passphrase` | 확인값 불일치 | `PassphraseMismatch` |
| `PassphraseMismatch` | `retry_passphrase` | — | `PassphraseRequired`(입력값 소거) |
| `PassphraseMismatch` | `accept_mismatched_passphrase` | — | `Unlocked { alt: true }` |
| `BackupPending` | `confirm_backup` | 일치, 커밋 성공 | `Unlocked { alt: false }` |
| `PassphraseRequired`, `PassphraseMismatch`, `BackupPending`, `Unlocked` | `lock` | — | `Locked` |
| `Corrupt`, `MainMissing` | `recover_from_prev` | 성공 | `unlock`과 같은 규칙(`BackupPending`·`Unlocked`·`PassphraseRequired`) |
| `Locked` | `recover_from_prev` | 본 파일이 열림 | 복구 없이 `unlock`과 같은 규칙 |
| `Locked` | `recover_from_prev` | 본 파일이 안 열리고 `.prev`가 열림 | 복구 후 `unlock`과 같은 규칙 |

- 커밋 실패 시 상태는 바뀌지 않는다(생성·가져오기 실패는 `NoVault` 유지, 메모리 비밀 소거).
- `lock`: 슬롯 전체를 `zeroize`하고 슬롯을 해제(yw-win이 VirtualUnlock·VirtualFree)하며, 백업 challenge와 보관 중인 vault 바이트를 버린다. 진행 중 승인·비밀 창 취소는 [04](04-app-ui.md) §5.3·[05](05-browser.md) §4.4.
- `Vault`의 `Drop`은 `lock`을 부른다(작업자 종료, `Load`로 교체될 때 등). 슬롯 소거 계약: `Vault`는 슬롯을 놓기 전에 언제나 전체를 0으로 쓴다(`lock`, 슬롯을 받은 작업의 실패, 새 세션이 이전 슬롯을 대체할 때, `Vault` drop). `LockedSlot` 구현은 자체 drop에서 지우지 않아도 된다(yw-app `LockedBox`는 그래도 지운다).
- 잠금 계기(D12, yw-app이 `lock()` 호출): 유휴 10분(설정 1–60분), `WM_WTSSESSION_CHANGE`/`WTS_SESSION_LOCK`, `WM_POWERBROADCAST`/`PBT_APMSUSPEND`(최대 절전 이미지에 DEK가 남지 않게 절전 전에 소거), 수동 잠금, 앱 종료. 코어에는 타이머가 없다.
- `Vault`는 `Send`이며 `Sync`가 아니다. yw-app은 코어 작업 스레드 하나에서만 호출하고, Argon2가 드는 호출(`create_wallet`, `import_mnemonic`, `unlock`, `reveal_*`, `change_password`, `remove_evm_raw_key`, `recover_from_prev`, 2026-12-04부터 `seal_bio`; `open_bio`·`unlock_with_dek`·`refresh_bio`는 KDF가 없다; 2026-12-04 A5-3 검토부터 그 목록은 `vault::ARGON2_FNS`이고 시험 `argon2_fns_are_every_pub_call_that_derives`가 `session.rs`에서 KEK 유도에 닿는 `pub` 호출과 같은지 확인하며, yw-engine의 메모리 몫 검사가 그 이름을 모두 제 표에 두기를 요구한다)을 UI 스레드에서 실행하지 않는다. `lock` 요청은 큐 맨 앞에 넣는다. (2026-11-23, [15] §18 26, 주인 결정(2026-11-23): (가) 저장 후 잠금) 작업자는 그 `lock` 전에, 그보다 앞서 큐에 든 meta 저장(`SaveMeta`)만 먼저 쓰고 나머지는 전처럼 취소한다([04] §5.3 2단계); 전에는 그 저장도 취소했다. (2026-11-23 F22 검토) 그런 저장이 여럿이면 마지막 하나(가장 새 문서 전체)만 쓰고 앞의 것은 취소한다; 그 쓰기는 중단된 DEK 회전(§4.4)의 나머지를 먼저 마칠 수 있다.

### 7.3 메모리 규칙 (D10)

```rust
/// 배치: [0..32) DEK, [32] 주 니모닉 passphrase 존재 0/1, [33..35) 길이 u16 BE(0..=256), [35..291) 바이트, [291..320) 0,
///       [320..2245) 다른 니모닉 7개 × 275(존재 1 + record id 16 + 길이 2 + 256), [2245..2304) 0 (2026-11-07 전에는 320바이트)
pub const SLOT_LEN: usize = 2_304;  // [0..32) DEK, [32..320) 주 니모닉 passphrase(존재 1 + 길이 2 + 256),
                                    // [320..2245) 다른 니모닉 7개 × 275(존재 1 + record id 16 + 길이 2 + 256), 나머지 0
/// yw-app이 yw-win의 VirtualLock 페이지로 구현한다(어댑터 newtype; yw-win은 yw-core에 의존하지 않음).
pub trait LockedSlot: Send {
    fn bytes(&self) -> &[u8; SLOT_LEN];
    fn bytes_mut(&mut self) -> &mut [u8; SLOT_LEN];
}
```

- 세션 동안 메모리에 두는 지갑 비밀은 이 슬롯뿐이다. D10에 따라 DEK와 passphrase를 이 슬롯에 둔다. RPC·LLM API 키는 지갑 비밀이 아니며 이 규칙 밖이다(D10, [04] §6.3).
- 슬롯 밖에 두는 것: 현재 vault 파일 바이트(암호문, 비밀 아님), 헤더 필드.
- 비밀이 필요한 모든 작업의 절차(반드시, 캐시 없음):
  1. 상태 확인(서명 계열은 `Unlocked`만, 아니면 `BackupNotConfirmed` 또는 `InvalidState`).
  2. 슬롯의 DEK로 보관 중인 vault 바이트의 payload를 `Zeroizing` 버퍼에 복호화하고 디코드한다.
  3. 필요한 키만 파생한다: `Mnemonic` → `to_seed(passphrase)` → `secp_context` → `XPriv::from_seed` → `derive_path` → `SecretKey`(또는 raw record의 key). Ed25519는 `to_seed` 뒤 §3.5 `SolKeySource` 표대로 32바이트 seed.
  4. 사용한다(서명·주소 계산).
  5. `SecretKey::non_secure_erase`, 시드·평문·중간값 `Zeroizing` drop.
- 디코드한 `Payload.raw_keys`는 처음부터 용량 15(`MAX_RAW_KEYS`)로 잡는다. `push`가 재할당하면 이전 버퍼(키 사본 포함)가 지워지지 않고 해제되기 때문이다. `retain`은 레코드를 앞으로 옮기며 `len` 뒤에 사본을 남기므로 `Payload`의 `Drop`은 살아 있는 레코드가 아니라 **용량 전체**를 지운다.
- 비용 기준: PBKDF2 2048회 + 파생은 release에서 수 ms다. 주소 여러 개는 시드를 한 번만 계산한다(`evm_addresses`).
- 페이징·최대 절전: 슬롯은 VirtualLock으로 pagefile에서 제외되고 절전 전 소거된다. 짧게 존재하는 평문·키 버퍼는 일반 힙이며 BitLocker로 완화한다. VirtualLock·슬롯 할당이 실패하면 잠금 해제하지 않는다(E-VLT-007, [04](04-app-ui.md) §2.5).

### 7.4 잠금 해제 실패

- `UnlockFailed`의 화면 문구는 하나다: **"비밀번호가 올바르지 않거나 vault 파일이 손상되었습니다."** / **"The password is wrong or the vault file is damaged."** 비밀번호 오류와 키 구간 변조를 구분하지 않는다.
- 실패 후 1초 동안 yw-app이 입력과 확인 버튼을 비활성화한다([04](04-app-ui.md) §2.5; 코어는 시간을 다루지 않는다). `reveal_*`·`change_password`·`remove_evm_raw_key`의 비밀번호 확인 실패에도 같다.
- **실패 횟수 제한·잠금 카운터는 두지 않는다.** 방어 대상인 디스크 도난 공격자는 파일을 복사해 오프라인으로 시도하므로 앱 안의 카운터를 거치지 않고, 그 비용은 Argon2(256 MiB, t=3)가 정한다. 같은 사용자 악성코드는 §2.2 비목표다. 디스크에 둔 카운터는 파일 접근자가 되돌릴 수 있고, 정상 사용자만 잠가 버린다.
- Argon2 1회 시간은 release 빌드에서 대상 PC로 측정해 [09](09-testing.md) 기록에 남긴다(구현 시 확인; argon2 0.5.3는 `parallel` 기능 없이 lane을 순차 계산한다).

### 7.5 passphrase 확인

- `enter_passphrase(pp)`: `pp`가 비면 `KeyError::PassphraseEmpty`(`passphrase_used` vault에서 빈 passphrase는 받지 않음). `addr0 = EVM 계정 0 주소(pp)`, `SHA-256(addr0)[0..4]`를 저장값과 상수 시간 비교한다.
- 불일치 → `PassphraseMismatch`. UI는 **"passphrase가 다를 수 있습니다"** 대화상자에 [다시 입력]과 [이 passphrase로 계속]을 보여준다. 계속은 "다른 passphrase는 다른(빈) 지갑을 엽니다" 확인 체크를 켠 뒤에만 활성화된다([04](04-app-ui.md) §2.5).
- `Unlocked { alt_passphrase: true }` 세션: 코어에서는 서명 포함 모든 기능이 동작한다. 그러나 이 passphrase는 오타일 수 있고, 이 지갑으로 받은 자산은 대소문자·공백까지 같은 passphrase로만 다시 꺼낼 수 있다. 그래서 yw-app은 모든 화면에 닫을 수 없는 경고 띠 T-ALT-PASS를 보이고, **받기(S12, 모든 체인)와 브라우저 연결·서명을 막는다**(`Wallet::passphrase_unverified()`, [04] §2.1·§2.5; dApp 연결·서명은 4100 `PassphraseUnverified`, 읽기는 계속, [05] §5). 앱 자신의 보내기는 허용한다(일부러 다른 passphrase 지갑을 쓰는 경우 자산을 옮길 수 있게). meta는 디스크에서 읽지도 쓰지도 않고 메모리 기본 meta(§5.3)로 동작한다. journal은 정상 저장한다(진행 중 거래 보호). 확인값은 바꾸지 않는다.

- **여러 니모닉(2026-11-07, §8.6):** 각 니모닉의 passphrase는 그 니모닉의 모든 파생(EVM, 2026-11-08부터 Solana·Bitcoin·Zcash)에 쓴다. passphrase를 쓰는 니모닉이 여럿이면 잠금 해제 때 payload 순서대로 하나씩 묻는다(`pending_passphrase()` = 묻는 record id와 위치/개수). 맞으면 다음 니모닉으로(`PassphraseRequired` 유지), 모두 끝나면 주 니모닉 백업 상태에 따라 `BackupPending`(만든 지갑, §7.2) 또는 `Unlocked`. 불일치·다시 입력·계속은 그 니모닉에만 적용되고, 어느 하나라도 계속을 고르면 세션은 `alt_passphrase: true`다. 각 passphrase는 슬롯의 그 record 칸에 둔다(`SLOT_LEN`).

## 8. 생성·가져오기·백업 확인

### 8.1 생성 (`create_wallet`)

1. `NoVault`가 아니면 `InvalidState`.
2. `Mnemonic::generate_with_rng`(32바이트, 첫 난수 추출).
3. DEK·`vault_id`·`record_id`·`kdf_salt`·`wrap_nonce`·`payload_nonce` 추출, Argon2 → KEK → `Create` 인코드 → 자체 검사 → `commit(Vault, None, …)`.
4. DEK를 슬롯에 넣고 `BackupPending`. 24단어 `Zeroizing<String>`을 반환한다(첫 표시용, 이후 표시는 §9).

- 생성 지갑은 BIP39 passphrase를 쓰지 않는다(`passphrase_used = 0`, `backup_state = 0`). passphrase는 가져오기에서만 쓴다(D29). 이유: passphrase 오타는 복구 불능 손실의 주원인이고, 생성 직후 백업 확인이 passphrase 없는 계정 0 주소를 기준으로 한다.
- yw-app은 커밋 후 기본 meta(gen 1)를 쓴다. meta 쓰기가 실패해도 vault는 유효하다(다음 잠금 해제 때 기본 meta로 다시 시작).

### 8.2 가져오기

- `import_mnemonic(password, phrase, passphrase: Option<Bip39Passphrase>, slot, now_unix)`: `NoVault`에서만. `Mnemonic::parse`(12/15/18/21/24단어). `passphrase`가 `Some`이면 비어 있지 않아야 하고(비면 `KeyError::PassphraseEmpty`), `passphrase_used = 1`로 두고 `passphrase_check`를 계산해 저장한다. `backup_state = 1`(Confirmed): 사용자가 이미 가진 니모닉이다. 결과 `Unlocked { alt: false }`.
- passphrase 두 번 입력·일치 확인은 UI가 한다([04](04-app-ui.md) §2.4). 커밋 전 첫 주소 확인(S06)은 vault 없이 `preview_evm_address`(§10.3)로 한다.
- `import_evm_private_key(hex, now_unix) -> RecordId`: `Unlocked`에서만, 비밀번호 재입력 없음.
  - 형식: 선택적 `"0x"`(소문자 x만) + 정확히 64자 `[0-9a-fA-F]`. 공백·`0X`·63/65자·비hex 거부. 값은 1 ≤ k < n. 위반은 `InvalidPrivateKey`.
  - 이미 있는 raw key와 같으면 `DuplicateKey`, raw key가 15개면 `RecordLimit`. 결과는 `PayloadRewrite`.
  - 입력 문자열 버퍼는 호출자(UI)가 `Zeroizing`으로 소유한다. 코어는 디코드한 32바이트를 `Zeroizing`에만 둔다.
- `remove_evm_raw_key(password, id)`: `Unlocked`에서만, 비밀번호 재입력(KEK 파생으로 확인) 필요, `PayloadRewrite`. `Bip39` record는 삭제할 수 없다. EVM이 아닌 record id는 `RecordNotFound`, 키 전용 vault의 마지막 키는 `LastKey`(§8.4).

### 8.4 가져온 개인키 (EVM·Solana·Bitcoin·Zcash, D9)

```rust
// yw_core::keyimport
pub enum ImportChain { Evm, Sol, Btc, Zec }
pub enum ImportSpec { Evm, Sol, Btc(btc::ScriptType), Zec(zec::ZecNetwork) }   // ScriptType: P2pkh 1, P2shP2wpkh 2, P2wpkh 3, P2tr 4 ([08] §3.5)
pub struct ImportKey { /* Zeroizing 비밀, Clone 없음, Debug "ImportKey(<체인>, [REDACTED])" */ }
impl ImportKey {
    pub fn parse(spec: ImportSpec, text: &str) -> Result<Self, KeyError>;
    pub fn chain(&self) -> ImportChain;
    pub fn preview(&self) -> Result<ImportPreview, KeyError>;   // 저장 없이 주소만
}
pub enum ImportPreview { Evm(Address), Sol(SolAddress), Btc(BtcKeyInfo), Zec(ZecKeyInfo) }
pub struct BtcKeyInfo { pub network: BtcNetwork, pub script: ScriptType, pub compressed: bool,
                        pub public_key: BtcPubKey /* 33 또는 65바이트 */, pub kind: ScriptKind, pub address: String }
impl BtcKeyInfo { pub const fn account_key(&self, id: [u8; 16]) -> Result<BtcAccountKey, AccountKeyError>; } // Single
pub const MAX_IMPORTED_PER_CHAIN: usize = 15;
pub const SOL_KEY_TEXT_MAX: usize = 640;
// yw_core::codec::wif
pub fn parse_wif(text: &str) -> Result<WifKey, KeyError>;   // compressed(), network(); secret은 crate 내부
```

모든 파서: 앞뒤 ASCII 공백·탭·CR·LF는 무시하고, ASCII만 받으며, 디코드한 비밀은 `Zeroizing`에만 두고, 오류에 입력을 담지 않는다. 입력 문자열 버퍼는 UI가 `Zeroizing`으로 소유한다.

| 체인 | 형식 | 거부 |
|---|---|---|
| EVM | §8.2와 같음(선택 `0x` + hex 64자, 1 ≤ k < n) | `InvalidPrivateKey` |
| Solana | base58 64바이트 keypair(`seed ‖ public`) 또는 `solana-keygen` JSON 배열(10진 0–255 정확히 64개), 텍스트 ≤ 640바이트 | 32바이트 → `SolKeyIsAddress`, 공개키 불일치 → `SolKeyMismatch`, 그 밖 → `SolKeyFormat` ([07] §3.4) |
| Bitcoin | WIF: base58check 51자(`version ‖ secret`, 압축 안 함) 또는 52자(`version ‖ secret ‖ 01`, 압축). `version` 0x80 = mainnet, 0xef = 테스트넷(이 지갑에서는 testnet4). secret 1 ≤ k < n. 주소 형식은 사용자가 고른다(`btc::ScriptType`) | 길이·문자·체크섬·version·접미사·범위 → `WifFormat`; 압축 안 한 키 + P2PKH 외 형식 → `WifUncompressedScript` |
| Zcash | 압축 WIF(`0x80` mainnet·`0xEF` testnet, Zcash 탭의 네트워크) 또는 16진수 64자리(`0x` 선택, 탭의 네트워크), 1 ≤ k < n([12] §2.3) | 형식 → `ZecKeyFormat`, 다른 네트워크의 WIF → `ZecKeyNetwork` |

- Bitcoin 주소(`keyimport::btc`): P2PKH `HASH160(pubkey)`(압축 33 또는 비압축 65바이트), P2SH-P2WPKH `HASH160(00 14 ‖ HASH160(pubkey33))`, P2WPKH `HASH160(pubkey33)`, P2TR BIP86 key-path 출력 키 `x(P + H_TapTweak(x(P))·G)`(스크립트 트리 없음). 주소 문자열은 [08] `encode_address`. 64자 hex 원시 비밀은 네트워크를 알 수 없으므로 받지 않는다(WIF만).
- `import_key(key, now_unix) -> RecordId`: `Unlocked`에서만(`BackupPending`은 `BackupNotConfirmed`), 비밀번호 재입력 없음, `PayloadRewrite`. 체인마다 15개(`RecordLimit`). 중복(`DuplicateKey`): EVM은 같은 키, Solana는 같은 공개키, Bitcoin은 (secret, compressed, network, script)가 모두 같을 때(같은 키를 다른 형식으로 다시 가져오는 것은 다른 주소의 다른 계정이다). 파생 계정과 같은 키를 가져오는 것은 막지 않는다. `import_evm_private_key(hex)`는 §8.2 형식 그대로 `import_key(Evm)`를 부른다.
- `remove_imported_key(password, id) -> ImportChain`: `Unlocked`, 비밀번호 재입력, `PayloadRewrite`. 어느 체인의 가져온 키든 지운다. `Bip39` record는 지울 수 없다. 지운 뒤 record가 0개가 되면(키 전용 vault의 마지막 키) `LastKey`이고 아무것도 쓰지 않는다. **vault가 가져온 키 계정의 진실 원천이다:** Bitcoin 키를 지운 뒤 meta `btc_accounts` 쓰기가 실패해도 yw-app 키 작업자는 그 계정을 세션에서 지우고(쓰기 오류는 알림), `has_btc_key`가 `false`인 단일 키 계정에는 받기 주소(`ReceiveAddress`·`NewReceiveAddress`)를 내주지 않으며 meta에 다시 쓰지 않는다([08] §3.5).
- `reveal_imported_key(password, id) -> (ImportChain, SecretString)`(§9): EVM 소문자 hex 64자(`0x` 없음), Solana base58 64바이트 keypair, Bitcoin WIF(가져온 그대로의 압축 여부·network).
- `imported_keys() -> ImportedKeys`(`BackupPending`·`Unlocked`): `has_mnemonic`, EVM `(RecordId, Address)`, Solana `(RecordId, 공개키)`, Bitcoin `(RecordId, BtcKeyInfo)`를 payload 순서로. meta 캐시 재계산(§5.3)에 쓴다.
- 서명: EVM은 `KeyRef::Evm(EvmKeySource::Raw(id))`, Solana는 `with_imported_ed25519_seed(public, f)`([07] §3.4), Bitcoin은 `btc::sign::sign_plan(&Vault, ..)`이 입력마다 `BtcKeySource::Imported { id, script_type, compressed }`(가져온 키 계정의 입력)를 crate 내부 `BtcImportedKeys::btc_imported_secret(id)`(→ `Vault::imported_btc_secret`, `pub(crate)`, `Unlocked`만)로 받는다: tag 4 record의 비밀키를 record의 압축·network·형식과 함께 `ImportedBtcSecret`(복제 없음, `Debug` 가림, drop 때 지움)으로 감싸 서명 클로저에만 빌려 주고, 계정의 network·형식·압축과 다르면 `KeyMismatch`, record가 없으면 `RecordNotFound`다([08] §3.5, §11.1). `KeyRef`에는 가져온 Bitcoin 키가 없다.
- 가져온 키는 니모닉 밖에 있다(D29): 복구 단어로 복구되지 않고 각 키의 백업은 원래 개인키다. UI는 가져오기 창 W07과 계정 목록에 이 사실을 보인다([04] §2.18).

### 8.5 개인키로 시작 (키 전용 vault)

- `create_with_key(password, key: ImportKey, slot, now_unix) -> RecordId`: `NoVault`에서만. `Create` 쓰기(§4.4)로 `Bip39` 없이 `key` 하나만 담은 vault를 만들고 `Unlocked { alt: false }`. 백업 확인 단계가 없다(백업은 원래 개인키). 실패 시 `NoVault` 유지, 슬롯 소거.
- 커밋 전 주소 확인은 vault 없이 `ImportKey::preview()`로 한다([04] §2.18 S19).
- 키 전용 vault에서 `seed`가 필요한 모든 호출은 `NoMnemonic`: `evm_address(Derived)`, `evm_addresses`(빈 목록은 빈 결과), `btc_account_xpub`, `btc_public_key`, `sol_public_keys`(파생 출처, 빈 목록은 빈 결과), `with_ed25519_seed`, `reveal_mnemonic`, `enter_passphrase`. `backup_challenge`·`confirm_backup`은 상태(`Unlocked`)가 맞지 않아 `InvalidState`.
- 다른 체인의 키는 `import_key`로 더한다. 니모닉은 나중에 `add_mnemonic`·`generate_mnemonic`(§8.6)으로 더할 수 있고, 처음 더한 니모닉이 주 니모닉이 된다(그 뒤 `has_mnemonic() = true`).
- `has_mnemonic()`(`BackupPending`·`Unlocked`)이 false면 yw-app은 파생 기능(계정 추가, 다른 경로 스캔, 복구 단어 보기, 파생 Bitcoin 계정)을 숨긴다([04] §2.18).

### 8.6 복구 단어 여러 개 (2026-11-07, D37)

`Unlocked`에서만(`BackupPending`이면 `BackupNotConfirmed`). 모두 `PayloadRewrite`(§4.4)이며 비밀번호를 다시 받는다(Argon2 1회). `add_mnemonic`·`generate_mnemonic`·`remove_mnemonic`은 확인값과 맞지 않는 passphrase로 연 세션(`Unlocked { alt: true }`, §7.5)에서 `InvalidState`다(2026-11-10): 그 세션의 니모닉 시드는 다른 passphrase의 것이라 중복 검사가 같은 단어를 못 알아보고, meta(이름·계정·연결 정리)는 저장되지 않는다. 앱은 세 버튼을 끄고 T-MN-ALT-PASS를 보인다([04] §2.24).

- `mnemonics() -> Vec<MnemonicInfo>`(`BackupPending`·`Unlocked`): record id·생성 시각·단어 수·passphrase 사용·백업 확인·주 니모닉 여부(첫 record), payload 순서.
- `add_mnemonic(password, phrase, passphrase: Option, now_unix) -> RecordId` ("복구 단어 추가 가져오기" / "Import another recovery phrase"): 엄격 파싱(§2.4), 8개면 `RecordLimit`. 새 시드(단어 + passphrase)를 vault의 각 니모닉 시드(슬롯의 passphrase로)와 **상수 시간**으로 비교해 같으면 `DuplicateKey`(같은 단어라도 passphrase가 다르면 다른 지갑이라 받는다). 백업은 확인된 것으로 친다. passphrase가 있으면 §4.6 확인값을 저장하고 이 세션의 슬롯 칸에 둔다(다음 잠금 해제부터 §7.5 순서로 묻는다). 키 전용·YubiKey vault의 첫 니모닉은 주 니모닉이 된다.
- `generate_mnemonic(password, now_unix) -> (RecordId, SecretString)` ("새 복구 단어 만들기 (추가)" / "Create another recovery phrase"): 24단어, passphrase 없음, 백업 확인 전. 단어는 W08 첫 표시에만 돌려준다.
- `backup_challenge_for(id)`·`confirm_backup_for(id, challenge, words)`: §8.3과 같은 4단어 확인을 그 니모닉에 한다(`Unlocked`, 또는 `BackupPending`이면 주 니모닉만). 기존 `backup_challenge`·`confirm_backup`은 주 니모닉의 것이다.
- **백업 확인 전 니모닉의 키로는 서명하지 않는다**: `with_secp_key`·`with_ed25519_seed`·`reveal_evm_private_key`·`reveal_evm_shared_wif`는 그 키의 니모닉(`Mnemonic(id, _)`은 `id`, `Derived`·BTC·ZEC·Solana 파생은 주 니모닉)이 백업 확인 전이면 `BackupNotConfirmed`. 주소 계산(받기)은 된다. 지갑 단위 `BackupPending`은 만든 지갑(주 니모닉이 유일한 record)에만 남는다: 키 전용·YubiKey vault에서 `generate_mnemonic`으로 생긴 첫(주) 니모닉은 잠금 해제 뒤에도 `Unlocked`이고 그 니모닉의 키만 이 규칙으로 막힌다(가져온 키·YubiKey는 계속 서명, 2026-11-10). 그 계정의 받기·서명 화면은 추가한 니모닉과 같은 띠와 `지금 백업 확인`을 보인다([04] §2.24).
- `reveal_mnemonic_of(password, id)`: 그 니모닉의 단어(§9 규칙, W08).
- `remove_mnemonic(password, id)`: 주 니모닉은 `PrimaryMnemonic`으로 거부(기존 계정 목록·다른 체인 파생이 그것에서 나온다; 없애려면 지갑 초기화). 슬롯의 그 passphrase 칸과 열린 확인 문항도 지운다. 자금 확인은 하지 않는다 — UI가 강한 경고와 "단어 보기"를 먼저 안내한다([04] §2.24).
- `evm_addresses_of(id, indices)`, `evm_address(EvmKeySource::Mnemonic(id, i))`: 그 니모닉의 EVM 계정. 없는 id는 `RecordNotFound`.
- **Solana·Bitcoin·Zcash 계정(2026-11-08).** 추가한 니모닉도 세 체인의 표준 경로 계정을 만든다. 키 출처는 니모닉 id를 가진다(없으면 주 니모닉 — 이전과 같은 값·바이트): `SolKeySource::Mnemonic(id, i)`(태그 8, `m/44'/501'/i'/0'`, [07] §3.5), `BtcAccountKey::Hd`·`BtcAccountId::Hd`·`BtcKeySource::Derived`·`KeyRef::Btc`의 `mnemonic: Option<RecordId>`([08] §3.5), `ZecKeySource::Mnemonic { mnemonic, account, index }`(코드 5)·`KeyRef::Zec { mnemonic }`([12] §2.4). 공개 정보: `sol_public_keys`(니모닉마다 시드 한 번), `btc_account_xpub_of(Option<RecordId>, BtcCoin)`, `zec_public_key_of(Option<RecordId>, test, account, index)` — 없는 id는 `RecordNotFound`. 서명(`with_ed25519_seed`·`with_secp_key`)은 위 백업 규칙대로 그 니모닉의 백업 확인 전이면 `BackupNotConfirmed`. 그 니모닉의 passphrase는 §7.5대로 잠금 해제 때 받은 것을 쓴다.
- 저널·승인: 그런 계정의 기록은 새 레코드 버전(SOL 2, BTC 3, ZEC 2: 헤더 뒤 record id 16바이트, §5.4)이고, 승인 transcript(SOL intent·메시지, BTC 보내기 payload·메시지, ZEC payload)는 그 출처에서만 record id를 더 묶는다. 주 니모닉·가져온 키·YubiKey 계정의 기록·digest 바이트는 바뀌지 않는다. 이전 빌드는 새 버전 기록을 본문 오류로 보아 그 체인의 보내기만 멈춘다([04] §6.6).
- `remove_mnemonic` 앞의 앱 규칙([04] §2.24): 그 니모닉 계정의 SOL·BTC·ZEC 기록이 아직 확정될 수 있거나 BTC 승인이 열려 있으면 지우지 않는다(가져온 키 삭제와 같음). 지운 뒤 그 니모닉 계정의 기록(모두 종결)은 저널에서 지운다.
- **백업 확인 전 니모닉 지우기(2026-11-08):** 단어가 PC 어디에도 남지 않게 되므로 그 계정으로 받은 자산을 잃을 수 있다. 앱은 T-MN-REMOVE-UNCONFIRMED("백업하지 않은 복구 단어입니다…" / "This recovery phrase has not been backed up…")를 보이고, 이번 지우기 안에서 `단어 보기`(W03 → W08, 2초 `다 적었습니다` 누르기 끝까지)와 입력란의 정확한 `백업 없이 지우기`(영어 화면은 `delete without backup`)가 있어야 W03(지우기 비밀번호)을 연다. 그 니모닉 계정의 받기 화면(EVM·Solana·Bitcoin·Zcash)은 확인 문항을 통과할 때까지 T-MN-RECEIVE-UNCONFIRMED(위험 띠)를 보인다([04] §2.24).
- **지운 뒤 dApp 연결(2026-11-08, [05] §4.9):** EVM 계정은 모든 연결에서 빠진다(`account_removed_from_sites`). Solana·Bitcoin은 앱이 먼저 그 니모닉의 계정을 meta에서 뺀 뒤(`mnemonic_accounts.remove_mnemonic`, `btc_accounts.remove_mnemonic`) Solana 공개키마다 `sol_account_removed_from_sites`, Bitcoin 계정마다 receive/0 주소로 `btc_addresses_removed_from_sites`를 부른다(가져온 키 삭제와 같은 순서 — 아직 계정인 키·주소는 연결을 지키므로). 같은 단어를 다시 더하면 계정은 돌아오지만 연결은 돌아오지 않는다. 세션이 정리하지 못한 연결(지우는 중 잠금, meta를 읽지 못한 세션)은 다음 meta 읽기(`LoadMeta`)가 지운다: 계정 정리 뒤 지갑에 없는 EVM 주소·Solana 키·Bitcoin 안정 주소를 가리키는 grant를 지우고 저장한다([05] §4.9, 2026-11-10).
- **YubiKey의 단어(2026-11-08, [10] §7.1):** "복구 단어 추가 가져오기"의 미리보기는 새 시드의 마스터 지문이 경로를 아는 등록 YubiKey record의 지문과 같으면 그 카드와 T-YK-SAME을 보이고 확인 체크 전에는 저장(W03)으로 넘어가지 않는다.

### 8.3 백업 확인 (아카이브 이식, 변경 포함)

```rust
pub struct ChallengeId([u8; 16]);
pub struct BackupChallenge { pub id: ChallengeId, pub positions: [u8; 4] } // 1-based, 오름차순, 서로 다름
```

- 백업 화면([04](04-app-ui.md) §2.3 W08)은 24단어와 함께 계정 0 EVM 주소(EIP-55)를 보여주고, 사용자는 둘 다 종이에 적는다. 주소는 나중에 복구가 같은 지갑인지 확인하는 데 쓴다(`docs/recovery-guide.ko.md`).
- `backup_challenge()`: `BackupPending`에서만. 단어 수 w(생성 지갑은 24) 중 4개 위치를 부분 Fisher–Yates로 고른다: `for o in 0..4 { j = o + random_below(w − o); swap(o, j) }`, 앞 4개를 1-based로 바꿔 정렬. `random_below(u)`는 `u32` 거부 표본추출(`acceptance = u32::MAX − (u32::MAX % u)`, 그 이상이면 다시 뽑음). 새 challenge는 이전 challenge를 무효로 한다. 2026-11-08: 불일치 뒤에는 그 니모닉의 다음 challenge가 새 id로 **같은 위치**를 묻는다(`retry`, 성공·잠금·다시 잠금 해제에서 지움) — 새로 뽑으면 종이의 틀린 단어를 비켜 가 통과할 수 있다. 결과는 4개 전체의 일치 여부뿐이다.
- `confirm_backup(id, words: [&str; 4])`:
  1. `BackupPending`이 아니면 `InvalidState`. `id`가 현재 challenge가 아니면 `ChallengeStale`.
  2. 형식: 각 단어 1–8바이트 `[a-z]`. 위반도 `BackupMismatch`로 처리한다.
  3. 4개 단어를 `word_at(position)`과 비교한다. 4개 비교를 모두 상수 시간으로 수행해 합친 뒤 한 번에 판정한다. 주소는 묻지 않는다(W08에 적어 두는 것은 복구 확인용이다).
  4. 불일치 → `BackupMismatch`, challenge 폐기, 위치는 `retry`로 기억(UI는 새 challenge를 요청 — 같은 위치, 새 id). 시도 횟수 제한 없음.
  5. 일치 → `backup_state = 1`로 `PayloadRewrite` → `Unlocked { alt: false }`.
- 아카이브 대비 변경: 계정 0·1 주소 영속 레코드 대신 매번 재파생, 주소 입력 없음(단어 4개만), 단어 최대 길이 16 → 8, 일회성 표시 능력 토큰·deadline 제거, passphrase 지갑은 이 흐름에 들어오지 않음(디코드 규칙으로 보장).

## 9. 비밀 표시 (reveal)

| 함수 | 허용 상태 | 반환 형식 |
|---|---|---|
| `reveal_mnemonic(password)` | `BackupPending`, `Unlocked` | `SecretString`(`Debug` 가림, §10.3), 단어를 공백 하나로 연결 |
| `reveal_evm_private_key(password, src)` | `Unlocked` | `SecretString`, 소문자 hex 64자, `0x` 없음 |
| `reveal_imported_key(password, id)` | `Unlocked` | `(ImportChain, SecretString)`: EVM hex 64자, Solana base58 64바이트 keypair, Bitcoin WIF, Zcash 압축 WIF(`0x80`/`0xEF`)(§8.4) |
| `reveal_evm_shared_wif(password, index, network)` | `Unlocked` | `SecretString`: EVM 계정 index의 키(m/44'/60'/0'/0/i)를 압축 WIF로(network 버전 바이트) — EVM 키 Bitcoin 계정의 `개인키 보기`([08] §3.5). 같은 비밀은 `reveal_evm_private_key`의 hex이기도 하다 |

- 잠금 해제 상태여도 매번 비밀번호를 다시 받는다: 현재 vault 바이트의 `kdf_salt`로 Argon2 → KEK → `wrapped_dek` 복호화. 실패는 `UnlockFailed`(§7.4 규칙). 성공하면 풀린 DEK와 슬롯의 DEK를 상수 시간 비교하고, 다르면 `UnlockFailed`.
- passphrase는 표시하지 않는다(저장하지 않음). 파생(니모닉) Solana·Bitcoin 개인키 표시는 없다. 가져온 Solana·Bitcoin 키는 `reveal_imported_key`로 가져온 형식 그대로 내보낸다(삭제 전 내보내기, [04] §2.18).
- 반환 버퍼는 UI가 비밀 창에 직접 그린 뒤 drop한다. 일반 `String`으로 복사하거나 로그·클립보드(복사 토글 제외, D11)로 보내지 않는다([04](04-app-ui.md) §4).

## 10. 오류와 공개 API

### 10.1 비밀번호

```rust
// yw_core::password (Bip39Passphrase는 §2.2)
pub const PASSWORD_MIN: usize = 12;
pub const PASSWORD_MAX: usize = 128;
pub struct VaultPassword(Zeroizing<Vec<u8>>);
impl VaultPassword {
    /// 바이트 각각 0x20..=0x7E, 길이 12..=128 (D8). 대소문자·공백 그대로, 정규화 없음.
    pub fn new(input: &[u8]) -> Result<Self, KeyError>;
}
```

강도 검사(사전·zxcvbn)는 하지 않는다. 두 번 입력 일치는 UI가 확인한다.

### 10.2 오류

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    RandomnessUnavailable,
    PasswordTooShort, PasswordTooLong, PasswordInvalidChar,
    PassphraseTooLong, PassphraseInvalidChar, PassphraseEmpty,
    MnemonicFormat, MnemonicWordCount, MnemonicUnknownWord { position: u8 }, MnemonicChecksum,
    InvalidEntropyLength,
    InvalidPath, InvalidAccountIndex, DerivationFailed,
    InvalidPrivateKey,
    InvalidExtendedKey,          // decode_xkey 거부(§3.4, 테스트용 API에서만)
    SolKeyFormat, SolKeyIsAddress, SolKeyMismatch,   // §8.4 Solana
    WifFormat, WifUncompressedScript,                // §8.4 Bitcoin
    ZecKeyFormat, ZecKeyNetwork,                     // §8.4 Zcash([12] §2.3)
    Internal,                    // 라이브러리가 예상 밖 오류 반환, 단어 목록 분할 실패
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultError {
    Key(KeyError),
    Storage(StorageError),
    InvalidState,
    Malformed, UnsupportedVersion, UnsupportedParams,
    UnlockFailed,                // 비밀번호 오류 또는 키 구간 변조
    PayloadCorrupt,              // payload AEAD 인증 실패(손상, `.prev` 복구 제안)
    UnsupportedPayload,          // 인증된 payload를 이 빌드가 디코드하지 못함(새 버전의 tag 등, `.prev` 제안 없음)
    SidecarCorrupt(FileKind), SidecarVaultMismatch(FileKind),
    SidecarUnsupported(FileKind), // 이 vault의 키로 열렸지만 이 빌드가 평문을 읽지 못함(새 버전의 형식, §6.3; yw-app이 분류)
    OutOfMemory,
    BackupNotConfirmed, BackupMismatch, ChallengeStale,
    RecordLimit, DuplicateKey, RecordNotFound,
    NoMnemonic,                  // 키 전용 vault(§8.5)에서 파생·복구 단어·passphrase
    LastKey,                     // 키 전용 vault의 마지막 키 삭제(§8.4)
    PrimaryMnemonic,             // 주 니모닉 삭제 거부(§8.6)
}

// yw_core::journal (M4, §5.4)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalError {
    Full,                        // 추가 전 검사 실패(정리 후에도 개수·용량 초과). 서명·전송 없음
}
```

- journal 프레이밍 오류는 `VaultError::SidecarCorrupt(Journal)`, 본문 오류는 체인 디코더 오류로 처리하므로(§5.4) `JournalError`에 없다.

`Display`는 `thiserror` 없이 직접 구현하고 고정 한국어 문장만 쓴다. 2026-11-14부터 같은 문장의 영어가 `KeyError`·`StorageError`·`VaultError::text_in(lang)`(카탈로그 `yw_core::error::text`, [14])에 있고 화면은 앱 언어로 그것을 쓴다(`Display`는 한국어 그대로). 문장 표는 [04](04-app-ui.md) §7이 가지며(한국어·English 열), 이 문서가 고정하는 문장은 `UnlockFailed`(§7.4)와 `JournalError::Full` **"거래 저널 공간이 부족합니다"** / **"The transaction journal is full"**(§5.4) 둘이다. [04] §7 표에도 같은 문장으로 두고, 앱의 E-TX-005는 그 뒤에 다음 행동 한 문장("진행 중인 거래가 확정되거나 폐기되면 공간이 생깁니다.", 2026-11-10)을 붙인다 — 코어의 고정 문장(승인 창 경고 E06 등)은 그대로다.

### 10.3 `Vault`

```rust
pub enum VaultStatus {
    NoVault, Locked, PassphraseRequired, PassphraseMismatch, BackupPending,
    Unlocked { alt_passphrase: bool }, Corrupt { prev_available: bool }, MainMissing,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct RecordId([u8; 16]);
pub enum EvmKeySource { Derived(AccountIndex), Mnemonic(RecordId, AccountIndex) /* §8.6 */, Raw(RecordId), Hardware(AccountIndex) /* YubiKey, [10] */ }
pub enum KeyRef { Evm(EvmKeySource),
                  Btc { mnemonic: Option<RecordId>, coin: BtcCoin, chain: BtcChain, index: u32 },   // coin = 계정 노드([08] §3.1)
                  Zec { mnemonic: Option<RecordId>, test: bool, account: u32, index: u32 },          // [12] §2.4
                  ZecImported { network: ZecNetwork, pubkey: [u8; 33] } }                         // tag 6
pub struct ImportedKeys { pub has_mnemonic: bool, pub evm: Vec<(RecordId, Address)>,
                          pub sol: Vec<(RecordId, [u8; 32])>, pub btc: Vec<(RecordId, BtcKeyInfo)>,
                          pub zec: Vec<(RecordId, ZecKeyInfo)> }

pub struct Vault { /* storage, status, vault_bytes, slot: Option<Box<dyn LockedSlot>>, challenge */ }

impl Vault {
    pub fn load(storage: Box<dyn VaultStorage>) -> Result<Self, VaultError>;     // §6.3; 고아 .tmp는 저장소 구현이 생성 시 정리
    pub fn status(&self) -> VaultStatus;
    pub fn vault_id(&self) -> Option<[u8; 16]>;

    // 아래에서 R<T> = Result<T, VaultError>, Slot = Box<dyn LockedSlot>, Pw = &VaultPassword
    pub fn create_wallet(&mut self, password: Pw, slot: Slot, now_unix: u64) -> R<SecretString>;
    pub fn import_mnemonic(&mut self, password: Pw, phrase: &str, passphrase: Option<Bip39Passphrase>,
                           slot: Slot, now_unix: u64) -> R<()>;
    pub fn unlock(&mut self, password: Pw, slot: Slot) -> R<VaultStatus>;
    pub fn enter_passphrase(&mut self, passphrase: Bip39Passphrase) -> R<VaultStatus>;
    pub fn retry_passphrase(&mut self) -> R<VaultStatus>;
    pub fn accept_mismatched_passphrase(&mut self) -> R<VaultStatus>;
    pub fn lock(&mut self);
    pub fn recover_from_prev(&mut self, password: Pw, slot: Slot, now_unix: u64,
                             between: BetweenRuns) -> R<VaultStatus>; // Corrupt·MainMissing·Locked(§6.3); between: Locked에서 두 유도 사이(2026-11-27 A3-4)

    // Android 지문 잠금 해제 (2026-12-04 A5-3, §4.5 DEK 경로·§5.6; vault::bio::{BioKey, BioDek, BootFacts, BioError, PasswordDue})
    pub fn open_bio(&self, key: &BioKey, sealed: &[u8], now: BootFacts) -> Result<BioDek, BioError>; // Locked만, KDF 없음
    pub fn unlock_with_dek(&mut self, dek: BioDek, slot: Slot) -> R<VaultStatus>;                      // Locked만, 같은 잠금 세대만(2026-12-04), 실패면 슬롯 소거
    pub fn seal_bio(&self, password: Pw, key: &BioKey, wrapped: &[u8; 60], at: BootFacts) -> R<Vec<u8>>; // BackupPending·Unlocked, Argon2 1회
    pub fn refresh_bio(&mut self, sealed: &[u8], at: BootFacts) -> Result<Vec<u8>, BioError>;        // 비밀번호로 연 세션만, 한 번(2026-12-04), at = 확인한 때
    // vault::bio::password_due_hint(sealed, now) -> Result<Option<PasswordDue>, BioError>: 인증 없는 미리 보기(2026-12-04)
    pub fn password_session(&self) -> bool;

    pub fn backup_challenge(&mut self) -> R<BackupChallenge>;
    pub fn confirm_backup(&mut self, id: ChallengeId, words: [&str; 4]) -> R<()>;

    pub fn import_evm_private_key(&mut self, hex: &str, now_unix: u64) -> R<RecordId>;
    pub fn remove_evm_raw_key(&mut self, password: Pw, id: RecordId) -> R<()>;
    pub fn create_with_key(&mut self, password: Pw, key: ImportKey, slot: Slot, now_unix: u64) -> R<RecordId>; // §8.5
    pub fn import_key(&mut self, key: ImportKey, now_unix: u64) -> R<RecordId>;                              // §8.4
    pub fn remove_imported_key(&mut self, password: Pw, id: RecordId) -> R<ImportChain>;                       // §8.4
    pub fn reveal_imported_key(&self, password: Pw, id: RecordId) -> R<(ImportChain, SecretString)>;           // §9
    pub fn change_password(&mut self, old: Pw, new: Pw, readable: SidecarCheck, between: BetweenRuns) -> R<PasswordChange>; // §4.4: DEK 회전, Complete | PrevNotRefreshed | Unconfirmed; SidecarCheck = &dyn Fn(FileKind, &[u8]) -> bool; BetweenRuns = &mut dyn FnMut() -> R<()>, 두 유도 사이(2026-11-27 A3-4)
    pub fn has_btc_key(&self, id: RecordId) -> R<bool>;                       // tag 4 record 존재(가져온 키 계정의 진실 원천)
    pub fn quarantined_at(&self) -> Option<u64>;                              // 마지막 `.prev` 복구가 본 파일을 옮긴 `now_unix`
    pub fn reveal_mnemonic(&self, password: Pw) -> R<SecretString>;
    pub fn reveal_evm_private_key(&self, password: Pw, src: EvmKeySource) -> R<SecretString>;
    pub fn reveal_evm_shared_wif(&self, password: Pw, index: AccountIndex, network: BtcNetwork) -> R<SecretString>; // [08] §3.5, 압축 WIF

    // 공개 정보 (BackupPending·Unlocked)
    pub fn evm_address(&self, src: EvmKeySource) -> R<crate::evm::Address>;
    pub fn evm_addresses(&self, indices: &[AccountIndex]) -> R<Vec<crate::evm::Address>>; // ≤ 100개
    pub fn raw_keys(&self) -> R<Vec<(RecordId, crate::evm::Address)>>;
    pub fn has_mnemonic(&self) -> R<bool>;                                                         // §8.5
    pub fn mnemonics(&self) -> R<Vec<MnemonicInfo>>;                                               // §8.6
    pub fn add_mnemonic(&mut self, password: Pw, phrase: &str, passphrase: Option<Bip39Passphrase>, now_unix: u64) -> R<RecordId>;
    pub fn generate_mnemonic(&mut self, password: Pw, now_unix: u64) -> R<(RecordId, SecretString)>;
    pub fn remove_mnemonic(&mut self, password: Pw, id: RecordId) -> R<()>;                        // 주 니모닉은 PrimaryMnemonic
    pub fn reveal_mnemonic_of(&self, password: Pw, id: RecordId) -> R<SecretString>;
    pub fn backup_challenge_for(&mut self, id: RecordId) -> R<BackupChallenge>;
    pub fn confirm_backup_for(&mut self, id: RecordId, challenge: ChallengeId, words: [&str; 4]) -> R<()>;
    pub fn evm_addresses_of(&self, id: RecordId, indices: &[AccountIndex]) -> R<Vec<crate::evm::Address>>;
    pub fn pending_passphrase(&self) -> Option<PendingPassphrase>;                                 // §7.5
    pub fn imported_keys(&self) -> R<ImportedKeys>;                                                // §8.4
    pub fn sol_public_keys(&self, srcs: &[SolKeySource]) -> R<Vec<[u8; 32]>>;                    // M7, ≤ 128개, 입력 순서
    pub fn btc_account_xpub(&self, coin: BtcCoin) -> R<AccountXpub>;                              // M8, m/{purpose}'/{0|1}'/{account}'(주 니모닉)
pub fn btc_account_xpub_of(&self, mnemonic: Option<RecordId>, coin: BtcCoin) -> R<AccountXpub>; // §8.6
pub fn zec_public_key(&self, test: bool, account: u32, index: u32) -> R<[u8; 33]>;            // [12] §2.2
pub fn zec_public_key_of(&self, mnemonic: Option<RecordId>, test: bool, account: u32, index: u32) -> R<[u8; 33]>; // §8.6
    pub fn btc_public_key(&self, coin: BtcCoin, chain: BtcChain, index: u32) -> R<[u8; 33]>;      // M8, 개인 파생 잎 공개키
    pub fn evm_public_key(&self, index: AccountIndex) -> R<[u8; 33]>;                            // m/44'/60'/0'/0/i 압축 공개키(EVM 키 BTC 계정, [08] §3.5)

    // 사이드카 (BackupPending·Unlocked)
    pub fn open_sidecar(&self, kind: FileKind) -> R<Option<(u64, SecretVec)>>;
    pub fn open_sidecar_prev(&self, kind: FileKind) -> R<Option<(u64, SecretVec)>>;  // `<name>.prev`, 기억한 generation은 바꾸지 않음(§6.3 (a)의 사전 확인)
    pub fn save_sidecar(&mut self, kind: FileKind, plaintext: &[u8]) -> R<u64>;       // 새 generation

    // 서명 모듈 전용 (03·07·08), Unlocked만
    pub(crate) fn with_secp_key<T>(&self, key: KeyRef,
        f: impl FnOnce(&Secp256k1<All>, &SecretKey) -> R<T>) -> R<T>;
    pub(crate) fn with_ed25519_seed<T>(&self, src: SolKeySource,
        f: impl FnOnce(&[u8; 32]) -> R<T>) -> R<T>;                                              // M7
    pub(crate) fn with_imported_ed25519_seed<T>(&self, public: &[u8; 32],
        f: impl FnOnce(&[u8; 32]) -> R<T>) -> R<T>;                                              // [07] §3.4
    pub(crate) fn imported_btc_secret(&self, id: &[u8; 16]) -> R<btc::sign::ImportedBtcSecret>; // [08] §11.1
}

// yw_core::bip32 — vault·슬롯 없이 가져오기 첫 주소 미리보기([04] §2.4 5단계 KeyJob::PreviewImport)
pub fn preview_evm_address(phrase: &str, passphrase: Option<&Bip39Passphrase>, index: AccountIndex)
    -> Result<crate::evm::Address, KeyError>;
```

- `preview_evm_address`: `Mnemonic::parse` → (`Some`인데 비어 있으면 `PassphraseEmpty`) → `to_seed` → `secp_context`(`OsRandom`) → `XPriv::from_seed` → `derive_path(evm_path(index))` → 주소. 중간값은 모두 `Zeroizing`·`non_secure_erase`로 지우고 아무것도 저장하지 않는다. 오류는 `import_mnemonic`의 `KeyError`와 같다.
- `open_sidecar`·`save_sidecar`의 generation CAS는 `Vault`가 기억한 마지막 generation으로 한다(`save_sidecar`가 `commit(kind, Some(last), …)`, 파일이 없으면 `None`). `FileKind::Vault`를 넘기면 `InvalidState`.
- 이 세션에서 아직 열지 않은 사이드카를 저장할 때는 먼저 `open_sidecar`로 **인증**한다(구조만 보고 generation을 가져다 덮어쓰지 않는다). 열기가 `SidecarCorrupt`·`SidecarVaultMismatch`로 실패한 파일은 다음 열기가 성공할 때까지(사용자가 `.prev`로 되돌리거나 격리한 뒤) 저장을 같은 오류로 거부한다. 남의 vault의 meta나 손상된 파일을 조용히 덮어써 복구 기회를 없애지 않기 위해서다(§6.3).
- 비밀을 돌려주는 API(`create_wallet`·`reveal_*`·`open_sidecar` 평문, `Mnemonic::phrase`·`to_seed`, `bip32::xkey::encode_xkey`)는 `Debug`가 `[REDACTED]`인 래퍼(`SecretString`·`SecretVec`·`SecretBytes`, [01] §5.3)를 돌려준다. 값은 `expose()`로만 읽는다.
- `with_secp_key`·`with_ed25519_seed`는 `pub(crate)`이며 키를 클로저 밖으로 내보내는 반환 타입을 만들지 않는다. `imported_btc_secret`의 `ImportedBtcSecret`도 crate 내부 타입이고 비밀키를 읽는 접근자가 없다: `btc::sign`만 그 키를 서명 클로저에 빌려 준다(키를 빌려 주는 `BtcKeys`도 `pub(crate)`, crate 밖 서명은 `sign_plan(&Vault, ..)`뿐). 서명 API 자체는 [03](03-evm.md)·[07](07-solana.md)·[08](08-bitcoin.md)이 정의한다.
- `with_ed25519_seed(src, f)`: §3.5 표대로 `src`의 32바이트 seed를 만들어 `f`에 빌려주고, 반환 직후 seed·64바이트 BIP39 시드·중간값을 소거한다(§7.3). 표준·비표준 다섯 출처 모두 이 함수 하나로만 서명 키를 얻는다([07] §3.1–§3.3).
- `sol_public_keys(srcs)`: BIP39 시드를 한 번만 계산하고 각 출처의 seed로 `SigningKey::from_bytes(&k).verifying_key()`를 구해 입력 순서대로 32바이트 공개키를 돌려준다(seed는 출처마다 즉시 소거). 니모닉별 BIP39 시드 목록은 서로 다른 니모닉 수만큼 처음에 용량을 잡아 두어 늘어나지 않는다(늘어나는 `Vec`은 시드를 옮기며 옛 버퍼를 소거하지 않고 해제한다), 목록이 해제될 때 시드마다 소거한다. 계정 추가·주소 캐시 재계산·복구 스캔([07] §3.3)에 쓴다. 빈 목록은 빈 결과, 129개 이상은 `InvalidState`(호출자 오류)이며 아무것도 파생하지 않는다.
- `btc_account_xpub(coin)`: `XPriv::from_seed` → `derive_path(btc_account_path(coin))` = `m/{purpose}'/{0|1}'/{account}'`(`BtcCoin::Mainnet`·`Test`는 BIP84 계정 0, D29) → 그 노드의 압축 공개키와 chain code를 `AccountXpub`(§3.1)로 돌려준다. 개인키는 반환하지 않고 중간 `XPriv`·`SecretKey`·시드는 소거한다. 주소 발급은 이 값과 `bip32::derive_public_child`로 vault 없이 한다([08] §3.1). `btc_public_key`는 같은 잎을 개인 파생으로 계산한 값으로, CKDpub 결과와의 대조([08] §14.1)에 쓴다.

## 11. 테스트 (판정은 [09](09-testing.md) §5.2 M1)

모든 테스트는 `cargo test`(debug)로 돈다. 프로덕션 파라미터 Argon2를 쓰는 테스트는 [01](01-repo-build.md) §3.1의 `[profile.dev.package."*"] opt-level = 3`(argon2·blake2 포함)으로 실용 속도를 낸다. 저장소는 메모리 mock(`MemStorage`, 커밋 횟수·바이트 기록), 슬롯은 `#[cfg(test)] HeapSlot`(drop 시 소거 여부를 공유 플래그로 기록).

### 11.1 엔트로피

| 테스트 | 확인 |
|---|---|
| `create_draws_entropy_first` | `ScriptedRandom`(0x00..=0x1f 다음 결정적 바이트열 — 상수열이면 DEK가 고착 검사에 걸린다)로 `create_wallet_with_rng` → 반환 니모닉 = `from_entropy(00..1f).phrase()` |
| `rng_failure_aborts_without_commit` | `FailingRandom` → `RandomnessUnavailable`, `MemStorage` 커밋 0회, 상태 `NoVault` |
| `stuck_rng_rejected` | 32바이트가 전부 0x00 / 전부 0x5a → `RandomnessUnavailable` |
| `zero_id_redrawn_then_fails` | 16바이트 0을 4회 → `RandomnessUnavailable`, 3회 후 비0 → 성공 |
| `secp_context_consumes_32_bytes` | `secp_context`가 정확히 32바이트를 소비 |

### 11.2 BIP39

- 단어 목록 SHA-256(§2.1)과 구조 검사.
- trezor/python-mnemonic `vectors.json`의 `english` 24개 전체(passphrase `"TREZOR"`): entropy→phrase, phrase→entropy, phrase→seed. 파일에서 그대로 복사한다(구현 시 확인). 대표값(독립 계산으로 확인):

| entropy | phrase | seed(`"TREZOR"`) 앞 16바이트 |
|---|---|---|
| `00`×16 | `abandon`×11 `about` | `c55257c360c07c72029aebc1b53c05ed` |
| `7f`×16 | `legal winner thank year wave sausage worth useful legal winner thank yellow` | `2e8905819b8723fe2c1d161860e5ee18` |
| `00`×32 | `abandon`×23 `art` | `bda85446c68413707090a52022edd26a` |

- 0 엔트로피 5종: 16 `…about`, 20 `…address`(15단어), 24 `…agent`, 28 `…admit`, 32 `…art`.
- 파싱 거부 표(§2.4): 선행 공백, 후행 공백, 이중 공백, 탭, 대문자 단어, 11·13·25단어, 목록 밖 단어(위치 확인), `abandon`×12(체크섬), 257바이트, 비ASCII.
- passphrase: 256바이트 허용, 257바이트·0x7F·0x1F·`"é"` 거부, `" TREZOR"`와 `"TREZOR"`의 시드가 다름.
- abandon 니모닉 빈 passphrase 시드 = `5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4`.

### 11.3 BIP32·경로

- M1에서 벡터 1–4의 모든 노드(경로 17개)를 xprv·xpub 전체 문자열(부모 fingerprint 포함)로 비교한다: `encode_xkey(derive_xkey(seed, path, Xprv|Xpub))` == 공식 문자열, 그리고 공식 문자열의 `decode_xkey` → `encode_xkey` 왕복이 원문과 같다. 벡터 문자열은 bitcoin/bips `bip-0032.mediawiki`에서 그대로 복사한다([09] §3.1 `bip32.json`).
- 독립 계산 확인값:

| 벡터·경로 | chain code | 개인키 |
|---|---|---|
| 1 `m` | `873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508` | `e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35` |
| 1 `m/0'` | `47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141` | `edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea` |
| 3 `m` (선행 0) | `01d28a3e53cffa419ec122c968b3259e16b65076495494d97cae10bbfec3c36f` | `00ddb80b067e0d4993197fe10f2657a844a384589847602d56f0c629c81aae32` |
| 4 `m/0'` (선행 0) | `cdc0f06456a14876c898790e0b3b1a41c531170aec69da44ff7b7265bfe7743b` | `00d948e9261e41362a688b916f297121ba6bfb2274a3575ac0e456551dfd7f7e` |
| 4 `m/0'/1'` | `a48ee6674c5264a237703fd383bccd9fad4d9378ac98ab05e6e7029b06360c0d` | `3a2086edd7d9df86c3487a5905a1712a9aa664bce8cc268141e07549eaa8661d` |

  벡터 1 `m` 공개키 `0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2`, `m/0'` 공개키 `035a784662a4a20a65bf6aab9ae98a6c068a81c52e4b032c0fb5400c706cfccc56`.
- 벡터 5: 모든 무효 확장 키가 `decode_xkey`에서 `InvalidExtendedKey`로 거부된다.
- `fingerprint`: 벡터 1 `m`의 압축 공개키 → `3442193e`(벡터 1 `m/0'` xprv의 부모 fingerprint와 같음).
- `derive_child_tweak_rejections`: 내부 함수 `ckd_from_il(parent, il)`에 `IL = n` → `DerivationFailed`, `IL = n − k_par` → `DerivationFailed`(합이 0). 건너뛰기 없음.
- 경로 파서 허용·거부 표(§3.2), `AccountIndex::new(1000)` 거부, `btc_path(…, 2^31)` 거부.
- `derive_public_child`(M8): BIP32 벡터 1·2에서 마지막 성분이 비강화인 노드 6개(벡터 1 `m/0'/1`, `m/0'/1/2'/2`, `m/0'/1/2'/2/1000000000`; 벡터 2 `m/0`, `m/0/2147483647'/1`, `m/0/2147483647'/1/2147483646'/2`)에서 부모 xpub의 (공개키, chain code)로 계산한 `AccountXpub` == 자식 xpub의 (공개키, chain code). `index = 2^31` → `InvalidPath`, 접두 04·곡선 밖 부모 공개키 → `DerivationFailed`.

### 11.4 주소 벡터 (`abandon`×11 `about`)

| 경로·조건 | 결과 |
|---|---|
| `m/44'/60'/0'/0/0`, passphrase 없음 | `0x9858EfFD232B4033E47d90003D41EC34EcaEda94`, 개인키 `1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727` |
| `m/44'/60'/0'/0/1`, passphrase 없음 | `0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0`, 개인키 `9a983cb3d832fbde5ab49d692b7a8bf5b5d232479c99333d0fc8e1d21f1b55b6` |
| `m/44'/60'/0'/0/0`, passphrase `"TREZOR"` | `0x9c32F71D4DB8Fb9e1A58B0a80dF79935e7256FA6`, `passphrase_check = dc929830` |
| `abandon`×23 `art`, `m/44'/60'/0'/0/0` | `0xF278cF59F82eDcf871d630F28EcC8056f25C1cdb` |
| raw key `00…01` | `0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf` |
| `m/84'/0'/0'/0/0` 압축 공개키 (BIP84) | `0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c` |
| `m/84'/0'/0'/0/1` | `03e775fd51f0dfb8cd865d9ff1cca2a158cf651fe997fdc9fee9c1d3b5e995ea77` |
| `m/84'/0'/0'/1/0` | `03025324888e429ab8e3dbaf1f7802648b9cd01e9b418485c5fa4c1b9b5700e1a6` |

- (M8) `btc_account_xpub(BtcCoin::Mainnet)`에서 `derive_public_child`로 `/0/0`, `/0/1`, `/1/0`을 공개 파생한 공개키가 위 BIP84 세 행과 같고, `btc_public_key`(개인 파생) 결과와도 같다.

계정 0·1과 raw key 값은 아카이브 데모 KAT(`demo/sepolia-wallet/src/wallet_secret.rs:964-998,1080-1096`)와 일치하고, TREZOR·art·BIP84 값은 이 문서 작성 시 독립 구현으로 계산했다. BTC 주소 문자열(`bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu`)은 M8에서 [08](08-bitcoin.md) §14.1이 확인한다.

### 11.5 SLIP-0010 (M7)

- SLIP-0010 Ed25519 벡터 1·2 전체(공식 문서에서 복사). 벡터 1 `m`: chain code `90046a93de5380a72b5e45010748567d5ea02bbf6522f979e05c0d8d8ca9fffb`, key `2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7`, 공개키 `00a4b2856bfec510abab89753fac1ac0e1112364e7d250545963f135f2a33188ed`. `m/0H`: chain code `8b59aa11380b624e81507a27fedda59fea6d0b779a778918a2fd3590e16e9c69`, key `68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3`.
- 비강화 성분이 있는 경로 문자열 거부.
- abandon 니모닉 `m/44'/501'/0'/0'`: 비밀 seed `37df573b3ac4ad5b522e064e25b63ea16bcbe79d449e81a0268d1047948bb445`, 공개키 `f036276246a75b9de3349ed42b15e232f6518fc20f5fcd4f1d64e81f9bd258f7`(= `HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk`, [07](07-solana.md) §17.1).
- `SolKeySource`(§3.5): [07] §17.1 표의 `Standard`·`Bip44Account`·`Bip44Root`·`RawSeed` 행 전체(abandon 12·24단어)를 `sol_public_keys` 한 번 호출로 재현하고, 출력 순서가 입력 순서와 같다. `with_ed25519_seed(Standard(0))`가 클로저에 넘기는 seed = 위 `37df…b445`, `with_ed25519_seed(RawSeed)` = §11.2 abandon 시드 앞 32바이트 `5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1`. `sol_public_keys` 128개 허용, 129개 → `InvalidState`. `SolletLegacy`는 구현할 때만 [07] §3.2 확인 벡터로 시험한다.

### 11.6 vault v3

- **골든(프로덕션 파라미터):** 내부 함수 `seal_create_with(material, KDF_V3)`에 아래 고정 값을 넣어 272바이트(176 + 96)를 만든다. 첫 구현 때 파일의 SHA-256을 한 번 계산해 테스트에 고정하고, 이후 형식이 바뀌면 실패한다. 이것은 우리 바이트 형식의 회귀 테스트이며 문서 해시 고정(spec §2.3 금지)이 아니다. 같은 테스트가 디코드·잠금 해제 왕복과 각 필드 오프셋(§4.2)을 확인한다.

```
password "correct horse battery staple"   entropy 00×32 (…art)      created_unix 1790000000
vault_id 000102…0f   DEK 202122…3f   kdf_salt 404142…4f   wrap_nonce 505152…67
payload_nonce 707172…87   record_id 909192…9f   generation 1, backup_state 0, passphrase_used 0
```

- 오답 비밀번호 → `UnlockFailed`.
- 헤더 필드 변조 표(각 필드 1비트 반전, `KDF_TEST`; 테스트 빌드 KDF 호출 카운터로 Argon2 실행 여부 확인):

| 변조 위치 | 기대 오류 | Argon2 실행 |
|---|---|---|
| `magic`, `header_len`, `flags`, `reserved`, `vault_id` → 0, `generation` → 0, `payload_ct_len`, 파일 길이 ±1 | `Malformed` | 아니오 |
| `version` | `UnsupportedVersion` | 아니오 |
| `kdf_id`, `m_kib`, `t`, `p` (예: m 262143·262145, t 2·4, p 3·5) | `UnsupportedParams` | 아니오 |
| `vault_id`(비0), `kdf_salt`, `wrap_nonce`, `wrapped_dek` | `UnlockFailed` | 예 |
| `generation`(≥1), `payload_nonce`, `payload_ct` 임의 바이트 | `PayloadCorrupt` | 예 |

- 모든 길이로 자른 파일, 끝에 1바이트 추가 → KDF 전 `Malformed`.
- `KDF_TEST`로 만든 파일을 공개 API로 열면 `UnsupportedParams`.
- payload 코덱 거부 표(§4.6 목록 전부) + `Bip39` + `EvmRawKey` 15개 왕복, 16번째 `EvmRawKey` 거부(tag 3·4는 §11.9).
- `PayloadRewrite`: KDF 호출 0회, `header[0..130]` 불변, `generation + 1`, `payload_nonce` 변경.
- `change_password`(2026-11-13 DEK 회전; 이전에는 "DEK 불변, 커밋 2회"를 요구했다): 틀린 이전 비밀번호 `UnlockFailed`·커밋 0회. 성공은 `Complete`, Argon2 2회, 커밋 8회(사이드카 둘 다 있을 때, vault `generation + 4`), 새 DEK ≠ 이전 DEK. `vault.ywv`·`.prev`는 새 비밀번호로 새 DEK가 풀리고 `PrevDek`이 없다. meta·journal·각 `.prev`는 새 DEK로 열리고 평문이 바이트 그대로(meta JSON이 아닌 바이트 포함). 폴더의 어떤 파일(이 시험에는 옮겨 둔 vault 사본이 없다)도 이전 비밀번호·이전 DEK로 열리지 않는다. 이전 사본은 이전 비밀번호로 열리지만 그 DEK는 지금 파일을 열지 못하고(`PayloadCorrupt`), 바꾼 뒤 더한 키·meta도 열지 못한다(`change_password_rotates_dek`).
- 회전 충돌 안전(`dek_rotation_survives_a_crash_after_every_commit`): 커밋 k(0–8)번째 뒤 중단(이후 커밋 실패 → 재시작)과, 그 커밋이 반영된 뒤 실패를 보고하는 경우 모두. 세 지갑으로: 사이드카 둘, BIP39 passphrase(잠금 해제가 `PassphraseRequired`에서 멈추고 그 전에 회전이 끝나 있다), journal 없는 meta만(커밋 6회). 매 지점에서 이전 비밀번호가 여는 vault 파일은 이전 DEK만 풀고 바꾸기 전 payload만 담으며, 이전 DEK가 여는 사이드카는 바꾸기 전 평문만 담는다. k = 0이면 이전 비밀번호로 그대로 열린다. k ≥ 1이면 이전 비밀번호 `UnlockFailed`, 새 비밀번호로 잠금 해제되고 그 잠금 해제가 회전을 마친다(위 조건 전부, raw key·meta·journal과 각 `.prev` 내용 보존). `Rewrap`만 반영된 상태의 사이드카 저장은 쓰기가 계속 실패하는 동안 거부되고 파일은 그대로이며, 쓰기가 되면 저장이 회전을 먼저 마친다(`sidecar_save_finishes_the_rotation_and_never_runs_ahead_of_vault_prev`). 회전 중 본 파일 손상: k = 1이면 `.prev`는 이전 비밀번호로만 복구되고 이전 DEK 사이드카가 그대로 맞으며, k ≥ 2이면 새 비밀번호로 복구되고 회전이 끝난다(`prev_recovery_inside_the_rotation_window`). 열리지 않는 사이드카(`SidecarCorrupt`·`SidecarVaultMismatch`)는 커밋 0회로 거부(`change_password_refuses_while_a_sidecar_does_not_open`). 열리지만 `readable`이 거부하는 사이드카는 `SidecarUnsupported`·커밋 0회·파일 그대로, 읽히는 `.prev` 유지(`change_password_refuses_a_sidecar_the_caller_cannot_read`; yw-app `password_change_refuses_a_newer_format_sidecar`는 실제 meta·journal 해석으로). `Rewrap` 쓰기 실패 + 다시 읽기 실패 → `Unconfirmed`·`Locked`·저장 거부, 반영됐으면 새 비밀번호만 열고 회전이 끝나며, 아니면 이전 비밀번호로 그대로(`rewrap_with_an_unknown_outcome_locks_the_session`). 옮겨 둔 사본(`*.corrupt-*`, 본 파일 없는 `.prev`)은 새 DEK로 같은 generation·평문이 되고 손상 사본은 그대로, 사본 쓰기 실패는 `PrevNotRefreshed`이며 다음 잠금 해제가 마치고, 되돌린 사본이 열린다(`set_aside_sidecar_copies_follow_the_rotation`; yw-app `set_aside_meta_still_restores_after_a_password_change`는 실제 파일 이름으로). V2 뒤 중단 + journal 본 파일 손상: 잠금 해제는 meta만 옮기고 `PrevDek`을 남기며, `open_sidecar_prev`가 이전 DEK `.prev`를 열고, `.prev` 되돌리기 뒤의 저장이 회전을 마친다(`a_sidecar_damaged_inside_the_rotation_window`). 끝나지 않은 회전 뒤의 두 번째 변경은 앞 회전을 먼저 마친다(`second_change_finishes_the_unfinished_rotation_first`). `PrevDek` 코덱 규칙(`prev_dek_block_codec`). `Rewrap` 뒤 두 번째 커밋 실패 → `Ok(PrevNotRefreshed)`, 이후 이전 비밀번호 `UnlockFailed`·새 비밀번호로 잠금 해제(yw-app `tests/vault_edge_cases.rs`).
- 새 버전 payload: 인증되는 payload에 모르는 tag 8 record(tag 5 `HwKey`·tag 6 `ZecKey`는 이미 아는 tag, tag 7은 `PrevDek` 블록) → `unlock`은 `UnsupportedPayload`, 상태 `Locked`(`Corrupt` 아님), `recover_from_prev`도 `UnsupportedPayload`이고 격리·복원 없음; payload 바이트 변조(AEAD 실패)는 여전히 `PayloadCorrupt` → `Corrupt { prev_available }` → 복구 시 `quarantined_at`.
- 자체 검사: 인코더가 손상된 바이트를 만들도록 주입하면 커밋 0회.
- `bio.ywb`(2026-12-04 A5-3, §5.6; `vault::bio::tests`, `vault::tests::bio_unlock`): §5.6 벡터와 고정 필드(마법 `YWB1`·판 0·2 포함 = `Damaged`), 파일의 모든 비트 반전(머리 `Damaged`, 구간 해시 `Stale`, 나머지 `Refused` — DEK는 결코 나오지 않음), 다른 bio 키·다른 구간, 기록의 나이(재부팅·72시간 경계·시계 역행), 다른 키로 봉인한 기록과 다른 파일에서 옮긴 기록의 거부. Vault 수준: 상태마다(복구 단어, BIP39 passphrase, 백업 전 새 지갑, 키 전용) DEK 경로가 비밀번호 경로와 같은 상태·DEK·디스크 payload·커밋 수에 닿고 KDF 호출 0회. `Locked` 밖·`NoVault`·`Corrupt`는 거부(슬롯 소거). 헤더 구조 변조는 같은 오류, 키 구간 변조는 `Stale`, payload 변조는 `UnlockFailed`이고 `Locked`. 구간이 맞는 파일의 틀린 DEK는 payload가 거부(쓰기 없음). 비밀번호 변경 뒤 옛 파일 `Stale`, 그 전에 꺼낸 DEK는 `UnlockFailed`. 지문 세션의 `refresh_bio`는 `InvalidState`. (2026-12-04 A5-3 검토) 비밀번호 확인 한 번에 새로 쓰기 한 번(둘째는 `InvalidState`, `only_a_password_check_refreshes_the_record_once`), 잠금 뒤의 `BioDek`은 `InvalidState`(`a_dek_from_before_a_lock_does_not_unlock`), DEK·payload가 같고 키 구간만 다시 감싼 `vault.ywv`는 구간 비교만으로 `UnlockFailed`(`a_rewrapped_section_with_the_same_dek_is_refused`; 비교를 빼면 실패함을 변이로 확인), 미리 보기는 열기와 같은 답이고 고친 기록은 미리 보기만 믿는다(`the_hint_reads_the_record_before_the_fingerprint`). 회전: `dek_rotation_survives_a_crash_after_every_commit`의 모든 중단 지점에서 그 세션이 만든 `bio.ywb`로 연 쪽이 새(또는 k = 0이면 이전) 비밀번호로 연 쪽과 같다(`rotation_cases_match_the_password_path`), DEK 잠금 해제가 하는 이어 하기의 모든 쓰기 뒤 중단에도 파일이 계속 열리고 다음 잠금 해제가 회전을 마친다(`kill_points_in_the_resume_of_a_dek_unlock`). fuzz-lite `fuzz_lite_bio_file`([09] §2.4).

### 11.7 사이드카·저장소

- 사이드카 왕복, `vault_id` 불일치 → `SidecarVaultMismatch`, 1비트 변조 → `SidecarCorrupt`, magic 교차(meta 파일을 journal로 열기) 거부, generation CAS 충돌 → `Storage(GenerationConflict)`.
- `MemStorage` 기준 `commit` 계약: `None`인데 파일 있음 → `AlreadyExists`, 손상 본 파일 위 커밋 → `Corrupt`이고 바이트 불변, 성공 시 `.prev` = 직전 바이트.
- journal 컨테이너(M4, §5.4): kind 4종 왕복(4 = Zcash, [12](12-zcash.md) §12.1); kind 5·255는 `Unknown`으로 보존되어 바이트 그대로 다시 인코딩되고 EVM 레코드는 그대로 읽힘; kind 0, `body_len` 0·초과, 남는 바이트, `entry_count` 257 → `SidecarCorrupt(Journal)`; 본문 오류 entry는 다른 entry 갱신 후에도 바이트 불변; 개수·용량 초과 시 종결 레코드 정리 후에도 넘으면 `Full`이고 커밋 0회.
- yw-win 실제 파일 구현의 중단 지점 테스트(각 단계 후 강제 중단 → 재시작 분류)와 고아 `.tmp` 정리는 [09](09-testing.md) §4.1 V-FS.

### 11.8 상태 기계·백업

- §7.2 전이표의 모든 행. 허용되지 않은 호출은 `InvalidState`.
- `BackupPending`에서 `with_secp_key`·`reveal_evm_private_key`·`import_evm_private_key` → `BackupNotConfirmed`, `evm_address`는 성공.
- `lock` 후 `HeapSlot` 소거 플래그 참, 이후 `evm_address` → `InvalidState`.
- passphrase: 일치 → `Unlocked{alt:false}`, 불일치 → `PassphraseMismatch` → 계속 → `Unlocked{alt:true}`, 다시 입력 → 슬롯의 passphrase 영역이 0.
- 백업: `ScriptedRandom`으로 위치 고정 후 정답 → Confirmed 커밋 1회; 단어 하나 오답, 빈 단어·영문 소문자 밖 문자, 9자 이상 단어, 대문자 단어, 오래된 `ChallengeId` 각각 실패하고 상태 `BackupPending` 유지; 위치는 항상 서로 다르고 오름차순이며 1..=24.
- 디버그 출력 가림: 모든 비밀 타입의 `format!("{:?}")`에 입력 문자열·hex가 없다.

- 여러 니모닉(§8.6): ABOUT(주) + Hardhat `test … junk`(계정 0 `0xf39F…2266`, 1 `0x7099…79C8`) + ABOUT·`TREZOR`(`0x9c32…6FA6`)를 더해 파생 주소·`mnemonics()`를 확인하고, 다시 읽은 vault가 세 번째 니모닉의 passphrase만 묻는다(위치 3/3). 같은 시드 추가는 `DuplicateKey`. `generate_mnemonic`의 계정은 주소는 나오고 서명은 `BackupNotConfirmed`, 4단어 확인 뒤 서명된다. 주 니모닉 삭제는 `PrimaryMnemonic`, 추가한 니모닉 삭제 뒤 그 계정은 `RecordNotFound`. 니모닉 하나인 vault의 바이트는 골든 G1 그대로다.
- 추가한 니모닉의 Solana·Bitcoin·Zcash 키(2026-11-08, `vault::tests::added_mnemonic_derives_solana_bitcoin_and_zcash_keys`): Hardhat 니모닉의 기대값은 Node.js `crypto`(PBKDF2-HMAC-SHA512, SLIP-0010·BIP32 직접 계산, PKCS#8 Ed25519, RIPEMD-160, bech32·base58check 직접 구현; 같은 스크립트가 공개된 Hardhat 계정 0 키 `ac0974be…ff80`을 낸다)로 따로 계산했다 — Solana `m/44'/501'/0'/0'` `oeYf6KAJkLYhBuR8CiGc6L4D4Xtfepr85fuDgA9kq96`, `…/1'/0'` `AqynRZwvVqUPRwRJXvm6odUb3t93fDjnWe3p6BeuUFxD`; BIP84 첫 주소 `bc1q4qw42stdzjqs59xvlrlxr8526e3nunw7mp73te`(testnet4 `tb1qquv9lg5g2r4jkr0ahun0ddfg5xntxjelvmc7t8`, 공개 파생과 개인 파생이 같은 키); Zcash `m/44'/133'/0'/0/0` `t1UxWM2wcKHaLeLo7rN6ivUp4CtsdqSwQh8`(testnet `tmVCXaxV1ZfbyshJLjD7YqVtZf95rgFWJj7`). 주 니모닉의 같은 경로와 다르고, 없는 id는 `RecordNotFound`. `…_backup_gates_solana_bitcoin_and_zcash_signing`: 만든 니모닉의 세 체인 서명이 4단어 확인 전 `BackupNotConfirmed`, 주 니모닉 키는 그대로, 확인 뒤 서명된다.
- 니모닉별 보내기 한 번씩(목 RPC 없이 코어 흐름: 승인 발행·소비 → vault 서명 → 서명 후 검증 → 저널): `sol::tests::added_mnemonic_transfer_signs_and_journals_as_version_2`, `btc::send_tests::added_mnemonic_send_end_to_end`(고정 주소·HD 모드), `zec::tests::added_mnemonic_send_signs_and_journals_as_version_2`. 주 니모닉 기록의 바이트가 그대로임은 `sol::tests`·`zec::tests`·`tests/btc_journal.rs`의 `primary_record_bytes_are_unchanged`/`added_mnemonic_account_block`이 main `0834dfb` 빌드에서 잰 본문 SHA-256과 대조한다. meta 배치는 `meta::tests::added_mnemonic_accounts_stay_in_new_top_level_keys`.

### 11.9 가져온 개인키·키 전용 vault

- WIF(`keyimport::tests`): Bitcoin wiki 예제(비압축 `5HueCGU8…`, 압축 `KwdMAjGm…`)와 secret 1의 네 형식(mainnet·테스트넷 × 압축·비압축) 디코드·인코드 왕복; 체크섬·길이·문자·비ASCII·접미사 02·version 00·0·n 거부.
- Bitcoin 주소: BIP84 WIF → `bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu`, BIP49 테스트넷 WIF → `2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2`, secret 1의 P2PKH(압축 `1BgGZ9tc…`, 비압축 `1EHNa6Q4…`, 테스트넷 `mrCDrCyb…`)와 BIP173 P2WPKH(`bc1qw508d6…`, `tb1qw508d6…`), BIP86 내부 키 `cc8a4bc6…` → 출력 키 `a60869f0…` → `bc1p5cyxnuxm…`; 비압축 키 + segwit/taproot 형식 거부.
- Solana: RFC 8032 test 1 시드의 base58 keypair·JSON(콤마, 콤마+공백, 줄바꿈 들여쓰기)이 같은 키로 파싱되고 내보내기 base58이 입력과 같다; [07] §17.1 abandon 표준 0 시드 keypair → `HAgk14Jp…`; 주소(32바이트) → `SolKeyIsAddress`, 공개키 바꿈 → `SolKeyMismatch`, 33·65바이트·63개·256·음수·앞자리 0·빈 항목·괄호 누락·hex 시드 → `SolKeyFormat`.
- vault(`vault::tests`): 이전 배치(Bip39 + EvmRawKey) payload의 디코드·재인코드 동일성; 모든 tag 조합·키 전용 payload 왕복; `SolKey` 공개키 불일치·중복, `BtcKey` 값 규칙·중복, tag 순서 위반, tag를 넘는 record_id 중복, 47개 → `UnsupportedPayload`(디코드 거부); 최대 payload(3,170바이트) 봉인·개봉, 16번째 키 → `RecordLimit`; 키 전용 vault 생성·재잠금 해제(곧바로 `Unlocked`)·`NoMnemonic` 표·서명용 시드·내보내기·`LastKey`; 니모닉 vault의 체인별 상한·중복 규칙·가져온 Bitcoin 키를 서명자에게 빌려 줌(BIP84 공개키, 다른 network·형식 → `KeyMismatch`, 없는 id → `RecordNotFound`)·WIF 내보내기·체인별 삭제; `BackupPending`의 `import_key` → `BackupNotConfirmed`.
- Solana 서명(`sol::tests`): 가져온 표준 0 키가 골든 전송을 파생 키와 같은 서명으로 서명, `L07`·`NON_STANDARD_PATH` 없음, 저널 태그 6 왕복; 니모닉 vault의 `Imported` 출처 → `RecordNotFound`, 키 전용 vault의 파생 출처 → `NoMnemonic`.

## 12. 아카이브 이식 출처

| 대상 | 출처 | 변경 |
|---|---|---|
| BIP39 상수, 엔트로피 재구성, `reveal_phrase` | `archive/spec-v2.4:crates/secret-core/src/mnemonic.rs:12-146` | `bip39` 크레이트 제거(자체 목록·엄격 파서), NFKD 제거 |
| `SessionPassphrase` | `archive/spec-v2.4:crates/secret-core/src/mnemonic.rs:210-270` | `Bip39Passphrase`(ASCII 0–256) |
| 경로 상수·파서·Display | `archive/spec-v2.4:crates/secret-core/src/bip32.rs:12-117,392-416` | 변경 없음 |
| `RawPrivateKey`, `EphemeralSecpSecret`, 주소 계산 | `archive/spec-v2.4:crates/secret-core/src/bip32.rs:143-225` | `with_secp_key` 안으로 |
| `from_seed`, `derive_child`, `hmac_sha512` | `archive/spec-v2.4:crates/secret-core/src/bip32.rs:273-298,343-389,418-426` | `Ok(None)` → `Err(DerivationFailed)`, 임의 경로 |
| 삭제: 건너뛰기 | `archive/spec-v2.4:crates/secret-core/src/bip32.rs:227-271,300-341,428-446,500-515` | 삭제 |
| 헤더 코덱·정확 파라미터 거부·헤더 AAD | `archive/spec-v2.4:crates/secret-core/src/vault.rs:582-691,756-801` | v3 배치, DEK wrap |
| KDF | `archive/spec-v2.4:crates/secret-core/src/vault.rs:865-887` | KEK 정보 문자열, `hash_password_into_with_memory` |
| record 코덱, `Cursor`, `fill_random_nonzero` | `archive/spec-v2.4:crates/secret-core/src/vault.rs:996-1159` | v3 record, 계정 영속 레코드 삭제 |
| `BackupState`, 백업 확인 | `archive/spec-v2.4:crates/secret-core/src/vault.rs:41-65,433-484,933-994` | §8.3 변경 |
| 위치 선택·`random_below` | `archive/spec-v2.4:crates/key-agent/src/vault_session.rs:681-746` | 변경 없음 |
| 오류 | `archive/spec-v2.4:crates/secret-core/src/error.rs:1-53` | `thiserror` 제거, `DerivationExhausted` 삭제 |
| 저장소 trait | `archive/spec-v2.4:crates/secret-core/src/storage.rs:1-51` | `FileKind`, `.prev`, `quarantine` |
| KAT·엄격 입력 테스트 | `archive/spec-v2.4:demo/sepolia-wallet/src/wallet_secret.rs:864-1176` | |
| 원자적 쓰기·디렉터리 flush | `archive/spec-v2.4:demo/sepolia-wallet/src/backend.rs:5228-5410,6148-6403` | yw-win으로 |
| 테스트용 축소 KDF, 테스트 구조 | `archive/spec-v2.4:demo/sepolia-wallet/src/vault_v2.rs:59-74`, `crates/secret-core/src/vault.rs:1161-1432`, `bip32.rs:448-544` | `#[cfg(test)]` 내부 함수만, v3 값 |

## 미결 사항

결정이 필요한 항목은 없다(passphrase 보관은 개정 D10, `ripemd` 시점과 BIP32 전체 문자열 비교는 개정 D5·M1로 해소). 구현 시 확인:

1. **단어 목록 SHA-256**(§2.1): 공식 bitcoin/bips `english.txt`로 다시 계산한다. 다르면 공식 파일을 따르고 이 문서와 [01] §1.4의 값을 고친다.
2. **공식 벡터 원문**(§11.2·§11.3·§11.5): Trezor `vectors.json`, BIP32 벡터 1–5, SLIP-0010 벡터를 원문에서 그대로 복사한다. 이 문서의 대표값과 다르면 원문을 따르고 이 문서를 고친다.
3. **Argon2 1회 시간**(§7.4): release 빌드로 대상 PC에서 재어 [09]에 기록한다. 실사용이 어려울 만큼 길면(> 10 s) `KDF_V3` 변경은 spec D7 개정 사항이며, 바뀌면 기존 vault는 `UnsupportedParams`이므로 니모닉으로 새로 만든다.

[01]: 01-repo-build.md
[03]: 03-evm.md
[04]: 04-app-ui.md
[05]: 05-browser.md
[07]: 07-solana.md
[08]: 08-bitcoin.md
[09]: 09-testing.md
