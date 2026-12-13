# 저장소·빌드·의존성

상위 문서: [spec.md](../spec.md)

이 문서는 D1·D4·D5·D6·D8·D10·D13·D14·D21·D24·D28을 저장소 구조, Cargo 설정, 검사 스크립트, 코딩 규칙, 이식 목록, yw-win API로 구체화한다. 아래 수치(크레이트 수, lock 항목 수, 스크립트 동작)는 2026-10-26에 Rust 1.95.0·Node 22.23.2로 같은 매니페스트를 임시 워크스페이스에서 실행해 확인한 값이다.

---

## 1. M0 정리 절차

### 1.1 전제

- 구 트리는 태그 `archive/spec-v2.4`(= `7cb8338`)와 브랜치 `archive/windows-isolation`에 있다. main(`b5cd63a`)의 이식·유지 대상 파일은 태그와 같다. 예외는 `scripts/privacy-scan.mjs`(main 219줄, 태그 223줄)·`scripts/privacy-scan.test.mjs`(main 243줄, 태그 258줄) 두 파일이며 이식 기준은 main 판이다(README는 다시 쓰므로 무관).
- M0는 **커밋 1개 `start v3`**로 끝난다. 이 커밋은 구 트리 삭제, 새 워크스페이스 뼈대, 검사 스크립트, `spec.md`·`spec/`를 함께 담는다. 코드 이식은 M1부터 한다(§1.5).
- 원격 저장소가 없으므로 시작 전에 `git bundle create <다른 디스크>\your-wallet-<날짜>.bundle --all`을 **권고**한다.

### 1.2 삭제 목록 (main에서 `git ls-files`로 확인한 파일 수)

| 경로 | 파일 수 | 비고 |
|---|---:|---|
| `crates/` 전체 | 204 | approval-ui 8, approval-wire 2, broker 6, chain-registry 8, dashboard 3, eip712 6, key-agent 11, key-agent-debugger 8, key-agent-debugger-wire 2, key-agent-service 4, key-agent-service-helper-bootstrap 6, key-agent-service-rpc-sys 14, key-agent-service-wire 5, native-host 6, platform-windows 81, secret-core 10, secret-input-ui 9, wallet-model 7, wallet-protocol 8. 이식 대상도 지운다(태그에서 가져온다). |
| `demo/` | 13 | sepolia-wallet 전체 |
| `.github/` | 2 | `ci.yml`, `release-evidence-policy.yml`. 원격이 없어 실행되지 않으므로 CI 파일을 두지 않는다. 게이트는 `scripts/check.ps1` 하나다. |
| `docs/` 중 `recovery-guide.ko.md` 외 전부 | 9 | `adr/0001-…`, `designs/windows-key-agent-service.md`, `architecture.md`, `development-resume.md`, `development-status.md`, `development.md`, `protocol-contract.md`, `release-security.md`, `security-decisions.md` |
| `scripts/architecture-scan.mjs`, `scripts/architecture-diagnostic.test.mjs` | 2 | |
| `scripts/release/` | 19 (+2 이동) | `audit-extension.mjs`·`audit-extension.test.mjs`는 §1.3대로 이동하고 나머지 19개를 지운다. |
| `scripts/service-probe/` | 8 | |
| `scripts/windows-evidence/` | 7 | |
| `scripts/test-focused.ps1`, `scripts/test-focused.test.ps1`, `scripts/launcher-contract.test.ps1`, `scripts/run-sepolia-wallet.ps1` | 4 | |
| `TEST-WALLET.cmd`, `RUN-SEPOLIA-WALLET.cmd`, `SECURITY.md` | 3 | `SECURITY.md`는 v2.4 위협 모델을 설명하므로 지우고 README가 spec.md §2를 가리킨다. |
| `extension/tests/native-host-process.test.mjs` | 1 | 구 broker·native-host를 cargo로 빌드한다. M5에서 yw-host용으로 새로 쓴다([05](05-browser.md)). |

합계 272개 삭제, 추적 파일 303 → 31. 비추적·무시 파일 `__pycache__/`, `repair_windows_cap_acl.py`(태그에도 없음; 보존하려면 먼저 저장소 밖으로 옮긴다), `target/`, `artifacts/`, `demo/sepolia-wallet/target/`(구 `.gitignore`만 무시하므로 남기면 새 `.gitignore`에서 비추적 파일이 된다)도 작업 트리에서 지운다.

### 1.3 유지·이동·수정 목록

| 경로 | 처리 |
|---|---|
| `extension/` (16개) | 유지. 수정은 M5([05](05-browser.md)). |
| `scripts/privacy-scan.mjs`, `scripts/privacy-scan.test.mjs` | 유지, §4.3 규칙 추가. |
| `scripts/release/audit-extension.mjs` → `scripts/audit-extension.mjs` | `git mv`. 도우미를 `scripts/lib/strict-json.mjs`로 추출(§4.4). |
| `scripts/release/audit-extension.test.mjs` → `scripts/audit-extension.test.mjs` | `git mv`, import 경로·해시 단언 수정. |
| `scripts/check.ps1` | 전부 다시 쓴다(§4.1). |
| `rust-toolchain.toml`, `rustfmt.toml` | 그대로. |
| `clippy.toml` | `allow-unwrap-in-tests = true`, `allow-expect-in-tests = true` 추가(§5.2). |
| `.gitattributes`, `.gitignore` | §1.4 내용으로 교체. |
| `Cargo.toml` | §3.1로 교체. `Cargo.lock`은 **지우지 않는다**(§3.6 seed). |
| `README.md` | 60줄 이하로 다시 쓴다: 한 문단 소개, 상태(현재 마일스톤), 빌드 전제(§3.8), `cargo build --release --locked`, `scripts/check.ps1`, 문서 목록(spec.md·spec/), 구 코드는 태그 `archive/spec-v2.4`, 보안 범위는 spec.md §2. |
| `docs/recovery-guide.ko.md` | 유지. demo·Key Agent를 언급하는 3–8행과 56–69행(`## 구현 완료 조건` 절 전체)을 지운다. 14행 "12개 또는 24개" → "24개"(D9). 41행 → "새 지갑은 passphrase를 쓰지 않습니다. passphrase는 다른 지갑에서 가져올 때만 입력합니다."(D29). v3 경로(SOL·BTC)는 M9 체크리스트에서 갱신([09](09-testing.md)). |
| `spec.md`, `spec/*.md` | 추가. |

### 1.4 실행 순서 (Git Bash, 저장소 루트)

두 부분을 저장소 밖(예: `$TEMP`)에 각각 파일로 저장하고 저장소 루트에서 `bash -e "$TEMP/m0a.sh"`, (새 파일 작성 후) `bash -e "$TEMP/m0b.sh"`로 실행한다. 대화형 셸에 붙여 넣지 않는다(검사 실패 시 `exit`로 멈춰야 한다).

```bash
# m0a.sh — 전제 확인과 삭제
test "$(git rev-parse --short 'archive/spec-v2.4^{commit}')" = 7cb8338 || { echo "STOP: tag"; exit 1; }   # 태그 객체 자체는 68026d9
test -z "$(git status --porcelain | grep -v -x -e ' M spec.md' -e '?? spec/' -e '?? __pycache__/' -e '?? repair_windows_cap_acl.py' \
  -e '?? scripts/dev-rpc-setup.ps1' -e '?? scripts/probe-rpc.mjs')" \
  || { echo "STOP: unexpected working tree changes"; exit 1; }
test "$(for p in crates demo .github docs scripts/release scripts/service-probe scripts/windows-evidence; do
  git ls-files -- "$p" | wc -l; done | xargs)" = "204 13 2 10 21 8 7" || { echo "STOP: unexpected file counts"; exit 1; }
git mv scripts/release/audit-extension.mjs scripts/audit-extension.mjs
git mv scripts/release/audit-extension.test.mjs scripts/audit-extension.test.mjs
git rm -r -q -- crates demo .github scripts/release scripts/service-probe scripts/windows-evidence \
  docs/adr docs/designs docs/architecture.md docs/development-resume.md docs/development-status.md \
  docs/development.md docs/protocol-contract.md docs/release-security.md docs/security-decisions.md \
  scripts/architecture-scan.mjs scripts/architecture-diagnostic.test.mjs scripts/test-focused.ps1 \
  scripts/test-focused.test.ps1 scripts/launcher-contract.test.ps1 scripts/run-sepolia-wallet.ps1 \
  TEST-WALLET.cmd RUN-SEPOLIA-WALLET.cmd SECURITY.md extension/tests/native-host-process.test.mjs
test "$(git ls-files | wc -l)" -eq 31 || { echo "STOP: unexpected tracked file count"; exit 1; }
rm -rf __pycache__ repair_windows_cap_acl.py target artifacts demo
# --- 손으로: §2 트리, §3.1–3.2 매니페스트, §4 스크립트, 아래 .gitattributes/.gitignore, README, spec/ 작성 ---
# m0b.sh — 단어 목록, lock seed, 게이트, 커밋
mkdir -p crates/yw-core/src/bip39
node -e 'const fs=require("fs");const w=[...fs.readFileSync(process.argv[1],"utf8").matchAll(/"([a-z]+)"/g)].map(m=>m[1]);if(w.length!==2048)process.exit(1);fs.writeFileSync(process.argv[2],w.join("\n")+"\n")' \
  "$HOME/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/bip39-2.2.0/src/language/english.rs" crates/yw-core/src/bip39/english.txt
test "$(sha256sum crates/yw-core/src/bip39/english.txt | cut -d' ' -f1)" = \
  2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda || { echo "STOP: wordlist"; exit 1; }
cargo metadata --offline --format-version 1 --filter-platform x86_64-pc-windows-msvc > /dev/null   # lock 정리(§3.6)
test "$(grep -c '^\[\[package\]\]' Cargo.lock)" -eq 47 || { echo "STOP: lock seed"; exit 1; }   # §3.6
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/check.ps1   # 0
git add -A && git commit -m "start v3" -m "Replace the v2.4 tree with the v3 skeleton. Old code: archive/spec-v2.4 (7cb8338)."
```

`.gitattributes` (전체, 한 줄에 하나씩): `* text=auto`, `*.rs`·`*.toml`·`*.md`·`*.js`·`*.mjs`·`*.json`·`*.txt`·`*.yml`·`*.lock`·`*.template`·`.gitignore`·`.gitattributes`는 `text eol=lf`, `*.ps1`·`*.cmd`는 `text eol=crlf`. 구 항목(`*.cs`, `*.rc`, 삭제된 런처·MIDL 파일)은 없앤다. `english.txt`는 LF 기준 SHA-256을 BIP39 테스트(M1)가 확인하므로 `*.txt eol=lf`가 반드시 있어야 한다. (2026-11-24 A2-3, [15] §13: Android 프로젝트의 글 파일 `*.java`·`*.xml`·`*.kts`·`*.gradle`·`*.pro`·`*.properties`·`*.keys`·`*.lockfile`·`*.sha256`도 `text eol=lf`.)

`.gitignore` (전체): `/target/`, `/vendor/`, `/.idea/`, `/.vscode/`, `/node_modules/`, `/coverage/`, `/artifacts/`, `/fuzz/target/`, `/fuzz/artifacts/`, `/tools/*/target/`, `__pycache__/`, `*.pdb`, `*.ilk`, `*.dmp`, `*.log`, `*.tmp`, `*.bak`, `.env`, `.env.*`, `!.env.example`, `*.ywv`, `*.ywm`, `*.ywj`, `*.dpapi`, `*.vault`, `*.wallet`, `*.keystore`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*private*.pem`, `/extension/native-host/com.your_wallet.native.json`, `!/extension/native-host/com.your_wallet.native.json.template` (한 줄에 하나씩). (2026-11-24 A2-3, [15] §13·§4.3: Android의 `*.so`, `*.apk`, `*.aab`, `*.idsig`, `/android/**/build/`, `/android/.gradle/`, `/android/.kotlin/`, `gradle-wrapper.jar`, `verification-keyring.gpg`, `local.properties`도; 서명 키 `*.p12`·`*.jks`·`*.keystore`는 위에 이미 있다.)

### 1.5 이식 방법 (M1 이후)

- 출처는 `git show archive/spec-v2.4:<path>`로 읽고 필요한 줄 범위만 새 모듈로 옮긴다. `git checkout archive/spec-v2.4 -- <path>`로 파일을 통째로 되살리지 않는다.
- 이식 커밋 메시지에 출처를 `archive/spec-v2.4:<path>:<lines>` 형식으로 적는다(§6 표와 같은 표기).
- 옮긴 코드는 §5 규칙과 새 의존성 경계(serde·thiserror·windows·platform-windows 제거)를 지켜야 하며, 원본 테스트를 함께 옮긴다.

### 1.6 M0 완료 조건

1. `scripts/check.ps1`가 종료 코드 0(§4.1). 이때 크레이트 5개는 빈 뼈대이고 yw-core는 EVM 단계 서드파티 직접 의존성 12개(+로컬 yw-json)를 모두 선언한다(허용 목록의 "도달하지 않음" 검사 때문에).
2. `git ls-files`에 §1.2 경로가 없다.
3. §4.5 음성 체크리스트 1회 수행.

---

## 2. 워크스페이스 구성

### 2.1 디렉터리 트리

```
Cargo.toml  Cargo.lock  rust-toolchain.toml  rustfmt.toml  clippy.toml  .gitattributes  .gitignore  README.md  spec.md
install.cmd  uninstall.cmd         소스 설치·제거 진입점(더블클릭, ASCII·CRLF, §9)
.cargo/config.toml                 M7부터(§3.4)
crates/
  yw-core/   Cargo.toml  clippy.toml(§5.1)  src/  tests/{*.rs, vectors/}   (모듈 §2.2, 테스트 배치 [09](09-testing.md) §2.1)
  yw-json/   Cargo.toml  src/{lib.rs, parse.rs, value.rs, write.rs, frame.rs}  tests/
  yw-platform/ Cargo.toml  clippy.toml(§5.1)  src/{lib.rs, http.rs, clock.rs, ws.rs(2026-11-17 S2), files.rs(2026-11-25 A2-4a)}  tests/   (§2.3a, 2026-11-17)
  yw-engine/ Cargo.toml  clippy.toml(§5.1)  src/{lib.rs, catalogues.rs, errors.rs, text.rs, network.rs, logging.rs(형식·수준·`LogSink`),
                              yubikey.rs(`CardSource`·카드 작업, [10](10-yubikey.md)), wallet_files.rs, file_storage.rs(지갑 데이터 폴더 저장 `FileStorage<F: Files>`, 2026-11-25 A2-4a), protection.rs(Android 보호 등급·경고 띠, 2026-11-25 A2-5), wire/{mod.rs, model.rs}(Android 전선 형식: 입력 해독·화면 모델 yw-json, 2026-11-25 A2-6), secure_field.rs, badge.rs,
                              approval/{mod.rs, interaction.rs, text.rs, layout.rs, flow.rs(2026-11-19 S4 B3: 순수 승인 흐름 판단과 창 ↔ 흐름 형식)},
                              settings.rs, apikeys.rs(평문 형식), app_store.rs(앱 데이터 폴더 trait `AppStore`, 2026-11-20 S4 P1), services.rs(선택 네트워크 작업자의 플랫폼 공장 `Services`·`WcPlatform`, 2026-11-20 S4 P2), secret/{mod.rs, text.rs}(비밀 창 종류·흐름 단계·창 효과 `SecretEffect`와 비밀 창 문구, 2026-11-20 S4 P7a1; 표시 창 열기·양식 조작 `SecretFormOp`·클립 지우기 효과, 2026-11-20 S4 P7b), screen/{mod.rs(설정 구역 `SettingsSection`·스크롤 기억 자리 `ScrollPlace`·화면 진입 위치 `EnteredAt`, 셸과 논리가 함께 쓰는 평범한 자료, 2026-11-20 S4 P10a; 2026-11-24 S5-2 전에는 screen.rs), model.rs(중립 화면 모델), facts.rs(`ScreenFacts`·`PlatformFlags`), address.rs(주소 강조 구간), qr.rs(QR 모듈 행렬, `qrcodegen`), 2026-11-24 S5-2}, explorer.rs, token_view.rs, meta.rs, hypercore.rs,
                              explain/, rpc/{mod.rs, evm.rs}, flow/evm/, sol/, btc/, zec/, received/,
                              walletconnect/{mod.rs, engine.rs, store.rs, verify.rs, qr_decode.rs, qr_round_trip.rs(시험, 2026-11-24 S5-2), worker.rs, tests.rs},
                              browser/{mod.rs, chain_params.rs, dispatch.rs, envelope.rs, grants.rs, params.rs, read.rs}, events.rs,
                              workers/{mod.rs, journal.rs, journal_btc.rs, journal_zec.rs, rpc.rs, key.rs, key/{mnemonics.rs, platform.rs, yubikey.rs, yubikey/*}},
                              approval/view.rs, testkit.rs(시험 도우미, 문서 숨김; 2026-11-23 S4d E1부터 yw-app 시험이 지갑의 크레이트 안 단계에 닿는 `WalletTestExt`·`FlowTestExt`·`SessionTestExt`도), wallet/{mod.rs(`Wallet`과 그 형·핵심 처리기, 2026-11-23 S4d E1에 yw-app `app/wallet.rs`에서 옮김), text.rs, app_*.rs(처리기 묶음마다, `app_approval.rs`는 승인 흐름 반쪽), approval_flow.rs, secret_session.rs, lock.rs}(지갑, 2026-11-23 S4d E1에 yw-app에서 옮김, [15] §11.4 S4), probe.rs(지갑 코드의 시험 관찰점, 문서 숨김; 받는 쪽은 yw-app 시험 이음새만 단다, 2026-11-23 S4d E0b),
                              cmd/{mod.rs, <묶음>.rs(처리기 묶음마다 `Press` 하위 enum, C1–C12)}, effect.rs, form.rs(셸 입력 `Cmd`·효과 `Effect`·폼 상태, 2026-11-18 S3)}   (§2.3b, 2026-11-17 S2 E1·E2·E3)
             tests/{*.rs, common/, btc_support/, fixtures/}   (엔진만 쓰는 통합 시험, [09](09-testing.md) §2.1; 2026-11-17 S2 T1에 yw-app `tests/`에서 옮김)
  yw-win/    Cargo.toml  src/{lib.rs, error.rs, wide.rs, time.rs, mem.rs, file.rs, dpapi.rs, clipboard.rs,
                              http.rs, ws.rs, pipe.rs, session.rs, process.rs, security.rs, input.rs, cng.rs, image.rs, pcsc.rs,
                              ui/{mod.rs, window.rs, msg.rs, paint.rs, controls.rs, capture.rs(개발 빌드 전용), secure_text.rs}}  tests/   (API §7; pcsc·cng [10], ws·image·`cng::p256_verify` [13])
  yw-app/    Cargo.toml  build.rs(선택, [04](04-app-ui.md) §1.6)  yw-app.manifest  tests/
             icons/{yw-app.ico, yw-app.res}   (앱 아이콘, `scripts/make-icons.mjs`가 만들고 커밋, [04](04-app-ui.md) §1.7)
             src/{lib.rs, main.rs, app.rs(`apikeys.dpapi` DPAPI 봉인과 그 entropy, 2026-11-17 S2 E2; 2026-11-20 S4 P1에 app_store.rs로 옮김; 2026-11-21 S4 W2부터 `App { wallet: Wallet, <셸 필드> }`: 지갑 상태 `Wallet`과 `App`에 평평하게 남은 셸 필드, `Deref`/`DerefMut`로 `Wallet`, [04] §1.3; 2026-11-22 S4c W14c부터 처리기는 각자의 파일에서 그대로 `impl Wallet`이고, 렌더 빌더·실행기·셸 진입만 `impl App`이다; 2026-11-22 S4c W15부터 비시험 빌드에는 `DerefMut`이 없고(`#[cfg(test)]`만), 셸은 `Cmd`(`Wallet::on_cmd`, `Cmd::Activate`·`Input`·`Tick` 포함)와 지갑의 진입(`worker_event`, 비밀 창의 행동, 표시 비밀의 넘김, `rpc.json`의 계획, 잠금·종료의 절반)을 지갑에 이름 붙여 부른다, [04] §1.3; 2026-11-24 S5-10부터 비시험 빌드에는 `Deref`도 없어(`#[cfg(test)]`만, 시험과 그 픽스처를 위해) 셸은 지갑의 필드·메서드·시계도 `self.wallet.…`로 읽고, 승인 창의 AI 클릭·AI 그리기·타이머 꼬리는 `Cmd::Approval`의 신호다, [04] §1.3·§3.4, [15] §18 39; 2026-11-22 S4c 끝 Z-c: 이것이 S4c 끝의 모양이고 — 계획 §3.3의 중첩 `Shell`은 두지 않았다 — `Wallet`과 그 `impl Wallet` 파일들은 S4d E1에서 yw-engine으로 간다, [15] §11.4 S4; 2026-11-23 S4d E0b부터 지갑 반쪽 — `Wallet`, 그 형, `impl Wallet` 블록 전부, `Wallet::new` — 은 자식 모듈 app/wallet.rs이고 `app.rs`에는 셸만 남는다; 2026-11-23 S4d E1부터 그 지갑 반쪽과 아래의 지갑 파일들(app_removed.rs, app_rpc_plan.rs, approval_flow.rs, secret_session.rs, `app_*.rs` 지갑 묶음, app_approval.rs의 흐름 반쪽)은 yw-engine `wallet/`에 있다 — 아래 설명은 그 전의 자리다), app_removed.rs(지워지는 계정 블록의 지갑 반쪽, 2026-11-23 S4d E0b에 `ui::removed`에서 옮김), app_rpc_plan.rs(`rpc.json` 가져오기의 지갑 반쪽: 계획·검사·형식 진입, 2026-11-23 S4d E0b에 `app_rpc_import`에서 옮김; 파일 경로·읽기·지우기·카드는 셸의 app_rpc_import.rs), app_store.rs(엔진 `AppStore`의 Windows 구현 `WinAppStore`: `settings.json` 쓰기, `apikeys.dpapi` DPAPI 봉인과 entropy `APIKEYS_ENTROPY`, `vault.ywv` 사실, `.prev` 있음, 초기화 후보, 2026-11-20 S4 P1), app_effects.rs(`Effect` 실행기, 2026-11-18 S3; 2026-11-20 S4 P3부터 `app_explorer::Launcher`(2026-11-22 S4d E0c부터 `explorer_launcher::Launcher`)를 부르는 유일한 곳과 `Effect::OpenFolder`의 폴더 경로; 2026-11-20 S4 P4부터 주 창의 `Reveal`·`RaiseMain`·스크롤 기억·`ReleaseHold` 갈래 — 스크롤 기억 본문은 app_scroll.rs; 2026-11-21 S4 W3부터 지갑의 효과 대기열 `Wallet::emit`·`next_effect`와 셸의 비우기 `App::drain`, [04] §1.3; 2026-11-23 S4d E0b부터 `emit`·`next_effect`는 app/wallet.rs에 있고 여기에는 `App::drain`과 실행기만), approval_flow.rs(보이는 승인의 흐름 상태 `ApprovalFlow`, 필드 비공개·게이트를 쓰는 것은 메서드뿐, 2026-11-19 S4 B4a; 같은 날 B4b부터 AI 설명 상태 `AiFlow`와 창이 그리는 읽기 모델 `ApprovalPaint`도, 창의 셸 상태는 app_approval.rs의 `ApprovalWin`), app_approval.rs(승인 창 A01: 셸 상태 `ApprovalWin`, 창 프로시저와 단계 실행 `run_steps`, `Effect::Approval` 실행기 갈래 `apply_approval_effect`; 흐름의 지갑 쪽 `on_approval_input`·`approval_event`와 `show_next_approval`부터 `consume_and_sign`까지도 이 파일에 있다 — S4c W14c까지 `impl App`, 그 뒤 같은 파일의 `impl Wallet`(2026-11-22 W14c-2에서 뒤집었다; 2026-11-21 주인 결정: 계획의 `wallet_approval.rs`는 만들지 않는다, [15] §11.4 S4; 전에는 "S4c W14까지는 이 파일의 `impl App`"이라 적어 W14에서 다른 파일로 옮길 계획이었다). `cfg(test)` 자식 app_approval_{flow_support, flow_tests, lifecycle_tests, input_tests, headless_host, headless_tests, smoke}.rs; 2026-11-20 S4a 끝 Z-a에 적음, [15] §11.4 S4), secret_session.rs(비밀 창 하나의 지갑 쪽 기록 `SecretSession`: 번호·종류·용도·맨 위·보임, 필드 비공개, 2026-11-20 S4 P7a1; 보인 뒤 할 일 `AfterShown`, 2026-11-20 S4 P7a2; 열기 뒤의 양식 조작 `AfterShown::Forms`, 2026-11-20 S4 P9; 셸이 확인할 때까지 드는 표시 비밀, 2026-11-20 S4 P7b), shell_msg.rs(Win32 메시지 번호·단축키, 2026-11-17; 2026-11-21 S4 W1부터 세션·전원·종료 메시지 → 동작 `system_action`도 — 전에는 `lock.rs`, 이제 `lock.rs`에는 Windows 형식 없이 `LockReason`·`IdleTracker`만), system_clock.rs(Windows `Clock`, 2026-11-17; 공유 시계 어댑터 `ArcClock`, 2026-11-19 S4 B1a),
                  log_file.rs(순환 로그 파일, 2026-11-17), card_pcsc.rs(`YubiKey` PC/SC 전송·CNG 관리 키 암호, [10](10-yubikey.md), 2026-11-17),
                  store.rs(`VaultStorage` 구현, 키 작업자의 Windows 플랫폼 `WinKeyPlatform`(2026-11-17), [09](09-testing.md) §2.1; 2026-11-25 A2-4a부터 저장 논리는 yw-engine `file_storage`이고 여기는 그것을 `WinFiles` 위에 두고 V-FS 중단 지점을 더한 겉 타입),
                  browser/{mod.rs(2026-11-23 S4d E3b까지 겉면, 이제 `server`만 선언), server.rs}(named pipe 서버, M5, [05](05-browser.md) §8; 2026-11-21 S4 W1부터 셸의 다리 끝 `PipeHost` — 서버·서버가 없는 까닭(E-PIPE-001/002)·읽기 작업자 스레드, `App::pipe` — 도. 전에는 `app_browser::BrowserUi`의 필드),
                  explain_transport.rs(LLM `WinHTTP` 전송, 2026-11-17; 2026-11-20 S4 P2부터 `Services::llm`인 `llm_factory`),
                  explorer_launcher.rs(`explorer.exe`로 링크·폴더 열기 `Launcher`, 2026-11-22 S4d E0c에 `app_explorer`에서 옮김),
                  wc_platform.rs(`WalletConnect`의 Windows 플랫폼 `WsConnector`·`WinWcPlatform`, 2026-11-22 S4d E0c에 `app_walletconnect`에서 옮김),
                  screen_facts.rs(화면 코드가 묻는 셸 사실 `ScreenFacts`의 Windows 답 `WinFacts`와 `App::facts`, 2026-11-24 S5-3),
                  ui/{main_window, lower(중립 화면 모델 → `main_window::Item`, 2026-11-24 S5-2; S5-4부터 화면이 만든 모델 `App::screen_model`을 내리는 `App::items`도; S5-5부터는 엔진의 `Wallet::screen`을 내린다), screens/*(2026-11-24 S5-5부터 컨트롤 id `ids`와 `App`이 필요한 시험만; 빌더는 엔진 `screen::build`), approval_input(승인 창의 신뢰 입력 표본 `TrustedSignals`·순수 메시지 지도 `map_msg`/`map_key`·`ApprovalInput`을 만드는 `window_input`, 2026-11-19 S4 B2·B6; 표 시험 approval_input_tests), secret, qr, theme, cmd_table(컨트롤 id → `Cmd` 표, 2026-11-18 S3; 같은 날 B5부터 편집 칸 id ↔ `EditField`/`CredField`와 누름 입력 `capture`), tour_forms(창 있는 폼 시험, 개발 전용 `#[ignore]`, 2026-11-18 S3 B5), tour_secrets(창 있는 비밀 창 특성화, 개발 전용 `#[ignore]`, 2026-11-18 S4 A7)}.rs},
                  app/{secret_seam.rs, tests/{s3_census.rs, s3_census/*.txt, s4_frozen.rs, s4_flow/{flow, lifecycle, input, reentry, headless, frozen-tests, frozen-helpers}.txt, s4_secret.rs(기록 비밀 호스트와 창 없는 비밀 세션 시험, 2026-11-20 S4 P8), s4_results.rs(소스 검사 S5: 효과를 낸 뒤 그 결과를 읽지 않음, 2026-11-20 S4 P9), s4_secret/{secret, lock}.txt}}}
                  (S3·S4 특성화 시험과 골든, `cfg(test)`, [09](09-testing.md) §2.1; 2026-11-20 S4a 끝 Z-a에 적음)
                  (배치 [04](04-app-ui.md) §1.8, EVM 모듈 이름 [03](03-evm.md) §0; 2026-11-17 S2: errors·text·network·logging(형식)·
                  yubikey(순수)·wallet_files와 ui의 approval·interaction·approval_text·text_layout·secure_field는 yw-engine으로 옮겼고(E1),
                  settings·apikeys(평문 형식)·explorer·token_view·meta·hypercore·explain·rpc(공용 전송 [04](04-app-ui.md) §1.9, `rpc::evm`)·
                  flow(`flow::evm`)·sol([07](07-solana.md) §2)·btc([08](08-bitcoin.md))·zec·received·walletconnect(작업자 밖)·ui::badge도
                  옮겼다(E2). E3에서 browser(파이프 서버 `server.rs` 밖; `browser::params`·`browser::envelope`, [05](05-browser.md))·
                  walletconnect 작업자([13](13-walletconnect.md))·events·workers([04](04-app-ui.md) §1.2; `workers/key/platform.rs`의
                  `KeyPlatform`·`WalletStore`·`KeyDeps`)·ui::approval_view(→ `approval::view`)도 옮겼다. yw-app은 옛 경로로 다시 내보낸다, §2.3b)
  yw-host/   Cargo.toml  src/{lib.rs, main.rs}  tests/               ([05](05-browser.md))
  yw-android/ Cargo.toml  clippy.toml(§5.1)  src/{lib.rs, jni_table.rs(JNI 함수표 인덱스·등록하는 메서드 다섯, 모든 타깃),
                              interim.rs(A2-6 전에 `call`이 아는 고정 입력 둘, 모든 타깃, 2026-11-24 A2-3),
                              slot_plan.rs(잠근 슬롯의 크기·예산 계산, 모든 타깃), jni.rs(`JNI_OnLoad`, Android만),
                              slot.rs(`LockedSlot` 페이지, Android만), panic_hook.rs(패닉 훅: 슬롯 지우기·로그 한 줄·`_exit`, Android만),
                              2026-11-25 A2-4b부터 저장([15] §5.1–§5.3, §3.2): io_request.rs(플랫폼 I/O 요청, `next`·`ioComplete`),
                              device_key.rs(Keystore 기기 키를 yw-core `vault::envelope::DeviceKey`로, 키 만들기 `MakeKey`, 메모리 사실),
                              sealed_files.rs(`YWK2` 봉투를 씌운 `Files`), storage.rs(키 작업자 `KeyPlatform`·`AppStore`),
                              kdf_gate.rs(Argon2 전 메모리 규칙), log_file.rs(로그 파일), 2026-11-25 A2-5부터 device.rs(기기 사실·시험용 빌드 상수),
                              2026-11-25 A2-7부터 secret_host.rs(비밀 창: 두 단계 열기·창 모델·채우기 핸들, [15] §9.1)·secret_keys.rs(앱 키보드·
                              창 버튼 → 양식 사건)·secret_wire.rs(비밀 창의 입력·틀), 2026-11-25 A2-8부터 away.rs(백그라운드 잠금의
                              떠난 시간, [15] §5.4) — 모두 모든 타깃;
                              android_files.rs(std·`libc` 깃발의 `Files`, `unsafe` 없음), purge.rs(`mallopt(M_PURGE)`),
                              boottime.rs(`CLOCK_BOOTTIME`, 2026-11-25 A2-8),
                              shell.rs(중개자·데이터 폴더·Argon2 갈고리; 2026-11-25 A2-8부터 지갑·키 작업자·RPC 작업자 시작, 전에는 `run_argon2`)
                              — Android만; devtest.rs(2026-11-25 A2-5부터 패닉 장애 주입; A2-4b의 기기 왕복 시험은 A2-8에서 없앰,
                              `--cfg yw_device_test` 빌드만, [09] §2.6); source_checks.rs(원천 검사, 시험만)}
             (Android 셸의 Rust 쪽 `libyw.so`, cdylib + rlib, [15](15-android.md) §3; 2026-11-24 A2-1)
android/     settings.gradle  build.gradle  gradle.properties  buildscript-gradle.lockfile  toolchain.sha256  runtime-deps.txt
             gradle/{verification-metadata.xml, verification-keyring.keys}
             app/{build.gradle, gradle.lockfile, proguard-rules.pro, src/main/{AndroidManifest.xml, java/dev/yw/app/*.java, res/*},
                  src/jvmTest/java/dev/yw/app/JvmTests.java}
             (Android 앱, Java만·래퍼 jar 없음, [15](15-android.md) §3·§4.2–§4.4·§13; 빌드 출력 `app/build/`는 무시; 2026-11-24 A2-3)
extension/   manifest.json  package.json  extension-id.txt(M5)  src/*.js  popup/*  icons/icon-{16,32,48,128}.png([05] §2.2)
             native-host/*  tests/*.test.mjs  test-dapp/(M5)
scripts/     check.ps1  check-core-deps.mjs  privacy-scan.mjs  privacy-scan.test.mjs
             audit-extension.mjs  audit-extension.test.mjs  lib/strict-json.mjs
             extension-key.mjs   (M5, [05](05-browser.md) §2.3)
             install.ps1  uninstall.ps1  install.test.mjs   (소스 빌드·현재 사용자 설치·제거와 그 시험, §9, [05](05-browser.md) §9)
             probe-rpc.mjs   (수동 실서비스 프로브, M2 전. check.ps1 대상 아님, §4.7)
             dev-rpc-setup.ps1 (개발용 rpc.json 대화형 생성, §4.8)
             screenshot-tour.ps1(화면 투어, [04](04-app-ui.md) §11)
             make-icons.mjs  lib/png.mjs   (앱·확장 아이콘 생성기와 PNG 도우미, Node 내장 모듈만. `--check`는 check.ps1 icons 단계, §4.1)
             build-android.ps1  check-android-deps.mjs  check-android-deps.test.mjs   (Android 빌드·결과 검사, `-Check`는 check.ps1 android 단계, §4.1, [15] §13; 2026-11-24 A2-3)
fuzz/        퍼징, 별도 워크스페이스·루트 exclude([09](09-testing.md) §2.4) — 아직 없음(만들 때 이 위치)
tools/       btc-oracle/(M8, [08](08-bitcoin.md) §14.3)  sol-oracle/(M7, [07](07-solana.md) §17.3) — 개발 전용 차등 오라클. 각각 자체 [workspace]·Cargo.lock,
             루트 exclude(§3.1), check.ps1·허용 목록 대상 아님, 설치되지 않음 — 아직 없음(만들 때 이 위치)
spec/        01 … 13
docs/        install.ko.md(설치·업데이트·제거)  recovery-guide.ko.md  acceptance/(체크리스트·라이브 확인 기록, [09](09-testing.md) §1·§2.5)
             icon-preview.png(아이콘 미리 보기, make-icons.mjs 출력)
```

### 2.2 yw-core 모듈

`src/lib.rs`는 `#![forbid(unsafe_code)]`와 아래 모듈 선언만 둔다. 모듈 경로는 이 표가 정본이고(D31) 세부 문서는 이 이름을 그대로 쓴다. 하위 파일 구성은 세부 문서가 정한다. 단계는 그 모듈이 처음 필요한 마일스톤이다.

| 모듈 | 단계 | 내용 | 세부 |
|---|---|---|---|
| `secret` | M1 | `SecretBytes<N>`, `SecretVec`, `SecretString` (§5.3) | 이 문서 |
| `error` | M1 | 모듈별 오류 enum과 수동 `Display` | §5.2 |
| `entropy` | M1 | `RandomSource`(crate 내부), `OsRandom`, `fill_checked(&mut [u8]) -> Result<(), KeyError>`·`random_secret::<N>()`·`random_bytes::<N>()`(getrandom, 실패와 고착 추출은 `KeyError::RandomnessUnavailable`, [02] §1.1; 2026-12-13 A7-13 전에는 검사 없는 `fill_random`), `secp_context`(§3.5 `seeded_randomize`), `random_nonzero_id`, `random_below(n)`(거부 샘플링). OS 호출은 여기서만. | [02](02-core-keys-vault.md) |
| `bip39` (`src/bip39/mod.rs` + `english.txt`, `include_str!`) | M1 | 생성(24단어), 가져오기, 시드 | [02](02-core-keys-vault.md) |
| `bip32` (+`bip32::xkey`, `bip32::path`) | M1 | secp256k1 HD 파생(`Bip32Path`, 엄격 경로). 공개 파생 `AccountXpub`·`derive_public_child`(비강화 색인만, BTC 주소용, M8에서 사용). `xkey`: `XKeyParts`, `decode_xkey`, `encode_xkey`, fingerprint = HASH160[0..4](`ripemd`, D5) — M1 벡터 1–5 전체 문자열 비교용. `path`: `AccountIndex`, `BtcCoin`, `BtcChain`, `evm_path`, `btc_path`, `sol_path`(D29; `sol_path`는 M7에 `slip10`과 함께 추가) | [02](02-core-keys-vault.md), [08](08-bitcoin.md) |
| `slip10` | M7 | Ed25519 hardened-only 파생 | [07](07-solana.md) |
| `password` | M1 | `VaultPassword`, `Bip39Passphrase` (D8) | [02](02-core-keys-vault.md) |
| `vault` | M1 | vault v3, KEK/DEK, 백업 확인, DEK 파생 하위 키로 meta·journal 봉투. 2026-11-25 A2-4b부터 `vault::envelope`: Android 파일의 쓰기마다 기기 키 봉투 `YWK2`(안쪽 형식은 그대로, [15](15-android.md) §5.2, [02] §5.5) | [02](02-core-keys-vault.md) |
| `hex` | M1 | 엄격 hex(주소·벡터) | [03](03-evm.md) |
| `codec::base58` | M1 | base58, base58check(SHA-256d 4바이트). SOL·BTC 공유(D6) | [02](02-core-keys-vault.md), [07](07-solana.md), [08](08-bitcoin.md) |
| `codec::transcript` | M2 | `Transcript` 정규 인코딩(승인·표시 digest) | [03](03-evm.md) |
| `evm::address` | M1 | `Address`(`[u8; 20]`), EIP-55 파싱·표시 | [03](03-evm.md) |
| `evm::{chain, amount, fee, rlp, tx, sign, abi, decode, eip191, eip712, siwe, simulate, risk, display}` | M2 | EVM 나머지. `amount`에 `U256`·`format_units`/`parse_units`, `fee`에 수수료·가스·대체 수수료 | [03](03-evm.md) |
| `journal` (+`journal::{evm, sol, btc, zec}`) | M4 | 체인 공통 이진 컨테이너 코덱(entry = `kind` u8 ‖ `body_len` u32 BE ‖ body)·`JournalError`([02] §5.4). 체인별 레코드 본문 코덱·상태 기계: `journal::evm`(M4, kind 0x01), `journal::sol`(M7, 0x02), `journal::btc`(M8, 0x03), `journal::zec`(2026-11-06, 0x04) | [02](02-core-keys-vault.md) §5.4, [03](03-evm.md) §5, [07](07-solana.md) §14, [08](08-bitcoin.md) §12.4, [12](12-zcash.md) §12.1 |
| `approval` | M2 | 승인 세션·digest·`Approved` 토큰·공통 표시 모델(필드, 위험, 금지 문자) | [03](03-evm.md) §11, [04](04-app-ui.md) |
| `policy` | M2 | M2: `BrowserOrigin`(승인 모델이 쓴다, [03] §0·§11). M5: 나머지 — dApp 메서드 허용 목록·route, 연결 권한, 공급자 오류 코드(`ProviderError`) | [03](03-evm.md), [05](05-browser.md) |
| `sol::*` | M7 | 주소, 메시지, 서명, 표시(base58은 `codec::base58`, 저널 레코드는 `journal::sol`) | [07](07-solana.md) |
| `sol::dapp::{parse, alt, decode, diff, display, sign}` | M7.2 | Solana dApp 거래(2026-11-12, D38): legacy·v0 파서·인코더, 조회 테이블 해석, 명령 해석, 시뮬레이션 차이, 승인 요청 빌더, 서명기. 새 의존성 없음(기존 `ed25519-dalek`·`sha2`만) | [07](07-solana.md) §20 |
| `btc::*` | M8 | 주소(bech32/bech32m; base58check는 `codec::base58`), 계정 형식(`account`: P2PKH·P2SH-P2WPKH·P2WPKH·P2TR), sighash(레거시·BIP143), `taproot`(BIP341 키 경로), tx, 수수료, 표시(저널 레코드는 `journal::btc`) | [08](08-bitcoin.md) |
| `codec::wif` | M8 | Bitcoin·Zcash WIF 디코드·인코드 | [02] §8.4 |
| `codec::base64` | M8 | 표준 base64(RFC 4648, 패딩, 엄격 디코드): BTC 메시지 서명, Solana RPC | [08](08-bitcoin.md) §17, [07](07-solana.md) |
| `keyimport` | M8 | 가져온 개인키 파서·주소 미리보기(EVM·Solana·Bitcoin·Zcash) | [02] §8.4 |
| `yubikey` (+`yubikey::mock`) | 2026-11-04 | YubiKey 슬롯 표·계획·APDU, 에뮬레이터 | [10](10-yubikey.md) |
| `hypercore` | 2026-11-06 | HyperCore 사용자 서명 작업·표시 | [11](11-hypercore.md) |
| `zec` | 2026-11-06 | Zcash 일반 주소·v5 거래·ZIP 244·ZIP 317 | [12](12-zcash.md) |
| `walletconnect` | 2026-11-06 | WalletConnect v2 URI·봉투·키 합의·릴레이 JWT | [13](13-walletconnect.md) |

규칙: yw-core는 시간·파일·네트워크·스레드·환경 변수를 쓰지 않는다. 시각이 필요하면 호출자가 단조 `now_ms: u64`(yw-win `time::monotonic_ms`)나 벽시계 `now_unix_ms: u64`(유닉스 ms, yw-app이 구함)를 인자로 넘긴다. yw-core는 yw-json(의존성 0)에 의존한다. `evm::eip712`가 `yw_json::Value`를 입력으로 받기 때문이다([03](03-evm.md) §0). 외부 허용 목록은 바뀌지 않는다. RPC 응답은 여전히 앱 쪽(2026-11-17 S2 E2부터 yw-engine의 RPC 파이프라인, 그 전 yw-app)이 yw-json으로 파싱해 yw-core 타입으로 넘기며 yw-core는 네트워크 데이터를 직접 받지 않는다.

### 2.3 yw-json 공개 API

RFC 8259 엄격 파서와 결정적 출력기. 의존성 0, `#![forbid(unsafe_code)]`, `#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)]`.

```rust
pub struct Limits { pub max_bytes: usize, pub max_depth: u32, pub max_nodes: u32, pub max_items: u32 }
impl Limits { pub const REQUEST: Limits; pub const RESPONSE: Limits; }   // 값과 depth·nodes·items 정의는 [05] §2.9. 다른 문서가 프로필을 추가할 수 있다
pub enum Value { Null, Bool(bool), Number(Number), String(String), Array(Vec<Value>), Object(Object) }
pub struct Number(String);   // 문법 검증된 원문 토큰. f64 변환 없음
impl Number { pub fn as_u64(&self) -> Option<u64> /* 숫자만: 부호·'.'·지수 없음(앞자리 0은 문법이 거부). RPC·EIP-712 정수 */;
              pub fn as_u64_allow_dot_zero(&self) -> Option<u64> /* as_u64 + `<digits>.0`. [05] §6.1 봉투 정수 필드 전용 */;
              pub fn as_i64(&self) -> Option<i64>;
              pub fn is_integer(&self) -> bool /* 소수점·지수 없음 */; pub fn is_negative_zero(&self) -> bool;
              pub fn as_str(&self) -> &str /* 10진 문자열로 금액 해석용 */;
              pub fn from_literal(s: &str) -> Result<Number, ParseError> /* RFC 8259 number 문법 검증 후 원문 보관.
                                                    to_vec가 그대로 출력([08] maxfeerate `0.00012000`) */ }
pub struct Object(Vec<(String, Value)>);   // 원문 순서 유지, 키 중복은 파싱 오류
impl Object { pub fn get(&self, key: &str) -> Option<&Value>; pub fn keys(&self) -> impl Iterator<Item=&str>;
              pub fn len(&self) -> usize;
              pub fn from_pairs(pairs: Vec<(String, Value)>) -> Option<Object> /* 순서 유지, 키 중복이면 None. yw-app 설정·meta 출력용 */ }
// Number::from_u64(n: u64) -> Number: 10진 원문(같은 용도)
pub fn parse(bytes: &[u8], limits: &Limits) -> Result<Value, ParseError>;
pub fn to_vec(value: &Value) -> Vec<u8>;   // 공백 없음, 객체는 삽입 순서, 문자열은 RFC 8259 최소 escape
pub enum ParseError { TooLarge, InvalidUtf8, Syntax { offset: usize }, DuplicateKey { offset: usize },
                      TooDeep, TooManyNodes, TooManyItems, LoneSurrogate { offset: usize },
                      TrailingData { offset: usize } }
```

거부: BOM, 제어 문자(U+0000–U+001F) 원문, 짝 없는 `\uD800–\uDFFF`, 앞자리 0(`01`), `+`, `NaN`/`Infinity`, 후행 쉼표, 최상위 뒤 데이터(공백 제외). 오류 `Display`는 입력 내용을 담지 않는다. 정수 접근자 시험([05] §10.2 R-J1에 포함): `1.0`은 `as_u64_allow_dot_zero` 통과·`as_u64` 실패, `1e0`·`1.00`·`-1`은 둘 다 실패, `18446744073709551616`은 둘 다 `None`.

`frame` 모듈: native messaging·pipe 공통 프레이밍(4바이트 LE 길이 + payload, `read_frame`/`write_frame`, 상한 1,048,576), API는 [05](05-browser.md) §7.3.

### 2.3a yw-platform 공개 API

플랫폼 중립 타입과 trait(2026-11-17: Android 이식 S1에서 yw-win `http`의 순수 타입과 yw-app `flow::evm::Clock`을 옮겨 만들었다. 그 전에는 각각 yw-win·yw-app에 있었다). 의존성 0, `#![forbid(unsafe_code)]`, `#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)]`. yw-core처럼 OS를 부르지 않는다: `crates/yw-platform/clippy.toml`은 yw-core의 것과 같다(§5.1).

- `http`: `HttpsUrl`, `LoopbackUrl`, `EndpointUrl`, `Timeouts`(+`total_ms`), `Response`, `HttpError`, 상한 상수(`MAX_URL_BYTES`, `MAX_REQUEST_BODY`, `MAX_RESPONSE_CAP`, `MAX_HEADER_VALUE`, `MAX_CONTENT_TYPE_BYTES`)와 헤더 규칙 `valid_header`, RPC 전송 이음매 `Transport` trait와 `HttpReply`(2026-11-17 S2: yw-app `rpc`에서 옮김). 시그니처와 규칙은 §7.4. 클라이언트(`Client`)는 플랫폼마다 따로 있고 `Transport`를 구현한다(Windows: yw-win `http`).
- `clock`: `pub trait Clock: Send + Sync { fn now_ms(&self) -> u64 /* 단조 ms */; fn now_unix_ms(&self) -> u64; fn sleep_ms(&self, ms: u64); }`. `flow::evm`(2026-11-17 S2 E2부터 yw-engine, 그 전 yw-app)이 다시 내보내고(`pub use yw_platform::Clock`) Windows 구현 `SystemClock`(yw-win `time::monotonic_ms`, `GetTickCount64`)은 yw-app `system_clock`에 남는다(2026-11-17 S2: 그 전에는 `flow::evm` 안에 있었고 `RpcWorker::production`이 이를 골랐다. 이제 `main.rs`가 `RpcWorker::new(…, Box::new(SystemClock), Limits::PRODUCTION)`으로 넘긴다; 2026-11-19 S4 B1a부터는 `App::new`가 만든 `SystemClock` 하나(`Wallet::clock`, `Arc<dyn Clock>`)를 `main.rs`가 RPC 작업자(`RpcWorker::new(…, Box::new(ArcClock(…)), …)`)·키 작업자(`WinKeyPlatform::deps(clock)`, `ArcClock`)·브라우저 디스패처(`BrowserUi::new(…, clock)`; 2026-11-21 S4 W1: 전에는 `BrowserUi::start(…, clock)`였고, 이제 `BrowserUi::new`(디스패처)와 셸의 `PipeHost::start`(읽기 작업자 4개와 파이프 서버)로 나뉘었다)에 함께 넘겨, App의 시각 읽기·`sim_received_ms`·사이트 기한이 한 기준을 쓴다. 전에는 각자 `SystemClock`을 가졌다(같은 `GetTickCount64` 기준이라 운영 동작은 같다). 시험은 `App::with_clock`으로 자기 시계를 주입한다). 운영 코드는 이 시계만 쓴다. `Instant` 기반 시계는 지역 경과 시간과 시험용이다. yw-app의 `monotonic_ms` 직접 호출을 `Clock`으로 바꾸는 일은 S2(엔진으로 옮기는 모듈)·S4(App)에서 한다(2026-11-19 S4 B1a·B1b에서 끝났다: `impl App`은 `self.clock`만 읽고, 운영 코드의 직접 읽기는 `system_clock.rs`와 셸 전용 `browser/server.rs`의 accept 실패 경고 제한뿐이다. 소스 검사 `app_time_reads_go_through_the_clock`).
- `files`(2026-11-25 A2-4a, [15](15-android.md) §5.1·§17 A2-4a): 지갑 데이터 폴더의 파일 이음매. `pub trait Files: Send`의 메서드는 `ensure_dir`, `reject_link`, `read_limited_no_follow(path, max)`, `write_new_synced`, `replace(from, to)`, `rename_no_replace`, `flush_dir`, `remove_file`, `exists`, `is_file`, `list_dir`(이름만, `OsString`)이고 오류는 경로 없는 `FsError { NotFound, Link, TooLarge, Os(u32), Io(io::ErrorKind) }`다. 파일을 건드리는 것은 구현뿐이다(Windows: yw-win `file::WinFiles`, §7.2; Android: yw-android, A2-4b). 이 trait 위의 저장 논리는 yw-engine `file_storage::FileStorage`(§2.3b). 앱 데이터의 `AppStore`(§2.3b, [15] §11.2 O-8)는 그대로 따로다 — `Files`는 지갑 세 파일과 그 `.prev`·임시·보관본의 저장에만 쓴다.
- `ws`(2026-11-17 S2: yw-app `walletconnect::worker::RelayLink`를 옮김): `pub trait WsLink: Send + Sync { fn send(&self, text: &str) -> bool; fn receive(&self) -> Option<String>; fn abort(&self); }` — 열린 텍스트 WebSocket(WalletConnect 릴레이 연결, [13](13-walletconnect.md) §4). yw-app `walletconnect::worker`는 `pub use yw_platform::ws::WsLink as RelayLink`로 같은 이름을 쓴다. Windows 구현은 yw-win `ws::WebSocket`(§7.4)이고, 연결을 여는 `WsConnector`(`RelayConnector` 구현)는 yw-app `app_walletconnect`에 있다. (2026-11-22 [15](15-android.md) §11.4 S4d E0c부터 yw-app `wc_platform.rs`; `app_walletconnect`의 지갑 코드는 2026-11-23 E1부터 yw-engine `wallet::app_walletconnect`.)

### 2.3b yw-engine 공개 모듈

플랫폼 셸(Windows yw-app, 나중의 Android)이 함께 쓰는 지갑 앱 로직([15](15-android.md) §3.1, §11.4 S2; 2026-11-17 E1에서 만들었다). 로컬 의존은 yw-core·yw-json·yw-platform뿐이고 yw-win·windows-sys에 닿지 않는다(§4.2 POLICY가 강제). `#![forbid(unsafe_code)]`. `crates/yw-engine/clippy.toml`은 파일·소켓·프로세스·벽시계·환경 변수 접근을 막는다(§5.1; 스레드와 `Instant`는 허용).

- `errors`(오류 코드와 문구 카탈로그 `yw_engine::errors::text`, [04](04-app-ui.md) §7), `text`(`Label`·식별자 규칙·JSON 도우미·한국어 조사), `network`(`NetworkId`), `logging`(로그 형식·수준 필터·`LogSink` 설치, §5.4; 파일 쓰기는 yw-app `log_file`), `yubikey`(`CardSource`와 카드 작업, PC/SC는 yw-app `card_pcsc`, [10](10-yubikey.md)), `wallet_files`(지갑 파일 이름·초기화 보고), `secure_field`(비밀 입력 버퍼, [04](04-app-ui.md) §4.2), `approval`(옛 yw-app `ui::approval`: 대기열·표시 재검사·`labels`; 하위 모듈 `interaction`(옛 `ui::interaction`), `text`(옛 `ui::approval_text`), `layout`(옛 `ui::text_layout`)), `catalogues`(이 crate의 문구 카탈로그 목록, [14](14-language.md) §2).
- 2026-11-17 S2 E2에서 더 옮긴 것: `settings`(설정 파일 형식·검증, [04](04-app-ui.md) §6), `apikeys`(`apikeys.dpapi` 평문 형식과 템플릿 URL; DPAPI 봉인과 entropy `APIKEYS_ENTROPY`는 yw-app `app`, 2026-11-20 S4 P1부터 yw-app `app_store`), `explorer`, `token_view`, `meta`(지갑 메타데이터, [02](02-core-keys-vault.md) §5), `hypercore`([11](11-hypercore.md)), `explain`([06](06-llm-explain.md); WinHTTP 전송은 yw-app `explain_transport`), `rpc`(공용 전송 규칙·`rpc::evm`, [04](04-app-ui.md) §1.9), `flow`(`flow::evm`, [03](03-evm.md)), `sol`([07](07-solana.md)), `btc`([08](08-bitcoin.md)), `zec`([12](12-zcash.md)), `received`(받은 거래 목록), `walletconnect`(작업자를 뺀 `engine`·`store`·`verify`·`qr_decode`, [13](13-walletconnect.md)), `badge`(옛 yw-app `ui::badge`, 체인 배지).
- 2026-11-17 S2 E3에서 더 옮긴 것: `browser`(봉투 v1·dApp 매개변수·디스패처·권한·읽기 작업자, [05](05-browser.md); named pipe 서버 `server.rs`는 yw-app), `walletconnect::worker`(릴레이 작업자와 그 단위 시험 `tests.rs`, [13](13-walletconnect.md)), `events`(작업자·UI 사이 사건 타입; Win32 메시지 번호는 yw-app `shell_msg`), `workers`(`key`·`rpc`·`journal`, [04](04-app-ui.md) §1.2; 키 작업자는 `workers::key::platform::KeyDeps`로 저장소·잠긴 슬롯·시계·카드 소스를 받는다), `approval::view`(옛 yw-app `ui::approval_view`, A01 내용 모델). `testkit`(`#[doc(hidden)]`, 늘 컴파일): yw-app 시험이 crate 경계 너머로 쓰는 시험 도우미 — `yubikey_wallet`(에뮬레이터 카드 두 장을 등록한 키 작업자). `cfg(test)`는 crate를 넘지 못하고 dev-dependency·feature는 고정이라 이렇게 둔다(`yw_core::yubikey::mock`과 같은 까닭). 운영 코드는 이 모듈을 부르지 않는다(yw-app `card_pcsc`의 소스 검사 `testkit_is_named_only_by_tests`). 이 검사와 `MockSource` 검사는 `source_roots()`가 고른 폴더(yw-app·yw-engine의 `src`)만 읽으므로, yw-engine에 의존하는 crate를 새로 만들면 그 `src`를 `source_roots()`에 더한다(2026-11-17 S2 E3 검토: 지금 yw-engine에 의존하는 crate는 yw-app뿐이다; [15] §11.4의 Android crate도 여기에 든다). 날 meta 사이드카를 쓰는 도우미는 두지 않는다(2026-11-17 소유자 결정; App 시험은 두 번째 vault 세션으로 봉인한다).
- 2026-11-18 S3 B1에서 더한 것([15](15-android.md) §11.4 S3): `cmd`(셸이 로직에 넘기는 입력 `Cmd`·누름 `Press`·목록 줄 `Row`·복사 표지 `CopyMark`; 컨트롤 id·창 핸들·픽셀·지갑 비밀 문자열을 담지 않는다), `effect`(로직이 셸에 바라는 일 `Effect`: 다시 그리기·편집 칸 쓰기·자격 정보 칸 비우기·한 번 타이머·비밀 아닌 복사, 결과는 `Cmd`로 돌아온다), `form`(평문 편집 칸 `EditField`(58개, 칸마다 읽기 한도 하나)·폼 상태 `FormState`·`FormSnapshot`, 자격 정보 칸 `CredField`(7개)와 누름과 함께 넘기는 지워지는 버퍼 `PressInput`). 모두 손으로 쓴 `Debug`로 이름·길이만 보이고(D28) yw-json 형식은 아직 없다. `Press::Legacy`(아직 옮기지 않은 컨트롤 id)·`Press::Enter`·`Cmd::Form`은 Windows 전용 과도기 항목이다(2026-11-18 S3 D3: `Press::Legacy`는 없앴다 — 모든 컨트롤이 묶음별 `Press`이고, 어느 컨트롤도 보내지 않는 id는 `Press`가 아니다). S3 D1에서 `form`에 클립보드 누름 입력 `ClipInput`(`PressInput.clip`; WalletConnect 연결 링크는 지워지는 문자열, `CF_DIB`는 Windows 전용 바이트)을 더했다. (2026-11-18 S3 끝: `cmd`는 `cmd/mod.rs`와 처리기 묶음마다 파일 하나(`core_screens`·`evm`·`sol`·`btc`·`yubikey` 등 21개)인 폴더이고, 묶음 enum은 `cmd`에서 다시 내보낸다. 이 세 모듈을 쓰는 셸 쪽 — id ↔ `Press` 표 `ui::cmd_table`, 효과 실행기 `app_effects`, `App::on_cmd`·`on_press` — 은 아직 yw-app에 있고 S4에서 `Wallet`과 함께 옮긴다, [15] §11.4. 2026-11-22 S4c W15: `on_cmd`·`on_press`는 yw-app의 `Wallet::on_cmd`·`Wallet::on_press`다.)
- 2026-11-19 S4 B3–B6에서 더한 것([15](15-android.md) §11.4 S4; 2026-11-20 S4a 끝 Z-a에 이 목록에 적음, 전에는 `approval/flow.rs`가 §2.1 트리에만 있었다): `approval::flow`(순수 승인 흐름 판단 `status_action`·`session_deadline`·`connect_gate_count`·`bar_facts`, 창 ↔ 흐름 형식 `ShownId`·`ApprovalInput`·`ApprovalSignal`·`ApprovalEffect`·`OpenOutcome`; 이름은 같지만 송금 흐름 `flow`와 다른 모듈이다), `cmd`의 `Cmd::Approval(ApprovalInput)`·`Cmd::ApprovalOpened { shown, outcome, wide }`, `effect`의 `Effect::Approval(ApprovalEffect)`. 모두 비밀이 없고 `Debug`는 번호·플래그·이름만 보인다. 보이는 승인의 흐름 상태 `ApprovalFlow`는 yw-app 형식(`QueuedItem`·`ConnectState`)을 담아 S4d E1까지 yw-app `approval_flow.rs`에 있다. (2026-11-23 S4d E1에 그 형식들과 함께 yw-engine `wallet/approval_flow.rs`로 옮겼다.)
- 2026-11-20 S4 P1에서 더한 것([15](15-android.md) §11.2·§11.4 S4, 주인 결정 O-8): `app_store`(앱 데이터 폴더 trait `AppStore` — `settings.json` 쓰기, 봉인한 API 키 읽기·쓰기(`SealedRead`, 평문은 `Zeroizing`), `vault.ywv` 세대·기록 시각, `.prev` 있음, 초기화 후보 — 와 평문 해석 `load_sealed_keys`). Windows 구현은 yw-app `app_store::WinAppStore`(같은 `yw_win::file`·`dpapi` 호출과 `APIKEYS_ENTROPY`). 결과에 경로가 없고 `Debug`는 바이트·경로를 보이지 않는다.
- 2026-11-20 S4 P2에서 더한 것([15](15-android.md) §11.2·§11.4 S4, 주인 결정 O-8): `services`(선택 네트워크 작업자가 시작할 때 쓰는 플랫폼 공장 묶음 `Services` — LLM 전송 공장 `llm: LlmFactory`(`Arc<dyn Fn(&EndpointUrl) -> Option<Box<dyn LlmTransport>> + Send + Sync>`, 작업자 시작과 연결 테스트가 부름), WalletConnect 릴레이의 플랫폼 부분 `walletconnect: Option<Box<dyn WcPlatform>>`(`connector`·`verify_http`·`p256`), 릴레이 UA의 플랫폼 낱말 `ua_platform`). Windows 값은 yw-app `app::windows_services`(`explain_transport::llm_factory`, `app_walletconnect::WinWcPlatform`(2026-11-22 S4d E0c부터 `wc_platform::WinWcPlatform`), `"windows"`)이고 전과 같은 `WinHTTP`·WebSocket·CNG 호출을 같은 때에 한다. 만들 때는 아무것도 열지 않으며 `Debug`는 있는 부분과 플랫폼 낱말만 보인다.
- 2026-11-20 S4 P3에서 더한 것([15](15-android.md) §11.2·§11.4 S4, [04] §2.14): `effect`에 셸이 여는 링크·폴더 `Effect::OpenUrl { url, which }`·`Effect::OpenFolder(Folder)`(`Folder::{Data, Logs, Extension}`, 경로는 셸이 정한다), `cmd`에 그 답 `Cmd::Opened { ok, which }`·`Cmd::FolderMissing`과 링크 표지 `LinkTarget`(`Explorer { net, host }`). `Debug`는 URL·호스트의 길이만 보인다. Windows 실행기 `app_effects`만 `app_explorer::Launcher`(2026-11-22 S4d E0c부터 `explorer_launcher::Launcher`; `explorer.exe`, 단위 테스트 빌드는 기록)를 부른다.
- 2026-11-20 S4 P4에서 더한 것([15](15-android.md) §11.4 S4, [04] §1.3·§1.7): `effect`에 주 창 효과 `Effect::Reveal(RevealTarget)`(`RevealTarget::{Press, Cred}` — 누름이나 가려진 칸, 컨트롤 id 아님)·`RaiseMain`·`ScreenLeaving { overlay_opens, changes }`·`ScreenEntered { back, overlay }`·`OverlayClosedInPlace`·`TabTop`·`ScrollMemoryClear`·`ReleaseHold`. 답은 없다. `Debug`는 이름과 깃발만 보인다. Windows 실행기 `app_effects`가 전에 처리기에 있던 코드(`app_scroll`의 스크롤 기억, `App::reveal_id`, `App::raise_main`, 캡처 풀기)를 그 자리에서 돌린다. `Press::Enter`/`Back`이 누르는 컨트롤은 셸(`App::on_command` 뒤의 `enter_key`·`escape_key`)이 정한다. (2026-11-20 S4 P10a) 스크롤 효과는 읽을 것을 싣는다: `ScreenLeaving { overlay_opens, left }`·`ScreenEntered { at }`·`TabTop { left }`(`yw_engine::screen`의 `ScrollPlace`·`EnteredAt`); 전에는 `{ overlay_opens, changes }`·`{ back, overlay }`·깃발 없음이었다.
- 2026-11-20 S4 P6에서 더한 것([15](15-android.md) §11.4 S4, [04](04-app-ui.md) §2.6·§2.21): `cmd`의 복사 표지 `CopyMark`에 `band: Option<CopyBand>`(`CopyBand::{ExtensionPath, ExtensionsUrl, ReownAddress}` — 설정 단계 복사가 컨트롤 옆 표시 대신 내는 안내 띠의 이름; 글은 셸 카탈로그에 있다). 복사 결과 `Cmd::CopyDone`이 띠를 정하므로 처리기가 복사 바로 뒤 결과를 읽지 않는다. `Debug`는 단계 이름만 보인다. yw-app의 마지막 명령·열린 계정 드롭다운·복사 표지는 컨트롤 id 대신 `Press`를 가진다(그릴 때 `ui::cmd_table::id_of`).
- 2026-11-20 S4 P7a1에서 더한 것([15](15-android.md) §11.4 S4, [04](04-app-ui.md) §4.5, [14](14-language.md) §2): `secret`(비밀 창 W01–W12의 종류 `SecretKind`·`CardSecretKind`와 흐름 단계 `SecretStep` — yw-app `ui::secret`에서 옮김, 창 크기(DIP)는 yw-app `ui::secret::window_size`에 남는다 — 비밀 창 문구 카탈로그 `secret::text`(yw-app `ui::secret_text`에서 옮김, 문구는 그대로), 창 효과 `SecretEffect::{OpenInput, Close}`). `effect`에 `Effect::Secret(SecretEffect)`, `cmd`에 그 답 `Cmd::SecretOpened { serial, outcome }`(승인 창과 같은 `OpenOutcome`). 비밀 텍스트는 어디에도 없고 `Debug`는 번호·창 id·표지만 보인다. 창의 용도(yw-app `app::Purpose`)와 그것을 든 세션(yw-app `secret_session::SecretSession`)은 지갑 상태가 옮겨질 때(S4d)까지 yw-app에 있다. (2026-11-23 S4d E1: 둘 다 지갑과 함께 yw-engine으로 옮겼다 — `wallet::Purpose`, `wallet::secret_session::{SecretSession, SecretAction}`.)
- 2026-11-20 S4 P7b에서 더한 것([15](15-android.md) §11.4 S4, [04](04-app-ui.md) §4.5·§5.3): `secret`에 `SecretEffect::{OpenDisplay, Form, ClearClip}`과 양식 조작 `SecretFormOp`(7가지, 비밀 없음, `Debug`는 이름·길이만), `effect`에 `Effect::AwaitKeyLock { before, ms }`(잠금의 `Suspend` 대기, 비평 A-2). 표시할 비밀(yw-app `ui::secret::DisplaySecret`, 2026-11-22 S4d E0a부터 `yw_engine::secret::DisplaySecret`)은 효과·명령에 없고, 셸이 창의 캡처 제외를 확인한 뒤 꺼낼 때까지 yw-app 세션(`secret_session::SecretSession`)이 든다(세션이 끝나면 함께 지워진다).
- 2026-11-20 S4 P5에서 더한 것([15](15-android.md) §11.4 S4, [13] §6): `form`에 이미지 파일 누름 입력 `ImageInput`(`NoPath`·`Refused`·`Unreadable`·`Pixels { width, height, pixels }`, 픽셀은 지워지는 버퍼)과 `PressInput::with_image`/`take_image`(`PressInput.image`). `ClipInput::WinDib`은 지워지는 버퍼(`Zeroizing<Vec<u8>>`)가 되었다(전에는 `Vec<u8>`). `Debug`는 변형 이름과 크기·길이만 보인다. 파일 검사와 GDI+ 풀기는 셸 `ui::cmd_table::capture`가 누를 때 한다.
- 2026-11-21 S4 W1에서 더한 것([15](15-android.md) §11.4 S4, [04](04-app-ui.md) §2.20): `cmd`에 S22 길게 누르기 영역의 `Cmd::HoldBegin { now_ms }`(셸이 누른 영역을 찾아 잡았다; `now_ms`는 메시지가 왔을 때 셸이 읽은 단조 시각, 전과 같은 한 번 읽기)와 `Cmd::HoldEnd`(뗐거나 영역을 벗어났다). 영역은 `Press`가 아니다(S3 D3). 로직은 2초 게이트(`ResetUi.gate`)만 갖고, 영역의 컨트롤 id는 셸(`App::reset_hold`)에 있다. `Debug`는 이름과 시각만 보인다.
- 2026-11-21 S4 W2에서 더한 것([15](15-android.md) §11.4 S4, [04](04-app-ui.md) §1.3): `cmd`에 `Cmd::FieldShown { field, text: Option<Zeroizing<String>> }` — 셸이 `Effect::SetField`·`ClearField`를 적용한 뒤 그 일반 칸 하나가 보이는 글(`None`: 그런 칸이 없다)을 실행기의 답으로 논리에 넘기고, 논리가 폼 상태의 그 칸에 쓴다. `Cmd::Form`과 함께 Windows 과도기(S5에서 사라진다)이고, 전에는 실행기가 폼 상태에 직접 썼다. `Debug`는 칸 이름과 길이만 보인다.
- 2026-11-21 S4 W3에서 더한 것([15](15-android.md) §11.4 S4, [04](04-app-ui.md) §1.3·§2.6): `cmd`에 `Cmd::MainHidden(bool)` — 주 창이 숨겨지거나 최소화됨(`true`), 보이거나 복원됨(`false`). 주기적 잔액·HyperCore·받은 내역 읽기를 멈추는 지갑의 거울이고, Windows 셸은 값이 바뀌었을 때만 보낸다(창이 없으면 숨김이 아니다). 전에는 논리가 창을 직접 읽었다. `Debug`는 이름과 값만 보인다.
- 2026-11-21 S4 W4에서 더한 것([15](15-android.md) §11.4 S4, [04](04-app-ui.md) §1.3): `effect`에 `Effect::ScrollTop` — 화면은 그대로 두고 주 화면의 스크롤 위치만 맨 위로(S14 줄 `편집`; 기억한 위치·휠 미끄러짐은 그대로, 답 없음). 전에는 `App::on_book_row`가 셸의 위치를 직접 썼다. `Debug`는 이름만 보인다. (2026-11-21 주인 결정: 이 변형을 받아들였다 — 사전 조사가 주인 승인을 요구한 `Effect` 확장인데 W4가 승인 전에 더했으므로 [15] §18 20으로 물었고, S4c 둘째 묶음에서 닫았다.)
- 2026-11-22 S4 W14a에서 더한 것([15](15-android.md) §11.4 S4, [04](04-app-ui.md) §1.3·§3.5): `approval::flow::ApprovalEffect`에 `RepaintAi { shown, body_only }` — AI 설명 패널의 상태가 바뀌면 AI 본문과 승인 창을, 요청이 기다리는 동안 1초마다 AI 본문만 다시 그리게 한다(답 없음). 전에는 AI 설명의 흐름 fn `ai_after`·`ai_tick`이 창을 직접 무효화했다. `Debug`는 번호·플래그만 보인다. (주인 상시 결정(2026-11-21): 권고안 — 사전 조사가 `Effect` 확장에 주인 승인을 요구하므로 [15] §18 23에 적고 닫았다.)
- 2026-11-22 S4c W15에서 더한 것([15](15-android.md) §11.4 S4·§18 25, [04](04-app-ui.md) §1.3·§5.1; 2026-11-22 S4c 끝 Z-c에 이 목록에 적음, 전에는 W15가 [04] §1.3에만 적었다): `cmd`에 셸의 평범한 자료 진입 `Cmd::Activate`(두 번째 실행, Windows `WM_YW_ACTIVATE`), `Cmd::Input`(앱 창의 키·버튼 입력, 유휴 시계)과 `Cmd::Tick { now_ms, part: TickPart }`(주 타이머의 지갑 몫 하나, `TickPart::{Idle, Wait, ResetHold, Copied, Evm, HyperCore, Sol, Btc, Zec, Received, ReadsDue}`; 셸이 몫마다 보내고 몫마다 비운다). 잠금·종료·작업자 사건은 `Cmd`가 아니다 — 잠금과 종료는 지갑 절반과 셸 합성이고, 작업자 사건은 비밀이 실릴 수 있어 yw-app의 형식 있는 진입 `Wallet::worker_event`로 들어간다. `Debug`는 이름, 시각과 몫만 보인다.
- 2026-11-22 S4d E0a에서 옮긴 것([15](15-android.md) §11.4 S4, [14](14-language.md) §5): 지갑 코드가 yw-app 셸 파일에서 가져다 쓰던 타입·문구·순수 도우미가 엔진으로 왔다(뜻은 그대로). `screen`에 띠 색조 `Tone`과 꼬리표 문구(색은 yw-app `ui::main_window::tone_colors`에 남는다), 받기 QR 선택 `EvmQrKind`와 `evm_payload`·`evm_receive_payload`(`qrcodegen` 부호화·그리기는 yw-app `ui::qr`; 2026-11-24 S5-2부터 부호화는 `screen::qr`), 지우는 계정 블록의 자료 `RemovedAccount`·`LastBalance`, 계정 출처 `AccountSource`와 `evm_card_role`·`sol_card_role`·`btc_card_role`·출처 문구, EVM 활동 줄 `ActivityRowView`, 주 타이머 주기 `MAIN_TIMER_MS`(전에는 yw-app `shell_msg`)와 새 카탈로그 `screen::text`. `secret`에 W08·S22의 2초 누르기 `HoldGate`·`BACKUP_ACK_HOLD_MS`, W08/W09가 보일 비밀의 그릇 `DisplaySecret`(`Debug`는 `[REDACTED]`, 효과·`Cmd`에는 들지 않는다)과 T-BACKUP-FAIL `backup_retry_text`. `meta`에 `rollback_text`, `wallet_files`에 초기화 폴더 시각 `stamp`, `text`에 4자 묶음 `grouped`, `badge`에 `custom_chain_badge`, `approval::flow`에 `is_release`, `explain::config`에 `DraftNotes`. 제출 값 `Submission`은 S4d E1까지 yw-app `ui::secret`에 남는다(얼린 도우미가 그 경로를 부른다). (E1에 `yw_engine::secret::Submission`으로 옮겼다.)
- 2026-11-23 S4d E0b–E4에서 더한 것([15](15-android.md) §11.4 S4·§18 27·28, 계획 D-22; 2026-11-23 S4 끝 Z-d에 이 목록에 적음): `wallet` — 지갑 상태 `Wallet`과 그 형(`AppMode`·`Screen`·`Purpose` 등), 처리기 묶음 `wallet::app_*`, 승인 흐름의 반쪽 `wallet::app_approval`, 게이트를 쓰는 유일한 곳 `wallet::approval_flow::ApprovalFlow`, 비밀 세션 `wallet::secret_session`, 잠금 판단 `wallet::lock`, 지갑 문구 `wallet::text`(E1에 yw-app에서 옮김; 창 반쪽과 셸은 yw-app). 가시성: 셸·렌더가 읽는 것은 `pub`, yw-app 시험만 부르는 지갑 단계와 필드는 `pub(crate)`이고 시험은 `testkit`의 시험 트레이트로 닿는다(2026-11-23 S4d 마지막 검토, [15] §18 28·31: 전에는 `#[doc(hidden)] pub`이었다 — 남은 `#[doc(hidden)] pub`은 얼어 있는 시험이 필드로 쓰는 `rpc_tx`·`lock_epoch`·`last_press`, 디버그 검사의 `cred_misses`·`take_cred_log`·`cred_fingerprint`, 문구 상수·순수 fn·`AfterOpen`이다. 2026-11-23 S5-0, [15] §18 31 (가): `rpc_tx`·`lock_epoch`·`last_press`도 `pub(crate)`이고 시험은 `WalletTestExt::{set_rpc_tx, lock_epoch, last_press}`로 닿는다; 디버그 검사의 셋은 셸의 `cred_check`가 읽어 `pub`으로 남고, 문구 상수·순수 fn·`AfterOpen`은 S5-5에서 좁힌다), 동의·비밀 단계(`card_begin`·`dispatch_evm_sign`·`*_consumed`·`consume_and_sign`·`take_display_secret`, 2026-11-23 마지막 검토부터 `Approved` 없이 동의·누르기를 끝내는 `connect_approved`·`chain_connect_approved`·`reset_execute`·`mn_hold_complete`·`yk_hold_complete`·`yk_open_card_secret` 등)와 `Approved`·`ApprovalStore`·PIN을 쥔 자리, 비밀 세션·가져오기·백업 확인 버퍼는 크레이트 안(`pub(crate)`·비공개)이다. 셸이 쓰는 지갑 API: `Wallet::new`, 진입 `on_cmd`·`worker_event`·`on_secret_action`·`on_rpc_json_read`, 대기열 `next_effect`·`queued_effects`, 표시 비밀 넘김 `hand_display_secret(serial, DisplayCheck)`과 그 앞의 확인 `secret_unshown`(2026-11-24 S5-1, [15] §18 30 (나): 넘김은 `open_display_window(host, …)`와 셸 트레이트 `secret::DisplayHost`(`make`·`fill_and_show`)이고 그 안에서 확인한다; 비밀을 돌려주는 `pub` fn·트레이트 메서드는 없다), 잠금·종료의 지갑 절반, 그리고 `SHELL_WALLET_CALLS`에 까닭과 함께 적힌 이름 있는 단계. `probe`(문서 숨김, E0b): 지갑 코드의 시험 관찰점(종류·플래그·개수만), 받는 쪽은 yw-app 시험 이음새만 단다(`the_probe_is_installed_only_by_tests`). `testkit`(E1·E2): yw-app 시험이 크레이트 안 단계에 닿는 `WalletTestExt`·`FlowTestExt`·`SessionTestExt`·`CardStepTestExt`(2026-11-23 마지막 검토)·`StoreProbe`·`pending_dapp_sign`·`secret_session`과 두 응답 일정의 `RecordingShell`(`Schedule`, `ShellHost`) — 늘 컴파일되는 `pub`이라 운영 코드는 원천 검사 `testkit_is_named_only_by_tests`와 S7 `approval_capability_is_engine_only`가 막는다. (2026-11-23 S5-0, [15] §18 31 (다): 두 원천 검사는 yw-app·yw-engine만이 아니라 `crates/` 아래 모든 크레이트에서 엔진 없는 목록 `NO_ENGINE_CRATES`(yw-core, yw-host, yw-json, yw-platform, yw-win)만 빼고 읽고, S7은 yw-engine 밖의 모든 크레이트를 셸 코드로 본다; `every_engine_dependent_crate_is_scanned`가 그 목록의 크레이트가 어느 의존성 표에도 yw-engine을 적지 않았는지 확인하므로, 새 셸 크레이트는 더하는 날부터 검사된다. 2026-11-23 S5-0 검토: 루트 `[workspace] members`가 모두 `crates/<폴더>`여야 하고, 루트 `[workspace.dependencies]`가 yw-engine에 붙인 다른 키 이름도 yw-engine 의존으로 센다.)
- 2026-11-24 S5-3([15](15-android.md) §11.4 S5): `screen::facts::ScreenFacts::expected_extension_dir`가 `Option<String>`이 되었다(Windows의 답이 늘 그랬다). yw-app의 화면 코드는 셸에 `App::facts()`(`screen_facts::WinFacts`)로만 묻고, `yw_win`·파일·환경·셸 필드를 읽지 않는다(원천 검사 `render_asks_the_shell_only_through_facts`); S5-5에 엔진으로 옮길 준비다.
- 2026-11-24 S5-2에서 더한 것([15](15-android.md) §4.1·§11.3·§11.4 S5): `screen`이 폴더가 되었다(`screen.rs` → `screen/mod.rs`, 내용 그대로). `screen::model` — 중립 화면 모델: 항목 `Item`(Windows `ui::main_window::Item`의 종류마다 하나, 같은 내용; S22 누르기 영역 `Hold`는 id 없음)과 컨트롤 `Ctl`(무엇을 하는지 `Act::{Press, Field, Cred}` — 컨트롤 id·창 핸들·픽셀·비밀 문자열 없음, 자격 정보 칸은 빈 글; 종류 `CtlKind`, 버튼 모양 `Style`, 그림 `Face`, 기호 `GLYPH_*`; 만드는 함수는 Windows와 같은 이름), `screen::facts` — 화면이 셸에 묻는 읽기 전용 사실 trait `ScreenFacts`(현지 시각, 데이터 폴더, `rpc.json` 있음, 확장 폴더, 파이프 상태 `PipeStatus`, 버전 줄, 플래그)와 좁히기만 하는 `PlatformFlags`(`secret_copy`·`secret_word_paste`·`rpc_json_import`·`browser_extension`·`open_folders`; `WINDOWS`는 모두 켬, 승인 게이트는 읽지 않는다), `screen::address` — 주소 강조 구간(`address_kind`·`whole_address`·`address_with_notes`·`address_spans`·`own_address_spans`·`AddressKind`·`OWN_ADDRESS_ENDS`, yw-app `ui::theme`에서 그대로 옮김; GDI 그리기 `paint_spans`는 yw-app), `screen::qr` — 받기 QR의 모듈 행렬 `QrMatrix`와 `encode`(`qrcodegen` ECC Medium, yw-app `ui::qr::encode`에서 옮김; 레이아웃·그리기는 yw-app `ui::qr`), `cmd::Press::without_check`·`same_control`(체크 상태를 뺀 같은 컨트롤 비교). yw-app `ui::lower`가 모델을 `main_window::Item`으로 한 대 한으로 내린다(id는 `cmd_table`의 표, 디버그 수 `press_mismatch`); 화면 코드는 S5-4까지 Windows 목록을 그대로 만든다. 디코더 왕복 시험은 `walletconnect::qr_round_trip`(시험 전용)으로 돌아왔다.
- 2026-11-24 S5-4에서 더한 것([15](15-android.md) §11.3·§11.4 S5): 화면 코드가 이 모델을 만들고 컨트롤 id 대신 누름(`Press`)과 편집 칸(`EditField`/`CredField`)을 적는다. 가족 누름은 `From`으로 `Act`와 `Press`가 되고(`Ctl::button(CorePress::Lock, …)`), `screen::model::mark_copied`·`disable_receive`는 복사한 컨트롤과 받기 컨트롤을 누름으로 찾는다(`Ctl::sends`, `Press::is_receive_gated`; 복사 표시의 문구 셋은 새 카탈로그 `screen::model::text`, yw-app `ui::main_window::text`에서 옮김). `screen::rows` — 목록마다 컨트롤로 그리는 줄의 한계(누름이 갖는 `Row`의 범위; Windows에서는 그 누름의 컨트롤 id 범위와 같은 수, yw-app 표 시험 `screen_rows_are_the_id_ranges`). `wallet::app_yubikey`의 `pgp_press`, `manage::{reslot_press, preset_press}`, `connect::choice_press` — 선택 라디오의 누름(`pgp_of`·`reslot_of`·`preset_of`·`choice_of`의 역). yw-app `ui/screens_*.rs`의 `ids` 모듈만 컨트롤 id를 적고(id 표 `fee_ids`·`fee_choice_of`·`esplora_ids`는 `screens_btc::ids`로 옮김), 셸의 `is_picker_button`은 `ui::cmd_table`로 옮겼다.
- 2026-11-24 S5-5에서 더한 것([15](15-android.md) §11.2·§11.3·§11.4 S5): `screen::build`(크레이트 안) — 화면 빌더. yw-app의 렌더 파일(`ui/screens*.rs`·`ui/removed.rs`)에서 몸통 그대로(경로만) 옮긴 `impl Screen<'_>` 블록과 그 도우미·문구로, 읽기 전용 보기 `Screen`(`&Wallet`과 셸의 `facts()`, `Deref<Target = Wallet>`)의 메서드다. 진입은 `Wallet::screen(&self, facts) -> Vec<screen::model::Item>` 하나(yw-app `App::items`가 내린다). `screen::extension`(S23의 `ExtensionStatus`·문구·`CHROME_EXTENSIONS_URL`, yw-app `app_extension`에서)과 `screen::qr::text`(받기 안내, yw-app `ui::qr`에서; 2026-11-24 S5-5 검토부터 `CHROME_EXTENSIONS_URL` 밖은 `pub(crate)`이고 시험은 `testkit::screen`으로 닿는다). 빌더의 카탈로그는 엔진 경로로 등록한다([14] §5). yw-app 시험은 빌더를 `testkit::screen`·`testkit::ScreenTestExt`로만 부른다. 렌더 전용이던 지갑의 `pub` 함수 114개·필드 5개와 [15] §18 31 (ㄷ)의 시험 전용 항목은 `pub(crate)`가 되었다(남는 것은 yw-app `s4_results::ENGINE_PUB_FOR_SHELL`).
- 2026-11-24 S5-6에서 바꾼 것([15](15-android.md) §11.3·§11.4 S5·§18 36, [04](04-app-ui.md) §1.3): `cmd`의 Windows 과도기 답 `Cmd::Form(FormSnapshot)`과 `Cmd::FieldShown`이 없어지고(`form::FormSnapshot`, `FormState::replace`도) 그리기의 답 `Cmd::Rendered { focus: Option<EditField> }`가 생겼다(`Debug`는 포커스 칸 이름만). `form`에 크레이트 안 `FormSync`·`FormPlan`(일반 칸이 보이는 글과 그린·만든 모델의 계획; `Debug`는 칸 이름·길이·수만)이 더해졌고 `Wallet`에 `form_sync`(크레이트 안) 필드가 생겼다. `Wallet::next_effect`는 꺼내는 필드 쓰기를 폼 상태에 풀고, `Wallet::screen`은 만든 모델의 계획을 그 한 칸에 둔다. 새 공개 항목은 `Cmd::Rendered`뿐이다.
- 2026-11-24 S5-1·S5-7–S5-10에서 더한 것([15](15-android.md) §11.4 S5·§18 30·37–39; 2026-11-24 S5 끝 Z-e에 이 목록에 적음, 전에는 [15]·[04](04-app-ui.md)의 메모에만 있었다): `secret`에 표시 창의 셸 트레이트 `DisplayHost`(`make` → `DisplayMade::{Verified, Unverified}`, `flags`, `fill_and_show(serial, window, form)`; S5-1, S5-8)와 그것을 부르는 `Wallet::open_display_window(host, …)`, 중립 입력 `secret::input`(`SecretKey`·`SecretPointer`·`SecretTarget`·`SecretButton`, S5-7; `SecretKey::Char`의 `Debug`는 단위를 보이지 않는다), 비밀 창의 입력 상태 기계 `secret::form`(`SecretForm`·`FormAction`·`WordMark`·`ButtonLabels`, 읽기 전용 보기 `SecretView`·`FieldView` — `Debug`는 창 번호만; 표시 창의 양식은 크레이트 안 `SecretForm::display`로 `open_display_window`만 만든다; S5-8). `cmd`에 셸 단계 `cmd::shell`(`Cmd::Main(MainStep)`·`Cmd::Platform(PlatformNote)`·`Cmd::SecretClip(ClipNote)`, `PlatformNote`의 `Debug`는 수와 유무만)과 `Cmd::RpcJsonDeleted`, 형식 있는 진입 `Wallet::copy_extension_path`(S5-9). `approval::flow`에 `ApprovalSignal::{AiExpand, AiPaint, TimerTail}`과 `ApprovalEffect::AiToggled { shown }`(S5-10). `testkit`에 `SecretFormTestExt`(S5-8)와 `form_keep_rule`(S5-6 검토). 없어진 것: `Wallet::hand_display_secret`·`DisplayCheck`(S5-1), `Cmd::Form`·`Cmd::FieldShown`·`form::FormSnapshot`(S5-6). S5 끝에 새 셸 크레이트(Android)가 구현하는 엔진 trait은 `screen::facts::ScreenFacts`·`secret::DisplayHost`와 S4의 `app_store::AppStore`·`workers::key::platform::{KeyPlatform, WalletStore}`·`yubikey::CardSource`·`logging::LogSink`이고, 주입하는 것은 `services::Services`다.
- 2026-11-25 A2-4a에서 더한 것([15](15-android.md) §5.1·§11.2·§17 A2-4a, [02](02-core-keys-vault.md) §6.2): `file_storage` — 지갑 데이터 폴더의 저장 `FileStorage<F: yw_platform::files::Files>`(`VaultStorage`와 키 작업자의 `WalletStore`: §6.2의 커밋 1–6단계, `.prev` 돌리기, 격리·보관본·`.prev` 되살리기, 링크 거부). yw-app `store::FileStorage`의 논리를 파일 호출만 `Files`로 바꿔 옮겼다(Windows는 yw-win `WinFiles`, §7.2 — 같은 함수를 같은 차례로 부른다). `commit_with_steps(kind, expected, bytes, after_step)`는 단계 k마다 `after_step(k)`를 불러 그 오류로 멈춘다: `VaultStorage::commit`은 `|_| Ok(())`를 주고, yw-app의 겉 타입 `store::FileStorage`는 시험 빌드에서만 V-FS 중단 지점을 준다([09](09-testing.md) §4.1) — 운영 저장소에 중단 지점 상태를 두지 않는다. 기기 키 감쌈([15] §5.2)과 Android `Files`는 A2-4b, 지갑 초기화의 파일 옮기기(`store::reset`)는 yw-app에 남는다.
- 2026-11-25 A2-5에서 더한 것([15](15-android.md) §1.1·§8.2·§17 A2-5): `protection` — Android의 보호 등급 `Tier`(API 레벨로), 경고 띠 `Band`(시험용 빌드·약한 보호·디버깅)와 그 판단 `bands`(셸이 넘긴 `DeviceFacts`와 시각으로; 시계·OS를 읽지 않음), 문구 카탈로그 `protection::text`([14](14-language.md) §5). Windows는 쓰지 않는다. 그리고 `logging::fatal_line`(패닉 줄과 같은 길의 다른 치명적 끝 줄; `panic_line`은 이것을 거쳐 같은 바이트를 쓴다).
- 2026-11-25 A2-6에서 더한 것([15](15-android.md) §3.2·§11.3·§18 8): `wire` — Android 셸의 전선 형식. 화면 모델을 yw-json으로 적는 `wire::model`(`Drawn`: 판 번호와 칸 번호별 컨트롤, `encode_model`; 누름·필드는 엔진에만 남고 Java에는 칸 번호만 간다)과 입력 해독 `decode_input`(`Input`: 누름·일반 칸 글·그리기 답·수명·틱·타이머·복사 답, 엄격한 yw-json, 16 KiB까지), 지갑 쪽 `wallet::app_wire`(`Wallet::draw`·`drawn`·`on_input`: 판이 다르거나 새 판이 대기 중이면 버리고, 누른 컨트롤이 든 항목이 지금 상태로 다시 만든 것과 같을 때만 받는다). `Cmd::Approval`의 복호기는 없다(원천 검사 `the_wire_has_no_approval_decoder`). Windows는 쓰지 않는다.
- 옮기는 중의 겉면(transitional facade): yw-app `lib.rs`는 `pub use yw_engine::{errors, logging, network, text, wallet_files, yubikey};`, `ui/mod.rs`는 `pub use yw_engine::approval; pub use yw_engine::approval::{interaction, layout as text_layout, text as approval_text}; pub use yw_engine::secure_field;`로 옛 `crate::…` 경로를 그대로 둔다. E2는 `lib.rs`에 `pub use yw_engine::{apikeys, btc, explain, explorer, flow, hypercore, meta, received, rpc, settings, sol, token_view, zec};`, `ui/mod.rs`에 `pub use yw_engine::badge;`를 더했다. E3는 `lib.rs`에 `pub use yw_engine::{events, walletconnect, workers};`, `ui/mod.rs`에 `pub use yw_engine::approval::view as approval_view;`를 더했고, `browser/mod.rs`는 `pub use yw_engine::browser::*; pub mod server;`인 겉면 모듈이다(`server.rs`의 `super::` 경로가 그대로 풀린다). E2–E3 사이에는 `walletconnect/mod.rs`도 `pub use yw_engine::walletconnect::*; pub mod worker;`인 겉면 모듈이었다. 시험 시계 `StdClock`(`cfg(test)`)은 두 사용처(디스패처·작업자 시험)와 함께 yw-engine `browser`에 있고, 벽시계는 고정한 날(2026-11-17T00:00:00Z)에 지난 시간을 더한 값이다(E3: 그 전에는 `SystemTime::now()`, §5.1 엔진 clippy가 막는다). S4에서 겉면을 없앤다(2026-11-18 S3 끝: 처음에는 "S3–S4에서"였다. S3은 겉면을 그대로 두었다 — 재수출을 더하지도 빼지도 않았고, S3 코드는 `yw_engine::{cmd, effect, form}`을 직접 부른다). (2026-11-23 S4d E3a: yw-app `src`는 겉면을 더 쓰지 않고 `yw_engine::…`(`crate::ui::text_layout` → `yw_engine::approval::layout`, `crate::browser::…` → `yw_engine::browser::…` 등)를 직접 부른다. 남은 사용처는 F-A에 얼린 시험의 몸체(`frozen-tests.txt`, 바뀌지 않음)와 `tests/`뿐이고, 겉면 모듈과 `tests/`의 경로는 E3b가 줄인다. 그 전에는 yw-app 코드 대부분이 옛 경로를 썼다.) (2026-11-23 S4d E3b: `tests/`(통합 시험)와 바이너리 `src/main.rs`도 `yw_engine::…`를 직접 부르고, 겉면은 F-A에 얼린 시험 몸체가 부르는 항목만 남았다 — `lib.rs`의 `#[doc(hidden)] pub use yw_engine::{btc, errors, events, meta, workers};`(`tests/btc_app_flow.rs`와 `app/tests/chain_sites.rs`의 A-4 시험)와 `#[cfg(test)] pub(crate) use yw_engine::{flow, network, sol, yubikey};`(A-4 시험만), `ui/mod.rs`의 `#[doc(hidden)]` `approval`·`approval_view`. `browser/mod.rs`는 다시 내보내지 않고 `pub mod server;`만 둔다. 소스 검사 `the_kept_facade_is_named_only_by_frozen_tests`(`app/tests/s4_results.rs`)가 얼린 시험 몸체 밖의 사용과 쓰이지 않는 항목을 막는다. 남은 항목은 S4 얼림이 끝난 뒤 첫 커밋에서 없앤다. 2026-11-23 E3b 검토: 이 검사는 `ui::` 바로 뒤의 `{ … }` 묶음과 묶음 안의 묶음도 읽고(그 전에는 `use yw_app::ui::{approval::…};`를 놓쳤다), 얼린 시험을 이름만이 아니라 (지금 파일, fn) 쌍으로 맞추며(F-A 경로 `app_chain_sites.rs`의 A-4 시험은 W0부터 `app/tests/chain_sites.rs`), 남은 항목마다 꼴(`#[doc(hidden)] pub` 또는 `#[cfg(test)] pub(crate)`)을 확인하고, yw-app `src`의 다른 공개 yw-engine 재수출은 목록 `OTHER_ENGINE_REEXPORTS`(E1의 시험 경로 shim과 `store`의 재설정 이름)만 허락한다.) (2026-11-23 S5-0, [15] §18 28: S4 얼림이 끝난 뒤 첫 커밋에서 남은 겉면 항목과 E1의 시험 경로 shim(`app.rs`의 `AppMode`·`Purpose`·`Wallet`·`TestState`, `lib.rs`의 `app_browser`·`app_btc`·`app_card`·`app_evm`·`app_sol_dapp` 모듈, `app_chain_sites.rs`의 glob)을 모두 없앴다. 얼린 시험 몸통은 `yw_engine::…`를 부르고, 검사는 `the_s2_facade_and_test_shims_are_gone`이 되어 어디서도 그 경로를 부르지 않고 `lib.rs`·`ui/mod.rs`가 yw-engine을 다시 내보내지 않으며 다른 공개 재수출은 `store`의 둘뿐임을 확인한다.)
- 단위 시험은 파일과 함께 옮겼다(`cargo test -p yw-engine`). 엔진만 쓰는 통합 시험도 `crates/yw-engine/tests/`에서 `yw_engine::` 경로로 돈다(2026-11-17 S2 T1: 그 전에는 yw-app `tests/`에서 겉면을 거쳐 돌았다). 공용 도우미 `tests/common/`·`tests/btc_support/`와 고정 파일 `tests/fixtures/`도 yw-engine에 있고, 그것을 쓰는 yw-app 통합 시험은 `#[path = "../../yw-engine/tests/common/mod.rs"] mod common;`처럼 그 파일을 포함한다(dev-dependency가 고정이라 시험 도우미 crate를 따로 두지 않는다). 도우미는 yw-engine·yw-core·yw-json·yw-platform 경로만 쓴다. 배치는 [09](09-testing.md) §2.1.

### 2.4 크레이트 의존 규칙 (검사 스크립트가 강제, §4.2)

| 크레이트 | 로컬 의존 | 외부 의존(직접) | 종류 |
|---|---|---|---|
| yw-core | yw-json | §3.3 단계 목록 | lib |
| yw-json | 없음 | 없음 | lib |
| yw-platform | 없음 | 없음 | lib |
| yw-engine | yw-core, yw-json, yw-platform | qrcodegen(2026-11-24 S5-2) | lib |
| yw-win | yw-platform | windows-sys | lib |
| yw-app | yw-core, yw-engine, yw-json, yw-platform, yw-win | 없음(2026-11-24 S5-2 전에는 qrcodegen; 이제 yw-engine을 거쳐서만) | bin (`#![windows_subsystem = "windows"]`) |
| yw-host | yw-json, yw-win (yw-win을 거쳐 yw-platform) | 없음 | bin (콘솔 서브시스템) |
| yw-android | yw-core, yw-engine, yw-json, yw-platform | Android 타깃에서만 libc(qrcodegen은 yw-engine을 거쳐서만) | cdylib `libyw.so` + rlib |

2026-11-24 A2-1([15](15-android.md) §3·§4.1, §18 41): yw-android 행을 더했다. 로컬 의존은 yw-engine과 같은 넷이며 yw-win에는 의존하지 않는다. 서드파티 직접 의존은 `[target.'cfg(target_os = "android")'.dependencies]`의 `libc`뿐이다. Windows(게이트)에서는 플랫폼 중립 도우미(`jni_table`, `slot_plan`)와 그 단위 시험만 컴파일되고, `unsafe`·libc·JNI가 있는 모듈은 `#[cfg(target_os = "android")]`이다. rlib은 그 도우미가 공개 항목으로 남아(쓰이지 않는 코드 경고 없이) Windows에서 시험되게 하려고 둔다.

2026-11-17: yw-platform 행을 더했다. 그 전에는 yw-win의 로컬 의존이 없었다. 2026-11-17 S2: yw-engine 행을 더했고 yw-app이 yw-engine에 의존한다. 2026-11-24 S5-2([15] §4.1): `qrcodegen`을 화면 모델의 QR과 함께 yw-app의 직접 의존에서 yw-engine의 직접 의존으로 옮겼다. yw-app은 yw-engine을 거쳐서만 쓰고, 직접 의존하면 검사가 실패한다(§4.2 `indirect`).

yw-app·yw-host는 창·OS 호출이 없는 로직을 `lib.rs`에 두고 `tests/`로 시험하며 `main.rs`는 진입만 한다([09](09-testing.md) §2.1). 모든 멤버: `[dev-dependencies]` 금지, `build.rs` 금지(예외: yw-app은 실행 파일 링크 인자만 출력하는 `build.rs`를 [04](04-app-ui.md)가 필요로 할 때 둘 수 있다. 허용되는 링크 인자는 manifest 포함(`/MANIFEST:EMBED`·`/MANIFESTINPUT:`)과 커밋된 Win32 리소스 파일 `crates/yw-app/icons/yw-app.res`(앱 아이콘, link.exe가 cvtres로 변환)뿐이다. `build.rs`는 무엇도 컴파일·생성·다운로드하지 않는다. `.res`는 `scripts/make-icons.mjs`가 만들고 check.ps1 icons 단계가 커밋본과 같은지 확인한다).

---

## 3. Cargo 설정과 의존성

### 3.1 루트 `Cargo.toml` (전체)

```toml
[workspace]
resolver = "3"
members = ["crates/yw-core", "crates/yw-json", "crates/yw-platform", "crates/yw-engine", "crates/yw-win", "crates/yw-app", "crates/yw-host", "crates/yw-android"]
exclude = ["fuzz", "tools/btc-oracle", "tools/sol-oracle"]   # 각자 워크스페이스·lock([09] §2.4, [08] §14.3, [07] §17.3), 허용 목록 대상 아님, 배포하지 않음

[workspace.package]
version = "0.3.0"
edition = "2024"
rust-version = "1.95"
license = "Apache-2.0 OR MIT"
publish = false

[workspace.dependencies]
# yw-core, EVM 단계(D5). 모두 정확한 버전(=)과 default-features = false.
secp256k1 = { version = "=0.31.1", default-features = false, features = ["alloc", "recovery"] }
sha2 = { version = "=0.10.9", default-features = false }
sha3 = { version = "=0.10.8", default-features = false }
ripemd = { version = "=0.1.3", default-features = false }   # BIP32 fingerprint(M1)·BTC HASH160(M8)
blake2 = { version = "=0.10.6", default-features = false }   # ZEC ZIP 244 sighash·ZIP 316 F4Jumble (argon2 폐포에 이미 있음, spec/12 §6)
hmac = { version = "=0.12.1", default-features = false }
pbkdf2 = { version = "=0.12.2", default-features = false, features = ["hmac"] }
hkdf = { version = "=0.12.4", default-features = false }
argon2 = { version = "=0.5.3", default-features = false, features = ["zeroize"] }
chacha20poly1305 = { version = "=0.10.1", default-features = false, features = ["alloc"] }
zeroize = { version = "=1.8.1", default-features = false, features = ["alloc"] }
subtle = { version = "=2.6.1", default-features = false }
getrandom = { version = "=0.3.3", default-features = false }
# Solana 단계(M7, spec/01 §3.4):
ed25519-dalek = { version = "=2.2.0", default-features = false, features = ["fast", "zeroize"] }
curve25519-dalek = { version = "=4.1.3", default-features = false, features = ["precomputed-tables", "zeroize"] }
qrcodegen = { version = "=1.8.0", default-features = false }
windows-sys = { version = "=0.61.2", default-features = false }   # feature 목록은 crates/yw-win/Cargo.toml에만
# Android 타깃만(yw-android의 target 표, spec/15 §4.1·§18 41; 2026-11-24 A2-1). yw-core 폐포에는 그 타깃에서 이미 있다.
libc = { version = "=0.2.189", default-features = false }
yw-core = { path = "crates/yw-core" }
yw-engine = { path = "crates/yw-engine" }
yw-json = { path = "crates/yw-json" }
yw-platform = { path = "crates/yw-platform" }
yw-win = { path = "crates/yw-win" }

[workspace.lints.rust]
unsafe_code = "forbid"
unsafe_op_in_unsafe_fn = "deny"
missing_debug_implementations = "warn"
# 2026-11-29 [15] A3-11 검토: `yw_device_test`도(build-android.ps1 -DeviceTest만 건다) — yw-engine의 장애 훅이 그 빌드에만 컴파일된다([09] §2.1, [15] §18 86 (5)). 전에는 yw-android만 선언했다.
unexpected_cfgs = { level = "warn", check-cfg = ['cfg(curve25519_dalek_backend, values("serial"))', 'cfg(yw_device_test)'] }

[workspace.lints.clippy]
all = { level = "deny", priority = -1 }
pedantic = { level = "deny", priority = -1 }
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
todo = "deny"
unimplemented = "deny"
print_stdout = "deny"
print_stderr = "deny"
dbg_macro = "deny"
mem_forget = "deny"
exit = "deny"

[profile.dev]
panic = "abort"

[profile.dev.package."*"]
opt-level = 3            # 의존성만 최적화: 디버그 테스트에서 Argon2id 256 MiB가 실용 속도로 돈다

[profile.release]
codegen-units = 1
lto = "fat"
overflow-checks = true
panic = "abort"
strip = "symbols"
debug = false
```

`cargo clippy -- -D warnings`이므로 `warn` 수준도 실패한다. `[profile.dev.package."*"]`는 [02](02-core-keys-vault.md)·[09](09-testing.md)가 요구하는 argon2·blake2 최적화를 포함한다(워크스페이스 멤버는 제외). 테스트 하네스는 `panic` 설정을 무시하고 unwind로 돈다(확인함).

### 3.2 크레이트별 `Cargo.toml`

모든 멤버의 `[package]`: `name = "<크레이트>"`, `version.workspace = true`, `edition.workspace = true`, `rust-version.workspace = true`, `license.workspace = true`, `publish.workspace = true`. yw-win 외 여섯은 `[lints] workspace = true`(2026-11-17: yw-platform이 더해져 넷에서 다섯, S2에서 yw-engine이 더해져 여섯). `[dependencies]` 항목은 모두 `<name>.workspace = true` 한 줄씩이다. (2026-11-24 A2-1: yw-android는 yw-win처럼 lint를 상속하지 않고 아래 yw-win 블록의 `[lints.rust]`·`[lints.clippy]`를 그대로 복사하며, `[lib] name = "yw"`, `crate-type = ["cdylib", "rlib"]`이고, `libc.workspace = true`는 `[target.'cfg(target_os = "android")'.dependencies]`에 둔다. 루트 `[workspace.dependencies]`의 `libc = { version = "=0.2.189", default-features = false }`는 이 한 곳만 쓴다.)

| 크레이트 | `[dependencies]` |
|---|---|
| yw-core | argon2, blake2(Zcash, [12] §6.1), chacha20poly1305, curve25519-dalek(M7), ed25519-dalek(M7), getrandom, hkdf, hmac, pbkdf2, ripemd, secp256k1, sha2, sha3, subtle, zeroize(서드파티 15), yw-json |
| yw-json | 없음(빈 `[dependencies]`) |
| yw-platform | 없음(빈 `[dependencies]`) |
| yw-engine | qrcodegen(2026-11-24 S5-2), yw-core, yw-json, yw-platform(2026-11-17 S2) |
| yw-app | yw-core, yw-engine, yw-json, yw-platform, yw-win(2026-11-24 S5-2 전에는 qrcodegen도) |
| yw-host | yw-json, yw-win |
| yw-android | yw-core, yw-engine, yw-json, yw-platform; Android 타깃에서만 libc(2026-11-24 A2-1) |

```toml
# crates/yw-win/Cargo.toml (package 표 외 전체)
[dependencies]
yw-platform.workspace = true

[dependencies.windows-sys]
workspace = true
features = [
    "Win32_Foundation", "Win32_Graphics_Gdi", "Win32_Graphics_GdiPlus", "Win32_Networking_WinHttp", "Win32_Security",
    "Win32_Security_Authorization", "Win32_Security_Credentials", "Win32_Security_Cryptography",
    "Win32_Storage_FileSystem", "Win32_System_Console", "Win32_System_DataExchange", "Win32_System_ErrorReporting", "Win32_System_IO",
    "Win32_System_LibraryLoader", "Win32_System_Memory", "Win32_System_Ole", "Win32_System_Pipes",
    "Win32_System_RemoteDesktop", "Win32_System_SystemInformation", "Win32_System_Threading",
    "Win32_UI_Controls", "Win32_UI_HiDpi", "Win32_UI_Input", "Win32_UI_Input_Ime", "Win32_UI_Input_KeyboardAndMouse",
    "Win32_UI_WindowsAndMessaging",
]

# workspace lints를 상속하지 않고 복사한다: 상속과 개별 재정의는 함께 쓸 수 없고, 상속된 forbid는 모듈에서 풀 수 없다.
[lints.rust]
unsafe_code = "deny"                 # FFI 모듈의 #![allow(unsafe_code)]로만 푼다(§5.1)
unsafe_op_in_unsafe_fn = "deny"
missing_debug_implementations = "warn"

[lints.clippy]
# §3.1 [workspace.lints.clippy]의 12줄(all … exit)을 그대로 쓰고 다음 2줄을 더한다.
undocumented_unsafe_blocks = "deny"
multiple_unsafe_ops_per_block = "deny"
```

windows-sys feature 추가·삭제는 크레이트 수를 바꾸지 않지만 yw-win Cargo.toml 변경으로 리뷰한다. `Win32_System_IO`는 `ConnectNamedPipe`·`ReadFile`·`WriteFile`·`OVERLAPPED`의 cfg 게이트이고, `GetCurrentInputMessageSource`는 `Win32_UI_Input`에 있다. 기능별 사용처는 §7 첫머리.

### 3.3 허용 목록 (x86_64-pc-windows-msvc, `name=version`)

| 집합 | 크레이트 |
|---|---|
| **EVM 런타임 30** (M0–M6) | aead=0.5.2 argon2=0.5.3 base64ct=1.8.3 blake2=0.10.6 block-buffer=0.10.4 cfg-if=1.0.4 chacha20=0.9.1 chacha20poly1305=0.10.1 cipher=0.4.4 cpufeatures=0.2.17 crypto-common=0.1.7 digest=0.10.7 generic-array=0.14.7 getrandom=0.3.3 hkdf=0.12.4 hmac=0.12.1 inout=0.1.4 keccak=0.1.6 opaque-debug=0.3.1 pbkdf2=0.12.2 poly1305=0.8.0 ripemd=0.1.3 secp256k1=0.31.1 secp256k1-sys=0.11.0 sha2=0.10.9 sha3=0.10.8 subtle=2.6.1 typenum=1.20.1 universal-hash=0.5.1 zeroize=1.8.1 |
| **빌드 전용 4** | cc=1.4.2 find-msvc-tools=0.1.10 shlex=2.0.1 version_check=0.9.5 |
| Solana 추가(M7) 런타임 4 + 빌드 2 | ed25519-dalek=2.2.0 ed25519=2.2.3 signature=2.2.0 curve25519-dalek=4.1.3 / rustc_version=0.4.1 semver=1.0.28 |
| yw-win | windows-sys=0.61.2 windows-link=0.2.1 |
| yw-app 추가 | 없음(qrcodegen=1.8.0은 yw-engine을 거쳐 폐포에만; 2026-11-24 S5-2 전에는 직접) |
| yw-json | 없음 |
| yw-platform | 없음 |
| yw-engine | yw-core와 같음(yw-core를 거쳐서만, 2026-11-17 S2) + qrcodegen=1.8.0(직접, 2026-11-24 S5-2) |
| yw-android | yw-engine과 같음(yw-engine을 거쳐서만; qrcodegen을 직접 쓰면 실패, `indirect`), 2026-11-24 A2-1 |

**Android 표**(`aarch64-linux-android`, 에뮬레이터 CheckJNI용 `x86_64-linux-android`; 2026-11-24 A2-1, [15](15-android.md) §4.1·§18 41, `spec.md` D5): 위 Windows 표에 `libc=0.2.189`(런타임)를 yw-core·yw-engine·yw-android 폐포에 더하고 `build.rs` 허용에 `libc`를 더한 것이다. `sha2`·`keccak` → `cpufeatures` → `libc`, `getrandom` → `libc`로 들어오며(어떤 cfg로도 뺄 수 없다) yw-android가 직접도 쓴다. 이 표가 보는 멤버는 Android용으로 빌드하는 다섯(yw-core, yw-json, yw-platform, yw-engine, yw-android)이고, Windows 전용 셋(yw-win, yw-app, yw-host)은 건너뛴다(`deps check skipped: not built for <타깃>`) — yw-win의 `windows-sys` 의존은 타깃으로 묶여 있지 않아 Android 메타데이터에도 나오기 때문이다(P0-5 F5-2). 그 밖의 모르는 멤버는 어느 표에서나 오류다. serial cfg(`.cargo/config.toml`의 `[target.*-linux-android]`, §3.9)가 빠지면 `x86_64-linux-android` 폐포에 `curve25519-dalek-derive`·`syn`·`quote`·`proc-macro2`·`unicode-ident`가 들어오고 표가 이를 잡는다(확인함: `RUSTFLAGS`로 cfg를 빼고 만든 메타데이터에서 실패). 검사 결과(확인함, 2026-11-24): Windows 표 yw-core 40, yw-engine 41, yw-android 41, yw-app 43; Android 두 표 yw-core 41, yw-engine 42, yw-android 42.

- 검사 결과(확인함): EVM 단계 yw-core 34, yw-json 0, yw-win 2, yw-app 37, yw-host 2. Solana 단계 yw-core 40, yw-app 43. Bitcoin 단계(M8)는 추가 크레이트가 없다(D5). yw-platform 0(2026-11-17, 로컬 크레이트는 세지 않으므로 다른 수는 그대로). yw-engine 40(2026-11-17 S2, yw-core와 같다), 2026-11-24 S5-2부터 41(qrcodegen; yw-app은 43 그대로).
- `build.rs` 허용: generic-array, getrandom, secp256k1-sys (+M7 curve25519-dalek). proc-macro는 어느 단계에서도 0개.
- 출처는 crates.io만. 라이선스: MIT/Apache-2.0, CC0-1.0(secp256k1, secp256k1-sys), BSD-3-Clause(subtle), MIT(generic-array, qrcodegen).
- 2026-10-24 기준 RustSec advisory-db(커밋 21d909e)와 OSV에서 위 버전에 열린 권고 없음. curve25519-dalek 4.1.3은 RUSTSEC-2024-0344 수정판이므로 `=4.1.3`을 직접 고정한다(4.2.0은 yank).

### 3.4 단계 진입 절차

**M7 (Solana)** — 한 커밋에서:
1. 루트의 `ed25519-dalek`, `curve25519-dalek` 주석 해제, yw-core에 `ed25519-dalek.workspace = true`, `curve25519-dalek.workspace = true` 추가.
2. `.cargo/config.toml` 생성:
   ```toml
   [target.x86_64-pc-windows-msvc]
   rustflags = ["--cfg", 'curve25519_dalek_backend="serial"']
   ```
   serial 백엔드는 AVX2용 proc-macro `curve25519-dalek-derive`와 proc-macro2·quote·syn·unicode-ident를 빌드 그래프에서 뺀다. 이 설정을 `cargo metadata --filter-platform`과 빌드가 모두 따르는 것을 확인했다.
3. `crates/yw-core/src/sol/mod.rs`에 가드:
   ```rust
   #[cfg(not(any(curve25519_dalek_backend = "serial", doc, doctest)))]
   compile_error!("Solana phase requires --cfg curve25519_dalek_backend=\"serial\" (.cargo/config.toml); RUSTFLAGS/CARGO_ENCODED_RUSTFLAGS override it");
   ```
   환경 변수 `RUSTFLAGS`가 있으면 config의 rustflags가 통째로 무시되므로, 사용자가 그런 환경에서 빌드해도 조용히 다른 의존성으로 빌드되지 않는다(확인함, M7 구현 때 `RUSTFLAGS=-Dwarnings cargo check -p yw-core`로 다시 확인). `doc`·`doctest`를 빼는 이유: rustdoc은 config의 `rustflags`를 받지 않아 `cargo test`의 doctest 수집 단계에서 가드가 오탐한다(확인함, 2026-10-27). doctest는 rustc로 빌드된 라이브러리를 링크하므로 가드의 목적은 그대로다. `check.ps1`은 이 변수들이 비어 있지 않으면 종료 코드 11로 실패한다.
4. `scripts/check-core-deps.mjs`의 `PHASES`에 `"sol"` 추가.
5. §3.6 절차로 lock 갱신. Cargo.lock에는 컴파일되지 않는 `curve25519-dalek-derive`·`fiat-crypto`·`proc-macro2`·`quote`·`syn`·`unicode-ident` 항목도 생긴다(lock은 cfg와 무관, 59개가 됨을 확인함). 허용 여부 판단은 검사 스크립트가 한다.

**M8 (Bitcoin)** — 의존성·허용 목록·`PHASES` 변경 없음(`ripemd`는 M0부터 허용 목록에 있다, D5).

**Zcash (D36)** — 허용 목록·`PHASES` 변경 없음. `blake2 =0.10.6`은 argon2 폐포로 M0부터 허용 목록에 있으므로 루트 `[workspace.dependencies]`에 `blake2 = { version = "=0.10.6", default-features = false }` 한 줄과 yw-core `blake2.workspace = true`만 더한다(ZIP 244 sighash·ZIP 316 F4Jumble, [12] §6.1).

### 3.5 feature 규칙

| 크레이트 | 반드시 켬 | 금지(검사 스크립트가 워크스페이스 통합 feature로 확인) |
|---|---|---|
| secp256k1 | alloc, recovery | rand, global-context, hashes, serde |
| argon2 | zeroize | alloc, password-hash, rand |
| chacha20poly1305, aead | alloc(chacha20poly1305) | getrandom, rand_core (getrandom 0.2.17·rand_core 0.6.4가 추가로 들어온다) |
| zeroize | alloc | derive (proc-macro) |
| getrandom | — | wasm_js |
| pbkdf2 | hmac | — |
| ed25519-dalek | fast, zeroize | asm, batch, digest, hazmat, legacy_compatibility, pem, pkcs8, rand_core, serde (hazmat의 `raw_sign`은 이중 공개키 오라클) |
| curve25519-dalek | precomputed-tables, zeroize (digest는 ed25519-dalek이 켬) | group, group-bits, legacy_compatibility, rand_core, serde |
| ed25519 / signature | — | pem, pkcs8, serde, serde_bytes / derive, digest, rand_core |

feature는 dev·다른 멤버를 포함해 워크스페이스 전체에서 통합되므로, yw-app이 금지 feature를 켜도 yw-core 검사가 실패한다(의도된 엄격함).

feature 선택에 따른 코드 의무(세부 [02](02-core-keys-vault.md)):
- argon2에 `alloc`이 없으므로 `Argon2::hash_password_into_with_memory(pwd, salt, out, &mut blocks)`를 쓰고, 호출자 소유 `Vec<Block>`(`params.block_count()`개)을 사용 후 `Block::zeroize()`로 지운다.
- secp256k1에 `rand`가 없으므로 `Secp256k1::new()` 뒤 `seeded_randomize(&[u8; 32])`를 `entropy`의 검사한 추출 값으로 호출한다(2026-12-13 A7-13 전에는 `entropy::fill_random`).

### 3.6 Cargo.lock 정책

1. `Cargo.lock`은 커밋한다. `check.ps1`의 cargo 명령은 모두 `--locked`.
2. **M0 seed:** 기존 Cargo.lock을 그대로 둔 채 매니페스트를 바꾸고 `cargo metadata --offline --format-version 1 --filter-platform x86_64-pc-windows-msvc`를 한 번 실행한다. 쓰지 않는 항목이 정리되고 qrcodegen 1.8.0만 추가되어 47개 `[[package]]`가 된다(확인함): 허용 34 + windows-sys·windows-link·qrcodegen + 로컬 5 + getrandom의 비Windows 의존(libc, r-efi, wasi, wasip2, wit-bindgen; 컴파일되지 않음). `ripemd 0.1.3`은 main의 Cargo.lock에 이미 있으므로(구 secret-core 의존) 새 resolve 없이 seed에 남는다. 허용 목록 편입은 M0 커밋에서 4의 (e)–(g)(허용 목록, 소스 검토, 권고 조회 날짜 기록)로 처리한다. 새로 resolve하면 cc 1.5.1·cfg-if 1.0.5·find-msvc-tools 0.1.14로 바뀌어 허용 목록이 깨진다.
3. **금지:** `cargo generate-lockfile`, 인자 없는 `cargo update`, Cargo.lock 삭제. `--locked` 없이 cargo를 실행했다면 커밋 전 `git diff Cargo.lock`이 비어 있는지 확인한다.
4. **크레이트 추가·변경 절차:** (a) `[workspace.dependencies]`에 `=` 고정과 `default-features = false`로 추가 → (b) `cargo metadata --format-version 1 --filter-platform x86_64-pc-windows-msvc`(캐시에 있으면 `--offline`)로 lock 갱신 → (c) 의도와 다른 전이 버전은 `cargo update -p <name>@<현재> --precise <목표>` → (d) `git diff Cargo.lock`의 추가·변경 `[[package]]`(name, version, checksum)를 커밋 메시지에 나열 → (e) 같은 커밋에서 `check-core-deps.mjs` 허용 목록·`PHASES` 갱신 → (f) `node scripts/check-core-deps.mjs --list`가 출력한 새 크레이트의 소스 디렉터리(`~/.cargo/registry/src/…/<name>-<ver>`)를 읽어 검토(build.rs·unsafe·네트워크·파일 접근 위주) → (g) RustSec advisory-db와 OSV에서 `name=version` 조회, 조회 날짜를 커밋 메시지에 기록 → (h) `check.ps1` 통과.

### 3.7 소스 검토와 vendor

- 검토 대상은 검사 스크립트가 보고한 폐포뿐이다. `--list`가 각 크레이트의 로컬 registry 소스 경로를 준다(네트워크 불필요).
- `cargo vendor --locked --versioned-dirs vendor`는 **선택**이다. lock 전체(비Windows 크레이트 포함)를 받으므로 캐시에 없는 항목(예: wasi 0.14.7) 때문에 네트워크가 필요하다. `/vendor`는 gitignore이며 커밋하지 않고, `.cargo/config.toml`의 source replacement로 쓰지 않는다. 빌드는 항상 crates.io + Cargo.lock checksum이다.
- 권고 조회(cargo-audit·cargo-deny 미설치 전제): 단계 진입 시와 M9 체크리스트에서 허용 목록 전체를 RustSec·OSV에서 수동 조회한다([09](09-testing.md)).

### 3.8 빌드 전제 조건

| 항목 | 요구 |
|---|---|
| OS | Windows 11 x64 22H2 이상(D1) |
| Rust | rustup + `rust-toolchain.toml`(1.95.0, components clippy·rustfmt, profile minimal). 기계 기본 툴체인과 무관. |
| C 컴파일러·링커 | Visual Studio Build Tools의 "C++를 사용한 데스크톱 개발" 워크로드(MSVC + Windows SDK). secp256k1-sys가 cc로 libsecp256k1 C 소스를 컴파일하고, `x86_64-pc-windows-msvc` 링크에도 필요하다. |
| Node.js | 22 이상(확장 테스트·스크립트). npm 패키지 설치 없음. 설치(§9)에는 필요 없다. |
| Git | 2.x (privacy-scan이 `git ls-files` 사용) |
| PowerShell | Windows PowerShell 5.1 또는 7.x |
| Chrome | 120 이상(M5부터) |

빌드: `cargo build --release --locked` → `target\release\yw-app.exe`, `target\release\yw-host.exe`. 첫 빌드는 crates.io 다운로드가 필요할 수 있다. 이후 `check.ps1 -Offline` 가능. 설치(§9)는 `install.cmd`가 같은 빌드(`-p yw-app -p yw-host`)를 그 PC에서 하고 결과를 설치 폴더로 복사한다. 실행 파일은 배포하지 않는다(D1). 도구가 없는 PC에서 `install.cmd`가 보여 주고 동의를 받아 실행하는 명령: `winget install --id Rustlang.Rustup -e`, `winget install --id Microsoft.VisualStudio.2022.BuildTools -e --override "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"`.

### 3.9 재현성과 빌드 경로

`.cargo/config.toml`(전체):

```toml
[target.x86_64-pc-windows-msvc]
rustflags = ["--cfg", 'curve25519_dalek_backend="serial"', "-C", "link-arg=/Brepro"]

[target.aarch64-linux-android]
rustflags = ["--cfg", 'curve25519_dalek_backend="serial"']

[target.x86_64-linux-android]
rustflags = ["--cfg", 'curve25519_dalek_backend="serial"']
```

(주석은 뺐다.) 2026-11-24 A2-1([15](15-android.md) §4.1·§13): 두 Android 타깃 줄을 더했다. serial cfg만 두고, NDK 링커·`CC_<타깃>`·`AR_<타깃>`과 빌드 PC 경로 지우기(`--remap-path-prefix`)는 PC마다 다르므로 빌드 스크립트가 `cargo --config`로 넘긴다(그 배열은 이 배열과 합쳐져 serial cfg가 남는다, [15] §16 P0-4). Android `.so`는 폰으로 가므로 경로를 지우고, 아래의 "지우지 않는다"는 Windows 실행 파일에만 해당한다.

- `--cfg curve25519_dalek_backend="serial"`: §3.4 M7.
- `/Brepro`: MSVC 링커가 PE 헤더·디버그 디렉터리의 시각 대신 내용 해시를 쓴다(같은 입력 → 같은 exe). PDB 경로는 rustc가 이미 `/PDBALTPATH:%_PDB%`로 파일 이름만 남긴다(확인함).
- 의존성과 std의 패닉 위치 문자열에는 이 PC의 절대 경로가 들어간다(`C:\Users\<이름>\.cargo\registry\src\…`, rust-src가 설치된 툴체인의 `…\lib\rustlib\src\rust\library\…`; 워크스페이스 크레이트는 상대 경로라 해당 없음). `--remap-path-prefix`는 접두사 일치뿐이라 사용자 이름을 숨기는 값을 PC와 무관하게 config에 적을 수 없고(`C:\Users\=~`는 `~<이름>\…`를 남긴다), cargo `trim-paths`는 1.95에서 불안정(확인함, 2026-10-28), rustflags 환경 변수는 §3.4·§4.1이 금지한다. 실행 파일은 빌드한 PC에서만 쓰고 배포하지 않으므로(D1) 경로를 지우지 않는다: 이 경로 문자열은 그 PC 밖으로 나가지 않는다. `install.ps1`(§9.2)도 경로 정리 없이 같은 `cargo build`를 쓴다(rustflags 환경 변수가 있으면 그 빌드에서만 지운다).

---

## 4. 검사 스크립트

### 4.1 `scripts/check.ps1` (전체)

```powershell
# scripts/check.ps1 — 저장소 게이트. 사용: powershell -NoProfile -ExecutionPolicy Bypass -File scripts/check.ps1 [-Step <name>] [-Offline] [-RequireAndroid]
[CmdletBinding()]
param(
    [ValidateSet("all", "fmt", "deps", "clippy", "test", "fuzz", "winui", "s4fz", "build", "ext-test", "script-test", "privacy", "audit-ext", "icons", "android")]
    [string]$Step = "all",
    [switch]$Offline,
    [switch]$RequireAndroid
)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"
$Root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
Set-Location -LiteralPath $Root

function Fail([int]$Code, [string]$Message) {
    [Console]::Error.WriteLine("check: FAIL $Code $Message")
    exit $Code
}
function Invoke-Step([string]$Name, [int]$Code, [string]$Exe, [string[]]$ArgList) {
    if ($Step -ne "all" -and $Step -ne $Name) { return }
    Write-Host "check: $Name"
    & $Exe @ArgList
    if ($LASTEXITCODE -ne 0) { Fail $Code "$Name (exit $LASTEXITCODE)" }
}
function Get-Tests([string]$Dir, [int]$Code) {
    $files = @(Get-ChildItem -LiteralPath $Dir -Filter "*.test.mjs" -File | Sort-Object Name | ForEach-Object { $_.FullName })
    if ($files.Count -eq 0) { Fail $Code "no tests in $Dir" }
    return $files
}

# 설치(scripts/install.ps1 Invoke-Build)와 같은 빌드 조건: 컴파일러·빌드 설정을 바꾸는 환경 변수를 이 게이트 프로세스에서만
# 지우고(시스템·사용자 설정은 그대로), cargo에 --config로 컴파일러 래퍼를 끄고 링커를 기본 link.exe로 고정한다. 그래야 게이트
# 통과가 설치 빌드와 같은 조건을 뜻한다. 이름·접두사·--config 값은 install.ps1과 같아야 한다(scripts/install.test.mjs가 확인;
# 게이트는 dev·test 프로필도 빌드하므로 CARGO_PROFILE_RELEASE_ 대신 CARGO_PROFILE_ 전체를 지운다). RUSTFLAGS 계열은 지우지
# 않고 거부한다(아래, 종료 11). CARGO_BUILD_TARGET은 결과를 <빌드 폴더>\<대상>\debug로 보내 확장 테스트가 찾는 yw-host.exe를
# 비껴가게 한다.
$ClearedBuildVariableNames = @('RUSTC', 'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER', 'CARGO_BUILD_TARGET')
$ClearedBuildVariablePrefixes = @('CARGO_PROFILE_', 'CARGO_BUILD_RUSTC', 'CC', 'CFLAGS', 'CXX', 'CXXFLAGS')
$BuildConfigOverrides = @("build.rustc-wrapper=''", "build.rustc-workspace-wrapper=''", "target.x86_64-pc-windows-msvc.linker='link.exe'")
$clearedNames = @([Environment]::GetEnvironmentVariables('Process').Keys | ForEach-Object { [string]$_ } | Where-Object {
    $name = $_
    @($ClearedBuildVariableNames | Where-Object { $name.Equals($_, [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0 -or
    @($ClearedBuildVariablePrefixes | Where-Object { $name.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0
} | Sort-Object)
foreach ($name in $clearedNames) { [Environment]::SetEnvironmentVariable($name, [NullString]::Value, 'Process') }
if ($clearedNames.Count -gt 0) { Write-Host "check: cleared for this run: $($clearedNames -join ', ')" }
$config = @(foreach ($setting in $BuildConfigOverrides) { '--config'; $setting })
# clippy는 cargo-clippy가 RUSTC_WORKSPACE_WRAPPER(clippy-driver)로 돌므로 그 키는 덮어쓰지 않는다.
$clippyConfig = @(foreach ($setting in $BuildConfigOverrides | Where-Object { $_ -notlike 'build.rustc-workspace-wrapper=*' }) { '--config'; $setting })

$cargoVersion = & cargo --version 2>$null
if ($LASTEXITCODE -ne 0 -or "$cargoVersion" -notmatch '^cargo 1\.95\.0 ') { Fail 10 "cargo 1.95.0 required (rust-toolchain.toml)" }
$nodeVersion = & node --version 2>$null
if ($LASTEXITCODE -ne 0 -or "$nodeVersion" -notmatch '^v(\d+)\.' -or [int]$Matches[1] -lt 22) { Fail 10 "Node.js 22+ required" }
foreach ($name in "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS", "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS") {
    if ([Environment]::GetEnvironmentVariable($name)) { Fail 11 "$name must be unset (.cargo/config.toml owns rustflags)" }
}
$net = @("--locked"); if ($Offline) { $net += "--offline" }
$deps = @("scripts/check-core-deps.mjs"); if ($Offline) { $deps += "--offline" }

# 빌드 폴더([09] §2.2): 결과가 호스트 ACL 특성에 좌우되지 않게 한다. 빌드 폴더(CARGO_TARGET_DIR, 없으면 target\)나 그것을 담은
# 저장소 루트에 Medium보다 낮은 무결성 레이블(Low·Untrusted; 일부 샌드박스 도구가 저장소에 붙인다)이 있으면 그 아래 만든 exe가
# 레이블을 물려받아 Low 무결성으로 돌고(yw-win·yw-host 무결성 검사, H1, %TEMP% 쓰기가 실패한다), 빌드 폴더가 재분석 지점이면
# 다른 곳에 쓴다. 그때는 이 실행에서만 저장소 밖 사설 폴더 %LOCALAPPDATA%\YourWallet-dev\target(현재 사용자·SYSTEM·
# Administrators만, 상속 끊음, 레이블 없음)을 CARGO_TARGET_DIR로 쓰고 한 줄 출력한다. 저장소의 ACL은 바꾸지 않는다.
# 레이블은 Get-Acl이 돌려주지 않으므로 GetNamedSecurityInfoW(LABEL_SECURITY_INFORMATION)로 읽는다(메모리에서만 만드는
# P/Invoke: Add-Type처럼 %TEMP%에 쓰지 않는다).
$UserSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$TrustedSids = @($UserSid, 'S-1-5-18', 'S-1-5-32-544')
$script:NativeSecurity = $null
function Get-NativeSecurity {
    if ($null -ne $script:NativeSecurity) { return $script:NativeSecurity }
    $assembly = [Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly((New-Object Reflection.AssemblyName('YwCheckNative')), [Reflection.Emit.AssemblyBuilderAccess]::Run)
    $type = $assembly.DefineDynamicModule('YwCheckNative').DefineType('YwCheckNative.Advapi', 'Public, Class')
    $out = [IntPtr].MakeByRefType()
    foreach ($m in @(
        @('advapi32.dll', 'GetNamedSecurityInfoW', [int], @([string], [int], [int], $out, $out, $out, $out, $out)),
        @('advapi32.dll', 'ConvertSecurityDescriptorToStringSecurityDescriptorW', [bool], @([IntPtr], [int], [int], $out, [IntPtr])),
        @('kernel32.dll', 'LocalFree', [IntPtr], @([IntPtr])))) {
        $method = $type.DefinePInvokeMethod($m[1], $m[0], [Reflection.MethodAttributes]'Public, Static, PinvokeImpl',
            [Reflection.CallingConventions]::Standard, $m[2], [type[]]$m[3],
            [Runtime.InteropServices.CallingConvention]::Winapi, [Runtime.InteropServices.CharSet]::Unicode)
        $method.SetImplementationFlags([Reflection.MethodImplAttributes]::PreserveSig)
    }
    $script:NativeSecurity = $type.CreateType()
    return $script:NativeSecurity
}
# $Path의 무결성 레이블이 Medium보다 낮으면 이유 문장, 아니면 $null(레이블 없음 = Medium).
function Get-LowLabel([string]$Path) {
    $native = Get-NativeSecurity
    $owner = [IntPtr]::Zero; $group = [IntPtr]::Zero; $dacl = [IntPtr]::Zero; $sacl = [IntPtr]::Zero; $sd = [IntPtr]::Zero
    $status = $native::GetNamedSecurityInfoW($Path, 1, 0x10, [ref]$owner, [ref]$group, [ref]$dacl, [ref]$sacl, [ref]$sd)   # SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION
    if ($status -ne 0) { return "integrity label unreadable (error $status)" }
    try {
        $text = [IntPtr]::Zero
        if (-not $native::ConvertSecurityDescriptorToStringSecurityDescriptorW($sd, 1, 0x10, [ref]$text, [IntPtr]::Zero)) { return "integrity label unreadable" }
        try { $sddl = [Runtime.InteropServices.Marshal]::PtrToStringUni($text) } finally { [void]$native::LocalFree($text) }
    } finally { [void]$native::LocalFree($sd) }
    foreach ($ace in [regex]::Matches($sddl, '\(ML;[^;]*;[^;]*;[^;]*;[^;]*;([^)]+)\)')) {
        $sid = $ace.Groups[1].Value
        $level = switch -Regex ($sid) { '^LW$' { 0x1000 } '^(ME|MP|HI|SI)$' { 0x2000 } '^S-1-16-(\d+)$' { [int]$Matches[1] } default { 0 } }
        if ($level -lt 0x2000) { return "integrity label $sid (below Medium)" }
    }
    return $null
}
# 빌드 폴더로 쓸 수 없으면 이유, 아니면 $null. 아직 없는 폴더는 가장 가까운 있는 상위 폴더의 레이블을 본다(물려받으므로).
function Get-BuildDirProblem([string]$Dir) {
    $paths = @()
    if (Test-Path -LiteralPath $Dir) {
        $item = Get-Item -LiteralPath $Dir -Force
        if (-not $item.PSIsContainer) { return "not a folder" }
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return "reparse point (link)" }
        $paths += $Dir
    } else {
        $parent = [IO.Path]::GetDirectoryName($Dir)
        while (-not [string]::IsNullOrEmpty($parent) -and -not (Test-Path -LiteralPath $parent)) { $parent = [IO.Path]::GetDirectoryName($parent) }
        if (-not [string]::IsNullOrEmpty($parent)) { $paths += $parent }
    }
    $rootPrefix = $Root.TrimEnd('\') + '\'
    if ($Dir.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) { $paths += $Root }
    foreach ($path in $paths) {
        $problem = Get-LowLabel $path
        if ($null -ne $problem) { return "$problem on $path" }
    }
    return $null
}
# 사설 폴더 확인: 링크가 아니고, 소유자·허용 ACE가 현재 사용자·SYSTEM·Administrators뿐이고, 낮은 레이블이 없다. $Protected면
# 상속도 끊겨 있어야 한다. 문제가 없으면 $null.
function Get-PrivateDirProblem([string]$Dir, [bool]$Protected) {
    $item = Get-Item -LiteralPath $Dir -Force
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return "not a plain folder" }
    $acl = Get-Acl -LiteralPath $Dir
    if ($Protected -and -not $acl.AreAccessRulesProtected) { return "inherits permissions from its parent" }
    $sd = New-Object Security.AccessControl.RawSecurityDescriptor($acl.Sddl)
    if ($null -eq $sd.Owner -or $TrustedSids -notcontains $sd.Owner.Value) { return "owner is not the current user, SYSTEM or Administrators" }
    if ($null -eq $sd.DiscretionaryAcl) { return "no DACL" }
    foreach ($ace in $sd.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.QualifiedAce]) { return "unknown ACE" }
        if ($ace.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessAllowed -and $TrustedSids -notcontains $ace.SecurityIdentifier.Value) {
            return "access granted to $($ace.SecurityIdentifier.Value)"
        }
    }
    return Get-LowLabel $Dir
}
function New-PrivateDir([string]$Dir) {
    $security = New-Object Security.AccessControl.DirectorySecurity
    $security.SetAccessRuleProtection($true, $false)
    foreach ($sid in $TrustedSids) {
        $security.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)),
            [Security.AccessControl.FileSystemRights]::FullControl, [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit',
            [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow)))
    }
    $extensions = 'System.IO.FileSystemAclExtensions' -as [type]   # PowerShell 7(.NET); 5.1(.NET Framework)은 CreateDirectory(path, security)
    if ($null -ne $extensions) { [void]$extensions::CreateDirectory($security, $Dir) } else { [void][IO.Directory]::CreateDirectory($Dir, $security) }
}
$TargetDir = if ([string]::IsNullOrEmpty($env:CARGO_TARGET_DIR)) { Join-Path $Root "target" } else { [IO.Path]::GetFullPath([IO.Path]::Combine($Root, $env:CARGO_TARGET_DIR)) }
$problem = Get-BuildDirProblem $TargetDir
if ($null -ne $problem) {
    if ([string]::IsNullOrEmpty($env:LOCALAPPDATA)) { Fail 12 "build folder $TargetDir unsuitable ($problem) and LOCALAPPDATA is not set" }
    $privateBase = Join-Path $env:LOCALAPPDATA "YourWallet-dev"
    $privateTarget = Join-Path $privateBase "target"
    try {
        if (-not (Test-Path -LiteralPath $privateBase)) { New-PrivateDir $privateBase }
        $privateProblem = Get-PrivateDirProblem $privateBase $true
        if ($null -eq $privateProblem -and (Test-Path -LiteralPath $privateTarget)) { $privateProblem = Get-PrivateDirProblem $privateTarget $false }
    } catch {
        $privateProblem = $_.Exception.Message
    }
    if ($null -ne $privateProblem) { Fail 12 "build folder $TargetDir unsuitable ($problem); private folder $privateBase unusable ($privateProblem): remove it and run again" }
    Write-Host "check: build folder $TargetDir unsuitable ($problem); using CARGO_TARGET_DIR=$privateTarget"
    $env:CARGO_TARGET_DIR = $privateTarget
}

Invoke-Step "fmt" 20 "cargo" @("fmt", "--all", "--", "--check")
Invoke-Step "deps" 21 "node" $deps
Invoke-Step "clippy" 22 "cargo" (@("clippy", "--workspace", "--all-targets") + $net + $clippyConfig + @("--", "-D", "warnings"))
Invoke-Step "test" 23 "cargo" (@("test", "--workspace") + $net + $config)
$env:YW_FUZZ_RUNS = "20000"                                           # fuzz-lite 스모크([09] §2.4): 무시된 fuzz_lite_*를 2만 회씩
Invoke-Step "fuzz" 29 "cargo" (@("test", "--workspace") + $net + $config + @("--", "--ignored", "fuzz_lite"))
$env:YW_FUZZ_RUNS = $null                                             # 직접 --ignored로 돌리면 1,000,000회
# 창 UI 하네스 winui(2026-11-18 [15] §11.4 S4 A3, [09] §2.2): 숨은 승인 창을 만드는 #[ignore] 시험을 직렬로 돌린다. 창은 보이지
# 않고 전경을 가져가지 않는다(자체 시험이 확인). 테스트 스레드에 비공개 데스크톱을 붙이는 길은 yw-win에 데스크톱 API가 없고(더하면
# A3 밖의 yw-win unsafe 변경) 주인이 대안(O-3)을 골라 쓰지 않는다. 2026-11-20(S4 B7, 주인이 맡긴 결정): 이 단계는 상설이다. 실제 Win32
# 재진입(s4_flow/reentry.txt의 drop 항목)과 창 흔적(input.txt, flow.txt의 l1_* fx 항목·포커스·Tab·패널 클릭, lifecycle.txt의
# windows=N)은 비평 A-7·A-8의 고정이고 창 없이 돌리면 만들 수 없다. 창 없는 절반(셸 없이 같은 시나리오, s4_flow/headless.txt와 그
# 교차 확인)은 test 단계에서 돈다. 그 전에는 이름이 s4fl이었고 B7에서 없앨 예정이었다. 필터가 아무 시험도 고르지 않으면
# libtest는 0으로 끝나므로(2026-11-18 A3 검토), 먼저 --list로 필터마다 #[ignore] 시험 수를 세어 최소 수보다 적으면 31로 멈춘다.
# 최소 수는 그 시험을 더하는 커밋(S4 A4·A5·A6)이 올리고 이름을 바꾸는 커밋이 함께 고친다.
# 2026-11-20(S4 B7 검토): 최소 수는 실제 수다 — flow_tests 80은 창 있는 시험 79(단계 A의 66에 F1 검토·F2·B5 검토·B6이 더한
# 13)와 창 없는 print_headless 하나. 그 전에는 단계 A 끝의 66이라 창 있는 시험 14개가 빠져도 31이 나지 않았다. 시험을 더하거나
# 빼는 커밋이 이 수를 함께 고친다.
# 2026-11-22(S4 W14ab 검토): input_tests 9 → 10 — RepaintAi 실행 팔을 실제(숨긴) 창에서 보는 the_ai_repaint_reaches_only_its_window를 더했다.
$WinuiMinimum = [ordered]@{ "app_approval::flow_support" = 3; "app_approval::flow_tests" = 80; "app_approval::input_tests" = 10 }
$winuiArgs = @("test", "-p", "yw-app", "--lib") + $net + $config + @("--", "--ignored")
if ($Step -in "all", "winui") {
    Write-Host "check: winui (list)"
    $winuiListed = @(& cargo @($winuiArgs + @("--list") + @($WinuiMinimum.Keys)))
    if ($LASTEXITCODE -ne 0) { Fail 31 "winui list (exit $LASTEXITCODE)" }
    foreach ($filter in $WinuiMinimum.Keys) {
        $found = @($winuiListed | Where-Object { "$_".StartsWith("${filter}::") -and "$_".EndsWith(": test") }).Count
        if ($found -lt $WinuiMinimum[$filter]) { Fail 31 "winui: $found ignored tests under $filter, at least $($WinuiMinimum[$filter]) expected" }
    }
}
Invoke-Step "winui" 31 "cargo" ($winuiArgs + @("--test-threads=1") + @($WinuiMinimum.Keys))
# S4 고정 시험이 컴파일되어 도는지(2026-11-19 [15] §11.4 S4 F-A 검토, [09] §2.1): test 단계의 frozen_tests_keep_their_names_and_bodies는
# 소스 글만 읽으므로, 파일·모듈 cfg, 빠진 mod·#[path] 줄, [[test]] test = false, 컴파일되지 않는 파일에 남긴 사본이면 고정 시험이 돌지 않아도
# 초록이다. 그래서 test 단계와 같은 인자의 --list와 --list --ignored로 고정 이름(frozen-tests.txt와 frozen-helpers.txt의 test 줄)마다
# 컴파일된 수·무시된 수를 세어 YW_S4_COMPILED로 넘기고, #[ignore]된 frozen_tests_are_compiled가 소스의 같은 이름 #[test] 수와 맞춰 본다
# (소스보다 적게 컴파일되거나, 소스에서 무시되지 않은 것보다 적게 돌면 32). 그 시험이 목록에 정확히 하나 없으면 32. S4 동안 둔다.
$S4fzTest = "app::tests::s4_frozen::frozen_tests_are_compiled"
if ($Step -in "all", "s4fz") {
    Write-Host "check: s4fz"
    $frozenDir = Join-Path $Root "crates/yw-app/src/app/tests/s4_flow"
    $leaves = [System.Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $frozenDir "frozen-tests.txt"))) { $parts = $line.Split(' '); if ($parts.Count -eq 4) { [void]$leaves.Add($parts[1]) } }
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $frozenDir "frozen-helpers.txt"))) { $parts = $line.Split(' '); if ($parts.Count -eq 5 -and $parts[1] -eq "test") { [void]$leaves.Add($parts[2]) } }
    if ($leaves.Count -eq 0) { Fail 32 "s4fz: no frozen test names" }
    $s4fzList = @("test", "--workspace") + $net + $config + @("--", "--list")
    $s4fzCounts = @{}
    foreach ($ignoredOnly in $false, $true) {
        $listed = @(& cargo @($s4fzList + @(if ($ignoredOnly) { "--ignored" })))
        if ($LASTEXITCODE -ne 0) { Fail 32 "s4fz list (exit $LASTEXITCODE)" }
        $counts = [System.Collections.Generic.Dictionary[string, int]]::new([StringComparer]::Ordinal)
        foreach ($leaf in $leaves) { $counts[$leaf] = 0 }
        foreach ($entry in $listed) {
            $text = "$entry"
            if (-not $text.EndsWith(": test")) { continue }
            $leaf = ($text.Substring(0, $text.Length - 6) -split "::")[-1]
            if ($counts.ContainsKey($leaf)) { $counts[$leaf] += 1 }
        }
        $s4fzCounts[$ignoredOnly] = $counts
    }
    $env:YW_S4_COMPILED = (@(foreach ($leaf in $leaves) { "$leaf=$($s4fzCounts[$false][$leaf])/$($s4fzCounts[$true][$leaf])" }) -join ";")
    $s4fzArgs = @("test", "-p", "yw-app", "--lib") + $net + $config + @("--", "--ignored", "--exact", $S4fzTest)
    $s4fzFound = @(& cargo @($s4fzArgs + @("--list")) | Where-Object { "$_" -eq "${S4fzTest}: test" })
    if ($LASTEXITCODE -ne 0 -or $s4fzFound.Count -ne 1) { Fail 32 "s4fz: $S4fzTest not listed exactly once" }
    & cargo @s4fzArgs
    if ($LASTEXITCODE -ne 0) { Fail 32 "s4fz (exit $LASTEXITCODE)" }
    $env:YW_S4_COMPILED = $null
}
Invoke-Step "build" 24 "cargo" (@("build", "--workspace") + $net + $config)   # <빌드 폴더>\debug\yw-host.exe ([09] §2.2, [05] H1)
$env:YW_CHECK = "1"                                                   # 확장 프로세스 테스트가 skip 대신 실패([09])
if ($Step -in "all", "ext-test") { Invoke-Step "ext-test" 25 "node" (@("--test") + (Get-Tests "extension/tests" 25)) }
if ($Step -in "all", "script-test") { Invoke-Step "script-test" 26 "node" (@("--test") + (Get-Tests "scripts" 26)) }
Invoke-Step "privacy" 27 "node" @("scripts/privacy-scan.mjs")
Invoke-Step "audit-ext" 28 "node" @("scripts/audit-extension.mjs", "check", "--extension-root", "extension", "--repo-root", ".")   # 2026-12-05 A4-5: Android 페이지 브리지도([15] §7.2·§13, [05] §2.11)
Invoke-Step "icons" 30 "node" @("scripts/make-icons.mjs", "--check")   # 커밋된 아이콘 = 생성기 출력([04] §1.7, [05] §2.2)
# Android([15] §13, [09] §2.2; 2026-11-24 A2-3, 종료 33 — 31은 winui다, §18 42 N1): scripts/build-android.ps1 -Check가 aarch64
# clippy(-D warnings; 2026-11-25 A2-4b 검토부터 --cfg yw_device_test로 한 번 더, 따로 둔 대상 폴더에서), check-core-deps.mjs의 두 Android 표,
# 릴리스 libyw.so와 그 검사(-DeviceTest 없는 .so에 devtest 코드 없음 포함), 새 Gradle 홈의 엄격 검증 assembleDebug·assembleRelease(-Offline이면 오프라인; release는 2026-11-25 A2-3 검토부터),
# JVM 단위 시험, 런타임 닫힘 대조(check-android-deps.mjs), APK·매니페스트 검사를 돈다. 도구가 없으면 "android: skipped (<이유>)"로
# 넘어가되(rustup 타깃과 NDK가 있으면 clippy와 Android 표는 건너뛰지 않는다), -RequireAndroid 또는 YW_CHECK_ANDROID=1이면 건너뛰기도
# 실패다. yw-android·yw-engine·android/를 바꾸는 커밋 전 게이트는 -RequireAndroid로 돈다(AGENTS.md §2).
$androidArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", (Join-Path $Root "scripts\build-android.ps1"), "-Check")
if ($Offline) { $androidArgs += "-Offline" }
if ($RequireAndroid -or $env:YW_CHECK_ANDROID -eq "1") { $androidArgs += "-Require" }
Invoke-Step "android" 33 "powershell" $androidArgs
Write-Host "check: OK"
exit 0
```

빌드 조건은 설치(§9.2-5)와 같다(2026-11-01 검토 INFO): `RUSTC`·`RUSTC_WRAPPER`·`RUSTC_WORKSPACE_WRAPPER`·`CARGO_BUILD_TARGET`(2026-11-10)과 이름이 `CARGO_PROFILE_`·`CARGO_BUILD_RUSTC`·`CC`·`CFLAGS`·`CXX`·`CXXFLAGS`로 시작하는 변수를 게이트 프로세스에서 지우고(지운 이름을 한 줄 출력), clippy·test·fuzz·build에 설치와 같은 `--config`(래퍼 끄기, 링커 `link.exe`)를 준다(clippy는 `build.rustc-workspace-wrapper`를 빼고: cargo-clippy가 그 변수로 clippy-driver를 건다). 목록 일치는 `scripts/install.test.mjs`가 확인한다. rustflags 4개는 지우지 않고 거부한다(11).

빌드 폴더(2026-11-01): 게이트 결과는 호스트 ACL 특성에 좌우되지 않아야 한다. 빌드 폴더(`CARGO_TARGET_DIR`, 없으면 `target\`; 저장소 안이면 저장소 루트도)에 Medium보다 낮은 무결성 레이블(Low·Untrusted — 일부 샌드박스 도구가 저장소에 붙인다)이 있거나 빌드 폴더가 재분석 지점이면, 그 실행에서만 `CARGO_TARGET_DIR`을 저장소 밖 사설 폴더 `%LOCALAPPDATA%\YourWallet-dev\target`으로 바꾸고 한 줄(`check: build folder … unsuitable (…); using CARGO_TARGET_DIR=…`) 출력한다. 레이블이 붙은 폴더에서 만든 exe는 Low 무결성으로 실행되어 yw-win·yw-host 무결성 검사, [05] H1, `%TEMP%` 쓰기가 환경 때문에 실패하기 때문이다. `YourWallet-dev`는 없으면 현재 사용자·SYSTEM·Administrators 모든 권한·상속 끊음으로 만들고, 있으면 링크가 아님·소유자와 허용 ACE가 그 셋뿐·상속 끊김·낮은 레이블 없음을 확인한다(그 아래 `target`도 링크·다른 SID·낮은 레이블 없음). 저장소의 ACL은 바꾸지 않는다. 바뀐 `CARGO_TARGET_DIR`은 모든 단계(확장·스크립트 테스트 포함)에 넘어가고, `extension/tests/yw-host-process.test.mjs`는 `CARGO_TARGET_DIR`(상대 경로면 작업 폴더 기준, cargo와 같음)의 `debug\yw-host.exe`를 실행한다.

종료 코드: 0 통과, 1 스크립트 자체 오류(잘못된 `-Step` 포함), 10 cargo 1.95.0 또는 Node 22+ 없음, 11 rustflags 환경 변수 설정됨, 12 빌드 폴더가 부적합한데 사설 폴더를 만들거나 쓸 수 없음(`LOCALAPPDATA` 없음, 기존 `YourWallet-dev`의 권한이 다름 — 지우고 다시 실행), 20 fmt, 21 의존성 허용 목록, 22 clippy, 23 cargo test, 29 fuzz-lite 스모크(`fuzz`, test 다음·build 앞: `#[ignore]`된 `fuzz_lite_*` 테스트를 `YW_FUZZ_RUNS=20000`으로 디버그 빌드에서 실행; 각 테스트는 이 변수가 없으면 1,000,000회), 31 창 UI 하네스(`winui`, fuzz 다음·build 앞: yw-app `--lib`의 `#[ignore]`된 `app_approval::flow_support`·`app_approval::flow_tests`·`app_approval::input_tests`를 `--test-threads=1`로 실행 — 숨은 승인 창을 만들지만 보이거나 전경을 가져가지 않는다. 2026-11-18 [15] §11.4 S4 A3에서 `s4fl`로 임시로 더했고, 2026-11-20 S4 B7(주인이 맡긴 결정)에서 `winui`로 이름을 바꿔 상설로 둔다: 실제 Win32 재진입(`s4_flow/reentry.txt`)과 창 흔적(`input.txt`, `flow.txt`의 `l1_*` 흔적·포커스·Tab·패널 클릭, `lifecycle.txt`의 `windows=N`)은 계획 비평 A-7·A-8의 고정이고 창 없이는 만들 수 없으며, 같은 흐름·수명 시나리오의 창 없는 절반(`s4_flow/headless.txt`와 그 교차 확인)은 test 단계 23에서 돈다([09] §2.1. 그 전 문장은 "S4 B7(창 없는 시험이 게이트의 test 단계로 들어감)에서 없앤다"). 테스트 스레드에 비공개 데스크톱을 붙이는 길은 yw-win에 데스크톱 API가 없고 그것을 더하는 일은 A3 범위 밖의 yw-win `unsafe` 변경이라, 주인이 이 대안을 골랐다(2026-11-18 O-3; A3 검토 전 문장은 "windows-sys 기능을 늘려야 해서"였는데 틀렸다 — `crates/yw-win/tests/clipboard_winsta.rs`처럼 자체 `extern` 블록이면 기능 변경이 필요 없다). 필터가 아무 시험도 고르지 않아도 libtest는 0으로 끝나므로(2026-11-18 A3 검토) 먼저 같은 필터의 `--list`로 필터마다 `#[ignore]` 시험 수를 세어 `$WinuiMinimum`(2026-11-20 전 이름 `$S4flMinimum`)의 최소 수보다 적으면 31; 최소 수는 그 시험을 더하는 커밋(S4 A4·A5·A6)이 올린다(2026-11-20 S4 B7 검토: 최소 수는 실제 수 flow_support 3·flow_tests 80(창 있는 시험 79와 창 없는 `print_headless`)·input_tests 10이다(2026-11-22 S4 W14ab 검토: 9에서 10 — `RepaintAi` 실행 팔을 숨긴 실제 창에서 보는 `the_ai_repaint_reaches_only_its_window`를 더했다). 그 전에는 flow_tests가 단계 A 끝의 66이어서 창 있는 시험 14개가 빠져도 31이 나지 않았다. 시험을 더하거나 빼는 커밋이 함께 고친다). 경로 이름에 `fuzz_lite`를 넣지 않는다), 32 S4 고정 시험 컴파일 확인(`s4fz`, winui 다음·build 앞, 2026-11-19 [15] §11.4 S4 F-A 검토: test 단계의 `frozen_tests_keep_their_names_and_bodies`는 소스 글만 읽어 고정 시험이 컴파일에서 빠져도 초록이므로, test 단계와 같은 인자의 `cargo test --workspace -- --list`와 `-- --list --ignored`로 고정 잎 이름(`crates/yw-app/src/app/tests/s4_flow/frozen-tests.txt`와 `frozen-helpers.txt`의 `test` 줄)마다 컴파일된 수·무시된 수를 세어 `YW_S4_COMPILED`(`이름=전체/무시;…`)로 넘기고, `#[ignore]`된 `app::tests::s4_frozen::frozen_tests_are_compiled`를 `--exact`로 돌린다. 이름마다 소스의 `#[test]` fn보다 적게 컴파일되거나 소스에서 무시되지 않은 것보다 적게 돌면, 또는 그 시험이 목록에 정확히 하나 없으면 32. S4 동안 둔다(2026-11-24 [15] §18 40: S4·S5 동안 두었고, S5 끝부터 고정 집합이 있는 동안 상설이다. 이름 `s4fz`와 종료 코드 32는 그대로); [09] §2.1·§2.2), 24 cargo build, 25 확장 테스트, 26 스크립트 테스트, 27 privacy scan, 28 확장 정적 감사, 30 아이콘(`scripts/make-icons.mjs --check`: 앱 `.ico`·`.res`, 확장 `icons/*.png`, `provider-main.js`의 `PROVIDER_ICON`, `docs/icon-preview.png`를 메모리에서 다시 만들어 커밋본과 바이트 비교; 다르거나 없으면 생성기 종료 1, 사용법·입출력 오류 2), 33 Android(`android`, icons 다음·마지막; 2026-11-24 [15] §13·§18 42 N1, A2-3 — [15]의 처음 안은 31이었으나 31은 winui다: `scripts/build-android.ps1 -Check`(+`-Offline`, `-RequireAndroid` 또는 `YW_CHECK_ANDROID=1`이면 `-Require`)를 `powershell`로 부른다. 그 스크립트는 rustup 타깃 `aarch64-linux-android`와 NDK가 있으면 `cargo clippy --target aarch64-linux-android -p yw-android --all-targets -- -D warnings`와 `check-core-deps.mjs --target`의 두 Android 표를 늘 돌고, JDK·SDK·Gradle이 있고 `-Offline`이면 Gradle 캐시도 있을 때 릴리스 `libyw.so`(경로 지우기, LOAD 정렬·내보낸 기호 다섯·빌드 PC 경로 문자열 0의 검사), 검증된 캐시만 복사한 새 Gradle 홈에서 엄격 검증의 `assembleDebug`·`assembleRelease`(R8)와 JVM 단위 시험 `jvmTest`, 런타임 닫힘 대조(`check-android-deps.mjs runtime`), 두 APK의 `zipalign -P 16`과 APK·매니페스트 검사(`check-android-deps.mjs apk`·`manifest`, release는 debuggable 아님)를 돈다(2026-11-25 A2-3 검토: 전에는 debug만이라 release 검사는 손 빌드에서만 돌았다). 없는 도구가 있으면 `android: skipped (<이유>)`를 출력하고 0이지만 `-Require`면 실패다; 실패는 모두 33). 첫 실패에서 멈춘다. 모든 마일스톤 완료 조건은 이 스크립트의 0을 포함한다. (PowerShell 5.1에서 단계 선택, 종료 코드 11, 잘못된 `-Step`의 1을 확인함.)

### 4.2 `scripts/check-core-deps.mjs` (전체)

```js
// scripts/check-core-deps.mjs — 워크스페이스 크레이트별 의존성 폐포를 타깃별 허용 목록과 정확히 비교한다.
// Usage: node scripts/check-core-deps.mjs [--offline] [--list] [--target <triple>] [--metadata <file>]
//   --target <triple>: 그 타깃 하나만 검사한다(없으면 TARGETS 셋 모두, 타깃마다 `cargo metadata --filter-platform`).
//   --metadata <file>: cargo를 실행하지 않고 그 파일의 `cargo metadata` JSON을 검사한다(scripts/check-core-deps.test.mjs).
//     문서 하나는 타깃 하나의 것이므로 --target과 함께 쓴다(없으면 Windows 타깃).
// Exit: 0 = OK, 1 = 정책 위반, 2 = cargo metadata 실행/해석 실패·모르는 타깃.
// 2026-11-24 A2-1(spec/15 §4.1, spec/01 §3.3·§4.2, spec.md D5): 타깃별 표. 그 전에는 x86_64-pc-windows-msvc 하나였다.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const WINDOWS = "x86_64-pc-windows-msvc";
// x86_64-linux-android는 에뮬레이터의 CheckJNI 확인용이다(spec/15 §13).
export const ANDROID_TARGETS = ["aarch64-linux-android", "x86_64-linux-android"];
export const TARGETS = [WINDOWS, ...ANDROID_TARGETS];
// 2026-11-24 전의 이름: Windows 표의 타깃.
export const TARGET = WINDOWS;
export const CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index";
// 단계 진입 커밋에서만 바꾼다(spec/01 §3.4): M7 → "sol" 추가.
export const PHASES = new Set(["sol"]);

// name=version:n (런타임에 링크) | :b (빌드 시에만 실행: build-dependency와 그 폐포)
const table = (text) => Object.fromEntries(text.trim().split(/\s+/).map((entry) => entry.split(":")));
const CORE_EVM = table(`
aead=0.5.2:n argon2=0.5.3:n base64ct=1.8.3:n blake2=0.10.6:n block-buffer=0.10.4:n cfg-if=1.0.4:n
chacha20=0.9.1:n chacha20poly1305=0.10.1:n cipher=0.4.4:n cpufeatures=0.2.17:n crypto-common=0.1.7:n
digest=0.10.7:n generic-array=0.14.7:n getrandom=0.3.3:n hkdf=0.12.4:n hmac=0.12.1:n inout=0.1.4:n
keccak=0.1.6:n opaque-debug=0.3.1:n pbkdf2=0.12.2:n poly1305=0.8.0:n ripemd=0.1.3:n secp256k1=0.31.1:n
secp256k1-sys=0.11.0:n sha2=0.10.9:n sha3=0.10.8:n subtle=2.6.1:n typenum=1.20.1:n
universal-hash=0.5.1:n zeroize=1.8.1:n
cc=1.4.2:b find-msvc-tools=0.1.10:b shlex=2.0.1:b version_check=0.9.5:b`);
const CORE_SOL = table(`ed25519-dalek=2.2.0:n ed25519=2.2.3:n signature=2.2.0:n curve25519-dalek=4.1.3:n
rustc_version=0.4.1:b semver=1.0.28:b`);
const WIN = table(`windows-sys=0.61.2:n windows-link=0.2.1:n`);
// 2026-11-24(spec/15 §4.1, §11.4 S5-2): 화면 모델의 QR과 함께 yw-app에서 yw-engine으로 옮겼다(전 이름 APP).
const QR = table(`qrcodegen=1.8.0:n`);
// 2026-11-24 A2-1(spec/15 §4.1·§18 41): Android 표에만. sha2·keccak → cpufeatures → libc, getrandom → libc로 yw-core
// 폐포에 들어오고(어떤 cfg로도 뺄 수 없다) yw-android가 직접 쓴다. 그 build.rs도 Android 표에만 허용한다.
const LIBC = table(`libc=0.2.189:n`);

const CORE = { ...CORE_EVM, ...(PHASES.has("sol") ? CORE_SOL : {}) };
const isAndroid = (target) => ANDROID_TARGETS.includes(target);
// Android용으로 빌드하지 않는 멤버: Windows 셸과 그 도구. Android 표는 이들을 검사하지 않는다 — yw-win의 windows-sys
// 의존은 타깃으로 묶여 있지 않아 Android 메타데이터에도 나온다(spec/15 §4.1, P0-5 F5-2). 그 밖의 멤버는 모든 표에 있다.
export const WINDOWS_ONLY = new Set(["yw-win", "yw-app", "yw-host"]);

/** The policy rows of one target (throws for a target outside TARGETS). */
export function policyFor(target) {
  if (!TARGETS.includes(target)) throw new Error(`unknown target ${target} (one of ${TARGETS.join(", ")})`);
  const core = { ...CORE, ...(isAndroid(target) ? LIBC : {}) };
  const shared = {
    "yw-core": { allow: core, local: ["yw-json"] },
    "yw-json": { allow: {}, local: [] },
    // 2026-11-17: yw-platform(의존성 0) 추가. yw-host는 yw-win을 거쳐 링크한다.
    "yw-platform": { allow: {}, local: [] },
    // 2026-11-17(spec/15 §11.4 S2): yw-engine은 yw-core 폐포만(yw-win·windows-sys 없음).
    // 2026-11-24(S5-2): 그리고 qrcodegen(화면 모델의 QR, spec/15 §4.1).
    "yw-engine": { allow: { ...core, ...QR }, local: ["yw-core", "yw-json", "yw-platform"] },
    // 2026-11-24 A2-1(spec/15 §3·§4.1): Android 셸. 로컬 넷(yw-win 없음), qrcodegen은 yw-engine을 거쳐서만, 직접 쓰는
    // 서드파티는 Android 타깃의 libc뿐(Windows에서는 이식 가능한 도우미와 그 시험만 컴파일된다, spec/15 §13).
    "yw-android": { allow: { ...core, ...QR }, local: ["yw-core", "yw-engine", "yw-json", "yw-platform"], indirect: ["qrcodegen"] },
  };
  if (isAndroid(target)) return shared;
  return {
    ...shared,
    "yw-win": { allow: WIN, local: ["yw-platform"] },
    // indirect: 폐포에는 있어도 직접 의존하면 안 되는 크레이트(2026-11-24 S5-2: qrcodegen은 yw-engine을 거쳐서만, spec.md D5).
    "yw-app": { allow: { ...CORE, ...WIN, ...QR }, local: ["yw-core", "yw-engine", "yw-json", "yw-platform", "yw-win"], indirect: ["qrcodegen"] },
    "yw-host": { allow: WIN, local: ["yw-json", "yw-platform", "yw-win"] },
  };
}

/** The crates whose build.rs is reviewed, for one target. */
export function buildRsAllowFor(target) {
  return new Set(["generic-array", "getrandom", "secp256k1-sys", ...(PHASES.has("sol") ? ["curve25519-dalek"] : []),
    ...(isAndroid(target) ? ["libc"] : [])]);
}

// The Windows table under the names used before 2026-11-24.
export const POLICY = policyFor(WINDOWS);
export const BUILD_RS_ALLOW = buildRsAllowFor(WINDOWS);
export const OWN_BUILD_RS_ALLOW = new Set(["yw-app"]);
export const FORBIDDEN_FEATURES = {
  secp256k1: ["rand", "global-context", "hashes", "serde"], argon2: ["alloc", "password-hash", "rand"],
  chacha20poly1305: ["getrandom", "rand_core"], aead: ["getrandom", "rand_core"], zeroize: ["derive"],
  getrandom: ["wasm_js"], "ed25519-dalek": ["asm", "batch", "digest", "hazmat", "legacy_compatibility", "pem", "pkcs8", "rand_core", "serde"],
  "curve25519-dalek": ["group", "group-bits", "legacy_compatibility", "rand_core", "serde"],
  ed25519: ["pem", "pkcs8", "serde", "serde_bytes"], signature: ["derive", "digest", "rand_core"],
};

/**
 * Checks one `cargo metadata --format-version 1` document of `target` against that target's policy.
 * Returns `{ errors, ok, listing, skipped }`: violations, the per-crate OK lines, the `--list` rows and the
 * Windows-only members an Android table does not check.
 * Throws when the document lacks the fields it reads or the target is unknown (the CLI reports that as exit 2).
 */
export function checkMetadata(meta, target = WINDOWS) {
  const policies = policyFor(target);
  const buildRsAllow = buildRsAllowFor(target);
  const pkgs = new Map(meta.packages.map((p) => [p.id, p]));
  const nodes = new Map(meta.resolve.nodes.map((n) => [n.id, n]));
  const key = (p) => `${p.name}=${p.version}`;
  const errors = [];
  const ok = [];
  const listing = [];
  const skipped = [];

  for (const id of meta.workspace_members) {
    const p = pkgs.get(id);
    if (!(p.name in policies)) {
      if (isAndroid(target) && WINDOWS_ONLY.has(p.name)) skipped.push(p.name);
      else errors.push(`${p.name}: workspace member without a policy`);
    }
    if (p.dependencies.some((d) => d.kind === "dev")) errors.push(`${p.name}: dev-dependencies are forbidden`);
    if (p.targets.some((t) => t.kind.includes("custom-build")) && !OWN_BUILD_RS_ALLOW.has(p.name)) errors.push(`${p.name}: build.rs is forbidden`);
  }

  for (const [root, policy] of Object.entries(policies)) {
    const rootId = meta.workspace_members.find((id) => pkgs.get(id).name === root);
    if (!rootId) { errors.push(`${root}: workspace member not found`); continue; }
    // BFS over normal + build edges (dev edges ignored); a crate reached at runtime is "n".
    const seen = new Map();
    const queue = [[rootId, "n"]];
    while (queue.length) {
      const [id, mode] = queue.shift();
      if (seen.get(id) === "n" || seen.get(id) === mode) continue;
      seen.set(id, mode);
      for (const d of nodes.get(id).deps) {
        const kinds = d.dep_kinds.map((k) => k.kind);
        if (kinds.includes(null)) queue.push([d.pkg, mode]);
        if (kinds.includes("build")) queue.push([d.pkg, "b"]);
      }
    }
    for (const d of nodes.get(rootId).deps) {
      const p = pkgs.get(d.pkg);
      if ((policy.indirect ?? []).includes(p.name)) errors.push(`${root} -> ${key(p)}: direct dependency not allowed (only through yw-engine)`);
    }
    const reached = new Set();
    for (const [id, mode] of seen) {
      if (id === rootId) continue;
      const p = pkgs.get(id), k = key(p), at = `${root} -> ${k}`;
      if (p.source === null) {
        if (!policy.local.includes(p.name)) errors.push(`${at}: local crate not allowed here`);
        continue;
      }
      reached.add(k);
      listing.push(`${root}\t${mode === "n" ? "runtime" : "build"}\t${k}\t${dirname(p.manifest_path)}`);
      if (p.source !== CRATES_IO) errors.push(`${at}: non-crates.io source ${p.source}`);
      if (!(k in policy.allow)) errors.push(`${at}: not in allowlist (${mode === "n" ? "runtime" : "build-time"})`);
      else if (policy.allow[k] === "b" && mode === "n") errors.push(`${at}: allowlisted build-only but linked at runtime`);
      if (p.targets.some((t) => t.kind.includes("custom-build")) && !buildRsAllow.has(p.name)) errors.push(`${at}: unreviewed build.rs`);
      if (p.targets.some((t) => t.kind.includes("proc-macro"))) errors.push(`${at}: proc-macro (curve25519-dalek-derive means the serial backend cfg is missing)`);
      const bad = (FORBIDDEN_FEATURES[p.name] ?? []).filter((f) => nodes.get(id).features.includes(f));
      if (bad.length) errors.push(`${at}: forbidden features ${bad.join(",")} (workspace-unified)`);
    }
    for (const k of Object.keys(policy.allow)) if (!reached.has(k)) errors.push(`${root}: ${k} allowlisted but not reached (prune or fix phase)`);
    if (!errors.some((e) => e.startsWith(`${root}:`) || e.startsWith(`${root} `))) ok.push(`${root} deps check OK: ${reached.size} crates (${target})`);
  }
  return { errors, ok, listing, skipped };
}

/** The targets the CLI checks: `--target <triple>`, else Windows for `--metadata`, else all. */
function targetsOf(argv) {
  const at = argv.indexOf("--target");
  if (at >= 0) {
    const target = argv[at + 1];
    if (!TARGETS.includes(target)) throw new Error(`--target needs one of ${TARGETS.join(", ")}`);
    return [target];
  }
  return argv.includes("--metadata") ? [WINDOWS] : TARGETS;
}

function loadMetadata(argv, target) {
  const file = argv.indexOf("--metadata");
  if (file >= 0) {
    if (!argv[file + 1]) throw new Error("--metadata needs a file");
    return JSON.parse(readFileSync(argv[file + 1], "utf8"));
  }
  const args = ["metadata", "--format-version", "1", "--locked", "--filter-platform", target];
  if (argv.includes("--offline")) args.push("--offline");
  return JSON.parse(execFileSync("cargo", args, { encoding: "utf8", maxBuffer: 64 << 20, windowsHide: true }));
}

const firstLine = (error) => (error instanceof Error ? error.message.split("\n")[0] : "unknown");
const invokedPath = process.argv[1];
if (invokedPath !== undefined && resolve(invokedPath) === resolve(fileURLToPath(import.meta.url))) {
  let targets;
  try {
    targets = targetsOf(process.argv);
  } catch (error) {
    console.error(`deps check: ${firstLine(error)}`);
    process.exit(2);
  }
  const phases = [...PHASES].join(",") || "evm";
  let failed = false;
  for (const target of targets) {
    let result;
    try {
      result = checkMetadata(loadMetadata(process.argv, target), target);
    } catch (error) {
      console.error(`deps check: cargo metadata failed (${target}): ${firstLine(error)}`);
      process.exit(2);
    }
    for (const line of result.ok) console.log(line);
    for (const name of result.skipped) console.log(`${name} deps check skipped: not built for ${target}`);
    if (process.argv.includes("--list")) console.log(result.listing.map((row) => `${target}\t${row}`).join("\n"));
    if (result.errors.length) {
      console.error(`deps check FAILED (${target}, phases: ${phases}):\n  ${result.errors.join("\n  ")}`);
      failed = true;
    } else {
      console.log(`deps check OK (${target}, phases: ${phases})`);
    }
  }
  if (failed) process.exit(1);
}
```

`--filter-platform`은 필수다(없으면 오프라인에서 wasi 다운로드를 시도해 실패하고, 비Windows 의존까지 섞인다). 출처의 59줄 검사기(yw-core 단일 루트)를 여러 루트(2026-11-17 `yw-platform`을 더해 여섯, S2에서 `yw-engine`을 더해 일곱)·단계·멤버 규칙으로 확장한 것이다. 검사 본체는 `checkMetadata(meta)`(가져와도 CLI는 실행되지 않는다)이고, `scripts/check-core-deps.test.mjs`가 허용 목록과 정확히 같은 합성 그래프(통과)와 위반 종류별 변형(허용 목록 밖·빌드 전용의 런타임 링크·dev-dependency·자체 build.rs·금지 feature·crates.io 밖 출처·proc-macro·검토 안 된 build.rs·도달하지 않는 허용 항목·허용 안 된 로컬 크레이트·정책 없는/없는 멤버·폐포에만 허용된 크레이트의 직접 의존(2026-11-24 S5-2: yw-app → qrcodegen))과 `--metadata` CLI의 종료 코드 0·1·2를 cargo 없이 시험한다(script-test 단계). 2026-11-24 A2-1([15](15-android.md) §4.1): 표는 타깃별이다(`policyFor(target)`, `buildRsAllowFor(target)`; 옛 이름 `POLICY`·`BUILD_RS_ALLOW`·`TARGET`은 Windows 표). CLI는 인자 없이 `TARGETS` 셋을 차례로 `cargo metadata --filter-platform <타깃>`으로 검사하고(`--target`이면 하나, `--metadata`이면 그 문서의 타깃 하나 — 없으면 Windows), 줄마다 타깃을 적고 `--list` 행 앞에도 타깃을 붙인다. 모르는 타깃은 종료 2다. Android 표는 Windows 전용 멤버 yw-win·yw-app·yw-host를 건너뛰고 나머지 멤버 규칙(dev-dependency·자체 build.rs)은 모든 멤버에 그대로 적용한다. 더한 시험: 타깃마다 허용 목록과 같은 그래프의 통과, `libc`와 그 build.rs는 Android 표에서만(Windows 그래프가 `libc`에 닿으면 실패), Android 표의 proc-macro(serial cfg 빠짐), yw-android의 `qrcodegen` 직접 의존·yw-win 의존 거부, Android 표에서도 모르는 멤버·없는 yw-android는 오류, Android에서 닿지 않는 `libc`의 정리, `--target`/모르는 타깃의 CLI 종료 코드. ok 줄은 그 루트의 오류(`<루트>:` 또는 `<루트> ->`로 시작)가 없을 때만 낸다(전에는 이름 접두사만 보았다).

### 4.3 `scripts/privacy-scan.mjs` 변경

기존 구조(인벤토리 = `git ls-files --cached --others --exclude-standard --deduplicate -z`, symlink 안전 읽기, 규칙 이름·건수만 출력, 인프라 실패는 고정 문구 + 종료 1)를 유지하고 다음만 바꾼다.

- `allowedExtensions`에서 `.cs` 삭제. 결과: `.html .js .json .md .mjs .ps1 .rs .toml .yml`.
- 규칙 표를 아래로 교체한다. `vectorsAllowed: true` 규칙은 `TEST_VECTOR_PATH`에 맞는 경로에서 건너뛴다.

```js
const TEST_VECTOR_PATH = /^(?:crates\/[^/]+\/tests\/|crates\/[^/]+\/src\/(?:[^/]+\/)*tests\.rs$|tools\/[^/]+\/tests\/|extension\/tests\/|scripts\/[^/]+\.test\.mjs$|spec\/)/u;
const BIP39_WORDS = new URL("../crates/yw-core/src/bip39/english.txt", import.meta.url); // 스캐너 자신의 저장소에서 읽는다
const forbidden = [
  { name: "private-key-assignment", vectorsAllowed: true, expression: /private[_-]?key\s*[:=]\s*["'][0-9a-f]{64}["']/iu },
  { name: "authorization-header", expression: /authorization\s*:\s*bearer\s+[a-z0-9._~-]{12,}/iu },
  { name: "seed-phrase-label", vectorsAllowed: true, expression: /(?:mnemonic|seed[_ -]?phrase)\s*[:=]\s*["'][a-z]+(?:\s+[a-z]+){11,23}["']/iu },
  { name: "production-secret-marker", expression: /\[(?:SECRET|PASSWORD|TOKEN|PRIVATE_KEY)\]/u },
  { name: "alchemy-key-url", expression: /\.g\.alchemy\.com\/v2\/[A-Za-z0-9_-]{16,}/u },
  { name: "quicknode-url", expression: /\.quiknode\.pro\/[A-Za-z0-9_-]{16,}/u },   // D13 템플릿: https://<이름>.<서브도메인>.quiknode.pro/<토큰>/
  { name: "llm-api-key", expression: /\bsk-[A-Za-z0-9_-]{20,}/u },
  { name: "labeled-private-key-hex", vectorsAllowed: true,
    expression: /(?:priv(?:ate)?|secret|signing)[_ -]?key[^\n]{0,80}?(?<![0-9A-Fa-f])(?:0x)?[0-9A-Fa-f]{64}(?![0-9A-Fa-f])/iu },
  { name: "bip39-word-sequence", vectorsAllowed: true, detect: (text, words) => {
      let run = 0, last = -1;   // 공백·따옴표·쉼표·대괄호로만 이어진 BIP39 단어 12개 이상
      for (const m of text.matchAll(/[a-z]+/gu)) {
        const joined = last >= 0 && /^[\s"',[\]]+$/u.test(text.slice(last, m.index));
        run = words.has(m[0]) ? (joined ? run + 1 : 1) : 0;
        last = m.index + m[0].length;
        if (run >= 12) return true;
      }
      return false; } },
];
```

- `scanRepository`는 규칙마다 `expression.test(text)` 또는 `detect(text, words)`를 적용한다. `words`는 `BIP39_WORDS`를 LF로 나눈 `Set`이며 2048개가 아니면 인프라 실패다. 결과 보고는 기존처럼 규칙 이름·건수만.
- 표시 없는 `0x`+64hex는 해시(tx·genesis·typehash)와 모양이 같아 검사하지 않는다. 키를 가리키는 이름이 같은 줄에 있을 때만 잡는다. `<KEY>`·`{KEY}`·`<토큰>`·`docs-demo` 같은 자리표시는 16자 미만이거나 문자 집합 밖이라 잡히지 않는다.
- 엔드포인트 URL 규칙은 D13 템플릿 두 공급자(알케미 경로 키, QuickNode 경로 토큰)의 모양만 잡는다. 다른 공급자의 토큰 URL은 잡지 못하므로 개발용 URL 파일은 저장소 밖에만 둔다(§4.6).
- 단어 목록 파일을 읽지 못하면 인프라 실패(종료 1).
- 테스트(`privacy-scan.test.mjs`) 추가: 새 규칙 5개(`alchemy-key-url`, `quicknode-url`, `llm-api-key`, `labeled-private-key-hex`, `bip39-word-sequence`) 각각 양성 1건, `<KEY>`·`<토큰>` 자리표시·`https://docs-demo.quiknode.pro/`·genesis 해시·영어 문장 음성, `crates/x/tests/v.rs`·`crates/x/src/m/tests.rs`·`tools/x/tests/v.rs`·`spec/02.md`의 벡터 면제, 비면제 경로의 벡터 검출. 픽스처 문자열은 기존처럼 조각을 이어 붙여 저장소 자체가 걸리지 않게 만든다. 기존 "retains all four forbidden source signatures"는 9개로, C# 하네스 테스트는 `.rs`로 바꾼다.
- (2026-11-24 A2-3, [15] §13) 확장자에 Android 프로젝트의 `.gradle .java .keys .kts .lockfile .pro .properties .sha256 .xml`을 더한다(`local.properties`는 무시 파일이라 목록에 들지 않는다; ASCII 키링 `.keys`의 `uid` 줄(유지보수자 전자우편)은 지운다, [15] §13).
- 추가(L2 검토): 확장자에 `.txt .cmd .css .template`을 더한다(`crates/yw-core/src/bip39/english.txt`는 단어 목록 자체라 `bip39-word-sequence`에서만 제외). 규칙 4개를 더한다: `infura-project-id-url`(아무 호스트의 `/v3/` + 16진 32자, 뒤에 영숫자·`_`·`-`가 이어지지 않을 때), `api-key-query-value`(`api-key=`·`apikey=`·`api_key=`, 대소문자 무시; 값이 비었거나 `<…>`·`${…}`·`{…}`·`YOUR_`/`YOUR-`로 시작·`x` 3자 이상이면 자리표시), `email-address`(허용: 정확히 `noreply@anthropic.com`, `example.com`·`example.org`와 그 하위 도메인, 예약 TLD `.example`), `windows-profile-path`(`<드라이브>:\Users\<이름>`, `\`·`\\`·`/` 모두; 허용 이름: `<…>`, `%USERNAME%`, `$env:USERNAME`, `${env:USERNAME}`, `{user}`·`{name}`·`{username}`, `Public`·`Default`·`Default User`·`All Users`; `%USERPROFILE%`은 `Users`를 포함하지 않아 걸리지 않는다). 테스트 픽스처는 파일 + 정확한 값 단위로 명시 허용한다(통째 제외 없음).
- 따름 규칙: 니모닉·개인키가 든 테스트 값은 `crates/*/tests/**`(KAT·벡터 위치, [09](09-testing.md) §2.1), `crates/*/src/**/tests.rs`(`#[cfg(test)] mod tests;`), `tools/*/tests/**`(오라클, §2.1)에만 둔다. 같은 파일 안의 인라인 `mod tests`에는 두지 않는다.

### 4.4 `scripts/audit-extension.mjs` 이동

- `scripts/lib/strict-json.mjs` 생성: `archive/spec-v2.4:scripts/release/release-manifest.mjs:98-100`(한도 상수), `:144-150`(`fail`·`isPlainObject`, 오류 클래스는 `StrictJsonError`로 개명), `:152-158`(`decodeUtf8`), `:160-283`(`parseStrictJson`)을 옮긴다. 다른 함수는 옮기지 않는다.
- `audit-extension.mjs`: import를 `./lib/strict-json.mjs`로 바꾸고 `evidence` 명령, `canonicalEncode`, 해시 출력(`extensionManifestSha256`, `packageSourceTreeSha256`)을 지운다. `auditExtensionRoot`는 `{ packagedFiles }`만 반환하고 CLI는 `check --extension-root <dir>`만 받아 성공 시 `EXTENSION_STATIC_AUDIT_PASS`를 출력한다. 금지 패턴·manifest 계약은 M0에서 그대로 둔다.
- `audit-extension.test.mjs`: 첫 테스트의 해시 단언 삭제, 나머지 그대로.
- M5에서 manifest의 `key` 필드(D22)와 localhost matches를 추가할 때 `validateManifest`의 키 집합·`matches` 기대값을 같은 커밋에서 바꾼다. `key`가 있으면 확장 ID(= `SHA-256(base64 디코딩한 key)` 앞 16바이트를 hex로 쓰고 `0-f`를 `a-p`로 바꾼 32자)를 계산해 `EXTENSION_STATIC_AUDIT_PASS id=<id>`로 출력한다. 기대 `matches`는 [05](05-browser.md)의 manifest 정의와 같아야 한다.

### 4.5 M0 1회 음성 체크리스트 (검사가 실제로 막는지)

각 항목은 수정 → (Cargo.toml을 바꾼 경우 `cargo metadata --offline --format-version 1 --filter-platform x86_64-pc-windows-msvc > $null`로 lock 갱신) → `check.ps1 -Step <step> -Offline` → 기대 실패 확인 → `git checkout -- .`로 되돌린다(Cargo.lock 포함. 인덱스로 되돌리므로 M0 커밋 전에 하면 먼저 `git add -A`). 1–3은 임시 워크스페이스에서 같은 결과를 확인했다.

| # | 변경 | 기대 |
|---|---|---|
| 1 | yw-host에 `chacha20poly1305 = { workspace = true, features = ["getrandom"] }` | deps 21: 금지 feature, getrandom 0.2.17·rand_core 0.6.4 비허용, yw-host 폐포 위반 |
| 2 | yw-json에 `[dev-dependencies] zeroize.workspace = true` | deps 21: dev-dependencies 금지 |
| 3 | yw-core에 `qrcodegen.workspace = true`(lock은 yw-core 의존 목록 한 줄만 바뀜) | deps 21: `yw-core -> qrcodegen=1.8.0: not in allowlist (runtime)` |
| 4 | yw-core lib.rs에 `fn f() -> u8 { None.unwrap() }` | clippy 22 |
| 5 | `RUSTFLAGS=-Cdebuginfo=0` 설정 후 실행 | 11 |
| 6 | 비면제 `.rs`에 alchemy 키 모양 URL, 이어서 QuickNode 토큰 모양 URL(각각 따로) | privacy 27 |
| 7 | `extension/src/background.js`에 `eval("1")` | audit-ext 28 |

### 4.6 개발용 실서비스 RPC 설정 (D13)

- 개발 중 실서비스에 붙는 도구(프로브 §4.7, `#[ignore]` 실서비스 테스트·E2E [09](09-testing.md) §2.5·§5)는 엔드포인트 URL을 환경 변수 `YW_RPC_JSON`(설정 파일 경로)이 있으면 그 파일에서, 없으면 `%USERPROFILE%\.yw-dev\rpc.json`에서 읽는다. URL을 명령줄 인자·다른 환경 변수로 받지 않는다(프로세스 목록·셸 기록에 남는다).
- 형식: UTF-8 JSON 객체 하나, ≤ 64 KiB, 엄격 파싱(중복 키 거부; Node 도구는 `scripts/lib/strict-json.mjs`의 `decodeUtf8`·`parseStrictJson`). 키 = [02](02-core-keys-vault.md) §5.3 `NetworkId`(예 `eip155:1`, `eip155:11155111`, `eip155:999`, `solana:devnet`, `bitcoin:testnet4`), 값 = HTTPS JSON-RPC URL 전체(토큰 포함, `https://`만, ≤ 2048바이트, userinfo·fragment 없음 — yw-win `HttpsUrl`(§7.4)과 같은 규칙). 예: `{"eip155:1":"https://…","eip155:11155111":"https://…","eip155:999":"https://…"}`. 도구는 자기가 쓰는 키만 읽고 나머지는 무시한다.
- URL 전체가 비밀이다(D13). 출력·로그·오류 문구·`docs/acceptance/` 기록·커밋 메시지에는 URL·호스트·토큰 대신 `NetworkId`만 쓴다. 설정 파일 파싱·검증 오류도 고정 문구 + 키 이름만 출력한다(값·파서 메시지 출력 금지).
- 파일은 저장소 밖에 둔다. 도구는 설정 파일의 실제 경로(`realpath`)가 저장소 루트 아래이면 읽지 않고 실패한다. `%USERPROFILE%\.yw-dev\`는 저장소 밖이므로 `.gitignore` 변경은 없다. 저장소에 잘못 들어온 URL은 privacy scan(§4.3)이 알케미·QuickNode 모양만 잡는다.
- 제품 코드는 이 파일을 엔드포인트로 쓰지 않는다. 앱의 엔드포인트는 `apikeys.dpapi`([04](04-app-ui.md) §6.3)뿐이다. 예외는 사용자가 누르는 yw-app 설정 → 네트워크(RPC) → `rpc.json에서 가져오기`(파일이 있을 때만 보임) 하나다: `%USERPROFILE%\.yw-dev\rpc.json`(디버그 빌드만 `YW_RPC_JSON`도)을 위 형식·크기 규칙으로 읽고, 값마다 `교체`와 같은 `HttpsUrl` 검사에 QuickNode(`parse_quicknode_url`)·알케미(`<label>.g.alchemy.com/v2/<key>`) 모양·포트 없음을 더해 통과한 것만, 가린 확인 목록(네트워크·공급자·`…/****`)을 거쳐 `apikeys.dpapi`에 저장한다(`덮어쓰기` / `비어 있는 네트워크만`; 모두 한 QuickNode 이름·토큰이면 `tpl:quicknode`와 `rpc.template = quicknode`도). yw-host는 읽지 않는다. (2026-11-22, [15](15-android.md) §11.4 S4c W13, 계획 비평 B-5: 파일을 찾고 읽고 지우는 일은 셸(`app_rpc_import`의 누름 처리기 `on_rpc_import`, `begin_rpc_import`·`delete_rpc_json`)의 것이고, 파싱한 계획(`ImportPlan`)은 지갑의 형 있는 프로세스 안 입구 `on_rpc_json_read`로만 들어가 확인을 기다린다 — `Cmd`·`Effect`·로그·골든에 실리지 않는다. 계획의 `Debug`는 수만 찍고, QuickNode 엔드포인트 이름도 토큰처럼 지워지는 문자열이다. 보이는 동작은 그대로다. (2026-11-22: W13 검토 — 같은 이름과 토큰을 담은 항목별 주소(`ImportEntry.url`)도 이제 지워지는 문자열(`HttpsUrl::expose`의 정규형)이다. W13은 주소를 "`ApiKeys`가 저장하는 형" `HttpsUrl`로 남긴다고 적었으나 틀렸다: `ApiKeys`는 지워지는 문자열로 저장하고, `HttpsUrl`은 지워지지 않는다. 검사·템플릿 비교·저장 때 잠깐 만드는 `HttpsUrl`은 yw-platform에 지우기가 없어 여전히 지워지지 않는다 — 앱이 RPC에 쓰는 주소(`ApiKeys::rpc_url`)도 모두 그렇다.))
- 파일 자체는 평문이다(2026-11-10): 이 사용자로 도는 프로그램은 모두 읽을 수 있고, 폴더에 아래 §4.8의 레이블이 없으면 낮은 무결성 프로세스도 읽는다(앱의 사본은 DPAPI + 데이터 폴더 NRNW 레이블). 그래서 앱 카드는 그 사실을 적고 `rpc.json 지우기…`(경고 띠 + `지우기`/`취소`로 한 번 더 묻고, 심볼릭 링크·폴더는 지우지 않으며 — 대상에 토큰이 남는다 — 없는 파일은 지운 것으로 본다)를 둔다. 가져오기가 끝나면 카드가 네트워크(RPC) 구역 맨 위로 올라와 "앱에는 암호화해 저장했지만 rpc.json에는 같은 주소·토큰이 암호화되지 않은 채 남아 있습니다 … 지우세요" 경고를 보인다(지우거나 잠그면 원래 자리인 맨 아래로). 로그는 `rpc.import_file_deleted`·`rpc.import_file_delete_failed`(경로 없음).

### 4.7 `scripts/probe-rpc.mjs` (수동 실서비스 프로브)

[03](03-evm.md) §1.3(네이티브 이동 로그)·§1.5(A1–A5, A9 (a)(b)(d))·D14(내장 체인 chainId·블록 0 해시)와 Solana·Bitcoin 엔드포인트 연결을 실제 공급자로 확인하는 사람용 도구다(구현 완료, 2026-10-27 실측 결과는 [03] §1.5·[08] §4.5). M2 전에, 그리고 공급자·엔드포인트를 바꿀 때 실행한다. 네트워크와 비밀이 필요하므로 `check.ps1` 단계가 아니고 `*.test.mjs`도 없다([09](09-testing.md) §1 규칙 4). Node 22, npm 의존성 0(`node:*`만), 전역 `fetch`.

- 실행: `node scripts/probe-rpc.mjs`. 설정은 §4.6. 설정 파일 실제 경로가 저장소 안이면 실패한다.
- EVM(`eip155:1`, `eip155:11155111`, `eip155:999`, `eip155:42161`, `eip155:8453`, `eip155:56`, `eip155:4663`, 없는 키는 `skip`): `eth_chainId`, 블록 0 해시(999는 값만 출력, 나머지는 [03] §1.1 상수 비교), Base(8453)는 `GasPriceOracle.getL1Fee`(100바이트 견본, [03] §3.4a) 결과, 최신 블록(base fee·gasLimit), `eth_simulateV1` 5회(블록 1개·호출 1개, `traceTransfers:true`, `validation:true`, `"latest"`, gas 1,000,000, maxFee = 2×baseFee + 1 gwei, tip 1 gwei; 발신자는 실행마다 새 무작위 주소이고 `stateOverrides`로 1 ETH를 넣는다): `sim fresh 1wei`(새 주소로 1 wei), `sim self 1wei`(자기 자신), `sim revert`(`stateOverrides`로 코드 `0x63deadbeef6000526004601cfd` = 4바이트 `0xdeadbeef` revert를 넣은 주소 호출), `sim no-funds`(잔액 0 발신자가 1 ETH 전송 → 최상위 오류 코드 확인), `sim chainId+type`(호출 객체에 `chainId`·`type 0x2` 포함). `eip155:999` URL이 `/evm`으로 끝나면 같은 검사를 `/nanoreth` 경로로 한 번 더 한다(`eip155:999/nano`).
- Solana(`solana:mainnet`, `solana:devnet`): `getGenesisHash` 비교. Bitcoin(`bitcoin:mainnet`, `bitcoin:testnet4`): `getblockhash 0` 비교, `getblockchaininfo.chain`, `bb_getBlockHash ["0"]`(Blockbook 애드온 활성 여부).
- 출력: 검사마다 한 줄 `<NetworkId> <검사 이름> ok|err key=value…`(예: `eip155:11155111 sim fresh 1wei ok status=0x1 gasUsed=204600 maxUsedGas=204600 logs=1 nativeEmitter=fffe …`), 마지막 줄 `summary: …`. 오류는 `http`·`code`와, URL의 호스트·경로 조각을 `[redacted]`로 바꾸고 URL 모양을 `[url]`로 바꾼 RPC 메시지 앞 80자만 보여준다. URL·호스트·토큰·예외 문자열은 출력하지 않는다.
- 종료 코드: 0 = 모든 검사 ok, 1 = 하나라도 err(설정 파일 없음 포함). `sim no-funds`는 최상위 오류가 기대값이므로 항상 err로 나오며, 판정은 사람이 [03] §1.5 표로 한다.
- 출력에는 비밀이 없으므로 그대로 `docs/acceptance/probe-<YYYYMMDD>.md`([09](09-testing.md) §2.5)에 붙여 기록한다.

### 4.8 `scripts/dev-rpc-setup.ps1` (개발용 RPC 설정 도우미)

§4.6의 `rpc.json`을 만드는 대화형 PowerShell 스크립트다(Windows PowerShell 5.1 호환, UTF-8 BOM). 실행: `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\dev-rpc-setup.ps1`(직접 연 터미널에서).

- 입력: QuickNode 엔드포인트 이름(`https://<이름>.<체인>.quiknode.pro/<API 키>/`의 `<이름>`)과 API 키(`Read-Host -AsSecureString`, 화면에 표시 안 함). 이름 칸에 전체 URL을 붙여넣으면 이름·키를 뽑아 쓴다.
- 네트워크 11개(`eip155:1` 서브도메인 없음, `eip155:11155111` `ethereum-sepolia`, `eip155:999` `hype-mainnet` + `/nanoreth`, `eip155:42161` `arbitrum-mainnet`, `eip155:8453` `base-mainnet`, `eip155:56` `bsc`, `eip155:4663` `robinhood-mainnet`, `solana:mainnet`·`solana:devnet`, `bitcoin:mainnet` `btc`, `bitcoin:testnet4` `btc-testnet4`)의 URL을 만들어 각각 한 번 호출로 확인(`eth_chainId` / `getGenesisHash` / `getblockhash 0`)한다. 실패한 네트워크는 대시보드 URL을 그 자리에서 붙여넣거나 건너뛴다. 확인된 것만 기존 파일에 병합해 저장한다(UTF-8, BOM 없음).
- 폴더 보호(2026-11-10, `Protect-DevDir`): 저장 전에 `%USERPROFILE%\.yw-dev`(없으면 만든 뒤, 있으면 그대로)에 앱 데이터 폴더([04](04-app-ui.md) §1.4-3)와 같은 보안을 쓴다 — `SetNamedSecurityInfoW`로 DACL `D:PAI(A;OICI;FA;;;<사용자 SID>)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`(보호됨)와 레이블 `S:(ML;OICI;NRNW;;;ME)`(레이블은 `Set-Acl`이 SACL 전체를 써 관리자 권한이 필요하므로 check.ps1처럼 메모리 P/Invoke). 안의 `rpc.json`은 시스템이 다시 계산한 상속 ACE·레이블을 받는다(확인함: 사본 cmd.exe를 Low로 실행해 `type` → 거부, 보호 전에는 읽힘). 실패하면 경고 후 기존 권한으로 저장한다. 끝에 "앱에 넣은 뒤 더 쓰지 않으면 지우세요"를 출력한다.
- URL·토큰은 출력하지 않는다. 결과 표는 `NetworkId`·이름·OK/실패만 보여준다.

## 5. 코딩 규칙

### 5.1 unsafe와 경계

- `unsafe`는 yw-win과 yw-android(2026-11-24 A2-1, D4·D40, [15](15-android.md) §3.1)에만 있다. yw-core·yw-json·yw-platform(2026-11-17)·yw-engine(2026-11-17 S2)·yw-app·yw-host는 workspace lint `unsafe_code = "forbid"`에 더해 `lib.rs`/`main.rs`에 `#![forbid(unsafe_code)]`를 둔다.
- yw-win과 yw-android는 FFI 모듈 파일 첫 줄에만 `#![allow(unsafe_code)]`를 두고, 모든 `unsafe` 블록에 `// SAFETY:` 주석(어떤 전제가 왜 성립하는지)과 블록당 unsafe 연산 1개(clippy `undocumented_unsafe_blocks`, `multiple_unsafe_ops_per_block`). yw-android의 FFI 모듈(`jni`, `slot`, `panic_hook`)은 Android 타깃에서만 컴파일되므로 Windows 게이트의 clippy가 보지 못한다: 그 clippy는 `cargo clippy --target aarch64-linux-android -p yw-android -- -D warnings`이고 게이트 단계 `android`(A2-3, [15] §13)가 돌리며, 그 전(A2-1)에는 손으로 돌린다. 플랫폼 중립 모듈(`jni_table`, `slot_plan`)은 `#![forbid(unsafe_code)]`. `crates/yw-android/clippy.toml`은 루트 내용 + 소켓·프로세스 타입, `std::process::abort`(치명적 끝은 슬롯을 지운 뒤 `_exit`, [15] §5.3), `std::env::var` 계열, `to_socket_addrs`를 막는다(네트워크는 Java가 맡는다, [15] §3.1). (2026-11-24 A2-1 검토) libc가 같은 일을 하는 함수도 막는다: 소켓(`socket`·`socketpair`·`connect`·`bind`·`listen`·`accept`·`accept4`), 프로세스(`fork`·`vfork`·`clone`·`exec*`·`fexecve`·`system`·`popen`), 신호·중단(`abort`·`raise`·`kill`·`tgkill`·`pthread_kill`), `getenv`, `exit`. `_exit`는 치명적 끝이라 허용한다. libc 항목은 `allow-invalid = true`다 — Windows 게이트 타깃에는 libc 의존이 없어 경로가 풀리지 않는다; 두 Android 타깃에서는 모두 풀린다(`allow-invalid` 없이 확인; libc 0.2.189는 Android용 `posix_spawn`·`posix_spawnp`·`secure_getenv`를 선언하지 않아 넣지 않았다). 변이 시험: 막은 함수를 부르면 `cargo clippy --target aarch64-linux-android -p yw-android -- -D warnings`가 실패한다. (전에는 std 경로만 막아, libc로는 같은 일을 할 수 있었다.) 파일·스레드는 허용(저장 서비스·키 작업자, A2-4b). (2026-11-25 A2-4b) FFI 모듈에 `purge`(bionic `mallopt` 선언 하나, [15] §5.3)가 더해졌고, 저장 모듈(`android_files`는 std 호출과 `libc` 상수만이라 `unsafe` 없음; `io_request`·`device_key`·`sealed_files`·`storage`·`kdf_gate`·`log_file`은 플랫폼 중립이라 Windows 게이트가 시험)은 `#![forbid(unsafe_code)]`다. `--cfg yw_device_test`는 Cargo 기능이 아니라 `build-android.ps1 -Variant debug -DeviceTest`만 주는 rustflags이며 `Cargo.toml`의 `unexpected_cfgs` check-cfg에 적었다; 원천 검사 `the_device_test_is_cfg_gated`가 `devtest`를 그 cfg 뒤에 묶는다.
- yw-win 공개 API에 원시 `HANDLE`·`HWND`·포인터를 노출하지 않는다. 모든 핸들은 `Drop`에서 닫는 RAII 타입이다. `static mut` 금지(전역 상태는 atomic·`OnceLock`).
- yw-app은 windows-sys에 직접 의존하지 않는다. Win32 GUI 전체(클래스, wndproc, 루프, 그리기)는 yw-win의 안전 API다.
- `crates/yw-core/clippy.toml`(루트 clippy.toml 내용 + 아래)로 yw-core의 OS 접근을 lint로 막는다(확인함: yw-core에서만 오류, yw-app은 무관):
  ```toml
  disallowed-types = [ "std::time::Instant", "std::time::SystemTime", "std::fs::File", "std::fs::OpenOptions",
                       "std::net::TcpStream", "std::net::TcpListener", "std::net::UdpSocket", "std::process::Command" ]
  disallowed-methods = [ "std::thread::spawn", "std::env::var", "std::env::var_os", "std::fs::read",
                         "std::fs::write", "std::fs::read_to_string" ]
  ```
  `crates/yw-platform/clippy.toml`은 같은 내용이다(2026-11-17): yw-platform도 OS를 부르지 않는다(§2.3a).
  `crates/yw-engine/clippy.toml`(2026-11-17 S2, §2.3b)은 루트 내용 + 아래로 yw-core의 것과 다르다:
  ```toml
  disallowed-types = [ "std::fs::File", "std::fs::OpenOptions", "std::fs::DirBuilder", "std::net::TcpStream",
                       "std::net::TcpListener", "std::net::UdpSocket", "std::process::Command",
                       "std::time::SystemTime" ]
  disallowed-methods = [ "std::env::var", "std::env::var_os", "std::env::vars", "std::env::vars_os",
                         "std::env::args", "std::env::args_os", "std::env::temp_dir", "std::env::current_dir",
                         "std::env::set_current_dir", "std::env::current_exe", "std::env::set_var",
                         "std::env::remove_var",
                         "std::fs::read", "std::fs::write", "std::fs::read_to_string", "std::fs::read_dir",
                         "std::fs::read_link", "std::fs::remove_file", "std::fs::remove_dir",
                         "std::fs::remove_dir_all", "std::fs::rename", "std::fs::create_dir",
                         "std::fs::create_dir_all", "std::fs::metadata", "std::fs::symlink_metadata",
                         "std::fs::canonicalize", "std::fs::copy", "std::fs::hard_link",
                         "std::fs::set_permissions", "std::fs::exists",
                         "std::path::Path::exists", "std::path::Path::try_exists", "std::path::Path::is_file",
                         "std::path::Path::is_dir", "std::path::Path::is_symlink", "std::path::Path::metadata",
                         "std::path::Path::symlink_metadata", "std::path::Path::read_dir",
                         "std::path::Path::read_link", "std::path::Path::canonicalize",
                         "std::net::ToSocketAddrs::to_socket_addrs" ]
  ```
  (2026-11-17 E1 검토: `Path`의 파일 시스템 조회, 나머지 `std::fs` 함수, 나머지 `std::env`, DNS 조회(`to_socket_addrs`)를 더했다. 그 전 목록은 흔한 호출만 막아 `dir.exists()` 같은 호출이 통과했다.)
  `std::thread::spawn`과 `std::time::Instant`는 허용한다: 작업자·준비·설명·WalletConnect 작업 스레드는 이식 가능한 std 스레드이고(Android에서도 JVM에 붙지 않는다, [15](15-android.md) §3.2), `Instant`는 지역 경과 시간만 잰다. App이 정한 기한과 비교하는 시각은 `yw_platform::Clock`을 거치므로 운영은 `GetTickCount64` 기준 그대로다. 예외는 항목별 `#[expect]` 둘: 로그 줄 시각(비공개 `logging::log_line_unix_ms`, `SystemTime`)과 디버그 빌드 전용 `fault_point`(`env::var_os`, 2026-11-17 E3에서 `workers::journal`과 함께 옮겨 왔다). 로그 줄 시계는 비공개라 다른 모듈이 벽시계로 쓸 수 없다. sink가 자기 줄(회전 실패)에 시각을 찍을 때는 `logging::format_line_now`로 완성된 줄만 받는다(2026-11-17 E1 검토: 그 전에는 `pub fn now_unix_ms`였다).

### 5.2 panic 금지와 오류

- `unwrap`·`expect`·`panic!`·`todo!`·`unimplemented!`·`dbg!`·`print*`·`std::process::exit`·`mem::forget`은 clippy deny. 예외: `#[test]` 함수와 `#[cfg(test)]` 모듈의 `unwrap`·`expect`(clippy.toml `allow-unwrap-in-tests`, `allow-expect-in-tests`). 통합 테스트의 도우미 함수는 `Result`를 반환한다. 늘 컴파일하는 시험 도우미 `yw_engine::testkit`(§2.3b)은 `cfg(test)` 밖이라 함수 단위 `#[expect(clippy::unwrap_used)]`와 `# Panics` 문서를 단다(2026-11-17 S2 E3: 실패한 단계는 실패한 시험이다).
- `main`은 `std::process::ExitCode`를 반환한다(소멸자가 돌아 비밀이 지워진다).
- pedantic lint를 개별로 끌 때는 항목 단위 `#[expect(clippy::<lint>, reason = "...")]`만 쓴다(사라지면 경고 → 실패).
- 오류는 모듈별 수동 enum + `impl Display` + `impl std::error::Error`. thiserror 등 매크로 크레이트 금지. 오류 값과 `Display`에 비밀·dApp/RPC 원문·URL·호스트·경로를 담지 않는다(고정 문구 + 숫자 코드, 대상 네트워크는 `NetworkId`).
- 파서(yw-json 전체, yw-core `bip39`·`bip32::xkey`·`codec::base58`·`vault`·`journal`(하위 모듈 포함)·`evm::{rlp, abi, decode, eip712}`·`sol::*`·`btc::*`)는 모듈 상단에 `#![deny(clippy::indexing_slicing)]`. 길이·금액 계산(yw-json, `evm::amount`, `btc` 수수료)은 `#![deny(clippy::arithmetic_side_effects)]`로 `checked_*`만 쓴다. release에도 `overflow-checks = true`이므로 남은 overflow는 abort(D28)다.

### 5.3 비밀 타입

`yw-core::secret`:

```rust
pub struct SecretBytes<const N: usize>(zeroize::Zeroizing<[u8; N]>);   // 키, 시드, DEK 복사본, 엔트로피
pub struct SecretVec(zeroize::Zeroizing<Vec<u8>>);     // 생성 시 용량 고정, 용량 초과 push는 오류(재할당 사본 방지)
pub struct SecretString(zeroize::Zeroizing<String>);   // 니모닉 문구, 비밀번호, API 키(같은 용량 규칙)
impl<const N: usize> SecretBytes<N> { pub fn new(src: &mut [u8; N]) -> Self /* src를 0으로 */; pub fn expose(&self) -> &[u8; N]; }
```

- `yw_core::secret`은 `pub use zeroize::{Zeroize, Zeroizing};`로 재수출한다. yw-app은 zeroize에 직접 의존하지 않고(D5) 이 재수출로 `Zeroizing<…>`을 쓴다. yw-core 공개 API는 `Zeroizing<…>`을 직접 반환해도 되고([02](02-core-keys-vault.md)) 위 래퍼를 써도 된다. 규칙은 같다.
- 래퍼는 `Clone`·`Copy`·`Display`·`PartialEq`·serde 계열을 구현하지 않는다. 비교는 `subtle::ConstantTimeEq`. `Debug`는 `SecretBytes<32>([REDACTED])`처럼 길이 외 정보를 출력하지 않는다.
- 비밀을 담은 일반 `[u8; N]`·`Vec`·`String` 지역 변수는 쓰고 난 즉시 `zeroize()`한다. 형 변환(UTF-16 ↔ UTF-8, hex 등)은 용량을 미리 정한 비밀 타입으로 직접 쓴다.
- yw-win은 zeroize를 쓸 수 없으므로 자체 `mem::wipe(&mut [u8])`/`wipe_u16`(`write_volatile` + `compiler_fence(SeqCst)`)과 `mem::WipeBuf`(용량 고정, Drop에서 wipe)를 쓴다. yw-win → yw-core 경계는 `with_secret(|bytes| …)` 클로저로 넘겨 yw-core 비밀 타입에 바로 복사한다.
- 잠금 해제 중 상주 지갑 비밀은 `yw_win::mem::LockedBox<SLOT_LEN>`(2,304바이트) 하나(= [02](02-core-keys-vault.md) §7.3 `SLOT_LEN`, `LockedSlot` 배치: [0..32) DEK, [32..320) 주 니모닉 passphrase, [320..2245) 다른 니모닉 7개의 record id·passphrase — 2026-11-07 D37 전에는 320바이트)뿐이다(D10). RPC·LLM API 키는 지갑 비밀이 아니며 해당 작업 스레드가 `SecretString`으로 프로세스 수명 동안 보관할 수 있다(D10).

### 5.4 로깅 (D28)

- 파일 로그는 yw-app만 쓴다. 위치·순환·한 줄 형식·수준은 [04](04-app-ui.md) §8, yw-host는 [05](05-browser.md)가 정한다. yw-core·yw-json·yw-win은 로그를 쓰지 않고 오류 값만 돌려준다.
- 로그 API는 정적 이벤트 이름과 타입이 정해진 필드만 받는다(`format!`으로 만든 임의 문자열을 받지 않는다). 문자열 필드는 `&'static str` 또는 yw-app이 만든 값(`NetworkId`, 오류 코드)뿐이다.
- 비밀 타입은 `Display`가 없으므로 넘길 수 없다. 기록 금지: 비밀, API 키, **RPC 엔드포인트 URL 전체와 그 호스트 이름**(D13: URL 전체가 비밀이다. QuickNode 호스트 `<이름>.<서브도메인>.quiknode.pro`에는 엔드포인트 이름이, 경로에는 토큰이 들어 있고 다른 공급자도 같은 위험이 있다. RPC 대상은 [02](02-core-keys-vault.md) §5.3 `NetworkId`(예 `eip155:11155111`, `solana:devnet`)로만 기록한다), dApp·RPC·확장이 보낸 원문, origin, 파일 경로(사용자명 포함), 라벨·메모. LLM 엔드포인트(D21)는 RPC 엔드포인트가 아니므로 호스트만 허용([06](06-llm-explain.md) §8, 경로·쿼리 금지). 허용: 주소(D28), tx 해시, 체인 ID, `NetworkId`, 메서드 이름, 오류 코드, 소요 시간, 개수.
- 크래시 덤프·텔레메트리 업로드 없음. yw-app은 시작 시 `process::exclude_from_error_reporting()`(§7.6)을 호출한다(**권고**, 실패해도 계속).

### 5.5 기타

- 스레드: 창은 UI 스레드 하나가 소유한다. 작업 스레드(키, RPC, pipe)는 결과를 큐에 넣고 `ui::Poster::post(msg, 0)`으로 깨운다([04](04-app-ui.md) §1.2–1.3). 메시지 `wParam`에 포인터를 넣지 않는다.
- 비밀은 스레드 사이로 옮길 때 소유권 이동만 한다(복사 금지).
- 문자열 표시는 항상 [03](03-evm.md)·[04](04-app-ui.md)의 표시 문자 규칙을 거친다. GDI 텍스트는 `DT_NOPREFIX`로 그린다(§7.7).
- 테스트 벡터 위치: 니모닉·개인키를 포함한 벡터는 §4.3의 면제 경로에만 둔다. 공식 벡터 목록은 [09](09-testing.md).

---

## 6. 아카이브 이식 목록

| 출처 | 대상 | 필수 변경 |
|---|---|---|
| `archive/spec-v2.4:crates/secret-core/src/error.rs:4-53` | `yw-core::error`, `vault` 오류 | thiserror 제거·수동 `Display`; `DerivationExhausted` 삭제; 오답 비밀번호와 변조는 같은 `AuthenticationFailed`(유지) |
| `archive/spec-v2.4:crates/secret-core/src/storage.rs:5-51` | `yw-core::vault` 저장소 trait | generation CAS 의미 유지, 구현은 yw-app(`yw-win::file`) |
| `archive/spec-v2.4:crates/secret-core/src/mnemonic.rs:12-208,272-341` | `yw-core::bip39` | bip39 크레이트 호출(3, 67, 84-97, 126-140)을 자체 구현으로; `english.txt` 내장; 생성 24단어만(D9); 가져오기 형태 규칙은 `archive/spec-v2.4:demo/sepolia-wallet/src/wallet_secret.rs:739-751`; NFKD 제거(D8) |
| `archive/spec-v2.4:crates/secret-core/src/mnemonic.rs:210-270` | `yw-core::password::Bip39Passphrase` | NFKD 제거, 0x20–0x7E 0–256자(D8), 정확한 용량 검사 유지 |
| `archive/spec-v2.4:crates/secret-core/src/bip32.rs:12-225,273-298,392-426,448-544` | `yw-core::bip32` | invalid-child 건너뛰기(227-271, 300-389, 428-446, 테스트 500-515) 삭제 → `Err(DerivationFailed)`; 임의 경로(BIP84 포함) 일반화; 주소 계산은 `evm::address`로 |
| `archive/spec-v2.4:crates/secret-core/src/password.rs:8-155` | `yw-core::password::VaultPassword` | NFC·공백 매핑 제거, 0x20–0x7E 12–128자(D8), 테스트 재작성 |
| `archive/spec-v2.4:crates/secret-core/src/vault.rs:16-39,540-801,865-887,1100-1159` | `yw-core::vault` | v3 형식([02](02-core-keys-vault.md))으로 재설계. 헤더 AAD·정확한 파라미터 거부·`Cursor`·`fill_random_nonzero` 패턴만 재사용; v1 골든(1373-1413) 폐기 |
| `archive/spec-v2.4:crates/secret-core/src/vault.rs:41-65,159-197,433-484,933-994,1198-1351` | `yw-core::vault` 백업 확인 | 상태 기계·상수 시간 비교·집계 후 판정 유지; 단어 수·문항 수는 [02](02-core-keys-vault.md) |
| `archive/spec-v2.4:crates/secret-core/src/signing.rs:14-120,250-279` | `yw-core::evm::sign` | `wallet_protocol::AuthorizedOperation` → `approval::Approved`([03](03-evm.md) §11.5); `recovery_id ≤ 1` 유지 |
| `archive/spec-v2.4:crates/secret-core/src/signing.rs:122-248` | `yw-core::evm::rlp` | `encode_length`의 saturating/`unwrap_or` → 정확한 오류; type 0/1 인코딩은 [03](03-evm.md)이 정한 벡터 재현 범위만 |
| `archive/spec-v2.4:crates/wallet-model/src/bounded.rs:1-478` | `yw-core::{hex, evm::address, evm::amount}` | EIP-55: 전부 소문자·전부 대문자·체크섬 일치 혼합만 허용(354-360, 196-199, 241-243 수정, 테스트 455-462 반전); U256 연산 추가(`archive/spec-v2.4:demo/sepolia-wallet/src/backend.rs:4204-4363`, `rpc.rs:153-180`, `erc20.rs:49-107`) |
| `archive/spec-v2.4:crates/wallet-model/src/codec.rs:1-206` | `yw-core::codec` | 변경 없음 |
| `archive/spec-v2.4:crates/wallet-model/src/operation.rs:1-605` | `yw-core::evm::{tx, eip191, eip712}` | 운영 경로는 type 2만(D19); `schema_id` 제거; 한도 상수 유지 |
| `archive/spec-v2.4:crates/wallet-model/src/chain.rs:1-158` | `yw-core::evm::chain` | `ChainIdentity {chain_id, genesis_hash}`·`BlockAnchor`만, 나머지 삭제 |
| `archive/spec-v2.4:crates/wallet-model/src/context.rs:42-229,322-424` | `yw-core::policy` | `BrowserOrigin`·고정 길이 ID 유지; localhost 토글(D22); `SimulationProvenance`(427-484)는 이식하지 않는다 — 시뮬레이션 결과·결과 없음의 표현은 [03](03-evm.md) §6(D15) |
| `archive/spec-v2.4:crates/eip712/src/schema.rs:100-233,426-543` + `error.rs:4-91` | `yw-core::evm::eip712` | serde·`json.rs` 삭제, 입력은 `yw_json::Value`([03](03-evm.md) §8); schema exception(90-98, 186-208) → D17; 해시 코어 불변 |
| `archive/spec-v2.4:crates/eip712/tests/vectors.rs:1-371` | `crates/yw-core/tests/evm_eip712.rs` | Ether Mail 벡터 유지, 212-256은 D17에 맞게 수정 |
| `archive/spec-v2.4:crates/wallet-protocol/src/approval.rs:16-541,708-765` | `yw-core::approval` | digest에서 registry·ruleset·rpc_observations·protocol_validity 제거; 시뮬레이션은 필수 조건이 아니다(D15: 결과 없음·revert도 고위험 확인 후 승인, 바인딩은 [03](03-evm.md) §6.5·§11.4); platform 창 타입 → 호출자 `now_ms` |
| `archive/spec-v2.4:crates/wallet-protocol/src/authorization.rs:36-325,470-837,957-1370` | `yw-core::approval` + `evm::display` | chain_registry·ReleaseChannel 삭제(390-445, 657-665, 796-955); wei-hex → 10진 단위; 512/1023바이트 거부 → 스크롤 표시; typed data 허용(D17) |
| `archive/spec-v2.4:crates/wallet-protocol/src/nonce.rs:1-1317` | `yw-core::journal` | ChainIdentity 단순화; 확정 슬롯 정리(4096 수명 상한 제거); D20 |
| `archive/spec-v2.4:crates/wallet-protocol/src/validation.rs:35-441` | `yw-core::evm::tx` | type 2만, `to` 없음 거부, dApp 수수료 무시(D19·D20); schema allowlist 삭제 |
| `archive/spec-v2.4:crates/wallet-protocol/src/error.rs:5-178` | `yw-core::policy::ProviderError` | 4001/4100/4200/-32000/-32602/-32603 매핑과 고정 문구 유지 |
| `archive/spec-v2.4:crates/wallet-protocol/src/policy.rs:1-127` | 버림 | |
| `archive/spec-v2.4:crates/key-agent/src/lib.rs:118-272,274-389` | yw-app `flow::evm`(서명 흐름) + `evm::sign` | settings lease·전송 바인딩 삭제; "서명 전 저널 → 서명 → 서명 후 검증 → 반환 전 저널" 순서 유지 |
| `archive/spec-v2.4:crates/key-agent/src/lib.rs:391-905` | `yw-core::evm::{rlp, tx}` | 엄격 디코더(`MAX_RLP_DEPTH` 4)·필드별 재검증·sender 복구를 서명 후 필수 검사로 |
| `archive/spec-v2.4:crates/key-agent/src/lib.rs:907-1051` | `crates/yw-core/src/evm/sign/tests.rs`(단위 테스트, [09] §3.5) | EIP-155 공식 예제 등 그대로 |
| `archive/spec-v2.4:crates/key-agent/src/vault_session.rs:27-751,876-1188` | yw-app 세션 + `yw-core::vault` | offline deadline(321-611) 삭제; 2계정 고정 일반화; 24단어 |
| `archive/spec-v2.4:crates/key-agent/src/durable.rs:1-44,84-156,725-1231,1452-2283` | `yw-core::journal` | 키는 DEK에서 HKDF(D7); `WindowsGenerationStore`(285-461) → yw-app 파일 저장; 4096 상한 → 정리 |
| `archive/spec-v2.4:crates/broker/src/lib.rs:24-225,390-930,992-1066` | `yw-core::policy` + yw-app `browser` | [05](05-browser.md) §3.1의 27개 메서드·route(`eth_sign` 없음); 수명 상한 → LRU·속도 제한; `require_chain_signing_eligibility`(259-279) 삭제 |
| `archive/spec-v2.4:crates/broker/src/params.rs:1-829` | yw-app `browser::params` (yw-json) | 알려진 버그 8개 수정([05](05-browser.md)), 707-726 테스트 반전 |
| `archive/spec-v2.4:crates/native-host/src/lib.rs:81-225,444-572` | `yw-json::frame` (+ yw-host) | serde → yw-json; `_setmode` unsafe(46-79) 삭제 → `yw_win::process::{StdIn, StdOut}` |
| `archive/spec-v2.4:crates/native-host/src/wire.rs:21-49,600-1038,1041-1575` | yw-app `browser::envelope` | 요청 단위 오류(D23), `event` 인코더 추가, ReleaseAttestation 삭제 |
| `archive/spec-v2.4:crates/native-host/src/wire.rs:297-578`, `main.rs:9-23` | 버림 | 동기 dispatcher·4096 프레임 상한·종료 코드 78 → 전이중 중계 재작성 |
| `archive/spec-v2.4:crates/approval-ui/src/lib.rs:15-466,647-989` | yw-app `ui::interaction` | 순수 상태 기계와 테스트 그대로; 스트림 codec(477-506) 삭제 |
| `archive/spec-v2.4:crates/approval-ui/src/native.rs:40-1090` | yw-app `ui::approval` on `yw-win::ui` | windows → windows-sys(yw-win 내부); `PRESENTED`(59, 88-90) 삭제; 클래스 1회 등록; `PostQuitMessage`(1013-1016) → 앱 메시지; 모달 루프 → 앱 루프 |
| `archive/spec-v2.4:crates/approval-wire/src/lib.rs:231-777,1212-1300` | `yw-core::approval` 표시 모델 + `evm::display` | Genesis/Ruleset/RpcObservations 필수(616-631) 삭제; NotPerformed 차단(729-754) 삭제 → 시뮬레이션 결과 없음·revert를 고위험 경고로 표시(D15·D16); typed data·ERC-20·시뮬레이션 의미 추가; 금지 문자 규칙(1277-1300) 유지 |
| `archive/spec-v2.4:crates/approval-wire/src/lib.rs:57-229,779-1210` | 버림 | hello/finish·wire codec |
| `archive/spec-v2.4:crates/secret-input-ui/src/recovery_native.rs:118-249,342-470` | `yw-win::ui::secure_text` | ASCII 정책별 입력(§7.7), 표시용 UTF-16 사본 즉시 wipe |
| `archive/spec-v2.4:crates/secret-input-ui/src/recovery_native.rs:615-679,1453-1607` | `yw-win::ui` 비밀 창 모드 | 숨긴 상태에서 캡처 제외 + 읽기 확인, 차단 메시지 목록 그대로; 실패 처리는 `ClassSpec.capture`(§7.7)로 분기; `PRESENTED`(69, 596-598) 삭제 |
| `archive/spec-v2.4:crates/secret-input-ui/src/lib.rs:18-73,472-572` | 참고만 | CredUI 쓰지 않음(D11: 직접 그림; CredUI 창은 캡처 제외 불가) |
| `archive/spec-v2.4:demo/sepolia-wallet/src/rpc.rs:866-1218,1228-1464,1981-2129` | yw-app `rpc`(공용 전송, `rpc/mod.rs`) | ureq → `yw-win::http`, serde → yw-json; id 카운터; 미지 필드 허용 |
| `archive/spec-v2.4:demo/sepolia-wallet/src/rpc.rs:491-856,2132-3760` | yw-app `rpc::evm` | 알케미 전용 URL 조립 → 네트워크별 엔드포인트 URL(D13: `apikeys.dpapi`의 `rpc:eip155:<chainId>`, 공급자 템플릿, [04](04-app-ui.md) §6.3); 메인넷 genesis 하나 → 등록된 체인마다 고정 genesis(내장 1·11155111은 상수, 999와 사용자 체인은 처음 연결·추가 시 고정, D14, [03](03-evm.md) §1); 한도는 [03](03-evm.md); 테스트는 가짜 transport |
| `archive/spec-v2.4:demo/sepolia-wallet/src/erc20.rs:1-583` | `yw-core::evm::{abi, decode, amount}` | 로직 그대로, 체인 매개변수화 |
| `archive/spec-v2.4:demo/sepolia-wallet/src/receive_qr.rs:1-262` | yw-app `ui::qr` + `evm::address` | egui 그리기(170-221) → `PaintDc::fill_rect`; 체인 ID 매개변수 |
| `archive/spec-v2.4:demo/sepolia-wallet/src/backend.rs:5228-5410,6148-6403` | `yw-win::file` | create_new → 쓰기 → FlushFileBuffers → MoveFileExW → 부모 flush 패턴 |
| `archive/spec-v2.4:demo/sepolia-wallet/src/backend.rs:6554-6773` | `evm::amount` + 수수료 정책 | Sepolia 데모 상한(75-83) 삭제, 정책은 [03](03-evm.md) |
| `archive/spec-v2.4:demo/sepolia-wallet/src/wallet_secret.rs:864-1176` | `crates/yw-core/src/{bip39,bip32,evm/address}/tests.rs`([09] §3.2–3.4) | 벡터 그대로 + Trezor BIP39 벡터([09](09-testing.md)) |
| `archive/spec-v2.4:demo/sepolia-wallet/src/vault_v2.rs:22-74` | 참고만 | HKDF 하위 키 info 분리, 테스트 전용 축소 KDF 파라미터 패턴 |
| `archive/spec-v2.4:crates/platform-windows/src/broker_channel.rs:505-558,704-760,889-918` | 참고만(`yw-win::pipe`) | SDDL·생성 플래그 대조용 |
| `archive/spec-v2.4:extension/` | `extension/`(그대로 유지) | M0: `tests/native-host-process.test.mjs`만 삭제; 버그·`key`·localhost는 M5([05](05-browser.md)) |
| `archive/spec-v2.4:scripts/release/audit-extension.mjs:1-225`, `release-manifest.mjs:98-283` | `scripts/audit-extension.mjs`, `scripts/lib/strict-json.mjs` | §4.4 |
| `scripts/privacy-scan.mjs:1-219`, `scripts/privacy-scan.test.mjs:1-243` (main 판, 유지 파일) | 같은 경로 | §4.3 |
| `archive/spec-v2.4:docs/protocol-contract.md:874-1313` | [05](05-browser.md) 참고 | |

---

## 7. yw-win 안전 API

공통: `pub struct WinError { pub api: &'static str, pub code: u32 }`(Debug·Clone·Copy·Eq, `Display` = `"<api> failed: 0x<code:08X>"`). 실패 시 `GetLastError()`를 즉시 읽고 `FormatMessageW`는 쓰지 않는다. 문자열 인자는 내부에서 NUL 종료 UTF-16으로 바꾸며 내부 NUL은 오류다. 공개 API에는 원시 핸들·포인터가 없고 모든 핸들은 `Drop`에서 닫는다. `lib.rs`는 `pub use error::WinError; pub use process::{current_user_sid_string, spawn_detached, allow_set_foreground_window, StdIn, StdOut};`로 [05](05-browser.md) §7.8의 경로를 그대로 제공한다(M3는 `WinError`·`allow_set_foreground_window`만; `pipe`와 나머지 재수출은 M5에서 추가).

feature 사용처: Foundation(핸들·오류·`LocalFree`), Graphics_Gdi(그리기), Graphics_GdiPlus(`image`, 이미지 파일 디코드, [13] §6), Networking_WinHttp(`http`), Security(`SECURITY_ATTRIBUTES`, `GetTokenInformation`, `CreateFileW`·`CreateNamedPipeW` 게이트), Security_Authorization(SDDL·SID 문자열), Security_Cryptography(DPAPI), Storage_FileSystem(`file`, 파이프 플래그, `GetFileType`), System_Console(`GetStdHandle`), System_DataExchange(클립보드), System_ErrorReporting(`WerAddExcludedApplication`), System_IO(`OVERLAPPED`, `GetOverlappedResult`, `CancelIoEx`), System_LibraryLoader(`GetModuleHandleW`, `SetDefaultDllDirectories`), System_Memory(`Virtual*`, `Global*`), System_Ole(`CF_UNICODETEXT`), System_Pipes, System_RemoteDesktop(`WTSRegisterSessionNotification`), System_SystemInformation(`GetTickCount64`, `GetTickCount`), System_Threading(뮤텍스·이벤트·`CreateProcessW`·`OpenProcessToken`), UI_Controls(`InitCommonControlsEx`), UI_HiDpi, UI_Input(`GetCurrentInputMessageSource`), UI_Input_Ime(`ImmAssociateContextEx`, `ui::window`), UI_Input_KeyboardAndMouse(`GetAsyncKeyState`, `GetKeyState`, `GetLastInputInfo`, `SetCapture`), UI_WindowsAndMessaging(창·메시지·`SetWindowDisplayAffinity`·`AllowSetForegroundWindow`, `WTS_*` 세션 변경 값·`WM_QUERYENDSESSION`·`WM_ENDSESSION`도 여기에 있다(확인함), 따라서 §7.7 `Msg` 추가에 feature 변경 없음).

### 7.1 `time`, `mem`

```rust
pub fn monotonic_ms() -> u64;      // GetTickCount64. yw-core에 넘기는 now_ms의 출처
pub fn system_idle_ms() -> Option<u64>;   // GetTickCount().wrapping_sub(LASTINPUTINFO.dwTime) (32비트 감김 처리). GetLastInputInfo 실패 → None:
                                           // 호출자는 앱 자체의 마지막 입력 시각으로 대신한다(0을 돌려주면 유휴 잠금이 영영 안 걸린다)
pub fn local_wall_ms(unix_ms: u64) -> Option<u64>;   // FileTimeToLocalFileTime(현재 표준시간대 편차): 표시용 현지 시각(활동 행, [04] §2.6)

pub struct LockedBox<const N: usize> { /* 페이지 1개; const 단언 1 ≤ N ≤ 4096; Send + Sync; Clone 없음 */ }   // yw-app: LockedBox<SLOT_LEN>(2,304) = [02] §7.3 슬롯
impl<const N: usize> LockedBox<N> {
    pub fn new_zeroed() -> Result<Self, WinError>;  // VirtualAlloc(4096, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE) → VirtualLock
    pub fn expose(&self) -> &[u8; N];
    pub fn expose_mut(&mut self) -> &mut [u8; N];
}   // Drop: 4096바이트 wipe → VirtualUnlock → VirtualFree(MEM_RELEASE). Debug: "LockedBox<N>([REDACTED])"
pub fn wipe(buf: &mut [u8]);       // write_volatile + compiler_fence(SeqCst)
pub fn wipe_u16(buf: &mut [u16]);
pub struct WipeBuf<T: Copy + Default> { /* 용량 고정 Vec<T>, 초과 push는 Err, Drop에서 wipe */ }
```

`VirtualLock` 실패(예: `ERROR_WORKING_SET_QUOTA`)는 `Err`로 돌려주고 대체 경로를 두지 않는다. 처리는 [02](02-core-keys-vault.md).

### 7.2 `file`, `dpapi`

```rust
pub enum FileError { NotFound, ReparsePoint, TooLarge, Os(WinError), Io(std::io::ErrorKind) }
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), FileError>;         // bytes ≤ 64 MiB
pub enum AtomicWrite { Durable, DirFlushFailed(FileError) }                      // 교체는 끝남; DirFlushFailed = 경고
pub fn atomic_write_detailed(path: &Path, bytes: &[u8]) -> Result<AtomicWrite, FileError>;   // 아래 (5) 실패를 경고로 구분
pub fn read_limited(path: &Path, max: u64) -> Result<Vec<u8>, FileError>;        // 크기 > max → TooLarge
pub fn read_limited_no_reparse(path: &Path, max: u64) -> Result<Vec<u8>, FileError>; // 재분석 지점이면 ReparsePoint(따라가지 않음):
                                                                                  // symlink_metadata 확인 후 FILE_FLAG_OPEN_REPARSE_POINT로
                                                                                  // 열어 핸들 속성을 다시 확인하고 읽는다(검토 L8). vault·meta·
                                                                                  // journal(+.prev)·settings.json·apikeys.dpapi 읽기에 쓴다
pub fn ensure_dir(path: &Path) -> Result<(), FileError>;                         // create_dir_all, 재분석 지점 거부
// atomic_write의 단계를 yw-app VaultStorage([02] §6.2 커밋 1–6단계)가 따로 쓰도록 공개한다(M3;
// 2026-11-25 A2-4a부터는 아래 WinFiles를 거쳐 yw-engine file_storage가 쓴다):
pub fn tmp_path(path: &Path) -> PathBuf;                                          // <target>.tmp
pub fn reject_reparse_point(path: &Path) -> Result<(), FileError>;                // 아래 (1)
pub fn write_new_synced(path: &Path, bytes: &[u8]) -> Result<(), FileError>;     // 아래 (3)
pub fn replace_file(from: &Path, to: &Path) -> Result<(), FileError>;            // 아래 (4)
pub fn rename_no_replace(from: &Path, to: &Path) -> Result<(), FileError>;       // MoveFileExW(WRITE_THROUGH), 대상이 있으면 실패
pub fn flush_dir(dir: &Path) -> Result<(), FileError>;                           // 아래 (5)
pub fn protect(plain: &[u8], entropy: &[u8]) -> Result<Vec<u8>, WinError>;        // dpapi, plain ≤ 1 MiB
pub fn unprotect(blob: &[u8], entropy: &[u8]) -> Result<WipeBuf<u8>, WinError>;   // dpapi
pub struct WinFiles;                                                              // yw_platform::files::Files 구현(2026-11-25 A2-4a)
```

- `WinFiles`(2026-11-25 A2-4a, [15](15-android.md) §17 A2-4a): yw-platform `files::Files`의 Windows 구현. 메서드마다 위 함수 하나(`ensure_dir`, `reject_reparse_point`, `read_limited_no_reparse`, `write_new_synced`, `replace_file`, `rename_no_replace`, `flush_dir`) 또는 그 전에 yw-app `store`가 직접 부르던 std 호출(`fs::remove_file`, `Path::exists`, `Path::is_file`, `fs::read_dir`)을 같은 인자로 부른다. 오류는 `FileError` → `FsError`(`ReparsePoint` → `Link`, `Os(WinError)` → `Os(code)`, 나머지는 같은 이름)로 바꾸며 Win32 코드는 그대로 남는다.

- `atomic_write`(spec.md §4.3): (1) 부모 디렉터리·대상이 재분석 지점(`symlink_metadata` + `FILE_ATTRIBUTE_REPARSE_POINT`)이면 `ReparsePoint` → (2) 남은 `<target>.tmp` 삭제 → (3) `OpenOptions::create_new`, 공유 0으로 열어 `write_all` → `sync_all`(= `FlushFileBuffers`) → 닫기 → (4) `MoveFileExW(tmp, target, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` → (5) 부모 디렉터리 자체를 `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT`·`GENERIC_WRITE`로 열어(재분석 지점은 따라가지 않고 그 자체를 연다 → 속성에 `FILE_ATTRIBUTE_REPARSE_POINT`가 있으면 `ReparsePoint`) `FlushFileBuffers`. (3)–(4) 실패 시 임시 파일 삭제를 시도하고 원래 오류를 돌려준다. (4)가 성공한 뒤 (5)만 실패하면 새 내용은 이미 제자리에 있으므로 `atomic_write`는 `Ok(())`, `atomic_write_detailed`는 `Ok(AtomicWrite::DirFlushFailed(e))`(경고: 정전 시 이름 바꾸기가 아직 디스크에 없을 수 있음)다. 임시 파일은 항상 같은 디렉터리(같은 볼륨)다.
- DPAPI: `CryptProtectData`/`CryptUnprotectData`, 현재 사용자 범위(`CRYPTPROTECT_LOCAL_MACHINE` 없음), `CRYPTPROTECT_UI_FORBIDDEN`, 설명·prompt NULL. 출력 버퍼는 복사 → `wipe` → `LocalFree`. `entropy` 값은 [04](04-app-ui.md).

### 7.3 `clipboard`

```rust
pub enum ClipError { Busy, TooLong, Os(WinError) }
pub fn set_text(owner: &ui::Window, text: &str) -> Result<(), ClipError>;               // 비밀 아님(주소 등), ≤ 4096자
pub fn set_secret_text(owner: &ui::Window, text: &[u16]) -> Result<SecretClip, ClipError>;  // ≤ 4096단위, 반환 = 이 복사의 nonce
pub fn clear_secret(owner: &ui::Window, clip: &SecretClip) -> Result<bool, ClipError>;  // 그 nonce가 아직 있을 때만 비움
pub fn try_clear_secret(owner: &ui::Window, clip: &SecretClip) -> Result<bool, ClipError>;  // 같음, OpenClipboard 1회·대기 없음(재시도용)
pub fn try_clear_secret_windowless(clip: &SecretClip) -> Result<bool, ClipError>;  // 같음, 창 없이 호출 스레드로 연다(패닉 훅)
impl SecretClip { pub const ANY: Self; }  // nonce와 상관없이 표지(16바이트)가 있으면 우리 복사(이전 실행이 남긴 것)
pub fn read_text(owner: &ui::Window, max_units: usize) -> Result<(WipeBuf<u16>, u32), ClipError>;  // (내용, 순번)
pub fn clear_if_unchanged(owner: &ui::Window, seq: u32) -> Result<bool, ClipError>;     // 순번이 같을 때만 비움
```

- 공통: `OpenClipboard(owner)`(20 ms 간격 5회, 실패 시 `Busy`) … `CloseClipboard`. 텍스트는 `GlobalAlloc(GMEM_MOVEABLE)` 메모리에 UTF-16으로 직접 쓰고 `SetClipboardData(CF_UNICODETEXT = 13)`.
- `set_secret_text`: `EmptyClipboard` → `RegisterClipboardFormatW`로 얻은 `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory`, `CanUploadToCloudClipboard`에 각각 DWORD 0 → 등록 형식 `YourWalletV3SecretClipNonce`에 복사마다 새 16바이트 난수 → 마지막에 텍스트 → `CloseClipboard` → 그 nonce(`SecretClip`) 반환. 제외 형식·nonce 하나라도 실패하면 텍스트 없이 `EmptyClipboard` 후 오류. `SetClipboardData`가 실패하면(소유권이 넘어가지 않음) 블록을 잠가 0으로 지운 뒤 `GlobalFree`. 순번으로 판정하지 않는 이유는 [04](04-app-ui.md) §4.8.
- `read_text`: `GlobalSize`가 0(실패 또는 빈 블록)이면 텍스트 없음, NUL은 처음 `max_units + 1`단위까지만 찾는다(그 안에 없고 블록이 더 길면 `TooLong`).
- 자동 삭제(D11 30초)는 yw-app 타이머가 `clear_secret(owner, clip)`으로 한다. 그 nonce가 없으면(사용자가 이후 다른 것을 복사) 건드리지 않는다. 잠금·종료 때도 같은 호출이고, `Busy`면 yw-app이 `try_clear_secret`으로 다시 시도한다([04](04-app-ui.md) §4.8). 프로세스가 지우기 전에 끝나 nonce를 잃은 복사는 다음 시작 때 `clear_secret(owner, &SecretClip::ANY)`가, 패닉 때는 훅의 `try_clear_secret_windowless(&SecretClip::ANY)`가 지운다([04](04-app-ui.md) §1.5-6, §4.8).
- 시스템이 해제한 GlobalAlloc 메모리는 지워지지 않는다(§2.2 범위 밖).

### 7.4 `http`

2026-11-17: `Client` 밖의 타입·상수·헤더 규칙은 yw-platform `http`로 옮겼다(§2.3a). yw-win `http`에는 `Client`만 남고 재수출하지 않는다. 그 전에는 모두 yw-win `http`에 있었고 `HttpError::Os`가 `WinError`(API 이름 + 코드)를 담았으며, WebSocket의 101 아닌 응답은 `Os(WinError { api: "WinHttpReceiveResponse", code: <HTTP 상태> })`였다.

```rust
// yw_platform::http
pub struct HttpsUrl { /* 원문 */ }      // Debug/Display: "https://[redacted]" (호스트·경로·쿼리 모두 숨김 — RPC URL 전체가 비밀, D13)
impl HttpsUrl { pub fn parse(s: &str) -> Result<Self, HttpError>;
                pub fn host(&self) -> &str;   // 전송 계층용(소문자, IPv6는 대괄호 포함). RPC 엔드포인트의 host는 로그에 남기지 않는다(§5.4).
                                              // LLM 엔드포인트는 표시·로그에 쓴다([06] §2.2·§6·§8)
                pub fn expose(&self) -> &str; pub fn path(&self) -> &str; pub fn port(&self) -> Option<u16>; }
pub struct LoopbackUrl { /* 원문 */ }   // Debug/Display: "http://<host>[:port]/…"
impl LoopbackUrl { pub fn parse(s: &str) -> Result<Self, HttpError>;
                   pub fn host(&self) -> &str; pub fn path(&self) -> &str /* 전송 계층용, 로그 금지 */; pub fn port(&self) -> Option<u16>; }
pub enum EndpointUrl { Https(HttpsUrl), Loopback(LoopbackUrl) }   // LLM 엔드포인트(D21). RPC는 HttpsUrl만(D13)
impl EndpointUrl { pub fn parse(s: &str) -> Result<Self, HttpError>; }   // scheme으로 분기
pub struct Timeouts { pub resolve_ms: u32, pub connect_ms: u32, pub send_ms: u32, pub receive_ms: u32 }  // Default 없음
impl Timeouts { pub fn total_ms(&self) -> u64; }   // 요청 전체 기한 = 네 값의 합(포화)
pub struct Response { pub status: u16, pub content_type: Option<String>, pub body: Vec<u8> }
pub enum HttpError { InvalidUrl, InvalidHeader, Timeout, Tls, TooLarge,
                     UpgradeRefused(u16) /* WebSocket 전용(yw-win `ws`): 업그레이드에 101 대신 온 HTTP 상태 */,
                     Os(u32) /* OS 오류 코드만 */ }
// Display: "invalid URL" | "invalid header" | "HTTP timeout" | "TLS failure" | "HTTP payload too large"
//          | "WebSocket upgrade refused: HTTP <n>" | "OS error 0x<code:08X>" — URL·호스트·API 이름·응답 본문 없음
pub const MAX_URL_BYTES: usize = 2048; pub const MAX_REQUEST_BODY: usize = 1_048_576; pub const MAX_RESPONSE_CAP: usize = 16 * 1_048_576;
pub const MAX_HEADER_VALUE: usize = 4096; pub const MAX_CONTENT_TYPE_BYTES: usize = 256;
pub fn valid_header(name: &str, value: &[u8]) -> bool;
pub struct HttpReply { pub status: u16, pub body: Vec<u8> }
pub trait Transport: Send + Sync {   // RPC 파이프라인의 전송 이음매(실제 클라이언트 또는 시험용 가짜)
    fn post_json(&self, url: &HttpsUrl, body: &[u8], max_response: usize) -> Result<HttpReply, HttpError>;
    fn http_get(&self, url: &HttpsUrl, max_response: usize) -> Result<Response, HttpError> { Err(HttpError::InvalidUrl) }
    fn http_post_text(&self, url: &HttpsUrl, body: &[u8], max_response: usize) -> Result<Response, HttpError> { Err(HttpError::InvalidUrl) }
}

// yw_win::http
pub struct Client { /* 세션 핸들 + 종류(Https | Loopback); Send + Sync */ }
impl Client {
    pub fn new(timeouts: Timeouts) -> Result<Self, HttpError>;            // HTTPS 전용
    pub fn new_loopback(timeouts: Timeouts) -> Result<Self, HttpError>;   // loopback http 전용
    pub fn post(&self, url: &EndpointUrl, headers: &[(&str, &str)], body: &[u8], max_response: usize) -> Result<Response, HttpError>;
    pub fn post_json(&self, url: &HttpsUrl, bearer: Option<&[u8]>, body: &[u8], max_response: usize) -> Result<Response, HttpError>;
    pub fn get(&self, url: &HttpsUrl, max_response: usize) -> Result<Response, HttpError>;
}
impl yw_platform::http::Transport for Client { /* post_json(bearer 없음)·get·post(Content-Type: text/plain) */ }
```

2026-11-17 S2: `Transport`와 `HttpReply`는 yw-app `rpc`에서 yw-platform `http`로, `impl Transport for Client`는 yw-app `rpc`에서 yw-win `http`로 옮겼다(내용은 같다). yw-app `rpc`는 `pub use yw_platform::http::{HttpReply, Transport}`로 다시 내보내므로 `rpc::Transport` 경로는 그대로다. `http_get`(비트코인 인덱서, [08](08-bitcoin.md) §4.1)과 `http_post_text`(Esplora `POST /tx`, [08] §11.3)의 기본 구현은 아무것도 보내지 않고 `InvalidUrl`로 실패한다.

- `HttpsUrl`: `https://`만(스킴은 대소문자 무관, 정규형은 소문자), host `[a-z0-9.-]{1,253}`(소문자화) 또는 대괄호 IPv6 리터럴(`[` hex·`:`(`::` 한 번)·선택 점 IPv4 꼬리 `]`, zone id `%` 없음, 소문자화, `WinHttpConnect`에는 대괄호 없이 — 루프백 `[::1]`과 같은 경로; 보안 검토 S16), 포트 1–65535 선택, 경로는 `/`로 시작하는 출력 가능 ASCII(공백 없음), 전체 ≤ 2048바이트, userinfo·fragment 거부. `LoopbackUrl`: `http://`만, host는 `127.0.0.1`·`localhost`(소문자화)·`[::1]`(IPv6 리터럴) 중 하나, 포트·경로·길이·거부 규칙은 `HttpsUrl`과 같다. 클라이언트 종류와 URL 종류가 다르면 `InvalidUrl`.
- 세션: `new`는 `WinHttpOpen("YourWallet/3", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, NULL, NULL, 0)`(동기)이고 `WINHTTP_OPTION_SECURE_PROTOCOLS = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3` 설정이 실패하면 `new` 실패. `new_loopback`은 `WINHTTP_ACCESS_TYPE_NO_PROXY`. 공통: `WINHTTP_OPTION_REDIRECT_POLICY = WINHTTP_OPTION_REDIRECT_POLICY_NEVER`, `WinHttpSetTimeouts`, `WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE = 16384`. LLM은 RPC와 다른 `Client`(세션)를 쓴다([06](06-llm-explain.md) §4.1).
- 시간 제한(Default 없음, 호출자가 정함): RPC([03](03-evm.md) §1.4, 07·08 공용) `Timeouts { 5000, 5000, 10000, 10000 }`, LLM `Timeouts { 10000, 10000, 10000, 10000 }`. WinHTTP 값은 단계별(수신은 읽기 한 번마다)이므로, 요청마다 전체 기한 = 네 값의 합(RPC 30 s, LLM 40 s)을 두고 본문 읽기 반복이 그것을 넘지 않게 한다: 읽기마다 남은 시간을 확인해 지났으면 `Timeout`, 다음 읽기의 `WINHTTP_OPTION_RECEIVE_TIMEOUT`을 `min(receive_ms, 남은 시간)`으로 줄인다(바이트를 조금씩 흘리는 서버가 요청을 무한히 붙잡지 못한다). 앞 단계도 같은 기한 안에 둔다: `WinHttpSendRequest` 전에 요청 핸들에 `WinHttpSetTimeouts(min(resolve_ms, 남은), min(connect_ms, 남은), min(send_ms, 남은), min(receive_ms, 남은))`, `WinHttpReceiveResponse` 전에 다시 `WinHttpSetTimeouts`(남은 시간 기준)와 `WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT = min(receive_ms, 남은 시간)`(기본 90 s이고 `WinHttpSetTimeouts`가 바꾸지 않는다). 각 값은 최소 1 ms, 기한이 이미 지났으면 단계를 시작하지 않고 `Timeout`, 설정 실패는 요청 실패다. 호출자는 여전히 자기 기한(03 호출당 10 s, 06 `REQUEST_DEADLINE_MS`)을 넘겨 돌아온 결과를 `Timeout`으로 보고 버린다.
- 요청: HTTPS만 `WINHTTP_FLAG_SECURE`(loopback은 없음). `WINHTTP_OPTION_DISABLE_FEATURE = WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_AUTHENTICATION`. `post`는 호출자 헤더만 보낸다(이름 `^[A-Za-z0-9-]{1,64}$`, 값 0x20–0x7E ≤ 4096바이트, 위반은 `InvalidHeader`). `post_json`·`get`은 같은 내부 경로의 래퍼다: `Accept: application/json`, POST에 `Content-Type: application/json`, `bearer`가 있으면 `Authorization: Bearer <값>`. 헤더 버퍼는 `WipeBuf<u16>`. Origin 헤더 없음(D13). `SECURITY_FLAG_IGNORE_*` 금지. 인증서 폐기 확인(`WINHTTP_OPTION_ENABLE_FEATURE = WINHTTP_ENABLE_SSL_REVOCATION`)은 켜지 않는다: CRL/OCSP 응답자에 닿지 못하는 네트워크(캡티브 포털, 필터링, 공급자 쪽 장애)에서 TLS 핸드셰이크 자체가 실패해 RPC·LLM이 모두 막히기 때문이다. 체인 검증은 그대로다.
- 응답: 상태 코드(`WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER`)와 `WINHTTP_QUERY_CONTENT_TYPE`(없거나 256바이트 초과·비ASCII면 `None`)를 그대로 돌려준다. `Content-Length` 또는 누적 읽기가 `max_response`(≤ 16 MiB)를 넘으면 본문을 더 읽지 않고 즉시 `TooLarge`. 요청 본문 ≤ 1 MiB. `ERROR_WINHTTP_TIMEOUT`(12002) → `Timeout`, `ERROR_WINHTTP_SECURE_FAILURE`(12175) → `Tls`, 그 밖의 WinHTTP 실패는 `Os(GetLastError 코드)`, 상태 코드가 u16을 넘으면 `Os(0)`. `UpgradeRefused`는 일반 요청에서 나오지 않는다(상태는 `Response::status`). 오류에 URL·호스트를 넣지 않는다. 호출자(yw-app RPC 계층)는 RPC 실패를 로그·화면 오류에 `NetworkId`·메서드 이름·`HttpError` 종류·HTTP 상태로만 남긴다(§5.4, D13).
- `[::1]`은 `WinHttpConnect`에 대괄호 없이(`::1`) 넘긴다(구현 시 확인, §8-3). `http`와 `ws`가 같은 도우미(`connect_host`)를 쓴다(2026-11-17: 그 전에는 `ws`가 대괄호째 넘겨 IPv6 리터럴 릴레이 URL에 연결할 수 없었다).
- `ws`(WebSocket, [13](13-walletconnect.md) §4): 업그레이드 응답이 101이 아니면 `HttpError::UpgradeRefused(상태)`(u16을 넘으면 65535). yw-app은 401·403만 릴레이의 프로젝트 ID 거부(`ConnectError::Unauthorized`)로 보고 나머지는 네트워크 실패로 본다(`walletconnect::worker::connect_error`). `WebSocket`은 `yw_platform::ws::WsLink`를 구현한다(`send` = `send_text` 성공 여부, `receive` = 텍스트 프레임 또는 닫힘·오류 시 `None`, `abort`; 2026-11-17 S2: yw-app `walletconnect::worker`의 `impl RelayLink for WebSocket`을 그대로 옮김).

### 7.5 `pipe`

```rust
pub fn wallet_pipe_name(user_sid: &str) -> String;   // r"\\.\pipe\YourWallet.v3." + sid (D24)
pub fn user_only_sddl(user_sid: &str) -> String;     // "O:" + sid + "D:P(A;;GA;;;" + sid + ")"
pub enum ServerError { AlreadyExists, Os(WinError) }
pub struct Server { /* 대기 인스턴스, 활성 연결 수(Arc 카운터) */ }
impl Server {
    pub fn create(name: &str, sddl: &str) -> Result<Self, ServerError>;
    pub fn accept(&mut self) -> Result<Duplex, ServerError>;            // 블록
}
pub enum ConnectError { NotFound, Busy, Other(u32) }
pub fn connect_client(name: &str) -> Result<Duplex, ConnectError>;
pub fn wait(name: &str, timeout_ms: u32) -> bool;                       // WaitNamedPipeW
pub struct Duplex { /* overlapped 핸들 */ }
impl Duplex {
    pub fn split(self) -> (PipeReader, PipeWriter);                     // PipeReader: Read + Send, PipeWriter: Write + Send
    pub fn server_pid(&self) -> Option<u32>;                            // GetNamedPipeServerProcessId
    pub fn client_pid(&self) -> Option<u32>;                            // GetNamedPipeClientProcessId
    pub fn owner_sid(&self) -> Result<String, WinError>;                // GetSecurityInfo(handle, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION)
    pub fn owned_by_current_user(&self) -> bool;                        // owner_is(owner_sid(), current_user_sid_string())
}
pub fn owner_is(owner: Result<String, WinError>, expected: Result<String, WinError>) -> bool;   // 둘 다 Ok, 비어 있지 않음, 같음
impl PipeReader { pub fn cancel_handle(&self) -> PipeCanceller; }       // PipeCanceller: Send, cancel() = CancelIoEx
// M5 추가: yw-app 종료 시 accept를 멈추는 정지 핸들과 R-P2(DACL 확인)용 보안 요약
// ServerError::Stopped; impl Server { pub fn stop_handle(&self) -> ServerStop /* Clone + Send + Sync, stop() */;
//   pub fn security_summary(&self) -> Result<SecuritySummary, WinError>; } // GetSecurityInfo: owner SID, protected, ACE 목록(type, mask, SID)
```

- `Server::create`: SDDL → `ConvertStringSecurityDescriptorToSecurityDescriptorW`(`bInheritHandle = FALSE`, `LocalFree`로 해제). 첫 인스턴스 `CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 4, 65536, 65536, 1000, &sa)`. `ERROR_ACCESS_DENIED` → `AlreadyExists`(다른 yw-app 또는 선점). 수치·처리는 [05](05-browser.md) §8.1과 같다.
- `accept`: 대기 인스턴스에 `ConnectNamedPipe`(overlapped, `ERROR_PIPE_CONNECTED`도 성공). 연결되면 활성 연결 수 < 4일 때 `FILE_FLAG_FIRST_PIPE_INSTANCE`만 뺀 같은 인자로 다음 대기 인스턴스를 만든 뒤 `Duplex`를 돌려준다. 4개가 모두 연결 중이면 하나가 닫힐(`Duplex` 양쪽 반이 drop) 때까지 기다렸다가 만든다. 이름이 사용자마다 고정이라, 우리 인스턴스가 모두 닫힌 사이 다른 사용자가 같은 이름으로 파이프를 만들면 첫 인스턴스 플래그 없는 다음 인스턴스가 그 파이프에 붙는다. 그래서 `create`는 첫 인스턴스의 보안 요약(소유자·DACL 보호·ACE)을 읽어 두고, 이후 인스턴스마다 같은 요약인지 확인한다(보안 설명자는 파이프 단위로 공유된다). 다르면 그 인스턴스를 닫고 `AlreadyExists`(yw-app은 경고 로그 후 재시도).
- `connect_client`: `CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL)`. `ERROR_FILE_NOT_FOUND` → `NotFound`, `ERROR_PIPE_BUSY` → `Busy`(호출자가 `wait` 후 재시도), 그 밖 → `Other(code)`.
- 서버 소유자 확인: 클라이언트 핸들의 `owner_sid()`는 서버가 파이프에 준 소유자다(`GENERIC_READ`에 `READ_CONTROL` 포함). 다른 사용자의 프로세스는 소유자를 이 사용자 SID로 둘 수 없으므로(`SeRestorePrivilege` 필요) 이름을 선점한 파이프를 가려낸다. yw-host는 hello를 보내기 전에 `owner_is(owner_sid(), current_user_sid_string())`가 아니면 연결을 버리고 UNAVAILABLE(요청마다 4900)로 간다([05](05-browser.md) §8.1). yw-app의 SDDL(`O:<SID>`)은 관리자 권한으로 실행돼도 소유자를 사용자 SID로 둔다.
- 서버 프로세스 확인: 같은 사용자의 Low 무결성 프로세스는 소유자 확인을 통과하는 파이프를 만들 수 있으므로, yw-host는 이어서 `server_pid()`(`GetNamedPipeServerProcessId`)를 `security::verify_process(pid, <yw-host 폴더>\yw-app.exe)`로 확인하고(§7.6) 실패하면 마찬가지로 hello 없이 UNAVAILABLE로 간다. 검증된 pid만 `allow_set_foreground_window`에 넘긴다.
- 모든 I/O는 overlapped(호출마다 `OVERLAPPED` + 수동 리셋 이벤트, `GetOverlappedResult(wait = TRUE)`): 동기 핸들에서는 대기 중인 `ReadFile`이 다른 스레드의 `WriteFile`을 막아(동기 파일 객체 직렬화) 전이중 중계가 불가능하다. 한 핸들을 두 반쪽이 공유하고(`Arc`), 마지막 반쪽이 drop될 때 `CloseHandle`만으로 닫는다: `DisconnectNamedPipe`는 상대가 아직 읽지 않은 데이터(예: 마지막 hello-reject)를 버리므로, 클라이언트가 연결 완료 전에 떠난 인스턴스를 다시 쓸 때만 부른다. `ERROR_BROKEN_PIPE`·`ERROR_PIPE_NOT_CONNECTED`·0바이트 읽기는 `Read`의 EOF(`Ok(0)`). `PipeCanceller::cancel` 뒤에는 대기 중인 읽기·쓰기가 `ERROR_OPERATION_ABORTED`로 끝나고, 이후 읽기·쓰기는 시작하지 않고 같은 오류다. 프레임 형식은 [05](05-browser.md).

### 7.6 `session`, `process`

```rust
pub fn register_session_notifications(window: &ui::Window) -> Result<(), WinError>;   // WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION)
pub fn unregister_session_notifications(window: &ui::Window);                          // WTSUnRegisterSessionNotification
pub fn init_process() -> Result<(), WinError>;             // SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)
pub fn current_user_sid_string() -> Result<String, WinError>;   // OpenProcessToken(TOKEN_QUERY) → GetTokenInformation(TokenUser) → ConvertSidToStringSidW → LocalFree
pub enum InstanceError { AlreadyRunning, Os(WinError) }
pub struct SingleInstance { /* 뮤텍스 핸들 + 사설 네임스페이스 핸들, 프로세스 끝까지 보유 */ }
impl SingleInstance { pub fn acquire_private(boundary: &str, alias: &str, name: &str) -> Result<Self, InstanceError>; }   // 이름은 [04] §1.1
// security (spec/05 §8.1 H1, [04] §1.1·§1.4-3)
pub const MEDIUM_INTEGRITY_RID: u32 = 0x2000;
pub fn process_integrity_rid(pid: u32) -> Result<u32, WinError>;   // OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) → OpenProcessToken(TOKEN_QUERY) → GetTokenInformation(TokenIntegrityLevel) → 마지막 하위 권한
pub fn process_image_path(pid: u32) -> Result<PathBuf, WinError>;  // QueryFullProcessImageNameW(PROCESS_NAME_WIN32)
pub fn same_file_path(a: &Path, b: &Path) -> bool;                  // 둘 다 fs::canonicalize 후 유니코드 대문자화 비교, 해석 실패 = false
pub enum ProcessCheckError { Query(WinError), LowIntegrity(u32), OtherImage }
pub fn verify_process(pid: u32, expected_image: &Path) -> Result<(), ProcessCheckError>;   // 무결성 ≥ Medium && 이미지 == expected_image
pub fn current_session_id() -> Result<u32, WinError>;              // ProcessIdToSessionId
pub struct PathSecurity { pub owner: String, pub dacl_present: bool, pub dacl_protected: bool, pub aces: Vec<PathAce>, pub label: Option<PathAce> }
pub fn path_security(path: &Path) -> Result<PathSecurity, WinError>;   // GetNamedSecurityInfoW(OWNER | DACL | LABEL)
pub struct PrivateDir { pub created: bool, pub repaired: bool, pub entries_repaired: u32 }
pub enum PrivateDirError { Untrusted, NotPlainDir, Os(WinError), Io(io::ErrorKind) }
pub fn ensure_private_dir(path: &Path, user_sid: &str) -> Result<PrivateDir, PrivateDirError>;   // 데이터 폴더 ACL([04] §1.4-3)
pub fn spawn_detached(exe: &Path, args: &[&str]) -> Result<(), WinError>;
pub fn allow_set_foreground_window(pid: u32) -> bool;     // AllowSetForegroundWindow
pub struct StdIn;  pub struct StdOut;                     // Read / Write: GetStdHandle + ReadFile / WriteFile (버퍼 없음)
pub fn std_handles_are_pipes() -> bool;                   // GetFileType(stdin/stdout) == FILE_TYPE_PIPE
pub fn exclude_from_error_reporting() -> Result<(), WinError>;   // WerAddExcludedApplication(현재 exe의 파일 이름 `yw-app.exe`, FALSE): WER은 파일 이름으로 맞추므로 전체 경로는 맞지 않는다
```

- 세션: 알림은 `WM_WTSSESSION_CHANGE`의 `ui::Msg::SessionLock`(`WTS_SESSION_LOCK` 0x7)/`SessionUnlock`(`WTS_SESSION_UNLOCK` 0x8)/`SessionDisconnect`(`WTS_CONSOLE_DISCONNECT` 0x2·`WTS_REMOTE_DISCONNECT` 0x4)/`SessionLogoff`(`WTS_SESSION_LOGOFF` 0x6), `WM_POWERBROADCAST`의 `Suspend`/`Resume`(`PBT_APMSUSPEND`/`PBT_APMRESUMEAUTOMATIC`), Windows 종료·로그오프의 `QueryEndSession`(`WM_QUERYENDSESSION`)/`EndSession`(`WM_ENDSESSION`)으로 온다(디코딩 §7.7). 등록 실패(`RPC_S_INVALID_BINDING` 등)의 재시도 정책은 yw-app([04](04-app-ui.md) §1.4). `WM_POWERBROADCAST`·`WM_QUERYENDSESSION`·`WM_ENDSESSION`은 최상위 창에만 오므로 알림을 받는 창은 `HWND_MESSAGE`가 아닌 최상위 창(숨김 가능)이다. 창 파괴 전에 `unregister_session_notifications`.
- `init_process`: yw-app([04](04-app-ui.md) §1.4)과 yw-host(`main` 첫 줄, 실패해도 계속) 모두 시작하자마자 부른다.
- `acquire_private`: `CreateBoundaryDescriptorW(boundary)` + `AddSIDToBoundaryDescriptor(현재 사용자 SID)` + `AddIntegrityLabelToBoundaryDescriptor(S-1-16-8192)` → `CreatePrivateNamespaceW(DACL D:P(A;;GA;;;<사용자 SID>), alias)`, `ERROR_ALREADY_EXISTS`면 `OpenPrivateNamespaceW`(사라졌으면 최대 5회), 같은 프로세스가 이미 연 별칭(`ERROR_DUP_NAME`)은 `AlreadyRunning` → `CreateMutexW(같은 DACL, FALSE, "<alias>\<name>")`, `ERROR_ALREADY_EXISTS`(183)면 핸들을 닫고 `AlreadyRunning`. 네임스페이스는 `ClosePrivateNamespace(h, 0)`으로 닫는다(파괴하지 않는다: 다른 인스턴스가 열고 있을 수 있다). `Local\` 이름 뮤텍스는 세션의 아무 프로세스(Low 무결성 포함)나 먼저 만들어 점유할 수 있어 쓰지 않는다.
- `verify_process`: 열거나 읽지 못하면 `Query`(거부). Low(0x1000)·Untrusted는 `LowIntegrity`. 이미지가 다르면 `OtherImage`. yw-host의 pipe 서버 검증([05](05-browser.md) §8.1)과 yw-app의 두 번째 인스턴스 인계([04](04-app-ui.md) §1.1)가 쓴다.
- `ensure_private_dir`: 없으면 `CreateDirectoryW` + SDDL `O:<SID>D:PAI(A;OICI;FA;;;<SID>)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)S:(ML;OICI;NRNW;;;ME)`. 있으면 재분석 지점·파일이면 `NotPlainDir`, 소유자가 사용자·SYSTEM·Administrators가 아니면 `Untrusted`, 그 상태가 아니면 `SetNamedSecurityInfoW(DACL | PROTECTED_DACL)` + `(LABEL)`로 고친다(다른 SID 허용이 남으면 `Untrusted`). 이어서 바로 안의 항목(재분석 지점 제외): 소유자가 셋 밖이면 `Untrusted`, 다른 SID 허용 ACE가 있으면 빈 비보호 DACL(`UNPROTECTED_DACL`)로 바꿔 상속 ACE만 남긴다. 규칙 전체는 [04](04-app-ui.md) §1.4-3.
- `spawn_detached`: 인자는 `^[A-Za-z0-9._:-]{1,64}$`만 허용(`--background` 포함), exe 경로에 `"`가 있으면 오류, 명령줄 = `"<exe>" <args…>`. `CreateProcessW(…, bInheritHandles = FALSE, DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB, NULL, <exe 디렉터리>, …)`, `ERROR_ACCESS_DENIED`면 `CREATE_BREAKAWAY_FROM_JOB` 없이 1회 재시도. 프로세스·스레드 핸들은 즉시 닫는다. 핸들 상속을 끄는 이유: yw-host가 Chrome에서 받은 표준 핸들(파이프)이 yw-app에 복제되면 yw-host가 끝나도 Chrome 쪽 파이프 끝이 닫히지 않는다. std `Command`는 `bInheritHandles = TRUE`로 프로세스를 만들므로 쓰지 않는다.
- `StdIn`/`StdOut`은 CRT 텍스트 모드·std 콘솔 처리·`LineWriter`를 거치지 않는 원시 바이트 입출력이다(yw-host, [05](05-browser.md) §7.2). `StdOut::flush`는 아무 일도 하지 않는다(버퍼 없음).

### 7.7 `ui`, `input`

```rust
pub fn init() -> Result<(), WinError>;   // SetProcessDpiAwarenessContext(PER_MONITOR_AWARE_V2) + InitCommonControlsEx. 첫 창 전 1회.
                                         // 매니페스트가 이미 PMv2를 정한 경우의 ERROR_ACCESS_DENIED(5)는 성공으로 본다([04] §1.6)
pub enum CaptureExclusion { Required /* 니모닉·개인키 표시 창 */, Preferred /* 비밀번호·니모닉·개인키 입력 창 */ }
pub struct ClassSpec { pub name: &'static str, pub secret: bool, pub capture: CaptureExclusion }   // capture는 secret = true일 때만 의미
pub fn register_class(spec: &ClassSpec) -> Result<(), WinError>;                 // 이름마다 1회, 두 번째는 Ok(()). 클래스 아이콘([04] §1.7):
                                         // 실행 파일의 RT_GROUP_ICON 1을 LoadImageW로 SM_CXICON·SM_CXSMICON(시스템 DPI) 크기로 한 번 읽어
                                         // hIcon·hIconSm에 쓴다(프로세스 수명, 해제하지 않음). 리소스가 없으면(테스트 바이너리) IDI_APPLICATION
pub enum WindowKind { Main, Owned { owner: Hwnd }, Floating /* 소유자 없는 대화 상자형: 승인 창 */, Child { parent: Hwnd } /* WS_CHILD|WS_VSCROLL 패널 */, HiddenTopLevel }
pub struct WindowSpec { /* builder: WindowSpec::new(class, kind).title(&str).size(w, h /* DIP */).min_size(w, h).visible(bool).topmost(bool).resizable(bool) */ }
pub fn create_window(spec: &WindowSpec, handler: Box<dyn Handler>) -> Result<Window, UiError>;
pub fn exclude_from_capture(w: &Window) -> Result<(), UiError>;                  // 설정 후 읽기 확인(비밀 클래스는 create_window가 호출)
pub trait Handler { fn on(&mut self, w: &Window, m: &Msg) -> Reply; }
pub enum Reply { Default, Handled(isize) }
pub enum Msg { Create, Paint, Size { w: i32, h: i32 }, DpiChanged { dpi: u32 }, Char(u16), KeyDown { vk: u16, repeat: bool },
  KeyUp { vk: u16 }, MouseDown { x: i32, y: i32 }, MouseUp { x: i32, y: i32 }, MouseMove { x: i32, y: i32 }, Wheel(i16),
  MouseActivate, Timer(usize), VScroll { code: u16 /* SB_* */ }, Command { id: u16, code: u16 }, ActivateApp(bool), KillFocus { to_foreign: bool },
  CaptureChanged, CancelMode, Close, Destroy, SessionLock, SessionUnlock, SessionDisconnect, SessionLogoff, Suspend, Resume,
  QueryEndSession, EndSession, ImeAttempt, App { msg: u32, wparam: usize } }
pub struct Hwnd(/* usize */);   // Copy + Eq, 불투명 식별자(포인터로 쓸 수 없음)
pub struct Window { /* Hwnd; !Send */ }
// Window: hwnd, show, hide, destroy, enable, set_topmost, set_foreground, flash, invalidate, invalidate_rect(Rect), take_paint_stats() -> PaintStats, set_title, set_timer(id, ms),
//         kill_timer, dpi, px(dip), client_rect, set_capture, release_capture, set_focus, is_foreground, focus_within, center_on, poster,
//         is_alive, begin_paint() -> PaintDc, measure_text(&Font, &[u16], max_w, DrawFlags) -> (w, h)   // Paint 밖 배치 계산(GetDC)
//         capture_excluded() -> bool   // 비밀 클래스: exclude_from_capture 성공 여부(Preferred 실패면 false), 그 밖 false
//         set_rect(Rect), set_vscroll(pos, page, max), vscroll_track_pos() -> i32   // Child 패널 배치·세로 스크롤(M4 승인 창)
pub struct Poster { /* Send + Sync */ }
impl Poster { pub fn post(&self, msg: u32, wparam: usize) -> Result<(), WinError>; }   // PostMessageW, msg ≥ WM_APP
pub enum InputKind { Key { vk: Option<u16> /* WM_(SYS)KEYDOWN = Some, WM_CHAR = None */ }, Mouse }   // vk: 앱 단축키(Ctrl+L, [04] §5.1)
pub fn run_loop(observe: &mut dyn FnMut(InputKind, Hwnd)) -> i32;   // GetMessageW/TranslateMessage/DispatchMessageW, 키·마우스 메시지마다 observe
pub fn quit(code: i32);                                               // PostQuitMessage
pub fn message_box(owner: Option<&Window>, text: &str, caption: &str, kind: MbKind) -> MbResult;   // 시작 실패 등 창 이전 오류만
pub fn find_windows(class: &'static str) -> Vec<(Poster, u32)>;   // FindWindowExW(NULL, 이전, class) 반복(최대 16) + GetWindowThreadProcessId → (그 창의 Poster, pid). 두 번째 인스턴스 인계용([04] §1.1). 클래스 이름은 아무 프로세스나 쓸 수 있으므로 호출자가 security::verify_process로 확인한다
pub enum UiError { Os(WinError), CaptureExclusionFailed }
pub mod input { pub fn is_down(vk: u16) -> bool; /* GetAsyncKeyState 최상위 비트 */  pub fn is_down_in_message(vk: u16) -> bool; /* GetKeyState 최상위 비트: 처리 중 메시지 시점의 키 상태(게시·전송된 WM_KEYDOWN은 바꾸지 않음) */  pub fn injected() -> bool; /* GetCurrentInputMessageSource → IMO_INJECTED */ }
// 사용처: 승인 창 포인터·Space hold는 is_down, 승인 버튼 Enter는 is_down_in_message && !injected([04] §3.3)
```

- wndproc는 yw-win 트램펄린 하나다. 상태 `RefCell<Box<dyn Handler>>`는 스레드 지역 등록부(hwnd → 상태)로만 찾는다. `GWLP_USERDATA`는 다른 프로세스도 쓸 수 있으므로 믿지 않는다(표시용으로만 쓴다). `WM_NCCREATE`는 `create_window`가 이 스레드에서 지금 만드는 상태(스레드 지역 "creating" 칸)와 `lpCreateParams`가 정확히 같고, 창의 user data가 0이며 아직 등록되지 않았을 때만 그것을 받아 등록한다(칸은 한 번 쓰면 비운다; 진행 중인 생성이 없으면 `CREATESTRUCTW`도 읽지 않는다). `WM_NCDESTROY`에서 등록을 지우고 해제한다. `GetMessageW`는 게시된 메시지만 돌려주므로, `run_loop`는 트램펄린이 lParam을 역참조하거나 수명을 바꾸는 메시지(`WM_NCCREATE`·`WM_CREATE`·`WM_NCDESTROY`·`WM_DESTROY`·`WM_GETMINMAXINFO`·`WM_DPICHANGED`·`WM_DRAWITEM`·`WM_CTLCOLORSTATIC`·`WM_CTLCOLORBTN`)가 게시돼 오면 버린다(시스템은 이들을 보내기만 한다). `Window`·`Control`의 메서드는 창(컨트롤은 부모 창)이 파괴된 뒤에는 아무것도 하지 않거나 중립값을 돌려준다(재사용된 hwnd 값을 건드리지 않는다).
- 재진입(핸들러 실행 중 같은 창으로 동기 메시지)은 `try_borrow_mut` 실패로 감지해 핸들러를 부르지 않고, 비밀 차단 판정 뒤 `DefWindowProcW`로 넘긴다. 핸들러는 같은 창에 동기 메시지를 일으키는 API를 피하고 `Poster`로 미룬다. (2026-11-20, [15] §11.4 S4b 끝 Z-b) yw-app의 효과 대기열([04] §1.3, S4 P10b)은 이 규칙 위에 있고 yw-win은 바뀌지 않았다: `App`의 셸 진입(`impl Handler`의 `Forward`, 이벤트·타이머·`main.rs`)은 논리가 낸 효과를 그 진입의 `App` 빌림 안에서 비우고 효과를 post하거나 빌림 밖으로 미루지 않는다(소스 검사 `effects_are_never_posted`, `every_handler_drains`). 그래서 효과를 적용하며 생기는 동기 메시지(편집 칸 쓰기의 `EN_CHANGE`, 창을 만들 때의 활성화)와 셸 단계가 일으키는 것(승인 창 `MouseUp`의 `release_capture`가 보내는 `WM_CAPTURECHANGED` — 승인 클릭이 이것이 버려지는 데 기댄다)은 전처럼 빌림 안에서 도착해 이 재진입 규칙으로 버려진다. `app/tests/s4_flow/reentry.txt`(게이트 단계 winui)가 고정한다. (2026-11-24, [15] §11.4 S5-6 검토, [04] §1.3) 주 창 편집 칸의 `EN_CHANGE`는 버려지되 그 칸 id만 적어 두고, 빌림을 끝내는 비우기가 그 칸을 다시 읽어 폼 상태와 다르면 `Cmd::Edit`로 넘긴다(post하지 않는다; yw-win은 그대로).
- 비밀 클래스(`ClassSpec.secret = true`): `create_window`는 숨긴 채 `CreateWindowExW` 직후, 핸들러를 붙이기 전에 `exclude_from_capture`(= `SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)` → `GetWindowDisplayAffinity` 값이 `0x11`이 아니면 실패)를 호출한다. 설정 또는 읽기 확인이 실패하면 `ClassSpec.capture`에 따라:
  - `CaptureExclusion::Required`(니모닉·개인키 **표시** 창): 창을 파괴하고 `Err(UiError::CaptureExclusionFailed)`. 앱은 오류를 보여 주고 비밀을 표시하지 않는다([04](04-app-ui.md) §4.5).
  - `CaptureExclusion::Preferred`(비밀번호, 니모닉·개인키 **입력** 창): 창을 유지하고(숨김, 핸들러 연결, 아래 메시지 차단 동일) `Ok(Window)`를 돌려주며 `capture_excluded() == false`. 앱은 `show` 전에 보이는 경고 배너를 붙인다([04](04-app-ui.md) §4.5).
  - 분기는 내부 순수 함수 `capture_outcome(mode: CaptureExclusion, excluded: bool) -> CaptureOutcome { Excluded, Unprotected, Destroy }`이며 4경우를 창 없이 단위 테스트한다. `capture`는 클래스 단위이므로 정책이 다른 창은 다른 클래스로 등록한다([04](04-app-ui.md) §1.7).
- 비밀 클래스의 wndproc는 `capture`·캡처 제외 결과와 무관하게 [04](04-app-ui.md) §4.4의 정확히 22개 메시지(와일드카드 없음: `WM_RBUTTONDBLCLK`·`WM_IME_SETCONTEXT`·`WM_IME_NOTIFY` 등은 막지 않는다)와, 비밀 상태를 붙인 뒤(`create_window` 반환 후, `armed`)에는 `WM_SETTEXT`도 핸들러와 `DefWindowProcW` 없이 0을 반환한다. 막기 전에 `WM_IME_STARTCOMPOSITION`은 `Msg::ImeAttempt`로 핸들러에 알린다([04](04-app-ui.md) §4.4). 판정은 순수 함수 `is_blocked_secret_msg(msg: u32, armed: bool) -> bool`이며 그 목록 그대로 창 없이 단위 테스트한다. Microsoft는 캡처 제외를 보안 보장으로 보지 않는다(§2.2 범위).
- `WM_DPICHANGED`에 `Default`면 제안 사각형으로 `SetWindowPos`(wParam의 두 워드가 같은 DPI일 때만 lParam을 읽는다). 크기는 DIP, `scale(v, dpi) = v * dpi / 96`(checked). `WM_CLOSE` 기본 = `DestroyWindow`. yw-win은 `PostQuitMessage`를 스스로 부르지 않는다(앱이 `quit`).
- 세션·종료 메시지 디코딩: `WM_WTSSESSION_CHANGE`의 wParam `WTS_CONSOLE_DISCONNECT`(0x2)·`WTS_REMOTE_DISCONNECT`(0x4) → `SessionDisconnect`, `WTS_SESSION_LOGOFF`(0x6) → `SessionLogoff`, `WTS_SESSION_LOCK`(0x7) → `SessionLock`, `WTS_SESSION_UNLOCK`(0x8) → `SessionUnlock`, 그 밖 값은 핸들러에 오지 않는다(`DefWindowProcW`). `WM_QUERYENDSESSION` → `QueryEndSession`(`Reply::Default` = `DefWindowProcW` = TRUE, 종료 허용). `WM_ENDSESSION`은 wParam = TRUE일 때만 `EndSession`이고 FALSE(종료 취소)는 핸들러에 오지 않는다. `EndSession` 핸들러가 반환한 뒤 Windows는 프로세스를 언제든 끝낼 수 있다(앱 처리는 [04](04-app-ui.md) §1.5·§5.1).
- 그리기: `PaintDc`(`Msg::Paint` 안에서만, BeginPaint/EndPaint RAII, 이중 버퍼: 갱신 영역 크기의 메모리 비트맵(흰색으로 시작)에 그린 뒤 끝날 때 `BitBlt` 한 번, 해제 전 비트맵을 흰색으로 덮음. `WM_ERASEBKGND`는 지우지 않고 1을 돌려주며 `invalidate`·`invalidate_rect`도 지우기 없이 무효화한다 — 주기적 다시 그리기가 깜빡이지 않게) — `fill_rect(Rect, Color)`(QR 모듈 포함), `frame_rect(Rect, Color)`, `set_text_color(Color)`, `draw_text(&[u16], Rect, DrawFlags)`, `measure_wrapped(&[u16], max_w, DrawFlags) -> h`(`DT_CALCRECT`; 높이는 `DrawFlags::WRAP`으로 잰다 — `DT_VCENTER`가 든 `LINE`은 높이 0 사각형에서 절반 값을 낸다)(`DrawTextW`, `DT_NOPREFIX`를 항상 더함), `measure(&[u16], max_w) -> (fit_chars, width)`(`GetTextExtentExPointW`), `select_font(&Font)`. `Font::create(face: &str, size_pt: u16, bold: bool, dpi: u32) -> Result<Font, WinError>`(`CreateFontW`, Drop에서 `DeleteObject`). `Rect { x, y, w, h: i32 }`, `Color(u32 /* 0xRRGGBB */)`, `MbKind::{Info, Warning, Error}`, `MbResult::{Ok}`.
- `controls`: 비밀이 아닌 값용 BUTTON·EDIT·STATIC·체크박스·owner-draw LISTBOX 생성과 자기 컨트롤 텍스트 get/set(`GetWindowTextW`, 길이 상한). 알림은 `Msg::Command`. 푸시 버튼은 `ControlKind::Button(ButtonStyle)`(`BS_OWNERDRAW`): 부모 wndproc가 `WM_DRAWITEM`에서 스타일(채움·글자·테두리·눌림·비활성·포커스 색, 모서리 반지름 DIP)대로 그린다. lParam(`DRAWITEMSTRUCT`)은 wParam이 그 부모 아래 우리 owner-draw 버튼의 id일 때만 읽고, 구조체의 `CtlType`·`CtlID`·`hwndItem`이 그 버튼과 같아야 그린다. `Control::set_backdrop(Color)`은 체크박스·라디오·읽기 전용 칸이 `WM_CTLCOLORSTATIC`·`WM_CTLCOLORBTN`에서 받을 배경(놓인 카드·창 색)이고, `Control::set_button_style`은 같은 컨트롤의 스타일만 바꾼다([04] §1.6).
- `capture`(개발 전용, `#[cfg(debug_assertions)]`): `capture_client(Hwnd) -> Capture { width, height, bmp }`(창 자신의 클라이언트 DC에서 `BitBlt` → 24비트 BMP, Gdi feature만 씀), `dev_tour_redraw`, `dev_tour_flush`(`GdiFlush`), `dev_tour_lift_capture_exclusion(&Window)`(`WDA_NONE`, 투어 프로세스가 만든 창에만). 앱 경로는 쓰지 않는다([04] §11).
- 비밀 입력(D11, OS EDIT 미사용):

```rust
pub enum CharPolicy { PrintableAscii /* 0x20–0x7E: 비밀번호·passphrase */, LowerWords /* a–z, ' ': 니모닉 */, Hex /* 0-9a-fA-F, 선택적 0x: 개인키 */ }
pub enum CharResult { Accepted, Rejected, Backspace, Submit, Ignored }
pub struct SecureTextField { /* WipeBuf<u8>, 용량 = max_len */ }
impl SecureTextField {
    pub fn new(policy: CharPolicy, max_len: usize) -> Self;
    pub fn on_char(&mut self, unit: u16) -> CharResult;   // 0x08 → 마지막 바이트 wipe, 0x0D → Submit, 정책 밖·비ASCII·서로게이트 → Rejected
    pub fn len(&self) -> usize;  pub fn clear(&mut self);  pub fn set_masked(&mut self, on: bool);
    pub fn paint(&self, dc: &mut PaintDc<'_>, r: Rect, focused: bool);   // masked: '•' × len, 아니면 WipeBuf<u16> 임시 사본으로 그린 뒤 wipe
    pub fn with_secret<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R;
}
```

[04](04-app-ui.md)가 `SecretField`처럼 자체 위젯을 yw-app에 두더라도, 그 버퍼는 `WipeBuf` 또는 yw-core 비밀 타입이어야 하고 그리기는 `PaintDc`를 쓴다.

### 7.8 테스트

- yw-platform `tests/http.rs`(2026-11-17: yw-win `http`의 `#[cfg(test)]`에서 옮김): `HttpsUrl`·`LoopbackUrl`·`EndpointUrl::parse` 경계(`http://example.com`·`http://127.0.0.2` 거부, `http://[::1]:11434/…` 허용, `HTTPS://`·`https://[2001:db8::1]:8545/` 허용·정규화, 잘못된 IPv6 리터럴 거부), `HttpsUrl`의 `{:?}`·`{}` 출력에 호스트·경로 문자열이 없음, `LoopbackUrl` 접근자, 헤더 검사, `Timeouts::total_ms`, `HttpError` 모든 변형의 `Display`가 고정 문구이고 URL·호스트·경로·API 이름을 담지 않음.
- 순수(`#[cfg(test)]`): `connect_host`(IPv6 대괄호만 벗김), 헤더 블록, `is_blocked_secret_msg`, `capture_outcome` 4경우(성공은 둘 다 `Excluded`, 실패는 `Required` → `Destroy`·`Preferred` → `Unprotected`), `wallet_pipe_name`·`user_only_sddl`, `Msg` 디코딩(`WM_WTSSESSION_CHANGE` wParam 0x2·0x4·0x6·0x7·0x8과 그 밖 값, `WM_QUERYENDSESSION`, `WM_ENDSESSION` wParam TRUE·FALSE 포함), `SecureTextField` 정책·backspace·용량, `spawn_detached` 인자 검증, `owner_is`, WER 파일 이름, 클립보드 순번을 닫기 전에 읽음·NUL 탐색 상한, 전체 HTTP 기한 계산, `WM_NCCREATE` 채택 규칙·게시 금지 메시지·`WM_DPICHANGED` wParam, 디렉터리 flush 실패의 경고 결과, 다른 파이프에 붙은 이후 인스턴스 거부(같은 사용자의 DACL이 다른 "선점" 파이프로), 숨김 창에 위조한 `GWLP_USERDATA`·`WM_NCCREATE`·게시된 `WM_NCDESTROY`/`WM_DRAWITEM`이 상태에 닿지 않음.
- Windows 통합(`crates/yw-win/tests/`, 개발 PC의 `cargo test`): pipe 왕복과 전이중 동시 읽기·쓰기, 두 번째 `Server::create`의 `AlreadyExists`, 연결 4개일 때 다음 인스턴스 보류, 서버가 쓰고 바로 닫아도 데이터가 도착함, 양 끝의 `owner_sid`, 취소 뒤 대기 중·이후 쓰기의 `ERROR_OPERATION_ABORTED`, loopback HTTP 정상 응답과 조금씩 흘리는 본문의 전체 기한 `Timeout`, 정션에 대한 `flush_dir`의 `ReparsePoint`, `atomic_write` 덮어쓰기·남은 임시 파일 처리, DPAPI 왕복과 다른 entropy 실패, `LockedBox` 생성·해제, `cng::p256_verify` RFC 7515 A.3 ES256 KAT와 뒤집은 서명·다른 digest·다른 키 거부(`tests/cng.rs`, 2026-11-17 S2), 사설 네임스페이스 `SingleInstance` 이중 획득 실패·해제 후 재획득·`Local\<별칭>` 점유에 영향 없음, 데이터 폴더 ACL(테스트마다 `icacls /inheritance:r`로 명시 ACL을 준 임시 기반 폴더: 새 폴더 3단계가 보호 DACL·Medium NR/NW 레이블이고 안의 `vault.ywv`·`apikeys.dpapi`·로그가 사용자·SYSTEM·Administrators만 상속, 다른 그룹 RX가 상속된 기존 폴더와 명시 허용 ACE가 있는 파일의 자동 수리, 정션 거부). 순수 단위: 무결성 판정, 경로 비교, `decide_dir`·`decide_entry`(소유자·추가 허용·보호·레이블·NULL DACL·거부 ACE), 단계별 HTTP 시간 제한 계산. yw-host `tests/owner.rs`: 서버 프로세스 검사 거부 → hello 없음, 실제 `verify_process`(자기 이미지 통과, 다른 파일·없는 pid 거부). 네트워크·화면 캡처·세션 잠금은 수동 체크리스트([09](09-testing.md)).

---

## 8. 미결 사항

1. **구현 시 확인 — yw-host가 실행한 yw-app의 수명(D24, M5).** Chrome이 native host를 job object에 넣고 연결 종료 때 job을 정리하면 yw-host가 띄운 yw-app도 함께 종료될 수 있다(`spawn_detached`는 `CREATE_BREAKAWAY_FROM_JOB`을 먼저 시도한다, §7.6). 확인: 확장 연결 → yw-app 자동 실행 → Chrome 완전 종료 후 yw-app 생존 여부([09](09-testing.md) M5-13). 함께 종료되면 D24의 대안을 그대로 적용한다: `browserAutoLaunch` 기본값을 `false`로 바꾸고([04](04-app-ui.md) §6.1, [05](05-browser.md) §7.4) 사용자가 yw-app을 먼저 실행한다(yw-app이 없으면 요청마다 4900). 기본값만으로는 이미 저장된 `true`에 닿지 않으므로(`settings.json`은 저장할 때마다 모든 키를 쓴다) S15에서 끄거나 저장값도 false로 바꾼다([09](09-testing.md) M5-13). D24 변경은 필요 없다.
2. **구현 시 확인 — `WerAddExcludedApplication`.** feature 이름과 심볼은 windows-sys 0.61.2에 있고 해당 feature로 크레이트 컴파일을 확인했지만, 실제로 Windows 11에서 이 호출이 fast-fail 보고(`panic = "abort"`)를 WER 업로드 대상에서 빼는지는 확인하지 않았다. 확인: 테스트 빌드에서 의도적 abort 후 "안정성 모니터"·`%LOCALAPPDATA%\Microsoft\Windows\WER\ReportQueue`에 보고가 생기는지. 효과가 없으면 이 호출을 빼고 D28의 "크래시 업로드 없음"은 "지갑이 업로드하지 않음"으로 한정한다.
3. **구현 시 확인 — loopback `[::1]`(§7.4).** `WinHttpConnect`가 IPv6 리터럴을 대괄호 없이 받는지 [06](06-llm-explain.md) §10 mock 테스트에서 확인한다. 대체: 대괄호 포함 형태, 둘 다 실패하면 `LoopbackUrl`에서 `[::1]`을 거부한다.

---

## 9. 소스 설치 (D1)

미리 빌드한 실행 파일은 만들지도 배포하지도 않는다. 사용자는 소스 체크아웃(Git 또는 GitHub "Download ZIP")의 루트 `install.cmd`로 자기 PC에서 빌드하고 현재 사용자 범위에 설치한다. 사용자 안내는 [docs/install.ko.md](../docs/install.ko.md), 판정은 [09](09-testing.md) §5.12(INS-1은 자동 시험 §9.4). native host 등록도 이 스크립트가 한다([05](05-browser.md) §9).

### 9.1 파일

| 경로 | 역할 |
|---|---|
| `install.cmd` | 루트의 더블클릭 진입점. `"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\install.ps1" %*` → `pause`(창이 바로 닫히지 않게) → 스크립트의 종료 코드로 끝난다 |
| `uninstall.cmd` | 같은 방식으로 `scripts\uninstall.ps1` |
| `scripts/install.ps1` | 확장 확인 → 빌드 도구 확인 → 빌드 → 설치(§9.2) |
| `scripts/uninstall.ps1` | 제거(§9.3). install.ps1이 설치 폴더에도 사본을 둔다(저장소를 지운 뒤에도 제거할 수 있게) |
| `scripts/install.test.mjs` | 자동 시험(check.ps1 script-test, §9.4) |

`.cmd` 두 파일은 ASCII, 두 `.ps1`은 한국어 문자열이 있으므로 UTF-8 BOM(없으면 Windows PowerShell 5.1이 ANSI로 읽는다). 모두 CRLF(`.gitattributes` `*.ps1`·`*.cmd` `eol=crlf`; GitHub ZIP도 이 속성대로 만들어진다). 두 스크립트는 Windows PowerShell 5.1·PowerShell 7 호환이다. `-ExecutionPolicy Bypass`는 그 실행에만 적용되며 시스템 실행 정책을 바꾸지 않는다.

### 9.2 `scripts/install.ps1`

`install.cmd [-InstallDir <폴더>] [-FixPermissions] [-AllowUnsafeToolchainPath] [-AllowAncestorCargoConfig] [-AllowUnsafeSourcePath] [-NoShortcut] [-NoNativeHost] [-NoBuild] [-DryRun]`. 관리자 권한 불필요. 기본 설치 폴더 `%LOCALAPPDATA%\Programs\YourWallet`. 저장소 루트 = 스크립트 폴더의 `..`(`Cargo.toml`·`Cargo.lock`·`extension\manifest.json`·`scripts\uninstall.ps1`이 없으면 종료 1). 버전 = 루트 `Cargo.toml` `[workspace.package] version`, 커밋 = `.git`이 있고 믿을 수 있는 git(4)이 있을 때 `<git 전체 경로> -C <루트> rev-parse --short=12 HEAD`(없으면 null; `.git`은 있는데 그런 git이 없으면 "커밋 표시를 건너뜁니다"를 출력하고 계속).

**신뢰하는 SID**(이 절 전체): 현재 사용자, SYSTEM `S-1-5-18`, Administrators `S-1-5-32-544`, TrustedInstaller `S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464`. 그 밖의 SID(Users `S-1-5-32-545`, Authenticated Users `S-1-5-11`, Everyone `S-1-1-0`, INTERACTIVE `S-1-5-4`, 다른 사용자 SID 등)는 신뢰하지 않는다. 설치 프로그램은 설치 폴더(6의 `-FixPermissions`) 밖의 어떤 폴더 권한도 바꾸지 않는다.

1. 환경: Windows, 64비트, `LOCALAPPDATA` 절대 경로, 빌드 22621 미만이면 경고. 출력이 리디렉션되면 UTF-8로 쓴다.
2. 설치 경로: 정규화한 절대 경로, `"`·`%`·`&`·`^`·`|`·`<`·`>`·`!`·제어 문자 금지([05] §9.1과 같은 규칙), 드라이브 문자로 시작하고 루트가 아님, 지갑 데이터 폴더 `%LOCALAPPDATA%\YourWallet`·저장소·빌드 결과 폴더(`target\release`, `CARGO_TARGET_DIR`가 있으면 그 아래 `release`)와 겹치지 않음, 그 경로로 만든 manifest가 8의 검증을 통과. 위반은 종료 1.
   **상위 폴더**(빌드 전에 확인, `Get-InstallAncestorProblems`): 다른 사용자가 상위 폴더를 옮기고 같은 경로에 자기 폴더를 만들면 HKCU 등록이 가리키는 경로의 `yw-host.exe`를 그 사용자가 정하게 된다. `-InstallDir`이면 드라이브 루트까지, 기본 경로면 `%USERPROFILE%`과 그 아래만(기본 경로가 프로필 아래가 아니면 검사하지 않음), 설치 폴더의 이미 있는 상위 폴더 A마다 U(A) = A 자체에 적용되는 허용 ACE(상속받은 것 포함, 상속 전용 제외, 거부 ACE 무시)가 신뢰하지 않는 SID에 주는 권한의 합(CREATOR OWNER `S-1-3-0`·CREATOR GROUP `S-1-3-1`·OWNER RIGHTS `S-1-3-4`와 AppContainer `S-1-15-2-*`·`S-1-15-3-*`는 뺀다: 앞의 둘은 유효 ACE로는 아무에게도 권한을 주지 않고, OWNER RIGHTS는 아래에서 확인한 소유자에게만, AppContainer SID는 사용자 SID 쪽 권한이 함께 있어야만 접근을 준다)을 구해 다음이면 종료 1:
   - (가) A가 링크(재분석 지점: 정션·심볼릭 링크)이거나 파일, 소유자가 신뢰하지 않는 SID, DACL 없음, ACL을 읽을 수 없음, 또는 U(A)에 `FILE_DELETE_CHILD`(0x40)·`WRITE_DAC`·`WRITE_OWNER`·`GENERIC_ALL`이 있음(아무 하위 항목이나 지우거나 옮길 수 있고, 권한을 스스로 줄 수 있다).
   - (나) U(A)에 `DELETE`가 있고, A가 드라이브 루트가 아니며, A의 부모 P에서 U(P)에 파일 추가(0x2)·폴더 추가(0x4)·`GENERIC_WRITE`가 있음(A를 옮긴 뒤 P에 같은 이름의 폴더를 만들 수 있다).
   - 거부하지 않는 것: 읽기·실행 권한; 파일·폴더 추가만(예: `C:\`의 Authenticated Users "폴더 만들기"와 상속 전용 수정 권한) — 이미 있는 하위 폴더를 바꿀 수 없고, 아직 없는 중간 폴더는 7에서 설치 프로그램이 직접 만든다; 부모에 추가 권한이 없는 폴더의 `DELETE`(예: 다른 계정에 수정 권한을 준 `%TEMP%`) — 옮기거나 지울 수만 있어 설치가 깨질 뿐 바꿔치기는 안 된다; 드라이브 루트의 `DELETE`(루트는 옮길 수 없다).
   - 없는 상위 폴더를 만나면 멈춘다. 설치 폴더 자체의 권한은 6이 본다. 오류 문구는 문제 폴더와 이유를 나열하고 사용자 프로필 아래 경로를 권하며, 시스템 폴더 권한을 고치라고 하지 않는다.
3. 확장: 런타임 파일 = `manifest.json` + `popup/*`(파일만) + `src/*.js`(`^[A-Za-z0-9._-]+\.js$`인 파일만) + `icons/*.png`(`^[A-Za-z0-9._-]+\.png$`인 파일만), 이 순서이고 폴더마다 서수 정렬. 세 폴더는 모두 있어야 하고 비어 있으면 안 된다. 하위 폴더·다른 파일·reparse point가 있으면 종료 2. 이 목록은 `scripts/audit-extension.mjs`의 `auditExtensionRoot().packagedFiles`와 같아야 한다(설치에 Node가 필요 없도록 재구현, 일치는 §9.4; 파일 내용 감사는 check.ps1 audit-ext). `package.json`·`extension-id.txt`·`native-host/`·`tests/`·`test-dapp/`은 설치하지 않는다. `manifest.json`의 `key`로 계산한 ID([05] §2.3)가 `nnpjlobjgbanccjddghlpaafpohfkeph`가 아니면 아무것도 바꾸지 않고 종료 2.
4. 빌드 도구(`-NoBuild`면 건너뜀): `rust-toolchain.toml` channel이 스크립트의 `$RustToolchain`(`1.95.0`)과 다르면 종료 2(둘을 함께 바꾼다). Rust 도구는 **PATH에서 찾지 않는다**: `CARGO_HOME`이 드라이브 문자로 시작하는 절대 경로면 `%CARGO_HOME%\bin`, 아니면 `%USERPROFILE%\.cargo\bin`에 `rustup.exe`·`cargo.exe`·`rustc.exe`(rustup 프록시)가 모두 있어야 "있음"이고, 이후 모든 실행은 그 전체 경로로 한다(PATH에만 cargo가 있으면 "없음"과 함께 그 경로는 쓰지 않는다고 출력). MSVC(`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64`가 설치 경로를 돌려줌). Windows SDK(`Windows Kits\10\Lib\*\um\x64\kernel32.lib`)가 없으면 경고만 한다. 없는 도구와 §3.8의 winget 명령을 출력하고, 대화형이면 `Y/N`을 물어 **Y일 때만** 그 명령을 실행(콘솔 상속, 순서대로)한 뒤 다시 확인한다(winget rustup은 `%USERPROFILE%\.cargo\bin`에 설치하므로 PATH 갱신 없이 찾는다). N, 비대화형(`UserInteractive` 아님·입력 리디렉션·`-NonInteractive`), winget 없음, 설치 뒤에도 없음은 종료 7. `-DryRun`은 묻지도 실행하지도 않는다. Node.js는 확인하지 않는다(필요 없음).
   **도구 위치 권한**(`Get-ToolPathProblem`, Rust 도구가 있으면 `-DryRun`에서도): 세 파일 각각과 그 폴더, 파일이 심볼릭 링크면(rustup은 `cargo.exe` 등을 `rustup.exe`로의 링크로 만들 수 있다) 링크 대상 파일과 그 폴더까지(최대 8단계) 6의 `Get-AclProblem`을 적용한다: 소유자가 신뢰하는 SID가 아니거나, 신뢰하지 않는 SID에 쓰기·추가·쓰기 특성·하위 삭제·삭제·권한 변경·소유권 가져오기(`GENERIC_WRITE`·`GENERIC_ALL`, 따라서 수정·모든 권한 포함)를 주는 허용 ACE(상속 전용 포함, CREATOR OWNER 상속 전용 제외)가 있으면 문제. 실제로 실행하는 이 파일들만 보고 다른 PATH 항목은 보지 않는다. 문제가 있으면 문제 경로와 위험(그 사용자가 도구를 바꿔치기하면 빌드하는 exe에 자기 코드를 넣는다)을 설명하고 종료 7; `-AllowUnsafeToolchainPath`면 같은 설명 뒤 경고하고 계속한다. 폴더 권한은 바꾸지 않는다.
   **git**(커밋 표시에만 쓴다): 후보 = `%ProgramFiles%`·`%ProgramFiles(x86)%`·`%ProgramW6432%`의 `Git\cmd\git.exe`, 그다음 PATH의 `git`(찾기만 하고 위치를 다시 확인). 드라이브 경로이고, 폴더가 Program Files 아래이거나 현재 사용자 소유이며, `Get-ToolPathProblem`을 통과하는 첫 후보를 쓴다. 없으면 커밋 없이 계속한다(설치를 막지 않는다).
5. 빌드(`-NoBuild`·`-DryRun`이면 하지 않음; `-DryRun`은 아래 명령줄과 지울 환경 변수·이전 결과를 출력): 빌드 동안(버전 확인 포함)만 이 프로세스 환경에서 다음 변수를 지우고 끝나면(실패해도) 원래 값으로 되돌린다(자식 cargo·rustc·빌드 스크립트·cc는 지운 환경을 물려받는다; 시스템·사용자 설정은 그대로): rustflags 4개(§4.1, 기존처럼 변수마다 경고), `RUSTC`·`RUSTC_WRAPPER`·`RUSTC_WORKSPACE_WRAPPER`·`CARGO_BUILD_TARGET`, 이름이 `CARGO_PROFILE_RELEASE_`·`CARGO_BUILD_RUSTC`·`CC`·`CFLAGS`·`CXX`·`CXXFLAGS`로 시작하는 모든 변수(대소문자 무시; 예 `CC_x86_64_pc_windows_msvc`, `CXXFLAGS_x86_64-pc-windows-msvc`, `CARGO_BUILD_RUSTC_WRAPPER`). 저장소 루트에서 `<cargo> +1.95.0 --version`(실패하면 `<rustup> toolchain install 1.95.0 --profile minimal` 후 재시도)의 첫 줄이 `cargo 1.95.0`(뒤에 공백 또는 끝)이 아니면, `<rustc> +1.95.0 -vV`의 첫 줄이 `rustc 1.95.0 …`이 아니거나 `release: 1.95.0`이 아니면 **종료 7**(경고가 아니다), `host: x86_64-pc-windows-msvc`가 아니면 종료 7. 빌드 명령(인자 배열로 넘김):
   `<cargo> +1.95.0 --config profile.release.codegen-units=1 --config profile.release.lto='fat' --config profile.release.overflow-checks=true --config profile.release.panic='abort' --config profile.release.strip='symbols' --config profile.release.debug=false --config build.rustc-wrapper='' --config build.rustc-workspace-wrapper='' --config target.x86_64-pc-windows-msvc.linker='link.exe' build --release --locked -p yw-app -p yw-host --target-dir <빌드 폴더>`
   **빌드 폴더**(2026-11-08) = `CARGO_TARGET_DIR`(상대 경로면 저장소 루트 기준), 없으면 `<저장소>\target`, 전체 경로로. 설치는 그 `release\`의 exe를 복사하므로 cargo에도 `--target-dir`로 같은 폴더를 준다: 명령줄이 `.cargo\config.toml`·`CARGO_HOME` 설정의 `build.target-dir`과 `CARGO_BUILD_TARGET_DIR`보다 우선해, 다른 곳에 빌드되고 옛 exe가 설치되는 일이 없다. 대상 지정(`CARGO_BUILD_TARGET`, 설정 파일의 `build.target`)은 결과를 `<빌드 폴더>\<대상>\release`로 보내므로(2026-11-10): 그 변수는 위처럼 지우고, 버전 확인 뒤 cargo를 실행하기 직전에 `release\yw-app.exe`·`yw-host.exe`를 지운다(`Remove-StaleBuildOutputs`; 지울 수 없으면 — 그 exe를 실행 중 — 종료 8). 변경 없는 빌드는 cargo가 `deps\`에서 다시 링크해 같은 파일을 되살리고(확인함), 결과가 다른 폴더로 간 빌드는 "결과 파일이 없습니다"(`build.target`을 지우라는 안내)로 종료 8 — 옛 코드를 새 버전·커밋으로 기록해 설치하지 않는다.
   `profile.release.*` 값은 §3.1 `[profile.release]`와 정확히 같다(같은지는 §9.4가 확인). 빈 래퍼 두 개는 설정 파일의 컴파일러 래퍼를 끄고(빈 문자열 = 래퍼 없음), 링커는 rustc의 MSVC 기본값 `link.exe`로 고정한다. 명령줄 `--config`는 환경 변수와 상위 폴더·`CARGO_HOME`의 `.cargo\config.toml`보다 우선하므로 그쪽의 profile 설정이 릴리스 빌드를 바꾸지 못한다. 문자열은 TOML 리터럴(`'fat'`)로 쓴다: Windows PowerShell 5.1은 네이티브 인자 안의 큰따옴표를 escape하지 않아 `"fat"`이 cargo에 `fat`(잘못된 TOML)으로 간다; 리터럴 문자열은 5.1과 PowerShell 7에서 같은 명령줄이 된다. 출력은 그대로 보이고, 네트워크는 첫 crate 내려받기에만 쓰며 내용은 `Cargo.lock` 체크섬으로 고정한다. 실패는 흔한 원인 안내와 함께 종료 8. `-NoBuild`인데 `yw-app.exe`·`yw-host.exe`가 없으면 종료 2.
   **cargo 설정 파일**(`Confirm-CargoConfigs`, 빌드 직전, `-DryRun`에서도; `-NoBuild`면 보지 않음): cargo는 저장소 루트와 그 모든 상위 폴더의 `.cargo\config.toml`·`.cargo\config`, 그리고 `CARGO_HOME`의 것을 적용한다. 저장소 루트의 부모부터 드라이브 루트까지 각 폴더의 `.cargo\config.toml`·`.cargo\config`가 있으면(저장소 자신의 `.cargo`와, 4의 CARGO_HOME 폴더 — `%CARGO_HOME%` 또는 `%USERPROFILE%\.cargo` — 와 같은 `.cargo`는 빼고, 대소문자 무시) 그 목록을 출력하고 **종료 7**; `-AllowAncestorCargoConfig`면 목록과 경고 뒤 계속. `CARGO_HOME\config.toml`·`CARGO_HOME\config`는 사용자 설정이라 거부하지 않고, 빌드를 바꾸는 키(`build.rustc*`·`build.rustflags`·`build.target`, `target.<대상>.linker`·`target.<대상>.rustflags`, `profile.release.*`, `patch.*`·`source.*`·`paths`)가 있으면 그 키 이름을 경고로 출력한다(키 찾기는 표 머리·점 키·한 줄 인라인 표를 보는 근사; 경고 전용). `build.target`이면 설치가 종료 8로 멈출 것과 그 줄을 지우라는 경고를 한 줄 더 출력한다.
   경로 정리(`--remap-path-prefix`)는 하지 않는다(§3.9).
**소스·빌드 폴더 권한(2026-11-01 검토 L7, `Confirm-SourcePathsTrusted`):** 3의 확장 확인 직후 저장소 루트·`scripts\`·`scripts\uninstall.ps1`·`extension\`과 3의 런타임 파일·그 폴더, 5의 빌드 **전**(2026-11-08: cargo는 빌드 폴더의 빌드 스크립트·proc-macro를 실행한다; `-NoBuild`가 아닐 때, `-DryRun` 포함) 빌드 폴더와 `release\`·`release\build\`·`release\deps\` 중 있는 것 — 빌드 폴더가 아직 없으면 그것을 만들 가장 가까운 상위 폴더(다른 사용자가 먼저 만들 수 있으면 안 된다) — 그리고 빌드 뒤(또는 `-NoBuild`) 빌드 폴더·`release\`·`yw-app.exe`·`yw-host.exe`의 보안 설명자에 6의 설치 폴더 규칙(`Get-AclProblem`)을 적용한다. 단 로그온 세션에 주어지지 않는 SID — S-1-4-*(non-unique authority; 샌드박스가 현재 사용자의 제한 토큰에 넣는 제한 SID)와 AppContainer S-1-15-2-*·S-1-15-3-* — 의 ACE는 뺀다(그런 토큰은 사용자 SID 권한도 함께 있어야 접근한다). 위반은 목록 출력 후 **종료 1**, `-AllowUnsafeSourcePath`면 경고 후 계속. 이유: 설치 폴더가 사설이어도, 다른 사용자가 저장소·빌드 폴더의 파일을 미리 바꿔 두면 그 코드가 사설 폴더에 설치된다(원본·복사본 해시 비교는 같은 출처라 막지 못한다).
**무결성 레이블(2026-11-08, `Confirm-IntegrityLabels`):** DACL만 보면 저장소에 붙은 낮은 무결성 레이블(일부 도구가 체크아웃에 `(OI)(CI)` Low 레이블을 붙인다)을 놓친다 — 그러면 브라우저 샌드박스 같은 Low 무결성 프로세스도 현재 사용자 SID로 그 파일을 바꿀 수 있다. 레이블은 SACL의 ML ACE라 `Get-Acl`이 돌려주지 않고 `Get-Acl -Audit`는 관리자 권한이 필요하므로 `GetNamedSecurityInfoW(LABEL_SECURITY_INFORMATION)`(READ_CONTROL만)를 메모리 P/Invoke(check.ps1과 같은 방식, Add-Type 없음)로 읽는다. 레이블 ACE마다(상속·상속 전용 포함) 수준이 Medium(`S-1-16-8192`)보다 낮거나(Low `LW`, Untrusted `S-1-16-0`) 정책에 쓰기 금지(`NW`)가 없으면 문제다(레이블 없음 = Medium + NW). 보는 곳: 3 직후 저장소 루트·`Cargo.toml`·`Cargo.lock`·`rust-toolchain.toml`과 `.cargo\`·`crates\`·`scripts\`·`extension\` 아래 모든 항목; 위 빌드 전·빌드 뒤 빌드 폴더 경로; 6의 설치 폴더(있으면 그 안 모든 항목, 없으면 만들 가장 가까운 상위 폴더 — 새 폴더가 그 레이블을 물려받는다). 문제가 있으면 목록(10개까지)과 이유, 되돌리는 명령 `icacls "<폴더>" /setintegritylevel (OI)(CI)M`(하위 항목의 명시 레이블은 `/T`)을 출력한다 — **설치 프로그램은 레이블을 바꾸지 않는다**. 그다음 `-AllowUnsafeSourcePath`면 경고 후 계속, 대화형이면 정확히 `계속`을 입력할 때만 계속(그 밖의 입력은 종료 3; 소스·빌드 폴더는 한 번 받으면 다시 묻지 않고 설치 폴더는 따로 묻는다), 비대화형이면 **종료 1**.

6. 설치 폴더 상태: 없음·빈 폴더 → 새 설치. 설치 기록 `yw-install.json`(UTF-8 BOM 없음, `{"product":"YourWallet","version","commit","state":"installing"|"installed","files":[상대 경로…],"hashes":{상대 경로: 소문자 SHA-256 hex}}`; `hashes`는 `installed` 기록에만 있고(2026-11-01부터) 예전 기록(`hashes`·`commit` 없음, 예전 배포 zip 설치)도 읽는다)이 있으면 `hashes`의 각 파일을 설치 폴더의 파일과 비교해 다르거나 없으면 경고("설치한 뒤 바뀐 파일이 있습니다 … 이번 설치가 소스의 파일로 다시 씁니다")를 출력하고, "기존 설치를 찾았습니다 … 업그레이드합니다"(같은 버전·커밋이면 "바뀐 파일만 고칩니다", 낮은 버전이면 경고)를 출력한다. 기록 없이 비어 있지 않거나 기록이 손상된 폴더는 종료 1. **권한:** 다른 로컬 사용자가 설치 폴더의 `yw-host.exe`·`yw-app.exe`·확장 파일·manifest를 바꾸면 지갑이 그 코드를 실행하므로, 남은 폴더(빈 폴더·이전 설치, 기본 경로 포함)는 폴더와 안의 모든 항목의 보안 설명자를 검사한다: 소유자가 현재 사용자·SYSTEM(`S-1-5-18`)·Administrators(`S-1-5-32-544`)가 아니거나, 그 밖의 SID(Users·Authenticated Users·Everyone 등)에 쓰기·추가·쓰기 특성·하위 삭제·삭제·권한 변경·소유권 가져오기(`GENERIC_WRITE`·`GENERIC_ALL` 포함)를 주는 허용 ACE가 있으면(상속 전용 ACE 포함, CREATOR OWNER의 상속 전용 ACE만 예외, 거부 ACE 무시) 종료 1. `-FixPermissions`이고 폴더가 현재 사용자 소유일 때만 폴더에 아래 DACL을 쓰고 안의 항목은 명시 ACE를 지워 상속만 받게 한 뒤 다시 검사한다. 새 폴더는 7에서 처음부터 현재 사용자·SYSTEM·Administrators 모든 권한(하위 상속), 부모 상속을 끊은 DACL로 만들고(`DirectorySecurity`로 생성, DACL만 `SetAccessControl`; `Set-Acl`은 SACL까지 써서 표준 사용자에게 `SeSecurityPrivilege` 오류), 만든 뒤 링크가 아님·소유자·DACL(보호됨, `Get-AclProblem` 통과)·빈 폴더를 다시 확인한다. 없는 상위 폴더(기본 경로의 `Programs` 포함)도 위에서 아래로 하나씩 같은 DACL로 만들고 같은 확인을 한다(만들기 직전에 이미 있으면, 또는 다른 사용자가 먼저 만들어 소유자가 다르면 종료 4). 그래서 `C:\` 바로 아래처럼 Authenticated Users가 폴더를 만들 수 있고 만든 폴더에 수정 권한을 물려주는 곳에서도 새 폴더는 안전하지만, 안내 문구는 사용자 프로필 아래 경로를 권한다.
7. 계획과 복사: 설치 파일 = `yw-app.exe`·`yw-host.exe`(빌드 결과), `uninstall.ps1`, `extension/<3의 목록>`. 대상 SHA-256이 같으면 건너뛰고, 이전 기록에만 있는 파일은 지운다. 덮어쓰거나 지울 파일을 `FileShare.None` 쓰기 열기로 시험해 잠긴 파일과 그 파일을 실행 중인 yw-app·yw-host(PID)를 보이고, 닫는 방법(yw-app 창 닫기 = 잠금 후 정상 종료, 창이 숨어 있으면 시작 메뉴 실행으로 창 표시, yw-host는 Chrome 종료)을 안내한 뒤 Enter(다시 확인)·`C`(yw-app에 `CloseMainWindow` = `WM_CLOSE`, 15초 대기)·`Q`(종료 3)를 묻는다. **프로세스를 강제 종료하지 않는다.** 비대화형이면 묻지 않고 종료 3. 다른 경로의 yw-app이 실행 중이면 단일 인스턴스([04] §1.1) 때문에 설치본이 그 창을 띄운다고 경고한다. 복사: 기록을 `installing`(이전 ∪ 새 목록)으로 먼저 쓰고, 파일마다 복사 후 해시 재확인, 이전 설치 파일 삭제와 빈 하위 폴더 정리. 실패는 종료 4. 확장은 사본이므로 `git pull`만으로는 Chrome에 로드된 확장이 바뀌지 않는다.
8. manifest: `<설치 폴더>\com.your_wallet.native.json`, [05] §9.1 형식의 `[ordered]` → `ConvertTo-Json -Depth 3`, UTF-8 BOM 없음, 내용이 같으면 쓰지 않는다. 쓴 파일을 [05] §9.3 `validate-manifest.mjs`와 같은 규칙의 PowerShell 구현으로 검증(정확한 키 5개, 이름·`stdio`, 설명 1–128자, `path` = 드라이브 절대 경로·구간 규칙·마지막 `yw-host.exe`(대소문자 무시)·`%&^!`·자리표시자 없음, `allowed_origins` = 정확히 `chrome-extension://<id>/` 하나, BOM·잘못된 UTF-8 거부). 두 구현의 일치는 §9.4가 시험한다. 실패는 종료 5. `-NoNativeHost`여도 manifest는 쓴다.
9. 등록(`-NoNativeHost`가 아니면): `HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.your_wallet.native` 기본값 = manifest 경로(`New-Item -Force` + 다시 읽기). 이미 같으면 그대로, 다른 값(예: 예전 개발용 `%LOCALAPPDATA%\YourWallet\bin`)이면 이전 값을 출력하고 바꾼다. 실패는 종료 5. Chrome 외 브라우저(Edge 등)는 등록하지 않는다.
10. 바로가기(`-NoShortcut`가 아니면): `[Environment]::GetFolderPath('Programs')\Your Wallet.lnk`, `WScript.Shell` COM, 대상 `yw-app.exe`, 인자 없음, 작업 폴더 = 설치 폴더, 아이콘 `yw-app.exe,0`(exe의 첫 아이콘 그룹 = 앱 아이콘, [04] §1.7). 실패는 종료 6.
11. 기록을 `installed`(새 목록, 설치 폴더 파일마다 SHA-256 `hashes`)로 쓰고(같으면 쓰지 않음), 대화형이면 `<설치 폴더>\extension` 경로를 클립보드에 넣은 뒤 요약을 출력한다: 설치 경로와 소스(버전·커밋), "Chrome → chrome://extensions → 개발자 모드 → 압축해제된 확장 프로그램 로드 → `<설치 폴더>\extension`"(클립보드에 넣었으면 그 안내, ID 확인), 업그레이드면 "확장 카드에서 새로고침", 첫 실행·RPC 안내, 업데이트(`git pull` → `install.cmd`), 제거(`uninstall.cmd`), 지갑 데이터 위치.

`-DryRun`은 1–4의 확인과 5–10의 할 일 출력만 하고 빌드·winget·파일·레지스트리·바로가기·클립보드를 바꾸지 않는다(7에서 묻지 않는다). 같은 소스로 다시 실행하면 아무 파일도 다시 쓰지 않는다(멱등; 변경 없는 재빌드는 exe를 다시 링크하지 않고, `/Brepro`라 같은 입력은 같은 exe다). 예상하지 못한 예외는 줄 번호와 함께 종료 9. 지갑 데이터 `%LOCALAPPDATA%\YourWallet\`은 어떤 경로로도 읽거나 쓰지 않는다. 점 소싱(`. .\scripts\install.ps1`)하면 함수만 정의된다(§9.4).

| 종료 코드 | 뜻 |
|---|---|
| 0 | 성공(`-DryRun` 포함) |
| 1 | 환경·인자 오류(저장소 파일 없음, 2·6의 경로·상위 폴더·폴더·권한 규칙, 소스·빌드 폴더 권한, 비대화형 실행의 낮은 무결성 레이블(둘 다 `-AllowUnsafeSourcePath` 없음)) |
| 2 | 소스·빌드 결과 오류(3의 확장 파일·ID, `rust-toolchain.toml`이 1.95.0이 아님, `-NoBuild`인데 exe 없음) |
| 3 | 취소(낮은 무결성 레이블 질문에 `계속` 아닌 입력 포함) 또는 비대화형이라 물을 수 없음(7) |
| 4 | 파일 복사·삭제·기록 실패 |
| 5 | manifest 검증·HKCU 등록 실패 |
| 6 | 시작 메뉴 바로가기 실패 |
| 7 | 빌드 도구 없음(4), 다른 사용자가 바꿀 수 있는 위치의 Rust 도구(4, `-AllowUnsafeToolchainPath` 없음), cargo·rustc가 1.95.0이 아님·Rust 기본 대상이 msvc가 아님·저장소 바깥 상위 폴더의 cargo 설정 파일(5, `-AllowAncestorCargoConfig` 없음) |
| 8 | 빌드 실패 |
| 9 | 예상하지 못한 오류 |

### 9.3 `scripts/uninstall.ps1`

`uninstall.cmd [-InstallDir <폴더>] [-NoShortcut] [-NoNativeHost] [-RemoveWalletData] [-DryRun]`. `-InstallDir` 기본값은 스크립트 옆에 `yw-install.json`이 있으면(설치 폴더 안의 사본) 그 폴더, 아니면 `%LOCALAPPDATA%\Programs\YourWallet`.

1. 현재 폴더를 임시 폴더로 옮긴다(설치 폴더 안의 사본을 실행해도 폴더를 지울 수 있게). 설치 경로가 지갑 데이터 폴더와 겹치면 종료 1.
2. 지울 프로그램 파일 = `yw-install.json` 목록(경로 검사, 설치 폴더 밖 무시) + manifest + 기록 파일. 기록이 없거나 손상된 비어 있지 않은 폴더는 파일을 지우지 않고(바로가기·등록은 처리) 종료 1.
3. `-RemoveWalletData`: 무엇이든 지우기 전에 `%LOCALAPPDATA%\YourWallet` 전체 삭제 확인을 받는다. 24단어 안내를 출력하고, 대화형일 때만 `DELETE MY WALLET`(대소문자 구분) 입력을 받는다. 불일치·비대화형은 아무것도 지우지 않고 종료 3. 이때는 위치와 상관없이 실행 중인 yw-app도 닫아야 한다.
4. install.ps1 7과 같은 방식(강제 종료 없음)으로 잠긴 `yw-app.exe`·`yw-host.exe`를 닫아 달라고 묻는다. 취소·비대화형은 종료 3.
5. 바로가기는 대상이 `<설치 폴더>\yw-app.exe`일 때만, HKCU 키는 기본값이 `<설치 폴더>\com.your_wallet.native.json`일 때만 지운다(다른 설치의 등록은 남기고 출력).
6. 프로그램 파일 삭제 → 빈 하위 폴더 → 비었으면 설치 폴더. 기록에 없던 파일은 남기고 경고한다.
7. 지갑 데이터는 3에서 확인받았을 때만 지운다. 그 밖에는 "지우지 않았습니다"와 경로를 출력한다.
8. 마지막에 Chrome 확장 카드 삭제 안내, "24개 복구 단어(쓴 경우 passphrase 포함)가 유일한 백업" 안내, 지갑 데이터 폴더 위치를 출력한다.

종료 코드: 0 성공(`-DryRun`, 이미 제거됨 포함), 1 환경 오류·기록 없는 폴더, 3 취소·확인 문구 불일치·비대화형, 4 일부 항목 삭제 실패, 9 예상하지 못한 오류.

### 9.4 시험 (`scripts/install.test.mjs`)

check.ps1 script-test 단계(26)에서 실행한다. `install.cmd`가 쓰는 Windows PowerShell 5.1로 실제 스크립트를 실행하되 빌드하지 않는다(`-NoBuild` + 가짜 exe가 든 `CARGO_TARGET_DIR`; 빌드 함수는 가짜 `.cmd` 도구로 시험). 자식 프로세스의 `LOCALAPPDATA`와 설치 폴더는 임시 폴더이고 `-NoShortcut -NoNativeHost -NonInteractive`라 HKCU·시작 메뉴·클립보드를 바꾸지 않는다(HKCU는 읽기만). 시험마다 만든 임시 폴더는 `icacls /inheritance:r`로 상속을 끊고 현재 사용자·SYSTEM·Administrators 모든 권한만 준다: 호스트 `%TEMP%`의 ACL(다른 계정에 준 수정 권한 등)에 결과가 좌우되지 않게 한다.

- INS-1 일치(5.1, 그리고 `pwsh.exe`가 있으면 7): 점 소싱한 `Test-NativeManifestFile`과 `validateNativeManifestFile`의 판정이 manifest 표본 44개(정상, 대문자 `YW-HOST.EXE`, 공백·한글 경로, 드라이브 바로 아래, 설명 128·129자·이모지 130단위·빈 설명, 다른 ID, origin 2개, 끝 `/` 없음, 끝 `\n`, 대문자 ID, 와일드카드, 자리표시자, origin 문자열·빈 배열, 키 추가·누락, 이름·`type`, `%`·`&`·`^`·`!`, 제어 문자, 상대·UNC·`..`·끝 점·끝 공백·빈 구간·`/` 구분·드라이브 루트, `yw-app.exe`, 접미사만 일치, 숫자 `path`, JSON 아님, 최상위 배열·null, UTF-8 BOM, 잘못된 UTF-8)에서 같다. `Get-ExtensionRuntimeFiles extension` = `auditExtensionRoot("extension").packagedFiles`, `$ExtensionId` = `extension/extension-id.txt`, `Get-ExtensionIdFromKey` = `extensionIdFromKey`.
- 흐름(5.1): 기본 폴더 `-DryRun` → 0, 폴더 없음. 설치 → 0, 설치 폴더 = 설치 파일 + manifest + 기록, 확장 파일 바이트 일치, manifest가 `validateNativeManifestFile` 통과, 기록의 버전·상태·목록. 재실행 → 수정 시각 불변. 예전 zip 기록(`README-설치.txt` 포함)에서 업그레이드 → 바뀐 exe 복사, 그 파일 삭제, 기록 갱신. 거부(`a&b` 경로, 기록 없는 비어 있지 않은 폴더, 데이터 폴더 아래, 저장소 아래 → 1; exe 없는 `-NoBuild` → 2) 때 아무것도 생기거나 바뀌지 않음. 설치 폴더의 `uninstall.ps1`로 `-DryRun` → 불변, `-RemoveWalletData`(비대화형) → 3·불변, 제거 → 0·설치 폴더 없음·데이터 폴더 그대로·그 경로 출력, 다시 제거 → 0.
- 권한(5.1): 점 소싱한 `Get-AclProblem`의 SDDL 표본(소유자 Everyone·Users → 거부, SYSTEM·Administrators 소유 → 통과, CREATOR OWNER 상속 전용 → 통과·상속 전용 아님 → 거부, Users 상속 전용 수정·Authenticated Users·Everyone 수정, DELETE·WRITE_DAC·WRITE_OWNER·`GA`·`GW` → 거부, Users 읽기·Everyone 거부 ACE → 통과, NULL DACL → 거부). 새 설치 폴더 → 보호된 DACL에 현재 사용자·SYSTEM·Administrators 모든 권한 3개만(상속 아님), 설치 파일은 그 셋만 상속. Everyone:Modify ACE를 더한 빈 폴더 → 1, 아무것도 쓰지 않고 ACL 그대로(`-FixPermissions -DryRun`도 그대로) → `-FixPermissions` → 0, 같은 3개 ACE. 이전 설치의 `yw-host.exe`에 Everyone:Modify → 1 → `-FixPermissions` → 0, 상속만.
- 소스 거부(저장소 사본): manifest `key`가 다른 ID → 2, `extension/icons`에 `.png`가 아닌 파일 → 2, `extension/src`에 `.js`가 아닌 파일 → 2, 모두 설치 폴더가 생기지 않음.
- 상위 폴더(5.1, `-InstallDir`): 없는 중간 폴더 2개 아래 설치 → 0, 만든 세 폴더 모두 보호된 3개 ACE. 그리고 각각 `-InstallDir <A>\YourWallet`(또는 그 아래): Everyone `(DC)` → 1(`-DryRun`도 1), 아무것도 생기지 않음; Users `(OI)(CI)M`을 물려받은 기존 중간 폴더 → 1; Authenticated Users `(WDAC)` → 1; 정션 → 1, 대상 폴더 그대로; Authenticated Users `(AD)` + `(OI)(CI)(IO)M`(`C:\` 모양) 아래 없는 폴더 → 0, 그 폴더는 보호됨; INTERACTIVE `M`(그 폴더만) + Everyone 읽기(`%TEMP%` 모양, 부모는 추가 권한 없음) → 0.
- 빌드 도구 위치(5.1, 점 소싱한 `Get-RustTools`·`Get-ToolPathProblem`): `CARGO_HOME` 절대 경로 → `<CARGO_HOME>\bin\*.exe`; 없음·상대 경로·빈 값 → `%USERPROFILE%\.cargo\bin`; 두 곳에 없고 PATH에만 가짜 `cargo.exe` → 모두 null. 도구 파일 하나에 Everyone:M → 그 파일만 문제, bin 폴더에 Everyone `(OI)(CI)M` → 세 파일 모두 문제(경로에 bin 포함). 심볼릭 링크를 만들 수 있으면 링크 대상 폴더에 Everyone:M → 링크한 도구가 문제(대상 경로 포함). 실제 스크립트 `-DryRun`: 위 쓰기 가능 bin → 7, 출력에 `-AllowUnsafeToolchainPath`; 그 스위치를 붙이면 0이고 계획에 그 cargo 전체 경로; PATH에만 cargo → 0, 그 경로는 "쓰지 않는다"로만 나온다.
- cargo 설정 파일(5.1, 밀폐: 설정 파일은 모두 임시 트리 안에 만들고, 임시 루트 위 폴더의 결과는 걸러 낸다): 점 소싱한 `Get-AncestorCargoConfigs` — `<t>\outer\mid\repo`의 상위 `<t>\outer\mid\.cargo\config`·`<t>\outer\.cargo\config.toml` → 두 경로(가까운 것부터), 저장소 자신의 `.cargo` 제외, CARGO_HOME = `<t>\OUTER\.cargo`(대소문자 다름)이면 그 폴더 제외. `Get-CargoConfigRiskyKeys` 표본: 주석·문자열 안 `#`, `[build] rustc-wrapper`, `[target.<triple>] linker`, `[target.'cfg(windows)'] rustflags`, `[profile.release]` vs `[profile.dev]`, `[patch.crates-io]` 인라인 표, `[source.crates-io] replace-with`, 점 키·따옴표 키·중첩 인라인 표·`paths`·인라인 표의 `build.target`; `rustdoc`·`target-dir`·`[env]`·`runner`·`[registries]`는 키 아님. 저장소 사본 `-DryRun`(기본 폴더 = 임시 프로필 아래): 상위 `.cargo\config.toml` → 7, 목록에 그 경로, 출력에 `-AllowAncestorCargoConfig`, 빌드 계획 없음; 스위치 → 0, 계획에 새 `--config` 세 개, `CARGO_HOME\config.toml`의 위험 키 이름 경고(`profile.dev` 아님); CARGO_HOME이 그 상위 `.cargo`이면 임시 트리 경로는 거부 목록에 없음.
- 빌드(5.1, 그리고 `pwsh.exe`가 있으면 7; 점 소싱한 `Invoke-Build`에 가짜 `rustup.cmd`·`cargo.cmd`·`rustc.cmd`): `CC`·`CC_<triple>`(밑줄·하이픈)·`CFLAGS`·`CFLAGS_<triple>`·`CXX`·`CXXFLAGS`·`CXXFLAGS_<triple>`·`RUSTC`·`RUSTC_WRAPPER`·`RUSTC_WORKSPACE_WRAPPER`·`CARGO_BUILD_RUSTC`·`CARGO_BUILD_RUSTC_WRAPPER`·`CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER`·`CARGO_BUILD_TARGET`·`CARGO_PROFILE_RELEASE_*`(패키지별 포함)·`RUSTFLAGS`·`CARGO_ENCODED_RUSTFLAGS`를 설정하고 빌드 폴더 `release\`에 옛 `yw-app.exe`·`yw-host.exe`를 둔 채 실행 → 0, 옛 exe 둘 다 없음(가짜 cargo는 결과를 만들지 않는다). 가짜 도구가 받은 호출이 정확히 `+1.95.0 --version`, `+1.95.0 -vV`, 빌드 인자 하나씩이고, 빌드 인자 = `+1.95.0`, `--config profile.release.<키>=<값>`(큰따옴표·공백 없음; 따옴표를 뗀 값의 집합이 저장소 `Cargo.toml` `[profile.release]`와 같음), `--config build.rustc-wrapper=''`·`--config build.rustc-workspace-wrapper=''`·`--config target.x86_64-pc-windows-msvc.linker='link.exe'`, `build --release --locked -p yw-app -p yw-host --target-dir <빌드 폴더>`. 빌드 프로세스 환경에 위 변수가 하나도 없고 관계없는 변수와 PATH는 남음, `Invoke-Build`가 끝난 뒤 위 변수가 원래 값으로 돌아옴. 가짜 cargo가 `1.94.0`·`1.95.0-nightly`, 가짜 rustc가 `1.96.0`이면 → 7, 빌드 호출 없음.
- 소스·빌드 폴더 권한·설치 기록 해시(5.1, 2026-11-01 검토 L7, 밀폐 저장소 사본): AppContainer SID(`*S-1-15-2-1`)의 수정 권한 → 무시하고 0; 점 소싱한 `Get-SourceAclProblem`은 S-1-4-* 쓰기 ACE 무시·Authenticated Users 거부, `Get-AclProblem`(설치 폴더 규칙)은 S-1-4-*도 거부. Authenticated Users 수정 권한을 저장소 루트·`extension\manifest.json`·release 폴더·`yw-host.exe`에 각각 주면 → 1, 설치 폴더 없음, `-AllowUnsafeSourcePath` → 0 + 경고. 흐름 시험: 설치 기록 `hashes` 키 = 설치 파일 목록, 값 = 각 파일 SHA-256; 같은 소스 재실행에 경고 없음; 설치된 `yw-host.exe`를 바꾸면 다음 실행이 그 이름으로 경고하고 원래 내용으로 되돌림. `check.ps1`의 지울 변수 이름·접두사·`--config`가 install.ps1과 같고(게이트는 `CARGO_PROFILE_` 전체) clippy·test·fuzz·build 단계가 그 `--config`를 넘김(정적 비교).

- 무결성 레이블(5.1, 2026-11-08, 밀폐: 레이블은 모두 임시 트리 안의 폴더에 `icacls /setintegritylevel`로 붙이고 되돌린다; 설치를 끝까지 실행하는 시험은 모두 저장소 사본으로 해 체크아웃 자체의 레이블이 결과를 바꾸지 않는다): 점 소싱한 `Get-IntegrityLabelProblem`의 SDDL 표본(레이블 없음·Medium NW·High·`0x1` → 통과; Low·상속된 Low·상속 전용 Low·Untrusted·NW 없는 Medium(`NR`, `0x2`) → 거부), `Read-IntegrityLabel`이 관리자 권한 없이 `(ML;OICI;NW;;;LW)`와 빈 문자열을 읽음, `Get-IntegrityLabelProblems`가 Low 폴더와 그 아래(상속) 항목만 보고. 설치(비대화형): 저장소 사본 루트·빌드 폴더에 `(OI)(CI)L` → 1·되돌리는 `icacls` 명령 출력·설치 폴더 없음, `-AllowUnsafeSourcePath` → 0 + 경고, `(OI)(CI)M`으로 되돌리면 경고 없이 0; 설치된 폴더에 Low → 1, Low 상위 폴더 아래 새 설치 → 1·폴더 없음; `-NoBuild` 없는 `-DryRun`(가짜 도구)에서 Low 빌드 폴더 → 1이고 cargo 계획 줄 없음(빌드 전 확인), 되돌리면 0이고 계획 줄에 `--target-dir <빌드 폴더>`. 대화형 `계속` 질문은 자동 시험하지 않는다.

winget 제안·실제 빌드·HKCU 등록·바로가기·클립보드·잠긴 파일 대화는 자동 시험하지 않는다([09] §5.12 수동). 깨끗한 환경에서 설치 프로그램을 손으로 시험할 때는 Windows 샌드박스(Windows Sandbox)를 쓸 수 있다.

### 9.5 한계

- 코드 서명을 하지 않는다(D1). 그 PC에서 빌드한 exe에는 인터넷 영역 표시(MOTW)가 없어 보통 SmartScreen 창이 뜨지 않지만, 스마트 앱 컨트롤이 켜진 PC에서는 서명 없는 exe 실행이 막힐 수 있다. GitHub "Download ZIP"으로 받은 `install.cmd`에는 MOTW가 붙어 열 때 경고가 뜰 수 있다(zip 속성의 "차단 해제" 후 압축 풀기, 또는 "실행").
- 진본 확인의 기준은 소스(저장소 출처와 커밋)와 `Cargo.lock` 체크섬이다. 설치는 그 PC에서 빌드한 결과만 복사하므로 별도 해시 목록을 두지 않는다.
- 자동 업데이트는 없다. 업데이트는 `git pull`(또는 새 ZIP) 후 `install.cmd` 재실행.
- 첫 빌드는 인터넷이 필요하다(rustup 툴체인, crates.io). Build Tools 설치는 관리자 권한 확인과 수 GB 내려받기가 필요하다.
- 도구 위치 검사는 rustup 프록시(`<bin>\rustup.exe`·`cargo.exe`·`rustc.exe`와 링크 대상)까지다. 프록시가 실행하는 `RUSTUP_HOME`(기본 `%USERPROFILE%\.rustup`)의 툴체인 파일, MSVC·Windows SDK(관리자 설치), 링크 자체의 보안 설명자(읽으면 대상의 것이 나온다)는 검사하지 않는다. 명령줄 `--config`는 `[profile.release]`의 6개 키만 다시 준다: cargo가 저장소 루트의 상위 폴더와 `CARGO_HOME`에서 읽는 `.cargo\config.toml`의 다른 설정(예: `build.rustc-wrapper`, `target.<triple>.linker`·`rustflags`, `[profile.release.package.*]`, source 교체)은 막지 않는다.
