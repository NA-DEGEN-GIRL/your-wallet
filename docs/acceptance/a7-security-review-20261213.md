# Android판 A3–A7 최종 보안 검토 기록 — 2026-12-13 검토, 2026-12-14 닫음

- 범위: [spec/15](../../spec/15-android.md) §18 51의 조건 (4)(A3–A7 전체의 따로 하는 최종 보안 검토에서 열린 것 없음),
  §17 A7-16, §18 135. 이 기록은 그 조건을 닫는 기록이다.
- 입력: 2026-12-13에 커밋 `539076ab`에서 돈 따로 하는 전체 검토 세 건(저장소 밖에 보관, 이 기록은 그 내용을 옮기지 않고
  각 지적의 판정만 적는다). 아래 표의 이름은 그 보고서의 번호다.
  - **전체 검토**(Codex, 보안과 정확성): F01–F07.
  - **RNG 검토**(Codex, 난수와 서명 nonce): F-01–F-07.
  - **Fable 검토**(난수·nonce와 경계): F1–F8, 정보 I1–I9.
- 고친 커밋: A7-10(`8aa437a1`), A7-11(`b5f1dda1`, `d41b90f8`), A7-12(`022d55f1`, `fea717a3`), A7-13(`e6959910`, `29debe24`),
  A7-14(`333ef43c`, `49864627`), A7-15(`0b1045a2`, `0110948f`, `d902106a`, `7e7012cc`)와 이 단계의
  `fix(engine): restore a sidecar's .prev copy before moving the main file (fable F1)`(`4091739c`).
- 방법: 보고서는 자료일 뿐이다. 각 지적을 이 단계의 트리에서 코드로 다시 읽었고(고친 단계의 기록을 옮겨 적지 않았다), 각
  고침에 붙은 회귀 시험이 저장소에 있는지 확인했다. 그다음 `539076ab..HEAD`의 차이(고친 커밋)와 보고서가 깊이 보지 않은
  A3–A7의 Android 면을 새로 읽었다(아래 '새 검토').
- 돌지 않은 것: 실제 폰, 실제 YubiKey, 실제 블록체인·릴레이·AI 공급자, 에뮬레이터(이 단계의 고침은 엔진의 파일 순서라 메모리
  `Files` 시험이 덮는다). 주인만의 행(spec/09 §2.6의 AND-* 줄, P0-16·P0-17의 실제 하드웨어 반쪽)은 이 기록이 주장하지 않는다.

## 1. 판정 표

판정: **고침**(커밋) · **기각**(까닭) · **기록**(코드가 아니라 문서의 말이 할 일). 남는 위험은 '남음'에 적는다.

### 전체 검토(F01–F07)

| 지적 | 등급 | 판정 | 이 트리에서 확인한 것 |
|---|---|---|---|
| F01 dApp에 `BroadcastFailed`를 답한 뒤에야 재전송 금지 플래그를 썼다 | 높음 | 고침 `b5f1dda1`, `d41b90f8` | `on_broadcast`는 거절을 `held_failures`에 붙잡고, `settle_held_broadcasts`가 저널 보기에서 그 해시의 `Signed` 레코드 모두가 `manual_resend`/`rpc_hash_mismatch`를 가졌거나 `Dropped`일 때만(`held_answer`) -32603을, 저널 오류·잠금이면 tx hash를 답한다. 플래그는 `unsaved_flags`로 모든 저널 쓰기에 다시 실리고 잠금의 첫 단계에서 붙잡힌 답이 나간다. 시험 `a_dapp_hears_not_sent_only_once_the_flag_is_committed`, `evm_no_resend` |
| F02 줄에 선 추적 라운드가 거절된 거래를 다시 보낼 수 있었다 | 높음 | 고침 `b5f1dda1`, `d41b90f8` | RPC 작업자의 `stopped` 집합(거절·`HashMismatch`·`ManualResend`를 사건을 내보내기 전에 넣음, `폐기`는 `RpcJob::StopResend`로 줄보다 먼저 `apply_queued_stops`)을 라운드와 준비 단계의 조정이 보내기 바로 전에 묻는다(`track::MaySend`). 남음: `폐기`를 누를 때 이미 돌고 있던 라운드(§18 130 (2)) |
| F03 Solana dApp 실패 답과 계속되는 재전송 | 중간 | 고침 `022d55f1`, `fea717a3` | `sol_round_failed`는 만료와, 멈춤을 먼저 세운 결정적 preflight 오류(이상값·`maybe_sent` 없음)만 실패로 답하고, 그 멈춤은 `SolUi::dapp_failed`로 실행 내내 선다; 앞선 실행의 dApp 기록은 자동 재전송 없이 추적만 한다 |
| F04 Zcash가 상관없는 저널 답에 거래를 보냈다 | 중간 | 고침 `022d55f1` | `apply_zec`는 그 거래 자신의 `Disclose`가 디스크에 있고 기록이 열려 있을 때만 `ZecKeyOutcome::Journal`, 그 밖은 `Applied`; `zec_journal_answer`는 `Journal`에만 보내고 끝난 기록·`JournalFailed`는 기다리던 전송을 버린다 |
| F05 HyperCore가 실패한 새로고침 뒤 옛 잔액을 썼다 | 중간 | 고침 `022d55f1`, `fea717a3` | 실패한 새로고침과 보낸 작업은 `balances = None`; 그 계정의 작업이 열려 있는 동안 `최대`와 금액 검사는 잔액을 쓰지 않는다(`hc_action_open`) |
| F06 현물→무기한 `최대`가 쓸 수 있는 양을 넘었다 | 낮음 | 고침 `022d55f1` | `api_available`이 두 문자열의 자릿수에서 빼고 한 번 자른다; 읽지 못하는 hold는 보낼 양 없음. 시험 `api_available_never_rounds_up` |
| F07 실패한 비밀번호 변경 뒤에도 지문 설정이 켜짐으로 보였다 | 낮음 | 고침 `022d55f1` | 지우는 단계에 이른 변경이 실패하면 키 작업자가 `BioOutcome::DroppedForPassword`를 더해 meta가 꺼진다. 지우는 순서 자체는 spec/15 §6.3대로 그대로(더 닫힌 쪽) |

### RNG 검토(F-01–F-07)

| 지적 | 등급 | 판정 | 이 트리에서 확인한 것 |
|---|---|---|---|
| F-01 Android `YWK2` 봉투가 고착 난수 검사를 건넜다 | 중간(조건) | 고침 `e6959910` | `envelope::seal_with`가 `random_secret32_with`·`random_array_with`로 뽑는다. 시험 `a_stuck_source_gives_no_envelope` |
| F-02 다른 민감한 소비자(WalletConnect 키·IV, PIV 관리 키, 도전 값)가 고착을 받았다 | 중간(조건) | 고침 `e6959910` | 날 `fill_random`이 없고(yw-core `getrandom::fill`은 `OsRandom` 한 곳), 모든 추출이 `fill_checked`/`random_bytes`/`random_secret`을 거친다(8바이트 이상 모두 같음, 16바이트 이상 같은 8바이트 블록, 12바이트 이상 OS 추출의 앞부분 반복). yw-win 클립보드 표식만 같은 규칙을 스스로 쓴다. 원천 검사 `every_random_draw_is_checked` |
| F-03 WalletConnect가 IV 실패 뒤 상태를 바꿨다 | 낮음 | 고침 `333ef43c`, `49864627` | 세션 승인·연장·체인 추가는 두 메시지가 만들어진 뒤에만 커밋하고, 못 만들면 `Notice::NotSent`; 줄이는 변경은 그대로이며 계정이 다 빠지면 연결 해제. 시험 `a_message_that_cannot_be_built_commits_nothing` |
| F-04 WalletConnect 요청 id의 겹침과 `000` 대체 | 낮음 | 고침 `333ef43c` | `new_id`는 실패에 `None`, 우리 요청 id는 최근 64개·기다리는 settle과 겹치면 다시 뽑고, 릴레이 호출 id는 하나씩 올라가며 기다리는 것을 건너뛴다. 시험 `relay_call_ids_never_repeat_a_waiting_one` |
| F-05 HyperCore nonce의 반복 | 낮음 | 고침 `022d55f1` | `hc_next_nonce` = max(벽시계, 마지막 + 1), 봉인 meta `hypercore_last_nonce`. 남음: alt 세션은 실행 안에서만(§18 131 (4)) |
| F-06 카드 서명의 반복된 nonce를 보지 않았다 | 정보 | 고침 `e6959910`, `29debe24` | `NonceRecord`(키마다 `H(r) ‖ H(digest)` 최근 256개, 다른 digest의 같은 `r`/`R`은 거부하고 키를 막음), 모든 카드 서명 길이 거침, meta `hw_card_nonces`로 봉인. 남음: 읽지 못한 meta, 저널 뒤의 봉인 틈(§18 132 (7)(ㄷ)) |
| F-07 릴레이 JWT의 서명 뒤 확인이 없었다 | 정보 | 고침 `333ef43c` | `jwt::signed_jwt`가 `verify_strict`로 확인한다. 시험 `a_jwt_whose_signature_does_not_verify_is_never_used` |

### Fable 검토(F1–F8, I1–I9)

| 지적 | 등급 | 판정 | 이 트리에서 확인한 것 |
|---|---|---|---|
| F1 `restore_prev`가 바꿀 사본이 디스크에 서기 전에 본 사이드카를 옮겼다 | 중간/낮음 | **고침(이 단계)** | **A7-11–A7-14 어느 단계의 목록에도 없었고 `539076ab..HEAD`에서 고쳐지지 않았다**(이 단계가 코드에서 확인). 이제 `.prev` 바이트를 `<name>.restore.tmp`에 쓰고 폴더까지 flush한 뒤 본 파일을 옮기고 자리를 바꾼다; 열기가 끊긴 되돌리기를 마치거나(본 파일 없음) 끝나지 않은 사본을 지우며(본 파일 있음), 그 사이 새 본 파일을 만드는 커밋을 거부하고, 옮기기가 실패하면 본 파일이 아직 제자리일 때만 사본을 곧 지운다([02] §6.2). 이 단계의 검토가 찾은 구멍도 고쳤다: 첫 고침(`4091739c`)은 본 파일의 이름 바꾸기가 되고 그 뒤의 폴더 flush만 실패해도 사본을 지워 F1의 상태를 남겼다 — 이제 그때 사본을 남기고, 본 파일이 이미 없는 되돌리기는 `<name>.tmp`를 거쳐 바로 교체하며(반쯤 쓴 사본이 본 파일이 되지 않게), 본 파일 없이 기다리는 사본은 비밀번호 변경이 다시 봉인한다(`copies`). 시험 `file_storage::tests::{restore_prev_writes_the_copy_before_the_main_file_moves, a_restore_cut_short_is_finished_by_the_next_open, a_copy_left_with_its_main_file_is_dropped, a_failed_flush_after_the_main_file_moved_keeps_the_copy, a_restore_with_no_main_file_writes_through_its_tmp}`. 보고서의 둘째 제안('본 파일 없음 + `.prev`를 E-VLT-006으로')은 고르지 않음: [02] §4.4 3은 본 파일 없는 `.prev`를 일부러 '없음'으로 읽고 사본으로 다시 봉인한다(비밀번호 변경의 시험이 그것을 고정) — 이제 그 상태는 되돌리기의 중단에서 생기지 않는다 |
| F2 EUCLEAK 펌웨어(5.7.0 미만)의 secp256k1 카드 서명에 경고가 없었다 | 낮음 | 고침 `e6959910`, `29debe24` | 고위험 규칙 `Y01`(차단 아님, 승인 창의 체크·2초 누르기), 붙이지 못하면 E-UI-001; 잠금 해제의 `LoadMeta`가 카드 기록을 meta 앞에 답한다(`hardware_before_meta`). 남음: FIPS 계열의 다른 문턱, 등록 직후의 짧은 틈(§18 132 (5), (7)(ㄱ)) |
| F3 거짓 RPC가 무제한 ERC-20 `approve`를 NFT 승인(주의)으로 보이게 했다 | 낮음 | 고침 `b5f1dda1` | 두 읽기를 모두 판정하고 높은 쪽; 레지스트리 토큰은 E13, 토큰 읽기의 2^128 이상·최댓값은 E14. RPC가 위험 등급을 낮추지 못한다. 시험 `f3_a_lying_rpc_cannot_lower_an_unlimited_approve` |
| F4 실제 연결이 WalletConnect 합성 출처(`.walletconnect.invalid`)를 쓸 수 있었다 | 낮음 | 고침 `333ef43c` | `BrowserOrigin::parse`가 마지막 라벨 `invalid`를 거부(소문자 라벨만, 빈 라벨 거부라 끝 점·대문자로 비켜 가지 못함); `parse_record`는 meta의 EVM grant와 합성 출처 두 곳만 부른다(이 단계가 `git grep`으로 확인). 확장·골든도 같다 |
| F5 뒤 pipe 인스턴스의 무결성 레이블을 보지 않았다 | 낮음 | 고침 `333ef43c` | 첫·뒤 인스턴스 모두 레이블 없음 또는 Medium 이상, 뒤 인스턴스는 첫 것과 같아야 한다. 시험 `a_pipe_labelled_below_medium_is_refused` |
| F6 `openpgp::find_nested`의 끝없는 재귀 | 낮음 | 고침 `333ef43c` | `find_nested_at`이 4단계 넘으면 `Malformed` |
| F7 PIV PIN의 마지막 시도 가드가 쓰기 길에 없었다 | 낮음 | 고침 `333ef43c`, `49864627` | `pin_guard`(`PivPinLastTry`)가 등록·관리 키 보호·비우기·PIV PIN 바꾸기·통일에; 확인은 쓰지 않고 읽는다(`yk_settle_last_tries`). 연결의 선택 소유 확인은 가드 밖(까닭 §18 133 (7)) |
| F8a `:browser`의 MESSAGE 아닌 프레임이 예산 밖이었다 | 낮음 | 고침 `333ef43c`, `49864627` | `RelayBudget.reserveSmall`, 다른 종류만의 256자리 |
| F8b `Json.java`의 `\u`가 Rust보다 느슨했다 | 낮음 | 고침 `333ef43c` | ASCII 16진 네 자리, 짝 없는 대리 문자 거부(JVM `jsonStrict`) |
| I1 카드 ECDSA nonce는 카드의 난수에 기댄다 | 정보 | 기록 `333ef43c` | [10] §6.1 4 |
| I2 둘째 관리 키 도전 = 첫째 XOR `A5` | 정보 | 기각 | 첫 도전이 난수라 둘째도 미리 알 수 없고, 다른 블록에 대한 카드의 답은 키 없이 못 만든다; 바꾸면 끊긴 복구 길에 실패 갈래가 하나 는다(§18 133 (6)) |
| I3 승인 다이제스트가 `signer`·`created_unix_ms`를 묶지 않는다 | 정보 | 기각(다음 다이제스트 판) | `replace`는 같은 서명자만, EVM은 서명 뒤 복원 주소 = 계정; 다이제스트를 바꾸면 모든 승인 골든이 바뀐다(§18 133 (6), [03] §11) |
| I4 지문 승인은 제어 흐름의 문이다 | 정보 | 기록 | Rust는 MAC을 검사하지 않는다(키가 Keystore 밖으로 나오지 않음); 다이제스트를 암호로 묶는다고 말하지 않는다(§18 133 (6), [15] §6.4) |
| I5 pipe가 클라이언트를 인증하지 않는다 | 정보 | 기각(받아들인 위험) | [05] §8.1의 같은 사용자 Medium 프로세스 위험 그대로; 승인 창이 여전히 필요하다 |
| I6 `YWK2` AAD가 파일 이름·세대를 묶지 않는다 | 정보 | 기각 | 바꿀 수 있는 것은 루트 공격자뿐(§2), 안의 vault 검사(헤더 AAD, `.prev`·되돌림 규칙)가 그대로 걸린다 |
| I7 서명 메시지 본문의 LF가 승인 창의 줄을 흉내 낼 수 있는가 | 정보 | **기각(이 단계가 확인)** | A7-14가 넘긴 물음. 두 셸(yw-app `app_approval.rs`, yw-android `approval_host/layout.rs`)은 `Block::Field`의 값을 본문 글꼴(`Body`/`Mono`)과 글자색으로만 그리고, 지갑의 이름표는 작은 흐린 글꼴(`Caption`, `MUTED`), 절은 카드(`Section`), 경고는 색 띠, 요약·출처·아래 막대는 따로 그린다 — 본문은 어느 것도 만들 수 없다. 주소 한 줄은 고정폭으로 그려지지만 이름표가 없다. CR과 다른 제어·양방향 문자는 `[U+XXXX]`로 이스케이프되고 값은 자르지 않는다. LF는 SIWE·SIWS의 줄 구조라 서명되는 그대로 보여야 한다. 긴 본문이 아래 경고를 밀어내는 것은 줄바꿈 없는 긴 글과 같고, Android의 승인은 모든 중요 영역을 본 뒤에만 무장한다(`seen_all`) |
| I8 `slot::wipe_all` 뒤 `_exit` 전 다른 스레드의 덮어쓰기 | 정보 | 기각 | 패닉 갈고리는 지운 뒤 곧바로 `_exit(70)`, 방어 한 겹일 뿐 |
| I9a WebSocket 디코더의 프레임마다 `drain` | 정보 | 고침 `333ef43c` | 읽은 자리를 두고 다음 `push`에서 한 번 버림 |
| I9b 거의 동시에 온 두 페어링 링크의 `from` 낱말 | 정보 | 기각 | 출처 낱말은 안내일 뿐; 링크는 미리 채우기뿐이고 `연결`의 1초 무장 지연과 연결 승인 창(dApp 메타데이터·Verify)이 그대로다 |
| I9c 팝업 주소 줄 | 정보 | 기각 | 승인 창은 참 출처를 보인다(`BrowserTab.url`, 커밋된 문서) |
| I9d 비밀번호 변경이 옛 비밀번호 확인 전에 지문 파일을 지운다 | 정보 | 고침(그 결과) `022d55f1` | 순서는 spec/15 §6.3대로 둔다(더 닫힌 쪽); meta와 화면이 따른다(F07) |
| I9e APDU 응답 묶음이 지우지 않은 사본을 남길 수 있었다 | 정보 | 고침 `333ef43c` | 응답 상한만큼 미리 잡고 넘기 전에 거부 |
| I9f EIP-712 구조체 이름이 `bytes`·`uint`·`int`로 시작하면 거부 | 정보 | 기각 | 닫힌 쪽(서명하지 않음) |

### A7-15가 넘긴 입력

| 입력 | 판정 |
|---|---|
| P0-16: 스캐너가 포스터 전체가 드는 먼 자세(열한 자세 중 하나만 읽음)를 120 s 안에 읽지 못했다(까닭은 추정) | 보안 지적 아님 — 읽은 값은 미리 채우기뿐이고 짝짓기는 사람이 `연결`을 눌러야 한다(무장 지연·연결 창 그대로). 읽지 못함은 쓰임새의 문제로 남고, 실제 카메라는 주인의 AND-Q1이다. 판독기 둘째 시도의 일은 고정 상한이고 fuzz-lite가 덮는다(§18 134 (5), (8)) |

## 2. 새 검토(`539076ab..HEAD`과 보고서가 깊이 보지 않은 A3–A7 면)

고친 커밋의 차이(spec·docs 밖의 107개 파일)는 다음을 다시 읽었다. 열린 것은 위 F1(어느 고침 단계에도 없던 지적) 하나였고, 이
단계에서 고쳤다(그 고침에 남았던 실패 경로 — 본 파일이 옮겨진 뒤의 폴더 flush 실패 — 와 기다리는 사본의 DEK 회전은 이 단계의
검토가 찾아 같은 날 고쳤다, 위 F1 줄).

- **난수**(`entropy`): 실패와 고착 판정 모두 출력을 지운다; 4바이트 추출은 판정 밖이지만 OS 오류는 그대로 실패; 가드는
  지문 64비트만 두고 바이트를 두지 않는다. 대체 원천·재시도 없음.
- **카드 nonce 기록**(`yubikey::nonce`): 막힌 키는 카드를 부르기 전에 끝나고, 앱에서 풀 수 없으며, meta에 모르는 꼴이 있으면
  문서를 거부(막힘이 풀린 것으로 읽히지 않음). 서명은 기록 전에 키로 검증된다.
- **EVM 재전송**(`app_evm`, `workers/rpc`, `flow/evm/track`): '보내지 않음'은 커밋된 플래그 뒤에만, 잠금의 첫 단계에서 붙잡힌
  답은 해시, 멈춤 집합은 작업자 수명 동안.
- **WalletConnect**(`walletconnect/engine`, `worker`): 메시지를 만들지 못하면 넓히는 변경을 하지 않는다; JWT는 쓰기 전에 확인.
- **경계**: `.invalid` 출처, pipe 레이블, `RelayBudget`, `Json.java`.
- **QR 둘째 시도**(`qr_decode::second`): 파서 lint(`indexing_slicing`, `arithmetic_side_effects`), 고정 상한, 정렬 찾기는 정수
  걸음(검토에서 고침), fuzz-lite. 읽은 값은 미리 채우기뿐.
- **띠와 빌드 사실**(`device`, `interim`, `jni`, `shell`): 시작 입력의 `dbg`는 띠만 넓히고(release라고 알려지지 않으면 띠),
  지문의 소프트웨어 키는 `TEST_BAND`만 읽는다; 거부되는 기기는 파일을 옮기지 않는다. `TEST_BUILD`는 켜진 그대로다.

보고서가 깊이 보지 않은 A3–A7 Android 면에서 본 것:

- **WalletConnect·WebSocket 길**(`ws_io`, `WsWorker`): TLS 1.3/1.2와 호스트 이름 확인, JWT·프로젝트 id를 실은 URL은 Java에
  `byte[]`로만 가고 지워진다(호스트 이름만 `String`), 업그레이드 답의 검사, 4 MiB 프레임 상한, 로그에 URL·메시지 없음.
- **다른 앱의 링크와 스캐너**(`LinkActivity`, `PairLink`, `QrScanActivity`, `qr_scan`): `LinkActivity`는 꺼진 채 배포되고
  (`check-android-deps.mjs`가 `enabled="false"`·`noHistory`·내보낸 구성 요소 둘을 본다) 인텐트의 data만, `wc:` 모양의 인쇄 가능
  ASCII 2 048 단위까지, 출처마다 1초에 하나, 10 s 뒤 지움, 링크는 `ioComplete`의 바이트로만 Rust에 간다. 스캐너는 내보내지
  않고 `FLAG_SECURE`를 읽어 돌려준 뒤에만 열리며, 프레임은 변 64–1 920·1 920×1 080 화소 안에서 크기가 정확할 때만 받고
  지운다. 둘 다 미리 채우기뿐이다.
- **AI 설명**: 꺼짐이면 요청이 없고, HTTPS만(loopback 프리셋은 Android에서 숨김), `can_approve`는 AI 상태를 받지 않는다(D21).
- **초기화 S22**: 키 작업자가 지문 파일·키를 먼저 지우고 못 지우면 거절, 데이터 폴더를 통째로 옮기며 중단된 초기화는 판
  검사 뒤에만 마친다.
- **release·판 검사**: 매니페스트의 권한·구성 요소·내보냄 목록, release는 디버그 불가, mock 카드 표식은 release `libyw.so`에
  없어야 하고, `versionCode` 규칙(빌드 날 + 1일, 상한)이 있다.

이 단계의 게이트와 Windows 확인(스크린숏 투어 ko·en, 창 폼 시험)의 결과는 [spec/09](../../spec/09-testing.md) §2.6 A7-16에 있다.

## 3. 조건 (4)

위 표의 모든 지적은 고쳤거나, 까닭을 적어 기각했거나, 문서의 말로 기록했다. 열린 지적은 없다. 남는 위험(표의 '남음')은
spec/15 §18 130–135에 적혀 있고, 51의 다른 조건(P0-16의 에뮬레이터 반쪽, 남은 기기 행)과 주인만의 행(AND-*)은 이 기록의 몫이
아니다. 따라서 spec/15 §18 51의 조건 (4)가 선다(§18 135). 시험용 빌드 띠(`TEST_BUILD`)는 켜진 그대로이고 A7-17만 끈다.
