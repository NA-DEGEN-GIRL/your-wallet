//! The Android words of the texts that speak of Windows (2026-11-28 A3-5b, spec/15 §18 49 (나),
//! 주인 위임 결정(2026-11-26); spec/14 §5).
//!
//! The screen model and the text catalogues are shared, so a text that speaks of the PC, Windows,
//! Chrome, a folder or the pipe would show on Android too. The shell answers its words in
//! [`PlatformFlags::wording`](crate::screen::facts::PlatformFlags) (Windows: [`Wording::Windows`],
//! so Windows texts, pixels and census are unchanged), and where a text leaves the engine for an
//! Android shell — the screen model of `Wallet::screen` and a secret window's form — every
//! Windows text of [`VARIANTS`] in it is swapped for its Android text of [`text`], in the same
//! language ([`items`], [`worded`]). Swapping where the text leaves, not where it is made, also
//! reaches the texts the wallet made earlier (a band, a notice, an error code's message,
//! rendered at hundreds of points) with no second fact in the wallet.
//!
//! Every catalogue entry of yw-core and yw-engine that uses one of those words ([`windows_word`])
//! is either a Windows text of [`VARIANTS`] or listed in [`WINDOWS_ONLY`] with why Android never
//! shows it (test `every_windows_text_has_android_words_or_a_reason`). yw-app's catalogues are the
//! Windows shell's own and never reach Android. The Android texts use none of the words, nor
//! "paste" where the field takes no paste on Android (spec/15 §2.4 14, §9.4), and say no less
//! about safety than the Windows text. Nothing here decides what is drawn: a text is swapped,
//! never added or dropped (the parts Android does not draw are guarded by the narrowing flags).
//!
//! 2026-11-28 (A3-5b review): the words also include the Windows keys (`Ctrl`, `F5`, `PgUp`,
//! `PgDn`, `Esc`, `Win`): the tooltips that name one have key-free Android words, the `정보`
//! card's shortcut list is drawn only with `key_shortcuts`, and the `WalletConnect` steps that say
//! Win+Shift+S have Android words. Before, a text that named only a key was not found.

use yw_core::lang::{Lang, Tpl};

use crate::screen::facts::Wording;
use crate::screen::model::{Ctl, CtlKind, Item};

/// The Android texts (spec/14 §5 `yw_engine::wording::text`).
pub mod text {
    yw_core::texts! {
        PHONE_WC_INTRO = "WalletConnect를 지원하는 EVM 사이트에 QR이나 링크로 연결합니다. 연결과 서명은 이 앱의 승인 창에서 확인합니다." / "Use a QR code or link to connect to EVM sites that support WalletConnect. Review connections and signatures in this app’s approval window.";

        PHONE_WC_SETUP_INTRO = "WalletConnect로 EVM 사이트에 연결하려면 dashboard.reown.com에서 무료 프로젝트를 만들고 32자리 Reown Project ID를 저장하세요. 비밀값이 아닙니다. 허용 출처 목록은 비워 두세요." / "To connect to EVM sites via WalletConnect, create a free project at dashboard.reown.com and save its 32-character Reown Project ID. It is public. Leave the allowed origins list empty.";

        PHONE_CHANGE_PASSWORD_NOTE = "새 암호화 키와 이 폰의 기기 키로 다시 잠급니다. 이전 비밀번호는 바꾼 뒤의 내용을 열 수 없지만, 예전 사본의 내용은 드러날 수 있습니다." / "A new encryption key and this phone’s device key will protect the wallet. The old password cannot open later changes but may still expose data in earlier copies.";

        PHONE_PASSWORD_CHANGED_PREV = "비밀번호를 바꿨습니다. 새 비밀번호로 여세요. 일부 이전 사본과 기록은 아직 새 키로 다시 쓰지 못해 이전 비밀번호로 열릴 수 있습니다. 다음 잠금 해제나 저장 때 마저 바꿉니다. 예전 사본과 이전 비밀번호가 함께 노출되었을 수 있다면 새 지갑으로 자산을 옮기세요." / "Password changed. Use the new password. Some earlier copies and records still need to be encrypted again and may open with the old password. This resumes on the next unlock or save. If old copies and the old password may have leaked, move your assets to a new wallet.";

        PHONE_PASSWORD_CHANGED = "비밀번호를 바꾸고 이 폰의 지갑을 새 암호화 키와 기기 키로 다시 잠갔습니다. 바꾸기 전의 사본과 이전 비밀번호가 함께 노출되었을 수 있다면 새 복구 단어로 만든 별도 지갑으로 자산을 옮기세요." / "Password changed. The wallet is protected with a new encryption key and the device key. If an earlier copy and the old password may have leaked, move your assets to a separate wallet with new recovery words.";

        PHONE_T_PASSWORD_OLD_COPIES = "비밀번호를 바꾸면 이 폰의 지갑 파일을 새 암호화 키와 기기 키로 다시 잠급니다. 이전 비밀번호는 예전 사본의 내용을 보호하지 못할 수 있습니다. 이전 비밀번호와 사본이 함께 노출되었을 수 있다면 새 복구 단어로 만든 별도 지갑으로 자산을 옮기세요." / "Changing the password protects this phone’s wallet with a new encryption key and the device key. Old copies may still expose their contents with the old password. If both may have leaked, move your assets to a separate wallet with new recovery words.";

        PHONE_C_PRUNE_TEXT(2) = "이 버전에서 쓰지 않는 항목 {0}개({1})를 암호화 저장소(apikeys.ks)에서 지웁니다. 되돌릴 수 없습니다. 해당 체인이나 다른 버전에서 다시 쓰려면 주소·자격 정보를 다시 입력해야 합니다." / "Remove {0} unused entries ({1}) from encrypted storage (apikeys.ks). This cannot be undone. To use them again on that chain or another version, re-enter the URLs and credentials.";

        PHONE_PASTE_ADDRESS = "QuickNode 주소를 입력해 주세요." / "Enter your QuickNode URL.";

        /// The words an Android text must not use (matching rules, not display text: both
        /// columns always apply; an ASCII word matches whole, as written or, when written in
        /// lowercase, capitalized, with an optional plural `s`; a Korean word matches anywhere).
        /// Read by [`super::windows_word`]. 2026-11-28 (A3-5b review): also the Windows keys
        /// (`Ctrl`, `F5`, `PgUp`, `PgDn`, `Esc`, `Win`): Android has no keyboard shortcuts.
        WINDOWS_WORDS = "폴더|파이프" / "PC|Windows|Chrome|chrome|folder|pipe|Ctrl|F5|PgUp|PgDn|Esc|Win";

        ERR_APP009 = "내부 오류가 발생했습니다. 앱을 다시 시작해 보고, 반복되면 이 오류 코드를 적어 두세요."
            / "An internal error occurred. Restart the app; if it happens again, note this error code.";
        ERR_VLT005 = "안전한 난수를 얻지 못해 작업을 중단했습니다. 앱을 다시 시작해 다시 시도하고, 반복되면 이 오류 코드를 적어 두세요."
            / "Secure random numbers were unavailable, so the operation was stopped. Restart the app and try again; if it happens again, note this error code.";
        ERR_VLT007 = "메모리를 확보하거나 잠그지 못해 이 작업을 하지 않았습니다. 다른 앱을 닫거나 기기를 다시 시작한 뒤 다시 시도하세요. 메모리가 3 GiB보다 작거나 저메모리(low-RAM)로 표시된 기기는 지원하지 않습니다."
            / "Memory could not be reserved or locked, so this was not done. Close other apps or restart the device, then try again. Devices with less than 3 GiB of memory or marked low-RAM are not supported.";
        ERR_VLT013 = "개인키로 시작한 지갑의 마지막 키는 지울 수 없습니다. 지갑 전체를 지우려면 '지갑 초기화'를 쓰세요."
            / "The last key of a wallet started from a private key cannot be deleted. To remove the whole wallet, use 'Reset wallet'.";
        ERR_KEY001 = "저장된 RPC 주소·API 키를 읽을 수 없습니다. 기기 키를 잃었거나(화면 잠금을 없앤 경우 등) 파일이 손상되면 그렇습니다. 설정 → 네트워크(RPC)에서 다시 넣으세요."
            / "The saved RPC addresses and API keys cannot be read. This happens when the device key was lost (for example after the screen lock was removed) or the file is damaged. Enter them again in Settings → Network (RPC).";
        ERR_RPC008 = "보안 연결(TLS)을 맺지 못했습니다. 기기의 날짜·시간이 맞는지, 보안 앱·프록시·VPN이 HTTPS 연결을 가로채지 않는지 확인하세요. 사설 CA로 운영하는 RPC는 지원하지 않습니다."
            / "A secure connection (TLS) could not be made. Check that the device's date and time are correct and that no security app, proxy or VPN intercepts HTTPS connections. An RPC that uses a private CA is not supported.";
        ERR_TX003 = "내부 검증에 실패해 거래를 보내지 않았습니다. 앱을 다시 시작해 다시 시도하고, 반복되면 이 오류 코드를 적어 두세요."
            / "Internal verification failed, so the transaction was not sent. Restart the app and try again; if it happens again, note this error code.";

        EXPLAIN_LOCAL_HOST(1) = "이 기기의 로컬 서버({0})" / "the local server on this device ({0})";

        BTC_ESPLORA_NOTE = "인덱서(Esplora 서버)는 조회하는 주소와 이 기기의 IP를 봅니다. 기본값은 mempool.space이며 자체 Esplora 서버로 바꿀 수 있습니다. mempool.space에 연결되지 않으면 아래 Esplora URL을 https://blockstream.info/api (testnet4는 https://blockstream.info/testnet4/api)로 바꾸고 테스트하세요. Esplora URL은 평문으로 저장되므로 토큰·API 키가 들어 있는 URL은 넣지 마세요."
            / "The indexer (Esplora server) sees the addresses you look up and this device's IP. The default is mempool.space; you can switch to your own Esplora server. If mempool.space does not connect, change the Esplora URL below to https://blockstream.info/api (testnet4: https://blockstream.info/testnet4/api) and test it. The Esplora URL is stored in plain text, so do not enter a URL that contains a token or API key.";

        CORE_BACK_MAIN_TIP = "메인으로" / "Back to main";
        CORE_REFRESH_TIP = "새로고침" / "Refresh";
        CORE_SETTINGS_TIP = "설정" / "Settings";
        CORE_LOCK_TIP = "잠금" / "Lock";
        CORE_DONE_QUICKNODE ="QuickNode 대시보드의 엔드포인트 주소(https://….quiknode.pro/…/)를 앱 키보드로 통째로 입력하세요. 쓸 체인(Ethereum·Arbitrum·Base·Solana·Bitcoin 등)은 대시보드에서 그 엔드포인트에 켜 두어야 합니다. 입력은 가려지고, 이 기기의 Keystore 키로 암호화해 저장합니다."
            / "Enter the whole endpoint address from the QuickNode dashboard (https://….quiknode.pro/…/) with the app keyboard. The chains you use (Ethereum, Arbitrum, Base, Solana, Bitcoin …) must be enabled for that endpoint in the dashboard. The input is hidden and stored encrypted with this device's Keystore key.";
        CORE_FIRST_1 = "Your Wallet은 이 기기에서만 쓰는 개인용 암호화폐 지갑입니다."
            / "Your Wallet is a personal crypto wallet used only on this device.";
        CORE_BACKUP_STATUS_HELP = "이 기기의 비밀번호는 백업이 아닙니다. 보기 전에 비밀번호를 다시 묻고, 화면 캡처가 막힌 창에 보여줍니다."
            / "The password on this device is not a backup. Your password is asked again before anything is shown, in a window that blocks screen capture.";
        CORE_LEFTOVER = "이전 지갑의 파일이 앱 데이터에 남아 있습니다. 아래 링크로 그 파일을 따로 옮겨 둔 뒤 새로 시작하세요."
            / "Files of an earlier wallet are left in the app's data. Use the link below to move them aside, then start over.";
        CORE_LEFTOVER_MOVE = "남은 파일을 따로 옮기기…" / "Move the leftover files aside…";
        CORE_FIRST_YK_CONNECT_HELP = "· YubiKey 연결하기: 이미 키가 들어 있는 YubiKey(새 기기, 다시 설치)를 복구 단어 없이 연결합니다. 카드의 공개키만 읽고 아무것도 쓰지 않습니다."
            / "· Connect a YubiKey: connects a YubiKey that already holds keys (new device, reinstall) without recovery words. Only the card's public keys are read; nothing is written.";
        // 2026-12-11 A7-4 (spec/15 §5.4): the time after leaving is a setting now (before, "기본
        // 1분" / "1 minute by default" only).
        CORE_LOCKED_AUTO_LOCK(1) = "{0}분 동안 쓰지 않거나, 화면이 꺼지거나, 앱을 떠나 정한 시간이 지나면(기본 1분, 설정 → 보안) 지갑이 자동으로 잠깁니다."
            / "The wallet locks itself after {0} minutes without use, when the screen turns off, or once the set time has passed after you leave the app (1 minute by default, Settings → Security).";
        CORE_DONE_YK_CREATED_BACKUP = "이 지갑의 백업은 방금 적은 복구 단어 24개입니다. 이 기기에는 저장하지 않았으니 종이를 안전하게 보관하세요."
            / "This wallet's backup is the 24 recovery words you just wrote down. They are not stored on this device, so keep the paper safe.";
        CORE_DONE_YK_CONNECTED_BACKUP = "복구 단어 없이 카드의 공개키로 연결했습니다. 이 기기에는 개인키도 복구 단어도 없어 카드가 그 키의 유일한 사본일 수 있습니다 — 카드를 잃었을 때를 대비해 원래 백업(복구 단어 등)이 있는지 확인하세요."
            / "Connected with the card's public keys, without recovery words. This device has neither private keys nor recovery words, so the card may be the only copy of those keys — make sure the original backup (recovery words etc.) exists in case the card is lost.";
        CORE_RECOVERY_PREV_HELP = "이전 사본으로 복구하면 마지막 변경(예: 가져온 개인키)이 사라질 수 있습니다. 지금 파일은 지우지 않고 앱 데이터 안에 vault.ywv.corrupt-<시각> 이름으로 옮겨 두며, 복구 뒤 그 이름을 알려 드립니다(직접 되돌리는 방법: 복구 안내)."
            / "Restoring the previous copy may lose the last change (for example an imported private key). The current file is not deleted: it is moved in the app's data to the name vault.ywv.corrupt-<time>, which is shown after the restore (to undo it yourself: recovery guide).";
        CORE_RECOVERY_RESET = "복구할 수 없다면: 지갑 파일을 앱 데이터 안에 따로 옮겨 두고 처음부터 시작합니다."
            / "If it cannot be restored: the wallet files are moved aside inside the app's data and you start over.";
        CORE_AUTO_LOCK_HELP = "정한 시간 동안 쓰지 않으면 지갑을 잠급니다. 화면이 꺼질 때와 앱을 떠나 아래 '앱을 떠난 뒤 잠금'의 시간이 지났을 때도 잠깁니다."
            / "Locks the wallet when it is not used for the set time. It also locks when the screen turns off and once the time of 'Lock after leaving the app' below has passed after you leave the app.";
        CORE_PASSWORD_HELP = "이 기기에서 지갑을 열 때 쓰는 비밀번호입니다. 바꿔도 복구 단어와 주소는 그대로입니다."
            / "The password that opens the wallet on this device. Changing it keeps the recovery words and addresses.";
        CORE_WER_PROTECTED = "이 앱은 다른 프로세스가 메모리를 읽거나 덤프하지 못하게 막아 둡니다(PR_SET_DUMPABLE 0). 다만 앱이 비정상 종료되면 시스템의 충돌 기록(tombstone)에 메모리 일부가 남을 수 있습니다."
            / "This app keeps other processes from reading or dumping its memory (PR_SET_DUMPABLE 0). If the app crashes, though, the system's crash record (tombstone) may keep part of its memory.";
        CORE_RESET_CARD_HELP = "이 기기의 지갑 파일을 앱 데이터 안에 따로 옮기고(지우지 않음) 처음 화면으로 돌아갑니다. 다시 쓰려면 복구 단어·원래 개인키, 또는 YubiKey(“YubiKey 연결하기 (복구 단어 없이)”)가 필요합니다. 앱을 지우면 옮긴 파일도 함께 지워집니다."
            / "Moves this device's wallet files aside inside the app's data (nothing is deleted) and returns to the first screen. To use the wallet again you need the recovery words, the original private keys, or a YubiKey (“Connect a YubiKey (no recovery words)”). Uninstalling the app deletes the moved files too.";
        CORE_QN_NAME_HELP = "QuickNode 엔드포인트 주소 https://<이름>.quiknode.pro/… 의 <이름> 부분입니다. 대시보드의 주소 전체를 이 칸이나 토큰 칸에 입력해도 됩니다(이름과 토큰을 알아서 나눕니다)."
            / "The <name> part of the QuickNode endpoint address https://<name>.quiknode.pro/…. You may also enter the whole address from the dashboard in this field or the token field (name and token are split for you).";
        CORE_QN_TOKEN_HELP = "주소 끝의 긴 문자열입니다. 입력한 값은 가려지고, 저장하면 이 기기의 Keystore 키로 암호화합니다."
            / "The long string at the end of the address. The input is hidden, and when saved it is encrypted with this device's Keystore key.";
        CORE_ROW_PASTE_HELP = "https:// 로 시작하는 전체 주소를 앱 키보드로 입력하세요. 저장 전에 형식을 검사하고, 저장하면 바로 테스트합니다."
            / "Enter the whole address starting with https:// with the app keyboard. Its format is checked before saving, and it is tested right after saving.";
        CORE_SETTINGS_FILE_TEXT = "settings.json의 아래 값을 그대로 씁니다. Android에서는 이 파일을 직접 바꿀 수 없어 보통은 내가 바꾼 것이 아닙니다: '취소'를 누른 뒤 '앱에 저장된 값으로 되돌리기'를 누르세요."
            / "Uses the values below from settings.json as they are. On Android you cannot change this file yourself, so the change is usually not yours: press 'Cancel' and then 'Restore the app's saved values'.";

        KEYS_START_BACKUP = "복구 단어 없이 개인키로 지갑을 만듭니다. 이 지갑의 백업은 지금 입력할 원래 개인키뿐입니다. 이 기기나 지갑 파일을 잃으면 원래 개인키로만 되살릴 수 있으니, 원래 개인키를 종이 등 안전한 곳에 따로 보관하세요."
            / "This makes a wallet from a private key, without recovery words. Its only backup is the original private key you are about to enter. If you lose this device or the wallet file, only the original private key can restore it, so keep the original private key separately in a safe place, such as on paper.";

        LLM_PROVIDER_HELP = "OpenAI 호환 채팅 API의 전체 주소입니다(…/chat/completions). Android는 https:// 주소에만 연결하고, 이 기기의 로컬 주소(http://127.0.0.1 · localhost · [::1])에는 연결하지 않습니다. 주소를 바꾸면 AI 설명이 꺼지고 다시 동의해야 합니다."
            / "The full address of an OpenAI-compatible chat API (…/chat/completions). Android connects only to https:// addresses, never to a local address on this device (http://127.0.0.1 · localhost · [::1]). Changing the address turns AI explanations off and needs your consent again.";
        LLM_QUICK_HELP = "버튼은 엔드포인트 칸만 채웁니다. '저장'해야 바뀝니다. 모델 이름은 공급자 문서에서 확인하세요(OpenRouter는 openai/gpt-… · anthropic/claude-… 형식). Android는 이 기기의 로컬 모델(Ollama·LM Studio)에 연결하지 않으므로 그 버튼이 없습니다."
            / "The buttons only fill the endpoint field; 'Save' applies it. Look up the model name in the provider's documentation (OpenRouter uses openai/gpt-… · anthropic/claude-…). Android does not connect to local models on this device (Ollama, LM Studio), so their buttons are not here.";
        LLM_KEY_HELP = "키가 필요 없는 공급자면 비워 두세요. 키는 이 기기의 Keystore 키로 암호화해 저장하고, 로그에 남기지 않습니다."
            / "Leave it empty when the provider needs no key. The key is stored encrypted with this device's Keystore key, and it is never logged.";

        MN_YK_SAME(1) = "이 복구 단어는 이 지갑에 등록된 YubiKey {0}의 키를 만든 단어입니다. 가져오면 그 단어가 이 기기의 vault에 저장됩니다."
            / "These words made the keys of YubiKey {0} enrolled in this wallet. Importing them stores the words in this device's vault.";
        MN_YK_SAME_ACK = "이해했습니다: 이 단어를 이 기기에 저장하면 YubiKey의 보안 이득이 없어집니다"
            / "I understand: storing these words on this device removes the YubiKey's security benefit";

        RESET_WAIT_STALLED = "30초가 지나도 불러오기가 끝나지 않았습니다. '다시 불러오기'를 누르거나, '잠금'을 누른 뒤 다시 잠금 해제해 보세요. 그래도 안 되면 앱을 종료했다가 다시 실행하세요. 처음부터 다시 쓰려면 복구 단어·원래 개인키, 또는 YubiKey(“YubiKey 연결하기 (복구 단어 없이)”)가 필요합니다 — 있다면 잠금 화면의 '지갑 초기화…'로 시작할 수 있습니다."
            / "Loading has not finished after 30 seconds. Press 'Reload', or press 'Lock' and unlock again. If that does not help, quit the app and start it again. To start over you need your recovery words or original private keys, or a YubiKey (“Connect a YubiKey (no recovery words)”) — if you have them, you can start with 'Reset wallet…' on the lock screen.";
        RESET_META_FAILED = "계정 이름·주소록·연결한 사이트·보안 설정 기록이 담긴 meta 파일(meta.ywm)을 불러오지 못했습니다. 파일은 그대로 두었고, 불러오기에 성공할 때까지 이 파일에 아무것도 쓰지 않습니다. '다시 불러오기'를 누르거나, '잠금'을 누른 뒤 다시 잠금 해제해 보세요. 계속 실패하면 기기의 저장 공간을 확인하세요. 그래도 안 되면 앱을 지우거나 앱 데이터를 지우지 말고(지갑 파일이 함께 지워집니다) 복구 안내(recovery-guide)를 따르세요."
            / "The meta file (meta.ywm), which holds account names, the address book, connected sites and the security settings record, could not be loaded. The file was left as it is, and nothing is written to it until a load succeeds. Press 'Reload', or press 'Lock' and unlock again. If it keeps failing, check the device's free storage. If that does not help, do not uninstall the app or clear its data (that deletes the wallet files too); follow the recovery guide (recovery-guide).";
        RESET_INTRO = "이 기기의 지갑 파일을 옮겨 두고 처음 화면으로 돌아갑니다. 자산은 블록체인에 그대로 있지만, 이 지갑을 다시 쓰려면 복구 단어 — 여러 개면 각각 — 또는 원래 개인키가 있어야 합니다. YubiKey의 키는 카드에 남아 'YubiKey 연결하기 (복구 단어 없이)'로 다시 연결할 수 있습니다."
            / "Moves this device's wallet files aside and returns to the first screen. Your assets stay on the blockchain, but to use this wallet again you need its recovery words — each of them if there are several — or the original private keys. YubiKey keys stay on the card and can be connected again with 'Connect a YubiKey (no recovery words)'.";
        /// 2026-12-11 (A7-4b, spec/15 §18 124 (4)): no undo is offered on the phone (the app's
        /// data cannot be opened there); before, the text pointed to the recovery guide's undo,
        /// which is the Windows folder's.
        RESET_MOVE = "지문 잠금 해제 파일을 먼저 지우고, 지갑 파일(vault.ywv와 이전 사본 .prev, meta.ywm, journal.ywj, 격리된 손상 파일)은 지우지 않고 앱 데이터 안에 따로 옮겨 둡니다. 이 휴대폰에는 옮긴 파일을 되돌리는 화면이 없으므로, 이 지갑을 다시 쓰려면 위의 복구 단어·개인키 또는 YubiKey가 있어야 합니다. 앱을 지우면 옮긴 파일도 함께 지워집니다."
            / "Fingerprint unlock's file is deleted, then the wallet files (vault.ywv and its earlier copy .prev, meta.ywm, journal.ywj, quarantined damaged files) are moved aside inside the app's data, not deleted. This phone has no screen that puts the moved files back, so to use this wallet again you need the recovery words, private keys or YubiKey above. Uninstalling the app deletes the moved files too.";
        /// 2026-12-11 (A7-4b, spec/15 §18 124 (5)): the Android file names (an Android fact,
        /// [`super::ANDROID_FACTS`]: the Windows text names `apikeys.dpapi`), and that a lost
        /// device key needs the settings moved too (the A3-1b rule makes no key beside a sealed
        /// `apikeys.ks`).
        RESET_SETTINGS = "설정(settings.json)과 저장한 API 키·RPC 주소(apikeys.ks)는 기본으로 그대로 둡니다. 새 지갑에서도 같은 RPC 설정을 씁니다. 기기 키를 잃어 초기화한다면 아래 칸을 켜세요 — 남겨 둔 apikeys.ks가 있으면 새 지갑의 기기 키를 만들지 않습니다."
            / "The settings (settings.json) and the saved API keys and RPC addresses (apikeys.ks) stay by default. A new wallet uses the same RPC settings. If you reset because the device key was lost, tick the box below — while a kept apikeys.ks is there, no device key is made for the new wallet.";

        YK_LIST = "YubiKey 계정은 복구 단어에서 만든 키를 YubiKey에 넣어 두고, 서명할 때마다 YubiKey에서 PIN과 터치로 서명합니다. 이 기기에는 공개키·주소·슬롯 표만 있습니다. 같은 키를 여러 YubiKey에 넣어 서로의 백업으로 쓸 수 있습니다(최대 8개)."
            / "YubiKey accounts keep keys made from recovery words on the YubiKey, and every signature is made on the YubiKey with the PIN and a touch. This device holds only public keys, addresses and the slot table. The same keys can go on several YubiKeys as backups of each other (up to 8).";
        YK_MNEMONIC_WALLET = "이 지갑의 복구 단어로 등록하면 그 단어가 이 기기에도 있으므로 보안 이득이 없습니다. 다른 복구 단어로 등록하거나, 키를 기기 밖에 두려면 첫 화면의 'YubiKey 지갑'(복구 단어를 저장하지 않는 지갑)을 새로 만드세요."
            / "Enrolling with this wallet's recovery words adds no security, because those words are also on this device. Enrol with other recovery words, or to keep the keys off the device, create a new 'YubiKey wallet' (a wallet that does not store recovery words) from the first screen.";
        YK_PROTECT_MGMT = "PIV 관리 키 자동 보호: 새 관리 키를 이 기기에서 무작위로 만들어 YubiKey에 PIN으로 잠가 둡니다('ykman piv access change-management-key --generate --protect'와 같음). 현재 PIV PIN만 묻고, 관리 키는 보여 주지도 묻지도 않습니다."
            / "Protect PIV management key: a new management key is made at random on this device and locked on the YubiKey with the PIN (the same as 'ykman piv access change-management-key --generate --protect'). Only the current PIV PIN is asked; the management key is never shown or asked.";
        YK_ADOPT = "YubiKey에 이미 같은 복구 단어의 키가 들어 있을 때 씁니다. 카드에는 아무것도 쓰지 않고, 카드의 공개키가 복구 단어와 맞는지만 확인해 지갑에 연결합니다(재설치·새 기기·지갑 초기화 후)."
            / "Use this when the YubiKey already holds keys of the same recovery words. Nothing is written to the card; the wallet only checks that the card's public keys match the recovery words and connects them (after a reinstall, a new device or a wallet reset).";
        YK_INTRO_NOT_STORED = "· 복구 단어는 이 기기에 저장하지 않습니다. 적은 종이가 이 지갑의 유일한 백업입니다."
            / "· The recovery words are not stored on this device. The paper you write them on is this wallet's only backup.";
        YK_CONFIRM_TEXT = "아래 경로와 주소는 입력한 복구 단어에서 이 기기가 계산한 값입니다(YubiKey와는 아직 통신하지 않았습니다). 쓰려는 주소와 전체가 같은지 확인하세요."
            / "The paths and addresses below were computed by this device from the recovery words you entered (no YubiKey communication yet). Check that each address matches the one you intend to use in full.";
        YK_CREATED_CONNECTED = "YubiKey 지갑을 만들었습니다. 복구 단어 없이 카드의 공개키로 연결했으므로 이 기기에는 개인키도 복구 단어도 없습니다 — 카드를 잃었을 때를 대비해 원래 백업(복구 단어 등)이 있는지 확인하세요."
            / "The YubiKey wallet was created. It was connected through the card's public keys without recovery words, so this device has neither private keys nor recovery words — check that you have the original backup (recovery words, …) in case the card is lost.";
        YK_CREATED = "YubiKey 지갑을 만들었습니다. 복구 단어는 이 기기에 저장하지 않았습니다 — 적은 종이를 안전하게 보관하세요. 백업 YubiKey를 지금 더 등록할 수 있습니다."
            / "The YubiKey wallet was created. The recovery words were not stored on this device — keep the paper safe. You can enrol more backup YubiKeys now.";
        YK_CONNECT_CONFIRM_TEXT = "아래 주소는 YubiKey에서 읽은 공개키로 이 기기가 계산한 값입니다. 쓰려는 주소와 전체가 같은지 확인하세요."
            / "The addresses below were computed by this device from the public keys read from the YubiKey. Check that each matches the address you intend to use in full.";
        YK_RESLOT_CONFIRM_TEXT = "아래 경로와 주소는 입력한 복구 단어에서 이 기기가 계산한 값입니다(YubiKey와는 아직 통신하지 않았습니다)."
            / "The paths and addresses below were computed by this device from the recovery words you entered (no YubiKey communication yet).";

        SECRET_IMPORTED_KEY_BACKUP = "주의: 가져온 개인키는 이 지갑의 복구 단어(24단어)로 복구되지 않습니다. 이 기기나 지갑 파일을 잃으면 이 계정은 원래 개인키로만 되살릴 수 있으니, 원래 개인키를 따로 안전하게 보관하세요."
            / "Caution: imported private keys are not recovered by this wallet's recovery words (24 words). If you lose this device or the wallet file, this account can be restored only with the original private key, so keep the original private key safe separately.";
        SECRET_KEY_ONLY_BACKUP = "주의: 이 지갑에는 복구 단어가 없습니다. 이 계정의 백업은 지금 입력하는 원래 개인키뿐입니다. 이 기기나 지갑 파일을 잃으면 원래 개인키로만 되살릴 수 있으니, 원래 개인키를 종이 등 안전한 곳에 따로 보관하세요."
            / "Caution: this wallet has no recovery words. The only backup of this account is the original private key you are entering now. If you lose this device or the wallet file, it can be restored only with the original private key, so keep the original private key separately in a safe place, such as on paper.";
        SECRET_SOL_KEY_INPUT = "Phantom·Solflare의 '개인키 내보내기'로 받은 base58 문자열(64바이트 keypair) 또는 solana-keygen JSON 파일의 내용([숫자 64개])을 앱 키보드로 입력하세요. 주소(32바이트)는 개인키가 아닙니다."
            / "Enter the base58 string (64-byte keypair) from 'Export private key' in Phantom or Solflare, or the content of a solana-keygen JSON file ([64 numbers]), with the app keyboard. An address (32 bytes) is not a private key.";
        SECRET_BTC_KEY_INPUT = "WIF 형식 개인키(5·K·L로 시작하면 mainnet, 9·c로 시작하면 testnet4)를 앱 키보드로 입력하세요. 주소 형식은 앞 화면에서 고른 것으로 만듭니다."
            / "Enter a private key in WIF format (starting with 5, K or L is mainnet, with 9 or c is testnet4) with the app keyboard. The address type is the one you chose on the previous screen.";
        SECRET_ZEC_KEY_INPUT = "Zcash 개인키를 앱 키보드로 입력하세요: 압축 WIF(K·L로 시작하면 mainnet, c로 시작하면 testnet — Zcash 탭의 네트워크와 같아야 함) 또는 16진수 64자리(지금 Zcash 탭의 네트워크로 씀). 일반(transparent) 주소 하나로 씁니다."
            / "Enter a Zcash private key with the app keyboard: compressed WIF (starting with K or L is mainnet, with c is testnet — it must match the network of the Zcash tab) or 64 hex digits (used on the current network of the Zcash tab). It is used as one transparent address.";

        WC_STEP_1 = "1. dApp의 WalletConnect 창에서 '링크 복사'를 누릅니다."
            / "1. Press 'Copy link' in the dApp's WalletConnect window.";
        WC_CLIPBOARD_NO_IMAGE = "클립보드에 QR 이미지가 없습니다. dApp의 WalletConnect 창에서 '링크 복사'를 누른 뒤 다시 누르세요."
            / "There is no QR image on the clipboard. Press 'Copy link' in the dApp's WalletConnect window, then press again.";

        WALLET_CONFIRM_ESPLORA_TEXT ="Bitcoin 노드(RPC)로 보낸 결과를 확인하지 못했습니다. 같은 서명 거래를 설정한 Esplora 서버로 보냅니다. 거래 내용은 어차피 네트워크에 공개되지만, 그 서버는 이 기기의 IP가 이 거래를 보냈다는 것을 알 수 있습니다. 보낼까요?"
            / "The result of sending through the Bitcoin node (RPC) could not be confirmed. The same signed transaction is sent to the configured Esplora server. The transaction becomes public on the network anyway, but that server can learn that this device's IP sent it. Send?";
        WALLET_REMOVE_UNCONFIRMED = "백업하지 않은 복구 단어입니다. 지우면 이 기기 어디에도 단어가 남지 않아, 이 단어의 계정으로 받은 자산은 단어를 적어 두지 않았다면 영구히 잃습니다. 먼저 '단어 보기'로 단어를 끝까지 보고 적어 둔 뒤, 아래에 확인 문구를 입력해야 지울 수 있습니다."
            / "This recovery phrase has not been backed up. Once deleted, the words are nowhere on this device, so assets received by its accounts are lost forever unless you wrote the words down. First use 'Show words' to see the words to the end and write them down, then type the confirmation phrase below to delete it.";
        /// 2026-12-11 (A7-4b, spec/15 §18 124 (4)): no undo on the phone (before, "how to undo:
        /// recovery guide").
        WALLET_RESET_DONE(2) = "지갑을 초기화했습니다. 지갑 파일 {0}개를 지우지 않고 앱 데이터 안의 {1}(으)로 옮겼습니다. 이 휴대폰에는 옮긴 파일을 되돌리는 화면이 없습니다: 그 지갑을 다시 쓰려면 복구 단어·원래 개인키, 또는 YubiKey(“YubiKey 연결하기 (복구 단어 없이)”)가 필요합니다. 앱을 지우면 옮긴 파일도 함께 지워집니다."
            / "The wallet was reset. {0} wallet files were moved, not deleted, to {1} inside the app's data. This phone has no screen that puts the moved files back: to use that wallet again you need its recovery words or original private keys, or a YubiKey (“Connect a YubiKey (no recovery words)”). Uninstalling the app deletes the moved files too.";
        WALLET_RESET_FOLDER_FAILED = "지갑 파일을 옮겨 둘 곳을 만들지 못했습니다. 아무 파일도 옮기지 않았습니다. 앱을 다시 실행한 뒤 다시 시도하세요(복구 안내)."
            / "The place for the wallet files could not be created. No file was moved. Restart the app and try again (recovery guide).";
        WALLET_RESET_MOVE_FAILED(3) = "{0} 파일을 옮기지 못했습니다. 먼저 옮긴 {1}개는 앱 데이터 안의 {2}에 있습니다. 앱을 다시 실행한 뒤 다시 시도하세요."
            / "The file {0} could not be moved. The {1} files moved before it are in {2} inside the app's data. Restart the app and try again.";
        WALLET_REFUSAL_FAILED(2) = "파일을 옮기거나 쓰지 못했습니다. 앱 데이터의 {0} 파일들(.prev, .corrupt-…)은 지우지 않았습니다. 기기의 저장 공간을 확인한 뒤 다시 고르세요. ({1})"
            / "The files could not be moved or written. The {0} files in the app's data (.prev, .corrupt-…) were not deleted. Check the device's free storage, then choose again. ({1})";
        WALLET_YK_SAME = "이 복구 단어는 이 기기의 vault에도 저장되어 있습니다. 복구 단어가 이 기기에 남아 있는 동안 YubiKey는 보안 이득이 없습니다(같은 키를 기기에서도 만들 수 있음). 키를 기기 밖에 두려면 'YubiKey 지갑'(복구 단어를 저장하지 않는 지갑)을 새로 만드세요."
            / "These recovery words are also stored in this device's vault. While the recovery words stay on this device, the YubiKey adds no security (the device can make the same keys). To keep the keys off the device, create a new 'YubiKey wallet' (a wallet that does not store recovery words).";
        WALLET_YK_SAME_WORDS = "이 복구 단어는 이 기기의 vault에도 저장되어 있습니다. BIP39 추가 암호(passphrase)만 다릅니다. 이 기기의 복구 단어를 손에 넣은 사람에게는 추가 암호만이 이 YubiKey의 키를 지킵니다. 키를 기기 밖에 두려면 'YubiKey 지갑'(복구 단어를 저장하지 않는 지갑)을 새로 만들거나 다른 복구 단어를 쓰세요."
            / "These recovery words are also stored in this device's vault (only the passphrase differs). Against anyone who gets this device's recovery words, only the passphrase protects this YubiKey's keys. To keep the keys off the device, create a new 'YubiKey wallet' (a wallet that does not store recovery words) or use other recovery words.";
        WALLET_YK_WALLET = "새 복구 단어 24개를 만들어 종이에 적고, 그 단어에서 만든 키를 YubiKey에 넣습니다. 이 기기에는 복구 단어를 저장하지 않고 공개키·주소만 둡니다. 서명은 YubiKey에서 PIN과 터치로 합니다."
            / "Makes 24 new recovery words for you to write on paper and puts the keys made from them on the YubiKey. This device keeps only public keys and addresses, not the recovery words. Signing happens on the YubiKey with the PIN and a touch.";
        WALLET_RECOVERED_KEPT(1) = " 열리지 않던 지갑 파일은 앱 데이터 안에 {0} 이름으로 옮겨 두었습니다. 직접 되돌리는 방법은 복구 안내(recovery-guide)를 보세요."
            / " The wallet file that would not open was moved in the app's data to the name {0}. To undo this yourself, see the recovery guide (recovery-guide).";
        WALLET_RECOVERY_NO_PREV = "이전 사본(.prev)이 없어 복구할 수 없습니다. 복구 단어로 지갑을 다시 가져오세요. 앱 데이터의 파일은 그대로 두었습니다."
            / "There is no previous copy (.prev), so nothing can be restored. Import the wallet again with the recovery words. The files in the app's data were left as they are.";
        WALLET_RECOVERY_PREV_DAMAGED = "이전 사본(.prev)도 손상되어 복구할 수 없습니다. 복구 단어로 지갑을 다시 가져오세요. 앱 데이터의 파일은 그대로 두었습니다."
            / "The previous copy (.prev) is damaged too, so nothing can be restored. Import the wallet again with the recovery words. The files in the app's data were left as they are.";
        /// 2026-12-08 A6-3 (spec/15 §10): the card errors whose Windows words state a Windows fact
        /// (another program, a reader to connect) — [`super::ANDROID_FACTS`]. 2026-12-08 A6-3
        /// review: this build takes the `YubiKey` by USB-C only (spec/15 §18 115 (1)), so the
        /// no-card text says NFC and other card readers are not used yet; before, it gave
        /// Restricted NFC as the cause to a person who tapped, and `ERR_APPLET_MISSING` had a FIPS
        /// line for NFC. Both NFC lines come back with A6-4's NFC switch. 2026-12-09 A6-4 (spec/15
        /// §10, §18 116): they did; the text names the switch (Settings → `YubiKey` `NFC 서명`,
        /// off by default), since a text's words cannot follow it.
        CARD_NO_CARD = "YubiKey를 찾을 수 없습니다. YubiKey를 USB-C로 직접 연결하고, 시스템 창이 이 앱의 YubiKey 사용을 물으면 허락한 뒤 다시 시도하세요. NFC와 USB 카드 리더는 설정 → YubiKey의 'NFC 서명'을 켰을 때만 씁니다(기본은 꺼짐). 회사가 NFC를 막은(Restricted NFC) YubiKey는 NFC로 찾을 수 없고, USB 장치를 받지 않는 휴대폰은 USB-C로 찾을 수 없습니다."
            / "No YubiKey found. Connect the YubiKey itself by USB-C, allow this app to use the YubiKey when the system asks, and try again. NFC and USB card readers are used only when 'NFC signing' is on in Settings → YubiKey (off by default). A YubiKey with Restricted NFC cannot be found over NFC, and a phone that takes no USB devices cannot find it by USB-C.";
        /// 2026-12-09 A6-4 (spec/15 §10): the FIPS series over NFC (A6-3 review: held back until
        /// the NFC switch).
        CARD_APPLET_MISSING = "이 장치에는 필요한 기능(OpenPGP 또는 PIV)이 없습니다. YubiKey 5 FIPS 시리즈는 NFC로 대면 이 기능을 쓸 수 없을 수 있습니다: USB-C로 연결해 보세요."
            / "This device lacks a function it needs (OpenPGP or PIV). A YubiKey 5 FIPS series key may not offer it when tapped over NFC: try connecting it by USB-C.";
        /// 2026-12-09 A6-4 (spec/15 §10, spec/10 §9.2): W11's steps on a one-tap shell, where the
        /// card comes after the PIN and stays until the job ends (`{0}` the card).
        CARD_PIN_STEPS(1) = "1. PIN 입력 후 확인 → 2. {0}를 USB-C로 연결(NFC 서명을 켰다면 휴대폰 뒷면에 대기) → 3. 깜박이면 터치, 끝날 때까지 떼지 않기 (승인 뒤 120초 안에)"
            / "1. Enter the PIN and confirm → 2. connect {0} by USB-C (or hold it to the back of the phone if NFC signing is on) → 3. touch it when it blinks and keep it there until done (within 120 s of approval)";
        CARD_BUSY = "다른 앱(Yubico Authenticator 등)이 YubiKey를 쓰고 있습니다. 그 앱을 닫고 다시 시도하세요."
            / "Another app (Yubico Authenticator, for example) is using the YubiKey. Close that app and try again.";
        CARD_PRESENCE_BUSY = "다른 앱(Yubico Authenticator 등)이 YubiKey를 쓰고 있습니다 — 그 앱을 닫은 뒤 확인을 누르세요"
            / "Another app (Yubico Authenticator, …) is using the YubiKey — close that app, then press OK";
    }
}

/// A Windows text and its Android words (the same placeholders, checked by the type).
#[derive(Clone, Copy, Debug)]
pub struct Variant {
    /// The Windows text's catalogue path and name (`yw_engine::…::text::NAME`).
    pub name: &'static str,
    /// The Windows text (Korean, English).
    pub windows: (&'static str, &'static str),
    /// The Android text (Korean, English).
    pub android: (&'static str, &'static str),
}

const fn variant<const N: usize>(name: &'static str, windows: Tpl<N>, android: Tpl<N>) -> Variant {
    Variant {
        name,
        windows: (windows.ko, windows.en),
        android: (android.ko, android.en),
    }
}

/// Every Windows text Android shows in its own words (2026-11-28 A3-5b).
pub const VARIANTS: &[Variant] = &[
    variant(
        "yw_engine::screen::build::walletconnect::text::WC_INTRO",
        crate::screen::build::walletconnect::text::WC_INTRO,
        text::PHONE_WC_INTRO,
    ),
    variant(
        "yw_engine::screen::build::walletconnect::text::WC_SETUP_INTRO",
        crate::screen::build::walletconnect::text::WC_SETUP_INTRO,
        text::PHONE_WC_SETUP_INTRO,
    ),
    variant(
        "yw_engine::secret::text::CHANGE_PASSWORD_NOTE",
        crate::secret::text::CHANGE_PASSWORD_NOTE,
        text::PHONE_CHANGE_PASSWORD_NOTE,
    ),
    variant(
        "yw_engine::wallet::text::PASSWORD_CHANGED_PREV",
        crate::wallet::text::PASSWORD_CHANGED_PREV,
        text::PHONE_PASSWORD_CHANGED_PREV,
    ),
    variant(
        "yw_engine::wallet::text::PASSWORD_CHANGED",
        crate::wallet::text::PASSWORD_CHANGED,
        text::PHONE_PASSWORD_CHANGED,
    ),
    variant(
        "yw_engine::screen::build::core::text::T_PASSWORD_OLD_COPIES",
        crate::screen::build::core::text::T_PASSWORD_OLD_COPIES,
        text::PHONE_T_PASSWORD_OLD_COPIES,
    ),
    variant(
        "yw_engine::screen::build::core::text::C_PRUNE_TEXT",
        crate::screen::build::core::text::C_PRUNE_TEXT,
        text::PHONE_C_PRUNE_TEXT,
    ),
    variant(
        "yw_engine::wallet::text::PASTE_ADDRESS",
        crate::wallet::text::PASTE_ADDRESS,
        text::PHONE_PASTE_ADDRESS,
    ),
    variant(
        "yw_engine::errors::text::APP009",
        crate::errors::text::APP009,
        text::ERR_APP009,
    ),
    variant(
        "yw_engine::errors::text::VLT005",
        crate::errors::text::VLT005,
        text::ERR_VLT005,
    ),
    variant(
        "yw_engine::errors::text::VLT007",
        crate::errors::text::VLT007,
        text::ERR_VLT007,
    ),
    variant(
        "yw_engine::errors::text::VLT013",
        crate::errors::text::VLT013,
        text::ERR_VLT013,
    ),
    variant(
        "yw_engine::errors::text::KEY001",
        crate::errors::text::KEY001,
        text::ERR_KEY001,
    ),
    variant(
        "yw_engine::errors::text::RPC008",
        crate::errors::text::RPC008,
        text::ERR_RPC008,
    ),
    variant(
        "yw_engine::errors::text::TX003",
        crate::errors::text::TX003,
        text::ERR_TX003,
    ),
    variant(
        "yw_engine::explain::text::LOCAL_HOST",
        crate::explain::text::LOCAL_HOST,
        text::EXPLAIN_LOCAL_HOST,
    ),
    variant(
        "yw_engine::screen::build::btc::text::T_BTC_ESPLORA_NOTE",
        crate::screen::build::btc::text::T_BTC_ESPLORA_NOTE,
        text::BTC_ESPLORA_NOTE,
    ),
    variant(
        "yw_engine::screen::build::core::text::BACK_MAIN_TIP",
        crate::screen::build::core::text::BACK_MAIN_TIP,
        text::CORE_BACK_MAIN_TIP,
    ),
    variant(
        "yw_engine::screen::build::core::text::T_REFRESH_TIP",
        crate::screen::build::core::text::T_REFRESH_TIP,
        text::CORE_REFRESH_TIP,
    ),
    variant(
        "yw_engine::screen::build::core::text::SETTINGS_TIP",
        crate::screen::build::core::text::SETTINGS_TIP,
        text::CORE_SETTINGS_TIP,
    ),
    variant(
        "yw_engine::screen::build::core::text::LOCK_TIP",
        crate::screen::build::core::text::LOCK_TIP,
        text::CORE_LOCK_TIP,
    ),
    variant(
        "yw_engine::screen::build::core::text::T_DONE_QUICKNODE",
        crate::screen::build::core::text::T_DONE_QUICKNODE,
        text::CORE_DONE_QUICKNODE,
    ),
    variant(
        "yw_engine::screen::build::core::text::T_FIRST_1",
        crate::screen::build::core::text::T_FIRST_1,
        text::CORE_FIRST_1,
    ),
    variant(
        "yw_engine::screen::build::core::text::BACKUP_STATUS_HELP",
        crate::screen::build::core::text::BACKUP_STATUS_HELP,
        text::CORE_BACKUP_STATUS_HELP,
    ),
    variant(
        "yw_engine::screen::build::core::text::LEFTOVER",
        crate::screen::build::core::text::LEFTOVER,
        text::CORE_LEFTOVER,
    ),
    variant(
        "yw_engine::screen::build::core::text::LEFTOVER_MOVE",
        crate::screen::build::core::text::LEFTOVER_MOVE,
        text::CORE_LEFTOVER_MOVE,
    ),
    variant(
        "yw_engine::screen::build::core::text::FIRST_YK_CONNECT_HELP",
        crate::screen::build::core::text::FIRST_YK_CONNECT_HELP,
        text::CORE_FIRST_YK_CONNECT_HELP,
    ),
    variant(
        "yw_engine::screen::build::core::text::LOCKED_AUTO_LOCK",
        crate::screen::build::core::text::LOCKED_AUTO_LOCK,
        text::CORE_LOCKED_AUTO_LOCK,
    ),
    variant(
        "yw_engine::screen::build::core::text::DONE_YK_CREATED_BACKUP",
        crate::screen::build::core::text::DONE_YK_CREATED_BACKUP,
        text::CORE_DONE_YK_CREATED_BACKUP,
    ),
    variant(
        "yw_engine::screen::build::core::text::DONE_YK_CONNECTED_BACKUP",
        crate::screen::build::core::text::DONE_YK_CONNECTED_BACKUP,
        text::CORE_DONE_YK_CONNECTED_BACKUP,
    ),
    variant(
        "yw_engine::screen::build::core::text::RECOVERY_PREV_HELP",
        crate::screen::build::core::text::RECOVERY_PREV_HELP,
        text::CORE_RECOVERY_PREV_HELP,
    ),
    variant(
        "yw_engine::screen::build::core::text::RECOVERY_RESET",
        crate::screen::build::core::text::RECOVERY_RESET,
        text::CORE_RECOVERY_RESET,
    ),
    variant(
        "yw_engine::screen::build::core::text::AUTO_LOCK_HELP",
        crate::screen::build::core::text::AUTO_LOCK_HELP,
        text::CORE_AUTO_LOCK_HELP,
    ),
    variant(
        "yw_engine::screen::build::core::text::PASSWORD_HELP",
        crate::screen::build::core::text::PASSWORD_HELP,
        text::CORE_PASSWORD_HELP,
    ),
    variant(
        "yw_engine::screen::build::core::text::WER_PROTECTED",
        crate::screen::build::core::text::WER_PROTECTED,
        text::CORE_WER_PROTECTED,
    ),
    variant(
        "yw_engine::screen::build::core::text::RESET_CARD_HELP",
        crate::screen::build::core::text::RESET_CARD_HELP,
        text::CORE_RESET_CARD_HELP,
    ),
    variant(
        "yw_engine::screen::build::core::text::QN_NAME_HELP",
        crate::screen::build::core::text::QN_NAME_HELP,
        text::CORE_QN_NAME_HELP,
    ),
    variant(
        "yw_engine::screen::build::core::text::QN_TOKEN_HELP",
        crate::screen::build::core::text::QN_TOKEN_HELP,
        text::CORE_QN_TOKEN_HELP,
    ),
    variant(
        "yw_engine::screen::build::core::text::ROW_PASTE_HELP",
        crate::screen::build::core::text::ROW_PASTE_HELP,
        text::CORE_ROW_PASTE_HELP,
    ),
    variant(
        "yw_engine::screen::build::core::text::C_SETTINGS_FILE_TEXT",
        crate::screen::build::core::text::C_SETTINGS_FILE_TEXT,
        text::CORE_SETTINGS_FILE_TEXT,
    ),
    variant(
        "yw_engine::screen::build::keys::text::KEY_START_BACKUP",
        crate::screen::build::keys::text::KEY_START_BACKUP,
        text::KEYS_START_BACKUP,
    ),
    variant(
        "yw_engine::screen::build::llm::text::PROVIDER_HELP",
        crate::screen::build::llm::text::PROVIDER_HELP,
        text::LLM_PROVIDER_HELP,
    ),
    variant(
        "yw_engine::screen::build::llm::text::QUICK_HELP",
        crate::screen::build::llm::text::QUICK_HELP,
        text::LLM_QUICK_HELP,
    ),
    variant(
        "yw_engine::screen::build::llm::text::KEY_HELP",
        crate::screen::build::llm::text::KEY_HELP,
        text::LLM_KEY_HELP,
    ),
    variant(
        "yw_engine::screen::build::mnemonics::text::YK_SAME",
        crate::screen::build::mnemonics::text::YK_SAME,
        text::MN_YK_SAME,
    ),
    variant(
        "yw_engine::screen::build::mnemonics::text::YK_SAME_ACK",
        crate::screen::build::mnemonics::text::YK_SAME_ACK,
        text::MN_YK_SAME_ACK,
    ),
    variant(
        "yw_engine::screen::build::reset::text::T_WAIT_STALLED",
        crate::screen::build::reset::text::T_WAIT_STALLED,
        text::RESET_WAIT_STALLED,
    ),
    variant(
        "yw_engine::screen::build::reset::text::T_META_FAILED",
        crate::screen::build::reset::text::T_META_FAILED,
        text::RESET_META_FAILED,
    ),
    variant(
        "yw_engine::screen::build::reset::text::T_RESET_INTRO",
        crate::screen::build::reset::text::T_RESET_INTRO,
        text::RESET_INTRO,
    ),
    variant(
        "yw_engine::screen::build::reset::text::T_RESET_MOVE",
        crate::screen::build::reset::text::T_RESET_MOVE,
        text::RESET_MOVE,
    ),
    // 2026-12-11 A7-4b: an Android fact (`ANDROID_FACTS`).
    variant(
        "yw_engine::screen::build::reset::text::T_RESET_SETTINGS",
        crate::screen::build::reset::text::T_RESET_SETTINGS,
        text::RESET_SETTINGS,
    ),
    variant(
        "yw_engine::screen::build::yubikey::text::YK_LIST",
        crate::screen::build::yubikey::text::YK_LIST,
        text::YK_LIST,
    ),
    variant(
        "yw_engine::screen::build::yubikey::text::YK_MNEMONIC_WALLET",
        crate::screen::build::yubikey::text::YK_MNEMONIC_WALLET,
        text::YK_MNEMONIC_WALLET,
    ),
    variant(
        "yw_engine::screen::build::yubikey::text::YK_PROTECT_MGMT",
        crate::screen::build::yubikey::text::YK_PROTECT_MGMT,
        text::YK_PROTECT_MGMT,
    ),
    variant(
        "yw_engine::screen::build::yubikey::text::YK_ADOPT",
        crate::screen::build::yubikey::text::YK_ADOPT,
        text::YK_ADOPT,
    ),
    variant(
        "yw_engine::screen::build::yubikey::text::INTRO_NOT_STORED",
        crate::screen::build::yubikey::text::INTRO_NOT_STORED,
        text::YK_INTRO_NOT_STORED,
    ),
    variant(
        "yw_engine::screen::build::yubikey::text::CONFIRM_TEXT",
        crate::screen::build::yubikey::text::CONFIRM_TEXT,
        text::YK_CONFIRM_TEXT,
    ),
    variant(
        "yw_engine::screen::build::yubikey::text::CREATED_CONNECTED",
        crate::screen::build::yubikey::text::CREATED_CONNECTED,
        text::YK_CREATED_CONNECTED,
    ),
    variant(
        "yw_engine::screen::build::yubikey::text::CREATED",
        crate::screen::build::yubikey::text::CREATED,
        text::YK_CREATED,
    ),
    variant(
        "yw_engine::screen::build::yubikey::text::CONNECT_CONFIRM_TEXT",
        crate::screen::build::yubikey::text::CONNECT_CONFIRM_TEXT,
        text::YK_CONNECT_CONFIRM_TEXT,
    ),
    variant(
        "yw_engine::screen::build::yubikey::text::RESLOT_CONFIRM_TEXT",
        crate::screen::build::yubikey::text::RESLOT_CONFIRM_TEXT,
        text::YK_RESLOT_CONFIRM_TEXT,
    ),
    variant(
        "yw_engine::screen::build::walletconnect::text::WC_STEP_1",
        crate::screen::build::walletconnect::text::WC_STEP_1,
        text::WC_STEP_1,
    ),
    variant(
        "yw_engine::secret::text::IMPORTED_KEY_BACKUP",
        crate::secret::text::IMPORTED_KEY_BACKUP,
        text::SECRET_IMPORTED_KEY_BACKUP,
    ),
    variant(
        "yw_engine::secret::text::KEY_ONLY_BACKUP",
        crate::secret::text::KEY_ONLY_BACKUP,
        text::SECRET_KEY_ONLY_BACKUP,
    ),
    variant(
        "yw_engine::secret::text::SOL_KEY_INPUT",
        crate::secret::text::SOL_KEY_INPUT,
        text::SECRET_SOL_KEY_INPUT,
    ),
    variant(
        "yw_engine::secret::text::BTC_KEY_INPUT",
        crate::secret::text::BTC_KEY_INPUT,
        text::SECRET_BTC_KEY_INPUT,
    ),
    variant(
        "yw_engine::secret::text::ZEC_KEY_INPUT",
        crate::secret::text::ZEC_KEY_INPUT,
        text::SECRET_ZEC_KEY_INPUT,
    ),
    variant(
        "yw_engine::wallet::app_btc::text::CONFIRM_ESPLORA_TEXT",
        crate::wallet::app_btc::text::CONFIRM_ESPLORA_TEXT,
        text::WALLET_CONFIRM_ESPLORA_TEXT,
    ),
    variant(
        "yw_engine::wallet::app_mnemonics::text::REMOVE_UNCONFIRMED",
        crate::wallet::app_mnemonics::text::REMOVE_UNCONFIRMED,
        text::WALLET_REMOVE_UNCONFIRMED,
    ),
    variant(
        "yw_engine::wallet::app_reset::text::RESET_DONE",
        crate::wallet::app_reset::text::RESET_DONE,
        text::WALLET_RESET_DONE,
    ),
    variant(
        "yw_engine::wallet::app_reset::text::RESET_FOLDER_FAILED",
        crate::wallet::app_reset::text::RESET_FOLDER_FAILED,
        text::WALLET_RESET_FOLDER_FAILED,
    ),
    variant(
        "yw_engine::wallet::app_reset::text::RESET_MOVE_FAILED",
        crate::wallet::app_reset::text::RESET_MOVE_FAILED,
        text::WALLET_RESET_MOVE_FAILED,
    ),
    variant(
        "yw_engine::wallet::app_sidecar::text::REFUSAL_FAILED",
        crate::wallet::app_sidecar::text::REFUSAL_FAILED,
        text::WALLET_REFUSAL_FAILED,
    ),
    variant(
        "yw_engine::wallet::app_walletconnect::text::CLIPBOARD_NO_IMAGE",
        crate::wallet::app_walletconnect::text::CLIPBOARD_NO_IMAGE,
        text::WC_CLIPBOARD_NO_IMAGE,
    ),
    variant(
        "yw_engine::wallet::app_yubikey::text::YK_SAME",
        crate::wallet::app_yubikey::text::YK_SAME,
        text::WALLET_YK_SAME,
    ),
    variant(
        "yw_engine::wallet::app_yubikey::text::YK_SAME_WORDS",
        crate::wallet::app_yubikey::text::YK_SAME_WORDS,
        text::WALLET_YK_SAME_WORDS,
    ),
    variant(
        "yw_engine::wallet::app_yubikey::text::YK_WALLET",
        crate::wallet::app_yubikey::text::YK_WALLET,
        text::WALLET_YK_WALLET,
    ),
    variant(
        "yw_engine::wallet::text::RECOVERED_KEPT",
        crate::wallet::text::RECOVERED_KEPT,
        text::WALLET_RECOVERED_KEPT,
    ),
    variant(
        "yw_engine::wallet::text::RECOVERY_NO_PREV",
        crate::wallet::text::RECOVERY_NO_PREV,
        text::WALLET_RECOVERY_NO_PREV,
    ),
    variant(
        "yw_engine::wallet::text::RECOVERY_PREV_DAMAGED",
        crate::wallet::text::RECOVERY_PREV_DAMAGED,
        text::WALLET_RECOVERY_PREV_DAMAGED,
    ),
    // 2026-12-08 A6-3 (spec/15 §10): the card errors of Java's transports ([`ANDROID_FACTS`]).
    // 2026-12-08 A6-3 review: `ERR_APPLET_MISSING` (its FIPS line for NFC) waits for A6-4's NFC
    // switch, since this build takes no NFC.
    variant(
        "yw_core::yubikey::text::ERR_NO_CARD",
        yw_core::yubikey::text::ERR_NO_CARD,
        text::CARD_NO_CARD,
    ),
    variant(
        "yw_core::yubikey::text::ERR_APPLET_MISSING",
        yw_core::yubikey::text::ERR_APPLET_MISSING,
        text::CARD_APPLET_MISSING,
    ),
    variant(
        "yw_engine::secret::text::CARD_PIN_STEPS",
        crate::secret::text::CARD_PIN_STEPS,
        text::CARD_PIN_STEPS,
    ),
    variant(
        "yw_core::yubikey::text::ERR_BUSY",
        yw_core::yubikey::text::ERR_BUSY,
        text::CARD_BUSY,
    ),
    variant(
        "yw_engine::wallet::app_card::text::PRESENCE_BUSY",
        crate::wallet::app_card::text::PRESENCE_BUSY,
        text::CARD_PRESENCE_BUSY,
    ),
];

/// The variants whose Windows text uses none of the Windows words but states a fact that is
/// Windows' (2026-12-08 A6-3, spec/15 §10, 주인 위임 결정(2026-11-26)): the card errors say
/// "another program" (Android: another app, e.g. Yubico Authenticator, holding the USB interface)
/// or only "connect it" (Android: USB-C, the system's permission window, and that this build
/// takes no NFC or other card reader yet; 2026-12-08 A6-3 review: before, Restricted NFC, and
/// `ERR_APPLET_MISSING` with the FIPS series over NFC, which come back with A6-4). Listed by name
/// so that the test's "nothing to swap" rule is relaxed for these only; each must be a variant
/// whose Windows text uses no Windows word.
pub const ANDROID_FACTS: &[&str] = &[
    "yw_engine::screen::build::walletconnect::text::WC_INTRO",
    "yw_engine::screen::build::walletconnect::text::WC_SETUP_INTRO",
    "yw_engine::secret::text::CHANGE_PASSWORD_NOTE",
    "yw_engine::wallet::text::PASSWORD_CHANGED_PREV",
    "yw_engine::wallet::text::PASSWORD_CHANGED",
    "yw_engine::screen::build::core::text::T_PASSWORD_OLD_COPIES",
    "yw_engine::screen::build::core::text::C_PRUNE_TEXT",
    "yw_core::yubikey::text::ERR_NO_CARD",
    // 2026-12-09 A6-4 (spec/15 §10): the FIPS series over NFC, and W11's one-tap order.
    "yw_core::yubikey::text::ERR_APPLET_MISSING",
    "yw_engine::secret::text::CARD_PIN_STEPS",
    "yw_core::yubikey::text::ERR_BUSY",
    "yw_engine::wallet::app_card::text::PRESENCE_BUSY",
    // 2026-12-11 A7-4b (spec/15 §18 124 (5)): S22's file names (`apikeys.ks`, not
    // `apikeys.dpapi`) and the lost-device-key case.
    "yw_engine::screen::build::reset::text::T_RESET_SETTINGS",
];

/// The catalogue entries that use a Windows word and that Android never shows, with why
/// (2026-11-28 A3-5b; test `every_windows_text_has_android_words_or_a_reason`).
pub const WINDOWS_ONLY: &[(&str, &str)] = &[
    (
        "yw_engine::wallet::app_browser::text::STATUS_CONNECTED",
        "S10 browser_extension only",
    ),
    (
        "yw_engine::wallet::app_browser::text::STATUS_NONE",
        "S10 browser_extension only",
    ),
    (
        "yw_engine::errors::text::APP004",
        "raised only by the Windows shell (session lock notification)",
    ),
    (
        "yw_engine::errors::text::PIPE002",
        "the named pipe is the Windows shell's; Android's S10 line has no browser half",
    ),
    (
        "yw_engine::screen::build::core::text::CHROME_EXTENSION_STATUS",
        "drawn only with the browser_extension flag",
    ),
    (
        "yw_engine::screen::build::core::text::OPEN_FOLDER",
        "drawn only with the open_folders flag",
    ),
    (
        "yw_engine::screen::build::core::text::DATA_FOLDER",
        "drawn only with the open_folders flag",
    ),
    (
        "yw_engine::screen::build::core::text::EXTENSION_OPEN",
        "drawn only with the browser_extension flag",
    ),
    (
        "yw_engine::screen::build::core::text::BROWSER_LINK_HELP",
        "drawn only with the browser_extension flag",
    ),
    (
        "yw_engine::screen::build::core::text::OPEN_LOG_FOLDER",
        "drawn only with the open_folders flag",
    ),
    (
        "yw_engine::screen::build::core::text::SHORTCUTS_TEXT",
        "drawn only with the key_shortcuts flag",
    ),
    (
        "yw_engine::screen::build::reset::text::OPEN_LOG_FOLDER",
        "drawn only with the open_folders flag",
    ),
    (
        "yw_engine::screen::build::reset::text::T_EXT_COMPAT",
        "S23 only, which is entered only through links drawn with the browser_extension flag",
    ),
    (
        "yw_engine::screen::build::reset::text::T_EXT_COMPAT_SHORT",
        "drawn only with the browser_extension flag",
    ),
    (
        "yw_engine::screen::build::reset::text::EXT_TITLE",
        "S23 only (browser_extension)",
    ),
    (
        "yw_engine::screen::build::reset::text::EXT_INTRO",
        "S23 only (browser_extension)",
    ),
    (
        "yw_engine::screen::build::reset::text::EXT_STEP_1",
        "S23 only (browser_extension)",
    ),
    (
        "yw_engine::screen::build::reset::text::EXT_STEP_3",
        "S23 only (browser_extension)",
    ),
    (
        "yw_engine::screen::build::reset::text::EXT_FOLDER",
        "S23 only (browser_extension)",
    ),
    (
        "yw_engine::screen::build::reset::text::EXT_COPY_PATH",
        "S23 only (browser_extension)",
    ),
    (
        "yw_engine::screen::build::reset::text::EXT_OPEN_FOLDER",
        "S23 only (browser_extension)",
    ),
    (
        "yw_engine::screen::build::reset::text::EXT_CHROME_BLOCKS",
        "S23 only (browser_extension)",
    ),
    (
        "yw_engine::screen::build::reset::text::EXT_UPDATE",
        "S23 only (browser_extension)",
    ),
    (
        "yw_engine::screen::build::reset::text::EXT_LINK",
        "drawn only with the browser_extension flag",
    ),
    (
        "yw_engine::screen::build::rpc_import::text::JSON_PLAINTEXT",
        "the rpc.json card is drawn only with the rpc_json_import flag",
    ),
    (
        "yw_engine::screen::build::rpc_import::text::SAVE_NOTE",
        "the rpc.json card is drawn only with the rpc_json_import flag",
    ),
    (
        "yw_engine::wallet::app_evm::text::PATH_COPIED",
        "the answer of an S23 copy (browser_extension)",
    ),
    (
        "yw_engine::wallet::app_evm::text::URL_COPIED",
        "the answer of an S23 copy (browser_extension)",
    ),
    (
        "yw_engine::wallet::app_rpc_plan::text::IMPORT_KEPT",
        "the rpc.json import's result; the file is read only by the Windows shell",
    ),
    (
        "yw_engine::wallet::text::T_WER_UNPROTECTED",
        "set only by the Windows shell's Cmd::Platform(PlatformNote::WerUnprotected)",
    ),
    (
        "yw_engine::wallet::text::T_EXT_MISSING",
        "the answer of S23's folder button (browser_extension, open_folders)",
    ),
    (
        "yw_engine::wording::text::WINDOWS_WORDS",
        "the word list itself, never drawn",
    ),
];

/// `text` in `wording`'s words: as it is for Windows; for Android with every Windows text of
/// [`VARIANTS`] in it, in either language, swapped for its Android text in that language.
#[must_use]
pub fn worded(wording: Wording, text: String) -> String {
    match wording {
        Wording::Windows => text,
        Wording::Android => android(text),
    }
}

/// Every text of `items` in `wording`'s words ([`worded`]). An edit's text (the user's) and a
/// QR payload are left as they are.
pub fn items(wording: Wording, items: &mut [Item]) {
    if wording == Wording::Windows {
        return;
    }
    for item in items {
        item_texts(item, &mut |text: &mut String| {
            *text = android(std::mem::take(text));
        });
    }
}

/// The texts of `items` that use a Windows word ([`windows_word`]; an edit's text and a QR
/// payload are not texts). Tests: what an Android model must not show.
#[must_use]
pub fn windows_texts(items: &[Item]) -> Vec<String> {
    let mut found = Vec::new();
    for item in items {
        let mut item = item.clone();
        item_texts(&mut item, &mut |text: &mut String| {
            if windows_word(text).is_some() {
                found.push(text.clone());
            }
        });
    }
    found
}

fn ctl_texts(ctl: &mut Ctl, each: &mut dyn FnMut(&mut String)) {
    if matches!(ctl.kind, CtlKind::Edit { .. }) {
        return;
    }
    each(&mut ctl.text);
    if let Some(tip) = ctl.tip.as_mut() {
        each(tip);
    }
    for fit in &mut ctl.fit {
        each(fit);
    }
}

fn item_texts(item: &mut Item, each: &mut dyn FnMut(&mut String)) {
    match item {
        Item::Title(text)
        | Item::Text(text)
        | Item::Muted(text)
        | Item::Help(text)
        | Item::Subtitle(text)
        | Item::Display(text)
        | Item::DisplayMuted(text)
        | Item::Mono(text)
        | Item::Pill(text, _)
        | Item::Banner(text, _)
        | Item::Hold { label: text, .. }
        | Item::CardStart(Some(text)) => each(text),
        Item::CopyLine { value, actions } => {
            ctl_texts(value, each);
            for action in actions {
                ctl_texts(action, each);
            }
        }
        Item::ListRow {
            title, note, value, ..
        } => {
            each(title);
            each(note);
            each(value);
        }
        Item::Menu(ctls) | Item::Row(ctls) => {
            for ctl in ctls {
                ctl_texts(ctl, each);
            }
        }
        Item::Field(label, value) => {
            each(label);
            each(value);
        }
        Item::LabeledRow(label, ctls) | Item::Toolbar(label, ctls) => {
            each(label);
            for ctl in ctls {
                ctl_texts(ctl, each);
            }
        }
        Item::Steps(labels, _) => {
            for label in labels {
                each(label);
            }
        }
        Item::Badged(_, inner) => item_texts(inner, each),
        Item::Gap(_) | Item::Rule | Item::Qr(_) | Item::CardStart(None) | Item::CardEnd => {}
    }
}

/// `text` with every Windows text of [`VARIANTS`] swapped for its Android text.
fn android(mut text: String) -> String {
    for variant in VARIANTS {
        for lang in [Lang::Ko, Lang::En] {
            let (windows, android) = match lang {
                Lang::Ko => (variant.windows.0, variant.android.0),
                Lang::En => (variant.windows.1, variant.android.1),
            };
            let pieces = Pieces::of(windows);
            let mut from = 0;
            while let Some((start, end, values)) = pieces.find(&text, from) {
                let replaced = fill(android, &values);
                let next = start.saturating_add(replaced.len());
                text.replace_range(start..end, &replaced);
                from = next;
            }
        }
    }
    text
}

/// A match of [`Pieces::find`]: its byte span and the placeholder values by index.
type Found<'t> = (usize, usize, Vec<(usize, &'t str)>);

/// A template cut at its placeholders: the literal pieces (one more than the placeholders) and
/// the placeholder indexes in order.
struct Pieces<'a> {
    literals: Vec<&'a str>,
    indexes: Vec<usize>,
}

impl<'a> Pieces<'a> {
    fn of(template: &'a str) -> Self {
        let mut literals = Vec::new();
        let mut indexes = Vec::new();
        let mut rest = template;
        let mut piece_start = 0;
        let mut at = 0;
        while let Some(found) = rest.find('{') {
            let open = at + found;
            let index = placeholder(template.get(open..).unwrap_or(""));
            if let Some(index) = index {
                literals.push(template.get(piece_start..open).unwrap_or(""));
                indexes.push(index);
                piece_start = open + 3;
                at = open + 3;
            } else {
                at = open + 1;
            }
            rest = template.get(at..).unwrap_or("");
        }
        literals.push(template.get(piece_start..).unwrap_or(""));
        Self { literals, indexes }
    }

    /// The first match in `text` at or after byte `from`: its span and the placeholder values
    /// by index. A leading placeholder matches only from the text's start, a trailing one runs
    /// to its end; a template with two placeholders side by side never matches.
    fn find<'t>(&self, text: &'t str, from: usize) -> Option<Found<'t>> {
        let first = *self.literals.first()?;
        let start = if first.is_empty() {
            if from != 0 || self.indexes.is_empty() {
                return None;
            }
            0
        } else {
            from + text.get(from..)?.find(first)?
        };
        let mut cursor = start + first.len();
        let mut values = Vec::with_capacity(self.indexes.len());
        let last = self.literals.len() - 1;
        for (position, &index) in self.indexes.iter().enumerate() {
            let next = *self.literals.get(position + 1)?;
            if next.is_empty() {
                if position + 1 != last {
                    return None;
                }
                values.push((index, text.get(cursor..)?));
                cursor = text.len();
            } else {
                let found = text.get(cursor..)?.find(next)?;
                values.push((index, text.get(cursor..cursor + found)?));
                cursor += found + next.len();
            }
        }
        Some((start, cursor, values))
    }
}

/// `Some(i)` when `text` starts with `{i}` (one decimal digit), as `Tpl::fill` reads it.
fn placeholder(text: &str) -> Option<usize> {
    match text.as_bytes() {
        [b'{', digit @ b'0'..=b'9', b'}', ..] => Some(usize::from(digit - b'0')),
        _ => None,
    }
}

/// `template` with each `{i}` replaced by the value of index `i`.
fn fill(template: &str, values: &[(usize, &str)]) -> String {
    let pieces = Pieces::of(template);
    let mut out = String::with_capacity(template.len());
    for (position, literal) in pieces.literals.iter().enumerate() {
        out.push_str(literal);
        if let Some(index) = pieces.indexes.get(position)
            && let Some((_, value)) = values.iter().find(|(at, _)| at == index)
        {
            out.push_str(value);
        }
    }
    out
}

/// The first Windows word `text` uses ([`text::WINDOWS_WORDS`], both columns), if any.
#[must_use]
pub fn windows_word(text: &str) -> Option<&'static str> {
    let words = text::WINDOWS_WORDS;
    words
        .ko
        .split('|')
        .chain(words.en.split('|'))
        .find(|word| uses_word(text, word))
}

fn uses_word(text: &str, word: &str) -> bool {
    if !word.is_ascii() {
        return text.contains(word);
    }
    // A lowercase word also matches capitalized (a sentence's first word); a capitalized one
    // (a name) only as written, so "approval windows" is not Windows.
    let mut capital = word.to_owned();
    if let Some(first) = capital.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    [word, capital.as_str()]
        .into_iter()
        .any(|form| uses_form(text, form))
}

/// `form` in `text` as a whole word (an optional plural `s` after it): no letter, digit or `-`
/// on either side, so `RPC`, `pipeline` and the code `E-PIPE-001` are not words of the list.
fn uses_form(text: &str, form: &str) -> bool {
    let bytes = text.as_bytes();
    let joined =
        |byte: Option<&u8>| byte.is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'-');
    let mut from = 0;
    while let Some(found) = text.get(from..).and_then(|rest| rest.find(form)) {
        let start = from + found;
        let mut end = start + form.len();
        if bytes.get(end) == Some(&b's') {
            end += 1;
        }
        let before = start.checked_sub(1).and_then(|at| bytes.get(at));
        if !joined(before) && !joined(bytes.get(end)) {
            return true;
        }
        from = start + 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::{Pieces, VARIANTS, WINDOWS_ONLY, Wording, fill, items, windows_word, worded};
    use crate::errors::ErrorCode;
    use crate::screen::Tone;
    use crate::screen::facts::PlatformFlags;
    use crate::screen::model::{Ctl, Item};
    use crate::secret::SecretKind;
    use crate::secret::form::SecretForm;
    use yw_core::keyimport::ImportChain;
    use yw_core::lang::{Lang, has_hangul, placeholders};

    const ANDROID: PlatformFlags = PlatformFlags {
        secret_copy: false,
        secret_word_paste: false,
        rpc_json_import: false,
        browser_extension: false,
        in_app_browser: true,
        open_folders: false,
        loopback_ai: false,
        key_shortcuts: false,
        wc_phone_pairing: true,
        background_lock: true,
        log_export: true,
        device_key: true,
        other_device: true,
        wording: Wording::Android,
    };

    /// The Android-side ban on "paste" (spec/15 §2.4 14, §9.4): the fields the variants speak of
    /// take no paste there.
    fn pastes(text: &str) -> bool {
        text.contains("붙여넣") || text.to_ascii_lowercase().contains("paste")
    }

    fn all_entries() -> Vec<(String, &'static str, &'static str)> {
        yw_core::lang::catalogues()
            .into_iter()
            .chain(crate::catalogues::catalogues())
            .flat_map(|(path, entries)| {
                entries
                    .iter()
                    .map(move |entry| (format!("{path}::{}", entry.name), entry.ko, entry.en))
            })
            .collect()
    }

    #[test]
    fn every_windows_text_has_android_words_or_a_reason() {
        let entries = all_entries();
        let mut missing = Vec::new();
        for (name, ko, en) in &entries {
            let varied = VARIANTS.iter().any(|variant| variant.name == name);
            let windows_only = WINDOWS_ONLY.iter().any(|(listed, _)| listed == name);
            assert!(!(varied && windows_only), "{name}: listed twice");
            let word = windows_word(ko).or_else(|| windows_word(en));
            if word.is_some() && !varied && !windows_only {
                missing.push(format!("{name}: {word:?}"));
            }
            if windows_only {
                assert!(
                    word.is_some(),
                    "{name}: listed Windows-only, uses no Windows word"
                );
            }
        }
        assert!(missing.is_empty(), "no Android words: {missing:#?}");
        for variant in VARIANTS {
            let (_, ko, en) = entries
                .iter()
                .find(|(name, _, _)| name == variant.name)
                .expect("every variant names a catalogue entry");
            assert_eq!(
                (*ko, *en),
                variant.windows,
                "{}: another text",
                variant.name
            );
            let (wko, wen) = variant.windows;
            let words = windows_word(wko).is_some()
                || windows_word(wen).is_some()
                || pastes(wko)
                || pastes(wen);
            // 2026-12-08 A6-3: a listed Android fact needs no Windows word (and has none).
            let fact = super::ANDROID_FACTS.contains(&variant.name);
            assert!(words != fact, "{}: nothing to swap", variant.name);
        }
        for name in super::ANDROID_FACTS {
            assert!(
                VARIANTS.iter().any(|variant| variant.name == *name),
                "{name}: an Android fact is a variant"
            );
        }
        for (name, reason) in WINDOWS_ONLY {
            assert!(!reason.is_empty());
            assert!(
                entries.iter().any(|(entry, _, _)| entry == name),
                "{name}: no such catalogue entry"
            );
        }
    }

    #[test]
    fn android_words_use_no_windows_word_and_no_paste() {
        for variant in VARIANTS {
            let (ko, en) = variant.android;
            for text in [ko, en] {
                assert_eq!(windows_word(text), None, "{}: {text}", variant.name);
                assert!(!pastes(text), "{}: {text}", variant.name);
            }
            assert!(!has_hangul(en), "{}", variant.name);
            for (windows, android) in [(variant.windows.0, ko), (variant.windows.1, en)] {
                let mut want = placeholders(windows);
                let mut have = placeholders(android);
                want.sort_unstable();
                have.sort_unstable();
                assert_eq!(want, have, "{}: placeholders", variant.name);
            }
        }
        // Every entry of the Android words but the word list itself.
        for entry in super::text::ALL {
            if entry.name != "WINDOWS_WORDS" {
                assert_eq!(windows_word(entry.ko), None, "{}", entry.name);
                assert_eq!(windows_word(entry.en), None, "{}", entry.name);
            }
        }
    }

    #[test]
    fn each_windows_text_becomes_its_android_text() {
        let values = [(0, "A1"), (1, "B2 x"), (2, "C3")];
        for variant in VARIANTS {
            for (windows, android) in [
                (variant.windows.0, variant.android.0),
                (variant.windows.1, variant.android.1),
            ] {
                let shown = fill(windows, &values);
                let want = fill(android, &values);
                assert_eq!(
                    worded(Wording::Android, shown.clone()),
                    want,
                    "{}",
                    variant.name
                );
                assert_eq!(
                    worded(Wording::Windows, shown.clone()),
                    shown,
                    "{}",
                    variant.name
                );
                // Inside a longer text (a band with its code, a notice after a sentence), unless
                // a placeholder is at the template's edge (matched only at the text's edges).
                let pieces = Pieces::of(windows);
                let edges = pieces
                    .literals
                    .first()
                    .is_some_and(|first| first.is_empty())
                    || pieces.literals.last().is_some_and(|last| last.is_empty());
                if !edges {
                    let around = format!("앞. {shown} (E-VLT-007)");
                    assert_eq!(
                        worded(Wording::Android, around),
                        format!("앞. {want} (E-VLT-007)"),
                        "{}",
                        variant.name
                    );
                }
            }
        }
    }

    #[test]
    fn every_error_message_android_shows_uses_no_windows_word() {
        let windows_only = [ErrorCode::App004, ErrorCode::Pipe002];
        for code in ErrorCode::ALL {
            for lang in [Lang::Ko, Lang::En] {
                let shown = worded(Wording::Android, code.text_in(lang));
                assert!(
                    windows_only.contains(&code) || windows_word(&shown).is_none(),
                    "{code:?}: {shown}"
                );
            }
        }
    }

    #[test]
    fn items_swap_texts_but_not_edits_or_qr_payloads() {
        let first = crate::screen::build::core::text::T_FIRST_1;
        let auto = crate::screen::build::core::text::LOCKED_AUTO_LOCK;
        for lang in [Lang::Ko, Lang::En] {
            let windows = first.get(lang);
            let made = || {
                vec![
                    Item::Text(windows.to_owned()),
                    Item::Banner(
                        format!("{} (E-VLT-007)", ErrorCode::Vlt007.text_in(lang)),
                        Tone::Danger,
                    ),
                    Item::Help(auto.fill(lang, ["10"])),
                    Item::Field(windows.to_owned(), windows.to_owned()),
                    Item::Row(vec![
                        Ctl::button(crate::cmd::CorePress::Lock, windows),
                        Ctl::edit(crate::form::EditField::BookLabel, windows, 200, false, 64),
                    ]),
                    Item::Qr(windows.to_owned()),
                ]
            };
            let mut same = made();
            items(Wording::Windows, &mut same);
            assert_eq!(same, made(), "Windows keeps every text");
            let mut android = made();
            items(Wording::Android, &mut android);
            let words = super::text::CORE_FIRST_1.get(lang);
            assert_eq!(android[0], Item::Text(words.to_owned()));
            assert!(
                matches!(&android[1], Item::Banner(band, _)
                    if band.starts_with(super::text::ERR_VLT007.get(lang))),
                "{:?}",
                android[1]
            );
            assert_eq!(
                android[2],
                Item::Help(super::text::CORE_LOCKED_AUTO_LOCK.fill(lang, ["10"]))
            );
            assert_eq!(android[3], Item::Field(words.to_owned(), words.to_owned()));
            let texts: Vec<&str> = match &android[4] {
                Item::Row(row) => row.iter().map(|ctl| ctl.text.as_str()).collect(),
                _ => Vec::new(),
            };
            assert_eq!(
                texts,
                [words, windows],
                "a button's label is swapped, an edit's text is the user's"
            );
            assert_eq!(
                android[5],
                Item::Qr(windows.to_owned()),
                "a payload is data"
            );
        }
    }

    #[test]
    fn secret_windows_use_android_words() {
        let mut kinds = vec![
            SecretKind::SetPassword,
            SecretKind::Unlock,
            SecretKind::ConfirmPassword,
            SecretKind::ChangePassword,
            SecretKind::Mnemonic,
            SecretKind::Passphrase { confirm: true },
            SecretKind::Passphrase { confirm: false },
        ];
        for chain in [
            ImportChain::Evm,
            ImportChain::Sol,
            ImportChain::Btc,
            ImportChain::Zec,
        ] {
            for no_words in [false, true] {
                kinds.push(SecretKind::PrivateKey { chain, no_words });
            }
        }
        for lang in [Lang::Ko, Lang::En] {
            for &kind in &kinds {
                let windows = SecretForm::new(kind, lang, 0, true, PlatformFlags::WINDOWS);
                let mut form = SecretForm::new(kind, lang, 0, true, ANDROID);
                let before = windows.paint_view().intro();
                let intro = form.paint_view().intro();
                assert_eq!(before.len(), intro.len());
                for (old, new) in before.iter().zip(&intro) {
                    assert_eq!(*new, worded(Wording::Android, old.clone()));
                    assert_eq!(windows_word(new), None, "{kind:?}: {new}");
                    if matches!(kind, SecretKind::PrivateKey { .. }) {
                        assert!(!pastes(new), "{kind:?}: {new}");
                    }
                }
                form.set_error(Some(ErrorCode::Vlt007.text_in(lang)));
                let shown = worded(Wording::Android, ErrorCode::Vlt007.text_in(lang));
                assert_eq!(form.paint_view().error(), Some(shown.as_str()));
                assert_eq!(windows_word(&shown), None);
            }
        }
    }

    #[test]
    fn windows_words_match_whole_words() {
        for (text, word) in [
            ("이 PC에서만", Some("PC")),
            ("this PC's IP", Some("PC")),
            ("RPC 주소", None),
            ("RPCs", None),
            ("Windows lock", Some("Windows")),
            ("chrome://extensions", Some("chrome")),
            ("approval windows", None),
            ("E-PIPE-001", None),
            ("데이터 폴더", Some("폴더")),
            ("the log folders", Some("folder")),
            ("파이프", Some("파이프")),
            ("a pipeline", None),
            ("the pipe", Some("pipe")),
            ("이 기기에서만", None),
            // 2026-11-28 (A3-5b review): the Windows keys.
            ("잠금 (Ctrl+L)", Some("Ctrl")),
            ("Refresh (F5)", Some("F5")),
            ("PgUp / PgDn", Some("PgUp")),
            ("메인으로 (Esc)", Some("Esc")),
            ("Win+Shift+S로 캡처", Some("Win")),
            ("F50", None),
            ("Escrow", None),
            ("a winning wallet", None),
        ] {
            assert_eq!(windows_word(text), word, "{text}");
        }
    }
}
