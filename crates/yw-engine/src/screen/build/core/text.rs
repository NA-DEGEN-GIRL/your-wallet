//! Fixed texts of the core screens S01–S15 and the main-window shell (spec/04 §2, spec/14).

yw_core::texts! {
    SECURITY_GROUP = "보안·백업" / "Security & backup";
    NETWORKS_GROUP = "네트워크·체인" / "Networks & chains";
    OTHER_GROUP = "연결·기타" / "Connections & more";
    FINGERPRINT_READY = "계정과 잔액을 보려면 잠금을 해제하세요." / "Unlock to see your accounts and balances.";
    PASSWORD_UNLOCK = "비밀번호로 잠금 해제" / "Unlock with password";
    PHONE_SITES = "이 기기에서는 앱 내 브라우저로 사이트를 여세요. WalletConnect를 지원하는 EVM 사이트는 QR이나 링크로도 연결할 수 있습니다." / "Open sites in the in-app browser. You can also connect to EVM sites that support WalletConnect by QR code or link.";
    OPTIONAL_QN = "선택 사항 · QuickNode 주소 하나로 주요 EVM·Solana·Bitcoin RPC 주소를 설정할 수 있습니다." / "Optional · Use one QuickNode URL to set up RPC URLs for supported EVM networks, Solana and Bitcoin.";
    RECEIVE_ON(1) = "{0}에서 받기" / "Receive on {0}";

    SIGNED_CHECKING = "서명을 마쳤습니다. 전송 결과를 확인하고 있습니다." / "Signed. Checking the submission result.";
    SENT_WAITING = "전송했습니다. 네트워크 확인을 기다리고 있습니다." / "Sent. Waiting for network confirmation.";
    CONFIRMED_TX = "거래가 확정되었습니다." / "Transaction confirmed.";
    EXECUTION_FAILED = "네트워크에서 거래 실행에 실패했습니다." / "Transaction execution failed on the network.";
    CHECK_STATUS = "거래 상태를 확인하세요. 다시 보내기 전에 거래 내역을 확인하세요." / "Check the transaction status and history before sending again.";
    CLEAR_EXIT = "입력 지우고 나가기" / "Clear form and exit";
    BACKUP_REQUIRED = "복구 단어 백업 확인을 마쳐야 보낼 수 있습니다." / "Verify your recovery words backup before sending.";
    CARD_REQUIRED = "설정 → 보안·백업 → YubiKey에서 카드의 PIN 상태를 확인하세요." / "Check the card PIN status in Settings → Security & backup → YubiKey.";
    JOURNAL_REQUIRED = "거래 기록을 사용할 수 없습니다. 지갑 파일과 복구 안내를 확인하세요." / "The transaction journal is unavailable. Check wallet file and recovery notices.";
    JOURNAL_REOPEN = "맨 위의 '선택 다시 보기'에서 거래 저널 복구 방법을 선택하세요." / "Use 'Show choices again' at the top to choose how to recover the transaction journal.";
    JOURNAL_WAIT = "이중 송금을 막기 위해 위에 표시된 시각까지 기다리세요." / "Wait until the time shown above to avoid sending twice.";
    JOURNAL_CHECK = "블록 탐색기에서 이전 거래를 확인한 뒤 위 확인란을 선택하세요." / "Check earlier transactions in the explorer, then tick the box above.";
    ADDRESS_ERROR = "받는 주소의 오류를 먼저 고치세요." / "Correct the recipient address first.";
    AMOUNT_ERROR = "금액의 오류를 먼저 고치세요." / "Correct the amount first.";
    FEE_ERROR = "수수료 설정과 계산 결과를 확인하세요." / "Check the fee settings and estimate.";
    TOKEN_RPC = "토큰을 보내려면 RPC 주소를 설정하고 잔액을 새로고침하세요." / "Set the RPC URL and refresh balances to send tokens.";
    TOKEN_ZERO = "보낼 수 있는 잔액이 없습니다." / "No balance available to send.";
    TOKEN_REFRESH = "잔액을 새로고침한 뒤 보내세요." / "Refresh the balance before sending.";
    BLOCKED_NETWORK = "이 네트워크가 차단되어 검토할 수 없습니다. 네트워크와 RPC 주소를 확인하세요." / "This network is blocked. Check the network and RPC URL before review.";

    // ----- shared helpers (used by the chain screens too) -----
    /// The `← 메인으로` link.
    BACK_MAIN = "← 메인으로" / "← Back to main";
    /// Its tooltip.
    BACK_MAIN_TIP = "메인으로 (Esc)" / "Back to main (Esc)";
    /// The tooltip of a main card's `새로고침` (F5 presses the visible one).
    T_REFRESH_TIP = "새로고침 (F5)" / "Refresh (F5)";
    /// The language card's help line (spec/04 §2.11).
    LANGUAGE_HELP = "앱 화면과 승인 창의 언어입니다. 바꾸면 바로 적용되고, 이미 열린 승인 창은 처음 언어로 남습니다."
        / "The language of the app screens and approval windows. A change applies at once; an approval window that is already open keeps its language.";
    /// S08 `QuickNode 주소`'s help (2026-11-10).
    T_DONE_QUICKNODE = "QuickNode 대시보드의 엔드포인트 주소(https://….quiknode.pro/…/)를 통째로 붙여넣으세요. 쓸 체인(Ethereum·Arbitrum·Base·Solana·Bitcoin 등)은 대시보드에서 그 엔드포인트에 켜 두어야 합니다. 입력은 가려지고, 이 Windows 사용자만 풀 수 있게 암호화해 저장합니다."
        / "Paste the whole endpoint address from the QuickNode dashboard (https://….quiknode.pro/…/). The chains you use (Ethereum, Arbitrum, Base, Solana, Bitcoin …) must be enabled for that endpoint in the dashboard. The input is hidden and stored encrypted so that only this Windows user can decrypt it.";
    /// The `RPC 공급자` card's `QuickNode` note (2026-11-10).
    T_QUICKNODE_CHAINS = "QuickNode는 대시보드에서 쓸 체인(Ethereum·Arbitrum·Base·Solana·Bitcoin 등)을 엔드포인트에 하나씩 켜야 그 네트워크가 작동합니다."
        / "With QuickNode, a network works only after its chain (Ethereum, Arbitrum, Base, Solana, Bitcoin …) is enabled for the endpoint in the dashboard.";
    /// T-FIRST-1, sentence 1.
    T_FIRST_1 = "Your Wallet은 이 PC에서만 쓰는 개인용 암호화폐 지갑입니다."
        / "Your Wallet is a personal crypto wallet used only on this PC.";
    /// T-FIRST-1, sentence 2.
    T_FIRST_2 = "돈을 보내거나 사이트에 서명할 때는 언제나 이 앱의 확인 창에서 내용을 보고 직접 승인합니다."
        / "Whenever you send money or sign for a site, you check the details in this app's approval window and approve them yourself.";
    /// T-FIRST-1, sentence 3.
    T_FIRST_3 = "지갑을 만들 때 받는 복구 단어 24개가 유일한 백업입니다. 종이에 적어 안전한 곳에 보관하세요."
        / "The 24 recovery words you get when creating the wallet are its only backup. Write them on paper and keep it in a safe place.";
    /// The selected-account card of a network without an RPC address: {0} the network.
    NO_ENDPOINT(1) = "이 네트워크({0})의 RPC 주소가 아직 없어 잔액을 읽을 수 없습니다."
        / "This network ({0}) has no RPC address yet, so the balance cannot be read.";
    /// The selected-account card while its balance read failed and there is no earlier value.
    T_BALANCE_FAILED = "잔액을 읽지 못했습니다." / "The balance could not be read.";
    /// Under the big balance while the first read of the network is on its way.
    T_BALANCE_LOADING = "잔액을 불러오는 중…" / "Loading the balance…";
    /// `HH:MM 갱신`.
    UPDATED_AT(1) = "{0} 갱신" / "updated {0}";
    /// `블록 N 기준 · …`.
    AT_BLOCK_WHEN(2) = "블록 {0} 기준 · {1}" / "at block {0} · {1}";
    /// `블록 N 기준`.
    AT_BLOCK(1) = "블록 {0} 기준" / "at block {0}";
    /// A balance kept from before a failed read, without a time.
    UPDATE_FAILED = "갱신 실패" / "update failed";
    /// A balance kept from before a failed read: {0} `HH:MM`.
    UPDATE_FAILED_SINCE(1) = "{0} 이후 갱신 실패" / "update failed since {0}";
    /// The network card's band of a failed balance read: {0} short name, {1} code.
    BALANCE_FAILURE(2) = "RPC {0} ({1}) — 잔액을 갱신하지 못했습니다. 'RPC 테스트'로 원인을 확인하세요."
        / "RPC {0} ({1}) — the balance could not be updated. Use 'Test RPC' to find the cause.";
    /// The empty Zcash activity card: received deposits are not in the sent list.
    T_ACTIVITY_RECEIVED = "받은 입금은 이 목록(보낸 거래)에 나오지 않습니다. 아래 '받은 내역 조회 켜기 (모든 체인)'를 켜면 최근 받은 내역을 따로 보여 줍니다(기본 꺼짐)."
        / "Received deposits do not appear in this list (sent transactions). Turn on 'Enable received history (all chains)' below to see recent deposits separately (off by default).";
    /// T-ALT-PASS (every screen while `Wallet::passphrase_unverified`, spec/04 §2.1).
    T_ALT_PASS = "입력한 BIP39 추가 암호(passphrase)가 확인값과 일치하지 않습니다. 오타라면 이 지갑은 원래 지갑이 아닌 다른(빈) 지갑이고, 여기로 받은 자산은 지금 입력한 추가 암호와 대소문자·공백까지 정확히 같은 값을 다시 넣어야만 꺼낼 수 있습니다. 그래서 받기와 사이트 연결·서명을 막았습니다. 추가한 계정·계정 이름·주소록·연결 기록도 저장되지 않습니다. 잘못 입력했다면 잠그고 다시 여세요."
        / "This wallet was opened with a passphrase that does not match the passphrase check. If it was a typo, this is a different (empty) wallet, not your original one, and assets received here can only be taken out by entering exactly this passphrase again, including case and spaces. So receiving, site connections and signing are blocked. Added accounts, account names, address book entries and connection records are not saved either. If you mistyped, lock and open the wallet again.";
    /// T-MAINNET: the main-screen badge of a network with real assets.
    T_MAINNET = "메인넷 — 실제 자산" / "Mainnet — real assets";
    /// The `내 계정` help of a wallet with recovery words that has an imported key.
    T_ACCOUNTS_BACKUP = "'가져온 개인키' 계정은 복구 단어로 복구되지 않습니다 — 그 개인키를 따로 백업하세요."
        / "'Imported private key' accounts are not restored from the recovery words — back up those private keys separately.";
    /// That help of a key-only wallet (no recovery words).
    T_ACCOUNTS_KEY_ONLY = "이 지갑은 개인키로 시작해 복구 단어가 없습니다. 모든 계정은 '가져온 키'이며 각각의 원래 개인키가 유일한 백업입니다."
        / "This wallet started from a private key and has no recovery words. Every account is an 'imported key', and each original private key is its only backup.";
    /// The `내 계정` help of a wallet without recovery words that has `YubiKey` cards.
    T_ACCOUNTS_YUBIKEY = "이 지갑은 복구 단어를 저장하지 않습니다. [YubiKey] 계정의 키는 카드 안에만 있고, 백업은 등록할 때 적은 복구 단어입니다(복구 단어 없이 연결한 키는 그 카드와 같은 키를 가진 백업 카드)."
        / "This wallet stores no recovery words. The keys of [YubiKey] accounts exist only on the card, and their backup is the recovery words written down at enrolment (for a key connected without recovery words, a backup card holding the same key).";
    /// Its last sentence when the wallet also has imported keys.
    T_ACCOUNTS_IMPORTED = "[가져온 키]는 원래 개인키가 백업입니다."
        / "For [imported key] accounts, the original private key is the backup.";
    /// Added to T-ACCOUNTS-BACKUP when a wallet with recovery words has `YubiKey` accounts.
    T_ACCOUNTS_YUBIKEY_WORDS = "[YubiKey] 계정은 YubiKey를 등록할 때 쓴 복구 단어로 복구됩니다(이 지갑의 복구 단어와 다를 수 있음)."
        / "[YubiKey] accounts are restored from the recovery words used when the YubiKey was enrolled (they may differ from this wallet's recovery words).";
    /// The imported-key removal confirmation.
    T_REMOVE_KEY = "선택한 가져온 개인키 계정을 이 지갑에서 지웁니다. 가져온 개인키는 복구 단어로 복구되지 않으므로, 지우고 나면 원래 개인키 없이는 이 계정의 자산에 다시 접근할 수 없습니다. 지우기 전에 설정 → 보안 → '개인키 보기'로 개인키를 내보내 안전하게 보관했는지 확인하세요. 계속하려면 비밀번호를 입력하세요."
        / "Removes the selected imported private-key account from this wallet. Imported private keys are not restored from the recovery words, so once removed, the assets of this account cannot be reached again without the original private key. Before removing, make sure you exported the private key with Settings → Security → 'Show private key' and stored it safely. Enter your password to continue.";
    /// The EVM `폐기` confirmation.
    T_DISCARD = "폐기는 이 앱에서 추적만 멈추고 '폐기됨'으로 표시합니다. 네트워크에서 거래를 취소하지는 않습니다. 이미 전파된 거래라면 나중에 처리될 수 있고, 그 사이 같은 송금을 다시 보내면 두 거래가 모두 처리되어 두 번 지불될 수 있습니다. 확실히 막으려면 폐기 대신 '취소'(같은 nonce의 취소 거래)를 쓰고, 다시 보내기 전에 탐색기에서 이 거래가 사라졌는지 확인하세요."
        / "Discarding only stops tracking in this app and marks the transaction 'discarded'. It does not cancel the transaction on the network. A transaction already broadcast may still be processed later, and if you send the same transfer again in the meantime, both may be processed and you pay twice. To be sure, use 'Cancel' (a cancel transaction with the same nonce) instead of discarding, and check in the explorer that this transaction is gone before sending again.";
    /// T-TOKEN-DELETE: `삭제` of a user-added EVM token.
    T_TOKEN_DELETE = "이 토큰을 이 네트워크의 토큰 목록에서 지웁니다. 토큰이나 잔액은 그대로이며 블록체인에는 아무것도 보내지 않습니다. 같은 컨트랙트 주소로 언제든 다시 추가할 수 있습니다. 지운 뒤 이 토큰의 활동 기록은 원시 단위로 보입니다."
        / "Removes this token from this network's token list. The token and its balance stay as they are, and nothing is sent to the blockchain. You can add it again at any time with the same contract address. After removal, this token's activity is shown in raw units.";
    /// The `vault.ywv` facts line: {0} generation, {1} last write time.
    VAULT_FILE(2) = "지갑 파일(vault.ywv): 저장 횟수(세대) {0} · 마지막 저장 {1}. 기억하는 것보다 작거나 이전 시각이면 파일이 예전 사본으로 바뀌었을 수 있습니다."
        / "Wallet file (vault.ywv): save count (generation) {0} · last saved {1}. If it is lower or earlier than you remember, the file may have been replaced by an older copy.";
    // ----- header, settings-file banner -----
    /// The settings-file banner: {0} the tamper text.
    SETTINGS_TAMPERED_BANNER(1) = "{0}. 지금은 앱에 저장된 값을 씁니다. 직접 바꾼 것이 아니라면 '앱에 저장된 값으로 되돌리기'를 누르세요."
        / "{0}. The values saved in the app are used for now. If you did not change it yourself, press 'Restore the app's saved values'.";
    /// Settings-file banner primary button.
    SETTINGS_RESTORE = "앱에 저장된 값으로 되돌리기" / "Restore the app's saved values";
    /// Settings-file banner second button.
    SETTINGS_ACCEPT_FILE = "파일 값 사용…" / "Use the file's values…";
    /// Closes the banners.
    DISMISS_BANNERS = "알림 닫기" / "Dismiss notices";
    /// An empty cap value.
    DEFAULT_VALUE = "기본값" / "default";
    /// Settings-file difference: {0} now, {1} file.
    DIFF_AUTO_LOCK(2) = "자동 잠금: 지금 {0}분 → 파일 {1}분 (autoLockMinutes)"
        / "Auto-lock: now {0} min → file {1} min (autoLockMinutes)";
    /// Settings-file difference of the fee caps: {0} network, then now/file pairs.
    DIFF_FEE_CAPS(7) = "EVM 수수료 상한 — {0}: maxFee {1} → {2} gwei · 우선 수수료 {3} → {4} gwei · 총 {5} → {6} (feeCaps)"
        / "EVM fee caps — {0}: maxFee {1} → {2} gwei · priority fee {3} → {4} gwei · total {5} → {6} (feeCaps)";
    /// Settings-file difference of the Bitcoin indexer: {0} now, {1} file.
    DIFF_INDEXER(2) = "Bitcoin 주소 조회 서버: 지금 {0} → 파일 {1} (bitcoin.indexer/esploraBaseUrl) — 파일 값을 쓰면 주소 조회가 그 서버로 갑니다"
        / "Bitcoin address lookup server: now {0} → file {1} (bitcoin.indexer/esploraBaseUrl) — with the file's value, address lookups go to that server";
    /// Settings-file difference: a new user chain, {0} name, {1} chain id.
    DIFF_NEW_CHAIN(2) = "새 사용자 체인: {0} (chainId {1}) — 앱이 제네시스를 고정한 적 없음 (evmChains)"
        / "New user chain: {0} (chainId {1}) — the app never pinned its genesis (evmChains)";
    // ----- backup card (settings → security) -----
    /// The recovery card of a wallet with one phrase.
    BACKUP_CARD_HELP = "복구 단어로 만든 계정은 그 단어로 복구합니다. 보기 전에 비밀번호를 다시 묻고 화면 캡처에서 제외된 창에 보여줍니다." / "Recovery words restore accounts created from them. Viewing them requires your password and opens a capture-protected window.";
    /// The backup status subtitle.
    BACKUP_STATUS_TITLE = "백업 현황 — 이 지갑을 다시 열려면" / "Backup status — to open this wallet again";
    /// Under the backup status.
    BACKUP_STATUS_HELP = "이 PC의 비밀번호는 백업이 아닙니다. 보기 전에 비밀번호를 다시 묻고, 화면 캡처에서 제외된 창에 보여줍니다."
        / "The password on this PC is not a backup. Your password is asked again before anything is shown, in a window excluded from screen capture.";
    /// Reveal button with several phrases.
    REVEAL_FIRST_MNEMONIC = "첫 복구 단어 보기" / "Show first recovery words";
    /// Reveal button.
    REVEAL_MNEMONIC = "복구 단어 보기" / "Show recovery words";
    /// Reveal key button.
    REVEAL_KEY = "선택한 EVM 계정의 개인키 보기" / "Show private key for selected EVM account";
    /// Link to the recovery-phrase tab.
    MANAGE_MNEMONICS = "복구 단어 관리 ▸" / "Manage recovery words ▸";
    /// Backup status line of a phrase: {0} label, {1} word count, {2} passphrase note, {3} first note, {4} quiz state.
    BACKUP_STATUS_PHRASE(5) = "· {0} · {1}단어{2}{3} · {4}" / "· {0} · {1} words{2}{3} · {4}";
    /// The first phrase's note.
    BACKUP_STATUS_FIRST = " (첫 복구 단어)" / " (first recovery words)";
    /// Quiz passed.
    BACKUP_CONFIRMED = "백업 확인됨 ✓" / "backup checked ✓";
    /// Quiz not passed.
    BACKUP_NOT_CONFIRMED = "백업 확인 전 ⚠ — 설정 → 복구 단어에서 '백업 확인'"
        / "backup not checked ⚠ — Settings → Recovery → 'Check backup'";
    /// Imported keys line: {0} count.
    BACKUP_STATUS_IMPORTED(1) = "· 가져온 개인키 {0}개 — 복구 단어로 되찾을 수 없고, 각각 원래 개인키가 백업입니다"
        / "· {0} imported private keys — not recoverable from recovery words; each original private key is its backup";
    /// Card key without words on several cards: {0} key title, {1} cards.
    BACKUP_STATUS_CARD_ON(2) = "· {0} — 복구 단어 없음, {1}에 있음" / "· {0} — no recovery words, on {1}";
    /// Card key without words on one card: {0} key title, {1} card.
    BACKUP_STATUS_CARD_ONLY(2) = "· {0} — 복구 단어 없음, {1}에만 있음 ⚠" / "· {0} — no recovery words, only on {1} ⚠";
    /// Card key from words: {0} key title, {1} cards.
    BACKUP_STATUS_CARD_WORDS(2) = "· {0} — YubiKey {1} · 복구 단어로 다시 만들 수 있음"
        / "· {0} — YubiKey {1} · can be recreated from recovery words";
    // ----- settings tabs: where else -----
    /// Security tab.
    ELSEWHERE_SECURITY = "복구 단어별 보기·백업 확인은 '복구 단어' 탭에 있습니다."
        / "Viewing each set of recovery words and checking backups is on the 'Recovery words' tab.";
    /// Chains tab.
    ELSEWHERE_CHAINS = "토큰 추가는 메인 화면의 '토큰' 카드에 있습니다." / "Adding tokens is on the main screen's 'Tokens' card.";
    /// Bitcoin tab.
    ELSEWHERE_BITCOIN = "Bitcoin 계정과 주소 방식은 메인 화면의 Bitcoin 탭에 있습니다."
        / "Bitcoin accounts and address types are on the main screen's Bitcoin tab.";
    /// YubiKey tab.
    ELSEWHERE_YUBIKEY = "서명할 때는 승인 뒤 PIN 창이 저절로 열립니다." / "When signing, the PIN window opens by itself after approval.";
    /// Other tab.
    ELSEWHERE_OTHER = "Zcash는 메인 화면의 Zcash 탭에서 켭니다." / "Zcash is turned on in the main screen's Zcash tab.";
    // ----- main toolbar -----
    /// Toolbar.
    ADDRESS_BOOK = "주소록" / "Address book";
    /// Toolbar.
    SITES_WC = "사이트·WalletConnect" / "Sites · WalletConnect";
    /// Toolbar.
    SETTINGS = "설정" / "Settings";
    /// Toolbar tooltip.
    SETTINGS_TIP = "설정 (Ctrl+,)" / "Settings (Ctrl+,)";
    /// Toolbar.
    LOCK = "잠금" / "Lock";
    /// Toolbar tooltip.
    LOCK_TIP = "잠금 (Ctrl+L)" / "Lock (Ctrl+L)";
    /// Before the wallet loaded.
    STARTING = "지갑을 불러오는 중…" / "Loading the wallet…";
    /// The processing card.
    PLEASE_WAIT = "잠시만 기다려 주세요" / "Please wait";
    // ----- S01 first run -----
    /// Leftover files of an earlier wallet.
    LEFTOVER = "이전 지갑의 파일이 데이터 폴더에 남아 있습니다. 앱을 종료하고 파일을 다른 곳으로 옮긴 뒤 다시 실행하세요."
        / "Files of an earlier wallet are left in the data folder. Quit the app, move the files elsewhere and start it again.";
    /// Opens the data folder.
    OPEN_FOLDER = "폴더 열기" / "Open folder";
    /// Moves the leftover files.
    LEFTOVER_MOVE = "남은 파일을 reset- 폴더로 옮기기…" / "Move the leftover files to a reset- folder…";
    /// S01 new-wallet card.
    FIRST_NEW_TITLE = "새로 시작합니다" / "Start fresh";
    /// S01 new-wallet card text.
    FIRST_NEW_TEXT = "새 지갑을 만들고 복구 단어 24개를 종이에 적습니다. 5분쯤 걸립니다."
        / "Create a new wallet and write its 24 recovery words on paper. It takes about 5 minutes.";
    /// S01/S02 create.
    CREATE_WALLET = "새 지갑 만들기" / "Create a new wallet";
    /// S01 `YubiKey` wallet.
    FIRST_YK_WALLET = "YubiKey에 보관하는 새 지갑" / "New wallet kept on a YubiKey";
    /// S01 `YubiKey` wallet help: {0} the wallet description.
    FIRST_YK_WALLET_HELP(1) = "YubiKey에 보관하는 새 지갑: {0} YubiKey 5(펌웨어 5.2.3 이상, Solana 계정은 5.7.4 이상)가 필요합니다."
        / "New wallet kept on a YubiKey: {0} Requires a YubiKey 5 (firmware 5.2.3 or later; 5.7.4 or later for Solana accounts).";
    /// S01 existing-wallet card.
    FIRST_EXISTING_TITLE = "이미 쓰던 지갑이 있습니다" / "I already have a wallet";
    /// S01 import.
    FIRST_IMPORT = "복구 단어로 가져오기" / "Import with recovery words";
    /// S01 key start.
    FIRST_KEY = "개인키로 시작하기" / "Start with a private key";
    /// S01 `YubiKey` connect.
    FIRST_YK_CONNECT = "YubiKey 연결하기 (복구 단어 없이)" / "Connect a YubiKey (no recovery words)";
    /// S01 import help.
    FIRST_IMPORT_HELP = "· 복구 단어로 가져오기: 다른 지갑에서 쓰던 영어 복구 단어 12·15·18·21·24개로 그 지갑을 그대로 가져옵니다."
        / "· Import with recovery words: brings in a wallet you used elsewhere, as it is, from its 12, 15, 18, 21 or 24 English recovery words.";
    /// S01 key help: {0} the key-start description.
    FIRST_KEY_HELP(1) = "· 개인키로 시작하기: {0}" / "· Start with a private key: {0}";
    /// S01 `YubiKey` connect help.
    FIRST_YK_CONNECT_HELP = "· YubiKey 연결하기: 이미 키가 들어 있는 YubiKey(새 PC, 다시 설치)를 복구 단어 없이 연결합니다. 카드의 공개키만 읽고 아무것도 쓰지 않습니다."
        / "· Connect a YubiKey: connects a YubiKey that already holds keys (new PC, reinstall) without recovery words. Only the card's public keys are read; nothing is written.";
    // ----- S02 create intro -----
    /// S02 card.
    BEFORE_START = "시작하기 전에" / "Before you start";
    /// S02 line.
    CREATE_INTRO_1 = "· 종이와 펜을 준비하세요. 다음 화면들에서 복구 단어 24개와 첫 주소를 적습니다."
        / "· Have paper and a pen ready. On the next screens you write down 24 recovery words and the first address.";
    /// S02 line.
    CREATE_INTRO_2 = "· 복구 단어는 종이(또는 금속)에만 적고 사진·클라우드·메신저에 남기지 마세요."
        / "· Write the recovery words only on paper (or metal); never keep them in photos, the cloud or messengers.";
    /// S02 line.
    CREATE_INTRO_3 = "· 화면 공유·녹화를 끄고 주변에 사람이나 카메라가 없는지 확인하세요."
        / "· Turn off screen sharing and recording, and make sure no people or cameras are around.";
    /// S02 help.
    CREATE_INTRO_HELP = "복구 단어를 아는 사람은 누구든 지갑의 자산을 옮길 수 있습니다. 이 앱도 복구 단어를 대신 보관하거나 되찾아 주지 못합니다."
        / "Anyone who knows the recovery words can move the wallet's assets. This app cannot keep the recovery words for you or recover them.";
    /// Start button.
    START = "시작하기" / "Start";
    /// Cancel button.
    CANCEL = "취소" / "Cancel";
    // ----- backup pending -----
    /// Title.
    BACKUP_PENDING_TITLE = "백업 확인이 필요합니다" / "Backup check needed";
    /// Banner.
    BACKUP_PENDING_BANNER = "백업 확인이 끝나지 않았습니다. 확인 전에는 보내기·서명·dApp 승인을 쓸 수 없습니다."
        / "The backup check is not finished. Until it is, sending, signing and dApp approvals are not available.";
    /// Text.
    BACKUP_PENDING_TEXT = "복구 단어를 다시 보고, 그중 단어 4개를 입력해 종이에 바르게 적었는지 확인합니다."
        / "View the recovery words again and enter 4 of them to check that they are written correctly on paper.";
    /// S04 button.
    BACKUP_CHECK = "복구 단어 보고 백업 확인" / "View recovery words and check backup";
    /// Receive button.
    RECEIVE = "받기" / "Receive";
    /// Reset help.
    BACKUP_PENDING_RESET = "복구 단어를 적지 못했거나 잃어버렸다면, 이 지갑에 자산을 받기 전에 초기화하고 새로 만드세요."
        / "If you could not write down the recovery words or lost them, reset and create a new wallet before receiving any assets into this one.";
    // ----- S05/S06 import -----
    /// S05 title.
    IMPORT_WALLET = "기존 지갑 가져오기" / "Import an existing wallet";
    /// S05 card.
    IMPORT_NEED_TITLE = "준비할 것" / "What you need";
    /// S05 line.
    IMPORT_NEED_WORDS = "· 다른 지갑에서 쓰던 영어 복구 단어(BIP39) 12·15·18·21·24개"
        / "· The 12, 15, 18, 21 or 24 English recovery words (BIP39) you used in another wallet";
    /// S05 line.
    IMPORT_NEED_PASSPHRASE = "· BIP39 추가 암호(passphrase)는 이전 지갑에서 사용한 경우에만 필요합니다. 지갑 비밀번호와 다릅니다." / "· You need the BIP39 passphrase only if your previous wallet used one. It differs from your wallet password.";
    /// S05 help.
    IMPORT_KEY_HINT = "복구 단어 없이 개인키(EVM·Solana·Bitcoin)만 있다면 첫 화면의 '개인키로 시작하기'를 쓰세요. 이미 지갑이 있다면 메인 화면에서 체인 탭을 고르고 '키·복구 단어'에서 개인키를 가져오세요."
        / "If you only have a private key (EVM, Solana, Bitcoin) and no recovery words, use 'Start with a private key' on the first screen. If you already have a wallet, choose the chain tab on the main screen and import the key under 'Keys and recovery words'.";
    /// S06 text.
    IMPORT_ADDRESS_TEXT = "가져온 지갑의 첫 주소입니다. 이전 지갑에서 쓰던 주소와 전체가 같은지 확인하세요."
        / "This is the first address of the imported wallet. Check that it is exactly the address you used in your earlier wallet.";
    /// S06 button.
    IMPORT_CORRECT = "맞습니다" / "It matches";
    /// S06 button.
    IMPORT_WRONG = "다릅니다" / "It differs";
    /// S06 help.
    IMPORT_ADDRESS_HELP = "다르면 복구 단어의 순서·철자나 BIP39 추가 암호(passphrase)를 확인하세요. '다릅니다'를 누르면 복구 단어를 다시 입력합니다."
        / "If it differs, check the order and spelling of the recovery words or the passphrase. 'It differs' lets you enter the recovery words again.";
    // ----- S07 locked -----
    /// S07 title.
    LOCKED_TITLE = "지갑이 잠겨 있습니다" / "The wallet is locked";
    /// S07 text.
    LOCKED_TEXT = "계정과 잔액을 보려면 비밀번호로 잠금을 해제하세요." / "Unlock with your password to see accounts and balances.";
    /// S07 button.
    UNLOCK = "잠금 해제" / "Unlock";
    /// S07 fingerprint button (2026-12-04 A5-4, spec/15 §6.3; Android only).
    BIO_UNLOCK = "지문으로 잠금 해제" / "Unlock with fingerprint";
    /// S07 while the fingerprint prompt is up.
    BIO_PROMPTING = "지문 확인을 기다립니다…" / "Waiting for the fingerprint…";
    /// S07 auto-lock note: {0} minutes.
    LOCKED_AUTO_LOCK(1) = "{0}분 동안 쓰지 않거나, Windows를 잠그거나 절전에 들어가면 지갑이 자동으로 잠깁니다."
        / "The wallet locks itself after {0} minutes without use, or when Windows locks or goes to sleep.";
    /// S07 damaged file help.
    LOCKED_DAMAGED = "비밀번호가 맞는데도 계속 열리지 않으면 지갑 파일이 손상되었을 수 있습니다. 같은 비밀번호로 이전 사본(.prev) 복구를 시도할 수 있습니다. 지갑 파일이 정상이면 복구하지 않고 그대로 엽니다."
        / "If the wallet keeps failing to open although the password is right, the wallet file may be damaged. You can try restoring the previous copy (.prev) with the same password. If the wallet file is fine, it simply opens without restoring.";
    /// S07 link.
    RECOVER_PREV = "이전 사본(.prev)으로 복구" / "Restore the previous copy (.prev)";
    /// S07 label.
    FORGOT_PASSWORD = "비밀번호를 잊었나요?" / "Forgot your password?";
    /// S07 link.
    RESET_WALLET = "지갑 초기화…" / "Reset wallet…";
    // ----- T-PASS-MISMATCH -----
    /// Title.
    MISMATCH_TITLE = "BIP39 추가 암호 확인" / "Check the passphrase";
    /// Banner.
    MISMATCH_BANNER = "BIP39 추가 암호(passphrase)가 다를 수 있습니다. 다른 추가 암호는 다른(빈) 지갑을 엽니다."
        / "The passphrase may be different. A different passphrase opens a different (empty) wallet.";
    /// Checkbox.
    MISMATCH_CHECK = "다른 추가 암호는 다른(빈) 지갑을 엽니다" / "A different passphrase opens a different (empty) wallet";
    /// Button.
    MISMATCH_RETRY = "다시 입력" / "Enter again";
    /// Button.
    MISMATCH_CONTINUE = "이 추가 암호로 계속" / "Continue with this passphrase";
    // ----- S08 done -----
    /// S08 title.
    DONE_TITLE = "준비되었습니다" / "All set";
    /// S08 `YubiKey` wallet created: {0} the card (`#serial`, or `name (#serial)` once named).
    DONE_YK_CREATED(1) = "YubiKey 지갑을 만들었습니다 (YubiKey {0})." / "The YubiKey wallet was created (YubiKey {0}).";
    /// Its backup note.
    DONE_YK_CREATED_BACKUP = "이 지갑의 백업은 방금 적은 복구 단어 24개입니다. 이 PC에는 저장하지 않았으니 종이를 안전하게 보관하세요."
        / "This wallet's backup is the 24 recovery words you just wrote down. They are not stored on this PC, so keep the paper safe.";
    /// S08 `YubiKey` connected: {0} the card.
    DONE_YK_CONNECTED(1) = "YubiKey를 연결했습니다 (YubiKey {0})." / "The YubiKey was connected (YubiKey {0}).";
    /// Its backup note.
    DONE_YK_CONNECTED_BACKUP = "복구 단어 없이 카드의 공개키로 연결했습니다. 이 PC에는 개인키도 복구 단어도 없어 카드가 그 키의 유일한 사본일 수 있습니다 — 카드를 잃었을 때를 대비해 원래 백업(복구 단어 등)이 있는지 확인하세요."
        / "Connected with the card's public keys, without recovery words. This PC has neither private keys nor recovery words, so the card may be the only copy of those keys — make sure the original backup (recovery words etc.) exists in case the card is lost.";
    /// S08 after an import.
    DONE_IMPORTED = "지갑을 가져왔습니다. 이제 지갑을 쓸 수 있습니다." / "The wallet was imported. You can use it now.";
    /// Its backup note.
    DONE_IMPORTED_BACKUP = "이 지갑의 백업은 방금 입력한 복구 단어와 사용한 BIP39 추가 암호(passphrase)입니다. 그 종이 백업을 계속 안전하게 보관하세요."
        / "This wallet's backup is the recovery words (and passphrase) you just entered. Keep that paper backup safe.";
    /// S08 after the backup check.
    DONE_BACKUP_OK = "백업을 확인했습니다. 이제 지갑을 쓸 수 있습니다." / "The backup was checked. You can use the wallet now.";
    /// S08 card.
    DONE_SETUP = "처음 설정" / "First setup";
    /// S08 button.
    DONE_OPEN_WALLET = "지금 지갑 열기 (설정은 나중에)" / "Open wallet now (set up later)";
    /// S08 ①.
    DONE_RPC_TITLE = "① 블록체인 연결(RPC)" / "① Blockchain connection (RPC)";
    /// S08 ① summary: {0} addresses, {1} working, {2} failed.
    DONE_RPC_SUMMARY(3) = "RPC 주소 {0}개 · 이번 실행 테스트: 작동 {1} · 실패 {2}"
        / "{0} RPC addresses · tests this run: {1} working · {2} failed";
    /// Opens the network settings.
    OPEN_RPC_SETTINGS = "RPC 설정 열기" / "Open RPC settings";
    /// S08 ① text.
    DONE_RPC_NEED = "잔액을 보고 돈을 보내려면 블록체인 노드에 연결할 RPC 주소가 필요합니다."
        / "To see balances and send money, you need an RPC address that connects to a blockchain node.";
    /// S08 ① field.
    QUICKNODE_ADDRESS = "QuickNode 주소" / "QuickNode address";
    /// S08 ① button.
    DONE_CONNECT = "연결하기" / "Connect";
    /// S08 ① link.
    DONE_OTHER_PROVIDERS = "알케미·직접 입력은 설정에서 ▸" / "Alchemy or manual entry in settings ▸";
    /// S08 ① help for other providers.
    DONE_PROVIDER_HELP = "선택한 RPC 공급자의 자격 정보나 주소는 설정 → 네트워크(RPC)에서 넣습니다."
        / "Enter the selected RPC provider's credentials or addresses in Settings → Network (RPC).";
    /// S08 ① button.
    DONE_SET_RPC = "RPC 설정하기" / "Set up RPC";
    /// S08 ① link.
    DONE_RPC_JSON = "rpc.json이 있습니다 — 설정에서 가져오기 ▸" / "rpc.json found — import it in settings ▸";
    /// S08 results: {0} network.
    OPEN_ROW(1) = "{0} 행 열기 ▸" / "Open the {0} row ▸";
    /// S08 results: {0} network.
    TESTING_NAME(1) = "… {0} 테스트 중" / "… testing {0}";
    /// S08 results count: {0} total, {1} working.
    WORKS_OF(2) = "{0}개 중 {1}개 작동" / "{1} of {0} working";
    /// S08 results count while testing: {0} total, {1} working, {2} testing.
    WORKS_OF_TESTING(3) = "{0}개 중 {1}개 작동 · {2}개 테스트 중" / "{1} of {0} working · {2} being tested";
    /// S08 results help.
    DONE_FAILED_HELP = "QuickNode 대시보드에서 그 체인을 켰는지 확인한 뒤 설정 → 네트워크(RPC)의 “모두 테스트”로 다시 확인하세요. 나머지는 지금 쓸 수 있습니다."
        / "Check that the chain is enabled in the QuickNode dashboard, then test again with “Test all” in Settings → Network (RPC). The others can be used now.";
    /// S08 ②.
    DONE_DAPP_TITLE = "② 사이트 연결 (선택)" / "② Connect to sites (optional)";
    /// S08 ②: {0} extension status.
    CHROME_EXTENSION_STATUS(1) = "Chrome 확장: {0}" / "Chrome extension: {0}";
    /// S08 ② button.
    HOW_TO_INSTALL = "설치 방법" / "How to install";
    /// `WalletConnect` without a project id.
    NO_PROJECT_ID = "Project ID 없음" / "no Project ID";
    /// `WalletConnect` configured.
    CONFIGURED = "설정됨" / "configured";
    /// S08 ③.
    DONE_DEPOSIT_TITLE = "③ 첫 입금 시험" / "③ First deposit test";
    /// S08 ③ text.
    DONE_DEPOSIT_TEXT = "실제 자산은 소액으로 받기 → 보내기를 한 번 해 보세요." / "With real assets, try receive → send once with a small amount.";
    /// S08 ③ on Sepolia.
    DONE_DEPOSIT_SEPOLIA = "현재 Sepolia 테스트넷입니다. 실제 자산을 받으려면 먼저 메인 화면에서 사용할 네트워크를 선택하세요." / "You are on the Sepolia testnet. Before receiving real assets, choose a network on the main screen.";
    /// S08 ③ other network: {0} network.
    DONE_DEPOSIT_NETWORK(1) = " 지금 EVM 네트워크: {0}." / " Current EVM network: {0}.";
    /// S08 balance card on Sepolia.
    DONE_BALANCE_SEPOLIA = "· EVM 탭은 Sepolia 테스트넷으로 시작합니다 — 쓰던 네트워크를 고르세요"
        / "· The EVM tab starts on the Sepolia testnet — choose the network you used";
    /// S08 balance card button.
    DONE_SHOW_MAINNET = "Ethereum 메인넷으로 보기" / "Show Ethereum mainnet";
    /// S08 balance card: {0} network.
    DONE_BALANCE_NETWORK(1) = "· EVM 탭은 지금 {0}입니다 — 다른 네트워크는 메인 화면의 네트워크 칩에서 고르세요"
        / "· The EVM tab is on {0} — choose other networks with the network chip on the main screen";
    /// S08 balance card: accounts (2026-11-15: “내 계정 → …” before the card was `내 EVM 계정`).
    DONE_BALANCE_ACCOUNTS = "· 계정은 자동으로 찾지 않습니다. 이전 지갑에서 계정을 여러 개 썼다면 “계정 관리 → 계정 추가”를 차례로 누르세요. Solana의 다른 경로는 Solana 탭 “다른 경로 스캔”."
        / "· Accounts are not searched automatically. If you used several accounts in your earlier wallet, press “Manage accounts → Add account” for each. For other Solana paths, use “Scan other paths” on the Solana tab.";
    /// S08 balance card: both chains off.
    DONE_OFF_BOTH = "· Bitcoin·Zcash는 꺼져 있습니다 — 설정 → Bitcoin, Zcash 탭에서 켜면 보입니다(Bitcoin은 네이티브 세그윗 계정 0부터)."
        / "· Bitcoin and Zcash are off — turn them on in Settings → Bitcoin and on the Zcash tab to see them (Bitcoin from native SegWit account 0).";
    /// S08 balance card: Bitcoin off.
    DONE_OFF_BITCOIN = "· Bitcoin은 꺼져 있습니다 — 설정 → Bitcoin에서 켜면 보입니다(네이티브 세그윗 계정 0부터)."
        / "· Bitcoin is off — turn it on in Settings → Bitcoin to see it (from native SegWit account 0).";
    /// S08 balance card: Zcash off.
    DONE_OFF_ZCASH = "· Zcash는 꺼져 있습니다 — Zcash 탭에서 켜면 보입니다." / "· Zcash is off — turn it on in the Zcash tab to see it.";
    /// S08 balance card title.
    DONE_NO_BALANCE = "잔액이 안 보이면" / "If no balance shows";
    // ----- S09 recovery -----
    /// S09 title.
    RECOVERY_TITLE = "지갑 파일 복구" / "Wallet file recovery";
    /// S09 missing file.
    RECOVERY_MISSING = "지갑 파일이 없고 이전 사본(.prev)이 있습니다." / "The wallet file is missing and a previous copy (.prev) exists.";
    /// S09 help.
    RECOVERY_PREV_HELP = "이전 사본으로 복구하면 마지막 변경(예: 가져온 개인키)이 사라질 수 있습니다. 지금 파일은 지우지 않고 데이터 폴더에 vault.ywv.corrupt-<시각> 이름으로 옮겨 두며, 복구 뒤 그 이름을 알려 드립니다(직접 되돌리는 방법: 복구 안내)."
        / "Restoring the previous copy may lose the last change (for example an imported private key). The current file is not deleted: it is moved in the data folder to the name vault.ywv.corrupt-<time>, which is shown after the restore (to undo it yourself: recovery guide).";
    /// Data folder field.
    DATA_FOLDER = "데이터 폴더" / "Data folder";
    /// S09 button.
    RECOVERY_RESTORE = "이전 사본으로 복구" / "Restore previous copy";
    /// S09 button.
    EXIT = "종료" / "Quit";
    /// S09 help.
    RECOVERY_NEVER_DELETES = "앱은 지갑 파일을 지우거나 덮어쓰지 않습니다. 복구 단어가 있으면 언제든 새로 가져올 수 있습니다."
        / "The app never deletes or overwrites wallet files. With the recovery words you can always import the wallet again.";
    /// S09 reset help.
    RECOVERY_RESET = "복구할 수 없다면: 지갑 파일을 데이터 폴더 안의 reset- 폴더로 옮겨 두고 처음부터 시작합니다."
        / "If it cannot be restored: the wallet files are moved to a reset- folder inside the data folder and you start over.";
    // ----- S10 main: EVM hero card, accounts -----
    /// A blocked chain's balance caption: {0} block, {1} code.
    AT_BLOCK_FAILED(2) = "블록 {0} 기준 · 갱신 실패 {1}" / "at block {0} · update failed {1}";
    /// No balance.
    BALANCE_NONE = "잔액 —" / "Balance —";
    /// Balance not read on a blocked chain.
    BALANCE_NOT_YET = "잔액을 아직 읽지 못했습니다. RPC 연결을 확인하고 새로고침하세요."
        / "The balance has not been read yet. Check the RPC connection and refresh.";
    /// Token summary: {0} the tokens.
    TOKENS_LINE(1) = "토큰: {0}" / "Tokens: {0}";
    /// Send button.
    SEND = "보내기" / "Send";
    /// Refresh link.
    REFRESH = "새로고침" / "Refresh";
    /// Network label.
    NETWORK = "네트워크" / "Network";
    /// Sepolia pill.
    TESTNET_PILL = "테스트넷 — 실제 자산이 아닙니다" / "Testnet — not real assets";
    /// Accounts card (2026-11-15: `내 계정` / `My accounts` before; the tab is named like the
    /// Solana card).
    MY_ACCOUNTS = "계정 관리" / "Manage accounts";
    /// Save button.
    SAVE = "저장" / "Save";
    /// Rename button.
    RENAME = "이름 바꾸기" / "Rename";
    /// Hide button.
    HIDE = "숨기기" / "Hide";
    /// Delete button.
    DELETE = "삭제" / "Delete";
    /// Add account button.
    ADD_ACCOUNT = "계정 추가" / "Add account";
    // ----- settings -----
    /// Back to S08.
    BACK_DONE = "← 처음 설정으로" / "← Back to first setup";
    /// Settings tab.
    TAB_SECURITY = "보안" / "Security";
    /// Settings tab.
    TAB_MNEMONICS = "복구 단어" / "Recovery";
    /// Settings tab.
    TAB_NETWORK = "네트워크(RPC)" / "Network (RPC)";
    /// Settings tab.
    TAB_CHAINS = "EVM 체인" / "EVM chains";
    /// Settings tab.
    TAB_AI = "AI 설명" / "AI";
    /// Settings tab.
    TAB_OTHER = "브라우저·정보" / "Browser · info";
    /// Advanced toggle, open.
    ADVANCED_HIDE = "고급 설정 숨기기 ▾" / "Hide advanced settings ▾";
    /// Advanced toggle, closed.
    ADVANCED_SHOW = "고급 설정 보기 ▸" / "Show advanced settings ▸";
    /// Security card.
    AUTO_LOCK_TITLE = "자동 잠금" / "Auto-lock";
    /// Security card help.
    AUTO_LOCK_HELP = "정한 시간 동안 쓰지 않으면 지갑을 잠급니다. Windows를 잠그거나 절전에 들어갈 때도 잠깁니다."
        / "Locks the wallet when it is not used for the set time. It also locks when Windows locks or goes to sleep.";
    /// Security field.
    AUTO_LOCK_LABEL = "잠그기까지(분, 1–60)" / "Lock after (min, 1–60)";
    /// The background lock time's row (2026-12-11 A7-4, spec/15 §5.4; Android only).
    BACKGROUND_LOCK_LABEL = "앱을 떠난 뒤 잠금" / "Lock after leaving the app";
    /// A background lock choice: at once (after the 0.5 s settle).
    BACKGROUND_LOCK_NOW = "바로" / "At once";
    /// A background lock choice: {0} minutes.
    BACKGROUND_LOCK_MIN(1) = "{0}분" / "{0} min";
    /// The background lock time's help (spec/15 §5.4: what 0 costs; since the 2026-12-11 A7-4
    /// review also that a wallet still visible in split screen or a desktop window was not left).
    BACKGROUND_LOCK_HELP = "앱에서 홈 화면이나 다른 앱으로 간 뒤 이 시간이 지나면 지갑을 잠급니다(기본 1분). 지갑의 승인·비밀·브라우저 화면 사이를 오가는 것은 떠난 것이 아닙니다. '바로'는 다른 앱을 잠깐 볼 때마다 비밀번호를 다시 묻게 되므로, 짧은 비밀번호를 고르게 되지 않도록 조심하세요. 분할 화면이나 데스크톱 창에서 지갑이 아직 보이면 떠난 것이 아니라서, 그동안은 유휴 잠금과 화면 꺼짐 잠금만 지갑을 잠급니다. 잠금이 풀린 동안에만 바꿀 수 있습니다."
        / "Locks the wallet once this time has passed after you go to the home screen or another app (default 1 min). Moving between the wallet's approval, secret and browser screens is not leaving. 'At once' asks for the password again every time you glance at another app, so take care not to choose a short password because of it. While the wallet is still visible in split screen or a desktop window you have not left it, so only the idle and screen-off locks apply then. It can be changed only while unlocked.";
    /// The device protection card (2026-12-11 A7-4, spec/15 §1.1; Android only).
    PROTECTION_TITLE = "기기 보호" / "Device protection";
    /// Field.
    PROTECTION_TIER = "보호 등급" / "Protection tier";
    /// The tier's value: {0} the tier's name, {1} the API level.
    PROTECTION_TIER_VALUE(2) = "{0} (Android API {1})" / "{0} (Android API {1})";
    /// Field.
    PROTECTION_PATCH = "보안 패치" / "Security patch";
    /// The patch is more than a year old: {0} the date.
    PROTECTION_PATCH_OLD(1) = "{0} — 1년 넘게 지났습니다" / "{0} — more than a year old";
    /// No facts or no readable date.
    PROTECTION_UNKNOWN = "알 수 없음(가장 낮은 등급으로 봅니다)" / "Unknown (treated as the lowest tier)";
    /// The card's help: what the tiers mean and that the card blocks nothing.
    PROTECTION_HELP = "지원하는 Android 버전은 API 37 이상입니다. 기기 키와 화면 캡처 차단, 다른 앱의 겹침 차단과 접근성 보호 상태를 확인하세요. 오래된 보안 패치, 디버깅, 화면 읽기 도구에 대한 경고가 있으면 먼저 확인하세요." / "Android API 37 or later is required. Check device key protection, screen capture blocking, overlay blocking and accessibility protection. Review any warnings about old security patches, debugging or screen readers.";
    /// Security card.
    SECRETS_TITLE = "복구 단어·개인키" / "Recovery words · private keys";
    /// Key-only wallet help.
    SECRETS_KEY_ONLY = "이 지갑은 개인키로 시작해 복구 단어가 없습니다. 각 계정의 백업은 그 원래 개인키이며, 보기 전에 비밀번호를 다시 묻고 화면 캡처에서 제외된 창에 보여줍니다."
        / "This wallet started from a private key and has no recovery words. Each account's backup is its original private key; your password is asked again before it is shown, in a window excluded from screen capture.";
    /// Show-key note.
    SECRETS_KEY_NOTE = "가져온 Solana·Bitcoin·Zcash 개인키는 각 체인의 계정 관리에서 확인하세요." / "For imported Solana, Bitcoin or Zcash keys, open Manage accounts on the corresponding chain tab.";
    /// Copy checkbox.
    ALLOW_COPY = "복구 단어·개인키 복사 허용" / "Allow copying recovery words and private keys";
    /// Copy help.
    ALLOW_COPY_HELP = "기본은 꺼짐입니다. 켜면 복사한 값은 클립보드 기록에 남지 않고 30초 뒤 지워집니다."
        / "Off by default. When on, a copied value is kept out of the clipboard history and cleared after 30 seconds.";
    /// The fingerprint card (2026-12-04 A5-4, spec/15 §6.2; Android only).
    BIO_TITLE = "지문 잠금 해제" / "Fingerprint unlock";
    /// Its help.
    BIO_HELP = "켜면 잠긴 지갑을 이 기기에 등록된 강한 지문으로 열 수 있습니다. 켜고 끌 때마다 비밀번호를 묻습니다. 기기를 다시 켠 뒤, 마지막 비밀번호 확인 뒤 72시간이 지나면, 지문을 추가하거나 지우면, 비밀번호를 바꾸면 다시 비밀번호가 필요합니다. 복구 단어 보기처럼 비밀번호를 묻는 작업은 지문으로 연 뒤에도 비밀번호를 묻습니다."
        / "When on, the locked wallet opens with a strong fingerprint enrolled on this device. Turning it on or off asks for the password. The password is needed again after the device restarts, 72 hours after the last password check, when a fingerprint is added or removed, and after a password change. Actions that ask for the password, such as showing the recovery words, still ask for it after a fingerprint unlock.";
    /// Its risk note (2026-12-05 A4-6, spec/15 §7.4: with the in-app browser's process, a fingerprint prompt may not be
    /// the wallet's; before, only the first two sentences).
    BIO_RISK = "주의: 지문은 잠든 사이나 강요로 대어질 수 있습니다. 그런 위험이 있으면 켜지 마세요. 지문 창에는 '지문으로 잠금 해제'나 '켜기'를 직접 누른 바로 뒤에만 손가락을 대세요(앱 안 브라우저를 쓰는 중에 뜬 지문 창은 지갑의 것이 아닐 수 있습니다)."
        / "Caution: a fingerprint can be taken while you sleep or under coercion. If that is a risk for you, leave it off. Touch the sensor only right after you pressed 'Unlock with fingerprint' or 'Turn on' yourself (a fingerprint prompt that appears while you use the in-app browser may not be the wallet's).";
    /// State: on.
    BIO_STATE_ON = "상태: 켜짐" / "Status: on";
    /// State: off.
    BIO_STATE_OFF = "상태: 꺼짐" / "Status: off";
    /// State: no enrolled fingerprint.
    BIO_STATE_NOT_ENROLLED = "상태: 꺼짐 — 기기에 등록된 지문이 없습니다" / "Status: off — no fingerprint is enrolled on this device";
    /// State: the device cannot.
    BIO_STATE_UNAVAILABLE = "상태: 이 기기에서 쓸 수 없음" / "Status: not available on this device";
    /// `켜기`.
    BIO_ON = "켜기" / "Turn on";
    /// `끄기`.
    BIO_OFF = "끄기" / "Turn off";
    /// The fingerprint approval card (2026-12-04 A5-5, spec/15 §6.4; Android only).
    CONFIRM_TITLE = "지문 승인" / "Fingerprint approval";
    /// Its help.
    CONFIRM_HELP = "켜면 승인 화면의 승인 뒤에 지문을 한 번 더 확인합니다. 다른 앱이나 연결된 컴퓨터가 대신 누른 승인은 지문 없이 서명되지 않습니다. 지문 잠금 해제를 켜면 함께 켜지고, 따로 켜고 끌 수 있습니다. 켜고 끌 때마다 비밀번호를 묻습니다. 지문을 추가하거나 지우면 확인할 수 없게 되어 승인이 막히고, 비밀번호로 다시 켜거나 끄면 이어집니다."
        / "When on, Approve on the approval screen asks for a fingerprint once more. An approval pressed by another app or a connected computer is not signed without the fingerprint. It is turned on with fingerprint unlock and can be turned on or off on its own. Turning it on or off asks for the password. When a fingerprint is added or removed it can no longer be checked and approvals are blocked until it is turned on again or off with the password.";
    /// Its risk note.
    CONFIRM_RISK = "주의: 지문은 잠든 사이나 강요로 대어질 수 있습니다. 걱정되면 지문 승인은 켜고 지문 잠금 해제는 끄세요."
        / "Caution: a fingerprint can be taken while you sleep or under coercion. If that worries you, keep fingerprint approval on and fingerprint unlock off.";
    /// State: on.
    CONFIRM_STATE_ON = "상태: 켜짐" / "Status: on";
    /// State: off or never on.
    CONFIRM_STATE_OFF = "상태: 꺼짐" / "Status: off";
    /// State: unknown, approvals are blocked.
    CONFIRM_STATE_UNKNOWN = "상태: 확인할 수 없음 — 비밀번호로 다시 켜거나 끌 때까지 승인이 막힙니다"
        / "Status: cannot be checked — approvals are blocked until it is turned on again or off with the password";
    /// Note: blocked in this run.
    CONFIRM_STATE_BLOCKED = "지문 확인을 할 수 없어 승인이 막혔습니다. 비밀번호로 다시 켜거나 끄세요."
        / "The fingerprint could not be checked, so approvals are blocked. Turn it on again or off with the password.";
    /// `다시 켜기`.
    CONFIRM_RENEW = "다시 켜기" / "Turn on again";
    /// Password card.
    PASSWORD_TITLE = "비밀번호" / "Password";
    /// Password card help.
    PASSWORD_HELP = "이 PC에서 지갑을 열 때 쓰는 비밀번호입니다. 바꿔도 복구 단어와 주소는 그대로입니다."
        / "The password that opens the wallet on this PC. Changing it keeps the recovery words and addresses.";
    /// The settings note on what a password change does and does not do (review L1).
    /// 2026-11-24 (spec/15 §11.4 S5-5): moved here from yw-app's shell catalogue `app::text`
    /// (wording unchanged). Before 2026-11-13 the data key (DEK) stayed the same, so an old copy
    /// plus the old password opened the current file too; now every change rotates it (spec/02
    /// §4.4), and a change made with an older build is worth repeating. An old copy still opens
    /// with the old password and reveals what it held then (a weak old password can be cracked
    /// offline later), so a leak of both still means moving the funds to a new, separate wallet.
    T_PASSWORD_OLD_COPIES = "비밀번호를 바꾸면 지갑의 암호화 키도 새로 만듭니다. 그래서 바꾼 뒤에 더하거나 고친 내용(새 복구 단어·가져온 키, 계정 이름·주소록·기록)은 예전 사본과 예전 비밀번호로 열 수 없습니다. 2026-11-13 이전 버전에서 바꾼 비밀번호는 키를 그대로 두었으니, 그때 바꿨다면 지금 한 번 더 바꾸세요. 하지만 바꾸기 전에 만든 지갑 파일 사본(백업해 둔 vault.ywv, vault.ywv.corrupt-… 등)은 예전 비밀번호로 계속 열리고, 그 안에 이미 있던 복구 단어·개인키는 그대로 드러납니다. 예전 비밀번호가 약했다면 그런 사본은 나중에라도 오프라인으로 풀릴 수 있습니다. 예전 비밀번호와 사본이 함께 샜을 수 있다면 사본을 지우고, 새 복구 단어로 따로 만든 새 지갑으로 자산을 옮기세요."
        / "Changing the password also renews the wallet's encryption key. So what you add or change afterwards (new recovery words, imported keys, account names, address book, records) cannot be opened with old copies and the old password. Versions before 2026-11-13 kept the key on a password change, so if you changed it then, change it once more now. Wallet file copies made before the change (a backed-up vault.ywv, vault.ywv.corrupt-… etc.) still open with the old password and reveal the recovery words and private keys they already hold. If the old password was weak, such copies may be cracked offline even later. If the old password and a copy may have leaked together, delete the copy and move your assets to a new wallet created separately with new recovery words.";
    /// Password button.
    CHANGE_PASSWORD = "비밀번호 변경" / "Change password";
    /// File card.
    FILE_PROTECTION_TITLE = "지갑 파일과 보호 상태" / "Wallet file and protection";
    /// WER excluded.
    WER_PROTECTED = "Windows 오류 보고(WER)에서 이 앱을 제외했습니다: 비정상 종료 때 메모리 덤프를 남기지 않습니다."
        / "This app is excluded from Windows Error Reporting (WER): no memory dump is left after a crash.";
    /// Reset card.
    RESET_TITLE = "지갑 초기화" / "Reset wallet";
    /// Reset card help.
    RESET_CARD_HELP = "이 PC의 지갑 파일을 데이터 폴더 안의 reset- 폴더로 옮기고(지우지 않음) 처음 화면으로 돌아갑니다. 다시 쓰려면 복구 단어·원래 개인키, 또는 YubiKey(“YubiKey 연결하기 (복구 단어 없이)”)가 필요합니다."
        / "Moves this PC's wallet files to a reset- folder inside the data folder (nothing is deleted) and returns to the first screen. To use the wallet again you need the recovery words, the original private keys, or a YubiKey (“Connect a YubiKey (no recovery words)”).";
    // ----- settings → network (RPC) -----
    /// Card.
    RPC_PROVIDER_TITLE = "RPC 공급자" / "RPC provider";
    /// rpc.json note.
    RPC_JSON_FOUND = "rpc.json이 있습니다 — 맨 아래 “rpc.json에서 가져오기”로 한 번에 넣을 수 있습니다."
        / "rpc.json found — “Import from rpc.json” at the bottom adds it all at once.";
    /// Card help.
    RPC_PROVIDER_HELP = "RPC는 지갑이 블록체인에서 잔액을 읽고 거래를 보낼 때 쓰는 연결 주소입니다. QuickNode나 알케미 계정 정보를 한 번 넣으면 아래 모든 네트워크의 주소를 자동으로 만들 수 있습니다."
        / "RPC is the connection address the wallet uses to read balances from the blockchain and send transactions. Enter your QuickNode or Alchemy account details once to create the addresses of all networks below automatically.";
    /// Template radio.
    TPL_QUICKNODE = "QuickNode 멀티체인" / "QuickNode multichain";
    /// Template radio and provider name.
    ALCHEMY = "알케미" / "Alchemy";
    /// Template radio.
    TPL_MANUAL = "직접 입력" / "Manual entry";
    /// No value.
    NONE = "없음" / "none";
    /// Stored QuickNode credentials: {0} state.
    QN_STORED(1) = "저장된 QuickNode 자격 정보: {0} (저장된 값은 다시 보이지 않습니다)"
        / "Stored QuickNode credentials: {0} (stored values are never shown again)";
    /// Field.
    QN_NAME = "엔드포인트 이름" / "Endpoint name";
    /// Field help.
    QN_NAME_HELP = "QuickNode 엔드포인트 주소 https://<이름>.quiknode.pro/… 의 <이름> 부분입니다. 대시보드의 주소 전체를 이 칸이나 토큰 칸에 붙여넣어도 됩니다(이름과 토큰을 알아서 나눕니다)."
        / "The <name> part of the QuickNode endpoint address https://<name>.quiknode.pro/…. You may also paste the whole address from the dashboard into this field or the token field (name and token are split for you).";
    /// Field.
    QN_TOKEN = "토큰" / "Token";
    /// Field help.
    QN_TOKEN_HELP = "주소 끝의 긴 문자열입니다. 입력한 값은 가려지고, 저장하면 Windows가 이 사용자 계정에서만 풀 수 있게 암호화합니다."
        / "The long string at the end of the address. The input is hidden, and when saved Windows encrypts it so that only this user account can decrypt it.";
    /// Stored Alchemy key: {0} state.
    ALCHEMY_STORED(1) = "저장된 알케미 키: {0} (저장된 값은 다시 보이지 않습니다)"
        / "Stored Alchemy key: {0} (stored values are never shown again)";
    /// Field.
    API_KEY = "API 키" / "API key";
    /// Field help.
    ALCHEMY_KEY_HELP = "알케미 대시보드의 API Key입니다. 입력한 값은 가려집니다." / "The API Key from the Alchemy dashboard. The input is hidden.";
    /// Manual help.
    MANUAL_HELP = "아래에서 네트워크를 골라 https:// RPC 주소를 입력하세요." / "Choose a network below and enter its https:// RPC URL.";
    /// Button.
    GENERATE = "저장하고 RPC 주소 만들기" / "Save and create RPC addresses";
    /// Button.
    TPL_SAVE = "자격 정보만 저장" / "Save credentials only";
    /// Button.
    TPL_DELETE = "자격 정보 삭제" / "Delete credentials";
    /// Banner.
    TPL_DELETED = "자격 정보를 지웠습니다. 이미 만든 네트워크별 RPC 주소는 그대로입니다."
        / "The credentials were deleted. RPC addresses already created for each network stay as they are.";
    /// Help.
    GENERATE_HELP = "'저장하고 RPC 주소 만들기'는 위 칸의 자격 정보를 저장하고 아래 목록의 주소를 한 번에 만든 뒤 하나씩 테스트합니다. 이미 있는 주소는 덮어쓸지 따로 묻습니다."
        / "'Save and create RPC addresses' saves the credentials above, creates the addresses in the list below at once and tests them one by one. You are asked separately before existing addresses are overwritten.";
    /// Card.
    RPC_LIST_TITLE = "네트워크별 RPC 주소" / "RPC addresses by network";
    /// Card help.
    RPC_LIST_HELP = "'테스트'는 그 주소가 올바른 네트워크를 가리키는지 한 번 확인합니다. 주소에는 토큰이 들어 있어 '교체'를 누르면 가린 형태로만 보입니다."
        / "'Test' checks once that the address points to the right network. Addresses contain tokens, so 'Replace' shows them masked only.";
    /// Row button.
    REPLACE = "교체" / "Replace";
    /// Row button.
    ENTER = "입력" / "Enter";
    /// Row button.
    TEST = "테스트" / "Test";
    /// Row tag.
    WORKS = "작동" / "Working";
    /// Row tag.
    FAILED = "실패" / "Failed";
    /// Row tag.
    TESTING = "테스트 중" / "Testing";
    /// Open row without an address: {0} network.
    ROW_NO_ADDRESS(1) = "{0} · 주소 없음" / "{0} · no address";
    /// Open row: {0} network, {1} masked address.
    ROW_ADDRESS(2) = "{0} · 지금 주소 {1}" / "{0} · current address {1}";
    /// Open row: {0} provider.
    ROW_TEMPLATE_STORED(1) = "{0} 자격 정보가 저장되어 있습니다 — 위 “저장하고 RPC 주소 만들기”로 비어 있는 주소를 한 번에 만들 수 있습니다."
        / "{0} credentials are stored — “Save and create RPC addresses” above creates the empty addresses at once.";
    /// Open row help.
    ROW_PASTE_HELP = "https:// 로 시작하는 전체 주소를 붙여넣으세요. 저장 전에 형식을 검사하고, 저장하면 바로 테스트합니다."
        / "Paste the whole address starting with https://. Its format is checked before saving, and it is tested right after saving.";
    /// Banner.
    RPC_URL_DELETED = "RPC 주소를 지웠습니다." / "The RPC address was deleted.";
    /// Card.
    DORMANT_TITLE = "보관 중인 항목" / "Kept entries";
    /// Card help: {0} count.
    DORMANT_HELP(1) = "이 버전에서 쓰지 않는 RPC 항목 {0}개를 지우지 않고 보관하고 있습니다(등록되지 않은 체인의 주소나 다른 버전의 앱이 쓴 항목). 체인을 다시 추가하거나 다른 버전으로 돌아가면 다시 쓰입니다."
        / "{0} RPC entries not used by this version are kept, not deleted (addresses of unregistered chains, or entries written by another app version). They are used again when you add the chain back or return to that version.";
    /// Button.
    DORMANT_DELETE = "보관 항목 삭제" / "Delete kept entries";
    /// RPC list summary: {0} with address, {1} networks, {2} working, {3} failed, {4} untested.
    RPC_LIST_SUMMARY(5) = "RPC 주소 {0}/{1}개 설정 · 이번 실행 테스트: 작동 {2} · 실패 {3} · 안 함 {4}"
        / "RPC addresses {0}/{1} set · tests this run: {2} working · {3} failed · {4} not run";
    /// Failed networks label.
    FAILED_NETWORKS = "실패한 네트워크" / "Failed networks";
    /// Test-all button while busy: {0} current, {1} total.
    TESTING_PROGRESS(2) = "테스트 중 {0}/{1}" / "Testing {0}/{1}";
    /// Test-all button.
    TEST_ALL = "모두 테스트" / "Test all";
    // ----- settings → browser · info -----
    /// Card.
    EXTENSION_TITLE = "브라우저 확장" / "Browser extension";
    /// Button.
    EXTENSION_OPEN = "Chrome 확장 설치 방법·폴더" / "Chrome extension setup · folder";
    /// Card help.
    WC_HELP = "확장 없이 dApp의 WalletConnect QR·링크로 연결합니다(EVM). 처음 한 번 Reown Project ID가 필요하고, 연결·세션 관리는 '연결된 사이트 · WalletConnect' 화면에서 합니다."
        / "Connects through a dApp's WalletConnect QR code or link, without the extension (EVM). It needs a Reown Project ID once; connections and sessions are managed on the 'Connected sites · WalletConnect' screen.";
    /// Field.
    STATUS = "상태" / "Status";
    /// `WalletConnect` off.
    WC_OFF = "Project ID 없음 — 꺼져 있음" / "No Project ID — off";
    /// `WalletConnect` on: {0} sessions.
    WC_ON(1) = "Project ID 설정됨 · 세션 {0}개" / "Project ID set · {0} sessions";
    /// Button.
    WC_OPEN_SITES = "연결된 사이트 · WalletConnect 열기" / "Open connected sites · WalletConnect";
    /// Card.
    BROWSER_LINK_TITLE = "브라우저 연결" / "Browser connection";
    /// Card help.
    BROWSER_LINK_HELP = "Chrome 확장과 이 앱을 잇는 설정입니다. 사이트의 연결·서명 요청은 언제나 이 앱의 승인 창에서 확인합니다."
        / "Settings that link the Chrome extension and this app. Site connection and signing requests are always checked in this app's approval window.";
    /// Checkbox.
    AUTOLAUNCH = "dApp 요청 시 앱 자동 실행" / "Start the app on a dApp request";
    /// Help.
    AUTOLAUNCH_HELP = "끄면 앱이 꺼져 있을 때 사이트의 지갑 요청은 실패합니다." / "When off, a site's wallet requests fail while the app is not running.";
    /// Checkbox.
    LOCALHOST = "localhost dApp 허용 (개발용)" / "Allow localhost dApps (development)";
    /// Help.
    LOCALHOST_HELP = "dApp을 직접 개발할 때만 켜세요. http://localhost·127.0.0.1 페이지가 연결을 요청할 수 있게 됩니다."
        / "Turn on only when you develop a dApp yourself. Pages on http://localhost and 127.0.0.1 can then request a connection.";
    /// Card (2026-12-06 A4-8b, spec/15 §7; Android only: the in-app browser's settings).
    IN_APP_BROWSER_TITLE = "앱 내 브라우저" / "In-app browser";
    /// Card help.
    IN_APP_BROWSER_HELP = "웹 페이지 안의 어떤 단추도 승인이 아닙니다. 사이트의 연결·서명 요청은 언제나 이 앱의 승인 화면에서 확인합니다. 연결된 사이트는 위 WalletConnect 카드의 단추로 봅니다."
        / "No button inside a web page is an approval. Site connection and signing requests are always checked on this app's own approval screen. Connected sites are under the button of the WalletConnect card above.";
    /// Help under the localhost check box (Android).
    LOCALHOST_SESSION_HELP = "dApp을 직접 개발할 때만 켜세요. 이 브라우저의 http://localhost·127.0.0.1 페이지가 연결을 요청할 수 있게 됩니다. 폰에서는 어느 앱이든 그 주소의 포트를 열 수 있어서, 이 설정은 앱을 다시 시작하면 꺼지고, 끄거나 다시 시작하면 그런 사이트의 연결도 모두 끊깁니다."
        / "Turn on only when you develop a dApp yourself. Pages on http://localhost and 127.0.0.1 in this browser can then request a connection. On a phone any app can open a port at those addresses, so this setting turns off when the app restarts, and turning it off or restarting also disconnects every such site.";
    /// Subtitle.
    COMPAT_TITLE = "dApp에 보이는 지갑 (호환 모드)" / "The wallet dApps see (compatibility mode)";
    /// Help.
    COMPAT_HELP = "바꾼 모드는 그 뒤에 새로 여는 탭부터 적용됩니다(열린 탭은 닫고 새로 여세요). 호환 모드에서도 연결·서명은 언제나 이 앱의 승인 화면에서 하고, 승인 화면에 호환 모드가 표시됩니다."
        / "A changed mode applies to tabs opened after it (close an open tab and open a new one). In a compatibility mode, connecting and signing still always happen on this app's approval screen, which shows the mode.";
    /// Row label.
    COMPAT_EVM = "EVM" / "EVM";
    /// Row label.
    COMPAT_SOL = "Solana" / "Solana";
    /// Row label.
    COMPAT_BTC = "Bitcoin" / "Bitcoin";
    /// Radio: every family's `off`.
    COMPAT_OFF = "기본 (Your Wallet)" / "Default (Your Wallet)";
    /// Radio.
    COMPAT_METAMASK = "MetaMask처럼" / "Like MetaMask";
    /// Radio.
    COMPAT_RABBY = "Rabby처럼" / "Like Rabby";
    /// Radio.
    COMPAT_PHANTOM = "Phantom처럼" / "Like Phantom";
    /// Radio.
    COMPAT_UNISAT = "UniSat처럼" / "Like UniSat";
    /// Radio.
    COMPAT_XVERSE = "Xverse처럼" / "Like Xverse";
    /// Subtitle (2026-12-07 A4-11, spec/15 §7.1; Android only).
    BOOKMARKS_TITLE = "북마크" / "Bookmarks";
    /// Help.
    BOOKMARKS_HELP = "브라우저 위쪽의 '북마크' 단추로 넣은 https 주소입니다. 지갑의 잠긴 데이터에만 저장되고, 열면 새 탭에서 열립니다."
        / "https addresses added with the browser's 'Bookmark' button at the top. They are kept only in the wallet's locked data, and each opens in a new tab.";
    /// No bookmark yet.
    BOOKMARKS_NONE = "북마크가 없습니다." / "No bookmarks.";
    /// The wallet is locked.
    BOOKMARKS_LOCKED = "잠금을 해제하면 북마크가 보입니다." / "Unlock the wallet to see the bookmarks.";
    /// The meta's list is one this version cannot read (2026-12-07 A4-11 review).
    BOOKMARKS_UNREADABLE = "저장된 북마크 목록을 이 버전이 읽을 수 없습니다. 목록은 지우지 않고 그대로 둡니다."
        / "This version cannot read the saved bookmark list. The list is kept as it is.";
    /// Button.
    BOOKMARK_OPEN = "열기" / "Open";
    /// Button.
    BOOKMARK_REMOVE = "삭제" / "Delete";
    /// The in-app browser's first-run notice (2026-12-07 A4-11, spec/15 §7.4; Android only).
    BROWSER_NOTICE_TITLE = "앱 내 브라우저를 열기 전에" / "Before you open the in-app browser";
    /// Its first line.
    BROWSER_NOTICE_APPROVAL = "웹 페이지 안의 어떤 단추도 승인이 아닙니다. 사이트가 연결이나 서명을 요청하면 이 앱의 승인 화면이 브라우저 위에 따로 뜨고, 승인은 그 화면에서만 합니다. 지갑처럼 보이는 페이지라도 그 안에 비밀번호나 복구 단어를 넣지 마세요."
        / "No button inside a web page is an approval. When a site asks to connect or sign, this app's own approval screen opens over the browser, and you approve only there. Even if a page looks like the wallet, never type your password or recovery words into it.";
    /// Its second line.
    BROWSER_NOTICE_ORIGIN = "주소창에서 사이트 주소를 확인하세요. 승인 화면에도 요청한 사이트의 주소가 나옵니다."
        / "Check the site's address in the address bar. The approval screen also shows the address of the site that asked.";
    /// What Safe Browsing sends (spec/15 §18 5).
    BROWSER_NOTICE_SAFE_BROWSING = "Safe Browsing이 켜져 있으면(기본값), Google Play 서비스가 있는 기기에서는 여는 주소를 위험한 사이트 목록과 대조하려고 주소 해시의 앞부분이 Google로 갑니다. 설정 → 연결·기타 → 브라우저·정보 → 앱 내 브라우저에서 끌 수 있습니다."
        / "While Safe Browsing is on (the default), on a device with Google Play services the start of a hash of each address you open goes to Google to check it against its list of dangerous sites. You can turn it off in Settings → Connections & more → Browser · info → In-app browser.";
    /// Button.
    BROWSER_NOTICE_OK = "확인하고 열기" / "I understand, open";
    /// Button.
    BROWSER_NOTICE_CLOSE = "닫기" / "Close";
    /// Checkbox.
    SAFE_BROWSING = "Safe Browsing (위험한 사이트 경고)" / "Safe Browsing (warn about dangerous sites)";
    /// Help.
    SAFE_BROWSING_HELP = "켜 두기를 권합니다. 여는 주소를 Google의 위험한 사이트 목록과 대조해 피싱·악성 사이트면 경고 화면을 먼저 보입니다. 대조하려고 주소의 해시 일부가 Google로 갑니다. 끄면 이 경고가 없습니다. 바꾸면 열린 탭에도 곧바로 적용됩니다."
        / "Keeping this on is recommended. Addresses you open are checked against Google's list of dangerous sites, and a phishing or malware site shows a warning page first. For the check, part of a hash of the address goes to Google. When off, there is no such warning. A change applies to open tabs at once.";
    /// Button.
    BROWSER_WIPE = "사이트 데이터 지우기" / "Clear site data";
    /// Help.
    /// Help. 2026-12-17 (spec/15 §18 144): the visited sites go too; before, "지갑과 연결된 사이트
    /// 목록은 그대로입니다" / "The wallet and the connected-site list stay as they are."
    BROWSER_WIPE_HELP = "이 브라우저의 쿠키·사이트 저장소·캐시·입력 기록과 주소창이 제안하는 방문 기록을 모두 지웁니다(사이트의 로그인이 풀립니다). 북마크와 지갑에 연결된 사이트 목록은 그대로입니다."
        / "Clears all cookies, site storage, cache and form data of this browser and the visited sites the address bar suggests (sites log you out). Bookmarks and the connected-site list stay as they are.";
    /// The visited sites of the in-app browser (2026-12-17, spec/15 §7.1, §18 144; Android only).
    HISTORY_TITLE = "방문 기록" / "Visited sites";
    /// Help.
    HISTORY_HELP = "앱 내 브라우저에서 연 https 사이트의 출처(주소의 경로 없이 사이트까지만)를 최근 것부터 100개까지 지갑의 잠긴 데이터에 저장하고, 주소창에 입력할 때 제안합니다. 잘못 들어간 사이트는 주소창 제안의 ✕로 하나씩 지울 수 있습니다."
        / "The https sites you open in the in-app browser (the site only, without the path) are kept in the wallet's locked data, newest first, up to 100, and suggested while you type in the address bar. Remove a wrong one with ✕ in the address bar's suggestions.";
    /// How many are kept.
    HISTORY_COUNT(1) = "저장된 방문 기록: {0}개" / "Visited sites kept: {0}";
    /// Locked, or a session of another passphrase.
    HISTORY_LOCKED = "잠금을 해제하면 방문 기록이 보입니다. 다른 passphrase로 연 세션에서는 기록하지도 보이지도 않습니다."
        / "Unlock the wallet to see the visited sites. A session opened with another passphrase neither records nor shows them.";
    /// The meta's list is one this version cannot read.
    HISTORY_UNREADABLE = "저장된 방문 기록을 이 버전이 읽을 수 없습니다. '방문 기록 지우기'를 누르기 전까지 그대로 두고, 새 방문은 기록하지 않습니다."
        / "This version cannot read the saved visited sites. They are kept as they are until you press 'Clear visited sites', and new visits are not recorded.";
    /// Button.
    HISTORY_CLEAR = "방문 기록 지우기" / "Clear visited sites";
    /// Card.
    DIAGNOSTICS_TITLE = "진단" / "Diagnostics";
    /// Card help.
    DIAGNOSTICS_HELP = "로그에는 비밀번호·복구 단어·개인키·API 키·RPC 주소이 없습니다. 주소와 거래 해시는 있을 수 있습니다."
        / "Logs contain no passwords, mnemonics, private keys, API keys or RPC URLs. They may contain addresses and transaction hashes.";
    /// Button.
    OPEN_LOG_FOLDER = "로그 폴더 열기" / "Open log folder";
    /// Button (2026-12-11 A7-4, spec/15 §5.1; Android only, where the logs are exported).
    EXPORT_LOG = "로그 내보내기" / "Export logs";
    /// Help of the export.
    EXPORT_LOG_HELP = "고른 곳(파일 앱, 클라우드 저장소 등)에 로그 파일을 한 개 씁니다. 그곳에 쓰인 것은 지갑이 지키지 못하므로, 보낼 곳을 확인하고 쓰세요. 잠금이 풀린 동안에만 내보냅니다."
        / "Writes the log as one file to the place you pick (the Files app, cloud storage …). The wallet cannot protect it there, so check where it goes. Only while unlocked.";
    /// Field.
    LOG_LEVEL = "로그 수준" / "Log level";
    /// Help.
    LOG_LEVEL_HELP = "문제를 조사할 때만 debug로 바꾸세요. 기본값은 info입니다." / "Switch to debug only while investigating a problem. The default is info.";
    /// Card.
    ABOUT_TITLE = "정보" / "About";
    /// Field.
    VERSION = "버전" / "Version";
    /// Field.
    SHORTCUTS = "단축키" / "Shortcuts";
    /// Field value.
    SHORTCUTS_TEXT = "Ctrl+L 잠금 · Ctrl+1 / 2 / 3 / 4 체인 탭(EVM·Solana·Bitcoin·Zcash) · F5 새로고침 · Ctrl+, 설정 · Esc 뒤로·취소 · Tab 다음 칸 · PgUp / PgDn 한 쪽 스크롤 · Ctrl+Home / End 맨 위·맨 아래"
        / "Ctrl+L lock · Ctrl+1 / 2 / 3 / 4 chain tabs (EVM, Solana, Bitcoin, Zcash) · F5 refresh · Ctrl+, settings · Esc back/cancel · Tab next field · PgUp / PgDn scroll a page · Ctrl+Home / End top/bottom";
    // ----- confirmation overlays -----
    /// OK button.
    OK = "확인" / "OK";
    /// Copy-on overlay.
    C_COPY_TITLE = "복사 허용" / "Allow copying";
    /// Copy-on overlay text.
    C_COPY_TEXT = "복사를 허용하면 복구 단어·개인키를 클립보드에 넣을 수 있습니다. 클립보드 기록·클라우드 동기화에서는 제외하고 30초 뒤 지우지만, 그 사이에는 다른 프로그램이 읽을 수 있습니다. 그 전에 앱이 비정상 종료되면 다음에 앱을 열 때 지우며, 그때까지는 클립보드에 남습니다."
        / "Allowing copying lets recovery words and private keys go to the clipboard. They are kept out of the clipboard history and cloud sync and cleared after 30 seconds, but other programs can read them in the meantime. If the app crashes before that, they are cleared the next time the app opens and stay on the clipboard until then.";
    /// Button.
    C_ALLOW = "허용" / "Allow";
    /// Localhost overlay.
    C_LOCALHOST_TITLE = "localhost dApp 허용" / "Allow localhost dApps";
    /// Localhost overlay text.
    C_LOCALHOST_TEXT = "개발용 설정입니다. 켜면 http://localhost 와 http://127.0.0.1 페이지가 지갑 연결을 요청할 수 있습니다."
        / "A development setting. When on, pages on http://localhost and http://127.0.0.1 can request a wallet connection.";
    /// Button.
    C_TURN_ON = "켜기" / "Turn on";
    /// Reveal overlay text.
    C_REVEAL_TEXT = "화면 근처의 사람이나 카메라가 볼 수 있습니다. 계속하려면 비밀번호를 입력하세요."
        / "People or cameras near the screen can see it. Enter your password to continue.";
    /// Button.
    C_CONTINUE = "계속" / "Continue";
    /// Generate overlay.
    C_GENERATE_TITLE = "RPC 주소 만들기" / "Create RPC addresses";
    /// Button.
    C_CREATE = "만들기" / "Create";
    /// RPC delete overlay.
    C_RPC_DELETE_TITLE = "RPC 주소 지우기" / "Delete RPC address";
    /// Button.
    C_REMOVE = "지우기" / "Delete";
    /// Template delete overlay.
    C_TPL_DELETE_TITLE = "자격 정보 지우기" / "Delete credentials";
    /// LLM key overlay.
    C_LLM_KEY_TITLE = "AI API 키 지우기" / "Delete AI API key";
    /// LLM key overlay text.
    C_LLM_KEY_TEXT = "저장된 AI 설명용 API 키를 지웁니다. 저장된 키는 다시 볼 수 없어, AI 설명을 다시 쓰려면 키를 다시 넣어야 합니다."
        / "Deletes the stored API key for AI explanations. A stored key cannot be shown again, so to use AI explanations again you must enter the key again.";
    /// `YubiKey` abandon overlay.
    C_YK_ABANDON_TITLE = "YubiKey 지갑 만들기를 그만둘까요?" / "Stop creating the YubiKey wallet?";
    /// Button.
    C_YK_ABANDON_YES = "그만두기" / "Stop";
    /// PIN later overlay.
    C_PIN_LATER_TITLE = "PIN을 나중에 설정할까요?" / "Set the PIN later?";
    /// PIN later overlay text.
    C_PIN_LATER_TEXT = "PIN을 설정하기 전에는 이 YubiKey로 서명하지 않습니다. 나중에 설정 → YubiKey에서 바꿀 수 있습니다."
        / "This YubiKey is not used for signing until its PIN is set. You can change it later in Settings → YubiKey.";
    /// Button.
    C_PIN_LATER_YES = "나중에" / "Later";
    /// Key removal overlay.
    C_REMOVE_KEY_TITLE = "가져온 개인키 삭제" / "Delete imported private key";
    /// `YubiKey` record removal overlay.
    C_REMOVE_YK_TITLE = "YubiKey 기록 삭제" / "Delete YubiKey record";
    /// Chain pin overlay.
    C_CHAIN_PIN_TITLE = "체인 추가 — 제네시스 고정" / "Add chain — pin genesis";
    /// Button.
    C_CHAIN_PIN_YES = "고정하고 저장" / "Pin and save";
    /// Chain re-pin overlay and button.
    C_REPIN = "다시 고정" / "Pin again";
    /// Chain delete overlay.
    C_CHAIN_DELETE_TITLE = "체인 삭제" / "Delete chain";
    /// Chain delete overlay text.
    C_CHAIN_DELETE_TEXT = "체인 정의, RPC 주소, 수수료 상한을 지웁니다. 이 체인의 토큰·활동 기록은 남고, 같은 chainId를 다시 추가하면 다시 보입니다."
        / "Deletes the chain definition, its RPC address and fee caps. The chain's tokens and activity stay and show again when the same chainId is added back.";
    /// Address book overlay.
    C_BOOK_DELETE_TITLE = "주소록 항목 삭제" / "Delete address book entry";
    /// Token overlay.
    C_TOKEN_DELETE_TITLE = "토큰 삭제" / "Delete token";
    /// Disconnect overlay.
    C_DISCONNECT_TITLE = "브라우저와 WalletConnect 모두 연결 해제" / "Disconnect all browser and WalletConnect connections";
    /// Disconnect overlay text.
    C_DISCONNECT_TEXT = "연결된 모든 사이트의 연결을 해제합니다. 사이트는 다시 연결을 요청해야 계정을 볼 수 있습니다."
        / "Disconnects all connected sites. A site has to request a connection again to see your accounts.";
    /// Disconnect overlay text with `WalletConnect` sessions: {0} sessions.
    C_DISCONNECT_WC_TEXT(1) = "연결된 모든 사이트의 연결을 해제하고 WalletConnect 세션 {0}개도 끊습니다(dApp 쪽 연결도 끊깁니다). 사이트는 다시 연결을 요청해야 계정을 볼 수 있습니다."
        / "Disconnects all connected sites and also ends {0} WalletConnect sessions (the dApp side is disconnected too). A site has to request a connection again to see your accounts.";
    /// Button.
    C_DISCONNECT_YES = "모두 해제" / "Disconnect all";
    /// Settings-file overlay.
    C_SETTINGS_FILE_TITLE = "설정 파일 값 사용" / "Use the settings file's values";
    /// Settings-file overlay text.
    C_SETTINGS_FILE_TEXT = "settings.json의 아래 값을 그대로 씁니다. 이 PC에서 직접 바꾼 경우에만 고르세요. 모르는 변경이면 '취소'를 누른 뒤 '앱에 저장된 값으로 되돌리기'를 누르세요."
        / "Uses the values below from settings.json as they are. Choose this only if you changed them yourself on this PC. For a change you do not recognise, press 'Cancel' and then 'Restore the app's saved values'.";
    /// Button.
    C_SETTINGS_FILE_YES = "파일 값 사용" / "Use the file's values";
    /// `WalletConnect` overlay.
    C_WC_DISCONNECT_TITLE = "모든 WalletConnect 세션 끊기" / "End all WalletConnect sessions";
    /// `WalletConnect` overlay text: {0} sessions.
    C_WC_DISCONNECT_TEXT(1) = "WalletConnect 세션 {0}개를 모두 끊을까요? 다시 쓰려면 dApp마다 QR이나 링크로 새로 연결해야 합니다."
        / "End all {0} WalletConnect sessions? To use them again, connect each dApp anew with its QR code or link.";
    /// Button.
    C_WC_DISCONNECT_YES = "모두 끊기" / "End all";
    /// Discard overlay.
    C_DISCARD_TITLE = "거래 폐기" / "Discard transaction";
    /// Button.
    C_DISCARD_YES = "폐기" / "Discard";
    /// LLM overlay.
    C_LLM_ON_TITLE = "AI 설명 켜기" / "Turn on AI explanations";
    /// Prune overlay text: {0} count, {1} names.
    C_PRUNE_TEXT(2) = "이 버전에서 쓰지 않는 항목 {0}개({1})를 apikeys.dpapi에서 지웁니다. 나중에 그 체인을 다시 추가하거나 다른 버전의 앱을 쓰면 주소·자격 정보를 다시 입력해야 합니다."
        / "Deletes {0} entries not used by this version ({1}) from apikeys.dpapi. If you later add the chain back or use another app version, you must enter the addresses and credentials again.";
    /// Removal overlay block.
    C_REMOVED_ACCOUNT = "지워지는 계정" / "Account to be removed";
    /// Field.
    C_TOKEN = "토큰" / "Token";
    /// Help.
    C_CONTRACT_ADDRESS = "컨트랙트 주소" / "Contract address";
    /// Field.
    C_ACCOUNT = "계정" / "Account";
    /// Checkbox.
    C_OVERWRITE = "기존 주소 덮어쓰기" / "Overwrite existing addresses";
    /// Checkbox.
    C_UNDERSTOOD = "이해했습니다" / "I understand";
    /// Checkbox.
    C_REPIN_CHECK = "새 제네시스 해시를 공식 자료로 확인했습니다" / "I checked the new genesis hash against official sources";
    /// Button.
    C_KEEP_CREATING = "계속 만들기" / "Keep creating";
    /// Button.
    C_PIN_NOW = "지금 PIN 설정" / "Set PIN now";
    /// RPC delete, manual.
    C_RPC_AGAIN_MANUAL = "“입력”으로 다시 넣어야 합니다" / "enter it again with “Enter”";
    /// RPC delete, template: {0} provider, {1} state.
    C_RPC_AGAIN_TEMPLATE(2) = "“저장하고 RPC 주소 만들기”({0} 자격 정보: {1}) 또는 “입력”으로 다시 넣어야 합니다"
        / "add it again with “Save and create RPC addresses” ({0} credentials: {1}) or “Enter”";
    /// RPC delete, refill note.
    C_RPC_REFILL = " 공급자 템플릿의 자격 정보가 저장돼 있어 다음 실행 때 템플릿 주소로 다시 채워집니다. 다른 주소를 쓰려면 지우지 말고 “교체”하세요."
        / " The provider template's credentials are stored, so the template address fills it again at the next start. To use another address, use “Replace” instead of deleting.";
    /// RPC delete text: {0} network name, {1} network id, {2} how to add again, {3} refill note.
    C_RPC_DELETE_TEXT(4) = "{0} ({1})의 RPC 주소를 지웁니다. 저장된 주소는 다시 볼 수 없어, 다시 쓰려면 {2}.{3} 이 네트워크에 확정 전 거래가 있으면 주소를 다시 넣을 때까지 상태 확인이 멈춥니다."
        / "Deletes the RPC address of {0} ({1}). A stored address cannot be shown again; to use one again, {2}.{3} If this network has unconfirmed transactions, their status checks stop until an address is added again.";
    /// Template delete, Alchemy.
    C_TPL_DELETE_ALCHEMY = "저장된 알케미 API 키를 지웁니다. 저장된 값은 다시 볼 수 없습니다. 이미 만든 네트워크별 RPC 주소는 그대로이고, 새 체인 주소를 만들 때 다시 넣어야 합니다."
        / "Deletes the stored Alchemy API key. Stored values cannot be shown again. RPC addresses already created stay as they are; enter the key again to create addresses for new chains.";
    /// Template delete, `QuickNode`.
    C_TPL_DELETE_QUICKNODE = "저장된 QuickNode 자격 정보(엔드포인트 이름·토큰)를 지웁니다. 저장된 값은 다시 볼 수 없습니다. 이미 만든 네트워크별 RPC 주소는 그대로이고, 새 체인 주소를 만들 때 다시 넣어야 합니다."
        / "Deletes the stored QuickNode credentials (endpoint name and token). Stored values cannot be shown again. RPC addresses already created stay as they are; enter them again to create addresses for new chains.";
    /// Generate overlay text.
    C_GENERATE_TEXT = "선택한 템플릿으로 아래 네트워크의 RPC 주소를 만듭니다. 이미 주소가 있는 네트워크는 '기존 주소 덮어쓰기'를 켰을 때만 바꿉니다."
        / "Creates RPC addresses for the networks below with the selected template. Networks that already have an address change only with 'Overwrite existing addresses' on.";
    /// Generate overlay: an existing address.
    C_GENERATE_EXISTING = " — 기존 주소 있음" / " — has an address";
    /// Generate overlay: skipped.
    C_GENERATE_SKIPPED = "\n건너뜀(템플릿 항목 없음):" / "\nSkipped (no template entry):";
}
