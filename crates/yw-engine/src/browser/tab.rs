//! The in-app browser's own texts (spec/15 §7.1–§7.4, spec/14 §5; 2026-12-05 A4-8). Android
//! only: `:browser` holds no text of its own (§7.4 '중계의 구현', `CONFIG`), so the main process
//! sends it this catalogue in the app's language — every word of the address bar, the buttons,
//! the tab list, the page dialogs' frame, the download question and the "update `WebView`"
//! screen. The Windows app never reads it (the extension draws no browser).
//!
//! The texts are sent by name (yw-android `ui_host::browser_config_frame`), so Java finds each
//! one by its constant's name; a template's placeholders `{0}`, `{1}` are filled by Java in one
//! pass (`BrowserTexts.fill`). No text here is ever built from page text: a page's own words
//! appear only inside a page dialog's body, under [`text::DIALOG_FROM`] and
//! [`text::DIALOG_NOTE`], and in a download's file name (and, drawn by `WebView` itself outside
//! the browser's control, in a `<select>` list or a date, time or colour picker: spec/15 §7.4,
//! 2026-12-06 A4-8 review).

/// The catalogue (spec/14 §5 `yw_engine::browser::tab::text`).
pub mod text {
    yw_core::texts! {
        /// The main screen's button that opens the in-app browser.
        OPEN = "앱 내 브라우저" / "In-app browser";
        /// The address edit's hint.
        ADDRESS_HINT = "https:// 주소를 입력하세요" / "Enter an https:// address";
        /// The button that opens the typed address.
        GO = "열기" / "Go";
        /// Back in the tab's history.
        BACK = "뒤로" / "Back";
        /// Forward in the tab's history.
        FORWARD = "앞으로" / "Forward";
        /// Reload the page.
        RELOAD = "새로고침" / "Reload";
        // 2026-12-16 (§7.1): the bar used to wrap the names at phone widths. Keep
        // the names above and BOOKMARK for accessibility and tooltips.
        BACK_ICON = "‹" / "‹";
        FORWARD_ICON = "›" / "›";
        RELOAD_ICON = "↻" / "↻";
        BOOKMARK_ICON = "★" / "★";
        /// Visible count. TABS names it for accessibility.
        TAB_COUNT(2) = "{0}/{1}" / "{0}/{1}";
        /// The tab list button: open tabs of the most.
        TABS(2) = "탭 {0}/{1}" / "Tabs {0}/{1}";
        /// Brings the wallet to the front without closing the current tab.
        WALLET = "지갑" / "Wallet";
        /// Opens an empty tab.
        NEW_TAB = "+ 새 탭" / "+ New tab";
        /// Closes a tab in the tab list.
        CLOSE_TAB = "닫기" / "Close";
        /// The tab list's title.
        TAB_LIST = "열린 탭" / "Open tabs";
        /// The address line of a tab with no page yet.
        EMPTY_TAB = "빈 탭 — 주소를 누르세요" / "Empty tab — tap the address";
        /// The address line of a document with no origin (`about:blank` and the like).
        NO_ORIGIN = "출처 없음" / "No origin";
        /// A ninth tab or window was refused.
        TABS_FULL = "탭은 8개까지 열 수 있습니다. 탭을 하나 닫은 뒤 다시 하세요."
            / "At most 8 tabs can be open. Close a tab, then try again.";
        /// A typed or followed address that is not opened (another scheme, no host, a user name).
        REFUSED = "이 주소는 열지 않습니다. 앱 내 브라우저는 https:// 주소만 엽니다."
            / "This address is not opened. The in-app browser opens https:// addresses only.";
        /// A loopback http address while the localhost toggle is off.
        REFUSED_LOCALHOST = "http://localhost와 http://127.0.0.1은 설정에서 localhost dApp 연결을 켰을 때만 엽니다."
            / "http://localhost and http://127.0.0.1 open only while localhost dApps are allowed in the settings.";
        /// The first line of a page dialog: whose page asks (the origin).
        DIALOG_FROM(1) = "{0} 페이지의 글" / "Message from the page {0}";
        /// The second line of a page dialog.
        DIALOG_NOTE = "웹 페이지가 쓴 글입니다. 지갑의 창이 아닙니다. 승인은 지갑의 승인 창에서만 합니다."
            / "A web page wrote this. It is not a wallet window. Approvals happen only in the wallet's approval window.";
        /// A page dialog's confirm button.
        OK = "확인" / "OK";
        /// A page dialog's cancel button.
        CANCEL = "취소" / "Cancel";
        /// The leave-page question (`beforeunload`).
        LEAVE_TITLE = "이 페이지를 떠날까요?" / "Leave this page?";
        /// Leave the page.
        LEAVE = "떠나기" / "Leave";
        /// Stay on the page.
        STAY = "머무르기" / "Stay";
        /// The download question's title.
        DOWNLOAD_TITLE = "파일을 내려받을까요?" / "Download this file?";
        /// The page the tab shows when a file is offered (its committed document's origin).
        /// (2026-12-06 A4-8 review: before, "Offered by: {0}" over the file's own origin, which
        /// named a host the page chose and not the page.)
        DOWNLOAD_FROM(1) = "이 탭의 페이지: {0}" / "Page in this tab: {0}";
        /// The file's address (its origin), next to the tab's page (2026-12-06 A4-8 review).
        DOWNLOAD_FILE(1) = "파일의 주소: {0}" / "File address: {0}";
        /// The file's suggested name.
        DOWNLOAD_NAME(1) = "파일 이름: {0}" / "File name: {0}";
        /// The file's size in bytes.
        DOWNLOAD_SIZE(1) = "크기: {0}바이트" / "Size: {0} bytes";
        /// The file's size is not known.
        DOWNLOAD_SIZE_UNKNOWN = "크기: 알 수 없음" / "Size: unknown";
        /// What the download does and does not do.
        DOWNLOAD_NOTE = "저장할 곳은 직접 고릅니다. 앱은 받은 파일을 열지 않습니다. 모르는 곳에서 받은 APK는 설치하지 마세요."
            / "You choose where it is saved. The app never opens a downloaded file. Do not install an APK from a source you do not know.";
        /// Opens the system's save dialog.
        DOWNLOAD_SAVE = "저장할 곳 고르기" / "Choose where to save";
        /// The file was saved.
        DOWNLOAD_DONE = "저장했습니다. 앱은 이 파일을 열지 않습니다." / "Saved. The app does not open this file.";
        /// The file was not saved.
        DOWNLOAD_FAILED = "내려받지 못했습니다." / "The download failed.";
        /// A download the browser does not take (not https, a data or blob address, too large).
        DOWNLOAD_REFUSED = "이 파일은 내려받지 않습니다. https:// 주소의 256 MiB 이하 파일만 받습니다."
            / "This file is not downloaded. Only files of at most 256 MiB from https:// addresses are.";
        /// A file is being saved.
        DOWNLOAD_BUSY = "저장하는 중입니다…" / "Saving…";
        /// The "update `WebView`" screen's title (§7.4 '기능 확인').
        OLD_WEBVIEW_TITLE = "WebView를 업데이트하세요" / "Update WebView";
        /// The "update `WebView`" screen's text.
        OLD_WEBVIEW_BODY = "이 기기의 Android System WebView에는 앱 내 브라우저가 쓰는 기능(문서 시작 스크립트, 메시지 리스너, 따로 된 렌더러 프로세스)이 없어 브라우저를 열지 않습니다. Play 스토어에서 Android System WebView를 업데이트한 뒤 다시 여세요. 지갑의 다른 기능은 그대로 쓸 수 있습니다."
            / "This device's Android System WebView lacks what the in-app browser needs (document-start scripts, message listeners, a separate renderer process), so the browser does not open. Update Android System WebView in the Play Store, then open it again. The rest of the wallet works as before.";
        /// Closes the browser (the "update `WebView`" screen).
        CLOSE = "닫기" / "Close";
        /// The frame's bookmark button (2026-12-07 A4-11, spec/15 §7.1): sends the tab's
        /// address to the wallet, which keeps it in its locked data.
        BOOKMARK = "북마크" / "Bookmark";
        /// The note after it was sent (the wallet's screen says whether it was added).
        BOOKMARK_SENT = "저장 요청을 보냈습니다. 지갑에서 결과를 확인하세요." / "Save request sent. Check the result in the wallet.";
        /// The note when the tab has no https address to bookmark.
        BOOKMARK_NONE = "https 주소의 페이지만 북마크에 넣을 수 있습니다."
            / "Only a page with an https address can be bookmarked.";
        /// The note when the wallet could not be reached.
        BOOKMARK_FAILED = "지갑에 보내지 못했습니다. 잠시 뒤 다시 하세요."
            / "Could not send it to the wallet. Try again in a moment.";
        /// The note after a page's `wc:` link (followed after a tap) went to the wallet (2026-12-11
        /// A7-3, spec/15 §12.2 ③): it only fills in the wallet's `WalletConnect` panel.
        WC_SENT = "WalletConnect 연결 주소를 지갑에 보냈습니다. 지갑 화면에서 확인하고 '연결'을 눌러야 연결됩니다."
            / "Sent the WalletConnect link to the wallet. Check it on the wallet's screen; nothing connects until you press 'Connect'.";
        /// The accessibility name and tooltip of a suggested visited site's `✕` (2026-12-17,
        /// spec/15 §7.1, §18 144): the site's origin.
        HISTORY_REMOVE(1) = "{0} 방문 기록에서 지우기" / "Remove {0} from the visited sites";
        /// The `✕` drawn on a suggested visited site (its name is [`HISTORY_REMOVE`]).
        HISTORY_REMOVE_ICON = "✕" / "✕";
        /// The note when the `✕` could not reach the wallet (nothing was removed).
        HISTORY_FORGET_FAILED = "지갑에 보내지 못해 지우지 못했습니다. 잠시 뒤 다시 하세요."
            / "Could not reach the wallet, so nothing was removed. Try again in a moment.";
        /// The note when it could not go.
        WC_FAILED = "WalletConnect 연결 주소를 지갑에 보내지 못했습니다."
            / "Could not send the WalletConnect link to the wallet.";
    }
}

#[cfg(test)]
mod tests {
    use super::text;
    use yw_core::lang::{Lang, placeholders};

    #[test]
    fn empty_tab_documentation_belongs_to_new_tab() {
        let source = include_str!("tab.rs");
        let mut lines = source.lines().map(str::trim);
        assert!(lines.any(|line| line == "/// Opens an empty tab."));
        assert!(
            lines
                .next()
                .is_some_and(|line| line.starts_with("NEW_TAB ="))
        );
    }

    /// Every text has a name Java can look up, both languages, and only the placeholders Java
    /// fills (`{0}`, `{1}`), each used.
    #[test]
    fn texts_are_named_and_filled_as_java_reads_them() {
        assert!(text::ALL.len() > 30);
        for entry in text::ALL {
            assert!(
                entry
                    .name
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_'),
                "{}",
                entry.name
            );
            assert!(
                !entry.ko.is_empty() && !entry.en.is_empty(),
                "{}",
                entry.name
            );
            for template in [entry.ko, entry.en] {
                let found = placeholders(template);
                assert_eq!(found.len(), entry.args, "{}", entry.name);
                assert!(found.iter().all(|index| *index < 2), "{}", entry.name);
            }
        }
        assert_eq!(text::TABS.fill(Lang::En, ["3", "8"]), "Tabs 3/8");
    }
}
