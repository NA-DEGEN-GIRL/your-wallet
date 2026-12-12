//! Android's notices about the device key and the same wallet on several devices (2026-12-12
//! A7-7, spec/15 §1.2, §5.2, §18 127): the key-lost screen, S01's card `이 폰에서 쓰기 전에`, the
//! device-key line of S02, S04 and Settings → 보안's `복구 단어·개인키` card (2026-12-12 A7-7
//! review: before, this doc said the `기기 보호` card, which the line never was in), the lines
//! of a first write the device key refused (the screen lock; a kept file, since the review), and
//! the `다른 기기에서도 씀` check box and send band.
//!
//! Every part is drawn only with the shell's flags `PlatformFlags::device_key` and
//! `PlatformFlags::other_device` (Android), or in a mode only Android reaches
//! (`AppMode::KeyLost`), so Windows draws none of it and its screens are byte for byte as before.

use super::Screen;
use crate::cmd::{CorePress, ResetPress};
use crate::screen::Tone;
use crate::screen::facts::ScreenFacts;
use crate::screen::model::{Ctl, Item};
use crate::workers::key::platform::{DEVICE_KEY_FAILED, DEVICE_KEY_KEPT, DEVICE_KEY_MISSING};
use yw_core::error::{StorageError, VaultError};
use yw_core::lang::Lang;

/// The fixed texts of the device-key notices (spec/14 §5, spec/15 §1.2, §5.2).
pub mod text {
    yw_core::texts! {
        /// The key-lost screen's title (spec/15 §5.2).
        KEY_LOST_TITLE = "기기 키를 잃었습니다 — 복구 단어로 복원하세요"
            / "The device key is lost — restore from your recovery words";
        /// The key-lost screen: what happened.
        KEY_LOST_TEXT = "이 폰의 지갑 파일은 이 폰의 기기 키(Android Keystore)로 한 번 더 감싸져 있습니다. 그 키가 없거나 쓸 수 없다는 같은 답을 폰을 다시 시작한 뒤에도, 폰의 잠금이 풀린 채로 받았습니다. 화면 잠금(PIN·패턴·비밀번호)을 없애면 일부 Android에서 이렇게 됩니다. 이 폰에서는 이 지갑 파일을 더 열 수 없습니다."
            / "This phone's wallet files are wrapped once more with this phone's device key (Android Keystore). The same answer — the key is missing or cannot be used — came again after the phone was restarted, with the phone unlocked. On some Android versions this happens when the screen lock (PIN, pattern or password) is removed. These wallet files can no longer be opened on this phone.";
        /// The key-lost screen: nothing was deleted.
        KEY_LOST_KEPT = "파일은 하나도 지우지 않았고, 이 화면도 아무것도 바꾸지 않습니다."
            / "No file was deleted, and this screen changes nothing.";
        /// The key-lost screen: what comes back.
        KEY_LOST_ASSETS = "자산은 블록체인에 그대로 있습니다. 복구 단어로 지갑을 다시 만들면 그 단어의 계정이 돌아옵니다. 가져온 개인키는 복구 단어로 돌아오지 않으니 따로 백업한 키로 다시 가져오고, YubiKey의 키는 카드에 있으니 다시 연결하세요. 주소록·연결한 사이트·활동 기록은 돌아오지 않습니다."
            / "Your assets stay on the blockchain. Making the wallet again from the recovery words brings back their accounts. Imported private keys do not come back with the recovery words: import them again from their own backups. YubiKey keys stay on the card: connect it again. The address book, connected sites and activity do not come back.";
        /// The key-lost screen: how the restore goes.
        KEY_LOST_HOW = "'복원 시작…'은 지갑 초기화로 갑니다. 확인 문구를 넣고 2초 누르면 지문 잠금 해제 파일을 지운 뒤 옛 지갑 파일은 지우지 않고 앱 데이터 안에 따로 옮겨 두고(설정과 API 키도 함께 — 그것도 잃은 키로 감싸져 있습니다) 첫 화면으로 돌아갑니다. 그때 '복구 단어로 가져오기'를 고르세요. 옛 기기 키는 지우지도 덮어쓰지도 않지만, 이 폰에는 옮긴 파일을 되돌리거나 여는 화면이 없고 앱을 지우면 옮긴 파일도 함께 지워집니다. 그러니 이 지갑을 되살리는 길은 복구 단어, 가져온 개인키마다 따로 한 백업, YubiKey 다시 연결뿐입니다."
            / "'Start the restore…' goes to the wallet reset. Type the confirmation phrase and hold for 2 seconds: fingerprint unlock's file is deleted, then the old wallet files are moved aside inside the app's data, not deleted (with the settings and API keys — they are wrapped with the lost key too), and the first screen comes back. Choose 'Import with recovery words' there. The old device key is never deleted or overwritten, but this phone has no screen that brings the moved files back or opens them, and uninstalling the app deletes them too. So the only ways back to this wallet are the recovery words, a separate backup of each imported private key, and connecting a YubiKey again.";
        /// The key-lost screen's button (to S22).
        RESTORE = "복원 시작…" / "Start the restore…";
        /// The device-key screen before the second answer: title.
        KEY_CHECK_TITLE = "기기 키로 지갑 파일을 열지 못했습니다"
            / "The wallet files did not open with the device key";
        /// The device-key screen before the second answer: what to do.
        KEY_CHECK_TEXT = "이 폰의 기기 키(Android Keystore)가 없거나 쓸 수 없다고 답했습니다. 잠깐의 오류일 수 있어 아직 아무것도 하지 않았고, 파일은 그대로 있습니다. 폰을 다시 시작한 뒤 잠금을 풀고 이 앱을 여세요. 다시 시작한 뒤에도 같은 답이면 복원하는 길을 보입니다."
            / "This phone's device key (Android Keystore) answered that it is missing or cannot be used. It may be a passing error, so nothing was done yet and the files are as they were. Restart the phone, unlock it and open this app again. If the same answer comes again after the restart, the way to restore is shown.";
        /// S01's card title (spec/15 §1.2, §1 18, §5.2).
        PHONE_TITLE = "이 폰에서 쓰기 전에" / "Before you use it on this phone";
        /// S01: the same words on several devices (spec/15 §1.2).
        PHONE_COMPARTMENT = "같은 복구 단어를 컴퓨터의 Your Wallet이나 다른 폰에서도 쓰면, 이 폰이 장악될 때 그쪽의 같은 계정도 위험합니다. 이 폰에는 잃어도 되는 금액만 두고, 큰 금액은 다른 기기에만 두거나 기기마다 계정을 나눠 쓰세요."
            / "If you use the same recovery words in Your Wallet on a computer or on another phone too, the same accounts there are at risk when this phone is taken over. Keep only amounts you can afford to lose on this phone, and keep large amounts on the other device only, or use separate accounts per device.";
        /// S01: uninstalling deletes the wallet files (spec/15 §1 18).
        PHONE_UNINSTALL = "앱을 지우면 지갑 파일도 함께 지워지고, 이 파일은 백업하거나 다른 폰으로 옮길 수 없습니다. 되살리는 길은 복구 단어, 가져온 개인키마다 따로 한 백업, YubiKey 다시 연결뿐입니다 — 주소록·연결한 사이트·활동 기록은 돌아오지 않습니다."
            / "Uninstalling the app deletes the wallet files with it, and these files cannot be backed up or moved to another phone. The only ways back are the recovery words, a separate backup of each imported private key, and connecting a YubiKey again — the address book, connected sites and activity do not come back.";
        /// S01, S02, S04, Settings: the device key and the screen lock (spec/15 §5.2, D3).
        DEVICE_KEY_LINE = "지갑 파일은 이 폰의 기기 키로 감싸져 이 폰에서만 열립니다. 화면 잠금(PIN·패턴·비밀번호)을 없애면 일부 Android에서 기기 키를 잃어 복구 단어로만 되살릴 수 있습니다."
            / "The wallet files are wrapped with this phone's device key and open on this phone only. On some Android versions, removing the screen lock (PIN, pattern or password) loses the device key, and then only the recovery words bring the wallet back.";
        /// S01: the package name is not a secret.
        PHONE_PACKAGE = "앱의 패키지 이름(dev.yw.app)은 비밀이 아닙니다. 다른 앱이 이 폰에 이 지갑이 설치된 것을 알 수 있습니다."
            / "The app's package name (dev.yw.app) is not a secret. Other apps can tell that this wallet is installed on this phone.";
        /// S01: debugging off (spec/15 §8.2).
        PHONE_DEBUG = "개발자 옵션의 USB 디버깅과 무선 디버깅은 꺼 두세요. 켜져 있으면 연결된 컴퓨터가 이 폰을 조작할 수 있습니다."
            / "Keep USB debugging and wireless debugging in the developer options off. While on, a connected computer can operate this phone.";
        /// S02 and S04: why the backup matters on the phone (spec/15 §5.2).
        BACKUP_DEVICE_KEY = "이 폰에서는 이 백업이 유일한 길입니다: 앱을 지우거나 기기 키를 잃으면 지갑 파일은 다시 열리지 않습니다."
            / "On this phone this backup is the only way back: if the app is uninstalled or the device key is lost, the wallet files do not open again.";
        /// The first write's device-key failure (spec/15 §5.2: API 31–34 make no key without a
        /// screen lock).
        KEY_NOT_MADE = "이 폰의 기기 키를 만들거나 쓰지 못해 지갑을 만들지 않았습니다. 폰의 화면 잠금(PIN·패턴·비밀번호)을 켠 뒤 다시 하세요."
            / "The wallet was not made: this phone's device key could not be made or used. Turn on the phone's screen lock (PIN, pattern or password) and try again.";
        /// The first write's device-key failure while a kept file blocks a new key (2026-12-12
        /// A7-7 review, spec/15 §5.2: A3-1b makes no key while a sealed file is there).
        KEY_KEPT = "이 폰의 기기 키로 열 수 없는 예전 지갑의 파일(설정의 API 키 포함)이 남아 있어 새 기기 키를 만들지 않았고, 지갑도 만들지 않았습니다. 첫 화면의 '남은 파일을 따로 옮기기…'로 설정까지 함께 옮긴 뒤 다시 하세요."
            / "The wallet was not made: files of an earlier wallet that this phone's device key cannot open are still here (the settings' API keys among them), so no new device key was made. Move them aside with 'Move the leftover files aside…' on the first screen, the settings included, and try again.";
        /// The account card's check box (spec/15 §1.2).
        OTHER_DEVICE = "다른 기기에서도 씀" / "Also used on another device";
        /// The check box's help line.
        OTHER_DEVICE_HELP = "켜면 이 계정의 보내기 화면이 다른 기기의 대기 거래를 확인하라고 알립니다. 거래를 포기하거나 다시 보내는 것은 그 거래에 서명한 기기에서만 하세요."
            / "When on, this account's send screens remind you to check for pending transactions from the other device. Abandon or resend a transaction only on the device that signed it.";
        /// The send band (spec/15 §1.2).
        OTHER_DEVICE_BAND = "이 계정은 다른 기기에서도 씁니다. 대기 거래를 확인하세요"
            / "This account is also used on another device. Check for pending transactions";
        /// The switch's list was written by a version this one cannot read (2026-12-12 A7-7
        /// review): it is kept, and the band stays on every account's send screens.
        OTHER_DEVICE_UNREAD = "'다른 기기에서도 씀' 목록을 이 버전이 읽지 못해(더 새로운 버전이 썼을 수 있습니다) 바꾸지 않았습니다. 그 목록을 지우지 않으려고 그대로 두며, 그동안 모든 계정의 보내기 화면이 대기 거래를 확인하라고 알립니다. 앱을 새 버전으로 올린 뒤 바꾸세요."
            / "The 'Also used on another device' list was not changed: this version cannot read it (a newer version may have written it). It is kept as it is so that no mark is lost, and until then every account's send screens remind you to check for pending transactions. Update the app, then change it.";
        /// The switch's list is full.
        OTHER_DEVICE_FULL = "'다른 기기에서도 씀'을 켠 계정이 너무 많습니다. 다른 계정의 것을 먼저 끄세요."
            / "Too many accounts are marked 'Also used on another device'. Turn it off for another account first.";
    }
}

/// Whether a first write's error is the device key's (spec/15 §5.2: missing or unusable after
/// the make, or, since the 2026-12-12 A7-7 review, no key made over a kept file). Only Android's
/// storage gives these codes; a Windows storage error never does.
#[must_use]
pub fn device_key_refused(error: VaultError) -> bool {
    matches!(
        error,
        VaultError::Storage(StorageError::Io(
            DEVICE_KEY_MISSING | DEVICE_KEY_FAILED | DEVICE_KEY_KEPT
        ))
    )
}

impl Screen<'_> {
    /// The device-key screen (spec/15 §5.2): `lost` with `복원 시작…` (S22), else the line that
    /// asks to restart the phone (since the 2026-12-12 A7-7 review; before, to open the app
    /// again). No control writes a file.
    pub(crate) fn key_lost_screen(&self, lost: bool, items: &mut Vec<Item>) {
        let lang = self.settings.language;
        if !lost {
            items.push(Item::Title(text::KEY_CHECK_TITLE.get(lang).to_owned()));
            items.push(Item::Banner(
                text::KEY_CHECK_TEXT.get(lang).to_owned(),
                Tone::Warn,
            ));
            return;
        }
        items.push(Item::Title(text::KEY_LOST_TITLE.get(lang).to_owned()));
        items.push(Item::Banner(
            text::KEY_LOST_TEXT.get(lang).to_owned(),
            Tone::Danger,
        ));
        items.push(Item::CardStart(None));
        for line in [
            text::KEY_LOST_KEPT,
            text::KEY_LOST_ASSETS,
            text::KEY_LOST_HOW,
        ] {
            items.push(Item::Text(line.get(lang).to_owned()));
        }
        items.push(Item::Row(vec![Ctl::primary(
            ResetPress::Open,
            text::RESTORE.get(lang),
        )]));
        items.push(Item::CardEnd);
    }

    /// S01's card `이 폰에서 쓰기 전에` (spec/15 §1.2, §1 18, §5.2), with the device key only.
    pub(crate) fn phone_notice(&self, items: &mut Vec<Item>) {
        if !self.facts().flags().device_key {
            return;
        }
        let lang = self.settings.language;
        items.push(Item::CardStart(Some(
            text::PHONE_TITLE.get(lang).to_owned(),
        )));
        for line in [
            text::PHONE_COMPARTMENT,
            text::PHONE_UNINSTALL,
            text::DEVICE_KEY_LINE,
            text::PHONE_PACKAGE,
            text::PHONE_DEBUG,
        ] {
            items.push(Item::Text(line.get(lang).to_owned()));
        }
        items.push(Item::CardEnd);
    }

    /// The device-key line of S02, S04 and Settings → 보안 (spec/15 §5.2), with `backup` the
    /// line that says the backup is the only way back.
    pub(crate) fn device_key_line(&self, backup: bool, items: &mut Vec<Item>) {
        if !self.facts().flags().device_key {
            return;
        }
        let lang = self.settings.language;
        items.push(Item::Banner(
            text::DEVICE_KEY_LINE.get(lang).to_owned(),
            Tone::Warn,
        ));
        if backup {
            items.push(Item::Help(text::BACKUP_DEVICE_KEY.get(lang).to_owned()));
        }
    }

    /// The `다른 기기에서도 씀` check box of the account `id` (spec/15 §1.2) and its help, with
    /// the shell's flag and an account only.
    pub(crate) fn other_device_check(&self, id: Option<&str>, items: &mut Vec<Item>) {
        if !self.facts().flags().other_device {
            return;
        }
        let Some(id) = id else {
            return;
        };
        let lang = self.settings.language;
        items.push(Item::Row(vec![Ctl::check(
            CorePress::OtherDevice(None, crate::wallet::Wallet::other_device_tag(id)),
            text::OTHER_DEVICE.get(lang),
            self.other_device_marked(id),
        )]));
        items.push(Item::Help(text::OTHER_DEVICE_HELP.get(lang).to_owned()));
    }

    /// The send band of the account `id` (spec/15 §1.2), with the shell's flag only.
    pub(crate) fn other_device_send_band(&self, id: Option<&str>, items: &mut Vec<Item>) {
        if self.facts().flags().other_device && self.other_device_band(id) {
            items.push(Item::Banner(
                text::OTHER_DEVICE_BAND
                    .get(self.settings.language)
                    .to_owned(),
                Tone::Warn,
            ));
        }
    }
}

/// The text of a first write the device key refused (spec/15 §5.2), `None` for any other error:
/// a kept file that blocked a new key says so ([`text::KEY_KEPT`], 2026-12-12 A7-7 review), a
/// key that could not be made or used says to turn the screen lock on. Before the review every
/// one said the latter, also when the screen lock was on and a kept `apikeys.ks` was the cause.
#[must_use]
pub fn key_not_made_text(lang: Lang, error: VaultError) -> Option<String> {
    if !device_key_refused(error) {
        return None;
    }
    let line = if error == VaultError::Storage(StorageError::Io(DEVICE_KEY_KEPT)) {
        text::KEY_KEPT
    } else {
        text::KEY_NOT_MADE
    };
    Some(line.get(lang).to_owned())
}
