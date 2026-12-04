//! The Android paste (spec/15 §9.4, §3.2; 2026-12-04 A5-6): which secret windows offer it, and
//! what Java's answer does to the window's form.
//!
//! - **Where.** Only the password, passphrase and PIN windows draw the `붙여넣기` button
//!   ([`paste_offered`]): W01–W04, W06, W11 and W12 but its PIV management key. Never W05 or W07
//!   (the engine's `PlatformFlags::secret_word_paste` is false on Android, so their form asks for
//!   no paste either), never W10 (no platform pastes there), never a display window and never a
//!   credential window (`crate::cred`: no paste, spec/15 §9.2, §18 59). The management key (48
//!   hex digits) is neither a password nor a PIN, so it is left out too (2026-12-04 A5-6, the
//!   narrower choice).
//! - **How.** One explicit press of the button (its `up`, `crate::secret_keys`) is the form's
//!   paste key; the form answers `FormAction::Paste` only while its input is on. The screen host
//!   then makes a paste id (`crate::io_request::IoBroker::submit_clip`, no frame) and sends Java
//!   `s_paste` naming the window and the id. Java's main thread reads the clipboard in that
//!   window only when it is attached, has the focus and its `FLAG_SECURE` reads back, answers the
//!   id with `ioComplete` (UTF-16LE, at most [`PASTE_UNITS_MAX`] units, its byte array zeroed
//!   right after), empties the clipboard whatever it read (`clearPrimaryClip`), and sends `s_clip`
//!   naming the window and the id — no text. The host takes the answer only for the window and
//!   id it asked, and only if no other input reached that window in between (a tap on another
//!   field would otherwise receive it); [`apply`] gives it to the form (all or nothing,
//!   E-INP-018) and wipes it.
//! - **Not here.** The pasted text was a Java `String` (`ClipData` → `CharSequence`) that no code
//!   can wipe, and a keyboard app may keep its own clipboard history: the residual of spec/15 §2.4
//!   and §9.4.
//!
//! Platform-neutral (no `unsafe`): the gate's Windows build tests it.
#![forbid(unsafe_code)]

use yw_core::secret::Zeroizing;
use yw_engine::errors::ErrorCode;
use yw_engine::secret::form::SecretForm;
use yw_engine::secret::{CardSecretKind, SecretKind, text};

use crate::io_request::{IoError, status};

/// The most UTF-16 units a paste takes (Windows `PASTE_MAX_UTF16_UNITS`; Java's `ClipText.MAX`).
pub const PASTE_UNITS_MAX: usize = 4_096;

/// How long a paste waits for Java's `s_clip` before it is forgotten (the main timer's tick).
pub const PASTE_WAIT_MS: u64 = 10_000;

/// Whether a window of `kind` draws the paste button (module doc).
#[must_use]
pub const fn paste_offered(kind: SecretKind) -> bool {
    match kind {
        SecretKind::SetPassword
        | SecretKind::Unlock
        | SecretKind::ConfirmPassword
        | SecretKind::ChangePassword
        | SecretKind::Passphrase { .. }
        | SecretKind::CardPin { .. } => true,
        SecretKind::CardSecret(card) => !matches!(card, CardSecretKind::ManagementKey),
        _ => false,
    }
}

/// What Java's answer to a paste id was.
#[derive(PartialEq, Eq)]
pub enum Clip {
    /// The clipboard's text (wiped when dropped).
    Text(Zeroizing<Vec<u16>>),
    /// No text on the clipboard.
    Empty,
    /// More than [`PASTE_UNITS_MAX`] units (Java did not send it).
    TooLong,
    /// Nothing could be read (the window could not, the answer did not read, no answer).
    Failed,
}

impl core::fmt::Debug for Clip {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Text(units) => write!(formatter, "Text({} units)", units.len()),
            Self::Empty => formatter.write_str("Empty"),
            Self::TooLong => formatter.write_str("TooLong"),
            Self::Failed => formatter.write_str("Failed"),
        }
    }
}

/// The paste of Java's answer `answer` (the broker's `take_clip`): the UTF-16LE units of an `OK`
/// body of even length and at most [`PASTE_UNITS_MAX`] units, else what its status says. The
/// body is wiped when the answer drops.
#[must_use]
pub fn of_answer(answer: Result<Zeroizing<Vec<u8>>, IoError>) -> Clip {
    match answer {
        Ok(body) => {
            if body.is_empty() {
                return Clip::Empty;
            }
            if body.len() % 2 != 0 {
                return Clip::Failed;
            }
            if body.len() / 2 > PASTE_UNITS_MAX {
                return Clip::TooLong;
            }
            let mut units = Zeroizing::new(Vec::with_capacity(body.len() / 2));
            units.extend(
                body.chunks_exact(2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]])),
            );
            Clip::Text(units)
        }
        Err(IoError::Status(status::CLIP_EMPTY)) => Clip::Empty,
        Err(IoError::Status(status::CLIP_TOO_LONG)) => Clip::TooLong,
        Err(_) => Clip::Failed,
    }
}

/// Gives `clip` to `form` (module doc) and sets the lines it shows, in the window's `lang`:
/// accepted — the edge-space notice (T-PASTE-EDGE-SPACE) and the clipboard note; refused (a
/// character the field does not take, too long) — E-INP-018 and the clipboard note (Java emptied
/// the clipboard all the same); nothing read — E-SEC-002, or the empty-clipboard line. Returns
/// whether the field took it.
pub fn apply(form: &mut SecretForm, clip: Clip) -> bool {
    let lang = form.lang();
    let cleared = text::PASTE_CLEARED_PHONE.get(lang).to_owned();
    match clip {
        Clip::Text(units) => {
            let applied = form.apply_paste(units.as_slice());
            drop(units);
            match applied {
                Ok(edge_space) => {
                    let info = if edge_space {
                        format!("{} {cleared}", text::PASTE_EDGE_SPACE.get(lang))
                    } else {
                        cleared
                    };
                    form.set_info(Some(info));
                    true
                }
                Err(code) => {
                    form.set_error(Some(code.text_in(lang)));
                    form.set_info(Some(cleared));
                    false
                }
            }
        }
        Clip::TooLong => {
            form.set_error(Some(ErrorCode::Inp018.text_in(lang)));
            form.set_info(Some(cleared));
            false
        }
        Clip::Empty => {
            form.set_info(Some(text::PASTE_EMPTY.get(lang).to_owned()));
            false
        }
        Clip::Failed => {
            form.set_error(Some(ErrorCode::Sec002.text_in(lang)));
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use yw_core::keyimport::ImportChain;
    use yw_core::lang::Lang;
    use yw_core::secret::Zeroizing;
    use yw_engine::secret::form::SecretForm;
    use yw_engine::secret::{CardSecretKind, SecretKind};
    use yw_engine::yubikey::PinTarget;

    use super::{Clip, PASTE_UNITS_MAX, apply, of_answer, paste_offered};
    use crate::io_request::{IoError, status};
    use crate::ui_host::ANDROID_FLAGS;

    /// spec/15 §9.4: the password, passphrase and PIN windows only.
    #[test]
    fn only_password_passphrase_and_pin_windows_offer_paste() {
        for kind in [
            SecretKind::SetPassword,
            SecretKind::Unlock,
            SecretKind::ConfirmPassword,
            SecretKind::ChangePassword,
            SecretKind::Passphrase { confirm: true },
            SecretKind::Passphrase { confirm: false },
            SecretKind::CardPin {
                min: 6,
                max: 8,
                touches: 1,
                per_tx: false,
                serial: 0,
            },
            SecretKind::CardSecret(CardSecretKind::AdminPin),
            SecretKind::CardSecret(CardSecretKind::PivPin),
            SecretKind::CardSecret(CardSecretKind::SetPins),
            SecretKind::CardSecret(CardSecretKind::ChangePin(PinTarget::OpenPgpUser)),
            SecretKind::CardSecret(CardSecretKind::UserPin { piv: true }),
        ] {
            assert!(paste_offered(kind), "{kind:?}");
        }
        for kind in [
            SecretKind::Mnemonic,
            SecretKind::PrivateKey {
                chain: ImportChain::Evm,
                no_words: false,
            },
            SecretKind::Backup {
                positions: [1, 2, 3, 4],
            },
            SecretKind::ShowMnemonic { create: true },
            SecretKind::ShowKey,
            SecretKind::CardSecret(CardSecretKind::ManagementKey),
        ] {
            assert!(!paste_offered(kind), "{kind:?}");
        }
    }

    fn le(text: &str) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(text.encode_utf16().flat_map(u16::to_le_bytes).collect())
    }

    #[test]
    fn an_answer_is_read_as_utf16le_within_the_bound() {
        assert_eq!(
            of_answer(Ok(le("pässwörd"))),
            Clip::Text(Zeroizing::new("pässwörd".encode_utf16().collect()))
        );
        assert_eq!(of_answer(Ok(Zeroizing::new(Vec::new()))), Clip::Empty);
        assert_eq!(of_answer(Ok(Zeroizing::new(vec![0x61]))), Clip::Failed);
        assert_eq!(
            of_answer(Ok(Zeroizing::new(vec![0x61; (PASTE_UNITS_MAX + 1) * 2]))),
            Clip::TooLong
        );
        assert!(matches!(
            of_answer(Ok(Zeroizing::new(vec![0x61; PASTE_UNITS_MAX * 2]))),
            Clip::Text(_)
        ));
        for (code, clip) in [
            (status::CLIP_EMPTY, Clip::Empty),
            (status::CLIP_TOO_LONG, Clip::TooLong),
            (status::CLIP_REFUSED, Clip::Failed),
            (status::OTHER, Clip::Failed),
        ] {
            assert_eq!(of_answer(Err(IoError::Status(code))), clip);
        }
        assert_eq!(of_answer(Err(IoError::Timeout)), Clip::Failed);
        assert_eq!(
            format!("{:?}", of_answer(Ok(le("secret")))),
            "Text(6 units)"
        );
    }

    fn form(kind: SecretKind) -> SecretForm {
        SecretForm::new(kind, Lang::Ko, 0, true, ANDROID_FLAGS)
    }

    /// A pasted password goes into the active field whole; a refused one leaves it as it was and
    /// shows E-INP-018; the lines never hold the text.
    #[test]
    fn a_paste_fills_the_field_or_changes_nothing() {
        let mut unlock = form(SecretKind::Unlock);
        assert!(apply(
            &mut unlock,
            of_answer(Ok(le("correct horse battery")))
        ));
        let view = unlock.paint_view();
        assert_eq!(view.first_field().map(|field| field.len()), Some(21));
        assert!(
            view.info()
                .unwrap()
                .starts_with("붙여넣은 뒤 클립보드를 비웠습니다")
        );
        assert!(view.error().is_none());
        let mut edge = SecretForm::new(SecretKind::Unlock, Lang::En, 0, true, ANDROID_FLAGS);
        assert!(apply(&mut edge, of_answer(Ok(le(" spaced password ")))));
        assert!(
            edge.paint_view()
                .info()
                .unwrap()
                .starts_with("It starts or ends")
        );
        let mut refused = form(SecretKind::Unlock);
        assert!(!apply(&mut refused, of_answer(Ok(le("비밀번호입니다")))));
        let view = refused.paint_view();
        assert_eq!(view.first_field().map(|field| field.len()), Some(0));
        assert_eq!(
            view.error(),
            Some(
                yw_engine::errors::ErrorCode::Inp018
                    .text_in(Lang::Ko)
                    .as_str()
            )
        );
        let mut long = form(SecretKind::Unlock);
        assert!(!apply(&mut long, Clip::TooLong));
        assert!(long.paint_view().error().is_some());
        let mut empty = form(SecretKind::Unlock);
        assert!(!apply(&mut empty, Clip::Empty));
        assert!(empty.paint_view().error().is_none());
        let mut failed = form(SecretKind::Unlock);
        assert!(!apply(&mut failed, Clip::Failed));
        assert_eq!(
            failed.paint_view().error(),
            Some(
                yw_engine::errors::ErrorCode::Sec002
                    .text_in(Lang::Ko)
                    .as_str()
            )
        );
        // The engine refuses a paste where Android offers none (W05, W07): E-INP-018.
        let mut words = form(SecretKind::Mnemonic);
        assert!(!apply(&mut words, of_answer(Ok(le("abandon abandon")))));
        assert_eq!(
            words.paint_view().first_field().map(|field| field.len()),
            Some(0)
        );
    }
}
